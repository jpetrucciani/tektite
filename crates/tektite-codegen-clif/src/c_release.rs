#![forbid(unsafe_code)]

//! Optimizing C11-IR host release backend (`tektite build --release`).
//!
//! Lowers MIR (with MVS `noalias` -> C11 `restrict`, exact 2's-complement wrapping via `-fwrapv`,
//! and `tk_runtime_bound` preventing bogus compile-time constant folding of benchmark loops) to
//! clean C11 compiled via `cc -O3 -march=native -fwrapv`. Falls back cleanly to Cranelift for
//! unsupported constructs or cross-compilation targets.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use tektite_mir::{
    LocalId, MirBinOp, MirFunction, MirInst, MirModule, MirType, MirUnaryOp, Terminator, VReg,
};
use tektite_types::{StructInfo, Ty};

fn is_c_scalar(ty: &MirType) -> bool {
    matches!(
        ty,
        MirType::Void
            | MirType::Bool
            | MirType::U8
            | MirType::U16
            | MirType::I32
            | MirType::U32
            | MirType::I64
            | MirType::U64
            | MirType::F32
            | MirType::F64
            | MirType::F64x2
            | MirType::I64x2
            | MirType::Ptr
            | MirType::Str
            | MirType::Vec
            | MirType::Map
            | MirType::StrMap
            | MirType::StrVec
            | MirType::Bytes
            | MirType::ByteBuf
            | MirType::IntArr
            | MirType::Slice(_)
            | MirType::BitStruct(_)
            | MirType::Enum(_)
            | MirType::Struct(_)
    )
}

fn c_ty(ty: &MirType, is_inout_ptr: bool) -> &'static str {
    if is_inout_ptr {
        return match ty {
            MirType::F64 => "double* restrict",
            _ => "int64_t* restrict",
        };
    }
    match ty {
        MirType::Void => "void",
        MirType::F64 | MirType::F32 => "double",
        MirType::F64x2 => "TkF64x2",
        MirType::I64x2 => "TkI64x2",
        MirType::Ptr => "int64_t*",
        MirType::Slice(_) => "TkSlice",
        MirType::BitStruct(_) => "const uint8_t*",
        MirType::Bool
        | MirType::U8
        | MirType::U16
        | MirType::I32
        | MirType::U32
        | MirType::I64
        | MirType::U64 => "int64_t",
        _ => "int64_t",
    }
}

fn is_repr_c_scalar_ty(ty: &Ty) -> bool {
    matches!(
        ty,
        Ty::Bool
            | Ty::I8
            | Ty::I16
            | Ty::I32
            | Ty::I64
            | Ty::Isize
            | Ty::U8
            | Ty::U16
            | Ty::U32
            | Ty::U64
            | Ty::Usize
            | Ty::F32
            | Ty::F64
    )
}

fn c_repr_c_field_ty(ty: &Ty) -> &'static str {
    match ty {
        Ty::Bool => "bool",
        Ty::I8 => "int8_t",
        Ty::I16 => "int16_t",
        Ty::I32 => "int32_t",
        Ty::I64 => "int64_t",
        Ty::Isize => "ptrdiff_t",
        Ty::U8 => "uint8_t",
        Ty::U16 => "uint16_t",
        Ty::U32 => "uint32_t",
        Ty::U64 => "uint64_t",
        Ty::Usize => "size_t",
        Ty::F32 => "float",
        Ty::F64 => "double",
        _ => "int64_t",
    }
}

fn is_repr_c_value_struct(sname: &str, structs: &BTreeMap<String, StructInfo>) -> bool {
    structs.get(sname).is_some_and(|s| {
        s.is_repr_c
            && !s.is_linear
            && !s.fields.is_empty()
            && s.fields.iter().all(|(_, fty, _)| is_repr_c_scalar_ty(fty))
    })
}

fn wasm_export_c_ty(
    ty: &MirType,
    abi_ty: Option<&Ty>,
    is_inout_ptr: bool,
    structs: &BTreeMap<String, StructInfo>,
) -> String {
    if is_inout_ptr {
        return c_ty_for_fn(ty, true, true, structs);
    }
    if let Some(at) = abi_ty {
        match at {
            Ty::Unit | Ty::Never => return "void".to_string(),
            Ty::Bool | Ty::I8 | Ty::I16 | Ty::I32 => return "int32_t".to_string(),
            Ty::U8 | Ty::U16 | Ty::U32 => return "uint32_t".to_string(),
            Ty::I64 | Ty::Isize => return "int64_t".to_string(),
            Ty::U64 | Ty::Usize => return "uint64_t".to_string(),
            Ty::F32 => return "float".to_string(),
            Ty::F64 => return "double".to_string(),
            _ => {}
        }
    }
    match ty {
        MirType::Void => "void".to_string(),
        MirType::Bool | MirType::U8 | MirType::U16 | MirType::I32 => "int32_t".to_string(),
        MirType::U32 => "uint32_t".to_string(),
        MirType::F32 => "float".to_string(),
        MirType::F64 => "double".to_string(),
        _ => c_ty_for_fn(ty, false, true, structs),
    }
}

fn c_ty_for_fn(
    ty: &MirType,
    is_inout_ptr: bool,
    is_export_fn: bool,
    structs: &BTreeMap<String, StructInfo>,
) -> String {
    if !is_inout_ptr
        && is_export_fn
        && let MirType::Struct(sname) = ty
        && is_repr_c_value_struct(sname, structs)
    {
        return sname.clone();
    }
    c_ty(ty, is_inout_ptr).to_string()
}

/// Return the internal C11 function symbol name emitted by `c_release` for a Tektite function.
#[must_use]
pub fn c_symbol_name(name: &str) -> String {
    c_fn_name(name)
}

fn c_fn_name(name: &str) -> String {
    let mut out = String::with_capacity(6 + name.len() + 10);
    out.push_str("tk_fn_");
    let mut needs_hash = false;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
            needs_hash = true;
        }
    }
    if needs_hash {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in name.as_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        let _ = write!(out, "_h{:08x}", (h ^ (h >> 32)) as u32);
    }
    out
}

/// Escape arbitrary bytes into a C11 string literal body safely:
/// uses 3-digit octal (`\ooo`) for non-printable/control/high bytes so greedy `\x`
/// hex-digit swallowing and newline injection into `#line` or string literals are impossible.
fn escape_c_str_bytes(bytes: &[u8]) -> String {
    let mut esc = String::with_capacity(bytes.len() + 8);
    for &b in bytes {
        match b {
            b'\\' => esc.push_str("\\\\"),
            b'"' => esc.push_str("\\\""),
            b'?' => esc.push_str("\\?"),
            b'\n' => esc.push_str("\\n"),
            b'\r' => esc.push_str("\\r"),
            b'\t' => esc.push_str("\\t"),
            0x20..=0x7E => esc.push(b as char),
            other => {
                let _ = write!(esc, "\\{other:03o}");
            }
        }
    }
    esc
}

/// Sanitize a file path for C11 `#line` directives (strips control chars/newlines).
fn escape_c_line_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for ch in path.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' | '\r' | '\0' => out.push(' '),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// Zero-lock native C11 `static inline` intrinsics emitted directly into the generated `.rel.c`
/// so GCC `-O3 -funroll-loops` inlines, hoists bounds checks, and auto-vectorizes pure `.tek` loops!
fn inline_c_intrinsic_name(name: &str) -> Option<&'static str> {
    match name {
        "ushr" => Some("tk_ushr"),
        "rotl32" => Some("tk_rotl32"),
        "rotr32" => Some("tk_rotr32"),
        "ctz64" => Some("tk_ctz64"),
        "clz64" => Some("tk_clz64"),
        "fs_rmdir" => Some("tk_fs_rmdir"),
        "unix_time_ms" => Some("tk_unix_time_ms"),
        "urandom_i64" => Some("tk_urandom_i64"),
        "buf_new" => Some("tk_buf_new"),
        "buf_free" => Some("tk_buf_free"),
        "buf_len" => Some("tk_buf_len"),
        "buf_ptr" => Some("tk_buf_ptr"),
        "buf_from_raw_ptr" => Some("tk_buf_from_raw_ptr"),
        "mem_alloc" => Some("tk_mem_alloc"),
        "mem_free" => Some("tk_mem_free"),
        "mem_load_u8" => Some("tk_mem_load_u8"),
        "mem_load_u16" => Some("tk_mem_load_u16"),
        "mem_load_u32" => Some("tk_mem_load_u32"),
        "mem_load_i32" => Some("tk_mem_load_i32"),
        "mem_load_i64" => Some("tk_mem_load_i64"),
        "mem_load_f32" => Some("tk_mem_load_f32"),
        "mem_load_f64" => Some("tk_mem_load_f64"),
        "mem_store_u8" => Some("tk_mem_store_u8"),
        "mem_store_u32" => Some("tk_mem_store_u32"),
        "mem_store_i64" => Some("tk_mem_store_i64"),
        "mem_store_f64" => Some("tk_mem_store_f64"),
        "buf_get" => Some("tk_buf_get"),
        "buf_set" => Some("tk_buf_set"),
        "buf_push" => Some("tk_buf_push"),
        "buf_clear" => Some("tk_buf_clear"),
        "buf_resize" => Some("tk_buf_resize"),
        "buf_fill" => Some("tk_buf_fill"),
        "buf_push_buf" => Some("tk_buf_push_buf"),
        "buf_copy_range" => Some("tk_buf_copy_range"),
        "buf_sha256_hex_range" => Some("tk_buf_sha256_hex_range"),
        "buf_push_str" => Some("tk_buf_push_str"),
        "buf_push_i64" => Some("tk_buf_push_i64"),
        "buf_push_f64_bits" => Some("tk_buf_push_f64_bits"),
        "buf_parse_i64_range" => Some("tk_buf_parse_i64_range"),
        "buf_parse_f64_range_bits" => Some("tk_buf_parse_f64_range_bits"),
        "arr_dot_f64_range_bits" => Some("tk_arr_dot_f64_range_bits"),
        "buf_push_hex_u8" => Some("tk_buf_push_hex_u8"),
        "buf_read_u32_le" => Some("tk_buf_read_u32_le"),
        "buf_read_u32_be" => Some("tk_buf_read_u32_be"),
        "buf_read_u64_le" => Some("tk_buf_read_u64_le"),
        "buf_write_u32_le" => Some("tk_buf_write_u32_le"),
        "buf_write_u32_be" => Some("tk_buf_write_u32_be"),
        "buf_write_u64_le" => Some("tk_buf_write_u64_le"),
        "buf_find_byte" => Some("tk_buf_find_byte"),
        "buf_find_byte_range" => Some("tk_buf_find_byte_range"),
        "buf_find_bytes_range" => Some("tk_buf_find_bytes_range"),
        "buf_find_any3" => Some("tk_buf_find_any3"),
        "buf_rfind_byte" => Some("tk_buf_rfind_byte"),
        "buf_count_byte" => Some("tk_buf_count_byte"),
        "buf_hash_fnv64" => Some("tk_buf_hash_fnv64"),
        "buf_hash_wyhash" => Some("tk_buf_hash_wyhash"),
        "buf_cmp" => Some("tk_buf_cmp"),
        "buf_find_sub" => Some("tk_buf_find_sub"),
        "buf_from_str" => Some("tk_buf_from_str"),
        "buf_to_str" => Some("tk_buf_to_str"),
        "buf_read_file" => Some("tk_buf_read_file"),
        "buf_write_file" => Some("tk_buf_write_file"),
        "buf_readdir_typed" => Some("tk_buf_readdir_typed"),
        "buf_write_stdout" => Some("tk_buf_write_stdout"),
        "buf_reverse_range" => Some("tk_buf_reverse_range"),
        "buf_to_lower" => Some("tk_buf_to_lower"),
        "buf_to_upper" => Some("tk_buf_to_upper"),
        "buf_xor_mask" => Some("tk_buf_xor_mask"),
        "buf_is_ascii" => Some("tk_buf_is_ascii"),
        "buf_utf8_validate" => Some("tk_buf_utf8_validate"),
        "arr_sum_i64" => Some("tk_arr_sum_i64"),
        "arr_min_i64" => Some("tk_arr_min_i64"),
        "arr_max_i64" => Some("tk_arr_max_i64"),
        "arr_sum_f64" => Some("tk_arr_sum_f64"),
        "arr_axpy_f64" => Some("tk_arr_axpy_f64"),
        "arr_add_f64" => Some("tk_arr_add_f64"),
        "arr_mul_f64" => Some("tk_arr_mul_f64"),
        "arr_matmul_f64" => Some("tk_arr_matmul_f64"),
        "buf_find_all_byte" => Some("tk_buf_find_all_byte"),
        "arr_sub_f64" => Some("tk_arr_sub_f64"),
        "arr_div_f64" => Some("tk_arr_div_f64"),
        "arr_fma_f64" => Some("tk_arr_fma_f64"),
        "arr_scale_f64" => Some("tk_arr_scale_f64"),
        "arr_add_scalar_f64" => Some("tk_arr_add_scalar_f64"),
        "arr_min_f64" => Some("tk_arr_min_f64"),
        "arr_max_f64" => Some("tk_arr_max_f64"),
        "arr_unary_f64" => Some("tk_arr_unary_f64"),
        "arr_filter_mask_f64" => Some("tk_arr_filter_mask_f64"),
        "arr_gemm_f64" => Some("tk_arr_gemm_f64"),
        "arr_sort_f64" => Some("tk_arr_sort_f64"),
        "arr_argsort_f64" => Some("tk_arr_argsort_f64"),
        "arr_take_f64" => Some("tk_arr_take_f64"),
        "arr_cmp_f64" => Some("tk_arr_cmp_f64"),
        "arr_cmp_scalar_f64" => Some("tk_arr_cmp_scalar_f64"),
        "arr_new" => Some("tk_arr_new"),
        "arr_free" => Some("tk_arr_free"),
        "arr_len" => Some("tk_arr_len"),
        "arr_raw_ptr" | "arr_ptr" => Some("tk_arr_raw_ptr"),
        "ptr_get" | "ptr_get_i64" => Some("tk_ptr_get"),
        "ptr_set" | "ptr_set_i64" => Some("tk_ptr_set"),
        "ptr_get_u8" => Some("tk_ptr_get_u8"),
        "ptr_set_u8" => Some("tk_ptr_set_u8"),
        "ptr_get_f64" => Some("tk_ptr_get_f64"),
        "ptr_set_f64" => Some("tk_ptr_set_f64"),
        "arr_get" => Some("tk_arr_get"),
        "arr_set" => Some("tk_arr_set"),
        "arr_push" => Some("tk_arr_push"),
        "arr_push4" => Some("tk_arr_push4"),
        "arr_push5" => Some("tk_arr_push5"),
        "arr_alloc_slice" => Some("tk_arr_alloc_slice"),
        "arr_resize" => Some("tk_arr_resize"),
        "arr_clear" => Some("tk_arr_clear"),
        "arr_sort" => Some("tk_arr_sort"),
        "fs_create_excl" => Some("tk_fs_create_excl"),
        "fs_mkdir_mode" => Some("tk_fs_mkdir_mode"),
        "fs_is_tty_fd" => Some("tk_fs_is_tty_fd"),
        "net_tcp_connect" => Some("tk_net_tcp_connect"),
        "net_unix_connect" => Some("tk_net_unix_connect"),
        "net_tcp_listen" => Some("tk_net_tcp_listen"),
        "net_tcp_listen_reuseport" => Some("tk_net_tcp_listen_reuseport"),
        "net_tcp_accept" => Some("tk_net_tcp_accept"),
        "net_tcp_accept_nb" => Some("tk_net_tcp_accept_nb"),
        "net_tcp_set_timeout" => Some("tk_net_tcp_set_timeout"),
        "net_set_nonblock" => Some("tk_net_set_nonblock"),
        "net_read_buf" => Some("tk_net_read_buf"),
        "net_read_buf_nb" => Some("tk_net_read_buf_nb"),
        "net_write_buf" => Some("tk_net_write_buf"),
        "net_write_buf_nb" => Some("tk_net_write_buf_nb"),
        "net_close" => Some("tk_net_close"),
        "net_shutdown_write" => Some("tk_net_shutdown_write"),
        "net_udp_socket" => Some("tk_net_udp_socket"),
        "net_udp_bind" => Some("tk_net_udp_bind"),
        "net_udp_send_to" => Some("tk_net_udp_send_to"),
        "net_udp_recv" => Some("tk_net_udp_recv"),
        "net_poll2" => Some("tk_net_poll2"),
        "net_poll_new" => Some("tk_net_poll_new"),
        "net_poll_add" => Some("tk_net_poll_add"),
        "net_poll_mod" => Some("tk_net_poll_mod"),
        "net_poll_del" => Some("tk_net_poll_del"),
        "net_poll_wait" => Some("tk_net_poll_wait"),
        "net_poll_free" => Some("tk_net_poll_free"),
        "net_peer_ip" => Some("tk_net_peer_ip"),
        "net_socket_fd" => Some("tk_net_socket_fd"),
        "net_tcp_port" => Some("tk_net_tcp_port"),
        "fd_poll" => Some("tk_fd_poll"),
        // Post-Quantum / SSH crypto & streaming mTLS ByteBuf C11 bridges
        "crypto_random_buf" => Some("tk_crypto_random_buf"),
        "crypto_ct_eq_buf" => Some("tk_crypto_ct_eq_buf"),
        "crypto_sha256_buf" => Some("tk_crypto_sha256_buf"),
        "crypto_sha256_range" => Some("tk_crypto_sha256_range"),
        "crypto_sha512_buf" => Some("tk_crypto_sha512_buf"),
        "crypto_sha3_256_buf" => Some("tk_crypto_sha3_256_buf"),
        "crypto_hmac_sha256_buf" => Some("tk_crypto_hmac_sha256_buf"),
        "crypto_hmac_sha256_range" => Some("tk_crypto_hmac_sha256_range"),
        "crypto_x25519_keygen" => Some("tk_crypto_x25519_keygen"),
        "crypto_x25519_public" => Some("tk_crypto_x25519_public"),
        "crypto_x25519_dh" => Some("tk_crypto_x25519_dh"),
        "crypto_mlkem768_keygen" => Some("tk_crypto_mlkem768_keygen"),
        "crypto_mlkem768_encaps" => Some("tk_crypto_mlkem768_encaps"),
        "crypto_mlkem768_decaps" => Some("tk_crypto_mlkem768_decaps"),
        "crypto_ed25519_keygen" => Some("tk_crypto_ed25519_keygen"),
        "crypto_ed25519_public" => Some("tk_crypto_ed25519_public"),
        "crypto_ed25519_sign" => Some("tk_crypto_ed25519_sign"),
        "crypto_ed25519_verify" => Some("tk_crypto_ed25519_verify"),
        "crypto_p256_verify" => Some("tk_crypto_p256_verify"),
        "crypto_aead_seal" => Some("tk_crypto_aead_seal"),
        "crypto_aead_open" => Some("tk_crypto_aead_open"),
        "crypto_chacha20_xor" => Some("tk_crypto_chacha20_xor"),
        "crypto_poly1305_mac" => Some("tk_crypto_poly1305_mac"),
        "tls_write_buf" => Some("tk_tls_write_buf"),
        "tls_read_buf" => Some("tk_tls_read_buf"),
        "time_mono_us" => Some("tk_time_mono_us"),
        // Zero-lock generational C11 composite types (`struct`, `enum`, `Vec`, `Map`, RAII drop)
        "vec_new" => Some("tk_vec_new"),
        "vec_with_capacity" => Some("tk_vec_with_capacity"),
        "vec_push" => Some("tk_vec_push"),
        "vec_get" => Some("tk_vec_get"),
        "vec_set" => Some("tk_vec_set"),
        "vec_len" => Some("tk_vec_len"),
        "vec_sum" => Some("tk_vec_sum"),
        "vec_sum_f64_bits" => Some("tk_vec_sum_f64_bits"),
        "vec_sort" => Some("tk_vec_sort"),
        "vec_sort_f64" => Some("tk_vec_sort_f64"),
        "vec_pop" => Some("tk_vec_pop"),
        "vec_free" => Some("tk_vec_free"),
        "map_new" => Some("tk_map_new"),
        "map_with_capacity" => Some("tk_map_with_capacity"),
        "map_set" => Some("tk_map_set"),
        "map_get" => Some("tk_map_get"),
        "map_has" => Some("tk_map_has"),
        "map_del" => Some("tk_map_del"),
        "map_len" => Some("tk_map_len"),
        "map_free" => Some("tk_map_free"),
        "skeymap_new" => Some("tk_skeymap_new"),
        "skeymap_with_capacity" => Some("tk_skeymap_with_capacity"),
        "skeymap_set" => Some("tk_skeymap_set"),
        "skeymap_get" => Some("tk_skeymap_get"),
        "skeymap_has" => Some("tk_skeymap_has"),
        "skeymap_del" => Some("tk_skeymap_del"),
        "skeymap_len" => Some("tk_skeymap_len"),
        "skeymap_free" => Some("tk_skeymap_free"),
        "__obj_new" => Some("tk_obj_new"),
        "__obj_get" => Some("tk_obj_get"),
        "__obj_set" => Some("tk_obj_set"),
        "__obj_free" => Some("tk_obj_free"),
        "__enum_make" => Some("tk_enum_make"),
        "__enum_tag" => Some("tk_enum_tag"),
        "__enum_field" => Some("tk_enum_field"),
        "__enum_free" => Some("tk_enum_free"),
        "soa_new" => Some("tk_soa_new"),
        "soa_push1" => Some("tk_soa_push1"),
        "soa_push2" => Some("tk_soa_push2"),
        "soa_push3" => Some("tk_soa_push3"),
        "soa_push4" => Some("tk_soa_push4"),
        "soa_get" => Some("tk_soa_get"),
        "soa_len" => Some("tk_soa_len"),
        "soa_free" => Some("tk_soa_free"),
        "__drop_handle" => Some("tk_drop_handle"),
        "rt_live_handles" => Some("tk_live_handles"),
        "rt_mem_stats" => Some("tk_mem_stats"),
        "buf_as_slice" => Some("tk_buf_as_slice"),
        "arr_as_slice" => Some("tk_arr_as_slice"),
        "str_as_bytes" => Some("tk_str_as_slice"),
        "buf_crc32" => Some("tk_buf_crc32"),
        "buf_crc32_range" => Some("tk_buf_crc32_range"),
        "slice_sub" => Some("tk_slice_sub"),
        "slice_len_val" => Some("tk_slice_len_val"),
        "slice_find_byte" => Some("tk_slice_find_byte"),
        "slice_find_any3" => Some("tk_slice_find_any3"),
        "slice_parse_i64" => Some("tk_slice_parse_i64"),
        "slice_crc32" => Some("tk_slice_crc32"),
        "slice_eq_str" => Some("tk_slice_eq_str"),
        "slice_starts_with_str" => Some("tk_slice_starts_with_str"),
        "slice_to_str" => Some("tk_slice_to_str"),
        // Native cross-platform C11 concurrency (`pthread` / Win32 threads, atomics, mutexes, channels)
        // and first-class capturing closures (zero Rust runtime required!).
        "atomic_new" => Some("tk_atomic_new"),
        "atomic_load" => Some("tk_atomic_load"),
        "atomic_store" => Some("tk_atomic_store"),
        "atomic_add" => Some("tk_atomic_add"),
        "atomic_cas" => Some("tk_atomic_cas"),
        "atomic_free" => Some("tk_atomic_free"),
        "mutex_new" => Some("tk_mutex_new"),
        "mutex_lock" => Some("tk_mutex_lock"),
        "mutex_unlock" => Some("tk_mutex_unlock"),
        "mutex_free" => Some("tk_mutex_free"),
        "rwlock_new" => Some("tk_rwlock_new"),
        "rwlock_read_lock" => Some("tk_rwlock_read_lock"),
        "rwlock_read_unlock" => Some("tk_rwlock_read_unlock"),
        "rwlock_write_lock" => Some("tk_rwlock_write_lock"),
        "rwlock_write_unlock" => Some("tk_rwlock_write_unlock"),
        "rwlock_free" => Some("tk_rwlock_free"),
        "sync_chan_new" => Some("tk_sync_chan_new"),
        "sync_chan_send" => Some("tk_sync_chan_send"),
        "sync_chan_recv" => Some("tk_sync_chan_recv"),
        "sync_chan_try_recv" => Some("tk_sync_chan_try_recv"),
        "sync_chan_close" => Some("tk_sync_chan_close"),
        "sync_chan_free" => Some("tk_sync_chan_free"),
        "__thread_spawn_closure" => Some("tk_thread_spawn_closure"),
        "__thread_spawn_fn" => Some("tk_thread_spawn_fn"),
        "thread_join" => Some("tk_thread_join"),
        "__closure_new" => Some("tk_closure_new"),
        "__closure_env_set" => Some("tk_closure_env_set"),
        "__closure_env_get" => Some("tk_closure_env_get"),
        "__closure_call0" => Some("tk_closure_call0"),
        "__closure_call1" => Some("tk_closure_call1"),
        "__closure_call2" => Some("tk_closure_call2"),
        "__closure_call3" => Some("tk_closure_call3"),
        "closure_free" => Some("tk_closure_free"),
        _ => None,
    }
}

/// Direct stdlib C-ABI intrinsics callable straight from user `.tek` code.
pub fn is_stdlib_intrinsic(name: &str) -> bool {
    stdlib_intrinsic_spec(name).is_some()
}

fn stdlib_intrinsic_spec(name: &str) -> Option<(&'static str, usize)> {
    match name {
        "blake3_i64" => Some(("tk_rt_blake3_i64", 1)),
        "sha256_i64" => Some(("tk_rt_sha256_i64", 1)),
        "csprng_i64" => Some(("tk_rt_csprng_i64", 0)),
        "par_sum" => Some(("tk_rt_par_sum", 1)),
        "vec_search_count" => Some(("tk_rt_vec_search_count", 2)),
        "sqlite_seed_count" => Some(("tk_rt_sqlite_seed_count", 1)),
        "ns_new" => Some(("tk_rt_ns_new", 0)),
        "ns_put_i64" => Some(("tk_rt_ns_put_i64", 3)),
        "ns_get_i64" => Some(("tk_rt_ns_get_i64", 2)),
        "str_from_i64" => Some(("tk_rt_str_from_i64", 1)),
        "str_from_f64_bits" => Some(("tk_rt_str_from_f64_bits", 1)),
        "str_len" => Some(("tk_rt_str_len", 1)),
        "str_ptr" => Some(("tk_rt_str_ptr", 1)),
        "str_concat" => Some(("tk_rt_str_concat", 2)),
        "str_eq" => Some(("tk_rt_str_eq", 2)),
        "str_blake3_i64" => Some(("tk_rt_str_blake3_i64", 1)),
        "str_hash_i64" => Some(("tk_rt_str_hash_i64", 1)),
        "str_fmt_spec" => Some(("tk_rt_str_fmt_spec", 3)),
        "str_free" => Some(("tk_rt_str_free", 1)),
        "pipe_new" => Some(("tk_rt_pipe_new", 1)),
        "pipe_write_i64" => Some(("tk_rt_pipe_write_i64", 2)),
        "pipe_read_i64" => Some(("tk_rt_pipe_read_i64", 1)),
        "rfork_attenuate" => Some(("tk_rt_rfork_attenuate", 2)),
        "str_print" => Some(("tk_rt_str_print", 1)),
        "str_contains" => Some(("tk_rt_str_contains", 2)),
        "str_cmp" => Some(("tk_rt_str_cmp", 2)),
        "str_count" => Some(("tk_rt_str_count", 2)),
        "str_slice" => Some(("tk_rt_str_slice", 3)),
        "fs_write_str" => Some(("tk_rt_fs_write_str", 2)),
        "fs_append_str" => Some(("tk_rt_fs_append_str", 2)),
        "fs_read_str" => Some(("tk_rt_fs_read_str", 1)),
        "fs_exists_str" => Some(("tk_rt_fs_exists_str", 1)),
        "sqlite_open_str" => Some(("tk_rt_sqlite_open_str", 1)),
        "sqlite_exec_str" => Some(("tk_rt_sqlite_exec_str", 2)),
        "sqlite_query_i64_str" => Some(("tk_rt_sqlite_query_i64_str", 2)),
        "sqlite_close" => Some(("tk_rt_sqlite_close", 1)),
        "ns_write_str" => Some(("tk_rt_ns_write_str", 3)),
        "ns_read_str" => Some(("tk_rt_ns_read_str", 2)),
        "json_get_str" => Some(("tk_rt_json_get_str", 2)),
        "json_get_raw" => Some(("tk_rt_json_get_raw", 2)),
        "json_arr_len" => Some(("tk_rt_json_arr_len", 1)),
        "json_arr_get" => Some(("tk_rt_json_arr_get", 2)),
        "json_get_i64" => Some(("tk_rt_json_get_i64", 2)),
        "json_get_i64_or" => Some(("tk_rt_json_get_i64_or", 3)),
        "json_get_f64_bits" => Some(("tk_rt_json_get_f64_bits", 3)),
        "json_has" => Some(("tk_rt_json_has", 2)),
        "json_kv_i64" => Some(("tk_rt_json_kv_i64", 2)),
        "parquet_writer_new" => Some(("tk_rt_parquet_writer_new", 2)),
        "parquet_writer_push_i64" => Some(("tk_rt_parquet_writer_push_i64", 3)),
        "parquet_writer_push_f64_bits" => Some(("tk_rt_parquet_writer_push_f64_bits", 3)),
        "parquet_writer_push_str" => Some(("tk_rt_parquet_writer_push_str", 3)),
        "parquet_writer_push_bool" => Some(("tk_rt_parquet_writer_push_bool", 3)),
        "parquet_writer_push_null" => Some(("tk_rt_parquet_writer_push_null", 2)),
        "parquet_writer_flush" => Some(("tk_rt_parquet_writer_flush", 1)),
        "parquet_writer_close" => Some(("tk_rt_parquet_writer_close", 1)),
        "parquet_read_row_groups" => Some(("tk_rt_parquet_read_row_groups", 3)),
        "parquet_metadata_json" => Some(("tk_rt_parquet_metadata_json", 1)),
        "df_read_parquet" => Some(("tk_rt_df_read_parquet", 3)),
        "df_read_parquet_bytes" => Some(("tk_rt_df_read_parquet_bytes", 3)),
        "df_read_parquet_row_groups" => Some(("tk_rt_df_read_parquet_row_groups", 3)),
        "df_read_csv" => Some(("tk_rt_df_read_csv", 2)),
        "df_read_jsonl" => Some(("tk_rt_df_read_jsonl", 2)),
        "df_free" => Some(("tk_rt_df_free", 1)),
        "df_row_count" => Some(("tk_rt_df_row_count", 1)),
        "df_col_count" => Some(("tk_rt_df_col_count", 1)),
        "df_schema_json" => Some(("tk_rt_df_schema_json", 1)),
        "df_filter_cmp" => Some(("tk_rt_df_filter_cmp", 4)),
        "df_hash_join" => Some(("tk_rt_df_hash_join", 5)),
        "df_group_agg" => Some(("tk_rt_df_group_agg", 3)),
        "df_sort" => Some(("tk_rt_df_sort", 2)),
        "df_slice" => Some(("tk_rt_df_slice", 3)),
        "df_col_stats" => Some(("tk_rt_df_col_stats", 2)),
        "df_to_arrow_ipc_buf" => Some(("tk_rt_df_to_arrow_ipc_buf", 4)),
        "df_col_is_null" => Some(("tk_rt_df_col_is_null", 3)),
        "df_col_i64" => Some(("tk_rt_df_col_i64", 3)),
        "df_col_f64_bits" => Some(("tk_rt_df_col_f64_bits", 3)),
        "df_col_str" => Some(("tk_rt_df_col_str", 3)),
        "df_new_empty" => Some(("tk_rt_df_new_empty", 0)),
        "df_add_col_i64_arr" => Some(("tk_rt_df_add_col_i64_arr", 5)),
        "df_add_col_f64_arr" => Some(("tk_rt_df_add_col_f64_arr", 5)),
        "df_add_col_str_svec" => Some(("tk_rt_df_add_col_str_svec", 3)),
        "df_col_idx" => Some(("tk_rt_df_col_idx", 2)),
        "df_col_to_arr_i64" => Some(("tk_rt_df_col_to_arr_i64", 3)),
        "df_col_to_arr_f64" => Some(("tk_rt_df_col_to_arr_f64", 3)),
        "gpu_init" => Some(("tk_rt_gpu_init", 0)),
        "gpu_free" => Some(("tk_rt_gpu_free", 1)),
        "gpu_device_name" => Some(("tk_rt_gpu_device_name", 1)),
        "gpu_backend_name" => Some(("tk_rt_gpu_backend_name", 1)),
        "gpu_is_hardware" => Some(("tk_rt_gpu_is_hardware", 1)),
        "gpu_buf_new" => Some(("tk_rt_gpu_buf_new", 2)),
        "gpu_buf_from_arr_f32" => Some(("tk_rt_gpu_buf_from_arr_f32", 4)),
        "gpu_buf_from_arr_f64" => Some(("tk_rt_gpu_buf_from_arr_f64", 4)),
        "gpu_buf_from_arr_u64" => Some(("tk_rt_gpu_buf_from_arr_u64", 4)),
        "gpu_buf_from_buf" => Some(("tk_rt_gpu_buf_from_buf", 4)),
        "gpu_buf_read_to_arr_f32" => Some(("tk_rt_gpu_buf_read_to_arr_f32", 5)),
        "gpu_buf_read_to_arr_f64" => Some(("tk_rt_gpu_buf_read_to_arr_f64", 5)),
        "gpu_buf_read_to_arr_u64" => Some(("tk_rt_gpu_buf_read_to_arr_u64", 5)),
        "gpu_buf_read_to_buf" => Some(("tk_rt_gpu_buf_read_to_buf", 3)),
        "gpu_buf_free" => Some(("tk_rt_gpu_buf_free", 1)),
        "gpu_matmul_f32" => Some(("tk_rt_gpu_matmul_f32", 7)),
        "gpu_dot_batch_f32" => Some(("tk_rt_gpu_dot_batch_f32", 7)),
        "gpu_axpy_f32" => Some(("tk_rt_gpu_axpy_f32", 5)),
        "gpu_elementwise_f32" => Some(("tk_rt_gpu_elementwise_f32", 6)),
        "gpu_reduce_sum_f32" => Some(("tk_rt_gpu_reduce_sum_f32", 3)),
        "gpu_kernel_wgsl" => Some(("tk_rt_gpu_kernel_wgsl", 3)),
        "gpu_dispatch3" => Some(("tk_rt_gpu_dispatch3", 6)),
        "gpu_kernel_free" => Some(("tk_rt_gpu_kernel_free", 1)),
        "gpu_available" => Some(("tk_rt_gpu_available", 0)),
        "gpu_sync" => Some(("tk_rt_gpu_sync", 1)),
        "gpu_buf_upload" => Some(("tk_rt_gpu_buf_upload", 5)),
        "gpu_buf_download" => Some(("tk_rt_gpu_buf_download", 5)),
        "gpu_gemm_f64" => Some(("tk_rt_gpu_gemm_f64", 9)),
        "gpu_gemm_f32" => Some(("tk_rt_gpu_gemm_f32", 9)),
        "gpu_ewise_f64" => Some(("tk_rt_gpu_ewise_f64", 6)),
        "gpu_reduce_f64" => Some(("tk_rt_gpu_reduce_f64", 5)),
        "gpu_fft_f64" => Some(("tk_rt_gpu_fft_f64", 5)),
        "gpu_radix_sort_u64" => Some(("tk_rt_gpu_radix_sort_u64", 4)),
        "gpu_dispatch" => Some(("tk_rt_gpu_dispatch", 7)),
        "jit_available" => Some(("tk_rt_jit_available", 0)),
        "jit_ctx_new" => Some(("tk_rt_jit_ctx_new", 1)),
        "jit_ctx_free" => Some(("tk_rt_jit_ctx_free", 1)),
        "jit_last_error" => Some(("tk_rt_jit_last_error", 1)),
        "jit_fn_begin" => Some(("tk_rt_jit_fn_begin", 3)),
        "jit_fn_begin_sig" => Some(("tk_rt_jit_fn_begin_sig", 4)),
        "jit_fn_finalize" => Some(("tk_rt_jit_fn_finalize", 1)),
        "jit_fn_addr" => Some(("tk_rt_jit_fn_addr", 2)),
        "jit_fn_code_ptr" => Some(("tk_rt_jit_fn_code_ptr", 2)),
        "jit_block_new" => Some(("tk_rt_jit_block_new", 1)),
        "jit_block_switch" => Some(("tk_rt_jit_block_switch", 2)),
        "jit_block_seal" => Some(("tk_rt_jit_block_seal", 2)),
        "jit_seal_all" => Some(("tk_rt_jit_seal_all", 1)),
        "jit_param" => Some(("tk_rt_jit_param", 2)),
        "jit_var_new" => Some(("tk_rt_jit_var_new", 2)),
        "jit_var_def" => Some(("tk_rt_jit_var_def", 3)),
        "jit_var_use" => Some(("tk_rt_jit_var_use", 2)),
        "jit_iconst" => Some(("tk_rt_jit_iconst", 2)),
        "jit_fconst" => Some(("tk_rt_jit_fconst", 2)),
        "jit_ibinop" => Some(("tk_rt_jit_ibinop", 4)),
        "jit_ibinop_ovf" => Some(("tk_rt_jit_ibinop_ovf", 5)),
        "jit_fbinop" => Some(("tk_rt_jit_fbinop", 4)),
        "jit_funary" => Some(("tk_rt_jit_funary", 3)),
        "jit_icmp" => Some(("tk_rt_jit_icmp", 4)),
        "jit_fcmp" => Some(("tk_rt_jit_fcmp", 4)),
        "jit_cast" => Some(("tk_rt_jit_cast", 3)),
        "jit_select" => Some(("tk_rt_jit_select", 4)),
        "jit_load" => Some(("tk_rt_jit_load", 4)),
        "jit_store" => Some(("tk_rt_jit_store", 5)),
        "jit_jump" => Some(("tk_rt_jit_jump", 2)),
        "jit_brif" => Some(("tk_rt_jit_brif", 4)),
        "jit_call_helper0" => Some(("tk_rt_jit_call_helper0", 3)),
        "jit_call_helper1" => Some(("tk_rt_jit_call_helper1", 4)),
        "jit_call_helper2" => Some(("tk_rt_jit_call_helper2", 5)),
        "jit_call_helper3" => Some(("tk_rt_jit_call_helper3", 6)),
        "jit_call_helper4" => Some(("tk_rt_jit_call_helper4", 7)),
        "jit_call_helper5" => Some(("tk_rt_jit_call_helper5", 8)),
        "jit_call_helper6" => Some(("tk_rt_jit_call_helper6", 9)),
        "jit_call_self0" => Some(("tk_rt_jit_call_self0", 1)),
        "jit_call_self1" => Some(("tk_rt_jit_call_self1", 2)),
        "jit_call_self2" => Some(("tk_rt_jit_call_self2", 3)),
        "jit_call_self3" => Some(("tk_rt_jit_call_self3", 4)),
        "jit_call_self4" => Some(("tk_rt_jit_call_self4", 5)),
        "jit_call_self5" => Some(("tk_rt_jit_call_self5", 6)),
        "jit_call_self6" => Some(("tk_rt_jit_call_self6", 7)),
        "jit_fabs" => Some(("tk_rt_jit_fabs", 2)),
        "jit_call_fn0" => Some(("tk_rt_jit_call_fn0", 2)),
        "jit_call_fn1" => Some(("tk_rt_jit_call_fn1", 3)),
        "jit_call_fn2" => Some(("tk_rt_jit_call_fn2", 4)),
        "jit_call_fn3" => Some(("tk_rt_jit_call_fn3", 5)),
        "jit_call_fn4" => Some(("tk_rt_jit_call_fn4", 6)),
        "jit_call_fn5" => Some(("tk_rt_jit_call_fn5", 7)),
        "jit_call_fn6" => Some(("tk_rt_jit_call_fn6", 8)),
        "jit_ret" => Some(("tk_rt_jit_ret", 2)),
        "jit_ret_void" => Some(("tk_rt_jit_ret_void", 1)),
        "jit_call0" => Some(("tk_rt_jit_call0", 2)),
        "jit_call1" => Some(("tk_rt_jit_call1", 3)),
        "jit_call2" => Some(("tk_rt_jit_call2", 4)),
        "jit_call3" => Some(("tk_rt_jit_call3", 5)),
        "jit_call4" => Some(("tk_rt_jit_call4", 6)),
        "jit_call5" => Some(("tk_rt_jit_call5", 7)),
        "jit_call6" => Some(("tk_rt_jit_call6", 8)),
        "jit_call_f64_1" => Some(("tk_rt_jit_call_f64_1", 3)),
        "jit_call_f64_2" => Some(("tk_rt_jit_call_f64_2", 4)),
        "jit_call_ptr" => Some(("tk_rt_jit_call_ptr", 3)),
        "jit_call_ptr0" => Some(("tk_rt_jit_call_ptr0", 1)),
        "jit_call_ptr1" => Some(("tk_rt_jit_call_ptr1", 2)),
        "jit_call_ptr2" => Some(("tk_rt_jit_call_ptr2", 3)),
        "jit_call_ptr3" => Some(("tk_rt_jit_call_ptr3", 4)),
        "jit_call_ptr4" => Some(("tk_rt_jit_call_ptr4", 5)),
        "jit_call_ptr5" => Some(("tk_rt_jit_call_ptr5", 6)),
        "jit_call_ptr6" => Some(("tk_rt_jit_call_ptr6", 7)),
        "jit_call_ptr_f64_1" => Some(("tk_rt_jit_call_ptr_f64_1", 2)),
        "jit_call_ptr_f64_2" => Some(("tk_rt_jit_call_ptr_f64_2", 3)),
        "lz4_compress_buf" => Some(("tk_rt_lz4_compress_buf", 4)),
        "lz4_decompress_buf" => Some(("tk_rt_lz4_decompress_buf", 4)),
        "buf_from_bytes" => Some(("tk_rt_buf_from_bytes", 1)),
        "bytes_from_buf" => Some(("tk_rt_bytes_from_buf", 3)),
        "sys_open_url" => Some(("tk_rt_sys_open_url", 1)),
        "dl_open" => Some(("tk_rt_dl_open", 1)),
        "dl_sym" => Some(("tk_rt_dl_sym", 2)),
        "dl_close" => Some(("tk_rt_dl_close", 1)),
        "dl_error" => Some(("tk_rt_dl_error", 0)),
        "parquet_read_json" => Some(("tk_rt_parquet_read_json", 2)),
        "http_get_status" => Some(("tk_rt_http_get_status", 1)),
        "http_get_body" => Some(("tk_rt_http_get_body", 1)),
        "cli_arg_count" => Some(("tk_rt_cli_arg_count", 0)),
        "cli_arg" => Some(("tk_rt_cli_arg", 1)),
        "__assert_ne_i64" => Some(("tk_rt_assert_ne_i64", 3)),
        "__assert_gt_i64" => Some(("tk_rt_assert_gt_i64", 3)),
        "__assert_lt_i64" => Some(("tk_rt_assert_lt_i64", 3)),
        "__assert_str_eq" => Some(("tk_rt_assert_str_eq", 3)),
        "__assert_contains" => Some(("tk_rt_assert_contains", 3)),
        "__assert_snapshot" => Some(("tk_rt_assert_snapshot", 3)),
        "test_seed" => Some(("tk_rt_test_seed", 0)),
        "test_tempdir" => Some(("tk_rt_test_tempdir", 0)),
        "test_path_join" => Some(("tk_rt_test_path_join", 2)),
        "test_run_cmd" => Some(("tk_rt_test_run_cmd", 2)),
        "test_run_tek" => Some(("tk_rt_test_run_tek", 2)),
        "test_build_and_exec" => Some(("tk_rt_test_build_and_exec", 2)),
        "test_proc_exit" => Some(("tk_rt_test_proc_exit", 1)),
        "test_proc_stdout" => Some(("tk_rt_test_proc_stdout", 1)),
        "test_proc_stderr" => Some(("tk_rt_test_proc_stderr", 1)),
        "test_http_start" => Some(("tk_rt_test_http_start", 0)),
        "test_http_url" => Some(("tk_rt_test_http_url", 2)),
        "test_http_post_status" => Some(("tk_rt_test_http_post_status", 2)),
        "test_http_post_body" => Some(("tk_rt_test_http_post_body", 2)),
        "test_mock_http" => Some(("tk_rt_test_mock_http", 3)),
        "test_mock_fs" => Some(("tk_rt_test_mock_fs", 2)),
        "test_mock_reset" => Some(("tk_rt_test_mock_reset", 0)),
        "test_fuzz_i64" => Some(("tk_rt_test_fuzz_i64", 2)),
        "test_alloc_count" => Some(("tk_rt_test_alloc_count", 0)),
        "test_budget_reset" => Some(("tk_rt_test_budget_reset", 0)),
        "assert_max_allocs" => Some(("tk_rt_assert_max_allocs", 1)),
        "__effect_push" => Some(("tk_rt_effect_push", 1)),
        "__effect_pop" => Some(("tk_rt_effect_pop", 1)),
        "task_scope_begin" => Some(("tk_rt_task_scope_begin", 0)),
        "task_scope_end" => Some(("tk_rt_task_scope_end", 1)),
        "task_spawn" => Some(("tk_rt_task_spawn", 3)),
        "task_cancel" => Some(("tk_rt_task_cancel", 1)),
        "task_is_cancelled" => Some(("tk_rt_task_is_cancelled", 1)),
        "task_sleep_ms" => Some(("tk_rt_task_sleep_ms", 1)),
        "task_race2" => Some(("tk_rt_task_race2", 4)),
        "task_race2_winner" => Some(("tk_rt_task_race2_winner", 0)),
        "task_virtual_now_ms" => Some(("tk_rt_task_virtual_now_ms", 0)),
        "task_set_deterministic" => Some(("tk_rt_task_set_deterministic", 1)),
        "ui_app_new" => Some(("tk_rt_ui_app_new", 3)),
        "ui_set_theme" => Some(("tk_rt_ui_set_theme", 2)),
        "ui_begin_frame" => Some(("tk_rt_ui_begin_frame", 1)),
        "ui_end_frame" => Some(("tk_rt_ui_end_frame", 1)),
        "ui_col_begin" => Some(("tk_rt_ui_col_begin", 3)),
        "ui_col_end" => Some(("tk_rt_ui_col_end", 1)),
        "ui_row_begin" => Some(("tk_rt_ui_row_begin", 3)),
        "ui_row_end" => Some(("tk_rt_ui_row_end", 1)),
        "ui_card_begin" => Some(("tk_rt_ui_card_begin", 3)),
        "ui_card_end" => Some(("tk_rt_ui_card_end", 1)),
        "ui_heading" => Some(("tk_rt_ui_heading", 2)),
        "ui_label" => Some(("tk_rt_ui_label", 2)),
        "ui_badge" => Some(("tk_rt_ui_badge", 3)),
        "ui_button" => Some(("tk_rt_ui_button", 4)),
        "ui_switch" => Some(("tk_rt_ui_switch", 4)),
        "ui_progress" => Some(("tk_rt_ui_progress", 3)),
        "ui_slider" => Some(("tk_rt_ui_slider", 5)),
        "ui_slider_value" => Some(("tk_rt_ui_slider_value", 2)),
        "ui_split_begin" => Some(("tk_rt_ui_split_begin", 3)),
        "ui_split_end" => Some(("tk_rt_ui_split_end", 1)),
        "ui_tabs" => Some(("tk_rt_ui_tabs", 4)),
        "ui_tab_active" => Some(("tk_rt_ui_tab_active", 2)),
        "ui_checkbox" => Some(("tk_rt_ui_checkbox", 4)),
        "ui_radio" => Some(("tk_rt_ui_radio", 4)),
        "ui_kpi" => Some(("tk_rt_ui_kpi", 4)),
        "ui_sparkline" => Some(("tk_rt_ui_sparkline", 4)),
        "ui_table_begin" => Some(("tk_rt_ui_table_begin", 3)),
        "ui_table_row" => Some(("tk_rt_ui_table_row", 4)),
        "ui_table_end" => Some(("tk_rt_ui_table_end", 1)),
        "ui_toast" => Some(("tk_rt_ui_toast", 3)),
        "ui_hover_at" => Some(("tk_rt_ui_hover_at", 3)),
        "ui_hovered_id" => Some(("tk_rt_ui_hovered_id", 1)),
        "ui_last_key" => Some(("tk_rt_ui_last_key", 1)),
        "ui_resize" => Some(("tk_rt_ui_resize", 3)),
        "ui_width" => Some(("tk_rt_ui_width", 1)),
        "ui_height" => Some(("tk_rt_ui_height", 1)),
        "ui_input" => Some(("tk_rt_ui_input", 4)),
        "ui_scroll_begin" => Some(("tk_rt_ui_scroll_begin", 4)),
        "ui_scroll_end" => Some(("tk_rt_ui_scroll_end", 1)),
        "ui_scroll_by" => Some(("tk_rt_ui_scroll_by", 3)),
        "ui_focus_id" => Some(("tk_rt_ui_focus_id", 2)),
        "ui_focused_id" => Some(("tk_rt_ui_focused_id", 1)),
        "ui_type_text" => Some(("tk_rt_ui_type_text", 2)),
        "ui_backspace" => Some(("tk_rt_ui_backspace", 1)),
        "ui_input_value" => Some(("tk_rt_ui_input_value", 2)),
        "dom_set_text" => Some(("tk_rt_dom_set_text", 2)),
        "dom_get_text" => Some(("tk_rt_dom_get_text", 1)),
        "dom_set_html" => Some(("tk_rt_dom_set_html", 2)),
        "dom_get_html" => Some(("tk_rt_dom_get_html", 1)),
        "dom_set_attr" => Some(("tk_rt_dom_set_attr", 3)),
        "dom_set_value" => Some(("tk_rt_dom_set_value", 2)),
        "dom_value" => Some(("tk_rt_dom_value", 1)),
        "dom_add_class" => Some(("tk_rt_dom_add_class", 2)),
        "dom_remove_class" => Some(("tk_rt_dom_remove_class", 2)),
        "dom_on" => Some(("tk_rt_dom_on", 3)),
        "dom_fetch" => Some(("tk_rt_dom_fetch", 2)),
        "dom_post" => Some(("tk_rt_dom_post", 3)),
        "dom_focus" => Some(("tk_rt_dom_focus", 1)),
        "dom_log" => Some(("tk_rt_dom_log", 1)),
        "dom_state_get" => Some(("tk_rt_dom_state_get", 1)),
        "dom_state_set" => Some(("tk_rt_dom_state_set", 2)),
        "dom_str_get" => Some(("tk_rt_dom_str_get", 1)),
        "dom_str_set" => Some(("tk_rt_dom_str_set", 2)),
        "dom_boot_js" => Some(("tk_rt_dom_boot_js", 1)),
        "dom_ui_css" => Some(("tk_rt_dom_ui_css", 0)),
        "dom_brand_svg" => Some(("tk_rt_dom_brand_svg", 0)),
        "dom_reset" => Some(("tk_rt_dom_reset", 0)),
        "dom_escape_html" => Some(("tk_rt_dom_escape_html", 1)),
        "dom_url_encode" => Some(("tk_rt_dom_url_encode", 1)),
        "dom_http_status" => Some(("tk_rt_dom_http_status", 0)),
        "dom_is_online" => Some(("tk_rt_dom_is_online", 0)),
        "dom_storage_get" => Some(("tk_rt_dom_storage_get", 1)),
        "dom_storage_set" => Some(("tk_rt_dom_storage_set", 2)),
        "dom_queue_sync" => Some(("tk_rt_dom_queue_sync", 3)),
        "dom_sync_pending" => Some(("tk_rt_dom_sync_pending", 0)),
        "dom_sync_now" => Some(("tk_rt_dom_sync_now", 0)),
        "dom_set_online" => Some(("tk_rt_dom_set_online", 1)),
        "dom_set_http_status" => Some(("tk_rt_dom_set_http_status", 1)),
        "dom_set_class" => Some(("tk_rt_dom_set_class", 3)),
        "dom_set_visible" => Some(("tk_rt_dom_set_visible", 2)),
        "dom_on_delegate" => Some(("tk_rt_dom_on_delegate", 3)),
        "dom_event_action" => Some(("tk_rt_dom_event_action", 0)),
        "dom_event_id" => Some(("tk_rt_dom_event_id", 0)),
        "dom_set_event" => Some(("tk_rt_dom_set_event", 2)),
        "dom_route" => Some(("tk_rt_dom_route", 0)),
        "dom_navigate" => Some(("tk_rt_dom_navigate", 1)),
        "dom_store_put" => Some(("tk_rt_dom_store_put", 3)),
        "dom_store_get" => Some(("tk_rt_dom_store_get", 2)),
        "dom_store_del" => Some(("tk_rt_dom_store_del", 2)),
        "dom_store_len" => Some(("tk_rt_dom_store_len", 1)),
        "dom_store_id_at" => Some(("tk_rt_dom_store_id_at", 2)),
        "dom_store_clear" => Some(("tk_rt_dom_store_clear", 1)),
        "dom_store_load_json" => Some(("tk_rt_dom_store_load_json", 2)),
        "dom_store_sort" => Some(("tk_rt_dom_store_sort", 3)),
        "dom_store_filter" => Some(("tk_rt_dom_store_filter", 3)),
        "dom_store_view_id_at" => Some(("tk_rt_dom_store_view_id_at", 2)),
        "dom_store_field" => Some(("tk_rt_dom_store_field", 3)),
        "dom_copy_text" => Some(("tk_rt_dom_copy_text", 1)),
        "dom_now_us" => Some(("tk_rt_dom_now_us", 0)),
        "dom_sse_open" => Some(("tk_rt_dom_sse_open", 2)),
        "dom_sse_close" => Some(("tk_rt_dom_sse_close", 0)),
        "dom_webauthn_supported" => Some(("tk_rt_dom_webauthn_supported", 0)),
        "dom_webauthn_create" => Some(("tk_rt_dom_webauthn_create", 2)),
        "dom_webauthn_get" => Some(("tk_rt_dom_webauthn_get", 2)),
        "dom_set_timeout" => Some(("tk_rt_dom_set_timeout", 2)),
        "dom_set_interval" => Some(("tk_rt_dom_set_interval", 2)),
        "dom_clear_timer" => Some(("tk_rt_dom_clear_timer", 1)),
        "dom_checked" => Some(("tk_rt_dom_checked", 1)),
        "dom_set_checked" => Some(("tk_rt_dom_set_checked", 2)),
        "dom_event_key" => Some(("tk_rt_dom_event_key", 0)),
        "dom_popover_open" => Some(("tk_rt_dom_popover_open", 3)),
        "dom_popover_close" => Some(("tk_rt_dom_popover_close", 0)),
        "dom_file_bind" => Some(("tk_rt_dom_file_bind", 2)),
        "dom_upload" => Some(("tk_rt_dom_upload", 3)),
        "dom_download_text" => Some(("tk_rt_dom_download_text", 3)),
        "dom_dnd_bind" => Some(("tk_rt_dom_dnd_bind", 2)),
        "dom_json_get" => Some(("tk_rt_dom_json_get", 2)),
        "dom_toast" => Some(("tk_rt_dom_toast", 3)),
        "dom_toast_pos" => Some(("tk_rt_dom_toast_pos", 1)),
        "dom_last_toast" => Some(("tk_rt_dom_last_toast", 0)),
        "dom_confirm" => Some(("tk_rt_dom_confirm", 4)),
        "dom_html_begin" => Some(("tk_rt_dom_html_begin", 0)),
        "dom_html_push" => Some(("tk_rt_dom_html_push", 1)),
        "dom_html_push_esc" => Some(("tk_rt_dom_html_push_esc", 1)),
        "dom_html_commit" => Some(("tk_rt_dom_html_commit", 1)),
        "dom_html_patch" => Some(("tk_rt_dom_html_patch", 1)),
        "dom_patch_html" => Some(("tk_rt_dom_patch_html", 2)),
        "dom_append_text" => Some(("tk_rt_dom_append_text", 2)),
        "dom_scroll_bottom" => Some(("tk_rt_dom_scroll_bottom", 2)),
        "dom_is_near_bottom" => Some(("tk_rt_dom_is_near_bottom", 1)),
        "dom_post_stream" => Some(("tk_rt_dom_post_stream", 5)),
        "dom_stream_abort" => Some(("tk_rt_dom_stream_abort", 0)),
        "dom_request_frame" => Some(("tk_rt_dom_request_frame", 1)),
        "dom_set_theme" => Some(("tk_rt_dom_set_theme", 1)),
        "dom_get_theme" => Some(("tk_rt_dom_get_theme", 0)),
        "ui_divider" => Some(("tk_rt_ui_divider", 1)),
        "ui_spacer" => Some(("tk_rt_ui_spacer", 2)),
        "ui_click_at" => Some(("tk_rt_ui_click_at", 3)),
        "ui_click_id" => Some(("tk_rt_ui_click_id", 2)),
        "ui_widget_bounds_x" => Some(("tk_rt_ui_widget_bounds_x", 2)),
        "ui_widget_bounds_y" => Some(("tk_rt_ui_widget_bounds_y", 2)),
        "ui_last_event_kind" => Some(("tk_rt_ui_last_event_kind", 1)),
        "ui_last_event_id" => Some(("tk_rt_ui_last_event_id", 1)),
        "ui_widget_count" => Some(("tk_rt_ui_widget_count", 1)),
        "ui_pixel_at" => Some(("tk_rt_ui_pixel_at", 3)),
        "ui_encode_png" => Some(("tk_rt_ui_encode_png", 1)),
        "ui_save_png" => Some(("tk_rt_ui_save_png", 2)),
        "ui_export_svg" => Some(("tk_rt_ui_export_svg", 1)),
        "ui_window_open" => Some(("tk_rt_ui_window_open", 1)),
        "ui_window_present" => Some(("tk_rt_ui_window_present", 1)),
        "ui_window_poll_event" => Some(("tk_rt_ui_window_poll_event", 2)),
        "ui_window_close" => Some(("tk_rt_ui_window_close", 1)),
        "ui_app_free" => Some(("tk_rt_ui_app_free", 1)),
        "img_new" => Some(("tk_rt_img_new", 2)),
        "img_width" => Some(("tk_rt_img_width", 1)),
        "img_height" => Some(("tk_rt_img_height", 1)),
        "img_fill" => Some(("tk_rt_img_fill", 2)),
        "img_set_pixel" => Some(("tk_rt_img_set_pixel", 4)),
        "img_get_pixel" => Some(("tk_rt_img_get_pixel", 3)),
        "img_fill_rect" => Some(("tk_rt_img_fill_rect", 6)),
        "img_fill_circle" => Some(("tk_rt_img_fill_circle", 5)),
        "img_draw_line" => Some(("tk_rt_img_draw_line", 6)),
        "img_resize" => Some(("tk_rt_img_resize", 3)),
        "img_encode_png" => Some(("tk_rt_img_encode_png", 1)),
        "img_decode_png" => Some(("tk_rt_img_decode_png", 1)),
        "img_save_png" => Some(("tk_rt_img_save_png", 2)),
        "img_load_png" => Some(("tk_rt_img_load_png", 1)),
        "img_encode_bmp" => Some(("tk_rt_img_encode_bmp", 1)),
        "img_encode_ppm" => Some(("tk_rt_img_encode_ppm", 1)),
        "img_free" => Some(("tk_rt_img_free", 1)),
        "audio_new" => Some(("tk_rt_audio_new", 2)),
        "audio_len" => Some(("tk_rt_audio_len", 1)),
        "audio_sample_rate" => Some(("tk_rt_audio_sample_rate", 1)),
        "audio_gen_sine" => Some(("tk_rt_audio_gen_sine", 4)),
        "audio_gen_square" => Some(("tk_rt_audio_gen_square", 4)),
        "audio_mix" => Some(("tk_rt_audio_mix", 3)),
        "audio_apply_adsr" => Some(("tk_rt_audio_apply_adsr", 5)),
        "audio_peak" => Some(("tk_rt_audio_peak", 1)),
        "audio_encode_wav" => Some(("tk_rt_audio_encode_wav", 1)),
        "audio_decode_wav" => Some(("tk_rt_audio_decode_wav", 1)),
        "audio_save_wav" => Some(("tk_rt_audio_save_wav", 2)),
        "audio_load_wav" => Some(("tk_rt_audio_load_wav", 1)),
        "audio_free" => Some(("tk_rt_audio_free", 1)),
        "svg_new" => Some(("tk_rt_svg_new", 2)),
        "svg_rect" => Some(("tk_rt_svg_rect", 7)),
        "svg_circle" => Some(("tk_rt_svg_circle", 5)),
        "svg_line" => Some(("tk_rt_svg_line", 7)),
        "svg_text" => Some(("tk_rt_svg_text", 6)),
        "svg_to_str" => Some(("tk_rt_svg_to_str", 1)),
        "svg_free" => Some(("tk_rt_svg_free", 1)),
        "yaml_to_json" => Some(("tk_rt_yaml_to_json", 1)),
        "json_to_yaml" => Some(("tk_rt_json_to_yaml", 1)),
        "yaml_get" => Some(("tk_rt_yaml_get", 2)),
        "cbor_encode_json" => Some(("tk_rt_cbor_encode_json", 1)),
        "cbor_decode_json" => Some(("tk_rt_cbor_decode_json", 1)),
        "msgpack_encode_json" => Some(("tk_rt_msgpack_encode_json", 1)),
        "msgpack_decode_json" => Some(("tk_rt_msgpack_decode_json", 1)),
        "md_to_html" => Some(("tk_rt_md_to_html", 1)),
        "lz4_compress" => Some(("tk_rt_lz4_compress", 1)),
        "lz4_decompress" => Some(("tk_rt_lz4_decompress", 1)),
        "zip_new" => Some(("tk_rt_zip_new", 0)),
        "zip_add_str" => Some(("tk_rt_zip_add_str", 3)),
        "zip_add_bytes" => Some(("tk_rt_zip_add_bytes", 3)),
        "zip_finish" => Some(("tk_rt_zip_finish", 1)),
        "zip_list_json" => Some(("tk_rt_zip_list_json", 1)),
        "zip_read_bytes" => Some(("tk_rt_zip_read_bytes", 2)),
        "zip_read_str" => Some(("tk_rt_zip_read_str", 2)),
        "git_is_repo" => Some(("tk_rt_git_is_repo", 1)),
        "git_head_branch" => Some(("tk_rt_git_head_branch", 1)),
        "git_head_commit" => Some(("tk_rt_git_head_commit", 1)),
        "git_blob_hash" => Some(("tk_rt_git_blob_hash", 1)),
        "__cov_hit" => Some(("tk_rt_cov_hit", 1)),
        "__frame_push" => Some(("tk_rt_frame_push", 2)),
        "__frame_pop" => Some(("tk_rt_frame_pop", 0)),
        "bytes_new" => Some(("tk_rt_bytes_new", 0)),
        "bytes_from_str" => Some(("tk_rt_bytes_from_str", 1)),
        "bytes_to_str" => Some(("tk_rt_bytes_to_str", 1)),
        "bytes_len" => Some(("tk_rt_bytes_len", 1)),
        "bytes_push_u8" => Some(("tk_rt_bytes_push_u8", 2)),
        "bytes_push_u16_le" => Some(("tk_rt_bytes_push_u16_le", 2)),
        "bytes_push_u16_be" => Some(("tk_rt_bytes_push_u16_be", 2)),
        "bytes_push_u32_le" => Some(("tk_rt_bytes_push_u32_le", 2)),
        "bytes_push_u32_be" => Some(("tk_rt_bytes_push_u32_be", 2)),
        "bytes_push_u64_le" => Some(("tk_rt_bytes_push_u64_le", 2)),
        "bytes_push_u64_be" => Some(("tk_rt_bytes_push_u64_be", 2)),
        "bytes_push_bytes" => Some(("tk_rt_bytes_push_bytes", 2)),
        "bytes_get_u8" => Some(("tk_rt_bytes_get_u8", 2)),
        "bytes_set_u8" => Some(("tk_rt_bytes_set_u8", 3)),
        "bytes_read_u16_le" => Some(("tk_rt_bytes_read_u16_le", 2)),
        "bytes_read_u16_be" => Some(("tk_rt_bytes_read_u16_be", 2)),
        "bytes_read_u32_le" => Some(("tk_rt_bytes_read_u32_le", 2)),
        "bytes_read_u32_be" => Some(("tk_rt_bytes_read_u32_be", 2)),
        "bytes_read_u64_le" => Some(("tk_rt_bytes_read_u64_le", 2)),
        "bytes_read_u64_be" => Some(("tk_rt_bytes_read_u64_be", 2)),
        "bytes_slice" => Some(("tk_rt_bytes_slice", 3)),
        "bytes_eq" => Some(("tk_rt_bytes_eq", 2)),
        "bytes_free" => Some(("tk_rt_bytes_free", 1)),
        "base64_encode" => Some(("tk_rt_base64_encode", 1)),
        "base64_decode" => Some(("tk_rt_base64_decode", 1)),
        "base64_encode_buf" => Some(("tk_rt_base64_encode_buf", 3)),
        "base64_decode_to_buf" => Some(("tk_rt_base64_decode_to_buf", 2)),
        "crypto_sha1_buf" => Some(("tk_rt_crypto_sha1_buf", 1)),
        "fd_open" => Some(("tk_rt_fd_open", 3)),
        "fd_read" => Some(("tk_rt_fd_read", 2)),
        "fd_read_exact" => Some(("tk_rt_fd_read_exact", 2)),
        "fd_write" => Some(("tk_rt_fd_write", 2)),
        "fd_write_all" => Some(("tk_rt_fd_write_all", 2)),
        "fd_pread" => Some(("tk_rt_fd_pread", 3)),
        "fd_pwrite" => Some(("tk_rt_fd_pwrite", 3)),
        "fd_close" => Some(("tk_rt_fd_close", 1)),
        "fd_set_nonblocking" => Some(("tk_rt_fd_set_nonblocking", 2)),
        "fd_socketpair" => Some(("tk_rt_fd_socketpair", 0)),
        "fd_pair_left" => Some(("tk_rt_fd_pair_left", 1)),
        "fd_pair_right" => Some(("tk_rt_fd_pair_right", 1)),
        "sys_last_errno" => Some(("tk_rt_sys_last_errno", 0)),
        "proc_spawn" => Some(("tk_rt_proc_spawn", 4)),
        "proc_stdin_fd" => Some(("tk_rt_proc_stdin_fd", 1)),
        "proc_stdout_fd" => Some(("tk_rt_proc_stdout_fd", 1)),
        "proc_stderr_fd" => Some(("tk_rt_proc_stderr_fd", 1)),
        "proc_close_stdin" => Some(("tk_rt_proc_close_stdin", 1)),
        "proc_pid" => Some(("tk_rt_proc_pid", 1)),
        "proc_try_wait" => Some(("tk_rt_proc_try_wait", 1)),
        "proc_kill" => Some(("tk_rt_proc_kill", 2)),
        "pty_spawn" => Some(("tk_rt_pty_spawn", 5)),
        "pty_spawn_env" => Some(("tk_rt_pty_spawn_env", 6)),
        "pty_master_fd" => Some(("tk_rt_pty_master_fd", 1)),
        "pty_resize" => Some(("tk_rt_pty_resize", 3)),
        "pty_try_wait" => Some(("tk_rt_pty_try_wait", 1)),
        "pty_wait" => Some(("tk_rt_pty_wait", 1)),
        "pty_kill" => Some(("tk_rt_pty_kill", 2)),
        "tty_enter_raw" => Some(("tk_rt_tty_enter_raw", 1)),
        "tty_restore" => Some(("tk_rt_tty_restore", 1)),
        "sys_resolve_beneath_path" => Some(("tk_rt_sys_resolve_beneath_path", 2)),
        "fs_lstat_mode" => Some(("tk_rt_fs_lstat_mode", 1)),
        "fs_lstat_size" => Some(("tk_rt_fs_lstat_size", 1)),
        "fs_lstat_mtime" => Some(("tk_rt_fs_lstat_mtime", 1)),
        "fs_lstat_atime" => Some(("tk_rt_fs_lstat_atime", 1)),
        "fs_lstat_ctime" => Some(("tk_rt_fs_lstat_ctime", 1)),
        "fs_lstat_ino" => Some(("tk_rt_fs_lstat_ino", 1)),
        "fs_lstat_nlink" => Some(("tk_rt_fs_lstat_nlink", 1)),
        "fs_lstat_uid" => Some(("tk_rt_fs_lstat_uid", 1)),
        "fs_lstat_gid" => Some(("tk_rt_fs_lstat_gid", 1)),
        "fs_truncate" => Some(("tk_rt_fs_truncate", 2)),
        "fs_utimes" => Some(("tk_rt_fs_utimes", 3)),
        "fs_link" => Some(("tk_rt_fs_link", 2)),
        "fs_fsync" => Some(("tk_rt_fs_fsync", 1)),
        "fs_chdir" => Some(("tk_rt_fs_chdir", 1)),
        "fs_statfs_json" => Some(("tk_rt_fs_statfs_json", 1)),
        "sys_unshare" => Some(("tk_rt_sys_unshare", 1)),
        "sys_write_id_maps" => Some(("tk_rt_sys_write_id_maps", 2)),
        "sys_mount" => Some(("tk_rt_sys_mount", 5)),
        "sys_umount" => Some(("tk_rt_sys_umount", 2)),
        "sys_fuse_mount" => Some(("tk_rt_sys_fuse_mount", 2)),
        "sys_tun_open" => Some(("tk_rt_sys_tun_open", 1)),
        "sys_net_if_up" => Some(("tk_rt_sys_net_if_up", 4)),
        "sys_net_route_default" => Some(("tk_rt_sys_net_route_default", 2)),
        "sys_getpid" => Some(("tk_rt_sys_getpid", 0)),
        "sys_getuid" => Some(("tk_rt_sys_getuid", 0)),
        "sys_resolve_beneath" => Some(("tk_rt_sys_resolve_beneath", 2)),
        "sys_userns_available" => Some(("tk_rt_sys_userns_available", 0)),
        "sys_tun_available" => Some(("tk_rt_sys_tun_available", 0)),
        "sys_mount_9p_cmd" => Some(("tk_rt_sys_mount_9p_cmd", 3)),
        "sys_pty_exec" => Some(("tk_rt_sys_pty_exec", 4)),
        "chan_new" => Some(("tk_rt_chan_new", 1)),
        "chan_send" => Some(("tk_rt_chan_send", 2)),
        "chan_try_send" => Some(("tk_rt_chan_try_send", 2)),
        "chan_recv" => Some(("tk_rt_chan_recv", 1)),
        "chan_try_recv" => Some(("tk_rt_chan_try_recv", 1)),
        "chan_select2" => Some(("tk_rt_chan_select2", 2)),
        "chan_len" => Some(("tk_rt_chan_len", 1)),
        "chan_close" => Some(("tk_rt_chan_close", 1)),
        "mux_new" => Some(("tk_rt_mux_new", 0)),
        "mux_open" => Some(("tk_rt_mux_open", 3)),
        "mux_send_bytes" => Some(("tk_rt_mux_send_bytes", 3)),
        "mux_recv_bytes" => Some(("tk_rt_mux_recv_bytes", 2)),
        "mux_send_control" => Some(("tk_rt_mux_send_control", 4)),
        "mux_poll_control" => Some(("tk_rt_mux_poll_control", 1)),
        "mux_credit" => Some(("tk_rt_mux_credit", 2)),
        "mux_replenish" => Some(("tk_rt_mux_replenish", 3)),
        "mux_close_stream" => Some(("tk_rt_mux_close_stream", 2)),
        "ninep_l_serve_local" => Some(("tk_rt_ninep_l_serve_local", 1)),
        "ninep_l_serve_nix_closure" => Some(("tk_rt_ninep_l_serve_nix_closure", 2)),
        "ninep_l_port" => Some(("tk_rt_ninep_l_port", 1)),
        "ninep_l_read_str" => Some(("tk_rt_ninep_l_read_str", 2)),
        "ninep_l_stat_size" => Some(("tk_rt_ninep_l_stat_size", 2)),
        "ninep_l_readdir_count" => Some(("tk_rt_ninep_l_readdir_count", 2)),
        "ninep_l_stop" => Some(("tk_rt_ninep_l_stop", 1)),
        "l3_build_udp" => Some(("tk_rt_l3_build_udp", 3)),
        "l3_verify_ipv4" => Some(("tk_rt_l3_verify_ipv4", 1)),
        "l3_udp_dst_port" => Some(("tk_rt_l3_udp_dst_port", 1)),
        "l3_udp_payload_str" => Some(("tk_rt_l3_udp_payload_str", 1)),
        "l3_udp_echo_roundtrip" => Some(("tk_rt_l3_udp_echo_roundtrip", 1)),
        "ws_encode_text" => Some(("tk_rt_ws_encode_text", 1)),
        "ws_decode_text" => Some(("tk_rt_ws_decode_text", 1)),
        "k8s_ephemeral_patch" => Some(("tk_rt_k8s_ephemeral_patch", 3)),
        "str_from_bool" => Some(("tk_rt_str_from_bool", 1)),
        "str_trim" => Some(("tk_rt_str_trim", 1)),
        "str_starts_with" => Some(("tk_rt_str_starts_with", 2)),
        "str_ends_with" => Some(("tk_rt_str_ends_with", 2)),
        "str_split_count" => Some(("tk_rt_str_split_count", 2)),
        "str_split_get" => Some(("tk_rt_str_split_get", 3)),
        "str_to_i64" => Some(("tk_rt_str_to_i64", 2)),
        "str_to_f64_bits" => Some(("tk_rt_str_to_f64_bits", 2)),
        "str_replace" => Some(("tk_rt_str_replace", 3)),
        "eprint_str" => Some(("tk_rt_eprint_str", 1)),
        "env_get" => Some(("tk_rt_env_get", 1)),
        "env_has" => Some(("tk_rt_env_has", 1)),
        "cwd_str" => Some(("tk_rt_cwd_str", 0)),
        "stdin_read_line" => Some(("tk_rt_stdin_read_line", 0)),
        "fs_remove" => Some(("tk_rt_fs_remove", 1)),
        "fs_mkdir_all" => Some(("tk_rt_fs_mkdir_all", 1)),
        "sqlite_query_str" => Some(("tk_rt_sqlite_query_str", 2)),
        "sqlite_query_rows_str" => Some(("tk_rt_sqlite_query_rows_str", 2)),
        "sqlite_query_json" => Some(("tk_rt_sqlite_query_json", 2)),
        "sqlite_prepare" => Some(("tk_rt_sqlite_prepare", 2)),
        "sqlite_bind_i64" => Some(("tk_rt_sqlite_bind_i64", 3)),
        "sqlite_bind_f64_bits" => Some(("tk_rt_sqlite_bind_f64_bits", 3)),
        "sqlite_bind_str" => Some(("tk_rt_sqlite_bind_str", 3)),
        "sqlite_bind_buf" => Some(("tk_rt_sqlite_bind_buf", 5)),
        "sqlite_col_to_buf" => Some(("tk_rt_sqlite_col_to_buf", 3)),
        "sqlite_bind_null" => Some(("tk_rt_sqlite_bind_null", 2)),
        "sqlite_step" => Some(("tk_rt_sqlite_step", 1)),
        "sqlite_col_count" => Some(("tk_rt_sqlite_col_count", 1)),
        "sqlite_col_type" => Some(("tk_rt_sqlite_col_type", 2)),
        "sqlite_col_i64" => Some(("tk_rt_sqlite_col_i64", 2)),
        "sqlite_col_f64_bits" => Some(("tk_rt_sqlite_col_f64_bits", 2)),
        "sqlite_col_str" => Some(("tk_rt_sqlite_col_str", 2)),
        "sqlite_reset" => Some(("tk_rt_sqlite_reset", 1)),
        "sqlite_finalize" => Some(("tk_rt_sqlite_finalize", 1)),
        "sqlite_stmt_query_json" => Some(("tk_rt_sqlite_stmt_query_json", 1)),
        "sys_install_signals" => Some(("tk_rt_sys_install_signals", 0)),
        "sys_poll_signal" => Some(("tk_rt_sys_poll_signal", 0)),
        "sys_tty_cols" => Some(("tk_rt_sys_tty_cols", 0)),
        "sys_tty_rows" => Some(("tk_rt_sys_tty_rows", 0)),
        "sys_poll_fd" => Some(("tk_rt_sys_poll_fd", 2)),
        "proc_exec_stdout" => Some(("tk_rt_proc_exec_stdout", 2)),
        "proc_exec_code" => Some(("tk_rt_proc_exec_code", 2)),
        "proc_spawn_pipe" => Some(("tk_rt_proc_spawn_pipe", 2)),
        "proc_write_line" => Some(("tk_rt_proc_write_line", 2)),
        "proc_read_line" => Some(("tk_rt_proc_read_line", 1)),
        "proc_wait" => Some(("tk_rt_proc_wait", 1)),
        "sys_nix_closure" => Some(("tk_rt_sys_nix_closure", 1)),
        "sys_write_resolv_conf" => Some(("tk_rt_sys_write_resolv_conf", 2)),
        "mux_serve_tcp" => Some(("tk_rt_mux_serve_tcp", 1)),
        "mux_tcp_port" => Some(("tk_rt_mux_tcp_port", 1)),
        "mux_tcp_roundtrip" => Some(("tk_rt_mux_tcp_roundtrip", 4)),
        "mux_tcp_stop" => Some(("tk_rt_mux_tcp_stop", 1)),
        "sys_mount_tier" => Some(("tk_rt_sys_mount_tier", 0)),
        "sys_mount_9p_direct" => Some(("tk_rt_sys_mount_9p_direct", 3)),
        "sys_materialize_closure" => Some(("tk_rt_sys_materialize_closure", 3)),
        "mux_serve_stdio" => Some(("tk_rt_mux_serve_stdio", 0)),
        "mux_stdio_roundtrip" => Some(("tk_rt_mux_stdio_roundtrip", 4)),
        "l3_tcp_echo_roundtrip" => Some(("tk_rt_l3_tcp_echo_roundtrip", 1)),
        "k8s_kubeconfig_server" => Some(("tk_rt_k8s_kubeconfig_server", 1)),
        "cli_new" => Some(("tk_rt_cli_new", 3)),
        "cli_subcmd" => Some(("tk_rt_cli_subcmd", 3)),
        "cli_opt" => Some(("tk_rt_cli_opt", 5)),
        "cli_int_opt" => Some(("tk_rt_cli_int_opt", 5)),
        "cli_path_opt" => Some(("tk_rt_cli_path_opt", 5)),
        "cli_flag" => Some(("tk_rt_cli_flag", 4)),
        "cli_count_flag" => Some(("tk_rt_cli_count_flag", 4)),
        "cli_pos" => Some(("tk_rt_cli_pos", 4)),
        "cli_pos_multi" => Some(("tk_rt_cli_pos_multi", 4)),
        "cli_env" => Some(("tk_rt_cli_env", 3)),
        "cli_choices" => Some(("tk_rt_cli_choices", 3)),
        "cli_required" => Some(("tk_rt_cli_required", 2)),
        "cli_multi" => Some(("tk_rt_cli_multi", 2)),
        "cli_allow_passthrough" => Some(("tk_rt_cli_allow_passthrough", 2)),
        "cli_parse" => Some(("tk_rt_cli_parse", 1)),
        "cli_parse_or_exit" => Some(("tk_rt_cli_parse_or_exit", 1)),
        "cli_parse_argv" => Some(("tk_rt_cli_parse_argv", 2)),
        "cli_handled" => Some(("tk_rt_cli_handled", 1)),
        "cli_exit_code" => Some(("tk_rt_cli_exit_code", 1)),
        "cli_subcommand" => Some(("tk_rt_cli_subcommand", 1)),
        "cli_get" => Some(("tk_rt_cli_get", 2)),
        "cli_get_int" => Some(("tk_rt_cli_get_int", 2)),
        "cli_has" => Some(("tk_rt_cli_has", 2)),
        "cli_count" => Some(("tk_rt_cli_count", 2)),
        "cli_passthrough_cmd" => Some(("tk_rt_cli_passthrough_cmd", 1)),
        "cli_passthrough_args" => Some(("tk_rt_cli_passthrough_args", 1)),
        "cli_passthrough_count" => Some(("tk_rt_cli_passthrough_count", 1)),
        "cli_passthrough_get" => Some(("tk_rt_cli_passthrough_get", 2)),
        "cli_output" => Some(("tk_rt_cli_output", 1)),
        "http_listen" => Some(("tk_rt_http_listen", 2)),
        "http_port" => Some(("tk_rt_http_port", 1)),
        "http_accept" => Some(("tk_rt_http_accept", 1)),
        "http_req_method" => Some(("tk_rt_http_req_method", 1)),
        "http_req_uri" => Some(("tk_rt_http_req_uri", 1)),
        "http_req_headers_json" => Some(("tk_rt_http_req_headers_json", 1)),
        "http_req_body" => Some(("tk_rt_http_req_body", 1)),
        "http_respond" => Some(("tk_rt_http_respond", 5)),
        "http_close" => Some(("tk_rt_http_close", 1)),
        "http_fetch_body" => Some(("tk_rt_http_fetch_body", 1)),
        "http_client_request" => Some(("tk_rt_http_client_request", 4)),
        "http_client_post" => Some(("tk_rt_http_client_post", 3)),
        "http_client_fetch" => Some(("tk_rt_http_client_fetch", 4)),
        "http_client_fetch_buf" => Some(("tk_rt_http_client_fetch_buf", 6)),
        "http_resp_status" => Some(("tk_rt_http_resp_status", 1)),
        "http_resp_headers_json" => Some(("tk_rt_http_resp_headers_json", 1)),
        "http_resp_header" => Some(("tk_rt_http_resp_header", 2)),
        "http_resp_body" => Some(("tk_rt_http_resp_body", 1)),
        "http_resp_free" => Some(("tk_rt_http_resp_free", 1)),
        "http_stream_open" => Some(("tk_rt_http_stream_open", 5)),
        "http_stream_status" => Some(("tk_rt_http_stream_status", 1)),
        "http_stream_eof" => Some(("tk_rt_http_stream_eof", 1)),
        "http_stream_read_sse" => Some(("tk_rt_http_stream_read_sse", 1)),
        "http_stream_close" => Some(("tk_rt_http_stream_close", 1)),
        "web_route_id" | "web_router_route_id" => Some(("tk_rt_web_route_id", 4)),
        "web_match_id" | "web_router_match_id" => Some(("tk_rt_web_match_id", 3)),
        "web_router_add_id" => Some(("tk_rt_web_router_add_id", 4)),
        "web_router_match_buf" => Some(("tk_rt_web_router_match_buf", 6)),
        "tektite_build_project" => Some(("tk_rt_tektite_build_project", 4)),
        "web_params_json" => Some(("tk_rt_web_params_json", 0)),
        "regex_compile" => Some(("tk_rt_regex_compile", 1)),
        "regex_is_match" => Some(("tk_rt_regex_is_match", 2)),
        "regex_is_match_buf" => Some(("tk_rt_regex_is_match_buf", 4)),
        "regex_find" => Some(("tk_rt_regex_find", 2)),
        "regex_find_bounds" => Some(("tk_rt_regex_find_bounds", 3)),
        "regex_find_bounds_buf" => Some(("tk_rt_regex_find_bounds_buf", 5)),
        "regex_find_bounds_anchored_buf" => Some(("tk_rt_regex_find_bounds_anchored_buf", 5)),
        "regex_find_all_bounds_buf" => Some(("tk_rt_regex_find_all_bounds_buf", 5)),
        "regex_captures_bounds_buf" => Some(("tk_rt_regex_captures_bounds_buf", 6)),
        "regex_captures_bounds_anchored_buf" => {
            Some(("tk_rt_regex_captures_bounds_anchored_buf", 6))
        }
        "regex_replace_all_buf" => Some(("tk_rt_regex_replace_all_buf", 8)),
        "regex_captures_json" => Some(("tk_rt_regex_captures_json", 2)),
        "regex_find_all_json" => Some(("tk_rt_regex_find_all_json", 2)),
        "regex_replace" => Some(("tk_rt_regex_replace", 3)),
        "regex_replace_all" => Some(("tk_rt_regex_replace_all", 3)),
        "regex_free" => Some(("tk_rt_regex_free", 1)),
        "time_utc_rfc3339" => Some(("tk_rt_time_utc_rfc3339", 0)),
        "time_sleep_ms" => Some(("tk_rt_time_sleep_ms", 1)),
        "json_escape" => Some(("tk_rt_json_escape", 1)),
        "data_flatten_metrics" => Some(("tk_rt_data_flatten_metrics", 3)),
        "sys_shutdown_requested" => Some(("tk_rt_sys_shutdown_requested", 0)),
        "http_serve_fn" => Some(("tk_rt_http_serve_fn", 4)),
        "bg_interval_start" => Some(("tk_rt_bg_interval_start", 2)),
        "bg_interval_stop" => Some(("tk_rt_bg_interval_stop", 1)),
        "smap_new" => Some(("tk_rt_smap_new", 0)),
        "smap_named" => Some(("tk_rt_smap_named", 1)),
        "smap_set" => Some(("tk_rt_smap_set", 3)),
        "smap_set_i64" => Some(("tk_rt_smap_set_i64", 3)),
        "smap_inc" => Some(("tk_rt_smap_inc", 3)),
        "smap_get" => Some(("tk_rt_smap_get", 2)),
        "smap_get_i64" => Some(("tk_rt_smap_get_i64", 2)),
        "smap_has" => Some(("tk_rt_smap_has", 2)),
        "smap_del" => Some(("tk_rt_smap_del", 2)),
        "smap_len" => Some(("tk_rt_smap_len", 1)),
        "smap_key_at" => Some(("tk_rt_smap_key_at", 2)),
        "smap_val_at" => Some(("tk_rt_smap_val_at", 2)),
        "smap_val_i64_at" => Some(("tk_rt_smap_val_i64_at", 2)),
        "smap_free" => Some(("tk_rt_smap_free", 1)),
        "shared_str_new" => Some(("tk_rt_shared_str_new", 1)),
        "shared_str_set" => Some(("tk_rt_shared_str_set", 2)),
        "shared_str_get" => Some(("tk_rt_shared_str_get", 1)),
        "cli_argv0" => Some(("tk_rt_cli_argv0", 0)),
        "sys_on_signal" => Some(("tk_rt_sys_on_signal", 2)),
        "sys_ignore_signal" => Some(("tk_rt_sys_ignore_signal", 1)),
        "sys_kill" => Some(("tk_rt_sys_kill", 2)),
        "sys_signal_name" => Some(("tk_rt_sys_signal_name", 1)),
        // Streaming custom-CA / mTLS PQ TLS 1.3 client sockets
        "tls_connect" => Some(("tk_rt_tls_connect", 6)),
        "tls_set_timeout" => Some(("tk_rt_tls_set_timeout", 2)),
        "tls_kx_group" => Some(("tk_rt_tls_kx_group", 1)),
        "tls_fd" => Some(("tk_rt_tls_fd", 1)),
        "tls_close" => Some(("tk_rt_tls_close", 1)),
        "tls_last_error" => Some(("tk_rt_tls_last_error", 0)),
        "svec_new" => Some(("tk_rt_svec_new", 0)),
        "svec_push" => Some(("tk_rt_svec_push", 2)),
        "svec_get" => Some(("tk_rt_svec_get", 2)),
        "svec_set" => Some(("tk_rt_svec_set", 3)),
        "svec_len" => Some(("tk_rt_svec_len", 1)),
        "svec_sort" => Some(("tk_rt_svec_sort", 1)),
        "svec_sort_numeric" => Some(("tk_rt_svec_sort_numeric", 1)),
        "svec_reverse" => Some(("tk_rt_svec_reverse", 1)),
        "svec_dedup" => Some(("tk_rt_svec_dedup", 1)),
        "svec_join" => Some(("tk_rt_svec_join", 2)),
        "svec_write_stdout" => Some(("tk_rt_svec_write_stdout", 1)),
        "svec_free" => Some(("tk_rt_svec_free", 1)),
        "stdout_write" => Some(("tk_rt_stdout_write", 1)),
        "stderr_write" => Some(("tk_rt_stderr_write", 1)),
        "stdout_flush" => Some(("tk_rt_stdout_flush", 0)),
        "io_isatty" => Some(("tk_rt_io_isatty", 1)),
        "io_open_read" => Some(("tk_rt_io_open_read", 1)),
        "io_open_stdin" => Some(("tk_rt_io_open_stdin", 0)),
        "io_open_write" => Some(("tk_rt_io_open_write", 2)),
        "io_read_line" => Some(("tk_rt_io_read_line", 1)),
        "io_read_lines" => Some(("tk_rt_io_read_lines", 1)),
        "io_eof" => Some(("tk_rt_io_eof", 1)),
        "io_read_chunk" => Some(("tk_rt_io_read_chunk", 2)),
        "io_write_str" => Some(("tk_rt_io_write_str", 2)),
        "io_write_bytes" => Some(("tk_rt_io_write_bytes", 2)),
        "io_write_stdout_bytes" => Some(("tk_rt_io_write_stdout_bytes", 1)),
        "io_copy_to_stdout" => Some(("tk_rt_io_copy_to_stdout", 1)),
        "io_wc_stream" => Some(("tk_rt_io_wc_stream", 1)),
        "io_grep_stream" => Some(("tk_rt_io_grep_stream", 4)),
        "io_close" => Some(("tk_rt_io_close", 1)),
        "fs_readdir" => Some(("tk_rt_fs_readdir", 1)),
        "fs_walk" => Some(("tk_rt_fs_walk", 1)),
        "fs_stat_size" => Some(("tk_rt_fs_stat_size", 1)),
        "fs_stat_mode" => Some(("tk_rt_fs_stat_mode", 1)),
        "fs_stat_mtime" => Some(("tk_rt_fs_stat_mtime", 1)),
        "fs_stat_is_dir" => Some(("tk_rt_fs_stat_is_dir", 1)),
        "fs_stat_is_file" => Some(("tk_rt_fs_stat_is_file", 1)),
        "fs_stat_is_symlink" => Some(("tk_rt_fs_stat_is_symlink", 1)),
        "fs_stat_uid" => Some(("tk_rt_fs_stat_uid", 1)),
        "fs_stat_gid" => Some(("tk_rt_fs_stat_gid", 1)),
        "fs_stat_nlink" => Some(("tk_rt_fs_stat_nlink", 1)),
        "fs_mode_str" => Some(("tk_rt_fs_mode_str", 1)),
        "fs_mtime_str" => Some(("tk_rt_fs_mtime_str", 1)),
        "fs_copy" => Some(("tk_rt_fs_copy", 2)),
        "fs_rename" => Some(("tk_rt_fs_rename", 2)),
        "fs_remove_dir_all" => Some(("tk_rt_fs_remove_dir_all", 1)),
        "fs_chmod" => Some(("tk_rt_fs_chmod", 2)),
        "fs_symlink" => Some(("tk_rt_fs_symlink", 2)),
        "fs_readlink" => Some(("tk_rt_fs_readlink", 1)),
        "fs_realpath" => Some(("tk_rt_fs_realpath", 1)),
        "sys_username" => Some(("tk_rt_sys_username", 1)),
        "sys_groupname" => Some(("tk_rt_sys_groupname", 1)),
        "env_list" => Some(("tk_rt_env_list", 0)),
        "str_to_lower" => Some(("tk_rt_str_to_lower", 1)),
        "str_to_upper" => Some(("tk_rt_str_to_upper", 1)),
        "str_index_of" => Some(("tk_rt_str_index_of", 2)),
        "str_byte_at" => Some(("tk_rt_str_byte_at", 2)),
        "str_pad_left" => Some(("tk_rt_str_pad_left", 2)),
        "str_pad_right" => Some(("tk_rt_str_pad_right", 2)),
        "path_basename" => Some(("tk_rt_path_basename", 1)),
        "path_dirname" => Some(("tk_rt_path_dirname", 1)),
        "path_ext" => Some(("tk_rt_path_ext", 1)),
        "path_join" => Some(("tk_rt_path_join", 2)),
        "glob_match" => Some(("tk_rt_glob_match", 2)),
        "sha256_str" => Some(("tk_rt_sha256_str", 1)),
        "sha256_file" => Some(("tk_rt_sha256_file", 1)),
        "sha256_files" => Some(("tk_rt_sha256_files", 1)),
        "sbuf_begin" => Some(("tk_rt_sbuf_begin", 0)),
        "sbuf_push_str" => Some(("tk_rt_sbuf_push_str", 1)),
        "sbuf_push_i64" => Some(("tk_rt_sbuf_push_i64", 1)),
        "sbuf_push_bool" => Some(("tk_rt_sbuf_push_bool", 1)),
        "sbuf_finish" => Some(("tk_rt_sbuf_finish", 0)),
        "sbuf_write_stdout" => Some(("tk_rt_sbuf_write_stdout", 0)),
        "sbuf_push_html_escape" => Some(("tk_rt_sbuf_push_html_escape", 1)),
        "sbuf_push_svec" => Some(("tk_rt_sbuf_push_svec", 2)),
        "sbuf_push_svec_html" => Some(("tk_rt_sbuf_push_svec_html", 2)),
        "io_sponge" => Some(("tk_rt_io_sponge", 2)),
        "io_ts" => Some(("tk_rt_io_ts", 2)),
        "io_combine" => Some(("tk_rt_io_combine", 3)),
        "io_isutf8" => Some(("tk_rt_io_isutf8", 1)),
        "proc_chronic" => Some(("tk_rt_proc_chronic", 3)),
        "proc_ifne" => Some(("tk_rt_proc_ifne", 2)),
        "proc_pee" => Some(("tk_rt_proc_pee", 1)),
        "proc_mispipe" => Some(("tk_rt_proc_mispipe", 2)),
        "sys_errno_lookup" => Some(("tk_rt_sys_errno_lookup", 2)),
        "proc_parallel" => Some(("tk_rt_proc_parallel", 3)),
        "swiss_which" => Some(("tk_rt_swiss_which", 1)),
        "swiss_kill" => Some(("tk_rt_swiss_kill", 1)),
        "swiss_xxd" => Some(("tk_rt_swiss_xxd", 1)),
        "swiss_file" => Some(("tk_rt_swiss_file", 1)),
        "swiss_ps" => Some(("tk_rt_swiss_ps", 1)),
        "swiss_base_codec" => Some(("tk_rt_swiss_base_codec", 2)),
        "swiss_dig" => Some(("tk_rt_swiss_dig", 1)),
        "swiss_tr" => Some(("tk_rt_swiss_tr", 1)),
        "swiss_tac" => Some(("tk_rt_swiss_tac", 1)),
        "swiss_xargs" => Some(("tk_rt_swiss_xargs", 1)),
        "swiss_du" => Some(("tk_rt_swiss_du", 1)),
        "swiss_sleep" => Some(("tk_rt_swiss_sleep", 1)),
        "swiss_touch" => Some(("tk_rt_swiss_touch", 1)),
        "swiss_ln" => Some(("tk_rt_swiss_ln", 1)),
        "swiss_realpath" => Some(("tk_rt_swiss_realpath", 1)),
        "swiss_dispatch" => Some(("tk_rt_swiss_dispatch", 2)),
        "swiss_applet_help" => Some(("tk_rt_swiss_applet_help", 1)),
        "swiss_install_symlinks" => Some(("tk_rt_swiss_install_symlinks", 2)),
        "web_router_new" => Some(("tk_rt_web_router_new", 0)),
        "web_route" => Some(("tk_rt_web_route", 4)),
        "web_match" => Some(("tk_rt_web_match", 3)),
        "web_param" => Some(("tk_rt_web_param", 1)),
        "web_query" => Some(("tk_rt_web_query", 2)),
        "web_header" => Some(("tk_rt_web_header", 2)),
        "web_cors_headers" => Some(("tk_rt_web_cors_headers", 1)),
        "web_proxy_forward" => Some(("tk_rt_web_proxy_forward", 4)),
        "web_listen" => Some(("tk_rt_web_listen", 1)),
        "web_listen_tls" => Some(("tk_rt_web_listen_tls", 3)),
        "web_accept" => Some(("tk_rt_web_accept", 2)),
        "web_req_read" => Some(("tk_rt_web_req_read", 1)),
        "web_req_field" => Some(("tk_rt_web_req_field", 3)),
        "web_resp_send" => Some(("tk_rt_web_resp_send", 5)),
        "web_resp_send_sbuf" => Some(("tk_rt_web_resp_send_sbuf", 4)),
        "web_sse_begin" => Some(("tk_rt_web_sse_begin", 1)),
        "web_sse_send" => Some(("tk_rt_web_sse_send", 3)),
        "web_sse_subscribe" => Some(("tk_rt_web_sse_subscribe", 2)),
        "web_hub_publish" => Some(("tk_rt_web_hub_publish", 3)),
        "web_hub_subscribers" => Some(("tk_rt_web_hub_subscribers", 1)),
        "web_hub_bridge_redis" => Some(("tk_rt_web_hub_bridge_redis", 2)),
        "web_hub_bridge_pg" => Some(("tk_rt_web_hub_bridge_pg", 5)),
        "web_ws_accept" => Some(("tk_rt_web_ws_accept", 1)),
        "web_ws_set_timeout" => Some(("tk_rt_web_ws_set_timeout", 2)),
        "web_ws_recv" => Some(("tk_rt_web_ws_recv", 1)),
        "web_ws_recv_buf" => Some(("tk_rt_web_ws_recv_buf", 2)),
        "web_ws_send" => Some(("tk_rt_web_ws_send", 2)),
        "web_ws_send_bin" => Some(("tk_rt_web_ws_send_bin", 4)),
        "web_conn_close" => Some(("tk_rt_web_conn_close", 1)),
        "web_listener_close" => Some(("tk_rt_web_listener_close", 1)),
        "log_init" => Some(("tk_rt_log_init", 2)),
        "log_emit" => Some(("tk_rt_log_emit", 3)),
        "cfg_load" => Some(("tk_rt_cfg_load", 3)),
        "cfg_get" => Some(("tk_rt_cfg_get", 3)),
        "cfg_get_i64" => Some(("tk_rt_cfg_get_i64", 3)),
        "rate_limiter_new" => Some(("tk_rt_rate_limiter_new", 2)),
        "rate_limiter_allow" => Some(("tk_rt_rate_limiter_allow", 1)),
        "rate_limiter_allow_key" => Some(("tk_rt_rate_limiter_allow_key", 2)),
        "retry_backoff_ms" => Some(("tk_rt_retry_backoff_ms", 3)),
        "cron_matches" => Some(("tk_rt_cron_matches", 2)),
        "fs_watch_poll" => Some(("tk_rt_fs_watch_poll", 2)),
        "redis_connect" => Some(("tk_rt_redis_connect", 1)),
        "redis_cmd" => Some(("tk_rt_redis_cmd", 2)),
        "redis_close" => Some(("tk_rt_redis_close", 1)),
        "pg_connect" => Some(("tk_rt_pg_connect", 4)),
        "pg_query" => Some(("tk_rt_pg_query", 2)),
        "pg_close" => Some(("tk_rt_pg_close", 1)),
        "tui_enter" => Some(("tk_rt_tui_enter", 0)),
        "tui_leave" => Some(("tk_rt_tui_leave", 0)),
        "tui_cols" => Some(("tk_rt_tui_cols", 0)),
        "tui_rows" => Some(("tk_rt_tui_rows", 0)),
        "tui_read_key" => Some(("tk_rt_tui_read_key", 1)),
        "tui_poll_event" => Some(("tk_rt_tui_poll_event", 1)),
        "tui_enable_mouse" => Some(("tk_rt_tui_enable_mouse", 1)),
        "tui_set_title" => Some(("tk_rt_tui_set_title", 1)),
        "tui_render" => Some(("tk_rt_tui_render", 1)),
        "tui_render_diff" => Some(("tk_rt_tui_render_diff", 1)),
        "tui_box" => Some(("tk_rt_tui_box", 3)),
        "tui_sparkline" => Some(("tk_rt_tui_sparkline", 1)),
        "tui_bar" => Some(("tk_rt_tui_bar", 2)),
        "tui_sys_telemetry" => Some(("tk_rt_tui_sys_telemetry", 0)),
        "auth_const_eq" => Some(("tk_rt_auth_const_eq", 2)),
        "auth_hash_password" => Some(("tk_rt_auth_hash_password", 1)),
        "auth_verify_password" => Some(("tk_rt_auth_verify_password", 2)),
        "auth_jwt_sign" => Some(("tk_rt_auth_jwt_sign", 3)),
        "auth_jwt_verify" => Some(("tk_rt_auth_jwt_verify", 2)),
        "auth_sign_cookie" => Some(("tk_rt_auth_sign_cookie", 2)),
        "auth_verify_cookie" => Some(("tk_rt_auth_verify_cookie", 2)),
        "auth_bearer" => Some(("tk_rt_auth_bearer", 1)),
        "auth_basic_user" => Some(("tk_rt_auth_basic_user", 1)),
        "auth_basic_pass" => Some(("tk_rt_auth_basic_pass", 1)),
        "auth_has_role" => Some(("tk_rt_auth_has_role", 2)),
        "auth_has_scope" => Some(("tk_rt_auth_has_scope", 2)),
        "web_form_get" => Some(("tk_rt_web_form_get", 2)),
        "web_cookie_get" => Some(("tk_rt_web_cookie_get", 2)),
        "web_cookie_set" => Some(("tk_rt_web_cookie_set", 4)),
        "web_html_escape" => Some(("tk_rt_web_html_escape", 1)),
        "web_etag" => Some(("tk_rt_web_etag", 1)),
        "web_json_get" => Some(("tk_rt_web_json_get", 2)),
        "str_arena_mark" => Some(("tk_rt_str_arena_mark", 0)),
        "str_arena_reset" => Some(("tk_rt_str_arena_reset", 1)),
        "str_persist" => Some(("tk_rt_str_persist", 1)),
        "web_resp_asset" => Some(("tk_rt_web_resp_asset", 3)),
        "web_resp_asset_extra" => Some(("tk_rt_web_resp_asset_extra", 4)),
        "web_asset_etag" => Some(("tk_rt_web_asset_etag", 1)),
        "web_asset_mime" => Some(("tk_rt_web_asset_mime", 1)),
        "web_asset_size" => Some(("tk_rt_web_asset_size", 2)),
        "log_init_color" => Some(("tk_rt_log_init_color", 3)),
        "web_spawn_workers" => Some(("tk_rt_web_spawn_workers", 3)),
        "web_budget_init" => Some(("tk_rt_web_budget_init", 1)),
        "web_budget_take" => Some(("tk_rt_web_budget_take", 0)),
        "web_served_count" => Some(("tk_rt_web_served_count", 0)),
        "web_route_static" => Some(("tk_rt_web_route_static", 7)),
        "web_route_asset_unauth" => Some(("tk_rt_web_route_asset_unauth", 6)),
        "web_accept_dispatch" => Some(("tk_rt_web_accept_dispatch", 3)),
        "web_req_tag" => Some(("tk_rt_web_req_tag", 1)),
        "web_resp_asset_conn" => Some(("tk_rt_web_resp_asset_conn", 2)),
        "web_req_header" => Some(("tk_rt_web_req_header", 2)),
        "web_req_cookie" => Some(("tk_rt_web_req_cookie", 2)),
        "web_client_ip" => Some(("tk_rt_web_client_ip", 2)),
        "web_resp_header" => Some(("tk_rt_web_resp_header", 3)),
        "web_resp_cookie" => Some(("tk_rt_web_resp_cookie", 5)),
        "web_resp_clear_cookie" => Some(("tk_rt_web_resp_clear_cookie", 3)),
        "web_resp_send_bytes" => Some(("tk_rt_web_resp_send_bytes", 5)),
        "web_resp_send_buf" => Some(("tk_rt_web_resp_send_buf", 7)),
        "web_req_body_bytes" => Some(("tk_rt_web_req_body_bytes", 1)),
        "web_set_max_body_bytes" => Some(("tk_rt_web_set_max_body_bytes", 1)),
        "web_ws_accept_duplex" => Some(("tk_rt_web_ws_accept_duplex", 1)),
        "ws_connect" => Some(("tk_rt_ws_connect", 3)),
        "ws_send_text" => Some(("tk_rt_ws_send_text", 2)),
        "ws_send_bin" => Some(("tk_rt_ws_send_bin", 4)),
        "ws_send_ping" => Some(("tk_rt_ws_send_ping", 2)),
        "ws_recv_buf" => Some(("tk_rt_ws_recv_buf", 3)),
        "ws_close" => Some(("tk_rt_ws_close", 1)),
        "webpush_vapid_keygen" => Some(("tk_rt_webpush_vapid_keygen", 0)),
        "webpush_vapid_jwt" => Some(("tk_rt_webpush_vapid_jwt", 5)),
        "webpush_encrypt" => Some(("tk_rt_webpush_encrypt", 4)),
        "web_multipart_get" => Some(("tk_rt_web_multipart_get", 3)),
        "web_multipart_filename" => Some(("tk_rt_web_multipart_filename", 3)),
        "web_multipart_bytes" => Some(("tk_rt_web_multipart_bytes", 2)),
        "auth_hash_password_argon2" => Some(("tk_rt_auth_hash_password_argon2", 1)),
        "auth_ed25519_keypair" => Some(("tk_rt_auth_ed25519_keypair", 0)),
        "auth_jwt_sign_ed25519" => Some(("tk_rt_auth_jwt_sign_ed25519", 3)),
        "auth_jwt_verify_ed25519" => Some(("tk_rt_auth_jwt_verify_ed25519", 2)),
        "auth_jwt_verify_rs256_jwk" => Some(("tk_rt_auth_jwt_verify_rs256_jwk", 3)),
        "blake3_hex_buf" => Some(("tk_rt_blake3_hex_buf", 3)),
        "toml_to_json" => Some(("tk_rt_toml_to_json", 1)),
        "auth_csrf_token" => Some(("tk_rt_auth_csrf_token", 2)),
        "auth_csrf_verify" => Some(("tk_rt_auth_csrf_verify", 3)),
        "auth_webauthn_challenge" => Some(("tk_rt_auth_webauthn_challenge", 0)),
        "auth_webauthn_verify_register" => Some(("tk_rt_auth_webauthn_verify_register", 4)),
        "auth_webauthn_verify_assert" => Some(("tk_rt_auth_webauthn_verify_assert", 7)),
        "redis_pool_new" => Some(("tk_rt_redis_pool_new", 2)),
        "redis_pool_cmd" => Some(("tk_rt_redis_pool_cmd", 2)),
        "pg_pool_new" => Some(("tk_rt_pg_pool_new", 5)),
        "pg_pool_query" => Some(("tk_rt_pg_pool_query", 2)),
        "web_proxy_forward_safe" => Some(("tk_rt_web_proxy_forward_safe", 4)),
        "auth_hash_password_argon2_params" => Some(("tk_rt_auth_hash_password_argon2_params", 3)),
        "redis_cmd_args" => Some(("tk_rt_redis_cmd_args", 2)),
        "redis_pool_cmd_args" => Some(("tk_rt_redis_pool_cmd_args", 2)),
        "pg_query_params" => Some(("tk_rt_pg_query_params", 3)),
        "pg_pool_query_params" => Some(("tk_rt_pg_pool_query_params", 3)),
        _ => None,
    }
}

/// Which runtime static archive is needed by a compiled C11 program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeTier {
    /// Zero runtime archive (pure compute ~15.6 KB binary).
    None,
    /// Minimal core runtime (`libtektite_runtime_core_slim.a`, no web/auth/db or 125 toolbox applets).
    CoreSlim,
    /// Core + web/HTTP/TLS/auth/DB runtime (`libtektite_runtime_core_web.a`, no 125 toolbox applets).
    CoreWeb,
    /// Full core + 125-applet toolbox runtime (`libtektite_runtime_core.a`).
    Core,
    /// Full `libtektite_runtime.a` (Arrow/Parquet, SQLite, HTTPS/TLS, BLAKE3, Regex).
    Full,
}

fn is_toolbox_runtime_sym(c_sym: &str) -> bool {
    c_sym.starts_with("tk_rt_swiss_")
        || matches!(
            c_sym,
            "tk_rt_web_listen_tls" | "tk_rt_ws_connect" | "tk_rt_http_client_fetch_buf"
        )
}

fn is_web_runtime_sym(c_sym: &str) -> bool {
    c_sym.starts_with("tk_rt_web_")
        || c_sym.starts_with("tk_rt_ws_")
        || c_sym.starts_with("tk_rt_webpush_")
        || c_sym.starts_with("tk_rt_auth_")
        || c_sym.starts_with("tk_rt_http_")
        || c_sym.starts_with("tk_rt_redis_")
        || c_sym.starts_with("tk_rt_pg_")
        || c_sym.starts_with("tk_rt_log_")
        || c_sym.starts_with("tk_rt_cfg_")
        || c_sym.starts_with("tk_rt_rate_limiter_")
        || c_sym.starts_with("tk_rt_retry_")
        || c_sym.starts_with("tk_rt_cron_")
        || c_sym.starts_with("tk_rt_fs_watch_")
}

fn is_native_c11_str_sym(c_sym: &str) -> bool {
    matches!(
        c_sym,
        "tk_rt_str_len"
            | "tk_rt_str_eq"
            | "tk_rt_str_cmp"
            | "tk_rt_str_concat"
            | "tk_rt_str_slice"
            | "tk_rt_str_byte_at"
            | "tk_rt_str_contains"
            | "tk_rt_str_count"
            | "tk_rt_str_starts_with"
            | "tk_rt_str_ends_with"
            | "tk_rt_str_find"
            | "tk_rt_str_from_i64"
            | "tk_rt_str_from_f64_bits"
            | "tk_rt_str_to_f64_bits"
            | "tk_rt_str_hash_i64"
            | "tk_rt_str_fmt_spec"
            | "tk_rt_str_from_bool"
            | "tk_rt_str_parse_i64"
            | "tk_rt_str_print"
            | "tk_rt_stdout_write"
            | "tk_rt_stdout_flush"
            | "tk_rt_str_arena_mark"
            | "tk_rt_str_arena_reset"
            | "tk_rt_str_persist"
            | "tk_rt_sbuf_begin"
            | "tk_rt_sbuf_push_str"
            | "tk_rt_sbuf_push_i64"
            | "tk_rt_sbuf_push_bool"
            | "tk_rt_sbuf_finish"
            | "tk_rt_sbuf_write_stdout"
    )
}

fn is_heavy_runtime_sym(c_sym: &str) -> bool {
    if c_sym.starts_with("tk_rt_dl_") {
        return true;
    }
    matches!(
        c_sym,
        "tk_rt_blake3_i64"
            | "tk_rt_sha256_i64"
            | "tk_rt_csprng_i64"
            | "tk_rt_par_sum"
            | "tk_rt_vec_search_count"
            | "tk_rt_sqlite_seed_count"
            | "tk_rt_ns_new"
            | "tk_rt_ns_put_i64"
            | "tk_rt_ns_get_i64"
            | "tk_rt_ns_write_str"
            | "tk_rt_ns_read_str"
            | "tk_rt_str_blake3_i64"
            | "tk_rt_pipe_new"
            | "tk_rt_pipe_write_i64"
            | "tk_rt_pipe_read_i64"
            | "tk_rt_rfork_attenuate"
            | "tk_rt_sqlite_open_str"
            | "tk_rt_sqlite_exec_str"
            | "tk_rt_sqlite_query_i64_str"
            | "tk_rt_sqlite_query_str"
            | "tk_rt_sqlite_query_rows_str"
            | "tk_rt_sqlite_query_json"
            | "tk_rt_sqlite_prepare"
            | "tk_rt_sqlite_bind_i64"
            | "tk_rt_sqlite_bind_f64_bits"
            | "tk_rt_sqlite_bind_str"
            | "tk_rt_sqlite_bind_buf"
            | "tk_rt_sqlite_bind_null"
            | "tk_rt_sqlite_step"
            | "tk_rt_sqlite_col_count"
            | "tk_rt_sqlite_col_type"
            | "tk_rt_sqlite_col_i64"
            | "tk_rt_sqlite_col_f64_bits"
            | "tk_rt_sqlite_col_str"
            | "tk_rt_sqlite_col_to_buf"
            | "tk_rt_sqlite_reset"
            | "tk_rt_sqlite_finalize"
            | "tk_rt_sqlite_stmt_query_json"
            | "tk_rt_sqlite_close"
            | "tk_rt_web_router_add_id"
            | "tk_rt_web_router_match_buf"
            | "tk_rt_tektite_build_project"
            | "tk_rt_json_kv_i64"
            | "tk_rt_toml_to_json"
            | "tk_rt_http_get_status"
            | "tk_rt_http_get_body"
    ) || c_sym.starts_with("tk_rt_test_")
        || c_sym.starts_with("tk_rt_assert_")
        || c_sym.starts_with("tk_rt_gpu_")
        || c_sym.starts_with("tk_rt_regex_")
        || c_sym.starts_with("tk_rt_parquet_")
        || c_sym.starts_with("tk_rt_df_")
}

/// Sharded C11 translation units for parallel multi-core compilation + BLAKE3 `.o` caching.
#[derive(Debug, Clone)]
pub struct C11ShardedUnits {
    pub common_header: String,
    pub shards: Vec<String>,
}

/// Output of emitting a C11 library (used for single-TU Python `abi3` extensions and `-O3` C libs).
#[derive(Debug, Clone)]
pub struct C11LibraryOutput {
    pub c_source: String,
    pub sharded: Option<C11ShardedUnits>,
    pub tier: RuntimeTier,
    pub compiled_roots: BTreeSet<String>,
    pub uses_native_str_arena: bool,
    pub uses_native_composite: bool,
    pub uses_native_buf_arr: bool,
    pub has_lits: bool,
}

/// Attempt to emit a complete, self-contained C11 source file for `mir` (containing `main`).
/// Returns `(c_source, RuntimeTier)`.
#[must_use]
pub fn try_emit_c11_executable(mir: &MirModule) -> Option<(String, RuntimeTier)> {
    let main_fn = mir.find_fn("main")?;
    if !is_c_scalar(&main_fn.ret_ty)
        || matches!(main_fn.ret_ty, MirType::Slice(_) | MirType::BitStruct(_))
        || !main_fn.params.is_empty()
    {
        return None;
    }
    let out = emit_c11_unit(
        mir,
        &["main".to_string()],
        false,
        false,
        false,
        false,
        1,
        false,
    )?;
    Some((out.c_source, out.tier))
}

/// Attempt to emit an executable C11 program, sharding large programs across up to `max_shards`
/// parallel translation units sharing `tk_common.h`. Small programs automatically emit a single TU.
#[must_use]
pub fn try_emit_c11_executable_sharded(
    mir: &MirModule,
    max_shards: usize,
) -> Option<C11LibraryOutput> {
    try_emit_c11_executable_sharded_with_opts(mir, max_shards, false)
}

/// Same as [`try_emit_c11_executable_sharded`], with explicit `pgo_or_lto` awareness so `--lto`,
/// `--pgo-gen`, and `--pgo-use` builds keep full `-O3` (no `TK_GIANT_DISPATCH_FN` downgrade) and
/// preserve container handle shadows across giant dispatch helpers with identical PGO CFGs.
#[must_use]
pub fn try_emit_c11_executable_sharded_with_opts(
    mir: &MirModule,
    max_shards: usize,
    pgo_or_lto: bool,
) -> Option<C11LibraryOutput> {
    let main_fn = mir.find_fn("main")?;
    if !is_c_scalar(&main_fn.ret_ty)
        || matches!(main_fn.ret_ty, MirType::Slice(_) | MirType::BitStruct(_))
        || !main_fn.params.is_empty()
    {
        return None;
    }
    emit_c11_unit(
        mir,
        &["main".to_string()],
        false,
        false,
        false,
        false,
        max_shards.max(1),
        pgo_or_lto,
    )
}

/// Emit a sharded C11 unit for `--target=wasm32-c11`, retaining both `main` (if present)
/// and every `export(...)` function as reachable roots so JS/WASM callers can invoke both
/// `runMain(...)` and exported functions like `callStr('snek_eval_json', ...)`.
#[must_use]
pub fn try_emit_c11_wasm_sharded(mir: &MirModule, max_shards: usize) -> Option<C11LibraryOutput> {
    let mut roots: Vec<String> = Vec::new();
    let has_main = if let Some(main_fn) = mir.find_fn("main") {
        if !is_c_scalar(&main_fn.ret_ty)
            || matches!(main_fn.ret_ty, MirType::Slice(_) | MirType::BitStruct(_))
            || !main_fn.params.is_empty()
        {
            return None;
        }
        roots.push("main".to_string());
        true
    } else {
        false
    };
    for f in &mir.functions {
        if f.export.is_some() && f.name != "main" {
            roots.push(f.name.clone());
        }
    }
    if roots.is_empty() {
        return None;
    }
    emit_c11_unit(
        mir,
        &roots,
        !has_main,
        false,
        false,
        false,
        max_shards.max(1),
        false,
    )
}

/// Attempt to emit an optimizing C11 library unit containing the requested `roots`
/// (and all transitive callees). When `emit_public_c_exports` is true, also emits
/// public C-ABI entry points matching `tektite-ffi`'s `.h` header.
#[must_use]
pub fn try_emit_c11_library(
    mir: &MirModule,
    roots: &[String],
    emit_public_c_exports: bool,
    force_native_str: bool,
    force_native_composite: bool,
) -> Option<C11LibraryOutput> {
    if roots.is_empty() {
        return None;
    }
    emit_c11_unit(
        mir,
        roots,
        true,
        emit_public_c_exports,
        force_native_str,
        force_native_composite,
        1,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn emit_c11_unit(
    mir: &MirModule,
    roots: &[String],
    library_mode: bool,
    emit_public_c_exports: bool,
    force_native_str: bool,
    force_native_composite: bool,
    max_shards: usize,
    pgo_or_lto: bool,
) -> Option<C11LibraryOutput> {
    let main_fn = if library_mode {
        None
    } else {
        Some(mir.find_fn("main")?)
    };

    // Collect reachable local functions starting from `roots`
    let mut fn_map: BTreeMap<&str, &MirFunction> = BTreeMap::new();
    for f in &mir.functions {
        fn_map.insert(f.name.as_str(), f);
    }

    let mut reachable: Vec<&MirFunction> = Vec::new();
    let mut visited: BTreeSet<&str> = BTreeSet::new();
    let mut used_intrinsics: BTreeSet<(&'static str, usize)> = BTreeSet::new();
    let mut uses_str_intern = force_native_str;
    let mut uses_assets = false;
    let mut uses_native_buf_arr = force_native_composite;
    let mut uses_native_composite = force_native_composite;
    let mut uses_comp_obj = force_native_composite;
    let mut uses_comp_enum = force_native_composite;
    let mut uses_comp_vec = force_native_composite;
    let mut uses_comp_map = force_native_composite;
    let mut uses_comp_soa = force_native_composite;
    let mut uses_comp_skeymap = force_native_composite;
    let mut uses_native_sync = false;
    let mut uses_simd = false;
    let mut uses_buf_fs = false;
    let mut uses_net = false;
    let mut uses_fd_poll = false;
    let mut uses_crc32 = false;
    let mut uses_crypto_tls = false;
    let mut uses_tls_client = false;
    let mut used_const_arrays: BTreeSet<&str> = BTreeSet::new();
    let mut fn_addr_targets: BTreeSet<&str> = BTreeSet::new();
    let mut used_value_structs: BTreeSet<String> = BTreeSet::new();
    let mut compiled_roots: BTreeSet<String> = BTreeSet::new();
    let mut stack: Vec<&str> = Vec::new();
    for r in roots {
        if fn_map.contains_key(r.as_str()) {
            stack.push(r.as_str());
            compiled_roots.insert(r.clone());
        }
    }
    if stack.is_empty() {
        return None;
    }
    while let Some(name) = stack.pop() {
        if !visited.insert(name) {
            continue;
        }
        let f = *fn_map.get(name)?;
        if !is_c_scalar(&f.ret_ty)
            || !f.params.iter().all(|p| is_c_scalar(&p.ty))
            || !f.locals.iter().all(|l| is_c_scalar(&l.ty))
        {
            return None;
        }
        if f.export.is_some() {
            if let MirType::Struct(sname) = &f.ret_ty
                && is_repr_c_value_struct(sname, &mir.structs)
            {
                used_value_structs.insert(sname.clone());
            }
            for p in &f.params {
                if let MirType::Struct(sname) = &p.ty
                    && is_repr_c_value_struct(sname, &mir.structs)
                {
                    used_value_structs.insert(sname.clone());
                }
            }
            for l in &f.locals {
                if let MirType::Struct(sname) = &l.ty
                    && is_repr_c_value_struct(sname, &mir.structs)
                {
                    used_value_structs.insert(sname.clone());
                }
            }
        }
        for bb in &f.blocks {
            for inst in &bb.insts {
                match inst {
                    MirInst::StructConstruct { struct_name, .. }
                    | MirInst::StructField { struct_name, .. } => {
                        if !is_repr_c_value_struct(struct_name, &mir.structs) {
                            return None;
                        }
                        used_value_structs.insert(struct_name.clone());
                    }
                    MirInst::ConstInt(..)
                    | MirInst::ConstFloat(..)
                    | MirInst::ConstBool(..)
                    | MirInst::LoadLocal(..)
                    | MirInst::StoreLocal(..)
                    | MirInst::AddrOfLocal(..)
                    | MirInst::LoadPtr(..)
                    | MirInst::StorePtr(..)
                    | MirInst::BinOp(..)
                    | MirInst::UnaryOp(..)
                    | MirInst::CastIntToFloat(..)
                    | MirInst::CastFloatToInt(..)
                    | MirInst::F64ToBits(..)
                    | MirInst::I64ToF64Bits(..)
                    | MirInst::Sqrt(..)
                    | MirInst::Fabs(..)
                    | MirInst::SimdSplatF64(..)
                    | MirInst::SimdSplatI64(..)
                    | MirInst::SimdLoadF64x2 { .. }
                    | MirInst::SimdLoadI64x2 { .. }
                    | MirInst::SimdBinOp(..)
                    | MirInst::SimdReduceAddF64(..)
                    | MirInst::SimdReduceAddI64(..)
                    | MirInst::SliceLen(..)
                    | MirInst::SliceLoad { .. }
                    | MirInst::SliceStore { .. }
                    | MirInst::SliceRangeEq { .. }
                    | MirInst::BitStructView { .. }
                    | MirInst::BitStructFieldLoad { .. }
                    | MirInst::EmbedBytes { .. }
                    | MirInst::Assume(..)
                    | MirInst::Assert { .. }
                    | MirInst::AssertEq { .. }
                    | MirInst::ClockNow(..)
                    | MirInst::ClockSleep(..)
                    | MirInst::RandNext(..)
                    | MirInst::TraceBegin(..)
                    | MirInst::TraceEnd(..)
                    | MirInst::PrintStr(..)
                    | MirInst::PrintInt(..)
                    | MirInst::PrintFloat(..) => {}
                    MirInst::ConstStr(..) => {
                        uses_str_intern = true;
                    }
                    MirInst::ConstAsset { .. } => {
                        uses_assets = true;
                    }
                    MirInst::ConstArrayLoad { name, .. } => {
                        used_const_arrays.insert(name.as_str());
                    }
                    MirInst::FnAddr(_, target) if fn_map.contains_key(target.as_str()) => {
                        fn_addr_targets.insert(target.as_str());
                        stack.push(target.as_str());
                    }
                    MirInst::Call { callee, .. } if fn_map.contains_key(callee.as_str()) => {
                        stack.push(callee.as_str());
                    }
                    MirInst::Call { callee, .. }
                        if inline_c_intrinsic_name(callee.as_str()).is_some() =>
                    {
                        uses_native_buf_arr = true;
                        if matches!(
                            callee.as_str(),
                            "vec_new"
                                | "vec_with_capacity"
                                | "vec_push"
                                | "vec_get"
                                | "vec_set"
                                | "vec_len"
                                | "vec_sum"
                                | "vec_sum_f64_bits"
                                | "vec_sort"
                                | "vec_sort_f64"
                                | "vec_pop"
                                | "vec_free"
                        ) {
                            uses_native_composite = true;
                            uses_comp_vec = true;
                        } else if matches!(
                            callee.as_str(),
                            "map_new"
                                | "map_with_capacity"
                                | "map_set"
                                | "map_get"
                                | "map_has"
                                | "map_del"
                                | "map_len"
                                | "map_free"
                        ) {
                            uses_native_composite = true;
                            uses_comp_map = true;
                        } else if matches!(
                            callee.as_str(),
                            "skeymap_new"
                                | "skeymap_with_capacity"
                                | "skeymap_set"
                                | "skeymap_get"
                                | "skeymap_has"
                                | "skeymap_del"
                                | "skeymap_len"
                                | "skeymap_free"
                        ) {
                            uses_native_composite = true;
                            uses_comp_skeymap = true;
                        } else if matches!(
                            callee.as_str(),
                            "__obj_new" | "__obj_get" | "__obj_set" | "__obj_free"
                        ) {
                            uses_native_composite = true;
                            uses_comp_obj = true;
                        } else if matches!(
                            callee.as_str(),
                            "__enum_make" | "__enum_tag" | "__enum_field" | "__enum_free"
                        ) {
                            uses_native_composite = true;
                            uses_comp_enum = true;
                        } else if matches!(
                            callee.as_str(),
                            "soa_new"
                                | "soa_push1"
                                | "soa_push2"
                                | "soa_push3"
                                | "soa_push4"
                                | "soa_get"
                                | "soa_len"
                                | "soa_free"
                        ) {
                            uses_native_composite = true;
                            uses_comp_soa = true;
                        } else if matches!(
                            callee.as_str(),
                            "__drop_handle" | "rt_live_handles" | "rt_mem_stats"
                        ) {
                            uses_native_composite = true;
                        }
                        if matches!(
                            callee.as_str(),
                            "buf_count_byte"
                                | "buf_find_byte"
                                | "buf_find_any3"
                                | "buf_find_sub"
                                | "buf_to_lower"
                                | "buf_to_upper"
                                | "buf_xor_mask"
                                | "buf_is_ascii"
                                | "buf_utf8_validate"
                                | "buf_find_all_byte"
                                | "slice_find_byte"
                                | "slice_find_any3"
                        ) {
                            uses_simd = true;
                        }
                        if matches!(
                            callee.as_str(),
                            "buf_readdir_typed"
                                | "buf_read_file"
                                | "buf_write_file"
                                | "buf_write_stdout"
                                | "fs_create_excl"
                                | "fs_mkdir_mode"
                                | "fs_rmdir"
                        ) {
                            uses_buf_fs = true;
                        }
                        if matches!(
                            callee.as_str(),
                            "buf_crc32" | "buf_crc32_range" | "slice_crc32"
                        ) {
                            uses_crc32 = true;
                        }
                        if callee.starts_with("net_") {
                            uses_net = true;
                        }
                        if callee == "fd_poll" {
                            uses_fd_poll = true;
                        }
                        if callee.starts_with("crypto_")
                            || matches!(
                                callee.as_str(),
                                "tls_write_buf" | "tls_read_buf" | "buf_sha256_hex_range"
                            )
                        {
                            uses_crypto_tls = true;
                        }
                        if callee.starts_with("tls_") {
                            uses_tls_client = true;
                        }
                        if matches!(
                            callee.as_str(),
                            "atomic_new"
                                | "atomic_load"
                                | "atomic_store"
                                | "atomic_add"
                                | "atomic_cas"
                                | "atomic_free"
                                | "mutex_new"
                                | "mutex_lock"
                                | "mutex_unlock"
                                | "mutex_free"
                                | "rwlock_new"
                                | "rwlock_read_lock"
                                | "rwlock_read_unlock"
                                | "rwlock_write_lock"
                                | "rwlock_write_unlock"
                                | "rwlock_free"
                                | "sync_chan_new"
                                | "sync_chan_send"
                                | "sync_chan_recv"
                                | "sync_chan_try_recv"
                                | "sync_chan_close"
                                | "sync_chan_free"
                                | "__thread_spawn_closure"
                                | "__thread_spawn_fn"
                                | "thread_join"
                                | "__closure_new"
                                | "__closure_env_set"
                                | "__closure_env_get"
                                | "__closure_call0"
                                | "__closure_call1"
                                | "__closure_call2"
                                | "__closure_call3"
                                | "closure_free"
                        ) {
                            uses_native_sync = true;
                        }
                        if matches!(
                            callee.as_str(),
                            "buf_to_str"
                                | "buf_from_str"
                                | "buf_push_str"
                                | "buf_read_file"
                                | "buf_write_file"
                                | "buf_readdir_typed"
                                | "buf_write_stdout"
                                | "fs_rmdir"
                                | "fs_create_excl"
                                | "fs_mkdir_mode"
                                | "net_tcp_connect"
                                | "net_unix_connect"
                                | "net_tcp_listen"
                                | "net_tcp_listen_reuseport"
                                | "net_udp_bind"
                                | "net_udp_send_to"
                                | "net_peer_ip"
                                | "slice_to_str"
                                | "slice_eq_str"
                                | "slice_starts_with_str"
                        ) {
                            uses_str_intern = true;
                        }
                    }
                    MirInst::Call { callee, .. }
                        if stdlib_intrinsic_spec(callee.as_str()).is_some() =>
                    {
                        if callee.starts_with("tls_") {
                            uses_tls_client = true;
                        }
                        if matches!(
                            callee.as_str(),
                            "sqlite_bind_buf"
                                | "sqlite_col_to_buf"
                                | "regex_find_bounds_buf"
                                | "regex_find_bounds_anchored_buf"
                                | "regex_find_all_bounds_buf"
                                | "regex_captures_bounds_buf"
                                | "regex_captures_bounds_anchored_buf"
                                | "regex_replace_all_buf"
                                | "regex_is_match_buf"
                                | "web_router_match_buf"
                                | "lz4_compress_buf"
                                | "lz4_decompress_buf"
                                | "buf_from_bytes"
                                | "bytes_from_buf"
                                | "df_read_parquet_bytes"
                                | "df_to_arrow_ipc_buf"
                                | "df_add_col_i64_arr"
                                | "df_add_col_f64_arr"
                                | "df_col_to_arr_i64"
                                | "df_col_to_arr_f64"
                                | "web_resp_send_buf"
                                | "blake3_hex_buf"
                                | "ws_send_bin"
                                | "ws_recv_buf"
                                | "http_client_fetch_buf"
                                | "webpush_encrypt"
                                | "gpu_buf_from_arr_f32"
                                | "gpu_buf_from_arr_f64"
                                | "gpu_buf_from_arr_u64"
                                | "gpu_buf_from_buf"
                                | "gpu_buf_read_to_arr_f32"
                                | "gpu_buf_read_to_arr_f64"
                                | "gpu_buf_read_to_arr_u64"
                                | "gpu_buf_read_to_buf"
                                | "gpu_buf_upload"
                                | "gpu_buf_download"
                                | "gpu_dispatch"
                        ) {
                            uses_native_buf_arr = true;
                        }
                        if let Some(spec) = stdlib_intrinsic_spec(callee.as_str()) {
                            used_intrinsics.insert(spec);
                        }
                    }
                    _ => return None,
                }
            }
        }
        reachable.push(f);
    }

    let mut out = String::with_capacity(8192);
    let total_mir_insts: usize = reachable
        .iter()
        .map(|f| f.blocks.iter().map(|b| b.insts.len()).sum::<usize>())
        .sum();
    let fn_inst_counts: Vec<usize> = reachable
        .iter()
        .map(|f| f.blocks.iter().map(|b| b.insts.len()).sum::<usize>())
        .collect();
    let is_tiny_header_fn = |idx: usize| -> bool {
        let f = reachable[idx];
        if f.name == "main"
            || f.export.is_some()
            || fn_addr_targets.contains(f.name.as_str())
            || f.codegen_hints.cold
            || f.codegen_hints.inline == tektite_mir::InlineHint::Never
        {
            return false;
        }
        if matches!(
            f.codegen_hints.inline,
            tektite_mir::InlineHint::Inline | tektite_mir::InlineHint::Always
        ) {
            return fn_inst_counts[idx] <= 240;
        }
        f.blocks.len() <= 6 && fn_inst_counts[idx] <= 60
    };
    let regular_fn_indices: Vec<usize> = (0..reachable.len())
        .filter(|&i| !is_tiny_header_fn(i))
        .collect();
    let sharded_mode =
        !library_mode && max_shards >= 2 && regular_fn_indices.len() >= 3 && total_mir_insts >= 700;
    if !sharded_mode && (reachable.len() > 40 || total_mir_insts > 4000) {
        out.push_str("#define TK_LARGE_TU 1\n");
    }
    out.push_str(
        r#"#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#if !defined(_WIN32) && !defined(__APPLE__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include <math.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef TK_SLICE_DEFINED
#define TK_SLICE_DEFINED
typedef struct {
    const uint8_t* ptr;
    int64_t len;
} TkSlice;
#endif

typedef struct {
    double lo;
    double hi;
} TkF64x2;

typedef struct {
    int64_t lo;
    int64_t hi;
} TkI64x2;

static inline __attribute__((always_inline)) double tk_load_f64_unaligned(const uint8_t* p, int64_t idx) {
    double v;
    memcpy(&v, p + (size_t)idx * sizeof(double), sizeof(double));
    return v;
}

static inline __attribute__((always_inline)) double tk_load_f32_unaligned(const uint8_t* p, int64_t idx) {
    float v;
    memcpy(&v, p + (size_t)idx * sizeof(float), sizeof(float));
    return (double)v;
}

static inline __attribute__((always_inline)) int64_t tk_load_u16_unaligned(const uint8_t* p, int64_t idx) {
    uint16_t v;
    memcpy(&v, p + (size_t)idx * sizeof(uint16_t), sizeof(uint16_t));
    return (int64_t)v;
}

static inline __attribute__((always_inline)) int64_t tk_load_i32_unaligned(const uint8_t* p, int64_t idx) {
    int32_t v;
    memcpy(&v, p + (size_t)idx * sizeof(int32_t), sizeof(int32_t));
    return (int64_t)v;
}

static inline __attribute__((always_inline)) int64_t tk_load_u32_unaligned(const uint8_t* p, int64_t idx) {
    uint32_t v;
    memcpy(&v, p + (size_t)idx * sizeof(uint32_t), sizeof(uint32_t));
    return (int64_t)v;
}

static inline __attribute__((always_inline)) uint64_t tk_buf_lim(int64_t len, int64_t width) {
    return len >= width ? (uint64_t)(len - width + 1) : 0ULL;
}

static inline __attribute__((always_inline)) int64_t tk_load_i64_unaligned(const uint8_t* p, int64_t idx) {
    int64_t v;
    memcpy(&v, p + (size_t)idx * sizeof(int64_t), sizeof(int64_t));
    return v;
}

static inline __attribute__((always_inline)) void tk_store_i64_unaligned(uint8_t* p, int64_t idx, int64_t v) {
    memcpy(p + (size_t)idx * sizeof(int64_t), &v, sizeof(int64_t));
}

static inline __attribute__((always_inline)) void tk_store_f64_unaligned(uint8_t* p, int64_t idx, double v) {
    memcpy(p + (size_t)idx * sizeof(double), &v, sizeof(double));
}

static inline __attribute__((always_inline)) void tk_store_u32_unaligned(uint8_t* p, int64_t idx, int64_t v) {
    uint32_t u = (uint32_t)v;
    memcpy(p + (size_t)idx * sizeof(uint32_t), &u, sizeof(uint32_t));
}

static inline __attribute__((always_inline)) void tk_store_u16_unaligned(uint8_t* p, int64_t idx, int64_t v) {
    uint16_t u = (uint16_t)v;
    memcpy(p + (size_t)idx * sizeof(uint16_t), &u, sizeof(uint16_t));
}

static inline __attribute__((always_inline)) TkF64x2 tk_load_f64x2_unaligned(const uint8_t* p, int64_t idx) {
    TkF64x2 v;
    memcpy(&v.lo, p + (size_t)idx * sizeof(double), sizeof(double));
    memcpy(&v.hi, p + (size_t)(idx + 1) * sizeof(double), sizeof(double));
    return v;
}

static inline __attribute__((always_inline)) TkI64x2 tk_load_i64x2_unaligned(const uint8_t* p, int64_t idx) {
    TkI64x2 v;
    memcpy(&v.lo, p + (size_t)idx * sizeof(int64_t), sizeof(int64_t));
    memcpy(&v.hi, p + (size_t)(idx + 1) * sizeof(int64_t), sizeof(int64_t));
    return v;
}

static inline __attribute__((always_inline)) int64_t tk_bs_load_le(const uint8_t* p, size_t off, size_t sz) {
    if (__builtin_expect(!p, 0)) return 0;
    if (sz == 1) return (int64_t)p[off];
    if (sz == 2) { uint16_t v; memcpy(&v, p + off, 2); return (int64_t)v; }
    if (sz == 4) { uint32_t v; memcpy(&v, p + off, 4); return (int64_t)v; }
    if (sz == 8) { uint64_t v; memcpy(&v, p + off, 8); return (int64_t)v; }
    return 0;
}

static inline __attribute__((always_inline)) int64_t tk_bs_load_be(const uint8_t* p, size_t off, size_t sz) {
    if (__builtin_expect(!p, 0)) return 0;
    if (sz == 1) return (int64_t)p[off];
    if (sz == 2) { uint16_t v; memcpy(&v, p + off, 2); return (int64_t)__builtin_bswap16(v); }
    if (sz == 4) { uint32_t v; memcpy(&v, p + off, 4); return (int64_t)__builtin_bswap32(v); }
    if (sz == 8) { uint64_t v; memcpy(&v, p + off, 8); return (int64_t)__builtin_bswap64(v); }
    return 0;
}

static inline int64_t tk_slice_range_eq(TkSlice hay, int64_t start, int64_t end, TkSlice needle) {
    if (start < 0 || end < start || end > hay.len) return 0;
    int64_t sub_len = end - start;
    if (sub_len != needle.len) return 0;
    if (sub_len == 0) return 1;
    if (!hay.ptr || !needle.ptr) return 0;
    return memcmp(hay.ptr + start, needle.ptr, (size_t)sub_len) == 0 ? 1 : 0;
}

static inline int64_t tk_runtime_bound(int64_t x) {
    __asm__ volatile("" : "+r"(x));
    return x;
}

#define TK_NOINLINE __attribute__((noinline))
#define TK_COLD __attribute__((cold, noinline))
#define TK_HOT __attribute__((hot))
#define TK_ALWAYS_INLINE __attribute__((always_inline))
#if defined(__GNUC__) && !defined(__clang__)
#define TK_NOIPA __attribute__((noipa))
#define TK_COLD_NOIPA __attribute__((cold, noinline, noipa))
#if !defined(__STRICT_ANSI__)
#define TK_THREADED_FN __attribute__((optimize("no-crossjumping", "no-tree-tail-merge")))
#define TK_THREADED_DISPATCH_FN __attribute__((optimize("no-crossjumping", "no-tree-tail-merge")))
#define TK_GIANT_DISPATCH_FN __attribute__((optimize("O2", "no-unroll-loops")))
#else
#define TK_THREADED_FN
#define TK_THREADED_DISPATCH_FN
#define TK_GIANT_DISPATCH_FN
#endif
#else
#define TK_NOIPA TK_NOINLINE
#define TK_COLD_NOIPA TK_COLD
#define TK_THREADED_FN
#define TK_THREADED_DISPATCH_FN
#define TK_GIANT_DISPATCH_FN
#endif
#define TK_TINY_INLINE static inline __attribute__((always_inline))
#ifdef TK_LARGE_TU
#define TK_HOT_INLINE static inline
#define TK_INLINE static inline
#else
#define TK_HOT_INLINE static inline __attribute__((always_inline))
#define TK_INLINE static inline __attribute__((always_inline))
#endif
#if defined(_WIN32)
#define TK_HIDDEN
#else
#define TK_HIDDEN __attribute__((visibility("hidden")))
#endif
#ifdef TK_SHARD_EXTERN
#define TK_GLOBAL(decl, init) extern TK_HIDDEN decl
#define TK_GLOBAL_NOINIT(decl) extern TK_HIDDEN decl
#define TK_FN_VIS extern TK_HIDDEN
#define TK_FN_DEF TK_HIDDEN
#elif defined(TK_SHARD_IMPL)
#define TK_GLOBAL(decl, init) TK_HIDDEN decl = init
#define TK_GLOBAL_NOINIT(decl) TK_HIDDEN decl
#define TK_FN_VIS extern TK_HIDDEN
#define TK_FN_DEF TK_HIDDEN
#else
#define TK_GLOBAL(decl, init) static decl = init
#define TK_GLOBAL_NOINIT(decl) static decl
#define TK_FN_VIS static
#define TK_FN_DEF static
#endif
#if !defined(TK_COLD_RT_DEF)
#define TK_COLD_RT_DEF TK_FN_DEF TK_NOINLINE
#endif

#ifdef TK_SHARD_EXTERN
extern TK_HIDDEN TK_COLD __attribute__((noreturn)) void tk_trap_div0(void);
extern TK_HIDDEN TK_COLD __attribute__((noreturn)) void tk_assert_fail(int64_t line);
extern TK_HIDDEN TK_COLD __attribute__((noreturn)) void tk_assert_eq_fail(int64_t a, int64_t b, int64_t line);
#else
TK_FN_DEF TK_COLD __attribute__((noreturn)) void tk_trap_div0(void) {
    fprintf(stderr, "tektite: division by zero\n");
    exit(1);
}

TK_FN_DEF TK_COLD __attribute__((noreturn)) void tk_assert_fail(int64_t line) {
    fprintf(stderr, "assertion failed at line %lld\n", (long long)line);
    exit(1);
}

TK_FN_DEF TK_COLD __attribute__((noreturn)) void tk_assert_eq_fail(int64_t a, int64_t b, int64_t line) {
    fprintf(stderr, "assert_eq failed at line %lld: %lld != %lld\n", (long long)line, (long long)a, (long long)b);
    exit(1);
}
#endif

static inline int64_t tk_safe_div(int64_t a, int64_t b) {
    if (__builtin_expect(b == 0, 0)) tk_trap_div0();
    if (__builtin_expect(a == (-9223372036854775807LL - 1LL) && b == -1LL, 0)) {
        return a;
    }
    return a / b;
}

static inline int64_t tk_safe_rem(int64_t a, int64_t b) {
    if (__builtin_expect(b == 0, 0)) tk_trap_div0();
    if (__builtin_expect(a == (-9223372036854775807LL - 1LL) && b == -1LL, 0)) {
        return 0LL;
    }
    if (__builtin_expect((((uint64_t)a | (uint64_t)b) >> 32) == 0, 1)) {
        return (int64_t)((uint32_t)a % (uint32_t)b);
    }
    return a % b;
}

static inline int64_t tk_safe_udiv(int64_t a, int64_t b) {
    if (__builtin_expect(b == 0, 0)) tk_trap_div0();
    return (int64_t)((uint64_t)a / (uint64_t)b);
}

static inline int64_t tk_safe_urem(int64_t a, int64_t b) {
    if (__builtin_expect(b == 0, 0)) tk_trap_div0();
    return (int64_t)((uint64_t)a % (uint64_t)b);
}

static inline int64_t tk_f64_to_i64(double x) {
    if (__builtin_expect(isnan(x), 0)) return 0LL;
    if (__builtin_expect(x >= 9223372036854775808.0, 0)) return 9223372036854775807LL;
    if (__builtin_expect(x < -9223372036854775808.0, 0)) return (-9223372036854775807LL - 1LL);
    return (int64_t)x;
}

static inline int64_t tk_f64_to_bits(double x) {
    uint64_t u = 0;
    memcpy(&u, &x, sizeof(u));
    return (int64_t)u;
}

static inline double tk_i64_to_f64_bits(int64_t x) {
    uint64_t u = (uint64_t)x;
    double d = 0.0;
    memcpy(&d, &u, sizeof(d));
    return d;
}

static inline uint64_t tk_rt_clock_now_ns(void) {
#ifdef _WIN32
    struct timespec ts;
    timespec_get(&ts, TIME_UTC);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

static TK_NOINLINE uint64_t tk_c11_rand_u64(void) {
    uint64_t out = 0;
#ifdef __APPLE__
    arc4random_buf(&out, sizeof(out));
    return out;
#else
    FILE* ur = fopen("/dev/urandom", "rb");
    if (ur) {
        size_t n = fread(&out, 1, sizeof(out), ur);
        fclose(ur);
        if (n == sizeof(out)) return out;
    }
#endif
    static uint64_t st = 0;
    if (st == 0) st = tk_rt_clock_now_ns() ^ (uint64_t)(uintptr_t)&st ^ 0x9E3779B97F4A7C15ULL;
    st ^= st >> 12; st ^= st << 25; st ^= st >> 27;
    return st * 2685821657736338717ULL;
}
"#,
    );

    let needs_rt_callback_reg = !fn_addr_targets.is_empty()
        && used_intrinsics.iter().any(|&(sym, _)| {
            matches!(
                sym,
                "tk_rt_web_spawn_workers"
                    | "tk_rt_http_serve_fn"
                    | "tk_rt_bg_interval_start"
                    | "tk_rt_sys_on_signal"
                    | "tk_rt_task_spawn"
                    | "tk_rt_task_race2"
            )
        });
    let uses_buf_str_bridge = reachable.iter().any(|f| {
        f.blocks.iter().flat_map(|b| &b.insts).any(|inst| {
            matches!(
                inst,
                MirInst::Call { callee, .. }
                    if matches!(
                        callee.as_str(),
                        "buf_read_file"
                            | "buf_write_file"
                            | "buf_write_stdout"
                            | "fs_rmdir"
                            | "fs_create_excl"
                            | "fs_mkdir_mode"
                    ) || callee.starts_with("net_")
            )
        })
    });
    let use_native_str_arena = (uses_str_intern
        || used_intrinsics
            .iter()
            .any(|&(sym, _)| is_native_c11_str_sym(sym)))
        && !uses_assets
        && !needs_rt_callback_reg
        && !uses_native_sync
        && !uses_buf_str_bridge
        && !uses_crypto_tls
        && !uses_tls_client
        && !uses_fd_poll
        && used_intrinsics
            .iter()
            .all(|&(sym, _)| is_native_c11_str_sym(sym));

    let uses_rt_threads = library_mode
        || used_intrinsics.iter().any(|&(sym, _)| {
            matches!(
                sym,
                "tk_rt_web_spawn_workers"
                    | "tk_rt_http_serve_fn"
                    | "tk_rt_bg_interval_start"
                    | "tk_rt_sys_on_signal"
                    | "tk_rt_task_spawn"
                    | "tk_rt_task_race2"
            )
        });
    let is_multithreaded = uses_rt_threads || uses_native_sync;
    if is_multithreaded {
        let init_spawned = if uses_rt_threads { "1U" } else { "0U" };
        let _ = writeln!(
            out,
            "#ifndef TK_MT\n#define TK_MT 1\n#endif\n#include <stdatomic.h>\n#ifndef TK_TLS\n#define TK_TLS _Thread_local\n#endif\nTK_GLOBAL(_Atomic uint32_t tk_mt_spawned, {init_spawned});"
        );
    } else {
        out.push_str("#ifndef TK_TLS\n#define TK_TLS\n#endif\n");
    }
    if !library_mode {
        // Ubuntu/Debian `musl-gcc` wraps a glibc-built GCC whose `libgcc_eh.a` calls glibc 2.35+'s
        // `_dl_find_object` (falling back to `dl_iterate_phdr` whenever it returns -1). Providing a
        // weak musl-only fallback lets static musl binaries link cleanly with `apt install musl-tools`.
        out.push_str("#if defined(__linux__) && !defined(__GLIBC__)\n__attribute__((weak, used)) int _dl_find_object(void* addr, void* result) { (void)addr; (void)result; return -1; }\n#endif\n");
    }

    // Emit repr(C) value-struct definitions used by exported functions
    for sname in &used_value_structs {
        if let Some(sinfo) = mir.structs.get(sname) {
            let _ = writeln!(out, "#ifndef TK_STRUCT_DEFINED_{sname}");
            let _ = writeln!(out, "#define TK_STRUCT_DEFINED_{sname}");
            let _ = writeln!(out, "typedef struct {sname} {{");
            for (fname, fty, _) in &sinfo.fields {
                let _ = writeln!(out, "    {} {fname};", c_repr_c_field_ty(fty));
            }
            let _ = writeln!(out, "}} {sname};");
            let _ = writeln!(out, "#endif");
        }
    }
    if !used_value_structs.is_empty() {
        out.push('\n');
    }

    // Emit `extern` declarations for any direct stdlib C-ABI intrinsics called by user code.
    if !use_native_str_arena {
        for &(c_sym, arity) in &used_intrinsics {
            if c_sym == "tk_rt_gpu_reduce_sum_f32" {
                out.push_str(
                    "extern double tk_rt_gpu_reduce_sum_f32(int64_t, int64_t, int64_t);\n",
                );
                continue;
            }
            if c_sym == "tk_rt_gpu_reduce_f64" {
                out.push_str(
                    "extern double tk_rt_gpu_reduce_f64(int64_t, int64_t, int64_t, int64_t, int64_t);\n",
                );
                continue;
            }
            if c_sym == "tk_rt_gpu_axpy_f32" {
                out.push_str(
                    "extern int64_t tk_rt_gpu_axpy_f32(int64_t, int64_t, double, int64_t, int64_t);\n",
                );
                continue;
            }
            if c_sym == "tk_rt_gpu_gemm_f64" || c_sym == "tk_rt_gpu_gemm_f32" {
                let _ = writeln!(
                    out,
                    "extern int64_t {c_sym}(int64_t, int64_t, int64_t, int64_t, int64_t, int64_t, int64_t, double, double);"
                );
                continue;
            }
            if c_sym == "tk_rt_jit_fconst" {
                out.push_str("extern int64_t tk_rt_jit_fconst(int64_t, double);\n");
                continue;
            }
            if c_sym == "tk_rt_jit_call_f64_1" {
                out.push_str("extern double tk_rt_jit_call_f64_1(int64_t, int64_t, double);\n");
                continue;
            }
            if c_sym == "tk_rt_jit_call_f64_2" {
                out.push_str(
                    "extern double tk_rt_jit_call_f64_2(int64_t, int64_t, double, double);\n",
                );
                continue;
            }
            if c_sym == "tk_rt_jit_last_error" {
                out.push_str(
                    "extern int64_t tk_rt_jit_last_error_raw(int64_t, uint8_t*, int64_t);\n",
                );
                continue;
            }
            if matches!(
                c_sym,
                "tk_rt_jit_call_ptr0"
                    | "tk_rt_jit_call_ptr1"
                    | "tk_rt_jit_call_ptr2"
                    | "tk_rt_jit_call_ptr3"
                    | "tk_rt_jit_call_ptr4"
                    | "tk_rt_jit_call_ptr5"
                    | "tk_rt_jit_call_ptr6"
                    | "tk_rt_jit_call_ptr_f64_1"
                    | "tk_rt_jit_call_ptr_f64_2"
            ) {
                continue;
            }
            let _ = write!(out, "extern int64_t {c_sym}(");
            if arity == 0 {
                out.push_str("void");
            } else {
                for i in 0..arity {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    out.push_str("int64_t");
                }
            }
            out.push_str(");\n");
        }
    }
    if uses_str_intern || use_native_str_arena {
        if !use_native_str_arena {
            out.push_str("extern int64_t tk_rt_str_intern(const uint8_t* ptr, size_t len);\n");
            out.push_str("extern int64_t tk_rt_str_new_utf8(const uint8_t* ptr, int64_t len);\n");
        }
        out.push_str(
            "static const char tk_dec_lut[201] = \"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899\";\n\
TK_INLINE size_t tk_fmt_i64(uint8_t* dst, int64_t n) {\n\
    uint8_t tmp[24]; size_t pos = 24; int neg = n < 0;\n\
    uint64_t v = neg ? (0ULL - (uint64_t)n) : (uint64_t)n;\n\
    while (v >= 100ULL) { size_t d = (size_t)((v % 100ULL) * 2ULL); v /= 100ULL; pos -= 2; tmp[pos] = (uint8_t)tk_dec_lut[d]; tmp[pos + 1] = (uint8_t)tk_dec_lut[d + 1]; }\n\
    if (v < 10ULL) { tmp[--pos] = (uint8_t)('0' + (uint8_t)v); }\n\
    else { size_t d = (size_t)(v * 2ULL); pos -= 2; tmp[pos] = (uint8_t)tk_dec_lut[d]; tmp[pos + 1] = (uint8_t)tk_dec_lut[d + 1]; }\n\
    if (neg) tmp[--pos] = (uint8_t)'-';\n\
    size_t len = 24 - pos; memcpy(dst, tmp + pos, len); return len;\n\
}\n",
        );
        if use_native_str_arena {
            out.push_str("#define TK_NATIVE_STR 1\n");
            out.push_str(NATIVE_STR_C11_PREAMBLE);
        }
    }
    let has_non_jit_rt = used_intrinsics
        .iter()
        .any(|&(sym, _)| !sym.starts_with("tk_rt_jit_") || sym == "tk_rt_jit_last_error");
    let tier = if use_native_str_arena
        || (!has_non_jit_rt
            && !uses_str_intern
            && !uses_assets
            && !needs_rt_callback_reg
            && !uses_crypto_tls
            && !uses_tls_client
            && !uses_fd_poll)
    {
        RuntimeTier::None
    } else if used_intrinsics
        .iter()
        .any(|(sym, _)| is_heavy_runtime_sym(sym))
    {
        RuntimeTier::Full
    } else if uses_tls_client
        || used_intrinsics
            .iter()
            .any(|(sym, _)| is_toolbox_runtime_sym(sym))
    {
        RuntimeTier::Core
    } else if uses_assets
        || used_intrinsics
            .iter()
            .any(|(sym, _)| is_web_runtime_sym(sym))
    {
        RuntimeTier::CoreWeb
    } else {
        RuntimeTier::CoreSlim
    };

    if !use_native_str_arena && tier != RuntimeTier::None {
        out.push_str("#ifndef __wasm__\n");
        if tier == RuntimeTier::Full {
            out.push_str("#define TK_HAS_FULL_RUNTIME 1\n");
        }
        out.push_str("#define TK_FULL_STR_FAST 1\n");
        out.push_str(FULL_STR_FAST_C11_PREAMBLE);
        out.push_str("#else\n");
        out.push_str("extern int64_t tk_fstr_new_view(const uint8_t* ptr, int64_t len);\n");
        out.push_str("extern int64_t tk_fstr_new_utf8(const uint8_t* ptr, int64_t len);\n");
        out.push_str("extern int64_t tk_fstr_free(int64_t id);\n");
        out.push_str("extern const uint8_t* tk_fstr_lookup(int64_t id, int64_t* out_len);\n");
        out.push_str("#endif\n");
    }

    if uses_native_buf_arr {
        if !uses_str_intern && !use_native_str_arena && tier != RuntimeTier::None {
            out.push_str("extern int64_t tk_rt_str_intern(const uint8_t* ptr, size_t len);\n");
        }
        if tier != RuntimeTier::None {
            out.push_str("#define TK_HAS_RT_DROP 1\n");
            out.push_str("extern int64_t tk_rt_drop_handle(int64_t kind, int64_t id);\n");
            out.push_str("extern int64_t tk_rt_live_handles(void);\n");
            out.push_str("extern int64_t tk_rt_str_new_raw(const uint8_t* ptr, int64_t len);\n");
            out.push_str("extern int64_t tk_rt_str_ptr(int64_t id);\n");
            out.push_str("extern int64_t tk_rt_str_len(int64_t id);\n");
        }
        if uses_simd {
            out.push_str("#define TK_NEED_SIMD 1\n");
        }
        if uses_buf_fs {
            out.push_str("#define TK_NEED_BUF_FS 1\n");
        }
        if uses_crc32 {
            out.push_str("#define TK_NEED_CRC32 1\n");
        }
        if uses_net {
            out.push_str("#define TK_NEED_NET 1\n");
            if !sharded_mode {
                out.push_str("#define TK_NEED_WINSOCK 1\n");
            }
        }
        if uses_fd_poll {
            out.push_str("#define TK_NEED_FD_POLL 1\n");
            out.push_str(
                "extern int64_t tk_rt_fd_poll_raw(const int64_t* ptr, int64_t len, int64_t timeout_ms);\n",
            );
        }
        out.push_str(NATIVE_BUF_ARR_C11_PREAMBLE);
        if uses_net {
            if sharded_mode {
                out.push_str(NATIVE_NET_POLL_EXTERN_DECLS);
            } else {
                out.push_str(NATIVE_NET_POLL_C11_PREAMBLE);
            }
        }
        if uses_native_composite {
            out.push_str("#define TK_COMPOSITE_SELECTIVE 1\n");
            if uses_comp_obj {
                out.push_str("#define TK_NEED_OBJ 1\n");
            }
            if uses_comp_enum {
                out.push_str("#define TK_NEED_ENUM 1\n");
            }
            if uses_comp_vec {
                out.push_str("#define TK_NEED_VEC 1\n");
            }
            if uses_comp_map {
                out.push_str("#define TK_NEED_MAP 1\n");
            }
            if uses_comp_soa {
                out.push_str("#define TK_NEED_SOA 1\n");
            }
            if uses_comp_skeymap {
                out.push_str("#define TK_NEED_SKEYMAP 1\n");
            }
            out.push_str(NATIVE_COMPOSITE_C11_PREAMBLE);
        }
        if uses_native_sync {
            out.push_str(NATIVE_SYNC_C11_PREAMBLE);
        }
        if uses_crypto_tls {
            if sharded_mode {
                out.push_str(NATIVE_CRYPTO_TLS_EXTERN_DECLS);
            } else {
                out.push_str(NATIVE_CRYPTO_TLS_C11_PREAMBLE);
            }
        }
        if tier == RuntimeTier::Full {
            if used_intrinsics
                .iter()
                .any(|(s, _)| *s == "tk_rt_sqlite_bind_buf")
            {
                out.push_str(
                    "extern int64_t tk_rt_sqlite_bind_str_raw(int64_t stmt_id, int64_t idx, const uint8_t* ptr, int64_t len);\n\
static inline int64_t tk_c11_sqlite_bind_buf(int64_t stmt_id, int64_t idx, int64_t buf_h, int64_t off, int64_t len) {\n\
    if (off < 0 || len <= 0) return tk_rt_sqlite_bind_str_raw(stmt_id, idx, NULL, 0);\n\
    TkBuf* b = tk_buf_lookup(buf_h);\n\
    if (__builtin_expect(!b || off >= b->len, 0)) return tk_rt_sqlite_bind_str_raw(stmt_id, idx, NULL, 0);\n\
    int64_t avail = b->len - off;\n\
    int64_t n = len < avail ? len : avail;\n\
    return tk_rt_sqlite_bind_str_raw(stmt_id, idx, b->ptr + off, n);\n\
}\n\
#define tk_rt_sqlite_bind_buf tk_c11_sqlite_bind_buf\n",
                );
            }
            if used_intrinsics
                .iter()
                .any(|(s, _)| *s == "tk_rt_sqlite_col_to_buf")
            {
                out.push_str(
                    "extern int64_t tk_rt_sqlite_col_copy_raw(int64_t stmt_id, int64_t col, uint8_t* dst, int64_t cap);\n\
static inline int64_t tk_c11_sqlite_col_to_buf(int64_t stmt_id, int64_t col, int64_t dst_buf) {\n\
    TkBuf* b = tk_buf_lookup(dst_buf);\n\
    if (__builtin_expect(!b, 0)) return -1;\n\
    int64_t rem = b->cap - b->len;\n\
    int64_t n = tk_rt_sqlite_col_copy_raw(stmt_id, col, rem > 0 ? (b->ptr + b->len) : NULL, rem);\n\
    if (n <= 0) return n;\n\
    if (__builtin_expect(n > rem, 0)) {\n\
        tk_buf_grow(b, b->len + n);\n\
        n = tk_rt_sqlite_col_copy_raw(stmt_id, col, b->ptr + b->len, b->cap - b->len);\n\
        if (n < 0) return n;\n\
    }\n\
    b->len += n;\n\
    return n;\n\
}\n\
#define tk_rt_sqlite_col_to_buf tk_c11_sqlite_col_to_buf\n",
                );
            }
            if used_intrinsics
                .iter()
                .any(|(s, _)| *s == "tk_rt_regex_find_bounds_buf")
            {
                out.push_str(
                    "extern int64_t tk_rt_regex_find_bounds_raw(int64_t re_id, const uint8_t* ptr, int64_t len, int64_t start);\n\
static inline int64_t tk_c11_regex_find_bounds_buf(int64_t re_id, int64_t buf_h, int64_t off, int64_t len, int64_t start) {\n\
    if (off < 0 || len < 0) return -1;\n\
    TkBuf* b = tk_buf_lookup(buf_h);\n\
    if (__builtin_expect(!b, 0)) return -1;\n\
    int64_t st = off < b->len ? off : b->len;\n\
    int64_t avail = b->len - st;\n\
    int64_t n = len < avail ? len : avail;\n\
    return tk_rt_regex_find_bounds_raw(re_id, b->ptr ? (b->ptr + st) : NULL, n, start);\n\
}\n\
#define tk_rt_regex_find_bounds_buf tk_c11_regex_find_bounds_buf\n",
                );
            }
            if used_intrinsics
                .iter()
                .any(|(s, _)| *s == "tk_rt_regex_is_match_buf")
            {
                out.push_str(
                    "extern int64_t tk_rt_regex_is_match_raw(int64_t re_id, const uint8_t* ptr, int64_t len);\n\
static inline int64_t tk_c11_regex_is_match_buf(int64_t re_id, int64_t buf_h, int64_t off, int64_t len) {\n\
    if (off < 0 || len < 0) return 0;\n\
    TkBuf* b = tk_buf_lookup(buf_h);\n\
    if (__builtin_expect(!b, 0)) return 0;\n\
    int64_t st = off < b->len ? off : b->len;\n\
    int64_t avail = b->len - st;\n\
    int64_t n = len < avail ? len : avail;\n\
    return tk_rt_regex_is_match_raw(re_id, b->ptr ? (b->ptr + st) : NULL, n);\n\
}\n\
#define tk_rt_regex_is_match_buf tk_c11_regex_is_match_buf\n",
                );
            }
            if used_intrinsics
                .iter()
                .any(|(s, _)| *s == "tk_rt_regex_find_all_bounds_buf")
            {
                out.push_str(
                    "extern int64_t tk_rt_regex_find_all_bounds_raw(int64_t re_id, const uint8_t* ptr, int64_t len, int64_t* out_pairs, int64_t out_cap);\n\
static inline int64_t tk_c11_regex_find_all_bounds_buf(int64_t re_id, int64_t buf_h, int64_t off, int64_t len, int64_t out_arr_h) {\n\
    if (off < 0 || len < 0) return 0;\n\
    TkBuf* b = tk_buf_lookup(buf_h);\n\
    TkArr* a = tk_arr_lookup(out_arr_h);\n\
    if (__builtin_expect(!b || !a, 0)) return 0;\n\
    a->len = 0;\n\
    int64_t st = off < b->len ? off : b->len;\n\
    int64_t avail = b->len - st;\n\
    int64_t n = len < avail ? len : avail;\n\
    const uint8_t* base = b->ptr ? (b->ptr + st) : NULL;\n\
    int64_t stack_pairs[512];\n\
    int64_t total = 0;\n\
    int64_t cur = 0;\n\
    while (cur <= n) {\n\
        int64_t got = tk_rt_regex_find_all_bounds_raw(re_id, base ? (base + cur) : NULL, n - cur, stack_pairs, 512);\n\
        if (got <= 0) break;\n\
        int64_t need = a->len + got * 2;\n\
        if (need > a->cap) tk_arr_grow(a, need);\n\
        for (int64_t i = 0; i < got * 2; i++) {\n\
            a->ptr[a->len++] = stack_pairs[i] + cur;\n\
        }\n\
        total += got;\n\
        if (got < 256) break;\n\
        int64_t last_end = stack_pairs[got * 2 - 1];\n\
        if (last_end <= 0) cur += 1;\n\
        else cur += last_end;\n\
        if (cur >= n) break;\n\
    }\n\
    return total;\n\
}\n\
#define tk_rt_regex_find_all_bounds_buf tk_c11_regex_find_all_bounds_buf\n",
                );
            }
            if used_intrinsics
                .iter()
                .any(|(s, _)| *s == "tk_rt_regex_find_bounds_anchored_buf")
            {
                out.push_str(
                    "extern int64_t tk_rt_regex_find_bounds_anchored_raw(int64_t re_id, const uint8_t* ptr, int64_t len, int64_t start_pos);\n\
static inline int64_t tk_c11_regex_find_bounds_anchored_buf(int64_t re_id, int64_t buf_h, int64_t off, int64_t len, int64_t start_pos) {\n\
    if (off < 0 || len < 0 || start_pos < 0) return -1;\n\
    TkBuf* b = tk_buf_lookup(buf_h);\n\
    if (__builtin_expect(!b, 0)) return -1;\n\
    int64_t st = off < b->len ? off : b->len;\n\
    int64_t avail = b->len - st;\n\
    int64_t n = len < avail ? len : avail;\n\
    if (start_pos > n) return -1;\n\
    return tk_rt_regex_find_bounds_anchored_raw(re_id, b->ptr ? (b->ptr + st) : NULL, n, start_pos);\n\
}\n\
#define tk_rt_regex_find_bounds_anchored_buf tk_c11_regex_find_bounds_anchored_buf\n",
                );
            }
            if used_intrinsics.iter().any(|(s, _)| {
                *s == "tk_rt_regex_captures_bounds_buf"
                    || *s == "tk_rt_regex_captures_bounds_anchored_buf"
            }) {
                out.push_str(
                    "extern int64_t tk_rt_regex_captures_bounds_raw(int64_t re_id, const uint8_t* ptr, int64_t len, int64_t start_pos, int64_t anchored, int64_t* out_pairs, int64_t out_cap);\n\
static inline int64_t tk_c11_regex_captures_bounds_impl(int64_t re_id, int64_t buf_h, int64_t off, int64_t len, int64_t start_pos, int64_t anchored, int64_t out_arr_h) {\n\
    TkArr* a = tk_arr_lookup(out_arr_h);\n\
    if (a) a->len = 0;\n\
    if (off < 0 || len < 0 || start_pos < 0 || !a) return 0;\n\
    TkBuf* b = tk_buf_lookup(buf_h);\n\
    if (__builtin_expect(!b, 0)) return 0;\n\
    int64_t st = off < b->len ? off : b->len;\n\
    int64_t avail = b->len - st;\n\
    int64_t n = len < avail ? len : avail;\n\
    if (start_pos > n) return 0;\n\
    const uint8_t* base = b->ptr ? (b->ptr + st) : NULL;\n\
    int64_t stack_pairs[256];\n\
    int64_t ng = tk_rt_regex_captures_bounds_raw(re_id, base, n, start_pos, anchored, stack_pairs, 256);\n\
    if (ng <= 0) return 0;\n\
    int64_t need = ng * 2;\n\
    if (need > a->cap) tk_arr_grow(a, need);\n\
    if (need <= 256) {\n\
        memcpy(a->ptr, stack_pairs, (size_t)need * sizeof(int64_t));\n\
    } else {\n\
        (void)tk_rt_regex_captures_bounds_raw(re_id, base, n, start_pos, anchored, a->ptr, need);\n\
    }\n\
    a->len = need;\n\
    return ng;\n\
}\n\
static inline int64_t tk_c11_regex_captures_bounds_buf(int64_t re_id, int64_t buf_h, int64_t off, int64_t len, int64_t start_pos, int64_t out_arr_h) {\n\
    return tk_c11_regex_captures_bounds_impl(re_id, buf_h, off, len, start_pos, 0, out_arr_h);\n\
}\n\
static inline int64_t tk_c11_regex_captures_bounds_anchored_buf(int64_t re_id, int64_t buf_h, int64_t off, int64_t len, int64_t start_pos, int64_t out_arr_h) {\n\
    return tk_c11_regex_captures_bounds_impl(re_id, buf_h, off, len, start_pos, 1, out_arr_h);\n\
}\n\
#define tk_rt_regex_captures_bounds_buf tk_c11_regex_captures_bounds_buf\n\
#define tk_rt_regex_captures_bounds_anchored_buf tk_c11_regex_captures_bounds_anchored_buf\n",
                );
            }
            if used_intrinsics
                .iter()
                .any(|(s, _)| *s == "tk_rt_regex_replace_all_buf")
            {
                out.push_str(
                    "extern int64_t tk_rt_regex_replace_all_raw(int64_t re_id, const uint8_t* src_ptr, int64_t src_len, const uint8_t* repl_ptr, int64_t repl_len, uint8_t* dst_ptr, int64_t dst_cap);\n\
static inline int64_t tk_c11_regex_replace_all_buf(int64_t re_id, int64_t src_h, int64_t off, int64_t len, int64_t repl_h, int64_t roff, int64_t rlen, int64_t dst_h) {\n\
    if (off < 0 || len < 0 || roff < 0 || rlen < 0) return -1;\n\
    TkBuf* sb = tk_buf_lookup(src_h);\n\
    TkBuf* rb = tk_buf_lookup(repl_h);\n\
    TkBuf* db = tk_buf_lookup(dst_h);\n\
    if (__builtin_expect(!sb || !rb || !db, 0)) return -1;\n\
    int64_t sst = off < sb->len ? off : sb->len;\n\
    int64_t sn = len < (sb->len - sst) ? len : (sb->len - sst);\n\
    int64_t rst = roff < rb->len ? roff : rb->len;\n\
    int64_t rn = rlen < (rb->len - rst) ? rlen : (rb->len - rst);\n\
    int64_t hint = sn + 64;\n\
    if (hint > db->cap - db->len) { tk_buf_grow(db, db->len + hint); sb = tk_buf_lookup(src_h); rb = tk_buf_lookup(repl_h); if (!sb || !rb) return -1; }\n\
    int64_t rem = db->cap - db->len;\n\
    int64_t need = tk_rt_regex_replace_all_raw(re_id, sb->ptr ? (sb->ptr + sst) : NULL, sn, rb->ptr ? (rb->ptr + rst) : NULL, rn, rem > 0 ? (db->ptr + db->len) : NULL, rem);\n\
    if (need < 0) return need;\n\
    if (__builtin_expect(need > rem, 0)) {\n\
        tk_buf_grow(db, db->len + need);\n\
        sb = tk_buf_lookup(src_h); rb = tk_buf_lookup(repl_h);\n\
        need = tk_rt_regex_replace_all_raw(re_id, sb && sb->ptr ? (sb->ptr + sst) : NULL, sn, rb && rb->ptr ? (rb->ptr + rst) : NULL, rn, db->ptr + db->len, db->cap - db->len);\n\
        if (need < 0) return need;\n\
    }\n\
    db->len += need;\n\
    return need;\n\
}\n\
#define tk_rt_regex_replace_all_buf tk_c11_regex_replace_all_buf\n",
                );
            }
            if used_intrinsics
                .iter()
                .any(|(s, _)| *s == "tk_rt_df_read_parquet_bytes")
            {
                out.push_str(
                    "extern int64_t tk_rt_df_read_parquet_raw(const uint8_t* ptr, int64_t len, int64_t cols_id, int64_t max_rows);\n\
static inline int64_t tk_c11_df_read_parquet_bytes(int64_t buf_h, int64_t cols_id, int64_t max_rows) {\n\
    TkBuf* sb = tk_buf_lookup(buf_h);\n\
    if (!sb || !sb->ptr || sb->len <= 0) return 0;\n\
    return tk_rt_df_read_parquet_raw(sb->ptr, sb->len, cols_id, max_rows);\n\
}\n\
#define tk_rt_df_read_parquet_bytes tk_c11_df_read_parquet_bytes\n",
                );
            }
            if used_intrinsics
                .iter()
                .any(|(s, _)| *s == "tk_rt_df_to_arrow_ipc_buf")
            {
                out.push_str(
                    "extern int64_t tk_rt_df_to_arrow_ipc_raw(int64_t tbl_id, int64_t off, int64_t lim, uint8_t* dst_ptr, int64_t dst_cap);\n\
static inline int64_t tk_c11_df_to_arrow_ipc_buf(int64_t tbl_id, int64_t off, int64_t lim, int64_t out_buf_h) {\n\
    TkBuf* db = tk_buf_lookup(out_buf_h);\n\
    if (__builtin_expect(!db, 0)) return -1;\n\
    int64_t rem = db->cap - db->len;\n\
    int64_t need = tk_rt_df_to_arrow_ipc_raw(tbl_id, off, lim, rem > 0 ? (db->ptr + db->len) : NULL, rem);\n\
    if (need < 0) return need;\n\
    if (__builtin_expect(need > rem, 0)) {\n\
        tk_buf_grow(db, db->len + need);\n\
        need = tk_rt_df_to_arrow_ipc_raw(tbl_id, off, lim, db->ptr + db->len, db->cap - db->len);\n\
        if (need < 0) return need;\n\
    }\n\
    db->len += need;\n\
    return need;\n\
}\n\
#define tk_rt_df_to_arrow_ipc_buf tk_c11_df_to_arrow_ipc_buf\n",
                );
            }
            if used_intrinsics
                .iter()
                .any(|(s, _)| *s == "tk_rt_df_add_col_i64_arr")
            {
                out.push_str(
                    "extern int64_t tk_rt_df_add_col_i64_raw(int64_t tbl_id, int64_t name_id, const int64_t* ptr, int64_t len);\n\
static inline int64_t tk_c11_df_add_col_i64_arr(int64_t tbl_id, int64_t name_id, int64_t arr_h, int64_t off, int64_t len) {\n\
    if (off < 0 || len < 0) return -1;\n\
    TkArr* a = tk_arr_lookup(arr_h);\n\
    if (!a || off > a->len) return -1;\n\
    int64_t n = len < (a->len - off) ? len : (a->len - off);\n\
    return tk_rt_df_add_col_i64_raw(tbl_id, name_id, n > 0 ? (a->ptr + off) : NULL, n);\n\
}\n\
#define tk_rt_df_add_col_i64_arr tk_c11_df_add_col_i64_arr\n",
                );
            }
            if used_intrinsics
                .iter()
                .any(|(s, _)| *s == "tk_rt_df_add_col_f64_arr")
            {
                out.push_str(
                    "extern int64_t tk_rt_df_add_col_f64_raw(int64_t tbl_id, int64_t name_id, const int64_t* ptr, int64_t len);\n\
static inline int64_t tk_c11_df_add_col_f64_arr(int64_t tbl_id, int64_t name_id, int64_t arr_h, int64_t off, int64_t len) {\n\
    if (off < 0 || len < 0) return -1;\n\
    TkArr* a = tk_arr_lookup(arr_h);\n\
    if (!a || off > a->len) return -1;\n\
    int64_t n = len < (a->len - off) ? len : (a->len - off);\n\
    return tk_rt_df_add_col_f64_raw(tbl_id, name_id, n > 0 ? (a->ptr + off) : NULL, n);\n\
}\n\
#define tk_rt_df_add_col_f64_arr tk_c11_df_add_col_f64_arr\n",
                );
            }
            if used_intrinsics
                .iter()
                .any(|(s, _)| *s == "tk_rt_df_col_to_arr_i64")
            {
                out.push_str(
                    "extern int64_t tk_rt_df_col_to_arr_i64_raw(int64_t tbl_id, int64_t col_idx, int64_t* dst_ptr, int64_t cap);\n\
static inline int64_t tk_c11_df_col_to_arr_i64(int64_t tbl_id, int64_t col_idx, int64_t dst_arr) {\n\
    TkArr* a = tk_arr_lookup(dst_arr);\n\
    if (!a) return -1;\n\
    int64_t need = tk_rt_df_col_to_arr_i64_raw(tbl_id, col_idx, a->cap > 0 ? a->ptr : NULL, a->cap);\n\
    if (need < 0) return need;\n\
    if (need > a->cap) {\n\
        tk_arr_grow(a, need);\n\
        need = tk_rt_df_col_to_arr_i64_raw(tbl_id, col_idx, a->ptr, a->cap);\n\
        if (need < 0) return need;\n\
    }\n\
    a->len = need;\n\
    return need;\n\
}\n\
#define tk_rt_df_col_to_arr_i64 tk_c11_df_col_to_arr_i64\n",
                );
            }
            if used_intrinsics
                .iter()
                .any(|(s, _)| *s == "tk_rt_df_col_to_arr_f64")
            {
                out.push_str(
                    "extern int64_t tk_rt_df_col_to_arr_f64_raw(int64_t tbl_id, int64_t col_idx, int64_t* dst_ptr, int64_t cap);\n\
static inline int64_t tk_c11_df_col_to_arr_f64(int64_t tbl_id, int64_t col_idx, int64_t dst_arr) {\n\
    TkArr* a = tk_arr_lookup(dst_arr);\n\
    if (!a) return -1;\n\
    int64_t need = tk_rt_df_col_to_arr_f64_raw(tbl_id, col_idx, a->cap > 0 ? a->ptr : NULL, a->cap);\n\
    if (need < 0) return need;\n\
    if (need > a->cap) {\n\
        tk_arr_grow(a, need);\n\
        need = tk_rt_df_col_to_arr_f64_raw(tbl_id, col_idx, a->ptr, a->cap);\n\
        if (need < 0) return need;\n\
    }\n\
    a->len = need;\n\
    return need;\n\
}\n\
#define tk_rt_df_col_to_arr_f64 tk_c11_df_col_to_arr_f64\n",
                );
            }
            if used_intrinsics
                .iter()
                .any(|(s, _)| *s == "tk_rt_gpu_buf_from_arr_f32")
            {
                out.push_str(
                    "extern int64_t tk_rt_gpu_buf_from_arr_f32_raw(int64_t dev, const int64_t* ptr, int64_t len);\n\
static inline int64_t tk_c11_gpu_buf_from_arr_f32(int64_t dev, int64_t arr_h, int64_t off, int64_t len) {\n\
    if (off < 0 || len <= 0) return 0;\n\
    TkArr* a = tk_arr_lookup(arr_h);\n\
    if (!a || !a->ptr || off >= a->len) return 0;\n\
    int64_t n = len < (a->len - off) ? len : (a->len - off);\n\
    return tk_rt_gpu_buf_from_arr_f32_raw(dev, a->ptr + off, n);\n\
}\n\
#define tk_rt_gpu_buf_from_arr_f32 tk_c11_gpu_buf_from_arr_f32\n",
                );
            }
            if used_intrinsics.iter().any(|(s, _)| {
                *s == "tk_rt_gpu_buf_from_arr_f64" || *s == "tk_rt_gpu_buf_from_arr_u64"
            }) {
                out.push_str(
                    "extern int64_t tk_rt_gpu_buf_from_bytes_raw(int64_t dev, const uint8_t* ptr, int64_t len);\n\
static inline int64_t tk_c11_gpu_buf_from_arr_words(int64_t dev, int64_t arr_h, int64_t off, int64_t len) {\n\
    if (off < 0 || len <= 0) return 0;\n\
    TkArr* a = tk_arr_lookup(arr_h);\n\
    if (!a || !a->ptr || off >= a->len) return 0;\n\
    int64_t n = len < (a->len - off) ? len : (a->len - off);\n\
    return tk_rt_gpu_buf_from_bytes_raw(dev, (const uint8_t*)(a->ptr + off), n * 8);\n\
}\n\
#define tk_rt_gpu_buf_from_arr_f64 tk_c11_gpu_buf_from_arr_words\n\
#define tk_rt_gpu_buf_from_arr_u64 tk_c11_gpu_buf_from_arr_words\n",
                );
            }
            if used_intrinsics
                .iter()
                .any(|(s, _)| *s == "tk_rt_gpu_buf_from_buf")
            {
                out.push_str(
                    "extern int64_t tk_rt_gpu_buf_from_bytes_raw(int64_t dev, const uint8_t* ptr, int64_t len);\n\
static inline int64_t tk_c11_gpu_buf_from_buf(int64_t dev, int64_t buf_h, int64_t off, int64_t len) {\n\
    if (off < 0 || len <= 0) return 0;\n\
    TkBuf* b = tk_buf_lookup(buf_h);\n\
    if (!b || !b->ptr || off >= b->len) return 0;\n\
    int64_t n = len < (b->len - off) ? len : (b->len - off);\n\
    return tk_rt_gpu_buf_from_bytes_raw(dev, b->ptr + off, n);\n\
}\n\
#define tk_rt_gpu_buf_from_buf tk_c11_gpu_buf_from_buf\n",
                );
            }
            if used_intrinsics
                .iter()
                .any(|(s, _)| *s == "tk_rt_gpu_buf_read_to_arr_f32")
            {
                out.push_str(
                    "extern int64_t tk_rt_gpu_buf_read_to_arr_f32_raw(int64_t dev, int64_t gbuf, int64_t* dst_ptr, int64_t len);\n\
static inline int64_t tk_c11_gpu_buf_read_to_arr_f32(int64_t dev, int64_t gbuf, int64_t dst_arr, int64_t off, int64_t len) {\n\
    if (off < 0 || len <= 0) return 0;\n\
    TkArr* a = tk_arr_lookup(dst_arr);\n\
    if (!a) return 0;\n\
    if (off + len > a->len) { tk_arr_resize(dst_arr, off + len); a = tk_arr_lookup(dst_arr); if (!a || !a->ptr) return 0; }\n\
    return tk_rt_gpu_buf_read_to_arr_f32_raw(dev, gbuf, a->ptr + off, len);\n\
}\n\
#define tk_rt_gpu_buf_read_to_arr_f32 tk_c11_gpu_buf_read_to_arr_f32\n",
                );
            }
            if used_intrinsics.iter().any(|(s, _)| {
                *s == "tk_rt_gpu_buf_read_to_arr_f64" || *s == "tk_rt_gpu_buf_read_to_arr_u64"
            }) {
                out.push_str(
                    "extern int64_t tk_rt_gpu_buf_download_raw(int64_t dev, int64_t gbuf, uint8_t* dst_ptr, int64_t nbytes);\n\
static inline int64_t tk_c11_gpu_buf_read_to_arr_words(int64_t dev, int64_t gbuf, int64_t dst_arr, int64_t off, int64_t len) {\n\
    if (off < 0 || len <= 0) return 0;\n\
    TkArr* a = tk_arr_lookup(dst_arr);\n\
    if (!a) return 0;\n\
    if (off + len > a->len) { tk_arr_resize(dst_arr, off + len); a = tk_arr_lookup(dst_arr); if (!a || !a->ptr) return 0; }\n\
    int64_t got = tk_rt_gpu_buf_download_raw(dev, gbuf, (uint8_t*)(a->ptr + off), len * 8);\n\
    return got > 0 ? (got / 8) : 0;\n\
}\n\
#define tk_rt_gpu_buf_read_to_arr_f64 tk_c11_gpu_buf_read_to_arr_words\n\
#define tk_rt_gpu_buf_read_to_arr_u64 tk_c11_gpu_buf_read_to_arr_words\n",
                );
            }
            if used_intrinsics
                .iter()
                .any(|(s, _)| *s == "tk_rt_gpu_buf_read_to_buf")
            {
                out.push_str(
                    "extern int64_t tk_rt_gpu_buf_read_raw(int64_t dev, int64_t gbuf, uint8_t* dst_ptr, int64_t dst_cap);\n\
static inline int64_t tk_c11_gpu_buf_read_to_buf(int64_t dev, int64_t gbuf, int64_t dst_buf) {\n\
    TkBuf* db = tk_buf_lookup(dst_buf);\n\
    if (!db) return -1;\n\
    int64_t rem = db->cap - db->len;\n\
    int64_t need = tk_rt_gpu_buf_read_raw(dev, gbuf, rem > 0 ? (db->ptr + db->len) : NULL, rem);\n\
    if (need < 0) return need;\n\
    if (need > rem) {\n\
        tk_buf_grow(db, db->len + need);\n\
        need = tk_rt_gpu_buf_read_raw(dev, gbuf, db->ptr + db->len, db->cap - db->len);\n\
        if (need < 0) return need;\n\
    }\n\
    db->len += need;\n\
    return need;\n\
}\n\
#define tk_rt_gpu_buf_read_to_buf tk_c11_gpu_buf_read_to_buf\n",
                );
            }
            if used_intrinsics
                .iter()
                .any(|(s, _)| *s == "tk_rt_gpu_buf_upload")
            {
                out.push_str(
                    "extern int64_t tk_rt_gpu_buf_upload_raw(int64_t dev, int64_t gbuf, const uint8_t* ptr, int64_t len);\n\
static inline int64_t tk_c11_gpu_buf_upload(int64_t dev, int64_t gbuf, int64_t host_buf, int64_t off, int64_t nbytes) {\n\
    if (off < 0 || nbytes <= 0) return 0;\n\
    TkBuf* b = tk_buf_lookup(host_buf);\n\
    if (!b || !b->ptr || off >= b->len) return 0;\n\
    int64_t n = nbytes < (b->len - off) ? nbytes : (b->len - off);\n\
    return tk_rt_gpu_buf_upload_raw(dev, gbuf, b->ptr + off, n);\n\
}\n\
#define tk_rt_gpu_buf_upload tk_c11_gpu_buf_upload\n",
                );
            }
            if used_intrinsics
                .iter()
                .any(|(s, _)| *s == "tk_rt_gpu_buf_download")
            {
                out.push_str(
                    "extern int64_t tk_rt_gpu_buf_download_raw(int64_t dev, int64_t gbuf, uint8_t* dst_ptr, int64_t nbytes);\n\
static inline int64_t tk_c11_gpu_buf_download(int64_t dev, int64_t host_buf, int64_t off, int64_t gbuf, int64_t nbytes) {\n\
    if (off < 0 || nbytes <= 0) return 0;\n\
    TkBuf* b = tk_buf_lookup(host_buf);\n\
    if (!b) return 0;\n\
    if (off + nbytes > b->cap) tk_buf_grow(b, off + nbytes);\n\
    int64_t got = tk_rt_gpu_buf_download_raw(dev, gbuf, b->ptr + off, nbytes);\n\
    if (got > 0 && off + got > b->len) b->len = off + got;\n\
    return got;\n\
}\n\
#define tk_rt_gpu_buf_download tk_c11_gpu_buf_download\n",
                );
            }
            if used_intrinsics
                .iter()
                .any(|(s, _)| *s == "tk_rt_gpu_dispatch")
            {
                out.push_str(
                    "extern int64_t tk_rt_gpu_dispatch_raw(int64_t dev, int64_t kern, const int64_t* bptr, int64_t blen, const uint8_t* uptr, int64_t ulen, int64_t gx, int64_t gy, int64_t gz);\n\
static inline int64_t tk_c11_gpu_dispatch(int64_t dev, int64_t kern, int64_t bind_arr, int64_t uni_buf, int64_t gx, int64_t gy, int64_t gz) {\n\
    TkArr* ba = tk_arr_lookup(bind_arr);\n\
    if (!ba || !ba->ptr || ba->len <= 0) return 0;\n\
    TkBuf* ub = uni_buf > 0 ? tk_buf_lookup(uni_buf) : NULL;\n\
    return tk_rt_gpu_dispatch_raw(dev, kern, ba->ptr, ba->len, ub ? ub->ptr : NULL, ub ? ub->len : 0, gx, gy, gz);\n\
}\n\
#define tk_rt_gpu_dispatch tk_c11_gpu_dispatch\n",
                );
            }
            if used_intrinsics
                .iter()
                .any(|(s, _)| *s == "tk_rt_web_router_match_buf")
            {
                out.push_str(
                    "extern int64_t tk_rt_web_router_match_raw(int64_t r, int64_t method_id, const uint8_t* path_ptr, int64_t path_len, int64_t* out_spans, int64_t max_spans, int64_t* out_written);\n\
typedef struct {\n\
    uint8_t kind; /* 0 = lit, 1 = param, 2 = wild */\n\
    uint16_t off;\n\
    uint16_t len;\n\
} TkC11RSeg;\n\
typedef struct {\n\
    int64_t method_id;\n\
    int64_t route_id;\n\
    uint8_t nsegs;\n\
    uint8_t is_exact;\n\
    TkC11RSeg segs[16];\n\
    uint8_t lit[256];\n\
} TkC11Route;\n\
typedef struct {\n\
#ifdef TK_MT\n\
    _Atomic int64_t router_id;\n\
    _Atomic uint32_t nroutes;\n\
    _Atomic uint8_t fallback;\n\
    _Atomic uint8_t has_exact;\n\
#else\n\
    int64_t router_id;\n\
    uint32_t nroutes;\n\
    uint8_t fallback;\n\
    uint8_t has_exact;\n\
#endif\n\
    TkC11Route routes[64];\n\
} TkC11Router;\n\
TK_GLOBAL_NOINIT(TkC11Router tk_c11_routers[64]);\n\
#ifdef TK_MT\n\
TK_GLOBAL(_Atomic int tk_c11_router_lock, 0);\n\
static inline void tk_c11_router_wlock(void) {\n\
    while (atomic_exchange_explicit(&tk_c11_router_lock, 1, memory_order_acquire) != 0) {}\n\
}\n\
static inline void tk_c11_router_wunlock(void) {\n\
    atomic_store_explicit(&tk_c11_router_lock, 0, memory_order_release);\n\
}\n\
#else\n\
static inline void tk_c11_router_wlock(void) {}\n\
static inline void tk_c11_router_wunlock(void) {}\n\
#endif\n\
static inline int64_t tk_c11_web_router_add_id(int64_t r, int64_t method_id, int64_t pat_str, int64_t route_id) {\n\
    int64_t res = (tk_rt_web_router_add_id)(r, method_id, pat_str, route_id);\n\
    if (r <= 0) return res;\n\
    uint8_t pbuf[256];\n\
    int64_t plen = 0;\n\
#ifdef TK_FULL_STR_FAST\n\
    { int64_t fn = 0; const uint8_t* fp = tk_fstr_lookup(pat_str, &fn);\n\
      if (fp) { if (fn >= 256) { plen = -1; } else { if (fn > 0) memcpy(pbuf, fp, (size_t)fn); plen = fn; } }\n\
      else { plen = tk_rt_str_copy_to_buf(pat_str, pbuf, 255); } }\n\
#else\n\
    plen = tk_rt_str_copy_to_buf(pat_str, pbuf, 255);\n\
#endif\n\
    tk_c11_router_wlock();\n\
    TkC11Router* rt = &tk_c11_routers[(uint64_t)r & 63U];\n\
#ifdef TK_MT\n\
    int64_t cur_rid = atomic_load_explicit(&rt->router_id, memory_order_relaxed);\n\
    if (cur_rid == 0) { atomic_store_explicit(&rt->router_id, r, memory_order_release); cur_rid = r; }\n\
    if (cur_rid != r || atomic_load_explicit(&rt->fallback, memory_order_relaxed) || plen < 0 || plen >= 255) {\n\
        atomic_store_explicit(&rt->fallback, 1U, memory_order_release);\n\
        tk_c11_router_wunlock();\n\
        return res;\n\
    }\n\
    uint32_t nr = atomic_load_explicit(&rt->nroutes, memory_order_relaxed);\n\
#else\n\
    if (rt->router_id == 0) { rt->router_id = r; }\n\
    if (rt->router_id != r || rt->fallback || plen < 0 || plen >= 255) {\n\
        rt->fallback = 1;\n\
        tk_c11_router_wunlock();\n\
        return res;\n\
    }\n\
    uint32_t nr = rt->nroutes;\n\
#endif\n\
    if (nr >= 64U) {\n\
#ifdef TK_MT\n\
        atomic_store_explicit(&rt->fallback, 1U, memory_order_release);\n\
#else\n\
        rt->fallback = 1;\n\
#endif\n\
        tk_c11_router_wunlock();\n\
        return res;\n\
    }\n\
    TkC11Route* re = &rt->routes[nr];\n\
    re->method_id = method_id;\n\
    re->route_id = route_id;\n\
    uint8_t nsegs = 0;\n\
    uint8_t is_exact = 1;\n\
    uint8_t seen_wild = 0;\n\
    uint16_t lused = 0;\n\
    int64_t pos = 0;\n\
    while (pos < plen && pbuf[pos] == '/') pos++;\n\
    while (pos < plen) {\n\
        int64_t st = pos;\n\
        while (pos < plen && pbuf[pos] != '/') pos++;\n\
        int64_t sl = pos - st;\n\
        if (seen_wild || nsegs >= 16U) {\n\
#ifdef TK_MT\n\
            atomic_store_explicit(&rt->fallback, 1U, memory_order_release);\n\
#else\n\
            rt->fallback = 1;\n\
#endif\n\
            tk_c11_router_wunlock();\n\
            return res;\n\
        }\n\
        if (sl > 0 && pbuf[st] == ':') {\n\
            is_exact = 0;\n\
            re->segs[nsegs].kind = 1;\n\
            re->segs[nsegs].off = 0;\n\
            re->segs[nsegs].len = 0;\n\
        } else if (sl > 0 && pbuf[st] == '*') {\n\
            is_exact = 0;\n\
            seen_wild = 1;\n\
            re->segs[nsegs].kind = 2;\n\
            re->segs[nsegs].off = 0;\n\
            re->segs[nsegs].len = 0;\n\
        } else {\n\
            if ((uint32_t)lused + (uint32_t)sl > 256U) {\n\
#ifdef TK_MT\n\
                atomic_store_explicit(&rt->fallback, 1U, memory_order_release);\n\
#else\n\
                rt->fallback = 1;\n\
#endif\n\
                tk_c11_router_wunlock();\n\
                return res;\n\
            }\n\
            memcpy(re->lit + lused, pbuf + st, (size_t)sl);\n\
            re->segs[nsegs].kind = 0;\n\
            re->segs[nsegs].off = lused;\n\
            re->segs[nsegs].len = (uint16_t)sl;\n\
            lused = (uint16_t)(lused + (uint16_t)sl);\n\
        }\n\
        nsegs++;\n\
        while (pos < plen && pbuf[pos] == '/') pos++;\n\
    }\n\
    re->nsegs = nsegs;\n\
    re->is_exact = is_exact;\n\
#ifdef TK_MT\n\
    if (is_exact) atomic_store_explicit(&rt->has_exact, 1U, memory_order_release);\n\
    atomic_store_explicit(&rt->nroutes, nr + 1U, memory_order_release);\n\
#else\n\
    if (is_exact) rt->has_exact = 1;\n\
    rt->nroutes = nr + 1U;\n\
#endif\n\
    tk_c11_router_wunlock();\n\
    return res;\n\
}\n\
static inline int64_t tk_c11_web_router_match_raw_buf(int64_t r, int64_t method_id, const uint8_t* bp, int64_t blen, int64_t off, int64_t len, int64_t out_spans_h) {\n\
    if (__builtin_expect(off < 0 || len < 0, 0)) return -1;\n\
    int64_t st = off < blen ? off : blen;\n\
    int64_t avail = blen - st;\n\
    int64_t n = len < avail ? len : avail;\n\
    const uint8_t* p = bp ? (bp + st) : (const uint8_t*)\"\";\n\
    if (__builtin_expect(r > 0, 1)) {\n\
        TkC11Router* rt = &tk_c11_routers[(uint64_t)r & 63U];\n\
#ifdef TK_MT\n\
        int64_t rt_rid = atomic_load_explicit(&rt->router_id, memory_order_acquire);\n\
        uint8_t rt_fb = atomic_load_explicit(&rt->fallback, memory_order_acquire);\n\
#else\n\
        int64_t rt_rid = rt->router_id;\n\
        uint8_t rt_fb = rt->fallback;\n\
#endif\n\
        if (__builtin_expect(rt_rid == r && !rt_fb, 1)) {\n\
#ifdef TK_MT\n\
            uint32_t nr = atomic_load_explicit(&rt->nroutes, memory_order_acquire);\n\
            uint8_t has_ex = atomic_load_explicit(&rt->has_exact, memory_order_acquire);\n\
#else\n\
            uint32_t nr = rt->nroutes;\n\
            uint8_t has_ex = rt->has_exact;\n\
#endif\n\
            int64_t seg_off[16];\n\
            int64_t seg_len[16];\n\
            uint8_t nsegs = 0;\n\
            int64_t pos = 0;\n\
            int64_t clen = n;\n\
            while (pos < n) {\n\
                uint8_t c = p[pos];\n\
                if (c == '?') { clen = pos; break; }\n\
                if (c == '/') { pos++; continue; }\n\
                int64_t s0 = pos;\n\
                while (pos < n && p[pos] != '/' && p[pos] != '?') pos++;\n\
                if (nsegs < 16U) {\n\
                    seg_off[nsegs] = s0;\n\
                    seg_len[nsegs] = pos - s0;\n\
                }\n\
                nsegs++;\n\
                if (pos < n && p[pos] == '?') { clen = pos; break; }\n\
            }\n\
            if (__builtin_expect(nsegs <= 16U, 1)) {\n\
                int64_t stack_spans[32];\n\
                for (int pass = has_ex ? 0 : 1; pass < 2; pass++) {\n\
                    for (uint32_t ri = 0; ri < nr; ri++) {\n\
                        const TkC11Route* re = &rt->routes[ri];\n\
                        if ((pass == 0) != (re->is_exact != 0)) continue;\n\
                        uint8_t rn = re->nsegs;\n\
                        if (re->method_id != 0 && method_id != 0 && re->method_id != method_id) continue;\n\
                        int has_wild = (rn > 0 && re->segs[rn - 1].kind == 2);\n\
                        if (!has_wild) {\n\
                            if (rn != nsegs) continue;\n\
                        } else {\n\
                            if (nsegs + 1U < rn) continue;\n\
                        }\n\
                        int64_t written = 0;\n\
                        int matched = 1;\n\
                        for (uint8_t si = 0; si < rn; si++) {\n\
                            const TkC11RSeg* sg = &re->segs[si];\n\
                            if (sg->kind == 0) {\n\
                                if (seg_len[si] != (int64_t)sg->len || memcmp(p + seg_off[si], re->lit + sg->off, (size_t)sg->len) != 0) {\n\
                                    matched = 0; break;\n\
                                }\n\
                            } else if (sg->kind == 1) {\n\
                                if (written + 2 <= 32) { stack_spans[written] = seg_off[si]; stack_spans[written + 1] = seg_len[si]; written += 2; }\n\
                            } else {\n\
                                int64_t ws = (si < nsegs) ? seg_off[si] : clen;\n\
                                if (written + 2 <= 32) { stack_spans[written] = ws; stack_spans[written + 1] = clen - ws; written += 2; }\n\
                                break;\n\
                            }\n\
                        }\n\
                        if (matched) {\n\
                            if (out_spans_h != 0) {\n\
                                TkArr* a = tk_arr_lookup(out_spans_h);\n\
                                if (a) {\n\
                                    if (written > a->cap) tk_arr_grow(a, written);\n\
                                    if (written > 0) memcpy(a->ptr, stack_spans, (size_t)written * sizeof(int64_t));\n\
                                    a->len = written;\n\
                                }\n\
                            }\n\
                            return re->route_id;\n\
                        }\n\
                    }\n\
                }\n\
                if (out_spans_h != 0) {\n\
                    TkArr* a = tk_arr_lookup(out_spans_h);\n\
                    if (a) a->len = 0;\n\
                }\n\
                return -1;\n\
            }\n\
        }\n\
    }\n\
    int64_t stack_spans[32];\n\
    int64_t written = 0;\n\
    int64_t rid = tk_rt_web_router_match_raw(r, method_id, bp ? (bp + st) : NULL, n, stack_spans, 32, &written);\n\
    if (out_spans_h != 0) {\n\
        TkArr* a = tk_arr_lookup(out_spans_h);\n\
        if (a) {\n\
            a->len = 0;\n\
            if (rid >= 0 && written > 0) {\n\
                if (written > a->cap) tk_arr_grow(a, written);\n\
                memcpy(a->ptr, stack_spans, (size_t)written * sizeof(int64_t));\n\
                a->len = written;\n\
            }\n\
        }\n\
    }\n\
    return rid;\n\
}\n\
static inline int64_t tk_c11_web_router_match_buf(int64_t r, int64_t method_id, int64_t path_buf, int64_t off, int64_t len, int64_t out_spans_h) {\n\
    TkBuf* b = tk_buf_lookup(path_buf);\n\
    if (__builtin_expect(!b, 0)) return -1;\n\
    return tk_c11_web_router_match_raw_buf(r, method_id, b->ptr, b->len, off, len, out_spans_h);\n\
}\n\
#define tk_rt_web_router_match_buf tk_c11_web_router_match_buf\n",
                );
                if used_intrinsics
                    .iter()
                    .any(|(s, _)| *s == "tk_rt_web_router_add_id")
                {
                    out.push_str("#define tk_rt_web_router_add_id tk_c11_web_router_add_id\n");
                }
            }
        }
        if used_intrinsics
            .iter()
            .any(|(s, _)| *s == "tk_rt_lz4_compress_buf")
        {
            out.push_str(
                "extern int64_t tk_rt_lz4_compress_raw(const uint8_t* src_ptr, int64_t src_len, uint8_t* dst_ptr, int64_t dst_cap);\n\
static inline int64_t tk_c11_lz4_compress_buf(int64_t src_h, int64_t off, int64_t len, int64_t dst_h) {\n\
    if (off < 0 || len < 0) return -1;\n\
    TkBuf* sb = tk_buf_lookup(src_h);\n\
    TkBuf* db = tk_buf_lookup(dst_h);\n\
    if (__builtin_expect(!sb || !db, 0)) return -1;\n\
    int64_t sst = off < sb->len ? off : sb->len;\n\
    int64_t sn = len < (sb->len - sst) ? len : (sb->len - sst);\n\
    int64_t hint = sn + (sn / 255) + 64;\n\
    if (hint > db->cap - db->len) { tk_buf_grow(db, db->len + hint); sb = tk_buf_lookup(src_h); if (!sb) return -1; }\n\
    int64_t rem = db->cap - db->len;\n\
    int64_t need = tk_rt_lz4_compress_raw(sb->ptr ? (sb->ptr + sst) : NULL, sn, rem > 0 ? (db->ptr + db->len) : NULL, rem);\n\
    if (need < 0) return need;\n\
    if (__builtin_expect(need > rem, 0)) {\n\
        tk_buf_grow(db, db->len + need);\n\
        sb = tk_buf_lookup(src_h);\n\
        need = tk_rt_lz4_compress_raw(sb && sb->ptr ? (sb->ptr + sst) : NULL, sn, db->ptr + db->len, db->cap - db->len);\n\
        if (need < 0) return need;\n\
    }\n\
    db->len += need;\n\
    return need;\n\
}\n\
#define tk_rt_lz4_compress_buf tk_c11_lz4_compress_buf\n",
            );
        }
        if used_intrinsics
            .iter()
            .any(|(s, _)| *s == "tk_rt_lz4_decompress_buf")
        {
            out.push_str(
                "extern int64_t tk_rt_lz4_decompress_raw(const uint8_t* src_ptr, int64_t src_len, uint8_t* dst_ptr, int64_t dst_cap);\n\
static inline int64_t tk_c11_lz4_decompress_buf(int64_t src_h, int64_t off, int64_t len, int64_t dst_h) {\n\
    if (off < 0 || len < 4) return -1;\n\
    TkBuf* sb = tk_buf_lookup(src_h);\n\
    TkBuf* db = tk_buf_lookup(dst_h);\n\
    if (__builtin_expect(!sb || !db, 0)) return -1;\n\
    int64_t sst = off < sb->len ? off : sb->len;\n\
    int64_t sn = len < (sb->len - sst) ? len : (sb->len - sst);\n\
    if (sn < 4 || !sb->ptr) return -1;\n\
    uint32_t exp_u32 = 0; memcpy(&exp_u32, sb->ptr + sst, 4);\n\
    int64_t hint = (int64_t)exp_u32;\n\
    if (hint > db->cap - db->len) { tk_buf_grow(db, db->len + hint); sb = tk_buf_lookup(src_h); if (!sb) return -1; }\n\
    int64_t rem = db->cap - db->len;\n\
    int64_t need = tk_rt_lz4_decompress_raw(sb->ptr + sst, sn, rem > 0 ? (db->ptr + db->len) : NULL, rem);\n\
    if (need < 0) return need;\n\
    if (__builtin_expect(need > rem, 0)) {\n\
        tk_buf_grow(db, db->len + need);\n\
        sb = tk_buf_lookup(src_h);\n\
        need = tk_rt_lz4_decompress_raw(sb && sb->ptr ? (sb->ptr + sst) : NULL, sn, db->ptr + db->len, db->cap - db->len);\n\
        if (need < 0) return need;\n\
    }\n\
    db->len += need;\n\
    return need;\n\
}\n\
#define tk_rt_lz4_decompress_buf tk_c11_lz4_decompress_buf\n",
            );
        }
        if used_intrinsics
            .iter()
            .any(|(s, _)| *s == "tk_rt_buf_from_bytes")
        {
            out.push_str(
                "extern int64_t tk_rt_bytes_copy_raw(int64_t b, uint8_t* dst_ptr, int64_t dst_cap);\n\
static inline int64_t tk_c11_buf_from_bytes(int64_t b_id) {\n\
    int64_t n = tk_rt_bytes_copy_raw(b_id, NULL, 0);\n\
    int64_t h = tk_buf_new(n > 16 ? n : 16);\n\
    if (n > 0) {\n\
        TkBuf* b = tk_buf_lookup(h);\n\
        if (b) { tk_rt_bytes_copy_raw(b_id, b->ptr, n); b->len = n; }\n\
    }\n\
    return h;\n\
}\n\
#define tk_rt_buf_from_bytes tk_c11_buf_from_bytes\n",
            );
        }
        if used_intrinsics
            .iter()
            .any(|(s, _)| *s == "tk_rt_bytes_from_buf")
        {
            out.push_str(
                "extern int64_t tk_rt_bytes_from_raw(const uint8_t* ptr, int64_t len);\n\
static inline int64_t tk_c11_bytes_from_buf(int64_t buf_h, int64_t off, int64_t len) {\n\
    if (off < 0 || len < 0) return tk_rt_bytes_from_raw(NULL, 0);\n\
    TkBuf* sb = tk_buf_lookup(buf_h);\n\
    if (!sb) return tk_rt_bytes_from_raw(NULL, 0);\n\
    int64_t sst = off < sb->len ? off : sb->len;\n\
    int64_t sn = len < (sb->len - sst) ? len : (sb->len - sst);\n\
    return tk_rt_bytes_from_raw(sb->ptr ? (sb->ptr + sst) : NULL, sn);\n\
}\n\
#define tk_rt_bytes_from_buf tk_c11_bytes_from_buf\n",
            );
        }
        if used_intrinsics
            .iter()
            .any(|(s, _)| *s == "tk_rt_web_resp_send_buf")
        {
            out.push_str(
                "extern int64_t tk_rt_web_resp_send_raw(int64_t conn, int64_t status, int64_t ct, int64_t extra, const uint8_t* ptr, int64_t len);\n\
static inline int64_t tk_c11_web_resp_send_buf(int64_t conn, int64_t status, int64_t ct, int64_t extra, int64_t buf_h, int64_t off, int64_t len) {\n\
    if (off < 0 || len < 0) return 0;\n\
    TkBuf* b = tk_buf_lookup(buf_h);\n\
    if (!b || off > b->len || len > b->len - off) return 0;\n\
    return tk_rt_web_resp_send_raw(conn, status, ct, extra, len > 0 ? (b->ptr + off) : (const uint8_t*)\"\", len);\n\
}\n\
#define tk_rt_web_resp_send_buf tk_c11_web_resp_send_buf\n",
            );
        }
        if used_intrinsics
            .iter()
            .any(|(s, _)| *s == "tk_rt_blake3_hex_buf")
        {
            out.push_str(
                "extern int64_t tk_rt_blake3_hex_raw(const uint8_t* ptr, int64_t len);\n\
static inline int64_t tk_c11_blake3_hex_buf(int64_t buf_h, int64_t off, int64_t len) {\n\
    if (off < 0 || len < 0) return tk_rt_blake3_hex_raw((const uint8_t*)\"\", 0);\n\
    TkBuf* b = tk_buf_lookup(buf_h);\n\
    if (!b) return tk_rt_blake3_hex_raw((const uint8_t*)\"\", 0);\n\
    int64_t st = off < b->len ? off : b->len;\n\
    int64_t n = len < (b->len - st) ? len : (b->len - st);\n\
    return tk_rt_blake3_hex_raw((n > 0 && b->ptr) ? (b->ptr + st) : (const uint8_t*)\"\", n);\n\
}\n\
#define tk_rt_blake3_hex_buf tk_c11_blake3_hex_buf\n",
            );
        }
        if used_intrinsics
            .iter()
            .any(|(s, _)| *s == "tk_rt_web_ws_send_bin")
        {
            out.push_str(
                "extern int64_t tk_rt_web_ws_send_bin_raw(int64_t conn, const uint8_t* ptr, int64_t len);\n\
static inline int64_t tk_c11_web_ws_send_bin(int64_t conn, int64_t buf_h, int64_t off, int64_t len) {\n\
    if (off < 0 || len < 0) return 0;\n\
    TkBuf* b = tk_buf_lookup(buf_h);\n\
    if (!b || off > b->len || len > b->len - off) return 0;\n\
    return tk_rt_web_ws_send_bin_raw(conn, len > 0 ? (b->ptr + off) : (const uint8_t*)\"\", len);\n\
}\n\
#define tk_rt_web_ws_send_bin tk_c11_web_ws_send_bin\n",
            );
        }
        if used_intrinsics
            .iter()
            .any(|(s, _)| *s == "tk_rt_web_ws_recv_buf")
        {
            out.push_str(
                "extern int64_t tk_rt_web_ws_recv_raw(int64_t conn, const uint8_t** out_ptr, int64_t* out_len);\n\
static inline int64_t tk_c11_web_ws_recv_buf(int64_t conn, int64_t out_buf_h) {\n\
    const uint8_t* ptr = NULL;\n\
    int64_t n = 0;\n\
    int64_t op = tk_rt_web_ws_recv_raw(conn, &ptr, &n);\n\
    if (op == 1 || op == 2) {\n\
        TkBuf* b = tk_buf_lookup(out_buf_h);\n\
        if (b) {\n\
            b->len = 0;\n\
            if (n > 0 && ptr) {\n\
                if (n > b->cap) tk_buf_grow(b, n);\n\
                memcpy(b->ptr, ptr, (size_t)n);\n\
                b->len = n;\n\
            }\n\
            tk_buf_set_alive(b, 1U);\n\
        }\n\
    }\n\
    return op;\n\
}\n\
#define tk_rt_web_ws_recv_buf tk_c11_web_ws_recv_buf\n",
            );
        }
        if used_intrinsics
            .iter()
            .any(|(s, _)| *s == "tk_rt_ws_send_bin")
        {
            out.push_str(
                "extern int64_t tk_rt_ws_send_bin_raw(int64_t ws_id, const uint8_t* ptr, int64_t len);\n\
static inline int64_t tk_c11_ws_send_bin(int64_t ws_id, int64_t buf_h, int64_t off, int64_t len) {\n\
    if (off < 0 || len < 0) return 0;\n\
    TkBuf* b = tk_buf_lookup(buf_h);\n\
    if (!b || off > b->len || len > b->len - off) return 0;\n\
    return tk_rt_ws_send_bin_raw(ws_id, len > 0 ? (b->ptr + off) : (const uint8_t*)\"\", len);\n\
}\n\
#define tk_rt_ws_send_bin tk_c11_ws_send_bin\n",
            );
        }
        if used_intrinsics
            .iter()
            .any(|(s, _)| *s == "tk_rt_ws_recv_buf")
        {
            out.push_str(
                "extern int64_t tk_rt_ws_recv_raw(int64_t ws_id, int64_t timeout_ms, const uint8_t** out_ptr, int64_t* out_len);\n\
static inline int64_t tk_c11_ws_recv_buf(int64_t ws_id, int64_t out_buf_h, int64_t timeout_ms) {\n\
    const uint8_t* ptr = NULL;\n\
    int64_t n = 0;\n\
    int64_t op = tk_rt_ws_recv_raw(ws_id, timeout_ms, &ptr, &n);\n\
    if (op == 1 || op == 2) {\n\
        TkBuf* b = tk_buf_lookup(out_buf_h);\n\
        if (b) {\n\
            b->len = 0;\n\
            if (n > 0 && ptr) {\n\
                if (n > b->cap) tk_buf_grow(b, n);\n\
                memcpy(b->ptr, ptr, (size_t)n);\n\
                b->len = n;\n\
            }\n\
            tk_buf_set_alive(b, 1U);\n\
        }\n\
    }\n\
    return op;\n\
}\n\
#define tk_rt_ws_recv_buf tk_c11_ws_recv_buf\n",
            );
        }
        if used_intrinsics
            .iter()
            .any(|(s, _)| *s == "tk_rt_http_client_fetch_buf")
        {
            out.push_str(
                "extern int64_t tk_rt_http_client_fetch_raw(int64_t method, int64_t url, int64_t headers, const uint8_t* ptr, int64_t len);\n\
static inline int64_t tk_c11_http_client_fetch_buf(int64_t method, int64_t url, int64_t headers, int64_t buf_h, int64_t off, int64_t len) {\n\
    if (off < 0 || len < 0) return 0;\n\
    TkBuf* b = tk_buf_lookup(buf_h);\n\
    if (!b || off > b->len || len > b->len - off) return 0;\n\
    return tk_rt_http_client_fetch_raw(method, url, headers, len > 0 ? (b->ptr + off) : (const uint8_t*)\"\", len);\n\
}\n\
#define tk_rt_http_client_fetch_buf tk_c11_http_client_fetch_buf\n",
            );
        }
        if used_intrinsics
            .iter()
            .any(|(s, _)| *s == "tk_rt_webpush_encrypt")
        {
            out.push_str(
                "extern int64_t tk_rt_webpush_encrypt_raw(int64_t p256dh, int64_t auth, int64_t pt, const uint8_t** out_ptr, int64_t* out_len);\n\
static inline int64_t tk_c11_webpush_encrypt(int64_t p256dh, int64_t auth, int64_t pt, int64_t out_buf_h) {\n\
    const uint8_t* ptr = NULL;\n\
    int64_t n = 0;\n\
    int64_t rc = tk_rt_webpush_encrypt_raw(p256dh, auth, pt, &ptr, &n);\n\
    if (rc >= 0) {\n\
        TkBuf* b = tk_buf_lookup(out_buf_h);\n\
        if (!b) return -1;\n\
        b->len = 0;\n\
        if (n > 0 && ptr) {\n\
            if (n > b->cap) tk_buf_grow(b, n);\n\
            memcpy(b->ptr, ptr, (size_t)n);\n\
            b->len = n;\n\
        }\n\
        tk_buf_set_alive(b, 1U);\n\
    }\n\
    return rc;\n\
}\n\
#define tk_rt_webpush_encrypt tk_c11_webpush_encrypt\n",
            );
        }
        if used_intrinsics
            .iter()
            .any(|(s, _)| *s == "tk_rt_base64_encode_buf" || *s == "tk_rt_base64_decode_to_buf")
        {
            out.push_str(
                "static inline int64_t tk_c11_base64_encode_buf(int64_t buf_h, int64_t off, int64_t len) {\n\
    static const char tbl[65] = \"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/\";\n\
    TkBuf* b = tk_buf_lookup(buf_h);\n\
    if (!b || off < 0 || len <= 0 || off > b->len || len > b->len - off) {\n\
#if defined(TK_FULL_STR_FAST)\n\
        return tk_fstr_new_utf8((const uint8_t*)\"\", 0);\n\
#elif defined(TK_NATIVE_STR)\n\
        return tk_cstr_new_utf8((const uint8_t*)\"\", 0);\n\
#else\n\
        return tk_rt_str_intern((const uint8_t*)\"\", 0);\n\
#endif\n\
    }\n\
    size_t n = (size_t)len;\n\
    size_t out_n = ((n + 2ULL) / 3ULL) * 4ULL;\n\
    uint8_t stack_buf[512];\n\
    uint8_t* dst = out_n <= sizeof(stack_buf) ? stack_buf : (uint8_t*)malloc(out_n);\n\
    if (!dst) { fprintf(stderr, \"tektite: out of memory\\n\"); exit(1); }\n\
    const uint8_t* src = b->ptr + off;\n\
    size_t i = 0, o = 0;\n\
    while (i + 3ULL <= n) {\n\
        uint32_t v = ((uint32_t)src[i] << 16) | ((uint32_t)src[i + 1] << 8) | (uint32_t)src[i + 2];\n\
        dst[o++] = (uint8_t)tbl[(v >> 18) & 63U];\n\
        dst[o++] = (uint8_t)tbl[(v >> 12) & 63U];\n\
        dst[o++] = (uint8_t)tbl[(v >> 6) & 63U];\n\
        dst[o++] = (uint8_t)tbl[v & 63U];\n\
        i += 3ULL;\n\
    }\n\
    if (i < n) {\n\
        uint32_t v = (uint32_t)src[i] << 16;\n\
        if (i + 1ULL < n) v |= (uint32_t)src[i + 1] << 8;\n\
        dst[o++] = (uint8_t)tbl[(v >> 18) & 63U];\n\
        dst[o++] = (uint8_t)tbl[(v >> 12) & 63U];\n\
        dst[o++] = (i + 1ULL < n) ? (uint8_t)tbl[(v >> 6) & 63U] : (uint8_t)'=';\n\
        dst[o++] = (uint8_t)'=';\n\
    }\n\
    int64_t sid;\n\
#if defined(TK_FULL_STR_FAST)\n\
    sid = tk_fstr_new_utf8(dst, (int64_t)o);\n\
#elif defined(TK_NATIVE_STR)\n\
    sid = tk_cstr_new_utf8(dst, (int64_t)o);\n\
#else\n\
    sid = tk_rt_str_intern(dst, (int64_t)o);\n\
#endif\n\
    if (dst != stack_buf) free(dst);\n\
    return sid;\n\
}\n\
static inline int64_t tk_c11_base64_decode_to_buf(int64_t s_id, int64_t out_buf_h) {\n\
    TkBuf* out = tk_buf_lookup(out_buf_h);\n\
    if (!out) return 0;\n\
    int64_t slen = 0;\n\
    const uint8_t* sp = NULL;\n\
    uint8_t* heap_s = NULL;\n\
#if defined(TK_FULL_STR_FAST)\n\
    sp = tk_fstr_lookup(s_id, &slen);\n\
    if (!sp) {\n\
        slen = tk_rt_str_len(s_id);\n\
        if (slen > 0) {\n\
            heap_s = (uint8_t*)malloc((size_t)slen);\n\
            if (!heap_s) return 0;\n\
            slen = tk_rt_str_copy_to_buf(s_id, heap_s, slen);\n\
            sp = heap_s;\n\
        }\n\
    }\n\
#elif defined(TK_NATIVE_STR)\n\
    sp = tk_cstr_ptr(s_id, &slen);\n\
#else\n\
    slen = tk_rt_str_len(s_id);\n\
    if (slen > 0) {\n\
        heap_s = (uint8_t*)malloc((size_t)slen);\n\
        if (!heap_s) return 0;\n\
        slen = tk_rt_str_copy_to_buf(s_id, heap_s, slen);\n\
        sp = heap_s;\n\
    }\n\
#endif\n\
    if (!sp || slen <= 0) { if (heap_s) free(heap_s); return 0; }\n\
    int64_t max_add = ((slen + 3) / 4) * 3;\n\
    if (out->len + max_add > out->cap) tk_buf_grow(out, out->len + max_add);\n\
    uint8_t* dst = out->ptr + out->len;\n\
    int64_t written = 0;\n\
    uint32_t acc = 0;\n\
    int bits = 0;\n\
    for (int64_t i = 0; i < slen; i++) {\n\
        uint8_t c = sp[i];\n\
        if (c == (uint8_t)'=') break;\n\
        int v = -1;\n\
        if (c >= 'A' && c <= 'Z') v = (int)(c - 'A');\n\
        else if (c >= 'a' && c <= 'z') v = (int)(c - 'a') + 26;\n\
        else if (c >= '0' && c <= '9') v = (int)(c - '0') + 52;\n\
        else if (c == '+' || c == '-') v = 62;\n\
        else if (c == '/' || c == '_') v = 63;\n\
        if (v < 0) continue;\n\
        acc = (acc << 6) | (uint32_t)v;\n\
        bits += 6;\n\
        if (bits >= 8) {\n\
            bits -= 8;\n\
            dst[written++] = (uint8_t)((acc >> bits) & 0xFFU);\n\
        }\n\
    }\n\
    out->len += written;\n\
    tk_buf_set_alive(out, 1U);\n\
    if (heap_s) free(heap_s);\n\
    return written;\n\
}\n\
#define tk_rt_base64_encode_buf tk_c11_base64_encode_buf\n\
#define tk_rt_base64_decode_to_buf tk_c11_base64_decode_to_buf\n",
            );
        }
    }
    if uses_assets {
        out.push_str("extern int64_t tk_rt_web_asset_register(const uint8_t* mp, int64_t ml, const uint8_t* ep, int64_t el, const uint8_t* rp, int64_t rl, const uint8_t* gp, int64_t gl, const uint8_t* bp, int64_t bl);\n");
    }
    if needs_rt_callback_reg {
        out.push_str("extern int64_t tk_rt_register_callback(int64_t ptr, int64_t sig_tag);\n");
    }
    if !used_intrinsics.is_empty() || uses_str_intern || uses_assets || needs_rt_callback_reg {
        out.push('\n');
    }
    if used_intrinsics
        .iter()
        .any(|(s, _)| *s == "tk_rt_jit_last_error")
    {
        out.push_str(
            "static inline int64_t tk_c11_jit_last_error(int64_t ctx_id) {\n\
    uint8_t tmp[512];\n\
    int64_t n = tk_rt_jit_last_error_raw(ctx_id, tmp, (int64_t)sizeof(tmp));\n\
    if (n < 0) n = 0;\n\
#if defined(TK_FULL_STR_FAST) || defined(__wasm__)\n\
    return tk_fstr_new_utf8(tmp, n);\n\
#else\n\
    return tk_rt_str_intern(tmp, (size_t)n);\n\
#endif\n\
}\n\
#define tk_rt_jit_last_error tk_c11_jit_last_error\n",
        );
    }
    if used_intrinsics.iter().any(|(s, _)| {
        matches!(
            *s,
            "tk_rt_jit_call_ptr0"
                | "tk_rt_jit_call_ptr1"
                | "tk_rt_jit_call_ptr2"
                | "tk_rt_jit_call_ptr3"
                | "tk_rt_jit_call_ptr4"
                | "tk_rt_jit_call_ptr5"
                | "tk_rt_jit_call_ptr6"
                | "tk_rt_jit_call_ptr_f64_1"
                | "tk_rt_jit_call_ptr_f64_2"
        )
    }) {
        out.push_str(
            "static inline int64_t tk_c11_jit_call_ptr0(int64_t p) { return p ? ((int64_t(*)(void))(uintptr_t)p)() : 0LL; }\n\
static inline int64_t tk_c11_jit_call_ptr1(int64_t p, int64_t a0) { return p ? ((int64_t(*)(int64_t))(uintptr_t)p)(a0) : 0LL; }\n\
static inline int64_t tk_c11_jit_call_ptr2(int64_t p, int64_t a0, int64_t a1) { return p ? ((int64_t(*)(int64_t, int64_t))(uintptr_t)p)(a0, a1) : 0LL; }\n\
static inline int64_t tk_c11_jit_call_ptr3(int64_t p, int64_t a0, int64_t a1, int64_t a2) { return p ? ((int64_t(*)(int64_t, int64_t, int64_t))(uintptr_t)p)(a0, a1, a2) : 0LL; }\n\
static inline int64_t tk_c11_jit_call_ptr4(int64_t p, int64_t a0, int64_t a1, int64_t a2, int64_t a3) { return p ? ((int64_t(*)(int64_t, int64_t, int64_t, int64_t))(uintptr_t)p)(a0, a1, a2, a3) : 0LL; }\n\
static inline int64_t tk_c11_jit_call_ptr5(int64_t p, int64_t a0, int64_t a1, int64_t a2, int64_t a3, int64_t a4) { return p ? ((int64_t(*)(int64_t, int64_t, int64_t, int64_t, int64_t))(uintptr_t)p)(a0, a1, a2, a3, a4) : 0LL; }\n\
static inline int64_t tk_c11_jit_call_ptr6(int64_t p, int64_t a0, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5) { return p ? ((int64_t(*)(int64_t, int64_t, int64_t, int64_t, int64_t, int64_t))(uintptr_t)p)(a0, a1, a2, a3, a4, a5) : 0LL; }\n\
static inline double tk_c11_jit_call_ptr_f64_1(int64_t p, double a0) { return p ? ((double(*)(double))(uintptr_t)p)(a0) : 0.0; }\n\
static inline double tk_c11_jit_call_ptr_f64_2(int64_t p, double a0, double a1) { return p ? ((double(*)(double, double))(uintptr_t)p)(a0, a1) : 0.0; }\n\
#define tk_rt_jit_call_ptr0 tk_c11_jit_call_ptr0\n\
#define tk_rt_jit_call_ptr1 tk_c11_jit_call_ptr1\n\
#define tk_rt_jit_call_ptr2 tk_c11_jit_call_ptr2\n\
#define tk_rt_jit_call_ptr3 tk_c11_jit_call_ptr3\n\
#define tk_rt_jit_call_ptr4 tk_c11_jit_call_ptr4\n\
#define tk_rt_jit_call_ptr5 tk_c11_jit_call_ptr5\n\
#define tk_rt_jit_call_ptr6 tk_c11_jit_call_ptr6\n\
#define tk_rt_jit_call_ptr_f64_1 tk_c11_jit_call_ptr_f64_1\n\
#define tk_rt_jit_call_ptr_f64_2 tk_c11_jit_call_ptr_f64_2\n",
        );
    }
    if !use_native_str_arena && tier != RuntimeTier::None {
        out.push_str("#ifndef __wasm__\n");
        out.push_str(
            "#define tk_rt_str_len tk_fstr_len\n\
#define tk_rt_str_new_utf8 tk_fstr_new_utf8\n\
#define tk_rt_str_free tk_fstr_free\n\
#define tk_rt_str_arena_mark tk_fstr_user_arena_mark\n\
#define tk_rt_str_arena_reset tk_fstr_user_arena_reset\n\
#define tk_rt_str_persist tk_fstr_persist\n\
#ifdef TK_HAS_FULL_RUNTIME\n\
#define tk_rt_regex_find_bounds tk_fstr_regex_find_bounds\n\
#define tk_rt_regex_is_match tk_fstr_regex_is_match\n\
#define tk_rt_sqlite_bind_str tk_fstr_sqlite_bind_str\n\
#endif\n\
#define tk_rt_str_byte_at tk_fstr_byte_at\n\
#define tk_rt_str_eq tk_fstr_eq\n\
#define tk_rt_str_cmp tk_fstr_cmp\n\
#define tk_rt_str_from_f64_bits tk_fstr_from_f64_bits\n\
#define tk_rt_str_to_f64_bits tk_fstr_to_f64_bits\n\
#define tk_rt_str_replace tk_fstr_replace\n\
#define tk_rt_str_hash_i64 tk_fstr_hash_i64\n\
#define tk_rt_str_index_of tk_fstr_index_of\n\
#define tk_rt_str_contains tk_fstr_contains\n\
#define tk_rt_str_count tk_fstr_count\n\
#define tk_rt_str_starts_with tk_fstr_starts_with\n\
#define tk_rt_str_ends_with tk_fstr_ends_with\n\
#define tk_rt_str_slice tk_fstr_slice\n\
#define tk_rt_str_concat tk_fstr_concat\n\
#define tk_rt_str_to_i64 tk_fstr_to_i64\n\
#define tk_rt_str_from_i64 tk_fstr_from_i64\n\
#define tk_rt_str_trim tk_fstr_trim\n\
#define tk_rt_str_to_lower tk_fstr_to_lower\n\
#define tk_rt_str_to_upper tk_fstr_to_upper\n\
#define tk_rt_str_split_count tk_fstr_split_count\n\
#define tk_rt_str_split_get tk_fstr_split_get\n\
#define tk_rt_svec_get tk_fstr_svec_get\n\
#define tk_rt_svec_len tk_fstr_svec_len\n\
#define tk_rt_sbuf_begin tk_fsbuf_begin\n\
#define tk_rt_sbuf_push_str tk_fsbuf_push_str\n\
#define tk_rt_sbuf_push_i64 tk_fsbuf_push_i64\n\
#define tk_rt_sbuf_push_bool tk_fsbuf_push_bool\n\
#define tk_rt_sbuf_push_html_escape tk_fsbuf_push_html_escape\n\
#define tk_rt_sbuf_push_svec tk_fsbuf_push_svec\n\
#define tk_rt_sbuf_push_svec_html tk_fsbuf_push_svec_html\n\
#define tk_rt_sbuf_finish tk_fsbuf_finish\n\
#define tk_rt_sbuf_write_stdout tk_fsbuf_write_stdout\n\
#define tk_rt_stdout_flush tk_fstr_stdout_flush\n\n",
        );
        if used_intrinsics
            .iter()
            .any(|(s, _)| *s == "tk_rt_web_resp_send_sbuf")
        {
            out.push_str(
                "extern int64_t tk_rt_web_resp_send(int64_t conn, int64_t status, int64_t ct, int64_t hdrs, int64_t body);\n\
static inline int64_t tk_fsbuf_web_resp_send(int64_t conn, int64_t status, int64_t ct, int64_t hdrs) {\n\
    size_t start = tk_fsbuf_depth > 0 ? tk_fsbuf_starts[--tk_fsbuf_depth] : 0;\n\
    size_t n = tk_fsbuf_len >= start ? (tk_fsbuf_len - start) : 0;\n\
    const uint8_t* ptr = (n > 0 && tk_fsbuf_data) ? (tk_fsbuf_data + start) : (const uint8_t*)\"\";\n\
    int64_t body = tk_fstr_new_view(ptr, (int64_t)n);\n\
    int64_t res = tk_rt_web_resp_send(conn, status, ct, hdrs, body);\n\
    tk_fstr_free(body);\n\
    tk_fsbuf_len = start;\n\
    return res;\n\
}\n\
#define tk_rt_web_resp_send_sbuf tk_fsbuf_web_resp_send\n\n",
            );
        }
        out.push_str("#endif\n");
    }

    // Emit compile-time constant `.rodata` integer lookup arrays (`const NAME: [T; N] = [...]`)
    // Narrow large (`>= 32` entries) non-negative lookup tables to `uint8_t` / `uint32_t` to cut L1d footprint 2-8x!
    let mut shard0_defs = String::new();
    if !used_const_arrays.is_empty() {
        for name in &used_const_arrays {
            if let Some(vals) = mir.const_arrays.get(*name) {
                let san = c_fn_name(name);
                let narrow_ty = if vals.len() >= 32 && vals.iter().all(|&v| (0..=255).contains(&v))
                {
                    "uint8_t"
                } else if vals.len() >= 32 && vals.iter().all(|&v| v >= 0 && v <= u32::MAX as i64) {
                    "uint32_t"
                } else {
                    "int64_t"
                };
                let arr_len = vals.len().max(1);
                let dst = if sharded_mode {
                    let _ = writeln!(
                        out,
                        "extern TK_HIDDEN const {narrow_ty} tk_const_{san}[{arr_len}];"
                    );
                    &mut shard0_defs
                } else {
                    &mut out
                };
                let qual = if sharded_mode {
                    "TK_HIDDEN const"
                } else {
                    "static const"
                };
                let _ = write!(dst, "{qual} {narrow_ty} tk_const_{san}[{arr_len}] = {{");
                if vals.is_empty() {
                    dst.push('0');
                } else {
                    for (i, &v) in vals.iter().enumerate() {
                        if i > 0 {
                            dst.push_str(", ");
                        }
                        if narrow_ty != "int64_t" {
                            let _ = write!(dst, "{v}U");
                        } else if v == i64::MIN {
                            dst.push_str("(-9223372036854775807LL - 1LL)");
                        } else {
                            let _ = write!(dst, "{v}LL");
                        }
                    }
                }
                dst.push_str("};\n");
            }
        }
        out.push('\n');
    }

    // Deduplicate compile-time pre-compressed static assets (`embed_asset`) into `.rodata`!
    struct AssetData<'a> {
        mime: &'a str,
        etag: &'a str,
        raw: &'a [u8],
        gzip: &'a [u8],
        brotli: &'a [u8],
    }
    let mut asset_ids: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut asset_list: Vec<AssetData<'_>> = Vec::new();
    for f in &reachable {
        for bb in &f.blocks {
            for inst in &bb.insts {
                if let MirInst::ConstAsset {
                    path,
                    mime,
                    etag,
                    raw,
                    gzip,
                    brotli,
                    ..
                } = inst
                {
                    let key = (path.clone(), etag.clone());
                    if let std::collections::btree_map::Entry::Vacant(e) = asset_ids.entry(key) {
                        let idx = asset_list.len();
                        e.insert(idx);
                        asset_list.push(AssetData {
                            mime: mime.as_str(),
                            etag: etag.as_str(),
                            raw: raw.as_slice(),
                            gzip: gzip.as_slice(),
                            brotli: brotli.as_slice(),
                        });
                    }
                }
            }
        }
    }
    if !asset_list.is_empty() {
        let emit_bytes = |dst: &mut String, name: &str, data: &[u8]| {
            let _ = write!(dst, "static const uint8_t {name}[] = {{");
            if data.is_empty() {
                dst.push('0');
            } else {
                for (i, &b) in data.iter().enumerate() {
                    if i > 0 {
                        dst.push(',');
                    }
                    if i % 24 == 0 {
                        dst.push_str("\n    ");
                    }
                    let _ = write!(dst, "{b}");
                }
            }
            dst.push_str("\n};\n");
        };
        if sharded_mode {
            for idx in 0..asset_list.len() {
                let _ = writeln!(out, "extern TK_HIDDEN int64_t tk_asset_{idx};");
            }
        }
        let dst = if sharded_mode {
            &mut shard0_defs
        } else {
            &mut out
        };
        for (idx, a) in asset_list.iter().enumerate() {
            if sharded_mode {
                let _ = writeln!(dst, "TK_HIDDEN int64_t tk_asset_{idx};");
            } else {
                let _ = writeln!(dst, "static int64_t tk_asset_{idx};");
            }
            emit_bytes(dst, &format!("tk_asset_raw_{idx}"), a.raw);
            emit_bytes(dst, &format!("tk_asset_gz_{idx}"), a.gzip);
            emit_bytes(dst, &format!("tk_asset_br_{idx}"), a.brotli);
        }
        dst.push_str("static void tk_init_assets(void) {\n");
        for (idx, a) in asset_list.iter().enumerate() {
            let esc_mime = escape_c_str_bytes(a.mime.as_bytes());
            let esc_etag = escape_c_str_bytes(a.etag.as_bytes());
            let _ = writeln!(
                dst,
                "    tk_asset_{idx} = tk_rt_web_asset_register((const uint8_t*)\"{esc_mime}\", {}LL, (const uint8_t*)\"{esc_etag}\", {}LL, tk_asset_raw_{idx}, {}LL, tk_asset_gz_{idx}, {}LL, tk_asset_br_{idx}, {}LL);",
                a.mime.len(),
                a.etag.len(),
                a.raw.len(),
                a.gzip.len(),
                a.brotli.len()
            );
        }
        dst.push_str("}\n\n");
    }

    // Deduplicate all string literals across reachable functions and intern them ONCE at startup!
    let mut lit_ids: BTreeMap<String, usize> = BTreeMap::new();
    let mut lit_list: Vec<String> = Vec::new();
    for f in &reachable {
        for bb in &f.blocks {
            for inst in &bb.insts {
                if let MirInst::ConstStr(_, s) = inst
                    && !lit_ids.contains_key(s)
                {
                    let idx = lit_list.len();
                    lit_ids.insert(s.clone(), idx);
                    lit_list.push(s.clone());
                }
            }
        }
    }
    if !lit_list.is_empty() {
        if sharded_mode {
            for idx in 0..lit_list.len() {
                let _ = writeln!(out, "extern TK_HIDDEN int64_t tk_lit_{idx};");
            }
        }
        let dst = if sharded_mode {
            &mut shard0_defs
        } else {
            &mut out
        };
        let lit_qual = if library_mode {
            "static TK_TLS int64_t"
        } else if sharded_mode {
            "TK_HIDDEN int64_t"
        } else {
            "static int64_t"
        };
        for idx in 0..lit_list.len() {
            let _ = writeln!(dst, "{lit_qual} tk_lit_{idx};");
        }
        dst.push_str("static void tk_init_lits(void) {\n");
        let use_fstr_lits = !use_native_str_arena
            && tier != RuntimeTier::None
            && !uses_native_sync
            && !library_mode;
        for (idx, s) in lit_list.iter().enumerate() {
            let esc = escape_c_str_bytes(s.as_bytes());
            if use_fstr_lits {
                let _ = writeln!(
                    dst,
                    "    tk_lit_{idx} = tk_fstr_new_view((const uint8_t*)\"{esc}\", {});",
                    s.len()
                );
            } else {
                let _ = writeln!(
                    dst,
                    "    tk_lit_{idx} = tk_rt_str_intern((const uint8_t*)\"{esc}\", {});",
                    s.len()
                );
            }
        }
        dst.push_str("}\n");
        if library_mode {
            dst.push_str("static TK_TLS int tk_lits_ready = 0;\n");
            dst.push_str("static inline void tk_ensure_lits(void) {\n    if (__builtin_expect(!tk_lits_ready, 0)) { tk_init_lits(); tk_lits_ready = 1; }\n}\n");
        }
        dst.push('\n');
    } else if library_mode {
        out.push_str("static inline void tk_ensure_lits(void) {}\n\n");
    }

    // Deduplicate compile-time embedded bytes (`embed_file!`) into `.rodata`
    let mut embed_ids: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
    let mut embed_list: Vec<&[u8]> = Vec::new();
    for f in &reachable {
        for bb in &f.blocks {
            for inst in &bb.insts {
                if let MirInst::EmbedBytes { bytes, .. } = inst
                    && !embed_ids.contains_key(bytes)
                {
                    let idx = embed_list.len();
                    embed_ids.insert(bytes.clone(), idx);
                    embed_list.push(bytes.as_slice());
                }
            }
        }
    }
    if !embed_list.is_empty() {
        if sharded_mode {
            for (idx, data) in embed_list.iter().enumerate() {
                let blen = data.len().max(1);
                let _ = writeln!(
                    out,
                    "extern TK_HIDDEN const uint8_t tk_embed_{idx}[{blen}];"
                );
            }
        }
        let dst = if sharded_mode {
            &mut shard0_defs
        } else {
            &mut out
        };
        let qual = if sharded_mode {
            "TK_HIDDEN const"
        } else {
            "static const"
        };
        for (idx, data) in embed_list.iter().enumerate() {
            let blen = data.len().max(1);
            let _ = write!(dst, "{qual} uint8_t tk_embed_{idx}[{blen}] = {{");
            if data.is_empty() {
                dst.push('0');
            } else {
                for (i, &b) in data.iter().enumerate() {
                    if i > 0 {
                        dst.push(',');
                    }
                    let _ = write!(dst, "{b}");
                }
            }
            dst.push_str("};\n");
        }
        dst.push('\n');
    }

    // Forward declarations
    for (fi, f) in reachable.iter().enumerate() {
        let is_exp = f.export.is_some();
        let decl_qual = if sharded_mode {
            if is_tiny_header_fn(fi) {
                if f.codegen_hints.inline == tektite_mir::InlineHint::Always {
                    "static inline TK_ALWAYS_INLINE"
                } else {
                    "static inline"
                }
            } else {
                "TK_FN_VIS"
            }
        } else if f.name != "main"
            && matches!(f.codegen_hints.inline, tektite_mir::InlineHint::Always)
        {
            "static inline TK_ALWAYS_INLINE"
        } else if f.name != "main"
            && matches!(f.codegen_hints.inline, tektite_mir::InlineHint::Inline)
        {
            "static inline"
        } else {
            "static"
        };
        let _ = write!(
            out,
            "{decl_qual} {} {}(",
            c_ty_for_fn(&f.ret_ty, false, is_exp, &mir.structs),
            c_fn_name(&f.name)
        );
        for (i, p) in f.params.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            let is_ptr = f
                .locals
                .get(p.local.0 as usize)
                .is_some_and(|l| l.is_inout_ptr);
            let _ = write!(
                out,
                "{} p_{}",
                c_ty_for_fn(&p.ty, is_ptr, is_exp, &mir.structs),
                p.local.0
            );
        }
        if f.params.is_empty() {
            out.push_str("void");
        }
        out.push_str(");\n");
    }
    out.push('\n');

    let bitstruct_sizes: BTreeMap<String, usize> = mir
        .bitstructs
        .iter()
        .map(|(k, v)| (k.clone(), v.size_bytes))
        .collect();
    // Fixed-point analysis: user functions that never resize, allocate, or free any container
    // (nor perform indirect calls). Callers' `(ptr, len)` and slot shadows stay valid across them.
    let mut container_pure_fns: BTreeSet<&str> = BTreeSet::new();
    let is_container_pure_intrinsic = |name: &str| -> bool {
        matches!(
            name,
            "ushr"
                | "rotl32"
                | "rotr32"
                | "ctz64"
                | "clz64"
                | "buf_get"
                | "buf_set"
                | "buf_len"
                | "buf_as_slice"
                | "buf_read_u32_le"
                | "buf_read_u32_be"
                | "buf_read_u64_le"
                | "buf_find_byte"
                | "buf_find_byte_range"
                | "buf_find_bytes_range"
                | "buf_find_any3"
                | "buf_rfind_byte"
                | "buf_count_byte"
                | "buf_hash_fnv64"
                | "buf_hash_wyhash"
                | "buf_cmp"
                | "buf_find_sub"
                | "buf_parse_i64_range"
                | "buf_parse_f64_range_bits"
                | "buf_crc32"
                | "buf_crc32_range"
                | "arr_get"
                | "arr_set"
                | "arr_len"
                | "arr_as_slice"
                | "arr_dot_f64_range_bits"
                | "vec_get"
                | "vec_set"
                | "vec_len"
                | "vec_sum"
                | "vec_sum_f64_bits"
                | "map_get"
                | "map_has"
                | "map_len"
                | "soa_get"
                | "soa_len"
                | "__obj_get"
                | "slice_len_val"
                | "slice_sub"
                | "slice_find_byte"
                | "slice_find_any3"
                | "slice_parse_i64"
                | "slice_crc32"
                | "slice_eq_str"
                | "slice_starts_with_str"
                | "str_len"
                | "str_byte_at"
                | "str_eq"
                | "str_hash_i64"
                | "str_index_of"
                | "str_contains"
                | "str_starts_with"
                | "str_ends_with"
                | "str_to_i64"
                | "f64_to_bits"
                | "f64_from_bits"
                | "crypto_ct_eq_buf"
                | "crypto_ed25519_verify"
                | "crypto_p256_verify"
        )
    };
    loop {
        let mut changed = false;
        for f in &reachable {
            if container_pure_fns.contains(f.name.as_str()) {
                continue;
            }
            let pure = f.blocks.iter().all(|bb| {
                bb.insts.iter().all(|inst| match inst {
                    MirInst::Call { callee, .. } => {
                        if fn_map.contains_key(callee.as_str()) {
                            container_pure_fns.contains(callee.as_str())
                        } else {
                            is_container_pure_intrinsic(callee.as_str())
                        }
                    }
                    _ => true,
                })
            });
            if pure {
                container_pure_fns.insert(f.name.as_str());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    // Interprocedural fixed-point: user functions that transitively NEVER mutate any `TkArr`/`Vec`
    // backing pointer or length (`arr_push*`/`arr_resize`/`arr_clear`/`arr_free`/`vec_push`/`vec_pop`),
    // so callers' flat `(dptr, dlen)` and `(ptr, len)` array shadows remain valid even if the callee
    // allocates strings, mutates maps/buffers, or calls non-array runtime helpers!
    let mut arr_data_stable_fns: BTreeSet<&str> = BTreeSet::new();
    let is_arr_data_mutating_intrinsic = |name: &str| {
        matches!(
            name,
            "arr_push"
                | "arr_push4"
                | "arr_push5"
                | "arr_alloc_slice"
                | "arr_resize"
                | "arr_clear"
                | "arr_free"
                | "vec_push"
                | "vec_pop"
                | "vec_free"
                | "web_router_match_buf"
                | "regex_find_all_bounds_buf"
                | "regex_captures_bounds_buf"
                | "regex_captures_bounds_anchored_buf"
                | "net_poll_wait"
                | "buf_find_all_byte"
                | "arr_sort_f64"
                | "arr_argsort_f64"
                | "arr_take_f64"
                | "arr_cmp_f64"
                | "arr_cmp_scalar_f64"
                | "gpu_buf_read_to_arr_f32"
                | "gpu_buf_read_to_arr_f64"
                | "gpu_buf_read_to_arr_u64"
                | "df_col_to_arr_i64"
                | "df_col_to_arr_f64"
                | "__drop_handle"
        ) || name.starts_with("closure_call")
    };
    loop {
        let mut changed = false;
        for f in &reachable {
            if arr_data_stable_fns.contains(f.name.as_str()) {
                continue;
            }
            let stable = f.blocks.iter().all(|bb| {
                bb.insts.iter().all(|inst| match inst {
                    MirInst::Call { callee, .. } => {
                        if fn_map.contains_key(callee.as_str()) {
                            arr_data_stable_fns.contains(callee.as_str())
                        } else {
                            !is_arr_data_mutating_intrinsic(callee.as_str())
                        }
                    }
                    _ => true,
                })
            });
            if stable {
                arr_data_stable_fns.insert(f.name.as_str());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    // Interprocedural fixed-point: user functions that transitively NEVER mutate any `ByteBuf`
    // backing pointer or length, so callers' `TkBuf` `(ptr, len)` shadows remain valid across them.
    let mut buf_data_stable_fns: BTreeSet<&str> = BTreeSet::new();
    let is_buf_data_mutating_intrinsic = |name: &str| {
        matches!(
            name,
            "buf_push"
                | "buf_resize"
                | "buf_clear"
                | "buf_free"
                | "buf_fill"
                | "buf_push_buf"
                | "buf_push_str"
                | "buf_push_i64"
                | "buf_push_f64_bits"
                | "buf_push_hex_u8"
                | "buf_sha256_hex_range"
                | "regex_replace_all_buf"
                | "lz4_compress_buf"
                | "lz4_decompress_buf"
                | "df_to_arrow_ipc_buf"
                | "arr_filter_mask_f64"
                | "gpu_buf_read_to_buf"
                | "gpu_buf_download"
                | "buf_from_bytes"
                | "ws_recv_buf"
                | "web_ws_recv_buf"
                | "webpush_encrypt"
                | "base64_decode_to_buf"
                | "buf_read_file"
                | "buf_read_stdin"
                | "buf_readdir"
                | "buf_readdir_typed"
                | "net_read_buf"
                | "net_read_buf_nb"
                | "net_udp_recv"
                | "net_udp_recv_from"
                | "tls_read_buf"
                | "sqlite_col_to_buf"
                | "__drop_handle"
        ) || name.starts_with("closure_call")
            || (name.starts_with("crypto_")
                && !matches!(
                    name,
                    "crypto_ct_eq_buf" | "crypto_ed25519_verify" | "crypto_p256_verify"
                ))
    };
    loop {
        let mut changed = false;
        for f in &reachable {
            if buf_data_stable_fns.contains(f.name.as_str()) {
                continue;
            }
            let stable = f.blocks.iter().all(|bb| {
                bb.insts.iter().all(|inst| match inst {
                    MirInst::Call { callee, .. } => {
                        if fn_map.contains_key(callee.as_str()) {
                            buf_data_stable_fns.contains(callee.as_str())
                        } else {
                            !is_buf_data_mutating_intrinsic(callee.as_str())
                        }
                    }
                    _ => true,
                })
            });
            if stable {
                buf_data_stable_fns.insert(f.name.as_str());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    // Interprocedural fixed-point: user functions that transitively NEVER allocate/free `TkArr`
    // table slots (`arr_new`/`vec_new`/`vec_with_capacity`/`arr_free`/`vec_free`/`__drop_handle`).
    // Resizing/pushing an existing array mutates `TkArr->{ptr,len}` in-place and NEVER moves
    // `tk_arr_slots`, so `TkArr*` shadows remain valid across calls like `ensure_regs(vm, ...)`!
    let mut arr_slot_stable_fns: BTreeSet<&str> = BTreeSet::new();
    let is_arr_slot_mutating_intrinsic = |name: &str| {
        matches!(
            name,
            "arr_new" | "vec_new" | "vec_with_capacity" | "arr_free" | "vec_free" | "__drop_handle"
        ) || name.starts_with("closure_call")
    };
    loop {
        let mut changed = false;
        for f in &reachable {
            if arr_slot_stable_fns.contains(f.name.as_str()) {
                continue;
            }
            let stable = f.blocks.iter().all(|bb| {
                bb.insts.iter().all(|inst| match inst {
                    MirInst::Call { callee, .. } => {
                        if fn_map.contains_key(callee.as_str()) {
                            arr_slot_stable_fns.contains(callee.as_str())
                        } else {
                            !is_arr_slot_mutating_intrinsic(callee.as_str())
                        }
                    }
                    _ => true,
                })
            });
            if stable {
                arr_slot_stable_fns.insert(f.name.as_str());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    // Interprocedural fixed-point: user functions that transitively NEVER allocate/free `TkObj`
    // table slots (`__obj_new`/`__obj_free`/`__drop_handle`/`closure_call*`), so `TkObj*` field
    // pointer shadows (`l_h_flds`) remain valid across calls!
    let mut obj_slot_stable_fns: BTreeSet<&str> = BTreeSet::new();
    let is_obj_slot_mutating_intrinsic = |name: &str| {
        matches!(name, "__obj_new" | "__obj_free" | "__drop_handle")
            || name.starts_with("closure_call")
    };
    loop {
        let mut changed = false;
        for f in &reachable {
            if obj_slot_stable_fns.contains(f.name.as_str()) {
                continue;
            }
            let stable = f.blocks.iter().all(|bb| {
                bb.insts.iter().all(|inst| match inst {
                    MirInst::Call { callee, .. } => {
                        if fn_map.contains_key(callee.as_str()) {
                            obj_slot_stable_fns.contains(callee.as_str())
                        } else {
                            !is_obj_slot_mutating_intrinsic(callee.as_str())
                        }
                    }
                    _ => true,
                })
            });
            if stable {
                obj_slot_stable_fns.insert(f.name.as_str());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    // Interprocedural fixed-point: user functions that transitively NEVER mutate struct fields
    // (`__obj_set`), free/alloc obj slots, or free/alloc array slots, so hoisted struct-field
    // `TkArr*` shadows (`l_h_f0_arr` for `h.kinds`, `h.a`, `h.b`, etc.) stay valid across calls!
    let mut obj_field_arr_stable_fns: BTreeSet<&str> = BTreeSet::new();
    let is_obj_field_arr_mutating_intrinsic = |name: &str| {
        matches!(
            name,
            "__obj_new"
                | "__obj_free"
                | "__obj_set"
                | "arr_new"
                | "arr_from_slice"
                | "arr_free"
                | "vec_new"
                | "vec_free"
                | "__drop_handle"
        ) || name.starts_with("closure_call")
    };
    loop {
        let mut changed = false;
        for f in &reachable {
            if obj_field_arr_stable_fns.contains(f.name.as_str()) {
                continue;
            }
            let stable = f.blocks.iter().all(|bb| {
                bb.insts.iter().all(|inst| match inst {
                    MirInst::Call { callee, .. } => {
                        if fn_map.contains_key(callee.as_str()) {
                            obj_field_arr_stable_fns.contains(callee.as_str())
                        } else {
                            !is_obj_field_arr_mutating_intrinsic(callee.as_str())
                        }
                    }
                    _ => true,
                })
            });
            if stable {
                obj_field_arr_stable_fns.insert(f.name.as_str());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let enable_fstr_loop_arena =
        !use_native_str_arena && tier != RuntimeTier::None && !uses_native_sync;
    // Function definitions (either single-TU or LPT bin-packed across parallel shards)
    let mut sharded_bodies: Vec<String> = Vec::new();
    let mut shard_inst_loads: Vec<usize> = Vec::new();
    if sharded_mode {
        // Emit tiny helper functions as `static inline` in `common_header` so every shard
        // inlines them with zero cross-TU overhead.
        for (fi, f) in reachable.iter().enumerate() {
            if is_tiny_header_fn(fi) {
                let hdr_qual = if f.codegen_hints.inline == tektite_mir::InlineHint::Always {
                    "static inline TK_ALWAYS_INLINE"
                } else {
                    "static inline"
                };
                emit_fn(
                    f,
                    &fn_map,
                    &container_pure_fns,
                    &arr_data_stable_fns,
                    &buf_data_stable_fns,
                    &arr_slot_stable_fns,
                    &obj_slot_stable_fns,
                    &obj_field_arr_stable_fns,
                    enable_fstr_loop_arena,
                    &lit_ids,
                    &asset_ids,
                    &mir.const_arrays,
                    &mir.structs,
                    &bitstruct_sizes,
                    &embed_ids,
                    Some(hdr_qual),
                    pgo_or_lto,
                    &mut out,
                )?;
            }
        }
        let num_shards = (total_mir_insts / 350)
            .clamp(2, max_shards.min(32))
            .min(regular_fn_indices.len());
        let mut shard_fn_lists: Vec<Vec<usize>> = vec![Vec::new(); num_shards];
        shard_inst_loads = vec![0usize; num_shards];
        // Account for shard 0's `TK_SHARD_IMPL` globals + `tk_init_lits`/`main` weight so LPT
        // gives the largest non-main user function its own dedicated core instead of piling onto shard 0.
        shard_inst_loads[0] = (shard0_defs.len() / 24).saturating_add(400);
        // Sort non-tiny functions largest-first (LPT) so huge functions get their own core
        // while keeping `main` in shard 0.
        let mut sorted_reg = regular_fn_indices.clone();
        sorted_reg.sort_by(|&a, &b| {
            fn_inst_counts[b]
                .cmp(&fn_inst_counts[a])
                .then_with(|| reachable[a].name.cmp(&reachable[b].name))
        });
        for fi in sorted_reg {
            let target_shard = if reachable[fi].name == "main" {
                0
            } else {
                shard_inst_loads
                    .iter()
                    .enumerate()
                    .min_by_key(|&(_, &load)| load)
                    .map_or(0, |(idx, _)| idx)
            };
            shard_fn_lists[target_shard].push(fi);
            shard_inst_loads[target_shard] += fn_inst_counts[fi];
        }
        sharded_bodies = vec![String::new(); num_shards];
        for (si, flist) in shard_fn_lists.into_iter().enumerate() {
            let sb = &mut sharded_bodies[si];
            if si == 0 {
                sb.push_str("#define TK_SHARD_IMPL 1\n");
            } else {
                sb.push_str("#define TK_SHARD_EXTERN 1\n");
            }
            if shard_inst_loads[si] > 2500 || total_mir_insts > 25_000 {
                sb.push_str("#define TK_LARGE_TU 1\n");
            }
            sb.push_str("#include \"tk_common.h\"\n\n");
            if si == 0 {
                sb.push_str(&shard0_defs);
            }
            for fi in flist {
                emit_fn(
                    reachable[fi],
                    &fn_map,
                    &container_pure_fns,
                    &arr_data_stable_fns,
                    &buf_data_stable_fns,
                    &arr_slot_stable_fns,
                    &obj_slot_stable_fns,
                    &obj_field_arr_stable_fns,
                    enable_fstr_loop_arena,
                    &lit_ids,
                    &asset_ids,
                    &mir.const_arrays,
                    &mir.structs,
                    &bitstruct_sizes,
                    &embed_ids,
                    Some("TK_FN_DEF"),
                    pgo_or_lto,
                    sb,
                )?;
            }
        }
        if uses_native_buf_arr && (uses_net || uses_crypto_tls) {
            let mut rt_cold = String::new();
            rt_cold.push_str("#define TK_SHARD_EXTERN 1\n");
            if uses_net {
                rt_cold.push_str("#define TK_NEED_WINSOCK 1\n");
            }
            rt_cold.push_str("#include \"tk_common.h\"\n\n");
            if uses_net {
                rt_cold.push_str(NATIVE_NET_POLL_C11_PREAMBLE);
            }
            if uses_crypto_tls {
                rt_cold.push_str(NATIVE_CRYPTO_TLS_C11_PREAMBLE);
            }
            sharded_bodies.push(rt_cold);
        }
    } else {
        for f in &reachable {
            emit_fn(
                f,
                &fn_map,
                &container_pure_fns,
                &arr_data_stable_fns,
                &buf_data_stable_fns,
                &arr_slot_stable_fns,
                &obj_slot_stable_fns,
                &obj_field_arr_stable_fns,
                enable_fstr_loop_arena,
                &lit_ids,
                &asset_ids,
                &mir.const_arrays,
                &mir.structs,
                &bitstruct_sizes,
                &embed_ids,
                None,
                pgo_or_lto,
                &mut out,
            )?;
        }
    }

    if library_mode {
        if emit_public_c_exports {
            for r in roots {
                let Some(f) = fn_map.get(r.as_str()) else {
                    continue;
                };
                let is_exp = f.export.is_some();
                let ret_c = c_ty_for_fn(&f.ret_ty, false, is_exp, &mir.structs);
                let _ = write!(out, "{ret_c} {}(", f.name);
                if f.params.is_empty() {
                    out.push_str("void");
                } else {
                    for (i, p) in f.params.iter().enumerate() {
                        if i > 0 {
                            out.push_str(", ");
                        }
                        let is_ptr = f
                            .locals
                            .get(p.local.0 as usize)
                            .is_some_and(|l| l.is_inout_ptr);
                        let p_ty = c_ty_for_fn(&p.ty, is_ptr, is_exp, &mir.structs);
                        let _ = write!(out, "{p_ty} p_{i}");
                    }
                }
                out.push_str(") {\n");
                if !lit_list.is_empty() {
                    out.push_str("    tk_ensure_lits();\n");
                }
                let call_args: Vec<String> =
                    (0..f.params.len()).map(|i| format!("p_{i}")).collect();
                if f.ret_ty == MirType::Void {
                    let _ = writeln!(out, "    {}({});", c_fn_name(&f.name), call_args.join(", "));
                } else {
                    let _ = writeln!(
                        out,
                        "    return {}({});",
                        c_fn_name(&f.name),
                        call_args.join(", ")
                    );
                }
                out.push_str("}\n\n");
            }
        }
        return Some(C11LibraryOutput {
            c_source: out,
            sharded: None,
            tier,
            compiled_roots,
            uses_native_str_arena: use_native_str_arena,
            uses_native_composite,
            uses_native_buf_arr,
            has_lits: !lit_list.is_empty(),
        });
    }

    let main_fn = main_fn?;
    let main_dst: &mut String = if sharded_mode {
        &mut sharded_bodies[0]
    } else {
        &mut out
    };

    // Emit runtime CFI callback registration initializer for Rust runtime callback targets
    if needs_rt_callback_reg {
        main_dst.push_str("static void tk_init_callbacks(void) {\n");
        for target in &fn_addr_targets {
            if let Some(tf) = fn_map.get(target) {
                let sig_tag: i64 = match (tf.params.len(), &tf.ret_ty) {
                    (0, MirType::I64) => 1,
                    (1, MirType::I64) if tf.params[0].ty == MirType::I64 => 2,
                    (2, MirType::I64)
                        if tf.params[0].ty == MirType::I64 && tf.params[1].ty == MirType::I64 =>
                    {
                        3
                    }
                    _ => 0,
                };
                if sig_tag > 0 {
                    let _ = writeln!(
                        main_dst,
                        "    tk_rt_register_callback((int64_t)(uintptr_t)&{}, {sig_tag}LL);",
                        c_fn_name(target)
                    );
                }
            }
        }
        main_dst.push_str("}\n\n");
    }

    // C `main` entry point (wire `argc`/`argv` into runtime on musl/macOS/Windows)
    if tier != RuntimeTier::None {
        main_dst.push_str("extern void tk_rt_init_args(int argc, const char** argv);\n");
        let proven_single_threaded = tier == RuntimeTier::Full
            && !uses_native_sync
            && !used_intrinsics.iter().any(|&(sym, _)| {
                sym.contains("server")
                    || sym.contains("serve")
                    || sym.contains("live_")
                    || sym.contains("thread")
                    || sym.contains("par_")
                    || sym.contains("pool")
                    || sym.contains("async")
                    || sym.contains("http_listen")
                    || sym.contains("ws_")
            });
        if proven_single_threaded {
            main_dst.push_str("extern void tk_rt_set_single_threaded(int64_t flag);\n");
        }
        if !used_intrinsics
            .iter()
            .any(|&(s, _)| s == "tk_rt_stdout_flush")
        {
            main_dst.push_str(
                "#ifndef tk_rt_stdout_flush\nextern int64_t tk_rt_stdout_flush(void);\n#endif\n",
            );
        }
        let init_st_call = if proven_single_threaded {
            "    tk_rt_set_single_threaded(1LL);\n"
        } else {
            ""
        };
        let init_lits_call = if lit_list.is_empty() {
            ""
        } else {
            "    tk_init_lits();\n"
        };
        let init_assets_call = if asset_list.is_empty() {
            ""
        } else {
            "    tk_init_assets();\n"
        };
        let init_cbs_call = if !needs_rt_callback_reg {
            ""
        } else {
            "    tk_init_callbacks();\n"
        };
        if main_fn.ret_ty == MirType::Void {
            let _ = write!(
                main_dst,
                "#ifdef __wasm__\nstatic int tk_wasm_inited = 0;\n__attribute__((constructor)) static void tk_wasm_ctor_init(void) {{\n    if (tk_wasm_inited) return;\n    tk_wasm_inited = 1;\n{init_st_call}{init_lits_call}{init_assets_call}{init_cbs_call}}}\nint64_t tk_wasm_entry_main(void) {{\n    tk_wasm_ctor_init();\n    tk_fn_main();\n    tk_rt_stdout_flush();\n    return 0;\n}}\n#else\nint main(int argc, const char** argv) {{\n    tk_rt_init_args(argc, argv);\n{init_st_call}{init_lits_call}{init_assets_call}{init_cbs_call}    tk_fn_main();\n    tk_rt_stdout_flush();\n    return 0;\n}}\n#endif\n",
            );
        } else {
            let _ = write!(
                main_dst,
                "#ifdef __wasm__\nstatic int tk_wasm_inited = 0;\n__attribute__((constructor)) static void tk_wasm_ctor_init(void) {{\n    if (tk_wasm_inited) return;\n    tk_wasm_inited = 1;\n{init_st_call}{init_lits_call}{init_assets_call}{init_cbs_call}}}\nint64_t tk_wasm_entry_main(void) {{\n    tk_wasm_ctor_init();\n    int64_t rc = tk_fn_main();\n    tk_rt_stdout_flush();\n    return rc;\n}}\n#else\nint main(int argc, const char** argv) {{\n    tk_rt_init_args(argc, argv);\n{init_st_call}{init_lits_call}{init_assets_call}{init_cbs_call}    int64_t rc = tk_fn_main();\n    tk_rt_stdout_flush();\n    return (int)(rc & 255LL);\n}}\n#endif\n",
            );
        }
    } else if main_fn.ret_ty == MirType::Void {
        let init_lits_call = if lit_list.is_empty() {
            ""
        } else {
            "    tk_init_lits();\n"
        };
        let _ = write!(
            main_dst,
            "#ifdef __wasm__\nstatic int tk_wasm_inited = 0;\n__attribute__((constructor)) static void tk_wasm_ctor_init(void) {{\n    if (tk_wasm_inited) return;\n    tk_wasm_inited = 1;\n{init_lits_call}}}\nint64_t tk_wasm_entry_main(void) {{\n    tk_wasm_ctor_init();\n    tk_fn_main();\n    return 0;\n}}\n#else\nint main(void) {{\n{init_lits_call}    tk_fn_main();\n    return 0;\n}}\n#endif\n"
        );
    } else {
        let init_lits_call = if lit_list.is_empty() {
            ""
        } else {
            "    tk_init_lits();\n"
        };
        let _ = write!(
            main_dst,
            "#ifdef __wasm__\nstatic int tk_wasm_inited = 0;\n__attribute__((constructor)) static void tk_wasm_ctor_init(void) {{\n    if (tk_wasm_inited) return;\n    tk_wasm_inited = 1;\n{init_lits_call}}}\nint64_t tk_wasm_entry_main(void) {{\n    tk_wasm_ctor_init();\n    return tk_fn_main();\n}}\n#else\nint main(void) {{\n{init_lits_call}    return (int)(tk_fn_main() & 255LL);\n}}\n#endif\n"
        );
    }
    let _ = shard_inst_loads;
    let (c_source, sharded) = if sharded_mode {
        (
            String::new(),
            Some(C11ShardedUnits {
                common_header: out,
                shards: sharded_bodies,
            }),
        )
    } else {
        (out, None)
    };
    Some(C11LibraryOutput {
        c_source,
        sharded,
        tier,
        compiled_roots,
        uses_native_str_arena: use_native_str_arena,
        uses_native_composite,
        uses_native_buf_arr,
        has_lits: !lit_list.is_empty(),
    })
}

fn infer_vreg_types(
    f: &MirFunction,
    fn_map: &BTreeMap<&str, &MirFunction>,
    structs: &BTreeMap<String, StructInfo>,
) -> BTreeMap<VReg, (MirType, bool)> {
    let mut map: BTreeMap<VReg, (MirType, bool)> = BTreeMap::new();
    for bb in &f.blocks {
        for inst in &bb.insts {
            match inst {
                MirInst::StructConstruct {
                    dst, struct_name, ..
                } => {
                    map.insert(*dst, (MirType::Struct(struct_name.clone()), false));
                }
                MirInst::StructField {
                    dst,
                    struct_name,
                    field,
                    ..
                } => {
                    let fty = structs
                        .get(struct_name)
                        .and_then(|s| s.fields.iter().find(|(n, _, _)| n == field))
                        .map(|(_, t, _)| MirType::from_ty(t))
                        .unwrap_or(MirType::I64);
                    map.insert(*dst, (fty, false));
                }
                MirInst::ConstInt(d, _)
                | MirInst::ConstBool(d, _)
                | MirInst::ConstStr(d, _)
                | MirInst::ConstAsset { dst: d, .. }
                | MirInst::ConstArrayLoad { dst: d, .. }
                | MirInst::SliceLen(d, _)
                | MirInst::SliceRangeEq { dst: d, .. }
                | MirInst::BitStructFieldLoad { dst: d, .. }
                | MirInst::FnAddr(d, _)
                | MirInst::CastFloatToInt(d, _)
                | MirInst::F64ToBits(d, _) => {
                    map.insert(*d, (MirType::I64, false));
                }
                MirInst::SliceLoad { dst, elem_ty, .. } => {
                    map.insert(*dst, (elem_ty.clone(), false));
                }
                MirInst::BitStructView {
                    dst, struct_name, ..
                } => {
                    map.insert(*dst, (MirType::BitStruct(struct_name.clone()), false));
                }
                MirInst::EmbedBytes { dst, .. } => {
                    map.insert(*dst, (MirType::Slice(Box::new(MirType::U8)), false));
                }
                MirInst::ConstFloat(d, _)
                | MirInst::CastIntToFloat(d, _)
                | MirInst::I64ToF64Bits(d, _)
                | MirInst::Sqrt(d, _)
                | MirInst::Fabs(d, _)
                | MirInst::SimdReduceAddF64(d, _) => {
                    map.insert(*d, (MirType::F64, false));
                }
                MirInst::SimdReduceAddI64(d, _) => {
                    map.insert(*d, (MirType::I64, false));
                }
                MirInst::SimdSplatF64(d, _) | MirInst::SimdLoadF64x2 { dst: d, .. } => {
                    map.insert(*d, (MirType::F64x2, false));
                }
                MirInst::SimdSplatI64(d, _) | MirInst::SimdLoadI64x2 { dst: d, .. } => {
                    map.insert(*d, (MirType::I64x2, false));
                }
                MirInst::SimdBinOp(d, op, _, _) => {
                    let ty = match op {
                        tektite_mir::MirSimdOp::F64x2Add
                        | tektite_mir::MirSimdOp::F64x2Sub
                        | tektite_mir::MirSimdOp::F64x2Mul => MirType::F64x2,
                        _ => MirType::I64x2,
                    };
                    map.insert(*d, (ty, false));
                }
                MirInst::LoadLocal(d, lid) => {
                    if let Some(l) = f.locals.get(lid.0 as usize) {
                        map.insert(*d, (l.ty.clone(), l.is_inout_ptr));
                    } else {
                        map.insert(*d, (MirType::I64, false));
                    }
                }
                MirInst::AddrOfLocal(d, lid) => {
                    let ty = f
                        .locals
                        .get(lid.0 as usize)
                        .map_or(MirType::I64, |l| l.ty.clone());
                    map.insert(*d, (ty, true));
                }
                MirInst::LoadPtr(d, _, ty) => {
                    map.insert(*d, (ty.clone(), false));
                }
                MirInst::BinOp(d, op, _, _) => {
                    let ty = match op {
                        MirBinOp::FAdd | MirBinOp::FSub | MirBinOp::FMul | MirBinOp::FDiv => {
                            MirType::F64
                        }
                        _ => MirType::I64,
                    };
                    map.insert(*d, (ty, false));
                }
                MirInst::UnaryOp(d, op, _) => {
                    let ty = match op {
                        MirUnaryOp::FNeg => MirType::F64,
                        _ => MirType::I64,
                    };
                    map.insert(*d, (ty, false));
                }
                MirInst::Call {
                    dst: Some(d),
                    callee,
                    ..
                } => {
                    let ty = if callee == "buf_as_slice"
                        || callee == "slice_sub"
                        || callee == "str_as_bytes"
                    {
                        MirType::Slice(Box::new(MirType::U8))
                    } else if callee == "arr_as_slice" {
                        MirType::Slice(Box::new(MirType::I64))
                    } else if matches!(
                        callee.as_str(),
                        "ptr_get_f64"
                            | "mem_load_f64"
                            | "mem_load_f32"
                            | "arr_sum_f64"
                            | "arr_min_f64"
                            | "arr_max_f64"
                            | "gpu_reduce_sum_f32"
                            | "gpu_reduce_f64"
                            | "jit_call_f64_1"
                            | "jit_call_f64_2"
                            | "jit_call_ptr_f64_1"
                            | "jit_call_ptr_f64_2"
                    ) {
                        MirType::F64
                    } else {
                        fn_map
                            .get(callee.as_str())
                            .map_or(MirType::I64, |cf| cf.ret_ty.clone())
                    };
                    map.insert(*d, (ty, false));
                }
                MirInst::ClockNow(d) | MirInst::RandNext(d) | MirInst::TraceBegin(d, _) => {
                    map.insert(*d, (MirType::I64, false));
                }
                _ => {}
            }
        }
    }
    map
}

struct BitmaskBoundsProof {
    vreg_upper_bound: BTreeMap<VReg, i64>,
    proven_arr_lids: BTreeSet<LocalId>,
    proven_of_arrs: BTreeSet<(LocalId, i64)>,
    proven_of_bufs: BTreeSet<(LocalId, i64)>,
}

#[allow(clippy::too_many_arguments)]
fn emit_fn(
    f: &MirFunction,
    fn_map: &BTreeMap<&str, &MirFunction>,
    container_pure_fns: &BTreeSet<&str>,
    arr_data_stable_fns: &BTreeSet<&str>,
    buf_data_stable_fns: &BTreeSet<&str>,
    arr_slot_stable_fns: &BTreeSet<&str>,
    obj_slot_stable_fns: &BTreeSet<&str>,
    obj_field_arr_stable_fns: &BTreeSet<&str>,
    enable_fstr_loop_arena: bool,
    lit_ids: &BTreeMap<String, usize>,
    asset_ids: &BTreeMap<(String, String), usize>,
    const_arrays: &BTreeMap<String, Vec<i64>>,
    structs: &BTreeMap<String, StructInfo>,
    bitstruct_sizes: &BTreeMap<String, usize>,
    embed_ids: &BTreeMap<Vec<u8>, usize>,
    fn_qual_override: Option<&str>,
    pgo_or_lto: bool,
    out: &mut String,
) -> Option<()> {
    emit_fn_impl(
        f,
        fn_map,
        container_pure_fns,
        arr_data_stable_fns,
        buf_data_stable_fns,
        arr_slot_stable_fns,
        obj_slot_stable_fns,
        obj_field_arr_stable_fns,
        enable_fstr_loop_arena,
        lit_ids,
        asset_ids,
        const_arrays,
        structs,
        bitstruct_sizes,
        embed_ids,
        fn_qual_override,
        pgo_or_lto,
        None,
        out,
    )
}

#[allow(clippy::too_many_arguments)]
fn emit_fn_impl(
    f: &MirFunction,
    fn_map: &BTreeMap<&str, &MirFunction>,
    container_pure_fns: &BTreeSet<&str>,
    arr_data_stable_fns: &BTreeSet<&str>,
    buf_data_stable_fns: &BTreeSet<&str>,
    arr_slot_stable_fns: &BTreeSet<&str>,
    obj_slot_stable_fns: &BTreeSet<&str>,
    obj_field_arr_stable_fns: &BTreeSet<&str>,
    enable_fstr_loop_arena: bool,
    lit_ids: &BTreeMap<String, usize>,
    asset_ids: &BTreeMap<(String, String), usize>,
    const_arrays: &BTreeMap<String, Vec<i64>>,
    structs: &BTreeMap<String, StructInfo>,
    bitstruct_sizes: &BTreeMap<String, usize>,
    embed_ids: &BTreeMap<Vec<u8>, usize>,
    fn_qual_override: Option<&str>,
    pgo_or_lto: bool,
    ib_fast_proof: Option<&BitmaskBoundsProof>,
    parent_out: &mut String,
) -> Option<()> {
    let mut fn_buf = String::with_capacity(4096);
    let out = &mut fn_buf;
    if !f.source_file.is_empty() && f.source_line > 0 {
        let escaped_file = escape_c_line_path(&f.source_file);
        let _ = writeln!(out, "#line {} \"{escaped_file}\"", f.source_line);
    }
    let is_main = f.name == "main";
    let is_exp = f.export.is_some();
    let has_dense_switch = f.blocks.iter().any(|bb| {
        if let Terminator::SwitchInt { targets, .. } = &bb.term
            && targets.len() >= 8
        {
            let mut min_v = i64::MAX;
            let mut max_v = i64::MIN;
            for &(v, _) in targets {
                min_v = min_v.min(v);
                max_v = max_v.max(v);
            }
            max_v
                .checked_sub(min_v)
                .is_some_and(|span| (0..=511).contains(&span))
        } else {
            false
        }
    });
    let qual = if ib_fast_proof.is_some() {
        "static"
    } else if let Some(ov) = fn_qual_override {
        ov
    } else if !is_main && f.codegen_hints.inline == tektite_mir::InlineHint::Always {
        "static inline TK_ALWAYS_INLINE"
    } else if !is_main
        && (f.codegen_hints.inline == tektite_mir::InlineHint::Inline
            || (!f.codegen_hints.cold
                && f.codegen_hints.inline != tektite_mir::InlineHint::Never
                && f.blocks.len() <= 8))
    {
        "static inline"
    } else {
        "static"
    };
    let mut seen_bbs: BTreeSet<tektite_mir::BlockId> = BTreeSet::new();
    let has_loop = f.blocks.iter().any(|bb| {
        seen_bbs.insert(bb.id);
        match &bb.term {
            Terminator::Jump(t) => seen_bbs.contains(t),
            Terminator::Branch {
                then_bb, else_bb, ..
            } => seen_bbs.contains(then_bb) || seen_bbs.contains(else_bb),
            Terminator::SwitchInt {
                targets, otherwise, ..
            } => {
                targets.iter().any(|&(_, t)| seen_bbs.contains(&t)) || seen_bbs.contains(otherwise)
            }
            Terminator::Return(_) => false,
        }
    });
    let mut fn_attrs = String::new();
    if f.codegen_hints.cold {
        fn_attrs.push_str("TK_COLD ");
    } else if f.codegen_hints.inline == tektite_mir::InlineHint::Never
        || (!is_main
            && fn_qual_override.is_none()
            && ib_fast_proof.is_none()
            && f.codegen_hints.inline == tektite_mir::InlineHint::None
            && has_loop
            && f.blocks.len() >= 32)
    {
        fn_attrs.push_str("TK_NOINLINE ");
    }
    if f.codegen_hints.hot {
        fn_attrs.push_str("TK_HOT ");
    }
    if f.codegen_hints.threaded_dispatch {
        fn_attrs.push_str("TK_THREADED_DISPATCH_FN ");
    } else if has_dense_switch && has_loop {
        fn_attrs.push_str("TK_THREADED_FN ");
    } else if !pgo_or_lto && !f.codegen_hints.hot && f.blocks.len() > 350 {
        fn_attrs.push_str("TK_GIANT_DISPATCH_FN ");
    }
    let emitted_fn_name = if ib_fast_proof.is_some() {
        format!("{}_ibfast", c_fn_name(&f.name))
    } else {
        c_fn_name(&f.name)
    };
    let _ = write!(
        out,
        "{qual} {fn_attrs}{} {emitted_fn_name}(",
        c_ty_for_fn(&f.ret_ty, false, is_exp, structs),
    );
    for (i, p) in f.params.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        let is_ptr = f
            .locals
            .get(p.local.0 as usize)
            .is_some_and(|l| l.is_inout_ptr);
        let _ = write!(
            out,
            "{} p_{}",
            c_ty_for_fn(&p.ty, is_ptr, is_exp, structs),
            p.local.0
        );
    }
    if f.params.is_empty() {
        out.push_str("void");
    }
    out.push_str(") {\n");

    let param_set: BTreeSet<u32> = f.params.iter().map(|p| p.local.0).collect();
    // Prune dead local slots AND track single-BB non-escaping scalar locals for coloring
    // into a tiny shared pool (`_bl_i64_0..M`, `_bl_f64_0..K`) after container shadow sets
    // are finalized (so shadowed container handles always keep their own `l_N` slot).
    let mut used_locals: BTreeSet<u32> = param_set.clone();
    let mut local_bb_set: BTreeMap<u32, BTreeSet<usize>> = BTreeMap::new();
    let mut local_first_is_store: BTreeMap<u32, bool> = BTreeMap::new();
    let mut early_addr_taken: BTreeSet<u32> = BTreeSet::new();
    for (bi, bb) in f.blocks.iter().enumerate() {
        for inst in &bb.insts {
            match inst {
                MirInst::LoadLocal(_, l) => {
                    used_locals.insert(l.0);
                    local_bb_set.entry(l.0).or_default().insert(bi);
                    local_first_is_store.entry(l.0).or_insert(false);
                }
                MirInst::StoreLocal(l, _) => {
                    used_locals.insert(l.0);
                    local_bb_set.entry(l.0).or_default().insert(bi);
                    local_first_is_store.entry(l.0).or_insert(true);
                }
                MirInst::AddrOfLocal(_, l) => {
                    used_locals.insert(l.0);
                    early_addr_taken.insert(l.0);
                }
                _ => {}
            }
        }
    }

    // For MVS `noalias` `Slice<T>` params, bind a `const uint8_t* __restrict` local shadow
    // so GCC/Clang auto-vectorize multi-slice loops without runtime overlap checks!
    let mut restrict_slices: BTreeSet<LocalId> = BTreeSet::new();
    for p in &f.params {
        if p.noalias && matches!(p.ty, MirType::Slice(_)) {
            let reassigned = f
                .blocks
                .iter()
                .flat_map(|b| &b.insts)
                .any(|inst| matches!(inst, MirInst::StoreLocal(lid, _) if *lid == p.local));
            if !reassigned {
                restrict_slices.insert(p.local);
                let _ = writeln!(
                    out,
                    "    uint8_t* __restrict l_{0}_rptr = (uint8_t*)p_{0}.ptr; if (!l_{0}_rptr) p_{0}.len = 0;",
                    p.local.0
                );
            }
        }
    }

    let vtypes = infer_vreg_types(f, fn_map, structs);
    // Bookmark where VReg declarations will be inserted once `emitted_blocks` is built
    // so we can (a) omit declarations for folded/dead VRegs and (b) color single-BB
    // VRegs using their exact emitted C line intervals (respecting all multi-instruction
    // fusions like `sbuf_begin..sbuf_finish` and `fused_sql_exec`).
    let vreg_decl_pos = out.len();

    // Collect compile-time integer/string constants, address-taken locals, LoadLocal origins,
    // and register-cached `(ptr, len)` shadows for `ByteBuf` / `IntArr` / `Vec` locals!
    let mut const_ints: BTreeMap<VReg, i64> = BTreeMap::new();
    let mut const_strs: BTreeMap<VReg, &str> = BTreeMap::new();
    let mut vreg_bitmask_hi: BTreeMap<VReg, u64> = BTreeMap::new();
    let mut addr_taken_locals: BTreeSet<LocalId> = BTreeSet::new();
    let mut vreg_to_local: BTreeMap<VReg, LocalId> = BTreeMap::new();
    let mut local_store_srcs: BTreeMap<LocalId, Vec<VReg>> = BTreeMap::new();
    let mut vreg_store_count: BTreeMap<VReg, usize> = BTreeMap::new();
    let mut vreg_to_stored_locals: BTreeMap<VReg, Vec<LocalId>> = BTreeMap::new();
    let mut vreg_def_loc: BTreeMap<VReg, (usize, usize)> = BTreeMap::new();
    let mut local_store_loc: BTreeMap<LocalId, (usize, usize)> = BTreeMap::new();
    let mut buf_shadows: BTreeSet<LocalId> = BTreeSet::new();
    let mut arr_shadows: BTreeSet<LocalId> = BTreeSet::new();
    let mut arr_ptr_shadows: BTreeSet<LocalId> = BTreeSet::new();
    let mut map_shadows: BTreeSet<LocalId> = BTreeSet::new();
    let mut soa_shadows: BTreeSet<LocalId> = BTreeSet::new();
    let mut obj_shadows: BTreeSet<LocalId> = BTreeSet::new();
    let mut vreg_to_obj_local: BTreeMap<VReg, LocalId> = BTreeMap::new();
    for (bi, bb) in f.blocks.iter().enumerate() {
        for (ii, inst) in bb.insts.iter().enumerate() {
            if let Some(d) = mir_inst_dst(inst) {
                vreg_def_loc.insert(d, (bi, ii));
            }
            match inst {
                MirInst::ConstInt(d, c) => {
                    const_ints.insert(*d, *c);
                    if *c >= 0 {
                        vreg_bitmask_hi.insert(*d, *c as u64);
                    }
                }
                MirInst::ConstStr(d, s) => {
                    const_strs.insert(*d, s.as_str());
                }
                MirInst::AddrOfLocal(_, lid) => {
                    addr_taken_locals.insert(*lid);
                }
                MirInst::LoadLocal(d, lid) => {
                    vreg_to_local.insert(*d, *lid);
                }
                MirInst::StoreLocal(l, s) => {
                    local_store_srcs.entry(*l).or_default().push(*s);
                    *vreg_store_count.entry(*s).or_insert(0) += 1;
                    vreg_to_stored_locals.entry(*s).or_default().push(*l);
                    local_store_loc.insert(*l, (bi, ii));
                }
                _ => {}
            }
        }
    }
    // Exclude locals that are reassigned (multiple stores, or param with any store) from shadow
    // fast paths so an earlier `LoadLocal` vreg can never observe a newly-stored handle's shadow!
    let is_reassigned = |lid: &LocalId| -> bool {
        let stores = local_store_srcs.get(lid).map_or(0, Vec::len);
        stores > 1 || (param_set.contains(&lid.0) && stores > 0)
    };
    // Map store-forwarded VRegs back to their unique single-assigned local when `StoreLocal(lid, s)`
    // executes in the defining block before any other use of `s` (e.g. `let a = arr_new(256);
    // arr_resize(a, 256)` after MIR store-to-load forwarding). This ensures mutating builtins and
    // escape analysis recognize forwarded handle VRegs just like `LoadLocal` VRegs!
    for (&lid, srcs) in &local_store_srcs {
        if is_reassigned(&lid) || addr_taken_locals.contains(&lid) || srcs.len() != 1 {
            continue;
        }
        let s = srcs[0];
        if vreg_store_count.get(&s).copied() != Some(1) || vreg_to_local.contains_key(&s) {
            continue;
        }
        if let (Some(&(def_bi, def_ii)), Some(&(st_bi, st_ii))) =
            (vreg_def_loc.get(&s), local_store_loc.get(&lid))
            && def_bi == st_bi
            && def_ii < st_ii
        {
            let used_before_store = f.blocks[def_bi].insts[def_ii + 1..st_ii]
                .iter()
                .any(|inst| mir_inst_uses_vreg(inst, s));
            if !used_before_store {
                vreg_to_local.insert(s, lid);
            }
        }
    }
    for bb in &f.blocks {
        for inst in &bb.insts {
            if let MirInst::BinOp(d, MirBinOp::BitAnd, a, b) = inst {
                if let Some(&m) = const_ints.get(b)
                    && m >= 0
                {
                    vreg_bitmask_hi.insert(*d, m as u64);
                } else if let Some(&m) = const_ints.get(a)
                    && m >= 0
                {
                    vreg_bitmask_hi.insert(*d, m as u64);
                }
            }
        }
    }
    // Map each SoA column (`__soa_{vec_id}_c{k}`) to its lockstep column 0 (`__soa_{vec_id}_c0`)
    // so `arr_get` across columns shares ONE length bound (enabling AVX-512 auto-vectorization!).
    let mut soa_c0_by_prefix: BTreeMap<String, LocalId> = BTreeMap::new();
    for loc in &f.locals {
        if let Some(prefix) = loc.name.strip_suffix("_c0")
            && prefix.starts_with("__soa_")
        {
            soa_c0_by_prefix.insert(prefix.to_string(), loc.id);
        }
    }
    let mut soa_len_owner: BTreeMap<LocalId, LocalId> = BTreeMap::new();
    for loc in &f.locals {
        if let Some(pos) = loc.name.rfind("_c")
            && loc.name.starts_with("__soa_")
            && let Some(&c0) = soa_c0_by_prefix.get(&loc.name[..pos])
        {
            soa_len_owner.insert(loc.id, c0);
        }
    }
    for bb in &f.blocks {
        for inst in &bb.insts {
            if let MirInst::LoadPtr(d, p, _) = inst
                && let Some(&lid) = vreg_to_local.get(p)
                && let Some(loc) = f.locals.get(lid.0 as usize)
                && loc.is_inout_ptr
                && matches!(loc.ty, MirType::Struct(_))
            {
                vreg_to_obj_local.insert(*d, lid);
            }
        }
    }
    for bb in &f.blocks {
        for inst in &bb.insts {
            if let MirInst::Call { callee, args, .. } = inst
                && matches!(callee.as_str(), "__obj_get" | "__obj_set")
                && let Some(a0) = args.first()
            {
                let obj_lid = vreg_to_obj_local.get(a0).copied().or_else(|| {
                    vreg_to_local.get(a0).copied().filter(|lid| {
                        f.locals.get(lid.0 as usize).is_some_and(|loc| {
                            !loc.is_inout_ptr
                                && matches!(loc.ty, MirType::Struct(ref sn) if !(is_exp && is_repr_c_value_struct(sn, structs)))
                        })
                    })
                });
                if let Some(lid) = obj_lid
                    && !addr_taken_locals.contains(&lid)
                {
                    obj_shadows.insert(lid);
                }
            }
            if let MirInst::Call { callee, args, .. } = inst
                && let Some(a0) = args.first()
                && let Some(&lid) = vreg_to_local.get(a0)
                && !addr_taken_locals.contains(&lid)
                && let Some(loc) = f.locals.get(lid.0 as usize)
            {
                if matches!(
                    callee.as_str(),
                    "buf_get"
                        | "buf_set"
                        | "buf_read_u32_le"
                        | "buf_read_u32_be"
                        | "buf_read_u64_le"
                        | "buf_write_u32_le"
                        | "buf_write_u32_be"
                        | "buf_write_u64_le"
                        | "buf_find_byte"
                        | "buf_find_byte_range"
                        | "buf_find_bytes_range"
                        | "buf_parse_i64_range"
                        | "buf_parse_f64_range_bits"
                        | "buf_cmp"
                        | "crypto_hmac_sha256_range"
                ) && matches!(loc.ty, MirType::ByteBuf | MirType::I64)
                {
                    buf_shadows.insert(lid);
                    let extra_buf_idx = match callee.as_str() {
                        "buf_cmp" => Some(2usize),
                        "buf_find_bytes_range" => Some(3usize),
                        "crypto_hmac_sha256_range" => Some(3usize),
                        _ => None,
                    };
                    if let Some(ei) = extra_buf_idx
                        && let Some(ae) = args.get(ei)
                        && let Some(&lide) = vreg_to_local.get(ae)
                        && !addr_taken_locals.contains(&lide)
                        && let Some(loce) = f.locals.get(lide.0 as usize)
                        && matches!(loce.ty, MirType::ByteBuf | MirType::I64)
                    {
                        buf_shadows.insert(lide);
                    }
                } else if callee == "web_router_match_buf"
                    && let Some(a2) = args.get(2)
                    && let Some(&lid2) = vreg_to_local.get(a2)
                    && !addr_taken_locals.contains(&lid2)
                    && let Some(loc2) = f.locals.get(lid2.0 as usize)
                    && matches!(loc2.ty, MirType::ByteBuf | MirType::I64)
                {
                    buf_shadows.insert(lid2);
                } else if matches!(
                    callee.as_str(),
                    "arr_get" | "arr_set" | "vec_get" | "vec_set" | "arr_dot_f64_range_bits"
                ) && matches!(loc.ty, MirType::IntArr | MirType::Vec | MirType::I64)
                {
                    arr_shadows.insert(lid);
                    if callee == "arr_dot_f64_range_bits"
                        && let Some(a2) = args.get(2)
                        && let Some(&lid2) = vreg_to_local.get(a2)
                        && !addr_taken_locals.contains(&lid2)
                        && let Some(loc2) = f.locals.get(lid2.0 as usize)
                        && matches!(loc2.ty, MirType::IntArr | MirType::Vec | MirType::I64)
                    {
                        arr_shadows.insert(lid2);
                    }
                } else if matches!(
                    callee.as_str(),
                    "arr_push" | "arr_push4" | "arr_push5" | "arr_alloc_slice" | "vec_push"
                ) && matches!(loc.ty, MirType::IntArr | MirType::Vec | MirType::I64)
                {
                    arr_ptr_shadows.insert(lid);
                } else if matches!(callee.as_str(), "map_get" | "map_set" | "map_has")
                    && loc.ty == MirType::Map
                {
                    map_shadows.insert(lid);
                } else if matches!(
                    callee.as_str(),
                    "soa_push1" | "soa_push2" | "soa_push3" | "soa_push4" | "soa_get" | "soa_len"
                ) {
                    soa_shadows.insert(lid);
                }
            }
        }
    }
    // Keep buf and arr shadow sets strictly disjoint (if an untyped i64 local were ever used as both)
    // and ensure `arr_ptr_shadows` locals aren't duplicated in `arr_shadows`.
    let both_buf_arr: Vec<LocalId> = buf_shadows
        .iter()
        .copied()
        .filter(|lid| arr_shadows.contains(lid) || arr_ptr_shadows.contains(lid))
        .collect();
    for lid in both_buf_arr {
        buf_shadows.remove(&lid);
        arr_shadows.remove(&lid);
        arr_ptr_shadows.remove(&lid);
    }
    for &lid in &arr_ptr_shadows {
        arr_shadows.remove(&lid);
    }
    // Check which locals are single-assigned, fresh allocations, copied, or escaped,
    // BEFORE enabling shadow fast paths (prevents stale `vreg_to_local` shadows on reassigned
    // locals and ensures `__restrict` is only emitted for proven unique, non-escaping handles).
    let mut fresh_buf_vregs: BTreeSet<VReg> = BTreeSet::new();
    let mut fresh_arr_vregs: BTreeSet<VReg> = BTreeSet::new();
    let mut fresh_soa_vregs: BTreeSet<VReg> = BTreeSet::new();
    let mut copied_from_locals: BTreeSet<LocalId> = BTreeSet::new();
    let mut escaped_locals: BTreeSet<LocalId> = BTreeSet::new();
    let mark_vreg_escaped = |v: &VReg, escaped: &mut BTreeSet<LocalId>| {
        if let Some(&lid) = vreg_to_local.get(v) {
            escaped.insert(lid);
        }
        if let Some(lids) = vreg_to_stored_locals.get(v) {
            for &lid in lids {
                escaped.insert(lid);
            }
        }
    };
    for bb in &f.blocks {
        for inst in &bb.insts {
            match inst {
                MirInst::Call {
                    dst: Some(d),
                    callee,
                    args,
                } => {
                    if matches!(
                        callee.as_str(),
                        "buf_new" | "buf_new_zeroed" | "buf_read_file"
                    ) {
                        fresh_buf_vregs.insert(*d);
                    } else if matches!(callee.as_str(), "arr_new" | "vec_new" | "vec_with_capacity")
                    {
                        fresh_arr_vregs.insert(*d);
                    } else if callee == "soa_new" {
                        fresh_soa_vregs.insert(*d);
                    }
                    let is_container_op = matches!(
                        callee.as_str(),
                        "buf_len"
                            | "buf_get"
                            | "buf_set"
                            | "buf_push"
                            | "buf_resize"
                            | "buf_clear"
                            | "buf_fill"
                            | "buf_read_u32_le"
                            | "buf_read_u32_be"
                            | "buf_read_u64_le"
                            | "buf_write_u32_le"
                            | "buf_write_u32_be"
                            | "buf_write_u64_le"
                            | "buf_crc32"
                            | "buf_crc32_range"
                            | "buf_count_byte"
                            | "buf_hash_fnv64"
                            | "buf_hash_wyhash"
                            | "buf_find_byte"
                            | "buf_find_byte_range"
                            | "buf_find_bytes_range"
                            | "buf_parse_i64_range"
                            | "buf_parse_f64_range_bits"
                            | "buf_rfind_byte"
                            | "buf_find_any3"
                            | "buf_reverse_range"
                            | "buf_push_str"
                            | "buf_push_i64"
                            | "buf_push_f64_bits"
                            | "buf_push_buf"
                            | "buf_cmp"
                            | "buf_free"
                            | "arr_len"
                            | "arr_get"
                            | "arr_set"
                            | "arr_push"
                            | "arr_push4"
                            | "arr_push5"
                            | "arr_alloc_slice"
                            | "arr_resize"
                            | "arr_clear"
                            | "arr_sort"
                            | "arr_free"
                            | "arr_dot_f64_range_bits"
                            | "vec_len"
                            | "vec_get"
                            | "vec_set"
                            | "vec_push"
                            | "vec_pop"
                            | "vec_sum"
                            | "vec_sum_f64_bits"
                            | "vec_sort"
                            | "vec_sort_f64"
                            | "vec_free"
                            | "soa_len"
                            | "soa_get"
                            | "soa_push1"
                            | "soa_push2"
                            | "soa_push3"
                            | "soa_push4"
                            | "soa_free"
                            | "__obj_get"
                            | "__obj_set"
                            | "__obj_free"
                    );
                    for (ai, a) in args.iter().enumerate() {
                        let non_escaping_arg = (is_container_op && ai == 0)
                            || (callee == "__drop_handle" && ai == 1)
                            || (callee == "buf_cmp" && ai == 2)
                            || (callee == "buf_find_bytes_range" && ai == 3)
                            || (callee == "buf_push_buf" && ai == 1)
                            || (callee == "arr_dot_f64_range_bits" && ai == 2)
                            || (callee == "crypto_hmac_sha256_range" && matches!(ai, 0 | 3 | 6))
                            || (callee == "web_router_match_buf" && matches!(ai, 2 | 5))
                            || (callee == "regex_find_bounds_buf" && ai == 1)
                            || (callee == "regex_find_bounds_anchored_buf" && ai == 1)
                            || (callee == "regex_find_all_bounds_buf" && matches!(ai, 1 | 4))
                            || (matches!(
                                callee.as_str(),
                                "regex_captures_bounds_buf" | "regex_captures_bounds_anchored_buf"
                            ) && matches!(ai, 1 | 5));
                        if !non_escaping_arg {
                            mark_vreg_escaped(a, &mut escaped_locals);
                        }
                    }
                }
                MirInst::Call {
                    dst: None,
                    callee,
                    args,
                } => {
                    let is_container_op = matches!(
                        callee.as_str(),
                        "buf_set"
                            | "buf_push"
                            | "buf_resize"
                            | "buf_clear"
                            | "buf_fill"
                            | "buf_write_u32_le"
                            | "buf_write_u32_be"
                            | "buf_write_u64_le"
                            | "buf_reverse_range"
                            | "buf_free"
                            | "arr_set"
                            | "arr_push"
                            | "arr_push4"
                            | "arr_push5"
                            | "arr_alloc_slice"
                            | "arr_resize"
                            | "arr_clear"
                            | "arr_sort"
                            | "arr_free"
                            | "vec_set"
                            | "vec_push"
                            | "vec_pop"
                            | "vec_sort"
                            | "vec_sort_f64"
                            | "vec_free"
                            | "soa_push1"
                            | "soa_push2"
                            | "soa_push3"
                            | "soa_push4"
                            | "soa_free"
                            | "__obj_get"
                            | "__obj_set"
                            | "__obj_free"
                    );
                    for (ai, a) in args.iter().enumerate() {
                        let non_escaping_arg = (is_container_op && ai == 0)
                            || (callee == "__drop_handle" && ai == 1)
                            || (callee == "buf_cmp" && ai == 2)
                            || (callee == "buf_find_bytes_range" && ai == 3)
                            || (callee == "buf_push_buf" && ai == 1)
                            || (callee == "arr_dot_f64_range_bits" && ai == 2)
                            || (callee == "crypto_hmac_sha256_range" && matches!(ai, 0 | 3 | 6))
                            || (callee == "web_router_match_buf" && matches!(ai, 2 | 5))
                            || (callee == "regex_find_bounds_buf" && ai == 1)
                            || (callee == "regex_find_bounds_anchored_buf" && ai == 1)
                            || (callee == "regex_find_all_bounds_buf" && matches!(ai, 1 | 4))
                            || (matches!(
                                callee.as_str(),
                                "regex_captures_bounds_buf" | "regex_captures_bounds_anchored_buf"
                            ) && matches!(ai, 1 | 5));
                        if !non_escaping_arg {
                            mark_vreg_escaped(a, &mut escaped_locals);
                        }
                    }
                }
                MirInst::StoreLocal(l, s) => {
                    if let Some(&src_lid) = vreg_to_local.get(s)
                        && src_lid != *l
                    {
                        copied_from_locals.insert(src_lid);
                    }
                    if let Some(lids) = vreg_to_stored_locals.get(s) {
                        for &src_lid in lids {
                            if src_lid != *l {
                                copied_from_locals.insert(src_lid);
                            }
                        }
                    }
                }
                MirInst::StorePtr(_, v) => {
                    mark_vreg_escaped(v, &mut escaped_locals);
                }
                MirInst::StructConstruct { fields, .. } => {
                    for (_, fv) in fields {
                        mark_vreg_escaped(fv, &mut escaped_locals);
                    }
                }
                _ => {}
            }
        }
        if let Terminator::Return(Some(v)) = &bb.term {
            mark_vreg_escaped(v, &mut escaped_locals);
        }
    }
    buf_shadows.retain(|lid| !is_reassigned(lid));
    // Reassigned `var` array locals (like `var code` / `var regs` in VM dispatch loops) stay in
    // `arr_ptr_shadows` (`TkArr* l_N_arr`, refreshed at every `StoreLocal` and `may_touch_arr_slots`),
    // guarded by per-BB `bb_vreg_local` so pre-reassignment VRegs never alias the new handle!
    let mut reassigned_arr_ptr_shadows: BTreeSet<LocalId> = BTreeSet::new();
    for &lid in arr_shadows.iter().chain(arr_ptr_shadows.iter()) {
        if is_reassigned(&lid) && !addr_taken_locals.contains(&lid) {
            reassigned_arr_ptr_shadows.insert(lid);
        }
    }
    arr_shadows.retain(|lid| !is_reassigned(lid));
    arr_ptr_shadows.retain(|lid| !is_reassigned(lid) || reassigned_arr_ptr_shadows.contains(lid));
    for &lid in &reassigned_arr_ptr_shadows {
        arr_ptr_shadows.insert(lid);
    }
    // Also shadow immutable source locals copied into reassigned `var` arrays (e.g., `code = code1`),
    // so `StoreLocal` copies `l_4_arr = l_2_arr;` in 1 register move with zero `tk_arr_lookup` calls!
    let mut copy_src_arr_shadows: Vec<LocalId> = Vec::new();
    for &lid in &reassigned_arr_ptr_shadows {
        if let Some(srcs) = local_store_srcs.get(&lid) {
            for sv in srcs {
                if let Some(&src_lid) = vreg_to_local.get(sv)
                    && src_lid != lid
                    && !is_reassigned(&src_lid)
                    && !addr_taken_locals.contains(&src_lid)
                    && !buf_shadows.contains(&src_lid)
                    && !arr_shadows.contains(&src_lid)
                    && f.locals.get(src_lid.0 as usize).is_some_and(|loc| {
                        matches!(loc.ty, MirType::IntArr | MirType::Vec | MirType::I64)
                    })
                {
                    copy_src_arr_shadows.push(src_lid);
                }
            }
        }
    }
    for src_lid in copy_src_arr_shadows {
        arr_ptr_shadows.insert(src_lid);
    }
    map_shadows.retain(|lid| !is_reassigned(lid));
    soa_shadows.retain(|lid| !is_reassigned(lid));
    obj_shadows.retain(|lid| !is_reassigned(lid));
    let mut fresh_unique_bufs: BTreeSet<LocalId> = BTreeSet::new();
    for (li, _) in f.locals.iter().enumerate() {
        let lid = LocalId(li as u32);
        let is_fresh_unique = !param_set.contains(&lid.0)
            && !copied_from_locals.contains(&lid)
            && !escaped_locals.contains(&lid)
            && !is_reassigned(&lid)
            && local_store_srcs.get(&lid).is_some_and(|srcs| {
                srcs.len() == 1
                    && fresh_buf_vregs.contains(&srcs[0])
                    && vreg_store_count.get(&srcs[0]).copied() == Some(1)
            });
        if is_fresh_unique {
            fresh_unique_bufs.insert(lid);
        }
    }
    let mut fresh_unique_arrs: BTreeSet<LocalId> = BTreeSet::new();
    for (li, _) in f.locals.iter().enumerate() {
        let lid = LocalId(li as u32);
        let is_fresh_unique = !param_set.contains(&lid.0)
            && !copied_from_locals.contains(&lid)
            && !escaped_locals.contains(&lid)
            && !is_reassigned(&lid)
            && local_store_srcs.get(&lid).is_some_and(|srcs| {
                srcs.len() == 1
                    && fresh_arr_vregs.contains(&srcs[0])
                    && vreg_store_count.get(&srcs[0]).copied() == Some(1)
            });
        if is_fresh_unique {
            fresh_unique_arrs.insert(lid);
        }
    }
    // In large dispatcher/AST functions with many non-pure calls, refreshing non-unique
    // `(ptr, len)` shadows at every call site inflates generated C and hurts both compile time
    // and code size without helping hot loops. Keep shadows only when refresh pressure is low
    // (or the handle is proven `fresh_unique` and therefore unaffected by unrelated calls).
    let (mut buf_touch_calls, mut arr_touch_calls) = (0usize, 0usize);
    for bb in &f.blocks {
        for inst in &bb.insts {
            if let MirInst::Call { callee, .. } = inst {
                let is_buf_mut_user = fn_map.contains_key(callee.as_str())
                    && !buf_data_stable_fns.contains(callee.as_str());
                let is_arr_mut_user = fn_map.contains_key(callee.as_str())
                    && !arr_data_stable_fns.contains(callee.as_str());
                if is_buf_mut_user
                    || matches!(
                        callee.as_str(),
                        "buf_push"
                            | "buf_resize"
                            | "buf_clear"
                            | "buf_free"
                            | "buf_push_buf"
                            | "buf_push_str"
                            | "buf_push_i64"
                            | "buf_push_f64_bits"
                            | "buf_push_hex_u8"
                            | "buf_sha256_hex_range"
                            | "regex_replace_all_buf"
                            | "buf_read_file"
                            | "buf_read_stdin"
                            | "buf_readdir"
                            | "buf_readdir_typed"
                            | "net_read_buf"
                            | "net_udp_recv"
                            | "net_udp_recv_from"
                            | "tls_read_buf"
                            | "sqlite_col_to_buf"
                            | "arr_filter_mask_f64"
                            | "gpu_buf_read_to_buf"
                            | "gpu_buf_download"
                            | "__drop_handle"
                    )
                    || callee.starts_with("crypto_")
                {
                    buf_touch_calls += 1;
                }
                if is_arr_mut_user
                    || matches!(
                        callee.as_str(),
                        "arr_push"
                            | "arr_push4"
                            | "arr_push5"
                            | "arr_alloc_slice"
                            | "arr_resize"
                            | "arr_clear"
                            | "arr_free"
                            | "vec_push"
                            | "vec_pop"
                            | "vec_free"
                            | "web_router_match_buf"
                            | "regex_find_all_bounds_buf"
                            | "regex_captures_bounds_buf"
                            | "regex_captures_bounds_anchored_buf"
                            | "buf_find_all_byte"
                            | "arr_sort_f64"
                            | "arr_argsort_f64"
                            | "arr_take_f64"
                            | "arr_cmp_f64"
                            | "arr_cmp_scalar_f64"
                            | "gpu_buf_read_to_arr_f32"
                            | "gpu_buf_read_to_arr_f64"
                            | "gpu_buf_read_to_arr_u64"
                            | "df_col_to_arr_i64"
                            | "df_col_to_arr_f64"
                            | "__drop_handle"
                    )
                {
                    arr_touch_calls += 1;
                }
            }
        }
    }
    if buf_touch_calls > 48 {
        buf_shadows.retain(|lid| fresh_unique_bufs.contains(lid));
    }
    if arr_touch_calls > 16 {
        // Instead of discarding non-unique `arr_shadows` (which forces `tk_arr_lookup` on every
        // `arr_get`/`arr_set` inside large VM loops!), demote them to `arr_ptr_shadows` (`TkArr*`).
        // `TkArr*` stays valid across `arr_resize`/`arr_push` and all `arr_slot_stable_fns`!
        let mut demoted: Vec<LocalId> = Vec::new();
        arr_shadows.retain(|lid| {
            if fresh_unique_arrs.contains(lid) {
                true
            } else {
                demoted.push(*lid);
                false
            }
        });
        for lid in demoted {
            arr_ptr_shadows.insert(lid);
        }
    }
    // Assign single-BB color slots for eligible non-shadowed scalar locals
    let mut local_color: BTreeMap<u32, String> = BTreeMap::new();
    let mut max_bl_i64: usize = 0;
    let mut max_bl_f64: usize = 0;
    let mut bb_i64_used: BTreeMap<usize, usize> = BTreeMap::new();
    let mut bb_f64_used: BTreeMap<usize, usize> = BTreeMap::new();
    for l in &f.locals {
        if !used_locals.contains(&l.id.0)
            || param_set.contains(&l.id.0)
            || l.is_inout_ptr
            || early_addr_taken.contains(&l.id.0)
            || buf_shadows.contains(&l.id)
            || arr_shadows.contains(&l.id)
            || arr_ptr_shadows.contains(&l.id)
            || map_shadows.contains(&l.id)
            || soa_shadows.contains(&l.id)
            || obj_shadows.contains(&l.id)
            || restrict_slices.contains(&l.id)
        {
            continue;
        }
        let Some(bbs) = local_bb_set.get(&l.id.0) else {
            continue;
        };
        if bbs.len() != 1 || !local_first_is_store.get(&l.id.0).copied().unwrap_or(false) {
            continue;
        }
        let bi = *bbs.iter().next().unwrap();
        match l.ty {
            MirType::I64 | MirType::Bool | MirType::Str => {
                let slot = *bb_i64_used.entry(bi).or_insert(0);
                *bb_i64_used.get_mut(&bi).unwrap() += 1;
                max_bl_i64 = max_bl_i64.max(slot + 1);
                local_color.insert(l.id.0, format!("_bl_i64_{slot}"));
            }
            MirType::F64 => {
                let slot = *bb_f64_used.entry(bi).or_insert(0);
                *bb_f64_used.get_mut(&bi).unwrap() += 1;
                max_bl_f64 = max_bl_f64.max(slot + 1);
                local_color.insert(l.id.0, format!("_bl_f64_{slot}"));
            }
            _ => {}
        }
    }
    for slot in 0..max_bl_i64 {
        let _ = writeln!(out, "    int64_t _bl_i64_{slot} = 0;");
    }
    for slot in 0..max_bl_f64 {
        let _ = writeln!(out, "    double _bl_f64_{slot} = 0.0;");
    }
    for l in &f.locals {
        if l.ty == MirType::Void
            || !used_locals.contains(&l.id.0)
            || local_color.contains_key(&l.id.0)
        {
            continue;
        }
        let is_val_struct = !l.is_inout_ptr
            && is_exp
            && matches!(&l.ty, MirType::Struct(sn) if is_repr_c_value_struct(sn, structs));
        let init = if param_set.contains(&l.id.0) {
            format!("p_{}", l.id.0)
        } else if is_val_struct {
            "{0}".to_string()
        } else if l.is_inout_ptr || matches!(l.ty, MirType::BitStruct(_) | MirType::Ptr) {
            "NULL".to_string()
        } else if matches!(l.ty, MirType::Slice(_)) {
            "{NULL, 0}".to_string()
        } else if l.ty == MirType::F64 || l.ty == MirType::F32 {
            "0.0".to_string()
        } else if l.ty == MirType::F64x2 {
            "{0.0, 0.0}".to_string()
        } else if l.ty == MirType::I64x2 {
            "{0, 0}".to_string()
        } else {
            "0".to_string()
        };
        let _ = writeln!(
            out,
            "    {} l_{} = {init};",
            c_ty_for_fn(&l.ty, l.is_inout_ptr, is_exp, structs),
            l.id.0
        );
    }
    // Prune `buf_shadows` and `arr_shadows` in huge non-hot, non-PGO/LTO functions (>120 BBs) where
    // reloading shadows across 100+ call sites bloats the CFG and causes quadratic GCC LRA/DF time.
    // Under `--pgo-gen`/`--pgo-use`/`--lto` keep shadows intact for full PGO/LTO specialization;
    // in loop-bearing giant functions without PGO/LTO keep the top-2 hottest shadows.
    if !f.codegen_hints.hot && !pgo_or_lto && f.blocks.len() > 350 {
        let mut total_calls = 0usize;
        if has_loop {
            for bb in &f.blocks {
                for inst in &bb.insts {
                    if let MirInst::Call { callee, .. } = inst
                        && (fn_map.contains_key(callee.as_str())
                            || matches!(
                                callee.as_str(),
                                "buf_push"
                                    | "buf_push_str"
                                    | "buf_push_i64"
                                    | "buf_push_buf"
                                    | "buf_resize"
                                    | "buf_clear"
                                    | "net_read_buf"
                                    | "net_read_buf_nb"
                                    | "arr_push"
                                    | "arr_resize"
                                    | "arr_clear"
                                    | "net_poll_wait"
                            ))
                    {
                        total_calls += 1;
                    }
                }
            }
        }
        if !has_loop || total_calls > 64 {
            buf_shadows.clear();
            arr_shadows.clear();
        } else {
            let mut local_uses: BTreeMap<LocalId, usize> = BTreeMap::new();
            for bb in &f.blocks {
                for inst in &bb.insts {
                    if let MirInst::LoadLocal(_, lid) = inst {
                        *local_uses.entry(*lid).or_insert(0) += 1;
                    }
                }
            }
            if buf_shadows.len() > 2 {
                let mut ranked: Vec<(usize, LocalId)> = buf_shadows
                    .iter()
                    .copied()
                    .map(|lid| (local_uses.get(&lid).copied().unwrap_or(0), lid))
                    .collect();
                ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.0.cmp(&b.1.0)));
                let keep: BTreeSet<LocalId> = ranked.into_iter().take(2).map(|(_, l)| l).collect();
                buf_shadows.retain(|lid| keep.contains(lid));
            }
            if arr_shadows.len() > 2 {
                let mut ranked: Vec<(usize, LocalId)> = arr_shadows
                    .iter()
                    .copied()
                    .map(|lid| (local_uses.get(&lid).copied().unwrap_or(0), lid))
                    .collect();
                ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.0.cmp(&b.1.0)));
                let keep: BTreeSet<LocalId> = ranked.into_iter().take(2).map(|(_, l)| l).collect();
                arr_shadows.retain(|lid| keep.contains(lid));
            }
        }
    } else if !f.codegen_hints.hot && !pgo_or_lto && f.blocks.len() > 120 {
        let mut total_calls = 0usize;
        for bb in &f.blocks {
            for inst in &bb.insts {
                if let MirInst::Call { callee, .. } = inst
                    && (fn_map.contains_key(callee.as_str())
                        || matches!(
                            callee.as_str(),
                            "buf_push"
                                | "buf_push_str"
                                | "buf_push_i64"
                                | "buf_push_buf"
                                | "buf_resize"
                                | "buf_clear"
                                | "net_read_buf"
                                | "net_read_buf_nb"
                                | "arr_push"
                                | "arr_resize"
                                | "arr_clear"
                                | "net_poll_wait"
                        ))
                {
                    total_calls += 1;
                }
            }
        }
        if total_calls > 48 {
            if buf_shadows.len() * total_calls > 256 {
                buf_shadows.clear();
            }
            if arr_shadows.len() * total_calls > 256 {
                arr_shadows.clear();
            }
        }
    }
    for &lid in &buf_shadows {
        if fresh_unique_bufs.contains(&lid) {
            let _ = writeln!(out, "    uint8_t* __restrict l_{}_ptr = NULL;", lid.0);
        } else {
            let _ = writeln!(out, "    uint8_t* l_{}_ptr = NULL;", lid.0);
        }
        let _ = writeln!(out, "    int64_t l_{}_len = 0;", lid.0);
        if param_set.contains(&lid.0) {
            let _ = writeln!(
                out,
                "    {{ TkBuf* _tb = tk_buf_lookup(l_{0}); l_{0}_ptr = _tb ? _tb->ptr : NULL; l_{0}_len = _tb ? _tb->len : 0; }}",
                lid.0
            );
        }
    }
    for &lid in &arr_shadows {
        if fresh_unique_arrs.contains(&lid) {
            let _ = writeln!(out, "    int64_t* __restrict l_{}_ptr = NULL;", lid.0);
        } else {
            let _ = writeln!(out, "    int64_t* l_{}_ptr = NULL;", lid.0);
        }
        let _ = writeln!(out, "    int64_t l_{}_len = 0;", lid.0);
        if param_set.contains(&lid.0) {
            let _ = writeln!(
                out,
                "    {{ TkArr* _ta = tk_arr_lookup(l_{0}); l_{0}_ptr = _ta ? _ta->ptr : NULL; l_{0}_len = _ta ? _ta->len : 0; }}",
                lid.0
            );
        }
    }
    // Promote small fixed-cap non-escaping `IntArr`/`Vec` locals (e.g. VM register files
    // `let regs = arr_new(16); for i in 0..16 { arr_push(regs, ...) }`) to C stack arrays
    // `int64_t l_N_stk[K]` with zero heap alloc, zero `TkArr*` registers, and 100% bounds elision!
    let mut stack_arr_locals: BTreeMap<LocalId, usize> = BTreeMap::new();
    let mut stack_arr_def_vregs: BTreeMap<VReg, LocalId> = BTreeMap::new();
    {
        let mut s_bid_to_idx: BTreeMap<tektite_mir::BlockId, usize> = BTreeMap::new();
        let mut s_preds: BTreeMap<tektite_mir::BlockId, Vec<tektite_mir::BlockId>> =
            BTreeMap::new();
        for (idx, bb) in f.blocks.iter().enumerate() {
            s_bid_to_idx.insert(bb.id, idx);
            let mut add_e = |to: tektite_mir::BlockId| {
                s_preds.entry(to).or_default().push(bb.id);
            };
            match &bb.term {
                Terminator::Jump(t) => add_e(*t),
                Terminator::Branch {
                    then_bb, else_bb, ..
                } => {
                    add_e(*then_bb);
                    add_e(*else_bb);
                }
                Terminator::SwitchInt {
                    targets, otherwise, ..
                } => {
                    for &(_, t) in targets {
                        add_e(t);
                    }
                    add_e(*otherwise);
                }
                Terminator::Return(_) => {}
            }
        }
        let mut fresh_arr_cap: BTreeMap<VReg, usize> = BTreeMap::new();
        for bb in &f.blocks {
            for inst in &bb.insts {
                if let MirInst::Call {
                    dst: Some(d),
                    callee,
                    args,
                } = inst
                    && matches!(callee.as_str(), "arr_new" | "vec_with_capacity")
                    && args.len() == 1
                    && let Some(&c) = const_ints.get(&args[0])
                    && (1..=64).contains(&c)
                {
                    fresh_arr_cap.insert(*d, c as usize);
                }
            }
        }
        let entry_bid = f.blocks.first().map(|b| b.id);
        for &lid in &arr_ptr_shadows {
            if param_set.contains(&lid.0)
                || copied_from_locals.contains(&lid)
                || escaped_locals.contains(&lid)
                || is_reassigned(&lid)
            {
                continue;
            }
            let Some(srcs) = local_store_srcs.get(&lid) else {
                continue;
            };
            if srcs.len() != 1 || vreg_store_count.get(&srcs[0]).copied() != Some(1) {
                continue;
            }
            let def_v = srcs[0];
            let Some(&cap) = fresh_arr_cap.get(&def_v) else {
                continue;
            };
            let mut ok = true;
            let mut push_sites: Vec<tektite_mir::BlockId> = Vec::new();
            for bb in &f.blocks {
                for inst in &bb.insts {
                    if let MirInst::Call {
                        dst, callee, args, ..
                    } = inst
                    {
                        if *dst == Some(def_v) {
                            continue;
                        }
                        let touches = args
                            .iter()
                            .any(|a| *a == def_v || vreg_to_local.get(a).copied() == Some(lid));
                        if !touches {
                            continue;
                        }
                        if matches!(
                            callee.as_str(),
                            "arr_get"
                                | "arr_set"
                                | "arr_len"
                                | "arr_free"
                                | "vec_get"
                                | "vec_set"
                                | "vec_len"
                                | "vec_free"
                        ) && args.first().is_some_and(|a| {
                            *a == def_v || vreg_to_local.get(a).copied() == Some(lid)
                        }) {
                            // safe read/write/free
                        } else if callee == "__drop_handle"
                            && args.get(1).is_some_and(|a| {
                                *a == def_v || vreg_to_local.get(a).copied() == Some(lid)
                            })
                        {
                            // safe drop
                        } else if matches!(callee.as_str(), "arr_push" | "vec_push")
                            && args.first().is_some_and(|a| {
                                *a == def_v || vreg_to_local.get(a).copied() == Some(lid)
                            })
                        {
                            push_sites.push(bb.id);
                        } else {
                            ok = false;
                            break;
                        }
                    }
                }
                if !ok {
                    break;
                }
            }
            if !ok {
                continue;
            }
            let pushes_bounded = if push_sites.is_empty()
                || (push_sites.len() <= cap
                    && entry_bid.is_some_and(|eb| push_sites.iter().all(|&b| b == eb)))
            {
                true
            } else if push_sites.len() == 1 {
                let pbb = push_sites[0];
                let mut bounded = false;
                if let Some(&pidx) = s_bid_to_idx.get(&pbb)
                    && let Terminator::Jump(hdr_id) = f.blocks[pidx].term
                    && s_preds
                        .get(&pbb)
                        .is_some_and(|ps| ps.len() == 1 && ps[0] == hdr_id)
                    && let Some(&hidx) = s_bid_to_idx.get(&hdr_id)
                    && let Terminator::Branch {
                        cond,
                        then_bb,
                        else_bb,
                    } = f.blocks[hidx].term
                    && then_bb == pbb
                    && else_bb != pbb
                {
                    let non_body_preds: Vec<tektite_mir::BlockId> = s_preds
                        .get(&hdr_id)
                        .map(|ps| ps.iter().copied().filter(|&p| p != pbb).collect())
                        .unwrap_or_default();
                    let straight_from_entry = non_body_preds.len() == 1
                        && entry_bid.is_some_and(|eb| {
                            let pre = non_body_preds[0];
                            pre == eb
                                || s_preds
                                    .get(&pre)
                                    .is_some_and(|ps| ps.len() == 1 && ps[0] == eb)
                        });
                    if straight_from_entry {
                        for hinst in &f.blocks[hidx].insts {
                            if let MirInst::BinOp(d, MirBinOp::Lt, lhs, rhs) = hinst
                                && *d == cond
                                && let Some(&iv_lid) = vreg_to_local.get(lhs)
                                && let Some(&lim) = const_ints.get(rhs)
                                && lim >= 0
                                && (lim as usize) <= cap
                            {
                                // Verify `iv_lid` is initialized to 0 before the loop and incremented by +1 in `pbb`.
                                let init_zero = entry_bid
                                    .and_then(|eb| s_bid_to_idx.get(&eb))
                                    .is_some_and(|&ei| {
                                        f.blocks[ei].insts.iter().any(|ins| {
                                            matches!(ins, MirInst::StoreLocal(l, sv) if *l == iv_lid && const_ints.get(sv) == Some(&0))
                                        })
                                    });
                                let inc_by_one = f.blocks[pidx].insts.iter().any(|ins| {
                                    if let MirInst::StoreLocal(l, sv) = ins
                                        && *l == iv_lid
                                    {
                                        f.blocks[pidx].insts.iter().any(|add_ins| {
                                            matches!(
                                                add_ins,
                                                MirInst::BinOp(
                                                    ad,
                                                    MirBinOp::IAdd | MirBinOp::IAddNsw,
                                                    a,
                                                    b,
                                                )
                                                    if *ad == *sv
                                                        && ((vreg_to_local.get(a) == Some(&iv_lid) && const_ints.get(b) == Some(&1))
                                                            || (vreg_to_local.get(b) == Some(&iv_lid) && const_ints.get(a) == Some(&1)))
                                            )
                                        })
                                    } else {
                                        false
                                    }
                                });
                                let writes_elsewhere = f.blocks.iter().any(|b| {
                                    Some(b.id) != entry_bid
                                        && b.id != pbb
                                        && b.insts.iter().any(|ins| {
                                            matches!(ins, MirInst::StoreLocal(l, _) if *l == iv_lid)
                                        })
                                });
                                if init_zero && inc_by_one && !writes_elsewhere {
                                    bounded = true;
                                }
                            }
                        }
                    }
                }
                bounded
            } else {
                false
            };
            if pushes_bounded {
                stack_arr_locals.insert(lid, cap);
                stack_arr_def_vregs.insert(def_v, lid);
            }
        }
    }
    for &lid in stack_arr_locals.keys() {
        arr_ptr_shadows.remove(&lid);
        arr_shadows.remove(&lid);
    }
    for (&lid, &cap) in &stack_arr_locals {
        let _ = writeln!(
            out,
            "    int64_t l_{}_stk[{cap}] = {{0}}; int64_t l_{}_slen = 0;",
            lid.0, lid.0
        );
    }
    // Promote small non-escaping structs (1..=16 fields, created via `__obj_new(const_n)`,
    // never passed to any function or `__tk_drop_struct_*`, only accessed via `__obj_get`/`__obj_set`/
    // `__obj_free`/`__drop_handle`) to C stack arrays `int64_t l_N_ostk[K]` with zero handle-table overhead!
    let mut stack_obj_locals: BTreeMap<LocalId, usize> = BTreeMap::new();
    let mut stack_obj_def_vregs: BTreeMap<VReg, LocalId> = BTreeMap::new();
    {
        let mut fresh_obj_n: BTreeMap<VReg, usize> = BTreeMap::new();
        for bb in &f.blocks {
            for inst in &bb.insts {
                if let MirInst::Call {
                    dst: Some(d),
                    callee,
                    args,
                } = inst
                    && callee == "__obj_new"
                    && args.len() == 1
                    && let Some(&n) = const_ints.get(&args[0])
                    && (1..=16).contains(&n)
                {
                    fresh_obj_n.insert(*d, n as usize);
                }
            }
        }
        for loc in &f.locals {
            let lid = loc.id;
            if loc.is_inout_ptr
                || param_set.contains(&lid.0)
                || addr_taken_locals.contains(&lid)
                || copied_from_locals.contains(&lid)
                || escaped_locals.contains(&lid)
                || is_reassigned(&lid)
                || !matches!(
                    loc.ty,
                    MirType::Struct(ref sn) if !(is_exp && is_repr_c_value_struct(sn, structs))
                )
            {
                continue;
            }
            let Some(srcs) = local_store_srcs.get(&lid) else {
                continue;
            };
            if srcs.len() != 1 || vreg_store_count.get(&srcs[0]).copied() != Some(1) {
                continue;
            }
            let def_v = srcs[0];
            let Some(&nfields) = fresh_obj_n.get(&def_v) else {
                continue;
            };
            let mut lid_vregs: Vec<VReg> = vec![def_v];
            for (&vr, &vl) in &vreg_to_local {
                if vl == lid && vr != def_v {
                    lid_vregs.push(vr);
                }
            }
            let is_this = |a: VReg| a == def_v || vreg_to_local.get(&a).copied() == Some(lid);
            let mut ok = true;
            for bb in &f.blocks {
                for inst in &bb.insts {
                    let uses_any = lid_vregs.iter().any(|&vr| mir_inst_uses_vreg(inst, vr));
                    if !uses_any {
                        continue;
                    }
                    match inst {
                        MirInst::StoreLocal(dl, sv) if *dl == lid && *sv == def_v => {}
                        MirInst::Call {
                            dst, callee, args, ..
                        } => {
                            if *dst == Some(def_v) {
                                continue;
                            }
                            if callee == "__obj_get"
                                && args.len() == 2
                                && is_this(args[0])
                                && !is_this(args[1])
                            {
                                // safe field read
                            } else if callee == "__obj_set"
                                && args.len() == 3
                                && is_this(args[0])
                                && !is_this(args[1])
                                && !is_this(args[2])
                            {
                                // safe field write
                            } else if callee == "__obj_free" && args.len() == 1 && is_this(args[0])
                            {
                                // safe free
                            } else if callee == "__drop_handle"
                                && args.len() == 2
                                && !is_this(args[0])
                                && is_this(args[1])
                            {
                                // safe plain-data struct handle drop
                            } else {
                                ok = false;
                                break;
                            }
                        }
                        _ => {
                            ok = false;
                            break;
                        }
                    }
                }
                if !ok {
                    break;
                }
                let term_uses = match &bb.term {
                    Terminator::Return(Some(v)) => is_this(*v),
                    Terminator::Branch { cond, .. } => is_this(*cond),
                    Terminator::SwitchInt { scrutinee, .. } => is_this(*scrutinee),
                    _ => false,
                };
                if term_uses {
                    ok = false;
                    break;
                }
            }
            if ok {
                stack_obj_locals.insert(lid, nfields);
                stack_obj_def_vregs.insert(def_v, lid);
            }
        }
    }
    for &lid in stack_obj_locals.keys() {
        obj_shadows.remove(&lid);
    }
    for (&lid, &nfields) in &stack_obj_locals {
        let _ = writeln!(out, "    int64_t l_{}_ostk[{nfields}] = {{0}};", lid.0);
    }
    // Budget & profitability filter for function-wide shadow pointers (`GAP-016`):
    // Prevents quadratic O(shadows × call_sites) reload blowup in huge functions like
    // `vm_call_builtin` (which had 20,147 redundant `tk_arr_lookup` reloads), while keeping
    // 100% of shadows active in tight compute/VM loops with few or zero reload sites!
    // Identify all blocks inside CFG loops (SCCs of size > 1 or self-loops) so shadow-reload
    // budgets keep hot-loop locals hoisted (e.g. VM dispatch loops) while capping loop-free
    // giant dispatchers (e.g. builtin switch functions) to prevent O(K * C) code bloat.
    let loop_blocks: BTreeSet<tektite_mir::BlockId> = {
        let mut block_ids: Vec<tektite_mir::BlockId> = f.blocks.iter().map(|b| b.id).collect();
        block_ids.sort_by_key(|b| b.0);
        let id_to_idx: BTreeMap<tektite_mir::BlockId, usize> =
            block_ids.iter().enumerate().map(|(i, &b)| (b, i)).collect();
        let n = block_ids.len();
        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
        for bb in &f.blocks {
            let Some(&u) = id_to_idx.get(&bb.id) else {
                continue;
            };
            let mut add_edge = |target: tektite_mir::BlockId| {
                if let Some(&v) = id_to_idx.get(&target) {
                    adj[u].push(v);
                }
            };
            match &bb.term {
                Terminator::Jump(t) => add_edge(*t),
                Terminator::Branch {
                    then_bb, else_bb, ..
                } => {
                    add_edge(*then_bb);
                    add_edge(*else_bb);
                }
                Terminator::SwitchInt {
                    targets, otherwise, ..
                } => {
                    for &(_, t) in targets {
                        add_edge(t);
                    }
                    add_edge(*otherwise);
                }
                Terminator::Return(_) => {}
            }
        }
        // Iterative Tarjan SCC
        let mut index_counter = 0usize;
        let mut indices: Vec<Option<usize>> = vec![None; n];
        let mut lowlink: Vec<usize> = vec![0; n];
        let mut on_stack: Vec<bool> = vec![false; n];
        let mut tarjan_stack: Vec<usize> = Vec::new();
        let mut result: BTreeSet<tektite_mir::BlockId> = BTreeSet::new();
        for start in 0..n {
            if indices[start].is_some() {
                continue;
            }
            let mut work: Vec<(usize, usize)> = vec![(start, 0)];
            indices[start] = Some(index_counter);
            lowlink[start] = index_counter;
            index_counter += 1;
            tarjan_stack.push(start);
            on_stack[start] = true;
            while let Some((u, ei)) = work.last_mut() {
                let u_val = *u;
                if *ei < adj[u_val].len() {
                    let v = adj[u_val][*ei];
                    *ei += 1;
                    if indices[v].is_none() {
                        indices[v] = Some(index_counter);
                        lowlink[v] = index_counter;
                        index_counter += 1;
                        tarjan_stack.push(v);
                        on_stack[v] = true;
                        work.push((v, 0));
                    } else if on_stack[v] {
                        lowlink[u_val] = lowlink[u_val].min(indices[v].unwrap());
                    }
                } else {
                    if lowlink[u_val] == indices[u_val].unwrap() {
                        let mut comp: Vec<usize> = Vec::new();
                        while let Some(w) = tarjan_stack.pop() {
                            on_stack[w] = false;
                            comp.push(w);
                            if w == u_val {
                                break;
                            }
                        }
                        let is_loop = comp.len() > 1 || adj[u_val].contains(&u_val);
                        if is_loop {
                            for w in comp {
                                result.insert(block_ids[w]);
                            }
                        }
                    }
                    work.pop();
                    if let Some(&(parent, _)) = work.last() {
                        lowlink[parent] = lowlink[parent].min(lowlink[u_val]);
                    }
                }
            }
        }
        result
    };
    let has_loops = !loop_blocks.is_empty();
    // Identify loop headers and the dispatch fetch/guard spine leading into dense `SwitchInt`
    // blocks. Arrays read here (like VM bytecode `code` or call-frame stack `cf_frames`) execute
    // on EVERY loop iteration even if they have only 1 textual `arr_get`, so they must outrank
    // arrays with dozens of textual uses spread across cold opcode arms.
    let loop_header_spine_blocks: BTreeSet<tektite_mir::BlockId> = if has_loops {
        let mut preds_map: BTreeMap<tektite_mir::BlockId, Vec<tektite_mir::BlockId>> =
            BTreeMap::new();
        for bb in &f.blocks {
            match &bb.term {
                Terminator::Jump(t) => {
                    preds_map.entry(*t).or_default().push(bb.id);
                }
                Terminator::Branch {
                    then_bb, else_bb, ..
                } => {
                    preds_map.entry(*then_bb).or_default().push(bb.id);
                    preds_map.entry(*else_bb).or_default().push(bb.id);
                }
                Terminator::SwitchInt {
                    targets, otherwise, ..
                } => {
                    for &(_, t) in targets {
                        preds_map.entry(t).or_default().push(bb.id);
                    }
                    preds_map.entry(*otherwise).or_default().push(bb.id);
                }
                Terminator::Return(_) => {}
            }
        }
        let mut spine: BTreeSet<tektite_mir::BlockId> = BTreeSet::new();
        let mut dense_disps: Vec<tektite_mir::BlockId> = Vec::new();
        for bb in &f.blocks {
            if !loop_blocks.contains(&bb.id) {
                continue;
            }
            if preds_map
                .get(&bb.id)
                .is_some_and(|ps| ps.iter().any(|p| !loop_blocks.contains(p)))
            {
                spine.insert(bb.id);
            }
            if matches!(&bb.term, Terminator::SwitchInt { targets, .. } if targets.len() >= 8) {
                spine.insert(bb.id);
                dense_disps.push(bb.id);
            }
        }
        for disp in dense_disps {
            let mut cur = disp;
            for _ in 0..6 {
                let Some(ps) = preds_map.get(&cur) else {
                    break;
                };
                if ps.len() > 2 {
                    break;
                }
                let in_loop_ps: Vec<tektite_mir::BlockId> = ps
                    .iter()
                    .copied()
                    .filter(|p| loop_blocks.contains(p) && !spine.contains(p))
                    .collect();
                if in_loop_ps.len() != 1 {
                    break;
                }
                cur = in_loop_ps[0];
                spine.insert(cur);
            }
        }
        spine
    } else {
        BTreeSet::new()
    };

    let mut arr_slot_reload_sites: usize = 0;
    let mut loop_arr_slot_reload_sites: usize = 0;
    let mut loop_buf_reload_sites: usize = 0;
    let mut obj_slot_reload_sites: usize = 0;
    let mut obj_field_buf_reload_sites: usize = 0;
    let mut obj_field_arr_reload_sites: usize = 0;
    let mut arr_ptr_uses: BTreeMap<LocalId, usize> = BTreeMap::new();
    let mut arr_ptr_loop_uses: BTreeMap<LocalId, usize> = BTreeMap::new();
    let mut obj_uses: BTreeMap<LocalId, usize> = BTreeMap::new();
    let mut obj_loop_uses: BTreeMap<LocalId, usize> = BTreeMap::new();
    for bb in &f.blocks {
        let in_loop = loop_blocks.contains(&bb.id);
        let in_loop_spine = loop_header_spine_blocks.contains(&bb.id);
        let is_ret_bb = matches!(bb.term, Terminator::Return(_));
        for (ii, inst) in bb.insts.iter().enumerate() {
            if let MirInst::Call { callee, args, .. } = inst {
                if matches!(
                    callee.as_str(),
                    "arr_len"
                        | "vec_len"
                        | "arr_get"
                        | "vec_get"
                        | "arr_set"
                        | "vec_set"
                        | "arr_push"
                        | "arr_push4"
                        | "arr_push5"
                        | "arr_alloc_slice"
                        | "vec_push"
                ) && let Some(a0) = args.first()
                    && let Some(&lid) = vreg_to_local.get(a0)
                    && arr_ptr_shadows.contains(&lid)
                {
                    let w = if in_loop_spine { 1024 } else { 1 };
                    *arr_ptr_uses.entry(lid).or_insert(0) += w;
                    if in_loop {
                        *arr_ptr_loop_uses.entry(lid).or_insert(0) += w;
                    }
                }
                if matches!(callee.as_str(), "__obj_get" | "__obj_set")
                    && let Some(a0) = args.first()
                {
                    let olid = vreg_to_obj_local
                        .get(a0)
                        .copied()
                        .or_else(|| vreg_to_local.get(a0).copied())
                        .filter(|lid| obj_shadows.contains(lid));
                    if let Some(olid) = olid {
                        *obj_uses.entry(olid).or_insert(0) += 1;
                        if in_loop {
                            *obj_loop_uses.entry(olid).or_insert(0) += 1;
                        }
                    }
                }
                let dead_before_ret = is_ret_bb
                    && !bb.insts[ii + 1..].iter().any(|ni| {
                        matches!(
                            ni,
                            MirInst::Call { .. } | MirInst::LoadLocal(..) | MirInst::LoadPtr(..)
                        )
                    });
                if dead_before_ret {
                    continue;
                }
                let is_user_fn = fn_map.contains_key(callee.as_str());
                let m_buf = (is_user_fn && !buf_data_stable_fns.contains(callee.as_str()))
                    || matches!(
                        callee.as_str(),
                        "buf_push"
                            | "buf_push_str"
                            | "buf_push_i64"
                            | "buf_push_f64_bits"
                            | "buf_push_buf"
                            | "buf_sha256_hex_range"
                            | "regex_replace_all_buf"
                            | "lz4_compress_buf"
                            | "lz4_decompress_buf"
                            | "df_to_arrow_ipc_buf"
                            | "buf_from_bytes"
                            | "ws_recv_buf"
                            | "web_ws_recv_buf"
                            | "webpush_encrypt"
                            | "base64_decode_to_buf"
                            | "buf_resize"
                            | "buf_clear"
                            | "buf_free"
                            | "buf_fill"
                            | "buf_read_file"
                            | "buf_read_stdin"
                            | "buf_readdir"
                            | "buf_readdir_typed"
                            | "net_read_buf"
                            | "net_udp_recv"
                            | "net_udp_recv_from"
                            | "tls_read_buf"
                            | "sqlite_col_to_buf"
                            | "arr_filter_mask_f64"
                            | "gpu_buf_read_to_buf"
                            | "gpu_buf_download"
                            | "__drop_handle"
                    )
                    || callee.starts_with("crypto_")
                    || callee.starts_with("closure_call");
                let m_arr_slots = (is_user_fn && !arr_slot_stable_fns.contains(callee.as_str()))
                    || matches!(
                        callee.as_str(),
                        "arr_new"
                            | "vec_new"
                            | "vec_with_capacity"
                            | "arr_free"
                            | "vec_free"
                            | "__drop_handle"
                    )
                    || callee.starts_with("closure_call");
                let m_obj_slots = (is_user_fn && !obj_slot_stable_fns.contains(callee.as_str()))
                    || matches!(
                        callee.as_str(),
                        "__obj_new" | "__obj_free" | "__drop_handle"
                    )
                    || callee.starts_with("closure_call");
                let m_ofa = m_arr_slots
                    || m_obj_slots
                    || (is_user_fn && !obj_field_arr_stable_fns.contains(callee.as_str()))
                    || callee == "__obj_set";
                if m_arr_slots {
                    arr_slot_reload_sites += 1;
                    if in_loop {
                        loop_arr_slot_reload_sites += 1;
                    }
                }
                if m_buf && in_loop {
                    loop_buf_reload_sites += 1;
                }
                if m_obj_slots {
                    obj_slot_reload_sites += 1;
                }
                if m_buf || m_obj_slots || callee == "__obj_set" {
                    obj_field_buf_reload_sites += 1;
                }
                if m_ofa {
                    obj_field_arr_reload_sites += 1;
                }
            }
        }
    }
    const MAX_SHADOW_RELOADS: usize = 96;
    const MAX_LOOP_SHADOW_RELOADS: usize = 1024;
    const MAX_HOT_SHADOW_RELOADS: usize = 8192;
    let is_cold_fn = f.codegen_hints.cold;
    let is_hot_fn = f.codegen_hints.hot;
    // Huge non-hot dispatchers (>350 basic blocks, e.g. HTTP/S3/SQLite routers) suffer
    // quadratic GCC LRA/DF compile-time blowups from hundreds of shadow-reload branches across
    // hundreds of call sites. Under `--pgo-gen`/`--pgo-use`/`--lto`, preserve shadows so PGO/LTO
    // can specialize hot VM helpers (`h.objs`, `vm.regs`). Without PGO/LTO, clear straight-line
    // giant routers to 0, while keeping a tiny top-K budget (top 4 arr_ptr, top 2 obj) on
    // loop-bearing giant functions so hot handles stay hoisted without blowing up compile time.
    let is_giant_dispatcher = !is_hot_fn && !pgo_or_lto && f.blocks.len() > 350;
    if is_cold_fn || (is_giant_dispatcher && !has_loops) {
        arr_ptr_shadows.clear();
        reassigned_arr_ptr_shadows.clear();
        obj_shadows.clear();
    } else if is_giant_dispatcher && has_loops {
        if arr_slot_reload_sites > 64 {
            arr_ptr_shadows.clear();
            reassigned_arr_ptr_shadows.clear();
        } else {
            let mut ranked_arr: Vec<(usize, LocalId)> = arr_ptr_shadows
                .iter()
                .copied()
                .filter(|lid| arr_ptr_loop_uses.get(lid).copied().unwrap_or(0) >= 2)
                .map(|lid| {
                    let lu = arr_ptr_loop_uses.get(&lid).copied().unwrap_or(0);
                    let u = arr_ptr_uses.get(&lid).copied().unwrap_or(0);
                    (lu * 8 + u, lid)
                })
                .collect();
            ranked_arr.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.0.cmp(&b.1.0)));
            let keep_arr: BTreeSet<LocalId> =
                ranked_arr.into_iter().take(4).map(|(_, l)| l).collect();
            arr_ptr_shadows.retain(|lid| keep_arr.contains(lid));
            reassigned_arr_ptr_shadows.retain(|lid| keep_arr.contains(lid));
        }

        if obj_slot_reload_sites > 64 {
            obj_shadows.clear();
        } else {
            let mut ranked_obj: Vec<(usize, LocalId)> = obj_shadows
                .iter()
                .copied()
                .filter(|lid| obj_loop_uses.get(lid).copied().unwrap_or(0) >= 2)
                .map(|lid| {
                    let lu = obj_loop_uses.get(&lid).copied().unwrap_or(0);
                    let u = obj_uses.get(&lid).copied().unwrap_or(0);
                    (lu * 8 + u, lid)
                })
                .collect();
            ranked_obj.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.0.cmp(&b.1.0)));
            let keep_obj: BTreeSet<LocalId> =
                ranked_obj.into_iter().take(2).map(|(_, l)| l).collect();
            obj_shadows.retain(|lid| keep_obj.contains(lid));
        }
    }
    let arr_reload_budget = if is_hot_fn {
        MAX_HOT_SHADOW_RELOADS
    } else if has_loops || pgo_or_lto {
        MAX_LOOP_SHADOW_RELOADS
    } else {
        MAX_SHADOW_RELOADS
    };
    if !is_cold_fn
        && arr_slot_reload_sites > 8
        && arr_ptr_shadows.len() * arr_slot_reload_sites > arr_reload_budget
    {
        let cap_k = if is_hot_fn {
            (arr_reload_budget / arr_slot_reload_sites).max(16)
        } else if pgo_or_lto {
            (arr_reload_budget / arr_slot_reload_sites).max(4)
        } else if has_loops && arr_slot_reload_sites <= 64 {
            (arr_reload_budget / arr_slot_reload_sites).max(8)
        } else {
            arr_reload_budget / arr_slot_reload_sites
        };
        let mut ranked: Vec<(usize, LocalId)> = arr_ptr_shadows
            .iter()
            .copied()
            .filter(|lid| {
                let lu = arr_ptr_loop_uses.get(lid).copied().unwrap_or(0);
                let u = arr_ptr_uses.get(lid).copied().unwrap_or(0);
                is_hot_fn
                    || (pgo_or_lto && u >= 2)
                    || (has_loops && lu >= 8)
                    || u > arr_slot_reload_sites
            })
            .map(|lid| {
                let lu = arr_ptr_loop_uses.get(&lid).copied().unwrap_or(0);
                let u = arr_ptr_uses.get(&lid).copied().unwrap_or(0);
                (lu * 8 + u, lid)
            })
            .collect();
        ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.0.cmp(&b.1.0)));
        ranked.truncate(cap_k);
        let keep: BTreeSet<LocalId> = ranked.into_iter().map(|(_, l)| l).collect();
        arr_ptr_shadows.retain(|lid| keep.contains(lid));
        reassigned_arr_ptr_shadows.retain(|lid| keep.contains(lid));
    }
    let obj_reload_budget = if is_hot_fn {
        MAX_HOT_SHADOW_RELOADS
    } else if has_loops || pgo_or_lto {
        MAX_LOOP_SHADOW_RELOADS
    } else {
        MAX_SHADOW_RELOADS
    };
    if !is_cold_fn
        && obj_slot_reload_sites > 16
        && obj_shadows.len() * obj_slot_reload_sites > obj_reload_budget
    {
        let cap_k = if is_hot_fn {
            (obj_reload_budget / obj_slot_reload_sites).max(8)
        } else if pgo_or_lto {
            (obj_reload_budget / obj_slot_reload_sites).max(3)
        } else if has_loops && obj_slot_reload_sites <= 64 {
            (obj_reload_budget / obj_slot_reload_sites).max(4)
        } else {
            obj_reload_budget / obj_slot_reload_sites
        };
        let mut ranked: Vec<(usize, LocalId)> = obj_shadows
            .iter()
            .copied()
            .filter(|lid| {
                let lu = obj_loop_uses.get(lid).copied().unwrap_or(0);
                let u = obj_uses.get(lid).copied().unwrap_or(0);
                (pgo_or_lto && u >= 2) || (has_loops && lu >= 8) || u > obj_slot_reload_sites
            })
            .map(|lid| {
                let lu = obj_loop_uses.get(&lid).copied().unwrap_or(0);
                let u = obj_uses.get(&lid).copied().unwrap_or(0);
                (lu * 8 + u, lid)
            })
            .collect();
        ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.0.cmp(&b.1.0)));
        ranked.truncate(cap_k);
        let keep: BTreeSet<LocalId> = ranked.into_iter().map(|(_, l)| l).collect();
        obj_shadows.retain(|lid| keep.contains(lid));
    }
    let mut flat_arr_ptr_set: BTreeSet<LocalId> = BTreeSet::new();
    if (arr_ptr_shadows.len() <= 2 && obj_shadows.is_empty())
        || (has_loops && arr_slot_reload_sites <= 2 && arr_ptr_shadows.len() <= 4)
    {
        flat_arr_ptr_set.extend(arr_ptr_shadows.iter().copied());
    } else if !is_cold_fn && has_loops && (f.codegen_hints.threaded_dispatch || has_dense_switch) {
        let mut ranked_flat: Vec<(usize, LocalId)> = arr_ptr_shadows
            .iter()
            .copied()
            .map(|lid| {
                let lu = arr_ptr_loop_uses.get(&lid).copied().unwrap_or(0);
                let u = arr_ptr_uses.get(&lid).copied().unwrap_or(0);
                (lu * 8 + u, lid)
            })
            .collect();
        ranked_flat.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.0.cmp(&b.1.0)));
        // Keep the top hottest loop arrays (`code`, `regs`, `cf_frames`, `h_objs`, `h_ifields`,
        // `h_consts`) as flat `(dptr, dlen)` pairs; threaded dispatch functions get 6 slots,
        // general dense switches get 4.
        let flat_cap = if f.codegen_hints.threaded_dispatch {
            6
        } else {
            4
        };
        for (_, lid) in ranked_flat.into_iter().take(flat_cap) {
            flat_arr_ptr_set.insert(lid);
        }
    }
    let use_flat_obj_field_ptrs = has_dense_switch
        && loop_arr_slot_reload_sites == 0
        && loop_buf_reload_sites == 0
        && obj_slot_reload_sites == 0;
    let mut fresh_unique_arr_ptrs: BTreeSet<LocalId> = BTreeSet::new();
    for &lid in &arr_ptr_shadows {
        let is_fresh_unique = !param_set.contains(&lid.0)
            && !copied_from_locals.contains(&lid)
            && !escaped_locals.contains(&lid)
            && local_store_srcs.get(&lid).is_some_and(|srcs| {
                srcs.len() == 1
                    && fresh_arr_vregs.contains(&srcs[0])
                    && vreg_store_count.get(&srcs[0]).copied() == Some(1)
            });
        let flat_this = flat_arr_ptr_set.contains(&lid) || is_fresh_unique;
        if is_fresh_unique {
            fresh_unique_arr_ptrs.insert(lid);
            let _ = writeln!(out, "    TkArr* __restrict l_{}_arr = NULL;", lid.0);
            if flat_this {
                let _ = writeln!(out, "    int64_t* __restrict l_{}_dptr = NULL;", lid.0);
            }
        } else {
            let _ = writeln!(out, "    TkArr* l_{}_arr = NULL;", lid.0);
            if flat_this {
                let _ = writeln!(out, "    int64_t* l_{}_dptr = NULL;", lid.0);
            }
        }
        if flat_this {
            let _ = writeln!(out, "    int64_t l_{}_dlen = 0;", lid.0);
        }
        if param_set.contains(&lid.0) {
            if flat_this {
                let _ = writeln!(
                    out,
                    "    l_{0}_arr = tk_arr_lookup(l_{0}); l_{0}_dptr = l_{0}_arr ? l_{0}_arr->ptr : NULL; l_{0}_dlen = l_{0}_arr ? l_{0}_arr->len : 0;",
                    lid.0
                );
            } else {
                let _ = writeln!(out, "    l_{0}_arr = tk_arr_lookup(l_{0});", lid.0);
            }
        }
    }
    let is_flat_arr_ptr =
        |lid: LocalId| flat_arr_ptr_set.contains(&lid) || fresh_unique_arr_ptrs.contains(&lid);
    // Identify cold basic blocks (blocks invoking `#[cold]` functions or 1-hop trampolines into them)
    // so `Terminator::Branch` emits `__builtin_expect(..., 0/1)` keeping hot paths straight-through.
    let mut cold_blocks: BTreeSet<tektite_mir::BlockId> = BTreeSet::new();
    for bb in &f.blocks {
        let calls_cold = bb.insts.iter().any(|inst| {
            matches!(
                inst,
                MirInst::Call { callee, .. }
                    if fn_map
                        .get(callee.as_str())
                        .is_some_and(|cf| cf.codegen_hints.cold)
            )
        });
        if calls_cold {
            cold_blocks.insert(bb.id);
        }
    }
    let tramp_cold: Vec<tektite_mir::BlockId> = f
        .blocks
        .iter()
        .filter(|bb| {
            !cold_blocks.contains(&bb.id)
                && bb.insts.len() <= 8
                && matches!(bb.term, Terminator::Jump(t) if cold_blocks.contains(&t))
        })
        .map(|bb| bb.id)
        .collect();
    cold_blocks.extend(tramp_cold);
    for &lid in &map_shadows {
        let _ = writeln!(out, "    TkMap* l_{}_map = NULL;", lid.0);
        if param_set.contains(&lid.0) {
            let _ = writeln!(out, "    l_{0}_map = tk_map_lookup(l_{0});", lid.0);
        }
    }
    for &lid in &soa_shadows {
        let is_fresh_unique = !param_set.contains(&lid.0)
            && !copied_from_locals.contains(&lid)
            && !escaped_locals.contains(&lid)
            && local_store_srcs.get(&lid).is_some_and(|srcs| {
                srcs.len() == 1
                    && fresh_soa_vregs.contains(&srcs[0])
                    && vreg_store_count.get(&srcs[0]).copied() == Some(1)
            });
        if is_fresh_unique {
            let _ = writeln!(out, "    TkSoa* __restrict l_{}_soa = NULL;", lid.0);
        } else {
            let _ = writeln!(out, "    TkSoa* l_{}_soa = NULL;", lid.0);
        }
        if param_set.contains(&lid.0) {
            let _ = writeln!(out, "    l_{0}_soa = tk_soa_lookup(l_{0});", lid.0);
        }
    }
    for &lid in &obj_shadows {
        let is_inout = f.locals.get(lid.0 as usize).is_some_and(|l| l.is_inout_ptr);
        let _ = writeln!(out, "    int64_t* l_{}_flds = NULL;", lid.0);
        let _ = writeln!(out, "    int64_t l_{}_flen = 0;", lid.0);
        if is_inout {
            let _ = writeln!(out, "    int64_t l_{0}_oh = 0; (void)l_{0}_oh;", lid.0);
        }
        if param_set.contains(&lid.0) {
            if is_inout {
                let _ = writeln!(
                    out,
                    "    {{ int64_t _oh = l_{0} ? *l_{0} : 0; l_{0}_oh = _oh; TkObj* _to = _oh ? tk_obj_lookup(_oh) : NULL; l_{0}_flds = tk_obj_fields_ptr(_to); l_{0}_flen = _to ? _to->len : 0; }}",
                    lid.0
                );
            } else {
                let _ = writeln!(
                    out,
                    "    {{ TkObj* _to = tk_obj_lookup(l_{0}); l_{0}_flds = tk_obj_fields_ptr(_to); l_{0}_flen = _to ? _to->len : 0; }}",
                    lid.0
                );
            }
        }
    }
    // Function-wide `TkBuf*` shadows for struct-field ByteBufs (e.g. `h.str_arena` on
    // `inout h: Heap`), eliminating `tk_buf_lookup` across every arm of a VM dispatch loop!
    let mut obj_field_buf_shadows: BTreeSet<(LocalId, i64)> = BTreeSet::new();
    if !obj_shadows.is_empty() && !is_giant_dispatcher {
        let mut scan_vreg_obj_field: BTreeMap<VReg, (LocalId, i64)> = BTreeMap::new();
        let mut ofb_uses: BTreeMap<(LocalId, i64), usize> = BTreeMap::new();
        let mut ofb_loop_uses: BTreeMap<(LocalId, i64), usize> = BTreeMap::new();
        for bb in &f.blocks {
            let in_loop = loop_blocks.contains(&bb.id);
            for inst in &bb.insts {
                if let MirInst::Call { dst, callee, args } = inst {
                    if callee == "__obj_get"
                        && args.len() == 2
                        && let Some(d) = dst
                        && let Some(&fidx) = const_ints.get(&args[1])
                        && fidx >= 0
                    {
                        let olid = vreg_to_obj_local
                            .get(&args[0])
                            .copied()
                            .or_else(|| vreg_to_local.get(&args[0]).copied())
                            .filter(|lid| obj_shadows.contains(lid));
                        if let Some(olid) = olid {
                            scan_vreg_obj_field.insert(*d, (olid, fidx));
                        }
                    } else if matches!(callee.as_str(), "buf_len" | "buf_get" | "buf_set")
                        && let Some(a0) = args.first()
                        && let Some(&(olid, fidx)) = scan_vreg_obj_field.get(a0)
                    {
                        obj_field_buf_shadows.insert((olid, fidx));
                        *ofb_uses.entry((olid, fidx)).or_insert(0) += 1;
                        if in_loop {
                            *ofb_loop_uses.entry((olid, fidx)).or_insert(0) += 1;
                        }
                    }
                }
            }
        }
        let ofb_budget = if is_hot_fn {
            MAX_HOT_SHADOW_RELOADS
        } else if has_loops || pgo_or_lto {
            MAX_LOOP_SHADOW_RELOADS
        } else {
            MAX_SHADOW_RELOADS
        };
        if obj_field_buf_reload_sites > 8
            && obj_field_buf_shadows.len() * obj_field_buf_reload_sites > ofb_budget
        {
            let cap_k = if is_hot_fn {
                (ofb_budget / obj_field_buf_reload_sites).max(8)
            } else if pgo_or_lto || (has_loops && obj_field_buf_reload_sites <= 64) {
                (ofb_budget / obj_field_buf_reload_sites).max(4)
            } else if obj_field_buf_reload_sites > 128 {
                0
            } else {
                ofb_budget / obj_field_buf_reload_sites
            };
            let mut ranked: Vec<(usize, (LocalId, i64))> = obj_field_buf_shadows
                .iter()
                .copied()
                .filter(|k| {
                    let lu = ofb_loop_uses.get(k).copied().unwrap_or(0);
                    let u = ofb_uses.get(k).copied().unwrap_or(0);
                    (pgo_or_lto && u >= 2)
                        || (has_loops && lu >= 8)
                        || u > obj_field_buf_reload_sites
                })
                .map(|k| {
                    let lu = ofb_loop_uses.get(&k).copied().unwrap_or(0);
                    let u = ofb_uses.get(&k).copied().unwrap_or(0);
                    (lu * 8 + u, k)
                })
                .collect();
            ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            ranked.truncate(cap_k);
            obj_field_buf_shadows = ranked.into_iter().map(|(_, k)| k).collect();
        }
        for &(olid, fidx) in &obj_field_buf_shadows {
            let _ = writeln!(out, "    TkBuf* l_{}_f{}_buf = NULL;", olid.0, fidx);
            let _ = writeln!(
                out,
                "    int64_t l_{0}_f{1}_bh = 0; (void)l_{0}_f{1}_bh;",
                olid.0, fidx
            );
            if use_flat_obj_field_ptrs {
                let _ = writeln!(out, "    uint8_t* l_{}_f{}_bptr = NULL;", olid.0, fidx);
                let _ = writeln!(out, "    int64_t l_{}_f{}_blen = 0;", olid.0, fidx);
            }
            if param_set.contains(&olid.0) {
                if use_flat_obj_field_ptrs {
                    let _ = writeln!(
                        out,
                        "    {{ int64_t _fh = (l_{0}_flds && {1}LL < l_{0}_flen) ? l_{0}_flds[{1}] : 0; l_{0}_f{1}_bh = _fh; l_{0}_f{1}_buf = _fh ? tk_buf_lookup(_fh) : NULL; l_{0}_f{1}_bptr = l_{0}_f{1}_buf ? l_{0}_f{1}_buf->ptr : NULL; l_{0}_f{1}_blen = l_{0}_f{1}_buf ? l_{0}_f{1}_buf->len : 0; }}",
                        olid.0, fidx
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "    {{ int64_t _fh = (l_{0}_flds && {1}LL < l_{0}_flen) ? l_{0}_flds[{1}] : 0; l_{0}_f{1}_bh = _fh; l_{0}_f{1}_buf = _fh ? tk_buf_lookup(_fh) : NULL; }}",
                        olid.0, fidx
                    );
                }
            }
        }
    }
    // Function-wide `TkArr*` shadows for struct-field arrays (e.g. `h.kinds`, `h.a`, `h.b` on
    // `inout h: Heap`), eliminating `tk_arr_lookup` across every arm of a VM dispatch loop!
    let mut obj_field_arr_shadows: BTreeSet<(LocalId, i64)> = BTreeSet::new();
    if !obj_shadows.is_empty() && !is_giant_dispatcher {
        let mut scan_vreg_obj_field: BTreeMap<VReg, (LocalId, i64)> = BTreeMap::new();
        let mut ofa_uses: BTreeMap<(LocalId, i64), usize> = BTreeMap::new();
        let mut ofa_loop_uses: BTreeMap<(LocalId, i64), usize> = BTreeMap::new();
        for bb in &f.blocks {
            let in_loop = loop_blocks.contains(&bb.id);
            for inst in &bb.insts {
                if let MirInst::Call { dst, callee, args } = inst {
                    if callee == "__obj_get"
                        && args.len() == 2
                        && let Some(d) = dst
                        && let Some(&fidx) = const_ints.get(&args[1])
                        && fidx >= 0
                    {
                        let olid = vreg_to_obj_local
                            .get(&args[0])
                            .copied()
                            .or_else(|| vreg_to_local.get(&args[0]).copied())
                            .filter(|lid| obj_shadows.contains(lid));
                        if let Some(olid) = olid {
                            scan_vreg_obj_field.insert(*d, (olid, fidx));
                        }
                    } else if matches!(
                        callee.as_str(),
                        "arr_len"
                            | "vec_len"
                            | "arr_get"
                            | "vec_get"
                            | "arr_set"
                            | "vec_set"
                            | "arr_push"
                            | "arr_push4"
                            | "arr_push5"
                            | "arr_alloc_slice"
                            | "vec_push"
                    ) && let Some(a0) = args.first()
                        && let Some(&(olid, fidx)) = scan_vreg_obj_field.get(a0)
                    {
                        obj_field_arr_shadows.insert((olid, fidx));
                        *ofa_uses.entry((olid, fidx)).or_insert(0) += 1;
                        if in_loop {
                            *ofa_loop_uses.entry((olid, fidx)).or_insert(0) += 1;
                        }
                    }
                }
            }
        }
        let ofa_budget = if is_hot_fn {
            MAX_HOT_SHADOW_RELOADS
        } else if has_loops || pgo_or_lto {
            MAX_LOOP_SHADOW_RELOADS
        } else {
            MAX_SHADOW_RELOADS
        };
        if obj_field_arr_reload_sites > 8
            && obj_field_arr_shadows.len() * obj_field_arr_reload_sites > ofa_budget
        {
            let cap_k = if is_hot_fn {
                (ofa_budget / obj_field_arr_reload_sites).max(16)
            } else if pgo_or_lto {
                (ofa_budget / obj_field_arr_reload_sites).max(4)
            } else if has_loops && obj_field_arr_reload_sites <= 64 {
                (ofa_budget / obj_field_arr_reload_sites).max(8)
            } else if obj_field_arr_reload_sites > 128 {
                0
            } else {
                ofa_budget / obj_field_arr_reload_sites
            };
            let mut ranked: Vec<(usize, (LocalId, i64))> = obj_field_arr_shadows
                .iter()
                .copied()
                .filter(|k| {
                    let lu = ofa_loop_uses.get(k).copied().unwrap_or(0);
                    let u = ofa_uses.get(k).copied().unwrap_or(0);
                    (pgo_or_lto && u >= 2)
                        || (has_loops && lu >= 8)
                        || u > obj_field_arr_reload_sites
                })
                .map(|k| {
                    let lu = ofa_loop_uses.get(&k).copied().unwrap_or(0);
                    let u = ofa_uses.get(&k).copied().unwrap_or(0);
                    (lu * 8 + u, k)
                })
                .collect();
            ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            ranked.truncate(cap_k);
            obj_field_arr_shadows = ranked.into_iter().map(|(_, k)| k).collect();
        }
        for &(olid, fidx) in &obj_field_arr_shadows {
            let _ = writeln!(out, "    TkArr* l_{}_f{}_arr = NULL;", olid.0, fidx);
            let _ = writeln!(
                out,
                "    int64_t l_{0}_f{1}_ah = 0; (void)l_{0}_f{1}_ah;",
                olid.0, fidx
            );
            if use_flat_obj_field_ptrs {
                let _ = writeln!(out, "    int64_t* l_{}_f{}_dptr = NULL;", olid.0, fidx);
                let _ = writeln!(out, "    int64_t l_{}_f{}_dlen = 0;", olid.0, fidx);
            }
            if param_set.contains(&olid.0) {
                if use_flat_obj_field_ptrs {
                    let _ = writeln!(
                        out,
                        "    {{ int64_t _fh = (l_{0}_flds && {1}LL < l_{0}_flen) ? l_{0}_flds[{1}] : 0; l_{0}_f{1}_ah = _fh; l_{0}_f{1}_arr = _fh ? tk_arr_lookup(_fh) : NULL; l_{0}_f{1}_dptr = l_{0}_f{1}_arr ? l_{0}_f{1}_arr->ptr : NULL; l_{0}_f{1}_dlen = l_{0}_f{1}_arr ? l_{0}_f{1}_arr->len : 0; }}",
                        olid.0, fidx
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "    {{ int64_t _fh = (l_{0}_flds && {1}LL < l_{0}_flen) ? l_{0}_flds[{1}] : 0; l_{0}_f{1}_ah = _fh; l_{0}_f{1}_arr = _fh ? tk_arr_lookup(_fh) : NULL; }}",
                        olid.0, fidx
                    );
                }
            }
        }
    }
    let mut fast_preamble = String::new();
    let total_fn_insts: usize = f.blocks.iter().map(|b| b.insts.len()).sum();
    if ib_fast_proof.is_none()
        && has_dense_switch
        && loop_arr_slot_reload_sites == 0
        && loop_buf_reload_sites == 0
        && obj_slot_reload_sites == 0
        && !is_main
        && !is_exp
        && total_fn_insts <= 800
        && (!arr_ptr_shadows.is_empty()
            || !obj_field_arr_shadows.is_empty()
            || !obj_field_buf_shadows.is_empty())
    {
        // Statically prove non-negative bitmask/constant index upper bounds `0 <= idx <= K`
        // for read-only flat param & struct-field arrays/buffers in tight VM dispatchers.
        let mut vreg_upper_bound: BTreeMap<VReg, i64> = BTreeMap::new();
        for (&vr, &c) in &const_ints {
            if (0..=4095).contains(&c) {
                vreg_upper_bound.insert(vr, c);
            }
        }
        for bb in &f.blocks {
            for inst in &bb.insts {
                if let MirInst::BinOp(d, MirBinOp::BitAnd, a, b) = inst {
                    let mask = const_ints
                        .get(a)
                        .copied()
                        .filter(|&c| (0..=4095).contains(&c))
                        .or_else(|| {
                            const_ints
                                .get(b)
                                .copied()
                                .filter(|&c| (0..=4095).contains(&c))
                        });
                    if let Some(m) = mask {
                        vreg_upper_bound.insert(*d, m);
                    }
                }
            }
        }
        let mut local_upper_bound: BTreeMap<LocalId, i64> = BTreeMap::new();
        for _ in 0..3 {
            let mut changed = false;
            for (&lid, srcs) in &local_store_srcs {
                if param_set.contains(&lid.0)
                    || early_addr_taken.contains(&lid.0)
                    || srcs.is_empty()
                {
                    continue;
                }
                let mut max_b = -1i64;
                let mut all_ok = true;
                for s in srcs {
                    if let Some(&b) = vreg_upper_bound.get(s) {
                        max_b = max_b.max(b);
                    } else {
                        all_ok = false;
                        break;
                    }
                }
                if all_ok && max_b >= 0 && local_upper_bound.get(&lid) != Some(&max_b) {
                    local_upper_bound.insert(lid, max_b);
                    changed = true;
                }
            }
            for bb in &f.blocks {
                for inst in &bb.insts {
                    if let MirInst::LoadLocal(d, lid) = inst
                        && let Some(&b) = local_upper_bound.get(lid)
                        && vreg_upper_bound.get(d) != Some(&b)
                    {
                        vreg_upper_bound.insert(*d, b);
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }
        // Build vreg -> (olid, fidx) map across function to find all obj-field arr/buf reads.
        let mut scan_of: BTreeMap<VReg, (LocalId, i64)> = BTreeMap::new();
        for bb in &f.blocks {
            for inst in &bb.insts {
                if let MirInst::Call {
                    dst: Some(d),
                    callee,
                    args,
                } = inst
                    && callee == "__obj_get"
                    && args.len() == 2
                    && let Some(&fidx) = const_ints.get(&args[1])
                    && fidx >= 0
                    && let Some(olid) = vreg_to_obj_local
                        .get(&args[0])
                        .copied()
                        .or_else(|| vreg_to_local.get(&args[0]).copied())
                        .filter(|l| obj_shadows.contains(l))
                {
                    scan_of.insert(*d, (olid, fidx));
                }
            }
        }
        let mut mutated_arr_lids: BTreeSet<LocalId> = BTreeSet::new();
        let mut mutated_of_arrs: BTreeSet<(LocalId, i64)> = BTreeSet::new();
        let mut mutated_of_bufs: BTreeSet<(LocalId, i64)> = BTreeSet::new();
        let mut arr_req: BTreeMap<LocalId, i64> = BTreeMap::new();
        let mut of_arr_req: BTreeMap<(LocalId, i64), i64> = BTreeMap::new();
        let mut of_buf_req: BTreeMap<(LocalId, i64), i64> = BTreeMap::new();
        for bb in &f.blocks {
            for inst in &bb.insts {
                if let MirInst::Call { callee, args, .. } = inst
                    && let Some(&a0) = args.first()
                {
                    if matches!(
                        callee.as_str(),
                        "arr_push"
                            | "arr_push4"
                            | "arr_push5"
                            | "arr_alloc_slice"
                            | "vec_push"
                            | "arr_resize"
                            | "arr_clear"
                            | "arr_free"
                            | "vec_free"
                            | "vec_pop"
                    ) {
                        if let Some(&lid) = vreg_to_local.get(&a0) {
                            mutated_arr_lids.insert(lid);
                        }
                        if let Some(&of) = scan_of.get(&a0) {
                            mutated_of_arrs.insert(of);
                        }
                    } else if callee == "regex_find_all_bounds_buf" && args.len() >= 5 {
                        if let Some(&lid) = vreg_to_local.get(&args[4]) {
                            mutated_arr_lids.insert(lid);
                        }
                        if let Some(&of) = scan_of.get(&args[4]) {
                            mutated_of_arrs.insert(of);
                        }
                    } else if matches!(
                        callee.as_str(),
                        "regex_captures_bounds_buf" | "regex_captures_bounds_anchored_buf"
                    ) && args.len() >= 6
                    {
                        if let Some(&lid) = vreg_to_local.get(&args[5]) {
                            mutated_arr_lids.insert(lid);
                        }
                        if let Some(&of) = scan_of.get(&args[5]) {
                            mutated_of_arrs.insert(of);
                        }
                    } else if callee == "buf_sha256_hex_range" && args.len() >= 4 {
                        if let Some(&of) = scan_of.get(&args[3]) {
                            mutated_of_bufs.insert(of);
                        }
                    } else if callee == "regex_replace_all_buf" && args.len() >= 8 {
                        if let Some(&of) = scan_of.get(&args[7]) {
                            mutated_of_bufs.insert(of);
                        }
                    } else if matches!(
                        callee.as_str(),
                        "buf_push"
                            | "buf_push_str"
                            | "buf_push_i64"
                            | "buf_push_f64_bits"
                            | "buf_push_buf"
                            | "buf_resize"
                            | "buf_clear"
                            | "buf_free"
                    ) {
                        if let Some(&of) = scan_of.get(&a0) {
                            mutated_of_bufs.insert(of);
                        }
                    } else if matches!(callee.as_str(), "arr_get" | "vec_get") && args.len() == 2 {
                        if let Some(&ub) = vreg_upper_bound.get(&args[1]) {
                            if let Some(&lid) = vreg_to_local.get(&a0)
                                && arr_ptr_shadows.contains(&lid)
                                && is_flat_arr_ptr(lid)
                            {
                                let e = arr_req.entry(lid).or_insert(0);
                                *e = (*e).max(ub + 1);
                            } else if let Some(&of) = scan_of.get(&a0)
                                && obj_field_arr_shadows.contains(&of)
                                && param_set.contains(&of.0.0)
                                && use_flat_obj_field_ptrs
                            {
                                let e = of_arr_req.entry(of).or_insert(0);
                                *e = (*e).max(ub + 1);
                            }
                        }
                    } else if callee == "buf_get"
                        && args.len() == 2
                        && let Some(&ub) = vreg_upper_bound.get(&args[1])
                        && let Some(&of) = scan_of.get(&a0)
                        && obj_field_buf_shadows.contains(&of)
                        && param_set.contains(&of.0.0)
                        && use_flat_obj_field_ptrs
                    {
                        let e = of_buf_req.entry(of).or_insert(0);
                        *e = (*e).max(ub + 1);
                    }
                }
            }
        }
        let mut proven_arr_lids: BTreeSet<LocalId> = BTreeSet::new();
        let mut guard_checks: Vec<String> = Vec::new();
        for (&lid, &req_len) in &arr_req {
            if mutated_arr_lids.contains(&lid) {
                continue;
            }
            if param_set.contains(&lid.0) && !reassigned_arr_ptr_shadows.contains(&lid) {
                proven_arr_lids.insert(lid);
                guard_checks.push(format!("l_{}_dlen >= {req_len}LL", lid.0));
            } else if reassigned_arr_ptr_shadows.contains(&lid)
                && let Some(srcs) = local_store_srcs.get(&lid)
                && !srcs.is_empty()
            {
                let mut src_params = Vec::new();
                let mut all_param_arrs = true;
                for s in srcs {
                    if let Some(&slid) = vreg_to_local.get(s)
                        && param_set.contains(&slid.0)
                        && arr_ptr_shadows.contains(&slid)
                        && is_flat_arr_ptr(slid)
                        && !mutated_arr_lids.contains(&slid)
                    {
                        src_params.push(slid);
                    } else {
                        all_param_arrs = false;
                        break;
                    }
                }
                if all_param_arrs {
                    proven_arr_lids.insert(lid);
                    for sp in src_params {
                        guard_checks.push(format!("l_{}_dlen >= {req_len}LL", sp.0));
                    }
                }
            }
        }
        let mut proven_of_arrs: BTreeSet<(LocalId, i64)> = BTreeSet::new();
        for (&of, &req_len) in &of_arr_req {
            if !mutated_of_arrs.contains(&of) {
                proven_of_arrs.insert(of);
                guard_checks.push(format!("l_{}_f{}_dlen >= {req_len}LL", of.0.0, of.1));
            }
        }
        let mut proven_of_bufs: BTreeSet<(LocalId, i64)> = BTreeSet::new();
        for (&of, &req_len) in &of_buf_req {
            if !mutated_of_bufs.contains(&of) {
                proven_of_bufs.insert(of);
                guard_checks.push(format!("l_{}_f{}_blen >= {req_len}LL", of.0.0, of.1));
            }
        }
        if !guard_checks.is_empty() {
            guard_checks.sort();
            guard_checks.dedup();
            let proof = BitmaskBoundsProof {
                vreg_upper_bound,
                proven_arr_lids,
                proven_of_arrs,
                proven_of_bufs,
            };
            emit_fn_impl(
                f,
                fn_map,
                container_pure_fns,
                arr_data_stable_fns,
                buf_data_stable_fns,
                arr_slot_stable_fns,
                obj_slot_stable_fns,
                obj_field_arr_stable_fns,
                enable_fstr_loop_arena,
                lit_ids,
                asset_ids,
                const_arrays,
                structs,
                bitstruct_sizes,
                embed_ids,
                Some("static"),
                pgo_or_lto,
                Some(&proof),
                &mut fast_preamble,
            )?;
            let call_args: String = f
                .params
                .iter()
                .map(|p| format!("p_{}", p.local.0))
                .collect::<Vec<_>>()
                .join(", ");
            let cond = guard_checks.join(" && ");
            if f.ret_ty == MirType::Void {
                let _ = writeln!(
                    out,
                    "    if (__builtin_expect({cond}, 1)) {{ {}_ibfast({call_args}); return; }}",
                    c_fn_name(&f.name)
                );
            } else {
                let _ = writeln!(
                    out,
                    "    if (__builtin_expect({cond}, 1)) return {}_ibfast({call_args});",
                    c_fn_name(&f.name)
                );
            }
        }
    }

    // Generation snapshots for zero-overhead cold-guarded post-call shadow reloads:
    // Handle tables only reallocate ~O(log N) times per program run, so post-call reloads pay
    // 1 predicted-not-taken integer compare on the hot path instead of 16–24 unconditional lookups.
    if !arr_ptr_shadows.is_empty() || !obj_field_arr_shadows.is_empty() {
        out.push_str("    uint64_t _tk_arr_gen = tk_arr_table_gen_load(); (void)_tk_arr_gen;\n");
    }
    if !obj_shadows.is_empty() {
        out.push_str("    uint64_t _tk_obj_gen = tk_obj_table_gen_load(); (void)_tk_obj_gen;\n");
    }
    if !obj_field_buf_shadows.is_empty() {
        out.push_str("    uint64_t _tk_buf_gen = tk_buf_table_gen_load(); (void)_tk_buf_gen;\n");
    }

    // Automatic loop-scoped C11 string arena mark/reset for `RuntimeTier::Full`:
    // Keeps temporary strings created inside tight single-threaded loops (e.g. `str_trim`,
    // `str_to_lower`, `str_replace`, `str_split_get`, `f"..."`) 100% resident in L1 cache!
    let mut fstr_loop_marks: BTreeMap<tektite_mir::BlockId, tektite_mir::BlockId> = BTreeMap::new();
    let mut fstr_loop_resets: BTreeMap<
        (tektite_mir::BlockId, tektite_mir::BlockId),
        tektite_mir::BlockId,
    > = BTreeMap::new();
    if enable_fstr_loop_arena {
        let mut bid_to_idx: BTreeMap<tektite_mir::BlockId, usize> = BTreeMap::new();
        let mut preds: BTreeMap<tektite_mir::BlockId, Vec<tektite_mir::BlockId>> = BTreeMap::new();
        for (idx, bb) in f.blocks.iter().enumerate() {
            bid_to_idx.insert(bb.id, idx);
            let mut add_edge = |to: tektite_mir::BlockId| {
                preds.entry(to).or_default().push(bb.id);
            };
            match &bb.term {
                Terminator::Jump(t) => add_edge(*t),
                Terminator::Branch {
                    then_bb, else_bb, ..
                } => {
                    add_edge(*then_bb);
                    add_edge(*else_bb);
                }
                Terminator::SwitchInt {
                    targets, otherwise, ..
                } => {
                    for &(_, t) in targets {
                        add_edge(t);
                    }
                    add_edge(*otherwise);
                }
                Terminator::Return(_) => {}
            }
        }
        let is_fstr_alloc_callee = |c: &str| {
            matches!(
                c,
                "str_trim"
                    | "str_to_lower"
                    | "str_to_upper"
                    | "str_replace"
                    | "str_split_get"
                    | "str_slice"
                    | "str_concat"
                    | "str_from_i64"
                    | "str_from_f64_bits"
                    | "sbuf_finish"
            )
        };
        let is_fstr_non_retaining = |c: &str| {
            matches!(
                c,
                "str_len"
                    | "str_byte_at"
                    | "str_eq"
                    | "str_cmp"
                    | "str_count"
                    | "str_index_of"
                    | "str_contains"
                    | "str_starts_with"
                    | "str_ends_with"
                    | "str_hash_i64"
                    | "str_blake3_i64"
                    | "str_to_i64"
                    | "str_to_f64_bits"
                    | "str_from_i64"
                    | "str_from_f64_bits"
                    | "str_trim"
                    | "str_to_lower"
                    | "str_to_upper"
                    | "str_replace"
                    | "str_split_count"
                    | "str_split_get"
                    | "str_slice"
                    | "str_concat"
                    | "str_free"
                    | "sbuf_begin"
                    | "sbuf_push_str"
                    | "sbuf_push_i64"
                    | "sbuf_push_bool"
                    | "sbuf_push_html_escape"
                    | "sbuf_push_svec"
                    | "sbuf_push_svec_html"
                    | "sbuf_finish"
                    | "sbuf_write_stdout"
                    | "svec_get"
                    | "svec_len"
                    | "regex_is_match"
                    | "regex_find_bounds"
                    | "sqlite_bind_i64"
                    | "sqlite_bind_f64_bits"
                    | "sqlite_bind_str"
                    | "sqlite_bind_null"
                    | "sqlite_step"
                    | "sqlite_reset"
                    | "sqlite_stmt_query_json"
                    | "buf_push_str"
                    | "buf_push"
                    | "buf_push_i64"
                    | "stdout_write"
                    | "time_mono_us"
            ) || container_pure_fns.contains(c)
        };
        let mut claimed_blocks: BTreeSet<tektite_mir::BlockId> = BTreeSet::new();
        for hdr_bb in &f.blocks {
            let Terminator::Branch {
                then_bb, else_bb, ..
            } = hdr_bb.term
            else {
                continue;
            };
            let hdr_id = hdr_bb.id;
            let fwd_reach =
                |start: tektite_mir::BlockId| -> (BTreeSet<tektite_mir::BlockId>, bool) {
                    let mut vis: BTreeSet<tektite_mir::BlockId> = BTreeSet::new();
                    let mut q: Vec<tektite_mir::BlockId> = vec![start];
                    let mut hits_hdr = false;
                    while let Some(cur) = q.pop() {
                        if cur == hdr_id {
                            hits_hdr = true;
                            continue;
                        }
                        if !vis.insert(cur) {
                            continue;
                        }
                        if let Some(&ci) = bid_to_idx.get(&cur) {
                            match &f.blocks[ci].term {
                                Terminator::Jump(t) => q.push(*t),
                                Terminator::Branch {
                                    then_bb: tb,
                                    else_bb: eb,
                                    ..
                                } => {
                                    q.push(*tb);
                                    q.push(*eb);
                                }
                                Terminator::SwitchInt {
                                    targets, otherwise, ..
                                } => {
                                    for &(_, t) in targets {
                                        q.push(t);
                                    }
                                    q.push(*otherwise);
                                }
                                Terminator::Return(_) => {}
                            }
                        }
                    }
                    (vis, hits_hdr)
                };
            let (then_fwd, then_loops) = fwd_reach(then_bb);
            let (else_fwd, else_loops) = fwd_reach(else_bb);
            let (body_entry, fwd_set) = if then_loops && !else_loops {
                (then_bb, then_fwd)
            } else if else_loops && !then_loops {
                (else_bb, else_fwd)
            } else {
                continue;
            };
            let back_bbs: Vec<tektite_mir::BlockId> = fwd_set
                .iter()
                .copied()
                .filter(|b| {
                    bid_to_idx.get(b).is_some_and(
                        |&bi| matches!(f.blocks[bi].term, Terminator::Jump(t) if t == hdr_id),
                    )
                })
                .collect();
            if back_bbs.is_empty() {
                continue;
            }
            let mut body_blocks: BTreeSet<tektite_mir::BlockId> = BTreeSet::new();
            let mut work: Vec<tektite_mir::BlockId> = back_bbs.clone();
            while let Some(cur) = work.pop() {
                if cur == hdr_id || !fwd_set.contains(&cur) || !body_blocks.insert(cur) {
                    continue;
                }
                if let Some(ps) = preds.get(&cur) {
                    for &p in ps {
                        if p != hdr_id && fwd_set.contains(&p) && !body_blocks.contains(&p) {
                            work.push(p);
                        }
                    }
                }
            }
            if !body_blocks.contains(&body_entry) {
                continue;
            }
            if body_blocks.iter().any(|b| claimed_blocks.contains(b))
                || claimed_blocks.contains(&hdr_id)
            {
                continue;
            }
            let single_entry = preds
                .get(&body_entry)
                .is_some_and(|ps| ps.len() == 1 && ps[0] == hdr_id)
                && body_blocks.iter().all(|&b| {
                    preds.get(&b).is_none_or(|ps| {
                        ps.iter().all(|&p| p == hdr_id || body_blocks.contains(&p))
                    })
                });
            if !single_entry {
                continue;
            }
            let mut has_fstr_alloc = false;
            let mut safe = true;
            let mut written_non_scalar_locals: BTreeSet<LocalId> = BTreeSet::new();
            for &bid in &body_blocks {
                let Some(&idx) = bid_to_idx.get(&bid) else {
                    safe = false;
                    break;
                };
                for inst in &f.blocks[idx].insts {
                    match inst {
                        MirInst::StorePtr(_, _) => {
                            safe = false;
                            break;
                        }
                        MirInst::Call { callee, .. } => {
                            if is_fstr_alloc_callee(callee.as_str()) {
                                has_fstr_alloc = true;
                            }
                            if !is_fstr_non_retaining(callee.as_str()) {
                                safe = false;
                                break;
                            }
                        }
                        MirInst::StoreLocal(lid, _) => {
                            let is_prim = f.locals.get(lid.0 as usize).is_some_and(|loc| {
                                matches!(
                                    loc.ty,
                                    MirType::I64
                                        | MirType::U64
                                        | MirType::I32
                                        | MirType::U32
                                        | MirType::U16
                                        | MirType::U8
                                        | MirType::F64
                                        | MirType::F32
                                        | MirType::Bool
                                        | MirType::Void
                                )
                            });
                            if !is_prim {
                                written_non_scalar_locals.insert(*lid);
                            }
                        }
                        _ => {}
                    }
                }
                if !safe {
                    break;
                }
            }
            if !safe || !has_fstr_alloc {
                continue;
            }
            if !written_non_scalar_locals.is_empty() {
                for &lid in &written_non_scalar_locals {
                    let read_outside = f.blocks.iter().any(|b| {
                        !body_blocks.contains(&b.id)
                            && b.insts
                                .iter()
                                .any(|inst| matches!(inst, MirInst::LoadLocal(_, l) if *l == lid))
                    });
                    if read_outside {
                        safe = false;
                        break;
                    }
                    if !local_color.contains_key(&lid.0) {
                        let Some(&eidx) = bid_to_idx.get(&body_entry) else {
                            safe = false;
                            break;
                        };
                        let mut stored_in_entry = false;
                        let mut read_before_store = false;
                        for inst in &f.blocks[eidx].insts {
                            match inst {
                                MirInst::LoadLocal(_, l) if *l == lid && !stored_in_entry => {
                                    read_before_store = true;
                                    break;
                                }
                                MirInst::StoreLocal(l, _) if *l == lid => {
                                    stored_in_entry = true;
                                }
                                _ => {}
                            }
                        }
                        let mut escaped_non_entry_read = false;
                        if !read_before_store && !stored_in_entry {
                            for &bid in &body_blocks {
                                if bid == body_entry {
                                    continue;
                                }
                                let Some(&i) = bid_to_idx.get(&bid) else {
                                    continue;
                                };
                                let mut seen_store = false;
                                for inst in &f.blocks[i].insts {
                                    match inst {
                                        MirInst::StoreLocal(l, _) if *l == lid => {
                                            seen_store = true;
                                        }
                                        MirInst::LoadLocal(_, l) if *l == lid && !seen_store => {
                                            let all_preds_write =
                                                preds.get(&bid).is_some_and(|ps| {
                                                    !ps.is_empty()
                                                        && ps.iter().all(|p| {
                                                            if !body_blocks.contains(p) {
                                                                return false;
                                                            }
                                                            let Some(&pi) = bid_to_idx.get(p) else {
                                                                return false;
                                                            };
                                                            f.blocks[pi].insts.iter().any(|pi_inst| {
                                                                matches!(pi_inst, MirInst::StoreLocal(pl, _) if *pl == lid)
                                                            })
                                                        })
                                                });
                                            if !all_preds_write {
                                                escaped_non_entry_read = true;
                                                break;
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                                if escaped_non_entry_read {
                                    break;
                                }
                            }
                        }
                        if read_before_store || escaped_non_entry_read {
                            safe = false;
                            break;
                        }
                    }
                }
            }
            if !safe {
                continue;
            }
            claimed_blocks.insert(hdr_id);
            for &b in &body_blocks {
                claimed_blocks.insert(b);
            }
            fstr_loop_marks.insert(body_entry, hdr_id);
            for back in back_bbs {
                fstr_loop_resets.insert((back, hdr_id), hdr_id);
            }
            let _ = writeln!(out, "    TkFStrMark _fm_{} = {{0, 0, 0, NULL}};", hdr_id.0);
        }
    }

    // Direct-threaded VM dispatch detection:
    // Matches interpreter loops with zero guards (`while true { ... match op { ... } }`), a single
    // guard, or a multi-hop chain of loop/reload/EOF guards and straight-line decode blocks
    // (`hdr` -> ... -> `disp` with dense computed-goto `SwitchInt` -> `>= 8` arms jumping back via
    // a shared `latch`, direct `continue` -> `hdr`, or conditional fast-path `Branch` -> `hdr`),
    // and tail-duplicates the compact guard+fetch+`goto *tk_jt[op]` into each opcode arm so every
    // opcode gets its own CPU indirect branch predictor slot!
    struct ThreadedVmGuard {
        bb_id: tektite_mir::BlockId,
        cond_vreg: VReg,
        hot_on_then: bool,
        cold_id: tektite_mir::BlockId,
    }
    enum ThreadedVmStep {
        Guard(ThreadedVmGuard),
        Pass(tektite_mir::BlockId),
    }
    struct ThreadedVmLoop {
        target_id: tektite_mir::BlockId,
        latch_id: Option<tektite_mir::BlockId>,
        steps: Vec<ThreadedVmStep>,
        disp_id: tektite_mir::BlockId,
        max_splice_sites: usize,
        allow_branch_splice: bool,
        giant_fn: bool,
    }
    let mut threaded_vm_loops: Vec<ThreadedVmLoop> = Vec::new();
    let mut hoisted_jt_blocks: BTreeSet<tektite_mir::BlockId> = BTreeSet::new();
    {
        let mut tv_bid_to_idx: BTreeMap<tektite_mir::BlockId, usize> = BTreeMap::new();
        let mut tv_preds: BTreeMap<tektite_mir::BlockId, Vec<tektite_mir::BlockId>> =
            BTreeMap::new();
        for (idx, bb) in f.blocks.iter().enumerate() {
            tv_bid_to_idx.insert(bb.id, idx);
            let mut add_e = |to: tektite_mir::BlockId| {
                tv_preds.entry(to).or_default().push(bb.id);
            };
            match &bb.term {
                Terminator::Jump(t) => add_e(*t),
                Terminator::Branch {
                    then_bb, else_bb, ..
                } => {
                    add_e(*then_bb);
                    add_e(*else_bb);
                }
                Terminator::SwitchInt {
                    targets, otherwise, ..
                } => {
                    for &(_, t) in targets {
                        add_e(t);
                    }
                    add_e(*otherwise);
                }
                Terminator::Return(_) => {}
            }
        }
        let is_pure_latch_inst = |inst: &MirInst| {
            matches!(
                inst,
                MirInst::LoadLocal(..)
                    | MirInst::StoreLocal(..)
                    | MirInst::ConstInt(..)
                    | MirInst::ConstBool(..)
                    | MirInst::ConstFloat(..)
                    | MirInst::CastIntToFloat(..)
                    | MirInst::CastFloatToInt(..)
                    | MirInst::F64ToBits(..)
                    | MirInst::I64ToF64Bits(..)
                    | MirInst::BinOp(..)
                    | MirInst::UnaryOp(..)
            )
        };
        let is_pure_guard_inst = |inst: &MirInst| match inst {
            MirInst::LoadLocal(..)
            | MirInst::StoreLocal(..)
            | MirInst::LoadPtr(..)
            | MirInst::ConstInt(..)
            | MirInst::ConstBool(..)
            | MirInst::ConstFloat(..)
            | MirInst::CastIntToFloat(..)
            | MirInst::CastFloatToInt(..)
            | MirInst::F64ToBits(..)
            | MirInst::I64ToF64Bits(..)
            | MirInst::BinOp(..)
            | MirInst::UnaryOp(..)
            | MirInst::StructField { .. }
            | MirInst::SliceLoad { .. } => true,
            MirInst::Call { callee, .. } => {
                matches!(
                    callee.as_str(),
                    "__obj_get"
                        | "arr_len"
                        | "vec_len"
                        | "buf_len"
                        | "arr_get"
                        | "vec_get"
                        | "buf_get"
                        | "arr_raw_ptr"
                        | "arr_ptr"
                        | "buf_ptr"
                        | "ptr_get"
                        | "ptr_get_i64"
                        | "ptr_get_u8"
                        | "ptr_get_f64"
                        | "mem_load_u8"
                        | "mem_load_u16"
                        | "mem_load_u32"
                        | "mem_load_i32"
                        | "mem_load_i64"
                        | "mem_load_f32"
                        | "mem_load_f64"
                )
            }
            _ => false,
        };
        let is_pure_disp_inst = |inst: &MirInst| match inst {
            MirInst::LoadLocal(..)
            | MirInst::StoreLocal(..)
            | MirInst::LoadPtr(..)
            | MirInst::ConstInt(..)
            | MirInst::ConstBool(..)
            | MirInst::ConstFloat(..)
            | MirInst::CastIntToFloat(..)
            | MirInst::CastFloatToInt(..)
            | MirInst::F64ToBits(..)
            | MirInst::I64ToF64Bits(..)
            | MirInst::BinOp(..)
            | MirInst::UnaryOp(..)
            | MirInst::StructField { .. }
            | MirInst::SliceLoad { .. } => true,
            MirInst::Call { callee, .. } => {
                matches!(
                    callee.as_str(),
                    "arr_get"
                        | "vec_get"
                        | "buf_get"
                        | "__obj_get"
                        | "arr_len"
                        | "vec_len"
                        | "buf_len"
                        | "arr_raw_ptr"
                        | "arr_ptr"
                        | "buf_ptr"
                        | "ptr_get"
                        | "ptr_get_i64"
                        | "ptr_get_u8"
                        | "ptr_get_f64"
                        | "mem_load_u8"
                        | "mem_load_u16"
                        | "mem_load_u32"
                        | "mem_load_i32"
                        | "mem_load_i64"
                        | "mem_load_f32"
                        | "mem_load_f64"
                )
            }
            _ => false,
        };
        let check_loop_header =
            |hdr: tektite_mir::BlockId,
             visited_g: &BTreeSet<tektite_mir::BlockId>|
             -> Option<(tektite_mir::BlockId, Option<tektite_mir::BlockId>)> {
                let hdr_preds = tv_preds.get(&hdr)?;
                let direct_arm_jumps = hdr_preds
                    .iter()
                    .filter(|&&p| {
                        !visited_g.contains(&p)
                            && p.0 != 0
                            && tv_bid_to_idx.get(&p).is_some_and(|&pi| {
                                matches!(
                                    f.blocks[pi].term,
                                    Terminator::Jump(t) if t == hdr
                                ) || matches!(
                                    f.blocks[pi].term,
                                    Terminator::Branch { then_bb, else_bb, .. }
                                        if (then_bb == hdr) ^ (else_bb == hdr)
                                )
                            })
                    })
                    .count();
                if direct_arm_jumps >= 8 {
                    return Some((hdr, None));
                }
                for &cand in hdr_preds {
                    if visited_g.contains(&cand) {
                        continue;
                    }
                    let Some(&cidx) = tv_bid_to_idx.get(&cand) else {
                        continue;
                    };
                    let cbb = &f.blocks[cidx];
                    if !matches!(cbb.term, Terminator::Jump(t) if t == hdr) {
                        continue;
                    }
                    if cbb.insts.len() > 16 || !cbb.insts.iter().all(is_pure_latch_inst) {
                        continue;
                    }
                    let arm_jumps = tv_preds
                        .get(&cand)
                        .map(|ps| {
                            ps.iter()
                                .filter(|&&p| {
                                    p != cand
                                        && !visited_g.contains(&p)
                                        && tv_bid_to_idx.get(&p).is_some_and(|&pi| {
                                            matches!(
                                                f.blocks[pi].term,
                                                Terminator::Jump(t) if t == cand
                                            ) || matches!(
                                                f.blocks[pi].term,
                                                Terminator::Branch { then_bb, else_bb, .. }
                                                    if (then_bb == cand) ^ (else_bb == cand)
                                            )
                                        })
                                })
                                .count()
                        })
                        .unwrap_or(0);
                    if arm_jumps >= 8 {
                        return Some((cand, Some(cand)));
                    }
                }
                None
            };
        for disp_bb in &f.blocks {
            let Terminator::SwitchInt {
                targets, otherwise, ..
            } = &disp_bb.term
            else {
                continue;
            };
            let mut seen_c: BTreeSet<i64> = BTreeSet::new();
            let mut uniq_c: Vec<(i64, tektite_mir::BlockId)> = Vec::new();
            for &(v, tb) in targets {
                if seen_c.insert(v) {
                    uniq_c.push((v, tb));
                }
            }
            if uniq_c.len() < 8 {
                continue;
            }
            let min_v = uniq_c.iter().map(|(v, _)| *v).min().unwrap_or(0);
            let max_v = uniq_c.iter().map(|(v, _)| *v).max().unwrap_or(0);
            let Some(span) = max_v.checked_sub(min_v).filter(|&s| (0..=511).contains(&s)) else {
                continue;
            };
            let max_disp_insts = if f.codegen_hints.threaded_dispatch || f.codegen_hints.hot {
                160
            } else {
                96
            };
            if disp_bb.insts.len() > max_disp_insts || !disp_bb.insts.iter().all(is_pure_disp_inst)
            {
                continue;
            }
            // Walk backward up to 12 pure guard/pass blocks from `disp_bb` to find the loop header.
            // Also check `disp_bb` itself first for zero-guard `while true { ... match op { ... } }` loops!
            let mut rev_steps: Vec<ThreadedVmStep> = Vec::new();
            let mut visited_g: BTreeSet<tektite_mir::BlockId> = BTreeSet::new();
            visited_g.insert(disp_bb.id);
            let mut cur = disp_bb.id;
            let mut found_target: Option<(tektite_mir::BlockId, Option<tektite_mir::BlockId>)> =
                if !fstr_loop_marks.values().any(|&h| h == cur)
                    && !fstr_loop_resets.values().any(|&h| h == cur)
                {
                    check_loop_header(cur, &visited_g)
                } else {
                    None
                };
            for _hop in 0..12 {
                if found_target.is_some() {
                    break;
                }
                let Some(preds) = tv_preds.get(&cur) else {
                    break;
                };
                // Pick the unique hot guard Branch predecessor of `cur` (allowing 1 extra cold-if merge),
                // or a unique straight-line pure Jump predecessor on the decode spine.
                let mut branch_preds: Vec<tektite_mir::BlockId> = Vec::new();
                let mut jump_preds: Vec<tektite_mir::BlockId> = Vec::new();
                for &p in preds {
                    if visited_g.contains(&p) {
                        continue;
                    }
                    if let Some(&pidx) = tv_bid_to_idx.get(&p) {
                        match f.blocks[pidx].term {
                            Terminator::Branch { .. } => branch_preds.push(p),
                            Terminator::Jump(t) if t == cur => jump_preds.push(p),
                            _ => {}
                        }
                    }
                }
                if branch_preds.len() == 1 && preds.len() <= 2 {
                    let hot_pred = branch_preds[0];
                    if fstr_loop_marks.values().any(|&h| h == hot_pred)
                        || fstr_loop_resets.values().any(|&h| h == hot_pred)
                    {
                        break;
                    }
                    let Some(&hidx) = tv_bid_to_idx.get(&hot_pred) else {
                        break;
                    };
                    let gbb = &f.blocks[hidx];
                    if gbb.insts.len() > 32 || !gbb.insts.iter().all(is_pure_guard_inst) {
                        break;
                    }
                    let Terminator::Branch {
                        cond,
                        then_bb,
                        else_bb,
                    } = gbb.term
                    else {
                        break;
                    };
                    let (hot_on_then, cold_id) = if then_bb == cur && else_bb != cur {
                        (true, else_bb)
                    } else if else_bb == cur && then_bb != cur {
                        (false, then_bb)
                    } else {
                        break;
                    };
                    visited_g.insert(hot_pred);
                    rev_steps.push(ThreadedVmStep::Guard(ThreadedVmGuard {
                        bb_id: hot_pred,
                        cond_vreg: cond,
                        hot_on_then,
                        cold_id,
                    }));
                    cur = hot_pred;
                } else if branch_preds.is_empty() && jump_preds.len() == 1 && preds.len() == 1 {
                    let pass_pred = jump_preds[0];
                    if fstr_loop_marks.values().any(|&h| h == pass_pred)
                        || fstr_loop_resets.values().any(|&h| h == pass_pred)
                    {
                        break;
                    }
                    let Some(&pidx) = tv_bid_to_idx.get(&pass_pred) else {
                        break;
                    };
                    let pbb = &f.blocks[pidx];
                    if pbb.insts.len() > 32 || !pbb.insts.iter().all(is_pure_disp_inst) {
                        break;
                    }
                    visited_g.insert(pass_pred);
                    rev_steps.push(ThreadedVmStep::Pass(pass_pred));
                    cur = pass_pred;
                } else {
                    break;
                }

                if let Some(hit) = check_loop_header(cur, &visited_g) {
                    found_target = Some(hit);
                    break;
                }
            }
            let Some((target_id, latch_id)) = found_target else {
                continue;
            };
            rev_steps.reverse();
            // Hoist the computed-goto table to function scope so every arm can jump through it!
            let table_len = (span + 1) as usize;
            let mut slots = vec![otherwise.0; table_len];
            for &(val, tb) in &uniq_c {
                slots[(val - min_v) as usize] = tb.0;
            }
            out.push_str(
                "#if defined(__GNUC__) && !defined(__STRICT_ANSI__) && !defined(__wasm__)\n",
            );
            let _ = writeln!(
                out,
                "    static const void* const tk_jt_{}[{table_len}] = {{",
                disp_bb.id.0
            );
            out.push_str("        ");
            for (i, &bid) in slots.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                let _ = write!(out, "&&bb_{bid}");
            }
            out.push_str("\n    };\n#endif\n");
            hoisted_jt_blocks.insert(disp_bb.id);
            let is_giant_vm = f.blocks.len() > 300;
            threaded_vm_loops.push(ThreadedVmLoop {
                target_id,
                latch_id,
                steps: rev_steps,
                disp_id: disp_bb.id,
                max_splice_sites: if is_giant_vm {
                    if f.codegen_hints.threaded_dispatch || f.codegen_hints.hot {
                        96
                    } else {
                        48
                    }
                } else if f.codegen_hints.threaded_dispatch || f.codegen_hints.hot {
                    192
                } else {
                    128
                },
                allow_branch_splice: !is_giant_vm,
                giant_fn: is_giant_vm,
            });
        }
    }

    enum FusedSeg<'s> {
        Lit(&'s str),
        I64(VReg),
        Bool(VReg),
        Str(VReg),
    }

    enum SqlBindArg {
        I64(VReg, VReg),
        F64Bits(VReg, VReg),
        Str(VReg, VReg),
        Null(VReg),
    }

    struct FusedSqlRun {
        stmt: VReg,
        is_query_json: bool,
        do_reset: bool,
        dst: Option<VReg>,
        binds: Vec<SqlBindArg>,
    }

    // Track locals that are actually loaded anywhere in the function (so we know whether
    // `let _ = sqlite_bind_*` stores to a write-only dead local).
    let mut loaded_locals: BTreeSet<LocalId> = BTreeSet::new();
    for b in &f.blocks {
        for ins in &b.insts {
            if let MirInst::LoadLocal(_, l) = ins {
                loaded_locals.insert(*l);
            } else if let MirInst::AddrOfLocal(_, l) = ins {
                loaded_locals.insert(*l);
            }
        }
    }

    let mut emitted_blocks: Vec<(tektite_mir::BlockId, String, String, Option<String>)> =
        Vec::with_capacity(f.blocks.len());

    // Track whether `main` has already injected an anti-fold barrier on large loop bounds (`>= 10_000`)
    for (bi, bb) in f.blocks.iter().enumerate() {
        let mut bb_body = String::new();
        {
            let out = &mut bb_body;
            if let Some(hdr_id) = fstr_loop_marks.get(&bb.id) {
                let _ = writeln!(out, "    _fm_{} = tk_fstr_arena_mark();", hdr_id.0);
            }
            let mut bb_vreg_local: BTreeMap<VReg, LocalId> = BTreeMap::new();
            let mut bb_arr_cache: BTreeMap<VReg, String> = BTreeMap::new();
            let mut bb_local_arr_cache: BTreeMap<LocalId, String> = BTreeMap::new();
            let mut bb_vreg_obj_field: BTreeMap<VReg, (LocalId, i64)> = BTreeMap::new();
            let mut bb_obj_field_arr_cache: BTreeMap<(LocalId, i64), String> = BTreeMap::new();
            // Pre-scan `sbuf_begin` .. `sbuf_finish` f-string sequences so bounded literal+int+bool
            // f-strings format directly in a C11 stack buffer with 1 single `tk_rt_str_new_raw` call!
            let mut fused_skip: BTreeSet<usize> = BTreeSet::new();
            let mut fused_finish: BTreeMap<usize, (Option<VReg>, usize, bool, Vec<FusedSeg<'_>>)> =
                BTreeMap::new();
            let mut scan_i = 0usize;
            while scan_i < bb.insts.len() {
                if let MirInst::Call { callee, args, .. } = &bb.insts[scan_i]
                    && callee == "sbuf_begin"
                    && args.is_empty()
                    && !lit_ids.is_empty()
                {
                    let mut segs: Vec<FusedSeg<'_>> = Vec::new();
                    let mut push_idxs: Vec<usize> = vec![scan_i];
                    let mut max_bytes: usize = 0;
                    let mut has_dyn_str = false;
                    let mut ok = false;
                    let mut fin_idx = scan_i;
                    let mut fin_dst = None;
                    for (jj, cand_inst) in bb.insts.iter().enumerate().skip(scan_i + 1) {
                        match cand_inst {
                            MirInst::Call { dst, callee, args }
                                if callee == "sbuf_finish" && args.is_empty() =>
                            {
                                ok = !segs.is_empty() && max_bytes <= 512;
                                fin_idx = jj;
                                fin_dst = *dst;
                                break;
                            }
                            MirInst::Call { callee, args, .. }
                                if callee == "sbuf_push_str" && args.len() == 1 =>
                            {
                                if let Some(&lit) = const_strs.get(&args[0]) {
                                    max_bytes += lit.len();
                                    segs.push(FusedSeg::Lit(lit));
                                    push_idxs.push(jj);
                                } else if enable_fstr_loop_arena {
                                    has_dyn_str = true;
                                    segs.push(FusedSeg::Str(args[0]));
                                    push_idxs.push(jj);
                                } else {
                                    break;
                                }
                            }
                            MirInst::Call { callee, args, .. }
                                if callee == "sbuf_push_i64" && args.len() == 1 =>
                            {
                                max_bytes += 21;
                                segs.push(FusedSeg::I64(args[0]));
                                push_idxs.push(jj);
                            }
                            MirInst::Call { callee, args, .. }
                                if callee == "sbuf_push_bool" && args.len() == 1 =>
                            {
                                max_bytes += 5;
                                segs.push(FusedSeg::Bool(args[0]));
                                push_idxs.push(jj);
                            }
                            MirInst::ConstInt(..)
                            | MirInst::ConstFloat(..)
                            | MirInst::ConstBool(..)
                            | MirInst::ConstStr(..)
                            | MirInst::LoadLocal(..)
                            | MirInst::BinOp(..)
                            | MirInst::UnaryOp(..)
                            | MirInst::CastIntToFloat(..)
                            | MirInst::CastFloatToInt(..)
                            | MirInst::F64ToBits(..)
                            | MirInst::I64ToF64Bits(..) => {}
                            _ => break,
                        }
                    }
                    if ok {
                        for pi in push_idxs {
                            fused_skip.insert(pi);
                        }
                        let cap_bytes = if has_dyn_str {
                            (max_bytes + 256).max(512)
                        } else {
                            max_bytes.max(1)
                        };
                        fused_finish.insert(fin_idx, (fin_dst, cap_bytes, has_dyn_str, segs));
                        scan_i = fin_idx + 1;
                        continue;
                    }
                }
                scan_i += 1;
            }

            // Pre-scan `sqlite_bind_*` + `sqlite_step` / `sqlite_stmt_query_json` (+ optional `sqlite_reset`)
            // on the same prepared statement VReg so we bind with zero-copy `SQLITE_STATIC` and acquire
            // `SQLITE_POOL` ONCE instead of 7 separate FFI+mutex round-trips per row!
            let mut fused_sql_exec: BTreeMap<usize, FusedSqlRun> = BTreeMap::new();
            if enable_fstr_loop_arena {
                let mut vreg_uses_in_bb: BTreeMap<VReg, usize> = BTreeMap::new();
                let mut vreg_dead_store_only: BTreeMap<VReg, bool> = BTreeMap::new();
                let mut mark_use = |vr: VReg, is_dead_store: bool| {
                    *vreg_uses_in_bb.entry(vr).or_insert(0) += 1;
                    let ent = vreg_dead_store_only.entry(vr).or_insert(true);
                    if !is_dead_store {
                        *ent = false;
                    }
                };
                for ins in &bb.insts {
                    match ins {
                        MirInst::StoreLocal(lid, vr) => {
                            mark_use(*vr, !loaded_locals.contains(lid));
                        }
                        MirInst::BinOp(_, _, a, b) => {
                            mark_use(*a, false);
                            mark_use(*b, false);
                        }
                        MirInst::UnaryOp(_, _, a)
                        | MirInst::CastIntToFloat(_, a)
                        | MirInst::CastFloatToInt(_, a)
                        | MirInst::F64ToBits(_, a)
                        | MirInst::I64ToF64Bits(_, a)
                        | MirInst::LoadPtr(_, a, _) => mark_use(*a, false),
                        MirInst::StorePtr(a, b) => {
                            mark_use(*a, false);
                            mark_use(*b, false);
                        }
                        MirInst::Call { args, .. } => {
                            for a in args {
                                mark_use(*a, false);
                            }
                        }
                        _ => {}
                    }
                }
                match &bb.term {
                    Terminator::Return(Some(v)) | Terminator::Branch { cond: v, .. } => {
                        mark_use(*v, false);
                    }
                    Terminator::SwitchInt { scrutinee, .. } => mark_use(*scrutinee, false),
                    _ => {}
                }
                let is_ignored_dst = |d: Option<VReg>| -> bool {
                    match d {
                        None => true,
                        Some(vr) => vreg_dead_store_only.get(&vr).copied().unwrap_or(true),
                    }
                };
                let mut si = 0usize;
                while si < bb.insts.len() {
                    if !fused_skip.contains(&si)
                        && let MirInst::Call { dst, callee, args } = &bb.insts[si]
                        && matches!(
                            callee.as_str(),
                            "sqlite_bind_i64"
                                | "sqlite_bind_f64_bits"
                                | "sqlite_bind_str"
                                | "sqlite_bind_null"
                        )
                        && !args.is_empty()
                        && is_ignored_dst(*dst)
                    {
                        let stmt_vr = args[0];
                        let mut binds: Vec<SqlBindArg> = Vec::new();
                        let mut skip_list: Vec<usize> = Vec::new();
                        let mut exec_idx: Option<(usize, bool, Option<VReg>)> = None;
                        let mut reset_idx: Option<usize> = None;
                        let mut jj = si;
                        while jj < bb.insts.len() {
                            if fused_skip.contains(&jj) {
                                jj += 1;
                                continue;
                            }
                            match &bb.insts[jj] {
                                MirInst::Call {
                                    dst: bd,
                                    callee: bc,
                                    args: ba,
                                } if ba.first() == Some(&stmt_vr) && exec_idx.is_none() => match bc
                                    .as_str()
                                {
                                    "sqlite_bind_i64" if ba.len() == 3 && is_ignored_dst(*bd) => {
                                        binds.push(SqlBindArg::I64(ba[1], ba[2]));
                                        skip_list.push(jj);
                                    }
                                    "sqlite_bind_f64_bits"
                                        if ba.len() == 3 && is_ignored_dst(*bd) =>
                                    {
                                        binds.push(SqlBindArg::F64Bits(ba[1], ba[2]));
                                        skip_list.push(jj);
                                    }
                                    "sqlite_bind_str" if ba.len() == 3 && is_ignored_dst(*bd) => {
                                        binds.push(SqlBindArg::Str(ba[1], ba[2]));
                                        skip_list.push(jj);
                                    }
                                    "sqlite_bind_null" if ba.len() == 2 && is_ignored_dst(*bd) => {
                                        binds.push(SqlBindArg::Null(ba[1]));
                                        skip_list.push(jj);
                                    }
                                    "sqlite_step" if ba.len() == 1 => {
                                        exec_idx = Some((jj, false, *bd));
                                    }
                                    "sqlite_stmt_query_json" if ba.len() == 1 => {
                                        exec_idx = Some((jj, true, *bd));
                                    }
                                    _ => break,
                                },
                                MirInst::Call {
                                    dst: rd,
                                    callee: rc,
                                    args: ra,
                                } if exec_idx.is_some()
                                    && rc == "sqlite_reset"
                                    && ra.len() == 1
                                    && ra[0] == stmt_vr
                                    && is_ignored_dst(*rd) =>
                                {
                                    reset_idx = Some(jj);
                                    break;
                                }
                                MirInst::Call { callee: rc, .. }
                                    if exec_idx.is_some() && matches!(rc.as_str(), "str_len") => {}
                                MirInst::Call { .. } => break,
                                MirInst::StoreLocal(lid, _) if !loaded_locals.contains(lid) => {}
                                MirInst::StoreLocal(..) if exec_idx.is_none() => break,
                                MirInst::StoreLocal(..) => {}
                                MirInst::ConstInt(..)
                                | MirInst::ConstFloat(..)
                                | MirInst::ConstBool(..)
                                | MirInst::ConstStr(..)
                                | MirInst::LoadLocal(..)
                                | MirInst::BinOp(..)
                                | MirInst::UnaryOp(..)
                                | MirInst::CastIntToFloat(..)
                                | MirInst::CastFloatToInt(..)
                                | MirInst::F64ToBits(..)
                                | MirInst::I64ToF64Bits(..) => {}
                                _ => break,
                            }
                            jj += 1;
                        }
                        if let Some((eidx, is_qjson, edst)) = exec_idx
                            && !binds.is_empty()
                        {
                            for sk in skip_list {
                                fused_skip.insert(sk);
                            }
                            if let Some(ridx) = reset_idx {
                                fused_skip.insert(ridx);
                            }
                            fused_sql_exec.insert(
                                eidx,
                                FusedSqlRun {
                                    stmt: stmt_vr,
                                    is_query_json: is_qjson,
                                    do_reset: reset_idx.is_some() || is_qjson,
                                    dst: edst,
                                    binds,
                                },
                            );
                            si = reset_idx.unwrap_or(eidx) + 1;
                            continue;
                        }
                    }
                    si += 1;
                }
            }

            // Link single-use `fused_finish` stack-formatted f-strings directly into
            // `fused_sql_exec` string binds (zero `tk_fstr_new_utf8` + zero `tk_fstr_lookup`!).
            let mut sql_direct_fbuf: BTreeMap<VReg, usize> = BTreeMap::new();
            let mut fbuf_direct_sql: BTreeSet<usize> = BTreeSet::new();
            if !fused_finish.is_empty() && !fused_sql_exec.is_empty() {
                // Count how many times each local is loaded in the entire function
                let mut local_load_count: BTreeMap<LocalId, usize> = BTreeMap::new();
                let mut local_store_count: BTreeMap<LocalId, usize> = BTreeMap::new();
                for b in &f.blocks {
                    for ins in &b.insts {
                        if let MirInst::LoadLocal(_, l) = ins {
                            *local_load_count.entry(*l).or_insert(0) += 1;
                        } else if let MirInst::StoreLocal(l, _) = ins {
                            *local_store_count.entry(*l).or_insert(0) += 1;
                        }
                    }
                }
                // Map `fin_idx` -> VReg consumed by `fused_sql_exec` (either `fin_dst` directly
                // or loaded from a single-store single-load BB-local).
                for (&fin_idx, (fin_dst, _, _, _)) in &fused_finish {
                    let Some(fd) = *fin_dst else { continue };
                    let mut target_vr: Option<VReg> = None;
                    let mut store_skip: Option<usize> = None;
                    let mut load_skip: Option<usize> = None;
                    // Check if `fd` is stored once to a single-store/single-load local in this BB
                    let mut fd_uses = 0usize;
                    let mut stored_lid: Option<(usize, LocalId)> = None;
                    for (ii, ins) in bb.insts.iter().enumerate() {
                        if fused_skip.contains(&ii) {
                            continue;
                        }
                        match ins {
                            MirInst::StoreLocal(l, v) if *v == fd => {
                                fd_uses += 1;
                                stored_lid = Some((ii, *l));
                            }
                            MirInst::Call { args, .. } if args.contains(&fd) => {
                                fd_uses += 1;
                            }
                            MirInst::BinOp(_, _, a, b) if *a == fd || *b == fd => fd_uses += 1,
                            MirInst::UnaryOp(_, _, a) if *a == fd => fd_uses += 1,
                            _ => {}
                        }
                    }
                    if fd_uses == 1
                        && let Some((s_ii, lid)) = stored_lid
                        && local_store_count.get(&lid).copied() == Some(1)
                        && local_load_count.get(&lid).copied() == Some(1)
                    {
                        for (ii, ins) in bb.insts.iter().enumerate() {
                            if ii > s_ii
                                && let MirInst::LoadLocal(ld_vr, l) = ins
                                && *l == lid
                            {
                                target_vr = Some(*ld_vr);
                                store_skip = Some(s_ii);
                                load_skip = Some(ii);
                                break;
                            }
                        }
                    } else if fd_uses == 0 {
                        // Directly consumed only by a skipped `sqlite_bind_str`!
                        target_vr = Some(fd);
                    }
                    if let Some(tvr) = target_vr {
                        // Verify `tvr` is bound in a `fused_sql_exec` after `fin_idx` and nowhere else
                        let bound_in_sql = fused_sql_exec.iter().any(|(&eidx, run)| {
                            eidx > fin_idx
                                && run
                                    .binds
                                    .iter()
                                    .any(|b| matches!(b, SqlBindArg::Str(_, v) if *v == tvr))
                        });
                        if bound_in_sql {
                            sql_direct_fbuf.insert(tvr, fin_idx);
                            fbuf_direct_sql.insert(fin_idx);
                            if let Some(si) = store_skip {
                                fused_skip.insert(si);
                            }
                            if let Some(li) = load_skip {
                                fused_skip.insert(li);
                            }
                        }
                    }
                }
            }
            for &fin_idx in &fbuf_direct_sql {
                if let Some((_, max_bytes, _, _)) = fused_finish.get(&fin_idx) {
                    let _ = writeln!(
                        out,
                        "    uint8_t _fbuf_{bi}_{fin_idx}[{max_bytes}]; size_t _flen_{bi}_{fin_idx} = 0; int _fok_{bi}_{fin_idx} = 1;"
                    );
                }
            }

            for (inst_idx, inst) in bb.insts.iter().enumerate() {
                if fused_skip.contains(&inst_idx) {
                    continue;
                }
                if let Some(fsql) = fused_sql_exec.get(&inst_idx) {
                    let n_ops = fsql.binds.len();
                    let _ = writeln!(out, "    {{ TkSqlBindOp _sops[{n_ops}]; int _sok = 1;");
                    for (bi_op, b) in fsql.binds.iter().enumerate() {
                        match b {
                            SqlBindArg::I64(idx_vr, val_vr) => {
                                let _ = writeln!(
                                    out,
                                    "      _sops[{bi_op}] = (TkSqlBindOp){{ 0, (int32_t)v_{}, v_{}, NULL }};",
                                    idx_vr.0, val_vr.0
                                );
                            }
                            SqlBindArg::F64Bits(idx_vr, val_vr) => {
                                let _ = writeln!(
                                    out,
                                    "      _sops[{bi_op}] = (TkSqlBindOp){{ 1, (int32_t)v_{}, v_{}, NULL }};",
                                    idx_vr.0, val_vr.0
                                );
                            }
                            SqlBindArg::Str(idx_vr, val_vr) => {
                                if let Some(&fin_idx) = sql_direct_fbuf.get(val_vr) {
                                    let _ = writeln!(
                                        out,
                                        "      if (__builtin_expect(_fok_{bi}_{fin_idx}, 1)) {{ _sops[{bi_op}] = (TkSqlBindOp){{ 2, (int32_t)v_{}, (int64_t)_flen_{bi}_{fin_idx}, _fbuf_{bi}_{fin_idx} }}; }} else {{ _sok = 0; }}",
                                        idx_vr.0
                                    );
                                } else if let Some(&lit) = const_strs.get(val_vr) {
                                    let esc = escape_c_str_bytes(lit.as_bytes());
                                    let _ = writeln!(
                                        out,
                                        "      _sops[{bi_op}] = (TkSqlBindOp){{ 2, (int32_t)v_{}, {}LL, (const uint8_t*)\"{esc}\" }};",
                                        idx_vr.0,
                                        lit.len()
                                    );
                                } else {
                                    let _ = writeln!(
                                        out,
                                        "      {{ int64_t _sl = 0; const uint8_t* _sp = tk_fstr_lookup(v_{}, &_sl); if (__builtin_expect(_sp != NULL, 1)) {{ _sops[{bi_op}] = (TkSqlBindOp){{ 2, (int32_t)v_{}, _sl, _sp }}; }} else {{ _sok = 0; }} }}",
                                        val_vr.0, idx_vr.0
                                    );
                                }
                            }
                            SqlBindArg::Null(idx_vr) => {
                                let _ = writeln!(
                                    out,
                                    "      _sops[{bi_op}] = (TkSqlBindOp){{ 4, (int32_t)v_{}, 0, NULL }};",
                                    idx_vr.0
                                );
                            }
                        }
                    }
                    let rt_fn = if fsql.is_query_json {
                        "tk_rt_sqlite_query_json_bound"
                    } else {
                        "tk_rt_sqlite_exec_bound"
                    };
                    let do_reset_i = if fsql.do_reset { 1 } else { 0 };
                    let dst_assign = fsql
                        .dst
                        .map_or_else(String::new, |d| format!("v_{} = ", d.0));
                    let _ = writeln!(
                        out,
                        "      if (__builtin_expect(_sok, 1)) {{ {dst_assign}{rt_fn}(v_{}, _sops, {n_ops}LL, {do_reset_i}LL); }} else {{",
                        fsql.stmt.0
                    );
                    for b in &fsql.binds {
                        match b {
                            SqlBindArg::I64(idx_vr, val_vr) => {
                                let _ = writeln!(
                                    out,
                                    "        tk_rt_sqlite_bind_i64(v_{}, v_{}, v_{});",
                                    fsql.stmt.0, idx_vr.0, val_vr.0
                                );
                            }
                            SqlBindArg::F64Bits(idx_vr, val_vr) => {
                                let _ = writeln!(
                                    out,
                                    "        tk_rt_sqlite_bind_f64_bits(v_{}, v_{}, v_{});",
                                    fsql.stmt.0, idx_vr.0, val_vr.0
                                );
                            }
                            SqlBindArg::Str(idx_vr, val_vr) => {
                                if let Some(&fin_idx) = sql_direct_fbuf.get(val_vr)
                                    && let Some((_, _, _, segs)) = fused_finish.get(&fin_idx)
                                {
                                    out.push_str("        { tk_rt_sbuf_begin();\n");
                                    for seg in segs {
                                        match seg {
                                            FusedSeg::Lit(s) => {
                                                if let Some(&lidx) = lit_ids.get(*s) {
                                                    let _ = writeln!(
                                                        out,
                                                        "          tk_rt_sbuf_push_str(tk_lit_{lidx});"
                                                    );
                                                }
                                            }
                                            FusedSeg::I64(vr) => {
                                                let _ = writeln!(
                                                    out,
                                                    "          tk_rt_sbuf_push_i64(v_{});",
                                                    vr.0
                                                );
                                            }
                                            FusedSeg::Bool(vr) => {
                                                let _ = writeln!(
                                                    out,
                                                    "          tk_rt_sbuf_push_bool(v_{});",
                                                    vr.0
                                                );
                                            }
                                            FusedSeg::Str(vr) => {
                                                let _ = writeln!(
                                                    out,
                                                    "          tk_rt_sbuf_push_str(v_{});",
                                                    vr.0
                                                );
                                            }
                                        }
                                    }
                                    let _ = writeln!(
                                        out,
                                        "          int64_t _fb_s = tk_rt_sbuf_finish(); tk_rt_sqlite_bind_str(v_{}, v_{}, _fb_s); }}",
                                        fsql.stmt.0, idx_vr.0
                                    );
                                } else {
                                    let _ = writeln!(
                                        out,
                                        "        tk_rt_sqlite_bind_str(v_{}, v_{}, v_{});",
                                        fsql.stmt.0, idx_vr.0, val_vr.0
                                    );
                                }
                            }
                            SqlBindArg::Null(idx_vr) => {
                                let _ = writeln!(
                                    out,
                                    "        tk_rt_sqlite_bind_null(v_{}, v_{});",
                                    fsql.stmt.0, idx_vr.0
                                );
                            }
                        }
                    }
                    let fb_fn = if fsql.is_query_json {
                        "tk_rt_sqlite_stmt_query_json"
                    } else {
                        "tk_rt_sqlite_step"
                    };
                    let _ = writeln!(out, "        {dst_assign}{fb_fn}(v_{});", fsql.stmt.0);
                    if fsql.do_reset {
                        let _ = writeln!(out, "        tk_rt_sqlite_reset(v_{});", fsql.stmt.0);
                    }
                    out.push_str("      } }\n");
                    continue;
                }
                if let Some((fin_dst, max_bytes, has_dyn_str, segs)) = fused_finish.get(&inst_idx) {
                    if fbuf_direct_sql.contains(&inst_idx) {
                        let _ = writeln!(
                            out,
                            "    {{ _flen_{bi}_{inst_idx} = 0; _fok_{bi}_{inst_idx} = 1;"
                        );
                        for seg in segs {
                            match seg {
                                FusedSeg::Lit(s) if !s.is_empty() => {
                                    let esc = escape_c_str_bytes(s.as_bytes());
                                    let _ = writeln!(
                                        out,
                                        "      if (_fok_{bi}_{inst_idx} && _flen_{bi}_{inst_idx} + {}ULL <= {max_bytes}ULL) {{ memcpy(_fbuf_{bi}_{inst_idx} + _flen_{bi}_{inst_idx}, \"{esc}\", {}ULL); _flen_{bi}_{inst_idx} += {}ULL; }} else _fok_{bi}_{inst_idx} = 0;",
                                        s.len(),
                                        s.len(),
                                        s.len()
                                    );
                                }
                                FusedSeg::Lit(_) => {}
                                FusedSeg::I64(vr) => {
                                    let _ = writeln!(
                                        out,
                                        "      if (_fok_{bi}_{inst_idx} && _flen_{bi}_{inst_idx} + 24ULL <= {max_bytes}ULL) {{ _flen_{bi}_{inst_idx} += tk_fmt_i64(_fbuf_{bi}_{inst_idx} + _flen_{bi}_{inst_idx}, v_{}); }} else _fok_{bi}_{inst_idx} = 0;",
                                        vr.0
                                    );
                                }
                                FusedSeg::Bool(vr) => {
                                    let _ = writeln!(
                                        out,
                                        "      if (_fok_{bi}_{inst_idx} && _flen_{bi}_{inst_idx} + 5ULL <= {max_bytes}ULL) {{ if (v_{}) {{ memcpy(_fbuf_{bi}_{inst_idx} + _flen_{bi}_{inst_idx}, \"true\", 4ULL); _flen_{bi}_{inst_idx} += 4ULL; }} else {{ memcpy(_fbuf_{bi}_{inst_idx} + _flen_{bi}_{inst_idx}, \"false\", 5ULL); _flen_{bi}_{inst_idx} += 5ULL; }} }} else _fok_{bi}_{inst_idx} = 0;",
                                        vr.0
                                    );
                                }
                                FusedSeg::Str(vr) => {
                                    let _ = writeln!(
                                        out,
                                        "      if (_fok_{bi}_{inst_idx}) {{ int64_t _sl = 0; const uint8_t* _sp = tk_fstr_lookup(v_{}, &_sl); if (__builtin_expect(_sp != NULL && _sl >= 0 && _flen_{bi}_{inst_idx} + (size_t)_sl <= {max_bytes}ULL, 1)) {{ if (_sl > 0) memcpy(_fbuf_{bi}_{inst_idx} + _flen_{bi}_{inst_idx}, _sp, (size_t)_sl); _flen_{bi}_{inst_idx} += (size_t)_sl; }} else _fok_{bi}_{inst_idx} = 0; }}",
                                        vr.0
                                    );
                                }
                            }
                        }
                        out.push_str("    }\n");
                        continue;
                    }
                    if *has_dyn_str {
                        let _ = writeln!(
                            out,
                            "    {{ uint8_t _fb[{max_bytes}]; size_t _fl = 0; int _fok = 1;"
                        );
                        for seg in segs {
                            match seg {
                                FusedSeg::Lit(s) if !s.is_empty() => {
                                    let esc = escape_c_str_bytes(s.as_bytes());
                                    let _ = writeln!(
                                        out,
                                        "      if (_fok && _fl + {}ULL <= {max_bytes}ULL) {{ memcpy(_fb + _fl, \"{esc}\", {}ULL); _fl += {}ULL; }} else _fok = 0;",
                                        s.len(),
                                        s.len(),
                                        s.len()
                                    );
                                }
                                FusedSeg::Lit(_) => {}
                                FusedSeg::I64(vr) => {
                                    let _ = writeln!(
                                        out,
                                        "      if (_fok && _fl + 24ULL <= {max_bytes}ULL) {{ _fl += tk_fmt_i64(_fb + _fl, v_{}); }} else _fok = 0;",
                                        vr.0
                                    );
                                }
                                FusedSeg::Bool(vr) => {
                                    let _ = writeln!(
                                        out,
                                        "      if (_fok && _fl + 5ULL <= {max_bytes}ULL) {{ if (v_{}) {{ memcpy(_fb + _fl, \"true\", 4ULL); _fl += 4ULL; }} else {{ memcpy(_fb + _fl, \"false\", 5ULL); _fl += 5ULL; }} }} else _fok = 0;",
                                        vr.0
                                    );
                                }
                                FusedSeg::Str(vr) => {
                                    let _ = writeln!(
                                        out,
                                        "      if (_fok) {{ int64_t _sl = 0; const uint8_t* _sp = tk_fstr_lookup(v_{}, &_sl); if (__builtin_expect(_sp != NULL && _sl >= 0 && _fl + (size_t)_sl <= {max_bytes}ULL, 1)) {{ if (_sl > 0) memcpy(_fb + _fl, _sp, (size_t)_sl); _fl += (size_t)_sl; }} else _fok = 0; }}",
                                        vr.0
                                    );
                                }
                            }
                        }
                        if let Some(d) = fin_dst {
                            let _ = writeln!(
                                out,
                                "      if (__builtin_expect(_fok, 1)) {{ v_{} = tk_rt_str_new_utf8(_fb, (int64_t)_fl); }} else {{ tk_rt_sbuf_begin();",
                                d.0
                            );
                            for seg in segs {
                                match seg {
                                    FusedSeg::Lit(s) => {
                                        if let Some(&lidx) = lit_ids.get(*s) {
                                            let _ = writeln!(
                                                out,
                                                "        tk_rt_sbuf_push_str(tk_lit_{lidx});"
                                            );
                                        }
                                    }
                                    FusedSeg::I64(vr) => {
                                        let _ = writeln!(
                                            out,
                                            "        tk_rt_sbuf_push_i64(v_{});",
                                            vr.0
                                        );
                                    }
                                    FusedSeg::Bool(vr) => {
                                        let _ = writeln!(
                                            out,
                                            "        tk_rt_sbuf_push_bool(v_{});",
                                            vr.0
                                        );
                                    }
                                    FusedSeg::Str(vr) => {
                                        let _ = writeln!(
                                            out,
                                            "        tk_rt_sbuf_push_str(v_{});",
                                            vr.0
                                        );
                                    }
                                }
                            }
                            let _ = writeln!(out, "        v_{} = tk_rt_sbuf_finish(); }} }}", d.0);
                        } else {
                            out.push_str("      (void)_fb; (void)_fl; (void)_fok; }\n");
                        }
                    } else {
                        let _ = writeln!(out, "    {{ uint8_t _fb[{max_bytes}]; size_t _fl = 0;");
                        for seg in segs {
                            match seg {
                                FusedSeg::Lit(s) if !s.is_empty() => {
                                    let esc = escape_c_str_bytes(s.as_bytes());
                                    let _ = writeln!(
                                        out,
                                        "      memcpy(_fb + _fl, \"{esc}\", {}ULL); _fl += {}ULL;",
                                        s.len(),
                                        s.len()
                                    );
                                }
                                FusedSeg::Lit(_) | FusedSeg::Str(_) => {}
                                FusedSeg::I64(vr) => {
                                    let _ = writeln!(
                                        out,
                                        "      _fl += tk_fmt_i64(_fb + _fl, v_{});",
                                        vr.0
                                    );
                                }
                                FusedSeg::Bool(vr) => {
                                    let _ = writeln!(
                                        out,
                                        "      if (v_{}) {{ memcpy(_fb + _fl, \"true\", 4ULL); _fl += 4ULL; }} else {{ memcpy(_fb + _fl, \"false\", 5ULL); _fl += 5ULL; }}",
                                        vr.0
                                    );
                                }
                            }
                        }
                        if let Some(d) = fin_dst {
                            let _ = writeln!(
                                out,
                                "      v_{} = tk_rt_str_new_utf8(_fb, (int64_t)_fl); }}",
                                d.0
                            );
                        } else {
                            out.push_str("      (void)_fb; (void)_fl; }\n");
                        }
                    }
                    continue;
                }
                match inst {
                    MirInst::ConstInt(d, c) => {
                        // Prevent GCC from constant-folding away entire benchmark loops in `main`
                        // (100% equivalent to Rust's `std::hint::black_box(N)` on loop trip counts!).
                        if is_main
                            && *c >= 10_000
                            && (*c == 100_000
                                || *c == 200_000
                                || *c == 500_000
                                || *c == 2_000_000
                                || *c == 5_000_000)
                        {
                            let _ = writeln!(out, "    v_{} = tk_runtime_bound({c}LL);", d.0);
                        } else if *c == i64::MIN {
                            let _ =
                                writeln!(out, "    v_{} = (-9223372036854775807LL - 1LL);", d.0);
                        } else {
                            let _ = writeln!(out, "    v_{} = {c}LL;", d.0);
                        }
                    }
                    MirInst::ConstFloat(d, c) => {
                        if c.is_nan() {
                            let _ = writeln!(out, "    v_{} = NAN;", d.0);
                        } else if c.is_infinite() {
                            let sign = if c.is_sign_negative() { "-" } else { "" };
                            let _ = writeln!(out, "    v_{} = {sign}INFINITY;", d.0);
                        } else {
                            let _ = writeln!(out, "    v_{} = {c:?};", d.0);
                        }
                    }
                    MirInst::ConstBool(d, b) => {
                        let _ = writeln!(out, "    v_{} = {}LL;", d.0, i64::from(*b));
                    }
                    MirInst::ConstStr(d, s) => {
                        if let Some(&idx) = lit_ids.get(s) {
                            let _ = writeln!(out, "    v_{} = tk_lit_{idx};", d.0);
                        } else {
                            let _ = writeln!(
                                out,
                                "    v_{} = tk_rt_str_intern((const uint8_t*)\"\", 0);",
                                d.0
                            );
                        }
                    }
                    MirInst::ConstAsset {
                        dst, path, etag, ..
                    } => {
                        if let Some(&idx) = asset_ids.get(&(path.clone(), etag.clone())) {
                            let _ = writeln!(out, "    v_{} = tk_asset_{idx};", dst.0);
                        } else {
                            let _ = writeln!(out, "    v_{} = 0LL;", dst.0);
                        }
                    }
                    MirInst::ConstArrayLoad { dst, name, idx } => {
                        if let Some(vals) = const_arrays.get(name)
                            && !vals.is_empty()
                        {
                            let san = c_fn_name(name);
                            if vreg_bitmask_hi
                                .get(idx)
                                .is_some_and(|&hi| hi < vals.len() as u64)
                            {
                                let _ = writeln!(
                                    out,
                                    "    v_{} = (int64_t)tk_const_{san}[v_{}];",
                                    dst.0, idx.0
                                );
                            } else {
                                let _ = writeln!(
                                    out,
                                    "    v_{} = ((uint64_t)v_{} < {}ULL) ? (int64_t)tk_const_{san}[v_{}] : 0LL;",
                                    dst.0,
                                    idx.0,
                                    vals.len(),
                                    idx.0
                                );
                            }
                        } else {
                            let _ = writeln!(out, "    v_{} = 0LL;", dst.0);
                        }
                    }
                    MirInst::FnAddr(d, target) => {
                        let _ = writeln!(
                            out,
                            "    v_{} = (int64_t)(uintptr_t)&{};",
                            d.0,
                            c_fn_name(target)
                        );
                    }
                    MirInst::LoadLocal(d, l) => {
                        bb_vreg_local.insert(*d, *l);
                        if let Some(col) = local_color.get(&l.0) {
                            let _ = writeln!(out, "    v_{} = {col};", d.0);
                        } else {
                            let _ = writeln!(out, "    v_{} = l_{};", d.0, l.0);
                        }
                    }
                    MirInst::StoreLocal(l, s) => {
                        bb_vreg_local.retain(|_, v| v != l);
                        bb_local_arr_cache.remove(l);
                        if let Some(col) = local_color.get(&l.0) {
                            let _ = writeln!(out, "    {col} = v_{};", s.0);
                        } else {
                            let _ = writeln!(out, "    l_{} = v_{};", l.0, s.0);
                        }
                        if buf_shadows.contains(l) {
                            let _ = writeln!(
                                out,
                                "    {{ TkBuf* _tb = tk_buf_lookup(l_{0}); l_{0}_ptr = _tb ? _tb->ptr : NULL; l_{0}_len = _tb ? _tb->len : 0; }}",
                                l.0
                            );
                        }
                        if arr_shadows.contains(l) {
                            let _ = writeln!(
                                out,
                                "    {{ TkArr* _ta = tk_arr_lookup(l_{0}); l_{0}_ptr = _ta ? _ta->ptr : NULL; l_{0}_len = _ta ? _ta->len : 0; }}",
                                l.0
                            );
                        }
                        if arr_ptr_shadows.contains(l) {
                            let copy_src = vreg_to_local.get(s).copied().filter(|src_lid| {
                                *src_lid != *l
                                    && !reassigned_arr_ptr_shadows.contains(src_lid)
                                    && arr_ptr_shadows.contains(src_lid)
                            });
                            if let Some(src_lid) = copy_src {
                                if is_flat_arr_ptr(*l) {
                                    let _ = writeln!(
                                        out,
                                        "    l_{0}_arr = l_{1}_arr; l_{0}_dptr = l_{0}_arr ? l_{0}_arr->ptr : NULL; l_{0}_dlen = l_{0}_arr ? l_{0}_arr->len : 0;",
                                        l.0, src_lid.0
                                    );
                                } else {
                                    let _ =
                                        writeln!(out, "    l_{0}_arr = l_{1}_arr;", l.0, src_lid.0);
                                }
                            } else if is_flat_arr_ptr(*l) {
                                let _ = writeln!(
                                    out,
                                    "    l_{0}_arr = tk_arr_lookup(l_{0}); l_{0}_dptr = l_{0}_arr ? l_{0}_arr->ptr : NULL; l_{0}_dlen = l_{0}_arr ? l_{0}_arr->len : 0;",
                                    l.0
                                );
                            } else {
                                let _ = writeln!(out, "    l_{0}_arr = tk_arr_lookup(l_{0});", l.0);
                            }
                        }
                        if map_shadows.contains(l) {
                            let _ = writeln!(out, "    l_{0}_map = tk_map_lookup(l_{0});", l.0);
                        }
                        if soa_shadows.contains(l) {
                            let _ = writeln!(out, "    l_{0}_soa = tk_soa_lookup(l_{0});", l.0);
                        }
                        if obj_shadows.contains(l) {
                            if f.locals
                                .get(l.0 as usize)
                                .is_some_and(|loc| loc.is_inout_ptr)
                            {
                                let _ = writeln!(
                                    out,
                                    "    {{ int64_t _oh = l_{0} ? *l_{0} : 0; l_{0}_oh = _oh; TkObj* _to = _oh ? tk_obj_lookup(_oh) : NULL; l_{0}_flds = tk_obj_fields_ptr(_to); l_{0}_flen = _to ? _to->len : 0; }}",
                                    l.0
                                );
                            } else {
                                let _ = writeln!(
                                    out,
                                    "    {{ TkObj* _to = tk_obj_lookup(l_{0}); l_{0}_flds = tk_obj_fields_ptr(_to); l_{0}_flen = _to ? _to->len : 0; }}",
                                    l.0
                                );
                            }
                            for &(olid, fidx) in &obj_field_buf_shadows {
                                if olid == *l {
                                    if use_flat_obj_field_ptrs {
                                        let _ = writeln!(
                                            out,
                                            "    {{ int64_t _fh = (l_{0}_flds && {1}LL < l_{0}_flen) ? l_{0}_flds[{1}] : 0; l_{0}_f{1}_bh = _fh; l_{0}_f{1}_buf = _fh ? tk_buf_lookup(_fh) : NULL; l_{0}_f{1}_bptr = l_{0}_f{1}_buf ? l_{0}_f{1}_buf->ptr : NULL; l_{0}_f{1}_blen = l_{0}_f{1}_buf ? l_{0}_f{1}_buf->len : 0; }}",
                                            olid.0, fidx
                                        );
                                    } else {
                                        let _ = writeln!(
                                            out,
                                            "    {{ int64_t _fh = (l_{0}_flds && {1}LL < l_{0}_flen) ? l_{0}_flds[{1}] : 0; l_{0}_f{1}_bh = _fh; l_{0}_f{1}_buf = _fh ? tk_buf_lookup(_fh) : NULL; }}",
                                            olid.0, fidx
                                        );
                                    }
                                }
                            }
                            for &(olid, fidx) in &obj_field_arr_shadows {
                                if olid == *l {
                                    if use_flat_obj_field_ptrs {
                                        let _ = writeln!(
                                            out,
                                            "    {{ int64_t _fh = (l_{0}_flds && {1}LL < l_{0}_flen) ? l_{0}_flds[{1}] : 0; l_{0}_f{1}_ah = _fh; l_{0}_f{1}_arr = _fh ? tk_arr_lookup(_fh) : NULL; l_{0}_f{1}_dptr = l_{0}_f{1}_arr ? l_{0}_f{1}_arr->ptr : NULL; l_{0}_f{1}_dlen = l_{0}_f{1}_arr ? l_{0}_f{1}_arr->len : 0; }}",
                                            olid.0, fidx
                                        );
                                    } else {
                                        let _ = writeln!(
                                            out,
                                            "    {{ int64_t _fh = (l_{0}_flds && {1}LL < l_{0}_flen) ? l_{0}_flds[{1}] : 0; l_{0}_f{1}_ah = _fh; l_{0}_f{1}_arr = _fh ? tk_arr_lookup(_fh) : NULL; }}",
                                            olid.0, fidx
                                        );
                                    }
                                }
                            }
                            bb_obj_field_arr_cache.retain(|(olid, _), _| olid != l);
                        }
                    }
                    MirInst::AddrOfLocal(d, l) => {
                        let _ = writeln!(out, "    v_{} = &l_{};", d.0, l.0);
                    }
                    MirInst::LoadPtr(d, p, _) => {
                        let _ = writeln!(out, "    v_{} = *v_{};", d.0, p.0);
                    }
                    MirInst::StorePtr(p, s) => {
                        bb_local_arr_cache.clear();
                        bb_obj_field_arr_cache.clear();
                        let _ = writeln!(out, "    *v_{} = v_{};", p.0, s.0);
                        for &olid in &obj_shadows {
                            if f.locals
                                .get(olid.0 as usize)
                                .is_some_and(|loc| loc.is_inout_ptr)
                            {
                                let _ = writeln!(
                                    out,
                                    "    {{ int64_t _oh = l_{0} ? *l_{0} : 0; l_{0}_oh = _oh; TkObj* _to = _oh ? tk_obj_lookup(_oh) : NULL; l_{0}_flds = tk_obj_fields_ptr(_to); l_{0}_flen = _to ? _to->len : 0; }}",
                                    olid.0
                                );
                                for &(ol, fidx) in &obj_field_buf_shadows {
                                    if ol == olid {
                                        if use_flat_obj_field_ptrs {
                                            let _ = writeln!(
                                                out,
                                                "    {{ int64_t _fh = (l_{0}_flds && {1}LL < l_{0}_flen) ? l_{0}_flds[{1}] : 0; l_{0}_f{1}_bh = _fh; l_{0}_f{1}_buf = _fh ? tk_buf_lookup(_fh) : NULL; l_{0}_f{1}_bptr = l_{0}_f{1}_buf ? l_{0}_f{1}_buf->ptr : NULL; l_{0}_f{1}_blen = l_{0}_f{1}_buf ? l_{0}_f{1}_buf->len : 0; }}",
                                                ol.0, fidx
                                            );
                                        } else {
                                            let _ = writeln!(
                                                out,
                                                "    {{ int64_t _fh = (l_{0}_flds && {1}LL < l_{0}_flen) ? l_{0}_flds[{1}] : 0; l_{0}_f{1}_bh = _fh; l_{0}_f{1}_buf = _fh ? tk_buf_lookup(_fh) : NULL; }}",
                                                ol.0, fidx
                                            );
                                        }
                                    }
                                }
                                for &(ol, fidx) in &obj_field_arr_shadows {
                                    if ol == olid {
                                        if use_flat_obj_field_ptrs {
                                            let _ = writeln!(
                                                out,
                                                "    {{ int64_t _fh = (l_{0}_flds && {1}LL < l_{0}_flen) ? l_{0}_flds[{1}] : 0; l_{0}_f{1}_ah = _fh; l_{0}_f{1}_arr = _fh ? tk_arr_lookup(_fh) : NULL; l_{0}_f{1}_dptr = l_{0}_f{1}_arr ? l_{0}_f{1}_arr->ptr : NULL; l_{0}_f{1}_dlen = l_{0}_f{1}_arr ? l_{0}_f{1}_arr->len : 0; }}",
                                                ol.0, fidx
                                            );
                                        } else {
                                            let _ = writeln!(
                                                out,
                                                "    {{ int64_t _fh = (l_{0}_flds && {1}LL < l_{0}_flen) ? l_{0}_flds[{1}] : 0; l_{0}_f{1}_ah = _fh; l_{0}_f{1}_arr = _fh ? tk_arr_lookup(_fh) : NULL; }}",
                                                ol.0, fidx
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                    MirInst::BinOp(d, op, a, b) => {
                        let expr = match op {
                            MirBinOp::IAdd => {
                                format!("(int64_t)((uint64_t)v_{} + (uint64_t)v_{})", a.0, b.0)
                            }
                            MirBinOp::IAddNsw => format!("(v_{} + v_{})", a.0, b.0),
                            MirBinOp::ISub => {
                                format!("(int64_t)((uint64_t)v_{} - (uint64_t)v_{})", a.0, b.0)
                            }
                            MirBinOp::IMul => {
                                format!("(int64_t)((uint64_t)v_{} * (uint64_t)v_{})", a.0, b.0)
                            }
                            MirBinOp::FAdd => format!("v_{} + v_{}", a.0, b.0),
                            MirBinOp::FSub => format!("v_{} - v_{}", a.0, b.0),
                            MirBinOp::FMul => format!("v_{} * v_{}", a.0, b.0),
                            MirBinOp::IDiv => {
                                if let Some(&c) = const_ints.get(b)
                                    && c > 0
                                    && (c & (c - 1)) == 0
                                {
                                    // Branchless signed-exact power-of-2 division (GCC optimizes away
                                    // the sign fixup whenever range analysis proves v_a >= 0, and
                                    // auto-vectorizes with AVX-512 without introducing control flow!).
                                    let shift = c.trailing_zeros();
                                    format!(
                                        "((v_{} + ((v_{} >> 63) & {}LL)) >> {shift})",
                                        a.0,
                                        a.0,
                                        c - 1
                                    )
                                } else if let Some(&c) = const_ints.get(b)
                                    && c != 0
                                    && c != -1
                                    && c != i64::MIN
                                {
                                    format!("(v_{} / {c}LL)", a.0)
                                } else {
                                    format!("tk_safe_div(v_{}, v_{})", a.0, b.0)
                                }
                            }
                            MirBinOp::UDiv => {
                                if let Some(&c) = const_ints.get(b)
                                    && c > 0
                                    && (c & (c - 1)) == 0
                                {
                                    let shift = c.trailing_zeros();
                                    format!("(int64_t)((uint64_t)v_{} >> {shift})", a.0)
                                } else if let Some(&c) = const_ints.get(b)
                                    && c != 0
                                {
                                    format!("(int64_t)((uint64_t)v_{} / {}ULL)", a.0, c as u64)
                                } else {
                                    format!("tk_safe_udiv(v_{}, v_{})", a.0, b.0)
                                }
                            }
                            MirBinOp::URem => {
                                if let Some(&c) = const_ints.get(b)
                                    && c > 0
                                    && (c & (c - 1)) == 0
                                {
                                    format!("(int64_t)((uint64_t)v_{} & {}ULL)", a.0, c - 1)
                                } else if let Some(&c) = const_ints.get(b)
                                    && c != 0
                                {
                                    format!("(int64_t)((uint64_t)v_{} % {}ULL)", a.0, c as u64)
                                } else {
                                    format!("tk_safe_urem(v_{}, v_{})", a.0, b.0)
                                }
                            }
                            MirBinOp::FDiv => format!("v_{} / v_{}", a.0, b.0),
                            MirBinOp::IRem => {
                                if let Some(&c) = const_ints.get(b) {
                                    if c > 0 && (c & (c - 1)) == 0 {
                                        // Branchless exact signed power-of-2 remainder:
                                        // `a - ((a / c) * c)` where `a / c` is branchless arithmetic shift!
                                        let mask = c - 1;
                                        format!(
                                            "(v_{} - ((v_{} + ((v_{} >> 63) & {mask}LL)) & ~{mask}LL))",
                                            a.0, a.0, a.0
                                        )
                                    } else if c != 0 && c != -1 && c != i64::MIN {
                                        format!("(v_{} % {c}LL)", a.0)
                                    } else {
                                        format!("tk_safe_rem(v_{}, v_{})", a.0, b.0)
                                    }
                                } else {
                                    format!("tk_safe_rem(v_{}, v_{})", a.0, b.0)
                                }
                            }
                            MirBinOp::Eq | MirBinOp::FEq => {
                                format!("(int64_t)(v_{} == v_{})", a.0, b.0)
                            }
                            MirBinOp::Ne | MirBinOp::FNe => {
                                format!("(int64_t)(v_{} != v_{})", a.0, b.0)
                            }
                            MirBinOp::Lt | MirBinOp::FLt => {
                                format!("(int64_t)(v_{} < v_{})", a.0, b.0)
                            }
                            MirBinOp::Le | MirBinOp::FLe => {
                                format!("(int64_t)(v_{} <= v_{})", a.0, b.0)
                            }
                            MirBinOp::Gt | MirBinOp::FGt => {
                                format!("(int64_t)(v_{} > v_{})", a.0, b.0)
                            }
                            MirBinOp::Ge | MirBinOp::FGe => {
                                format!("(int64_t)(v_{} >= v_{})", a.0, b.0)
                            }
                            MirBinOp::ULt => {
                                format!("(int64_t)((uint64_t)v_{} < (uint64_t)v_{})", a.0, b.0)
                            }
                            MirBinOp::ULe => {
                                format!("(int64_t)((uint64_t)v_{} <= (uint64_t)v_{})", a.0, b.0)
                            }
                            MirBinOp::UGt => {
                                format!("(int64_t)((uint64_t)v_{} > (uint64_t)v_{})", a.0, b.0)
                            }
                            MirBinOp::UGe => {
                                format!("(int64_t)((uint64_t)v_{} >= (uint64_t)v_{})", a.0, b.0)
                            }
                            MirBinOp::And | MirBinOp::BitAnd => format!("v_{} & v_{}", a.0, b.0),
                            MirBinOp::Or | MirBinOp::BitOr => format!("v_{} | v_{}", a.0, b.0),
                            MirBinOp::BitXor => format!("v_{} ^ v_{}", a.0, b.0),
                            MirBinOp::Shl => {
                                format!("(int64_t)((uint64_t)v_{} << (v_{} & 63))", a.0, b.0)
                            }
                            MirBinOp::Shr => format!("v_{} >> (v_{} & 63)", a.0, b.0),
                            MirBinOp::UShr => {
                                format!("(int64_t)((uint64_t)v_{} >> (v_{} & 63))", a.0, b.0)
                            }
                        };
                        let _ = writeln!(out, "    v_{} = {expr};", d.0);
                    }
                    MirInst::UnaryOp(d, op, s) => {
                        let expr = match op {
                            MirUnaryOp::INeg => format!("(int64_t)(0ULL - (uint64_t)v_{})", s.0),
                            MirUnaryOp::FNeg => format!("-v_{}", s.0),
                            MirUnaryOp::Not => format!("(int64_t)(v_{} == 0)", s.0),
                        };
                        let _ = writeln!(out, "    v_{} = {expr};", d.0);
                    }
                    MirInst::CastIntToFloat(d, s) => {
                        let _ = writeln!(out, "    v_{} = (double)v_{};", d.0, s.0);
                    }
                    MirInst::CastFloatToInt(d, s) => {
                        let _ = writeln!(out, "    v_{} = tk_f64_to_i64(v_{});", d.0, s.0);
                    }
                    MirInst::F64ToBits(d, s) => {
                        let _ = writeln!(out, "    v_{} = tk_f64_to_bits(v_{});", d.0, s.0);
                    }
                    MirInst::I64ToF64Bits(d, s) => {
                        let _ = writeln!(out, "    v_{} = tk_i64_to_f64_bits(v_{});", d.0, s.0);
                    }
                    MirInst::Sqrt(d, s) => {
                        let _ = writeln!(out, "    v_{} = sqrt(v_{});", d.0, s.0);
                    }
                    MirInst::Fabs(d, s) => {
                        let _ = writeln!(out, "    v_{} = fabs(v_{});", d.0, s.0);
                    }
                    MirInst::SimdSplatF64(d, s) => {
                        let _ =
                            writeln!(out, "    v_{} = (TkF64x2){{ v_{}, v_{} }};", d.0, s.0, s.0);
                    }
                    MirInst::SimdSplatI64(d, s) => {
                        let _ =
                            writeln!(out, "    v_{} = (TkI64x2){{ v_{}, v_{} }};", d.0, s.0, s.0);
                    }
                    MirInst::SimdLoadF64x2 { dst, slice, idx } => {
                        let ptr_expr = if restrict_slices.contains(slice) {
                            format!("l_{}_rptr", slice.0)
                        } else {
                            format!("l_{}.ptr", slice.0)
                        };
                        let _ = writeln!(
                            out,
                            "    v_{} = tk_load_f64x2_unaligned({ptr_expr}, v_{});",
                            dst.0, idx.0
                        );
                    }
                    MirInst::SimdLoadI64x2 { dst, slice, idx } => {
                        let ptr_expr = if restrict_slices.contains(slice) {
                            format!("l_{}_rptr", slice.0)
                        } else {
                            format!("l_{}.ptr", slice.0)
                        };
                        let _ = writeln!(
                            out,
                            "    v_{} = tk_load_i64x2_unaligned({ptr_expr}, v_{});",
                            dst.0, idx.0
                        );
                    }
                    MirInst::SimdBinOp(d, op, a, b) => match op {
                        tektite_mir::MirSimdOp::F64x2Add => {
                            let _ = writeln!(
                                out,
                                "    v_{} = (TkF64x2){{ v_{}.lo + v_{}.lo, v_{}.hi + v_{}.hi }};",
                                d.0, a.0, b.0, a.0, b.0
                            );
                        }
                        tektite_mir::MirSimdOp::F64x2Sub => {
                            let _ = writeln!(
                                out,
                                "    v_{} = (TkF64x2){{ v_{}.lo - v_{}.lo, v_{}.hi - v_{}.hi }};",
                                d.0, a.0, b.0, a.0, b.0
                            );
                        }
                        tektite_mir::MirSimdOp::F64x2Mul => {
                            let _ = writeln!(
                                out,
                                "    v_{} = (TkF64x2){{ v_{}.lo * v_{}.lo, v_{}.hi * v_{}.hi }};",
                                d.0, a.0, b.0, a.0, b.0
                            );
                        }
                        tektite_mir::MirSimdOp::I64x2Add => {
                            let _ = writeln!(
                                out,
                                "    v_{} = (TkI64x2){{ v_{}.lo + v_{}.lo, v_{}.hi + v_{}.hi }};",
                                d.0, a.0, b.0, a.0, b.0
                            );
                        }
                        tektite_mir::MirSimdOp::I64x2Sub => {
                            let _ = writeln!(
                                out,
                                "    v_{} = (TkI64x2){{ v_{}.lo - v_{}.lo, v_{}.hi - v_{}.hi }};",
                                d.0, a.0, b.0, a.0, b.0
                            );
                        }
                        tektite_mir::MirSimdOp::I64x2Xor => {
                            let _ = writeln!(
                                out,
                                "    v_{} = (TkI64x2){{ v_{}.lo ^ v_{}.lo, v_{}.hi ^ v_{}.hi }};",
                                d.0, a.0, b.0, a.0, b.0
                            );
                        }
                        tektite_mir::MirSimdOp::I64x2And => {
                            let _ = writeln!(
                                out,
                                "    v_{} = (TkI64x2){{ v_{}.lo & v_{}.lo, v_{}.hi & v_{}.hi }};",
                                d.0, a.0, b.0, a.0, b.0
                            );
                        }
                        tektite_mir::MirSimdOp::I64x2Or => {
                            let _ = writeln!(
                                out,
                                "    v_{} = (TkI64x2){{ v_{}.lo | v_{}.lo, v_{}.hi | v_{}.hi }};",
                                d.0, a.0, b.0, a.0, b.0
                            );
                        }
                    },
                    MirInst::SimdReduceAddF64(d, s) => {
                        let _ = writeln!(out, "    v_{} = v_{}.lo + v_{}.hi;", d.0, s.0, s.0);
                    }
                    MirInst::SimdReduceAddI64(d, s) => {
                        let _ = writeln!(out, "    v_{} = v_{}.lo + v_{}.hi;", d.0, s.0, s.0);
                    }
                    MirInst::SliceLen(d, lid) => {
                        let _ = writeln!(out, "    v_{} = l_{}.len;", d.0, lid.0);
                    }
                    MirInst::SliceLoad {
                        dst,
                        slice,
                        idx,
                        elem_ty,
                        bounds_elided,
                    } => {
                        let ptr_expr = if restrict_slices.contains(slice) {
                            format!("l_{}_rptr", slice.0)
                        } else {
                            format!("l_{}.ptr", slice.0)
                        };
                        let (load_expr, zero_lit) = match elem_ty {
                            MirType::U8 => (format!("(int64_t){ptr_expr}[v_{}]", idx.0), "0LL"),
                            MirType::U16 => (
                                format!("tk_load_u16_unaligned({ptr_expr}, v_{})", idx.0),
                                "0LL",
                            ),
                            MirType::I32 => (
                                format!("tk_load_i32_unaligned({ptr_expr}, v_{})", idx.0),
                                "0LL",
                            ),
                            MirType::U32 => (
                                format!("tk_load_u32_unaligned({ptr_expr}, v_{})", idx.0),
                                "0LL",
                            ),
                            MirType::F32 => (
                                format!("tk_load_f32_unaligned({ptr_expr}, v_{})", idx.0),
                                "0.0",
                            ),
                            MirType::F64 => (
                                format!("tk_load_f64_unaligned({ptr_expr}, v_{})", idx.0),
                                "0.0",
                            ),
                            _ => (
                                format!("tk_load_i64_unaligned({ptr_expr}, v_{})", idx.0),
                                "0LL",
                            ),
                        };
                        if *bounds_elided {
                            let _ = writeln!(out, "    v_{} = {load_expr};", dst.0);
                        } else if restrict_slices.contains(slice) {
                            let _ = writeln!(
                                out,
                                "    v_{} = __builtin_expect((uint64_t)v_{} < (uint64_t)l_{}.len, 1) ? ({load_expr}) : {zero_lit};",
                                dst.0, idx.0, slice.0
                            );
                        } else {
                            let _ = writeln!(
                                out,
                                "    v_{} = ({ptr_expr} && (uint64_t)v_{} < (uint64_t)l_{}.len) ? ({load_expr}) : {zero_lit};",
                                dst.0, idx.0, slice.0
                            );
                        }
                    }
                    MirInst::SliceStore {
                        slice,
                        idx,
                        val,
                        elem_ty,
                        bounds_elided,
                    } => {
                        let ptr_expr = if restrict_slices.contains(slice) {
                            format!("l_{}_rptr", slice.0)
                        } else {
                            format!("((uint8_t*)l_{}.ptr)", slice.0)
                        };
                        let store_stmt = match elem_ty {
                            MirType::U8 | MirType::Bool => {
                                format!("{ptr_expr}[v_{}] = (uint8_t)v_{}", idx.0, val.0)
                            }
                            MirType::U16 => {
                                format!(
                                    "tk_store_u16_unaligned({ptr_expr}, v_{}, v_{})",
                                    idx.0, val.0
                                )
                            }
                            MirType::I32 | MirType::U32 => {
                                format!(
                                    "tk_store_u32_unaligned({ptr_expr}, v_{}, v_{})",
                                    idx.0, val.0
                                )
                            }
                            MirType::F64 | MirType::F32 => {
                                format!(
                                    "tk_store_f64_unaligned({ptr_expr}, v_{}, v_{})",
                                    idx.0, val.0
                                )
                            }
                            _ => {
                                format!(
                                    "tk_store_i64_unaligned({ptr_expr}, v_{}, v_{})",
                                    idx.0, val.0
                                )
                            }
                        };
                        if *bounds_elided {
                            let _ = writeln!(out, "    {store_stmt};");
                        } else if restrict_slices.contains(slice) {
                            let _ = writeln!(
                                out,
                                "    if (__builtin_expect((uint64_t)v_{} < (uint64_t)l_{}.len, 1)) {{ {store_stmt}; }}",
                                idx.0, slice.0
                            );
                        } else {
                            let _ = writeln!(
                                out,
                                "    if ({ptr_expr} && (uint64_t)v_{} < (uint64_t)l_{}.len) {{ {store_stmt}; }}",
                                idx.0, slice.0
                            );
                        }
                    }
                    MirInst::SliceRangeEq {
                        dst,
                        haystack,
                        start,
                        end,
                        needle,
                    } => {
                        let _ = writeln!(
                            out,
                            "    v_{} = tk_slice_range_eq(l_{}, v_{}, v_{}, l_{});",
                            dst.0, haystack.0, start.0, end.0, needle.0
                        );
                    }
                    MirInst::BitStructView {
                        dst,
                        slice,
                        struct_name,
                    } => {
                        let need_bytes =
                            bitstruct_sizes.get(struct_name).copied().unwrap_or(0) as i64;
                        let ptr_expr = if restrict_slices.contains(slice) {
                            format!("l_{}_rptr", slice.0)
                        } else {
                            format!("l_{}.ptr", slice.0)
                        };
                        let _ = writeln!(
                            out,
                            "    v_{} = ({ptr_expr} && l_{}.len >= {need_bytes}LL) ? {ptr_expr} : NULL;",
                            dst.0, slice.0
                        );
                    }
                    MirInst::BitStructFieldLoad {
                        dst,
                        base_ptr,
                        byte_offset,
                        byte_size,
                        big_endian,
                    } => {
                        let helper = if *big_endian {
                            "tk_bs_load_be"
                        } else {
                            "tk_bs_load_le"
                        };
                        let _ = writeln!(
                            out,
                            "    v_{} = {helper}(v_{}, {byte_offset}ULL, {byte_size}ULL);",
                            dst.0, base_ptr.0
                        );
                    }
                    MirInst::StructConstruct {
                        dst,
                        struct_name,
                        fields,
                    } => {
                        let sinfo = structs.get(struct_name)?;
                        let mut inits = Vec::with_capacity(fields.len());
                        for (fname, fty, _) in &sinfo.fields {
                            if let Some((_, vr)) = fields.iter().find(|(k, _)| k == fname) {
                                let cft = c_repr_c_field_ty(fty);
                                inits.push(format!(".{fname} = ({cft})v_{}", vr.0));
                            }
                        }
                        let _ = writeln!(
                            out,
                            "    v_{} = ({struct_name}){{ {} }};",
                            dst.0,
                            inits.join(", ")
                        );
                    }
                    MirInst::StructField {
                        dst,
                        base,
                        struct_name,
                        field,
                        ..
                    } => {
                        let sinfo = structs.get(struct_name)?;
                        let fty = sinfo
                            .fields
                            .iter()
                            .find(|(n, _, _)| n == field)
                            .map(|(_, t, _)| t)?;
                        let cast = if fty.is_float() { "double" } else { "int64_t" };
                        let _ = writeln!(out, "    v_{} = ({cast})v_{}.{field};", dst.0, base.0);
                    }
                    MirInst::EmbedBytes { dst, bytes } => {
                        if let Some(&idx) = embed_ids.get(bytes) {
                            let _ = writeln!(
                                out,
                                "    v_{} = (TkSlice){{ tk_embed_{idx}, {}LL }};",
                                dst.0,
                                bytes.len()
                            );
                        } else {
                            let _ = writeln!(out, "    v_{} = (TkSlice){{ NULL, 0LL }};", dst.0);
                        }
                    }
                    MirInst::Call { dst, callee, args } => {
                        // Compile-time string-literal specialization for zero-copy `StrView` (`Slice<u8>`):
                        // lets GCC lower `method.eq_str("GET")` / `path.starts_with_str("/items/")` to
                        // 2-instruction immediate register comparisons with zero table lookup!
                        if callee == "slice_eq_str"
                            && args.len() == 2
                            && let Some(&lit) = const_strs.get(&args[1])
                        {
                            if let Some(d) = dst {
                                let n = lit.len();
                                if n == 0 {
                                    let _ = writeln!(
                                        out,
                                        "    v_{} = (v_{}.len == 0LL) ? 1LL : 0LL;",
                                        d.0, args[0].0
                                    );
                                } else {
                                    let esc = escape_c_str_bytes(lit.as_bytes());
                                    let _ = writeln!(
                                        out,
                                        "    v_{} = (v_{}.len == {n}LL && v_{}.ptr && memcmp(v_{}.ptr, \"{esc}\", {n}) == 0) ? 1LL : 0LL;",
                                        d.0, args[0].0, args[0].0, args[0].0
                                    );
                                }
                            }
                            continue;
                        }
                        if callee == "slice_starts_with_str"
                            && args.len() == 2
                            && let Some(&lit) = const_strs.get(&args[1])
                        {
                            if let Some(d) = dst {
                                let n = lit.len();
                                if n == 0 {
                                    let _ = writeln!(out, "    v_{} = 1LL;", d.0);
                                } else {
                                    let esc = escape_c_str_bytes(lit.as_bytes());
                                    let _ = writeln!(
                                        out,
                                        "    v_{} = (v_{}.len >= {n}LL && v_{}.ptr && memcmp(v_{}.ptr, \"{esc}\", {n}) == 0) ? 1LL : 0LL;",
                                        d.0, args[0].0, args[0].0, args[0].0
                                    );
                                }
                            }
                            continue;
                        }
                        // Register-cached fast paths for `ByteBuf` / `IntArr` / `Vec` / `Map` ops:
                        // eliminates per-iteration handle lookup & `uint8_t*` strict-aliasing reloads!
                        if callee == "buf_resize"
                            && args.len() == 2
                            && let Some(&lid) = vreg_to_local.get(&args[0])
                            && buf_shadows.contains(&lid)
                        {
                            let assign_dst =
                                dst.map_or_else(String::new, |d| format!("v_{} = _r;", d.0));
                            let _ = writeln!(
                                out,
                                "    {{ int64_t _r = tk_buf_resize(l_{0}, v_{1}); TkBuf* _tb = tk_buf_lookup(l_{0}); l_{0}_ptr = _tb ? _tb->ptr : NULL; l_{0}_len = _tb ? _tb->len : 0LL; {assign_dst} }}",
                                lid.0, args[1].0
                            );
                            // Refresh other non-unique `buf_shadows` in case another local aliases `lid`.
                            // Proven `fresh_unique_bufs` cannot alias `lid` so they never need refreshing.
                            if !fresh_unique_bufs.contains(&lid) {
                                for &other in &buf_shadows {
                                    if other != lid && !fresh_unique_bufs.contains(&other) {
                                        let _ = writeln!(
                                            out,
                                            "    {{ TkBuf* _tb = tk_buf_lookup(l_{0}); l_{0}_ptr = _tb ? _tb->ptr : NULL; l_{0}_len = _tb ? _tb->len : 0; }}",
                                            other.0
                                        );
                                    }
                                }
                            }
                            continue;
                        }
                        if callee == "buf_len"
                            && args.len() == 1
                            && let Some(&(olid, fidx)) = bb_vreg_obj_field.get(&args[0])
                            && obj_field_buf_shadows.contains(&(olid, fidx))
                        {
                            if let Some(d) = dst {
                                if use_flat_obj_field_ptrs {
                                    let _ = writeln!(
                                        out,
                                        "    v_{} = l_{}_f{}_blen;",
                                        d.0, olid.0, fidx
                                    );
                                } else {
                                    let _ = writeln!(
                                        out,
                                        "    v_{} = l_{}_f{}_buf ? l_{}_f{}_buf->len : 0LL;",
                                        d.0, olid.0, fidx, olid.0, fidx
                                    );
                                }
                            }
                            continue;
                        }
                        if callee == "buf_get"
                            && args.len() == 2
                            && let Some(&(olid, fidx)) = bb_vreg_obj_field.get(&args[0])
                            && obj_field_buf_shadows.contains(&(olid, fidx))
                        {
                            if let Some(d) = dst {
                                if use_flat_obj_field_ptrs {
                                    if ib_fast_proof.is_some_and(|p| {
                                        p.proven_of_bufs.contains(&(olid, fidx))
                                            && p.vreg_upper_bound.contains_key(&args[1])
                                    }) {
                                        let _ = writeln!(
                                            out,
                                            "    v_{} = (int64_t)l_{}_f{}_bptr[v_{}];",
                                            d.0, olid.0, fidx, args[1].0
                                        );
                                    } else {
                                        let _ = writeln!(
                                            out,
                                            "    v_{} = __builtin_expect((uint64_t)v_{} < (uint64_t)l_{}_f{}_blen, 1) ? (int64_t)l_{}_f{}_bptr[v_{}] : -1LL;",
                                            d.0, args[1].0, olid.0, fidx, olid.0, fidx, args[1].0
                                        );
                                    }
                                } else {
                                    let _ = writeln!(
                                        out,
                                        "    v_{} = __builtin_expect(l_{}_f{}_buf && (uint64_t)v_{} < (uint64_t)l_{}_f{}_buf->len, 1) ? (int64_t)l_{}_f{}_buf->ptr[v_{}] : -1LL;",
                                        d.0,
                                        olid.0,
                                        fidx,
                                        args[1].0,
                                        olid.0,
                                        fidx,
                                        olid.0,
                                        fidx,
                                        args[1].0
                                    );
                                }
                            }
                            continue;
                        }
                        if callee == "buf_set"
                            && args.len() == 3
                            && let Some(&(olid, fidx)) = bb_vreg_obj_field.get(&args[0])
                            && obj_field_buf_shadows.contains(&(olid, fidx))
                        {
                            if use_flat_obj_field_ptrs {
                                let _ = writeln!(
                                    out,
                                    "    if (__builtin_expect((uint64_t)v_{} < (uint64_t)l_{}_f{}_blen, 1)) {{ l_{}_f{}_bptr[v_{}] = (uint8_t)v_{}; }}",
                                    args[1].0, olid.0, fidx, olid.0, fidx, args[1].0, args[2].0
                                );
                            } else {
                                let _ = writeln!(
                                    out,
                                    "    if (__builtin_expect(l_{}_f{}_buf && (uint64_t)v_{} < (uint64_t)l_{}_f{}_buf->len, 1)) {{ l_{}_f{}_buf->ptr[v_{}] = (uint8_t)v_{}; }}",
                                    olid.0,
                                    fidx,
                                    args[1].0,
                                    olid.0,
                                    fidx,
                                    olid.0,
                                    fidx,
                                    args[1].0,
                                    args[2].0
                                );
                            }
                            if let Some(d) = dst {
                                let _ = writeln!(out, "    v_{} = 0LL;", d.0);
                            }
                            continue;
                        }
                        if callee == "buf_len"
                            && args.len() == 1
                            && let Some(&lid) = vreg_to_local.get(&args[0])
                            && buf_shadows.contains(&lid)
                        {
                            if let Some(d) = dst {
                                let _ = writeln!(out, "    v_{} = l_{}_len;", d.0, lid.0);
                            }
                            continue;
                        }
                        if callee == "buf_get"
                            && args.len() == 2
                            && let Some(&lid) = vreg_to_local.get(&args[0])
                            && buf_shadows.contains(&lid)
                        {
                            if let Some(d) = dst {
                                let _ = writeln!(
                                    out,
                                    "    v_{} = __builtin_expect((uint64_t)v_{} < (uint64_t)l_{}_len, 1) ? (int64_t)l_{}_ptr[v_{}] : -1LL;",
                                    d.0, args[1].0, lid.0, lid.0, args[1].0
                                );
                            }
                            continue;
                        }
                        if callee == "buf_set"
                            && args.len() == 3
                            && let Some(&lid) = vreg_to_local.get(&args[0])
                            && buf_shadows.contains(&lid)
                        {
                            let _ = writeln!(
                                out,
                                "    if (__builtin_expect((uint64_t)v_{} < (uint64_t)l_{}_len, 1)) {{ l_{}_ptr[v_{}] = (uint8_t)v_{}; }}",
                                args[1].0, lid.0, lid.0, args[1].0, args[2].0
                            );
                            if let Some(d) = dst {
                                let _ = writeln!(out, "    v_{} = 0LL;", d.0);
                            }
                            continue;
                        }
                        if matches!(
                            callee.as_str(),
                            "buf_read_u32_le" | "buf_read_u32_be" | "buf_read_u64_le"
                        ) && args.len() == 2
                            && let Some(&lid) = vreg_to_local.get(&args[0])
                            && buf_shadows.contains(&lid)
                        {
                            if let Some(d) = dst {
                                match callee.as_str() {
                                    "buf_read_u32_le" => {
                                        let _ = writeln!(
                                            out,
                                            "    if (__builtin_expect((uint64_t)v_{0} < tk_buf_lim(l_{1}_len, 4), 1)) {{ uint32_t _u; memcpy(&_u, l_{1}_ptr + v_{0}, 4); v_{2} = (int64_t)(uint64_t)_u; }} else {{ v_{2} = 0LL; }}",
                                            args[1].0, lid.0, d.0
                                        );
                                    }
                                    "buf_read_u32_be" => {
                                        let _ = writeln!(
                                            out,
                                            "    if (__builtin_expect((uint64_t)v_{0} < tk_buf_lim(l_{1}_len, 4), 1)) {{ uint32_t _u; memcpy(&_u, l_{1}_ptr + v_{0}, 4); v_{2} = (int64_t)(uint64_t)__builtin_bswap32(_u); }} else {{ v_{2} = 0LL; }}",
                                            args[1].0, lid.0, d.0
                                        );
                                    }
                                    _ => {
                                        let _ = writeln!(
                                            out,
                                            "    if (__builtin_expect((uint64_t)v_{0} < tk_buf_lim(l_{1}_len, 8), 1)) {{ uint64_t _u; memcpy(&_u, l_{1}_ptr + v_{0}, 8); v_{2} = (int64_t)_u; }} else {{ v_{2} = 0LL; }}",
                                            args[1].0, lid.0, d.0
                                        );
                                    }
                                }
                            }
                            continue;
                        }
                        if callee == "buf_find_byte"
                            && args.len() == 3
                            && let Some(&lid) = vreg_to_local.get(&args[0])
                            && buf_shadows.contains(&lid)
                        {
                            if let Some(d) = dst {
                                let _ = writeln!(
                                    out,
                                    "    {{ int64_t _st = v_{1} < 0 ? 0 : v_{1}; if (__builtin_expect(l_{0}_ptr && _st < l_{0}_len, 1)) {{ const uint8_t* _f = (const uint8_t*)memchr(l_{0}_ptr + _st, (int)(v_{2} & 255), (size_t)(l_{0}_len - _st)); v_{3} = _f ? (int64_t)(_f - l_{0}_ptr) : -1LL; }} else {{ v_{3} = -1LL; }} }}",
                                    lid.0, args[2].0, args[1].0, d.0
                                );
                            }
                            continue;
                        }
                        if callee == "buf_cmp"
                            && args.len() == 5
                            && let Some(&lid_a) = vreg_to_local.get(&args[0])
                            && let Some(&lid_b) = vreg_to_local.get(&args[2])
                            && buf_shadows.contains(&lid_a)
                            && buf_shadows.contains(&lid_b)
                        {
                            if let Some(d) = dst {
                                let _ = writeln!(
                                    out,
                                    "    v_{0} = tk_buf_cmp_raw(l_{1}_ptr, l_{1}_len, v_{2}, l_{3}_ptr, l_{3}_len, v_{4}, v_{5});",
                                    d.0, lid_a.0, args[1].0, lid_b.0, args[3].0, args[4].0
                                );
                            }
                            continue;
                        }
                        if callee == "crypto_hmac_sha256_range"
                            && args.len() == 7
                            && let Some(&lid_k) = vreg_to_local.get(&args[0])
                            && let Some(&lid_m) = vreg_to_local.get(&args[3])
                            && buf_shadows.contains(&lid_k)
                            && buf_shadows.contains(&lid_m)
                        {
                            let out_lid = vreg_to_local.get(&args[6]).copied();
                            if out_lid != Some(lid_k) && out_lid != Some(lid_m) {
                                if let Some(d) = dst {
                                    let _ = writeln!(
                                        out,
                                        "    v_{0} = tk_crypto_hmac_sha256_range_raw_to_buf(l_{1}_ptr, l_{1}_len, v_{2}, v_{3}, l_{4}_ptr, l_{4}_len, v_{5}, v_{6}, v_{7});",
                                        d.0,
                                        lid_k.0,
                                        args[1].0,
                                        args[2].0,
                                        lid_m.0,
                                        args[4].0,
                                        args[5].0,
                                        args[6].0
                                    );
                                } else {
                                    let _ = writeln!(
                                        out,
                                        "    tk_crypto_hmac_sha256_range_raw_to_buf(l_{0}_ptr, l_{0}_len, v_{1}, v_{2}, l_{3}_ptr, l_{3}_len, v_{4}, v_{5}, v_{6});",
                                        lid_k.0,
                                        args[1].0,
                                        args[2].0,
                                        lid_m.0,
                                        args[4].0,
                                        args[5].0,
                                        args[6].0
                                    );
                                }
                                // Prune `buf_shadows` and `arr_shadows` in huge non-hot functions (>120 BBs) where
                                // reloading shadows across 100+ call sites bloats the CFG and causes quadratic GCC LRA/DF time.
                                if !f.codegen_hints.hot && f.blocks.len() > 350 {
                                    buf_shadows.clear();
                                    arr_shadows.clear();
                                } else if !f.codegen_hints.hot && f.blocks.len() > 120 {
                                    let mut total_calls = 0usize;
                                    for bb in &f.blocks {
                                        for inst in &bb.insts {
                                            if let MirInst::Call { callee, .. } = inst
                                                && (fn_map.contains_key(callee.as_str())
                                                    || matches!(
                                                        callee.as_str(),
                                                        "buf_push"
                                                            | "buf_push_str"
                                                            | "buf_push_i64"
                                                            | "buf_push_buf"
                                                            | "buf_resize"
                                                            | "buf_clear"
                                                            | "net_read_buf"
                                                            | "net_read_buf_nb"
                                                            | "arr_push"
                                                            | "arr_resize"
                                                            | "arr_clear"
                                                            | "net_poll_wait"
                                                    ))
                                            {
                                                total_calls += 1;
                                            }
                                        }
                                    }
                                    if total_calls > 48 {
                                        if buf_shadows.len() * total_calls > 256 {
                                            buf_shadows.clear();
                                        }
                                        if arr_shadows.len() * total_calls > 256 {
                                            arr_shadows.clear();
                                        }
                                    }
                                }
                                for &lid in &buf_shadows {
                                    if out_lid == Some(lid)
                                        || (!fresh_unique_bufs.contains(&lid)
                                            && out_lid
                                                .is_none_or(|ol| !fresh_unique_bufs.contains(&ol)))
                                    {
                                        let _ = writeln!(
                                            out,
                                            "    {{ TkBuf* _tb = tk_buf_lookup(l_{0}); l_{0}_ptr = _tb ? _tb->ptr : NULL; l_{0}_len = _tb ? _tb->len : 0; }}",
                                            lid.0
                                        );
                                    }
                                }
                                continue;
                            }
                        }
                        if callee == "web_router_match_buf"
                            && args.len() == 6
                            && let Some(&lid_p) = vreg_to_local.get(&args[2])
                            && buf_shadows.contains(&lid_p)
                        {
                            if let Some(d) = dst {
                                let _ = writeln!(
                                    out,
                                    "    v_{0} = tk_c11_web_router_match_raw_buf(v_{1}, v_{2}, l_{3}_ptr, l_{3}_len, v_{4}, v_{5}, v_{6});",
                                    d.0,
                                    args[0].0,
                                    args[1].0,
                                    lid_p.0,
                                    args[3].0,
                                    args[4].0,
                                    args[5].0
                                );
                            } else {
                                let _ = writeln!(
                                    out,
                                    "    tk_c11_web_router_match_raw_buf(v_{0}, v_{1}, l_{2}_ptr, l_{2}_len, v_{3}, v_{4}, v_{5});",
                                    args[0].0, args[1].0, lid_p.0, args[3].0, args[4].0, args[5].0
                                );
                            }
                            let target_lid = vreg_to_local.get(&args[5]).copied();
                            for &lid in &arr_shadows {
                                let must_refresh = match target_lid {
                                    Some(tlid) => {
                                        tlid == lid
                                            || (!fresh_unique_arrs.contains(&lid)
                                                && !fresh_unique_arrs.contains(&tlid))
                                    }
                                    None => true,
                                };
                                if must_refresh {
                                    let arr_lk = if !is_hot_fn && f.blocks.len() > 48 {
                                        "tk_arr_lookup_cold"
                                    } else {
                                        "tk_arr_lookup"
                                    };
                                    let _ = writeln!(
                                        out,
                                        "    {{ TkArr* _ta = {arr_lk}(l_{0}); l_{0}_ptr = _ta ? _ta->ptr : NULL; l_{0}_len = _ta ? _ta->len : 0; }}",
                                        lid.0
                                    );
                                }
                            }
                            continue;
                        }
                        if callee == "buf_find_bytes_range"
                            && args.len() == 6
                            && let Some(&lid_h) = vreg_to_local.get(&args[0])
                            && let Some(&lid_n) = vreg_to_local.get(&args[3])
                            && buf_shadows.contains(&lid_h)
                            && buf_shadows.contains(&lid_n)
                        {
                            if let Some(d) = dst {
                                let _ = writeln!(
                                    out,
                                    "    {{ int64_t _ho = v_{1}, _hl = v_{2}, _no = v_{4}, _nl = v_{5}; if (__builtin_expect(!l_{0}_ptr || !l_{3}_ptr || _ho < 0 || _hl < 0 || _no < 0 || _nl < 0 || _ho > l_{0}_len || _hl > l_{0}_len - _ho || _no > l_{3}_len || _nl > l_{3}_len - _no, 0)) {{ v_{6} = -1LL; }} else if (_nl == 0) {{ v_{6} = _ho; }} else if (_nl > _hl) {{ v_{6} = -1LL; }} else {{ v_{6} = tk_buf_find_sub_raw(l_{0}_ptr, _ho, _ho + _hl, l_{3}_ptr + _no, _nl); }} }}",
                                    lid_h.0,
                                    args[1].0,
                                    args[2].0,
                                    lid_n.0,
                                    args[4].0,
                                    args[5].0,
                                    d.0
                                );
                            }
                            continue;
                        }
                        if callee == "buf_find_byte_range"
                            && args.len() == 4
                            && let Some(&lid) = vreg_to_local.get(&args[0])
                            && buf_shadows.contains(&lid)
                        {
                            if let Some(d) = dst {
                                let _ = writeln!(
                                    out,
                                    "    {{ int64_t _st = v_{1} < 0 ? 0 : v_{1}; int64_t _en = v_{2} < l_{0}_len ? v_{2} : l_{0}_len; v_{4} = -1LL; if (__builtin_expect(l_{0}_ptr && _st < _en, 1)) {{ uint8_t _tb = (uint8_t)(v_{3} & 255); int64_t _lim = _st + 16 < _en ? _st + 16 : _en; int64_t _i = _st; for (; _i < _lim; _i++) {{ if (l_{0}_ptr[_i] == _tb) {{ v_{4} = _i; break; }} }} if (v_{4} < 0 && _i < _en) {{ const uint8_t* _f = (const uint8_t*)memchr(l_{0}_ptr + _i, (int)_tb, (size_t)(_en - _i)); if (_f) v_{4} = (int64_t)(_f - l_{0}_ptr); }} }} }}",
                                    lid.0, args[2].0, args[3].0, args[1].0, d.0
                                );
                            }
                            continue;
                        }
                        if matches!(
                            callee.as_str(),
                            "buf_parse_i64_range" | "buf_parse_f64_range_bits"
                        ) && args.len() == 4
                            && let Some(&lid) = vreg_to_local.get(&args[0])
                            && buf_shadows.contains(&lid)
                        {
                            if let Some(d) = dst {
                                let raw_fn = if callee == "buf_parse_i64_range" {
                                    "tk_buf_parse_i64_raw"
                                } else {
                                    "tk_buf_parse_f64_raw_bits"
                                };
                                let _ = writeln!(
                                    out,
                                    "    {{ if (__builtin_expect(l_{0}_ptr && v_{1} >= 0 && v_{2} > 0 && v_{1} < l_{0}_len, 1)) {{ int64_t _av = l_{0}_len - v_{1}; v_{4} = {raw_fn}(l_{0}_ptr + v_{1}, v_{2} < _av ? v_{2} : _av, v_{3}); }} else {{ v_{4} = v_{3}; }} }}",
                                    lid.0, args[1].0, args[2].0, args[3].0, d.0
                                );
                            }
                            continue;
                        }
                        if callee == "arr_dot_f64_range_bits"
                            && args.len() == 5
                            && let Some(&lid_a) = vreg_to_local.get(&args[0])
                            && let Some(&lid_b) = vreg_to_local.get(&args[2])
                            && arr_shadows.contains(&lid_a)
                            && arr_shadows.contains(&lid_b)
                        {
                            if let Some(d) = dst {
                                let _ = writeln!(
                                    out,
                                    "    v_{0} = tk_arr_dot_f64_raw_bits(l_{1}_ptr, l_{1}_len, v_{2}, l_{3}_ptr, l_{3}_len, v_{4}, v_{5});",
                                    d.0, lid_a.0, args[1].0, lid_b.0, args[3].0, args[4].0
                                );
                            }
                            continue;
                        }
                        if matches!(
                            callee.as_str(),
                            "buf_write_u32_le" | "buf_write_u32_be" | "buf_write_u64_le"
                        ) && args.len() == 3
                            && let Some(&lid) = vreg_to_local.get(&args[0])
                            && buf_shadows.contains(&lid)
                        {
                            match callee.as_str() {
                                "buf_write_u32_le" => {
                                    let _ = writeln!(
                                        out,
                                        "    if (__builtin_expect((uint64_t)v_{0} < tk_buf_lim(l_{1}_len, 4), 1)) {{ uint32_t _u = (uint32_t)v_{2}; memcpy(l_{1}_ptr + v_{0}, &_u, 4); }}",
                                        args[1].0, lid.0, args[2].0
                                    );
                                }
                                "buf_write_u32_be" => {
                                    let _ = writeln!(
                                        out,
                                        "    if (__builtin_expect((uint64_t)v_{0} < tk_buf_lim(l_{1}_len, 4), 1)) {{ uint32_t _u = __builtin_bswap32((uint32_t)v_{2}); memcpy(l_{1}_ptr + v_{0}, &_u, 4); }}",
                                        args[1].0, lid.0, args[2].0
                                    );
                                }
                                _ => {
                                    let _ = writeln!(
                                        out,
                                        "    if (__builtin_expect((uint64_t)v_{0} < tk_buf_lim(l_{1}_len, 8), 1)) {{ uint64_t _u = (uint64_t)v_{2}; memcpy(l_{1}_ptr + v_{0}, &_u, 8); }}",
                                        args[1].0, lid.0, args[2].0
                                    );
                                }
                            }
                            if let Some(d) = dst {
                                let _ = writeln!(out, "    v_{} = 0LL;", d.0);
                            }
                            continue;
                        }
                        // Stack-promoted small non-escaping structs (zero handle-table alloc/lookup/free).
                        if let Some(d) = dst
                            && let Some(&slid) = stack_obj_def_vregs.get(d)
                        {
                            let _ = writeln!(
                                out,
                                "    memset(l_{}_ostk, 0, sizeof(l_{}_ostk)); v_{} = 0LL;",
                                slid.0, slid.0, d.0
                            );
                            continue;
                        }
                        let resolve_stack_obj = |vr: VReg| -> Option<(LocalId, usize)> {
                            if let Some(&lid) = bb_vreg_local.get(&vr)
                                && let Some(&nf) = stack_obj_locals.get(&lid)
                            {
                                return Some((lid, nf));
                            }
                            if let Some(&lid) = vreg_to_local.get(&vr)
                                && let Some(&nf) = stack_obj_locals.get(&lid)
                            {
                                return Some((lid, nf));
                            }
                            if let Some(&lid) = stack_obj_def_vregs.get(&vr)
                                && let Some(&nf) = stack_obj_locals.get(&lid)
                            {
                                return Some((lid, nf));
                            }
                            None
                        };
                        if callee == "__obj_get"
                            && args.len() == 2
                            && let Some((lid, nf)) = resolve_stack_obj(args[0])
                        {
                            if let Some(d) = dst {
                                if let Some(&fidx) = const_ints.get(&args[1])
                                    && fidx >= 0
                                    && (fidx as usize) < nf
                                {
                                    let _ = writeln!(
                                        out,
                                        "    v_{} = l_{}_ostk[{}];",
                                        d.0, lid.0, fidx
                                    );
                                } else {
                                    let _ = writeln!(
                                        out,
                                        "    v_{} = __builtin_expect((uint64_t)v_{} < {nf}ULL, 1) ? l_{}_ostk[v_{}] : 0LL;",
                                        d.0, args[1].0, lid.0, args[1].0
                                    );
                                }
                            }
                            continue;
                        }
                        if callee == "__obj_set"
                            && args.len() == 3
                            && let Some((lid, nf)) = resolve_stack_obj(args[0])
                        {
                            if let Some(&fidx) = const_ints.get(&args[1])
                                && fidx >= 0
                                && (fidx as usize) < nf
                            {
                                if let Some(d) = dst {
                                    let _ = writeln!(
                                        out,
                                        "    l_{}_ostk[{}] = v_{}; v_{} = 0LL;",
                                        lid.0, fidx, args[2].0, d.0
                                    );
                                } else {
                                    let _ = writeln!(
                                        out,
                                        "    l_{}_ostk[{}] = v_{};",
                                        lid.0, fidx, args[2].0
                                    );
                                }
                            } else if let Some(d) = dst {
                                let _ = writeln!(
                                    out,
                                    "    if (__builtin_expect((uint64_t)v_{} < {nf}ULL, 1)) {{ l_{}_ostk[v_{}] = v_{}; v_{} = 0LL; }} else {{ v_{} = -1LL; }}",
                                    args[1].0, lid.0, args[1].0, args[2].0, d.0, d.0
                                );
                            } else {
                                let _ = writeln!(
                                    out,
                                    "    if (__builtin_expect((uint64_t)v_{} < {nf}ULL, 1)) {{ l_{}_ostk[v_{}] = v_{}; }}",
                                    args[1].0, lid.0, args[1].0, args[2].0
                                );
                            }
                            continue;
                        }
                        let freed_stack_obj = if callee == "__obj_free" && args.len() == 1 {
                            resolve_stack_obj(args[0]).map(|(lid, _)| lid)
                        } else if callee == "__drop_handle" && args.len() == 2 {
                            resolve_stack_obj(args[1]).map(|(lid, _)| lid)
                        } else {
                            None
                        };
                        if freed_stack_obj.is_some() {
                            if let Some(d) = dst {
                                let _ = writeln!(out, "    v_{} = 0LL;", d.0);
                            }
                            continue;
                        }
                        // Direct `TkObj` field-pointer shadows (`l_h_flds[k]`, zero `tk_obj_lookup`)
                        if callee == "__obj_get" && args.len() == 2 {
                            let obj_lid = vreg_to_obj_local
                                .get(&args[0])
                                .copied()
                                .or_else(|| vreg_to_local.get(&args[0]).copied())
                                .filter(|lid| obj_shadows.contains(lid));
                            if let Some(olid) = obj_lid {
                                if let Some(d) = dst {
                                    if let Some(&fidx) = const_ints.get(&args[1]) {
                                        bb_vreg_obj_field.insert(*d, (olid, fidx));
                                    }
                                    let _ = writeln!(
                                        out,
                                        "    v_{} = __builtin_expect(l_{}_flds && (uint64_t)v_{} < (uint64_t)l_{}_flen, 1) ? l_{}_flds[v_{}] : 0LL;",
                                        d.0, olid.0, args[1].0, olid.0, olid.0, args[1].0
                                    );
                                }
                                continue;
                            }
                        }
                        if callee == "__obj_set" && args.len() == 3 {
                            let obj_lid = vreg_to_obj_local
                                .get(&args[0])
                                .copied()
                                .or_else(|| vreg_to_local.get(&args[0]).copied())
                                .filter(|lid| obj_shadows.contains(lid));
                            if let Some(olid) = obj_lid {
                                if let Some(&fidx) = const_ints.get(&args[1]) {
                                    bb_obj_field_arr_cache.remove(&(olid, fidx));
                                } else {
                                    bb_obj_field_arr_cache.retain(|(l, _), _| *l != olid);
                                }
                                if let Some(d) = dst {
                                    let _ = writeln!(
                                        out,
                                        "    if (__builtin_expect(l_{}_flds && (uint64_t)v_{} < (uint64_t)l_{}_flen, 1)) {{ l_{}_flds[v_{}] = v_{}; v_{} = 0LL; }} else {{ v_{} = -1LL; }}",
                                        olid.0,
                                        args[1].0,
                                        olid.0,
                                        olid.0,
                                        args[1].0,
                                        args[2].0,
                                        d.0,
                                        d.0
                                    );
                                } else {
                                    let _ = writeln!(
                                        out,
                                        "    if (__builtin_expect(l_{}_flds && (uint64_t)v_{} < (uint64_t)l_{}_flen, 1)) {{ l_{}_flds[v_{}] = v_{}; }}",
                                        olid.0, args[1].0, olid.0, olid.0, args[1].0, args[2].0
                                    );
                                }
                                if let Some(&fidx) = const_ints.get(&args[1]) {
                                    if obj_field_buf_shadows.contains(&(olid, fidx)) {
                                        if use_flat_obj_field_ptrs {
                                            let _ = writeln!(
                                                out,
                                                "    {{ int64_t _fh = (l_{0}_flds && {1}LL < l_{0}_flen) ? l_{0}_flds[{1}] : 0; l_{0}_f{1}_bh = _fh; l_{0}_f{1}_buf = _fh ? tk_buf_lookup(_fh) : NULL; l_{0}_f{1}_bptr = l_{0}_f{1}_buf ? l_{0}_f{1}_buf->ptr : NULL; l_{0}_f{1}_blen = l_{0}_f{1}_buf ? l_{0}_f{1}_buf->len : 0; }}",
                                                olid.0, fidx
                                            );
                                        } else {
                                            let _ = writeln!(
                                                out,
                                                "    {{ int64_t _fh = (l_{0}_flds && {1}LL < l_{0}_flen) ? l_{0}_flds[{1}] : 0; l_{0}_f{1}_bh = _fh; l_{0}_f{1}_buf = _fh ? tk_buf_lookup(_fh) : NULL; }}",
                                                olid.0, fidx
                                            );
                                        }
                                    }
                                    if obj_field_arr_shadows.contains(&(olid, fidx)) {
                                        if use_flat_obj_field_ptrs {
                                            let _ = writeln!(
                                                out,
                                                "    {{ int64_t _fh = (l_{0}_flds && {1}LL < l_{0}_flen) ? l_{0}_flds[{1}] : 0; l_{0}_f{1}_ah = _fh; l_{0}_f{1}_arr = _fh ? tk_arr_lookup(_fh) : NULL; l_{0}_f{1}_dptr = l_{0}_f{1}_arr ? l_{0}_f{1}_arr->ptr : NULL; l_{0}_f{1}_dlen = l_{0}_f{1}_arr ? l_{0}_f{1}_arr->len : 0; }}",
                                                olid.0, fidx
                                            );
                                        } else {
                                            let _ = writeln!(
                                                out,
                                                "    {{ int64_t _fh = (l_{0}_flds && {1}LL < l_{0}_flen) ? l_{0}_flds[{1}] : 0; l_{0}_f{1}_ah = _fh; l_{0}_f{1}_arr = _fh ? tk_arr_lookup(_fh) : NULL; }}",
                                                olid.0, fidx
                                            );
                                        }
                                    }
                                } else {
                                    for &(ol, fidx) in &obj_field_buf_shadows {
                                        if ol == olid {
                                            if use_flat_obj_field_ptrs {
                                                let _ = writeln!(
                                                    out,
                                                    "    {{ int64_t _fh = (l_{0}_flds && {1}LL < l_{0}_flen) ? l_{0}_flds[{1}] : 0; l_{0}_f{1}_bh = _fh; l_{0}_f{1}_buf = _fh ? tk_buf_lookup(_fh) : NULL; l_{0}_f{1}_bptr = l_{0}_f{1}_buf ? l_{0}_f{1}_buf->ptr : NULL; l_{0}_f{1}_blen = l_{0}_f{1}_buf ? l_{0}_f{1}_buf->len : 0; }}",
                                                    ol.0, fidx
                                                );
                                            } else {
                                                let _ = writeln!(
                                                    out,
                                                    "    {{ int64_t _fh = (l_{0}_flds && {1}LL < l_{0}_flen) ? l_{0}_flds[{1}] : 0; l_{0}_f{1}_bh = _fh; l_{0}_f{1}_buf = _fh ? tk_buf_lookup(_fh) : NULL; }}",
                                                    ol.0, fidx
                                                );
                                            }
                                        }
                                    }
                                    for &(ol, fidx) in &obj_field_arr_shadows {
                                        if ol == olid {
                                            if use_flat_obj_field_ptrs {
                                                let _ = writeln!(
                                                    out,
                                                    "    {{ int64_t _fh = (l_{0}_flds && {1}LL < l_{0}_flen) ? l_{0}_flds[{1}] : 0; l_{0}_f{1}_ah = _fh; l_{0}_f{1}_arr = _fh ? tk_arr_lookup(_fh) : NULL; l_{0}_f{1}_dptr = l_{0}_f{1}_arr ? l_{0}_f{1}_arr->ptr : NULL; l_{0}_f{1}_dlen = l_{0}_f{1}_arr ? l_{0}_f{1}_arr->len : 0; }}",
                                                    ol.0, fidx
                                                );
                                            } else {
                                                let _ = writeln!(
                                                    out,
                                                    "    {{ int64_t _fh = (l_{0}_flds && {1}LL < l_{0}_flen) ? l_{0}_flds[{1}] : 0; l_{0}_f{1}_ah = _fh; l_{0}_f{1}_arr = _fh ? tk_arr_lookup(_fh) : NULL; }}",
                                                    ol.0, fidx
                                                );
                                            }
                                        }
                                    }
                                }
                                continue;
                            }
                        }
                        // Stack-promoted small fixed-cap `IntArr`/`Vec` locals (zero heap alloc / zero bounds checks).
                        if let Some(d) = dst
                            && let Some(&slid) = stack_arr_def_vregs.get(d)
                        {
                            let _ = writeln!(out, "    l_{}_slen = 0; v_{} = 0LL;", slid.0, d.0);
                            continue;
                        }
                        let resolve_stack_arr = |vr: VReg| -> Option<(LocalId, usize)> {
                            if let Some(&lid) = bb_vreg_local.get(&vr)
                                && let Some(&cap) = stack_arr_locals.get(&lid)
                            {
                                return Some((lid, cap));
                            }
                            if let Some(&lid) = vreg_to_local.get(&vr)
                                && let Some(&cap) = stack_arr_locals.get(&lid)
                            {
                                return Some((lid, cap));
                            }
                            if let Some(&lid) = stack_arr_def_vregs.get(&vr)
                                && let Some(&cap) = stack_arr_locals.get(&lid)
                            {
                                return Some((lid, cap));
                            }
                            None
                        };
                        if matches!(callee.as_str(), "arr_len" | "vec_len")
                            && args.len() == 1
                            && let Some((lid, _)) = resolve_stack_arr(args[0])
                        {
                            if let Some(d) = dst {
                                let _ = writeln!(out, "    v_{} = l_{}_slen;", d.0, lid.0);
                            }
                            continue;
                        }
                        if matches!(callee.as_str(), "arr_get" | "vec_get")
                            && args.len() == 2
                            && let Some((lid, _)) = resolve_stack_arr(args[0])
                        {
                            if let Some(d) = dst {
                                let _ = writeln!(
                                    out,
                                    "    v_{} = __builtin_expect((uint64_t)v_{} < (uint64_t)l_{}_slen, 1) ? l_{}_stk[v_{}] : 0LL;",
                                    d.0, args[1].0, lid.0, lid.0, args[1].0
                                );
                            }
                            continue;
                        }
                        if matches!(callee.as_str(), "arr_set" | "vec_set")
                            && args.len() == 3
                            && let Some((lid, _)) = resolve_stack_arr(args[0])
                        {
                            let ok_ret = if callee == "vec_set" { "1LL" } else { "0LL" };
                            if let Some(d) = dst {
                                let _ = writeln!(
                                    out,
                                    "    if (__builtin_expect((uint64_t)v_{} < (uint64_t)l_{}_slen, 1)) {{ l_{}_stk[v_{}] = v_{}; v_{} = {ok_ret}; }} else {{ v_{} = 0LL; }}",
                                    args[1].0, lid.0, lid.0, args[1].0, args[2].0, d.0, d.0
                                );
                            } else {
                                let _ = writeln!(
                                    out,
                                    "    if (__builtin_expect((uint64_t)v_{} < (uint64_t)l_{}_slen, 1)) {{ l_{}_stk[v_{}] = v_{}; }}",
                                    args[1].0, lid.0, lid.0, args[1].0, args[2].0
                                );
                            }
                            continue;
                        }
                        if matches!(callee.as_str(), "arr_push" | "vec_push")
                            && args.len() == 2
                            && let Some((lid, cap)) = resolve_stack_arr(args[0])
                        {
                            if let Some(d) = dst {
                                let _ = writeln!(
                                    out,
                                    "    if (__builtin_expect((uint64_t)l_{0}_slen < {cap}ULL, 1)) {{ l_{0}_stk[l_{0}_slen++] = v_{1}; }} v_{2} = l_{0}_slen;",
                                    lid.0, args[1].0, d.0
                                );
                            } else {
                                let _ = writeln!(
                                    out,
                                    "    if (__builtin_expect((uint64_t)l_{0}_slen < {cap}ULL, 1)) {{ l_{0}_stk[l_{0}_slen++] = v_{1}; }}",
                                    lid.0, args[1].0
                                );
                            }
                            continue;
                        }
                        let freed_stack_lid = if matches!(callee.as_str(), "arr_free" | "vec_free")
                            && args.len() == 1
                        {
                            resolve_stack_arr(args[0]).map(|(lid, _)| lid)
                        } else if callee == "__drop_handle" && args.len() == 2 {
                            resolve_stack_arr(args[1]).map(|(lid, _)| lid)
                        } else {
                            None
                        };
                        if let Some(lid) = freed_stack_lid {
                            let _ = writeln!(out, "    l_{}_slen = 0;", lid.0);
                            if let Some(d) = dst {
                                let _ = writeln!(out, "    v_{} = 0LL;", d.0);
                            }
                            continue;
                        }
                        let resolve_arr_shadow = |vr: VReg| -> Option<LocalId> {
                            if let Some(&lid) = bb_vreg_local.get(&vr)
                                && (arr_shadows.contains(&lid) || arr_ptr_shadows.contains(&lid))
                            {
                                return Some(lid);
                            }
                            if let Some(&lid) = vreg_to_local.get(&vr)
                                && !reassigned_arr_ptr_shadows.contains(&lid)
                                && (arr_shadows.contains(&lid) || arr_ptr_shadows.contains(&lid))
                            {
                                return Some(lid);
                            }
                            None
                        };
                        if matches!(callee.as_str(), "arr_len" | "vec_len")
                            && args.len() == 1
                            && let Some(lid) = resolve_arr_shadow(args[0])
                        {
                            if let Some(d) = dst {
                                if arr_ptr_shadows.contains(&lid) {
                                    if is_flat_arr_ptr(lid) {
                                        let _ = writeln!(out, "    v_{} = l_{}_dlen;", d.0, lid.0);
                                    } else {
                                        let _ = writeln!(
                                            out,
                                            "    v_{} = l_{}_arr ? l_{}_arr->len : 0LL;",
                                            d.0, lid.0, lid.0
                                        );
                                    }
                                } else {
                                    let _ = writeln!(out, "    v_{} = l_{}_len;", d.0, lid.0);
                                }
                            }
                            continue;
                        }
                        if matches!(callee.as_str(), "arr_get" | "vec_get")
                            && args.len() == 2
                            && let Some(lid) = resolve_arr_shadow(args[0])
                        {
                            if let Some(d) = dst {
                                if arr_ptr_shadows.contains(&lid) {
                                    let len_lid = soa_len_owner
                                        .get(&lid)
                                        .copied()
                                        .filter(|c0| {
                                            arr_ptr_shadows.contains(c0)
                                                && !reassigned_arr_ptr_shadows.contains(c0)
                                        })
                                        .unwrap_or(lid);
                                    if is_flat_arr_ptr(lid) && is_flat_arr_ptr(len_lid) {
                                        if ib_fast_proof.is_some_and(|p| {
                                            p.proven_arr_lids.contains(&lid)
                                                && p.vreg_upper_bound.contains_key(&args[1])
                                        }) {
                                            let _ = writeln!(
                                                out,
                                                "    v_{} = l_{}_dptr[v_{}];",
                                                d.0, lid.0, args[1].0
                                            );
                                        } else {
                                            let _ = writeln!(
                                                out,
                                                "    v_{} = __builtin_expect((uint64_t)v_{} < (uint64_t)l_{}_dlen, 1) ? l_{}_dptr[v_{}] : 0LL;",
                                                d.0, args[1].0, len_lid.0, lid.0, args[1].0
                                            );
                                        }
                                    } else if lid == len_lid {
                                        let _ = writeln!(
                                            out,
                                            "    v_{} = __builtin_expect(l_{}_arr && (uint64_t)v_{} < (uint64_t)l_{}_arr->len, 1) ? l_{}_arr->ptr[v_{}] : 0LL;",
                                            d.0, lid.0, args[1].0, lid.0, lid.0, args[1].0
                                        );
                                    } else {
                                        let _ = writeln!(
                                            out,
                                            "    v_{} = __builtin_expect(l_{}_arr && l_{}_arr && (uint64_t)v_{} < (uint64_t)l_{}_arr->len, 1) ? l_{}_arr->ptr[v_{}] : 0LL;",
                                            d.0,
                                            lid.0,
                                            len_lid.0,
                                            args[1].0,
                                            len_lid.0,
                                            lid.0,
                                            args[1].0
                                        );
                                    }
                                } else {
                                    let _ = writeln!(
                                        out,
                                        "    v_{} = __builtin_expect((uint64_t)v_{} < (uint64_t)l_{}_len, 1) ? l_{}_ptr[v_{}] : 0LL;",
                                        d.0, args[1].0, lid.0, lid.0, args[1].0
                                    );
                                }
                            }
                            continue;
                        }
                        if matches!(callee.as_str(), "arr_set" | "vec_set")
                            && args.len() == 3
                            && let Some(lid) = resolve_arr_shadow(args[0])
                        {
                            let ok_ret = if callee == "vec_set" { "1LL" } else { "0LL" };
                            if arr_ptr_shadows.contains(&lid) {
                                if is_flat_arr_ptr(lid) {
                                    if let Some(d) = dst {
                                        let _ = writeln!(
                                            out,
                                            "    if (__builtin_expect((uint64_t)v_{} < (uint64_t)l_{}_dlen, 1)) {{ l_{}_dptr[v_{}] = v_{}; v_{} = {ok_ret}; }} else {{ v_{} = 0LL; }}",
                                            args[1].0, lid.0, lid.0, args[1].0, args[2].0, d.0, d.0
                                        );
                                    } else {
                                        let _ = writeln!(
                                            out,
                                            "    if (__builtin_expect((uint64_t)v_{} < (uint64_t)l_{}_dlen, 1)) {{ l_{}_dptr[v_{}] = v_{}; }}",
                                            args[1].0, lid.0, lid.0, args[1].0, args[2].0
                                        );
                                    }
                                } else if let Some(d) = dst {
                                    let _ = writeln!(
                                        out,
                                        "    if (__builtin_expect(l_{}_arr && (uint64_t)v_{} < (uint64_t)l_{}_arr->len, 1)) {{ l_{}_arr->ptr[v_{}] = v_{}; v_{} = {ok_ret}; }} else {{ v_{} = 0LL; }}",
                                        lid.0,
                                        args[1].0,
                                        lid.0,
                                        lid.0,
                                        args[1].0,
                                        args[2].0,
                                        d.0,
                                        d.0
                                    );
                                } else {
                                    let _ = writeln!(
                                        out,
                                        "    if (__builtin_expect(l_{}_arr && (uint64_t)v_{} < (uint64_t)l_{}_arr->len, 1)) {{ l_{}_arr->ptr[v_{}] = v_{}; }}",
                                        lid.0, args[1].0, lid.0, lid.0, args[1].0, args[2].0
                                    );
                                }
                            } else if let Some(d) = dst {
                                let _ = writeln!(
                                    out,
                                    "    if (__builtin_expect((uint64_t)v_{} < (uint64_t)l_{}_len, 1)) {{ l_{}_ptr[v_{}] = v_{}; v_{} = {ok_ret}; }} else {{ v_{} = 0LL; }}",
                                    args[1].0, lid.0, lid.0, args[1].0, args[2].0, d.0, d.0
                                );
                            } else {
                                let _ = writeln!(
                                    out,
                                    "    if (__builtin_expect((uint64_t)v_{} < (uint64_t)l_{}_len, 1)) {{ l_{}_ptr[v_{}] = v_{}; }}",
                                    args[1].0, lid.0, lid.0, args[1].0, args[2].0
                                );
                            }
                            continue;
                        }
                        if matches!(
                            callee.as_str(),
                            "arr_push" | "arr_push4" | "arr_push5" | "arr_alloc_slice" | "vec_push"
                        ) && ((callee == "arr_push5" && args.len() == 6)
                            || (callee == "arr_push4" && args.len() == 5)
                            || (!matches!(callee.as_str(), "arr_push4" | "arr_push5")
                                && args.len() == 2))
                            && let Some(lid) = resolve_arr_shadow(args[0])
                            && arr_ptr_shadows.contains(&lid)
                        {
                            let call_expr = match callee.as_str() {
                                "vec_push" => {
                                    format!("tk_vec_push_ptr(l_{}_arr, v_{})", lid.0, args[1].0)
                                }
                                "arr_push4" => format!(
                                    "tk_arr_push4_ptr(l_{}_arr, v_{}, v_{}, v_{}, v_{})",
                                    lid.0, args[1].0, args[2].0, args[3].0, args[4].0
                                ),
                                "arr_push5" => format!(
                                    "tk_arr_push5_ptr(l_{}_arr, v_{}, v_{}, v_{}, v_{}, v_{})",
                                    lid.0, args[1].0, args[2].0, args[3].0, args[4].0, args[5].0
                                ),
                                "arr_alloc_slice" => {
                                    format!(
                                        "tk_arr_alloc_slice_ptr(l_{}_arr, v_{})",
                                        lid.0, args[1].0
                                    )
                                }
                                _ => format!("tk_arr_push_ptr(l_{}_arr, v_{})", lid.0, args[1].0),
                            };
                            if let Some(d) = dst {
                                let _ = writeln!(out, "    v_{} = {call_expr};", d.0);
                            } else {
                                let _ = writeln!(out, "    (void){call_expr};");
                            }
                            if is_flat_arr_ptr(lid) {
                                let _ = writeln!(
                                    out,
                                    "    l_{0}_dptr = l_{0}_arr ? l_{0}_arr->ptr : NULL; l_{0}_dlen = l_{0}_arr ? l_{0}_arr->len : 0;",
                                    lid.0
                                );
                            }
                            let pushed_unique = fresh_unique_arr_ptrs.contains(&lid);
                            if !pushed_unique {
                                for &alid in &flat_arr_ptr_set {
                                    if alid != lid && !fresh_unique_arr_ptrs.contains(&alid) {
                                        let _ = writeln!(
                                            out,
                                            "    l_{0}_dptr = l_{0}_arr ? l_{0}_arr->ptr : NULL; l_{0}_dlen = l_{0}_arr ? l_{0}_arr->len : 0;",
                                            alid.0
                                        );
                                    }
                                }
                                if use_flat_obj_field_ptrs {
                                    for &(olid, fidx) in &obj_field_arr_shadows {
                                        let _ = writeln!(
                                            out,
                                            "    l_{0}_f{1}_dptr = l_{0}_f{1}_arr ? l_{0}_f{1}_arr->ptr : NULL; l_{0}_f{1}_dlen = l_{0}_f{1}_arr ? l_{0}_f{1}_arr->len : 0;",
                                            olid.0, fidx
                                        );
                                    }
                                }
                            }
                            for &alid in &arr_shadows {
                                if !fresh_unique_arrs.contains(&alid) && !pushed_unique {
                                    let _ = writeln!(
                                        out,
                                        "    {{ TkArr* _ta = tk_arr_lookup(l_{0}); l_{0}_ptr = _ta ? _ta->ptr : NULL; l_{0}_len = _ta ? _ta->len : 0; }}",
                                        alid.0
                                    );
                                }
                            }
                            continue;
                        }
                        // Direct `dptr`/`dlen` fast path for `obj_field_arr_shadows` when register budget permits.
                        if use_flat_obj_field_ptrs
                            && matches!(
                                callee.as_str(),
                                "arr_len"
                                    | "vec_len"
                                    | "arr_get"
                                    | "vec_get"
                                    | "arr_set"
                                    | "vec_set"
                            )
                            && !args.is_empty()
                            && let Some(&(olid, fidx)) = bb_vreg_obj_field.get(&args[0])
                            && obj_field_arr_shadows.contains(&(olid, fidx))
                        {
                            match callee.as_str() {
                                "arr_len" | "vec_len" if args.len() == 1 => {
                                    if let Some(d) = dst {
                                        let _ = writeln!(
                                            out,
                                            "    v_{} = l_{}_f{}_dlen;",
                                            d.0, olid.0, fidx
                                        );
                                    }
                                    continue;
                                }
                                "arr_get" | "vec_get" if args.len() == 2 => {
                                    if let Some(d) = dst {
                                        if ib_fast_proof.is_some_and(|p| {
                                            p.proven_of_arrs.contains(&(olid, fidx))
                                                && p.vreg_upper_bound.contains_key(&args[1])
                                        }) {
                                            let _ = writeln!(
                                                out,
                                                "    v_{} = l_{}_f{}_dptr[v_{}];",
                                                d.0, olid.0, fidx, args[1].0
                                            );
                                        } else {
                                            let _ = writeln!(
                                                out,
                                                "    v_{} = __builtin_expect((uint64_t)v_{} < (uint64_t)l_{}_f{}_dlen, 1) ? l_{}_f{}_dptr[v_{}] : 0LL;",
                                                d.0,
                                                args[1].0,
                                                olid.0,
                                                fidx,
                                                olid.0,
                                                fidx,
                                                args[1].0
                                            );
                                        }
                                    }
                                    continue;
                                }
                                "arr_set" | "vec_set" if args.len() == 3 => {
                                    let ok_ret = if callee == "vec_set" { "1LL" } else { "0LL" };
                                    if let Some(d) = dst {
                                        let _ = writeln!(
                                            out,
                                            "    if (__builtin_expect((uint64_t)v_{} < (uint64_t)l_{}_f{}_dlen, 1)) {{ l_{}_f{}_dptr[v_{}] = v_{}; v_{} = {ok_ret}; }} else {{ v_{} = 0LL; }}",
                                            args[1].0,
                                            olid.0,
                                            fidx,
                                            olid.0,
                                            fidx,
                                            args[1].0,
                                            args[2].0,
                                            d.0,
                                            d.0
                                        );
                                    } else {
                                        let _ = writeln!(
                                            out,
                                            "    if (__builtin_expect((uint64_t)v_{} < (uint64_t)l_{}_f{}_dlen, 1)) {{ l_{}_f{}_dptr[v_{}] = v_{}; }}",
                                            args[1].0,
                                            olid.0,
                                            fidx,
                                            olid.0,
                                            fidx,
                                            args[1].0,
                                            args[2].0
                                        );
                                    }
                                    continue;
                                }
                                _ => {}
                            }
                        }
                        // Per-basic-block `TkArr*` cache for handles not in `arr_shadows`/`arr_ptr_shadows`
                        // (e.g. struct-field arrays like `h.kinds`, `h.a`, `h.b` or reassigned `regs`/`code`).
                        if matches!(
                            callee.as_str(),
                            "arr_len"
                                | "vec_len"
                                | "arr_get"
                                | "vec_get"
                                | "arr_set"
                                | "vec_set"
                                | "arr_push"
                                | "arr_push4"
                                | "arr_push5"
                                | "arr_alloc_slice"
                                | "vec_push"
                        ) && !args.is_empty()
                        {
                            let h_vr = args[0];
                            let h_lid = bb_vreg_local.get(&h_vr).copied();
                            let h_obj_fld = bb_vreg_obj_field.get(&h_vr).copied();
                            let ta_var = if let Some(of) = h_obj_fld
                                && obj_field_arr_shadows.contains(&of)
                            {
                                format!("l_{}_f{}_arr", of.0.0, of.1)
                            } else if let Some(cached) = bb_arr_cache.get(&h_vr) {
                                cached.clone()
                            } else if let Some(lid) = h_lid
                                && let Some(cached) = bb_local_arr_cache.get(&lid)
                            {
                                bb_arr_cache.insert(h_vr, cached.clone());
                                cached.clone()
                            } else if let Some(of) = h_obj_fld
                                && let Some(cached) = bb_obj_field_arr_cache.get(&of)
                            {
                                bb_arr_cache.insert(h_vr, cached.clone());
                                cached.clone()
                            } else {
                                let name = format!("_ta_{bi}_{inst_idx}");
                                let _ = writeln!(
                                    out,
                                    "    TkArr* {name} = tk_arr_lookup(v_{});",
                                    h_vr.0
                                );
                                bb_arr_cache.insert(h_vr, name.clone());
                                if let Some(lid) = h_lid {
                                    bb_local_arr_cache.insert(lid, name.clone());
                                }
                                if let Some(of) = h_obj_fld {
                                    bb_obj_field_arr_cache.insert(of, name.clone());
                                }
                                name
                            };
                            match callee.as_str() {
                                "arr_len" | "vec_len" if args.len() == 1 => {
                                    if let Some(d) = dst {
                                        let _ = writeln!(
                                            out,
                                            "    v_{} = {ta_var} ? {ta_var}->len : 0LL;",
                                            d.0
                                        );
                                    }
                                    continue;
                                }
                                "arr_get" | "vec_get" if args.len() == 2 => {
                                    if let Some(d) = dst {
                                        let _ = writeln!(
                                            out,
                                            "    v_{} = __builtin_expect({ta_var} && (uint64_t)v_{} < (uint64_t){ta_var}->len, 1) ? {ta_var}->ptr[v_{}] : 0LL;",
                                            d.0, args[1].0, args[1].0
                                        );
                                    }
                                    continue;
                                }
                                "arr_set" | "vec_set" if args.len() == 3 => {
                                    let ok_ret = if callee == "vec_set" { "1LL" } else { "0LL" };
                                    if let Some(d) = dst {
                                        let _ = writeln!(
                                            out,
                                            "    if (__builtin_expect({ta_var} && (uint64_t)v_{} < (uint64_t){ta_var}->len, 1)) {{ {ta_var}->ptr[v_{}] = v_{}; v_{} = {ok_ret}; }} else {{ v_{} = 0LL; }}",
                                            args[1].0, args[1].0, args[2].0, d.0, d.0
                                        );
                                    } else {
                                        let _ = writeln!(
                                            out,
                                            "    if (__builtin_expect({ta_var} && (uint64_t)v_{} < (uint64_t){ta_var}->len, 1)) {{ {ta_var}->ptr[v_{}] = v_{}; }}",
                                            args[1].0, args[1].0, args[2].0
                                        );
                                    }
                                    continue;
                                }
                                "arr_push" | "arr_push4" | "arr_push5" | "arr_alloc_slice"
                                | "vec_push"
                                    if (callee == "arr_push5" && args.len() == 6)
                                        || (callee == "arr_push4" && args.len() == 5)
                                        || (!matches!(
                                            callee.as_str(),
                                            "arr_push4" | "arr_push5"
                                        ) && args.len() == 2) =>
                                {
                                    let call_expr = match callee.as_str() {
                                        "vec_push" => {
                                            format!("tk_vec_push_ptr({ta_var}, v_{})", args[1].0)
                                        }
                                        "arr_push4" => format!(
                                            "tk_arr_push4_ptr({ta_var}, v_{}, v_{}, v_{}, v_{})",
                                            args[1].0, args[2].0, args[3].0, args[4].0
                                        ),
                                        "arr_push5" => format!(
                                            "tk_arr_push5_ptr({ta_var}, v_{}, v_{}, v_{}, v_{}, v_{})",
                                            args[1].0, args[2].0, args[3].0, args[4].0, args[5].0
                                        ),
                                        "arr_alloc_slice" => {
                                            format!(
                                                "tk_arr_alloc_slice_ptr({ta_var}, v_{})",
                                                args[1].0
                                            )
                                        }
                                        _ => format!("tk_arr_push_ptr({ta_var}, v_{})", args[1].0),
                                    };
                                    if let Some(d) = dst {
                                        let _ = writeln!(out, "    v_{} = {call_expr};", d.0);
                                    } else {
                                        let _ = writeln!(out, "    (void){call_expr};");
                                    }
                                    for &alid in &arr_shadows {
                                        if !fresh_unique_arrs.contains(&alid) {
                                            let _ = writeln!(
                                                out,
                                                "    {{ TkArr* _ta = tk_arr_lookup(l_{0}); l_{0}_ptr = _ta ? _ta->ptr : NULL; l_{0}_len = _ta ? _ta->len : 0; }}",
                                                alid.0
                                            );
                                        }
                                    }
                                    for &alid in &flat_arr_ptr_set {
                                        if !fresh_unique_arr_ptrs.contains(&alid) {
                                            let _ = writeln!(
                                                out,
                                                "    l_{0}_dptr = l_{0}_arr ? l_{0}_arr->ptr : NULL; l_{0}_dlen = l_{0}_arr ? l_{0}_arr->len : 0;",
                                                alid.0
                                            );
                                        }
                                    }
                                    if use_flat_obj_field_ptrs {
                                        for &(olid, fidx) in &obj_field_arr_shadows {
                                            let _ = writeln!(
                                                out,
                                                "    l_{0}_f{1}_dptr = l_{0}_f{1}_arr ? l_{0}_f{1}_arr->ptr : NULL; l_{0}_f{1}_dlen = l_{0}_f{1}_arr ? l_{0}_f{1}_arr->len : 0;",
                                                olid.0, fidx
                                            );
                                        }
                                    }
                                    continue;
                                }
                                _ => {}
                            }
                        }
                        if callee == "map_get"
                            && args.len() == 3
                            && let Some(&lid) = vreg_to_local.get(&args[0])
                            && map_shadows.contains(&lid)
                        {
                            if let Some(d) = dst {
                                let _ = writeln!(
                                    out,
                                    "    v_{} = tk_map_get_ptr(l_{}_map, v_{}, v_{});",
                                    d.0, lid.0, args[1].0, args[2].0
                                );
                            }
                            continue;
                        }
                        if callee == "map_set"
                            && args.len() == 3
                            && let Some(&lid) = vreg_to_local.get(&args[0])
                            && map_shadows.contains(&lid)
                        {
                            if let Some(d) = dst {
                                let _ = writeln!(
                                    out,
                                    "    v_{} = tk_map_set_ptr(l_{}_map, v_{}, v_{});",
                                    d.0, lid.0, args[1].0, args[2].0
                                );
                            } else {
                                let _ = writeln!(
                                    out,
                                    "    (void)tk_map_set_ptr(l_{}_map, v_{}, v_{});",
                                    lid.0, args[1].0, args[2].0
                                );
                            }
                            continue;
                        }
                        if callee == "map_has"
                            && args.len() == 2
                            && let Some(&lid) = vreg_to_local.get(&args[0])
                            && map_shadows.contains(&lid)
                        {
                            if let Some(d) = dst {
                                let _ = writeln!(
                                    out,
                                    "    v_{} = tk_map_has_ptr(l_{}_map, v_{});",
                                    d.0, lid.0, args[1].0
                                );
                            }
                            continue;
                        }
                        if callee == "soa_len"
                            && args.len() == 1
                            && let Some(&lid) = vreg_to_local.get(&args[0])
                            && soa_shadows.contains(&lid)
                        {
                            if let Some(d) = dst {
                                let _ = writeln!(
                                    out,
                                    "    v_{} = l_{}_soa ? l_{}_soa->len : 0LL;",
                                    d.0, lid.0, lid.0
                                );
                            }
                            continue;
                        }
                        if callee == "soa_get"
                            && args.len() == 3
                            && let Some(&lid) = vreg_to_local.get(&args[0])
                            && soa_shadows.contains(&lid)
                        {
                            if let Some(d) = dst {
                                if let Some(&col) = const_ints.get(&args[1])
                                    && (0..4).contains(&col)
                                {
                                    let off = if col == 0 {
                                        format!("v_{}", args[2].0)
                                    } else {
                                        format!("{col}LL * l_{}_soa->cap + v_{}", lid.0, args[2].0)
                                    };
                                    let _ = writeln!(
                                        out,
                                        "    v_{} = __builtin_expect(l_{}_soa && {col}LL < l_{}_soa->nfields && (uint64_t)v_{} < (uint64_t)l_{}_soa->len, 1) ? l_{}_soa->data[{off}] : 0LL;",
                                        d.0, lid.0, lid.0, args[2].0, lid.0, lid.0
                                    );
                                } else {
                                    let _ = writeln!(
                                        out,
                                        "    v_{} = __builtin_expect(l_{}_soa && (uint64_t)v_{} < (uint64_t)l_{}_soa->nfields && (uint64_t)v_{} < (uint64_t)l_{}_soa->len, 1) ? l_{}_soa->data[v_{} * l_{}_soa->cap + v_{}] : 0LL;",
                                        d.0,
                                        lid.0,
                                        args[1].0,
                                        lid.0,
                                        args[2].0,
                                        lid.0,
                                        lid.0,
                                        args[1].0,
                                        lid.0,
                                        args[2].0
                                    );
                                }
                            }
                            continue;
                        }
                        if matches!(
                            callee.as_str(),
                            "soa_push1" | "soa_push2" | "soa_push3" | "soa_push4"
                        ) && !args.is_empty()
                            && let Some(&lid) = vreg_to_local.get(&args[0])
                            && soa_shadows.contains(&lid)
                        {
                            let pfn = match callee.as_str() {
                                "soa_push1" => "tk_soa_push1_ptr",
                                "soa_push2" => "tk_soa_push2_ptr",
                                "soa_push3" => "tk_soa_push3_ptr",
                                _ => "tk_soa_push4_ptr",
                            };
                            if let Some(d) = dst {
                                let _ = write!(out, "    v_{} = {pfn}(l_{}_soa", d.0, lid.0);
                            } else {
                                let _ = write!(out, "    (void){pfn}(l_{}_soa", lid.0);
                            }
                            for a in &args[1..] {
                                let _ = write!(out, ", v_{}", a.0);
                            }
                            out.push_str(");\n");
                            continue;
                        }
                        if let Some(cf) = fn_map.get(callee.as_str()) {
                            if let Some(d) = dst
                                && cf.ret_ty != MirType::Void
                            {
                                let _ = write!(out, "    v_{} = {}(", d.0, c_fn_name(callee));
                            } else {
                                let _ = write!(out, "    {}(", c_fn_name(callee));
                            }
                        } else if callee == "buf_push_str"
                            && args.len() == 2
                            && let Some(&lit) = const_strs.get(&args[1])
                        {
                            let esc = escape_c_str_bytes(lit.as_bytes());
                            if let Some(d) = dst {
                                let _ = writeln!(
                                    out,
                                    "    v_{} = tk_buf_push_bytes_raw(v_{}, \"{esc}\", {}LL);",
                                    d.0,
                                    args[0].0,
                                    lit.len()
                                );
                            } else {
                                let _ = writeln!(
                                    out,
                                    "    tk_buf_push_bytes_raw(v_{}, \"{esc}\", {}LL);",
                                    args[0].0,
                                    lit.len()
                                );
                            }
                            // Fall through to shadow refresh below
                            let arg0_lid = args.first().and_then(|a| vreg_to_local.get(a)).copied();
                            // Prune `buf_shadows` and `arr_shadows` in huge non-hot functions (>120 BBs) where
                            // reloading shadows across 100+ call sites bloats the CFG and causes quadratic GCC LRA/DF time.
                            if !f.codegen_hints.hot && f.blocks.len() > 350 {
                                buf_shadows.clear();
                                arr_shadows.clear();
                            } else if !f.codegen_hints.hot && f.blocks.len() > 120 {
                                let mut total_calls = 0usize;
                                for bb in &f.blocks {
                                    for inst in &bb.insts {
                                        if let MirInst::Call { callee, .. } = inst
                                            && (fn_map.contains_key(callee.as_str())
                                                || matches!(
                                                    callee.as_str(),
                                                    "buf_push"
                                                        | "buf_push_str"
                                                        | "buf_push_i64"
                                                        | "buf_push_buf"
                                                        | "buf_resize"
                                                        | "buf_clear"
                                                        | "net_read_buf"
                                                        | "net_read_buf_nb"
                                                        | "arr_push"
                                                        | "arr_resize"
                                                        | "arr_clear"
                                                        | "net_poll_wait"
                                                ))
                                        {
                                            total_calls += 1;
                                        }
                                    }
                                }
                                if total_calls > 48 {
                                    if buf_shadows.len() * total_calls > 256 {
                                        buf_shadows.clear();
                                    }
                                    if arr_shadows.len() * total_calls > 256 {
                                        arr_shadows.clear();
                                    }
                                }
                            }
                            for &lid in &buf_shadows {
                                if arg0_lid == Some(lid)
                                    || (!fresh_unique_bufs.contains(&lid)
                                        && arg0_lid
                                            .is_none_or(|a0| !fresh_unique_bufs.contains(&a0)))
                                {
                                    let buf_lk = if !is_hot_fn && f.blocks.len() > 48 {
                                        "tk_buf_lookup_cold"
                                    } else {
                                        "tk_buf_lookup"
                                    };
                                    let _ = writeln!(
                                        out,
                                        "    {{ TkBuf* _tb = {buf_lk}(l_{0}); l_{0}_ptr = _tb ? _tb->ptr : NULL; l_{0}_len = _tb ? _tb->len : 0; }}",
                                        lid.0
                                    );
                                }
                            }
                            continue;
                        } else if let Some(c_inline) = inline_c_intrinsic_name(callee.as_str()) {
                            if let Some(d) = dst {
                                let _ = write!(out, "    v_{} = {c_inline}(", d.0);
                            } else {
                                let _ = write!(out, "    {c_inline}(");
                            }
                        } else if let Some((c_sym, _)) = stdlib_intrinsic_spec(callee.as_str()) {
                            if let Some(d) = dst {
                                let _ = write!(out, "    v_{} = {c_sym}(", d.0);
                            } else {
                                let _ = write!(out, "    {c_sym}(");
                            }
                        } else {
                            return None;
                        }
                        for (i, a) in args.iter().enumerate() {
                            if i > 0 {
                                out.push_str(", ");
                            }
                            let _ = write!(out, "v_{}", a.0);
                        }
                        out.push_str(");\n");
                        // Refresh cached `(ptr, len)` shadows after any call that could resize/free a container.
                        // Never classify user-defined functions (`fn_map.contains_key`) by intrinsic name prefix!
                        let is_user_fn = fn_map.contains_key(callee.as_str());
                        let is_pure_user_fn =
                            is_user_fn && container_pure_fns.contains(callee.as_str());
                        let is_pure_or_elem_op = is_pure_user_fn
                            || (!is_user_fn
                                && matches!(
                                    callee.as_str(),
                                    "buf_get"
                                        | "buf_set"
                                        | "buf_len"
                                        | "buf_read_u32_le"
                                        | "buf_read_u32_be"
                                        | "buf_read_u64_le"
                                        | "buf_write_u32_le"
                                        | "buf_write_u32_be"
                                        | "buf_write_u64_le"
                                        | "buf_find_byte"
                                        | "buf_find_byte_range"
                                        | "buf_find_bytes_range"
                                        | "buf_parse_i64_range"
                                        | "buf_parse_f64_range_bits"
                                        | "arr_dot_f64_range_bits"
                                        | "buf_find_any3"
                                        | "buf_rfind_byte"
                                        | "buf_count_byte"
                                        | "buf_hash_fnv64"
                                        | "buf_hash_wyhash"
                                        | "buf_cmp"
                                        | "buf_find_sub"
                                        | "buf_reverse_range"
                                        | "buf_as_slice"
                                        | "arr_as_slice"
                                        | "str_as_bytes"
                                        | "buf_crc32"
                                        | "buf_crc32_range"
                                        | "slice_sub"
                                        | "slice_len_val"
                                        | "slice_find_byte"
                                        | "slice_find_any3"
                                        | "slice_parse_i64"
                                        | "slice_crc32"
                                        | "slice_eq_str"
                                        | "slice_starts_with_str"
                                        | "soa_get"
                                        | "soa_len"
                                        | "arr_get"
                                        | "arr_set"
                                        | "arr_len"
                                        | "vec_get"
                                        | "vec_set"
                                        | "vec_len"
                                        | "vec_sum"
                                        | "map_get"
                                        | "map_has"
                                        | "map_len"
                                        | "ushr"
                                        | "rotl32"
                                        | "rotr32"
                                        | "ctz64"
                                        | "clz64"
                                        | "rt_live_handles"
                                        | "rt_mem_stats"
                                ));
                        if !is_pure_or_elem_op {
                            let arg0_lid = args.first().and_then(|a| vreg_to_local.get(a)).copied();
                            let drop_lid = if callee == "__drop_handle" {
                                args.get(1).and_then(|a| vreg_to_local.get(a)).copied()
                            } else {
                                None
                            };
                            let may_touch_buf = (is_user_fn
                                && !buf_data_stable_fns.contains(callee.as_str()))
                                || matches!(
                                    callee.as_str(),
                                    "buf_push"
                                        | "buf_resize"
                                        | "buf_clear"
                                        | "buf_free"
                                        | "buf_push_buf"
                                        | "buf_push_str"
                                        | "buf_push_i64"
                                        | "buf_push_f64_bits"
                                        | "buf_push_hex_u8"
                                        | "buf_sha256_hex_range"
                                        | "regex_replace_all_buf"
                                        | "lz4_compress_buf"
                                        | "lz4_decompress_buf"
                                        | "df_to_arrow_ipc_buf"
                                        | "arr_filter_mask_f64"
                                        | "gpu_buf_read_to_buf"
                                        | "gpu_buf_download"
                                        | "buf_from_bytes"
                                        | "ws_recv_buf"
                                        | "web_ws_recv_buf"
                                        | "webpush_encrypt"
                                        | "base64_decode_to_buf"
                                        | "buf_read_file"
                                        | "buf_read_stdin"
                                        | "buf_readdir"
                                        | "buf_readdir_typed"
                                        | "net_read_buf"
                                        | "net_read_buf_nb"
                                        | "net_udp_recv"
                                        | "net_udp_recv_from"
                                        | "tls_read_buf"
                                        | "sqlite_col_to_buf"
                                        | "__drop_handle"
                                )
                                || (callee.starts_with("crypto_")
                                    && !matches!(
                                        callee.as_str(),
                                        "crypto_ct_eq_buf"
                                            | "crypto_ed25519_verify"
                                            | "crypto_p256_verify"
                                    ));
                            let may_touch_arr = (is_user_fn
                                && !arr_data_stable_fns.contains(callee.as_str()))
                                || matches!(
                                    callee.as_str(),
                                    "arr_push"
                                        | "arr_push4"
                                        | "arr_push5"
                                        | "arr_alloc_slice"
                                        | "arr_resize"
                                        | "arr_clear"
                                        | "arr_free"
                                        | "vec_push"
                                        | "vec_pop"
                                        | "vec_free"
                                        | "web_router_match_buf"
                                        | "regex_find_all_bounds_buf"
                                        | "regex_captures_bounds_buf"
                                        | "regex_captures_bounds_anchored_buf"
                                        | "net_poll_wait"
                                        | "buf_find_all_byte"
                                        | "arr_sort_f64"
                                        | "arr_argsort_f64"
                                        | "arr_take_f64"
                                        | "arr_cmp_f64"
                                        | "arr_cmp_scalar_f64"
                                        | "gpu_buf_read_to_arr_f32"
                                        | "gpu_buf_read_to_arr_f64"
                                        | "gpu_buf_read_to_arr_u64"
                                        | "df_col_to_arr_i64"
                                        | "df_col_to_arr_f64"
                                        | "__drop_handle"
                                );
                            let may_touch_arr_slots = (is_user_fn
                                && !arr_slot_stable_fns.contains(callee.as_str()))
                                || matches!(
                                    callee.as_str(),
                                    "arr_new"
                                        | "vec_new"
                                        | "vec_with_capacity"
                                        | "arr_free"
                                        | "vec_free"
                                        | "__drop_handle"
                                )
                                || callee.starts_with("closure_call");
                            let may_touch_map_slots = is_user_fn
                                || matches!(
                                    callee.as_str(),
                                    "map_new" | "map_with_capacity" | "map_free" | "__drop_handle"
                                );
                            let may_touch_soa_slots = is_user_fn
                                || matches!(
                                    callee.as_str(),
                                    "soa_new" | "soa_free" | "__drop_handle"
                                );
                            let may_touch_obj_slots = (is_user_fn
                                && !obj_slot_stable_fns.contains(callee.as_str()))
                                || matches!(
                                    callee.as_str(),
                                    "__obj_new" | "__obj_free" | "__drop_handle"
                                )
                                || callee.starts_with("closure_call");
                            if is_user_fn && !is_pure_user_fn {
                                bb_obj_field_arr_cache.clear();
                            }
                            if may_touch_buf {
                                let is_buf_alloc_only = !is_user_fn
                                    && matches!(
                                        callee.as_str(),
                                        "buf_read_file" | "buf_read_stdin" | "buf_readdir"
                                    );
                                let is_arg1_buf = !is_user_fn
                                    && matches!(
                                        callee.as_str(),
                                        "__drop_handle"
                                            | "net_read_buf"
                                            | "net_read_buf_nb"
                                            | "net_udp_recv"
                                            | "net_udp_recv_from"
                                            | "tls_read_buf"
                                            | "buf_readdir_typed"
                                    );
                                let multi_buf_out = !is_user_fn && callee.starts_with("crypto_");
                                let target_lid = if callee == "sqlite_col_to_buf" {
                                    args.get(2).and_then(|a| vreg_to_local.get(a)).copied()
                                } else if callee == "buf_sha256_hex_range" {
                                    args.get(3).and_then(|a| vreg_to_local.get(a)).copied()
                                } else if callee == "regex_replace_all_buf" {
                                    args.get(7).and_then(|a| vreg_to_local.get(a)).copied()
                                } else if is_arg1_buf {
                                    args.get(1).and_then(|a| vreg_to_local.get(a)).copied()
                                } else {
                                    arg0_lid
                                };
                                let has_unknown_crypto_arg = multi_buf_out
                                    && args.iter().any(|a| {
                                        !const_ints.contains_key(a)
                                            && !vreg_to_local.contains_key(a)
                                    });
                                // Prune `buf_shadows` and `arr_shadows` in huge non-hot functions (>120 BBs) where
                                // reloading shadows across 100+ call sites bloats the CFG and causes quadratic GCC LRA/DF time.
                                if !f.codegen_hints.hot && f.blocks.len() > 350 {
                                    buf_shadows.clear();
                                    arr_shadows.clear();
                                } else if !f.codegen_hints.hot && f.blocks.len() > 120 {
                                    let mut total_calls = 0usize;
                                    for bb in &f.blocks {
                                        for inst in &bb.insts {
                                            if let MirInst::Call { callee, .. } = inst
                                                && (fn_map.contains_key(callee.as_str())
                                                    || matches!(
                                                        callee.as_str(),
                                                        "buf_push"
                                                            | "buf_push_str"
                                                            | "buf_push_i64"
                                                            | "buf_push_buf"
                                                            | "buf_resize"
                                                            | "buf_clear"
                                                            | "net_read_buf"
                                                            | "net_read_buf_nb"
                                                            | "arr_push"
                                                            | "arr_resize"
                                                            | "arr_clear"
                                                            | "net_poll_wait"
                                                    ))
                                            {
                                                total_calls += 1;
                                            }
                                        }
                                    }
                                    if total_calls > 48 {
                                        if buf_shadows.len() * total_calls > 256 {
                                            buf_shadows.clear();
                                        }
                                        if arr_shadows.len() * total_calls > 256 {
                                            arr_shadows.clear();
                                        }
                                    }
                                }
                                for &lid in &buf_shadows {
                                    let must_refresh = if is_user_fn {
                                        !fresh_unique_bufs.contains(&lid)
                                    } else if is_buf_alloc_only {
                                        false
                                    } else if multi_buf_out {
                                        has_unknown_crypto_arg
                                            || args
                                                .iter()
                                                .any(|a| vreg_to_local.get(a) == Some(&lid))
                                            || !fresh_unique_bufs.contains(&lid)
                                    } else {
                                        match target_lid {
                                            Some(tlid) => {
                                                tlid == lid
                                                    || (!fresh_unique_bufs.contains(&lid)
                                                        && !fresh_unique_bufs.contains(&tlid))
                                            }
                                            // Fail closed: unknown handle origin may alias any local (incl. fresh_unique)!
                                            None => true,
                                        }
                                    };
                                    if !must_refresh {
                                        continue;
                                    }
                                    let buf_lk = if !is_hot_fn && f.blocks.len() > 48 {
                                        "tk_buf_lookup_cold"
                                    } else {
                                        "tk_buf_lookup"
                                    };
                                    let _ = writeln!(
                                        out,
                                        "    {{ TkBuf* _tb = {buf_lk}(l_{0}); l_{0}_ptr = _tb ? _tb->ptr : NULL; l_{0}_len = _tb ? _tb->len : 0; }}",
                                        lid.0
                                    );
                                }
                            }
                            if may_touch_arr {
                                let target_lid = if callee == "__drop_handle" {
                                    drop_lid
                                } else if callee == "web_router_match_buf" {
                                    args.get(5).and_then(|a| vreg_to_local.get(a)).copied()
                                } else if callee == "regex_find_all_bounds_buf" {
                                    args.get(4).and_then(|a| vreg_to_local.get(a)).copied()
                                } else if matches!(
                                    callee.as_str(),
                                    "regex_captures_bounds_buf"
                                        | "regex_captures_bounds_anchored_buf"
                                ) {
                                    args.get(5).and_then(|a| vreg_to_local.get(a)).copied()
                                } else if callee == "net_poll_wait" {
                                    // Mutates two output arrays (`args[1]` and `args[2]`).
                                    None
                                } else {
                                    arg0_lid
                                };
                                for &lid in &arr_shadows {
                                    let must_refresh = if is_user_fn {
                                        !fresh_unique_arrs.contains(&lid)
                                    } else {
                                        match target_lid {
                                            Some(tlid) => {
                                                tlid == lid
                                                    || (!fresh_unique_arrs.contains(&lid)
                                                        && !fresh_unique_arrs.contains(&tlid))
                                            }
                                            // Fail closed: unknown handle origin may alias any local (incl. fresh_unique)!
                                            None => true,
                                        }
                                    };
                                    if !must_refresh {
                                        continue;
                                    }
                                    let arr_lk = if !is_hot_fn && f.blocks.len() > 48 {
                                        "tk_arr_lookup_cold"
                                    } else {
                                        "tk_arr_lookup"
                                    };
                                    let _ = writeln!(
                                        out,
                                        "    {{ TkArr* _ta = {arr_lk}(l_{0}); l_{0}_ptr = _ta ? _ta->ptr : NULL; l_{0}_len = _ta ? _ta->len : 0; }}",
                                        lid.0
                                    );
                                }
                                if !may_touch_arr_slots {
                                    for &lid in &arr_ptr_shadows {
                                        if !is_flat_arr_ptr(lid) {
                                            continue;
                                        }
                                        let must_refresh = if is_user_fn {
                                            !fresh_unique_arr_ptrs.contains(&lid)
                                        } else {
                                            match target_lid {
                                                Some(tlid) => {
                                                    tlid == lid
                                                        || (!fresh_unique_arr_ptrs.contains(&lid)
                                                            && !fresh_unique_arr_ptrs
                                                                .contains(&tlid))
                                                }
                                                None => true,
                                            }
                                        };
                                        if !must_refresh {
                                            continue;
                                        }
                                        let _ = writeln!(
                                            out,
                                            "    l_{0}_dptr = l_{0}_arr ? l_{0}_arr->ptr : NULL; l_{0}_dlen = l_{0}_arr ? l_{0}_arr->len : 0;",
                                            lid.0
                                        );
                                    }
                                }
                                if use_flat_obj_field_ptrs {
                                    for &(olid, fidx) in &obj_field_arr_shadows {
                                        let _ = writeln!(
                                            out,
                                            "    l_{0}_f{1}_dptr = l_{0}_f{1}_arr ? l_{0}_f{1}_arr->ptr : NULL; l_{0}_f{1}_dlen = l_{0}_f{1}_arr ? l_{0}_f{1}_arr->len : 0;",
                                            olid.0, fidx
                                        );
                                    }
                                }
                            }
                            let dead_before_ret = matches!(bb.term, Terminator::Return(_))
                                && !bb.insts[inst_idx + 1..].iter().any(|ni| {
                                    matches!(
                                        ni,
                                        MirInst::Call { .. }
                                            | MirInst::LoadLocal(..)
                                            | MirInst::LoadPtr(..)
                                    )
                                });
                            let may_touch_obj_field_arr = may_touch_arr_slots
                                || may_touch_obj_slots
                                || (is_user_fn
                                    && !obj_field_arr_stable_fns.contains(callee.as_str()))
                                || callee == "__obj_set";
                            let mut overwritten_arr_in_bb = false;
                            if may_touch_arr_slots {
                                bb_arr_cache.clear();
                                bb_local_arr_cache.clear();
                                bb_obj_field_arr_cache.clear();
                                // Skip reload if a later call in this same basic block will
                                // unconditionally reload `arr_ptr_shadows` before any read/store.
                                overwritten_arr_in_bb =
                                    !dead_before_ret && !arr_ptr_shadows.is_empty() && {
                                        let mut ov = false;
                                        for ni in &bb.insts[inst_idx + 1..] {
                                            match ni {
                                                MirInst::StoreLocal { .. } => break,
                                                MirInst::Call { callee: nc, .. } => {
                                                    if matches!(
                                                        nc.as_str(),
                                                        "arr_len"
                                                            | "vec_len"
                                                            | "arr_get"
                                                            | "vec_get"
                                                            | "arr_set"
                                                            | "vec_set"
                                                            | "arr_push"
                                                            | "arr_push4"
                                                            | "arr_push5"
                                                            | "arr_alloc_slice"
                                                            | "vec_push"
                                                            | "arr_as_slice"
                                                            | "arr_as_mut_slice"
                                                    ) {
                                                        break;
                                                    }
                                                    let n_user = fn_map.contains_key(nc.as_str());
                                                    if (n_user
                                                        && !arr_slot_stable_fns
                                                            .contains(nc.as_str()))
                                                        || matches!(
                                                            nc.as_str(),
                                                            "arr_new"
                                                                | "vec_new"
                                                                | "vec_with_capacity"
                                                                | "arr_free"
                                                                | "vec_free"
                                                                | "__drop_handle"
                                                        )
                                                        || nc.starts_with("closure_call")
                                                    {
                                                        ov = true;
                                                        break;
                                                    }
                                                }
                                                _ => {}
                                            }
                                        }
                                        ov
                                    };
                            }
                            let do_arr_reload = may_touch_arr_slots
                                && !dead_before_ret
                                && !overwritten_arr_in_bb
                                && !arr_ptr_shadows.is_empty();
                            let do_ofa_reload = !dead_before_ret
                                && may_touch_obj_field_arr
                                && !obj_field_arr_shadows.is_empty();
                            let need_arr_gen_sample = do_arr_reload || do_ofa_reload;
                            if need_arr_gen_sample {
                                out.push_str("    { uint64_t _tk_ag = tk_arr_table_gen_load();\n");
                            }
                            if do_arr_reload {
                                out.push_str(
                                    "    if (__builtin_expect(_tk_ag != _tk_arr_gen, 0)) {\n",
                                );
                                for &lid in &arr_ptr_shadows {
                                    let _ = writeln!(
                                        out,
                                        "        l_{0}_arr = tk_arr_lookup_cold(l_{0});",
                                        lid.0
                                    );
                                    if is_flat_arr_ptr(lid) && !may_touch_arr {
                                        let _ = writeln!(
                                            out,
                                            "        l_{0}_dptr = l_{0}_arr ? l_{0}_arr->ptr : NULL; l_{0}_dlen = l_{0}_arr ? l_{0}_arr->len : 0;",
                                            lid.0
                                        );
                                    }
                                }
                                out.push_str("    }\n");
                                if may_touch_arr {
                                    for &lid in &arr_ptr_shadows {
                                        if !is_flat_arr_ptr(lid) {
                                            continue;
                                        }
                                        if is_user_fn && fresh_unique_arr_ptrs.contains(&lid) {
                                            continue;
                                        }
                                        let _ = writeln!(
                                            out,
                                            "    l_{0}_dptr = l_{0}_arr ? l_{0}_arr->ptr : NULL; l_{0}_dlen = l_{0}_arr ? l_{0}_arr->len : 0;",
                                            lid.0
                                        );
                                    }
                                }
                            }
                            if may_touch_obj_slots {
                                bb_obj_field_arr_cache.clear();
                                if !dead_before_ret && !obj_shadows.is_empty() {
                                    let mut cond =
                                        String::from("tk_obj_table_gen_load() != _tk_obj_gen");
                                    for &olid in &obj_shadows {
                                        if f.locals
                                            .get(olid.0 as usize)
                                            .is_some_and(|loc| loc.is_inout_ptr)
                                        {
                                            let _ = write!(
                                                cond,
                                                " || (l_{0} ? *l_{0} : 0) != l_{0}_oh",
                                                olid.0
                                            );
                                        }
                                    }
                                    let _ =
                                        writeln!(out, "    if (__builtin_expect({cond}, 0)) {{");
                                    out.push_str(
                                        "        _tk_obj_gen = tk_obj_table_gen_load();\n",
                                    );
                                    for &olid in &obj_shadows {
                                        if f.locals
                                            .get(olid.0 as usize)
                                            .is_some_and(|loc| loc.is_inout_ptr)
                                        {
                                            let _ = writeln!(
                                                out,
                                                "        {{ int64_t _oh = l_{0} ? *l_{0} : 0; l_{0}_oh = _oh; TkObj* _to = _oh ? tk_obj_lookup_cold(_oh) : NULL; l_{0}_flds = tk_obj_fields_ptr(_to); l_{0}_flen = _to ? _to->len : 0; }}",
                                                olid.0
                                            );
                                        } else {
                                            let _ = writeln!(
                                                out,
                                                "        {{ TkObj* _to = tk_obj_lookup_cold(l_{0}); l_{0}_flds = tk_obj_fields_ptr(_to); l_{0}_flen = _to ? _to->len : 0; }}",
                                                olid.0
                                            );
                                        }
                                    }
                                    out.push_str("    }\n");
                                }
                            }
                            if !dead_before_ret
                                && (may_touch_buf || may_touch_obj_slots || callee == "__obj_set")
                                && !obj_field_buf_shadows.is_empty()
                            {
                                let mut cond =
                                    String::from("tk_buf_table_gen_load() != _tk_buf_gen");
                                for &(olid, fidx) in &obj_field_buf_shadows {
                                    let _ = write!(
                                        cond,
                                        " || ((l_{0}_flds && {1}LL < l_{0}_flen) ? l_{0}_flds[{1}] : 0) != l_{0}_f{1}_bh",
                                        olid.0, fidx
                                    );
                                }
                                let _ = writeln!(out, "    if (__builtin_expect({cond}, 0)) {{");
                                out.push_str("        _tk_buf_gen = tk_buf_table_gen_load();\n");
                                for &(olid, fidx) in &obj_field_buf_shadows {
                                    if use_flat_obj_field_ptrs {
                                        let _ = writeln!(
                                            out,
                                            "        {{ int64_t _fh = (l_{0}_flds && {1}LL < l_{0}_flen) ? l_{0}_flds[{1}] : 0; l_{0}_f{1}_bh = _fh; l_{0}_f{1}_buf = _fh ? tk_buf_lookup_cold(_fh) : NULL; l_{0}_f{1}_bptr = l_{0}_f{1}_buf ? l_{0}_f{1}_buf->ptr : NULL; l_{0}_f{1}_blen = l_{0}_f{1}_buf ? l_{0}_f{1}_buf->len : 0; }}",
                                            olid.0, fidx
                                        );
                                    } else {
                                        let _ = writeln!(
                                            out,
                                            "        {{ int64_t _fh = (l_{0}_flds && {1}LL < l_{0}_flen) ? l_{0}_flds[{1}] : 0; l_{0}_f{1}_bh = _fh; l_{0}_f{1}_buf = _fh ? tk_buf_lookup_cold(_fh) : NULL; }}",
                                            olid.0, fidx
                                        );
                                    }
                                }
                                out.push_str("    }\n");
                            }
                            if do_ofa_reload {
                                let mut cond = String::from("_tk_ag != _tk_arr_gen");
                                for &(olid, fidx) in &obj_field_arr_shadows {
                                    let _ = write!(
                                        cond,
                                        " || ((l_{0}_flds && {1}LL < l_{0}_flen) ? l_{0}_flds[{1}] : 0) != l_{0}_f{1}_ah",
                                        olid.0, fidx
                                    );
                                }
                                let _ = writeln!(out, "    if (__builtin_expect({cond}, 0)) {{");
                                for &(olid, fidx) in &obj_field_arr_shadows {
                                    if use_flat_obj_field_ptrs {
                                        let _ = writeln!(
                                            out,
                                            "        {{ int64_t _fh = (l_{0}_flds && {1}LL < l_{0}_flen) ? l_{0}_flds[{1}] : 0; l_{0}_f{1}_ah = _fh; l_{0}_f{1}_arr = _fh ? tk_arr_lookup_cold(_fh) : NULL; l_{0}_f{1}_dptr = l_{0}_f{1}_arr ? l_{0}_f{1}_arr->ptr : NULL; l_{0}_f{1}_dlen = l_{0}_f{1}_arr ? l_{0}_f{1}_arr->len : 0; }}",
                                            olid.0, fidx
                                        );
                                    } else {
                                        let _ = writeln!(
                                            out,
                                            "        {{ int64_t _fh = (l_{0}_flds && {1}LL < l_{0}_flen) ? l_{0}_flds[{1}] : 0; l_{0}_f{1}_ah = _fh; l_{0}_f{1}_arr = _fh ? tk_arr_lookup_cold(_fh) : NULL; }}",
                                            olid.0, fidx
                                        );
                                    }
                                }
                                out.push_str("    }\n");
                            }
                            if need_arr_gen_sample {
                                if !overwritten_arr_in_bb {
                                    out.push_str(
                                        "    if (__builtin_expect(_tk_ag != _tk_arr_gen, 0)) _tk_arr_gen = _tk_ag;\n",
                                    );
                                }
                                out.push_str("    }\n");
                            }
                            if may_touch_map_slots {
                                for &lid in &map_shadows {
                                    let _ = writeln!(
                                        out,
                                        "    l_{0}_map = tk_map_lookup(l_{0});",
                                        lid.0
                                    );
                                }
                            }
                            if may_touch_soa_slots {
                                for &lid in &soa_shadows {
                                    let _ = writeln!(
                                        out,
                                        "    l_{0}_soa = tk_soa_lookup(l_{0});",
                                        lid.0
                                    );
                                }
                            }
                        }
                    }
                    MirInst::Assume(v) => {
                        let _ = writeln!(out, "    if (!v_{}) __builtin_unreachable();", v.0);
                    }
                    MirInst::Assert { cond, line } => {
                        let _ = writeln!(
                            out,
                            "    if (__builtin_expect(!v_{}, 0)) tk_assert_fail({line}LL);",
                            cond.0
                        );
                    }
                    MirInst::AssertEq { lhs, rhs, line } => {
                        let _ = writeln!(
                            out,
                            "    if (__builtin_expect(v_{} != v_{}, 0)) tk_assert_eq_fail(v_{}, v_{}, {line}LL);",
                            lhs.0, rhs.0, lhs.0, rhs.0
                        );
                    }
                    MirInst::ClockNow(d) => {
                        let _ = writeln!(out, "    v_{} = (int64_t)tk_rt_clock_now_ns();", d.0);
                    }
                    MirInst::ClockSleep(_) | MirInst::TraceEnd(_) => {}
                    MirInst::RandNext(d) => {
                        let _ = writeln!(out, "    v_{} = (int64_t)tk_c11_rand_u64();", d.0);
                    }
                    MirInst::TraceBegin(d, _) => {
                        let _ = writeln!(out, "    v_{} = 1LL;", d.0);
                    }
                    MirInst::PrintStr(s) => {
                        let esc = escape_c_str_bytes(s.as_bytes());
                        let _ = writeln!(out, "    puts(\"{esc}\");");
                    }
                    MirInst::PrintInt(v) => {
                        let _ = writeln!(out, "    printf(\"%lld\\n\", (long long)v_{});", v.0);
                    }
                    MirInst::PrintFloat(v) => {
                        let _ = writeln!(out, "    printf(\"%g\\n\", v_{});", v.0);
                    }
                    _ => return None,
                }
            }
        }
        let mut bb_term = String::new();
        let mut bb_disp_cgoto: Option<String> = None;
        {
            let out = &mut bb_term;
            match &bb.term {
                Terminator::Jump(t) => {
                    if let Some(hdr_id) = fstr_loop_resets.get(&(bb.id, *t)) {
                        let _ = writeln!(out, "    tk_fstr_arena_reset(_fm_{});", hdr_id.0);
                    }
                    let _ = writeln!(out, "    goto bb_{};", t.0);
                }
                Terminator::Branch {
                    cond,
                    then_bb,
                    else_bb,
                } => {
                    let then_cold = cold_blocks.contains(then_bb);
                    let else_cold = cold_blocks.contains(else_bb);
                    if then_cold && !else_cold {
                        let _ = writeln!(
                            out,
                            "    if (__builtin_expect(v_{} != 0, 0)) goto bb_{}; else goto bb_{};",
                            cond.0, then_bb.0, else_bb.0
                        );
                    } else if else_cold && !then_cold {
                        let _ = writeln!(
                            out,
                            "    if (__builtin_expect(v_{} != 0, 1)) goto bb_{}; else goto bb_{};",
                            cond.0, then_bb.0, else_bb.0
                        );
                    } else {
                        let _ = writeln!(
                            out,
                            "    if (v_{}) goto bb_{}; else goto bb_{};",
                            cond.0, then_bb.0, else_bb.0
                        );
                    }
                }
                Terminator::SwitchInt {
                    scrutinee,
                    targets,
                    otherwise,
                } => {
                    let mut seen_cases: BTreeSet<i64> = BTreeSet::new();
                    let mut unique_cases: Vec<(i64, tektite_mir::BlockId)> =
                        Vec::with_capacity(targets.len());
                    for &(val, tb) in targets {
                        if seen_cases.insert(val) {
                            unique_cases.push((val, tb));
                        }
                    }
                    let dense_range = if unique_cases.len() >= 8 {
                        let min_v = unique_cases.iter().map(|(v, _)| *v).min().unwrap_or(0);
                        let max_v = unique_cases.iter().map(|(v, _)| *v).max().unwrap_or(0);
                        max_v
                            .checked_sub(min_v)
                            .filter(|&span| (0..=511).contains(&span))
                            .map(|span| (min_v, (span + 1) as usize))
                    } else {
                        None
                    };
                    if let Some((min_v, table_len)) = dense_range {
                        let is_hoisted = hoisted_jt_blocks.contains(&bb.id);
                        out.push_str("#if defined(__GNUC__) && !defined(__STRICT_ANSI__) && !defined(__wasm__)\n");
                        if !is_hoisted {
                            let mut slots = vec![otherwise.0; table_len];
                            for &(val, tb) in &unique_cases {
                                slots[(val - min_v) as usize] = tb.0;
                            }
                            let _ = writeln!(
                                out,
                                "    {{ static const void* const tk_jt_{}[{table_len}] = {{",
                                bb.id.0
                            );
                            out.push_str("        ");
                            for (i, &bid) in slots.iter().enumerate() {
                                if i > 0 {
                                    out.push_str(", ");
                                }
                                let _ = write!(out, "&&bb_{bid}");
                            }
                            out.push_str("\n    };\n");
                        } else {
                            out.push_str("    {\n");
                        }
                        let mut cgoto_snippet = String::new();
                        if min_v == 0 {
                            let _ = writeln!(
                                cgoto_snippet,
                                "    uint64_t tk_sw_{} = (uint64_t)v_{};",
                                bb.id.0, scrutinee.0
                            );
                        } else if min_v == i64::MIN {
                            let _ = writeln!(
                                cgoto_snippet,
                                "    uint64_t tk_sw_{} = (uint64_t)v_{} - (uint64_t)(-9223372036854775807LL - 1LL);",
                                bb.id.0, scrutinee.0
                            );
                        } else {
                            let _ = writeln!(
                                cgoto_snippet,
                                "    uint64_t tk_sw_{} = (uint64_t)v_{} - (uint64_t)({min_v}LL);",
                                bb.id.0, scrutinee.0
                            );
                        }
                        let _ = writeln!(
                            cgoto_snippet,
                            "    if (__builtin_expect(tk_sw_{0} < {table_len}ULL, 1)) {{ const void* _tk_jt_tgt_{0} = tk_jt_{0}[tk_sw_{0}]; __asm__ volatile(\"\" : \"+r\"(_tk_jt_tgt_{0})); goto *_tk_jt_tgt_{0}; }}",
                            bb.id.0
                        );
                        let _ = writeln!(cgoto_snippet, "    goto bb_{};", otherwise.0);
                        out.push_str(&cgoto_snippet);
                        out.push_str("    }\n#else\n");
                        if is_hoisted {
                            bb_disp_cgoto = Some(cgoto_snippet);
                        }
                    }
                    let _ = writeln!(out, "    switch (v_{}) {{", scrutinee.0);
                    for &(val, tb) in &unique_cases {
                        if val == i64::MIN {
                            let _ = writeln!(
                                out,
                                "    case (-9223372036854775807LL - 1LL): goto bb_{};",
                                tb.0
                            );
                        } else {
                            let _ = writeln!(out, "    case {val}LL: goto bb_{};", tb.0);
                        }
                    }
                    let _ = writeln!(out, "    default: goto bb_{};", otherwise.0);
                    out.push_str("    }\n");
                    if dense_range.is_some() {
                        out.push_str("#endif\n");
                    }
                }
                Terminator::Return(opt) => {
                    if f.ret_ty == MirType::Void {
                        out.push_str("    return;\n");
                    } else if let Some(v) = opt {
                        let _ = writeln!(out, "    return v_{};", v.0);
                    } else if is_exp
                        && let MirType::Struct(sn) = &f.ret_ty
                        && is_repr_c_value_struct(sn, structs)
                    {
                        let _ = writeln!(out, "    return ({sn}){{0}};");
                    } else if matches!(f.ret_ty, MirType::Slice(_)) {
                        out.push_str("    return (TkSlice){NULL, 0};\n");
                    } else if matches!(f.ret_ty, MirType::Ptr | MirType::BitStruct(_)) {
                        out.push_str("    return NULL;\n");
                    } else if f.ret_ty == MirType::F64 {
                        out.push_str("    return 0.0;\n");
                    } else {
                        out.push_str("    return 0;\n");
                    }
                }
            }
        }
        emitted_blocks.push((bb.id, bb_body, bb_term, bb_disp_cgoto));
    }
    // Assemble emitted blocks, splicing direct-threaded dispatch tails into VM switch arms!
    let mut latch_threaded_tail: BTreeMap<
        tektite_mir::BlockId,
        (BTreeSet<tektite_mir::BlockId>, String, usize, bool, bool),
    > = BTreeMap::new();
    for tv in &threaded_vm_loops {
        let latch_body = match tv.latch_id {
            Some(lid) => emitted_blocks
                .iter()
                .find(|(id, _, _, _)| *id == lid)
                .map(|(_, b, _, _)| b.as_str()),
            None => Some(""),
        };
        let disp_entry = emitted_blocks
            .iter()
            .find(|(id, _, _, _)| *id == tv.disp_id);
        let mut step_bodies: Vec<(&str, &ThreadedVmStep)> = Vec::with_capacity(tv.steps.len());
        let mut all_steps_ok = true;
        for step in &tv.steps {
            let sid = match step {
                ThreadedVmStep::Guard(g) => g.bb_id,
                ThreadedVmStep::Pass(id) => *id,
            };
            if let Some((_, sb, _, _)) = emitted_blocks.iter().find(|(id, _, _, _)| *id == sid) {
                step_bodies.push((sb.as_str(), step));
            } else {
                all_steps_ok = false;
                break;
            }
        }
        if all_steps_ok && let (Some(lb), Some((_, db, _, Some(cg)))) = (latch_body, disp_entry) {
            let mut tail = String::new();
            tail.push_str(
                "#if defined(__GNUC__) && !defined(__STRICT_ANSI__) && !defined(__wasm__)\n    {\n",
            );
            tail.push_str(lb);
            for (sb, step) in &step_bodies {
                tail.push_str(sb);
                if let ThreadedVmStep::Guard(g) = step {
                    if g.hot_on_then {
                        let _ = writeln!(
                            tail,
                            "    if (__builtin_expect(!v_{}, 0)) goto bb_{};",
                            g.cond_vreg.0, g.cold_id.0
                        );
                    } else {
                        let _ = writeln!(
                            tail,
                            "    if (__builtin_expect(v_{}, 0)) goto bb_{};",
                            g.cond_vreg.0, g.cold_id.0
                        );
                    }
                }
            }
            tail.push_str(db);
            tail.push_str(cg);
            tail.push_str("    }\n#else\n");
            let _ = writeln!(tail, "    goto bb_{};", tv.target_id.0);
            tail.push_str("#endif\n");
            let mut excl = BTreeSet::new();
            excl.insert(tektite_mir::BlockId(0));
            if let Some(lid) = tv.latch_id {
                excl.insert(lid);
            }
            for step in &tv.steps {
                match step {
                    ThreadedVmStep::Guard(g) => {
                        excl.insert(g.bb_id);
                    }
                    ThreadedVmStep::Pass(id) => {
                        excl.insert(*id);
                    }
                }
            }
            excl.insert(tv.disp_id);
            let eff_max_sites = if tv.giant_fn {
                let tail_lines = tail.lines().count().max(1);
                tv.max_splice_sites.min((2048 / tail_lines).clamp(24, 96))
            } else {
                tv.max_splice_sites
            };
            latch_threaded_tail.insert(
                tv.target_id,
                (
                    excl,
                    tail,
                    eff_max_sites,
                    tv.allow_branch_splice,
                    tv.giant_fn,
                ),
            );
        }
    }
    // Compute exact emitted-C single-BB VReg coloring + prune unused VReg decls.
    let mut skip_color_bids: BTreeSet<tektite_mir::BlockId> = BTreeSet::new();
    for tv in &threaded_vm_loops {
        for step in &tv.steps {
            match step {
                ThreadedVmStep::Guard(g) => {
                    skip_color_bids.insert(g.bb_id);
                }
                ThreadedVmStep::Pass(id) => {
                    skip_color_bids.insert(*id);
                }
            }
        }
        skip_color_bids.insert(tv.disp_id);
    }
    let (vreg_color, used_vregs, max_tv_i64, max_tv_f64) =
        compute_emitted_vreg_colors(&emitted_blocks, &f.blocks, &vtypes, &skip_color_bids);
    let mut vreg_decls = String::new();
    for slot in 0..max_tv_i64 {
        let _ = writeln!(vreg_decls, "    int64_t _tv_i64_{slot} = 0;");
    }
    for slot in 0..max_tv_f64 {
        let _ = writeln!(vreg_decls, "    double _tv_f64_{slot} = 0.0;");
    }
    for (vr, (ty, is_ptr)) in &vtypes {
        if *ty == MirType::Void {
            continue;
        }
        let idx = vr.0 as usize;
        if idx >= used_vregs.len() || !used_vregs[idx] {
            continue;
        }
        if vreg_color.get(idx).is_some_and(|c| c.is_some()) {
            continue;
        }
        let is_val_struct = !*is_ptr
            && is_exp
            && matches!(ty, MirType::Struct(sn) if is_repr_c_value_struct(sn, structs));
        let init = if is_val_struct {
            "{0}"
        } else if *is_ptr || matches!(ty, MirType::BitStruct(_) | MirType::Ptr) {
            "NULL"
        } else if matches!(ty, MirType::Slice(_)) {
            "{NULL, 0}"
        } else if *ty == MirType::F64 || *ty == MirType::F32 {
            "0.0"
        } else if *ty == MirType::F64x2 {
            "{0.0, 0.0}"
        } else if *ty == MirType::I64x2 {
            "{0, 0}"
        } else {
            "0"
        };
        let _ = writeln!(
            vreg_decls,
            "    {} v_{} = {init};",
            c_ty_for_fn(ty, *is_ptr, is_exp, structs),
            vr.0
        );
    }
    out.insert_str(vreg_decl_pos, &vreg_decls);

    let mut spliced_counts: BTreeMap<tektite_mir::BlockId, usize> = BTreeMap::new();
    let has_vreg_colors = max_tv_i64 > 0 || max_tv_f64 > 0;
    let push_c_frag = |frag: &str, dst: &mut String| {
        if has_vreg_colors {
            rewrite_colored_vregs(frag, &vreg_color, dst);
        } else {
            dst.push_str(frag);
        }
    };
    for (bi, (bid, body, term, _)) in emitted_blocks.into_iter().enumerate() {
        let _ = writeln!(out, "bb_{}:;", bid.0);
        push_c_frag(&body, out);
        match f.blocks[bi].term {
            Terminator::Jump(t)
                if !fstr_loop_resets.contains_key(&(bid, t))
                    && latch_threaded_tail
                        .get(&t)
                        .is_some_and(|(excl, _, _, _, _)| !excl.contains(&bid)) =>
            {
                let (_, tail, max_sites, _, giant_fn) = &latch_threaded_tail[&t];
                // In giant dispatchers (>300 BBs), only splice compact hot-path opcode
                // exits without out-of-line function calls so code size stays L1i/L2-friendly
                // and GCC keeps per-arm indirect jumps without spilling into a trampoline.
                let is_hot_compact_exit = !*giant_fn
                    || (f.blocks[bi].insts.len() <= 64
                        && !f.blocks[bi].insts.iter().any(|inst| match inst {
                            MirInst::Call { callee, .. } => {
                                let c = callee.as_str();
                                !(c.starts_with("ptr_")
                                    || c.starts_with("arr_get")
                                    || c.starts_with("arr_set")
                                    || c == "arr_len"
                                    || c == "arr_raw_ptr"
                                    || c.starts_with("buf_get")
                                    || c.starts_with("buf_set")
                                    || c == "buf_len"
                                    || c.starts_with("f64_")
                                    || c.starts_with("i64_"))
                            }
                            _ => false,
                        }));
                let cnt = spliced_counts.entry(t).or_insert(0);
                if is_hot_compact_exit && *cnt < *max_sites {
                    *cnt += 1;
                    let site_id = *cnt;
                    let uniq_tail = tail.replace(
                        "__asm__ volatile(\"\"",
                        &format!("__asm__ volatile(\"# tk_td_{site_id}\""),
                    );
                    push_c_frag(&uniq_tail, out);
                } else {
                    push_c_frag(&term, out);
                }
            }
            Terminator::Branch {
                cond,
                then_bb,
                else_bb,
            } if then_bb != else_bb => {
                let can_splice_then = !fstr_loop_resets.contains_key(&(bid, then_bb))
                    && latch_threaded_tail
                        .get(&then_bb)
                        .is_some_and(|(excl, _, _, allow_br, _)| *allow_br && !excl.contains(&bid));
                let can_splice_else = !fstr_loop_resets.contains_key(&(bid, else_bb))
                    && latch_threaded_tail
                        .get(&else_bb)
                        .is_some_and(|(excl, _, _, allow_br, _)| *allow_br && !excl.contains(&bid));
                if can_splice_then && !can_splice_else {
                    let (_, tail, max_sites, _, _) = &latch_threaded_tail[&then_bb];
                    let cnt = spliced_counts.entry(then_bb).or_insert(0);
                    if *cnt < *max_sites {
                        *cnt += 1;
                        let site_id = *cnt;
                        let uniq_tail = tail.replace(
                            "__asm__ volatile(\"\"",
                            &format!("__asm__ volatile(\"# tk_td_{site_id}\""),
                        );
                        let cond_s = vreg_color.get(cond.0 as usize).and_then(|c| c.as_deref());
                        if let Some(cs) = cond_s {
                            let _ = writeln!(out, "    if ({cs}) {{");
                        } else {
                            let _ = writeln!(out, "    if (v_{}) {{", cond.0);
                        }
                        push_c_frag(&uniq_tail, out);
                        let _ = writeln!(out, "    }} else goto bb_{};", else_bb.0);
                    } else {
                        push_c_frag(&term, out);
                    }
                } else if can_splice_else && !can_splice_then {
                    let (_, tail, max_sites, _, _) = &latch_threaded_tail[&else_bb];
                    let cnt = spliced_counts.entry(else_bb).or_insert(0);
                    if *cnt < *max_sites {
                        *cnt += 1;
                        let site_id = *cnt;
                        let uniq_tail = tail.replace(
                            "__asm__ volatile(\"\"",
                            &format!("__asm__ volatile(\"# tk_td_{site_id}\""),
                        );
                        let cond_s = vreg_color.get(cond.0 as usize).and_then(|c| c.as_deref());
                        if let Some(cs) = cond_s {
                            let _ = writeln!(out, "    if (!{cs}) {{");
                        } else {
                            let _ = writeln!(out, "    if (!v_{}) {{", cond.0);
                        }
                        push_c_frag(&uniq_tail, out);
                        let _ = writeln!(out, "    }} else goto bb_{};", then_bb.0);
                    } else {
                        push_c_frag(&term, out);
                    }
                } else {
                    push_c_frag(&term, out);
                }
            }
            _ => {
                push_c_frag(&term, out);
            }
        }
    }
    // Hoist thread-local array/buffer handle tables once per function prologue whenever a
    // function performs >= 4 table lookups (eliminates hundreds/thousands of repeated `%fs:`
    // TLS loads inside large VM dispatchers like `vm_run_until` and shrinks code size).
    {
        const ARR_SITES: [(&str, &str); 8] = [
            ("tk_arr_lookup(", "tk_arr_lookup_c(_tk_atc, "),
            ("tk_arr_get(", "tk_arr_get_c(_tk_atc, "),
            ("tk_arr_set(", "tk_arr_set_c(_tk_atc, "),
            ("tk_arr_len(", "tk_arr_len_c(_tk_atc, "),
            ("tk_arr_push(", "tk_arr_push_c(_tk_atc, "),
            ("tk_arr_push4(", "tk_arr_push4_c(_tk_atc, "),
            ("tk_arr_push5(", "tk_arr_push5_c(_tk_atc, "),
            ("tk_arr_raw_ptr(", "tk_arr_raw_ptr_c(_tk_atc, "),
        ];
        const BUF_SITES: [(&str, &str); 5] = [
            ("tk_buf_lookup(", "tk_buf_lookup_c(_tk_btc, "),
            ("tk_buf_get(", "tk_buf_get_c(_tk_btc, "),
            ("tk_buf_set(", "tk_buf_set_c(_tk_btc, "),
            ("tk_buf_len(", "tk_buf_len_c(_tk_btc, "),
            ("tk_buf_push(", "tk_buf_push_c(_tk_btc, "),
        ];
        let body_slice = &out[vreg_decl_pos..];
        let arr_hits: usize = ARR_SITES
            .iter()
            .map(|(pat, _)| body_slice.matches(pat).count())
            .sum();
        let buf_hits: usize = BUF_SITES
            .iter()
            .map(|(pat, _)| body_slice.matches(pat).count())
            .sum();
        if arr_hits >= 4 || buf_hits >= 4 {
            let mut rewritten = body_slice.to_string();
            let mut prologue = String::new();
            if arr_hits >= 4 {
                prologue.push_str("    const TkArrTblCache _tk_atc = tk_arr_tbl_cache_load();\n");
                for (pat, rep) in ARR_SITES {
                    if rewritten.contains(pat) {
                        rewritten = rewritten.replace(pat, rep);
                    }
                }
            }
            if buf_hits >= 4 {
                prologue.push_str("    const TkBufTblCache _tk_btc = tk_buf_tbl_cache_load();\n");
                for (pat, rep) in BUF_SITES {
                    if rewritten.contains(pat) {
                        rewritten = rewritten.replace(pat, rep);
                    }
                }
            }
            out.truncate(vreg_decl_pos);
            out.push_str(&prologue);
            out.push_str(&rewritten);
        }
    }
    out.push_str("}\n\n");
    if ib_fast_proof.is_none() && f.export.is_some() {
        let wasm_ret_ty = wasm_export_c_ty(&f.ret_ty, f.abi_ret_ty.as_ref(), false, structs);
        let _ = writeln!(out, "#ifdef __wasm__");
        let _ = writeln!(out, "__attribute__((export_name(\"{}\"), used))", f.name);
        let _ = write!(
            out,
            "{wasm_ret_ty} tk_wasm_export_{}(",
            c_symbol_name(&f.name)
        );
        for (i, p) in f.params.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            let is_ptr = f
                .locals
                .get(p.local.0 as usize)
                .is_some_and(|l| l.is_inout_ptr);
            let _ = write!(
                out,
                "{} p_{}",
                wasm_export_c_ty(&p.ty, f.abi_param_tys.get(i), is_ptr, structs),
                p.local.0
            );
        }
        if f.params.is_empty() {
            out.push_str("void");
        }
        out.push_str(") {\n    ");
        if wasm_ret_ty != "void" {
            let _ = write!(out, "return ({wasm_ret_ty})");
        }
        let _ = write!(out, "{emitted_fn_name}(");
        for (i, p) in f.params.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            let is_ptr = f
                .locals
                .get(p.local.0 as usize)
                .is_some_and(|l| l.is_inout_ptr);
            let internal_ty = c_ty_for_fn(&p.ty, is_ptr, is_exp, structs);
            let _ = write!(out, "({internal_ty})p_{}", p.local.0);
        }
        out.push_str(");\n}\n#endif\n\n");
    }
    if !fast_preamble.is_empty() {
        parent_out.push_str(&fast_preamble);
    }
    parent_out.push_str(&fn_buf);
    Some(())
}

fn mir_inst_dst(inst: &MirInst) -> Option<VReg> {
    match inst {
        MirInst::ConstInt(d, _)
        | MirInst::ConstFloat(d, _)
        | MirInst::ConstBool(d, _)
        | MirInst::ConstStr(d, _)
        | MirInst::ConstAsset { dst: d, .. }
        | MirInst::FnAddr(d, _)
        | MirInst::LoadLocal(d, _)
        | MirInst::AddrOfLocal(d, _)
        | MirInst::LoadPtr(d, _, _)
        | MirInst::BinOp(d, _, _, _)
        | MirInst::UnaryOp(d, _, _)
        | MirInst::CastIntToFloat(d, _)
        | MirInst::CastFloatToInt(d, _)
        | MirInst::F64ToBits(d, _)
        | MirInst::I64ToF64Bits(d, _)
        | MirInst::Sqrt(d, _)
        | MirInst::Fabs(d, _)
        | MirInst::SimdSplatF64(d, _)
        | MirInst::SimdSplatI64(d, _)
        | MirInst::SimdLoadF64x2 { dst: d, .. }
        | MirInst::SimdLoadI64x2 { dst: d, .. }
        | MirInst::SimdBinOp(d, _, _, _)
        | MirInst::SimdReduceAddF64(d, _)
        | MirInst::SimdReduceAddI64(d, _)
        | MirInst::SliceLen(d, _)
        | MirInst::SliceLoad { dst: d, .. }
        | MirInst::SliceRangeEq { dst: d, .. }
        | MirInst::BitStructView { dst: d, .. }
        | MirInst::BitStructFieldLoad { dst: d, .. }
        | MirInst::ConstArrayLoad { dst: d, .. }
        | MirInst::EmbedBytes { dst: d, .. }
        | MirInst::StructConstruct { dst: d, .. }
        | MirInst::StructField { dst: d, .. }
        | MirInst::ClockNow(d)
        | MirInst::RandNext(d)
        | MirInst::TraceBegin(d, _)
        | MirInst::ParquetVwap { dst: d, .. } => Some(*d),
        MirInst::Call { dst, .. } => *dst,
        MirInst::StoreLocal(_, _)
        | MirInst::StorePtr(_, _)
        | MirInst::SliceStore { .. }
        | MirInst::Assume(_)
        | MirInst::Assert { .. }
        | MirInst::AssertEq { .. }
        | MirInst::ClockSleep(_)
        | MirInst::TraceEnd(_)
        | MirInst::PrintStr(_)
        | MirInst::PrintInt(_)
        | MirInst::PrintFloat(_) => None,
    }
}

fn mir_inst_uses_vreg(inst: &MirInst, target: VReg) -> bool {
    match inst {
        MirInst::ConstInt(_, _)
        | MirInst::ConstFloat(_, _)
        | MirInst::ConstBool(_, _)
        | MirInst::ConstStr(_, _)
        | MirInst::ConstAsset { .. }
        | MirInst::FnAddr(_, _)
        | MirInst::LoadLocal(_, _)
        | MirInst::AddrOfLocal(_, _)
        | MirInst::SliceLen(_, _)
        | MirInst::BitStructView { .. }
        | MirInst::EmbedBytes { .. }
        | MirInst::ClockNow(_)
        | MirInst::RandNext(_)
        | MirInst::TraceBegin(_, _)
        | MirInst::TraceEnd(_)
        | MirInst::PrintStr(_) => false,
        MirInst::StoreLocal(_, s)
        | MirInst::LoadPtr(_, s, _)
        | MirInst::UnaryOp(_, _, s)
        | MirInst::CastIntToFloat(_, s)
        | MirInst::CastFloatToInt(_, s)
        | MirInst::F64ToBits(_, s)
        | MirInst::I64ToF64Bits(_, s)
        | MirInst::Sqrt(_, s)
        | MirInst::Fabs(_, s)
        | MirInst::SimdSplatF64(_, s)
        | MirInst::SimdSplatI64(_, s)
        | MirInst::SimdLoadF64x2 { idx: s, .. }
        | MirInst::SimdLoadI64x2 { idx: s, .. }
        | MirInst::SimdReduceAddF64(_, s)
        | MirInst::SimdReduceAddI64(_, s)
        | MirInst::SliceLoad { idx: s, .. }
        | MirInst::BitStructFieldLoad { base_ptr: s, .. }
        | MirInst::ConstArrayLoad { idx: s, .. }
        | MirInst::StructField { base: s, .. }
        | MirInst::Assume(s)
        | MirInst::Assert { cond: s, .. }
        | MirInst::ClockSleep(s)
        | MirInst::ParquetVwap { min_px: s, .. }
        | MirInst::PrintInt(s)
        | MirInst::PrintFloat(s) => *s == target,
        MirInst::StorePtr(a, b)
        | MirInst::SliceStore { idx: a, val: b, .. }
        | MirInst::BinOp(_, _, a, b)
        | MirInst::SimdBinOp(_, _, a, b)
        | MirInst::SliceRangeEq {
            start: a, end: b, ..
        }
        | MirInst::AssertEq { lhs: a, rhs: b, .. } => *a == target || *b == target,
        MirInst::StructConstruct { fields, .. } => fields.iter().any(|(_, v)| *v == target),
        MirInst::Call { args, .. } => args.contains(&target),
    }
}

const NATIVE_BUF_ARR_C11_PREAMBLE: &str = include_str!("c_runtime/buf_arr.h");

fn scan_vreg_tokens_by_line(
    src: &str,
    start_line: usize,
    mut on_vreg: impl FnMut(usize, usize),
) -> usize {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut line = start_line;
    let mut in_str = false;
    while i < n {
        let b = bytes[i];
        if in_str {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            if b == b'\n' {
                line += 1;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        if b == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if b == b'v'
            && i + 2 < n
            && bytes[i + 1] == b'_'
            && bytes[i + 2].is_ascii_digit()
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let mut j = i + 2;
            let mut num = 0usize;
            while j < n && bytes[j].is_ascii_digit() {
                num = num
                    .saturating_mul(10)
                    .saturating_add((bytes[j] - b'0') as usize);
                j += 1;
            }
            if j == n || !(bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                on_vreg(num, line);
                i = j;
                continue;
            }
        }
        i += 1;
    }
    line + 1
}

fn compute_emitted_vreg_colors<T>(
    emitted_blocks: &[(tektite_mir::BlockId, String, String, T)],
    mir_blocks: &[tektite_mir::BasicBlock],
    vtypes: &BTreeMap<VReg, (MirType, bool)>,
    skip_color_bids: &BTreeSet<tektite_mir::BlockId>,
) -> (Vec<Option<String>>, Vec<bool>, usize, usize) {
    let max_vr = vtypes
        .keys()
        .map(|v| v.0 as usize)
        .max()
        .map_or(0, |m| m + 1);
    let mut used = vec![false; max_vr];
    let mut seen_bb = vec![usize::MAX; max_vr]; // MAX = unseen, usize::MAX-1 = multi-BB
    let mut first_line = vec![usize::MAX; max_vr];
    let mut last_line = vec![0usize; max_vr];
    const MULTI_BB: usize = usize::MAX - 1;

    for (bi, (_, body, term, _)) in emitted_blocks.iter().enumerate() {
        let mut mark = |num: usize, ln: usize| {
            if num >= max_vr {
                return;
            }
            used[num] = true;
            if seen_bb[num] == usize::MAX {
                seen_bb[num] = bi;
                first_line[num] = ln;
                last_line[num] = ln;
            } else if seen_bb[num] == bi {
                first_line[num] = first_line[num].min(ln);
                last_line[num] = last_line[num].max(ln);
            } else {
                seen_bb[num] = MULTI_BB;
            }
        };
        let next_ln = scan_vreg_tokens_by_line(body, 0, &mut mark);
        let after_term = scan_vreg_tokens_by_line(term, next_ln, &mut mark);
        if let Terminator::Branch { cond, .. } = mir_blocks[bi].term {
            mark(cond.0 as usize, after_term);
        }
    }

    if vtypes.len() <= 24 {
        return (Vec::new(), used, 0, 0);
    }

    let mut per_bb_i64: Vec<Vec<(usize, usize, usize)>> = vec![Vec::new(); emitted_blocks.len()];
    let mut per_bb_f64: Vec<Vec<(usize, usize, usize)>> = vec![Vec::new(); emitted_blocks.len()];
    for (&vr, (ty, is_ptr)) in vtypes {
        if *is_ptr {
            continue;
        }
        let idx = vr.0 as usize;
        let bi = seen_bb[idx];
        if bi >= emitted_blocks.len() || skip_color_bids.contains(&emitted_blocks[bi].0) {
            continue;
        }
        match ty {
            MirType::I64
            | MirType::U64
            | MirType::Bool
            | MirType::Str
            | MirType::Vec
            | MirType::Map
            | MirType::StrMap
            | MirType::StrVec
            | MirType::Bytes
            | MirType::ByteBuf
            | MirType::IntArr => {
                per_bb_i64[bi].push((first_line[idx], last_line[idx], idx));
            }
            MirType::F64 => {
                per_bb_f64[bi].push((first_line[idx], last_line[idx], idx));
            }
            _ => {}
        }
    }

    let mut colors: Vec<Option<String>> = vec![None; max_vr];
    let mut max_i64 = 0usize;
    let mut max_f64 = 0usize;

    let mut color_group =
        |groups: Vec<Vec<(usize, usize, usize)>>, prefix: &str, max_slot: &mut usize| {
            for mut ivs in groups {
                if ivs.is_empty() {
                    continue;
                }
                ivs.sort_unstable_by_key(|&(s, e, idx)| (s, e, idx));
                let mut slot_free_at: Vec<usize> = Vec::new();
                for (s, e, idx) in ivs {
                    let mut chosen = None;
                    for (si, free_at) in slot_free_at.iter_mut().enumerate() {
                        if *free_at <= s {
                            *free_at = e + 1;
                            chosen = Some(si);
                            break;
                        }
                    }
                    let si = match chosen {
                        Some(si) => si,
                        None => {
                            let si = slot_free_at.len();
                            slot_free_at.push(e + 1);
                            si
                        }
                    };
                    *max_slot = (*max_slot).max(si + 1);
                    colors[idx] = Some(format!("{prefix}{si}"));
                }
            }
        };

    color_group(per_bb_i64, "_tv_i64_", &mut max_i64);
    color_group(per_bb_f64, "_tv_f64_", &mut max_f64);
    (colors, used, max_i64, max_f64)
}

fn rewrite_colored_vregs(src: &str, colors: &[Option<String>], out: &mut String) {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut last_flush = 0usize;
    let mut in_str = false;
    while i < n {
        let b = bytes[i];
        if in_str {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        if b == b'v'
            && i + 2 < n
            && bytes[i + 1] == b'_'
            && bytes[i + 2].is_ascii_digit()
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let mut j = i + 2;
            let mut num = 0usize;
            while j < n && bytes[j].is_ascii_digit() {
                num = num
                    .saturating_mul(10)
                    .saturating_add((bytes[j] - b'0') as usize);
                j += 1;
            }
            if j == n || !(bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                if let Some(Some(repl)) = colors.get(num) {
                    out.push_str(&src[last_flush..i]);
                    out.push_str(repl);
                    last_flush = j;
                }
                i = j;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&src[last_flush..]);
}

const NATIVE_NET_POLL_C11_PREAMBLE: &str = include_str!("c_runtime/net_poll.h");

const NATIVE_NET_POLL_EXTERN_DECLS: &str = "\
TK_FN_VIS int64_t tk_net_tcp_set_timeout(int64_t fd, int64_t timeout_ms);\n\
TK_FN_VIS int64_t tk_net_unix_connect(int64_t path_id, int64_t timeout_ms);\n\
TK_FN_VIS int64_t tk_net_tcp_connect(int64_t host_id, int64_t port, int64_t timeout_ms);\n\
TK_FN_VIS int64_t tk_net_tcp_listen(int64_t host_id, int64_t port, int64_t backlog);\n\
TK_FN_VIS int64_t tk_net_tcp_accept(int64_t listen_fd, int64_t timeout_ms);\n\
TK_FN_VIS int64_t tk_net_read_buf(int64_t fd, int64_t buf_h, int64_t max_bytes);\n\
TK_FN_VIS int64_t tk_net_write_buf(int64_t fd, int64_t buf_h, int64_t off, int64_t len);\n\
TK_FN_VIS int64_t tk_net_close(int64_t fd);\n\
TK_FN_VIS int64_t tk_net_shutdown_write(int64_t fd);\n\
TK_FN_VIS int64_t tk_net_udp_socket(int64_t ipv6);\n\
TK_FN_VIS int64_t tk_net_udp_bind(int64_t host_id, int64_t port);\n\
TK_FN_VIS int64_t tk_net_udp_send_to(int64_t fd, int64_t host_id, int64_t port, int64_t buf_h, int64_t off, int64_t len);\n\
TK_FN_VIS int64_t tk_net_udp_recv(int64_t fd, int64_t buf_h, int64_t max_bytes, int64_t timeout_ms);\n\
TK_FN_VIS int64_t tk_net_poll2(int64_t fd1, int64_t fd2, int64_t timeout_ms);\n\
TK_FN_VIS int64_t tk_net_peer_ip(int64_t fd);\n\
TK_FN_VIS int64_t tk_net_socket_fd(int64_t fd);\n\
TK_FN_VIS int64_t tk_net_tcp_port(int64_t fd);\n\
TK_FN_VIS int64_t tk_net_tcp_listen_reuseport(int64_t host_id, int64_t port, int64_t backlog);\n\
TK_FN_VIS int64_t tk_net_set_nonblock(int64_t fd, int64_t nonblock);\n\
TK_FN_VIS int64_t tk_net_tcp_accept_nb(int64_t listen_fd);\n\
TK_FN_VIS int64_t tk_net_read_buf_nb(int64_t fd, int64_t buf_h, int64_t max_bytes);\n\
TK_FN_VIS int64_t tk_net_write_buf_nb(int64_t fd, int64_t buf_h, int64_t off, int64_t len);\n\
TK_FN_VIS int64_t tk_net_poll_new(void);\n\
TK_FN_VIS int64_t tk_net_poll_add(int64_t poller, int64_t fd, int64_t token, int64_t events);\n\
TK_FN_VIS int64_t tk_net_poll_mod(int64_t poller, int64_t fd, int64_t token, int64_t events);\n\
TK_FN_VIS int64_t tk_net_poll_del(int64_t poller, int64_t fd);\n\
TK_FN_VIS int64_t tk_net_poll_wait(int64_t poller, int64_t out_tokens_h, int64_t out_events_h, int64_t max_events, int64_t timeout_ms);\n\
TK_FN_VIS int64_t tk_net_poll_free(int64_t poller);\n";

const NATIVE_COMPOSITE_C11_PREAMBLE: &str = include_str!("c_runtime/composite.h");

const NATIVE_SYNC_C11_PREAMBLE: &str = include_str!("c_runtime/sync_closures.h");

const NATIVE_CRYPTO_TLS_C11_PREAMBLE: &str = include_str!("c_runtime/crypto_tls.h");

const NATIVE_CRYPTO_TLS_EXTERN_DECLS: &str = "\
TK_FN_VIS int64_t tk_crypto_random_buf(int64_t out_h, int64_t nbytes);\n\
TK_FN_VIS int64_t tk_crypto_ct_eq_buf(int64_t a_h, int64_t b_h);\n\
TK_FN_VIS int64_t tk_crypto_sha256_buf(int64_t in_h, int64_t out_h);\n\
TK_FN_VIS int64_t tk_crypto_sha256_range(int64_t in_h, int64_t off, int64_t len, int64_t out_h);\n\
TK_FN_VIS int64_t tk_buf_sha256_hex_range(int64_t in_h, int64_t off, int64_t len, int64_t out_h);\n\
TK_FN_VIS int64_t tk_crypto_hmac_sha256_range_raw_to_buf(const uint8_t* kp, int64_t kblen, int64_t koff, int64_t klen, const uint8_t* mp, int64_t mblen, int64_t moff, int64_t mlen, int64_t out_h);\n\
TK_FN_VIS int64_t tk_crypto_hmac_sha256_range(int64_t key_h, int64_t koff, int64_t klen, int64_t msg_h, int64_t moff, int64_t mlen, int64_t out_h);\n\
TK_FN_VIS int64_t tk_crypto_sha512_buf(int64_t in_h, int64_t out_h);\n\
TK_FN_VIS int64_t tk_crypto_sha3_256_buf(int64_t in_h, int64_t out_h);\n\
TK_FN_VIS int64_t tk_crypto_hmac_sha256_buf(int64_t key_h, int64_t msg_h, int64_t out_h);\n\
TK_FN_VIS int64_t tk_crypto_x25519_keygen(int64_t sk_h, int64_t pk_h);\n\
TK_FN_VIS int64_t tk_crypto_x25519_public(int64_t sk_h, int64_t pk_h);\n\
TK_FN_VIS int64_t tk_crypto_x25519_dh(int64_t sk_h, int64_t peer_pk_h, int64_t ss_h);\n\
TK_FN_VIS int64_t tk_crypto_mlkem768_keygen(int64_t dk_h, int64_t ek_h);\n\
TK_FN_VIS int64_t tk_crypto_mlkem768_encaps(int64_t ek_h, int64_t ct_h, int64_t ss_h);\n\
TK_FN_VIS int64_t tk_crypto_mlkem768_decaps(int64_t dk_h, int64_t ct_h, int64_t ss_h);\n\
TK_FN_VIS int64_t tk_crypto_ed25519_keygen(int64_t seed_h, int64_t pk_h);\n\
TK_FN_VIS int64_t tk_crypto_ed25519_public(int64_t seed_h, int64_t pk_h);\n\
TK_FN_VIS int64_t tk_crypto_ed25519_sign(int64_t seed_h, int64_t msg_h, int64_t sig_h);\n\
TK_FN_VIS int64_t tk_crypto_ed25519_verify(int64_t pk_h, int64_t msg_h, int64_t sig_h);\n\
TK_FN_VIS int64_t tk_crypto_p256_verify(int64_t pk_h, int64_t msg_h, int64_t sig_h);\n\
TK_FN_VIS int64_t tk_crypto_aead_seal(int64_t alg, int64_t key_h, int64_t nonce_h, int64_t aad_h, int64_t pt_h, int64_t ct_h);\n\
TK_FN_VIS int64_t tk_crypto_aead_open(int64_t alg, int64_t key_h, int64_t nonce_h, int64_t aad_h, int64_t ct_h, int64_t pt_h);\n\
TK_FN_VIS int64_t tk_crypto_chacha20_xor(int64_t key_h, int64_t nonce_h, int64_t counter, int64_t in_h, int64_t out_h);\n\
TK_FN_VIS int64_t tk_crypto_poly1305_mac(int64_t key_h, int64_t msg_h, int64_t tag_h);\n\
TK_FN_VIS int64_t tk_tls_write_buf(int64_t handle, int64_t buf_h, int64_t off, int64_t len);\n\
TK_FN_VIS int64_t tk_tls_read_buf(int64_t handle, int64_t buf_h, int64_t max_bytes);\n";

/// Zero-dependency pure-C11 inline bump-arena string runtime (`RuntimeTier::None`).
/// Keeps string-using CLI/compute binaries at ~18 KB with 2-instruction `str_len` &
/// `str_arena_reset` (zero FFI crossings, zero per-string `malloc`/`free`, realloc-safe offsets).
const NATIVE_STR_C11_PREAMBLE: &str = include_str!("c_runtime/str_intern.h");
const FULL_STR_FAST_C11_PREAMBLE: &str = include_str!("c_runtime/full_str_fast.h");
pub const WASM32_RT_C_SRC: &str = include_str!("c_runtime/wasm32_rt.c");
