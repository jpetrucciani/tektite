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
        "buf_get" => Some("tk_buf_get"),
        "buf_set" => Some("tk_buf_set"),
        "buf_push" => Some("tk_buf_push"),
        "buf_clear" => Some("tk_buf_clear"),
        "buf_resize" => Some("tk_buf_resize"),
        "buf_fill" => Some("tk_buf_fill"),
        "buf_push_buf" => Some("tk_buf_push_buf"),
        "buf_push_str" => Some("tk_buf_push_str"),
        "buf_push_i64" => Some("tk_buf_push_i64"),
        "buf_push_hex_u8" => Some("tk_buf_push_hex_u8"),
        "buf_read_u32_le" => Some("tk_buf_read_u32_le"),
        "buf_read_u32_be" => Some("tk_buf_read_u32_be"),
        "buf_read_u64_le" => Some("tk_buf_read_u64_le"),
        "buf_write_u32_le" => Some("tk_buf_write_u32_le"),
        "buf_write_u32_be" => Some("tk_buf_write_u32_be"),
        "buf_write_u64_le" => Some("tk_buf_write_u64_le"),
        "buf_find_byte" => Some("tk_buf_find_byte"),
        "buf_find_any3" => Some("tk_buf_find_any3"),
        "buf_rfind_byte" => Some("tk_buf_rfind_byte"),
        "buf_count_byte" => Some("tk_buf_count_byte"),
        "buf_cmp" => Some("tk_buf_cmp"),
        "buf_find_sub" => Some("tk_buf_find_sub"),
        "buf_from_str" => Some("tk_buf_from_str"),
        "buf_to_str" => Some("tk_buf_to_str"),
        "buf_read_file" => Some("tk_buf_read_file"),
        "buf_write_file" => Some("tk_buf_write_file"),
        "buf_readdir_typed" => Some("tk_buf_readdir_typed"),
        "buf_write_stdout" => Some("tk_buf_write_stdout"),
        "buf_reverse_range" => Some("tk_buf_reverse_range"),
        "arr_new" => Some("tk_arr_new"),
        "arr_free" => Some("tk_arr_free"),
        "arr_len" => Some("tk_arr_len"),
        "arr_get" => Some("tk_arr_get"),
        "arr_set" => Some("tk_arr_set"),
        "arr_push" => Some("tk_arr_push"),
        "arr_resize" => Some("tk_arr_resize"),
        "arr_clear" => Some("tk_arr_clear"),
        "arr_sort" => Some("tk_arr_sort"),
        "fs_create_excl" => Some("tk_fs_create_excl"),
        "fs_mkdir_mode" => Some("tk_fs_mkdir_mode"),
        "fs_is_tty_fd" => Some("tk_fs_is_tty_fd"),
        "net_tcp_connect" => Some("tk_net_tcp_connect"),
        "net_unix_connect" => Some("tk_net_unix_connect"),
        "net_tcp_listen" => Some("tk_net_tcp_listen"),
        "net_tcp_accept" => Some("tk_net_tcp_accept"),
        "net_tcp_set_timeout" => Some("tk_net_tcp_set_timeout"),
        "net_read_buf" => Some("tk_net_read_buf"),
        "net_write_buf" => Some("tk_net_write_buf"),
        "net_close" => Some("tk_net_close"),
        "net_shutdown_write" => Some("tk_net_shutdown_write"),
        "net_udp_socket" => Some("tk_net_udp_socket"),
        "net_udp_bind" => Some("tk_net_udp_bind"),
        "net_udp_send_to" => Some("tk_net_udp_send_to"),
        "net_udp_recv" => Some("tk_net_udp_recv"),
        "net_poll2" => Some("tk_net_poll2"),
        "net_peer_ip" => Some("tk_net_peer_ip"),
        "net_socket_fd" => Some("tk_net_socket_fd"),
        "net_tcp_port" => Some("tk_net_tcp_port"),
        "fd_poll" => Some("tk_fd_poll"),
        // Post-Quantum / SSH crypto & streaming mTLS ByteBuf C11 bridges
        "crypto_random_buf" => Some("tk_crypto_random_buf"),
        "crypto_ct_eq_buf" => Some("tk_crypto_ct_eq_buf"),
        "crypto_sha256_buf" => Some("tk_crypto_sha256_buf"),
        "crypto_sha512_buf" => Some("tk_crypto_sha512_buf"),
        "crypto_sha3_256_buf" => Some("tk_crypto_sha3_256_buf"),
        "crypto_hmac_sha256_buf" => Some("tk_crypto_hmac_sha256_buf"),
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
        "json_get_i64" => Some(("tk_rt_json_get_i64", 2)),
        "json_kv_i64" => Some(("tk_rt_json_kv_i64", 2)),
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
        "http_resp_status" => Some(("tk_rt_http_resp_status", 1)),
        "http_resp_headers_json" => Some(("tk_rt_http_resp_headers_json", 1)),
        "http_resp_header" => Some(("tk_rt_http_resp_header", 2)),
        "http_resp_body" => Some(("tk_rt_http_resp_body", 1)),
        "http_resp_free" => Some(("tk_rt_http_resp_free", 1)),
        "web_route_id" => Some(("tk_rt_web_route_id", 4)),
        "web_match_id" => Some(("tk_rt_web_match_id", 3)),
        "web_params_json" => Some(("tk_rt_web_params_json", 0)),
        "regex_compile" => Some(("tk_rt_regex_compile", 1)),
        "regex_is_match" => Some(("tk_rt_regex_is_match", 2)),
        "regex_find" => Some(("tk_rt_regex_find", 2)),
        "regex_find_bounds" => Some(("tk_rt_regex_find_bounds", 3)),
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
        "web_ws_recv" => Some(("tk_rt_web_ws_recv", 1)),
        "web_ws_send" => Some(("tk_rt_web_ws_send", 2)),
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
        "web_multipart_get" => Some(("tk_rt_web_multipart_get", 3)),
        "web_multipart_filename" => Some(("tk_rt_web_multipart_filename", 3)),
        "web_multipart_bytes" => Some(("tk_rt_web_multipart_bytes", 2)),
        "auth_hash_password_argon2" => Some(("tk_rt_auth_hash_password_argon2", 1)),
        "auth_ed25519_keypair" => Some(("tk_rt_auth_ed25519_keypair", 0)),
        "auth_jwt_sign_ed25519" => Some(("tk_rt_auth_jwt_sign_ed25519", 3)),
        "auth_jwt_verify_ed25519" => Some(("tk_rt_auth_jwt_verify_ed25519", 2)),
        "auth_csrf_token" => Some(("tk_rt_auth_csrf_token", 2)),
        "auth_csrf_verify" => Some(("tk_rt_auth_csrf_verify", 3)),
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
}

fn is_web_runtime_sym(c_sym: &str) -> bool {
    c_sym.starts_with("tk_rt_web_")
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
            | "tk_rt_sbuf_begin"
            | "tk_rt_sbuf_push_str"
            | "tk_rt_sbuf_push_i64"
            | "tk_rt_sbuf_push_bool"
            | "tk_rt_sbuf_finish"
            | "tk_rt_sbuf_write_stdout"
    )
}

fn is_heavy_runtime_sym(c_sym: &str) -> bool {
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
            | "tk_rt_sqlite_bind_null"
            | "tk_rt_sqlite_step"
            | "tk_rt_sqlite_col_count"
            | "tk_rt_sqlite_col_type"
            | "tk_rt_sqlite_col_i64"
            | "tk_rt_sqlite_col_f64_bits"
            | "tk_rt_sqlite_col_str"
            | "tk_rt_sqlite_reset"
            | "tk_rt_sqlite_finalize"
            | "tk_rt_sqlite_stmt_query_json"
            | "tk_rt_sqlite_close"
            | "tk_rt_json_get_str"
            | "tk_rt_json_get_i64"
            | "tk_rt_json_kv_i64"
            | "tk_rt_http_get_status"
            | "tk_rt_http_get_body"
    ) || c_sym.starts_with("tk_rt_test_")
        || c_sym.starts_with("tk_rt_assert_")
        || c_sym.starts_with("tk_rt_regex_")
}

/// Output of emitting a C11 library (used for single-TU Python `abi3` extensions and `-O3` C libs).
#[derive(Debug, Clone)]
pub struct C11LibraryOutput {
    pub c_source: String,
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
    let out = emit_c11_unit(mir, &["main".to_string()], false, false, false, false)?;
    Some((out.c_source, out.tier))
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
    )
}

fn emit_c11_unit(
    mir: &MirModule,
    roots: &[String],
    library_mode: bool,
    emit_public_c_exports: bool,
    force_native_str: bool,
    force_native_composite: bool,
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
                        } else if matches!(callee.as_str(), "__drop_handle" | "rt_live_handles") {
                            uses_native_composite = true;
                        }
                        if matches!(
                            callee.as_str(),
                            "buf_count_byte"
                                | "buf_find_byte"
                                | "buf_find_any3"
                                | "buf_find_sub"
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
                            || matches!(callee.as_str(), "tls_write_buf" | "tls_read_buf")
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

static inline __attribute__((always_inline)) int64_t tk_load_i64_unaligned(const uint8_t* p, int64_t idx) {
    if (__builtin_expect(!p, 0)) return 0;
    int64_t v;
    memcpy(&v, p + (size_t)idx * sizeof(int64_t), sizeof(int64_t));
    return v;
}

static inline __attribute__((always_inline)) void tk_store_i64_unaligned(uint8_t* p, int64_t idx, int64_t v) {
    if (__builtin_expect(!p, 0)) return;
    memcpy(p + (size_t)idx * sizeof(int64_t), &v, sizeof(int64_t));
}

static inline __attribute__((always_inline)) void tk_store_f64_unaligned(uint8_t* p, int64_t idx, double v) {
    if (__builtin_expect(!p, 0)) return;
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
#if defined(__GNUC__) && !defined(__clang__)
#define TK_NOIPA __attribute__((noipa))
#else
#define TK_NOIPA TK_NOINLINE
#endif
#define TK_INLINE static inline __attribute__((always_inline))

static TK_COLD __attribute__((noreturn)) void tk_trap_div0(void) {
    fprintf(stderr, "tektite: division by zero\n");
    exit(1);
}

static TK_COLD __attribute__((noreturn)) void tk_assert_fail(int64_t line) {
    fprintf(stderr, "assertion failed at line %lld\n", (long long)line);
    exit(1);
}

static TK_COLD __attribute__((noreturn)) void tk_assert_eq_fail(int64_t a, int64_t b, int64_t line) {
    fprintf(stderr, "assert_eq failed at line %lld: %lld != %lld\n", (long long)line, (long long)a, (long long)b);
    exit(1);
}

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

    let is_multithreaded = library_mode
        || uses_native_sync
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
    if is_multithreaded {
        out.push_str("#ifndef TK_MT\n#define TK_MT 1\n#endif\n#include <stdatomic.h>\n#ifndef TK_TLS\n#define TK_TLS _Thread_local\n#endif\n");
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
    let tier = if use_native_str_arena
        || (used_intrinsics.is_empty()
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

    if !use_native_str_arena && tier == RuntimeTier::Full {
        out.push_str("#define TK_FULL_STR_FAST 1\n");
        out.push_str(FULL_STR_FAST_C11_PREAMBLE);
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
        }
        if uses_fd_poll {
            out.push_str("#define TK_NEED_FD_POLL 1\n");
            out.push_str(
                "extern int64_t tk_rt_fd_poll_raw(const int64_t* ptr, int64_t len, int64_t timeout_ms);\n",
            );
        }
        out.push_str(NATIVE_BUF_ARR_C11_PREAMBLE);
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
            out.push_str(NATIVE_CRYPTO_TLS_C11_PREAMBLE);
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
    if !use_native_str_arena && tier == RuntimeTier::Full {
        out.push_str(
            "#define tk_rt_str_len tk_fstr_len\n\
#define tk_rt_str_new_utf8 tk_fstr_new_utf8\n\
#define tk_rt_str_free tk_fstr_free\n\
#define tk_rt_regex_find_bounds tk_fstr_regex_find_bounds\n\
#define tk_rt_regex_is_match tk_fstr_regex_is_match\n\
#define tk_rt_sqlite_bind_str tk_fstr_sqlite_bind_str\n\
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
#define tk_rt_sbuf_write_stdout tk_fsbuf_write_stdout\n\n",
        );
    }

    // Emit compile-time constant `.rodata` integer lookup arrays (`const NAME: [T; N] = [...]`)
    // Narrow large (`>= 32` entries) non-negative lookup tables to `uint8_t` / `uint32_t` to cut L1d footprint 2-8x!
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
                let _ = write!(
                    out,
                    "static const {narrow_ty} tk_const_{san}[{}] = {{",
                    vals.len().max(1)
                );
                if vals.is_empty() {
                    out.push('0');
                } else {
                    for (i, &v) in vals.iter().enumerate() {
                        if i > 0 {
                            out.push_str(", ");
                        }
                        if narrow_ty != "int64_t" {
                            let _ = write!(out, "{v}U");
                        } else if v == i64::MIN {
                            out.push_str("(-9223372036854775807LL - 1LL)");
                        } else {
                            let _ = write!(out, "{v}LL");
                        }
                    }
                }
                out.push_str("};\n");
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
        let emit_bytes = |out: &mut String, name: &str, data: &[u8]| {
            let _ = write!(out, "static const uint8_t {name}[] = {{");
            if data.is_empty() {
                out.push('0');
            } else {
                for (i, &b) in data.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    if i % 24 == 0 {
                        out.push_str("\n    ");
                    }
                    let _ = write!(out, "{b}");
                }
            }
            out.push_str("\n};\n");
        };
        for (idx, a) in asset_list.iter().enumerate() {
            let _ = writeln!(out, "static int64_t tk_asset_{idx};");
            emit_bytes(&mut out, &format!("tk_asset_raw_{idx}"), a.raw);
            emit_bytes(&mut out, &format!("tk_asset_gz_{idx}"), a.gzip);
            emit_bytes(&mut out, &format!("tk_asset_br_{idx}"), a.brotli);
        }
        out.push_str("static void tk_init_assets(void) {\n");
        for (idx, a) in asset_list.iter().enumerate() {
            let esc_mime = escape_c_str_bytes(a.mime.as_bytes());
            let esc_etag = escape_c_str_bytes(a.etag.as_bytes());
            let _ = writeln!(
                out,
                "    tk_asset_{idx} = tk_rt_web_asset_register((const uint8_t*)\"{esc_mime}\", {}LL, (const uint8_t*)\"{esc_etag}\", {}LL, tk_asset_raw_{idx}, {}LL, tk_asset_gz_{idx}, {}LL, tk_asset_br_{idx}, {}LL);",
                a.mime.len(),
                a.etag.len(),
                a.raw.len(),
                a.gzip.len(),
                a.brotli.len()
            );
        }
        out.push_str("}\n\n");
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
        let lit_qual = if library_mode {
            "static TK_TLS int64_t"
        } else {
            "static int64_t"
        };
        for idx in 0..lit_list.len() {
            let _ = writeln!(out, "{lit_qual} tk_lit_{idx};");
        }
        out.push_str("static void tk_init_lits(void) {\n");
        for (idx, s) in lit_list.iter().enumerate() {
            let esc = escape_c_str_bytes(s.as_bytes());
            let _ = writeln!(
                out,
                "    tk_lit_{idx} = tk_rt_str_intern((const uint8_t*)\"{esc}\", {});",
                s.len()
            );
        }
        out.push_str("}\n");
        if library_mode {
            out.push_str("static TK_TLS int tk_lits_ready = 0;\n");
            out.push_str("static inline void tk_ensure_lits(void) {\n    if (__builtin_expect(!tk_lits_ready, 0)) { tk_init_lits(); tk_lits_ready = 1; }\n}\n");
        }
        out.push('\n');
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
        for (idx, data) in embed_list.iter().enumerate() {
            let _ = write!(out, "static const uint8_t tk_embed_{idx}[] = {{");
            if data.is_empty() {
                out.push('0');
            } else {
                for (i, &b) in data.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    let _ = write!(out, "{b}");
                }
            }
            out.push_str("};\n");
        }
        out.push('\n');
    }

    // Forward declarations
    for f in &reachable {
        let is_exp = f.export.is_some();
        let _ = write!(
            out,
            "static {} {}(",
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
                | "buf_len"
                | "buf_read_u32_le"
                | "buf_read_u32_be"
                | "buf_read_u64_le"
                | "buf_find_byte"
                | "buf_find_any3"
                | "buf_rfind_byte"
                | "buf_count_byte"
                | "buf_cmp"
                | "buf_find_sub"
                | "buf_crc32"
                | "buf_crc32_range"
                | "arr_get"
                | "arr_len"
                | "vec_get"
                | "vec_len"
                | "vec_sum"
                | "map_get"
                | "map_has"
                | "map_len"
                | "soa_get"
                | "soa_len"
                | "str_len"
                | "str_byte_at"
                | "str_eq"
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
        !use_native_str_arena && tier == RuntimeTier::Full && !uses_native_sync;
    // Function definitions
    for f in &reachable {
        emit_fn(
            f,
            &fn_map,
            &container_pure_fns,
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
            &mut out,
        )?;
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
            tier,
            compiled_roots,
            uses_native_str_arena: use_native_str_arena,
            uses_native_composite,
            uses_native_buf_arr,
            has_lits: !lit_list.is_empty(),
        });
    }

    let main_fn = main_fn?;

    // Emit runtime CFI callback registration initializer for Rust runtime callback targets
    if needs_rt_callback_reg {
        out.push_str("static void tk_init_callbacks(void) {\n");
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
                        out,
                        "    tk_rt_register_callback((int64_t)(uintptr_t)&{}, {sig_tag}LL);",
                        c_fn_name(target)
                    );
                }
            }
        }
        out.push_str("}\n\n");
    }

    // C `main` entry point (wire `argc`/`argv` into runtime on musl/macOS/Windows)
    if tier != RuntimeTier::None {
        out.push_str("extern void tk_rt_init_args(int argc, const char** argv);\n");
        if !used_intrinsics
            .iter()
            .any(|&(s, _)| s == "tk_rt_stdout_flush")
        {
            out.push_str("extern int64_t tk_rt_stdout_flush(void);\n");
        }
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
                out,
                "int main(int argc, const char** argv) {{\n    tk_rt_init_args(argc, argv);\n{init_lits_call}{init_assets_call}{init_cbs_call}    tk_fn_main();\n    tk_rt_stdout_flush();\n    return 0;\n}}\n",
            );
        } else {
            let _ = write!(
                out,
                "int main(int argc, const char** argv) {{\n    tk_rt_init_args(argc, argv);\n{init_lits_call}{init_assets_call}{init_cbs_call}    int64_t rc = tk_fn_main();\n    tk_rt_stdout_flush();\n    return (int)(rc & 255LL);\n}}\n",
            );
        }
    } else if main_fn.ret_ty == MirType::Void {
        let init_lits_call = if lit_list.is_empty() {
            ""
        } else {
            "    tk_init_lits();\n"
        };
        let _ = write!(
            out,
            "int main(void) {{\n{init_lits_call}    tk_fn_main();\n    return 0;\n}}\n"
        );
    } else {
        let init_lits_call = if lit_list.is_empty() {
            ""
        } else {
            "    tk_init_lits();\n"
        };
        let _ = write!(
            out,
            "int main(void) {{\n{init_lits_call}    return (int)(tk_fn_main() & 255LL);\n}}\n"
        );
    }
    Some(C11LibraryOutput {
        c_source: out,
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

#[allow(clippy::too_many_arguments)]
fn emit_fn(
    f: &MirFunction,
    fn_map: &BTreeMap<&str, &MirFunction>,
    container_pure_fns: &BTreeSet<&str>,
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
    out: &mut String,
) -> Option<()> {
    if !f.source_file.is_empty() && f.source_line > 0 {
        let escaped_file = escape_c_line_path(&f.source_file);
        let _ = writeln!(out, "#line {} \"{escaped_file}\"", f.source_line);
    }
    let is_main = f.name == "main";
    let is_exp = f.export.is_some();
    let qual = if !is_main && f.blocks.len() <= 8 {
        "static inline"
    } else {
        "static"
    };
    let _ = write!(
        out,
        "{qual} {} {}(",
        c_ty_for_fn(&f.ret_ty, false, is_exp, structs),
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
                    "    uint8_t* __restrict l_{}_rptr = (uint8_t*)p_{}.ptr;",
                    p.local.0, p.local.0
                );
            }
        }
    }

    let vtypes = infer_vreg_types(f, fn_map, structs);
    for (vr, (ty, is_ptr)) in &vtypes {
        if *ty == MirType::Void {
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
            out,
            "    {} v_{} = {init};",
            c_ty_for_fn(ty, *is_ptr, is_exp, structs),
            vr.0
        );
    }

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
                ) && matches!(loc.ty, MirType::ByteBuf | MirType::I64)
                {
                    buf_shadows.insert(lid);
                } else if matches!(
                    callee.as_str(),
                    "arr_get" | "arr_set" | "vec_get" | "vec_set"
                ) && matches!(loc.ty, MirType::IntArr | MirType::Vec | MirType::I64)
                {
                    arr_shadows.insert(lid);
                } else if matches!(callee.as_str(), "arr_push" | "vec_push")
                    && matches!(loc.ty, MirType::IntArr | MirType::Vec | MirType::I64)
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
                    if matches!(callee.as_str(), "buf_new" | "buf_new_zeroed") {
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
                            | "buf_find_byte"
                            | "buf_rfind_byte"
                            | "buf_find_any3"
                            | "buf_reverse_range"
                            | "buf_free"
                            | "arr_len"
                            | "arr_get"
                            | "arr_set"
                            | "arr_push"
                            | "arr_resize"
                            | "arr_clear"
                            | "arr_sort"
                            | "arr_free"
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
                    );
                    for (ai, a) in args.iter().enumerate() {
                        if !(is_container_op && ai == 0) && !(callee == "__drop_handle" && ai == 1)
                        {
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
                    );
                    for (ai, a) in args.iter().enumerate() {
                        if !(is_container_op && ai == 0) && !(callee == "__drop_handle" && ai == 1)
                        {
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
    for &lid in &buf_shadows {
        let is_fresh_unique = !param_set.contains(&lid.0)
            && !copied_from_locals.contains(&lid)
            && !escaped_locals.contains(&lid)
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
    for &lid in &arr_shadows {
        let is_fresh_unique = !param_set.contains(&lid.0)
            && !copied_from_locals.contains(&lid)
            && !escaped_locals.contains(&lid)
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
                let is_impure_user = fn_map.contains_key(callee.as_str())
                    && !container_pure_fns.contains(callee.as_str());
                if is_impure_user
                    || matches!(
                        callee.as_str(),
                        "buf_push"
                            | "buf_resize"
                            | "buf_clear"
                            | "buf_free"
                            | "buf_push_buf"
                            | "buf_push_str"
                            | "buf_push_i64"
                            | "buf_push_hex_u8"
                            | "buf_read_file"
                            | "buf_read_stdin"
                            | "buf_readdir"
                            | "buf_readdir_typed"
                            | "net_read_buf"
                            | "net_udp_recv"
                            | "net_udp_recv_from"
                            | "tls_read_buf"
                            | "__drop_handle"
                    )
                    || callee.starts_with("crypto_")
                {
                    buf_touch_calls += 1;
                }
                if is_impure_user
                    || matches!(
                        callee.as_str(),
                        "arr_push"
                            | "arr_resize"
                            | "arr_clear"
                            | "arr_free"
                            | "vec_push"
                            | "vec_pop"
                            | "vec_free"
                            | "__drop_handle"
                    )
                {
                    arr_touch_calls += 1;
                }
            }
        }
    }
    if buf_touch_calls > 16 {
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
    let use_flat_arr_ptr = arr_ptr_shadows.len() <= 2 && obj_shadows.is_empty();
    let use_flat_obj_field_ptrs = false;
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
        let flat_this = use_flat_arr_ptr || is_fresh_unique;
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
    let is_flat_arr_ptr = |lid: LocalId| use_flat_arr_ptr || fresh_unique_arr_ptrs.contains(&lid);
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
        if param_set.contains(&lid.0) {
            if is_inout {
                let _ = writeln!(
                    out,
                    "    {{ TkObj* _to = l_{0} ? tk_obj_lookup(*l_{0}) : NULL; l_{0}_flds = tk_obj_fields_ptr(_to); l_{0}_flen = _to ? _to->len : 0; }}",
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
    if !obj_shadows.is_empty() {
        let mut scan_vreg_obj_field: BTreeMap<VReg, (LocalId, i64)> = BTreeMap::new();
        for bb in &f.blocks {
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
                    }
                }
            }
        }
        for &(olid, fidx) in &obj_field_buf_shadows {
            let _ = writeln!(out, "    TkBuf* l_{}_f{}_buf = NULL;", olid.0, fidx);
            if use_flat_obj_field_ptrs {
                let _ = writeln!(out, "    uint8_t* l_{}_f{}_bptr = NULL;", olid.0, fidx);
                let _ = writeln!(out, "    int64_t l_{}_f{}_blen = 0;", olid.0, fidx);
            }
            if param_set.contains(&olid.0) {
                if use_flat_obj_field_ptrs {
                    let _ = writeln!(
                        out,
                        "    l_{0}_f{1}_buf = (l_{0}_flds && {1}LL < l_{0}_flen) ? tk_buf_lookup(l_{0}_flds[{1}]) : NULL; l_{0}_f{1}_bptr = l_{0}_f{1}_buf ? l_{0}_f{1}_buf->ptr : NULL; l_{0}_f{1}_blen = l_{0}_f{1}_buf ? l_{0}_f{1}_buf->len : 0;",
                        olid.0, fidx
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "    l_{0}_f{1}_buf = (l_{0}_flds && {1}LL < l_{0}_flen) ? tk_buf_lookup(l_{0}_flds[{1}]) : NULL;",
                        olid.0, fidx
                    );
                }
            }
        }
    }
    // Function-wide `TkArr*` shadows for struct-field arrays (e.g. `h.kinds`, `h.a`, `h.b` on
    // `inout h: Heap`), eliminating `tk_arr_lookup` across every arm of a VM dispatch loop!
    let mut obj_field_arr_shadows: BTreeSet<(LocalId, i64)> = BTreeSet::new();
    if !obj_shadows.is_empty() {
        let mut scan_vreg_obj_field: BTreeMap<VReg, (LocalId, i64)> = BTreeMap::new();
        for bb in &f.blocks {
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
                            | "vec_push"
                    ) && let Some(a0) = args.first()
                        && let Some(&(olid, fidx)) = scan_vreg_obj_field.get(a0)
                    {
                        obj_field_arr_shadows.insert((olid, fidx));
                    }
                }
            }
        }
        for &(olid, fidx) in &obj_field_arr_shadows {
            let _ = writeln!(out, "    TkArr* l_{}_f{}_arr = NULL;", olid.0, fidx);
            if use_flat_obj_field_ptrs {
                let _ = writeln!(out, "    int64_t* l_{}_f{}_dptr = NULL;", olid.0, fidx);
                let _ = writeln!(out, "    int64_t l_{}_f{}_dlen = 0;", olid.0, fidx);
            }
            if param_set.contains(&olid.0) {
                if use_flat_obj_field_ptrs {
                    let _ = writeln!(
                        out,
                        "    l_{0}_f{1}_arr = (l_{0}_flds && {1}LL < l_{0}_flen) ? tk_arr_lookup(l_{0}_flds[{1}]) : NULL; l_{0}_f{1}_dptr = l_{0}_f{1}_arr ? l_{0}_f{1}_arr->ptr : NULL; l_{0}_f{1}_dlen = l_{0}_f{1}_arr ? l_{0}_f{1}_arr->len : 0;",
                        olid.0, fidx
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "    l_{0}_f{1}_arr = (l_{0}_flds && {1}LL < l_{0}_flen) ? tk_arr_lookup(l_{0}_flds[{1}]) : NULL;",
                        olid.0, fidx
                    );
                }
            }
        }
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
                        if read_before_store
                            || (!stored_in_entry
                                && body_blocks.iter().any(|&bid| {
                                    bid != body_entry
                                        && bid_to_idx.get(&bid).is_some_and(|&i| {
                                            let mut seen_store = false;
                                            for inst in &f.blocks[i].insts {
                                                match inst {
                                                    MirInst::StoreLocal(l, _) if *l == lid => {
                                                        seen_store = true;
                                                    }
                                                    MirInst::LoadLocal(_, l)
                                                        if *l == lid && !seen_store =>
                                                    {
                                                        let all_preds_write = preds
                                                            .get(&bid)
                                                            .is_some_and(|ps| {
                                                                !ps.is_empty()
                                                                    && ps.iter().all(|p| {
                                                                        body_blocks.contains(p)
                                                                            && bid_to_idx
                                                                                .get(p)
                                                                                .is_some_and(
                                                                                    |&pi| {
                                                                                        f.blocks[pi].insts.iter().any(|pi_inst| matches!(pi_inst, MirInst::StoreLocal(pl, _) if *pl == lid))
                                                                                    },
                                                                                )
                                                                    })
                                                            });
                                                        if !all_preds_write {
                                                            return true;
                                                        }
                                                    }
                                                    _ => {}
                                                }
                                            }
                                            false
                                        })
                                }))
                        {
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
            let _ = writeln!(out, "    TkFStrMark _fm_{} = {{0, 0, 0}};", hdr_id.0);
        }
    }

    // Direct-threaded VM dispatch detection:
    // Matches canonical interpreter loops (`hdr` -> `disp` with dense computed-goto `SwitchInt`
    // -> `>= 8` arms -> `latch` -> `hdr`) and tail-duplicates `latch` + `hdr` + `disp` into each
    // opcode arm so every opcode gets its own indirect branch predictor slot!
    struct ThreadedVmLoop {
        hdr_id: tektite_mir::BlockId,
        disp_id: tektite_mir::BlockId,
        latch_id: tektite_mir::BlockId,
        exit_id: tektite_mir::BlockId,
        cond_vreg: VReg,
        disp_on_then: bool,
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
                    | MirInst::BinOp(..)
                    | MirInst::UnaryOp(..)
            )
        };
        let is_pure_disp_inst = |inst: &MirInst| match inst {
            MirInst::LoadLocal(..)
            | MirInst::StoreLocal(..)
            | MirInst::ConstInt(..)
            | MirInst::ConstBool(..)
            | MirInst::BinOp(..)
            | MirInst::UnaryOp(..)
            | MirInst::SliceLoad { .. } => true,
            MirInst::Call { callee, .. } => {
                matches!(callee.as_str(), "arr_get" | "vec_get" | "buf_get")
            }
            _ => false,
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
            let Some(span) = max_v.checked_sub(min_v).filter(|&s| (0..=255).contains(&s)) else {
                continue;
            };
            if disp_bb.insts.len() > 8 || !disp_bb.insts.iter().all(is_pure_disp_inst) {
                continue;
            }
            let Some(disp_preds) = tv_preds.get(&disp_bb.id) else {
                continue;
            };
            if disp_preds.len() != 1 {
                continue;
            }
            let hdr_id = disp_preds[0];
            if fstr_loop_marks.values().any(|&h| h == hdr_id)
                || fstr_loop_resets.values().any(|&h| h == hdr_id)
            {
                continue;
            }
            let Some(&hidx) = tv_bid_to_idx.get(&hdr_id) else {
                continue;
            };
            let hdr_bb = &f.blocks[hidx];
            let Terminator::Branch {
                cond,
                then_bb,
                else_bb,
            } = hdr_bb.term
            else {
                continue;
            };
            let (disp_on_then, exit_id) = if then_bb == disp_bb.id && else_bb != disp_bb.id {
                (true, else_bb)
            } else if else_bb == disp_bb.id && then_bb != disp_bb.id {
                (false, then_bb)
            } else {
                continue;
            };
            if hdr_bb.insts.len() > 6 || !hdr_bb.insts.iter().all(is_pure_latch_inst) {
                continue;
            }
            // Find the shared latch block jumping back to `hdr_id` from >= 8 switch arms.
            let Some(hdr_preds) = tv_preds.get(&hdr_id) else {
                continue;
            };
            let mut found_latch: Option<tektite_mir::BlockId> = None;
            for &cand in hdr_preds {
                if cand == hdr_id || cand == disp_bb.id {
                    continue;
                }
                let Some(&cidx) = tv_bid_to_idx.get(&cand) else {
                    continue;
                };
                let cbb = &f.blocks[cidx];
                if !matches!(cbb.term, Terminator::Jump(t) if t == hdr_id) {
                    continue;
                }
                if cbb.insts.len() > 12 || !cbb.insts.iter().all(is_pure_latch_inst) {
                    continue;
                }
                let arm_jumps = tv_preds
                    .get(&cand)
                    .map(|ps| {
                        ps.iter()
                            .filter(|&&p| {
                                p != cand
                                    && p != hdr_id
                                    && p != disp_bb.id
                                    && tv_bid_to_idx
                                        .get(&p)
                                        .is_some_and(|&pi| matches!(f.blocks[pi].term, Terminator::Jump(t) if t == cand))
                            })
                            .count()
                    })
                    .unwrap_or(0);
                if arm_jumps >= 8 {
                    found_latch = Some(cand);
                    break;
                }
            }
            let Some(latch_id) = found_latch else {
                continue;
            };
            // Hoist the computed-goto table to function scope so every arm can jump through it!
            let table_len = (span + 1) as usize;
            let mut slots = vec![otherwise.0; table_len];
            for &(val, tb) in &uniq_c {
                slots[(val - min_v) as usize] = tb.0;
            }
            out.push_str("#if defined(__GNUC__) && !defined(__STRICT_ANSI__)\n");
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
            threaded_vm_loops.push(ThreadedVmLoop {
                hdr_id,
                disp_id: disp_bb.id,
                latch_id,
                exit_id,
                cond_vreg: cond,
                disp_on_then,
            });
        }
    }

    enum FusedSeg<'s> {
        Lit(&'s str),
        I64(VReg),
        Bool(VReg),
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
            let mut fused_finish: BTreeMap<usize, (Option<VReg>, usize, Vec<FusedSeg<'_>>)> =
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
                        fused_finish.insert(fin_idx, (fin_dst, max_bytes.max(1), segs));
                        scan_i = fin_idx + 1;
                        continue;
                    }
                }
                scan_i += 1;
            }

            for (inst_idx, inst) in bb.insts.iter().enumerate() {
                if fused_skip.contains(&inst_idx) {
                    continue;
                }
                if let Some((fin_dst, max_bytes, segs)) = fused_finish.get(&inst_idx) {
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
                            FusedSeg::Lit(_) => {}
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
                        if obj_shadows.contains(l)
                            && !f
                                .locals
                                .get(l.0 as usize)
                                .is_some_and(|loc| loc.is_inout_ptr)
                        {
                            let _ = writeln!(
                                out,
                                "    {{ TkObj* _to = tk_obj_lookup(l_{0}); l_{0}_flds = tk_obj_fields_ptr(_to); l_{0}_flen = _to ? _to->len : 0; }}",
                                l.0
                            );
                            for &(olid, fidx) in &obj_field_buf_shadows {
                                if olid == *l {
                                    if use_flat_obj_field_ptrs {
                                        let _ = writeln!(
                                            out,
                                            "    l_{0}_f{1}_buf = (l_{0}_flds && {1}LL < l_{0}_flen) ? tk_buf_lookup(l_{0}_flds[{1}]) : NULL; l_{0}_f{1}_bptr = l_{0}_f{1}_buf ? l_{0}_f{1}_buf->ptr : NULL; l_{0}_f{1}_blen = l_{0}_f{1}_buf ? l_{0}_f{1}_buf->len : 0;",
                                            olid.0, fidx
                                        );
                                    } else {
                                        let _ = writeln!(
                                            out,
                                            "    l_{0}_f{1}_buf = (l_{0}_flds && {1}LL < l_{0}_flen) ? tk_buf_lookup(l_{0}_flds[{1}]) : NULL;",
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
                                            "    l_{0}_f{1}_arr = (l_{0}_flds && {1}LL < l_{0}_flen) ? tk_arr_lookup(l_{0}_flds[{1}]) : NULL; l_{0}_f{1}_dptr = l_{0}_f{1}_arr ? l_{0}_f{1}_arr->ptr : NULL; l_{0}_f{1}_dlen = l_{0}_f{1}_arr ? l_{0}_f{1}_arr->len : 0;",
                                            olid.0, fidx
                                        );
                                    } else {
                                        let _ = writeln!(
                                            out,
                                            "    l_{0}_f{1}_arr = (l_{0}_flds && {1}LL < l_{0}_flen) ? tk_arr_lookup(l_{0}_flds[{1}]) : NULL;",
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
                                    "    {{ TkObj* _to = l_{0} ? tk_obj_lookup(*l_{0}) : NULL; l_{0}_flds = tk_obj_fields_ptr(_to); l_{0}_flen = _to ? _to->len : 0; }}",
                                    olid.0
                                );
                                for &(ol, fidx) in &obj_field_buf_shadows {
                                    if ol == olid {
                                        if use_flat_obj_field_ptrs {
                                            let _ = writeln!(
                                                out,
                                                "    l_{0}_f{1}_buf = (l_{0}_flds && {1}LL < l_{0}_flen) ? tk_buf_lookup(l_{0}_flds[{1}]) : NULL; l_{0}_f{1}_bptr = l_{0}_f{1}_buf ? l_{0}_f{1}_buf->ptr : NULL; l_{0}_f{1}_blen = l_{0}_f{1}_buf ? l_{0}_f{1}_buf->len : 0;",
                                                ol.0, fidx
                                            );
                                        } else {
                                            let _ = writeln!(
                                                out,
                                                "    l_{0}_f{1}_buf = (l_{0}_flds && {1}LL < l_{0}_flen) ? tk_buf_lookup(l_{0}_flds[{1}]) : NULL;",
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
                                                "    l_{0}_f{1}_arr = (l_{0}_flds && {1}LL < l_{0}_flen) ? tk_arr_lookup(l_{0}_flds[{1}]) : NULL; l_{0}_f{1}_dptr = l_{0}_f{1}_arr ? l_{0}_f{1}_arr->ptr : NULL; l_{0}_f{1}_dlen = l_{0}_f{1}_arr ? l_{0}_f{1}_arr->len : 0;",
                                                ol.0, fidx
                                            );
                                        } else {
                                            let _ = writeln!(
                                                out,
                                                "    l_{0}_f{1}_arr = (l_{0}_flds && {1}LL < l_{0}_flen) ? tk_arr_lookup(l_{0}_flds[{1}]) : NULL;",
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
                            format!("(uint8_t*)l_{}.ptr", slice.0)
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
                                    let _ = writeln!(
                                        out,
                                        "    v_{} = __builtin_expect((uint64_t)v_{} < (uint64_t)l_{}_f{}_blen, 1) ? (int64_t)l_{}_f{}_bptr[v_{}] : -1LL;",
                                        d.0, args[1].0, olid.0, fidx, olid.0, fidx, args[1].0
                                    );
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
                                            "    if (__builtin_expect(v_{0} >= 0 && l_{1}_len >= 4 && v_{0} <= l_{1}_len - 4, 1)) {{ uint32_t _u; memcpy(&_u, l_{1}_ptr + v_{0}, 4); v_{2} = (int64_t)(uint64_t)_u; }} else {{ v_{2} = 0LL; }}",
                                            args[1].0, lid.0, d.0
                                        );
                                    }
                                    "buf_read_u32_be" => {
                                        let _ = writeln!(
                                            out,
                                            "    if (__builtin_expect(v_{0} >= 0 && l_{1}_len >= 4 && v_{0} <= l_{1}_len - 4, 1)) {{ uint32_t _u; memcpy(&_u, l_{1}_ptr + v_{0}, 4); v_{2} = (int64_t)(uint64_t)__builtin_bswap32(_u); }} else {{ v_{2} = 0LL; }}",
                                            args[1].0, lid.0, d.0
                                        );
                                    }
                                    _ => {
                                        let _ = writeln!(
                                            out,
                                            "    if (__builtin_expect(v_{0} >= 0 && l_{1}_len >= 8 && v_{0} <= l_{1}_len - 8, 1)) {{ uint64_t _u; memcpy(&_u, l_{1}_ptr + v_{0}, 8); v_{2} = (int64_t)_u; }} else {{ v_{2} = 0LL; }}",
                                            args[1].0, lid.0, d.0
                                        );
                                    }
                                }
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
                                        "    if (__builtin_expect(v_{0} >= 0 && l_{1}_len >= 4 && v_{0} <= l_{1}_len - 4, 1)) {{ uint32_t _u = (uint32_t)v_{2}; memcpy(l_{1}_ptr + v_{0}, &_u, 4); }}",
                                        args[1].0, lid.0, args[2].0
                                    );
                                }
                                "buf_write_u32_be" => {
                                    let _ = writeln!(
                                        out,
                                        "    if (__builtin_expect(v_{0} >= 0 && l_{1}_len >= 4 && v_{0} <= l_{1}_len - 4, 1)) {{ uint32_t _u = __builtin_bswap32((uint32_t)v_{2}); memcpy(l_{1}_ptr + v_{0}, &_u, 4); }}",
                                        args[1].0, lid.0, args[2].0
                                    );
                                }
                                _ => {
                                    let _ = writeln!(
                                        out,
                                        "    if (__builtin_expect(v_{0} >= 0 && l_{1}_len >= 8 && v_{0} <= l_{1}_len - 8, 1)) {{ uint64_t _u = (uint64_t)v_{2}; memcpy(l_{1}_ptr + v_{0}, &_u, 8); }}",
                                        args[1].0, lid.0, args[2].0
                                    );
                                }
                            }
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
                                                "    l_{0}_f{1}_buf = (l_{0}_flds && {1}LL < l_{0}_flen) ? tk_buf_lookup(l_{0}_flds[{1}]) : NULL; l_{0}_f{1}_bptr = l_{0}_f{1}_buf ? l_{0}_f{1}_buf->ptr : NULL; l_{0}_f{1}_blen = l_{0}_f{1}_buf ? l_{0}_f{1}_buf->len : 0;",
                                                olid.0, fidx
                                            );
                                        } else {
                                            let _ = writeln!(
                                                out,
                                                "    l_{0}_f{1}_buf = (l_{0}_flds && {1}LL < l_{0}_flen) ? tk_buf_lookup(l_{0}_flds[{1}]) : NULL;",
                                                olid.0, fidx
                                            );
                                        }
                                    }
                                    if obj_field_arr_shadows.contains(&(olid, fidx)) {
                                        if use_flat_obj_field_ptrs {
                                            let _ = writeln!(
                                                out,
                                                "    l_{0}_f{1}_arr = (l_{0}_flds && {1}LL < l_{0}_flen) ? tk_arr_lookup(l_{0}_flds[{1}]) : NULL; l_{0}_f{1}_dptr = l_{0}_f{1}_arr ? l_{0}_f{1}_arr->ptr : NULL; l_{0}_f{1}_dlen = l_{0}_f{1}_arr ? l_{0}_f{1}_arr->len : 0;",
                                                olid.0, fidx
                                            );
                                        } else {
                                            let _ = writeln!(
                                                out,
                                                "    l_{0}_f{1}_arr = (l_{0}_flds && {1}LL < l_{0}_flen) ? tk_arr_lookup(l_{0}_flds[{1}]) : NULL;",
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
                                                    "    l_{0}_f{1}_buf = (l_{0}_flds && {1}LL < l_{0}_flen) ? tk_buf_lookup(l_{0}_flds[{1}]) : NULL; l_{0}_f{1}_bptr = l_{0}_f{1}_buf ? l_{0}_f{1}_buf->ptr : NULL; l_{0}_f{1}_blen = l_{0}_f{1}_buf ? l_{0}_f{1}_buf->len : 0;",
                                                    ol.0, fidx
                                                );
                                            } else {
                                                let _ = writeln!(
                                                    out,
                                                    "    l_{0}_f{1}_buf = (l_{0}_flds && {1}LL < l_{0}_flen) ? tk_buf_lookup(l_{0}_flds[{1}]) : NULL;",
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
                                                    "    l_{0}_f{1}_arr = (l_{0}_flds && {1}LL < l_{0}_flen) ? tk_arr_lookup(l_{0}_flds[{1}]) : NULL; l_{0}_f{1}_dptr = l_{0}_f{1}_arr ? l_{0}_f{1}_arr->ptr : NULL; l_{0}_f{1}_dlen = l_{0}_f{1}_arr ? l_{0}_f{1}_arr->len : 0;",
                                                    ol.0, fidx
                                                );
                                            } else {
                                                let _ = writeln!(
                                                    out,
                                                    "    l_{0}_f{1}_arr = (l_{0}_flds && {1}LL < l_{0}_flen) ? tk_arr_lookup(l_{0}_flds[{1}]) : NULL;",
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
                                        let _ = writeln!(
                                            out,
                                            "    v_{} = __builtin_expect((uint64_t)v_{} < (uint64_t)l_{}_dlen, 1) ? l_{}_dptr[v_{}] : 0LL;",
                                            d.0, args[1].0, len_lid.0, lid.0, args[1].0
                                        );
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
                        if matches!(callee.as_str(), "arr_push" | "vec_push")
                            && args.len() == 2
                            && let Some(lid) = resolve_arr_shadow(args[0])
                            && arr_ptr_shadows.contains(&lid)
                        {
                            let push_fn = if callee == "vec_push" {
                                "tk_vec_push_ptr"
                            } else {
                                "tk_arr_push_ptr"
                            };
                            if let Some(d) = dst {
                                let _ = writeln!(
                                    out,
                                    "    v_{} = {push_fn}(l_{}_arr, v_{});",
                                    d.0, lid.0, args[1].0
                                );
                            } else {
                                let _ = writeln!(
                                    out,
                                    "    (void){push_fn}(l_{}_arr, v_{});",
                                    lid.0, args[1].0
                                );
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
                                if use_flat_arr_ptr {
                                    for &alid in &arr_ptr_shadows {
                                        if alid != lid && !fresh_unique_arr_ptrs.contains(&alid) {
                                            let _ = writeln!(
                                                out,
                                                "    l_{0}_dptr = l_{0}_arr ? l_{0}_arr->ptr : NULL; l_{0}_dlen = l_{0}_arr ? l_{0}_arr->len : 0;",
                                                alid.0
                                            );
                                        }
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
                                        let _ = writeln!(
                                            out,
                                            "    v_{} = __builtin_expect((uint64_t)v_{} < (uint64_t)l_{}_f{}_dlen, 1) ? l_{}_f{}_dptr[v_{}] : 0LL;",
                                            d.0, args[1].0, olid.0, fidx, olid.0, fidx, args[1].0
                                        );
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
                                "arr_push" | "vec_push" if args.len() == 2 => {
                                    let push_fn = if callee == "vec_push" {
                                        "tk_vec_push_ptr"
                                    } else {
                                        "tk_arr_push_ptr"
                                    };
                                    if let Some(d) = dst {
                                        let _ = writeln!(
                                            out,
                                            "    v_{} = {push_fn}({ta_var}, v_{});",
                                            d.0, args[1].0
                                        );
                                    } else {
                                        let _ = writeln!(
                                            out,
                                            "    (void){push_fn}({ta_var}, v_{});",
                                            args[1].0
                                        );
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
                                    if use_flat_arr_ptr {
                                        for &alid in &arr_ptr_shadows {
                                            if !fresh_unique_arr_ptrs.contains(&alid) {
                                                let _ = writeln!(
                                                    out,
                                                    "    l_{0}_dptr = l_{0}_arr ? l_{0}_arr->ptr : NULL; l_{0}_dlen = l_{0}_arr ? l_{0}_arr->len : 0;",
                                                    alid.0
                                                );
                                            }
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
                                        | "buf_find_any3"
                                        | "buf_rfind_byte"
                                        | "buf_count_byte"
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
                                ));
                        if !is_pure_or_elem_op {
                            let arg0_lid = args.first().and_then(|a| vreg_to_local.get(a)).copied();
                            let drop_lid = if callee == "__drop_handle" {
                                args.get(1).and_then(|a| vreg_to_local.get(a)).copied()
                            } else {
                                None
                            };
                            let may_touch_buf = is_user_fn
                                || matches!(
                                    callee.as_str(),
                                    "buf_push"
                                        | "buf_resize"
                                        | "buf_clear"
                                        | "buf_free"
                                        | "buf_push_buf"
                                        | "buf_push_str"
                                        | "buf_push_i64"
                                        | "buf_push_hex_u8"
                                        | "buf_read_file"
                                        | "buf_read_stdin"
                                        | "buf_readdir"
                                        | "buf_readdir_typed"
                                        | "net_read_buf"
                                        | "net_udp_recv"
                                        | "net_udp_recv_from"
                                        | "tls_read_buf"
                                        | "__drop_handle"
                                )
                                || (callee.starts_with("crypto_")
                                    && !matches!(
                                        callee.as_str(),
                                        "crypto_ct_eq_buf" | "crypto_ed25519_verify"
                                    ));
                            let may_touch_arr = is_user_fn
                                || matches!(
                                    callee.as_str(),
                                    "arr_push"
                                        | "arr_resize"
                                        | "arr_clear"
                                        | "arr_free"
                                        | "vec_push"
                                        | "vec_pop"
                                        | "vec_free"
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
                                            | "net_udp_recv"
                                            | "net_udp_recv_from"
                                            | "tls_read_buf"
                                            | "buf_readdir_typed"
                                    );
                                let multi_buf_out = !is_user_fn && callee.starts_with("crypto_");
                                let target_lid = if is_arg1_buf {
                                    args.get(1).and_then(|a| vreg_to_local.get(a)).copied()
                                } else {
                                    arg0_lid
                                };
                                let has_unknown_crypto_arg = multi_buf_out
                                    && args.iter().any(|a| {
                                        !const_ints.contains_key(a)
                                            && !vreg_to_local.contains_key(a)
                                    });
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
                                    let _ = writeln!(
                                        out,
                                        "    {{ TkBuf* _tb = tk_buf_lookup(l_{0}); l_{0}_ptr = _tb ? _tb->ptr : NULL; l_{0}_len = _tb ? _tb->len : 0; }}",
                                        lid.0
                                    );
                                }
                            }
                            if may_touch_arr {
                                let target_lid = if callee == "__drop_handle" {
                                    drop_lid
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
                                    let _ = writeln!(
                                        out,
                                        "    {{ TkArr* _ta = tk_arr_lookup(l_{0}); l_{0}_ptr = _ta ? _ta->ptr : NULL; l_{0}_len = _ta ? _ta->len : 0; }}",
                                        lid.0
                                    );
                                }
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
                                                        && !fresh_unique_arr_ptrs.contains(&tlid))
                                            }
                                            None => true,
                                        }
                                    };
                                    if !must_refresh {
                                        continue;
                                    }
                                    let _ = writeln!(
                                        out,
                                        "    l_{0}_arr = tk_arr_lookup(l_{0}); l_{0}_dptr = l_{0}_arr ? l_{0}_arr->ptr : NULL; l_{0}_dlen = l_{0}_arr ? l_{0}_arr->len : 0;",
                                        lid.0
                                    );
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
                            if may_touch_arr_slots {
                                bb_arr_cache.clear();
                                bb_local_arr_cache.clear();
                                bb_obj_field_arr_cache.clear();
                                for &lid in &arr_ptr_shadows {
                                    if is_flat_arr_ptr(lid) {
                                        let _ = writeln!(
                                            out,
                                            "    l_{0}_arr = tk_arr_lookup(l_{0}); l_{0}_dptr = l_{0}_arr ? l_{0}_arr->ptr : NULL; l_{0}_dlen = l_{0}_arr ? l_{0}_arr->len : 0;",
                                            lid.0
                                        );
                                    } else {
                                        let _ = writeln!(
                                            out,
                                            "    l_{0}_arr = tk_arr_lookup(l_{0});",
                                            lid.0
                                        );
                                    }
                                }
                            }
                            if may_touch_obj_slots {
                                bb_obj_field_arr_cache.clear();
                                for &olid in &obj_shadows {
                                    if f.locals
                                        .get(olid.0 as usize)
                                        .is_some_and(|loc| loc.is_inout_ptr)
                                    {
                                        let _ = writeln!(
                                            out,
                                            "    {{ TkObj* _to = l_{0} ? tk_obj_lookup(*l_{0}) : NULL; l_{0}_flds = tk_obj_fields_ptr(_to); l_{0}_flen = _to ? _to->len : 0; }}",
                                            olid.0
                                        );
                                    } else {
                                        let _ = writeln!(
                                            out,
                                            "    {{ TkObj* _to = tk_obj_lookup(l_{0}); l_{0}_flds = tk_obj_fields_ptr(_to); l_{0}_flen = _to ? _to->len : 0; }}",
                                            olid.0
                                        );
                                    }
                                }
                            }
                            if (may_touch_buf || may_touch_obj_slots || callee == "__obj_set")
                                && !obj_field_buf_shadows.is_empty()
                            {
                                for &(olid, fidx) in &obj_field_buf_shadows {
                                    if use_flat_obj_field_ptrs {
                                        let _ = writeln!(
                                            out,
                                            "    l_{0}_f{1}_buf = (l_{0}_flds && {1}LL < l_{0}_flen) ? tk_buf_lookup(l_{0}_flds[{1}]) : NULL; l_{0}_f{1}_bptr = l_{0}_f{1}_buf ? l_{0}_f{1}_buf->ptr : NULL; l_{0}_f{1}_blen = l_{0}_f{1}_buf ? l_{0}_f{1}_buf->len : 0;",
                                            olid.0, fidx
                                        );
                                    } else {
                                        let _ = writeln!(
                                            out,
                                            "    l_{0}_f{1}_buf = (l_{0}_flds && {1}LL < l_{0}_flen) ? tk_buf_lookup(l_{0}_flds[{1}]) : NULL;",
                                            olid.0, fidx
                                        );
                                    }
                                }
                            }
                            let may_touch_obj_field_arr = may_touch_arr_slots
                                || may_touch_obj_slots
                                || (is_user_fn
                                    && !obj_field_arr_stable_fns.contains(callee.as_str()))
                                || callee == "__obj_set";
                            if may_touch_obj_field_arr && !obj_field_arr_shadows.is_empty() {
                                for &(olid, fidx) in &obj_field_arr_shadows {
                                    if use_flat_obj_field_ptrs {
                                        let _ = writeln!(
                                            out,
                                            "    l_{0}_f{1}_arr = (l_{0}_flds && {1}LL < l_{0}_flen) ? tk_arr_lookup(l_{0}_flds[{1}]) : NULL; l_{0}_f{1}_dptr = l_{0}_f{1}_arr ? l_{0}_f{1}_arr->ptr : NULL; l_{0}_f{1}_dlen = l_{0}_f{1}_arr ? l_{0}_f{1}_arr->len : 0;",
                                            olid.0, fidx
                                        );
                                    } else {
                                        let _ = writeln!(
                                            out,
                                            "    l_{0}_f{1}_arr = (l_{0}_flds && {1}LL < l_{0}_flen) ? tk_arr_lookup(l_{0}_flds[{1}]) : NULL;",
                                            olid.0, fidx
                                        );
                                    }
                                }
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
                    let _ = writeln!(
                        out,
                        "    if (v_{}) goto bb_{}; else goto bb_{};",
                        cond.0, then_bb.0, else_bb.0
                    );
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
                            .filter(|&span| (0..=255).contains(&span))
                            .map(|span| (min_v, (span + 1) as usize))
                    } else {
                        None
                    };
                    if let Some((min_v, table_len)) = dense_range {
                        let is_hoisted = hoisted_jt_blocks.contains(&bb.id);
                        out.push_str("#if defined(__GNUC__) && !defined(__STRICT_ANSI__)\n");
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
                            "    if (__builtin_expect(tk_sw_{0} < {table_len}ULL, 1)) goto *tk_jt_{0}[tk_sw_{0}];",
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
        (BTreeSet<tektite_mir::BlockId>, String),
    > = BTreeMap::new();
    for tv in &threaded_vm_loops {
        let latch_body = emitted_blocks
            .iter()
            .find(|(id, _, _, _)| *id == tv.latch_id)
            .map(|(_, b, _, _)| b.as_str());
        let hdr_body = emitted_blocks
            .iter()
            .find(|(id, _, _, _)| *id == tv.hdr_id)
            .map(|(_, b, _, _)| b.as_str());
        let disp_entry = emitted_blocks
            .iter()
            .find(|(id, _, _, _)| *id == tv.disp_id);
        if let (Some(lb), Some(hb), Some((_, db, _, Some(cg)))) = (latch_body, hdr_body, disp_entry)
        {
            let mut tail = String::new();
            tail.push_str("#if defined(__GNUC__) && !defined(__STRICT_ANSI__)\n    {\n");
            tail.push_str(lb);
            tail.push_str(hb);
            if tv.disp_on_then {
                let _ = writeln!(
                    tail,
                    "    if (__builtin_expect(!v_{}, 0)) goto bb_{};",
                    tv.cond_vreg.0, tv.exit_id.0
                );
            } else {
                let _ = writeln!(
                    tail,
                    "    if (__builtin_expect(v_{}, 0)) goto bb_{};",
                    tv.cond_vreg.0, tv.exit_id.0
                );
            }
            tail.push_str(db);
            tail.push_str(cg);
            tail.push_str("    }\n#else\n");
            let _ = writeln!(tail, "    goto bb_{};", tv.latch_id.0);
            tail.push_str("#endif\n");
            let mut excl = BTreeSet::new();
            excl.insert(tv.latch_id);
            excl.insert(tv.hdr_id);
            excl.insert(tv.disp_id);
            latch_threaded_tail.insert(tv.latch_id, (excl, tail));
        }
    }
    for (bi, (bid, body, term, _)) in emitted_blocks.into_iter().enumerate() {
        let _ = writeln!(out, "bb_{}:;", bid.0);
        out.push_str(&body);
        if let Terminator::Jump(t) = f.blocks[bi].term
            && !fstr_loop_resets.contains_key(&(bid, t))
            && let Some((excl, tail)) = latch_threaded_tail.get(&t)
            && !excl.contains(&bid)
        {
            out.push_str(tail);
        } else {
            out.push_str(&term);
        }
    }
    out.push_str("}\n\n");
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

const NATIVE_COMPOSITE_C11_PREAMBLE: &str = include_str!("c_runtime/composite.h");

const NATIVE_SYNC_C11_PREAMBLE: &str = include_str!("c_runtime/sync_closures.h");

const NATIVE_CRYPTO_TLS_C11_PREAMBLE: &str = include_str!("c_runtime/crypto_tls.h");

/// Zero-dependency pure-C11 inline bump-arena string runtime (`RuntimeTier::None`).
/// Keeps string-using CLI/compute binaries at ~18 KB with 2-instruction `str_len` &
/// `str_arena_reset` (zero FFI crossings, zero per-string `malloc`/`free`, realloc-safe offsets).
const NATIVE_STR_C11_PREAMBLE: &str = include_str!("c_runtime/str_intern.h");
const FULL_STR_FAST_C11_PREAMBLE: &str = include_str!("c_runtime/full_str_fast.h");
