//! Builtin type queries, compile-time asset embedding, string-arena escape analysis,
//! and closure free-variable collection.

use crate::ir::{LocalId, MirLocal, MirType};
use std::collections::{BTreeMap, BTreeSet};
use tektite_syntax::ast::{
    Block, DeferBody, ElseBranch, Expr, ExprKind, MatchArmBody, Pattern, Stmt, StmtKind,
};
use tektite_types::Ty;

pub(crate) fn builtin_return_mir_type(fname: &str) -> MirType {
    match fname {
        "buf_as_slice" | "slice_sub" | "str_as_bytes" => MirType::Slice(Box::new(MirType::U8)),
        "arr_as_slice" => MirType::Slice(Box::new(MirType::I64)),
        "vec_new" | "vec_with_capacity" => MirType::Vec,
        "map_new" | "map_with_capacity" => MirType::Map,
        "smap_new" | "smap_named" => MirType::StrMap,
        "svec_new" | "io_read_lines" | "sha256_files" | "fs_readdir" | "fs_walk" | "env_list" => {
            MirType::StrVec
        }
        "bytes_new"
        | "bytes_from_str"
        | "bytes_slice"
        | "base64_decode"
        | "crypto_sha1_buf"
        | "fd_read"
        | "fd_read_exact"
        | "fd_pread"
        | "l3_build_udp"
        | "ws_encode_text"
        | "mux_recv_bytes"
        | "mux_poll_control"
        | "mux_tcp_roundtrip"
        | "mux_stdio_roundtrip"
        | "io_read_chunk"
        | "ui_encode_png"
        | "img_encode_png"
        | "img_encode_bmp"
        | "img_encode_ppm"
        | "audio_encode_wav"
        | "cbor_encode_json"
        | "msgpack_encode_json"
        | "lz4_compress"
        | "lz4_decompress"
        | "bytes_from_buf"
        | "web_req_body_bytes"
        | "zip_finish"
        | "zip_read_bytes" => MirType::Bytes,
        "mem_load_f32" | "mem_load_f64" | "ptr_get_f64" | "arr_sum_f64" | "arr_min_f64"
        | "arr_max_f64" | "gpu_reduce_sum_f32" | "gpu_reduce_f64" => MirType::F64,
        "str_from_i64"
        | "str_from_f64"
        | "str_from_bool"
        | "str_concat"
        | "str_slice"
        | "str_trim"
        | "str_split_get"
        | "str_replace"
        | "fs_read_str"
        | "ns_read_str"
        | "json_get_str"
        | "json_get_raw"
        | "json_kv_i64"
        | "parquet_read_json"
        | "parquet_metadata_json"
        | "df_schema_json"
        | "df_col_stats"
        | "df_col_str"
        | "gpu_device_name"
        | "gpu_backend_name"
        | "mem_str_slice"
        | "http_get_body"
        | "cli_arg"
        | "cli_subcommand"
        | "cli_get"
        | "cli_passthrough_cmd"
        | "cli_passthrough_args"
        | "cli_passthrough_get"
        | "cli_output"
        | "http_req_method"
        | "http_req_uri"
        | "http_req_headers_json"
        | "http_req_body"
        | "http_fetch_body"
        | "http_client_request"
        | "http_client_post"
        | "http_resp_headers_json"
        | "http_resp_header"
        | "http_resp_body"
        | "web_params_json"
        | "regex_find"
        | "regex_captures_json"
        | "regex_find_all_json"
        | "regex_replace"
        | "regex_replace_all"
        | "time_utc_rfc3339"
        | "net_peer_ip"
        | "tls_kx_group"
        | "tls_last_error"
        | "json_escape"
        | "data_flatten_metrics"
        | "smap_get"
        | "smap_key_at"
        | "smap_val_at"
        | "shared_str_get"
        | "cli_argv0"
        | "sys_signal_name"
        | "svec_get"
        | "svec_join"
        | "io_read_line"
        | "io_wc_stream"
        | "fs_mode_str"
        | "fs_mtime_str"
        | "fs_readlink"
        | "fs_realpath"
        | "sys_username"
        | "sys_groupname"
        | "str_to_lower"
        | "str_to_upper"
        | "str_pad_left"
        | "str_pad_right"
        | "path_basename"
        | "path_dirname"
        | "path_ext"
        | "path_join"
        | "sha256_str"
        | "sha256_file"
        | "sbuf_finish"
        | "buf_to_str"
        | "sys_errno_lookup"
        | "swiss_applet_help"
        | "embed_str"
        | "embed_file"
        | "web_match"
        | "web_param"
        | "web_query"
        | "web_header"
        | "web_cors_headers"
        | "web_proxy_forward"
        | "web_req_read"
        | "web_req_field"
        | "web_ws_recv"
        | "cfg_get"
        | "redis_cmd"
        | "pg_query"
        | "tui_read_key"
        | "tui_poll_event"
        | "tui_box"
        | "tui_sparkline"
        | "tui_bar"
        | "tui_sys_telemetry"
        | "auth_hash_password"
        | "auth_jwt_sign"
        | "auth_jwt_verify"
        | "auth_sign_cookie"
        | "auth_verify_cookie"
        | "auth_bearer"
        | "auth_basic_user"
        | "auth_basic_pass"
        | "web_form_get"
        | "web_cookie_get"
        | "ui_last_event_id"
        | "ui_focused_id"
        | "ui_hovered_id"
        | "ui_last_key"
        | "ui_input_value"
        | "dom_value"
        | "dom_str_get"
        | "dom_escape_html"
        | "dom_url_encode"
        | "dom_storage_get"
        | "dom_event_action"
        | "dom_event_id"
        | "dom_event_key"
        | "dom_route"
        | "dom_store_get"
        | "dom_store_id_at"
        | "dom_store_view_id_at"
        | "dom_store_field"
        | "dom_json_get"
        | "dom_boot_js"
        | "dom_ui_css"
        | "dom_brand_svg"
        | "dom_last_toast"
        | "dom_get_text"
        | "dom_get_html"
        | "ui_export_svg"
        | "svg_to_str"
        | "yaml_to_json"
        | "json_to_yaml"
        | "yaml_get"
        | "cbor_decode_json"
        | "msgpack_decode_json"
        | "md_to_html"
        | "zip_list_json"
        | "zip_read_str"
        | "git_head_branch"
        | "git_head_commit"
        | "git_blob_hash"
        | "web_cookie_set"
        | "web_html_escape"
        | "web_etag"
        | "web_json_get"
        | "web_asset_etag"
        | "web_asset_mime"
        | "web_req_tag"
        | "web_req_header"
        | "web_req_cookie"
        | "web_client_ip"
        | "web_multipart_get"
        | "web_multipart_filename"
        | "auth_hash_password_argon2"
        | "auth_ed25519_keypair"
        | "auth_jwt_sign_ed25519"
        | "auth_jwt_verify_ed25519"
        | "auth_jwt_verify_rs256_jwk"
        | "blake3_hex_buf"
        | "toml_to_json"
        | "webpush_vapid_keygen"
        | "webpush_vapid_jwt"
        | "auth_csrf_token"
        | "auth_webauthn_challenge"
        | "auth_webauthn_verify_register"
        | "redis_pool_cmd"
        | "pg_pool_query"
        | "web_proxy_forward_safe"
        | "auth_hash_password_argon2_params"
        | "redis_cmd_args"
        | "redis_pool_cmd_args"
        | "pg_query_params"
        | "pg_pool_query_params"
        | "env_get"
        | "cwd_str"
        | "stdin_read_line"
        | "sqlite_query_str"
        | "sqlite_query_rows_str"
        | "sqlite_query_json"
        | "sqlite_stmt_query_json"
        | "sqlite_col_str"
        | "test_tempdir"
        | "test_path_join"
        | "test_proc_stdout"
        | "test_proc_stderr"
        | "test_http_url"
        | "test_http_post_body"
        | "bytes_to_str"
        | "base64_encode"
        | "base64_encode_buf"
        | "fs_statfs_json"
        | "slice_to_str"
        | "sys_mount_9p_cmd"
        | "sys_resolve_beneath_path"
        | "ninep_l_read_str"
        | "l3_udp_payload_str"
        | "l3_udp_echo_roundtrip"
        | "l3_tcp_echo_roundtrip"
        | "ws_decode_text"
        | "k8s_ephemeral_patch"
        | "k8s_kubeconfig_server"
        | "proc_exec_stdout"
        | "proc_read_line"
        | "sys_nix_closure"
        | "sys_write_resolv_conf" => MirType::Str,
        _ => MirType::I64,
    }
}

fn guess_asset_mime(path: &str) -> &'static str {
    let ext = path
        .rsplit('.')
        .next()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "json" => "application/json",
        "svg" => "image/svg+xml",
        "wasm" => "application/wasm",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "txt" | "md" => "text/plain; charset=utf-8",
        "xml" => "application/xml",
        _ => "application/octet-stream",
    }
}

const MAX_COMPILE_TIME_EMBED_BYTES: u64 = 64 * 1024 * 1024;

/// Safely read a compile-time embedded file (`embed_file!`, `embed_str`, `embed_asset`)
/// strictly confined beneath the current project directory:
/// rejects empty paths, NUL bytes, absolute/rooted paths, `..` traversal, escaping symlinks,
/// non-regular files, and files larger than 64 MiB.
pub(crate) fn read_confined_embed_bytes(rel_path: &str) -> Option<Vec<u8>> {
    use std::path::{Component, Path};
    if rel_path.is_empty() || rel_path.contains('\0') {
        return None;
    }
    let rel = Path::new(rel_path);
    if rel.is_absolute() {
        return None;
    }
    for comp in rel.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return None;
        }
    }
    let root = std::env::current_dir().ok()?.canonicalize().ok()?;
    let canon = root.join(rel).canonicalize().ok()?;
    if !canon.starts_with(&root) {
        return None;
    }
    let meta = std::fs::metadata(&canon).ok()?;
    if !meta.is_file() || meta.len() > MAX_COMPILE_TIME_EMBED_BYTES {
        return None;
    }
    std::fs::read(&canon).ok()
}

pub(crate) fn compile_time_embed_asset(
    rel_path: &str,
) -> (String, String, Vec<u8>, Vec<u8>, Vec<u8>) {
    use std::io::Write as _;

    let raw = read_confined_embed_bytes(rel_path).unwrap_or_default();
    let mime = guess_asset_mime(rel_path).to_string();
    let hash = blake3::hash(&raw);
    let hex = hash.to_hex();
    let etag = format!("\"b3-{}\"", &hex.as_str()[..16]);

    // Pre-compress with Gzip level 9 (flate2)
    let mut gz_enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    let _ = gz_enc.write_all(&raw);
    let gzip = gz_enc.finish().unwrap_or_default();

    // Pre-compress with Brotli quality 11 (RFC 7932, lgwin=22)
    let mut brotli = Vec::new();
    {
        let mut br_enc = brotli::CompressorWriter::new(&mut brotli, 4096, 11, 22);
        let _ = br_enc.write_all(&raw);
        let _ = br_enc.flush();
    }

    (mime, etag, raw, gzip, brotli)
}

type WasmEmbedFn = fn(&str) -> Option<Vec<u8>>;
static WASM_EMBED_COMPILER: std::sync::OnceLock<WasmEmbedFn> = std::sync::OnceLock::new();

/// Register the `.tek` → `.wasm` compiler hook used by compile-time `embed_wasm("frontend.tek")`.
pub fn register_wasm_embed_compiler(f: WasmEmbedFn) {
    let _ = WASM_EMBED_COMPILER.set(f);
}

pub(crate) fn compile_time_embed_wasm(
    rel_path: &str,
) -> (String, String, Vec<u8>, Vec<u8>, Vec<u8>) {
    use std::io::Write as _;

    let raw = WASM_EMBED_COMPILER
        .get()
        .and_then(|f| f(rel_path))
        .unwrap_or_default();
    let mime = "application/wasm".to_string();
    let hash = blake3::hash(&raw);
    let hex = hash.to_hex();
    let etag = format!("\"b3-{}\"", &hex.as_str()[..16]);

    let mut gz_enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    let _ = gz_enc.write_all(&raw);
    let gzip = gz_enc.finish().unwrap_or_default();

    let mut brotli = Vec::new();
    {
        let mut br_enc = brotli::CompressorWriter::new(&mut brotli, 4096, 11, 22);
        let _ = br_enc.write_all(&raw);
        let _ = br_enc.flush();
    }

    (mime, etag, raw, gzip, brotli)
}

pub(crate) fn mir_to_approx_ty(ty: &MirType) -> Ty {
    match ty {
        MirType::F64 => Ty::F64,
        MirType::Bool => Ty::Bool,
        MirType::U8 => Ty::U8,
        MirType::U64 => Ty::U64,
        MirType::Str => Ty::Str,
        MirType::ByteBuf => Ty::Struct("ByteBuf".to_string()),
        MirType::IntArr => Ty::Struct("IntArr".to_string()),
        MirType::StrVec => Ty::Struct("StrVec".to_string()),
        MirType::StrMap => Ty::Struct("StrMap".to_string()),
        MirType::Vec => Ty::Vec(Box::new(Ty::Unknown)),
        MirType::Map => Ty::Map(Box::new(Ty::Unknown), Box::new(Ty::Unknown)),
        MirType::Struct(s) => Ty::Struct(s.clone()),
        MirType::Enum(e) => Ty::Enum(e.clone()),
        MirType::Slice(inner) => Ty::Slice(Box::new(mir_to_approx_ty(inner))),
        MirType::Void => Ty::Unit,
        _ => Ty::I64,
    }
}

pub(crate) fn is_primitive_scalar_mir_ty(ty: &MirType) -> bool {
    matches!(
        ty,
        MirType::I64 | MirType::U64 | MirType::F64 | MirType::Bool | MirType::U8 | MirType::Void
    )
}

pub(crate) fn is_str_allocating_fn(name: &str) -> bool {
    matches!(
        name,
        "str_concat"
            | "str_slice"
            | "str_from_i64"
            | "str_from_f64"
            | "str_to_upper"
            | "str_to_lower"
            | "str_trim"
            | "str_replace"
            | "str_repeat"
            | "str_pad_left"
            | "str_pad_right"
            | "str_join"
            | "buf_to_str"
            | "bytes_to_str"
    )
}

pub(crate) fn is_str_arena_safe_fn(name: &str) -> bool {
    is_str_allocating_fn(name)
        || matches!(
            name,
            "str_len"
                | "str_eq"
                | "str_cmp"
                | "str_contains"
                | "str_starts_with"
                | "str_ends_with"
                | "str_find"
                | "str_byte_at"
                | "str_parse_i64"
                | "str_parse_f64"
                | "str_hash"
                | "str_print"
                | "str_eprint"
                | "str_write"
                | "buf_write_str"
                | "buf_append_str"
                | "buf_len"
                | "buf_get"
                | "buf_set"
                | "buf_push"
                | "buf_new"
                | "arr_new"
                | "arr_len"
                | "arr_get"
                | "arr_set"
                | "arr_push"
                | "assert"
                | "assert_eq"
                | "assert_ne"
                | "assert_gt"
                | "assert_lt"
                | "assert_str_eq"
                | "assert_contains"
                | "rt_live_handles"
                | "rt_mem_stats"
                | "f64"
                | "i64"
                | "u64"
        )
}

pub(crate) fn is_str_allocating_method(method: &str) -> bool {
    matches!(
        method,
        "concat" | "slice" | "trim" | "to_upper" | "to_lower" | "replace" | "repeat" | "to_str"
    )
}

pub(crate) fn is_str_arena_safe_method(method: &str) -> bool {
    is_str_allocating_method(method)
        || matches!(
            method,
            "len"
                | "is_empty"
                | "eq"
                | "contains"
                | "starts_with"
                | "ends_with"
                | "find"
                | "byte_at"
                | "parse_i64"
                | "parse_f64"
                | "hash"
                | "write_str"
                | "append_str"
                | "get"
                | "sqrt"
                | "writeln"
        )
}

fn scan_str_arena_expr(
    e: &Expr,
    allocates: &mut bool,
    unsafe_escape: &mut bool,
    outer_locals: &[MirLocal],
    outer_names: &BTreeMap<String, LocalId>,
) {
    if *unsafe_escape {
        return;
    }
    match &e.kind {
        ExprKind::FStr(parts) => {
            *allocates = true;
            for p in parts {
                if let tektite_syntax::ast::FStrPart::Expr(inner)
                | tektite_syntax::ast::FStrPart::Formatted(inner, _) = p
                {
                    scan_str_arena_expr(inner, allocates, unsafe_escape, outer_locals, outer_names);
                }
            }
        }
        ExprKind::Call { callee, args, .. } => {
            if let ExprKind::Ident(fname) = &callee.kind {
                if is_str_allocating_fn(fname) {
                    *allocates = true;
                }
                if !is_str_arena_safe_fn(fname) {
                    *unsafe_escape = true;
                    return;
                }
            } else {
                *unsafe_escape = true;
                return;
            }
            for a in args {
                scan_str_arena_expr(
                    &a.value,
                    allocates,
                    unsafe_escape,
                    outer_locals,
                    outer_names,
                );
            }
        }
        ExprKind::MethodCall {
            receiver,
            method,
            args,
            ..
        } => {
            if is_str_allocating_method(method) {
                *allocates = true;
            }
            if !is_str_arena_safe_method(method) {
                *unsafe_escape = true;
                return;
            }
            scan_str_arena_expr(
                receiver,
                allocates,
                unsafe_escape,
                outer_locals,
                outer_names,
            );
            for a in args {
                scan_str_arena_expr(
                    &a.value,
                    allocates,
                    unsafe_escape,
                    outer_locals,
                    outer_names,
                );
            }
        }
        ExprKind::Binary { lhs, rhs, .. } => {
            scan_str_arena_expr(lhs, allocates, unsafe_escape, outer_locals, outer_names);
            scan_str_arena_expr(rhs, allocates, unsafe_escape, outer_locals, outer_names);
        }
        ExprKind::Unary { expr, .. } | ExprKind::Try(expr) | ExprKind::Field { base: expr, .. } => {
            scan_str_arena_expr(expr, allocates, unsafe_escape, outer_locals, outer_names);
        }
        ExprKind::Index { base, index } => {
            scan_str_arena_expr(base, allocates, unsafe_escape, outer_locals, outer_names);
            scan_str_arena_expr(index, allocates, unsafe_escape, outer_locals, outer_names);
        }
        ExprKind::If {
            cond,
            then_block,
            else_block,
        } => {
            scan_str_arena_expr(cond, allocates, unsafe_escape, outer_locals, outer_names);
            scan_str_arena_block(
                then_block,
                allocates,
                unsafe_escape,
                outer_locals,
                outer_names,
            );
            scan_str_arena_block(
                else_block,
                allocates,
                unsafe_escape,
                outer_locals,
                outer_names,
            );
        }
        ExprKind::Block(b) => {
            scan_str_arena_block(b, allocates, unsafe_escape, outer_locals, outer_names);
        }
        ExprKind::Match { scrutinee, arms } => {
            scan_str_arena_expr(
                scrutinee,
                allocates,
                unsafe_escape,
                outer_locals,
                outer_names,
            );
            for arm in arms {
                if let Some(g) = &arm.guard {
                    scan_str_arena_expr(g, allocates, unsafe_escape, outer_locals, outer_names);
                }
                match &arm.body {
                    MatchArmBody::Expr(e) => {
                        scan_str_arena_expr(e, allocates, unsafe_escape, outer_locals, outer_names)
                    }
                    MatchArmBody::Block(b) => {
                        scan_str_arena_block(b, allocates, unsafe_escape, outer_locals, outer_names)
                    }
                }
            }
        }
        ExprKind::Array(elems) | ExprKind::Tuple(elems) => {
            for el in elems {
                scan_str_arena_expr(el, allocates, unsafe_escape, outer_locals, outer_names);
            }
        }
        ExprKind::StructLit { fields, .. } | ExprKind::Record(fields) => {
            for (_, v) in fields {
                scan_str_arena_expr(v, allocates, unsafe_escape, outer_locals, outer_names);
            }
        }
        ExprKind::Range { start, end, .. } => {
            scan_str_arena_expr(start, allocates, unsafe_escape, outer_locals, outer_names);
            scan_str_arena_expr(end, allocates, unsafe_escape, outer_locals, outer_names);
        }
        ExprKind::Closure { .. } => {
            *unsafe_escape = true;
        }
        _ => {}
    }
}

fn scan_str_arena_stmt(
    stmt: &Stmt,
    allocates: &mut bool,
    unsafe_escape: &mut bool,
    outer_locals: &[MirLocal],
    outer_names: &BTreeMap<String, LocalId>,
) {
    if *unsafe_escape {
        return;
    }
    match &stmt.kind {
        StmtKind::Return(_) | StmtKind::Defer(_) => {
            *unsafe_escape = true;
        }
        StmtKind::Let { value, .. } | StmtKind::Var { value, .. } => {
            scan_str_arena_expr(value, allocates, unsafe_escape, outer_locals, outer_names);
        }
        StmtKind::Assign { target, value, .. } => {
            scan_str_arena_expr(value, allocates, unsafe_escape, outer_locals, outer_names);
            match &target.kind {
                ExprKind::Ident(name) => {
                    if let Some(&lid) = outer_names.get(name)
                        && !is_primitive_scalar_mir_ty(&outer_locals[lid.0 as usize].ty)
                    {
                        *unsafe_escape = true;
                    }
                }
                ExprKind::Field { .. } => {
                    *unsafe_escape = true;
                }
                ExprKind::Index { base, index } => {
                    scan_str_arena_expr(index, allocates, unsafe_escape, outer_locals, outer_names);
                    if let ExprKind::Ident(bname) = &base.kind
                        && let Some(&lid) = outer_names.get(bname)
                        && !matches!(
                            outer_locals[lid.0 as usize].ty,
                            MirType::ByteBuf | MirType::IntArr
                        )
                    {
                        *unsafe_escape = true;
                    } else {
                        *unsafe_escape = true;
                    }
                }
                _ => {
                    *unsafe_escape = true;
                }
            }
        }
        StmtKind::If {
            cond,
            then_block,
            else_branch,
        } => {
            scan_str_arena_expr(cond, allocates, unsafe_escape, outer_locals, outer_names);
            scan_str_arena_block(
                then_block,
                allocates,
                unsafe_escape,
                outer_locals,
                outer_names,
            );
            if let Some(eb) = else_branch {
                match eb.as_ref() {
                    ElseBranch::Block(b) => {
                        scan_str_arena_block(b, allocates, unsafe_escape, outer_locals, outer_names)
                    }
                    ElseBranch::If(s) => {
                        scan_str_arena_stmt(s, allocates, unsafe_escape, outer_locals, outer_names)
                    }
                }
            }
        }
        StmtKind::Match { scrutinee, arms } => {
            scan_str_arena_expr(
                scrutinee,
                allocates,
                unsafe_escape,
                outer_locals,
                outer_names,
            );
            for arm in arms {
                if let Some(g) = &arm.guard {
                    scan_str_arena_expr(g, allocates, unsafe_escape, outer_locals, outer_names);
                }
                match &arm.body {
                    MatchArmBody::Expr(e) => {
                        scan_str_arena_expr(e, allocates, unsafe_escape, outer_locals, outer_names)
                    }
                    MatchArmBody::Block(b) => {
                        scan_str_arena_block(b, allocates, unsafe_escape, outer_locals, outer_names)
                    }
                }
            }
        }
        StmtKind::While { cond, body, .. } => {
            scan_str_arena_expr(cond, allocates, unsafe_escape, outer_locals, outer_names);
            scan_str_arena_block(body, allocates, unsafe_escape, outer_locals, outer_names);
        }
        StmtKind::For { iter, body, .. } => {
            scan_str_arena_expr(iter, allocates, unsafe_escape, outer_locals, outer_names);
            scan_str_arena_block(body, allocates, unsafe_escape, outer_locals, outer_names);
        }
        StmtKind::Trusted { body: b, .. } | StmtKind::With { body: b, .. } => {
            scan_str_arena_block(b, allocates, unsafe_escape, outer_locals, outer_names);
        }
        StmtKind::Expr(e) => {
            scan_str_arena_expr(e, allocates, unsafe_escape, outer_locals, outer_names);
        }
    }
}

fn scan_str_arena_block(
    block: &Block,
    allocates: &mut bool,
    unsafe_escape: &mut bool,
    outer_locals: &[MirLocal],
    outer_names: &BTreeMap<String, LocalId>,
) {
    for s in &block.stmts {
        scan_str_arena_stmt(s, allocates, unsafe_escape, outer_locals, outer_names);
        if *unsafe_escape {
            return;
        }
    }
}

/// Returns true iff `body` allocates dynamic `Str`s (e.g. `f"..."` / `str_concat`)
/// and provably cannot let any iteration-local `Str` escape past the loop iteration.
pub(crate) fn loop_body_is_str_arena_safe(
    body: &Block,
    outer_locals: &[MirLocal],
    outer_names: &BTreeMap<String, LocalId>,
) -> bool {
    let mut allocates = false;
    let mut unsafe_escape = false;
    scan_str_arena_block(
        body,
        &mut allocates,
        &mut unsafe_escape,
        outer_locals,
        outer_names,
    );
    allocates && !unsafe_escape
}

pub(crate) fn collect_free_idents_expr(
    expr: &Expr,
    bound: &BTreeSet<String>,
    outer: &BTreeMap<String, LocalId>,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<String>,
) {
    match &expr.kind {
        ExprKind::Ident(name) => {
            if !bound.contains(name) && outer.contains_key(name) && seen.insert(name.clone()) {
                out.push(name.clone());
            }
        }
        ExprKind::FStr(parts) => {
            for p in parts {
                if let tektite_syntax::ast::FStrPart::Expr(e)
                | tektite_syntax::ast::FStrPart::Formatted(e, _) = p
                {
                    collect_free_idents_expr(e, bound, outer, seen, out);
                }
            }
        }
        ExprKind::Binary { lhs, rhs, .. } => {
            collect_free_idents_expr(lhs, bound, outer, seen, out);
            collect_free_idents_expr(rhs, bound, outer, seen, out);
        }
        ExprKind::Unary { expr: inner, .. }
        | ExprKind::Try(inner)
        | ExprKind::Unwrap(inner)
        | ExprKind::Field { base: inner, .. } => {
            collect_free_idents_expr(inner, bound, outer, seen, out);
        }
        ExprKind::Catch {
            expr: inner,
            binding,
            handler,
        } => {
            collect_free_idents_expr(inner, bound, outer, seen, out);
            let mut cb = bound.clone();
            if let Some(b) = binding {
                cb.insert(b.clone());
            }
            match handler {
                tektite_syntax::ast::CatchHandler::Expr(e) => {
                    collect_free_idents_expr(e, &cb, outer, seen, out);
                }
                tektite_syntax::ast::CatchHandler::Block(b) => {
                    collect_free_idents_block(b, &mut cb, outer, seen, out);
                }
            }
        }
        ExprKind::Index { base, index } => {
            collect_free_idents_expr(base, bound, outer, seen, out);
            collect_free_idents_expr(index, bound, outer, seen, out);
        }
        ExprKind::Call { callee, args, .. } => {
            collect_free_idents_expr(callee, bound, outer, seen, out);
            for a in args {
                collect_free_idents_expr(&a.value, bound, outer, seen, out);
            }
        }
        ExprKind::MethodCall { receiver, args, .. } => {
            collect_free_idents_expr(receiver, bound, outer, seen, out);
            for a in args {
                collect_free_idents_expr(&a.value, bound, outer, seen, out);
            }
        }
        ExprKind::If {
            cond,
            then_block,
            else_block,
        } => {
            collect_free_idents_expr(cond, bound, outer, seen, out);
            let mut b1 = bound.clone();
            collect_free_idents_block(then_block, &mut b1, outer, seen, out);
            let mut b2 = bound.clone();
            collect_free_idents_block(else_block, &mut b2, outer, seen, out);
        }
        ExprKind::Block(b) => {
            let mut b1 = bound.clone();
            collect_free_idents_block(b, &mut b1, outer, seen, out);
        }
        ExprKind::Match { scrutinee, arms } => {
            collect_free_idents_expr(scrutinee, bound, outer, seen, out);
            for arm in arms {
                let mut ab = bound.clone();
                collect_pattern_binds(&arm.pattern, &mut ab);
                if let Some(g) = &arm.guard {
                    collect_free_idents_expr(g, &ab, outer, seen, out);
                }
                match &arm.body {
                    MatchArmBody::Expr(e) => collect_free_idents_expr(e, &ab, outer, seen, out),
                    MatchArmBody::Block(b) => {
                        collect_free_idents_block(b, &mut ab, outer, seen, out)
                    }
                }
            }
        }
        ExprKind::Array(xs) | ExprKind::Tuple(xs) => {
            for x in xs {
                collect_free_idents_expr(x, bound, outer, seen, out);
            }
        }
        ExprKind::StructLit { fields, .. } | ExprKind::Record(fields) => {
            for (_, v) in fields {
                collect_free_idents_expr(v, bound, outer, seen, out);
            }
        }
        ExprKind::Range { start, end, .. } => {
            collect_free_idents_expr(start, bound, outer, seen, out);
            collect_free_idents_expr(end, bound, outer, seen, out);
        }
        ExprKind::Closure { params, body } => {
            let mut nb = bound.clone();
            for p in params {
                nb.insert(p.clone());
            }
            match body {
                tektite_syntax::ast::ClosureBody::Expr(e) => {
                    collect_free_idents_expr(e, &nb, outer, seen, out);
                }
                tektite_syntax::ast::ClosureBody::Block(b) => {
                    collect_free_idents_block(b, &mut nb, outer, seen, out);
                }
            }
        }
        _ => {}
    }
}

pub(crate) fn collect_pattern_binds(pat: &Pattern, bound: &mut BTreeSet<String>) {
    match pat {
        Pattern::Ident(n, _) => {
            bound.insert(n.clone());
        }
        Pattern::Variant { args, .. } => {
            for f in args {
                collect_pattern_binds(f, bound);
            }
        }
        _ => {}
    }
}

pub(crate) fn collect_free_idents_block(
    block: &Block,
    bound: &mut BTreeSet<String>,
    outer: &BTreeMap<String, LocalId>,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<String>,
) {
    for stmt in &block.stmts {
        match &stmt.kind {
            StmtKind::Let { name, value, .. } | StmtKind::Var { name, value, .. } => {
                collect_free_idents_expr(value, bound, outer, seen, out);
                bound.insert(name.clone());
            }
            StmtKind::Assign { target, value, .. } => {
                collect_free_idents_expr(target, bound, outer, seen, out);
                collect_free_idents_expr(value, bound, outer, seen, out);
            }
            StmtKind::Expr(e) | StmtKind::Return(Some(e)) => {
                collect_free_idents_expr(e, bound, outer, seen, out);
            }
            StmtKind::If {
                cond,
                then_block,
                else_branch,
            } => {
                collect_free_idents_expr(cond, bound, outer, seen, out);
                let mut b1 = bound.clone();
                collect_free_idents_block(then_block, &mut b1, outer, seen, out);
                if let Some(eb) = else_branch {
                    match &**eb {
                        ElseBranch::Block(b) => {
                            let mut b2 = bound.clone();
                            collect_free_idents_block(b, &mut b2, outer, seen, out);
                        }
                        ElseBranch::If(sub) => {
                            let tmp = Block {
                                stmts: vec![sub.clone()],
                                span: sub.span,
                            };
                            let mut b2 = bound.clone();
                            collect_free_idents_block(&tmp, &mut b2, outer, seen, out);
                        }
                    }
                }
            }
            StmtKind::While { cond, body, .. } => {
                collect_free_idents_expr(cond, bound, outer, seen, out);
                let mut b1 = bound.clone();
                collect_free_idents_block(body, &mut b1, outer, seen, out);
            }
            StmtKind::For {
                binding,
                value_binding,
                iter,
                body,
                ..
            } => {
                collect_free_idents_expr(iter, bound, outer, seen, out);
                let mut b1 = bound.clone();
                b1.insert(binding.clone());
                if let Some(vb) = value_binding {
                    b1.insert(vb.clone());
                }
                collect_free_idents_block(body, &mut b1, outer, seen, out);
            }
            StmtKind::With { handler, body, .. } => {
                collect_free_idents_expr(handler, bound, outer, seen, out);
                let mut b1 = bound.clone();
                collect_free_idents_block(body, &mut b1, outer, seen, out);
            }
            StmtKind::Trusted { body: b, .. } | StmtKind::Defer(DeferBody::Block(b)) => {
                let mut b1 = bound.clone();
                collect_free_idents_block(b, &mut b1, outer, seen, out);
            }
            StmtKind::Defer(DeferBody::Expr(e)) => {
                collect_free_idents_expr(e, bound, outer, seen, out);
            }
            StmtKind::Match { scrutinee, arms } => {
                collect_free_idents_expr(scrutinee, bound, outer, seen, out);
                for arm in arms {
                    let mut ab = bound.clone();
                    collect_pattern_binds(&arm.pattern, &mut ab);
                    if let Some(g) = &arm.guard {
                        collect_free_idents_expr(g, &ab, outer, seen, out);
                    }
                    match &arm.body {
                        MatchArmBody::Expr(e) => collect_free_idents_expr(e, &ab, outer, seen, out),
                        MatchArmBody::Block(b) => {
                            collect_free_idents_block(b, &mut ab, outer, seen, out)
                        }
                    }
                }
            }
            _ => {}
        }
    }
}
