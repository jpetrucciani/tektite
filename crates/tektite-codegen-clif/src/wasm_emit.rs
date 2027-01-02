#![forbid(unsafe_code)]

//! Pure-Rust binary WebAssembly (`.wasm` / `wasm32-wasip2` / browser full-stack) emitter directly
//! from Tektite MIR.
//!
//! Emits spec-compliant WebAssembly 1.0 binary modules (`\0asm\x01\0\0\0`) with zero external
//! linker (`wasm-ld` not required):
//! - Pure-compute modules emit zero imports/memory (~200 B – 1.3 KB).
//! - Full-stack browser modules (`std::dom`, `Str`, `f"..."`) automatically emit:
//!   - Exported linear memory (`"memory"`, 2 pages initial = 128 KiB, growable to 256 pages)
//!   - Deduplicated static UTF-8 `Data` segment with packed `(ptr << 32) | len` `i64` `Str` ABI
//!   - Zero-JS-crossing linear-memory state slots (`dom_state_get/set`, `dom_str_get/set`)
//!   - Pure-WASM string builder (`sbuf_*`, `str_concat`, `str_from_i64`, `str_len`, `str_eq`,
//!     `str_contains`, `str_arena_mark/reset`) + exported `__tk_alloc(n: i32) -> i32`
//!   - On-demand `"env"` host imports for only the `dom_*` calls referenced by the module.

use std::collections::{BTreeMap, BTreeSet};
use tektite_mir::{
    MirBinOp, MirFunction, MirInst, MirModule, MirType, MirUnaryOp, Terminator, VReg,
};

const WASM_I32: u8 = 0x7F;
const WASM_I64: u8 = 0x7E;
const WASM_F64: u8 = 0x7C;

/// Linear memory layout for full-stack WASM modules (disjoint regions verified in `tla/WasmArenaSafety.tla`):
/// - `0..16`:         null guard
/// - `16..528`:       64 x `i64` reactive integer state slots (`dom_state_get` / `dom_state_set`)
/// - `528..784`:      32 x `i64` persistent string handle slots (`dom_str_get` / `dom_str_set`)
/// - `1024..66560`:   32 x 2 KiB dedicated persistent string copy buffers (`dom_str_set`, immune to arena reset!)
/// - `66560..`:       deduplicated static UTF-8 string literals (`Data` segment)
/// - `heap_base..`:   event-scoped transient bump arena (`global 0 = $heap`, `global 1 = $sbuf_start`, `global 2 = $sbuf_len`)
const STATE_I64_BASE: u32 = 16;
const STATE_I64_SLOTS: i64 = 64;
const STATE_STR_BASE: u32 = 528;
const STATE_STR_SLOTS: i64 = 32;
const PERSIST_STR_BASE: u32 = 1024;
const PERSIST_STR_SLOT_CAP: u32 = 2048;
const STATIC_DATA_BASE: u32 = PERSIST_STR_BASE + (STATE_STR_SLOTS as u32) * PERSIST_STR_SLOT_CAP;

/// Host-imported `env.dom_*` signature table (packed `(ptr << 32) | len` `i64` strings).
fn dom_host_import_arity(name: &str) -> Option<usize> {
    match name {
        "dom_http_status"
        | "dom_is_online"
        | "dom_sync_pending"
        | "dom_sync_now"
        | "dom_event_action"
        | "dom_event_id"
        | "dom_event_key"
        | "dom_route"
        | "dom_html_begin"
        | "dom_now_us"
        | "dom_sse_close"
        | "dom_popover_close"
        | "dom_webauthn_supported"
        | "dom_stream_abort"
        | "dom_get_theme" => Some(0),
        "dom_log" | "dom_value" | "dom_focus" | "dom_storage_get" | "dom_navigate"
        | "dom_store_len" | "dom_store_clear" | "dom_toast_pos" | "dom_html_push"
        | "dom_html_push_esc" | "dom_html_commit" | "dom_html_patch" | "dom_copy_text"
        | "dom_clear_timer" | "dom_checked" | "dom_is_near_bottom" | "dom_request_frame"
        | "dom_set_theme" => Some(1),
        "dom_set_text"
        | "dom_set_html"
        | "dom_patch_html"
        | "dom_append_text"
        | "dom_scroll_bottom"
        | "dom_set_value"
        | "dom_add_class"
        | "dom_remove_class"
        | "dom_set_visible"
        | "dom_fetch"
        | "dom_sse_open"
        | "dom_webauthn_create"
        | "dom_webauthn_get"
        | "dom_set_timeout"
        | "dom_set_interval"
        | "dom_set_checked"
        | "dom_file_bind"
        | "dom_dnd_bind"
        | "dom_storage_set"
        | "dom_store_get"
        | "dom_store_del"
        | "dom_store_id_at"
        | "dom_store_view_id_at"
        | "dom_store_load_json"
        | "dom_json_get" => Some(2),
        "dom_set_attr" | "dom_set_class" | "dom_on" | "dom_on_delegate" | "dom_post"
        | "dom_queue_sync" | "dom_store_put" | "dom_store_sort" | "dom_store_filter"
        | "dom_store_field" | "dom_toast" | "dom_popover_open" | "dom_upload"
        | "dom_download_text" => Some(3),
        "dom_confirm" => Some(4),
        "dom_post_stream" => Some(5),
        _ => None,
    }
}

/// Pure-WASM built-in helper functions (in-memory strings, `f"..."` `sbuf`, HTML escaping,
/// arena mark/reset, & disjoint persistent state slots).
const WASM_BUILTIN_HELPERS: &[&str] = &[
    "__tk_alloc",
    "__tk_arena_mark",
    "__tk_arena_reset",
    "__tk_str_copy",
    "sbuf_begin",
    "sbuf_push_str",
    "sbuf_push_i64",
    "sbuf_push_bool",
    "sbuf_finish",
    "str_from_i64",
    "str_from_bool",
    "str_concat",
    "str_len",
    "str_byte_at",
    "str_slice",
    "str_eq",
    "str_contains",
    "dom_escape_html",
    "dom_url_encode",
    "str_arena_mark",
    "str_arena_reset",
    "str_persist",
    "dom_state_get",
    "dom_state_set",
    "dom_str_get",
    "dom_str_set",
];

/// Inline single-instruction WASM linear-memory intrinsics for zero-copy `ArrayBuffer` / Arrow / FAC1 decoding.
fn is_wasm_mem_intrinsic(name: &str) -> bool {
    matches!(
        name,
        "mem_load_u8"
            | "mem_load_u16"
            | "mem_load_u32"
            | "mem_load_i32"
            | "mem_load_i64"
            | "mem_load_f32"
            | "mem_load_f64"
            | "mem_store_u8"
            | "mem_store_u32"
            | "mem_store_i64"
            | "mem_store_f64"
            | "mem_str_slice"
            | "mem_alloc"
            | "ptr_get"
            | "ptr_get_i64"
            | "ptr_set"
            | "ptr_set_i64"
            | "ptr_get_u8"
            | "ptr_set_u8"
            | "ptr_get_f64"
            | "ptr_set_f64"
    )
}

fn is_wasm_supported_ty(ty: &MirType) -> bool {
    matches!(
        ty,
        MirType::Void | MirType::Bool | MirType::I64 | MirType::U64 | MirType::F64 | MirType::Str
    )
}

fn wasm_valtype(ty: &MirType) -> u8 {
    match ty {
        MirType::F64 => WASM_F64,
        _ => WASM_I64,
    }
}

struct StrPool {
    offsets: BTreeMap<String, (u32, u32)>,
    bytes: Vec<u8>,
}

impl StrPool {
    fn new() -> Self {
        Self {
            offsets: BTreeMap::new(),
            bytes: Vec::new(),
        }
    }

    fn intern(&mut self, s: &str) -> i64 {
        let (ptr, len) = if let Some(&pair) = self.offsets.get(s) {
            pair
        } else {
            let ptr = STATIC_DATA_BASE + self.bytes.len() as u32;
            let len = s.len() as u32;
            self.bytes.extend_from_slice(s.as_bytes());
            self.offsets.insert(s.to_string(), (ptr, len));
            (ptr, len)
        };
        ((i64::from(ptr)) << 32) | i64::from(len)
    }

    fn heap_base(&self) -> u32 {
        let end = STATIC_DATA_BASE + self.bytes.len() as u32;
        (end + 15) & !15
    }
}

/// Compile every WASM-compatible function in `mir` into a standalone binary `.wasm` module.
pub fn emit_wasm_module(mir: &MirModule) -> Result<Vec<u8>, String> {
    // Skip server/test-only DOM helpers (like `dom_boot_js`, `dom_get_text`, `dom_reset`)
    // when compiling browser `.wasm` modules so unused wrappers from `import std::dom`
    // never bloat the emitted binary.
    let is_server_only_call = |callee: &str| {
        matches!(
            callee,
            "dom_boot_js"
                | "dom_ui_css"
                | "dom_brand_svg"
                | "dom_last_toast"
                | "web_route_static"
                | "web_route_asset_unauth"
                | "dom_get_text"
                | "dom_get_html"
                | "dom_reset"
                | "dom_set_online"
                | "dom_set_http_status"
                | "dom_set_event"
        )
    };
    let mut cand_funcs: Vec<&MirFunction> = Vec::new();
    for f in &mir.functions {
        let calls_server_only = f.blocks.iter().any(|bb| {
            bb.insts.iter().any(
                |inst| matches!(inst, MirInst::Call { callee, .. } if is_server_only_call(callee)),
            )
        });
        if !calls_server_only
            && is_wasm_supported_ty(&f.ret_ty)
            && f.params.iter().all(|p| is_wasm_supported_ty(&p.ty))
            && f.locals.iter().all(|l| is_wasm_supported_ty(&l.ty))
            && !f.name.starts_with("__test_")
            && !f.name.starts_with("__bench_")
            && !f.name.starts_with("__tk_drop_")
        {
            cand_funcs.push(f);
        }
    }
    if cand_funcs.is_empty() {
        return Err("no WASM-compatible functions found in module".to_string());
    }

    // 1. Transitive call-graph tree-shaking (DCE):
    //    Identify thin `std::dom` wrapper functions (`pub fn foo(...) { return dom_foo(...) }` or
    //    `dom__*` mangled wrappers) so unused `std::dom` functions and their `"env"` imports are
    //    tree-shaken out of the emitted `.wasm` binary (and never leaked into browser exports!).
    let is_dom_wrapper_fn = |f: &MirFunction| -> bool {
        if f.name.starts_with("dom__") {
            return true;
        }
        if f.blocks.len() == 1 {
            let expected = format!("dom_{}", f.name);
            let mut calls_expected = false;
            let mut other_call = false;
            for inst in &f.blocks[0].insts {
                if let MirInst::Call { callee, .. } = inst {
                    if *callee == expected {
                        calls_expected = true;
                    } else {
                        other_call = true;
                    }
                }
            }
            if calls_expected && !other_call {
                return true;
            }
        }
        false
    };
    let cand_by_name: BTreeMap<&str, &MirFunction> =
        cand_funcs.iter().map(|f| (f.name.as_str(), *f)).collect();
    let mut reachable_fns: BTreeSet<String> = BTreeSet::new();
    let mut worklist: Vec<String> = cand_funcs
        .iter()
        .filter(|f| !is_dom_wrapper_fn(f))
        .map(|f| f.name.clone())
        .collect();
    if worklist.is_empty() {
        worklist = cand_funcs.iter().map(|f| f.name.clone()).collect();
    }
    for name in &worklist {
        reachable_fns.insert(name.clone());
    }
    let mut str_pool = StrPool::new();
    let mut needs_mem_runtime = false;
    let mut used_imports: BTreeSet<String> = BTreeSet::new();
    let mut used_helpers: BTreeSet<&'static str> = BTreeSet::new();

    while let Some(fname) = worklist.pop() {
        let Some(&f) = cand_by_name.get(fname.as_str()) else {
            continue;
        };
        if f.ret_ty == MirType::Str
            || f.params.iter().any(|p| p.ty == MirType::Str)
            || f.locals.iter().any(|l| l.ty == MirType::Str)
        {
            needs_mem_runtime = true;
        }
        for bb in &f.blocks {
            for inst in &bb.insts {
                match inst {
                    MirInst::ConstStr(_, s) => {
                        needs_mem_runtime = true;
                        str_pool.intern(s);
                    }
                    MirInst::Call { callee, .. } => {
                        if cand_by_name.contains_key(callee.as_str())
                            && reachable_fns.insert(callee.clone())
                        {
                            worklist.push(callee.clone());
                        } else if dom_host_import_arity(callee).is_some() {
                            needs_mem_runtime = true;
                            used_imports.insert(callee.clone());
                        } else if callee == "str_print" {
                            needs_mem_runtime = true;
                            used_imports.insert("dom_log".to_string());
                        } else if is_wasm_mem_intrinsic(callee) {
                            needs_mem_runtime = true;
                            if callee == "mem_alloc" {
                                used_helpers.insert("__tk_alloc");
                            }
                        } else if let Some(&h) =
                            WASM_BUILTIN_HELPERS.iter().find(|&&h| h == callee.as_str())
                        {
                            needs_mem_runtime = true;
                            used_helpers.insert(h);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    let funcs: Vec<&MirFunction> = cand_funcs
        .into_iter()
        .filter(|f| reachable_fns.contains(&f.name))
        .collect();

    if needs_mem_runtime {
        // Always export arena allocator & mark/reset for `dom_boot_js`.
        used_helpers.insert("__tk_alloc");
        used_helpers.insert("__tk_arena_mark");
        used_helpers.insert("__tk_arena_reset");
        // Expand helper-to-helper transitive dependencies.
        loop {
            let before = used_helpers.len();
            if used_helpers.contains("sbuf_push_i64") {
                used_helpers.insert("sbuf_push_str");
                used_helpers.insert("str_from_i64");
            }
            if used_helpers.contains("sbuf_push_bool") {
                used_helpers.insert("sbuf_push_str");
                used_helpers.insert("str_from_bool");
            }
            if used_helpers.contains("sbuf_push_str")
                || used_helpers.contains("str_concat")
                || used_helpers.contains("dom_str_set")
            {
                used_helpers.insert("__tk_str_copy");
            }
            if used_helpers.contains("str_from_i64")
                || used_helpers.contains("str_concat")
                || used_helpers.contains("dom_escape_html")
                || used_helpers.contains("dom_url_encode")
            {
                used_helpers.insert("__tk_alloc");
            }
            if used_helpers.contains("str_arena_reset") {
                used_helpers.insert("__tk_arena_reset");
            }
            if used_helpers.len() == before {
                break;
            }
        }
    }

    let true_handle = if used_helpers.contains("str_from_bool") {
        str_pool.intern("true")
    } else {
        0
    };
    let false_handle = if used_helpers.contains("str_from_bool") {
        str_pool.intern("false")
    } else {
        0
    };

    // 2. Build unified function index space:
    //    [0..num_imports)                               -> imported `env.dom_*` functions
    //    [num_imports..num_imports+num_helpers)         -> built-in WASM runtime helpers (if needed)
    //    [num_imports+num_helpers..)                    -> user `.tek` functions
    let import_list: Vec<String> = used_imports.into_iter().collect();
    let mut fn_index: BTreeMap<String, u32> = BTreeMap::new();
    let mut type_sigs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut intern_sig = |params: Vec<u8>, results: Vec<u8>| -> u32 {
        if let Some(pos) = type_sigs
            .iter()
            .position(|(p, r)| *p == params && *r == results)
        {
            pos as u32
        } else {
            let id = type_sigs.len() as u32;
            type_sigs.push((params, results));
            id
        }
    };

    let mut import_type_idxs = Vec::with_capacity(import_list.len());
    for (i, name) in import_list.iter().enumerate() {
        let arity = dom_host_import_arity(name).unwrap_or(1);
        let sig = intern_sig(vec![WASM_I64; arity], vec![WASM_I64]);
        import_type_idxs.push(sig);
        fn_index.insert(name.clone(), i as u32);
    }

    let mut helper_type_idxs: Vec<u32> = Vec::new();
    let mut helper_names: Vec<&'static str> = Vec::new();
    if needs_mem_runtime {
        let base = import_list.len() as u32;
        for &hname in WASM_BUILTIN_HELPERS {
            if !used_helpers.contains(hname) {
                continue;
            }
            let (params, res) = match hname {
                "__tk_alloc" => (vec![WASM_I32], vec![WASM_I32]),
                "__tk_arena_mark" => (vec![], vec![WASM_I32]),
                "__tk_arena_reset" => (vec![WASM_I32], vec![]),
                "__tk_str_copy" => (vec![WASM_I32, WASM_I32, WASM_I32], vec![]),
                "sbuf_begin" | "sbuf_finish" | "str_arena_mark" => (vec![], vec![WASM_I64]),
                "sbuf_push_str" | "sbuf_push_i64" | "sbuf_push_bool" | "str_from_i64"
                | "str_from_bool" | "str_len" | "dom_escape_html" | "dom_url_encode"
                | "str_arena_reset" | "str_persist" | "dom_state_get" | "dom_str_get" => {
                    (vec![WASM_I64], vec![WASM_I64])
                }
                "str_concat" | "str_byte_at" | "str_eq" | "str_contains" | "dom_state_set"
                | "dom_str_set" => (vec![WASM_I64, WASM_I64], vec![WASM_I64]),
                "str_slice" => (vec![WASM_I64, WASM_I64, WASM_I64], vec![WASM_I64]),
                _ => (vec![], vec![]),
            };
            let idx = base + helper_names.len() as u32;
            let tidx = intern_sig(params, res);
            helper_type_idxs.push(tidx);
            helper_names.push(hname);
            fn_index.insert(hname.to_string(), idx);
        }
    }

    let user_base = (import_list.len() + helper_names.len()) as u32;
    let mut user_type_idxs: Vec<u32> = Vec::with_capacity(funcs.len());
    for (i, f) in funcs.iter().enumerate() {
        let params: Vec<u8> = f.params.iter().map(|p| wasm_valtype(&p.ty)).collect();
        let results: Vec<u8> = if f.ret_ty == MirType::Void {
            Vec::new()
        } else {
            vec![wasm_valtype(&f.ret_ty)]
        };
        let tidx = intern_sig(params, results);
        user_type_idxs.push(tidx);
        fn_index.insert(f.name.clone(), user_base + i as u32);
    }

    let mut out = Vec::with_capacity(1024);
    // Magic + WASM 1.0 version
    out.extend_from_slice(&[0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00]);

    // Section 1: Type Section
    let mut type_sec = Vec::new();
    push_uleb(&mut type_sec, type_sigs.len() as u64);
    for (params, results) in &type_sigs {
        type_sec.push(0x60);
        push_uleb(&mut type_sec, params.len() as u64);
        type_sec.extend_from_slice(params);
        push_uleb(&mut type_sec, results.len() as u64);
        type_sec.extend_from_slice(results);
    }
    push_section(&mut out, 1, &type_sec);

    // Section 2: Import Section (only emitted when `env.dom_*` imports are used)
    if !import_list.is_empty() {
        let mut imp_sec = Vec::new();
        push_uleb(&mut imp_sec, import_list.len() as u64);
        for (name, &tidx) in import_list.iter().zip(&import_type_idxs) {
            push_str(&mut imp_sec, "env");
            push_str(&mut imp_sec, name);
            imp_sec.push(0x00); // func import
            push_uleb(&mut imp_sec, tidx as u64);
        }
        push_section(&mut out, 2, &imp_sec);
    }

    // Section 3: Function Section (defined functions = helpers + user functions)
    let mut func_sec = Vec::new();
    push_uleb(
        &mut func_sec,
        (helper_type_idxs.len() + user_type_idxs.len()) as u64,
    );
    for &tidx in &helper_type_idxs {
        push_uleb(&mut func_sec, tidx as u64);
    }
    for &tidx in &user_type_idxs {
        push_uleb(&mut func_sec, tidx as u64);
    }
    push_section(&mut out, 3, &func_sec);

    // Section 5: Memory Section (only when strings/DOM runtime is needed)
    if needs_mem_runtime {
        let mut mem_sec = Vec::new();
        push_uleb(&mut mem_sec, 1); // 1 memory
        mem_sec.push(0x01); // limits with min & max
        push_uleb(&mut mem_sec, 4); // initial: 4 pages (256 KiB)
        push_uleb(&mut mem_sec, 2048); // max: 2048 pages (128 MiB) for large multimodal/data payloads
        push_section(&mut out, 5, &mem_sec);
    }

    // Section 6: Global Section (global 0 = $heap, global 1 = $sbuf_start, global 2 = $sbuf_len)
    let heap_base = str_pool.heap_base();
    if needs_mem_runtime {
        let mut glob_sec = Vec::new();
        push_uleb(&mut glob_sec, 3);
        // global 0: mut i32 = heap_base
        glob_sec.push(WASM_I32);
        glob_sec.push(0x01); // mutable
        glob_sec.push(0x41); // i32.const
        push_sleb(&mut glob_sec, i64::from(heap_base));
        glob_sec.push(0x0B);
        // global 1: mut i32 = heap_base ($sbuf_start)
        glob_sec.push(WASM_I32);
        glob_sec.push(0x01);
        glob_sec.push(0x41);
        push_sleb(&mut glob_sec, i64::from(heap_base));
        glob_sec.push(0x0B);
        // global 2: mut i32 = 0 ($sbuf_len)
        glob_sec.push(WASM_I32);
        glob_sec.push(0x01);
        glob_sec.push(0x41);
        push_sleb(&mut glob_sec, 0);
        glob_sec.push(0x0B);
        push_section(&mut out, 6, &glob_sec);
    }

    // Section 7: Export Section (export runtime hooks + non-wrapper user functions only)
    let mut export_sec = Vec::new();
    let exported_user_fns: Vec<(usize, &MirFunction)> = funcs
        .iter()
        .enumerate()
        .filter(|(_, f)| !is_dom_wrapper_fn(f))
        .map(|(i, f)| (i, *f))
        .collect();
    let extra_exports = if needs_mem_runtime { 4 } else { 0 }; // memory + __tk_alloc + __tk_arena_mark + __tk_arena_reset
    push_uleb(
        &mut export_sec,
        (exported_user_fns.len() + extra_exports) as u64,
    );
    if needs_mem_runtime {
        push_str(&mut export_sec, "memory");
        export_sec.push(0x02); // memory export
        push_uleb(&mut export_sec, 0);

        push_str(&mut export_sec, "__tk_alloc");
        export_sec.push(0x00); // func export
        push_uleb(&mut export_sec, fn_index["__tk_alloc"] as u64);

        push_str(&mut export_sec, "__tk_arena_mark");
        export_sec.push(0x00); // func export
        push_uleb(&mut export_sec, fn_index["__tk_arena_mark"] as u64);

        push_str(&mut export_sec, "__tk_arena_reset");
        export_sec.push(0x00); // func export
        push_uleb(&mut export_sec, fn_index["__tk_arena_reset"] as u64);
    }
    for (i, f) in exported_user_fns {
        push_str(&mut export_sec, &f.name);
        export_sec.push(0x00); // func export
        push_uleb(&mut export_sec, (user_base + i as u32) as u64);
    }
    push_section(&mut out, 7, &export_sec);

    // Section 10: Code Section
    let mut code_sec = Vec::new();
    push_uleb(&mut code_sec, (helper_names.len() + funcs.len()) as u64);
    if needs_mem_runtime {
        for &hname in &helper_names {
            let body = emit_helper_body(hname, &fn_index, true_handle, false_handle, heap_base);
            push_uleb(&mut code_sec, body.len() as u64);
            code_sec.extend_from_slice(&body);
        }
    }
    for f in &funcs {
        let body = emit_wasm_fn_body(f, &fn_index, &mut str_pool);
        push_uleb(&mut code_sec, body.len() as u64);
        code_sec.extend_from_slice(&body);
    }
    push_section(&mut out, 10, &code_sec);

    // Section 11: Data Section (active segment placing all interned UTF-8 string literals)
    if needs_mem_runtime && !str_pool.bytes.is_empty() {
        let mut data_sec = Vec::new();
        push_uleb(&mut data_sec, 1); // 1 active data segment
        data_sec.push(0x00); // memory 0, active
        data_sec.push(0x41); // i32.const STATIC_DATA_BASE
        push_sleb(&mut data_sec, i64::from(STATIC_DATA_BASE));
        data_sec.push(0x0B); // end init expr
        push_uleb(&mut data_sec, str_pool.bytes.len() as u64);
        data_sec.extend_from_slice(&str_pool.bytes);
        push_section(&mut out, 11, &data_sec);
    }

    Ok(out)
}

/// Emit pure-WASM runtime helper bodies (zero external deps, spec-valid WASM 1.0 MVP opcodes).
fn emit_helper_body(
    name: &str,
    fn_index: &BTreeMap<String, u32>,
    true_handle: i64,
    false_handle: i64,
    heap_base: u32,
) -> Vec<u8> {
    let mut b = Vec::with_capacity(128);
    match name {
        "__tk_alloc" => {
            // (param $len i32) (result i32)
            // locals: 1=$ptr (i32), 2=$next (i32), 3=$cur_bytes (i32)
            push_uleb(&mut b, 1);
            push_uleb(&mut b, 3);
            b.push(WASM_I32);
            // $ptr = $heap (global 0)
            b.extend_from_slice(&[0x23, 0x00, 0x21, 0x01]);
            // $next = ($ptr + $len + 7) & !7
            b.extend_from_slice(&[0x20, 0x01, 0x20, 0x00, 0x6A, 0x41, 0x07, 0x6A, 0x41]);
            push_sleb(&mut b, -8);
            b.extend_from_slice(&[0x71, 0x21, 0x02]);
            // Wraparound guard: if ($next <_u $ptr) { unreachable }
            b.extend_from_slice(&[0x20, 0x02, 0x20, 0x01, 0x49, 0x04, 0x40, 0x00, 0x0B]);
            // $cur_bytes = memory.size(0) << 16
            b.extend_from_slice(&[0x3F, 0x00, 0x41, 0x10, 0x74, 0x21, 0x03]);
            // if ($next >_u $cur_bytes) { if (memory.grow((($next - $cur_bytes) >> 16) + 2) == -1) unreachable }
            b.extend_from_slice(&[0x20, 0x02, 0x20, 0x03, 0x4B, 0x04, 0x40]);
            b.extend_from_slice(&[
                0x20, 0x02, 0x20, 0x03, 0x6B, 0x41, 0x10, 0x76, 0x41, 0x02, 0x6A, 0x40, 0x00, 0x41,
                0x7F, 0x46, 0x04, 0x40, 0x00, 0x0B,
            ]);
            b.push(0x0B); // end if
            // $heap = $next; return $ptr
            b.extend_from_slice(&[0x20, 0x02, 0x24, 0x00, 0x20, 0x01, 0x0B]);
        }
        "__tk_arena_mark" => {
            // () -> i32: return $heap (global 0)
            push_uleb(&mut b, 0);
            b.extend_from_slice(&[0x23, 0x00, 0x0B]);
        }
        "__tk_arena_reset" => {
            // (param $mark i32) -> (): if ($mark >=_u heap_base && $mark <=_u $heap) { $heap = $mark }
            push_uleb(&mut b, 0);
            b.extend_from_slice(&[0x20, 0x00, 0x41]);
            push_sleb(&mut b, i64::from(heap_base));
            b.extend_from_slice(&[0x4F, 0x20, 0x00, 0x23, 0x00, 0x4D, 0x71, 0x04, 0x40]);
            b.extend_from_slice(&[0x20, 0x00, 0x24, 0x00, 0x0B, 0x0B]);
        }
        "__tk_str_copy" => {
            // (param $dst i32) (param $src i32) (param $len i32)
            // local 3=$i (i32)
            push_uleb(&mut b, 1);
            push_uleb(&mut b, 1);
            b.push(WASM_I32);
            // block $exit { loop $lp { br_if $exit ($i >=_u $len); store8($dst+$i, load8_u($src+$i)); $i+=1; br $lp } }
            b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
            b.extend_from_slice(&[0x20, 0x03, 0x20, 0x02, 0x4F, 0x0D, 0x01]); // br_if 1
            b.extend_from_slice(&[
                0x20, 0x00, 0x20, 0x03, 0x6A, // dst + i
                0x20, 0x01, 0x20, 0x03, 0x6A, // src + i
                0x2D, 0x00, 0x00, // i32.load8_u align=0 offset=0
                0x3A, 0x00, 0x00, // i32.store8 align=0 offset=0
            ]);
            b.extend_from_slice(&[0x20, 0x03, 0x41, 0x01, 0x6A, 0x21, 0x03, 0x0C, 0x00]); // br 0
            b.extend_from_slice(&[0x0B, 0x0B, 0x0B]);
        }
        "sbuf_begin" => {
            // () -> i64: $sbuf_start = $heap; $sbuf_len = 0; return 0
            push_uleb(&mut b, 0);
            b.extend_from_slice(&[
                0x23, 0x00, 0x24, 0x01, 0x41, 0x00, 0x24, 0x02, 0x42, 0x00, 0x0B,
            ]);
        }
        "sbuf_push_str" => {
            // (param $s i64) -> i64
            // locals: 1=$ptr (i32), 2=$len (i32), 3=$dst (i32), 4=$end (i32), 5=$cur (i32)
            push_uleb(&mut b, 1);
            push_uleb(&mut b, 5);
            b.push(WASM_I32);
            // $ptr = i32.wrap_i64($s >> 32)
            b.extend_from_slice(&[0x20, 0x00, 0x42, 0x20, 0x88, 0xA7, 0x21, 0x01]);
            // $len = i32.wrap_i64($s)
            b.extend_from_slice(&[0x20, 0x00, 0xA7, 0x21, 0x02]);
            // $dst = $sbuf_start + $sbuf_len
            b.extend_from_slice(&[0x23, 0x01, 0x23, 0x02, 0x6A, 0x21, 0x03]);
            // $end = $dst + $len
            b.extend_from_slice(&[0x20, 0x03, 0x20, 0x02, 0x6A, 0x21, 0x04]);
            // Wraparound guard: if ($end <_u $dst) { unreachable }
            b.extend_from_slice(&[0x20, 0x04, 0x20, 0x03, 0x49, 0x04, 0x40, 0x00, 0x0B]);
            // $cur = memory.size(0) << 16
            b.extend_from_slice(&[0x3F, 0x00, 0x41, 0x10, 0x74, 0x21, 0x05]);
            // if ($end >_u $cur) { if (memory.grow((($end - $cur) >>_u 16) + 2) == -1) unreachable }
            b.extend_from_slice(&[0x20, 0x04, 0x20, 0x05, 0x4B, 0x04, 0x40]);
            b.extend_from_slice(&[
                0x20, 0x04, 0x20, 0x05, 0x6B, 0x41, 0x10, 0x76, 0x41, 0x02, 0x6A, 0x40, 0x00, 0x41,
                0x7F, 0x46, 0x04, 0x40, 0x00, 0x0B,
            ]);
            b.push(0x0B); // end if
            // __tk_str_copy($dst, $ptr, $len)
            b.extend_from_slice(&[0x20, 0x03, 0x20, 0x01, 0x20, 0x02, 0x10]);
            push_uleb(&mut b, fn_index["__tk_str_copy"] as u64);
            // $sbuf_len += $len; $heap = ($sbuf_start + $sbuf_len + 7) & !7
            b.extend_from_slice(&[0x23, 0x02, 0x20, 0x02, 0x6A, 0x24, 0x02]);
            b.extend_from_slice(&[0x23, 0x01, 0x23, 0x02, 0x6A, 0x41, 0x07, 0x6A, 0x41]);
            push_sleb(&mut b, -8);
            b.extend_from_slice(&[0x71, 0x24, 0x00]);
            // return 0
            b.extend_from_slice(&[0x42, 0x00, 0x0B]);
        }
        "sbuf_push_i64" => {
            // (param $n i64) -> i64: call sbuf_push_str(str_from_i64($n))
            push_uleb(&mut b, 0);
            b.extend_from_slice(&[0x20, 0x00, 0x10]);
            push_uleb(&mut b, fn_index["str_from_i64"] as u64);
            b.push(0x10);
            push_uleb(&mut b, fn_index["sbuf_push_str"] as u64);
            b.push(0x0B);
        }
        "sbuf_push_bool" => {
            // (param $v i64) -> i64: call sbuf_push_str(str_from_bool($v))
            push_uleb(&mut b, 0);
            b.extend_from_slice(&[0x20, 0x00, 0x10]);
            push_uleb(&mut b, fn_index["str_from_bool"] as u64);
            b.push(0x10);
            push_uleb(&mut b, fn_index["sbuf_push_str"] as u64);
            b.push(0x0B);
        }
        "sbuf_finish" => {
            // () -> i64: return (i64.extend_i32_u($sbuf_start) << 32) | i64.extend_i32_u($sbuf_len)
            push_uleb(&mut b, 0);
            b.extend_from_slice(&[
                0x23, 0x01, 0xAD, 0x42, 0x20, 0x86, 0x23, 0x02, 0xAD, 0x84, 0x0B,
            ]);
        }
        "str_from_bool" => {
            // (param $v i64) -> i64
            push_uleb(&mut b, 0);
            b.extend_from_slice(&[0x20, 0x00, 0x42, 0x00, 0x52, 0x04, WASM_I64, 0x42]);
            push_sleb(&mut b, true_handle);
            b.extend_from_slice(&[0x05, 0x42]);
            push_sleb(&mut b, false_handle);
            b.extend_from_slice(&[0x0B, 0x0B]);
        }
        "str_from_i64" => {
            // (param $n i64) -> i64
            // locals: 1=$buf (i32), 2=$pos (i32), 3=$neg (i32), 4=$u (i64), 5=$len (i32)
            push_uleb(&mut b, 2);
            push_uleb(&mut b, 3);
            b.push(WASM_I32);
            push_uleb(&mut b, 1);
            b.push(WASM_I64);
            // Wait: declare local 5 ($len) in a 3rd group
            b.clear();
            push_uleb(&mut b, 3);
            push_uleb(&mut b, 3);
            b.push(WASM_I32); // locals 1,2,3
            push_uleb(&mut b, 1);
            b.push(WASM_I64); // local 4
            push_uleb(&mut b, 1);
            b.push(WASM_I32); // local 5

            // $buf = __tk_alloc(24); $pos = $buf + 24
            b.extend_from_slice(&[0x41, 0x18, 0x10]);
            push_uleb(&mut b, fn_index["__tk_alloc"] as u64);
            b.extend_from_slice(&[0x22, 0x01, 0x41, 0x18, 0x6A, 0x21, 0x02]);
            // if ($n < 0) { $neg = 1; $u = 0 - $n } else { $neg = 0; $u = $n }
            b.extend_from_slice(&[0x20, 0x00, 0x42, 0x00, 0x53, 0x04, 0x40]);
            b.extend_from_slice(&[
                0x41, 0x01, 0x21, 0x03, 0x42, 0x00, 0x20, 0x00, 0x7D, 0x21, 0x04,
            ]);
            b.extend_from_slice(&[0x05, 0x41, 0x00, 0x21, 0x03, 0x20, 0x00, 0x21, 0x04, 0x0B]);
            // do-while loop writing decimal digits backwards from $pos
            b.extend_from_slice(&[0x03, 0x40]);
            // $pos -= 1
            b.extend_from_slice(&[0x20, 0x02, 0x41, 0x01, 0x6B, 0x22, 0x02]);
            // store8($pos, 48 + i32.wrap_i64($u %_u 10))
            b.extend_from_slice(&[
                0x20, 0x04, 0x42, 0x0A, 0x82, 0xA7, 0x41, 0x30, 0x6A, 0x3A, 0x00, 0x00,
            ]);
            // $u = $u /_u 10; br_if 0 ($u != 0)
            b.extend_from_slice(&[
                0x20, 0x04, 0x42, 0x0A, 0x80, 0x22, 0x04, 0x42, 0x00, 0x52, 0x0D, 0x00,
            ]);
            b.push(0x0B); // end loop
            // if ($neg) { $pos -= 1; store8($pos, 45 '-') }
            b.extend_from_slice(&[
                0x20, 0x03, 0x04, 0x40, 0x20, 0x02, 0x41, 0x01, 0x6B, 0x22, 0x02, 0x41, 0x2D, 0x3A,
                0x00, 0x00, 0x0B,
            ]);
            // $len = ($buf + 24) - $pos
            b.extend_from_slice(&[0x20, 0x01, 0x41, 0x18, 0x6A, 0x20, 0x02, 0x6B, 0x21, 0x05]);
            // return (i64.extend_i32_u($pos) << 32) | i64.extend_i32_u($len)
            b.extend_from_slice(&[
                0x20, 0x02, 0xAD, 0x42, 0x20, 0x86, 0x20, 0x05, 0xAD, 0x84, 0x0B,
            ]);
        }
        "str_concat" => {
            // (param $a i64) (param $b i64) -> i64
            // locals: 2=$pa, 3=$la, 4=$pb, 5=$lb, 6=$dst, 7=$tot (all i32)
            push_uleb(&mut b, 1);
            push_uleb(&mut b, 6);
            b.push(WASM_I32);
            b.extend_from_slice(&[0x20, 0x00, 0x42, 0x20, 0x88, 0xA7, 0x21, 0x02]);
            b.extend_from_slice(&[0x20, 0x00, 0xA7, 0x21, 0x03]);
            b.extend_from_slice(&[0x20, 0x01, 0x42, 0x20, 0x88, 0xA7, 0x21, 0x04]);
            b.extend_from_slice(&[0x20, 0x01, 0xA7, 0x21, 0x05]);
            // $tot = $la + $lb; $dst = __tk_alloc($tot)
            b.extend_from_slice(&[0x20, 0x03, 0x20, 0x05, 0x6A, 0x22, 0x07, 0x10]);
            push_uleb(&mut b, fn_index["__tk_alloc"] as u64);
            b.extend_from_slice(&[0x21, 0x06]);
            // copy a, then b
            b.extend_from_slice(&[0x20, 0x06, 0x20, 0x02, 0x20, 0x03, 0x10]);
            push_uleb(&mut b, fn_index["__tk_str_copy"] as u64);
            b.extend_from_slice(&[0x20, 0x06, 0x20, 0x03, 0x6A, 0x20, 0x04, 0x20, 0x05, 0x10]);
            push_uleb(&mut b, fn_index["__tk_str_copy"] as u64);
            // return ($dst << 32) | $tot
            b.extend_from_slice(&[
                0x20, 0x06, 0xAD, 0x42, 0x20, 0x86, 0x20, 0x07, 0xAD, 0x84, 0x0B,
            ]);
        }
        "str_len" => {
            // (param $s i64) -> i64: i64.extend_i32_u(i32.wrap_i64($s))
            push_uleb(&mut b, 0);
            b.extend_from_slice(&[0x20, 0x00, 0xA7, 0xAD, 0x0B]);
        }
        "str_byte_at" => {
            // (param $s i64) (param $idx i64) -> i64: -1 if OOB else unsigned byte
            push_uleb(&mut b, 0);
            b.extend_from_slice(&[
                0x20, 0x01, 0x20, 0x00, 0xA7, 0xAD, 0x5A, 0x04, 0x40, 0x42, 0x7F, 0x0F, 0x0B,
            ]);
            b.extend_from_slice(&[
                0x20, 0x00, 0x42, 0x20, 0x88, 0xA7, 0x20, 0x01, 0xA7, 0x6A, 0x2D, 0x00, 0x00, 0xAD,
                0x0B,
            ]);
        }
        "str_slice" => {
            // (param $s i64) (param $start i64) (param $end i64) -> i64 (zero-alloc slice!)
            // locals: 3=$ptr, 4=$len, 5=$st, 6=$en (all i32)
            push_uleb(&mut b, 1);
            push_uleb(&mut b, 4);
            b.push(WASM_I32);
            b.extend_from_slice(&[0x20, 0x00, 0x42, 0x20, 0x88, 0xA7, 0x21, 0x03]);
            b.extend_from_slice(&[0x20, 0x00, 0xA7, 0x21, 0x04]);
            // clamp $start -> $st
            b.extend_from_slice(&[
                0x20, 0x01, 0x42, 0x00, 0x53, 0x04, 0x40, 0x41, 0x00, 0x21, 0x05, 0x05, 0x20, 0x01,
                0x20, 0x04, 0xAD, 0x5A, 0x04, 0x40, 0x20, 0x04, 0x21, 0x05, 0x05, 0x20, 0x01, 0xA7,
                0x21, 0x05, 0x0B, 0x0B,
            ]);
            // clamp $end -> $en
            b.extend_from_slice(&[
                0x20, 0x02, 0x42, 0x00, 0x53, 0x04, 0x40, 0x41, 0x00, 0x21, 0x06, 0x05, 0x20, 0x02,
                0x20, 0x04, 0xAD, 0x5A, 0x04, 0x40, 0x20, 0x04, 0x21, 0x06, 0x05, 0x20, 0x02, 0xA7,
                0x21, 0x06, 0x0B, 0x0B,
            ]);
            // if ($en <=_u $st) return 0
            b.extend_from_slice(&[
                0x20, 0x06, 0x20, 0x05, 0x4D, 0x04, 0x40, 0x42, 0x00, 0x0F, 0x0B,
            ]);
            // return (i64.extend_i32_u($ptr + $st) << 32) | i64.extend_i32_u($en - $st)
            b.extend_from_slice(&[
                0x20, 0x03, 0x20, 0x05, 0x6A, 0xAD, 0x42, 0x20, 0x86, 0x20, 0x06, 0x20, 0x05, 0x6B,
                0xAD, 0x84, 0x0B,
            ]);
        }
        "str_eq" => {
            // (param $a i64) (param $b i64) -> i64
            // locals: 2=$pa, 3=$la, 4=$pb, 5=$lb, 6=$i (all i32)
            push_uleb(&mut b, 1);
            push_uleb(&mut b, 5);
            b.push(WASM_I32);
            b.extend_from_slice(&[0x20, 0x00, 0x42, 0x20, 0x88, 0xA7, 0x21, 0x02]);
            b.extend_from_slice(&[0x20, 0x00, 0xA7, 0x21, 0x03]);
            b.extend_from_slice(&[0x20, 0x01, 0x42, 0x20, 0x88, 0xA7, 0x21, 0x04]);
            b.extend_from_slice(&[0x20, 0x01, 0xA7, 0x21, 0x05]);
            // if ($la != $lb) return 0
            b.extend_from_slice(&[
                0x20, 0x03, 0x20, 0x05, 0x47, 0x04, 0x40, 0x42, 0x00, 0x0F, 0x0B,
            ]);
            // loop over $i < $la
            b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
            b.extend_from_slice(&[0x20, 0x06, 0x20, 0x03, 0x4F, 0x0D, 0x01]);
            b.extend_from_slice(&[
                0x20, 0x02, 0x20, 0x06, 0x6A, 0x2D, 0x00, 0x00, 0x20, 0x04, 0x20, 0x06, 0x6A, 0x2D,
                0x00, 0x00, 0x47, 0x04, 0x40, 0x42, 0x00, 0x0F, 0x0B,
            ]);
            b.extend_from_slice(&[0x20, 0x06, 0x41, 0x01, 0x6A, 0x21, 0x06, 0x0C, 0x00]);
            b.extend_from_slice(&[0x0B, 0x0B, 0x42, 0x01, 0x0B]);
        }
        "str_contains" => {
            // (param $hay i64) (param $ndl i64) -> i64
            // locals: 2=$ph, 3=$lh, 4=$pn, 5=$ln, 6=$i, 7=$j, 8=$limit (all i32)
            push_uleb(&mut b, 1);
            push_uleb(&mut b, 7);
            b.push(WASM_I32);
            b.extend_from_slice(&[0x20, 0x00, 0x42, 0x20, 0x88, 0xA7, 0x21, 0x02]);
            b.extend_from_slice(&[0x20, 0x00, 0xA7, 0x21, 0x03]);
            b.extend_from_slice(&[0x20, 0x01, 0x42, 0x20, 0x88, 0xA7, 0x21, 0x04]);
            b.extend_from_slice(&[0x20, 0x01, 0xA7, 0x21, 0x05]);
            // if ($ln == 0) return 1
            b.extend_from_slice(&[0x20, 0x05, 0x45, 0x04, 0x40, 0x42, 0x01, 0x0F, 0x0B]);
            // if ($ln >_u $lh) return 0
            b.extend_from_slice(&[
                0x20, 0x05, 0x20, 0x03, 0x4B, 0x04, 0x40, 0x42, 0x00, 0x0F, 0x0B,
            ]);
            // $limit = $lh - $ln
            b.extend_from_slice(&[0x20, 0x03, 0x20, 0x05, 0x6B, 0x21, 0x08]);
            // outer loop $i <= $limit
            b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
            b.extend_from_slice(&[0x20, 0x06, 0x20, 0x08, 0x4B, 0x0D, 0x01]);
            // $j = 0; inner loop checking bytes
            b.extend_from_slice(&[0x41, 0x00, 0x21, 0x07, 0x02, 0x40, 0x03, 0x40]);
            // if ($j >=_u $ln) return 1
            b.extend_from_slice(&[
                0x20, 0x07, 0x20, 0x05, 0x4F, 0x04, 0x40, 0x42, 0x01, 0x0F, 0x0B,
            ]);
            // if (load8($ph + $i + $j) != load8($pn + $j)) br 1 (exit inner)
            b.extend_from_slice(&[
                0x20, 0x02, 0x20, 0x06, 0x6A, 0x20, 0x07, 0x6A, 0x2D, 0x00, 0x00, 0x20, 0x04, 0x20,
                0x07, 0x6A, 0x2D, 0x00, 0x00, 0x47, 0x0D, 0x01,
            ]);
            b.extend_from_slice(&[0x20, 0x07, 0x41, 0x01, 0x6A, 0x21, 0x07, 0x0C, 0x00]);
            b.extend_from_slice(&[0x0B, 0x0B]); // end inner loop & block
            b.extend_from_slice(&[0x20, 0x06, 0x41, 0x01, 0x6A, 0x21, 0x06, 0x0C, 0x00]);
            b.extend_from_slice(&[0x0B, 0x0B, 0x42, 0x00, 0x0B]);
        }
        "dom_escape_html" => {
            // (param $s i64) -> i64
            // Escapes & < > " ' in pure WASM linear memory (zero JS roundtrips, XSS-proof).
            // locals (all i32): 1=$src, 2=$len, 3=$dst, 4=$i, 5=$out, 6=$ch
            push_uleb(&mut b, 1);
            push_uleb(&mut b, 6);
            b.push(WASM_I32);
            // $src = i32.wrap_i64($s >> 32); $len = i32.wrap_i64($s)
            b.extend_from_slice(&[0x20, 0x00, 0x42, 0x20, 0x88, 0xA7, 0x21, 0x01]);
            b.extend_from_slice(&[0x20, 0x00, 0xA7, 0x21, 0x02]);
            // $dst = __tk_alloc($len * 6)
            b.extend_from_slice(&[0x20, 0x02, 0x41, 0x06, 0x6C, 0x10]);
            push_uleb(&mut b, fn_index["__tk_alloc"] as u64);
            b.extend_from_slice(&[0x21, 0x03]);
            let emit_lit = |buf: &mut Vec<u8>, bytes: &[u8]| {
                for (k, &ch) in bytes.iter().enumerate() {
                    buf.extend_from_slice(&[0x20, 0x03, 0x20, 0x05, 0x6A]);
                    if k > 0 {
                        buf.extend_from_slice(&[0x41, k as u8, 0x6A]);
                    }
                    buf.extend_from_slice(&[0x41]);
                    push_sleb(buf, i64::from(ch));
                    buf.extend_from_slice(&[0x3A, 0x00, 0x00]);
                }
                buf.extend_from_slice(&[0x20, 0x05, 0x41, bytes.len() as u8, 0x6A, 0x21, 0x05]);
            };
            // block $exit { loop $lp {
            b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
            // br_if $exit ($i >=_u $len)
            b.extend_from_slice(&[0x20, 0x04, 0x20, 0x02, 0x4F, 0x0D, 0x01]);
            // $ch = load8_u($src + $i)
            b.extend_from_slice(&[0x20, 0x01, 0x20, 0x04, 0x6A, 0x2D, 0x00, 0x00, 0x21, 0x06]);
            // if ($ch == '&') &amp; else if ($ch == '<') &lt; else if ($ch == '>') &gt;
            // else if ($ch == '"') &quot; else if ($ch == '\'') &#39; else raw byte
            b.extend_from_slice(&[0x20, 0x06, 0x41, 38, 0x46, 0x04, 0x40]);
            emit_lit(&mut b, b"&amp;");
            b.extend_from_slice(&[0x05, 0x20, 0x06, 0x41, 60, 0x46, 0x04, 0x40]);
            emit_lit(&mut b, b"&lt;");
            b.extend_from_slice(&[0x05, 0x20, 0x06, 0x41, 62, 0x46, 0x04, 0x40]);
            emit_lit(&mut b, b"&gt;");
            b.extend_from_slice(&[0x05, 0x20, 0x06, 0x41, 34, 0x46, 0x04, 0x40]);
            emit_lit(&mut b, b"&quot;");
            b.extend_from_slice(&[0x05, 0x20, 0x06, 0x41, 39, 0x46, 0x04, 0x40]);
            emit_lit(&mut b, b"&#39;");
            b.extend_from_slice(&[
                0x05, // else: store8($dst + $out, $ch); $out += 1
                0x20, 0x03, 0x20, 0x05, 0x6A, 0x20, 0x06, 0x3A, 0x00, 0x00, 0x20, 0x05, 0x41, 0x01,
                0x6A, 0x21, 0x05, 0x0B, 0x0B, 0x0B, 0x0B, 0x0B,
            ]);
            // $i += 1; br $lp
            b.extend_from_slice(&[0x20, 0x04, 0x41, 0x01, 0x6A, 0x21, 0x04, 0x0C, 0x00]);
            b.extend_from_slice(&[0x0B, 0x0B]);
            // return ($dst << 32) | $out
            b.extend_from_slice(&[
                0x20, 0x03, 0xAD, 0x42, 0x20, 0x86, 0x20, 0x05, 0xAD, 0x84, 0x0B,
            ]);
        }
        "dom_url_encode" => {
            // (param $s i64) -> i64
            // Pure-WASM RFC 3986 percent-encoder ([A-Za-z0-9._~-] passthrough, else %XX).
            // locals (all i32): 1=$src, 2=$len, 3=$dst, 4=$i, 5=$out, 6=$ch, 7=$nib
            push_uleb(&mut b, 1);
            push_uleb(&mut b, 7);
            b.push(WASM_I32);
            // $src = i32.wrap_i64($s >> 32); $len = i32.wrap_i64($s)
            b.extend_from_slice(&[0x20, 0x00, 0x42, 0x20, 0x88, 0xA7, 0x21, 0x01]);
            b.extend_from_slice(&[0x20, 0x00, 0xA7, 0x21, 0x02]);
            // $dst = __tk_alloc($len * 3)
            b.extend_from_slice(&[0x20, 0x02, 0x41, 0x03, 0x6C, 0x10]);
            push_uleb(&mut b, fn_index["__tk_alloc"] as u64);
            b.extend_from_slice(&[0x21, 0x03]);
            // block $exit { loop $lp {
            b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
            // br_if $exit ($i >=_u $len)
            b.extend_from_slice(&[0x20, 0x04, 0x20, 0x02, 0x4F, 0x0D, 0x01]);
            // $ch = load8_u($src + $i)
            b.extend_from_slice(&[0x20, 0x01, 0x20, 0x04, 0x6A, 0x2D, 0x00, 0x00, 0x21, 0x06]);
            // safe = (($ch-48)<_u 10) | (($ch-65)<_u 26) | (($ch-97)<_u 26) | ($ch==45) | ($ch==95) | ($ch==46) | ($ch==126)
            b.extend_from_slice(&[0x20, 0x06, 0x41]);
            push_sleb(&mut b, 48);
            b.extend_from_slice(&[0x6B, 0x41, 10, 0x49]);
            b.extend_from_slice(&[0x20, 0x06, 0x41]);
            push_sleb(&mut b, 65);
            b.extend_from_slice(&[0x6B, 0x41, 26, 0x49, 0x72]);
            b.extend_from_slice(&[0x20, 0x06, 0x41]);
            push_sleb(&mut b, 97);
            b.extend_from_slice(&[0x6B, 0x41, 26, 0x49, 0x72]);
            b.extend_from_slice(&[0x20, 0x06, 0x41, 45, 0x46, 0x72]);
            b.extend_from_slice(&[0x20, 0x06, 0x41]);
            push_sleb(&mut b, 95);
            b.extend_from_slice(&[0x46, 0x72]);
            b.extend_from_slice(&[0x20, 0x06, 0x41, 46, 0x46, 0x72]);
            b.extend_from_slice(&[0x20, 0x06, 0x41]);
            push_sleb(&mut b, 126);
            b.extend_from_slice(&[0x46, 0x72, 0x04, 0x40]);
            // then: store8($dst + $out, $ch); $out += 1
            b.extend_from_slice(&[
                0x20, 0x03, 0x20, 0x05, 0x6A, 0x20, 0x06, 0x3A, 0x00, 0x00, 0x20, 0x05, 0x41, 0x01,
                0x6A, 0x21, 0x05,
            ]);
            // else: store '%', hi hex, lo hex; $out += 3
            b.push(0x05);
            b.extend_from_slice(&[0x20, 0x03, 0x20, 0x05, 0x6A, 0x41, 37, 0x3A, 0x00, 0x00]);
            // hi nibble: $nib = ($ch >>_u 4) & 15; store8($dst + $out + 1, $nib + ($nib < 10 ? 48 : 55))
            b.extend_from_slice(&[0x20, 0x06, 0x41, 0x04, 0x76, 0x41, 0x0F, 0x71, 0x21, 0x07]);
            b.extend_from_slice(&[0x20, 0x03, 0x20, 0x05, 0x6A, 0x41, 0x01, 0x6A]);
            b.extend_from_slice(&[
                0x20, 0x07, 0x20, 0x07, 0x41, 10, 0x49, 0x04, WASM_I32, 0x41, 48, 0x05, 0x41, 55,
                0x0B, 0x6A, 0x3A, 0x00, 0x00,
            ]);
            // lo nibble: $nib = $ch & 15; store8($dst + $out + 2, $nib + ($nib < 10 ? 48 : 55))
            b.extend_from_slice(&[0x20, 0x06, 0x41, 0x0F, 0x71, 0x21, 0x07]);
            b.extend_from_slice(&[0x20, 0x03, 0x20, 0x05, 0x6A, 0x41, 0x02, 0x6A]);
            b.extend_from_slice(&[
                0x20, 0x07, 0x20, 0x07, 0x41, 10, 0x49, 0x04, WASM_I32, 0x41, 48, 0x05, 0x41, 55,
                0x0B, 0x6A, 0x3A, 0x00, 0x00,
            ]);
            b.extend_from_slice(&[0x20, 0x05, 0x41, 0x03, 0x6A, 0x21, 0x05, 0x0B]);
            // $i += 1; br $lp
            b.extend_from_slice(&[0x20, 0x04, 0x41, 0x01, 0x6A, 0x21, 0x04, 0x0C, 0x00]);
            b.extend_from_slice(&[0x0B, 0x0B]);
            // return ($dst << 32) | $out
            b.extend_from_slice(&[
                0x20, 0x03, 0xAD, 0x42, 0x20, 0x86, 0x20, 0x05, 0xAD, 0x84, 0x0B,
            ]);
        }
        "str_arena_mark" => {
            // () -> i64: i64.extend_i32_u($heap)
            push_uleb(&mut b, 0);
            b.extend_from_slice(&[0x23, 0x00, 0xAD, 0x0B]);
        }
        "str_arena_reset" => {
            // (param $mark i64) -> i64: call __tk_arena_reset(i32.wrap_i64($mark)); return 0
            push_uleb(&mut b, 0);
            b.extend_from_slice(&[0x20, 0x00, 0xA7, 0x10]);
            push_uleb(&mut b, fn_index["__tk_arena_reset"] as u64);
            b.extend_from_slice(&[0x42, 0x00, 0x0B]);
        }
        "str_persist" => {
            // (param $h i64) -> i64: identity in WASM linear arena
            push_uleb(&mut b, 0);
            b.extend_from_slice(&[0x20, 0x00, 0x0B]);
        }
        "dom_state_get" => {
            // (param $slot i64) -> i64: if ($slot <_u 64) i64.load(16 + $slot*8) else 0
            push_uleb(&mut b, 0);
            b.extend_from_slice(&[0x20, 0x00, 0x42]);
            push_sleb(&mut b, STATE_I64_SLOTS);
            b.extend_from_slice(&[0x54, 0x04, WASM_I64]); // i64.lt_u
            b.extend_from_slice(&[0x20, 0x00, 0xA7, 0x41, 0x03, 0x74, 0x41]);
            push_sleb(&mut b, i64::from(STATE_I64_BASE));
            b.extend_from_slice(&[0x6A, 0x29, 0x03, 0x00, 0x05, 0x42, 0x00, 0x0B, 0x0B]);
        }
        "dom_state_set" => {
            // (param $slot i64) (param $val i64) -> i64
            push_uleb(&mut b, 0);
            b.extend_from_slice(&[0x20, 0x00, 0x42]);
            push_sleb(&mut b, STATE_I64_SLOTS);
            b.extend_from_slice(&[0x54, 0x04, 0x40]);
            b.extend_from_slice(&[0x20, 0x00, 0xA7, 0x41, 0x03, 0x74, 0x41]);
            push_sleb(&mut b, i64::from(STATE_I64_BASE));
            b.extend_from_slice(&[0x6A, 0x20, 0x01, 0x37, 0x03, 0x00, 0x0B, 0x20, 0x01, 0x0B]);
        }
        "dom_str_get" => {
            // (param $slot i64) -> i64: if ($slot <_u 32) i64.load(528 + $slot*8) else 0
            push_uleb(&mut b, 0);
            b.extend_from_slice(&[0x20, 0x00, 0x42]);
            push_sleb(&mut b, STATE_STR_SLOTS);
            b.extend_from_slice(&[0x54, 0x04, WASM_I64]);
            b.extend_from_slice(&[0x20, 0x00, 0xA7, 0x41, 0x03, 0x74, 0x41]);
            push_sleb(&mut b, i64::from(STATE_STR_BASE));
            b.extend_from_slice(&[0x6A, 0x29, 0x03, 0x00, 0x05, 0x42, 0x00, 0x0B, 0x0B]);
        }
        "dom_str_set" => {
            // (param $slot i64) (param $val i64) -> i64
            // Copies bytes into disjoint persistent region `PERSIST_STR_BASE + slot * 2048`
            // (clamped to 2048 B) so event-scoped transient arena resets NEVER corrupt it!
            // locals (all i32): 2=$src, 3=$len, 4=$dst
            push_uleb(&mut b, 1);
            push_uleb(&mut b, 3);
            b.push(WASM_I32);
            b.extend_from_slice(&[0x20, 0x00, 0x42]);
            push_sleb(&mut b, STATE_STR_SLOTS);
            b.extend_from_slice(&[0x54, 0x04, 0x40]);
            // $src = i32.wrap_i64($val >> 32); $len = i32.wrap_i64($val)
            b.extend_from_slice(&[0x20, 0x01, 0x42, 0x20, 0x88, 0xA7, 0x21, 0x02]);
            b.extend_from_slice(&[0x20, 0x01, 0xA7, 0x21, 0x03]);
            // if ($len >_u PERSIST_STR_SLOT_CAP) { $len = PERSIST_STR_SLOT_CAP }
            b.extend_from_slice(&[0x20, 0x03, 0x41]);
            push_sleb(&mut b, i64::from(PERSIST_STR_SLOT_CAP));
            b.extend_from_slice(&[0x4B, 0x04, 0x40, 0x41]);
            push_sleb(&mut b, i64::from(PERSIST_STR_SLOT_CAP));
            b.extend_from_slice(&[0x21, 0x03, 0x0B]);
            // $dst = PERSIST_STR_BASE + (i32.wrap_i64($slot) << 11)
            b.extend_from_slice(&[0x20, 0x00, 0xA7, 0x41, 0x0B, 0x74, 0x41]);
            push_sleb(&mut b, i64::from(PERSIST_STR_BASE));
            b.extend_from_slice(&[0x6A, 0x21, 0x04]);
            // __tk_str_copy($dst, $src, $len)
            b.extend_from_slice(&[0x20, 0x04, 0x20, 0x02, 0x20, 0x03, 0x10]);
            push_uleb(&mut b, fn_index["__tk_str_copy"] as u64);
            // i64.store(STATE_STR_BASE + slot*8, ($dst << 32) | $len)
            b.extend_from_slice(&[0x20, 0x00, 0xA7, 0x41, 0x03, 0x74, 0x41]);
            push_sleb(&mut b, i64::from(STATE_STR_BASE));
            b.extend_from_slice(&[
                0x6A, 0x20, 0x04, 0xAD, 0x42, 0x20, 0x86, 0x20, 0x03, 0xAD, 0x84, 0x37, 0x03, 0x00,
                0x0B, 0x42, 0x00, 0x0B,
            ]);
        }
        _ => {
            push_uleb(&mut b, 0);
            b.push(0x0B);
        }
    }
    b
}

fn emit_wasm_fn_body(
    f: &MirFunction,
    fn_index: &BTreeMap<String, u32>,
    str_pool: &mut StrPool,
) -> Vec<u8> {
    let param_count = f.params.len() as u32;
    let mut local_map: BTreeMap<u32, u32> = BTreeMap::new();
    let mut extra_types: Vec<u8> = Vec::new();

    for (idx, p) in f.params.iter().enumerate() {
        local_map.insert(p.local.0, idx as u32);
    }
    for l in &f.locals {
        if let std::collections::btree_map::Entry::Vacant(e) = local_map.entry(l.id.0) {
            let slot = param_count + extra_types.len() as u32;
            e.insert(slot);
            extra_types.push(wasm_valtype(&l.ty));
        }
    }

    let mut vreg_types: BTreeMap<VReg, u8> = BTreeMap::new();
    for bb in &f.blocks {
        for inst in &bb.insts {
            match inst {
                MirInst::ConstInt(d, _)
                | MirInst::ConstBool(d, _)
                | MirInst::ConstStr(d, _)
                | MirInst::CastFloatToInt(d, _)
                | MirInst::F64ToBits(d, _) => {
                    vreg_types.insert(*d, WASM_I64);
                }
                MirInst::ConstFloat(d, _)
                | MirInst::CastIntToFloat(d, _)
                | MirInst::I64ToF64Bits(d, _)
                | MirInst::Sqrt(d, _)
                | MirInst::Fabs(d, _) => {
                    vreg_types.insert(*d, WASM_F64);
                }
                MirInst::LoadLocal(d, lid) => {
                    let ty = f
                        .locals
                        .iter()
                        .find(|l| l.id == *lid)
                        .map_or(WASM_I64, |l| wasm_valtype(&l.ty));
                    vreg_types.insert(*d, ty);
                }
                MirInst::BinOp(d, op, _, _) => {
                    let ty = match op {
                        MirBinOp::FAdd | MirBinOp::FSub | MirBinOp::FMul | MirBinOp::FDiv => {
                            WASM_F64
                        }
                        _ => WASM_I64,
                    };
                    vreg_types.insert(*d, ty);
                }
                MirInst::UnaryOp(d, op, _) => {
                    let ty = match op {
                        MirUnaryOp::FNeg => WASM_F64,
                        _ => WASM_I64,
                    };
                    vreg_types.insert(*d, ty);
                }
                MirInst::Call {
                    dst: Some(d),
                    callee,
                    ..
                } => {
                    let ty = if matches!(callee.as_str(), "mem_load_f32" | "mem_load_f64") {
                        WASM_F64
                    } else {
                        WASM_I64
                    };
                    vreg_types.insert(*d, ty);
                }
                _ => {}
            }
        }
    }

    let mut vreg_map: BTreeMap<VReg, u32> = BTreeMap::new();
    for (&vr, &wty) in &vreg_types {
        let slot = param_count + extra_types.len() as u32;
        vreg_map.insert(vr, slot);
        extra_types.push(wty);
    }
    let pc_local = param_count + extra_types.len() as u32;
    extra_types.push(WASM_I32);

    let mut body = Vec::with_capacity(256);
    push_uleb(&mut body, extra_types.len() as u64);
    for ty in extra_types {
        push_uleb(&mut body, 1);
        body.push(ty);
    }

    let entry_id = f.blocks.first().map_or(0, |b| b.id.0 as i64);
    body.push(0x41);
    push_sleb(&mut body, entry_id);
    body.push(0x21);
    push_uleb(&mut body, pc_local as u64);

    body.push(0x03); // loop
    body.push(0x40);

    for bb in &f.blocks {
        body.push(0x20);
        push_uleb(&mut body, pc_local as u64);
        body.push(0x41);
        push_sleb(&mut body, bb.id.0 as i64);
        body.push(0x46);
        body.push(0x04);
        body.push(0x40);

        for inst in &bb.insts {
            emit_inst(&mut body, inst, &local_map, &vreg_map, fn_index, str_pool);
        }

        match &bb.term {
            Terminator::Return(val) => {
                if f.ret_ty != MirType::Void {
                    if let Some(vr) = val
                        && let Some(&slot) = vreg_map.get(vr)
                    {
                        body.push(0x20);
                        push_uleb(&mut body, slot as u64);
                    } else if f.ret_ty == MirType::F64 {
                        body.push(0x44);
                        body.extend_from_slice(&0.0f64.to_le_bytes());
                    } else {
                        body.push(0x42);
                        push_sleb(&mut body, 0);
                    }
                }
                body.push(0x0F);
            }
            Terminator::Jump(target) => {
                body.push(0x41);
                push_sleb(&mut body, target.0 as i64);
                body.push(0x21);
                push_uleb(&mut body, pc_local as u64);
                body.push(0x0C);
                push_uleb(&mut body, 1);
            }
            Terminator::Branch {
                cond,
                then_bb,
                else_bb,
            } => {
                if let Some(&slot) = vreg_map.get(cond) {
                    body.push(0x20);
                    push_uleb(&mut body, slot as u64);
                    body.push(0x42);
                    push_sleb(&mut body, 0);
                    body.push(0x52);
                } else {
                    body.push(0x41);
                    push_sleb(&mut body, 0);
                }
                body.push(0x04);
                body.push(0x40);
                body.push(0x41);
                push_sleb(&mut body, then_bb.0 as i64);
                body.push(0x21);
                push_uleb(&mut body, pc_local as u64);
                body.push(0x05);
                body.push(0x41);
                push_sleb(&mut body, else_bb.0 as i64);
                body.push(0x21);
                push_uleb(&mut body, pc_local as u64);
                body.push(0x0B);
                body.push(0x0C);
                push_uleb(&mut body, 1);
            }
            Terminator::SwitchInt {
                scrutinee,
                targets,
                otherwise,
            } => {
                for &(val, tb) in targets {
                    if let Some(&slot) = vreg_map.get(scrutinee) {
                        body.push(0x20);
                        push_uleb(&mut body, slot as u64);
                        body.push(0x42);
                        push_sleb(&mut body, val);
                        body.push(0x51);
                    } else {
                        body.push(0x41);
                        push_sleb(&mut body, 0);
                    }
                    body.push(0x04);
                    body.push(0x40);
                    body.push(0x41);
                    push_sleb(&mut body, tb.0 as i64);
                    body.push(0x21);
                    push_uleb(&mut body, pc_local as u64);
                    body.push(0x0C);
                    push_uleb(&mut body, 2);
                    body.push(0x0B);
                }
                body.push(0x41);
                push_sleb(&mut body, otherwise.0 as i64);
                body.push(0x21);
                push_uleb(&mut body, pc_local as u64);
                body.push(0x0C);
                push_uleb(&mut body, 1);
            }
        }

        body.push(0x0B);
    }

    body.push(0x0B);
    if f.ret_ty == MirType::F64 {
        body.push(0x44);
        body.extend_from_slice(&0.0f64.to_le_bytes());
    } else if f.ret_ty != MirType::Void {
        body.push(0x42);
        push_sleb(&mut body, 0);
    }
    body.push(0x0B);
    body
}

fn emit_inst(
    body: &mut Vec<u8>,
    inst: &MirInst,
    local_map: &BTreeMap<u32, u32>,
    vreg_map: &BTreeMap<VReg, u32>,
    fn_index: &BTreeMap<String, u32>,
    str_pool: &mut StrPool,
) {
    match inst {
        MirInst::ConstInt(d, c) => {
            if let Some(&slot) = vreg_map.get(d) {
                body.push(0x42);
                push_sleb(body, *c);
                body.push(0x21);
                push_uleb(body, slot as u64);
            }
        }
        MirInst::ConstBool(d, b) => {
            if let Some(&slot) = vreg_map.get(d) {
                body.push(0x42);
                push_sleb(body, i64::from(*b));
                body.push(0x21);
                push_uleb(body, slot as u64);
            }
        }
        MirInst::ConstStr(d, s) => {
            if let Some(&slot) = vreg_map.get(d) {
                let handle = str_pool.intern(s);
                body.push(0x42);
                push_sleb(body, handle);
                body.push(0x21);
                push_uleb(body, slot as u64);
            }
        }
        MirInst::ConstFloat(d, f) => {
            if let Some(&slot) = vreg_map.get(d) {
                body.push(0x44);
                body.extend_from_slice(&f.to_le_bytes());
                body.push(0x21);
                push_uleb(body, slot as u64);
            }
        }
        MirInst::LoadLocal(d, lid) => {
            if let (Some(&src), Some(&dst)) = (local_map.get(&lid.0), vreg_map.get(d)) {
                body.push(0x20);
                push_uleb(body, src as u64);
                body.push(0x21);
                push_uleb(body, dst as u64);
            }
        }
        MirInst::StoreLocal(lid, s) => {
            if let (Some(&src), Some(&dst)) = (vreg_map.get(s), local_map.get(&lid.0)) {
                body.push(0x20);
                push_uleb(body, src as u64);
                body.push(0x21);
                push_uleb(body, dst as u64);
            }
        }
        MirInst::BinOp(d, op, a, b) => {
            if let (Some(&sa), Some(&sb), Some(&sd)) =
                (vreg_map.get(a), vreg_map.get(b), vreg_map.get(d))
            {
                body.push(0x20);
                push_uleb(body, sa as u64);
                body.push(0x20);
                push_uleb(body, sb as u64);
                match op {
                    MirBinOp::IAdd | MirBinOp::IAddNsw => body.push(0x7C),
                    MirBinOp::ISub => body.push(0x7D),
                    MirBinOp::IMul => body.push(0x7E),
                    MirBinOp::IDiv => body.push(0x7F),
                    MirBinOp::UDiv => body.push(0x80),
                    MirBinOp::IRem => body.push(0x81),
                    MirBinOp::URem => body.push(0x82),
                    MirBinOp::And | MirBinOp::BitAnd => body.push(0x83),
                    MirBinOp::Or | MirBinOp::BitOr => body.push(0x84),
                    MirBinOp::BitXor => body.push(0x85),
                    MirBinOp::Shl => body.push(0x86),
                    MirBinOp::Shr => body.push(0x87),
                    MirBinOp::UShr => body.push(0x88),
                    MirBinOp::FAdd => body.push(0xA0),
                    MirBinOp::FSub => body.push(0xA1),
                    MirBinOp::FMul => body.push(0xA2),
                    MirBinOp::FDiv => body.push(0xA3),
                    MirBinOp::Eq => {
                        body.push(0x51);
                        body.push(0xAD);
                    }
                    MirBinOp::Ne => {
                        body.push(0x52);
                        body.push(0xAD);
                    }
                    MirBinOp::Lt => {
                        body.push(0x53);
                        body.push(0xAD);
                    }
                    MirBinOp::Gt => {
                        body.push(0x55);
                        body.push(0xAD);
                    }
                    MirBinOp::Le => {
                        body.push(0x57);
                        body.push(0xAD);
                    }
                    MirBinOp::Ge => {
                        body.push(0x59);
                        body.push(0xAD);
                    }
                    MirBinOp::ULt => {
                        body.push(0x54);
                        body.push(0xAD);
                    }
                    MirBinOp::UGt => {
                        body.push(0x56);
                        body.push(0xAD);
                    }
                    MirBinOp::ULe => {
                        body.push(0x58);
                        body.push(0xAD);
                    }
                    MirBinOp::UGe => {
                        body.push(0x5A);
                        body.push(0xAD);
                    }
                    MirBinOp::FEq => {
                        body.push(0x61);
                        body.push(0xAD);
                    }
                    MirBinOp::FNe => {
                        body.push(0x62);
                        body.push(0xAD);
                    }
                    MirBinOp::FLt => {
                        body.push(0x63);
                        body.push(0xAD);
                    }
                    MirBinOp::FGt => {
                        body.push(0x64);
                        body.push(0xAD);
                    }
                    MirBinOp::FLe => {
                        body.push(0x65);
                        body.push(0xAD);
                    }
                    MirBinOp::FGe => {
                        body.push(0x66);
                        body.push(0xAD);
                    }
                }
                body.push(0x21);
                push_uleb(body, sd as u64);
            }
        }
        MirInst::UnaryOp(d, op, s) => {
            if let (Some(&ss), Some(&sd)) = (vreg_map.get(s), vreg_map.get(d)) {
                match op {
                    MirUnaryOp::INeg => {
                        body.push(0x42);
                        push_sleb(body, 0);
                        body.push(0x20);
                        push_uleb(body, ss as u64);
                        body.push(0x7D);
                    }
                    MirUnaryOp::FNeg => {
                        body.push(0x20);
                        push_uleb(body, ss as u64);
                        body.push(0x9A);
                    }
                    MirUnaryOp::Not => {
                        body.push(0x20);
                        push_uleb(body, ss as u64);
                        body.push(0x50);
                        body.push(0xAD);
                    }
                }
                body.push(0x21);
                push_uleb(body, sd as u64);
            }
        }
        MirInst::Sqrt(d, s) => {
            if let (Some(&ss), Some(&sd)) = (vreg_map.get(s), vreg_map.get(d)) {
                body.push(0x20);
                push_uleb(body, ss as u64);
                body.push(0x9F);
                body.push(0x21);
                push_uleb(body, sd as u64);
            }
        }
        MirInst::Fabs(d, s) => {
            if let (Some(&ss), Some(&sd)) = (vreg_map.get(s), vreg_map.get(d)) {
                body.push(0x20);
                push_uleb(body, ss as u64);
                body.push(0x99); // f64.abs
                body.push(0x21);
                push_uleb(body, sd as u64);
            }
        }
        MirInst::CastIntToFloat(d, s) => {
            if let (Some(&ss), Some(&sd)) = (vreg_map.get(s), vreg_map.get(d)) {
                body.push(0x20);
                push_uleb(body, ss as u64);
                body.push(0xB9);
                body.push(0x21);
                push_uleb(body, sd as u64);
            }
        }
        MirInst::CastFloatToInt(d, s) => {
            if let (Some(&ss), Some(&sd)) = (vreg_map.get(s), vreg_map.get(d)) {
                body.push(0x20);
                push_uleb(body, ss as u64);
                body.push(0xB0);
                body.push(0x21);
                push_uleb(body, sd as u64);
            }
        }
        MirInst::F64ToBits(d, s) => {
            if let (Some(&ss), Some(&sd)) = (vreg_map.get(s), vreg_map.get(d)) {
                body.push(0x20);
                push_uleb(body, ss as u64);
                body.push(0xBC);
                body.push(0x21);
                push_uleb(body, sd as u64);
            }
        }
        MirInst::I64ToF64Bits(d, s) => {
            if let (Some(&ss), Some(&sd)) = (vreg_map.get(s), vreg_map.get(d)) {
                body.push(0x20);
                push_uleb(body, ss as u64);
                body.push(0xBF);
                body.push(0x21);
                push_uleb(body, sd as u64);
            }
        }
        MirInst::Call { dst, callee, args } => {
            if is_wasm_mem_intrinsic(callee) {
                match callee.as_str() {
                    "mem_load_u8" | "mem_load_u16" | "mem_load_u32" | "mem_load_i32"
                    | "mem_load_i64" | "mem_load_f32" | "mem_load_f64" => {
                        if let (Some(a0), Some(d)) = (args.first(), dst)
                            && let (Some(&s0), Some(&sd)) = (vreg_map.get(a0), vreg_map.get(d))
                        {
                            body.push(0x20); // local.get ptr
                            push_uleb(body, s0 as u64);
                            body.push(0xA7); // i32.wrap_i64
                            match callee.as_str() {
                                "mem_load_u8" => body.extend_from_slice(&[0x31, 0x00, 0x00]),
                                "mem_load_u16" => body.extend_from_slice(&[0x33, 0x00, 0x00]),
                                "mem_load_u32" => body.extend_from_slice(&[0x35, 0x00, 0x00]),
                                "mem_load_i32" => body.extend_from_slice(&[0x34, 0x00, 0x00]),
                                "mem_load_i64" => body.extend_from_slice(&[0x29, 0x00, 0x00]),
                                "mem_load_f32" => {
                                    body.extend_from_slice(&[0x2A, 0x00, 0x00, 0xBB]);
                                }
                                "mem_load_f64" => body.extend_from_slice(&[0x2B, 0x00, 0x00]),
                                _ => {}
                            }
                            body.push(0x21); // local.set dst
                            push_uleb(body, sd as u64);
                        }
                    }
                    "mem_store_u8" | "mem_store_u32" | "mem_store_i64" | "mem_store_f64" => {
                        if let (Some(a0), Some(a1)) = (args.first(), args.get(1))
                            && let (Some(&s0), Some(&s1)) = (vreg_map.get(a0), vreg_map.get(a1))
                        {
                            body.push(0x20); // local.get ptr
                            push_uleb(body, s0 as u64);
                            body.push(0xA7); // i32.wrap_i64
                            body.push(0x20); // local.get val
                            push_uleb(body, s1 as u64);
                            match callee.as_str() {
                                "mem_store_u8" => body.extend_from_slice(&[0x3C, 0x00, 0x00]),
                                "mem_store_u32" => body.extend_from_slice(&[0x3E, 0x00, 0x00]),
                                "mem_store_i64" => body.extend_from_slice(&[0x37, 0x00, 0x00]),
                                "mem_store_f64" => body.extend_from_slice(&[0x39, 0x00, 0x00]),
                                _ => {}
                            }
                            if let Some(d) = dst
                                && let Some(&sd) = vreg_map.get(d)
                            {
                                body.push(0x42);
                                push_sleb(body, 0);
                                body.push(0x21);
                                push_uleb(body, sd as u64);
                            }
                        }
                    }
                    "ptr_get" | "ptr_get_i64" | "ptr_get_u8" | "ptr_get_f64" => {
                        if let (Some(a0), Some(a1), Some(d)) = (args.first(), args.get(1), dst)
                            && let (Some(&s0), Some(&s1), Some(&sd)) =
                                (vreg_map.get(a0), vreg_map.get(a1), vreg_map.get(d))
                        {
                            body.push(0x20); // local.get ptr
                            push_uleb(body, s0 as u64);
                            body.push(0x20); // local.get idx
                            push_uleb(body, s1 as u64);
                            if callee.as_str() != "ptr_get_u8" {
                                body.push(0x42); // i64.const 3
                                push_sleb(body, 3);
                                body.push(0x86); // i64.shl
                            }
                            body.push(0x7C); // i64.add
                            body.push(0xA7); // i32.wrap_i64
                            match callee.as_str() {
                                "ptr_get_u8" => body.extend_from_slice(&[0x31, 0x00, 0x00]),
                                "ptr_get_f64" => body.extend_from_slice(&[0x2B, 0x00, 0x00]),
                                _ => body.extend_from_slice(&[0x29, 0x00, 0x00]),
                            }
                            body.push(0x21); // local.set dst
                            push_uleb(body, sd as u64);
                        }
                    }
                    "ptr_set" | "ptr_set_i64" | "ptr_set_u8" | "ptr_set_f64" => {
                        if let (Some(a0), Some(a1), Some(a2)) =
                            (args.first(), args.get(1), args.get(2))
                            && let (Some(&s0), Some(&s1), Some(&s2)) =
                                (vreg_map.get(a0), vreg_map.get(a1), vreg_map.get(a2))
                        {
                            body.push(0x20); // local.get ptr
                            push_uleb(body, s0 as u64);
                            body.push(0x20); // local.get idx
                            push_uleb(body, s1 as u64);
                            if callee.as_str() != "ptr_set_u8" {
                                body.push(0x42); // i64.const 3
                                push_sleb(body, 3);
                                body.push(0x86); // i64.shl
                            }
                            body.push(0x7C); // i64.add
                            body.push(0xA7); // i32.wrap_i64
                            body.push(0x20); // local.get val
                            push_uleb(body, s2 as u64);
                            match callee.as_str() {
                                "ptr_set_u8" => body.extend_from_slice(&[0x3C, 0x00, 0x00]),
                                "ptr_set_f64" => body.extend_from_slice(&[0x39, 0x00, 0x00]),
                                _ => body.extend_from_slice(&[0x37, 0x00, 0x00]),
                            }
                            if let Some(d) = dst
                                && let Some(&sd) = vreg_map.get(d)
                            {
                                body.push(0x42);
                                push_sleb(body, 0);
                                body.push(0x21);
                                push_uleb(body, sd as u64);
                            }
                        }
                    }
                    "mem_str_slice" => {
                        if let (Some(a0), Some(a1), Some(d)) = (args.first(), args.get(1), dst)
                            && let (Some(&s0), Some(&s1), Some(&sd)) =
                                (vreg_map.get(a0), vreg_map.get(a1), vreg_map.get(d))
                        {
                            // Pack `(ptr << 32) | (len & 0xFFFF_FFFF)` as zero-copy WASM Str handle
                            body.push(0x20);
                            push_uleb(body, s0 as u64);
                            body.push(0x42);
                            push_sleb(body, 32);
                            body.push(0x86); // i64.shl
                            body.push(0x20);
                            push_uleb(body, s1 as u64);
                            body.push(0x42);
                            push_sleb(body, 0xFFFF_FFFF_i64);
                            body.push(0x83); // i64.and
                            body.push(0x84); // i64.or
                            body.push(0x21);
                            push_uleb(body, sd as u64);
                        }
                    }
                    "mem_alloc" => {
                        if let (Some(a0), Some(&fidx)) = (args.first(), fn_index.get("__tk_alloc"))
                            && let Some(&s0) = vreg_map.get(a0)
                        {
                            body.push(0x20);
                            push_uleb(body, s0 as u64);
                            body.push(0xA7); // i32.wrap_i64
                            body.push(0x10); // call $__tk_alloc
                            push_uleb(body, fidx as u64);
                            body.push(0xAD); // i64.extend_i32_u
                            if let Some(d) = dst
                                && let Some(&sd) = vreg_map.get(d)
                            {
                                body.push(0x21);
                                push_uleb(body, sd as u64);
                            } else {
                                body.push(0x1A); // drop
                            }
                        }
                    }
                    _ => {}
                }
                return;
            }
            let eff_callee = if callee == "str_print" {
                "dom_log"
            } else {
                callee.as_str()
            };
            if let Some(&fidx) = fn_index.get(eff_callee) {
                for a in args {
                    if let Some(&slot) = vreg_map.get(a) {
                        body.push(0x20);
                        push_uleb(body, slot as u64);
                    }
                }
                body.push(0x10);
                push_uleb(body, fidx as u64);
                if let Some(d) = dst
                    && let Some(&slot) = vreg_map.get(d)
                {
                    body.push(0x21);
                    push_uleb(body, slot as u64);
                } else if dst.is_none() {
                    // Drop unused return value if callee returns a value
                    if dom_host_import_arity(eff_callee).is_some()
                        || WASM_BUILTIN_HELPERS.contains(&eff_callee)
                    {
                        body.push(0x1A); // drop
                    }
                }
            }
        }
        _ => {}
    }
}

fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
    out.push(id);
    push_uleb(out, payload.len() as u64);
    out.extend_from_slice(payload);
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    push_uleb(out, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

fn push_uleb(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn push_sleb(out: &mut Vec<u8>, mut val: i64) {
    loop {
        let byte = (val & 0x7F) as u8;
        val >>= 7;
        let done = (val == 0 && (byte & 0x40) == 0) || (val == -1 && (byte & 0x40) != 0);
        out.push(if done { byte } else { byte | 0x80 });
        if done {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tektite_diag::DiagBag;
    use tektite_hir::lower;
    use tektite_mir::lower_to_mir;
    use tektite_span::SourceMap;
    use tektite_syntax::parse;
    use tektite_types::{CapabilityPolicy, check_module};

    fn read_uleb(bytes: &[u8], pos: &mut usize) -> u64 {
        let mut res = 0u64;
        let mut shift = 0u32;
        loop {
            let b = bytes[*pos];
            *pos += 1;
            res |= u64::from(b & 0x7F) << shift;
            if (b & 0x80) == 0 {
                return res;
            }
            shift += 7;
        }
    }

    fn parse_wasm_sections(wasm: &[u8]) -> Vec<(u8, usize)> {
        assert_eq!(
            &wasm[0..8],
            &[0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00]
        );
        let mut pos = 8usize;
        let mut secs = Vec::new();
        while pos < wasm.len() {
            let id = wasm[pos];
            pos += 1;
            let len = read_uleb(wasm, &mut pos) as usize;
            assert!(pos + len <= wasm.len(), "section {id} overruns EOF");
            secs.push((id, len));
            pos += len;
        }
        assert_eq!(pos, wasm.len());
        secs
    }

    #[test]
    fn emits_valid_wasm_binary_from_tektite_mir() {
        let src = "pub fn add_sq(a: i64, b: i64) -> i64 { return (a * a) + (b * b) }\npub fn main() -> i64 { return add_sq(3, 4) }\n";
        let mut sm = SourceMap::new();
        let fid = sm.add_file("wasm_test.tek", src.to_string());
        let mut diags = DiagBag::new();
        let ast = parse(fid, src, &mut diags);
        let hir = lower("wasm_test", &ast, &mut diags);
        let (env, rep) = check_module(&hir, &CapabilityPolicy::default(), &mut diags);
        assert!(!diags.has_errors());
        let mir = lower_to_mir(&hir, &env, &rep);
        let wasm = emit_wasm_module(&mir).expect("emit wasm");
        let secs = parse_wasm_sections(&wasm);
        // Pure-compute module emits only Type(1), Function(3), Export(7), Code(10)
        assert_eq!(
            secs.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            vec![1, 3, 7, 10]
        );
        assert!(wasm.len() < 1024);
    }

    fn read_sleb(bytes: &[u8], pos: &mut usize) -> i64 {
        let mut res = 0i64;
        let mut shift = 0u32;
        loop {
            let b = bytes[*pos];
            *pos += 1;
            res |= i64::from(b & 0x7F) << shift;
            shift += 7;
            if (b & 0x80) == 0 {
                if shift < 64 && (b & 0x40) != 0 {
                    res |= !0i64 << shift;
                }
                return res;
            }
        }
    }

    fn read_str(bytes: &[u8], pos: &mut usize) -> String {
        let n = read_uleb(bytes, pos) as usize;
        let s = String::from_utf8(bytes[*pos..*pos + n].to_vec()).expect("utf8");
        *pos += n;
        s
    }

    /// Minimal spec-accurate WASM 1.0 stack-machine interpreter for verifying emitted `.wasm`
    /// binaries end-to-end (including linear memory, globals, data segments, `f"..."`, and `env.dom_*` imports!).
    struct MiniWasmVm {
        fn_sigs: Vec<(usize, bool)>, // (arity, has_ret) per function index (imports + defined)
        imports: Vec<(String, String)>,
        bodies: Vec<(Vec<u8>, Vec<u8>)>, // (local_types, code)
        exports: BTreeMap<String, u32>,
        globals: Vec<i32>,
        mem: Vec<u8>,
        dom_text: BTreeMap<String, String>,
        dom_events: Vec<(String, String, String)>,
    }

    impl MiniWasmVm {
        fn load(wasm: &[u8]) -> Self {
            assert_eq!(
                &wasm[0..8],
                &[0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00]
            );
            let mut pos = 8;
            let mut types: Vec<(usize, bool)> = Vec::new();
            let mut fn_sigs: Vec<(usize, bool)> = Vec::new();
            let mut imports = Vec::new();
            let mut bodies = Vec::new();
            let mut exports = BTreeMap::new();
            let mut globals = Vec::new();
            let mut mem = Vec::new();
            while pos < wasm.len() {
                let id = wasm[pos];
                pos += 1;
                let len = read_uleb(wasm, &mut pos) as usize;
                let end = pos + len;
                match id {
                    1 => {
                        let cnt = read_uleb(wasm, &mut pos);
                        for _ in 0..cnt {
                            assert_eq!(wasm[pos], 0x60);
                            pos += 1;
                            let np = read_uleb(wasm, &mut pos) as usize;
                            pos += np;
                            let nr = read_uleb(wasm, &mut pos) as usize;
                            pos += nr;
                            types.push((np, nr > 0));
                        }
                    }
                    2 => {
                        let cnt = read_uleb(wasm, &mut pos);
                        for _ in 0..cnt {
                            let m = read_str(wasm, &mut pos);
                            let n = read_str(wasm, &mut pos);
                            let kind = wasm[pos];
                            pos += 1;
                            assert_eq!(kind, 0x00);
                            let tidx = read_uleb(wasm, &mut pos) as usize;
                            fn_sigs.push(types[tidx]);
                            imports.push((m, n));
                        }
                    }
                    3 => {
                        let cnt = read_uleb(wasm, &mut pos);
                        for _ in 0..cnt {
                            let tidx = read_uleb(wasm, &mut pos) as usize;
                            fn_sigs.push(types[tidx]);
                        }
                    }
                    5 => {
                        let cnt = read_uleb(wasm, &mut pos);
                        assert_eq!(cnt, 1);
                        let flags = wasm[pos];
                        pos += 1;
                        let min_pages = read_uleb(wasm, &mut pos) as usize;
                        if flags == 1 {
                            let _max = read_uleb(wasm, &mut pos);
                        }
                        mem = vec![0u8; min_pages * 65536];
                    }
                    6 => {
                        let cnt = read_uleb(wasm, &mut pos);
                        for _ in 0..cnt {
                            let ty = wasm[pos];
                            pos += 1;
                            let _mut = wasm[pos];
                            pos += 1;
                            assert_eq!(ty, WASM_I32);
                            assert_eq!(wasm[pos], 0x41);
                            pos += 1;
                            let v = read_sleb(wasm, &mut pos) as i32;
                            assert_eq!(wasm[pos], 0x0B);
                            pos += 1;
                            globals.push(v);
                        }
                    }
                    7 => {
                        let cnt = read_uleb(wasm, &mut pos);
                        for _ in 0..cnt {
                            let name = read_str(wasm, &mut pos);
                            let kind = wasm[pos];
                            pos += 1;
                            let idx = read_uleb(wasm, &mut pos) as u32;
                            if kind == 0x00 {
                                exports.insert(name, idx);
                            }
                        }
                    }
                    10 => {
                        let cnt = read_uleb(wasm, &mut pos);
                        for _ in 0..cnt {
                            let blen = read_uleb(wasm, &mut pos) as usize;
                            let bend = pos + blen;
                            let lgroups = read_uleb(wasm, &mut pos);
                            let mut ltypes = Vec::new();
                            for _ in 0..lgroups {
                                let n = read_uleb(wasm, &mut pos) as usize;
                                let ty = wasm[pos];
                                pos += 1;
                                for _ in 0..n {
                                    ltypes.push(ty);
                                }
                            }
                            let code = wasm[pos..bend].to_vec();
                            bodies.push((ltypes, code));
                            pos = bend;
                        }
                    }
                    11 => {
                        let cnt = read_uleb(wasm, &mut pos);
                        for _ in 0..cnt {
                            assert_eq!(wasm[pos], 0x00);
                            pos += 1;
                            assert_eq!(wasm[pos], 0x41);
                            pos += 1;
                            let off = read_sleb(wasm, &mut pos) as usize;
                            assert_eq!(wasm[pos], 0x0B);
                            pos += 1;
                            let dlen = read_uleb(wasm, &mut pos) as usize;
                            mem[off..off + dlen].copy_from_slice(&wasm[pos..pos + dlen]);
                            pos += dlen;
                        }
                    }
                    _ => {}
                }
                pos = end;
            }
            Self {
                fn_sigs,
                imports,
                bodies,
                exports,
                globals,
                mem,
                dom_text: BTreeMap::new(),
                dom_events: Vec::new(),
            }
        }

        fn read_packed_str(&self, h: i64) -> String {
            let ptr = ((h as u64) >> 32) as usize;
            let len = (h as u32) as usize;
            String::from_utf8(self.mem[ptr..ptr + len].to_vec()).expect("utf8 in wasm mem")
        }

        fn call_export(&mut self, name: &str, args: &[i64]) -> i64 {
            let idx = *self.exports.get(name).expect("export exists");
            self.call_idx(idx, args)
        }

        fn call_idx(&mut self, idx: u32, args: &[i64]) -> i64 {
            if (idx as usize) < self.imports.len() {
                let (_, ref name) = self.imports[idx as usize];
                match name.as_str() {
                    "dom_set_text" => {
                        let sel = self.read_packed_str(args[0]);
                        let txt = self.read_packed_str(args[1]);
                        self.dom_text.insert(sel, txt);
                        return 0;
                    }
                    "dom_on" => {
                        let sel = self.read_packed_str(args[0]);
                        let ev = self.read_packed_str(args[1]);
                        let h = self.read_packed_str(args[2]);
                        self.dom_events.push((sel, ev, h));
                        return 0;
                    }
                    _ => return 0,
                }
            }
            let (ltypes, code) = self.bodies[idx as usize - self.imports.len()].clone();
            let mut locals: Vec<i64> = args.to_vec();
            locals.resize(args.len() + ltypes.len(), 0);
            let mut stack: Vec<i64> = Vec::new();
            #[derive(Clone, Copy)]
            struct Frame {
                kind: u8, // 0x02=block, 0x03=loop, 0x04=if
                start_pc: usize,
                end_pc: usize,
            }
            // Precompute matching else/end positions for structured control flow
            let mut end_of: BTreeMap<usize, usize> = BTreeMap::new();
            let mut else_of: BTreeMap<usize, usize> = BTreeMap::new();
            {
                let mut open: Vec<usize> = Vec::new();
                let mut p = 0;
                while p < code.len() {
                    let op = code[p];
                    let op_pc = p;
                    p += 1;
                    match op {
                        0x02..=0x04 => {
                            p += 1; // blocktype
                            open.push(op_pc);
                        }
                        0x05 => {
                            if let Some(&top) = open.last() {
                                else_of.insert(top, op_pc);
                            }
                        }
                        0x0B => {
                            if let Some(top) = open.pop() {
                                end_of.insert(top, op_pc);
                            }
                        }
                        0x0C | 0x0D | 0x10 | 0x20 | 0x21 | 0x22 | 0x23 | 0x24 | 0x3F | 0x40 => {
                            let _ = read_uleb(&code, &mut p);
                        }
                        0x28..=0x3E => {
                            let _ = read_uleb(&code, &mut p);
                            let _ = read_uleb(&code, &mut p);
                        }
                        0x41 | 0x42 => {
                            let _ = read_sleb(&code, &mut p);
                        }
                        0x44 => p += 8,
                        _ => {}
                    }
                }
            }
            let mut frames: Vec<Frame> = Vec::new();
            let mut pc = 0;
            while pc < code.len() {
                let op = code[pc];
                let op_pc = pc;
                pc += 1;
                match op {
                    0x02 | 0x03 => {
                        pc += 1;
                        frames.push(Frame {
                            kind: op,
                            start_pc: pc,
                            end_pc: end_of[&op_pc],
                        });
                    }
                    0x04 => {
                        pc += 1;
                        let cond = stack.pop().unwrap() as i32;
                        let ep = end_of[&op_pc];
                        if cond != 0 {
                            frames.push(Frame {
                                kind: 0x04,
                                start_pc: pc,
                                end_pc: ep,
                            });
                        } else if let Some(&el) = else_of.get(&op_pc) {
                            frames.push(Frame {
                                kind: 0x04,
                                start_pc: el + 1,
                                end_pc: ep,
                            });
                            pc = el + 1;
                        } else {
                            pc = ep + 1;
                        }
                    }
                    0x05 => {
                        let f = frames.pop().unwrap();
                        pc = f.end_pc + 1;
                    }
                    0x0B => {
                        if frames.pop().is_none() {
                            break;
                        }
                    }
                    0x0C | 0x0D => {
                        let depth = read_uleb(&code, &mut pc) as usize;
                        let take = if op == 0x0C {
                            true
                        } else {
                            stack.pop().unwrap() as i32 != 0
                        };
                        if take {
                            let target_idx = frames.len() - 1 - depth;
                            let target = frames[target_idx];
                            if target.kind == 0x03 {
                                frames.truncate(target_idx + 1);
                                pc = target.start_pc;
                            } else {
                                frames.truncate(target_idx);
                                pc = target.end_pc + 1;
                            }
                        }
                    }
                    0x00 => panic!("WASM unreachable trap"),
                    0x0F => return stack.pop().unwrap_or(0),
                    0x10 => {
                        let fidx = read_uleb(&code, &mut pc) as u32;
                        let (arity, has_ret) = self.fn_sigs[fidx as usize];
                        let mut cargs = vec![0i64; arity];
                        for i in (0..arity).rev() {
                            cargs[i] = stack.pop().unwrap();
                        }
                        let r = self.call_idx(fidx, &cargs);
                        if has_ret {
                            stack.push(r);
                        }
                    }
                    0x1A => {
                        let _ = stack.pop();
                    }
                    0x20 => {
                        let i = read_uleb(&code, &mut pc) as usize;
                        stack.push(locals[i]);
                    }
                    0x21 => {
                        let i = read_uleb(&code, &mut pc) as usize;
                        locals[i] = stack.pop().unwrap();
                    }
                    0x22 => {
                        let i = read_uleb(&code, &mut pc) as usize;
                        locals[i] = *stack.last().unwrap();
                    }
                    0x23 => {
                        let i = read_uleb(&code, &mut pc) as usize;
                        stack.push(i64::from(self.globals[i]));
                    }
                    0x24 => {
                        let i = read_uleb(&code, &mut pc) as usize;
                        self.globals[i] = stack.pop().unwrap() as i32;
                    }
                    0x29 => {
                        let _a = read_uleb(&code, &mut pc);
                        let off = read_uleb(&code, &mut pc) as usize;
                        let addr = stack.pop().unwrap() as u32 as usize + off;
                        let v = i64::from_le_bytes(self.mem[addr..addr + 8].try_into().unwrap());
                        stack.push(v);
                    }
                    0x2D => {
                        let _a = read_uleb(&code, &mut pc);
                        let off = read_uleb(&code, &mut pc) as usize;
                        let addr = stack.pop().unwrap() as u32 as usize + off;
                        stack.push(i64::from(self.mem[addr]));
                    }
                    0x37 => {
                        let _a = read_uleb(&code, &mut pc);
                        let off = read_uleb(&code, &mut pc) as usize;
                        let v = stack.pop().unwrap();
                        let addr = stack.pop().unwrap() as u32 as usize + off;
                        self.mem[addr..addr + 8].copy_from_slice(&v.to_le_bytes());
                    }
                    0x3A => {
                        let _a = read_uleb(&code, &mut pc);
                        let off = read_uleb(&code, &mut pc) as usize;
                        let v = stack.pop().unwrap() as u8;
                        let addr = stack.pop().unwrap() as u32 as usize + off;
                        self.mem[addr] = v;
                    }
                    0x3F => {
                        let _ = read_uleb(&code, &mut pc);
                        stack.push((self.mem.len() / 65536) as i64);
                    }
                    0x40 => {
                        let _ = read_uleb(&code, &mut pc);
                        let delta = stack.pop().unwrap() as u32 as usize;
                        let old = (self.mem.len() / 65536) as i64;
                        self.mem.resize(self.mem.len() + delta * 65536, 0);
                        stack.push(old);
                    }
                    0x41 => stack.push(i64::from(read_sleb(&code, &mut pc) as i32)),
                    0x42 => stack.push(read_sleb(&code, &mut pc)),
                    0x45 => {
                        let a = stack.pop().unwrap() as i32;
                        stack.push(i64::from(a == 0));
                    }
                    0x46 => {
                        let (b, a) = (stack.pop().unwrap() as i32, stack.pop().unwrap() as i32);
                        stack.push(i64::from(a == b));
                    }
                    0x47 => {
                        let (b, a) = (stack.pop().unwrap() as i32, stack.pop().unwrap() as i32);
                        stack.push(i64::from(a != b));
                    }
                    0x49 => {
                        let (b, a) = (stack.pop().unwrap() as u32, stack.pop().unwrap() as u32);
                        stack.push(i64::from(a < b));
                    }
                    0x4B => {
                        let (b, a) = (stack.pop().unwrap() as u32, stack.pop().unwrap() as u32);
                        stack.push(i64::from(a > b));
                    }
                    0x4D => {
                        let (b, a) = (stack.pop().unwrap() as u32, stack.pop().unwrap() as u32);
                        stack.push(i64::from(a <= b));
                    }
                    0x4F => {
                        let (b, a) = (stack.pop().unwrap() as u32, stack.pop().unwrap() as u32);
                        stack.push(i64::from(a >= b));
                    }
                    0x51 => {
                        let (b, a) = (stack.pop().unwrap(), stack.pop().unwrap());
                        stack.push(i64::from(a == b));
                    }
                    0x52 => {
                        let (b, a) = (stack.pop().unwrap(), stack.pop().unwrap());
                        stack.push(i64::from(a != b));
                    }
                    0x53 => {
                        let (b, a) = (stack.pop().unwrap(), stack.pop().unwrap());
                        stack.push(i64::from(a < b));
                    }
                    0x54 => {
                        let (b, a) = (stack.pop().unwrap() as u64, stack.pop().unwrap() as u64);
                        stack.push(i64::from(a < b));
                    }
                    0x6A => {
                        let (b, a) = (stack.pop().unwrap() as i32, stack.pop().unwrap() as i32);
                        stack.push(i64::from(a.wrapping_add(b)));
                    }
                    0x6B => {
                        let (b, a) = (stack.pop().unwrap() as i32, stack.pop().unwrap() as i32);
                        stack.push(i64::from(a.wrapping_sub(b)));
                    }
                    0x6C => {
                        let (b, a) = (stack.pop().unwrap() as i32, stack.pop().unwrap() as i32);
                        stack.push(i64::from(a.wrapping_mul(b)));
                    }
                    0x71 => {
                        let (b, a) = (stack.pop().unwrap() as i32, stack.pop().unwrap() as i32);
                        stack.push(i64::from(a & b));
                    }
                    0x72 => {
                        let (b, a) = (stack.pop().unwrap() as i32, stack.pop().unwrap() as i32);
                        stack.push(i64::from(a | b));
                    }
                    0x74 => {
                        let (b, a) = (stack.pop().unwrap() as u32, stack.pop().unwrap() as u32);
                        stack.push(i64::from(a.wrapping_shl(b) as i32));
                    }
                    0x76 => {
                        let (b, a) = (stack.pop().unwrap() as u32, stack.pop().unwrap() as u32);
                        stack.push(i64::from(a.wrapping_shr(b) as i32));
                    }
                    0x7C => {
                        let (b, a) = (stack.pop().unwrap(), stack.pop().unwrap());
                        stack.push(a.wrapping_add(b));
                    }
                    0x7D => {
                        let (b, a) = (stack.pop().unwrap(), stack.pop().unwrap());
                        stack.push(a.wrapping_sub(b));
                    }
                    0x80 => {
                        let (b, a) = (stack.pop().unwrap() as u64, stack.pop().unwrap() as u64);
                        stack.push((a / b) as i64);
                    }
                    0x82 => {
                        let (b, a) = (stack.pop().unwrap() as u64, stack.pop().unwrap() as u64);
                        stack.push((a % b) as i64);
                    }
                    0x84 => {
                        let (b, a) = (stack.pop().unwrap(), stack.pop().unwrap());
                        stack.push(a | b);
                    }
                    0x86 => {
                        let (b, a) = (stack.pop().unwrap() as u32, stack.pop().unwrap() as u64);
                        stack.push(a.wrapping_shl(b) as i64);
                    }
                    0x88 => {
                        let (b, a) = (stack.pop().unwrap() as u32, stack.pop().unwrap() as u64);
                        stack.push(a.wrapping_shr(b) as i64);
                    }
                    0xA7 => {
                        let a = stack.pop().unwrap() as i32;
                        stack.push(i64::from(a));
                    }
                    0xAD => {
                        let a = stack.pop().unwrap() as u32;
                        stack.push(i64::from(a));
                    }
                    other => panic!("unhandled opcode 0x{other:02X} at pc={op_pc}"),
                }
            }
            stack.pop().unwrap_or(0)
        }
    }

    #[test]
    fn emits_valid_fullstack_dom_wasm_with_memory_imports_and_fstrings() {
        let src = r##"
pub fn mount() -> i64 {
    let _ = dom_state_set(0, 1)
    let _ = dom_set_text("#count", f"Clicks: {dom_state_get(0)}")
    let _ = dom_on("#inc", "click", "on_inc")
    return 0
}
pub fn on_inc() -> i64 {
    let next = dom_state_get(0) + 1
    let _ = dom_state_set(0, next)
    let _ = dom_set_text("#count", f"Clicks: {next}")
    return next
}
"##;
        let mut sm = SourceMap::new();
        let fid = sm.add_file("frontend.tek", src.to_string());
        let mut diags = DiagBag::new();
        let ast = parse(fid, src, &mut diags);
        assert!(!diags.has_errors());
        let hir = lower("frontend", &ast, &mut diags);
        let (env, rep) = check_module(&hir, &CapabilityPolicy::default(), &mut diags);
        assert!(!diags.has_errors());
        let mir = lower_to_mir(&hir, &env, &rep);
        let wasm = emit_wasm_module(&mir).expect("emit dom wasm");
        let secs = parse_wasm_sections(&wasm);
        assert_eq!(
            secs.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            vec![1, 2, 3, 5, 6, 7, 10, 11]
        );
        assert!(
            wasm.len() < 4096,
            "full reactive DOM WASM should be tiny (<4 KiB), got {} bytes",
            wasm.len()
        );

        // Execute the emitted `.wasm` bytecode live in our spec interpreter!
        let mut vm = MiniWasmVm::load(&wasm);
        assert_eq!(vm.call_export("mount", &[]), 0);
        assert_eq!(
            vm.dom_text.get("#count").map(String::as_str),
            Some("Clicks: 1")
        );
        assert_eq!(
            vm.dom_events,
            vec![(
                "#inc".to_string(),
                "click".to_string(),
                "on_inc".to_string()
            )]
        );
        assert_eq!(vm.call_export("on_inc", &[]), 2);
        assert_eq!(
            vm.dom_text.get("#count").map(String::as_str),
            Some("Clicks: 2")
        );
        assert_eq!(vm.call_export("on_inc", &[]), 3);
        assert_eq!(
            vm.dom_text.get("#count").map(String::as_str),
            Some("Clicks: 3")
        );
    }

    #[test]
    fn arena_reset_preserves_persistent_slots_and_escapes_xss_in_wasm() {
        let src = r##"
pub fn save_xss() -> i64 {
    let raw = f"<img src=x onerror=\"alert('pwn')\" &>"
    let esc = dom_escape_html(raw)
    let _ = dom_str_set(0, esc)
    let _ = dom_set_text("#out", dom_str_get(0))
    return str_len(esc)
}
pub fn render_saved(n: i64) -> i64 {
    let saved = dom_str_get(0)
    let _ = dom_set_text("#out", f"#{n}:{saved}")
    return str_len(saved)
}
pub fn encode_q() -> i64 {
    let enc = dom_url_encode("a&b=c + 100%~_")
    let _ = dom_set_text("#q", enc)
    return str_len(enc)
}
"##;
        let mut sm = SourceMap::new();
        let fid = sm.add_file("xss.tek", src.to_string());
        let mut diags = DiagBag::new();
        let ast = parse(fid, src, &mut diags);
        assert!(!diags.has_errors());
        let hir = lower("xss", &ast, &mut diags);
        let (env, rep) = check_module(&hir, &CapabilityPolicy::default(), &mut diags);
        assert!(!diags.has_errors());
        let mir = lower_to_mir(&hir, &env, &rep);
        let wasm = emit_wasm_module(&mir).expect("emit hardened wasm");
        let mut vm = MiniWasmVm::load(&wasm);

        let base_mark = vm.call_export("__tk_arena_mark", &[]);
        assert!(base_mark as u32 >= STATIC_DATA_BASE);

        // Save escaped XSS payload into persistent slot 0, then reset transient arena!
        let m0 = vm.call_export("__tk_arena_mark", &[]);
        let _ = vm.call_export("save_xss", &[]);
        assert!(
            vm.call_export("__tk_arena_mark", &[]) > m0,
            "transient allocations must advance heap"
        );
        let _ = vm.call_export("__tk_arena_reset", &[m0]);
        assert_eq!(
            vm.call_export("__tk_arena_mark", &[]),
            base_mark,
            "arena reset must restore exact heap watermark (zero leak)"
        );

        let expected = "&lt;img src=x onerror=&quot;alert(&#39;pwn&#39;)&quot; &amp;&gt;";
        assert_eq!(vm.dom_text.get("#out").map(String::as_str), Some(expected));

        // Run 100 event cycles with arena mark/reset — persistent slot 0 MUST stay uncorrupted
        // AND heap watermark MUST stay flat at `base_mark`!
        for i in 1..=100 {
            let m = vm.call_export("__tk_arena_mark", &[]);
            let _ = vm.call_export("render_saved", &[i]);
            let _ = vm.call_export("__tk_arena_reset", &[m]);
            assert_eq!(vm.call_export("__tk_arena_mark", &[]), base_mark);
            assert_eq!(
                vm.dom_text.get("#out").map(String::as_str),
                Some(format!("#{i}:{expected}").as_str())
            );
        }

        // Bogus reset below heap_base must be ignored (cannot corrupt static/persistent regions!)
        let _ = vm.call_export("__tk_arena_reset", &[16]);
        assert_eq!(vm.call_export("__tk_arena_mark", &[]), base_mark);

        // RFC 3986 percent-encoding prevents form-body parameter injection (`&`, `=`, `+`, `%`)
        let _ = vm.call_export("encode_q", &[]);
        assert_eq!(
            vm.dom_text.get("#q").map(String::as_str),
            Some("a%26b%3Dc%20%2B%20100%25~_")
        );
    }
}
