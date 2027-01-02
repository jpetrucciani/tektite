//! Cranelift fast backend: JIT execution, multi-target native AOT object emission
//! (x86_64/aarch64 ELF, aarch64 Mach-O, x86_64 COFF/PE), parallel function compilation,
//! and BLAKE3 shebang script binary caching.

pub mod c_release;
mod jit_slab;
pub mod linker;
mod lower;
pub mod macho_sign;
pub mod pure_linker;
mod pure_rt;
pub mod wasm_emit;

pub use linker::*;
use lower::*;

use cranelift_codegen::ir::types;
use cranelift_codegen::isa::OwnedTargetIsa;
use cranelift_codegen::settings::{self, Configurable};
use cranelift_frontend::FunctionBuilderContext;
use jit_slab::{FinalizedJit, JitFuncId, JitModule};
use std::collections::BTreeMap;
use tektite_mir::{MirInst, MirModule, MirType};
use thiserror::Error;

pub const COMPILER_CACHE_VERSION: &str = "tektite-0.1.3-opt";

#[derive(Debug, Error)]
pub enum CodegenError {
    #[error("Cranelift ISA error: {0}")]
    Isa(String),
    #[error("Cranelift module error: {0}")]
    Module(String),
    #[error("Object emission error: {0}")]
    Object(String),
    #[error("Linker error: {0}")]
    Linker(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Function `{0}` not found in compiled module")]
    FunctionNotFound(String),
}

/// Compiled in-memory JIT module for sub-500ms `tektite run` / `tektite test` / `tektite bench`.
pub struct ClifJit {
    jit: FinalizedJit,
    /// Keep string literal / embedded byte backing buffers alive for the lifetime of the JIT module.
    _buffers: Vec<Box<[u8]>>,
    /// Track CFI callbacks registered by this JIT instance so `Drop` unregisters them cleanly.
    registered_callbacks: Vec<(usize, i64)>,
}

impl Drop for ClifJit {
    fn drop(&mut self) {
        for &(ptr, sig_tag) in &self.registered_callbacks {
            tektite_runtime::stdlib_abi::unregister_callback(ptr, sig_tag);
        }
    }
}

/// Build the Cranelift ISA flags shared by host JIT compilation and cross-arch relocation audits.
pub(crate) extern "C" fn tk_clif_jit_last_error(ctx: i64) -> i64 {
    let msg = tektite_jit_rt::jit_last_error_string(ctx);
    // SAFETY: `msg` bytes are valid for `msg.len()`.
    unsafe { tektite_runtime::stdlib_abi::tk_rt_str_intern(msg.as_ptr(), msg.len()) }
}

fn jit_isa_flags(opt_speed: bool) -> Result<settings::Flags, CodegenError> {
    let mut flag_builder = settings::builder();
    flag_builder
        .set("opt_level", if opt_speed { "speed" } else { "none" })
        .map_err(|e| CodegenError::Isa(e.to_string()))?;
    flag_builder
        .set("use_colocated_libcalls", "false")
        .map_err(|e| CodegenError::Isa(e.to_string()))?;
    // Keep `is_pic = false` alongside `colocated = false` on all `ExtFuncData` entries so
    // Cranelift lowers every call on AArch64 and x86_64 to full 64-bit `Reloc::Abs8` loads
    // instead of ±128 MiB `Arm64Call` (`BL`) or ±4 GiB `ADRP` GOT relocations.
    flag_builder
        .set("is_pic", "false")
        .map_err(|e| CodegenError::Isa(e.to_string()))?;
    Ok(settings::Flags::new(flag_builder))
}

struct CompiledJitUnit {
    module: JitModule,
    funcs: BTreeMap<String, JitFuncId>,
    buffers: Vec<Box<[u8]>>,
}

impl ClifJit {
    /// Compile all functions in a [`MirModule`] to native host machine code via Cranelift JIT.
    pub fn compile(mir: &MirModule, opt_speed: bool) -> Result<Self, CodegenError> {
        let flags = jit_isa_flags(opt_speed)?;
        let isa_builder =
            cranelift_native::builder().map_err(|e| CodegenError::Isa(e.to_string()))?;
        let isa = isa_builder
            .finish(flags)
            .map_err(|e| CodegenError::Isa(e.to_string()))?;

        let CompiledJitUnit {
            module,
            funcs,
            buffers,
        } = Self::compile_with_isa(mir, isa)?;
        let jit = module.finalize()?;

        // Register all compiler-emitted `FnAddr` targets in the runtime CFI callback registry
        // with their exact verified signature tag before any user code runs.
        let mut registered_callbacks = Vec::new();
        for f in &mir.functions {
            for bb in &f.blocks {
                for inst in &bb.insts {
                    if let MirInst::FnAddr(_, target) = inst
                        && let Some(&fid) = funcs.get(target)
                        && let Some(tf) = mir.find_fn(target)
                    {
                        let all_i64 = tf.params.iter().all(|p| p.ty == MirType::I64);
                        let sig_tag = if all_i64 && tf.ret_ty == MirType::I64 {
                            match tf.params.len() {
                                0 => tektite_runtime::stdlib_abi::CB_SIG_VOID_I64,
                                1 => tektite_runtime::stdlib_abi::CB_SIG_I64_I64,
                                2 => tektite_runtime::stdlib_abi::CB_SIG_I64_I64_I64,
                                3 => tektite_runtime::stdlib_abi::CB_SIG_I64_3,
                                4 => tektite_runtime::stdlib_abi::CB_SIG_I64_4,
                                _ => 0,
                            }
                        } else {
                            0
                        };
                        if sig_tag > 0
                            && let Some(fn_ptr) = jit.get_fn_ptr_by_id(fid)
                        {
                            let ptr = fn_ptr as usize;
                            tektite_runtime::stdlib_abi::register_callback(ptr, sig_tag);
                            registered_callbacks.push((ptr, sig_tag));
                        }
                    }
                }
            }
        }

        Ok(Self {
            jit,
            _buffers: buffers,
            registered_callbacks,
        })
    }

    fn compile_with_isa(
        mir: &MirModule,
        isa: OwnedTargetIsa,
    ) -> Result<CompiledJitUnit, CodegenError> {
        let mut jit_builder = JitModule::new(isa);
        jit_builder.symbol(
            "tk_rt_print_i64",
            tektite_runtime::tk_rt_print_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_print_f64",
            tektite_runtime::tk_rt_print_f64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_print_str",
            tektite_runtime::tk_rt_print_str as *const u8,
        );
        jit_builder.symbol("tk_rt_assert", tektite_runtime::tk_rt_assert as *const u8);
        jit_builder.symbol(
            "tk_rt_assert_eq_i64",
            tektite_runtime::tk_rt_assert_eq_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_slice_eq_u8",
            tektite_runtime::tk_rt_slice_eq_u8 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_clock_now_ns",
            tektite_runtime::tk_rt_clock_now_ns as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_clock_sleep_ns",
            tektite_runtime::tk_rt_clock_sleep_ns as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_rand_next_u64",
            tektite_runtime::tk_rt_rand_next_u64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_trace_begin",
            tektite_runtime::tk_rt_trace_begin as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_trace_end",
            tektite_runtime::tk_rt_trace_end as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_parquet_vwap",
            tektite_runtime::tk_rt_parquet_vwap as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_blake3_i64",
            tektite_runtime::stdlib_abi::tk_rt_blake3_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sha256_i64",
            tektite_runtime::stdlib_abi::tk_rt_sha256_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_csprng_i64",
            tektite_runtime::stdlib_abi::tk_rt_csprng_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_par_sum",
            tektite_runtime::stdlib_abi::tk_rt_par_sum as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_vec_search_count",
            tektite_runtime::stdlib_abi::tk_rt_vec_search_count as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sqlite_seed_count",
            tektite_runtime::stdlib_abi::tk_rt_sqlite_seed_count as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ns_new",
            tektite_runtime::stdlib_abi::tk_rt_ns_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ns_put_i64",
            tektite_runtime::stdlib_abi::tk_rt_ns_put_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ns_get_i64",
            tektite_runtime::stdlib_abi::tk_rt_ns_get_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_vec_new",
            tektite_runtime::stdlib_abi::tk_rt_vec_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_vec_push",
            tektite_runtime::stdlib_abi::tk_rt_vec_push as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_vec_get",
            tektite_runtime::stdlib_abi::tk_rt_vec_get as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_vec_set",
            tektite_runtime::stdlib_abi::tk_rt_vec_set as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_vec_len",
            tektite_runtime::stdlib_abi::tk_rt_vec_len as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_vec_sum",
            tektite_runtime::stdlib_abi::tk_rt_vec_sum as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_vec_sum_f64_bits",
            tektite_runtime::stdlib_abi::tk_rt_vec_sum_f64_bits as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_vec_sort",
            tektite_runtime::stdlib_abi::tk_rt_vec_sort as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_vec_sort_f64",
            tektite_runtime::stdlib_abi::tk_rt_vec_sort_f64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_vec_free",
            tektite_runtime::stdlib_abi::tk_rt_vec_free as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_vec_with_capacity",
            tektite_runtime::stdlib_abi::tk_rt_vec_with_capacity as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_map_new",
            tektite_runtime::stdlib_abi::tk_rt_map_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_map_with_capacity",
            tektite_runtime::stdlib_abi::tk_rt_map_with_capacity as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_crc32",
            tektite_runtime::stdlib_abi::tk_rt_buf_crc32 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_crc32_range",
            tektite_runtime::stdlib_abi::tk_rt_buf_crc32_range as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_slice_find_byte",
            tektite_runtime::stdlib_abi::tk_rt_slice_find_byte as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_find_any3",
            tektite_runtime::stdlib_abi::tk_rt_buf_find_any3 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_slice_find_any3",
            tektite_runtime::stdlib_abi::tk_rt_slice_find_any3 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_slice_parse_i64",
            tektite_runtime::stdlib_abi::tk_rt_slice_parse_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_slice_crc32",
            tektite_runtime::stdlib_abi::tk_rt_slice_crc32 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_slice_eq_str",
            tektite_runtime::stdlib_abi::tk_rt_slice_eq_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_slice_starts_with_str",
            tektite_runtime::stdlib_abi::tk_rt_slice_starts_with_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_slice_to_str",
            tektite_runtime::stdlib_abi::tk_rt_slice_to_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_map_set",
            tektite_runtime::stdlib_abi::tk_rt_map_set as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_map_get",
            tektite_runtime::stdlib_abi::tk_rt_map_get as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_map_has",
            tektite_runtime::stdlib_abi::tk_rt_map_has as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_map_del",
            tektite_runtime::stdlib_abi::tk_rt_map_del as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_map_len",
            tektite_runtime::stdlib_abi::tk_rt_map_len as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_map_free",
            tektite_runtime::stdlib_abi::tk_rt_map_free as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_from_i64",
            tektite_runtime::stdlib_abi::tk_rt_str_from_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_from_f64_bits",
            tektite_runtime::stdlib_abi::tk_rt_str_from_f64_bits as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_len",
            tektite_runtime::stdlib_abi::tk_rt_str_len as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_ptr",
            tektite_runtime::stdlib_abi::tk_rt_str_ptr as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_concat",
            tektite_runtime::stdlib_abi::tk_rt_str_concat as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_eq",
            tektite_runtime::stdlib_abi::tk_rt_str_eq as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_blake3_i64",
            tektite_runtime::stdlib_abi::tk_rt_str_blake3_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_hash_i64",
            tektite_runtime::stdlib_abi::tk_rt_str_hash_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_fmt_spec",
            tektite_runtime::stdlib_abi::tk_rt_str_fmt_spec as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_free",
            tektite_runtime::stdlib_abi::tk_rt_str_free as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_pipe_new",
            tektite_runtime::stdlib_abi::tk_rt_pipe_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_pipe_write_i64",
            tektite_runtime::stdlib_abi::tk_rt_pipe_write_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_pipe_read_i64",
            tektite_runtime::stdlib_abi::tk_rt_pipe_read_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_rfork_attenuate",
            tektite_runtime::stdlib_abi::tk_rt_rfork_attenuate as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_intern",
            tektite_runtime::stdlib_abi::tk_rt_str_intern as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_print",
            tektite_runtime::stdlib_abi::tk_rt_str_print as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_contains",
            tektite_runtime::stdlib_abi::tk_rt_str_contains as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_cmp",
            tektite_runtime::stdlib_abi::tk_rt_str_cmp as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_count",
            tektite_runtime::stdlib_abi::tk_rt_str_count as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_slice",
            tektite_runtime::stdlib_abi::tk_rt_str_slice as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_write_str",
            tektite_runtime::stdlib_abi::tk_rt_fs_write_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_append_str",
            tektite_runtime::stdlib_abi::tk_rt_fs_append_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_read_str",
            tektite_runtime::stdlib_abi::tk_rt_fs_read_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_exists_str",
            tektite_runtime::stdlib_abi::tk_rt_fs_exists_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sqlite_open_str",
            tektite_runtime::stdlib_abi::tk_rt_sqlite_open_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sqlite_exec_str",
            tektite_runtime::stdlib_abi::tk_rt_sqlite_exec_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sqlite_query_i64_str",
            tektite_runtime::stdlib_abi::tk_rt_sqlite_query_i64_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sqlite_close",
            tektite_runtime::stdlib_abi::tk_rt_sqlite_close as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ns_write_str",
            tektite_runtime::stdlib_abi::tk_rt_ns_write_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ns_read_str",
            tektite_runtime::stdlib_abi::tk_rt_ns_read_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_json_get_str",
            tektite_runtime::stdlib_abi::tk_rt_json_get_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_json_get_raw",
            tektite_runtime::stdlib_abi::tk_rt_json_get_raw as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_json_arr_len",
            tektite_runtime::stdlib_abi::tk_rt_json_arr_len as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_json_arr_get",
            tektite_runtime::stdlib_abi::tk_rt_json_arr_get as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_json_get_i64",
            tektite_runtime::stdlib_abi::tk_rt_json_get_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_json_get_i64_or",
            tektite_runtime::stdlib_abi::tk_rt_json_get_i64_or as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_json_get_f64_bits",
            tektite_runtime::stdlib_abi::tk_rt_json_get_f64_bits as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_json_has",
            tektite_runtime::stdlib_abi::tk_rt_json_has as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_parquet_writer_new",
            tektite_runtime::stdlib_abi::tk_rt_parquet_writer_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_parquet_writer_push_i64",
            tektite_runtime::stdlib_abi::tk_rt_parquet_writer_push_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_parquet_writer_push_f64_bits",
            tektite_runtime::stdlib_abi::tk_rt_parquet_writer_push_f64_bits as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_parquet_writer_push_str",
            tektite_runtime::stdlib_abi::tk_rt_parquet_writer_push_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_parquet_writer_flush",
            tektite_runtime::stdlib_abi::tk_rt_parquet_writer_flush as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_parquet_writer_close",
            tektite_runtime::stdlib_abi::tk_rt_parquet_writer_close as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_parquet_writer_push_bool",
            tektite_runtime::stdlib_abi::tk_rt_parquet_writer_push_bool as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_parquet_writer_push_null",
            tektite_runtime::stdlib_abi::tk_rt_parquet_writer_push_null as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_parquet_read_json",
            tektite_runtime::stdlib_abi::tk_rt_parquet_read_json as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_parquet_read_row_groups",
            tektite_runtime::stdlib_abi::tk_rt_parquet_read_row_groups as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_parquet_metadata_json",
            tektite_runtime::stdlib_abi::tk_rt_parquet_metadata_json as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_df_read_parquet",
            tektite_runtime::stdlib_abi::tk_rt_df_read_parquet as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_df_read_parquet_bytes",
            tektite_runtime::stdlib_abi::tk_rt_df_read_parquet_bytes as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_df_read_parquet_row_groups",
            tektite_runtime::stdlib_abi::tk_rt_df_read_parquet_row_groups as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_df_read_csv",
            tektite_runtime::stdlib_abi::tk_rt_df_read_csv as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_df_read_jsonl",
            tektite_runtime::stdlib_abi::tk_rt_df_read_jsonl as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_df_free",
            tektite_runtime::stdlib_abi::tk_rt_df_free as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_df_row_count",
            tektite_runtime::stdlib_abi::tk_rt_df_row_count as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_df_col_count",
            tektite_runtime::stdlib_abi::tk_rt_df_col_count as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_df_schema_json",
            tektite_runtime::stdlib_abi::tk_rt_df_schema_json as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_df_filter_cmp",
            tektite_runtime::stdlib_abi::tk_rt_df_filter_cmp as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_df_hash_join",
            tektite_runtime::stdlib_abi::tk_rt_df_hash_join as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_df_group_agg",
            tektite_runtime::stdlib_abi::tk_rt_df_group_agg as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_df_sort",
            tektite_runtime::stdlib_abi::tk_rt_df_sort as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_df_slice",
            tektite_runtime::stdlib_abi::tk_rt_df_slice as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_df_col_stats",
            tektite_runtime::stdlib_abi::tk_rt_df_col_stats as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_df_to_arrow_ipc_buf",
            tektite_runtime::stdlib_abi::tk_rt_df_to_arrow_ipc_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_df_col_is_null",
            tektite_runtime::stdlib_abi::tk_rt_df_col_is_null as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_df_col_i64",
            tektite_runtime::stdlib_abi::tk_rt_df_col_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_df_col_f64_bits",
            tektite_runtime::stdlib_abi::tk_rt_df_col_f64_bits as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_df_col_str",
            tektite_runtime::stdlib_abi::tk_rt_df_col_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_df_new_empty",
            tektite_runtime::stdlib_abi::tk_rt_df_new_empty as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_df_add_col_i64_arr",
            tektite_runtime::stdlib_abi::tk_rt_df_add_col_i64_arr as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_df_add_col_f64_arr",
            tektite_runtime::stdlib_abi::tk_rt_df_add_col_f64_arr as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_df_add_col_str_svec",
            tektite_runtime::stdlib_abi::tk_rt_df_add_col_str_svec as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_df_col_idx",
            tektite_runtime::stdlib_abi::tk_rt_df_col_idx as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_df_col_to_arr_i64",
            tektite_runtime::stdlib_abi::tk_rt_df_col_to_arr_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_df_col_to_arr_f64",
            tektite_runtime::stdlib_abi::tk_rt_df_col_to_arr_f64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_ws_set_timeout",
            tektite_runtime::stdlib_abi::tk_rt_web_ws_set_timeout as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_lz4_compress_buf",
            tektite_runtime::stdlib_abi::tk_rt_lz4_compress_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_lz4_decompress_buf",
            tektite_runtime::stdlib_abi::tk_rt_lz4_decompress_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_from_bytes",
            tektite_runtime::stdlib_abi::tk_rt_buf_from_bytes as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_bytes_from_buf",
            tektite_runtime::stdlib_abi::tk_rt_bytes_from_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_open_url",
            tektite_runtime::stdlib_abi::tk_rt_sys_open_url as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dl_open",
            tektite_runtime::stdlib_abi::tk_rt_dl_open as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dl_sym",
            tektite_runtime::stdlib_abi::tk_rt_dl_sym as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dl_close",
            tektite_runtime::stdlib_abi::tk_rt_dl_close as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dl_error",
            tektite_runtime::stdlib_abi::tk_rt_dl_error as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_ws_send_bin",
            tektite_runtime::stdlib_abi::tk_rt_web_ws_send_bin as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_ws_recv_buf",
            tektite_runtime::stdlib_abi::tk_rt_web_ws_recv_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_base64_encode_buf",
            tektite_runtime::stdlib_abi::tk_rt_base64_encode_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_base64_decode_to_buf",
            tektite_runtime::stdlib_abi::tk_rt_base64_decode_to_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_json_kv_i64",
            tektite_runtime::stdlib_abi::tk_rt_json_kv_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_http_get_status",
            tektite_runtime::stdlib_abi::tk_rt_http_get_status as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_http_get_body",
            tektite_runtime::stdlib_abi::tk_rt_http_get_body as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_arg_count",
            tektite_runtime::stdlib_abi::tk_rt_cli_arg_count as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_arg",
            tektite_runtime::stdlib_abi::tk_rt_cli_arg as *const u8,
        );
        // Rich testing assertions & E2E harness intrinsics
        jit_builder.symbol(
            "tk_rt_assert_ne_i64",
            tektite_runtime::test_harness::tk_rt_assert_ne_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_assert_gt_i64",
            tektite_runtime::test_harness::tk_rt_assert_gt_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_assert_lt_i64",
            tektite_runtime::test_harness::tk_rt_assert_lt_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_assert_str_eq",
            tektite_runtime::test_harness::tk_rt_assert_str_eq as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_assert_contains",
            tektite_runtime::test_harness::tk_rt_assert_contains as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_assert_snapshot",
            tektite_runtime::test_harness::tk_rt_assert_snapshot as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_test_seed",
            tektite_runtime::test_harness::tk_rt_test_seed as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_test_tempdir",
            tektite_runtime::test_harness::tk_rt_test_tempdir as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_test_path_join",
            tektite_runtime::test_harness::tk_rt_test_path_join as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_test_run_cmd",
            tektite_runtime::test_harness::tk_rt_test_run_cmd as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_test_run_tek",
            tektite_runtime::test_harness::tk_rt_test_run_tek as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_test_build_and_exec",
            tektite_runtime::test_harness::tk_rt_test_build_and_exec as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_test_proc_exit",
            tektite_runtime::test_harness::tk_rt_test_proc_exit as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_test_proc_stdout",
            tektite_runtime::test_harness::tk_rt_test_proc_stdout as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_test_proc_stderr",
            tektite_runtime::test_harness::tk_rt_test_proc_stderr as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_test_http_start",
            tektite_runtime::test_harness::tk_rt_test_http_start as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_test_http_url",
            tektite_runtime::test_harness::tk_rt_test_http_url as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_test_http_post_status",
            tektite_runtime::test_harness::tk_rt_test_http_post_status as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_test_http_post_body",
            tektite_runtime::test_harness::tk_rt_test_http_post_body as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_test_mock_http",
            tektite_runtime::test_harness::tk_rt_test_mock_http as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_test_mock_fs",
            tektite_runtime::test_harness::tk_rt_test_mock_fs as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_test_mock_reset",
            tektite_runtime::test_harness::tk_rt_test_mock_reset as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_test_fuzz_i64",
            tektite_runtime::test_harness::tk_rt_test_fuzz_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cov_hit",
            tektite_runtime::test_harness::tk_rt_cov_hit as *const u8,
        );
        // Composite values (tagged enums, heap structs, owned Bytes, call frames)
        jit_builder.symbol(
            "tk_rt_frame_push",
            tektite_runtime::composite::tk_rt_frame_push as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_frame_pop",
            tektite_runtime::composite::tk_rt_frame_pop as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_enum_make",
            tektite_runtime::composite::tk_rt_enum_make as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_enum_tag",
            tektite_runtime::composite::tk_rt_enum_tag as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_enum_field",
            tektite_runtime::composite::tk_rt_enum_field as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_obj_new",
            tektite_runtime::composite::tk_rt_obj_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_obj_get",
            tektite_runtime::composite::tk_rt_obj_get as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_obj_set",
            tektite_runtime::composite::tk_rt_obj_set as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_bytes_new",
            tektite_runtime::composite::tk_rt_bytes_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_bytes_from_str",
            tektite_runtime::composite::tk_rt_bytes_from_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_bytes_to_str",
            tektite_runtime::composite::tk_rt_bytes_to_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_bytes_len",
            tektite_runtime::composite::tk_rt_bytes_len as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_bytes_push_u8",
            tektite_runtime::composite::tk_rt_bytes_push_u8 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_bytes_push_u16_le",
            tektite_runtime::composite::tk_rt_bytes_push_u16_le as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_bytes_push_u16_be",
            tektite_runtime::composite::tk_rt_bytes_push_u16_be as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_bytes_push_u32_le",
            tektite_runtime::composite::tk_rt_bytes_push_u32_le as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_bytes_push_u32_be",
            tektite_runtime::composite::tk_rt_bytes_push_u32_be as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_bytes_push_u64_le",
            tektite_runtime::composite::tk_rt_bytes_push_u64_le as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_bytes_push_bytes",
            tektite_runtime::composite::tk_rt_bytes_push_bytes as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_bytes_get_u8",
            tektite_runtime::composite::tk_rt_bytes_get_u8 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_bytes_set_u8",
            tektite_runtime::composite::tk_rt_bytes_set_u8 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_bytes_read_u16_le",
            tektite_runtime::composite::tk_rt_bytes_read_u16_le as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_bytes_read_u16_be",
            tektite_runtime::composite::tk_rt_bytes_read_u16_be as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_bytes_read_u32_le",
            tektite_runtime::composite::tk_rt_bytes_read_u32_le as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_bytes_read_u32_be",
            tektite_runtime::composite::tk_rt_bytes_read_u32_be as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_bytes_read_u64_le",
            tektite_runtime::composite::tk_rt_bytes_read_u64_le as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_bytes_slice",
            tektite_runtime::composite::tk_rt_bytes_slice as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_bytes_eq",
            tektite_runtime::composite::tk_rt_bytes_eq as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_bytes_free",
            tektite_runtime::composite::tk_rt_bytes_free as *const u8,
        );
        // SysRaw audited OS primitives
        jit_builder.symbol(
            "tk_rt_sys_getpid",
            tektite_runtime::sys_raw::tk_rt_sys_getpid as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_getuid",
            tektite_runtime::sys_raw::tk_rt_sys_getuid as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_resolve_beneath",
            tektite_runtime::sys_raw::tk_rt_sys_resolve_beneath as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_userns_available",
            tektite_runtime::sys_raw::tk_rt_sys_userns_available as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_tun_available",
            tektite_runtime::sys_raw::tk_rt_sys_tun_available as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_mount_9p_cmd",
            tektite_runtime::sys_raw::tk_rt_sys_mount_9p_cmd as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_pty_exec",
            tektite_runtime::sys_raw::tk_rt_sys_pty_exec as *const u8,
        );
        // Channels & back9-mux
        jit_builder.symbol(
            "tk_rt_chan_new",
            tektite_runtime::mux::tk_rt_chan_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_chan_send",
            tektite_runtime::mux::tk_rt_chan_send as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_chan_try_send",
            tektite_runtime::mux::tk_rt_chan_try_send as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_chan_recv",
            tektite_runtime::mux::tk_rt_chan_recv as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_chan_try_recv",
            tektite_runtime::mux::tk_rt_chan_try_recv as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_chan_select2",
            tektite_runtime::mux::tk_rt_chan_select2 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_chan_len",
            tektite_runtime::mux::tk_rt_chan_len as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_chan_close",
            tektite_runtime::mux::tk_rt_chan_close as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_mux_new",
            tektite_runtime::mux::tk_rt_mux_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_mux_open",
            tektite_runtime::mux::tk_rt_mux_open as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_mux_send_bytes",
            tektite_runtime::mux::tk_rt_mux_send_bytes as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_mux_recv_bytes",
            tektite_runtime::mux::tk_rt_mux_recv_bytes as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_mux_send_control",
            tektite_runtime::mux::tk_rt_mux_send_control as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_mux_poll_control",
            tektite_runtime::mux::tk_rt_mux_poll_control as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_mux_credit",
            tektite_runtime::mux::tk_rt_mux_credit as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_mux_replenish",
            tektite_runtime::mux::tk_rt_mux_replenish as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_mux_close_stream",
            tektite_runtime::mux::tk_rt_mux_close_stream as *const u8,
        );
        // 9P2000.L Linux v9fs providers
        jit_builder.symbol(
            "tk_rt_ninep_l_serve_local",
            tektite_runtime::ninep_l::tk_rt_ninep_l_serve_local as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ninep_l_serve_nix_closure",
            tektite_runtime::ninep_l::tk_rt_ninep_l_serve_nix_closure as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ninep_l_port",
            tektite_runtime::ninep_l::tk_rt_ninep_l_port as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ninep_l_read_str",
            tektite_runtime::ninep_l::tk_rt_ninep_l_read_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ninep_l_stat_size",
            tektite_runtime::ninep_l::tk_rt_ninep_l_stat_size as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ninep_l_readdir_count",
            tektite_runtime::ninep_l::tk_rt_ninep_l_readdir_count as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ninep_l_stop",
            tektite_runtime::ninep_l::tk_rt_ninep_l_stop as *const u8,
        );
        // L3 IPv4/UDP + WebSocket + K8s EphemeralContainer helpers
        jit_builder.symbol(
            "tk_rt_l3_build_udp",
            tektite_runtime::net_l3::tk_rt_l3_build_udp as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_l3_verify_ipv4",
            tektite_runtime::net_l3::tk_rt_l3_verify_ipv4 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_l3_udp_dst_port",
            tektite_runtime::net_l3::tk_rt_l3_udp_dst_port as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_l3_udp_payload_str",
            tektite_runtime::net_l3::tk_rt_l3_udp_payload_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_l3_udp_echo_roundtrip",
            tektite_runtime::net_l3::tk_rt_l3_udp_echo_roundtrip as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ws_encode_text",
            tektite_runtime::net_l3::tk_rt_ws_encode_text as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ws_decode_text",
            tektite_runtime::net_l3::tk_rt_ws_decode_text as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_k8s_ephemeral_patch",
            tektite_runtime::net_l3::tk_rt_k8s_ephemeral_patch as *const u8,
        );
        // Milestone A/B/C: RAII drop, daily-driver strings/CLI/SQLite, OS signals/pipes/mux TCP
        jit_builder.symbol(
            "tk_rt_drop_handle",
            tektite_runtime::composite::tk_rt_drop_handle as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_live_handles",
            tektite_runtime::composite::tk_rt_live_handles as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_mem_stats",
            tektite_runtime::composite::tk_rt_mem_stats as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_obj_free",
            tektite_runtime::composite::tk_rt_obj_free as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_enum_free",
            tektite_runtime::composite::tk_rt_enum_free as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_soa_new",
            tektite_runtime::composite::tk_rt_soa_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_skeymap_new",
            tektite_runtime::composite::tk_rt_skeymap_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_skeymap_with_capacity",
            tektite_runtime::composite::tk_rt_skeymap_with_capacity as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_skeymap_set",
            tektite_runtime::composite::tk_rt_skeymap_set as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_skeymap_get",
            tektite_runtime::composite::tk_rt_skeymap_get as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_skeymap_has",
            tektite_runtime::composite::tk_rt_skeymap_has as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_skeymap_del",
            tektite_runtime::composite::tk_rt_skeymap_del as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_skeymap_len",
            tektite_runtime::composite::tk_rt_skeymap_len as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_skeymap_free",
            tektite_runtime::composite::tk_rt_skeymap_free as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_soa_push1",
            tektite_runtime::composite::tk_rt_soa_push1 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_soa_push2",
            tektite_runtime::composite::tk_rt_soa_push2 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_soa_push3",
            tektite_runtime::composite::tk_rt_soa_push3 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_soa_push4",
            tektite_runtime::composite::tk_rt_soa_push4 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_soa_get",
            tektite_runtime::composite::tk_rt_soa_get as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_soa_len",
            tektite_runtime::composite::tk_rt_soa_len as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_soa_free",
            tektite_runtime::composite::tk_rt_soa_free as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_vec_pop",
            tektite_runtime::stdlib_abi::tk_rt_vec_pop as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_from_bool",
            tektite_runtime::stdlib_abi::tk_rt_str_from_bool as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_trim",
            tektite_runtime::stdlib_abi::tk_rt_str_trim as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_starts_with",
            tektite_runtime::stdlib_abi::tk_rt_str_starts_with as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_ends_with",
            tektite_runtime::stdlib_abi::tk_rt_str_ends_with as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_split_count",
            tektite_runtime::stdlib_abi::tk_rt_str_split_count as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_split_get",
            tektite_runtime::stdlib_abi::tk_rt_str_split_get as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_to_i64",
            tektite_runtime::stdlib_abi::tk_rt_str_to_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_to_f64_bits",
            tektite_runtime::stdlib_abi::tk_rt_str_to_f64_bits as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_replace",
            tektite_runtime::stdlib_abi::tk_rt_str_replace as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_eprint_str",
            tektite_runtime::stdlib_abi::tk_rt_eprint_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_env_get",
            tektite_runtime::stdlib_abi::tk_rt_env_get as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_env_has",
            tektite_runtime::stdlib_abi::tk_rt_env_has as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cwd_str",
            tektite_runtime::stdlib_abi::tk_rt_cwd_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_stdin_read_line",
            tektite_runtime::stdlib_abi::tk_rt_stdin_read_line as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_remove",
            tektite_runtime::stdlib_abi::tk_rt_fs_remove as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_mkdir_all",
            tektite_runtime::stdlib_abi::tk_rt_fs_mkdir_all as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sqlite_query_str",
            tektite_runtime::stdlib_abi::tk_rt_sqlite_query_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sqlite_query_rows_str",
            tektite_runtime::stdlib_abi::tk_rt_sqlite_query_rows_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sqlite_query_json",
            tektite_runtime::stdlib_abi::tk_rt_sqlite_query_json as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sqlite_prepare",
            tektite_runtime::stdlib_abi::tk_rt_sqlite_prepare as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sqlite_bind_i64",
            tektite_runtime::stdlib_abi::tk_rt_sqlite_bind_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sqlite_bind_f64_bits",
            tektite_runtime::stdlib_abi::tk_rt_sqlite_bind_f64_bits as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sqlite_bind_str",
            tektite_runtime::stdlib_abi::tk_rt_sqlite_bind_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sqlite_bind_buf",
            tektite_runtime::stdlib_abi::tk_rt_sqlite_bind_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sqlite_col_to_buf",
            tektite_runtime::stdlib_abi::tk_rt_sqlite_col_to_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sqlite_bind_null",
            tektite_runtime::stdlib_abi::tk_rt_sqlite_bind_null as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sqlite_step",
            tektite_runtime::stdlib_abi::tk_rt_sqlite_step as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sqlite_col_count",
            tektite_runtime::stdlib_abi::tk_rt_sqlite_col_count as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sqlite_col_type",
            tektite_runtime::stdlib_abi::tk_rt_sqlite_col_type as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sqlite_col_i64",
            tektite_runtime::stdlib_abi::tk_rt_sqlite_col_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sqlite_col_f64_bits",
            tektite_runtime::stdlib_abi::tk_rt_sqlite_col_f64_bits as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sqlite_col_str",
            tektite_runtime::stdlib_abi::tk_rt_sqlite_col_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sqlite_reset",
            tektite_runtime::stdlib_abi::tk_rt_sqlite_reset as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sqlite_finalize",
            tektite_runtime::stdlib_abi::tk_rt_sqlite_finalize as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sqlite_stmt_query_json",
            tektite_runtime::stdlib_abi::tk_rt_sqlite_stmt_query_json as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_install_signals",
            tektite_runtime::sys_raw::tk_rt_sys_install_signals as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_poll_signal",
            tektite_runtime::sys_raw::tk_rt_sys_poll_signal as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_tty_cols",
            tektite_runtime::sys_raw::tk_rt_sys_tty_cols as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_tty_rows",
            tektite_runtime::sys_raw::tk_rt_sys_tty_rows as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_poll_fd",
            tektite_runtime::sys_raw::tk_rt_sys_poll_fd as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_proc_exec_stdout",
            tektite_runtime::sys_raw::tk_rt_proc_exec_stdout as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_proc_exec_code",
            tektite_runtime::sys_raw::tk_rt_proc_exec_code as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_proc_spawn_pipe",
            tektite_runtime::sys_raw::tk_rt_proc_spawn_pipe as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_proc_write_line",
            tektite_runtime::sys_raw::tk_rt_proc_write_line as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_proc_read_line",
            tektite_runtime::sys_raw::tk_rt_proc_read_line as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_proc_wait",
            tektite_runtime::sys_raw::tk_rt_proc_wait as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_nix_closure",
            tektite_runtime::sys_raw::tk_rt_sys_nix_closure as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_write_resolv_conf",
            tektite_runtime::sys_raw::tk_rt_sys_write_resolv_conf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_mux_serve_tcp",
            tektite_runtime::mux::tk_rt_mux_serve_tcp as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_mux_tcp_port",
            tektite_runtime::mux::tk_rt_mux_tcp_port as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_mux_tcp_roundtrip",
            tektite_runtime::mux::tk_rt_mux_tcp_roundtrip as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_mux_tcp_stop",
            tektite_runtime::mux::tk_rt_mux_tcp_stop as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_mount_tier",
            tektite_runtime::sys_raw::tk_rt_sys_mount_tier as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_mount_9p_direct",
            tektite_runtime::sys_raw::tk_rt_sys_mount_9p_direct as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_materialize_closure",
            tektite_runtime::sys_raw::tk_rt_sys_materialize_closure as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_mux_serve_stdio",
            tektite_runtime::sys_raw::tk_rt_mux_serve_stdio as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_mux_stdio_roundtrip",
            tektite_runtime::sys_raw::tk_rt_mux_stdio_roundtrip as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_l3_tcp_echo_roundtrip",
            tektite_runtime::sys_raw::tk_rt_l3_tcp_echo_roundtrip as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_k8s_kubeconfig_server",
            tektite_runtime::sys_raw::tk_rt_k8s_kubeconfig_server as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_new",
            tektite_runtime::stdlib_abi::tk_rt_cli_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_subcmd",
            tektite_runtime::stdlib_abi::tk_rt_cli_subcmd as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_opt",
            tektite_runtime::stdlib_abi::tk_rt_cli_opt as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_int_opt",
            tektite_runtime::stdlib_abi::tk_rt_cli_int_opt as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_path_opt",
            tektite_runtime::stdlib_abi::tk_rt_cli_path_opt as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_flag",
            tektite_runtime::stdlib_abi::tk_rt_cli_flag as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_count_flag",
            tektite_runtime::stdlib_abi::tk_rt_cli_count_flag as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_pos",
            tektite_runtime::stdlib_abi::tk_rt_cli_pos as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_pos_multi",
            tektite_runtime::stdlib_abi::tk_rt_cli_pos_multi as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_env",
            tektite_runtime::stdlib_abi::tk_rt_cli_env as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_choices",
            tektite_runtime::stdlib_abi::tk_rt_cli_choices as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_required",
            tektite_runtime::stdlib_abi::tk_rt_cli_required as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_multi",
            tektite_runtime::stdlib_abi::tk_rt_cli_multi as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_allow_passthrough",
            tektite_runtime::stdlib_abi::tk_rt_cli_allow_passthrough as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_parse",
            tektite_runtime::stdlib_abi::tk_rt_cli_parse as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_parse_or_exit",
            tektite_runtime::stdlib_abi::tk_rt_cli_parse_or_exit as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_parse_argv",
            tektite_runtime::stdlib_abi::tk_rt_cli_parse_argv as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_handled",
            tektite_runtime::stdlib_abi::tk_rt_cli_handled as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_exit_code",
            tektite_runtime::stdlib_abi::tk_rt_cli_exit_code as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_subcommand",
            tektite_runtime::stdlib_abi::tk_rt_cli_subcommand as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_get",
            tektite_runtime::stdlib_abi::tk_rt_cli_get as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_get_int",
            tektite_runtime::stdlib_abi::tk_rt_cli_get_int as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_has",
            tektite_runtime::stdlib_abi::tk_rt_cli_has as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_count",
            tektite_runtime::stdlib_abi::tk_rt_cli_count as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_passthrough_cmd",
            tektite_runtime::stdlib_abi::tk_rt_cli_passthrough_cmd as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_passthrough_args",
            tektite_runtime::stdlib_abi::tk_rt_cli_passthrough_args as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_passthrough_count",
            tektite_runtime::stdlib_abi::tk_rt_cli_passthrough_count as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_passthrough_get",
            tektite_runtime::stdlib_abi::tk_rt_cli_passthrough_get as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_output",
            tektite_runtime::stdlib_abi::tk_rt_cli_output as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_http_listen",
            tektite_runtime::stdlib_abi::tk_rt_http_listen as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_http_port",
            tektite_runtime::stdlib_abi::tk_rt_http_port as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_http_accept",
            tektite_runtime::stdlib_abi::tk_rt_http_accept as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_http_req_method",
            tektite_runtime::stdlib_abi::tk_rt_http_req_method as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_http_req_uri",
            tektite_runtime::stdlib_abi::tk_rt_http_req_uri as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_http_req_headers_json",
            tektite_runtime::stdlib_abi::tk_rt_http_req_headers_json as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_http_req_body",
            tektite_runtime::stdlib_abi::tk_rt_http_req_body as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_http_respond",
            tektite_runtime::stdlib_abi::tk_rt_http_respond as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_http_close",
            tektite_runtime::stdlib_abi::tk_rt_http_close as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_http_fetch_body",
            tektite_runtime::stdlib_abi::tk_rt_http_fetch_body as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_http_client_request",
            tektite_runtime::stdlib_abi::tk_rt_http_client_request as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_http_client_post",
            tektite_runtime::stdlib_abi::tk_rt_http_client_post as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_http_client_fetch",
            tektite_runtime::stdlib_abi::tk_rt_http_client_fetch as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_http_resp_status",
            tektite_runtime::stdlib_abi::tk_rt_http_resp_status as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_http_resp_headers_json",
            tektite_runtime::stdlib_abi::tk_rt_http_resp_headers_json as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_http_resp_header",
            tektite_runtime::stdlib_abi::tk_rt_http_resp_header as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_http_resp_body",
            tektite_runtime::stdlib_abi::tk_rt_http_resp_body as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_http_resp_free",
            tektite_runtime::stdlib_abi::tk_rt_http_resp_free as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_http_stream_open",
            tektite_runtime::stdlib_abi::tk_rt_http_stream_open as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_http_stream_status",
            tektite_runtime::stdlib_abi::tk_rt_http_stream_status as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_http_stream_eof",
            tektite_runtime::stdlib_abi::tk_rt_http_stream_eof as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_http_stream_read_sse",
            tektite_runtime::stdlib_abi::tk_rt_http_stream_read_sse as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_http_stream_close",
            tektite_runtime::stdlib_abi::tk_rt_http_stream_close as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_route_id",
            tektite_runtime::stdlib_abi::tk_rt_web_route_id as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_match_id",
            tektite_runtime::stdlib_abi::tk_rt_web_match_id as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_router_add_id",
            tektite_runtime::stdlib_abi::tk_rt_web_router_add_id as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_router_match_buf",
            tektite_runtime::stdlib_abi::tk_rt_web_router_match_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_tektite_build_project",
            tektite_runtime::stdlib_abi::tk_rt_tektite_build_project as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_params_json",
            tektite_runtime::stdlib_abi::tk_rt_web_params_json as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_regex_compile",
            tektite_runtime::stdlib_abi::tk_rt_regex_compile as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_regex_is_match",
            tektite_runtime::stdlib_abi::tk_rt_regex_is_match as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_regex_find",
            tektite_runtime::stdlib_abi::tk_rt_regex_find as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_regex_find_bounds",
            tektite_runtime::stdlib_abi::tk_rt_regex_find_bounds as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_regex_find_bounds_buf",
            tektite_runtime::stdlib_abi::tk_rt_regex_find_bounds_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_regex_find_bounds_anchored_buf",
            tektite_runtime::stdlib_abi::tk_rt_regex_find_bounds_anchored_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_regex_find_all_bounds_buf",
            tektite_runtime::stdlib_abi::tk_rt_regex_find_all_bounds_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_regex_captures_bounds_buf",
            tektite_runtime::stdlib_abi::tk_rt_regex_captures_bounds_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_regex_captures_bounds_anchored_buf",
            tektite_runtime::stdlib_abi::tk_rt_regex_captures_bounds_anchored_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_regex_replace_all_buf",
            tektite_runtime::stdlib_abi::tk_rt_regex_replace_all_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_regex_is_match_buf",
            tektite_runtime::stdlib_abi::tk_rt_regex_is_match_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_regex_captures_json",
            tektite_runtime::stdlib_abi::tk_rt_regex_captures_json as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_regex_find_all_json",
            tektite_runtime::stdlib_abi::tk_rt_regex_find_all_json as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_regex_replace",
            tektite_runtime::stdlib_abi::tk_rt_regex_replace as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_regex_replace_all",
            tektite_runtime::stdlib_abi::tk_rt_regex_replace_all as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_regex_free",
            tektite_runtime::stdlib_abi::tk_rt_regex_free as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_closure_new",
            tektite_runtime::stdlib_abi::tk_rt_closure_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_closure_env_set",
            tektite_runtime::stdlib_abi::tk_rt_closure_env_set as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_closure_env_get",
            tektite_runtime::stdlib_abi::tk_rt_closure_env_get as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_closure_call0",
            tektite_runtime::stdlib_abi::tk_rt_closure_call0 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_closure_call1",
            tektite_runtime::stdlib_abi::tk_rt_closure_call1 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_closure_call2",
            tektite_runtime::stdlib_abi::tk_rt_closure_call2 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_closure_call3",
            tektite_runtime::stdlib_abi::tk_rt_closure_call3 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_closure_free",
            tektite_runtime::stdlib_abi::tk_rt_closure_free as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_atomic_new",
            tektite_runtime::stdlib_abi::tk_rt_atomic_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_atomic_load",
            tektite_runtime::stdlib_abi::tk_rt_atomic_load as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_atomic_store",
            tektite_runtime::stdlib_abi::tk_rt_atomic_store as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_atomic_add",
            tektite_runtime::stdlib_abi::tk_rt_atomic_add as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_atomic_cas",
            tektite_runtime::stdlib_abi::tk_rt_atomic_cas as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_atomic_free",
            tektite_runtime::stdlib_abi::tk_rt_atomic_free as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_mutex_new",
            tektite_runtime::stdlib_abi::tk_rt_mutex_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_mutex_lock",
            tektite_runtime::stdlib_abi::tk_rt_mutex_lock as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_mutex_unlock",
            tektite_runtime::stdlib_abi::tk_rt_mutex_unlock as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_mutex_free",
            tektite_runtime::stdlib_abi::tk_rt_mutex_free as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_rwlock_new",
            tektite_runtime::stdlib_abi::tk_rt_rwlock_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_rwlock_read_lock",
            tektite_runtime::stdlib_abi::tk_rt_rwlock_read_lock as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_rwlock_read_unlock",
            tektite_runtime::stdlib_abi::tk_rt_rwlock_read_unlock as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_rwlock_write_lock",
            tektite_runtime::stdlib_abi::tk_rt_rwlock_write_lock as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_rwlock_write_unlock",
            tektite_runtime::stdlib_abi::tk_rt_rwlock_write_unlock as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_rwlock_free",
            tektite_runtime::stdlib_abi::tk_rt_rwlock_free as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sync_chan_new",
            tektite_runtime::stdlib_abi::tk_rt_sync_chan_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sync_chan_send",
            tektite_runtime::stdlib_abi::tk_rt_sync_chan_send as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sync_chan_recv",
            tektite_runtime::stdlib_abi::tk_rt_sync_chan_recv as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sync_chan_try_recv",
            tektite_runtime::stdlib_abi::tk_rt_sync_chan_try_recv as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sync_chan_close",
            tektite_runtime::stdlib_abi::tk_rt_sync_chan_close as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sync_chan_free",
            tektite_runtime::stdlib_abi::tk_rt_sync_chan_free as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_thread_spawn_closure",
            tektite_runtime::stdlib_abi::tk_rt_thread_spawn_closure as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_thread_spawn_fn",
            tektite_runtime::stdlib_abi::tk_rt_thread_spawn_fn as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_thread_join",
            tektite_runtime::stdlib_abi::tk_rt_thread_join as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_time_utc_rfc3339",
            tektite_runtime::stdlib_abi::tk_rt_time_utc_rfc3339 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_time_sleep_ms",
            tektite_runtime::stdlib_abi::tk_rt_time_sleep_ms as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_json_escape",
            tektite_runtime::stdlib_abi::tk_rt_json_escape as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_data_flatten_metrics",
            tektite_runtime::stdlib_abi::tk_rt_data_flatten_metrics as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_shutdown_requested",
            tektite_runtime::stdlib_abi::tk_rt_sys_shutdown_requested as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_http_serve_fn",
            tektite_runtime::stdlib_abi::tk_rt_http_serve_fn as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_bg_interval_start",
            tektite_runtime::stdlib_abi::tk_rt_bg_interval_start as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_bg_interval_stop",
            tektite_runtime::stdlib_abi::tk_rt_bg_interval_stop as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_smap_new",
            tektite_runtime::stdlib_abi::tk_rt_smap_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_smap_named",
            tektite_runtime::stdlib_abi::tk_rt_smap_named as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_smap_set",
            tektite_runtime::stdlib_abi::tk_rt_smap_set as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_smap_set_i64",
            tektite_runtime::stdlib_abi::tk_rt_smap_set_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_smap_inc",
            tektite_runtime::stdlib_abi::tk_rt_smap_inc as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_smap_get",
            tektite_runtime::stdlib_abi::tk_rt_smap_get as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_smap_get_i64",
            tektite_runtime::stdlib_abi::tk_rt_smap_get_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_smap_has",
            tektite_runtime::stdlib_abi::tk_rt_smap_has as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_smap_del",
            tektite_runtime::stdlib_abi::tk_rt_smap_del as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_smap_len",
            tektite_runtime::stdlib_abi::tk_rt_smap_len as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_smap_key_at",
            tektite_runtime::stdlib_abi::tk_rt_smap_key_at as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_smap_val_at",
            tektite_runtime::stdlib_abi::tk_rt_smap_val_at as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_smap_val_i64_at",
            tektite_runtime::stdlib_abi::tk_rt_smap_val_i64_at as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_smap_free",
            tektite_runtime::stdlib_abi::tk_rt_smap_free as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_shared_str_new",
            tektite_runtime::stdlib_abi::tk_rt_shared_str_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_shared_str_set",
            tektite_runtime::stdlib_abi::tk_rt_shared_str_set as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_shared_str_get",
            tektite_runtime::stdlib_abi::tk_rt_shared_str_get as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cli_argv0",
            tektite_runtime::stdlib_abi::tk_rt_cli_argv0 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_on_signal",
            tektite_runtime::stdlib_abi::tk_rt_sys_on_signal as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_ignore_signal",
            tektite_runtime::stdlib_abi::tk_rt_sys_ignore_signal as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_kill",
            tektite_runtime::stdlib_abi::tk_rt_sys_kill as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_signal_name",
            tektite_runtime::stdlib_abi::tk_rt_sys_signal_name as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_svec_new",
            tektite_runtime::stdlib_abi::tk_rt_svec_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_svec_push",
            tektite_runtime::stdlib_abi::tk_rt_svec_push as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_svec_get",
            tektite_runtime::stdlib_abi::tk_rt_svec_get as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_svec_set",
            tektite_runtime::stdlib_abi::tk_rt_svec_set as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_svec_len",
            tektite_runtime::stdlib_abi::tk_rt_svec_len as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_svec_sort",
            tektite_runtime::stdlib_abi::tk_rt_svec_sort as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_svec_sort_numeric",
            tektite_runtime::stdlib_abi::tk_rt_svec_sort_numeric as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_svec_reverse",
            tektite_runtime::stdlib_abi::tk_rt_svec_reverse as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_svec_dedup",
            tektite_runtime::stdlib_abi::tk_rt_svec_dedup as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_svec_join",
            tektite_runtime::stdlib_abi::tk_rt_svec_join as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_svec_write_stdout",
            tektite_runtime::stdlib_abi::tk_rt_svec_write_stdout as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_svec_free",
            tektite_runtime::stdlib_abi::tk_rt_svec_free as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_stdout_write",
            tektite_runtime::stdlib_abi::tk_rt_stdout_write as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_stderr_write",
            tektite_runtime::stdlib_abi::tk_rt_stderr_write as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_stdout_flush",
            tektite_runtime::stdlib_abi::tk_rt_stdout_flush as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_io_isatty",
            tektite_runtime::stdlib_abi::tk_rt_io_isatty as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_io_open_read",
            tektite_runtime::stdlib_abi::tk_rt_io_open_read as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_io_open_stdin",
            tektite_runtime::stdlib_abi::tk_rt_io_open_stdin as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_io_open_write",
            tektite_runtime::stdlib_abi::tk_rt_io_open_write as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_io_read_line",
            tektite_runtime::stdlib_abi::tk_rt_io_read_line as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_io_read_lines",
            tektite_runtime::stdlib_abi::tk_rt_io_read_lines as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_io_eof",
            tektite_runtime::stdlib_abi::tk_rt_io_eof as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_io_read_chunk",
            tektite_runtime::stdlib_abi::tk_rt_io_read_chunk as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_io_write_str",
            tektite_runtime::stdlib_abi::tk_rt_io_write_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_io_write_bytes",
            tektite_runtime::stdlib_abi::tk_rt_io_write_bytes as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_io_write_stdout_bytes",
            tektite_runtime::stdlib_abi::tk_rt_io_write_stdout_bytes as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_io_copy_to_stdout",
            tektite_runtime::stdlib_abi::tk_rt_io_copy_to_stdout as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_io_wc_stream",
            tektite_runtime::stdlib_abi::tk_rt_io_wc_stream as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_io_grep_stream",
            tektite_runtime::stdlib_abi::tk_rt_io_grep_stream as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_io_close",
            tektite_runtime::stdlib_abi::tk_rt_io_close as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_readdir",
            tektite_runtime::stdlib_abi::tk_rt_fs_readdir as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_walk",
            tektite_runtime::stdlib_abi::tk_rt_fs_walk as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_stat_size",
            tektite_runtime::stdlib_abi::tk_rt_fs_stat_size as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_stat_mode",
            tektite_runtime::stdlib_abi::tk_rt_fs_stat_mode as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_stat_mtime",
            tektite_runtime::stdlib_abi::tk_rt_fs_stat_mtime as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_stat_is_dir",
            tektite_runtime::stdlib_abi::tk_rt_fs_stat_is_dir as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_stat_is_file",
            tektite_runtime::stdlib_abi::tk_rt_fs_stat_is_file as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_stat_is_symlink",
            tektite_runtime::stdlib_abi::tk_rt_fs_stat_is_symlink as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_stat_uid",
            tektite_runtime::stdlib_abi::tk_rt_fs_stat_uid as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_stat_gid",
            tektite_runtime::stdlib_abi::tk_rt_fs_stat_gid as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_stat_nlink",
            tektite_runtime::stdlib_abi::tk_rt_fs_stat_nlink as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_mode_str",
            tektite_runtime::stdlib_abi::tk_rt_fs_mode_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_mtime_str",
            tektite_runtime::stdlib_abi::tk_rt_fs_mtime_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_copy",
            tektite_runtime::stdlib_abi::tk_rt_fs_copy as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_rename",
            tektite_runtime::stdlib_abi::tk_rt_fs_rename as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_remove_dir_all",
            tektite_runtime::stdlib_abi::tk_rt_fs_remove_dir_all as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_chmod",
            tektite_runtime::stdlib_abi::tk_rt_fs_chmod as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_symlink",
            tektite_runtime::stdlib_abi::tk_rt_fs_symlink as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_readlink",
            tektite_runtime::stdlib_abi::tk_rt_fs_readlink as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_realpath",
            tektite_runtime::stdlib_abi::tk_rt_fs_realpath as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_username",
            tektite_runtime::stdlib_abi::tk_rt_sys_username as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_groupname",
            tektite_runtime::stdlib_abi::tk_rt_sys_groupname as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_env_list",
            tektite_runtime::stdlib_abi::tk_rt_env_list as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_to_lower",
            tektite_runtime::stdlib_abi::tk_rt_str_to_lower as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_to_upper",
            tektite_runtime::stdlib_abi::tk_rt_str_to_upper as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_index_of",
            tektite_runtime::stdlib_abi::tk_rt_str_index_of as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_byte_at",
            tektite_runtime::stdlib_abi::tk_rt_str_byte_at as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_pad_left",
            tektite_runtime::stdlib_abi::tk_rt_str_pad_left as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_pad_right",
            tektite_runtime::stdlib_abi::tk_rt_str_pad_right as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_path_basename",
            tektite_runtime::stdlib_abi::tk_rt_path_basename as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_path_dirname",
            tektite_runtime::stdlib_abi::tk_rt_path_dirname as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_path_ext",
            tektite_runtime::stdlib_abi::tk_rt_path_ext as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_path_join",
            tektite_runtime::stdlib_abi::tk_rt_path_join as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_glob_match",
            tektite_runtime::stdlib_abi::tk_rt_glob_match as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sha256_str",
            tektite_runtime::stdlib_abi::tk_rt_sha256_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sha256_file",
            tektite_runtime::stdlib_abi::tk_rt_sha256_file as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sha256_files",
            tektite_runtime::stdlib_abi::tk_rt_sha256_files as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sbuf_begin",
            tektite_runtime::stdlib_abi::tk_rt_sbuf_begin as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sbuf_push_str",
            tektite_runtime::stdlib_abi::tk_rt_sbuf_push_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sbuf_push_i64",
            tektite_runtime::stdlib_abi::tk_rt_sbuf_push_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sbuf_push_bool",
            tektite_runtime::stdlib_abi::tk_rt_sbuf_push_bool as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sbuf_finish",
            tektite_runtime::stdlib_abi::tk_rt_sbuf_finish as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sbuf_write_stdout",
            tektite_runtime::stdlib_abi::tk_rt_sbuf_write_stdout as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sbuf_push_html_escape",
            tektite_runtime::stdlib_abi::tk_rt_sbuf_push_html_escape as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sbuf_push_svec",
            tektite_runtime::stdlib_abi::tk_rt_sbuf_push_svec as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sbuf_push_svec_html",
            tektite_runtime::stdlib_abi::tk_rt_sbuf_push_svec_html as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_io_sponge",
            tektite_runtime::stdlib_abi::tk_rt_io_sponge as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_io_ts",
            tektite_runtime::stdlib_abi::tk_rt_io_ts as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_io_combine",
            tektite_runtime::stdlib_abi::tk_rt_io_combine as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_io_isutf8",
            tektite_runtime::stdlib_abi::tk_rt_io_isutf8 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_proc_chronic",
            tektite_runtime::stdlib_abi::tk_rt_proc_chronic as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_proc_ifne",
            tektite_runtime::stdlib_abi::tk_rt_proc_ifne as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_proc_pee",
            tektite_runtime::stdlib_abi::tk_rt_proc_pee as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_proc_mispipe",
            tektite_runtime::stdlib_abi::tk_rt_proc_mispipe as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_errno_lookup",
            tektite_runtime::stdlib_abi::tk_rt_sys_errno_lookup as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_proc_parallel",
            tektite_runtime::stdlib_abi::tk_rt_proc_parallel as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_swiss_which",
            tektite_runtime::stdlib_abi::tk_rt_swiss_which as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_swiss_kill",
            tektite_runtime::stdlib_abi::tk_rt_swiss_kill as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_swiss_xxd",
            tektite_runtime::stdlib_abi::tk_rt_swiss_xxd as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_swiss_file",
            tektite_runtime::stdlib_abi::tk_rt_swiss_file as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_swiss_ps",
            tektite_runtime::stdlib_abi::tk_rt_swiss_ps as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_swiss_base_codec",
            tektite_runtime::stdlib_abi::tk_rt_swiss_base_codec as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_swiss_dig",
            tektite_runtime::stdlib_abi::tk_rt_swiss_dig as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_swiss_tr",
            tektite_runtime::stdlib_abi::tk_rt_swiss_tr as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_swiss_tac",
            tektite_runtime::stdlib_abi::tk_rt_swiss_tac as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_swiss_xargs",
            tektite_runtime::stdlib_abi::tk_rt_swiss_xargs as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_swiss_du",
            tektite_runtime::stdlib_abi::tk_rt_swiss_du as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_swiss_sleep",
            tektite_runtime::stdlib_abi::tk_rt_swiss_sleep as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_swiss_touch",
            tektite_runtime::stdlib_abi::tk_rt_swiss_touch as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_swiss_ln",
            tektite_runtime::stdlib_abi::tk_rt_swiss_ln as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_swiss_realpath",
            tektite_runtime::stdlib_abi::tk_rt_swiss_realpath as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_swiss_dispatch",
            tektite_runtime::stdlib_abi::tk_rt_swiss_dispatch as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_swiss_applet_help",
            tektite_runtime::stdlib_abi::tk_rt_swiss_applet_help as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_swiss_install_symlinks",
            tektite_runtime::stdlib_abi::tk_rt_swiss_install_symlinks as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ushr",
            tektite_runtime::stdlib_abi::tk_rt_ushr as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_rotl32",
            tektite_runtime::stdlib_abi::tk_rt_rotl32 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_rotr32",
            tektite_runtime::stdlib_abi::tk_rt_rotr32 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ctz64",
            tektite_runtime::stdlib_abi::tk_rt_ctz64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_clz64",
            tektite_runtime::stdlib_abi::tk_rt_clz64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_register_callback",
            tektite_runtime::stdlib_abi::tk_rt_register_callback as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_rmdir",
            tektite_runtime::stdlib_abi::tk_rt_fs_rmdir as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_unix_time_ms",
            tektite_runtime::stdlib_abi::tk_rt_unix_time_ms as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_urandom_i64",
            tektite_runtime::stdlib_abi::tk_rt_urandom_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_new",
            tektite_runtime::stdlib_abi::tk_rt_buf_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_free",
            tektite_runtime::stdlib_abi::tk_rt_buf_free as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_len",
            tektite_runtime::stdlib_abi::tk_rt_buf_len as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_ptr",
            tektite_runtime::stdlib_abi::tk_rt_buf_ptr as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_from_raw_ptr",
            tektite_runtime::stdlib_abi::tk_rt_buf_from_raw_ptr as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_get",
            tektite_runtime::stdlib_abi::tk_rt_buf_get as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_set",
            tektite_runtime::stdlib_abi::tk_rt_buf_set as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_push",
            tektite_runtime::stdlib_abi::tk_rt_buf_push as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_clear",
            tektite_runtime::stdlib_abi::tk_rt_buf_clear as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_resize",
            tektite_runtime::stdlib_abi::tk_rt_buf_resize as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_fill",
            tektite_runtime::stdlib_abi::tk_rt_buf_fill as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_copy_range",
            tektite_runtime::stdlib_abi::tk_rt_buf_copy_range as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_find_byte_range",
            tektite_runtime::stdlib_abi::tk_rt_buf_find_byte_range as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_find_bytes_range",
            tektite_runtime::stdlib_abi::tk_rt_buf_find_bytes_range as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_push_f64_bits",
            tektite_runtime::stdlib_abi::tk_rt_buf_push_f64_bits as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_parse_i64_range",
            tektite_runtime::stdlib_abi::tk_rt_buf_parse_i64_range as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_parse_f64_range_bits",
            tektite_runtime::stdlib_abi::tk_rt_buf_parse_f64_range_bits as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_dot_f64_range_bits",
            tektite_runtime::stdlib_abi::tk_rt_arr_dot_f64_range_bits as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_sha256_hex_range",
            tektite_runtime::stdlib_abi::tk_rt_buf_sha256_hex_range as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_push_buf",
            tektite_runtime::stdlib_abi::tk_rt_buf_push_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_push_str",
            tektite_runtime::stdlib_abi::tk_rt_buf_push_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_push_i64",
            tektite_runtime::stdlib_abi::tk_rt_buf_push_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_push_hex_u8",
            tektite_runtime::stdlib_abi::tk_rt_buf_push_hex_u8 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_read_u32_le",
            tektite_runtime::stdlib_abi::tk_rt_buf_read_u32_le as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_read_u32_be",
            tektite_runtime::stdlib_abi::tk_rt_buf_read_u32_be as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_read_u64_le",
            tektite_runtime::stdlib_abi::tk_rt_buf_read_u64_le as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_write_u32_le",
            tektite_runtime::stdlib_abi::tk_rt_buf_write_u32_le as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_write_u32_be",
            tektite_runtime::stdlib_abi::tk_rt_buf_write_u32_be as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_write_u64_le",
            tektite_runtime::stdlib_abi::tk_rt_buf_write_u64_le as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_find_byte",
            tektite_runtime::stdlib_abi::tk_rt_buf_find_byte as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_rfind_byte",
            tektite_runtime::stdlib_abi::tk_rt_buf_rfind_byte as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_count_byte",
            tektite_runtime::stdlib_abi::tk_rt_buf_count_byte as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_hash_fnv64",
            tektite_runtime::stdlib_abi::tk_rt_buf_hash_fnv64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_hash_wyhash",
            tektite_runtime::stdlib_abi::tk_rt_buf_hash_wyhash as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_cmp",
            tektite_runtime::stdlib_abi::tk_rt_buf_cmp as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_find_sub",
            tektite_runtime::stdlib_abi::tk_rt_buf_find_sub as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_from_str",
            tektite_runtime::stdlib_abi::tk_rt_buf_from_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_to_str",
            tektite_runtime::stdlib_abi::tk_rt_buf_to_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_read_file",
            tektite_runtime::stdlib_abi::tk_rt_buf_read_file as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_write_file",
            tektite_runtime::stdlib_abi::tk_rt_buf_write_file as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_readdir_typed",
            tektite_runtime::stdlib_abi::tk_rt_buf_readdir_typed as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_write_stdout",
            tektite_runtime::stdlib_abi::tk_rt_buf_write_stdout as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_reverse_range",
            tektite_runtime::stdlib_abi::tk_rt_buf_reverse_range as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_new",
            tektite_runtime::stdlib_abi::tk_rt_arr_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_free",
            tektite_runtime::stdlib_abi::tk_rt_arr_free as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_len",
            tektite_runtime::stdlib_abi::tk_rt_arr_len as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_ptr",
            tektite_runtime::stdlib_abi::tk_rt_arr_ptr as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ptr_get",
            tektite_runtime::stdlib_abi::tk_rt_ptr_get as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ptr_set",
            tektite_runtime::stdlib_abi::tk_rt_ptr_set as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ptr_get_u8",
            tektite_runtime::stdlib_abi::tk_rt_ptr_get_u8 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ptr_set_u8",
            tektite_runtime::stdlib_abi::tk_rt_ptr_set_u8 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ptr_get_f64",
            tektite_runtime::stdlib_abi::tk_rt_ptr_get_f64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ptr_set_f64",
            tektite_runtime::stdlib_abi::tk_rt_ptr_set_f64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_to_lower",
            tektite_runtime::stdlib_abi::tk_rt_buf_to_lower as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_to_upper",
            tektite_runtime::stdlib_abi::tk_rt_buf_to_upper as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_xor_mask",
            tektite_runtime::stdlib_abi::tk_rt_buf_xor_mask as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_is_ascii",
            tektite_runtime::stdlib_abi::tk_rt_buf_is_ascii as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_utf8_validate",
            tektite_runtime::stdlib_abi::tk_rt_buf_utf8_validate as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_sum_i64",
            tektite_runtime::stdlib_abi::tk_rt_arr_sum_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_min_i64",
            tektite_runtime::stdlib_abi::tk_rt_arr_min_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_max_i64",
            tektite_runtime::stdlib_abi::tk_rt_arr_max_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_sum_f64",
            tektite_runtime::stdlib_abi::tk_rt_arr_sum_f64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_axpy_f64",
            tektite_runtime::stdlib_abi::tk_rt_arr_axpy_f64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_add_f64",
            tektite_runtime::stdlib_abi::tk_rt_arr_add_f64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_mul_f64",
            tektite_runtime::stdlib_abi::tk_rt_arr_mul_f64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_matmul_f64",
            tektite_runtime::stdlib_abi::tk_rt_arr_matmul_f64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_buf_find_all_byte",
            tektite_runtime::stdlib_abi::tk_rt_buf_find_all_byte as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_sub_f64",
            tektite_runtime::stdlib_abi::tk_rt_arr_sub_f64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_div_f64",
            tektite_runtime::stdlib_abi::tk_rt_arr_div_f64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_fma_f64",
            tektite_runtime::stdlib_abi::tk_rt_arr_fma_f64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_scale_f64",
            tektite_runtime::stdlib_abi::tk_rt_arr_scale_f64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_add_scalar_f64",
            tektite_runtime::stdlib_abi::tk_rt_arr_add_scalar_f64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_min_f64",
            tektite_runtime::stdlib_abi::tk_rt_arr_min_f64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_max_f64",
            tektite_runtime::stdlib_abi::tk_rt_arr_max_f64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_unary_f64",
            tektite_runtime::stdlib_abi::tk_rt_arr_unary_f64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_filter_mask_f64",
            tektite_runtime::stdlib_abi::tk_rt_arr_filter_mask_f64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_gemm_f64",
            tektite_runtime::stdlib_abi::tk_rt_arr_gemm_f64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_sort_f64",
            tektite_runtime::stdlib_abi::tk_rt_arr_sort_f64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_argsort_f64",
            tektite_runtime::stdlib_abi::tk_rt_arr_argsort_f64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_take_f64",
            tektite_runtime::stdlib_abi::tk_rt_arr_take_f64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_cmp_f64",
            tektite_runtime::stdlib_abi::tk_rt_arr_cmp_f64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_cmp_scalar_f64",
            tektite_runtime::stdlib_abi::tk_rt_arr_cmp_scalar_f64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_init",
            tektite_runtime::stdlib_abi::tk_rt_gpu_init as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_free",
            tektite_runtime::stdlib_abi::tk_rt_gpu_free as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_device_name",
            tektite_runtime::stdlib_abi::tk_rt_gpu_device_name as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_backend_name",
            tektite_runtime::stdlib_abi::tk_rt_gpu_backend_name as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_is_hardware",
            tektite_runtime::stdlib_abi::tk_rt_gpu_is_hardware as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_buf_new",
            tektite_runtime::stdlib_abi::tk_rt_gpu_buf_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_buf_from_arr_f32",
            tektite_runtime::stdlib_abi::tk_rt_gpu_buf_from_arr_f32 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_buf_from_arr_f64",
            tektite_runtime::stdlib_abi::tk_rt_gpu_buf_from_arr_f64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_buf_from_arr_u64",
            tektite_runtime::stdlib_abi::tk_rt_gpu_buf_from_arr_u64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_buf_from_buf",
            tektite_runtime::stdlib_abi::tk_rt_gpu_buf_from_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_buf_read_to_arr_f32",
            tektite_runtime::stdlib_abi::tk_rt_gpu_buf_read_to_arr_f32 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_buf_read_to_arr_f64",
            tektite_runtime::stdlib_abi::tk_rt_gpu_buf_read_to_arr_f64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_buf_read_to_arr_u64",
            tektite_runtime::stdlib_abi::tk_rt_gpu_buf_read_to_arr_u64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_buf_read_to_buf",
            tektite_runtime::stdlib_abi::tk_rt_gpu_buf_read_to_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_buf_free",
            tektite_runtime::stdlib_abi::tk_rt_gpu_buf_free as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_matmul_f32",
            tektite_runtime::stdlib_abi::tk_rt_gpu_matmul_f32 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_dot_batch_f32",
            tektite_runtime::stdlib_abi::tk_rt_gpu_dot_batch_f32 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_axpy_f32",
            tektite_runtime::stdlib_abi::tk_rt_gpu_axpy_f32 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_elementwise_f32",
            tektite_runtime::stdlib_abi::tk_rt_gpu_elementwise_f32 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_reduce_sum_f32",
            tektite_runtime::stdlib_abi::tk_rt_gpu_reduce_sum_f32 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_kernel_wgsl",
            tektite_runtime::stdlib_abi::tk_rt_gpu_kernel_wgsl as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_dispatch3",
            tektite_runtime::stdlib_abi::tk_rt_gpu_dispatch3 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_kernel_free",
            tektite_runtime::stdlib_abi::tk_rt_gpu_kernel_free as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_available",
            tektite_runtime::stdlib_abi::tk_rt_gpu_available as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_sync",
            tektite_runtime::stdlib_abi::tk_rt_gpu_sync as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_buf_upload",
            tektite_runtime::stdlib_abi::tk_rt_gpu_buf_upload as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_buf_download",
            tektite_runtime::stdlib_abi::tk_rt_gpu_buf_download as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_gemm_f64",
            tektite_runtime::stdlib_abi::tk_rt_gpu_gemm_f64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_gemm_f32",
            tektite_runtime::stdlib_abi::tk_rt_gpu_gemm_f32 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_ewise_f64",
            tektite_runtime::stdlib_abi::tk_rt_gpu_ewise_f64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_reduce_f64",
            tektite_runtime::stdlib_abi::tk_rt_gpu_reduce_f64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_available",
            tektite_jit_rt::tk_rt_jit_available as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_ctx_new",
            tektite_jit_rt::tk_rt_jit_ctx_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_ctx_free",
            tektite_jit_rt::tk_rt_jit_ctx_free as *const u8,
        );
        jit_builder.symbol("tk_rt_jit_last_error", tk_clif_jit_last_error as *const u8);
        jit_builder.symbol(
            "tk_rt_jit_fn_begin",
            tektite_jit_rt::tk_rt_jit_fn_begin as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_fn_begin_sig",
            tektite_jit_rt::tk_rt_jit_fn_begin_sig as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_fn_finalize",
            tektite_jit_rt::tk_rt_jit_fn_finalize as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_fn_addr",
            tektite_jit_rt::tk_rt_jit_fn_addr as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_fn_code_ptr",
            tektite_jit_rt::tk_rt_jit_fn_code_ptr as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_block_new",
            tektite_jit_rt::tk_rt_jit_block_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_block_switch",
            tektite_jit_rt::tk_rt_jit_block_switch as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_block_seal",
            tektite_jit_rt::tk_rt_jit_block_seal as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_seal_all",
            tektite_jit_rt::tk_rt_jit_seal_all as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_param",
            tektite_jit_rt::tk_rt_jit_param as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_var_new",
            tektite_jit_rt::tk_rt_jit_var_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_var_def",
            tektite_jit_rt::tk_rt_jit_var_def as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_var_use",
            tektite_jit_rt::tk_rt_jit_var_use as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_iconst",
            tektite_jit_rt::tk_rt_jit_iconst as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_fconst",
            tektite_jit_rt::tk_rt_jit_fconst as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_ibinop",
            tektite_jit_rt::tk_rt_jit_ibinop as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_ibinop_ovf",
            tektite_jit_rt::tk_rt_jit_ibinop_ovf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_fbinop",
            tektite_jit_rt::tk_rt_jit_fbinop as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_funary",
            tektite_jit_rt::tk_rt_jit_funary as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_icmp",
            tektite_jit_rt::tk_rt_jit_icmp as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_fcmp",
            tektite_jit_rt::tk_rt_jit_fcmp as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_cast",
            tektite_jit_rt::tk_rt_jit_cast as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_select",
            tektite_jit_rt::tk_rt_jit_select as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_load",
            tektite_jit_rt::tk_rt_jit_load as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_store",
            tektite_jit_rt::tk_rt_jit_store as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_jump",
            tektite_jit_rt::tk_rt_jit_jump as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_brif",
            tektite_jit_rt::tk_rt_jit_brif as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_helper0",
            tektite_jit_rt::tk_rt_jit_call_helper0 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_helper1",
            tektite_jit_rt::tk_rt_jit_call_helper1 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_helper2",
            tektite_jit_rt::tk_rt_jit_call_helper2 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_helper3",
            tektite_jit_rt::tk_rt_jit_call_helper3 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_helper4",
            tektite_jit_rt::tk_rt_jit_call_helper4 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_helper5",
            tektite_jit_rt::tk_rt_jit_call_helper5 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_helper6",
            tektite_jit_rt::tk_rt_jit_call_helper6 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_self0",
            tektite_jit_rt::tk_rt_jit_call_self0 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_self1",
            tektite_jit_rt::tk_rt_jit_call_self1 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_self2",
            tektite_jit_rt::tk_rt_jit_call_self2 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_self3",
            tektite_jit_rt::tk_rt_jit_call_self3 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_self4",
            tektite_jit_rt::tk_rt_jit_call_self4 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_self5",
            tektite_jit_rt::tk_rt_jit_call_self5 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_self6",
            tektite_jit_rt::tk_rt_jit_call_self6 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_fabs",
            tektite_jit_rt::tk_rt_jit_fabs as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_fn0",
            tektite_jit_rt::tk_rt_jit_call_fn0 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_fn1",
            tektite_jit_rt::tk_rt_jit_call_fn1 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_fn2",
            tektite_jit_rt::tk_rt_jit_call_fn2 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_fn3",
            tektite_jit_rt::tk_rt_jit_call_fn3 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_fn4",
            tektite_jit_rt::tk_rt_jit_call_fn4 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_fn5",
            tektite_jit_rt::tk_rt_jit_call_fn5 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_fn6",
            tektite_jit_rt::tk_rt_jit_call_fn6 as *const u8,
        );
        jit_builder.symbol("tk_rt_jit_ret", tektite_jit_rt::tk_rt_jit_ret as *const u8);
        jit_builder.symbol(
            "tk_rt_jit_ret_void",
            tektite_jit_rt::tk_rt_jit_ret_void as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call0",
            tektite_jit_rt::tk_rt_jit_call0 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call1",
            tektite_jit_rt::tk_rt_jit_call1 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call2",
            tektite_jit_rt::tk_rt_jit_call2 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call3",
            tektite_jit_rt::tk_rt_jit_call3 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call4",
            tektite_jit_rt::tk_rt_jit_call4 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call5",
            tektite_jit_rt::tk_rt_jit_call5 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call6",
            tektite_jit_rt::tk_rt_jit_call6 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_f64_1",
            tektite_jit_rt::tk_rt_jit_call_f64_1 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_f64_2",
            tektite_jit_rt::tk_rt_jit_call_f64_2 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_ptr",
            tektite_jit_rt::tk_rt_jit_call_ptr as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_ptr0",
            tektite_jit_rt::tk_rt_jit_call_ptr0 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_ptr1",
            tektite_jit_rt::tk_rt_jit_call_ptr1 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_ptr2",
            tektite_jit_rt::tk_rt_jit_call_ptr2 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_ptr3",
            tektite_jit_rt::tk_rt_jit_call_ptr3 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_ptr4",
            tektite_jit_rt::tk_rt_jit_call_ptr4 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_ptr5",
            tektite_jit_rt::tk_rt_jit_call_ptr5 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_ptr6",
            tektite_jit_rt::tk_rt_jit_call_ptr6 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_ptr_f64_1",
            tektite_jit_rt::tk_rt_jit_call_ptr_f64_1 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_jit_call_ptr_f64_2",
            tektite_jit_rt::tk_rt_jit_call_ptr_f64_2 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_fft_f64",
            tektite_runtime::stdlib_abi::tk_rt_gpu_fft_f64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_radix_sort_u64",
            tektite_runtime::stdlib_abi::tk_rt_gpu_radix_sort_u64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_gpu_dispatch",
            tektite_runtime::stdlib_abi::tk_rt_gpu_dispatch as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_get",
            tektite_runtime::stdlib_abi::tk_rt_arr_get as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_set",
            tektite_runtime::stdlib_abi::tk_rt_arr_set as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_push",
            tektite_runtime::stdlib_abi::tk_rt_arr_push as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_push4",
            tektite_runtime::stdlib_abi::tk_rt_arr_push4 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_push5",
            tektite_runtime::stdlib_abi::tk_rt_arr_push5 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_alloc_slice",
            tektite_runtime::stdlib_abi::tk_rt_arr_alloc_slice as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_resize",
            tektite_runtime::stdlib_abi::tk_rt_arr_resize as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_clear",
            tektite_runtime::stdlib_abi::tk_rt_arr_clear as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_arr_sort",
            tektite_runtime::stdlib_abi::tk_rt_arr_sort as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_create_excl",
            tektite_runtime::stdlib_abi::tk_rt_fs_create_excl as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_mkdir_mode",
            tektite_runtime::stdlib_abi::tk_rt_fs_mkdir_mode as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_is_tty_fd",
            tektite_runtime::stdlib_abi::tk_rt_fs_is_tty_fd as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_net_tcp_connect",
            tektite_runtime::stdlib_abi::tk_rt_net_tcp_connect as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_net_unix_connect",
            tektite_runtime::stdlib_abi::tk_rt_net_unix_connect as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_net_tcp_listen",
            tektite_runtime::stdlib_abi::tk_rt_net_tcp_listen as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_net_tcp_accept",
            tektite_runtime::stdlib_abi::tk_rt_net_tcp_accept as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_net_tcp_set_timeout",
            tektite_runtime::stdlib_abi::tk_rt_net_tcp_set_timeout as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_net_read_buf",
            tektite_runtime::stdlib_abi::tk_rt_net_read_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_net_write_buf",
            tektite_runtime::stdlib_abi::tk_rt_net_write_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_net_close",
            tektite_runtime::stdlib_abi::tk_rt_net_close as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_net_shutdown_write",
            tektite_runtime::stdlib_abi::tk_rt_net_shutdown_write as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_net_udp_socket",
            tektite_runtime::stdlib_abi::tk_rt_net_udp_socket as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_net_udp_bind",
            tektite_runtime::stdlib_abi::tk_rt_net_udp_bind as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_net_udp_send_to",
            tektite_runtime::stdlib_abi::tk_rt_net_udp_send_to as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_net_udp_recv",
            tektite_runtime::stdlib_abi::tk_rt_net_udp_recv as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_net_poll2",
            tektite_runtime::stdlib_abi::tk_rt_net_poll2 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_net_tcp_listen_reuseport",
            tektite_runtime::stdlib_abi::tk_rt_net_tcp_listen_reuseport as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_net_tcp_accept_nb",
            tektite_runtime::stdlib_abi::tk_rt_net_tcp_accept_nb as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_net_set_nonblock",
            tektite_runtime::stdlib_abi::tk_rt_net_set_nonblock as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_net_read_buf_nb",
            tektite_runtime::stdlib_abi::tk_rt_net_read_buf_nb as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_net_write_buf_nb",
            tektite_runtime::stdlib_abi::tk_rt_net_write_buf_nb as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_net_poll_new",
            tektite_runtime::stdlib_abi::tk_rt_net_poll_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_net_poll_add",
            tektite_runtime::stdlib_abi::tk_rt_net_poll_add as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_net_poll_mod",
            tektite_runtime::stdlib_abi::tk_rt_net_poll_mod as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_net_poll_del",
            tektite_runtime::stdlib_abi::tk_rt_net_poll_del as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_net_poll_wait",
            tektite_runtime::stdlib_abi::tk_rt_net_poll_wait as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_net_poll_free",
            tektite_runtime::stdlib_abi::tk_rt_net_poll_free as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_net_peer_ip",
            tektite_runtime::stdlib_abi::tk_rt_net_peer_ip as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_time_mono_us",
            tektite_runtime::stdlib_abi::tk_rt_time_mono_us as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_crypto_random_buf",
            tektite_runtime::stdlib_abi::tk_rt_crypto_random_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_crypto_ct_eq_buf",
            tektite_runtime::stdlib_abi::tk_rt_crypto_ct_eq_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_crypto_sha256_buf",
            tektite_runtime::stdlib_abi::tk_rt_crypto_sha256_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_crypto_sha256_range",
            tektite_runtime::stdlib_abi::tk_rt_crypto_sha256_range as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_crypto_hmac_sha256_range",
            tektite_runtime::stdlib_abi::tk_rt_crypto_hmac_sha256_range as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_crypto_sha512_buf",
            tektite_runtime::stdlib_abi::tk_rt_crypto_sha512_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_crypto_sha3_256_buf",
            tektite_runtime::stdlib_abi::tk_rt_crypto_sha3_256_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_crypto_hmac_sha256_buf",
            tektite_runtime::stdlib_abi::tk_rt_crypto_hmac_sha256_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_crypto_x25519_keygen",
            tektite_runtime::stdlib_abi::tk_rt_crypto_x25519_keygen as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_crypto_x25519_public",
            tektite_runtime::stdlib_abi::tk_rt_crypto_x25519_public as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_crypto_x25519_dh",
            tektite_runtime::stdlib_abi::tk_rt_crypto_x25519_dh as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_crypto_mlkem768_keygen",
            tektite_runtime::stdlib_abi::tk_rt_crypto_mlkem768_keygen as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_crypto_mlkem768_encaps",
            tektite_runtime::stdlib_abi::tk_rt_crypto_mlkem768_encaps as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_crypto_mlkem768_decaps",
            tektite_runtime::stdlib_abi::tk_rt_crypto_mlkem768_decaps as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_crypto_ed25519_keygen",
            tektite_runtime::stdlib_abi::tk_rt_crypto_ed25519_keygen as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_crypto_ed25519_public",
            tektite_runtime::stdlib_abi::tk_rt_crypto_ed25519_public as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_crypto_ed25519_sign",
            tektite_runtime::stdlib_abi::tk_rt_crypto_ed25519_sign as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_crypto_ed25519_verify",
            tektite_runtime::stdlib_abi::tk_rt_crypto_ed25519_verify as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_crypto_p256_verify",
            tektite_runtime::stdlib_abi::tk_rt_crypto_p256_verify as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_crypto_aead_seal",
            tektite_runtime::stdlib_abi::tk_rt_crypto_aead_seal as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_crypto_aead_open",
            tektite_runtime::stdlib_abi::tk_rt_crypto_aead_open as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_crypto_chacha20_xor",
            tektite_runtime::stdlib_abi::tk_rt_crypto_chacha20_xor as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_crypto_poly1305_mac",
            tektite_runtime::stdlib_abi::tk_rt_crypto_poly1305_mac as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_tls_connect_jit",
            tektite_runtime::stdlib_abi::tk_rt_tls_connect_jit as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_tls_set_timeout_jit",
            tektite_runtime::stdlib_abi::tk_rt_tls_set_timeout_jit as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_tls_write_buf_jit",
            tektite_runtime::stdlib_abi::tk_rt_tls_write_buf_jit as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_tls_read_buf_jit",
            tektite_runtime::stdlib_abi::tk_rt_tls_read_buf_jit as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_tls_kx_group_jit",
            tektite_runtime::stdlib_abi::tk_rt_tls_kx_group_jit as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_tls_close_jit",
            tektite_runtime::stdlib_abi::tk_rt_tls_close_jit as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_tls_last_error_jit",
            tektite_runtime::stdlib_abi::tk_rt_tls_last_error_jit as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_router_new",
            tektite_runtime::stdlib_abi::tk_rt_web_router_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_route",
            tektite_runtime::stdlib_abi::tk_rt_web_route as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_match",
            tektite_runtime::stdlib_abi::tk_rt_web_match as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_param",
            tektite_runtime::stdlib_abi::tk_rt_web_param as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_query",
            tektite_runtime::stdlib_abi::tk_rt_web_query as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_header",
            tektite_runtime::stdlib_abi::tk_rt_web_header as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_cors_headers",
            tektite_runtime::stdlib_abi::tk_rt_web_cors_headers as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_proxy_forward",
            tektite_runtime::stdlib_abi::tk_rt_web_proxy_forward as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_listen",
            tektite_runtime::stdlib_abi::tk_rt_web_listen as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_listen_tls",
            tektite_runtime::stdlib_abi::tk_rt_web_listen_tls as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_accept",
            tektite_runtime::stdlib_abi::tk_rt_web_accept as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_req_read",
            tektite_runtime::stdlib_abi::tk_rt_web_req_read as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_req_field",
            tektite_runtime::stdlib_abi::tk_rt_web_req_field as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_resp_send",
            tektite_runtime::stdlib_abi::tk_rt_web_resp_send as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_resp_send_sbuf",
            tektite_runtime::stdlib_abi::tk_rt_web_resp_send_sbuf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_sse_begin",
            tektite_runtime::stdlib_abi::tk_rt_web_sse_begin as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_sse_send",
            tektite_runtime::stdlib_abi::tk_rt_web_sse_send as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_sse_subscribe",
            tektite_runtime::stdlib_abi::tk_rt_web_sse_subscribe as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_hub_publish",
            tektite_runtime::stdlib_abi::tk_rt_web_hub_publish as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_hub_subscribers",
            tektite_runtime::stdlib_abi::tk_rt_web_hub_subscribers as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_hub_bridge_redis",
            tektite_runtime::stdlib_abi::tk_rt_web_hub_bridge_redis as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_hub_bridge_pg",
            tektite_runtime::stdlib_abi::tk_rt_web_hub_bridge_pg as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_ws_accept",
            tektite_runtime::stdlib_abi::tk_rt_web_ws_accept as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_ws_recv",
            tektite_runtime::stdlib_abi::tk_rt_web_ws_recv as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_ws_send",
            tektite_runtime::stdlib_abi::tk_rt_web_ws_send as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_conn_close",
            tektite_runtime::stdlib_abi::tk_rt_web_conn_close as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_listener_close",
            tektite_runtime::stdlib_abi::tk_rt_web_listener_close as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_log_init",
            tektite_runtime::stdlib_abi::tk_rt_log_init as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_log_emit",
            tektite_runtime::stdlib_abi::tk_rt_log_emit as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cfg_load",
            tektite_runtime::stdlib_abi::tk_rt_cfg_load as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cfg_get",
            tektite_runtime::stdlib_abi::tk_rt_cfg_get as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cfg_get_i64",
            tektite_runtime::stdlib_abi::tk_rt_cfg_get_i64 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_rate_limiter_new",
            tektite_runtime::stdlib_abi::tk_rt_rate_limiter_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_rate_limiter_allow",
            tektite_runtime::stdlib_abi::tk_rt_rate_limiter_allow as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_rate_limiter_allow_key",
            tektite_runtime::stdlib_abi::tk_rt_rate_limiter_allow_key as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_retry_backoff_ms",
            tektite_runtime::stdlib_abi::tk_rt_retry_backoff_ms as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cron_matches",
            tektite_runtime::stdlib_abi::tk_rt_cron_matches as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_watch_poll",
            tektite_runtime::stdlib_abi::tk_rt_fs_watch_poll as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_redis_connect",
            tektite_runtime::stdlib_abi::tk_rt_redis_connect as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_redis_cmd",
            tektite_runtime::stdlib_abi::tk_rt_redis_cmd as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_redis_close",
            tektite_runtime::stdlib_abi::tk_rt_redis_close as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_pg_connect",
            tektite_runtime::stdlib_abi::tk_rt_pg_connect as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_pg_query",
            tektite_runtime::stdlib_abi::tk_rt_pg_query as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_pg_close",
            tektite_runtime::stdlib_abi::tk_rt_pg_close as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_tui_enter",
            tektite_runtime::stdlib_abi::tk_rt_tui_enter as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_tui_leave",
            tektite_runtime::stdlib_abi::tk_rt_tui_leave as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_tui_cols",
            tektite_runtime::stdlib_abi::tk_rt_tui_cols as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_tui_rows",
            tektite_runtime::stdlib_abi::tk_rt_tui_rows as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_tui_read_key",
            tektite_runtime::stdlib_abi::tk_rt_tui_read_key as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_tui_poll_event",
            tektite_runtime::stdlib_abi::tk_rt_tui_poll_event as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_tui_enable_mouse",
            tektite_runtime::stdlib_abi::tk_rt_tui_enable_mouse as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_tui_set_title",
            tektite_runtime::stdlib_abi::tk_rt_tui_set_title as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_tui_render",
            tektite_runtime::stdlib_abi::tk_rt_tui_render as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_tui_render_diff",
            tektite_runtime::stdlib_abi::tk_rt_tui_render_diff as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_tui_box",
            tektite_runtime::stdlib_abi::tk_rt_tui_box as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_tui_sparkline",
            tektite_runtime::stdlib_abi::tk_rt_tui_sparkline as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_tui_bar",
            tektite_runtime::stdlib_abi::tk_rt_tui_bar as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_tui_sys_telemetry",
            tektite_runtime::stdlib_abi::tk_rt_tui_sys_telemetry as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_auth_const_eq",
            tektite_runtime::stdlib_abi::tk_rt_auth_const_eq as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_auth_hash_password",
            tektite_runtime::stdlib_abi::tk_rt_auth_hash_password as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_auth_verify_password",
            tektite_runtime::stdlib_abi::tk_rt_auth_verify_password as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_auth_jwt_sign",
            tektite_runtime::stdlib_abi::tk_rt_auth_jwt_sign as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_auth_jwt_verify",
            tektite_runtime::stdlib_abi::tk_rt_auth_jwt_verify as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_auth_sign_cookie",
            tektite_runtime::stdlib_abi::tk_rt_auth_sign_cookie as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_auth_verify_cookie",
            tektite_runtime::stdlib_abi::tk_rt_auth_verify_cookie as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_auth_bearer",
            tektite_runtime::stdlib_abi::tk_rt_auth_bearer as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_auth_basic_user",
            tektite_runtime::stdlib_abi::tk_rt_auth_basic_user as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_auth_basic_pass",
            tektite_runtime::stdlib_abi::tk_rt_auth_basic_pass as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_auth_has_role",
            tektite_runtime::stdlib_abi::tk_rt_auth_has_role as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_auth_has_scope",
            tektite_runtime::stdlib_abi::tk_rt_auth_has_scope as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_form_get",
            tektite_runtime::stdlib_abi::tk_rt_web_form_get as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_cookie_get",
            tektite_runtime::stdlib_abi::tk_rt_web_cookie_get as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_cookie_set",
            tektite_runtime::stdlib_abi::tk_rt_web_cookie_set as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_html_escape",
            tektite_runtime::stdlib_abi::tk_rt_web_html_escape as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_etag",
            tektite_runtime::stdlib_abi::tk_rt_web_etag as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_json_get",
            tektite_runtime::stdlib_abi::tk_rt_web_json_get as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_arena_mark",
            tektite_runtime::stdlib_abi::tk_rt_str_arena_mark as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_arena_reset",
            tektite_runtime::stdlib_abi::tk_rt_str_arena_reset as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_str_persist",
            tektite_runtime::stdlib_abi::tk_rt_str_persist as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_resp_asset",
            tektite_runtime::stdlib_abi::tk_rt_web_resp_asset as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_resp_asset_extra",
            tektite_runtime::stdlib_abi::tk_rt_web_resp_asset_extra as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_asset_etag",
            tektite_runtime::stdlib_abi::tk_rt_web_asset_etag as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_asset_mime",
            tektite_runtime::stdlib_abi::tk_rt_web_asset_mime as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_asset_size",
            tektite_runtime::stdlib_abi::tk_rt_web_asset_size as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_log_init_color",
            tektite_runtime::stdlib_abi::tk_rt_log_init_color as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_spawn_workers",
            tektite_runtime::stdlib_abi::tk_rt_web_spawn_workers as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_budget_init",
            tektite_runtime::stdlib_abi::tk_rt_web_budget_init as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_budget_take",
            tektite_runtime::stdlib_abi::tk_rt_web_budget_take as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_served_count",
            tektite_runtime::stdlib_abi::tk_rt_web_served_count as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_route_static",
            tektite_runtime::stdlib_abi::tk_rt_web_route_static as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_route_asset_unauth",
            tektite_runtime::stdlib_abi::tk_rt_web_route_asset_unauth as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_accept_dispatch",
            tektite_runtime::stdlib_abi::tk_rt_web_accept_dispatch as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_req_tag",
            tektite_runtime::stdlib_abi::tk_rt_web_req_tag as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_resp_asset_conn",
            tektite_runtime::stdlib_abi::tk_rt_web_resp_asset_conn as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_req_header",
            tektite_runtime::stdlib_abi::tk_rt_web_req_header as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_req_cookie",
            tektite_runtime::stdlib_abi::tk_rt_web_req_cookie as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_client_ip",
            tektite_runtime::stdlib_abi::tk_rt_web_client_ip as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_resp_header",
            tektite_runtime::stdlib_abi::tk_rt_web_resp_header as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_resp_cookie",
            tektite_runtime::stdlib_abi::tk_rt_web_resp_cookie as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_resp_clear_cookie",
            tektite_runtime::stdlib_abi::tk_rt_web_resp_clear_cookie as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_multipart_get",
            tektite_runtime::stdlib_abi::tk_rt_web_multipart_get as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_multipart_filename",
            tektite_runtime::stdlib_abi::tk_rt_web_multipart_filename as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_multipart_bytes",
            tektite_runtime::stdlib_abi::tk_rt_web_multipart_bytes as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_resp_send_bytes",
            tektite_runtime::stdlib_abi::tk_rt_web_resp_send_bytes as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_resp_send_buf",
            tektite_runtime::stdlib_abi::tk_rt_web_resp_send_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_req_body_bytes",
            tektite_runtime::stdlib_abi::tk_rt_web_req_body_bytes as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_set_max_body_bytes",
            tektite_runtime::stdlib_abi::tk_rt_web_set_max_body_bytes as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_auth_jwt_verify_rs256_jwk",
            tektite_runtime::stdlib_abi::tk_rt_auth_jwt_verify_rs256_jwk as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_blake3_hex_buf",
            tektite_runtime::stdlib_abi::tk_rt_blake3_hex_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_toml_to_json",
            tektite_runtime::stdlib_abi::tk_rt_toml_to_json as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_ws_accept_duplex",
            tektite_runtime::stdlib_abi::tk_rt_web_ws_accept_duplex as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ws_connect",
            tektite_runtime::stdlib_abi::tk_rt_ws_connect as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ws_send_text",
            tektite_runtime::stdlib_abi::tk_rt_ws_send_text as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ws_send_bin",
            tektite_runtime::stdlib_abi::tk_rt_ws_send_bin as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ws_send_ping",
            tektite_runtime::stdlib_abi::tk_rt_ws_send_ping as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ws_recv_buf",
            tektite_runtime::stdlib_abi::tk_rt_ws_recv_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ws_close",
            tektite_runtime::stdlib_abi::tk_rt_ws_close as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_http_client_fetch_buf",
            tektite_runtime::stdlib_abi::tk_rt_http_client_fetch_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_webpush_vapid_keygen",
            tektite_runtime::stdlib_abi::tk_rt_webpush_vapid_keygen as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_webpush_vapid_jwt",
            tektite_runtime::stdlib_abi::tk_rt_webpush_vapid_jwt as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_webpush_encrypt",
            tektite_runtime::stdlib_abi::tk_rt_webpush_encrypt as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_pty_spawn_env",
            tektite_runtime::sys_raw::tk_rt_pty_spawn_env as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_auth_hash_password_argon2",
            tektite_runtime::stdlib_abi::tk_rt_auth_hash_password_argon2 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_auth_ed25519_keypair",
            tektite_runtime::stdlib_abi::tk_rt_auth_ed25519_keypair as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_auth_jwt_sign_ed25519",
            tektite_runtime::stdlib_abi::tk_rt_auth_jwt_sign_ed25519 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_auth_jwt_verify_ed25519",
            tektite_runtime::stdlib_abi::tk_rt_auth_jwt_verify_ed25519 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_auth_csrf_token",
            tektite_runtime::stdlib_abi::tk_rt_auth_csrf_token as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_auth_csrf_verify",
            tektite_runtime::stdlib_abi::tk_rt_auth_csrf_verify as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_auth_webauthn_challenge",
            tektite_runtime::stdlib_abi::tk_rt_auth_webauthn_challenge as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_auth_webauthn_verify_register",
            tektite_runtime::stdlib_abi::tk_rt_auth_webauthn_verify_register as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_auth_webauthn_verify_assert",
            tektite_runtime::stdlib_abi::tk_rt_auth_webauthn_verify_assert as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_redis_pool_new",
            tektite_runtime::stdlib_abi::tk_rt_redis_pool_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_redis_pool_cmd",
            tektite_runtime::stdlib_abi::tk_rt_redis_pool_cmd as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_pg_pool_new",
            tektite_runtime::stdlib_abi::tk_rt_pg_pool_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_pg_pool_query",
            tektite_runtime::stdlib_abi::tk_rt_pg_pool_query as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_web_proxy_forward_safe",
            tektite_runtime::stdlib_abi::tk_rt_web_proxy_forward_safe as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_auth_hash_password_argon2_params",
            tektite_runtime::stdlib_abi::tk_rt_auth_hash_password_argon2_params as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_redis_cmd_args",
            tektite_runtime::stdlib_abi::tk_rt_redis_cmd_args as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_redis_pool_cmd_args",
            tektite_runtime::stdlib_abi::tk_rt_redis_pool_cmd_args as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_pg_query_params",
            tektite_runtime::stdlib_abi::tk_rt_pg_query_params as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_pg_pool_query_params",
            tektite_runtime::stdlib_abi::tk_rt_pg_pool_query_params as *const u8,
        );
        // POSIX / Linux systems primitives (Groups 1-6)
        jit_builder.symbol(
            "tk_rt_bytes_push_u64_be",
            tektite_runtime::composite::tk_rt_bytes_push_u64_be as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_bytes_read_u64_be",
            tektite_runtime::composite::tk_rt_bytes_read_u64_be as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_base64_encode",
            tektite_runtime::stdlib_abi::tk_rt_base64_encode as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_base64_decode",
            tektite_runtime::stdlib_abi::tk_rt_base64_decode as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_crypto_sha1_buf",
            tektite_runtime::stdlib_abi::tk_rt_crypto_sha1_buf as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_tls_fd_jit",
            tektite_runtime::stdlib_abi::tk_rt_tls_fd_jit as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_net_socket_fd",
            tektite_runtime::stdlib_abi::tk_rt_net_socket_fd as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_net_tcp_port",
            tektite_runtime::stdlib_abi::tk_rt_net_tcp_port as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_effect_push",
            tektite_runtime::stdlib_abi::tk_rt_effect_push as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_effect_pop",
            tektite_runtime::stdlib_abi::tk_rt_effect_pop as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_task_scope_begin",
            tektite_runtime::stdlib_abi::tk_rt_task_scope_begin as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_task_scope_end",
            tektite_runtime::stdlib_abi::tk_rt_task_scope_end as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_task_spawn",
            tektite_runtime::stdlib_abi::tk_rt_task_spawn as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_task_cancel",
            tektite_runtime::stdlib_abi::tk_rt_task_cancel as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_task_is_cancelled",
            tektite_runtime::stdlib_abi::tk_rt_task_is_cancelled as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_task_sleep_ms",
            tektite_runtime::stdlib_abi::tk_rt_task_sleep_ms as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_task_race2",
            tektite_runtime::stdlib_abi::tk_rt_task_race2 as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_task_race2_winner",
            tektite_runtime::stdlib_abi::tk_rt_task_race2_winner as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_task_virtual_now_ms",
            tektite_runtime::stdlib_abi::tk_rt_task_virtual_now_ms as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_task_set_deterministic",
            tektite_runtime::stdlib_abi::tk_rt_task_set_deterministic as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_app_new",
            tektite_runtime::stdlib_abi::tk_rt_ui_app_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_set_theme",
            tektite_runtime::stdlib_abi::tk_rt_ui_set_theme as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_begin_frame",
            tektite_runtime::stdlib_abi::tk_rt_ui_begin_frame as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_end_frame",
            tektite_runtime::stdlib_abi::tk_rt_ui_end_frame as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_col_begin",
            tektite_runtime::stdlib_abi::tk_rt_ui_col_begin as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_col_end",
            tektite_runtime::stdlib_abi::tk_rt_ui_col_end as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_row_begin",
            tektite_runtime::stdlib_abi::tk_rt_ui_row_begin as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_row_end",
            tektite_runtime::stdlib_abi::tk_rt_ui_row_end as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_card_begin",
            tektite_runtime::stdlib_abi::tk_rt_ui_card_begin as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_card_end",
            tektite_runtime::stdlib_abi::tk_rt_ui_card_end as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_heading",
            tektite_runtime::stdlib_abi::tk_rt_ui_heading as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_label",
            tektite_runtime::stdlib_abi::tk_rt_ui_label as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_badge",
            tektite_runtime::stdlib_abi::tk_rt_ui_badge as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_button",
            tektite_runtime::stdlib_abi::tk_rt_ui_button as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_switch",
            tektite_runtime::stdlib_abi::tk_rt_ui_switch as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_progress",
            tektite_runtime::stdlib_abi::tk_rt_ui_progress as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_slider",
            tektite_runtime::stdlib_abi::tk_rt_ui_slider as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_slider_value",
            tektite_runtime::stdlib_abi::tk_rt_ui_slider_value as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_split_begin",
            tektite_runtime::stdlib_abi::tk_rt_ui_split_begin as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_split_end",
            tektite_runtime::stdlib_abi::tk_rt_ui_split_end as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_tabs",
            tektite_runtime::stdlib_abi::tk_rt_ui_tabs as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_tab_active",
            tektite_runtime::stdlib_abi::tk_rt_ui_tab_active as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_checkbox",
            tektite_runtime::stdlib_abi::tk_rt_ui_checkbox as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_radio",
            tektite_runtime::stdlib_abi::tk_rt_ui_radio as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_kpi",
            tektite_runtime::stdlib_abi::tk_rt_ui_kpi as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_sparkline",
            tektite_runtime::stdlib_abi::tk_rt_ui_sparkline as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_table_begin",
            tektite_runtime::stdlib_abi::tk_rt_ui_table_begin as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_table_row",
            tektite_runtime::stdlib_abi::tk_rt_ui_table_row as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_table_end",
            tektite_runtime::stdlib_abi::tk_rt_ui_table_end as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_toast",
            tektite_runtime::stdlib_abi::tk_rt_ui_toast as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_hover_at",
            tektite_runtime::stdlib_abi::tk_rt_ui_hover_at as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_hovered_id",
            tektite_runtime::stdlib_abi::tk_rt_ui_hovered_id as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_last_key",
            tektite_runtime::stdlib_abi::tk_rt_ui_last_key as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_resize",
            tektite_runtime::stdlib_abi::tk_rt_ui_resize as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_width",
            tektite_runtime::stdlib_abi::tk_rt_ui_width as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_height",
            tektite_runtime::stdlib_abi::tk_rt_ui_height as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_input",
            tektite_runtime::stdlib_abi::tk_rt_ui_input as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_scroll_begin",
            tektite_runtime::stdlib_abi::tk_rt_ui_scroll_begin as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_scroll_end",
            tektite_runtime::stdlib_abi::tk_rt_ui_scroll_end as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_scroll_by",
            tektite_runtime::stdlib_abi::tk_rt_ui_scroll_by as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_focus_id",
            tektite_runtime::stdlib_abi::tk_rt_ui_focus_id as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_focused_id",
            tektite_runtime::stdlib_abi::tk_rt_ui_focused_id as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_type_text",
            tektite_runtime::stdlib_abi::tk_rt_ui_type_text as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_backspace",
            tektite_runtime::stdlib_abi::tk_rt_ui_backspace as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_input_value",
            tektite_runtime::stdlib_abi::tk_rt_ui_input_value as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_set_text",
            tektite_runtime::stdlib_abi::tk_rt_dom_set_text as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_get_text",
            tektite_runtime::stdlib_abi::tk_rt_dom_get_text as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_set_html",
            tektite_runtime::stdlib_abi::tk_rt_dom_set_html as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_get_html",
            tektite_runtime::stdlib_abi::tk_rt_dom_get_html as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_set_attr",
            tektite_runtime::stdlib_abi::tk_rt_dom_set_attr as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_set_value",
            tektite_runtime::stdlib_abi::tk_rt_dom_set_value as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_value",
            tektite_runtime::stdlib_abi::tk_rt_dom_value as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_add_class",
            tektite_runtime::stdlib_abi::tk_rt_dom_add_class as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_remove_class",
            tektite_runtime::stdlib_abi::tk_rt_dom_remove_class as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_on",
            tektite_runtime::stdlib_abi::tk_rt_dom_on as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_fetch",
            tektite_runtime::stdlib_abi::tk_rt_dom_fetch as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_post",
            tektite_runtime::stdlib_abi::tk_rt_dom_post as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_focus",
            tektite_runtime::stdlib_abi::tk_rt_dom_focus as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_log",
            tektite_runtime::stdlib_abi::tk_rt_dom_log as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_state_get",
            tektite_runtime::stdlib_abi::tk_rt_dom_state_get as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_state_set",
            tektite_runtime::stdlib_abi::tk_rt_dom_state_set as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_str_get",
            tektite_runtime::stdlib_abi::tk_rt_dom_str_get as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_str_set",
            tektite_runtime::stdlib_abi::tk_rt_dom_str_set as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_boot_js",
            tektite_runtime::stdlib_abi::tk_rt_dom_boot_js as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_ui_css",
            tektite_runtime::stdlib_abi::tk_rt_dom_ui_css as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_brand_svg",
            tektite_runtime::stdlib_abi::tk_rt_dom_brand_svg as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_reset",
            tektite_runtime::stdlib_abi::tk_rt_dom_reset as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_escape_html",
            tektite_runtime::stdlib_abi::tk_rt_dom_escape_html as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_url_encode",
            tektite_runtime::stdlib_abi::tk_rt_dom_url_encode as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_http_status",
            tektite_runtime::stdlib_abi::tk_rt_dom_http_status as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_is_online",
            tektite_runtime::stdlib_abi::tk_rt_dom_is_online as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_storage_get",
            tektite_runtime::stdlib_abi::tk_rt_dom_storage_get as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_storage_set",
            tektite_runtime::stdlib_abi::tk_rt_dom_storage_set as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_queue_sync",
            tektite_runtime::stdlib_abi::tk_rt_dom_queue_sync as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_sync_pending",
            tektite_runtime::stdlib_abi::tk_rt_dom_sync_pending as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_sync_now",
            tektite_runtime::stdlib_abi::tk_rt_dom_sync_now as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_set_online",
            tektite_runtime::stdlib_abi::tk_rt_dom_set_online as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_set_http_status",
            tektite_runtime::stdlib_abi::tk_rt_dom_set_http_status as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_set_class",
            tektite_runtime::stdlib_abi::tk_rt_dom_set_class as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_set_visible",
            tektite_runtime::stdlib_abi::tk_rt_dom_set_visible as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_on_delegate",
            tektite_runtime::stdlib_abi::tk_rt_dom_on_delegate as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_event_action",
            tektite_runtime::stdlib_abi::tk_rt_dom_event_action as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_event_id",
            tektite_runtime::stdlib_abi::tk_rt_dom_event_id as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_set_event",
            tektite_runtime::stdlib_abi::tk_rt_dom_set_event as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_route",
            tektite_runtime::stdlib_abi::tk_rt_dom_route as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_navigate",
            tektite_runtime::stdlib_abi::tk_rt_dom_navigate as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_store_put",
            tektite_runtime::stdlib_abi::tk_rt_dom_store_put as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_store_get",
            tektite_runtime::stdlib_abi::tk_rt_dom_store_get as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_store_del",
            tektite_runtime::stdlib_abi::tk_rt_dom_store_del as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_store_len",
            tektite_runtime::stdlib_abi::tk_rt_dom_store_len as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_store_id_at",
            tektite_runtime::stdlib_abi::tk_rt_dom_store_id_at as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_store_clear",
            tektite_runtime::stdlib_abi::tk_rt_dom_store_clear as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_store_load_json",
            tektite_runtime::stdlib_abi::tk_rt_dom_store_load_json as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_store_sort",
            tektite_runtime::stdlib_abi::tk_rt_dom_store_sort as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_store_filter",
            tektite_runtime::stdlib_abi::tk_rt_dom_store_filter as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_store_view_id_at",
            tektite_runtime::stdlib_abi::tk_rt_dom_store_view_id_at as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_store_field",
            tektite_runtime::stdlib_abi::tk_rt_dom_store_field as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_copy_text",
            tektite_runtime::stdlib_abi::tk_rt_dom_copy_text as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_now_us",
            tektite_runtime::stdlib_abi::tk_rt_dom_now_us as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_sse_open",
            tektite_runtime::stdlib_abi::tk_rt_dom_sse_open as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_sse_close",
            tektite_runtime::stdlib_abi::tk_rt_dom_sse_close as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_webauthn_supported",
            tektite_runtime::stdlib_abi::tk_rt_dom_webauthn_supported as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_webauthn_create",
            tektite_runtime::stdlib_abi::tk_rt_dom_webauthn_create as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_webauthn_get",
            tektite_runtime::stdlib_abi::tk_rt_dom_webauthn_get as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_patch_html",
            tektite_runtime::stdlib_abi::tk_rt_dom_patch_html as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_html_patch",
            tektite_runtime::stdlib_abi::tk_rt_dom_html_patch as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_append_text",
            tektite_runtime::stdlib_abi::tk_rt_dom_append_text as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_scroll_bottom",
            tektite_runtime::stdlib_abi::tk_rt_dom_scroll_bottom as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_is_near_bottom",
            tektite_runtime::stdlib_abi::tk_rt_dom_is_near_bottom as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_post_stream",
            tektite_runtime::stdlib_abi::tk_rt_dom_post_stream as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_stream_abort",
            tektite_runtime::stdlib_abi::tk_rt_dom_stream_abort as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_request_frame",
            tektite_runtime::stdlib_abi::tk_rt_dom_request_frame as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_set_theme",
            tektite_runtime::stdlib_abi::tk_rt_dom_set_theme as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_get_theme",
            tektite_runtime::stdlib_abi::tk_rt_dom_get_theme as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_set_timeout",
            tektite_runtime::stdlib_abi::tk_rt_dom_set_timeout as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_set_interval",
            tektite_runtime::stdlib_abi::tk_rt_dom_set_interval as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_clear_timer",
            tektite_runtime::stdlib_abi::tk_rt_dom_clear_timer as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_checked",
            tektite_runtime::stdlib_abi::tk_rt_dom_checked as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_set_checked",
            tektite_runtime::stdlib_abi::tk_rt_dom_set_checked as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_event_key",
            tektite_runtime::stdlib_abi::tk_rt_dom_event_key as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_popover_open",
            tektite_runtime::stdlib_abi::tk_rt_dom_popover_open as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_popover_close",
            tektite_runtime::stdlib_abi::tk_rt_dom_popover_close as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_file_bind",
            tektite_runtime::stdlib_abi::tk_rt_dom_file_bind as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_upload",
            tektite_runtime::stdlib_abi::tk_rt_dom_upload as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_download_text",
            tektite_runtime::stdlib_abi::tk_rt_dom_download_text as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_dnd_bind",
            tektite_runtime::stdlib_abi::tk_rt_dom_dnd_bind as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_json_get",
            tektite_runtime::stdlib_abi::tk_rt_dom_json_get as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_toast",
            tektite_runtime::stdlib_abi::tk_rt_dom_toast as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_toast_pos",
            tektite_runtime::stdlib_abi::tk_rt_dom_toast_pos as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_last_toast",
            tektite_runtime::stdlib_abi::tk_rt_dom_last_toast as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_confirm",
            tektite_runtime::stdlib_abi::tk_rt_dom_confirm as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_html_begin",
            tektite_runtime::stdlib_abi::tk_rt_dom_html_begin as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_html_push",
            tektite_runtime::stdlib_abi::tk_rt_dom_html_push as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_html_push_esc",
            tektite_runtime::stdlib_abi::tk_rt_dom_html_push_esc as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_dom_html_commit",
            tektite_runtime::stdlib_abi::tk_rt_dom_html_commit as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_divider",
            tektite_runtime::stdlib_abi::tk_rt_ui_divider as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_spacer",
            tektite_runtime::stdlib_abi::tk_rt_ui_spacer as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_click_at",
            tektite_runtime::stdlib_abi::tk_rt_ui_click_at as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_click_id",
            tektite_runtime::stdlib_abi::tk_rt_ui_click_id as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_widget_bounds_x",
            tektite_runtime::stdlib_abi::tk_rt_ui_widget_bounds_x as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_widget_bounds_y",
            tektite_runtime::stdlib_abi::tk_rt_ui_widget_bounds_y as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_last_event_kind",
            tektite_runtime::stdlib_abi::tk_rt_ui_last_event_kind as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_last_event_id",
            tektite_runtime::stdlib_abi::tk_rt_ui_last_event_id as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_widget_count",
            tektite_runtime::stdlib_abi::tk_rt_ui_widget_count as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_pixel_at",
            tektite_runtime::stdlib_abi::tk_rt_ui_pixel_at as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_encode_png",
            tektite_runtime::stdlib_abi::tk_rt_ui_encode_png as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_save_png",
            tektite_runtime::stdlib_abi::tk_rt_ui_save_png as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_export_svg",
            tektite_runtime::stdlib_abi::tk_rt_ui_export_svg as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_window_open",
            tektite_runtime::stdlib_abi::tk_rt_ui_window_open as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_window_present",
            tektite_runtime::stdlib_abi::tk_rt_ui_window_present as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_window_poll_event",
            tektite_runtime::stdlib_abi::tk_rt_ui_window_poll_event as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_window_close",
            tektite_runtime::stdlib_abi::tk_rt_ui_window_close as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_ui_app_free",
            tektite_runtime::stdlib_abi::tk_rt_ui_app_free as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_img_new",
            tektite_runtime::stdlib_abi::tk_rt_img_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_img_width",
            tektite_runtime::stdlib_abi::tk_rt_img_width as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_img_height",
            tektite_runtime::stdlib_abi::tk_rt_img_height as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_img_fill",
            tektite_runtime::stdlib_abi::tk_rt_img_fill as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_img_set_pixel",
            tektite_runtime::stdlib_abi::tk_rt_img_set_pixel as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_img_get_pixel",
            tektite_runtime::stdlib_abi::tk_rt_img_get_pixel as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_img_fill_rect",
            tektite_runtime::stdlib_abi::tk_rt_img_fill_rect as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_img_fill_circle",
            tektite_runtime::stdlib_abi::tk_rt_img_fill_circle as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_img_draw_line",
            tektite_runtime::stdlib_abi::tk_rt_img_draw_line as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_img_resize",
            tektite_runtime::stdlib_abi::tk_rt_img_resize as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_img_encode_png",
            tektite_runtime::stdlib_abi::tk_rt_img_encode_png as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_img_decode_png",
            tektite_runtime::stdlib_abi::tk_rt_img_decode_png as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_img_save_png",
            tektite_runtime::stdlib_abi::tk_rt_img_save_png as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_img_load_png",
            tektite_runtime::stdlib_abi::tk_rt_img_load_png as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_img_encode_bmp",
            tektite_runtime::stdlib_abi::tk_rt_img_encode_bmp as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_img_encode_ppm",
            tektite_runtime::stdlib_abi::tk_rt_img_encode_ppm as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_img_free",
            tektite_runtime::stdlib_abi::tk_rt_img_free as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_audio_new",
            tektite_runtime::stdlib_abi::tk_rt_audio_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_audio_len",
            tektite_runtime::stdlib_abi::tk_rt_audio_len as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_audio_sample_rate",
            tektite_runtime::stdlib_abi::tk_rt_audio_sample_rate as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_audio_gen_sine",
            tektite_runtime::stdlib_abi::tk_rt_audio_gen_sine as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_audio_gen_square",
            tektite_runtime::stdlib_abi::tk_rt_audio_gen_square as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_audio_mix",
            tektite_runtime::stdlib_abi::tk_rt_audio_mix as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_audio_apply_adsr",
            tektite_runtime::stdlib_abi::tk_rt_audio_apply_adsr as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_audio_peak",
            tektite_runtime::stdlib_abi::tk_rt_audio_peak as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_audio_encode_wav",
            tektite_runtime::stdlib_abi::tk_rt_audio_encode_wav as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_audio_decode_wav",
            tektite_runtime::stdlib_abi::tk_rt_audio_decode_wav as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_audio_save_wav",
            tektite_runtime::stdlib_abi::tk_rt_audio_save_wav as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_audio_load_wav",
            tektite_runtime::stdlib_abi::tk_rt_audio_load_wav as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_audio_free",
            tektite_runtime::stdlib_abi::tk_rt_audio_free as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_svg_new",
            tektite_runtime::stdlib_abi::tk_rt_svg_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_svg_rect",
            tektite_runtime::stdlib_abi::tk_rt_svg_rect as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_svg_circle",
            tektite_runtime::stdlib_abi::tk_rt_svg_circle as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_svg_line",
            tektite_runtime::stdlib_abi::tk_rt_svg_line as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_svg_text",
            tektite_runtime::stdlib_abi::tk_rt_svg_text as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_svg_to_str",
            tektite_runtime::stdlib_abi::tk_rt_svg_to_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_svg_free",
            tektite_runtime::stdlib_abi::tk_rt_svg_free as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_yaml_to_json",
            tektite_runtime::stdlib_abi::tk_rt_yaml_to_json as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_json_to_yaml",
            tektite_runtime::stdlib_abi::tk_rt_json_to_yaml as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_yaml_get",
            tektite_runtime::stdlib_abi::tk_rt_yaml_get as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cbor_encode_json",
            tektite_runtime::stdlib_abi::tk_rt_cbor_encode_json as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_cbor_decode_json",
            tektite_runtime::stdlib_abi::tk_rt_cbor_decode_json as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_msgpack_encode_json",
            tektite_runtime::stdlib_abi::tk_rt_msgpack_encode_json as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_msgpack_decode_json",
            tektite_runtime::stdlib_abi::tk_rt_msgpack_decode_json as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_md_to_html",
            tektite_runtime::stdlib_abi::tk_rt_md_to_html as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_lz4_compress",
            tektite_runtime::stdlib_abi::tk_rt_lz4_compress as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_lz4_decompress",
            tektite_runtime::stdlib_abi::tk_rt_lz4_decompress as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_zip_new",
            tektite_runtime::stdlib_abi::tk_rt_zip_new as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_zip_add_str",
            tektite_runtime::stdlib_abi::tk_rt_zip_add_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_zip_add_bytes",
            tektite_runtime::stdlib_abi::tk_rt_zip_add_bytes as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_zip_finish",
            tektite_runtime::stdlib_abi::tk_rt_zip_finish as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_zip_list_json",
            tektite_runtime::stdlib_abi::tk_rt_zip_list_json as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_zip_read_bytes",
            tektite_runtime::stdlib_abi::tk_rt_zip_read_bytes as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_zip_read_str",
            tektite_runtime::stdlib_abi::tk_rt_zip_read_str as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_git_is_repo",
            tektite_runtime::stdlib_abi::tk_rt_git_is_repo as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_git_head_branch",
            tektite_runtime::stdlib_abi::tk_rt_git_head_branch as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_git_head_commit",
            tektite_runtime::stdlib_abi::tk_rt_git_head_commit as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_git_blob_hash",
            tektite_runtime::stdlib_abi::tk_rt_git_blob_hash as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_test_alloc_count",
            tektite_runtime::test_harness::tk_rt_test_alloc_count as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_test_budget_reset",
            tektite_runtime::test_harness::tk_rt_test_budget_reset as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_assert_max_allocs",
            tektite_runtime::test_harness::tk_rt_assert_max_allocs as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fd_open",
            tektite_runtime::sys_raw::tk_rt_fd_open as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fd_read",
            tektite_runtime::sys_raw::tk_rt_fd_read as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fd_read_exact",
            tektite_runtime::sys_raw::tk_rt_fd_read_exact as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fd_write",
            tektite_runtime::sys_raw::tk_rt_fd_write as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fd_write_all",
            tektite_runtime::sys_raw::tk_rt_fd_write_all as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fd_pread",
            tektite_runtime::sys_raw::tk_rt_fd_pread as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fd_pwrite",
            tektite_runtime::sys_raw::tk_rt_fd_pwrite as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fd_close",
            tektite_runtime::sys_raw::tk_rt_fd_close as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fd_set_nonblocking",
            tektite_runtime::sys_raw::tk_rt_fd_set_nonblocking as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fd_socketpair",
            tektite_runtime::sys_raw::tk_rt_fd_socketpair as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fd_pair_left",
            tektite_runtime::sys_raw::tk_rt_fd_pair_left as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fd_pair_right",
            tektite_runtime::sys_raw::tk_rt_fd_pair_right as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fd_poll",
            tektite_runtime::stdlib_abi::tk_rt_fd_poll as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_last_errno",
            tektite_runtime::sys_raw::tk_rt_sys_last_errno as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_proc_spawn",
            tektite_runtime::sys_raw::tk_rt_proc_spawn as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_proc_stdin_fd",
            tektite_runtime::sys_raw::tk_rt_proc_stdin_fd as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_proc_stdout_fd",
            tektite_runtime::sys_raw::tk_rt_proc_stdout_fd as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_proc_stderr_fd",
            tektite_runtime::sys_raw::tk_rt_proc_stderr_fd as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_proc_close_stdin",
            tektite_runtime::sys_raw::tk_rt_proc_close_stdin as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_proc_pid",
            tektite_runtime::sys_raw::tk_rt_proc_pid as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_proc_try_wait",
            tektite_runtime::sys_raw::tk_rt_proc_try_wait as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_proc_kill",
            tektite_runtime::sys_raw::tk_rt_proc_kill as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_pty_spawn",
            tektite_runtime::sys_raw::tk_rt_pty_spawn as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_pty_master_fd",
            tektite_runtime::sys_raw::tk_rt_pty_master_fd as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_pty_resize",
            tektite_runtime::sys_raw::tk_rt_pty_resize as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_pty_try_wait",
            tektite_runtime::sys_raw::tk_rt_pty_try_wait as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_pty_wait",
            tektite_runtime::sys_raw::tk_rt_pty_wait as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_pty_kill",
            tektite_runtime::sys_raw::tk_rt_pty_kill as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_tty_enter_raw",
            tektite_runtime::sys_raw::tk_rt_tty_enter_raw as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_tty_restore",
            tektite_runtime::sys_raw::tk_rt_tty_restore as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_resolve_beneath_path",
            tektite_runtime::sys_raw::tk_rt_sys_resolve_beneath_path as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_lstat_mode",
            tektite_runtime::sys_raw::tk_rt_fs_lstat_mode as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_lstat_size",
            tektite_runtime::sys_raw::tk_rt_fs_lstat_size as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_lstat_mtime",
            tektite_runtime::sys_raw::tk_rt_fs_lstat_mtime as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_lstat_atime",
            tektite_runtime::sys_raw::tk_rt_fs_lstat_atime as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_lstat_ctime",
            tektite_runtime::sys_raw::tk_rt_fs_lstat_ctime as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_lstat_ino",
            tektite_runtime::sys_raw::tk_rt_fs_lstat_ino as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_lstat_nlink",
            tektite_runtime::sys_raw::tk_rt_fs_lstat_nlink as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_lstat_uid",
            tektite_runtime::sys_raw::tk_rt_fs_lstat_uid as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_lstat_gid",
            tektite_runtime::sys_raw::tk_rt_fs_lstat_gid as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_truncate",
            tektite_runtime::sys_raw::tk_rt_fs_truncate as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_utimes",
            tektite_runtime::sys_raw::tk_rt_fs_utimes as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_link",
            tektite_runtime::sys_raw::tk_rt_fs_link as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_fsync",
            tektite_runtime::sys_raw::tk_rt_fs_fsync as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_chdir",
            tektite_runtime::sys_raw::tk_rt_fs_chdir as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_fs_statfs_json",
            tektite_runtime::sys_raw::tk_rt_fs_statfs_json as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_unshare",
            tektite_runtime::sys_raw::tk_rt_sys_unshare as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_write_id_maps",
            tektite_runtime::sys_raw::tk_rt_sys_write_id_maps as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_mount",
            tektite_runtime::sys_raw::tk_rt_sys_mount as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_umount",
            tektite_runtime::sys_raw::tk_rt_sys_umount as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_fuse_mount",
            tektite_runtime::sys_raw::tk_rt_sys_fuse_mount as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_tun_open",
            tektite_runtime::sys_raw::tk_rt_sys_tun_open as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_net_if_up",
            tektite_runtime::sys_raw::tk_rt_sys_net_if_up as *const u8,
        );
        jit_builder.symbol(
            "tk_rt_sys_net_route_default",
            tektite_runtime::sys_raw::tk_rt_sys_net_route_default as *const u8,
        );

        let mut module = jit_builder;

        let rt_ids = RtFuncIds {
            print_i64: declare_rt_fn(&mut module, "tk_rt_print_i64", &[types::I64], &[])?,
            print_f64: declare_rt_fn(&mut module, "tk_rt_print_f64", &[types::F64], &[])?,
            print_str: declare_rt_fn(
                &mut module,
                "tk_rt_print_str",
                &[types::I64, types::I64],
                &[],
            )?,
            assert: declare_rt_fn(&mut module, "tk_rt_assert", &[types::I64, types::I64], &[])?,
            assert_eq: declare_rt_fn(
                &mut module,
                "tk_rt_assert_eq_i64",
                &[types::I64, types::I64, types::I64],
                &[],
            )?,
            slice_eq_u8: declare_rt_fn(
                &mut module,
                "tk_rt_slice_eq_u8",
                &[types::I64, types::I64, types::I64, types::I64],
                &[types::I64],
            )?,
            clock_now: declare_rt_fn(&mut module, "tk_rt_clock_now_ns", &[], &[types::I64])?,
            clock_sleep: declare_rt_fn(&mut module, "tk_rt_clock_sleep_ns", &[types::I64], &[])?,
            rand_next: declare_rt_fn(&mut module, "tk_rt_rand_next_u64", &[], &[types::I64])?,
            trace_begin: declare_rt_fn(
                &mut module,
                "tk_rt_trace_begin",
                &[types::I64, types::I64],
                &[types::I64],
            )?,
            trace_end: declare_rt_fn(
                &mut module,
                "tk_rt_trace_end",
                &[types::I64, types::I64],
                &[],
            )?,
            parquet_vwap: declare_rt_fn(
                &mut module,
                "tk_rt_parquet_vwap",
                &[types::I64, types::I64, types::I64, types::I64, types::F64],
                &[types::I64],
            )?,
        };

        // Declare all MIR functions first so mutual/recursive calls work
        let mut funcs = BTreeMap::new();
        for f in &mir.functions {
            let sig = build_signature(mir, f, module.isa());
            let fid = module.declare_defined(&f.name, &sig)?;
            funcs.insert(f.name.clone(), fid);
        }

        // Register direct stdlib intrinsics into the JIT callee table so user `.tek` code
        // can call `blake3_i64`, `sqlite_seed_count`, `ns_new`, `par_sum`, `vec_search_count`, etc.
        let stdlib_intrinsics: &[(&str, &str, &[types::Type])] = &[
            ("blake3_i64", "tk_rt_blake3_i64", &[types::I64]),
            ("sha256_i64", "tk_rt_sha256_i64", &[types::I64]),
            ("csprng_i64", "tk_rt_csprng_i64", &[]),
            ("par_sum", "tk_rt_par_sum", &[types::I64]),
            (
                "vec_search_count",
                "tk_rt_vec_search_count",
                &[types::I64, types::I64],
            ),
            (
                "sqlite_seed_count",
                "tk_rt_sqlite_seed_count",
                &[types::I64],
            ),
            ("ns_new", "tk_rt_ns_new", &[]),
            (
                "ns_put_i64",
                "tk_rt_ns_put_i64",
                &[types::I64, types::I64, types::I64],
            ),
            ("ns_get_i64", "tk_rt_ns_get_i64", &[types::I64, types::I64]),
            ("vec_new", "tk_rt_vec_new", &[]),
            ("vec_push", "tk_rt_vec_push", &[types::I64, types::I64]),
            ("vec_get", "tk_rt_vec_get", &[types::I64, types::I64]),
            (
                "vec_set",
                "tk_rt_vec_set",
                &[types::I64, types::I64, types::I64],
            ),
            ("vec_len", "tk_rt_vec_len", &[types::I64]),
            ("vec_sum", "tk_rt_vec_sum", &[types::I64]),
            ("vec_sum_f64_bits", "tk_rt_vec_sum_f64_bits", &[types::I64]),
            ("vec_sort", "tk_rt_vec_sort", &[types::I64]),
            ("vec_sort_f64", "tk_rt_vec_sort_f64", &[types::I64]),
            ("vec_free", "tk_rt_vec_free", &[types::I64]),
            (
                "vec_with_capacity",
                "tk_rt_vec_with_capacity",
                &[types::I64],
            ),
            ("map_new", "tk_rt_map_new", &[]),
            (
                "map_with_capacity",
                "tk_rt_map_with_capacity",
                &[types::I64],
            ),
            ("buf_crc32", "tk_rt_buf_crc32", &[types::I64]),
            (
                "buf_crc32_range",
                "tk_rt_buf_crc32_range",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "slice_find_byte",
                "tk_rt_slice_find_byte",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "buf_find_any3",
                "tk_rt_buf_find_any3",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "slice_find_any3",
                "tk_rt_slice_find_any3",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "slice_parse_i64",
                "tk_rt_slice_parse_i64",
                &[types::I64, types::I64],
            ),
            (
                "slice_crc32",
                "tk_rt_slice_crc32",
                &[types::I64, types::I64],
            ),
            (
                "slice_eq_str",
                "tk_rt_slice_eq_str",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "slice_starts_with_str",
                "tk_rt_slice_starts_with_str",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "slice_to_str",
                "tk_rt_slice_to_str",
                &[types::I64, types::I64],
            ),
            (
                "map_set",
                "tk_rt_map_set",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "map_get",
                "tk_rt_map_get",
                &[types::I64, types::I64, types::I64],
            ),
            ("map_has", "tk_rt_map_has", &[types::I64, types::I64]),
            ("map_del", "tk_rt_map_del", &[types::I64, types::I64]),
            ("map_len", "tk_rt_map_len", &[types::I64]),
            ("map_free", "tk_rt_map_free", &[types::I64]),
            ("str_from_i64", "tk_rt_str_from_i64", &[types::I64]),
            (
                "str_from_f64_bits",
                "tk_rt_str_from_f64_bits",
                &[types::I64],
            ),
            ("str_len", "tk_rt_str_len", &[types::I64]),
            ("str_ptr", "tk_rt_str_ptr", &[types::I64]),
            ("str_concat", "tk_rt_str_concat", &[types::I64, types::I64]),
            ("str_eq", "tk_rt_str_eq", &[types::I64, types::I64]),
            ("str_blake3_i64", "tk_rt_str_blake3_i64", &[types::I64]),
            ("str_hash_i64", "tk_rt_str_hash_i64", &[types::I64]),
            (
                "str_fmt_spec",
                "tk_rt_str_fmt_spec",
                &[types::I64, types::I64, types::I64],
            ),
            ("str_free", "tk_rt_str_free", &[types::I64]),
            ("pipe_new", "tk_rt_pipe_new", &[types::I64]),
            (
                "pipe_write_i64",
                "tk_rt_pipe_write_i64",
                &[types::I64, types::I64],
            ),
            ("pipe_read_i64", "tk_rt_pipe_read_i64", &[types::I64]),
            (
                "rfork_attenuate",
                "tk_rt_rfork_attenuate",
                &[types::I64, types::I64],
            ),
            (
                "__tk_rt_str_intern",
                "tk_rt_str_intern",
                &[types::I64, types::I64],
            ),
            ("str_print", "tk_rt_str_print", &[types::I64]),
            (
                "str_contains",
                "tk_rt_str_contains",
                &[types::I64, types::I64],
            ),
            ("str_cmp", "tk_rt_str_cmp", &[types::I64, types::I64]),
            ("str_count", "tk_rt_str_count", &[types::I64, types::I64]),
            (
                "str_slice",
                "tk_rt_str_slice",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "fs_write_str",
                "tk_rt_fs_write_str",
                &[types::I64, types::I64],
            ),
            (
                "fs_append_str",
                "tk_rt_fs_append_str",
                &[types::I64, types::I64],
            ),
            ("fs_read_str", "tk_rt_fs_read_str", &[types::I64]),
            ("fs_exists_str", "tk_rt_fs_exists_str", &[types::I64]),
            ("sqlite_open_str", "tk_rt_sqlite_open_str", &[types::I64]),
            (
                "sqlite_exec_str",
                "tk_rt_sqlite_exec_str",
                &[types::I64, types::I64],
            ),
            (
                "sqlite_query_i64_str",
                "tk_rt_sqlite_query_i64_str",
                &[types::I64, types::I64],
            ),
            ("sqlite_close", "tk_rt_sqlite_close", &[types::I64]),
            (
                "ns_write_str",
                "tk_rt_ns_write_str",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "ns_read_str",
                "tk_rt_ns_read_str",
                &[types::I64, types::I64],
            ),
            (
                "json_get_str",
                "tk_rt_json_get_str",
                &[types::I64, types::I64],
            ),
            (
                "json_get_raw",
                "tk_rt_json_get_raw",
                &[types::I64, types::I64],
            ),
            ("json_arr_len", "tk_rt_json_arr_len", &[types::I64]),
            (
                "json_arr_get",
                "tk_rt_json_arr_get",
                &[types::I64, types::I64],
            ),
            (
                "json_get_i64",
                "tk_rt_json_get_i64",
                &[types::I64, types::I64],
            ),
            (
                "json_get_i64_or",
                "tk_rt_json_get_i64_or",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "json_get_f64_bits",
                "tk_rt_json_get_f64_bits",
                &[types::I64, types::I64, types::I64],
            ),
            ("json_has", "tk_rt_json_has", &[types::I64, types::I64]),
            (
                "parquet_writer_new",
                "tk_rt_parquet_writer_new",
                &[types::I64, types::I64],
            ),
            (
                "parquet_writer_push_i64",
                "tk_rt_parquet_writer_push_i64",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "parquet_writer_push_f64_bits",
                "tk_rt_parquet_writer_push_f64_bits",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "parquet_writer_push_str",
                "tk_rt_parquet_writer_push_str",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "parquet_writer_flush",
                "tk_rt_parquet_writer_flush",
                &[types::I64],
            ),
            (
                "parquet_writer_close",
                "tk_rt_parquet_writer_close",
                &[types::I64],
            ),
            (
                "parquet_writer_push_bool",
                "tk_rt_parquet_writer_push_bool",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "parquet_writer_push_null",
                "tk_rt_parquet_writer_push_null",
                &[types::I64, types::I64],
            ),
            (
                "parquet_read_json",
                "tk_rt_parquet_read_json",
                &[types::I64, types::I64],
            ),
            (
                "parquet_read_row_groups",
                "tk_rt_parquet_read_row_groups",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "parquet_metadata_json",
                "tk_rt_parquet_metadata_json",
                &[types::I64],
            ),
            (
                "df_read_parquet",
                "tk_rt_df_read_parquet",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "df_read_parquet_bytes",
                "tk_rt_df_read_parquet_bytes",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "df_read_parquet_row_groups",
                "tk_rt_df_read_parquet_row_groups",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "df_read_csv",
                "tk_rt_df_read_csv",
                &[types::I64, types::I64],
            ),
            (
                "df_read_jsonl",
                "tk_rt_df_read_jsonl",
                &[types::I64, types::I64],
            ),
            ("df_free", "tk_rt_df_free", &[types::I64]),
            ("df_row_count", "tk_rt_df_row_count", &[types::I64]),
            ("df_col_count", "tk_rt_df_col_count", &[types::I64]),
            ("df_schema_json", "tk_rt_df_schema_json", &[types::I64]),
            (
                "df_filter_cmp",
                "tk_rt_df_filter_cmp",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "df_hash_join",
                "tk_rt_df_hash_join",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "df_group_agg",
                "tk_rt_df_group_agg",
                &[types::I64, types::I64, types::I64],
            ),
            ("df_sort", "tk_rt_df_sort", &[types::I64, types::I64]),
            (
                "df_slice",
                "tk_rt_df_slice",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "df_col_stats",
                "tk_rt_df_col_stats",
                &[types::I64, types::I64],
            ),
            (
                "df_to_arrow_ipc_buf",
                "tk_rt_df_to_arrow_ipc_buf",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "df_col_is_null",
                "tk_rt_df_col_is_null",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "df_col_i64",
                "tk_rt_df_col_i64",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "df_col_f64_bits",
                "tk_rt_df_col_f64_bits",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "df_col_str",
                "tk_rt_df_col_str",
                &[types::I64, types::I64, types::I64],
            ),
            ("df_new_empty", "tk_rt_df_new_empty", &[]),
            (
                "df_add_col_i64_arr",
                "tk_rt_df_add_col_i64_arr",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "df_add_col_f64_arr",
                "tk_rt_df_add_col_f64_arr",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "df_add_col_str_svec",
                "tk_rt_df_add_col_str_svec",
                &[types::I64, types::I64, types::I64],
            ),
            ("df_col_idx", "tk_rt_df_col_idx", &[types::I64, types::I64]),
            (
                "df_col_to_arr_i64",
                "tk_rt_df_col_to_arr_i64",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "df_col_to_arr_f64",
                "tk_rt_df_col_to_arr_f64",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "web_ws_set_timeout",
                "tk_rt_web_ws_set_timeout",
                &[types::I64, types::I64],
            ),
            (
                "lz4_compress_buf",
                "tk_rt_lz4_compress_buf",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "lz4_decompress_buf",
                "tk_rt_lz4_decompress_buf",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            ("buf_from_bytes", "tk_rt_buf_from_bytes", &[types::I64]),
            (
                "bytes_from_buf",
                "tk_rt_bytes_from_buf",
                &[types::I64, types::I64, types::I64],
            ),
            ("sys_open_url", "tk_rt_sys_open_url", &[types::I64]),
            ("dl_open", "tk_rt_dl_open", &[types::I64]),
            ("dl_sym", "tk_rt_dl_sym", &[types::I64, types::I64]),
            ("dl_close", "tk_rt_dl_close", &[types::I64]),
            ("dl_error", "tk_rt_dl_error", &[]),
            (
                "web_ws_send_bin",
                "tk_rt_web_ws_send_bin",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "web_ws_recv_buf",
                "tk_rt_web_ws_recv_buf",
                &[types::I64, types::I64],
            ),
            (
                "base64_encode_buf",
                "tk_rt_base64_encode_buf",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "base64_decode_to_buf",
                "tk_rt_base64_decode_to_buf",
                &[types::I64, types::I64],
            ),
            (
                "json_kv_i64",
                "tk_rt_json_kv_i64",
                &[types::I64, types::I64],
            ),
            ("http_get_status", "tk_rt_http_get_status", &[types::I64]),
            ("http_get_body", "tk_rt_http_get_body", &[types::I64]),
            ("cli_arg_count", "tk_rt_cli_arg_count", &[]),
            ("cli_arg", "tk_rt_cli_arg", &[types::I64]),
            (
                "__assert_ne_i64",
                "tk_rt_assert_ne_i64",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "__assert_gt_i64",
                "tk_rt_assert_gt_i64",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "__assert_lt_i64",
                "tk_rt_assert_lt_i64",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "__assert_str_eq",
                "tk_rt_assert_str_eq",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "__assert_contains",
                "tk_rt_assert_contains",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "__assert_snapshot",
                "tk_rt_assert_snapshot",
                &[types::I64, types::I64, types::I64],
            ),
            ("test_seed", "tk_rt_test_seed", &[]),
            ("test_tempdir", "tk_rt_test_tempdir", &[]),
            (
                "test_path_join",
                "tk_rt_test_path_join",
                &[types::I64, types::I64],
            ),
            (
                "test_run_cmd",
                "tk_rt_test_run_cmd",
                &[types::I64, types::I64],
            ),
            (
                "test_run_tek",
                "tk_rt_test_run_tek",
                &[types::I64, types::I64],
            ),
            (
                "test_build_and_exec",
                "tk_rt_test_build_and_exec",
                &[types::I64, types::I64],
            ),
            ("test_proc_exit", "tk_rt_test_proc_exit", &[types::I64]),
            ("test_proc_stdout", "tk_rt_test_proc_stdout", &[types::I64]),
            ("test_proc_stderr", "tk_rt_test_proc_stderr", &[types::I64]),
            ("test_http_start", "tk_rt_test_http_start", &[]),
            (
                "test_http_url",
                "tk_rt_test_http_url",
                &[types::I64, types::I64],
            ),
            (
                "test_http_post_status",
                "tk_rt_test_http_post_status",
                &[types::I64, types::I64],
            ),
            (
                "test_http_post_body",
                "tk_rt_test_http_post_body",
                &[types::I64, types::I64],
            ),
            (
                "test_mock_http",
                "tk_rt_test_mock_http",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "test_mock_fs",
                "tk_rt_test_mock_fs",
                &[types::I64, types::I64],
            ),
            ("test_mock_reset", "tk_rt_test_mock_reset", &[]),
            (
                "test_fuzz_i64",
                "tk_rt_test_fuzz_i64",
                &[types::I64, types::I64],
            ),
            ("__cov_hit", "tk_rt_cov_hit", &[types::I64]),
            (
                "__frame_push",
                "tk_rt_frame_push",
                &[types::I64, types::I64],
            ),
            ("__frame_pop", "tk_rt_frame_pop", &[]),
            (
                "__enum_make",
                "tk_rt_enum_make",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            ("__enum_tag", "tk_rt_enum_tag", &[types::I64]),
            (
                "__enum_field",
                "tk_rt_enum_field",
                &[types::I64, types::I64],
            ),
            ("__obj_new", "tk_rt_obj_new", &[types::I64]),
            ("__obj_get", "tk_rt_obj_get", &[types::I64, types::I64]),
            (
                "__obj_set",
                "tk_rt_obj_set",
                &[types::I64, types::I64, types::I64],
            ),
            ("bytes_new", "tk_rt_bytes_new", &[]),
            ("bytes_from_str", "tk_rt_bytes_from_str", &[types::I64]),
            ("bytes_to_str", "tk_rt_bytes_to_str", &[types::I64]),
            ("bytes_len", "tk_rt_bytes_len", &[types::I64]),
            (
                "bytes_push_u8",
                "tk_rt_bytes_push_u8",
                &[types::I64, types::I64],
            ),
            (
                "bytes_push_u16_le",
                "tk_rt_bytes_push_u16_le",
                &[types::I64, types::I64],
            ),
            (
                "bytes_push_u16_be",
                "tk_rt_bytes_push_u16_be",
                &[types::I64, types::I64],
            ),
            (
                "bytes_push_u32_le",
                "tk_rt_bytes_push_u32_le",
                &[types::I64, types::I64],
            ),
            (
                "bytes_push_u32_be",
                "tk_rt_bytes_push_u32_be",
                &[types::I64, types::I64],
            ),
            (
                "bytes_push_u64_le",
                "tk_rt_bytes_push_u64_le",
                &[types::I64, types::I64],
            ),
            (
                "bytes_push_bytes",
                "tk_rt_bytes_push_bytes",
                &[types::I64, types::I64],
            ),
            (
                "bytes_get_u8",
                "tk_rt_bytes_get_u8",
                &[types::I64, types::I64],
            ),
            (
                "bytes_set_u8",
                "tk_rt_bytes_set_u8",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "bytes_read_u16_le",
                "tk_rt_bytes_read_u16_le",
                &[types::I64, types::I64],
            ),
            (
                "bytes_read_u16_be",
                "tk_rt_bytes_read_u16_be",
                &[types::I64, types::I64],
            ),
            (
                "bytes_read_u32_le",
                "tk_rt_bytes_read_u32_le",
                &[types::I64, types::I64],
            ),
            (
                "bytes_read_u32_be",
                "tk_rt_bytes_read_u32_be",
                &[types::I64, types::I64],
            ),
            (
                "bytes_read_u64_le",
                "tk_rt_bytes_read_u64_le",
                &[types::I64, types::I64],
            ),
            (
                "bytes_slice",
                "tk_rt_bytes_slice",
                &[types::I64, types::I64, types::I64],
            ),
            ("bytes_eq", "tk_rt_bytes_eq", &[types::I64, types::I64]),
            ("bytes_free", "tk_rt_bytes_free", &[types::I64]),
            ("sys_getpid", "tk_rt_sys_getpid", &[]),
            ("sys_getuid", "tk_rt_sys_getuid", &[]),
            (
                "sys_resolve_beneath",
                "tk_rt_sys_resolve_beneath",
                &[types::I64, types::I64],
            ),
            ("sys_userns_available", "tk_rt_sys_userns_available", &[]),
            ("sys_tun_available", "tk_rt_sys_tun_available", &[]),
            (
                "sys_mount_9p_cmd",
                "tk_rt_sys_mount_9p_cmd",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "sys_pty_exec",
                "tk_rt_sys_pty_exec",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            ("chan_new", "tk_rt_chan_new", &[types::I64]),
            ("chan_send", "tk_rt_chan_send", &[types::I64, types::I64]),
            (
                "chan_try_send",
                "tk_rt_chan_try_send",
                &[types::I64, types::I64],
            ),
            ("chan_recv", "tk_rt_chan_recv", &[types::I64]),
            ("chan_try_recv", "tk_rt_chan_try_recv", &[types::I64]),
            (
                "chan_select2",
                "tk_rt_chan_select2",
                &[types::I64, types::I64],
            ),
            ("chan_len", "tk_rt_chan_len", &[types::I64]),
            ("chan_close", "tk_rt_chan_close", &[types::I64]),
            ("mux_new", "tk_rt_mux_new", &[]),
            (
                "mux_open",
                "tk_rt_mux_open",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "mux_send_bytes",
                "tk_rt_mux_send_bytes",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "mux_recv_bytes",
                "tk_rt_mux_recv_bytes",
                &[types::I64, types::I64],
            ),
            (
                "mux_send_control",
                "tk_rt_mux_send_control",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            ("mux_poll_control", "tk_rt_mux_poll_control", &[types::I64]),
            ("mux_credit", "tk_rt_mux_credit", &[types::I64, types::I64]),
            (
                "mux_replenish",
                "tk_rt_mux_replenish",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "mux_close_stream",
                "tk_rt_mux_close_stream",
                &[types::I64, types::I64],
            ),
            (
                "ninep_l_serve_local",
                "tk_rt_ninep_l_serve_local",
                &[types::I64],
            ),
            (
                "ninep_l_serve_nix_closure",
                "tk_rt_ninep_l_serve_nix_closure",
                &[types::I64, types::I64],
            ),
            ("ninep_l_port", "tk_rt_ninep_l_port", &[types::I64]),
            (
                "ninep_l_read_str",
                "tk_rt_ninep_l_read_str",
                &[types::I64, types::I64],
            ),
            (
                "ninep_l_stat_size",
                "tk_rt_ninep_l_stat_size",
                &[types::I64, types::I64],
            ),
            (
                "ninep_l_readdir_count",
                "tk_rt_ninep_l_readdir_count",
                &[types::I64, types::I64],
            ),
            ("ninep_l_stop", "tk_rt_ninep_l_stop", &[types::I64]),
            (
                "l3_build_udp",
                "tk_rt_l3_build_udp",
                &[types::I64, types::I64, types::I64],
            ),
            ("l3_verify_ipv4", "tk_rt_l3_verify_ipv4", &[types::I64]),
            ("l3_udp_dst_port", "tk_rt_l3_udp_dst_port", &[types::I64]),
            (
                "l3_udp_payload_str",
                "tk_rt_l3_udp_payload_str",
                &[types::I64],
            ),
            (
                "l3_udp_echo_roundtrip",
                "tk_rt_l3_udp_echo_roundtrip",
                &[types::I64],
            ),
            ("ws_encode_text", "tk_rt_ws_encode_text", &[types::I64]),
            ("ws_decode_text", "tk_rt_ws_decode_text", &[types::I64]),
            (
                "k8s_ephemeral_patch",
                "tk_rt_k8s_ephemeral_patch",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "__drop_handle",
                "tk_rt_drop_handle",
                &[types::I64, types::I64],
            ),
            ("rt_live_handles", "tk_rt_live_handles", &[]),
            ("rt_mem_stats", "tk_rt_mem_stats", &[types::I64]),
            ("__obj_free", "tk_rt_obj_free", &[types::I64]),
            ("__enum_free", "tk_rt_enum_free", &[types::I64]),
            ("soa_new", "tk_rt_soa_new", &[types::I64, types::I64]),
            ("skeymap_new", "tk_rt_skeymap_new", &[]),
            (
                "skeymap_with_capacity",
                "tk_rt_skeymap_with_capacity",
                &[types::I64],
            ),
            (
                "skeymap_set",
                "tk_rt_skeymap_set",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "skeymap_get",
                "tk_rt_skeymap_get",
                &[types::I64, types::I64],
            ),
            (
                "skeymap_has",
                "tk_rt_skeymap_has",
                &[types::I64, types::I64],
            ),
            (
                "skeymap_del",
                "tk_rt_skeymap_del",
                &[types::I64, types::I64],
            ),
            ("skeymap_len", "tk_rt_skeymap_len", &[types::I64]),
            ("skeymap_free", "tk_rt_skeymap_free", &[types::I64]),
            ("soa_push1", "tk_rt_soa_push1", &[types::I64, types::I64]),
            (
                "soa_push2",
                "tk_rt_soa_push2",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "soa_push3",
                "tk_rt_soa_push3",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "soa_push4",
                "tk_rt_soa_push4",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "soa_get",
                "tk_rt_soa_get",
                &[types::I64, types::I64, types::I64],
            ),
            ("soa_len", "tk_rt_soa_len", &[types::I64]),
            ("soa_free", "tk_rt_soa_free", &[types::I64]),
            ("vec_pop", "tk_rt_vec_pop", &[types::I64]),
            ("str_from_bool", "tk_rt_str_from_bool", &[types::I64]),
            ("str_trim", "tk_rt_str_trim", &[types::I64]),
            (
                "str_starts_with",
                "tk_rt_str_starts_with",
                &[types::I64, types::I64],
            ),
            (
                "str_ends_with",
                "tk_rt_str_ends_with",
                &[types::I64, types::I64],
            ),
            (
                "str_split_count",
                "tk_rt_str_split_count",
                &[types::I64, types::I64],
            ),
            (
                "str_split_get",
                "tk_rt_str_split_get",
                &[types::I64, types::I64, types::I64],
            ),
            ("str_to_i64", "tk_rt_str_to_i64", &[types::I64, types::I64]),
            (
                "str_to_f64_bits",
                "tk_rt_str_to_f64_bits",
                &[types::I64, types::I64],
            ),
            (
                "str_replace",
                "tk_rt_str_replace",
                &[types::I64, types::I64, types::I64],
            ),
            ("eprint_str", "tk_rt_eprint_str", &[types::I64]),
            ("env_get", "tk_rt_env_get", &[types::I64]),
            ("env_has", "tk_rt_env_has", &[types::I64]),
            ("cwd_str", "tk_rt_cwd_str", &[]),
            ("stdin_read_line", "tk_rt_stdin_read_line", &[]),
            ("fs_remove", "tk_rt_fs_remove", &[types::I64]),
            ("fs_mkdir_all", "tk_rt_fs_mkdir_all", &[types::I64]),
            (
                "sqlite_query_str",
                "tk_rt_sqlite_query_str",
                &[types::I64, types::I64],
            ),
            (
                "sqlite_query_rows_str",
                "tk_rt_sqlite_query_rows_str",
                &[types::I64, types::I64],
            ),
            (
                "sqlite_query_json",
                "tk_rt_sqlite_query_json",
                &[types::I64, types::I64],
            ),
            (
                "sqlite_prepare",
                "tk_rt_sqlite_prepare",
                &[types::I64, types::I64],
            ),
            (
                "sqlite_bind_i64",
                "tk_rt_sqlite_bind_i64",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "sqlite_bind_f64_bits",
                "tk_rt_sqlite_bind_f64_bits",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "sqlite_bind_str",
                "tk_rt_sqlite_bind_str",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "sqlite_bind_buf",
                "tk_rt_sqlite_bind_buf",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "sqlite_col_to_buf",
                "tk_rt_sqlite_col_to_buf",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "sqlite_bind_null",
                "tk_rt_sqlite_bind_null",
                &[types::I64, types::I64],
            ),
            ("sqlite_step", "tk_rt_sqlite_step", &[types::I64]),
            ("sqlite_col_count", "tk_rt_sqlite_col_count", &[types::I64]),
            (
                "sqlite_col_type",
                "tk_rt_sqlite_col_type",
                &[types::I64, types::I64],
            ),
            (
                "sqlite_col_i64",
                "tk_rt_sqlite_col_i64",
                &[types::I64, types::I64],
            ),
            (
                "sqlite_col_f64_bits",
                "tk_rt_sqlite_col_f64_bits",
                &[types::I64, types::I64],
            ),
            (
                "sqlite_col_str",
                "tk_rt_sqlite_col_str",
                &[types::I64, types::I64],
            ),
            ("sqlite_reset", "tk_rt_sqlite_reset", &[types::I64]),
            ("sqlite_finalize", "tk_rt_sqlite_finalize", &[types::I64]),
            (
                "sqlite_stmt_query_json",
                "tk_rt_sqlite_stmt_query_json",
                &[types::I64],
            ),
            ("sys_install_signals", "tk_rt_sys_install_signals", &[]),
            ("sys_poll_signal", "tk_rt_sys_poll_signal", &[]),
            ("sys_tty_cols", "tk_rt_sys_tty_cols", &[]),
            ("sys_tty_rows", "tk_rt_sys_tty_rows", &[]),
            (
                "sys_poll_fd",
                "tk_rt_sys_poll_fd",
                &[types::I64, types::I64],
            ),
            (
                "proc_exec_stdout",
                "tk_rt_proc_exec_stdout",
                &[types::I64, types::I64],
            ),
            (
                "proc_exec_code",
                "tk_rt_proc_exec_code",
                &[types::I64, types::I64],
            ),
            (
                "proc_spawn_pipe",
                "tk_rt_proc_spawn_pipe",
                &[types::I64, types::I64],
            ),
            (
                "proc_write_line",
                "tk_rt_proc_write_line",
                &[types::I64, types::I64],
            ),
            ("proc_read_line", "tk_rt_proc_read_line", &[types::I64]),
            ("proc_wait", "tk_rt_proc_wait", &[types::I64]),
            ("sys_nix_closure", "tk_rt_sys_nix_closure", &[types::I64]),
            (
                "sys_write_resolv_conf",
                "tk_rt_sys_write_resolv_conf",
                &[types::I64, types::I64],
            ),
            ("mux_serve_tcp", "tk_rt_mux_serve_tcp", &[types::I64]),
            ("mux_tcp_port", "tk_rt_mux_tcp_port", &[types::I64]),
            (
                "mux_tcp_roundtrip",
                "tk_rt_mux_tcp_roundtrip",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            ("mux_tcp_stop", "tk_rt_mux_tcp_stop", &[types::I64]),
            ("sys_mount_tier", "tk_rt_sys_mount_tier", &[]),
            (
                "sys_mount_9p_direct",
                "tk_rt_sys_mount_9p_direct",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "sys_materialize_closure",
                "tk_rt_sys_materialize_closure",
                &[types::I64, types::I64, types::I64],
            ),
            ("mux_serve_stdio", "tk_rt_mux_serve_stdio", &[]),
            (
                "mux_stdio_roundtrip",
                "tk_rt_mux_stdio_roundtrip",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "l3_tcp_echo_roundtrip",
                "tk_rt_l3_tcp_echo_roundtrip",
                &[types::I64],
            ),
            (
                "k8s_kubeconfig_server",
                "tk_rt_k8s_kubeconfig_server",
                &[types::I64],
            ),
            (
                "cli_new",
                "tk_rt_cli_new",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "cli_subcmd",
                "tk_rt_cli_subcmd",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "cli_opt",
                "tk_rt_cli_opt",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "cli_int_opt",
                "tk_rt_cli_int_opt",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "cli_path_opt",
                "tk_rt_cli_path_opt",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "cli_flag",
                "tk_rt_cli_flag",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "cli_count_flag",
                "tk_rt_cli_count_flag",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "cli_pos",
                "tk_rt_cli_pos",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "cli_pos_multi",
                "tk_rt_cli_pos_multi",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "cli_env",
                "tk_rt_cli_env",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "cli_choices",
                "tk_rt_cli_choices",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "cli_required",
                "tk_rt_cli_required",
                &[types::I64, types::I64],
            ),
            ("cli_multi", "tk_rt_cli_multi", &[types::I64, types::I64]),
            (
                "cli_allow_passthrough",
                "tk_rt_cli_allow_passthrough",
                &[types::I64, types::I64],
            ),
            ("cli_parse", "tk_rt_cli_parse", &[types::I64]),
            (
                "cli_parse_or_exit",
                "tk_rt_cli_parse_or_exit",
                &[types::I64],
            ),
            (
                "cli_parse_argv",
                "tk_rt_cli_parse_argv",
                &[types::I64, types::I64],
            ),
            ("cli_handled", "tk_rt_cli_handled", &[types::I64]),
            ("cli_exit_code", "tk_rt_cli_exit_code", &[types::I64]),
            ("cli_subcommand", "tk_rt_cli_subcommand", &[types::I64]),
            ("cli_get", "tk_rt_cli_get", &[types::I64, types::I64]),
            (
                "cli_get_int",
                "tk_rt_cli_get_int",
                &[types::I64, types::I64],
            ),
            ("cli_has", "tk_rt_cli_has", &[types::I64, types::I64]),
            ("cli_count", "tk_rt_cli_count", &[types::I64, types::I64]),
            (
                "cli_passthrough_cmd",
                "tk_rt_cli_passthrough_cmd",
                &[types::I64],
            ),
            (
                "cli_passthrough_args",
                "tk_rt_cli_passthrough_args",
                &[types::I64],
            ),
            (
                "cli_passthrough_count",
                "tk_rt_cli_passthrough_count",
                &[types::I64],
            ),
            (
                "cli_passthrough_get",
                "tk_rt_cli_passthrough_get",
                &[types::I64, types::I64],
            ),
            ("cli_output", "tk_rt_cli_output", &[types::I64]),
            (
                "http_listen",
                "tk_rt_http_listen",
                &[types::I64, types::I64],
            ),
            ("http_port", "tk_rt_http_port", &[types::I64]),
            ("http_accept", "tk_rt_http_accept", &[types::I64]),
            ("http_req_method", "tk_rt_http_req_method", &[types::I64]),
            ("http_req_uri", "tk_rt_http_req_uri", &[types::I64]),
            (
                "http_req_headers_json",
                "tk_rt_http_req_headers_json",
                &[types::I64],
            ),
            ("http_req_body", "tk_rt_http_req_body", &[types::I64]),
            (
                "http_respond",
                "tk_rt_http_respond",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            ("http_close", "tk_rt_http_close", &[types::I64]),
            ("http_fetch_body", "tk_rt_http_fetch_body", &[types::I64]),
            (
                "http_client_request",
                "tk_rt_http_client_request",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "http_client_post",
                "tk_rt_http_client_post",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "http_client_fetch",
                "tk_rt_http_client_fetch",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            ("http_resp_status", "tk_rt_http_resp_status", &[types::I64]),
            (
                "http_resp_headers_json",
                "tk_rt_http_resp_headers_json",
                &[types::I64],
            ),
            (
                "http_resp_header",
                "tk_rt_http_resp_header",
                &[types::I64, types::I64],
            ),
            ("http_resp_body", "tk_rt_http_resp_body", &[types::I64]),
            ("http_resp_free", "tk_rt_http_resp_free", &[types::I64]),
            (
                "http_stream_open",
                "tk_rt_http_stream_open",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "http_stream_status",
                "tk_rt_http_stream_status",
                &[types::I64],
            ),
            ("http_stream_eof", "tk_rt_http_stream_eof", &[types::I64]),
            (
                "http_stream_read_sse",
                "tk_rt_http_stream_read_sse",
                &[types::I64],
            ),
            (
                "http_stream_close",
                "tk_rt_http_stream_close",
                &[types::I64],
            ),
            (
                "web_route_id",
                "tk_rt_web_route_id",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "web_match_id",
                "tk_rt_web_match_id",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "web_router_route_id",
                "tk_rt_web_route_id",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "web_router_match_id",
                "tk_rt_web_match_id",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "web_router_add_id",
                "tk_rt_web_router_add_id",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "web_router_match_buf",
                "tk_rt_web_router_match_buf",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "tektite_build_project",
                "tk_rt_tektite_build_project",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            ("web_params_json", "tk_rt_web_params_json", &[]),
            ("regex_compile", "tk_rt_regex_compile", &[types::I64]),
            (
                "regex_is_match",
                "tk_rt_regex_is_match",
                &[types::I64, types::I64],
            ),
            ("regex_find", "tk_rt_regex_find", &[types::I64, types::I64]),
            (
                "regex_find_bounds",
                "tk_rt_regex_find_bounds",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "regex_find_bounds_buf",
                "tk_rt_regex_find_bounds_buf",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "regex_find_bounds_anchored_buf",
                "tk_rt_regex_find_bounds_anchored_buf",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "regex_find_all_bounds_buf",
                "tk_rt_regex_find_all_bounds_buf",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "regex_captures_bounds_buf",
                "tk_rt_regex_captures_bounds_buf",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "regex_captures_bounds_anchored_buf",
                "tk_rt_regex_captures_bounds_anchored_buf",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "regex_replace_all_buf",
                "tk_rt_regex_replace_all_buf",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "regex_is_match_buf",
                "tk_rt_regex_is_match_buf",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "regex_captures_json",
                "tk_rt_regex_captures_json",
                &[types::I64, types::I64],
            ),
            (
                "regex_find_all_json",
                "tk_rt_regex_find_all_json",
                &[types::I64, types::I64],
            ),
            (
                "regex_replace",
                "tk_rt_regex_replace",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "regex_replace_all",
                "tk_rt_regex_replace_all",
                &[types::I64, types::I64, types::I64],
            ),
            ("regex_free", "tk_rt_regex_free", &[types::I64]),
            (
                "__closure_new",
                "tk_rt_closure_new",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "__closure_env_set",
                "tk_rt_closure_env_set",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "__closure_env_get",
                "tk_rt_closure_env_get",
                &[types::I64, types::I64],
            ),
            ("__closure_call0", "tk_rt_closure_call0", &[types::I64]),
            (
                "__closure_call1",
                "tk_rt_closure_call1",
                &[types::I64, types::I64],
            ),
            (
                "__closure_call2",
                "tk_rt_closure_call2",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "__closure_call3",
                "tk_rt_closure_call3",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            ("closure_free", "tk_rt_closure_free", &[types::I64]),
            ("atomic_new", "tk_rt_atomic_new", &[types::I64]),
            ("atomic_load", "tk_rt_atomic_load", &[types::I64]),
            (
                "atomic_store",
                "tk_rt_atomic_store",
                &[types::I64, types::I64],
            ),
            ("atomic_add", "tk_rt_atomic_add", &[types::I64, types::I64]),
            (
                "atomic_cas",
                "tk_rt_atomic_cas",
                &[types::I64, types::I64, types::I64],
            ),
            ("atomic_free", "tk_rt_atomic_free", &[types::I64]),
            ("mutex_new", "tk_rt_mutex_new", &[]),
            ("mutex_lock", "tk_rt_mutex_lock", &[types::I64]),
            ("mutex_unlock", "tk_rt_mutex_unlock", &[types::I64]),
            ("mutex_free", "tk_rt_mutex_free", &[types::I64]),
            ("rwlock_new", "tk_rt_rwlock_new", &[]),
            ("rwlock_read_lock", "tk_rt_rwlock_read_lock", &[types::I64]),
            (
                "rwlock_read_unlock",
                "tk_rt_rwlock_read_unlock",
                &[types::I64],
            ),
            (
                "rwlock_write_lock",
                "tk_rt_rwlock_write_lock",
                &[types::I64],
            ),
            (
                "rwlock_write_unlock",
                "tk_rt_rwlock_write_unlock",
                &[types::I64],
            ),
            ("rwlock_free", "tk_rt_rwlock_free", &[types::I64]),
            ("sync_chan_new", "tk_rt_sync_chan_new", &[types::I64]),
            (
                "sync_chan_send",
                "tk_rt_sync_chan_send",
                &[types::I64, types::I64],
            ),
            ("sync_chan_recv", "tk_rt_sync_chan_recv", &[types::I64]),
            (
                "sync_chan_try_recv",
                "tk_rt_sync_chan_try_recv",
                &[types::I64, types::I64],
            ),
            ("sync_chan_close", "tk_rt_sync_chan_close", &[types::I64]),
            ("sync_chan_free", "tk_rt_sync_chan_free", &[types::I64]),
            (
                "__thread_spawn_closure",
                "tk_rt_thread_spawn_closure",
                &[types::I64, types::I64],
            ),
            (
                "__thread_spawn_fn",
                "tk_rt_thread_spawn_fn",
                &[types::I64, types::I64],
            ),
            ("thread_join", "tk_rt_thread_join", &[types::I64]),
            ("time_utc_rfc3339", "tk_rt_time_utc_rfc3339", &[]),
            ("time_sleep_ms", "tk_rt_time_sleep_ms", &[types::I64]),
            ("json_escape", "tk_rt_json_escape", &[types::I64]),
            (
                "data_flatten_metrics",
                "tk_rt_data_flatten_metrics",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "sys_shutdown_requested",
                "tk_rt_sys_shutdown_requested",
                &[],
            ),
            (
                "http_serve_fn",
                "tk_rt_http_serve_fn",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "bg_interval_start",
                "tk_rt_bg_interval_start",
                &[types::I64, types::I64],
            ),
            ("bg_interval_stop", "tk_rt_bg_interval_stop", &[types::I64]),
            ("smap_new", "tk_rt_smap_new", &[]),
            ("smap_named", "tk_rt_smap_named", &[types::I64]),
            (
                "smap_set",
                "tk_rt_smap_set",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "smap_set_i64",
                "tk_rt_smap_set_i64",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "smap_inc",
                "tk_rt_smap_inc",
                &[types::I64, types::I64, types::I64],
            ),
            ("smap_get", "tk_rt_smap_get", &[types::I64, types::I64]),
            (
                "smap_get_i64",
                "tk_rt_smap_get_i64",
                &[types::I64, types::I64],
            ),
            ("smap_has", "tk_rt_smap_has", &[types::I64, types::I64]),
            ("smap_del", "tk_rt_smap_del", &[types::I64, types::I64]),
            ("smap_len", "tk_rt_smap_len", &[types::I64]),
            (
                "smap_key_at",
                "tk_rt_smap_key_at",
                &[types::I64, types::I64],
            ),
            (
                "smap_val_at",
                "tk_rt_smap_val_at",
                &[types::I64, types::I64],
            ),
            (
                "smap_val_i64_at",
                "tk_rt_smap_val_i64_at",
                &[types::I64, types::I64],
            ),
            ("smap_free", "tk_rt_smap_free", &[types::I64]),
            ("shared_str_new", "tk_rt_shared_str_new", &[types::I64]),
            (
                "shared_str_set",
                "tk_rt_shared_str_set",
                &[types::I64, types::I64],
            ),
            ("shared_str_get", "tk_rt_shared_str_get", &[types::I64]),
            ("cli_argv0", "tk_rt_cli_argv0", &[]),
            (
                "sys_on_signal",
                "tk_rt_sys_on_signal",
                &[types::I64, types::I64],
            ),
            (
                "sys_ignore_signal",
                "tk_rt_sys_ignore_signal",
                &[types::I64],
            ),
            ("sys_kill", "tk_rt_sys_kill", &[types::I64, types::I64]),
            ("sys_signal_name", "tk_rt_sys_signal_name", &[types::I64]),
            ("svec_new", "tk_rt_svec_new", &[]),
            ("svec_push", "tk_rt_svec_push", &[types::I64, types::I64]),
            ("svec_get", "tk_rt_svec_get", &[types::I64, types::I64]),
            (
                "svec_set",
                "tk_rt_svec_set",
                &[types::I64, types::I64, types::I64],
            ),
            ("svec_len", "tk_rt_svec_len", &[types::I64]),
            ("svec_sort", "tk_rt_svec_sort", &[types::I64]),
            (
                "svec_sort_numeric",
                "tk_rt_svec_sort_numeric",
                &[types::I64],
            ),
            ("svec_reverse", "tk_rt_svec_reverse", &[types::I64]),
            ("svec_dedup", "tk_rt_svec_dedup", &[types::I64]),
            ("svec_join", "tk_rt_svec_join", &[types::I64, types::I64]),
            (
                "svec_write_stdout",
                "tk_rt_svec_write_stdout",
                &[types::I64],
            ),
            ("svec_free", "tk_rt_svec_free", &[types::I64]),
            ("stdout_write", "tk_rt_stdout_write", &[types::I64]),
            ("stderr_write", "tk_rt_stderr_write", &[types::I64]),
            ("stdout_flush", "tk_rt_stdout_flush", &[]),
            ("io_isatty", "tk_rt_io_isatty", &[types::I64]),
            ("io_open_read", "tk_rt_io_open_read", &[types::I64]),
            ("io_open_stdin", "tk_rt_io_open_stdin", &[]),
            (
                "io_open_write",
                "tk_rt_io_open_write",
                &[types::I64, types::I64],
            ),
            ("io_read_line", "tk_rt_io_read_line", &[types::I64]),
            ("io_read_lines", "tk_rt_io_read_lines", &[types::I64]),
            ("io_eof", "tk_rt_io_eof", &[types::I64]),
            (
                "io_read_chunk",
                "tk_rt_io_read_chunk",
                &[types::I64, types::I64],
            ),
            (
                "io_write_str",
                "tk_rt_io_write_str",
                &[types::I64, types::I64],
            ),
            (
                "io_write_bytes",
                "tk_rt_io_write_bytes",
                &[types::I64, types::I64],
            ),
            (
                "io_write_stdout_bytes",
                "tk_rt_io_write_stdout_bytes",
                &[types::I64],
            ),
            (
                "io_copy_to_stdout",
                "tk_rt_io_copy_to_stdout",
                &[types::I64],
            ),
            ("io_wc_stream", "tk_rt_io_wc_stream", &[types::I64]),
            (
                "io_grep_stream",
                "tk_rt_io_grep_stream",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            ("io_close", "tk_rt_io_close", &[types::I64]),
            ("fs_readdir", "tk_rt_fs_readdir", &[types::I64]),
            ("fs_walk", "tk_rt_fs_walk", &[types::I64]),
            ("fs_stat_size", "tk_rt_fs_stat_size", &[types::I64]),
            ("fs_stat_mode", "tk_rt_fs_stat_mode", &[types::I64]),
            ("fs_stat_mtime", "tk_rt_fs_stat_mtime", &[types::I64]),
            ("fs_stat_is_dir", "tk_rt_fs_stat_is_dir", &[types::I64]),
            ("fs_stat_is_file", "tk_rt_fs_stat_is_file", &[types::I64]),
            (
                "fs_stat_is_symlink",
                "tk_rt_fs_stat_is_symlink",
                &[types::I64],
            ),
            ("fs_stat_uid", "tk_rt_fs_stat_uid", &[types::I64]),
            ("fs_stat_gid", "tk_rt_fs_stat_gid", &[types::I64]),
            ("fs_stat_nlink", "tk_rt_fs_stat_nlink", &[types::I64]),
            ("fs_mode_str", "tk_rt_fs_mode_str", &[types::I64]),
            ("fs_mtime_str", "tk_rt_fs_mtime_str", &[types::I64]),
            ("fs_copy", "tk_rt_fs_copy", &[types::I64, types::I64]),
            ("fs_rename", "tk_rt_fs_rename", &[types::I64, types::I64]),
            (
                "fs_remove_dir_all",
                "tk_rt_fs_remove_dir_all",
                &[types::I64],
            ),
            ("fs_chmod", "tk_rt_fs_chmod", &[types::I64, types::I64]),
            ("fs_symlink", "tk_rt_fs_symlink", &[types::I64, types::I64]),
            ("fs_readlink", "tk_rt_fs_readlink", &[types::I64]),
            ("fs_realpath", "tk_rt_fs_realpath", &[types::I64]),
            ("sys_username", "tk_rt_sys_username", &[types::I64]),
            ("sys_groupname", "tk_rt_sys_groupname", &[types::I64]),
            ("env_list", "tk_rt_env_list", &[]),
            ("str_to_lower", "tk_rt_str_to_lower", &[types::I64]),
            ("str_to_upper", "tk_rt_str_to_upper", &[types::I64]),
            (
                "str_index_of",
                "tk_rt_str_index_of",
                &[types::I64, types::I64],
            ),
            (
                "str_byte_at",
                "tk_rt_str_byte_at",
                &[types::I64, types::I64],
            ),
            (
                "str_pad_left",
                "tk_rt_str_pad_left",
                &[types::I64, types::I64],
            ),
            (
                "str_pad_right",
                "tk_rt_str_pad_right",
                &[types::I64, types::I64],
            ),
            ("path_basename", "tk_rt_path_basename", &[types::I64]),
            ("path_dirname", "tk_rt_path_dirname", &[types::I64]),
            ("path_ext", "tk_rt_path_ext", &[types::I64]),
            ("path_join", "tk_rt_path_join", &[types::I64, types::I64]),
            ("glob_match", "tk_rt_glob_match", &[types::I64, types::I64]),
            ("sha256_str", "tk_rt_sha256_str", &[types::I64]),
            ("sha256_file", "tk_rt_sha256_file", &[types::I64]),
            ("sha256_files", "tk_rt_sha256_files", &[types::I64]),
            ("ushr", "tk_rt_ushr", &[types::I64, types::I64]),
            ("rotl32", "tk_rt_rotl32", &[types::I64, types::I64]),
            ("rotr32", "tk_rt_rotr32", &[types::I64, types::I64]),
            ("ctz64", "tk_rt_ctz64", &[types::I64]),
            ("clz64", "tk_rt_clz64", &[types::I64]),
            (
                "__register_callback",
                "tk_rt_register_callback",
                &[types::I64, types::I64],
            ),
            ("fs_rmdir", "tk_rt_fs_rmdir", &[types::I64]),
            ("unix_time_ms", "tk_rt_unix_time_ms", &[]),
            ("urandom_i64", "tk_rt_urandom_i64", &[]),
            ("buf_new", "tk_rt_buf_new", &[types::I64]),
            ("buf_free", "tk_rt_buf_free", &[types::I64]),
            ("buf_len", "tk_rt_buf_len", &[types::I64]),
            ("buf_ptr", "tk_rt_buf_ptr", &[types::I64]),
            (
                "buf_from_raw_ptr",
                "tk_rt_buf_from_raw_ptr",
                &[types::I64, types::I64],
            ),
            ("buf_get", "tk_rt_buf_get", &[types::I64, types::I64]),
            (
                "buf_set",
                "tk_rt_buf_set",
                &[types::I64, types::I64, types::I64],
            ),
            ("buf_push", "tk_rt_buf_push", &[types::I64, types::I64]),
            ("buf_clear", "tk_rt_buf_clear", &[types::I64]),
            ("buf_resize", "tk_rt_buf_resize", &[types::I64, types::I64]),
            (
                "buf_fill",
                "tk_rt_buf_fill",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "buf_copy_range",
                "tk_rt_buf_copy_range",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "buf_find_byte_range",
                "tk_rt_buf_find_byte_range",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "buf_find_bytes_range",
                "tk_rt_buf_find_bytes_range",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "buf_push_f64_bits",
                "tk_rt_buf_push_f64_bits",
                &[types::I64, types::I64],
            ),
            (
                "buf_parse_i64_range",
                "tk_rt_buf_parse_i64_range",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "buf_parse_f64_range_bits",
                "tk_rt_buf_parse_f64_range_bits",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "arr_dot_f64_range_bits",
                "tk_rt_arr_dot_f64_range_bits",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "buf_sha256_hex_range",
                "tk_rt_buf_sha256_hex_range",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "buf_push_buf",
                "tk_rt_buf_push_buf",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "buf_push_str",
                "tk_rt_buf_push_str",
                &[types::I64, types::I64],
            ),
            (
                "buf_push_i64",
                "tk_rt_buf_push_i64",
                &[types::I64, types::I64],
            ),
            (
                "buf_push_hex_u8",
                "tk_rt_buf_push_hex_u8",
                &[types::I64, types::I64],
            ),
            (
                "buf_read_u32_le",
                "tk_rt_buf_read_u32_le",
                &[types::I64, types::I64],
            ),
            (
                "buf_read_u32_be",
                "tk_rt_buf_read_u32_be",
                &[types::I64, types::I64],
            ),
            (
                "buf_read_u64_le",
                "tk_rt_buf_read_u64_le",
                &[types::I64, types::I64],
            ),
            (
                "buf_write_u32_le",
                "tk_rt_buf_write_u32_le",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "buf_write_u32_be",
                "tk_rt_buf_write_u32_be",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "buf_write_u64_le",
                "tk_rt_buf_write_u64_le",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "buf_find_byte",
                "tk_rt_buf_find_byte",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "buf_rfind_byte",
                "tk_rt_buf_rfind_byte",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "buf_count_byte",
                "tk_rt_buf_count_byte",
                &[types::I64, types::I64],
            ),
            (
                "buf_hash_fnv64",
                "tk_rt_buf_hash_fnv64",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "buf_hash_wyhash",
                "tk_rt_buf_hash_wyhash",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "buf_cmp",
                "tk_rt_buf_cmp",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "buf_find_sub",
                "tk_rt_buf_find_sub",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            ("buf_from_str", "tk_rt_buf_from_str", &[types::I64]),
            (
                "buf_to_str",
                "tk_rt_buf_to_str",
                &[types::I64, types::I64, types::I64],
            ),
            ("buf_read_file", "tk_rt_buf_read_file", &[types::I64]),
            (
                "buf_write_file",
                "tk_rt_buf_write_file",
                &[types::I64, types::I64],
            ),
            (
                "buf_readdir_typed",
                "tk_rt_buf_readdir_typed",
                &[types::I64, types::I64],
            ),
            ("buf_write_stdout", "tk_rt_buf_write_stdout", &[types::I64]),
            (
                "buf_reverse_range",
                "tk_rt_buf_reverse_range",
                &[types::I64, types::I64, types::I64],
            ),
            ("arr_new", "tk_rt_arr_new", &[types::I64]),
            ("arr_free", "tk_rt_arr_free", &[types::I64]),
            ("arr_len", "tk_rt_arr_len", &[types::I64]),
            ("arr_ptr", "tk_rt_arr_ptr", &[types::I64]),
            ("arr_raw_ptr", "tk_rt_arr_ptr", &[types::I64]),
            ("ptr_get", "tk_rt_ptr_get", &[types::I64, types::I64]),
            ("ptr_get_i64", "tk_rt_ptr_get", &[types::I64, types::I64]),
            (
                "ptr_set",
                "tk_rt_ptr_set",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "ptr_set_i64",
                "tk_rt_ptr_set",
                &[types::I64, types::I64, types::I64],
            ),
            ("ptr_get_u8", "tk_rt_ptr_get_u8", &[types::I64, types::I64]),
            (
                "ptr_set_u8",
                "tk_rt_ptr_set_u8",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "ptr_set_f64",
                "tk_rt_ptr_set_f64",
                &[types::I64, types::I64, types::F64],
            ),
            (
                "buf_to_lower",
                "tk_rt_buf_to_lower",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "buf_to_upper",
                "tk_rt_buf_to_upper",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "buf_xor_mask",
                "tk_rt_buf_xor_mask",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "buf_is_ascii",
                "tk_rt_buf_is_ascii",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "buf_utf8_validate",
                "tk_rt_buf_utf8_validate",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "arr_sum_i64",
                "tk_rt_arr_sum_i64",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "arr_min_i64",
                "tk_rt_arr_min_i64",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "arr_max_i64",
                "tk_rt_arr_max_i64",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "arr_axpy_f64",
                "tk_rt_arr_axpy_f64",
                &[
                    types::I64,
                    types::I64,
                    types::F64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "arr_add_f64",
                "tk_rt_arr_add_f64",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "arr_mul_f64",
                "tk_rt_arr_mul_f64",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "arr_matmul_f64",
                "tk_rt_arr_matmul_f64",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "buf_find_all_byte",
                "tk_rt_buf_find_all_byte",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "arr_sub_f64",
                "tk_rt_arr_sub_f64",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "arr_div_f64",
                "tk_rt_arr_div_f64",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "arr_fma_f64",
                "tk_rt_arr_fma_f64",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "arr_scale_f64",
                "tk_rt_arr_scale_f64",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::F64,
                    types::I64,
                ],
            ),
            (
                "arr_add_scalar_f64",
                "tk_rt_arr_add_scalar_f64",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::F64,
                    types::I64,
                ],
            ),
            (
                "arr_unary_f64",
                "tk_rt_arr_unary_f64",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "arr_filter_mask_f64",
                "tk_rt_arr_filter_mask_f64",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::F64,
                ],
            ),
            (
                "arr_gemm_f64",
                "tk_rt_arr_gemm_f64",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::F64,
                    types::F64,
                ],
            ),
            (
                "arr_sort_f64",
                "tk_rt_arr_sort_f64",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "arr_argsort_f64",
                "tk_rt_arr_argsort_f64",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "arr_take_f64",
                "tk_rt_arr_take_f64",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "arr_cmp_f64",
                "tk_rt_arr_cmp_f64",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "arr_cmp_scalar_f64",
                "tk_rt_arr_cmp_scalar_f64",
                &[types::I64, types::I64, types::F64, types::I64, types::I64],
            ),
            ("gpu_init", "tk_rt_gpu_init", &[]),
            ("gpu_free", "tk_rt_gpu_free", &[types::I64]),
            ("gpu_device_name", "tk_rt_gpu_device_name", &[types::I64]),
            ("jit_available", "tk_rt_jit_available", &[]),
            ("jit_ctx_new", "tk_rt_jit_ctx_new", &[types::I64]),
            ("jit_ctx_free", "tk_rt_jit_ctx_free", &[types::I64]),
            ("jit_last_error", "tk_rt_jit_last_error", &[types::I64]),
            (
                "jit_fn_begin",
                "tk_rt_jit_fn_begin",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "jit_fn_begin_sig",
                "tk_rt_jit_fn_begin_sig",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            ("jit_fn_finalize", "tk_rt_jit_fn_finalize", &[types::I64]),
            (
                "jit_fn_addr",
                "tk_rt_jit_fn_addr",
                &[types::I64, types::I64],
            ),
            (
                "jit_fn_code_ptr",
                "tk_rt_jit_fn_code_ptr",
                &[types::I64, types::I64],
            ),
            ("jit_block_new", "tk_rt_jit_block_new", &[types::I64]),
            (
                "jit_block_switch",
                "tk_rt_jit_block_switch",
                &[types::I64, types::I64],
            ),
            (
                "jit_block_seal",
                "tk_rt_jit_block_seal",
                &[types::I64, types::I64],
            ),
            ("jit_seal_all", "tk_rt_jit_seal_all", &[types::I64]),
            ("jit_param", "tk_rt_jit_param", &[types::I64, types::I64]),
            (
                "jit_var_new",
                "tk_rt_jit_var_new",
                &[types::I64, types::I64],
            ),
            (
                "jit_var_def",
                "tk_rt_jit_var_def",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "jit_var_use",
                "tk_rt_jit_var_use",
                &[types::I64, types::I64],
            ),
            ("jit_iconst", "tk_rt_jit_iconst", &[types::I64, types::I64]),
            ("jit_fconst", "tk_rt_jit_fconst", &[types::I64, types::F64]),
            (
                "jit_ibinop",
                "tk_rt_jit_ibinop",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "jit_ibinop_ovf",
                "tk_rt_jit_ibinop_ovf",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "jit_fbinop",
                "tk_rt_jit_fbinop",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "jit_funary",
                "tk_rt_jit_funary",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "jit_icmp",
                "tk_rt_jit_icmp",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "jit_fcmp",
                "tk_rt_jit_fcmp",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "jit_cast",
                "tk_rt_jit_cast",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "jit_select",
                "tk_rt_jit_select",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "jit_load",
                "tk_rt_jit_load",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "jit_store",
                "tk_rt_jit_store",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            ("jit_jump", "tk_rt_jit_jump", &[types::I64, types::I64]),
            (
                "jit_brif",
                "tk_rt_jit_brif",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "jit_call_helper0",
                "tk_rt_jit_call_helper0",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "jit_call_helper1",
                "tk_rt_jit_call_helper1",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "jit_call_helper2",
                "tk_rt_jit_call_helper2",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "jit_call_helper3",
                "tk_rt_jit_call_helper3",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "jit_call_helper4",
                "tk_rt_jit_call_helper4",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "jit_call_helper5",
                "tk_rt_jit_call_helper5",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "jit_call_helper6",
                "tk_rt_jit_call_helper6",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            ("jit_call_self0", "tk_rt_jit_call_self0", &[types::I64]),
            (
                "jit_call_self1",
                "tk_rt_jit_call_self1",
                &[types::I64, types::I64],
            ),
            (
                "jit_call_self2",
                "tk_rt_jit_call_self2",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "jit_call_self3",
                "tk_rt_jit_call_self3",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "jit_call_self4",
                "tk_rt_jit_call_self4",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "jit_call_self5",
                "tk_rt_jit_call_self5",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "jit_call_self6",
                "tk_rt_jit_call_self6",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            ("jit_fabs", "tk_rt_jit_fabs", &[types::I64, types::I64]),
            (
                "jit_call_fn0",
                "tk_rt_jit_call_fn0",
                &[types::I64, types::I64],
            ),
            (
                "jit_call_fn1",
                "tk_rt_jit_call_fn1",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "jit_call_fn2",
                "tk_rt_jit_call_fn2",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "jit_call_fn3",
                "tk_rt_jit_call_fn3",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "jit_call_fn4",
                "tk_rt_jit_call_fn4",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "jit_call_fn5",
                "tk_rt_jit_call_fn5",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "jit_call_fn6",
                "tk_rt_jit_call_fn6",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            ("jit_ret", "tk_rt_jit_ret", &[types::I64, types::I64]),
            ("jit_ret_void", "tk_rt_jit_ret_void", &[types::I64]),
            ("jit_call0", "tk_rt_jit_call0", &[types::I64, types::I64]),
            (
                "jit_call1",
                "tk_rt_jit_call1",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "jit_call2",
                "tk_rt_jit_call2",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "jit_call3",
                "tk_rt_jit_call3",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "jit_call4",
                "tk_rt_jit_call4",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "jit_call5",
                "tk_rt_jit_call5",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "jit_call6",
                "tk_rt_jit_call6",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "jit_call_ptr",
                "tk_rt_jit_call_ptr",
                &[types::I64, types::I64, types::I64],
            ),
            ("jit_call_ptr0", "tk_rt_jit_call_ptr0", &[types::I64]),
            (
                "jit_call_ptr1",
                "tk_rt_jit_call_ptr1",
                &[types::I64, types::I64],
            ),
            (
                "jit_call_ptr2",
                "tk_rt_jit_call_ptr2",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "jit_call_ptr3",
                "tk_rt_jit_call_ptr3",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "jit_call_ptr4",
                "tk_rt_jit_call_ptr4",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "jit_call_ptr5",
                "tk_rt_jit_call_ptr5",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "jit_call_ptr6",
                "tk_rt_jit_call_ptr6",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            ("gpu_backend_name", "tk_rt_gpu_backend_name", &[types::I64]),
            ("gpu_is_hardware", "tk_rt_gpu_is_hardware", &[types::I64]),
            (
                "gpu_buf_new",
                "tk_rt_gpu_buf_new",
                &[types::I64, types::I64],
            ),
            (
                "gpu_buf_from_arr_f32",
                "tk_rt_gpu_buf_from_arr_f32",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "gpu_buf_from_arr_f64",
                "tk_rt_gpu_buf_from_arr_f64",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "gpu_buf_from_arr_u64",
                "tk_rt_gpu_buf_from_arr_u64",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "gpu_buf_from_buf",
                "tk_rt_gpu_buf_from_buf",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "gpu_buf_read_to_arr_f32",
                "tk_rt_gpu_buf_read_to_arr_f32",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "gpu_buf_read_to_arr_f64",
                "tk_rt_gpu_buf_read_to_arr_f64",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "gpu_buf_read_to_arr_u64",
                "tk_rt_gpu_buf_read_to_arr_u64",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "gpu_buf_read_to_buf",
                "tk_rt_gpu_buf_read_to_buf",
                &[types::I64, types::I64, types::I64],
            ),
            ("gpu_buf_free", "tk_rt_gpu_buf_free", &[types::I64]),
            (
                "gpu_matmul_f32",
                "tk_rt_gpu_matmul_f32",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "gpu_dot_batch_f32",
                "tk_rt_gpu_dot_batch_f32",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "gpu_axpy_f32",
                "tk_rt_gpu_axpy_f32",
                &[types::I64, types::I64, types::F64, types::I64, types::I64],
            ),
            (
                "gpu_elementwise_f32",
                "tk_rt_gpu_elementwise_f32",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "gpu_kernel_wgsl",
                "tk_rt_gpu_kernel_wgsl",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "gpu_dispatch3",
                "tk_rt_gpu_dispatch3",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            ("gpu_kernel_free", "tk_rt_gpu_kernel_free", &[types::I64]),
            ("gpu_available", "tk_rt_gpu_available", &[]),
            ("gpu_sync", "tk_rt_gpu_sync", &[types::I64]),
            (
                "gpu_buf_upload",
                "tk_rt_gpu_buf_upload",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "gpu_buf_download",
                "tk_rt_gpu_buf_download",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "gpu_gemm_f64",
                "tk_rt_gpu_gemm_f64",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::F64,
                    types::F64,
                ],
            ),
            (
                "gpu_gemm_f32",
                "tk_rt_gpu_gemm_f32",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::F64,
                    types::F64,
                ],
            ),
            (
                "gpu_ewise_f64",
                "tk_rt_gpu_ewise_f64",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "gpu_fft_f64",
                "tk_rt_gpu_fft_f64",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "gpu_radix_sort_u64",
                "tk_rt_gpu_radix_sort_u64",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "gpu_dispatch",
                "tk_rt_gpu_dispatch",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            ("arr_get", "tk_rt_arr_get", &[types::I64, types::I64]),
            (
                "arr_set",
                "tk_rt_arr_set",
                &[types::I64, types::I64, types::I64],
            ),
            ("arr_push", "tk_rt_arr_push", &[types::I64, types::I64]),
            (
                "arr_push4",
                "tk_rt_arr_push4",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "arr_push5",
                "tk_rt_arr_push5",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "arr_alloc_slice",
                "tk_rt_arr_alloc_slice",
                &[types::I64, types::I64],
            ),
            ("arr_resize", "tk_rt_arr_resize", &[types::I64, types::I64]),
            ("arr_clear", "tk_rt_arr_clear", &[types::I64]),
            ("arr_sort", "tk_rt_arr_sort", &[types::I64]),
            (
                "fs_create_excl",
                "tk_rt_fs_create_excl",
                &[types::I64, types::I64],
            ),
            (
                "fs_mkdir_mode",
                "tk_rt_fs_mkdir_mode",
                &[types::I64, types::I64],
            ),
            ("fs_is_tty_fd", "tk_rt_fs_is_tty_fd", &[types::I64]),
            (
                "net_tcp_connect",
                "tk_rt_net_tcp_connect",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "net_unix_connect",
                "tk_rt_net_unix_connect",
                &[types::I64, types::I64],
            ),
            (
                "net_tcp_listen",
                "tk_rt_net_tcp_listen",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "net_tcp_accept",
                "tk_rt_net_tcp_accept",
                &[types::I64, types::I64],
            ),
            (
                "net_tcp_set_timeout",
                "tk_rt_net_tcp_set_timeout",
                &[types::I64, types::I64],
            ),
            (
                "net_read_buf",
                "tk_rt_net_read_buf",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "net_write_buf",
                "tk_rt_net_write_buf",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            ("net_close", "tk_rt_net_close", &[types::I64]),
            (
                "net_shutdown_write",
                "tk_rt_net_shutdown_write",
                &[types::I64],
            ),
            ("net_udp_socket", "tk_rt_net_udp_socket", &[types::I64]),
            (
                "net_udp_bind",
                "tk_rt_net_udp_bind",
                &[types::I64, types::I64],
            ),
            (
                "net_udp_send_to",
                "tk_rt_net_udp_send_to",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "net_udp_recv",
                "tk_rt_net_udp_recv",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "net_poll2",
                "tk_rt_net_poll2",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "net_tcp_listen_reuseport",
                "tk_rt_net_tcp_listen_reuseport",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "net_tcp_accept_nb",
                "tk_rt_net_tcp_accept_nb",
                &[types::I64],
            ),
            (
                "net_set_nonblock",
                "tk_rt_net_set_nonblock",
                &[types::I64, types::I64],
            ),
            (
                "net_read_buf_nb",
                "tk_rt_net_read_buf_nb",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "net_write_buf_nb",
                "tk_rt_net_write_buf_nb",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            ("net_poll_new", "tk_rt_net_poll_new", &[]),
            (
                "net_poll_add",
                "tk_rt_net_poll_add",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "net_poll_mod",
                "tk_rt_net_poll_mod",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "net_poll_del",
                "tk_rt_net_poll_del",
                &[types::I64, types::I64],
            ),
            (
                "net_poll_wait",
                "tk_rt_net_poll_wait",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            ("net_poll_free", "tk_rt_net_poll_free", &[types::I64]),
            ("net_peer_ip", "tk_rt_net_peer_ip", &[types::I64]),
            ("time_mono_us", "tk_rt_time_mono_us", &[]),
            (
                "crypto_random_buf",
                "tk_rt_crypto_random_buf",
                &[types::I64, types::I64],
            ),
            (
                "crypto_ct_eq_buf",
                "tk_rt_crypto_ct_eq_buf",
                &[types::I64, types::I64],
            ),
            (
                "crypto_sha256_buf",
                "tk_rt_crypto_sha256_buf",
                &[types::I64, types::I64],
            ),
            (
                "crypto_sha256_range",
                "tk_rt_crypto_sha256_range",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "crypto_hmac_sha256_range",
                "tk_rt_crypto_hmac_sha256_range",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "crypto_sha512_buf",
                "tk_rt_crypto_sha512_buf",
                &[types::I64, types::I64],
            ),
            (
                "crypto_sha3_256_buf",
                "tk_rt_crypto_sha3_256_buf",
                &[types::I64, types::I64],
            ),
            (
                "crypto_hmac_sha256_buf",
                "tk_rt_crypto_hmac_sha256_buf",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "crypto_x25519_keygen",
                "tk_rt_crypto_x25519_keygen",
                &[types::I64, types::I64],
            ),
            (
                "crypto_x25519_public",
                "tk_rt_crypto_x25519_public",
                &[types::I64, types::I64],
            ),
            (
                "crypto_x25519_dh",
                "tk_rt_crypto_x25519_dh",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "crypto_mlkem768_keygen",
                "tk_rt_crypto_mlkem768_keygen",
                &[types::I64, types::I64],
            ),
            (
                "crypto_mlkem768_encaps",
                "tk_rt_crypto_mlkem768_encaps",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "crypto_mlkem768_decaps",
                "tk_rt_crypto_mlkem768_decaps",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "crypto_ed25519_keygen",
                "tk_rt_crypto_ed25519_keygen",
                &[types::I64, types::I64],
            ),
            (
                "crypto_ed25519_public",
                "tk_rt_crypto_ed25519_public",
                &[types::I64, types::I64],
            ),
            (
                "crypto_ed25519_sign",
                "tk_rt_crypto_ed25519_sign",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "crypto_ed25519_verify",
                "tk_rt_crypto_ed25519_verify",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "crypto_p256_verify",
                "tk_rt_crypto_p256_verify",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "crypto_aead_seal",
                "tk_rt_crypto_aead_seal",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "crypto_aead_open",
                "tk_rt_crypto_aead_open",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "crypto_chacha20_xor",
                "tk_rt_crypto_chacha20_xor",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "crypto_poly1305_mac",
                "tk_rt_crypto_poly1305_mac",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "tls_connect",
                "tk_rt_tls_connect_jit",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "tls_set_timeout",
                "tk_rt_tls_set_timeout_jit",
                &[types::I64, types::I64],
            ),
            (
                "tls_write_buf",
                "tk_rt_tls_write_buf_jit",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "tls_read_buf",
                "tk_rt_tls_read_buf_jit",
                &[types::I64, types::I64, types::I64],
            ),
            ("tls_kx_group", "tk_rt_tls_kx_group_jit", &[types::I64]),
            ("tls_close", "tk_rt_tls_close_jit", &[types::I64]),
            ("tls_last_error", "tk_rt_tls_last_error_jit", &[]),
            ("sbuf_begin", "tk_rt_sbuf_begin", &[]),
            ("sbuf_push_str", "tk_rt_sbuf_push_str", &[types::I64]),
            ("sbuf_push_i64", "tk_rt_sbuf_push_i64", &[types::I64]),
            ("sbuf_push_bool", "tk_rt_sbuf_push_bool", &[types::I64]),
            ("sbuf_finish", "tk_rt_sbuf_finish", &[]),
            ("sbuf_write_stdout", "tk_rt_sbuf_write_stdout", &[]),
            (
                "sbuf_push_html_escape",
                "tk_rt_sbuf_push_html_escape",
                &[types::I64],
            ),
            (
                "sbuf_push_svec",
                "tk_rt_sbuf_push_svec",
                &[types::I64, types::I64],
            ),
            (
                "sbuf_push_svec_html",
                "tk_rt_sbuf_push_svec_html",
                &[types::I64, types::I64],
            ),
            ("io_sponge", "tk_rt_io_sponge", &[types::I64, types::I64]),
            ("io_ts", "tk_rt_io_ts", &[types::I64, types::I64]),
            (
                "io_combine",
                "tk_rt_io_combine",
                &[types::I64, types::I64, types::I64],
            ),
            ("io_isutf8", "tk_rt_io_isutf8", &[types::I64]),
            (
                "proc_chronic",
                "tk_rt_proc_chronic",
                &[types::I64, types::I64, types::I64],
            ),
            ("proc_ifne", "tk_rt_proc_ifne", &[types::I64, types::I64]),
            ("proc_pee", "tk_rt_proc_pee", &[types::I64]),
            (
                "proc_mispipe",
                "tk_rt_proc_mispipe",
                &[types::I64, types::I64],
            ),
            (
                "sys_errno_lookup",
                "tk_rt_sys_errno_lookup",
                &[types::I64, types::I64],
            ),
            (
                "proc_parallel",
                "tk_rt_proc_parallel",
                &[types::I64, types::I64, types::I64],
            ),
            ("swiss_which", "tk_rt_swiss_which", &[types::I64]),
            ("swiss_kill", "tk_rt_swiss_kill", &[types::I64]),
            ("swiss_xxd", "tk_rt_swiss_xxd", &[types::I64]),
            ("swiss_file", "tk_rt_swiss_file", &[types::I64]),
            ("swiss_ps", "tk_rt_swiss_ps", &[types::I64]),
            (
                "swiss_base_codec",
                "tk_rt_swiss_base_codec",
                &[types::I64, types::I64],
            ),
            ("swiss_dig", "tk_rt_swiss_dig", &[types::I64]),
            ("swiss_tr", "tk_rt_swiss_tr", &[types::I64]),
            ("swiss_tac", "tk_rt_swiss_tac", &[types::I64]),
            ("swiss_xargs", "tk_rt_swiss_xargs", &[types::I64]),
            ("swiss_du", "tk_rt_swiss_du", &[types::I64]),
            ("swiss_sleep", "tk_rt_swiss_sleep", &[types::I64]),
            ("swiss_touch", "tk_rt_swiss_touch", &[types::I64]),
            ("swiss_ln", "tk_rt_swiss_ln", &[types::I64]),
            ("swiss_realpath", "tk_rt_swiss_realpath", &[types::I64]),
            (
                "swiss_dispatch",
                "tk_rt_swiss_dispatch",
                &[types::I64, types::I64],
            ),
            (
                "swiss_applet_help",
                "tk_rt_swiss_applet_help",
                &[types::I64],
            ),
            (
                "swiss_install_symlinks",
                "tk_rt_swiss_install_symlinks",
                &[types::I64, types::I64],
            ),
            ("web_router_new", "tk_rt_web_router_new", &[]),
            (
                "web_route",
                "tk_rt_web_route",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "web_match",
                "tk_rt_web_match",
                &[types::I64, types::I64, types::I64],
            ),
            ("web_param", "tk_rt_web_param", &[types::I64]),
            ("web_query", "tk_rt_web_query", &[types::I64, types::I64]),
            ("web_header", "tk_rt_web_header", &[types::I64, types::I64]),
            ("web_cors_headers", "tk_rt_web_cors_headers", &[types::I64]),
            (
                "web_proxy_forward",
                "tk_rt_web_proxy_forward",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            ("web_listen", "tk_rt_web_listen", &[types::I64]),
            (
                "web_listen_tls",
                "tk_rt_web_listen_tls",
                &[types::I64, types::I64, types::I64],
            ),
            ("web_accept", "tk_rt_web_accept", &[types::I64, types::I64]),
            ("web_req_read", "tk_rt_web_req_read", &[types::I64]),
            (
                "web_req_field",
                "tk_rt_web_req_field",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "web_resp_send",
                "tk_rt_web_resp_send",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "web_resp_send_sbuf",
                "tk_rt_web_resp_send_sbuf",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            ("web_sse_begin", "tk_rt_web_sse_begin", &[types::I64]),
            (
                "web_sse_send",
                "tk_rt_web_sse_send",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "web_sse_subscribe",
                "tk_rt_web_sse_subscribe",
                &[types::I64, types::I64],
            ),
            (
                "web_hub_publish",
                "tk_rt_web_hub_publish",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "web_hub_subscribers",
                "tk_rt_web_hub_subscribers",
                &[types::I64],
            ),
            (
                "web_hub_bridge_redis",
                "tk_rt_web_hub_bridge_redis",
                &[types::I64, types::I64],
            ),
            (
                "web_hub_bridge_pg",
                "tk_rt_web_hub_bridge_pg",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            ("web_ws_accept", "tk_rt_web_ws_accept", &[types::I64]),
            ("web_ws_recv", "tk_rt_web_ws_recv", &[types::I64]),
            (
                "web_ws_send",
                "tk_rt_web_ws_send",
                &[types::I64, types::I64],
            ),
            ("web_conn_close", "tk_rt_web_conn_close", &[types::I64]),
            (
                "web_listener_close",
                "tk_rt_web_listener_close",
                &[types::I64],
            ),
            ("log_init", "tk_rt_log_init", &[types::I64, types::I64]),
            (
                "log_emit",
                "tk_rt_log_emit",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "cfg_load",
                "tk_rt_cfg_load",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "cfg_get",
                "tk_rt_cfg_get",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "cfg_get_i64",
                "tk_rt_cfg_get_i64",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "rate_limiter_new",
                "tk_rt_rate_limiter_new",
                &[types::I64, types::I64],
            ),
            (
                "rate_limiter_allow",
                "tk_rt_rate_limiter_allow",
                &[types::I64],
            ),
            (
                "rate_limiter_allow_key",
                "tk_rt_rate_limiter_allow_key",
                &[types::I64, types::I64],
            ),
            (
                "retry_backoff_ms",
                "tk_rt_retry_backoff_ms",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "cron_matches",
                "tk_rt_cron_matches",
                &[types::I64, types::I64],
            ),
            (
                "fs_watch_poll",
                "tk_rt_fs_watch_poll",
                &[types::I64, types::I64],
            ),
            ("redis_connect", "tk_rt_redis_connect", &[types::I64]),
            ("redis_cmd", "tk_rt_redis_cmd", &[types::I64, types::I64]),
            ("redis_close", "tk_rt_redis_close", &[types::I64]),
            (
                "pg_connect",
                "tk_rt_pg_connect",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            ("pg_query", "tk_rt_pg_query", &[types::I64, types::I64]),
            ("pg_close", "tk_rt_pg_close", &[types::I64]),
            ("tui_enter", "tk_rt_tui_enter", &[]),
            ("tui_leave", "tk_rt_tui_leave", &[]),
            ("tui_cols", "tk_rt_tui_cols", &[]),
            ("tui_rows", "tk_rt_tui_rows", &[]),
            ("tui_read_key", "tk_rt_tui_read_key", &[types::I64]),
            ("tui_poll_event", "tk_rt_tui_poll_event", &[types::I64]),
            ("tui_enable_mouse", "tk_rt_tui_enable_mouse", &[types::I64]),
            ("tui_set_title", "tk_rt_tui_set_title", &[types::I64]),
            ("tui_render", "tk_rt_tui_render", &[types::I64]),
            ("tui_render_diff", "tk_rt_tui_render_diff", &[types::I64]),
            (
                "tui_box",
                "tk_rt_tui_box",
                &[types::I64, types::I64, types::I64],
            ),
            ("tui_sparkline", "tk_rt_tui_sparkline", &[types::I64]),
            ("tui_bar", "tk_rt_tui_bar", &[types::I64, types::I64]),
            ("tui_sys_telemetry", "tk_rt_tui_sys_telemetry", &[]),
            (
                "auth_const_eq",
                "tk_rt_auth_const_eq",
                &[types::I64, types::I64],
            ),
            (
                "auth_hash_password",
                "tk_rt_auth_hash_password",
                &[types::I64],
            ),
            (
                "auth_verify_password",
                "tk_rt_auth_verify_password",
                &[types::I64, types::I64],
            ),
            (
                "auth_jwt_sign",
                "tk_rt_auth_jwt_sign",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "auth_jwt_verify",
                "tk_rt_auth_jwt_verify",
                &[types::I64, types::I64],
            ),
            (
                "auth_sign_cookie",
                "tk_rt_auth_sign_cookie",
                &[types::I64, types::I64],
            ),
            (
                "auth_verify_cookie",
                "tk_rt_auth_verify_cookie",
                &[types::I64, types::I64],
            ),
            ("auth_bearer", "tk_rt_auth_bearer", &[types::I64]),
            ("auth_basic_user", "tk_rt_auth_basic_user", &[types::I64]),
            ("auth_basic_pass", "tk_rt_auth_basic_pass", &[types::I64]),
            (
                "auth_has_role",
                "tk_rt_auth_has_role",
                &[types::I64, types::I64],
            ),
            (
                "auth_has_scope",
                "tk_rt_auth_has_scope",
                &[types::I64, types::I64],
            ),
            (
                "web_form_get",
                "tk_rt_web_form_get",
                &[types::I64, types::I64],
            ),
            (
                "web_cookie_get",
                "tk_rt_web_cookie_get",
                &[types::I64, types::I64],
            ),
            (
                "web_cookie_set",
                "tk_rt_web_cookie_set",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            ("web_html_escape", "tk_rt_web_html_escape", &[types::I64]),
            ("web_etag", "tk_rt_web_etag", &[types::I64]),
            (
                "web_json_get",
                "tk_rt_web_json_get",
                &[types::I64, types::I64],
            ),
            ("str_arena_mark", "tk_rt_str_arena_mark", &[]),
            ("str_arena_reset", "tk_rt_str_arena_reset", &[types::I64]),
            ("str_persist", "tk_rt_str_persist", &[types::I64]),
            (
                "web_resp_asset",
                "tk_rt_web_resp_asset",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "web_resp_asset_extra",
                "tk_rt_web_resp_asset_extra",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            ("web_asset_etag", "tk_rt_web_asset_etag", &[types::I64]),
            ("web_asset_mime", "tk_rt_web_asset_mime", &[types::I64]),
            (
                "web_asset_size",
                "tk_rt_web_asset_size",
                &[types::I64, types::I64],
            ),
            (
                "log_init_color",
                "tk_rt_log_init_color",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "web_spawn_workers",
                "tk_rt_web_spawn_workers",
                &[types::I64, types::I64, types::I64],
            ),
            ("web_budget_init", "tk_rt_web_budget_init", &[types::I64]),
            ("web_budget_take", "tk_rt_web_budget_take", &[]),
            ("web_served_count", "tk_rt_web_served_count", &[]),
            (
                "web_route_static",
                "tk_rt_web_route_static",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "web_route_asset_unauth",
                "tk_rt_web_route_asset_unauth",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "web_accept_dispatch",
                "tk_rt_web_accept_dispatch",
                &[types::I64, types::I64, types::I64],
            ),
            ("web_req_tag", "tk_rt_web_req_tag", &[types::I64]),
            (
                "web_resp_asset_conn",
                "tk_rt_web_resp_asset_conn",
                &[types::I64, types::I64],
            ),
            (
                "web_req_header",
                "tk_rt_web_req_header",
                &[types::I64, types::I64],
            ),
            (
                "web_req_cookie",
                "tk_rt_web_req_cookie",
                &[types::I64, types::I64],
            ),
            (
                "web_client_ip",
                "tk_rt_web_client_ip",
                &[types::I64, types::I64],
            ),
            (
                "web_resp_header",
                "tk_rt_web_resp_header",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "web_resp_cookie",
                "tk_rt_web_resp_cookie",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "web_resp_clear_cookie",
                "tk_rt_web_resp_clear_cookie",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "web_multipart_get",
                "tk_rt_web_multipart_get",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "web_multipart_filename",
                "tk_rt_web_multipart_filename",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "web_multipart_bytes",
                "tk_rt_web_multipart_bytes",
                &[types::I64, types::I64],
            ),
            (
                "web_resp_send_bytes",
                "tk_rt_web_resp_send_bytes",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "web_resp_send_buf",
                "tk_rt_web_resp_send_buf",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "web_req_body_bytes",
                "tk_rt_web_req_body_bytes",
                &[types::I64],
            ),
            (
                "web_set_max_body_bytes",
                "tk_rt_web_set_max_body_bytes",
                &[types::I64],
            ),
            (
                "auth_jwt_verify_rs256_jwk",
                "tk_rt_auth_jwt_verify_rs256_jwk",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "blake3_hex_buf",
                "tk_rt_blake3_hex_buf",
                &[types::I64, types::I64, types::I64],
            ),
            ("toml_to_json", "tk_rt_toml_to_json", &[types::I64]),
            (
                "web_ws_accept_duplex",
                "tk_rt_web_ws_accept_duplex",
                &[types::I64],
            ),
            (
                "ws_connect",
                "tk_rt_ws_connect",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "ws_send_text",
                "tk_rt_ws_send_text",
                &[types::I64, types::I64],
            ),
            (
                "ws_send_bin",
                "tk_rt_ws_send_bin",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "ws_send_ping",
                "tk_rt_ws_send_ping",
                &[types::I64, types::I64],
            ),
            (
                "ws_recv_buf",
                "tk_rt_ws_recv_buf",
                &[types::I64, types::I64, types::I64],
            ),
            ("ws_close", "tk_rt_ws_close", &[types::I64]),
            (
                "http_client_fetch_buf",
                "tk_rt_http_client_fetch_buf",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            ("webpush_vapid_keygen", "tk_rt_webpush_vapid_keygen", &[]),
            (
                "webpush_vapid_jwt",
                "tk_rt_webpush_vapid_jwt",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "webpush_encrypt",
                "tk_rt_webpush_encrypt",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "pty_spawn_env",
                "tk_rt_pty_spawn_env",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "auth_hash_password_argon2",
                "tk_rt_auth_hash_password_argon2",
                &[types::I64],
            ),
            ("auth_ed25519_keypair", "tk_rt_auth_ed25519_keypair", &[]),
            (
                "auth_jwt_sign_ed25519",
                "tk_rt_auth_jwt_sign_ed25519",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "auth_jwt_verify_ed25519",
                "tk_rt_auth_jwt_verify_ed25519",
                &[types::I64, types::I64],
            ),
            (
                "auth_csrf_token",
                "tk_rt_auth_csrf_token",
                &[types::I64, types::I64],
            ),
            (
                "auth_csrf_verify",
                "tk_rt_auth_csrf_verify",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "auth_webauthn_challenge",
                "tk_rt_auth_webauthn_challenge",
                &[],
            ),
            (
                "auth_webauthn_verify_register",
                "tk_rt_auth_webauthn_verify_register",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "auth_webauthn_verify_assert",
                "tk_rt_auth_webauthn_verify_assert",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "redis_pool_new",
                "tk_rt_redis_pool_new",
                &[types::I64, types::I64],
            ),
            (
                "redis_pool_cmd",
                "tk_rt_redis_pool_cmd",
                &[types::I64, types::I64],
            ),
            (
                "pg_pool_new",
                "tk_rt_pg_pool_new",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "pg_pool_query",
                "tk_rt_pg_pool_query",
                &[types::I64, types::I64],
            ),
            (
                "web_proxy_forward_safe",
                "tk_rt_web_proxy_forward_safe",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "auth_hash_password_argon2_params",
                "tk_rt_auth_hash_password_argon2_params",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "redis_cmd_args",
                "tk_rt_redis_cmd_args",
                &[types::I64, types::I64],
            ),
            (
                "redis_pool_cmd_args",
                "tk_rt_redis_pool_cmd_args",
                &[types::I64, types::I64],
            ),
            (
                "pg_query_params",
                "tk_rt_pg_query_params",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "pg_pool_query_params",
                "tk_rt_pg_pool_query_params",
                &[types::I64, types::I64, types::I64],
            ),
            // POSIX / Linux systems primitives (Groups 1-6)
            (
                "bytes_push_u64_be",
                "tk_rt_bytes_push_u64_be",
                &[types::I64, types::I64],
            ),
            (
                "bytes_read_u64_be",
                "tk_rt_bytes_read_u64_be",
                &[types::I64, types::I64],
            ),
            ("base64_encode", "tk_rt_base64_encode", &[types::I64]),
            ("base64_decode", "tk_rt_base64_decode", &[types::I64]),
            ("crypto_sha1_buf", "tk_rt_crypto_sha1_buf", &[types::I64]),
            ("tls_fd", "tk_rt_tls_fd_jit", &[types::I64]),
            ("net_socket_fd", "tk_rt_net_socket_fd", &[types::I64]),
            ("net_tcp_port", "tk_rt_net_tcp_port", &[types::I64]),
            ("__effect_push", "tk_rt_effect_push", &[types::I64]),
            ("__effect_pop", "tk_rt_effect_pop", &[types::I64]),
            ("task_scope_begin", "tk_rt_task_scope_begin", &[]),
            ("task_scope_end", "tk_rt_task_scope_end", &[types::I64]),
            (
                "task_spawn",
                "tk_rt_task_spawn",
                &[types::I64, types::I64, types::I64],
            ),
            ("task_cancel", "tk_rt_task_cancel", &[types::I64]),
            (
                "task_is_cancelled",
                "tk_rt_task_is_cancelled",
                &[types::I64],
            ),
            ("task_sleep_ms", "tk_rt_task_sleep_ms", &[types::I64]),
            (
                "task_race2",
                "tk_rt_task_race2",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            ("task_race2_winner", "tk_rt_task_race2_winner", &[]),
            ("task_virtual_now_ms", "tk_rt_task_virtual_now_ms", &[]),
            (
                "task_set_deterministic",
                "tk_rt_task_set_deterministic",
                &[types::I64],
            ),
            (
                "ui_app_new",
                "tk_rt_ui_app_new",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "ui_set_theme",
                "tk_rt_ui_set_theme",
                &[types::I64, types::I64],
            ),
            ("ui_begin_frame", "tk_rt_ui_begin_frame", &[types::I64]),
            ("ui_end_frame", "tk_rt_ui_end_frame", &[types::I64]),
            (
                "ui_col_begin",
                "tk_rt_ui_col_begin",
                &[types::I64, types::I64, types::I64],
            ),
            ("ui_col_end", "tk_rt_ui_col_end", &[types::I64]),
            (
                "ui_row_begin",
                "tk_rt_ui_row_begin",
                &[types::I64, types::I64, types::I64],
            ),
            ("ui_row_end", "tk_rt_ui_row_end", &[types::I64]),
            (
                "ui_card_begin",
                "tk_rt_ui_card_begin",
                &[types::I64, types::I64, types::I64],
            ),
            ("ui_card_end", "tk_rt_ui_card_end", &[types::I64]),
            ("ui_heading", "tk_rt_ui_heading", &[types::I64, types::I64]),
            ("ui_label", "tk_rt_ui_label", &[types::I64, types::I64]),
            (
                "ui_badge",
                "tk_rt_ui_badge",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "ui_button",
                "tk_rt_ui_button",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "ui_switch",
                "tk_rt_ui_switch",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "ui_progress",
                "tk_rt_ui_progress",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "ui_slider",
                "tk_rt_ui_slider",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "ui_slider_value",
                "tk_rt_ui_slider_value",
                &[types::I64, types::I64],
            ),
            (
                "ui_split_begin",
                "tk_rt_ui_split_begin",
                &[types::I64, types::I64, types::I64],
            ),
            ("ui_split_end", "tk_rt_ui_split_end", &[types::I64]),
            (
                "ui_tabs",
                "tk_rt_ui_tabs",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "ui_tab_active",
                "tk_rt_ui_tab_active",
                &[types::I64, types::I64],
            ),
            (
                "ui_checkbox",
                "tk_rt_ui_checkbox",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "ui_radio",
                "tk_rt_ui_radio",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "ui_kpi",
                "tk_rt_ui_kpi",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "ui_sparkline",
                "tk_rt_ui_sparkline",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "ui_table_begin",
                "tk_rt_ui_table_begin",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "ui_table_row",
                "tk_rt_ui_table_row",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            ("ui_table_end", "tk_rt_ui_table_end", &[types::I64]),
            (
                "ui_toast",
                "tk_rt_ui_toast",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "ui_hover_at",
                "tk_rt_ui_hover_at",
                &[types::I64, types::I64, types::I64],
            ),
            ("ui_hovered_id", "tk_rt_ui_hovered_id", &[types::I64]),
            ("ui_last_key", "tk_rt_ui_last_key", &[types::I64]),
            (
                "ui_resize",
                "tk_rt_ui_resize",
                &[types::I64, types::I64, types::I64],
            ),
            ("ui_width", "tk_rt_ui_width", &[types::I64]),
            ("ui_height", "tk_rt_ui_height", &[types::I64]),
            (
                "ui_input",
                "tk_rt_ui_input",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "ui_scroll_begin",
                "tk_rt_ui_scroll_begin",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            ("ui_scroll_end", "tk_rt_ui_scroll_end", &[types::I64]),
            (
                "ui_scroll_by",
                "tk_rt_ui_scroll_by",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "ui_focus_id",
                "tk_rt_ui_focus_id",
                &[types::I64, types::I64],
            ),
            ("ui_focused_id", "tk_rt_ui_focused_id", &[types::I64]),
            (
                "ui_type_text",
                "tk_rt_ui_type_text",
                &[types::I64, types::I64],
            ),
            ("ui_backspace", "tk_rt_ui_backspace", &[types::I64]),
            (
                "ui_input_value",
                "tk_rt_ui_input_value",
                &[types::I64, types::I64],
            ),
            (
                "dom_set_text",
                "tk_rt_dom_set_text",
                &[types::I64, types::I64],
            ),
            ("dom_get_text", "tk_rt_dom_get_text", &[types::I64]),
            (
                "dom_set_html",
                "tk_rt_dom_set_html",
                &[types::I64, types::I64],
            ),
            ("dom_get_html", "tk_rt_dom_get_html", &[types::I64]),
            (
                "dom_set_attr",
                "tk_rt_dom_set_attr",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "dom_set_value",
                "tk_rt_dom_set_value",
                &[types::I64, types::I64],
            ),
            ("dom_value", "tk_rt_dom_value", &[types::I64]),
            (
                "dom_add_class",
                "tk_rt_dom_add_class",
                &[types::I64, types::I64],
            ),
            (
                "dom_remove_class",
                "tk_rt_dom_remove_class",
                &[types::I64, types::I64],
            ),
            (
                "dom_on",
                "tk_rt_dom_on",
                &[types::I64, types::I64, types::I64],
            ),
            ("dom_fetch", "tk_rt_dom_fetch", &[types::I64, types::I64]),
            (
                "dom_post",
                "tk_rt_dom_post",
                &[types::I64, types::I64, types::I64],
            ),
            ("dom_focus", "tk_rt_dom_focus", &[types::I64]),
            ("dom_log", "tk_rt_dom_log", &[types::I64]),
            ("dom_state_get", "tk_rt_dom_state_get", &[types::I64]),
            (
                "dom_state_set",
                "tk_rt_dom_state_set",
                &[types::I64, types::I64],
            ),
            ("dom_str_get", "tk_rt_dom_str_get", &[types::I64]),
            (
                "dom_str_set",
                "tk_rt_dom_str_set",
                &[types::I64, types::I64],
            ),
            ("dom_boot_js", "tk_rt_dom_boot_js", &[types::I64]),
            ("dom_ui_css", "tk_rt_dom_ui_css", &[]),
            ("dom_brand_svg", "tk_rt_dom_brand_svg", &[]),
            ("dom_reset", "tk_rt_dom_reset", &[]),
            ("dom_escape_html", "tk_rt_dom_escape_html", &[types::I64]),
            ("dom_url_encode", "tk_rt_dom_url_encode", &[types::I64]),
            ("dom_http_status", "tk_rt_dom_http_status", &[]),
            ("dom_is_online", "tk_rt_dom_is_online", &[]),
            ("dom_storage_get", "tk_rt_dom_storage_get", &[types::I64]),
            (
                "dom_storage_set",
                "tk_rt_dom_storage_set",
                &[types::I64, types::I64],
            ),
            (
                "dom_queue_sync",
                "tk_rt_dom_queue_sync",
                &[types::I64, types::I64, types::I64],
            ),
            ("dom_sync_pending", "tk_rt_dom_sync_pending", &[]),
            ("dom_sync_now", "tk_rt_dom_sync_now", &[]),
            ("dom_set_online", "tk_rt_dom_set_online", &[types::I64]),
            (
                "dom_set_http_status",
                "tk_rt_dom_set_http_status",
                &[types::I64],
            ),
            (
                "dom_set_class",
                "tk_rt_dom_set_class",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "dom_set_visible",
                "tk_rt_dom_set_visible",
                &[types::I64, types::I64],
            ),
            (
                "dom_on_delegate",
                "tk_rt_dom_on_delegate",
                &[types::I64, types::I64, types::I64],
            ),
            ("dom_event_action", "tk_rt_dom_event_action", &[]),
            ("dom_event_id", "tk_rt_dom_event_id", &[]),
            (
                "dom_set_event",
                "tk_rt_dom_set_event",
                &[types::I64, types::I64],
            ),
            ("dom_route", "tk_rt_dom_route", &[]),
            ("dom_navigate", "tk_rt_dom_navigate", &[types::I64]),
            (
                "dom_store_put",
                "tk_rt_dom_store_put",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "dom_store_get",
                "tk_rt_dom_store_get",
                &[types::I64, types::I64],
            ),
            (
                "dom_store_del",
                "tk_rt_dom_store_del",
                &[types::I64, types::I64],
            ),
            ("dom_store_len", "tk_rt_dom_store_len", &[types::I64]),
            (
                "dom_store_id_at",
                "tk_rt_dom_store_id_at",
                &[types::I64, types::I64],
            ),
            ("dom_store_clear", "tk_rt_dom_store_clear", &[types::I64]),
            (
                "dom_store_load_json",
                "tk_rt_dom_store_load_json",
                &[types::I64, types::I64],
            ),
            (
                "dom_store_sort",
                "tk_rt_dom_store_sort",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "dom_store_filter",
                "tk_rt_dom_store_filter",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "dom_store_view_id_at",
                "tk_rt_dom_store_view_id_at",
                &[types::I64, types::I64],
            ),
            (
                "dom_store_field",
                "tk_rt_dom_store_field",
                &[types::I64, types::I64, types::I64],
            ),
            ("dom_copy_text", "tk_rt_dom_copy_text", &[types::I64]),
            ("dom_now_us", "tk_rt_dom_now_us", &[]),
            (
                "dom_sse_open",
                "tk_rt_dom_sse_open",
                &[types::I64, types::I64],
            ),
            ("dom_sse_close", "tk_rt_dom_sse_close", &[]),
            (
                "dom_webauthn_supported",
                "tk_rt_dom_webauthn_supported",
                &[],
            ),
            (
                "dom_webauthn_create",
                "tk_rt_dom_webauthn_create",
                &[types::I64, types::I64],
            ),
            (
                "dom_webauthn_get",
                "tk_rt_dom_webauthn_get",
                &[types::I64, types::I64],
            ),
            (
                "dom_patch_html",
                "tk_rt_dom_patch_html",
                &[types::I64, types::I64],
            ),
            ("dom_html_patch", "tk_rt_dom_html_patch", &[types::I64]),
            (
                "dom_append_text",
                "tk_rt_dom_append_text",
                &[types::I64, types::I64],
            ),
            (
                "dom_scroll_bottom",
                "tk_rt_dom_scroll_bottom",
                &[types::I64, types::I64],
            ),
            (
                "dom_is_near_bottom",
                "tk_rt_dom_is_near_bottom",
                &[types::I64],
            ),
            (
                "dom_post_stream",
                "tk_rt_dom_post_stream",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            ("dom_stream_abort", "tk_rt_dom_stream_abort", &[]),
            (
                "dom_request_frame",
                "tk_rt_dom_request_frame",
                &[types::I64],
            ),
            ("dom_set_theme", "tk_rt_dom_set_theme", &[types::I64]),
            ("dom_get_theme", "tk_rt_dom_get_theme", &[]),
            (
                "dom_set_timeout",
                "tk_rt_dom_set_timeout",
                &[types::I64, types::I64],
            ),
            (
                "dom_set_interval",
                "tk_rt_dom_set_interval",
                &[types::I64, types::I64],
            ),
            ("dom_clear_timer", "tk_rt_dom_clear_timer", &[types::I64]),
            ("dom_checked", "tk_rt_dom_checked", &[types::I64]),
            (
                "dom_set_checked",
                "tk_rt_dom_set_checked",
                &[types::I64, types::I64],
            ),
            ("dom_event_key", "tk_rt_dom_event_key", &[]),
            (
                "dom_popover_open",
                "tk_rt_dom_popover_open",
                &[types::I64, types::I64, types::I64],
            ),
            ("dom_popover_close", "tk_rt_dom_popover_close", &[]),
            (
                "dom_file_bind",
                "tk_rt_dom_file_bind",
                &[types::I64, types::I64],
            ),
            (
                "dom_upload",
                "tk_rt_dom_upload",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "dom_download_text",
                "tk_rt_dom_download_text",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "dom_dnd_bind",
                "tk_rt_dom_dnd_bind",
                &[types::I64, types::I64],
            ),
            (
                "dom_json_get",
                "tk_rt_dom_json_get",
                &[types::I64, types::I64],
            ),
            (
                "dom_toast",
                "tk_rt_dom_toast",
                &[types::I64, types::I64, types::I64],
            ),
            ("dom_toast_pos", "tk_rt_dom_toast_pos", &[types::I64]),
            ("dom_last_toast", "tk_rt_dom_last_toast", &[]),
            (
                "dom_confirm",
                "tk_rt_dom_confirm",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            ("dom_html_begin", "tk_rt_dom_html_begin", &[]),
            ("dom_html_push", "tk_rt_dom_html_push", &[types::I64]),
            (
                "dom_html_push_esc",
                "tk_rt_dom_html_push_esc",
                &[types::I64],
            ),
            ("dom_html_commit", "tk_rt_dom_html_commit", &[types::I64]),
            ("ui_divider", "tk_rt_ui_divider", &[types::I64]),
            ("ui_spacer", "tk_rt_ui_spacer", &[types::I64, types::I64]),
            (
                "ui_click_at",
                "tk_rt_ui_click_at",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "ui_click_id",
                "tk_rt_ui_click_id",
                &[types::I64, types::I64],
            ),
            (
                "ui_widget_bounds_x",
                "tk_rt_ui_widget_bounds_x",
                &[types::I64, types::I64],
            ),
            (
                "ui_widget_bounds_y",
                "tk_rt_ui_widget_bounds_y",
                &[types::I64, types::I64],
            ),
            (
                "ui_last_event_kind",
                "tk_rt_ui_last_event_kind",
                &[types::I64],
            ),
            ("ui_last_event_id", "tk_rt_ui_last_event_id", &[types::I64]),
            ("ui_widget_count", "tk_rt_ui_widget_count", &[types::I64]),
            (
                "ui_pixel_at",
                "tk_rt_ui_pixel_at",
                &[types::I64, types::I64, types::I64],
            ),
            ("ui_encode_png", "tk_rt_ui_encode_png", &[types::I64]),
            (
                "ui_save_png",
                "tk_rt_ui_save_png",
                &[types::I64, types::I64],
            ),
            ("ui_export_svg", "tk_rt_ui_export_svg", &[types::I64]),
            ("ui_window_open", "tk_rt_ui_window_open", &[types::I64]),
            (
                "ui_window_present",
                "tk_rt_ui_window_present",
                &[types::I64],
            ),
            (
                "ui_window_poll_event",
                "tk_rt_ui_window_poll_event",
                &[types::I64, types::I64],
            ),
            ("ui_window_close", "tk_rt_ui_window_close", &[types::I64]),
            ("ui_app_free", "tk_rt_ui_app_free", &[types::I64]),
            ("img_new", "tk_rt_img_new", &[types::I64, types::I64]),
            ("img_width", "tk_rt_img_width", &[types::I64]),
            ("img_height", "tk_rt_img_height", &[types::I64]),
            ("img_fill", "tk_rt_img_fill", &[types::I64, types::I64]),
            (
                "img_set_pixel",
                "tk_rt_img_set_pixel",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "img_get_pixel",
                "tk_rt_img_get_pixel",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "img_fill_rect",
                "tk_rt_img_fill_rect",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "img_fill_circle",
                "tk_rt_img_fill_circle",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "img_draw_line",
                "tk_rt_img_draw_line",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "img_resize",
                "tk_rt_img_resize",
                &[types::I64, types::I64, types::I64],
            ),
            ("img_encode_png", "tk_rt_img_encode_png", &[types::I64]),
            ("img_decode_png", "tk_rt_img_decode_png", &[types::I64]),
            (
                "img_save_png",
                "tk_rt_img_save_png",
                &[types::I64, types::I64],
            ),
            ("img_load_png", "tk_rt_img_load_png", &[types::I64]),
            ("img_encode_bmp", "tk_rt_img_encode_bmp", &[types::I64]),
            ("img_encode_ppm", "tk_rt_img_encode_ppm", &[types::I64]),
            ("img_free", "tk_rt_img_free", &[types::I64]),
            ("audio_new", "tk_rt_audio_new", &[types::I64, types::I64]),
            ("audio_len", "tk_rt_audio_len", &[types::I64]),
            (
                "audio_sample_rate",
                "tk_rt_audio_sample_rate",
                &[types::I64],
            ),
            (
                "audio_gen_sine",
                "tk_rt_audio_gen_sine",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "audio_gen_square",
                "tk_rt_audio_gen_square",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "audio_mix",
                "tk_rt_audio_mix",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "audio_apply_adsr",
                "tk_rt_audio_apply_adsr",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            ("audio_peak", "tk_rt_audio_peak", &[types::I64]),
            ("audio_encode_wav", "tk_rt_audio_encode_wav", &[types::I64]),
            ("audio_decode_wav", "tk_rt_audio_decode_wav", &[types::I64]),
            (
                "audio_save_wav",
                "tk_rt_audio_save_wav",
                &[types::I64, types::I64],
            ),
            ("audio_load_wav", "tk_rt_audio_load_wav", &[types::I64]),
            ("audio_free", "tk_rt_audio_free", &[types::I64]),
            ("svg_new", "tk_rt_svg_new", &[types::I64, types::I64]),
            (
                "svg_rect",
                "tk_rt_svg_rect",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "svg_circle",
                "tk_rt_svg_circle",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "svg_line",
                "tk_rt_svg_line",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            (
                "svg_text",
                "tk_rt_svg_text",
                &[
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                    types::I64,
                ],
            ),
            ("svg_to_str", "tk_rt_svg_to_str", &[types::I64]),
            ("svg_free", "tk_rt_svg_free", &[types::I64]),
            ("yaml_to_json", "tk_rt_yaml_to_json", &[types::I64]),
            ("json_to_yaml", "tk_rt_json_to_yaml", &[types::I64]),
            ("yaml_get", "tk_rt_yaml_get", &[types::I64, types::I64]),
            ("cbor_encode_json", "tk_rt_cbor_encode_json", &[types::I64]),
            ("cbor_decode_json", "tk_rt_cbor_decode_json", &[types::I64]),
            (
                "msgpack_encode_json",
                "tk_rt_msgpack_encode_json",
                &[types::I64],
            ),
            (
                "msgpack_decode_json",
                "tk_rt_msgpack_decode_json",
                &[types::I64],
            ),
            ("md_to_html", "tk_rt_md_to_html", &[types::I64]),
            ("lz4_compress", "tk_rt_lz4_compress", &[types::I64]),
            ("lz4_decompress", "tk_rt_lz4_decompress", &[types::I64]),
            ("zip_new", "tk_rt_zip_new", &[]),
            (
                "zip_add_str",
                "tk_rt_zip_add_str",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "zip_add_bytes",
                "tk_rt_zip_add_bytes",
                &[types::I64, types::I64, types::I64],
            ),
            ("zip_finish", "tk_rt_zip_finish", &[types::I64]),
            ("zip_list_json", "tk_rt_zip_list_json", &[types::I64]),
            (
                "zip_read_bytes",
                "tk_rt_zip_read_bytes",
                &[types::I64, types::I64],
            ),
            (
                "zip_read_str",
                "tk_rt_zip_read_str",
                &[types::I64, types::I64],
            ),
            ("git_is_repo", "tk_rt_git_is_repo", &[types::I64]),
            ("git_head_branch", "tk_rt_git_head_branch", &[types::I64]),
            ("git_head_commit", "tk_rt_git_head_commit", &[types::I64]),
            ("git_blob_hash", "tk_rt_git_blob_hash", &[types::I64]),
            ("test_alloc_count", "tk_rt_test_alloc_count", &[]),
            ("test_budget_reset", "tk_rt_test_budget_reset", &[]),
            (
                "assert_max_allocs",
                "tk_rt_assert_max_allocs",
                &[types::I64],
            ),
            (
                "fd_open",
                "tk_rt_fd_open",
                &[types::I64, types::I64, types::I64],
            ),
            ("fd_read", "tk_rt_fd_read", &[types::I64, types::I64]),
            (
                "fd_read_exact",
                "tk_rt_fd_read_exact",
                &[types::I64, types::I64],
            ),
            ("fd_write", "tk_rt_fd_write", &[types::I64, types::I64]),
            (
                "fd_write_all",
                "tk_rt_fd_write_all",
                &[types::I64, types::I64],
            ),
            (
                "fd_pread",
                "tk_rt_fd_pread",
                &[types::I64, types::I64, types::I64],
            ),
            (
                "fd_pwrite",
                "tk_rt_fd_pwrite",
                &[types::I64, types::I64, types::I64],
            ),
            ("fd_close", "tk_rt_fd_close", &[types::I64]),
            (
                "fd_set_nonblocking",
                "tk_rt_fd_set_nonblocking",
                &[types::I64, types::I64],
            ),
            ("fd_socketpair", "tk_rt_fd_socketpair", &[]),
            ("fd_pair_left", "tk_rt_fd_pair_left", &[types::I64]),
            ("fd_pair_right", "tk_rt_fd_pair_right", &[types::I64]),
            ("fd_poll", "tk_rt_fd_poll", &[types::I64, types::I64]),
            ("sys_last_errno", "tk_rt_sys_last_errno", &[]),
            (
                "proc_spawn",
                "tk_rt_proc_spawn",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            ("proc_stdin_fd", "tk_rt_proc_stdin_fd", &[types::I64]),
            ("proc_stdout_fd", "tk_rt_proc_stdout_fd", &[types::I64]),
            ("proc_stderr_fd", "tk_rt_proc_stderr_fd", &[types::I64]),
            ("proc_close_stdin", "tk_rt_proc_close_stdin", &[types::I64]),
            ("proc_pid", "tk_rt_proc_pid", &[types::I64]),
            ("proc_try_wait", "tk_rt_proc_try_wait", &[types::I64]),
            ("proc_kill", "tk_rt_proc_kill", &[types::I64, types::I64]),
            (
                "pty_spawn",
                "tk_rt_pty_spawn",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            ("pty_master_fd", "tk_rt_pty_master_fd", &[types::I64]),
            (
                "pty_resize",
                "tk_rt_pty_resize",
                &[types::I64, types::I64, types::I64],
            ),
            ("pty_try_wait", "tk_rt_pty_try_wait", &[types::I64]),
            ("pty_wait", "tk_rt_pty_wait", &[types::I64]),
            ("pty_kill", "tk_rt_pty_kill", &[types::I64, types::I64]),
            ("tty_enter_raw", "tk_rt_tty_enter_raw", &[types::I64]),
            ("tty_restore", "tk_rt_tty_restore", &[types::I64]),
            (
                "sys_resolve_beneath_path",
                "tk_rt_sys_resolve_beneath_path",
                &[types::I64, types::I64],
            ),
            ("fs_lstat_mode", "tk_rt_fs_lstat_mode", &[types::I64]),
            ("fs_lstat_size", "tk_rt_fs_lstat_size", &[types::I64]),
            ("fs_lstat_mtime", "tk_rt_fs_lstat_mtime", &[types::I64]),
            ("fs_lstat_atime", "tk_rt_fs_lstat_atime", &[types::I64]),
            ("fs_lstat_ctime", "tk_rt_fs_lstat_ctime", &[types::I64]),
            ("fs_lstat_ino", "tk_rt_fs_lstat_ino", &[types::I64]),
            ("fs_lstat_nlink", "tk_rt_fs_lstat_nlink", &[types::I64]),
            ("fs_lstat_uid", "tk_rt_fs_lstat_uid", &[types::I64]),
            ("fs_lstat_gid", "tk_rt_fs_lstat_gid", &[types::I64]),
            (
                "fs_truncate",
                "tk_rt_fs_truncate",
                &[types::I64, types::I64],
            ),
            (
                "fs_utimes",
                "tk_rt_fs_utimes",
                &[types::I64, types::I64, types::I64],
            ),
            ("fs_link", "tk_rt_fs_link", &[types::I64, types::I64]),
            ("fs_fsync", "tk_rt_fs_fsync", &[types::I64]),
            ("fs_chdir", "tk_rt_fs_chdir", &[types::I64]),
            ("fs_statfs_json", "tk_rt_fs_statfs_json", &[types::I64]),
            ("sys_unshare", "tk_rt_sys_unshare", &[types::I64]),
            (
                "sys_write_id_maps",
                "tk_rt_sys_write_id_maps",
                &[types::I64, types::I64],
            ),
            (
                "sys_mount",
                "tk_rt_sys_mount",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
            ),
            ("sys_umount", "tk_rt_sys_umount", &[types::I64, types::I64]),
            (
                "sys_fuse_mount",
                "tk_rt_sys_fuse_mount",
                &[types::I64, types::I64],
            ),
            ("sys_tun_open", "tk_rt_sys_tun_open", &[types::I64]),
            (
                "sys_net_if_up",
                "tk_rt_sys_net_if_up",
                &[types::I64, types::I64, types::I64, types::I64],
            ),
            (
                "sys_net_route_default",
                "tk_rt_sys_net_route_default",
                &[types::I64, types::I64],
            ),
        ];
        for &(tek_name, c_sym, params) in stdlib_intrinsics {
            if !funcs.contains_key(tek_name) {
                let fid = declare_rt_fn(&mut module, c_sym, params, &[types::I64])?;
                funcs.insert(tek_name.to_string(), fid);
            }
        }
        if !funcs.contains_key("ptr_get_f64") {
            let fid = declare_rt_fn(
                &mut module,
                "tk_rt_ptr_get_f64",
                &[types::I64, types::I64],
                &[types::F64],
            )?;
            funcs.insert("ptr_get_f64".to_string(), fid);
        }
        if !funcs.contains_key("arr_sum_f64") {
            let fid = declare_rt_fn(
                &mut module,
                "tk_rt_arr_sum_f64",
                &[types::I64, types::I64, types::I64],
                &[types::F64],
            )?;
            funcs.insert("arr_sum_f64".to_string(), fid);
        }
        if !funcs.contains_key("arr_min_f64") {
            let fid = declare_rt_fn(
                &mut module,
                "tk_rt_arr_min_f64",
                &[types::I64, types::I64, types::I64],
                &[types::F64],
            )?;
            funcs.insert("arr_min_f64".to_string(), fid);
        }
        if !funcs.contains_key("arr_max_f64") {
            let fid = declare_rt_fn(
                &mut module,
                "tk_rt_arr_max_f64",
                &[types::I64, types::I64, types::I64],
                &[types::F64],
            )?;
            funcs.insert("arr_max_f64".to_string(), fid);
        }
        if !funcs.contains_key("gpu_reduce_sum_f32") {
            let fid = declare_rt_fn(
                &mut module,
                "tk_rt_gpu_reduce_sum_f32",
                &[types::I64, types::I64, types::I64],
                &[types::F64],
            )?;
            funcs.insert("gpu_reduce_sum_f32".to_string(), fid);
        }
        if !funcs.contains_key("gpu_reduce_f64") {
            let fid = declare_rt_fn(
                &mut module,
                "tk_rt_gpu_reduce_f64",
                &[types::I64, types::I64, types::I64, types::I64, types::I64],
                &[types::F64],
            )?;
            funcs.insert("gpu_reduce_f64".to_string(), fid);
        }
        if !funcs.contains_key("jit_call_f64_1") {
            let fid = declare_rt_fn(
                &mut module,
                "tk_rt_jit_call_f64_1",
                &[types::I64, types::I64, types::F64],
                &[types::F64],
            )?;
            funcs.insert("jit_call_f64_1".to_string(), fid);
        }
        if !funcs.contains_key("jit_call_f64_2") {
            let fid = declare_rt_fn(
                &mut module,
                "tk_rt_jit_call_f64_2",
                &[types::I64, types::I64, types::F64, types::F64],
                &[types::F64],
            )?;
            funcs.insert("jit_call_f64_2".to_string(), fid);
        }
        if !funcs.contains_key("jit_call_ptr_f64_1") {
            let fid = declare_rt_fn(
                &mut module,
                "tk_rt_jit_call_ptr_f64_1",
                &[types::I64, types::F64],
                &[types::F64],
            )?;
            funcs.insert("jit_call_ptr_f64_1".to_string(), fid);
        }
        if !funcs.contains_key("jit_call_ptr_f64_2") {
            let fid = declare_rt_fn(
                &mut module,
                "tk_rt_jit_call_ptr_f64_2",
                &[types::I64, types::F64, types::F64],
                &[types::F64],
            )?;
            funcs.insert("jit_call_ptr_f64_2".to_string(), fid);
        }

        let mut buffers: Vec<Box<[u8]>> = Vec::new();
        let mut ctx = module.make_context();
        let mut fb_ctx = FunctionBuilderContext::new();

        for f in &mir.functions {
            ctx.func.signature = build_signature(mir, f, module.isa());
            let mut local_callees = BTreeMap::new();
            for (name, &fid) in &funcs {
                local_callees.insert(
                    name.clone(),
                    module.declare_func_in_func(fid, &mut ctx.func),
                );
            }
            let rt = RtFuncRefs {
                print_i64: module.declare_func_in_func(rt_ids.print_i64, &mut ctx.func),
                print_f64: module.declare_func_in_func(rt_ids.print_f64, &mut ctx.func),
                print_str: module.declare_func_in_func(rt_ids.print_str, &mut ctx.func),
                assert: module.declare_func_in_func(rt_ids.assert, &mut ctx.func),
                assert_eq: module.declare_func_in_func(rt_ids.assert_eq, &mut ctx.func),
                slice_eq_u8: module.declare_func_in_func(rt_ids.slice_eq_u8, &mut ctx.func),
                clock_now: module.declare_func_in_func(rt_ids.clock_now, &mut ctx.func),
                clock_sleep: module.declare_func_in_func(rt_ids.clock_sleep, &mut ctx.func),
                rand_next: module.declare_func_in_func(rt_ids.rand_next, &mut ctx.func),
                trace_begin: module.declare_func_in_func(rt_ids.trace_begin, &mut ctx.func),
                trace_end: module.declare_func_in_func(rt_ids.trace_end, &mut ctx.func),
                parquet_vwap: module.declare_func_in_func(rt_ids.parquet_vwap, &mut ctx.func),
            };

            lower_mir_fn_to_clif(
                mir,
                f,
                &mut ctx.func,
                &mut fb_ctx,
                &local_callees,
                &rt,
                &mut buffers,
            );

            let fid = funcs[&f.name];
            module.define_function(fid, &mut ctx)?;
            module.clear_context(&mut ctx);
        }

        Ok(CompiledJitUnit {
            module,
            funcs,
            buffers,
        })
    }

    pub fn get_fn_ptr(&self, name: &str) -> Result<*const u8, CodegenError> {
        self.jit.get_fn_ptr(name)
    }

    pub fn call_void(&self, name: &str) -> Result<(), CodegenError> {
        let ptr = self.get_fn_ptr(name)?;
        // SAFETY: Signature matches `fn() -> ()` compiled by Cranelift above.
        let f: extern "C" fn() = unsafe { std::mem::transmute(ptr) };
        f();
        Ok(())
    }

    pub fn call_i64_0(&self, name: &str) -> Result<i64, CodegenError> {
        let ptr = self.get_fn_ptr(name)?;
        // SAFETY: Signature matches `fn() -> i64`.
        let f: extern "C" fn() -> i64 = unsafe { std::mem::transmute(ptr) };
        Ok(f())
    }

    pub fn call_i64_1(&self, name: &str, a: i64) -> Result<i64, CodegenError> {
        let ptr = self.get_fn_ptr(name)?;
        // SAFETY: Signature matches `fn(i64) -> i64`.
        let f: extern "C" fn(i64) -> i64 = unsafe { std::mem::transmute(ptr) };
        Ok(f(a))
    }

    pub fn call_slice_f64_2(&self, name: &str, a: &[f64], b: &[f64]) -> Result<f64, CodegenError> {
        let ptr = self.get_fn_ptr(name)?;
        // SAFETY: `Slice<f64>` lowers to `(ptr: *const f64, len: usize)`.
        let f: extern "C" fn(*const f64, usize, *const f64, usize) -> f64 =
            unsafe { std::mem::transmute(ptr) };
        Ok(f(a.as_ptr(), a.len(), b.as_ptr(), b.len()))
    }

    /// Return a `Copy + Send + Sync` native function pointer for `fn(Slice<u8>, Slice<u8>) -> usize`
    /// valid for the lifetime of `self`.
    pub fn get_slice_u8_2_fn(
        &self,
        name: &str,
    ) -> Result<extern "C" fn(*const u8, usize, *const u8, usize) -> usize, CodegenError> {
        let ptr = self.get_fn_ptr(name)?;
        // SAFETY: `Slice<u8>` lowers to `(ptr: *const u8, len: usize)`; code memory lives as long as `self`.
        Ok(unsafe {
            std::mem::transmute::<
                *const u8,
                extern "C" fn(*const u8, usize, *const u8, usize) -> usize,
            >(ptr)
        })
    }

    /// Invoke `fn(haystack: Slice<u8>, needle: Slice<u8>) -> usize` (e.g. `count_matches` in `01_cli_grep.tek`).
    pub fn call_slice_u8_2(&self, name: &str, a: &[u8], b: &[u8]) -> Result<usize, CodegenError> {
        let f = self.get_slice_u8_2_fn(name)?;
        Ok(f(a.as_ptr(), a.len(), b.as_ptr(), b.len()))
    }

    /// Invoke `fn(buf: Slice<u8>) -> u64` (e.g. bitstruct field extractor).
    pub fn call_slice_u8_to_u64(&self, name: &str, buf: &[u8]) -> Result<u64, CodegenError> {
        let ptr = self.get_fn_ptr(name)?;
        // SAFETY: `Slice<u8>` lowers to `(ptr: *const u8, len: usize)`.
        let f: extern "C" fn(*const u8, usize) -> u64 = unsafe { std::mem::transmute(ptr) };
        Ok(f(buf.as_ptr(), buf.len()))
    }

    /// Invoke `compute_vwap(input_path: Path, output_path: Path, min_px: f64)` (`examples/02_dataframe_parquet.tek`).
    pub fn call_compute_vwap(
        &self,
        name: &str,
        in_path: &str,
        out_path: &str,
        min_px: f64,
    ) -> Result<(), CodegenError> {
        let ptr = self.get_fn_ptr(name)?;
        // SAFETY: `Path` lowers to `(ptr: *const u8, len: usize)`, followed by `min_px: f64`.
        let f: extern "C" fn(*const u8, usize, *const u8, usize, f64) =
            unsafe { std::mem::transmute(ptr) };
        f(
            in_path.as_ptr(),
            in_path.len(),
            out_path.as_ptr(),
            out_path.len(),
            min_px,
        );
        Ok(())
    }

    /// Invoke `realized_volatility(returns: Slice<f64>) -> (f64, u64)` (`VolResult`).
    pub fn call_vol_result(&self, name: &str, returns: &[f64]) -> Result<(f64, u64), CodegenError> {
        #[repr(C)]
        struct RawVol {
            realized_vol: f64,
            sample_count: u64,
        }
        let ptr = self.get_fn_ptr(name)?;
        // SAFETY: Matches C `struct { double; uint64_t; }` across x86_64 SysV (`(xmm0, rax)`),
        // AArch64 AAPCS64 (`(x0, x1)`), and Win64 (`sret` in `rcx`).
        let f: extern "C" fn(*const f64, usize) -> RawVol = unsafe { std::mem::transmute(ptr) };
        let res = f(returns.as_ptr(), returns.len());
        Ok((res.realized_vol, res.sample_count))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use object::{Architecture, BinaryFormat, Object as _};
    use std::process::Command;
    use tektite_diag::DiagBag;
    use tektite_hir::lower;
    use tektite_mir::lower_to_mir;
    use tektite_span::SourceMap;
    use tektite_syntax::parse;
    use tektite_types::{CapabilityPolicy, check_module};

    fn compile_src_to_mir(src: &str) -> MirModule {
        let mut sm = SourceMap::new();
        let fid = sm.add_file("jit.tek", src);
        let mut diags = DiagBag::new();
        let ast = parse(fid, src, &mut diags);
        assert!(!diags.has_errors(), "{}", diags.render_human(&sm));
        let hir = lower("jit", &ast, &mut diags);
        let (env, rep) = check_module(&hir, &CapabilityPolicy::default(), &mut diags);
        assert!(!diags.has_errors(), "{}", diags.render_human(&sm));
        lower_to_mir(&hir, &env, &rep)
    }

    #[test]
    fn jit_executes_dot_product_realized_vol_count_matches_inout_bitstruct_match_and_vwap() {
        // 1. Example 01: count_matches runs natively!
        let grep_src = include_str!("../../../examples/01_cli_grep.tek");
        let mir_grep = compile_src_to_mir(grep_src);
        let jit_grep = ClifJit::compile(&mir_grep, true).expect("jit grep");
        let hits = jit_grep
            .call_slice_u8_2(
                "count_matches",
                b"tektite fast tektite safe tektite",
                b"tektite",
            )
            .expect("call count_matches");
        assert_eq!(hits, 3);

        // 2. Example 02: compute_vwap reads real Parquet & writes real ZSTD Parquet!
        let vwap_src = include_str!("../../../examples/02_dataframe_parquet.tek");
        let mir_vwap = compile_src_to_mir(vwap_src);
        let jit_vwap = ClifJit::compile(&mir_vwap, true).expect("jit vwap");
        let dir = tempfile::tempdir().expect("tempdir");
        let in_pq = dir.path().join("in_trades.parquet");
        let out_pq = dir.path().join("out_summary.parquet");
        tektite_runtime::arrow_df::ColumnarTable::generate_synthetic_trades(5_000)
            .write_parquet(&in_pq, "zstd")
            .expect("write input");
        jit_vwap
            .call_compute_vwap(
                "compute_vwap",
                &in_pq.display().to_string(),
                &out_pq.display().to_string(),
                100.0,
            )
            .expect("call compute_vwap");
        assert!(
            out_pq.exists(),
            "compute_vwap must produce real output Parquet"
        );
        let summary_tbl = tektite_runtime::arrow_df::ColumnarTable::read_parquet(&out_pq, None)
            .expect("read out");
        assert_eq!(summary_tbl.row_count(), 8);

        // 3. Example 03: realized_volatility
        let vol_src = include_str!("../../../examples/03_ffi_and_python.tek");
        let mir_vol = compile_src_to_mir(vol_src);
        let jit_vol = ClifJit::compile(&mir_vol, true).expect("jit vol");
        let (vol, cnt) = jit_vol
            .call_vol_result("realized_volatility", &[3.0, 4.0, 0.0])
            .expect("call vol");
        assert_eq!(cnt, 3);
        assert!((vol - (12.5_f64).sqrt()).abs() < 1e-9, "got {vol}");

        // 4. inout mutation + big-endian & little-endian bitstruct + enum match + defer
        let lang_src = r#"
endian(little)
bitstruct SbeHdr {
    block_length: u16,
    template_id: u16,
}

endian(big)
bitstruct NetHdr {
    port: u16,
}

enum Mode {
    Fast,
    Safe,
}

fn read_le_template(buf: Slice<u8>) -> u64
    where buf.len >= SbeHdr.SIZE
{
    let hdr = SbeHdr.view(buf)
    return hdr.template_id
}

fn read_be_port(buf: Slice<u8>) -> u64
    where buf.len >= NetHdr.SIZE
{
    let hdr = NetHdr.view(buf)
    return hdr.port
}

fn swap(inout a: i64, inout b: i64) {
    let tmp = a
    a = b
    b = tmp
}

fn test_inout_and_match(m: i64) -> i64 {
    var x = 10
    var y = 42
    swap(inout x, inout y)
    match m {
        0 => { return x }
        1 => { return y }
        _ => { return x + y }
    }
}
"#;
        let mir_lang = compile_src_to_mir(lang_src);
        let jit_lang = ClifJit::compile(&mir_lang, true).expect("jit lang");
        // Little-endian u16 block_length=0x0010, template_id=0x1234 -> bytes [0x10, 0x00, 0x34, 0x12]
        assert_eq!(
            jit_lang
                .call_slice_u8_to_u64("read_le_template", &[0x10, 0x00, 0x34, 0x12])
                .expect("le"),
            0x1234
        );
        // Big-endian u16 port=443 (0x01BB) -> bytes [0x01, 0xBB]
        assert_eq!(
            jit_lang
                .call_slice_u8_to_u64("read_be_port", &[0x01, 0xBB])
                .expect("be"),
            443
        );
        // swap(10, 42) => x=42, y=10
        assert_eq!(
            jit_lang.call_i64_1("test_inout_and_match", 0).expect("m0"),
            42
        );
        assert_eq!(
            jit_lang.call_i64_1("test_inout_and_match", 1).expect("m1"),
            10
        );
        assert_eq!(
            jit_lang.call_i64_1("test_inout_and_match", 9).expect("m9"),
            52
        );
    }

    #[test]
    fn cross_target_object_emission_all_four_targets() {
        let src = include_str!("../../../examples/03_ffi_and_python.tek");
        let mir = compile_src_to_mir(src);

        for (triple, expected_fmt, expected_arch) in [
            (
                "x86_64-unknown-linux-musl",
                BinaryFormat::Elf,
                Architecture::X86_64,
            ),
            (
                "aarch64-unknown-linux-musl",
                BinaryFormat::Elf,
                Architecture::Aarch64,
            ),
            (
                "aarch64-apple-darwin",
                BinaryFormat::MachO,
                Architecture::Aarch64,
            ),
            (
                "x86_64-pc-windows-msvc",
                BinaryFormat::Coff,
                Architecture::X86_64,
            ),
        ] {
            let bytes = compile_to_target_object(&mir, Some(triple), true)
                .unwrap_or_else(|e| panic!("cross-compile {triple} failed: {e}"));
            let parsed = object::File::parse(&*bytes)
                .unwrap_or_else(|e| panic!("invalid object for {triple}: {e}"));
            assert_eq!(
                parsed.format(),
                expected_fmt,
                "format mismatch for {triple}"
            );
            assert_eq!(
                parsed.architecture(),
                expected_arch,
                "arch mismatch for {triple}"
            );
        }
    }

    #[test]
    fn aot_executable_and_shebang_cache_work() {
        let src = r#"
pub fn main() -> i64 {
    var acc = 0
    for i in 1..=10 {
        acc += i
    }
    return acc
}
"#;
        let mir = compile_src_to_mir(src);
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = ShebangCache::new(dir.path().to_path_buf());
        let (bin1, hit1) = cache.get_or_build(src, &mir).expect("cold build");
        assert!(!hit1);
        let (bin2, hit2) = cache.get_or_build(src, &mir).expect("warm hit");
        assert!(hit2);
        assert_eq!(bin1, bin2);

        let status = Command::new(&bin2).status().expect("run binary");
        assert_eq!(status.code(), Some(55));
    }

    #[test]
    fn magic_signed_i64_exact_across_edge_cases() {
        let divisors = [
            3i64,
            5,
            7,
            9,
            10,
            17,
            20,
            21,
            50,
            97,
            150,
            600,
            1400,
            10_000,
            1_000_000_007,
        ];
        let mut samples = vec![
            i64::MIN,
            i64::MIN + 1,
            i64::MIN + 7,
            -1_000_000_000_000,
            i64::MAX - 7,
            i64::MAX - 1,
            i64::MAX,
        ];
        for x in -1000..=1000 {
            samples.push(x);
        }
        for &d in &divisors {
            let (m, shift, add_x) = magic_signed_i64(d);
            for &x in &samples {
                let mut q = (((x as i128) * (m as i128)) >> 64) as i64;
                if add_x {
                    q = q.wrapping_add(x);
                }
                if shift > 0 {
                    q >>= shift;
                }
                q = q.wrapping_add(((x as u64) >> 63) as i64);
                assert_eq!(q, x / d, "div mismatch for {x} / {d}");
                assert_eq!(
                    x.wrapping_sub(q.wrapping_mul(d)),
                    x % d,
                    "rem mismatch for {x} % {d}"
                );
            }
        }
    }

    #[test]
    fn aarch64_mixed_struct_return_abi_uses_gp_regs() {
        let vol_src = include_str!("../../../examples/03_ffi_and_python.tek");
        let mir = compile_src_to_mir(vol_src);
        let f = mir
            .find_fn("realized_volatility")
            .expect("realized_volatility fn");

        let make_isa = |triple_str: &str| {
            let triple: target_lexicon::Triple = triple_str.parse().expect("parse triple");
            let flags = settings::Flags::new(settings::builder());
            cranelift_codegen::isa::lookup(triple)
                .expect("lookup isa")
                .finish(flags)
                .expect("finish isa")
        };

        let x64_sig = build_signature(&mir, f, make_isa("x86_64-unknown-linux-gnu").as_ref());
        assert_eq!(
            x64_sig
                .returns
                .iter()
                .map(|r| r.value_type)
                .collect::<Vec<_>>(),
            vec![types::F64, types::I64]
        );

        for arm_triple in ["aarch64-apple-darwin", "aarch64-unknown-linux-musl"] {
            let arm_sig = build_signature(&mir, f, make_isa(arm_triple).as_ref());
            assert_eq!(
                arm_sig
                    .returns
                    .iter()
                    .map(|r| r.value_type)
                    .collect::<Vec<_>>(),
                vec![types::I64, types::I64],
                "expected AAPCS64 GP regs for mixed {{f64, u64}} on {arm_triple}"
            );
            let obj = compile_to_target_object(&mir, Some(arm_triple), true)
                .expect("compile 03_ffi_and_python for aarch64");
            assert!(!obj.is_empty());
        }

        let win_sig = build_signature(&mir, f, make_isa("x86_64-pc-windows-msvc").as_ref());
        assert!(win_sig.returns.is_empty());
        assert_eq!(
            win_sig.params[0].purpose,
            cranelift_codegen::ir::ArgumentPurpose::StructReturn
        );
    }

    #[test]
    fn aarch64_jit_emits_zero_arm64_call_relocs_for_multi_function_module() {
        use cranelift_codegen::binemit::Reloc;

        let src = r#"
fn helper_a(x: i64) -> i64 {
    let s = str_concat("a:", str_from_i64(x))
    return blake3_i64(x) ^ str_len(s)
}

fn helper_b(x: i64) -> i64 {
    if x <= 0 {
        return 1
    }
    return helper_a(x) + helper_b(x - 1)
}

pub fn entry(n: i64) -> i64 {
    let b = buf_from_str("tektite-arm64-jit")
    let c = buf_crc32(b)
    let _ = buf_free(b)
    return helper_b(n) ^ c
}
"#;
        let mir = compile_src_to_mir(src);

        for arm_triple in ["aarch64-apple-darwin", "aarch64-unknown-linux-musl"] {
            for opt_speed in [false, true] {
                let triple: target_lexicon::Triple = arm_triple.parse().expect("parse triple");
                let flags = jit_isa_flags(opt_speed).expect("jit flags");
                let isa = cranelift_codegen::isa::lookup(triple)
                    .expect("lookup aarch64 isa")
                    .finish(flags)
                    .expect("finish aarch64 isa");

                let compiled =
                    ClifJit::compile_with_isa(&mir, isa).expect("compile aarch64 jit module");
                let relocs = compiled.module.all_reloc_kinds();
                let arm64_calls = relocs.iter().filter(|&&k| k == Reloc::Arm64Call).count();
                let got_relocs = relocs
                    .iter()
                    .filter(|&&k| k == Reloc::Aarch64AdrGotPage21)
                    .count();
                let abs8_relocs = relocs.iter().filter(|&&k| k == Reloc::Abs8).count();

                assert_eq!(
                    arm64_calls, 0,
                    "{arm_triple} (opt={opt_speed}) emitted {arm64_calls} ±128 MiB Arm64Call relocs"
                );
                assert_eq!(
                    got_relocs, 0,
                    "{arm_triple} (opt={opt_speed}) emitted unexpected GOT relocs"
                );
                assert!(
                    abs8_relocs >= 4,
                    "{arm_triple} (opt={opt_speed}) expected >= 4 Abs8 far-call relocs, got {abs8_relocs}"
                );
            }
        }
    }

    #[test]
    fn jit_slab_arm64_call_exact_26bit_bounds_and_veneer_emission() {
        use cranelift_codegen::binemit::Reloc;

        let base_addr: usize = 0x0000_0001_0000_0000;
        let mut buf = vec![0u8; 256];
        let mut veneer_cursor = 64usize;

        // Place bare `BL #0` (0x9400_0000) instructions at offsets 0, 4, 8, 12, 16, 20.
        for slot in 0..6 {
            buf[slot * 4..slot * 4 + 4].copy_from_slice(&0x9400_0000u32.to_le_bytes());
        }

        // 1. In-range positive (+4096 bytes -> +1024 words)
        jit_slab::apply_relocation(
            &mut buf,
            base_addr,
            0,
            Reloc::Arm64Call,
            base_addr + 4096,
            0,
            &mut veneer_cursor,
        )
        .expect("in-range +4096");
        assert_eq!(
            u32::from_le_bytes(buf[0..4].try_into().unwrap()),
            0x9400_0400
        );
        assert_eq!(veneer_cursor, 64, "in-range call must not use a veneer");

        // 2. Exact lower bound (-128 MiB = -(1 << 27) bytes -> -(1 << 25) words) is in-range
        let exact_min_target = (base_addr + 4) - (1usize << 27);
        jit_slab::apply_relocation(
            &mut buf,
            base_addr,
            4,
            Reloc::Arm64Call,
            exact_min_target,
            0,
            &mut veneer_cursor,
        )
        .expect("exact -128 MiB");
        assert_eq!(
            u32::from_le_bytes(buf[4..8].try_into().unwrap()),
            0x9600_0000
        );
        assert_eq!(veneer_cursor, 64);

        // 3. Exact +128 MiB (+(1 << 27) bytes -> +(1 << 25) words): OUT OF RANGE for signed imm26!
        //    (cranelift-jit 0.116.1's buggy `diff >> 26 == 0` check silently corrupted this!)
        let exact_pos_overflow = (base_addr + 8) + (1usize << 27);
        jit_slab::apply_relocation(
            &mut buf,
            base_addr,
            8,
            Reloc::Arm64Call,
            exact_pos_overflow,
            0,
            &mut veneer_cursor,
        )
        .expect("+128 MiB via veneer");
        assert_eq!(
            veneer_cursor, 80,
            "+128 MiB overflow must emit a 16-byte veneer"
        );
        // Veneer at offset 64: ldr x16, #8; br x16; .quad exact_pos_overflow
        assert_eq!(
            u32::from_le_bytes(buf[64..68].try_into().unwrap()),
            0x5800_0050
        );
        assert_eq!(
            u32::from_le_bytes(buf[68..72].try_into().unwrap()),
            0xD61F_0200
        );
        assert_eq!(
            u64::from_le_bytes(buf[72..80].try_into().unwrap()),
            exact_pos_overflow as u64
        );
        // BL at offset 8 must point to offset 64 (+56 bytes = +14 words = 0x0E)
        assert_eq!(
            u32::from_le_bytes(buf[8..12].try_into().unwrap()),
            0x9400_000E
        );

        // 4. Multi-GiB far target (+8 GiB) -> emits second veneer at offset 80
        let far_target = base_addr + 0x0000_0002_0000_1234;
        jit_slab::apply_relocation(
            &mut buf,
            base_addr,
            12,
            Reloc::Arm64Call,
            far_target,
            0,
            &mut veneer_cursor,
        )
        .expect("+8 GiB via veneer");
        assert_eq!(veneer_cursor, 96);
        assert_eq!(
            u64::from_le_bytes(buf[88..96].try_into().unwrap()),
            far_target as u64
        );
        // BL at offset 12 -> offset 80 (+68 bytes = +17 words = 0x11)
        assert_eq!(
            u32::from_le_bytes(buf[12..16].try_into().unwrap()),
            0x9400_0011
        );
    }

    #[test]
    fn jit_executes_large_multi_function_module_with_runtime_intrinsics() {
        let mut src = String::with_capacity(32 * 1024);
        src.push_str("fn leaf_0(x: i64) -> i64 {\n    return (x * 3 + 7) ^ blake3_i64(x)\n}\n");
        for i in 1..120 {
            let prev = i - 1;
            src.push_str(&format!(
                "fn leaf_{i}(x: i64) -> i64 {{\n    let s = str_concat(\"m{i}:\", str_from_i64(x))\n    let n = str_len(s)\n    return leaf_{prev}(x + 1) + n + {i}\n}}\n"
            ));
        }
        src.push_str(
            r#"
pub fn run_chain(seed: i64) -> i64 {
    let b = buf_from_str("multi-module-jit-slab")
    let c = buf_crc32(b)
    let _ = buf_free(b)
    let a = arr_new(4)
    let _ = arr_push(a, 30)
    let _ = arr_push(a, 10)
    let _ = arr_push(a, 20)
    let _ = arr_sort(a)
    let first = arr_get(a, 0)
    let _ = arr_free(a)
    return leaf_119(seed) + c + first
}
"#,
        );
        let mir = compile_src_to_mir(&src);
        let jit_unopt = ClifJit::compile(&mir, false).expect("compile unopt 120-fn jit");
        let jit_opt = ClifJit::compile(&mir, true).expect("compile opt 120-fn jit");
        let r0 = jit_unopt.call_i64_1("run_chain", 42).expect("exec unopt");
        let r1 = jit_opt.call_i64_1("run_chain", 42).expect("exec opt");
        assert_eq!(r0, r1, "unopt and opt JIT must agree on 120-fn chain");
    }
}
