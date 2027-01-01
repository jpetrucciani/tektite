//! Tektite audited runtime: zero mandatory global runtime init.
//!
//! Pure compute functions and exported C libraries execute without initializing
//! any thread pool, async reactor, or global runtime.

pub mod app_dispatch;
pub mod arrow_df;
pub mod bytes_search;
pub mod cli_mcp;
pub mod cluster_sim;
pub mod composite;
pub mod crypto;
pub mod csv_ingest;
pub mod dedup_hash;
pub mod dial;
pub mod gpu_compute;
pub mod http_client;
pub mod http_server;
pub mod log_etl;
pub mod mux;
pub mod net_l3;
pub mod ninep_l;
pub mod nursery;
pub mod pipeline;
pub mod plan9;
pub mod proxy;
pub mod rfork;
pub mod sbe_wire;
pub mod secret_scan;
pub mod sim;
pub mod simd_json;
pub mod sql_verify;
pub mod sqlite;
pub mod sqlite_parquet_join;
pub mod stdlib_abi;
pub mod sys_raw;
pub mod test_harness;
pub mod toolbox;
pub mod trace;
pub mod vec_search;
pub mod wal_kv;

pub use tektite_runtime_core as core;

use std::cell::RefCell;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

// Thread-local deterministic simulator for `tektite test --dst`
thread_local! {
    static ACTIVE_SIM: RefCell<Option<sim::SimRuntime>> = const { RefCell::new(None) };
}

static ACTIVE_TRACE: OnceLock<Mutex<trace::FlightRecorder>> = OnceLock::new();

pub fn install_sim(runtime: sim::SimRuntime) {
    ACTIVE_SIM.with(|cell| *cell.borrow_mut() = Some(runtime));
}

pub fn take_sim() -> Option<sim::SimRuntime> {
    ACTIVE_SIM.with(|cell| cell.borrow_mut().take())
}

pub fn clear_assertion_failure() {
    test_harness::clear_failure();
}

#[must_use]
pub fn take_assertion_failure() -> Option<String> {
    test_harness::take_structured_failure().map(|f| f.message)
}

pub fn global_flight_recorder() -> &'static Mutex<trace::FlightRecorder> {
    ACTIVE_TRACE.get_or_init(|| Mutex::new(trace::FlightRecorder::new(1024)))
}

/// Minimal C-ABI host helpers callable from Cranelift JIT/AOT code.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_print_i64(val: i64) {
    let s = val.to_string();
    if !test_harness::capture_print_line(&s) {
        println!("{s}");
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_print_f64(val: f64) {
    let s = val.to_string();
    if !test_harness::capture_print_line(&s) {
        println!("{s}");
    }
}

/// # Safety
/// `ptr` must be valid for `len` readable UTF-8 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_print_str(ptr: *const u8, len: usize) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: Caller (Tektite compiler codegen) guarantees `ptr` points to a valid
    // read-only UTF-8 string literal of length `len`.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    if let Ok(s) = std::str::from_utf8(slice)
        && !test_harness::capture_print_line(s)
    {
        println!("{s}");
    }
}

/// Test assertion hook: records failure without unwinding across Cranelift frames.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_assert(cond: i64, line: i64) {
    if cond == 0 {
        test_harness::record_failure(test_harness::TestFailure {
            kind: "assert".to_string(),
            message: "assertion failed: condition evaluated to false".to_string(),
            byte_offset: line,
            expected: Some("true".to_string()),
            actual: Some("false".to_string()),
            diff: None,
            backtrace: Vec::new(),
        });
    }
}

/// Test equality assertion hook: records expected vs actual on mismatch.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_assert_eq_i64(actual: i64, expected: i64, line: i64) {
    if actual != expected {
        test_harness::record_failure(test_harness::TestFailure {
            kind: "assert_eq".to_string(),
            message: format!("assert_eq failed: left={actual}, right={expected}"),
            byte_offset: line,
            expected: Some(expected.to_string()),
            actual: Some(actual.to_string()),
            diff: None,
            backtrace: Vec::new(),
        });
    }
}

/// Byte-slice equality helper for `haystack[i..(i + needle.len)] == needle`.
///
/// # Safety
/// `a_ptr` must be readable for `a_len` bytes and `b_ptr` for `b_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_slice_eq_u8(
    a_ptr: *const u8,
    a_len: usize,
    b_ptr: *const u8,
    b_len: usize,
) -> i64 {
    if a_len != b_len {
        return 0;
    }
    if a_len == 0 {
        return 1;
    }
    if a_ptr.is_null() || b_ptr.is_null() {
        return 0;
    }
    // SAFETY: Caller guarantees both pointers are valid for their respective lengths.
    let a = unsafe { std::slice::from_raw_parts(a_ptr, a_len) };
    let b = unsafe { std::slice::from_raw_parts(b_ptr, b_len) };
    i64::from(a == b)
}

/// DST-aware `Clock.now_ns()` host function.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_clock_now_ns() -> u64 {
    ACTIVE_SIM.with(|cell| {
        if let Some(sim) = cell.borrow().as_ref() {
            sim.now_ns()
        } else {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos() as u64)
        }
    })
}

/// DST-aware `Clock.sleep_ns(delta)` host function.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_clock_sleep_ns(delta: u64) {
    ACTIVE_SIM.with(|cell| {
        if let Some(sim) = cell.borrow_mut().as_mut() {
            sim.sleep_ns(delta);
        }
    });
}

/// DST-aware `Rand.next_u64()` host function (deterministic under `ACTIVE_SIM`, OS CSPRNG in production).
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_rand_next_u64() -> u64 {
    ACTIVE_SIM.with(|cell| {
        if let Some(sim) = cell.borrow_mut().as_mut() {
            sim.next_u64()
        } else {
            crate::crypto::csprng_u64().expect("OS CSPRNG unavailable")
        }
    })
}

/// `Trace.begin_span` host function.
///
/// # Safety
/// `ptr` must be valid for `len` readable UTF-8 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_trace_begin(ptr: *const u8, len: usize) -> u64 {
    if ptr.is_null() {
        return 0;
    }
    // SAFETY: Caller passes valid UTF-8 span name.
    let name =
        std::str::from_utf8(unsafe { std::slice::from_raw_parts(ptr, len) }).unwrap_or("span");
    global_flight_recorder()
        .lock()
        .map_or(0, |fr| fr.begin_span(name.to_string(), "tektite"))
}

/// `Trace.end_span` host function.
///
/// # Safety
/// `ptr` must be valid for `len` readable UTF-8 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_trace_end(ptr: *const u8, len: usize) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: Caller passes valid UTF-8 span name.
    let name =
        std::str::from_utf8(unsafe { std::slice::from_raw_parts(ptr, len) }).unwrap_or("span");
    if let Ok(fr) = global_flight_recorder().lock() {
        fr.end_span(name.to_string(), "tektite");
    }
}

/// End-to-end Parquet VWAP pipeline hook callable from compiled Tektite code (`examples/02_dataframe_parquet.tek`).
///
/// # Safety
/// `in_ptr`/`out_ptr` must be valid UTF-8 byte slices for `in_len`/`out_len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_parquet_vwap(
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *const u8,
    out_len: usize,
    min_px: f64,
) -> i64 {
    if in_ptr.is_null() || out_ptr.is_null() {
        return -1;
    }
    // SAFETY: Caller passes valid UTF-8 path slices.
    let Ok(in_path) = std::str::from_utf8(unsafe { std::slice::from_raw_parts(in_ptr, in_len) })
    else {
        return -1;
    };
    let Ok(out_path) = std::str::from_utf8(unsafe { std::slice::from_raw_parts(out_ptr, out_len) })
    else {
        return -1;
    };
    let Ok((tbl, _stats)) = arrow_df::ColumnarTable::read_parquet_pruned(
        Path::new(in_path),
        Some(&["symbol", "px", "qty"]),
        Some(("px", min_px)),
    ) else {
        return -2;
    };
    let Ok(rows) = tbl.fused_vwap_pipeline(min_px) else {
        return -3;
    };
    let summary_tbl = arrow_df::ColumnarTable::from_vwap_summary(&rows);
    if summary_tbl
        .write_parquet(Path::new(out_path), "zstd")
        .is_err()
    {
        return -4;
    }
    rows.len() as i64
}
