//! Direct C-ABI stdlib intrinsics callable directly from user-written `.tek` code
//! via Cranelift JIT OR standalone AOT executables linked against `libtektite_runtime.a`.

use crate::crypto::{blake3_hash, csprng_u64, sha256};
use crate::nursery::par_sum_range;
use crate::plan9::{BindMode, MemTreeFs, Namespace};
use crate::sql_verify::SqlSchema;
use crate::sqlite::SqliteDb;
use crate::vec_search::VectorIndex;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

static NS_TABLE: OnceLock<Mutex<BTreeMap<i64, Namespace>>> = OnceLock::new();
static NEXT_NS_ID: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(1);

fn ns_table() -> &'static Mutex<BTreeMap<i64, Namespace>> {
    NS_TABLE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Deterministic 64-bit prefix of BLAKE3(val.to_le_bytes()).
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_blake3_i64(val: i64) -> i64 {
    let digest = blake3_hash(&val.to_le_bytes());
    i64::from_le_bytes(digest[..8].try_into().unwrap_or([0; 8]))
}

/// Deterministic 64-bit prefix of SHA-256(val.to_le_bytes()).
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sha256_i64(val: i64) -> i64 {
    let digest = sha256(&val.to_le_bytes());
    i64::from_le_bytes(digest[..8].try_into().unwrap_or([0; 8]))
}

/// OS CSPRNG random positive 63-bit integer (`std::crypto`).
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_csprng_i64() -> i64 {
    (csprng_u64().unwrap_or(1) & 0x7FFF_FFFF_FFFF_FFFF) as i64
}

/// Work-stealing parallel sum over `0..n` (`std::nursery`).
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_par_sum(n: i64) -> i64 {
    par_sum_range(n)
}

/// Fast SIMD cosine top-1 verification over `count` synthetic `dim`-dimensional vectors.
/// Returns `1` on exact self-match (score >= 0.999), `0` otherwise.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_vec_search_count(count: i64, dim: i64) -> i64 {
    let c = count.clamp(1, 50_000) as usize;
    let d = dim.clamp(8, 512) as usize;
    let mut idx = VectorIndex::generate_synthetic(c, d);
    let target = vec![0.25f32; d];
    if idx.add(777_777, "code", &target).is_err() {
        return 0;
    }
    match idx.search_exact(&target, 1, Some("code")) {
        Ok(hits)
            if hits
                .first()
                .is_some_and(|h| h.id == 777_777 && h.score > 0.999) =>
        {
            idx.len() as i64
        }
        _ => 0,
    }
}

/// Open an in-memory SQLite DB, seed `rows` items, query count, and return row count.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sqlite_seed_count(rows: i64) -> i64 {
    let n = rows.clamp(0, 100_000) as usize;
    let Ok(mut db) = SqliteDb::open(Path::new(":memory:")) else {
        return -1;
    };
    if db.init_items_schema().is_err() {
        return -2;
    }
    if db.bulk_seed_items(n).is_err() {
        return -3;
    }
    db.stats().map_or(-4, |s| s.item_count)
}

/// Create a fresh Plan 9 `Namespace` with an in-memory `/kv` mount and return its handle.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ns_new() -> i64 {
    let id = NEXT_NS_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut ns = Namespace::new();
    let kv = Arc::new(MemTreeFs::new());
    kv.insert("boot", b"ok");
    ns.mount("/kv", kv, BindMode::Replace);
    if let Ok(mut tbl) = ns_table().lock() {
        tbl.insert(id, ns);
    }
    id
}

/// Write `val` to `/kv/k<key>` inside Plan 9 `Namespace` handle `ns_id` and return bytes written.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ns_put_i64(ns_id: i64, key: i64, val: i64) -> i64 {
    let Ok(tbl) = ns_table().lock() else {
        return -1;
    };
    let Some(ns) = tbl.get(&ns_id) else {
        return -2;
    };
    let path = format!("/kv/k{key}");
    let payload = val.to_string();
    ns.write(&path, payload.as_bytes()).map_or(-3, i64::from)
}

/// Read integer stored at `/kv/k<key>` inside Plan 9 `Namespace` handle `ns_id`.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ns_get_i64(ns_id: i64, key: i64) -> i64 {
    let Ok(tbl) = ns_table().lock() else {
        return -1;
    };
    let Some(ns) = tbl.get(&ns_id) else {
        return -2;
    };
    let path = format!("/kv/k{key}");
    let Ok(bytes) = ns.read(&path) else {
        return -3;
    };
    std::str::from_utf8(&bytes)
        .ok()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .unwrap_or(-4)
}

/// Static SQL query check callable from `.tek` code (returns `1` if valid, `0` if invalid).
///
/// # Safety
/// `ddl_ptr`/`sql_ptr` must be valid UTF-8 byte slices of lengths `ddl_len`/`sql_len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_sql_verify(
    ddl_ptr: *const u8,
    ddl_len: usize,
    sql_ptr: *const u8,
    sql_len: usize,
    binds: i64,
) -> i64 {
    if ddl_ptr.is_null() || sql_ptr.is_null() {
        return 0;
    }
    // SAFETY: Caller passes valid static UTF-8 slices from compiled Tektite code.
    let Ok(ddl) = std::str::from_utf8(unsafe { std::slice::from_raw_parts(ddl_ptr, ddl_len) })
    else {
        return 0;
    };
    let Ok(sql) = std::str::from_utf8(unsafe { std::slice::from_raw_parts(sql_ptr, sql_len) })
    else {
        return 0;
    };
    let schema = SqlSchema::parse_ddl(ddl);
    i64::from(schema.verify_query(sql, binds.max(0) as usize).is_ok())
}

// ---------- Native Heap Collections (`Vec`, `Map`, `Str`) & `RingPipe` + `rfork` ----------

use crate::pipeline::RingPipe;
use crate::rfork::CapMask;
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

struct SlabEntry<T> {
    epoch: u32,
    val: Option<T>,
}

/// O(1) type-tagged generational direct-indexed handle table (zero SipHash, zero BTreeMap walks,
/// ABA-safe, and guaranteed disjoint handle spaces across Vec/Map/ByteBuf/IntArr).
struct SlabTable<T> {
    tag: u8,
    slots: Vec<SlabEntry<T>>,
    free: Vec<u32>,
    live: usize,
}

impl<T> SlabTable<T> {
    fn with_tag(tag: u8) -> Self {
        Self {
            tag,
            slots: Vec::with_capacity(64),
            free: Vec::new(),
            live: 0,
        }
    }

    #[inline]
    fn encode(&self, idx: u32, epoch: u32) -> i64 {
        ((u64::from(self.tag) << 56)
            | (u64::from(epoch & 0x00FF_FFFF) << 32)
            | (u64::from(idx) + 1)) as i64
    }

    #[inline]
    fn decode(&self, id: i64) -> Option<(usize, u32)> {
        let raw = id as u64;
        if ((raw >> 56) as u8) != self.tag {
            return None;
        }
        let lo = (raw & 0xFFFF_FFFF) as usize;
        if lo == 0 {
            return None;
        }
        let epoch = ((raw >> 32) & 0x00FF_FFFF) as u32;
        Some((lo - 1, epoch))
    }

    #[inline]
    fn alloc(&mut self, val: T) -> i64 {
        tektite_runtime_core::tasks_core::record_heap_alloc();
        self.live += 1;
        if let Some(idx) = self.free.pop() {
            let e = &mut self.slots[idx as usize];
            e.val = Some(val);
            let epoch = e.epoch;
            self.encode(idx, epoch)
        } else {
            let idx = self.slots.len() as u32;
            self.slots.push(SlabEntry {
                epoch: 1,
                val: Some(val),
            });
            self.encode(idx, 1)
        }
    }

    #[inline]
    fn get(&self, id: &i64) -> Option<&T> {
        let (idx, epoch) = self.decode(*id)?;
        let e = self.slots.get(idx)?;
        if e.epoch != epoch {
            return None;
        }
        e.val.as_ref()
    }

    #[inline]
    fn get_mut(&mut self, id: &i64) -> Option<&mut T> {
        let (idx, epoch) = self.decode(*id)?;
        let e = self.slots.get_mut(idx)?;
        if e.epoch != epoch {
            return None;
        }
        e.val.as_mut()
    }

    #[inline]
    fn remove(&mut self, id: &i64) -> Option<T> {
        let (idx, epoch) = self.decode(*id)?;
        let e = self.slots.get_mut(idx)?;
        if e.epoch != epoch {
            return None;
        }
        let prev = e.val.take()?;
        e.epoch = (e.epoch.wrapping_add(1) & 0x00FF_FFFF).max(1);
        self.free.push(idx as u32);
        self.live = self.live.saturating_sub(1);
        Some(prev)
    }

    #[inline]
    fn len(&self) -> usize {
        self.live
    }
}

static VEC_TABLE: OnceLock<Mutex<SlabTable<Vec<i64>>>> = OnceLock::new();
static MAP_TABLE: OnceLock<Mutex<SlabTable<HashMap<i64, i64>>>> = OnceLock::new();
static SVEC_HANDLE_TABLE: OnceLock<Mutex<SlabTable<Vec<i64>>>> = OnceLock::new();
struct StrSlabSlot {
    val: Option<Arc<str>>,
    epoch: u32,
}

struct StrSlab {
    slots: Vec<StrSlabSlot>,
    free_list: Vec<usize>,
}

static STR_SLAB: OnceLock<RwLock<StrSlab>> = OnceLock::new();
static STR_SLAB_FREE_GEN: AtomicU64 = AtomicU64::new(1);
static EMPTY_STR_HANDLE: OnceLock<i64> = OnceLock::new();
static TK_RT_MULTITHREADED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// C11-readable immutable string view entry (`{ ptr, len }`) stored in fixed-size 4096-entry
/// chunks so `RuntimeTier::Full` C11 `--release` binaries can inline `str_len`, `str_byte_at`,
/// `str_eq`, `str_hash_i64`, `str_index_of`, etc. with zero FFI overhead and zero lock contention.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct TkRtStrView {
    pub ptr: *const u8,
    pub len: usize,
}

/// C11-readable handle-backed `SVEC` view entry (`{ ptr, len, epoch, alive }`) for zero-clone,
/// zero-lock single-threaded `svec_get` / `svec_len` in `RuntimeTier::Full` C11 `--release` binaries.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct TkRtSvecView {
    pub ptr: *const i64,
    pub len: usize,
    pub epoch: u32,
    pub alive: u32,
}

const TK_RT_STR_CHUNK_SHIFT: usize = 12;
const TK_RT_STR_CHUNK_SIZE: usize = 1 << TK_RT_STR_CHUNK_SHIFT;
const TK_RT_STR_MAX_CHUNKS: usize = 2048;

const TK_RT_SVEC_CHUNK_SHIFT: usize = 10;
const TK_RT_SVEC_CHUNK_SIZE: usize = 1 << TK_RT_SVEC_CHUNK_SHIFT;
const TK_RT_SVEC_MAX_CHUNKS: usize = 512;

#[unsafe(no_mangle)]
pub static TK_RT_STR_CHUNKS: [std::sync::atomic::AtomicPtr<TkRtStrView>; TK_RT_STR_MAX_CHUNKS] =
    [const { std::sync::atomic::AtomicPtr::new(std::ptr::null_mut()) }; TK_RT_STR_MAX_CHUNKS];
#[unsafe(no_mangle)]
pub static TK_RT_STR_LEN: AtomicUsize = AtomicUsize::new(0);
#[unsafe(no_mangle)]
pub static TK_RT_STR_FAST_OK: AtomicU64 = AtomicU64::new(1);
#[unsafe(no_mangle)]
pub static TK_RT_CSTR_FAST_OK: AtomicU64 = AtomicU64::new(1);

/// C11-allocated lock-free string chunks (`0x7E` single-thread / pre-spawn + `0x7D` per-thread MT),
/// readable directly from Rust `with_str` / `with_str2` / `with_str3` with zero FFI / RwLock!
const CSTR_HANDLE_TAG: u64 = 0x7E;
const CSTR_MT_HANDLE_TAG: u64 = 0x7D;
const TK_RT_MTCSTR_MAX_CHUNKS: usize = 512;
const TK_RT_MTCSTR_MAX_THREADS: usize = 4096;

#[repr(C)]
pub struct TkMtCstrTable {
    pub chunks: [std::sync::atomic::AtomicPtr<TkRtStrView>; TK_RT_MTCSTR_MAX_CHUNKS],
    pub len: AtomicUsize,
}

#[unsafe(no_mangle)]
pub static TK_RT_CSTR_CHUNKS: [std::sync::atomic::AtomicPtr<TkRtStrView>; TK_RT_STR_MAX_CHUNKS] =
    [const { std::sync::atomic::AtomicPtr::new(std::ptr::null_mut()) }; TK_RT_STR_MAX_CHUNKS];
#[unsafe(no_mangle)]
pub static TK_RT_CSTR_LEN: AtomicUsize = AtomicUsize::new(0);
#[unsafe(no_mangle)]
pub static TK_RT_MTCSTR_TABLES: [std::sync::atomic::AtomicPtr<TkMtCstrTable>;
    TK_RT_MTCSTR_MAX_THREADS] =
    [const { std::sync::atomic::AtomicPtr::new(std::ptr::null_mut()) }; TK_RT_MTCSTR_MAX_THREADS];

#[inline]
fn is_cstr_handle(id: i64) -> bool {
    let tag = (id as u64) >> 56;
    tag == CSTR_HANDLE_TAG || tag == CSTR_MT_HANDLE_TAG
}

#[unsafe(no_mangle)]
pub static TK_RT_SVEC_CHUNKS: [std::sync::atomic::AtomicPtr<TkRtSvecView>; TK_RT_SVEC_MAX_CHUNKS] =
    [const { std::sync::atomic::AtomicPtr::new(std::ptr::null_mut()) }; TK_RT_SVEC_MAX_CHUNKS];
#[unsafe(no_mangle)]
pub static TK_RT_SVEC_LEN: AtomicUsize = AtomicUsize::new(0);
#[unsafe(no_mangle)]
pub static TK_RT_SVEC_FAST_OK: AtomicU64 = AtomicU64::new(1);

/// Called before spawning any OS thread so single-threaded C11 fast paths that could race
/// with concurrent mutations/frees cleanly disable themselves (100% TSan-clean).
pub(crate) fn mark_multithreaded() {
    TK_RT_MULTITHREADED.store(true, Ordering::Release);
    TK_RT_SVEC_FAST_OK.store(0, Ordering::Release);
    if STR_SLAB_FREE_GEN.load(Ordering::Acquire) > 1 {
        TK_RT_STR_FAST_OK.store(0, Ordering::Release);
    }
}

#[inline]
fn publish_str_view(idx: usize, ptr: *const u8, len: usize) {
    let chunk_idx = idx >> TK_RT_STR_CHUNK_SHIFT;
    if chunk_idx >= TK_RT_STR_MAX_CHUNKS {
        return;
    }
    let slot_idx = idx & (TK_RT_STR_CHUNK_SIZE - 1);
    let mut chunk = TK_RT_STR_CHUNKS[chunk_idx].load(Ordering::Acquire);
    if chunk.is_null() {
        let boxed = vec![
            TkRtStrView {
                ptr: std::ptr::null(),
                len: 0,
            };
            TK_RT_STR_CHUNK_SIZE
        ]
        .into_boxed_slice();
        chunk = Box::into_raw(boxed).cast::<TkRtStrView>();
        TK_RT_STR_CHUNKS[chunk_idx].store(chunk, Ordering::Release);
    }
    // SAFETY: `str_slab().write()` serializes all writes to `TK_RT_STR_CHUNKS` and `slot_idx < 4096`.
    unsafe {
        std::ptr::write(chunk.add(slot_idx), TkRtStrView { ptr, len });
    }
}

#[inline]
fn clear_str_view(idx: usize) {
    if TK_RT_MULTITHREADED.load(Ordering::Acquire) {
        TK_RT_STR_FAST_OK.store(0, Ordering::Release);
        return;
    }
    let chunk_idx = idx >> TK_RT_STR_CHUNK_SHIFT;
    if chunk_idx >= TK_RT_STR_MAX_CHUNKS {
        return;
    }
    let chunk = TK_RT_STR_CHUNKS[chunk_idx].load(Ordering::Acquire);
    if !chunk.is_null() {
        let slot_idx = idx & (TK_RT_STR_CHUNK_SIZE - 1);
        // SAFETY: Single-threaded process (`!TK_RT_MULTITHREADED`) under `str_slab().write()`.
        unsafe {
            std::ptr::write(
                chunk.add(slot_idx),
                TkRtStrView {
                    ptr: std::ptr::null(),
                    len: 0,
                },
            );
        }
    }
}

#[inline]
fn publish_svec_view(idx: usize, ptr: *const i64, len: usize, epoch: u32, alive: u32) {
    if TK_RT_SVEC_FAST_OK.load(Ordering::Relaxed) == 0 {
        return;
    }
    let chunk_idx = idx >> TK_RT_SVEC_CHUNK_SHIFT;
    if chunk_idx >= TK_RT_SVEC_MAX_CHUNKS {
        return;
    }
    let slot_idx = idx & (TK_RT_SVEC_CHUNK_SIZE - 1);
    let mut chunk = TK_RT_SVEC_CHUNKS[chunk_idx].load(Ordering::Acquire);
    if chunk.is_null() {
        let boxed = vec![
            TkRtSvecView {
                ptr: std::ptr::null(),
                len: 0,
                epoch: 0,
                alive: 0,
            };
            TK_RT_SVEC_CHUNK_SIZE
        ]
        .into_boxed_slice();
        chunk = Box::into_raw(boxed).cast::<TkRtSvecView>();
        TK_RT_SVEC_CHUNKS[chunk_idx].store(chunk, Ordering::Release);
    }
    // SAFETY: Single-threaded fast path (`TK_RT_SVEC_FAST_OK == 1`) serialized by `svec_handle_table().lock()`.
    unsafe {
        std::ptr::write(
            chunk.add(slot_idx),
            TkRtSvecView {
                ptr,
                len,
                epoch,
                alive,
            },
        );
    }
    if idx + 1 > TK_RT_SVEC_LEN.load(Ordering::Relaxed) {
        TK_RT_SVEC_LEN.store(idx + 1, Ordering::Release);
    }
}

#[inline]
fn empty_str_handle() -> i64 {
    *EMPTY_STR_HANDLE.get_or_init(|| insert_str_static(String::new()))
}

const SVEC_HANDLE_TAG: u8 = 5;

#[inline]
fn svec_handle_table() -> &'static Mutex<SlabTable<Vec<i64>>> {
    SVEC_HANDLE_TABLE.get_or_init(|| Mutex::new(SlabTable::with_tag(SVEC_HANDLE_TAG)))
}

#[inline]
fn is_handle_svec(id: i64) -> bool {
    ((id as u64) >> 56) as u8 == SVEC_HANDLE_TAG
}

pub(crate) fn svec_to_vec(id: i64) -> Vec<String> {
    if is_handle_svec(id) {
        let handles: Vec<i64> = svec_handle_table()
            .lock()
            .ok()
            .and_then(|t| t.get(&id).cloned())
            .unwrap_or_default();
        return handles
            .into_iter()
            .map(|h| get_str_cloned(h).unwrap_or_default())
            .collect();
    }
    tektite_runtime_core::coreutils_core::svec_to_vec(id)
}
static PIPE_TABLE: OnceLock<Mutex<HashMap<i64, RingPipe>>> = OnceLock::new();
static NEXT_HANDLE_ID: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(1);

const TL_STR_CACHE_SIZE: usize = 256;
const TL_STR_CACHE_MASK: usize = TL_STR_CACHE_SIZE - 1;

struct TlStrEntry {
    free_gen: u64,
    id: i64,
    val: Option<Arc<str>>,
}

thread_local! {
    /// Fixed-size O(1) direct-mapped TLS cache for `STR_SLAB` lookups.
    /// Invalidation on `str_free`/`str_arena_reset` only checks `STR_SLAB_FREE_GEN`
    /// per accessed slot — NEVER copying or clearing the global table!
    static TL_STR_CACHE: RefCell<Box<[TlStrEntry]>> = RefCell::new(
        (0..TL_STR_CACHE_SIZE)
            .map(|_| TlStrEntry {
                free_gen: 0,
                id: 0,
                val: None,
            })
            .collect::<Vec<_>>()
            .into_boxed_slice(),
    );
}

fn str_slab() -> &'static RwLock<StrSlab> {
    STR_SLAB.get_or_init(|| {
        RwLock::new(StrSlab {
            slots: Vec::with_capacity(256),
            free_list: Vec::new(),
        })
    })
}

#[inline]
fn decode_str_handle(id: i64) -> Option<(usize, u32)> {
    if id <= 0 {
        return None;
    }
    let raw = id as u64;
    if (raw >> 56) != 0 {
        return None;
    }
    let lo = (raw & 0xFFFF_FFFF) as usize;
    let idx = lo.checked_sub(1)?;
    let epoch = ((raw >> 32) & 0x00FF_FFFF) as u32;
    Some((idx, epoch))
}

#[inline]
fn encode_str_handle(idx: usize, epoch: u32) -> i64 {
    (((u64::from(epoch & 0x00FF_FFFF)) << 32) | ((idx + 1) as u64)) as i64
}

#[inline]
fn get_str_arc(id: i64) -> Option<Arc<str>> {
    let (idx, epoch) = decode_str_handle(id)?;
    let fg = STR_SLAB_FREE_GEN.load(Ordering::Acquire);
    let slot_idx = (id as usize) & TL_STR_CACHE_MASK;
    if let Some(hit) = TL_STR_CACHE.with(|cell| {
        let c = cell.borrow();
        let e = &c[slot_idx];
        if e.id == id && e.free_gen == fg {
            e.val.clone()
        } else {
            None
        }
    }) {
        return Some(hit);
    }
    let arc = str_slab().read().ok().and_then(|t| {
        let s = t.slots.get(idx)?;
        if s.epoch == epoch {
            s.val.clone()
        } else {
            None
        }
    })?;
    let _ = TL_STR_CACHE.try_with(|cell| {
        let mut c = cell.borrow_mut();
        c[slot_idx] = TlStrEntry {
            free_gen: fg,
            id,
            val: Some(arc.clone()),
        };
    });
    Some(arc)
}

#[inline]
fn lookup_cstr_slice<'a>(id: i64) -> Option<&'a str> {
    let raw = id as u64;
    let tag = raw >> 56;
    if tag == CSTR_HANDLE_TAG {
        let slot = (raw & 0x00FF_FFFF_FFFF_FFFF) as usize;
        if slot == 0 {
            return None;
        }
        let idx = slot - 1;
        let count = TK_RT_CSTR_LEN.load(Ordering::Acquire);
        if idx >= count {
            return None;
        }
        let cidx = idx >> TK_RT_STR_CHUNK_SHIFT;
        if cidx >= TK_RT_STR_MAX_CHUNKS {
            return None;
        }
        let chunk = TK_RT_CSTR_CHUNKS[cidx].load(Ordering::Acquire);
        if chunk.is_null() {
            return None;
        }
        let view = unsafe { *chunk.add(idx & (TK_RT_STR_CHUNK_SIZE - 1)) };
        if view.ptr.is_null() {
            return None;
        }
        let bytes = unsafe { std::slice::from_raw_parts(view.ptr, view.len) };
        return std::str::from_utf8(bytes).ok();
    }
    if tag == CSTR_MT_HANDLE_TAG {
        let tid = ((raw >> 32) & 0xFFF) as usize;
        let slot = (raw & 0xFFFF_FFFF) as usize;
        if tid == 0 || tid >= TK_RT_MTCSTR_MAX_THREADS || slot == 0 {
            return None;
        }
        let tbl_ptr = TK_RT_MTCSTR_TABLES[tid].load(Ordering::Acquire);
        if tbl_ptr.is_null() {
            return None;
        }
        // SAFETY: `full_str_fast.h` publishes immutable `TkMtCstrTable` chunks before updating `len` with `Release` and keeps them alive until process exit.
        let tbl = unsafe { &*tbl_ptr };
        let idx = slot - 1;
        if idx >= tbl.len.load(Ordering::Acquire) {
            return None;
        }
        let cidx = idx >> TK_RT_STR_CHUNK_SHIFT;
        if cidx >= TK_RT_MTCSTR_MAX_CHUNKS {
            return None;
        }
        let chunk = tbl.chunks[cidx].load(Ordering::Acquire);
        if chunk.is_null() {
            return None;
        }
        let view = unsafe { *chunk.add(idx & (TK_RT_STR_CHUNK_SIZE - 1)) };
        if view.ptr.is_null() {
            return None;
        }
        let bytes = unsafe { std::slice::from_raw_parts(view.ptr, view.len) };
        return std::str::from_utf8(bytes).ok();
    }
    None
}

#[inline]
fn with_str<R>(id: i64, f: impl FnOnce(&str) -> R) -> Option<R> {
    if id <= 0 {
        return None;
    }
    if is_cstr_handle(id) {
        return lookup_cstr_slice(id).map(f);
    }
    let arc = get_str_arc(id)?;
    Some(f(&arc))
}

#[inline]
fn with_str2<R>(a: i64, b: i64, f: impl FnOnce(&str, &str) -> R) -> Option<R> {
    if a <= 0 || b <= 0 {
        return None;
    }
    let a_c = is_cstr_handle(a);
    let b_c = is_cstr_handle(b);
    let a_arc = if a_c { None } else { Some(get_str_arc(a)?) };
    let b_arc = if b_c { None } else { Some(get_str_arc(b)?) };
    let sa: &str = if a_c {
        lookup_cstr_slice(a)?
    } else {
        a_arc.as_deref()?
    };
    let sb: &str = if b_c {
        lookup_cstr_slice(b)?
    } else {
        b_arc.as_deref()?
    };
    Some(f(sa, sb))
}

#[inline]
fn with_str3<R>(a: i64, b: i64, c: i64, f: impl FnOnce(&str, &str, &str) -> R) -> Option<R> {
    if a <= 0 || b <= 0 || c <= 0 {
        return None;
    }
    let a_c = is_cstr_handle(a);
    let b_c = is_cstr_handle(b);
    let c_c = is_cstr_handle(c);
    let a_arc = if a_c { None } else { Some(get_str_arc(a)?) };
    let b_arc = if b_c { None } else { Some(get_str_arc(b)?) };
    let c_arc = if c_c { None } else { Some(get_str_arc(c)?) };
    let sa: &str = if a_c {
        lookup_cstr_slice(a)?
    } else {
        a_arc.as_deref()?
    };
    let sb: &str = if b_c {
        lookup_cstr_slice(b)?
    } else {
        b_arc.as_deref()?
    };
    let sc: &str = if c_c {
        lookup_cstr_slice(c)?
    } else {
        c_arc.as_deref()?
    };
    Some(f(sa, sb, sc))
}

fn alloc_handle() -> i64 {
    tektite_runtime_core::tasks_core::record_heap_alloc();
    NEXT_HANDLE_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

fn vec_table() -> &'static Mutex<SlabTable<Vec<i64>>> {
    VEC_TABLE.get_or_init(|| Mutex::new(SlabTable::with_tag(1)))
}

fn map_table() -> &'static Mutex<SlabTable<HashMap<i64, i64>>> {
    MAP_TABLE.get_or_init(|| Mutex::new(SlabTable::with_tag(2)))
}

fn pipe_table() -> &'static Mutex<HashMap<i64, RingPipe>> {
    PIPE_TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn vec_live_count() -> usize {
    vec_table().lock().map_or(0, |t| t.len())
}

pub(crate) fn map_live_count() -> usize {
    map_table().lock().map_or(0, |t| t.len())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_vec_new() -> i64 {
    vec_table().lock().map_or(0, |mut t| t.alloc(Vec::new()))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_vec_with_capacity(cap: i64) -> i64 {
    let c = (cap.max(0) as usize).min(1 << 28);
    vec_table()
        .lock()
        .map_or(0, |mut t| t.alloc(Vec::with_capacity(c)))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_vec_push(id: i64, val: i64) -> i64 {
    if let Ok(mut t) = vec_table().lock()
        && let Some(v) = t.get_mut(&id)
    {
        v.push(val);
        return v.len() as i64;
    }
    -1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_vec_get(id: i64, idx: i64) -> i64 {
    if idx < 0 {
        return 0;
    }
    if let Ok(t) = vec_table().lock()
        && let Some(v) = t.get(&id)
    {
        return v.get(idx as usize).copied().unwrap_or(0);
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_vec_set(id: i64, idx: i64, val: i64) -> i64 {
    if idx < 0 {
        return 0;
    }
    if let Ok(mut t) = vec_table().lock()
        && let Some(v) = t.get_mut(&id)
        && let Some(slot) = v.get_mut(idx as usize)
    {
        *slot = val;
        return 1;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_vec_len(id: i64) -> i64 {
    vec_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&id).map(|v| v.len() as i64))
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_vec_sum(id: i64) -> i64 {
    vec_table()
        .lock()
        .ok()
        .and_then(|t| {
            t.get(&id)
                .map(|v| v.iter().copied().fold(0i64, i64::wrapping_add))
        })
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_vec_sum_f64_bits(id: i64) -> i64 {
    vec_table()
        .lock()
        .ok()
        .and_then(|t| {
            t.get(&id).map(|v| {
                let s: f64 = v.iter().map(|&b| f64::from_bits(b as u64)).sum();
                s.to_bits() as i64
            })
        })
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_vec_sort(id: i64) -> i64 {
    if let Ok(mut t) = vec_table().lock()
        && let Some(v) = t.get_mut(&id)
    {
        v.sort_unstable();
        return v.len() as i64;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_vec_sort_f64(id: i64) -> i64 {
    if let Ok(mut t) = vec_table().lock()
        && let Some(v) = t.get_mut(&id)
    {
        v.sort_unstable_by(|&a, &b| f64::from_bits(a as u64).total_cmp(&f64::from_bits(b as u64)));
        return v.len() as i64;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_vec_pop(id: i64) -> i64 {
    if let Ok(mut t) = vec_table().lock()
        && let Some(v) = t.get_mut(&id)
    {
        return v.pop().unwrap_or(0);
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_vec_free(id: i64) -> i64 {
    i64::from(
        vec_table()
            .lock()
            .ok()
            .is_some_and(|mut t| t.remove(&id).is_some()),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_map_new() -> i64 {
    map_table()
        .lock()
        .map_or(0, |mut t| t.alloc(HashMap::new()))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_map_with_capacity(cap: i64) -> i64 {
    let c = (cap.max(0) as usize).min(1 << 26);
    map_table()
        .lock()
        .map_or(0, |mut t| t.alloc(HashMap::with_capacity(c)))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_map_set(id: i64, k: i64, v: i64) -> i64 {
    if let Ok(mut t) = map_table().lock()
        && let Some(m) = t.get_mut(&id)
    {
        m.insert(k, v);
        return m.len() as i64;
    }
    -1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_map_get(id: i64, k: i64, default_val: i64) -> i64 {
    map_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&id).and_then(|m| m.get(&k).copied()))
        .unwrap_or(default_val)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_map_has(id: i64, k: i64) -> i64 {
    i64::from(
        map_table()
            .lock()
            .ok()
            .is_some_and(|t| t.get(&id).is_some_and(|m| m.contains_key(&k))),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_map_del(id: i64, k: i64) -> i64 {
    i64::from(
        map_table()
            .lock()
            .ok()
            .is_some_and(|mut t| t.get_mut(&id).is_some_and(|m| m.remove(&k).is_some())),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_map_len(id: i64) -> i64 {
    map_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&id).map(|m| m.len() as i64))
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_map_free(id: i64) -> i64 {
    i64::from(
        map_table()
            .lock()
            .ok()
            .is_some_and(|mut t| t.remove(&id).is_some()),
    )
}

/// Allocate a `Str` handle from raw UTF-8 bytes (used by fused C11 f-string formatting).
///
/// # Safety
/// `ptr` must be valid for `len` bytes when `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_str_new_raw(ptr: *const u8, len: i64) -> i64 {
    if ptr.is_null() || len <= 0 {
        return empty_str_handle();
    }
    // SAFETY: Caller guarantees `ptr` is valid for `len` bytes.
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
    match std::str::from_utf8(bytes) {
        Ok(s) => insert_str_slice(s),
        Err(_) => insert_str(String::from_utf8_lossy(bytes).into_owned()),
    }
}

/// Fast-path `Str` allocation for compiler-emitted f-strings whose segments are proven valid UTF-8.
///
/// # Safety
/// `ptr` must point to `len` bytes of valid UTF-8 when `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_str_new_utf8(ptr: *const u8, len: i64) -> i64 {
    if ptr.is_null() || len <= 0 {
        return empty_str_handle();
    }
    // SAFETY: Caller guarantees `ptr` is valid UTF-8 for `len` bytes.
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
    match std::str::from_utf8(bytes) {
        Ok(s) => insert_str_slice(s),
        Err(_) => insert_str(String::from_utf8_lossy(bytes).into_owned()),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_from_i64(n: i64) -> i64 {
    insert_str(n.to_string())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_from_f64_bits(bits: i64) -> i64 {
    let f = f64::from_bits(bits as u64);
    insert_str(f.to_string())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_len(id: i64) -> i64 {
    with_str(id, |s| s.len() as i64).unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_ptr(id: i64) -> i64 {
    with_str(id, |s| s.as_ptr() as i64).unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_concat(a: i64, b: i64) -> i64 {
    let combined = with_str2(a, b, |sa, sb| {
        let mut out = String::with_capacity(sa.len() + sb.len());
        out.push_str(sa);
        out.push_str(sb);
        out
    })
    .unwrap_or_else(|| {
        let sa = get_str_cloned(a).unwrap_or_default();
        let sb = get_str_cloned(b).unwrap_or_default();
        format!("{sa}{sb}")
    });
    insert_str(combined)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_eq(a: i64, b: i64) -> i64 {
    if a == b && a != 0 {
        return 1;
    }
    i64::from(with_str2(a, b, |sa, sb| sa == sb).unwrap_or(false))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_blake3_i64(id: i64) -> i64 {
    let digest = with_str(id, |s| blake3_hash(s.as_bytes())).unwrap_or([0u8; 32]);
    i64::from_le_bytes(digest[..8].try_into().unwrap_or([0; 8]))
}

#[inline]
fn fnv1a_mix64(bytes: &[u8]) -> i64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^= h >> 33;
    h as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_fmt_spec(val: i64, kind: i64, spec_id: i64) -> i64 {
    let formatted = if kind == 2 {
        with_str2(val, spec_id, |s, spec| {
            tektite_runtime_core::coreutils_core::format_with_spec_core(val, kind, Some(s), spec)
        })
        .unwrap_or_default()
    } else {
        with_str(spec_id, |spec| {
            tektite_runtime_core::coreutils_core::format_with_spec_core(val, kind, None, spec)
        })
        .unwrap_or_default()
    };
    insert_str(formatted)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_hash_i64(id: i64) -> i64 {
    with_str(id, |s| fnv1a_mix64(s.as_bytes())).unwrap_or_else(|| fnv1a_mix64(b""))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_free(id: i64) -> i64 {
    if id <= 0 {
        return 0;
    }
    if is_cstr_handle(id) {
        return 1;
    }
    let Some((idx, epoch)) = decode_str_handle(id) else {
        return 0;
    };
    if let Ok(mut t) = str_slab().write()
        && let Some(slot) = t.slots.get_mut(idx)
        && slot.epoch == epoch
        && slot.val.take().is_some()
    {
        slot.epoch = (slot.epoch.wrapping_add(1)) & 0x00FF_FFFF;
        if slot.epoch == 0 {
            slot.epoch = 1;
        }
        clear_str_view(idx);
        t.free_list.push(idx);
        STR_SLAB_FREE_GEN.fetch_add(1, Ordering::Release);
        return 1;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_pipe_new(cap: i64) -> i64 {
    let id = alloc_handle();
    if let Ok(mut t) = pipe_table().lock() {
        t.insert(id, RingPipe::with_capacity(cap.clamp(64, 1 << 22) as usize));
    }
    id
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_pipe_write_i64(id: i64, val: i64) -> i64 {
    if let Ok(mut t) = pipe_table().lock()
        && let Some(p) = t.get_mut(&id)
    {
        return p.write(&val.to_le_bytes()).map_or(-1, |n| n as i64);
    }
    -1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_pipe_read_i64(id: i64) -> i64 {
    if let Ok(mut t) = pipe_table().lock()
        && let Some(p) = t.get_mut(&id)
    {
        let mut buf = [0u8; 8];
        if p.read(&mut buf) == 8 {
            return i64::from_le_bytes(buf);
        }
    }
    0
}

/// Monotone `rfork` capability attenuation check callable directly from `.tek`:
/// returns `child_mask` if `child_mask ⊆ parent_mask`, or `-1` on rejected escalation.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_rfork_attenuate(parent_bits: i64, child_bits: i64) -> i64 {
    let p = parent_bits.max(0) as u32;
    let c = child_bits.max(0) as u32;
    if (c & !p) != 0 {
        -1
    } else {
        let _ = CapMask::SAFE_ALL;
        i64::from(c)
    }
}

// ---------- First-Class String Literals + Native Fs / SQLite / NS / JSON / HTTP / CLI ----------

use crate::simd_json::JsonTape;

const SQL_BATCH_SIZE: usize = 100;

#[derive(Clone, Copy)]
enum SqlBatchVal {
    I64(i64),
    F64(f64),
    Text(u32, u32),
    Null,
}

struct SqlInsertBatch {
    prefix: String,
    arity: usize,
    batch_raw: *mut rusqlite::ffi::sqlite3_stmt,
    buffered_rows: usize,
    vals: Vec<SqlBatchVal>,
    text_arena: Vec<u8>,
}

// SAFETY: Serialized by `SQLITE_POOL_LOCK` (or single-threaded mode).
unsafe impl Send for SqlInsertBatch {}

impl Drop for SqlInsertBatch {
    fn drop(&mut self) {
        if !self.batch_raw.is_null() {
            unsafe {
                rusqlite::ffi::sqlite3_finalize(self.batch_raw);
            }
            self.batch_raw = std::ptr::null_mut();
        }
    }
}

/// Detect simple single-statement `INSERT [OR ...] INTO ... VALUES (?1, ?2, ..., ?K)` with `1 <= K <= 16`
/// and no `RETURNING` clause so bulk transactional inserts can be transparently batched in 64-row chunks.
fn parse_batchable_insert(sql: &str) -> Option<(String, usize)> {
    let trimmed = sql.trim().trim_end_matches(';').trim();
    if trimmed.contains(';') {
        return None;
    }
    let upper = trimmed.to_ascii_uppercase();
    if !upper.starts_with("INSERT ") || upper.contains("RETURNING") {
        return None;
    }
    let v_pos = upper.rfind("VALUES")?;
    let before = &trimmed.as_bytes()[..v_pos];
    if before.is_empty()
        || (!before[before.len() - 1].is_ascii_whitespace() && before[before.len() - 1] != b')')
    {
        return None;
    }
    let after = trimmed[v_pos + 6..].trim();
    if !after.starts_with('(') || !after.ends_with(')') {
        return None;
    }
    let inner = &after[1..after.len() - 1];
    let mut arity = 0usize;
    for part in inner.split(',') {
        let tok = part.trim();
        arity += 1;
        if arity > 16 {
            return None;
        }
        let expected = format!("?{arity}");
        if tok != "?" && tok != expected {
            return None;
        }
    }
    if arity == 0 {
        return None;
    }
    let prefix = format!("{} ", trimmed[..v_pos + 6].trim_end());
    Some((prefix, arity))
}

struct PreparedSqlStmt {
    db_id: i64,
    db_raw: *mut rusqlite::ffi::sqlite3,
    raw: *mut rusqlite::ffi::sqlite3_stmt,
    col_count: i32,
    json_col_prefixes: Vec<String>,
    has_row: bool,
    is_reset: bool,
    bindings_clean: bool,
    /// Bitmask of parameter indices `1..=63` bound with temporary caller `SQLITE_STATIC` pointers
    /// that must be cleared (via `sqlite3_bind_null`) before any subsequent `sqlite3_step` that
    /// does not overwrite them. Bit 0 is set if any index >= 64 was bound statically.
    dangling_static_mask: u64,
    insert_batch: Option<SqlInsertBatch>,
}

#[repr(C)]
pub struct TkSqlBindOp {
    pub kind: i32,
    pub idx: i32,
    pub val: i64,
    pub ptr: *const u8,
}

// SAFETY: Every access to `PreparedSqlStmt::raw` is strictly serialized by `SQLITE_POOL: Mutex<SqlitePool>`.
unsafe impl Send for PreparedSqlStmt {}

impl Drop for PreparedSqlStmt {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` was created by `sqlite3_prepare_v2` and is finalized exactly once.
            unsafe {
                rusqlite::ffi::sqlite3_finalize(self.raw);
            }
            self.raw = std::ptr::null_mut();
        }
    }
}

struct RawSqliteDb {
    raw: *mut rusqlite::ffi::sqlite3,
}

// SAFETY: Every access to `RawSqliteDb::raw` is serialized by `SQLITE_POOL_LOCK` (or
// compile-time proven single-threaded execution via `SQLITE_SINGLE_THREADED`).
unsafe impl Send for RawSqliteDb {}

impl Drop for RawSqliteDb {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe {
                rusqlite::ffi::sqlite3_close(self.raw);
            }
            self.raw = std::ptr::null_mut();
        }
    }
}

impl RawSqliteDb {
    fn open(path: &str) -> Option<Self> {
        let c_path = std::ffi::CString::new(path).ok()?;
        let mut raw: *mut rusqlite::ffi::sqlite3 = std::ptr::null_mut();
        let flags = rusqlite::ffi::SQLITE_OPEN_READWRITE
            | rusqlite::ffi::SQLITE_OPEN_CREATE
            | rusqlite::ffi::SQLITE_OPEN_NOMUTEX;
        let rc = unsafe {
            rusqlite::ffi::sqlite3_open_v2(c_path.as_ptr(), &mut raw, flags, std::ptr::null())
        };
        if rc != rusqlite::ffi::SQLITE_OK || raw.is_null() {
            if !raw.is_null() {
                unsafe {
                    rusqlite::ffi::sqlite3_close(raw);
                }
            }
            return None;
        }
        Some(Self { raw })
    }

    #[inline]
    fn handle(&self) -> *mut rusqlite::ffi::sqlite3 {
        self.raw
    }

    fn exec_batch(&self, sql: &str) -> bool {
        let Ok(c_sql) = std::ffi::CString::new(sql) else {
            return false;
        };
        let mut errmsg: *mut std::ffi::c_char = std::ptr::null_mut();
        let rc = unsafe {
            rusqlite::ffi::sqlite3_exec(
                self.raw,
                c_sql.as_ptr(),
                None,
                std::ptr::null_mut(),
                &mut errmsg,
            )
        };
        if !errmsg.is_null() {
            unsafe {
                rusqlite::ffi::sqlite3_free(errmsg.cast());
            }
        }
        rc == rusqlite::ffi::SQLITE_OK
    }

    fn query_i64(&self, sql: &str) -> Option<i64> {
        let mut stmt: *mut rusqlite::ffi::sqlite3_stmt = std::ptr::null_mut();
        let rc = unsafe {
            rusqlite::ffi::sqlite3_prepare_v2(
                self.raw,
                sql.as_ptr().cast(),
                sql.len().min(i32::MAX as usize) as i32,
                &mut stmt,
                std::ptr::null_mut(),
            )
        };
        if rc != rusqlite::ffi::SQLITE_OK || stmt.is_null() {
            if !stmt.is_null() {
                unsafe {
                    rusqlite::ffi::sqlite3_finalize(stmt);
                }
            }
            return None;
        }
        let val = unsafe {
            if rusqlite::ffi::sqlite3_step(stmt) == rusqlite::ffi::SQLITE_ROW {
                Some(rusqlite::ffi::sqlite3_column_int64(stmt, 0))
            } else {
                None
            }
        };
        unsafe {
            rusqlite::ffi::sqlite3_finalize(stmt);
        }
        val
    }

    fn query_str(&self, sql: &str) -> Option<String> {
        let mut stmt: *mut rusqlite::ffi::sqlite3_stmt = std::ptr::null_mut();
        let rc = unsafe {
            rusqlite::ffi::sqlite3_prepare_v2(
                self.raw,
                sql.as_ptr().cast(),
                sql.len().min(i32::MAX as usize) as i32,
                &mut stmt,
                std::ptr::null_mut(),
            )
        };
        if rc != rusqlite::ffi::SQLITE_OK || stmt.is_null() {
            if !stmt.is_null() {
                unsafe {
                    rusqlite::ffi::sqlite3_finalize(stmt);
                }
            }
            return None;
        }
        let val = unsafe {
            if rusqlite::ffi::sqlite3_step(stmt) == rusqlite::ffi::SQLITE_ROW {
                let ptr = rusqlite::ffi::sqlite3_column_text(stmt, 0);
                let len = rusqlite::ffi::sqlite3_column_bytes(stmt, 0).max(0) as usize;
                if ptr.is_null() || len == 0 {
                    Some(String::new())
                } else {
                    let bytes = std::slice::from_raw_parts(ptr, len);
                    Some(String::from_utf8_lossy(bytes).into_owned())
                }
            } else {
                None
            }
        };
        unsafe {
            rusqlite::ffi::sqlite3_finalize(stmt);
        }
        val
    }

    fn query_rows_pipe(&self, sql: &str) -> String {
        let mut stmt: *mut rusqlite::ffi::sqlite3_stmt = std::ptr::null_mut();
        let rc = unsafe {
            rusqlite::ffi::sqlite3_prepare_v2(
                self.raw,
                sql.as_ptr().cast(),
                sql.len().min(i32::MAX as usize) as i32,
                &mut stmt,
                std::ptr::null_mut(),
            )
        };
        if rc != rusqlite::ffi::SQLITE_OK || stmt.is_null() {
            if !stmt.is_null() {
                unsafe {
                    rusqlite::ffi::sqlite3_finalize(stmt);
                }
            }
            return String::new();
        }
        let col_count = unsafe { rusqlite::ffi::sqlite3_column_count(stmt) }.max(0);
        let mut lines = Vec::new();
        unsafe {
            while rusqlite::ffi::sqlite3_step(stmt) == rusqlite::ffi::SQLITE_ROW {
                let mut cols = Vec::with_capacity(col_count as usize);
                for c in 0..col_count {
                    let ty = rusqlite::ffi::sqlite3_column_type(stmt, c);
                    let cell = match ty {
                        rusqlite::ffi::SQLITE_NULL => "null".to_string(),
                        rusqlite::ffi::SQLITE_INTEGER => {
                            rusqlite::ffi::sqlite3_column_int64(stmt, c).to_string()
                        }
                        rusqlite::ffi::SQLITE_FLOAT => {
                            format!("{}", rusqlite::ffi::sqlite3_column_double(stmt, c))
                        }
                        rusqlite::ffi::SQLITE_TEXT => {
                            let ptr = rusqlite::ffi::sqlite3_column_text(stmt, c);
                            let len = rusqlite::ffi::sqlite3_column_bytes(stmt, c).max(0) as usize;
                            if ptr.is_null() || len == 0 {
                                String::new()
                            } else {
                                String::from_utf8_lossy(std::slice::from_raw_parts(ptr, len))
                                    .into_owned()
                            }
                        }
                        rusqlite::ffi::SQLITE_BLOB => {
                            let len = rusqlite::ffi::sqlite3_column_bytes(stmt, c).max(0) as usize;
                            format!("<{len}B>")
                        }
                        _ => String::new(),
                    };
                    cols.push(cell);
                }
                lines.push(cols.join("|"));
            }
            rusqlite::ffi::sqlite3_finalize(stmt);
        }
        lines.join("\n")
    }

    fn query_json(&self, sql: &str) -> String {
        let mut stmt: *mut rusqlite::ffi::sqlite3_stmt = std::ptr::null_mut();
        let rc = unsafe {
            rusqlite::ffi::sqlite3_prepare_v2(
                self.raw,
                sql.as_ptr().cast(),
                sql.len().min(i32::MAX as usize) as i32,
                &mut stmt,
                std::ptr::null_mut(),
            )
        };
        if rc != rusqlite::ffi::SQLITE_OK || stmt.is_null() {
            if !stmt.is_null() {
                unsafe {
                    rusqlite::ffi::sqlite3_finalize(stmt);
                }
            }
            return "[]".to_string();
        }
        let col_count = unsafe { rusqlite::ffi::sqlite3_column_count(stmt) }.max(0);
        let mut prefs = Vec::with_capacity(col_count as usize);
        for i in 0..col_count {
            let name_ptr = unsafe { rusqlite::ffi::sqlite3_column_name(stmt, i) };
            let cn = if name_ptr.is_null() {
                ""
            } else {
                unsafe { std::ffi::CStr::from_ptr(name_ptr) }
                    .to_str()
                    .unwrap_or("")
            };
            let mut p = String::with_capacity(cn.len() + 4);
            p.push(if i == 0 { '{' } else { ',' });
            push_json_escaped(&mut p, cn);
            p.push(':');
            prefs.push(p);
        }
        let mut tmp = PreparedSqlStmt {
            db_id: 0,
            db_raw: std::ptr::null_mut(),
            raw: stmt,
            col_count,
            json_col_prefixes: prefs,
            has_row: false,
            is_reset: true,
            bindings_clean: true,
            dangling_static_mask: 0,
            insert_batch: None,
        };
        let mut out = String::with_capacity(4096);
        unsafe {
            sqlite_drain_json_rows(&mut tmp, &mut out);
        }
        out
    }
}

struct SqlitePool {
    dbs: HashMap<i64, RawSqliteDb>,
    stmts: SlabTable<PreparedSqlStmt>,
    json_scratch: String,
    /// Handle of the single prepared statement (if any) currently holding buffered insert rows.
    /// Zero in the common case so flush checks are a single integer compare.
    pending_batch_stmt_id: i64,
}

impl SqlitePool {
    #[inline]
    fn flush_pending_batch(&mut self) -> i64 {
        let sid = self.pending_batch_stmt_id;
        if sid == 0 {
            return 0;
        }
        self.pending_batch_stmt_id = 0;
        let Some(ps) = self.stmts.get_mut(&sid) else {
            return 0;
        };
        sqlite_flush_stmt_batch(ps)
    }
}

fn sqlite_flush_stmt_batch(ps: &mut PreparedSqlStmt) -> i64 {
    let Some(ref mut batch) = ps.insert_batch else {
        return 0;
    };
    let rows = batch.buffered_rows;
    if rows == 0 {
        return 0;
    }
    let arity = batch.arity;
    unsafe {
        if rows == SQL_BATCH_SIZE {
            if batch.batch_raw.is_null() && !ps.db_raw.is_null() {
                let mut sql =
                    String::with_capacity(batch.prefix.len() + SQL_BATCH_SIZE * arity * 4 + 64);
                sql.push_str(&batch.prefix);
                for r in 0..SQL_BATCH_SIZE {
                    if r > 0 {
                        sql.push(',');
                    }
                    sql.push('(');
                    for c in 0..arity {
                        if c > 0 {
                            sql.push(',');
                        }
                        use std::fmt::Write as _;
                        let _ = write!(sql, "?{}", r * arity + c + 1);
                    }
                    sql.push(')');
                }
                let mut raw_b: *mut rusqlite::ffi::sqlite3_stmt = std::ptr::null_mut();
                let rc = rusqlite::ffi::sqlite3_prepare_v3(
                    ps.db_raw,
                    sql.as_ptr().cast(),
                    sql.len().min(i32::MAX as usize) as i32,
                    rusqlite::ffi::SQLITE_PREPARE_PERSISTENT,
                    &mut raw_b,
                    std::ptr::null_mut(),
                );
                if rc == rusqlite::ffi::SQLITE_OK && !raw_b.is_null() {
                    batch.batch_raw = raw_b;
                } else if !raw_b.is_null() {
                    rusqlite::ffi::sqlite3_finalize(raw_b);
                }
            }
            if !batch.batch_raw.is_null() {
                let braw = batch.batch_raw;
                let static_dtor = rusqlite::ffi::SQLITE_STATIC();
                let arena = batch.text_arena.as_ptr();
                for (i, &val) in batch.vals.iter().enumerate() {
                    let pidx = (i + 1) as i32;
                    match val {
                        SqlBatchVal::I64(v) => {
                            let _ = rusqlite::ffi::sqlite3_bind_int64(braw, pidx, v);
                        }
                        SqlBatchVal::F64(f) => {
                            let _ = rusqlite::ffi::sqlite3_bind_double(braw, pidx, f);
                        }
                        SqlBatchVal::Text(off, len) => {
                            let ptr = if len == 0 {
                                c"".as_ptr()
                            } else {
                                arena.add(off as usize).cast()
                            };
                            let _ = rusqlite::ffi::sqlite3_bind_text(
                                braw,
                                pidx,
                                ptr,
                                len as i32,
                                static_dtor,
                            );
                        }
                        SqlBatchVal::Null => {
                            let _ = rusqlite::ffi::sqlite3_bind_null(braw, pidx);
                        }
                    }
                }
                let rc = rusqlite::ffi::sqlite3_step(braw);
                rusqlite::ffi::sqlite3_reset(braw);
                if rc == rusqlite::ffi::SQLITE_DONE {
                    batch.buffered_rows = 0;
                    batch.vals.clear();
                    batch.text_arena.clear();
                    return 0;
                }
            }
        }
        // Remainder (< SQL_BATCH_SIZE) or error-replay fallback: execute row-by-row via `ps.raw`.
        let raw = ps.raw;
        let static_dtor = rusqlite::ffi::SQLITE_STATIC();
        let arena = batch.text_arena.as_ptr();
        let mut status = 0i64;
        for r in 0..rows {
            let base = r * arity;
            for c in 0..arity {
                let pidx = (c + 1) as i32;
                match batch.vals[base + c] {
                    SqlBatchVal::I64(v) => {
                        let _ = rusqlite::ffi::sqlite3_bind_int64(raw, pidx, v);
                    }
                    SqlBatchVal::F64(f) => {
                        let _ = rusqlite::ffi::sqlite3_bind_double(raw, pidx, f);
                    }
                    SqlBatchVal::Text(off, len) => {
                        let ptr = if len == 0 {
                            c"".as_ptr()
                        } else {
                            arena.add(off as usize).cast()
                        };
                        let _ = rusqlite::ffi::sqlite3_bind_text(
                            raw,
                            pidx,
                            ptr,
                            len as i32,
                            static_dtor,
                        );
                    }
                    SqlBatchVal::Null => {
                        let _ = rusqlite::ffi::sqlite3_bind_null(raw, pidx);
                    }
                }
            }
            let rc = rusqlite::ffi::sqlite3_step(raw);
            rusqlite::ffi::sqlite3_reset(raw);
            if rc != rusqlite::ffi::SQLITE_DONE && rc != rusqlite::ffi::SQLITE_ROW {
                status = -3;
            }
        }
        // Clear any temporary SQLITE_STATIC pointers left bound to `ps.raw` after replay.
        rusqlite::ffi::sqlite3_clear_bindings(raw);
        ps.dangling_static_mask = 0;
        ps.is_reset = true;
        ps.bindings_clean = true;
        batch.buffered_rows = 0;
        batch.vals.clear();
        batch.text_arena.clear();
        status
    }
}

struct SyncUnsafePool(std::cell::UnsafeCell<Option<SqlitePool>>);
// SAFETY: Accessed either under `SQLITE_POOL_LOCK` (multi-threaded) or exclusively by the
// single OS thread when `TK_RT_SINGLE_THREADED` was set once before `main()`.
unsafe impl Sync for SyncUnsafePool {}

static SQLITE_POOL_DATA: SyncUnsafePool = SyncUnsafePool(std::cell::UnsafeCell::new(None));
static SQLITE_POOL_LOCK: Mutex<()> = Mutex::new(());
static SQLITE_SINGLE_THREADED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Called once at startup before `tk_fn_main()` when the compiler proves the binary is
/// strictly single-threaded (zero `thread_spawn` / server / async workers).
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_set_single_threaded(flag: i64) {
    SQLITE_SINGLE_THREADED.store(flag != 0, Ordering::Release);
}

#[inline]
fn init_sqlite_pool_inner(slot: &mut Option<SqlitePool>) -> &mut SqlitePool {
    slot.get_or_insert_with(|| {
        // Disable global `mem0.mutex` memory accounting inside SQLite (safe no-op if already initialized).
        // When compile-time proven single-threaded, also disable SQLite's internal mutexes completely!
        unsafe {
            if SQLITE_SINGLE_THREADED.load(Ordering::Relaxed) {
                let _ = rusqlite::ffi::sqlite3_config(rusqlite::ffi::SQLITE_CONFIG_SINGLETHREAD);
            }
            let _ = rusqlite::ffi::sqlite3_config(rusqlite::ffi::SQLITE_CONFIG_MEMSTATUS, 0i32);
        }
        SqlitePool {
            dbs: HashMap::new(),
            stmts: SlabTable::with_tag(6),
            json_scratch: String::with_capacity(16384),
            pending_batch_stmt_id: 0,
        }
    })
}

struct SqlitePoolGuard {
    _lock: Option<std::sync::MutexGuard<'static, ()>>,
    ptr: *mut SqlitePool,
}

impl std::ops::Deref for SqlitePoolGuard {
    type Target = SqlitePool;
    #[inline]
    fn deref(&self) -> &SqlitePool {
        // SAFETY: `ptr` points to the initialized `SqlitePool` protected either by `_lock`
        // or by compile-time proven single-threaded execution (`SQLITE_SINGLE_THREADED`).
        unsafe { &*self.ptr }
    }
}

impl std::ops::DerefMut for SqlitePoolGuard {
    #[inline]
    fn deref_mut(&mut self) -> &mut SqlitePool {
        // SAFETY: Exclusive mutable access guaranteed by `_lock` or single-threaded mode.
        unsafe { &mut *self.ptr }
    }
}

#[inline]
fn sqlite_pool_lock() -> Result<SqlitePoolGuard, ()> {
    if SQLITE_SINGLE_THREADED.load(Ordering::Relaxed) {
        let slot = unsafe { &mut *SQLITE_POOL_DATA.0.get() };
        let ptr = init_sqlite_pool_inner(slot) as *mut SqlitePool;
        return Ok(SqlitePoolGuard { _lock: None, ptr });
    }
    let guard = SQLITE_POOL_LOCK.lock().map_err(|_| ())?;
    let slot = unsafe { &mut *SQLITE_POOL_DATA.0.get() };
    let ptr = init_sqlite_pool_inner(slot) as *mut SqlitePool;
    Ok(SqlitePoolGuard {
        _lock: Some(guard),
        ptr,
    })
}

#[inline]
fn push_i64_fast(out: &mut String, n: i64) {
    let mut buf = [0u8; 24];
    let mut pos = buf.len();
    let neg = n < 0;
    let mut v = if neg {
        0u64.wrapping_sub(n as u64)
    } else {
        n as u64
    };
    const D2: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";
    while v >= 100 {
        let d = ((v % 100) * 2) as usize;
        v /= 100;
        pos -= 2;
        buf[pos] = D2[d];
        buf[pos + 1] = D2[d + 1];
    }
    if v < 10 {
        pos -= 1;
        buf[pos] = b'0' + (v as u8);
    } else {
        let d = (v * 2) as usize;
        pos -= 2;
        buf[pos] = D2[d];
        buf[pos + 1] = D2[d + 1];
    }
    if neg {
        pos -= 1;
        buf[pos] = b'-';
    }
    if let Ok(s) = std::str::from_utf8(&buf[pos..]) {
        out.push_str(s);
    }
}

#[inline]
fn push_json_escaped_bytes(out: &mut String, bytes: &[u8]) {
    let mut needs_slow = false;
    for &b in bytes {
        if b < 0x20 || b == b'"' || b == b'\\' || b >= 0x80 {
            needs_slow = true;
            break;
        }
    }
    if !needs_slow {
        // SAFETY: all bytes are verified 0x20..0x7F valid ASCII UTF-8 with no JSON escapes.
        unsafe {
            let v = out.as_mut_vec();
            v.reserve(bytes.len() + 2);
            v.push(b'"');
            v.extend_from_slice(bytes);
            v.push(b'"');
        }
        return;
    }
    match std::str::from_utf8(bytes) {
        Ok(s) => push_json_escaped(out, s),
        Err(_) => push_json_escaped(out, &String::from_utf8_lossy(bytes)),
    }
}

#[inline]
fn push_json_escaped(out: &mut String, s: &str) {
    out.push('"');
    let bytes = s.as_bytes();
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'"' || b == b'\\' || b < 0x20 {
            if i > start {
                out.push_str(&s[start..i]);
            }
            match b {
                b'"' => out.push_str("\\\""),
                b'\\' => out.push_str("\\\\"),
                b'\n' => out.push_str("\\n"),
                b'\r' => out.push_str("\\r"),
                b'\t' => out.push_str("\\t"),
                c => {
                    use std::fmt::Write as _;
                    let _ = write!(out, "\\u{:04x}", u32::from(c));
                }
            }
            start = i + 1;
        }
    }
    if start < bytes.len() {
        out.push_str(&s[start..]);
    }
    out.push('"');
}

pub(crate) fn get_str_cloned(id: i64) -> Option<String> {
    with_str(id, str::to_owned)
}

thread_local! {
    /// Per-thread log of `Str` handles allocated after `str_arena_mark()` on THIS thread.
    /// Ensures `str_arena_reset(mark)` ONLY reclaims strings allocated by the calling thread
    /// and never invalidates live strings owned by concurrent worker threads!
    static TL_STR_ARENA: std::cell::RefCell<(bool, Vec<i64>)> =
        const { std::cell::RefCell::new((false, Vec::new())) };
}

pub(crate) fn insert_str(s: String) -> i64 {
    insert_str_arc(Arc::<str>::from(s))
}

fn insert_str_slice(s: &str) -> i64 {
    insert_str_arc(Arc::<str>::from(s))
}

fn insert_str_arc(arc: Arc<str>) -> i64 {
    tektite_runtime_core::tasks_core::record_heap_alloc();
    let id = insert_str_static_arc(arc);
    TL_STR_ARENA.with(|cell| {
        let mut st = cell.borrow_mut();
        if st.0 {
            st.1.push(id);
        }
    });
    id
}

fn insert_str_static(s: String) -> i64 {
    insert_str_static_arc(Arc::<str>::from(s))
}

fn insert_str_static_arc(arc: Arc<str>) -> i64 {
    if let Ok(mut t) = str_slab().write() {
        let ptr = arc.as_ptr();
        let slen = arc.len();
        if let Some(idx) = t.free_list.pop() {
            let epoch = t.slots[idx].epoch;
            t.slots[idx].val = Some(arc);
            publish_str_view(idx, ptr, slen);
            return encode_str_handle(idx, epoch);
        }
        let idx = t.slots.len();
        t.slots.push(StrSlabSlot {
            val: Some(arc),
            epoch: 0,
        });
        let len = t.slots.len();
        publish_str_view(idx, ptr, slen);
        TK_RT_STR_LEN.store(len, Ordering::Release);
        return encode_str_handle(idx, 0);
    }
    0
}

/// Intern a static UTF-8 string literal from compiled Tektite code into a native `Str` handle.
///
/// # Safety
/// `ptr` must be valid readable UTF-8 for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_str_intern(ptr: *const u8, len: usize) -> i64 {
    if ptr.is_null() {
        return insert_str_static(String::new());
    }
    // SAFETY: Compiled Tektite string literals are static valid UTF-8 buffers of length `len`.
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    let s = String::from_utf8_lossy(bytes).into_owned();
    insert_str_static(s)
}

/// # Safety
/// If `dst` is non-null, it must be writable for at least `cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_str_copy_to_buf(id: i64, dst: *mut u8, cap: i64) -> i64 {
    with_str(id, |s| {
        let bytes = s.as_bytes();
        if !dst.is_null() && cap > 0 {
            let n = bytes.len().min(cap as usize);
            // SAFETY: Caller guarantees `dst` is writable for `cap` bytes.
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, n);
            }
        }
        bytes.len() as i64
    })
    .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_print(id: i64) -> i64 {
    with_str(id, |s| {
        if !crate::test_harness::capture_print_line(s) {
            println!("{s}");
        }
        s.len() as i64
    })
    .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_contains(hay: i64, needle: i64) -> i64 {
    with_str2(hay, needle, |h, n| {
        i64::from(memchr::memmem::find(h.as_bytes(), n.as_bytes()).is_some())
    })
    .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_cmp(a: i64, b: i64) -> i64 {
    if a == b && a > 0 {
        return 0;
    }
    with_str2(a, b, |sa, sb| match sa.as_bytes().cmp(sb.as_bytes()) {
        std::cmp::Ordering::Less => -1,
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Greater => 1,
    })
    .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_count(hay: i64, needle: i64) -> i64 {
    with_str2(hay, needle, |h, n| {
        if n.is_empty() {
            return 0;
        }
        memchr::memmem::find_iter(h.as_bytes(), n.as_bytes()).count() as i64
    })
    .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_slice(id: i64, start: i64, end: i64) -> i64 {
    let sliced = with_str(id, |s| {
        let mut a = (start.max(0) as usize).min(s.len());
        while a > 0 && !s.is_char_boundary(a) {
            a -= 1;
        }
        let mut b = (end.max(0) as usize).min(s.len()).max(a);
        while b > a && !s.is_char_boundary(b) {
            b -= 1;
        }
        s[a..b].to_string()
    })
    .unwrap_or_default();
    insert_str(sliced)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_write_str(path_id: i64, content_id: i64) -> i64 {
    let (Some(p), Some(c)) = (get_str_cloned(path_id), get_str_cloned(content_id)) else {
        return -1;
    };
    if tektite_runtime_core::tasks_core::memfs_write(&p, &c) {
        return c.len() as i64;
    }
    let path = Path::new(&p);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    match std::fs::write(path, c.as_bytes()) {
        Ok(()) => c.len() as i64,
        Err(_) => -1,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_append_str(path_id: i64, content_id: i64) -> i64 {
    use std::io::Write as _;
    let (Some(p), Some(c)) = (get_str_cloned(path_id), get_str_cloned(content_id)) else {
        return -1;
    };
    if tektite_runtime_core::tasks_core::memfs_append(&p, &c) {
        return c.len() as i64;
    }
    let path = Path::new(&p);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        && f.write_all(c.as_bytes()).is_ok()
    {
        c.len() as i64
    } else {
        -1
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_read_str(path_id: i64) -> i64 {
    let Some(p) = get_str_cloned(path_id) else {
        return -1;
    };
    if tektite_runtime_core::tasks_core::memfs_active() {
        return insert_str(tektite_runtime_core::tasks_core::memfs_read(&p).unwrap_or_default());
    }
    if let Some(mocked) = crate::test_harness::lookup_fs_mock(&p) {
        return insert_str(mocked);
    }
    match std::fs::read_to_string(&p) {
        Ok(s) => insert_str(s),
        Err(_) => -1,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_exists_str(path_id: i64) -> i64 {
    let Some(p) = get_str_cloned(path_id) else {
        return 0;
    };
    if let Some(ex) = tektite_runtime_core::tasks_core::memfs_exists(&p) {
        return i64::from(ex);
    }
    if crate::test_harness::lookup_fs_mock(&p).is_some() {
        return 1;
    }
    i64::from(Path::new(&p).exists())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sqlite_open_str(path_id: i64) -> i64 {
    let Some(p) = get_str_cloned(path_id) else {
        return -1;
    };
    // Ensure SQLITE_CONFIG_SINGLETHREAD + SQLITE_CONFIG_MEMSTATUS=0 run before first open.
    let _ = sqlite_pool_lock();
    let Some(c) = RawSqliteDb::open(&p) else {
        return -1;
    };
    let init_pragmas = if p == ":memory:" || p.is_empty() {
        "PRAGMA locking_mode=EXCLUSIVE; PRAGMA page_size=16384; PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA temp_store=MEMORY;"
    } else {
        "PRAGMA page_size=16384; PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA temp_store=MEMORY;"
    };
    let _ = c.exec_batch(init_pragmas);
    let id = alloc_handle();
    if let Ok(mut pool) = sqlite_pool_lock() {
        pool.dbs.insert(id, c);
    }
    id
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sqlite_exec_str(db_id: i64, sql_id: i64) -> i64 {
    with_str(sql_id, |sql| {
        let Ok(mut pool) = sqlite_pool_lock() else {
            return -1;
        };
        pool.flush_pending_batch();
        let Some(conn) = pool.dbs.get(&db_id) else {
            return -2;
        };
        if conn.exec_batch(sql) { 0 } else { -3 }
    })
    .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sqlite_query_i64_str(db_id: i64, sql_id: i64) -> i64 {
    with_str(sql_id, |sql| {
        let Ok(mut pool) = sqlite_pool_lock() else {
            return -1;
        };
        pool.flush_pending_batch();
        let Some(conn) = pool.dbs.get(&db_id) else {
            return -2;
        };
        conn.query_i64(sql).unwrap_or(-3)
    })
    .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sqlite_close(db_id: i64) -> i64 {
    i64::from(sqlite_pool_lock().ok().is_some_and(|mut pool| {
        pool.flush_pending_batch();
        // Finalize any still-open prepared statements for this DB before closing the connection.
        let mut freed = 0usize;
        for slot in &mut pool.stmts.slots {
            if slot.val.as_ref().is_some_and(|ps| ps.db_id == db_id) {
                slot.val = None;
                freed += 1;
            }
        }
        pool.stmts.live = pool.stmts.live.saturating_sub(freed);
        pool.dbs.remove(&db_id).is_some()
    }))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ns_write_str(ns_id: i64, path_id: i64, val_id: i64) -> i64 {
    let (Some(p), Some(v)) = (get_str_cloned(path_id), get_str_cloned(val_id)) else {
        return -1;
    };
    let Ok(tbl) = ns_table().lock() else {
        return -1;
    };
    let Some(ns) = tbl.get(&ns_id) else {
        return -2;
    };
    ns.write(&p, v.as_bytes()).map_or(-3, i64::from)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ns_read_str(ns_id: i64, path_id: i64) -> i64 {
    let Some(p) = get_str_cloned(path_id) else {
        return -1;
    };
    let Ok(tbl) = ns_table().lock() else {
        return -1;
    };
    let Some(ns) = tbl.get(&ns_id) else {
        return -2;
    };
    match ns.read(&p) {
        Ok(bytes) => insert_str(String::from_utf8_lossy(&bytes).into_owned()),
        Err(_) => -3,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_json_get_str(json_id: i64, key_id: i64) -> i64 {
    let (Some(j), Some(k)) = (get_str_cloned(json_id), get_str_cloned(key_id)) else {
        return -1;
    };
    let Ok(tape) = JsonTape::scan_object(j.as_bytes()) else {
        return -2;
    };
    match tape.get_str(&k) {
        Some(v) => insert_str(v.to_string()),
        None => -3,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_json_get_i64(json_id: i64, key_id: i64) -> i64 {
    let (Some(j), Some(k)) = (get_str_cloned(json_id), get_str_cloned(key_id)) else {
        return -1;
    };
    let Ok(tape) = JsonTape::scan_object(j.as_bytes()) else {
        return -2;
    };
    tape.get_i64(&k).unwrap_or(-3)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_json_get_raw(json_id: i64, key_id: i64) -> i64 {
    let s = with_str2(
        json_id,
        key_id,
        tektite_runtime_core::http_data_core::json_get_raw_value,
    )
    .unwrap_or_default();
    insert_str(s)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_json_arr_len(json_id: i64) -> i64 {
    with_str(json_id, tektite_runtime_core::http_data_core::json_arr_len).unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_json_arr_get(json_id: i64, idx: i64) -> i64 {
    let s = with_str(json_id, |j| {
        tektite_runtime_core::http_data_core::json_arr_get(j, idx)
    })
    .unwrap_or_default();
    insert_str(s)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_json_get_i64_or(json_id: i64, key_id: i64, def: i64) -> i64 {
    with_str2(json_id, key_id, |j, k| {
        tektite_runtime_core::http_data_core::json_get_i64_or(j, k, def)
    })
    .unwrap_or(def)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_json_get_f64_bits(json_id: i64, key_id: i64, def_bits: i64) -> i64 {
    with_str2(json_id, key_id, |j, k| {
        tektite_runtime_core::http_data_core::json_get_f64_bits(j, k, def_bits)
    })
    .unwrap_or(def_bits)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_json_has(json_id: i64, key_id: i64) -> i64 {
    with_str2(
        json_id,
        key_id,
        tektite_runtime_core::http_data_core::json_has_key,
    )
    .unwrap_or(0)
}

// ---------- Generic Handle-Based Parquet Writer & JSON Reader ----------

static PARQUET_WRITERS: OnceLock<Mutex<HashMap<i64, crate::arrow_df::GenericParquetWriter>>> =
    OnceLock::new();
static NEXT_PARQUET_WRITER_ID: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(1);

fn parquet_writers() -> &'static Mutex<HashMap<i64, crate::arrow_df::GenericParquetWriter>> {
    PARQUET_WRITERS.get_or_init(|| Mutex::new(HashMap::new()))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_parquet_writer_new(path_id: i64, schema_id: i64) -> i64 {
    let Some(path) = get_str_cloned(path_id) else {
        return -1;
    };
    let Some(schema) = get_str_cloned(schema_id) else {
        return -1;
    };
    match crate::arrow_df::GenericParquetWriter::open(std::path::Path::new(&path), &schema) {
        Ok(w) => {
            let id = NEXT_PARQUET_WRITER_ID.fetch_add(1, Ordering::Relaxed);
            if let Ok(mut tbl) = parquet_writers().lock() {
                tbl.insert(id, w);
                id
            } else {
                -2
            }
        }
        Err(_) => -2,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_parquet_writer_push_i64(w_id: i64, col_idx: i64, val: i64) -> i64 {
    if col_idx < 0 {
        return -1;
    }
    if let Ok(mut tbl) = parquet_writers().lock()
        && let Some(w) = tbl.get_mut(&w_id)
    {
        return i64::from(w.push_i64(col_idx as usize, val).is_ok());
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_parquet_writer_push_f64_bits(w_id: i64, col_idx: i64, bits: i64) -> i64 {
    if col_idx < 0 {
        return -1;
    }
    let val = f64::from_bits(bits as u64);
    if let Ok(mut tbl) = parquet_writers().lock()
        && let Some(w) = tbl.get_mut(&w_id)
    {
        return i64::from(w.push_f64(col_idx as usize, val).is_ok());
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_parquet_writer_push_str(w_id: i64, col_idx: i64, val_id: i64) -> i64 {
    if col_idx < 0 {
        return -1;
    }
    let s = get_str_cloned(val_id).unwrap_or_default();
    if let Ok(mut tbl) = parquet_writers().lock()
        && let Some(w) = tbl.get_mut(&w_id)
    {
        return i64::from(w.push_str(col_idx as usize, &s).is_ok());
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_parquet_writer_flush(w_id: i64) -> i64 {
    if let Ok(mut tbl) = parquet_writers().lock()
        && let Some(w) = tbl.get_mut(&w_id)
    {
        return w.flush_row_group().map_or(-1, |n| n as i64);
    }
    -1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_parquet_writer_close(w_id: i64) -> i64 {
    if let Ok(mut tbl) = parquet_writers().lock()
        && let Some(mut w) = tbl.remove(&w_id)
    {
        return w.close().map_or(-1, |n| n as i64);
    }
    -1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_parquet_writer_push_bool(w_id: i64, col_idx: i64, val: i64) -> i64 {
    if col_idx < 0 {
        return -1;
    }
    if let Ok(mut tbl) = parquet_writers().lock()
        && let Some(w) = tbl.get_mut(&w_id)
    {
        return if w.push_bool(col_idx as usize, val != 0).is_ok() {
            1
        } else {
            -1
        };
    }
    -1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_parquet_writer_push_null(w_id: i64, col_idx: i64) -> i64 {
    if col_idx < 0 {
        return -1;
    }
    if let Ok(mut tbl) = parquet_writers().lock()
        && let Some(w) = tbl.get_mut(&w_id)
    {
        return if w.push_null(col_idx as usize).is_ok() {
            1
        } else {
            -1
        };
    }
    -1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_parquet_read_json(path_id: i64, max_rows: i64) -> i64 {
    let Some(path) = get_str_cloned(path_id) else {
        return insert_str("[]".to_string());
    };
    let limit = if max_rows > 0 { max_rows as usize } else { 0 };
    let json = crate::arrow_df::read_parquet_to_json(std::path::Path::new(&path), limit)
        .unwrap_or_else(|_| "[]".to_string());
    insert_str(json)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_parquet_metadata_json(path_id: i64) -> i64 {
    let Some(path) = get_str_cloned(path_id) else {
        return insert_str("{}".to_string());
    };
    let json = crate::arrow_df::parquet_metadata_json(std::path::Path::new(&path))
        .unwrap_or_else(|_| "{}".to_string());
    insert_str(json)
}

// ---------- Handle-Based ColumnarTable / DataFrame Vectorized ABI ----------

static DF_TABLES: OnceLock<RwLock<HashMap<i64, std::sync::Arc<crate::arrow_df::ColumnarTable>>>> =
    OnceLock::new();
static NEXT_DF_ID: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(1);

fn df_tables() -> &'static RwLock<HashMap<i64, std::sync::Arc<crate::arrow_df::ColumnarTable>>> {
    DF_TABLES.get_or_init(|| RwLock::new(HashMap::new()))
}

fn insert_df(tbl: crate::arrow_df::ColumnarTable) -> i64 {
    let id = NEXT_DF_ID.fetch_add(1, Ordering::Relaxed);
    if let Ok(mut map) = df_tables().write() {
        map.insert(id, std::sync::Arc::new(tbl));
        id
    } else {
        0
    }
}

fn get_df(id: i64) -> Option<std::sync::Arc<crate::arrow_df::ColumnarTable>> {
    if id <= 0 {
        return None;
    }
    df_tables().read().ok()?.get(&id).cloned()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_df_read_parquet(path_id: i64, cols_id: i64, max_rows: i64) -> i64 {
    let Some(path) = get_str_cloned(path_id) else {
        return 0;
    };
    let cols = get_str_cloned(cols_id).unwrap_or_default();
    let lim = if max_rows > 0 { max_rows as usize } else { 0 };
    match crate::arrow_df::ColumnarTable::read_parquet_opts(
        std::path::Path::new(&path),
        &cols,
        None,
        lim,
    ) {
        Ok(tbl) => insert_df(tbl),
        Err(_) => 0,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_df_read_parquet_row_groups(path_id: i64, cols_id: i64, rg_id: i64) -> i64 {
    let Some(path) = get_str_cloned(path_id) else {
        return 0;
    };
    let cols = get_str_cloned(cols_id).unwrap_or_default();
    let rgs = get_str_cloned(rg_id).unwrap_or_default();
    match crate::arrow_df::ColumnarTable::read_parquet_opts(
        std::path::Path::new(&path),
        &cols,
        Some(&rgs),
        0,
    ) {
        Ok(tbl) => insert_df(tbl),
        Err(_) => 0,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_parquet_read_row_groups(path_id: i64, cols_id: i64, rg_id: i64) -> i64 {
    tk_rt_df_read_parquet_row_groups(path_id, cols_id, rg_id)
}

/// # Safety
/// `ptr` must be valid for `len` readable bytes when `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_df_read_parquet_raw(
    ptr: *const u8,
    len: i64,
    cols_id: i64,
    max_rows: i64,
) -> i64 {
    if len <= 0 || ptr.is_null() {
        return 0;
    }
    // SAFETY: Caller verified `ptr` and `len`.
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
    let cols = get_str_cloned(cols_id).unwrap_or_default();
    let lim = if max_rows > 0 { max_rows as usize } else { 0 };
    match crate::arrow_df::ColumnarTable::read_parquet_bytes(bytes, &cols, lim) {
        Ok(tbl) => insert_df(tbl),
        Err(_) => 0,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_df_read_parquet_bytes(buf_h: i64, cols_id: i64, max_rows: i64) -> i64 {
    let raw = buf_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&buf_h).cloned())
        .or_else(|| crate::composite::get_bytes_cloned(buf_h));
    let Some(bytes) = raw else {
        return 0;
    };
    let cols = get_str_cloned(cols_id).unwrap_or_default();
    let lim = if max_rows > 0 { max_rows as usize } else { 0 };
    match crate::arrow_df::ColumnarTable::read_parquet_bytes(&bytes, &cols, lim) {
        Ok(tbl) => insert_df(tbl),
        Err(_) => 0,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_df_read_csv(path_id: i64, max_rows: i64) -> i64 {
    let Some(path) = get_str_cloned(path_id) else {
        return 0;
    };
    let lim = if max_rows > 0 { max_rows as usize } else { 0 };
    match crate::arrow_df::ColumnarTable::read_csv(std::path::Path::new(&path), lim) {
        Ok(tbl) => insert_df(tbl),
        Err(_) => 0,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_df_read_jsonl(path_id: i64, max_rows: i64) -> i64 {
    let Some(path) = get_str_cloned(path_id) else {
        return 0;
    };
    let lim = if max_rows > 0 { max_rows as usize } else { 0 };
    match crate::arrow_df::ColumnarTable::read_jsonl(std::path::Path::new(&path), lim) {
        Ok(tbl) => insert_df(tbl),
        Err(_) => 0,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_df_free(tbl_id: i64) -> i64 {
    df_tables()
        .write()
        .map(|mut m| i64::from(m.remove(&tbl_id).is_some()))
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_df_row_count(tbl_id: i64) -> i64 {
    get_df(tbl_id).map_or(-1, |t| t.row_count() as i64)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_df_col_count(tbl_id: i64) -> i64 {
    get_df(tbl_id).map_or(-1, |t| t.columns.len() as i64)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_df_schema_json(tbl_id: i64) -> i64 {
    let json = get_df(tbl_id).map_or_else(|| "[]".to_string(), |t| t.schema_json());
    insert_str(json)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_df_filter_cmp(tbl_id: i64, col_id: i64, op_id: i64, val_id: i64) -> i64 {
    let Some(tbl) = get_df(tbl_id) else {
        return 0;
    };
    let col = get_str_cloned(col_id).unwrap_or_default();
    let op = get_str_cloned(op_id).unwrap_or_default();
    let val = get_str_cloned(val_id).unwrap_or_default();
    match tbl.filter_cmp(&col, &op, &val) {
        Ok(out) => insert_df(out),
        Err(_) => 0,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_df_hash_join(
    left_id: i64,
    right_id: i64,
    left_col_id: i64,
    right_col_id: i64,
    join_type_id: i64,
) -> i64 {
    let (Some(left), Some(right)) = (get_df(left_id), get_df(right_id)) else {
        return 0;
    };
    let lc = get_str_cloned(left_col_id).unwrap_or_default();
    let rc = get_str_cloned(right_col_id).unwrap_or_default();
    let jt = get_str_cloned(join_type_id).unwrap_or_else(|| "inner".to_string());
    match left.hash_join(&right, &lc, &rc, &jt) {
        Ok(out) => insert_df(out),
        Err(_) => 0,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_df_group_agg(tbl_id: i64, group_cols_id: i64, aggs_spec_id: i64) -> i64 {
    let Some(tbl) = get_df(tbl_id) else {
        return 0;
    };
    let gc = get_str_cloned(group_cols_id).unwrap_or_default();
    let ag = get_str_cloned(aggs_spec_id).unwrap_or_default();
    match tbl.group_agg(&gc, &ag) {
        Ok(out) => insert_df(out),
        Err(_) => 0,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_df_sort(tbl_id: i64, order_spec_id: i64) -> i64 {
    let Some(tbl) = get_df(tbl_id) else {
        return 0;
    };
    let spec = get_str_cloned(order_spec_id).unwrap_or_default();
    match tbl.sort_by_spec(&spec) {
        Ok(out) => insert_df(out),
        Err(_) => 0,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_df_slice(tbl_id: i64, offset: i64, limit: i64) -> i64 {
    let Some(tbl) = get_df(tbl_id) else {
        return 0;
    };
    let off = if offset > 0 { offset as usize } else { 0 };
    let lim = if limit > 0 { limit as usize } else { 0 };
    insert_df(tbl.slice(off, lim))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_df_col_stats(tbl_id: i64, col_id: i64) -> i64 {
    let Some(tbl) = get_df(tbl_id) else {
        return insert_str("{}".to_string());
    };
    let col = get_str_cloned(col_id).unwrap_or_default();
    let json = tbl
        .col_stats_json(&col)
        .unwrap_or_else(|_| "{}".to_string());
    insert_str(json)
}

/// # Safety
/// `dst_ptr` must be valid for `dst_cap` writable bytes when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_df_to_arrow_ipc_raw(
    tbl_id: i64,
    offset: i64,
    limit: i64,
    dst_ptr: *mut u8,
    dst_cap: i64,
) -> i64 {
    let Some(tbl) = get_df(tbl_id) else {
        return -1;
    };
    if dst_cap < 0 {
        return -1;
    }
    let off = if offset > 0 { offset as usize } else { 0 };
    let lim = if limit > 0 { limit as usize } else { 0 };
    let Ok(bytes) = tbl.to_arrow_ipc_bytes(off, lim) else {
        return -1;
    };
    let need = bytes.len() as i64;
    if !dst_ptr.is_null() && dst_cap >= need && need > 0 {
        // SAFETY: Caller verified writable `dst_ptr` with capacity >= `need`.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst_ptr, bytes.len()) };
    }
    need
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_df_to_arrow_ipc_buf(
    tbl_id: i64,
    offset: i64,
    limit: i64,
    out_buf_h: i64,
) -> i64 {
    let Some(tbl) = get_df(tbl_id) else {
        return -1;
    };
    let off = if offset > 0 { offset as usize } else { 0 };
    let lim = if limit > 0 { limit as usize } else { 0 };
    let Ok(bytes) = tbl.to_arrow_ipc_bytes(off, lim) else {
        return -1;
    };
    let Ok(mut btbl) = buf_table().lock() else {
        return -1;
    };
    let Some(dst) = btbl.get_mut(&out_buf_h) else {
        return -1;
    };
    dst.extend_from_slice(&bytes);
    bytes.len() as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_df_col_is_null(tbl_id: i64, col_id: i64, row: i64) -> i64 {
    if row < 0 {
        return 1;
    }
    let Some(tbl) = get_df(tbl_id) else {
        return 1;
    };
    let col = get_str_cloned(col_id).unwrap_or_default();
    match tbl.column(&col) {
        Some(c) => i64::from(!c.is_valid(row as usize)),
        None => 1,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_df_col_i64(tbl_id: i64, col_id: i64, row: i64) -> i64 {
    if row < 0 {
        return 0;
    }
    let Some(tbl) = get_df(tbl_id) else {
        return 0;
    };
    let col = get_str_cloned(col_id).unwrap_or_default();
    tbl.column(&col)
        .and_then(|c| c.get_i64(row as usize))
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_df_col_f64_bits(tbl_id: i64, col_id: i64, row: i64) -> i64 {
    if row < 0 {
        return 0.0_f64.to_bits() as i64;
    }
    let Some(tbl) = get_df(tbl_id) else {
        return 0.0_f64.to_bits() as i64;
    };
    let col = get_str_cloned(col_id).unwrap_or_default();
    tbl.column(&col)
        .and_then(|c| c.get_f64(row as usize))
        .unwrap_or(0.0)
        .to_bits() as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_df_col_str(tbl_id: i64, col_id: i64, row: i64) -> i64 {
    if row < 0 {
        return insert_str_slice("");
    }
    let Some(tbl) = get_df(tbl_id) else {
        return insert_str_slice("");
    };
    let col = get_str_cloned(col_id).unwrap_or_default();
    let s = tbl
        .column(&col)
        .and_then(|c| c.get_str(row as usize))
        .unwrap_or_default();
    insert_str(s)
}

fn df_set_or_push_col(tbl_id: i64, name: String, col: crate::arrow_df::Column) -> i64 {
    let n = col.len() as i64;
    let Ok(mut map) = df_tables().write() else {
        return -1;
    };
    let Some(arc) = map.get_mut(&tbl_id) else {
        return -1;
    };
    let tbl = std::sync::Arc::make_mut(arc);
    if let Some((_, existing)) = tbl.columns.iter_mut().find(|(cn, _)| *cn == name) {
        *existing = col;
    } else {
        tbl.columns.push((name, col));
    }
    n
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_df_new_empty() -> i64 {
    insert_df(crate::arrow_df::ColumnarTable::default())
}

/// # Safety
/// `ptr` must be valid for `len` readable `i64` elements when `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_df_add_col_i64_raw(
    tbl_id: i64,
    name_id: i64,
    ptr: *const i64,
    len: i64,
) -> i64 {
    if len < 0 || (len > 0 && ptr.is_null()) {
        return -1;
    }
    let name = get_str_cloned(name_id).unwrap_or_default();
    let vals = if len == 0 {
        Vec::new()
    } else {
        // SAFETY: Caller verified `ptr` has `len` readable `i64` words.
        unsafe { std::slice::from_raw_parts(ptr, len as usize) }.to_vec()
    };
    df_set_or_push_col(
        tbl_id,
        name,
        crate::arrow_df::Column::I64(crate::arrow_df::NumericColumn::from_non_null(vals)),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_df_add_col_i64_arr(
    tbl_id: i64,
    name_id: i64,
    arr_h: i64,
    off: i64,
    len: i64,
) -> i64 {
    if off < 0 || len < 0 {
        return -1;
    }
    let vals = {
        let Ok(tbl) = arr_table().lock() else {
            return -1;
        };
        let Some(v) = tbl.get(&arr_h) else {
            return -1;
        };
        let start = (off as usize).min(v.len());
        let n = (len as usize).min(v.len() - start);
        v[start..start + n].to_vec()
    };
    let name = get_str_cloned(name_id).unwrap_or_default();
    df_set_or_push_col(
        tbl_id,
        name,
        crate::arrow_df::Column::I64(crate::arrow_df::NumericColumn::from_non_null(vals)),
    )
}

/// # Safety
/// `ptr` must be valid for `len` readable `i64` IEEE-754 f64-bit words when `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_df_add_col_f64_raw(
    tbl_id: i64,
    name_id: i64,
    ptr: *const i64,
    len: i64,
) -> i64 {
    if len < 0 || (len > 0 && ptr.is_null()) {
        return -1;
    }
    let name = get_str_cloned(name_id).unwrap_or_default();
    let vals = if len == 0 {
        Vec::new()
    } else {
        // SAFETY: `i64` and `f64` have identical 8-byte size/alignment; caller verified `len`.
        let raw = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
        let mut out = vec![0.0_f64; raw.len()];
        unsafe {
            std::ptr::copy_nonoverlapping(raw.as_ptr().cast::<f64>(), out.as_mut_ptr(), raw.len());
        }
        out
    };
    df_set_or_push_col(
        tbl_id,
        name,
        crate::arrow_df::Column::F64(crate::arrow_df::NumericColumn::from_non_null(vals)),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_df_add_col_f64_arr(
    tbl_id: i64,
    name_id: i64,
    arr_h: i64,
    off: i64,
    len: i64,
) -> i64 {
    if off < 0 || len < 0 {
        return -1;
    }
    let vals: Vec<f64> = {
        let Ok(tbl) = arr_table().lock() else {
            return -1;
        };
        let Some(v) = tbl.get(&arr_h) else {
            return -1;
        };
        let start = (off as usize).min(v.len());
        let n = (len as usize).min(v.len() - start);
        v[start..start + n]
            .iter()
            .map(|&bits| f64::from_bits(bits as u64))
            .collect()
    };
    let name = get_str_cloned(name_id).unwrap_or_default();
    df_set_or_push_col(
        tbl_id,
        name,
        crate::arrow_df::Column::F64(crate::arrow_df::NumericColumn::from_non_null(vals)),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_df_add_col_str_svec(tbl_id: i64, name_id: i64, svec_id: i64) -> i64 {
    let name = get_str_cloned(name_id).unwrap_or_default();
    let items = svec_to_vec(svec_id);
    let mut col = crate::arrow_df::Utf8ViewColumn::new(false);
    col.views.reserve(items.len());
    for s in &items {
        col.push(s);
    }
    df_set_or_push_col(tbl_id, name, crate::arrow_df::Column::Str(col))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_df_col_idx(tbl_id: i64, name_id: i64) -> i64 {
    let Some(tbl) = get_df(tbl_id) else {
        return -1;
    };
    let name = get_str_cloned(name_id).unwrap_or_default();
    tbl.columns
        .iter()
        .position(|(cn, _)| *cn == name)
        .map_or(-1, |i| i as i64)
}

fn df_extract_col_i64_into(col: &crate::arrow_df::Column, dst: &mut [i64]) {
    let n = dst.len();
    match col {
        crate::arrow_df::Column::I64(c) if c.validity.is_none() => {
            dst.copy_from_slice(&c.values[..n]);
        }
        crate::arrow_df::Column::I32(c) if c.validity.is_none() => {
            for (d, &v) in dst.iter_mut().zip(c.values[..n].iter()) {
                *d = i64::from(v);
            }
        }
        _ => {
            for (i, d) in dst.iter_mut().enumerate() {
                *d = col.get_i64(i).unwrap_or(0);
            }
        }
    }
}

fn df_extract_col_f64_bits_into(col: &crate::arrow_df::Column, dst: &mut [i64]) {
    let n = dst.len();
    match col {
        crate::arrow_df::Column::F64(c) if c.validity.is_none() => {
            // SAFETY: `f64` and `i64` have identical size (8 bytes) and `c.values.len() >= n`.
            unsafe {
                std::ptr::copy_nonoverlapping(c.values.as_ptr().cast::<i64>(), dst.as_mut_ptr(), n);
            }
        }
        crate::arrow_df::Column::F32(c) if c.validity.is_none() => {
            for (d, &v) in dst.iter_mut().zip(c.values[..n].iter()) {
                *d = f64::from(v).to_bits() as i64;
            }
        }
        crate::arrow_df::Column::I64(c) if c.validity.is_none() => {
            for (d, &v) in dst.iter_mut().zip(c.values[..n].iter()) {
                *d = (v as f64).to_bits() as i64;
            }
        }
        _ => {
            let nan_bits = f64::NAN.to_bits() as i64;
            for (i, d) in dst.iter_mut().enumerate() {
                *d = col.get_f64(i).map_or(nan_bits, |v| v.to_bits() as i64);
            }
        }
    }
}

/// # Safety
/// `dst_ptr` must be valid for `cap` writable `i64` elements when `cap > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_df_col_to_arr_i64_raw(
    tbl_id: i64,
    col_idx: i64,
    dst_ptr: *mut i64,
    cap: i64,
) -> i64 {
    if col_idx < 0 || cap < 0 {
        return -1;
    }
    let Some(tbl) = get_df(tbl_id) else {
        return -1;
    };
    let Some((_, col)) = tbl.columns.get(col_idx as usize) else {
        return -1;
    };
    let n = col.len();
    if n == 0 {
        return 0;
    }
    if dst_ptr.is_null() || (cap as usize) < n {
        return n as i64;
    }
    // SAFETY: Caller verified `dst_ptr` has capacity `>= n`.
    let dst = unsafe { std::slice::from_raw_parts_mut(dst_ptr, n) };
    df_extract_col_i64_into(col, dst);
    n as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_df_col_to_arr_i64(tbl_id: i64, col_idx: i64, dst_arr: i64) -> i64 {
    if col_idx < 0 {
        return -1;
    }
    let Some(tbl) = get_df(tbl_id) else {
        return -1;
    };
    let Some((_, col)) = tbl.columns.get(col_idx as usize) else {
        return -1;
    };
    let n = col.len();
    let Ok(mut at) = arr_table().lock() else {
        return -1;
    };
    let Some(v) = at.get_mut(&dst_arr) else {
        return -1;
    };
    v.resize(n, 0);
    df_extract_col_i64_into(col, &mut v[..n]);
    n as i64
}

/// # Safety
/// `dst_ptr` must be valid for `cap` writable `i64` elements when `cap > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_df_col_to_arr_f64_raw(
    tbl_id: i64,
    col_idx: i64,
    dst_ptr: *mut i64,
    cap: i64,
) -> i64 {
    if col_idx < 0 || cap < 0 {
        return -1;
    }
    let Some(tbl) = get_df(tbl_id) else {
        return -1;
    };
    let Some((_, col)) = tbl.columns.get(col_idx as usize) else {
        return -1;
    };
    let n = col.len();
    if n == 0 {
        return 0;
    }
    if dst_ptr.is_null() || (cap as usize) < n {
        return n as i64;
    }
    // SAFETY: Caller verified `dst_ptr` has capacity `>= n`.
    let dst = unsafe { std::slice::from_raw_parts_mut(dst_ptr, n) };
    df_extract_col_f64_bits_into(col, dst);
    n as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_df_col_to_arr_f64(tbl_id: i64, col_idx: i64, dst_arr: i64) -> i64 {
    if col_idx < 0 {
        return -1;
    }
    let Some(tbl) = get_df(tbl_id) else {
        return -1;
    };
    let Some((_, col)) = tbl.columns.get(col_idx as usize) else {
        return -1;
    };
    let n = col.len();
    let Ok(mut at) = arr_table().lock() else {
        return -1;
    };
    let Some(v) = at.get_mut(&dst_arr) else {
        return -1;
    };
    v.resize(n, 0);
    df_extract_col_f64_bits_into(col, &mut v[..n]);
    n as i64
}

/// Serialize a key-value integer pair into compact JSON `{"<key>":<val>}` (`derive(Json)` helper).
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_json_kv_i64(key_id: i64, val: i64) -> i64 {
    let key = get_str_cloned(key_id).unwrap_or_else(|| "value".to_string());
    let key_json = serde_json::to_string(&key).unwrap_or_else(|_| "\"value\"".to_string());
    insert_str(format!("{{{key_json}:{val}}}"))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_http_get_status(url_id: i64) -> i64 {
    let Some(url) = get_str_cloned(url_id) else {
        return -1;
    };
    if let Some((status, _)) = crate::test_harness::lookup_http_mock(&url) {
        return status;
    }
    let Ok(client) = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
    else {
        return -2;
    };
    match client.get(&url).send() {
        Ok(resp) => i64::from(resp.status().as_u16()),
        Err(_) => -3,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_http_get_body(url_id: i64) -> i64 {
    let Some(url) = get_str_cloned(url_id) else {
        return -1;
    };
    if let Some((_, body)) = crate::test_harness::lookup_http_mock(&url) {
        return insert_str(body);
    }
    let Ok(client) = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
    else {
        return -2;
    };
    match client.get(&url).send().and_then(|r| r.text()) {
        Ok(body) => insert_str(body),
        Err(_) => -3,
    }
}

static CLI_ARGS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
static CLI_ARGV0: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Initialize CLI arguments passed from the generated C `main(argc, argv)`.
///
/// # Safety
/// `argv` must be null or point to at least `argc` valid NUL-terminated C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_init_args(argc: i32, argv: *const *const std::ffi::c_char) {
    if argc <= 0 || argv.is_null() {
        let _ = CLI_ARGV0.set(String::new());
        let _ = CLI_ARGS.set(Vec::new());
        return;
    }
    // SAFETY: `argc > 0` and caller passes valid `argv` from `main`.
    let p0 = unsafe { *argv };
    if !p0.is_null() {
        // SAFETY: `p0` is a NUL-terminated C string from `argv[0]`.
        let s0 = unsafe { std::ffi::CStr::from_ptr(p0) }
            .to_string_lossy()
            .into_owned();
        let _ = CLI_ARGV0.set(s0);
    }
    if argc <= 1 {
        let _ = CLI_ARGS.set(Vec::new());
        return;
    }
    let mut out = Vec::with_capacity((argc - 1) as usize);
    for i in 1..argc {
        // SAFETY: `i < argc` and caller passes valid `argv` from `main`.
        let ptr = unsafe { *argv.offset(i as isize) };
        if !ptr.is_null() {
            // SAFETY: `ptr` is a NUL-terminated C string from `argv`.
            let s = unsafe { std::ffi::CStr::from_ptr(ptr) }
                .to_string_lossy()
                .into_owned();
            out.push(s);
        }
    }
    let _ = CLI_ARGS.set(out);
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_argv0() -> i64 {
    let raw = CLI_ARGV0
        .get()
        .cloned()
        .or_else(|| std::env::args().next())
        .unwrap_or_default();
    insert_str(tektite_runtime_core::coreutils_core::path_basename(&raw))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_arg_count() -> i64 {
    if let Some(args) = CLI_ARGS.get() {
        return args.len() as i64;
    }
    std::env::args().len().saturating_sub(1) as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_arg(idx: i64) -> i64 {
    if idx < 0 {
        return -1;
    }
    if let Some(args) = CLI_ARGS.get() {
        return match args.get(idx as usize) {
            Some(a) => insert_str(a.clone()),
            None => -1,
        };
    }
    match std::env::args().nth((idx as usize) + 1) {
        Some(a) => insert_str(a),
        None => -1,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_from_bool(b: i64) -> i64 {
    insert_str(if b != 0 { "true" } else { "false" }.to_string())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_trim(id: i64) -> i64 {
    let trimmed = with_str(id, |s| s.trim().to_string()).unwrap_or_default();
    insert_str(trimmed)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_starts_with(id: i64, pat_id: i64) -> i64 {
    with_str2(id, pat_id, |s, p| i64::from(s.starts_with(p))).unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_ends_with(id: i64, pat_id: i64) -> i64 {
    with_str2(id, pat_id, |s, p| i64::from(s.ends_with(p))).unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_split_count(id: i64, sep_id: i64) -> i64 {
    with_str2(id, sep_id, |s, sep| {
        if s.is_empty() {
            0
        } else if sep.is_empty() {
            1
        } else {
            s.split(sep).count() as i64
        }
    })
    .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_split_get(id: i64, sep_id: i64, idx: i64) -> i64 {
    if idx < 0 {
        return insert_str(String::new());
    }
    let part = with_str2(id, sep_id, |s, sep| {
        if sep.is_empty() {
            if idx == 0 {
                s.to_string()
            } else {
                String::new()
            }
        } else {
            s.split(sep).nth(idx as usize).unwrap_or("").to_string()
        }
    })
    .unwrap_or_default();
    insert_str(part)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_to_i64(id: i64, default_val: i64) -> i64 {
    with_str(id, |s| s.trim().parse::<i64>().unwrap_or(default_val)).unwrap_or(default_val)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_to_f64_bits(id: i64, default_bits: i64) -> i64 {
    with_str(id, |s| {
        s.trim()
            .parse::<f64>()
            .map_or(default_bits, |f| f.to_bits() as i64)
    })
    .unwrap_or(default_bits)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_replace(id: i64, from_id: i64, to_id: i64) -> i64 {
    let out = with_str3(id, from_id, to_id, |s, from, to| {
        if from.is_empty() {
            s.to_string()
        } else {
            s.replace(from, to)
        }
    })
    .unwrap_or_default();
    insert_str(out)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_eprint_str(id: i64) -> i64 {
    let s = get_str_cloned(id).unwrap_or_default();
    eprintln!("{s}");
    s.len() as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_env_get(name_id: i64) -> i64 {
    let name = get_str_cloned(name_id).unwrap_or_default();
    insert_str(std::env::var(&name).unwrap_or_default())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_env_has(name_id: i64) -> i64 {
    let name = get_str_cloned(name_id).unwrap_or_default();
    i64::from(std::env::var_os(&name).is_some())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cwd_str() -> i64 {
    let cwd = std::env::current_dir()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| ".".to_string());
    insert_str(cwd)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_stdin_read_line() -> i64 {
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    insert_str(line.trim_end_matches(&['\r', '\n'][..]).to_string())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_remove(path_id: i64) -> i64 {
    let Some(p) = get_str_cloned(path_id) else {
        return 0;
    };
    i64::from(std::fs::remove_file(p).is_ok())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_mkdir_all(path_id: i64) -> i64 {
    let Some(p) = get_str_cloned(path_id) else {
        return 0;
    };
    i64::from(std::fs::create_dir_all(p).is_ok())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sqlite_query_json(db_id: i64, sql_id: i64) -> i64 {
    let json = with_str(sql_id, |sql| {
        let Ok(mut pool) = sqlite_pool_lock() else {
            return "[]".to_string();
        };
        pool.flush_pending_batch();
        let Some(conn) = pool.dbs.get(&db_id) else {
            return "[]".to_string();
        };
        conn.query_json(sql)
    })
    .unwrap_or_else(|| "[]".to_string());
    insert_str(json)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sqlite_prepare(db_id: i64, sql_id: i64) -> i64 {
    with_str(sql_id, |sql| {
        let Ok(mut pool) = sqlite_pool_lock() else {
            return -1;
        };
        pool.flush_pending_batch();
        let Some(conn) = pool.dbs.get(&db_id) else {
            return -2;
        };
        let db_raw = conn.handle();
        let mut raw: *mut rusqlite::ffi::sqlite3_stmt = std::ptr::null_mut();
        // SAFETY: `db_raw` is a live SQLite connection serialized by `SQLITE_POOL`,
        // and `sql` is a valid byte slice of length `sql.len()`.
        let rc = unsafe {
            rusqlite::ffi::sqlite3_prepare_v3(
                db_raw,
                sql.as_ptr().cast(),
                sql.len().min(i32::MAX as usize) as i32,
                rusqlite::ffi::SQLITE_PREPARE_PERSISTENT,
                &mut raw,
                std::ptr::null_mut(),
            )
        };
        if rc != rusqlite::ffi::SQLITE_OK || raw.is_null() {
            if !raw.is_null() {
                unsafe {
                    rusqlite::ffi::sqlite3_finalize(raw);
                }
            }
            return -3;
        }
        // SAFETY: `raw` is a live prepared statement.
        let col_count = unsafe { rusqlite::ffi::sqlite3_column_count(raw) };
        let mut prefs = Vec::with_capacity(col_count.max(0) as usize);
        for i in 0..col_count {
            let name_ptr = unsafe { rusqlite::ffi::sqlite3_column_name(raw, i) };
            let cn = if name_ptr.is_null() {
                ""
            } else {
                unsafe { std::ffi::CStr::from_ptr(name_ptr) }
                    .to_str()
                    .unwrap_or("")
            };
            let mut p = String::with_capacity(cn.len() + 4);
            p.push(if i == 0 { '{' } else { ',' });
            push_json_escaped(&mut p, cn);
            p.push(':');
            prefs.push(p);
        }
        let insert_batch = if col_count == 0 {
            parse_batchable_insert(sql).map(|(prefix, arity)| SqlInsertBatch {
                prefix,
                arity,
                batch_raw: std::ptr::null_mut(),
                buffered_rows: 0,
                vals: Vec::with_capacity(SQL_BATCH_SIZE * arity),
                text_arena: Vec::with_capacity(SQL_BATCH_SIZE * 64),
            })
        } else {
            None
        };
        pool.stmts.alloc(PreparedSqlStmt {
            db_id,
            db_raw,
            raw,
            col_count,
            json_col_prefixes: prefs,
            has_row: false,
            is_reset: true,
            bindings_clean: true,
            dangling_static_mask: 0,
            insert_batch,
        })
    })
    .unwrap_or(-1)
}

#[inline]
unsafe fn sqlite_clear_dangling_static(ps: &mut PreparedSqlStmt, newly_bound_mask: u64) {
    let stale = ps.dangling_static_mask & !newly_bound_mask;
    if stale == 0 {
        return;
    }
    if (stale & 1) != 0 {
        // Fallback when an index >= 64 was statically bound.
        unsafe {
            rusqlite::ffi::sqlite3_clear_bindings(ps.raw);
        }
        ps.dangling_static_mask = 0;
        return;
    }
    let mut rem = stale;
    while rem != 0 {
        let bit = rem.trailing_zeros();
        unsafe {
            let _ = rusqlite::ffi::sqlite3_bind_null(ps.raw, bit as i32);
        }
        rem &= rem - 1;
    }
    ps.dangling_static_mask &= newly_bound_mask;
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sqlite_bind_i64(stmt_id: i64, idx: i64, val: i64) -> i64 {
    if idx <= 0 || idx > i64::from(i32::MAX) {
        return -1;
    }
    if let Ok(mut pool) = sqlite_pool_lock()
        && let Some(ps) = pool.stmts.get_mut(&stmt_id)
    {
        ps.bindings_clean = false;
        if idx < 64 {
            ps.dangling_static_mask &= !(1u64 << (idx as u32));
        }
        // SAFETY: `ps.raw` is a live prepared statement serialized by `SQLITE_POOL`.
        let rc = unsafe { rusqlite::ffi::sqlite3_bind_int64(ps.raw, idx as i32, val) };
        return if rc == rusqlite::ffi::SQLITE_OK {
            0
        } else {
            -3
        };
    }
    -2
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sqlite_bind_f64_bits(stmt_id: i64, idx: i64, bits: i64) -> i64 {
    if idx <= 0 || idx > i64::from(i32::MAX) {
        return -1;
    }
    if let Ok(mut pool) = sqlite_pool_lock()
        && let Some(ps) = pool.stmts.get_mut(&stmt_id)
    {
        ps.bindings_clean = false;
        if idx < 64 {
            ps.dangling_static_mask &= !(1u64 << (idx as u32));
        }
        let rc = unsafe {
            rusqlite::ffi::sqlite3_bind_double(ps.raw, idx as i32, f64::from_bits(bits as u64))
        };
        return if rc == rusqlite::ffi::SQLITE_OK {
            0
        } else {
            -3
        };
    }
    -2
}

#[inline]
fn sqlite_bind_raw_bytes(stmt_id: i64, idx: i64, bytes: &[u8]) -> i64 {
    if idx <= 0 || idx > i64::from(i32::MAX) {
        return -1;
    }
    if let Ok(mut pool) = sqlite_pool_lock()
        && let Some(ps) = pool.stmts.get_mut(&stmt_id)
    {
        ps.bindings_clean = false;
        if idx < 64 {
            ps.dangling_static_mask &= !(1u64 << (idx as u32));
        }
        let ptr = if bytes.is_empty() {
            c"".as_ptr()
        } else {
            bytes.as_ptr().cast()
        };
        // SAFETY: `ps.raw` is a live statement; `SQLITE_TRANSIENT` tells SQLite to copy immediately.
        let rc = unsafe {
            rusqlite::ffi::sqlite3_bind_text(
                ps.raw,
                idx as i32,
                ptr,
                bytes.len().min(i32::MAX as usize) as i32,
                rusqlite::ffi::SQLITE_TRANSIENT(),
            )
        };
        return if rc == rusqlite::ffi::SQLITE_OK {
            0
        } else {
            -3
        };
    }
    -2
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sqlite_bind_str(stmt_id: i64, idx: i64, val_id: i64) -> i64 {
    with_str(val_id, |s| {
        sqlite_bind_raw_bytes(stmt_id, idx, s.as_bytes())
    })
    .unwrap_or_else(|| sqlite_bind_raw_bytes(stmt_id, idx, b""))
}

/// # Safety
/// If `len > 0`, `ptr` must point to `len` readable UTF-8 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_sqlite_bind_str_raw(
    stmt_id: i64,
    idx: i64,
    ptr: *const u8,
    len: i64,
) -> i64 {
    if ptr.is_null() || len <= 0 {
        return sqlite_bind_raw_bytes(stmt_id, idx, b"");
    }
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
    sqlite_bind_raw_bytes(stmt_id, idx, bytes)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sqlite_bind_buf(
    stmt_id: i64,
    idx: i64,
    buf_h: i64,
    off: i64,
    len: i64,
) -> i64 {
    if off < 0 || len <= 0 {
        return sqlite_bind_raw_bytes(stmt_id, idx, b"");
    }
    let Ok(tbl) = buf_table().lock() else {
        return -2;
    };
    let Some(v) = tbl.get(&buf_h) else {
        return sqlite_bind_raw_bytes(stmt_id, idx, b"");
    };
    let st = (off as usize).min(v.len());
    let end = st.saturating_add(len as usize).min(v.len());
    let slice = &v[st..end];
    sqlite_bind_raw_bytes(stmt_id, idx, slice)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sqlite_bind_null(stmt_id: i64, idx: i64) -> i64 {
    if idx <= 0 || idx > i64::from(i32::MAX) {
        return -1;
    }
    if let Ok(pool) = sqlite_pool_lock()
        && let Some(ps) = pool.stmts.get(&stmt_id)
    {
        let rc = unsafe { rusqlite::ffi::sqlite3_bind_null(ps.raw, idx as i32) };
        return if rc == rusqlite::ffi::SQLITE_OK {
            0
        } else {
            -3
        };
    }
    -2
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sqlite_step(stmt_id: i64) -> i64 {
    let Ok(mut pool) = sqlite_pool_lock() else {
        return -1;
    };
    pool.flush_pending_batch();
    let Some(ps) = pool.stmts.get_mut(&stmt_id) else {
        return -2;
    };
    // SAFETY: `ps.raw` is a live prepared statement serialized by `SQLITE_POOL`.
    unsafe {
        sqlite_clear_dangling_static(ps, 0);
    }
    ps.is_reset = false;
    let rc = unsafe { rusqlite::ffi::sqlite3_step(ps.raw) };
    if rc == rusqlite::ffi::SQLITE_ROW {
        ps.has_row = true;
        1
    } else if rc == rusqlite::ffi::SQLITE_DONE {
        ps.has_row = false;
        0
    } else {
        ps.has_row = false;
        -3
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sqlite_col_count(stmt_id: i64) -> i64 {
    sqlite_pool_lock()
        .ok()
        .and_then(|pool| pool.stmts.get(&stmt_id).map(|ps| i64::from(ps.col_count)))
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sqlite_col_type(stmt_id: i64, col: i64) -> i64 {
    if col < 0 {
        return 0;
    }
    sqlite_pool_lock()
        .ok()
        .and_then(|pool| {
            let ps = pool.stmts.get(&stmt_id)?;
            if !ps.has_row || col >= i64::from(ps.col_count) {
                return Some(0);
            }
            let ty = unsafe { rusqlite::ffi::sqlite3_column_type(ps.raw, col as i32) };
            Some(match ty {
                rusqlite::ffi::SQLITE_INTEGER => 1,
                rusqlite::ffi::SQLITE_FLOAT => 2,
                rusqlite::ffi::SQLITE_TEXT => 3,
                rusqlite::ffi::SQLITE_BLOB => 4,
                _ => 0,
            })
        })
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sqlite_col_i64(stmt_id: i64, col: i64) -> i64 {
    if col < 0 {
        return 0;
    }
    sqlite_pool_lock()
        .ok()
        .and_then(|pool| {
            let ps = pool.stmts.get(&stmt_id)?;
            if !ps.has_row || col >= i64::from(ps.col_count) {
                return Some(0);
            }
            Some(unsafe { rusqlite::ffi::sqlite3_column_int64(ps.raw, col as i32) })
        })
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sqlite_col_f64_bits(stmt_id: i64, col: i64) -> i64 {
    if col < 0 {
        return 0.0f64.to_bits() as i64;
    }
    sqlite_pool_lock()
        .ok()
        .and_then(|pool| {
            let ps = pool.stmts.get(&stmt_id)?;
            if !ps.has_row || col >= i64::from(ps.col_count) {
                return Some(0.0f64.to_bits() as i64);
            }
            let f = unsafe { rusqlite::ffi::sqlite3_column_double(ps.raw, col as i32) };
            Some(f.to_bits() as i64)
        })
        .unwrap_or(0.0f64.to_bits() as i64)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sqlite_col_str(stmt_id: i64, col: i64) -> i64 {
    if col < 0 {
        return empty_str_handle();
    }
    let text = sqlite_pool_lock()
        .ok()
        .and_then(|pool| {
            let ps = pool.stmts.get(&stmt_id)?;
            if !ps.has_row || col >= i64::from(ps.col_count) {
                return Some(String::new());
            }
            let c = col as i32;
            let ty = unsafe { rusqlite::ffi::sqlite3_column_type(ps.raw, c) };
            if ty == rusqlite::ffi::SQLITE_NULL {
                return Some(String::new());
            }
            if ty == rusqlite::ffi::SQLITE_BLOB {
                let ptr = unsafe { rusqlite::ffi::sqlite3_column_blob(ps.raw, c) }.cast::<u8>();
                let len = unsafe { rusqlite::ffi::sqlite3_column_bytes(ps.raw, c) }.max(0) as usize;
                let mut h = String::with_capacity(len * 2);
                if !ptr.is_null() && len > 0 {
                    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
                    for byte in bytes {
                        use std::fmt::Write as _;
                        let _ = write!(h, "{byte:02x}");
                    }
                }
                return Some(h);
            }
            let ptr = unsafe { rusqlite::ffi::sqlite3_column_text(ps.raw, c) };
            let len = unsafe { rusqlite::ffi::sqlite3_column_bytes(ps.raw, c) }.max(0) as usize;
            if ptr.is_null() || len == 0 {
                return Some(String::new());
            }
            let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
            Some(String::from_utf8_lossy(bytes).into_owned())
        })
        .unwrap_or_default();
    insert_str(text)
}

/// Zero-copy copy of a SQLite column's UTF-8 text (or raw blob bytes) into caller buffer `dst_ptr`.
/// Returns `-1` on invalid statement/column or SQL NULL, otherwise returns the exact byte length `n`.
/// If `n <= cap` and `dst_ptr` is non-null, writes all `n` bytes directly into `dst_ptr`.
/// If `n > cap`, writes nothing so the caller can grow its `TkBuf` once and re-invoke.
///
/// # Safety
/// If `cap > 0` and `dst_ptr` is non-null, `dst_ptr` must be writable for `cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_sqlite_col_copy_raw(
    stmt_id: i64,
    col: i64,
    dst_ptr: *mut u8,
    cap: i64,
) -> i64 {
    if col < 0 {
        return -1;
    }
    let Ok(pool) = sqlite_pool_lock() else {
        return -1;
    };
    let Some(ps) = pool.stmts.get(&stmt_id) else {
        return -1;
    };
    if !ps.has_row || col >= i64::from(ps.col_count) {
        return -1;
    }
    let c = col as i32;
    let ty = unsafe { rusqlite::ffi::sqlite3_column_type(ps.raw, c) };
    if ty == rusqlite::ffi::SQLITE_NULL {
        return -1;
    }
    let (ptr, len) = if ty == rusqlite::ffi::SQLITE_BLOB {
        let p = unsafe { rusqlite::ffi::sqlite3_column_blob(ps.raw, c) }.cast::<u8>();
        let l = unsafe { rusqlite::ffi::sqlite3_column_bytes(ps.raw, c) }.max(0) as usize;
        (p, l)
    } else {
        let p = unsafe { rusqlite::ffi::sqlite3_column_text(ps.raw, c) };
        let l = unsafe { rusqlite::ffi::sqlite3_column_bytes(ps.raw, c) }.max(0) as usize;
        (p, l)
    };
    if len == 0 || ptr.is_null() {
        return 0;
    }
    if !dst_ptr.is_null() && cap >= len as i64 {
        unsafe {
            std::ptr::copy_nonoverlapping(ptr, dst_ptr, len);
        }
    }
    len as i64
}

/// Append a SQLite column's UTF-8 text (or blob bytes) directly into `ByteBuf` `dst_buf`,
/// returning the byte length appended (or `-1` on SQL NULL / invalid handle).
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sqlite_col_to_buf(stmt_id: i64, col: i64, dst_buf: i64) -> i64 {
    if col < 0 {
        return -1;
    }
    let Ok(pool) = sqlite_pool_lock() else {
        return -1;
    };
    let Some(ps) = pool.stmts.get(&stmt_id) else {
        return -1;
    };
    if !ps.has_row || col >= i64::from(ps.col_count) {
        return -1;
    }
    let c = col as i32;
    let ty = unsafe { rusqlite::ffi::sqlite3_column_type(ps.raw, c) };
    if ty == rusqlite::ffi::SQLITE_NULL {
        return -1;
    }
    let (ptr, len) = if ty == rusqlite::ffi::SQLITE_BLOB {
        let p = unsafe { rusqlite::ffi::sqlite3_column_blob(ps.raw, c) }.cast::<u8>();
        let l = unsafe { rusqlite::ffi::sqlite3_column_bytes(ps.raw, c) }.max(0) as usize;
        (p, l)
    } else {
        let p = unsafe { rusqlite::ffi::sqlite3_column_text(ps.raw, c) };
        let l = unsafe { rusqlite::ffi::sqlite3_column_bytes(ps.raw, c) }.max(0) as usize;
        (p, l)
    };
    if len == 0 || ptr.is_null() {
        return 0;
    }
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    if let Ok(mut tbl) = buf_table().lock()
        && let Some(v) = tbl.get_mut(&dst_buf)
    {
        v.extend_from_slice(bytes);
        return len as i64;
    }
    -1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sqlite_reset(stmt_id: i64) -> i64 {
    if let Ok(mut pool) = sqlite_pool_lock()
        && let Some(ps) = pool.stmts.get_mut(&stmt_id)
    {
        if !ps.is_reset {
            unsafe {
                rusqlite::ffi::sqlite3_reset(ps.raw);
            }
            ps.is_reset = true;
        }
        if !ps.bindings_clean || ps.dangling_static_mask != 0 {
            unsafe {
                rusqlite::ffi::sqlite3_clear_bindings(ps.raw);
            }
            ps.bindings_clean = true;
            ps.dangling_static_mask = 0;
        }
        ps.has_row = false;
        return 0;
    }
    -2
}

#[inline]
unsafe fn sqlite_apply_bind_ops(
    ps: &mut PreparedSqlStmt,
    ops: &[TkSqlBindOp],
    use_static_text: bool,
) {
    let text_dtor = if use_static_text {
        rusqlite::ffi::SQLITE_STATIC()
    } else {
        rusqlite::ffi::SQLITE_TRANSIENT()
    };
    let raw = ps.raw;
    let mut bound_mask: u64 = 0;
    let mut static_text_mask: u64 = 0;
    for op in ops {
        if op.idx <= 0 {
            continue;
        }
        let bit = if op.idx < 64 {
            1u64 << (op.idx as u32)
        } else {
            1u64
        };
        bound_mask |= bit;
        unsafe {
            match op.kind {
                0 => {
                    let _ = rusqlite::ffi::sqlite3_bind_int64(raw, op.idx, op.val);
                }
                1 => {
                    let _ = rusqlite::ffi::sqlite3_bind_double(
                        raw,
                        op.idx,
                        f64::from_bits(op.val as u64),
                    );
                }
                2 => {
                    if use_static_text {
                        static_text_mask |= bit;
                    }
                    let len = op.val.clamp(0, i64::from(i32::MAX)) as i32;
                    let ptr = if op.ptr.is_null() || len == 0 {
                        c"".as_ptr()
                    } else {
                        op.ptr.cast()
                    };
                    let _ = rusqlite::ffi::sqlite3_bind_text(raw, op.idx, ptr, len, text_dtor);
                }
                _ => {
                    let _ = rusqlite::ffi::sqlite3_bind_null(raw, op.idx);
                }
            }
        }
    }
    if (ps.dangling_static_mask & !bound_mask) != 0 {
        unsafe {
            sqlite_clear_dangling_static(ps, bound_mask);
        }
    }
    ps.dangling_static_mask = (ps.dangling_static_mask & !bound_mask) | static_text_mask;
}

/// Fused prepared-statement bind + step (+ optional reset) in a single `SQLITE_POOL` lock.
/// When `do_reset != 0`, text bindings safely use `SQLITE_STATIC` and record `dangling_static_mask`
/// so steady-state loops overwrite every slot with zero `sqlite3_bind_null` overhead while any
/// un-overwritten slot is guaranteed to be cleared before any subsequent `sqlite3_step`.
///
/// # Safety
/// If `n_ops > 0`, `ops` must point to `n_ops` valid `TkSqlBindOp` entries whose string pointers
/// remain readable for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_sqlite_exec_bound(
    stmt_id: i64,
    ops: *const TkSqlBindOp,
    n_ops: i64,
    do_reset: i64,
) -> i64 {
    let Ok(mut pool) = sqlite_pool_lock() else {
        return -1;
    };
    if pool.pending_batch_stmt_id != 0 && pool.pending_batch_stmt_id != stmt_id {
        pool.flush_pending_batch();
    }
    let op_slice = if !ops.is_null() && n_ops > 0 {
        unsafe { std::slice::from_raw_parts(ops, n_ops as usize) }
    } else {
        &[]
    };
    let reset = do_reset != 0;
    let Some(ps) = pool.stmts.get_mut(&stmt_id) else {
        return -2;
    };
    // Transparent transaction-scoped multi-row INSERT batching:
    // Only engages when inside an explicit transaction (`sqlite3_get_autocommit == 0`),
    // `do_reset != 0`, and all `1..=arity` positional params are bound in `op_slice`.
    if reset
        && let Some(ref mut batch) = ps.insert_batch
        && op_slice.len() == batch.arity
        && !ps.db_raw.is_null()
        && unsafe { rusqlite::ffi::sqlite3_get_autocommit(ps.db_raw) == 0 }
    {
        let arity = batch.arity;
        let mut row_vals = [SqlBatchVal::Null; 16];
        let mut mask = 0u32;
        let mut ok = true;
        for op in op_slice {
            if op.idx <= 0 || (op.idx as usize) > arity {
                ok = false;
                break;
            }
            let ci = (op.idx - 1) as usize;
            mask |= 1u32 << ci;
            row_vals[ci] = match op.kind {
                0 => SqlBatchVal::I64(op.val),
                1 => SqlBatchVal::F64(f64::from_bits(op.val as u64)),
                2 => {
                    let len = op.val.clamp(0, i64::from(i32::MAX)) as usize;
                    let off = batch.text_arena.len() as u32;
                    if !op.ptr.is_null() && len > 0 {
                        let bytes = unsafe { std::slice::from_raw_parts(op.ptr, len) };
                        batch.text_arena.extend_from_slice(bytes);
                    }
                    SqlBatchVal::Text(off, len as u32)
                }
                _ => SqlBatchVal::Null,
            };
        }
        if ok && mask == ((1u32 << arity) - 1) {
            batch.vals.extend_from_slice(&row_vals[..arity]);
            batch.buffered_rows += 1;
            if batch.buffered_rows == SQL_BATCH_SIZE {
                let rc = sqlite_flush_stmt_batch(ps);
                pool.pending_batch_stmt_id = 0;
                return rc;
            }
            pool.pending_batch_stmt_id = stmt_id;
            return 0;
        }
    }
    if pool.pending_batch_stmt_id == stmt_id {
        pool.flush_pending_batch();
    }
    let Some(ps) = pool.stmts.get_mut(&stmt_id) else {
        return -2;
    };
    unsafe {
        sqlite_apply_bind_ops(ps, op_slice, reset);
        let rc = rusqlite::ffi::sqlite3_step(ps.raw);
        let res = if rc == rusqlite::ffi::SQLITE_ROW {
            ps.has_row = !reset;
            1
        } else if rc == rusqlite::ffi::SQLITE_DONE {
            ps.has_row = false;
            0
        } else {
            ps.has_row = false;
            -3
        };
        if reset {
            rusqlite::ffi::sqlite3_reset(ps.raw);
            ps.is_reset = true;
            ps.bindings_clean = op_slice.is_empty();
        } else {
            ps.is_reset = false;
            ps.bindings_clean = false;
        }
        res
    }
}

#[inline]
unsafe fn sqlite_drain_json_rows(ps: &mut PreparedSqlStmt, json_scratch: &mut String) {
    json_scratch.clear();
    json_scratch.push('[');
    let mut first_row = true;
    unsafe {
        while rusqlite::ffi::sqlite3_step(ps.raw) == rusqlite::ffi::SQLITE_ROW {
            if !first_row {
                json_scratch.push(',');
            }
            first_row = false;
            for (c_idx, pref) in ps.json_col_prefixes.iter().enumerate() {
                json_scratch.push_str(pref);
                let c = c_idx as i32;
                let ty = rusqlite::ffi::sqlite3_column_type(ps.raw, c);
                match ty {
                    rusqlite::ffi::SQLITE_INTEGER => {
                        push_i64_fast(json_scratch, rusqlite::ffi::sqlite3_column_int64(ps.raw, c));
                    }
                    rusqlite::ffi::SQLITE_FLOAT => {
                        let f = rusqlite::ffi::sqlite3_column_double(ps.raw, c);
                        if f.is_finite() {
                            use std::fmt::Write as _;
                            let _ = write!(json_scratch, "{f}");
                        } else {
                            json_scratch.push_str("null");
                        }
                    }
                    rusqlite::ffi::SQLITE_TEXT => {
                        let ptr = rusqlite::ffi::sqlite3_column_text(ps.raw, c);
                        let len = rusqlite::ffi::sqlite3_column_bytes(ps.raw, c).max(0) as usize;
                        if ptr.is_null() || len == 0 {
                            json_scratch.push_str("\"\"");
                        } else {
                            let bytes = std::slice::from_raw_parts(ptr, len);
                            push_json_escaped_bytes(json_scratch, bytes);
                        }
                    }
                    rusqlite::ffi::SQLITE_BLOB => {
                        let ptr = rusqlite::ffi::sqlite3_column_blob(ps.raw, c).cast::<u8>();
                        let len = rusqlite::ffi::sqlite3_column_bytes(ps.raw, c).max(0) as usize;
                        json_scratch.push('"');
                        if !ptr.is_null() && len > 0 {
                            for byte in std::slice::from_raw_parts(ptr, len) {
                                use std::fmt::Write as _;
                                let _ = write!(json_scratch, "{byte:02x}");
                            }
                        }
                        json_scratch.push('"');
                    }
                    _ => json_scratch.push_str("null"),
                }
            }
            if ps.json_col_prefixes.is_empty() {
                json_scratch.push_str("{}");
            } else {
                json_scratch.push('}');
            }
        }
        rusqlite::ffi::sqlite3_reset(ps.raw);
    }
    ps.has_row = false;
    ps.is_reset = true;
    json_scratch.push(']');
}

/// Fused prepared-statement bind + JSON query + reset in a single `SQLITE_POOL` lock.
///
/// # Safety
/// If `n_ops > 0`, `ops` must point to `n_ops` valid `TkSqlBindOp` entries whose string pointers
/// remain readable for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_sqlite_query_json_bound(
    stmt_id: i64,
    ops: *const TkSqlBindOp,
    n_ops: i64,
    do_reset: i64,
) -> i64 {
    let Ok(mut pool) = sqlite_pool_lock() else {
        return insert_str_slice("[]");
    };
    pool.flush_pending_batch();
    let SqlitePool {
        stmts,
        json_scratch,
        ..
    } = &mut *pool;
    let Some(ps) = stmts.get_mut(&stmt_id) else {
        return insert_str_slice("[]");
    };
    let op_slice = if !ops.is_null() && n_ops > 0 {
        unsafe { std::slice::from_raw_parts(ops, n_ops as usize) }
    } else {
        &[]
    };
    let clear_after = do_reset != 0;
    unsafe {
        sqlite_apply_bind_ops(ps, op_slice, true);
        sqlite_drain_json_rows(ps, json_scratch);
        if clear_after {
            ps.bindings_clean = op_slice.is_empty();
        }
    }
    insert_str_slice(json_scratch)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sqlite_finalize(stmt_id: i64) -> i64 {
    i64::from(sqlite_pool_lock().ok().is_some_and(|mut pool| {
        if pool.pending_batch_stmt_id == stmt_id {
            pool.flush_pending_batch();
        }
        pool.stmts.remove(&stmt_id).is_some()
    }))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sqlite_stmt_query_json(stmt_id: i64) -> i64 {
    let Ok(mut pool) = sqlite_pool_lock() else {
        return insert_str_slice("[]");
    };
    pool.flush_pending_batch();
    let SqlitePool {
        stmts,
        json_scratch,
        ..
    } = &mut *pool;
    let Some(ps) = stmts.get_mut(&stmt_id) else {
        return insert_str_slice("[]");
    };
    // SAFETY: `ps.raw` is a live prepared statement serialized by `SQLITE_POOL`.
    unsafe {
        sqlite_clear_dangling_static(ps, 0);
        sqlite_drain_json_rows(ps, json_scratch);
    }
    insert_str_slice(json_scratch)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sqlite_query_str(db_id: i64, sql_id: i64) -> i64 {
    let val = with_str(sql_id, |sql| {
        let Ok(mut pool) = sqlite_pool_lock() else {
            return String::new();
        };
        pool.flush_pending_batch();
        let Some(conn) = pool.dbs.get(&db_id) else {
            return String::new();
        };
        conn.query_str(sql).unwrap_or_default()
    })
    .unwrap_or_default();
    insert_str(val)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sqlite_query_rows_str(db_id: i64, sql_id: i64) -> i64 {
    let out = with_str(sql_id, |sql| {
        let Ok(mut pool) = sqlite_pool_lock() else {
            return String::new();
        };
        pool.flush_pending_batch();
        let Some(conn) = pool.dbs.get(&db_id) else {
            return String::new();
        };
        conn.query_rows_pipe(sql)
    })
    .unwrap_or_default();
    insert_str(out)
}

/// Runtime panic with exact `.tek` line number for readable dev/test diagnostics.
///
/// # Safety
/// `msg_ptr` must be valid readable UTF-8 for `msg_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_panic_at(msg_ptr: *const u8, msg_len: usize, line: i64) {
    let msg = if msg_ptr.is_null() {
        "runtime panic"
    } else {
        // SAFETY: Static UTF-8 panic message from compiler codegen.
        std::str::from_utf8(unsafe { std::slice::from_raw_parts(msg_ptr, msg_len) })
            .unwrap_or("runtime panic")
    };
    eprintln!("tektite runtime panic at line {line}: {msg}");
    std::process::exit(101);
}

// ---------- Clap-Grade First-Class CLI Engine (`std::cli`) ----------

fn current_argv() -> Vec<String> {
    if let Some(args) = CLI_ARGS.get() {
        return args.clone();
    }
    std::env::args().skip(1).collect()
}

fn parse_short_char(s: &str) -> Option<char> {
    s.trim().trim_start_matches('-').chars().next()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_new(name: i64, version: i64, about: i64) -> i64 {
    tektite_runtime_core::cli_core::store_new(
        get_str_cloned(name).unwrap_or_default(),
        get_str_cloned(version).unwrap_or_default(),
        get_str_cloned(about).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_subcmd(app: i64, name: i64, about: i64) -> i64 {
    tektite_runtime_core::cli_core::store_subcmd(
        app,
        get_str_cloned(name).unwrap_or_default(),
        get_str_cloned(about).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_opt(
    cmd: i64,
    name: i64,
    short: i64,
    help: i64,
    default_val: i64,
) -> i64 {
    let def_str = get_str_cloned(default_val).unwrap_or_default();
    tektite_runtime_core::cli_core::store_add_arg(
        cmd,
        tektite_runtime_core::cli_core::ArgDef {
            name: get_str_cloned(name).unwrap_or_default(),
            short: parse_short_char(&get_str_cloned(short).unwrap_or_default()),
            kind: tektite_runtime_core::cli_core::ArgKind::Str,
            help: get_str_cloned(help).unwrap_or_default(),
            default: if def_str.is_empty() {
                None
            } else {
                Some(def_str)
            },
            required: false,
            multiple: false,
            env: None,
            choices: Vec::new(),
            positional: false,
        },
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_int_opt(
    cmd: i64,
    name: i64,
    short: i64,
    help: i64,
    default_val: i64,
) -> i64 {
    tektite_runtime_core::cli_core::store_add_arg(
        cmd,
        tektite_runtime_core::cli_core::ArgDef {
            name: get_str_cloned(name).unwrap_or_default(),
            short: parse_short_char(&get_str_cloned(short).unwrap_or_default()),
            kind: tektite_runtime_core::cli_core::ArgKind::Int,
            help: get_str_cloned(help).unwrap_or_default(),
            default: Some(default_val.to_string()),
            required: false,
            multiple: false,
            env: None,
            choices: Vec::new(),
            positional: false,
        },
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_path_opt(
    cmd: i64,
    name: i64,
    short: i64,
    help: i64,
    default_val: i64,
) -> i64 {
    let def_str = get_str_cloned(default_val).unwrap_or_default();
    tektite_runtime_core::cli_core::store_add_arg(
        cmd,
        tektite_runtime_core::cli_core::ArgDef {
            name: get_str_cloned(name).unwrap_or_default(),
            short: parse_short_char(&get_str_cloned(short).unwrap_or_default()),
            kind: tektite_runtime_core::cli_core::ArgKind::Path,
            help: get_str_cloned(help).unwrap_or_default(),
            default: if def_str.is_empty() {
                None
            } else {
                Some(def_str)
            },
            required: false,
            multiple: false,
            env: None,
            choices: Vec::new(),
            positional: false,
        },
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_flag(cmd: i64, name: i64, short: i64, help: i64) -> i64 {
    tektite_runtime_core::cli_core::store_add_arg(
        cmd,
        tektite_runtime_core::cli_core::ArgDef {
            name: get_str_cloned(name).unwrap_or_default(),
            short: parse_short_char(&get_str_cloned(short).unwrap_or_default()),
            kind: tektite_runtime_core::cli_core::ArgKind::Flag,
            help: get_str_cloned(help).unwrap_or_default(),
            default: None,
            required: false,
            multiple: false,
            env: None,
            choices: Vec::new(),
            positional: false,
        },
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_count_flag(cmd: i64, name: i64, short: i64, help: i64) -> i64 {
    tektite_runtime_core::cli_core::store_add_arg(
        cmd,
        tektite_runtime_core::cli_core::ArgDef {
            name: get_str_cloned(name).unwrap_or_default(),
            short: parse_short_char(&get_str_cloned(short).unwrap_or_default()),
            kind: tektite_runtime_core::cli_core::ArgKind::Count,
            help: get_str_cloned(help).unwrap_or_default(),
            default: None,
            required: false,
            multiple: true,
            env: None,
            choices: Vec::new(),
            positional: false,
        },
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_pos(cmd: i64, name: i64, help: i64, required: i64) -> i64 {
    tektite_runtime_core::cli_core::store_add_arg(
        cmd,
        tektite_runtime_core::cli_core::ArgDef {
            name: get_str_cloned(name).unwrap_or_default(),
            short: None,
            kind: tektite_runtime_core::cli_core::ArgKind::Str,
            help: get_str_cloned(help).unwrap_or_default(),
            default: None,
            required: required != 0,
            multiple: false,
            env: None,
            choices: Vec::new(),
            positional: true,
        },
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_pos_multi(cmd: i64, name: i64, help: i64, required: i64) -> i64 {
    tektite_runtime_core::cli_core::store_add_arg(
        cmd,
        tektite_runtime_core::cli_core::ArgDef {
            name: get_str_cloned(name).unwrap_or_default(),
            short: None,
            kind: tektite_runtime_core::cli_core::ArgKind::Str,
            help: get_str_cloned(help).unwrap_or_default(),
            default: None,
            required: required != 0,
            multiple: true,
            env: None,
            choices: Vec::new(),
            positional: true,
        },
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_env(cmd: i64, arg_name: i64, env_var: i64) -> i64 {
    tektite_runtime_core::cli_core::store_set_env(
        cmd,
        &get_str_cloned(arg_name).unwrap_or_default(),
        get_str_cloned(env_var).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_choices(cmd: i64, arg_name: i64, csv: i64) -> i64 {
    tektite_runtime_core::cli_core::store_set_choices(
        cmd,
        &get_str_cloned(arg_name).unwrap_or_default(),
        &get_str_cloned(csv).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_required(cmd: i64, arg_name: i64) -> i64 {
    tektite_runtime_core::cli_core::store_set_required(
        cmd,
        &get_str_cloned(arg_name).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_multi(cmd: i64, arg_name: i64) -> i64 {
    tektite_runtime_core::cli_core::store_set_multi(
        cmd,
        &get_str_cloned(arg_name).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_allow_passthrough(cmd: i64, help: i64) -> i64 {
    tektite_runtime_core::cli_core::store_allow_passthrough(
        cmd,
        get_str_cloned(help).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_parse(app: i64) -> i64 {
    let argv = current_argv();
    tektite_runtime_core::cli_core::store_parse(app, &argv, true)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_parse_or_exit(app: i64) -> i64 {
    let argv = current_argv();
    let mid = tektite_runtime_core::cli_core::store_parse(app, &argv, true);
    let (handled, code) = tektite_runtime_core::cli_core::store_match_get(mid, (false, 0), |m| {
        (m.handled, m.exit_code)
    });
    if handled {
        std::process::exit(code as i32);
    }
    mid
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_parse_argv(app: i64, argv_joined: i64) -> i64 {
    let s = get_str_cloned(argv_joined).unwrap_or_default();
    let argv: Vec<String> = s.split_whitespace().map(String::from).collect();
    tektite_runtime_core::cli_core::store_parse(app, &argv, false)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_handled(mid: i64) -> i64 {
    tektite_runtime_core::cli_core::store_match_get(mid, 0, |m| i64::from(m.handled))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_exit_code(mid: i64) -> i64 {
    tektite_runtime_core::cli_core::store_match_get(mid, 0, |m| m.exit_code)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_subcommand(mid: i64) -> i64 {
    insert_str(tektite_runtime_core::cli_core::store_match_get(
        mid,
        String::new(),
        |m| m.subcommand.clone(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_get(mid: i64, name: i64) -> i64 {
    let key =
        tektite_runtime_core::cli_core::store_norm_key(&get_str_cloned(name).unwrap_or_default());
    let val = tektite_runtime_core::cli_core::store_match_get(mid, String::new(), |m| {
        m.values.get(&key).cloned().unwrap_or_default()
    });
    insert_str(val)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_get_int(mid: i64, name: i64) -> i64 {
    let key =
        tektite_runtime_core::cli_core::store_norm_key(&get_str_cloned(name).unwrap_or_default());
    tektite_runtime_core::cli_core::store_match_get(mid, 0, |m| {
        m.values
            .get(&key)
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(0)
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_has(mid: i64, name: i64) -> i64 {
    let key =
        tektite_runtime_core::cli_core::store_norm_key(&get_str_cloned(name).unwrap_or_default());
    tektite_runtime_core::cli_core::store_match_get(mid, 0, |m| {
        let cnt = m.counts.get(&key).copied().unwrap_or(0);
        let has_val = m.values.get(&key).is_some_and(|v| !v.is_empty());
        i64::from(cnt > 0 || has_val)
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_count(mid: i64, name: i64) -> i64 {
    let key =
        tektite_runtime_core::cli_core::store_norm_key(&get_str_cloned(name).unwrap_or_default());
    tektite_runtime_core::cli_core::store_match_get(mid, 0, |m| {
        m.counts.get(&key).copied().unwrap_or(0)
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_passthrough_cmd(mid: i64) -> i64 {
    let val = tektite_runtime_core::cli_core::store_match_get(mid, String::new(), |m| {
        m.passthrough.first().cloned().unwrap_or_default()
    });
    insert_str(val)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_passthrough_args(mid: i64) -> i64 {
    let val = tektite_runtime_core::cli_core::store_match_get(mid, String::new(), |m| {
        if m.passthrough.len() > 1 {
            m.passthrough[1..].join(" ")
        } else {
            String::new()
        }
    });
    insert_str(val)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_passthrough_count(mid: i64) -> i64 {
    tektite_runtime_core::cli_core::store_match_get(mid, 0, |m| m.passthrough.len() as i64)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_passthrough_get(mid: i64, idx: i64) -> i64 {
    let val = if idx < 0 {
        String::new()
    } else {
        tektite_runtime_core::cli_core::store_match_get(mid, String::new(), |m| {
            m.passthrough.get(idx as usize).cloned().unwrap_or_default()
        })
    };
    insert_str(val)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_output(mid: i64) -> i64 {
    let val = tektite_runtime_core::cli_core::store_match_get(mid, String::new(), |m| {
        if !m.output.is_empty() {
            m.output.clone()
        } else {
            m.error.clone()
        }
    });
    insert_str(val)
}

// ---------- Zero-Dep HTTP/1.1 Server, UTC Clock, JSON Escape, Data Flattener ----------

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_http_listen(addr: i64, port: i64) -> i64 {
    let a = get_str_cloned(addr).unwrap_or_else(|| "127.0.0.1".to_string());
    tektite_runtime_core::http_data_core::http_listen(&a, port.clamp(0, 65535) as u16).unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_http_port(srv: i64) -> i64 {
    tektite_runtime_core::http_data_core::http_port(srv)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_http_accept(srv: i64) -> i64 {
    match tektite_runtime_core::http_data_core::http_accept(srv) {
        Ok(rid) => rid,
        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => -2,
        Err(_) => -1,
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_http_req_method(req: i64) -> i64 {
    insert_str(tektite_runtime_core::http_data_core::http_req_field(
        req, "method",
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_http_req_uri(req: i64) -> i64 {
    insert_str(tektite_runtime_core::http_data_core::http_req_field(
        req, "uri",
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_http_req_headers_json(req: i64) -> i64 {
    insert_str(tektite_runtime_core::http_data_core::http_req_field(
        req, "headers",
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_http_req_body(req: i64) -> i64 {
    insert_str(tektite_runtime_core::http_data_core::http_req_field(
        req, "body",
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_http_respond(
    req: i64,
    status: i64,
    content_type: i64,
    extra_headers: i64,
    body: i64,
) -> i64 {
    let ct = get_str_cloned(content_type).unwrap_or_else(|| "text/plain".to_string());
    let eh = get_str_cloned(extra_headers).unwrap_or_default();
    let b = get_str_cloned(body).unwrap_or_default();
    i64::from(
        tektite_runtime_core::http_data_core::http_respond(
            req,
            status.clamp(100, 599) as u16,
            &ct,
            &eh,
            &b,
        )
        .is_ok(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_http_close(srv: i64) -> i64 {
    i64::from(tektite_runtime_core::http_data_core::http_close(srv))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_http_fetch_body(url: i64) -> i64 {
    let u = get_str_cloned(url).unwrap_or_default();
    insert_str(
        tektite_runtime_core::http_data_core::http_fetch_plain(&u)
            .map(|(_, b)| b)
            .unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_http_client_request(method: i64, url: i64, headers: i64, body: i64) -> i64 {
    let m = get_str_cloned(method).unwrap_or_else(|| "GET".to_string());
    let u = get_str_cloned(url).unwrap_or_default();
    let h = get_str_cloned(headers).unwrap_or_default();
    let b = get_str_cloned(body).unwrap_or_default();
    let out = match tektite_runtime_core::http_data_core::http_request(&m, &u, &h, &b) {
        Ok((st, _, resp)) => format!("{st}\n{resp}"),
        Err(e) => format!("0\n{e}"),
    };
    insert_str(out)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_http_client_post(url: i64, content_type: i64, body: i64) -> i64 {
    let u = get_str_cloned(url).unwrap_or_default();
    let ct = get_str_cloned(content_type).unwrap_or_else(|| "application/json".to_string());
    let b = get_str_cloned(body).unwrap_or_default();
    let hdr = format!("Content-Type: {ct}\r\n");
    let out = match tektite_runtime_core::http_data_core::http_request("POST", &u, &hdr, &b) {
        Ok((st, _, resp)) => format!("{st}\n{resp}"),
        Err(e) => format!("0\n{e}"),
    };
    insert_str(out)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_http_client_fetch(method: i64, url: i64, headers: i64, body: i64) -> i64 {
    let m = get_str_cloned(method).unwrap_or_else(|| "GET".to_string());
    let u = get_str_cloned(url).unwrap_or_default();
    let h = get_str_cloned(headers).unwrap_or_default();
    let b = get_str_cloned(body).unwrap_or_default();
    tektite_runtime_core::http_data_core::http_client_fetch(&m, &u, &h, &b)
}
/// # Safety
/// When `len > 0`, `ptr` must point to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_http_client_fetch_raw(
    method: i64,
    url: i64,
    headers: i64,
    ptr: *const u8,
    len: i64,
) -> i64 {
    if len < 0 || (len > 0 && ptr.is_null()) {
        return 0;
    }
    let m = get_str_cloned(method).unwrap_or_else(|| "POST".to_string());
    let u = get_str_cloned(url).unwrap_or_default();
    let h = get_str_cloned(headers).unwrap_or_default();
    let body = if len == 0 {
        &[]
    } else {
        // SAFETY: Caller verified `ptr` and `len`.
        unsafe { std::slice::from_raw_parts(ptr, len as usize) }
    };
    tektite_runtime_core::http_data_core::http_client_fetch_bytes(&m, &u, &h, body)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_http_client_fetch_buf(
    method: i64,
    url: i64,
    headers: i64,
    body_buf: i64,
    off: i64,
    len: i64,
) -> i64 {
    if off < 0 || len < 0 {
        return 0;
    }
    let Some(bytes) = buf_table().lock().ok().and_then(|t| {
        let b = t.get(&body_buf)?;
        let s = off as usize;
        let e = s.saturating_add(len as usize);
        if e <= b.len() {
            Some(b[s..e].to_vec())
        } else {
            None
        }
    }) else {
        return 0;
    };
    let m = get_str_cloned(method).unwrap_or_else(|| "POST".to_string());
    let u = get_str_cloned(url).unwrap_or_default();
    let h = get_str_cloned(headers).unwrap_or_default();
    tektite_runtime_core::http_data_core::http_client_fetch_bytes(&m, &u, &h, &bytes)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_http_resp_status(resp: i64) -> i64 {
    tektite_runtime_core::http_data_core::http_resp_status(resp)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_http_resp_headers_json(resp: i64) -> i64 {
    insert_str(tektite_runtime_core::http_data_core::http_resp_headers_json(resp))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_http_resp_header(resp: i64, name: i64) -> i64 {
    let n = get_str_cloned(name).unwrap_or_default();
    insert_str(tektite_runtime_core::http_data_core::http_resp_header(
        resp, &n,
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_http_resp_body(resp: i64) -> i64 {
    insert_str(tektite_runtime_core::http_data_core::http_resp_body(resp))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_http_resp_free(resp: i64) -> i64 {
    tektite_runtime_core::http_data_core::http_resp_free(resp)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_http_stream_open(
    method: i64,
    url: i64,
    headers: i64,
    body: i64,
    timeout_ms: i64,
) -> i64 {
    let m = get_str_cloned(method).unwrap_or_else(|| "POST".to_string());
    let u = get_str_cloned(url).unwrap_or_default();
    let h = get_str_cloned(headers).unwrap_or_default();
    let b = get_str_cloned(body).unwrap_or_default();
    tektite_runtime_core::http_data_core::http_stream_open(&m, &u, &h, &b, timeout_ms)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_http_stream_status(handle: i64) -> i64 {
    tektite_runtime_core::http_data_core::http_stream_status(handle)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_http_stream_eof(handle: i64) -> i64 {
    tektite_runtime_core::http_data_core::http_stream_eof(handle)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_http_stream_read_sse(handle: i64) -> i64 {
    insert_str(tektite_runtime_core::http_data_core::http_stream_read_sse(
        handle,
    ))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_http_stream_close(handle: i64) -> i64 {
    tektite_runtime_core::http_data_core::http_stream_close(handle)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_time_utc_rfc3339() -> i64 {
    insert_str(tektite_runtime_core::http_data_core::utc_rfc3339_now())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_time_sleep_ms(ms: i64) -> i64 {
    if ms > 0 {
        std::thread::sleep(std::time::Duration::from_millis(ms as u64));
    }
    0
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_json_escape(s: i64) -> i64 {
    insert_str(tektite_runtime_core::http_data_core::json_escape(
        &get_str_cloned(s).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_data_flatten_metrics(fmt: i64, content: i64, sep: i64) -> i64 {
    let f = get_str_cloned(fmt).unwrap_or_else(|| "auto".to_string());
    let c = get_str_cloned(content).unwrap_or_default();
    let s = get_str_cloned(sep).unwrap_or_else(|| "__".to_string());
    insert_str(tektite_runtime_core::http_data_core::flatten_metrics(
        &f, &c, &s,
    ))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_shutdown_requested() -> i64 {
    i64::from(tektite_runtime_core::linux_sys::shutdown_requested())
}
pub use tektite_runtime_core::{
    CB_SIG_I64_3, CB_SIG_I64_4, CB_SIG_I64_I64, CB_SIG_I64_I64_I64, CB_SIG_VOID_I64,
    is_registered_callback, register_callback, unregister_callback,
};

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_register_callback(ptr: i64, sig_tag: i64) -> i64 {
    register_callback(ptr as usize, sig_tag);
    1
}

/// # Safety
/// `handler_fn_ptr` must be a valid compiled Tektite `fn(i64) -> i64` pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_http_serve_fn(
    srv: i64,
    workers: i64,
    max_reqs: i64,
    handler_fn_ptr: i64,
) -> i64 {
    mark_multithreaded();
    // SAFETY: Caller passes compiled Tektite function address from codegen.
    unsafe {
        tektite_runtime_core::http_data_core::http_serve_concurrent(
            srv,
            workers.max(1) as usize,
            max_reqs.max(0),
            handler_fn_ptr as usize,
        )
        .unwrap_or(-1)
    }
}
/// # Safety
/// `cb_fn_ptr` must be a valid compiled Tektite `fn() -> i64` pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_bg_interval_start(interval_ms: i64, cb_fn_ptr: i64) -> i64 {
    mark_multithreaded();
    // SAFETY: Caller passes compiled Tektite function address from codegen.
    unsafe {
        tektite_runtime_core::http_data_core::bg_interval_start(interval_ms, cb_fn_ptr as usize)
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bg_interval_stop(id: i64) -> i64 {
    tektite_runtime_core::http_data_core::bg_interval_stop(id)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_smap_new() -> i64 {
    tektite_runtime_core::http_data_core::smap_new()
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_smap_named(name: i64) -> i64 {
    tektite_runtime_core::http_data_core::smap_named(get_str_cloned(name).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_smap_set(id: i64, k: i64, v: i64) -> i64 {
    with_str2(k, v, |ks, vs| {
        tektite_runtime_core::http_data_core::smap_set_ref(id, ks, vs)
    })
    .unwrap_or_else(|| {
        tektite_runtime_core::http_data_core::smap_set(
            id,
            get_str_cloned(k).unwrap_or_default(),
            get_str_cloned(v).unwrap_or_default(),
        )
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_smap_set_i64(id: i64, k: i64, v: i64) -> i64 {
    tektite_runtime_core::http_data_core::smap_set(
        id,
        get_str_cloned(k).unwrap_or_default(),
        v.to_string(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_smap_inc(id: i64, k: i64, delta: i64) -> i64 {
    tektite_runtime_core::http_data_core::smap_inc(id, get_str_cloned(k).unwrap_or_default(), delta)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_smap_get(id: i64, k: i64) -> i64 {
    let val = with_str(k, |ks| {
        tektite_runtime_core::http_data_core::smap_get(id, ks)
    })
    .unwrap_or_else(|| tektite_runtime_core::http_data_core::smap_get(id, ""));
    insert_str(val)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_smap_get_i64(id: i64, k: i64) -> i64 {
    with_str(k, |ks| {
        tektite_runtime_core::http_data_core::smap_get_i64(id, ks)
    })
    .unwrap_or_else(|| tektite_runtime_core::http_data_core::smap_get_i64(id, ""))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_smap_has(id: i64, k: i64) -> i64 {
    with_str(k, |ks| {
        tektite_runtime_core::http_data_core::smap_has(id, ks)
    })
    .unwrap_or_else(|| tektite_runtime_core::http_data_core::smap_has(id, ""))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_smap_del(id: i64, k: i64) -> i64 {
    with_str(k, |ks| {
        tektite_runtime_core::http_data_core::smap_del(id, ks)
    })
    .unwrap_or_else(|| tektite_runtime_core::http_data_core::smap_del(id, ""))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_smap_len(id: i64) -> i64 {
    tektite_runtime_core::http_data_core::smap_len(id)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_smap_key_at(id: i64, idx: i64) -> i64 {
    insert_str(tektite_runtime_core::http_data_core::smap_key_at(id, idx))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_smap_val_at(id: i64, idx: i64) -> i64 {
    insert_str(tektite_runtime_core::http_data_core::smap_val_at(id, idx))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_smap_val_i64_at(id: i64, idx: i64) -> i64 {
    tektite_runtime_core::http_data_core::smap_val_i64_at(id, idx)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_smap_free(id: i64) -> i64 {
    tektite_runtime_core::http_data_core::smap_free(id)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_shared_str_new(init: i64) -> i64 {
    tektite_runtime_core::http_data_core::shared_str_new(get_str_cloned(init).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_shared_str_set(id: i64, val: i64) -> i64 {
    tektite_runtime_core::http_data_core::shared_str_set(
        id,
        get_str_cloned(val).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_shared_str_get(id: i64) -> i64 {
    insert_str(tektite_runtime_core::http_data_core::shared_str_get(id))
}

// ---------- Signal Hooks & Coreutils QoL Primitives ----------

/// # Safety
/// `cb_fn_ptr` must be a valid compiled Tektite `fn(i64) -> i64` pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_sys_on_signal(sig_name: i64, cb_fn_ptr: i64) -> i64 {
    let name = get_str_cloned(sig_name).unwrap_or_default();
    // SAFETY: Caller passes compiled Tektite function address from codegen.
    unsafe { tektite_runtime_core::linux_sys::on_signal(&name, cb_fn_ptr as usize) }
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_ignore_signal(sig_name: i64) -> i64 {
    tektite_runtime_core::linux_sys::ignore_signal(&get_str_cloned(sig_name).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_kill(pid: i64, sig_name: i64) -> i64 {
    tektite_runtime_core::linux_sys::send_kill(pid, &get_str_cloned(sig_name).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_signal_name(sig: i64) -> i64 {
    insert_str(tektite_runtime_core::linux_sys::signal_name(sig).to_string())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svec_new() -> i64 {
    if let Ok(mut t) = svec_handle_table().lock() {
        let id = t.alloc(Vec::new());
        if let Some((idx, epoch)) = t.decode(id)
            && let Some(v) = t.get(&id)
        {
            publish_svec_view(idx, v.as_ptr(), v.len(), epoch, 1);
        }
        return id;
    }
    0
}
fn persist_svec_str(val: i64) -> i64 {
    let u = val as u64;
    let is_c11_arena = (u >> 56) == 0x7E || (u >> 56) == 0x7D;
    let in_rt_arena = TL_STR_ARENA.with(|cell| cell.borrow().0);
    if !is_c11_arena && !in_rt_arena {
        return val;
    }
    let s = get_str_cloned(val).unwrap_or_default();
    insert_str_static(s)
}

fn clone_owned_svec_str(val: i64) -> i64 {
    if let Some((idx, epoch)) = decode_str_handle(val)
        && let Ok(t) = str_slab().read()
        && let Some(slot) = t.slots.get(idx)
        && slot.epoch == epoch
        && let Some(arc) = &slot.val
    {
        let cloned = Arc::clone(arc);
        drop(t);
        return insert_str_static_arc(cloned);
    }
    let s = get_str_cloned(val).unwrap_or_default();
    insert_str_static(s)
}

fn free_str_handles_batch(handles: &[i64]) {
    if handles.is_empty() {
        return;
    }
    if let Ok(mut t) = str_slab().write() {
        let mut removed = 0usize;
        for &id in handles {
            if let Some((idx, epoch)) = decode_str_handle(id)
                && let Some(slot) = t.slots.get_mut(idx)
                && slot.epoch == epoch
                && slot.val.take().is_some()
            {
                slot.epoch = (slot.epoch.wrapping_add(1)) & 0x00FF_FFFF;
                if slot.epoch == 0 {
                    slot.epoch = 1;
                }
                clear_str_view(idx);
                t.free_list.push(idx);
                removed += 1;
            }
        }
        if removed > 0 {
            STR_SLAB_FREE_GEN.fetch_add(1, Ordering::Release);
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_persist(val: i64) -> i64 {
    persist_svec_str(val)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svec_push(id: i64, val: i64) -> i64 {
    if is_handle_svec(id) {
        let owned = clone_owned_svec_str(val);
        if let Ok(mut t) = svec_handle_table().lock()
            && let Some((idx, epoch)) = t.decode(id)
            && let Some(v) = t.get_mut(&id)
        {
            v.push(owned);
            let ptr = v.as_ptr();
            let len = v.len();
            publish_svec_view(idx, ptr, len, epoch, 1);
            return len as i64;
        }
        free_str_handles_batch(&[owned]);
        return -1;
    }
    tektite_runtime_core::coreutils_core::svec_push(id, get_str_cloned(val).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svec_get(id: i64, idx: i64) -> i64 {
    if is_handle_svec(id) {
        if idx < 0 {
            return empty_str_handle();
        }
        let h_opt = if let Ok(t) = svec_handle_table().lock()
            && let Some(v) = t.get(&id)
        {
            v.get(idx as usize).copied()
        } else {
            None
        };
        if let Some(h) = h_opt {
            if let Some((sidx, epoch)) = decode_str_handle(h)
                && let Ok(t) = str_slab().read()
                && let Some(slot) = t.slots.get(sidx)
                && slot.epoch == epoch
                && let Some(arc) = &slot.val
            {
                let cloned = Arc::clone(arc);
                drop(t);
                return insert_str_arc(cloned);
            }
            return insert_str(get_str_cloned(h).unwrap_or_default());
        }
        return empty_str_handle();
    }
    insert_str(tektite_runtime_core::coreutils_core::svec_get(id, idx))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svec_set(id: i64, idx: i64, val: i64) -> i64 {
    if is_handle_svec(id) {
        if idx < 0 {
            return 0;
        }
        let owned = clone_owned_svec_str(val);
        let mut old_h: Option<i64> = None;
        let updated = if let Ok(mut t) = svec_handle_table().lock()
            && let Some(v) = t.get_mut(&id)
            && let Some(slot) = v.get_mut(idx as usize)
        {
            old_h = Some(*slot);
            *slot = owned;
            true
        } else {
            false
        };
        if updated {
            if let Some(old) = old_h {
                free_str_handles_batch(&[old]);
            }
            return 1;
        }
        free_str_handles_batch(&[owned]);
        return 0;
    }
    tektite_runtime_core::coreutils_core::svec_set(id, idx, get_str_cloned(val).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svec_len(id: i64) -> i64 {
    if is_handle_svec(id) {
        if let Ok(t) = svec_handle_table().lock()
            && let Some(v) = t.get(&id)
        {
            return v.len() as i64;
        }
        return 0;
    }
    tektite_runtime_core::coreutils_core::svec_len(id)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svec_sort(id: i64) -> i64 {
    if is_handle_svec(id) {
        let mut handles: Vec<i64> = svec_handle_table()
            .lock()
            .ok()
            .and_then(|t| t.get(&id).cloned())
            .unwrap_or_default();
        handles.sort_by(|&a, &b| {
            with_str2(a, b, |sa, sb| sa.cmp(sb)).unwrap_or_else(|| {
                get_str_cloned(a)
                    .unwrap_or_default()
                    .cmp(&get_str_cloned(b).unwrap_or_default())
            })
        });
        let n = handles.len() as i64;
        if let Ok(mut t) = svec_handle_table().lock()
            && let Some((sidx, epoch)) = t.decode(id)
            && let Some(v) = t.get_mut(&id)
        {
            *v = handles;
            publish_svec_view(sidx, v.as_ptr(), v.len(), epoch, 1);
        }
        return n;
    }
    tektite_runtime_core::coreutils_core::svec_sort(id)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svec_sort_numeric(id: i64) -> i64 {
    if is_handle_svec(id) {
        let mut handles: Vec<i64> = svec_handle_table()
            .lock()
            .ok()
            .and_then(|t| t.get(&id).cloned())
            .unwrap_or_default();
        handles.sort_by(|&a, &b| {
            let ka = with_str(a, |s| s.trim().parse::<f64>().unwrap_or(0.0)).unwrap_or(0.0);
            let kb = with_str(b, |s| s.trim().parse::<f64>().unwrap_or(0.0)).unwrap_or(0.0);
            ka.total_cmp(&kb)
        });
        let n = handles.len() as i64;
        if let Ok(mut t) = svec_handle_table().lock()
            && let Some((sidx, epoch)) = t.decode(id)
            && let Some(v) = t.get_mut(&id)
        {
            *v = handles;
            publish_svec_view(sidx, v.as_ptr(), v.len(), epoch, 1);
        }
        return n;
    }
    tektite_runtime_core::coreutils_core::svec_sort_numeric(id)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svec_reverse(id: i64) -> i64 {
    if is_handle_svec(id) {
        if let Ok(mut t) = svec_handle_table().lock()
            && let Some(v) = t.get_mut(&id)
        {
            v.reverse();
            return v.len() as i64;
        }
        return 0;
    }
    tektite_runtime_core::coreutils_core::svec_reverse(id)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svec_dedup(id: i64) -> i64 {
    if is_handle_svec(id) {
        let mut handles: Vec<i64> = svec_handle_table()
            .lock()
            .ok()
            .and_then(|t| t.get(&id).cloned())
            .unwrap_or_default();
        let mut dropped: Vec<i64> = Vec::new();
        handles.dedup_by(|a, b| {
            let eq = if *a == *b {
                true
            } else {
                with_str2(*a, *b, |sa, sb| sa == sb).unwrap_or(false)
            };
            if eq && *a != *b {
                dropped.push(*a);
            }
            eq
        });
        let n = handles.len() as i64;
        if let Ok(mut t) = svec_handle_table().lock()
            && let Some((sidx, epoch)) = t.decode(id)
            && let Some(v) = t.get_mut(&id)
        {
            *v = handles;
            publish_svec_view(sidx, v.as_ptr(), v.len(), epoch, 1);
        }
        free_str_handles_batch(&dropped);
        return n;
    }
    tektite_runtime_core::coreutils_core::svec_dedup(id)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svec_join(id: i64, sep: i64) -> i64 {
    if is_handle_svec(id) {
        let handles: Vec<i64> = svec_handle_table()
            .lock()
            .ok()
            .and_then(|t| t.get(&id).cloned())
            .unwrap_or_default();
        let sep_s = get_str_cloned(sep).unwrap_or_default();
        let mut out = String::new();
        for (i, h) in handles.into_iter().enumerate() {
            if i > 0 {
                out.push_str(&sep_s);
            }
            let _ = with_str(h, |s| out.push_str(s));
        }
        return insert_str(out);
    }
    insert_str(tektite_runtime_core::coreutils_core::svec_join(
        id,
        &get_str_cloned(sep).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svec_write_stdout(id: i64) -> i64 {
    if is_handle_svec(id) {
        let handles: Vec<i64> = svec_handle_table()
            .lock()
            .ok()
            .and_then(|t| t.get(&id).cloned())
            .unwrap_or_default();
        let mut total = 0i64;
        for h in handles {
            if let Some(n) = with_str(h, |s| {
                let a = tektite_runtime_core::coreutils_core::stdout_write(s);
                let b = tektite_runtime_core::coreutils_core::stdout_write("\n");
                a.max(0) + b.max(0)
            }) {
                total += n;
            }
        }
        return total;
    }
    tektite_runtime_core::coreutils_core::svec_write_stdout(id)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svec_free(id: i64) -> i64 {
    if is_handle_svec(id) {
        let removed_handles = if let Ok(mut t) = svec_handle_table().lock() {
            let decoded = t.decode(id);
            let old = t.remove(&id);
            if old.is_some()
                && let Some((idx, _)) = decoded
            {
                publish_svec_view(idx, std::ptr::null(), 0, 0, 0);
            }
            old
        } else {
            None
        };
        if let Some(handles) = removed_handles {
            free_str_handles_batch(&handles);
            return 1;
        }
        return 0;
    }
    tektite_runtime_core::coreutils_core::svec_free(id)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_stdout_write(s: i64) -> i64 {
    tektite_runtime_core::coreutils_core::stdout_write(&get_str_cloned(s).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_stderr_write(s: i64) -> i64 {
    tektite_runtime_core::coreutils_core::stderr_write(&get_str_cloned(s).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_stdout_flush() -> i64 {
    tektite_runtime_core::coreutils_core::stdout_flush()
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_isatty(fd: i64) -> i64 {
    tektite_runtime_core::coreutils_core::io_isatty(fd)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_open_read(path: i64) -> i64 {
    tektite_runtime_core::coreutils_core::io_open_read(&get_str_cloned(path).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_open_stdin() -> i64 {
    tektite_runtime_core::coreutils_core::io_open_stdin()
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_open_write(path: i64, append: i64) -> i64 {
    tektite_runtime_core::coreutils_core::io_open_write(
        &get_str_cloned(path).unwrap_or_default(),
        append != 0,
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_read_line(id: i64) -> i64 {
    insert_str(tektite_runtime_core::coreutils_core::io_read_line(id))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_read_lines(path: i64) -> i64 {
    tektite_runtime_core::coreutils_core::io_read_lines(&get_str_cloned(path).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_eof(id: i64) -> i64 {
    tektite_runtime_core::coreutils_core::io_eof(id)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_read_chunk(id: i64, max_bytes: i64) -> i64 {
    crate::composite::insert_bytes(tektite_runtime_core::coreutils_core::io_read_chunk(
        id,
        max_bytes.max(1) as usize,
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_write_str(id: i64, s: i64) -> i64 {
    tektite_runtime_core::coreutils_core::io_write_str(id, &get_str_cloned(s).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_write_bytes(id: i64, b: i64) -> i64 {
    let data = crate::composite::get_bytes_cloned(b).unwrap_or_default();
    tektite_runtime_core::coreutils_core::io_write_bytes(id, &data)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_write_stdout_bytes(b: i64) -> i64 {
    let data = crate::composite::get_bytes_cloned(b).unwrap_or_default();
    tektite_runtime_core::coreutils_core::io_write_stdout_bytes(&data)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_copy_to_stdout(id: i64) -> i64 {
    tektite_runtime_core::coreutils_core::io_copy_to_stdout(id)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_wc_stream(id: i64) -> i64 {
    insert_str(tektite_runtime_core::coreutils_core::io_wc_stream(id))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_grep_stream(id: i64, pat: i64, flags: i64, prefix: i64) -> i64 {
    tektite_runtime_core::coreutils_core::io_grep_stream(
        id,
        &get_str_cloned(pat).unwrap_or_default(),
        flags,
        &get_str_cloned(prefix).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_close(id: i64) -> i64 {
    tektite_runtime_core::coreutils_core::io_close(id)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_readdir(dir: i64) -> i64 {
    tektite_runtime_core::coreutils_core::fs_readdir(&get_str_cloned(dir).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_walk(root: i64) -> i64 {
    tektite_runtime_core::coreutils_core::fs_walk(&get_str_cloned(root).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_stat_size(path: i64) -> i64 {
    tektite_runtime_core::coreutils_core::fs_stat_field(
        &get_str_cloned(path).unwrap_or_default(),
        "size",
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_stat_mode(path: i64) -> i64 {
    tektite_runtime_core::coreutils_core::fs_stat_field(
        &get_str_cloned(path).unwrap_or_default(),
        "mode",
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_stat_mtime(path: i64) -> i64 {
    tektite_runtime_core::coreutils_core::fs_stat_field(
        &get_str_cloned(path).unwrap_or_default(),
        "mtime",
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_stat_is_dir(path: i64) -> i64 {
    tektite_runtime_core::coreutils_core::fs_stat_field(
        &get_str_cloned(path).unwrap_or_default(),
        "is_dir",
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_stat_is_file(path: i64) -> i64 {
    tektite_runtime_core::coreutils_core::fs_stat_field(
        &get_str_cloned(path).unwrap_or_default(),
        "is_file",
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_stat_is_symlink(path: i64) -> i64 {
    tektite_runtime_core::coreutils_core::fs_stat_field(
        &get_str_cloned(path).unwrap_or_default(),
        "is_symlink",
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_stat_uid(path: i64) -> i64 {
    tektite_runtime_core::coreutils_core::fs_stat_field(
        &get_str_cloned(path).unwrap_or_default(),
        "uid",
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_stat_gid(path: i64) -> i64 {
    tektite_runtime_core::coreutils_core::fs_stat_field(
        &get_str_cloned(path).unwrap_or_default(),
        "gid",
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_stat_nlink(path: i64) -> i64 {
    tektite_runtime_core::coreutils_core::fs_stat_field(
        &get_str_cloned(path).unwrap_or_default(),
        "nlink",
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_mode_str(mode: i64) -> i64 {
    insert_str(tektite_runtime_core::coreutils_core::fs_mode_str(mode))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_mtime_str(epoch: i64) -> i64 {
    insert_str(tektite_runtime_core::coreutils_core::fs_mtime_str(epoch))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_copy(src: i64, dst: i64) -> i64 {
    tektite_runtime_core::coreutils_core::fs_copy(
        &get_str_cloned(src).unwrap_or_default(),
        &get_str_cloned(dst).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_rename(src: i64, dst: i64) -> i64 {
    tektite_runtime_core::coreutils_core::fs_rename(
        &get_str_cloned(src).unwrap_or_default(),
        &get_str_cloned(dst).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_remove_dir_all(path: i64) -> i64 {
    tektite_runtime_core::coreutils_core::fs_remove_dir_all(
        &get_str_cloned(path).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_chmod(path: i64, mode: i64) -> i64 {
    tektite_runtime_core::coreutils_core::fs_chmod(&get_str_cloned(path).unwrap_or_default(), mode)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_symlink(target: i64, link: i64) -> i64 {
    tektite_runtime_core::coreutils_core::fs_symlink(
        &get_str_cloned(target).unwrap_or_default(),
        &get_str_cloned(link).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_readlink(path: i64) -> i64 {
    insert_str(tektite_runtime_core::coreutils_core::fs_readlink(
        &get_str_cloned(path).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_realpath(path: i64) -> i64 {
    insert_str(tektite_runtime_core::coreutils_core::fs_realpath(
        &get_str_cloned(path).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_username(uid: i64) -> i64 {
    insert_str(tektite_runtime_core::coreutils_core::sys_username(uid))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_groupname(gid: i64) -> i64 {
    insert_str(tektite_runtime_core::coreutils_core::sys_groupname(gid))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_env_list() -> i64 {
    tektite_runtime_core::coreutils_core::env_list()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_to_lower(s: i64) -> i64 {
    let out = with_str(s, str::to_ascii_lowercase).unwrap_or_default();
    insert_str(out)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_to_upper(s: i64) -> i64 {
    let out = with_str(s, str::to_ascii_uppercase).unwrap_or_default();
    insert_str(out)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_index_of(hay: i64, pat: i64) -> i64 {
    with_str2(hay, pat, |h, p| h.find(p).map_or(-1, |i| i as i64)).unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_byte_at(s: i64, idx: i64) -> i64 {
    if idx < 0 {
        return -1;
    }
    with_str(s, |st| {
        st.as_bytes()
            .get(idx as usize)
            .copied()
            .map_or(-1, i64::from)
    })
    .unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_pad_left(s: i64, width: i64) -> i64 {
    let w = width.max(0) as usize;
    let out = with_str(s, |st| {
        tektite_runtime_core::coreutils_core::str_pad_left(st, w)
    })
    .unwrap_or_else(|| tektite_runtime_core::coreutils_core::str_pad_left("", w));
    insert_str(out)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_pad_right(s: i64, width: i64) -> i64 {
    let w = width.max(0) as usize;
    let out = with_str(s, |st| {
        tektite_runtime_core::coreutils_core::str_pad_right(st, w)
    })
    .unwrap_or_else(|| tektite_runtime_core::coreutils_core::str_pad_right("", w));
    insert_str(out)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_path_basename(p: i64) -> i64 {
    insert_str(tektite_runtime_core::coreutils_core::path_basename(
        &get_str_cloned(p).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_path_dirname(p: i64) -> i64 {
    insert_str(tektite_runtime_core::coreutils_core::path_dirname(
        &get_str_cloned(p).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_path_ext(p: i64) -> i64 {
    insert_str(tektite_runtime_core::coreutils_core::path_ext(
        &get_str_cloned(p).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_path_join(a: i64, b: i64) -> i64 {
    insert_str(tektite_runtime_core::coreutils_core::path_join(
        &get_str_cloned(a).unwrap_or_default(),
        &get_str_cloned(b).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_glob_match(pat: i64, text: i64) -> i64 {
    i64::from(tektite_runtime_core::coreutils_core::glob_match(
        &get_str_cloned(pat).unwrap_or_default(),
        &get_str_cloned(text).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sha256_str(s: i64) -> i64 {
    insert_str(tektite_runtime_core::coreutils_core::sha256_bytes_hex(
        get_str_cloned(s).unwrap_or_default().as_bytes(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sha256_file(path: i64) -> i64 {
    insert_str(
        tektite_runtime_core::coreutils_core::sha256_file_hex(
            &get_str_cloned(path).unwrap_or_default(),
        )
        .unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sha256_files(paths: i64) -> i64 {
    tektite_runtime_core::coreutils_core::sha256_files(paths)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sbuf_begin() -> i64 {
    tektite_runtime_core::coreutils_core::sbuf_begin()
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sbuf_push_str(s: i64) -> i64 {
    with_str(s, tektite_runtime_core::coreutils_core::sbuf_push_str_slice)
        .unwrap_or_else(|| tektite_runtime_core::coreutils_core::sbuf_push_str_slice(""))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sbuf_push_i64(n: i64) -> i64 {
    tektite_runtime_core::coreutils_core::sbuf_push_i64(n)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sbuf_push_bool(b: i64) -> i64 {
    tektite_runtime_core::coreutils_core::sbuf_push_bool(b)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sbuf_finish() -> i64 {
    insert_str(tektite_runtime_core::coreutils_core::sbuf_finish_string())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sbuf_write_stdout() -> i64 {
    tektite_runtime_core::coreutils_core::sbuf_write_stdout()
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sbuf_push_html_escape(s: i64) -> i64 {
    with_str(
        s,
        tektite_runtime_core::coreutils_core::sbuf_push_html_escape_slice,
    )
    .unwrap_or_else(|| tektite_runtime_core::coreutils_core::sbuf_push_html_escape_slice(""))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sbuf_push_svec(vec_id: i64, idx: i64) -> i64 {
    if is_handle_svec(vec_id) {
        if idx < 0 {
            return 0;
        }
        let h = svec_handle_table()
            .lock()
            .ok()
            .and_then(|t| t.get(&vec_id).and_then(|v| v.get(idx as usize).copied()));
        if let Some(sh) = h {
            return with_str(
                sh,
                tektite_runtime_core::coreutils_core::sbuf_push_str_slice,
            )
            .unwrap_or(0);
        }
        return 0;
    }
    tektite_runtime_core::coreutils_core::sbuf_push_svec(vec_id, idx)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sbuf_push_svec_html(vec_id: i64, idx: i64) -> i64 {
    if is_handle_svec(vec_id) {
        if idx < 0 {
            return 0;
        }
        let h = svec_handle_table()
            .lock()
            .ok()
            .and_then(|t| t.get(&vec_id).and_then(|v| v.get(idx as usize).copied()));
        if let Some(sh) = h {
            return with_str(
                sh,
                tektite_runtime_core::coreutils_core::sbuf_push_html_escape_slice,
            )
            .unwrap_or(0);
        }
        return 0;
    }
    tektite_runtime_core::coreutils_core::sbuf_push_svec_html(vec_id, idx)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_sponge(path: i64, append: i64) -> i64 {
    tektite_runtime_core::moreutils_core::io_sponge(
        &get_str_cloned(path).unwrap_or_default(),
        append != 0,
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_ts(mode: i64, fmt: i64) -> i64 {
    tektite_runtime_core::moreutils_core::io_ts(mode, &get_str_cloned(fmt).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_combine(f1: i64, op: i64, f2: i64) -> i64 {
    tektite_runtime_core::moreutils_core::io_combine(
        &get_str_cloned(f1).unwrap_or_default(),
        &get_str_cloned(op).unwrap_or_default(),
        &get_str_cloned(f2).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_isutf8(path: i64) -> i64 {
    tektite_runtime_core::moreutils_core::io_isutf8(&get_str_cloned(path).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_chronic(cmd_svec: i64, check_stderr: i64, verbose: i64) -> i64 {
    tektite_runtime_core::moreutils_core::proc_chronic(cmd_svec, check_stderr != 0, verbose != 0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_ifne(cmd_svec: i64, invert: i64) -> i64 {
    tektite_runtime_core::moreutils_core::proc_ifne(cmd_svec, invert != 0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_pee(cmds_svec: i64) -> i64 {
    tektite_runtime_core::moreutils_core::proc_pee(cmds_svec)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_mispipe(cmd1: i64, cmd2: i64) -> i64 {
    tektite_runtime_core::moreutils_core::proc_mispipe(
        &get_str_cloned(cmd1).unwrap_or_default(),
        &get_str_cloned(cmd2).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_errno_lookup(query: i64, mode: i64) -> i64 {
    insert_str(tektite_runtime_core::moreutils_core::sys_errno_lookup(
        &get_str_cloned(query).unwrap_or_default(),
        mode,
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_parallel(cmd_svec: i64, args_svec: i64, max_jobs: i64) -> i64 {
    tektite_runtime_core::moreutils_core::proc_parallel(cmd_svec, args_svec, max_jobs)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_which(args: i64) -> i64 {
    tektite_runtime_core::swiss_core::swiss_which(args)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_kill(args: i64) -> i64 {
    tektite_runtime_core::swiss_core::swiss_kill(args)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_xxd(args: i64) -> i64 {
    tektite_runtime_core::swiss_core::swiss_xxd(args)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_file(args: i64) -> i64 {
    tektite_runtime_core::swiss_core::swiss_file(args)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_ps(args: i64) -> i64 {
    tektite_runtime_core::swiss_core::swiss_ps(args)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_base_codec(kind: i64, args: i64) -> i64 {
    tektite_runtime_core::swiss_core::swiss_base_codec(kind, args)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_dig(args: i64) -> i64 {
    tektite_runtime_core::swiss_core::swiss_dig(args)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_tr(args: i64) -> i64 {
    tektite_runtime_core::swiss_core::swiss_tr(args)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_tac(args: i64) -> i64 {
    tektite_runtime_core::swiss_core::swiss_tac(args)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_xargs(args: i64) -> i64 {
    tektite_runtime_core::swiss_core::swiss_xargs(args)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_du(args: i64) -> i64 {
    tektite_runtime_core::swiss_core::swiss_du(args)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_sleep(args: i64) -> i64 {
    tektite_runtime_core::swiss_core::swiss_sleep(args)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_touch(args: i64) -> i64 {
    tektite_runtime_core::swiss_core::swiss_touch(args)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_ln(args: i64) -> i64 {
    tektite_runtime_core::swiss_core::swiss_ln(args)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_realpath(args: i64) -> i64 {
    tektite_runtime_core::swiss_core::swiss_realpath(args)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_dispatch(name: i64, args: i64) -> i64 {
    tektite_runtime_core::toolbox_core::swiss_dispatch(
        &get_str_cloned(name).unwrap_or_default(),
        args,
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_applet_help(name: i64) -> i64 {
    insert_str(tektite_runtime_core::toolbox_help::applet_help(
        &get_str_cloned(name).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_install_symlinks(dir: i64, applets_csv: i64) -> i64 {
    tektite_runtime_core::toolbox_help::install_symlinks(
        &get_str_cloned(dir).unwrap_or_default(),
        &get_str_cloned(applets_csv).unwrap_or_default(),
    )
}

// App-Platform, Pure-Wire DB, & TUI exports for JIT / full runtime
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_router_new() -> i64 {
    tektite_runtime_core::app_platform_core::web_router_new()
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_route(r: i64, method: i64, pattern: i64, tag: i64) -> i64 {
    tektite_runtime_core::app_platform_core::web_route(
        r,
        &get_str_cloned(method).unwrap_or_default(),
        &get_str_cloned(pattern).unwrap_or_default(),
        &get_str_cloned(tag).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_match(r: i64, method: i64, path: i64) -> i64 {
    insert_str(tektite_runtime_core::app_platform_core::web_match(
        r,
        &get_str_cloned(method).unwrap_or_default(),
        &get_str_cloned(path).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_param(key: i64) -> i64 {
    insert_str(tektite_runtime_core::app_platform_core::web_param(
        &get_str_cloned(key).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_route_id(r: i64, method: i64, pattern: i64, id: i64) -> i64 {
    with_str2(method, pattern, |m, p| {
        tektite_runtime_core::app_platform_core::web_route_id(r, m, p, id)
    })
    .unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_match_id(r: i64, method: i64, path: i64) -> i64 {
    with_str2(method, path, |m, p| {
        tektite_runtime_core::app_platform_core::web_match_id(r, m, p)
    })
    .unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_params_json() -> i64 {
    insert_str(tektite_runtime_core::app_platform_core::web_params_json())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_router_add_id(
    r: i64,
    method_id: i64,
    pattern: i64,
    route_id: i64,
) -> i64 {
    with_str(pattern, |p| {
        tektite_runtime_core::app_platform_core::web_router_add_id(r, method_id, p, route_id)
    })
    .unwrap_or(0)
}

/// Zero-allocation raw-pointer router matcher used by C11 `--release` `web_router_match_buf`.
///
/// # Safety
/// `path_ptr` must be readable for `path_len` bytes when `path_len > 0`;
/// `out_spans_ptr` must be writable for `max_spans` `i64` elements when non-null;
/// `out_written` must be writable when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_web_router_match_raw(
    r: i64,
    method_id: i64,
    path_ptr: *const u8,
    path_len: i64,
    out_spans_ptr: *mut i64,
    max_spans: i64,
    out_written: *mut i64,
) -> i64 {
    let path = if !path_ptr.is_null() && path_len > 0 {
        unsafe { std::slice::from_raw_parts(path_ptr, path_len as usize) }
    } else {
        b""
    };
    let mut stack_spans = [0i64; 32];
    let target: &mut [i64] = if !out_spans_ptr.is_null() && max_spans > 0 {
        unsafe { std::slice::from_raw_parts_mut(out_spans_ptr, (max_spans as usize).min(64)) }
    } else {
        &mut stack_spans[..]
    };
    let (route_id, written) =
        tektite_runtime_core::app_platform_core::web_router_match_spans(r, method_id, path, target);
    if !out_written.is_null() {
        unsafe {
            *out_written = written as i64;
        }
    }
    route_id
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_router_match_buf(
    r: i64,
    method_id: i64,
    path_buf: i64,
    off: i64,
    len: i64,
    out_spans_arr: i64,
) -> i64 {
    if off < 0 || len < 0 {
        return -1;
    }
    let path_copy = buf_table()
        .lock()
        .ok()
        .and_then(|t| {
            let v = t.get(&path_buf)?;
            let st = (off as usize).min(v.len());
            let end = st.saturating_add(len as usize).min(v.len());
            Some(v[st..end].to_vec())
        })
        .unwrap_or_default();
    let mut spans = [0i64; 32];
    let (route_id, written) = tektite_runtime_core::app_platform_core::web_router_match_spans(
        r, method_id, &path_copy, &mut spans,
    );
    if out_spans_arr != 0
        && let Ok(mut tbl) = arr_table().lock()
        && let Some(a) = tbl.get_mut(&out_spans_arr)
    {
        a.clear();
        if route_id >= 0 && written > 0 {
            a.extend_from_slice(&spans[..written]);
        }
    }
    route_id
}

/// Capability-gated (`proc_exec` or `SysRaw`) project builder invoking `tektite build`.
/// Returns process exit code (`0` on success, non-zero on build failure, `-1` if `tektite` not found).
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tektite_build_project(
    dir_str: i64,
    out_bin_str: i64,
    release: i64,
    is_static: i64,
) -> i64 {
    let Some(dir) = get_str_cloned(dir_str) else {
        return -1;
    };
    let Some(out_bin) = get_str_cloned(out_bin_str) else {
        return -1;
    };
    // Harden against CLI option injection or NUL bytes in paths.
    if dir.is_empty()
        || dir.starts_with('-')
        || dir.contains('\0')
        || out_bin.starts_with('-')
        || out_bin.contains('\0')
    {
        return -1;
    }
    let bin = std::env::var("TEKTITE_BIN")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "tektite".to_string());
    let mut cmd = std::process::Command::new(bin);
    cmd.arg("build");
    if release != 0 {
        cmd.arg("--release");
    }
    if is_static != 0 {
        cmd.arg("--static");
    }
    if !out_bin.is_empty() {
        cmd.arg("-o").arg(&out_bin);
    }
    cmd.arg(&dir);
    match cmd.status() {
        Ok(st) => i64::from(st.code().unwrap_or(1)),
        Err(_) => -1,
    }
}

// ============================================================================
// Linear-Time Native Regular Expressions (`regex_*`, Thompson NFA/DFA — zero ReDoS)
// ============================================================================
#[derive(Clone)]
#[allow(clippy::large_enum_variant)]
enum FastRegexAtom {
    Lit(Vec<u8>),
    Class {
        table: [u8; 256],
        min: usize,
        max: usize,
    },
}

enum FastRegexFirst {
    Lit(Vec<u8>),
    Class {
        table: Box<[u8; 256]>,
        min: usize,
        max: usize,
    },
}

/// General, linear-time, zero-backtracking ASCII sequence matcher for literal- or
/// character-class-anchored regexes whose variable-length character classes are strictly
/// disjoint from the next atom's leading byte set. Any non-matching feature or non-ASCII
/// byte falls back seamlessly to `regex::Regex` for 100% exact Unicode/NFA semantics.
struct FastLinearRegex {
    first: FastRegexFirst,
    rest: Vec<FastRegexAtom>,
    needs_ascii_check: bool,
}

impl FastLinearRegex {
    fn try_compile(pat: &str) -> Option<Self> {
        let bytes = pat.as_bytes();
        if bytes.is_empty() || bytes.iter().any(|&b| b >= 0x80) {
            return None;
        }
        let mut atoms: Vec<FastRegexAtom> = Vec::new();
        let mut needs_ascii_check = false;
        let mut paren_depth: usize = 0;
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            match b {
                b'|' | b'^' | b'$' => return None,
                b'(' => {
                    paren_depth += 1;
                    i += 1;
                    if i < bytes.len() && bytes[i] == b'?' {
                        if i + 1 < bytes.len() && bytes[i + 1] == b':' {
                            i += 2;
                        } else {
                            return None;
                        }
                    }
                    continue;
                }
                b')' => {
                    if paren_depth == 0 {
                        return None;
                    }
                    paren_depth -= 1;
                    i += 1;
                    if i < bytes.len() && matches!(bytes[i], b'+' | b'*' | b'?' | b'{') {
                        return None;
                    }
                    continue;
                }
                b'+' | b'*' | b'?' | b'{' | b'}' => return None,
                _ => {}
            }

            let mut is_class = false;
            let mut tbl = [0u8; 256];
            let mut lit_byte = 0u8;

            if b == b'\\' {
                if i + 1 >= bytes.len() {
                    return None;
                }
                let esc = bytes[i + 1];
                i += 2;
                match esc {
                    b'd' => {
                        is_class = true;
                        needs_ascii_check = true;
                        for c in b'0'..=b'9' {
                            tbl[c as usize] = 1;
                        }
                    }
                    b's' => {
                        is_class = true;
                        needs_ascii_check = true;
                        for &c in b" \t\n\r\x0c\x0b" {
                            tbl[c as usize] = 1;
                        }
                    }
                    b'w' => {
                        is_class = true;
                        needs_ascii_check = true;
                        for c in b'a'..=b'z' {
                            tbl[c as usize] = 1;
                        }
                        for c in b'A'..=b'Z' {
                            tbl[c as usize] = 1;
                        }
                        for c in b'0'..=b'9' {
                            tbl[c as usize] = 1;
                        }
                        tbl[b'_' as usize] = 1;
                    }
                    b't' => lit_byte = b'\t',
                    b'n' => lit_byte = b'\n',
                    b'r' => lit_byte = b'\r',
                    b'.' | b'-' | b'/' | b':' | b'_' | b'=' | b'[' | b']' | b'(' | b')' | b'+'
                    | b'*' | b'?' | b'\\' | b'^' | b'$' | b'{' | b'}' | b'|' => lit_byte = esc,
                    _ => return None,
                }
            } else if b == b'.' {
                is_class = true;
                needs_ascii_check = true;
                for c in 0u8..128u8 {
                    if c != b'\n' {
                        tbl[c as usize] = 1;
                    }
                }
                i += 1;
            } else if b == b'[' {
                is_class = true;
                i += 1;
                if i >= bytes.len() {
                    return None;
                }
                let negated = bytes[i] == b'^';
                if negated {
                    needs_ascii_check = true;
                    i += 1;
                }
                let mut any = false;
                while i < bytes.len() && (bytes[i] != b']' || !any) {
                    let c1 = if bytes[i] == b'\\' {
                        if i + 1 >= bytes.len() {
                            return None;
                        }
                        let e = bytes[i + 1];
                        i += 2;
                        match e {
                            b't' => b'\t',
                            b'n' => b'\n',
                            b'r' => b'\r',
                            b'-' | b']' | b'[' | b'\\' | b'^' | b'/' | b'.' | b'_' => e,
                            _ => return None,
                        }
                    } else {
                        let c = bytes[i];
                        i += 1;
                        c
                    };
                    if i + 1 < bytes.len() && bytes[i] == b'-' && bytes[i + 1] != b']' {
                        i += 1;
                        let c2 = if bytes[i] == b'\\' {
                            if i + 1 >= bytes.len() {
                                return None;
                            }
                            let e = bytes[i + 1];
                            i += 2;
                            e
                        } else {
                            let c = bytes[i];
                            i += 1;
                            c
                        };
                        if c1 > c2 || c2 >= 0x80 {
                            return None;
                        }
                        for c in c1..=c2 {
                            tbl[c as usize] = 1;
                        }
                    } else {
                        if c1 >= 0x80 {
                            return None;
                        }
                        tbl[c1 as usize] = 1;
                    }
                    any = true;
                }
                if i >= bytes.len() || bytes[i] != b']' {
                    return None;
                }
                i += 1;
                if negated {
                    for slot in tbl.iter_mut().take(128) {
                        *slot = u8::from(*slot == 0);
                    }
                }
            } else {
                lit_byte = b;
                i += 1;
            }

            let mut min = 1usize;
            let mut max = 1usize;
            if i < bytes.len() {
                match bytes[i] {
                    b'+' => {
                        min = 1;
                        max = usize::MAX;
                        i += 1;
                    }
                    b'*' => {
                        min = 0;
                        max = usize::MAX;
                        i += 1;
                    }
                    b'?' => {
                        min = 0;
                        max = 1;
                        i += 1;
                    }
                    b'{' => return None,
                    _ => {}
                }
                if i < bytes.len() && bytes[i] == b'?' {
                    return None;
                }
            }

            if !is_class && min == 1 && max == 1 {
                if let Some(FastRegexAtom::Lit(v)) = atoms.last_mut() {
                    v.push(lit_byte);
                } else {
                    atoms.push(FastRegexAtom::Lit(vec![lit_byte]));
                }
            } else {
                if !is_class {
                    tbl[lit_byte as usize] = 1;
                }
                atoms.push(FastRegexAtom::Class {
                    table: tbl,
                    min,
                    max,
                });
            }
        }
        if paren_depth != 0 || atoms.is_empty() {
            return None;
        }
        for idx in 0..atoms.len() {
            if let FastRegexAtom::Class {
                table, min, max, ..
            } = &atoms[idx]
                && min != max
                && idx + 1 < atoms.len()
            {
                match &atoms[idx + 1] {
                    FastRegexAtom::Lit(next_lit) => {
                        if next_lit.is_empty() || table[next_lit[0] as usize] != 0 {
                            return None;
                        }
                    }
                    FastRegexAtom::Class {
                        table: next_tbl,
                        min: next_min,
                        ..
                    } => {
                        if *next_min == 0 {
                            return None;
                        }
                        for c in 0usize..256usize {
                            if table[c] != 0 && next_tbl[c] != 0 {
                                return None;
                            }
                        }
                    }
                }
            }
        }
        let first = match atoms.remove(0) {
            FastRegexAtom::Lit(lit) => {
                if lit.is_empty() {
                    return None;
                }
                FastRegexFirst::Lit(lit)
            }
            FastRegexAtom::Class { table, min, max } => {
                if min == 0 {
                    return None;
                }
                FastRegexFirst::Class {
                    table: Box::new(table),
                    min,
                    max,
                }
            }
        };
        Some(Self {
            first,
            rest: atoms,
            needs_ascii_check,
        })
    }

    #[inline]
    fn match_rest(&self, hay: &[u8], mut cur: usize) -> Option<usize> {
        let hay_len = hay.len();
        for atom in &self.rest {
            match atom {
                FastRegexAtom::Lit(lit) => {
                    let l = lit.len();
                    if cur + l > hay_len || &hay[cur..cur + l] != lit.as_slice() {
                        return None;
                    }
                    cur += l;
                }
                FastRegexAtom::Class { table, min, max } => {
                    let mut count = 0usize;
                    while cur < hay_len && count < *max && table[hay[cur] as usize] != 0 {
                        cur += 1;
                        count += 1;
                    }
                    if count < *min {
                        return None;
                    }
                }
            }
        }
        Some(cur)
    }

    #[inline]
    fn find_at(&self, hay: &[u8], start: usize) -> Option<Option<(usize, usize)>> {
        if self.needs_ascii_check && hay[start..].iter().any(|&b| b >= 0x80) {
            return None;
        }
        let hay_len = hay.len();
        match &self.first {
            FastRegexFirst::Lit(fl) => {
                let fl0 = fl[0];
                let fl_len = fl.len();
                let mut search_pos = start;
                while search_pos + fl_len <= hay_len {
                    let Some(rel) = memchr::memchr(fl0, &hay[search_pos..=hay_len - fl_len]) else {
                        return Some(None);
                    };
                    let cand = search_pos + rel;
                    if (fl_len == 1 || hay[cand + 1..cand + fl_len] == fl[1..])
                        && let Some(end) = self.match_rest(hay, cand + fl_len)
                    {
                        return Some(Some((cand, end)));
                    }
                    search_pos = cand + 1;
                }
                Some(None)
            }
            FastRegexFirst::Class { table, min, max } => {
                let mut search_pos = start;
                while search_pos < hay_len {
                    while search_pos < hay_len && table[hay[search_pos] as usize] == 0 {
                        search_pos += 1;
                    }
                    if search_pos >= hay_len {
                        return Some(None);
                    }
                    let cand = search_pos;
                    let mut cur = cand;
                    let mut count = 0usize;
                    while cur < hay_len && count < *max && table[hay[cur] as usize] != 0 {
                        cur += 1;
                        count += 1;
                    }
                    if count >= *min
                        && let Some(end) = self.match_rest(hay, cur)
                    {
                        return Some(Some((cand, end)));
                    }
                    if self.rest.is_empty() || count < *min {
                        search_pos = cur.max(cand + 1);
                    } else {
                        search_pos = cand + 1;
                    }
                }
                Some(None)
            }
        }
    }
}

enum RegexEngine {
    Linear(regex::Regex),
    /// Syntax-validated via `fancy_regex::Expr::parse_tree` at `regex_compile` time and
    /// compiled lazily on first match so unused module-level lookaround patterns cost ~0ms at import.
    FancyLazy(OnceLock<Option<Box<fancy_regex::Regex>>>),
}

enum AnchoredEngine {
    Linear(regex::Regex),
    /// `\G(?:...)` evaluated via `find_from_pos(s, sp)` / `captures_from_pos(s, sp)` so
    /// lookbehinds (`(?<=...)` / `(?<!...)`) see the full prefix `s[..sp]`.
    FancyAtPos(Box<fancy_regex::Regex>),
}

struct CompiledRegex {
    engine: RegexEngine,
    fast: Option<FastLinearRegex>,
    pattern: String,
    anchored: OnceLock<Option<AnchoredEngine>>,
}

impl CompiledRegex {
    #[inline]
    fn fancy_engine(&self) -> Option<&fancy_regex::Regex> {
        let RegexEngine::FancyLazy(cell) = &self.engine else {
            return None;
        };
        cell.get_or_init(|| {
            fancy_regex::RegexBuilder::new(&self.pattern)
                .delegate_size_limit(4 * 1024 * 1024)
                .backtrack_limit(1_000_000)
                .build()
                .ok()
                .map(Box::new)
        })
        .as_deref()
    }

    #[inline]
    fn anchored_engine(&self) -> Option<&AnchoredEngine> {
        self.anchored
            .get_or_init(|| match &self.engine {
                RegexEngine::Linear(_) => {
                    let pat = format!("\\A(?:{})", self.pattern);
                    regex::RegexBuilder::new(&pat)
                        .size_limit(4 * 1024 * 1024)
                        .build()
                        .ok()
                        .map(AnchoredEngine::Linear)
                }
                RegexEngine::FancyLazy(_) => {
                    let pat = format!("\\G(?:{})", self.pattern);
                    fancy_regex::RegexBuilder::new(&pat)
                        .delegate_size_limit(4 * 1024 * 1024)
                        .backtrack_limit(1_000_000)
                        .build()
                        .ok()
                        .map(|r| AnchoredEngine::FancyAtPos(Box::new(r)))
                }
            })
            .as_ref()
    }
}

static REGEX_TABLE: OnceLock<RwLock<SlabTable<Arc<CompiledRegex>>>> = OnceLock::new();
static REGEX_GEN: AtomicU64 = AtomicU64::new(1);

type TlRegexCache = (u64, i64, Option<Arc<CompiledRegex>>);
thread_local! {
    static TL_REGEX_LAST: RefCell<TlRegexCache> = const { RefCell::new((0, 0, None)) };
}

fn regex_table() -> &'static RwLock<SlabTable<Arc<CompiledRegex>>> {
    REGEX_TABLE.get_or_init(|| RwLock::new(SlabTable::with_tag(0x52)))
}

#[inline]
fn with_regex<R>(re_id: i64, f: impl FnOnce(&CompiledRegex) -> R) -> Option<R> {
    let cur_gen = REGEX_GEN.load(Ordering::Acquire);
    let mut f_opt = Some(f);
    let fast = TL_REGEX_LAST.with(|cell| {
        let c = cell.borrow();
        if c.0 == cur_gen && c.1 == re_id {
            c.2.as_deref().and_then(|re| f_opt.take().map(|cb| cb(re)))
        } else {
            None
        }
    });
    if fast.is_some() {
        return fast;
    }
    let arc = regex_table()
        .read()
        .ok()
        .and_then(|tbl| tbl.get(&re_id).cloned())?;
    let res = f_opt.take()?(&arc);
    TL_REGEX_LAST.with(|cell| {
        *cell.borrow_mut() = (cur_gen, re_id, Some(arc));
    });
    Some(res)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_regex_compile(pat: i64) -> i64 {
    let compiled = with_str(pat, |p| {
        match regex::RegexBuilder::new(p)
            .size_limit(4 * 1024 * 1024)
            .build()
        {
            Ok(re) => {
                let fast = FastLinearRegex::try_compile(p);
                Some(CompiledRegex {
                    engine: RegexEngine::Linear(re),
                    fast,
                    pattern: p.to_string(),
                    anchored: OnceLock::new(),
                })
            }
            // Only fall back to `fancy-regex` on syntax errors (lookaheads/lookbehinds
            // `(?=...)`/`(?!...)`/`(?<=...)`/`(?<!...)` and backreferences `\1`).
            // Return `0` immediately on `CompiledTooBig` so callers (e.g. Python's `re`
            // fallback) handle oversized Unicode patterns instead of failing silently at match time.
            Err(regex::Error::Syntax(_)) => {
                fancy_regex::Expr::parse_tree(p).ok()?;
                Some(CompiledRegex {
                    engine: RegexEngine::FancyLazy(OnceLock::new()),
                    fast: None,
                    pattern: p.to_string(),
                    anchored: OnceLock::new(),
                })
            }
            Err(_) => None,
        }
    })
    .flatten();
    let Some(cre) = compiled else {
        return 0;
    };
    let id = regex_table()
        .write()
        .map(|mut t| t.alloc(Arc::new(cre)))
        .unwrap_or(0);
    if id != 0 {
        REGEX_GEN.fetch_add(1, Ordering::Release);
    }
    id
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_regex_is_match(re_id: i64, text: i64) -> i64 {
    with_regex(re_id, |cre| {
        with_str(text, |s| {
            if let Some(ref fast) = cre.fast
                && let Some(res) = fast.find_at(s.as_bytes(), 0)
            {
                return i64::from(res.is_some());
            }
            match &cre.engine {
                RegexEngine::Linear(re) => i64::from(re.is_match(s)),
                RegexEngine::FancyLazy(_) => i64::from(
                    cre.fancy_engine()
                        .is_some_and(|fre| fre.is_match(s).unwrap_or(false)),
                ),
            }
        })
        .unwrap_or(0)
    })
    .unwrap_or(0)
}

/// # Safety
/// If `len > 0`, `ptr` must point to `len` readable UTF-8 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_regex_is_match_raw(re_id: i64, ptr: *const u8, len: i64) -> i64 {
    if ptr.is_null() || len < 0 {
        return 0;
    }
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
    with_regex(re_id, |cre| {
        if let Some(ref fast) = cre.fast
            && let Some(res) = fast.find_at(bytes, 0)
        {
            return i64::from(res.is_some());
        }
        let Ok(s) = std::str::from_utf8(bytes) else {
            return 0;
        };
        match &cre.engine {
            RegexEngine::Linear(re) => i64::from(re.is_match(s)),
            RegexEngine::FancyLazy(_) => i64::from(
                cre.fancy_engine()
                    .is_some_and(|fre| fre.is_match(s).unwrap_or(false)),
            ),
        }
    })
    .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_regex_find(re_id: i64, text: i64) -> i64 {
    let found = with_regex(re_id, |cre| {
        with_str(text, |s| match &cre.engine {
            RegexEngine::Linear(re) => re.find(s).map(|m| m.as_str().to_string()),
            RegexEngine::FancyLazy(_) => cre
                .fancy_engine()
                .and_then(|fre| fre.find(s).ok().flatten())
                .map(|m| m.as_str().to_string()),
        })
        .flatten()
    })
    .flatten();
    match found {
        Some(m) => insert_str(m),
        None => insert_str_slice(""),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_regex_find_bounds(re_id: i64, text: i64, start: i64) -> i64 {
    with_regex(re_id, |cre| {
        with_str(text, |s| {
            let mut off = (start.max(0) as usize).min(s.len());
            while off < s.len() && !s.is_char_boundary(off) {
                off += 1;
            }
            if let Some(ref fast) = cre.fast
                && let Some(res) = fast.find_at(s.as_bytes(), off)
            {
                return res.map_or(-1, |(a, b)| ((a as i64) << 32) | ((b as i64) & 0xFFFF_FFFF));
            }
            match &cre.engine {
                RegexEngine::Linear(re) => re.find_at(s, off).map_or(-1, |m| {
                    ((m.start() as i64) << 32) | ((m.end() as i64) & 0xFFFF_FFFF)
                }),
                RegexEngine::FancyLazy(_) => cre
                    .fancy_engine()
                    .and_then(|fre| fre.find_from_pos(s, off).ok().flatten())
                    .map_or(-1, |m| {
                        ((m.start() as i64) << 32) | ((m.end() as i64) & 0xFFFF_FFFF)
                    }),
            }
        })
        .unwrap_or(-1)
    })
    .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_regex_find_bounds_buf(
    re_id: i64,
    buf_h: i64,
    off: i64,
    len: i64,
    start: i64,
) -> i64 {
    if off < 0 || len < 0 {
        return -1;
    }
    let Ok(tbl) = buf_table().lock() else {
        return -1;
    };
    let Some(v) = tbl.get(&buf_h) else {
        return -1;
    };
    let st = (off as usize).min(v.len());
    let end = st.saturating_add(len as usize).min(v.len());
    let bytes = &v[st..end];
    unsafe { tk_rt_regex_find_bounds_raw(re_id, bytes.as_ptr(), bytes.len() as i64, start) }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_regex_is_match_buf(re_id: i64, buf_h: i64, off: i64, len: i64) -> i64 {
    if off < 0 || len < 0 {
        return 0;
    }
    let Ok(tbl) = buf_table().lock() else {
        return 0;
    };
    let Some(v) = tbl.get(&buf_h) else {
        return 0;
    };
    let st = (off as usize).min(v.len());
    let end = st.saturating_add(len as usize).min(v.len());
    let bytes = &v[st..end];
    unsafe { tk_rt_regex_is_match_raw(re_id, bytes.as_ptr(), bytes.len() as i64) }
}

/// # Safety
/// If `len > 0`, `ptr` must point to `len` readable UTF-8 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_regex_find_bounds_raw(
    re_id: i64,
    ptr: *const u8,
    len: i64,
    start: i64,
) -> i64 {
    if ptr.is_null() || len < 0 {
        return -1;
    }
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
    with_regex(re_id, |cre| {
        let off = (start.max(0) as usize).min(bytes.len());
        if let Some(ref fast) = cre.fast
            && let Some(res) = fast.find_at(bytes, off)
        {
            return res.map_or(-1, |(a, b)| ((a as i64) << 32) | ((b as i64) & 0xFFFF_FFFF));
        }
        let Ok(s) = std::str::from_utf8(bytes) else {
            return -1;
        };
        let mut off2 = off;
        while off2 < s.len() && !s.is_char_boundary(off2) {
            off2 += 1;
        }
        match &cre.engine {
            RegexEngine::Linear(re) => re.find_at(s, off2).map_or(-1, |m| {
                ((m.start() as i64) << 32) | ((m.end() as i64) & 0xFFFF_FFFF)
            }),
            RegexEngine::FancyLazy(_) => cre
                .fancy_engine()
                .and_then(|fre| fre.find_from_pos(s, off2).ok().flatten())
                .map_or(-1, |m| {
                    ((m.start() as i64) << 32) | ((m.end() as i64) & 0xFFFF_FFFF)
                }),
        }
    })
    .unwrap_or(-1)
}

/// Batch find-all match bounds (`[start0, end0, start1, end1, ...]`) in a single FFI crossing.
///
/// # Safety
/// If `len > 0`, `ptr` must point to `len` readable bytes.
/// If `out_cap > 0`, `out_pairs` must point to `out_cap` writable `i64` elements.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_regex_find_all_bounds_raw(
    re_id: i64,
    ptr: *const u8,
    len: i64,
    out_pairs: *mut i64,
    out_cap: i64,
) -> i64 {
    if ptr.is_null() || len < 0 || out_pairs.is_null() || out_cap < 2 {
        return 0;
    }
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
    let out = unsafe { std::slice::from_raw_parts_mut(out_pairs, out_cap as usize) };
    let max_matches = (out_cap as usize) / 2;
    with_regex(re_id, |cre| {
        let mut count = 0usize;
        if let Some(ref fast) = cre.fast {
            let mut pos = 0usize;
            let mut fast_ok = true;
            while count < max_matches && pos <= bytes.len() {
                match fast.find_at(bytes, pos) {
                    Some(Some((a, b))) => {
                        out[count * 2] = a as i64;
                        out[count * 2 + 1] = b as i64;
                        count += 1;
                        pos = if b > pos { b } else { pos + 1 };
                    }
                    Some(None) => break,
                    None => {
                        fast_ok = false;
                        break;
                    }
                }
            }
            if fast_ok {
                return count as i64;
            }
            count = 0;
        }
        let Ok(s) = std::str::from_utf8(bytes) else {
            return 0;
        };
        match &cre.engine {
            RegexEngine::Linear(re) => {
                for m in re.find_iter(s) {
                    if count >= max_matches {
                        break;
                    }
                    out[count * 2] = m.start() as i64;
                    out[count * 2 + 1] = m.end() as i64;
                    count += 1;
                }
            }
            RegexEngine::FancyLazy(_) => {
                if let Some(fre) = cre.fancy_engine() {
                    for m in fre.find_iter(s).flatten() {
                        if count >= max_matches {
                            break;
                        }
                        out[count * 2] = m.start() as i64;
                        out[count * 2 + 1] = m.end() as i64;
                        count += 1;
                    }
                }
            }
        }
        count as i64
    })
    .unwrap_or(0)
}

/// # Safety
/// `src_ptr`, `repl_ptr`, and `dst_ptr` must be valid for `src_len`, `repl_len`, and `dst_cap` bytes when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_regex_replace_all_raw(
    re_id: i64,
    src_ptr: *const u8,
    src_len: i64,
    repl_ptr: *const u8,
    repl_len: i64,
    dst_ptr: *mut u8,
    dst_cap: i64,
) -> i64 {
    if src_len < 0 || repl_len < 0 || dst_cap < 0 {
        return -1;
    }
    let src_bytes: &[u8] = if src_len == 0 || src_ptr.is_null() {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(src_ptr, src_len as usize) }
    };
    let repl_bytes: &[u8] = if repl_len == 0 || repl_ptr.is_null() {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(repl_ptr, repl_len as usize) }
    };
    let Ok(s) = std::str::from_utf8(src_bytes) else {
        return -1;
    };
    let Ok(r) = std::str::from_utf8(repl_bytes) else {
        return -1;
    };
    with_regex(re_id, |cre| {
        // Fast literal-replacement path when `FastLinearRegex` applies and replacement has no `$` backrefs.
        if let Some(ref fast) = cre.fast
            && !repl_bytes.contains(&b'$')
        {
            let mut out: Vec<u8> = Vec::with_capacity(src_bytes.len());
            let mut last = 0usize;
            let mut pos = 0usize;
            let mut fast_ok = true;
            while pos <= src_bytes.len() {
                match fast.find_at(src_bytes, pos) {
                    Some(Some((a, b))) => {
                        out.extend_from_slice(&src_bytes[last..a]);
                        out.extend_from_slice(repl_bytes);
                        last = b;
                        pos = if b > pos { b } else { pos + 1 };
                    }
                    Some(None) => break,
                    None => {
                        fast_ok = false;
                        break;
                    }
                }
            }
            if fast_ok {
                out.extend_from_slice(&src_bytes[last..]);
                let n = out.len();
                if n <= dst_cap as usize && !dst_ptr.is_null() && n > 0 {
                    unsafe {
                        std::ptr::copy_nonoverlapping(out.as_ptr(), dst_ptr, n);
                    }
                }
                return n as i64;
            }
        }
        let replaced = match &cre.engine {
            RegexEngine::Linear(re) => re.replace_all(s, r),
            RegexEngine::FancyLazy(_) => match cre.fancy_engine() {
                Some(fre) => fre.replace_all(s, r),
                None => std::borrow::Cow::Borrowed(s),
            },
        };
        let rb = replaced.as_bytes();
        let n = rb.len();
        if n <= dst_cap as usize && !dst_ptr.is_null() && n > 0 {
            unsafe {
                std::ptr::copy_nonoverlapping(rb.as_ptr(), dst_ptr, n);
            }
        }
        n as i64
    })
    .unwrap_or(-1)
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn tk_rt_regex_replace_all_buf(
    re_id: i64,
    src_h: i64,
    off: i64,
    len: i64,
    repl_h: i64,
    roff: i64,
    rlen: i64,
    dst_h: i64,
) -> i64 {
    if off < 0 || len < 0 || roff < 0 || rlen < 0 {
        return -1;
    }
    let slices = buf_table().lock().ok().and_then(|t| {
        let sb = t.get(&src_h)?;
        let st = (off as usize).min(sb.len());
        let se = st.saturating_add(len as usize).min(sb.len());
        let rb = t.get(&repl_h)?;
        let rst = (roff as usize).min(rb.len());
        let rse = rst.saturating_add(rlen as usize).min(rb.len());
        Some((sb[st..se].to_vec(), rb[rst..rse].to_vec()))
    });
    let Some((src_bytes, repl_bytes)) = slices else {
        return -1;
    };
    let Ok(s) = std::str::from_utf8(&src_bytes) else {
        return -1;
    };
    let Ok(r) = std::str::from_utf8(&repl_bytes) else {
        return -1;
    };
    let out = with_regex(re_id, |cre| match &cre.engine {
        RegexEngine::Linear(re) => re.replace_all(s, r).into_owned(),
        RegexEngine::FancyLazy(_) => match cre.fancy_engine() {
            Some(fre) => fre.replace_all(s, r).into_owned(),
            None => s.to_string(),
        },
    });
    let Some(out) = out else {
        return -1;
    };
    let n = out.len() as i64;
    if let Ok(mut t) = buf_table().lock()
        && let Some(d) = t.get_mut(&dst_h)
    {
        d.extend_from_slice(out.as_bytes());
        return n;
    }
    -1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_regex_find_all_bounds_buf(
    re_id: i64,
    buf_h: i64,
    off: i64,
    len: i64,
    out_arr_h: i64,
) -> i64 {
    if off < 0 || len < 0 {
        return 0;
    }
    let bytes = buf_table().lock().ok().and_then(|t| {
        let v = t.get(&buf_h)?;
        let st = (off as usize).min(v.len());
        let end = st.saturating_add(len as usize).min(v.len());
        Some(v[st..end].to_vec())
    });
    let Some(bytes) = bytes else {
        return 0;
    };
    let mut pairs: Vec<i64> = Vec::new();
    let n = with_regex(re_id, |cre| {
        if let Some(ref fast) = cre.fast {
            let mut pos = 0usize;
            let mut fast_ok = true;
            while pos <= bytes.len() {
                match fast.find_at(&bytes, pos) {
                    Some(Some((a, b))) => {
                        pairs.push(a as i64);
                        pairs.push(b as i64);
                        pos = if b > pos { b } else { pos + 1 };
                    }
                    Some(None) => break,
                    None => {
                        fast_ok = false;
                        break;
                    }
                }
            }
            if fast_ok {
                return (pairs.len() / 2) as i64;
            }
            pairs.clear();
        }
        let Ok(s) = std::str::from_utf8(&bytes) else {
            return 0;
        };
        match &cre.engine {
            RegexEngine::Linear(re) => {
                for m in re.find_iter(s) {
                    pairs.push(m.start() as i64);
                    pairs.push(m.end() as i64);
                }
            }
            RegexEngine::FancyLazy(_) => {
                if let Some(fre) = cre.fancy_engine() {
                    for m in fre.find_iter(s).flatten() {
                        pairs.push(m.start() as i64);
                        pairs.push(m.end() as i64);
                    }
                }
            }
        }
        (pairs.len() / 2) as i64
    })
    .unwrap_or(0);
    if let Ok(mut at) = arr_table().lock()
        && let Some(arr) = at.get_mut(&out_arr_h)
    {
        arr.clear();
        arr.extend_from_slice(&pairs);
    }
    n
}

/// Anchored (`\A`-equivalent) regex match at `start_pos` over raw UTF-8 bytes.
/// Returns `((start << 32) | end)` relative to `ptr` on match, or `-1` on no match.
///
/// # Safety
/// If `len > 0`, `ptr` must point to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_regex_find_bounds_anchored_raw(
    re_id: i64,
    ptr: *const u8,
    len: i64,
    start_pos: i64,
) -> i64 {
    if len < 0 || start_pos < 0 || start_pos > len {
        return -1;
    }
    let bytes: &[u8] = if len == 0 || ptr.is_null() {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(ptr, len as usize) }
    };
    let Ok(s) = std::str::from_utf8(bytes) else {
        return -1;
    };
    let sp = start_pos as usize;
    if !s.is_char_boundary(sp) {
        return -1;
    }
    with_regex(re_id, |cre| match cre.anchored_engine()? {
        AnchoredEngine::Linear(are) => {
            let m = are.find(&s[sp..])?;
            let ms = (sp + m.start()) as i64;
            let me = (sp + m.end()) as i64;
            Some((ms << 32) | (me & 0xFFFF_FFFF))
        }
        AnchoredEngine::FancyAtPos(fre) => {
            let m = fre.find_from_pos(s, sp).ok().flatten()?;
            if m.start() != sp {
                return None;
            }
            let ms = m.start() as i64;
            let me = m.end() as i64;
            Some((ms << 32) | (me & 0xFFFF_FFFF))
        }
    })
    .flatten()
    .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_regex_find_bounds_anchored_buf(
    re_id: i64,
    buf_h: i64,
    off: i64,
    len: i64,
    start_pos: i64,
) -> i64 {
    if off < 0 || len < 0 || start_pos < 0 {
        return -1;
    }
    let bytes = buf_table().lock().ok().and_then(|t| {
        let v = t.get(&buf_h)?;
        let st = (off as usize).min(v.len());
        let end = st.saturating_add(len as usize).min(v.len());
        Some(v[st..end].to_vec())
    });
    let Some(bytes) = bytes else {
        return -1;
    };
    unsafe {
        tk_rt_regex_find_bounds_anchored_raw(re_id, bytes.as_ptr(), bytes.len() as i64, start_pos)
    }
}

/// Zero-JSON regex capture group span extraction over raw UTF-8 bytes.
/// Writes `(start, end)` pairs relative to `ptr` (or `(-1, -1)` for unmatched optional groups)
/// for groups `0..N` into `out_pairs[0..2*N]` when `2*N <= out_cap`.
/// Returns `N` (number of capture groups, `>= 1`) on match, `0` on no match, or `-1` on error.
/// If `2*N > out_cap`, returns `N` after writing as many pairs as fit (caller can grow & retry).
///
/// # Safety
/// If `len > 0`, `ptr` must point to `len` readable bytes. If `out_cap > 0`, `out_pairs` must
/// point to `out_cap` writable `i64` elements.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_regex_captures_bounds_raw(
    re_id: i64,
    ptr: *const u8,
    len: i64,
    start_pos: i64,
    anchored: i64,
    out_pairs: *mut i64,
    out_cap: i64,
) -> i64 {
    if len < 0 || start_pos < 0 || start_pos > len {
        return 0;
    }
    let bytes: &[u8] = if len == 0 || ptr.is_null() {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(ptr, len as usize) }
    };
    let Ok(s) = std::str::from_utf8(bytes) else {
        return 0;
    };
    let sp = start_pos as usize;
    if !s.is_char_boundary(sp) {
        return 0;
    }
    with_regex(re_id, |cre| {
        let cap_pairs = if out_pairs.is_null() || out_cap <= 0 {
            0usize
        } else {
            (out_cap as usize) / 2
        };
        match &cre.engine {
            RegexEngine::Linear(re) => {
                let mut locs = if anchored != 0 {
                    let Some(AnchoredEngine::Linear(are)) = cre.anchored_engine() else {
                        return None;
                    };
                    let mut l = are.capture_locations();
                    are.captures_read(&mut l, &s[sp..])?;
                    l
                } else {
                    let mut l = re.capture_locations();
                    re.captures_read_at(&mut l, s, sp)?;
                    l
                };
                let ngroups = locs.len();
                let write_n = ngroups.min(cap_pairs);
                let bias = if anchored != 0 { sp } else { 0 };
                for i in 0..write_n {
                    let (gs, ge) = match locs.get(i) {
                        Some((a, b)) => ((a + bias) as i64, (b + bias) as i64),
                        None => (-1i64, -1i64),
                    };
                    unsafe {
                        *out_pairs.add(i * 2) = gs;
                        *out_pairs.add(i * 2 + 1) = ge;
                    }
                }
                let _ = &mut locs;
                Some(ngroups as i64)
            }
            RegexEngine::FancyLazy(_) => {
                let caps = if anchored != 0 {
                    let Some(AnchoredEngine::FancyAtPos(afre)) = cre.anchored_engine() else {
                        return None;
                    };
                    let c = afre.captures_from_pos(s, sp).ok().flatten()?;
                    if c.get(0).is_none_or(|m| m.start() != sp) {
                        return None;
                    }
                    c
                } else {
                    cre.fancy_engine()?
                        .captures_from_pos(s, sp)
                        .ok()
                        .flatten()?
                };
                let ngroups = caps.len();
                let write_n = ngroups.min(cap_pairs);
                for i in 0..write_n {
                    let (gs, ge) = match caps.get(i) {
                        Some(m) => (m.start() as i64, m.end() as i64),
                        None => (-1i64, -1i64),
                    };
                    unsafe {
                        *out_pairs.add(i * 2) = gs;
                        *out_pairs.add(i * 2 + 1) = ge;
                    }
                }
                Some(ngroups as i64)
            }
        }
    })
    .flatten()
    .unwrap_or(0)
}

fn regex_captures_bounds_buf_impl(
    re_id: i64,
    buf_h: i64,
    off: i64,
    len: i64,
    start_pos: i64,
    anchored: bool,
    out_arr_h: i64,
) -> i64 {
    if let Ok(mut at) = arr_table().lock()
        && let Some(arr) = at.get_mut(&out_arr_h)
    {
        arr.clear();
    }
    if off < 0 || len < 0 || start_pos < 0 {
        return 0;
    }
    let bytes = buf_table().lock().ok().and_then(|t| {
        let v = t.get(&buf_h)?;
        let st = (off as usize).min(v.len());
        let end = st.saturating_add(len as usize).min(v.len());
        Some(v[st..end].to_vec())
    });
    let Some(bytes) = bytes else {
        return 0;
    };
    let mut stack = [0i64; 256];
    let n = unsafe {
        tk_rt_regex_captures_bounds_raw(
            re_id,
            bytes.as_ptr(),
            bytes.len() as i64,
            start_pos,
            i64::from(anchored),
            stack.as_mut_ptr(),
            stack.len() as i64,
        )
    };
    if n <= 0 {
        return 0;
    }
    let need = (n as usize) * 2;
    let pairs: Vec<i64> = if need <= stack.len() {
        stack[..need].to_vec()
    } else {
        let mut dyn_buf = vec![0i64; need];
        let _ = unsafe {
            tk_rt_regex_captures_bounds_raw(
                re_id,
                bytes.as_ptr(),
                bytes.len() as i64,
                start_pos,
                i64::from(anchored),
                dyn_buf.as_mut_ptr(),
                dyn_buf.len() as i64,
            )
        };
        dyn_buf
    };
    if let Ok(mut at) = arr_table().lock()
        && let Some(arr) = at.get_mut(&out_arr_h)
    {
        arr.clear();
        arr.extend_from_slice(&pairs);
    }
    n
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_regex_captures_bounds_buf(
    re_id: i64,
    buf_h: i64,
    off: i64,
    len: i64,
    start_pos: i64,
    out_arr_h: i64,
) -> i64 {
    regex_captures_bounds_buf_impl(re_id, buf_h, off, len, start_pos, false, out_arr_h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_regex_captures_bounds_anchored_buf(
    re_id: i64,
    buf_h: i64,
    off: i64,
    len: i64,
    start_pos: i64,
    out_arr_h: i64,
) -> i64 {
    regex_captures_bounds_buf_impl(re_id, buf_h, off, len, start_pos, true, out_arr_h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_regex_captures_json(re_id: i64, text: i64) -> i64 {
    let json = with_regex(re_id, |cre| {
        with_str(text, |s| {
            let mut out = String::from("[");
            match &cre.engine {
                RegexEngine::Linear(re) => {
                    let caps = re.captures(s)?;
                    for i in 0..caps.len() {
                        if i > 0 {
                            out.push(',');
                        }
                        if let Some(m) = caps.get(i) {
                            out.push('"');
                            tektite_runtime_core::http_data_core::json_escape_append(
                                m.as_str(),
                                &mut out,
                            );
                            out.push('"');
                        } else {
                            out.push_str("null");
                        }
                    }
                }
                RegexEngine::FancyLazy(_) => {
                    let caps = cre.fancy_engine()?.captures(s).ok().flatten()?;
                    for i in 0..caps.len() {
                        if i > 0 {
                            out.push(',');
                        }
                        if let Some(m) = caps.get(i) {
                            out.push('"');
                            tektite_runtime_core::http_data_core::json_escape_append(
                                m.as_str(),
                                &mut out,
                            );
                            out.push('"');
                        } else {
                            out.push_str("null");
                        }
                    }
                }
            }
            out.push(']');
            Some(out)
        })
        .flatten()
    })
    .flatten();
    match json {
        Some(j) => insert_str(j),
        None => insert_str_slice(""),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_regex_find_all_json(re_id: i64, text: i64) -> i64 {
    let json = with_regex(re_id, |cre| {
        with_str(text, |s| {
            let mut out = String::from("[");
            match &cre.engine {
                RegexEngine::Linear(re) => {
                    for (i, m) in re.find_iter(s).enumerate() {
                        if i > 0 {
                            out.push(',');
                        }
                        out.push('"');
                        tektite_runtime_core::http_data_core::json_escape_append(
                            m.as_str(),
                            &mut out,
                        );
                        out.push('"');
                    }
                }
                RegexEngine::FancyLazy(_) => {
                    if let Some(fre) = cre.fancy_engine() {
                        for (i, m) in fre.find_iter(s).flatten().enumerate() {
                            if i > 0 {
                                out.push(',');
                            }
                            out.push('"');
                            tektite_runtime_core::http_data_core::json_escape_append(
                                m.as_str(),
                                &mut out,
                            );
                            out.push('"');
                        }
                    }
                }
            }
            out.push(']');
            out
        })
        .unwrap_or_else(|| "[]".to_string())
    })
    .unwrap_or_else(|| "[]".to_string());
    insert_str(json)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_regex_replace(re_id: i64, text: i64, rep: i64) -> i64 {
    let res = with_regex(re_id, |cre| {
        with_str2(text, rep, |s, r| {
            let cow = match &cre.engine {
                RegexEngine::Linear(re) => re.replace(s, r),
                RegexEngine::FancyLazy(_) => match cre.fancy_engine() {
                    Some(fre) => fre.replace(s, r),
                    None => std::borrow::Cow::Borrowed(s),
                },
            };
            match cow {
                std::borrow::Cow::Borrowed(_) => None,
                std::borrow::Cow::Owned(o) => Some(o),
            }
        })
        .flatten()
    })
    .flatten();
    match res {
        Some(o) => insert_str(o),
        None => text,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_regex_replace_all(re_id: i64, text: i64, rep: i64) -> i64 {
    let res = with_regex(re_id, |cre| {
        with_str2(text, rep, |s, r| {
            let cow = match &cre.engine {
                RegexEngine::Linear(re) => re.replace_all(s, r),
                RegexEngine::FancyLazy(_) => match cre.fancy_engine() {
                    Some(fre) => fre.replace_all(s, r),
                    None => std::borrow::Cow::Borrowed(s),
                },
            };
            match cow {
                std::borrow::Cow::Borrowed(_) => None,
                std::borrow::Cow::Owned(o) => Some(o),
            }
        })
        .flatten()
    })
    .flatten();
    match res {
        Some(o) => insert_str(o),
        None => text,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_regex_free(re_id: i64) -> i64 {
    let removed = regex_table()
        .write()
        .map(|mut t| i64::from(t.remove(&re_id).is_some()))
        .unwrap_or(0);
    if removed != 0 {
        REGEX_GEN.fetch_add(1, Ordering::Release);
    }
    removed
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_query(url: i64, key: i64) -> i64 {
    insert_str(tektite_runtime_core::app_platform_core::web_query(
        &get_str_cloned(url).unwrap_or_default(),
        &get_str_cloned(key).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_header(raw: i64, key: i64) -> i64 {
    insert_str(tektite_runtime_core::app_platform_core::web_header(
        &get_str_cloned(raw).unwrap_or_default(),
        &get_str_cloned(key).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_cors_headers(origin: i64) -> i64 {
    insert_str(tektite_runtime_core::app_platform_core::web_cors_headers(
        &get_str_cloned(origin).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_proxy_forward(upstream: i64, method: i64, path: i64, body: i64) -> i64 {
    insert_str(tektite_runtime_core::app_platform_core::web_proxy_forward(
        &get_str_cloned(upstream).unwrap_or_default(),
        &get_str_cloned(method).unwrap_or_default(),
        &get_str_cloned(path).unwrap_or_default(),
        &get_str_cloned(body).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_listen(addr: i64) -> i64 {
    tektite_runtime_core::app_platform_core::web_listen(&get_str_cloned(addr).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_listen_tls(addr: i64, cert: i64, key: i64) -> i64 {
    tektite_runtime_core::app_platform_core::web_listen_tls(
        &get_str_cloned(addr).unwrap_or_default(),
        &get_str_cloned(cert).unwrap_or_default(),
        &get_str_cloned(key).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_accept(listener: i64, timeout_ms: i64) -> i64 {
    tektite_runtime_core::app_platform_core::web_accept(listener, timeout_ms)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_req_read(conn: i64) -> i64 {
    insert_str(tektite_runtime_core::app_platform_core::web_req_read(conn))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_req_field(conn: i64, which: i64, key: i64) -> i64 {
    insert_str(tektite_runtime_core::app_platform_core::web_req_field(
        conn,
        &get_str_cloned(which).unwrap_or_default(),
        &get_str_cloned(key).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_resp_send(
    conn: i64,
    status: i64,
    ct: i64,
    extra: i64,
    body: i64,
) -> i64 {
    tektite_runtime_core::app_platform_core::web_resp_send(
        conn,
        status,
        &get_str_cloned(ct).unwrap_or_default(),
        &get_str_cloned(extra).unwrap_or_default(),
        &get_str_cloned(body).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_resp_send_bytes(
    conn: i64,
    status: i64,
    ct: i64,
    extra: i64,
    body_bytes: i64,
) -> i64 {
    let b = crate::composite::get_bytes_cloned(body_bytes).unwrap_or_default();
    tektite_runtime_core::app_platform_core::web_resp_send_bytes(
        conn,
        status,
        &get_str_cloned(ct).unwrap_or_default(),
        &get_str_cloned(extra).unwrap_or_default(),
        &b,
    )
}
/// # Safety
/// When `len > 0`, `ptr` must point to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_web_resp_send_raw(
    conn: i64,
    status: i64,
    ct: i64,
    extra: i64,
    ptr: *const u8,
    len: i64,
) -> i64 {
    if len < 0 || (len > 0 && ptr.is_null()) {
        return 0;
    }
    let slice = if len == 0 {
        &[]
    } else {
        // SAFETY: Caller verified `ptr` and `len`.
        unsafe { std::slice::from_raw_parts(ptr, len as usize) }
    };
    tektite_runtime_core::app_platform_core::web_resp_send_bytes(
        conn,
        status,
        &get_str_cloned(ct).unwrap_or_default(),
        &get_str_cloned(extra).unwrap_or_default(),
        slice,
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_resp_send_buf(
    conn: i64,
    status: i64,
    ct: i64,
    extra: i64,
    buf_h: i64,
    off: i64,
    len: i64,
) -> i64 {
    if off < 0 || len < 0 {
        return 0;
    }
    let bytes = buf_table()
        .lock()
        .ok()
        .and_then(|t| {
            t.get(&buf_h).map(|v| {
                let st = (off as usize).min(v.len());
                let en = st.saturating_add(len as usize).min(v.len());
                v[st..en].to_vec()
            })
        })
        .unwrap_or_default();
    tektite_runtime_core::app_platform_core::web_resp_send_bytes(
        conn,
        status,
        &get_str_cloned(ct).unwrap_or_default(),
        &get_str_cloned(extra).unwrap_or_default(),
        &bytes,
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_req_body_bytes(conn: i64) -> i64 {
    crate::composite::insert_bytes(
        tektite_runtime_core::app_platform_core::web_req_body_bytes_vec(conn),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_set_max_body_bytes(limit: i64) -> i64 {
    tektite_runtime_core::app_platform_core::web_set_max_body_bytes(limit)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_resp_send_sbuf(conn: i64, status: i64, ct: i64, extra: i64) -> i64 {
    let c = get_str_cloned(ct).unwrap_or_default();
    let e = get_str_cloned(extra).unwrap_or_default();
    tektite_runtime_core::coreutils_core::sbuf_take_and_recycle(|b| {
        tektite_runtime_core::app_platform_core::web_resp_send(conn, status, &c, &e, b)
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_sse_begin(conn: i64) -> i64 {
    tektite_runtime_core::app_platform_core::web_sse_begin(conn)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_sse_send(conn: i64, event: i64, data: i64) -> i64 {
    tektite_runtime_core::app_platform_core::web_sse_send(
        conn,
        &get_str_cloned(event).unwrap_or_default(),
        &get_str_cloned(data).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_sse_subscribe(conn: i64, topics_csv: i64) -> i64 {
    tektite_runtime_core::app_platform_core::web_sse_subscribe(
        conn,
        &get_str_cloned(topics_csv).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_hub_publish(topic: i64, event: i64, data: i64) -> i64 {
    tektite_runtime_core::app_platform_core::web_hub_publish(
        &get_str_cloned(topic).unwrap_or_default(),
        &get_str_cloned(event).unwrap_or_default(),
        &get_str_cloned(data).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_hub_subscribers(topic: i64) -> i64 {
    tektite_runtime_core::app_platform_core::web_hub_subscribers(
        &get_str_cloned(topic).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_hub_bridge_redis(addr: i64, channel: i64) -> i64 {
    tektite_runtime_core::app_platform_core::web_hub_bridge_redis(
        &get_str_cloned(addr).unwrap_or_default(),
        &get_str_cloned(channel).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_hub_bridge_pg(
    addr: i64,
    user: i64,
    db: i64,
    password: i64,
    channel: i64,
) -> i64 {
    tektite_runtime_core::app_platform_core::web_hub_bridge_pg(
        &get_str_cloned(addr).unwrap_or_default(),
        &get_str_cloned(user).unwrap_or_default(),
        &get_str_cloned(db).unwrap_or_default(),
        &get_str_cloned(password).unwrap_or_default(),
        &get_str_cloned(channel).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_ws_accept(conn: i64) -> i64 {
    tektite_runtime_core::app_platform_core::web_ws_accept(conn)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_ws_set_timeout(conn: i64, ms: i64) -> i64 {
    tektite_runtime_core::app_platform_core::web_ws_set_timeout(conn, ms)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_ws_recv(conn: i64) -> i64 {
    insert_str(tektite_runtime_core::app_platform_core::web_ws_recv(conn))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_ws_send(conn: i64, msg: i64) -> i64 {
    tektite_runtime_core::app_platform_core::web_ws_send(
        conn,
        &get_str_cloned(msg).unwrap_or_default(),
    )
}
/// # Safety
/// `ptr` must be valid for `len` readable bytes when `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_web_ws_send_bin_raw(conn: i64, ptr: *const u8, len: i64) -> i64 {
    if len < 0 || (len > 0 && ptr.is_null()) {
        return 0;
    }
    let slice = if len == 0 {
        &[]
    } else {
        // SAFETY: Caller verified `ptr` and `len`.
        unsafe { std::slice::from_raw_parts(ptr, len as usize) }
    };
    tektite_runtime_core::app_platform_core::web_ws_send_bin(conn, slice)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_ws_send_bin(conn: i64, buf: i64, off: i64, len: i64) -> i64 {
    if off < 0 || len < 0 {
        return 0;
    }
    let Some(bytes) = buf_table().lock().ok().and_then(|t| {
        let b = t.get(&buf)?;
        let s = off as usize;
        let e = s.saturating_add(len as usize);
        if e <= b.len() {
            Some(b[s..e].to_vec())
        } else {
            None
        }
    }) else {
        return 0;
    };
    tektite_runtime_core::app_platform_core::web_ws_send_bin(conn, &bytes)
}
/// # Safety
/// `out_ptr` and `out_len` must be valid non-null writable pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_web_ws_recv_raw(
    conn: i64,
    out_ptr: *mut *const u8,
    out_len: *mut i64,
) -> i64 {
    let (op, ptr, len) = tektite_runtime_core::app_platform_core::web_ws_recv_raw_tls(conn);
    if !out_ptr.is_null() {
        // SAFETY: Caller provided valid output pointer.
        unsafe { *out_ptr = ptr };
    }
    if !out_len.is_null() {
        // SAFETY: Caller provided valid output pointer.
        unsafe { *out_len = len as i64 };
    }
    op
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_ws_recv_buf(conn: i64, out_buf: i64) -> i64 {
    let (op, payload) = tektite_runtime_core::app_platform_core::web_ws_recv_frame(conn);
    if (op == 1 || op == 2)
        && let Ok(mut t) = buf_table().lock()
        && let Some(b) = t.get_mut(&out_buf)
    {
        b.clear();
        b.extend_from_slice(&payload);
    }
    op
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_ws_accept_duplex(conn: i64) -> i64 {
    tektite_runtime_core::app_platform_core::web_ws_accept_duplex(conn)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ws_connect(url: i64, extra_headers: i64, timeout_ms: i64) -> i64 {
    let u = get_str_cloned(url).unwrap_or_default();
    let h = get_str_cloned(extra_headers).unwrap_or_default();
    tektite_runtime_core::app_platform_core::ws_connect(&u, &h, timeout_ms)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ws_send_text(ws_id: i64, msg: i64) -> i64 {
    tektite_runtime_core::app_platform_core::ws_send_text(
        ws_id,
        &get_str_cloned(msg).unwrap_or_default(),
    )
}
/// # Safety
/// `ptr` must be valid for `len` readable bytes when `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_ws_send_bin_raw(ws_id: i64, ptr: *const u8, len: i64) -> i64 {
    if len < 0 || (len > 0 && ptr.is_null()) {
        return 0;
    }
    let slice = if len == 0 {
        &[]
    } else {
        // SAFETY: Caller verified `ptr` and `len`.
        unsafe { std::slice::from_raw_parts(ptr, len as usize) }
    };
    tektite_runtime_core::app_platform_core::ws_send_bin(ws_id, slice)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ws_send_bin(ws_id: i64, buf: i64, off: i64, len: i64) -> i64 {
    if off < 0 || len < 0 {
        return 0;
    }
    let Some(bytes) = buf_table().lock().ok().and_then(|t| {
        let b = t.get(&buf)?;
        let s = off as usize;
        let e = s.saturating_add(len as usize);
        if e <= b.len() {
            Some(b[s..e].to_vec())
        } else {
            None
        }
    }) else {
        return 0;
    };
    tektite_runtime_core::app_platform_core::ws_send_bin(ws_id, &bytes)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ws_send_ping(ws_id: i64, payload: i64) -> i64 {
    tektite_runtime_core::app_platform_core::ws_send_ping(
        ws_id,
        &get_str_cloned(payload).unwrap_or_default(),
    )
}
/// # Safety
/// `out_ptr` and `out_len` must be valid non-null writable pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_ws_recv_raw(
    ws_id: i64,
    timeout_ms: i64,
    out_ptr: *mut *const u8,
    out_len: *mut i64,
) -> i64 {
    let (op, ptr, len) =
        tektite_runtime_core::app_platform_core::ws_recv_raw_tls(ws_id, timeout_ms);
    if !out_ptr.is_null() {
        // SAFETY: Caller provided valid output pointer.
        unsafe { *out_ptr = ptr };
    }
    if !out_len.is_null() {
        // SAFETY: Caller provided valid output pointer.
        unsafe { *out_len = len as i64 };
    }
    op
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ws_recv_buf(ws_id: i64, out_buf: i64, timeout_ms: i64) -> i64 {
    let (op, payload) =
        tektite_runtime_core::app_platform_core::ws_recv_frame_timeout(ws_id, timeout_ms);
    if (op == 1 || op == 2)
        && let Ok(mut t) = buf_table().lock()
        && let Some(b) = t.get_mut(&out_buf)
    {
        b.clear();
        b.extend_from_slice(&payload);
    }
    op
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ws_close(ws_id: i64) -> i64 {
    tektite_runtime_core::app_platform_core::ws_close(ws_id)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_webpush_vapid_keygen() -> i64 {
    insert_str(tektite_runtime_core::webauthn_p256::webpush_vapid_keygen())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_webpush_vapid_jwt(
    endpoint: i64,
    subject: i64,
    priv_b64: i64,
    pub_b64: i64,
    ttl_secs: i64,
) -> i64 {
    let ep = get_str_cloned(endpoint).unwrap_or_default();
    let sub = get_str_cloned(subject).unwrap_or_default();
    let pr = get_str_cloned(priv_b64).unwrap_or_default();
    let pu = get_str_cloned(pub_b64).unwrap_or_default();
    insert_str(tektite_runtime_core::webauthn_p256::webpush_vapid_jwt(
        &ep, &sub, &pr, &pu, ttl_secs,
    ))
}
/// # Safety
/// `out_ptr` and `out_len` must be valid non-null writable pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_webpush_encrypt_raw(
    p256dh: i64,
    auth: i64,
    plaintext: i64,
    out_ptr: *mut *const u8,
    out_len: *mut i64,
) -> i64 {
    thread_local! {
        static TL_WEBPUSH_RT_OUT: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
    }
    let p = get_str_cloned(p256dh).unwrap_or_default();
    let a = get_str_cloned(auth).unwrap_or_default();
    let pt = get_str_cloned(plaintext).unwrap_or_default();
    let Some(enc) = tektite_runtime_core::webauthn_p256::webpush_encrypt(&p, &a, pt.as_bytes())
    else {
        if !out_ptr.is_null() {
            unsafe { *out_ptr = std::ptr::null() };
        }
        if !out_len.is_null() {
            unsafe { *out_len = 0 };
        }
        return -1;
    };
    let n = enc.len() as i64;
    TL_WEBPUSH_RT_OUT.with(|cell| {
        let mut buf = cell.borrow_mut();
        *buf = enc;
        if !out_ptr.is_null() {
            unsafe { *out_ptr = buf.as_ptr() };
        }
        if !out_len.is_null() {
            unsafe { *out_len = n };
        }
    });
    n
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_webpush_encrypt(
    p256dh: i64,
    auth: i64,
    plaintext: i64,
    out_buf: i64,
) -> i64 {
    let p = get_str_cloned(p256dh).unwrap_or_default();
    let a = get_str_cloned(auth).unwrap_or_default();
    let pt = get_str_cloned(plaintext).unwrap_or_default();
    let Some(enc) = tektite_runtime_core::webauthn_p256::webpush_encrypt(&p, &a, pt.as_bytes())
    else {
        return -1;
    };
    let n = enc.len() as i64;
    if let Ok(mut t) = buf_table().lock()
        && let Some(b) = t.get_mut(&out_buf)
    {
        b.clear();
        b.extend_from_slice(&enc);
        return n;
    }
    -1
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_conn_close(conn: i64) -> i64 {
    tektite_runtime_core::app_platform_core::web_conn_close(conn)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_listener_close(listener: i64) -> i64 {
    tektite_runtime_core::app_platform_core::web_listener_close(listener)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_log_init(level: i64, fmt: i64) -> i64 {
    tektite_runtime_core::app_platform_core::log_init(
        &get_str_cloned(level).unwrap_or_default(),
        &get_str_cloned(fmt).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_log_emit(level: i64, msg: i64, fields: i64) -> i64 {
    tektite_runtime_core::app_platform_core::log_emit(
        &get_str_cloned(level).unwrap_or_default(),
        &get_str_cloned(msg).unwrap_or_default(),
        &get_str_cloned(fields).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cfg_load(dotenv: i64, cfg_path: i64, env_prefix: i64) -> i64 {
    tektite_runtime_core::app_platform_core::cfg_load(
        &get_str_cloned(dotenv).unwrap_or_default(),
        &get_str_cloned(cfg_path).unwrap_or_default(),
        &get_str_cloned(env_prefix).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cfg_get(h: i64, key: i64, def: i64) -> i64 {
    insert_str(tektite_runtime_core::app_platform_core::cfg_get(
        h,
        &get_str_cloned(key).unwrap_or_default(),
        &get_str_cloned(def).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cfg_get_i64(h: i64, key: i64, def: i64) -> i64 {
    tektite_runtime_core::app_platform_core::cfg_get_i64(
        h,
        &get_str_cloned(key).unwrap_or_default(),
        def,
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_rate_limiter_new(rate: i64, burst: i64) -> i64 {
    tektite_runtime_core::app_platform_core::rate_limiter_new(rate, burst)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_rate_limiter_allow(h: i64) -> i64 {
    tektite_runtime_core::app_platform_core::rate_limiter_allow(h)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_rate_limiter_allow_key(h: i64, key: i64) -> i64 {
    tektite_runtime_core::app_platform_core::rate_limiter_allow_key(
        h,
        &get_str_cloned(key).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_retry_backoff_ms(attempt: i64, base_ms: i64, max_ms: i64) -> i64 {
    tektite_runtime_core::app_platform_core::retry_backoff_ms(attempt, base_ms, max_ms)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cron_matches(expr: i64, epoch_secs: i64) -> i64 {
    tektite_runtime_core::app_platform_core::cron_matches(
        &get_str_cloned(expr).unwrap_or_default(),
        epoch_secs,
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_watch_poll(path: i64, timeout_ms: i64) -> i64 {
    tektite_runtime_core::app_platform_core::fs_watch_poll(
        &get_str_cloned(path).unwrap_or_default(),
        timeout_ms,
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_redis_connect(addr: i64) -> i64 {
    tektite_runtime_core::wire_db_core::redis_connect(&get_str_cloned(addr).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_redis_cmd(h: i64, cmd: i64) -> i64 {
    insert_str(tektite_runtime_core::wire_db_core::redis_cmd(
        h,
        &get_str_cloned(cmd).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_redis_close(h: i64) -> i64 {
    tektite_runtime_core::wire_db_core::redis_close(h)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_pg_connect(addr: i64, user: i64, db: i64, pw: i64) -> i64 {
    tektite_runtime_core::wire_db_core::pg_connect(
        &get_str_cloned(addr).unwrap_or_default(),
        &get_str_cloned(user).unwrap_or_default(),
        &get_str_cloned(db).unwrap_or_default(),
        &get_str_cloned(pw).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_pg_query(h: i64, sql: i64) -> i64 {
    insert_str(tektite_runtime_core::wire_db_core::pg_query(
        h,
        &get_str_cloned(sql).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_pg_close(h: i64) -> i64 {
    tektite_runtime_core::wire_db_core::pg_close(h)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tui_enter() -> i64 {
    tektite_runtime_core::tui_core::tui_enter()
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tui_leave() -> i64 {
    tektite_runtime_core::tui_core::tui_leave()
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tui_cols() -> i64 {
    tektite_runtime_core::tui_core::tui_cols()
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tui_rows() -> i64 {
    tektite_runtime_core::tui_core::tui_rows()
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tui_read_key(timeout_ms: i64) -> i64 {
    insert_str(tektite_runtime_core::tui_core::tui_read_key(timeout_ms))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tui_poll_event(timeout_ms: i64) -> i64 {
    insert_str(tektite_runtime_core::tui_core::tui_poll_event(timeout_ms))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tui_enable_mouse(enable: i64) -> i64 {
    tektite_runtime_core::tui_core::tui_enable_mouse(enable)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tui_set_title(title: i64) -> i64 {
    tektite_runtime_core::tui_core::tui_set_title(&get_str_cloned(title).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tui_render(frame: i64) -> i64 {
    tektite_runtime_core::tui_core::tui_render(&get_str_cloned(frame).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tui_render_diff(frame: i64) -> i64 {
    tektite_runtime_core::tui_core::tui_render_diff(&get_str_cloned(frame).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tui_box(title: i64, body: i64, width: i64) -> i64 {
    insert_str(tektite_runtime_core::tui_core::tui_box(
        &get_str_cloned(title).unwrap_or_default(),
        &get_str_cloned(body).unwrap_or_default(),
        width,
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tui_sparkline(csv: i64) -> i64 {
    insert_str(tektite_runtime_core::tui_core::tui_sparkline(
        &get_str_cloned(csv).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tui_bar(pct: i64, width: i64) -> i64 {
    insert_str(tektite_runtime_core::tui_core::tui_bar(pct, width))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tui_sys_telemetry() -> i64 {
    insert_str(tektite_runtime_core::tui_core::tui_sys_telemetry())
}

// Web AuthN/AuthZ + Form/Cookie/HTML-escape/ETag/JSON helpers
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_auth_const_eq(a: i64, b: i64) -> i64 {
    tektite_runtime_core::web_auth_core::auth_const_eq(
        &get_str_cloned(a).unwrap_or_default(),
        &get_str_cloned(b).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_auth_hash_password(pw: i64) -> i64 {
    insert_str(tektite_runtime_core::web_auth_core::auth_hash_password(
        &get_str_cloned(pw).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_auth_verify_password(pw: i64, encoded: i64) -> i64 {
    tektite_runtime_core::web_auth_core::auth_verify_password(
        &get_str_cloned(pw).unwrap_or_default(),
        &get_str_cloned(encoded).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_auth_jwt_sign(claims: i64, secret: i64, ttl_secs: i64) -> i64 {
    insert_str(tektite_runtime_core::web_auth_core::auth_jwt_sign(
        &get_str_cloned(claims).unwrap_or_default(),
        &get_str_cloned(secret).unwrap_or_default(),
        ttl_secs,
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_auth_jwt_verify(tok: i64, secret: i64) -> i64 {
    insert_str(tektite_runtime_core::web_auth_core::auth_jwt_verify(
        &get_str_cloned(tok).unwrap_or_default(),
        &get_str_cloned(secret).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_auth_sign_cookie(val: i64, secret: i64) -> i64 {
    insert_str(tektite_runtime_core::web_auth_core::auth_sign_cookie(
        &get_str_cloned(val).unwrap_or_default(),
        &get_str_cloned(secret).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_auth_verify_cookie(signed: i64, secret: i64) -> i64 {
    insert_str(tektite_runtime_core::web_auth_core::auth_verify_cookie(
        &get_str_cloned(signed).unwrap_or_default(),
        &get_str_cloned(secret).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_auth_bearer(hdrs: i64) -> i64 {
    insert_str(tektite_runtime_core::web_auth_core::auth_bearer(
        &get_str_cloned(hdrs).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_auth_basic_user(hdrs: i64) -> i64 {
    insert_str(tektite_runtime_core::web_auth_core::auth_basic_user(
        &get_str_cloned(hdrs).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_auth_basic_pass(hdrs: i64) -> i64 {
    insert_str(tektite_runtime_core::web_auth_core::auth_basic_pass(
        &get_str_cloned(hdrs).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_auth_has_role(claims: i64, role: i64) -> i64 {
    tektite_runtime_core::web_auth_core::auth_has_role(
        &get_str_cloned(claims).unwrap_or_default(),
        &get_str_cloned(role).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_auth_has_scope(claims: i64, scope: i64) -> i64 {
    tektite_runtime_core::web_auth_core::auth_has_scope(
        &get_str_cloned(claims).unwrap_or_default(),
        &get_str_cloned(scope).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_form_get(body: i64, key: i64) -> i64 {
    insert_str(tektite_runtime_core::web_auth_core::web_form_get(
        &get_str_cloned(body).unwrap_or_default(),
        &get_str_cloned(key).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_cookie_get(hdrs: i64, name: i64) -> i64 {
    insert_str(tektite_runtime_core::web_auth_core::web_cookie_get(
        &get_str_cloned(hdrs).unwrap_or_default(),
        &get_str_cloned(name).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_cookie_set(name: i64, val: i64, max_age: i64, flags: i64) -> i64 {
    insert_str(tektite_runtime_core::web_auth_core::web_cookie_set(
        &get_str_cloned(name).unwrap_or_default(),
        &get_str_cloned(val).unwrap_or_default(),
        max_age,
        &get_str_cloned(flags).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_html_escape(s: i64) -> i64 {
    insert_str(tektite_runtime_core::web_auth_core::web_html_escape(
        &get_str_cloned(s).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_etag(body: i64) -> i64 {
    insert_str(tektite_runtime_core::web_auth_core::web_etag(
        &get_str_cloned(body).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_json_get(raw: i64, key: i64) -> i64 {
    insert_str(tektite_runtime_core::web_auth_core::web_json_get(
        &get_str_cloned(raw).unwrap_or_default(),
        &get_str_cloned(key).unwrap_or_default(),
    ))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_arena_mark() -> i64 {
    TL_STR_ARENA.with(|cell| {
        let mut st = cell.borrow_mut();
        st.0 = true;
        (st.1.len() as i64) + 1
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_arena_reset(mark: i64) -> i64 {
    if mark <= 0 {
        return 0;
    }
    let idx = (mark - 1) as usize;
    let to_remove: Vec<i64> = TL_STR_ARENA.with(|cell| {
        let mut st = cell.borrow_mut();
        if idx == 0 {
            st.0 = false;
        }
        if idx >= st.1.len() {
            return Vec::new();
        }
        st.1.drain(idx..).collect()
    });
    if to_remove.is_empty() {
        return 0;
    }
    if let Ok(mut t) = str_slab().write() {
        let mut removed = 0i64;
        for id in to_remove {
            if let Some((idx, epoch)) = decode_str_handle(id)
                && let Some(slot) = t.slots.get_mut(idx)
                && slot.epoch == epoch
                && slot.val.take().is_some()
            {
                slot.epoch = (slot.epoch.wrapping_add(1)) & 0x00FF_FFFF;
                if slot.epoch == 0 {
                    slot.epoch = 1;
                }
                clear_str_view(idx);
                t.free_list.push(idx);
                removed += 1;
            }
        }
        if removed > 0 {
            STR_SLAB_FREE_GEN.fetch_add(1, Ordering::Release);
        }
        return removed;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_asset_register(
    mime_ptr: *const u8,
    mime_len: i64,
    etag_ptr: *const u8,
    etag_len: i64,
    raw_ptr: *const u8,
    raw_len: i64,
    gz_ptr: *const u8,
    gz_len: i64,
    br_ptr: *const u8,
    br_len: i64,
) -> i64 {
    let slice = |p: *const u8, n: i64| -> &[u8] {
        if p.is_null() || n <= 0 {
            &[]
        } else {
            // SAFETY: caller passes valid byte slice from compiled asset metadata.
            unsafe { std::slice::from_raw_parts(p, n as usize) }
        }
    };
    let mime = std::str::from_utf8(slice(mime_ptr, mime_len)).unwrap_or("application/octet-stream");
    let etag = std::str::from_utf8(slice(etag_ptr, etag_len)).unwrap_or("");
    let raw = slice(raw_ptr, raw_len);
    let gz = slice(gz_ptr, gz_len);
    let br = slice(br_ptr, br_len);
    tektite_runtime_core::app_platform_core::web_asset_register(mime, etag, raw, gz, br)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_resp_asset(conn_id: i64, req_headers: i64, asset_id: i64) -> i64 {
    tektite_runtime_core::app_platform_core::web_resp_asset(
        conn_id,
        &get_str_cloned(req_headers).unwrap_or_default(),
        asset_id,
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_resp_asset_extra(
    conn_id: i64,
    req_headers: i64,
    extra_headers: i64,
    asset_id: i64,
) -> i64 {
    tektite_runtime_core::app_platform_core::web_resp_asset_extra(
        conn_id,
        &get_str_cloned(req_headers).unwrap_or_default(),
        &get_str_cloned(extra_headers).unwrap_or_default(),
        asset_id,
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_asset_etag(asset_id: i64) -> i64 {
    insert_str(tektite_runtime_core::app_platform_core::web_asset_etag(
        asset_id,
    ))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_asset_mime(asset_id: i64) -> i64 {
    insert_str(tektite_runtime_core::app_platform_core::web_asset_mime(
        asset_id,
    ))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_asset_size(asset_id: i64, encoding: i64) -> i64 {
    tektite_runtime_core::app_platform_core::web_asset_size(
        asset_id,
        &get_str_cloned(encoding).unwrap_or_default(),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_log_init_color(level: i64, format: i64, color: i64) -> i64 {
    tektite_runtime_core::app_platform_core::log_init_color(
        &get_str_cloned(level).unwrap_or_default(),
        &get_str_cloned(format).unwrap_or_default(),
        &get_str_cloned(color).unwrap_or_default(),
    )
}

/// # Safety
/// `fn_ptr` must be a valid compiled Tektite `fn(worker_id: i64, ctx: i64) -> i64` pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_web_spawn_workers(num_workers: i64, ctx: i64, fn_ptr: i64) -> i64 {
    // SAFETY: Caller passes compiled Tektite worker function address.
    unsafe {
        tektite_runtime_core::app_platform_core::web_spawn_workers(
            num_workers,
            ctx,
            fn_ptr as usize,
        )
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_budget_init(max_reqs: i64) -> i64 {
    tektite_runtime_core::app_platform_core::web_budget_init(max_reqs)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_budget_take() -> i64 {
    tektite_runtime_core::app_platform_core::web_budget_take()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_served_count() -> i64 {
    tektite_runtime_core::app_platform_core::web_served_count()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_route_static(
    router_id: i64,
    method: i64,
    pattern: i64,
    status: i64,
    content_type: i64,
    extra_headers: i64,
    body: i64,
) -> i64 {
    tektite_runtime_core::app_platform_core::web_route_static(
        router_id,
        &get_str_cloned(method).unwrap_or_default(),
        &get_str_cloned(pattern).unwrap_or_default(),
        status,
        &get_str_cloned(content_type).unwrap_or_default(),
        &get_str_cloned(extra_headers).unwrap_or_default(),
        &get_str_cloned(body).unwrap_or_default(),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_route_asset_unauth(
    router_id: i64,
    method: i64,
    pattern: i64,
    tag: i64,
    cookie_name: i64,
    asset_id: i64,
) -> i64 {
    tektite_runtime_core::app_platform_core::web_route_asset_unauth(
        router_id,
        &get_str_cloned(method).unwrap_or_default(),
        &get_str_cloned(pattern).unwrap_or_default(),
        &get_str_cloned(tag).unwrap_or_default(),
        &get_str_cloned(cookie_name).unwrap_or_default(),
        asset_id,
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_accept_dispatch(
    listener_id: i64,
    router_id: i64,
    timeout_ms: i64,
) -> i64 {
    tektite_runtime_core::app_platform_core::web_accept_dispatch(listener_id, router_id, timeout_ms)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_req_tag(conn_id: i64) -> i64 {
    insert_str(tektite_runtime_core::app_platform_core::web_req_tag(
        conn_id,
    ))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_resp_asset_conn(conn_id: i64, asset_id: i64) -> i64 {
    tektite_runtime_core::app_platform_core::web_resp_asset_conn(conn_id, asset_id)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_req_header(conn_id: i64, name: i64) -> i64 {
    let mut out = String::new();
    tektite_runtime_core::app_platform_core::web_req_header_into(
        conn_id,
        &get_str_cloned(name).unwrap_or_default(),
        &mut out,
    );
    insert_str(out)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_req_cookie(conn_id: i64, name: i64) -> i64 {
    let mut out = String::new();
    tektite_runtime_core::app_platform_core::web_req_cookie_into(
        conn_id,
        &get_str_cloned(name).unwrap_or_default(),
        &mut out,
    );
    insert_str(out)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_client_ip(conn_id: i64, trusted_proxies: i64) -> i64 {
    let mut out = String::new();
    tektite_runtime_core::app_platform_core::web_client_ip_into(
        conn_id,
        &get_str_cloned(trusted_proxies).unwrap_or_default(),
        &mut out,
    );
    insert_str(out)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_resp_header(conn_id: i64, name: i64, value: i64) -> i64 {
    tektite_runtime_core::app_platform_core::web_resp_header(
        conn_id,
        &get_str_cloned(name).unwrap_or_default(),
        &get_str_cloned(value).unwrap_or_default(),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_resp_cookie(
    conn_id: i64,
    name: i64,
    value: i64,
    max_age: i64,
    flags: i64,
) -> i64 {
    tektite_runtime_core::app_platform_core::web_resp_cookie(
        conn_id,
        &get_str_cloned(name).unwrap_or_default(),
        &get_str_cloned(value).unwrap_or_default(),
        max_age,
        &get_str_cloned(flags).unwrap_or_default(),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_resp_clear_cookie(conn_id: i64, name: i64, flags: i64) -> i64 {
    tektite_runtime_core::app_platform_core::web_resp_clear_cookie(
        conn_id,
        &get_str_cloned(name).unwrap_or_default(),
        &get_str_cloned(flags).unwrap_or_default(),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_multipart_get(headers: i64, body: i64, name: i64) -> i64 {
    insert_str(tektite_runtime_core::app_platform_core::web_multipart_get(
        &get_str_cloned(headers).unwrap_or_default(),
        &get_str_cloned(body).unwrap_or_default(),
        &get_str_cloned(name).unwrap_or_default(),
    ))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_multipart_filename(headers: i64, body: i64, name: i64) -> i64 {
    insert_str(
        tektite_runtime_core::app_platform_core::web_multipart_filename(
            &get_str_cloned(headers).unwrap_or_default(),
            &get_str_cloned(body).unwrap_or_default(),
            &get_str_cloned(name).unwrap_or_default(),
        ),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_multipart_bytes(conn_id: i64, name: i64) -> i64 {
    crate::composite::insert_bytes(
        tektite_runtime_core::app_platform_core::web_multipart_bytes_vec(
            conn_id,
            &get_str_cloned(name).unwrap_or_default(),
        ),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_auth_hash_password_argon2(password: i64) -> i64 {
    insert_str(
        tektite_runtime_core::web_auth_core::auth_hash_password_argon2(
            &get_str_cloned(password).unwrap_or_default(),
        ),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_auth_ed25519_keypair() -> i64 {
    insert_str(tektite_runtime_core::web_auth_core::auth_ed25519_keypair())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_auth_jwt_sign_ed25519(claims: i64, seed_b64: i64, ttl_secs: i64) -> i64 {
    insert_str(tektite_runtime_core::web_auth_core::auth_jwt_sign_ed25519(
        &get_str_cloned(claims).unwrap_or_default(),
        &get_str_cloned(seed_b64).unwrap_or_default(),
        ttl_secs,
    ))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_auth_jwt_verify_ed25519(token: i64, pubkey_b64: i64) -> i64 {
    insert_str(
        tektite_runtime_core::web_auth_core::auth_jwt_verify_ed25519(
            &get_str_cloned(token).unwrap_or_default(),
            &get_str_cloned(pubkey_b64).unwrap_or_default(),
        ),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_auth_jwt_verify_rs256_jwk(token: i64, n_b64url: i64, e_b64url: i64) -> i64 {
    insert_str(
        tektite_runtime_core::web_auth_core::auth_jwt_verify_rs256_jwk(
            &get_str_cloned(token).unwrap_or_default(),
            &get_str_cloned(n_b64url).unwrap_or_default(),
            &get_str_cloned(e_b64url).unwrap_or_default(),
        ),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_auth_csrf_token(session_id: i64, secret: i64) -> i64 {
    insert_str(tektite_runtime_core::web_auth_core::auth_csrf_token(
        &get_str_cloned(session_id).unwrap_or_default(),
        &get_str_cloned(secret).unwrap_or_default(),
    ))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_auth_csrf_verify(token: i64, session_id: i64, secret: i64) -> i64 {
    tektite_runtime_core::web_auth_core::auth_csrf_verify(
        &get_str_cloned(token).unwrap_or_default(),
        &get_str_cloned(session_id).unwrap_or_default(),
        &get_str_cloned(secret).unwrap_or_default(),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_auth_webauthn_challenge() -> i64 {
    insert_str(tektite_runtime_core::webauthn_p256::auth_webauthn_challenge())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_auth_webauthn_verify_register(
    response_json: i64,
    expected_challenge: i64,
    expected_origin: i64,
    expected_rp_id: i64,
) -> i64 {
    insert_str(
        tektite_runtime_core::webauthn_p256::auth_webauthn_verify_register(
            &get_str_cloned(response_json).unwrap_or_default(),
            &get_str_cloned(expected_challenge).unwrap_or_default(),
            &get_str_cloned(expected_origin).unwrap_or_default(),
            &get_str_cloned(expected_rp_id).unwrap_or_default(),
        ),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_auth_webauthn_verify_assert(
    response_json: i64,
    expected_challenge: i64,
    expected_origin: i64,
    expected_rp_id: i64,
    public_key_b64url: i64,
    alg: i64,
    prev_sign_count: i64,
) -> i64 {
    tektite_runtime_core::webauthn_p256::auth_webauthn_verify_assert(
        &get_str_cloned(response_json).unwrap_or_default(),
        &get_str_cloned(expected_challenge).unwrap_or_default(),
        &get_str_cloned(expected_origin).unwrap_or_default(),
        &get_str_cloned(expected_rp_id).unwrap_or_default(),
        &get_str_cloned(public_key_b64url).unwrap_or_default(),
        alg,
        prev_sign_count,
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_redis_pool_new(addr: i64, max_conns: i64) -> i64 {
    tektite_runtime_core::wire_db_core::redis_pool_new(
        &get_str_cloned(addr).unwrap_or_default(),
        max_conns,
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_redis_pool_cmd(pool_id: i64, cmd: i64) -> i64 {
    insert_str(tektite_runtime_core::wire_db_core::redis_pool_cmd(
        pool_id,
        &get_str_cloned(cmd).unwrap_or_default(),
    ))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_pg_pool_new(
    addr: i64,
    user: i64,
    db: i64,
    password: i64,
    max_conns: i64,
) -> i64 {
    tektite_runtime_core::wire_db_core::pg_pool_new(
        &get_str_cloned(addr).unwrap_or_default(),
        &get_str_cloned(user).unwrap_or_default(),
        &get_str_cloned(db).unwrap_or_default(),
        &get_str_cloned(password).unwrap_or_default(),
        max_conns,
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_pg_pool_query(pool_id: i64, sql: i64) -> i64 {
    insert_str(tektite_runtime_core::wire_db_core::pg_pool_query(
        pool_id,
        &get_str_cloned(sql).unwrap_or_default(),
    ))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_web_proxy_forward_safe(
    upstream: i64,
    method: i64,
    path: i64,
    body: i64,
) -> i64 {
    insert_str(
        tektite_runtime_core::app_platform_core::web_proxy_forward_safe(
            &get_str_cloned(upstream).unwrap_or_default(),
            &get_str_cloned(method).unwrap_or_default(),
            &get_str_cloned(path).unwrap_or_default(),
            &get_str_cloned(body).unwrap_or_default(),
        ),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_auth_hash_password_argon2_params(
    password: i64,
    m_kib: i64,
    t_cost: i64,
) -> i64 {
    insert_str(
        tektite_runtime_core::web_auth_core::auth_hash_password_argon2_params(
            &get_str_cloned(password).unwrap_or_default(),
            m_kib,
            t_cost,
        ),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_redis_cmd_args(handle: i64, args_svec: i64) -> i64 {
    insert_str(tektite_runtime_core::wire_db_core::redis_cmd_args(
        handle, args_svec,
    ))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_redis_pool_cmd_args(pool_id: i64, args_svec: i64) -> i64 {
    insert_str(tektite_runtime_core::wire_db_core::redis_pool_cmd_args(
        pool_id, args_svec,
    ))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_pg_query_params(handle: i64, sql: i64, params_svec: i64) -> i64 {
    insert_str(tektite_runtime_core::wire_db_core::pg_query_params(
        handle,
        &get_str_cloned(sql).unwrap_or_default(),
        params_svec,
    ))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_pg_pool_query_params(pool_id: i64, sql: i64, params_svec: i64) -> i64 {
    insert_str(tektite_runtime_core::wire_db_core::pg_pool_query_params(
        pool_id,
        &get_str_cloned(sql).unwrap_or_default(),
        params_svec,
    ))
}

// ============================================================================
// Native Unboxed `Buf` / `Arr` / Bitwise JIT Parity Runtime Exports
// ============================================================================

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ushr(x: i64, n: i64) -> i64 {
    ((x as u64) >> ((n as u64) & 63)) as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_rotl32(x: i64, n: i64) -> i64 {
    i64::from((x as u32).rotate_left((n as u32) & 31))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_rotr32(x: i64, n: i64) -> i64 {
    i64::from((x as u32).rotate_right((n as u32) & 31))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ctz64(x: i64) -> i64 {
    i64::from((x as u64).trailing_zeros())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_clz64(x: i64) -> i64 {
    i64::from((x as u64).leading_zeros())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_unix_time_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_urandom_i64() -> i64 {
    csprng_u64().map_or_else(
        |_| tk_rt_unix_time_ms().wrapping_mul(6_364_136_223_846_793_005),
        |v| v as i64,
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_rmdir(path_id: i64) -> i64 {
    let p = get_str_cloned(path_id).unwrap_or_default();
    i64::from(std::fs::remove_dir(p).is_ok())
}

static BUF_TABLE: OnceLock<Mutex<SlabTable<Vec<u8>>>> = OnceLock::new();
static ARR_TABLE: OnceLock<Mutex<SlabTable<Vec<i64>>>> = OnceLock::new();

fn buf_table() -> &'static Mutex<SlabTable<Vec<u8>>> {
    BUF_TABLE.get_or_init(|| Mutex::new(SlabTable::with_tag(3)))
}

fn arr_table() -> &'static Mutex<SlabTable<Vec<i64>>> {
    ARR_TABLE.get_or_init(|| Mutex::new(SlabTable::with_tag(4)))
}

pub(crate) fn buf_live_count() -> usize {
    buf_table().lock().map_or(0, |t| t.len())
}

pub(crate) fn arr_live_count() -> usize {
    arr_table().lock().map_or(0, |t| t.len())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_new(cap: i64) -> i64 {
    buf_table().lock().map_or(0, |mut t| {
        t.alloc(Vec::with_capacity(cap.clamp(16, 1 << 28) as usize))
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_free(h: i64) -> i64 {
    i64::from(
        buf_table()
            .lock()
            .ok()
            .is_some_and(|mut t| t.remove(&h).is_some()),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_len(h: i64) -> i64 {
    buf_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&h).map(|v| v.len() as i64))
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_ptr(h: i64) -> i64 {
    buf_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&h).map(|v| v.as_ptr() as i64))
        .unwrap_or(0)
}

/// # Safety
/// When `len > 0` and `ptr != 0`, `ptr` must point to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_buf_from_raw_ptr(ptr: i64, len: i64) -> i64 {
    let data = if ptr == 0 || len <= 0 {
        Vec::new()
    } else {
        // SAFETY: Caller guarantees `ptr` points to `len` valid bytes.
        unsafe { std::slice::from_raw_parts(ptr as *const u8, len as usize) }.to_vec()
    };
    buf_table().lock().map_or(0, |mut t| t.alloc(data))
}

fn crc32_ieee(data: &[u8]) -> i64 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    i64::from(crc ^ 0xFFFF_FFFF)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_crc32(h: i64) -> i64 {
    buf_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&h).map(|v| crc32_ieee(v)))
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_crc32_range(h: i64, off: i64, len: i64) -> i64 {
    if off < 0 || len <= 0 {
        return 0;
    }
    buf_table()
        .lock()
        .ok()
        .and_then(|t| {
            let v = t.get(&h)?;
            let o = (off as usize).min(v.len());
            let end = o.saturating_add(len as usize).min(v.len());
            Some(crc32_ieee(&v[o..end]))
        })
        .unwrap_or(0)
}

/// # Safety
/// `ptr` must be valid for `len` bytes when `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_slice_find_byte(ptr: i64, len: i64, needle: i64) -> i64 {
    if ptr == 0 || len <= 0 {
        return -1;
    }
    // SAFETY: Caller passes a valid slice pointer and byte length.
    let s = unsafe { std::slice::from_raw_parts(ptr as *const u8, len as usize) };
    let b = (needle & 0xFF) as u8;
    s.iter().position(|&x| x == b).map_or(-1, |i| i as i64)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_find_any3(h: i64, b0: i64, b1: i64, b2: i64, start: i64) -> i64 {
    let table = buf_table().lock().ok();
    if let Some(t) = table
        && let Some(buf) = t.get(&h)
    {
        let st = start.max(0) as usize;
        if st >= buf.len() {
            return -1;
        }
        let (x0, x1, x2) = ((b0 & 0xFF) as u8, (b1 & 0xFF) as u8, (b2 & 0xFF) as u8);
        return buf[st..]
            .iter()
            .position(|&c| c == x0 || c == x1 || c == x2)
            .map_or(-1, |i| (st + i) as i64);
    }
    -1
}

/// # Safety
/// `ptr` must be valid for `len` bytes when `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_slice_find_any3(
    ptr: i64,
    len: i64,
    b0: i64,
    b1: i64,
    b2: i64,
) -> i64 {
    if ptr == 0 || len <= 0 {
        return -1;
    }
    // SAFETY: Caller passes a valid slice pointer and byte length.
    let s = unsafe { std::slice::from_raw_parts(ptr as *const u8, len as usize) };
    let (x0, x1, x2) = ((b0 & 0xFF) as u8, (b1 & 0xFF) as u8, (b2 & 0xFF) as u8);
    s.iter()
        .position(|&c| c == x0 || c == x1 || c == x2)
        .map_or(-1, |i| i as i64)
}

/// # Safety
/// `ptr` must be valid for `len` bytes when `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_slice_parse_i64(ptr: i64, len: i64) -> i64 {
    if ptr == 0 || len <= 0 {
        return 0;
    }
    // SAFETY: Caller passes a valid slice pointer and byte length.
    let s = unsafe { std::slice::from_raw_parts(ptr as *const u8, len as usize) };
    let mut i = 0usize;
    while i < s.len() && matches!(s[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    let mut neg = false;
    if i < s.len() && matches!(s[i], b'-' | b'+') {
        neg = s[i] == b'-';
        i += 1;
    }
    let mut acc: u64 = 0;
    while i < s.len() && s[i].is_ascii_digit() {
        acc = acc.wrapping_mul(10).wrapping_add(u64::from(s[i] - b'0'));
        i += 1;
    }
    if neg {
        0u64.wrapping_sub(acc) as i64
    } else {
        acc as i64
    }
}

/// # Safety
/// `ptr` must be valid for `len` bytes when `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_slice_crc32(ptr: i64, len: i64) -> i64 {
    if ptr == 0 || len <= 0 {
        return 0;
    }
    // SAFETY: Caller passes a valid slice pointer and byte length.
    let s = unsafe { std::slice::from_raw_parts(ptr as *const u8, len as usize) };
    crc32_ieee(s)
}

/// # Safety
/// `ptr` must be valid for `len` bytes when `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_slice_eq_str(ptr: i64, len: i64, str_id: i64) -> i64 {
    let slice = if ptr == 0 || len <= 0 {
        &[]
    } else {
        // SAFETY: Caller passes a valid slice pointer and byte length.
        unsafe { std::slice::from_raw_parts(ptr as *const u8, len as usize) }
    };
    with_str(str_id, |s| i64::from(s.as_bytes() == slice)).unwrap_or(0)
}

/// # Safety
/// `ptr` must be valid for `len` bytes when `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_slice_starts_with_str(ptr: i64, len: i64, str_id: i64) -> i64 {
    let slice = if ptr == 0 || len <= 0 {
        &[]
    } else {
        // SAFETY: Caller passes a valid slice pointer and byte length.
        unsafe { std::slice::from_raw_parts(ptr as *const u8, len as usize) }
    };
    with_str(str_id, |s| i64::from(slice.starts_with(s.as_bytes()))).unwrap_or(0)
}

/// # Safety
/// `ptr` must be valid for `len` bytes when `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_slice_to_str(ptr: i64, len: i64) -> i64 {
    // SAFETY: Caller passes a valid slice pointer and byte length.
    unsafe { tk_rt_str_new_raw(ptr as *const u8, len) }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_get(h: i64, idx: i64) -> i64 {
    if idx < 0 {
        return -1;
    }
    buf_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&h)?.get(idx as usize).copied().map(i64::from))
        .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_set(h: i64, idx: i64, val: i64) -> i64 {
    if idx >= 0
        && let Ok(mut t) = buf_table().lock()
        && let Some(v) = t.get_mut(&h)
        && let Some(slot) = v.get_mut(idx as usize)
    {
        *slot = val as u8;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_push(h: i64, val: i64) -> i64 {
    if let Ok(mut t) = buf_table().lock()
        && let Some(v) = t.get_mut(&h)
    {
        v.push(val as u8);
        return v.len() as i64;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_clear(h: i64) -> i64 {
    if let Ok(mut t) = buf_table().lock()
        && let Some(v) = t.get_mut(&h)
    {
        v.clear();
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_resize(h: i64, new_len: i64) -> i64 {
    if let Ok(mut t) = buf_table().lock()
        && let Some(v) = t.get_mut(&h)
    {
        v.resize(new_len.clamp(0, 1 << 30) as usize, 0);
        return v.len() as i64;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_fill(h: i64, off: i64, len: i64, val: i64) -> i64 {
    if off < 0 || len <= 0 {
        return 0;
    }
    if let Ok(mut t) = buf_table().lock()
        && let Some(v) = t.get_mut(&h)
    {
        let start = off as usize;
        if start >= v.len() {
            return 0;
        }
        let end = start.saturating_add(len as usize).min(v.len());
        v[start..end].fill(val as u8);
        return (end - start) as i64;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_find_byte_range(h: i64, needle: i64, start: i64, end: i64) -> i64 {
    let Ok(t) = buf_table().lock() else {
        return -1;
    };
    let Some(v) = t.get(&h) else {
        return -1;
    };
    let st = start.max(0) as usize;
    let en = (end.max(0) as usize).min(v.len());
    if st >= en {
        return -1;
    }
    memchr::memchr(needle as u8, &v[st..en]).map_or(-1, |pos| (st + pos) as i64)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_find_bytes_range(
    hh: i64,
    hoff: i64,
    hlen: i64,
    nh: i64,
    noff: i64,
    nlen: i64,
) -> i64 {
    if hoff < 0 || hlen < 0 || noff < 0 || nlen < 0 {
        return -1;
    }
    let Ok(t) = buf_table().lock() else {
        return -1;
    };
    let (Some(hv), Some(nv)) = (t.get(&hh), t.get(&nh)) else {
        return -1;
    };
    let (hs, hl, ns, nl) = (hoff as usize, hlen as usize, noff as usize, nlen as usize);
    if hs > hv.len() || hl > hv.len() - hs || ns > nv.len() || nl > nv.len() - ns {
        return -1;
    }
    if nl == 0 {
        return hoff;
    }
    if nl > hl {
        return -1;
    }
    let hay = &hv[hs..hs + hl];
    let ndl = &nv[ns..ns + nl];
    if nl == 1 {
        return memchr::memchr(ndl[0], hay).map_or(-1, |p| (hs + p) as i64);
    }
    let first = ndl[0];
    let last = ndl[nl - 1];
    let limit = hl - nl;
    let mut pos = 0usize;
    while pos <= limit {
        let Some(rel) = memchr::memchr(first, &hay[pos..=limit]) else {
            return -1;
        };
        let idx = pos + rel;
        if hay[idx + nl - 1] == last && (nl == 2 || hay[idx + 1..idx + nl - 1] == ndl[1..nl - 1]) {
            return (hs + idx) as i64;
        }
        pos = idx + 1;
    }
    -1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_parse_i64_range(h: i64, off: i64, len: i64, defv: i64) -> i64 {
    if off < 0 || len <= 0 {
        return defv;
    }
    let Ok(t) = buf_table().lock() else {
        return defv;
    };
    let Some(v) = t.get(&h) else {
        return defv;
    };
    let st = off as usize;
    if st >= v.len() {
        return defv;
    }
    let en = st.saturating_add(len as usize).min(v.len());
    let Ok(s) = std::str::from_utf8(&v[st..en]) else {
        return defv;
    };
    s.trim().parse::<i64>().unwrap_or(defv)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_dot_f64_range_bits(
    ah: i64,
    aoff: i64,
    bh: i64,
    boff: i64,
    len: i64,
) -> i64 {
    if aoff < 0 || boff < 0 || len <= 0 {
        return 0;
    }
    let Ok(t) = arr_table().lock() else {
        return 0;
    };
    let (Some(a), Some(b)) = (t.get(&ah), t.get(&bh)) else {
        return 0;
    };
    let ao = aoff as usize;
    let bo = boff as usize;
    if ao >= a.len() || bo >= b.len() {
        return 0;
    }
    let n = (len as usize).min(a.len() - ao).min(b.len() - bo);
    let mut sum = 0.0_f64;
    for i in 0..n {
        sum += f64::from_bits(a[ao + i] as u64) * f64::from_bits(b[bo + i] as u64);
    }
    sum.to_bits() as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_parse_f64_range_bits(h: i64, off: i64, len: i64, def_bits: i64) -> i64 {
    if off < 0 || len <= 0 {
        return def_bits;
    }
    let Ok(t) = buf_table().lock() else {
        return def_bits;
    };
    let Some(v) = t.get(&h) else {
        return def_bits;
    };
    let st = off as usize;
    if st >= v.len() {
        return def_bits;
    }
    let en = st.saturating_add(len as usize).min(v.len());
    let Ok(s) = std::str::from_utf8(&v[st..en]) else {
        return def_bits;
    };
    match s.trim().parse::<f64>() {
        Ok(val) => val.to_bits() as i64,
        Err(_) => def_bits,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_push_f64_bits(dst_h: i64, bits: i64) -> i64 {
    let d = f64::from_bits(bits as u64);
    let s = if d.is_nan() {
        "NaN".to_string()
    } else {
        format!("{d}")
    };
    let bytes = s.as_bytes();
    if let Ok(mut t) = buf_table().lock()
        && let Some(dst) = t.get_mut(&dst_h)
    {
        dst.extend_from_slice(bytes);
        return bytes.len() as i64;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_copy_range(
    dst_h: i64,
    dst_off: i64,
    src_h: i64,
    src_off: i64,
    len: i64,
) -> i64 {
    if dst_off < 0 || src_off < 0 || len <= 0 {
        return 0;
    }
    let Ok(mut t) = buf_table().lock() else {
        return 0;
    };
    let Some(src_slice) = t.get(&src_h).and_then(|s| {
        let so = src_off as usize;
        if so >= s.len() {
            return None;
        }
        let n = (len as usize).min(s.len() - so);
        Some(s[so..so + n].to_vec())
    }) else {
        return 0;
    };
    let n = src_slice.len();
    if let Some(d) = t.get_mut(&dst_h) {
        let doff = dst_off as usize;
        if doff > d.len() {
            return 0;
        }
        if doff + n > d.len() {
            d.resize(doff + n, 0);
        }
        d[doff..doff + n].copy_from_slice(&src_slice);
        return n as i64;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_push_buf(dst_h: i64, src_h: i64, off: i64, len: i64) -> i64 {
    if let Ok(mut t) = buf_table().lock() {
        let slice = if off >= 0 && len > 0 {
            t.get(&src_h).and_then(|src| {
                let start = off as usize;
                if start < src.len() {
                    let end = start.saturating_add(len as usize).min(src.len());
                    Some(src[start..end].to_vec())
                } else {
                    None
                }
            })
        } else {
            None
        };
        if let Some(dst) = t.get_mut(&dst_h) {
            if let Some(bytes) = slice {
                dst.extend_from_slice(&bytes);
            }
            return dst.len() as i64;
        }
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_push_str(dst_h: i64, str_id: i64) -> i64 {
    if let Ok(mut t) = buf_table().lock()
        && let Some(dst) = t.get_mut(&dst_h)
    {
        let _ = with_str(str_id, |s| dst.extend_from_slice(s.as_bytes()));
        return dst.len() as i64;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_push_i64(dst_h: i64, val: i64) -> i64 {
    const D2: &[u8; 200] = b"0001020304050607080910111213141516171819\
2021222324252627282930313233343536373839\
4041424344454647484950515253545556575859\
6061626364656667686970717273747576777879\
8081828384858687888990919293949596979899";
    if let Ok(mut t) = buf_table().lock()
        && let Some(dst) = t.get_mut(&dst_h)
    {
        let mut tmp = [0u8; 24];
        let mut pos = 24usize;
        let mut uv: u64 = if val < 0 {
            dst.push(b'-');
            val.unsigned_abs()
        } else {
            val as u64
        };
        while uv >= 100 {
            let idx = ((uv % 100) * 2) as usize;
            uv /= 100;
            pos -= 1;
            tmp[pos] = D2[idx + 1];
            pos -= 1;
            tmp[pos] = D2[idx];
        }
        if uv >= 10 {
            let idx = (uv * 2) as usize;
            pos -= 1;
            tmp[pos] = D2[idx + 1];
            pos -= 1;
            tmp[pos] = D2[idx];
        } else {
            pos -= 1;
            tmp[pos] = b'0' + uv as u8;
        }
        dst.extend_from_slice(&tmp[pos..24]);
        return dst.len() as i64;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_push_hex_u8(dst_h: i64, val: i64) -> i64 {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    if let Ok(mut t) = buf_table().lock()
        && let Some(dst) = t.get_mut(&dst_h)
    {
        let b = val as u8;
        dst.push(HEX[(b >> 4) as usize]);
        dst.push(HEX[(b & 0x0f) as usize]);
        return dst.len() as i64;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_read_u32_le(h: i64, off: i64) -> i64 {
    if off < 0 {
        return 0;
    }
    buf_table()
        .lock()
        .ok()
        .and_then(|t| {
            let v = t.get(&h)?;
            let s = off as usize;
            let end = s.checked_add(4)?;
            (end <= v.len())
                .then(|| i64::from(u32::from_le_bytes([v[s], v[s + 1], v[s + 2], v[s + 3]])))
        })
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_read_u32_be(h: i64, off: i64) -> i64 {
    if off < 0 {
        return 0;
    }
    buf_table()
        .lock()
        .ok()
        .and_then(|t| {
            let v = t.get(&h)?;
            let s = off as usize;
            let end = s.checked_add(4)?;
            (end <= v.len())
                .then(|| i64::from(u32::from_be_bytes([v[s], v[s + 1], v[s + 2], v[s + 3]])))
        })
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_read_u64_le(h: i64, off: i64) -> i64 {
    if off < 0 {
        return 0;
    }
    buf_table()
        .lock()
        .ok()
        .and_then(|t| {
            let v = t.get(&h)?;
            let s = off as usize;
            let end = s.checked_add(8)?;
            if end <= v.len() {
                let arr: [u8; 8] = v[s..end].try_into().ok()?;
                Some(u64::from_le_bytes(arr) as i64)
            } else {
                None
            }
        })
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_write_u32_le(h: i64, off: i64, val: i64) -> i64 {
    if off >= 0
        && let Ok(mut t) = buf_table().lock()
        && let Some(v) = t.get_mut(&h)
        && let Some(end) = (off as usize).checked_add(4)
        && end <= v.len()
    {
        v[off as usize..end].copy_from_slice(&(val as u32).to_le_bytes());
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_write_u32_be(h: i64, off: i64, val: i64) -> i64 {
    if off >= 0
        && let Ok(mut t) = buf_table().lock()
        && let Some(v) = t.get_mut(&h)
        && let Some(end) = (off as usize).checked_add(4)
        && end <= v.len()
    {
        v[off as usize..end].copy_from_slice(&(val as u32).to_be_bytes());
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_write_u64_le(h: i64, off: i64, val: i64) -> i64 {
    if off >= 0
        && let Ok(mut t) = buf_table().lock()
        && let Some(v) = t.get_mut(&h)
        && let Some(end) = (off as usize).checked_add(8)
        && end <= v.len()
    {
        v[off as usize..end].copy_from_slice(&(val as u64).to_le_bytes());
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_find_byte(h: i64, needle: i64, start: i64) -> i64 {
    buf_table()
        .lock()
        .ok()
        .and_then(|t| {
            let v = t.get(&h)?;
            let st = start.max(0) as usize;
            if st >= v.len() {
                return Some(-1);
            }
            Some(memchr::memchr(needle as u8, &v[st..]).map_or(-1, |p| (st + p) as i64))
        })
        .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_rfind_byte(h: i64, needle: i64, end_excl: i64) -> i64 {
    buf_table()
        .lock()
        .ok()
        .and_then(|t| {
            let v = t.get(&h)?;
            let end = (end_excl.max(0) as usize).min(v.len());
            Some(memchr::memrchr(needle as u8, &v[..end]).map_or(-1, |p| p as i64))
        })
        .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_count_byte(h: i64, needle: i64) -> i64 {
    buf_table()
        .lock()
        .ok()
        .and_then(|t| {
            let v = t.get(&h)?;
            Some(memchr::memchr_iter(needle as u8, v).count() as i64)
        })
        .unwrap_or(0)
}

#[inline]
fn wymix64(a: u64, b: u64) -> u64 {
    let r = u128::from(a).wrapping_mul(u128::from(b));
    (r as u64) ^ ((r >> 64) as u64)
}

#[inline]
fn wyhash_bytes(p: &[u8]) -> i64 {
    const S0: u64 = 0xa076_1d64_78bd_642f;
    const S1: u64 = 0xe703_7ed1_a0b4_28db;
    const S2: u64 = 0x8ebc_6af0_9c88_c6e3;
    const S3: u64 = 0x5899_65cc_7537_4cc3;
    let r64 = |s: &[u8]| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
    let r32 = |s: &[u8]| u64::from(u32::from_le_bytes([s[0], s[1], s[2], s[3]]));
    let n = p.len();
    let mut seed = S0 ^ wymix64(S0, S1);
    let (a, b2) = if n <= 16 {
        if n >= 4 {
            let k = (n >> 3) << 2;
            (
                (r32(&p[..4]) << 32) | r32(&p[k..k + 4]),
                (r32(&p[n - 4..]) << 32) | r32(&p[n - 4 - k..n - k]),
            )
        } else if n > 0 {
            (
                (u64::from(p[0]) << 16) | (u64::from(p[n >> 1]) << 8) | u64::from(p[n - 1]),
                0,
            )
        } else {
            (0, 0)
        }
    } else {
        let mut i = n;
        let mut q = p;
        if i > 48 {
            let (mut see1, mut see2) = (seed, seed);
            while i > 48 {
                seed = wymix64(r64(&q[0..8]) ^ S1, r64(&q[8..16]) ^ seed);
                see1 = wymix64(r64(&q[16..24]) ^ S2, r64(&q[24..32]) ^ see1);
                see2 = wymix64(r64(&q[32..40]) ^ S3, r64(&q[40..48]) ^ see2);
                q = &q[48..];
                i -= 48;
            }
            seed ^= see1 ^ see2;
        }
        while i > 16 {
            seed = wymix64(r64(&q[0..8]) ^ S1, r64(&q[8..16]) ^ seed);
            q = &q[16..];
            i -= 16;
        }
        (r64(&p[n - 16..n - 8]), r64(&p[n - 8..n]))
    };
    wymix64(S1 ^ (n as u64), wymix64(a ^ S1, b2 ^ seed)) as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_hash_fnv64(h: i64, off: i64, len: i64) -> i64 {
    if off < 0 || len <= 0 {
        return 14_695_981_039_346_656_037u64 as i64;
    }
    buf_table()
        .lock()
        .ok()
        .and_then(|t| {
            let v = t.get(&h)?;
            let st = (off as usize).min(v.len());
            let end = st.saturating_add(len as usize).min(v.len());
            let mut hash: u64 = 14_695_981_039_346_656_037;
            for &b in &v[st..end] {
                hash ^= u64::from(b);
                hash = hash.wrapping_mul(1_099_511_628_211);
            }
            Some(hash as i64)
        })
        .unwrap_or(14_695_981_039_346_656_037u64 as i64)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_hash_wyhash(h: i64, off: i64, len: i64) -> i64 {
    if off < 0 || len <= 0 {
        return wyhash_bytes(b"");
    }
    buf_table()
        .lock()
        .ok()
        .and_then(|t| {
            let v = t.get(&h)?;
            let st = (off as usize).min(v.len());
            let end = st.saturating_add(len as usize).min(v.len());
            Some(wyhash_bytes(&v[st..end]))
        })
        .unwrap_or_else(|| wyhash_bytes(b""))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_cmp(ah: i64, aoff: i64, bh: i64, boff: i64, len: i64) -> i64 {
    if len <= 0 {
        return 0;
    }
    if aoff < 0 || boff < 0 {
        return -1;
    }
    buf_table()
        .lock()
        .ok()
        .and_then(|t| {
            let a = t.get(&ah)?;
            let b = t.get(&bh)?;
            let (as_, bs, l) = (aoff as usize, boff as usize, len as usize);
            let ae = as_.checked_add(l)?;
            let be = bs.checked_add(l)?;
            if ae > a.len() || be > b.len() {
                return Some(-1);
            }
            Some(match a[as_..ae].cmp(&b[bs..be]) {
                std::cmp::Ordering::Less => -1,
                std::cmp::Ordering::Equal => 0,
                std::cmp::Ordering::Greater => 1,
            })
        })
        .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_find_sub(
    hh: i64,
    hstart: i64,
    hend: i64,
    nh: i64,
    nstart: i64,
    nlen: i64,
) -> i64 {
    if nlen <= 0 {
        return hstart;
    }
    buf_table()
        .lock()
        .ok()
        .and_then(|t| {
            let h = t.get(&hh)?;
            let n = t.get(&nh)?;
            let hs = hstart.max(0) as usize;
            let he = (hend.max(0) as usize).min(h.len());
            let ns = nstart.max(0) as usize;
            let ne = ns.checked_add(nlen as usize)?;
            if hs >= he || ne > n.len() {
                return Some(-1);
            }
            Some(memchr::memmem::find(&h[hs..he], &n[ns..ne]).map_or(-1, |p| (hs + p) as i64))
        })
        .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_from_str(str_id: i64) -> i64 {
    let bytes = with_str(str_id, |s| s.as_bytes().to_vec()).unwrap_or_default();
    buf_table().lock().map_or(0, |mut t| t.alloc(bytes))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_to_str(h: i64, off: i64, len: i64) -> i64 {
    let text = buf_table()
        .lock()
        .ok()
        .and_then(|t| {
            let v = t.get(&h)?;
            if off < 0 || len <= 0 || (off as usize) >= v.len() {
                return None;
            }
            let st = off as usize;
            let end = st.saturating_add(len as usize).min(v.len());
            Some(String::from_utf8_lossy(&v[st..end]).into_owned())
        })
        .unwrap_or_default();
    insert_str(text)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_read_file(path_id: i64) -> i64 {
    use std::io::Read as _;
    let p = get_str_cloned(path_id).unwrap_or_default();
    let res = if p.is_empty() || p == "-" {
        let mut buf = Vec::new();
        std::io::stdin().read_to_end(&mut buf).map(|_| buf)
    } else {
        std::fs::read(&p)
    };
    match res {
        Ok(data) => buf_table().lock().map_or(0, |mut t| t.alloc(data)),
        Err(_) => 0,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_write_file(path_id: i64, h: i64) -> i64 {
    let p = get_str_cloned(path_id).unwrap_or_default();
    let data = buf_table().lock().ok().and_then(|t| t.get(&h).cloned());
    match data {
        Some(v) => i64::from(std::fs::write(&p, &v).is_ok()),
        None => 0,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_readdir_typed(path_buf_h: i64, out_buf_h: i64) -> i64 {
    let path_bytes = buf_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&path_buf_h).cloned())
        .unwrap_or_default();
    let Ok(path_s) = std::str::from_utf8(&path_bytes) else {
        return -1;
    };
    let Ok(rd) = std::fs::read_dir(path_s) else {
        return -1;
    };
    let mut chunk = Vec::with_capacity(4096);
    let mut count: i64 = 0;
    for ent in rd.flatten() {
        let name = ent.file_name();
        let nb = name.as_encoded_bytes();
        let kind = match ent.file_type() {
            Ok(ft) if ft.is_symlink() => b'l',
            Ok(ft) if ft.is_dir() => b'd',
            Ok(ft) if ft.is_file() => b'f',
            _ => b'o',
        };
        chunk.push(kind);
        chunk.extend_from_slice(nb);
        chunk.push(0);
        count += 1;
    }
    if let Ok(mut t) = buf_table().lock()
        && let Some(out) = t.get_mut(&out_buf_h)
    {
        out.extend_from_slice(&chunk);
        return count;
    }
    -1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_write_stdout(h: i64) -> i64 {
    use std::io::Write as _;
    let _ = tektite_runtime_core::coreutils_core::stdout_flush();
    let Some(v) = buf_table().lock().ok().and_then(|t| t.get(&h).cloned()) else {
        return 0;
    };
    let mut out = std::io::stdout().lock();
    if out.write_all(&v).is_ok() {
        let _ = out.flush();
        v.len() as i64
    } else {
        0
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_reverse_range(h: i64, start: i64, end_excl: i64) -> i64 {
    if let Ok(mut t) = buf_table().lock()
        && let Some(v) = t.get_mut(&h)
    {
        let st = start.max(0) as usize;
        let en = (end_excl.max(0) as usize).min(v.len());
        if st < en {
            v[st..en].reverse();
        }
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_new(cap: i64) -> i64 {
    arr_table().lock().map_or(0, |mut t| {
        t.alloc(Vec::with_capacity(cap.clamp(16, 1 << 26) as usize))
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_free(h: i64) -> i64 {
    i64::from(
        arr_table()
            .lock()
            .ok()
            .is_some_and(|mut t| t.remove(&h).is_some()),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_len(h: i64) -> i64 {
    arr_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&h).map(|v| v.len() as i64))
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_ptr(h: i64) -> i64 {
    arr_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&h).map(|v| v.as_ptr() as i64))
        .unwrap_or(0)
}

/// # Safety
/// Caller must guarantee `ptr` points to a valid live `i64` allocation with `idx` in bounds.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_ptr_get(ptr: i64, idx: i64) -> i64 {
    unsafe { *(ptr as *const i64).offset(idx as isize) }
}

/// # Safety
/// Caller must guarantee `ptr` points to a valid live writable `i64` allocation with `idx` in bounds.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_ptr_set(ptr: i64, idx: i64, val: i64) -> i64 {
    unsafe { *(ptr as *mut i64).offset(idx as isize) = val };
    0
}

/// # Safety
/// Caller must guarantee `ptr` points to a valid live `u8` allocation with `idx` in bounds.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_ptr_get_u8(ptr: i64, idx: i64) -> i64 {
    i64::from(unsafe { *(ptr as *const u8).offset(idx as isize) })
}

/// # Safety
/// Caller must guarantee `ptr` points to a valid live writable `u8` allocation with `idx` in bounds.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_ptr_set_u8(ptr: i64, idx: i64, val: i64) -> i64 {
    unsafe { *(ptr as *mut u8).offset(idx as isize) = val as u8 };
    0
}

/// # Safety
/// Caller must guarantee `ptr` points to a valid live `f64` allocation with `idx` in bounds.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_ptr_get_f64(ptr: i64, idx: i64) -> f64 {
    unsafe { *(ptr as *const f64).offset(idx as isize) }
}

/// # Safety
/// Caller must guarantee `ptr` points to a valid live writable `f64` allocation with `idx` in bounds.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_ptr_set_f64(ptr: i64, idx: i64, val: f64) -> i64 {
    unsafe { *(ptr as *mut f64).offset(idx as isize) = val };
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_to_lower(h: i64, off: i64, len: i64) -> i64 {
    if off < 0 || len <= 0 {
        return 0;
    }
    let Ok(mut tbl) = buf_table().lock() else {
        return 0;
    };
    let Some(v) = tbl.get_mut(&h) else {
        return 0;
    };
    let st = (off as usize).min(v.len());
    let n = (len as usize).min(v.len() - st);
    v[st..st + n].make_ascii_lowercase();
    n as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_to_upper(h: i64, off: i64, len: i64) -> i64 {
    if off < 0 || len <= 0 {
        return 0;
    }
    let Ok(mut tbl) = buf_table().lock() else {
        return 0;
    };
    let Some(v) = tbl.get_mut(&h) else {
        return 0;
    };
    let st = (off as usize).min(v.len());
    let n = (len as usize).min(v.len() - st);
    v[st..st + n].make_ascii_uppercase();
    n as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_xor_mask(h: i64, off: i64, len: i64, mask_u32: i64) -> i64 {
    if off < 0 || len <= 0 {
        return 0;
    }
    let Ok(mut tbl) = buf_table().lock() else {
        return 0;
    };
    let Some(v) = tbl.get_mut(&h) else {
        return 0;
    };
    let st = (off as usize).min(v.len());
    let n = (len as usize).min(v.len() - st);
    let mb = (mask_u32 as u32).to_le_bytes();
    for (i, b) in v[st..st + n].iter_mut().enumerate() {
        *b ^= mb[i & 3];
    }
    n as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_is_ascii(h: i64, off: i64, len: i64) -> i64 {
    if off < 0 || len < 0 {
        return 0;
    }
    let Ok(tbl) = buf_table().lock() else {
        return 0;
    };
    let Some(v) = tbl.get(&h) else {
        return 0;
    };
    if off as usize > v.len() {
        return 0;
    }
    let st = off as usize;
    let n = (len as usize).min(v.len() - st);
    i64::from(v[st..st + n].is_ascii())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_utf8_validate(h: i64, off: i64, len: i64) -> i64 {
    if off < 0 || len < 0 {
        return 0;
    }
    let Ok(tbl) = buf_table().lock() else {
        return 0;
    };
    let Some(v) = tbl.get(&h) else {
        return 0;
    };
    if off as usize > v.len() {
        return 0;
    }
    let st = off as usize;
    let n = (len as usize).min(v.len() - st);
    i64::from(std::str::from_utf8(&v[st..st + n]).is_ok())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_sum_i64(h: i64, off: i64, len: i64) -> i64 {
    if off < 0 || len <= 0 {
        return 0;
    }
    let Ok(tbl) = arr_table().lock() else {
        return 0;
    };
    let Some(v) = tbl.get(&h) else {
        return 0;
    };
    let st = (off as usize).min(v.len());
    let n = (len as usize).min(v.len() - st);
    v[st..st + n]
        .iter()
        .fold(0i64, |acc, &x| acc.wrapping_add(x))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_min_i64(h: i64, off: i64, len: i64) -> i64 {
    if off < 0 || len <= 0 {
        return 0;
    }
    let Ok(tbl) = arr_table().lock() else {
        return 0;
    };
    let Some(v) = tbl.get(&h) else {
        return 0;
    };
    let st = (off as usize).min(v.len());
    let n = (len as usize).min(v.len() - st);
    v[st..st + n].iter().copied().min().unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_max_i64(h: i64, off: i64, len: i64) -> i64 {
    if off < 0 || len <= 0 {
        return 0;
    }
    let Ok(tbl) = arr_table().lock() else {
        return 0;
    };
    let Some(v) = tbl.get(&h) else {
        return 0;
    };
    let st = (off as usize).min(v.len());
    let n = (len as usize).min(v.len() - st);
    v[st..st + n].iter().copied().max().unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_sum_f64(h: i64, off: i64, len: i64) -> f64 {
    if off < 0 || len <= 0 {
        return 0.0;
    }
    let Ok(tbl) = arr_table().lock() else {
        return 0.0;
    };
    let Some(v) = tbl.get(&h) else {
        return 0.0;
    };
    let st = (off as usize).min(v.len());
    let n = (len as usize).min(v.len() - st);
    v[st..st + n]
        .iter()
        .map(|&bits| f64::from_bits(bits as u64))
        .sum()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_axpy_f64(
    yh: i64,
    yoff: i64,
    alpha: f64,
    xh: i64,
    xoff: i64,
    len: i64,
) -> i64 {
    if yoff < 0 || xoff < 0 || len <= 0 {
        return 0;
    }
    let Ok(mut tbl) = arr_table().lock() else {
        return 0;
    };
    let Some(xv) = tbl.get(&xh).cloned() else {
        return 0;
    };
    let Some(yv) = tbl.get_mut(&yh) else {
        return 0;
    };
    let ys = (yoff as usize).min(yv.len());
    let xs = (xoff as usize).min(xv.len());
    let n = (len as usize).min(yv.len() - ys).min(xv.len() - xs);
    for i in 0..n {
        let y = f64::from_bits(yv[ys + i] as u64);
        let x = f64::from_bits(xv[xs + i] as u64);
        yv[ys + i] = (y + alpha * x).to_bits() as i64;
    }
    n as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_add_f64(
    dh: i64,
    doff: i64,
    ah: i64,
    aoff: i64,
    bh: i64,
    boff: i64,
    len: i64,
) -> i64 {
    if doff < 0 || aoff < 0 || boff < 0 || len <= 0 {
        return 0;
    }
    let Ok(mut tbl) = arr_table().lock() else {
        return 0;
    };
    let (Some(av), Some(bv)) = (tbl.get(&ah).cloned(), tbl.get(&bh).cloned()) else {
        return 0;
    };
    let Some(dv) = tbl.get_mut(&dh) else {
        return 0;
    };
    let ds = (doff as usize).min(dv.len());
    let as_ = (aoff as usize).min(av.len());
    let bs = (boff as usize).min(bv.len());
    let n = (len as usize)
        .min(dv.len() - ds)
        .min(av.len() - as_)
        .min(bv.len() - bs);
    for i in 0..n {
        let r = f64::from_bits(av[as_ + i] as u64) + f64::from_bits(bv[bs + i] as u64);
        dv[ds + i] = r.to_bits() as i64;
    }
    n as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_mul_f64(
    dh: i64,
    doff: i64,
    ah: i64,
    aoff: i64,
    bh: i64,
    boff: i64,
    len: i64,
) -> i64 {
    if doff < 0 || aoff < 0 || boff < 0 || len <= 0 {
        return 0;
    }
    let Ok(mut tbl) = arr_table().lock() else {
        return 0;
    };
    let (Some(av), Some(bv)) = (tbl.get(&ah).cloned(), tbl.get(&bh).cloned()) else {
        return 0;
    };
    let Some(dv) = tbl.get_mut(&dh) else {
        return 0;
    };
    let ds = (doff as usize).min(dv.len());
    let as_ = (aoff as usize).min(av.len());
    let bs = (boff as usize).min(bv.len());
    let n = (len as usize)
        .min(dv.len() - ds)
        .min(av.len() - as_)
        .min(bv.len() - bs);
    for i in 0..n {
        let r = f64::from_bits(av[as_ + i] as u64) * f64::from_bits(bv[bs + i] as u64);
        dv[ds + i] = r.to_bits() as i64;
    }
    n as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_matmul_f64(ch: i64, ah: i64, bh: i64, m: i64, k: i64, n: i64) -> i64 {
    if m <= 0 || k <= 0 || n <= 0 {
        return 0;
    }
    let (mu, ku, nu) = (m as usize, k as usize, n as usize);
    let Ok(mut tbl) = arr_table().lock() else {
        return 0;
    };
    let (Some(av), Some(bv)) = (tbl.get(&ah).cloned(), tbl.get(&bh).cloned()) else {
        return 0;
    };
    let Some(cv) = tbl.get_mut(&ch) else {
        return 0;
    };
    if av.len() < mu * ku || bv.len() < ku * nu || cv.len() < mu * nu {
        return 0;
    }
    let mut out = vec![0.0f64; mu * nu];
    for i in 0..mu {
        for p in 0..ku {
            let aip = f64::from_bits(av[i * ku + p] as u64);
            let b_row = &bv[p * nu..(p + 1) * nu];
            let c_row = &mut out[i * nu..(i + 1) * nu];
            for j in 0..nu {
                c_row[j] += aip * f64::from_bits(b_row[j] as u64);
            }
        }
    }
    for (dst, &v) in cv.iter_mut().take(mu * nu).zip(out.iter()) {
        *dst = v.to_bits() as i64;
    }
    (mu * nu) as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_find_all_byte(
    out_ah: i64,
    bh: i64,
    off: i64,
    len: i64,
    needle: i64,
) -> i64 {
    if off < 0 || len < 0 {
        return 0;
    }
    let slice = {
        let Ok(bt) = buf_table().lock() else {
            return 0;
        };
        let Some(b) = bt.get(&bh) else {
            return 0;
        };
        let start = (off as usize).min(b.len());
        let end = (start + len as usize).min(b.len());
        (start, b[start..end].to_vec())
    };
    let nd = needle as u8;
    let mut hits = Vec::new();
    for (idx, &byte) in slice.1.iter().enumerate() {
        if byte == nd {
            hits.push((slice.0 + idx) as i64);
        }
    }
    let cnt = hits.len() as i64;
    if let Ok(mut at) = arr_table().lock()
        && let Some(out) = at.get_mut(&out_ah)
    {
        *out = hits;
        return cnt;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_sub_f64(
    dh: i64,
    doff: i64,
    ah: i64,
    aoff: i64,
    bh: i64,
    boff: i64,
    len: i64,
) -> i64 {
    if doff < 0 || aoff < 0 || boff < 0 || len <= 0 {
        return 0;
    }
    let Ok(mut tbl) = arr_table().lock() else {
        return 0;
    };
    let (Some(av), Some(bv)) = (tbl.get(&ah).cloned(), tbl.get(&bh).cloned()) else {
        return 0;
    };
    let Some(dv) = tbl.get_mut(&dh) else {
        return 0;
    };
    let (ds, as_, bs) = (
        (doff as usize).min(dv.len()),
        (aoff as usize).min(av.len()),
        (boff as usize).min(bv.len()),
    );
    let n = (len as usize)
        .min(dv.len() - ds)
        .min(av.len() - as_)
        .min(bv.len() - bs);
    for i in 0..n {
        let r = f64::from_bits(av[as_ + i] as u64) - f64::from_bits(bv[bs + i] as u64);
        dv[ds + i] = r.to_bits() as i64;
    }
    n as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_div_f64(
    dh: i64,
    doff: i64,
    ah: i64,
    aoff: i64,
    bh: i64,
    boff: i64,
    len: i64,
) -> i64 {
    if doff < 0 || aoff < 0 || boff < 0 || len <= 0 {
        return 0;
    }
    let Ok(mut tbl) = arr_table().lock() else {
        return 0;
    };
    let (Some(av), Some(bv)) = (tbl.get(&ah).cloned(), tbl.get(&bh).cloned()) else {
        return 0;
    };
    let Some(dv) = tbl.get_mut(&dh) else {
        return 0;
    };
    let (ds, as_, bs) = (
        (doff as usize).min(dv.len()),
        (aoff as usize).min(av.len()),
        (boff as usize).min(bv.len()),
    );
    let n = (len as usize)
        .min(dv.len() - ds)
        .min(av.len() - as_)
        .min(bv.len() - bs);
    for i in 0..n {
        let r = f64::from_bits(av[as_ + i] as u64) / f64::from_bits(bv[bs + i] as u64);
        dv[ds + i] = r.to_bits() as i64;
    }
    n as i64
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn tk_rt_arr_fma_f64(
    dh: i64,
    doff: i64,
    ah: i64,
    aoff: i64,
    bh: i64,
    boff: i64,
    ch: i64,
    coff: i64,
    len: i64,
) -> i64 {
    if doff < 0 || aoff < 0 || boff < 0 || coff < 0 || len <= 0 {
        return 0;
    }
    let Ok(mut tbl) = arr_table().lock() else {
        return 0;
    };
    let (Some(av), Some(bv), Some(cv)) = (
        tbl.get(&ah).cloned(),
        tbl.get(&bh).cloned(),
        tbl.get(&ch).cloned(),
    ) else {
        return 0;
    };
    let Some(dv) = tbl.get_mut(&dh) else {
        return 0;
    };
    let (ds, as_, bs, cs) = (
        (doff as usize).min(dv.len()),
        (aoff as usize).min(av.len()),
        (boff as usize).min(bv.len()),
        (coff as usize).min(cv.len()),
    );
    let n = (len as usize)
        .min(dv.len() - ds)
        .min(av.len() - as_)
        .min(bv.len() - bs)
        .min(cv.len() - cs);
    for i in 0..n {
        let r = f64::from_bits(av[as_ + i] as u64) * f64::from_bits(bv[bs + i] as u64)
            + f64::from_bits(cv[cs + i] as u64);
        dv[ds + i] = r.to_bits() as i64;
    }
    n as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_scale_f64(
    dh: i64,
    doff: i64,
    ah: i64,
    aoff: i64,
    scalar: f64,
    len: i64,
) -> i64 {
    if doff < 0 || aoff < 0 || len <= 0 {
        return 0;
    }
    let Ok(mut tbl) = arr_table().lock() else {
        return 0;
    };
    let Some(av) = tbl.get(&ah).cloned() else {
        return 0;
    };
    let Some(dv) = tbl.get_mut(&dh) else {
        return 0;
    };
    let (ds, as_) = ((doff as usize).min(dv.len()), (aoff as usize).min(av.len()));
    let n = (len as usize).min(dv.len() - ds).min(av.len() - as_);
    for i in 0..n {
        let r = f64::from_bits(av[as_ + i] as u64) * scalar;
        dv[ds + i] = r.to_bits() as i64;
    }
    n as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_add_scalar_f64(
    dh: i64,
    doff: i64,
    ah: i64,
    aoff: i64,
    scalar: f64,
    len: i64,
) -> i64 {
    if doff < 0 || aoff < 0 || len <= 0 {
        return 0;
    }
    let Ok(mut tbl) = arr_table().lock() else {
        return 0;
    };
    let Some(av) = tbl.get(&ah).cloned() else {
        return 0;
    };
    let Some(dv) = tbl.get_mut(&dh) else {
        return 0;
    };
    let (ds, as_) = ((doff as usize).min(dv.len()), (aoff as usize).min(av.len()));
    let n = (len as usize).min(dv.len() - ds).min(av.len() - as_);
    for i in 0..n {
        let r = f64::from_bits(av[as_ + i] as u64) + scalar;
        dv[ds + i] = r.to_bits() as i64;
    }
    n as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_min_f64(ah: i64, off: i64, len: i64) -> f64 {
    if off < 0 || len <= 0 {
        return 0.0;
    }
    let Ok(tbl) = arr_table().lock() else {
        return 0.0;
    };
    let Some(av) = tbl.get(&ah) else {
        return 0.0;
    };
    let start = (off as usize).min(av.len());
    let n = (len as usize).min(av.len() - start);
    if n == 0 {
        return 0.0;
    }
    let mut best = f64::from_bits(av[start] as u64);
    for &b in &av[start + 1..start + n] {
        let v = f64::from_bits(b as u64);
        if v < best {
            best = v;
        }
    }
    best
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_max_f64(ah: i64, off: i64, len: i64) -> f64 {
    if off < 0 || len <= 0 {
        return 0.0;
    }
    let Ok(tbl) = arr_table().lock() else {
        return 0.0;
    };
    let Some(av) = tbl.get(&ah) else {
        return 0.0;
    };
    let start = (off as usize).min(av.len());
    let n = (len as usize).min(av.len() - start);
    if n == 0 {
        return 0.0;
    }
    let mut best = f64::from_bits(av[start] as u64);
    for &b in &av[start + 1..start + n] {
        let v = f64::from_bits(b as u64);
        if v > best {
            best = v;
        }
    }
    best
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_unary_f64(
    dh: i64,
    doff: i64,
    ah: i64,
    aoff: i64,
    len: i64,
    op: i64,
) -> i64 {
    if doff < 0 || aoff < 0 || len <= 0 {
        return 0;
    }
    let Ok(mut tbl) = arr_table().lock() else {
        return 0;
    };
    let Some(av) = tbl.get(&ah).cloned() else {
        return 0;
    };
    let Some(dv) = tbl.get_mut(&dh) else {
        return 0;
    };
    let (ds, as_) = ((doff as usize).min(dv.len()), (aoff as usize).min(av.len()));
    let n = (len as usize).min(dv.len() - ds).min(av.len() - as_);
    for i in 0..n {
        let x = f64::from_bits(av[as_ + i] as u64);
        let r = match op {
            0 => x.sqrt(),
            1 => x.abs(),
            2 => x.exp(),
            3 => x.ln(),
            4 => x.sin(),
            5 => x.cos(),
            6 => -x,
            _ => return 0,
        };
        dv[ds + i] = r.to_bits() as i64;
    }
    n as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_filter_mask_f64(
    mask_bh: i64,
    ah: i64,
    off: i64,
    len: i64,
    cmp_op: i64,
    thresh: f64,
) -> i64 {
    if off < 0 || len < 0 {
        return 0;
    }
    let vals = {
        let Ok(at) = arr_table().lock() else {
            return 0;
        };
        let Some(av) = at.get(&ah) else {
            return 0;
        };
        let start = (off as usize).min(av.len());
        let n = (len as usize).min(av.len() - start);
        av[start..start + n].to_vec()
    };
    let mut mask = Vec::with_capacity(vals.len());
    let mut cnt = 0i64;
    for &b in &vals {
        let v = f64::from_bits(b as u64);
        let hit = match cmp_op {
            0 => v == thresh,
            1 => v != thresh,
            2 => v < thresh,
            3 => v <= thresh,
            4 => v > thresh,
            5 => v >= thresh,
            _ => false,
        };
        let byte = u8::from(hit);
        mask.push(byte);
        cnt += i64::from(byte);
    }
    if let Ok(mut bt) = buf_table().lock()
        && let Some(mb) = bt.get_mut(&mask_bh)
    {
        *mb = mask;
        return cnt;
    }
    0
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn tk_rt_arr_gemm_f64(
    ch: i64,
    ah: i64,
    bh: i64,
    m: i64,
    k: i64,
    n: i64,
    alpha: f64,
    beta: f64,
) -> i64 {
    if m <= 0 || k <= 0 || n <= 0 {
        return 0;
    }
    let (mu, ku, nu) = (m as usize, k as usize, n as usize);
    let Ok(mut tbl) = arr_table().lock() else {
        return 0;
    };
    let (Some(av), Some(bv)) = (tbl.get(&ah).cloned(), tbl.get(&bh).cloned()) else {
        return 0;
    };
    let Some(cv) = tbl.get_mut(&ch) else {
        return 0;
    };
    if av.len() < mu * ku || bv.len() < ku * nu || cv.len() < mu * nu {
        return 0;
    }
    let mut out: Vec<f64> = if beta == 0.0 {
        vec![0.0; mu * nu]
    } else {
        cv.iter()
            .take(mu * nu)
            .map(|&b| f64::from_bits(b as u64) * beta)
            .collect()
    };
    for i in 0..mu {
        for p in 0..ku {
            let aip = f64::from_bits(av[i * ku + p] as u64) * alpha;
            let b_row = &bv[p * nu..(p + 1) * nu];
            let c_row = &mut out[i * nu..(i + 1) * nu];
            for j in 0..nu {
                c_row[j] += aip * f64::from_bits(b_row[j] as u64);
            }
        }
    }
    for (dst, &v) in cv.iter_mut().take(mu * nu).zip(out.iter()) {
        *dst = v.to_bits() as i64;
    }
    (mu * nu) as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_sort_f64(ah: i64, off: i64, len: i64, asc: i64) -> i64 {
    if off < 0 || len <= 0 {
        return 0;
    }
    let Ok(mut tbl) = arr_table().lock() else {
        return 0;
    };
    let Some(v) = tbl.get_mut(&ah) else {
        return 0;
    };
    let start = (off as usize).min(v.len());
    let n = (len as usize).min(v.len() - start);
    if n <= 1 {
        return n as i64;
    }
    let is_asc = asc != 0;
    v[start..start + n].sort_by(|&a, &b| {
        let ord = f64::from_bits(a as u64).total_cmp(&f64::from_bits(b as u64));
        if is_asc { ord } else { ord.reverse() }
    });
    n as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_argsort_f64(out_ah: i64, ah: i64, off: i64, len: i64, asc: i64) -> i64 {
    if off < 0 || len < 0 {
        return 0;
    }
    let Ok(mut tbl) = arr_table().lock() else {
        return 0;
    };
    let Some(av) = tbl.get(&ah).cloned() else {
        return 0;
    };
    let start = (off as usize).min(av.len());
    let n = (len as usize).min(av.len() - start);
    let mut idx: Vec<i64> = (0..n as i64).collect();
    let is_asc = asc != 0;
    let slice = &av[start..start + n];
    idx.sort_by(|&ia, &ib| {
        let fa = f64::from_bits(slice[ia as usize] as u64);
        let fb = f64::from_bits(slice[ib as usize] as u64);
        let ord = fa.total_cmp(&fb);
        if is_asc { ord } else { ord.reverse() }
    });
    if let Some(ov) = tbl.get_mut(&out_ah) {
        *ov = idx;
        return n as i64;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_take_f64(dst_ah: i64, src_ah: i64, idx_ah: i64, len: i64) -> i64 {
    if len < 0 {
        return 0;
    }
    let Ok(mut tbl) = arr_table().lock() else {
        return 0;
    };
    let (Some(src), Some(idx)) = (tbl.get(&src_ah).cloned(), tbl.get(&idx_ah).cloned()) else {
        return 0;
    };
    let n = (len as usize).min(idx.len());
    let Some(dst) = tbl.get_mut(&dst_ah) else {
        return 0;
    };
    if dst.len() < n {
        dst.resize(n, 0);
    }
    for i in 0..n {
        let j = idx[i];
        dst[i] = if j >= 0 && (j as usize) < src.len() {
            src[j as usize]
        } else {
            0
        };
    }
    n as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_cmp_f64(dst_ah: i64, ah: i64, bh: i64, len: i64, cmp_op: i64) -> i64 {
    if len < 0 {
        return 0;
    }
    let Ok(mut tbl) = arr_table().lock() else {
        return 0;
    };
    let (Some(av), Some(bv)) = (tbl.get(&ah).cloned(), tbl.get(&bh).cloned()) else {
        return 0;
    };
    let n = (len as usize).min(av.len()).min(bv.len());
    let Some(dst) = tbl.get_mut(&dst_ah) else {
        return 0;
    };
    if dst.len() < n {
        dst.resize(n, 0);
    }
    let one = 1.0_f64.to_bits() as i64;
    let zero = 0.0_f64.to_bits() as i64;
    let mut cnt = 0i64;
    for i in 0..n {
        let va = f64::from_bits(av[i] as u64);
        let vb = f64::from_bits(bv[i] as u64);
        let hit = match cmp_op {
            0 => va == vb,
            1 => va != vb,
            2 => va < vb,
            3 => va <= vb,
            4 => va > vb,
            5 => va >= vb,
            _ => return 0,
        };
        dst[i] = if hit {
            cnt += 1;
            one
        } else {
            zero
        };
    }
    cnt
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_cmp_scalar_f64(
    dst_ah: i64,
    ah: i64,
    scalar: f64,
    len: i64,
    cmp_op: i64,
) -> i64 {
    if len < 0 {
        return 0;
    }
    let Ok(mut tbl) = arr_table().lock() else {
        return 0;
    };
    let Some(av) = tbl.get(&ah).cloned() else {
        return 0;
    };
    let n = (len as usize).min(av.len());
    let Some(dst) = tbl.get_mut(&dst_ah) else {
        return 0;
    };
    if dst.len() < n {
        dst.resize(n, 0);
    }
    let one = 1.0_f64.to_bits() as i64;
    let zero = 0.0_f64.to_bits() as i64;
    let mut cnt = 0i64;
    for i in 0..n {
        let va = f64::from_bits(av[i] as u64);
        let hit = match cmp_op {
            0 => va == scalar,
            1 => va != scalar,
            2 => va < scalar,
            3 => va <= scalar,
            4 => va > scalar,
            5 => va >= scalar,
            _ => return 0,
        };
        dst[i] = if hit {
            cnt += 1;
            one
        } else {
            zero
        };
    }
    cnt
}

// ---------------------------------------------------------------------------
// Generic GPU Compute Adapter (`std::gpu` — Vulkan 1.1+ / Rayon+SIMD CPU)
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_gpu_init() -> i64 {
    crate::gpu_compute::gpu_init()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_gpu_free(dev: i64) -> i64 {
    crate::gpu_compute::gpu_free(dev)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_gpu_device_name(dev: i64) -> i64 {
    insert_str(crate::gpu_compute::gpu_device_name(dev))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_gpu_backend_name(dev: i64) -> i64 {
    insert_str(crate::gpu_compute::gpu_backend_name(dev))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_gpu_is_hardware(dev: i64) -> i64 {
    crate::gpu_compute::gpu_is_hardware(dev)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_gpu_buf_new(dev: i64, byte_len: i64) -> i64 {
    if byte_len <= 0 {
        return 0;
    }
    crate::gpu_compute::gpu_buf_new(dev, byte_len as usize)
}

/// # Safety
/// `ptr` must be valid for `len` readable `i64` elements when `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_gpu_buf_from_arr_f32_raw(
    dev: i64,
    ptr: *const i64,
    len: i64,
) -> i64 {
    if len <= 0 || ptr.is_null() {
        return 0;
    }
    // SAFETY: Caller verified `ptr` and `len`.
    let bits = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
    crate::gpu_compute::gpu_buf_from_f64_bits_as_f32(dev, bits)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_gpu_buf_from_arr_f32(dev: i64, arr_h: i64, off: i64, len: i64) -> i64 {
    if off < 0 || len <= 0 {
        return 0;
    }
    let slice = {
        let Ok(tbl) = arr_table().lock() else {
            return 0;
        };
        let Some(v) = tbl.get(&arr_h) else {
            return 0;
        };
        let start = (off as usize).min(v.len());
        let n = (len as usize).min(v.len() - start);
        if n == 0 {
            return 0;
        }
        v[start..start + n].to_vec()
    };
    crate::gpu_compute::gpu_buf_from_f64_bits_as_f32(dev, &slice)
}

/// # Safety
/// `ptr` must be valid for `len` readable bytes when `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_gpu_buf_from_bytes_raw(dev: i64, ptr: *const u8, len: i64) -> i64 {
    if len <= 0 || ptr.is_null() {
        return 0;
    }
    // SAFETY: Caller verified `ptr` and `len`.
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
    crate::gpu_compute::gpu_buf_from_bytes(dev, bytes)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_gpu_buf_from_buf(dev: i64, buf_h: i64, off: i64, len: i64) -> i64 {
    if off < 0 || len <= 0 {
        return 0;
    }
    let raw = {
        let Ok(tbl) = buf_table().lock() else {
            return 0;
        };
        let Some(b) = tbl.get(&buf_h) else {
            return 0;
        };
        let start = (off as usize).min(b.len());
        let n = (len as usize).min(b.len() - start);
        if n == 0 {
            return 0;
        }
        b[start..start + n].to_vec()
    };
    crate::gpu_compute::gpu_buf_from_bytes(dev, &raw)
}

/// # Safety
/// `dst_ptr` must be valid for `len` writable `i64` elements when `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_gpu_buf_read_to_arr_f32_raw(
    _dev: i64,
    gbuf: i64,
    dst_ptr: *mut i64,
    len: i64,
) -> i64 {
    if len <= 0 || dst_ptr.is_null() {
        return 0;
    }
    let Some(bytes) = crate::gpu_compute::gpu_buf_read_bytes(gbuf) else {
        return 0;
    };
    let n = (len as usize).min(bytes.len() / 4);
    // SAFETY: Caller verified `dst_ptr` has capacity for `len >= n` `i64` elements.
    let dst = unsafe { std::slice::from_raw_parts_mut(dst_ptr, n) };
    for (i, slot) in dst.iter_mut().enumerate() {
        let f = f32::from_ne_bytes([
            bytes[i * 4],
            bytes[i * 4 + 1],
            bytes[i * 4 + 2],
            bytes[i * 4 + 3],
        ]);
        *slot = f64::from(f).to_bits() as i64;
    }
    n as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_gpu_buf_read_to_arr_f32(
    _dev: i64,
    gbuf: i64,
    dst_arr: i64,
    off: i64,
    len: i64,
) -> i64 {
    if off < 0 || len <= 0 {
        return 0;
    }
    let Some(bytes) = crate::gpu_compute::gpu_buf_read_bytes(gbuf) else {
        return 0;
    };
    let n = (len as usize).min(bytes.len() / 4);
    let Ok(mut tbl) = arr_table().lock() else {
        return 0;
    };
    let Some(v) = tbl.get_mut(&dst_arr) else {
        return 0;
    };
    let start = off as usize;
    if v.len() < start + n {
        v.resize(start + n, 0);
    }
    for i in 0..n {
        let f = f32::from_ne_bytes([
            bytes[i * 4],
            bytes[i * 4 + 1],
            bytes[i * 4 + 2],
            bytes[i * 4 + 3],
        ]);
        v[start + i] = f64::from(f).to_bits() as i64;
    }
    n as i64
}

fn gpu_buf_from_arr_raw_words(dev: i64, arr_h: i64, off: i64, len: i64) -> i64 {
    if off < 0 || len <= 0 {
        return 0;
    }
    let raw: Vec<u8> = {
        let Ok(tbl) = arr_table().lock() else {
            return 0;
        };
        let Some(v) = tbl.get(&arr_h) else {
            return 0;
        };
        let start = (off as usize).min(v.len());
        let n = (len as usize).min(v.len() - start);
        if n == 0 {
            return 0;
        }
        let mut out = Vec::with_capacity(n * 8);
        for &w in &v[start..start + n] {
            out.extend_from_slice(&w.to_ne_bytes());
        }
        out
    };
    crate::gpu_compute::gpu_buf_from_bytes(dev, &raw)
}

fn gpu_buf_read_to_arr_raw_words(gbuf: i64, dst_arr: i64, off: i64, len: i64) -> i64 {
    if off < 0 || len <= 0 {
        return 0;
    }
    let Some(bytes) = crate::gpu_compute::gpu_buf_read_bytes(gbuf) else {
        return 0;
    };
    let n = (len as usize).min(bytes.len() / 8);
    let Ok(mut tbl) = arr_table().lock() else {
        return 0;
    };
    let Some(v) = tbl.get_mut(&dst_arr) else {
        return 0;
    };
    let start = off as usize;
    if v.len() < start + n {
        v.resize(start + n, 0);
    }
    for i in 0..n {
        let mut b = [0u8; 8];
        b.copy_from_slice(&bytes[i * 8..(i + 1) * 8]);
        v[start + i] = i64::from_ne_bytes(b);
    }
    n as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_gpu_buf_from_arr_f64(dev: i64, arr_h: i64, off: i64, len: i64) -> i64 {
    gpu_buf_from_arr_raw_words(dev, arr_h, off, len)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_gpu_buf_from_arr_u64(dev: i64, arr_h: i64, off: i64, len: i64) -> i64 {
    gpu_buf_from_arr_raw_words(dev, arr_h, off, len)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_gpu_buf_read_to_arr_f64(
    _dev: i64,
    gbuf: i64,
    dst_arr: i64,
    off: i64,
    len: i64,
) -> i64 {
    gpu_buf_read_to_arr_raw_words(gbuf, dst_arr, off, len)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_gpu_buf_read_to_arr_u64(
    _dev: i64,
    gbuf: i64,
    dst_arr: i64,
    off: i64,
    len: i64,
) -> i64 {
    gpu_buf_read_to_arr_raw_words(gbuf, dst_arr, off, len)
}

/// # Safety
/// If `dst_ptr` is non-null, it must be valid for `dst_cap` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_gpu_buf_read_raw(
    _dev: i64,
    gbuf: i64,
    dst_ptr: *mut u8,
    dst_cap: i64,
) -> i64 {
    let Some(bytes) = crate::gpu_compute::gpu_buf_read_bytes(gbuf) else {
        return -1;
    };
    let need = bytes.len() as i64;
    if !dst_ptr.is_null() && dst_cap >= need && need > 0 {
        // SAFETY: Caller verified `dst_ptr` has capacity `dst_cap >= need`.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst_ptr, bytes.len()) };
    }
    need
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_gpu_buf_read_to_buf(_dev: i64, gbuf: i64, dst_buf: i64) -> i64 {
    let Some(bytes) = crate::gpu_compute::gpu_buf_read_bytes(gbuf) else {
        return -1;
    };
    let Ok(mut tbl) = buf_table().lock() else {
        return -1;
    };
    let Some(b) = tbl.get_mut(&dst_buf) else {
        return -1;
    };
    b.extend_from_slice(&bytes);
    bytes.len() as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_gpu_buf_free(gbuf: i64) -> i64 {
    crate::gpu_compute::gpu_buf_free(gbuf)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_gpu_matmul_f32(
    dev: i64,
    c_buf: i64,
    a_buf: i64,
    b_buf: i64,
    m: i64,
    k: i64,
    n: i64,
) -> i64 {
    if m <= 0 || k <= 0 || n <= 0 {
        return 0;
    }
    crate::gpu_compute::gpu_matmul_f32(dev, c_buf, a_buf, b_buf, m as usize, k as usize, n as usize)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_gpu_dot_batch_f32(
    dev: i64,
    out_buf: i64,
    q_buf: i64,
    db_buf: i64,
    n_q: i64,
    n_v: i64,
    dim: i64,
) -> i64 {
    if n_q <= 0 || n_v <= 0 || dim <= 0 {
        return 0;
    }
    crate::gpu_compute::gpu_dot_batch_f32(
        dev,
        out_buf,
        q_buf,
        db_buf,
        n_q as usize,
        n_v as usize,
        dim as usize,
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_gpu_axpy_f32(dev: i64, y_buf: i64, alpha: f64, x_buf: i64, n: i64) -> i64 {
    if n <= 0 {
        return 0;
    }
    crate::gpu_compute::gpu_axpy_f32(dev, y_buf, alpha as f32, x_buf, n as usize)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_gpu_elementwise_f32(
    dev: i64,
    out_buf: i64,
    a_buf: i64,
    b_buf: i64,
    op: i64,
    n: i64,
) -> i64 {
    if n <= 0 {
        return 0;
    }
    crate::gpu_compute::gpu_elementwise_f32(dev, out_buf, a_buf, b_buf, op, n as usize)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_gpu_reduce_sum_f32(_dev: i64, gbuf: i64, n: i64) -> f64 {
    if n <= 0 {
        return 0.0;
    }
    crate::gpu_compute::gpu_reduce_sum_f32(gbuf, n as usize)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_gpu_kernel_wgsl(dev: i64, wgsl_id: i64, _entry_id: i64) -> i64 {
    let wgsl = get_str_cloned(wgsl_id).unwrap_or_default();
    crate::gpu_compute::gpu_kernel_wgsl(dev, &wgsl)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_gpu_dispatch3(
    dev: i64,
    kernel: i64,
    b0: i64,
    b1: i64,
    b2: i64,
    n_elems: i64,
) -> i64 {
    if n_elems <= 0 {
        return 0;
    }
    crate::gpu_compute::gpu_dispatch3(dev, kernel, b0, b1, b2, n_elems as usize)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_gpu_kernel_free(kernel: i64) -> i64 {
    crate::gpu_compute::gpu_kernel_free(kernel)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_gpu_available() -> i64 {
    crate::gpu_compute::gpu_available()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_gpu_sync(dev: i64) -> i64 {
    crate::gpu_compute::gpu_sync(dev)
}

/// # Safety
/// `ptr` must be valid for `len` readable bytes when `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_gpu_buf_upload_raw(
    _dev: i64,
    gbuf: i64,
    ptr: *const u8,
    len: i64,
) -> i64 {
    if len <= 0 || ptr.is_null() {
        return 0;
    }
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
    crate::gpu_compute::gpu_buf_upload_bytes(gbuf, bytes)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_gpu_buf_upload(
    _dev: i64,
    gbuf: i64,
    host_buf: i64,
    host_off: i64,
    nbytes: i64,
) -> i64 {
    if host_off < 0 || nbytes <= 0 {
        return 0;
    }
    let slice = {
        let Ok(bt) = buf_table().lock() else {
            return 0;
        };
        let Some(b) = bt.get(&host_buf) else {
            return 0;
        };
        let start = (host_off as usize).min(b.len());
        let n = (nbytes as usize).min(b.len() - start);
        if n == 0 {
            return 0;
        }
        b[start..start + n].to_vec()
    };
    crate::gpu_compute::gpu_buf_upload_bytes(gbuf, &slice)
}

/// # Safety
/// `dst_ptr` must be valid for `nbytes` writable bytes when `nbytes > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_gpu_buf_download_raw(
    _dev: i64,
    gbuf: i64,
    dst_ptr: *mut u8,
    nbytes: i64,
) -> i64 {
    if nbytes <= 0 || dst_ptr.is_null() {
        return 0;
    }
    let Some(bytes) = crate::gpu_compute::gpu_buf_read_bytes(gbuf) else {
        return 0;
    };
    let take = (nbytes as usize).min(bytes.len());
    if take > 0 {
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst_ptr, take) };
    }
    take as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_gpu_buf_download(
    _dev: i64,
    host_buf: i64,
    host_off: i64,
    gbuf: i64,
    nbytes: i64,
) -> i64 {
    if host_off < 0 || nbytes <= 0 {
        return 0;
    }
    let Some(bytes) = crate::gpu_compute::gpu_buf_read_bytes(gbuf) else {
        return 0;
    };
    let take = (nbytes as usize).min(bytes.len());
    let Ok(mut bt) = buf_table().lock() else {
        return 0;
    };
    let Some(b) = bt.get_mut(&host_buf) else {
        return 0;
    };
    let start = host_off as usize;
    if b.len() < start + take {
        b.resize(start + take, 0);
    }
    b[start..start + take].copy_from_slice(&bytes[..take]);
    take as i64
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn tk_rt_gpu_gemm_f64(
    dev: i64,
    c_gb: i64,
    a_gb: i64,
    b_gb: i64,
    m: i64,
    n: i64,
    k: i64,
    alpha: f64,
    beta: f64,
) -> i64 {
    if m <= 0 || n <= 0 || k <= 0 {
        return 0;
    }
    crate::gpu_compute::gpu_gemm_f64(
        dev, c_gb, a_gb, b_gb, m as usize, n as usize, k as usize, alpha, beta,
    )
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn tk_rt_gpu_gemm_f32(
    dev: i64,
    c_gb: i64,
    a_gb: i64,
    b_gb: i64,
    m: i64,
    n: i64,
    k: i64,
    alpha: f64,
    beta: f64,
) -> i64 {
    if m <= 0 || n <= 0 || k <= 0 {
        return 0;
    }
    crate::gpu_compute::gpu_gemm_f32(
        dev,
        c_gb,
        a_gb,
        b_gb,
        m as usize,
        n as usize,
        k as usize,
        alpha as f32,
        beta as f32,
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_gpu_ewise_f64(
    dev: i64,
    out_gb: i64,
    a_gb: i64,
    b_gb: i64,
    n: i64,
    op: i64,
) -> i64 {
    if n <= 0 {
        return 0;
    }
    crate::gpu_compute::gpu_ewise_f64(dev, out_gb, a_gb, b_gb, n as usize, op)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_gpu_reduce_f64(dev: i64, a_gb: i64, b_gb: i64, n: i64, op: i64) -> f64 {
    if n <= 0 {
        return 0.0;
    }
    crate::gpu_compute::gpu_reduce_f64(dev, a_gb, b_gb, n as usize, op)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_gpu_fft_f64(
    dev: i64,
    out_gb: i64,
    in_gb: i64,
    n: i64,
    inverse: i64,
) -> i64 {
    if n <= 0 {
        return 0;
    }
    crate::gpu_compute::gpu_fft_f64(dev, out_gb, in_gb, n as usize, inverse != 0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_gpu_radix_sort_u64(dev: i64, keys_gb: i64, vals_gb: i64, n: i64) -> i64 {
    if n <= 0 {
        return 0;
    }
    crate::gpu_compute::gpu_radix_sort_u64(dev, keys_gb, vals_gb, n as usize)
}

/// # Safety
/// `bind_ptr` must be valid for `bind_len` readable `i64`s, and `uni_ptr` for `uni_len` readable bytes.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn tk_rt_gpu_dispatch_raw(
    dev: i64,
    kernel: i64,
    bind_ptr: *const i64,
    bind_len: i64,
    uni_ptr: *const u8,
    uni_len: i64,
    gx: i64,
    gy: i64,
    gz: i64,
) -> i64 {
    if bind_len <= 0 || bind_ptr.is_null() || gx <= 0 || gy <= 0 || gz <= 0 {
        return 0;
    }
    let binds = unsafe { std::slice::from_raw_parts(bind_ptr, bind_len as usize) };
    let unis: &[u8] = if uni_len > 0 && !uni_ptr.is_null() {
        unsafe { std::slice::from_raw_parts(uni_ptr, uni_len as usize) }
    } else {
        &[]
    };
    crate::gpu_compute::gpu_dispatch(dev, kernel, binds, unis, gx as u32, gy as u32, gz as u32)
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn tk_rt_gpu_dispatch(
    dev: i64,
    kernel: i64,
    bindings_arr: i64,
    uniform_buf: i64,
    gx: i64,
    gy: i64,
    gz: i64,
) -> i64 {
    if gx <= 0 || gy <= 0 || gz <= 0 {
        return 0;
    }
    let binds = {
        let Ok(at) = arr_table().lock() else {
            return 0;
        };
        let Some(v) = at.get(&bindings_arr) else {
            return 0;
        };
        v.clone()
    };
    let unis = if uniform_buf > 0 {
        buf_table()
            .lock()
            .ok()
            .and_then(|bt| bt.get(&uniform_buf).cloned())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    crate::gpu_compute::gpu_dispatch(dev, kernel, &binds, &unis, gx as u32, gy as u32, gz as u32)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_get(h: i64, idx: i64) -> i64 {
    if idx < 0 {
        return 0;
    }
    arr_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&h)?.get(idx as usize).copied())
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_set(h: i64, idx: i64, val: i64) -> i64 {
    if idx >= 0
        && let Ok(mut t) = arr_table().lock()
        && let Some(v) = t.get_mut(&h)
        && let Some(slot) = v.get_mut(idx as usize)
    {
        *slot = val;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_push(h: i64, val: i64) -> i64 {
    if let Ok(mut t) = arr_table().lock()
        && let Some(v) = t.get_mut(&h)
    {
        v.push(val);
        return v.len() as i64;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_push4(h: i64, v0: i64, v1: i64, v2: i64, v3: i64) -> i64 {
    if let Ok(mut t) = arr_table().lock()
        && let Some(v) = t.get_mut(&h)
    {
        let base = v.len() as i64;
        v.extend_from_slice(&[v0, v1, v2, v3]);
        return base;
    }
    -1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_push5(h: i64, v0: i64, v1: i64, v2: i64, v3: i64, v4: i64) -> i64 {
    if let Ok(mut t) = arr_table().lock()
        && let Some(v) = t.get_mut(&h)
    {
        let base = v.len() as i64;
        v.extend_from_slice(&[v0, v1, v2, v3, v4]);
        return base;
    }
    -1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_alloc_slice(h: i64, n: i64) -> i64 {
    if n < 0 {
        return -1;
    }
    if let Ok(mut t) = arr_table().lock()
        && let Some(v) = t.get_mut(&h)
    {
        let base = v.len() as i64;
        let new_len = v.len().saturating_add(n as usize);
        v.resize(new_len, 0);
        return base;
    }
    -1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_resize(h: i64, new_len: i64) -> i64 {
    if let Ok(mut t) = arr_table().lock()
        && let Some(v) = t.get_mut(&h)
    {
        v.resize(new_len.clamp(0, 1 << 28) as usize, 0);
        return v.len() as i64;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_clear(h: i64) -> i64 {
    if let Ok(mut t) = arr_table().lock()
        && let Some(v) = t.get_mut(&h)
    {
        v.clear();
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_arr_sort(h: i64) -> i64 {
    if let Ok(mut t) = arr_table().lock()
        && let Some(v) = t.get_mut(&h)
    {
        v.sort_unstable();
    }
    0
}

#[cfg(unix)]
#[repr(C)]
struct TkPollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

#[cfg(unix)]
unsafe extern "C" {
    fn poll(fds: *mut TkPollFd, nfds: usize, timeout: i32) -> i32;
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_create_excl(path_id: i64, mode: i64) -> i64 {
    let p = get_str_cloned(path_id).unwrap_or_default();
    let mut opts = std::fs::OpenOptions::new();
    opts.create_new(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode((mode & 0o7777) as u32);
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
    }
    i64::from(opts.open(p).is_ok())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_mkdir_mode(path_id: i64, mode: i64) -> i64 {
    let p = get_str_cloned(path_id).unwrap_or_default();
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut db = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        db.mode((mode & 0o7777) as u32);
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
    }
    i64::from(db.create(p).is_ok())
}

enum NetSock {
    Tcp(Arc<std::net::TcpStream>),
    Listener(std::net::TcpListener),
    Udp(std::net::UdpSocket),
    #[cfg(unix)]
    Unix(Arc<std::os::unix::net::UnixStream>),
}

static NET_SOCK_TABLE: OnceLock<Mutex<HashMap<i64, NetSock>>> = OnceLock::new();
static NEXT_NET_SOCK_ID: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(1000);

fn net_sock_table() -> &'static Mutex<HashMap<i64, NetSock>> {
    NET_SOCK_TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn insert_net_sock(sock: NetSock) -> i64 {
    let id = NEXT_NET_SOCK_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if let Ok(mut tbl) = net_sock_table().lock() {
        tbl.insert(id, sock);
    }
    id
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_is_tty_fd(fd: i64) -> i64 {
    use std::io::IsTerminal as _;
    let is_tty = match fd {
        0 => std::io::stdin().is_terminal(),
        1 => std::io::stdout().is_terminal(),
        2 => std::io::stderr().is_terminal(),
        _ => false,
    };
    i64::from(is_tty)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_net_tcp_set_timeout(fd: i64, timeout_ms: i64) -> i64 {
    let dur = if timeout_ms > 0 {
        Some(std::time::Duration::from_millis(timeout_ms as u64))
    } else {
        None
    };
    if let Ok(tbl) = net_sock_table().lock() {
        match tbl.get(&fd) {
            Some(NetSock::Tcp(s)) => {
                let _ = s.set_read_timeout(dur);
                let _ = s.set_write_timeout(dur);
                return 1;
            }
            #[cfg(unix)]
            Some(NetSock::Unix(s)) => {
                let _ = s.set_read_timeout(dur);
                let _ = s.set_write_timeout(dur);
                return 1;
            }
            _ => {}
        }
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_net_unix_connect(path_id: i64, timeout_ms: i64) -> i64 {
    #[cfg(unix)]
    {
        let p = get_str_cloned(path_id).unwrap_or_default();
        if p.is_empty() || p.contains('\0') {
            return -1;
        }
        let Ok(s) = std::os::unix::net::UnixStream::connect(&p) else {
            return -1;
        };
        if timeout_ms > 0 {
            let dur = Some(std::time::Duration::from_millis(timeout_ms as u64));
            let _ = s.set_read_timeout(dur);
            let _ = s.set_write_timeout(dur);
        }
        insert_net_sock(NetSock::Unix(Arc::new(s)))
    }
    #[cfg(not(unix))]
    {
        let _ = (path_id, timeout_ms);
        -1
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_net_tcp_connect(host_id: i64, port: i64, timeout_ms: i64) -> i64 {
    use std::net::{TcpStream, ToSocketAddrs};
    if !(1..=65535).contains(&port) {
        return -1;
    }
    let host = get_str_cloned(host_id).unwrap_or_default();
    if host.contains('\0') {
        return -1;
    }
    let Ok(addrs) = (host.as_str(), port as u16).to_socket_addrs() else {
        return -1;
    };
    let dur = std::time::Duration::from_millis(if timeout_ms > 0 {
        timeout_ms as u64
    } else {
        5000
    });
    for addr in addrs {
        if let Ok(s) = TcpStream::connect_timeout(&addr, dur) {
            let _ = s.set_nodelay(true);
            if timeout_ms > 0 {
                let _ = s.set_read_timeout(Some(dur));
                let _ = s.set_write_timeout(Some(dur));
            }
            return insert_net_sock(NetSock::Tcp(Arc::new(s)));
        }
    }
    -1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_net_tcp_listen(host_id: i64, port: i64, _backlog: i64) -> i64 {
    use std::net::TcpListener;
    if !(0..=65535).contains(&port) {
        return -1;
    }
    let host = get_str_cloned(host_id).unwrap_or_default();
    if host.contains('\0') {
        return -1;
    }
    let bind_host = if host.is_empty() { "0.0.0.0" } else { &host };
    TcpListener::bind((bind_host, port as u16))
        .map(|l| insert_net_sock(NetSock::Listener(l)))
        .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_net_tcp_accept(listen_fd: i64, timeout_ms: i64) -> i64 {
    let cloned = net_sock_table()
        .lock()
        .ok()
        .and_then(|tbl| match tbl.get(&listen_fd) {
            Some(NetSock::Listener(l)) => l.try_clone().ok(),
            _ => None,
        });
    let Some(l) = cloned else {
        return -1;
    };
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd as _;
        if timeout_ms > 0 {
            let tms = timeout_ms.min(i64::from(i32::MAX)) as i32;
            let mut pfd = TkPollFd {
                fd: l.as_raw_fd(),
                events: 1,
                revents: 0,
            };
            if unsafe { poll(&mut pfd, 1, tms) } <= 0 {
                return -1;
            }
        }
        l.accept()
            .map(|(s, _)| {
                let _ = s.set_nodelay(true);
                insert_net_sock(NetSock::Tcp(Arc::new(s)))
            })
            .unwrap_or(-1)
    }
    #[cfg(not(unix))]
    {
        if timeout_ms > 0 {
            let deadline =
                std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms as u64);
            let _ = l.set_nonblocking(true);
            loop {
                match l.accept() {
                    Ok((s, _)) => {
                        let _ = l.set_nonblocking(false);
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_nodelay(true);
                        return insert_net_sock(NetSock::Tcp(Arc::new(s)));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if std::time::Instant::now() >= deadline {
                            let _ = l.set_nonblocking(false);
                            return -1;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    Err(_) => {
                        let _ = l.set_nonblocking(false);
                        return -1;
                    }
                }
            }
        }
        l.accept()
            .map(|(s, _)| {
                let _ = s.set_nodelay(true);
                insert_net_sock(NetSock::Tcp(Arc::new(s)))
            })
            .unwrap_or(-1)
    }
}

thread_local! {
    static TL_NET_READ_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_net_read_buf(fd: i64, buf_h: i64, max_bytes: i64) -> i64 {
    use std::io::Read as _;
    if buf_h == 0 || max_bytes <= 0 || max_bytes > (64 << 20) {
        return -1;
    }
    let want = max_bytes as usize;
    enum SharedStream {
        Stdin,
        Tcp(Arc<std::net::TcpStream>),
        #[cfg(unix)]
        Unix(Arc<std::os::unix::net::UnixStream>),
    }
    let stream = if fd == 0 {
        SharedStream::Stdin
    } else {
        let Some(s) = net_sock_table()
            .lock()
            .ok()
            .and_then(|tbl| match tbl.get(&fd) {
                Some(NetSock::Tcp(s)) => Some(SharedStream::Tcp(Arc::clone(s))),
                #[cfg(unix)]
                Some(NetSock::Unix(s)) => Some(SharedStream::Unix(Arc::clone(s))),
                _ => None,
            })
        else {
            return -1;
        };
        s
    };
    TL_NET_READ_SCRATCH.with(|cell| {
        let mut tmp = cell.borrow_mut();
        if tmp.len() < want {
            tmp.resize(want, 0);
        }
        let slice = &mut tmp[..want];
        let n = match stream {
            SharedStream::Stdin => std::io::stdin().read(slice).map_or(-1, |n| n as isize),
            SharedStream::Tcp(s) => (&*s).read(slice).map_or(-1, |n| n as isize),
            #[cfg(unix)]
            SharedStream::Unix(s) => (&*s).read(slice).map_or(-1, |n| n as isize),
        };
        if n < 0 {
            return -1;
        }
        if let Ok(mut t) = buf_table().lock()
            && let Some(v) = t.get_mut(&buf_h)
        {
            v.extend_from_slice(&slice[..n as usize]);
            return n as i64;
        }
        -1
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_net_write_buf(fd: i64, buf_h: i64, off: i64, len: i64) -> i64 {
    use std::io::Write as _;
    if buf_h == 0 {
        return -1;
    }
    let Some(chunk) = buf_table().lock().ok().and_then(|t| {
        let v = t.get(&buf_h)?;
        if off < 0 || len <= 0 || off as usize >= v.len() {
            return Some(Vec::new());
        }
        let rem = (len as usize).min(v.len() - off as usize);
        Some(v[off as usize..off as usize + rem].to_vec())
    }) else {
        return -1;
    };
    if chunk.is_empty() {
        return 0;
    }
    enum SharedW {
        Tcp(Arc<std::net::TcpStream>),
        #[cfg(unix)]
        Unix(Arc<std::os::unix::net::UnixStream>),
    }
    let shared = net_sock_table()
        .lock()
        .ok()
        .and_then(|tbl| match tbl.get(&fd) {
            Some(NetSock::Tcp(s)) => Some(SharedW::Tcp(Arc::clone(s))),
            #[cfg(unix)]
            Some(NetSock::Unix(s)) => Some(SharedW::Unix(Arc::clone(s))),
            _ => None,
        });
    let Some(s) = shared else {
        return -1;
    };
    let res = match s {
        SharedW::Tcp(s) => (&*s).write_all(&chunk),
        #[cfg(unix)]
        SharedW::Unix(s) => (&*s).write_all(&chunk),
    };
    match res {
        Ok(()) => chunk.len() as i64,
        Err(_) => -1,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_net_close(fd: i64) -> i64 {
    if let Ok(mut tbl) = net_sock_table().lock() {
        tbl.remove(&fd);
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_net_shutdown_write(fd: i64) -> i64 {
    if let Ok(tbl) = net_sock_table().lock() {
        match tbl.get(&fd) {
            Some(NetSock::Tcp(s)) => {
                let _ = s.shutdown(std::net::Shutdown::Write);
            }
            #[cfg(unix)]
            Some(NetSock::Unix(s)) => {
                let _ = s.shutdown(std::net::Shutdown::Write);
            }
            _ => {}
        }
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_net_udp_socket(ipv6: i64) -> i64 {
    let addr = if ipv6 != 0 { "[::]:0" } else { "0.0.0.0:0" };
    std::net::UdpSocket::bind(addr)
        .map(|s| insert_net_sock(NetSock::Udp(s)))
        .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_net_udp_bind(host_id: i64, port: i64) -> i64 {
    if !(0..=65535).contains(&port) {
        return -1;
    }
    let host = get_str_cloned(host_id).unwrap_or_default();
    if host.contains('\0') {
        return -1;
    }
    let bind_host = if host.is_empty() { "0.0.0.0" } else { &host };
    std::net::UdpSocket::bind((bind_host, port as u16))
        .map(|s| insert_net_sock(NetSock::Udp(s)))
        .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_net_udp_send_to(
    fd: i64,
    host_id: i64,
    port: i64,
    buf_h: i64,
    off: i64,
    len: i64,
) -> i64 {
    if !(1..=65535).contains(&port) || buf_h == 0 || off < 0 || len < 0 {
        return -1;
    }
    let host = get_str_cloned(host_id).unwrap_or_default();
    if host.contains('\0') {
        return -1;
    }
    let Some(chunk) = buf_table().lock().ok().and_then(|t| {
        let v = t.get(&buf_h)?;
        let end = (off as usize).checked_add(len as usize)?;
        (end <= v.len()).then(|| v[off as usize..end].to_vec())
    }) else {
        return -1;
    };
    let cloned = net_sock_table()
        .lock()
        .ok()
        .and_then(|tbl| match tbl.get(&fd) {
            Some(NetSock::Udp(s)) => s.try_clone().ok(),
            _ => None,
        });
    let Some(s) = cloned else {
        return -1;
    };
    s.send_to(&chunk, (host.as_str(), port as u16))
        .map(|n| n as i64)
        .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_net_udp_recv(fd: i64, buf_h: i64, max_bytes: i64, timeout_ms: i64) -> i64 {
    if buf_h == 0 || max_bytes <= 0 || max_bytes > (64 << 20) {
        return -1;
    }
    let cloned = net_sock_table()
        .lock()
        .ok()
        .and_then(|tbl| match tbl.get(&fd) {
            Some(NetSock::Udp(s)) => s.try_clone().ok(),
            _ => None,
        });
    let Some(s) = cloned else {
        return -1;
    };
    #[cfg(unix)]
    if timeout_ms >= 0 {
        use std::os::unix::io::AsRawFd as _;
        let tms = timeout_ms.min(i64::from(i32::MAX)) as i32;
        let mut pfd = TkPollFd {
            fd: s.as_raw_fd(),
            events: 1,
            revents: 0,
        };
        if unsafe { poll(&mut pfd, 1, tms) } <= 0 {
            return -1;
        }
    }
    #[cfg(not(unix))]
    {
        if timeout_ms == 0 {
            let _ = s.set_nonblocking(true);
        } else if timeout_ms > 0 {
            let _ = s.set_nonblocking(false);
            let _ = s.set_read_timeout(Some(std::time::Duration::from_millis(timeout_ms as u64)));
        } else {
            let _ = s.set_nonblocking(false);
            let _ = s.set_read_timeout(None);
        }
    }
    let mut tmp = vec![0u8; max_bytes as usize];
    match s.recv_from(&mut tmp) {
        Ok((n, _)) => {
            if let Ok(mut t) = buf_table().lock()
                && let Some(v) = t.get_mut(&buf_h)
            {
                v.extend_from_slice(&tmp[..n]);
                n as i64
            } else {
                -1
            }
        }
        Err(_) => -1,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_net_poll2(fd1: i64, fd2: i64, timeout_ms: i64) -> i64 {
    #[cfg(not(unix))]
    {
        let _ = (fd1, fd2, timeout_ms);
        return -1;
    }
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd as _;
        let resolve_fd = |h: i64| -> (i32, Option<NetSock>) {
            if h == 0 {
                return (0, None);
            }
            if h < 0 {
                return (-1, None);
            }
            let cloned = net_sock_table()
                .lock()
                .ok()
                .and_then(|tbl| match tbl.get(&h) {
                    Some(NetSock::Tcp(s)) => Some(NetSock::Tcp(Arc::clone(s))),
                    Some(NetSock::Listener(l)) => l.try_clone().ok().map(NetSock::Listener),
                    Some(NetSock::Udp(u)) => u.try_clone().ok().map(NetSock::Udp),
                    Some(NetSock::Unix(u)) => Some(NetSock::Unix(Arc::clone(u))),
                    None => None,
                });
            match cloned {
                Some(NetSock::Tcp(s)) => (s.as_raw_fd(), Some(NetSock::Tcp(s))),
                Some(NetSock::Listener(l)) => (l.as_raw_fd(), Some(NetSock::Listener(l))),
                Some(NetSock::Udp(u)) => (u.as_raw_fd(), Some(NetSock::Udp(u))),
                Some(NetSock::Unix(u)) => (u.as_raw_fd(), Some(NetSock::Unix(u))),
                None => (-1, None),
            }
        };
        let (raw1, _guard1) = resolve_fd(fd1);
        let (raw2, _guard2) = resolve_fd(fd2);
        let mut pfds = [
            TkPollFd {
                fd: raw1,
                events: if raw1 >= 0 { 1 } else { 0 },
                revents: 0,
            },
            TkPollFd {
                fd: raw2,
                events: if raw2 >= 0 { 1 } else { 0 },
                revents: 0,
            },
        ];
        let tms = if timeout_ms < 0 {
            -1
        } else {
            timeout_ms.min(i64::from(i32::MAX)) as i32
        };
        let r = unsafe { poll(pfds.as_mut_ptr(), 2, tms) };
        if r < 0 {
            return -1;
        }
        if r == 0 {
            return 0;
        }
        let mut mask = 0i64;
        if (pfds[0].revents & (1 | 8 | 16)) != 0 {
            mask |= 1;
        }
        if (pfds[1].revents & (1 | 8 | 16)) != 0 {
            mask |= 2;
        }
        mask
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_net_tcp_listen_reuseport(host_id: i64, port: i64, backlog: i64) -> i64 {
    tk_rt_net_tcp_listen(host_id, port, backlog)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_net_set_nonblock(fd: i64, nonblock: i64) -> i64 {
    let nb = nonblock != 0;
    let ok = net_sock_table()
        .lock()
        .ok()
        .is_some_and(|tbl| match tbl.get(&fd) {
            Some(NetSock::Tcp(s)) => s.set_nonblocking(nb).is_ok(),
            Some(NetSock::Listener(l)) => l.set_nonblocking(nb).is_ok(),
            Some(NetSock::Udp(u)) => u.set_nonblocking(nb).is_ok(),
            #[cfg(unix)]
            Some(NetSock::Unix(u)) => u.set_nonblocking(nb).is_ok(),
            None => false,
        });
    i64::from(ok)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_net_tcp_accept_nb(listen_fd: i64) -> i64 {
    let cloned = net_sock_table()
        .lock()
        .ok()
        .and_then(|tbl| match tbl.get(&listen_fd) {
            Some(NetSock::Listener(l)) => l.try_clone().ok(),
            _ => None,
        });
    let Some(l) = cloned else {
        return -1;
    };
    let _ = l.set_nonblocking(true);
    match l.accept() {
        Ok((s, _)) => {
            let _ = s.set_nodelay(true);
            let _ = s.set_nonblocking(true);
            insert_net_sock(NetSock::Tcp(Arc::new(s)))
        }
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => -2,
        Err(_) => -1,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_net_read_buf_nb(fd: i64, buf_h: i64, max_bytes: i64) -> i64 {
    use std::io::Read as _;
    if buf_h == 0 || max_bytes <= 0 || max_bytes > (64 << 20) {
        return -1;
    }
    let want = max_bytes as usize;
    enum SharedStream {
        Tcp(Arc<std::net::TcpStream>),
        #[cfg(unix)]
        Unix(Arc<std::os::unix::net::UnixStream>),
    }
    let Some(stream) = net_sock_table()
        .lock()
        .ok()
        .and_then(|tbl| match tbl.get(&fd) {
            Some(NetSock::Tcp(s)) => Some(SharedStream::Tcp(Arc::clone(s))),
            #[cfg(unix)]
            Some(NetSock::Unix(s)) => Some(SharedStream::Unix(Arc::clone(s))),
            _ => None,
        })
    else {
        return -1;
    };
    TL_NET_READ_SCRATCH.with(|cell| {
        let mut tmp = cell.borrow_mut();
        if tmp.len() < want {
            tmp.resize(want, 0);
        }
        let slice = &mut tmp[..want];
        let res = match stream {
            SharedStream::Tcp(s) => {
                let _ = s.set_nonblocking(true);
                (&*s).read(slice)
            }
            #[cfg(unix)]
            SharedStream::Unix(s) => {
                let _ = s.set_nonblocking(true);
                (&*s).read(slice)
            }
        };
        match res {
            Ok(n) => {
                if let Ok(mut t) = buf_table().lock()
                    && let Some(v) = t.get_mut(&buf_h)
                {
                    v.extend_from_slice(&slice[..n]);
                    return n as i64;
                }
                -1
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => -2,
            Err(_) => -1,
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_net_write_buf_nb(fd: i64, buf_h: i64, off: i64, len: i64) -> i64 {
    use std::io::Write as _;
    if buf_h == 0 {
        return -1;
    }
    let Some(chunk) = buf_table().lock().ok().and_then(|t| {
        let v = t.get(&buf_h)?;
        if off < 0 || len <= 0 || off as usize >= v.len() {
            return Some(Vec::new());
        }
        let rem = (len as usize).min(v.len() - off as usize);
        Some(v[off as usize..off as usize + rem].to_vec())
    }) else {
        return -1;
    };
    if chunk.is_empty() {
        return 0;
    }
    enum SharedW {
        Tcp(Arc<std::net::TcpStream>),
        #[cfg(unix)]
        Unix(Arc<std::os::unix::net::UnixStream>),
    }
    let Some(s) = net_sock_table()
        .lock()
        .ok()
        .and_then(|tbl| match tbl.get(&fd) {
            Some(NetSock::Tcp(s)) => Some(SharedW::Tcp(Arc::clone(s))),
            #[cfg(unix)]
            Some(NetSock::Unix(s)) => Some(SharedW::Unix(Arc::clone(s))),
            _ => None,
        })
    else {
        return -1;
    };
    let res = match s {
        SharedW::Tcp(s) => {
            let _ = s.set_nonblocking(true);
            (&*s).write(&chunk)
        }
        #[cfg(unix)]
        SharedW::Unix(s) => {
            let _ = s.set_nonblocking(true);
            (&*s).write(&chunk)
        }
    };
    match res {
        Ok(n) => n as i64,
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => -2,
        Err(_) => -1,
    }
}

struct JitNetPoller {
    entries: Vec<(i64, i64, i64)>, // (sock_handle, token, events)
}

fn jit_net_pollers() -> &'static Mutex<HashMap<i64, JitNetPoller>> {
    static MAP: OnceLock<Mutex<HashMap<i64, JitNetPoller>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

static NEXT_POLLER_ID: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(1);

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_net_poll_new() -> i64 {
    let id = NEXT_POLLER_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if let Ok(mut m) = jit_net_pollers().lock() {
        m.insert(
            id,
            JitNetPoller {
                entries: Vec::new(),
            },
        );
    }
    id
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_net_poll_add(poller: i64, fd: i64, token: i64, events: i64) -> i64 {
    if fd < 0 {
        return 0;
    }
    let _ = tk_rt_net_set_nonblock(fd, 1);
    if let Ok(mut m) = jit_net_pollers().lock()
        && let Some(p) = m.get_mut(&poller)
    {
        if let Some(e) = p.entries.iter_mut().find(|e| e.0 == fd) {
            e.1 = token;
            e.2 = events;
        } else {
            p.entries.push((fd, token, events));
        }
        return 1;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_net_poll_mod(poller: i64, fd: i64, token: i64, events: i64) -> i64 {
    if let Ok(mut m) = jit_net_pollers().lock()
        && let Some(p) = m.get_mut(&poller)
        && let Some(e) = p.entries.iter_mut().find(|e| e.0 == fd)
    {
        e.1 = token;
        e.2 = events;
        return 1;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_net_poll_del(poller: i64, fd: i64) -> i64 {
    if let Ok(mut m) = jit_net_pollers().lock()
        && let Some(p) = m.get_mut(&poller)
        && let Some(pos) = p.entries.iter().position(|e| e.0 == fd)
    {
        p.entries.swap_remove(pos);
        return 1;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_net_poll_wait(
    poller: i64,
    out_tokens: i64,
    out_events: i64,
    max_events: i64,
    timeout_ms: i64,
) -> i64 {
    let _ = tk_rt_arr_clear(out_tokens);
    let _ = tk_rt_arr_clear(out_events);
    let limit = max_events.clamp(1, 4096) as usize;
    let snapshot: Option<Vec<(i64, i64, i64)>> = jit_net_pollers()
        .lock()
        .ok()
        .and_then(|m| m.get(&poller).map(|p| p.entries.clone()));
    let Some(entries) = snapshot else {
        return -1;
    };
    if entries.is_empty() {
        if timeout_ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(timeout_ms as u64));
        }
        return 0;
    }
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd as _;
        let mut guards: Vec<Option<NetSock>> = Vec::with_capacity(entries.len());
        let mut pfds: Vec<TkPollFd> = Vec::with_capacity(entries.len());
        let mut meta: Vec<i64> = Vec::with_capacity(entries.len());
        for (h, tok, ev) in entries {
            let cloned = net_sock_table()
                .lock()
                .ok()
                .and_then(|tbl| match tbl.get(&h) {
                    Some(NetSock::Tcp(s)) => Some(NetSock::Tcp(Arc::clone(s))),
                    Some(NetSock::Listener(l)) => l.try_clone().ok().map(NetSock::Listener),
                    Some(NetSock::Udp(u)) => u.try_clone().ok().map(NetSock::Udp),
                    Some(NetSock::Unix(u)) => Some(NetSock::Unix(Arc::clone(u))),
                    None => None,
                });
            let raw = match &cloned {
                Some(NetSock::Tcp(s)) => s.as_raw_fd(),
                Some(NetSock::Listener(l)) => l.as_raw_fd(),
                Some(NetSock::Udp(u)) => u.as_raw_fd(),
                Some(NetSock::Unix(u)) => u.as_raw_fd(),
                None => -1,
            };
            let mut pe: i16 = 0;
            if (ev & 1) != 0 {
                pe |= 1; // POLLIN
            }
            if (ev & 2) != 0 {
                pe |= 4; // POLLOUT
            }
            guards.push(cloned);
            pfds.push(TkPollFd {
                fd: raw,
                events: if raw >= 0 { pe } else { 0 },
                revents: 0,
            });
            meta.push(tok);
        }
        let tms = if timeout_ms < 0 {
            -1
        } else {
            timeout_ms.min(i64::from(i32::MAX)) as i32
        };
        let r = unsafe { poll(pfds.as_mut_ptr(), pfds.len(), tms) };
        drop(guards);
        if r < 0 {
            return -1;
        }
        if r == 0 {
            return 0;
        }
        let mut count = 0usize;
        for (idx, pfd) in pfds.iter().enumerate() {
            if pfd.revents != 0 {
                let mut mask = 0i64;
                if (pfd.revents & 1) != 0 {
                    mask |= 1;
                }
                if (pfd.revents & 4) != 0 {
                    mask |= 2;
                }
                if (pfd.revents & (8 | 16 | 32)) != 0 {
                    mask |= 4;
                }
                let _ = tk_rt_arr_push(out_tokens, meta[idx]);
                let _ = tk_rt_arr_push(out_events, mask);
                count += 1;
                if count >= limit {
                    break;
                }
            }
        }
        count as i64
    }
    #[cfg(not(unix))]
    {
        let _ = (limit, timeout_ms);
        -1
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_net_poll_free(poller: i64) -> i64 {
    i64::from(
        jit_net_pollers()
            .lock()
            .ok()
            .and_then(|mut m| m.remove(&poller))
            .is_some(),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_net_peer_ip(fd: i64) -> i64 {
    let ip = net_sock_table()
        .lock()
        .ok()
        .and_then(|tbl| match tbl.get(&fd) {
            Some(NetSock::Tcp(s)) => s.peer_addr().ok().map(|a| a.ip().to_string()),
            _ => None,
        })
        .unwrap_or_else(|| "-".to_string());
    insert_str(ip)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_time_mono_us() -> i64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let base = START.get_or_init(std::time::Instant::now);
    base.elapsed().as_micros() as i64
}

// ============================================================================
// Post-Quantum / SSH Crypto & Streaming mTLS JIT Parity Wrappers
// ============================================================================

fn jit_buf_clone(h: i64) -> Option<Vec<u8>> {
    buf_table().lock().ok()?.get(&h).cloned()
}

fn jit_buf_append(h: i64, bytes: &[u8]) -> bool {
    let Ok(mut tbl) = buf_table().lock() else {
        return false;
    };
    let Some(v) = tbl.get_mut(&h) else {
        return false;
    };
    v.extend_from_slice(bytes);
    true
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_crypto_random_buf(out_h: i64, nbytes: i64) -> i64 {
    if !(0..=(64 << 20)).contains(&nbytes) {
        return 0;
    }
    let mut tmp = vec![0u8; nbytes as usize];
    if !tektite_runtime_core::crypto_pq_ssh::fill_os_random(&mut tmp) {
        return 0;
    }
    i64::from(jit_buf_append(out_h, &tmp))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_crypto_ct_eq_buf(a_h: i64, b_h: i64) -> i64 {
    let (Some(a), Some(b)) = (jit_buf_clone(a_h), jit_buf_clone(b_h)) else {
        return 0;
    };
    i64::from(tektite_runtime_core::crypto_pq_ssh::ct_eq(&a, &b))
}

#[inline]
unsafe fn full_raw_slice<'a>(ptr: *const u8, len: i64) -> Option<&'a [u8]> {
    if !(0..=(1 << 28)).contains(&len) {
        return None;
    }
    if len == 0 {
        return Some(&[]);
    }
    if ptr.is_null() {
        return None;
    }
    Some(unsafe { std::slice::from_raw_parts(ptr, len as usize) })
}

#[inline]
unsafe fn full_raw_slice_mut<'a>(ptr: *mut u8, len: i64) -> Option<&'a mut [u8]> {
    if !(0..=(1 << 28)).contains(&len) {
        return None;
    }
    if len == 0 {
        return Some(&mut []);
    }
    if ptr.is_null() {
        return None;
    }
    Some(unsafe { std::slice::from_raw_parts_mut(ptr, len as usize) })
}

/// # Safety
/// Caller must pass valid non-overlapping pointers for the declared byte lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_crypto_random_raw(dst: *mut u8, nbytes: i64) -> i64 {
    let Some(out) = (unsafe { full_raw_slice_mut(dst, nbytes) }) else {
        return 0;
    };
    i64::from(tektite_runtime_core::crypto_pq_ssh::fill_os_random(out))
}

/// # Safety
/// Caller must pass valid non-overlapping pointers for the declared byte lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_crypto_ct_eq_raw(
    a_ptr: *const u8,
    a_len: i64,
    b_ptr: *const u8,
    b_len: i64,
) -> i64 {
    let (Some(a), Some(b)) = (unsafe { full_raw_slice(a_ptr, a_len) }, unsafe {
        full_raw_slice(b_ptr, b_len)
    }) else {
        return 0;
    };
    i64::from(tektite_runtime_core::crypto_pq_ssh::ct_eq(a, b))
}

/// # Safety
/// Caller must pass valid non-overlapping pointers for the declared byte lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_crypto_sha256_raw(
    src: *const u8,
    src_len: i64,
    dst: *mut u8,
) -> i64 {
    let (Some(inp), Some(out)) = (unsafe { full_raw_slice(src, src_len) }, unsafe {
        full_raw_slice_mut(dst, 32)
    }) else {
        return 0;
    };
    let digest = ring::digest::digest(&ring::digest::SHA256, inp);
    out.copy_from_slice(digest.as_ref());
    32
}

/// # Safety
/// Caller must pass valid non-overlapping pointers for the declared byte lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_crypto_sha512_raw(
    src: *const u8,
    src_len: i64,
    dst: *mut u8,
) -> i64 {
    let (Some(inp), Some(out)) = (unsafe { full_raw_slice(src, src_len) }, unsafe {
        full_raw_slice_mut(dst, 64)
    }) else {
        return 0;
    };
    let digest = ring::digest::digest(&ring::digest::SHA512, inp);
    out.copy_from_slice(digest.as_ref());
    64
}

/// # Safety
/// Caller must pass valid non-overlapping pointers for the declared byte lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_crypto_sha3_256_raw(
    src: *const u8,
    src_len: i64,
    dst: *mut u8,
) -> i64 {
    let (Some(inp), Some(out)) = (unsafe { full_raw_slice(src, src_len) }, unsafe {
        full_raw_slice_mut(dst, 32)
    }) else {
        return 0;
    };
    out.copy_from_slice(&tektite_runtime_core::crypto_pq_ssh::sha3_256(inp));
    32
}

/// # Safety
/// Caller must pass valid non-overlapping pointers for the declared byte lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_crypto_hmac_sha256_raw(
    key: *const u8,
    key_len: i64,
    msg: *const u8,
    msg_len: i64,
    dst: *mut u8,
) -> i64 {
    let (Some(k), Some(m), Some(out)) = (
        unsafe { full_raw_slice(key, key_len) },
        unsafe { full_raw_slice(msg, msg_len) },
        unsafe { full_raw_slice_mut(dst, 32) },
    ) else {
        return 0;
    };
    let rk = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, k);
    let tag = ring::hmac::sign(&rk, m);
    out.copy_from_slice(tag.as_ref());
    32
}

/// # Safety
/// Caller must pass valid non-overlapping pointers for the declared byte lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_crypto_x25519_keygen_raw(sk_dst: *mut u8, pk_dst: *mut u8) -> i64 {
    let (Some(sk_out), Some(pk_out)) = (unsafe { full_raw_slice_mut(sk_dst, 32) }, unsafe {
        full_raw_slice_mut(pk_dst, 32)
    }) else {
        return 0;
    };
    let Some((mut sk, pk)) = tektite_runtime_core::crypto_pq_ssh::x25519_keygen() else {
        return 0;
    };
    sk_out.copy_from_slice(&sk);
    pk_out.copy_from_slice(&pk);
    tektite_runtime_core::crypto_pq_ssh::zeroize_bytes(&mut sk);
    1
}

/// # Safety
/// Caller must pass valid non-overlapping pointers for the declared byte lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_crypto_x25519_public_raw(
    sk_ptr: *const u8,
    sk_len: i64,
    pk_dst: *mut u8,
) -> i64 {
    if sk_len != 32 {
        return 0;
    }
    let (Some(sk_s), Some(pk_out)) = (unsafe { full_raw_slice(sk_ptr, 32) }, unsafe {
        full_raw_slice_mut(pk_dst, 32)
    }) else {
        return 0;
    };
    let Ok(sk): Result<[u8; 32], _> = sk_s.try_into() else {
        return 0;
    };
    pk_out.copy_from_slice(&tektite_runtime_core::crypto_pq_ssh::x25519_public_key(&sk));
    1
}

/// # Safety
/// Caller must pass valid non-overlapping pointers for the declared byte lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_crypto_x25519_dh_raw(
    sk_ptr: *const u8,
    sk_len: i64,
    pk_ptr: *const u8,
    pk_len: i64,
    ss_dst: *mut u8,
) -> i64 {
    if sk_len != 32 || pk_len != 32 {
        return 0;
    }
    let (Some(sk_s), Some(pk_s), Some(ss_out)) = (
        unsafe { full_raw_slice(sk_ptr, 32) },
        unsafe { full_raw_slice(pk_ptr, 32) },
        unsafe { full_raw_slice_mut(ss_dst, 32) },
    ) else {
        return 0;
    };
    let (Ok(sk), Ok(pk)): (Result<[u8; 32], _>, Result<[u8; 32], _>) =
        (sk_s.try_into(), pk_s.try_into())
    else {
        return 0;
    };
    let Some(mut ss) = tektite_runtime_core::crypto_pq_ssh::x25519_dh(&sk, &pk) else {
        return 0;
    };
    ss_out.copy_from_slice(&ss);
    tektite_runtime_core::crypto_pq_ssh::zeroize_bytes(&mut ss);
    1
}

/// # Safety
/// Caller must pass valid non-overlapping pointers for the declared byte lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_crypto_mlkem768_keygen_raw(dk_dst: *mut u8, ek_dst: *mut u8) -> i64 {
    let (Some(dk_out), Some(ek_out)) = (
        unsafe {
            full_raw_slice_mut(
                dk_dst,
                tektite_runtime_core::crypto_pq_ssh::MLKEM768_DK_LEN as i64,
            )
        },
        unsafe {
            full_raw_slice_mut(
                ek_dst,
                tektite_runtime_core::crypto_pq_ssh::MLKEM768_EK_LEN as i64,
            )
        },
    ) else {
        return 0;
    };
    let Some((mut dk, ek)) = tektite_runtime_core::crypto_pq_ssh::mlkem768_keygen() else {
        return 0;
    };
    dk_out.copy_from_slice(&dk);
    ek_out.copy_from_slice(&ek);
    tektite_runtime_core::crypto_pq_ssh::zeroize_bytes(&mut dk);
    1
}

/// # Safety
/// Caller must pass valid non-overlapping pointers for the declared byte lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_crypto_mlkem768_encaps_raw(
    ek_ptr: *const u8,
    ek_len: i64,
    ct_dst: *mut u8,
    ss_dst: *mut u8,
) -> i64 {
    if ek_len != tektite_runtime_core::crypto_pq_ssh::MLKEM768_EK_LEN as i64 {
        return 0;
    }
    let (Some(ek_s), Some(ct_out), Some(ss_out)) = (
        unsafe { full_raw_slice(ek_ptr, ek_len) },
        unsafe {
            full_raw_slice_mut(
                ct_dst,
                tektite_runtime_core::crypto_pq_ssh::MLKEM768_CT_LEN as i64,
            )
        },
        unsafe {
            full_raw_slice_mut(
                ss_dst,
                tektite_runtime_core::crypto_pq_ssh::MLKEM768_SS_LEN as i64,
            )
        },
    ) else {
        return 0;
    };
    let Ok(ek): Result<[u8; tektite_runtime_core::crypto_pq_ssh::MLKEM768_EK_LEN], _> =
        ek_s.try_into()
    else {
        return 0;
    };
    let Some((ct, mut ss)) = tektite_runtime_core::crypto_pq_ssh::mlkem768_encaps(&ek) else {
        return 0;
    };
    ct_out.copy_from_slice(&ct);
    ss_out.copy_from_slice(&ss);
    tektite_runtime_core::crypto_pq_ssh::zeroize_bytes(&mut ss);
    1
}

/// # Safety
/// Caller must pass valid non-overlapping pointers for the declared byte lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_crypto_mlkem768_decaps_raw(
    dk_ptr: *const u8,
    dk_len: i64,
    ct_ptr: *const u8,
    ct_len: i64,
    ss_dst: *mut u8,
) -> i64 {
    if dk_len != tektite_runtime_core::crypto_pq_ssh::MLKEM768_DK_LEN as i64
        || ct_len != tektite_runtime_core::crypto_pq_ssh::MLKEM768_CT_LEN as i64
    {
        return 0;
    }
    let (Some(dk_s), Some(ct_s), Some(ss_out)) = (
        unsafe { full_raw_slice(dk_ptr, dk_len) },
        unsafe { full_raw_slice(ct_ptr, ct_len) },
        unsafe {
            full_raw_slice_mut(
                ss_dst,
                tektite_runtime_core::crypto_pq_ssh::MLKEM768_SS_LEN as i64,
            )
        },
    ) else {
        return 0;
    };
    let (Ok(dk), Ok(ct)): (
        Result<[u8; tektite_runtime_core::crypto_pq_ssh::MLKEM768_DK_LEN], _>,
        Result<[u8; tektite_runtime_core::crypto_pq_ssh::MLKEM768_CT_LEN], _>,
    ) = (dk_s.try_into(), ct_s.try_into()) else {
        return 0;
    };
    let Some(mut ss) = tektite_runtime_core::crypto_pq_ssh::mlkem768_decaps_internal(&dk, &ct)
    else {
        return 0;
    };
    ss_out.copy_from_slice(&ss);
    tektite_runtime_core::crypto_pq_ssh::zeroize_bytes(&mut ss);
    1
}

/// # Safety
/// Caller must pass valid non-overlapping pointers for the declared byte lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_crypto_ed25519_keygen_raw(
    seed_dst: *mut u8,
    pk_dst: *mut u8,
) -> i64 {
    let (Some(seed_out), Some(pk_out)) = (unsafe { full_raw_slice_mut(seed_dst, 32) }, unsafe {
        full_raw_slice_mut(pk_dst, 32)
    }) else {
        return 0;
    };
    let mut seed = [0u8; 32];
    if !tektite_runtime_core::crypto_pq_ssh::fill_os_random(&mut seed) {
        return 0;
    }
    let pk = tektite_runtime_core::crypto_kdf_ed25519::ed25519_public_key(&seed);
    seed_out.copy_from_slice(&seed);
    pk_out.copy_from_slice(&pk);
    tektite_runtime_core::crypto_pq_ssh::zeroize_bytes(&mut seed);
    1
}

/// # Safety
/// Caller must pass valid non-overlapping pointers for the declared byte lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_crypto_ed25519_public_raw(
    seed_ptr: *const u8,
    seed_len: i64,
    pk_dst: *mut u8,
) -> i64 {
    if seed_len != 32 {
        return 0;
    }
    let (Some(s), Some(pk_out)) = (unsafe { full_raw_slice(seed_ptr, 32) }, unsafe {
        full_raw_slice_mut(pk_dst, 32)
    }) else {
        return 0;
    };
    let Ok(seed): Result<[u8; 32], _> = s.try_into() else {
        return 0;
    };
    pk_out.copy_from_slice(&tektite_runtime_core::crypto_kdf_ed25519::ed25519_public_key(&seed));
    1
}

/// # Safety
/// Caller must pass valid non-overlapping pointers for the declared byte lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_crypto_ed25519_sign_raw(
    seed_ptr: *const u8,
    seed_len: i64,
    msg_ptr: *const u8,
    msg_len: i64,
    sig_dst: *mut u8,
) -> i64 {
    if seed_len != 32 {
        return 0;
    }
    let (Some(s), Some(m), Some(sig_out)) = (
        unsafe { full_raw_slice(seed_ptr, 32) },
        unsafe { full_raw_slice(msg_ptr, msg_len) },
        unsafe { full_raw_slice_mut(sig_dst, 64) },
    ) else {
        return 0;
    };
    let Ok(seed): Result<[u8; 32], _> = s.try_into() else {
        return 0;
    };
    sig_out.copy_from_slice(&tektite_runtime_core::crypto_kdf_ed25519::ed25519_sign(
        &seed, m,
    ));
    1
}

/// # Safety
/// Caller must pass valid non-overlapping pointers for the declared byte lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_crypto_ed25519_verify_raw(
    pk_ptr: *const u8,
    pk_len: i64,
    msg_ptr: *const u8,
    msg_len: i64,
    sig_ptr: *const u8,
    sig_len: i64,
) -> i64 {
    if pk_len != 32 || sig_len != 64 {
        return 0;
    }
    let (Some(p), Some(m), Some(sg)) = (
        unsafe { full_raw_slice(pk_ptr, 32) },
        unsafe { full_raw_slice(msg_ptr, msg_len) },
        unsafe { full_raw_slice(sig_ptr, 64) },
    ) else {
        return 0;
    };
    let (Ok(pk), Ok(sig)): (Result<[u8; 32], _>, Result<[u8; 64], _>) =
        (p.try_into(), sg.try_into())
    else {
        return 0;
    };
    i64::from(tektite_runtime_core::crypto_kdf_ed25519::ed25519_verify(
        &pk, m, &sig,
    ))
}

/// # Safety
/// Caller must pass valid non-overlapping pointers for the declared byte lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_crypto_p256_verify_raw(
    pk_ptr: *const u8,
    pk_len: i64,
    msg_ptr: *const u8,
    msg_len: i64,
    sig_ptr: *const u8,
    sig_len: i64,
) -> i64 {
    let (Some(p), Some(m), Some(sg)) = (
        unsafe { full_raw_slice(pk_ptr, pk_len) },
        unsafe { full_raw_slice(msg_ptr, msg_len) },
        unsafe { full_raw_slice(sig_ptr, sig_len) },
    ) else {
        return 0;
    };
    i64::from(tektite_runtime_core::webauthn_p256::p256_verify(p, m, sg))
}

/// # Safety
/// Caller must pass valid non-overlapping pointers for the declared byte lengths.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn tk_rt_crypto_aead_seal_raw(
    alg: i64,
    key_ptr: *const u8,
    key_len: i64,
    nonce_ptr: *const u8,
    nonce_len: i64,
    aad_ptr: *const u8,
    aad_len: i64,
    pt_ptr: *const u8,
    pt_len: i64,
    ct_dst: *mut u8,
) -> i64 {
    if key_len != 32 || nonce_len != 12 || pt_len < 0 {
        return 0;
    }
    let (Some(k_s), Some(n_s), Some(aad), Some(pt), Some(ct_out)) = (
        unsafe { full_raw_slice(key_ptr, 32) },
        unsafe { full_raw_slice(nonce_ptr, 12) },
        unsafe { full_raw_slice(aad_ptr, aad_len) },
        unsafe { full_raw_slice(pt_ptr, pt_len) },
        unsafe { full_raw_slice_mut(ct_dst, pt_len + 16) },
    ) else {
        return 0;
    };
    let (Ok(key), Ok(nonce)): (Result<[u8; 32], _>, Result<[u8; 12], _>) =
        (k_s.try_into(), n_s.try_into())
    else {
        return 0;
    };
    let sealed = match alg {
        0 => tektite_runtime_core::crypto_pq_ssh::chacha20_poly1305_seal(&key, &nonce, aad, pt),
        1 => tektite_runtime_core::crypto_pq_ssh::aes256_gcm_seal(&key, &nonce, aad, pt),
        _ => return 0,
    };
    if sealed.len() != ct_out.len() {
        return 0;
    }
    ct_out.copy_from_slice(&sealed);
    1
}

/// # Safety
/// Caller must pass valid non-overlapping pointers for the declared byte lengths.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn tk_rt_crypto_aead_open_raw(
    alg: i64,
    key_ptr: *const u8,
    key_len: i64,
    nonce_ptr: *const u8,
    nonce_len: i64,
    aad_ptr: *const u8,
    aad_len: i64,
    ct_ptr: *const u8,
    ct_len: i64,
    pt_dst: *mut u8,
) -> i64 {
    if key_len != 32 || nonce_len != 12 || ct_len < 16 {
        return 0;
    }
    let (Some(k_s), Some(n_s), Some(aad), Some(ct), Some(pt_out)) = (
        unsafe { full_raw_slice(key_ptr, 32) },
        unsafe { full_raw_slice(nonce_ptr, 12) },
        unsafe { full_raw_slice(aad_ptr, aad_len) },
        unsafe { full_raw_slice(ct_ptr, ct_len) },
        unsafe { full_raw_slice_mut(pt_dst, ct_len - 16) },
    ) else {
        return 0;
    };
    let (Ok(key), Ok(nonce)): (Result<[u8; 32], _>, Result<[u8; 12], _>) =
        (k_s.try_into(), n_s.try_into())
    else {
        return 0;
    };
    let opened = match alg {
        0 => tektite_runtime_core::crypto_pq_ssh::chacha20_poly1305_open(&key, &nonce, aad, ct),
        1 => tektite_runtime_core::crypto_pq_ssh::aes256_gcm_open(&key, &nonce, aad, ct),
        _ => return 0,
    };
    let Some(pt) = opened else {
        return 0;
    };
    if pt.len() != pt_out.len() {
        return 0;
    }
    pt_out.copy_from_slice(&pt);
    1
}

/// # Safety
/// Caller must pass valid non-overlapping pointers for the declared byte lengths.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn tk_rt_crypto_chacha20_xor_raw(
    key_ptr: *const u8,
    key_len: i64,
    nonce_ptr: *const u8,
    nonce_len: i64,
    counter: i64,
    in_ptr: *const u8,
    in_len: i64,
    out_dst: *mut u8,
) -> i64 {
    if key_len != 32 || nonce_len != 12 || in_len < 0 {
        return 0;
    }
    let (Some(k_s), Some(n_s), Some(inp), Some(out)) = (
        unsafe { full_raw_slice(key_ptr, 32) },
        unsafe { full_raw_slice(nonce_ptr, 12) },
        unsafe { full_raw_slice(in_ptr, in_len) },
        unsafe { full_raw_slice_mut(out_dst, in_len) },
    ) else {
        return 0;
    };
    let (Ok(key), Ok(nonce)): (Result<[u8; 32], _>, Result<[u8; 12], _>) =
        (k_s.try_into(), n_s.try_into())
    else {
        return 0;
    };
    let res = tektite_runtime_core::crypto_pq_ssh::chacha20_xor(&key, &nonce, counter as u32, inp);
    out.copy_from_slice(&res);
    1
}

/// # Safety
/// Caller must pass valid non-overlapping pointers for the declared byte lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_crypto_poly1305_mac_raw(
    key_ptr: *const u8,
    key_len: i64,
    msg_ptr: *const u8,
    msg_len: i64,
    tag_dst: *mut u8,
) -> i64 {
    if key_len != 32 {
        return 0;
    }
    let (Some(k_s), Some(m), Some(tag_out)) = (
        unsafe { full_raw_slice(key_ptr, 32) },
        unsafe { full_raw_slice(msg_ptr, msg_len) },
        unsafe { full_raw_slice_mut(tag_dst, 16) },
    ) else {
        return 0;
    };
    let Ok(key): Result<[u8; 32], _> = k_s.try_into() else {
        return 0;
    };
    tag_out.copy_from_slice(&tektite_runtime_core::crypto_pq_ssh::poly1305_mac(&key, m));
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tls_connect(
    host_id: i64,
    port: i64,
    ca_id: i64,
    cert_id: i64,
    key_id: i64,
    timeout_ms: i64,
) -> i64 {
    tk_rt_tls_connect_jit(host_id, port, ca_id, cert_id, key_id, timeout_ms)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tls_set_timeout(handle: i64, timeout_ms: i64) -> i64 {
    tk_rt_tls_set_timeout_jit(handle, timeout_ms)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tls_kx_group(handle: i64) -> i64 {
    tk_rt_tls_kx_group_jit(handle)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tls_close(handle: i64) -> i64 {
    tk_rt_tls_close_jit(handle)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tls_last_error() -> i64 {
    tk_rt_tls_last_error_jit()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tls_fd(handle: i64) -> i64 {
    tk_rt_tls_fd_jit(handle)
}

/// # Safety
/// Caller must pass valid non-overlapping pointers for the declared byte lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_tls_write_raw(handle: i64, src: *const u8, len: i64) -> i64 {
    let Some(data) = (unsafe { full_raw_slice(src, len) }) else {
        return -1;
    };
    tektite_runtime_core::tls_client::tls_write_raw(handle, data)
}

/// # Safety
/// Caller must pass valid non-overlapping pointers for the declared byte lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_tls_read_raw(handle: i64, dst: *mut u8, cap: i64) -> i64 {
    let Some(out) = (unsafe { full_raw_slice_mut(dst, cap) }) else {
        return -1;
    };
    tektite_runtime_core::tls_client::tls_read_raw(handle, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_crypto_sha256_buf(in_h: i64, out_h: i64) -> i64 {
    let Some(inp) = jit_buf_clone(in_h) else {
        return 0;
    };
    let d = ring::digest::digest(&ring::digest::SHA256, &inp);
    if jit_buf_append(out_h, d.as_ref()) {
        32
    } else {
        0
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_crypto_sha256_range(in_h: i64, off: i64, len: i64, out_h: i64) -> i64 {
    if off < 0 || len < 0 {
        return 0;
    }
    let Some(inp) = jit_buf_clone(in_h) else {
        return 0;
    };
    let st = (off as usize).min(inp.len());
    let n = (len as usize).min(inp.len() - st);
    let d = ring::digest::digest(&ring::digest::SHA256, &inp[st..st + n]);
    if jit_buf_append(out_h, d.as_ref()) {
        32
    } else {
        0
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_sha256_hex_range(in_h: i64, off: i64, len: i64, out_h: i64) -> i64 {
    if off < 0 || len < 0 {
        return 0;
    }
    let Some(inp) = jit_buf_clone(in_h) else {
        return 0;
    };
    let st = (off as usize).min(inp.len());
    let n = (len as usize).min(inp.len() - st);
    let d = ring::digest::digest(&ring::digest::SHA256, &inp[st..st + n]);
    const HX: &[u8; 16] = b"0123456789abcdef";
    let mut hex = [0u8; 64];
    for (i, &b) in d.as_ref().iter().enumerate() {
        hex[i * 2] = HX[(b >> 4) as usize];
        hex[i * 2 + 1] = HX[(b & 15) as usize];
    }
    if jit_buf_append(out_h, &hex) { 64 } else { 0 }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_crypto_hmac_sha256_range(
    key_h: i64,
    koff: i64,
    klen: i64,
    msg_h: i64,
    moff: i64,
    mlen: i64,
    out_h: i64,
) -> i64 {
    if koff < 0 || klen < 0 || moff < 0 || mlen < 0 {
        return 0;
    }
    let (Some(kb), Some(mb)) = (jit_buf_clone(key_h), jit_buf_clone(msg_h)) else {
        return 0;
    };
    let kst = (koff as usize).min(kb.len());
    let kn = (klen as usize).min(kb.len() - kst);
    let mst = (moff as usize).min(mb.len());
    let mn = (mlen as usize).min(mb.len() - mst);
    let rk = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &kb[kst..kst + kn]);
    let tag = ring::hmac::sign(&rk, &mb[mst..mst + mn]);
    if jit_buf_append(out_h, tag.as_ref()) {
        32
    } else {
        0
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_crypto_sha512_buf(in_h: i64, out_h: i64) -> i64 {
    let Some(inp) = jit_buf_clone(in_h) else {
        return 0;
    };
    let d = tektite_runtime_core::crypto_kdf_ed25519::sha512_bytes(&inp);
    if jit_buf_append(out_h, &d) { 64 } else { 0 }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_crypto_sha3_256_buf(in_h: i64, out_h: i64) -> i64 {
    let Some(inp) = jit_buf_clone(in_h) else {
        return 0;
    };
    let d = tektite_runtime_core::crypto_pq_ssh::sha3_256(&inp);
    if jit_buf_append(out_h, &d) { 32 } else { 0 }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_crypto_hmac_sha256_buf(key_h: i64, msg_h: i64, out_h: i64) -> i64 {
    let (Some(k), Some(m)) = (jit_buf_clone(key_h), jit_buf_clone(msg_h)) else {
        return 0;
    };
    let mac = tektite_runtime_core::crypto_pq_ssh::hmac_sha256_raw(&k, &m);
    if jit_buf_append(out_h, &mac) { 32 } else { 0 }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_crypto_x25519_keygen(sk_h: i64, pk_h: i64) -> i64 {
    let Some((mut sk, pk)) = tektite_runtime_core::crypto_pq_ssh::x25519_keygen() else {
        return 0;
    };
    let ok = jit_buf_append(sk_h, &sk) && jit_buf_append(pk_h, &pk);
    tektite_runtime_core::crypto_pq_ssh::zeroize_bytes(&mut sk);
    i64::from(ok)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_crypto_x25519_public(sk_h: i64, pk_h: i64) -> i64 {
    let Some(mut sk_v) = jit_buf_clone(sk_h) else {
        return 0;
    };
    if sk_v.len() != 32 {
        tektite_runtime_core::crypto_pq_ssh::zeroize_bytes(&mut sk_v);
        return 0;
    }
    let mut sk = [0u8; 32];
    sk.copy_from_slice(&sk_v);
    tektite_runtime_core::crypto_pq_ssh::zeroize_bytes(&mut sk_v);
    let pk = tektite_runtime_core::crypto_pq_ssh::x25519_public_key(&sk);
    tektite_runtime_core::crypto_pq_ssh::zeroize_bytes(&mut sk);
    i64::from(jit_buf_append(pk_h, &pk))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_crypto_x25519_dh(sk_h: i64, peer_pk_h: i64, ss_h: i64) -> i64 {
    let (Some(mut sk_v), Some(pk_v)) = (jit_buf_clone(sk_h), jit_buf_clone(peer_pk_h)) else {
        return 0;
    };
    if sk_v.len() != 32 || pk_v.len() != 32 {
        tektite_runtime_core::crypto_pq_ssh::zeroize_bytes(&mut sk_v);
        return 0;
    }
    let mut sk = [0u8; 32];
    sk.copy_from_slice(&sk_v);
    tektite_runtime_core::crypto_pq_ssh::zeroize_bytes(&mut sk_v);
    let Ok(pk): Result<[u8; 32], _> = pk_v.try_into() else {
        tektite_runtime_core::crypto_pq_ssh::zeroize_bytes(&mut sk);
        return 0;
    };
    let ss_opt = tektite_runtime_core::crypto_pq_ssh::x25519_dh(&sk, &pk);
    tektite_runtime_core::crypto_pq_ssh::zeroize_bytes(&mut sk);
    let Some(mut ss) = ss_opt else {
        return 0;
    };
    let ok = jit_buf_append(ss_h, &ss);
    tektite_runtime_core::crypto_pq_ssh::zeroize_bytes(&mut ss);
    i64::from(ok)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_crypto_mlkem768_keygen(dk_h: i64, ek_h: i64) -> i64 {
    let Some((mut dk, ek)) = tektite_runtime_core::crypto_pq_ssh::mlkem768_keygen() else {
        return 0;
    };
    let ok = jit_buf_append(dk_h, &dk) && jit_buf_append(ek_h, &ek);
    tektite_runtime_core::crypto_pq_ssh::zeroize_bytes(&mut dk);
    i64::from(ok)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_crypto_mlkem768_encaps(ek_h: i64, ct_h: i64, ss_h: i64) -> i64 {
    let Some(ek_v) = jit_buf_clone(ek_h) else {
        return 0;
    };
    let Ok(ek): Result<[u8; tektite_runtime_core::crypto_pq_ssh::MLKEM768_EK_LEN], _> =
        ek_v.try_into()
    else {
        return 0;
    };
    let Some((ct, mut ss)) = tektite_runtime_core::crypto_pq_ssh::mlkem768_encaps(&ek) else {
        return 0;
    };
    let ok = jit_buf_append(ct_h, &ct) && jit_buf_append(ss_h, &ss);
    tektite_runtime_core::crypto_pq_ssh::zeroize_bytes(&mut ss);
    i64::from(ok)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_crypto_mlkem768_decaps(dk_h: i64, ct_h: i64, ss_h: i64) -> i64 {
    let (Some(mut dk_v), Some(ct_v)) = (jit_buf_clone(dk_h), jit_buf_clone(ct_h)) else {
        return 0;
    };
    if dk_v.len() != tektite_runtime_core::crypto_pq_ssh::MLKEM768_DK_LEN
        || ct_v.len() != tektite_runtime_core::crypto_pq_ssh::MLKEM768_CT_LEN
    {
        tektite_runtime_core::crypto_pq_ssh::zeroize_bytes(&mut dk_v);
        return 0;
    }
    let mut dk = [0u8; tektite_runtime_core::crypto_pq_ssh::MLKEM768_DK_LEN];
    dk.copy_from_slice(&dk_v);
    tektite_runtime_core::crypto_pq_ssh::zeroize_bytes(&mut dk_v);
    let Ok(ct): Result<[u8; tektite_runtime_core::crypto_pq_ssh::MLKEM768_CT_LEN], _> =
        ct_v.try_into()
    else {
        tektite_runtime_core::crypto_pq_ssh::zeroize_bytes(&mut dk);
        return 0;
    };
    let ss_opt = tektite_runtime_core::crypto_pq_ssh::mlkem768_decaps_internal(&dk, &ct);
    tektite_runtime_core::crypto_pq_ssh::zeroize_bytes(&mut dk);
    let Some(mut ss) = ss_opt else {
        return 0;
    };
    let ok = jit_buf_append(ss_h, &ss);
    tektite_runtime_core::crypto_pq_ssh::zeroize_bytes(&mut ss);
    i64::from(ok)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_crypto_ed25519_keygen(seed_h: i64, pk_h: i64) -> i64 {
    let mut seed = [0u8; 32];
    if !tektite_runtime_core::crypto_pq_ssh::fill_os_random(&mut seed) {
        return 0;
    }
    let pk = tektite_runtime_core::crypto_kdf_ed25519::ed25519_public_key(&seed);
    let ok = jit_buf_append(seed_h, &seed) && jit_buf_append(pk_h, &pk);
    tektite_runtime_core::crypto_pq_ssh::zeroize_bytes(&mut seed);
    i64::from(ok)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_crypto_ed25519_public(seed_h: i64, pk_h: i64) -> i64 {
    let Some(sv) = jit_buf_clone(seed_h) else {
        return 0;
    };
    let Ok(seed): Result<[u8; 32], _> = sv.try_into() else {
        return 0;
    };
    let pk = tektite_runtime_core::crypto_kdf_ed25519::ed25519_public_key(&seed);
    i64::from(jit_buf_append(pk_h, &pk))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_crypto_ed25519_sign(seed_h: i64, msg_h: i64, sig_h: i64) -> i64 {
    let (Some(sv), Some(m)) = (jit_buf_clone(seed_h), jit_buf_clone(msg_h)) else {
        return 0;
    };
    let Ok(seed): Result<[u8; 32], _> = sv.try_into() else {
        return 0;
    };
    let sig = tektite_runtime_core::crypto_kdf_ed25519::ed25519_sign(&seed, &m);
    i64::from(jit_buf_append(sig_h, &sig))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_crypto_ed25519_verify(pk_h: i64, msg_h: i64, sig_h: i64) -> i64 {
    let (Some(pv), Some(m), Some(sgv)) = (
        jit_buf_clone(pk_h),
        jit_buf_clone(msg_h),
        jit_buf_clone(sig_h),
    ) else {
        return 0;
    };
    let (Ok(pk), Ok(sig)): (Result<[u8; 32], _>, Result<[u8; 64], _>) =
        (pv.try_into(), sgv.try_into())
    else {
        return 0;
    };
    i64::from(tektite_runtime_core::crypto_kdf_ed25519::ed25519_verify(
        &pk, &m, &sig,
    ))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_crypto_p256_verify(pk_h: i64, msg_h: i64, sig_h: i64) -> i64 {
    let (Some(pv), Some(m), Some(sgv)) = (
        jit_buf_clone(pk_h),
        jit_buf_clone(msg_h),
        jit_buf_clone(sig_h),
    ) else {
        return 0;
    };
    i64::from(tektite_runtime_core::webauthn_p256::p256_verify(
        &pv, &m, &sgv,
    ))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_crypto_aead_seal(
    alg: i64,
    key_h: i64,
    nonce_h: i64,
    aad_h: i64,
    pt_h: i64,
    ct_h: i64,
) -> i64 {
    let (Some(kv), Some(nv), Some(aad), Some(pt)) = (
        jit_buf_clone(key_h),
        jit_buf_clone(nonce_h),
        jit_buf_clone(aad_h),
        jit_buf_clone(pt_h),
    ) else {
        return 0;
    };
    let (Ok(key), Ok(nonce)): (Result<[u8; 32], _>, Result<[u8; 12], _>) =
        (kv.try_into(), nv.try_into())
    else {
        return 0;
    };
    let sealed = match alg {
        0 => tektite_runtime_core::crypto_pq_ssh::chacha20_poly1305_seal(&key, &nonce, &aad, &pt),
        1 => tektite_runtime_core::crypto_pq_ssh::aes256_gcm_seal(&key, &nonce, &aad, &pt),
        _ => return 0,
    };
    i64::from(jit_buf_append(ct_h, &sealed))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_crypto_aead_open(
    alg: i64,
    key_h: i64,
    nonce_h: i64,
    aad_h: i64,
    ct_h: i64,
    pt_h: i64,
) -> i64 {
    let (Some(kv), Some(nv), Some(aad), Some(ct)) = (
        jit_buf_clone(key_h),
        jit_buf_clone(nonce_h),
        jit_buf_clone(aad_h),
        jit_buf_clone(ct_h),
    ) else {
        return 0;
    };
    let (Ok(key), Ok(nonce)): (Result<[u8; 32], _>, Result<[u8; 12], _>) =
        (kv.try_into(), nv.try_into())
    else {
        return 0;
    };
    let opened = match alg {
        0 => tektite_runtime_core::crypto_pq_ssh::chacha20_poly1305_open(&key, &nonce, &aad, &ct),
        1 => tektite_runtime_core::crypto_pq_ssh::aes256_gcm_open(&key, &nonce, &aad, &ct),
        _ => return 0,
    };
    let Some(pt) = opened else {
        return 0;
    };
    i64::from(jit_buf_append(pt_h, &pt))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_crypto_chacha20_xor(
    key_h: i64,
    nonce_h: i64,
    counter: i64,
    in_h: i64,
    out_h: i64,
) -> i64 {
    let (Some(kv), Some(nv), Some(inp)) = (
        jit_buf_clone(key_h),
        jit_buf_clone(nonce_h),
        jit_buf_clone(in_h),
    ) else {
        return 0;
    };
    let (Ok(key), Ok(nonce)): (Result<[u8; 32], _>, Result<[u8; 12], _>) =
        (kv.try_into(), nv.try_into())
    else {
        return 0;
    };
    let res = tektite_runtime_core::crypto_pq_ssh::chacha20_xor(&key, &nonce, counter as u32, &inp);
    i64::from(jit_buf_append(out_h, &res))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_crypto_poly1305_mac(key_h: i64, msg_h: i64, tag_h: i64) -> i64 {
    let (Some(kv), Some(m)) = (jit_buf_clone(key_h), jit_buf_clone(msg_h)) else {
        return 0;
    };
    let Ok(key): Result<[u8; 32], _> = kv.try_into() else {
        return 0;
    };
    let tag = tektite_runtime_core::crypto_pq_ssh::poly1305_mac(&key, &m);
    i64::from(jit_buf_append(tag_h, &tag))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tls_connect_jit(
    host_id: i64,
    port: i64,
    ca_id: i64,
    cert_id: i64,
    key_id: i64,
    timeout_ms: i64,
) -> i64 {
    let h = get_str_cloned(host_id).unwrap_or_default();
    let ca = get_str_cloned(ca_id).unwrap_or_default();
    let cc = get_str_cloned(cert_id).unwrap_or_default();
    let ck = get_str_cloned(key_id).unwrap_or_default();
    tektite_runtime_core::tls_client::tls_connect(&h, port, &ca, &cc, &ck, timeout_ms)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tls_set_timeout_jit(handle: i64, timeout_ms: i64) -> i64 {
    tektite_runtime_core::tls_client::tls_set_timeout(handle, timeout_ms)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tls_write_buf_jit(handle: i64, buf_h: i64, off: i64, len: i64) -> i64 {
    let Some(v) = jit_buf_clone(buf_h) else {
        return -1;
    };
    if off < 0 || len < 0 || (off as usize) > v.len() || (len as usize) > v.len() - (off as usize) {
        return -1;
    }
    if len == 0 {
        return 0;
    }
    tektite_runtime_core::tls_client::tls_write_raw(
        handle,
        &v[off as usize..(off as usize + len as usize)],
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tls_read_buf_jit(handle: i64, buf_h: i64, max_bytes: i64) -> i64 {
    if max_bytes <= 0 {
        return -1;
    }
    let cap = (max_bytes as usize).min(16 << 20);
    let mut tmp = vec![0u8; cap];
    let n = tektite_runtime_core::tls_client::tls_read_raw(handle, &mut tmp);
    if n > 0 && !jit_buf_append(buf_h, &tmp[..n as usize]) {
        return -1;
    }
    n
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tls_kx_group_jit(handle: i64) -> i64 {
    insert_str(tektite_runtime_core::tls_client::tls_kx_group_name(handle))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tls_close_jit(handle: i64) -> i64 {
    tektite_runtime_core::tls_client::tls_close(handle)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tls_last_error_jit() -> i64 {
    insert_str(tektite_runtime_core::tls_client::tls_last_error())
}

// ============================================================================
// Native Concurrency (`AtomicI64`, `Mutex`, `SyncChan`, `thread_spawn/join`)
// & First-Class Capturing Closures (`__closure_*`) for Cranelift JIT parity
// ============================================================================

struct JitClosure {
    fn_ptr: usize,
    arity: i64,
    caps: Vec<i64>,
}

fn jit_closures() -> &'static Mutex<HashMap<i64, JitClosure>> {
    static MAP: OnceLock<Mutex<HashMap<i64, JitClosure>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn jit_atomics() -> &'static Mutex<HashMap<i64, std::sync::Arc<std::sync::atomic::AtomicI64>>> {
    static MAP: OnceLock<Mutex<HashMap<i64, std::sync::Arc<std::sync::atomic::AtomicI64>>>> =
        OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

struct JitMutexSlot {
    mu: std::sync::Mutex<()>,
    cv: std::sync::Condvar,
    locked: std::sync::atomic::AtomicBool,
}

fn jit_mutexes() -> &'static Mutex<HashMap<i64, std::sync::Arc<JitMutexSlot>>> {
    static MAP: OnceLock<Mutex<HashMap<i64, std::sync::Arc<JitMutexSlot>>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

struct JitRwLockState {
    readers: usize,
    writer: bool,
    waiting_writers: usize,
}

struct JitRwLockSlot {
    st: std::sync::Mutex<JitRwLockState>,
    cv: std::sync::Condvar,
}

fn jit_rwlocks() -> &'static Mutex<HashMap<i64, std::sync::Arc<JitRwLockSlot>>> {
    static MAP: OnceLock<Mutex<HashMap<i64, std::sync::Arc<JitRwLockSlot>>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

struct JitSyncChanState {
    ring: std::collections::VecDeque<i64>,
    cap: usize,
    closed: bool,
}

struct JitSyncChan {
    st: std::sync::Mutex<JitSyncChanState>,
    not_empty: std::sync::Condvar,
    not_full: std::sync::Condvar,
}

fn jit_sync_chans() -> &'static Mutex<HashMap<i64, std::sync::Arc<JitSyncChan>>> {
    static MAP: OnceLock<Mutex<HashMap<i64, std::sync::Arc<JitSyncChan>>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn jit_threads() -> &'static Mutex<HashMap<i64, std::thread::JoinHandle<i64>>> {
    static MAP: OnceLock<Mutex<HashMap<i64, std::thread::JoinHandle<i64>>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

static NEXT_SYNC_ID: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(1);

fn closure_sig_tag_for_arity(arity: i64) -> i64 {
    match arity {
        0 => CB_SIG_I64_I64,
        1 => CB_SIG_I64_I64_I64,
        2 => CB_SIG_I64_3,
        3 => CB_SIG_I64_4,
        _ => 0,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_closure_new(fn_ptr: i64, arity: i64, ncaps: i64) -> i64 {
    let fp = fn_ptr as usize;
    let sig_tag = closure_sig_tag_for_arity(arity);
    if fp == 0 || sig_tag == 0 || !is_registered_callback(fp, sig_tag) {
        return 0;
    }
    let id = NEXT_SYNC_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let n = ncaps.clamp(0, 1024) as usize;
    if let Ok(mut m) = jit_closures().lock() {
        m.insert(
            id,
            JitClosure {
                fn_ptr: fp,
                arity,
                caps: vec![0; n],
            },
        );
    }
    id
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_closure_env_set(h: i64, idx: i64, val: i64) -> i64 {
    if let Ok(mut m) = jit_closures().lock()
        && let Some(cl) = m.get_mut(&h)
        && idx >= 0
        && (idx as usize) < cl.caps.len()
    {
        cl.caps[idx as usize] = val;
        return 1;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_closure_env_get(h: i64, idx: i64) -> i64 {
    if let Ok(m) = jit_closures().lock()
        && let Some(cl) = m.get(&h)
        && idx >= 0
        && (idx as usize) < cl.caps.len()
    {
        return cl.caps[idx as usize];
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_closure_call0(h: i64) -> i64 {
    let fp = jit_closures()
        .lock()
        .ok()
        .and_then(|m| m.get(&h).filter(|c| c.arity == 0).map(|c| c.fn_ptr))
        .unwrap_or(0);
    if fp == 0 || !is_registered_callback(fp, CB_SIG_I64_I64) {
        return 0;
    }
    let f: extern "C" fn(i64) -> i64 = unsafe { std::mem::transmute(fp) };
    f(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_closure_call1(h: i64, a0: i64) -> i64 {
    let fp = jit_closures()
        .lock()
        .ok()
        .and_then(|m| m.get(&h).filter(|c| c.arity == 1).map(|c| c.fn_ptr))
        .unwrap_or(0);
    if fp == 0 || !is_registered_callback(fp, CB_SIG_I64_I64_I64) {
        return 0;
    }
    let f: extern "C" fn(i64, i64) -> i64 = unsafe { std::mem::transmute(fp) };
    f(h, a0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_closure_call2(h: i64, a0: i64, a1: i64) -> i64 {
    let fp = jit_closures()
        .lock()
        .ok()
        .and_then(|m| m.get(&h).filter(|c| c.arity == 2).map(|c| c.fn_ptr))
        .unwrap_or(0);
    if fp == 0 || !is_registered_callback(fp, CB_SIG_I64_3) {
        return 0;
    }
    let f: extern "C" fn(i64, i64, i64) -> i64 = unsafe { std::mem::transmute(fp) };
    f(h, a0, a1)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_closure_call3(h: i64, a0: i64, a1: i64, a2: i64) -> i64 {
    let fp = jit_closures()
        .lock()
        .ok()
        .and_then(|m| m.get(&h).filter(|c| c.arity == 3).map(|c| c.fn_ptr))
        .unwrap_or(0);
    if fp == 0 || !is_registered_callback(fp, CB_SIG_I64_4) {
        return 0;
    }
    let f: extern "C" fn(i64, i64, i64, i64) -> i64 = unsafe { std::mem::transmute(fp) };
    f(h, a0, a1, a2)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_closure_free(h: i64) -> i64 {
    i64::from(
        jit_closures()
            .lock()
            .ok()
            .and_then(|mut m| m.remove(&h))
            .is_some(),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_atomic_new(init: i64) -> i64 {
    let id = NEXT_SYNC_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if let Ok(mut m) = jit_atomics().lock() {
        m.insert(
            id,
            std::sync::Arc::new(std::sync::atomic::AtomicI64::new(init)),
        );
    }
    id
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_atomic_load(h: i64) -> i64 {
    let a = jit_atomics().lock().ok().and_then(|m| m.get(&h).cloned());
    a.map_or(0, |v| v.load(std::sync::atomic::Ordering::SeqCst))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_atomic_store(h: i64, val: i64) -> i64 {
    let a = jit_atomics().lock().ok().and_then(|m| m.get(&h).cloned());
    if let Some(v) = a {
        v.store(val, std::sync::atomic::Ordering::SeqCst);
    }
    val
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_atomic_add(h: i64, delta: i64) -> i64 {
    let a = jit_atomics().lock().ok().and_then(|m| m.get(&h).cloned());
    a.map_or(0, |v| {
        v.fetch_add(delta, std::sync::atomic::Ordering::SeqCst)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_atomic_cas(h: i64, expected: i64, desired: i64) -> i64 {
    let a = jit_atomics().lock().ok().and_then(|m| m.get(&h).cloned());
    a.map_or(0, |v| {
        i64::from(
            v.compare_exchange(
                expected,
                desired,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            )
            .is_ok(),
        )
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_atomic_free(h: i64) -> i64 {
    i64::from(
        jit_atomics()
            .lock()
            .ok()
            .and_then(|mut m| m.remove(&h))
            .is_some(),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mutex_new() -> i64 {
    let id = NEXT_SYNC_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if let Ok(mut m) = jit_mutexes().lock() {
        m.insert(
            id,
            std::sync::Arc::new(JitMutexSlot {
                mu: std::sync::Mutex::new(()),
                cv: std::sync::Condvar::new(),
                locked: std::sync::atomic::AtomicBool::new(false),
            }),
        );
    }
    id
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mutex_lock(h: i64) -> i64 {
    let Some(slot) = jit_mutexes().lock().ok().and_then(|m| m.get(&h).cloned()) else {
        return 0;
    };
    let mut g = slot.mu.lock().unwrap_or_else(|e| e.into_inner());
    while slot.locked.load(std::sync::atomic::Ordering::Acquire) {
        g = slot.cv.wait(g).unwrap_or_else(|e| e.into_inner());
    }
    slot.locked
        .store(true, std::sync::atomic::Ordering::Release);
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mutex_unlock(h: i64) -> i64 {
    let Some(slot) = jit_mutexes().lock().ok().and_then(|m| m.get(&h).cloned()) else {
        return 0;
    };
    let _g = slot.mu.lock().unwrap_or_else(|e| e.into_inner());
    slot.locked
        .store(false, std::sync::atomic::Ordering::Release);
    slot.cv.notify_one();
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mutex_free(h: i64) -> i64 {
    i64::from(
        jit_mutexes()
            .lock()
            .ok()
            .and_then(|mut m| m.remove(&h))
            .is_some(),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_rwlock_new() -> i64 {
    let id = NEXT_SYNC_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if let Ok(mut m) = jit_rwlocks().lock() {
        m.insert(
            id,
            std::sync::Arc::new(JitRwLockSlot {
                st: std::sync::Mutex::new(JitRwLockState {
                    readers: 0,
                    writer: false,
                    waiting_writers: 0,
                }),
                cv: std::sync::Condvar::new(),
            }),
        );
    }
    id
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_rwlock_read_lock(h: i64) -> i64 {
    let Some(slot) = jit_rwlocks().lock().ok().and_then(|m| m.get(&h).cloned()) else {
        return 0;
    };
    let mut g = slot.st.lock().unwrap_or_else(|e| e.into_inner());
    while g.writer || g.waiting_writers > 0 {
        g = slot.cv.wait(g).unwrap_or_else(|e| e.into_inner());
    }
    g.readers += 1;
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_rwlock_read_unlock(h: i64) -> i64 {
    let Some(slot) = jit_rwlocks().lock().ok().and_then(|m| m.get(&h).cloned()) else {
        return 0;
    };
    let mut g = slot.st.lock().unwrap_or_else(|e| e.into_inner());
    if g.readers > 0 {
        g.readers -= 1;
        if g.readers == 0 {
            slot.cv.notify_all();
        }
    }
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_rwlock_write_lock(h: i64) -> i64 {
    let Some(slot) = jit_rwlocks().lock().ok().and_then(|m| m.get(&h).cloned()) else {
        return 0;
    };
    let mut g = slot.st.lock().unwrap_or_else(|e| e.into_inner());
    g.waiting_writers += 1;
    while g.writer || g.readers > 0 {
        g = slot.cv.wait(g).unwrap_or_else(|e| e.into_inner());
    }
    g.waiting_writers -= 1;
    g.writer = true;
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_rwlock_write_unlock(h: i64) -> i64 {
    let Some(slot) = jit_rwlocks().lock().ok().and_then(|m| m.get(&h).cloned()) else {
        return 0;
    };
    let mut g = slot.st.lock().unwrap_or_else(|e| e.into_inner());
    g.writer = false;
    slot.cv.notify_all();
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_rwlock_free(h: i64) -> i64 {
    i64::from(
        jit_rwlocks()
            .lock()
            .ok()
            .and_then(|mut m| m.remove(&h))
            .is_some(),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sync_chan_new(cap: i64) -> i64 {
    let id = NEXT_SYNC_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let c = cap.clamp(1, 1 << 24) as usize;
    if let Ok(mut m) = jit_sync_chans().lock() {
        m.insert(
            id,
            std::sync::Arc::new(JitSyncChan {
                st: std::sync::Mutex::new(JitSyncChanState {
                    ring: std::collections::VecDeque::with_capacity(c.min(1024)),
                    cap: c,
                    closed: false,
                }),
                not_empty: std::sync::Condvar::new(),
                not_full: std::sync::Condvar::new(),
            }),
        );
    }
    id
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sync_chan_send(h: i64, val: i64) -> i64 {
    let Some(ch) = jit_sync_chans()
        .lock()
        .ok()
        .and_then(|m| m.get(&h).cloned())
    else {
        return 0;
    };
    let mut g = ch.st.lock().unwrap_or_else(|e| e.into_inner());
    while g.ring.len() >= g.cap && !g.closed {
        g = ch.not_full.wait(g).unwrap_or_else(|e| e.into_inner());
    }
    if g.closed {
        return 0;
    }
    g.ring.push_back(val);
    ch.not_empty.notify_one();
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sync_chan_recv(h: i64) -> i64 {
    let Some(ch) = jit_sync_chans()
        .lock()
        .ok()
        .and_then(|m| m.get(&h).cloned())
    else {
        return 0;
    };
    let mut g = ch.st.lock().unwrap_or_else(|e| e.into_inner());
    while g.ring.is_empty() && !g.closed {
        g = ch.not_empty.wait(g).unwrap_or_else(|e| e.into_inner());
    }
    let Some(v) = g.ring.pop_front() else {
        return 0;
    };
    ch.not_full.notify_one();
    v
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sync_chan_try_recv(h: i64, def: i64) -> i64 {
    let Some(ch) = jit_sync_chans()
        .lock()
        .ok()
        .and_then(|m| m.get(&h).cloned())
    else {
        return def;
    };
    let mut g = ch.st.lock().unwrap_or_else(|e| e.into_inner());
    let Some(v) = g.ring.pop_front() else {
        return def;
    };
    ch.not_full.notify_one();
    v
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sync_chan_close(h: i64) -> i64 {
    let Some(ch) = jit_sync_chans()
        .lock()
        .ok()
        .and_then(|m| m.get(&h).cloned())
    else {
        return 0;
    };
    let mut g = ch.st.lock().unwrap_or_else(|e| e.into_inner());
    g.closed = true;
    ch.not_empty.notify_all();
    ch.not_full.notify_all();
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sync_chan_free(h: i64) -> i64 {
    i64::from(
        jit_sync_chans()
            .lock()
            .ok()
            .and_then(|mut m| m.remove(&h))
            .is_some(),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_thread_spawn_closure(cl_h: i64, own_cl: i64) -> i64 {
    mark_multithreaded();
    let id = NEXT_SYNC_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let jh = std::thread::spawn(move || {
        let res = tk_rt_closure_call0(cl_h);
        if own_cl != 0 {
            tk_rt_closure_free(cl_h);
        }
        res
    });
    if let Ok(mut m) = jit_threads().lock() {
        m.insert(id, jh);
    }
    id
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_thread_spawn_fn(fn_ptr: i64, arg: i64) -> i64 {
    mark_multithreaded();
    let fp = fn_ptr as usize;
    if fp == 0 || !is_registered_callback(fp, CB_SIG_I64_I64) {
        return 0;
    }
    let id = NEXT_SYNC_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let jh = std::thread::spawn(move || {
        let f: extern "C" fn(i64) -> i64 = unsafe { std::mem::transmute(fp) };
        f(arg)
    });
    if let Ok(mut m) = jit_threads().lock() {
        m.insert(id, jh);
    }
    id
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_thread_join(h: i64) -> i64 {
    let jh = jit_threads().lock().ok().and_then(|mut m| m.remove(&h));
    jh.and_then(|t| t.join().ok()).unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fd_poll(arr_h: i64, timeout_ms: i64) -> i64 {
    let fds = arr_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&arr_h).cloned())
        .or_else(|| vec_table().lock().ok().and_then(|t| t.get(&arr_h).cloned()))
        .unwrap_or_default();
    tektite_runtime_core::posix_sys::fd_poll_slice(&fds, timeout_ms)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_base64_encode(b_id: i64) -> i64 {
    let bytes = crate::composite::get_bytes_cloned(b_id).unwrap_or_default();
    insert_str(tektite_runtime_core::posix_sys::base64_encode_str(&bytes))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_base64_decode(s_id: i64) -> i64 {
    let txt = get_str_cloned(s_id).unwrap_or_default();
    crate::composite::insert_bytes(tektite_runtime_core::posix_sys::base64_decode_bytes(&txt))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_base64_encode_buf(buf: i64, off: i64, len: i64) -> i64 {
    if off < 0 || len <= 0 {
        return insert_str(String::new());
    }
    let enc = buf_table()
        .lock()
        .ok()
        .and_then(|t| {
            let b = t.get(&buf)?;
            let s = off as usize;
            let e = s.saturating_add(len as usize);
            if e <= b.len() {
                Some(tektite_runtime_core::posix_sys::base64_encode_str(&b[s..e]))
            } else {
                None
            }
        })
        .unwrap_or_default();
    insert_str(enc)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_base64_decode_to_buf(s_id: i64, out_buf: i64) -> i64 {
    let txt = get_str_cloned(s_id).unwrap_or_default();
    let dec = tektite_runtime_core::posix_sys::base64_decode_bytes(&txt);
    let n = dec.len() as i64;
    if let Ok(mut t) = buf_table().lock()
        && let Some(b) = t.get_mut(&out_buf)
    {
        b.extend_from_slice(&dec);
    }
    n
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_crypto_sha1_buf(b_id: i64) -> i64 {
    let bytes = crate::composite::get_bytes_cloned(b_id).unwrap_or_default();
    crate::composite::insert_bytes(tektite_runtime_core::posix_sys::sha1_digest_20(&bytes))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tls_fd_jit(handle: i64) -> i64 {
    tektite_runtime_core::tls_client::tls_fd(handle)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_net_socket_fd(handle: i64) -> i64 {
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd as _;
        net_sock_table()
            .lock()
            .ok()
            .and_then(|tbl| match tbl.get(&handle)? {
                NetSock::Tcp(s) => Some(i64::from(s.as_raw_fd())),
                NetSock::Listener(l) => Some(i64::from(l.as_raw_fd())),
                NetSock::Udp(u) => Some(i64::from(u.as_raw_fd())),
                NetSock::Unix(u) => Some(i64::from(u.as_raw_fd())),
            })
            .unwrap_or(-1)
    }
    #[cfg(not(unix))]
    {
        let _ = handle;
        -1
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_net_tcp_port(handle: i64) -> i64 {
    net_sock_table()
        .lock()
        .ok()
        .and_then(|tbl| match tbl.get(&handle)? {
            NetSock::Listener(l) => l.local_addr().ok().map(|a| i64::from(a.port())),
            NetSock::Tcp(s) => s.local_addr().ok().map(|a| i64::from(a.port())),
            NetSock::Udp(u) => u.local_addr().ok().map(|a| i64::from(a.port())),
            #[cfg(unix)]
            NetSock::Unix(_) => None,
        })
        .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_effect_push(tag: i64) -> i64 {
    tektite_runtime_core::tasks_core::effect_push(tag)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_effect_pop(tag: i64) -> i64 {
    tektite_runtime_core::tasks_core::effect_pop(tag)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_task_scope_begin() -> i64 {
    tektite_runtime_core::tasks_core::task_scope_begin()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_task_scope_end(scope_id: i64) -> i64 {
    tektite_runtime_core::tasks_core::task_scope_end(scope_id)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_task_spawn(scope_id: i64, fn_ptr: i64, arg: i64) -> i64 {
    mark_multithreaded();
    tektite_runtime_core::tasks_core::task_spawn(scope_id, fn_ptr, arg)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_task_cancel(scope_id: i64) -> i64 {
    tektite_runtime_core::tasks_core::task_cancel(scope_id)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_task_is_cancelled(scope_id: i64) -> i64 {
    tektite_runtime_core::tasks_core::task_is_cancelled(scope_id)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_task_sleep_ms(ms: i64) -> i64 {
    tektite_runtime_core::tasks_core::task_sleep_ms(ms)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_task_race2(fn_a: i64, arg_a: i64, fn_b: i64, arg_b: i64) -> i64 {
    mark_multithreaded();
    tektite_runtime_core::tasks_core::task_race2(fn_a, arg_a, fn_b, arg_b)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_task_race2_winner() -> i64 {
    tektite_runtime_core::tasks_core::task_race2_winner()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_task_virtual_now_ms() -> i64 {
    tektite_runtime_core::tasks_core::task_virtual_now_ms()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_task_set_deterministic(enabled: i64) -> i64 {
    tektite_runtime_core::tasks_core::task_set_deterministic(enabled)
}

// ---------- Native Desktop GUI (`std::ui`) ----------

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_app_new(title: i64, w: i64, h: i64) -> i64 {
    let t = get_str_cloned(title).unwrap_or_default();
    tektite_runtime_core::ui_core::ui_app_new(&t, w, h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_set_theme(app: i64, dark: i64) -> i64 {
    tektite_runtime_core::ui_core::ui_set_theme(app, dark)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_begin_frame(app: i64) -> i64 {
    tektite_runtime_core::ui_core::ui_begin_frame(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_end_frame(app: i64) -> i64 {
    tektite_runtime_core::ui_core::ui_end_frame(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_col_begin(app: i64, gap: i64, pad: i64) -> i64 {
    tektite_runtime_core::ui_core::ui_col_begin(app, gap, pad)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_col_end(app: i64) -> i64 {
    tektite_runtime_core::ui_core::ui_col_end(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_row_begin(app: i64, gap: i64, pad: i64) -> i64 {
    tektite_runtime_core::ui_core::ui_row_begin(app, gap, pad)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_row_end(app: i64) -> i64 {
    tektite_runtime_core::ui_core::ui_row_end(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_card_begin(app: i64, radius: i64, pad: i64) -> i64 {
    tektite_runtime_core::ui_core::ui_card_begin(app, radius, pad)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_card_end(app: i64) -> i64 {
    tektite_runtime_core::ui_core::ui_card_end(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_heading(app: i64, text: i64) -> i64 {
    let t = get_str_cloned(text).unwrap_or_default();
    tektite_runtime_core::ui_core::ui_heading(app, &t)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_label(app: i64, text: i64) -> i64 {
    let t = get_str_cloned(text).unwrap_or_default();
    tektite_runtime_core::ui_core::ui_label(app, &t)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_badge(app: i64, text: i64, kind: i64) -> i64 {
    let t = get_str_cloned(text).unwrap_or_default();
    tektite_runtime_core::ui_core::ui_badge(app, &t, kind)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_button(app: i64, id: i64, text: i64, primary: i64) -> i64 {
    let i = get_str_cloned(id).unwrap_or_default();
    let t = get_str_cloned(text).unwrap_or_default();
    tektite_runtime_core::ui_core::ui_button(app, &i, &t, primary)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_switch(app: i64, id: i64, label: i64, checked: i64) -> i64 {
    let i = get_str_cloned(id).unwrap_or_default();
    let l = get_str_cloned(label).unwrap_or_default();
    tektite_runtime_core::ui_core::ui_switch(app, &i, &l, checked)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_progress(app: i64, val: i64, max_val: i64) -> i64 {
    tektite_runtime_core::ui_core::ui_progress(app, val, max_val)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_slider(app: i64, id: i64, val: i64, min_v: i64, max_v: i64) -> i64 {
    let i = get_str_cloned(id).unwrap_or_default();
    tektite_runtime_core::ui_core::ui_slider(app, &i, val, min_v, max_v)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_slider_value(app: i64, id: i64) -> i64 {
    let i = get_str_cloned(id).unwrap_or_default();
    tektite_runtime_core::ui_core::ui_slider_value(app, &i)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_split_begin(app: i64, left_w: i64, gap: i64) -> i64 {
    tektite_runtime_core::ui_core::ui_split_begin(app, left_w, gap)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_split_end(app: i64) -> i64 {
    tektite_runtime_core::ui_core::ui_split_end(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_tabs(app: i64, id: i64, labels_csv: i64, active_idx: i64) -> i64 {
    let i = get_str_cloned(id).unwrap_or_default();
    let l = get_str_cloned(labels_csv).unwrap_or_default();
    tektite_runtime_core::ui_core::ui_tabs(app, &i, &l, active_idx)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_tab_active(app: i64, id: i64) -> i64 {
    let i = get_str_cloned(id).unwrap_or_default();
    tektite_runtime_core::ui_core::ui_tab_active(app, &i)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_checkbox(app: i64, id: i64, label: i64, checked: i64) -> i64 {
    let i = get_str_cloned(id).unwrap_or_default();
    let l = get_str_cloned(label).unwrap_or_default();
    tektite_runtime_core::ui_core::ui_checkbox(app, &i, &l, checked)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_radio(app: i64, id: i64, label: i64, selected: i64) -> i64 {
    let i = get_str_cloned(id).unwrap_or_default();
    let l = get_str_cloned(label).unwrap_or_default();
    tektite_runtime_core::ui_core::ui_radio(app, &i, &l, selected)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_kpi(app: i64, label: i64, value: i64, sub: i64) -> i64 {
    let l = get_str_cloned(label).unwrap_or_default();
    let v = get_str_cloned(value).unwrap_or_default();
    let s = get_str_cloned(sub).unwrap_or_default();
    tektite_runtime_core::ui_core::ui_kpi(app, &l, &v, &s)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_sparkline(app: i64, title: i64, vals_csv: i64, kind: i64) -> i64 {
    let t = get_str_cloned(title).unwrap_or_default();
    let v = get_str_cloned(vals_csv).unwrap_or_default();
    tektite_runtime_core::ui_core::ui_sparkline(app, &t, &v, kind)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_table_begin(app: i64, id: i64, headers_csv: i64) -> i64 {
    let i = get_str_cloned(id).unwrap_or_default();
    let h = get_str_cloned(headers_csv).unwrap_or_default();
    tektite_runtime_core::ui_core::ui_table_begin(app, &i, &h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_table_row(
    app: i64,
    row_id: i64,
    cells_pipe_sep: i64,
    selected: i64,
) -> i64 {
    let r = get_str_cloned(row_id).unwrap_or_default();
    let c = get_str_cloned(cells_pipe_sep).unwrap_or_default();
    tektite_runtime_core::ui_core::ui_table_row(app, &r, &c, selected)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_table_end(app: i64) -> i64 {
    tektite_runtime_core::ui_core::ui_table_end(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_toast(app: i64, kind: i64, msg: i64) -> i64 {
    let m = get_str_cloned(msg).unwrap_or_default();
    tektite_runtime_core::ui_core::ui_toast(app, kind, &m)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_hover_at(app: i64, x: i64, y: i64) -> i64 {
    tektite_runtime_core::ui_core::ui_hover_at(app, x, y)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_hovered_id(app: i64) -> i64 {
    insert_str(tektite_runtime_core::ui_core::ui_hovered_id(app))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_last_key(app: i64) -> i64 {
    insert_str(tektite_runtime_core::ui_core::ui_last_key(app))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_resize(app: i64, w: i64, h: i64) -> i64 {
    tektite_runtime_core::ui_core::ui_resize(app, w, h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_width(app: i64) -> i64 {
    tektite_runtime_core::ui_core::ui_width(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_height(app: i64) -> i64 {
    tektite_runtime_core::ui_core::ui_height(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_input(app: i64, id: i64, value: i64, placeholder: i64) -> i64 {
    let i = get_str_cloned(id).unwrap_or_default();
    let v = get_str_cloned(value).unwrap_or_default();
    let p = get_str_cloned(placeholder).unwrap_or_default();
    tektite_runtime_core::ui_core::ui_input(app, &i, &v, &p)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_scroll_begin(app: i64, id: i64, max_h: i64, scroll_y: i64) -> i64 {
    let i = get_str_cloned(id).unwrap_or_default();
    tektite_runtime_core::ui_core::ui_scroll_begin(app, &i, max_h, scroll_y)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_scroll_end(app: i64) -> i64 {
    tektite_runtime_core::ui_core::ui_scroll_end(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_scroll_by(app: i64, id: i64, dy: i64) -> i64 {
    let i = get_str_cloned(id).unwrap_or_default();
    tektite_runtime_core::ui_core::ui_scroll_by(app, &i, dy)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_focus_id(app: i64, id: i64) -> i64 {
    let i = get_str_cloned(id).unwrap_or_default();
    tektite_runtime_core::ui_core::ui_focus_id(app, &i)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_focused_id(app: i64) -> i64 {
    insert_str(tektite_runtime_core::ui_core::ui_focused_id(app))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_type_text(app: i64, text: i64) -> i64 {
    let t = get_str_cloned(text).unwrap_or_default();
    tektite_runtime_core::ui_core::ui_type_text(app, &t)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_backspace(app: i64) -> i64 {
    tektite_runtime_core::ui_core::ui_backspace(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_input_value(app: i64, id: i64) -> i64 {
    let i = get_str_cloned(id).unwrap_or_default();
    insert_str(tektite_runtime_core::ui_core::ui_input_value(app, &i))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_set_text(sel: i64, txt: i64) -> i64 {
    let s = get_str_cloned(sel).unwrap_or_default();
    let t = get_str_cloned(txt).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_set_text(&s, &t)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_get_text(sel: i64) -> i64 {
    let s = get_str_cloned(sel).unwrap_or_default();
    insert_str(tektite_runtime_core::dom_core::dom_get_text(&s))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_set_html(sel: i64, html: i64) -> i64 {
    let s = get_str_cloned(sel).unwrap_or_default();
    let h = get_str_cloned(html).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_set_html(&s, &h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_get_html(sel: i64) -> i64 {
    let s = get_str_cloned(sel).unwrap_or_default();
    insert_str(tektite_runtime_core::dom_core::dom_get_html(&s))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_set_attr(sel: i64, attr: i64, val: i64) -> i64 {
    let s = get_str_cloned(sel).unwrap_or_default();
    let a = get_str_cloned(attr).unwrap_or_default();
    let v = get_str_cloned(val).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_set_attr(&s, &a, &v)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_set_value(sel: i64, val: i64) -> i64 {
    let s = get_str_cloned(sel).unwrap_or_default();
    let v = get_str_cloned(val).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_set_value(&s, &v)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_value(sel: i64) -> i64 {
    let s = get_str_cloned(sel).unwrap_or_default();
    insert_str(tektite_runtime_core::dom_core::dom_value(&s))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_add_class(sel: i64, cls: i64) -> i64 {
    let s = get_str_cloned(sel).unwrap_or_default();
    let c = get_str_cloned(cls).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_add_class(&s, &c)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_remove_class(sel: i64, cls: i64) -> i64 {
    let s = get_str_cloned(sel).unwrap_or_default();
    let c = get_str_cloned(cls).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_remove_class(&s, &c)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_on(sel: i64, ev: i64, handler: i64) -> i64 {
    let s = get_str_cloned(sel).unwrap_or_default();
    let e = get_str_cloned(ev).unwrap_or_default();
    let h = get_str_cloned(handler).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_on(&s, &e, &h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_fetch(url: i64, handler: i64) -> i64 {
    let u = get_str_cloned(url).unwrap_or_default();
    let h = get_str_cloned(handler).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_fetch(&u, &h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_post(url: i64, body: i64, handler: i64) -> i64 {
    let u = get_str_cloned(url).unwrap_or_default();
    let b = get_str_cloned(body).unwrap_or_default();
    let h = get_str_cloned(handler).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_post(&u, &b, &h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_focus(sel: i64) -> i64 {
    let s = get_str_cloned(sel).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_focus(&s)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_log(msg: i64) -> i64 {
    let m = get_str_cloned(msg).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_log(&m)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_state_get(slot: i64) -> i64 {
    tektite_runtime_core::dom_core::dom_state_get(slot)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_state_set(slot: i64, val: i64) -> i64 {
    tektite_runtime_core::dom_core::dom_state_set(slot, val)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_str_get(slot: i64) -> i64 {
    insert_str(tektite_runtime_core::dom_core::dom_str_get(slot))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_str_set(slot: i64, val: i64) -> i64 {
    let v = get_str_cloned(val).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_str_set(slot, &v)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_boot_js(wasm_url: i64) -> i64 {
    let u = get_str_cloned(wasm_url).unwrap_or_default();
    insert_str(tektite_runtime_core::dom_core::dom_boot_js(&u))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_ui_css() -> i64 {
    insert_str(tektite_runtime_core::dom_core::dom_ui_css())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_brand_svg() -> i64 {
    insert_str(tektite_runtime_core::dom_core::dom_brand_svg())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_reset() -> i64 {
    tektite_runtime_core::dom_core::dom_reset()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_escape_html(text: i64) -> i64 {
    let s = get_str_cloned(text).unwrap_or_default();
    insert_str(tektite_runtime_core::dom_core::dom_escape_html(&s))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_url_encode(text: i64) -> i64 {
    let s = get_str_cloned(text).unwrap_or_default();
    insert_str(tektite_runtime_core::dom_core::dom_url_encode(&s))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_http_status() -> i64 {
    tektite_runtime_core::dom_core::dom_http_status()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_is_online() -> i64 {
    tektite_runtime_core::dom_core::dom_is_online()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_storage_get(key: i64) -> i64 {
    let k = get_str_cloned(key).unwrap_or_default();
    insert_str(tektite_runtime_core::dom_core::dom_storage_get(&k))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_storage_set(key: i64, val: i64) -> i64 {
    let k = get_str_cloned(key).unwrap_or_default();
    let v = get_str_cloned(val).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_storage_set(&k, &v)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_queue_sync(url: i64, body: i64, cb: i64) -> i64 {
    let u = get_str_cloned(url).unwrap_or_default();
    let b = get_str_cloned(body).unwrap_or_default();
    let c = get_str_cloned(cb).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_queue_sync(&u, &b, &c)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_sync_pending() -> i64 {
    tektite_runtime_core::dom_core::dom_sync_pending()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_sync_now() -> i64 {
    tektite_runtime_core::dom_core::dom_sync_now()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_set_online(flag: i64) -> i64 {
    tektite_runtime_core::dom_core::dom_set_online(flag)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_set_http_status(code: i64) -> i64 {
    tektite_runtime_core::dom_core::dom_set_http_status(code)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_set_class(sel: i64, cls: i64, on: i64) -> i64 {
    let s = get_str_cloned(sel).unwrap_or_default();
    let c = get_str_cloned(cls).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_set_class(&s, &c, on)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_set_visible(sel: i64, vis: i64) -> i64 {
    let s = get_str_cloned(sel).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_set_visible(&s, vis)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_on_delegate(sel: i64, ev: i64, h: i64) -> i64 {
    let s = get_str_cloned(sel).unwrap_or_default();
    let e = get_str_cloned(ev).unwrap_or_default();
    let f = get_str_cloned(h).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_on_delegate(&s, &e, &f)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_event_action() -> i64 {
    insert_str(tektite_runtime_core::dom_core::dom_event_action())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_event_id() -> i64 {
    insert_str(tektite_runtime_core::dom_core::dom_event_id())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_set_event(action: i64, id: i64) -> i64 {
    let a = get_str_cloned(action).unwrap_or_default();
    let i = get_str_cloned(id).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_set_event(&a, &i)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_route() -> i64 {
    insert_str(tektite_runtime_core::dom_core::dom_route())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_navigate(path: i64) -> i64 {
    let p = get_str_cloned(path).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_navigate(&p)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_store_put(table: i64, id: i64, val: i64) -> i64 {
    let t = get_str_cloned(table).unwrap_or_default();
    let k = get_str_cloned(id).unwrap_or_default();
    let v = get_str_cloned(val).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_store_put(&t, &k, &v)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_store_get(table: i64, id: i64) -> i64 {
    let t = get_str_cloned(table).unwrap_or_default();
    let k = get_str_cloned(id).unwrap_or_default();
    insert_str(tektite_runtime_core::dom_core::dom_store_get(&t, &k))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_store_del(table: i64, id: i64) -> i64 {
    let t = get_str_cloned(table).unwrap_or_default();
    let k = get_str_cloned(id).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_store_del(&t, &k)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_store_len(table: i64) -> i64 {
    let t = get_str_cloned(table).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_store_len(&t)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_store_id_at(table: i64, idx: i64) -> i64 {
    let t = get_str_cloned(table).unwrap_or_default();
    insert_str(tektite_runtime_core::dom_core::dom_store_id_at(&t, idx))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_store_clear(table: i64) -> i64 {
    let t = get_str_cloned(table).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_store_clear(&t)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_store_load_json(table: i64, json_arr: i64) -> i64 {
    let t = get_str_cloned(table).unwrap_or_default();
    let j = get_str_cloned(json_arr).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_store_load_json(&t, &j)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_store_sort(table: i64, field: i64, asc: i64) -> i64 {
    let t = get_str_cloned(table).unwrap_or_default();
    let f = get_str_cloned(field).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_store_sort(&t, &f, asc)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_store_filter(table: i64, query: i64, field_filters: i64) -> i64 {
    let t = get_str_cloned(table).unwrap_or_default();
    let q = get_str_cloned(query).unwrap_or_default();
    let f = get_str_cloned(field_filters).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_store_filter(&t, &q, &f)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_store_view_id_at(table: i64, idx: i64) -> i64 {
    let t = get_str_cloned(table).unwrap_or_default();
    insert_str(tektite_runtime_core::dom_core::dom_store_view_id_at(
        &t, idx,
    ))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_store_field(table: i64, id: i64, field: i64) -> i64 {
    let t = get_str_cloned(table).unwrap_or_default();
    let k = get_str_cloned(id).unwrap_or_default();
    let f = get_str_cloned(field).unwrap_or_default();
    insert_str(tektite_runtime_core::dom_core::dom_store_field(&t, &k, &f))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_copy_text(text: i64) -> i64 {
    let s = get_str_cloned(text).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_copy_text(&s)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_now_us() -> i64 {
    tektite_runtime_core::dom_core::dom_now_us()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_sse_open(url: i64, cb: i64) -> i64 {
    let u = get_str_cloned(url).unwrap_or_default();
    let c = get_str_cloned(cb).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_sse_open(&u, &c)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_sse_close() -> i64 {
    tektite_runtime_core::dom_core::dom_sse_close()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_webauthn_supported() -> i64 {
    tektite_runtime_core::dom_core::dom_webauthn_supported()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_webauthn_create(options_json: i64, cb: i64) -> i64 {
    let o = get_str_cloned(options_json).unwrap_or_default();
    let c = get_str_cloned(cb).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_webauthn_create(&o, &c)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_webauthn_get(options_json: i64, cb: i64) -> i64 {
    let o = get_str_cloned(options_json).unwrap_or_default();
    let c = get_str_cloned(cb).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_webauthn_get(&o, &c)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_patch_html(sel: i64, html: i64) -> i64 {
    let s = get_str_cloned(sel).unwrap_or_default();
    let h = get_str_cloned(html).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_patch_html(&s, &h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_html_patch(sel: i64) -> i64 {
    let s = get_str_cloned(sel).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_html_patch(&s)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_append_text(sel: i64, text: i64) -> i64 {
    let s = get_str_cloned(sel).unwrap_or_default();
    let t = get_str_cloned(text).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_append_text(&s, &t)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_scroll_bottom(sel: i64, only_if_near: i64) -> i64 {
    let s = get_str_cloned(sel).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_scroll_bottom(&s, only_if_near)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_is_near_bottom(sel: i64) -> i64 {
    let s = get_str_cloned(sel).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_is_near_bottom(&s)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_post_stream(
    url: i64,
    headers_json: i64,
    body: i64,
    on_chunk: i64,
    on_done: i64,
) -> i64 {
    let u = get_str_cloned(url).unwrap_or_default();
    let h = get_str_cloned(headers_json).unwrap_or_default();
    let b = get_str_cloned(body).unwrap_or_default();
    let oc = get_str_cloned(on_chunk).unwrap_or_default();
    let od = get_str_cloned(on_done).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_post_stream(&u, &h, &b, &oc, &od)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_stream_abort() -> i64 {
    tektite_runtime_core::dom_core::dom_stream_abort()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_request_frame(cb: i64) -> i64 {
    let c = get_str_cloned(cb).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_request_frame(&c)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_set_theme(theme: i64) -> i64 {
    let t = get_str_cloned(theme).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_set_theme(&t)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_get_theme() -> i64 {
    insert_str(tektite_runtime_core::dom_core::dom_get_theme())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_set_timeout(ms: i64, cb: i64) -> i64 {
    let c = get_str_cloned(cb).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_set_timeout(ms, &c)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_set_interval(ms: i64, cb: i64) -> i64 {
    let c = get_str_cloned(cb).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_set_interval(ms, &c)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_clear_timer(id: i64) -> i64 {
    tektite_runtime_core::dom_core::dom_clear_timer(id)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_checked(sel: i64) -> i64 {
    let s = get_str_cloned(sel).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_checked(&s)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_set_checked(sel: i64, flag: i64) -> i64 {
    let s = get_str_cloned(sel).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_set_checked(&s, flag)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_event_key() -> i64 {
    insert_str(tektite_runtime_core::dom_core::dom_event_key())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_popover_open(pop: i64, anchor: i64, place: i64) -> i64 {
    let p = get_str_cloned(pop).unwrap_or_default();
    let a = get_str_cloned(anchor).unwrap_or_default();
    let pl = get_str_cloned(place).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_popover_open(&p, &a, &pl)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_popover_close() -> i64 {
    tektite_runtime_core::dom_core::dom_popover_close()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_file_bind(sel: i64, cb: i64) -> i64 {
    let s = get_str_cloned(sel).unwrap_or_default();
    let c = get_str_cloned(cb).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_file_bind(&s, &c)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_upload(sel: i64, url: i64, cb: i64) -> i64 {
    let s = get_str_cloned(sel).unwrap_or_default();
    let u = get_str_cloned(url).unwrap_or_default();
    let c = get_str_cloned(cb).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_upload(&s, &u, &c)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_download_text(fname: i64, mime: i64, content: i64) -> i64 {
    let f = get_str_cloned(fname).unwrap_or_default();
    let m = get_str_cloned(mime).unwrap_or_default();
    let c = get_str_cloned(content).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_download_text(&f, &m, &c)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_dnd_bind(sel: i64, cb: i64) -> i64 {
    let s = get_str_cloned(sel).unwrap_or_default();
    let c = get_str_cloned(cb).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_dnd_bind(&s, &c)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_json_get(json: i64, key: i64) -> i64 {
    let j = get_str_cloned(json).unwrap_or_default();
    let k = get_str_cloned(key).unwrap_or_default();
    insert_str(tektite_runtime_core::dom_core::dom_json_get(&j, &k))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_toast(kind: i64, msg: i64, duration_ms: i64) -> i64 {
    let k = get_str_cloned(kind).unwrap_or_default();
    let m = get_str_cloned(msg).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_toast(&k, &m, duration_ms)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_toast_pos(pos: i64) -> i64 {
    let p = get_str_cloned(pos).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_toast_pos(&p)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_last_toast() -> i64 {
    insert_str(tektite_runtime_core::dom_core::dom_last_toast())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_confirm(title: i64, msg: i64, ok_label: i64, on_ok: i64) -> i64 {
    let t = get_str_cloned(title).unwrap_or_default();
    let m = get_str_cloned(msg).unwrap_or_default();
    let o = get_str_cloned(ok_label).unwrap_or_default();
    let c = get_str_cloned(on_ok).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_confirm(&t, &m, &o, &c)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_html_begin() -> i64 {
    tektite_runtime_core::dom_core::dom_html_begin()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_html_push(chunk: i64) -> i64 {
    let c = get_str_cloned(chunk).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_html_push(&c)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_html_push_esc(text: i64) -> i64 {
    let t = get_str_cloned(text).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_html_push_esc(&t)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_html_commit(sel: i64) -> i64 {
    let s = get_str_cloned(sel).unwrap_or_default();
    tektite_runtime_core::dom_core::dom_html_commit(&s)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_divider(app: i64) -> i64 {
    tektite_runtime_core::ui_core::ui_divider(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_spacer(app: i64, px: i64) -> i64 {
    tektite_runtime_core::ui_core::ui_spacer(app, px)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_click_at(app: i64, x: i64, y: i64) -> i64 {
    tektite_runtime_core::ui_core::ui_click_at(app, x, y)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_click_id(app: i64, id: i64) -> i64 {
    let i = get_str_cloned(id).unwrap_or_default();
    tektite_runtime_core::ui_core::ui_click_id(app, &i)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_widget_bounds_x(app: i64, id: i64) -> i64 {
    let i = get_str_cloned(id).unwrap_or_default();
    tektite_runtime_core::ui_core::ui_widget_bounds_x(app, &i)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_widget_bounds_y(app: i64, id: i64) -> i64 {
    let i = get_str_cloned(id).unwrap_or_default();
    tektite_runtime_core::ui_core::ui_widget_bounds_y(app, &i)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_last_event_kind(app: i64) -> i64 {
    tektite_runtime_core::ui_core::ui_last_event_kind(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_last_event_id(app: i64) -> i64 {
    insert_str(tektite_runtime_core::ui_core::ui_last_event_id(app))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_widget_count(app: i64) -> i64 {
    tektite_runtime_core::ui_core::ui_widget_count(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_pixel_at(app: i64, x: i64, y: i64) -> i64 {
    tektite_runtime_core::ui_core::ui_pixel_at(app, x, y)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_encode_png(app: i64) -> i64 {
    crate::composite::insert_bytes(tektite_runtime_core::ui_core::ui_encode_png(app))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_save_png(app: i64, path: i64) -> i64 {
    let p = get_str_cloned(path).unwrap_or_default();
    tektite_runtime_core::ui_core::ui_save_png(app, &p)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_export_svg(app: i64) -> i64 {
    insert_str(tektite_runtime_core::ui_core::ui_export_svg(app))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_window_open(app: i64) -> i64 {
    tektite_runtime_core::ui_core::ui_window_open(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_window_present(app: i64) -> i64 {
    tektite_runtime_core::ui_core::ui_window_present(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_window_poll_event(app: i64, timeout_ms: i64) -> i64 {
    tektite_runtime_core::ui_core::ui_window_poll_event(app, timeout_ms)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_window_close(app: i64) -> i64 {
    tektite_runtime_core::ui_core::ui_window_close(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_app_free(app: i64) -> i64 {
    tektite_runtime_core::ui_core::ui_app_free(app)
}

// ---------- Media, Image, Audio, SVG, YAML, CBOR, MessagePack, Markdown, LZ4, ZIP, Git ----------

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_new(w: i64, h: i64) -> i64 {
    tektite_runtime_core::media_formats::img_new(w, h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_width(h: i64) -> i64 {
    tektite_runtime_core::media_formats::img_width(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_height(h: i64) -> i64 {
    tektite_runtime_core::media_formats::img_height(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_fill(h: i64, rgba: i64) -> i64 {
    tektite_runtime_core::media_formats::img_fill(h, rgba)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_set_pixel(h: i64, x: i64, y: i64, rgba: i64) -> i64 {
    tektite_runtime_core::media_formats::img_set_pixel(h, x, y, rgba)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_get_pixel(h: i64, x: i64, y: i64) -> i64 {
    tektite_runtime_core::media_formats::img_get_pixel(h, x, y)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_fill_rect(h: i64, x: i64, y: i64, w: i64, h2: i64, rgba: i64) -> i64 {
    tektite_runtime_core::media_formats::img_fill_rect(h, x, y, w, h2, rgba)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_fill_circle(h: i64, cx: i64, cy: i64, r: i64, rgba: i64) -> i64 {
    tektite_runtime_core::media_formats::img_fill_circle(h, cx, cy, r, rgba)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_draw_line(
    h: i64,
    x0: i64,
    y0: i64,
    x1: i64,
    y1: i64,
    rgba: i64,
) -> i64 {
    tektite_runtime_core::media_formats::img_draw_line(h, x0, y0, x1, y1, rgba)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_resize(h: i64, nw: i64, nh: i64) -> i64 {
    tektite_runtime_core::media_formats::img_resize(h, nw, nh)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_encode_png(h: i64) -> i64 {
    crate::composite::insert_bytes(tektite_runtime_core::media_formats::img_encode_png(h))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_decode_png(b: i64) -> i64 {
    let bytes = crate::composite::get_bytes_cloned(b).unwrap_or_default();
    tektite_runtime_core::media_formats::img_decode_png(&bytes)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_save_png(h: i64, path: i64) -> i64 {
    let p = get_str_cloned(path).unwrap_or_default();
    tektite_runtime_core::media_formats::img_save_png(h, &p)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_load_png(path: i64) -> i64 {
    let p = get_str_cloned(path).unwrap_or_default();
    tektite_runtime_core::media_formats::img_load_png(&p)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_encode_bmp(h: i64) -> i64 {
    crate::composite::insert_bytes(tektite_runtime_core::media_formats::img_encode_bmp(h))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_encode_ppm(h: i64) -> i64 {
    crate::composite::insert_bytes(tektite_runtime_core::media_formats::img_encode_ppm(h))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_free(h: i64) -> i64 {
    tektite_runtime_core::media_formats::img_free(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_audio_new(sr: i64, ch: i64) -> i64 {
    tektite_runtime_core::media_formats::audio_new(sr, ch)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_audio_len(h: i64) -> i64 {
    tektite_runtime_core::media_formats::audio_len(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_audio_sample_rate(h: i64) -> i64 {
    tektite_runtime_core::media_formats::audio_sample_rate(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_audio_gen_sine(h: i64, freq: i64, dur: i64, amp: i64) -> i64 {
    tektite_runtime_core::media_formats::audio_gen_sine(h, freq, dur, amp)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_audio_gen_square(h: i64, freq: i64, dur: i64, amp: i64) -> i64 {
    tektite_runtime_core::media_formats::audio_gen_square(h, freq, dur, amp)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_audio_mix(dst: i64, src: i64, gain: i64) -> i64 {
    tektite_runtime_core::media_formats::audio_mix(dst, src, gain)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_audio_apply_adsr(h: i64, a: i64, d: i64, s: i64, r: i64) -> i64 {
    tektite_runtime_core::media_formats::audio_apply_adsr(h, a, d, s, r)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_audio_peak(h: i64) -> i64 {
    tektite_runtime_core::media_formats::audio_peak(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_audio_encode_wav(h: i64) -> i64 {
    crate::composite::insert_bytes(tektite_runtime_core::media_formats::audio_encode_wav(h))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_audio_decode_wav(b: i64) -> i64 {
    let bytes = crate::composite::get_bytes_cloned(b).unwrap_or_default();
    tektite_runtime_core::media_formats::audio_decode_wav(&bytes)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_audio_save_wav(h: i64, path: i64) -> i64 {
    let p = get_str_cloned(path).unwrap_or_default();
    tektite_runtime_core::media_formats::audio_save_wav(h, &p)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_audio_load_wav(path: i64) -> i64 {
    let p = get_str_cloned(path).unwrap_or_default();
    tektite_runtime_core::media_formats::audio_load_wav(&p)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_audio_free(h: i64) -> i64 {
    tektite_runtime_core::media_formats::audio_free(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svg_new(w: i64, h: i64) -> i64 {
    tektite_runtime_core::media_formats::svg_new(w, h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svg_rect(
    h: i64,
    x: i64,
    y: i64,
    w: i64,
    h2: i64,
    fill: i64,
    rx: i64,
) -> i64 {
    let f = get_str_cloned(fill).unwrap_or_default();
    tektite_runtime_core::media_formats::svg_rect(h, x, y, w, h2, &f, rx)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svg_circle(h: i64, cx: i64, cy: i64, r: i64, fill: i64) -> i64 {
    let f = get_str_cloned(fill).unwrap_or_default();
    tektite_runtime_core::media_formats::svg_circle(h, cx, cy, r, &f)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svg_line(
    h: i64,
    x1: i64,
    y1: i64,
    x2: i64,
    y2: i64,
    stroke: i64,
    sw: i64,
) -> i64 {
    let s = get_str_cloned(stroke).unwrap_or_default();
    tektite_runtime_core::media_formats::svg_line(h, x1, y1, x2, y2, &s, sw)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svg_text(h: i64, x: i64, y: i64, text: i64, fill: i64, size: i64) -> i64 {
    let t = get_str_cloned(text).unwrap_or_default();
    let f = get_str_cloned(fill).unwrap_or_default();
    tektite_runtime_core::media_formats::svg_text(h, x, y, &t, &f, size)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svg_to_str(h: i64) -> i64 {
    insert_str(tektite_runtime_core::media_formats::svg_to_str(h))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svg_free(h: i64) -> i64 {
    tektite_runtime_core::media_formats::svg_free(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_yaml_to_json(s: i64) -> i64 {
    let y = get_str_cloned(s).unwrap_or_default();
    insert_str(tektite_runtime_core::media_formats::yaml_to_json(&y))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_json_to_yaml(s: i64) -> i64 {
    let j = get_str_cloned(s).unwrap_or_default();
    insert_str(tektite_runtime_core::media_formats::json_to_yaml(&j))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_yaml_get(s: i64, path: i64) -> i64 {
    let y = get_str_cloned(s).unwrap_or_default();
    let p = get_str_cloned(path).unwrap_or_default();
    insert_str(tektite_runtime_core::media_formats::yaml_get(&y, &p))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cbor_encode_json(s: i64) -> i64 {
    let j = get_str_cloned(s).unwrap_or_default();
    crate::composite::insert_bytes(tektite_runtime_core::media_formats::cbor_encode_json(&j))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cbor_decode_json(b: i64) -> i64 {
    let bytes = crate::composite::get_bytes_cloned(b).unwrap_or_default();
    insert_str(tektite_runtime_core::media_formats::cbor_decode_json(
        &bytes,
    ))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_msgpack_encode_json(s: i64) -> i64 {
    let j = get_str_cloned(s).unwrap_or_default();
    crate::composite::insert_bytes(tektite_runtime_core::media_formats::msgpack_encode_json(&j))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_msgpack_decode_json(b: i64) -> i64 {
    let bytes = crate::composite::get_bytes_cloned(b).unwrap_or_default();
    insert_str(tektite_runtime_core::media_formats::msgpack_decode_json(
        &bytes,
    ))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_md_to_html(s: i64) -> i64 {
    let md = get_str_cloned(s).unwrap_or_default();
    insert_str(tektite_runtime_core::media_formats::md_to_html(&md))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_lz4_compress(b: i64) -> i64 {
    let bytes = crate::composite::get_bytes_cloned(b).unwrap_or_default();
    crate::composite::insert_bytes(tektite_runtime_core::media_formats::lz4_compress(&bytes))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_lz4_decompress(b: i64) -> i64 {
    let bytes = crate::composite::get_bytes_cloned(b).unwrap_or_default();
    crate::composite::insert_bytes(tektite_runtime_core::media_formats::lz4_decompress(&bytes))
}

/// # Safety
/// `src_ptr` must be valid for `src_len` readable bytes; `dst_ptr` valid for `dst_cap` writable bytes when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_lz4_compress_raw(
    src_ptr: *const u8,
    src_len: i64,
    dst_ptr: *mut u8,
    dst_cap: i64,
) -> i64 {
    if src_len < 0 || (src_len > 0 && src_ptr.is_null()) || dst_cap < 0 {
        return -1;
    }
    let slice = if src_len == 0 {
        &[]
    } else {
        // SAFETY: Caller verified `src_ptr` and `src_len`.
        unsafe { std::slice::from_raw_parts(src_ptr, src_len as usize) }
    };
    let out = tektite_runtime_core::media_formats::lz4_compress(slice);
    let need = out.len() as i64;
    if !dst_ptr.is_null() && dst_cap >= need && need > 0 {
        // SAFETY: Caller provided writable `dst_ptr` with capacity >= `need`.
        unsafe { std::ptr::copy_nonoverlapping(out.as_ptr(), dst_ptr, out.len()) };
    }
    need
}

/// # Safety
/// `src_ptr` must be valid for `src_len` readable bytes; `dst_ptr` valid for `dst_cap` writable bytes when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_lz4_decompress_raw(
    src_ptr: *const u8,
    src_len: i64,
    dst_ptr: *mut u8,
    dst_cap: i64,
) -> i64 {
    if src_len < 4 || src_ptr.is_null() || dst_cap < 0 {
        return -1;
    }
    // SAFETY: Caller verified `src_ptr` and `src_len >= 4`.
    let slice = unsafe { std::slice::from_raw_parts(src_ptr, src_len as usize) };
    let expected = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]) as usize;
    let out = tektite_runtime_core::media_formats::lz4_decompress(slice);
    if expected > 0 && out.len() != expected {
        return -1;
    }
    let need = out.len() as i64;
    if !dst_ptr.is_null() && dst_cap >= need && need > 0 {
        // SAFETY: Caller provided writable `dst_ptr` with capacity >= `need`.
        unsafe { std::ptr::copy_nonoverlapping(out.as_ptr(), dst_ptr, out.len()) };
    }
    need
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_lz4_compress_buf(src_h: i64, off: i64, len: i64, dst_h: i64) -> i64 {
    if off < 0 || len < 0 {
        return -1;
    }
    let slice = {
        let Ok(tbl) = buf_table().lock() else {
            return -1;
        };
        let Some(sb) = tbl.get(&src_h) else {
            return -1;
        };
        let st = (off as usize).min(sb.len());
        let en = st.saturating_add(len as usize).min(sb.len());
        sb[st..en].to_vec()
    };
    let compressed = tektite_runtime_core::media_formats::lz4_compress(&slice);
    let Ok(mut tbl) = buf_table().lock() else {
        return -1;
    };
    let Some(db) = tbl.get_mut(&dst_h) else {
        return -1;
    };
    db.extend_from_slice(&compressed);
    compressed.len() as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_lz4_decompress_buf(src_h: i64, off: i64, len: i64, dst_h: i64) -> i64 {
    if off < 0 || len < 4 {
        return -1;
    }
    let slice = {
        let Ok(tbl) = buf_table().lock() else {
            return -1;
        };
        let Some(sb) = tbl.get(&src_h) else {
            return -1;
        };
        let st = (off as usize).min(sb.len());
        let en = st.saturating_add(len as usize).min(sb.len());
        sb[st..en].to_vec()
    };
    if slice.len() < 4 {
        return -1;
    }
    let expected = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]) as usize;
    let decompressed = tektite_runtime_core::media_formats::lz4_decompress(&slice);
    if expected > 0 && decompressed.len() != expected {
        return -1;
    }
    let Ok(mut tbl) = buf_table().lock() else {
        return -1;
    };
    let Some(db) = tbl.get_mut(&dst_h) else {
        return -1;
    };
    db.extend_from_slice(&decompressed);
    decompressed.len() as i64
}

/// # Safety
/// `ptr` must be valid for `len` readable bytes when `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_bytes_from_raw(ptr: *const u8, len: i64) -> i64 {
    if len < 0 || (len > 0 && ptr.is_null()) {
        return crate::composite::insert_bytes(Vec::new());
    }
    let slice = if len == 0 {
        &[]
    } else {
        // SAFETY: Caller verified `ptr` and `len`.
        unsafe { std::slice::from_raw_parts(ptr, len as usize) }
    };
    crate::composite::insert_bytes(slice.to_vec())
}

/// # Safety
/// `dst_ptr` must be valid for `dst_cap` writable bytes when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_bytes_copy_raw(b: i64, dst_ptr: *mut u8, dst_cap: i64) -> i64 {
    let Some(bytes) = crate::composite::get_bytes_cloned(b) else {
        return -1;
    };
    let need = bytes.len() as i64;
    if !dst_ptr.is_null() && dst_cap >= need && need > 0 {
        // SAFETY: Caller provided writable `dst_ptr` with capacity >= `need`.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst_ptr, bytes.len()) };
    }
    need
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_buf_from_bytes(b: i64) -> i64 {
    let bytes = crate::composite::get_bytes_cloned(b).unwrap_or_default();
    buf_table().lock().map_or(0, |mut t| t.alloc(bytes))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_from_buf(buf_h: i64, off: i64, len: i64) -> i64 {
    if off < 0 || len < 0 {
        return crate::composite::insert_bytes(Vec::new());
    }
    let bytes = buf_table()
        .lock()
        .ok()
        .and_then(|t| {
            t.get(&buf_h).map(|b| {
                let st = (off as usize).min(b.len());
                let en = st.saturating_add(len as usize).min(b.len());
                b[st..en].to_vec()
            })
        })
        .unwrap_or_default();
    crate::composite::insert_bytes(bytes)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_open_url(url_id: i64) -> i64 {
    let u = get_str_cloned(url_id).unwrap_or_default();
    tektite_runtime_core::posix_sys::sys_open_url(&u)
}

static DL_HANDLES: OnceLock<Mutex<HashMap<i64, usize>>> = OnceLock::new();
static NEXT_DL_ID: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(1);

thread_local! {
    static DL_LAST_ERROR: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

fn dl_set_error(msg: String) {
    DL_LAST_ERROR.with(|e| {
        *e.borrow_mut() = msg;
    });
}

fn dl_handles() -> &'static Mutex<HashMap<i64, usize>> {
    DL_HANDLES.get_or_init(|| Mutex::new(HashMap::new()))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dl_open(path_id: i64) -> i64 {
    let path = get_str_cloned(path_id).unwrap_or_default();
    let Ok(cpath) = std::ffi::CString::new(path) else {
        dl_set_error("dl_open: path contains interior NUL byte".to_string());
        return 0;
    };
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn dlopen(
                filename: *const std::ffi::c_char,
                flag: std::ffi::c_int,
            ) -> *mut std::ffi::c_void;
            fn dlerror() -> *const std::ffi::c_char;
        }
        // RTLD_NOW (2) | RTLD_LOCAL (0) on Linux; RTLD_NOW (2) | RTLD_LOCAL (4) on macOS
        #[cfg(target_os = "macos")]
        const FLAGS: std::ffi::c_int = 2 | 4;
        #[cfg(not(target_os = "macos"))]
        const FLAGS: std::ffi::c_int = 2;
        // SAFETY: Valid NUL-terminated path passed to POSIX `dlopen`.
        let raw = unsafe { dlopen(cpath.as_ptr(), FLAGS) };
        if raw.is_null() {
            // SAFETY: `dlerror` returns a thread-local NUL-terminated string or NULL.
            let err_ptr = unsafe { dlerror() };
            let msg = if err_ptr.is_null() {
                "dlopen failed".to_string()
            } else {
                // SAFETY: Non-null NUL-terminated C string from `dlerror`.
                unsafe { std::ffi::CStr::from_ptr(err_ptr) }
                    .to_string_lossy()
                    .into_owned()
            };
            dl_set_error(msg);
            return 0;
        }
        dl_set_error(String::new());
        let id = NEXT_DL_ID.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut map) = dl_handles().lock() {
            map.insert(id, raw as usize);
            id
        } else {
            0
        }
    }
    #[cfg(windows)]
    {
        unsafe extern "system" {
            fn LoadLibraryA(lp_lib_file_name: *const std::ffi::c_char) -> *mut std::ffi::c_void;
        }
        // SAFETY: Valid NUL-terminated path passed to Win32 `LoadLibraryA`.
        let raw = unsafe { LoadLibraryA(cpath.as_ptr()) };
        if raw.is_null() {
            dl_set_error(format!(
                "LoadLibraryA failed: {}",
                std::io::Error::last_os_error()
            ));
            return 0;
        }
        dl_set_error(String::new());
        let id = NEXT_DL_ID.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut map) = dl_handles().lock() {
            map.insert(id, raw as usize);
            id
        } else {
            0
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = cpath;
        dl_set_error("dl_open unsupported on this target".to_string());
        0
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dl_sym(handle: i64, name_id: i64) -> i64 {
    if handle <= 0 {
        dl_set_error("dl_sym: invalid library handle".to_string());
        return 0;
    }
    let raw_lib = match dl_handles().lock() {
        Ok(map) => match map.get(&handle).copied() {
            Some(p) if p != 0 => p as *mut std::ffi::c_void,
            _ => {
                dl_set_error("dl_sym: unknown or closed library handle".to_string());
                return 0;
            }
        },
        Err(_) => return 0,
    };
    let name = get_str_cloned(name_id).unwrap_or_default();
    let Ok(cname) = std::ffi::CString::new(name) else {
        dl_set_error("dl_sym: symbol name contains interior NUL byte".to_string());
        return 0;
    };
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn dlsym(
                handle: *mut std::ffi::c_void,
                symbol: *const std::ffi::c_char,
            ) -> *mut std::ffi::c_void;
            fn dlerror() -> *const std::ffi::c_char;
        }
        // Clear any previous error before calling dlsym.
        unsafe {
            let _ = dlerror();
        }
        // SAFETY: `raw_lib` came from a live `dlopen` handle in `DL_HANDLES`.
        let sym = unsafe { dlsym(raw_lib, cname.as_ptr()) };
        if sym.is_null() {
            let err_ptr = unsafe { dlerror() };
            if !err_ptr.is_null() {
                let msg = unsafe { std::ffi::CStr::from_ptr(err_ptr) }
                    .to_string_lossy()
                    .into_owned();
                dl_set_error(msg);
            }
            return 0;
        }
        dl_set_error(String::new());
        sym as usize as i64
    }
    #[cfg(windows)]
    {
        unsafe extern "system" {
            fn GetProcAddress(
                h_module: *mut std::ffi::c_void,
                lp_proc_name: *const std::ffi::c_char,
            ) -> *mut std::ffi::c_void;
        }
        // SAFETY: `raw_lib` came from a live `LoadLibraryA` handle in `DL_HANDLES`.
        let sym = unsafe { GetProcAddress(raw_lib, cname.as_ptr()) };
        if sym.is_null() {
            dl_set_error(format!(
                "GetProcAddress failed: {}",
                std::io::Error::last_os_error()
            ));
            return 0;
        }
        dl_set_error(String::new());
        sym as usize as i64
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (raw_lib, cname);
        0
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dl_close(handle: i64) -> i64 {
    if handle <= 0 {
        return 0;
    }
    let raw_lib = match dl_handles().lock() {
        Ok(mut map) => match map.remove(&handle) {
            Some(p) if p != 0 => p as *mut std::ffi::c_void,
            _ => return 0,
        },
        Err(_) => return 0,
    };
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn dlclose(handle: *mut std::ffi::c_void) -> std::ffi::c_int;
        }
        // SAFETY: Removed exclusively from `DL_HANDLES`, cannot double-close.
        i64::from(unsafe { dlclose(raw_lib) } == 0)
    }
    #[cfg(windows)]
    {
        unsafe extern "system" {
            fn FreeLibrary(h_lib_module: *mut std::ffi::c_void) -> std::ffi::c_int;
        }
        // SAFETY: Removed exclusively from `DL_HANDLES`, cannot double-close.
        i64::from(unsafe { FreeLibrary(raw_lib) } != 0)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = raw_lib;
        0
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dl_error() -> i64 {
    let msg = DL_LAST_ERROR.with(|e| e.borrow().clone());
    insert_str(msg)
}

/// # Safety
/// When `len > 0`, `ptr` must point to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_blake3_hex_raw(ptr: *const u8, len: i64) -> i64 {
    let slice = if len <= 0 || ptr.is_null() {
        &[]
    } else {
        // SAFETY: Caller verified `ptr` and `len`.
        unsafe { std::slice::from_raw_parts(ptr, len as usize) }
    };
    insert_str(blake3::hash(slice).to_hex().to_string())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_blake3_hex_buf(buf_h: i64, off: i64, len: i64) -> i64 {
    if off < 0 || len < 0 {
        return insert_str(blake3::hash(&[]).to_hex().to_string());
    }
    let slice = buf_table()
        .lock()
        .ok()
        .and_then(|t| {
            t.get(&buf_h).map(|v| {
                let st = (off as usize).min(v.len());
                let en = st.saturating_add(len as usize).min(v.len());
                v[st..en].to_vec()
            })
        })
        .unwrap_or_default();
    insert_str(blake3::hash(&slice).to_hex().to_string())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_toml_to_json(toml_id: i64) -> i64 {
    let src = get_str_cloned(toml_id).unwrap_or_default();
    let json = match toml::from_str::<toml::Value>(&src) {
        Ok(val) => serde_json::to_string(&val).unwrap_or_default(),
        Err(_) => String::new(),
    };
    insert_str(json)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_zip_new() -> i64 {
    tektite_runtime_core::media_formats::zip_new()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_zip_add_str(z: i64, name: i64, content: i64) -> i64 {
    let n = get_str_cloned(name).unwrap_or_default();
    let c = get_str_cloned(content).unwrap_or_default();
    tektite_runtime_core::media_formats::zip_add_bytes(z, &n, c.into_bytes())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_zip_add_bytes(z: i64, name: i64, b: i64) -> i64 {
    let n = get_str_cloned(name).unwrap_or_default();
    let bytes = crate::composite::get_bytes_cloned(b).unwrap_or_default();
    tektite_runtime_core::media_formats::zip_add_bytes(z, &n, bytes)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_zip_finish(z: i64) -> i64 {
    crate::composite::insert_bytes(tektite_runtime_core::media_formats::zip_finish(z))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_zip_list_json(b: i64) -> i64 {
    let bytes = crate::composite::get_bytes_cloned(b).unwrap_or_default();
    insert_str(tektite_runtime_core::media_formats::zip_list_json(&bytes))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_zip_read_bytes(b: i64, name: i64) -> i64 {
    let bytes = crate::composite::get_bytes_cloned(b).unwrap_or_default();
    let n = get_str_cloned(name).unwrap_or_default();
    crate::composite::insert_bytes(tektite_runtime_core::media_formats::zip_read_bytes(
        &bytes, &n,
    ))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_zip_read_str(b: i64, name: i64) -> i64 {
    let bytes = crate::composite::get_bytes_cloned(b).unwrap_or_default();
    let n = get_str_cloned(name).unwrap_or_default();
    let raw = tektite_runtime_core::media_formats::zip_read_bytes(&bytes, &n);
    insert_str(String::from_utf8_lossy(&raw).into_owned())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_git_is_repo(dir: i64) -> i64 {
    let d = get_str_cloned(dir).unwrap_or_default();
    tektite_runtime_core::media_formats::git_is_repo(&d)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_git_head_branch(dir: i64) -> i64 {
    let d = get_str_cloned(dir).unwrap_or_default();
    insert_str(tektite_runtime_core::media_formats::git_head_branch(&d))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_git_head_commit(dir: i64) -> i64 {
    let d = get_str_cloned(dir).unwrap_or_default();
    insert_str(tektite_runtime_core::media_formats::git_head_commit(&d))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_git_blob_hash(b: i64) -> i64 {
    let bytes = crate::composite::get_bytes_cloned(b).unwrap_or_default();
    insert_str(tektite_runtime_core::media_formats::git_blob_hash(&bytes))
}

#[cfg(test)]
mod v0410_pinax_tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{
        RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_SHA256, RsaKeyPair, RsaPublicKeyComponents,
    };

    fn b64url_decode(s: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity((s.len() * 3) / 4 + 2);
        let mut acc: u32 = 0;
        let mut bits: u32 = 0;
        for b in s.bytes() {
            let v: u32 = match b {
                b'A'..=b'Z' => u32::from(b - b'A'),
                b'a'..=b'z' => u32::from(b - b'a') + 26,
                b'0'..=b'9' => u32::from(b - b'0') + 52,
                b'-' => 62,
                b'_' => 63,
                b'=' => break,
                _ => panic!("invalid b64url char: {b}"),
            };
            acc = (acc << 6) | v;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push(((acc >> bits) & 0xFF) as u8);
            }
        }
        out
    }

    fn b64url_encode(bytes: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::with_capacity((bytes.len() * 4).div_ceil(3));
        let mut i = 0;
        while i + 3 <= bytes.len() {
            let v = (u32::from(bytes[i]) << 16)
                | (u32::from(bytes[i + 1]) << 8)
                | u32::from(bytes[i + 2]);
            out.push(T[((v >> 18) & 63) as usize] as char);
            out.push(T[((v >> 12) & 63) as usize] as char);
            out.push(T[((v >> 6) & 63) as usize] as char);
            out.push(T[(v & 63) as usize] as char);
            i += 3;
        }
        let rem = bytes.len() - i;
        if rem == 1 {
            let v = u32::from(bytes[i]) << 16;
            out.push(T[((v >> 18) & 63) as usize] as char);
            out.push(T[((v >> 12) & 63) as usize] as char);
        } else if rem == 2 {
            let v = (u32::from(bytes[i]) << 16) | (u32::from(bytes[i + 1]) << 8);
            out.push(T[((v >> 18) & 63) as usize] as char);
            out.push(T[((v >> 12) & 63) as usize] as char);
            out.push(T[((v >> 6) & 63) as usize] as char);
        }
        out
    }

    fn der_len(len: usize, out: &mut Vec<u8>) {
        if len < 128 {
            out.push(len as u8);
        } else if len < 256 {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xFF) as u8);
        }
    }

    fn der_uint(be: &[u8], out: &mut Vec<u8>) {
        let stripped = match be.iter().position(|&b| b != 0) {
            Some(p) => &be[p..],
            None => &[0u8],
        };
        let need_zero = (stripped[0] & 0x80) != 0;
        out.push(0x02);
        der_len(stripped.len() + usize::from(need_zero), out);
        if need_zero {
            out.push(0x00);
        }
        out.extend_from_slice(stripped);
    }

    /// Build a PKCS#1 RSAPrivateKey DER from a test-only 2048-bit RSA JWK and cross-check
    /// against `ring::signature::RsaKeyPair` and `RsaPublicKeyComponents`.
    fn test_rsa2048_keypair() -> (RsaKeyPair, &'static str, &'static str) {
        const N_B64: &str = "mik6ZGANSTN_YU9cXstqhuYGxT549Bss4KpbaAx7xYCbm7eNRjMix6kE0IkitnaHk0mdbbrmFXn-xHSFMmrkOYabBhPbGqYjIrwOdduMov9RJ31B3HhBULQHy_T75wApPArwACkECJq2TcqxHvybrnS40JS0U95X6PoWid74EGgFRROgvP5Zb9kRbEONRSZ1_z5QfwO9awu4ZONzRwcxNciNU-NCLDCr7kmxBLwCU-mL7vTxpWoC4mvThPSGTVcztadEM3VaQtG0BQTX_Nk4NVBrSS2A8e30C6Vq9X_vk549_YaUBTriaAa1gCwYr9Qg4wW9VAudsIl0J-EORKviUQ";
        const E_B64: &str = "AQAB";
        const D_B64: &str = "L4QVo2qXrcBZuryjU_SO2RV9cL5YuaTGqFjZ47A1ViLV06E3wjNwvOmzujMKqALQtu0xwOiikmwPwq3HgErCHZkHn0_vcL9UhRhBvMH3DyZy9SD-c939A8r5vDu-iOzbyM32O5Zoz94f4spe3ZYuxg7kCCZNjqwxnHW5DLXU7_kla4hiwbBZQqpjSjjXqX1Daj9drC37qkCoXYgKATHwn9wBeH9fR9cct5oQ_uPpLLtIECeld3kzxth-BndZegIOa6RRUkQMCKIeTzjVyJPErap6uLICxzVTQxnGveQaOJR81chMbMj14vMkRUOqx7xJ2RIjIi4gB8Tij8WKAGR7IQ";
        const P_B64: &str = "yf2qh1BgcDf5XmWSNPQPjEbWAR_V66OXsK6HWwoftGNasMmHZipkdAFoKvzs47Gbbck4daByhiukBcq7Xgo9vfTUafkTkkrjCK4k1cvW7akUbDHK7VTXwB_DmW2x7-D2jW-NTYfSFRLK1i-XQDhiLsx4aFlDE_3Nru23moFf5PM";
        const Q_B64: &str = "w2GYkdg_44CfckiKl3NloLqAVu5KNaQ3rBUMnSO14v8U7dIHNGz7tfbvABZYsygUEGquueBIJjsi_UpteSaqo7XW2FHV48pU-zbzAXa-McqY9m7sNwhaGagxlgVi1Q5tBRT0e3NNzKzRhzR_jc2il0eSjP3PGZd_7E2gdQF3PKs";
        const DP_B64: &str = "bM6XWLLEcE7GpsHiI2JBKdhSmWJz0q5aHRO22CS49Wv7w3Wb2T4GxLKpUVbTqMfYqSgWoM5gQsQpY_FUQxETN0s2TSueDlUGvXtJXl2iln1ZAftEi9oDKnwx2mlLy6MMTR4FKPl8AlwQJZaXTEHTKdB9IADNcGxsqslk-PauGF8";
        const DQ_B64: &str = "EVwXkUXUj2M7R404ezJuojRP-OldQJzhsXGBWGj23T9q3aKer0LLrqRNIgXaRbjW54qDEdLitjrk5fp59ZzA5qDegQPsbDvrBxMfzk59obDtnF_Iry8XylXOahT6bhHFEAGHo3xgOkJUr52zg6b0vlpGpC5c-1ohrJ5NFnhV3tc";
        const QI_B64: &str = "JGDGPUexSF9D0YszfHYDZEUtSGqlKrb5NMv5ZQSnU6YmrsxdrIQDp_Q1GXfkOiO2lMmRo1JxJLprnRxY1aLLz2J2TdH75U-uOtVzY_9BJLQCDtYOvAc92YbIOWVUAJH3mS1n9e1rcIlJ1xIF0B8qD65WLA1F13Fr4BurJi5FpXI";

        let mut body = Vec::new();
        der_uint(&[0u8], &mut body); // version = 0
        for part in [N_B64, E_B64, D_B64, P_B64, Q_B64, DP_B64, DQ_B64, QI_B64] {
            der_uint(&b64url_decode(part), &mut body);
        }
        let mut der = Vec::with_capacity(body.len() + 8);
        der.push(0x30);
        der_len(body.len(), &mut der);
        der.extend_from_slice(&body);
        let kp = RsaKeyPair::from_der(&der).expect("valid test RSA-2048 PKCS#1 DER");
        (kp, N_B64, E_B64)
    }

    fn sign_rs256(kp: &RsaKeyPair, header_json: &str, payload_json: &str) -> String {
        let hdr = b64url_encode(header_json.as_bytes());
        let pay = b64url_encode(payload_json.as_bytes());
        let signing_input = format!("{hdr}.{pay}");
        let rng = SystemRandom::new();
        let mut sig = vec![0u8; kp.public().modulus_len()];
        kp.sign(&RSA_PKCS1_SHA256, &rng, signing_input.as_bytes(), &mut sig)
            .expect("ring RS256 sign");
        format!("{signing_input}.{}", b64url_encode(&sig))
    }

    #[test]
    fn rs256_jwk_matches_ring_and_openssl_and_enforces_security_invariants() {
        let (kp, n_b64, e_b64) = test_rsa2048_keypair();

        // 1. Verify OpenSSL-signed sample JWT with BOTH ring and tektite_runtime_core
        const OPENSSL_JWT: &str = "eyJhbGciOiJSUzI1NiIsImtpZCI6Imdvb2dsZS10ZXN0LTEiLCJ0eXAiOiJKV1QifQ.eyJzdWIiOiIxMDc2OTE1MDM1MDAwNjE1MDcxNTExMzA4MjM2NyIsImVtYWlsIjoiYWxpY2VAZXhhbXBsZS5jb20iLCJleHAiOjQxMDI0NDQ4MDAsIm5iZiI6MTcwMDAwMDAwMH0.FvONk91AOmqJ-liLF9N3Pgjsrsp-SkKBJFvZ15Sr1PREPUor_61l9H7d5Y64mdXbx6xPVPgSBogGky3bWvIcxOrCYD8BNtNDRDQ1dL6gRfHXRRFOmZMEgBeFcpxoGlgGJtOFqRVW2M3rBqTd20YKhIKas6dsXl0MmXLdUHuJLELPxK97EscS0_nU_LJAlW5PBr5php7v2rn9f9OojUv7bJd5kpIBBthEF0cFY_a5hqgAYfyqI5bzDWmhYt3F0SKTi2vkGStpR4l_VFa3OzbUbfFcBJw2GoiMEtU35idPBgm7fQy-apvt26V4iWRvHN7XtVkLK_GcDnxtBs_AvLI8nA";
        let parts: Vec<&str> = OPENSSL_JWT.split('.').collect();
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let sig_bytes = b64url_decode(parts[2]);
        let n_bytes = b64url_decode(n_b64);
        let e_bytes = b64url_decode(e_b64);
        RsaPublicKeyComponents {
            n: &n_bytes,
            e: &e_bytes,
        }
        .verify(
            &RSA_PKCS1_2048_8192_SHA256,
            signing_input.as_bytes(),
            &sig_bytes,
        )
        .expect("ring verifies OpenSSL RS256 signature");

        let claims = tektite_runtime_core::web_auth_core::auth_jwt_verify_rs256_jwk(
            OPENSSL_JWT,
            n_b64,
            e_b64,
        );
        assert!(
            claims.contains("\"email\":\"alice@example.com\""),
            "expected verified OpenSSL RS256 claims, got: {claims:?}"
        );

        // Also tolerate trailing '=' padding on JWK n/e
        let claims_padded = tektite_runtime_core::web_auth_core::auth_jwt_verify_rs256_jwk(
            OPENSSL_JWT,
            &format!("{n_b64}=="),
            e_b64,
        );
        assert_eq!(claims_padded, claims);

        // 2. Dynamically sign a fresh JWT with ring and verify with our pure-Rust verifier
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let fresh_payload = format!(
            r#"{{"iss":"https://accounts.google.com","sub":"42","nbf":{},"exp":{}}}"#,
            now - 60,
            now + 3600
        );
        let fresh_jwt = sign_rs256(
            &kp,
            r#"{"alg":"RS256","kid":"k1","typ":"JWT"}"#,
            &fresh_payload,
        );
        assert_eq!(
            tektite_runtime_core::web_auth_core::auth_jwt_verify_rs256_jwk(
                &fresh_jwt, n_b64, e_b64
            ),
            fresh_payload
        );

        // 3. Tampered signature must be rejected
        let mut tampered = fresh_jwt.clone().into_bytes();
        let last = tampered.len() - 1;
        tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
        let tampered_str = String::from_utf8(tampered).unwrap();
        assert_eq!(
            tektite_runtime_core::web_auth_core::auth_jwt_verify_rs256_jwk(
                &tampered_str,
                n_b64,
                e_b64
            ),
            ""
        );

        // 4. Algorithm confusion (`alg: HS256` or `alg: none`) must be rejected even if validly RSA-signed
        let hs256_hdr_jwt = sign_rs256(&kp, r#"{"alg":"HS256","typ":"JWT"}"#, &fresh_payload);
        assert_eq!(
            tektite_runtime_core::web_auth_core::auth_jwt_verify_rs256_jwk(
                &hs256_hdr_jwt,
                n_b64,
                e_b64
            ),
            ""
        );
        let none_hdr_jwt = sign_rs256(&kp, r#"{"alg":"none","typ":"JWT"}"#, &fresh_payload);
        assert_eq!(
            tektite_runtime_core::web_auth_core::auth_jwt_verify_rs256_jwk(
                &none_hdr_jwt,
                n_b64,
                e_b64
            ),
            ""
        );

        // 5. Expired `exp` and future `nbf` must be rejected
        let expired_jwt = sign_rs256(
            &kp,
            r#"{"alg":"RS256"}"#,
            &format!(r#"{{"sub":"42","exp":{}}}"#, now - 10),
        );
        assert_eq!(
            tektite_runtime_core::web_auth_core::auth_jwt_verify_rs256_jwk(
                &expired_jwt,
                n_b64,
                e_b64
            ),
            ""
        );
        let future_nbf_jwt = sign_rs256(
            &kp,
            r#"{"alg":"RS256"}"#,
            &format!(r#"{{"sub":"42","nbf":{},"exp":{}}}"#, now + 600, now + 3600),
        );
        assert_eq!(
            tektite_runtime_core::web_auth_core::auth_jwt_verify_rs256_jwk(
                &future_nbf_jwt,
                n_b64,
                e_b64
            ),
            ""
        );

        // 6. Weak modulus (< 2048 bits) and even exponent rejected
        assert!(
            !tektite_runtime_core::web_auth_core::rsa_pkcs1_sha256_verify(
                &[0xFF; 128],
                &[1, 0, 1],
                b"hello",
                &[0; 128]
            )
        );
        assert!(
            !tektite_runtime_core::web_auth_core::rsa_pkcs1_sha256_verify(
                &n_bytes,
                &[2],
                signing_input.as_bytes(),
                &sig_bytes
            )
        );
    }

    #[test]
    fn blake3_hex_raw_matches_blake3_crate_across_chunk_boundaries() {
        let cases: Vec<Vec<u8>> = vec![
            vec![],
            b"hello world".to_vec(),
            vec![0x00, 0x89, 0x50, 0x4E, 0x47, 0xFF, 0xFE, 0x80],
            (0..2500u32)
                .map(|i| (i.wrapping_mul(31) & 0xFF) as u8)
                .collect(),
        ];
        for data in &cases {
            let expected = blake3::hash(data).to_hex().to_string();
            let core_hex = tektite_runtime_core::toolbox_hash_net::blake3_bytes_hex(data, 32);
            assert_eq!(
                core_hex,
                expected,
                "core blake3_bytes_hex mismatch on len={}",
                data.len()
            );
            let rt_id = unsafe { tk_rt_blake3_hex_raw(data.as_ptr(), data.len() as i64) };
            assert_eq!(get_str_cloned(rt_id).unwrap(), expected);
        }
    }

    #[test]
    fn toml_to_json_parses_nested_tables_and_arrays() {
        let toml_src = r#"
title = "pinax"
tags = ["v2", "static", "single-bin"]

[server]
port = 8080
max_body_mb = 256

[[routes]]
path = "/blob"
binary = true

[[routes]]
path = "/oidc"
binary = false
"#;
        let sid = insert_str(toml_src.to_string());
        let jid = tk_rt_toml_to_json(sid);
        let json_str = get_str_cloned(jid).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json_str).expect("valid JSON");
        assert_eq!(parsed["title"], "pinax");
        assert_eq!(parsed["tags"][1], "static");
        assert_eq!(parsed["server"]["port"], 8080);
        assert_eq!(parsed["routes"][0]["path"], "/blob");
        assert_eq!(parsed["routes"][1]["binary"], false);

        // Invalid TOML returns empty string
        let bad_id = insert_str("not = [valid toml".to_string());
        let bad_res = get_str_cloned(tk_rt_toml_to_json(bad_id)).unwrap();
        assert_eq!(bad_res, "");
    }
}
