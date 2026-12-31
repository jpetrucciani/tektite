//! Complete zero-dependency C-ABI exports for `libtektite_runtime_core.a`.
//!
//! Linked automatically by `tektite build --release --static` when a `.tek` program does not
//! require heavy data-science crates (Arrow/Parquet/SQLite/reqwest/rustls), producing tiny
//! 100% static musl ELF binaries (~350–600 KB, `ldd` -> "not a dynamic executable").

use crate::linux_sys;
use crate::mux_stdio::{
    self, BoundedChannel, ChannelKind, ControlOp, LiveMuxTcpServer, MuxSession,
};
use crate::net_egress;
use crate::ninep_core::{LiveNinePLServer, NinePLClient, NinePLProvider};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, BufReader, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicI64, AtomicPtr, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

static NEXT_ID: AtomicI64 = AtomicI64::new(1);
fn alloc_id() -> i64 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_register_callback(ptr: i64, sig_tag: i64) -> i64 {
    crate::register_callback(ptr as usize, sig_tag);
    1
}

#[derive(Debug, Clone)]
struct EnumVal {
    tag: i64,
    fields: [i64; 4],
}

static STR_SLAB: OnceLock<RwLock<Vec<Option<Arc<String>>>>> = OnceLock::new();
static STR_SLAB_LEN: AtomicUsize = AtomicUsize::new(0);
static STR_SLAB_FREE_GEN: AtomicU64 = AtomicU64::new(1);

// Lock-free C11 fast-string bridge symbols (matching `stdlib_abi.rs` and `full_str_fast.h`)
// so `RuntimeTier::{CoreSlim,CoreWeb,Core}` binaries also use the zero-lock 0x7E / 0x7D C11 bump arenas!
const CSTR_HANDLE_TAG: u64 = 0x7E;
const CSTR_MT_HANDLE_TAG: u64 = 0x7D;

#[repr(C)]
#[derive(Copy, Clone)]
pub struct TkRtStrView {
    pub ptr: *const u8,
    pub len: usize,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct TkRtSvecView {
    pub ptr: *const i64,
    pub len: usize,
    pub epoch: u32,
    pub alive: u32,
}

#[repr(C)]
pub struct TkMtCstrTable {
    pub chunks: [AtomicPtr<TkRtStrView>; 512],
    pub len: AtomicUsize,
}

#[unsafe(no_mangle)]
pub static TK_RT_STR_CHUNKS: [AtomicPtr<TkRtStrView>; 2048] =
    [const { AtomicPtr::new(std::ptr::null_mut()) }; 2048];
#[unsafe(no_mangle)]
pub static TK_RT_STR_LEN: AtomicUsize = AtomicUsize::new(0);
#[unsafe(no_mangle)]
pub static TK_RT_STR_FAST_OK: AtomicU64 = AtomicU64::new(0);
#[unsafe(no_mangle)]
pub static TK_RT_CSTR_FAST_OK: AtomicU64 = AtomicU64::new(1);
#[unsafe(no_mangle)]
pub static TK_RT_CSTR_CHUNKS: [AtomicPtr<TkRtStrView>; 2048] =
    [const { AtomicPtr::new(std::ptr::null_mut()) }; 2048];
#[unsafe(no_mangle)]
pub static TK_RT_CSTR_LEN: AtomicUsize = AtomicUsize::new(0);
#[unsafe(no_mangle)]
pub static TK_RT_MTCSTR_TABLES: [AtomicPtr<TkMtCstrTable>; 4096] =
    [const { AtomicPtr::new(std::ptr::null_mut()) }; 4096];
#[unsafe(no_mangle)]
pub static TK_RT_SVEC_CHUNKS: [AtomicPtr<TkRtSvecView>; 512] =
    [const { AtomicPtr::new(std::ptr::null_mut()) }; 512];
#[unsafe(no_mangle)]
pub static TK_RT_SVEC_LEN: AtomicUsize = AtomicUsize::new(0);
#[unsafe(no_mangle)]
pub static TK_RT_SVEC_FAST_OK: AtomicU64 = AtomicU64::new(0);

#[inline]
fn is_cstr_handle(id: i64) -> bool {
    if id <= 0 {
        return false;
    }
    let tag = (id as u64) >> 56;
    tag == CSTR_HANDLE_TAG || tag == CSTR_MT_HANDLE_TAG
}

#[inline]
fn lookup_cstr_slice<'a>(id: i64) -> Option<&'a str> {
    if id <= 0 {
        return None;
    }
    let tag = (id as u64) >> 56;
    if tag == CSTR_HANDLE_TAG {
        let slot = (id as u64 & 0x00FF_FFFF_FFFF_FFFF) as usize;
        if slot == 0 || slot > TK_RT_CSTR_LEN.load(Ordering::Acquire) {
            return None;
        }
        let idx = slot - 1;
        let cidx = idx >> 12;
        if cidx >= 2048 {
            return None;
        }
        let ch = TK_RT_CSTR_CHUNKS[cidx].load(Ordering::Acquire);
        if ch.is_null() {
            return None;
        }
        let v = unsafe { *ch.add(idx & 4095) };
        if v.ptr.is_null() {
            return None;
        }
        let bytes = if v.len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(v.ptr, v.len) }
        };
        return std::str::from_utf8(bytes).ok();
    }
    if tag == CSTR_MT_HANDLE_TAG {
        let tid = (((id as u64) >> 32) & 0xFFF) as usize;
        let slot = ((id as u64) & 0xFFFF_FFFF) as usize;
        if tid == 0 || tid >= 4096 || slot == 0 {
            return None;
        }
        let tbl_ptr = TK_RT_MTCSTR_TABLES[tid].load(Ordering::Acquire);
        if tbl_ptr.is_null() {
            return None;
        }
        let tbl = unsafe { &*tbl_ptr };
        let idx = slot - 1;
        if idx >= tbl.len.load(Ordering::Acquire) {
            return None;
        }
        let cidx = idx >> 12;
        if cidx >= 512 {
            return None;
        }
        let ch = tbl.chunks[cidx].load(Ordering::Acquire);
        if ch.is_null() {
            return None;
        }
        let v = unsafe { *ch.add(idx & 4095) };
        if v.ptr.is_null() {
            return None;
        }
        let bytes = if v.len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(v.ptr, v.len) }
        };
        return std::str::from_utf8(bytes).ok();
    }
    None
}

type GlobalStrCache = (u64, Vec<Option<Arc<String>>>);

/// Cursor-indexed, capacity-reusing thread-local string arena:
/// Each slot keeps its exact right-sized heap capacity across requests (zero LIFO size drift,
/// zero `malloc()`/`free()` on steady-state request loops, O(1) `reset`!).
struct TlStrArena {
    slots: Vec<String>,
    len: usize,
}

impl TlStrArena {
    const fn new() -> Self {
        Self {
            slots: Vec::new(),
            len: 0,
        }
    }

    fn take_next_buf(&mut self) -> (usize, String) {
        let idx = self.len;
        self.len += 1;
        if idx < self.slots.len() {
            let mut s = std::mem::take(&mut self.slots[idx]);
            s.clear();
            (idx, s)
        } else {
            self.slots.push(String::new());
            (idx, String::new())
        }
    }

    fn commit_buf(&mut self, idx: usize, s: String) -> i64 {
        if idx < self.slots.len() {
            self.slots[idx] = s;
        }
        -(idx as i64) - 1
    }

    fn push_owned(&mut self, s: String) -> i64 {
        let idx = self.len;
        self.len += 1;
        if idx < self.slots.len() {
            self.slots[idx] = s;
        } else {
            self.slots.push(s);
        }
        -(idx as i64) - 1
    }

    #[inline]
    fn push_str_slice(&mut self, s: &str) -> i64 {
        let idx = self.len;
        self.len += 1;
        if let Some(slot) = self.slots.get_mut(idx) {
            slot.clear();
            slot.push_str(s);
        } else {
            self.slots.push(s.to_string());
        }
        -(idx as i64) - 1
    }

    fn reset(&mut self, target: usize) -> usize {
        let prev_len = self.len;
        let clamped = target.min(prev_len);
        let freed = prev_len - clamped;
        self.len = clamped;
        if freed == 0 {
            return 0;
        }
        // Only check slots that were actually touched since `clamped` (O(1) for 1-string loops!).
        let end = prev_len.min(self.slots.len());
        for s in &mut self.slots[clamped..end] {
            if s.capacity() > 65_536 {
                s.clear();
                s.shrink_to(0);
            }
        }
        freed
    }
}

thread_local! {
    static TL_STRS: RefCell<TlStrArena> = const { RefCell::new(TlStrArena::new()) };
    static TL_STR_ACTIVE: Cell<bool> = const { Cell::new(false) };
    static TL_GLOBAL_STRS: RefCell<GlobalStrCache> = const { RefCell::new((0, Vec::new())) };
}
static VEC_TBL: OnceLock<Mutex<HashMap<i64, Vec<i64>>>> = OnceLock::new();
static MAP_TBL: OnceLock<Mutex<HashMap<i64, HashMap<i64, i64>>>> = OnceLock::new();
static BYTES_TBL: OnceLock<Mutex<HashMap<i64, Vec<u8>>>> = OnceLock::new();
static OBJ_TBL: OnceLock<Mutex<HashMap<i64, Vec<i64>>>> = OnceLock::new();
static ENUM_TBL: OnceLock<Mutex<HashMap<i64, EnumVal>>> = OnceLock::new();
static CHAN_TBL: OnceLock<Mutex<BTreeMap<i64, Arc<BoundedChannel>>>> = OnceLock::new();
static MUX_TBL: OnceLock<Mutex<BTreeMap<i64, MuxSession>>> = OnceLock::new();
static MUX_TCP_TBL: OnceLock<Mutex<BTreeMap<i64, LiveMuxTcpServer>>> = OnceLock::new();
static NINEP_TBL: OnceLock<Mutex<BTreeMap<i64, LiveNinePLServer>>> = OnceLock::new();

struct PipedProc {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: Option<BufReader<ChildStdout>>,
}
static PROC_TBL: OnceLock<Mutex<HashMap<i64, PipedProc>>> = OnceLock::new();

fn str_slab() -> &'static RwLock<Vec<Option<Arc<String>>>> {
    STR_SLAB.get_or_init(|| RwLock::new(Vec::with_capacity(256)))
}

#[inline]
fn ensure_global_str_cache() {
    let free_gen = STR_SLAB_FREE_GEN.load(Ordering::Acquire);
    let global_len = STR_SLAB_LEN.load(Ordering::Acquire);
    let up_to_date = TL_GLOBAL_STRS.with(|cell| {
        let c = cell.borrow();
        c.0 == free_gen && c.1.len() == global_len
    });
    if up_to_date {
        return;
    }
    if let Ok(t) = str_slab().read() {
        let fg = STR_SLAB_FREE_GEN.load(Ordering::Acquire);
        TL_GLOBAL_STRS.with(|cell| {
            let mut cache = cell.borrow_mut();
            if cache.0 == fg && cache.1.len() <= t.len() {
                // O(1) amortized append-only delta sync!
                let start = cache.1.len();
                cache.1.extend(t[start..].iter().cloned());
            } else {
                cache.1.clear();
                cache.1.extend(t.iter().cloned());
                cache.0 = fg;
            }
        });
    }
}
fn vec_tbl() -> &'static Mutex<HashMap<i64, Vec<i64>>> {
    VEC_TBL.get_or_init(|| Mutex::new(HashMap::new()))
}
fn map_tbl() -> &'static Mutex<HashMap<i64, HashMap<i64, i64>>> {
    MAP_TBL.get_or_init(|| Mutex::new(HashMap::new()))
}
fn bytes_tbl() -> &'static Mutex<HashMap<i64, Vec<u8>>> {
    BYTES_TBL.get_or_init(|| Mutex::new(HashMap::new()))
}
fn obj_tbl() -> &'static Mutex<HashMap<i64, Vec<i64>>> {
    OBJ_TBL.get_or_init(|| Mutex::new(HashMap::new()))
}
fn enum_tbl() -> &'static Mutex<HashMap<i64, EnumVal>> {
    ENUM_TBL.get_or_init(|| Mutex::new(HashMap::new()))
}
fn chan_tbl() -> &'static Mutex<BTreeMap<i64, Arc<BoundedChannel>>> {
    CHAN_TBL.get_or_init(|| Mutex::new(BTreeMap::new()))
}
fn mux_tbl() -> &'static Mutex<BTreeMap<i64, MuxSession>> {
    MUX_TBL.get_or_init(|| Mutex::new(BTreeMap::new()))
}
fn mux_tcp_tbl() -> &'static Mutex<BTreeMap<i64, LiveMuxTcpServer>> {
    MUX_TCP_TBL.get_or_init(|| Mutex::new(BTreeMap::new()))
}
fn ninep_tbl() -> &'static Mutex<BTreeMap<i64, LiveNinePLServer>> {
    NINEP_TBL.get_or_init(|| Mutex::new(BTreeMap::new()))
}
fn proc_tbl() -> &'static Mutex<HashMap<i64, PipedProc>> {
    PROC_TBL.get_or_init(|| Mutex::new(HashMap::new()))
}

fn insert_str_global(s: String) -> i64 {
    if let Ok(mut t) = str_slab().write() {
        t.push(Some(Arc::new(s)));
        let len = t.len();
        STR_SLAB_LEN.store(len, Ordering::Release);
        return len as i64;
    }
    0
}
fn insert_str(s: String) -> i64 {
    if TL_STR_ACTIVE.with(Cell::get) {
        return TL_STRS.with(|cell| cell.borrow_mut().push_owned(s));
    }
    insert_str_global(s)
}
/// Zero-allocation helper: reserves the next cursor slot's existing `String` capacity, lets `f`
/// populate it without holding any `RefCell` borrow, then commits it right back in O(1)!
fn insert_str_with(f: impl FnOnce(&mut String)) -> i64 {
    if TL_STR_ACTIVE.with(Cell::get) {
        let (idx, mut buf) = TL_STRS.with(|cell| cell.borrow_mut().take_next_buf());
        f(&mut buf);
        return TL_STRS.with(|cell| cell.borrow_mut().commit_buf(idx, buf));
    }
    let mut buf = String::new();
    f(&mut buf);
    insert_str_global(buf)
}
fn with_str<R>(id: i64, f: impl FnOnce(&str) -> R) -> Option<R> {
    if is_cstr_handle(id) {
        return lookup_cstr_slice(id).map(f);
    }
    if id < 0 {
        let idx = (-1 - id) as usize;
        return TL_STRS.with(|cell| {
            let v = cell.borrow();
            if idx < v.len {
                v.slots.get(idx).map(|s| f(s.as_str()))
            } else {
                None
            }
        });
    }
    if id == 0 {
        return None;
    }
    ensure_global_str_cache();
    TL_GLOBAL_STRS.with(|cell| {
        let cache = cell.borrow();
        let s = cache.1.get((id - 1) as usize)?.as_deref()?;
        Some(f(s.as_str()))
    })
}
fn with_str2<R>(a: i64, b: i64, f: impl FnOnce(&str, &str) -> R) -> Option<R> {
    if a == 0 || b == 0 {
        return None;
    }
    if is_cstr_handle(a) {
        let sa = lookup_cstr_slice(a)?;
        return with_str(b, |sb| f(sa, sb));
    }
    if is_cstr_handle(b) {
        let sb = lookup_cstr_slice(b)?;
        return with_str(a, |sa| f(sa, sb));
    }
    if a > 0 || b > 0 {
        ensure_global_str_cache();
    }
    match (a < 0, b < 0) {
        (true, true) => {
            let ia = (-1 - a) as usize;
            let ib = (-1 - b) as usize;
            TL_STRS.with(|cell| {
                let v = cell.borrow();
                if ia >= v.len || ib >= v.len {
                    return None;
                }
                let sa = v.slots.get(ia)?.as_str();
                let sb = v.slots.get(ib)?.as_str();
                Some(f(sa, sb))
            })
        }
        (true, false) => {
            let ia = (-1 - a) as usize;
            TL_GLOBAL_STRS.with(|gcell| {
                let g = gcell.borrow();
                let sb = g.1.get((b - 1) as usize)?.as_deref()?;
                TL_STRS.with(|cell| {
                    let v = cell.borrow();
                    if ia >= v.len {
                        return None;
                    }
                    let sa = v.slots.get(ia)?.as_str();
                    Some(f(sa, sb.as_str()))
                })
            })
        }
        (false, true) => {
            let ib = (-1 - b) as usize;
            TL_GLOBAL_STRS.with(|gcell| {
                let g = gcell.borrow();
                let sa = g.1.get((a - 1) as usize)?.as_deref()?;
                TL_STRS.with(|cell| {
                    let v = cell.borrow();
                    if ib >= v.len {
                        return None;
                    }
                    let sb = v.slots.get(ib)?.as_str();
                    Some(f(sa.as_str(), sb))
                })
            })
        }
        (false, false) => TL_GLOBAL_STRS.with(|gcell| {
            let g = gcell.borrow();
            let sa = g.1.get((a - 1) as usize)?.as_deref()?;
            let sb = g.1.get((b - 1) as usize)?.as_deref()?;
            Some(f(sa.as_str(), sb.as_str()))
        }),
    }
}
fn with_str3<R>(a: i64, b: i64, c: i64, f: impl FnOnce(&str, &str, &str) -> R) -> Option<R> {
    if a == 0 || b == 0 || c == 0 {
        return None;
    }
    if is_cstr_handle(a) || is_cstr_handle(b) || is_cstr_handle(c) {
        return with_str(a, |sa| with_str2(b, c, |sb, sc| f(sa, sb, sc))).flatten();
    }
    if a > 0 || b > 0 || c > 0 {
        ensure_global_str_cache();
    }
    TL_GLOBAL_STRS.with(|gcell| {
        let g = gcell.borrow();
        TL_STRS.with(|cell| {
            let tl = cell.borrow();
            let resolve = |id: i64| -> Option<&str> {
                if id < 0 {
                    let idx = (-id - 1) as usize;
                    if idx < tl.len {
                        tl.slots.get(idx).map(String::as_str)
                    } else {
                        None
                    }
                } else {
                    g.1.get((id - 1) as usize)?.as_deref().map(String::as_str)
                }
            };
            Some(f(resolve(a)?, resolve(b)?, resolve(c)?))
        })
    })
}
fn get_str(id: i64) -> Option<String> {
    with_str(id, str::to_string)
}
fn insert_bytes(b: Vec<u8>) -> i64 {
    let id = alloc_id();
    if let Ok(mut t) = bytes_tbl().lock() {
        t.insert(id, b);
    }
    id
}
fn get_bytes(id: i64) -> Option<Vec<u8>> {
    bytes_tbl().lock().ok()?.get(&id).cloned()
}
fn split_args(args: &str) -> Vec<String> {
    if args.is_empty() {
        Vec::new()
    } else if args.contains('\0') {
        args.split('\0')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    } else {
        args.split_whitespace().map(str::to_string).collect()
    }
}

// ---------- Strings ----------

/// # Safety
/// `ptr` must be valid for `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_str_intern(ptr: *const u8, len: usize) -> i64 {
    if ptr.is_null() {
        return insert_str_global(String::new());
    }
    // SAFETY: Caller passes valid static string literal slice from C11 codegen.
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    insert_str_global(String::from_utf8_lossy(bytes).into_owned())
}

/// Copy a `Str` handle's UTF-8 bytes into `dst` (up to `cap` bytes), or return byte length if `dst` is null.
///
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

/// Allocate a `Str` handle from raw UTF-8 bytes directly in the active arena (`TL_STRS` when
/// inside a scoped loop, or global slab otherwise) in a single thread-local borrow.
///
/// # Safety
/// `ptr` must be valid for `len` bytes when `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_str_new_raw(ptr: *const u8, len: i64) -> i64 {
    if ptr.is_null() || len <= 0 {
        if TL_STR_ACTIVE.with(Cell::get) {
            return TL_STRS.with(|cell| cell.borrow_mut().push_str_slice(""));
        }
        return insert_str_global(String::new());
    }
    // SAFETY: Caller guarantees `ptr` is valid for `len` bytes.
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
    if TL_STR_ACTIVE.with(Cell::get) {
        return match std::str::from_utf8(bytes) {
            Ok(s) => TL_STRS.with(|cell| cell.borrow_mut().push_str_slice(s)),
            Err(_) => {
                let owned = String::from_utf8_lossy(bytes).into_owned();
                TL_STRS.with(|cell| cell.borrow_mut().push_owned(owned))
            }
        };
    }
    insert_str_global(String::from_utf8_lossy(bytes).into_owned())
}

/// Fast-path `Str` allocation for compiler-emitted f-strings whose segments are proven valid UTF-8.
///
/// # Safety
/// `ptr` must point to `len` bytes of valid UTF-8 when `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_str_new_utf8(ptr: *const u8, len: i64) -> i64 {
    if ptr.is_null() || len <= 0 {
        if TL_STR_ACTIVE.with(Cell::get) {
            return TL_STRS.with(|cell| cell.borrow_mut().push_str_slice(""));
        }
        return insert_str_global(String::new());
    }
    // SAFETY: Caller passes a valid byte range `[ptr, ptr+len)`.
    // Validate UTF-8 rather than using `from_utf8_unchecked` so malformed FFI/C bytes can never UB.
    let raw = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
    let cow = String::from_utf8_lossy(raw);
    if TL_STR_ACTIVE.with(Cell::get) {
        return TL_STRS.with(|cell| cell.borrow_mut().push_str_slice(&cow));
    }
    insert_str_global(cow.into_owned())
}

fn push_i64_fast(out: &mut String, n: i64) {
    const LUT: &[u8; 200] = b"0001020304050607080910111213141516171819\
2021222324252627282930313233343536373839\
4041424344454647484950515253545556575859\
6061626364656667686970717273747576777879\
8081828384858687888990919293949596979899";
    let mut buf = [0u8; 24];
    let mut pos = buf.len();
    let neg = n < 0;
    let mut v = n.unsigned_abs();
    while v >= 100 {
        let d = ((v % 100) as usize) * 2;
        v /= 100;
        pos -= 2;
        buf[pos] = LUT[d];
        buf[pos + 1] = LUT[d + 1];
    }
    if v < 10 {
        pos -= 1;
        buf[pos] = b'0' + (v as u8);
    } else {
        let d = (v as usize) * 2;
        pos -= 2;
        buf[pos] = LUT[d];
        buf[pos + 1] = LUT[d + 1];
    }
    if neg {
        pos -= 1;
        buf[pos] = b'-';
    }
    // SAFETY: `buf[pos..]` contains strictly ASCII digits and optional leading '-'.
    let s = unsafe { std::str::from_utf8_unchecked(&buf[pos..]) };
    out.push_str(s);
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_from_i64(n: i64) -> i64 {
    insert_str_with(|out| push_i64_fast(out, n))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_from_f64_bits(bits: i64) -> i64 {
    let f = f64::from_bits(bits as u64);
    insert_str_with(|out| {
        use std::fmt::Write as _;
        let _ = write!(out, "{f}");
    })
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
            crate::coreutils_core::format_with_spec_core(val, kind, Some(s), spec)
        })
        .unwrap_or_default()
    } else {
        with_str(spec_id, |spec| {
            crate::coreutils_core::format_with_spec_core(val, kind, None, spec)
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
pub extern "C" fn tk_rt_str_from_bool(b: i64) -> i64 {
    insert_str_with(|out| {
        out.push_str(if b != 0 { "true" } else { "false" });
    })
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
    insert_str_with(|out| {
        if with_str2(a, b, |sa, sb| {
            out.push_str(sa);
            out.push_str(sb);
        })
        .is_none()
        {
            let _ = with_str(a, |sa| out.push_str(sa));
            let _ = with_str(b, |sb| out.push_str(sb));
        }
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_eq(a: i64, b: i64) -> i64 {
    if a == b && a != 0 {
        return 1;
    }
    with_str2(a, b, |sa, sb| i64::from(sa == sb)).unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_contains(hay: i64, pat: i64) -> i64 {
    with_str2(hay, pat, |h, p| i64::from(h.contains(p))).unwrap_or(0)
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
pub extern "C" fn tk_rt_str_count(hay: i64, pat: i64) -> i64 {
    with_str2(hay, pat, |h, p| {
        if p.is_empty() {
            return 0;
        }
        h.matches(p).count() as i64
    })
    .unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_slice(id: i64, start: i64, end: i64) -> i64 {
    insert_str_with(|out| {
        let _ = with_str(id, |s| {
            let bytes = s.as_bytes();
            let a = (start.max(0) as usize).min(bytes.len());
            let b = (end.max(0) as usize).min(bytes.len()).max(a);
            match std::str::from_utf8(&bytes[a..b]) {
                Ok(st) => out.push_str(st),
                Err(_) => out.push_str(&String::from_utf8_lossy(&bytes[a..b])),
            }
        });
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_trim(id: i64) -> i64 {
    insert_str_with(|out| {
        let _ = with_str(id, |s| out.push_str(s.trim()));
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_starts_with(id: i64, pat: i64) -> i64 {
    with_str2(id, pat, |s, p| i64::from(s.starts_with(p))).unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_ends_with(id: i64, pat: i64) -> i64 {
    with_str2(id, pat, |s, p| i64::from(s.ends_with(p))).unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_split_count(id: i64, sep: i64) -> i64 {
    with_str2(id, sep, |s, sp| {
        if s.is_empty() {
            0
        } else if sp.is_empty() {
            1
        } else {
            s.split(sp).count() as i64
        }
    })
    .unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_split_get(id: i64, sep: i64, idx: i64) -> i64 {
    insert_str_with(|out| {
        if idx < 0 {
            return;
        }
        let _ = with_str2(id, sep, |s, sp| {
            if sp.is_empty() {
                if idx == 0 {
                    out.push_str(s);
                }
            } else if let Some(part) = s.split(sp).nth(idx as usize) {
                out.push_str(part);
            }
        });
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_to_i64(id: i64, def: i64) -> i64 {
    with_str(id, |s| s.trim().parse::<i64>().unwrap_or(def)).unwrap_or(def)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_to_f64_bits(id: i64, def_bits: i64) -> i64 {
    with_str(id, |s| {
        s.trim()
            .parse::<f64>()
            .map_or(def_bits, |f| f.to_bits() as i64)
    })
    .unwrap_or(def_bits)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_replace(id: i64, from: i64, to: i64) -> i64 {
    insert_str_with(|out| {
        let _ = with_str3(id, from, to, |s, f, t| {
            if f.is_empty() {
                out.push_str(s);
                return;
            }
            let mut rest = s;
            while let Some(pos) = rest.find(f) {
                out.push_str(&rest[..pos]);
                out.push_str(t);
                rest = &rest[pos + f.len()..];
            }
            out.push_str(rest);
        });
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_print(id: i64) -> i64 {
    with_str(id, |s| {
        let _ = crate::coreutils_core::stdout_flush();
        println!("{s}");
        s.len() as i64
    })
    .unwrap_or_else(|| {
        println!();
        0
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_eprint_str(id: i64) -> i64 {
    with_str(id, |s| {
        eprintln!("{s}");
        s.len() as i64
    })
    .unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_free(id: i64) -> i64 {
    if id <= 0 || is_cstr_handle(id) {
        return i64::from(is_cstr_handle(id));
    }
    if let Ok(mut t) = str_slab().write()
        && let Some(slot) = t.get_mut((id - 1) as usize)
        && slot.is_some()
    {
        *slot = None;
        STR_SLAB_FREE_GEN.fetch_add(1, Ordering::Release);
        return 1;
    }
    0
}

// ---------- Vec, Map, Bytes, Obj, Enum, RAII Drop ----------

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_vec_new() -> i64 {
    let id = alloc_id();
    if let Ok(mut t) = vec_tbl().lock() {
        t.insert(id, Vec::new());
    }
    id
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_vec_push(id: i64, v: i64) -> i64 {
    if let Ok(mut t) = vec_tbl().lock()
        && let Some(vec) = t.get_mut(&id)
    {
        vec.push(v);
        return vec.len() as i64;
    }
    -1
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_vec_get(id: i64, idx: i64) -> i64 {
    if idx < 0 {
        return 0;
    }
    vec_tbl()
        .lock()
        .ok()
        .and_then(|t| t.get(&id)?.get(idx as usize).copied())
        .unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_vec_set(id: i64, idx: i64, val: i64) -> i64 {
    if idx < 0 {
        return 0;
    }
    if let Ok(mut t) = vec_tbl().lock()
        && let Some(slot) = t.get_mut(&id).and_then(|v| v.get_mut(idx as usize))
    {
        *slot = val;
        return 1;
    }
    0
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_vec_len(id: i64) -> i64 {
    vec_tbl()
        .lock()
        .ok()
        .and_then(|t| t.get(&id).map(|v| v.len() as i64))
        .unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_vec_sum(id: i64) -> i64 {
    vec_tbl()
        .lock()
        .ok()
        .and_then(|t| Some(t.get(&id)?.iter().copied().fold(0i64, i64::wrapping_add)))
        .unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_vec_sort(id: i64) -> i64 {
    if let Ok(mut t) = vec_tbl().lock()
        && let Some(v) = t.get_mut(&id)
    {
        v.sort_unstable();
        return v.len() as i64;
    }
    0
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_vec_pop(id: i64) -> i64 {
    vec_tbl()
        .lock()
        .ok()
        .and_then(|mut t| t.get_mut(&id)?.pop())
        .unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_vec_free(id: i64) -> i64 {
    i64::from(
        vec_tbl()
            .lock()
            .ok()
            .is_some_and(|mut t| t.remove(&id).is_some()),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_map_new() -> i64 {
    let id = alloc_id();
    if let Ok(mut t) = map_tbl().lock() {
        t.insert(id, HashMap::new());
    }
    id
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_map_set(id: i64, k: i64, v: i64) -> i64 {
    if let Ok(mut t) = map_tbl().lock()
        && let Some(m) = t.get_mut(&id)
    {
        m.insert(k, v);
        return m.len() as i64;
    }
    -1
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_map_get(id: i64, k: i64, def: i64) -> i64 {
    map_tbl()
        .lock()
        .ok()
        .and_then(|t| t.get(&id)?.get(&k).copied())
        .unwrap_or(def)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_map_has(id: i64, k: i64) -> i64 {
    i64::from(
        map_tbl()
            .lock()
            .ok()
            .is_some_and(|t| t.get(&id).is_some_and(|m| m.contains_key(&k))),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_map_del(id: i64, k: i64) -> i64 {
    i64::from(
        map_tbl()
            .lock()
            .ok()
            .is_some_and(|mut t| t.get_mut(&id).is_some_and(|m| m.remove(&k).is_some())),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_map_len(id: i64) -> i64 {
    map_tbl()
        .lock()
        .ok()
        .and_then(|t| t.get(&id).map(|m| m.len() as i64))
        .unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_map_free(id: i64) -> i64 {
    i64::from(
        map_tbl()
            .lock()
            .ok()
            .is_some_and(|mut t| t.remove(&id).is_some()),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_enum_make(tag: i64, a0: i64, a1: i64, a2: i64) -> i64 {
    let id = alloc_id();
    if let Ok(mut t) = enum_tbl().lock() {
        t.insert(
            id,
            EnumVal {
                tag,
                fields: [a0, a1, a2, 0],
            },
        );
    }
    id
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_enum_tag(id: i64) -> i64 {
    enum_tbl()
        .lock()
        .ok()
        .and_then(|t| t.get(&id).map(|e| e.tag))
        .unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_enum_field(id: i64, idx: i64) -> i64 {
    if !(0..4).contains(&idx) {
        return 0;
    }
    enum_tbl()
        .lock()
        .ok()
        .and_then(|t| t.get(&id).map(|e| e.fields[idx as usize]))
        .unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_enum_free(id: i64) -> i64 {
    i64::from(
        enum_tbl()
            .lock()
            .ok()
            .is_some_and(|mut t| t.remove(&id).is_some()),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_obj_new(nfields: i64) -> i64 {
    let id = alloc_id();
    let n = nfields.clamp(0, 256) as usize;
    if let Ok(mut t) = obj_tbl().lock() {
        t.insert(id, vec![0; n]);
    }
    id
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_obj_get(id: i64, idx: i64) -> i64 {
    if idx < 0 {
        return 0;
    }
    obj_tbl()
        .lock()
        .ok()
        .and_then(|t| t.get(&id)?.get(idx as usize).copied())
        .unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_obj_set(id: i64, idx: i64, val: i64) -> i64 {
    if idx < 0 {
        return -1;
    }
    if let Ok(mut t) = obj_tbl().lock()
        && let Some(slot) = t.get_mut(&id).and_then(|v| v.get_mut(idx as usize))
    {
        *slot = val;
        return 0;
    }
    -1
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_obj_free(id: i64) -> i64 {
    i64::from(
        obj_tbl()
            .lock()
            .ok()
            .is_some_and(|mut t| t.remove(&id).is_some()),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_new() -> i64 {
    insert_bytes(Vec::new())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_from_str(s: i64) -> i64 {
    insert_bytes(get_str(s).unwrap_or_default().into_bytes())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_to_str(b: i64) -> i64 {
    insert_str(String::from_utf8_lossy(&get_bytes(b).unwrap_or_default()).into_owned())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_len(b: i64) -> i64 {
    bytes_tbl()
        .lock()
        .ok()
        .and_then(|t| t.get(&b).map(|v| v.len() as i64))
        .unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_push_u8(b: i64, v: i64) -> i64 {
    if let Ok(mut t) = bytes_tbl().lock()
        && let Some(vec) = t.get_mut(&b)
    {
        vec.push((v & 0xFF) as u8);
        return vec.len() as i64;
    }
    -1
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_push_u16_le(b: i64, v: i64) -> i64 {
    if let Ok(mut t) = bytes_tbl().lock()
        && let Some(vec) = t.get_mut(&b)
    {
        vec.extend_from_slice(&(v as u16).to_le_bytes());
        return vec.len() as i64;
    }
    -1
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_push_u16_be(b: i64, v: i64) -> i64 {
    if let Ok(mut t) = bytes_tbl().lock()
        && let Some(vec) = t.get_mut(&b)
    {
        vec.extend_from_slice(&(v as u16).to_be_bytes());
        return vec.len() as i64;
    }
    -1
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_push_u32_le(b: i64, v: i64) -> i64 {
    if let Ok(mut t) = bytes_tbl().lock()
        && let Some(vec) = t.get_mut(&b)
    {
        vec.extend_from_slice(&(v as u32).to_le_bytes());
        return vec.len() as i64;
    }
    -1
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_push_u32_be(b: i64, v: i64) -> i64 {
    if let Ok(mut t) = bytes_tbl().lock()
        && let Some(vec) = t.get_mut(&b)
    {
        vec.extend_from_slice(&(v as u32).to_be_bytes());
        return vec.len() as i64;
    }
    -1
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_push_u64_le(b: i64, v: i64) -> i64 {
    if let Ok(mut t) = bytes_tbl().lock()
        && let Some(vec) = t.get_mut(&b)
    {
        vec.extend_from_slice(&(v as u64).to_le_bytes());
        return vec.len() as i64;
    }
    -1
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_push_u64_be(b: i64, v: i64) -> i64 {
    if let Ok(mut t) = bytes_tbl().lock()
        && let Some(vec) = t.get_mut(&b)
    {
        vec.extend_from_slice(&(v as u64).to_be_bytes());
        return vec.len() as i64;
    }
    -1
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_push_bytes(dst: i64, src: i64) -> i64 {
    let Some(data) = get_bytes(src) else {
        return -1;
    };
    if let Ok(mut t) = bytes_tbl().lock()
        && let Some(vec) = t.get_mut(&dst)
    {
        vec.extend_from_slice(&data);
        return vec.len() as i64;
    }
    -1
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_get_u8(b: i64, off: i64) -> i64 {
    if off < 0 {
        return -1;
    }
    bytes_tbl()
        .lock()
        .ok()
        .and_then(|t| t.get(&b)?.get(off as usize).map(|&x| i64::from(x)))
        .unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_set_u8(b: i64, off: i64, v: i64) -> i64 {
    if off < 0 {
        return -1;
    }
    if let Ok(mut t) = bytes_tbl().lock()
        && let Some(slot) = t.get_mut(&b).and_then(|vec| vec.get_mut(off as usize))
    {
        *slot = (v & 0xFF) as u8;
        return 0;
    }
    -1
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_read_u16_le(b: i64, off: i64) -> i64 {
    if off < 0 {
        return -1;
    }
    let i = off as usize;
    bytes_tbl()
        .lock()
        .ok()
        .and_then(|t| {
            Some(i64::from(u16::from_le_bytes(
                t.get(&b)?.get(i..i + 2)?.try_into().ok()?,
            )))
        })
        .unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_read_u16_be(b: i64, off: i64) -> i64 {
    if off < 0 {
        return -1;
    }
    let i = off as usize;
    bytes_tbl()
        .lock()
        .ok()
        .and_then(|t| {
            Some(i64::from(u16::from_be_bytes(
                t.get(&b)?.get(i..i + 2)?.try_into().ok()?,
            )))
        })
        .unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_read_u32_le(b: i64, off: i64) -> i64 {
    if off < 0 {
        return -1;
    }
    let i = off as usize;
    bytes_tbl()
        .lock()
        .ok()
        .and_then(|t| {
            Some(i64::from(u32::from_le_bytes(
                t.get(&b)?.get(i..i + 4)?.try_into().ok()?,
            )))
        })
        .unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_read_u32_be(b: i64, off: i64) -> i64 {
    if off < 0 {
        return -1;
    }
    let i = off as usize;
    bytes_tbl()
        .lock()
        .ok()
        .and_then(|t| {
            Some(i64::from(u32::from_be_bytes(
                t.get(&b)?.get(i..i + 4)?.try_into().ok()?,
            )))
        })
        .unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_read_u64_le(b: i64, off: i64) -> i64 {
    if off < 0 {
        return -1;
    }
    let i = off as usize;
    bytes_tbl()
        .lock()
        .ok()
        .and_then(|t| Some(u64::from_le_bytes(t.get(&b)?.get(i..i + 8)?.try_into().ok()?) as i64))
        .unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_read_u64_be(b: i64, off: i64) -> i64 {
    if off < 0 {
        return -1;
    }
    let i = off as usize;
    bytes_tbl()
        .lock()
        .ok()
        .and_then(|t| Some(u64::from_be_bytes(t.get(&b)?.get(i..i + 8)?.try_into().ok()?) as i64))
        .unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_slice(b: i64, start: i64, end: i64) -> i64 {
    let data = get_bytes(b).unwrap_or_default();
    let a = (start.max(0) as usize).min(data.len());
    let z = (end.max(0) as usize).min(data.len()).max(a);
    insert_bytes(data[a..z].to_vec())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_eq(a: i64, b: i64) -> i64 {
    match (get_bytes(a), get_bytes(b)) {
        (Some(ba), Some(bb)) => i64::from(ba == bb),
        _ => 0,
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_free(b: i64) -> i64 {
    i64::from(
        bytes_tbl()
            .lock()
            .ok()
            .is_some_and(|mut t| t.remove(&b).is_some()),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_drop_handle(kind: i64, id: i64) -> i64 {
    if id <= 0 {
        return 0;
    }
    match kind {
        1 => tk_rt_vec_free(id),
        2 => tk_rt_map_free(id),
        3 => tk_rt_bytes_free(id),
        4 => tk_rt_obj_free(id),
        5 => tk_rt_enum_free(id),
        6 => tk_rt_smap_free(id),
        7 => tk_rt_svec_free(id),
        _ => 0,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_live_handles() -> i64 {
    let n = vec_tbl().lock().map_or(0, |t| t.len())
        + map_tbl().lock().map_or(0, |t| t.len())
        + bytes_tbl().lock().map_or(0, |t| t.len())
        + obj_tbl().lock().map_or(0, |t| t.len())
        + enum_tbl().lock().map_or(0, |t| t.len());
    n as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mem_stats(which: i64) -> i64 {
    if which == 0 { tk_rt_live_handles() } else { 0 }
}

// ---------- CLI, Env, FS, Stdio ----------

static CLI_ARGS: OnceLock<Vec<String>> = OnceLock::new();
static CLI_ARGV0: OnceLock<String> = OnceLock::new();

/// Initialize CLI arguments passed from the generated C `main(argc, argv)`.
/// Required on musl/macOS/Windows where Rust's staticlib `std::env::args()` does not
/// automatically hook the C entry point's `argc`/`argv`.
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
    insert_str(crate::coreutils_core::path_basename(&raw))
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
        return insert_str(String::new());
    }
    if let Some(args) = CLI_ARGS.get() {
        return insert_str(args.get(idx as usize).cloned().unwrap_or_default());
    }
    insert_str(std::env::args().nth((idx as usize) + 1).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_env_get(name: i64) -> i64 {
    insert_str(std::env::var(get_str(name).unwrap_or_default()).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_env_has(name: i64) -> i64 {
    i64::from(std::env::var_os(get_str(name).unwrap_or_default()).is_some())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cwd_str() -> i64 {
    insert_str(
        std::env::current_dir()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| ".".to_string()),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_stdin_read_line() -> i64 {
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    insert_str(line.trim_end_matches(&['\r', '\n'][..]).to_string())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_write_str(path: i64, content: i64) -> i64 {
    let (Some(p), Some(c)) = (get_str(path), get_str(content)) else {
        return -1;
    };
    if crate::tasks_core::memfs_write(&p, &c) {
        return c.len() as i64;
    }
    if std::fs::write(&p, c.as_bytes()).is_ok() {
        c.len() as i64
    } else {
        -2
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_append_str(path: i64, content: i64) -> i64 {
    with_str2(path, content, |p, c| {
        if crate::tasks_core::memfs_append(p, c) {
            return c.len() as i64;
        }
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)
            && f.write_all(c.as_bytes()).is_ok()
        {
            c.len() as i64
        } else {
            -2
        }
    })
    .unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_read_str(path: i64) -> i64 {
    let Some(p) = get_str(path) else {
        return insert_str(String::new());
    };
    if crate::tasks_core::memfs_active() {
        return insert_str(crate::tasks_core::memfs_read(&p).unwrap_or_default());
    }
    insert_str(std::fs::read_to_string(p).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_exists_str(path: i64) -> i64 {
    get_str(path).map_or(0, |p| {
        if let Some(ex) = crate::tasks_core::memfs_exists(&p) {
            return i64::from(ex);
        }
        i64::from(Path::new(&p).exists())
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_remove(path: i64) -> i64 {
    get_str(path).map_or(0, |p| i64::from(std::fs::remove_file(p).is_ok()))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_mkdir_all(path: i64) -> i64 {
    get_str(path).map_or(0, |p| i64::from(std::fs::create_dir_all(p).is_ok()))
}

// ---------- SysRaw, Linux Mount/FUSE/NetNS, Processes ----------

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_getpid() -> i64 {
    i64::from(std::process::id())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_getuid() -> i64 {
    linux_sys::current_uid()
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_resolve_beneath(root: i64, rel: i64) -> i64 {
    let (Some(r), Some(p)) = (get_str(root), get_str(rel)) else {
        return -1;
    };
    match linux_sys::resolve_beneath(Path::new(&r), Path::new(&p)) {
        Ok(res) => i64::from(res.exists()),
        Err(_) => -1,
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_userns_available() -> i64 {
    i64::from(linux_sys::userns_available())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_tun_available() -> i64 {
    i64::from(linux_sys::tun_available())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_mount_tier() -> i64 {
    linux_sys::probe_mount_tier()
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_mount_9p_cmd(host: i64, port: i64, mnt: i64) -> i64 {
    let h = get_str(host).unwrap_or_else(|| "127.0.0.1".to_string());
    let m = get_str(mnt).unwrap_or_else(|| "/mnt/back9".to_string());
    let p = port.clamp(1, 65535);
    insert_str(format!(
        "mount -t 9p -o trans=tcp,port={p},version=9p2000.L,cache=loose {h} {m}"
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_mount_9p_direct(target: i64, rfd: i64, wfd: i64) -> i64 {
    let tgt = get_str(target).unwrap_or_else(|| "/mnt/back9".to_string());
    i64::from(linux_sys::mount_9p_direct_fd(Path::new(&tgt), rfd as i32, wfd as i32).is_ok())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_materialize_closure(src: i64, csv: i64, dst: i64) -> i64 {
    let (Some(s), Some(c), Some(d)) = (get_str(src), get_str(csv), get_str(dst)) else {
        return -1;
    };
    linux_sys::materialize_nix_closure(Path::new(&s), &c, Path::new(&d)).map_or(-1, |n| n as i64)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_pty_exec(cmd: i64, args: i64, rows: i64, cols: i64) -> i64 {
    let c = get_str(cmd).unwrap_or_default();
    let a = get_str(args).unwrap_or_default();
    Command::new(&c)
        .args(split_args(&a))
        .env("LINES", rows.clamp(1, 1000).to_string())
        .env("COLUMNS", cols.clamp(1, 1000).to_string())
        .output()
        .map_or(-127, |o| i64::from(o.status.code().unwrap_or(-1)))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_install_signals() -> i64 {
    linux_sys::install_signals()
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_poll_signal() -> i64 {
    linux_sys::poll_signal()
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_tty_cols() -> i64 {
    linux_sys::tty_cols()
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_tty_rows() -> i64 {
    linux_sys::tty_rows()
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_poll_fd(fd: i64, timeout_ms: i64) -> i64 {
    linux_sys::poll_fd(fd, timeout_ms)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_nix_closure(spec: i64) -> i64 {
    insert_str(linux_sys::resolve_nix_closure(
        &get_str(spec).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_write_resolv_conf(dir: i64, dns: i64) -> i64 {
    let d = get_str(dir).unwrap_or_else(|| "/tmp".to_string());
    let ip = get_str(dns).unwrap_or_else(|| "10.200.0.1".to_string());
    insert_str(
        linux_sys::write_resolv_conf(Path::new(&d), &ip)
            .map(|p| p.display().to_string())
            .unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_exec_stdout(cmd: i64, args: i64) -> i64 {
    let c = get_str(cmd).unwrap_or_default();
    let a = get_str(args).unwrap_or_default();
    let out = Command::new(&c)
        .args(split_args(&a))
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    insert_str(out)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_exec_code(cmd: i64, args: i64) -> i64 {
    let c = get_str(cmd).unwrap_or_default();
    let a = get_str(args).unwrap_or_default();
    Command::new(&c)
        .args(split_args(&a))
        .status()
        .map_or(-127, |s| i64::from(s.code().unwrap_or(-1)))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_spawn_pipe(cmd: i64, args: i64) -> i64 {
    let c = get_str(cmd).unwrap_or_default();
    let a = get_str(args).unwrap_or_default();
    let Ok(mut child) = Command::new(&c)
        .args(split_args(&a))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return -1;
    };
    let stdin = child.stdin.take();
    let stdout = child.stdout.take().map(BufReader::new);
    let id = alloc_id();
    if let Ok(mut t) = proc_tbl().lock() {
        t.insert(
            id,
            PipedProc {
                child,
                stdin,
                stdout,
            },
        );
    }
    id
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_write_line(pid: i64, line: i64) -> i64 {
    let l = get_str(line).unwrap_or_default();
    let Ok(mut t) = proc_tbl().lock() else {
        return -1;
    };
    let Some(p) = t.get_mut(&pid) else { return -2 };
    let Some(s) = p.stdin.as_mut() else { return -3 };
    if writeln!(s, "{l}").is_err() || s.flush().is_err() {
        return -4;
    }
    (l.len() + 1) as i64
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_read_line(pid: i64) -> i64 {
    let Ok(mut t) = proc_tbl().lock() else {
        return insert_str(String::new());
    };
    let Some(p) = t.get_mut(&pid) else {
        return insert_str(String::new());
    };
    let Some(s) = p.stdout.as_mut() else {
        return insert_str(String::new());
    };
    let mut line = String::new();
    let _ = s.read_line(&mut line);
    insert_str(line.trim_end_matches(&['\r', '\n'][..]).to_string())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_wait(pid: i64) -> i64 {
    if let Some(rc) = crate::posix_sys::proc_wait_managed(pid) {
        return rc;
    }
    let opt = proc_tbl().lock().ok().and_then(|mut t| t.remove(&pid));
    let Some(mut p) = opt else { return -1 };
    drop(p.stdin.take());
    p.child
        .wait()
        .map_or(-2, |s| i64::from(s.code().unwrap_or(-1)))
}

// ---------- Channels & back9-mux (In-memory, TCP, & Real Stdio Pipes) ----------

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_chan_new(cap: i64) -> i64 {
    let id = alloc_id();
    if let Ok(mut t) = chan_tbl().lock() {
        t.insert(
            id,
            Arc::new(BoundedChannel::new(cap.clamp(1, 1_000_000) as usize)),
        );
    }
    id
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_chan_send(id: i64, val: i64) -> i64 {
    let ch = chan_tbl().lock().ok().and_then(|t| t.get(&id).cloned());
    ch.map_or(-1, |c| if c.send(val).is_ok() { 0 } else { -1 })
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_chan_try_send(id: i64, val: i64) -> i64 {
    let ch = chan_tbl().lock().ok().and_then(|t| t.get(&id).cloned());
    ch.map_or(-1, |c| c.try_send(val))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_chan_recv(id: i64) -> i64 {
    let ch = chan_tbl().lock().ok().and_then(|t| t.get(&id).cloned());
    ch.and_then(|c| c.recv()).unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_chan_try_recv(id: i64) -> i64 {
    let ch = chan_tbl().lock().ok().and_then(|t| t.get(&id).cloned());
    ch.and_then(|c| c.try_recv()).unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_chan_select2(a: i64, b: i64) -> i64 {
    let (ca, cb) = chan_tbl()
        .lock()
        .ok()
        .map_or((None, None), |t| (t.get(&a).cloned(), t.get(&b).cloned()));
    if ca.as_ref().is_some_and(|c| c.has_ready()) {
        1
    } else if cb.as_ref().is_some_and(|c| c.has_ready()) {
        2
    } else {
        0
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_chan_len(id: i64) -> i64 {
    chan_tbl()
        .lock()
        .ok()
        .and_then(|t| t.get(&id).map(|c| c.len() as i64))
        .unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_chan_close(id: i64) -> i64 {
    if let Ok(t) = chan_tbl().lock()
        && let Some(c) = t.get(&id)
    {
        c.close();
        return 0;
    }
    -1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mux_new() -> i64 {
    let id = alloc_id();
    if let Ok(mut t) = mux_tbl().lock() {
        t.insert(id, MuxSession::new());
    }
    id
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mux_open(mux: i64, _kind: i64, window: i64) -> i64 {
    let Ok(mut t) = mux_tbl().lock() else {
        return -1;
    };
    let Some(m) = t.get_mut(&mux) else { return -2 };
    i64::from(m.open_stream(window.clamp(1, 16 * 1024 * 1024) as u32))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mux_send_bytes(mux: i64, sid: i64, bytes: i64) -> i64 {
    let Some(data) = get_bytes(bytes) else {
        return -1;
    };
    let Ok(mut t) = mux_tbl().lock() else {
        return -1;
    };
    let Some(m) = t.get_mut(&mux) else { return -2 };
    m.send_data(sid as u32, &data).map_or(-3, |n| n as i64)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mux_recv_bytes(mux: i64, sid: i64) -> i64 {
    let Ok(mut t) = mux_tbl().lock() else {
        return -1;
    };
    let Some(m) = t.get_mut(&mux) else { return -2 };
    m.recv_data(sid as u32).map_or(-1, insert_bytes)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mux_send_control(mux: i64, op: i64, a0: i64, a1: i64) -> i64 {
    let cop = match op {
        1 => ControlOp::Handshake,
        2 => ControlOp::Resize,
        3 => ControlOp::Signal,
        4 => ControlOp::ExitCode,
        _ => ControlOp::WindowUpdate,
    };
    let Ok(mut t) = mux_tbl().lock() else {
        return -1;
    };
    let Some(m) = t.get_mut(&mux) else { return -2 };
    m.send_control(cop, &[a0 as u32, a1 as u32]) as i64
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mux_poll_control(mux: i64) -> i64 {
    let Ok(mut t) = mux_tbl().lock() else {
        return -1;
    };
    let Some(m) = t.get_mut(&mux) else { return -2 };
    m.pop_control().map_or(-1, insert_bytes)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mux_credit(mux: i64, sid: i64) -> i64 {
    mux_tbl()
        .lock()
        .ok()
        .and_then(|t| t.get(&mux).map(|m| m.credit(sid as u32)))
        .unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mux_replenish(mux: i64, sid: i64, delta: i64) -> i64 {
    let Ok(mut t) = mux_tbl().lock() else {
        return -1;
    };
    let Some(m) = t.get_mut(&mux) else { return -2 };
    m.replenish(sid as u32, delta.max(0) as u32)
        .map_or(-3, i64::from)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mux_close_stream(mux: i64, sid: i64) -> i64 {
    let Ok(mut t) = mux_tbl().lock() else {
        return 0;
    };
    let Some(m) = t.get_mut(&mux) else { return 0 };
    i64::from(m.close_stream(sid as u32))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mux_serve_tcp(bind_port: i64) -> i64 {
    let Ok(srv) = LiveMuxTcpServer::start(bind_port.clamp(0, 65535) as u16) else {
        return -1;
    };
    let id = alloc_id();
    if let Ok(mut t) = mux_tcp_tbl().lock() {
        t.insert(id, srv);
    }
    id
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mux_tcp_port(srv: i64) -> i64 {
    mux_tcp_tbl()
        .lock()
        .ok()
        .and_then(|t| t.get(&srv).map(|s| i64::from(s.port)))
        .unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mux_tcp_roundtrip(port: i64, sid: i64, kind: i64, bytes: i64) -> i64 {
    let Some(data) = get_bytes(bytes) else {
        return -1;
    };
    let k = ChannelKind::from_u8(kind as u8).unwrap_or(ChannelKind::Stdio);
    mux_stdio::mux_tcp_roundtrip(port.clamp(1, 65535) as u16, sid.max(0) as u32, k, &data)
        .map_or(-2, insert_bytes)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mux_tcp_stop(srv: i64) -> i64 {
    if let Some(s) = mux_tcp_tbl().lock().ok().and_then(|mut t| t.remove(&srv)) {
        s.stop();
        return 1;
    }
    0
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mux_serve_stdio() -> i64 {
    mux_stdio::serve_mux_stdio().map_or(-1, |n| n as i64)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mux_stdio_roundtrip(cmd: i64, args: i64, sid: i64, bytes: i64) -> i64 {
    let c = get_str(cmd).unwrap_or_default();
    let a = split_args(&get_str(args).unwrap_or_default());
    let Some(data) = get_bytes(bytes) else {
        return -1;
    };
    mux_stdio::mux_stdio_roundtrip_proc(&c, &a, sid.max(0) as u32, ChannelKind::NineP, &data)
        .map_or(-2, insert_bytes)
}

// ---------- 9P2000.L ----------

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ninep_l_serve_local(root: i64) -> i64 {
    let Some(r) = get_str(root) else { return -1 };
    let Ok(srv) = LiveNinePLServer::start(NinePLProvider::LocalFs {
        root: PathBuf::from(r),
    }) else {
        return -2;
    };
    let id = alloc_id();
    if let Ok(mut t) = ninep_tbl().lock() {
        t.insert(id, srv);
    }
    id
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ninep_l_serve_nix_closure(root: i64, csv: i64) -> i64 {
    let (Some(r), Some(c)) = (get_str(root), get_str(csv)) else {
        return -1;
    };
    let allowed: BTreeSet<String> = c
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let Ok(srv) = LiveNinePLServer::start(NinePLProvider::NixStore {
        store_root: PathBuf::from(r),
        allowed,
    }) else {
        return -2;
    };
    let id = alloc_id();
    if let Ok(mut t) = ninep_tbl().lock() {
        t.insert(id, srv);
    }
    id
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ninep_l_port(srv: i64) -> i64 {
    ninep_tbl()
        .lock()
        .ok()
        .and_then(|t| t.get(&srv).map(|s| i64::from(s.port)))
        .unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ninep_l_read_str(srv: i64, rel: i64) -> i64 {
    let port = tk_rt_ninep_l_port(srv);
    let r = get_str(rel).unwrap_or_default();
    if port <= 0 {
        return insert_str(String::new());
    }
    let text = NinePLClient::connect(port as u16)
        .and_then(|mut c| c.read_file(&r))
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    insert_str(text)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ninep_l_stat_size(srv: i64, rel: i64) -> i64 {
    let port = tk_rt_ninep_l_port(srv);
    let r = get_str(rel).unwrap_or_default();
    if port <= 0 {
        return -1;
    }
    NinePLClient::connect(port as u16)
        .and_then(|mut c| c.stat_size(&r))
        .map_or(-1, |sz| sz as i64)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ninep_l_readdir_count(srv: i64, rel: i64) -> i64 {
    let port = tk_rt_ninep_l_port(srv);
    let r = get_str(rel).unwrap_or_default();
    if port <= 0 {
        return -1;
    }
    NinePLClient::connect(port as u16)
        .and_then(|mut c| c.readdir_count(&r))
        .map_or(-1, |n| n as i64)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ninep_l_stop(srv: i64) -> i64 {
    if let Some(s) = ninep_tbl().lock().ok().and_then(|mut t| t.remove(&srv)) {
        s.stop();
        return 1;
    }
    0
}

// ---------- L3 IPv4 UDP/TCP Egress, WebSocket & K8s Kubeconfig ----------

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_l3_build_udp(src_port: i64, dst_port: i64, payload: i64) -> i64 {
    let p = get_str(payload).unwrap_or_default();
    insert_bytes(net_egress::build_ipv4_udp_packet(
        Ipv4Addr::new(10, 200, 0, 2),
        Ipv4Addr::new(10, 200, 0, 1),
        src_port.clamp(1, 65535) as u16,
        dst_port.clamp(1, 65535) as u16,
        p.as_bytes(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_l3_verify_ipv4(pkt: i64) -> i64 {
    get_bytes(pkt).map_or(0, |b| i64::from(net_egress::verify_ipv4_header(&b)))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_l3_udp_dst_port(pkt: i64) -> i64 {
    get_bytes(pkt)
        .and_then(|b| net_egress::parse_ipv4_udp(&b).map(|(_, _, _, d, _)| i64::from(d)))
        .unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_l3_udp_payload_str(pkt: i64) -> i64 {
    let s = get_bytes(pkt)
        .and_then(|b| {
            net_egress::parse_ipv4_udp(&b)
                .map(|(_, _, _, _, p)| String::from_utf8_lossy(p).into_owned())
        })
        .unwrap_or_default();
    insert_str(s)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_l3_udp_echo_roundtrip(payload: i64) -> i64 {
    let p = get_str(payload).unwrap_or_default();
    insert_str(net_egress::udp_egress_echo_roundtrip(&p).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_l3_tcp_echo_roundtrip(payload: i64) -> i64 {
    let p = get_str(payload).unwrap_or_default();
    insert_str(net_egress::tcp_egress_echo_roundtrip(&p).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ws_encode_text(text: i64) -> i64 {
    insert_bytes(net_egress::ws_encode_text_frame(
        &get_str(text).unwrap_or_default(),
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ws_decode_text(frame: i64) -> i64 {
    let s = get_bytes(frame)
        .and_then(|b| net_egress::ws_decode_text_frame(&b))
        .unwrap_or_default();
    insert_str(s)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_k8s_ephemeral_patch(target: i64, image: i64, mode: i64) -> i64 {
    let t = get_str(target).unwrap_or_else(|| "app".to_string());
    let im = get_str(image).unwrap_or_else(|| "ghcr.io/back9/stub:latest".to_string());
    let m = get_str(mode).unwrap_or_else(|| "wedge".to_string());
    insert_str(net_egress::build_k8s_ephemeral_patch(&t, &im, &m))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_k8s_kubeconfig_server(path: i64) -> i64 {
    insert_str(net_egress::parse_kubeconfig_server(
        &get_str(path).unwrap_or_default(),
    ))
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
    crate::cli_core::store_new(
        get_str(name).unwrap_or_default(),
        get_str(version).unwrap_or_default(),
        get_str(about).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_subcmd(app: i64, name: i64, about: i64) -> i64 {
    crate::cli_core::store_subcmd(
        app,
        get_str(name).unwrap_or_default(),
        get_str(about).unwrap_or_default(),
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
    let def_str = get_str(default_val).unwrap_or_default();
    crate::cli_core::store_add_arg(
        cmd,
        crate::cli_core::ArgDef {
            name: get_str(name).unwrap_or_default(),
            short: parse_short_char(&get_str(short).unwrap_or_default()),
            kind: crate::cli_core::ArgKind::Str,
            help: get_str(help).unwrap_or_default(),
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
    crate::cli_core::store_add_arg(
        cmd,
        crate::cli_core::ArgDef {
            name: get_str(name).unwrap_or_default(),
            short: parse_short_char(&get_str(short).unwrap_or_default()),
            kind: crate::cli_core::ArgKind::Int,
            help: get_str(help).unwrap_or_default(),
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
    let def_str = get_str(default_val).unwrap_or_default();
    crate::cli_core::store_add_arg(
        cmd,
        crate::cli_core::ArgDef {
            name: get_str(name).unwrap_or_default(),
            short: parse_short_char(&get_str(short).unwrap_or_default()),
            kind: crate::cli_core::ArgKind::Path,
            help: get_str(help).unwrap_or_default(),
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
    crate::cli_core::store_add_arg(
        cmd,
        crate::cli_core::ArgDef {
            name: get_str(name).unwrap_or_default(),
            short: parse_short_char(&get_str(short).unwrap_or_default()),
            kind: crate::cli_core::ArgKind::Flag,
            help: get_str(help).unwrap_or_default(),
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
    crate::cli_core::store_add_arg(
        cmd,
        crate::cli_core::ArgDef {
            name: get_str(name).unwrap_or_default(),
            short: parse_short_char(&get_str(short).unwrap_or_default()),
            kind: crate::cli_core::ArgKind::Count,
            help: get_str(help).unwrap_or_default(),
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
    crate::cli_core::store_add_arg(
        cmd,
        crate::cli_core::ArgDef {
            name: get_str(name).unwrap_or_default(),
            short: None,
            kind: crate::cli_core::ArgKind::Str,
            help: get_str(help).unwrap_or_default(),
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
    crate::cli_core::store_add_arg(
        cmd,
        crate::cli_core::ArgDef {
            name: get_str(name).unwrap_or_default(),
            short: None,
            kind: crate::cli_core::ArgKind::Str,
            help: get_str(help).unwrap_or_default(),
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
    crate::cli_core::store_set_env(
        cmd,
        &get_str(arg_name).unwrap_or_default(),
        get_str(env_var).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_choices(cmd: i64, arg_name: i64, csv: i64) -> i64 {
    crate::cli_core::store_set_choices(
        cmd,
        &get_str(arg_name).unwrap_or_default(),
        &get_str(csv).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_required(cmd: i64, arg_name: i64) -> i64 {
    crate::cli_core::store_set_required(cmd, &get_str(arg_name).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_multi(cmd: i64, arg_name: i64) -> i64 {
    crate::cli_core::store_set_multi(cmd, &get_str(arg_name).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_allow_passthrough(cmd: i64, help: i64) -> i64 {
    crate::cli_core::store_allow_passthrough(cmd, get_str(help).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_parse(app: i64) -> i64 {
    let argv = current_argv();
    crate::cli_core::store_parse(app, &argv, true)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_parse_or_exit(app: i64) -> i64 {
    let argv = current_argv();
    let mid = crate::cli_core::store_parse(app, &argv, true);
    let (handled, code) =
        crate::cli_core::store_match_get(mid, (false, 0), |m| (m.handled, m.exit_code));
    if handled {
        std::process::exit(code as i32);
    }
    mid
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_parse_argv(app: i64, argv_joined: i64) -> i64 {
    let s = get_str(argv_joined).unwrap_or_default();
    let argv: Vec<String> = s.split_whitespace().map(String::from).collect();
    crate::cli_core::store_parse(app, &argv, false)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_handled(mid: i64) -> i64 {
    crate::cli_core::store_match_get(mid, 0, |m| i64::from(m.handled))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_exit_code(mid: i64) -> i64 {
    crate::cli_core::store_match_get(mid, 0, |m| m.exit_code)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_subcommand(mid: i64) -> i64 {
    insert_str(crate::cli_core::store_match_get(mid, String::new(), |m| {
        m.subcommand.clone()
    }))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_get(mid: i64, name: i64) -> i64 {
    let key = crate::cli_core::store_norm_key(&get_str(name).unwrap_or_default());
    let val = crate::cli_core::store_match_get(mid, String::new(), |m| {
        m.values.get(&key).cloned().unwrap_or_default()
    });
    insert_str(val)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_get_int(mid: i64, name: i64) -> i64 {
    let key = crate::cli_core::store_norm_key(&get_str(name).unwrap_or_default());
    crate::cli_core::store_match_get(mid, 0, |m| {
        m.values
            .get(&key)
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(0)
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_has(mid: i64, name: i64) -> i64 {
    let key = crate::cli_core::store_norm_key(&get_str(name).unwrap_or_default());
    crate::cli_core::store_match_get(mid, 0, |m| {
        let cnt = m.counts.get(&key).copied().unwrap_or(0);
        let has_val = m.values.get(&key).is_some_and(|v| !v.is_empty());
        i64::from(cnt > 0 || has_val)
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_count(mid: i64, name: i64) -> i64 {
    let key = crate::cli_core::store_norm_key(&get_str(name).unwrap_or_default());
    crate::cli_core::store_match_get(mid, 0, |m| m.counts.get(&key).copied().unwrap_or(0))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_passthrough_cmd(mid: i64) -> i64 {
    let val = crate::cli_core::store_match_get(mid, String::new(), |m| {
        m.passthrough.first().cloned().unwrap_or_default()
    });
    insert_str(val)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_passthrough_args(mid: i64) -> i64 {
    let val = crate::cli_core::store_match_get(mid, String::new(), |m| {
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
    crate::cli_core::store_match_get(mid, 0, |m| m.passthrough.len() as i64)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_passthrough_get(mid: i64, idx: i64) -> i64 {
    let val = if idx < 0 {
        String::new()
    } else {
        crate::cli_core::store_match_get(mid, String::new(), |m| {
            m.passthrough.get(idx as usize).cloned().unwrap_or_default()
        })
    };
    insert_str(val)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cli_output(mid: i64) -> i64 {
    let val = crate::cli_core::store_match_get(mid, String::new(), |m| {
        if !m.output.is_empty() {
            m.output.clone()
        } else {
            m.error.clone()
        }
    });
    insert_str(val)
}

// ---------- Zero-Dep HTTP/1.1 Server, UTC Clock, JSON Escape, Data Flattener ----------

#[cfg(feature = "web")]
mod web_http_abi {
    use super::*;

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_http_listen(addr: i64, port: i64) -> i64 {
        let a = get_str(addr).unwrap_or_else(|| "127.0.0.1".to_string());
        crate::http_data_core::http_listen(&a, port.clamp(0, 65535) as u16).unwrap_or(-1)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_http_port(srv: i64) -> i64 {
        crate::http_data_core::http_port(srv)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_http_accept(srv: i64) -> i64 {
        match crate::http_data_core::http_accept(srv) {
            Ok(rid) => rid,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => -2,
            Err(_) => -1,
        }
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_http_req_method(req: i64) -> i64 {
        insert_str(crate::http_data_core::http_req_field(req, "method"))
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_http_req_uri(req: i64) -> i64 {
        insert_str(crate::http_data_core::http_req_field(req, "uri"))
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_http_req_headers_json(req: i64) -> i64 {
        insert_str(crate::http_data_core::http_req_field(req, "headers"))
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_http_req_body(req: i64) -> i64 {
        insert_str(crate::http_data_core::http_req_field(req, "body"))
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_http_respond(
        req: i64,
        status: i64,
        content_type: i64,
        extra_headers: i64,
        body: i64,
    ) -> i64 {
        let ct = get_str(content_type).unwrap_or_else(|| "text/plain".to_string());
        let eh = get_str(extra_headers).unwrap_or_default();
        let b = get_str(body).unwrap_or_default();
        i64::from(
            crate::http_data_core::http_respond(req, status.clamp(100, 599) as u16, &ct, &eh, &b)
                .is_ok(),
        )
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_http_close(srv: i64) -> i64 {
        i64::from(crate::http_data_core::http_close(srv))
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_http_fetch_body(url: i64) -> i64 {
        let u = get_str(url).unwrap_or_default();
        insert_str(
            crate::http_data_core::http_fetch_plain(&u)
                .map(|(_, b)| b)
                .unwrap_or_default(),
        )
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_http_client_request(
        method: i64,
        url: i64,
        headers: i64,
        body: i64,
    ) -> i64 {
        let m = get_str(method).unwrap_or_else(|| "GET".to_string());
        let u = get_str(url).unwrap_or_default();
        let h = get_str(headers).unwrap_or_default();
        let b = get_str(body).unwrap_or_default();
        let out = match crate::http_data_core::http_request(&m, &u, &h, &b) {
            Ok((st, _, resp)) => format!("{st}\n{resp}"),
            Err(e) => format!("0\n{e}"),
        };
        insert_str(out)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_http_client_post(url: i64, content_type: i64, body: i64) -> i64 {
        let u = get_str(url).unwrap_or_default();
        let ct = get_str(content_type).unwrap_or_else(|| "application/json".to_string());
        let b = get_str(body).unwrap_or_default();
        let hdr = format!("Content-Type: {ct}\r\n");
        let out = match crate::http_data_core::http_request("POST", &u, &hdr, &b) {
            Ok((st, _, resp)) => format!("{st}\n{resp}"),
            Err(e) => format!("0\n{e}"),
        };
        insert_str(out)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_http_client_fetch(
        method: i64,
        url: i64,
        headers: i64,
        body: i64,
    ) -> i64 {
        let m = get_str(method).unwrap_or_else(|| "GET".to_string());
        let u = get_str(url).unwrap_or_default();
        let h = get_str(headers).unwrap_or_default();
        let b = get_str(body).unwrap_or_default();
        crate::http_data_core::http_client_fetch(&m, &u, &h, &b)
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
        let m = get_str(method).unwrap_or_else(|| "POST".to_string());
        let u = get_str(url).unwrap_or_default();
        let h = get_str(headers).unwrap_or_default();
        let body = if len == 0 {
            &[]
        } else {
            // SAFETY: Caller verified `ptr` and `len`.
            unsafe { std::slice::from_raw_parts(ptr, len as usize) }
        };
        crate::http_data_core::http_client_fetch_bytes(&m, &u, &h, body)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_http_resp_status(resp: i64) -> i64 {
        crate::http_data_core::http_resp_status(resp)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_http_resp_headers_json(resp: i64) -> i64 {
        insert_str(crate::http_data_core::http_resp_headers_json(resp))
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_http_resp_header(resp: i64, name: i64) -> i64 {
        let n = get_str(name).unwrap_or_default();
        insert_str(crate::http_data_core::http_resp_header(resp, &n))
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_http_resp_body(resp: i64) -> i64 {
        insert_str(crate::http_data_core::http_resp_body(resp))
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_http_resp_free(resp: i64) -> i64 {
        crate::http_data_core::http_resp_free(resp)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_http_stream_open(
        method: i64,
        url: i64,
        headers: i64,
        body: i64,
        timeout_ms: i64,
    ) -> i64 {
        let m = get_str(method).unwrap_or_else(|| "POST".to_string());
        let u = get_str(url).unwrap_or_default();
        let h = get_str(headers).unwrap_or_default();
        let b = get_str(body).unwrap_or_default();
        crate::http_data_core::http_stream_open(&m, &u, &h, &b, timeout_ms)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_http_stream_status(handle: i64) -> i64 {
        crate::http_data_core::http_stream_status(handle)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_http_stream_eof(handle: i64) -> i64 {
        crate::http_data_core::http_stream_eof(handle)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_http_stream_read_sse(handle: i64) -> i64 {
        insert_str(crate::http_data_core::http_stream_read_sse(handle))
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_http_stream_close(handle: i64) -> i64 {
        crate::http_data_core::http_stream_close(handle)
    }
} // mod web_http_abi

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_time_utc_rfc3339() -> i64 {
    insert_str(crate::http_data_core::utc_rfc3339_now())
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
    insert_str_with(|out| {
        let _ = with_str(s, |src| {
            crate::http_data_core::json_escape_append(src, out);
        });
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_json_get_str(json_id: i64, key_id: i64) -> i64 {
    let Some(s) = with_str2(json_id, key_id, crate::http_data_core::json_get_raw_value) else {
        return -1;
    };
    insert_str(s)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_json_get_raw(json_id: i64, key_id: i64) -> i64 {
    let s =
        with_str2(json_id, key_id, crate::http_data_core::json_get_raw_value).unwrap_or_default();
    insert_str(s)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_json_arr_len(json_id: i64) -> i64 {
    with_str(json_id, crate::http_data_core::json_arr_len).unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_json_arr_get(json_id: i64, idx: i64) -> i64 {
    let s = with_str(json_id, |j| crate::http_data_core::json_arr_get(j, idx)).unwrap_or_default();
    insert_str(s)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_json_get_i64(json_id: i64, key_id: i64) -> i64 {
    with_str2(json_id, key_id, |j, k| {
        crate::http_data_core::json_get_i64_or(j, k, -3)
    })
    .unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_json_get_i64_or(json_id: i64, key_id: i64, def: i64) -> i64 {
    with_str2(json_id, key_id, |j, k| {
        crate::http_data_core::json_get_i64_or(j, k, def)
    })
    .unwrap_or(def)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_json_get_f64_bits(json_id: i64, key_id: i64, def_bits: i64) -> i64 {
    with_str2(json_id, key_id, |j, k| {
        crate::http_data_core::json_get_f64_bits(j, k, def_bits)
    })
    .unwrap_or(def_bits)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_json_has(json_id: i64, key_id: i64) -> i64 {
    with_str2(json_id, key_id, crate::http_data_core::json_has_key).unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_data_flatten_metrics(fmt: i64, content: i64, sep: i64) -> i64 {
    let f = get_str(fmt).unwrap_or_else(|| "auto".to_string());
    let c = get_str(content).unwrap_or_default();
    let s = get_str(sep).unwrap_or_else(|| "__".to_string());
    insert_str(crate::http_data_core::flatten_metrics(&f, &c, &s))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_shutdown_requested() -> i64 {
    i64::from(linux_sys::shutdown_requested())
}
/// # Safety
/// `handler_fn_ptr` must be a valid compiled Tektite `fn(i64) -> i64` pointer.
#[cfg(feature = "web")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_http_serve_fn(
    srv: i64,
    workers: i64,
    max_reqs: i64,
    handler_fn_ptr: i64,
) -> i64 {
    // SAFETY: Caller passes compiled Tektite function address from codegen.
    unsafe {
        crate::http_data_core::http_serve_concurrent(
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
    // SAFETY: Caller passes compiled Tektite function address from codegen.
    unsafe { crate::http_data_core::bg_interval_start(interval_ms, cb_fn_ptr as usize) }
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bg_interval_stop(id: i64) -> i64 {
    crate::http_data_core::bg_interval_stop(id)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_smap_new() -> i64 {
    crate::http_data_core::smap_new()
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_smap_named(name: i64) -> i64 {
    crate::http_data_core::smap_named(get_str(name).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_smap_set(id: i64, k: i64, v: i64) -> i64 {
    with_str2(k, v, |ks, vs| {
        crate::http_data_core::smap_set_ref(id, ks, vs)
    })
    .unwrap_or_else(|| {
        crate::http_data_core::smap_set(
            id,
            get_str(k).unwrap_or_default(),
            get_str(v).unwrap_or_default(),
        )
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_smap_set_i64(id: i64, k: i64, v: i64) -> i64 {
    crate::http_data_core::smap_set(id, get_str(k).unwrap_or_default(), v.to_string())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_smap_inc(id: i64, k: i64, delta: i64) -> i64 {
    crate::http_data_core::smap_inc(id, get_str(k).unwrap_or_default(), delta)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_smap_get(id: i64, k: i64) -> i64 {
    insert_str_with(|out| {
        let _ = with_str(k, |key| {
            crate::http_data_core::smap_get_into(id, key, out);
        });
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_smap_get_i64(id: i64, k: i64) -> i64 {
    with_str(k, |key| crate::http_data_core::smap_get_i64(id, key)).unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_smap_has(id: i64, k: i64) -> i64 {
    with_str(k, |key| crate::http_data_core::smap_has(id, key)).unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_smap_del(id: i64, k: i64) -> i64 {
    with_str(k, |key| crate::http_data_core::smap_del(id, key)).unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_smap_len(id: i64) -> i64 {
    crate::http_data_core::smap_len(id)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_smap_key_at(id: i64, idx: i64) -> i64 {
    insert_str(crate::http_data_core::smap_key_at(id, idx))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_smap_val_at(id: i64, idx: i64) -> i64 {
    insert_str(crate::http_data_core::smap_val_at(id, idx))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_smap_val_i64_at(id: i64, idx: i64) -> i64 {
    crate::http_data_core::smap_val_i64_at(id, idx)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_smap_free(id: i64) -> i64 {
    crate::http_data_core::smap_free(id)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_shared_str_new(init: i64) -> i64 {
    crate::http_data_core::shared_str_new(get_str(init).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_shared_str_set(id: i64, val: i64) -> i64 {
    crate::http_data_core::shared_str_set(id, get_str(val).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_shared_str_get(id: i64) -> i64 {
    insert_str(crate::http_data_core::shared_str_get(id))
}

// ---------- Signal Hooks & Coreutils QoL Primitives ----------

/// # Safety
/// `cb_fn_ptr` must be a valid compiled Tektite `fn(i64) -> i64` pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_sys_on_signal(sig_name: i64, cb_fn_ptr: i64) -> i64 {
    let name = get_str(sig_name).unwrap_or_default();
    // SAFETY: Caller passes compiled Tektite function address from codegen.
    unsafe { linux_sys::on_signal(&name, cb_fn_ptr as usize) }
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_ignore_signal(sig_name: i64) -> i64 {
    linux_sys::ignore_signal(&get_str(sig_name).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_kill(pid: i64, sig_name: i64) -> i64 {
    linux_sys::send_kill(pid, &get_str(sig_name).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_signal_name(sig: i64) -> i64 {
    insert_str(linux_sys::signal_name(sig).to_string())
}

// StrVec
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svec_new() -> i64 {
    crate::coreutils_core::svec_new()
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svec_push(id: i64, val: i64) -> i64 {
    crate::coreutils_core::svec_push(id, get_str(val).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svec_get(id: i64, idx: i64) -> i64 {
    insert_str_with(|out| crate::coreutils_core::svec_get_into(id, idx, out))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svec_set(id: i64, idx: i64, val: i64) -> i64 {
    crate::coreutils_core::svec_set(id, idx, get_str(val).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svec_len(id: i64) -> i64 {
    crate::coreutils_core::svec_len(id)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svec_sort(id: i64) -> i64 {
    crate::coreutils_core::svec_sort(id)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svec_sort_numeric(id: i64) -> i64 {
    crate::coreutils_core::svec_sort_numeric(id)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svec_reverse(id: i64) -> i64 {
    crate::coreutils_core::svec_reverse(id)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svec_dedup(id: i64) -> i64 {
    crate::coreutils_core::svec_dedup(id)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svec_join(id: i64, sep: i64) -> i64 {
    insert_str(with_str(sep, |s| crate::coreutils_core::svec_join(id, s)).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svec_write_stdout(id: i64) -> i64 {
    crate::coreutils_core::svec_write_stdout(id)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svec_free(id: i64) -> i64 {
    crate::coreutils_core::svec_free(id)
}

// Streaming IO
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_stdout_write(s: i64) -> i64 {
    with_str(s, crate::coreutils_core::stdout_write).unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_stderr_write(s: i64) -> i64 {
    with_str(s, crate::coreutils_core::stderr_write).unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_stdout_flush() -> i64 {
    crate::coreutils_core::stdout_flush()
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_isatty(fd: i64) -> i64 {
    crate::coreutils_core::io_isatty(fd)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_open_read(path: i64) -> i64 {
    with_str(path, crate::coreutils_core::io_open_read).unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_open_stdin() -> i64 {
    crate::coreutils_core::io_open_stdin()
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_open_write(path: i64, append: i64) -> i64 {
    with_str(path, |p| {
        crate::coreutils_core::io_open_write(p, append != 0)
    })
    .unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_read_line(id: i64) -> i64 {
    insert_str(crate::coreutils_core::io_read_line(id))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_read_lines(path: i64) -> i64 {
    with_str(path, crate::coreutils_core::io_read_lines)
        .unwrap_or_else(crate::coreutils_core::svec_new)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_eof(id: i64) -> i64 {
    crate::coreutils_core::io_eof(id)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_read_chunk(id: i64, max_bytes: i64) -> i64 {
    insert_bytes(crate::coreutils_core::io_read_chunk(
        id,
        max_bytes.max(1) as usize,
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_write_str(id: i64, s: i64) -> i64 {
    crate::coreutils_core::io_write_str(id, &get_str(s).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_write_bytes(id: i64, b: i64) -> i64 {
    let data = get_bytes(b).unwrap_or_default();
    crate::coreutils_core::io_write_bytes(id, &data)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_write_stdout_bytes(b: i64) -> i64 {
    let data = get_bytes(b).unwrap_or_default();
    crate::coreutils_core::io_write_stdout_bytes(&data)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_copy_to_stdout(id: i64) -> i64 {
    crate::coreutils_core::io_copy_to_stdout(id)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_wc_stream(id: i64) -> i64 {
    insert_str(crate::coreutils_core::io_wc_stream(id))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_grep_stream(id: i64, pat: i64, flags: i64, prefix: i64) -> i64 {
    with_str2(pat, prefix, |p, pre| {
        crate::coreutils_core::io_grep_stream(id, p, flags, pre)
    })
    .unwrap_or_else(|| {
        crate::coreutils_core::io_grep_stream(
            id,
            &get_str(pat).unwrap_or_default(),
            flags,
            &get_str(prefix).unwrap_or_default(),
        )
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_close(id: i64) -> i64 {
    crate::coreutils_core::io_close(id)
}

// Filesystem metadata, walk, ops, env (all zero-clone `with_str`/`with_str2` borrows!)
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_readdir(dir: i64) -> i64 {
    with_str(dir, crate::coreutils_core::fs_readdir).unwrap_or_else(crate::coreutils_core::svec_new)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_walk(root: i64) -> i64 {
    with_str(root, crate::coreutils_core::fs_walk).unwrap_or_else(crate::coreutils_core::svec_new)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_stat_size(path: i64) -> i64 {
    with_str(path, |p| crate::coreutils_core::fs_stat_field(p, "size")).unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_stat_mode(path: i64) -> i64 {
    with_str(path, |p| crate::coreutils_core::fs_stat_field(p, "mode")).unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_stat_mtime(path: i64) -> i64 {
    with_str(path, |p| crate::coreutils_core::fs_stat_field(p, "mtime")).unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_stat_is_dir(path: i64) -> i64 {
    with_str(path, |p| crate::coreutils_core::fs_stat_field(p, "is_dir")).unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_stat_is_file(path: i64) -> i64 {
    with_str(path, |p| crate::coreutils_core::fs_stat_field(p, "is_file")).unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_stat_is_symlink(path: i64) -> i64 {
    with_str(path, |p| {
        crate::coreutils_core::fs_stat_field(p, "is_symlink")
    })
    .unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_stat_uid(path: i64) -> i64 {
    with_str(path, |p| crate::coreutils_core::fs_stat_field(p, "uid")).unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_stat_gid(path: i64) -> i64 {
    with_str(path, |p| crate::coreutils_core::fs_stat_field(p, "gid")).unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_stat_nlink(path: i64) -> i64 {
    with_str(path, |p| crate::coreutils_core::fs_stat_field(p, "nlink")).unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_mode_str(mode: i64) -> i64 {
    insert_str(crate::coreutils_core::fs_mode_str(mode))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_mtime_str(epoch: i64) -> i64 {
    insert_str(crate::coreutils_core::fs_mtime_str(epoch))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_copy(src: i64, dst: i64) -> i64 {
    with_str2(src, dst, crate::coreutils_core::fs_copy).unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_rename(src: i64, dst: i64) -> i64 {
    with_str2(src, dst, crate::coreutils_core::fs_rename).unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_remove_dir_all(path: i64) -> i64 {
    with_str(path, crate::coreutils_core::fs_remove_dir_all).unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_chmod(path: i64, mode: i64) -> i64 {
    with_str(path, |p| crate::coreutils_core::fs_chmod(p, mode)).unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_symlink(target: i64, link: i64) -> i64 {
    with_str2(target, link, crate::coreutils_core::fs_symlink).unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_readlink(path: i64) -> i64 {
    insert_str(with_str(path, crate::coreutils_core::fs_readlink).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_realpath(path: i64) -> i64 {
    insert_str(with_str(path, crate::coreutils_core::fs_realpath).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_username(uid: i64) -> i64 {
    insert_str(crate::coreutils_core::sys_username(uid))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_groupname(gid: i64) -> i64 {
    insert_str(crate::coreutils_core::sys_groupname(gid))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_env_list() -> i64 {
    crate::coreutils_core::env_list()
}

// String, path, glob, sha256, & thread-local fused `StrBuf`
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_to_lower(s: i64) -> i64 {
    insert_str_with(|out| {
        let _ = with_str(s, |src| {
            out.push_str(src);
            out.make_ascii_lowercase();
        });
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_to_upper(s: i64) -> i64 {
    insert_str(with_str(s, str::to_ascii_uppercase).unwrap_or_default())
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
    insert_str(with_str(s, |st| crate::coreutils_core::str_pad_left(st, w)).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_pad_right(s: i64, width: i64) -> i64 {
    let w = width.max(0) as usize;
    insert_str(with_str(s, |st| crate::coreutils_core::str_pad_right(st, w)).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_path_basename(p: i64) -> i64 {
    insert_str(with_str(p, crate::coreutils_core::path_basename).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_path_dirname(p: i64) -> i64 {
    insert_str(with_str(p, crate::coreutils_core::path_dirname).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_path_ext(p: i64) -> i64 {
    insert_str(with_str(p, crate::coreutils_core::path_ext).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_path_join(a: i64, b: i64) -> i64 {
    insert_str(with_str2(a, b, crate::coreutils_core::path_join).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_glob_match(pat: i64, text: i64) -> i64 {
    with_str2(pat, text, |p, t| {
        i64::from(crate::coreutils_core::glob_match(p, t))
    })
    .unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sha256_str(s: i64) -> i64 {
    insert_str(
        with_str(s, |st| {
            crate::coreutils_core::sha256_bytes_hex(st.as_bytes())
        })
        .unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sha256_file(path: i64) -> i64 {
    insert_str(
        with_str(path, |p| {
            crate::coreutils_core::sha256_file_hex(p).unwrap_or_default()
        })
        .unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sha256_files(paths: i64) -> i64 {
    crate::coreutils_core::sha256_files(paths)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sbuf_begin() -> i64 {
    crate::coreutils_core::sbuf_begin()
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sbuf_push_str(s: i64) -> i64 {
    with_str(s, crate::coreutils_core::sbuf_push_str_slice).unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sbuf_push_i64(n: i64) -> i64 {
    crate::coreutils_core::sbuf_push_i64(n)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sbuf_push_bool(b: i64) -> i64 {
    crate::coreutils_core::sbuf_push_bool(b)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sbuf_finish() -> i64 {
    insert_str_with(crate::coreutils_core::sbuf_finish_into)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sbuf_write_stdout() -> i64 {
    crate::coreutils_core::sbuf_write_stdout()
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sbuf_push_html_escape(s: i64) -> i64 {
    with_str(s, crate::coreutils_core::sbuf_push_html_escape_slice).unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sbuf_push_svec(vec_id: i64, idx: i64) -> i64 {
    crate::coreutils_core::sbuf_push_svec(vec_id, idx)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sbuf_push_svec_html(vec_id: i64, idx: i64) -> i64 {
    crate::coreutils_core::sbuf_push_svec_html(vec_id, idx)
}

// High-speed `moreutils` primitives (zero-dep, mmap/AVX2/parallel)
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_sponge(path: i64, append: i64) -> i64 {
    with_str(path, |p| crate::moreutils_core::io_sponge(p, append != 0))
        .unwrap_or_else(|| crate::moreutils_core::io_sponge("", append != 0))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_ts(mode: i64, fmt: i64) -> i64 {
    with_str(fmt, |f| crate::moreutils_core::io_ts(mode, f))
        .unwrap_or_else(|| crate::moreutils_core::io_ts(mode, ""))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_combine(f1: i64, op: i64, f2: i64) -> i64 {
    let a = get_str(f1).unwrap_or_default();
    let o = get_str(op).unwrap_or_default();
    let b = get_str(f2).unwrap_or_default();
    crate::moreutils_core::io_combine(&a, &o, &b)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_io_isutf8(path: i64) -> i64 {
    with_str(path, crate::moreutils_core::io_isutf8).unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_chronic(cmd_svec: i64, check_stderr: i64, verbose: i64) -> i64 {
    crate::moreutils_core::proc_chronic(cmd_svec, check_stderr != 0, verbose != 0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_ifne(cmd_svec: i64, invert: i64) -> i64 {
    crate::moreutils_core::proc_ifne(cmd_svec, invert != 0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_pee(cmds_svec: i64) -> i64 {
    crate::moreutils_core::proc_pee(cmds_svec)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_mispipe(cmd1: i64, cmd2: i64) -> i64 {
    with_str2(cmd1, cmd2, crate::moreutils_core::proc_mispipe).unwrap_or(127)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_errno_lookup(query: i64, mode: i64) -> i64 {
    insert_str(
        with_str(query, |q| crate::moreutils_core::sys_errno_lookup(q, mode))
            .unwrap_or_else(|| crate::moreutils_core::sys_errno_lookup("", mode)),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_parallel(cmd_svec: i64, args_svec: i64, max_jobs: i64) -> i64 {
    crate::moreutils_core::proc_parallel(cmd_svec, args_svec, max_jobs)
}

// High-speed Swiss-Army-Knife applets (`which`, `kill`, `xxd`/`hex`, `file`, `ps`, `base64/32/58`, `dig`, `tr`, `tac`, `xargs`, `du`, `sleep`, `touch`, `ln`, `realpath`)
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_which(args: i64) -> i64 {
    crate::swiss_core::swiss_which(args)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_kill(args: i64) -> i64 {
    crate::swiss_core::swiss_kill(args)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_xxd(args: i64) -> i64 {
    crate::swiss_core::swiss_xxd(args)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_file(args: i64) -> i64 {
    crate::swiss_core::swiss_file(args)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_ps(args: i64) -> i64 {
    crate::swiss_core::swiss_ps(args)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_base_codec(kind: i64, args: i64) -> i64 {
    crate::swiss_core::swiss_base_codec(kind, args)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_dig(args: i64) -> i64 {
    crate::swiss_core::swiss_dig(args)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_tr(args: i64) -> i64 {
    crate::swiss_core::swiss_tr(args)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_tac(args: i64) -> i64 {
    crate::swiss_core::swiss_tac(args)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_xargs(args: i64) -> i64 {
    crate::swiss_core::swiss_xargs(args)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_du(args: i64) -> i64 {
    crate::swiss_core::swiss_du(args)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_sleep(args: i64) -> i64 {
    crate::swiss_core::swiss_sleep(args)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_touch(args: i64) -> i64 {
    crate::swiss_core::swiss_touch(args)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_ln(args: i64) -> i64 {
    crate::swiss_core::swiss_ln(args)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_realpath(args: i64) -> i64 {
    crate::swiss_core::swiss_realpath(args)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_dispatch(name: i64, args: i64) -> i64 {
    #[cfg(feature = "toolbox")]
    {
        with_str(name, |n| crate::toolbox_core::swiss_dispatch(n, args)).unwrap_or(127)
    }
    #[cfg(not(feature = "toolbox"))]
    {
        let _ = (name, args);
        127
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_applet_help(name: i64) -> i64 {
    #[cfg(feature = "toolbox")]
    {
        insert_str(
            with_str(name, crate::toolbox_help::applet_help)
                .unwrap_or_else(|| crate::toolbox_help::applet_help("")),
        )
    }
    #[cfg(not(feature = "toolbox"))]
    {
        let _ = name;
        insert_str(String::new())
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_swiss_install_symlinks(dir: i64, applets_csv: i64) -> i64 {
    #[cfg(feature = "toolbox")]
    {
        with_str2(dir, applets_csv, crate::toolbox_help::install_symlinks).unwrap_or(1)
    }
    #[cfg(not(feature = "toolbox"))]
    {
        let _ = (dir, applets_csv);
        1
    }
}

// App-Platform (Web Router, TLS/HTTPS, SSE, WebSocket Server, Proxy, Logging, Config, Rate Limit, Cron, Watcher)
#[cfg(feature = "web")]
mod web_platform_abi {
    use super::*;

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_router_new() -> i64 {
        crate::app_platform_core::web_router_new()
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_route(r: i64, method: i64, pattern: i64, tag: i64) -> i64 {
        let m = get_str(method).unwrap_or_default();
        let p = get_str(pattern).unwrap_or_default();
        let t = get_str(tag).unwrap_or_default();
        crate::app_platform_core::web_route(r, &m, &p, &t)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_match(r: i64, method: i64, path: i64) -> i64 {
        insert_str_with(|out| {
            let _ = with_str2(method, path, |m, p| {
                crate::app_platform_core::web_match_into(r, m, p, out);
            });
        })
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_param(key: i64) -> i64 {
        insert_str_with(|out| {
            let _ = with_str(key, |k| crate::app_platform_core::web_param_into(k, out));
        })
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_route_id(r: i64, method: i64, pattern: i64, id: i64) -> i64 {
        with_str2(method, pattern, |m, p| {
            crate::app_platform_core::web_route_id(r, m, p, id)
        })
        .unwrap_or(0)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_match_id(r: i64, method: i64, path: i64) -> i64 {
        with_str2(method, path, |m, p| {
            crate::app_platform_core::web_match_id(r, m, p)
        })
        .unwrap_or(-1)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_params_json() -> i64 {
        insert_str(crate::app_platform_core::web_params_json())
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_query(url: i64, key: i64) -> i64 {
        insert_str_with(|out| {
            let _ = with_str2(url, key, |u, k| {
                crate::app_platform_core::web_query_into(u, k, out);
            });
        })
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_header(raw: i64, key: i64) -> i64 {
        insert_str_with(|out| {
            let _ = with_str2(raw, key, |r, k| {
                out.push_str(crate::app_platform_core::web_header_slice(r, k));
            });
        })
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_cors_headers(origin: i64) -> i64 {
        insert_str(with_str(origin, crate::app_platform_core::web_cors_headers).unwrap_or_default())
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_proxy_forward(
        upstream: i64,
        method: i64,
        path: i64,
        body: i64,
    ) -> i64 {
        let u = get_str(upstream).unwrap_or_default();
        let m = get_str(method).unwrap_or_default();
        let p = get_str(path).unwrap_or_default();
        let b = get_str(body).unwrap_or_default();
        insert_str(crate::app_platform_core::web_proxy_forward(&u, &m, &p, &b))
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_listen(addr: i64) -> i64 {
        with_str(addr, crate::app_platform_core::web_listen).unwrap_or(-1)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_listen_tls(addr: i64, cert: i64, key: i64) -> i64 {
        let a = get_str(addr).unwrap_or_default();
        let c = get_str(cert).unwrap_or_default();
        let k = get_str(key).unwrap_or_default();
        crate::app_platform_core::web_listen_tls(&a, &c, &k)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_accept(listener: i64, timeout_ms: i64) -> i64 {
        crate::app_platform_core::web_accept(listener, timeout_ms)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_req_read(conn: i64) -> i64 {
        insert_str(crate::app_platform_core::web_req_read(conn))
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_req_field(conn: i64, which: i64, key: i64) -> i64 {
        insert_str_with(|out| {
            let _ = with_str2(which, key, |w, k| {
                crate::app_platform_core::web_req_field_into(conn, w, k, out);
            });
        })
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_resp_send(
        conn: i64,
        status: i64,
        ct: i64,
        extra: i64,
        body: i64,
    ) -> i64 {
        with_str3(ct, extra, body, |c, e, b| {
            crate::app_platform_core::web_resp_send(conn, status, c, e, b)
        })
        .unwrap_or_else(|| {
            let c = get_str(ct).unwrap_or_default();
            let e = get_str(extra).unwrap_or_default();
            let b = get_str(body).unwrap_or_default();
            crate::app_platform_core::web_resp_send(conn, status, &c, &e, &b)
        })
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_resp_send_bytes(
        conn: i64,
        status: i64,
        ct: i64,
        extra: i64,
        body_bytes: i64,
    ) -> i64 {
        let c = get_str(ct).unwrap_or_default();
        let e = get_str(extra).unwrap_or_default();
        let b = get_bytes(body_bytes).unwrap_or_default();
        crate::app_platform_core::web_resp_send_bytes(conn, status, &c, &e, &b)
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
        with_str2(ct, extra, |c, e| {
            crate::app_platform_core::web_resp_send_bytes(conn, status, c, e, slice)
        })
        .unwrap_or_else(|| {
            let c = get_str(ct).unwrap_or_default();
            let e = get_str(extra).unwrap_or_default();
            crate::app_platform_core::web_resp_send_bytes(conn, status, &c, &e, slice)
        })
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_req_body_bytes(conn: i64) -> i64 {
        insert_bytes(crate::app_platform_core::web_req_body_bytes_vec(conn))
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_set_max_body_bytes(limit: i64) -> i64 {
        crate::app_platform_core::web_set_max_body_bytes(limit)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_resp_send_sbuf(conn: i64, status: i64, ct: i64, extra: i64) -> i64 {
        crate::coreutils_core::sbuf_take_and_recycle(|b| {
            with_str2(ct, extra, |c, e| {
                crate::app_platform_core::web_resp_send(conn, status, c, e, b)
            })
            .unwrap_or_else(|| {
                let c = get_str(ct).unwrap_or_default();
                let e = get_str(extra).unwrap_or_default();
                crate::app_platform_core::web_resp_send(conn, status, &c, &e, b)
            })
        })
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_sse_begin(conn: i64) -> i64 {
        crate::app_platform_core::web_sse_begin(conn)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_sse_send(conn: i64, event: i64, data: i64) -> i64 {
        with_str2(event, data, |e, d| {
            crate::app_platform_core::web_sse_send(conn, e, d)
        })
        .unwrap_or(0)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_sse_subscribe(conn: i64, topics_csv: i64) -> i64 {
        with_str(topics_csv, |t| {
            crate::app_platform_core::web_sse_subscribe(conn, t)
        })
        .unwrap_or(0)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_hub_publish(topic: i64, event: i64, data: i64) -> i64 {
        with_str3(
            topic,
            event,
            data,
            crate::app_platform_core::web_hub_publish,
        )
        .unwrap_or_else(|| {
            let t = get_str(topic).unwrap_or_default();
            let e = get_str(event).unwrap_or_default();
            let d = get_str(data).unwrap_or_default();
            crate::app_platform_core::web_hub_publish(&t, &e, &d)
        })
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_hub_subscribers(topic: i64) -> i64 {
        with_str(topic, crate::app_platform_core::web_hub_subscribers).unwrap_or(0)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_hub_bridge_redis(addr: i64, channel: i64) -> i64 {
        with_str2(
            addr,
            channel,
            crate::app_platform_core::web_hub_bridge_redis,
        )
        .unwrap_or_else(|| {
            let a = get_str(addr).unwrap_or_default();
            let c = get_str(channel).unwrap_or_default();
            crate::app_platform_core::web_hub_bridge_redis(&a, &c)
        })
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_hub_bridge_pg(
        addr: i64,
        user: i64,
        db: i64,
        password: i64,
        channel: i64,
    ) -> i64 {
        let a = get_str(addr).unwrap_or_default();
        let u = get_str(user).unwrap_or_default();
        let d = get_str(db).unwrap_or_default();
        let p = get_str(password).unwrap_or_default();
        let c = get_str(channel).unwrap_or_default();
        crate::app_platform_core::web_hub_bridge_pg(&a, &u, &d, &p, &c)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_ws_accept(conn: i64) -> i64 {
        crate::app_platform_core::web_ws_accept(conn)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_ws_set_timeout(conn: i64, ms: i64) -> i64 {
        crate::app_platform_core::web_ws_set_timeout(conn, ms)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_ws_recv(conn: i64) -> i64 {
        insert_str(crate::app_platform_core::web_ws_recv(conn))
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_ws_send(conn: i64, msg: i64) -> i64 {
        with_str(msg, |m| crate::app_platform_core::web_ws_send(conn, m)).unwrap_or(0)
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
        crate::app_platform_core::web_ws_send_bin(conn, slice)
    }
    /// # Safety
    /// `out_ptr` and `out_len` must be valid non-null writable pointers.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn tk_rt_web_ws_recv_raw(
        conn: i64,
        out_ptr: *mut *const u8,
        out_len: *mut i64,
    ) -> i64 {
        let (op, ptr, len) = crate::app_platform_core::web_ws_recv_raw_tls(conn);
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
    pub extern "C" fn tk_rt_web_ws_accept_duplex(conn: i64) -> i64 {
        crate::app_platform_core::web_ws_accept_duplex(conn)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_ws_connect(url: i64, extra_headers: i64, timeout_ms: i64) -> i64 {
        let u = get_str(url).unwrap_or_default();
        let h = get_str(extra_headers).unwrap_or_default();
        crate::app_platform_core::ws_connect(&u, &h, timeout_ms)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_ws_send_text(ws_id: i64, msg: i64) -> i64 {
        with_str(msg, |m| crate::app_platform_core::ws_send_text(ws_id, m)).unwrap_or(0)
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
        crate::app_platform_core::ws_send_bin(ws_id, slice)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_ws_send_ping(ws_id: i64, payload: i64) -> i64 {
        with_str(payload, |p| {
            crate::app_platform_core::ws_send_ping(ws_id, p)
        })
        .unwrap_or(0)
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
        let (op, ptr, len) = crate::app_platform_core::ws_recv_raw_tls(ws_id, timeout_ms);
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
    pub extern "C" fn tk_rt_ws_close(ws_id: i64) -> i64 {
        crate::app_platform_core::ws_close(ws_id)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_webpush_vapid_keygen() -> i64 {
        insert_str(crate::webauthn_p256::webpush_vapid_keygen())
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_webpush_vapid_jwt(
        endpoint: i64,
        subject: i64,
        priv_b64: i64,
        pub_b64: i64,
        ttl_secs: i64,
    ) -> i64 {
        let ep = get_str(endpoint).unwrap_or_default();
        let sub = get_str(subject).unwrap_or_default();
        let pr = get_str(priv_b64).unwrap_or_default();
        let pu = get_str(pub_b64).unwrap_or_default();
        insert_str(crate::webauthn_p256::webpush_vapid_jwt(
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
            static TL_WEBPUSH_OUT: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
        }
        let p = get_str(p256dh).unwrap_or_default();
        let a = get_str(auth).unwrap_or_default();
        let pt = get_str(plaintext).unwrap_or_default();
        let Some(enc) = crate::webauthn_p256::webpush_encrypt(&p, &a, pt.as_bytes()) else {
            if !out_ptr.is_null() {
                unsafe { *out_ptr = std::ptr::null() };
            }
            if !out_len.is_null() {
                unsafe { *out_len = 0 };
            }
            return -1;
        };
        let n = enc.len() as i64;
        TL_WEBPUSH_OUT.with(|cell| {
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
    pub extern "C" fn tk_rt_web_conn_close(conn: i64) -> i64 {
        crate::app_platform_core::web_conn_close(conn)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_listener_close(listener: i64) -> i64 {
        crate::app_platform_core::web_listener_close(listener)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_log_init(level: i64, fmt: i64) -> i64 {
        with_str2(level, fmt, crate::app_platform_core::log_init).unwrap_or(0)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_log_emit(level: i64, msg: i64, fields: i64) -> i64 {
        let l = get_str(level).unwrap_or_default();
        let m = get_str(msg).unwrap_or_default();
        let f = get_str(fields).unwrap_or_default();
        crate::app_platform_core::log_emit(&l, &m, &f)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_cfg_load(dotenv: i64, cfg_path: i64, env_prefix: i64) -> i64 {
        let d = get_str(dotenv).unwrap_or_default();
        let c = get_str(cfg_path).unwrap_or_default();
        let e = get_str(env_prefix).unwrap_or_default();
        crate::app_platform_core::cfg_load(&d, &c, &e)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_cfg_get(h: i64, key: i64, def: i64) -> i64 {
        insert_str(
            with_str2(key, def, |k, d| crate::app_platform_core::cfg_get(h, k, d))
                .unwrap_or_default(),
        )
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_cfg_get_i64(h: i64, key: i64, def: i64) -> i64 {
        with_str(key, |k| crate::app_platform_core::cfg_get_i64(h, k, def)).unwrap_or(def)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_rate_limiter_new(rate: i64, burst: i64) -> i64 {
        crate::app_platform_core::rate_limiter_new(rate, burst)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_rate_limiter_allow(h: i64) -> i64 {
        crate::app_platform_core::rate_limiter_allow(h)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_rate_limiter_allow_key(h: i64, key: i64) -> i64 {
        with_str(key, |k| {
            crate::app_platform_core::rate_limiter_allow_key(h, k)
        })
        .unwrap_or(0)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_retry_backoff_ms(attempt: i64, base_ms: i64, max_ms: i64) -> i64 {
        crate::app_platform_core::retry_backoff_ms(attempt, base_ms, max_ms)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_cron_matches(expr: i64, epoch_secs: i64) -> i64 {
        with_str(expr, |e| {
            crate::app_platform_core::cron_matches(e, epoch_secs)
        })
        .unwrap_or(0)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_fs_watch_poll(path: i64, timeout_ms: i64) -> i64 {
        with_str(path, |p| {
            crate::app_platform_core::fs_watch_poll(p, timeout_ms)
        })
        .unwrap_or(0)
    }

    // Pure-Wire Redis RESP3 & PostgreSQL pgwire v3
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_redis_connect(addr: i64) -> i64 {
        with_str(addr, crate::wire_db_core::redis_connect).unwrap_or(-1)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_redis_cmd(h: i64, cmd: i64) -> i64 {
        insert_str(with_str(cmd, |c| crate::wire_db_core::redis_cmd(h, c)).unwrap_or_default())
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_redis_close(h: i64) -> i64 {
        crate::wire_db_core::redis_close(h)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_pg_connect(addr: i64, user: i64, db: i64, pw: i64) -> i64 {
        let a = get_str(addr).unwrap_or_default();
        let u = get_str(user).unwrap_or_default();
        let d = get_str(db).unwrap_or_default();
        let p = get_str(pw).unwrap_or_default();
        crate::wire_db_core::pg_connect(&a, &u, &d, &p)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_pg_query(h: i64, sql: i64) -> i64 {
        insert_str(with_str(sql, |q| crate::wire_db_core::pg_query(h, q)).unwrap_or_default())
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_pg_close(h: i64) -> i64 {
        crate::wire_db_core::pg_close(h)
    }
} // mod web_platform_abi

// Interactive TUI Framework
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tui_enter() -> i64 {
    crate::tui_core::tui_enter()
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tui_leave() -> i64 {
    crate::tui_core::tui_leave()
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tui_cols() -> i64 {
    crate::tui_core::tui_cols()
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tui_rows() -> i64 {
    crate::tui_core::tui_rows()
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tui_read_key(timeout_ms: i64) -> i64 {
    insert_str(crate::tui_core::tui_read_key(timeout_ms))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tui_poll_event(timeout_ms: i64) -> i64 {
    insert_str(crate::tui_core::tui_poll_event(timeout_ms))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tui_enable_mouse(enable: i64) -> i64 {
    crate::tui_core::tui_enable_mouse(enable)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tui_set_title(title: i64) -> i64 {
    with_str(title, crate::tui_core::tui_set_title).unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tui_render(frame: i64) -> i64 {
    with_str(frame, crate::tui_core::tui_render).unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tui_render_diff(frame: i64) -> i64 {
    with_str(frame, crate::tui_core::tui_render_diff).unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tui_box(title: i64, body: i64, width: i64) -> i64 {
    insert_str(
        with_str2(title, body, |t, b| crate::tui_core::tui_box(t, b, width)).unwrap_or_default(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tui_sparkline(csv: i64) -> i64 {
    insert_str(with_str(csv, crate::tui_core::tui_sparkline).unwrap_or_default())
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tui_bar(pct: i64, width: i64) -> i64 {
    insert_str(crate::tui_core::tui_bar(pct, width))
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tui_sys_telemetry() -> i64 {
    insert_str(crate::tui_core::tui_sys_telemetry())
}

// Web AuthN/AuthZ + Form/Cookie/HTML-escape/ETag/JSON helpers
#[cfg(feature = "web")]
mod web_auth_abi {
    use super::*;

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_auth_const_eq(a: i64, b: i64) -> i64 {
        with_str2(a, b, crate::web_auth_core::auth_const_eq).unwrap_or(0)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_auth_hash_password(pw: i64) -> i64 {
        insert_str(with_str(pw, crate::web_auth_core::auth_hash_password).unwrap_or_default())
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_auth_verify_password(pw: i64, encoded: i64) -> i64 {
        with_str2(pw, encoded, crate::web_auth_core::auth_verify_password).unwrap_or(0)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_auth_jwt_sign(claims: i64, secret: i64, ttl_secs: i64) -> i64 {
        insert_str(
            with_str2(claims, secret, |c, s| {
                crate::web_auth_core::auth_jwt_sign(c, s, ttl_secs)
            })
            .unwrap_or_default(),
        )
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_auth_jwt_verify(tok: i64, secret: i64) -> i64 {
        insert_str_with(|out| {
            let _ = with_str2(tok, secret, |t, s| {
                crate::web_auth_core::auth_jwt_verify_into(t, s, out);
            });
        })
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_auth_sign_cookie(val: i64, secret: i64) -> i64 {
        insert_str_with(|out| {
            let _ = with_str2(val, secret, |v, s| {
                crate::web_auth_core::auth_sign_cookie_into(v, s, out);
            });
        })
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_auth_verify_cookie(signed: i64, secret: i64) -> i64 {
        insert_str_with(|out| {
            let _ = with_str2(signed, secret, |sg, s| {
                crate::web_auth_core::auth_verify_cookie_into(sg, s, out);
            });
        })
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_auth_bearer(hdrs: i64) -> i64 {
        insert_str_with(|out| {
            let _ = with_str(hdrs, |h| {
                out.push_str(crate::web_auth_core::auth_bearer_slice(h));
            });
        })
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_auth_basic_user(hdrs: i64) -> i64 {
        insert_str(with_str(hdrs, crate::web_auth_core::auth_basic_user).unwrap_or_default())
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_auth_basic_pass(hdrs: i64) -> i64 {
        insert_str(with_str(hdrs, crate::web_auth_core::auth_basic_pass).unwrap_or_default())
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_auth_has_role(claims: i64, role: i64) -> i64 {
        with_str2(claims, role, crate::web_auth_core::auth_has_role).unwrap_or(0)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_auth_has_scope(claims: i64, scope: i64) -> i64 {
        with_str2(claims, scope, crate::web_auth_core::auth_has_scope).unwrap_or(0)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_form_get(body: i64, key: i64) -> i64 {
        insert_str(with_str2(body, key, crate::web_auth_core::web_form_get).unwrap_or_default())
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_cookie_get(hdrs: i64, name: i64) -> i64 {
        insert_str_with(|out| {
            let _ = with_str2(hdrs, name, |h, n| {
                out.push_str(crate::web_auth_core::web_cookie_get_slice(h, n));
            });
        })
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_cookie_set(name: i64, val: i64, max_age: i64, flags: i64) -> i64 {
        let n = get_str(name).unwrap_or_default();
        let v = get_str(val).unwrap_or_default();
        let f = get_str(flags).unwrap_or_default();
        insert_str(crate::web_auth_core::web_cookie_set(&n, &v, max_age, &f))
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_html_escape(s: i64) -> i64 {
        insert_str_with(|out| {
            let _ = with_str(s, |src| {
                crate::web_auth_core::web_html_escape_into(src, out);
            });
        })
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_etag(body: i64) -> i64 {
        insert_str_with(|out| {
            let _ = with_str(body, |b| {
                crate::web_auth_core::web_etag_into(b, out);
            });
        })
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_json_get(raw: i64, key: i64) -> i64 {
        insert_str_with(|out| {
            let _ = with_str2(raw, key, |r, k| {
                crate::web_auth_core::web_json_get_into(r, k, out);
            });
        })
    }
} // mod web_auth_abi

// ============================================================================
// Per-Request String Scratch Arena & Pre-Compressed Static Assets
// ============================================================================

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_persist(val: i64) -> i64 {
    let u = val as u64;
    let is_c11_arena = (u >> 56) == 0x7E || (u >> 56) == 0x7D;
    if val >= 0 && !is_c11_arena {
        return val;
    }
    let s = get_str(val).unwrap_or_default();
    insert_str_global(s)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_arena_mark() -> i64 {
    TL_STR_ACTIVE.with(|c| c.set(true));
    TL_STRS.with(|cell| -(cell.borrow().len as i64) - 1)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_str_arena_reset(mark: i64) -> i64 {
    if mark < 0 {
        let target = (-mark - 1) as usize;
        return TL_STRS.with(|cell| cell.borrow_mut().reset(target) as i64);
    }
    if let Ok(mut t) = str_slab().write() {
        let target = (mark as usize).min(t.len());
        let freed = t.len() - target;
        t.truncate(target);
        STR_SLAB_LEN.store(t.len(), Ordering::Release);
        STR_SLAB_FREE_GEN.fetch_add(1, Ordering::Release);
        return freed as i64;
    }
    0
}

#[cfg(feature = "web")]
mod web_assets_and_pool_abi {
    use super::*;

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
        let m = get_str(method).unwrap_or_default();
        let p = get_str(pattern).unwrap_or_default();
        let ct = get_str(content_type).unwrap_or_default();
        let ex = get_str(extra_headers).unwrap_or_default();
        let b = get_str(body).unwrap_or_default();
        crate::app_platform_core::web_route_static(router_id, &m, &p, status, &ct, &ex, &b)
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
        let m = get_str(method).unwrap_or_default();
        let p = get_str(pattern).unwrap_or_default();
        let t = get_str(tag).unwrap_or_default();
        let c = get_str(cookie_name).unwrap_or_default();
        crate::app_platform_core::web_route_asset_unauth(router_id, &m, &p, &t, &c, asset_id)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_accept_dispatch(
        listener_id: i64,
        router_id: i64,
        timeout_ms: i64,
    ) -> i64 {
        crate::app_platform_core::web_accept_dispatch(listener_id, router_id, timeout_ms)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_req_tag(conn_id: i64) -> i64 {
        insert_str_with(|out| crate::app_platform_core::web_req_tag_into(conn_id, out))
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_resp_asset_conn(conn_id: i64, asset_id: i64) -> i64 {
        crate::app_platform_core::web_resp_asset_conn(conn_id, asset_id)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_log_init_color(level: i64, format: i64, color: i64) -> i64 {
        let l = get_str(level).unwrap_or_default();
        let f = get_str(format).unwrap_or_default();
        let c = get_str(color).unwrap_or_default();
        crate::app_platform_core::log_init_color(&l, &f, &c)
    }

    /// # Safety
    /// `fn_ptr` must be a valid compiled Tektite `fn(worker_id: i64, ctx: i64) -> i64` pointer.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn tk_rt_web_spawn_workers(
        num_workers: i64,
        ctx: i64,
        fn_ptr: i64,
    ) -> i64 {
        // SAFETY: Caller passes compiled Tektite worker function address.
        unsafe { crate::app_platform_core::web_spawn_workers(num_workers, ctx, fn_ptr as usize) }
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_budget_init(max_reqs: i64) -> i64 {
        crate::app_platform_core::web_budget_init(max_reqs)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_budget_take() -> i64 {
        crate::app_platform_core::web_budget_take()
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_served_count() -> i64 {
        crate::app_platform_core::web_served_count()
    }

    /// # Safety
    /// All non-null pointers must remain valid for reads of their corresponding lengths.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn tk_rt_web_asset_register(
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
                // SAFETY: caller (startup `.rodata` initializer or JIT) passes valid static byte slice.
                unsafe { std::slice::from_raw_parts(p, n as usize) }
            }
        };
        let mime =
            std::str::from_utf8(slice(mime_ptr, mime_len)).unwrap_or("application/octet-stream");
        let etag = std::str::from_utf8(slice(etag_ptr, etag_len)).unwrap_or("");
        let raw = slice(raw_ptr, raw_len);
        let gz = slice(gz_ptr, gz_len);
        let br = slice(br_ptr, br_len);
        crate::app_platform_core::web_asset_register(mime, etag, raw, gz, br)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_resp_asset(conn_id: i64, req_headers: i64, asset_id: i64) -> i64 {
        with_str(req_headers, |h| {
            crate::app_platform_core::web_resp_asset(conn_id, h, asset_id)
        })
        .unwrap_or(0)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_resp_asset_extra(
        conn_id: i64,
        req_headers: i64,
        extra_headers: i64,
        asset_id: i64,
    ) -> i64 {
        with_str2(req_headers, extra_headers, |h, ex| {
            crate::app_platform_core::web_resp_asset_extra(conn_id, h, ex, asset_id)
        })
        .unwrap_or(0)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_asset_etag(asset_id: i64) -> i64 {
        insert_str(crate::app_platform_core::web_asset_etag(asset_id))
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_asset_mime(asset_id: i64) -> i64 {
        insert_str(crate::app_platform_core::web_asset_mime(asset_id))
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_asset_size(asset_id: i64, encoding: i64) -> i64 {
        with_str(encoding, |e| {
            crate::app_platform_core::web_asset_size(asset_id, e)
        })
        .unwrap_or(0)
    }

    // ============================================================================
    // Ergonomic Headers/Cookies, Multipart, Trusted-Proxy IP, Argon2id, Ed25519 JWT,
    // CSRF Helpers, & Bounded Redis/PG Connection Pools
    // ============================================================================

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_req_header(conn_id: i64, name: i64) -> i64 {
        insert_str_with(|out| {
            let _ = with_str(name, |n| {
                crate::app_platform_core::web_req_header_into(conn_id, n, out);
            });
        })
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_req_cookie(conn_id: i64, name: i64) -> i64 {
        insert_str_with(|out| {
            let _ = with_str(name, |n| {
                crate::app_platform_core::web_req_cookie_into(conn_id, n, out);
            });
        })
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_client_ip(conn_id: i64, trusted_proxies: i64) -> i64 {
        insert_str_with(|out| {
            let _ = with_str(trusted_proxies, |tp| {
                crate::app_platform_core::web_client_ip_into(conn_id, tp, out);
            });
        })
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_resp_header(conn_id: i64, name: i64, value: i64) -> i64 {
        with_str2(name, value, |n, v| {
            crate::app_platform_core::web_resp_header(conn_id, n, v)
        })
        .unwrap_or(0)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_resp_cookie(
        conn_id: i64,
        name: i64,
        value: i64,
        max_age: i64,
        flags: i64,
    ) -> i64 {
        let n = get_str(name).unwrap_or_default();
        let v = get_str(value).unwrap_or_default();
        let f = get_str(flags).unwrap_or_default();
        crate::app_platform_core::web_resp_cookie(conn_id, &n, &v, max_age, &f)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_resp_clear_cookie(conn_id: i64, name: i64, flags: i64) -> i64 {
        with_str2(name, flags, |n, f| {
            crate::app_platform_core::web_resp_clear_cookie(conn_id, n, f)
        })
        .unwrap_or(0)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_multipart_get(headers: i64, body: i64, name: i64) -> i64 {
        let h = get_str(headers).unwrap_or_default();
        let b = get_str(body).unwrap_or_default();
        let n = get_str(name).unwrap_or_default();
        insert_str(crate::app_platform_core::web_multipart_get(&h, &b, &n))
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_multipart_filename(headers: i64, body: i64, name: i64) -> i64 {
        let h = get_str(headers).unwrap_or_default();
        let b = get_str(body).unwrap_or_default();
        let n = get_str(name).unwrap_or_default();
        insert_str(crate::app_platform_core::web_multipart_filename(&h, &b, &n))
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_multipart_bytes(conn_id: i64, name: i64) -> i64 {
        let n = get_str(name).unwrap_or_default();
        insert_bytes(crate::app_platform_core::web_multipart_bytes_vec(
            conn_id, &n,
        ))
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_auth_hash_password_argon2(password: i64) -> i64 {
        let pw = get_str(password).unwrap_or_default();
        insert_str(crate::web_auth_core::auth_hash_password_argon2(&pw))
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_auth_ed25519_keypair() -> i64 {
        insert_str(crate::web_auth_core::auth_ed25519_keypair())
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_auth_jwt_sign_ed25519(
        claims: i64,
        seed_b64: i64,
        ttl_secs: i64,
    ) -> i64 {
        let c = get_str(claims).unwrap_or_default();
        let s = get_str(seed_b64).unwrap_or_default();
        insert_str(crate::web_auth_core::auth_jwt_sign_ed25519(
            &c, &s, ttl_secs,
        ))
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_auth_jwt_verify_ed25519(token: i64, pubkey_b64: i64) -> i64 {
        insert_str_with(|out| {
            let _ = with_str2(token, pubkey_b64, |t, pk| {
                crate::web_auth_core::auth_jwt_verify_ed25519_into(t, pk, out);
            });
        })
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_auth_jwt_verify_rs256_jwk(
        token: i64,
        n_b64url: i64,
        e_b64url: i64,
    ) -> i64 {
        insert_str_with(|out| {
            let t = get_str(token).unwrap_or_default();
            let n = get_str(n_b64url).unwrap_or_default();
            let e = get_str(e_b64url).unwrap_or_default();
            crate::web_auth_core::auth_jwt_verify_rs256_jwk_into(&t, &n, &e, out);
        })
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_auth_csrf_token(session_id: i64, secret: i64) -> i64 {
        insert_str_with(|out| {
            let _ = with_str2(session_id, secret, |sid, sec| {
                crate::web_auth_core::auth_csrf_token_into(sid, sec, out);
            });
        })
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_auth_csrf_verify(token: i64, session_id: i64, secret: i64) -> i64 {
        let t = get_str(token).unwrap_or_default();
        let sid = get_str(session_id).unwrap_or_default();
        let sec = get_str(secret).unwrap_or_default();
        crate::web_auth_core::auth_csrf_verify(&t, &sid, &sec)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_auth_webauthn_challenge() -> i64 {
        insert_str(crate::webauthn_p256::auth_webauthn_challenge())
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_auth_webauthn_verify_register(
        response_json: i64,
        expected_challenge: i64,
        expected_origin: i64,
        expected_rp_id: i64,
    ) -> i64 {
        let r = get_str(response_json).unwrap_or_default();
        let c = get_str(expected_challenge).unwrap_or_default();
        let o = get_str(expected_origin).unwrap_or_default();
        let rp = get_str(expected_rp_id).unwrap_or_default();
        insert_str(crate::webauthn_p256::auth_webauthn_verify_register(
            &r, &c, &o, &rp,
        ))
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
        let r = get_str(response_json).unwrap_or_default();
        let c = get_str(expected_challenge).unwrap_or_default();
        let o = get_str(expected_origin).unwrap_or_default();
        let rp = get_str(expected_rp_id).unwrap_or_default();
        let pk = get_str(public_key_b64url).unwrap_or_default();
        crate::webauthn_p256::auth_webauthn_verify_assert(
            &r,
            &c,
            &o,
            &rp,
            &pk,
            alg,
            prev_sign_count,
        )
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_redis_pool_new(addr: i64, max_conns: i64) -> i64 {
        with_str(addr, |a| crate::wire_db_core::redis_pool_new(a, max_conns)).unwrap_or(-1)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_redis_pool_cmd(pool_id: i64, cmd: i64) -> i64 {
        let c = get_str(cmd).unwrap_or_default();
        insert_str(crate::wire_db_core::redis_pool_cmd(pool_id, &c))
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_pg_pool_new(
        addr: i64,
        user: i64,
        db: i64,
        password: i64,
        max_conns: i64,
    ) -> i64 {
        let a = get_str(addr).unwrap_or_default();
        let u = get_str(user).unwrap_or_default();
        let d = get_str(db).unwrap_or_default();
        let p = get_str(password).unwrap_or_default();
        crate::wire_db_core::pg_pool_new(&a, &u, &d, &p, max_conns)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_pg_pool_query(pool_id: i64, sql: i64) -> i64 {
        let q = get_str(sql).unwrap_or_default();
        insert_str(crate::wire_db_core::pg_pool_query(pool_id, &q))
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_web_proxy_forward_safe(
        upstream: i64,
        method: i64,
        path: i64,
        body: i64,
    ) -> i64 {
        let u = get_str(upstream).unwrap_or_default();
        let m = get_str(method).unwrap_or_default();
        let p = get_str(path).unwrap_or_default();
        let b = get_str(body).unwrap_or_default();
        insert_str(crate::app_platform_core::web_proxy_forward_safe(
            &u, &m, &p, &b,
        ))
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_auth_hash_password_argon2_params(
        password: i64,
        m_kib: i64,
        t_cost: i64,
    ) -> i64 {
        let pw = get_str(password).unwrap_or_default();
        insert_str(crate::web_auth_core::auth_hash_password_argon2_params(
            &pw, m_kib, t_cost,
        ))
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_redis_cmd_args(handle: i64, args_svec: i64) -> i64 {
        insert_str(crate::wire_db_core::redis_cmd_args(handle, args_svec))
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_redis_pool_cmd_args(pool_id: i64, args_svec: i64) -> i64 {
        insert_str(crate::wire_db_core::redis_pool_cmd_args(pool_id, args_svec))
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_pg_query_params(handle: i64, sql: i64, params_svec: i64) -> i64 {
        let q = get_str(sql).unwrap_or_default();
        insert_str(crate::wire_db_core::pg_query_params(
            handle,
            &q,
            params_svec,
        ))
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tk_rt_pg_pool_query_params(pool_id: i64, sql: i64, params_svec: i64) -> i64 {
        let q = get_str(sql).unwrap_or_default();
        insert_str(crate::wire_db_core::pg_pool_query_params(
            pool_id,
            &q,
            params_svec,
        ))
    }
} // mod web_assets_and_pool_abi

// ============================================================================
// Post-Quantum / SSH Crypto & Streaming mTLS Client Raw C-ABI Exports
// ============================================================================

#[inline]
unsafe fn raw_slice<'a>(ptr: *const u8, len: i64) -> Option<&'a [u8]> {
    if len < 0 {
        return None;
    }
    if len == 0 {
        return Some(&[]);
    }
    if ptr.is_null() {
        return None;
    }
    // SAFETY: Caller verified `ptr` points to `len` readable bytes.
    Some(unsafe { std::slice::from_raw_parts(ptr, len as usize) })
}

#[inline]
unsafe fn raw_slice_mut<'a>(ptr: *mut u8, len: i64) -> Option<&'a mut [u8]> {
    if len < 0 {
        return None;
    }
    if len == 0 {
        return Some(&mut []);
    }
    if ptr.is_null() {
        return None;
    }
    // SAFETY: Caller verified `ptr` points to `len` writable bytes.
    Some(unsafe { std::slice::from_raw_parts_mut(ptr, len as usize) })
}

/// # Safety
/// Caller must pass valid non-overlapping pointers for the declared byte lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_crypto_random_raw(dst: *mut u8, nbytes: i64) -> i64 {
    let Some(out) = (unsafe { raw_slice_mut(dst, nbytes) }) else {
        return 0;
    };
    i64::from(crate::crypto_pq_ssh::fill_os_random(out))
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
    let (Some(a), Some(b)) = (unsafe { raw_slice(a_ptr, a_len) }, unsafe {
        raw_slice(b_ptr, b_len)
    }) else {
        return 0;
    };
    i64::from(crate::crypto_pq_ssh::ct_eq(a, b))
}

/// # Safety
/// Caller must pass valid non-overlapping pointers for the declared byte lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_crypto_sha256_raw(
    src: *const u8,
    src_len: i64,
    dst: *mut u8,
) -> i64 {
    let (Some(inp), Some(out)) = (unsafe { raw_slice(src, src_len) }, unsafe {
        raw_slice_mut(dst, 32)
    }) else {
        return 0;
    };
    out.copy_from_slice(&crate::coreutils_core::sha256_bytes_raw(inp));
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
    let (Some(inp), Some(out)) = (unsafe { raw_slice(src, src_len) }, unsafe {
        raw_slice_mut(dst, 64)
    }) else {
        return 0;
    };
    out.copy_from_slice(&crate::crypto_kdf_ed25519::sha512_bytes(inp));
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
    let (Some(inp), Some(out)) = (unsafe { raw_slice(src, src_len) }, unsafe {
        raw_slice_mut(dst, 32)
    }) else {
        return 0;
    };
    out.copy_from_slice(&crate::crypto_pq_ssh::sha3_256(inp));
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
        unsafe { raw_slice(key, key_len) },
        unsafe { raw_slice(msg, msg_len) },
        unsafe { raw_slice_mut(dst, 32) },
    ) else {
        return 0;
    };
    out.copy_from_slice(&crate::crypto_pq_ssh::hmac_sha256_raw(k, m));
    32
}

/// # Safety
/// Caller must pass valid non-overlapping pointers for the declared byte lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_crypto_x25519_keygen_raw(sk_dst: *mut u8, pk_dst: *mut u8) -> i64 {
    let (Some(sk_out), Some(pk_out)) = (unsafe { raw_slice_mut(sk_dst, 32) }, unsafe {
        raw_slice_mut(pk_dst, 32)
    }) else {
        return 0;
    };
    let Some((mut sk, pk)) = crate::crypto_pq_ssh::x25519_keygen() else {
        return 0;
    };
    sk_out.copy_from_slice(&sk);
    pk_out.copy_from_slice(&pk);
    crate::crypto_pq_ssh::zeroize_bytes(&mut sk);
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
    let (Some(sk_s), Some(pk_out)) = (unsafe { raw_slice(sk_ptr, 32) }, unsafe {
        raw_slice_mut(pk_dst, 32)
    }) else {
        return 0;
    };
    let Ok(sk): Result<[u8; 32], _> = sk_s.try_into() else {
        return 0;
    };
    pk_out.copy_from_slice(&crate::crypto_pq_ssh::x25519_public_key(&sk));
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
        unsafe { raw_slice(sk_ptr, 32) },
        unsafe { raw_slice(pk_ptr, 32) },
        unsafe { raw_slice_mut(ss_dst, 32) },
    ) else {
        return 0;
    };
    let (Ok(sk), Ok(pk)): (Result<[u8; 32], _>, Result<[u8; 32], _>) =
        (sk_s.try_into(), pk_s.try_into())
    else {
        return 0;
    };
    let Some(mut ss) = crate::crypto_pq_ssh::x25519_dh(&sk, &pk) else {
        return 0;
    };
    ss_out.copy_from_slice(&ss);
    crate::crypto_pq_ssh::zeroize_bytes(&mut ss);
    1
}

/// # Safety
/// Caller must pass valid non-overlapping pointers for the declared byte lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_crypto_mlkem768_keygen_raw(dk_dst: *mut u8, ek_dst: *mut u8) -> i64 {
    let (Some(dk_out), Some(ek_out)) = (
        unsafe { raw_slice_mut(dk_dst, crate::crypto_pq_ssh::MLKEM768_DK_LEN as i64) },
        unsafe { raw_slice_mut(ek_dst, crate::crypto_pq_ssh::MLKEM768_EK_LEN as i64) },
    ) else {
        return 0;
    };
    let Some((mut dk, ek)) = crate::crypto_pq_ssh::mlkem768_keygen() else {
        return 0;
    };
    dk_out.copy_from_slice(&dk);
    ek_out.copy_from_slice(&ek);
    crate::crypto_pq_ssh::zeroize_bytes(&mut dk);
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
    if ek_len != crate::crypto_pq_ssh::MLKEM768_EK_LEN as i64 {
        return 0;
    }
    let (Some(ek_s), Some(ct_out), Some(ss_out)) = (
        unsafe { raw_slice(ek_ptr, ek_len) },
        unsafe { raw_slice_mut(ct_dst, crate::crypto_pq_ssh::MLKEM768_CT_LEN as i64) },
        unsafe { raw_slice_mut(ss_dst, crate::crypto_pq_ssh::MLKEM768_SS_LEN as i64) },
    ) else {
        return 0;
    };
    let Ok(ek): Result<[u8; crate::crypto_pq_ssh::MLKEM768_EK_LEN], _> = ek_s.try_into() else {
        return 0;
    };
    let Some((ct, mut ss)) = crate::crypto_pq_ssh::mlkem768_encaps(&ek) else {
        return 0;
    };
    ct_out.copy_from_slice(&ct);
    ss_out.copy_from_slice(&ss);
    crate::crypto_pq_ssh::zeroize_bytes(&mut ss);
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
    if dk_len != crate::crypto_pq_ssh::MLKEM768_DK_LEN as i64
        || ct_len != crate::crypto_pq_ssh::MLKEM768_CT_LEN as i64
    {
        return 0;
    }
    let (Some(dk_s), Some(ct_s), Some(ss_out)) = (
        unsafe { raw_slice(dk_ptr, dk_len) },
        unsafe { raw_slice(ct_ptr, ct_len) },
        unsafe { raw_slice_mut(ss_dst, crate::crypto_pq_ssh::MLKEM768_SS_LEN as i64) },
    ) else {
        return 0;
    };
    let (Ok(dk), Ok(ct)): (
        Result<[u8; crate::crypto_pq_ssh::MLKEM768_DK_LEN], _>,
        Result<[u8; crate::crypto_pq_ssh::MLKEM768_CT_LEN], _>,
    ) = (dk_s.try_into(), ct_s.try_into()) else {
        return 0;
    };
    let Some(mut ss) = crate::crypto_pq_ssh::mlkem768_decaps_internal(&dk, &ct) else {
        return 0;
    };
    ss_out.copy_from_slice(&ss);
    crate::crypto_pq_ssh::zeroize_bytes(&mut ss);
    1
}

/// # Safety
/// Caller must pass valid non-overlapping pointers for the declared byte lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_crypto_ed25519_keygen_raw(
    seed_dst: *mut u8,
    pk_dst: *mut u8,
) -> i64 {
    let (Some(seed_out), Some(pk_out)) = (unsafe { raw_slice_mut(seed_dst, 32) }, unsafe {
        raw_slice_mut(pk_dst, 32)
    }) else {
        return 0;
    };
    let mut seed = [0u8; 32];
    if !crate::crypto_pq_ssh::fill_os_random(&mut seed) {
        return 0;
    }
    let pk = crate::crypto_kdf_ed25519::ed25519_public_key(&seed);
    seed_out.copy_from_slice(&seed);
    pk_out.copy_from_slice(&pk);
    crate::crypto_pq_ssh::zeroize_bytes(&mut seed);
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
    let (Some(s), Some(pk_out)) = (unsafe { raw_slice(seed_ptr, 32) }, unsafe {
        raw_slice_mut(pk_dst, 32)
    }) else {
        return 0;
    };
    let Ok(seed): Result<[u8; 32], _> = s.try_into() else {
        return 0;
    };
    pk_out.copy_from_slice(&crate::crypto_kdf_ed25519::ed25519_public_key(&seed));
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
        unsafe { raw_slice(seed_ptr, 32) },
        unsafe { raw_slice(msg_ptr, msg_len) },
        unsafe { raw_slice_mut(sig_dst, 64) },
    ) else {
        return 0;
    };
    let Ok(seed): Result<[u8; 32], _> = s.try_into() else {
        return 0;
    };
    sig_out.copy_from_slice(&crate::crypto_kdf_ed25519::ed25519_sign(&seed, m));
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
        unsafe { raw_slice(pk_ptr, 32) },
        unsafe { raw_slice(msg_ptr, msg_len) },
        unsafe { raw_slice(sig_ptr, 64) },
    ) else {
        return 0;
    };
    let (Ok(pk), Ok(sig)): (Result<[u8; 32], _>, Result<[u8; 64], _>) =
        (p.try_into(), sg.try_into())
    else {
        return 0;
    };
    i64::from(crate::crypto_kdf_ed25519::ed25519_verify(&pk, m, &sig))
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
        unsafe { raw_slice(pk_ptr, pk_len) },
        unsafe { raw_slice(msg_ptr, msg_len) },
        unsafe { raw_slice(sig_ptr, sig_len) },
    ) else {
        return 0;
    };
    i64::from(crate::webauthn_p256::p256_verify(p, m, sg))
}

/// # Safety
/// Caller must pass valid non-overlapping pointers for the declared byte lengths.
#[unsafe(no_mangle)]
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
        unsafe { raw_slice(key_ptr, 32) },
        unsafe { raw_slice(nonce_ptr, 12) },
        unsafe { raw_slice(aad_ptr, aad_len) },
        unsafe { raw_slice(pt_ptr, pt_len) },
        unsafe { raw_slice_mut(ct_dst, pt_len + 16) },
    ) else {
        return 0;
    };
    let (Ok(key), Ok(nonce)): (Result<[u8; 32], _>, Result<[u8; 12], _>) =
        (k_s.try_into(), n_s.try_into())
    else {
        return 0;
    };
    let sealed = match alg {
        0 => crate::crypto_pq_ssh::chacha20_poly1305_seal(&key, &nonce, aad, pt),
        1 => crate::crypto_pq_ssh::aes256_gcm_seal(&key, &nonce, aad, pt),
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
        unsafe { raw_slice(key_ptr, 32) },
        unsafe { raw_slice(nonce_ptr, 12) },
        unsafe { raw_slice(aad_ptr, aad_len) },
        unsafe { raw_slice(ct_ptr, ct_len) },
        unsafe { raw_slice_mut(pt_dst, ct_len - 16) },
    ) else {
        return 0;
    };
    let (Ok(key), Ok(nonce)): (Result<[u8; 32], _>, Result<[u8; 12], _>) =
        (k_s.try_into(), n_s.try_into())
    else {
        return 0;
    };
    let opened = match alg {
        0 => crate::crypto_pq_ssh::chacha20_poly1305_open(&key, &nonce, aad, ct),
        1 => crate::crypto_pq_ssh::aes256_gcm_open(&key, &nonce, aad, ct),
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
        unsafe { raw_slice(key_ptr, 32) },
        unsafe { raw_slice(nonce_ptr, 12) },
        unsafe { raw_slice(in_ptr, in_len) },
        unsafe { raw_slice_mut(out_dst, in_len) },
    ) else {
        return 0;
    };
    let (Ok(key), Ok(nonce)): (Result<[u8; 32], _>, Result<[u8; 12], _>) =
        (k_s.try_into(), n_s.try_into())
    else {
        return 0;
    };
    let res = crate::crypto_pq_ssh::chacha20_xor(&key, &nonce, counter as u32, inp);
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
        unsafe { raw_slice(key_ptr, 32) },
        unsafe { raw_slice(msg_ptr, msg_len) },
        unsafe { raw_slice_mut(tag_dst, 16) },
    ) else {
        return 0;
    };
    let Ok(key): Result<[u8; 32], _> = k_s.try_into() else {
        return 0;
    };
    tag_out.copy_from_slice(&crate::crypto_pq_ssh::poly1305_mac(&key, m));
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tls_connect(
    host: i64,
    port: i64,
    ca_pem: i64,
    client_cert_pem: i64,
    client_key_pem: i64,
    timeout_ms: i64,
) -> i64 {
    let h = get_str(host).unwrap_or_default();
    let ca = get_str(ca_pem).unwrap_or_default();
    let cc = get_str(client_cert_pem).unwrap_or_default();
    let ck = get_str(client_key_pem).unwrap_or_default();
    crate::tls_client::tls_connect(&h, port, &ca, &cc, &ck, timeout_ms)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tls_set_timeout(handle: i64, timeout_ms: i64) -> i64 {
    crate::tls_client::tls_set_timeout(handle, timeout_ms)
}

/// # Safety
/// Caller must pass valid non-overlapping pointers for the declared byte lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_tls_write_raw(handle: i64, src: *const u8, len: i64) -> i64 {
    let Some(data) = (unsafe { raw_slice(src, len) }) else {
        return -1;
    };
    crate::tls_client::tls_write_raw(handle, data)
}

/// # Safety
/// Caller must pass valid non-overlapping pointers for the declared byte lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_tls_read_raw(handle: i64, dst: *mut u8, cap: i64) -> i64 {
    let Some(out) = (unsafe { raw_slice_mut(dst, cap) }) else {
        return -1;
    };
    crate::tls_client::tls_read_raw(handle, out)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tls_kx_group(handle: i64) -> i64 {
    insert_str(crate::tls_client::tls_kx_group_name(handle))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tls_close(handle: i64) -> i64 {
    crate::tls_client::tls_close(handle)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tls_last_error() -> i64 {
    insert_str(crate::tls_client::tls_last_error())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tls_fd(handle: i64) -> i64 {
    crate::tls_client::tls_fd(handle)
}

// ---------- POSIX / Linux Systems Primitives (Groups 1-6) ----------

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fd_open(path: i64, flags: i64, mode: i64) -> i64 {
    let p = get_str(path).unwrap_or_default();
    crate::posix_sys::fd_open(&p, flags, mode)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fd_read(fd: i64, max_len: i64) -> i64 {
    insert_bytes(crate::posix_sys::fd_read(fd, max_len))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fd_read_exact(fd: i64, len: i64) -> i64 {
    insert_bytes(crate::posix_sys::fd_read_exact(fd, len))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fd_write(fd: i64, data: i64) -> i64 {
    let Some(bytes) = get_bytes(data) else {
        return -1;
    };
    crate::posix_sys::fd_write(fd, &bytes)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fd_write_all(fd: i64, data: i64) -> i64 {
    let Some(bytes) = get_bytes(data) else {
        return -1;
    };
    crate::posix_sys::fd_write_all(fd, &bytes)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fd_pread(fd: i64, offset: i64, max_len: i64) -> i64 {
    insert_bytes(crate::posix_sys::fd_pread(fd, offset, max_len))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fd_pwrite(fd: i64, offset: i64, data: i64) -> i64 {
    let Some(bytes) = get_bytes(data) else {
        return -1;
    };
    crate::posix_sys::fd_pwrite(fd, offset, &bytes)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fd_close(fd: i64) -> i64 {
    crate::posix_sys::fd_close(fd)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fd_set_nonblocking(fd: i64, enabled: i64) -> i64 {
    crate::posix_sys::fd_set_nonblocking(fd, enabled)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fd_socketpair() -> i64 {
    crate::posix_sys::fd_socketpair()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fd_pair_left(pair_id: i64) -> i64 {
    crate::posix_sys::fd_pair_left(pair_id)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fd_pair_right(pair_id: i64) -> i64 {
    crate::posix_sys::fd_pair_right(pair_id)
}

/// # Safety
/// Caller must pass a valid pointer to `len` contiguous `i64` file descriptors (or null when `len == 0`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_fd_poll_raw(fds_ptr: *const i64, len: i64, timeout_ms: i64) -> i64 {
    if len <= 0 || fds_ptr.is_null() {
        return crate::posix_sys::fd_poll_slice(&[], timeout_ms);
    }
    let slice = unsafe { std::slice::from_raw_parts(fds_ptr, len as usize) };
    crate::posix_sys::fd_poll_slice(slice, timeout_ms)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_last_errno() -> i64 {
    crate::posix_sys::last_errno()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_spawn(cmd: i64, args_svec: i64, cwd: i64, env_svec: i64) -> i64 {
    let c = get_str(cmd).unwrap_or_default();
    let args = if args_svec > 0 {
        crate::coreutils_core::svec_to_vec(args_svec)
    } else {
        Vec::new()
    };
    let cw = get_str(cwd).unwrap_or_default();
    let env_kv = if env_svec > 0 {
        crate::coreutils_core::svec_to_vec(env_svec)
    } else {
        Vec::new()
    };
    crate::posix_sys::proc_spawn(&c, &args, &cw, &env_kv)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_stdin_fd(h: i64) -> i64 {
    crate::posix_sys::proc_stdin_fd(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_stdout_fd(h: i64) -> i64 {
    crate::posix_sys::proc_stdout_fd(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_stderr_fd(h: i64) -> i64 {
    crate::posix_sys::proc_stderr_fd(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_close_stdin(h: i64) -> i64 {
    crate::posix_sys::proc_close_stdin(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_pid(h: i64) -> i64 {
    crate::posix_sys::proc_pid(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_try_wait(h: i64) -> i64 {
    crate::posix_sys::proc_try_wait(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_proc_kill(h: i64, sig: i64) -> i64 {
    let s = get_str(sig).unwrap_or_default();
    crate::posix_sys::proc_kill(h, &s)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_pty_spawn(cmd: i64, args_svec: i64, cwd: i64, rows: i64, cols: i64) -> i64 {
    let c = get_str(cmd).unwrap_or_default();
    let args = if args_svec > 0 {
        crate::coreutils_core::svec_to_vec(args_svec)
    } else {
        Vec::new()
    };
    let cw = get_str(cwd).unwrap_or_default();
    crate::posix_sys::pty_spawn(&c, &args, &cw, rows, cols)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_pty_spawn_env(
    cmd: i64,
    args_svec: i64,
    cwd: i64,
    env_svec: i64,
    rows: i64,
    cols: i64,
) -> i64 {
    let c = get_str(cmd).unwrap_or_default();
    let args = if args_svec > 0 {
        crate::coreutils_core::svec_to_vec(args_svec)
    } else {
        Vec::new()
    };
    let cw = get_str(cwd).unwrap_or_default();
    let env_kv = if env_svec > 0 {
        crate::coreutils_core::svec_to_vec(env_svec)
    } else {
        Vec::new()
    };
    crate::posix_sys::pty_spawn_env(&c, &args, &cw, &env_kv, rows, cols)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_pty_master_fd(h: i64) -> i64 {
    crate::posix_sys::pty_master_fd(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_pty_resize(h: i64, rows: i64, cols: i64) -> i64 {
    crate::posix_sys::pty_resize(h, rows, cols)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_pty_try_wait(h: i64) -> i64 {
    crate::posix_sys::pty_try_wait(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_pty_wait(h: i64) -> i64 {
    crate::posix_sys::pty_wait(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_pty_kill(h: i64, sig: i64) -> i64 {
    let s = get_str(sig).unwrap_or_default();
    crate::posix_sys::pty_kill(h, &s)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tty_enter_raw(fd: i64) -> i64 {
    crate::posix_sys::tty_enter_raw(fd)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_tty_restore(fd: i64) -> i64 {
    crate::posix_sys::tty_restore(fd)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_resolve_beneath_path(root: i64, rel: i64) -> i64 {
    let r = get_str(root).unwrap_or_default();
    let p = get_str(rel).unwrap_or_default();
    insert_str(crate::posix_sys::resolve_beneath_path(&r, &p))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_lstat_mode(path: i64) -> i64 {
    let p = get_str(path).unwrap_or_default();
    crate::posix_sys::fs_lstat_field(&p, crate::posix_sys::LstatField::Mode)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_lstat_size(path: i64) -> i64 {
    let p = get_str(path).unwrap_or_default();
    crate::posix_sys::fs_lstat_field(&p, crate::posix_sys::LstatField::Size)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_lstat_mtime(path: i64) -> i64 {
    let p = get_str(path).unwrap_or_default();
    crate::posix_sys::fs_lstat_field(&p, crate::posix_sys::LstatField::Mtime)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_lstat_atime(path: i64) -> i64 {
    let p = get_str(path).unwrap_or_default();
    crate::posix_sys::fs_lstat_field(&p, crate::posix_sys::LstatField::Atime)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_lstat_ctime(path: i64) -> i64 {
    let p = get_str(path).unwrap_or_default();
    crate::posix_sys::fs_lstat_field(&p, crate::posix_sys::LstatField::Ctime)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_lstat_ino(path: i64) -> i64 {
    let p = get_str(path).unwrap_or_default();
    crate::posix_sys::fs_lstat_field(&p, crate::posix_sys::LstatField::Ino)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_lstat_nlink(path: i64) -> i64 {
    let p = get_str(path).unwrap_or_default();
    crate::posix_sys::fs_lstat_field(&p, crate::posix_sys::LstatField::Nlink)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_lstat_uid(path: i64) -> i64 {
    let p = get_str(path).unwrap_or_default();
    crate::posix_sys::fs_lstat_field(&p, crate::posix_sys::LstatField::Uid)
}
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_lstat_gid(path: i64) -> i64 {
    let p = get_str(path).unwrap_or_default();
    crate::posix_sys::fs_lstat_field(&p, crate::posix_sys::LstatField::Gid)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_truncate(path: i64, size: i64) -> i64 {
    let p = get_str(path).unwrap_or_default();
    crate::posix_sys::fs_truncate(&p, size)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_utimes(path: i64, atime_sec: i64, mtime_sec: i64) -> i64 {
    let p = get_str(path).unwrap_or_default();
    crate::posix_sys::fs_utimes(&p, atime_sec, mtime_sec)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_link(src: i64, dst: i64) -> i64 {
    let s = get_str(src).unwrap_or_default();
    let d = get_str(dst).unwrap_or_default();
    crate::posix_sys::fs_link(&s, &d)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_fsync(fd: i64) -> i64 {
    crate::posix_sys::fs_fsync(fd)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_chdir(path: i64) -> i64 {
    let p = get_str(path).unwrap_or_default();
    crate::posix_sys::fs_chdir(&p)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_fs_statfs_json(path: i64) -> i64 {
    let p = get_str(path).unwrap_or_default();
    insert_str(crate::posix_sys::fs_statfs_json(&p))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_unshare(flags: i64) -> i64 {
    crate::posix_sys::sys_unshare(flags)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_write_id_maps(uid: i64, gid: i64) -> i64 {
    crate::posix_sys::sys_write_id_maps(uid, gid)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_mount(
    source: i64,
    target: i64,
    fstype: i64,
    flags: i64,
    opts: i64,
) -> i64 {
    let s = get_str(source).unwrap_or_default();
    let t = get_str(target).unwrap_or_default();
    let fs = get_str(fstype).unwrap_or_default();
    let o = get_str(opts).unwrap_or_default();
    crate::posix_sys::sys_mount(&s, &t, &fs, flags, &o)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_umount(target: i64, flags: i64) -> i64 {
    let t = get_str(target).unwrap_or_default();
    crate::posix_sys::sys_umount(&t, flags)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_fuse_mount(mountpoint: i64, opts: i64) -> i64 {
    let mp = get_str(mountpoint).unwrap_or_default();
    let o = get_str(opts).unwrap_or_default();
    crate::posix_sys::sys_fuse_mount(&mp, &o)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_tun_open(ifname: i64) -> i64 {
    let name = get_str(ifname).unwrap_or_default();
    crate::posix_sys::sys_tun_open(&name)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_net_if_up(ifname: i64, ipv4: i64, prefix_len: i64, mtu: i64) -> i64 {
    let name = get_str(ifname).unwrap_or_default();
    let ip = get_str(ipv4).unwrap_or_default();
    crate::posix_sys::sys_net_if_up(&name, &ip, prefix_len, mtu)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_sys_net_route_default(ifname: i64, gw_ipv4: i64) -> i64 {
    let name = get_str(ifname).unwrap_or_default();
    let gw = get_str(gw_ipv4).unwrap_or_default();
    crate::posix_sys::sys_net_route_default(&name, &gw)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_base64_encode(b: i64) -> i64 {
    let bytes = get_bytes(b).unwrap_or_default();
    insert_str(crate::posix_sys::base64_encode_str(&bytes))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_base64_decode(s: i64) -> i64 {
    let txt = get_str(s).unwrap_or_default();
    insert_bytes(crate::posix_sys::base64_decode_bytes(&txt))
}

/// # Safety
/// `ptr` must be valid for `len` readable bytes when `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_base64_encode_raw(ptr: *const u8, len: i64) -> i64 {
    if len <= 0 || ptr.is_null() {
        return insert_str(String::new());
    }
    // SAFETY: Caller verified `ptr` and `len`.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
    insert_str(crate::posix_sys::base64_encode_str(slice))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_crypto_sha1_buf(b: i64) -> i64 {
    let bytes = get_bytes(b).unwrap_or_default();
    insert_bytes(crate::posix_sys::sha1_digest_20(&bytes))
}

// ---------- Scoped Effect Providers, Structured Concurrency & Allocation Budgets ----------

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_effect_push(tag: i64) -> i64 {
    crate::tasks_core::effect_push(tag)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_effect_pop(tag: i64) -> i64 {
    crate::tasks_core::effect_pop(tag)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_task_scope_begin() -> i64 {
    crate::tasks_core::task_scope_begin()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_task_scope_end(scope_id: i64) -> i64 {
    crate::tasks_core::task_scope_end(scope_id)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_task_spawn(scope_id: i64, fn_ptr: i64, arg: i64) -> i64 {
    crate::tasks_core::task_spawn(scope_id, fn_ptr, arg)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_task_cancel(scope_id: i64) -> i64 {
    crate::tasks_core::task_cancel(scope_id)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_task_is_cancelled(scope_id: i64) -> i64 {
    crate::tasks_core::task_is_cancelled(scope_id)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_task_sleep_ms(ms: i64) -> i64 {
    crate::tasks_core::task_sleep_ms(ms)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_task_race2(fn_a: i64, arg_a: i64, fn_b: i64, arg_b: i64) -> i64 {
    crate::tasks_core::task_race2(fn_a, arg_a, fn_b, arg_b)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_task_race2_winner() -> i64 {
    crate::tasks_core::task_race2_winner()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_task_virtual_now_ms() -> i64 {
    crate::tasks_core::task_virtual_now_ms()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_task_set_deterministic(enabled: i64) -> i64 {
    crate::tasks_core::task_set_deterministic(enabled)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_test_alloc_count() -> i64 {
    crate::tasks_core::alloc_count() as i64
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_test_budget_reset() -> i64 {
    crate::tasks_core::reset_alloc_count();
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_assert_max_allocs(max_allocs: i64) -> i64 {
    let actual = crate::tasks_core::alloc_count() as i64;
    if actual <= max_allocs {
        1
    } else {
        eprintln!("allocation budget exceeded: actual={actual}, max={max_allocs}");
        std::process::exit(1);
    }
}

// ---------- Native Desktop GUI (`std::ui`) ----------

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_app_new(title: i64, w: i64, h: i64) -> i64 {
    let t = get_str(title).unwrap_or_default();
    crate::ui_core::ui_app_new(&t, w, h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_set_theme(app: i64, dark: i64) -> i64 {
    crate::ui_core::ui_set_theme(app, dark)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_begin_frame(app: i64) -> i64 {
    crate::ui_core::ui_begin_frame(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_end_frame(app: i64) -> i64 {
    crate::ui_core::ui_end_frame(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_col_begin(app: i64, gap: i64, pad: i64) -> i64 {
    crate::ui_core::ui_col_begin(app, gap, pad)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_col_end(app: i64) -> i64 {
    crate::ui_core::ui_col_end(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_row_begin(app: i64, gap: i64, pad: i64) -> i64 {
    crate::ui_core::ui_row_begin(app, gap, pad)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_row_end(app: i64) -> i64 {
    crate::ui_core::ui_row_end(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_card_begin(app: i64, radius: i64, pad: i64) -> i64 {
    crate::ui_core::ui_card_begin(app, radius, pad)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_card_end(app: i64) -> i64 {
    crate::ui_core::ui_card_end(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_heading(app: i64, text: i64) -> i64 {
    let t = get_str(text).unwrap_or_default();
    crate::ui_core::ui_heading(app, &t)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_label(app: i64, text: i64) -> i64 {
    let t = get_str(text).unwrap_or_default();
    crate::ui_core::ui_label(app, &t)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_badge(app: i64, text: i64, kind: i64) -> i64 {
    let t = get_str(text).unwrap_or_default();
    crate::ui_core::ui_badge(app, &t, kind)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_button(app: i64, id: i64, text: i64, primary: i64) -> i64 {
    let i = get_str(id).unwrap_or_default();
    let t = get_str(text).unwrap_or_default();
    crate::ui_core::ui_button(app, &i, &t, primary)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_switch(app: i64, id: i64, label: i64, checked: i64) -> i64 {
    let i = get_str(id).unwrap_or_default();
    let l = get_str(label).unwrap_or_default();
    crate::ui_core::ui_switch(app, &i, &l, checked)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_progress(app: i64, val: i64, max_val: i64) -> i64 {
    crate::ui_core::ui_progress(app, val, max_val)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_slider(app: i64, id: i64, val: i64, min_v: i64, max_v: i64) -> i64 {
    let i = get_str(id).unwrap_or_default();
    crate::ui_core::ui_slider(app, &i, val, min_v, max_v)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_slider_value(app: i64, id: i64) -> i64 {
    let i = get_str(id).unwrap_or_default();
    crate::ui_core::ui_slider_value(app, &i)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_split_begin(app: i64, left_w: i64, gap: i64) -> i64 {
    crate::ui_core::ui_split_begin(app, left_w, gap)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_split_end(app: i64) -> i64 {
    crate::ui_core::ui_split_end(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_tabs(app: i64, id: i64, labels_csv: i64, active_idx: i64) -> i64 {
    let i = get_str(id).unwrap_or_default();
    let l = get_str(labels_csv).unwrap_or_default();
    crate::ui_core::ui_tabs(app, &i, &l, active_idx)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_tab_active(app: i64, id: i64) -> i64 {
    let i = get_str(id).unwrap_or_default();
    crate::ui_core::ui_tab_active(app, &i)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_checkbox(app: i64, id: i64, label: i64, checked: i64) -> i64 {
    let i = get_str(id).unwrap_or_default();
    let l = get_str(label).unwrap_or_default();
    crate::ui_core::ui_checkbox(app, &i, &l, checked)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_radio(app: i64, id: i64, label: i64, selected: i64) -> i64 {
    let i = get_str(id).unwrap_or_default();
    let l = get_str(label).unwrap_or_default();
    crate::ui_core::ui_radio(app, &i, &l, selected)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_kpi(app: i64, label: i64, value: i64, sub: i64) -> i64 {
    let l = get_str(label).unwrap_or_default();
    let v = get_str(value).unwrap_or_default();
    let s = get_str(sub).unwrap_or_default();
    crate::ui_core::ui_kpi(app, &l, &v, &s)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_sparkline(app: i64, title: i64, vals_csv: i64, kind: i64) -> i64 {
    let t = get_str(title).unwrap_or_default();
    let v = get_str(vals_csv).unwrap_or_default();
    crate::ui_core::ui_sparkline(app, &t, &v, kind)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_table_begin(app: i64, id: i64, headers_csv: i64) -> i64 {
    let i = get_str(id).unwrap_or_default();
    let h = get_str(headers_csv).unwrap_or_default();
    crate::ui_core::ui_table_begin(app, &i, &h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_table_row(
    app: i64,
    row_id: i64,
    cells_pipe_sep: i64,
    selected: i64,
) -> i64 {
    let r = get_str(row_id).unwrap_or_default();
    let c = get_str(cells_pipe_sep).unwrap_or_default();
    crate::ui_core::ui_table_row(app, &r, &c, selected)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_table_end(app: i64) -> i64 {
    crate::ui_core::ui_table_end(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_toast(app: i64, kind: i64, msg: i64) -> i64 {
    let m = get_str(msg).unwrap_or_default();
    crate::ui_core::ui_toast(app, kind, &m)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_hover_at(app: i64, x: i64, y: i64) -> i64 {
    crate::ui_core::ui_hover_at(app, x, y)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_hovered_id(app: i64) -> i64 {
    insert_str(crate::ui_core::ui_hovered_id(app))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_last_key(app: i64) -> i64 {
    insert_str(crate::ui_core::ui_last_key(app))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_resize(app: i64, w: i64, h: i64) -> i64 {
    crate::ui_core::ui_resize(app, w, h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_width(app: i64) -> i64 {
    crate::ui_core::ui_width(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_height(app: i64) -> i64 {
    crate::ui_core::ui_height(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_input(app: i64, id: i64, value: i64, placeholder: i64) -> i64 {
    let i = get_str(id).unwrap_or_default();
    let v = get_str(value).unwrap_or_default();
    let p = get_str(placeholder).unwrap_or_default();
    crate::ui_core::ui_input(app, &i, &v, &p)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_scroll_begin(app: i64, id: i64, max_h: i64, scroll_y: i64) -> i64 {
    let i = get_str(id).unwrap_or_default();
    crate::ui_core::ui_scroll_begin(app, &i, max_h, scroll_y)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_scroll_end(app: i64) -> i64 {
    crate::ui_core::ui_scroll_end(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_scroll_by(app: i64, id: i64, dy: i64) -> i64 {
    let i = get_str(id).unwrap_or_default();
    crate::ui_core::ui_scroll_by(app, &i, dy)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_focus_id(app: i64, id: i64) -> i64 {
    let i = get_str(id).unwrap_or_default();
    crate::ui_core::ui_focus_id(app, &i)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_focused_id(app: i64) -> i64 {
    insert_str(crate::ui_core::ui_focused_id(app))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_type_text(app: i64, text: i64) -> i64 {
    let t = get_str(text).unwrap_or_default();
    crate::ui_core::ui_type_text(app, &t)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_backspace(app: i64) -> i64 {
    crate::ui_core::ui_backspace(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_input_value(app: i64, id: i64) -> i64 {
    let i = get_str(id).unwrap_or_default();
    insert_str(crate::ui_core::ui_input_value(app, &i))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_set_text(sel: i64, txt: i64) -> i64 {
    let s = get_str(sel).unwrap_or_default();
    let t = get_str(txt).unwrap_or_default();
    crate::dom_core::dom_set_text(&s, &t)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_get_text(sel: i64) -> i64 {
    let s = get_str(sel).unwrap_or_default();
    insert_str(crate::dom_core::dom_get_text(&s))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_set_html(sel: i64, html: i64) -> i64 {
    let s = get_str(sel).unwrap_or_default();
    let h = get_str(html).unwrap_or_default();
    crate::dom_core::dom_set_html(&s, &h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_get_html(sel: i64) -> i64 {
    let s = get_str(sel).unwrap_or_default();
    insert_str(crate::dom_core::dom_get_html(&s))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_set_attr(sel: i64, attr: i64, val: i64) -> i64 {
    let s = get_str(sel).unwrap_or_default();
    let a = get_str(attr).unwrap_or_default();
    let v = get_str(val).unwrap_or_default();
    crate::dom_core::dom_set_attr(&s, &a, &v)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_set_value(sel: i64, val: i64) -> i64 {
    let s = get_str(sel).unwrap_or_default();
    let v = get_str(val).unwrap_or_default();
    crate::dom_core::dom_set_value(&s, &v)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_value(sel: i64) -> i64 {
    let s = get_str(sel).unwrap_or_default();
    insert_str(crate::dom_core::dom_value(&s))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_add_class(sel: i64, cls: i64) -> i64 {
    let s = get_str(sel).unwrap_or_default();
    let c = get_str(cls).unwrap_or_default();
    crate::dom_core::dom_add_class(&s, &c)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_remove_class(sel: i64, cls: i64) -> i64 {
    let s = get_str(sel).unwrap_or_default();
    let c = get_str(cls).unwrap_or_default();
    crate::dom_core::dom_remove_class(&s, &c)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_on(sel: i64, ev: i64, handler: i64) -> i64 {
    let s = get_str(sel).unwrap_or_default();
    let e = get_str(ev).unwrap_or_default();
    let h = get_str(handler).unwrap_or_default();
    crate::dom_core::dom_on(&s, &e, &h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_fetch(url: i64, handler: i64) -> i64 {
    let u = get_str(url).unwrap_or_default();
    let h = get_str(handler).unwrap_or_default();
    crate::dom_core::dom_fetch(&u, &h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_post(url: i64, body: i64, handler: i64) -> i64 {
    let u = get_str(url).unwrap_or_default();
    let b = get_str(body).unwrap_or_default();
    let h = get_str(handler).unwrap_or_default();
    crate::dom_core::dom_post(&u, &b, &h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_focus(sel: i64) -> i64 {
    let s = get_str(sel).unwrap_or_default();
    crate::dom_core::dom_focus(&s)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_log(msg: i64) -> i64 {
    let m = get_str(msg).unwrap_or_default();
    crate::dom_core::dom_log(&m)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_state_get(slot: i64) -> i64 {
    crate::dom_core::dom_state_get(slot)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_state_set(slot: i64, val: i64) -> i64 {
    crate::dom_core::dom_state_set(slot, val)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_str_get(slot: i64) -> i64 {
    insert_str(crate::dom_core::dom_str_get(slot))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_str_set(slot: i64, val: i64) -> i64 {
    let v = get_str(val).unwrap_or_default();
    crate::dom_core::dom_str_set(slot, &v)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_boot_js(wasm_url: i64) -> i64 {
    let u = get_str(wasm_url).unwrap_or_default();
    insert_str(crate::dom_core::dom_boot_js(&u))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_ui_css() -> i64 {
    insert_str(crate::dom_core::dom_ui_css())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_brand_svg() -> i64 {
    insert_str(crate::dom_core::dom_brand_svg())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_reset() -> i64 {
    crate::dom_core::dom_reset()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_escape_html(text: i64) -> i64 {
    let s = get_str(text).unwrap_or_default();
    insert_str(crate::dom_core::dom_escape_html(&s))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_url_encode(text: i64) -> i64 {
    let s = get_str(text).unwrap_or_default();
    insert_str(crate::dom_core::dom_url_encode(&s))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_http_status() -> i64 {
    crate::dom_core::dom_http_status()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_is_online() -> i64 {
    crate::dom_core::dom_is_online()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_storage_get(key: i64) -> i64 {
    let k = get_str(key).unwrap_or_default();
    insert_str(crate::dom_core::dom_storage_get(&k))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_storage_set(key: i64, val: i64) -> i64 {
    let k = get_str(key).unwrap_or_default();
    let v = get_str(val).unwrap_or_default();
    crate::dom_core::dom_storage_set(&k, &v)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_queue_sync(url: i64, body: i64, cb: i64) -> i64 {
    let u = get_str(url).unwrap_or_default();
    let b = get_str(body).unwrap_or_default();
    let c = get_str(cb).unwrap_or_default();
    crate::dom_core::dom_queue_sync(&u, &b, &c)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_sync_pending() -> i64 {
    crate::dom_core::dom_sync_pending()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_sync_now() -> i64 {
    crate::dom_core::dom_sync_now()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_set_online(flag: i64) -> i64 {
    crate::dom_core::dom_set_online(flag)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_set_http_status(code: i64) -> i64 {
    crate::dom_core::dom_set_http_status(code)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_set_class(sel: i64, cls: i64, on: i64) -> i64 {
    let s = get_str(sel).unwrap_or_default();
    let c = get_str(cls).unwrap_or_default();
    crate::dom_core::dom_set_class(&s, &c, on)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_set_visible(sel: i64, vis: i64) -> i64 {
    let s = get_str(sel).unwrap_or_default();
    crate::dom_core::dom_set_visible(&s, vis)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_on_delegate(sel: i64, ev: i64, h: i64) -> i64 {
    let s = get_str(sel).unwrap_or_default();
    let e = get_str(ev).unwrap_or_default();
    let f = get_str(h).unwrap_or_default();
    crate::dom_core::dom_on_delegate(&s, &e, &f)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_event_action() -> i64 {
    insert_str(crate::dom_core::dom_event_action())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_event_id() -> i64 {
    insert_str(crate::dom_core::dom_event_id())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_set_event(action: i64, id: i64) -> i64 {
    let a = get_str(action).unwrap_or_default();
    let i = get_str(id).unwrap_or_default();
    crate::dom_core::dom_set_event(&a, &i)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_route() -> i64 {
    insert_str(crate::dom_core::dom_route())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_navigate(path: i64) -> i64 {
    let p = get_str(path).unwrap_or_default();
    crate::dom_core::dom_navigate(&p)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_store_put(table: i64, id: i64, val: i64) -> i64 {
    let t = get_str(table).unwrap_or_default();
    let k = get_str(id).unwrap_or_default();
    let v = get_str(val).unwrap_or_default();
    crate::dom_core::dom_store_put(&t, &k, &v)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_store_get(table: i64, id: i64) -> i64 {
    let t = get_str(table).unwrap_or_default();
    let k = get_str(id).unwrap_or_default();
    insert_str(crate::dom_core::dom_store_get(&t, &k))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_store_del(table: i64, id: i64) -> i64 {
    let t = get_str(table).unwrap_or_default();
    let k = get_str(id).unwrap_or_default();
    crate::dom_core::dom_store_del(&t, &k)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_store_len(table: i64) -> i64 {
    let t = get_str(table).unwrap_or_default();
    crate::dom_core::dom_store_len(&t)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_store_id_at(table: i64, idx: i64) -> i64 {
    let t = get_str(table).unwrap_or_default();
    insert_str(crate::dom_core::dom_store_id_at(&t, idx))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_store_clear(table: i64) -> i64 {
    let t = get_str(table).unwrap_or_default();
    crate::dom_core::dom_store_clear(&t)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_store_load_json(table: i64, json_arr: i64) -> i64 {
    let t = get_str(table).unwrap_or_default();
    let j = get_str(json_arr).unwrap_or_default();
    crate::dom_core::dom_store_load_json(&t, &j)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_store_sort(table: i64, field: i64, asc: i64) -> i64 {
    let t = get_str(table).unwrap_or_default();
    let f = get_str(field).unwrap_or_default();
    crate::dom_core::dom_store_sort(&t, &f, asc)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_store_filter(table: i64, query: i64, field_filters: i64) -> i64 {
    let t = get_str(table).unwrap_or_default();
    let q = get_str(query).unwrap_or_default();
    let f = get_str(field_filters).unwrap_or_default();
    crate::dom_core::dom_store_filter(&t, &q, &f)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_store_view_id_at(table: i64, idx: i64) -> i64 {
    let t = get_str(table).unwrap_or_default();
    insert_str(crate::dom_core::dom_store_view_id_at(&t, idx))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_store_field(table: i64, id: i64, field: i64) -> i64 {
    let t = get_str(table).unwrap_or_default();
    let k = get_str(id).unwrap_or_default();
    let f = get_str(field).unwrap_or_default();
    insert_str(crate::dom_core::dom_store_field(&t, &k, &f))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_copy_text(text: i64) -> i64 {
    let s = get_str(text).unwrap_or_default();
    crate::dom_core::dom_copy_text(&s)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_now_us() -> i64 {
    crate::dom_core::dom_now_us()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_sse_open(url: i64, cb: i64) -> i64 {
    let u = get_str(url).unwrap_or_default();
    let c = get_str(cb).unwrap_or_default();
    crate::dom_core::dom_sse_open(&u, &c)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_sse_close() -> i64 {
    crate::dom_core::dom_sse_close()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_webauthn_supported() -> i64 {
    crate::dom_core::dom_webauthn_supported()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_webauthn_create(options_json: i64, cb: i64) -> i64 {
    let o = get_str(options_json).unwrap_or_default();
    let c = get_str(cb).unwrap_or_default();
    crate::dom_core::dom_webauthn_create(&o, &c)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_webauthn_get(options_json: i64, cb: i64) -> i64 {
    let o = get_str(options_json).unwrap_or_default();
    let c = get_str(cb).unwrap_or_default();
    crate::dom_core::dom_webauthn_get(&o, &c)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_patch_html(sel: i64, html: i64) -> i64 {
    let s = get_str(sel).unwrap_or_default();
    let h = get_str(html).unwrap_or_default();
    crate::dom_core::dom_patch_html(&s, &h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_html_patch(sel: i64) -> i64 {
    let s = get_str(sel).unwrap_or_default();
    crate::dom_core::dom_html_patch(&s)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_append_text(sel: i64, text: i64) -> i64 {
    let s = get_str(sel).unwrap_or_default();
    let t = get_str(text).unwrap_or_default();
    crate::dom_core::dom_append_text(&s, &t)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_scroll_bottom(sel: i64, only_if_near: i64) -> i64 {
    let s = get_str(sel).unwrap_or_default();
    crate::dom_core::dom_scroll_bottom(&s, only_if_near)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_is_near_bottom(sel: i64) -> i64 {
    let s = get_str(sel).unwrap_or_default();
    crate::dom_core::dom_is_near_bottom(&s)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_post_stream(
    url: i64,
    headers_json: i64,
    body: i64,
    on_chunk: i64,
    on_done: i64,
) -> i64 {
    let u = get_str(url).unwrap_or_default();
    let h = get_str(headers_json).unwrap_or_default();
    let b = get_str(body).unwrap_or_default();
    let oc = get_str(on_chunk).unwrap_or_default();
    let od = get_str(on_done).unwrap_or_default();
    crate::dom_core::dom_post_stream(&u, &h, &b, &oc, &od)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_stream_abort() -> i64 {
    crate::dom_core::dom_stream_abort()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_request_frame(cb: i64) -> i64 {
    let c = get_str(cb).unwrap_or_default();
    crate::dom_core::dom_request_frame(&c)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_set_theme(theme: i64) -> i64 {
    let t = get_str(theme).unwrap_or_default();
    crate::dom_core::dom_set_theme(&t)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_get_theme() -> i64 {
    insert_str(crate::dom_core::dom_get_theme())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_set_timeout(ms: i64, cb: i64) -> i64 {
    let c = get_str(cb).unwrap_or_default();
    crate::dom_core::dom_set_timeout(ms, &c)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_set_interval(ms: i64, cb: i64) -> i64 {
    let c = get_str(cb).unwrap_or_default();
    crate::dom_core::dom_set_interval(ms, &c)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_clear_timer(id: i64) -> i64 {
    crate::dom_core::dom_clear_timer(id)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_checked(sel: i64) -> i64 {
    let s = get_str(sel).unwrap_or_default();
    crate::dom_core::dom_checked(&s)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_set_checked(sel: i64, flag: i64) -> i64 {
    let s = get_str(sel).unwrap_or_default();
    crate::dom_core::dom_set_checked(&s, flag)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_event_key() -> i64 {
    insert_str(crate::dom_core::dom_event_key())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_popover_open(pop: i64, anchor: i64, place: i64) -> i64 {
    let p = get_str(pop).unwrap_or_default();
    let a = get_str(anchor).unwrap_or_default();
    let pl = get_str(place).unwrap_or_default();
    crate::dom_core::dom_popover_open(&p, &a, &pl)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_popover_close() -> i64 {
    crate::dom_core::dom_popover_close()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_file_bind(sel: i64, cb: i64) -> i64 {
    let s = get_str(sel).unwrap_or_default();
    let c = get_str(cb).unwrap_or_default();
    crate::dom_core::dom_file_bind(&s, &c)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_upload(sel: i64, url: i64, cb: i64) -> i64 {
    let s = get_str(sel).unwrap_or_default();
    let u = get_str(url).unwrap_or_default();
    let c = get_str(cb).unwrap_or_default();
    crate::dom_core::dom_upload(&s, &u, &c)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_download_text(fname: i64, mime: i64, content: i64) -> i64 {
    let f = get_str(fname).unwrap_or_default();
    let m = get_str(mime).unwrap_or_default();
    let c = get_str(content).unwrap_or_default();
    crate::dom_core::dom_download_text(&f, &m, &c)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_dnd_bind(sel: i64, cb: i64) -> i64 {
    let s = get_str(sel).unwrap_or_default();
    let c = get_str(cb).unwrap_or_default();
    crate::dom_core::dom_dnd_bind(&s, &c)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_json_get(json: i64, key: i64) -> i64 {
    let j = get_str(json).unwrap_or_default();
    let k = get_str(key).unwrap_or_default();
    insert_str(crate::dom_core::dom_json_get(&j, &k))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_toast(kind: i64, msg: i64, duration_ms: i64) -> i64 {
    let k = get_str(kind).unwrap_or_default();
    let m = get_str(msg).unwrap_or_default();
    crate::dom_core::dom_toast(&k, &m, duration_ms)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_toast_pos(pos: i64) -> i64 {
    let p = get_str(pos).unwrap_or_default();
    crate::dom_core::dom_toast_pos(&p)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_last_toast() -> i64 {
    insert_str(crate::dom_core::dom_last_toast())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_confirm(title: i64, msg: i64, ok_label: i64, on_ok: i64) -> i64 {
    let t = get_str(title).unwrap_or_default();
    let m = get_str(msg).unwrap_or_default();
    let o = get_str(ok_label).unwrap_or_default();
    let c = get_str(on_ok).unwrap_or_default();
    crate::dom_core::dom_confirm(&t, &m, &o, &c)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_html_begin() -> i64 {
    crate::dom_core::dom_html_begin()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_html_push(chunk: i64) -> i64 {
    let c = get_str(chunk).unwrap_or_default();
    crate::dom_core::dom_html_push(&c)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_html_push_esc(text: i64) -> i64 {
    let t = get_str(text).unwrap_or_default();
    crate::dom_core::dom_html_push_esc(&t)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_dom_html_commit(sel: i64) -> i64 {
    let s = get_str(sel).unwrap_or_default();
    crate::dom_core::dom_html_commit(&s)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_divider(app: i64) -> i64 {
    crate::ui_core::ui_divider(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_spacer(app: i64, px: i64) -> i64 {
    crate::ui_core::ui_spacer(app, px)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_click_at(app: i64, x: i64, y: i64) -> i64 {
    crate::ui_core::ui_click_at(app, x, y)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_click_id(app: i64, id: i64) -> i64 {
    let i = get_str(id).unwrap_or_default();
    crate::ui_core::ui_click_id(app, &i)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_widget_bounds_x(app: i64, id: i64) -> i64 {
    let i = get_str(id).unwrap_or_default();
    crate::ui_core::ui_widget_bounds_x(app, &i)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_widget_bounds_y(app: i64, id: i64) -> i64 {
    let i = get_str(id).unwrap_or_default();
    crate::ui_core::ui_widget_bounds_y(app, &i)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_last_event_kind(app: i64) -> i64 {
    crate::ui_core::ui_last_event_kind(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_last_event_id(app: i64) -> i64 {
    insert_str(crate::ui_core::ui_last_event_id(app))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_widget_count(app: i64) -> i64 {
    crate::ui_core::ui_widget_count(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_pixel_at(app: i64, x: i64, y: i64) -> i64 {
    crate::ui_core::ui_pixel_at(app, x, y)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_encode_png(app: i64) -> i64 {
    insert_bytes(crate::ui_core::ui_encode_png(app))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_save_png(app: i64, path: i64) -> i64 {
    let p = get_str(path).unwrap_or_default();
    crate::ui_core::ui_save_png(app, &p)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_export_svg(app: i64) -> i64 {
    insert_str(crate::ui_core::ui_export_svg(app))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_window_open(app: i64) -> i64 {
    crate::ui_core::ui_window_open(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_window_present(app: i64) -> i64 {
    crate::ui_core::ui_window_present(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_window_poll_event(app: i64, timeout_ms: i64) -> i64 {
    crate::ui_core::ui_window_poll_event(app, timeout_ms)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_window_close(app: i64) -> i64 {
    crate::ui_core::ui_window_close(app)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_ui_app_free(app: i64) -> i64 {
    crate::ui_core::ui_app_free(app)
}

// ---------- Media, Image, Audio, SVG, YAML, CBOR, MessagePack, Markdown, LZ4, ZIP, Git ----------

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_new(w: i64, h: i64) -> i64 {
    crate::media_formats::img_new(w, h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_width(h: i64) -> i64 {
    crate::media_formats::img_width(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_height(h: i64) -> i64 {
    crate::media_formats::img_height(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_fill(h: i64, rgba: i64) -> i64 {
    crate::media_formats::img_fill(h, rgba)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_set_pixel(h: i64, x: i64, y: i64, rgba: i64) -> i64 {
    crate::media_formats::img_set_pixel(h, x, y, rgba)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_get_pixel(h: i64, x: i64, y: i64) -> i64 {
    crate::media_formats::img_get_pixel(h, x, y)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_fill_rect(h: i64, x: i64, y: i64, w: i64, h2: i64, rgba: i64) -> i64 {
    crate::media_formats::img_fill_rect(h, x, y, w, h2, rgba)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_fill_circle(h: i64, cx: i64, cy: i64, r: i64, rgba: i64) -> i64 {
    crate::media_formats::img_fill_circle(h, cx, cy, r, rgba)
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
    crate::media_formats::img_draw_line(h, x0, y0, x1, y1, rgba)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_resize(h: i64, nw: i64, nh: i64) -> i64 {
    crate::media_formats::img_resize(h, nw, nh)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_encode_png(h: i64) -> i64 {
    insert_bytes(crate::media_formats::img_encode_png(h))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_decode_png(b: i64) -> i64 {
    let bytes = get_bytes(b).unwrap_or_default();
    crate::media_formats::img_decode_png(&bytes)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_save_png(h: i64, path: i64) -> i64 {
    let p = get_str(path).unwrap_or_default();
    crate::media_formats::img_save_png(h, &p)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_load_png(path: i64) -> i64 {
    let p = get_str(path).unwrap_or_default();
    crate::media_formats::img_load_png(&p)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_encode_bmp(h: i64) -> i64 {
    insert_bytes(crate::media_formats::img_encode_bmp(h))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_encode_ppm(h: i64) -> i64 {
    insert_bytes(crate::media_formats::img_encode_ppm(h))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_img_free(h: i64) -> i64 {
    crate::media_formats::img_free(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_audio_new(sr: i64, ch: i64) -> i64 {
    crate::media_formats::audio_new(sr, ch)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_audio_len(h: i64) -> i64 {
    crate::media_formats::audio_len(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_audio_sample_rate(h: i64) -> i64 {
    crate::media_formats::audio_sample_rate(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_audio_gen_sine(h: i64, freq: i64, dur: i64, amp: i64) -> i64 {
    crate::media_formats::audio_gen_sine(h, freq, dur, amp)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_audio_gen_square(h: i64, freq: i64, dur: i64, amp: i64) -> i64 {
    crate::media_formats::audio_gen_square(h, freq, dur, amp)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_audio_mix(dst: i64, src: i64, gain: i64) -> i64 {
    crate::media_formats::audio_mix(dst, src, gain)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_audio_apply_adsr(h: i64, a: i64, d: i64, s: i64, r: i64) -> i64 {
    crate::media_formats::audio_apply_adsr(h, a, d, s, r)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_audio_peak(h: i64) -> i64 {
    crate::media_formats::audio_peak(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_audio_encode_wav(h: i64) -> i64 {
    insert_bytes(crate::media_formats::audio_encode_wav(h))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_audio_decode_wav(b: i64) -> i64 {
    let bytes = get_bytes(b).unwrap_or_default();
    crate::media_formats::audio_decode_wav(&bytes)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_audio_save_wav(h: i64, path: i64) -> i64 {
    let p = get_str(path).unwrap_or_default();
    crate::media_formats::audio_save_wav(h, &p)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_audio_load_wav(path: i64) -> i64 {
    let p = get_str(path).unwrap_or_default();
    crate::media_formats::audio_load_wav(&p)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_audio_free(h: i64) -> i64 {
    crate::media_formats::audio_free(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svg_new(w: i64, h: i64) -> i64 {
    crate::media_formats::svg_new(w, h)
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
    let f = get_str(fill).unwrap_or_default();
    crate::media_formats::svg_rect(h, x, y, w, h2, &f, rx)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svg_circle(h: i64, cx: i64, cy: i64, r: i64, fill: i64) -> i64 {
    let f = get_str(fill).unwrap_or_default();
    crate::media_formats::svg_circle(h, cx, cy, r, &f)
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
    let s = get_str(stroke).unwrap_or_default();
    crate::media_formats::svg_line(h, x1, y1, x2, y2, &s, sw)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svg_text(h: i64, x: i64, y: i64, text: i64, fill: i64, size: i64) -> i64 {
    let t = get_str(text).unwrap_or_default();
    let f = get_str(fill).unwrap_or_default();
    crate::media_formats::svg_text(h, x, y, &t, &f, size)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svg_to_str(h: i64) -> i64 {
    insert_str(crate::media_formats::svg_to_str(h))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_svg_free(h: i64) -> i64 {
    crate::media_formats::svg_free(h)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_yaml_to_json(s: i64) -> i64 {
    let y = get_str(s).unwrap_or_default();
    insert_str(crate::media_formats::yaml_to_json(&y))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_json_to_yaml(s: i64) -> i64 {
    let j = get_str(s).unwrap_or_default();
    insert_str(crate::media_formats::json_to_yaml(&j))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_yaml_get(s: i64, path: i64) -> i64 {
    let y = get_str(s).unwrap_or_default();
    let p = get_str(path).unwrap_or_default();
    insert_str(crate::media_formats::yaml_get(&y, &p))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cbor_encode_json(s: i64) -> i64 {
    let j = get_str(s).unwrap_or_default();
    insert_bytes(crate::media_formats::cbor_encode_json(&j))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_cbor_decode_json(b: i64) -> i64 {
    let bytes = get_bytes(b).unwrap_or_default();
    insert_str(crate::media_formats::cbor_decode_json(&bytes))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_msgpack_encode_json(s: i64) -> i64 {
    let j = get_str(s).unwrap_or_default();
    insert_bytes(crate::media_formats::msgpack_encode_json(&j))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_msgpack_decode_json(b: i64) -> i64 {
    let bytes = get_bytes(b).unwrap_or_default();
    insert_str(crate::media_formats::msgpack_decode_json(&bytes))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_md_to_html(s: i64) -> i64 {
    let md = get_str(s).unwrap_or_default();
    insert_str(crate::media_formats::md_to_html(&md))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_lz4_compress(b: i64) -> i64 {
    let bytes = get_bytes(b).unwrap_or_default();
    insert_bytes(crate::media_formats::lz4_compress(&bytes))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_lz4_decompress(b: i64) -> i64 {
    let bytes = get_bytes(b).unwrap_or_default();
    insert_bytes(crate::media_formats::lz4_decompress(&bytes))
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
    let out = crate::media_formats::lz4_compress(slice);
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
    let out = crate::media_formats::lz4_decompress(slice);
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

/// # Safety
/// `ptr` must be valid for `len` readable bytes when `len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_bytes_from_raw(ptr: *const u8, len: i64) -> i64 {
    if len < 0 || (len > 0 && ptr.is_null()) {
        return insert_bytes(Vec::new());
    }
    let slice = if len == 0 {
        &[]
    } else {
        // SAFETY: Caller verified `ptr` and `len`.
        unsafe { std::slice::from_raw_parts(ptr, len as usize) }
    };
    insert_bytes(slice.to_vec())
}

/// # Safety
/// `dst_ptr` must be valid for `dst_cap` writable bytes when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_bytes_copy_raw(b: i64, dst_ptr: *mut u8, dst_cap: i64) -> i64 {
    let Some(bytes) = get_bytes(b) else {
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
pub extern "C" fn tk_rt_sys_open_url(url: i64) -> i64 {
    let u = get_str(url).unwrap_or_default();
    crate::posix_sys::sys_open_url(&u)
}

/// # Safety
/// When `len > 0`, `ptr` must point to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tk_rt_blake3_hex_raw(ptr: *const u8, len: i64) -> i64 {
    if len < 0 || (len > 0 && ptr.is_null()) {
        return insert_str(crate::toolbox_hash_net::blake3_bytes_hex(&[], 32));
    }
    let slice = if len == 0 {
        &[]
    } else {
        // SAFETY: Caller verified `ptr` and `len`.
        unsafe { std::slice::from_raw_parts(ptr, len as usize) }
    };
    insert_str(crate::toolbox_hash_net::blake3_bytes_hex(slice, 32))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_zip_new() -> i64 {
    crate::media_formats::zip_new()
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_zip_add_str(z: i64, name: i64, content: i64) -> i64 {
    let n = get_str(name).unwrap_or_default();
    let c = get_str(content).unwrap_or_default();
    crate::media_formats::zip_add_bytes(z, &n, c.into_bytes())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_zip_add_bytes(z: i64, name: i64, b: i64) -> i64 {
    let n = get_str(name).unwrap_or_default();
    let bytes = get_bytes(b).unwrap_or_default();
    crate::media_formats::zip_add_bytes(z, &n, bytes)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_zip_finish(z: i64) -> i64 {
    insert_bytes(crate::media_formats::zip_finish(z))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_zip_list_json(b: i64) -> i64 {
    let bytes = get_bytes(b).unwrap_or_default();
    insert_str(crate::media_formats::zip_list_json(&bytes))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_zip_read_bytes(b: i64, name: i64) -> i64 {
    let bytes = get_bytes(b).unwrap_or_default();
    let n = get_str(name).unwrap_or_default();
    insert_bytes(crate::media_formats::zip_read_bytes(&bytes, &n))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_zip_read_str(b: i64, name: i64) -> i64 {
    let bytes = get_bytes(b).unwrap_or_default();
    let n = get_str(name).unwrap_or_default();
    let raw = crate::media_formats::zip_read_bytes(&bytes, &n);
    insert_str(String::from_utf8_lossy(&raw).into_owned())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_git_is_repo(dir: i64) -> i64 {
    let d = get_str(dir).unwrap_or_default();
    crate::media_formats::git_is_repo(&d)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_git_head_branch(dir: i64) -> i64 {
    let d = get_str(dir).unwrap_or_default();
    insert_str(crate::media_formats::git_head_branch(&d))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_git_head_commit(dir: i64) -> i64 {
    let d = get_str(dir).unwrap_or_default();
    insert_str(crate::media_formats::git_head_commit(&d))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_git_blob_hash(b: i64) -> i64 {
    let bytes = get_bytes(b).unwrap_or_default();
    insert_str(crate::media_formats::git_blob_hash(&bytes))
}
