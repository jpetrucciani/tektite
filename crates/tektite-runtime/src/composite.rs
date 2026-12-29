//! Composite runtime values for pure `.tek` programs:
//! - Tagged `enum` payload values (`enum_make`, `enum_tag`, `enum_field`)
//! - Owned heap `struct` objects (`obj_new`, `obj_get`, `obj_set`)
//! - Mutable owned `Bytes` buffers with LE/BE binary framing & zero-copy slicing
//! - Thread-local `.tek` call-stack frame tracking for readable backtraces

use crate::stdlib_abi::{get_str_cloned, insert_str};
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Mutex, OnceLock};

static NEXT_COMP_ID: AtomicI64 = AtomicI64::new(1);

fn alloc_id() -> i64 {
    tektite_runtime_core::tasks_core::record_heap_alloc();
    NEXT_COMP_ID.fetch_add(1, Ordering::Relaxed)
}

#[derive(Debug, Clone)]
struct EnumVal {
    tag: i64,
    fields: [i64; 4],
}

static ENUM_TABLE: OnceLock<Mutex<HashMap<i64, EnumVal>>> = OnceLock::new();
static OBJ_TABLE: OnceLock<Mutex<HashMap<i64, Vec<i64>>>> = OnceLock::new();
static BYTES_TABLE: OnceLock<Mutex<HashMap<i64, Vec<u8>>>> = OnceLock::new();

fn enum_table() -> &'static Mutex<HashMap<i64, EnumVal>> {
    ENUM_TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn obj_table() -> &'static Mutex<HashMap<i64, Vec<i64>>> {
    OBJ_TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn bytes_table() -> &'static Mutex<HashMap<i64, Vec<u8>>> {
    BYTES_TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn insert_bytes(data: Vec<u8>) -> i64 {
    let id = alloc_id();
    if let Ok(mut t) = bytes_table().lock() {
        t.insert(id, data);
    }
    id
}

pub(crate) fn get_bytes_cloned(id: i64) -> Option<Vec<u8>> {
    bytes_table().lock().ok()?.get(&id).cloned()
}

// ---------- Thread-local `.tek` call stack & lightweight function profiler ----------

use std::sync::atomic::AtomicBool;
use std::time::Instant;

static PROFILER_ENABLED: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, serde::Serialize)]
pub struct ProfileRow {
    pub function: String,
    pub calls: u64,
    pub self_ns: u64,
    pub total_ns: u64,
    pub self_allocs: u64,
    pub total_allocs: u64,
}

struct ProfFrame {
    name: String,
    entered: Instant,
    allocs_at_enter: u64,
    child_ns: u64,
    child_allocs: u64,
}

#[derive(Default)]
struct ProfAccum {
    calls: u64,
    self_ns: u64,
    total_ns: u64,
    self_allocs: u64,
    total_allocs: u64,
}

thread_local! {
    static CALL_STACK: RefCell<Vec<(String, i64)>> = const { RefCell::new(Vec::new()) };
    static PROF_STACK: RefCell<Vec<ProfFrame>> = const { RefCell::new(Vec::new()) };
    static PROF_STATS: RefCell<HashMap<String, ProfAccum>> = RefCell::new(HashMap::new());
}

pub fn begin_profile_session() {
    clear_call_stack();
    tektite_runtime_core::tasks_core::reset_alloc_count();
    PROF_STACK.with(|s| s.borrow_mut().clear());
    PROF_STATS.with(|s| s.borrow_mut().clear());
    PROFILER_ENABLED.store(true, Ordering::Release);
}

#[must_use]
pub fn end_profile_session() -> Vec<ProfileRow> {
    PROFILER_ENABLED.store(false, Ordering::Release);
    // Drain any unpopped frames cleanly
    while PROF_STACK.with(|s| !s.borrow().is_empty()) {
        let _ = tk_rt_frame_pop();
    }
    let mut rows: Vec<ProfileRow> = PROF_STATS.with(|st| {
        st.borrow()
            .iter()
            .map(|(function, acc)| ProfileRow {
                function: function.clone(),
                calls: acc.calls,
                self_ns: acc.self_ns,
                total_ns: acc.total_ns,
                self_allocs: acc.self_allocs,
                total_allocs: acc.total_allocs,
            })
            .collect()
    });
    rows.sort_by(|a, b| {
        b.self_ns
            .cmp(&a.self_ns)
            .then_with(|| b.total_ns.cmp(&a.total_ns))
    });
    rows
}

pub fn clear_call_stack() {
    CALL_STACK.with(|s| s.borrow_mut().clear());
}

#[must_use]
pub fn snapshot_call_stack() -> Vec<String> {
    CALL_STACK.with(|s| {
        s.borrow()
            .iter()
            .rev()
            .map(|(name, line)| {
                if *line > 0 {
                    format!("{name} (line {line})")
                } else {
                    name.clone()
                }
            })
            .collect()
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_frame_push(name_id: i64, line: i64) -> i64 {
    let name = get_str_cloned(name_id).unwrap_or_else(|| "<fn>".to_string());
    if PROFILER_ENABLED.load(Ordering::Relaxed) {
        let allocs_at_enter = tektite_runtime_core::tasks_core::alloc_count();
        let entered = Instant::now();
        PROF_STACK.with(|ps| {
            ps.borrow_mut().push(ProfFrame {
                name: name.clone(),
                entered,
                allocs_at_enter,
                child_ns: 0,
                child_allocs: 0,
            });
        });
    }
    CALL_STACK.with(|s| {
        let mut stack = s.borrow_mut();
        if stack.len() < 256 {
            stack.push((name, line));
        }
    });
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_frame_pop() -> i64 {
    if PROFILER_ENABLED.load(Ordering::Relaxed) {
        let now = Instant::now();
        let allocs_now = tektite_runtime_core::tasks_core::alloc_count();
        PROF_STACK.with(|ps| {
            let mut stack = ps.borrow_mut();
            if let Some(frame) = stack.pop() {
                let total_ns = now.saturating_duration_since(frame.entered).as_nanos() as u64;
                let self_ns = total_ns.saturating_sub(frame.child_ns);
                let total_allocs = allocs_now.saturating_sub(frame.allocs_at_enter);
                let self_allocs = total_allocs.saturating_sub(frame.child_allocs);
                if let Some(parent) = stack.last_mut() {
                    parent.child_ns = parent.child_ns.saturating_add(total_ns);
                    parent.child_allocs = parent.child_allocs.saturating_add(total_allocs);
                }
                PROF_STATS.with(|st| {
                    let mut map = st.borrow_mut();
                    let acc = map.entry(frame.name).or_default();
                    acc.calls += 1;
                    acc.self_ns = acc.self_ns.saturating_add(self_ns);
                    acc.total_ns = acc.total_ns.saturating_add(total_ns);
                    acc.self_allocs = acc.self_allocs.saturating_add(self_allocs);
                    acc.total_allocs = acc.total_allocs.saturating_add(total_allocs);
                });
            }
        });
    }
    CALL_STACK.with(|s| {
        s.borrow_mut().pop();
    });
    0
}

// ---------- Tagged Enum Payloads ----------

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_enum_make(tag: i64, a0: i64, a1: i64, a2: i64) -> i64 {
    let id = alloc_id();
    if let Ok(mut t) = enum_table().lock() {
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
pub extern "C" fn tk_rt_enum_tag(handle: i64) -> i64 {
    enum_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&handle).map(|v| v.tag))
        .unwrap_or(handle)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_enum_field(handle: i64, idx: i64) -> i64 {
    if !(0..4).contains(&idx) {
        return 0;
    }
    enum_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&handle).map(|v| v.fields[idx as usize]))
        .unwrap_or(0)
}

// ---------- Owned Heap Struct Objects ----------

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_obj_new(nfields: i64) -> i64 {
    let n = nfields.clamp(0, 128) as usize;
    let id = alloc_id();
    if let Ok(mut t) = obj_table().lock() {
        t.insert(id, vec![0i64; n]);
    }
    id
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_obj_get(handle: i64, idx: i64) -> i64 {
    if idx < 0 {
        return 0;
    }
    obj_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&handle).and_then(|v| v.get(idx as usize).copied()))
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_obj_set(handle: i64, idx: i64, val: i64) -> i64 {
    if idx < 0 {
        return -1;
    }
    if let Ok(mut t) = obj_table().lock()
        && let Some(v) = t.get_mut(&handle)
    {
        let i = idx as usize;
        if i >= v.len() && i < 128 {
            v.resize(i + 1, 0);
        }
        if let Some(slot) = v.get_mut(i) {
            *slot = val;
            return 0;
        }
    }
    -1
}

// ---------- Mutable Owned `Bytes` Buffers (LE/BE wire framing) ----------

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_new() -> i64 {
    insert_bytes(Vec::new())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_from_str(str_id: i64) -> i64 {
    let s = get_str_cloned(str_id).unwrap_or_default();
    insert_bytes(s.into_bytes())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_to_str(buf_id: i64) -> i64 {
    let bytes = get_bytes_cloned(buf_id).unwrap_or_default();
    insert_str(String::from_utf8_lossy(&bytes).into_owned())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_len(buf_id: i64) -> i64 {
    bytes_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&buf_id).map(|v| v.len() as i64))
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_push_u8(buf_id: i64, val: i64) -> i64 {
    if let Ok(mut t) = bytes_table().lock()
        && let Some(v) = t.get_mut(&buf_id)
    {
        v.push((val & 0xFF) as u8);
        return v.len() as i64;
    }
    -1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_push_u16_le(buf_id: i64, val: i64) -> i64 {
    if let Ok(mut t) = bytes_table().lock()
        && let Some(v) = t.get_mut(&buf_id)
    {
        v.extend_from_slice(&(val as u16).to_le_bytes());
        return v.len() as i64;
    }
    -1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_push_u16_be(buf_id: i64, val: i64) -> i64 {
    if let Ok(mut t) = bytes_table().lock()
        && let Some(v) = t.get_mut(&buf_id)
    {
        v.extend_from_slice(&(val as u16).to_be_bytes());
        return v.len() as i64;
    }
    -1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_push_u32_le(buf_id: i64, val: i64) -> i64 {
    if let Ok(mut t) = bytes_table().lock()
        && let Some(v) = t.get_mut(&buf_id)
    {
        v.extend_from_slice(&(val as u32).to_le_bytes());
        return v.len() as i64;
    }
    -1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_push_u32_be(buf_id: i64, val: i64) -> i64 {
    if let Ok(mut t) = bytes_table().lock()
        && let Some(v) = t.get_mut(&buf_id)
    {
        v.extend_from_slice(&(val as u32).to_be_bytes());
        return v.len() as i64;
    }
    -1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_push_u64_le(buf_id: i64, val: i64) -> i64 {
    if let Ok(mut t) = bytes_table().lock()
        && let Some(v) = t.get_mut(&buf_id)
    {
        v.extend_from_slice(&(val as u64).to_le_bytes());
        return v.len() as i64;
    }
    -1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_push_u64_be(buf_id: i64, val: i64) -> i64 {
    if let Ok(mut t) = bytes_table().lock()
        && let Some(v) = t.get_mut(&buf_id)
    {
        v.extend_from_slice(&(val as u64).to_be_bytes());
        return v.len() as i64;
    }
    -1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_push_bytes(dst_id: i64, src_id: i64) -> i64 {
    let Some(src) = get_bytes_cloned(src_id) else {
        return -1;
    };
    if let Ok(mut t) = bytes_table().lock()
        && let Some(dst) = t.get_mut(&dst_id)
    {
        dst.extend_from_slice(&src);
        return dst.len() as i64;
    }
    -1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_get_u8(buf_id: i64, off: i64) -> i64 {
    if off < 0 {
        return -1;
    }
    bytes_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&buf_id).and_then(|v| v.get(off as usize).copied()))
        .map_or(-1, i64::from)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_set_u8(buf_id: i64, off: i64, val: i64) -> i64 {
    if off < 0 {
        return -1;
    }
    if let Ok(mut t) = bytes_table().lock()
        && let Some(v) = t.get_mut(&buf_id)
        && let Some(slot) = v.get_mut(off as usize)
    {
        *slot = (val & 0xFF) as u8;
        return 0;
    }
    -1
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_read_u16_le(buf_id: i64, off: i64) -> i64 {
    if off < 0 {
        return -1;
    }
    let i = off as usize;
    bytes_table()
        .lock()
        .ok()
        .and_then(|t| {
            let v = t.get(&buf_id)?;
            let slice: [u8; 2] = v.get(i..i + 2)?.try_into().ok()?;
            Some(i64::from(u16::from_le_bytes(slice)))
        })
        .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_read_u16_be(buf_id: i64, off: i64) -> i64 {
    if off < 0 {
        return -1;
    }
    let i = off as usize;
    bytes_table()
        .lock()
        .ok()
        .and_then(|t| {
            let v = t.get(&buf_id)?;
            let slice: [u8; 2] = v.get(i..i + 2)?.try_into().ok()?;
            Some(i64::from(u16::from_be_bytes(slice)))
        })
        .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_read_u32_le(buf_id: i64, off: i64) -> i64 {
    if off < 0 {
        return -1;
    }
    let i = off as usize;
    bytes_table()
        .lock()
        .ok()
        .and_then(|t| {
            let v = t.get(&buf_id)?;
            let slice: [u8; 4] = v.get(i..i + 4)?.try_into().ok()?;
            Some(i64::from(u32::from_le_bytes(slice)))
        })
        .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_read_u32_be(buf_id: i64, off: i64) -> i64 {
    if off < 0 {
        return -1;
    }
    let i = off as usize;
    bytes_table()
        .lock()
        .ok()
        .and_then(|t| {
            let v = t.get(&buf_id)?;
            let slice: [u8; 4] = v.get(i..i + 4)?.try_into().ok()?;
            Some(i64::from(u32::from_be_bytes(slice)))
        })
        .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_read_u64_le(buf_id: i64, off: i64) -> i64 {
    if off < 0 {
        return -1;
    }
    let i = off as usize;
    bytes_table()
        .lock()
        .ok()
        .and_then(|t| {
            let v = t.get(&buf_id)?;
            let slice: [u8; 8] = v.get(i..i + 8)?.try_into().ok()?;
            Some(u64::from_le_bytes(slice) as i64)
        })
        .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_read_u64_be(buf_id: i64, off: i64) -> i64 {
    if off < 0 {
        return -1;
    }
    let i = off as usize;
    bytes_table()
        .lock()
        .ok()
        .and_then(|t| {
            let v = t.get(&buf_id)?;
            let slice: [u8; 8] = v.get(i..i + 8)?.try_into().ok()?;
            Some(u64::from_be_bytes(slice) as i64)
        })
        .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_slice(buf_id: i64, start: i64, end: i64) -> i64 {
    let bytes = get_bytes_cloned(buf_id).unwrap_or_default();
    let a = (start.max(0) as usize).min(bytes.len());
    let b = (end.max(0) as usize).min(bytes.len()).max(a);
    insert_bytes(bytes[a..b].to_vec())
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_eq(a_id: i64, b_id: i64) -> i64 {
    let (Some(a), Some(b)) = (get_bytes_cloned(a_id), get_bytes_cloned(b_id)) else {
        return 0;
    };
    i64::from(a == b)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_bytes_free(buf_id: i64) -> i64 {
    i64::from(
        bytes_table()
            .lock()
            .ok()
            .is_some_and(|mut t| t.remove(&buf_id).is_some()),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_obj_free(obj_id: i64) -> i64 {
    i64::from(
        obj_table()
            .lock()
            .ok()
            .is_some_and(|mut t| t.remove(&obj_id).is_some()),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_enum_free(enum_id: i64) -> i64 {
    i64::from(
        enum_table()
            .lock()
            .ok()
            .is_some_and(|mut t| t.remove(&enum_id).is_some()),
    )
}

struct SoaStore {
    cols: Vec<Vec<i64>>,
}

static SOA_TABLE: OnceLock<Mutex<HashMap<i64, SoaStore>>> = OnceLock::new();
static NEXT_SOA_ID: AtomicI64 = AtomicI64::new(1);

fn soa_table() -> &'static Mutex<HashMap<i64, SoaStore>> {
    SOA_TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_soa_new(nfields: i64, cap: i64) -> i64 {
    let nf = nfields.clamp(1, 4) as usize;
    let c = cap.clamp(0, 1 << 28) as usize;
    let id = NEXT_SOA_ID.fetch_add(1, Ordering::Relaxed);
    let cols = (0..nf).map(|_| Vec::with_capacity(c)).collect();
    if let Ok(mut t) = soa_table().lock() {
        t.insert(id, SoaStore { cols });
    }
    id
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_soa_push1(id: i64, f0: i64) -> i64 {
    if let Ok(mut t) = soa_table().lock()
        && let Some(s) = t.get_mut(&id)
        && !s.cols.is_empty()
    {
        s.cols[0].push(f0);
        return s.cols[0].len() as i64;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_soa_push2(id: i64, f0: i64, f1: i64) -> i64 {
    if let Ok(mut t) = soa_table().lock()
        && let Some(s) = t.get_mut(&id)
        && s.cols.len() >= 2
    {
        s.cols[0].push(f0);
        s.cols[1].push(f1);
        return s.cols[0].len() as i64;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_soa_push3(id: i64, f0: i64, f1: i64, f2: i64) -> i64 {
    if let Ok(mut t) = soa_table().lock()
        && let Some(s) = t.get_mut(&id)
        && s.cols.len() >= 3
    {
        s.cols[0].push(f0);
        s.cols[1].push(f1);
        s.cols[2].push(f2);
        return s.cols[0].len() as i64;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_soa_push4(id: i64, f0: i64, f1: i64, f2: i64, f3: i64) -> i64 {
    if let Ok(mut t) = soa_table().lock()
        && let Some(s) = t.get_mut(&id)
        && s.cols.len() >= 4
    {
        s.cols[0].push(f0);
        s.cols[1].push(f1);
        s.cols[2].push(f2);
        s.cols[3].push(f3);
        return s.cols[0].len() as i64;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_soa_get(id: i64, col: i64, idx: i64) -> i64 {
    if col < 0 || idx < 0 {
        return 0;
    }
    if let Ok(t) = soa_table().lock()
        && let Some(s) = t.get(&id)
        && let Some(c) = s.cols.get(col as usize)
        && let Some(&v) = c.get(idx as usize)
    {
        return v;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_soa_len(id: i64) -> i64 {
    if let Ok(t) = soa_table().lock()
        && let Some(s) = t.get(&id)
        && let Some(c) = s.cols.first()
    {
        return c.len() as i64;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_soa_free(id: i64) -> i64 {
    i64::from(
        soa_table()
            .lock()
            .ok()
            .is_some_and(|mut t| t.remove(&id).is_some()),
    )
}

// ---------- Content-Hashed `Map<Str, V>` (`skeymap`) ----------

static SKEYMAP_TABLE: OnceLock<Mutex<HashMap<i64, HashMap<String, i64>>>> = OnceLock::new();

fn skeymap_table() -> &'static Mutex<HashMap<i64, HashMap<String, i64>>> {
    SKEYMAP_TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_skeymap_new() -> i64 {
    tk_rt_skeymap_with_capacity(16)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_skeymap_with_capacity(cap: i64) -> i64 {
    let id = alloc_id();
    let c = cap.clamp(0, 1 << 24) as usize;
    if let Ok(mut t) = skeymap_table().lock() {
        t.insert(id, HashMap::with_capacity(c));
    }
    id
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_skeymap_set(id: i64, key_str: i64, val: i64) -> i64 {
    let k = get_str_cloned(key_str).unwrap_or_default();
    if let Ok(mut t) = skeymap_table().lock()
        && let Some(m) = t.get_mut(&id)
    {
        m.insert(k, val);
        return m.len() as i64;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_skeymap_get(id: i64, key_str: i64) -> i64 {
    let k = get_str_cloned(key_str).unwrap_or_default();
    skeymap_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&id).and_then(|m| m.get(&k).copied()))
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_skeymap_has(id: i64, key_str: i64) -> i64 {
    let k = get_str_cloned(key_str).unwrap_or_default();
    i64::from(
        skeymap_table()
            .lock()
            .ok()
            .is_some_and(|t| t.get(&id).is_some_and(|m| m.contains_key(&k))),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_skeymap_del(id: i64, key_str: i64) -> i64 {
    let k = get_str_cloned(key_str).unwrap_or_default();
    i64::from(
        skeymap_table()
            .lock()
            .ok()
            .is_some_and(|mut t| t.get_mut(&id).is_some_and(|m| m.remove(&k).is_some())),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_skeymap_len(id: i64) -> i64 {
    skeymap_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&id).map(|m| m.len() as i64))
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_skeymap_free(id: i64) -> i64 {
    i64::from(
        skeymap_table()
            .lock()
            .ok()
            .is_some_and(|mut t| t.remove(&id).is_some()),
    )
}

/// Deterministic RAII scope-exit handle dropper emitted automatically by MIR lowering.
/// `kind`: 1 = Vec, 2 = Map, 3 = Bytes, 4 = Struct Obj, 5 = Tagged Enum, 10 = StrKeyMap, 11 = SoA.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_drop_handle(kind: i64, id: i64) -> i64 {
    if id <= 0 {
        return 0;
    }
    match kind {
        1 => crate::stdlib_abi::tk_rt_vec_free(id),
        2 => crate::stdlib_abi::tk_rt_map_free(id),
        3 => tk_rt_bytes_free(id),
        4 => tk_rt_obj_free(id),
        5 => tk_rt_enum_free(id),
        6 => crate::stdlib_abi::tk_rt_smap_free(id),
        7 => crate::stdlib_abi::tk_rt_svec_free(id),
        8 => crate::stdlib_abi::tk_rt_buf_free(id),
        9 => crate::stdlib_abi::tk_rt_arr_free(id),
        10 => tk_rt_skeymap_free(id),
        11 => tk_rt_soa_free(id),
        _ => 0,
    }
}

/// Return total currently live owned composite/collection handles (`Vec + Map + Bytes + Obj + Enum`).
/// Used by deterministic zero-leak RAII audits in `.tek` tests.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_live_handles() -> i64 {
    let vecs = crate::stdlib_abi::vec_live_count();
    let maps = crate::stdlib_abi::map_live_count();
    let bytes = bytes_table().lock().map_or(0, |t| t.len());
    let objs = obj_table().lock().map_or(0, |t| t.len());
    let enums = enum_table().lock().map_or(0, |t| t.len());
    let bufs = crate::stdlib_abi::buf_live_count();
    let arrs = crate::stdlib_abi::arr_live_count();
    let skeys = skeymap_table().lock().map_or(0, |t| t.len());
    let soas = soa_table().lock().map_or(0, |t| t.len());
    (vecs + maps + bytes + objs + enums + bufs + arrs + skeys + soas) as i64
}

/// Runtime high-water-mark introspection fallback for JIT/Rust runtime.
#[unsafe(no_mangle)]
pub extern "C" fn tk_rt_mem_stats(which: i64) -> i64 {
    if which == 0 { tk_rt_live_handles() } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enum_obj_and_bytes_roundtrip() {
        let e = tk_rt_enum_make(2, 10, 20, 30);
        assert_eq!(tk_rt_enum_tag(e), 2);
        assert_eq!(tk_rt_enum_field(e, 0), 10);
        assert_eq!(tk_rt_enum_field(e, 1), 20);

        let o = tk_rt_obj_new(3);
        assert_eq!(tk_rt_obj_set(o, 1, 777), 0);
        assert_eq!(tk_rt_obj_get(o, 1), 777);

        let b = tk_rt_bytes_new();
        tk_rt_bytes_push_u16_be(b, 0x1234);
        tk_rt_bytes_push_u32_le(b, 0xDEAD_BEEF_u32 as i64);
        assert_eq!(tk_rt_bytes_len(b), 6);
        assert_eq!(tk_rt_bytes_read_u16_be(b, 0), 0x1234);
        assert_eq!(tk_rt_bytes_read_u32_le(b, 2), 0xDEAD_BEEF_u32 as i64);
        let sl = tk_rt_bytes_slice(b, 0, 2);
        assert_eq!(tk_rt_bytes_len(sl), 2);
        assert_eq!(tk_rt_bytes_free(b), 1);
    }
}
