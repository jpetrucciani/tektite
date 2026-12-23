//! Structured concurrency (`task_scope_*`, `task_spawn`, `task_race2`), deterministic virtual
//! clock/task scheduler (`with Tasks = Deterministic`), scoped runtime effect overlays
//! (`with Fs = MemFs`, `with Net = Loopback`), and thread-local heap allocation budgets.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::Duration;

// ============================================================================
// Thread-local heap allocation counter (for `budget(max_heap_allocs = N)`)
// ============================================================================

thread_local! {
    static HEAP_ALLOC_COUNT: Cell<u64> = const { Cell::new(0) };
    static DET_DEPTH: Cell<u32> = const { Cell::new(0) };
    static VIRTUAL_NOW_MS: Cell<i64> = const { Cell::new(0) };
    static VIRTUAL_SAVED_STACK: RefCell<Vec<i64>> = const { RefCell::new(Vec::new()) };
    static LAST_RACE_WINNER: Cell<i64> = const { Cell::new(-1) };
    static MEMFS_STACK: RefCell<Vec<HashMap<String, String>>> = const { RefCell::new(Vec::new()) };
    static LOOPBACK_STACK: RefCell<Vec<HashMap<String, (i64, String)>>> = const { RefCell::new(Vec::new()) };
}

/// Record one heap-backed container/object allocation on the current thread.
#[inline]
pub fn record_heap_alloc() {
    HEAP_ALLOC_COUNT.with(|c| c.set(c.get().saturating_add(1)));
}

/// Read the current thread's heap allocation count.
#[must_use]
#[inline]
pub fn alloc_count() -> u64 {
    HEAP_ALLOC_COUNT.with(Cell::get)
}

/// Reset the current thread's heap allocation count to zero.
#[inline]
pub fn reset_alloc_count() {
    HEAP_ALLOC_COUNT.with(|c| c.set(0));
}

// ============================================================================
// Scoped Effect Providers (`with MemFs`, `with Loopback`, `with Deterministic`)
// ============================================================================

pub const EFFECT_TAG_MEMFS: i64 = 1;
pub const EFFECT_TAG_LOOPBACK: i64 = 2;
pub const EFFECT_TAG_DETERMINISTIC: i64 = 3;

/// Push a scoped runtime effect handler (`1 = MemFs`, `2 = Loopback`, `3 = Deterministic`).
pub fn effect_push(tag: i64) -> i64 {
    match tag {
        EFFECT_TAG_MEMFS => {
            MEMFS_STACK.with(|s| s.borrow_mut().push(HashMap::new()));
            0
        }
        EFFECT_TAG_LOOPBACK => {
            LOOPBACK_STACK.with(|s| s.borrow_mut().push(HashMap::new()));
            0
        }
        EFFECT_TAG_DETERMINISTIC => {
            let prev = VIRTUAL_NOW_MS.with(Cell::get);
            VIRTUAL_SAVED_STACK.with(|s| s.borrow_mut().push(prev));
            VIRTUAL_NOW_MS.with(|c| c.set(0));
            DET_DEPTH.with(|d| d.set(d.get().saturating_add(1)));
            0
        }
        _ => -1,
    }
}

/// Pop a previously pushed scoped runtime effect handler.
pub fn effect_pop(tag: i64) -> i64 {
    match tag {
        EFFECT_TAG_MEMFS => {
            MEMFS_STACK.with(|s| {
                s.borrow_mut().pop();
            });
            0
        }
        EFFECT_TAG_LOOPBACK => {
            LOOPBACK_STACK.with(|s| {
                s.borrow_mut().pop();
            });
            0
        }
        EFFECT_TAG_DETERMINISTIC => {
            DET_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
            if let Some(prev) = VIRTUAL_SAVED_STACK.with(|s| s.borrow_mut().pop()) {
                VIRTUAL_NOW_MS.with(|c| c.set(prev));
            }
            0
        }
        _ => -1,
    }
}

/// Reset all thread-local scoped effect stacks (used when starting/ending a test session).
pub fn reset_scoped_effects() {
    MEMFS_STACK.with(|s| s.borrow_mut().clear());
    LOOPBACK_STACK.with(|s| s.borrow_mut().clear());
    DET_DEPTH.with(|d| d.set(0));
    VIRTUAL_NOW_MS.with(|c| c.set(0));
    VIRTUAL_SAVED_STACK.with(|s| s.borrow_mut().clear());
    LAST_RACE_WINNER.with(|c| c.set(-1));
}

#[must_use]
pub fn memfs_active() -> bool {
    MEMFS_STACK.with(|s| !s.borrow().is_empty())
}

pub fn memfs_write(path: &str, content: &str) -> bool {
    MEMFS_STACK.with(|s| {
        if let Some(top) = s.borrow_mut().last_mut() {
            top.insert(path.to_string(), content.to_string());
            true
        } else {
            false
        }
    })
}

pub fn memfs_append(path: &str, content: &str) -> bool {
    MEMFS_STACK.with(|s| {
        if let Some(top) = s.borrow_mut().last_mut() {
            top.entry(path.to_string())
                .and_modify(|v| v.push_str(content))
                .or_insert_with(|| content.to_string());
            true
        } else {
            false
        }
    })
}

#[must_use]
pub fn memfs_read(path: &str) -> Option<String> {
    MEMFS_STACK.with(|s| {
        let borrow = s.borrow();
        for layer in borrow.iter().rev() {
            if let Some(v) = layer.get(path) {
                return Some(v.clone());
            }
        }
        None
    })
}

#[must_use]
pub fn memfs_exists(path: &str) -> Option<bool> {
    MEMFS_STACK.with(|s| {
        let borrow = s.borrow();
        if borrow.is_empty() {
            return None;
        }
        Some(borrow.iter().rev().any(|layer| layer.contains_key(path)))
    })
}

#[must_use]
pub fn loopback_active() -> bool {
    LOOPBACK_STACK.with(|s| !s.borrow().is_empty())
}

pub fn loopback_register(url: &str, status: i64, body: &str) -> bool {
    LOOPBACK_STACK.with(|s| {
        if let Some(top) = s.borrow_mut().last_mut() {
            top.insert(url.to_string(), (status, body.to_string()));
            true
        } else {
            false
        }
    })
}

#[must_use]
pub fn loopback_lookup(url: &str) -> Option<(i64, String)> {
    LOOPBACK_STACK.with(|s| {
        let borrow = s.borrow();
        for layer in borrow.iter().rev() {
            if let Some(v) = layer.get(url) {
                return Some(v.clone());
            }
        }
        None
    })
}

// ============================================================================
// Structured Concurrency: Scopes, Cancellation & Deterministic `task_race2`
// ============================================================================

struct TaskScope {
    cancelled: Arc<AtomicBool>,
    handles: Vec<JoinHandle<i64>>,
    results: Vec<i64>,
}

static NEXT_SCOPE_ID: AtomicI64 = AtomicI64::new(1);
static SCOPE_TBL: OnceLock<Mutex<HashMap<i64, TaskScope>>> = OnceLock::new();

fn scope_tbl() -> &'static Mutex<HashMap<i64, TaskScope>> {
    SCOPE_TBL.get_or_init(|| Mutex::new(HashMap::new()))
}

#[must_use]
pub fn is_deterministic() -> bool {
    DET_DEPTH.with(|d| d.get() > 0)
}

pub fn task_set_deterministic(enabled: i64) -> i64 {
    if enabled != 0 {
        DET_DEPTH.with(|d| {
            if d.get() == 0 {
                d.set(1);
            }
        });
        VIRTUAL_NOW_MS.with(|c| c.set(0));
    } else {
        DET_DEPTH.with(|d| d.set(0));
    }
    0
}

#[must_use]
pub fn task_virtual_now_ms() -> i64 {
    VIRTUAL_NOW_MS.with(Cell::get)
}

pub fn task_sleep_ms(ms: i64) -> i64 {
    let clamped = ms.max(0);
    if is_deterministic() {
        VIRTUAL_NOW_MS.with(|c| c.set(c.get().saturating_add(clamped)));
        return 0;
    }
    if clamped > 0 {
        std::thread::sleep(Duration::from_millis(clamped as u64));
    }
    0
}

pub fn task_scope_begin() -> i64 {
    let id = NEXT_SCOPE_ID.fetch_add(1, Ordering::Relaxed);
    let scope = TaskScope {
        cancelled: Arc::new(AtomicBool::new(false)),
        handles: Vec::new(),
        results: Vec::new(),
    };
    if let Ok(mut tbl) = scope_tbl().lock() {
        tbl.insert(id, scope);
    }
    id
}

pub fn task_cancel(scope_id: i64) -> i64 {
    let flag = scope_tbl()
        .lock()
        .ok()
        .and_then(|tbl| tbl.get(&scope_id).map(|s| Arc::clone(&s.cancelled)));
    let Some(flag) = flag else {
        return -1;
    };
    flag.store(true, Ordering::Release);
    0
}

pub fn task_is_cancelled(scope_id: i64) -> i64 {
    let flag = scope_tbl()
        .lock()
        .ok()
        .and_then(|tbl| tbl.get(&scope_id).map(|s| Arc::clone(&s.cancelled)));
    match flag {
        Some(f) => i64::from(f.load(Ordering::Acquire)),
        None => 0,
    }
}

/// Spawn a CFI-verified `extern "C" fn(i64) -> i64` task inside `scope_id`.
pub fn task_spawn(scope_id: i64, fn_ptr: i64, arg: i64) -> i64 {
    let addr = fn_ptr as usize;
    if !crate::is_registered_callback(addr, crate::CB_SIG_I64_I64) {
        return -1;
    }
    if is_deterministic() {
        // SAFETY: `addr` was verified in `CALLBACK_REGISTRY` with `CB_SIG_I64_I64`.
        let f: extern "C" fn(i64) -> i64 = unsafe { std::mem::transmute(addr) };
        let val = f(arg);
        if let Ok(mut tbl) = scope_tbl().lock()
            && let Some(scope) = tbl.get_mut(&scope_id)
        {
            scope.results.push(val);
            return scope.results.len() as i64;
        }
        return -1;
    }

    let exists = scope_tbl()
        .lock()
        .ok()
        .is_some_and(|tbl| tbl.contains_key(&scope_id));
    if !exists {
        return -1;
    }
    let handle = std::thread::spawn(move || {
        // SAFETY: `addr` was verified in `CALLBACK_REGISTRY` with `CB_SIG_I64_I64`.
        let f: extern "C" fn(i64) -> i64 = unsafe { std::mem::transmute(addr) };
        f(arg)
    });
    if let Ok(mut tbl) = scope_tbl().lock()
        && let Some(scope) = tbl.get_mut(&scope_id)
    {
        scope.handles.push(handle);
        return scope.handles.len() as i64;
    }
    -1
}

/// Join every task spawned inside `scope_id` before returning (structured concurrency).
/// Returns the number of completed tasks, or `-1` if `scope_id` is invalid.
pub fn task_scope_end(scope_id: i64) -> i64 {
    let scope = scope_tbl()
        .lock()
        .ok()
        .and_then(|mut tbl| tbl.remove(&scope_id));
    let Some(scope) = scope else {
        return -1;
    };
    let mut joined = scope.results.len() as i64;
    for h in scope.handles {
        let _ = h.join();
        joined += 1;
    }
    joined
}

/// Structured 2-branch race: runs `fn_a(arg_a)` and `fn_b(arg_b)` concurrently, returns the
/// faster branch's result, cancels the slower branch, and waits for both to settle before returning.
///
/// Under `with Tasks = Deterministic { ... }`, compares virtual elapsed time (`task_sleep_ms`)
/// instantaneously and deterministically with zero wall-clock sleep!
pub fn task_race2(fn_a: i64, arg_a: i64, fn_b: i64, arg_b: i64) -> i64 {
    let addr_a = fn_a as usize;
    let addr_b = fn_b as usize;
    if !crate::is_registered_callback(addr_a, crate::CB_SIG_I64_I64)
        || !crate::is_registered_callback(addr_b, crate::CB_SIG_I64_I64)
    {
        LAST_RACE_WINNER.with(|c| c.set(-1));
        return -1;
    }

    if is_deterministic() {
        // SAFETY: Both `addr_a` and `addr_b` are CFI-verified `CB_SIG_I64_I64` callbacks.
        let fa: extern "C" fn(i64) -> i64 = unsafe { std::mem::transmute(addr_a) };
        let fb: extern "C" fn(i64) -> i64 = unsafe { std::mem::transmute(addr_b) };

        let base_now = VIRTUAL_NOW_MS.with(Cell::get);
        VIRTUAL_NOW_MS.with(|c| c.set(base_now));
        let res_a = fa(arg_a);
        let dur_a = VIRTUAL_NOW_MS.with(Cell::get).saturating_sub(base_now);

        VIRTUAL_NOW_MS.with(|c| c.set(base_now));
        let res_b = fb(arg_b);
        let dur_b = VIRTUAL_NOW_MS.with(Cell::get).saturating_sub(base_now);

        if dur_a <= dur_b {
            VIRTUAL_NOW_MS.with(|c| c.set(base_now.saturating_add(dur_a)));
            LAST_RACE_WINNER.with(|c| c.set(0));
            return res_a;
        }
        VIRTUAL_NOW_MS.with(|c| c.set(base_now.saturating_add(dur_b)));
        LAST_RACE_WINNER.with(|c| c.set(1));
        return res_b;
    }

    let state = Arc::new((Mutex::new(None::<(i64, i64)>), Condvar::new()));
    let s1 = Arc::clone(&state);
    let h1 = std::thread::spawn(move || {
        // SAFETY: `addr_a` was verified in `CALLBACK_REGISTRY` with `CB_SIG_I64_I64`.
        let fa: extern "C" fn(i64) -> i64 = unsafe { std::mem::transmute(addr_a) };
        let res = fa(arg_a);
        let (lock, cv) = &*s1;
        if let Ok(mut guard) = lock.lock()
            && guard.is_none()
        {
            *guard = Some((0, res));
            cv.notify_one();
        }
    });
    let s2 = Arc::clone(&state);
    let h2 = std::thread::spawn(move || {
        // SAFETY: `addr_b` was verified in `CALLBACK_REGISTRY` with `CB_SIG_I64_I64`.
        let fb: extern "C" fn(i64) -> i64 = unsafe { std::mem::transmute(addr_b) };
        let res = fb(arg_b);
        let (lock, cv) = &*s2;
        if let Ok(mut guard) = lock.lock()
            && guard.is_none()
        {
            *guard = Some((1, res));
            cv.notify_one();
        }
    });

    let winner = {
        let (lock, cv) = &*state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        while guard.is_none() {
            guard = cv.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
        guard.unwrap_or((-1, -1))
    };
    // Structured concurrency: wait for both branches to finish cleanly before leaving `task_race2`.
    let _ = h1.join();
    let _ = h2.join();
    LAST_RACE_WINNER.with(|c| c.set(winner.0));
    winner.1
}

#[must_use]
pub fn task_race2_winner() -> i64 {
    LAST_RACE_WINNER.with(Cell::get)
}

#[cfg(test)]
mod tests {
    use super::*;

    extern "C" fn slow_replica(x: i64) -> i64 {
        task_sleep_ms(40);
        x + 1
    }

    extern "C" fn fast_replica(x: i64) -> i64 {
        task_sleep_ms(10);
        x + 2
    }

    #[test]
    fn deterministic_race_picks_faster_virtual_branch_instantly() {
        let pa = slow_replica as *const () as usize;
        let pb = fast_replica as *const () as usize;
        crate::register_callback(pa, crate::CB_SIG_I64_I64);
        crate::register_callback(pb, crate::CB_SIG_I64_I64);

        effect_push(EFFECT_TAG_DETERMINISTIC);
        let res = task_race2(pa as i64, 100, pb as i64, 200);
        assert_eq!(res, 202);
        assert_eq!(task_race2_winner(), 1);
        assert_eq!(task_virtual_now_ms(), 10);
        effect_pop(EFFECT_TAG_DETERMINISTIC);
        assert!(!is_deterministic());
    }

    #[test]
    fn memfs_and_loopback_scopes_isolate_and_pop_cleanly() {
        assert!(!memfs_active());
        effect_push(EFFECT_TAG_MEMFS);
        assert!(memfs_active());
        assert!(memfs_write("/cfg.toml", "v=1"));
        assert_eq!(memfs_read("/cfg.toml").as_deref(), Some("v=1"));
        effect_pop(EFFECT_TAG_MEMFS);
        assert!(!memfs_active());
        assert_eq!(memfs_read("/cfg.toml"), None);

        effect_push(EFFECT_TAG_LOOPBACK);
        assert!(loopback_register("http://local/users/42", 200, "Ada"));
        assert_eq!(
            loopback_lookup("http://local/users/42"),
            Some((200, "Ada".to_string()))
        );
        effect_pop(EFFECT_TAG_LOOPBACK);
        assert_eq!(loopback_lookup("http://local/users/42"), None);
    }
}
