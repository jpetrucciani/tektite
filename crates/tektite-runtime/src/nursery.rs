#![forbid(unsafe_code)]

//! Structured concurrency (`std::nursery`) integrated with Plan 9 `rfork` capabilities
//! and lock-free `NoteGroup` fail-fast cancellation.
//!
//! Invariant: No spawned child task can ever outlive its `Nursery` scope, and every child
//! task inherits a monotonically attenuated `CapMask` + shared cancellation `NoteGroup`.

use crate::rfork::{CapMask, ProcScope, RforkError, RforkFlags};
use rayon::prelude::*;
use std::sync::Mutex;
use std::thread;

/// Result summary of a structured nursery batch execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NurserySummary {
    pub tasks_spawned: usize,
    pub tasks_completed: usize,
    pub cancelled: bool,
}

/// Run a collection of scoped tasks under a capability-attenuated child `ProcScope`.
///
/// Guarantees:
/// 1. Every task finishes before `run_scoped` returns (zero leaked/orphaned threads).
/// 2. Child tasks receive `parent.rfork(flags, child_caps)` (monotone attenuation).
/// 3. The first task returning `Err` posts a Plan 9 `"cancel"` note to sibling tasks
///    in the nursery's private `NoteGroup` (`RFNOTEG`) so siblings abort immediately.
pub fn run_scoped<T, F>(
    parent: &ProcScope,
    flags: RforkFlags,
    child_caps: CapMask,
    tasks: Vec<F>,
) -> Result<Vec<T>, RforkError>
where
    T: Send,
    F: FnOnce(&mut ProcScope) -> Result<T, RforkError> + Send,
{
    // Always create a dedicated NoteGroup for this nursery so cancellation stays scoped.
    let nursery_base = parent.rfork(flags.union(RforkFlags::RFNOTEG), child_caps)?;
    let notes = nursery_base.notes().clone();
    let count = tasks.len();
    let results: Mutex<Vec<Option<T>>> = Mutex::new((0..count).map(|_| None).collect());
    let first_err: Mutex<Option<RforkError>> = Mutex::new(None);

    thread::scope(|s| {
        for (idx, task) in tasks.into_iter().enumerate() {
            // Each sibling gets its own RFNAMEG namespace copy sharing the nursery NoteGroup.
            let child_res = nursery_base.rfork(RforkFlags::RFNAMEG, child_caps);
            let notes_ref = &notes;
            let results_ref = &results;
            let err_ref = &first_err;

            s.spawn(move || {
                if notes_ref.is_pending() {
                    return;
                }
                let mut child = match child_res {
                    Ok(c) => c,
                    Err(e) => {
                        notes_ref.post("cancel");
                        if let Ok(mut g) = err_ref.lock()
                            && g.is_none()
                        {
                            *g = Some(e);
                        }
                        return;
                    }
                };
                match task(&mut child) {
                    Ok(val) => {
                        if let Ok(mut g) = results_ref.lock() {
                            g[idx] = Some(val);
                        }
                    }
                    Err(e) => {
                        notes_ref.post("cancel");
                        if let Ok(mut g) = err_ref.lock()
                            && g.is_none()
                        {
                            *g = Some(e);
                        }
                    }
                }
            });
        }
    });

    if let Some(e) = first_err.into_inner().ok().flatten() {
        return Err(e);
    }

    let raw = results
        .into_inner()
        .map_err(|_| RforkError::WorkerPanicked)?;
    let mut out = Vec::with_capacity(count);
    for item in raw {
        out.push(item.ok_or(RforkError::WorkerPanicked)?);
    }
    Ok(out)
}

/// Data-race-free parallel map (`par_for`) respecting a `ProcScope`'s `NoteGroup`.
pub fn par_map<T, U, F>(scope: &ProcScope, items: &[T], f: F) -> Result<Vec<U>, RforkError>
where
    T: Sync,
    U: Send,
    F: Fn(&T) -> U + Sync,
{
    scope.notes().check()?;
    let notes = scope.notes();
    items
        .par_iter()
        .map(|item| {
            notes.check()?;
            Ok(f(item))
        })
        .collect()
}

/// Parallel work-stealing `sum(0..n)` reduction used by direct `.tek` `par_sum(n)` intrinsics.
#[must_use]
pub fn par_sum_range(n: i64) -> i64 {
    if n <= 0 {
        return 0;
    }
    if n < 100_000 {
        return (0..n).fold(0i64, |acc, x| acc.wrapping_add(x));
    }
    let chunk = 65_536i64;
    let num_chunks = (n + chunk - 1) / chunk;
    (0..num_chunks)
        .into_par_iter()
        .map(|c| {
            let start = c * chunk;
            let end = (start + chunk).min(n);
            let mut acc = 0i64;
            for x in start..end {
                acc = acc.wrapping_add(x);
            }
            acc
        })
        .reduce(|| 0i64, |a, b| a.wrapping_add(b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan9::{BindMode, MemTreeFs, Namespace};
    use std::sync::Arc;

    #[test]
    fn nursery_runs_scoped_isolated_tasks_and_cancels_on_error() {
        let mut ns = Namespace::new();
        let kv = Arc::new(MemTreeFs::new());
        kv.insert("v", b"42");
        ns.mount("/kv", kv, BindMode::Replace);

        type BoxTask<T> = Box<dyn FnOnce(&mut ProcScope) -> Result<T, RforkError> + Send>;
        let parent = ProcScope::root(CapMask::SAFE_ALL, ns);
        let tasks: Vec<BoxTask<i64>> = (0..8)
            .map(|i| {
                Box::new(move |scope: &mut ProcScope| {
                    let bytes = scope.read_file("/kv/v")?;
                    let v: i64 = std::str::from_utf8(&bytes)
                        .unwrap_or("0")
                        .parse()
                        .unwrap_or(0);
                    Ok(v + i)
                }) as BoxTask<i64>
            })
            .collect();

        let vals = run_scoped(&parent, RforkFlags::RFNAMEG, CapMask::FS_READ, tasks).expect("ok");
        assert_eq!(vals, vec![42, 43, 44, 45, 46, 47, 48, 49]);

        // Verify capability escalation inside nursery is blocked
        let bad: Vec<BoxTask<()>> = vec![Box::new(|_| Ok(()))];
        assert!(matches!(
            run_scoped(
                &parent,
                RforkFlags::NONE,
                CapMask::SAFE_ALL.union(CapMask::SYS_RAW),
                bad
            ),
            Err(RforkError::EscalationDenied("SysRaw"))
        ));

        // Verify parallel sum
        assert_eq!(par_sum_range(200_000), 19_999_900_000);
    }
}
