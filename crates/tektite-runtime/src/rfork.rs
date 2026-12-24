#![forbid(unsafe_code)]

//! Plan 9 `rfork`-style scoped capability, namespace, env, and note-group isolation (`std::rfork`).
//!
//! - **Monotone capability attenuation (`CapMask`)**: A forked scope can ONLY drop or keep
//!   capabilities held by its parent—never escalate—checked in a single CPU bitmask instruction.
//! - **Zero-root private namespaces (`RFNAMEG` / `RFCNAMEG`)**: Clone the parent's `Namespace`
//!   in O(mounts) (via `Arc`) or start from a completely clean empty `Namespace`.
//! - **Private env & note groups (`RFENVG` / `RFCENVG` / `RFNOTEG`)**: Isolate environment
//!   variables and asynchronous Plan 9 cancellation notes (`post_note` / `check_note`).

use crate::plan9::{BindMode, Namespace, Plan9Error, SyntheticFs};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RforkError {
    #[error("capability denied: missing `{0}`")]
    CapabilityDenied(&'static str),
    #[error("capability escalation rejected: child requested `{0}` not held by parent")]
    EscalationDenied(&'static str),
    #[error("interrupted by Plan 9 note: {0}")]
    InterruptedByNote(String),
    #[error("namespace error: {0}")]
    Namespace(#[from] Plan9Error),
    #[error("worker thread panicked")]
    WorkerPanicked,
}

// ---------- Monotone Capability Bitmask (1-instruction runtime check) ----------

/// Bitmask of Tektite effect capabilities granted to a `ProcScope`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CapMask(u32);

impl CapMask {
    pub const NONE: Self = Self(0);
    pub const FS_READ: Self = Self(1 << 0);
    pub const FS_WRITE: Self = Self(1 << 1);
    pub const NET: Self = Self(1 << 2);
    pub const ENV: Self = Self(1 << 3);
    pub const TRACE: Self = Self(1 << 4);
    pub const CLOCK: Self = Self(1 << 5);
    pub const RAND: Self = Self(1 << 6);
    pub const MOUNT: Self = Self(1 << 7);
    pub const SYS_RAW: Self = Self(1 << 8);

    /// Standard safe application capabilities (everything except `SYS_RAW`).
    pub const SAFE_ALL: Self = Self(
        Self::FS_READ.0
            | Self::FS_WRITE.0
            | Self::NET.0
            | Self::ENV.0
            | Self::TRACE.0
            | Self::CLOCK.0
            | Self::RAND.0
            | Self::MOUNT.0,
    );

    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub const fn intersect(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    #[must_use]
    pub const fn without(self, drop_caps: Self) -> Self {
        Self(self.0 & !drop_caps.0)
    }

    #[inline]
    #[must_use]
    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }

    /// Monotone attenuation: fails if `requested` includes any bit not present in `self`.
    pub fn attenuate(self, requested: Self) -> Result<Self, RforkError> {
        let extra = requested.0 & !self.0;
        if extra != 0 {
            return Err(RforkError::EscalationDenied(Self::first_name(extra)));
        }
        Ok(requested)
    }

    #[must_use]
    pub const fn first_name(bits: u32) -> &'static str {
        if bits & Self::SYS_RAW.0 != 0 {
            "SysRaw"
        } else if bits & Self::FS_WRITE.0 != 0 {
            "FsWrite"
        } else if bits & Self::FS_READ.0 != 0 {
            "FsRead"
        } else if bits & Self::NET.0 != 0 {
            "Net"
        } else if bits & Self::MOUNT.0 != 0 {
            "Mount"
        } else if bits & Self::ENV.0 != 0 {
            "Env"
        } else if bits & Self::TRACE.0 != 0 {
            "Trace"
        } else if bits & Self::CLOCK.0 != 0 {
            "Clock"
        } else if bits & Self::RAND.0 != 0 {
            "Rand"
        } else {
            "Unknown"
        }
    }
}

// ---------- Plan 9 `rfork(2)` Resource Isolation Flags ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RforkFlags(u32);

impl RforkFlags {
    pub const NONE: Self = Self(0);
    /// Copy parent's `Namespace` into a private child copy (`RFNAMEG`).
    pub const RFNAMEG: Self = Self(1 << 0);
    /// Start child with a completely clean empty `Namespace` (`RFCNAMEG`).
    pub const RFCNAMEG: Self = Self(1 << 1);
    /// Copy parent's environment map into a private child copy (`RFENVG`).
    pub const RFENVG: Self = Self(1 << 2);
    /// Start child with a completely empty environment (`RFCENVG`).
    pub const RFCENVG: Self = Self(1 << 3);
    /// Place child in a fresh isolated note/cancellation group (`RFNOTEG`).
    pub const RFNOTEG: Self = Self(1 << 4);

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline]
    #[must_use]
    pub const fn has(self, flag: Self) -> bool {
        (self.0 & flag.0) != 0
    }
}

// ---------- Plan 9 Note Group (Lock-Free Fast-Path Cancellation) ----------

#[derive(Clone, Default)]
pub struct NoteGroup {
    pending: Arc<AtomicBool>,
    last_note: Arc<Mutex<Option<String>>>,
}

impl NoteGroup {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Post a plain-text Plan 9 note (e.g. `"interrupt"`, `"alarm"`, `"shutdown"`).
    pub fn post(&self, note: impl Into<String>) {
        if let Ok(mut guard) = self.last_note.lock() {
            *guard = Some(note.into());
        }
        self.pending.store(true, Ordering::Release);
    }

    /// Single atomic load fast-path check; zero lock overhead in the common non-cancelled case.
    #[inline]
    #[must_use]
    pub fn is_pending(&self) -> bool {
        self.pending.load(Ordering::Acquire)
    }

    /// Consume the pending note, returning `Err(InterruptedByNote)` if one was posted.
    pub fn check(&self) -> Result<(), RforkError> {
        if !self.is_pending() {
            return Ok(());
        }
        let msg = self
            .last_note
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_else(|| "note".to_string());
        Err(RforkError::InterruptedByNote(msg))
    }

    pub fn clear(&self) {
        self.pending.store(false, Ordering::Release);
        if let Ok(mut guard) = self.last_note.lock() {
            *guard = None;
        }
    }
}

// ---------- Capability-Scoped Process Environment (`ProcScope`) ----------

/// A Plan 9 `rfork`-capable execution scope carrying attenuated capabilities,
/// a private `Namespace`, private `Env`, and a `NoteGroup`.
#[derive(Clone)]
pub struct ProcScope {
    caps: CapMask,
    ns: Namespace,
    env: BTreeMap<String, String>,
    notes: NoteGroup,
}

impl ProcScope {
    #[must_use]
    pub fn root(caps: CapMask, ns: Namespace) -> Self {
        Self {
            caps,
            ns,
            env: BTreeMap::new(),
            notes: NoteGroup::new(),
        }
    }

    #[must_use]
    pub fn caps(&self) -> CapMask {
        self.caps
    }

    #[must_use]
    pub fn notes(&self) -> &NoteGroup {
        &self.notes
    }

    /// Fork a child `ProcScope` with Plan 9 `rfork` isolation and monotone capability attenuation.
    pub fn rfork(&self, flags: RforkFlags, child_caps: CapMask) -> Result<Self, RforkError> {
        let caps = self.caps.attenuate(child_caps)?;
        let ns = if flags.has(RforkFlags::RFCNAMEG) {
            Namespace::new()
        } else {
            // Both shared-snapshot and RFNAMEG clone the lightweight mount table (`Arc` mounts).
            self.ns.clone()
        };
        let env = if flags.has(RforkFlags::RFCENVG) {
            BTreeMap::new()
        } else {
            self.env.clone()
        };
        let notes = if flags.has(RforkFlags::RFNOTEG) {
            NoteGroup::new()
        } else {
            self.notes.clone()
        };
        Ok(Self {
            caps,
            ns,
            env,
            notes,
        })
    }

    /// Run a closure on a dedicated OS thread inside a forked, capability-attenuated `ProcScope`.
    pub fn spawn_rfork<T, F>(
        &self,
        flags: RforkFlags,
        child_caps: CapMask,
        f: F,
    ) -> Result<T, RforkError>
    where
        T: Send + 'static,
        F: FnOnce(&mut ProcScope) -> Result<T, RforkError> + Send + 'static,
    {
        let mut child = self.rfork(flags, child_caps)?;
        crate::stdlib_abi::mark_multithreaded();
        let handle = std::thread::spawn(move || f(&mut child));
        handle.join().map_err(|_| RforkError::WorkerPanicked)?
    }

    #[inline]
    pub fn require(&self, cap: CapMask) -> Result<(), RforkError> {
        self.notes.check()?;
        if !self.caps.contains(cap) {
            return Err(RforkError::CapabilityDenied(CapMask::first_name(
                cap.bits(),
            )));
        }
        Ok(())
    }

    pub fn mount(
        &mut self,
        prefix: &str,
        fs: Arc<dyn SyntheticFs>,
        mode: BindMode,
    ) -> Result<(), RforkError> {
        self.require(CapMask::MOUNT)?;
        self.ns.mount(prefix, fs, mode);
        Ok(())
    }

    pub fn read_file(&self, path: &str) -> Result<Vec<u8>, RforkError> {
        self.require(CapMask::FS_READ)?;
        Ok(self.ns.read(path)?)
    }

    pub fn write_file(&self, path: &str, data: &[u8]) -> Result<u32, RforkError> {
        self.require(CapMask::FS_WRITE)?;
        Ok(self.ns.write(path, data)?)
    }

    pub fn list_dir(&self, path: &str) -> Result<Vec<String>, RforkError> {
        self.require(CapMask::FS_READ)?;
        Ok(self.ns.list(path)?)
    }

    pub fn set_env(
        &mut self,
        k: impl Into<String>,
        v: impl Into<String>,
    ) -> Result<(), RforkError> {
        self.require(CapMask::ENV)?;
        self.env.insert(k.into(), v.into());
        Ok(())
    }

    pub fn get_env(&self, k: &str) -> Result<Option<&str>, RforkError> {
        self.require(CapMask::ENV)?;
        Ok(self.env.get(k).map(String::as_str))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan9::MemTreeFs;

    #[test]
    fn rfork_enforces_monotone_capabilities_and_private_namespaces() {
        let mut ns = Namespace::new();
        let cfg = Arc::new(MemTreeFs::new());
        cfg.insert("mode", b"prod");
        ns.mount("/config", cfg, BindMode::Replace);

        let mut parent = ProcScope::root(CapMask::SAFE_ALL, ns);
        parent.set_env("APP_ENV", "prod").expect("set env");

        // Escalation to SYS_RAW must be rejected!
        assert!(matches!(
            parent.rfork(
                RforkFlags::RFNAMEG,
                CapMask::SAFE_ALL.union(CapMask::SYS_RAW)
            ),
            Err(RforkError::EscalationDenied("SysRaw"))
        ));

        // Attenuated read-only + mount child with RFNAMEG + RFCENVG
        let mut child = parent
            .rfork(
                RforkFlags::RFNAMEG.union(RforkFlags::RFCENVG),
                CapMask::FS_READ.union(CapMask::MOUNT),
            )
            .expect("rfork");

        // Child mounts a private overlay at /config without affecting parent
        let overlay = Arc::new(MemTreeFs::new());
        overlay.insert("mode", b"sandbox");
        child
            .mount("/config", overlay, BindMode::Before)
            .expect("child mount");

        assert_eq!(
            child.read_file("/config/mode").expect("child read"),
            b"sandbox"
        );
        assert_eq!(
            parent.read_file("/config/mode").expect("parent unchanged"),
            b"prod"
        );

        // Child cannot write files or read Env (capabilities were dropped)
        assert!(matches!(
            child.write_file("/config/mode", b"hack"),
            Err(RforkError::CapabilityDenied("FsWrite"))
        ));
        assert!(matches!(
            child.get_env("APP_ENV"),
            Err(RforkError::CapabilityDenied("Env"))
        ));
    }

    #[test]
    fn rfork_note_groups_isolate_and_propagate_cancellation() {
        let parent = ProcScope::root(CapMask::SAFE_ALL, Namespace::new());
        let shared_child = parent
            .rfork(RforkFlags::NONE, CapMask::FS_READ)
            .expect("shared note group");
        let isolated_child = parent
            .rfork(RforkFlags::RFNOTEG, CapMask::FS_READ)
            .expect("isolated note group");

        parent.notes().post("shutdown");
        assert!(matches!(
            shared_child.require(CapMask::FS_READ),
            Err(RforkError::InterruptedByNote(_))
        ));
        assert!(isolated_child.require(CapMask::FS_READ).is_ok());
    }
}
