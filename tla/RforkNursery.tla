---- MODULE RforkNursery ----
\* TLA+ formal specification of Tektite's Plan 9 `rfork` monotone capability attenuation
\* and structured concurrency `Nursery` scoped teardown & `NoteGroup` cancellation.
\*
\* Rust code mapping:
\*   - SpawnTask        -> crates/tektite-runtime/src/nursery.rs::run_scoped + rfork.rs::CapMask::attenuate
\*   - CompleteTask     -> crates/tektite-runtime/src/nursery.rs::run_scoped (Ok branch)
\*   - FailTask         -> crates/tektite-runtime/src/nursery.rs::run_scoped (Err branch -> NoteGroup::post("cancel"))
\*   - CancelRunning    -> crates/tektite-runtime/src/rfork.rs::NoteGroup::check
\*   - ExitNursery      -> crates/tektite-runtime/src/nursery.rs::run_scoped (std::thread::scope join)
\*
\* Verify with everystate:
\*   everystate -workers auto -config tla/RforkNursery.cfg tla/RforkNursery.tla
\*   everystate -config tla/RforkNurseryBrokenEscalation.cfg tla/RforkNursery.tla   (expect exit 12)

EXTENDS FiniteSets

CONSTANTS
    Tasks,
    EnforceMonotoneAttenuation,
    WaitForAllTasks

VARIABLES
    parentCaps,
    childCaps,
    taskState,
    notePending,
    nurseryExited

vars == <<parentCaps, childCaps, taskState, notePending, nurseryExited>>

AllCaps == {"FsRead", "FsWrite", "Net", "SysRaw"}
SafeCaps == {"FsRead", "FsWrite", "Net"}
TaskStates == {"Idle", "Running", "Done", "Failed", "Cancelled"}

Init ==
    /\ parentCaps = SafeCaps
    /\ childCaps = [t \in Tasks |-> {}]
    /\ taskState = [t \in Tasks |-> "Idle"]
    /\ notePending = FALSE
    /\ nurseryExited = FALSE

SpawnTask(t, reqCaps) ==
    /\ ~nurseryExited
    /\ taskState[t] = "Idle"
    /\ ~notePending
    /\ IF EnforceMonotoneAttenuation
       THEN reqCaps \subseteq parentCaps
       ELSE TRUE
    /\ childCaps' = [childCaps EXCEPT ![t] = reqCaps]
    /\ taskState' = [taskState EXCEPT ![t] = "Running"]
    /\ UNCHANGED <<parentCaps, notePending, nurseryExited>>

CompleteTask(t) ==
    /\ ~nurseryExited
    /\ taskState[t] = "Running"
    /\ taskState' = [taskState EXCEPT ![t] = "Done"]
    /\ UNCHANGED <<parentCaps, childCaps, notePending, nurseryExited>>

FailTask(t) ==
    /\ ~nurseryExited
    /\ taskState[t] = "Running"
    /\ taskState' = [taskState EXCEPT ![t] = "Failed"]
    /\ notePending' = TRUE
    /\ UNCHANGED <<parentCaps, childCaps, nurseryExited>>

CancelTask(t) ==
    /\ ~nurseryExited
    /\ notePending
    /\ taskState[t] \in {"Idle", "Running"}
    /\ taskState' = [taskState EXCEPT ![t] = "Cancelled"]
    /\ UNCHANGED <<parentCaps, childCaps, notePending, nurseryExited>>

ExitNursery ==
    /\ ~nurseryExited
    /\ IF WaitForAllTasks
       THEN \A t \in Tasks: taskState[t] \in {"Done", "Failed", "Cancelled"}
       ELSE TRUE
    /\ nurseryExited' = TRUE
    /\ UNCHANGED <<parentCaps, childCaps, taskState, notePending>>

DoneStutter ==
    /\ nurseryExited
    /\ UNCHANGED vars

Next ==
    \/ \E t \in Tasks, req \in SUBSET AllCaps: SpawnTask(t, req)
    \/ \E t \in Tasks: CompleteTask(t)
    \/ \E t \in Tasks: FailTask(t)
    \/ \E t \in Tasks: CancelTask(t)
    \/ ExitNursery
    \/ DoneStutter

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ parentCaps \subseteq AllCaps
    /\ \A t \in Tasks: childCaps[t] \subseteq AllCaps
    /\ \A t \in Tasks: taskState[t] \in TaskStates
    /\ notePending \in BOOLEAN
    /\ nurseryExited \in BOOLEAN

\* Safety Invariant 1: No forked child may EVER hold a capability absent from its parent.
CapabilityMonotonicity ==
    \A t \in Tasks: childCaps[t] \subseteq parentCaps

\* Safety Invariant 2: Once the nursery scope exits, zero tasks remain running (no orphans).
NoOrphanedTasks ==
    nurseryExited => \A t \in Tasks: taskState[t] /= "Running"

\* Safety Invariant 3: Any task failure raises the shared cancellation note.
FailureRaisesNote ==
    (\E t \in Tasks: taskState[t] = "Failed") => notePending

====
