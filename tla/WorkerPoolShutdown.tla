---- MODULE WorkerPoolShutdown ----
EXTENDS Naturals, FiniteSets

\* Formal model of Tektite's lazy POSIX worker pool lifecycle & `atexit(tk_pool_shutdown)`
\* (`crates/tektite-codegen-clif/src/c_runtime/sync_closures.h`).
\*
\* Promises checked:
\*   1. NoHangOnDetachedExit: returning from `main` while an unjoined worker is blocked
\*      (e.g. `accept()` loop or `time_sleep_ms(8000)`) NEVER blocks `tk_pool_shutdown`.
\*   2. NoCleanExitLeak: if every spawned task was joined before `main` exits, `tk_pool_shutdown`
\*      cleanly joins and frees every worker thread (0 LSan leaks).
\*   3. NoPrematureFree: `tk_thread_join` never frees `TkThread` while a worker is still
\*      running that task.

CONSTANTS
    Workers,              \* Finite worker set, e.g. {1, 2}
    DetachBusyOnExit,     \* TRUE = detach busy workers in `tk_pool_shutdown`; FALSE = 0.3.1 hang bug
    ClearBusyBeforeDone   \* TRUE = clear `w->busy = 0` BEFORE signaling `t->done`; FALSE = race

VARIABLES
    wState,               \* [Workers -> {"unused", "running", "cleared_busy", "signaled_done", "idle", "exited", "detached"}]
    wBusy,                \* [Workers -> BOOLEAN]
    wShutdown,            \* [Workers -> BOOLEAN]
    tDone,                \* [Workers -> BOOLEAN] per-worker active task `done` flag
    tJoined,              \* [Workers -> BOOLEAN] whether `main` called `tk_thread_join`
    mainState,            \* "running" | "shutting_down" | "exited"
    shutdownIdx,          \* Set of workers already processed by `tk_pool_shutdown`
    shutdownHung,         \* TRUE if `tk_pool_shutdown` attempted to join a blocked busy worker
    cleanExitLeak,        \* TRUE if all tasks were joined yet a worker was detached/leaked
    prematureFree         \* TRUE if `tk_thread_join` freed `TkThread` while worker was still running

vars == <<wState, wBusy, wShutdown, tDone, tJoined, mainState, shutdownIdx, shutdownHung, cleanExitLeak, prematureFree>>

TypeOK ==
    /\ wState \in [Workers -> {"unused", "running", "cleared_busy", "signaled_done", "idle", "exited", "detached"}]
    /\ wBusy \in [Workers -> BOOLEAN]
    /\ wShutdown \in [Workers -> BOOLEAN]
    /\ tDone \in [Workers -> BOOLEAN]
    /\ tJoined \in [Workers -> BOOLEAN]
    /\ mainState \in {"running", "shutting_down", "exited"}
    /\ shutdownIdx \subseteq Workers
    /\ shutdownHung \in BOOLEAN
    /\ cleanExitLeak \in BOOLEAN
    /\ prematureFree \in BOOLEAN

Init ==
    /\ wState = [w \in Workers |-> "unused"]
    /\ wBusy = [w \in Workers |-> FALSE]
    /\ wShutdown = [w \in Workers |-> FALSE]
    /\ tDone = [w \in Workers |-> FALSE]
    /\ tJoined = [w \in Workers |-> TRUE]
    /\ mainState = "running"
    /\ shutdownIdx = {}
    /\ shutdownHung = FALSE
    /\ cleanExitLeak = FALSE
    /\ prematureFree = FALSE

\* Models `tk_thread_spawn` -> `tk_pool_dispatch` assigning a job to an unused or idle worker.
SpawnTask(w) ==
    /\ mainState = "running"
    /\ wState[w] \in {"unused", "idle"}
    /\ tJoined[w] = TRUE
    /\ wState' = [wState EXCEPT ![w] = "running"]
    /\ wBusy' = [wBusy EXCEPT ![w] = TRUE]
    /\ tDone' = [tDone EXCEPT ![w] = FALSE]
    /\ tJoined' = [tJoined EXCEPT ![w] = FALSE]
    /\ UNCHANGED <<wShutdown, mainState, shutdownIdx, shutdownHung, cleanExitLeak, prematureFree>>

\* Step 1 of worker completion when ClearBusyBeforeDone = TRUE: clear `w->busy` first.
WorkerClearBusy(w) ==
    /\ ClearBusyBeforeDone
    /\ wState[w] = "running"
    /\ wState' = [wState EXCEPT ![w] = "cleared_busy"]
    /\ wBusy' = [wBusy EXCEPT ![w] = FALSE]
    /\ UNCHANGED <<wShutdown, tDone, tJoined, mainState, shutdownIdx, shutdownHung, cleanExitLeak, prematureFree>>

\* Step 2 (ClearBusyBeforeDone = TRUE): signal `t->done = 1` AFTER `w->busy = 0`.
WorkerSignalDoneAfterClear(w) ==
    /\ ClearBusyBeforeDone
    /\ wState[w] = "cleared_busy"
    /\ wState' = [wState EXCEPT ![w] = IF wShutdown[w] THEN "exited" ELSE "idle"]
    /\ tDone' = [tDone EXCEPT ![w] = TRUE]
    /\ UNCHANGED <<wBusy, wShutdown, tJoined, mainState, shutdownIdx, shutdownHung, cleanExitLeak, prematureFree>>

\* Broken ordering (ClearBusyBeforeDone = FALSE): signal `t->done = 1` BEFORE clearing `w->busy`.
WorkerSignalDoneBeforeClear(w) ==
    /\ ~ClearBusyBeforeDone
    /\ wState[w] = "running"
    /\ wState' = [wState EXCEPT ![w] = "signaled_done"]
    /\ tDone' = [tDone EXCEPT ![w] = TRUE]
    /\ UNCHANGED <<wBusy, wShutdown, tJoined, mainState, shutdownIdx, shutdownHung, cleanExitLeak, prematureFree>>

WorkerClearBusyLate(w) ==
    /\ ~ClearBusyBeforeDone
    /\ wState[w] = "signaled_done"
    /\ wBusy' = [wBusy EXCEPT ![w] = FALSE]
    /\ wState' = [wState EXCEPT ![w] = IF wShutdown[w] THEN "exited" ELSE "idle"]
    /\ UNCHANGED <<wShutdown, tDone, tJoined, mainState, shutdownIdx, shutdownHung, cleanExitLeak, prematureFree>>

\* Models `tk_thread_join`: blocks until `t->done == 1`, then frees `TkThread`.
JoinTask(w) ==
    /\ mainState = "running"
    /\ tJoined[w] = FALSE
    /\ tDone[w] = TRUE
    /\ tJoined' = [tJoined EXCEPT ![w] = TRUE]
    /\ prematureFree' = (prematureFree \/ wState[w] = "running")
    /\ UNCHANGED <<wState, wBusy, wShutdown, tDone, mainState, shutdownIdx, shutdownHung, cleanExitLeak>>

\* Models `main()` returning and invoking `atexit(tk_pool_shutdown)`.
MainBeginShutdown ==
    /\ mainState = "running"
    /\ mainState' = "shutting_down"
    /\ UNCHANGED <<wState, wBusy, wShutdown, tDone, tJoined, shutdownIdx, shutdownHung, cleanExitLeak, prematureFree>>

\* Models `tk_pool_shutdown` processing one worker `w`.
ShutdownWorker(w) ==
    /\ mainState = "shutting_down"
    /\ w \notin shutdownIdx
    /\ shutdownIdx' = shutdownIdx \cup {w}
    /\ IF wState[w] = "unused"
       THEN UNCHANGED <<wState, wBusy, wShutdown, tDone, tJoined, mainState, shutdownHung, cleanExitLeak, prematureFree>>
       ELSE /\ wShutdown' = [wShutdown EXCEPT ![w] = TRUE]
            /\ IF wBusy[w]
               THEN IF DetachBusyOnExit
                    THEN /\ wState' = [wState EXCEPT ![w] = "detached"]
                         \* If `main` already joined ALL tasks, detaching a worker means we leaked it!
                         /\ cleanExitLeak' = (cleanExitLeak \/ (\A u \in Workers : tJoined[u]))
                         /\ UNCHANGED <<wBusy, tDone, tJoined, mainState, shutdownHung, prematureFree>>
                    ELSE \* Joining a busy unjoined worker hangs process exit!
                         /\ shutdownHung' = (shutdownHung \/ ~tJoined[w])
                         /\ wState' = [wState EXCEPT ![w] = "exited"]
                         /\ UNCHANGED <<wBusy, tDone, tJoined, mainState, cleanExitLeak, prematureFree>>
               ELSE /\ wState' = [wState EXCEPT ![w] = "exited"]
                    /\ UNCHANGED <<wBusy, tDone, tJoined, mainState, shutdownHung, cleanExitLeak, prematureFree>>

MainFinishExit ==
    /\ mainState = "shutting_down"
    /\ shutdownIdx = Workers
    /\ mainState' = "exited"
    /\ UNCHANGED <<wState, wBusy, wShutdown, tDone, tJoined, shutdownIdx, shutdownHung, cleanExitLeak, prematureFree>>

Stutter ==
    /\ mainState = "exited"
    /\ UNCHANGED vars

Next ==
    \/ \E w \in Workers :
        \/ SpawnTask(w)
        \/ WorkerClearBusy(w)
        \/ WorkerSignalDoneAfterClear(w)
        \/ WorkerSignalDoneBeforeClear(w)
        \/ WorkerClearBusyLate(w)
        \/ JoinTask(w)
        \/ ShutdownWorker(w)
    \/ MainBeginShutdown
    \/ MainFinishExit
    \/ Stutter

Spec == Init /\ [][Next]_vars

NoHangOnDetachedExit == ~shutdownHung
NoCleanExitLeak == ~cleanExitLeak
NoPrematureFree == ~prematureFree
====
