---- MODULE WalCrashRecovery ----
\* TLA+ formal specification of Tektite's framed BLAKE3-64 WAL append, torn-write crash,
\* and crash-recovery replay/truncation protocol.
\*
\* Rust code mapping:
\*   - BeginAppend      -> crates/tektite-runtime/src/wal_kv.rs::run_wal_kv_cycle / sim.rs::run_wal_crash_fuzz
\*   - CommitAppend     -> crates/tektite-runtime/src/sim.rs::SimRuntime::fs_append (Ok)
\*   - CrashTornAppend  -> crates/tektite-runtime/src/sim.rs::SimRuntime::fs_append (Err partial append)
\*   - RecoverReplay    -> crates/tektite-runtime/src/wal_kv.rs + sim.rs::replay_wal_bytes + fs_truncate
\*
\* Verify with everystate:
\*   everystate -workers auto -config tla/WalCrashRecovery.cfg tla/WalCrashRecovery.tla
\*   everystate -config tla/WalCrashRecoveryBrokenNoChecksum.cfg tla/WalCrashRecovery.tla  (expect exit 12)

EXTENDS Naturals

CONSTANTS
    MaxOps,
    VerifyChecksums

VARIABLES
    phase,
    oracleCommitted,
    durableOnDisk,
    tailState,
    corruptedApplied

vars == <<phase, oracleCommitted, durableOnDisk, tailState, corruptedApplied>>

Phases == {"Ready", "Appending", "Crashed"}
TailStates == {"Clean", "Torn"}

Init ==
    /\ phase = "Ready"
    /\ oracleCommitted = 0
    /\ durableOnDisk = 0
    /\ tailState = "Clean"
    /\ corruptedApplied = FALSE

BeginAppend ==
    /\ phase = "Ready"
    /\ oracleCommitted < MaxOps
    /\ phase' = "Appending"
    /\ UNCHANGED <<oracleCommitted, durableOnDisk, tailState, corruptedApplied>>

CommitAppend ==
    /\ phase = "Appending"
    /\ phase' = "Ready"
    /\ oracleCommitted' = oracleCommitted + 1
    /\ durableOnDisk' = durableOnDisk + 1
    /\ tailState' = "Clean"
    /\ UNCHANGED corruptedApplied

CrashTornAppend ==
    /\ phase = "Appending"
    /\ phase' = "Crashed"
    /\ tailState' = "Torn"
    /\ UNCHANGED <<oracleCommitted, durableOnDisk, corruptedApplied>>

RecoverReplay ==
    /\ phase = "Crashed"
    /\ phase' = "Ready"
    /\ tailState' = "Clean"
    /\ IF tailState = "Torn" /\ ~VerifyChecksums
       THEN corruptedApplied' = TRUE
       ELSE UNCHANGED corruptedApplied
    /\ UNCHANGED <<oracleCommitted, durableOnDisk>>

DoneStutter ==
    /\ phase = "Ready"
    /\ oracleCommitted = MaxOps
    /\ UNCHANGED vars

Next ==
    \/ BeginAppend
    \/ CommitAppend
    \/ CrashTornAppend
    \/ RecoverReplay
    \/ DoneStutter

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ phase \in Phases
    /\ oracleCommitted \in 0..MaxOps
    /\ durableOnDisk \in 0..MaxOps
    /\ tailState \in TailStates
    /\ corruptedApplied \in BOOLEAN

\* Safety Invariant 1: Every committed frame survives crashes without loss.
CommittedDurable ==
    durableOnDisk = oracleCommitted

\* Safety Invariant 2: A torn tail is NEVER applied as a valid committed frame.
NoCorruptedCommit ==
    ~corruptedApplied

\* Safety Invariant 3: After recovery returns to Ready, no torn tail remains on disk.
CleanWhenReady ==
    phase = "Ready" => tailState = "Clean"

====
