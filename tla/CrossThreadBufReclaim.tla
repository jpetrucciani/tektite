---- MODULE CrossThreadBufReclaim ----
EXTENDS Integers, Sequences, FiniteSets

\* Formal model of Tektite's cross-thread TkBuf/TkArr remote-free mailboxes,
\* packed (gen, alive) CAS slot reclamation, and split-counter (`TK_MT_OWNER_ALIVE_BIT`)
\* unpooled thread-exit retirement (`crates/tektite-codegen-clif/src/c_runtime/buf_arr.h`,
\* `crates/tektite-codegen-clif/src/c_runtime/sync_closures.h`).
\*
\* Actions map 1-to-1 to C11 functions:
\*   - OwnerDrainRemote      : `tk_buf_alloc_slot` O(1) `atomic_exchange(&tbl->remote_free_head, 0)`
\*   - OwnerAllocAndSend     : `tk_buf_new` + `tk_buf_alloc_slot` + `chan_send`
\*   - OwnerAllocAndLocalFree: `tk_buf_new` + same-owner `tk_buf_free`
\*   - BrokenJobCleanup      : 0.4.4 `tk_buf_arr_job_cleanup` killing live channel handles
\*   - RemoteFreeStep1       : cross-thread `tk_buf_free` packed `(gen, alive)` CAS + push to `remote_free_head`
\*   - RemoteFreeStep2       : cross-thread `atomic_fetch_sub(&ost->orphan_live, 1, acq_rel) - 1`
\*   - OwnerExit             : `tk_buf_arr_tls_cleanup` split-counter publish `(local_allocs - local_frees) - OWNER_ALIVE_BIT`
\*   - ExecuteRetire         : `tk_mt_retire_state` (runs when `after == 0`, drains remote slots, frees slabs, retires state)
\*   - RecycleForNewThread   : `tk_mt_ensure_state` popping a retired state for the next thread incarnation
\*
\* Promises checked:
\*   1. NoUseAfterFree     : backing slabs are never freed while any handle is live/in-flight,
\*                           and channel-handed handles are never killed by job cleanup.
\*   2. NoDoubleReclaim    : a thread-state incarnation is retired at most once, never while owner is active.
\*   3. NoSlotLeak         : when a state is retired, every allocated slot `1..usedSlots` is recovered in `localFree`.
\*   4. NoLostReclaim      : once owner exited and all handles/decrements finish, the state MUST be retired.
\*   5. NoStaleHandleAccept: a previously freed `(slot, gen)` handle never matches a live slot after reuse.

CONSTANTS
    MaxSlots,            \* e.g. 2
    MaxAllocsPerInc,     \* e.g. 2 (keeps state space strictly finite!)
    MaxIncarnations,     \* e.g. 2 (Incarnation 1 -> Retire -> Incarnation 2)
    MonotonicGenBump,    \* TRUE = bump slot gen on free; FALSE = stale-handle ABA bug
    UseOwnerAliveBit,    \* TRUE = init orphanLive to OwnerAliveBit; FALSE = premature reclaim while active
    RemoteReturnsSlots,  \* TRUE = push freed slot to remoteSlots; FALSE = 0.4.4 cross-thread slot leak
    JobCleanupKillsLive  \* FALSE = no job_cleanup; TRUE = 0.4.4 handoff/pipe UAF bug

VARIABLES
    incarnation,         \* 1..MaxIncarnations
    poolRetired,         \* BOOLEAN: currently sitting on `tk_mt_retired_states`
    ownerState,          \* "active" | "exited"
    incAllocs,           \* 0..MaxAllocsPerInc (bounds allocations per incarnation)
    localAllocs,         \* owner non-atomic `local_allocs`
    localFrees,          \* owner non-atomic `local_frees`
    orphanLive,          \* `_Atomic int64_t orphan_live`
    usedSlots,           \* 0..MaxSlots (`tbl->owner_used - 1`)
    alive,               \* [1..MaxSlots -> BOOLEAN]
    slotGen,             \* [1..MaxSlots -> 1..MaxGen]
    inFlight,            \* subset of <<slot, gen>> currently live & handed to remote thread
    staleHandles,        \* subset of <<slot, gen>> previously freed
    localFree,           \* subset of 1..MaxSlots in `st->buf_free_head`
    remoteSlots,         \* subset of 1..MaxSlots in `tbl->remote_free_head`
    slabsLive,           \* BOOLEAN: TRUE while backing slabs/med-chunks are allocated
    remotePendingDec,    \* count of remote frees between Step 1 (push) and Step 2 (`fetch_sub`)
    pendingRetire,       \* count of threads that saw `after == 0` and haven't run `tk_mt_retire_state` yet
    reclaimedThisInc,    \* how many times `ExecuteRetire` ran in the current incarnation
    uafFault,            \* BOOLEAN
    doubleReclaimFault,  \* BOOLEAN
    slotLeakFault        \* BOOLEAN

vars == <<incarnation, poolRetired, ownerState, incAllocs, localAllocs, localFrees,
          orphanLive, usedSlots, alive, slotGen, inFlight, staleHandles, localFree,
          remoteSlots, slabsLive, remotePendingDec, pendingRetire, reclaimedThisInc,
          uafFault, doubleReclaimFault, slotLeakFault>>

OwnerAliveBit == 100
InitOrphan == IF UseOwnerAliveBit THEN OwnerAliveBit ELSE 1
MaxGen == 1 + MaxIncarnations * MaxAllocsPerInc
LiveSet == { s \in 1..MaxSlots : alive[s] }

TypeOK ==
    /\ incarnation \in 1..MaxIncarnations
    /\ poolRetired \in BOOLEAN
    /\ ownerState \in {"active", "exited"}
    /\ incAllocs \in 0..MaxAllocsPerInc
    /\ localAllocs \in 0..MaxAllocsPerInc
    /\ localFrees \in 0..MaxAllocsPerInc
    /\ orphanLive \in (-MaxAllocsPerInc)..(OwnerAliveBit + MaxAllocsPerInc)
    /\ usedSlots \in 0..MaxSlots
    /\ alive \in [1..MaxSlots -> BOOLEAN]
    /\ slotGen \in [1..MaxSlots -> 1..MaxGen]
    /\ localFree \subseteq (1..MaxSlots)
    /\ remoteSlots \subseteq (1..MaxSlots)
    /\ slabsLive \in BOOLEAN
    /\ remotePendingDec \in 0..(MaxIncarnations * MaxAllocsPerInc)
    /\ pendingRetire \in 0..2
    /\ reclaimedThisInc \in 0..2
    /\ uafFault \in BOOLEAN
    /\ doubleReclaimFault \in BOOLEAN
    /\ slotLeakFault \in BOOLEAN

Init ==
    /\ incarnation = 1
    /\ poolRetired = FALSE
    /\ ownerState = "active"
    /\ incAllocs = 0
    /\ localAllocs = 0
    /\ localFrees = 0
    /\ orphanLive = InitOrphan
    /\ usedSlots = 0
    /\ alive = [s \in 1..MaxSlots |-> FALSE]
    /\ slotGen = [s \in 1..MaxSlots |-> 1]
    /\ inFlight = {}
    /\ staleHandles = {}
    /\ localFree = {}
    /\ remoteSlots = {}
    /\ slabsLive = TRUE
    /\ remotePendingDec = 0
    /\ pendingRetire = 0
    /\ reclaimedThisInc = 0
    /\ uafFault = FALSE
    /\ doubleReclaimFault = FALSE
    /\ slotLeakFault = FALSE

\* `tk_buf_alloc_slot`: O(1) atomic_exchange splice of `remote_free_head` when `buf_free_head == 0`
OwnerDrainRemote ==
    /\ ownerState = "active"
    /\ ~poolRetired
    /\ localFree = {}
    /\ remoteSlots # {}
    /\ localFree' = remoteSlots
    /\ remoteSlots' = {}
    /\ UNCHANGED <<incarnation, poolRetired, ownerState, incAllocs, localAllocs, localFrees,
                   orphanLive, usedSlots, alive, slotGen, inFlight, staleHandles,
                   slabsLive, remotePendingDec, pendingRetire, reclaimedThisInc,
                   uafFault, doubleReclaimFault, slotLeakFault>>

\* `tk_buf_new` + `chan_send`: allocate a slot and hand off `<<s, gen>>` to a remote consumer
OwnerAllocAndSend ==
    /\ ownerState = "active"
    /\ ~poolRetired
    /\ incAllocs < MaxAllocsPerInc
    /\ \/ /\ localFree # {}
          /\ \E s \in localFree :
                /\ localFree' = localFree \ {s}
                /\ alive' = [alive EXCEPT ![s] = TRUE]
                /\ inFlight' = inFlight \cup {<<s, slotGen[s]>>}
                /\ UNCHANGED usedSlots
       \/ /\ localFree = {}
          /\ usedSlots < MaxSlots
          /\ LET s == usedSlots + 1
             IN /\ usedSlots' = s
                /\ alive' = [alive EXCEPT ![s] = TRUE]
                /\ inFlight' = inFlight \cup {<<s, slotGen[s]>>}
                /\ UNCHANGED localFree
    /\ incAllocs' = incAllocs + 1
    /\ localAllocs' = localAllocs + 1
    /\ slabsLive' = TRUE
    /\ UNCHANGED <<incarnation, poolRetired, ownerState, localFrees, orphanLive,
                   slotGen, staleHandles, remoteSlots, remotePendingDec, pendingRetire,
                   reclaimedThisInc, uafFault, doubleReclaimFault, slotLeakFault>>

\* `tk_buf_new` + same-owner `tk_buf_free`: exercises local alloc/free counters and gen bump
OwnerAllocAndLocalFree ==
    /\ ownerState = "active"
    /\ ~poolRetired
    /\ incAllocs < MaxAllocsPerInc
    /\ \/ /\ localFree # {}
          /\ \E s \in localFree :
                /\ staleHandles' = staleHandles \cup {<<s, slotGen[s]>>}
                /\ slotGen' = IF MonotonicGenBump
                              THEN [slotGen EXCEPT ![s] = slotGen[s] + 1]
                              ELSE slotGen
                /\ UNCHANGED <<usedSlots, localFree>>
       \/ /\ localFree = {}
          /\ usedSlots < MaxSlots
          /\ LET s == usedSlots + 1
             IN /\ usedSlots' = s
                /\ localFree' = {s}
                /\ staleHandles' = staleHandles \cup {<<s, slotGen[s]>>}
                /\ slotGen' = IF MonotonicGenBump
                              THEN [slotGen EXCEPT ![s] = slotGen[s] + 1]
                              ELSE slotGen
    /\ incAllocs' = incAllocs + 1
    /\ localAllocs' = localAllocs + 1
    /\ localFrees' = localFrees + 1
    /\ UNCHANGED <<incarnation, poolRetired, ownerState, orphanLive, alive, inFlight,
                   remoteSlots, slabsLive, remotePendingDec, pendingRetire,
                   reclaimedThisInc, uafFault, doubleReclaimFault, slotLeakFault>>

\* Broken 0.4.4 mutation: `tk_buf_arr_job_cleanup` kills handles still in-flight in channels
BrokenJobCleanup ==
    /\ JobCleanupKillsLive
    /\ ownerState = "active"
    /\ inFlight # {}
    /\ uafFault' = TRUE
    /\ UNCHANGED <<incarnation, poolRetired, ownerState, incAllocs, localAllocs, localFrees,
                   orphanLive, usedSlots, alive, slotGen, inFlight, staleHandles, localFree,
                   remoteSlots, slabsLive, remotePendingDec, pendingRetire, reclaimedThisInc,
                   doubleReclaimFault, slotLeakFault>>

\* Cross-thread `tk_buf_free` Step 1: CAS `(gen, alive) -> (next_gen, 0)`, release backing, push slot
RemoteFreeStep1 ==
    /\ inFlight # {}
    /\ \E h \in inFlight :
        LET s == h[1]
            g == h[2]
        IN /\ uafFault' = (uafFault \/ ~alive[s] \/ slotGen[s] # g \/ ~slabsLive)
           /\ alive' = [alive EXCEPT ![s] = FALSE]
           /\ slotGen' = IF MonotonicGenBump
                         THEN [slotGen EXCEPT ![s] = slotGen[s] + 1]
                         ELSE slotGen
           /\ inFlight' = inFlight \ {h}
           /\ staleHandles' = staleHandles \cup {h}
           /\ remoteSlots' = IF RemoteReturnsSlots THEN remoteSlots \cup {s} ELSE remoteSlots
           /\ remotePendingDec' = remotePendingDec + 1
    /\ UNCHANGED <<incarnation, poolRetired, ownerState, incAllocs, localAllocs, localFrees,
                   orphanLive, usedSlots, localFree, slabsLive, pendingRetire,
                   reclaimedThisInc, doubleReclaimFault, slotLeakFault>>

\* Cross-thread `tk_buf_free` Step 2: `after = atomic_fetch_sub(&ost->orphan_live, 1, acq_rel) - 1`
RemoteFreeStep2 ==
    /\ remotePendingDec > 0
    /\ remotePendingDec' = remotePendingDec - 1
    /\ LET after == orphanLive - 1
       IN /\ orphanLive' = after
          /\ pendingRetire' = IF after = 0 THEN pendingRetire + 1 ELSE pendingRetire
    /\ UNCHANGED <<incarnation, poolRetired, ownerState, incAllocs, localAllocs, localFrees,
                   usedSlots, alive, slotGen, inFlight, staleHandles, localFree,
                   remoteSlots, slabsLive, reclaimedThisInc,
                   uafFault, doubleReclaimFault, slotLeakFault>>

\* Unpooled thread exit (`tk_buf_arr_tls_cleanup`): publishes `(local_allocs - local_frees) - OWNER_ALIVE_BIT`
OwnerExit ==
    /\ ownerState = "active"
    /\ ~poolRetired
    /\ ownerState' = "exited"
    /\ LET delta == (localAllocs - localFrees) - InitOrphan
           after == orphanLive + delta
       IN /\ orphanLive' = after
          /\ pendingRetire' = IF after = 0 THEN pendingRetire + 1 ELSE pendingRetire
    /\ UNCHANGED <<incarnation, poolRetired, incAllocs, localAllocs, localFrees,
                   usedSlots, alive, slotGen, inFlight, staleHandles, localFree,
                   remoteSlots, slabsLive, remotePendingDec, reclaimedThisInc,
                   uafFault, doubleReclaimFault, slotLeakFault>>

\* `tk_mt_retire_state`: single thread observing `after == 0` drains remote slots, frees slabs, retires state
ExecuteRetire ==
    /\ pendingRetire > 0
    /\ pendingRetire' = pendingRetire - 1
    /\ reclaimedThisInc' = reclaimedThisInc + 1
    /\ doubleReclaimFault' = (doubleReclaimFault \/ reclaimedThisInc > 0 \/ poolRetired \/ ownerState = "active")
    /\ uafFault' = (uafFault \/ LiveSet # {} \/ inFlight # {})
    /\ slotLeakFault' = (slotLeakFault \/ ((localFree \cup remoteSlots) # (1..usedSlots)))
    /\ localFree' = localFree \cup remoteSlots
    /\ remoteSlots' = {}
    /\ slabsLive' = FALSE
    /\ localAllocs' = 0
    /\ localFrees' = 0
    /\ orphanLive' = InitOrphan
    /\ poolRetired' = TRUE
    /\ UNCHANGED <<incarnation, ownerState, incAllocs, usedSlots, alive, slotGen,
                   inFlight, staleHandles, remotePendingDec>>

\* `tk_mt_ensure_state`: next unpooled thread pops retired state for a new incarnation
RecycleForNewThread ==
    /\ poolRetired
    /\ pendingRetire = 0
    /\ incarnation < MaxIncarnations
    /\ incarnation' = incarnation + 1
    /\ poolRetired' = FALSE
    /\ ownerState' = "active"
    /\ incAllocs' = 0
    /\ reclaimedThisInc' = 0
    /\ slabsLive' = TRUE
    /\ UNCHANGED <<localAllocs, localFrees, orphanLive, usedSlots, alive, slotGen,
                   inFlight, staleHandles, localFree, remoteSlots, remotePendingDec,
                   pendingRetire, uafFault, doubleReclaimFault, slotLeakFault>>

Done ==
    /\ incarnation = MaxIncarnations
    /\ poolRetired
    /\ pendingRetire = 0
    /\ remotePendingDec = 0
    /\ UNCHANGED vars

Next ==
    \/ OwnerDrainRemote
    \/ OwnerAllocAndSend
    \/ OwnerAllocAndLocalFree
    \/ BrokenJobCleanup
    \/ RemoteFreeStep1
    \/ RemoteFreeStep2
    \/ OwnerExit
    \/ ExecuteRetire
    \/ RecycleForNewThread
    \/ Done

Spec == Init /\ [][Next]_vars

\* Safety Invariants
NoUseAfterFree == ~uafFault
NoDoubleReclaim == ~doubleReclaimFault
NoSlotLeak == ~slotLeakFault
NoStaleHandleAccept == \A h \in staleHandles : ~(alive[h[1]] /\ slotGen[h[1]] = h[2])

\* Once owner exited and all handles & remote decrements have completed, the state MUST be retired
NoLostReclaim ==
    (ownerState = "exited" /\ LiveSet = {} /\ inFlight = {} /\ remotePendingDec = 0 /\ pendingRetire = 0)
        => poolRetired
====
