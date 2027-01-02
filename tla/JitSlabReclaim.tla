---- MODULE JitSlabReclaim ----
EXTENDS Integers, FiniteSets

\* Formal model of Tektite's lock-free `std::jit` executable slab reclamation
\* (`lookup_compiled_ptr`, `CallGuard`, `tk_rt_jit_ctx_free`, and `try_reclaim_retired`
\* in `crates/tektite-jit-rt/src/lib.rs`).
\*
\* Actions map 1-to-1 to Rust functions:
\*   - CtxNew(c)                 : `tk_rt_jit_ctx_new` + `tk_rt_jit_fn_finalize` (mmap RX slab, insert in `JIT_CTXS`)
\*   - CallEnter(w, c)           : `CallGuard::enter` (`ACTIVE_CALLS.fetch_add(1, SeqCst)`) + `JIT_FREE_GEN.load`
\*   - CallCacheHit(w)           : `TL_JIT_CACHE` fast-path hit matching `(free_gen, ctx_id)`
\*   - CallCacheMissLock(w)      : `ctx_table().lock()` slow-path lookup capturing `free_gen` under lock
\*   - CallMissPopulateAndExec(w): post-unlock `TL_JIT_CACHE` write + jump to JIT code
\*   - CallRunCode(w)            : CPU executing instructions inside `ExecutableSlab`
\*   - CallExit(w)               : `CallGuard::drop` (`ACTIVE_CALLS.fetch_sub(1, SeqCst)`)
\*   - CtxFree(c)                : `tk_rt_jit_ctx_free` (remove under `ctx_table`, bump `JIT_FREE_GEN`, enqueue retired)
\*   - ReclaimRetired            : `try_reclaim_retired` (under `RETIRED_SLABS` lock, if `ACTIVE_CALLS == 0`, munmap)
\*
\* Promises checked:
\*   1. NoUseAfterFree   : no worker ever executes inside an unmapped `ExecutableSlab`.
\*   2. NoStaleCacheHit  : `TL_JIT_CACHE` never returns an unmapped slab pointer.
\*   3. ActiveCallsExact : `ACTIVE_CALLS` exactly equals the number of in-flight callers.

CONSTANTS
    Workers,              \* e.g. {"w1", "w2"}
    CtxIds,               \* e.g. {1, 2}
    BumpFreeGen,          \* TRUE = bump JIT_FREE_GEN in CtxFree; FALSE = stale TLS cache bug
    DeferReclaimOnActive  \* TRUE = defer munmap until ACTIVE_CALLS == 0; FALSE = concurrent UAF bug

VARIABLES
    created,          \* subset of CtxIds ever allocated
    liveCtxs,         \* subset of CtxIds currently in JIT_CTXS
    slabMapped,       \* [CtxIds -> BOOLEAN]: ExecutableSlab is currently mapped RX
    freeGen,          \* 1..(Cardinality(CtxIds) + 1): JIT_FREE_GEN
    retired,          \* subset of CtxIds queued in RETIRED_SLABS
    activeCalls,      \* 0..Cardinality(Workers): ACTIVE_CALLS
    tlsCacheCtx,      \* [Workers -> CtxIds \union {0}]
    tlsCacheGen,      \* [Workers -> 0..(Cardinality(CtxIds) + 1)]
    wState,           \* [Workers -> {"idle", "entered", "miss_lookup", "executing", "exiting"}]
    wTarget,          \* [Workers -> CtxIds \union {0}]
    wObservedGen,     \* [Workers -> 0..(Cardinality(CtxIds) + 1)]
    uafFault,         \* BOOLEAN: executed instructions in an unmapped slab
    staleCacheFault   \* BOOLEAN: TLS cache hit returned an unmapped slab

vars == <<created, liveCtxs, slabMapped, freeGen, retired, activeCalls,
          tlsCacheCtx, tlsCacheGen, wState, wTarget, wObservedGen,
          uafFault, staleCacheFault>>

MaxGen == Cardinality(CtxIds) + 1

TypeOK ==
    /\ created \subseteq CtxIds
    /\ liveCtxs \subseteq created
    /\ slabMapped \in [CtxIds -> BOOLEAN]
    /\ freeGen \in 1..MaxGen
    /\ retired \subseteq created
    /\ activeCalls \in 0..Cardinality(Workers)
    /\ tlsCacheCtx \in [Workers -> (CtxIds \union {0})]
    /\ tlsCacheGen \in [Workers -> 0..MaxGen]
    /\ wState \in [Workers -> {"idle", "entered", "miss_lookup", "executing", "exiting"}]
    /\ wTarget \in [Workers -> (CtxIds \union {0})]
    /\ wObservedGen \in [Workers -> 0..MaxGen]
    /\ uafFault \in BOOLEAN
    /\ staleCacheFault \in BOOLEAN

Init ==
    /\ created = {}
    /\ liveCtxs = {}
    /\ slabMapped = [c \in CtxIds |-> FALSE]
    /\ freeGen = 1
    /\ retired = {}
    /\ activeCalls = 0
    /\ tlsCacheCtx = [w \in Workers |-> 0]
    /\ tlsCacheGen = [w \in Workers |-> 0]
    /\ wState = [w \in Workers |-> "idle"]
    /\ wTarget = [w \in Workers |-> 0]
    /\ wObservedGen = [w \in Workers |-> 0]
    /\ uafFault = FALSE
    /\ staleCacheFault = FALSE

\* `tk_rt_jit_ctx_new` + `tk_rt_jit_fn_finalize`
CtxNew(c) ==
    /\ c \in CtxIds
    /\ c \notin created
    /\ created' = created \union {c}
    /\ liveCtxs' = liveCtxs \union {c}
    /\ slabMapped' = [slabMapped EXCEPT ![c] = TRUE]
    /\ UNCHANGED <<freeGen, retired, activeCalls, tlsCacheCtx, tlsCacheGen,
                   wState, wTarget, wObservedGen, uafFault, staleCacheFault>>

\* `CallGuard::enter` (`ACTIVE_CALLS.fetch_add(1, SeqCst)`) + `JIT_FREE_GEN.load`
CallEnter(w, c) ==
    /\ w \in Workers
    /\ c \in CtxIds
    /\ wState[w] = "idle"
    /\ activeCalls' = activeCalls + 1
    /\ wState' = [wState EXCEPT ![w] = "entered"]
    /\ wTarget' = [wTarget EXCEPT ![w] = c]
    /\ wObservedGen' = [wObservedGen EXCEPT ![w] = freeGen]
    /\ UNCHANGED <<created, liveCtxs, slabMapped, freeGen, retired,
                   tlsCacheCtx, tlsCacheGen, uafFault, staleCacheFault>>

\* `TL_JIT_CACHE` fast path hit
CallCacheHit(w) ==
    /\ w \in Workers
    /\ wState[w] = "entered"
    /\ tlsCacheCtx[w] = wTarget[w]
    /\ tlsCacheGen[w] = wObservedGen[w]
    /\ wState' = [wState EXCEPT ![w] = "executing"]
    /\ staleCacheFault' = (staleCacheFault \/ ~slabMapped[wTarget[w]])
    /\ UNCHANGED <<created, liveCtxs, slabMapped, freeGen, retired, activeCalls,
                   tlsCacheCtx, tlsCacheGen, wTarget, wObservedGen, uafFault>>

\* `ctx_table().lock()` slow path (miss, or cache slot invalidated)
CallCacheMissLock(w) ==
    /\ w \in Workers
    /\ wState[w] = "entered"
    /\ ~(tlsCacheCtx[w] = wTarget[w] /\ tlsCacheGen[w] = wObservedGen[w])
    /\ IF wTarget[w] \in liveCtxs
       THEN /\ wObservedGen' = [wObservedGen EXCEPT ![w] = freeGen]
            /\ wState' = [wState EXCEPT ![w] = "miss_lookup"]
       ELSE /\ wState' = [wState EXCEPT ![w] = "exiting"]
            /\ UNCHANGED wObservedGen
    /\ UNCHANGED <<created, liveCtxs, slabMapped, freeGen, retired, activeCalls,
                   tlsCacheCtx, tlsCacheGen, wTarget, uafFault, staleCacheFault>>

\* Post-unlock `TL_JIT_CACHE` write + jump into compiled code
CallMissPopulateAndExec(w) ==
    /\ w \in Workers
    /\ wState[w] = "miss_lookup"
    /\ tlsCacheCtx' = [tlsCacheCtx EXCEPT ![w] = wTarget[w]]
    /\ tlsCacheGen' = [tlsCacheGen EXCEPT ![w] = wObservedGen[w]]
    /\ wState' = [wState EXCEPT ![w] = "executing"]
    /\ UNCHANGED <<created, liveCtxs, slabMapped, freeGen, retired, activeCalls,
                   wTarget, wObservedGen, uafFault, staleCacheFault>>

\* CPU executing instructions inside `ExecutableSlab`
CallRunCode(w) ==
    /\ w \in Workers
    /\ wState[w] = "executing"
    /\ uafFault' = (uafFault \/ ~slabMapped[wTarget[w]])
    /\ wState' = [wState EXCEPT ![w] = "exiting"]
    /\ UNCHANGED <<created, liveCtxs, slabMapped, freeGen, retired, activeCalls,
                   tlsCacheCtx, tlsCacheGen, wTarget, wObservedGen, staleCacheFault>>

\* `CallGuard::drop` (`ACTIVE_CALLS.fetch_sub(1, SeqCst)`)
CallExit(w) ==
    /\ w \in Workers
    /\ wState[w] = "exiting"
    /\ activeCalls' = activeCalls - 1
    /\ wState' = [wState EXCEPT ![w] = "idle"]
    /\ wTarget' = [wTarget EXCEPT ![w] = 0]
    /\ wObservedGen' = [wObservedGen EXCEPT ![w] = 0]
    /\ UNCHANGED <<created, liveCtxs, slabMapped, freeGen, retired,
                   tlsCacheCtx, tlsCacheGen, uafFault, staleCacheFault>>

\* `tk_rt_jit_ctx_free`: remove under `ctx_table`, bump `JIT_FREE_GEN`, enqueue retired
CtxFree(c) ==
    /\ c \in liveCtxs
    /\ liveCtxs' = liveCtxs \ {c}
    /\ freeGen' = IF BumpFreeGen /\ freeGen < MaxGen THEN freeGen + 1 ELSE freeGen
    /\ IF DeferReclaimOnActive
       THEN /\ retired' = retired \union {c}
            /\ UNCHANGED slabMapped
       ELSE /\ slabMapped' = [slabMapped EXCEPT ![c] = FALSE]
            /\ UNCHANGED retired
    /\ UNCHANGED <<created, activeCalls, tlsCacheCtx, tlsCacheGen,
                   wState, wTarget, wObservedGen, uafFault, staleCacheFault>>

\* `try_reclaim_retired`: under `RETIRED_SLABS` lock, unmap retired slabs iff `ACTIVE_CALLS == 0`
ReclaimRetired ==
    /\ retired # {}
    /\ activeCalls = 0
    /\ slabMapped' = [c \in CtxIds |-> IF c \in retired THEN FALSE ELSE slabMapped[c]]
    /\ retired' = {}
    /\ UNCHANGED <<created, liveCtxs, freeGen, activeCalls, tlsCacheCtx, tlsCacheGen,
                   wState, wTarget, wObservedGen, uafFault, staleCacheFault>>

Next ==
    \/ \E c \in CtxIds : CtxNew(c)
    \/ \E w \in Workers, c \in CtxIds : CallEnter(w, c)
    \/ \E w \in Workers : CallCacheHit(w)
    \/ \E w \in Workers : CallCacheMissLock(w)
    \/ \E w \in Workers : CallMissPopulateAndExec(w)
    \/ \E w \in Workers : CallRunCode(w)
    \/ \E w \in Workers : CallExit(w)
    \/ \E c \in CtxIds : CtxFree(c)
    \/ ReclaimRetired

Spec == Init /\ [][Next]_vars

NoUseAfterFree ==
    /\ ~uafFault
    /\ \A w \in Workers : wState[w] = "executing" => slabMapped[wTarget[w]]

NoStaleCacheHit == ~staleCacheFault

ActiveCallsExact ==
    activeCalls = Cardinality({w \in Workers : wState[w] \in {"entered", "miss_lookup", "executing", "exiting"}})

====
