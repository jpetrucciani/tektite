------------------------- MODULE RcuCacheCoherence -------------------------
EXTENDS Naturals

\* Models the generation-stamped lock-free RCU thread-local caches used by:
\*   - StrVec (SVEC_GEN / TL_SVEC_CACHE in coreutils_core.rs)
\*   - StrMap (SMAP_GEN / TL_SMAP_CACHE in http_data_core.rs)
\*   - Global literal slab (STR_SLAB_GEN / TL_GLOBAL_STRS in core_abi.rs)
\*
\* Writer protocol: under RwLock::write(), mutate globalVal AND increment globalGen
\* before releasing the write lock.
\* Reader protocol: load globalGen (Acquire); if cacheGen == globalGen, return cacheVal
\* lock-free; on miss, under RwLock::read(), snapshot (globalGen, globalVal) into cache.

CONSTANTS
    Threads,            \* e.g. {1, 2}
    MaxWrites,          \* e.g. 3
    BumpGenOnWrite      \* TRUE in production, FALSE in mutation-kill

VARIABLES
    globalVal,          \* current committed version number (0..MaxWrites)
    globalGen,          \* AtomicU64 generation counter (1..MaxWrites+1)
    cacheGen,           \* [t \in Threads -> 0..MaxWrites+1] thread-local cached gen
    cacheVal,           \* [t \in Threads -> 0..MaxWrites] thread-local cached value
    lastRead,           \* [t \in Threads -> 0..MaxWrites] last value observed by thread
    ownWrite,           \* [t \in Threads -> 0..MaxWrites] highest value written by thread
    staleHit            \* BOOLEAN: TRUE if a cache hit ever returned a stale value

vars == <<globalVal, globalGen, cacheGen, cacheVal, lastRead, ownWrite, staleHit>>

TypeOK ==
    /\ globalVal \in 0..MaxWrites
    /\ globalGen \in 1..(MaxWrites + 1)
    /\ cacheGen \in [Threads -> 0..(MaxWrites + 1)]
    /\ cacheVal \in [Threads -> 0..MaxWrites]
    /\ lastRead \in [Threads -> 0..MaxWrites]
    /\ ownWrite \in [Threads -> 0..MaxWrites]
    /\ staleHit \in BOOLEAN

Init ==
    /\ globalVal = 0
    /\ globalGen = 1
    /\ cacheGen = [t \in Threads |-> 0]
    /\ cacheVal = [t \in Threads |-> 0]
    /\ lastRead = [t \in Threads |-> 0]
    /\ ownWrite = [t \in Threads |-> 0]
    /\ staleHit = FALSE

\* Writer mutates table under RwLock::write() and bumps GEN inside the lock
WriteUpdate(t) ==
    /\ globalVal < MaxWrites
    /\ LET nextV == globalVal + 1
       IN
       /\ globalVal' = nextV
       /\ globalGen' = IF BumpGenOnWrite THEN globalGen + 1 ELSE globalGen
       /\ ownWrite' = [ownWrite EXCEPT ![t] = nextV]
       /\ UNCHANGED <<cacheGen, cacheVal, lastRead, staleHit>>

\* Reader fast-path: cacheGen[t] == globalGen -> lock-free read from TL cache
ReadCacheHit(t) ==
    /\ cacheGen[t] = globalGen
    /\ LET observed == cacheVal[t]
       IN
       /\ lastRead' = [lastRead EXCEPT ![t] = observed]
       /\ staleHit' = (staleHit \/ observed < globalVal \/ observed < lastRead[t] \/ observed < ownWrite[t])
       /\ UNCHANGED <<globalVal, globalGen, cacheGen, cacheVal, ownWrite>>

\* Reader slow-path: cache miss -> RwLock::read() snapshots (globalGen, globalVal) atomically
ReadCacheMissRefresh(t) ==
    /\ cacheGen[t] /= globalGen
    /\ cacheGen' = [cacheGen EXCEPT ![t] = globalGen]
    /\ cacheVal' = [cacheVal EXCEPT ![t] = globalVal]
    /\ lastRead' = [lastRead EXCEPT ![t] = globalVal]
    /\ UNCHANGED <<globalVal, globalGen, ownWrite, staleHit>>

Next ==
    \/ \E t \in Threads : WriteUpdate(t)
    \/ \E t \in Threads : ReadCacheHit(t)
    \/ \E t \in Threads : ReadCacheMissRefresh(t)

Spec == Init /\ [][Next]_vars

\* PROMISE 1: No cache hit ever observes stale data, violates monotonicity, or misses own write
NoStaleRead == ~staleHit

\* PROMISE 2: Whenever a thread's cached gen matches globalGen, its cached value is exact
CacheExactWhenFresh ==
    \A t \in Threads :
        cacheGen[t] = globalGen => cacheVal[t] = globalVal

=============================================================================
