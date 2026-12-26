---- MODULE StrSlabTlsCache ----
EXTENDS Naturals, FiniteSets

\* Formal model of Tektite's generational `STR_SLAB` + `O(1)` direct-mapped `TL_STR_CACHE`
\* (`crates/tektite-runtime/src/stdlib_abi.rs`).
\*
\* Promises checked:
\*   1. NoStaleRead: a freed or reused handle can NEVER read another string's payload,
\*      even through a thread-local cache after concurrent `str_free` / `str_arena_reset`.
\*   2. BoundedLookupWork: every `with_str(id)` lookup copies at most 1 entry from `STR_SLAB`
\*      (never an O(N) full-table clone on `STR_SLAB_FREE_GEN` bump!).

CONSTANTS
    Slots,               \* Finite slab slots, e.g. {1, 2}
    Threads,             \* Finite reader/writer threads, e.g. {1, 2}
    MaxEpoch,            \* Maximum generational epoch bound, e.g. 3
    DirectMappedCache,   \* TRUE = O(1) per-slot TLS cache; FALSE = 0.2.2-0.3.1 O(N) full-slab copy bug
    BumpEpochOnFree      \* TRUE = bump slot epoch on free/reset; FALSE = ABA stale-read bug

VARIABLES
    slabAlive,           \* [Slots -> BOOLEAN]
    slabEpoch,           \* [Slots -> 1..MaxEpoch]
    slabTrueId,          \* [Slots -> 0..MaxEpoch] true logical allocation identity
    freeGen,             \* Monotonic `STR_SLAB_FREE_GEN` counter
    cacheGen,            \* [Threads -> [Slots -> Nat]] cached `free_gen` per slot
    cacheEpoch,          \* [Threads -> [Slots -> 0..MaxEpoch]]
    cacheTrueId,         \* [Threads -> [Slots -> 0..MaxEpoch]]
    issued,              \* Set of <<slot, epoch, trueId>> handles ever issued
    staleRead,           \* TRUE if any lookup returned a wrong payload
    lastLookupWork       \* Number of slab slots copied on the last lookup

vars == <<slabAlive, slabEpoch, slabTrueId, freeGen, cacheGen, cacheEpoch, cacheTrueId, issued, staleRead, lastLookupWork>>

TypeOK ==
    /\ slabAlive \in [Slots -> BOOLEAN]
    /\ slabEpoch \in [Slots -> 1..MaxEpoch]
    /\ slabTrueId \in [Slots -> 0..MaxEpoch]
    /\ freeGen \in 1..(MaxEpoch * Cardinality(Slots) + 2)
    /\ staleRead \in BOOLEAN
    /\ lastLookupWork \in 0..Cardinality(Slots)

Init ==
    /\ slabAlive = [s \in Slots |-> FALSE]
    /\ slabEpoch = [s \in Slots |-> 1]
    /\ slabTrueId = [s \in Slots |-> 0]
    /\ freeGen = 1
    /\ cacheGen = [th \in Threads |-> [s \in Slots |-> 0]]
    /\ cacheEpoch = [th \in Threads |-> [s \in Slots |-> 0]]
    /\ cacheTrueId = [th \in Threads |-> [s \in Slots |-> 0]]
    /\ issued = {}
    /\ staleRead = FALSE
    /\ lastLookupWork = 0

\* Models `insert_str_static_arc` allocating or reusing free slot `s`.
AllocStr(s) ==
    /\ ~slabAlive[s]
    /\ slabTrueId[s] < MaxEpoch
    /\ slabAlive' = [slabAlive EXCEPT ![s] = TRUE]
    /\ slabTrueId' = [slabTrueId EXCEPT ![s] = @ + 1]
    /\ issued' = issued \cup {<<s, slabEpoch[s], slabTrueId[s] + 1>>}
    /\ UNCHANGED <<slabEpoch, freeGen, cacheGen, cacheEpoch, cacheTrueId, staleRead, lastLookupWork>>

\* Models `tk_rt_str_free` / `tk_rt_str_arena_reset` freeing live slot `s` and bumping `STR_SLAB_FREE_GEN`.
FreeStr(s) ==
    /\ slabAlive[s]
    /\ freeGen < MaxEpoch * Cardinality(Slots) + 1
    /\ slabAlive' = [slabAlive EXCEPT ![s] = FALSE]
    /\ slabEpoch' = IF BumpEpochOnFree /\ slabEpoch[s] < MaxEpoch
                    THEN [slabEpoch EXCEPT ![s] = @ + 1]
                    ELSE slabEpoch
    /\ freeGen' = freeGen + 1
    /\ UNCHANGED <<slabTrueId, cacheGen, cacheEpoch, cacheTrueId, issued, staleRead, lastLookupWork>>

\* Models `with_str(id)` on thread `th` looking up an issued handle `<<s, ep, tid>>`.
LookupStr(th, s, ep, tid) ==
    /\ <<s, ep, tid>> \in issued
    /\ IF cacheGen[th][s] = freeGen /\ cacheEpoch[th][s] = ep /\ cacheTrueId[th][s] > 0
       THEN \* O(1) TLS cache hit!
            /\ staleRead' = (staleRead \/ cacheTrueId[th][s] # tid \/ ~slabAlive[s] \/ slabTrueId[s] # tid)
            /\ lastLookupWork' = 0
            /\ UNCHANGED <<slabAlive, slabEpoch, slabTrueId, freeGen, cacheGen, cacheEpoch, cacheTrueId, issued>>
       ELSE \* TLS cache miss -> read from `STR_SLAB`
            IF DirectMappedCache
            THEN \* O(1): fetch ONLY slot `s` from `STR_SLAB`!
                 LET ok == slabAlive[s] /\ slabEpoch[s] = ep
                 IN /\ lastLookupWork' = 1
                    /\ staleRead' = (staleRead \/ (ok /\ slabTrueId[s] # tid))
                    /\ IF ok
                       THEN /\ cacheGen' = [cacheGen EXCEPT ![th][s] = freeGen]
                            /\ cacheEpoch' = [cacheEpoch EXCEPT ![th][s] = ep]
                            /\ cacheTrueId' = [cacheTrueId EXCEPT ![th][s] = slabTrueId[s]]
                       ELSE UNCHANGED <<cacheGen, cacheEpoch, cacheTrueId>>
                    /\ UNCHANGED <<slabAlive, slabEpoch, slabTrueId, freeGen, issued>>
            ELSE \* Broken 0.2.2-0.3.1 behavior: copy ALL `Cardinality(Slots)` entries on every `freeGen` bump!
                 LET ok == slabAlive[s] /\ slabEpoch[s] = ep
                 IN /\ lastLookupWork' = Cardinality(Slots)
                    /\ staleRead' = (staleRead \/ (ok /\ slabTrueId[s] # tid))
                    /\ cacheGen' = [cacheGen EXCEPT ![th] = [k \in Slots |-> freeGen]]
                    /\ cacheEpoch' = [cacheEpoch EXCEPT ![th] = [k \in Slots |-> IF slabAlive[k] THEN slabEpoch[k] ELSE 0]]
                    /\ cacheTrueId' = [cacheTrueId EXCEPT ![th] = [k \in Slots |-> IF slabAlive[k] THEN slabTrueId[k] ELSE 0]]
                    /\ UNCHANGED <<slabAlive, slabEpoch, slabTrueId, freeGen, issued>>

Next ==
    \/ \E s \in Slots : AllocStr(s) \/ FreeStr(s)
    \/ \E th \in Threads, h \in issued : LookupStr(th, h[1], h[2], h[3])

Spec == Init /\ [][Next]_vars

NoStaleRead == ~staleRead
BoundedLookupWork == lastLookupWork <= 1
====
