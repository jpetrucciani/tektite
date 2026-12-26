---- MODULE LockFreeAtomicSlab ----
EXTENDS Naturals, FiniteSets

\* Formal model of Tektite's lock-free 64-byte cache-line-padded `TkAtomicSlot`
\* generational slab (`crates/tektite-codegen-clif/src/c_runtime/sync_closures.h`).
\*
\* Promises checked:
\*   1. GenParityInvariant: every live slot has an odd generation, and every
\*      freed slot has an even (or 0) generation.
\*   2. NoStaleHandleLookup: once `tk_atomic_free(h)` retires a handle, neither
\*      that handle nor a reused slot's old handle can EVER pass `tk_atomic_lookup`.

CONSTANTS
    Slots,            \* e.g. {1, 2}
    MaxGen,           \* e.g. 7
    BumpGenOnFree,    \* TRUE = dead_gen = gen + 1 (even); FALSE = ABA bug
    RequireOddGen     \* TRUE = lookup rejects even gen; FALSE = stale-read bug

VARIABLES
    slotAlive,        \* [Slots -> BOOLEAN]
    slotGen,          \* [Slots -> 0..MaxGen]
    slotAllocId,      \* [Slots -> 0..MaxGen] true logical allocation id
    issued,           \* Set of <<slot, gen, allocId>> handles ever issued
    staleHit          \* TRUE if any lookup matched a freed or reused allocation

vars == <<slotAlive, slotGen, slotAllocId, issued, staleHit>>

IsOdd(g) == (g % 2) = 1

TypeOK ==
    /\ slotAlive \in [Slots -> BOOLEAN]
    /\ slotGen \in [Slots -> 0..MaxGen]
    /\ slotAllocId \in [Slots -> 0..MaxGen]
    /\ staleHit \in BOOLEAN

Init ==
    /\ slotAlive = [s \in Slots |-> FALSE]
    /\ slotGen = [s \in Slots |-> 0]
    /\ slotAllocId = [s \in Slots |-> 0]
    /\ issued = {}
    /\ staleHit = FALSE

NextOdd(g) ==
    IF g = 0 THEN 1
    ELSE IF ((g + 1) % 2) = 1 THEN g + 1
    ELSE g + 2

\* Models `tk_atomic_new(init)` allocating or recycling slot `s`.
AtomicNew(s) ==
    /\ ~slotAlive[s]
    /\ LET ng == IF BumpGenOnFree THEN NextOdd(slotGen[s]) ELSE IF slotGen[s] = 0 THEN 1 ELSE slotGen[s]
       IN /\ ng <= MaxGen
          /\ slotAllocId[s] < MaxGen
          /\ slotAlive' = [slotAlive EXCEPT ![s] = TRUE]
          /\ slotGen' = [slotGen EXCEPT ![s] = ng]
          /\ slotAllocId' = [slotAllocId EXCEPT ![s] = @ + 1]
          /\ issued' = issued \cup {<<s, ng, slotAllocId[s] + 1>>}
          /\ UNCHANGED staleHit

\* Models `tk_atomic_free(h)` retiring live slot `s`.
AtomicFree(s) ==
    /\ slotAlive[s]
    /\ LET dg == IF BumpGenOnFree THEN slotGen[s] + 1 ELSE slotGen[s]
       IN /\ dg <= MaxGen
          /\ slotAlive' = [slotAlive EXCEPT ![s] = FALSE]
          /\ slotGen' = [slotGen EXCEPT ![s] = dg]
          /\ UNCHANGED <<slotAllocId, issued, staleHit>>

\* Models lock-free `tk_atomic_lookup(h)` checking an arbitrary issued handle `<<s, g, aid>>`.
AtomicLookup(s, g, aid) ==
    /\ <<s, g, aid>> \in issued
    /\ LET passed ==
            IF RequireOddGen
            THEN IsOdd(g) /\ slotGen[s] = g
            ELSE slotGen[s] = g \/ (~slotAlive[s] /\ slotGen[s] = g + 1)
       IN /\ staleHit' = (staleHit \/ (passed /\ (~slotAlive[s] \/ slotAllocId[s] # aid)))
          /\ UNCHANGED <<slotAlive, slotGen, slotAllocId, issued>>

Next ==
    \/ \E s \in Slots : AtomicNew(s) \/ AtomicFree(s)
    \/ \E h \in issued : AtomicLookup(h[1], h[2], h[3])

Spec == Init /\ [][Next]_vars

GenParityInvariant ==
    \A s \in Slots :
        IF slotAlive[s] THEN IsOdd(slotGen[s])
        ELSE ~BumpGenOnFree \/ ~IsOdd(slotGen[s])

NoStaleHandleLookup == ~staleHit
====
