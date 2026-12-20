---- MODULE GenerationalHandleRaii ----
EXTENDS Naturals, FiniteSets

\* Formal model of Tektite's generational handle table (`buf_arr.h`) paired with
\* MIR lexical RAII ownership & container-escape tracking (`crates/tektite-mir/src/lib.rs`).
\*
\* Promises checked:
\*   1. NoUseAfterFree: a handle value from a freed/reallocated slot can NEVER pass
\*      `tk_buf_lookup(h)` (prevents ABA stale-handle dereference).
\*   2. NoPrematureContainerDrop: a handle stored into a container (`smap_set_i64`,
\*      `vec_push`, `arr_push`, `sync_chan_send`) is NEVER prematurely freed by RAII
\*      on lexical scope exit.

CONSTANTS
    Slots,               \* Finite slot indices, e.g. {1, 2}
    MaxGen,              \* Maximum generation bound, e.g. 3
    BumpGenOnFree,       \* TRUE in real code (`tk_buf_free` bumps generation); FALSE = ABA bug
    TrackEscapeOnStore   \* TRUE in real code (`mark_escaped_expr`); FALSE = container UAF bug

VARIABLES
    slotAlive,           \* [Slots -> BOOLEAN]
    slotGen,             \* [Slots -> 1..MaxGen]
    slotEpoch,           \* [Slots -> 0..MaxGen] monotonic true allocation identity
    slotOwner,           \* [Slots -> {"none", "local", "escaped"}]
    inContainer,         \* [Slots -> BOOLEAN] whether a live container holds a reference
    issued,              \* Set of <<slot, gen, epoch>> handles ever created
    uafObserved,         \* TRUE if a stale handle ever passed lookup
    prematureDrop        \* TRUE if RAII freed a slot still referenced by a container

vars == <<slotAlive, slotGen, slotEpoch, slotOwner, inContainer, issued, uafObserved, prematureDrop>>

TypeOK ==
    /\ slotAlive \in [Slots -> BOOLEAN]
    /\ slotGen \in [Slots -> 1..MaxGen]
    /\ slotEpoch \in [Slots -> 0..MaxGen]
    /\ slotOwner \in [Slots -> {"none", "local", "escaped"}]
    /\ inContainer \in [Slots -> BOOLEAN]
    /\ uafObserved \in BOOLEAN
    /\ prematureDrop \in BOOLEAN

Init ==
    /\ slotAlive = [s \in Slots |-> FALSE]
    /\ slotGen = [s \in Slots |-> 1]
    /\ slotEpoch = [s \in Slots |-> 0]
    /\ slotOwner = [s \in Slots |-> "none"]
    /\ inContainer = [s \in Slots |-> FALSE]
    /\ issued = {}
    /\ uafObserved = FALSE
    /\ prematureDrop = FALSE

\* Models `tk_buf_new` / `svec_new` / `smap_new` allocating a free slot for a local binding.
Alloc(s) ==
    /\ ~slotAlive[s]
    /\ slotEpoch[s] < MaxGen
    /\ slotAlive' = [slotAlive EXCEPT ![s] = TRUE]
    /\ slotEpoch' = [slotEpoch EXCEPT ![s] = @ + 1]
    /\ slotOwner' = [slotOwner EXCEPT ![s] = "local"]
    /\ inContainer' = [inContainer EXCEPT ![s] = FALSE]
    /\ issued' = issued \cup {<<s, slotGen[s], slotEpoch[s] + 1>>}
    /\ UNCHANGED <<slotGen, uafObserved, prematureDrop>>

\* Models `smap_set_i64` / `vec_push` / `arr_push` / `sync_chan_send` storing handle `s`.
StoreIntoContainer(s) ==
    /\ slotAlive[s]
    /\ ~inContainer[s]
    /\ inContainer' = [inContainer EXCEPT ![s] = TRUE]
    /\ slotOwner' = IF TrackEscapeOnStore
                    THEN [slotOwner EXCEPT ![s] = "escaped"]
                    ELSE slotOwner
    /\ UNCHANGED <<slotAlive, slotGen, slotEpoch, issued, uafObserved, prematureDrop>>

\* Models MIR RAII `emit_drop_list` dropping any unescaped local handle at scope exit.
RaiiScopeExitDrop(s) ==
    /\ slotAlive[s]
    /\ slotOwner[s] = "local"
    /\ slotAlive' = [slotAlive EXCEPT ![s] = FALSE]
    /\ slotOwner' = [slotOwner EXCEPT ![s] = "none"]
    /\ slotGen' = IF BumpGenOnFree /\ slotGen[s] < MaxGen
                  THEN [slotGen EXCEPT ![s] = @ + 1]
                  ELSE slotGen
    /\ prematureDrop' = (prematureDrop \/ inContainer[s])
    /\ UNCHANGED <<slotEpoch, inContainer, issued, uafObserved>>

\* Models container teardown or explicit `buf_free` / `svec_free` releasing a live handle.
ExplicitFree(s) ==
    /\ slotAlive[s]
    /\ slotAlive' = [slotAlive EXCEPT ![s] = FALSE]
    /\ slotOwner' = [slotOwner EXCEPT ![s] = "none"]
    /\ inContainer' = [inContainer EXCEPT ![s] = FALSE]
    /\ slotGen' = IF BumpGenOnFree /\ slotGen[s] < MaxGen
                  THEN [slotGen EXCEPT ![s] = @ + 1]
                  ELSE slotGen
    /\ UNCHANGED <<slotEpoch, issued, uafObserved, prematureDrop>>

\* Models `tk_buf_lookup(h)` checking `(slotAlive[s] /\ slotGen[s] = g)` for any handle ever issued.
\* If `lookup` succeeds for a handle whose true `epoch` differs from `slotEpoch[s]`, ABA UAF occurred!
Lookup(s, g, ep) ==
    LET lookupOk == slotAlive[s] /\ slotGen[s] = g
        isStale == ep # slotEpoch[s]
    IN
    /\ <<s, g, ep>> \in issued
    /\ uafObserved' = (uafObserved \/ (lookupOk /\ isStale))
    /\ UNCHANGED <<slotAlive, slotGen, slotEpoch, slotOwner, inContainer, issued, prematureDrop>>

Next ==
    \/ \E s \in Slots : Alloc(s)
    \/ \E s \in Slots : StoreIntoContainer(s)
    \/ \E s \in Slots : RaiiScopeExitDrop(s)
    \/ \E s \in Slots : ExplicitFree(s)
    \/ \E s \in Slots, g \in 1..MaxGen, ep \in 1..MaxGen : Lookup(s, g, ep)

Spec == Init /\ [][Next]_vars

NoUseAfterFree == ~uafObserved
NoPrematureContainerDrop == ~prematureDrop
====
