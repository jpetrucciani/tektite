---- MODULE NetPollReactor ----
EXTENDS Integers, FiniteSets

\* Formal model of Tektite's lock-free generational `TkPollSlot` event-loop reactor
\* (`tk_net_poll_{new,add,mod,del,wait,free}` in `crates/tektite-codegen-clif/src/c_runtime/buf_arr.h`).
\*
\* Actions map 1-to-1 to C11 functions:
\*   - PollNew             : `tk_net_poll_new` (CAS FREE -> INIT -> LIVE, open epoll/kqueue fd)
\*   - PinStep1(w, g)      : `tk_poll_pin` step 1 (observe LIVE at gen g, `active_ops++`)
\*   - PinConfirm(w)       : `tk_poll_pin` step 2 (re-check `state == (g, LIVE)` after `active_ops++`)
\*   - PollAdd(w, f, tok)  : `tk_net_poll_add` (register/upsert fd -> token while pinned)
\*   - PollDel(w, f)       : `tk_net_poll_del` (unregister fd while pinned)
\*   - PollWaitDeliver(w,f): `tk_net_poll_wait` (deliver ready event for fd while pinned)
\*   - Unpin(w)            : `tk_poll_unpin` (`active_ops--`; if prev==1 and CLOSING, claim & close rfd)
\*   - PollFree(g)         : `tk_net_poll_free` (CAS LIVE -> CLOSING; if active_ops==0, claim & close rfd)
\*
\* Promises checked:
\*   1. NoUseAfterClose     : `rfd` is never closed while any worker holds a confirmed pin.
\*   2. NoDoubleClose       : `rfd` is closed at most once per reactor generation.
\*   3. NoStaleHandleAccept : a previously freed generation handle never confirms a pin after reuse.
\*   4. NoStaleEventDelivery: `net_poll_wait` never delivers a token for an unregistered fd.
\*   5. CleanFreeState      : when the slot returns to FREE, `rfd` is closed and interest set is empty.

CONSTANTS
    Workers,                \* e.g. {"w1", "w2"}
    Fds,                    \* e.g. {1, 2}
    MaxGen,                 \* e.g. 2 (gen 1 -> free/deferred teardown -> reuse at gen 2)
    CheckGenOnPin,          \* TRUE = validate handle generation; FALSE = stale-handle ABA bug
    DeferCloseOnActiveOps,  \* TRUE = defer close when active_ops > 0; FALSE = UAF/close-while-waiting bug
    ClearOnDel              \* TRUE = remove fd from interest set on del; FALSE = stale event delivery bug

VARIABLES
    slotStatus,             \* "FREE" | "LIVE" | "CLOSING"
    slotGen,                \* 1..MaxGen+1 (current slot generation)
    rfdOpen,                \* BOOLEAN: kernel epoll/kqueue fd is currently open
    activeOps,              \* 0..Cardinality(Workers): atomic_ops refcount
    registered,             \* [Fds -> 0..2]: 0 = absent, >0 = registered token
    deletedFds,             \* subset of Fds removed by PollDel since last PollAdd/PollNew
    staleGens,              \* subset of 1..MaxGen: generations whose handles were freed
    closeCount,             \* [1..MaxGen -> 0..2]: number of times rfd was closed for generation g
    wState,                 \* [Workers -> {"idle", "pinning", "pinned", "unpin_reject"}]
    wGen,                   \* [Workers -> 0..MaxGen]: handle generation held by worker
    uafFault,               \* BOOLEAN: rfd accessed while closed or wrong gen
    staleAcceptFault,       \* BOOLEAN: stale handle accepted by PinConfirm
    staleEventFault         \* BOOLEAN: delivered event for unregistered fd

vars == <<slotStatus, slotGen, rfdOpen, activeOps, registered, deletedFds, staleGens, closeCount,
          wState, wGen, uafFault, staleAcceptFault, staleEventFault>>

TypeOK ==
    /\ slotStatus \in {"FREE", "LIVE", "CLOSING"}
    /\ slotGen \in 1..(MaxGen + 1)
    /\ rfdOpen \in BOOLEAN
    /\ activeOps \in 0..Cardinality(Workers)
    /\ registered \in [Fds -> 0..2]
    /\ deletedFds \subseteq Fds
    /\ staleGens \subseteq (1..MaxGen)
    /\ closeCount \in [1..MaxGen -> 0..2]
    /\ wState \in [Workers -> {"idle", "pinning", "pinned", "unpin_reject"}]
    /\ wGen \in [Workers -> 0..MaxGen]
    /\ uafFault \in BOOLEAN
    /\ staleAcceptFault \in BOOLEAN
    /\ staleEventFault \in BOOLEAN

Init ==
    /\ slotStatus = "FREE"
    /\ slotGen = 1
    /\ rfdOpen = FALSE
    /\ activeOps = 0
    /\ registered = [f \in Fds |-> 0]
    /\ deletedFds = {}
    /\ staleGens = {}
    /\ closeCount = [g \in 1..MaxGen |-> 0]
    /\ wState = [w \in Workers |-> "idle"]
    /\ wGen = [w \in Workers |-> 0]
    /\ uafFault = FALSE
    /\ staleAcceptFault = FALSE
    /\ staleEventFault = FALSE

\* `tk_net_poll_new`: claim FREE slot when activeOps == 0, open rfd, publish LIVE
PollNew ==
    /\ slotStatus = "FREE"
    /\ slotGen <= MaxGen
    /\ activeOps = 0
    /\ slotStatus' = "LIVE"
    /\ rfdOpen' = TRUE
    /\ registered' = [f \in Fds |-> 0]
    /\ deletedFds' = {}
    /\ UNCHANGED <<slotGen, activeOps, staleGens, closeCount, wState, wGen,
                   uafFault, staleAcceptFault, staleEventFault>>

\* `tk_poll_pin` step 1: worker holds a handle (either current live gen or a stale freed gen)
\* and increments `active_ops` after initial state check.
PinStep1(w, g) ==
    /\ wState[w] = "idle"
    /\ g \in 1..MaxGen
    /\ \/ (slotStatus = "LIVE" /\ slotGen = g)
       \/ (~CheckGenOnPin /\ slotStatus = "LIVE" /\ g \in staleGens)
    /\ activeOps' = activeOps + 1
    /\ wState' = [wState EXCEPT ![w] = "pinning"]
    /\ wGen' = [wGen EXCEPT ![w] = g]
    /\ UNCHANGED <<slotStatus, slotGen, rfdOpen, registered, deletedFds, staleGens, closeCount,
                   uafFault, staleAcceptFault, staleEventFault>>

\* `tk_poll_pin` step 2: seq_cst re-check of `state == (g, LIVE)` after `active_ops++`.
PinConfirm(w) ==
    /\ wState[w] = "pinning"
    /\ LET g == wGen[w]
           match == IF CheckGenOnPin
                    THEN (slotStatus = "LIVE" /\ slotGen = g)
                    ELSE (slotStatus = "LIVE")
       IN IF match
          THEN /\ wState' = [wState EXCEPT ![w] = "pinned"]
               /\ staleAcceptFault' = (staleAcceptFault \/ (g \in staleGens))
          ELSE /\ wState' = [wState EXCEPT ![w] = "unpin_reject"]
               /\ UNCHANGED staleAcceptFault
    /\ UNCHANGED <<slotStatus, slotGen, rfdOpen, activeOps, registered, deletedFds, staleGens, closeCount,
                   wGen, uafFault, staleEventFault>>

\* `tk_net_poll_add`: register or update fd -> token while pinned
PollAdd(w, f, tok) ==
    /\ wState[w] = "pinned"
    /\ f \in Fds
    /\ tok \in {1, 2}
    /\ uafFault' = (uafFault \/ ~rfdOpen \/ (CheckGenOnPin /\ slotGen # wGen[w]))
    /\ registered' = [registered EXCEPT ![f] = tok]
    /\ deletedFds' = deletedFds \ {f}
    /\ UNCHANGED <<slotStatus, slotGen, rfdOpen, activeOps, staleGens, closeCount,
                   wState, wGen, staleAcceptFault, staleEventFault>>

\* `tk_net_poll_del`: unregister fd while pinned
PollDel(w, f) ==
    /\ wState[w] = "pinned"
    /\ f \in Fds
    /\ registered[f] # 0
    /\ ~(f \in deletedFds)
    /\ uafFault' = (uafFault \/ ~rfdOpen \/ (CheckGenOnPin /\ slotGen # wGen[w]))
    /\ registered' = IF ClearOnDel THEN [registered EXCEPT ![f] = 0] ELSE registered
    /\ deletedFds' = deletedFds \cup {f}
    /\ UNCHANGED <<slotStatus, slotGen, rfdOpen, activeOps, staleGens, closeCount,
                   wState, wGen, staleAcceptFault, staleEventFault>>

\* `tk_net_poll_wait`: deliver a ready event for fd while pinned
PollWaitDeliver(w, f) ==
    /\ wState[w] = "pinned"
    /\ f \in Fds
    /\ registered[f] # 0
    /\ uafFault' = (uafFault \/ ~rfdOpen \/ (CheckGenOnPin /\ slotGen # wGen[w]))
    /\ staleEventFault' = (staleEventFault \/ (f \in deletedFds))
    /\ UNCHANGED <<slotStatus, slotGen, rfdOpen, activeOps, registered, deletedFds, staleGens, closeCount,
                   wState, wGen, staleAcceptFault>>

\* `tk_poll_unpin`: decrement `active_ops`; if last pin (prev == 1) and CLOSING, tear down rfd!
Unpin(w) ==
    /\ wState[w] \in {"pinned", "unpin_reject"}
    /\ activeOps > 0
    /\ LET nextOps == activeOps - 1
           doTeardown == (nextOps = 0 /\ slotStatus = "CLOSING")
       IN /\ activeOps' = nextOps
          /\ wState' = [wState EXCEPT ![w] = "idle"]
          /\ wGen' = [wGen EXCEPT ![w] = 0]
          /\ IF doTeardown
             THEN /\ rfdOpen' = FALSE
                  /\ closeCount' = [closeCount EXCEPT ![slotGen] = closeCount[slotGen] + 1]
                  /\ slotGen' = slotGen + 1
                  /\ slotStatus' = "FREE"
                  /\ registered' = [f \in Fds |-> 0]
                  /\ deletedFds' = {}
             ELSE UNCHANGED <<slotStatus, slotGen, rfdOpen, registered, deletedFds, closeCount>>
    /\ UNCHANGED <<staleGens, uafFault, staleAcceptFault, staleEventFault>>

\* `tk_net_poll_free`: CAS LIVE -> CLOSING; close immediately only if `activeOps == 0` (or broken!).
PollFree(g) ==
    /\ slotStatus = "LIVE"
    /\ slotGen = g
    /\ g \in 1..MaxGen
    /\ staleGens' = staleGens \cup {g}
    /\ IF activeOps = 0 \/ ~DeferCloseOnActiveOps
       THEN /\ rfdOpen' = FALSE
            /\ closeCount' = [closeCount EXCEPT ![g] = closeCount[g] + 1]
            /\ slotGen' = slotGen + 1
            /\ slotStatus' = "FREE"
            /\ registered' = [f \in Fds |-> 0]
            /\ deletedFds' = {}
            /\ uafFault' = (uafFault \/ \E w \in Workers : wState[w] = "pinned")
       ELSE /\ slotStatus' = "CLOSING"
            /\ UNCHANGED <<slotGen, rfdOpen, registered, deletedFds, closeCount, uafFault>>
    /\ UNCHANGED <<activeOps, wState, wGen, staleAcceptFault, staleEventFault>>

\* Terminal stutter once all MaxGen generations have been allocated, freed, and torn down
DoneStutter ==
    /\ slotStatus = "FREE"
    /\ slotGen = MaxGen + 1
    /\ activeOps = 0
    /\ UNCHANGED vars

Next ==
    \/ PollNew
    \/ \E w \in Workers, g \in 1..MaxGen : PinStep1(w, g)
    \/ \E w \in Workers : PinConfirm(w)
    \/ \E w \in Workers, f \in Fds, tok \in {1, 2} : PollAdd(w, f, tok)
    \/ \E w \in Workers, f \in Fds : PollDel(w, f)
    \/ \E w \in Workers, f \in Fds : PollWaitDeliver(w, f)
    \/ \E w \in Workers : Unpin(w)
    \/ \E g \in 1..MaxGen : PollFree(g)
    \/ DoneStutter

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

NoUseAfterClose ==
    /\ ~uafFault
    /\ \A w \in Workers : wState[w] = "pinned" => (rfdOpen /\ (~CheckGenOnPin \/ slotGen = wGen[w]))

NoDoubleClose ==
    \A g \in 1..MaxGen : closeCount[g] <= 1

NoStaleHandleAccept ==
    ~staleAcceptFault

NoStaleEventDelivery ==
    ~staleEventFault

CleanFreeState ==
    slotStatus = "FREE" => (~rfdOpen /\ \A f \in Fds : registered[f] = 0)

ActiveOpsExact ==
    activeOps = Cardinality({w \in Workers : wState[w] # "idle"})

====
