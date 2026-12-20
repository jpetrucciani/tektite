---- MODULE SyncMpmcChannel ----
EXTENDS Naturals, Sequences, FiniteSets

\* Formal model of Tektite's native C11 bounded MPMC channel
\* (`tk_sync_chan_send`, `tk_sync_chan_recv`, `tk_sync_chan_close` in
\* `crates/tektite-codegen-clif/src/c_runtime/sync_closures.h`).
\*
\* Promises checked:
\*   1. BoundedCapacity: ring buffer length never exceeds `Cap`.
\*   2. Conservation: `totalDelivered + Len(buf) = totalSent` at every reachable state.
\*   3. NoSendAfterClose: no producer ever enqueues an item after `closed = TRUE`.
\*   4. NoStrandedWaiterAfterClose: closing the channel wakes EVERY blocked producer
\*      and consumer (caught when `pthread_cond_signal` is mistakenly used instead of
\*      `pthread_cond_broadcast`).

CONSTANTS
    Producers,          \* e.g. {p1, p2}
    Consumers,          \* e.g. {c1, c2}
    Cap,                \* Ring capacity, e.g. 2
    MaxPerProd,         \* Items per producer, e.g. 2
    BroadcastOnClose    \* TRUE in real code (`pthread_cond_broadcast`); FALSE = lost wakeup bug

VARIABLES
    buf,                \* FIFO sequence of items currently in ring
    closed,             \* BOOLEAN
    prodSent,           \* [Producers -> 0..MaxPerProd]
    prodState,          \* [Producers -> {"run", "wait_not_full", "done"}]
    consState,          \* [Consumers -> {"run", "wait_not_empty", "done"}]
    totalSent,          \* Nat
    totalDelivered,     \* Nat
    sentAfterClose      \* BOOLEAN

vars == <<buf, closed, prodSent, prodState, consState, totalSent, totalDelivered, sentAfterClose>>

TypeOK ==
    /\ closed \in BOOLEAN
    /\ prodSent \in [Producers -> 0..MaxPerProd]
    /\ prodState \in [Producers -> {"run", "wait_not_full", "done"}]
    /\ consState \in [Consumers -> {"run", "wait_not_empty", "done"}]
    /\ totalSent \in Nat
    /\ totalDelivered \in Nat
    /\ sentAfterClose \in BOOLEAN

Init ==
    /\ buf = <<>>
    /\ closed = FALSE
    /\ prodSent = [p \in Producers |-> 0]
    /\ prodState = [p \in Producers |-> "run"]
    /\ consState = [c \in Consumers |-> "run"]
    /\ totalSent = 0
    /\ totalDelivered = 0
    /\ sentAfterClose = FALSE

\* Models `tk_sync_chan_send`: under mutex `ch->mu`, either blocks on `not_full`,
\* returns 0 if closed, or enqueues and signals one waiting consumer (`not_empty`).
ProdTrySend(p) ==
    /\ prodState[p] = "run"
    /\ IF prodSent[p] = MaxPerProd
       THEN /\ prodState' = [prodState EXCEPT ![p] = "done"]
            /\ UNCHANGED <<buf, closed, prodSent, consState, totalSent, totalDelivered, sentAfterClose>>
       ELSE IF closed
       THEN /\ prodState' = [prodState EXCEPT ![p] = "done"]
            /\ UNCHANGED <<buf, closed, prodSent, consState, totalSent, totalDelivered, sentAfterClose>>
       ELSE IF Len(buf) >= Cap
       THEN /\ prodState' = [prodState EXCEPT ![p] = "wait_not_full"]
            /\ UNCHANGED <<buf, closed, prodSent, consState, totalSent, totalDelivered, sentAfterClose>>
       ELSE /\ buf' = Append(buf, <<p, prodSent[p] + 1>>)
            /\ prodSent' = [prodSent EXCEPT ![p] = @ + 1]
            /\ totalSent' = totalSent + 1
            /\ sentAfterClose' = (sentAfterClose \/ closed)
            /\ IF \E c \in Consumers : consState[c] = "wait_not_empty"
               THEN \E c \in Consumers :
                        /\ consState[c] = "wait_not_empty"
                        /\ consState' = [consState EXCEPT ![c] = "run"]
               ELSE UNCHANGED consState
            /\ UNCHANGED <<closed, prodState, totalDelivered>>

\* Models `tk_sync_chan_recv`: under mutex `ch->mu`, either blocks on `not_empty`,
\* exits cleanly if closed & empty, or dequeues and signals one waiting producer (`not_full`).
ConsTryRecv(c) ==
    /\ consState[c] = "run"
    /\ IF Len(buf) = 0
       THEN IF closed
            THEN /\ consState' = [consState EXCEPT ![c] = "done"]
                 /\ UNCHANGED <<buf, closed, prodSent, prodState, totalSent, totalDelivered, sentAfterClose>>
            ELSE /\ consState' = [consState EXCEPT ![c] = "wait_not_empty"]
                 /\ UNCHANGED <<buf, closed, prodSent, prodState, totalSent, totalDelivered, sentAfterClose>>
       ELSE /\ buf' = Tail(buf)
            /\ totalDelivered' = totalDelivered + 1
            /\ IF \E p \in Producers : prodState[p] = "wait_not_full"
               THEN \E p \in Producers :
                        /\ prodState[p] = "wait_not_full"
                        /\ prodState' = [prodState EXCEPT ![p] = "run"]
               ELSE UNCHANGED prodState
            /\ UNCHANGED <<closed, prodSent, consState, totalSent, sentAfterClose>>

\* Models `tk_sync_chan_close`: under mutex `ch->mu`, sets `closed = 1` and calls
\* `pthread_cond_broadcast` on both condition variables.
CloseChannel ==
    /\ ~closed
    /\ closed' = TRUE
    /\ IF BroadcastOnClose
       THEN /\ consState' = [c \in Consumers |-> IF consState[c] = "wait_not_empty" THEN "run" ELSE consState[c]]
            /\ prodState' = [p \in Producers |-> IF prodState[p] = "wait_not_full" THEN "run" ELSE prodState[p]]
       ELSE /\ IF \E c \in Consumers : consState[c] = "wait_not_empty"
               THEN \E c \in Consumers :
                        /\ consState[c] = "wait_not_empty"
                        /\ consState' = [consState EXCEPT ![c] = "run"]
               ELSE UNCHANGED consState
            /\ IF \E p \in Producers : prodState[p] = "wait_not_full"
               THEN \E p \in Producers :
                        /\ prodState[p] = "wait_not_full"
                        /\ prodState' = [prodState EXCEPT ![p] = "run"]
               ELSE UNCHANGED prodState
    /\ UNCHANGED <<buf, prodSent, totalSent, totalDelivered, sentAfterClose>>

AllDone ==
    /\ closed
    /\ Len(buf) = 0
    /\ \A p \in Producers : prodState[p] = "done"
    /\ \A c \in Consumers : consState[c] = "done"

TerminalStutter ==
    /\ AllDone
    /\ UNCHANGED vars

Next ==
    \/ \E p \in Producers : ProdTrySend(p)
    \/ \E c \in Consumers : ConsTryRecv(c)
    \/ CloseChannel
    \/ TerminalStutter

Spec == Init /\ [][Next]_vars

BoundedCapacity == Len(buf) <= Cap
Conservation == totalDelivered + Len(buf) = totalSent
NoSendAfterClose == ~sentAfterClose
NoStrandedWaiterAfterClose ==
    closed =>
        /\ (\A c \in Consumers : consState[c] # "wait_not_empty")
        /\ (\A p \in Producers : prodState[p] # "wait_not_full")
====
