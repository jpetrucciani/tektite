------------------------- MODULE EpollWorkerBalancer -------------------------
EXTENDS Naturals, Sequences, FiniteSets

\* Models the Linux epoll(7) + eventfd(2) least-loaded worker connection balancer
\* in crates/tektite-runtime-core/src/app_platform_core.rs:
\*   - Acceptor thread: picks worker with min(active_conns), increments active_conns,
\*     pushes fd into worker's handoff queue, and signals eventfd.
\*   - Worker threads: drain handoff queue into live_fds on eventfd wakeup, serve
\*     HTTP/1.1 Keep-Alive requests, and decrement active_conns via RAII ActiveConn Drop.
\*   - Sticky SIGINT/SIGTERM: sets shutting_down so all workers observe shutdown cleanly.

CONSTANTS
    Workers,            \* e.g. {1, 2}
    MaxConns,           \* max total connections accepted (bounds state space)
    DropGuardEnabled    \* TRUE in production (RAII Drop), FALSE in mutation-kill

VARIABLES
    nextConn,           \* next connection ID to accept (1..MaxConns+1)
    activeConns,        \* [w \in Workers -> Nat] atomic load counter
    handoffQ,           \* [w \in Workers -> Seq(1..MaxConns)] pending handoffs
    eventfdPending,     \* [w \in Workers -> BOOLEAN] wakeup pending on eventfd
    liveFds,            \* [w \in Workers -> SUBSET (1..MaxConns)] active epoll fds
    shuttingDown        \* BOOLEAN sticky shutdown flag

vars == <<nextConn, activeConns, handoffQ, eventfdPending, liveFds, shuttingDown>>

ConnIds == 1..MaxConns

TypeOK ==
    /\ nextConn \in 1..(MaxConns + 1)
    /\ activeConns \in [Workers -> 0..MaxConns]
    /\ handoffQ \in [Workers -> Seq(ConnIds)]
    /\ eventfdPending \in [Workers -> BOOLEAN]
    /\ liveFds \in [Workers -> SUBSET ConnIds]
    /\ shuttingDown \in BOOLEAN

Init ==
    /\ nextConn = 1
    /\ activeConns = [w \in Workers |-> 0]
    /\ handoffQ = [w \in Workers |-> <<>>]
    /\ eventfdPending = [w \in Workers |-> FALSE]
    /\ liveFds = [w \in Workers |-> {}]
    /\ shuttingDown = FALSE

\* Helper: worker w has the minimum activeConns across all workers
IsLeastLoaded(w) ==
    \A u \in Workers : activeConns[w] <= activeConns[u]

\* Acceptor: epoll_accept_and_handoff()
AcceptAndHandoff(w) ==
    /\ ~shuttingDown
    /\ nextConn <= MaxConns
    /\ IsLeastLoaded(w)
    /\ activeConns' = [activeConns EXCEPT ![w] = @ + 1]
    /\ handoffQ' = [handoffQ EXCEPT ![w] = Append(@, nextConn)]
    /\ eventfdPending' = [eventfdPending EXCEPT ![w] = TRUE]
    /\ nextConn' = nextConn + 1
    /\ UNCHANGED <<liveFds, shuttingDown>>

\* Worker: drain_handoff_queue() triggered by eventfd(2) wakeup
WorkerDrainHandoff(w) ==
    /\ eventfdPending[w]
    /\ Len(handoffQ[w]) > 0
    /\ LET fd == Head(handoffQ[w])
           rest == Tail(handoffQ[w])
       IN
       /\ liveFds' = [liveFds EXCEPT ![w] = @ \union {fd}]
       /\ handoffQ' = [handoffQ EXCEPT ![w] = rest]
       /\ eventfdPending' = [eventfdPending EXCEPT ![w] = (Len(rest) > 0)]
    /\ UNCHANGED <<nextConn, activeConns, shuttingDown>>

\* Worker: connection EOF/error -> ActiveConn Drop decrements active_conns
WorkerCloseConn(w, fd) ==
    /\ fd \in liveFds[w]
    /\ liveFds' = [liveFds EXCEPT ![w] = @ \ {fd}]
    /\ activeConns' =
        IF DropGuardEnabled
        THEN [activeConns EXCEPT ![w] = @ - 1]
        ELSE activeConns
    /\ UNCHANGED <<nextConn, handoffQ, eventfdPending, shuttingDown>>

\* Sticky SIGINT/SIGTERM signal delivery (poll_signal in linux_sys.rs)
SignalShutdown ==
    /\ ~shuttingDown
    /\ shuttingDown' = TRUE
    /\ UNCHANGED <<nextConn, activeConns, handoffQ, eventfdPending, liveFds>>

\* Terminal idle step once shut down and all queues/fds drained
Done ==
    /\ shuttingDown
    /\ \A w \in Workers : handoffQ[w] = <<>> /\ liveFds[w] = {}
    /\ UNCHANGED vars

Next ==
    \/ \E w \in Workers : AcceptAndHandoff(w)
    \/ \E w \in Workers : WorkerDrainHandoff(w)
    \/ \E w \in Workers : \E fd \in liveFds[w] : WorkerCloseConn(w, fd)
    \/ SignalShutdown
    \/ Done

Spec == Init /\ [][Next]_vars

\* PROMISE 1: Atomic load counter ALWAYS equals real queued + live fds (no leak!)
ActiveConnsExact ==
    \A w \in Workers :
        activeConns[w] = Cardinality(liveFds[w]) + Len(handoffQ[w])

\* PROMISE 2: No connection fd is ever owned by two workers at once
NoDuplicateOwnership ==
    \A w1, w2 \in Workers :
        w1 /= w2 => (liveFds[w1] \intersect liveFds[w2] = {})

\* PROMISE 3: Whenever a worker has queued handoffs, eventfd wakeup is armed (no lost wakeup!)
NoLostWakeup ==
    \A w \in Workers :
        Len(handoffQ[w]) > 0 => eventfdPending[w]

=============================================================================
