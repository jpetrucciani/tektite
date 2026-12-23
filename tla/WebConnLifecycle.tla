--------------------------- MODULE WebConnLifecycle ---------------------------
\* Formal model of Tektite's HTTP/1.1 Keep-Alive + epoll(7) connection lifecycle
\* across `web_accept_dispatch`, `web_resp_send`, and `web_conn_close`.
\*
\* Code mapping:
\*   - Accept(c)            -> app_platform_core.rs::next_ready_conn (`l.accept()`)
\*   - ParseWouldBlock(c)   -> parse_req_in_place(WouldBlock) -> park_partial_or_drop
\*   - ParseOk(c)           -> parse_req_in_place(Ok) -> insert_conn -> return cid
\*   - ParseError(c)        -> parse_req_in_place(Error) -> 400/408 + close (never recycle!)
\*   - SendResp(c)          -> web_resp_send / web_resp_asset_conn
\*   - HandlerConnClose(c)  -> web_conn_close(conn) -> recycle_or_drop (re-arms epoll if KA)
\*   - HandlerForgotClose(c)-> models omitting web_conn_close(conn) (reproduces stuck Recv-Q!)
\*   - KeepAliveNextReq(c)  -> epoll_wait EPOLLIN wakes idle keep-alive socket for next request
\*   - SweepStale(c)        -> sweep_stale_conns (evicts >2s partial or >10s idle sockets)
\*
\* Run:
\*   everystate tla/WebConnLifecycle.tla
\*   everystate -config tla/WebConnLifecycleBrokenNoClose.cfg tla/WebConnLifecycle.tla

EXTENDS Integers, FiniteSets

CONSTANTS
    Conns,                \* Set of modeled socket slots (e.g. {c1, c2})
    AlwaysCallConnClose   \* TRUE in fixed server.tek; FALSE in mutation kill

States == {"Free", "Accepted", "ParkedPartial", "Dispatched", "Responded",
           "IdleKeepAlive", "StrandedLeaked", "Closed"}

VARIABLES
    state,          \* [Conns -> States]
    keepAlive,      \* [Conns -> BOOLEAN]
    hadFramingErr,  \* [Conns -> BOOLEAN]
    inEpoll         \* [Conns -> BOOLEAN]

vars == <<state, keepAlive, hadFramingErr, inEpoll>>

TypeOK ==
    /\ state \in [Conns -> States]
    /\ keepAlive \in [Conns -> BOOLEAN]
    /\ hadFramingErr \in [Conns -> BOOLEAN]
    /\ inEpoll \in [Conns -> BOOLEAN]

Init ==
    /\ state = [c \in Conns |-> "Free"]
    /\ keepAlive = [c \in Conns |-> FALSE]
    /\ hadFramingErr = [c \in Conns |-> FALSE]
    /\ inEpoll = [c \in Conns |-> FALSE]

Accept(c) ==
    /\ state[c] \in {"Free", "Closed"}
    /\ state' = [state EXCEPT ![c] = "Accepted"]
    /\ keepAlive' = [keepAlive EXCEPT ![c] = FALSE]
    /\ hadFramingErr' = [hadFramingErr EXCEPT ![c] = FALSE]
    /\ inEpoll' = [inEpoll EXCEPT ![c] = FALSE]

ParseWouldBlock(c) ==
    /\ state[c] = "Accepted"
    /\ state' = [state EXCEPT ![c] = "ParkedPartial"]
    /\ inEpoll' = [inEpoll EXCEPT ![c] = TRUE]
    /\ UNCHANGED <<keepAlive, hadFramingErr>>

WakePartial(c) ==
    /\ state[c] = "ParkedPartial"
    /\ inEpoll[c] = TRUE
    /\ state' = [state EXCEPT ![c] = "Accepted"]
    /\ UNCHANGED <<keepAlive, hadFramingErr, inEpoll>>

ParseOk(c, ka) ==
    /\ state[c] = "Accepted"
    /\ state' = [state EXCEPT ![c] = "Dispatched"]
    /\ keepAlive' = [keepAlive EXCEPT ![c] = ka]
    /\ UNCHANGED <<hadFramingErr, inEpoll>>

ParseError(c) ==
    /\ state[c] = "Accepted"
    /\ state' = [state EXCEPT ![c] = "Closed"]
    /\ keepAlive' = [keepAlive EXCEPT ![c] = FALSE]
    /\ hadFramingErr' = [hadFramingErr EXCEPT ![c] = TRUE]
    /\ inEpoll' = [inEpoll EXCEPT ![c] = FALSE]

SendResp(c) ==
    /\ state[c] = "Dispatched"
    /\ state' = [state EXCEPT ![c] = "Responded"]
    /\ UNCHANGED <<keepAlive, hadFramingErr, inEpoll>>

\* Correct server loop: calls `web_conn_close(conn)` -> `recycle_or_drop`
HandlerConnClose(c) ==
    /\ state[c] = "Responded"
    /\ IF keepAlive[c] /\ ~hadFramingErr[c] THEN
          /\ state' = [state EXCEPT ![c] = "IdleKeepAlive"]
          /\ inEpoll' = [inEpoll EXCEPT ![c] = TRUE]
       ELSE
          /\ state' = [state EXCEPT ![c] = "Closed"]
          /\ inEpoll' = [inEpoll EXCEPT ![c] = FALSE]
    /\ UNCHANGED <<keepAlive, hadFramingErr>>

\* Buggy server loop: omits `web_conn_close(conn)` -> socket stays stranded out of epoll!
HandlerForgotClose(c) ==
    /\ ~AlwaysCallConnClose
    /\ state[c] = "Responded"
    /\ state' = [state EXCEPT ![c] = "StrandedLeaked"]
    /\ UNCHANGED <<keepAlive, hadFramingErr, inEpoll>>

\* Browser reuses Keep-Alive connection for next request (e.g. GET / -> GET /app.wasm)
KeepAliveNextReq(c) ==
    /\ state[c] = "IdleKeepAlive"
    /\ inEpoll[c] = TRUE
    /\ state' = [state EXCEPT ![c] = "Accepted"]
    /\ UNCHANGED <<keepAlive, hadFramingErr, inEpoll>>

\* sweep_stale_conns evicts idle or slowloris partial sockets from epoll
SweepStale(c) ==
    /\ state[c] \in {"IdleKeepAlive", "ParkedPartial"}
    /\ state' = [state EXCEPT ![c] = "Closed"]
    /\ inEpoll' = [inEpoll EXCEPT ![c] = FALSE]
    /\ keepAlive' = [keepAlive EXCEPT ![c] = FALSE]
    /\ UNCHANGED hadFramingErr

Next ==
    \E c \in Conns:
        \/ Accept(c)
        \/ ParseWouldBlock(c)
        \/ WakePartial(c)
        \/ \E ka \in BOOLEAN: ParseOk(c, ka)
        \/ ParseError(c)
        \/ SendResp(c)
        \/ HandlerConnClose(c)
        \/ HandlerForgotClose(c)
        \/ KeepAliveNextReq(c)
        \/ SweepStale(c)

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

\* No connection is ever stranded out of epoll / leaked in CLOSE-WAIT or unread Recv-Q.
NoStrandedKeepAliveLeak == \A c \in Conns: state[c] /= "StrandedLeaked"

\* Every connection parked in epoll is strictly either IdleKeepAlive or ParkedPartial
\* (or already popped into Accepted/Dispatched/Responded while registered).
ClosedNeverInEpoll == \A c \in Conns: (state[c] \in {"Free", "Closed"}) => ~inEpoll[c]

\* Framing errors NEVER get recycled into IdleKeepAlive.
ErrorNeverRecycled == \A c \in Conns: hadFramingErr[c] => (state[c] /= "IdleKeepAlive")

\* Every IdleKeepAlive socket is armed in epoll so reused browser requests never stall!
IdleKeepAliveArmedInEpoll == \A c \in Conns: (state[c] = "IdleKeepAlive") => inEpoll[c]

=============================================================================
