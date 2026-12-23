--------------------------- MODULE WasmOfflineSync ---------------------------
\* Formal model of Tektite's offline-first WASM durable outbox sync, idempotency
\* deduplication, auth-error retry halting, and monotonic GET staleness guard.
\*
\* Code mapping:
\*   - QueueMutation   -> dom_core.rs::dom_boot_js::dom_queue_sync (localStorage outbox + idempotency key)
\*   - SendOutboxHead  -> dom_core.rs::dom_boot_js::flushOutbox (POST with X-Idempotency-Key + X-CSRF-Token)
\*   - ServerCommit    -> examples/57/server.tek::api_notes_post (`seen_idem` map dedup)
\*   - ReceiveAck      -> flushOutbox 2xx branch (`box.shift(); saveBox(box)`)
\*   - LoseAckOrTimeout-> AbortController timeout / dropped reply (retry keeps item in outbox)
\*   - ServerRejectAuth-> 401/403 non-retryable branch (`authHalted = TRUE`, stops retry storm)
\*   - ReAuth          -> POST /api/login + on_csrf_reply (`dom_sync_now()` resumes flushing)
\*   - StartGet / DeliverGet -> dom_fetch monotonic `fgen[url]` generation guard
\*
\* Run:
\*   everystate tla/WasmOfflineSync.tla
\*   everystate -config tla/WasmOfflineSyncBrokenNoIdempotency.cfg tla/WasmOfflineSync.tla
\*   everystate -config tla/WasmOfflineSyncBrokenNoGenGuard.cfg tla/WasmOfflineSync.tla

EXTENDS Integers, Sequences

CONSTANTS
    MaxMutations,        \* Total logical mutations queued (e.g. 2)
    MaxGets,             \* Total concurrent GET reads issued (e.g. 2)
    EnforceIdempotency,  \* TRUE in server.tek (`seen_idem`); FALSE in mutation kill 1
    EnforceGenGuard      \* TRUE in dom_boot_js (`fgen[url]`); FALSE in mutation kill 2

VARIABLES
    online,              \* Browser connectivity (TRUE/FALSE)
    authed,              \* Whether session cookie + CSRF are currently valid
    authHalted,          \* TRUE when 401/403 stopped outbox retries until ReAuth
    nextMutId,           \* Next monotonic mutation / idempotency key (1..MaxMutations+1)
    outbox,              \* Durable localStorage FIFO queue of unacked mutation IDs
    inFlightMut,         \* 0 = none, else mutation ID currently in-flight over HTTP
    inFlightReply,       \* "None" | "Ack" | "AuthErr" | "NetErr"
    serverCommits,       \* Function [1..MaxMutations -> 0..2]: count of commits per idempotency key
    getGen,              \* Monotonic client GET generation counter (0..MaxGets)
    inFlightGets,        \* Set of GET generation numbers still in transit on spotty network
    appliedGetGen,       \* Highest GET generation applied to DOM (0..MaxGets)
    staleReadApplied,    \* TRUE if an older GET response overwrote a newer appliedGetGen
    rejectedMuts         \* Set of mutation IDs explicitly rejected as non-retryable 400/403/413

vars == <<online, authed, authHalted, nextMutId, outbox, inFlightMut, inFlightReply,
          serverCommits, getGen, inFlightGets, appliedGetGen, staleReadApplied, rejectedMuts>>

MutIds == 1..MaxMutations

TypeOK ==
    /\ online \in BOOLEAN
    /\ authed \in BOOLEAN
    /\ authHalted \in BOOLEAN
    /\ nextMutId \in 1..(MaxMutations + 1)
    /\ Len(outbox) <= MaxMutations
    /\ \A i \in 1..Len(outbox): outbox[i] \in MutIds
    /\ inFlightMut \in (0..MaxMutations)
    /\ inFlightReply \in {"None", "Ack", "AuthErr", "BadReqErr", "NetErr"}
    /\ serverCommits \in [MutIds -> 0..2]
    /\ getGen \in 0..MaxGets
    /\ inFlightGets \subseteq (1..MaxGets)
    /\ appliedGetGen \in 0..MaxGets
    /\ staleReadApplied \in BOOLEAN
    /\ rejectedMuts \subseteq MutIds

Init ==
    /\ online = TRUE
    /\ authed = TRUE
    /\ authHalted = FALSE
    /\ nextMutId = 1
    /\ outbox = <<>>
    /\ inFlightMut = 0
    /\ inFlightReply = "None"
    /\ serverCommits = [m \in MutIds |-> 0]
    /\ getGen = 0
    /\ inFlightGets = {}
    /\ appliedGetGen = 0
    /\ staleReadApplied = FALSE
    /\ rejectedMuts = {}

\* Network connectivity transitions (spotty Wi-Fi / tunnel / airplane mode)
GoOffline ==
    /\ online = TRUE
    /\ online' = FALSE
    /\ UNCHANGED <<authed, authHalted, nextMutId, outbox, inFlightMut, inFlightReply,
                   serverCommits, getGen, inFlightGets, appliedGetGen, staleReadApplied, rejectedMuts>>

GoOnline ==
    /\ online = FALSE
    /\ online' = TRUE
    /\ UNCHANGED <<authed, authHalted, nextMutId, outbox, inFlightMut, inFlightReply,
                   serverCommits, getGen, inFlightGets, appliedGetGen, staleReadApplied, rejectedMuts>>

\* Session expiry / logout revoking credentials
ExpireAuth ==
    /\ authed = TRUE
    /\ authed' = FALSE
    /\ UNCHANGED <<online, authHalted, nextMutId, outbox, inFlightMut, inFlightReply,
                   serverCommits, getGen, inFlightGets, appliedGetGen, staleReadApplied, rejectedMuts>>

\* User signs back in (`on_login_reply` -> `on_csrf_reply` -> `dom_sync_now()`)
ReAuth ==
    /\ authed = FALSE
    /\ authed' = TRUE
    /\ authHalted' = FALSE
    /\ UNCHANGED <<online, nextMutId, outbox, inFlightMut, inFlightReply,
                   serverCommits, getGen, inFlightGets, appliedGetGen, staleReadApplied, rejectedMuts>>

\* Optimistic local mutation queued into durable localStorage outbox (works offline!)
QueueMutation ==
    /\ nextMutId <= MaxMutations
    /\ outbox' = Append(outbox, nextMutId)
    /\ nextMutId' = nextMutId + 1
    /\ UNCHANGED <<online, authed, authHalted, inFlightMut, inFlightReply,
                   serverCommits, getGen, inFlightGets, appliedGetGen, staleReadApplied, rejectedMuts>>

\* flushOutbox sends head of durable outbox with X-Idempotency-Key (single-flight lock)
SendOutboxHead ==
    /\ online = TRUE
    /\ ~authHalted
    /\ Len(outbox) > 0
    /\ inFlightMut = 0
    /\ inFlightMut' = Head(outbox)
    /\ inFlightReply' = "None"
    /\ UNCHANGED <<online, authed, authHalted, nextMutId, outbox,
                   serverCommits, getGen, inFlightGets, appliedGetGen, staleReadApplied, rejectedMuts>>

\* Server handles POST /api/notes: checks auth (401), payload bounds (413/4xx), then idempotency key
ServerHandleWrite ==
    /\ inFlightMut > 0
    /\ inFlightReply = "None"
    /\ IF ~authed THEN
          /\ inFlightReply' = "AuthErr"
          /\ UNCHANGED serverCommits
       ELSE
          \/ (/\ inFlightReply' = "BadReqErr"
              /\ serverCommits[inFlightMut] = 0
              /\ UNCHANGED serverCommits)
          \/ (/\ inFlightReply' = "Ack"
              /\ serverCommits' =
                   IF EnforceIdempotency /\ serverCommits[inFlightMut] >= 1 THEN
                      serverCommits
                   ELSE IF serverCommits[inFlightMut] < 2 THEN
                      [serverCommits EXCEPT ![inFlightMut] = @ + 1]
                   ELSE
                      serverCommits)
    /\ UNCHANGED <<online, authed, authHalted, nextMutId, outbox, inFlightMut,
                   getGen, inFlightGets, appliedGetGen, staleReadApplied, rejectedMuts>>

\* Network drops request OR drops 2xx ACK after server committed (triggers retry!)
LoseWriteOrAck ==
    /\ inFlightMut > 0
    /\ inFlightReply \in {"None", "Ack"}
    /\ inFlightMut' = 0
    /\ inFlightReply' = "None"
    /\ UNCHANGED <<online, authed, authHalted, nextMutId, outbox,
                   serverCommits, getGen, inFlightGets, appliedGetGen, staleReadApplied, rejectedMuts>>

\* Client receives 2xx ACK: pops item from durable outbox
ReceiveWriteAck ==
    /\ inFlightMut > 0
    /\ inFlightReply = "Ack"
    /\ Len(outbox) > 0
    /\ Head(outbox) = inFlightMut
    /\ outbox' = Tail(outbox)
    /\ inFlightMut' = 0
    /\ inFlightReply' = "None"
    /\ UNCHANGED <<online, authed, authHalted, nextMutId,
                   serverCommits, getGen, inFlightGets, appliedGetGen, staleReadApplied, rejectedMuts>>

\* Client receives 401: halts outbox retry storm while preserving durable outbox item for ReAuth
ReceiveAuthErr ==
    /\ inFlightMut > 0
    /\ inFlightReply = "AuthErr"
    /\ authHalted' = TRUE
    /\ inFlightMut' = 0
    /\ inFlightReply' = "None"
    /\ UNCHANGED <<online, authed, nextMutId, outbox,
                   serverCommits, getGen, inFlightGets, appliedGetGen, staleReadApplied, rejectedMuts>>

\* Client receives permanent 400/403/413 poison-pill rejection: drops item so later valid writes progress
ReceiveBadReqDrop ==
    /\ inFlightMut > 0
    /\ inFlightReply = "BadReqErr"
    /\ Len(outbox) > 0
    /\ Head(outbox) = inFlightMut
    /\ outbox' = Tail(outbox)
    /\ rejectedMuts' = rejectedMuts \cup {inFlightMut}
    /\ inFlightMut' = 0
    /\ inFlightReply' = "None"
    /\ UNCHANGED <<online, authed, authHalted, nextMutId,
                   serverCommits, getGen, inFlightGets, appliedGetGen, staleReadApplied>>

\* dom_fetch starts a GET with monotonic generation `getGen + 1`
StartGet ==
    /\ getGen < MaxGets
    /\ getGen' = getGen + 1
    /\ inFlightGets' = inFlightGets \cup {getGen + 1}
    /\ UNCHANGED <<online, authed, authHalted, nextMutId, outbox, inFlightMut, inFlightReply,
                   serverCommits, appliedGetGen, staleReadApplied, rejectedMuts>>

\* Any in-flight GET can arrive in arbitrary order on spotty networks!
DeliverGet(g) ==
    /\ g \in inFlightGets
    /\ inFlightGets' = inFlightGets \ {g}
    /\ IF EnforceGenGuard /\ g /= getGen THEN
          \* Stale response dropped by `if (fgen[url] !== g) return;`
          UNCHANGED <<appliedGetGen, staleReadApplied>>
       ELSE
          /\ staleReadApplied' = (staleReadApplied \/ (g < appliedGetGen))
          /\ appliedGetGen' = g
    /\ UNCHANGED <<online, authed, authHalted, nextMutId, outbox, inFlightMut, inFlightReply,
                   serverCommits, getGen, rejectedMuts>>

Next ==
    \/ GoOffline
    \/ GoOnline
    \/ ExpireAuth
    \/ ReAuth
    \/ QueueMutation
    \/ SendOutboxHead
    \/ ServerHandleWrite
    \/ LoseWriteOrAck
    \/ ReceiveWriteAck
    \/ ReceiveAuthErr
    \/ ReceiveBadReqDrop
    \/ StartGet
    \/ \E g \in inFlightGets: DeliverGet(g)

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

\* Every logical mutation commits at most once on the server even under arbitrary retries & lost ACKs.
NoDuplicateServerCommit == \A m \in MutIds: serverCommits[m] <= 1

\* An older slow GET response NEVER overwrites a newer applied GET state.
NoStaleReadOverwrite == ~staleReadApplied

\* No mutation is ever popped from the durable outbox unless committed by server OR explicitly rejected (4xx).
OutboxDurableUntilAck ==
    \A m \in MutIds:
        (m < nextMutId /\ \A i \in 1..Len(outbox): outbox[i] /= m) =>
            (serverCommits[m] >= 1 \/ m \in rejectedMuts)

\* When halted on 401/403, no new outbox request is sent until ReAuth clears authHalted.
AuthErrorHaltsRetry == authHalted => (inFlightMut = 0)

=============================================================================
