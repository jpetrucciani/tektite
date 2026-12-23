------------------------ MODULE WebHubSseFanout ------------------------
\* Formal model of Tektite's non-blocking Pub/Sub SSE Hub (`web_sse_subscribe`,
\* `web_hub_publish`) in `crates/tektite-runtime-core/src/app_platform_core.rs`.
\*
\* Code mapping:
\*   - Subscribe(c)       -> app_platform_core.rs::web_sse_subscribe
\*   - Publish(t)         -> app_platform_core.rs::web_hub_publish
\*   - Flush(c)           -> app_platform_core.rs::try_flush_hub_client
\*   - PeerDisconnect(c)  -> app_platform_core.rs::probe_hub_client_alive + remove_client
\*
\* Run:
\*   everystate tla/WebHubSseFanout.tla
\*   everystate -config tla/WebHubSseFanoutBrokenCrossTopicLeak.cfg tla/WebHubSseFanout.tla
\*   everystate -config tla/WebHubSseFanoutBrokenNoBackpressureEvict.cfg tla/WebHubSseFanout.tla

EXTENDS Integers, FiniteSets

CONSTANTS
    MaxQueue,                 \* 2 (represents MAX_HUB_CLIENT_QUEUE = 64 KiB)
    EnforceTopicIsolation,    \* TRUE in web_hub_publish; FALSE in mutation kill 1
    EnforceBackpressureEvict  \* TRUE in web_hub_publish; FALSE in mutation kill 2

Clients == {"c_alice", "c_bob", "c_admin"}
Topics  == {"user:alice", "user:bob", "role:admin"}

AuthTopic(c) ==
    IF c = "c_alice" THEN "user:alice"
    ELSE IF c = "c_bob" THEN "user:bob"
    ELSE "role:admin"

VARIABLES
    state,           \* [Clients -> {"disconnected", "connected", "evicted"}]
    qLen,            \* [Clients -> 0..(MaxQueue + 1)]
    crossTopicLeak,  \* TRUE if any client ever received a frame for another topic
    evictedRecv      \* TRUE if an evicted/disconnected client ever had bytes enqueued

vars == <<state, qLen, crossTopicLeak, evictedRecv>>

TypeOK ==
    /\ state \in [Clients -> {"disconnected", "connected", "evicted"}]
    /\ qLen \in [Clients -> 0..(MaxQueue + 1)]
    /\ crossTopicLeak \in BOOLEAN
    /\ evictedRecv \in BOOLEAN

Init ==
    /\ state = [c \in Clients |-> "disconnected"]
    /\ qLen = [c \in Clients |-> 0]
    /\ crossTopicLeak = FALSE
    /\ evictedRecv = FALSE

\* web_sse_subscribe(conn, AuthTopic(c))
Subscribe(c) ==
    /\ state[c] \in {"disconnected", "evicted"}
    /\ state' = [state EXCEPT ![c] = "connected"]
    /\ qLen' = [qLen EXCEPT ![c] = 0]
    /\ UNCHANGED <<crossTopicLeak, evictedRecv>>

\* web_hub_publish(t, event, data)
Publish(t) ==
    LET targets ==
            { c \in Clients :
                state[c] = "connected" /\ (~EnforceTopicIsolation \/ AuthTopic(c) = t) }
    IN
    /\ state' = [c \in Clients |->
            IF c \in targets /\ qLen[c] >= MaxQueue /\ EnforceBackpressureEvict
            THEN "evicted"
            ELSE state[c]]
    /\ qLen' = [c \in Clients |->
            IF c \in targets THEN
                IF qLen[c] >= MaxQueue THEN
                    IF EnforceBackpressureEvict THEN 0
                    ELSE IF qLen[c] <= MaxQueue THEN qLen[c] + 1 ELSE qLen[c]
                ELSE qLen[c] + 1
            ELSE qLen[c]]
    /\ crossTopicLeak' = (crossTopicLeak \/ \E c \in targets : AuthTopic(c) /= t)
    /\ evictedRecv' = (evictedRecv \/ \E c \in targets : state[c] /= "connected")

\* try_flush_hub_client(c): kernel socket drains 1 queued frame non-blockingly
Flush(c) ==
    /\ state[c] = "connected"
    /\ qLen[c] > 0
    /\ qLen' = [qLen EXCEPT ![c] = @ - 1]
    /\ UNCHANGED <<state, crossTopicLeak, evictedRecv>>

\* probe_hub_client_alive(c) detects EOF or RST -> remove_client(c)
PeerDisconnect(c) ==
    /\ state[c] = "connected"
    /\ state' = [state EXCEPT ![c] = "disconnected"]
    /\ qLen' = [qLen EXCEPT ![c] = 0]
    /\ UNCHANGED <<crossTopicLeak, evictedRecv>>

Next ==
    \/ \E c \in Clients : Subscribe(c) \/ Flush(c) \/ PeerDisconnect(c)
    \/ \E t \in Topics  : Publish(t)

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

\* No subscriber EVER receives an event published to a different topic.
TopicIsolation == ~crossTopicLeak

\* Every subscriber's send queue stays strictly <= MaxQueue (64 KiB cap).
BoundedQueues == \A c \in Clients : qLen[c] <= MaxQueue

\* Disconnected or evicted clients hold 0 buffered bytes and never receive events.
EvictedClean ==
    /\ ~evictedRecv
    /\ \A c \in Clients : state[c] /= "connected" => qLen[c] = 0

=============================================================================
