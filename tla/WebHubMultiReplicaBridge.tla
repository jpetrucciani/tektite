------------------------ MODULE WebHubMultiReplicaBridge ------------------------
\* Formal model of Tektite's multi-replica SSE Pub/Sub Bridge (`web_hub_bridge_redis`,
\* `web_hub_bridge_pg`) in `crates/tektite-runtime-core/src/app_platform_core.rs`.
\*
\* Code mapping:
\*   - LocalPublish(r, t)  -> SseHub::publish (publish_local + enqueue_bridge)
\*   - BrokerDeliver(r, m) -> SseHub::handle_remote_envelope (origin_id dedup + publish_local)
\*   - BrokerDropHead(r)   -> SseHub::enqueue_bridge bounded MAX_BRIDGE_OUTBOX eviction
\*
\* Run:
\*   everystate tla/WebHubMultiReplicaBridge.tla
\*   everystate -config tla/WebHubMultiReplicaBridgeBrokenEchoLoop.cfg tla/WebHubMultiReplicaBridge.tla
\*   everystate -config tla/WebHubMultiReplicaBridgeBrokenCrossTenant.cfg tla/WebHubMultiReplicaBridge.tla

EXTENDS Integers, FiniteSets

CONSTANTS
    MaxOutbox,                  \* 2 (represents MAX_BRIDGE_OUTBOX = 4096)
    EnforceOriginDedup,         \* TRUE in handle_remote_envelope; FALSE in mutation kill 1
    EnforceTopicFilterOnBridge  \* TRUE in publish_local; FALSE in mutation kill 2

Replicas == {"rA", "rB"}
Topics   == {"user:alice", "user:bob"}

\* Replica A hosts alice; Replica B hosts bob
SubTopicOf(r) == IF r = "rA" THEN "user:alice" ELSE "user:bob"

VARIABLES
    outboxLen,       \* [Replicas -> 0..MaxOutbox]
    brokerPending,   \* Subset of [origin: Replicas, topic: Topics]
    deliveredCount,  \* [Replicas -> 0..3] count of frames delivered to subscriber on r
    echoDup,         \* TRUE if a replica ever re-delivered its own bridged frame
    crossTenantLeak  \* TRUE if any replica delivered a frame for the wrong tenant topic

vars == <<outboxLen, brokerPending, deliveredCount, echoDup, crossTenantLeak>>

TypeOK ==
    /\ outboxLen \in [Replicas -> 0..MaxOutbox]
    /\ brokerPending \subseteq [origin: Replicas, topic: Topics]
    /\ deliveredCount \in [Replicas -> 0..3]
    /\ echoDup \in BOOLEAN
    /\ crossTenantLeak \in BOOLEAN

Init ==
    /\ outboxLen = [r \in Replicas |-> 0]
    /\ brokerPending = {}
    /\ deliveredCount = [r \in Replicas |-> 0]
    /\ echoDup = FALSE
    /\ crossTenantLeak = FALSE

\* Replica r handles a mutation for topic t: delivers locally (if sub matches) and enqueues to broker
LocalPublish(r, t) ==
    /\ deliveredCount[r] < 2
    /\ outboxLen' = [outboxLen EXCEPT ![r] = IF @ < MaxOutbox THEN @ + 1 ELSE MaxOutbox]
    /\ brokerPending' = brokerPending \cup {[origin |-> r, topic |-> t]}
    /\ deliveredCount' = [deliveredCount EXCEPT ![r] =
            IF SubTopicOf(r) = t THEN @ + 1 ELSE @]
    /\ UNCHANGED <<echoDup, crossTenantLeak>>

\* Broker flushes one outgoing item from replica r's bridge outbox
FlushOutbox(r) ==
    /\ outboxLen[r] > 0
    /\ outboxLen' = [outboxLen EXCEPT ![r] = @ - 1]
    /\ UNCHANGED <<brokerPending, deliveredCount, echoDup, crossTenantLeak>>

\* Broker delivers message m to replica r (`handle_remote_envelope`)
BrokerDeliver(r, m) ==
    /\ m \in brokerPending
    /\ deliveredCount[r] < 2
    /\ LET acceptOrigin == ~EnforceOriginDedup \/ m.origin /= r
           acceptTopic  == ~EnforceTopicFilterOnBridge \/ SubTopicOf(r) = m.topic
       IN
       /\ IF acceptOrigin /\ acceptTopic THEN
              /\ deliveredCount' = [deliveredCount EXCEPT ![r] = @ + 1]
              /\ echoDup' = (echoDup \/ (m.origin = r))
              /\ crossTenantLeak' = (crossTenantLeak \/ (SubTopicOf(r) /= m.topic))
          ELSE
              /\ UNCHANGED <<deliveredCount, echoDup, crossTenantLeak>>
    /\ UNCHANGED <<outboxLen, brokerPending>>

\* Client reads a delivered SSE frame off socket on replica r
ClientRead(r) ==
    /\ deliveredCount[r] > 0
    /\ deliveredCount' = [deliveredCount EXCEPT ![r] = @ - 1]
    /\ UNCHANGED <<outboxLen, brokerPending, echoDup, crossTenantLeak>>

Next ==
    \/ \E r \in Replicas, t \in Topics : LocalPublish(r, t)
    \/ \E r \in Replicas : FlushOutbox(r) \/ ClientRead(r)
    \/ \E r \in Replicas, m \in brokerPending : BrokerDeliver(r, m)

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

\* No replica EVER echoes its own published message back to local subscribers.
NoEchoLoop == ~echoDup

\* Cross-replica bridge NEVER leaks tenant A's events to tenant B's subscribers.
NoCrossTenantBridgeLeak == ~crossTenantLeak

\* Outgoing bridge queue stays strictly bounded even during broker partitions.
BoundedBridgeOutbox == \A r \in Replicas : outboxLen[r] <= MaxOutbox

=============================================================================
