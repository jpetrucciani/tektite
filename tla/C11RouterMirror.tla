---- MODULE C11RouterMirror ----
EXTENDS Naturals, Sequences, FiniteSets

\* Formal model of Tektite's lock-free C11 `TkC11Router` mirror table
\* (`crates/tektite-codegen-clif/src/c_release.rs`) vs Rust `RouterTable`
\* (`crates/tektite-runtime-core/src/app_platform_core.rs`).
\*
\* Promises checked:
\*   1. ExactPrecedenceMatchesRust: when both an exact route ("/users/admin")
\*      and a parameterized route ("/users/:id") exist on a router, matching
\*      "/users/admin" ALWAYS selects the exact route regardless of add order.
\*   2. CollisionAlwaysSafe: if two routers share the same 64-slot bucket
\*      (`r1 % 64 = r2 % 64`), the mirror sets `fallback = TRUE` and matching
\*      NEVER returns routes belonging to the other router.

CONSTANTS
    Routers,               \* Two colliding router IDs, e.g. {1, 65}
    CheckExactFirst,       \* TRUE = exact pass before param pass; FALSE = order bug
    FallbackOnCollision    \* TRUE = set fallback on slot collision; FALSE = cross-router leak

VARIABLES
    rustRoutes,            \* [Routers -> SUBSET {"exact", "param"}] ground truth in Rust RouterTable
    slotRouterId,          \* 0 or router ID claiming the shared bucket
    slotFallback,          \* BOOLEAN: bucket fell back to Rust RouterTable
    mirrorRoutes,          \* Seq of {"exact", "param"} in insertion order
    mismatch               \* TRUE if any C11 match disagreed with Rust ground truth

vars == <<rustRoutes, slotRouterId, slotFallback, mirrorRoutes, mismatch>>

TypeOK ==
    /\ slotRouterId \in (Routers \cup {0})
    /\ slotFallback \in BOOLEAN
    /\ mismatch \in BOOLEAN

Init ==
    /\ rustRoutes = [r \in Routers |-> {}]
    /\ slotRouterId = 0
    /\ slotFallback = FALSE
    /\ mirrorRoutes = <<>>
    /\ mismatch = FALSE

\* Ground truth match for overlapping path "/users/admin" in Rust `RouterTable`.
RustExpected(r) ==
    IF "exact" \in rustRoutes[r] THEN "exact"
    ELSE IF "param" \in rustRoutes[r] THEN "param"
    ELSE "none"

\* Models `tk_c11_web_router_add_id(r, method, pat, id)` (serialized by wlock).
AddRoute(r, kind) ==
    /\ kind \in {"exact", "param"}
    /\ kind \notin rustRoutes[r]
    /\ rustRoutes' = [rustRoutes EXCEPT ![r] = @ \cup {kind}]
    /\ IF slotRouterId = 0
       THEN /\ slotRouterId' = r
            /\ slotFallback' = slotFallback
            /\ mirrorRoutes' = Append(mirrorRoutes, kind)
       ELSE IF slotRouterId = r /\ ~slotFallback
       THEN /\ slotRouterId' = slotRouterId
            /\ slotFallback' = slotFallback
            /\ mirrorRoutes' = Append(mirrorRoutes, kind)
       ELSE \* Slot collision with another router!
            IF FallbackOnCollision
            THEN /\ slotRouterId' = slotRouterId
                 /\ slotFallback' = TRUE
                 /\ mirrorRoutes' = mirrorRoutes
            ELSE /\ slotRouterId' = slotRouterId
                 /\ slotFallback' = FALSE
                 /\ mirrorRoutes' = Append(mirrorRoutes, kind)
    /\ UNCHANGED mismatch

MirrorMatch ==
    IF Len(mirrorRoutes) = 0 THEN "none"
    ELSE IF CheckExactFirst
         THEN IF \E i \in 1..Len(mirrorRoutes) : mirrorRoutes[i] = "exact"
              THEN "exact"
              ELSE "param"
         ELSE mirrorRoutes[1]

\* Models lock-free `tk_c11_web_router_match_raw_buf(r, ...)` on overlapping path "/users/admin".
MatchPath(r) ==
    /\ LET observed ==
            IF slotRouterId = r /\ ~slotFallback
            THEN MirrorMatch
            ELSE RustExpected(r)
       IN mismatch' = (mismatch \/ observed # RustExpected(r))
    /\ UNCHANGED <<rustRoutes, slotRouterId, slotFallback, mirrorRoutes>>

Next ==
    \/ \E r \in Routers, k \in {"exact", "param"} : AddRoute(r, k)
    \/ \E r \in Routers : MatchPath(r)

Spec == Init /\ [][Next]_vars

ExactAndCollisionSafety == ~mismatch
====
