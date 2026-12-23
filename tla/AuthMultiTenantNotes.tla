------------------------ MODULE AuthMultiTenantNotes ------------------------
\* Formal model of Tektite Example 57's multi-user per-owner note isolation
\* and fine-grained RBAC permission scopes across {alice, bob, admin}.
\*
\* Code mapping:
\*   - ReadNotes(actor)         -> examples/57/server.tek::serialize_visible_notes
\*   - MutateNote(actor, note)  -> examples/57/server.tek::can_manage_note
\*       (POST /api/notes/edit, /api/notes/toggle, /api/notes/delete)
\*   - PurgeAll(actor)          -> examples/57/server.tek::api_admin_purge
\*
\* Run:
\*   everystate tla/AuthMultiTenantNotes.tla
\*   everystate -config tla/AuthMultiTenantNotesBrokenNoReadIsolation.cfg tla/AuthMultiTenantNotes.tla
\*   everystate -config tla/AuthMultiTenantNotesBrokenNoOwnerCheck.cfg tla/AuthMultiTenantNotes.tla

EXTENDS Integers, FiniteSets

CONSTANTS
    EnforceReadIsolation,   \* TRUE in serialize_visible_notes; FALSE in mutation kill 1
    EnforceOwnerOrAdmin     \* TRUE in can_manage_note; FALSE in mutation kill 2

Actors == {"alice", "bob", "admin"}
Notes  == {"n_alice", "n_bob"}

OwnerOf(n) == IF n = "n_alice" THEN "alice" ELSE "bob"

HasScope(a, sc) ==
    IF a = "admin" THEN
        sc \in {"notes:read:all", "notes:write:all", "notes:delete:all", "notes:purge:all"}
    ELSE
        sc \in {"notes:read:own", "notes:write:own"}

VARIABLES
    exists,           \* [Notes -> BOOLEAN]
    version,          \* [Notes -> 0..2] (tracks edits)
    crossReadLeak,    \* TRUE if alice or bob ever observed another user's note
    unauthMutation    \* TRUE if alice or bob ever mutated/deleted/purged another user's note

vars == <<exists, version, crossReadLeak, unauthMutation>>

TypeOK ==
    /\ exists \in [Notes -> BOOLEAN]
    /\ version \in [Notes -> 0..2]
    /\ crossReadLeak \in BOOLEAN
    /\ unauthMutation \in BOOLEAN

Init ==
    /\ exists = [n \in Notes |-> TRUE]
    /\ version = [n \in Notes |-> 0]
    /\ crossReadLeak = FALSE
    /\ unauthMutation = FALSE

\* GET /api/notes by actor a
ReadNotes(a) ==
    /\ LET visible ==
            { n \in Notes :
                exists[n] /\
                ( ~EnforceReadIsolation
                  \/ HasScope(a, "notes:read:all")
                  \/ OwnerOf(n) = a ) }
       IN
       crossReadLeak' =
         (crossReadLeak \/
            (~HasScope(a, "notes:read:all") /\ \E n \in visible: OwnerOf(n) /= a))
    /\ UNCHANGED <<exists, version, unauthMutation>>

\* POST /api/notes/edit by actor a on note n
EditNote(a, n) ==
    /\ exists[n]
    /\ version[n] < 2
    /\ LET allowed ==
            ~EnforceOwnerOrAdmin \/ HasScope(a, "notes:write:all") \/ OwnerOf(n) = a
       IN
       /\ allowed
       /\ version' = [version EXCEPT ![n] = @ + 1]
       /\ unauthMutation' =
            (unauthMutation \/ (~HasScope(a, "notes:write:all") /\ OwnerOf(n) /= a))
    /\ UNCHANGED <<exists, crossReadLeak>>

\* POST /api/notes/delete by actor a on note n
DeleteNote(a, n) ==
    /\ exists[n]
    /\ LET allowed ==
            ~EnforceOwnerOrAdmin \/ HasScope(a, "notes:delete:all") \/ OwnerOf(n) = a
       IN
       /\ allowed
       /\ exists' = [exists EXCEPT ![n] = FALSE]
       /\ unauthMutation' =
            (unauthMutation \/ (~HasScope(a, "notes:delete:all") /\ OwnerOf(n) /= a))
    /\ UNCHANGED <<version, crossReadLeak>>

\* POST /api/admin/purge by actor a
PurgeAll(a) ==
    /\ HasScope(a, "notes:purge:all")
    /\ exists' = [n \in Notes |-> FALSE]
    /\ UNCHANGED <<version, crossReadLeak, unauthMutation>>

Next ==
    \E a \in Actors:
        \/ ReadNotes(a)
        \/ PurgeAll(a)
        \/ \E n \in Notes: EditNote(a, n) \/ DeleteNote(a, n)

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

\* Regular users (alice, bob) NEVER read another user's private note.
NoCrossUserReadLeak == ~crossReadLeak

\* Regular users (alice, bob) NEVER edit or delete another user's note.
NoUnauthorizedMutation == ~unauthMutation

=============================================================================
