--------------------------- MODULE WasmStoreRouter ---------------------------
\* Formal model of Tektite's keyed client-side CRUD entity store (`dom::store_*`),
\* hash router (`dom::navigate` / `on_route_change`), dropdown/modal overlay
\* lifecycle, and private-store clearing on logout.
\*
\* Code mapping:
\*   - Login / Logout         -> examples/57/frontend.tek::on_login_reply / on_logout_reply
\*   - AddRow / DeleteRow     -> on_add_note / on_note_action("delete") + dom::store_put/del
\*   - SyncFlushOne           -> dom_core.rs::flushOutbox draining pending mutation
\*   - StaleSnapshotReply     -> on_notes_reply checking `dom::sync_pending() == 0`
\*   - OpenMenu / Navigate    -> on_toggle_menu / on_route_change closing user dropdown
\*
\* Run:
\*   everystate tla/WasmStoreRouter.tla
\*   everystate -config tla/WasmStoreRouterBrokenStaleResurrect.cfg tla/WasmStoreRouter.tla
\*   everystate -config tla/WasmStoreRouterBrokenLogoutLeak.cfg tla/WasmStoreRouter.tla

EXTENDS Integers, FiniteSets

CONSTANTS
    Keys,                    \* Entity IDs (e.g. {k1, k2})
    Routes,                  \* App routes (e.g. {"/notes", "/sync", "/admin"})
    GuardSnapshotOnPending,  \* TRUE in frontend.tek (`sync_pending() == 0`); FALSE in mutation kill 1
    ClearStoreOnLogout       \* TRUE in frontend.tek (`store_clear("notes")`); FALSE in mutation kill 2

VARIABLES
    authed,          \* BOOLEAN
    route,           \* Current hash route
    userMenuOpen,    \* BOOLEAN
    localStore,      \* Subset of Keys currently rendered in client keyed store
    serverStore,     \* Subset of Keys committed on server
    pendingDeletes,  \* Subset of Keys with unacked DELETE queued in offline outbox
    resurrected      \* TRUE if a locally deleted key was resurrected by a stale GET snapshot

vars == <<authed, route, userMenuOpen, localStore, serverStore, pendingDeletes, resurrected>>

TypeOK ==
    /\ authed \in BOOLEAN
    /\ route \in Routes
    /\ userMenuOpen \in BOOLEAN
    /\ localStore \subseteq Keys
    /\ serverStore \subseteq Keys
    /\ pendingDeletes \subseteq Keys
    /\ resurrected \in BOOLEAN

Init ==
    /\ authed = FALSE
    /\ route = "/notes"
    /\ userMenuOpen = FALSE
    /\ localStore = {}
    /\ serverStore = {}
    /\ pendingDeletes = {}
    /\ resurrected = FALSE

Login ==
    /\ ~authed
    /\ authed' = TRUE
    /\ userMenuOpen' = FALSE
    /\ UNCHANGED <<route, localStore, serverStore, pendingDeletes, resurrected>>

Logout ==
    /\ authed
    /\ authed' = FALSE
    /\ userMenuOpen' = FALSE
    /\ localStore' = IF ClearStoreOnLogout THEN {} ELSE localStore
    /\ pendingDeletes' = IF ClearStoreOnLogout THEN {} ELSE pendingDeletes
    /\ UNCHANGED <<route, serverStore, resurrected>>

OpenMenu ==
    /\ authed
    /\ ~userMenuOpen
    /\ userMenuOpen' = TRUE
    /\ UNCHANGED <<authed, route, localStore, serverStore, pendingDeletes, resurrected>>

Navigate(r) ==
    /\ r \in Routes
    /\ r /= route
    /\ route' = r
    /\ userMenuOpen' = FALSE
    /\ UNCHANGED <<authed, localStore, serverStore, pendingDeletes, resurrected>>

CreateRow(k) ==
    /\ authed
    /\ k \in Keys
    /\ k \notin localStore
    /\ k \notin pendingDeletes
    /\ localStore' = localStore \cup {k}
    /\ serverStore' = serverStore \cup {k}
    /\ UNCHANGED <<authed, route, userMenuOpen, pendingDeletes, resurrected>>

OptimisticDelete(k) ==
    /\ authed
    /\ k \in localStore
    /\ localStore' = localStore \ {k}
    /\ pendingDeletes' = pendingDeletes \cup {k}
    /\ UNCHANGED <<authed, route, userMenuOpen, serverStore, resurrected>>

FlushDelete(k) ==
    /\ authed
    /\ k \in pendingDeletes
    /\ pendingDeletes' = pendingDeletes \ {k}
    /\ serverStore' = serverStore \ {k}
    /\ UNCHANGED <<authed, route, userMenuOpen, localStore, resurrected>>

\* Server GET /api/notes snapshot arrives while deletes may still be queued in outbox
ReceiveSnapshot ==
    /\ authed
    /\ IF GuardSnapshotOnPending /\ pendingDeletes /= {} THEN
          UNCHANGED <<localStore, resurrected>>
       ELSE
          /\ resurrected' = (resurrected \/ ((serverStore \cap pendingDeletes) /= {}))
          /\ localStore' = serverStore
    /\ UNCHANGED <<authed, route, userMenuOpen, serverStore, pendingDeletes>>

Next ==
    \/ Login
    \/ Logout
    \/ OpenMenu
    \/ \E r \in Routes: Navigate(r)
    \/ \E k \in Keys: CreateRow(k)
    \/ \E k \in Keys: OptimisticDelete(k)
    \/ \E k \in Keys: FlushDelete(k)
    \/ ReceiveSnapshot

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

\* A locally deleted row with a pending outbox DELETE is NEVER resurrected by a stale GET snapshot.
DeletedNotResurrected == ~resurrected

\* Signed-out sessions NEVER retain private entity store rows or an open user dropdown menu.
LogoutClearsPrivateStore == (~authed) => (localStore = {} /\ ~userMenuOpen)

=============================================================================
