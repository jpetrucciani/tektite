------------------------ MODULE WasmEphemeralReload ------------------------
\* Formal model of Tektite's split ephemeral (`_`-prefixed, in-memory only) vs.
\* persistent (`localStorage`-backed) WASM entity stores across page reload
\* (F5) and multi-user login/logout transitions.
\*
\* Code mapping:
\*   - SelectRow(r) -> dom::store_put("_sel", r, "1") + boot.js::isEph (charCodeAt(0) === 95)
\*   - WriteDoc(d)  -> dom::store_put("notes", d, json) + boot.js::saveTbl -> localStorage
\*   - ReloadPage   -> Browser F5 reload clearing JS heap & rehydrating via getTbl()
\*   - Login / Logout -> Auth session switch clearing persistent user stores
\*
\* Run:
\*   everystate tla/WasmEphemeralReload.tla
\*   everystate -config tla/WasmEphemeralReloadBrokenPersistEph.cfg tla/WasmEphemeralReload.tla
\*   everystate -config tla/WasmEphemeralReloadBrokenLogoutLeak.cfg tla/WasmEphemeralReload.tla

EXTENDS FiniteSets

CONSTANTS
    Rows,                    \* Ephemeral selection IDs (e.g. {r1, r2})
    Docs,                    \* Persistent document IDs (e.g. {d1, d2})
    SkipPersistForEphemeral, \* TRUE in boot.js (`isEph`); FALSE in mutation kill 1
    ClearPersistOnLogout     \* TRUE on logout; FALSE in mutation kill 2

Users == {"alice", "bob"}

VARIABLES
    user,                  \* "none" | "alice" | "bob"
    memEph,                \* In-memory `_sel` rows
    lsEph,                 \* Rows persisted to localStorage (must always be {})
    memPersist,            \* In-memory persistent store (`notes`/`kanban`)
    lsPersist,             \* localStorage persistent store
    lsOwner,               \* Owner of docs in lsPersist ("none" | "alice" | "bob")
    staleEphOnReload,      \* TRUE if F5 reload rehydrated stale ephemeral selection
    crossUserLeak          \* TRUE if a user observed another user's localStorage docs

vars == <<user, memEph, lsEph, memPersist, lsPersist, lsOwner, staleEphOnReload, crossUserLeak>>

TypeOK ==
    /\ user \in (Users \cup {"none"})
    /\ memEph \subseteq Rows
    /\ lsEph \subseteq Rows
    /\ memPersist \subseteq Docs
    /\ lsPersist \subseteq Docs
    /\ lsOwner \in (Users \cup {"none"})
    /\ staleEphOnReload \in BOOLEAN
    /\ crossUserLeak \in BOOLEAN

Init ==
    /\ user = "none"
    /\ memEph = {}
    /\ lsEph = {}
    /\ memPersist = {}
    /\ lsPersist = {}
    /\ lsOwner = "none"
    /\ staleEphOnReload = FALSE
    /\ crossUserLeak = FALSE

Login(u) ==
    /\ user = "none"
    /\ u \in Users
    /\ user' = u
    /\ memEph' = lsEph
    /\ memPersist' = lsPersist
    /\ staleEphOnReload' = (staleEphOnReload \/ (lsEph /= {}))
    /\ crossUserLeak' = (crossUserLeak \/ (lsPersist /= {} /\ lsOwner /= "none" /\ lsOwner /= u))
    /\ UNCHANGED <<lsEph, lsPersist, lsOwner>>

SelectRow(r) ==
    /\ user /= "none"
    /\ r \in Rows
    /\ r \notin memEph
    /\ memEph' = memEph \cup {r}
    /\ lsEph' = IF SkipPersistForEphemeral THEN lsEph ELSE (lsEph \cup {r})
    /\ UNCHANGED <<user, memPersist, lsPersist, lsOwner, staleEphOnReload, crossUserLeak>>

ClearSelection ==
    /\ user /= "none"
    /\ memEph /= {}
    /\ memEph' = {}
    /\ lsEph' = IF SkipPersistForEphemeral THEN lsEph ELSE {}
    /\ UNCHANGED <<user, memPersist, lsPersist, lsOwner, staleEphOnReload, crossUserLeak>>

WriteDoc(d) ==
    /\ user /= "none"
    /\ d \in Docs
    /\ d \notin memPersist
    /\ memPersist' = memPersist \cup {d}
    /\ lsPersist' = lsPersist \cup {d}
    /\ lsOwner' = user
    /\ UNCHANGED <<user, memEph, lsEph, staleEphOnReload, crossUserLeak>>

ReloadPage ==
    /\ user /= "none"
    /\ memEph' = lsEph
    /\ memPersist' = lsPersist
    /\ staleEphOnReload' = (staleEphOnReload \/ (lsEph /= {}))
    /\ UNCHANGED <<user, lsEph, lsPersist, lsOwner, crossUserLeak>>

Logout ==
    /\ user /= "none"
    /\ user' = "none"
    /\ memEph' = {}
    /\ memPersist' = {}
    /\ lsPersist' = IF ClearPersistOnLogout THEN {} ELSE lsPersist
    /\ lsOwner' = IF ClearPersistOnLogout THEN "none" ELSE lsOwner
    /\ UNCHANGED <<lsEph, staleEphOnReload, crossUserLeak>>

Next ==
    \/ \E u \in Users: Login(u)
    \/ \E r \in Rows: SelectRow(r)
    \/ ClearSelection
    \/ \E d \in Docs: WriteDoc(d)
    \/ ReloadPage
    \/ Logout

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

\* `_`-prefixed ephemeral stores NEVER persist to localStorage or resurrect on F5 reload.
NoStaleEphemeralAfterReload == ~staleEphOnReload /\ (lsEph = {})

\* Persistent localStorage tables NEVER leak across user sessions after logout.
NoCrossUserPersistLeak == ~crossUserLeak

\* While signed in, in-memory persistent tables stay coherent with localStorage.
PersistentCoherentWhenAuthed == (user /= "none") => (memPersist = lsPersist)

=============================================================================
