------------------------- MODULE AuthSessionSecurity -------------------------
EXTENDS Naturals

\* Models the std::auth session cookie, JWT expiry, RBAC, and CSRF protection
\* state machine in crates/tektite-runtime-core/src/web_auth_core.rs and
\* Tektite web apps (42_htmx_todo_webapp.tek, 43_teknews_hn.tek).

CONSTANTS
    MaxTime,            \* e.g. 3
    EnforceCsrf,        \* TRUE in production, FALSE in mutation-kill
    EnforceExpiry       \* TRUE in production, FALSE to test expired token bug

VARIABLES
    now,                \* current wall-clock time (0..MaxTime)
    sessActive,         \* BOOLEAN: session currently issued
    sessRole,           \* "none", "user", "admin"
    sessExp,            \* expiry timestamp (0..MaxTime)
    sessRevoked,        \* BOOLEAN: logged out / revoked
    csrfSecretValid,    \* BOOLEAN: server holds matching HMAC CSRF token for session
    violationExpired,   \* BOOLEAN: expired session granted access
    violationRevoked,   \* BOOLEAN: revoked session granted access
    violationPrivEsc,   \* BOOLEAN: non-admin executed admin action
    violationCsrf       \* BOOLEAN: cross-site forged POST without CSRF succeeded

vars == <<now, sessActive, sessRole, sessExp, sessRevoked, csrfSecretValid,
          violationExpired, violationRevoked, violationPrivEsc, violationCsrf>>

Roles == {"none", "user", "admin"}

TypeOK ==
    /\ now \in 0..MaxTime
    /\ sessActive \in BOOLEAN
    /\ sessRole \in Roles
    /\ sessExp \in 0..MaxTime
    /\ sessRevoked \in BOOLEAN
    /\ csrfSecretValid \in BOOLEAN
    /\ violationExpired \in BOOLEAN
    /\ violationRevoked \in BOOLEAN
    /\ violationPrivEsc \in BOOLEAN
    /\ violationCsrf \in BOOLEAN

Init ==
    /\ now = 0
    /\ sessActive = FALSE
    /\ sessRole = "none"
    /\ sessExp = 0
    /\ sessRevoked = FALSE
    /\ csrfSecretValid = FALSE
    /\ violationExpired = FALSE
    /\ violationRevoked = FALSE
    /\ violationPrivEsc = FALSE
    /\ violationCsrf = FALSE

\* User authenticates via PBKDF2-HMAC-SHA256 password check -> signed cookie + CSRF token
Login(role) ==
    /\ role \in {"user", "admin"}
    /\ now < MaxTime
    /\ sessActive' = TRUE
    /\ sessRole' = role
    /\ sessExp' = now + 1
    /\ sessRevoked' = FALSE
    /\ csrfSecretValid' = TRUE
    /\ UNCHANGED <<now, violationExpired, violationRevoked, violationPrivEsc, violationCsrf>>

\* Wall clock advances
TickClock ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<sessActive, sessRole, sessExp, sessRevoked, csrfSecretValid,
                   violationExpired, violationRevoked, violationPrivEsc, violationCsrf>>

\* User logs out -> session revoked
Logout ==
    /\ sessActive
    /\ ~sessRevoked
    /\ sessRevoked' = TRUE
    /\ UNCHANGED <<now, sessActive, sessRole, sessExp, csrfSecretValid,
                   violationExpired, violationRevoked, violationPrivEsc, violationCsrf>>

\* Authenticated request to admin-only endpoint (checks signature, revocation, expiry, RBAC)
AdminRequest ==
    /\ sessActive
    /\ LET notExpired == (~EnforceExpiry \/ now < sessExp)
           allowed == (~sessRevoked) /\ notExpired /\ (sessRole = "admin")
       IN
       /\ allowed
       /\ violationExpired' = (violationExpired \/ now >= sessExp)
       /\ violationRevoked' = (violationRevoked \/ sessRevoked)
       /\ violationPrivEsc' = (violationPrivEsc \/ sessRole /= "admin")
       /\ UNCHANGED <<now, sessActive, sessRole, sessExp, sessRevoked, csrfSecretValid, violationCsrf>>

\* Legitimate same-origin HTMX POST (carries both HttpOnly cookie AND HMAC CSRF header/field)
LegitStatePost ==
    /\ sessActive
    /\ LET notExpired == (~EnforceExpiry \/ now < sessExp)
           allowed == (~sessRevoked) /\ notExpired /\ (~EnforceCsrf \/ csrfSecretValid)
       IN
       /\ allowed
       /\ violationExpired' = (violationExpired \/ now >= sessExp)
       /\ violationRevoked' = (violationRevoked \/ sessRevoked)
       /\ UNCHANGED <<now, sessActive, sessRole, sessExp, sessRevoked, csrfSecretValid,
                      violationPrivEsc, violationCsrf>>

\* Cross-site attacker POST: browser auto-attaches cookie, but attacker lacks CSRF token
AttackerCsrfPost ==
    /\ sessActive
    /\ LET notExpired == (~EnforceExpiry \/ now < sessExp)
           hasCsrf == FALSE
           allowed == (~sessRevoked) /\ notExpired /\ (~EnforceCsrf \/ hasCsrf)
       IN
       /\ allowed
       /\ violationCsrf' = TRUE
       /\ violationExpired' = (violationExpired \/ now >= sessExp)
       /\ violationRevoked' = (violationRevoked \/ sessRevoked)
       /\ UNCHANGED <<now, sessActive, sessRole, sessExp, sessRevoked, csrfSecretValid, violationPrivEsc>>

Stutter == UNCHANGED vars

Next ==
    \/ Login("user")
    \/ Login("admin")
    \/ TickClock
    \/ Logout
    \/ AdminRequest
    \/ LegitStatePost
    \/ AttackerCsrfPost
    \/ Stutter

Spec == Init /\ [][Next]_vars

NoExpiredAccess == ~violationExpired
NoRevokedAccess == ~violationRevoked
NoPrivilegeEscalation == ~violationPrivEsc
NoCsrfForgery == ~violationCsrf

=============================================================================
