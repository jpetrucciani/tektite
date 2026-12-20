--------------------------- MODULE Http11Parser ---------------------------
EXTENDS Naturals

\* Formally models Tektite's pure-.tek RFC 9112 HTTP/1.1 anti-smuggling parser
\* (std/web_http.tek: http11_validate_head + http11_decode_chunked) and Keep-Alive
\* framing boundary safety.

CONSTANTS
    MaxBody,           \* e.g. 2 (scaled abstract body bound for 4 MiB)
    EnforceTeClGuard,  \* TRUE in production, FALSE in mutation-kill
    EnforceHostGuard   \* TRUE in production

VARIABLES
    state,             \* "idle", "headers", "body_fixed", "body_chunked", "accepted", "rejected"
    httpVer,           \* "1.0" or "1.1"
    hostCount,         \* 0..2
    clCount,           \* 0..2
    clConflict,        \* BOOLEAN: saw two differing Content-Length values
    clValue,           \* 0..(MaxBody + 1)
    teChunked,         \* BOOLEAN: saw Transfer-Encoding: chunked
    teOther,           \* BOOLEAN: saw stacked/duplicate/unsupported TE
    bodyRead,          \* 0..(MaxBody + 1)
    keepAlive,         \* BOOLEAN: connection eligible for Keep-Alive reuse
    violationTeCl,     \* BOOLEAN: accepted request with both TE and CL
    violationClCl,     \* BOOLEAN: accepted conflicting duplicate CL
    violationHost,     \* BOOLEAN: accepted HTTP/1.1 with hostCount /= 1
    violationOversize, \* BOOLEAN: accepted body exceeding MaxBody
    violationKaErr     \* BOOLEAN: error state left keepAlive = TRUE

vars == <<state, httpVer, hostCount, clCount, clConflict, clValue,
          teChunked, teOther, bodyRead, keepAlive,
          violationTeCl, violationClCl, violationHost, violationOversize, violationKaErr>>

States == {"idle", "headers", "body_fixed", "body_chunked", "accepted", "rejected"}

TypeOK ==
    /\ state \in States
    /\ httpVer \in {"1.0", "1.1"}
    /\ hostCount \in 0..2
    /\ clCount \in 0..2
    /\ clConflict \in BOOLEAN
    /\ clValue \in 0..(MaxBody + 1)
    /\ teChunked \in BOOLEAN
    /\ teOther \in BOOLEAN
    /\ bodyRead \in 0..(MaxBody + 1)
    /\ keepAlive \in BOOLEAN
    /\ violationTeCl \in BOOLEAN
    /\ violationClCl \in BOOLEAN
    /\ violationHost \in BOOLEAN
    /\ violationOversize \in BOOLEAN
    /\ violationKaErr \in BOOLEAN

Init ==
    /\ state = "idle"
    /\ httpVer = "1.1"
    /\ hostCount = 0
    /\ clCount = 0
    /\ clConflict = FALSE
    /\ clValue = 0
    /\ teChunked = FALSE
    /\ teOther = FALSE
    /\ bodyRead = 0
    /\ keepAlive = FALSE
    /\ violationTeCl = FALSE
    /\ violationClCl = FALSE
    /\ violationHost = FALSE
    /\ violationOversize = FALSE
    /\ violationKaErr = FALSE

StartRequest(ver, wantKa) ==
    /\ state = "idle"
    /\ ver \in {"1.0", "1.1"}
    /\ wantKa \in BOOLEAN
    /\ state' = "headers"
    /\ httpVer' = ver
    /\ hostCount' = 0
    /\ clCount' = 0
    /\ clConflict' = FALSE
    /\ clValue' = 0
    /\ teChunked' = FALSE
    /\ teOther' = FALSE
    /\ bodyRead' = 0
    /\ keepAlive' = wantKa
    /\ UNCHANGED <<violationTeCl, violationClCl, violationHost, violationOversize, violationKaErr>>

AddHostHeader ==
    /\ state = "headers"
    /\ hostCount < 2
    /\ hostCount' = hostCount + 1
    /\ UNCHANGED <<state, httpVer, clCount, clConflict, clValue, teChunked, teOther,
                   bodyRead, keepAlive, violationTeCl, violationClCl, violationHost,
                   violationOversize, violationKaErr>>

AddContentLength(val) ==
    /\ state = "headers"
    /\ clCount < 2
    /\ val \in 0..(MaxBody + 1)
    /\ clCount' = clCount + 1
    /\ IF clCount = 0 THEN
           /\ clValue' = val
           /\ clConflict' = FALSE
       ELSE
           /\ clValue' = clValue
           /\ clConflict' = (clConflict \/ (val /= clValue))
    /\ UNCHANGED <<state, httpVer, hostCount, teChunked, teOther, bodyRead, keepAlive,
                   violationTeCl, violationClCl, violationHost, violationOversize, violationKaErr>>

AddTeChunked ==
    /\ state = "headers"
    /\ ~teChunked
    /\ teChunked' = TRUE
    /\ UNCHANGED <<state, httpVer, hostCount, clCount, clConflict, clValue, teOther,
                   bodyRead, keepAlive, violationTeCl, violationClCl, violationHost,
                   violationOversize, violationKaErr>>

AddTeOther ==
    /\ state = "headers"
    /\ ~teOther
    /\ teOther' = TRUE
    /\ UNCHANGED <<state, httpVer, hostCount, clCount, clConflict, clValue, teChunked,
                   bodyRead, keepAlive, violationTeCl, violationClCl, violationHost,
                   violationOversize, violationKaErr>>

FinishHeaders ==
    /\ state = "headers"
    /\ LET badTeCl == EnforceTeClGuard /\ (teChunked \/ teOther) /\ (clCount > 0)
           badClCl == clConflict
           badHost == EnforceHostGuard /\ (httpVer = "1.1") /\ (hostCount /= 1)
           badTe   == teOther
           badSize == (clCount > 0) /\ (clValue > MaxBody)
       IN IF badTeCl \/ badClCl \/ badHost \/ badTe \/ badSize THEN
           /\ state' = "rejected"
           /\ keepAlive' = FALSE
           /\ violationKaErr' = (violationKaErr \/ FALSE)
           /\ UNCHANGED <<httpVer, hostCount, clCount, clConflict, clValue, teChunked, teOther,
                          bodyRead, violationTeCl, violationClCl, violationHost, violationOversize>>
       ELSE IF teChunked THEN
           /\ state' = "body_chunked"
           /\ bodyRead' = 0
           /\ UNCHANGED <<httpVer, hostCount, clCount, clConflict, clValue, teChunked, teOther,
                          keepAlive, violationTeCl, violationClCl, violationHost,
                          violationOversize, violationKaErr>>
       ELSE
           /\ state' = "body_fixed"
           /\ bodyRead' = 0
           /\ UNCHANGED <<httpVer, hostCount, clCount, clConflict, clValue, teChunked, teOther,
                          keepAlive, violationTeCl, violationClCl, violationHost,
                          violationOversize, violationKaErr>>

AcceptFixedBody ==
    /\ state = "body_fixed"
    /\ bodyRead' = clValue
    /\ state' = "accepted"
    /\ violationTeCl' = (violationTeCl \/ ((teChunked \/ teOther) /\ clCount > 0))
    /\ violationClCl' = (violationClCl \/ clConflict)
    /\ violationHost' = (violationHost \/ (httpVer = "1.1" /\ hostCount /= 1))
    /\ violationOversize' = (violationOversize \/ (clValue > MaxBody))
    /\ UNCHANGED <<httpVer, hostCount, clCount, clConflict, clValue, teChunked, teOther,
                   keepAlive, violationKaErr>>

ChunkStep(sz) ==
    /\ state = "body_chunked"
    /\ sz \in 1..2
    /\ IF bodyRead + sz > MaxBody THEN
           /\ state' = "rejected"
           /\ keepAlive' = FALSE
           /\ bodyRead' = MaxBody + 1
           /\ UNCHANGED <<httpVer, hostCount, clCount, clConflict, clValue, teChunked, teOther,
                          violationTeCl, violationClCl, violationHost, violationOversize, violationKaErr>>
       ELSE
           /\ bodyRead' = bodyRead + sz
           /\ UNCHANGED <<state, httpVer, hostCount, clCount, clConflict, clValue, teChunked, teOther,
                          keepAlive, violationTeCl, violationClCl, violationHost,
                          violationOversize, violationKaErr>>

ChunkFinish ==
    /\ state = "body_chunked"
    /\ state' = "accepted"
    /\ violationTeCl' = (violationTeCl \/ ((teChunked \/ teOther) /\ clCount > 0))
    /\ violationClCl' = (violationClCl \/ clConflict)
    /\ violationHost' = (violationHost \/ (httpVer = "1.1" /\ hostCount /= 1))
    /\ violationOversize' = (violationOversize \/ (bodyRead > MaxBody))
    /\ UNCHANGED <<httpVer, hostCount, clCount, clConflict, clValue, teChunked, teOther,
                   bodyRead, keepAlive, violationKaErr>>

RecycleKeepAlive ==
    /\ state = "accepted"
    /\ keepAlive
    /\ state' = "idle"
    /\ UNCHANGED <<httpVer, hostCount, clCount, clConflict, clValue, teChunked, teOther,
                   bodyRead, keepAlive, violationTeCl, violationClCl, violationHost,
                   violationOversize, violationKaErr>>

Stutter == UNCHANGED vars

Next ==
    \/ \E v \in {"1.0", "1.1"}, ka \in BOOLEAN : StartRequest(v, ka)
    \/ AddHostHeader
    \/ \E val \in 0..(MaxBody + 1) : AddContentLength(val)
    \/ AddTeChunked
    \/ AddTeOther
    \/ FinishHeaders
    \/ AcceptFixedBody
    \/ \E sz \in 1..2 : ChunkStep(sz)
    \/ ChunkFinish
    \/ RecycleKeepAlive
    \/ Stutter

Spec == Init /\ [][Next]_vars

NoTeClSmuggling == ~violationTeCl
NoClClSmuggling == ~violationClCl
NoMissingHostInHttp11 == ~violationHost
NoOversizeBodyAccepted == ~violationOversize
NoKeepAliveAfterError == (state = "rejected") => ~keepAlive

=============================================================================
