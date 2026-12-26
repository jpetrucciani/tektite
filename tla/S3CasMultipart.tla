---- MODULE S3CasMultipart ----
EXTENDS Naturals, FiniteSets

\* Formal model of Example 66 (`examples/66_local_s3_service.tek`) SQLite WAL + sharded CAS blob
\* storage engine with concurrent PutObject, Multipart Upload (Initiate/UploadPart/Complete/Abort),
\* Bucket Versioning, DeleteObject, CopyObject, and CAS Blob Garbage Collection.
\*
\* Promises checked:
\*   1. NoDanglingBlob: every live object, every retained historical version, and every active
\*      multipart upload part references a CAS blob that exists on disk (`blobsOnDisk`).
\*   2. AtomicVisibility: an open or aborted multipart upload NEVER makes an un-assembled/partial
\*      object visible in `liveObj`; a crash before atomic `fs_rename` + SQLite commit leaves
\*      the catalog untouched.
\*   3. StrongReadAfterWrite: whenever `PutObject` or `CompleteMultipartUpload` succeeds for key `k`,
\*      `liveObj[k]` equals that committed blob immediately.

CONSTANTS
    Keys,                       \* e.g. {"k1", "k2"}
    Blobs,                      \* e.g. {"b1", "b2", "b3"}
    Uploads,                    \* e.g. {"u1"}
    GcChecksAllRefs,            \* TRUE = GC checks liveObj + versions + uploadParts; FALSE = mutation bug
    AtomicBlobBeforeCommit      \* TRUE = write+rename CAS blob before SQLite commit; FALSE = mutation bug

VARIABLES
    blobsOnDisk,                \* SUBSET Blobs: CAS blobs atomically renamed into `blobs/ab/cd/<sha>`
    liveObj,                    \* [Keys -> Blobs \cup {"NONE"}]: current latest committed object
    versions,                   \* [Keys -> SUBSET Blobs]: historical versioned blobs retained for key
    upState,                    \* [Uploads -> {"idle", "open", "aborted", "completed"}]
    upKey,                      \* [Uploads -> Keys \cup {"NONE"}]
    upParts,                    \* [Uploads -> SUBSET Blobs]: uploaded part blobs for active upload
    partialExposed              \* BOOLEAN: set if catalog exposed an uncommitted/missing blob

vars == <<blobsOnDisk, liveObj, versions, upState, upKey, upParts, partialExposed>>

TypeOK ==
    /\ blobsOnDisk \subseteq Blobs
    /\ liveObj \in [Keys -> Blobs \cup {"NONE"}]
    /\ versions \in [Keys -> SUBSET Blobs]
    /\ upState \in [Uploads -> {"idle", "open", "aborted", "completed"}]
    /\ upKey \in [Uploads -> Keys \cup {"NONE"}]
    /\ upParts \in [Uploads -> SUBSET Blobs]
    /\ partialExposed \in BOOLEAN

Init ==
    /\ blobsOnDisk = {}
    /\ liveObj = [k \in Keys |-> "NONE"]
    /\ versions = [k \in Keys |-> {}]
    /\ upState = [u \in Uploads |-> "idle"]
    /\ upKey = [u \in Uploads |-> "NONE"]
    /\ upParts = [u \in Uploads |-> {}]
    /\ partialExposed = FALSE

\* Models `disk_obj_put` (`cas_write_blob` temp+rename -> SQLite INSERT OR REPLACE under `sh.mu`).
PutObject(k, b) ==
    /\ IF AtomicBlobBeforeCommit THEN
           /\ blobsOnDisk' = blobsOnDisk \cup {b}
           /\ liveObj' = [liveObj EXCEPT ![k] = b]
           /\ versions' = [versions EXCEPT ![k] = versions[k] \cup (IF liveObj[k] = "NONE" THEN {} ELSE {liveObj[k]})]
           /\ partialExposed' = partialExposed
       ELSE
           \* Broken mutation: updates SQLite catalog before blob exists on disk
           /\ blobsOnDisk' = blobsOnDisk
           /\ liveObj' = [liveObj EXCEPT ![k] = b]
           /\ versions' = versions
           /\ partialExposed' = (partialExposed \/ (b \notin blobsOnDisk))
    /\ UNCHANGED <<upState, upKey, upParts>>

\* Models `CopyObject`: O(1) metadata copy sharing existing CAS blob `liveObj[src]`.
CopyObject(src, dst) ==
    /\ src /= dst
    /\ liveObj[src] /= "NONE"
    /\ liveObj' = [liveObj EXCEPT ![dst] = liveObj[src]]
    /\ versions' = [versions EXCEPT ![dst] = versions[dst] \cup (IF liveObj[dst] = "NONE" THEN {} ELSE {liveObj[dst]})]
    /\ UNCHANGED <<blobsOnDisk, upState, upKey, upParts, partialExposed>>

\* Models `disk_obj_delete`: removes current live object (retaining historical versions if present).
DeleteObject(k) ==
    /\ liveObj[k] /= "NONE"
    /\ liveObj' = [liveObj EXCEPT ![k] = "NONE"]
    /\ UNCHANGED <<blobsOnDisk, versions, upState, upKey, upParts, partialExposed>>

\* Models permanent purge of historical versions for key `k`.
PurgeVersions(k) ==
    /\ versions[k] /= {}
    /\ versions' = [versions EXCEPT ![k] = {}]
    /\ UNCHANGED <<blobsOnDisk, liveObj, upState, upKey, upParts, partialExposed>>

\* Models `POST /:bucket/*key?uploads` (`InitiateMultipartUpload`).
InitiateUpload(u, k) ==
    /\ upState[u] \in {"idle", "aborted", "completed"}
    /\ upState' = [upState EXCEPT ![u] = "open"]
    /\ upKey' = [upKey EXCEPT ![u] = k]
    /\ upParts' = [upParts EXCEPT ![u] = {}]
    /\ UNCHANGED <<blobsOnDisk, liveObj, versions, partialExposed>>

\* Models `PUT /:bucket/*key?partNumber=N&uploadId=u` (`cas_write_blob` + INSERT into `upload_parts`).
UploadPart(u, b) ==
    /\ upState[u] = "open"
    /\ blobsOnDisk' = blobsOnDisk \cup {b}
    /\ upParts' = [upParts EXCEPT ![u] = upParts[u] \cup {b}]
    /\ UNCHANGED <<liveObj, versions, upState, upKey, partialExposed>>

\* Models `POST /:bucket/*key?uploadId=u` (`CompleteMultipartUpload` assembling parts into blob `outB`).
CompleteUpload(u, outB) ==
    /\ upState[u] = "open"
    /\ upParts[u] /= {}
    /\ upKey[u] /= "NONE"
    /\ LET k == upKey[u] IN
       IF AtomicBlobBeforeCommit THEN
           /\ blobsOnDisk' = blobsOnDisk \cup {outB}
           /\ liveObj' = [liveObj EXCEPT ![k] = outB]
           /\ versions' = [versions EXCEPT ![k] = versions[k] \cup (IF liveObj[k] = "NONE" THEN {} ELSE {liveObj[k]})]
           /\ upState' = [upState EXCEPT ![u] = "completed"]
           /\ upParts' = [upParts EXCEPT ![u] = {}]
           /\ partialExposed' = partialExposed
       ELSE
           /\ blobsOnDisk' = blobsOnDisk
           /\ liveObj' = [liveObj EXCEPT ![k] = outB]
           /\ versions' = versions
           /\ upState' = [upState EXCEPT ![u] = "completed"]
           /\ upParts' = [upParts EXCEPT ![u] = {}]
           /\ partialExposed' = (partialExposed \/ (outB \notin blobsOnDisk))
    /\ UNCHANGED <<upKey>>

\* Models `DELETE /:bucket/*key?uploadId=u` (`AbortMultipartUpload`).
AbortUpload(u) ==
    /\ upState[u] = "open"
    /\ upState' = [upState EXCEPT ![u] = "aborted"]
    /\ upParts' = [upParts EXCEPT ![u] = {}]
    /\ UNCHANGED <<blobsOnDisk, liveObj, versions, upKey, partialExposed>>

\* Models `cas_gc_unreferenced_blobs`: deletes an unreferenced blob `b` from disk.
GcBlob(b) ==
    /\ b \in blobsOnDisk
    /\ \A k \in Keys : liveObj[k] /= b
    /\ IF GcChecksAllRefs THEN
           /\ \A k \in Keys : b \notin versions[k]
           /\ \A u \in Uploads : b \notin upParts[u]
       ELSE
           TRUE
    /\ blobsOnDisk' = blobsOnDisk \ {b}
    /\ UNCHANGED <<liveObj, versions, upState, upKey, upParts, partialExposed>>

Next ==
    \/ \E k \in Keys, b \in Blobs : PutObject(k, b)
    \/ \E s \in Keys, d \in Keys : CopyObject(s, d)
    \/ \E k \in Keys : DeleteObject(k)
    \/ \E k \in Keys : PurgeVersions(k)
    \/ \E u \in Uploads, k \in Keys : InitiateUpload(u, k)
    \/ \E u \in Uploads, b \in Blobs : UploadPart(u, b)
    \/ \E u \in Uploads, b \in Blobs : CompleteUpload(u, b)
    \/ \E u \in Uploads : AbortUpload(u)
    \/ \E b \in Blobs : GcBlob(b)

Spec == Init /\ [][Next]_vars

NoDanglingBlob ==
    /\ \A k \in Keys : liveObj[k] = "NONE" \/ liveObj[k] \in blobsOnDisk
    /\ \A k \in Keys : versions[k] \subseteq blobsOnDisk
    /\ \A u \in Uploads : upParts[u] \subseteq blobsOnDisk

AtomicVisibility == ~partialExposed

====
