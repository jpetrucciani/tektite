# Formal Verification Ledger

Tektite formally verifies its highest-risk stateful and concurrent runtime protocols using **TLA+** checked exhaustively via [`everystate`](https://www.npmjs.com/package/everystate) (no JVM required). Every passing model is paired with a mutation-kill configuration (`*Broken*.cfg`) that flips a critical safety guard and **must fail** with exit code `12`.

## Audited State Machines

| #   | State Machine                                                      | Crate / Source                                                                                               | Risk     | Outcome                                                                                                                                                                                                                                          |
| :-- | :----------------------------------------------------------------- | :----------------------------------------------------------------------------------------------------------- | :------- | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1   | `rfork` Capability Attenuation & `Nursery` Scoped Teardown         | `crates/tektite-runtime/src/rfork.rs`, `crates/tektite-runtime/src/nursery.rs`                               | High     | Verified monotone attenuation, zero orphaned tasks, and cancellation note propagation (`tla/RforkNursery.tla`)                                                                                                                                   |
| 2   | Framed BLAKE3-64 WAL Append & Crash Recovery                       | `crates/tektite-runtime/src/wal_kv.rs`, `crates/tektite-runtime/src/sim.rs`                                  | High     | Caught and fixed full-file overwrite truncation in DST (`fs_append` added); verified zero torn-tail corruption (`tla/WalCrashRecovery.tla`)                                                                                                      |
| 3   | `back9-mux` Credit-Based Flow Control & Stream 0 Priority          | `crates/tektite-runtime/src/mux.rs`                                                                          | High     | Verified credit conservation, closed-stream isolation, and non-starvable Stream 0 control delivery (`tla/Back9MuxFlowControl.tla`)                                                                                                               |
| 4   | Multi-Worker `epoll` Connection Balancer & Slot Accounting         | `crates/tektite-runtime-core/src/app_platform_core.rs`                                                       | High     | Verified bounded active connection counts, zero FD/slot leaks on handoff/drop, and fair least-loaded routing (`tla/EpollWorkerBalancer.tla`)                                                                                                     |
| 5   | RCU Snapshot Cache Coherence & Epoch Invalidation                  | `crates/tektite-runtime-core/src/app_platform_core.rs`                                                       | High     | Verified readers never observe stale snapshots after mutating writes (`tla/RcuCacheCoherence.tla`)                                                                                                                                               |
| 6   | Web Session Lifecycle, Revocation, RBAC & CSRF Enforcement         | `crates/tektite-runtime-core/src/web_auth_core.rs`                                                           | High     | Verified expired/revoked sessions are always rejected, non-admin roles cannot escalate, and CSRF tokens are enforced on mutations (`tla/AuthSessionSecurity.tla`)                                                                                |
| 7   | RFC 9112 HTTP/1.1 Request Smuggling & Framing Parser               | `std/web_http.tek`, `std/web.tek`, `crates/tektite-runtime-core/src/app_platform_core.rs`                    | Critical | Verified zero `TE`+`CL` smuggling, duplicate `CL` conflict rejection, mandatory HTTP/1.1 `Host`, oversize caps, and no Keep-Alive reuse after framing errors (`tla/Http11Parser.tla`)                                                            |
| 8   | Generational Handle Table & MIR RAII Container-Escape Lifecycle    | `crates/tektite-codegen-clif/src/c_runtime/buf_arr.h`, `crates/tektite-mir/src/lib.rs`                       | Critical | Verified zero ABA stale-handle UAF and zero premature RAII drops after container stores (`tla/GenerationalHandleRaii.tla`, 2 mutation kills)                                                                                                     |
| 9   | Native C11 Bounded MPMC `sync_chan` Send/Recv/Close Protocol       | `crates/tektite-codegen-clif/src/c_runtime/sync_closures.h`                                                  | High     | Verified bounded ring capacity, exact message conservation, zero post-close sends, and zero stranded waiters on close (`tla/SyncMpmcChannel.tla`)                                                                                                |
| 10  | Browser WASM Event-Scoped Arena & Persistent Slot Disjointness     | `crates/tektite-codegen-clif/src/wasm_emit.rs`, `crates/tektite-runtime-core/src/dom_core.rs`                | Critical | Verified zero transient heap leak at quiescence, bogus reset guard, and persistent string slot immunity to arena resets (`tla/WasmArenaSafety.tla`)                                                                                              |
| 11  | Offline-First WASM Durable Outbox, Idempotency & GET Staleness     | `crates/tektite-runtime-core/src/dom_core.rs`, `examples/57_fullstack_auth_offline_wasm/`                    | Critical | Verified at-most-once server commits under lost ACKs/retries, monotonic GET staleness drop, durable outbox until ACK, and `401`/`403` retry halting (`tla/WasmOfflineSync.tla`)                                                                  |
| 12  | HTTP/1.1 Keep-Alive & `epoll(7)` Server Connection Lifecycle       | `crates/tektite-runtime-core/src/app_platform_core.rs`, `examples/56`–`57` `server.tek`                      | High     | Verified zero stranded Keep-Alive sockets, `IdleKeepAlive` always armed in `epoll`, closed sockets removed from `epoll`, and framing errors never recycled (`tla/WebConnLifecycle.tla`)                                                          |
| 13  | Keyed Client CRUD Store, Hash Router & Logout Cache Isolation      | `crates/tektite-runtime-core/src/dom_core.rs`, `examples/57_fullstack_auth_offline_wasm/`                    | High     | Verified stale GET snapshots never resurrect locally deleted rows while outbox deletes are pending, hash route changes close dropdowns, and logout clears private stores (`tla/WasmStoreRouter.tla`)                                             |
| 14  | Multi-Tenant Per-User Notes RBAC & Scoped DataTable Isolation      | `examples/57_fullstack_auth_offline_wasm/server.tek`, `examples/57_fullstack_auth_offline_wasm/frontend.tek` | Critical | Verified strict per-user read isolation (`notes:read:own`), owner-only edit/delete (`notes:write:own`), and admin cross-user edit/delete/purge (`notes:read:all`, `notes:write:all`, `notes:delete:all`) (`tla/AuthMultiTenantNotes.tla`)        |
| 15  | Non-Blocking Pub/Sub SSE Hub Topic Isolation & Backpressure        | `crates/tektite-runtime-core/src/app_platform_core.rs`, `examples/57_fullstack_auth_offline_wasm/`           | Critical | Verified strict topic isolation across tenants (`user:alice`, `user:bob`, `role:admin`), bounded `64 KiB` per-client send queues, non-stalling slow-consumer eviction, and clean disconnected state (`tla/WebHubSseFanout.tla`)                  |
| 16  | Multi-Replica SSE Pub/Sub Bridge (Redis / PG `LISTEN/NOTIFY`)      | `crates/tektite-runtime-core/src/app_platform_core.rs`, `crates/tektite-runtime-core/src/wire_db_core.rs`    | Critical | Verified CSPRNG `replica_id` echo-loop suppression, strict cross-tenant isolation across bridged replicas, and bounded `4,096`-frame outgoing bridge queue (`tla/WebHubMultiReplicaBridge.tla`)                                                  |
| 17  | Ephemeral (`_`-Prefixed) vs Persistent WASM Store Reload/Logout    | `crates/tektite-runtime-core/src/dom_core.rs`, `examples/57`–`58`                                            | High     | Verified `_`-prefixed ephemeral stores (`_sel`, `_svcs`) never persist to `localStorage` or resurrect across page reloads, while persistent user stores never leak across logout (`tla/WasmEphemeralReload.tla`)                                 |
| 18  | Lazy POSIX Thread Pool `atexit` Shutdown & Join/Detach Protocol    | `crates/tektite-codegen-clif/src/c_runtime/sync_closures.h`                                                  | Critical | Verified `tk_pool_shutdown` never blocks on unjoined/detached running workers (no exit deadlock), cleanly joins every idle worker with zero leaks, and clears `busy` before signaling `done_cv` (`tla/WorkerPoolShutdown.tla`, 2 mutation kills) |
| 19  | Generational `StrSlab` Slot Reuse & `O(1)` Direct-Mapped TLS Cache | `crates/tektite-runtime/src/stdlib_abi.rs`, `crates/tektite-codegen-clif/src/c_runtime/full_str_fast.h`      | Critical | Verified strict `O(1)` lookup/eviction after `str_arena_reset` (zero `O(N)` full-table cache copy), zero stale ABA reads across slot reuse, and exact handle-epoch coherence (`tla/StrSlabTlsCache.tla`, 2 mutation kills)                       |
| 20  | Local S3 Sharded CAS Blob GC, Versioning & Multipart Atomic Commit | `examples/66_local_s3_service.tek`                                                                           | Critical | Verified zero dangling CAS blobs across live objects/versions/open multipart parts, atomic commit visibility, and strong read-after-write (`tla/S3CasMultipart.tla`, 2 mutation kills)                                                           |
| 21  | Lock-Free 64-Byte Padded `TkAtomicSlot` Generational Slab          | `crates/tektite-codegen-clif/src/c_runtime/sync_closures.h`                                                  | Critical | Verified odd/even live/dead generation parity and zero stale-handle ABA hits after `tk_atomic_free` + slot reuse (`tla/LockFreeAtomicSlab.tla`, 2 mutation kills)                                                                                |
| 22  | C11 `0x7E`/`0x7D` Fast String Arena Large-Node Reclaim & Exit      | `crates/tektite-codegen-clif/src/c_runtime/full_str_fast.h`                                                  | Critical | Verified zero double-free on `> 4 KB` heap-backed large nodes, immediate reclaim on nested `str_arena_reset`, and exact `atexit` cleanup (`tla/MtFastStrArena.tla`, 2 mutation kills)                                                            |
| 23  | Lock-Free C11 `TkC11Router` Mirror Precedence & Collision Fallback | `crates/tektite-codegen-clif/src/c_release.rs`, `crates/tektite-runtime-core/src/app_platform_core.rs`       | High     | Verified exact-before-param precedence matches Rust `RouterTable` regardless of add order and 64-slot bucket collisions always fall back safely (`tla/C11RouterMirror.tla`, 2 mutation kills)                                                    |
| 24  | Cross-Thread Handle Reclamation & Split-Counter Unpooled Exit      | `crates/tektite-codegen-clif/src/c_runtime/{buf_arr.h,composite.h,sync_closures.h}`                          | Critical | Verified zero UAF on channel handoff, zero double-reclaim, zero slot leaks across threads, exact `TK_MT_OWNER_ALIVE_BIT` retirement across thread incarnations, and monotonic gen-bump ABA safety (`tla/CrossThreadBufReclaim.tla`, 4 mutation kills) |
| 25  | Lock-Free Generational `TkPollSlot` Event-Loop Reactor             | `crates/tektite-codegen-clif/src/c_runtime/buf_arr.h`                                                        | Critical | Verified deferred kernel-fd teardown while `active_ops > 0` (`NoUseAfterClose`, `NoDoubleClose`), generation-checked pin rejection after slot reuse (`NoStaleHandleAccept`), and unregistered-fd event suppression (`tla/NetPollReactor.tla`, 3 mutation kills) |
| 26  | Lock-Free `std::jit` Quiescent-State Executable Slab Reclamation   | `crates/tektite-jit-rt/src/lib.rs`                                                                           | Critical | Verified zero use-after-free on concurrent `tk_rt_jit_call*` vs `tk_rt_jit_ctx_free` (`NoUseAfterFree`), zero stale `TL_JIT_CACHE` hits after generation bump (`NoStaleCacheHit`), and exact `ACTIVE_CALLS` accounting (`tla/JitSlabReclaim.tla`, 38,896 states, 2 mutation kills) |

---

## Model 1: `RforkNursery` (`tla/RforkNursery.tla`)

### Code Mapping

- `SpawnTask(t, reqCaps)` → `crates/tektite-runtime/src/nursery.rs::run_scoped` + `rfork.rs::CapMask::attenuate`
- `CompleteTask(t)` → `crates/tektite-runtime/src/nursery.rs::run_scoped` (`Ok` worker completion)
- `FailTask(t)` → `crates/tektite-runtime/src/nursery.rs::run_scoped` (`Err` worker failure calling `NoteGroup::post("cancel")`)
- `CancelTask(t)` → `crates/tektite-runtime/src/rfork.rs::NoteGroup::check`
- `ExitNursery` → `crates/tektite-runtime/src/nursery.rs::run_scoped` (`std::thread::scope` join barrier)

### Properties Checked

- `TypeOK`: Every capability set, task state, note flag, and exit flag stays within its domain.
- `CapabilityMonotonicity`: `\A t \in Tasks: childCaps[t] \subseteq parentCaps` (no child can ever escalate to `SysRaw` or any capability not held by its parent).
- `NoOrphanedTasks`: `nurseryExited => \A t \in Tasks: taskState[t] /= "Running"`.
- `FailureRaisesNote`: Any failed task guarantees `notePending = TRUE`.

### Model-Checking & Mutation-Kill Results (`everystate 0.4.12`)

| Config                                 | Bounds & Flags                                                           | Exit Code | Generated States | Distinct States | Depth | Verdict                                                                                     |
| :------------------------------------- | :----------------------------------------------------------------------- | --------: | ---------------: | --------------: | ----: | :------------------------------------------------------------------------------------------ |
| `tla/RforkNursery.cfg`                 | `Tasks={1,2}`, `EnforceMonotoneAttenuation=TRUE`, `WaitForAllTasks=TRUE` |       `0` |            1,985 |           1,137 |     6 | **PASS**                                                                                    |
| `tla/RforkNurseryBrokenEscalation.cfg` | `Tasks={1,2}`, `EnforceMonotoneAttenuation=FALSE`                        |      `12` |               10 |              10 |     2 | **MUTATION KILLED** (`CapabilityMonotonicity` violated in 2 steps: child acquired `SysRaw`) |

---

## Model 2: `WalCrashRecovery` (`tla/WalCrashRecovery.tla`)

### Code Mapping

- `BeginAppend` → `crates/tektite-runtime/src/wal_kv.rs::run_wal_kv_cycle` / `sim.rs::run_wal_crash_fuzz`
- `CommitAppend` → `crates/tektite-runtime/src/sim.rs::SimRuntime::fs_append` (`Ok`)
- `CrashTornAppend` → `crates/tektite-runtime/src/sim.rs::SimRuntime::fs_append` (`Err` torn tail)
- `RecoverReplay` → `crates/tektite-runtime/src/wal_kv.rs` + `sim.rs::replay_wal_bytes` + `fs_truncate`

### Properties Checked

- `TypeOK`: Phase, committed counters, tail state, and corruption flag stay well-typed.
- `CommittedDurable`: `durableOnDisk = oracleCommitted` (fsynced prefix is never lost by subsequent torn appends).
- `NoCorruptedCommit`: `~corruptedApplied` (torn tails are never accepted as committed frames).
- `CleanWhenReady`: `phase = "Ready" => tailState = "Clean"`.

### Model-Checking & Mutation-Kill Results (`everystate 0.4.12`)

| Config                                     | Bounds & Flags                      | Exit Code | Generated States | Distinct States | Depth | Verdict                                                                              |
| :----------------------------------------- | :---------------------------------- | --------: | ---------------: | --------------: | ----: | :----------------------------------------------------------------------------------- |
| `tla/WalCrashRecovery.cfg`                 | `MaxOps=3`, `VerifyChecksums=TRUE`  |       `0` |               14 |              10 |     7 | **PASS**                                                                             |
| `tla/WalCrashRecoveryBrokenNoChecksum.cfg` | `MaxOps=3`, `VerifyChecksums=FALSE` |      `12` |                6 |               6 |     4 | **MUTATION KILLED** (`NoCorruptedCommit` violated at depth 4 after torn tail replay) |

---

## Model 3: `Back9MuxFlowControl` (`tla/Back9MuxFlowControl.tla`)

### Code Mapping

- `SendData(s, n)` → `crates/tektite-runtime/src/mux.rs::MuxSession::send_data`
- `RecvAndReplenish(s, n)` → `crates/tektite-runtime/src/mux.rs::MuxSession::recv_data` + `replenish`
- `SendControl` / `DeliverControl` → `crates/tektite-runtime/src/mux.rs::MuxSession::send_control` / `pop_control` (Stream 0)
- `CloseStream(s)` → `crates/tektite-runtime/src/mux.rs::MuxSession::close_stream`

### Properties Checked

- `TypeOK`: Stream credits, in-flight counters, closed flags, and Stream 0 queue remain well-typed.
- `CreditConservation`: `\A s \in Streams: credit[s] + inFlight[s] = MaxWindow` (no credit leaks or negative windows).
- `ControlNeverStarved`: Stream 0 control frames are always deliverable regardless of data-stream credit exhaustion.
- `ClosedStreamNoNewData`: Once closed, no new data frames are admitted on that stream.

### Model-Checking & Mutation-Kill Results (`everystate 0.4.12`)

| Config                                      | Bounds & Flags                                                | Exit Code | Generated States | Distinct States | Depth | Verdict                                                                                          |
| :------------------------------------------ | :------------------------------------------------------------ | --------: | ---------------: | --------------: | ----: | :----------------------------------------------------------------------------------------------- |
| `tla/Back9MuxFlowControl.cfg`               | `Streams={1,2}`, `MaxWindow=2`, `ControlBypassesCredit=TRUE`  |       `0` |              397 |             108 |     9 | **PASS**                                                                                         |
| `tla/Back9MuxFlowControlBrokenOverflow.cfg` | `Streams={1,2}`, `MaxWindow=2`, `ControlBypassesCredit=FALSE` |      `12` |               35 |              23 |     4 | **MUTATION KILLED** (`ControlNeverStarved` violated at depth 4 when Stream 0 shares data credit) |

---

## Models 4–25: Web Framework, Full-Stack WASM, Multi-Replica SSE, Concurrency, Memory Safety & Security (`everystate 0.4.14`)

| #   | Passing Spec                                | Mutation-Kill Config                                                                                  | Invariants Proved                                                                                                                                                                              |
| :-- | :------------------------------------------ | :---------------------------------------------------------------------------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 4   | `tla/EpollWorkerBalancer.tla` / `.cfg`      | `tla/EpollWorkerBalancerBrokenLeak.cfg`                                                               | Active connection conservation, bounded worker queues, zero leaked connection slots on close                                                                                                   |
| 5   | `tla/RcuCacheCoherence.tla` / `.cfg`        | `tla/RcuCacheCoherenceBrokenNoBump.cfg`                                                               | Monotone version epochs; no reader serves stale cached page after write invalidation                                                                                                           |
| 6   | `tla/AuthSessionSecurity.tla` / `.cfg`      | `tla/AuthSessionSecurityBrokenNoCsrf.cfg`                                                             | No expired or revoked session acceptance, no role privilege escalation, mandatory CSRF verification                                                                                            |
| 7   | `tla/Http11Parser.tla` / `.cfg`             | `tla/Http11ParserBrokenTeCl.cfg`                                                                      | `NoTeClSmuggling`, `NoClClConflict`, `MandatoryHost11`, `NoOversizeAccept`, `NoKeepAliveAfterError` (4,066 states / 1,109 distinct, depth 9)                                                   |
| 8   | `tla/GenerationalHandleRaii.tla` / `.cfg`   | `tla/GenerationalHandleRaiiBrokenNoBump.cfg`, `tla/GenerationalHandleRaiiBrokenNoEscape.cfg`          | `NoUseAfterFree`, `NoPrematureContainerDrop` (`Slots={1,2}`, `MaxGen=3`: 661 states / 100 distinct, depth 13)                                                                                  |
| 9   | `tla/SyncMpmcChannel.tla` / `.cfg`          | `tla/SyncMpmcChannelBrokenNoBroadcast.cfg`                                                            | `BoundedCapacity`, `Conservation`, `NoSendAfterClose`, `NoStrandedWaiterAfterClose` (`Producers={p1,p2}`, `Consumers={c1,c2}`, `Cap=2`, `MaxPerProd=2`: 1,364 states / 444 distinct, depth 14) |
| 10  | `tla/WasmArenaSafety.tla` / `.cfg`          | `tla/WasmArenaSafetyBrokenResetPersist.cfg`                                                           | `HeapAlwaysAboveBase`, `DisjointPersistRegion`, `PersistNeverCorrupted`, `ZeroLeakAtQuiescence`, `MarksMonotonic` (`MaxDepth=2`, `HeapBase=4`, `MaxHeap=7`: 111 states / 30 distinct, depth 7) |
| 11  | `tla/WasmOfflineSync.tla` / `.cfg`          | `tla/WasmOfflineSyncBrokenNoIdempotency.cfg`, `tla/WasmOfflineSyncBrokenNoGenGuard.cfg`               | `NoDuplicateServerCommit`, `NoStaleReadOverwrite`, `OutboxDurableUntilAck`, `AuthErrorHaltsRetry` (`MaxMutations=2`, `MaxGets=2`: 6,461 states / 1,504 distinct, depth 19)                     |
| 12  | `tla/WebConnLifecycle.tla` / `.cfg`         | `tla/WebConnLifecycleBrokenNoClose.cfg`                                                               | `NoStrandedKeepAliveLeak`, `ClosedNeverInEpoll`, `ErrorNeverRecycled`, `IdleKeepAliveArmedInEpoll` (`Conns={c1,c2}`: 987 states / 289 distinct, depth 13)                                      |
| 13  | `tla/WasmStoreRouter.tla` / `.cfg`          | `tla/WasmStoreRouterBrokenStaleResurrect.cfg`, `tla/WasmStoreRouterBrokenLogoutLeak.cfg`              | `DeletedNotResurrected`, `LogoutClearsPrivateStore` (`Keys={k1,k2}`, `Routes={"/notes","/sync","/admin"}`: 661 states / 108 distinct, depth 9)                                                 |
| 14  | `tla/AuthMultiTenantNotes.tla` / `.cfg`     | `tla/AuthMultiTenantNotesBrokenNoReadIsolation.cfg`, `tla/AuthMultiTenantNotesBrokenNoOwnerCheck.cfg` | `NoCrossUserReadLeak`, `NoUnauthorizedMutation` (`Users={"alice","bob","admin"}`, `Notes={"n1","n2"}`: 265 states / 36 distinct, depth 6)                                                      |
| 15  | `tla/WebHubSseFanout.tla` / `.cfg`          | `tla/WebHubSseFanoutBrokenCrossTopicLeak.cfg`, `tla/WebHubSseFanoutBrokenNoBackpressureEvict.cfg`     | `TopicIsolation`, `BoundedQueues`, `EvictedClean` (`Clients={"c_alice","c_bob","c_admin"}`, `MaxQueue=2`: 901 states / 125 distinct, depth 13)                                                 |
| 16  | `tla/WebHubMultiReplicaBridge.tla` / `.cfg` | `tla/WebHubMultiReplicaBridgeBrokenEchoLoop.cfg`, `tla/WebHubMultiReplicaBridgeBrokenCrossTenant.cfg` | `NoEchoLoop`, `NoCrossTenantBridgeLeak`, `BoundedBridgeOutbox` (`Replicas={"rA","rB"}`, `MaxOutbox=2`: 6,281 states / 712 distinct, depth 11)                                                  |
| 17  | `tla/WasmEphemeralReload.tla` / `.cfg`      | `tla/WasmEphemeralReloadBrokenPersistEph.cfg`, `tla/WasmEphemeralReloadBrokenLogoutLeak.cfg`          | `NoStaleEphemeralAfterReload`, `NoCrossUserPersistLeak`, `PersistentCoherentWhenAuthed` (`Rows={r1,r2}`, `Docs={d1,d2}`: 155 states / 33 distinct, depth 6)                                    |
| 18  | `tla/WorkerPoolShutdown.tla` / `.cfg`       | `tla/WorkerPoolShutdownBrokenJoinBusy.cfg`, `tla/WorkerPoolShutdownBrokenBusyOrder.cfg`               | `NoHangOnDetachedExit`, `NoCleanExitLeak`, `NoPrematureFree` (`Workers={1,2}`: 266 states / 150 distinct, depth 13)                                                                            |
| 19  | `tla/StrSlabTlsCache.tla` / `.cfg`          | `tla/StrSlabTlsCacheBrokenFullCopy.cfg`, `tla/StrSlabTlsCacheBrokenNoEpoch.cfg`                       | `NoStaleRead`, `BoundedLookupWork` (`Slots={1,2}`, `Threads={1,2}`, `MaxEpoch=2`: 1,207,145 states / 102,366 distinct, depth 18)                                                               |
| 20  | `tla/S3CasMultipart.tla` / `.cfg`           | `tla/S3CasMultipartBrokenNoGcGuard.cfg`, `tla/S3CasMultipartBrokenPartialVisible.cfg`                 | `NoDanglingBlob`, `AtomicVisibility`, `StrongReadAfterWrite` (`Keys={"k1","k2"}`, `Blobs={"b1","b2","b3"}`, `Uploads={"u1"}`: 25,107 states / 2,167 distinct, depth 12)                        |
| 21  | `tla/LockFreeAtomicSlab.tla` / `.cfg`       | `tla/LockFreeAtomicSlabBrokenNoGenBump.cfg`, `tla/LockFreeAtomicSlabBrokenEvenLiveGen.cfg`            | `GenParityInvariant`, `NoStaleHandleLookup` (`Slots={1,2}`, `MaxGen=7`: 369 states / 64 distinct, depth 15)                                                                                    |
| 22  | `tla/MtFastStrArena.tla` / `.cfg`           | `tla/MtFastStrArenaBrokenLeakOnReset.cfg`, `tla/MtFastStrArenaBrokenDoubleFree.cfg`                   | `NoDoubleFree`, `NoLeakOnReset`, `ExactCleanupAtExit` (`MaxNodes=3`: 329 states / 130 distinct, depth 9)                                                                                       |
| 23  | `tla/C11RouterMirror.tla` / `.cfg`          | `tla/C11RouterMirrorBrokenParamBeforeExact.cfg`, `tla/C11RouterMirrorBrokenNoCollisionFallback.cfg`   | `ExactPrecedenceMatchesRust`, `CollisionAlwaysSafe` (`Routers={1,65}`: 151 states / 45 distinct, depth 5)                                                                                      |
| 24  | `tla/CrossThreadBufReclaim.tla` / `.cfg`    | `tla/CrossThreadBufReclaimBrokenNoMonotonicBump.cfg`, `tla/CrossThreadBufReclaimBrokenNoAliveBit.cfg`, `tla/CrossThreadBufReclaimBrokenNoRemoteFree.cfg`, `tla/CrossThreadBufReclaimBrokenJobCleanup.cfg` | `NoUseAfterFree`, `NoDoubleReclaim`, `NoSlotLeak`, `NoLostReclaim`, `NoStaleHandleAccept` (`MaxSlots=2`, `MaxAllocsPerInc=2`, `MaxIncarnations=2`: 818 states / 465 distinct, depth 16)         |
| 25  | `tla/NetPollReactor.tla` / `.cfg`           | `tla/NetPollReactorBrokenNoGenCheck.cfg`, `tla/NetPollReactorBrokenImmediateClose.cfg`, `tla/NetPollReactorBrokenNoClearOnDel.cfg` | `NoUseAfterClose`, `NoDoubleClose`, `NoStaleHandleAccept`, `NoStaleEventDelivery`, `CleanFreeState`, `ActiveOpsExact` (`Workers={"w1","w2"}`, `Fds={1,2}`, `MaxGen=2`: 2,602 states / 435 distinct, depth 14) |

---

## Assumptions, Bounds & Scope

- Models 1–25 (**25 passing specs + 43 mutation-kill configs**) check finite state bounds sufficient to cover all concurrent interleavings, capability escalation paths, framing conflicts, ABA handle reuse, cross-thread slot/slab reclamation & unpooled thread-exit retirement, lock-free generational `epoll`/`kqueue` reactor pinning & deferred teardown, WASM arena resets, offline-sync retries/out-of-order reads, keyed CRUD store deletes & logout isolation, multi-tenant per-user RBAC isolation, Keep-Alive connection leaks, S3 CAS GC/multipart atomicity, and crash-recovery cycles.
- Cryptographic collision resistance of BLAKE3-64 and OS kernel `fsync` durability guarantees are treated as axioms outside the TLA+ model.

## Deep Verification, Trace Conformance, Sanitizer Gates & Cross-Arch Differential Tests

In addition to exhaustive TLA+ model checking, `crates/tektite-cli/tests/verification_deep.rs` and `crates/tektite-cli/tests/runtime_stress_fuzz.rs` validate real runtime & compiler outputs directly against the formal specs, sanitizers, and cross-architecture execution:

- **Live `qemu-aarch64` & Wine cross-target execution:** Compiles pure-Rust `--standalone --target linux-arm64` static ELFs and `--standalone --target windows-x86_64` PE32+ `.exe` binaries with `PATH=""`, verifying bit-for-bit stdout/exit parity under `qemu-aarch64` and headless Wine (or natively on Windows) against native `x86_64` and Cranelift JIT.
- **`everystate conform` trace conformance:** Drives real runtime state machines (`WalCrashRecovery`, `GenerationalHandleRaii`, `SyncMpmcChannel`, `CrossThreadBufReclaim`, `NetPollReactor`) and verifies both valid execution traces (PASS) and negative injected violation traces (REJECT).
- **Default TSan + ASan/LSan + UBSan concurrency & allocator-HWM gates (`runtime_stress_fuzz.rs` Suites 1–9):**
  - 5-way tier + ST/MT differential string/buffer fuzzer, cross-lifetime container arena poisoning matrix, 14-scenario `4×` RSS retention soak (`0 KB` steady-state growth), live-pipe `stdout_flush()` latency matrix, cross-thread handoff & `1,050,000`-buf slot reclamation, exact `rt_mem_stats` HWM assertions across 29 `buf_new`/19 `arr_new` boundaries + 5,000-live bursts + 20-bit gen wraparound + 2-wave 80-thread unpooled state recycling, Cranelift JIT vs Release C11 MT parity, `-fsanitize=thread` + `-fsanitize=address,undefined` (`-fno-sanitize-recover=all`) across all 7 native handle types (`Buf`/`Arr`/`Obj`/`Enum`/`Map`/`SKeyMap`/`SoA`), MPMC contention, concurrent double-free races, forged/stale/cross-incarnation handles, zero-capacity boundaries, and Suite 9 covering `rwlock_*`, lock-free `sync_chan`, multi-client `net_poll_*` reactors, and concurrent `net_poll_free` vs `net_poll_wait` across JIT, strict C11 `-Werror`, TSan, and ASan+LSan+UBSan.
- **Strict C11 `-Werror` sweep & evolutionary fuzzing:** Compiles emitted `.rel.c` under `-std=c11 -O3 -Wall -Wextra -Wshadow -Wformat=2 -Werror` and runs branch-guided fuzzing.

Set `TEKTITE_REQUIRE_DEEP_VERIFY=1` (enabled in Linux CI) to fail closed if `qemu-aarch64`, `everystate`, or sanitizer runtimes are unavailable instead of skipping.

## Rerun Verification

```bash
./scripts/verify-tla.sh
node scripts/test-wasm-runtime.mjs docs/public/studio
TEKTITE_REQUIRE_DEEP_VERIFY=1 cargo test -p tektite-cli --test verification_deep --test runtime_stress_fuzz --locked
```
