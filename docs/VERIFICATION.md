# Formal Verification Ledger

Tektite formally verifies its highest-risk stateful and concurrent runtime protocols using **TLA+** checked exhaustively via [`everystate`](https://www.npmjs.com/package/everystate) (no JVM required). Every passing model is paired with a mutation-kill configuration (`*Broken*.cfg`) that flips a critical safety guard and **must fail** with exit code `12`.

## Audited State Machines

| #   | State Machine                                                   | Crate / Source                                                                            | Risk     | Outcome                                                                                                                                                                               |
| :-- | :-------------------------------------------------------------- | :---------------------------------------------------------------------------------------- | :------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 1   | `rfork` Capability Attenuation & `Nursery` Scoped Teardown      | `crates/tektite-runtime/src/rfork.rs`, `crates/tektite-runtime/src/nursery.rs`            | High     | Verified monotone attenuation, zero orphaned tasks, and cancellation note propagation (`tla/RforkNursery.tla`)                                                                        |
| 2   | Framed BLAKE3-64 WAL Append & Crash Recovery                    | `crates/tektite-runtime/src/wal_kv.rs`, `crates/tektite-runtime/src/sim.rs`               | High     | Caught and fixed full-file overwrite truncation in DST (`fs_append` added); verified zero torn-tail corruption (`tla/WalCrashRecovery.tla`)                                           |
| 3   | `back9-mux` Credit-Based Flow Control & Stream 0 Priority       | `crates/tektite-runtime/src/mux.rs`                                                       | High     | Verified credit conservation, closed-stream isolation, and non-starvable Stream 0 control delivery (`tla/Back9MuxFlowControl.tla`)                                                    |
| 4   | Multi-Worker `epoll` Connection Balancer & Slot Accounting      | `crates/tektite-runtime-core/src/app_platform_core.rs`                                    | High     | Verified bounded active connection counts, zero FD/slot leaks on handoff/drop, and fair least-loaded routing (`tla/EpollWorkerBalancer.tla`)                                          |
| 5   | RCU Snapshot Cache Coherence & Epoch Invalidation               | `crates/tektite-runtime-core/src/app_platform_core.rs`                                    | High     | Verified readers never observe stale snapshots after mutating writes (`tla/RcuCacheCoherence.tla`)                                                                                    |
| 6   | Web Session Lifecycle, Revocation, RBAC & CSRF Enforcement      | `crates/tektite-runtime-core/src/web_auth_core.rs`                                        | High     | Verified expired/revoked sessions are always rejected, non-admin roles cannot escalate, and CSRF tokens are enforced on mutations (`tla/AuthSessionSecurity.tla`)                     |
| 7   | RFC 9112 HTTP/1.1 Request Smuggling & Framing Parser            | `std/web_http.tek`, `std/web.tek`, `crates/tektite-runtime-core/src/app_platform_core.rs` | Critical | Verified zero `TE`+`CL` smuggling, duplicate `CL` conflict rejection, mandatory HTTP/1.1 `Host`, oversize caps, and no Keep-Alive reuse after framing errors (`tla/Http11Parser.tla`) |
| 8   | Generational Handle Table & MIR RAII Container-Escape Lifecycle | `crates/tektite-codegen-clif/src/c_runtime/buf_arr.h`, `crates/tektite-mir/src/lib.rs`    | Critical | Verified zero ABA stale-handle UAF and zero premature RAII drops after container stores (`tla/GenerationalHandleRaii.tla`, 2 mutation kills)                                          |
| 9   | Native C11 Bounded MPMC `sync_chan` Send/Recv/Close Protocol    | `crates/tektite-codegen-clif/src/c_runtime/sync_closures.h`                               | High     | Verified bounded ring capacity, exact message conservation, zero post-close sends, and zero stranded waiters on close (`tla/SyncMpmcChannel.tla`)                                     |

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

## Models 4–9: Web Framework, Concurrency, Memory Safety & Security (`everystate 0.4.12`)

| #   | Passing Spec                              | Mutation-Kill Config                                                                         | Invariants Proved                                                                                                                                                                              |
| :-- | :---------------------------------------- | :------------------------------------------------------------------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 4   | `tla/EpollWorkerBalancer.tla` / `.cfg`    | `tla/EpollWorkerBalancerBrokenLeak.cfg`                                                      | Active connection conservation, bounded worker queues, zero leaked connection slots on close                                                                                                   |
| 5   | `tla/RcuCacheCoherence.tla` / `.cfg`      | `tla/RcuCacheCoherenceBrokenNoBump.cfg`                                                      | Monotone version epochs; no reader serves stale cached page after write invalidation                                                                                                           |
| 6   | `tla/AuthSessionSecurity.tla` / `.cfg`    | `tla/AuthSessionSecurityBrokenNoCsrf.cfg`                                                    | No expired or revoked session acceptance, no role privilege escalation, mandatory CSRF verification                                                                                            |
| 7   | `tla/Http11Parser.tla` / `.cfg`           | `tla/Http11ParserBrokenTeCl.cfg`                                                             | `NoTeClSmuggling`, `NoClClConflict`, `MandatoryHost11`, `NoOversizeAccept`, `NoKeepAliveAfterError` (4,066 states / 1,109 distinct, depth 9)                                                   |
| 8   | `tla/GenerationalHandleRaii.tla` / `.cfg` | `tla/GenerationalHandleRaiiBrokenNoBump.cfg`, `tla/GenerationalHandleRaiiBrokenNoEscape.cfg` | `NoUseAfterFree`, `NoPrematureContainerDrop` (`Slots={1,2}`, `MaxGen=3`: 661 states / 100 distinct, depth 13)                                                                                  |
| 9   | `tla/SyncMpmcChannel.tla` / `.cfg`        | `tla/SyncMpmcChannelBrokenNoBroadcast.cfg`                                                   | `BoundedCapacity`, `Conservation`, `NoSendAfterClose`, `NoStrandedWaiterAfterClose` (`Producers={p1,p2}`, `Consumers={c1,c2}`, `Cap=2`, `MaxPerProd=2`: 1,364 states / 444 distinct, depth 14) |

---

## Assumptions, Bounds & Scope

- Models 1–9 check finite state bounds (`Tasks={1,2}`, `MaxOps=3`, `Streams={1,2}`, `MaxWindow=2`, `Slots={1,2}`, `MaxGen=3`, `Producers={p1,p2}`, `Consumers={c1,c2}`, `Cap=2`) sufficient to cover all concurrent interleavings, capability escalation paths, framing conflicts, ABA handle reuse, and crash-recovery cycles.
- Cryptographic collision resistance of BLAKE3-64 and OS kernel `fsync` durability guarantees are treated as axioms outside the TLA+ model.

## Deep Verification, Trace Conformance & Cross-Arch Differential Tests

In addition to exhaustive TLA+ model checking, `crates/tektite-cli/tests/verification_deep.rs` validates real runtime & compiler outputs directly against the formal specs and cross-architecture execution:

- **Live `qemu-aarch64` & Wine cross-target execution:** Compiles pure-Rust `--standalone --target linux-arm64` static ELFs and `--standalone --target windows-x86_64` PE32+ `.exe` binaries with `PATH=""`, verifying bit-for-bit stdout/exit parity under `qemu-aarch64` and headless Wine (or natively on Windows) against native `x86_64` and Cranelift JIT.
- **`everystate conform` trace conformance:** Drives real runtime state machines (`WalCrashRecovery`, `GenerationalHandleRaii`, `SyncMpmcChannel`, `Http11Parser`) and verifies both valid execution traces (PASS) and negative injected violation traces (REJECT).
- **Strict C11 `-Werror` sweep & evolutionary fuzzing:** Compiles emitted `.rel.c` under `-std=c11 -O3 -Wall -Wextra -Wshadow -Wformat=2 -Werror` and runs branch-guided fuzzing.

Set `TEKTITE_REQUIRE_DEEP_VERIFY=1` (enabled in Linux CI) to fail closed if `qemu-aarch64` or `everystate` is unavailable instead of skipping.

## Rerun Verification

```bash
./scripts/verify-tla.sh
TEKTITE_REQUIRE_DEEP_VERIFY=1 cargo test -p tektite-cli --test verification_deep --locked
```
