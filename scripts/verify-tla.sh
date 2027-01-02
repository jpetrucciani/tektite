#!/usr/bin/env bash
set -euo pipefail

EVERYSTATE="${EVERYSTATE:-everystate}"
if ! command -v "${EVERYSTATE}" >/dev/null 2>&1; then
  EVERYSTATE="npx --yes everystate@0.4.12"
fi

run_pass() {
  local spec="$1"
  local cfg="${2:-}"
  echo "==> PASS check: ${spec} ${cfg}"
  if [[ -n ${cfg} ]]; then
    ${EVERYSTATE} -workers auto -config "${cfg}" "${spec}"
  else
    ${EVERYSTATE} -workers auto "${spec}"
  fi
}

run_expect_fail() {
  local expected_exit="$1"
  local cfg="$2"
  local spec="$3"
  echo "==> MUTATION-KILL check (expect exit ${expected_exit}): ${cfg} (${spec})"
  set +e
  ${EVERYSTATE} -config "${cfg}" "${spec}"
  local rc=$?
  set -e
  if [[ ${rc} -ne ${expected_exit} ]]; then
    echo "error: expected exit ${expected_exit} for ${cfg}, got ${rc}" >&2
    exit 1
  fi
}

run_pass tla/RforkNursery.tla tla/RforkNursery.cfg
run_expect_fail 12 tla/RforkNurseryBrokenEscalation.cfg tla/RforkNursery.tla

run_pass tla/WalCrashRecovery.tla tla/WalCrashRecovery.cfg
run_expect_fail 12 tla/WalCrashRecoveryBrokenNoChecksum.cfg tla/WalCrashRecovery.tla

run_pass tla/Back9MuxFlowControl.tla tla/Back9MuxFlowControl.cfg
run_expect_fail 12 tla/Back9MuxFlowControlBrokenOverflow.cfg tla/Back9MuxFlowControl.tla

run_pass tla/EpollWorkerBalancer.tla tla/EpollWorkerBalancer.cfg
run_expect_fail 12 tla/EpollWorkerBalancerBrokenLeak.cfg tla/EpollWorkerBalancer.tla

run_pass tla/RcuCacheCoherence.tla tla/RcuCacheCoherence.cfg
run_expect_fail 12 tla/RcuCacheCoherenceBrokenNoBump.cfg tla/RcuCacheCoherence.tla

run_pass tla/AuthSessionSecurity.tla tla/AuthSessionSecurity.cfg
run_expect_fail 12 tla/AuthSessionSecurityBrokenNoCsrf.cfg tla/AuthSessionSecurity.tla

run_pass tla/Http11Parser.tla tla/Http11Parser.cfg
run_expect_fail 12 tla/Http11ParserBrokenTeCl.cfg tla/Http11Parser.tla

run_pass tla/GenerationalHandleRaii.tla tla/GenerationalHandleRaii.cfg
run_expect_fail 12 tla/GenerationalHandleRaiiBrokenNoBump.cfg tla/GenerationalHandleRaii.tla
run_expect_fail 12 tla/GenerationalHandleRaiiBrokenNoEscape.cfg tla/GenerationalHandleRaii.tla

run_pass tla/SyncMpmcChannel.tla tla/SyncMpmcChannel.cfg
run_expect_fail 12 tla/SyncMpmcChannelBrokenNoBroadcast.cfg tla/SyncMpmcChannel.tla

run_pass tla/WasmArenaSafety.tla tla/WasmArenaSafety.cfg
run_expect_fail 12 tla/WasmArenaSafetyBrokenResetPersist.cfg tla/WasmArenaSafety.tla

run_pass tla/WasmOfflineSync.tla tla/WasmOfflineSync.cfg
run_expect_fail 12 tla/WasmOfflineSyncBrokenNoIdempotency.cfg tla/WasmOfflineSync.tla
run_expect_fail 12 tla/WasmOfflineSyncBrokenNoGenGuard.cfg tla/WasmOfflineSync.tla

run_pass tla/WebConnLifecycle.tla tla/WebConnLifecycle.cfg
run_expect_fail 12 tla/WebConnLifecycleBrokenNoClose.cfg tla/WebConnLifecycle.tla

run_pass tla/WasmStoreRouter.tla tla/WasmStoreRouter.cfg
run_expect_fail 12 tla/WasmStoreRouterBrokenStaleResurrect.cfg tla/WasmStoreRouter.tla
run_expect_fail 12 tla/WasmStoreRouterBrokenLogoutLeak.cfg tla/WasmStoreRouter.tla

run_pass tla/AuthMultiTenantNotes.tla tla/AuthMultiTenantNotes.cfg
run_expect_fail 12 tla/AuthMultiTenantNotesBrokenNoReadIsolation.cfg tla/AuthMultiTenantNotes.tla
run_expect_fail 12 tla/AuthMultiTenantNotesBrokenNoOwnerCheck.cfg tla/AuthMultiTenantNotes.tla

run_pass tla/WebHubSseFanout.tla tla/WebHubSseFanout.cfg
run_expect_fail 12 tla/WebHubSseFanoutBrokenCrossTopicLeak.cfg tla/WebHubSseFanout.tla
run_expect_fail 12 tla/WebHubSseFanoutBrokenNoBackpressureEvict.cfg tla/WebHubSseFanout.tla

run_pass tla/WebHubMultiReplicaBridge.tla tla/WebHubMultiReplicaBridge.cfg
run_expect_fail 12 tla/WebHubMultiReplicaBridgeBrokenEchoLoop.cfg tla/WebHubMultiReplicaBridge.tla
run_expect_fail 12 tla/WebHubMultiReplicaBridgeBrokenCrossTenant.cfg tla/WebHubMultiReplicaBridge.tla

run_pass tla/WasmEphemeralReload.tla tla/WasmEphemeralReload.cfg
run_expect_fail 12 tla/WasmEphemeralReloadBrokenPersistEph.cfg tla/WasmEphemeralReload.tla
run_expect_fail 12 tla/WasmEphemeralReloadBrokenLogoutLeak.cfg tla/WasmEphemeralReload.tla

run_pass tla/WorkerPoolShutdown.tla tla/WorkerPoolShutdown.cfg
run_expect_fail 12 tla/WorkerPoolShutdownBrokenJoinBusy.cfg tla/WorkerPoolShutdown.tla
run_expect_fail 12 tla/WorkerPoolShutdownBrokenBusyOrder.cfg tla/WorkerPoolShutdown.tla

run_pass tla/StrSlabTlsCache.tla tla/StrSlabTlsCache.cfg
run_expect_fail 12 tla/StrSlabTlsCacheBrokenFullCopy.cfg tla/StrSlabTlsCache.tla
run_expect_fail 12 tla/StrSlabTlsCacheBrokenNoEpoch.cfg tla/StrSlabTlsCache.tla

run_pass tla/S3CasMultipart.tla tla/S3CasMultipart.cfg
run_expect_fail 12 tla/S3CasMultipartBrokenNoGcGuard.cfg tla/S3CasMultipart.tla
run_expect_fail 12 tla/S3CasMultipartBrokenPartialVisible.cfg tla/S3CasMultipart.tla

run_pass tla/LockFreeAtomicSlab.tla tla/LockFreeAtomicSlab.cfg
run_expect_fail 12 tla/LockFreeAtomicSlabBrokenNoGenBump.cfg tla/LockFreeAtomicSlab.tla
run_expect_fail 12 tla/LockFreeAtomicSlabBrokenEvenLiveGen.cfg tla/LockFreeAtomicSlab.tla

run_pass tla/MtFastStrArena.tla tla/MtFastStrArena.cfg
run_expect_fail 12 tla/MtFastStrArenaBrokenLeakOnReset.cfg tla/MtFastStrArena.tla
run_expect_fail 12 tla/MtFastStrArenaBrokenDoubleFree.cfg tla/MtFastStrArena.tla

run_pass tla/C11RouterMirror.tla tla/C11RouterMirror.cfg
run_expect_fail 12 tla/C11RouterMirrorBrokenParamBeforeExact.cfg tla/C11RouterMirror.tla
run_expect_fail 12 tla/C11RouterMirrorBrokenNoCollisionFallback.cfg tla/C11RouterMirror.tla

run_pass tla/CrossThreadBufReclaim.tla tla/CrossThreadBufReclaim.cfg
run_expect_fail 12 tla/CrossThreadBufReclaimBrokenNoMonotonicBump.cfg tla/CrossThreadBufReclaim.tla
run_expect_fail 12 tla/CrossThreadBufReclaimBrokenNoAliveBit.cfg tla/CrossThreadBufReclaim.tla
run_expect_fail 12 tla/CrossThreadBufReclaimBrokenNoRemoteFree.cfg tla/CrossThreadBufReclaim.tla
run_expect_fail 12 tla/CrossThreadBufReclaimBrokenJobCleanup.cfg tla/CrossThreadBufReclaim.tla

run_pass tla/NetPollReactor.tla tla/NetPollReactor.cfg
run_expect_fail 12 tla/NetPollReactorBrokenNoGenCheck.cfg tla/NetPollReactor.tla
run_expect_fail 12 tla/NetPollReactorBrokenImmediateClose.cfg tla/NetPollReactor.tla
run_expect_fail 12 tla/NetPollReactorBrokenNoClearOnDel.cfg tla/NetPollReactor.tla

run_pass tla/JitSlabReclaim.tla tla/JitSlabReclaim.cfg
run_expect_fail 12 tla/JitSlabReclaimBrokenNoDefer.cfg tla/JitSlabReclaim.tla
run_expect_fail 12 tla/JitSlabReclaimBrokenNoGenBump.cfg tla/JitSlabReclaim.tla

echo "All 26 TLA+ model checks and 45 mutation-kill checks passed."
