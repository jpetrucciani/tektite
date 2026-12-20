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
  if [[ -n "${cfg}" ]]; then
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
  if [[ "${rc}" -ne "${expected_exit}" ]]; then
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

echo "All TLA+ model checks and mutation-kill checks passed."
