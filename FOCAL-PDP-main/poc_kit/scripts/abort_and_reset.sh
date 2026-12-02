#!/usr/bin/env bash
set -euo pipefail

# One-command abort and reset for PoC campaign.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="$(cd "${SCRIPT_DIR}/../out" && pwd)"
STATE_DIR="${OUT_DIR}/orchestrator"
PID_FILE="${STATE_DIR}/run.pid"
STATE_FILE="${STATE_DIR}/run.env"

DATA_IF="${DATA_IF:-}"
if [[ -z "${DATA_IF}" ]] && [[ -f "${STATE_FILE}" ]]; then
  # shellcheck disable=SC1090
  source "${STATE_FILE}"
fi

if [[ -f "${PID_FILE}" ]]; then
  PID="$(cat "${PID_FILE}" || true)"
  if [[ -n "${PID}" ]] && kill -0 "${PID}" 2>/dev/null; then
    echo "Stopping orchestrator PID ${PID}"
    kill -TERM "${PID}" || true
    sleep 1
    kill -KILL "${PID}" 2>/dev/null || true
  fi
  rm -f "${PID_FILE}"
fi

if [[ -n "${DATA_IF}" ]]; then
  echo "Resetting interface ${DATA_IF}"
  DATA_IF="${DATA_IF}" "${SCRIPT_DIR}/restore_interface_state.sh" || true
  DATA_IF="${DATA_IF}" "${SCRIPT_DIR}/cleanup.sh" || true

  # Best-effort stop any local captures or iperf servers started during PoC.
  pkill -f "tcpdump -i ${DATA_IF}" || true
  pkill -f "iperf3 -s" || true
else
  echo "DATA_IF unknown. Provide DATA_IF=<iface> to force reset."
fi

echo "Abort/reset complete."
