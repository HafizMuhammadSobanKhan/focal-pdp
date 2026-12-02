#!/usr/bin/env bash
set -euo pipefail

# Print copy-paste run/abort commands from collected context files.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${SCRIPT_DIR}/../out/orchestrator"
DUT_ENV="${OUT_DIR}/dut_context.env"
PEER_ENV="${OUT_DIR}/peer_context.env"

if [[ ! -f "${DUT_ENV}" ]]; then
  echo "Missing ${DUT_ENV}. Run collect_dut_context.sh first."
  exit 1
fi

# shellcheck disable=SC1090
source "${DUT_ENV}"
if [[ -f "${PEER_ENV}" ]]; then
  # shellcheck disable=SC1090
  source "${PEER_ENV}"
fi

echo "=== Ready Commands ==="
echo

echo "# Start full campaign"
echo "sudo DATA_IF=${DATA_IF} SRC_IP=${SRC_IP} PEER_HOST=${PEER_HOST} PEER_IF=${PEER_IF} DUT_DATA_IP=${DUT_DATA_IP} bash ${SCRIPT_DIR}/orchestrate_campaign.sh"
echo

echo "# Abort/reset"
echo "sudo DATA_IF=${DATA_IF} bash ${SCRIPT_DIR}/abort_and_reset.sh"
echo

echo "# View latest orchestrator log"
echo "ls -1t ${OUT_DIR}/run_*.log | head -n1"
