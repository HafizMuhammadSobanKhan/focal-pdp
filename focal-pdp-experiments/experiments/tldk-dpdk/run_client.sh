#!/usr/bin/env bash
# ── TLDK PQC Client launcher ────────────────────────────────────────
#
# Same NIC preparation as run_server.sh.
#
# Usage:
#   sudo ./run_client.sh [extra DPDK/app args...]
#
# Example:
#   sudo ./run_client.sh --payload 1024 --crypto on
#   sudo ./run_client.sh --udp                          # UDP mode
#
set -euo pipefail

# ── Configuration ────────────────────────────────────────────────────
DPDK_PORT="0000:02:00.1"       # Port bound to vfio-pci (used by DPDK)
SIBLING_PORT="0000:02:00.0"    # Sibling port on same physical NIC
HUGEPAGE_COUNT=1024

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CLIENT_BIN="${SCRIPT_DIR}/client"

EAL_ARGS="-l 0-1 -n 4 --allow=${DPDK_PORT}"

if [[ $EUID -ne 0 ]]; then
    echo "[ERROR] Must run as root"
    exit 1
fi

if [[ ! -x "$CLIENT_BIN" ]]; then
    echo "[ERROR] Client binary not found: $CLIENT_BIN"
    echo "        Run 'make client' first."
    exit 1
fi

SIBLING_WAS_UNBOUND=false
cleanup() {
    echo ""
    echo "[CLEANUP] Restoring NIC state..."
    if $SIBLING_WAS_UNBOUND; then
        dpdk-devbind.py -b ice "$SIBLING_PORT" 2>/dev/null || true
        sleep 1
        echo "[CLEANUP] $SIBLING_PORT re-bound to ice."
    fi
}
trap cleanup EXIT

# Hugepages
current_hp=$(grep HugePages_Total /proc/meminfo | awk '{print $2}')
if (( current_hp < HUGEPAGE_COUNT )); then
    echo "$HUGEPAGE_COUNT" > /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages
fi

# Ensure DPDK port
dpdk_drv=$(dpdk-devbind.py -s 2>/dev/null | grep "$DPDK_PORT" | grep -oP 'drv=\K\S+' || echo "")
if [[ "$dpdk_drv" != "vfio-pci" ]]; then
    modprobe vfio-pci 2>/dev/null || true
    dpdk-devbind.py -b vfio-pci "$DPDK_PORT"
fi

# Optionally unbind sibling
sibling_drv=$(dpdk-devbind.py -s 2>/dev/null | grep "$SIBLING_PORT" | grep -oP 'drv=\K\S+' || echo "")
if [[ "$sibling_drv" == "ice" ]]; then
    dpdk-devbind.py -u "$SIBLING_PORT" 2>/dev/null || true
    SIBLING_WAS_UNBOUND=true
fi

echo "[RUN] $CLIENT_BIN $EAL_ARGS -- $*"
exec "$CLIENT_BIN" $EAL_ARGS -- "$@"
