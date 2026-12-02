#!/usr/bin/env bash
# ── F-Stack PQC Client launcher ──────────────────────────────────────
#
# Same NIC preparation as run_server.sh — unbinds the sibling E810 port
# from the kernel ice driver to prevent MDD firmware conflicts.
#
# Usage:
#   sudo ./run_client.sh --conf config.ini --proc-type=primary --proc-id=0
#
set -euo pipefail

# ── Configuration ────────────────────────────────────────────────────
DPDK_PORT="0000:02:00.1"       # Port bound to vfio-pci (used by F-Stack)
SIBLING_PORT="0000:02:00.0"    # Sibling port on same physical NIC
HUGEPAGE_COUNT=1024

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CLIENT_BIN="${SCRIPT_DIR}/client"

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

# Unbind sibling
sibling_drv=$(dpdk-devbind.py -s 2>/dev/null | grep "$SIBLING_PORT" | grep -oP 'drv=\K\S+' || echo "")
if [[ "$sibling_drv" == "ice" ]]; then
    if lsmod | grep -q irdma; then
        modprobe -r irdma 2>/dev/null || true
    fi
    iface=$(ls /sys/bus/pci/devices/$SIBLING_PORT/net/ 2>/dev/null | head -1)
    if [[ -n "$iface" ]]; then
        ip link set "$iface" down 2>/dev/null || true
    fi
    echo "$SIBLING_PORT" > /sys/bus/pci/devices/$SIBLING_PORT/driver/unbind 2>/dev/null || true
    SIBLING_WAS_UNBOUND=true
    echo "[SETUP] $SIBLING_PORT unbound from ice ✓"
fi

cd "$SCRIPT_DIR"
exec ./client "$@"
