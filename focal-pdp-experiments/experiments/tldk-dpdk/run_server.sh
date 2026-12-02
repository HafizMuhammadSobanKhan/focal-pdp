#!/usr/bin/env bash
# ── TLDK PQC Server launcher ────────────────────────────────────────
#
# Handles NIC preparation and hugepage setup for DPDK:
#   1. Ensures hugepages are allocated
#   2. Binds NIC to vfio-pci if needed
#   3. Optionally unbinds sibling port (for dual-port NICs like E810)
#   4. Runs the server with DPDK EAL arguments
#
# Usage:
#   sudo ./run_server.sh [--workers N] [extra app args...]
#
# Example:
#   sudo ./run_server.sh --crypto on
#   sudo ./run_server.sh --workers 4 --crypto on
#   sudo ./run_server.sh --crypto off --small-response
#   sudo ./run_server.sh --udp                          # UDP mode
#
set -euo pipefail

# ── Configuration ────────────────────────────────────────────────────
DPDK_PORT="0000:02:00.1"       # Port bound to vfio-pci (used by DPDK)
SIBLING_PORT="0000:02:00.0"    # Sibling port on same physical NIC
HUGEPAGE_COUNT=1024            # Number of 2 MB hugepages

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVER_BIN="${SCRIPT_DIR}/server"
ONLINE_CORES="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)"
WORKERS=1
declare -a APP_ARGS=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --workers)
            if [[ $# -lt 2 ]]; then
                echo "[ERROR] --workers requires a value"
                exit 1
            fi
            WORKERS="$2"
            shift 2
            ;;
        --workers=*)
            WORKERS="${1#*=}"
            shift
            ;;
        *)
            APP_ARGS+=("$1")
            shift
            ;;
    esac
done

if ! [[ "$WORKERS" =~ ^[0-9]+$ ]] || (( WORKERS <= 0 )); then
    echo "[ERROR] --workers must be a positive integer"
    exit 1
fi

if (( WORKERS > ONLINE_CORES )); then
    echo "[ERROR] --workers ($WORKERS) exceeds online CPU count ($ONLINE_CORES)"
    exit 1
fi

# DPDK EAL arguments
if (( WORKERS == 1 )); then
    EAL_CORE_LIST="0"
else
    EAL_CORE_LIST="0-$((WORKERS - 1))"
fi
EAL_ARGS="-l ${EAL_CORE_LIST} -n 4 --allow=${DPDK_PORT}"

# ── Preflight checks ────────────────────────────────────────────────
if [[ $EUID -ne 0 ]]; then
    echo "[ERROR] Must run as root (DPDK requires hugepages + device access)"
    exit 1
fi

if [[ ! -x "$SERVER_BIN" ]]; then
    echo "[ERROR] Server binary not found: $SERVER_BIN"
    echo "        Run 'make server' first."
    exit 1
fi

# ── Cleanup on exit ──────────────────────────────────────────────────
SIBLING_WAS_UNBOUND=false
cleanup() {
    echo ""
    echo "[CLEANUP] Restoring NIC state..."
    if $SIBLING_WAS_UNBOUND; then
        echo "[CLEANUP] Re-binding $SIBLING_PORT to ice driver..."
        dpdk-devbind.py -b ice "$SIBLING_PORT" 2>/dev/null || true
        sleep 1
        echo "[CLEANUP] $SIBLING_PORT re-bound to ice."
    fi
}
trap cleanup EXIT

# ── Hugepages ────────────────────────────────────────────────────────
current_hp=$(grep HugePages_Total /proc/meminfo | awk '{print $2}')
if (( current_hp < HUGEPAGE_COUNT )); then
    echo "[SETUP] Allocating $HUGEPAGE_COUNT hugepages..."
    echo "$HUGEPAGE_COUNT" > /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages
fi

# ── Ensure DPDK port is bound to vfio-pci ────────────────────────────
dpdk_drv=$(dpdk-devbind.py -s 2>/dev/null | grep "$DPDK_PORT" | grep -oP 'drv=\K\S+' || echo "")
if [[ "$dpdk_drv" != "vfio-pci" ]]; then
    echo "[SETUP] Binding $DPDK_PORT to vfio-pci..."
    modprobe vfio-pci 2>/dev/null || true
    dpdk-devbind.py -b vfio-pci "$DPDK_PORT"
fi

# ── Optionally unbind sibling port (dual-port NIC MDD prevention) ────
sibling_drv=$(dpdk-devbind.py -s 2>/dev/null | grep "$SIBLING_PORT" | grep -oP 'drv=\K\S+' || echo "")
if [[ "$sibling_drv" == "ice" ]]; then
    echo "[SETUP] Unbinding sibling $SIBLING_PORT from ice (MDD prevention)..."
    dpdk-devbind.py -u "$SIBLING_PORT" 2>/dev/null || true
    SIBLING_WAS_UNBOUND=true
fi

# ── Run server ───────────────────────────────────────────────────────
echo "[RUN] Workers: $WORKERS (EAL lcores: $EAL_CORE_LIST)"
echo "[RUN] $SERVER_BIN $EAL_ARGS -- ${APP_ARGS[*]:-}"
exec "$SERVER_BIN" $EAL_ARGS -- "${APP_ARGS[@]}"
