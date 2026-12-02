#!/usr/bin/env bash
# ── Gazelle PQC Client launcher ─────────────────────────────────────
#
# Handles:
#   1. Hugepage allocation
#   2. NIC binding to vfio-pci
#   3. Sibling port unbinding (E810 dual-port MDD workaround)
#   4. Launches client with Gazelle LD_PRELOAD
#
# Usage:
#   sudo ./run_client.sh [extra client args...]
#
# Example:
#   sudo ./run_client.sh --crypto on
#   sudo ./run_client.sh --crypto on --payload-size 1024
#
set -euo pipefail

# ── Configuration ────────────────────────────────────────────────────
DPDK_PORT="0000:02:00.1"       # Port bound to vfio-pci
SIBLING_PORT="0000:02:00.0"    # Sibling port on same physical NIC
HUGEPAGE_COUNT=1024

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CLIENT_BIN="${SCRIPT_DIR}/client"
LSTACK_CONF="${SCRIPT_DIR}/lstack_client.conf"
GAZELLE_BIND_PROCNAME_DEFAULT="$(basename "$CLIENT_BIN")"
GAZELLE_COMPAT_SHIM="${SCRIPT_DIR}/libgazelle_compat.so"
# On a client deployed via git the top-level *.so are ignored; fall back to the
# committed bundle in libs/ (created by bundle_gazelle_runtime.sh).
[[ -f "$GAZELLE_COMPAT_SHIM" ]] || GAZELLE_COMPAT_SHIM="${SCRIPT_DIR}/libs/libgazelle_compat.so"
GAZELLE_IOVA_MODE="${GAZELLE_IOVA_MODE:-auto}"
ALLOW_KERNEL_FALLBACK="${ALLOW_KERNEL_FALLBACK:-0}"
RUNTIME_LSTACK_CONF=""
RUNTIME_DEVICE_MAC=""

# Resolve original user's home when running via sudo.
if [[ -n "${SUDO_USER:-}" ]]; then
    RUN_USER_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6 || true)"
else
    RUN_USER_HOME="${HOME:-}"
fi

find_first_existing_file() {
    local cand
    for cand in "$@"; do
        if [[ -f "$cand" ]]; then
            printf '%s\n' "$cand"
            return 0
        fi
    done
    return 1
}

get_pci_netdev() {
    local pci_path="/sys/bus/pci/devices/$1/net"
    if [[ -d "$pci_path" ]]; then
        local entries=("$pci_path"/*)
        if [[ ${#entries[@]} -gt 0 && -e "${entries[0]}" ]]; then
            basename "${entries[0]}"
            return 0
        fi
    fi
    return 1
}

resolve_iova_mode() {
    # Return an explicit override (pa|va) if the user set one; otherwise
    # return "auto" so DPDK decides for itself.
    #
    # DO NOT guess the IOVA mode from sysfs. The bind workflow uses
    # `enable_unsafe_noiommu_mode=1`, so the device is bound as vfio-noiommu,
    # which REQUIRES IOVA=PA. A device behind a real IOMMU uses VA instead.
    # DPDK's own auto-detection asks the vfio container which one it is and
    # picks correctly (PA for noiommu, VA for a real IOMMU) -- this is exactly
    # what seastar/f-stack/tldk rely on here. Forcing the wrong value makes
    # EAL reject the NIC:
    #   "Expecting 'PA' IOVA mode but current mode is 'VA', not initializing"
    #   -> "Requested device ... cannot be used" -> "No NIC is matched".
    printf '%s\n' "$GAZELLE_IOVA_MODE"
}

prepare_runtime_lstack_conf() {
    local source_conf="$1"
    local iova_mode iova_arg

    iova_mode="$(resolve_iova_mode)"
    RUNTIME_LSTACK_CONF="$(mktemp "${TMPDIR:-/tmp}/gazelle_lstack_client.XXXXXX.conf")"
    cp "$source_conf" "$RUNTIME_LSTACK_CONF"

    # Only pin --iova-mode when the user explicitly overrode it. By default
    # leave it out so DPDK auto-detects (PA for vfio-noiommu, VA for a real
    # IOMMU), matching the other DPDK stacks on this host.
    iova_arg=""
    if [[ "$iova_mode" != "auto" ]]; then
        iova_arg="\"--iova-mode\", \"${iova_mode}\", "
    fi

    sed -i -E "s|^dpdk_args *=.*$|dpdk_args = [\"--socket-mem\", \"1024,0\", \"--huge-dir\", \"/dev/hugepages\", \"--proc-type\", \"primary\", ${iova_arg}\"-n\", \"4\"]|" "$RUNTIME_LSTACK_CONF"

    if [[ -n "$RUNTIME_DEVICE_MAC" ]]; then
        sed -i -E "s|^devices *=.*$|devices = \"${RUNTIME_DEVICE_MAC}\"|" "$RUNTIME_LSTACK_CONF"
    fi
}

# Auto-detect Gazelle runtime library unless explicitly provided.
if [[ -z "${GAZELLE_LIB:-}" ]]; then
    for cand in \
        "${SCRIPT_DIR}/liblstack.so" \
        "${SCRIPT_DIR}/libs/liblstack.so" \
        "${SCRIPT_DIR}/libos_api.so" \
        "/usr/lib64/liblstack.so" \
        "/usr/lib/liblstack.so" \
        "/usr/local/lib64/liblstack.so" \
        "/usr/local/lib/liblstack.so" \
        "${RUN_USER_HOME}/gazelle/src/lstack/liblstack.so"
    do
        if [[ -f "$cand" ]]; then
            GAZELLE_LIB="$cand"
            break
        fi
    done
fi
GAZELLE_LIB="${GAZELLE_LIB:-}"

if [[ -z "${BOUNDSCHECK_LIB:-}" ]]; then
    BOUNDSCHECK_LIB="$(find_first_existing_file \
        "${RUN_USER_HOME}/libboundscheck/lib/libboundscheck.so" \
        "/usr/lib64/libboundscheck.so" \
        "/usr/lib/libboundscheck.so" \
        "/usr/local/lib64/libboundscheck.so" \
        "/usr/local/lib/libboundscheck.so" \
        "${SCRIPT_DIR}/libs/libboundscheck.so" \
        2>/dev/null || true)"
fi

if [[ -z "${GAZELLE_CONFIG_LIB:-}" ]]; then
    GAZELLE_CONFIG_LIB="$(find_first_existing_file \
        "/usr/lib/x86_64-linux-gnu/libconfig.so" \
        "/usr/lib64/libconfig.so" \
        "/usr/lib/libconfig.so" \
        "/usr/local/lib64/libconfig.so" \
        "/usr/local/lib/libconfig.so" \
        "${SCRIPT_DIR}/libs/libconfig.so" \
        "${SCRIPT_DIR}/libs/libconfig.so.9.2.0" \
        2>/dev/null || true)"
fi

build_gazelle_ld_preload() {
    local preload="${GAZELLE_LIB}"
    local bond_lib

    bond_lib="$(find_first_existing_file \
        "/lib/x86_64-linux-gnu/librte_net_bond.so.24" \
        "/usr/lib/x86_64-linux-gnu/librte_net_bond.so.24" \
        "/usr/lib64/librte_net_bond.so.24" \
        "/usr/local/lib64/librte_net_bond.so.24" \
        "/usr/local/lib/librte_net_bond.so.24" \
        2>/dev/null || true)"

    if [[ -n "${GAZELLE_CONFIG_LIB:-}" && -f "${GAZELLE_CONFIG_LIB}" ]]; then
        preload="${GAZELLE_CONFIG_LIB}:${preload}"
    fi
    if [[ -n "${BOUNDSCHECK_LIB:-}" && -f "${BOUNDSCHECK_LIB}" ]]; then
        preload="${BOUNDSCHECK_LIB}:${preload}"
    fi
    if [[ -f "$GAZELLE_COMPAT_SHIM" && -n "$bond_lib" ]] && ! nm -D "$bond_lib" 2>/dev/null | grep -q 'rte_eth_bond_link_monitoring_get'; then
        preload="${GAZELLE_COMPAT_SHIM}:${preload}"
    fi
    if [[ -n "${LD_PRELOAD:-}" ]]; then
        preload="${LD_PRELOAD}:${preload}"
    fi

    printf '%s\n' "$preload"
}

GAZELLE_LD_PRELOAD=""
if [[ -n "$GAZELLE_LIB" ]]; then
    GAZELLE_LD_PRELOAD="$(build_gazelle_ld_preload)"
fi

# ── Preflight checks ────────────────────────────────────────────────
if [[ $EUID -ne 0 ]]; then
    echo "[ERROR] Must run as root (DPDK requires hugepages + device access)"
    exit 1
fi

if [[ ! -x "$CLIENT_BIN" ]]; then
    echo "[ERROR] Client binary not found: $CLIENT_BIN"
    echo "        Run 'make client' first."
    exit 1
fi

# ── Helper: cleanup on exit ──────────────────────────────────────────
SIBLING_WAS_UNBOUND=false
cleanup() {
    echo ""
    if [[ -n "$RUNTIME_LSTACK_CONF" && -f "$RUNTIME_LSTACK_CONF" ]]; then
        rm -f "$RUNTIME_LSTACK_CONF"
    fi
    echo "[CLEANUP] Restoring NIC state..."
    if $SIBLING_WAS_UNBOUND; then
        echo "[CLEANUP] Re-binding $SIBLING_PORT to ice driver..."
        dpdk-devbind.py -b ice "$SIBLING_PORT" 2>/dev/null || true
        sleep 1
        echo "[CLEANUP] $SIBLING_PORT re-bound to ice."
    fi
    echo "[CLEANUP] Done."
}
trap cleanup EXIT

# If Gazelle runtime is not available, do NOT modify DPDK/NIC state.
# The binary will run via kernel sockets in that case.
if [[ -z "$GAZELLE_LIB" || ! -f "$GAZELLE_LIB" ]]; then
    echo "[ERROR] Gazelle runtime library not found."
    echo "[ERROR] The Gazelle launcher refuses to silently fall back to kernel sockets."
    echo "[ERROR] Set GAZELLE_LIB=/path/to/liblstack.so or install Gazelle in one of:"
    echo "        ${SCRIPT_DIR}/liblstack.so"
    echo "        ${SCRIPT_DIR}/libs/liblstack.so   (portable bundle)"
    echo "        /usr/lib64/liblstack.so"
    echo "        /usr/lib/liblstack.so"
    echo "        /usr/local/lib64/liblstack.so"
    echo "        /usr/local/lib/liblstack.so"
    echo "        ${RUN_USER_HOME}/gazelle/src/lstack/liblstack.so"
    echo "[ERROR] On a machine without the gazelle build tree (e.g. the client),"
    echo "        run ${SCRIPT_DIR}/bundle_gazelle_runtime.sh on the BUILD host,"
    echo "        commit experiments/gazelle/libs/, and git pull here."

    if [[ "$ALLOW_KERNEL_FALLBACK" == "1" ]]; then
        echo "[WARN] ALLOW_KERNEL_FALLBACK=1 set; continuing with standard kernel sockets."
        echo "[SETUP] Skipping hugepages/NIC rebinding in fallback mode."
        dpdk_drv=$(dpdk-devbind.py -s 2>/dev/null | grep "$DPDK_PORT" | grep -oP 'drv=\K\S+' || echo "")
        if [[ "$dpdk_drv" == "vfio-pci" ]]; then
            echo "[WARN] $DPDK_PORT is currently bound to vfio-pci."
            echo "[WARN] Kernel sockets need a kernel NIC driver such as ice."
        fi
        exec "$CLIENT_BIN" "$@"
    fi

    exit 1
fi

# ── Step 1: Ensure hugepages ────────────────────────────────────────
current_hp=$(grep HugePages_Total /proc/meminfo | awk '{print $2}')
if (( current_hp < HUGEPAGE_COUNT )); then
    echo "[SETUP] Allocating $HUGEPAGE_COUNT hugepages (currently $current_hp)..."
    echo "$HUGEPAGE_COUNT" > /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages
fi
echo "[SETUP] Hugepages: $(grep HugePages_Total /proc/meminfo | awk '{print $2}') total, $(grep HugePages_Free /proc/meminfo | awk '{print $2}') free"

# ── Step 2: Ensure DPDK port is bound to vfio-pci ──────────────────
dpdk_drv=$(dpdk-devbind.py -s 2>/dev/null | grep "$DPDK_PORT" | grep -oP 'drv=\K\S+' || echo "")
if [[ "$dpdk_drv" != "vfio-pci" ]]; then
    echo "[SETUP] Binding $DPDK_PORT to vfio-pci (currently: ${dpdk_drv:-unbound})..."
    dpdk_if="$(get_pci_netdev "$DPDK_PORT" || true)"
    if [[ -n "$dpdk_if" ]]; then
        RUNTIME_DEVICE_MAC="$(cat "/sys/class/net/$dpdk_if/address" 2>/dev/null || true)"
        echo "[SETUP] Releasing kernel netdev $dpdk_if from $DPDK_PORT..."
        ip route flush dev "$dpdk_if" 2>/dev/null || true
        ip addr flush dev "$dpdk_if" 2>/dev/null || true
        ip link set "$dpdk_if" down 2>/dev/null || true
    fi
    modprobe vfio-pci 2>/dev/null || true
    bind_output="$(dpdk-devbind.py -b vfio-pci "$DPDK_PORT" 2>&1 || true)"
    if [[ -n "$bind_output" ]]; then
        echo "$bind_output"
    fi
fi
dpdk_drv=$(dpdk-devbind.py -s 2>/dev/null | grep "$DPDK_PORT" | grep -oP 'drv=\K\S+' || echo "")
if [[ "$dpdk_drv" != "vfio-pci" ]]; then
    echo "[ERROR] Failed to bind $DPDK_PORT to vfio-pci (current driver: ${dpdk_drv:-unbound})."
    echo "[ERROR] DPDK cannot take over an interface that is still active in the kernel routing table."
    echo "[ERROR] Remove the IP/routes from the kernel netdev or bring it down before running Gazelle."
    exit 1
fi
echo "[SETUP] $DPDK_PORT bound to vfio-pci ✓"

# ── Step 3: Unbind sibling port from ice ─────────────────────────────
sibling_drv=$(dpdk-devbind.py -s 2>/dev/null | grep "$SIBLING_PORT" | grep -oP 'drv=\K\S+' || echo "")
if [[ "$sibling_drv" == "ice" ]]; then
    echo "[SETUP] Unbinding sibling port $SIBLING_PORT from ice driver..."
    dpdk-devbind.py -u "$SIBLING_PORT" 2>/dev/null || true
    SIBLING_WAS_UNBOUND=true
    echo "[SETUP] $SIBLING_PORT unbound from ice ✓"
fi

# ── Step 4: Start with Gazelle runtime ───────────────────────────────
echo "[SETUP] Gazelle library found: $GAZELLE_LIB"
prepare_runtime_lstack_conf "$LSTACK_CONF"
echo "[RUN] Starting client with Gazelle kernel bypass..."
echo "      LD_PRELOAD=$GAZELLE_LD_PRELOAD"
echo "      LSTACK_CONF_PATH=$RUNTIME_LSTACK_CONF"
if [[ -n "$RUNTIME_DEVICE_MAC" ]]; then
    echo "      devices=$RUNTIME_DEVICE_MAC"
fi
echo "      GAZELLE_IOVA_MODE=$(resolve_iova_mode) ($([[ "$(resolve_iova_mode)" == auto ]] && echo 'DPDK auto-detect: PA for vfio-noiommu, VA for real IOMMU' || echo 'forced override'))"
echo "      GAZELLE_BIND_PROCNAME=${GAZELLE_BIND_PROCNAME:-$GAZELLE_BIND_PROCNAME_DEFAULT}"
LD_PRELOAD="$GAZELLE_LD_PRELOAD" \
LSTACK_CONF_PATH="$RUNTIME_LSTACK_CONF" \
LSTACK_CONF_FILE="$RUNTIME_LSTACK_CONF" \
GAZELLE_BIND_PROCNAME="${GAZELLE_BIND_PROCNAME:-$GAZELLE_BIND_PROCNAME_DEFAULT}" \
GAZELLE_SW_CSUM="${GAZELLE_SW_CSUM:-}" \
"$CLIENT_BIN" "$@"
