#!/usr/bin/env bash
#
# gazelle_launch.sh — run ANY binary under the rebuilt gazelle liblstack.so with
# bound DPDK, for the SINGLE client / SINGLE server PQC benchmarks (no --workers,
# no multi-core fan-out). It reproduces the exact LD_PRELOAD chain + LSTACK env
# that experiments/gazelle/run_server.sh uses, so the handshake and message-timing
# benchmarks talk to the NIC through DPDK just like the main server/client.
#
# What it does:
#   1. (optional) sets up DPDK: allocates hugepages, binds the data port to
#      vfio-pci, and unbinds the E810 sibling port (MDD workaround).
#   2. assembles LD_PRELOAD = compat-shim : libboundscheck : libconfig : liblstack
#      (auto-detecting each library, preferring the repo-local rebuilt liblstack.so).
#   3. exports LSTACK_CONF_PATH / LSTACK_CONF_FILE and GAZELLE_BIND_PROCNAME and
#      runs the target binary.
#
# Usage:
#   sudo ./gazelle_launch.sh --conf <lstack.conf> [--procname NAME] \
#        [--pci PCI_ADDR] [--sibling PCI_ADDR] [--hugepages N] [--no-nic] \
#        -- <binary> [args...]
#
# Examples:
#   # Benchmark SERVER (binds the NIC itself):
#   sudo ./gazelle_launch.sh --conf ./lstack.conf -- \
#        ../handshake_benchmarks/bench_server_gazelle
#
#   # Benchmark CLIENT when the NIC was already bound by the run script:
#   sudo ./gazelle_launch.sh --no-nic --conf ./lstack_client.conf -- \
#        ../handshake_benchmarks/handshake_bench_gazelle --ip 10.10.0.2 --port 5020 -n 100
#
set -euo pipefail

GAZELLE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ── Defaults ──
# DPDK_PORT/SIBLING_PORT are auto-detected from the MAC in the conf (the
# `devices = "<MAC>"` line gazelle matches against), so this works on any host
# regardless of PCI slot or driver (E810/ice server, X710/i40e client, ...).
# --pci / --sibling override the auto-detection.
DPDK_PORT=""                 # data port (auto-detected from conf MAC if unset)
SIBLING_PORT=""              # sibling port (auto-derived from the data port)
KERNEL_DRV="ice"             # only ice (E810) siblings get the MDD unbind; i40e/X710 skip it
HUGEPAGE_COUNT=1024          # 1024 x 2MB pages
CONF=""
PROCNAME=""
DO_NIC=1
PCI_EXPLICIT=0
SIBLING_EXPLICIT=0
SW_CSUM=""
declare -a CMD=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --conf)      CONF="$2"; shift 2 ;;
        --procname)  PROCNAME="$2"; shift 2 ;;
        --pci)       DPDK_PORT="$2"; PCI_EXPLICIT=1; shift 2 ;;
        --sibling)   SIBLING_PORT="$2"; SIBLING_EXPLICIT=1; shift 2 ;;
        --hugepages) HUGEPAGE_COUNT="$2"; shift 2 ;;
        --no-nic)    DO_NIC=0; shift ;;
        --sw-csum)   SW_CSUM=1; shift ;;
        --)          shift; CMD=("$@"); break ;;
        -h|--help)   grep -E '^#( |$)' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "[ERROR] unknown argument: $1 (use -- before the target binary)" >&2; exit 1 ;;
    esac
done

[[ -n "$CONF" ]]       || { echo "[ERROR] --conf <lstack.conf> is required" >&2; exit 1; }
[[ -f "$CONF" ]]       || { echo "[ERROR] config not found: $CONF" >&2; exit 1; }
[[ ${#CMD[@]} -gt 0 ]] || { echo "[ERROR] no target binary given after '--'" >&2; exit 1; }
[[ -x "${CMD[0]}" || "$(command -v "${CMD[0]}" 2>/dev/null)" ]] || \
    { echo "[ERROR] target binary not found/executable: ${CMD[0]}" >&2; exit 1; }
if (( DO_NIC )) && [[ $EUID -ne 0 ]]; then
    echo "[ERROR] must run as root for DPDK NIC setup (or pass --no-nic)" >&2; exit 1
fi
[[ -n "$PROCNAME" ]] || PROCNAME="$(basename "${CMD[0]}")"

# Resolve the invoking user's home (for ~/gazelle, ~/libboundscheck) under sudo.
if [[ -n "${SUDO_USER:-}" ]]; then
    RUN_USER_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
else
    RUN_USER_HOME="${HOME:-/root}"
fi

find_first_existing_file() {
    local c
    for c in "$@"; do [[ -f "$c" ]] && { printf '%s\n' "$c"; return 0; }; done
    return 1
}

# ── Locate the gazelle runtime libraries ──
# Search order puts the LIVE host locations first (so a freshly rebuilt lib on
# the build host is always used), then the portable bundle dir "${GAZELLE_DIR}/libs/".
# The bundle is what makes a remote CLIENT work: liblstack.so + libboundscheck.so
# + libconfig.so are not standard packages there, so bundle_gazelle_runtime.sh
# copies real files into libs/ and you scp experiments/gazelle/ to the client.
# (${GAZELLE_DIR}/liblstack.so is a symlink into the build tree; on a machine
#  without that tree it dangles and is skipped, falling through to libs/.)
if [[ -z "${GAZELLE_LIB:-}" ]]; then
    GAZELLE_LIB="$(find_first_existing_file \
        "${GAZELLE_DIR}/liblstack.so" \
        "${GAZELLE_DIR}/libs/liblstack.so" \
        "/usr/lib64/liblstack.so" \
        "/usr/lib/liblstack.so" \
        "${RUN_USER_HOME}/gazelle/src/lstack/liblstack.so" \
        2>/dev/null || true)"
fi
[[ -n "${GAZELLE_LIB:-}" && -f "$GAZELLE_LIB" ]] || {
    echo "[ERROR] liblstack.so not found." >&2
    echo "        Looked in: ${GAZELLE_DIR}/liblstack.so (symlink), ${GAZELLE_DIR}/libs/, /usr/lib*, ~/gazelle/src/lstack/" >&2
    echo "        On a client machine without the gazelle build tree, run this on the BUILD host:" >&2
    echo "            ${GAZELLE_DIR}/bundle_gazelle_runtime.sh" >&2
    echo "        then copy experiments/gazelle/ (incl. libs/) to the client, beside the benchmark dir." >&2
    exit 1
}

BOUNDSCHECK_LIB="$(find_first_existing_file \
    "${RUN_USER_HOME}/libboundscheck/lib/libboundscheck.so" \
    "/usr/lib64/libboundscheck.so" "/usr/lib/libboundscheck.so" \
    "/usr/local/lib64/libboundscheck.so" "/usr/local/lib/libboundscheck.so" \
    "${GAZELLE_DIR}/libs/libboundscheck.so" \
    2>/dev/null || true)"
GAZELLE_CONFIG_LIB="$(find_first_existing_file \
    "/usr/lib/x86_64-linux-gnu/libconfig.so" \
    "/usr/lib64/libconfig.so" "/usr/lib/libconfig.so" \
    "/usr/local/lib64/libconfig.so" "/usr/local/lib/libconfig.so" \
    "${GAZELLE_DIR}/libs/libconfig.so" \
    "${GAZELLE_DIR}/libs/libconfig.so.9.2.0" \
    2>/dev/null || true)"
GAZELLE_COMPAT_SHIM="$(find_first_existing_file \
    "${GAZELLE_DIR}/libgazelle_compat.so" \
    "${GAZELLE_DIR}/libs/libgazelle_compat.so" \
    2>/dev/null || true)"

# ── Assemble LD_PRELOAD: compat-shim : libboundscheck : libconfig : liblstack ──
PRELOAD="$GAZELLE_LIB"
[[ -n "$GAZELLE_CONFIG_LIB" ]] && PRELOAD="${GAZELLE_CONFIG_LIB}:${PRELOAD}"
[[ -n "$BOUNDSCHECK_LIB" ]]    && PRELOAD="${BOUNDSCHECK_LIB}:${PRELOAD}"
# The bond compat shim is only prepended when the host bond PMD is missing the
# symbol gazelle expects (rte_eth_bond_link_monitoring_get) — same gate as run_server.sh.
bond_lib="$(find_first_existing_file \
    "/lib/x86_64-linux-gnu/librte_net_bond.so.24" \
    "/usr/lib/x86_64-linux-gnu/librte_net_bond.so.24" \
    "/usr/lib64/librte_net_bond.so.24" 2>/dev/null || true)"
if [[ -f "$GAZELLE_COMPAT_SHIM" && -n "$bond_lib" ]] \
   && ! nm -D "$bond_lib" 2>/dev/null | grep -q 'rte_eth_bond_link_monitoring_get'; then
    PRELOAD="${GAZELLE_COMPAT_SHIM}:${PRELOAD}"
fi
[[ -n "${LD_PRELOAD:-}" ]] && PRELOAD="${LD_PRELOAD}:${PRELOAD}"

# ── DPDK NIC setup (resolve port by conf MAC + vfio-pci bind + hugepages) ──
if (( DO_NIC )); then
    cur_hp=$(grep HugePages_Total /proc/meminfo | awk '{print $2}')
    if (( cur_hp < HUGEPAGE_COUNT )); then
        echo "[SETUP] Allocating $HUGEPAGE_COUNT hugepages (2MB each)..."
        echo "$HUGEPAGE_COUNT" > /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages
    fi
    lsmod | grep -q vfio_pci || modprobe vfio-pci 2>/dev/null || true

    # The MAC gazelle will look for (the `devices = "<MAC>"` line in the conf).
    CONF_MAC="$(grep -E '^[[:space:]]*devices[[:space:]]*=' "$CONF" | head -1 \
        | grep -oiE '[0-9a-f]{2}(:[0-9a-f]{2}){5}' | head -1)"

    list_kernel_nics() {
        local p drv
        for p in /sys/class/net/*; do
            [[ -r "$p/address" && -e "$p/device" ]] || continue
            drv="$(basename "$(readlink -f "$p/device/driver" 2>/dev/null)" 2>/dev/null || echo '?')"
            printf '          %-12s mac=%s  pci=%s  drv=%s\n' \
                "$(basename "$p")" "$(cat "$p/address")" \
                "$(basename "$(readlink -f "$p/device")")" "$drv"
        done
    }

    # Auto-detect the PCI slot from the conf MAC (works on any NIC) unless --pci given.
    if (( ! PCI_EXPLICIT )) && [[ -n "$CONF_MAC" ]]; then
        for p in /sys/class/net/*; do
            [[ -r "$p/address" && -e "$p/device" ]] || continue
            if [[ "$(tr 'A-F' 'a-f' < "$p/address")" == "$(echo "$CONF_MAC" | tr 'A-F' 'a-f')" ]]; then
                DPDK_PORT="$(basename "$(readlink -f "$p/device")")"
                echo "[SETUP] conf MAC $CONF_MAC -> $(basename "$p") -> PCI $DPDK_PORT"
                break
            fi
        done
    fi

    if [[ -z "$DPDK_PORT" ]]; then
        # No kernel NIC carries that MAC: either it is already on vfio-pci, or
        # the conf MAC is wrong for this machine.
        if dpdk-devbind.py -s 2>/dev/null | grep -q 'drv=vfio-pci'; then
            echo "[SETUP] No kernel NIC has MAC '${CONF_MAC:-<none>}', but a device is already on"
            echo "        vfio-pci — assuming that is the target (gazelle matches by MAC)."
        else
            echo "[ERROR] Could not find the NIC for conf MAC '${CONF_MAC:-<none>}'." >&2
            echo "        Nothing with that MAC is on the kernel, and nothing is on vfio-pci." >&2
            echo "        On THIS machine the NIC almost certainly has a different MAC/slot than the" >&2
            echo "        conf was written for. Fix 'devices = ...' in:" >&2
            echo "            $CONF" >&2
            echo "        to one of these MACs (or pass --pci <PCI_ADDR> explicitly):" >&2
            list_kernel_nics >&2
            exit 1
        fi
    else
        drv=$(dpdk-devbind.py -s 2>/dev/null | grep "$DPDK_PORT" | grep -oP 'drv=\K\S+' || echo "")
        if [[ "$drv" != "vfio-pci" ]]; then
            iface=$(ls "/sys/bus/pci/devices/$DPDK_PORT/net/" 2>/dev/null | head -1 || true)
            [[ -n "$iface" ]] && ip link set "$iface" down 2>/dev/null || true
            echo "[SETUP] Binding $DPDK_PORT to vfio-pci (was ${drv:-unbound})..."
            dpdk-devbind.py -b vfio-pci "$DPDK_PORT" \
                || { echo "[ERROR] failed to bind $DPDK_PORT to vfio-pci" >&2; exit 1; }
        else
            echo "[SETUP] $DPDK_PORT already on vfio-pci"
        fi
    fi

    # Sibling unbind is an Intel E810/ice multi-port MDD workaround. Auto-derive
    # the partner function from the data port; the ice guard means it is a no-op
    # on an X710 (i40e) or any non-ice card.
    if (( ! SIBLING_EXPLICIT )) && [[ -n "$DPDK_PORT" ]]; then
        case "$DPDK_PORT" in
            *.0) SIBLING_PORT="${DPDK_PORT%.0}.1" ;;
            *.1) SIBLING_PORT="${DPDK_PORT%.1}.0" ;;
            *)   SIBLING_PORT="" ;;
        esac
    fi
    if [[ -n "$SIBLING_PORT" ]]; then
        sib=$(dpdk-devbind.py -s 2>/dev/null | grep "$SIBLING_PORT" | grep -oP 'drv=\K\S+' || echo "")
        if [[ "$sib" == "$KERNEL_DRV" ]]; then
            lsmod | grep -q irdma && modprobe -r irdma 2>/dev/null || true
            iface=$(ls "/sys/bus/pci/devices/$SIBLING_PORT/net/" 2>/dev/null | head -1 || true)
            [[ -n "$iface" ]] && ip link set "$iface" down 2>/dev/null || true
            echo "[SETUP] Unbinding sibling $SIBLING_PORT from $KERNEL_DRV (E810 MDD workaround)..."
            echo "$SIBLING_PORT" > "/sys/bus/pci/devices/$SIBLING_PORT/driver/unbind" 2>/dev/null || true
        fi
    fi
    echo "[SETUP] DPDK ready: $(grep HugePages_Free /proc/meminfo | awk '{print $2}') free hugepages"
fi

echo "[RUN] LD_PRELOAD=$PRELOAD"
echo "[RUN] LSTACK_CONF=$CONF  GAZELLE_BIND_PROCNAME=$PROCNAME"
echo "[RUN] ${CMD[*]}"
echo ""

# Inherit GAZELLE_SW_CSUM from the environment if --sw-csum was not passed.
[[ -z "$SW_CSUM" ]] && SW_CSUM="${GAZELLE_SW_CSUM:-}"

rc=0
LD_PRELOAD="$PRELOAD" \
    LSTACK_CONF_PATH="$CONF" \
    LSTACK_CONF_FILE="$CONF" \
    GAZELLE_BIND_PROCNAME="$PROCNAME" \
    GAZELLE_SW_CSUM="$SW_CSUM" \
    "${CMD[@]}" || rc=$?

exit $rc
