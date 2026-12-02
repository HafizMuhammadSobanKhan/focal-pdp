#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════════════
#  PQC Handshake Benchmark — Orchestrator Script
#
#  Handles infrastructure setup (hugepages, NIC binding), runs the
#  appropriate mode-specific benchmark binary, and restores the
#  original NIC state afterward.
#
#  Usage:
#    sudo ./run_handshake_bench.sh --mode default -n 100
#    sudo ./run_handshake_bench.sh --mode fstack  -n 50 --warmup 5 -o results.csv
#    sudo ./run_handshake_bench.sh --mode seastar -n 50 -o seastar.csv
#
#  The script sets up the DPDK environment for kernel-bypass modes,
#  then reverts everything on exit (including on Ctrl-C / errors).
#
#  Site-specific settings (NIC PCI addresses, IPs, driver, hugepages,
#  dependency paths) come from testbed.env at the repository root.  Copy
#  testbed.env.example to testbed.env and edit it for your machine; every
#  value can also be overridden with an environment variable or a CLI flag.
# ═══════════════════════════════════════════════════════════════════════════
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

# ── Load testbed configuration (does not override existing env vars) ──────

if [[ -f "${REPO_ROOT}/testbed.env" ]]; then
    set -a
    # shellcheck disable=SC1091
    source "${REPO_ROOT}/testbed.env"
    set +a
fi

# ── Defaults ──────────────────────────────────────────────────────────────

MODE="default"
ITERATIONS=100
WARMUP=5
OUTPUT=""
VERBOSE=0
SERVER_IP="${SERVER_IP:-10.10.0.2}"
CLIENT_IP="${CLIENT_IP:-10.10.0.1}"
NETMASK="${NETMASK:-255.255.255.0}"
SERVER_PORT="${SERVER_PORT:-5020}"
KEM_ALG="${KEM_ALG:-Kyber768}"
SIG_ALG="${SIG_ALG:-Dilithium3}"
LIBOQS_ROOT="${LIBOQS_ROOT:-$HOME/liboqs/build}"

# NIC configuration — override in testbed.env or via the flags below.
# Find your NIC's PCI address with:  dpdk-devbind.py -s
DPDK_PORT="${DPDK_PORT:-0000:02:00.1}"       # Port bound to vfio-pci
SIBLING_PORT="${SIBLING_PORT:-0000:02:00.0}" # Sibling port on same NIC ("" if single-port)
KERNEL_DRV="${KERNEL_DRV:-ice}"              # Original kernel driver (ice, i40e, mlx5_core, ...)
HUGEPAGE_COUNT="${HUGEPAGE_COUNT:-1024}"     # 1024 × 2MB pages

# ── Argument parsing ─────────────────────────────────────────────────────

usage() {
    cat <<EOF
Usage: sudo $0 [OPTIONS]

Options:
  --mode MODE        Benchmark mode: default, fstack, seastar, gazelle, tldk  [default]
  -n, --iterations N Number of measured handshake iterations          [100]
  --warmup N         Number of warmup iterations                     [5]
  -o, --output FILE  CSV output file path                            [none]
  -v, --verbose      Verbose output
  --server-ip IP     Server IP address                               [$SERVER_IP]
  --client-ip IP     Client IP address (kernel-bypass modes)         [$CLIENT_IP]
  --server-port PORT Server port                                     [$SERVER_PORT]
  --kem ALG          KEM algorithm (Kyber512|Kyber768|Kyber1024)      [$KEM_ALG]
  --sig ALG          SIG algorithm (Dilithium2|Dilithium3|Dilithium5) [$SIG_ALG]
  --pci PCI          DPDK port PCI address                           [$DPDK_PORT]
  --sibling PCI      Sibling PCI address to unbind                   [$SIBLING_PORT]
  --driver DRV       Original kernel driver name                     [$KERNEL_DRV]
  --hugepages N      Number of 2MB hugepages                         [$HUGEPAGE_COUNT]
  -h, --help         Show this help

Modes:
  default  — Standard POSIX TCP sockets (no DPDK, no kernel bypass)
  fstack   — F-Stack + DPDK (FreeBSD TCP userspace stack)
  seastar  — Seastar + DPDK (reactive framework with coroutines)
  gazelle  — Gazelle + DPDK (lwIP userspace stack via LD_PRELOAD)
  tldk     — TLDK + DPDK (Intel lightweight TCP stack)

Defaults come from testbed.env at the repository root. Discover your NIC's
PCI address and current driver with:  dpdk-devbind.py -s

Examples:
  sudo $0 --mode default -n 100
  sudo $0 --mode fstack -n 50 --warmup 5 -o fstack_results.csv -v
  sudo $0 --mode seastar -n 50 -o seastar_results.csv
  sudo $0 --mode tldk -n 50 --pci 0000:5e:00.0 --driver mlx5_core
EOF
    exit 0
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --mode)       MODE="$2"; shift 2 ;;
        -n|--iterations) ITERATIONS="$2"; shift 2 ;;
        --warmup)     WARMUP="$2"; shift 2 ;;
        -o|--output)  OUTPUT="$2"; shift 2 ;;
        -v|--verbose) VERBOSE=1; shift ;;
        --server-ip)  SERVER_IP="$2"; shift 2 ;;
        --client-ip)  CLIENT_IP="$2"; shift 2 ;;
        --server-port) SERVER_PORT="$2"; shift 2 ;;
        --kem)        KEM_ALG="$2"; shift 2 ;;
        --sig)        SIG_ALG="$2"; shift 2 ;;
        --pci)        DPDK_PORT="$2"; shift 2 ;;
        --sibling)    SIBLING_PORT="$2"; shift 2 ;;
        --driver)     KERNEL_DRV="$2"; shift 2 ;;
        --hugepages)  HUGEPAGE_COUNT="$2"; shift 2 ;;
        -h|--help)    usage ;;
        *)            echo "[ERROR] Unknown option: $1"; usage ;;
    esac
done

# Validate mode
case "$MODE" in
    default|fstack|seastar|gazelle|tldk) ;;
    *) echo "[ERROR] Invalid mode: $MODE"; echo "Valid modes: default, fstack, seastar, gazelle, tldk"; exit 1 ;;
esac

# ── Check root for DPDK modes ────────────────────────────────────────────

if [[ "$MODE" != "default" && $EUID -ne 0 ]]; then
    echo "[ERROR] Must run as root for kernel-bypass modes (DPDK)"
    echo "  sudo $0 --mode $MODE $*"
    exit 1
fi

# ── Locate binaries ──────────────────────────────────────────────────────

declare -A BIN_MAP=(
    [default]="handshake_bench"
    [fstack]="handshake_bench_fstack"
    [seastar]="handshake_bench_seastar"
    [gazelle]="handshake_bench_gazelle"
    [tldk]="handshake_bench_tldk"
)

BINARY="${SCRIPT_DIR}/${BIN_MAP[$MODE]}"
if [[ ! -x "$BINARY" ]]; then
    echo "[ERROR] Benchmark binary not found: $BINARY"
    echo "  Build it first:  make ${BIN_MAP[$MODE]}"
    exit 1
fi

echo "═══════════════════════════════════════════════════════════════════"
echo "  PQC Handshake Benchmark Orchestrator"
echo "═══════════════════════════════════════════════════════════════════"
echo "  Mode:        $MODE"
echo "  Binary:      $BINARY"
echo "  Server:      $SERVER_IP:$SERVER_PORT"
echo "  KEM:         $KEM_ALG"
echo "  SIG:         $SIG_ALG"
echo "  Iterations:  $ITERATIONS"
echo "  Warmup:      $WARMUP"
[[ -n "$OUTPUT" ]] && echo "  Output CSV:  $OUTPUT"
echo ""

# ── DPDK infrastructure setup ────────────────────────────────────────────

SIBLING_WAS_UNBOUND=false
DPDK_WAS_BOUND=false
ORIGINAL_HUGEPAGES=""

cleanup() {
    local rc=$?
    echo ""
    echo "[CLEANUP] Restoring system state..."

    # Remove stale DPDK lock files (left behind by unclean exits)
    rm -f /var/run/dpdk/rte/config /var/run/dpdk/rte/hugepage_info 2>/dev/null || true

    if $SIBLING_WAS_UNBOUND; then
        dpdk-devbind.py -b "$KERNEL_DRV" "$SIBLING_PORT" 2>/dev/null || true
        sleep 1
        echo "[CLEANUP] $SIBLING_PORT re-bound to $KERNEL_DRV"
    fi

    if $DPDK_WAS_BOUND; then
        dpdk-devbind.py -b "$KERNEL_DRV" "$DPDK_PORT" 2>/dev/null || true
        sleep 1
        echo "[CLEANUP] $DPDK_PORT re-bound to $KERNEL_DRV"
    fi

    # Some Intel i40e setups need a hard module reset after vfio-pci usage.
    if [[ "$KERNEL_DRV" == "i40e" ]]; then
        modprobe -r vfio-pci 2>/dev/null || true
        modprobe -r i40e 2>/dev/null || true
        modprobe i40e 2>/dev/null || true
        sleep 2
        dpdk-devbind.py -b "$KERNEL_DRV" "$DPDK_PORT" 2>/dev/null || true

        local iface
        iface=$(ls "/sys/bus/pci/devices/$DPDK_PORT/net/" 2>/dev/null | head -1)
        if [[ -n "$iface" ]]; then
            ip link set "$iface" up 2>/dev/null || true
            echo "[CLEANUP] Interface $iface brought up"
        fi
    fi

    if [[ -n "$ORIGINAL_HUGEPAGES" ]]; then
        echo "$ORIGINAL_HUGEPAGES" > /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages 2>/dev/null || true
        echo "[CLEANUP] Hugepages restored to $ORIGINAL_HUGEPAGES"
    fi

    echo "[CLEANUP] Done (exit code: $rc)"
}

setup_dpdk_infra() {
    trap cleanup EXIT INT TERM

    echo "[SETUP] Preparing DPDK infrastructure..."

    # Hugepages
    ORIGINAL_HUGEPAGES=$(grep HugePages_Total /proc/meminfo | awk '{print $2}')
    if (( ORIGINAL_HUGEPAGES < HUGEPAGE_COUNT )); then
        echo "[SETUP] Allocating $HUGEPAGE_COUNT hugepages (2MB each)..."
        echo "$HUGEPAGE_COUNT" > /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages
        sleep 1
        local actual
        actual=$(grep HugePages_Total /proc/meminfo | awk '{print $2}')
        echo "[SETUP] Hugepages: $actual allocated"
    else
        echo "[SETUP] Hugepages already sufficient ($ORIGINAL_HUGEPAGES >= $HUGEPAGE_COUNT)"
        ORIGINAL_HUGEPAGES=""  # Don't restore on exit
    fi

    # Ensure vfio-pci module is loaded
    if ! lsmod | grep -q vfio_pci; then
        modprobe vfio-pci 2>/dev/null || true
        echo "[SETUP] Loaded vfio-pci module"
    fi

    # Bind DPDK port to vfio-pci if not already
    local dpdk_drv
    dpdk_drv=$(dpdk-devbind.py -s 2>/dev/null | grep "$DPDK_PORT" | grep -oP 'drv=\K\S+' || echo "")
    if [[ "$dpdk_drv" != "vfio-pci" ]]; then
        # Bring interface down first
        local iface
        iface=$(ls "/sys/bus/pci/devices/$DPDK_PORT/net/" 2>/dev/null | head -1)
        if [[ -n "$iface" ]]; then
            ip link set "$iface" down 2>/dev/null || true
        fi
        dpdk-devbind.py -b vfio-pci "$DPDK_PORT"
        DPDK_WAS_BOUND=true
        echo "[SETUP] $DPDK_PORT bound to vfio-pci"
    else
        echo "[SETUP] $DPDK_PORT already on vfio-pci"
    fi

    # Unbind sibling port (Intel E810: sibling must be unbound to avoid MDD)
    local sibling_drv
    sibling_drv=$(dpdk-devbind.py -s 2>/dev/null | grep "$SIBLING_PORT" | grep -oP 'drv=\K\S+' || echo "")
    if [[ "$sibling_drv" == "$KERNEL_DRV" ]]; then
        # Remove irdma if loaded (conflicts with unbinding)
        if lsmod | grep -q irdma; then
            modprobe -r irdma 2>/dev/null || true
        fi
        local iface
        iface=$(ls "/sys/bus/pci/devices/$SIBLING_PORT/net/" 2>/dev/null | head -1)
        if [[ -n "$iface" ]]; then
            ip link set "$iface" down 2>/dev/null || true
        fi
        echo "$SIBLING_PORT" > "/sys/bus/pci/devices/$SIBLING_PORT/driver/unbind" 2>/dev/null || true
        SIBLING_WAS_UNBOUND=true
        echo "[SETUP] $SIBLING_PORT unbound from $KERNEL_DRV"
    fi

    echo "[SETUP] DPDK infrastructure ready"
    echo ""
}

# ── Export benchmark parameters as environment variables ──────────────────

export BENCH_ITERATIONS="$ITERATIONS"
export BENCH_WARMUP="$WARMUP"
export BENCH_OUTPUT="$OUTPUT"
export BENCH_VERBOSE="$VERBOSE"
export BENCH_SERVER_IP="$SERVER_IP"
export BENCH_SERVER_PORT="$SERVER_PORT"
export BENCH_KEM_ALG="$KEM_ALG"
export BENCH_SIG_ALG="$SIG_ALG"

# ── Run the benchmark ────────────────────────────────────────────────────

case "$MODE" in
    default)
        # Default mode: no DPDK needed, pass args directly via CLI
        ARGS="--ip $SERVER_IP --port $SERVER_PORT -n $ITERATIONS --warmup $WARMUP --kem $KEM_ALG --sig $SIG_ALG"
        [[ "$VERBOSE" -eq 1 ]] && ARGS="$ARGS -v"
        [[ -n "$OUTPUT" ]] && ARGS="$ARGS -o $OUTPUT"
        echo "[RUN] $BINARY $ARGS"
        echo ""
        exec $BINARY $ARGS
        ;;

    fstack)
        setup_dpdk_infra

        # F-Stack needs config.ini; look for it in the fstack-dpdk directory
        FSTACK_CONF="${SCRIPT_DIR}/../fstack-dpdk/config_client.ini"
        if [[ ! -f "$FSTACK_CONF" ]]; then
            echo "[ERROR] F-Stack config not found: $FSTACK_CONF"
            exit 1
        fi

        echo "[RUN] $BINARY --conf $FSTACK_CONF --proc-type=primary --proc-id=0"
        echo ""
        cd "$SCRIPT_DIR"
        $BINARY --conf "$FSTACK_CONF" --proc-type=primary --proc-id=0
        ;;

    seastar)
        setup_dpdk_infra

        # Clean stale DPDK lock files from previous unclean exits
        rm -f /var/run/dpdk/rte/config /var/run/dpdk/rte/hugepage_info 2>/dev/null || true

        echo "[RUN] $BINARY --network-stack native --dpdk-pmd \\"
        echo "        --host-ipv4-addr=$CLIENT_IP --netmask-ipv4-addr=$NETMASK \\"
        echo "        --gw-ipv4-addr=$SERVER_IP --dhcp=0 -c 1"
        echo ""
        cd "$SCRIPT_DIR"
        $BINARY \
            --network-stack native \
            --dpdk-pmd \
            --host-ipv4-addr="$CLIENT_IP" \
            --netmask-ipv4-addr="$NETMASK" \
            --gw-ipv4-addr="$SERVER_IP" \
            --dhcp=0 \
            -c 1
        ;;

    gazelle)
        # Gazelle uses POSIX sockets intercepted by liblstack.so (LD_PRELOAD) but
        # the lstack runtime still drives the NIC through DPDK. We let
        # gazelle_launch.sh do the DPDK setup: it auto-detects the data port from
        # the conf MAC, so it works on the E810 server AND a different client NIC
        # (e.g. X710/i40e) without a hardcoded PCI. We deliberately do NOT call
        # setup_dpdk_infra here — its bind is pinned to this host's E810 slot and
        # would abort (set -e) on a machine whose NIC sits elsewhere. To force a
        # specific port, run gazelle_launch.sh directly with --pci.
        GAZELLE_CONF="${SCRIPT_DIR}/../gazelle/lstack_client.conf"
        if [[ ! -f "$GAZELLE_CONF" ]]; then
            echo "[ERROR] Gazelle config not found: $GAZELLE_CONF"
            echo "  Expected at: experiments/gazelle/lstack_client.conf"
            exit 1
        fi
        GAZELLE_LAUNCH="${SCRIPT_DIR}/../gazelle/gazelle_launch.sh"
        if [[ ! -x "$GAZELLE_LAUNCH" ]]; then
            echo "[ERROR] Gazelle launcher not found/executable: $GAZELLE_LAUNCH"
            exit 1
        fi

        ARGS="--ip $SERVER_IP --port $SERVER_PORT -n $ITERATIONS --warmup $WARMUP --kem $KEM_ALG --sig $SIG_ALG"
        [[ "$VERBOSE" -eq 1 ]] && ARGS="$ARGS -v"
        [[ -n "$OUTPUT" ]] && ARGS="$ARGS -o $OUTPUT"

        cd "$SCRIPT_DIR"
        "$GAZELLE_LAUNCH" --conf "$GAZELLE_CONF" \
            --hugepages "$HUGEPAGE_COUNT" \
            --procname "$(basename "$BINARY")" \
            -- "$BINARY" $ARGS
        ;;

    tldk)
        setup_dpdk_infra

        # Clean stale DPDK lock files from previous unclean exits
        rm -f /var/run/dpdk/rte/config /var/run/dpdk/rte/hugepage_info 2>/dev/null || true

        echo "[RUN] $BINARY -l 0-1 -n 4 --allow=$DPDK_PORT"
        echo ""
        cd "$SCRIPT_DIR"
        $BINARY -l 0-1 -n 4 --allow="$DPDK_PORT"
        ;;
esac
