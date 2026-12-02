#!/usr/bin/env bash
# ── F-Stack PQC Server launcher ──────────────────────────────────────
#
# Handles NIC preparation for E810-XXV dual-port NICs:
#   1. Unbinds the sibling port (port 0) from the kernel ice driver
#      to eliminate shared-firmware MDD (Malicious Driver Detection)
#      conflicts between the kernel and DPDK.
#   2. Ensures hugepages are allocated.
#   3. Optionally fans out multiple F-Stack worker processes.
#   4. On exit, re-binds port 0 to the ice driver.
#
# Usage:
#   sudo ./run_server.sh [extra F-Stack/DPDK args...]
#
# Examples:
#   sudo ./run_server.sh --conf config.ini --proc-type=primary --proc-id=0
#   sudo ./run_server.sh --workers 4 --crypto on
#
set -euo pipefail

# ── Configuration ────────────────────────────────────────────────────
DPDK_PORT="0000:02:00.1"       # Port bound to vfio-pci (used by F-Stack)
SIBLING_PORT="0000:02:00.0"    # Sibling port on same physical NIC
HUGEPAGE_COUNT=1024             # Number of 2 MB hugepages to ensure

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVER_BIN="${SCRIPT_DIR}/server"
CONF_PATH="${SCRIPT_DIR}/config.ini"
WORKERS=1
USER_SET_MULTI_CORE=0
ONLINE_CORES="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)"
declare -a SERVER_ARGS=()
declare -a USER_PROC_ARGS=()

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
        --conf)
            if [[ $# -lt 2 ]]; then
                echo "[ERROR] --conf requires a value"
                exit 1
            fi
            CONF_PATH="$2"
            shift 2
            ;;
        --conf=*)
            CONF_PATH="${1#*=}"
            shift
            ;;
        --proc-id|--proc-type)
            if [[ $# -lt 2 ]]; then
                echo "[ERROR] $1 requires a value"
                exit 1
            fi
            USER_PROC_ARGS+=("$1" "$2")
            shift 2
            ;;
        --proc-id=*|--proc-type=*)
            USER_PROC_ARGS+=("$1")
            shift
            ;;
        --multi-core)
            USER_SET_MULTI_CORE=1
            SERVER_ARGS+=("$1")
            shift
            if [[ $# -gt 0 && "$1" != -* ]]; then
                SERVER_ARGS+=("$1")
                shift
            fi
            ;;
        --multi-core=*)
            USER_SET_MULTI_CORE=1
            SERVER_ARGS+=("$1")
            shift
            ;;
        *)
            SERVER_ARGS+=("$1")
            shift
            ;;
    esac
done

if ! [[ "$WORKERS" =~ ^[0-9]+$ ]] || ((WORKERS <= 0)); then
    echo "[ERROR] --workers must be a positive integer"
    exit 1
fi

if [[ -e "$CONF_PATH" ]]; then
    CONF_PATH="$(readlink -f "$CONF_PATH")"
fi

if (( WORKERS > 1 )) && (( ${#USER_PROC_ARGS[@]} > 0 )); then
    echo "[ERROR] --workers cannot be combined with explicit --proc-id/--proc-type"
    exit 1
fi

if (( WORKERS > 1 )) && (( USER_SET_MULTI_CORE == 1 )); then
    echo "[ERROR] --workers cannot be combined with --multi-core in F-Stack yet"
    echo "        Multi-process workers already parallelize the network loop;"
    echo "        the current --multi-core path would duplicate pinned crypto cores per worker."
    exit 1
fi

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

if [[ ! -f "$CONF_PATH" ]]; then
    echo "[ERROR] Config file not found: $CONF_PATH"
    exit 1
fi

if (( WORKERS > ONLINE_CORES )); then
    echo "[ERROR] --workers ($WORKERS) exceeds online CPU count ($ONLINE_CORES)"
    exit 1
fi

if (( WORKERS > 60 )); then
    echo "[ERROR] --workers must be <= 60 for automatic lcore_mask generation"
    exit 1
fi

# ── Helper: cleanup on exit ──────────────────────────────────────────
SIBLING_WAS_UNBOUND=false
TEMP_CONF=""
WORKER_TMP_DIR=""
CLEANUP_DONE=0
LOGS_FINALIZED=0
CHILDREN_STOPPED=0
declare -a CHILD_PIDS=()

aggregate_worker_logs() {
    local output_file="$1"
    shift
    if (( $# == 0 )); then
        return 0
    fi

    awk -F, '
        FNR == 1 { next }
        NF >= 6 {
            key = $1 SUBSEP $2
            rx_pps[key] += $3 + 0
            tx_pps[key] += $4 + 0
            rx_mbps[key] += $5 + 0
            tx_mbps[key] += $6 + 0
        }
        END {
            print "timestamp,iface,rx_pps,tx_pps,rx_mbps,tx_mbps"
            for (key in rx_pps) {
                split(key, parts, SUBSEP)
                printf "%s,%s,%d,%d,%.3f,%.3f\n",
                       parts[1], parts[2],
                       int(rx_pps[key]), int(tx_pps[key]),
                       rx_mbps[key], tx_mbps[key]
            }
        }
    ' "$@" | sort -t, -k1,1n > "$output_file"
}

finalize_worker_logs() {
    if (( LOGS_FINALIZED )); then
        return 0
    fi
    if [[ -z "$WORKER_TMP_DIR" || ! -d "$WORKER_TMP_DIR" ]]; then
        return 0
    fi

    shopt -s nullglob
    worker_logs=("$WORKER_TMP_DIR"/pps_log_worker_*.csv)
    shopt -u nullglob
    if (( ${#worker_logs[@]} > 0 )); then
        aggregate_worker_logs "$SCRIPT_DIR/pps_log.csv" "${worker_logs[@]}"
        echo "[RUN] Aggregated PPS log -> $SCRIPT_DIR/pps_log.csv"
        echo "[RUN] Worker logs kept in $WORKER_TMP_DIR"
    fi
    LOGS_FINALIZED=1
}

stop_child_processes() {
    local pid
    local attempt
    local alive

    if (( CHILDREN_STOPPED )); then
        return 0
    fi
    if (( ${#CHILD_PIDS[@]} == 0 )); then
        CHILDREN_STOPPED=1
        return 0
    fi

    echo "[CLEANUP] Stopping F-Stack worker processes..."
    for pid in "${CHILD_PIDS[@]}"; do
        kill -TERM "$pid" 2>/dev/null || true
    done

    for ((attempt=0; attempt<20; attempt++)); do
        alive=0
        for pid in "${CHILD_PIDS[@]}"; do
            if kill -0 "$pid" 2>/dev/null; then
                alive=1
                break
            fi
        done
        if (( alive == 0 )); then
            break
        fi
        sleep 0.2
    done

    for pid in "${CHILD_PIDS[@]}"; do
        if kill -0 "$pid" 2>/dev/null; then
            kill -KILL "$pid" 2>/dev/null || true
        fi
    done

    for pid in "${CHILD_PIDS[@]}"; do
        wait "$pid" 2>/dev/null || true
    done
    CHILDREN_STOPPED=1
}

cleanup() {
    local exit_code=$?

    if (( CLEANUP_DONE )); then
        return "$exit_code"
    fi
    CLEANUP_DONE=1
    trap '' INT TERM

    echo ""
    stop_child_processes
    finalize_worker_logs
    if [[ -n "$TEMP_CONF" && -f "$TEMP_CONF" ]]; then
        rm -f "$TEMP_CONF"
    fi
    echo "[CLEANUP] Restoring NIC state..."
    if $SIBLING_WAS_UNBOUND; then
        echo "[CLEANUP] Re-binding $SIBLING_PORT to ice driver..."
        dpdk-devbind.py -b ice "$SIBLING_PORT" 2>/dev/null || true
        sleep 1
        echo "[CLEANUP] $SIBLING_PORT re-bound to ice."
    fi
    echo "[CLEANUP] Done."
    return "$exit_code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

build_lcore_mask() {
    local count="$1"
    local mask=0
    local bit

    for ((bit=0; bit<count; bit++)); do
        mask=$((mask | (1 << bit)))
    done

    printf '0x%x' "$mask"
}

write_worker_config() {
    local source_conf="$1"
    local output_conf="$2"
    local lcore_mask="$3"

    awk -v mask="$lcore_mask" '
        {
            if ($0 ~ /^[[:space:]]*lcore_mask[[:space:]]*=/) {
                print "lcore_mask = " mask;
                next;
            }
            print;
        }
    ' "$source_conf" > "$output_conf"
}

launch_server_group() {
    local active_conf="$1"
    local status=0

    cd "$SCRIPT_DIR"

    if (( WORKERS == 1 )); then
        ./server --conf "$active_conf" "${USER_PROC_ARGS[@]}" "${SERVER_ARGS[@]}"
        exit $?
    fi

    WORKER_TMP_DIR="${SCRIPT_DIR}/worker_logs/fstack_server_last"
    rm -rf "$WORKER_TMP_DIR"
    mkdir -p "$WORKER_TMP_DIR"
    rm -f "$SCRIPT_DIR/pps_log.csv"
    echo "[RUN] Starting $WORKERS F-Stack worker processes..."
    echo "[RUN] Active config: $active_conf"

    for ((worker_id=0; worker_id<WORKERS; worker_id++)); do
        worker_log="${WORKER_TMP_DIR}/pps_log_worker_${worker_id}.csv"
        worker_stdout="${WORKER_TMP_DIR}/worker_${worker_id}.log"
        proc_type="secondary"
        if (( worker_id == 0 )); then
            proc_type="primary"
        fi

        echo "[RUN] worker[$worker_id] proc_type=$proc_type log=$worker_log stdout=$worker_stdout"
        env PQC_LOG_FILE="$worker_log" \
            ./server --conf "$active_conf" \
            "--proc-id=${worker_id}" \
            "--proc-type=${proc_type}" \
            --worker-id "$worker_id" \
            "${SERVER_ARGS[@]}" > "$worker_stdout" 2>&1 &
        CHILD_PIDS+=("$!")

        if (( worker_id == 0 )); then
            sleep 1
        fi
    done

    for pid in "${CHILD_PIDS[@]}"; do
        if ! wait "$pid"; then
            status=1
        fi
    done
    CHILDREN_STOPPED=1

    finalize_worker_logs

    exit "$status"
}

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
    modprobe vfio-pci 2>/dev/null || true
    dpdk-devbind.py -b vfio-pci "$DPDK_PORT"
fi
echo "[SETUP] $DPDK_PORT bound to vfio-pci ✓"

# ── Step 3: Unbind sibling port from ice (eliminates MDD) ──────────
sibling_drv=$(dpdk-devbind.py -s 2>/dev/null | grep "$SIBLING_PORT" | grep -oP 'drv=\K\S+' || echo "")
if [[ "$sibling_drv" == "ice" ]]; then
    echo "[SETUP] Unbinding sibling port $SIBLING_PORT from ice driver..."
    echo "        (E810 dual-port: shared firmware causes MDD when both drivers active)"

    if lsmod | grep -q irdma; then
        echo "[SETUP] Removing irdma module (depends on ice)..."
        modprobe -r irdma 2>/dev/null || true
    fi

    iface=$(ls /sys/bus/pci/devices/$SIBLING_PORT/net/ 2>/dev/null | head -1)
    if [[ -n "$iface" ]]; then
        ip link set "$iface" down 2>/dev/null || true
    fi

    echo "$SIBLING_PORT" > /sys/bus/pci/devices/$SIBLING_PORT/driver/unbind 2>/dev/null || true
    SIBLING_WAS_UNBOUND=true
    echo "[SETUP] $SIBLING_PORT unbound from ice ✓"
else
    echo "[SETUP] Sibling port $SIBLING_PORT not using ice (drv=${sibling_drv:-none}), skipping"
fi

# ── Step 4: Launch F-Stack server ───────────────────────────────────
ACTIVE_CONF="$CONF_PATH"
if (( WORKERS > 1 )); then
    LCORE_MASK="$(build_lcore_mask "$WORKERS")"
    TEMP_CONF="$(mktemp /tmp/fstack_server_config.XXXXXX.ini)"
    write_worker_config "$CONF_PATH" "$TEMP_CONF" "$LCORE_MASK"
    ACTIVE_CONF="$TEMP_CONF"
    echo "[RUN] Generated worker config: $ACTIVE_CONF (lcore_mask=$LCORE_MASK)"
fi

echo ""
echo "════════════════════════════════════════════════════════════"
echo "  Launching F-Stack PQC Server"
echo "  DPDK port: $DPDK_PORT"
echo "  Workers: $WORKERS"
echo "  Args: ${SERVER_ARGS[*]:-}"
echo "════════════════════════════════════════════════════════════"
echo ""

launch_server_group "$ACTIVE_CONF"
