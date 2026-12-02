#!/usr/bin/env bash
# Linux UDP baseline launcher with bounded SO_REUSEPORT worker fanout.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVER_BIN="${SCRIPT_DIR}/server"
WORKERS=1
DEFAULT_MULTI_CORE_WORKERS=12
ONLINE_CORES="$(getconf _NPROCESSORS_ONLN 2>/dev/null || nproc || echo 1)"
PIN_CORES_SPEC=""
declare -a PIN_CORES=()
declare -a RUN_CORES=()
declare -a SERVER_ARGS=()
WORKER_TMP_DIR=""
CLEANUP_DONE=0
CHILDREN_STOPPED=0
LOGS_FINALIZED=0
declare -a CHILD_PIDS=()

print_usage() {
    cat <<EOF
Usage: ./run_server.sh [launcher options] [server options]

Launcher options:
  --workers N            Launch N SO_REUSEPORT worker processes
  --multi-core [N]       Alias for --workers N; defaults to up to ${DEFAULT_MULTI_CORE_WORKERS} cores
  --pin-cores LIST       Pin workers to cores (e.g. 0-3 or 2,4,6,8)
  --help                 Show this help

All remaining arguments are forwarded to ./server.

Examples:
  ./run_server.sh --workers 4
  ./run_server.sh --multi-core
  ./run_server.sh --multi-core 12 --pin-cores 0-11 --crypto off
EOF
}

contains_core() {
    local needle="$1"
    local c
    shift || true
    for c in "$@"; do
        if [[ "$c" == "$needle" ]]; then
            return 0
        fi
    done
    return 1
}

parse_core_list() {
    local spec="$1"
    local part start end c
    local -a items=()

    IFS=',' read -r -a items <<< "$spec"
    if (( ${#items[@]} == 0 )); then
        echo "[ERROR] Empty core list in --pin-cores"
        return 1
    fi

    for part in "${items[@]}"; do
        if [[ "$part" =~ ^[0-9]+$ ]]; then
            c="$part"
            if (( c >= ONLINE_CORES )); then
                echo "[ERROR] CPU core $c is outside online range 0-$((ONLINE_CORES - 1))"
                return 1
            fi
            if contains_core "$c" "${PIN_CORES[@]}"; then
                echo "[ERROR] Duplicate CPU core in --pin-cores: $c"
                return 1
            fi
            PIN_CORES+=("$c")
        elif [[ "$part" =~ ^([0-9]+)-([0-9]+)$ ]]; then
            start="${BASH_REMATCH[1]}"
            end="${BASH_REMATCH[2]}"
            if (( start > end || end >= ONLINE_CORES )); then
                echo "[ERROR] Invalid core range '$part' in --pin-cores"
                return 1
            fi
            for ((c=start; c<=end; c++)); do
                if contains_core "$c" "${PIN_CORES[@]}"; then
                    echo "[ERROR] Duplicate CPU core in --pin-cores: $c"
                    return 1
                fi
                PIN_CORES+=("$c")
            done
        else
            echo "[ERROR] Invalid core token '$part' in --pin-cores"
            return 1
        fi
    done
}

join_csv() {
    local IFS=','
    echo "$*"
}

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
    local worker_logs=("$WORKER_TMP_DIR"/pps_log_worker_*.csv)
    shopt -u nullglob
    if (( ${#worker_logs[@]} > 0 )); then
        aggregate_worker_logs "$SCRIPT_DIR/pps_log.csv" "${worker_logs[@]}"
        echo "[RUN] Aggregated PPS log -> $SCRIPT_DIR/pps_log.csv"
        echo "[RUN] Worker logs kept in $WORKER_TMP_DIR"
    fi
    LOGS_FINALIZED=1
}

stop_child_processes() {
    local pid attempt alive

    if (( CHILDREN_STOPPED )); then
        return 0
    fi
    if (( ${#CHILD_PIDS[@]} == 0 )); then
        CHILDREN_STOPPED=1
        return 0
    fi

    echo "[CLEANUP] Stopping UDP Linux worker processes..."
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
    echo "[CLEANUP] Done."
    return "$exit_code"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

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
        --multi-core)
            if [[ $# -ge 2 && "$2" =~ ^[0-9]+$ ]]; then
                WORKERS="$2"
                shift 2
            else
                WORKERS=-1
                shift
            fi
            ;;
        --multi-core=*)
            WORKERS="${1#*=}"
            shift
            ;;
        --pin-cores)
            if [[ $# -lt 2 ]]; then
                echo "[ERROR] --pin-cores requires a value"
                exit 1
            fi
            PIN_CORES_SPEC="$2"
            shift 2
            ;;
        --pin-cores=*)
            PIN_CORES_SPEC="${1#*=}"
            shift
            ;;
        --help|-h)
            print_usage
            exit 0
            ;;
        *)
            SERVER_ARGS+=("$1")
            shift
            ;;
    esac
done

if [[ ! -x "$SERVER_BIN" ]]; then
    echo "[ERROR] Server binary not found: $SERVER_BIN"
    echo "        Run 'make server' first."
    exit 1
fi

if [[ -n "$PIN_CORES_SPEC" ]]; then
    parse_core_list "$PIN_CORES_SPEC" || exit 1
fi

if (( WORKERS == -1 )); then
    if (( ${#PIN_CORES[@]} > 0 )); then
        WORKERS="${#PIN_CORES[@]}"
    elif (( ONLINE_CORES < DEFAULT_MULTI_CORE_WORKERS )); then
        WORKERS="$ONLINE_CORES"
    else
        WORKERS="$DEFAULT_MULTI_CORE_WORKERS"
    fi
fi

if ! [[ "$WORKERS" =~ ^[0-9]+$ ]] || (( WORKERS <= 0 )); then
    echo "[ERROR] worker count must be a positive integer"
    exit 1
fi

if (( WORKERS > ONLINE_CORES )); then
    echo "[ERROR] Requested workers ($WORKERS) exceeds online CPU count ($ONLINE_CORES)"
    exit 1
fi

if (( ${#PIN_CORES[@]} > 0 )); then
    if (( ${#PIN_CORES[@]} < WORKERS )); then
        echo "[ERROR] --pin-cores provides ${#PIN_CORES[@]} cores, but $WORKERS workers were requested"
        exit 1
    fi
    for ((i=0; i<WORKERS; i++)); do
        RUN_CORES+=("${PIN_CORES[$i]}")
    done
elif (( WORKERS > 1 )); then
    for ((i=0; i<WORKERS; i++)); do
        RUN_CORES+=("$i")
    done
fi

launch_single_server() {
    cd "$SCRIPT_DIR"
    if (( ${#RUN_CORES[@]} > 0 )); then
        if ! command -v taskset >/dev/null 2>&1; then
            echo "[WARN] taskset not found; running without CPU pinning"
            exec "$SERVER_BIN" "${SERVER_ARGS[@]}"
        fi

        local cpuset
        cpuset="$(join_csv "${RUN_CORES[@]}")"
        exec taskset -c "$cpuset" "$SERVER_BIN" "${SERVER_ARGS[@]}"
    fi

    exec "$SERVER_BIN" "${SERVER_ARGS[@]}"
}

launch_worker_group() {
    local status=0
    local worker_id pin_cpu worker_log worker_stdout

    cd "$SCRIPT_DIR"
    WORKER_TMP_DIR="${SCRIPT_DIR}/worker_logs/udp_linux_server_last"
    rm -rf "$WORKER_TMP_DIR"
    mkdir -p "$WORKER_TMP_DIR"
    rm -f "$SCRIPT_DIR/pps_log.csv"

    echo "[RUN] Starting $WORKERS UDP Linux worker processes with SO_REUSEPORT..."

    for ((worker_id=0; worker_id<WORKERS; worker_id++)); do
        worker_log="${WORKER_TMP_DIR}/pps_log_worker_${worker_id}.csv"
        worker_stdout="${WORKER_TMP_DIR}/worker_${worker_id}.log"
        pin_cpu="${RUN_CORES[$worker_id]}"

        echo "[RUN] worker[$worker_id] cpu=$pin_cpu log=$worker_log stdout=$worker_stdout"

        if command -v taskset >/dev/null 2>&1; then
            taskset -c "$pin_cpu" "$SERVER_BIN" \
                "${SERVER_ARGS[@]}" \
                --reuse-port \
                --worker-id "$worker_id" \
                --output "$worker_log" > "$worker_stdout" 2>&1 &
        else
            "$SERVER_BIN" \
                "${SERVER_ARGS[@]}" \
                --reuse-port \
                --worker-id "$worker_id" \
                --output "$worker_log" > "$worker_stdout" 2>&1 &
        fi

        CHILD_PIDS+=("$!")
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

echo "════════════════════════════════════════════════════════════"
echo "  Launching Linux UDP Baseline Server"
echo "  Workers    : $WORKERS"
if (( ${#RUN_CORES[@]} > 0 )); then
    echo "  Pin cores  : $(join_csv "${RUN_CORES[@]}")"
else
    echo "  Pin cores  : scheduler/default"
fi
echo "  Args       : ${SERVER_ARGS[*]:-}"
echo "════════════════════════════════════════════════════════════"
echo ""

if (( WORKERS == 1 )); then
    launch_single_server
fi

launch_worker_group