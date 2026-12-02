#!/usr/bin/env bash
# eBPF/XDP AF_XDP server launcher with multi-queue worker support.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVER_BIN="${SCRIPT_DIR}/server"
WORKERS=1
DEFAULT_MULTI_CORE_WORKERS=12
ONLINE_CORES="$(getconf _NPROCESSORS_ONLN 2>/dev/null || nproc || echo 1)"
PIN_CORES_SPEC=""
declare -a PIN_CORES=()
declare -a RUN_CORES=()
declare -a APP_ARGS=()

print_usage() {
    cat <<EOF
Usage: sudo ./run_server.sh [launcher options] [server options]

Launcher options:
  --workers N            Run N AF_XDP queue workers
  --multi-core [N]       Alias for --workers N; defaults to up to ${DEFAULT_MULTI_CORE_WORKERS} cores
  --pin-cores LIST       Constrain the server/loader to a CPU set (e.g. 0-3 or 2,4,6,8)
  --help                 Show this help

All remaining arguments are forwarded to ./server.

Examples:
  sudo ./run_server.sh --workers 4
  sudo ./run_server.sh --multi-core
  sudo ./run_server.sh --multi-core 12 --pin-cores 0-11 --crypto off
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
        --queues|--queues=*)
            echo "[ERROR] --queues is set by the launcher. Use --workers or --multi-core instead."
            exit 1
            ;;
        *)
            APP_ARGS+=("$1")
            shift
            ;;
    esac
done

if [[ $EUID -ne 0 ]]; then
    echo "[ERROR] Must run as root (AF_XDP setup needs privileges)"
    exit 1
fi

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
else
    for ((i=0; i<WORKERS; i++)); do
        RUN_CORES+=("$i")
    done
fi

CPUSET="$(join_csv "${RUN_CORES[@]}")"

echo "════════════════════════════════════════════════════════════"
echo "  Launching eBPF/XDP PQC Server"
echo "  Workers    : $WORKERS"
echo "  CPU set    : $CPUSET"
echo "  Args       : ${APP_ARGS[*]:-}"
echo "════════════════════════════════════════════════════════════"
echo ""

cd "$SCRIPT_DIR"
if command -v taskset >/dev/null 2>&1; then
    exec taskset -c "$CPUSET" "$SERVER_BIN" --queues "$WORKERS" "${APP_ARGS[@]}"
fi

echo "[WARN] taskset not found; running without CPU pinning"
exec "$SERVER_BIN" --queues "$WORKERS" "${APP_ARGS[@]}"