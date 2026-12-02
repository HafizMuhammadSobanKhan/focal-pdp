#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<EOF
Usage: sudo $0 --iface IFACE --role master|slave [OPTIONS]

This script launches ptp4l to synchronize NIC PHC clocks. By default, only PHC
synchronization is done (sufficient for the message timing benchmark since it
uses CLOCK_TAI which is backed by PHC). CLOCK_REALTIME sync can be optionally
enabled but is not required and may be unstable if NTP/chronyd are running.

Options:
  --iface IFACE            Network interface
  --role master|slave      PTP role
  --phc /dev/ptpX          Explicit PHC device (optional)
  --sync-realtime          Also synchronize CLOCK_REALTIME with phc2sys (optional)
  --jump THRESHOLD_MS      Allow clock jumps up to THRESHOLD_MS (default: 200)
  -h, --help               Show this help
EOF
}

IFACE=""
ROLE=""
PHC=""
SYNC_REALTIME=0
JUMP_THRESHOLD=200
RESET_LINK=0
USE_SW_TS=0
TRANSPORT="-2"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --iface) IFACE="$2"; shift 2 ;;
        --role) ROLE="$2"; shift 2 ;;
        --phc) PHC="$2"; shift 2 ;;
        --sync-realtime) SYNC_REALTIME=1; shift ;;
        --jump) JUMP_THRESHOLD="$2"; shift 2 ;;
        --reset-link) RESET_LINK=1; shift ;;
        --sw) USE_SW_TS=1; shift ;;
        --udp) TRANSPORT="-4"; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1"; usage; exit 1 ;;
    esac
done

if [[ -z "$IFACE" || -z "$ROLE" ]]; then
    usage
    exit 1
fi

command -v ptp4l >/dev/null
command -v phc2sys >/dev/null

if ! ip link show "$IFACE" >/dev/null 2>&1; then
    echo "Interface does not exist: $IFACE"
    exit 1
fi

resolve_phc_from_iface() {
    local iface="$1"
    local ptp_name=""

    # Preferred: sysfs path that exposes .../device/ptp/ptpX
    if compgen -G "/sys/class/net/${iface}/device/ptp/ptp*" > /dev/null; then
        ptp_name="$(basename "$(ls -d /sys/class/net/${iface}/device/ptp/ptp* | head -n1)")"
    fi

    # Fallback: parse ethtool "PTP Hardware Clock: N"
    if [[ -z "$ptp_name" ]]; then
        local phc_idx
        phc_idx="$(ethtool -T "$iface" 2>/dev/null | awk -F': ' '/PTP Hardware Clock:/ {print $2}' | tail -n1)"
        if [[ -n "$phc_idx" && "$phc_idx" != "none" && "$phc_idx" =~ ^[0-9]+$ ]]; then
            ptp_name="ptp${phc_idx}"
        fi
    fi

    if [[ -n "$ptp_name" ]]; then
        echo "/dev/${ptp_name}"
    fi
}

if [[ -z "$PHC" ]]; then
    PHC="$(resolve_phc_from_iface "$IFACE")"
fi

if [[ ! -e "$PHC" ]]; then
    echo "Could not resolve PHC device for $IFACE"
    echo "Try explicitly passing --phc /dev/ptpX"
    echo "Available PHC nodes: $(ls /dev/ptp* 2>/dev/null | tr '\n' ' ')"
    exit 1
fi

if [[ "$RESET_LINK" -eq 1 ]]; then
    echo "Resetting link $IFACE to clear hardware timestamp queues..."
    ip link set dev "$IFACE" down
    sleep 1
    ip link set dev "$IFACE" up
    sleep 3
fi

PTP_ARGS=(-i "$IFACE" -m "$TRANSPORT")
if [[ "$USE_SW_TS" -eq 1 ]]; then
    PTP_ARGS+=(-S)
fi

if [[ "$ROLE" == "slave" ]]; then
    PTP_ARGS+=(-s)
elif [[ "$ROLE" != "master" ]]; then
    echo "Role must be master or slave"
    exit 1
fi

echo "Using interface: $IFACE"
echo "Using PHC:       $PHC"
echo "Role:            $ROLE"

cleanup() {
    kill "$PTP_PID" 2>/dev/null || true
    if [[ "$SYNC_REALTIME" -eq 1 ]]; then
        kill "$PHC_PID" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

ptp4l "${PTP_ARGS[@]}" &
PTP_PID=$!
sleep 2

if [[ "$SYNC_REALTIME" -eq 1 ]]; then
    phc2sys -s "$PHC" -c CLOCK_REALTIME -O 0 -m -R "$JUMP_THRESHOLD" &
    PHC_PID=$!
    wait "$PTP_PID" "$PHC_PID"
else
    # Default: just keep ptp4l running to sync PHC clocks.
    # CLOCK_TAI is backed by PHC, so this is sufficient for the benchmark.
    echo "[INFO] PHC clock sync only (CLOCK_REALTIME not synchronized)"
    wait "$PTP_PID"
fi