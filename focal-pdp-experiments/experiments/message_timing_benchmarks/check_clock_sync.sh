#!/usr/bin/env bash
set -euo pipefail

usage() {
    echo "Usage: sudo $0 --iface IFACE"
}

IFACE=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --iface) IFACE="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1"; usage; exit 1 ;;
    esac
done

if [[ -z "$IFACE" ]]; then
    usage
    exit 1
fi

command -v ethtool >/dev/null
command -v pmc >/dev/null

echo "== Timestamp capabilities =="
ethtool -T "$IFACE" || true
echo
echo "== PTP state =="
pmc -u -b 0 'GET TIME_STATUS_NP' || true
echo
echo "== CLOCK_TAI =="
python3 - <<'PY'
import time
clock = getattr(time, 'CLOCK_TAI', time.CLOCK_REALTIME)
ts = time.clock_gettime_ns(clock)
print(ts)
PY