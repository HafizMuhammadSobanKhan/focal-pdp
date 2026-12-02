#!/usr/bin/env bash
set -euo pipefail

# Restore a clean baseline after PoC by detaching XDP/TC and re-enabling common offloads.
# This is a safe default restore, not a full byte-perfect interface rollback.

: "${DATA_IF:?Set DATA_IF, e.g. DATA_IF=enp3s0f0}"

ip link set dev "${DATA_IF}" xdp off || true
tc qdisc del dev "${DATA_IF}" clsact || true

# Re-enable common offloads that PoC may disable.
ethtool -K "${DATA_IF}" gro on gso on tso on lro on || true

echo "Interface ${DATA_IF} restored to clean baseline (XDP/TC detached, common offloads re-enabled)."
