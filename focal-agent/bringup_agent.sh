#!/usr/bin/env bash
# Bring up the FOCAL data plane so the gRPC agent can drive it.
# Attaches XDP/TC and pins the program's maps to /sys/fs/bpf/<name>.
# Usage:  sudo DATA_IF=enp2s0f0np0 bash bringup_agent.sh
set -euo pipefail
DATA_IF="${DATA_IF:?set DATA_IF, e.g. enp2s0f0np0}"
SCRIPTS="${FOCAL_SCRIPTS:-/home/soban/focal-pdp-kit/FOCAL-PDP-main/poc_kit/scripts}"

echo "[bringup] attaching XDP/TC on ${DATA_IF}"
DATA_IF="${DATA_IF}" bash "${SCRIPTS}/attach_programs.sh"

echo "[bringup] pinning XDP program maps to /sys/fs/bpf/<name>"
python3 - <<'PY'
import subprocess, json
def sh(c): return subprocess.run(c, shell=True, capture_output=True, text=True).stdout
progs = json.loads(sh("bpftool -j prog show"))
prog = next((p for p in progs if p.get('name')=='xdp_pqc_tag'), None) \
    or next((p for p in progs if p.get('type')=='xdp'), None)
if not prog: raise SystemExit("no xdp_pqc_tag program loaded")
for mid in prog.get('map_ids', []):
    info = json.loads(sh(f"bpftool -j map show id {mid}"))
    name = info.get('name') or f"map{mid}"
    subprocess.run(f"bpftool map pin id {mid} /sys/fs/bpf/{name} 2>/dev/null", shell=True)
    print("  pinned", name)
PY

echo "[bringup] complete on ${DATA_IF}. Maps:"
ls /sys/fs/bpf/
