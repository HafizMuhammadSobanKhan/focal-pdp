#!/usr/bin/env bash
set -euo pipefail

# System preparation for T2.4 PoC node.

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root: sudo bash $0"
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive

apt-get update
# SKIP-INSTALL: apt-get install -y \
# SKIP-INSTALL:   chrony \
# SKIP-INSTALL:   clang llvm llvm-strip \
# SKIP-INSTALL:   libbpf-dev libelf-dev zlib1g-dev \
# SKIP-INSTALL:   linux-headers-$(uname -r) linux-tools-$(uname -r) linux-tools-generic \
# SKIP-INSTALL:   bpftool iproute2 ethtool tcpreplay tcpdump iperf3 \
# SKIP-INSTALL:   make gcc build-essential pkg-config cmake ninja-build \
# SKIP-INSTALL:   jq curl python3 python3-venv python3-pip

# SKIP-PIP: python3 -m pip install --upgrade pip
# SKIP-PIP: python3 -m pip install scapy

systemctl enable --now chrony

cat >/etc/sysctl.d/99-focal-lab.conf <<'EOF'
net.ipv4.ip_forward=1
net.ipv6.conf.all.forwarding=1
net.core.bpf_jit_enable=1
net.core.rmem_max=67108864
net.core.wmem_max=67108864
EOF
sysctl --system

mkdir -p /sys/fs/bpf
if ! mount | grep -q "/sys/fs/bpf"; then
  mount -t bpf bpf /sys/fs/bpf
fi
if ! grep -q "^bpf /sys/fs/bpf bpf" /etc/fstab; then
  echo "bpf /sys/fs/bpf bpf defaults 0 0" >> /etc/fstab
fi

mkdir -p ../out
{
  echo "=== System Baseline ==="
  date -Iseconds
  uname -a
  ip -br a
  ip -br link
  clang --version | head -n 1
  bpftool version
  ip -V
} > ../out/system_baseline.txt

echo "System prep complete. Baseline in poc_kit/out/system_baseline.txt"
