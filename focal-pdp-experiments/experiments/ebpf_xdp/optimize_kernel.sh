#!/bin/bash
# optimize_kernel.sh — Kernel and NIC tuning for eBPF/XDP AF_XDP experiment
#
# Run with: sudo ./optimize_kernel.sh [interface]
# Default interface: eno1

set -e

IFACE="${1:-eno1}"

echo "╔══════════════════════════════════════════════════╗"
echo "║  eBPF/XDP Kernel & NIC Optimisation             ║"
echo "║  Interface: $IFACE"
echo "╚══════════════════════════════════════════════════╝"

# ── 1. Increase locked-memory limit (AF_XDP UMEM) ─────────────────────────
echo "[1/8] Raising RLIMIT_MEMLOCK..."
ulimit -l unlimited 2>/dev/null || true

# ── 2. Disable irqbalance (pin NIC IRQs manually) ─────────────────────────
echo "[2/8] Stopping irqbalance..."
systemctl stop irqbalance 2>/dev/null || true

# ── 3. Pin NIC RX queue 0 IRQ to a dedicated CPU ──────────────────────────
echo "[3/8] Pinning NIC IRQs..."
IRQS=$(grep "$IFACE" /proc/interrupts | awk '{print $1}' | tr -d ':')
CPU_MASK="1"   # CPU 0
for IRQ in $IRQS; do
    echo "$CPU_MASK" > /proc/irq/$IRQ/smp_affinity 2>/dev/null || true
done

# ── 4. Disable GRO/LRO/TSO for raw frame access ──────────────────────────
echo "[4/8] Disabling NIC offloads..."
ethtool -K "$IFACE" gro off lro off tso off gso off 2>/dev/null || true

# ── 5. Increase ring buffer sizes ─────────────────────────────────────────
echo "[5/8] Maximising NIC ring buffers..."
ethtool -G "$IFACE" rx 4096 tx 4096 2>/dev/null || true

# ── 6. Set single RX queue (simplifies AF_XDP binding) ────────────────────
echo "[6/8] Setting single combined queue..."
ethtool -L "$IFACE" combined 1 2>/dev/null || true

# ── 7. Kernel network tuning ──────────────────────────────────────────────
echo "[7/8] Tuning kernel parameters..."
sysctl -w net.core.rmem_max=16777216        > /dev/null
sysctl -w net.core.rmem_default=16777216    > /dev/null
sysctl -w net.core.wmem_max=16777216        > /dev/null
sysctl -w net.core.wmem_default=16777216    > /dev/null
sysctl -w net.core.optmem_max=65536         > /dev/null
sysctl -w net.core.netdev_max_backlog=50000 > /dev/null
sysctl -w net.core.somaxconn=4096           > /dev/null
sysctl -w net.ipv4.tcp_rmem="4096 87380 16777216" > /dev/null
sysctl -w net.ipv4.tcp_wmem="4096 87380 16777216" > /dev/null
sysctl -w net.ipv4.tcp_no_metrics_save=1    > /dev/null
sysctl -w net.ipv4.tcp_timestamps=0         > /dev/null
sysctl -w net.ipv4.tcp_sack=0               > /dev/null
sysctl -w vm.nr_hugepages=512               > /dev/null

# ── 8. Enable XDP native mode support check ───────────────────────────────
echo "[8/8] Checking XDP support..."
if ethtool -i "$IFACE" 2>/dev/null | grep -q "driver"; then
    DRIVER=$(ethtool -i "$IFACE" | grep "driver:" | awk '{print $2}')
    echo "  NIC driver: $DRIVER"
    case "$DRIVER" in
        i40e|ice|mlx5_core|ixgbe|bnxt_en|nfp)
            echo "  ✓ Driver supports native XDP + AF_XDP zero-copy"
            ;;
        virtio_net|e1000|e1000e)
            echo "  △ Driver supports XDP in generic/SKB mode (no zero-copy)"
            ;;
        *)
            echo "  ? Unknown driver — will attempt native, fall back to SKB"
            ;;
    esac
fi

echo ""
echo "Done. Ready to run xdp_loader."
echo "  sudo ./xdp_loader $IFACE /tmp/xdp_sock 5020 server"
