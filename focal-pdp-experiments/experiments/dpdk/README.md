# DPDK Poll-Mode Driver Kernel-Bypass (UDP)

Full kernel bypass using DPDK's Poll-Mode Driver (PMD) for the UDP data
plane, with a PQC-secured handshake over TCP.

This stack is evaluated on the **throughput** benchmark only. The handshake
and message-timing benchmarks require a reliable byte stream and cover the TCP
stacks — see [../../README.md](../../README.md).

## Architecture

```
                PQC Handshake (TCP)              Data Plane (UDP)
                ═══════════════════              ════════════════
Client ────────► TCP → kernel stack ──────────► UDP → DPDK PMD (TX)
                                                UDP ← DPDK PMD (RX)
```

`server.cpp` and `client.cpp` drive DPDK directly — there is no forwarder
process and no shared-memory ring between languages.

DPDK takes **exclusive ownership** of the NIC via a userspace driver
(`vfio-pci`).  All RX traffic hitting the NIC is polled directly in
userspace by a dedicated CPU core — no interrupts, no kernel involvement.

## Prerequisites

### 1. Install DPDK

**Ubuntu/Debian (22.04+):**
```bash
sudo apt update
sudo apt install dpdk dpdk-dev libdpdk-dev pkg-config libnuma-dev
```

**From source (latest):**
```bash
git clone https://github.com/DPDK/dpdk.git
cd dpdk && meson build && cd build && ninja && sudo ninja install
sudo ldconfig
export PKG_CONFIG_PATH=/usr/local/lib/x86_64-linux-gnu/pkgconfig
```

### 2. Configure Hugepages

DPDK requires hugepages for its memory pools:

```bash
# Allocate 1024 × 2MB pages = 2GB
echo 1024 | sudo tee /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages

# Mount hugetlbfs (if not already mounted)
sudo mkdir -p /dev/hugepages
sudo mount -t hugetlbfs nodev /dev/hugepages

# Verify
grep Huge /proc/meminfo
```

To make persistent across reboots, add to `/etc/default/grub`:
```
GRUB_CMDLINE_LINUX="default_hugepagesz=2M hugepagesz=2M hugepages=1024"
```

### 3. Bind NIC to DPDK-Compatible Driver

**Important:** Once bound, the NIC is **no longer visible** to the kernel.
Use a **separate interface** for management/SSH.

```bash
# Check current NIC status
dpdk-devbind.py --status-dev net

# Load vfio-pci module
sudo modprobe vfio-pci

# Bring interface down first
sudo ip link set enp2s0f1np1 down

# Bind to vfio-pci (replace PCI address with your NIC's)
sudo dpdk-devbind.py -b vfio-pci 0000:02:00.1

# Verify
dpdk-devbind.py --status-dev net
```

**To unbind (restore kernel driver):**
```bash
sudo dpdk-devbind.py -b ice 0000:02:00.1   # or your original driver
```

### 4. Enable IOMMU (for vfio-pci)

Add to `/etc/default/grub`:
```
GRUB_CMDLINE_LINUX="intel_iommu=on iommu=pt"
```
Then `sudo update-grub && sudo reboot`.

## Building

```bash
cd experiments/dpdk/
make
```

Or with the Makefile helpers:
```bash
make setup-hugepages                     # allocate hugepages
make bind-nic PCI="$DPDK_PORT"           # bind NIC to vfio-pci
make                                     # build server + client
make unbind-nic PCI="$DPDK_PORT" DRV="$KERNEL_DRV"   # restore afterwards
```

`$DPDK_PORT` and `$KERNEL_DRV` come from `testbed.env` at the repository root.
See [setup.txt](setup.txt) for the equivalent manual commands.

## Running

Load the testbed configuration in each shell first:

```bash
cd ../.. && set -a && . ./testbed.env && set +a && cd experiments/dpdk
```

**The NIC must already be bound to `vfio-pci` and hugepages allocated** — see
Prerequisites §2 and §3 above, or `make setup-hugepages` and
`make bind-nic PCI="$DPDK_PORT"`. Unlike F-Stack, Gazelle and TLDK, the scripts
here do **not** bind the NIC for you and do not restore it on exit.

### Server (server machine)

```bash
sudo ./run_server.sh
```

`run_server.sh` handles core/queue fanout and forwards EAL arguments; it does
not touch NIC binding or hugepages.

### Client (client machine)

```bash
sudo ./client
```

Rebind to the kernel when finished:

```bash
make unbind-nic PCI="$DPDK_PORT" DRV="$KERNEL_DRV"
```

### Throughput measurement

The server writes `pps_log.csv` in this directory automatically while it runs
(`start_stats_logger()` in `dpdk_transport.hpp`) — no separate monitor process
is needed. Copy the file into `results/` under the name for that run when the
run finishes.

**Single connection**, sweeping payload size with this stack's own client:

```bash
sudo ./client --payload-size 1024      # repeat for 64, 512, 1024, 4096, 8192, 16384
```

**Multi-client**, same server, driven by the shared UDP load generator:

```bash
../../scripts/udp_async_multi_client --host "$SERVER_IP" \
    --port "$THROUGHPUT_PORT" --clients 100 --duration 30 --payload-size 1024
```

## File Structure

| File | Description |
|------|-------------|
| `config.hpp` | Compile-time configuration (IPs, port, interface — all `-D`-overridable) |
| `crypto.hpp` | ML-KEM / ML-DSA wrappers and the AES-256-GCM record layer |
| `protocol.hpp` | Message framing and the PQC handshake state machine |
| `dpdk_transport.hpp` | DPDK PMD initialisation, RX/TX burst loops, UDP framing |
| `server.cpp` | PQC server — TCP handshake, then DPDK UDP data plane |
| `client.cpp` | PQC client — TCP handshake, then DPDK UDP data plane |
| `run_server.sh` | Sets up DPDK, runs the server, restores NIC state on exit |
| `setup.txt` | Manual NIC bind/unbind reference |
| `Makefile` | Build system, hugepage/NIC binding helpers |

## Performance Optimizations

- **PMD poll mode**: No interrupts. Dedicated CPU core spins on
  `rte_eth_rx_burst()` — lowest possible latency.
- **Hugepage-backed memory**: Large-page mbufs reduce TLB misses.
  The shared-memory ring also attempts hugepage backing.
- **Burst RX/TX**: Process 64 packets per burst to amortize per-call
  overhead.
- **Per-lcore pinning**: Each RX queue gets its own CPU core via
  `rte_eal_remote_launch()`. RSS distributes flows across queues.
- **Adaptive spin-wait**: Escalating backoff (tight spin → yield → 1 µs →
  10 µs) balances latency against CPU usage when the queue is idle.
- **Crypto off the poll loop**: AES-GCM record processing is kept off the
  RX burst path so polling latency is not coupled to payload size — see
  `../../common/crypto_offload.hpp`.

## Comparison with Other Experiments

| Technique | Kernel Bypass | Copies (RX) | Notes |
|-----------|:------------:|:-----------:|-------|
| Default sockets (`udp_linux/`) | No | 2+ | Full kernel stack |
| eBPF/XDP + AF_XDP (`ebpf_xdp/`) | Yes | 0 | XDP_REDIRECT, true zero-copy DMA |
| TLDK UDP (`tldk-dpdk/`) | Yes | 1 | DPDK PMD + TLDK UDP layer |
| **DPDK PMD** | **Yes** | **1** | **PMD poll, hugepages, full NIC ownership** |

DPDK and AF_XDP are both full kernel bypass. DPDK has the advantage of
mature multi-queue RSS, hardware offloads, and the broadest NIC support.
AF_XDP keeps the NIC under kernel control (useful when TCP is also needed
on the same interface).

## Troubleshooting

### "No DPDK-bound ports found"
The NIC is not bound to `vfio-pci`. Run:
```bash
sudo dpdk-devbind.py -b vfio-pci <PCI_ADDR>
```

### EAL init fails with "Cannot get hugepage information"
Hugepages are not allocated. Run:
```bash
echo 1024 | sudo tee /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages
```

### "rte_eth_dev_start failed"
Check link status. The NIC might need a few seconds after binding:
```bash
dpdk-devbind.py --status-dev net
```

### TCP handshake fails
With DPDK, the experiment NIC is **not available** for TCP. Ensure the
server/client use a **different interface** for the TCP handshake, or
perform the handshake before DPDK takes over.
