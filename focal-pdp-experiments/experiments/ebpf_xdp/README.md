# eBPF/XDP AF_XDP Kernel-Bypass Experiment

## Overview

This experiment implements the most advanced kernel-bypass technique in the
project: an **XDP eBPF program** attached at the NIC driver level redirects
matching TCP data segments via `bpf_redirect_map()` into an **AF_XDP socket
(XSK)**, delivering packets from the NIC DMA ring directly into a userspace
UMEM buffer — **bypassing netfilter, the TCP/IP stack, and the socket layer
entirely**.

Control-plane traffic (SYN, pure ACKs, FIN) is passed through to the normal
kernel TCP stack so connection setup, PQC handshake, and TCP state management
work unmodified.

### How it compares

| Technique | Kernel bypass depth | Copy count | Hook point |
|-----------|-------------------|------------|------------|
| Default sockets | None | 2+ (kernel→socket→user) | Socket layer |
| **Packet MMAP** | Partial (AF_PACKET ring) | 1 (DMA→ring→user mmap) | After netfilter |
| **Zero-Copy MMAP** | Partial (shared-mem ring) | 0 (mmap into ring) | After netfilter |
| **eBPF/XDP AF_XDP** | **Full** | **0** (DMA→UMEM→user mmap) | **NIC driver** |

### Architecture

```
                     ┌──────────────────────────────┐
                     │          NIC Hardware         │
                     │        (DMA RX ring)          │
                     └──────────┬───────────────────┘
                                │
                     ┌──────────▼───────────────────┐
                     │      XDP eBPF Program         │
                     │   (xdp_filter_kern.o)         │
                     │                               │
                     │  if TCP data & port match:    │
                     │    → bpf_redirect_map(XSKMAP) │
                     │  else:                        │
                     │    → XDP_PASS (kernel stack)  │
                     └───────┬──────────┬───────────┘
                             │          │
                    ┌────────▼──┐  ┌────▼─────────────┐
                    │  AF_XDP   │  │  Kernel TCP/IP    │
                    │  Socket   │  │  Stack            │
                    │  (UMEM)   │  │  (SYN/ACK/FIN)   │
                    └────┬──────┘  └──────────────────┘
                         │
                    ┌────▼──────────────────────────┐
                    │   SPSC Lock-Free Queue         │
                    │   (POSIX shared memory)        │
                    └────┬──────────────────────────┘
                         │
                    ┌────▼──────────────────────────┐
                    │   Application (server.cpp)     │
                    │   (zero-copy UMEM frames)      │
                    │                               │
                    │   → UDP fragment reassembly   │
                    │   → PQC decrypt               │
                    │   → encrypted echo            │
                    └───────────────────────────────┘
```

## Files

| File | Description |
|------|-------------|
| `xdp_filter_kern.c` | XDP eBPF program — runs in the NIC driver context |
| `xdp_loader.c` | Userspace loader — creates the AF_XDP socket, manages UMEM |
| `server.cpp` | AF_XDP server (UDP fragmented handshake + encrypted data) |
| `client.cpp` | AF_XDP client (UDP fragmented handshake + encrypted data) |
| `ebpf_cpp_common.hpp` | Shared AF_XDP reader / fragment / protocol helpers, and all tuneable parameters |
| `run_server.sh` | Attaches XDP, runs the server, detaches on exit |
| `Makefile` | Builds the BPF object, the loader, and the server/client |
| `optimize_kernel.sh` | NIC and kernel tuning for AF_XDP performance |

## Prerequisites

### System packages

```bash
# Ubuntu/Debian
sudo apt install clang llvm libbpf-dev libxdp-dev libelf-dev zlib1g-dev \
                 linux-headers-$(uname -r) bpftool

# Fedora/RHEL
sudo dnf install clang llvm libbpf-devel libxdp-devel elfutils-libelf-devel \
                 zlib-devel kernel-devel bpftool
```

### liboqs

Required for ML-KEM / ML-DSA. Set `LIBOQS_ROOT` in `testbed.env` (default
`~/liboqs/build`). See the top-level [README](../../README.md) for the pinned
version and build commands.

### Kernel requirements

- Linux ≥ 5.10 (XDP + AF_XDP mature support)
- `CONFIG_BPF=y`, `CONFIG_XDP_SOCKETS=y`
- For zero-copy AF_XDP: NIC driver with XDP native support
  (i40e, ice, mlx5, ixgbe, bnxt_en)

## Building

```bash
cd experiments/ebpf_xdp
make                  # BPF object + loader + server + client
make server client    # server/client only
```

Override the NIC name at build time if it differs from the default:

```bash
make CXXFLAGS_EXTRA='-DPQC_IFACE=\"ens1f0\"'
```

## Usage

Load the testbed configuration in each shell first:

```bash
cd ../.. && set -a && . ./testbed.env && set +a && cd experiments/ebpf_xdp
```

### Quick start

```bash
# Server machine — kernel/NIC tuning (recommended), then the server
sudo ./optimize_kernel.sh "$DATA_IFACE"
sudo ./run_server.sh

# Client machine
sudo ./client 2 --payload 1024
```

`run_server.sh` attaches the XDP program, runs the server, and detaches on
exit.

### Manual start (for debugging)

```bash
# Server machine — attach the loader by hand
sudo ./xdp_loader "$DATA_IFACE" /tmp/xdp_sock "$THROUGHPUT_PORT" server

# then run the server against the already-attached socket
sudo ./server 2 --no-xdp
```

Notes:
- The trailing `2` selects the last octet of the server address, i.e.
  `10.10.0.2` with the default `testbed.env`.
- `--no-xdp` is for when `xdp_loader` is already running.
- `--crypto no` disables PQC/AES-GCM for a plain UDP echo baseline.
- The server auto-starts `scripts/monitor_iface.sh` and writes
  `pps_log.csv` with `rx_pps`, `tx_pps`, `rx_mbps` and `tx_mbps`.

### Throughput measurement

`pps_log.csv` is written automatically while the server runs; no separate
monitor process is needed. Copy it into `results/` under the name for the run.

**Single connection**, sweeping payload size with this stack's own client:

```bash
sudo ./client 2 --payload-size 1024    # repeat for 64, 512, 1024, 4096, 8192, 16384
```

**Multi-client**, same server, driven by the shared UDP load generator:

```bash
../../scripts/udp_async_multi_client --host "$SERVER_IP" \
    --port "$THROUGHPUT_PORT" --clients 100 --duration 30 --payload-size 1024
```

Note this stack's `pps_log.csv` comes from sysfs wire counters rather than the
application-level counters the other stacks use — see
[results/README.md](../../results/README.md).

## Configuration

Tuneables live in `ebpf_cpp_common.hpp`. The NIC name is `-D`-overridable
(see Building); the rest are edited in place:

```cpp
inline constexpr const char* kInterface     = PQC_IFACE;    // NIC for the XDP program
inline constexpr const char* kDefaultServerIp = "10.10.0.2";
inline constexpr uint16_t    kDefaultPort   = 5020;         // port the XDP filter matches
inline constexpr uint32_t    kFrameSize     = 4096;         // UMEM frame size
inline constexpr uint32_t    kNumFrames     = 4096;         // UMEM frame count
RX_QUEUE      = 0            # NIC RX queue to bind AF_XDP socket
RX_BATCH_SIZE = 64           # Frames per batch in C loader
NUM_FRAMES    = 4096         # UMEM frame count
```

## Performance characteristics

| Metric | Value |
|--------|-------|
| **Latency** | Sub-microsecond NIC→userspace (zero-copy XDP) |
| **Throughput** | Line-rate capable (batch processing) |
| **CPU usage** | Configurable (spinning vs. sleeping) |
| **Copies** | 0 (true zero-copy with supported NICs) |
| **Kernel bypass** | Full (only SYN/ACK/FIN touch kernel) |

## Troubleshooting

### XDP attach fails

```
XDP attach failed on eth0
```

- Check NIC driver supports XDP: `ethtool -i eth0 | grep driver`
- Try generic/SKB mode (automatic fallback)
- Ensure no other XDP program is attached: `ip link show dev eth0`

### AF_XDP zero-copy fails

The loader automatically falls back to copy mode. For true zero-copy:
- Use a supported NIC (i40e, ice, mlx5, ixgbe)
- Ensure single RX queue: `ethtool -L eth0 combined 1`
- Run `optimize_kernel.sh`

### Permission errors

AF_XDP and XDP require root or `CAP_NET_ADMIN + CAP_BPF`:
```bash
sudo setcap cap_net_admin,cap_bpf+ep ./xdp_loader
```

## Results

Results are logged to `pps_log.csv` via the standard `monitor_iface.sh`
script, consistent with all other experiments.
