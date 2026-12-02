# F-Stack + DPDK Kernel-Bypass — Plain Request-Response with PQC

Full kernel bypass using **F-Stack** (FreeBSD TCP/IP stack) running on
**DPDK's Poll-Mode Driver**.  This gives us real TCP with zero kernel
involvement — the entire network stack runs in userspace.

## Architecture

```
       ┌─────────────────────────────────────────────────────┐
       │                  Application (C++)                  │
       │     PQC Handshake (Kyber768 + Dilithium3)           │
       │     AES-256-GCM encrypted data plane                │
       ├─────────────────────────────────────────────────────┤
       │          F-Stack (ff_socket, ff_send, ff_recv)      │
       │          FreeBSD TCP/IP Stack (userspace)            │
       │          • TCP segmentation & reassembly             │
       │          • Congestion control (CUBIC)                │
       │          • Retransmission & flow control             │
       ├─────────────────────────────────────────────────────┤
       │          DPDK Poll-Mode Driver (PMD)                 │
       │          • Zero-copy NIC access                      │
       │          • Hugepage memory pools                     │
       │          • Dedicated CPU core polling                │
       ├─────────────────────────────────────────────────────┤
       │          NIC Hardware (vfio-pci)                      │
       └─────────────────────────────────────────────────────┘
```

### vs. Raw DPDK (UDP)

| Feature | Raw DPDK (`dpdk/`) | F-Stack + DPDK (`fstack-dpdk/`) |
|---|---|---|
| Transport | Custom UDP | Real TCP (FreeBSD) |
| Fragmentation | Manual (7-byte header, reassembly) | TCP handles natively |
| Reliability | Manual stop-and-wait retry | TCP retransmission |
| Congestion | None | CUBIC congestion control |
| Flow control | None | TCP window scaling |
| Handshake msgs | Fragmented over UDP (~10+ fragments) | Single TCP stream |
| Data plane | Custom protocol | Length-prefixed TCP framing |
| API | Raw rte_eth_rx/tx_burst | ff_socket/send/recv (POSIX-like) |
| Code complexity | High (manual everything) | Low (TCP does the work) |

### Performance Benefits

- **No fragmentation overhead**: PQC handshake messages (Kyber768 public keys
  are ~1184 bytes, Dilithium3 signatures ~3293 bytes) flow as TCP streams.
  No manual splitting, no reassembly buffers, no fragment headers.

- **No retransmission overhead**: TCP handles reliability. The raw DPDK
  approach uses application-level stop-and-wait with timeouts — TCP does
  this more efficiently with selective ACKs and fast retransmit.

- **Pipelined data plane**: The client sends the next request immediately
  after receiving a response — no stop-and-wait timeout overhead. TCP flow
  control prevents buffer overflow.

- **Delayed ACK disabled**: `net.inet.tcp.delayed_ack = 0` in config.ini
  ensures minimum latency for our request-response pattern.

## Prerequisites

### 1. Install DPDK

Same as the raw DPDK experiment:
```bash
sudo apt update
sudo apt install dpdk dpdk-dev libdpdk-dev pkg-config libnuma-dev
```

### 2. Install F-Stack

```bash
# Clone F-Stack
git clone https://github.com/F-Stack/f-stack.git
cd f-stack

# Build DPDK (F-Stack's compatible version)
cd dpdk
meson build
cd build && ninja && sudo ninja install
cd ../..

# Build F-Stack library
cd lib
export FF_PATH=$(pwd)/..
export PKG_CONFIG_PATH=/usr/local/lib/x86_64-linux-gnu/pkgconfig
make
sudo make install
cd ..

# Verify
ls /usr/local/fstack/include/ff_api.h
ls /usr/local/fstack/lib/libfstack.a
```

### 3. Build liboqs (if not already done)

```bash
git clone https://github.com/open-quantum-safe/liboqs.git
cd liboqs && mkdir build && cd build
cmake -DCMAKE_INSTALL_PREFIX=$(pwd) ..
make -j$(nproc) && make install
```

### 4. Install other dependencies

```bash
sudo apt install nlohmann-json3-dev libssl-dev
```

### 5. Configure Hugepages

```bash
echo 1024 | sudo tee /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages
sudo mkdir -p /dev/hugepages
sudo mount -t hugetlbfs nodev /dev/hugepages
```

### 6. Bind NIC to DPDK-Compatible Driver

```bash
set -a; . ../../testbed.env; set +a
sudo modprobe vfio-pci
sudo ip link set "$DATA_IFACE" down
sudo dpdk-devbind.py -b vfio-pci "$DPDK_PORT"
```

## Building

```bash
make
```

Or use the helper to check dependencies first:
```bash
make check-deps
make
```

If F-Stack is installed at a non-default location:
```bash
make FSTACK_ROOT=/path/to/fstack
```

## Configuration

Edit `config.ini` before running. Key settings to change:

```ini
[dpdk]
lcore_mask = 1                    # CPU core(s) to use
# pci_whitelist = 0000:02:00.1   # Your NIC's PCI address

[freebsd.network]
addr = 10.10.0.2                  # IP for this machine
netmask = 255.255.255.0
gateway = 10.10.0.1
```

**Server** config.ini (machine A):
```ini
addr = 10.10.0.2
```

**Client** config.ini (machine B):
```ini
addr = 10.10.0.1
```

`config.hpp` takes its addresses from `../../testbed.env` defaults and does not
normally need editing. Override at build time if required:

```bash
make CXXFLAGS_EXTRA='-DPQC_SERVER_IP=\"192.168.1.5\" -DPQC_CLIENT_IP=\"192.168.1.4\"'
```

## Running

The server and client use **different** config files — `config.ini` sets the
server address, `config_client.ini` the client address.

**Server** (machine A):
```bash
sudo ./server --conf config.ini --proc-type=primary --proc-id=0
```

**Client** (machine B):
```bash
sudo ./client --conf config_client.ini --proc-type=primary --proc-id=0
```

With custom payload size:
```bash
sudo ./client --conf config_client.ini --proc-type=primary --proc-id=0 -p 1024
```

## Performance Tuning

The `config.ini` includes FreeBSD TCP sysctl tuning for maximum PPS:

| Setting | Value | Purpose |
|---|---|---|
| `delayed_ack` | 0 | Minimum latency (no 40ms delay) |
| `sendbuf_max` | 2 MB | Large send buffer for bursts |
| `recvbuf_max` | 2 MB | Large receive buffer |
| `fastopen.enabled` | 1 | Faster TCP reconnections |
| `somaxconn` | 32768 | Large listen backlog |
| `nmbclusters` | 262144 | More mbuf clusters |

Application-level tuning in `config.hpp`:
- `TCP_NODELAY_ENABLED` — always on
- `SNDBUF_SIZE` / `RCVBUF_SIZE` — 1 MB per socket
- Length-prefixed framing — 4 bytes overhead vs 7+ bytes for UDP fragments

## File Structure

```
fstack-dpdk/
├── config.hpp              # Compile-time configuration
├── config.ini              # F-Stack runtime configuration (DPDK + FreeBSD)
├── crypto.hpp              # PQC crypto wrappers (Kyber768, Dilithium3, AES-GCM)
├── protocol.hpp            # TCP message framing (length-prefixed)
├── fstack_transport.hpp    # F-Stack transport layer (socket helpers, stats)
├── server.cpp              # PQC server (TCP accept + handshake + data)
├── client.cpp              # PQC client (TCP connect + handshake + data)
├── Makefile                # Build system
└── README.md               # This file
```

## Packet Flow

### PQC Handshake (4-message exchange over TCP)
```
Client                          Server
   │                               │
   │── TCP SYN ──────────────────→ │  (F-Stack handles TCP 3-way handshake)
   │←─ TCP SYN-ACK ──────────────│
   │── TCP ACK ──────────────────→ │
   │                               │
   │── [len][CLIENT_HELLO] ──────→ │  Kyber768 PK + Dilithium3 sig (~6 KB)
   │←─ [len][SERVER_HELLO] ──────│  Server KEM PK + sig (~6 KB)
   │── [len][CLIENT_KEM] ────────→ │  Ciphertext + sig (~4 KB)
   │←─ [len][SERVER_KEM] ────────│  Ciphertext + sig (~4 KB)
   │                               │
   │  Session keys derived ✓       │
   │                               │
```

### Data Phase (encrypted request-response)
```
Client                          Server
   │── [len]{"ct":"...","seq":0}→ │  AES-256-GCM encrypted
   │←─ [len]{"ct":"...","seq":0} │  AES-256-GCM encrypted
   │── [len]{"ct":"...","seq":1}→ │  (pipelined — no stop-and-wait)
   │←─ [len]{"ct":"...","seq":1} │
   │── ...                         │
```

## Comparison with Other Experiments

| Experiment | Bypass Level | Transport | Reliability |
|---|---|---|---|
| `default_sockets/` | None (kernel) | Kernel TCP | Kernel TCP |
| `udp_linux/` | None (kernel) | Kernel UDP | Manual |
| `ebpf_xdp/` | Full (AF_XDP) | Raw frames | Manual |
| `dpdk/` | Full (DPDK PMD) | Custom UDP | Manual frag+retry |
| `gazelle/` | Full (DPDK PMD) | lwIP TCP | TCP built-in |
| `seastar-dpdk/` | Full (DPDK PMD) | Seastar native TCP | TCP built-in |
| `tldk-dpdk/` | Full (DPDK PMD) | TLDK TCP / UDP | TCP built-in |
| **`fstack-dpdk/`** | **Full (DPDK PMD)** | **Real TCP** | **TCP built-in** |

F-Stack gives us the **best of both worlds**: full kernel bypass performance
with production-grade TCP reliability.

## Throughput measurement

`pps_log.csv` is written automatically by the server (and client) while running;
no separate monitor process is needed. Copy it into `results/` under the name
for that run.

Two experiments, per the top-level [README](../../README.md):

- **Single connection** — this stack's own `client` against its own `server`,
  sweeping `--payload-size` over 64, 512, 1024, 4096, 8192, 16384.
- **Multi-client** — the same server, driven by `scripts/async_multi_client`
  at 25, 100, 500 and 1500 concurrent clients.