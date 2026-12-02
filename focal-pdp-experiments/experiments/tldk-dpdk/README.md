# TLDK + DPDK Kernel-Bypass — Plain Request-Response with PQC

Full kernel bypass using **TLDK** (Transport Layer Development Kit)
running on **DPDK's Poll-Mode Driver**.  TLDK provides a lightweight
userspace TCP/UDP stack — smaller and more minimal than F-Stack's
FreeBSD TCP port or Seastar's integrated reactor.

## Architecture

```
       ┌─────────────────────────────────────────────────────┐
       │                  Application (C++)                  │
       │     PQC Handshake (Kyber768 + Dilithium3)           │
       │     AES-256-GCM encrypted data plane                │
       ├─────────────────────────────────────────────────────┤
       │          TLDK (tle_tcp / tle_udp streams)            │
       │          Lightweight Userspace TCP & UDP              │
       │          • TCP: segmentation, retransmission         │
       │          • UDP: app-level frag for PQC handshake     │
       │          • Native rte_mbuf integration               │
       ├─────────────────────────────────────────────────────┤
       │          DPDK Poll-Mode Driver (PMD)                 │
       │          • Zero-copy NIC access                      │
       │          • Hugepage memory pools                     │
       │          • Dedicated CPU core polling                │
       ├─────────────────────────────────────────────────────┤
       │          NIC Hardware (vfio-pci)                      │
       └─────────────────────────────────────────────────────┘
```

### vs. Other Kernel-Bypass Stacks

| Feature | Raw DPDK | F-Stack + DPDK | Seastar + DPDK | **TLDK + DPDK** |
|---|---|---|---|---|
| Transport | Custom UDP | FreeBSD TCP | Seastar TCP | TLDK TCP |
| TCP stack | None (manual) | FreeBSD (full) | Seastar (custom) | TLDK (minimal) |
| Stack size | N/A | ~100K LOC | ~50K LOC | ~10K LOC |
| Event model | Spin-poll | ff_run + epoll | Futures/reactor | Explicit poll |
| Fragmentation | Manual | TCP built-in | TCP built-in | TCP built-in |
| Reliability | App-level retry | TCP retransmit | TCP retransmit | TCP retransmit |
| mbuf integration | Native | Via FreeBSD | Via Seastar | **Native** |
| Dependencies | DPDK only | DPDK + FreeBSD libs | DPDK + Seastar | DPDK only |
| API style | Raw PMD | POSIX-like (ff_*) | Async (co_await) | Stream-based (tle_*) |

### Key Advantages of TLDK

1. **Lightweight**: ~10K LOC vs FreeBSD's ~100K+ TCP stack.  Minimal
   overhead, minimal code to audit.

2. **Native DPDK integration**: Uses `rte_mbuf` natively throughout the
   stack — no adapter layer or buffer copies between stack and DPDK.

3. **Minimal dependencies**: Only requires DPDK.  No FreeBSD compat
   libraries (F-Stack) or Seastar reactor framework.

4. **Deterministic**: No background threads from the stack itself.
   The application explicitly calls `tle_tcp_rx_bulk()` / `tle_tcp_tx_bulk()`
   to pump packets — no surprise CPU usage.

5. **Flexible**: Can mix TCP and UDP streams in the same context.

## PQC Protocol

The handshake protocol is **identical** to all other experiments:

```
Client                           Server
  │                                │
  │─── ClientHello ───────────────>│   (Kyber768 KEM pk + Dilithium3 sig)
  │                                │
  │<── ServerHello ────────────────│   (Kyber768 KEM pk + Dilithium3 sig)
  │                                │
  │─── ClientKEM ─────────────────>│   (KEM ciphertext + Dilithium3 sig)
  │                                │
  │<── ServerKEM ──────────────────│   (KEM ciphertext + Dilithium3 sig)
  │                                │
  │  (Session keys derived via SHAKE256 HKDF)
  │                                │
  │<═══ AES-256-GCM encrypted data plane ═══>│
```

- **4-message PQC handshake** (wire-compatible with all experiments)
- **Dual Kyber768 encapsulation** (both sides contribute shared secret)
- **4 Dilithium3 signatures** (mutual authentication)
- **SHAKE256-based HKDF** key derivation
- **AES-256-GCM** data plane encryption with TLS 1.3-style nonces

## Prerequisites

### 1. Install DPDK

```bash
sudo apt update
sudo apt install dpdk dpdk-dev libdpdk-dev pkg-config libnuma-dev
```

Or build from source:
```bash
git clone https://github.com/DPDK/dpdk.git
cd dpdk && meson build && cd build && ninja && sudo ninja install
sudo ldconfig
pkg-config --modversion libdpdk   # verify
```

### 2. Install TLDK

```bash
# Clone TLDK from FD.io
git clone https://github.com/FDio/tldk.git
cd tldk

# TLDK uses DPDK as a submodule or links against system DPDK
export RTE_SDK=/usr/share/dpdk
export RTE_TARGET=build

# Build TLDK
make all

# Install headers and libraries
sudo cp -r lib/libtle_l4p/tle_*.h /usr/local/include/
sudo cp -r lib/libtle_timer/tle_*.h /usr/local/include/
sudo cp -r lib/libtle_memtank/tle_*.h /usr/local/include/
sudo cp -r lib/libtle_dring/tle_*.h /usr/local/include/
sudo cp build/lib/*.a /usr/local/lib/
sudo cp build/lib/*.so /usr/local/lib/ 2>/dev/null || true
sudo ldconfig
```

Alternatively, build with meson:
```bash
cd tldk
meson build
cd build && ninja && sudo ninja install
```

### 3. Build liboqs (if not already done)

```bash
git clone https://github.com/open-quantum-safe/liboqs.git
cd liboqs && mkdir build && cd build
cmake -DCMAKE_INSTALL_PREFIX=$(pwd) -DBUILD_SHARED_LIBS=ON ..
make -j$(nproc) && make install
```

### 4. Install other dependencies

```bash
sudo apt install nlohmann-json3-dev libssl-dev
```

## Build

```bash
cd experiments/tldk-dpdk

# Default build (TLDK in /usr/local)
make

# Custom TLDK location
make TLDK_ROOT=/opt/tldk

# Show compiler flags
make show-flags
```

## NIC Setup

Same as other DPDK experiments:

```bash
# Load vfio-pci driver
sudo modprobe vfio-pci

# Bind NIC to DPDK
sudo dpdk-devbind.py -b vfio-pci 0000:02:00.1

# Allocate hugepages
echo 1024 | sudo tee /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages
```

## Run

### Server
```bash
# Using launcher script (handles hugepages + NIC setup):
sudo ./run_server.sh
sudo ./run_server.sh --workers 4

# Or directly:
sudo ./server -l 0-1 -n 4 --allow=0000:02:00.1

# With options:
sudo ./server -l 0-1 -n 4 --allow=0000:02:00.1 -- --crypto on
sudo ./server -l 0-1 -n 4 --allow=0000:02:00.1 -- --crypto off --small-response
```

### UDP Mode

Pass `--udp` to both server and client to use TLDK's UDP transport
instead of TCP.  UDP mode uses application-level fragmentation for
large PQC handshake messages and a single UDP stream with per-client
dispatch by source address:

Note: the new multi-core worker fanout is implemented for the TCP path.
UDP mode remains on the existing single-queue TLDK path for now.

```bash
# Server (UDP):
sudo ./run_server.sh --udp
sudo ./server -l 0-1 -n 4 --allow=0000:02:00.1 -- --udp --crypto on

# Client (UDP):
sudo ./run_client.sh --udp --payload 1024
sudo ./client -l 0-1 -n 4 --allow=0000:02:00.1 -- --udp --payload 1024
```

### Client
```bash
# Using launcher script:
sudo ./run_client.sh --payload 1024 --crypto on

# Or directly:
sudo ./client -l 0-1 -n 4 --allow=0000:02:00.1 -- --payload 1024 --crypto on
```

### Command-line options

| Flag | Description | Default |
|---|---|---|
| `--payload <N>` | Payload size in bytes | 12 |
| `--crypto on\|off` | Enable/disable PQC + AES-GCM | on |
| `--small-response` | Server replies with 16B instead of echo | off |
| `--crypto-core <N>` | Pin crypto ops to CPU core N | inline |
| `--udp` | Use TLDK UDP instead of TCP | off (TCP) |

Launcher-only option:

| Flag | Description | Default |
|---|---|---|
| `--workers <N>` | Enable `N` TLDK TCP worker lcores/queues via DPDK EAL fanout | 1 |

DPDK EAL arguments (`-l`, `-n`, `--allow`) are passed before `--`.
Application arguments come after `--`.

## Network Configuration

Addresses come from `../../testbed.env` via compile-time defaults in
`config.hpp`; TLDK also needs both NIC MACs, because it installs static ARP
entries rather than doing ARP resolution.

Set them without editing `config.hpp`:

```bash
make CXXFLAGS_EXTRA='-DPQC_SERVER_IP=\"10.10.0.2\" -DPQC_CLIENT_IP=\"10.10.0.1\" \
  -DPQC_SERVER_MAC="{0xAA,0xBB,0xCC,0xDD,0xEE,0x02}" \
  -DPQC_CLIENT_MAC="{0xAA,0xBB,0xCC,0xDD,0xEE,0x01}"'
```

Read each machine's MAC with `ip link show "$DATA_IFACE"`. The defaults baked
into `config.hpp` are placeholders and **will not work** until replaced with
your own.

## Files

| File | Description |
|---|---|
| `config.hpp` | Network, protocol, and TLDK configuration |
| `crypto.hpp` | PQC (Kyber768, Dilithium3) + AES-256-GCM wrappers |
| `protocol.hpp` | TCP length-prefixed framing + UDP fragmentation + data messages |
| `tldk_transport.hpp` | TLDK + DPDK transport layer (TCP & UDP init, poll, send/recv) |
| `server.cpp` | PQC server (TCP listen or UDP datagram, handshake, encrypted echo) |
| `client.cpp` | PQC client (TCP connect or UDP stream, handshake, data loop) |
| `Makefile` | Build system |
| `run_server.sh` | Server launcher (hugepages + NIC prep) |
| `run_client.sh` | Client launcher |

## Stats Output

Both server and client log throughput to `pps_log.csv`:
```
timestamp,iface,rx_pps,tx_pps,rx_mbps,tx_mbps
```

The client prints a summary on exit (Ctrl+C):
```
╔══════════════════════════════════════════════════════╗
║  Session Summary (TLDK TCP)                         ║
╠══════════════════════════════════════════════════════╣
║  Payload size      : 1024                           ║
║  Messages sent     : 1234567                        ║
║  Responses received: 1234560                        ║
║  Loss              : 7    (0.00%)                   ║
║  Duration          : 60.00s                         ║
║  Send rate         : 20576.1            msg/s       ║
║  Approx throughput : 341.2              Mbps        ║
║  Transport         : TLDK TCP (DPDK bypass)         ║
╚══════════════════════════════════════════════════════╝
```

## Troubleshooting

### TLDK headers not found
```
ERROR: TLDK headers not found at /usr/local/include.
```
Set `TLDK_ROOT` to your TLDK install prefix:
```bash
make TLDK_ROOT=/path/to/tldk/install
```

### No DPDK ports available
Ensure your NIC is bound to `vfio-pci`:
```bash
dpdk-devbind.py --status
```

### Connection fails
- Verify both machines are on the same L2 network
- Check that `SERVER_IP` / `CLIENT_IP` / MACs in `config.hpp` are correct
- Ensure hugepages are allocated: `grep HugePages /proc/meminfo`

## Throughput measurement

`pps_log.csv` is written automatically by the server (and client) while running;
no separate monitor process is needed. Copy it into `results/` under the name
for that run.

Two experiments, per the top-level [README](../../README.md):

- **Single connection** — this stack's own `client` against its own `server`,
  sweeping `--payload-size` over 64, 512, 1024, 4096, 8192, 16384.
- **Multi-client** — the same server, driven by `scripts/async_multi_client`
  at 25, 100, 500 and 1500 concurrent clients.