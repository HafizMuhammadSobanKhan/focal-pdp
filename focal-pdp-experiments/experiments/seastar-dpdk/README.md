# Seastar + DPDK — Post-Quantum Cryptography Plain Request-Response

## Architecture

```
NIC ←→ DPDK PMD ←→ Seastar Native TCP/IP Stack ←→ PQC Application
```

Seastar provides a **high-performance reactive framework** with its own native
TCP/IP stack running on top of DPDK, giving us:

- **Full kernel bypass**: NIC → DPDK PMD → Seastar TCP → Application (all userspace)
- **Share-nothing per-core reactor**: zero contention between CPU cores
- **Shard-local listeners**: each Seastar shard now accepts and handles connections locally
- **Zero-copy I/O**: Seastar's `temporary_buffer` avoids unnecessary copies
- **Future/coroutine-based async**: maximum concurrency without threads
- **Native TCP**: full congestion control, retransmission, segmentation for PQC keys

## Protocol

4-message PQC handshake:
1. `CLIENT_HELLO` → (Kyber768 KEM pk, Dilithium3 cert, nonce, signature)
2. `SERVER_HELLO` ← (Kyber768 KEM pk, Dilithium3 cert, nonce, signature)
3. `CLIENT_KEM`   → (KEM ciphertext, signature)
4. `SERVER_KEM`   ← (KEM ciphertext, signature)

Then AES-256-GCM encrypted JSON request-response over TCP with 4-byte
length-prefix framing.

## Build

```bash
# Prerequisites: Seastar built with DPDK, liboqs, nlohmann-json
make
```

## Run

### Server (machine with 10.10.0.2)
```bash
sudo ./run_server.sh --threads 1
```

### Multi-core server
```bash
sudo ./run_server.sh --multi-core
sudo ./run_server.sh --multi-core 12 --pin-cores 0-11
```

If you prefer invoking the binary directly, Seastar's `-c N` still controls how
many shards/reactors are created:

```bash
sudo ./server \
    --network-stack native \
    --dpdk-pmd \
    --host-ipv4-addr=10.10.0.2 \
    --netmask-ipv4-addr=255.255.255.0 \
    --gw-ipv4-addr=10.10.0.1 \
    --dhcp 0 \
    -c 12
```

### Client (machine with 10.10.0.1)
```bash
sudo ./client \
    --network-stack native \
    --dpdk-pmd \
    --host-ipv4-addr=10.10.0.1 \
    --netmask-ipv4-addr=255.255.255.0 \
    --gw-ipv4-addr=10.10.0.2 \
    --dhcp 0 \
    -c 1
```

### Custom payload size
```bash
sudo ./client --payload 1024 \
    --network-stack native --dpdk-pmd \
    --host-ipv4-addr=10.10.0.1 --netmask-ipv4-addr=255.255.255.0 \
    --gw-ipv4-addr=10.10.0.2 --dhcp 0 -c 1
```

### Shortcut
```bash
make run-server   # on server machine
make run-client   # on client machine
make run-client PAYLOAD=1024  # override payload size (bytes)
```

## Setup

### Hugepages
```bash
make setup-hugepages
```

### Bind NIC to DPDK
```bash
# Check NIC PCI address
dpdk-devbind.py --status

# Bind to DPDK driver
make bind-nic PCI=0000:02:00.1

# Unbind (restore kernel driver)
make unbind-nic PCI=0000:02:00.1 DRV=ice
```

## Performance Notes

- Seastar uses **one thread per core** with no locks or context switches
- The native TCP stack runs entirely in userspace on DPDK
- `--dpdk-pmd` enables DPDK poll-mode driver for zero-overhead packet I/O
- The server now opens one listener per shard, so `-c N` or `./run_server.sh --multi-core` scales the network accept path too
- Stats are logged to `pps_log.csv` at 1 Hz

## Throughput measurement

`pps_log.csv` is written automatically by the server (and client) while running;
no separate monitor process is needed. Copy it into `results/` under the name
for that run.

Two experiments, per the top-level [README](../../README.md):

- **Single connection** — this stack's own `client` against its own `server`,
  sweeping `--payload-size` over 64, 512, 1024, 4096, 8192, 16384.
- **Multi-client** — the same server, driven by `scripts/async_multi_client`
  at 25, 100, 500 and 1500 concurrent clients.