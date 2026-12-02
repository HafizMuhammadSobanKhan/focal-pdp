# Linux UDP Baseline (C++)

This experiment provides a pure Linux UDP socket baseline for fair comparison with:
- raw DPDK UDP implementation
- eBPF/XDP UDP implementation

It mirrors the C++ handshake and cryptographic behavior used in the other UDP experiments while avoiding kernel-bypass APIs.

## Design Goals

- Same PQC handshake flow and transcript hashing semantics
- Same key derivation and AES-GCM nonce/AAD conventions
- UDP for both handshake and data plane
- Application-layer fragmentation/reassembly for large handshake/data messages
- High-throughput client pattern: 32-packet pipeline (seed 32, then 1-out per 1-in)
- In-place crypto hot-path calls with stack buffers
- CSV logging with `timestamp,iface,rx_pps,tx_pps,rx_mbps,tx_mbps`

## Wire/Protocol Notes

- Handshake and data messages are canonical JSON (sorted keys, compact serialization)
- Fragmentation format, identical across all UDP stacks:
  - byte 0: marker `0x01`
  - bytes 1..4: `msg_id` (big-endian `uint32`)
  - bytes 5..6: `frag_idx` (big-endian `uint16`)
  - bytes 7..8: `total_frags` (big-endian `uint16`)
  - bytes 9.. : fragment payload

## Files

- `config.hpp` - defaults and tuning constants
- `protocol.hpp` - canonical serialization, UDP frag send/reassembly helpers
- `server.cpp` - UDP server with fragmented handshake + encrypted UDP data handling
- `client.cpp` - UDP client with fragmented handshake + 32-depth pipelined data loop
- `Makefile` - build rules

## Build

```bash
cd experiments/udp_linux
make
```

Expected artifacts:
- `server`
- `client`

## Run

Server:

```bash
cd experiments/udp_linux
./server 2 --output pps_log.csv --crypto yes
```

Client:

```bash
cd experiments/udp_linux
./client 2 --payload 1024 --pipeline 32 --crypto yes
```

IP token mapping (same convention as other C++ experiments):
- `0` -> `192.168.3.1`
- `1` -> `10.10.0.1`
- `2` -> `10.10.0.2`
- `3` -> `10.219.10.242`

## CLI Options

Server:

```text
./server [ip|ip-token] [port] [--output FILE] [--crypto yes|no]
```

Client:

```text
./client [ip|ip-token] [port] [--payload N|-p N] [--pipeline N] [--crypto yes|no] [--client-id ID]
```

## Config Options

Edit `config.hpp` to change defaults:
- `DEFAULT_IP`, `DEFAULT_PORT`
- `PAYLOAD_SIZE`
- `PIPELINE_DEPTH`
- `HANDSHAKE_TIMEOUT_SEC`, `HANDSHAKE_RETRIES`
- `DATA_RECV_TIMEOUT_SEC`
- `MAX_FRAG_PAYLOAD`, `FRAG_TIMEOUT_SEC`
- `LOG_FILE`, `MONITOR_INTERFACE` (the latter is only the label written into
  `pps_log.csv`; this stack counts application messages, not NIC counters)
- `CRYPTO_BUF_CAP` (stack hot-path buffer capacity)

## Performance Logging

The server writes CSV rows once per second to the configured output file:

```text
timestamp,iface,rx_pps,tx_pps,rx_mbps,tx_mbps
```

`iface` is a label from config (`MONITOR_INTERFACE`) so downstream plotting scripts can keep a consistent schema.

## Validation Checklist

1. Handshake success
- Start server and client with `--crypto yes`
- Verify client logs `Handshake COMPLETE`
- Verify server logs `Handshake COMPLETE`

2. Encrypted data exchange success
- Verify no recurring AES-GCM decrypt/auth failures in logs
- Verify client sent/received counters increase

3. 32-depth pipeline active
- Start client with `--pipeline 32`
- Verify startup log shows `pipeline=32`
- Observe sustained send/recv counters in steady state

4. PPS/Mbps log generation
- Verify `pps_log.csv` is created by server
- Verify header and per-second rows are present

## Comparison Notes

How this aligns with raw DPDK and eBPF UDP implementations:
- Same handshake message structure and transcript hashing model
- Same key derivation and AES-GCM nonce/AAD construction
- Same in-place crypto primitives in hot loops (`make_nonce_inplace`, `build_aad_inplace`, `aes_gcm_encrypt_inplace`, `aes_gcm_decrypt_inplace`)
- Same client communication pattern (32-packet pipeline with 1-for-1 refill)
- Same CSV schema for rate/throughput tracking

Main difference:
- Transport path is standard Linux UDP sockets (kernel networking path), not kernel-bypass.

## Throughput measurement

`pps_log.csv` is written automatically by the server while it runs; no separate
monitor process is needed. Copy it into `results/UDP_Linux/` (single connection)
or `results/UDP_Multi_Client/UDP_Kernel/` (multi-client) under the name for the
run.

- **Single connection** — this stack's own `client` against its own `server`,
  sweeping `--payload-size` over 64, 512, 1024, 4096, 8192, 16384.
- **Multi-client** — the same server, driven by
  `scripts/udp_async_multi_client` at 25, 100, 500 and 1500 concurrent clients.