// SPDX-License-Identifier: BSD-3-Clause
// Configuration for TLDK + DPDK PQC server/client.
//
// TLDK (Transport Layer Development Kit) is an Intel userspace TCP/UDP
// library built directly on top of DPDK.  Unlike F-Stack (FreeBSD TCP)
// or Seastar (its own TCP/IP), TLDK provides lightweight TCP contexts
// backed by DPDK rte_mbuf pools and poll-mode drivers.
//
// Architecture:
//   NIC ←→ DPDK PMD ←→ TLDK (TCP/UDP contexts) ←→ Application
//
// Benefits:
//   - Full kernel bypass via DPDK PMD (zero syscalls on data path)
//   - Real TCP semantics (segmentation, retransmission, congestion)
//   - Lightweight: no full OS TCP/IP stack (smaller than F-Stack)
//   - Native DPDK mbuf integration (zero-copy friendly)
//   - Deterministic: no background threads from the stack itself

#pragma once

#include <cstdint>
#include <string>

// ── Testbed overrides ──────────────────────────────────────────────────
// Every value below is a compile-time default that can be replaced without
// editing this file, e.g.
//   make CXXFLAGS_EXTRA='-DPQC_SERVER_IP=\"192.168.1.5\" -DPQC_IFACE=\"ens1f0\"'
// The defaults match the values in testbed.env.example.

#ifndef PQC_SERVER_IP
#  define PQC_SERVER_IP "10.10.0.2"
#endif
#ifndef PQC_CLIENT_IP
#  define PQC_CLIENT_IP "10.10.0.1"
#endif
#ifndef PQC_SERVER_PORT
#  define PQC_SERVER_PORT 5020
#endif
#ifndef PQC_IFACE
#  define PQC_IFACE "enp2s0f1np1"
#endif
// MAC of each machine's data NIC. Read with: ip link show <iface>
#ifndef PQC_SERVER_MAC
#  define PQC_SERVER_MAC {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x02}
#endif
#ifndef PQC_CLIENT_MAC
#  define PQC_CLIENT_MAC {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01}
#endif

namespace cfg {

// ── Network ────────────────────────────────────────────────────────────
inline constexpr const char* SERVER_IP   = PQC_SERVER_IP;
inline constexpr const char* CLIENT_IP   = PQC_CLIENT_IP;
inline constexpr uint16_t    SERVER_PORT = PQC_SERVER_PORT;

// ── NIC MAC addresses (for static ARP — avoids ARP resolution over DPDK) ──
// Server: Intel E810-XXV (ice driver)
inline constexpr uint8_t SERVER_MAC[6] = PQC_SERVER_MAC;
// Client: Intel XL710 (i40e driver)
inline constexpr uint8_t CLIENT_MAC[6] = PQC_CLIENT_MAC;

// ── PQC ────────────────────────────────────────────────────────────────
inline constexpr const char* ALGORITHM_SUITE_ID =
    "KYBER768+DILITHIUM3+SHAKE256+AESGCM";

// ── Payload ────────────────────────────────────────────────────────────
inline constexpr uint16_t    PAYLOAD_SIZE = 12;   // echo payload bytes

// ── TCP tuning ─────────────────────────────────────────────────────────
// TLDK TCP_NODELAY equivalent: TLE_TCP_OPT_NODELAY
inline constexpr bool        TCP_NODELAY_ENABLED  = true;
inline constexpr int         TCP_BACKLOG          = 128;

// ── Message framing ────────────────────────────────────────────────────
// All messages on the TCP stream are framed as:
//   [4 bytes: big-endian uint32 length] [N bytes: JSON payload]
inline constexpr uint32_t    MAX_MSG_SIZE = 1 << 22;  // 4 MB max single message
// ── UDP fragmentation (for --udp mode) ─────────────────────────────
// Wire-compatible with udp_linux experiment (same header format).
inline constexpr uint8_t     FRAG_MARKER          = 0x01;
inline constexpr size_t      FRAG_HEADER_SIZE     = 9;     // 1+4+2+2
inline constexpr size_t      MAX_FRAG_PAYLOAD     = 1400;  // safe for MTU 1500
inline constexpr double      FRAG_TIMEOUT_SEC     = 5.0;
inline constexpr double      HANDSHAKE_TIMEOUT_SEC = 5.0;
inline constexpr int         HANDSHAKE_RETRIES    = 5;
inline constexpr double      UDP_DATA_RECV_TIMEOUT = 0.5;  // sec
inline constexpr size_t      CRYPTO_BUF_CAP       = 17000;
inline constexpr size_t      MAX_CRYPTO_PLAINTEXT = CRYPTO_BUF_CAP - 16;
// ── Retry / timeout ───────────────────────────────────────────────────
inline constexpr double      CONNECT_TIMEOUT_SEC  = 10.0;
inline constexpr int         CONNECT_MAX_RETRIES  = 10;
inline constexpr double      DATA_RECV_TIMEOUT    = 2.0;   // sec

// ── Logging ───────────────────────────────────────────────────────────
inline constexpr const char* LOG_FILE  = "pps_log.csv";
inline constexpr const char* INTERFACE = PQC_IFACE;

// ── Stats interval ────────────────────────────────────────────────────
inline constexpr uint64_t    STATS_INTERVAL_MS = 5000;

// ── Performance tuning ────────────────────────────────────────────────
// Socket buffer sizes for high throughput
inline constexpr int         SNDBUF_SIZE = 1 << 20;  // 1 MB send buffer
inline constexpr int         RCVBUF_SIZE = 1 << 20;  // 1 MB recv buffer

// ── DPDK EAL ──────────────────────────────────────────────────────────
// Default EAL coremask (hex): core 0 for DPDK, core 1 for TLDK TCP
inline constexpr const char* DEFAULT_CORE_MASK = "0x3";

// ── TLDK contexts ─────────────────────────────────────────────────────
// TLDK pre-allocates TCP context pools.  These govern max simultaneous
// connections and streams.
inline constexpr uint32_t    TLDK_MAX_STREAMS  = 1024;
inline constexpr uint32_t    TLDK_MBUF_POOL    = 32768;
inline constexpr uint16_t    TLDK_RX_DESC      = 4096;
inline constexpr uint16_t    TLDK_TX_DESC      = 4096;
inline constexpr uint32_t    TLDK_FRAG_TTL     = 64;     // IP fragment TTL (cycles)

}  // namespace cfg
