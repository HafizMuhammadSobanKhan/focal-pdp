// SPDX-License-Identifier: BSD-3-Clause
// Configuration for F-Stack + DPDK PQC server/client.
//
// F-Stack provides a full FreeBSD TCP/IP stack running in userspace
// on top of DPDK.  This gives us real TCP (with congestion control,
// retransmission, segmentation) at DPDK speeds — no kernel overhead.
//
// Architecture:
//   NIC ←→ DPDK PMD ←→ F-Stack (FreeBSD TCP) ←→ Application (ff_socket)
//
// Benefits over raw DPDK UDP:
//   - No manual fragmentation for large PQC keys (TCP handles segmentation)
//   - No manual retransmission / stop-and-wait for reliability
//   - Stream-oriented API for handshake messages
//   - Full congestion control and flow control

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

// ── F-Stack configuration path ─────────────────────────────────────────
inline constexpr const char* FSTACK_CONFIG = "config.ini";

// ── TCP tuning ─────────────────────────────────────────────────────────
// TCP_NODELAY is set to minimize latency (Nagle disabled).
// We use a 4-byte length prefix framing over TCP.
inline constexpr bool        TCP_NODELAY_ENABLED  = true;
inline constexpr int         TCP_BACKLOG          = 128;

// ── Message framing ────────────────────────────────────────────────────
// All messages on the TCP stream are framed as:
//   [4 bytes: big-endian uint32 length] [N bytes: JSON payload]
// This eliminates any ambiguity in message boundaries.
inline constexpr uint32_t    MAX_MSG_SIZE = 1 << 22;  // 4 MB max single message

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

}  // namespace cfg
