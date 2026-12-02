// SPDX-License-Identifier: BSD-3-Clause
// Configuration for Gazelle (lwIP + DPDK) PQC server/client.
//
// Gazelle is openEuler/Huawei's userspace protocol stack that provides
// a POSIX-compatible socket API running over DPDK.  Applications use
// standard socket(), connect(), send(), recv(), epoll_wait() calls —
// Gazelle intercepts them via LD_PRELOAD of libos_api.so.
//
// Architecture:
//   NIC ←→ DPDK PMD ←→ Gazelle lstack (lwIP TCP/IP) ←→ Application (POSIX API)
//
// Benefits:
//   - Zero code changes vs standard Linux sockets (LD_PRELOAD based)
//   - Full TCP semantics (congestion control, retransmission, segmentation)
//   - Kernel bypass via DPDK for high throughput / low latency
//   - Shared memory between lstack daemon and application for zero-copy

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
// Must also be set as "devices" in lstack.conf / lstack_client.conf.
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

// ── NIC MAC addresses (for Gazelle lstack.conf and static ARP) ────────
inline constexpr uint8_t SERVER_MAC[6] = PQC_SERVER_MAC;
inline constexpr uint8_t CLIENT_MAC[6] = PQC_CLIENT_MAC;

// ── PQC ────────────────────────────────────────────────────────────────
inline constexpr const char* ALGORITHM_SUITE_ID =
    "KYBER768+DILITHIUM3+SHAKE256+AESGCM";

// ── Payload ────────────────────────────────────────────────────────────
inline constexpr uint16_t    PAYLOAD_SIZE = 12;   // echo payload bytes

// ── Gazelle configuration path ─────────────────────────────────────────
inline constexpr const char* LSTACK_CONFIG = "lstack.conf";

// ── TCP tuning ─────────────────────────────────────────────────────────
inline constexpr bool        TCP_NODELAY_ENABLED  = true;
inline constexpr int         TCP_BACKLOG          = 128;

// ── Message framing ────────────────────────────────────────────────────
// All messages on the TCP stream are framed as:
//   [4 bytes: big-endian uint32 length] [N bytes: JSON payload]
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
inline constexpr int         SNDBUF_SIZE = 1 << 20;  // 1 MB send buffer
inline constexpr int         RCVBUF_SIZE = 1 << 20;  // 1 MB recv buffer

}  // namespace cfg
