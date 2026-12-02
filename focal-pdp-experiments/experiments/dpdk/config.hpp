// SPDX-License-Identifier: BSD-3-Clause
// Configuration for DPDK C++ server/client (Plain Request-Response).
//
// All-in-one C++ implementation: DPDK PMD + PQC handshake + AES-GCM data
// plane.  No separate forwarder process, no shared memory, no Python.
// Packets flow: NIC ←→ DPDK PMD ←→ C++ application directly.

#pragma once

#include <cstdint>
#include <string>

// ── Testbed overrides ──────────────────────────────────────────────────
// Compile-time defaults, replaceable without editing this file, e.g.
//   make CXXFLAGS_EXTRA='-DPQC_SERVER_IP=\"192.168.1.5\" -DPQC_IFACE=\"ens1f0\"'
// The defaults match the values in testbed.env.example.

#ifndef PQC_SERVER_IP
#  define PQC_SERVER_IP "10.10.0.2"
#endif
#ifndef PQC_SERVER_PORT
#  define PQC_SERVER_PORT 5020
#endif

namespace cfg {

// ── Network ────────────────────────────────────────────────────────────
inline constexpr const char* SERVER_IP   = PQC_SERVER_IP;
inline constexpr const char* DATA_IP     = PQC_SERVER_IP;   // server data-plane IP
inline constexpr uint16_t    SERVER_PORT = PQC_SERVER_PORT;

// ── PQC ────────────────────────────────────────────────────────────────
inline constexpr const char* ALGORITHM_SUITE_ID =
    "KYBER768+DILITHIUM3+SHAKE256+AESGCM";

// ── Payload ────────────────────────────────────────────────────────────
inline constexpr uint16_t    PAYLOAD_SIZE = 12;   // echo payload bytes

// ── DPDK tuning ────────────────────────────────────────────────────────
inline constexpr uint16_t    NB_RXD            = 4096;
inline constexpr uint16_t    NB_TXD            = 4096;
inline constexpr uint32_t    MBUF_POOL_SIZE    = 32767;
inline constexpr uint32_t    MBUF_CACHE_SIZE   = 512;
inline constexpr uint16_t    RX_BURST_SIZE     = 64;
inline constexpr uint16_t    TX_BURST_SIZE     = 64;

// ── Fragmentation (identical across all UDP stacks) ────────────────────────
inline constexpr uint8_t     FRAG_MARKER          = 0x01;
inline constexpr uint16_t    FRAG_HEADER_SIZE     = 9;    // 1+4+2+2
inline constexpr uint16_t    MAX_UDP_PAYLOAD      = 1400;
inline constexpr uint16_t    MAX_FRAG_DATA        = 1400;
inline constexpr uint16_t    MAX_FRAG_PACKET_SIZE = FRAG_HEADER_SIZE + MAX_FRAG_DATA;

// ── Retry / timeout ───────────────────────────────────────────────────
inline constexpr double      HANDSHAKE_TIMEOUT = 3.0;   // sec per attempt
inline constexpr int         HANDSHAKE_RETRIES = 5;
inline constexpr double      DATA_RECV_TIMEOUT = 0.5;   // sec
inline constexpr int         DATA_MAX_RETRIES  = 5;

// ── Logging ───────────────────────────────────────────────────────────
inline constexpr const char* LOG_FILE  = "pps_log.csv";
// Kernel name of the data NIC, used only for throughput monitoring
// (/sys/class/net/<iface>/statistics). Override at build time with
//   make CXXFLAGS_EXTRA='-DPQC_IFACE=\"ens1f0\"'
// Default matches DATA_IFACE in testbed.env.example.
#ifndef PQC_IFACE
#  define PQC_IFACE "enp2s0f1np1"
#endif
inline constexpr const char* INTERFACE = PQC_IFACE;

// ── Stats interval ────────────────────────────────────────────────────
inline constexpr uint64_t    STATS_INTERVAL_MS = 5000;

}  // namespace cfg
