// Configuration for the default-sockets (POSIX TCP) experiment.
//
// This experiment uses the standard kernel TCP stack and is the baseline
// against which every kernel-bypass stack in this artifact is compared.

#pragma once

#include <cstdint>

namespace cfg {

// ── Network ────────────────────────────────────────────────────────────
inline constexpr const char* DEFAULT_IP   = "10.10.0.2";
inline constexpr uint16_t    DEFAULT_PORT = 5020;

// ── PQC ────────────────────────────────────────────────────────────────
inline constexpr const char* ALGORITHM_SUITE_ID =
    "KYBER768+DILITHIUM3+SHAKE256+AESGCM";

// ── Payload ────────────────────────────────────────────────────────────
inline constexpr uint16_t    PAYLOAD_SIZE = 12;   // echo payload bytes

// ── Monitoring ─────────────────────────────────────────────────────────
// Kernel name of the data NIC sampled for throughput
// (/sys/class/net/<iface>/statistics). Override at build time with
//   make CXXFLAGS_EXTRA='-DPQC_IFACE=\"ens1f0\"'
// Default matches DATA_IFACE in testbed.env.example.
#ifndef PQC_IFACE
#  define PQC_IFACE "enp2s0f1np1"
#endif
inline constexpr const char* MONITOR_INTERFACE = PQC_IFACE;
inline constexpr int         MONITOR_DURATION  = 60;
inline constexpr int         MONITOR_DELAY     = 0;
inline constexpr const char* OUTPUT_FILE       = "pps_log.csv";

// ── TCP tuning ─────────────────────────────────────────────────────────
inline constexpr int         LISTEN_BACKLOG    = 16;
inline constexpr int         TCP_NODELAY_ON    = 1;

}  // namespace cfg
