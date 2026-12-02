// SPDX-License-Identifier: BSD-3-Clause
// Configuration for Linux UDP socket baseline (C++).

#pragma once

#include <cstdint>

namespace cfg {

// Network defaults
inline constexpr const char* DEFAULT_IP = "10.10.0.2";
inline constexpr uint16_t DEFAULT_PORT = 5020;

// PQC suite identifier (must match other experiments)
inline constexpr const char* ALGORITHM_SUITE_ID =
    "KYBER768+DILITHIUM3+SHAKE256+AESGCM";

// Data-plane defaults
inline constexpr uint32_t PAYLOAD_SIZE = 12;
inline constexpr int PIPELINE_DEPTH = 32;

// UDP fragmentation format (identical across all UDP stacks)
inline constexpr uint8_t FRAG_MARKER = 0x01;
inline constexpr size_t FRAG_HEADER_SIZE = 9;   // 1 + 4 + 2 + 2
inline constexpr size_t MAX_FRAG_PAYLOAD = 1400;

// Retry/timeout behavior
inline constexpr double HANDSHAKE_TIMEOUT_SEC = 5.0;
inline constexpr int HANDSHAKE_RETRIES = 5;
inline constexpr double DATA_RECV_TIMEOUT_SEC = 0.5;
inline constexpr double FRAG_TIMEOUT_SEC = 5.0;

// CSV output compatibility
inline constexpr const char* LOG_FILE = "pps_log.csv";
inline constexpr const char* MONITOR_INTERFACE = "udp-linux";

// Fixed-size hot-loop buffers
inline constexpr size_t CRYPTO_BUF_CAP = 17000;
inline constexpr size_t MAX_CRYPTO_PLAINTEXT = CRYPTO_BUF_CAP - 16;

}  // namespace cfg
