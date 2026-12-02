// SPDX-License-Identifier: BSD-3-Clause
// Protocol helpers for the TLDK + DPDK experiment.
//
// With TCP (provided by TLDK), we use length-prefixed message framing
// over the TCP stream — identical to the F-Stack and Seastar experiments:
//   [4 bytes: big-endian uint32 length] [N bytes: JSON payload]
//
// This is wire-compatible with all other TCP-based experiments.

#pragma once

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <map>
#include <chrono>
#include <optional>
#include <unordered_map>
#include <arpa/inet.h>

#include <nlohmann/json.hpp>

#include "config.hpp"
#include "crypto.hpp"

namespace proto {

using Bytes = crypto::Bytes;
using json  = nlohmann::json;

// ═══════════════════════════════════════════════════════════════════════════
//  Canonical JSON serialization (matches Python's canonical_serialize)
// ═══════════════════════════════════════════════════════════════════════════

inline Bytes canonical_serialize(const nlohmann::json& obj) {
    std::string s = obj.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    return {s.begin(), s.end()};
}

inline Bytes canonical_serialize(const std::map<std::string, std::string>& m) {
    nlohmann::json j(m);
    return canonical_serialize(j);
}

// ═══════════════════════════════════════════════════════════════════════════
//  Binary data message helpers (post-handshake payloads)
// ═══════════════════════════════════════════════════════════════════════════
//
// Data frame format:
//   [1B marker='D'][1B flags][8B seq][4B payload_len][payload]
// flags bit0: payload is AES-GCM ciphertext (when set) or plaintext.

inline void append_be_u32(Bytes& out, uint32_t v) {
    out.push_back((uint8_t)((v >> 24) & 0xFF));
    out.push_back((uint8_t)((v >> 16) & 0xFF));
    out.push_back((uint8_t)((v >> 8) & 0xFF));
    out.push_back((uint8_t)(v & 0xFF));
}

inline void append_be_u64(Bytes& out, uint64_t v) {
    out.push_back((uint8_t)((v >> 56) & 0xFF));
    out.push_back((uint8_t)((v >> 48) & 0xFF));
    out.push_back((uint8_t)((v >> 40) & 0xFF));
    out.push_back((uint8_t)((v >> 32) & 0xFF));
    out.push_back((uint8_t)((v >> 24) & 0xFF));
    out.push_back((uint8_t)((v >> 16) & 0xFF));
    out.push_back((uint8_t)((v >> 8) & 0xFF));
    out.push_back((uint8_t)(v & 0xFF));
}

inline uint32_t read_be_u32(const uint8_t* p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           ((uint32_t)p[3]);
}

inline uint64_t read_be_u64(const uint8_t* p) {
    return ((uint64_t)p[0] << 56) |
           ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) |
           ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) |
           ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8) |
           ((uint64_t)p[7]);
}

constexpr uint8_t DATA_MSG_MARKER = 0x44;  // 'D'
constexpr uint8_t DATA_FLAG_ENCRYPTED = 0x01;

struct DataMessage {
    uint64_t seq = 0;
    bool encrypted = false;
    Bytes payload;
};

inline size_t data_header_size() {
    return 1 + 1 + 8 + 4;
}

inline Bytes build_data_message(uint64_t seq, bool encrypted,
                                const Bytes& payload) {
    Bytes out;
    out.reserve(data_header_size() + payload.size());
    out.push_back(DATA_MSG_MARKER);
    out.push_back(encrypted ? DATA_FLAG_ENCRYPTED : 0);
    append_be_u64(out, seq);
    append_be_u32(out, (uint32_t)payload.size());
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

inline bool parse_data_message(const Bytes& in, DataMessage& msg) {
    if (in.size() < data_header_size()) return false;
    if (in[0] != DATA_MSG_MARKER) return false;

    const uint8_t flags = in[1];
    msg.encrypted = (flags & DATA_FLAG_ENCRYPTED) != 0;
    msg.seq = read_be_u64(in.data() + 2);

    uint32_t payload_len = read_be_u32(in.data() + 10);
    if (in.size() != data_header_size() + payload_len) return false;

    msg.payload.assign(in.begin() + (size_t)data_header_size(), in.end());
    return true;
}

// ═══════════════════════════════════════════════════════════════════════════
//  TCP Length-prefixed message framing
// ═══════════════════════════════════════════════════════════════════════════
//
// All messages on the TCP stream are framed as:
//   [4 bytes: big-endian uint32 length] [N bytes: JSON payload]
//
// This gives us unambiguous message boundaries over the byte stream.

// Encode a message with 4-byte length prefix
inline Bytes frame_message(const Bytes& payload) {
    uint32_t len = (uint32_t)payload.size();
    Bytes frame(4 + len);
    frame[0] = (uint8_t)(len >> 24);
    frame[1] = (uint8_t)(len >> 16);
    frame[2] = (uint8_t)(len >> 8);
    frame[3] = (uint8_t)(len);
    std::memcpy(frame.data() + 4, payload.data(), len);
    return frame;
}

inline Bytes frame_message(const std::string& payload) {
    Bytes b(payload.begin(), payload.end());
    return frame_message(b);
}

// Parse length prefix from 4 bytes (returns host-order uint32)
inline uint32_t parse_length_prefix(const uint8_t* buf) {
    return ((uint32_t)buf[0] << 24) |
           ((uint32_t)buf[1] << 16) |
           ((uint32_t)buf[2] << 8)  |
           ((uint32_t)buf[3]);
}

// ═══════════════════════════════════════════════════════════════════════════
//  Stream read buffer — accumulates TCP data and extracts framed messages
// ═══════════════════════════════════════════════════════════════════════════

class StreamBuffer {
public:
    // Append new data from a recv() call
    void append(const uint8_t* data, size_t len) {
        buf_.insert(buf_.end(), data, data + len);
    }

    // Try to extract a complete framed message.
    // Returns true if a message was extracted, false if more data needed.
    bool try_extract(Bytes& out) {
        if (buf_.size() < 4) return false;

        uint32_t msg_len = parse_length_prefix(buf_.data());
        if (msg_len > cfg::MAX_MSG_SIZE) {
            // Protocol error — discard buffer
            buf_.clear();
            return false;
        }

        if (buf_.size() < 4 + msg_len) return false;

        // Extract the message
        out.assign(buf_.begin() + 4, buf_.begin() + 4 + msg_len);
        buf_.erase(buf_.begin(), buf_.begin() + 4 + msg_len);
        return true;
    }

    void clear() { buf_.clear(); }
    size_t size() const { return buf_.size(); }

private:
    Bytes buf_;
};

// ═══════════════════════════════════════════════════════════════════════════
//  UDP data message helpers (for --udp mode)
// ═══════════════════════════════════════════════════════════════════════════

inline bool is_binary_data_message(const uint8_t* payload, size_t len) {
    return len >= data_header_size() && payload[0] == DATA_MSG_MARKER;
}

inline bool is_data_message(const uint8_t* payload, size_t len) {
    return len > 0 && (payload[0] == '{' || payload[0] == DATA_MSG_MARKER);
}

// write_be16 / write_be32 for fragment header building
inline void write_be16(uint8_t* p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFF);
    p[1] = (uint8_t)(v & 0xFF);
}

inline void write_be32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFF);
    p[1] = (uint8_t)((v >> 16) & 0xFF);
    p[2] = (uint8_t)((v >> 8) & 0xFF);
    p[3] = (uint8_t)(v & 0xFF);
}

inline uint16_t read_be16(const uint8_t* p) {
    return ((uint16_t)p[0] << 8) | (uint16_t)p[1];
}

// ═══════════════════════════════════════════════════════════════════════════
//  UDP fragment reassembly (matches udp_linux wire format)
// ═══════════════════════════════════════════════════════════════════════════
//
// Fragment header: [0x01 | msg_id:4B | frag_idx:2B | total_frags:2B | payload...]
// Total header = 9 bytes.

class FragmentReassembler {
public:
    explicit FragmentReassembler(double timeout_sec = cfg::FRAG_TIMEOUT_SEC)
        : timeout_(std::chrono::duration<double>(timeout_sec)) {}

    void reset() { pending_.clear(); }

    std::optional<Bytes> add_fragment(uint32_t src_ip_n,
                                      uint16_t src_port,
                                      const uint8_t* payload,
                                      size_t payload_len) {
        if (payload_len < cfg::FRAG_HEADER_SIZE || payload[0] != cfg::FRAG_MARKER)
            return std::nullopt;

        uint32_t msg_id = read_be_u32(payload + 1);
        uint16_t frag_idx = read_be16(payload + 5);
        uint16_t total = read_be16(payload + 7);

        if (total == 0 || frag_idx >= total) return std::nullopt;

        expire_old();

        FragKey key{src_ip_n, src_port, msg_id};
        auto& entry = pending_[key];
        if (entry.total == 0 || entry.total != total) {
            entry = FragEntry{};
            entry.total = total;
            entry.parts.resize(total);
            entry.seen.assign(total, 0);
            entry.count = 0;
        }

        if (!entry.seen[frag_idx]) {
            entry.parts[frag_idx].assign(payload + cfg::FRAG_HEADER_SIZE,
                                         payload + payload_len);
            entry.seen[frag_idx] = 1;
            entry.count++;
        }
        entry.ts = std::chrono::steady_clock::now();

        if (entry.count != entry.total) return std::nullopt;

        Bytes out;
        size_t total_size = 0;
        for (const auto& p : entry.parts) total_size += p.size();
        out.reserve(total_size);
        for (const auto& p : entry.parts)
            out.insert(out.end(), p.begin(), p.end());
        pending_.erase(key);
        return out;
    }

private:
    struct FragKey {
        uint32_t src_ip_n;
        uint16_t src_port;
        uint32_t msg_id;

        bool operator==(const FragKey& o) const {
            return src_ip_n == o.src_ip_n && src_port == o.src_port && msg_id == o.msg_id;
        }
    };

    struct FragKeyHash {
        size_t operator()(const FragKey& k) const {
            size_t h1 = std::hash<uint32_t>{}(k.src_ip_n);
            size_t h2 = std::hash<uint16_t>{}(k.src_port);
            size_t h3 = std::hash<uint32_t>{}(k.msg_id);
            return h1 ^ (h2 << 1) ^ (h3 << 2);
        }
    };

    struct FragEntry {
        uint16_t total = 0;
        std::vector<Bytes> parts;
        std::vector<uint8_t> seen;
        uint16_t count = 0;
        std::chrono::steady_clock::time_point ts = std::chrono::steady_clock::now();
    };

    void expire_old() {
        auto now = std::chrono::steady_clock::now();
        for (auto it = pending_.begin(); it != pending_.end();) {
            if (now - it->second.ts > timeout_) {
                it = pending_.erase(it);
            } else {
                ++it;
            }
        }
    }

    std::chrono::duration<double> timeout_;
    std::unordered_map<FragKey, FragEntry, FragKeyHash> pending_;
};

}  // namespace proto
