// SPDX-License-Identifier: BSD-3-Clause
// Protocol helpers: canonical JSON serialization, message framing,
// and UDP fragmentation for PQC handshake messages.
//
// Wire-compatible with every other stack in this artifact, including the
// UDP fragment protocol used for oversized PQC handshake messages.

#pragma once

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <map>
#include <tuple>
#include <arpa/inet.h>
#include <unordered_map>
#include <algorithm>
#include <random>

#include <nlohmann/json.hpp>

#include "config.hpp"
#include "crypto.hpp"

namespace proto {

using Bytes = crypto::Bytes;
using json  = nlohmann::ordered_json;

// ═══════════════════════════════════════════════════════════════════════════
//  Canonical JSON serialization (matches Python's canonical_serialize)
// ═══════════════════════════════════════════════════════════════════════════
//
// json.dumps(obj, separators=(',',':'), sort_keys=True).encode('utf-8')
//
// nlohmann::json sorts keys by default in nlohmann::json (basic_json uses
// std::map which is ordered).  We use ordered_json to be explicit.
// But actually we need to SORT keys, so we use regular json (which uses
// std::map → sorted by default).

inline Bytes canonical_serialize(const nlohmann::json& obj) {
    // nlohmann::json uses std::map internally → keys sorted lexicographically
    std::string s = obj.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    return {s.begin(), s.end()};
}

// Helper to build a sorted json object from key-value pairs
inline nlohmann::json make_json(std::initializer_list<std::pair<std::string, nlohmann::json>> kvs) {
    nlohmann::json j;
    for (auto& [k, v] : kvs) j[k] = v;
    return j;
}

// ═══════════════════════════════════════════════════════════════════════════
//  UDP Frame builder (raw Ethernet + IPv4 + UDP)
// ═══════════════════════════════════════════════════════════════════════════

struct UdpAddr {
    uint32_t ip;      // network order
    uint16_t port;    // host order
};

inline uint32_t ip_from_str(const char* s) {
    uint32_t ip;
    inet_pton(AF_INET, s, &ip);
    return ip;
}

inline uint16_t ip_checksum(const uint8_t* hdr, size_t len) {
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < len; i += 2)
        sum += (uint16_t)((hdr[i] << 8) | hdr[i + 1]);
    if (len & 1) sum += (uint16_t)(hdr[len - 1] << 8);
    while (sum >> 16) sum = (sum >> 16) + (sum & 0xFFFF);
    return ~sum & 0xFFFF;
}

// Pre-computed frame template for fast TX
class FrameBuilder {
public:
    FrameBuilder() = default;

    void init(const uint8_t src_mac[6], const uint8_t dst_mac[6],
              uint32_t src_ip_n, uint32_t dst_ip_n,
              uint16_t src_port, uint16_t dst_port) {
        std::memset(tmpl_, 0, sizeof(tmpl_));
        // Ethernet (14 bytes)
        std::memcpy(tmpl_ + 0, dst_mac, 6);
        std::memcpy(tmpl_ + 6, src_mac, 6);
        tmpl_[12] = 0x08; tmpl_[13] = 0x00;
        // IPv4 (20 bytes)
        tmpl_[14] = 0x45;
        tmpl_[20] = 0x40; // DF
        tmpl_[22] = 64;   // TTL
        tmpl_[23] = 17;   // UDP
        std::memcpy(tmpl_ + 26, &src_ip_n, 4);
        std::memcpy(tmpl_ + 30, &dst_ip_n, 4);
        // UDP (8 bytes)
        tmpl_[34] = src_port >> 8; tmpl_[35] = src_port & 0xFF;
        tmpl_[36] = dst_port >> 8; tmpl_[37] = dst_port & 0xFF;

        // Precompute partial IP checksum over static words
        static_cksum_ = 0x4500u + 0x4000u + 0x4011u;
        auto* s = reinterpret_cast<const uint8_t*>(&src_ip_n);
        static_cksum_ += ((uint32_t)s[0] << 8) | s[1];
        static_cksum_ += ((uint32_t)s[2] << 8) | s[3];
        auto* d = reinterpret_cast<const uint8_t*>(&dst_ip_n);
        static_cksum_ += ((uint32_t)d[0] << 8) | d[1];
        static_cksum_ += ((uint32_t)d[2] << 8) | d[3];
        ip_id_ = 0;
        ready_ = true;
    }

    // Build frame into pre-allocated buffer.  Returns total frame length.
    // buf must be at least 42 + payload_len bytes.
    size_t build(uint8_t* buf, const uint8_t* payload, size_t payload_len) const {
        size_t udp_len  = 8 + payload_len;
        size_t ip_total = 20 + udp_len;
        size_t frame_len = 14 + ip_total;

        std::memcpy(buf, tmpl_, 42);

        // Patch IP total length
        buf[16] = (uint8_t)(ip_total >> 8);
        buf[17] = (uint8_t)(ip_total & 0xFF);

        // Patch IP ID
        uint16_t id = ++ip_id_;
        buf[18] = id >> 8;
        buf[19] = id & 0xFF;

        // Patch IP header checksum
        uint32_t s = static_cksum_ + ip_total + id;
        s = (s >> 16) + (s & 0xFFFF);
        s = (s >> 16) + (s & 0xFFFF);
        uint16_t cs = ~s & 0xFFFF;
        buf[24] = cs >> 8;
        buf[25] = cs & 0xFF;

        // Patch UDP length
        buf[38] = (uint8_t)(udp_len >> 8);
        buf[39] = (uint8_t)(udp_len & 0xFF);

        // Payload
        std::memcpy(buf + 42, payload, payload_len);
        return frame_len;
    }

    bool ready() const { return ready_; }

private:
    uint8_t  tmpl_[42] = {};
    uint32_t static_cksum_ = 0;
    mutable uint16_t ip_id_ = 0;
    bool     ready_ = false;
};

// ═══════════════════════════════════════════════════════════════════════════
//  Packet parser: extract UDP payload from raw Ethernet frame
// ═══════════════════════════════════════════════════════════════════════════

struct ParsedPacket {
    const uint8_t* payload;
    uint16_t       payload_len;
    uint32_t       src_ip;      // network order
    uint16_t       src_port;    // host order
    uint16_t       dst_port;    // host order
    uint8_t        src_mac[6];
    bool           valid;
};

inline ParsedPacket parse_udp(const uint8_t* frame, uint16_t frame_len) {
    ParsedPacket p{};
    p.valid = false;
    if (frame_len < 42) return p;

    std::memcpy(p.src_mac, frame + 6, 6);
    uint16_t eth_type = ((uint16_t)frame[12] << 8) | frame[13];
    uint16_t ip_off = 14;
    if (eth_type == 0x8100 || eth_type == 0x88A8) {
        if (frame_len < 46) return p;
        eth_type = ((uint16_t)frame[16] << 8) | frame[17];
        ip_off = 18;
    }

    if (eth_type != 0x0800) return p;
    if (ip_off + 20 > frame_len) return p;

    uint8_t version = frame[ip_off] >> 4;
    uint16_t ihl = (uint16_t)(frame[ip_off] & 0x0F) * 4;
    if (version != 4 || ihl < 20) return p;
    if (ip_off + ihl + 8 > frame_len) return p;
    if (frame[ip_off + 9] != 17) return p;  // not UDP

    uint16_t udp_off = ip_off + ihl;

    std::memcpy(&p.src_ip, frame + ip_off + 12, 4);
    p.src_port = ((uint16_t)frame[udp_off] << 8) | frame[udp_off + 1];
    p.dst_port = ((uint16_t)frame[udp_off + 2] << 8) | frame[udp_off + 3];
    uint16_t udp_len = ((uint16_t)frame[udp_off + 4] << 8) | frame[udp_off + 5];
    if (udp_len < 8) return p;
    p.payload_len = udp_len - 8;
    if (p.payload_len == 0 || udp_off + 8 + p.payload_len > frame_len) return p;
    p.payload = frame + udp_off + 8;
    p.valid = true;
    return p;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Fragment protocol (identical across all UDP stacks)
// ═══════════════════════════════════════════════════════════════════════════
//
// Header: [1B marker=0x01] [4B msg_id] [2B frag_idx] [2B total_frags]
// Then:   [up to MAX_FRAG_DATA bytes of payload]

inline constexpr uint8_t LEGACY_DPDK_FRAG_MARKER = 0x48;
inline constexpr uint16_t LEGACY_DPDK_FRAG_HEADER_SIZE = 7;

inline bool is_fragment(const uint8_t* payload, uint16_t len) {
    return (len >= cfg::FRAG_HEADER_SIZE && payload[0] == cfg::FRAG_MARKER) ||
           (len >= LEGACY_DPDK_FRAG_HEADER_SIZE && payload[0] == LEGACY_DPDK_FRAG_MARKER);
}

inline constexpr uint8_t DATA_MSG_MARKER = 0x44;   // 'D'
inline constexpr uint8_t DATA_FLAG_ENCRYPTED = 0x01;
inline constexpr uint16_t DATA_HEADER_SIZE = 14;   // marker + flags + seq_u64 + payload_len_u32

inline uint64_t read_be64(const uint8_t* p) {
    return ((uint64_t)p[0] << 56) |
           ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) |
           ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) |
           ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8) |
           (uint64_t)p[7];
}

inline void write_be64(uint8_t* p, uint64_t v) {
    p[0] = (uint8_t)((v >> 56) & 0xFF);
    p[1] = (uint8_t)((v >> 48) & 0xFF);
    p[2] = (uint8_t)((v >> 40) & 0xFF);
    p[3] = (uint8_t)((v >> 32) & 0xFF);
    p[4] = (uint8_t)((v >> 24) & 0xFF);
    p[5] = (uint8_t)((v >> 16) & 0xFF);
    p[6] = (uint8_t)((v >> 8) & 0xFF);
    p[7] = (uint8_t)(v & 0xFF);
}

inline uint32_t read_be32(const uint8_t* p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

inline void write_be32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFF);
    p[1] = (uint8_t)((v >> 16) & 0xFF);
    p[2] = (uint8_t)((v >> 8) & 0xFF);
    p[3] = (uint8_t)(v & 0xFF);
}

inline Bytes build_data_message(int64_t seq,
                                bool encrypted,
                                const uint8_t* payload,
                                size_t payload_len) {
    Bytes out(DATA_HEADER_SIZE + payload_len);
    out[0] = DATA_MSG_MARKER;
    out[1] = encrypted ? DATA_FLAG_ENCRYPTED : 0;
    write_be64(out.data() + 2, (uint64_t)seq);
    out[10] = (uint8_t)((payload_len >> 24) & 0xFF);
    out[11] = (uint8_t)((payload_len >> 16) & 0xFF);
    out[12] = (uint8_t)((payload_len >> 8) & 0xFF);
    out[13] = (uint8_t)(payload_len & 0xFF);
    if (payload_len > 0) {
        std::memcpy(out.data() + DATA_HEADER_SIZE, payload, payload_len);
    }
    return out;
}

inline bool parse_data_message(const uint8_t* data,
                               size_t len,
                               int64_t& seq,
                               bool& encrypted,
                               const uint8_t*& payload,
                               size_t& payload_len) {
    if (len < DATA_HEADER_SIZE || data[0] != DATA_MSG_MARKER) {
        return false;
    }

    size_t wire_len = ((size_t)data[10] << 24) |
                      ((size_t)data[11] << 16) |
                      ((size_t)data[12] << 8) |
                      (size_t)data[13];
    if (len != DATA_HEADER_SIZE + wire_len) {
        return false;
    }

    seq = (int64_t)read_be64(data + 2);
    encrypted = (data[1] & DATA_FLAG_ENCRYPTED) != 0;
    payload = data + DATA_HEADER_SIZE;
    payload_len = wire_len;
    return true;
}

inline bool is_binary_data_message(const uint8_t* payload, size_t len) {
    return len >= DATA_HEADER_SIZE && payload[0] == DATA_MSG_MARKER;
}

inline bool is_data_message(const uint8_t* payload, uint16_t len) {
    return len > 0 && (payload[0] == '{' || payload[0] == DATA_MSG_MARKER);
}

struct FragHeader {
    uint32_t msg_id;
    uint16_t frag_idx;
    uint16_t total_frags;
    uint16_t header_size;
    bool valid;
};

inline FragHeader parse_frag_header(const uint8_t* payload, uint16_t len) {
    FragHeader h{};
    h.valid = false;
    if (len >= cfg::FRAG_HEADER_SIZE && payload[0] == cfg::FRAG_MARKER) {
        h.msg_id      = read_be32(payload + 1);
        h.frag_idx    = ((uint16_t)payload[5] << 8) | payload[6];
        h.total_frags = ((uint16_t)payload[7] << 8) | payload[8];
        h.header_size = cfg::FRAG_HEADER_SIZE;
        h.valid = true;
        return h;
    }
    if (len >= LEGACY_DPDK_FRAG_HEADER_SIZE && payload[0] == LEGACY_DPDK_FRAG_MARKER) {
        h.msg_id      = ((uint16_t)payload[1] << 8) | payload[2];
        h.frag_idx    = ((uint16_t)payload[3] << 8) | payload[4];
        h.total_frags = ((uint16_t)payload[5] << 8) | payload[6];
        h.header_size = LEGACY_DPDK_FRAG_HEADER_SIZE;
        h.valid = true;
    }
    return h;
}

// Build a fragment header into buf (9 bytes). Returns 9.
inline size_t build_frag_header(uint8_t* buf, uint32_t msg_id,
                                 uint16_t frag_idx, uint16_t total_frags) {
    buf[0] = cfg::FRAG_MARKER;
    write_be32(buf + 1, msg_id);
    buf[5] = frag_idx >> 8;    buf[6] = frag_idx & 0xFF;
    buf[7] = total_frags >> 8; buf[8] = total_frags & 0xFF;
    return cfg::FRAG_HEADER_SIZE;
}

// Fragment assembler (one per peer or global)
class FragmentAssembler {
public:
    struct Result {
        Bytes data;
        uint32_t src_ip;
        uint16_t src_port;
        uint8_t  src_mac[6];
        bool     complete;
    };

    Result add_fragment(const uint8_t* payload, uint16_t payload_len,
                        uint32_t src_ip, uint16_t src_port,
                        const uint8_t src_mac[6]) {
        Result r{};
        r.complete = false;
        if (!is_fragment(payload, payload_len)) return r;

        auto hdr = parse_frag_header(payload, payload_len);
        if (!hdr.valid || hdr.total_frags == 0 || hdr.frag_idx >= hdr.total_frags) {
            return r;
        }

        FragKey key{src_ip, src_port, hdr.msg_id};

        auto& entry = bufs_[key];
        if (entry.frags.empty()) {
            entry.total_frags = hdr.total_frags;
            entry.src_ip   = src_ip;
            entry.src_port = src_port;
            std::memcpy(entry.src_mac, src_mac, 6);
        }

        const uint8_t* frag_data = payload + hdr.header_size;
        uint16_t frag_len = payload_len - hdr.header_size;
        entry.frags[hdr.frag_idx] = Bytes(frag_data, frag_data + frag_len);

        if ((uint16_t)entry.frags.size() == entry.total_frags) {
            // Reassemble
            Bytes data;
            for (uint16_t i = 0; i < entry.total_frags; i++) {
                auto& f = entry.frags[i];
                data.insert(data.end(), f.begin(), f.end());
            }
            r.data = std::move(data);
            r.src_ip   = entry.src_ip;
            r.src_port = entry.src_port;
            std::memcpy(r.src_mac, entry.src_mac, 6);
            r.complete = true;
            bufs_.erase(key);
        }
        return r;
    }

    void clear() { bufs_.clear(); }

private:
    struct FragKey {
        uint32_t src_ip;
        uint16_t src_port;
        uint32_t msg_id;

        bool operator<(const FragKey& other) const {
            return std::tie(src_ip, src_port, msg_id) <
                   std::tie(other.src_ip, other.src_port, other.msg_id);
        }
    };

    struct Entry {
        uint16_t total_frags = 0;
        uint32_t src_ip = 0;
        uint16_t src_port = 0;
        uint8_t  src_mac[6] = {};
        std::map<uint16_t, Bytes> frags;
    };
    std::map<FragKey, Entry> bufs_;
};

}  // namespace proto
