// SPDX-License-Identifier: BSD-3-Clause
// Protocol helpers for Linux UDP baseline.

#pragma once

#include <arpa/inet.h>
#include <sys/socket.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

#include <nlohmann/json.hpp>

#include "config.hpp"
#include "../dpdk/crypto.hpp"

namespace proto {

using Bytes = crypto::Bytes;
using json = nlohmann::json;

inline Bytes canonical_serialize(const nlohmann::json& obj) {
    std::string s = obj.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    return {s.begin(), s.end()};
}

inline Bytes canonical_serialize(const std::map<std::string, std::string>& m) {
    nlohmann::json j(m);
    return canonical_serialize(j);
}

inline uint16_t read_be16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

inline uint32_t read_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

inline void write_be16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[1] = static_cast<uint8_t>(v & 0xFF);
}

inline void write_be32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[3] = static_cast<uint8_t>(v & 0xFF);
}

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
    p[0] = static_cast<uint8_t>((v >> 56) & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 48) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 40) & 0xFF);
    p[3] = static_cast<uint8_t>((v >> 32) & 0xFF);
    p[4] = static_cast<uint8_t>((v >> 24) & 0xFF);
    p[5] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[6] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[7] = static_cast<uint8_t>(v & 0xFF);
}

inline constexpr uint8_t DATA_MSG_MARKER = 0x44;  // 'D'
inline constexpr uint8_t DATA_FLAG_ENCRYPTED = 0x01;
inline constexpr size_t DATA_HEADER_SIZE = 14;    // marker + flags + seq_u64 + payload_len_u32

inline Bytes build_data_message(int64_t seq,
                                bool encrypted,
                                const uint8_t* payload,
                                size_t payload_len) {
    Bytes out(DATA_HEADER_SIZE + payload_len);
    out[0] = DATA_MSG_MARKER;
    out[1] = encrypted ? DATA_FLAG_ENCRYPTED : 0;
    write_be64(out.data() + 2, static_cast<uint64_t>(seq));
    out[10] = static_cast<uint8_t>((payload_len >> 24) & 0xFF);
    out[11] = static_cast<uint8_t>((payload_len >> 16) & 0xFF);
    out[12] = static_cast<uint8_t>((payload_len >> 8) & 0xFF);
    out[13] = static_cast<uint8_t>(payload_len & 0xFF);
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

    seq = static_cast<int64_t>(read_be64(data + 2));
    encrypted = (data[1] & DATA_FLAG_ENCRYPTED) != 0;
    payload = data + DATA_HEADER_SIZE;
    payload_len = wire_len;
    return true;
}

inline bool is_binary_data_message(const uint8_t* payload, size_t len) {
    return len >= DATA_HEADER_SIZE && payload[0] == DATA_MSG_MARKER;
}

inline bool is_data_message(const uint8_t* payload, size_t len) {
    return len > 0 && (payload[0] == '{' || payload[0] == DATA_MSG_MARKER);
}

inline bool parse_bool_flag(const std::string& value, bool& out) {
    std::string v = value;
    for (char& c : v) c = static_cast<char>(::tolower(c));
    if (v == "yes" || v == "true" || v == "1" || v == "on" || v == "enabled") {
        out = true;
        return true;
    }
    if (v == "no" || v == "false" || v == "0" || v == "off" || v == "disabled") {
        out = false;
        return true;
    }
    return false;
}

inline std::string map_ip_token(const std::string& token) {
    if (token == "0") return "192.168.3.1";
    if (token == "1") return "10.10.0.1";
    if (token == "2") return "10.10.0.2";
    if (token == "3") return "10.219.10.242";
    return token;
}

inline uint32_t ip_from_string(const std::string& ip) {
    in_addr a{};
    if (inet_pton(AF_INET, ip.c_str(), &a) != 1) {
        throw std::runtime_error("Invalid IPv4 address: " + ip);
    }
    return a.s_addr;
}

inline std::string ip_to_string(uint32_t ip_n) {
    in_addr a{};
    a.s_addr = ip_n;
    char buf[INET_ADDRSTRLEN] = {};
    if (!inet_ntop(AF_INET, &a, buf, sizeof(buf))) {
        return "0.0.0.0";
    }
    return std::string(buf);
}

inline sockaddr_in make_sockaddr(uint32_t ip_n, uint16_t port_h) {
    sockaddr_in s{};
    s.sin_family = AF_INET;
    s.sin_addr.s_addr = ip_n;
    s.sin_port = htons(port_h);
    return s;
}

inline size_t send_fragmented(int udp_fd,
                              const Bytes& data,
                              const sockaddr_in& dst,
                              uint32_t msg_id,
                              size_t max_payload = cfg::MAX_FRAG_PAYLOAD) {
    size_t total = (data.size() + max_payload - 1) / max_payload;
    if (total == 0) total = 1;
    if (total > 0xFFFF) {
        throw std::runtime_error("Message too large for fragment format");
    }

    size_t sent = 0;
    for (size_t i = 0; i < total; i++) {
        size_t off = i * max_payload;
        size_t chunk_len = (off < data.size()) ? std::min(max_payload, data.size() - off) : 0;

        Bytes frag(cfg::FRAG_HEADER_SIZE + chunk_len);
        frag[0] = cfg::FRAG_MARKER;
        write_be32(frag.data() + 1, msg_id);
        write_be16(frag.data() + 5, static_cast<uint16_t>(i));
        write_be16(frag.data() + 7, static_cast<uint16_t>(total));
        if (chunk_len > 0) {
            std::memcpy(frag.data() + cfg::FRAG_HEADER_SIZE, data.data() + off, chunk_len);
        }

        ssize_t n = sendto(udp_fd,
                           frag.data(),
                           frag.size(),
                           0,
                           reinterpret_cast<const sockaddr*>(&dst),
                           sizeof(dst));
        if (n < 0) {
            throw std::runtime_error("sendto(fragment) failed");
        }
        sent++;
    }
    return sent;
}

class FragmentReassembler {
public:
    explicit FragmentReassembler(double timeout_sec = cfg::FRAG_TIMEOUT_SEC)
        : timeout_(std::chrono::duration<double>(timeout_sec)) {}

    void reset() { pending_.clear(); }

    std::optional<Bytes> add_fragment(uint32_t src_ip_n,
                                      uint16_t src_port,
                                      const uint8_t* payload,
                                      size_t payload_len) {
        if (payload_len < cfg::FRAG_HEADER_SIZE || payload[0] != cfg::FRAG_MARKER) {
            return std::nullopt;
        }

        uint32_t msg_id = read_be32(payload + 1);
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
        for (const auto& p : entry.parts) {
            out.insert(out.end(), p.begin(), p.end());
        }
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
