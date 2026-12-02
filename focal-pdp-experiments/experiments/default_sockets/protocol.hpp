// Protocol helpers for TCP default-sockets C++ experiment.
//
// Provides:
//   - Length-prefixed message framing (4-byte big-endian, matches Python)
//   - Canonical JSON serialization (sorted keys, no whitespace)
//
// Identical on the wire across every stack in this artifact.

#pragma once

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <map>
#include <stdexcept>
#include <cerrno>

#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>

#include <nlohmann/json.hpp>

#include "crypto.hpp"

namespace proto {

using Bytes = crypto::Bytes;

// ═══════════════════════════════════════════════════════════════════════════
//  Canonical JSON serialization (matches Python's canonical_serialize)
// ═══════════════════════════════════════════════════════════════════════════
//
// json.dumps(obj, separators=(',',':'), sort_keys=True).encode('utf-8')
//
// nlohmann::json with std::map keys → sorted lexicographically by default.

inline Bytes canonical_serialize(const nlohmann::json& obj) {
    std::string s = obj.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    return {s.begin(), s.end()};
}

// Overload for std::map<string,string> — ensures sorted keys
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
//  Length-prefixed TCP message framing
//  (matches Python: 4-byte big-endian length + data)
// ═══════════════════════════════════════════════════════════════════════════

// Send exactly n bytes, handling partial writes
inline void send_all(int fd, const void* buf, size_t n) {
    const uint8_t* p = static_cast<const uint8_t*>(buf);
    size_t sent = 0;
    while (sent < n) {
        ssize_t r = ::send(fd, p + sent, n - sent, MSG_NOSIGNAL);
        if (r <= 0) {
            if (r == 0) throw std::runtime_error("Connection closed during send");
            if (errno == EINTR) continue;
            throw std::runtime_error(std::string("send failed: ") + strerror(errno));
        }
        sent += (size_t)r;
    }
}

// Receive exactly n bytes, handling partial reads
inline void recv_all(int fd, void* buf, size_t n) {
    uint8_t* p = static_cast<uint8_t*>(buf);
    size_t recvd = 0;
    while (recvd < n) {
        ssize_t r = ::recv(fd, p + recvd, n - recvd, 0);
        if (r <= 0) {
            if (r == 0) throw std::runtime_error("Connection closed during recv");
            if (errno == EINTR) continue;
            throw std::runtime_error(std::string("recv failed: ") + strerror(errno));
        }
        recvd += (size_t)r;
    }
}

// Send a length-prefixed message (4-byte big-endian length + data)
inline void send_message(int fd, const Bytes& data) {
    uint32_t len_be = htonl((uint32_t)data.size());
    send_all(fd, &len_be, 4);
    if (!data.empty()) {
        send_all(fd, data.data(), data.size());
    }
}

// Receive a length-prefixed message (4-byte big-endian length + data)
inline Bytes recv_message(int fd) {
    uint32_t len_be;
    recv_all(fd, &len_be, 4);
    uint32_t len = ntohl(len_be);
    if (len == 0) return {};
    if (len > 10 * 1024 * 1024) {  // 10 MB sanity check
        throw std::runtime_error("Message too large: " + std::to_string(len));
    }
    Bytes buf(len);
    recv_all(fd, buf.data(), len);
    return buf;
}

}  // namespace proto
