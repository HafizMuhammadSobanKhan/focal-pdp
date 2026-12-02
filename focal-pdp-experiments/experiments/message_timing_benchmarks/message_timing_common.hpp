#pragma once

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <numeric>
#include <string>
#include <time.h>
#include <vector>

namespace mtbench {

using Bytes = std::vector<uint8_t>;

inline constexpr uint32_t kRequestMagic = 0x4d425251;  // MBRQ
inline constexpr uint32_t kAckMagic = 0x4d425253;      // MBRS
inline constexpr uint32_t kFramePrefixBytes = sizeof(uint32_t);
inline constexpr uint32_t kAckPayloadBytes =
    sizeof(uint32_t) + 7 * sizeof(uint64_t) + sizeof(uint32_t);
inline constexpr uint32_t kAckFrameBytes = kFramePrefixBytes + kAckPayloadBytes;

struct BenchConfig {
    int iterations = 100;
    int warmup = 10;
    int payload_size = 1024;
    int ack_pad_bytes = 0;
    std::string output;
    bool verbose = false;
    std::string server_ip = "10.10.0.2";
    uint16_t server_port = 5030;
};

inline BenchConfig config_from_env() {
    BenchConfig cfg;
    if (const char* v = std::getenv("MSG_BENCH_ITERATIONS")) cfg.iterations = std::atoi(v);
    if (const char* v = std::getenv("MSG_BENCH_WARMUP")) cfg.warmup = std::atoi(v);
    if (const char* v = std::getenv("MSG_BENCH_PAYLOAD_SIZE")) cfg.payload_size = std::atoi(v);
    if (const char* v = std::getenv("MSG_BENCH_ACK_PAD_BYTES")) cfg.ack_pad_bytes = std::atoi(v);
    if (const char* v = std::getenv("MSG_BENCH_OUTPUT")) cfg.output = v;
    if (const char* v = std::getenv("MSG_BENCH_VERBOSE")) cfg.verbose = std::atoi(v) != 0;
    if (const char* v = std::getenv("MSG_BENCH_SERVER_IP")) cfg.server_ip = v;
    if (const char* v = std::getenv("MSG_BENCH_SERVER_PORT")) cfg.server_port = static_cast<uint16_t>(std::atoi(v));
    return cfg;
}

inline uint32_t ack_pad_bytes_from_env() {
    static uint32_t pad = [] {
        const char* v = std::getenv("MSG_BENCH_ACK_PAD_BYTES");
        if (!v) return 0u;
        long p = std::strtol(v, nullptr, 10);
        return p > 0 ? static_cast<uint32_t>(p) : 0u;
    }();
    return pad;
}

inline clockid_t tai_clock_id() {
#ifdef CLOCK_TAI
    return CLOCK_TAI;
#else
    return CLOCK_REALTIME;
#endif
}

inline uint64_t now_ns(clockid_t clock_id) {
    struct timespec ts {};
    clock_gettime(clock_id, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ull + static_cast<uint64_t>(ts.tv_nsec);
}

inline uint64_t now_tai_ns() {
    return now_ns(tai_clock_id());
}

inline uint64_t now_mono_ns() {
#ifdef CLOCK_MONOTONIC_RAW
    return now_ns(CLOCK_MONOTONIC_RAW);
#else
    return now_ns(CLOCK_MONOTONIC);
#endif
}

inline void append_u16(Bytes& out, uint16_t value) {
    out.push_back(static_cast<uint8_t>((value >> 8) & 0xff));
    out.push_back(static_cast<uint8_t>(value & 0xff));
}

inline void append_u32(Bytes& out, uint32_t value) {
    out.push_back(static_cast<uint8_t>((value >> 24) & 0xff));
    out.push_back(static_cast<uint8_t>((value >> 16) & 0xff));
    out.push_back(static_cast<uint8_t>((value >> 8) & 0xff));
    out.push_back(static_cast<uint8_t>(value & 0xff));
}

inline void append_u64(Bytes& out, uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<uint8_t>((value >> shift) & 0xff));
    }
}

inline bool read_u16(const Bytes& in, size_t& offset, uint16_t& value) {
    if (offset + 2 > in.size()) return false;
    value = (static_cast<uint16_t>(in[offset]) << 8) |
            static_cast<uint16_t>(in[offset + 1]);
    offset += 2;
    return true;
}

inline bool read_u32(const Bytes& in, size_t& offset, uint32_t& value) {
    if (offset + 4 > in.size()) return false;
    value = (static_cast<uint32_t>(in[offset]) << 24) |
            (static_cast<uint32_t>(in[offset + 1]) << 16) |
            (static_cast<uint32_t>(in[offset + 2]) << 8) |
            static_cast<uint32_t>(in[offset + 3]);
    offset += 4;
    return true;
}

inline bool read_u64(const Bytes& in, size_t& offset, uint64_t& value) {
    if (offset + 8 > in.size()) return false;
    value = 0;
    for (int i = 0; i < 8; ++i) {
        value = (value << 8) | static_cast<uint64_t>(in[offset + i]);
    }
    offset += 8;
    return true;
}

struct RequestFrame {
    uint64_t sequence = 0;
    Bytes iv;
    Bytes aad;
    Bytes ciphertext;
};

inline Bytes serialize_request(const RequestFrame& frame) {
    Bytes out;
    out.reserve(24 + frame.iv.size() + frame.aad.size() + frame.ciphertext.size());
    append_u32(out, kRequestMagic);
    append_u64(out, frame.sequence);
    append_u16(out, static_cast<uint16_t>(frame.iv.size()));
    append_u16(out, static_cast<uint16_t>(frame.aad.size()));
    append_u32(out, static_cast<uint32_t>(frame.ciphertext.size()));
    out.insert(out.end(), frame.iv.begin(), frame.iv.end());
    out.insert(out.end(), frame.aad.begin(), frame.aad.end());
    out.insert(out.end(), frame.ciphertext.begin(), frame.ciphertext.end());
    return out;
}

inline bool parse_request(const Bytes& raw, RequestFrame& frame) {
    size_t offset = 0;
    uint32_t magic = 0;
    uint16_t iv_len = 0;
    uint16_t aad_len = 0;
    uint32_t ct_len = 0;
    if (!read_u32(raw, offset, magic) || magic != kRequestMagic) return false;
    if (!read_u64(raw, offset, frame.sequence)) return false;
    if (!read_u16(raw, offset, iv_len)) return false;
    if (!read_u16(raw, offset, aad_len)) return false;
    if (!read_u32(raw, offset, ct_len)) return false;
    if (offset + iv_len + aad_len + ct_len != raw.size()) return false;
    frame.iv.assign(raw.begin() + offset, raw.begin() + offset + iv_len);
    offset += iv_len;
    frame.aad.assign(raw.begin() + offset, raw.begin() + offset + aad_len);
    offset += aad_len;
    frame.ciphertext.assign(raw.begin() + offset, raw.begin() + offset + ct_len);
    return true;
}

struct AckFrame {
    uint64_t sequence = 0;
    uint64_t server_first_byte_tai_ns = 0;
    uint64_t server_frame_done_tai_ns = 0;
    uint64_t server_decrypt_start_tai_ns = 0;
    uint64_t server_decrypt_done_tai_ns = 0;
    uint64_t receive_duration_ns = 0;
    uint64_t decrypt_duration_ns = 0;
    uint32_t status = 0;
};

inline Bytes serialize_ack(const AckFrame& ack) {
    uint32_t pad = ack_pad_bytes_from_env();
    Bytes out;
    out.reserve(60 + pad);
    append_u32(out, kAckMagic);
    append_u64(out, ack.sequence);
    append_u64(out, ack.server_first_byte_tai_ns);
    append_u64(out, ack.server_frame_done_tai_ns);
    append_u64(out, ack.server_decrypt_start_tai_ns);
    append_u64(out, ack.server_decrypt_done_tai_ns);
    append_u64(out, ack.receive_duration_ns);
    append_u64(out, ack.decrypt_duration_ns);
    append_u32(out, ack.status);
    if (pad > 0) {
        out.insert(out.end(), pad, 0);
    }
    return out;
}

inline bool parse_ack(const Bytes& raw, AckFrame& ack) {
    size_t offset = 0;
    uint32_t magic = 0;
    if (!read_u32(raw, offset, magic) || magic != kAckMagic) return false;
    if (!read_u64(raw, offset, ack.sequence)) return false;
    if (!read_u64(raw, offset, ack.server_first_byte_tai_ns)) return false;
    if (!read_u64(raw, offset, ack.server_frame_done_tai_ns)) return false;
    if (!read_u64(raw, offset, ack.server_decrypt_start_tai_ns)) return false;
    if (!read_u64(raw, offset, ack.server_decrypt_done_tai_ns)) return false;
    if (!read_u64(raw, offset, ack.receive_duration_ns)) return false;
    if (!read_u64(raw, offset, ack.decrypt_duration_ns)) return false;
    if (!read_u32(raw, offset, ack.status)) return false;
    // Allow optional trailing ACK padding bytes used for symmetric-response tests.
    return offset <= raw.size();
}

struct TimedReceive {
    Bytes payload;
    uint64_t first_byte_tai_ns = 0;
    uint64_t frame_done_tai_ns = 0;
    uint64_t receive_duration_ns = 0;
};

struct MessageResult {
    uint64_t sequence = 0;
    int payload_size = 0;
    uint64_t encrypt_ns = 0;
    uint64_t send_ns = 0;
    uint64_t receive_ns = 0;
    uint64_t decrypt_ns = 0;
    uint64_t roundtrip_ns = 0;
    uint32_t request_wire_bytes = 0;
    uint32_t response_wire_bytes = 0;
    std::string mode;
};

inline double mean_u64(const std::vector<uint64_t>& values) {
    if (values.empty()) return 0.0;
    long double sum = 0.0;
    for (uint64_t value : values) sum += static_cast<long double>(value);
    return static_cast<double>(sum / static_cast<long double>(values.size()));
}

template <typename T>
inline double percentile(std::vector<T> values, double p) {
    if (values.empty()) return 0.0;
    std::sort(values.begin(), values.end());
    size_t index = static_cast<size_t>(p * static_cast<double>(values.size() - 1));
    return static_cast<double>(values[index]);
}

inline void write_csv(const std::string& path, const std::vector<MessageResult>& results) {
    std::ofstream out(path);
    if (!out) {
        std::fprintf(stderr, "Failed to open %s for writing\n", path.c_str());
        return;
    }
    out << "mode,sequence,payload_size,encrypt_ns,send_ns,receive_ns,decrypt_ns,"
           "roundtrip_ns,request_wire_bytes,response_wire_bytes\n";
    for (const MessageResult& result : results) {
        out << result.mode << ','
            << result.sequence << ','
            << result.payload_size << ','
            << result.encrypt_ns << ','
            << result.send_ns << ','
            << result.receive_ns << ','
            << result.decrypt_ns << ','
            << result.roundtrip_ns << ','
            << result.request_wire_bytes << ','
            << result.response_wire_bytes << '\n';
    }
}

inline void print_summary(const std::string& title,
                          const std::vector<MessageResult>& results,
                          int failures,
                          const std::string& csv_path) {
    std::vector<uint64_t> encrypt;
    std::vector<uint64_t> send;
    std::vector<uint64_t> receive;
    std::vector<uint64_t> decrypt;
    std::vector<uint64_t> roundtrip;
    std::vector<uint64_t> known;
    std::vector<uint64_t> residual;
    std::vector<double> residual_ratio;
    encrypt.reserve(results.size());
    send.reserve(results.size());
    receive.reserve(results.size());
    decrypt.reserve(results.size());
    roundtrip.reserve(results.size());
    known.reserve(results.size());
    residual.reserve(results.size());
    residual_ratio.reserve(results.size());
    long double total_roundtrip_ns = 0.0;
    long double total_request_wire_bytes = 0.0;
    long double total_response_wire_bytes = 0.0;
    for (const MessageResult& result : results) {
        encrypt.push_back(result.encrypt_ns);
        send.push_back(result.send_ns);
        receive.push_back(result.receive_ns);
        decrypt.push_back(result.decrypt_ns);
        roundtrip.push_back(result.roundtrip_ns);
        uint64_t k = result.encrypt_ns + result.send_ns +
                     result.receive_ns + result.decrypt_ns;
        known.push_back(k);
        uint64_t r = (result.roundtrip_ns > k) ? (result.roundtrip_ns - k) : 0;
        residual.push_back(r);
        residual_ratio.push_back(result.roundtrip_ns > 0
                                     ? (double)r / (double)result.roundtrip_ns
                                     : 0.0);
        if (result.roundtrip_ns > 0) {
            total_roundtrip_ns += static_cast<long double>(result.roundtrip_ns);
            total_request_wire_bytes += static_cast<long double>(result.request_wire_bytes);
            total_response_wire_bytes += static_cast<long double>(result.response_wire_bytes);
        }
    }

    std::printf("======================================================================\n");
    std::printf("  %s\n", title.c_str());
    std::printf("======================================================================\n");
    std::printf("Measured iterations: %zu\n", results.size());
    std::printf("Failures:            %d\n", failures);
    std::printf("\n");
    std::printf("Encrypt  mean=%10.1f ns  p50=%10.1f ns  p95=%10.1f ns\n",
                mean_u64(encrypt), percentile(encrypt, 0.50), percentile(encrypt, 0.95));
    std::printf("Send     mean=%10.1f ns  p50=%10.1f ns  p95=%10.1f ns\n",
                mean_u64(send), percentile(send, 0.50), percentile(send, 0.95));
    std::printf("Receive  mean=%10.1f ns  p50=%10.1f ns  p95=%10.1f ns\n",
                mean_u64(receive), percentile(receive, 0.50), percentile(receive, 0.95));
    std::printf("Decrypt  mean=%10.1f ns  p50=%10.1f ns  p95=%10.1f ns\n",
                mean_u64(decrypt), percentile(decrypt, 0.50), percentile(decrypt, 0.95));
    std::printf("RTT      mean=%10.1f ns  p50=%10.1f ns  p95=%10.1f ns  p99=%10.1f ns\n",
                mean_u64(roundtrip), percentile(roundtrip, 0.50),
                percentile(roundtrip, 0.95), percentile(roundtrip, 0.99));
    std::printf("Known(Enc+Send+Recv+Dec) mean=%8.1f ns\n", mean_u64(known));
    std::printf("Residual(roundtrip-known) mean=%9.1f ns  p95=%10.1f ns\n",
                mean_u64(residual), percentile(residual, 0.95));
    if (!residual_ratio.empty()) {
        long double rr = 0.0;
        for (double v : residual_ratio) rr += v;
        rr /= (long double)residual_ratio.size();
        std::printf("Residual share of roundtrip: %.1Lf%%\n", rr * 100.0L);
    }

    if (total_roundtrip_ns > 0.0) {
        long double duration_s = total_roundtrip_ns / 1e9L;
        long double pps = static_cast<long double>(roundtrip.size()) / duration_s;
        long double tx_mbps = (total_request_wire_bytes * 8.0L) / (duration_s * 1e6L);
        long double rx_mbps = (total_response_wire_bytes * 8.0L) / (duration_s * 1e6L);
        std::printf("\nEffective throughput (fair, end-to-end):\n");
        std::printf("  PPS:    %.1Lf\n", pps);
        std::printf("  TX Mbps: %.3Lf\n", tx_mbps);
        std::printf("  RX Mbps: %.3Lf\n", rx_mbps);
        std::printf("  AGG Mbps: %.3Lf\n", tx_mbps + rx_mbps);
    }

    if (!csv_path.empty()) {
        write_csv(csv_path, results);
        std::printf("\nCSV output: %s\n", csv_path.c_str());
    }
}

}  // namespace mtbench