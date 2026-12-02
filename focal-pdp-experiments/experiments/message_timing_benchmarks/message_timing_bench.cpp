#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <getopt.h>
#include <stdexcept>
#include <string>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../default_sockets/crypto.hpp"
#include "../default_sockets/protocol.hpp"
#include "message_timing_common.hpp"
#include "../../common/crypto_offload.hpp"

using mtbench::AckFrame;
using mtbench::BenchConfig;
using mtbench::MessageResult;
using mtbench::RequestFrame;

static crypto::Bytes bench_key() {
    if (const char* hex = std::getenv("MSG_BENCH_KEY_HEX")) {
        return crypto::from_hex(hex);
    }
    return crypto::shake256(crypto::to_bytes("message-timing-benchmark-key"), 32);
}

static crypto::Bytes make_aad(uint64_t sequence) {
    crypto::Bytes aad = crypto::to_bytes("msg-bench||");
    for (int shift = 56; shift >= 0; shift -= 8) {
        aad.push_back(static_cast<uint8_t>((sequence >> shift) & 0xff));
    }
    return aad;
}

static int connect_socket(const std::string& ip, uint16_t port) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) throw std::runtime_error(std::strerror(errno));

    int one = 1;
    ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (::inet_pton(AF_INET, ip.c_str(), &addr.sin_addr) != 1) {
        ::close(fd);
        throw std::runtime_error("invalid IP address");
    }

    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        int err = errno;
        ::close(fd);
        throw std::runtime_error(std::string("connect failed: ") + std::strerror(err));
    }
    return fd;
}

struct AckResult {
    AckFrame ack;
    uint32_t wire_bytes = 0;
};

static AckResult recv_ack(int fd) {
    crypto::Bytes raw = proto::recv_message(fd);
    AckResult r;
    r.wire_bytes = static_cast<uint32_t>(mtbench::kFramePrefixBytes + raw.size());
    if (!mtbench::parse_ack(raw, r.ack)) {
        throw std::runtime_error("failed to parse ACK frame");
    }
    if (r.ack.status != 0) {
        throw std::runtime_error("server returned an error ACK");
    }
    return r;
}

static MessageResult run_iteration(int fd, uint64_t sequence, int payload_size, const std::string& mode) {
    static const crypto::Bytes key = bench_key();
    uint64_t roundtrip_start = mtbench::now_mono_ns();
    crypto::Bytes plaintext = crypto::random_bytes(static_cast<size_t>(payload_size));
    crypto::Bytes iv = crypto::random_bytes(12);
    crypto::Bytes aad = make_aad(sequence);

    uint64_t encrypt_start = mtbench::now_mono_ns();
    crypto::Bytes ciphertext = crypto_offload::offload([&]{ return crypto::aes_gcm_encrypt(key, iv, plaintext, aad); });
    uint64_t encrypt_end = mtbench::now_mono_ns();

    RequestFrame request;
    request.sequence = sequence;
    request.iv = {iv.begin(), iv.end()};
    request.aad = {aad.begin(), aad.end()};
    request.ciphertext = {ciphertext.begin(), ciphertext.end()};

    crypto::Bytes payload = mtbench::serialize_request(request);

    uint64_t send_start = mtbench::now_mono_ns();
    proto::send_message(fd, payload);
    uint64_t send_end = mtbench::now_mono_ns();

    AckResult ack = recv_ack(fd);
    uint64_t roundtrip_end = mtbench::now_mono_ns();

    MessageResult result;
    result.sequence = sequence;
    result.payload_size = payload_size;
    result.encrypt_ns = encrypt_end - encrypt_start;
    result.send_ns = send_end - send_start;
    result.receive_ns = ack.ack.receive_duration_ns;
    result.decrypt_ns = ack.ack.decrypt_duration_ns;
    result.roundtrip_ns = roundtrip_end - roundtrip_start;
    result.request_wire_bytes = static_cast<uint32_t>(mtbench::kFramePrefixBytes + payload.size());
    result.response_wire_bytes = ack.wire_bytes;
    result.mode = mode;
    return result;
}

static void usage(const char* prog) {
    std::printf("Usage: %s [OPTIONS]\n", prog);
    std::printf("  --ip IP\n");
    std::printf("  --port PORT\n");
    std::printf("  --iterations N\n");
    std::printf("  --warmup N\n");
    std::printf("  --payload-size N\n");
    std::printf("  --output FILE\n");
    std::printf("  --verbose\n");
}

int main(int argc, char** argv) {
    crypto_offload::parse_args(argc, argv);
    BenchConfig cfg = mtbench::config_from_env();

    static struct option long_options[] = {
        {"ip", required_argument, nullptr, 'i'},
        {"port", required_argument, nullptr, 'p'},
        {"iterations", required_argument, nullptr, 'n'},
        {"warmup", required_argument, nullptr, 'w'},
        {"payload-size", required_argument, nullptr, 's'},
        {"output", required_argument, nullptr, 'o'},
        {"verbose", no_argument, nullptr, 'v'},
        {"help", no_argument, nullptr, 'h'},
        {nullptr, 0, nullptr, 0},
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "", long_options, nullptr)) != -1) {
        switch (opt) {
            case 'i': cfg.server_ip = optarg; break;
            case 'p': cfg.server_port = static_cast<uint16_t>(std::atoi(optarg)); break;
            case 'n': cfg.iterations = std::atoi(optarg); break;
            case 'w': cfg.warmup = std::atoi(optarg); break;
            case 's': cfg.payload_size = std::atoi(optarg); break;
            case 'o': cfg.output = optarg; break;
            case 'v': cfg.verbose = true; break;
            case 'h': usage(argv[0]); return 0;
            default: usage(argv[0]); return 1;
        }
    }

    int fd = connect_socket(cfg.server_ip, cfg.server_port);
    std::vector<MessageResult> results;
    results.reserve(cfg.iterations);
    int failures = 0;

    for (int i = 0; i < cfg.warmup; ++i) {
        try {
            (void)run_iteration(fd, static_cast<uint64_t>(i), cfg.payload_size, "default");
        } catch (...) {
        }
    }

    for (int i = 0; i < cfg.iterations; ++i) {
        try {
            results.push_back(run_iteration(fd, static_cast<uint64_t>(cfg.warmup + i), cfg.payload_size, "default"));
        } catch (const std::exception& ex) {
            ++failures;
            std::fprintf(stderr, "Iteration %d failed: %s\n", i, ex.what());
        }
    }

    ::close(fd);
    mtbench::print_summary("Message Timing Benchmark - Default TCP", results, failures, cfg.output);
    crypto_offload::shutdown();
    return failures == cfg.iterations ? 1 : 0;
}