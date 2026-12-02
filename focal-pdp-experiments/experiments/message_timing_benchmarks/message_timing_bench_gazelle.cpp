// ═══════════════════════════════════════════════════════════════════════════
//  Message Timing Benchmark — Gazelle (lwIP + DPDK) Client via LD_PRELOAD
//
//  Measures per-message encrypt, send, receive, decrypt, and roundtrip
//  timings using standard POSIX sockets.  Gazelle provides kernel bypass
//  via LD_PRELOAD at runtime.
//
//  Build:  make message_timing_bench_gazelle
//  Run:    sudo LD_PRELOAD=/usr/lib64/liblstack.so
//          LSTACK_CONF_FILE=../gazelle/lstack_client.conf
//          ./message_timing_bench_gazelle --ip 10.10.0.2 --port 5030
// ═══════════════════════════════════════════════════════════════════════════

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
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../gazelle/benchmark_socket_io.hpp"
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

static void wait_until_connected(int fd, int timeout_sec) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeout_sec);
    while (std::chrono::steady_clock::now() < deadline) {
        sockaddr_in peer_addr{};
        socklen_t peer_len = sizeof(peer_addr);
        if (::getpeername(fd, reinterpret_cast<sockaddr*>(&peer_addr), &peer_len) == 0) {
            return;
        }

        int peer_errno = errno;
        int so_error = 0;
        socklen_t so_len = sizeof(so_error);
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_error, &so_len) == 0 && so_error != 0) {
            throw std::runtime_error(std::string("connect failed: ") + std::strerror(so_error));
        }
        if (peer_errno != ENOTCONN && peer_errno != EINVAL) {
            throw std::runtime_error(std::string("getpeername failed: ") + std::strerror(peer_errno));
        }

        struct pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLOUT | POLLERR | POLLHUP;
        int poll_rc = ::poll(&pfd, 1, 50);
        if (poll_rc < 0) {
            if (errno == EINTR) continue;
            throw std::runtime_error(std::string("poll failed: ") + std::strerror(errno));
        }
    }

    throw std::runtime_error("connect did not reach an established state");
}

static int connect_socket(const std::string& ip, uint16_t port, int timeout_sec = 10) {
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

    // Under Gazelle/lwIP, relying on a writable readiness transition can race
    // with the internal TCP state machine and leave the first recv hitting
    // ENOTCONN. Use a blocking connect with timeouts so the socket does not
    // enter the benchmark loop until Gazelle reports it connected.
    struct timeval tv{};
    tv.tv_sec = timeout_sec;
    tv.tv_usec = 0;
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        int err = errno;
        ::close(fd);
        throw std::runtime_error(std::string("connect failed: ") + std::strerror(err));
    }

    wait_until_connected(fd, timeout_sec);

    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    gazbench::tune_socket(fd);
    return fd;
}

struct AckResult {
    AckFrame ack;
    uint32_t wire_bytes = 0;
};

static AckResult recv_ack(int fd, gazbench::StreamBuffer& stream) {
    crypto::Bytes raw = gazbench::recv_message(fd, stream);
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

static MessageResult run_iteration(int fd, gazbench::StreamBuffer& stream,
                                   uint64_t sequence, int payload_size,
                                   const std::string& mode) {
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
    gazbench::send_message(fd, payload);
    uint64_t send_end = mtbench::now_mono_ns();

    AckResult ack = recv_ack(fd, stream);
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
    std::printf("  --ip IP            Server IP (default: 10.10.0.2)\n");
    std::printf("  --port PORT        Server port (default: 5030)\n");
    std::printf("  --iterations N     Measured iterations\n");
    std::printf("  --warmup N         Warmup iterations\n");
    std::printf("  --payload-size N   Payload bytes\n");
    std::printf("  --output FILE      CSV output path\n");
    std::printf("  --verbose          Verbose mode\n");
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
            default: break;
        }
    }

    const char* ld_preload = std::getenv("LD_PRELOAD");
    std::printf("[message_timing_bench_gazelle] Gazelle (lwIP + DPDK) message timing client\n");
    if (ld_preload) {
        std::printf("[INIT] LD_PRELOAD: %s\n", ld_preload);
    } else {
        std::printf("[WARN] LD_PRELOAD not set — running with standard kernel sockets\n");
    }

    int fd = connect_socket(cfg.server_ip, cfg.server_port);
    gazbench::StreamBuffer stream;
    std::vector<MessageResult> results;
    results.reserve(cfg.iterations);
    int failures = 0;

    for (int i = 0; i < cfg.warmup; ++i) {
        try {
            (void)run_iteration(fd, stream, static_cast<uint64_t>(i), cfg.payload_size, "gazelle");
        } catch (...) {
        }
    }

    for (int i = 0; i < cfg.iterations; ++i) {
        try {
            results.push_back(run_iteration(fd, stream, static_cast<uint64_t>(cfg.warmup + i), cfg.payload_size, "gazelle"));
        } catch (const std::exception& ex) {
            ++failures;
            std::fprintf(stderr, "Iteration %d failed: %s\n", i, ex.what());
        }
    }

    ::close(fd);
    mtbench::print_summary("Message Timing Benchmark - Gazelle (lwIP + DPDK)", results, failures, cfg.output);
    crypto_offload::shutdown();
    return failures == cfg.iterations ? 1 : 0;
}
