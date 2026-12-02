#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

#include "../fstack-dpdk/config.hpp"
#include "../fstack-dpdk/crypto.hpp"
#include "../fstack-dpdk/protocol.hpp"
#include "../fstack-dpdk/fstack_transport.hpp"
#include "message_timing_common.hpp"
#include "../../common/crypto_offload.hpp"

static crypto::Bytes bench_key() {
    if (const char* hex = std::getenv("MSG_BENCH_KEY_HEX")) return crypto::from_hex(hex);
    return crypto::shake256(crypto::to_bytes("message-timing-benchmark-key"), 32);
}

static crypto::Bytes make_aad(uint64_t sequence) {
    crypto::Bytes aad = crypto::to_bytes("msg-bench||");
    for (int shift = 56; shift >= 0; shift -= 8) aad.push_back(static_cast<uint8_t>((sequence >> shift) & 0xff));
    return aad;
}

enum Phase {
    PHASE_CONNECT,
    PHASE_WAIT_CONNECT,
    PHASE_SEND,
    PHASE_WAIT_ACK,
    PHASE_DONE,
};

struct IterationState {
    uint64_t sequence = 0;
    uint64_t encrypt_ns = 0;
    uint64_t send_ns = 0;
    uint64_t roundtrip_start_ns = 0;
    uint32_t request_wire_bytes = 0;
};

static mtbench::BenchConfig g_cfg;
static int g_sock_fd = -1;
static int g_epoll_fd = -1;
static proto::StreamBuffer g_sbuf;
static Phase g_phase = PHASE_CONNECT;
static int g_step = 0;
static int g_failures = 0;
static std::vector<mtbench::MessageResult> g_results;
static IterationState g_iteration;

static const uint8_t* server_mac_for_ip(const std::string& ip) {
    if (ip == cfg::SERVER_IP) return cfg::SERVER_MAC;
    if (ip == cfg::CLIENT_IP) return cfg::CLIENT_MAC;
    return nullptr;
}

static void begin_connect() {
    g_sock_fd = ff_socket(AF_INET, SOCK_STREAM, 0);
    if (g_sock_fd < 0) {
        std::fprintf(stderr, "ff_socket failed\n");
        std::exit(1);
    }
    fstack::tune_socket(g_sock_fd);

    const uint8_t* server_mac = server_mac_for_ip(g_cfg.server_ip);
    if (server_mac) {
        fstack::add_static_arp(g_cfg.server_ip.c_str(), server_mac);
    } else {
        std::fprintf(stderr,
                     "[WARN] Unknown static MAC for server IP %s, using dynamic ARP.\n",
                     g_cfg.server_ip.c_str());
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(g_cfg.server_port);
    addr.sin_addr.s_addr = inet_addr(g_cfg.server_ip.c_str());
    int rc = ff_connect(g_sock_fd, reinterpret_cast<linux_sockaddr*>(&addr), sizeof(addr));
    if (rc < 0 && errno != EINPROGRESS) {
        std::fprintf(stderr, "ff_connect failed: %s\n", strerror(errno));
        std::exit(1);
    }

    epoll_event ev{};
    ev.events = EPOLLOUT;
    ev.data.fd = g_sock_fd;
    ff_epoll_ctl(g_epoll_fd, EPOLL_CTL_ADD, g_sock_fd, &ev);
    g_phase = PHASE_WAIT_CONNECT;
}

static void send_iteration() {
    uint64_t sequence = static_cast<uint64_t>(g_step);
    static const crypto::Bytes key = bench_key();
    uint64_t roundtrip_start = mtbench::now_mono_ns();
    crypto::Bytes plaintext = crypto::random_bytes(static_cast<size_t>(g_cfg.payload_size));
    crypto::Bytes iv = crypto::random_bytes(12);
    crypto::Bytes aad = make_aad(sequence);

    uint64_t encrypt_start = mtbench::now_mono_ns();
    crypto::Bytes ciphertext = crypto_offload::offload([&]{ return crypto::aes_gcm_encrypt(key, iv, plaintext, aad); });
    uint64_t encrypt_end = mtbench::now_mono_ns();

    mtbench::RequestFrame request;
    request.sequence = sequence;
    request.iv = {iv.begin(), iv.end()};
    request.aad = {aad.begin(), aad.end()};
    request.ciphertext = {ciphertext.begin(), ciphertext.end()};

    mtbench::Bytes payload = mtbench::serialize_request(request);
    uint64_t send_start = mtbench::now_mono_ns();
    if (!fstack::send_message(g_sock_fd, payload)) {
        throw std::runtime_error("F-Stack send failed");
    }
    uint64_t send_end = mtbench::now_mono_ns();

    g_iteration.sequence = sequence;
    g_iteration.encrypt_ns = encrypt_end - encrypt_start;
    g_iteration.send_ns = send_end - send_start;
    g_iteration.roundtrip_start_ns = roundtrip_start;
    g_iteration.request_wire_bytes =
        static_cast<uint32_t>(mtbench::kFramePrefixBytes + payload.size());
    g_phase = PHASE_WAIT_ACK;
}

static void finish_iteration(const mtbench::AckFrame& ack,
                             uint32_t response_wire_bytes) {
    uint64_t roundtrip_end = mtbench::now_mono_ns();
    if (g_step >= g_cfg.warmup) {
        mtbench::MessageResult result;
        result.sequence = g_iteration.sequence;
        result.payload_size = g_cfg.payload_size;
        result.encrypt_ns = g_iteration.encrypt_ns;
        result.send_ns = g_iteration.send_ns;
        result.receive_ns = ack.receive_duration_ns;
        result.decrypt_ns = ack.decrypt_duration_ns;
        result.roundtrip_ns = roundtrip_end - g_iteration.roundtrip_start_ns;
        result.request_wire_bytes = g_iteration.request_wire_bytes;
        result.response_wire_bytes = response_wire_bytes;
        result.mode = "fstack";
        g_results.push_back(std::move(result));
    }
    ++g_step;
    g_phase = (g_step >= g_cfg.warmup + g_cfg.iterations) ? PHASE_DONE : PHASE_SEND;
}

static int event_loop(void*) {
    try {
        if (g_phase == PHASE_CONNECT) {
            begin_connect();
            return 0;
        }

        if (g_phase == PHASE_WAIT_CONNECT) {
            epoll_event events[16];
            int n = ff_epoll_wait(g_epoll_fd, events, 16, 0);
            for (int i = 0; i < n; ++i) {
                if (events[i].data.fd == g_sock_fd && (events[i].events & EPOLLOUT)) {
                    epoll_event ev{};
                    ev.events = EPOLLIN | EPOLLET;
                    ev.data.fd = g_sock_fd;
                    ff_epoll_ctl(g_epoll_fd, EPOLL_CTL_MOD, g_sock_fd, &ev);
                    g_phase = PHASE_SEND;
                }
            }
            return 0;
        }

        if (g_phase == PHASE_SEND) {
            send_iteration();
            return 0;
        }

        if (g_phase == PHASE_WAIT_ACK) {
            epoll_event events[16];
            int n = ff_epoll_wait(g_epoll_fd, events, 16, 0);
            for (int i = 0; i < n; ++i) {
                if (events[i].data.fd == g_sock_fd && (events[i].events & EPOLLIN)) {
                    crypto::Bytes raw;
                    if (fstack::try_recv_message(g_sock_fd, g_sbuf, raw)) {
                        mtbench::AckFrame ack;
                        if (!mtbench::parse_ack(raw, ack)) throw std::runtime_error("ACK parse failure");
                        uint32_t wire_bytes =
                            static_cast<uint32_t>(mtbench::kFramePrefixBytes + raw.size());
                        finish_iteration(ack, wire_bytes);
                    }
                }
            }
            return 0;
        }

        if (g_phase == PHASE_DONE) {
            ff_close(g_sock_fd);
            mtbench::print_summary("Message Timing Benchmark - F-Stack", g_results, g_failures, g_cfg.output);
            std::exit(g_failures == g_cfg.iterations ? 1 : 0);
        }
    } catch (const std::exception& ex) {
        ++g_failures;
        std::fprintf(stderr, "F-Stack iteration failed: %s\n", ex.what());
        ++g_step;
        g_phase = (g_step >= g_cfg.warmup + g_cfg.iterations) ? PHASE_DONE : PHASE_SEND;
    }
    return 0;
}

int main(int argc, char** argv) {
    crypto_offload::parse_args(argc, argv);
    g_cfg = mtbench::config_from_env();
    g_results.reserve(g_cfg.iterations);
    ff_init(argc, argv);
    g_epoll_fd = ff_epoll_create(64);
    if (g_epoll_fd < 0) return 1;
    ff_run(event_loop, nullptr);
    return 0;
}