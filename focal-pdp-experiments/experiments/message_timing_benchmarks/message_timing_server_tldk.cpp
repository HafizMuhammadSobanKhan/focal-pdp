// ═══════════════════════════════════════════════════════════════════════════
//  Message Timing Benchmark Server — TLDK + DPDK
//
//  Receives encrypted requests, decrypts, measures timings, and sends
//  ACK frames back to the client over TLDK TCP.
//
//  Build:  make message_timing_server_tldk
//  Run:    sudo ./message_timing_server_tldk -l 0-1 -n 4 --allow=0000:02:00.1
// ═══════════════════════════════════════════════════════════════════════════

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <vector>
#include <stdexcept>

#include "../tldk-dpdk/config.hpp"
#include "../tldk-dpdk/crypto.hpp"
#include "../tldk-dpdk/protocol.hpp"
#include "../tldk-dpdk/tldk_transport.hpp"
#include "message_timing_common.hpp"
#include "../../common/crypto_offload.hpp"

// ═══════════════════════════════════════════════════════════════════════════
//  State
// ═══════════════════════════════════════════════════════════════════════════

struct ClientConn {
    struct tle_stream* stream = nullptr;
    proto::StreamBuffer sbuf;
};

static tldk::TldkContext      g_tc;
static struct tle_stream*     g_listen_stream = nullptr;
static std::vector<ClientConn> g_clients;

static crypto::Bytes bench_key() {
    if (const char* hex = std::getenv("MSG_BENCH_KEY_HEX"))
        return crypto::from_hex(hex);
    return crypto::shake256(crypto::to_bytes("message-timing-benchmark-key"), 32);
}

// ═══════════════════════════════════════════════════════════════════════════
//  Main
// ═══════════════════════════════════════════════════════════════════════════

int main(int argc, char** argv) {
    srand((unsigned)time(nullptr));

    crypto_offload::parse_args(argc, argv);

    signal(SIGINT,  tldk::signal_handler);
    signal(SIGTERM, tldk::signal_handler);

    // Pass all args to DPDK EAL
    std::vector<char*> eal_argv;
    eal_argv.push_back(argv[0]);
    for (int i = 1; i < argc; i++) {
        eal_argv.push_back(argv[i]);
    }
    eal_argv.push_back(nullptr);
    int eal_argc = (int)(eal_argv.size() - 1);

    // 1. Initialize DPDK
    if (!tldk::dpdk_init(eal_argc, eal_argv.data(), g_tc.port)) {
        fprintf(stderr, "[FATAL] DPDK init failed\n");
        return 1;
    }

    // 2. Create TLDK context (bind to server IP)
    if (!tldk::tldk_ctx_create(g_tc, cfg::SERVER_IP)) {
        fprintf(stderr, "[FATAL] TLDK context creation failed\n");
        return 1;
    }

    // 3. Create listening stream on message timing port (5030)
    constexpr uint16_t LISTEN_PORT = 5030;
    g_listen_stream = tldk::create_listen_stream(g_tc, cfg::SERVER_IP,
                                                  LISTEN_PORT);
    if (!g_listen_stream) {
        fprintf(stderr, "[FATAL] Could not create listen stream\n");
        return 1;
    }

    printf("[message_timing_server_tldk] listening on %s:%u\n",
           cfg::SERVER_IP, LISTEN_PORT);

    // 4. Main poll loop
    const crypto::Bytes key = bench_key();

    while (!tldk::g_stop.load(std::memory_order_relaxed)) {
        tldk::tldk_poll(g_tc);

        // Accept new connections
        struct tle_stream* accepted = tldk::accept_stream(g_tc, g_listen_stream);
        if (accepted) {
            ClientConn cc;
            cc.stream = accepted;
            g_clients.push_back(std::move(cc));
            printf("[CONN] Accepted client\n");
        }

        // Process all clients
        for (auto& cc : g_clients) {
            if (!cc.stream) continue;

            crypto::Bytes raw;
            if (!tldk::try_recv_message(cc.stream, cc.sbuf, raw))
                continue;

            uint64_t first_byte_tai_ns = mtbench::now_tai_ns();
            uint64_t first_byte_mono_ns = mtbench::now_mono_ns();

            mtbench::RequestFrame request;
            if (!mtbench::parse_request(raw, request)) {
                fprintf(stderr, "[WARN] parse_request failed\n");
                continue;
            }

            uint64_t decrypt_start_mono_ns = mtbench::now_mono_ns();
            uint64_t decrypt_start_tai_ns = mtbench::now_tai_ns();

            try {
                crypto::Bytes plaintext = crypto_offload::offload([&]{
                    return crypto::aes_gcm_decrypt(key, request.iv,
                                                   request.ciphertext,
                                                   request.aad);
                });
                (void)plaintext;
            } catch (...) {
                fprintf(stderr, "[WARN] decrypt failed seq=%lu\n",
                        (unsigned long)request.sequence);
                continue;
            }

            uint64_t decrypt_done_mono_ns = mtbench::now_mono_ns();
            uint64_t decrypt_done_tai_ns = mtbench::now_tai_ns();

            mtbench::AckFrame ack;
            ack.sequence = request.sequence;
            ack.server_first_byte_tai_ns = first_byte_tai_ns;
            ack.server_frame_done_tai_ns = first_byte_tai_ns;
            ack.server_decrypt_start_tai_ns = decrypt_start_tai_ns;
            ack.server_decrypt_done_tai_ns = decrypt_done_tai_ns;
            ack.receive_duration_ns = decrypt_start_mono_ns - first_byte_mono_ns;
            ack.decrypt_duration_ns = decrypt_done_mono_ns - decrypt_start_mono_ns;
            ack.status = 0;

            mtbench::Bytes response = mtbench::serialize_ack(ack);
            crypto::Bytes resp_crypto(response.begin(), response.end());
            if (!tldk::send_message(cc.stream, g_tc, resp_crypto)) {
                fprintf(stderr, "[WARN] send ACK failed seq=%lu\n",
                        (unsigned long)request.sequence);
            }
        }
    }

    // Cleanup
    printf("\n[SHUTDOWN] Cleaning up...\n");
    for (auto& cc : g_clients) {
        if (cc.stream) tle_tcp_stream_close(cc.stream);
    }
    if (g_listen_stream) tle_tcp_stream_close(g_listen_stream);
    if (g_tc.ctx) tle_ctx_destroy(g_tc.ctx);
    crypto_offload::shutdown();

    return 0;
}
