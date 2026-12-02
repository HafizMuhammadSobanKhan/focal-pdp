// ═══════════════════════════════════════════════════════════════════════════
//  Message Timing Benchmark — TLDK + DPDK (client)
//
//  Measures per-message encrypt → send → receive → decrypt → roundtrip
//  latencies using TLDK's lightweight TCP on DPDK for kernel bypass.
//
//  TLDK requires explicit polling (tldk_poll) — the main loop spin-polls
//  while driving each request/ack cycle sequentially.
//
//  Build:  make message_timing_bench_tldk
//  Run:    sudo ./message_timing_bench_tldk -l 0-1 -n 4 --allow=0000:02:00.1
// ═══════════════════════════════════════════════════════════════════════════

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

#include "../tldk-dpdk/config.hpp"
#include "../tldk-dpdk/crypto.hpp"
#include "../tldk-dpdk/protocol.hpp"
#include "../tldk-dpdk/tldk_transport.hpp"
#include "message_timing_common.hpp"
#include "../../common/crypto_offload.hpp"

// ═══════════════════════════════════════════════════════════════════════════
//  Helpers
// ═══════════════════════════════════════════════════════════════════════════

static crypto::Bytes bench_key() {
    if (const char* hex = std::getenv("MSG_BENCH_KEY_HEX"))
        return crypto::from_hex(hex);
    return crypto::shake256(crypto::to_bytes("message-timing-benchmark-key"), 32);
}

static crypto::Bytes make_aad(uint64_t sequence) {
    crypto::Bytes aad = crypto::to_bytes("msg-bench||");
    for (int shift = 56; shift >= 0; shift -= 8)
        aad.push_back(static_cast<uint8_t>((sequence >> shift) & 0xff));
    return aad;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Globals
// ═══════════════════════════════════════════════════════════════════════════

static mtbench::BenchConfig g_cfg;
static tldk::TldkContext    g_tc;
static struct tle_stream*   g_stream = nullptr;
static proto::StreamBuffer  g_sbuf;

static int g_step = 0;
static int g_failures = 0;
static std::vector<mtbench::MessageResult> g_results;

// ═══════════════════════════════════════════════════════════════════════════
//  Wait for TLDK TCP connection to establish
// ═══════════════════════════════════════════════════════════════════════════

static bool wait_for_connect(double timeout_sec = 30.0) {
    auto deadline = std::chrono::steady_clock::now() +
                    std::chrono::duration<double>(timeout_sec);

    // Drop stale events before waiting for this connect attempt.
    {
        const void* evd[64];
        while (tle_evq_get(g_tc.txeq, evd, 64) > 0) {}
        while (tle_evq_get(g_tc.ereq, evd, 64) > 0) {}
    }

    while (!tldk::g_stop.load(std::memory_order_relaxed)) {
        tldk::tldk_poll(g_tc);

        const void* evd[64];

        // Any stream error event means connect failed.
        int32_t nerr = tle_evq_get(g_tc.ereq, evd, 64);
        if (nerr > 0) {
            fprintf(stderr, "[TLDK] Connection failed (error event)\n");
            return false;
        }

        // TX event is raised when SYN_SENT transitions to ESTABLISHED.
        int32_t ntx = tle_evq_get(g_tc.txeq, evd, 64);
        if (ntx > 0) {
            return true;
        }

        if (std::chrono::steady_clock::now() >= deadline) {
            fprintf(stderr, "[TLDK] Connection timeout\n");
            return false;
        }
    }
    return false;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Main
// ═══════════════════════════════════════════════════════════════════════════

int main(int argc, char** argv) {
    srand((unsigned)time(nullptr));

    crypto_offload::parse_args(argc, argv);
    g_cfg = mtbench::config_from_env();
    g_results.reserve(g_cfg.iterations);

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

    // 2. Create TLDK context (bind to client IP)
    if (!tldk::tldk_ctx_create(g_tc, cfg::CLIENT_IP)) {
        fprintf(stderr, "[FATAL] TLDK context creation failed\n");
        return 1;
    }

    // 3. Connect to server
    printf("[INIT] Connecting to %s:%u...\n",
           g_cfg.server_ip.c_str(), g_cfg.server_port);
    g_stream = tldk::create_connect_stream(g_tc, cfg::CLIENT_IP,
                                            g_cfg.server_ip.c_str(),
                                            g_cfg.server_port);
    if (!g_stream) {
        fprintf(stderr, "[FATAL] Failed to create connect stream\n");
        return 1;
    }

    // 4. Wait for TCP connection
    if (!wait_for_connect(30.0)) {
        fprintf(stderr, "[FATAL] TCP connection failed\n");
        return 1;
    }
    printf("[INIT] Connected to %s:%u\n\n",
           g_cfg.server_ip.c_str(), g_cfg.server_port);

    // 5. Run benchmark iterations
    const int total = g_cfg.warmup + g_cfg.iterations;
    const crypto::Bytes key = bench_key();

    for (g_step = 0; g_step < total && !tldk::g_stop.load(); g_step++) {
        try {
            uint64_t sequence = static_cast<uint64_t>(g_step);
            uint64_t roundtrip_start = mtbench::now_mono_ns();

            // Encrypt
            crypto::Bytes plaintext = crypto::random_bytes(
                static_cast<size_t>(g_cfg.payload_size));
            crypto::Bytes iv  = crypto::random_bytes(12);
            crypto::Bytes aad = make_aad(sequence);

            uint64_t encrypt_start = mtbench::now_mono_ns();
            crypto::Bytes ciphertext = crypto_offload::offload([&]{
                return crypto::aes_gcm_encrypt(key, iv, plaintext, aad);
            });
            uint64_t encrypt_end = mtbench::now_mono_ns();

            // Build and send request
            mtbench::RequestFrame request;
            request.sequence = sequence;
            request.iv = {iv.begin(), iv.end()};
            request.aad = {aad.begin(), aad.end()};
            request.ciphertext = {ciphertext.begin(), ciphertext.end()};

            mtbench::Bytes payload = mtbench::serialize_request(request);

            uint64_t send_start = mtbench::now_mono_ns();
            crypto::Bytes payload_crypto(payload.begin(), payload.end());
            if (!tldk::send_message(g_stream, g_tc, payload_crypto)) {
                throw std::runtime_error("TLDK send failed");
            }
            uint64_t send_end = mtbench::now_mono_ns();

            uint32_t request_wire_bytes =
                static_cast<uint32_t>(mtbench::kFramePrefixBytes + payload.size());

            // Receive ACK (blocking spin-poll)
            crypto::Bytes raw = tldk::recv_message_blocking(
                g_stream, g_tc, g_sbuf, 30.0);
            if (raw.empty()) {
                throw std::runtime_error("TLDK recv timeout");
            }
            uint64_t roundtrip_end = mtbench::now_mono_ns();

            mtbench::AckFrame ack;
            if (!mtbench::parse_ack(raw, ack)) {
                throw std::runtime_error("ACK parse failure");
            }

            uint32_t response_wire_bytes =
                static_cast<uint32_t>(mtbench::kFramePrefixBytes + raw.size());

            // Record result (skip warmup)
            if (g_step >= g_cfg.warmup) {
                mtbench::MessageResult result;
                result.sequence = sequence;
                result.payload_size = g_cfg.payload_size;
                result.encrypt_ns = encrypt_end - encrypt_start;
                result.send_ns = send_end - send_start;
                result.receive_ns = ack.receive_duration_ns;
                result.decrypt_ns = ack.decrypt_duration_ns;
                result.roundtrip_ns = roundtrip_end - roundtrip_start;
                result.request_wire_bytes = request_wire_bytes;
                result.response_wire_bytes = response_wire_bytes;
                result.mode = "tldk";
                g_results.push_back(std::move(result));
            }
        } catch (const std::exception& ex) {
            g_failures++;
            fprintf(stderr, "[TLDK] Iteration %d failed: %s\n", g_step, ex.what());
        }
    }

    // 6. Print results
    mtbench::print_summary("Message Timing Benchmark - TLDK + DPDK",
                           g_results, g_failures, g_cfg.output);

    // 7. Cleanup
    if (g_stream) tle_tcp_stream_close(g_stream);
    if (g_tc.ctx) tle_ctx_destroy(g_tc.ctx);
    crypto_offload::shutdown();

    return (g_failures == g_cfg.iterations) ? 1 : 0;
}
