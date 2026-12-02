// ═══════════════════════════════════════════════════════════════════════════
//  PQC Handshake Benchmark — TLDK + DPDK
//
//  Benchmarks the PQC handshake using TLDK's lightweight TCP stack on
//  DPDK for full kernel bypass on the client side.
//
//  Uses a single persistent connection for all handshakes:
//    dpdk_init → tldk_ctx_create → connect → handshake × N → close
//
//  TLDK uses explicit polling (tldk_poll) — no OS event loop.
//  The main loop spin-polls TLDK while driving the handshake state machine.
//
//  Benchmark parameters are passed via environment variables:
//    BENCH_ITERATIONS  — number of measured iterations  [default: 100]
//    BENCH_WARMUP      — warmup iterations              [default: 5]
//    BENCH_OUTPUT      — CSV output file                [default: none]
//    BENCH_VERBOSE     — verbose output (0/1)           [default: 0]
//    BENCH_SERVER_IP   — server IP address              [default: 10.10.0.2]
//    BENCH_SERVER_PORT — server port                    [default: 5020]
//    BENCH_KEM_ALG     — KEM algorithm                  [default: Kyber768]
//    BENCH_SIG_ALG     — Signature algorithm            [default: Dilithium3]
//
//  Build:  make handshake_bench_tldk
//  Run:    sudo ./handshake_bench_tldk -l 0-1 -n 4 --allow=0000:02:00.1
// ═══════════════════════════════════════════════════════════════════════════

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#include <map>
#include <vector>
#include <chrono>
#include <stdexcept>
#include <memory>

#include "../tldk-dpdk/config.hpp"
#include "../tldk-dpdk/crypto.hpp"
#include "../tldk-dpdk/protocol.hpp"
#include "../tldk-dpdk/tldk_transport.hpp"

#include "bench_common.hpp"
#include "../../common/crypto_offload.hpp"

using bench::HandshakeResult;
using bench::CycleCounter;
using bench::PerfSnapshot;
using bench::now_ms;

// ═══════════════════════════════════════════════════════════════════════════
//  Globals
// ═══════════════════════════════════════════════════════════════════════════

static CycleCounter           g_cycles;
static bench::BenchConfig     g_bench;

static tldk::TldkContext      g_tc;
static struct tle_stream*     g_stream = nullptr;
static proto::StreamBuffer    g_sbuf;

// Iteration state
static int    g_iter       = 0;
static int    g_total_iter = 0;
static int    g_failures   = 0;
static std::vector<HandshakeResult> g_results;

// Handshake context preserved between phases
static crypto::DilithiumSig* g_signer_ptr   = nullptr;
static crypto::KyberKEM*     g_kem_ptr       = nullptr;
static crypto::Bytes         g_lt_pk;
static crypto::Bytes         g_lt_sk;
static std::string           g_server_ip;
static uint16_t              g_server_port;

// ═══════════════════════════════════════════════════════════════════════════
//  Single handshake iteration (blocking — spin-polls TLDK internally)
// ═══════════════════════════════════════════════════════════════════════════

static bool run_one_handshake(HandshakeResult& cur) {
    cur = {};
    cur.mode = "tldk";
    g_sbuf = proto::StreamBuffer{};

    PerfSnapshot snap_start = bench::take_snapshot(g_cycles);

    // ── Crypto init ──────────────────────────────────────────────────
    uint64_t c0 = g_cycles.read();
    double   t0 = now_ms();

    static std::unique_ptr<crypto::KyberKEM> kem;
    static std::unique_ptr<crypto::DilithiumSig> signer;
    static bool keys_init = false;
    if (!keys_init) {
        kem = std::make_unique<crypto::KyberKEM>(g_bench.kem_algorithm);
        signer = std::make_unique<crypto::DilithiumSig>(g_bench.sig_algorithm);
        g_kem_ptr    = kem.get();
        g_signer_ptr = signer.get();
        auto lt_kp = crypto_offload::offload([&]{ return signer->gen_keypair(); });
        g_lt_pk = lt_kp.pk;
        g_lt_sk = lt_kp.sk;
        keys_init = true;
    }

    cur.crypto_init_ms  = now_ms() - t0;
    cur.crypto_init_cyc = g_cycles.read() - c0;

    // tcp_connect is 0 for persistent connection
    cur.tcp_connect_ms  = 0;
    cur.tcp_connect_cyc = 0;

    // ── KEM keygen ───────────────────────────────────────────────────
    c0 = g_cycles.read();
    t0 = now_ms();

    auto kem_kp = crypto_offload::offload([&]{ return g_kem_ptr->gen_keypair(); });
    auto client_kem_pk = kem_kp.pk;
    crypto::Bytes client_kem_sk = kem_kp.sk;

    cur.kem_keygen_ms  = now_ms() - t0;
    cur.kem_keygen_cyc = g_cycles.read() - c0;

    crypto::Bytes client_nonce = crypto::random_bytes(32);
    char cid[64];
    snprintf(cid, sizeof(cid), "bench-%d", g_iter);

    // ── ClientHello sign ─────────────────────────────────────────────
    c0 = g_cycles.read();
    t0 = now_ms();

    crypto::Bytes h1_input;
    {
        auto prefix = crypto::to_bytes("C-hello||");
        auto ver    = crypto::to_bytes("1");
        auto suite  = crypto::to_bytes(g_bench.algorithm_suite_id);
        h1_input.insert(h1_input.end(), prefix.begin(), prefix.end());
        h1_input.insert(h1_input.end(), ver.begin(), ver.end());
        h1_input.insert(h1_input.end(), suite.begin(), suite.end());
        h1_input.insert(h1_input.end(), client_nonce.begin(), client_nonce.end());
        h1_input.insert(h1_input.end(), client_kem_pk.begin(), client_kem_pk.end());
        h1_input.insert(h1_input.end(), g_lt_pk.begin(), g_lt_pk.end());
    }
    crypto::Bytes h1 = crypto::shake256(h1_input, 64);
    crypto::Bytes sig_c1 = crypto_offload::offload([&]{ return g_signer_ptr->sign(g_lt_sk, h1); });

    std::map<std::string, std::string> ch_map;
    ch_map["msg_type"]      = "CLIENT_HELLO";
    ch_map["version"]       = "1";
    ch_map["alg_suite_id"]  = g_bench.algorithm_suite_id;
    ch_map["client_id"]     = cid;
    ch_map["client_nonce"]  = crypto::to_hex(client_nonce);
    ch_map["client_kem_pk"] = crypto::to_hex(client_kem_pk);
    ch_map["client_cert"]   = crypto::to_hex(g_lt_pk);
    ch_map["sig_c1"]        = crypto::to_hex(sig_c1);

    crypto::Bytes ch_serialized = proto::canonical_serialize(ch_map);

    cur.client_hello_sign_ms  = now_ms() - t0;
    cur.client_hello_sign_cyc = g_cycles.read() - c0;

    // ── Send ClientHello ─────────────────────────────────────────────
    c0 = g_cycles.read();
    t0 = now_ms();

    if (!tldk::send_message(g_stream, g_tc, ch_serialized, true)) {
        fprintf(stderr, "[TLDK] Failed to send ClientHello\n");
        return false;
    }

    cur.client_hello_send_ms  = now_ms() - t0;
    cur.client_hello_send_cyc = g_cycles.read() - c0;

    if (g_bench.verbose)
        fprintf(stderr, "  [bench-%d] sent ClientHello (%zu bytes)\n",
                g_iter, ch_serialized.size());

    // ── Recv ServerHello ─────────────────────────────────────────────
    c0 = g_cycles.read();
    t0 = now_ms();

    crypto::Bytes sh_raw = tldk::recv_message_blocking(g_stream, g_tc, g_sbuf, 30.0);
    if (sh_raw.empty()) {
        fprintf(stderr, "[TLDK] Timeout waiting for ServerHello\n");
        return false;
    }

    cur.server_hello_recv_ms  = now_ms() - t0;
    cur.server_hello_recv_cyc = g_cycles.read() - c0;

    // ── Verify ServerHello ───────────────────────────────────────────
    c0 = g_cycles.read();
    t0 = now_ms();

    nlohmann::json sh = nlohmann::json::parse(
        std::string(sh_raw.begin(), sh_raw.end()));

    crypto::Bytes server_nonce  = crypto::from_hex(sh.value("server_nonce", ""));
    crypto::Bytes server_kem_pk = crypto::from_hex(sh.value("server_kem_pk", ""));
    crypto::Bytes server_cert   = crypto::from_hex(sh.value("server_cert", ""));
    crypto::Bytes sig_s1        = crypto::from_hex(sh.value("sig_s1", ""));

    crypto::Bytes h2_input;
    {
        auto prefix = crypto::to_bytes("S-hello||");
        auto ver    = crypto::to_bytes(sh.value("version", "1"));
        auto suite  = crypto::to_bytes(sh.value("alg_suite_id", ""));
        h2_input.insert(h2_input.end(), prefix.begin(), prefix.end());
        h2_input.insert(h2_input.end(), ver.begin(), ver.end());
        h2_input.insert(h2_input.end(), suite.begin(), suite.end());
        h2_input.insert(h2_input.end(), server_nonce.begin(), server_nonce.end());
        h2_input.insert(h2_input.end(), server_kem_pk.begin(), server_kem_pk.end());
        h2_input.insert(h2_input.end(), ch_serialized.begin(), ch_serialized.end());
    }
    crypto::Bytes h2 = crypto::shake256(h2_input, 64);

    crypto::DilithiumSig verifier(g_bench.sig_algorithm);
    bool sh_ok = crypto_offload::offload([&]{ return verifier.verify(server_cert, h2, sig_s1); });
    if (!sh_ok) {
        fprintf(stderr, "[TLDK] ServerHello signature INVALID on iter %d\n", g_iter);
        return false;
    }

    cur.server_hello_verify_ms  = now_ms() - t0;
    cur.server_hello_verify_cyc = g_cycles.read() - c0;

    // Transcript = CH || SH
    crypto::Bytes transcript = ch_serialized;
    transcript.insert(transcript.end(), sh_raw.begin(), sh_raw.end());

    // ── Client KEM encapsulation ─────────────────────────────────────
    c0 = g_cycles.read();
    t0 = now_ms();

    auto encap_res = crypto_offload::offload([&]{ return g_kem_ptr->encapsulate(server_kem_pk); });
    auto ct_c = encap_res.ct;
    auto ss_C = encap_res.ss;
    (void)ss_C;

    cur.client_kem_encap_ms  = now_ms() - t0;
    cur.client_kem_encap_cyc = g_cycles.read() - c0;

    // ── ClientKEM sign ───────────────────────────────────────────────
    c0 = g_cycles.read();
    t0 = now_ms();

    crypto::Bytes h3_input;
    {
        auto prefix = crypto::to_bytes("C-kem||");
        h3_input.insert(h3_input.end(), prefix.begin(), prefix.end());
        h3_input.insert(h3_input.end(), ct_c.begin(), ct_c.end());
        h3_input.insert(h3_input.end(), transcript.begin(), transcript.end());
    }
    crypto::Bytes h3 = crypto::shake256(h3_input, 64);
    crypto::Bytes sig_c2 = crypto_offload::offload([&]{ return g_signer_ptr->sign(g_lt_sk, h3); });

    std::map<std::string, std::string> ckem_map;
    ckem_map["msg_type"] = "CLIENT_KEM";
    ckem_map["ct_c"]     = crypto::to_hex(ct_c);
    ckem_map["sig_c2"]   = crypto::to_hex(sig_c2);

    auto ckem_serialized = proto::canonical_serialize(ckem_map);

    cur.client_kem_sign_ms  = now_ms() - t0;
    cur.client_kem_sign_cyc = g_cycles.read() - c0;

    // ── Send ClientKEM ───────────────────────────────────────────────
    c0 = g_cycles.read();
    t0 = now_ms();

    if (!tldk::send_message(g_stream, g_tc, ckem_serialized, true)) {
        fprintf(stderr, "[TLDK] Failed to send ClientKEM\n");
        return false;
    }

    cur.client_kem_send_ms  = now_ms() - t0;
    cur.client_kem_send_cyc = g_cycles.read() - c0;

    if (g_bench.verbose)
        fprintf(stderr, "  [bench-%d] sent ClientKEM (%zu bytes)\n",
                g_iter, ckem_serialized.size());

    transcript.insert(transcript.end(),
                      ckem_serialized.begin(), ckem_serialized.end());

    // ── Recv ServerKEM ───────────────────────────────────────────────
    c0 = g_cycles.read();
    t0 = now_ms();

    crypto::Bytes skem_raw = tldk::recv_message_blocking(g_stream, g_tc, g_sbuf, 30.0);
    if (skem_raw.empty()) {
        fprintf(stderr, "[TLDK] Timeout waiting for ServerKEM\n");
        return false;
    }

    cur.server_kem_recv_ms  = now_ms() - t0;
    cur.server_kem_recv_cyc = g_cycles.read() - c0;

    // ── Verify ServerKEM ─────────────────────────────────────────────
    c0 = g_cycles.read();
    t0 = now_ms();

    nlohmann::json sk_j = nlohmann::json::parse(
        std::string(skem_raw.begin(), skem_raw.end()));

    crypto::Bytes ct_s   = crypto::from_hex(sk_j.value("ct_s", ""));
    crypto::Bytes sig_s2 = crypto::from_hex(sk_j.value("sig_s2", ""));

    crypto::Bytes h4_input;
    {
        auto prefix = crypto::to_bytes("S-kem||");
        h4_input.insert(h4_input.end(), prefix.begin(), prefix.end());
        h4_input.insert(h4_input.end(), ct_s.begin(), ct_s.end());
        h4_input.insert(h4_input.end(), transcript.begin(), transcript.end());
    }
    crypto::Bytes h4 = crypto::shake256(h4_input, 64);

    bool sk_ok = crypto_offload::offload([&]{ return verifier.verify(server_cert, h4, sig_s2); });
    if (!sk_ok) {
        fprintf(stderr, "[TLDK] ServerKEM signature INVALID on iter %d\n", g_iter);
        return false;
    }

    cur.server_kem_verify_ms  = now_ms() - t0;
    cur.server_kem_verify_cyc = g_cycles.read() - c0;

    // ── KEM decapsulate ──────────────────────────────────────────────
    c0 = g_cycles.read();
    t0 = now_ms();

    crypto::Bytes ss_S = crypto_offload::offload([&]{ return g_kem_ptr->decapsulate(ct_s, client_kem_sk); });
    (void)ss_S;

    cur.client_kem_decap_ms  = now_ms() - t0;
    cur.client_kem_decap_cyc = g_cycles.read() - c0;

    transcript.insert(transcript.end(), skem_raw.begin(), skem_raw.end());

    // ── Key derivation ───────────────────────────────────────────────
    c0 = g_cycles.read();
    t0 = now_ms();

    crypto::Bytes dummy_ss = crypto::random_bytes(32);
    auto keys = crypto_offload::offload([&]{ return crypto::derive_session_keys(dummy_ss, ss_S, transcript); });
    (void)keys;

    cur.key_derivation_ms  = now_ms() - t0;
    cur.key_derivation_cyc = g_cycles.read() - c0;

    // Compute totals and perf
    PerfSnapshot snap_end = bench::take_snapshot(g_cycles);
    cur.compute_totals();
    cur.compute_perf(snap_start, snap_end);

    return true;
}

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

int main(int argc, char* argv[]) {
    srand((unsigned)time(nullptr));

    g_bench = bench::config_from_env();
    g_server_ip   = g_bench.server_ip;
    g_server_port = g_bench.server_port;
    g_total_iter  = g_bench.warmup + g_bench.iterations;
    g_results.reserve(g_bench.iterations);

    printf("======================================================================\n");
    printf("  PQC Handshake Benchmark (C++) — TLDK + DPDK\n");
    printf("======================================================================\n");
    printf("  Server:      %s:%u\n", g_server_ip.c_str(), g_server_port);
    printf("  Mode:        tldk (persistent connection)\n");
    printf("  Iterations:  %d\n", g_bench.iterations);
    printf("  Warmup:      %d\n", g_bench.warmup);
    printf("  Verbose:     %s\n", g_bench.verbose ? "yes" : "no");
    printf("  KEM:         %s\n", g_bench.kem_algorithm.c_str());
    printf("  SIG:         %s\n", g_bench.sig_algorithm.c_str());
    printf("  Suite ID:    %s\n", g_bench.algorithm_suite_id.c_str());
    printf("  CPU cycles:  %s\n", g_cycles.available() ? "available" : "unavailable");
    printf("\n");

    signal(SIGINT,  tldk::signal_handler);
    signal(SIGTERM, tldk::signal_handler);

    // Parse app-level args before passing rest to DPDK EAL
    std::vector<char*> eal_argv;
    eal_argv.push_back(argv[0]);
    for (int i = 1; i < argc; i++) {
        eal_argv.push_back(argv[i]);
    }
    eal_argv.push_back(nullptr);
    int eal_argc = (int)(eal_argv.size() - 1);

    crypto_offload::parse_args(argc, argv);

    // 1. Initialize DPDK
    printf("[INIT] Initializing DPDK + TLDK...\n");
    if (!tldk::dpdk_init(eal_argc, eal_argv.data(), g_tc.port)) {
        fprintf(stderr, "[FATAL] DPDK init failed\n");
        return 1;
    }

    // 2. Create TLDK context (bind to client IP)
    if (!tldk::tldk_ctx_create(g_tc, cfg::CLIENT_IP)) {
        fprintf(stderr, "[FATAL] TLDK context creation failed\n");
        return 1;
    }

    // 3. Create connection stream
    printf("[INIT] Connecting to %s:%u...\n", g_server_ip.c_str(), g_server_port);
    g_stream = tldk::create_connect_stream(g_tc, cfg::CLIENT_IP,
                                            g_server_ip.c_str(), g_server_port);
    if (!g_stream) {
        fprintf(stderr, "[FATAL] Failed to create connect stream\n");
        return 1;
    }

    // 4. Wait for TCP connection to establish
    if (!wait_for_connect(30.0)) {
        fprintf(stderr, "[FATAL] TCP connection failed\n");
        return 1;
    }
    printf("[INIT] Connected to %s:%u\n\n", g_server_ip.c_str(), g_server_port);

    // 5. Run benchmark iterations
    printf("Warming up (%d iterations)...\n", g_bench.warmup);

    for (g_iter = 0; g_iter < g_total_iter && !tldk::g_stop.load(); g_iter++) {
        if (g_iter == g_bench.warmup)
            printf("Running %d measured iterations...\n", g_bench.iterations);

        HandshakeResult cur;
        bool ok = run_one_handshake(cur);

        if (!ok) {
            g_failures++;
        }

        // Record result (skip warmup iterations)
        if (g_iter >= g_bench.warmup) {
            g_results.push_back(cur);
        }

        if ((g_iter - g_bench.warmup) > 0 &&
            (g_iter - g_bench.warmup) % 10 == 0)
            printf("  %d/%d completed\n",
                   g_iter - g_bench.warmup, g_bench.iterations);
    }

    // 6. Print results
    printf("\n");
    bench::print_results("TLDK + DPDK (kernel bypass client)",
                         g_results, g_bench.iterations, g_failures,
                         g_cycles.available(), g_bench.output);

    // 7. Cleanup
    if (g_stream) tle_tcp_stream_close(g_stream);
    if (g_tc.ctx) tle_ctx_destroy(g_tc.ctx);
    crypto_offload::shutdown();

    return 0;
}
