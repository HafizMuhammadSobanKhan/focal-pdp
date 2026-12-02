// ═══════════════════════════════════════════════════════════════════════════
//  PQC Handshake Benchmark — F-Stack + DPDK
//
//  Benchmarks the PQC handshake using F-Stack's FreeBSD TCP stack on
//  DPDK for full kernel bypass on the client side.
//
//  Uses a single persistent connection for all handshakes:
//    connect → handshake → handshake → ... → disconnect
//
//  F-Stack uses ff_run() which calls our event-loop callback repeatedly.
//  The handshake is implemented as a state machine driven by epoll events.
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
//  Build:  make handshake_bench_fstack
//  Run:    sudo ./handshake_bench_fstack --conf config_client.ini
//              --proc-type=primary --proc-id=0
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

#include "../fstack-dpdk/config.hpp"
#include "../fstack-dpdk/crypto.hpp"
#include "../fstack-dpdk/protocol.hpp"
#include "../fstack-dpdk/fstack_transport.hpp"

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

static int    g_sock_fd   = -1;
static int    g_epoll_fd  = -1;
static proto::StreamBuffer    g_sbuf;

// Iteration state
static int    g_iter       = 0;
static int    g_total_iter = 0;   // warmup + measured
static int    g_failures   = 0;
static std::vector<HandshakeResult> g_results;

// Current handshake timing
static HandshakeResult  g_cur;
static PerfSnapshot     g_snap_start;

// Handshake context preserved between event-loop calls
static crypto::DilithiumSig* g_signer_ptr   = nullptr;
static crypto::KyberKEM*     g_kem_ptr       = nullptr;
static crypto::Bytes         g_lt_pk;
static crypto::Bytes         g_lt_sk;
static crypto::Bytes         g_client_kem_sk;
static crypto::Bytes         g_ch_serialized;
static crypto::Bytes         g_transcript;
static crypto::Bytes         g_server_cert;
static std::string           g_server_ip;
static uint16_t              g_server_port;

// Recv timing start (set after send, measured at recv)
static double   g_recv_wait_start_ms = 0;
static uint64_t g_recv_wait_start_cyc = 0;

// Connection state
static bool g_connected = false;  // true once persistent connection is up

// ═══════════════════════════════════════════════════════════════════════════
//  State machine
// ═══════════════════════════════════════════════════════════════════════════

enum Phase {
    PHASE_CONNECT,          // Initial connect (once)
    PHASE_WAIT_CONNECT,     // Waiting for connect to complete
    PHASE_START_ITER,       // Start a new handshake iteration
    PHASE_CH_SENT,          // ClientHello sent, waiting ServerHello
    PHASE_CKEM_SENT,        // ClientKEM sent, waiting ServerKEM
    PHASE_ALL_DONE,
};
static Phase g_phase = PHASE_CONNECT;

// ═══════════════════════════════════════════════════════════════════════════
//  Connect once at startup
// ═══════════════════════════════════════════════════════════════════════════

static void begin_connect() {
    g_sock_fd = ff_socket(AF_INET, SOCK_STREAM, 0);
    if (g_sock_fd < 0) {
        fprintf(stderr, "[FSTACK] ff_socket failed: %s\n", strerror(errno));
        exit(1);
    }
    fstack::tune_socket(g_sock_fd);

    fstack::add_static_arp(g_server_ip.c_str(), cfg::SERVER_MAC);

    struct sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(g_server_port);
    addr.sin_addr.s_addr = inet_addr(g_server_ip.c_str());

    int ret = ff_connect(g_sock_fd, (struct linux_sockaddr*)&addr, sizeof(addr));
    if (ret < 0 && errno != EINPROGRESS) {
        fprintf(stderr, "[FSTACK] ff_connect failed: %s\n", strerror(errno));
        exit(1);
    }

    struct epoll_event ev = {};
    ev.events  = EPOLLOUT;
    ev.data.fd = g_sock_fd;
    ff_epoll_ctl(g_epoll_fd, EPOLL_CTL_ADD, g_sock_fd, &ev);

    g_phase = PHASE_WAIT_CONNECT;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Start a new handshake iteration (on persistent connection)
// ═══════════════════════════════════════════════════════════════════════════

static void start_iteration() {
    g_cur = {};
    g_cur.mode = "fstack";
    g_sbuf = proto::StreamBuffer{};

    g_snap_start = bench::take_snapshot(g_cycles);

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

    g_cur.crypto_init_ms  = now_ms() - t0;
    g_cur.crypto_init_cyc = g_cycles.read() - c0;

    // tcp_connect is 0 for persistent connection
    g_cur.tcp_connect_ms  = 0;
    g_cur.tcp_connect_cyc = 0;

    // ── KEM keygen ───────────────────────────────────────────────────
    c0 = g_cycles.read();
    t0 = now_ms();

    auto kem_kp = crypto_offload::offload([&]{ return g_kem_ptr->gen_keypair(); });
    auto client_kem_pk = kem_kp.pk;
    g_client_kem_sk = kem_kp.sk;

    g_cur.kem_keygen_ms  = now_ms() - t0;
    g_cur.kem_keygen_cyc = g_cycles.read() - c0;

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

    g_ch_serialized = proto::canonical_serialize(ch_map);

    g_cur.client_hello_sign_ms  = now_ms() - t0;
    g_cur.client_hello_sign_cyc = g_cycles.read() - c0;

    // ── Send ClientHello ─────────────────────────────────────────────
    c0 = g_cycles.read();
    t0 = now_ms();

    fstack::send_message(g_sock_fd, g_ch_serialized);

    g_cur.client_hello_send_ms  = now_ms() - t0;
    g_cur.client_hello_send_cyc = g_cycles.read() - c0;

    if (g_bench.verbose)
        fprintf(stderr, "  [bench-%d] sent ClientHello (%zu bytes)\n",
                g_iter, g_ch_serialized.size());

    // Start recv timing
    g_recv_wait_start_ms  = now_ms();
    g_recv_wait_start_cyc = g_cycles.read();

    g_phase = PHASE_CH_SENT;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Handle ServerHello: verify, encap, sign, send ClientKEM
// ═══════════════════════════════════════════════════════════════════════════

static void on_server_hello(const crypto::Bytes& sh_raw) {
    g_cur.server_hello_recv_ms  = now_ms() - g_recv_wait_start_ms;
    g_cur.server_hello_recv_cyc = g_cycles.read() - g_recv_wait_start_cyc;

    // ── Verify ServerHello ───────────────────────────────────────────
    uint64_t c0 = g_cycles.read();
    double   t0 = now_ms();

    nlohmann::json sh = nlohmann::json::parse(
        std::string(sh_raw.begin(), sh_raw.end()));

    crypto::Bytes server_nonce  = crypto::from_hex(sh.value("server_nonce", ""));
    crypto::Bytes server_kem_pk = crypto::from_hex(sh.value("server_kem_pk", ""));
    g_server_cert               = crypto::from_hex(sh.value("server_cert", ""));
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
        h2_input.insert(h2_input.end(), g_ch_serialized.begin(), g_ch_serialized.end());
    }
    crypto::Bytes h2 = crypto::shake256(h2_input, 64);

    crypto::DilithiumSig verifier(g_bench.sig_algorithm);
    bool sh_ok = crypto_offload::offload([&]{ return verifier.verify(g_server_cert, h2, sig_s1); });
    if (!sh_ok) {
        fprintf(stderr, "[FSTACK] Server signature INVALID on iter %d\n", g_iter);
        g_failures++;
        g_iter++;
        g_phase = (g_iter >= g_total_iter) ? PHASE_ALL_DONE : PHASE_START_ITER;
        return;
    }

    g_cur.server_hello_verify_ms  = now_ms() - t0;
    g_cur.server_hello_verify_cyc = g_cycles.read() - c0;

    // Transcript = CH || SH
    g_transcript = g_ch_serialized;
    g_transcript.insert(g_transcript.end(), sh_raw.begin(), sh_raw.end());

    {
        // ── Client KEM encapsulation ─────────────────────────────────
        c0 = g_cycles.read();
        t0 = now_ms();

        auto encap_res = crypto_offload::offload([&]{ return g_kem_ptr->encapsulate(server_kem_pk); });
        auto ct_c = encap_res.ct;
        auto ss_C = encap_res.ss;
        (void)ss_C; // used for key derivation after ServerKEM

        g_cur.client_kem_encap_ms  = now_ms() - t0;
        g_cur.client_kem_encap_cyc = g_cycles.read() - c0;

        // ── ClientKEM sign ───────────────────────────────────────────
        c0 = g_cycles.read();
        t0 = now_ms();

        crypto::Bytes h3_input;
        {
            auto prefix = crypto::to_bytes("C-kem||");
            h3_input.insert(h3_input.end(), prefix.begin(), prefix.end());
            h3_input.insert(h3_input.end(), ct_c.begin(), ct_c.end());
            h3_input.insert(h3_input.end(), g_transcript.begin(), g_transcript.end());
        }
        crypto::Bytes h3 = crypto::shake256(h3_input, 64);
        crypto::Bytes sig_c2 = crypto_offload::offload([&]{ return g_signer_ptr->sign(g_lt_sk, h3); });

        std::map<std::string, std::string> ckem_map;
        ckem_map["msg_type"] = "CLIENT_KEM";
        ckem_map["ct_c"]     = crypto::to_hex(ct_c);
        ckem_map["sig_c2"]   = crypto::to_hex(sig_c2);

        auto ckem_serialized = proto::canonical_serialize(ckem_map);

        g_cur.client_kem_sign_ms  = now_ms() - t0;
        g_cur.client_kem_sign_cyc = g_cycles.read() - c0;

        // ── Send ClientKEM ───────────────────────────────────────────
        c0 = g_cycles.read();
        t0 = now_ms();

        fstack::send_message(g_sock_fd, ckem_serialized);

        g_cur.client_kem_send_ms  = now_ms() - t0;
        g_cur.client_kem_send_cyc = g_cycles.read() - c0;

        if (g_bench.verbose)
            fprintf(stderr, "  [bench-%d] sent ClientKEM (%zu bytes)\n",
                    g_iter, ckem_serialized.size());

        g_transcript.insert(g_transcript.end(),
                            ckem_serialized.begin(), ckem_serialized.end());

        // Start recv timing for ServerKEM
        g_recv_wait_start_ms  = now_ms();
        g_recv_wait_start_cyc = g_cycles.read();

        g_phase = PHASE_CKEM_SENT;
        return;
    }
}

// ═══════════════════════════════════════════════════════════════════════════
//  Handle ServerKEM: verify, decap, key derivation, finish iteration
// ═══════════════════════════════════════════════════════════════════════════

static void on_server_kem(const crypto::Bytes& skem_raw) {
    g_cur.server_kem_recv_ms  = now_ms() - g_recv_wait_start_ms;
    g_cur.server_kem_recv_cyc = g_cycles.read() - g_recv_wait_start_cyc;

    // ── Verify ServerKEM ─────────────────────────────────────────────
    uint64_t c0 = g_cycles.read();
    double   t0 = now_ms();

    nlohmann::json sk_j = nlohmann::json::parse(
        std::string(skem_raw.begin(), skem_raw.end()));

    crypto::Bytes ct_s   = crypto::from_hex(sk_j.value("ct_s", ""));
    crypto::Bytes sig_s2 = crypto::from_hex(sk_j.value("sig_s2", ""));

    crypto::Bytes h4_input;
    {
        auto prefix = crypto::to_bytes("S-kem||");
        h4_input.insert(h4_input.end(), prefix.begin(), prefix.end());
        h4_input.insert(h4_input.end(), ct_s.begin(), ct_s.end());
        h4_input.insert(h4_input.end(), g_transcript.begin(), g_transcript.end());
    }
    crypto::Bytes h4 = crypto::shake256(h4_input, 64);

    crypto::DilithiumSig verifier(g_bench.sig_algorithm);
    bool sk_ok = crypto_offload::offload([&]{ return verifier.verify(g_server_cert, h4, sig_s2); });
    if (!sk_ok) {
        fprintf(stderr, "[FSTACK] Server signature INVALID on ServerKEM, iter %d\n", g_iter);
        g_failures++;
        goto finish;
    }

    g_cur.server_kem_verify_ms  = now_ms() - t0;
    g_cur.server_kem_verify_cyc = g_cycles.read() - c0;

    {
        // ── KEM decapsulate ──────────────────────────────────────────
        c0 = g_cycles.read();
        t0 = now_ms();

        crypto::Bytes ss_S = crypto_offload::offload([&]{ return g_kem_ptr->decapsulate(ct_s, g_client_kem_sk); });
        (void)ss_S;

        g_cur.client_kem_decap_ms  = now_ms() - t0;
        g_cur.client_kem_decap_cyc = g_cycles.read() - c0;

        g_transcript.insert(g_transcript.end(), skem_raw.begin(), skem_raw.end());

        // ── Key derivation ───────────────────────────────────────────
        c0 = g_cycles.read();
        t0 = now_ms();

        crypto::Bytes dummy_ss = crypto::random_bytes(32);
        auto keys = crypto_offload::offload([&]{ return crypto::derive_session_keys(dummy_ss, ss_S, g_transcript); });
        (void)keys;

        g_cur.key_derivation_ms  = now_ms() - t0;
        g_cur.key_derivation_cyc = g_cycles.read() - c0;
    }

finish:
    // Compute totals and perf (do NOT close socket — persistent connection)
    PerfSnapshot snap_end = bench::take_snapshot(g_cycles);
    g_cur.compute_totals();
    g_cur.compute_perf(g_snap_start, snap_end);

    // Record result (skip warmup iterations)
    if (g_iter >= g_bench.warmup) {
        g_results.push_back(g_cur);
    }

    g_iter++;
    if ((g_iter - g_bench.warmup) > 0 && (g_iter - g_bench.warmup) % 10 == 0)
        printf("  %d/%d completed\n", g_iter - g_bench.warmup, g_bench.iterations);

    if (g_iter >= g_total_iter) {
        g_phase = PHASE_ALL_DONE;
    } else {
        g_phase = PHASE_START_ITER;
    }
}

// ═══════════════════════════════════════════════════════════════════════════
//  F-Stack event loop callback (called by ff_run)
// ═══════════════════════════════════════════════════════════════════════════

static int event_loop(void*) {
    switch (g_phase) {
    case PHASE_CONNECT:
        begin_connect();
        break;

    case PHASE_WAIT_CONNECT: {
        struct epoll_event events[16];
        int n = ff_epoll_wait(g_epoll_fd, events, 16, 0);
        for (int i = 0; i < n; i++) {
            if (events[i].data.fd == g_sock_fd &&
                (events[i].events & EPOLLOUT)) {
                g_connected = true;
                printf("Connected to %s:%u\n\n", g_server_ip.c_str(), g_server_port);
                printf("Warming up (%d iterations)...\n", g_bench.warmup);
                // Switch to EPOLLIN for recv
                struct epoll_event ev = {};
                ev.events  = EPOLLIN | EPOLLET;
                ev.data.fd = g_sock_fd;
                ff_epoll_ctl(g_epoll_fd, EPOLL_CTL_MOD, g_sock_fd, &ev);
                g_phase = PHASE_START_ITER;
            }
        }
        break;
    }

    case PHASE_START_ITER:
        start_iteration();
        break;

    case PHASE_CH_SENT: {
        struct epoll_event events[16];
        int n = ff_epoll_wait(g_epoll_fd, events, 16, 0);
        for (int i = 0; i < n; i++) {
            if (events[i].data.fd == g_sock_fd &&
                (events[i].events & EPOLLIN)) {
                crypto::Bytes msg;
                if (fstack::try_recv_message(g_sock_fd, g_sbuf, msg)) {
                    on_server_hello(msg);
                }
            }
        }
        break;
    }

    case PHASE_CKEM_SENT: {
        struct epoll_event events[16];
        int n = ff_epoll_wait(g_epoll_fd, events, 16, 0);
        for (int i = 0; i < n; i++) {
            if (events[i].data.fd == g_sock_fd &&
                (events[i].events & EPOLLIN)) {
                crypto::Bytes msg;
                if (fstack::try_recv_message(g_sock_fd, g_sbuf, msg)) {
                    on_server_kem(msg);
                }
            }
        }
        break;
    }

    case PHASE_ALL_DONE: {
        // Close persistent connection
        if (g_sock_fd >= 0) {
            ff_epoll_ctl(g_epoll_fd, EPOLL_CTL_DEL, g_sock_fd, nullptr);
            ff_close(g_sock_fd);
            g_sock_fd = -1;
        }
        printf("\n");
        bench::print_results("F-Stack + DPDK (kernel bypass client)",
                             g_results, g_bench.iterations, g_failures,
                             g_cycles.available(), g_bench.output);
        crypto_offload::shutdown();
        exit(0);
    }
    }
    return 0;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Main
// ═══════════════════════════════════════════════════════════════════════════

int main(int argc, char* argv[]) {
    g_bench = bench::config_from_env();
    g_server_ip   = g_bench.server_ip;
    g_server_port = g_bench.server_port;
    g_total_iter  = g_bench.warmup + g_bench.iterations;
    g_results.reserve(g_bench.iterations);

    printf("======================================================================\n");
    printf("  PQC Handshake Benchmark (C++) — F-Stack + DPDK\n");
    printf("======================================================================\n");
    printf("  Server:      %s:%u\n", g_server_ip.c_str(), g_server_port);
    printf("  Mode:        fstack (persistent connection)\n");
    printf("  Iterations:  %d\n", g_bench.iterations);
    printf("  Warmup:      %d\n", g_bench.warmup);
    printf("  Verbose:     %s\n", g_bench.verbose ? "yes" : "no");
    printf("  KEM:         %s\n", g_bench.kem_algorithm.c_str());
    printf("  SIG:         %s\n", g_bench.sig_algorithm.c_str());
    printf("  Suite ID:    %s\n", g_bench.algorithm_suite_id.c_str());
    printf("  CPU cycles:  %s\n", g_cycles.available() ? "available" : "unavailable");
    printf("\n");

    // Initialize F-Stack (parses --conf, --proc-type, etc.)
    ff_init(argc, argv);

    // Create epoll instance
    g_epoll_fd = ff_epoll_create(64);
    if (g_epoll_fd < 0) {
        fprintf(stderr, "[FSTACK] ff_epoll_create failed\n");
        return 1;
    }

    printf("Connecting to %s:%u...\n", g_server_ip.c_str(), g_server_port);

    // Run the F-Stack event loop (never returns — exit(0) in callback)
    ff_run(event_loop, nullptr);

    return 0;
}
