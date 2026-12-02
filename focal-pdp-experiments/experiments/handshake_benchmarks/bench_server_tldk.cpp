// ═══════════════════════════════════════════════════════════════════════════
//  PQC Handshake Benchmark Server — TLDK + DPDK
//
//  Accepts repeated handshakes over a persistent TLDK TCP connection.
//  Handles CLIENT_HELLO → ServerHello, CLIENT_KEM → ServerKEM in a loop.
//
//  Build:  make bench_server_tldk
//  Run:    sudo ./bench_server_tldk -l 0-1 -n 4 --allow=0000:02:00.1
// ═══════════════════════════════════════════════════════════════════════════

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#include <map>
#include <vector>
#include <memory>

#include "../tldk-dpdk/config.hpp"
#include "../tldk-dpdk/crypto.hpp"
#include "../tldk-dpdk/protocol.hpp"
#include "../tldk-dpdk/tldk_transport.hpp"
#include "bench_common.hpp"
#include "../../common/crypto_offload.hpp"

// ═══════════════════════════════════════════════════════════════════════════
//  Handshake context
// ═══════════════════════════════════════════════════════════════════════════

struct HandshakeCtx {
    int phase = 0;
    crypto::Bytes server_kem_sk;
    crypto::Bytes client_kem_pk;
    crypto::Bytes client_cert;
    crypto::Bytes transcript;
};

struct ClientConn {
    struct tle_stream* stream = nullptr;
    proto::StreamBuffer sbuf;
    HandshakeCtx hs;
};

// ═══════════════════════════════════════════════════════════════════════════
//  Globals
// ═══════════════════════════════════════════════════════════════════════════

static std::unique_ptr<crypto::DilithiumSig> g_signer;
static crypto::Bytes g_lt_pk;
static crypto::Bytes g_lt_sk;
static bench::BenchConfig g_bench;

static tldk::TldkContext      g_tc;
static struct tle_stream*     g_listen_stream = nullptr;
static std::vector<ClientConn> g_clients;
static uint64_t g_hs_count = 0;

// ═══════════════════════════════════════════════════════════════════════════
//  Handshake: process CLIENT_HELLO
// ═══════════════════════════════════════════════════════════════════════════

static bool handle_client_hello(ClientConn& cc, const crypto::Bytes& raw) {
    nlohmann::json ch;
    try { ch = nlohmann::json::parse(std::string(raw.begin(), raw.end())); }
    catch (...) { return false; }

    if (ch.value("msg_type", "") != "CLIENT_HELLO") return false;

    std::string version      = ch.value("version", "1");
    std::string alg_suite_id = ch.value("alg_suite_id", "");
    auto client_nonce  = crypto::from_hex(ch.value("client_nonce", ""));
    auto client_kem_pk = crypto::from_hex(ch.value("client_kem_pk", ""));
    auto client_cert   = crypto::from_hex(ch.value("client_cert", ""));
    auto sig_c1        = crypto::from_hex(ch.value("sig_c1", ""));

    crypto::Bytes h1_input;
    {
        auto prefix = crypto::to_bytes("C-hello||");
        auto ver    = crypto::to_bytes(version);
        auto suite  = crypto::to_bytes(alg_suite_id);
        h1_input.insert(h1_input.end(), prefix.begin(), prefix.end());
        h1_input.insert(h1_input.end(), ver.begin(), ver.end());
        h1_input.insert(h1_input.end(), suite.begin(), suite.end());
        h1_input.insert(h1_input.end(), client_nonce.begin(), client_nonce.end());
        h1_input.insert(h1_input.end(), client_kem_pk.begin(), client_kem_pk.end());
        h1_input.insert(h1_input.end(), client_cert.begin(), client_cert.end());
    }
    auto h1 = crypto::shake256(h1_input, 64);
    crypto::DilithiumSig verifier(g_bench.sig_algorithm);
    bool ch_ok = crypto_offload::offload([&]{ return verifier.verify(client_cert, h1, sig_c1); });
    if (!ch_ok) return false;

    crypto::KyberKEM kem(g_bench.kem_algorithm);
    auto kp_s = crypto_offload::offload([&]{ return kem.gen_keypair(); });
    auto server_nonce = crypto::random_bytes(32);

    crypto::Bytes h2_input;
    {
        auto prefix = crypto::to_bytes("S-hello||");
        auto ver    = crypto::to_bytes(version);
        auto suite  = crypto::to_bytes(g_bench.algorithm_suite_id);
        h2_input.insert(h2_input.end(), prefix.begin(), prefix.end());
        h2_input.insert(h2_input.end(), ver.begin(), ver.end());
        h2_input.insert(h2_input.end(), suite.begin(), suite.end());
        h2_input.insert(h2_input.end(), server_nonce.begin(), server_nonce.end());
        h2_input.insert(h2_input.end(), kp_s.pk.begin(), kp_s.pk.end());
        h2_input.insert(h2_input.end(), raw.begin(), raw.end());
    }
    auto h2 = crypto::shake256(h2_input, 64);
    auto sig_s1 = crypto_offload::offload([&]{ return g_signer->sign(g_lt_sk, h2); });

    std::map<std::string, std::string> sh_map;
    sh_map["msg_type"]      = "SERVER_HELLO";
    sh_map["version"]       = version;
    sh_map["alg_suite_id"]  = g_bench.algorithm_suite_id;
    sh_map["server_id"]     = "bench-tldk-server";
    sh_map["server_nonce"]  = crypto::to_hex(server_nonce);
    sh_map["server_kem_pk"] = crypto::to_hex(kp_s.pk);
    sh_map["server_cert"]   = crypto::to_hex(g_lt_pk);
    sh_map["sig_s1"]        = crypto::to_hex(sig_s1);

    auto sh_serialized = proto::canonical_serialize(sh_map);
    if (!tldk::send_message(cc.stream, g_tc, sh_serialized, true)) return false;

    cc.hs.server_kem_sk = kp_s.sk;
    cc.hs.client_kem_pk = client_kem_pk;
    cc.hs.client_cert = client_cert;
    cc.hs.transcript = raw;
    cc.hs.transcript.insert(cc.hs.transcript.end(),
                            sh_serialized.begin(), sh_serialized.end());
    cc.hs.phase = 1;
    return true;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Handshake: process CLIENT_KEM
// ═══════════════════════════════════════════════════════════════════════════

static bool handle_client_kem(ClientConn& cc, const crypto::Bytes& raw) {
    nlohmann::json ckem;
    try { ckem = nlohmann::json::parse(std::string(raw.begin(), raw.end())); }
    catch (...) { return false; }

    if (ckem.value("msg_type", "") != "CLIENT_KEM") return false;

    auto ct_c   = crypto::from_hex(ckem.value("ct_c", ""));
    auto sig_c2 = crypto::from_hex(ckem.value("sig_c2", ""));

    crypto::Bytes h3_input;
    {
        auto prefix = crypto::to_bytes("C-kem||");
        h3_input.insert(h3_input.end(), prefix.begin(), prefix.end());
        h3_input.insert(h3_input.end(), ct_c.begin(), ct_c.end());
        h3_input.insert(h3_input.end(), cc.hs.transcript.begin(), cc.hs.transcript.end());
    }
    auto h3 = crypto::shake256(h3_input, 64);
    crypto::DilithiumSig verifier(g_bench.sig_algorithm);
    bool ck_ok = crypto_offload::offload([&]{ return verifier.verify(cc.hs.client_cert, h3, sig_c2); });
    if (!ck_ok) return false;

    crypto::KyberKEM kem(g_bench.kem_algorithm);
    auto ss_c = crypto_offload::offload([&]{ return kem.decapsulate(ct_c, cc.hs.server_kem_sk); });
    (void)ss_c;

    auto enc = crypto_offload::offload([&]{ return kem.encapsulate(cc.hs.client_kem_pk); });
    auto ct_s = enc.ct;
    auto ss_s = enc.ss;
    (void)ss_s;

    auto transcript_before_skem = cc.hs.transcript;
    transcript_before_skem.insert(transcript_before_skem.end(),
                                  raw.begin(), raw.end());

    crypto::Bytes h4_input;
    {
        auto prefix = crypto::to_bytes("S-kem||");
        h4_input.insert(h4_input.end(), prefix.begin(), prefix.end());
        h4_input.insert(h4_input.end(), ct_s.begin(), ct_s.end());
        h4_input.insert(h4_input.end(), transcript_before_skem.begin(),
                        transcript_before_skem.end());
    }
    auto h4 = crypto::shake256(h4_input, 64);
    auto sig_s2 = crypto_offload::offload([&]{ return g_signer->sign(g_lt_sk, h4); });

    std::map<std::string, std::string> sk_map;
    sk_map["msg_type"] = "SERVER_KEM";
    sk_map["ct_s"]     = crypto::to_hex(ct_s);
    sk_map["sig_s2"]   = crypto::to_hex(sig_s2);

    auto sk_serialized = proto::canonical_serialize(sk_map);
    if (!tldk::send_message(cc.stream, g_tc, sk_serialized, true)) return false;

    g_hs_count++;
    if ((g_hs_count % 10) == 0)
        printf("[HS] completed: %lu\n", (unsigned long)g_hs_count);

    cc.hs = HandshakeCtx{};
    return true;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Client message dispatch
// ═══════════════════════════════════════════════════════════════════════════

static bool process_client_data(ClientConn& cc) {
    crypto::Bytes msg;
    while (tldk::try_recv_message(cc.stream, cc.sbuf, msg)) {
        nlohmann::json probe;
        try { probe = nlohmann::json::parse(std::string(msg.begin(), msg.end())); }
        catch (...) { return false; }

        auto msg_type = probe.value("msg_type", "");
        if (msg_type == "CLIENT_HELLO" && cc.hs.phase == 0) {
            if (!handle_client_hello(cc, msg)) return false;
        } else if (msg_type == "CLIENT_KEM" && cc.hs.phase == 1) {
            if (!handle_client_kem(cc, msg)) return false;
        } else {
            return false;
        }
    }
    return true;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Main
// ═══════════════════════════════════════════════════════════════════════════

int main(int argc, char** argv) {
    srand((unsigned)time(nullptr));

    printf("[bench_server_tldk] init\n");

    g_bench = bench::config_from_env();

    signal(SIGINT,  tldk::signal_handler);
    signal(SIGTERM, tldk::signal_handler);

    // Parse EAL args
    std::vector<char*> eal_argv;
    eal_argv.push_back(argv[0]);
    for (int i = 1; i < argc; i++) {
        eal_argv.push_back(argv[i]);
    }
    eal_argv.push_back(nullptr);
    int eal_argc = (int)(eal_argv.size() - 1);

    crypto_offload::parse_args(argc, argv);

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

    // 3. Generate long-term keypair
    g_signer = std::make_unique<crypto::DilithiumSig>(g_bench.sig_algorithm);
    auto kp = crypto_offload::offload([&]{ return g_signer->gen_keypair(); });
    g_lt_pk = kp.pk;
    g_lt_sk = kp.sk;

    // 4. Create listening stream
    g_listen_stream = tldk::create_listen_stream(g_tc, cfg::SERVER_IP,
                                                  cfg::SERVER_PORT);
    if (!g_listen_stream) {
        fprintf(stderr, "[FATAL] Could not create listen stream\n");
        return 1;
    }

    printf("[bench_server_tldk] listening on %s:%u\n",
           cfg::SERVER_IP, cfg::SERVER_PORT);
    printf("[bench_server_tldk] KEM=%s SIG=%s Suite=%s\n",
           g_bench.kem_algorithm.c_str(),
           g_bench.sig_algorithm.c_str(),
           g_bench.algorithm_suite_id.c_str());

    // 5. Main poll loop
    while (!tldk::g_stop.load(std::memory_order_relaxed)) {
        tldk::tldk_poll(g_tc);

        // Accept new connections
        struct tle_stream* accepted = tldk::accept_stream(g_tc, g_listen_stream);
        if (accepted) {
            ClientConn cc;
            cc.stream = accepted;
            g_clients.push_back(std::move(cc));
            printf("[CONN] Accepted client (stream %p)\n", (void*)accepted);
        }

        // Process all clients
        for (auto& cc : g_clients) {
            if (!cc.stream) continue;
            process_client_data(cc);
        }
    }

    // Cleanup
    printf("\n[SHUTDOWN] Handshakes completed: %lu\n",
           (unsigned long)g_hs_count);

    for (auto& cc : g_clients) {
        if (cc.stream) tle_tcp_stream_close(cc.stream);
    }
    if (g_listen_stream) tle_tcp_stream_close(g_listen_stream);
    if (g_tc.ctx) tle_ctx_destroy(g_tc.ctx);
    crypto_offload::shutdown();

    return 0;
}
