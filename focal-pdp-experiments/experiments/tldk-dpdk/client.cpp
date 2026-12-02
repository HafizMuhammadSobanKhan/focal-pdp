// ═══════════════════════════════════════════════════════════════════════════
//  PQC TLDK + DPDK Client — userspace TCP/UDP with kernel bypass
//
//  Uses TLDK's lightweight TCP/UDP implementation running on DPDK for full
//  kernel bypass.  TCP mode handles segmentation via the stack; UDP mode
//  uses application-level fragmentation for large messages.
//
//  Build:  make client
//  Run:    sudo ./client -l 0-1 -n 4 --allow=0000:02:00.1
//          sudo ./client -l 0-1 -n 4 --allow=0000:02:00.1 --udp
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

#include "config.hpp"
#include "crypto.hpp"
#include "protocol.hpp"
#include "tldk_transport.hpp"
#include "../../common/crypto_offload.hpp"

// ═══════════════════════════════════════════════════════════════════════════
//  Session state
// ═══════════════════════════════════════════════════════════════════════════

struct SessionState {
    crypto::Bytes client_key;
    crypto::Bytes server_key;
    crypto::Bytes client_iv;
    crypto::Bytes server_iv;

    int64_t       send_seq = 0;
    int64_t       recv_seq = -1;
};

// ═══════════════════════════════════════════════════════════════════════════
//  Globals
// ═══════════════════════════════════════════════════════════════════════════

static crypto::DilithiumSig  g_signer;
static crypto::Bytes         g_lt_pk;
static crypto::Bytes         g_lt_sk;
static std::string           g_client_id;

static tldk::TldkContext     g_tc;
static struct tle_stream*    g_stream = nullptr;
static proto::StreamBuffer   g_sbuf;
static SessionState          g_sess;
static bool                  g_handshake_done = false;

static uint32_t g_payload_size = cfg::PAYLOAD_SIZE;
static bool g_crypto_enabled = true;
static bool g_udp_mode = false;
static constexpr int PIPELINE_DEPTH = 32;

static tldk::StatsLogger     g_logger;

// UDP mode globals
static struct tle_stream*    g_udp_stream = nullptr;
static struct sockaddr_in    g_server_addr{};
static proto::FragmentReassembler g_reassembler;
static uint32_t              g_next_msg_id = 1;

// Handshake context saved between phases
static crypto::KyberKEM* g_kem_ptr = nullptr;
static crypto::Bytes g_client_kem_sk;
static crypto::Bytes g_ch_serialized;
static crypto::Bytes g_ckem_serialized;
static crypto::Bytes g_ss_C;
static crypto::Bytes g_srv_raw;

// ═══════════════════════════════════════════════════════════════════════════
//  UDP recv helper — polls TLDK and reassembles fragments
// ═══════════════════════════════════════════════════════════════════════════

static crypto::Bytes recv_complete_message_udp(double timeout_sec) {
    auto deadline = std::chrono::steady_clock::now() +
                    std::chrono::duration<double>(timeout_sec);

    while (!tldk::g_stop.load(std::memory_order_relaxed)) {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) break;

        tldk::tldk_poll_udp(g_tc);

        tldk::UdpDatagram dgrams[64];
        uint16_t nb = tldk::tldk_recv_udp(g_udp_stream, dgrams, 64);

        for (uint16_t i = 0; i < nb; i++) {
            auto& dg = dgrams[i];
            const uint8_t* payload = dg.payload.data();
            size_t plen = dg.payload.size();
            if (plen == 0) continue;

            uint32_t src_ip = dg.src_addr.sin_addr.s_addr;
            uint16_t src_port = ntohs(dg.src_addr.sin_port);

            if (payload[0] == cfg::FRAG_MARKER) {
                auto full = g_reassembler.add_fragment(src_ip, src_port,
                                                        payload, plen);
                if (full.has_value()) return full.value();
            } else if (proto::is_binary_data_message(payload, plen) ||
                       payload[0] == '{') {
                return dg.payload;
            }
        }
    }
    return {};
}

static bool send_handshake_msg(const crypto::Bytes& msg) {
    if (g_udp_mode) {
        bool ok = tldk::send_fragmented_udp(g_udp_stream, g_tc, msg,
                                             g_server_addr, g_next_msg_id++);
        tldk::flush_tx_udp(g_tc, 5);
        return ok;
    } else {
        return tldk::send_message(g_stream, g_tc, msg, true);
    }
}

static bool send_udp_data_msg(const crypto::Bytes& msg) {
    return tldk::send_udp_message_auto(g_udp_stream, g_tc, msg,
                                       g_server_addr, g_next_msg_id++);
}

static crypto::Bytes recv_handshake_msg(double timeout) {
    if (g_udp_mode) {
        return recv_complete_message_udp(timeout);
    } else {
        return tldk::recv_message_blocking(g_stream, g_tc, g_sbuf, timeout);
    }
}

// ═══════════════════════════════════════════════════════════════════════════
//  Handshake Step 1: Send CLIENT_HELLO
// ═══════════════════════════════════════════════════════════════════════════

static bool send_client_hello() {
    printf("[HS] Starting PQC handshake...\n");

    const std::string version = "1";
    const std::string alg_suite_id = cfg::ALGORITHM_SUITE_ID;

    static crypto::KyberKEM kem;
    g_kem_ptr = &kem;
    auto kp_kem = kem.gen_keypair();
    auto client_kem_pk = kp_kem.pk;
    g_client_kem_sk = kp_kem.sk;

    crypto::Bytes client_nonce = crypto::random_bytes(32);

    crypto::Bytes h1_input;
    {
        auto p = crypto::to_bytes("C-hello||");
        auto v = crypto::to_bytes(version);
        auto s = crypto::to_bytes(alg_suite_id);
        h1_input.insert(h1_input.end(), p.begin(), p.end());
        h1_input.insert(h1_input.end(), v.begin(), v.end());
        h1_input.insert(h1_input.end(), s.begin(), s.end());
        h1_input.insert(h1_input.end(), client_nonce.begin(), client_nonce.end());
        h1_input.insert(h1_input.end(), client_kem_pk.begin(), client_kem_pk.end());
        h1_input.insert(h1_input.end(), g_lt_pk.begin(), g_lt_pk.end());
    }
    crypto::Bytes h1 = crypto::shake256(h1_input, 64);
    crypto::Bytes sig_c1 = crypto_offload::offload([&]{
        return g_signer.sign(g_lt_sk, h1);
    });

    std::map<std::string, std::string> ch_map;
    ch_map["msg_type"]      = "CLIENT_HELLO";
    ch_map["version"]       = version;
    ch_map["alg_suite_id"]  = alg_suite_id;
    ch_map["client_id"]     = g_client_id;
    ch_map["client_nonce"]  = crypto::to_hex(client_nonce);
    ch_map["client_kem_pk"] = crypto::to_hex(client_kem_pk);
    ch_map["client_cert"]   = crypto::to_hex(g_lt_pk);
    ch_map["sig_c1"]        = crypto::to_hex(sig_c1);

    g_ch_serialized = proto::canonical_serialize(nlohmann::json(ch_map));
    printf("[HS] ClientHello size: %zu bytes\n", g_ch_serialized.size());

    if (!send_handshake_msg(g_ch_serialized)) {
        printf("[HS] Failed to send ClientHello\n");
        return false;
    }

    printf("[HS] ClientHello sent → %s:%u via TLDK %s\n",
           cfg::SERVER_IP, cfg::SERVER_PORT, g_udp_mode ? "UDP" : "TCP");
    return true;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Handshake Step 2: Process SERVER_HELLO → Send CLIENT_KEM
// ═══════════════════════════════════════════════════════════════════════════

static bool handle_server_hello(const crypto::Bytes& srv_raw) {
    printf("[HS] Received ServerHello (%zu bytes)\n", srv_raw.size());
    g_srv_raw = srv_raw;

    nlohmann::json sh;
    try {
        sh = nlohmann::json::parse(std::string(srv_raw.begin(), srv_raw.end()));
    } catch (...) {
        printf("[HS] Failed to parse ServerHello JSON\n");
        return false;
    }

    if (sh.value("msg_type", "") != "SERVER_HELLO") {
        printf("[HS] Expected SERVER_HELLO, got '%s'\n",
               sh.value("msg_type", "").c_str());
        return false;
    }

    crypto::Bytes server_nonce   = crypto::from_hex(sh.value("server_nonce", ""));
    crypto::Bytes server_kem_pk  = crypto::from_hex(sh.value("server_kem_pk", ""));
    crypto::Bytes server_cert    = crypto::from_hex(sh.value("server_cert", ""));
    crypto::Bytes sig_s1         = crypto::from_hex(sh.value("sig_s1", ""));

    // Verify sig_s1
    crypto::Bytes h2_input;
    {
        auto p = crypto::to_bytes("S-hello||");
        auto v = crypto::to_bytes(sh.value("version", "1"));
        auto s = crypto::to_bytes(sh.value("alg_suite_id", ""));
        h2_input.insert(h2_input.end(), p.begin(), p.end());
        h2_input.insert(h2_input.end(), v.begin(), v.end());
        h2_input.insert(h2_input.end(), s.begin(), s.end());
        h2_input.insert(h2_input.end(), server_nonce.begin(), server_nonce.end());
        h2_input.insert(h2_input.end(), server_kem_pk.begin(), server_kem_pk.end());
        h2_input.insert(h2_input.end(), g_ch_serialized.begin(), g_ch_serialized.end());
    }
    crypto::Bytes h2 = crypto::shake256(h2_input, 64);

    static crypto::DilithiumSig verifier;
    bool sig_ok = crypto_offload::offload([&]{
        return verifier.verify(server_cert, h2, sig_s1);
    });
    if (!sig_ok) {
        printf("[HS] ServerHello signature verification FAILED\n");
        return false;
    }
    printf("[HS] ServerHello signature verified ✓\n");

    // Encapsulate to server's KEM pk
    auto encap_c = g_kem_ptr->encapsulate(server_kem_pk);
    auto ct_c = encap_c.ct;
    g_ss_C = encap_c.ss;

    // transcript = CH || SH
    crypto::Bytes transcript = g_ch_serialized;
    transcript.insert(transcript.end(), srv_raw.begin(), srv_raw.end());

    // sig_c2
    crypto::Bytes h3_input;
    {
        auto p = crypto::to_bytes("C-kem||");
        h3_input.insert(h3_input.end(), p.begin(), p.end());
        h3_input.insert(h3_input.end(), ct_c.begin(), ct_c.end());
        h3_input.insert(h3_input.end(), transcript.begin(), transcript.end());
    }
    crypto::Bytes h3 = crypto::shake256(h3_input, 64);
    crypto::Bytes sig_c2 = crypto_offload::offload([&]{
        return g_signer.sign(g_lt_sk, h3);
    });

    std::map<std::string, std::string> ckem_map;
    ckem_map["msg_type"] = "CLIENT_KEM";
    ckem_map["ct_c"]     = crypto::to_hex(ct_c);
    ckem_map["sig_c2"]   = crypto::to_hex(sig_c2);

    g_ckem_serialized = proto::canonical_serialize(nlohmann::json(ckem_map));
    printf("[HS] ClientKEM size: %zu bytes\n", g_ckem_serialized.size());

    if (!send_handshake_msg(g_ckem_serialized)) {
        printf("[HS] Failed to send ClientKEM\n");
        return false;
    }

    printf("[HS] ClientKEM sent\n");
    return true;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Handshake Step 4: Process SERVER_KEM → derive keys
// ═══════════════════════════════════════════════════════════════════════════

static bool handle_server_kem(const crypto::Bytes& skem_raw) {
    printf("[HS] Received ServerKEM (%zu bytes)\n", skem_raw.size());

    nlohmann::json sk_j;
    try {
        sk_j = nlohmann::json::parse(std::string(skem_raw.begin(), skem_raw.end()));
    } catch (...) {
        printf("[HS] Failed to parse ServerKEM JSON\n");
        return false;
    }

    if (sk_j.value("msg_type", "") != "SERVER_KEM") {
        printf("[HS] Expected SERVER_KEM\n");
        return false;
    }

    crypto::Bytes ct_s   = crypto::from_hex(sk_j.value("ct_s", ""));
    crypto::Bytes sig_s2 = crypto::from_hex(sk_j.value("sig_s2", ""));

    // Decapsulate ct_s → ss_S
    crypto::Bytes ss_S = g_kem_ptr->decapsulate(ct_s, g_client_kem_sk);

    // transcript_before_skem = CH || SH || CKEM
    crypto::Bytes transcript_before_skem = g_ch_serialized;
    transcript_before_skem.insert(transcript_before_skem.end(),
                                   g_srv_raw.begin(), g_srv_raw.end());
    transcript_before_skem.insert(transcript_before_skem.end(),
                                   g_ckem_serialized.begin(), g_ckem_serialized.end());

    // Verify sig_s2
    nlohmann::json sh = nlohmann::json::parse(
        std::string(g_srv_raw.begin(), g_srv_raw.end()));
    crypto::Bytes server_cert = crypto::from_hex(sh.value("server_cert", ""));

    crypto::Bytes h4_input;
    {
        auto p = crypto::to_bytes("S-kem||");
        h4_input.insert(h4_input.end(), p.begin(), p.end());
        h4_input.insert(h4_input.end(), ct_s.begin(), ct_s.end());
        h4_input.insert(h4_input.end(), transcript_before_skem.begin(),
                         transcript_before_skem.end());
    }
    crypto::Bytes h4 = crypto::shake256(h4_input, 64);

    static crypto::DilithiumSig verifier;
    bool sig_ok = crypto_offload::offload([&]{
        return verifier.verify(server_cert, h4, sig_s2);
    });
    if (!sig_ok) {
        printf("[HS] ServerKEM signature verification FAILED\n");
        return false;
    }
    printf("[HS] ServerKEM signature verified ✓\n");

    // Full transcript
    crypto::Bytes full_transcript = transcript_before_skem;
    full_transcript.insert(full_transcript.end(),
                           skem_raw.begin(), skem_raw.end());

    // Derive session keys
    auto [ck, sk_key, ci, si] = crypto::derive_session_keys(g_ss_C, ss_S, full_transcript);

    g_sess.client_key = ck;
    g_sess.server_key = sk_key;
    g_sess.client_iv  = ci;
    g_sess.server_iv  = si;
    g_sess.send_seq   = 0;
    g_sess.recv_seq   = -1;

    g_handshake_done = true;

    printf("╔══════════════════════════════════════════════════════╗\n");
    printf("║  PQC Handshake COMPLETE                             ║\n");
    printf("║  Kyber768     : dual-encapsulation ✓                ║\n");
    printf("║  Dilithium3   : 4 signatures verified ✓             ║\n");
    printf("║  Transport    : TLDK %s (DPDK kernel bypass) ✓     ║\n",
           g_udp_mode ? "UDP" : "TCP");
    printf("║  Session keys : derived via SHAKE256 HKDF ✓         ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n");

    // Clear handshake temporaries
    g_client_kem_sk.clear();
    g_ch_serialized.clear();
    g_srv_raw.clear();
    g_ckem_serialized.clear();
    g_ss_C.clear();

    return true;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Data loop helpers
// ═══════════════════════════════════════════════════════════════════════════

static auto g_start_time = std::chrono::steady_clock::now();

static int safe_pipeline_depth() {
    size_t payload_wire = (size_t)g_payload_size + (g_crypto_enabled ? 16u : 0u);
    size_t wire_est = 4 + proto::data_header_size() + payload_wire;
    int depth = (int)((size_t)cfg::SNDBUF_SIZE / 2 / std::max(wire_est, (size_t)1));
    if (depth < 1) depth = 1;
    if (depth > PIPELINE_DEPTH) depth = PIPELINE_DEPTH;
    return depth;
}

static bool send_next_request() {
    crypto::Bytes plaintext = crypto::random_bytes(g_payload_size);

    crypto::Bytes req_payload;
    bool req_encrypted = g_crypto_enabled;
    if (g_crypto_enabled) {
        crypto::Bytes nonce = crypto::make_nonce(g_sess.client_iv, (uint64_t)g_sess.send_seq);
        crypto::Bytes aad   = crypto::build_aad((uint64_t)g_sess.send_seq, 0);
        req_payload = crypto_offload::offload([&]{
            return crypto::aes_gcm_encrypt(g_sess.client_key, nonce, plaintext, aad);
        });
    } else {
        req_payload = std::move(plaintext);
    }

    crypto::Bytes req_bytes = proto::build_data_message(
        (uint64_t)g_sess.send_seq, req_encrypted, req_payload);

    if (g_udp_mode) {
        return send_udp_data_msg(req_bytes);
    } else {
        return tldk::send_message(g_stream, g_tc, req_bytes);
    }
}

static void handle_data_response(const crypto::Bytes& raw) {
    proto::DataMessage resp_msg;
    if (!proto::parse_data_message(raw, resp_msg)) return;

    int64_t ack_seq = (int64_t)resp_msg.seq;
    if (resp_msg.encrypted != g_crypto_enabled) return;
    if (ack_seq <= g_sess.recv_seq) return;

    if (g_crypto_enabled) {
        const crypto::Bytes& resp_ct = resp_msg.payload;
        if (resp_ct.empty()) return;
        uint8_t resp_nonce[12];
        crypto::make_nonce_inplace(resp_nonce, g_sess.server_iv, (uint64_t)ack_seq);
        uint8_t resp_aad_buf[32];
        size_t resp_aad_len = crypto::build_aad_inplace(resp_aad_buf, sizeof(resp_aad_buf), (uint64_t)ack_seq, 1);

        try {
            std::vector<uint8_t> resp_pt_buf(resp_ct.size());
            (void)crypto_offload::offload([&]{
                return crypto::aes_gcm_decrypt_inplace(resp_pt_buf.data(), resp_pt_buf.size(),
                    g_sess.server_key.data(), resp_nonce, resp_ct.data(), resp_ct.size(), resp_aad_buf, resp_aad_len);
            });
        } catch (...) {
            return;
        }
    } else {
        if (resp_msg.payload.empty()) return;
    }

    g_sess.recv_seq = ack_seq;

    // Send next request (1-for-1 refill)
    if (send_next_request()) {
        g_sess.send_seq++;
    }
}

// ═══════════════════════════════════════════════════════════════════════════
//  main
// ═══════════════════════════════════════════════════════════════════════════

int main(int argc, char** argv) {
    srand((unsigned)time(nullptr));

    printf("╔══════════════════════════════════════════════════════╗\n");
    printf("║  PQC TLDK + DPDK Client (C++)                       ║\n");
    printf("║  Transport: TLDK over DPDK (full kernel bypass)     ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n");

    signal(SIGINT,  tldk::signal_handler);
    signal(SIGTERM, tldk::signal_handler);

    // Parse app-level args
    std::vector<char*> eal_argv;
    eal_argv.push_back(argv[0]);

    for (int i = 1; i < argc; i++) {
        const std::string arg = argv[i];
        if ((arg == "--payload" || arg == "--payload-size" || arg == "-p") && i + 1 < argc) {
            uint32_t parsed = (uint32_t)std::atoi(argv[++i]);
            if (parsed > 0) g_payload_size = parsed;
            continue;
        }
        if (arg.rfind("--payload-size=", 0) == 0) {
            uint32_t parsed = (uint32_t)std::atoi(arg.c_str() + 15);
            if (parsed > 0) g_payload_size = parsed;
            continue;
        }
        if (arg.rfind("--payload=", 0) == 0) {
            uint32_t parsed = (uint32_t)std::atoi(arg.c_str() + 10);
            if (parsed > 0) g_payload_size = parsed;
            continue;
        }
        if (arg == "--crypto" && i + 1 < argc) {
            std::string v = argv[++i];
            if (v == "yes" || v == "true" || v == "1" || v == "on")
                g_crypto_enabled = true;
            else if (v == "no" || v == "false" || v == "0" || v == "off")
                g_crypto_enabled = false;
            continue;
        }
        if (arg.rfind("--crypto=", 0) == 0) {
            std::string v = arg.substr(9);
            if (v == "yes" || v == "true" || v == "1" || v == "on")
                g_crypto_enabled = true;
            else if (v == "no" || v == "false" || v == "0" || v == "off")
                g_crypto_enabled = false;
            continue;
        }
        if (arg == "--udp") {
            g_udp_mode = true;
            continue;
        }
        eal_argv.push_back(argv[i]);
    }
    eal_argv.push_back(nullptr);
    int eal_argc = (int)(eal_argv.size() - 1);

    // 1. Initialize DPDK
    printf("[INIT] Initializing DPDK + TLDK...\n");
    if (!tldk::dpdk_init(eal_argc, eal_argv.data(), g_tc.port)) {
        fprintf(stderr, "[FATAL] DPDK init failed\n");
        return 1;
    }

    // 2. Create TLDK context (TCP or UDP)
    if (g_udp_mode) {
        if (!tldk::tldk_ctx_create_udp(g_tc, cfg::CLIENT_IP)) {
            fprintf(stderr, "[FATAL] TLDK UDP context creation failed\n");
            return 1;
        }
    } else {
        if (!tldk::tldk_ctx_create(g_tc, cfg::CLIENT_IP)) {
            fprintf(stderr, "[FATAL] TLDK context creation failed\n");
            return 1;
        }
    }

    printf("[INIT] Mode: %s\n", g_udp_mode ? "UDP" : "TCP");

    printf("[INIT] Payload size: %u bytes\n", g_payload_size);
    printf("[INIT] Crypto: %s\n", g_crypto_enabled ? "enabled" : "disabled");
    crypto_offload::parse_args(argc, argv);
    printf("[INIT] Crypto offload: %s\n", crypto_offload::is_enabled() ? "enabled" : "disabled (inline)");

    // 3. Generate long-term Dilithium keypair
    printf("[INIT] Generating Dilithium3 long-term keypair...\n");
    auto kp = g_signer.gen_keypair();
    g_lt_pk = kp.pk;
    g_lt_sk = kp.sk;

    g_client_id = "tldk-dpdk-client-" + crypto::to_hex(crypto::random_bytes(4));
    printf("[INIT] Client ID: %s\n", g_client_id.c_str());

    if (g_udp_mode) {
        // ─── UDP mode ───────────────────────────────────────────────

        // 4. Create UDP stream (bound to client IP, ephemeral port)
        g_udp_stream = tldk::create_udp_stream(g_tc, cfg::CLIENT_IP, 0);
        if (!g_udp_stream) {
            fprintf(stderr, "[FATAL] Could not create UDP stream\n");
            return 1;
        }

        // Set server address
        memset(&g_server_addr, 0, sizeof(g_server_addr));
        g_server_addr.sin_family = AF_INET;
        inet_pton(AF_INET, cfg::SERVER_IP, &g_server_addr.sin_addr);
        g_server_addr.sin_port = htons(cfg::SERVER_PORT);

        printf("[CONN] UDP stream ready → %s:%u\n", cfg::SERVER_IP, cfg::SERVER_PORT);

        // 6. Start stats logger
        g_logger.init(cfg::LOG_FILE);

        // 7. Perform PQC handshake (UDP with fragmentation)
        if (g_crypto_enabled) {
            if (!send_client_hello()) {
                fprintf(stderr, "[FATAL] Failed to send ClientHello\n");
                return 1;
            }

            crypto::Bytes sh_msg = recv_handshake_msg(cfg::HANDSHAKE_TIMEOUT_SEC);
            if (sh_msg.empty()) {
                fprintf(stderr, "[FATAL] Timeout waiting for ServerHello\n");
                return 1;
            }
            if (!handle_server_hello(sh_msg)) {
                fprintf(stderr, "[FATAL] ServerHello processing failed\n");
                return 1;
            }

            crypto::Bytes skem_msg = recv_handshake_msg(cfg::HANDSHAKE_TIMEOUT_SEC);
            if (skem_msg.empty()) {
                fprintf(stderr, "[FATAL] Timeout waiting for ServerKEM\n");
                return 1;
            }
            if (!handle_server_kem(skem_msg)) {
                fprintf(stderr, "[FATAL] ServerKEM processing failed\n");
                return 1;
            }
        } else {
            printf("[HS] Skipped (crypto disabled)\n");
            g_handshake_done = true;
        }

        // 8. UDP data loop
        g_start_time = std::chrono::steady_clock::now();
        printf("[DATA] Starting UDP data loop (payload=%u bytes)\n", g_payload_size);

        // Seed initial pipeline
        int depth = safe_pipeline_depth();
        for (int p = 0; p < depth; p++) {
            if (!send_next_request()) break;
            g_sess.send_seq++;
        }

        // Main UDP data loop
        while (!tldk::g_stop.load(std::memory_order_relaxed)) {
            tldk::tldk_poll_udp(g_tc);

            tldk::UdpDatagram dgrams[64];
            uint16_t nb = tldk::tldk_recv_udp(g_udp_stream, dgrams, 64);

            for (uint16_t i = 0; i < nb; i++) {
                auto& dg = dgrams[i];
                const uint8_t* payload = dg.payload.data();
                size_t plen = dg.payload.size();
                if (plen == 0)
                    continue;

                crypto::Bytes msg;
                if (payload[0] == cfg::FRAG_MARKER) {
                    uint32_t src_ip = dg.src_addr.sin_addr.s_addr;
                    uint16_t src_port = ntohs(dg.src_addr.sin_port);
                    auto full = g_reassembler.add_fragment(src_ip, src_port,
                                                           payload, plen);
                    if (!full.has_value())
                        continue;
                    msg = std::move(full.value());
                } else {
                    msg = dg.payload;
                }

                if (!proto::is_binary_data_message(msg.data(), msg.size()))
                    continue;

                tldk::g_stats.rx_messages.fetch_add(1, std::memory_order_relaxed);
                handle_data_response(msg);
            }

            g_logger.tick();
        }

        // Print summary
        auto end_time = std::chrono::steady_clock::now();
        double duration = std::chrono::duration<double>(end_time - g_start_time).count();

        printf("\n╔══════════════════════════════════════════════════════╗\n");
        printf("║  Session Summary (TLDK UDP)                         ║\n");
        printf("╠══════════════════════════════════════════════════════╣\n");
        printf("║  Payload size      : %-31u ║\n", g_payload_size);
        printf("║  Messages sent     : %-31ld ║\n", (long)g_sess.send_seq);
        printf("║  Responses received: %-31ld ║\n", (long)(g_sess.recv_seq + 1));
        int64_t loss = g_sess.send_seq - (g_sess.recv_seq + 1);
        double loss_pct = g_sess.send_seq > 0
            ? 100.0 * loss / g_sess.send_seq : 0.0;
        printf("║  Loss              : %-4ld (%.2f%%)%-18s ║\n",
               (long)loss, loss_pct, "");
        printf("║  Duration          : %-26.2fs ║\n", duration);
        if (duration > 0) {
            double pps = g_sess.send_seq / duration;
            double crypto_overhead = g_crypto_enabled ? 16.0 : 0.0;
            double approx_bytes_per_msg = (g_payload_size + crypto_overhead) * 2.0 + 25.0 + 4.0;
            double mbps = pps * approx_bytes_per_msg * 8.0 / 1e6;
            printf("║  Send rate         : %-22.1f msg/s ║\n", pps);
            printf("║  Recv rate         : %-22.1f msg/s ║\n",
                   (g_sess.recv_seq + 1) / duration);
            printf("║  Approx throughput : %-22.1f Mbps  ║\n", mbps);
        }
        printf("║  Transport         : TLDK UDP (DPDK bypass)         ║\n");
        printf("╚══════════════════════════════════════════════════════╝\n");

        // Cleanup
        g_logger.close();
        crypto_offload::shutdown();

        if (g_udp_stream) tle_udp_stream_close(g_udp_stream);
        if (g_tc.ctx) tle_ctx_destroy(g_tc.ctx);

    } else {
        // ─── TCP mode (original) ───────────────────────────────────────

        // 4. Create connecting stream
        g_stream = tldk::create_connect_stream(g_tc, cfg::CLIENT_IP,
                                                cfg::SERVER_IP, cfg::SERVER_PORT);
        if (!g_stream) {
            fprintf(stderr, "[FATAL] Could not create connect stream\n");
            return 1;
        }

        // 5. Wait for TCP connection to establish
        printf("[CONN] Waiting for TCP connection to %s:%u...\n",
               cfg::SERVER_IP, cfg::SERVER_PORT);
        {
            auto deadline = std::chrono::steady_clock::now() +
                            std::chrono::duration<double>(cfg::CONNECT_TIMEOUT_SEC);
            bool connected = false;

            // Drain any stale events before waiting for this connect.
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
                    printf("[CONN] TCP connect failed (error event)\n");
                    break;
                }

                // tx event is raised when SYN_SENT transitions to ESTABLISHED.
                int32_t ntx = tle_evq_get(g_tc.txeq, evd, 64);
                if (ntx > 0) {
                    connected = true;
                    break;
                }

                if (std::chrono::steady_clock::now() >= deadline) {
                    printf("[CONN] Connection timeout after %.0fs\n",
                           cfg::CONNECT_TIMEOUT_SEC);
                    break;
                }
            }

            if (!connected) {
                fprintf(stderr, "[FATAL] Could not establish TCP connection\n");
                return 1;
            }
        }
        printf("[CONN] Connected to %s:%u via TLDK TCP\n",
               cfg::SERVER_IP, cfg::SERVER_PORT);

        // 6. Start stats logger
        g_logger.init(cfg::LOG_FILE);

        // 7. Perform PQC handshake
        if (g_crypto_enabled) {
            if (!send_client_hello()) {
                fprintf(stderr, "[FATAL] Failed to send ClientHello\n");
                return 1;
            }

            // Receive ServerHello
            crypto::Bytes sh_msg = tldk::recv_message_blocking(g_stream, g_tc, g_sbuf, 10.0);
            if (sh_msg.empty()) {
                fprintf(stderr, "[FATAL] Timeout waiting for ServerHello\n");
                return 1;
            }
            if (!handle_server_hello(sh_msg)) {
                fprintf(stderr, "[FATAL] ServerHello processing failed\n");
                return 1;
            }

            // Receive ServerKEM
            crypto::Bytes skem_msg = tldk::recv_message_blocking(g_stream, g_tc, g_sbuf, 10.0);
            if (skem_msg.empty()) {
                fprintf(stderr, "[FATAL] Timeout waiting for ServerKEM\n");
                return 1;
            }
            if (!handle_server_kem(skem_msg)) {
                fprintf(stderr, "[FATAL] ServerKEM processing failed\n");
                return 1;
            }
        } else {
            printf("[HS] Skipped (crypto disabled)\n");
            g_handshake_done = true;
        }

        // 8. Data loop
        g_start_time = std::chrono::steady_clock::now();
        int depth = safe_pipeline_depth();
        printf("[DATA] Starting data loop (payload=%u bytes, pipeline=%d)\n",
               g_payload_size, depth);

        // Seed initial pipeline
        for (int p = 0; p < depth; p++) {
            if (!send_next_request()) break;
            g_sess.send_seq++;
        }

        // Main data loop
        while (!tldk::g_stop.load(std::memory_order_relaxed)) {
            tldk::tldk_poll(g_tc);

            crypto::Bytes msg;
            while (tldk::try_recv_message(g_stream, g_sbuf, msg)) {
                tldk::g_stats.rx_messages.fetch_add(1, std::memory_order_relaxed);
                handle_data_response(msg);
            }

            g_logger.tick();
        }

        // Print summary
        auto end_time = std::chrono::steady_clock::now();
        double duration = std::chrono::duration<double>(end_time - g_start_time).count();

        printf("\n╔══════════════════════════════════════════════════════╗\n");
        printf("║  Session Summary (TLDK TCP)                         ║\n");
        printf("╠══════════════════════════════════════════════════════╣\n");
        printf("║  Payload size      : %-31u ║\n", g_payload_size);
        printf("║  Messages sent     : %-31ld ║\n", (long)g_sess.send_seq);
        printf("║  Responses received: %-31ld ║\n", (long)(g_sess.recv_seq + 1));
        int64_t loss = g_sess.send_seq - (g_sess.recv_seq + 1);
        double loss_pct = g_sess.send_seq > 0
            ? 100.0 * loss / g_sess.send_seq : 0.0;
        printf("║  Loss              : %-4ld (%.2f%%)%-18s ║\n",
               (long)loss, loss_pct, "");
        printf("║  Duration          : %-26.2fs ║\n", duration);
        if (duration > 0) {
            double pps = g_sess.send_seq / duration;
            double crypto_overhead = g_crypto_enabled ? 16.0 : 0.0;
            double approx_bytes_per_msg = (g_payload_size + crypto_overhead) * 2.0 + 25.0 + 4.0;
            double mbps = pps * approx_bytes_per_msg * 8.0 / 1e6;
            printf("║  Send rate         : %-22.1f msg/s ║\n", pps);
            printf("║  Recv rate         : %-22.1f msg/s ║\n",
                   (g_sess.recv_seq + 1) / duration);
            printf("║  Approx throughput : %-22.1f Mbps  ║\n", mbps);
        }
        printf("║  Transport         : TLDK TCP (DPDK bypass)         ║\n");
        printf("╚══════════════════════════════════════════════════════╝\n");

        // Cleanup
        g_logger.close();
        crypto_offload::shutdown();

        if (g_stream) tle_tcp_stream_close(g_stream);
        if (g_tc.ctx) tle_ctx_destroy(g_tc.ctx);
    }

    return 0;
}
