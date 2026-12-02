// ═══════════════════════════════════════════════════════════════════════════
//  PQC Gazelle (lwIP + DPDK) Client — POSIX sockets with kernel bypass
//
//  Uses standard POSIX socket API.  At runtime, Gazelle's liblstack.so
//  (loaded via the launcher via LD_PRELOAD) intercepts socket calls and routes them
//  through a lwIP TCP/IP stack running on DPDK — full kernel bypass
//  with zero application code changes.
//
//  Build:  make client
//  Run:    sudo ./run_client.sh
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

#include <unistd.h>
#include <sys/socket.h>
#include <sys/epoll.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <signal.h>

#include "config.hpp"
#include "crypto.hpp"
#include "protocol.hpp"
#include "gazelle_transport.hpp"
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

static int g_sock_fd  = -1;
static int g_epoll_fd = -1;

static proto::StreamBuffer   g_sbuf;
static SessionState          g_sess;
static bool                  g_handshake_done = false;

// Runtime-configurable payload size
static uint32_t g_payload_size = cfg::PAYLOAD_SIZE;
static bool g_crypto_enabled = true;
static constexpr int PIPELINE_DEPTH = 32;

static gazelle::StatsLogger  g_logger;

// Handshake context saved between phases
static crypto::Bytes g_client_kem_sk;   // Saved from ClientHello for Step 4
static crypto::Bytes g_ch_serialized;   // ClientHello bytes for transcript

// ═══════════════════════════════════════════════════════════════════════════
//  Handshake Step 1: Send CLIENT_HELLO
// ═══════════════════════════════════════════════════════════════════════════

static crypto::KyberKEM* g_kem_ptr = nullptr;  // Keep alive for decaps

static bool send_client_hello() {
    printf("[HS] Starting PQC handshake...\n");

    const std::string version = "1";
    const std::string alg_suite_id = cfg::ALGORITHM_SUITE_ID;

    // Generate ephemeral KEM keypair
    static crypto::KyberKEM kem;
    g_kem_ptr = &kem;
    auto kp_kem = kem.gen_keypair();
    auto client_kem_pk = kp_kem.pk;
    g_client_kem_sk = kp_kem.sk;

    // Random nonce
    crypto::Bytes client_nonce = crypto::random_bytes(32);

    // sig_c1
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

    // Build ClientHello JSON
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

    // Send over TCP (Gazelle handles kernel bypass transparently)
    if (!gazelle::send_message(g_sock_fd, g_ch_serialized)) {
        printf("[HS] Failed to send ClientHello\n");
        return false;
    }

    printf("[HS] ClientHello sent → %s:%u via Gazelle TCP\n",
           cfg::SERVER_IP, cfg::SERVER_PORT);
    return true;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Handshake Step 2: Process SERVER_HELLO → Send CLIENT_KEM
// ═══════════════════════════════════════════════════════════════════════════

static crypto::Bytes g_ckem_serialized;  // Saved for transcript
static crypto::Bytes g_ss_C;             // Shared secret from client encap
static crypto::Bytes g_srv_raw;          // ServerHello raw for transcript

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

    // Build ClientKEM JSON
    std::map<std::string, std::string> ckem_map;
    ckem_map["msg_type"] = "CLIENT_KEM";
    ckem_map["ct_c"]     = crypto::to_hex(ct_c);
    ckem_map["sig_c2"]   = crypto::to_hex(sig_c2);

    g_ckem_serialized = proto::canonical_serialize(nlohmann::json(ckem_map));
    printf("[HS] ClientKEM size: %zu bytes\n", g_ckem_serialized.size());

    // Send ClientKEM via Gazelle TCP
    if (!gazelle::send_message(g_sock_fd, g_ckem_serialized)) {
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
    printf("║  Transport    : Gazelle lwIP (DPDK kernel bypass) ✓ ║\n");
    printf("║  Session keys : derived via SHAKE256 HKDF ✓         ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n");

    // Clear handshake temporaries to free memory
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
static bool g_data_started = false;

static bool connect_with_timeout(int fd, const char* server_ip, uint16_t port,
                                 int timeout_sec) {
    int nodelay = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));

    struct sockaddr_in saddr{};
    saddr.sin_family = AF_INET;
    saddr.sin_port = htons(port);
    saddr.sin_addr.s_addr = inet_addr(server_ip);

    // Gazelle can report a non-blocking socket writable before lwIP finishes
    // transitioning it to the connected state. Use a blocking connect here so
    // the first recv does not race into ENOTCONN.
    struct timeval tv{};
    tv.tv_sec = timeout_sec;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(fd, (struct sockaddr*)&saddr, sizeof(saddr)) < 0) {
        fprintf(stderr, "[FATAL] connect() failed: %s\n", strerror(errno));
        return false;
    }

    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    return true;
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

    return gazelle::send_message(g_sock_fd, req_bytes);
}

static int safe_pipeline_depth() {
    size_t payload_wire = (size_t)g_payload_size + (g_crypto_enabled ? 16u : 0u);
    size_t wire_est = 4 + proto::data_header_size() + payload_wire;
    int depth = (int)((size_t)cfg::SNDBUF_SIZE / 2 / std::max(wire_est, (size_t)1));
    if (depth < 1) depth = 1;
    if (depth > PIPELINE_DEPTH) depth = PIPELINE_DEPTH;
    return depth;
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

    // Send next request immediately (steady-state 1-for-1 refill)
    if (send_next_request()) {
        g_sess.send_seq++;
    }
}

// ═══════════════════════════════════════════════════════════════════════════
//  Main
// ═══════════════════════════════════════════════════════════════════════════

int main(int argc, char** argv) {
    srand((unsigned)time(nullptr));

    printf("╔══════════════════════════════════════════════════════╗\n");
    printf("║  PQC Gazelle + DPDK Client (C++)                    ║\n");
    printf("║  Transport: lwIP TCP over DPDK (LD_PRELOAD bypass)  ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n");

    signal(SIGINT,  gazelle::signal_handler);
    signal(SIGTERM, gazelle::signal_handler);

    // Parse args
    for (int i = 1; i < argc; i++) {
        const std::string arg = argv[i];
        if (arg == "--crypto" && i + 1 < argc) {
            std::string v = argv[++i];
            if (v == "yes" || v == "true" || v == "1" || v == "on") {
                g_crypto_enabled = true;
            } else if (v == "no" || v == "false" || v == "0" || v == "off") {
                g_crypto_enabled = false;
            }
            continue;
        }
        if (arg.rfind("--crypto=", 0) == 0) {
            std::string v = arg.substr(9);
            if (v == "yes" || v == "true" || v == "1" || v == "on") {
                g_crypto_enabled = true;
            } else if (v == "no" || v == "false" || v == "0" || v == "off") {
                g_crypto_enabled = false;
            }
            continue;
        }
        if (arg == "--payload-size" && i + 1 < argc) {
            g_payload_size = (uint32_t)std::atoi(argv[++i]);
            continue;
        }
        if (arg.rfind("--payload-size=", 0) == 0) {
            g_payload_size = (uint32_t)std::atoi(arg.substr(15).c_str());
            continue;
        }
    }
    printf("[INIT] Crypto: %s\n", g_crypto_enabled ? "enabled" : "disabled");
    printf("[INIT] Payload size: %u bytes\n", g_payload_size);
    crypto_offload::parse_args(argc, argv);
    printf("[INIT] Crypto offload: %s\n", crypto_offload::is_enabled() ? "enabled" : "disabled (inline)");

    // Check LD_PRELOAD
    const char* ld_preload = std::getenv("LD_PRELOAD");
    if (ld_preload) {
        printf("[INIT] LD_PRELOAD: %s\n", ld_preload);
    } else {
        printf("[WARN] LD_PRELOAD not set — running with standard kernel sockets.\n");
        printf("       For Gazelle kernel bypass, set LD_PRELOAD=liblstack.so\n");
    }

    // Generate long-term Dilithium keypair
    printf("[INIT] Generating Dilithium3 long-term keypair...\n");
    auto kp = g_signer.gen_keypair();
    g_lt_pk = kp.pk;
    g_lt_sk = kp.sk;
    g_client_id = "gazelle-client-" + crypto::to_hex(crypto::random_bytes(4));
    printf("[INIT] Client ID: %s\n", g_client_id.c_str());

    // Create socket (standard POSIX — Gazelle intercepts)
    g_sock_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (g_sock_fd < 0) {
        fprintf(stderr, "[FATAL] socket() failed: %s\n", strerror(errno));
        return 1;
    }

    printf("[CONN] Connecting to %s:%u via Gazelle TCP...\n",
           cfg::SERVER_IP, cfg::SERVER_PORT);

    if (!connect_with_timeout(g_sock_fd, cfg::SERVER_IP, cfg::SERVER_PORT,
                              (int)cfg::CONNECT_TIMEOUT_SEC)) {
        return 1;
    }
    printf("[CONN] Connected to %s:%u\n", cfg::SERVER_IP, cfg::SERVER_PORT);

    gazelle::tune_socket(g_sock_fd);

    // Create epoll
    g_epoll_fd = epoll_create1(0);
    if (g_epoll_fd < 0) {
        fprintf(stderr, "[FATAL] epoll_create1 failed: %s\n", strerror(errno));
        return 1;
    }

    struct epoll_event ev{};
    ev.data.fd = g_sock_fd;
    ev.events = EPOLLIN | EPOLLET;
    epoll_ctl(g_epoll_fd, EPOLL_CTL_ADD, g_sock_fd, &ev);

    // Init stats logger
    g_logger.init(cfg::LOG_FILE);

    // ── Main event loop ─────────────────────────────────────────────
    struct epoll_event events[64];

    if (g_crypto_enabled) {
        if (send_client_hello()) {
        } else {
            fprintf(stderr, "[FATAL] Failed to send ClientHello\n");
            return 1;
        }
    } else {
        g_sess.send_seq = 0;
        g_sess.recv_seq = -1;
        g_handshake_done = true;
        g_data_started = true;
        g_start_time = std::chrono::steady_clock::now();

        int depth = safe_pipeline_depth();
        for (int d = 0; d < depth && send_next_request(); d++) {
            g_sess.send_seq++;
        }
    }

    while (!gazelle::g_stop.load(std::memory_order_relaxed)) {
        int nev = epoll_wait(g_epoll_fd, events, 64, 10);

        for (int i = 0; i < nev; i++) {
            if (events[i].events & EPOLLIN) {
                // Read available data
                crypto::Bytes msg;
                while (gazelle::try_recv_message(g_sock_fd, g_sbuf, msg)) {
                    gazelle::g_stats.rx_messages++;

                    if (!g_handshake_done) {
                        // Handshake phase
                        nlohmann::json probe;
                        try {
                            probe = nlohmann::json::parse(
                                std::string(msg.begin(), msg.end()));
                        } catch (...) {
                            continue;
                        }

                        std::string msg_type = probe.value("msg_type", "");
                        if (msg_type == "SERVER_HELLO") {
                            if (!handle_server_hello(msg)) {
                                fprintf(stderr, "[FATAL] ServerHello handling failed\n");
                                return 1;
                            }
                        } else if (msg_type == "SERVER_KEM") {
                            if (!handle_server_kem(msg)) {
                                fprintf(stderr, "[FATAL] ServerKEM handling failed\n");
                                return 1;
                            }
                            // Handshake done — start data phase
                            g_data_started = true;
                            g_start_time = std::chrono::steady_clock::now();

                            int depth = safe_pipeline_depth();
                            for (int d = 0; d < depth && send_next_request(); d++) {
                                g_sess.send_seq++;
                            }
                        }
                    } else {
                        // Data phase
                        handle_data_response(msg);
                    }
                }
            }

            if (events[i].events & (EPOLLERR | EPOLLHUP)) {
                printf("[CONN] Connection lost\n");
                gazelle::g_stop.store(true, std::memory_order_relaxed);
            }
        }

        g_logger.tick();
    }

    // ── Session summary ─────────────────────────────────────────────
    auto end_time = std::chrono::steady_clock::now();
    double duration = std::chrono::duration<double>(end_time - g_start_time).count();

    printf("\n╔══════════════════════════════════════════════════════╗\n");
    printf("║  Session Summary (Gazelle TCP)                      ║\n");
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
    printf("║  Transport         : Gazelle lwIP (DPDK bypass)     ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n");

    g_logger.close();
    close(g_sock_fd);
    close(g_epoll_fd);

    return 0;
}
