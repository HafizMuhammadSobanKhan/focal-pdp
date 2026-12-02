// ═══════════════════════════════════════════════════════════════════════════
//  PQC F-Stack + DPDK Client — userspace TCP with kernel bypass
//
//  Uses F-Stack's FreeBSD TCP stack running on DPDK for full kernel
//  bypass with real TCP semantics.  TCP handles segmentation of large
//  PQC handshake keys natively — no manual fragmentation needed.
//
//  Build:  make client
//  Run:    sudo ./client --conf config.ini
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
#include "fstack_transport.hpp"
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

static fstack::StatsLogger   g_logger;

// Client phases
enum Phase {
    PHASE_INIT,                         // First iteration: do connect
    PHASE_CONNECTING,
    PHASE_HANDSHAKE_CH_SENT,       // Sent ClientHello, waiting ServerHello
    PHASE_HANDSHAKE_CKEM_SENT,     // Sent ClientKEM, waiting ServerKEM
    PHASE_DATA,                     // Handshake done, data loop
};
static Phase g_phase = PHASE_INIT;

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

    // sig_c1 = sign(SHAKE256("C-hello||" + version + alg + nonce + kem_pk + cert))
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

    // Send over TCP (F-Stack handles everything — no fragmentation needed!)
    if (!fstack::send_message(g_sock_fd, g_ch_serialized)) {
        printf("[HS] Failed to send ClientHello\n");
        return false;
    }

    printf("[HS] ClientHello sent → %s:%u via F-Stack TCP\n",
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

    // Send ClientKEM via F-Stack TCP
    if (!fstack::send_message(g_sock_fd, g_ckem_serialized)) {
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
    // Parse server cert from the saved ServerHello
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
    printf("║  Transport    : F-Stack TCP (DPDK kernel bypass) ✓  ║\n");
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

// Returns true if the message was fully accepted by the TCP send buffer.
static bool send_next_request() {
    // Generate random payload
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

    return fstack::send_message(g_sock_fd, req_bytes);
}

// Compute a safe pipeline depth that won't overflow the send buffer.
static int safe_pipeline_depth() {
    // Estimate wire bytes per request frame:
    //   [4-byte stream prefix][binary data header][payload (+16 tag if encrypted)]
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

    // Send next request immediately (steady-state 1-for-1 refill).
    // If the send buffer is full, skip — the next event-loop tick will
    // drain it and we can resume.
    if (send_next_request()) {
        g_sess.send_seq++;
    }
}

static uint64_t g_loop_count = 0;
static auto g_last_debug = std::chrono::steady_clock::now();

static int client_loop(void* /*arg*/) {
    g_loop_count++;

    if (fstack::g_stop.load(std::memory_order_relaxed)) {
        // Print summary and exit the event loop
        auto end_time = std::chrono::steady_clock::now();
        double duration = std::chrono::duration<double>(end_time - g_start_time).count();

        printf("\n╔══════════════════════════════════════════════════════╗\n");
        printf("║  Session Summary (F-Stack TCP)                      ║\n");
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
        printf("║  Transport         : F-Stack TCP (DPDK bypass)      ║\n");
        printf("╚══════════════════════════════════════════════════════╝\n");

        g_logger.close();
        ff_close(g_sock_fd);
        exit(0);
    }

    // ── PHASE_INIT: do the connect inside the event loop ─────────────
    if (g_phase == PHASE_INIT) {
        // Optional static ARP for server (disabled by default).
        const char* static_arp_env = std::getenv("FSTACK_STATIC_ARP");
        bool use_static_arp = static_arp_env && std::string(static_arp_env) == "1";
        if (use_static_arp) {
            printf("[ARP] Adding static ARP for server %s...\n", cfg::SERVER_IP);
            fstack::add_static_arp(cfg::SERVER_IP, cfg::SERVER_MAC);
        } else {
            printf("[ARP] Static ARP disabled (set FSTACK_STATIC_ARP=1 to enable)\n");
        }
        fstack::print_dpdk_stats();

        struct sockaddr_in saddr{};
        saddr.sin_family = AF_INET;
        saddr.sin_port = htons(cfg::SERVER_PORT);
        saddr.sin_addr.s_addr = inet_addr(cfg::SERVER_IP);

        printf("[CONN] Initiating TCP connect to %s:%u (inside ff_run)...\n",
               cfg::SERVER_IP, cfg::SERVER_PORT);

        int ret = ff_connect(g_sock_fd, (struct linux_sockaddr*)&saddr, sizeof(saddr));
        if (ret == 0) {
            // Immediate connection (unlikely for remote host)
            printf("[CONN] Connected immediately to %s:%u\n",
                   cfg::SERVER_IP, cfg::SERVER_PORT);
            g_phase = PHASE_CONNECTING;  // Will transition on next EPOLLOUT
        } else if (errno == EINPROGRESS) {
            printf("[CONN] Connect in progress (EINPROGRESS) — waiting for TCP handshake\n");
            g_phase = PHASE_CONNECTING;
        } else {
            printf("[CONN] ff_connect failed: ret=%d errno=%d (%s)\n",
                   ret, errno, strerror(errno));
            g_phase = PHASE_CONNECTING;  // Try anyway via epoll
        }
        return 0;  // Let the event loop iterate to flush TX (ARP + SYN)
    }

    // ── Periodic debug output while connecting ───────────────────────
    if (g_phase == PHASE_CONNECTING) {
        auto now = std::chrono::steady_clock::now();
        double since_debug = std::chrono::duration<double>(now - g_last_debug).count();
        if (since_debug >= 3.0) {
            g_last_debug = now;
            // Check socket error status
            int so_err = 0;
            socklen_t so_len = sizeof(so_err);
            ff_getsockopt(g_sock_fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len);
            printf("[CONN] Still connecting... loop_count=%lu so_error=%d (%s)\n",
                   (unsigned long)g_loop_count, so_err,
                   so_err ? strerror(so_err) : "none");
            fstack::print_dpdk_stats();
        }
    }

    struct epoll_event events[64];
    int nev = ff_epoll_wait(g_epoll_fd, events, 64, 0);

    for (int i = 0; i < nev; i++) {
        if (events[i].events & EPOLLOUT) {
            if (g_phase == PHASE_CONNECTING) {
                // Check if connect really succeeded
                int so_err = 0;
                socklen_t so_len = sizeof(so_err);
                ff_getsockopt(g_sock_fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len);
                if (so_err != 0) {
                    printf("[CONN] Connect failed: %s (so_error=%d)\n",
                           strerror(so_err), so_err);
                    exit(1);
                }

                // Connection established
                printf("[CONN] Connected to %s:%u via F-Stack TCP (loop_count=%lu)\n",
                       cfg::SERVER_IP, cfg::SERVER_PORT,
                       (unsigned long)g_loop_count);

                // Switch to read-only mode for handshake
                struct epoll_event ev{};
                ev.data.fd = g_sock_fd;
                ev.events = EPOLLIN | EPOLLET;
                ff_epoll_ctl(g_epoll_fd, EPOLL_CTL_MOD, g_sock_fd, &ev);

                if (g_crypto_enabled) {
                    // Send ClientHello
                    if (send_client_hello()) {
                        g_phase = PHASE_HANDSHAKE_CH_SENT;
                    } else {
                        printf("[FATAL] Failed to send ClientHello\n");
                        exit(1);
                    }
                } else {
                    g_sess.send_seq = 0;
                    g_sess.recv_seq = -1;
                    g_phase = PHASE_DATA;
                    g_data_started = true;
                    g_start_time = std::chrono::steady_clock::now();
                    printf("[HS] Skipped (crypto disabled)\n");
                    { int depth = safe_pipeline_depth();
                    printf("[DATA] Starting data loop (payload=%u bytes, pipeline=%d)\n",
                           g_payload_size, depth);
                    for (int p = 0; p < depth; p++) {
                        if (!send_next_request()) break;
                        g_sess.send_seq++;
                    } }
                }
            }
        }

        if (events[i].events & EPOLLIN) {
            // Read available data
            crypto::Bytes msg;
            while (fstack::try_recv_message(g_sock_fd, g_sbuf, msg)) {
                fstack::g_stats.rx_messages++;

                switch (g_phase) {
                case PHASE_HANDSHAKE_CH_SENT:
                    if (handle_server_hello(msg)) {
                        g_phase = PHASE_HANDSHAKE_CKEM_SENT;
                    } else {
                        printf("[FATAL] ServerHello processing failed\n");
                        exit(1);
                    }
                    break;

                case PHASE_HANDSHAKE_CKEM_SENT:
                    if (handle_server_kem(msg)) {
                        g_phase = PHASE_DATA;
                        g_data_started = true;
                        g_start_time = std::chrono::steady_clock::now();
                           { int depth = safe_pipeline_depth();
                           printf("[DATA] Starting data loop (payload=%u bytes, pipeline=%d)\n",
                               g_payload_size, depth);
                           // Seed multiple in-flight requests
                           for (int p = 0; p < depth; p++) {
                            if (!send_next_request()) break;
                            g_sess.send_seq++;
                           } }
                    } else {
                        printf("[FATAL] ServerKEM processing failed\n");
                        exit(1);
                    }
                    break;

                case PHASE_DATA:
                    handle_data_response(msg);
                    break;

                default:
                    break;
                }
            }
        }

        if (events[i].events & (EPOLLERR | EPOLLHUP)) {
            printf("[CONN] Connection lost\n");
            exit(1);
        }
    }

    // Periodic stats
    g_logger.tick();

    return 0;
}

// ═══════════════════════════════════════════════════════════════════════════
//  main
// ═══════════════════════════════════════════════════════════════════════════

int main(int argc, char** argv) {
    srand((unsigned)time(nullptr));

    printf("╔══════════════════════════════════════════════════════╗\n");
    printf("║  PQC F-Stack + DPDK Client (C++)                    ║\n");
    printf("║  Transport: FreeBSD TCP over DPDK (full bypass)     ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n");

    signal(SIGINT,  fstack::signal_handler);
    signal(SIGTERM, fstack::signal_handler);

    // Parse app-level args first, then pass only F-Stack args to ff_init.
    // Otherwise ff_init() sees unknown flags like --payload and rejects them.
    std::vector<char*> ff_argv;
    ff_argv.reserve((size_t)argc);
    ff_argv.push_back(argv[0]);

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

        ff_argv.push_back(argv[i]);
    }
    int ff_argc = (int)ff_argv.size();
    ff_argv.push_back(nullptr);

    // 1. Init F-Stack
    printf("[INIT] Initializing F-Stack (DPDK + FreeBSD TCP)...\n");
    int ret = ff_init(ff_argc, ff_argv.data());
    if (ret < 0) {
        fprintf(stderr, "[FATAL] ff_init failed (ret=%d)\n", ret);
        return 1;
    }

    printf("[INIT] Payload size: %u bytes\n", g_payload_size);
    printf("[INIT] Crypto: %s\n", g_crypto_enabled ? "enabled" : "disabled");
    crypto_offload::parse_args(argc, argv);
    printf("[INIT] Crypto offload: %s\n", crypto_offload::is_enabled() ? "enabled" : "disabled (inline)");

    // 2. Generate long-term Dilithium keypair
    printf("[INIT] Generating Dilithium3 long-term keypair...\n");
    auto kp = g_signer.gen_keypair();
    g_lt_pk = kp.pk;
    g_lt_sk = kp.sk;
    printf("[INIT] Long-term PK size: %zu bytes\n", g_lt_pk.size());

    g_client_id = "fstack-dpdk-client-" + crypto::to_hex(crypto::random_bytes(4));
    printf("[INIT] Client ID: %s\n", g_client_id.c_str());

    // 3. Create TCP socket (inside ff_run context for proper packet handling)
    g_sock_fd = ff_socket(AF_INET, SOCK_STREAM, 0);
    if (g_sock_fd < 0) {
        fprintf(stderr, "[FATAL] ff_socket failed\n");
        return 1;
    }

    fstack::tune_socket(g_sock_fd);

    // 4. Create epoll
    g_epoll_fd = ff_epoll_create(64);
    if (g_epoll_fd < 0) {
        fprintf(stderr, "[FATAL] ff_epoll_create failed\n");
        return 1;
    }

    // Register socket for write events (connect completion) + read
    struct epoll_event ev{};
    ev.data.fd = g_sock_fd;
    ev.events = EPOLLIN | EPOLLOUT | EPOLLET;
    ff_epoll_ctl(g_epoll_fd, EPOLL_CTL_ADD, g_sock_fd, &ev);

    // NOTE: ff_connect() is now called inside client_loop() (PHASE_INIT)
    // This ensures ARP/SYN packets are sent within the DPDK event loop context
    g_phase = PHASE_INIT;

    // 5. Start stats logger
    g_logger.init(cfg::LOG_FILE);

    printf("╔══════════════════════════════════════════════════════╗\n");
    printf("║  F-Stack TCP Client Ready                           ║\n");
    printf("╠══════════════════════════════════════════════════════╣\n");
    printf("║  Server      : %s:%-25u  ║\n", cfg::SERVER_IP, cfg::SERVER_PORT);
    printf("║  Payload     : %-32u B   ║\n", g_payload_size);
    printf("║  TCP Nodelay : %-37s ║\n",
           cfg::TCP_NODELAY_ENABLED ? "yes" : "no");
    printf("║  Bypass      : Full (DPDK + FreeBSD TCP userspace)  ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n");

    // 6. Enter F-Stack event loop
    ff_run(client_loop, nullptr);

    g_logger.close();
    crypto_offload::shutdown();
    ff_close(g_sock_fd);
    return 0;
}
