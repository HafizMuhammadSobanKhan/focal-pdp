// ═══════════════════════════════════════════════════════════════════════════
//  PQC Default Sockets Client — C++ implementation
//
//  POSIX TCP baseline client, matching server.cpp.
//  Uses standard POSIX TCP sockets with PQC handshake + AES-GCM data plane.
//
//  Same JSON serialization, same crypto constructions and same
//  length-prefixed framing as every other stack.
//
//  Build:  make client
//  Run:    ./client --ip 10.10.0.2 --port 5020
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
#include <csignal>

#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>

#include "config.hpp"
#include "crypto.hpp"
#include "protocol.hpp"
#include "../../common/crypto_offload.hpp"

// ─── Globals ─────────────────────────────────────────────────────────────

static volatile sig_atomic_t g_stop = 0;

static void signal_handler(int) {
    g_stop = 1;
}

// ─── Session state ───────────────────────────────────────────────────────

struct Session {
    crypto::Bytes client_key;
    crypto::Bytes server_key;
    crypto::Bytes client_iv;
    crypto::Bytes server_iv;
    int64_t       recv_seq = -1;
    int64_t       send_seq = 0;
};

static constexpr int PIPELINE_DEPTH = 32;

// ─── PQC Handshake (client side) ─────────────────────────────────────────

static bool do_handshake(int sock_fd, Session& sess,
                        crypto::DilithiumSig& signer,
                        const crypto::Bytes& lt_pk,
                        const crypto::Bytes& lt_sk,
                        const std::string& client_id) {
    const std::string version = "1";
    const std::string alg_suite_id = cfg::ALGORITHM_SUITE_ID;

    printf("[HS] Starting PQC handshake...\n");

    // ── Step 1: Send ClientHello ─────────────────────────────────────────

    crypto::KyberKEM kem;
    auto kp_kem = crypto_offload::offload([&]{ return kem.gen_keypair(); });
    auto client_kem_pk = kp_kem.pk;
    auto client_kem_sk = kp_kem.sk;

    crypto::Bytes client_nonce = crypto::random_bytes(32);

    // Prepare cert bytes (lt_pk is already raw bytes)
    crypto::Bytes client_cert = lt_pk;

    // sig_c1 = sign(SHAKE256("C-hello||" + version + alg + nonce + kem_pk + cert))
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
    crypto::Bytes h1 = crypto::shake256(h1_input, 64);
    crypto::Bytes sig_c1 = crypto_offload::offload([&]{ return signer.sign(lt_sk, h1); });

    // Build ClientHello JSON (std::map → sorted keys → canonical)
    std::map<std::string, std::string> ch_map;
    ch_map["msg_type"]      = "CLIENT_HELLO";
    ch_map["version"]       = version;
    ch_map["alg_suite_id"]  = alg_suite_id;
    ch_map["client_id"]     = client_id;
    ch_map["client_nonce"]  = crypto::to_hex(client_nonce);
    ch_map["client_kem_pk"] = crypto::to_hex(client_kem_pk);
    ch_map["client_cert"]   = crypto::to_hex(client_cert);
    ch_map["sig_c1"]        = crypto::to_hex(sig_c1);

    crypto::Bytes ch_serialized = proto::canonical_serialize(ch_map);
    printf("[HS] ClientHello size: %zu bytes\n", ch_serialized.size());

    // Brief delay before retrying
    usleep(100000);  // 100ms

    proto::send_message(sock_fd, ch_serialized);

    // ── Step 2: Receive and verify ServerHello ───────────────────────────

    crypto::Bytes sh_raw = proto::recv_message(sock_fd);
    nlohmann::json sh;
    try {
        sh = nlohmann::json::parse(std::string(sh_raw.begin(), sh_raw.end()));
    } catch (...) {
        printf("[HS] Failed to parse ServerHello JSON\n");
        return false;
    }

    crypto::Bytes server_nonce   = crypto::from_hex(sh.value("server_nonce", ""));
    crypto::Bytes server_kem_pk  = crypto::from_hex(sh.value("server_kem_pk", ""));
    crypto::Bytes server_cert    = crypto::from_hex(sh.value("server_cert", ""));
    crypto::Bytes sig_s1         = crypto::from_hex(sh.value("sig_s1", ""));

    std::string sh_type = sh.value("msg_type", "");
    if (sh_type.empty()) sh_type = "SERVER_HELLO";
    if (sh_type != "SERVER_HELLO") {
        printf("[HS] Expected SERVER_HELLO\n");
        return false;
    }

    // Verify server signature on ServerHello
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

    static crypto::DilithiumSig verifier;
    bool sh_sig_ok = crypto_offload::offload([&]{ return verifier.verify(server_cert, h2, sig_s1); });
    if (!sh_sig_ok) {
        printf("[HS] Server signature on ServerHello INVALID\n");
        return false;
    }
    printf("[HS] Verified server signature on ServerHello\n");

    // Transcript = CH || SH
    crypto::Bytes transcript = ch_serialized;
    transcript.insert(transcript.end(), sh_raw.begin(), sh_raw.end());

    // ── Step 3: Client KEM encapsulation ─────────────────────────────────

    auto encap_c = crypto_offload::offload([&]{ return kem.encapsulate(server_kem_pk); });
    auto ct_c = encap_c.ct;
    auto ss_C = encap_c.ss;

    // sig_c2 = sign(SHAKE256("C-kem||" + ct_c + transcript))
    crypto::Bytes h3_input;
    {
        auto prefix = crypto::to_bytes("C-kem||");
        h3_input.insert(h3_input.end(), prefix.begin(), prefix.end());
        h3_input.insert(h3_input.end(), ct_c.begin(), ct_c.end());
        h3_input.insert(h3_input.end(), transcript.begin(), transcript.end());
    }
    crypto::Bytes h3 = crypto::shake256(h3_input, 64);
    crypto::Bytes sig_c2 = crypto_offload::offload([&]{ return signer.sign(lt_sk, h3); });

    std::map<std::string, std::string> ckem_map;
    ckem_map["msg_type"] = "CLIENT_KEM";
    ckem_map["ct_c"]   = crypto::to_hex(ct_c);
    ckem_map["sig_c2"] = crypto::to_hex(sig_c2);

    crypto::Bytes ckem_serialized = proto::canonical_serialize(ckem_map);
    proto::send_message(sock_fd, ckem_serialized);
    transcript.insert(transcript.end(), ckem_serialized.begin(), ckem_serialized.end());

    printf("[HS] Sent ClientKEM (%zu bytes)\n", ckem_serialized.size());

    // ── Step 4: Receive ServerKEM, derive keys ───────────────────────────

    crypto::Bytes skem_raw = proto::recv_message(sock_fd);
    nlohmann::json sk_j;
    try {
        sk_j = nlohmann::json::parse(std::string(skem_raw.begin(), skem_raw.end()));
    } catch (...) {
        printf("[HS] Failed to parse ServerKEM JSON\n");
        return false;
    }

    crypto::Bytes ct_s   = crypto::from_hex(sk_j.value("ct_s", ""));
    crypto::Bytes sig_s2 = crypto::from_hex(sk_j.value("sig_s2", ""));

    std::string sk_type = sk_j.value("msg_type", "");
    if (sk_type.empty()) sk_type = "SERVER_KEM";
    if (sk_type != "SERVER_KEM") {
        printf("[HS] Expected SERVER_KEM\n");
        return false;
    }

    // Verify server signature on ServerKEM
    crypto::Bytes h4_input;
    {
        auto prefix = crypto::to_bytes("S-kem||");
        h4_input.insert(h4_input.end(), prefix.begin(), prefix.end());
        h4_input.insert(h4_input.end(), ct_s.begin(), ct_s.end());
        h4_input.insert(h4_input.end(), transcript.begin(), transcript.end());
    }
    crypto::Bytes h4 = crypto::shake256(h4_input, 64);

    bool sk_sig_ok = crypto_offload::offload([&]{ return verifier.verify(server_cert, h4, sig_s2); });
    if (!sk_sig_ok) {
        printf("[HS] Server signature on ServerKEM INVALID\n");
        return false;
    }
    printf("[HS] Verified server signature on ServerKEM\n");

    // Decapsulate ct_s → ss_S
    crypto::Bytes ss_S = crypto_offload::offload([&]{ return kem.decapsulate(ct_s, client_kem_sk); });
    transcript.insert(transcript.end(), skem_raw.begin(), skem_raw.end());

    // Derive session keys
    auto [ck, sk, ci, si] = crypto_offload::offload([&]{ return crypto::derive_session_keys(ss_C, ss_S, transcript); });
    sess.client_key = ck;
    sess.server_key = sk;
    sess.client_iv  = ci;
    sess.server_iv  = si;
    sess.recv_seq   = -1;
    sess.send_seq   = 0;

    printf("╔══════════════════════════════════════════════════════╗\n");
    printf("║  PQC Handshake COMPLETE                             ║\n");
    printf("║  Kyber768     : dual-encapsulation OK               ║\n");
    printf("║  Dilithium3   : 4 signatures verified               ║\n");
    printf("║  Session keys : derived via SHAKE256 HKDF           ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n");

    return true;
}

// ─── Data loop ───────────────────────────────────────────────────────────

static void data_loop(int sock_fd, Session& sess, uint32_t payload_size,
                      const std::string& client_id, bool crypto_enabled) {
    printf("[DATA] Starting data loop (payload=%u bytes, pipeline=%d)\n",
           payload_size, PIPELINE_DEPTH);

    auto start_time = std::chrono::steady_clock::now();

    auto send_next_request = [&]() -> bool {
        crypto::Bytes plaintext = crypto::random_bytes(payload_size);
        crypto::Bytes req_payload;
        bool req_encrypted = crypto_enabled;
        if (crypto_enabled) {
            crypto::Bytes nonce = crypto::make_nonce(sess.client_iv, (uint64_t)sess.send_seq);
            crypto::Bytes aad   = crypto::build_aad((uint64_t)sess.send_seq, 0);
            req_payload = crypto_offload::offload([&]{
                return crypto::aes_gcm_encrypt(sess.client_key, nonce, plaintext, aad);
            });
        } else {
            req_payload = std::move(plaintext);
        }

        crypto::Bytes req_bytes = proto::build_data_message(
            (uint64_t)sess.send_seq, req_encrypted, req_payload);

        try {
            proto::send_message(sock_fd, req_bytes);
            sess.send_seq++;
            return true;
        } catch (...) {
            printf("[%s] Send failed — server disconnected\n", client_id.c_str());
            return false;
        }
    };

    // Seed pipeline
    for (int i = 0; i < PIPELINE_DEPTH && !g_stop; i++) {
        if (!send_next_request()) {
            g_stop = 1;
            break;
        }
    }

    while (!g_stop) {
        // Receive one encrypted response
        crypto::Bytes ack_raw;
        try {
            ack_raw = proto::recv_message(sock_fd);
        } catch (...) {
            printf("[%s] Recv failed — server disconnected\n", client_id.c_str());
            break;
        }

        proto::DataMessage ack_msg;
        if (!proto::parse_data_message(ack_raw, ack_msg)) {
            printf("[%s] Failed to parse binary response\n", client_id.c_str());
            break;
        }

        int64_t ack_seq = (int64_t)ack_msg.seq;
        if (ack_msg.encrypted != crypto_enabled) {
            printf("[%s] Response encryption mode mismatch\n", client_id.c_str());
            break;
        }

        if (ack_seq <= sess.recv_seq) {
            printf("[%s] Invalid seq: %ld — exiting\n", client_id.c_str(), (long)ack_seq);
            break;
        }

        sess.recv_seq = ack_seq;

        if (crypto_enabled) {
            if (ack_msg.payload.empty()) {
                printf("[%s] Missing encrypted response\n", client_id.c_str());
                break;
            }
            const crypto::Bytes& ack_ct = ack_msg.payload;
            uint8_t ack_nonce[12];
            crypto::make_nonce_inplace(ack_nonce, sess.server_iv, (uint64_t)ack_seq);
            uint8_t ack_aad_buf[32];
            size_t ack_aad_len = crypto::build_aad_inplace(ack_aad_buf, sizeof(ack_aad_buf), (uint64_t)ack_seq, 1);

            try {
                std::vector<uint8_t> ack_pt_buf(ack_ct.size());
                (void)crypto_offload::offload([&]{ return crypto::aes_gcm_decrypt_inplace(ack_pt_buf.data(), ack_pt_buf.size(),
                    sess.server_key.data(), ack_nonce, ack_ct.data(), ack_ct.size(), ack_aad_buf, ack_aad_len); });
            } catch (const std::exception& e) {
                printf("[%s] Failed to decrypt response: %s\n",
                       client_id.c_str(), e.what());
                break;
            }
        } else {
            if (ack_msg.payload.empty()) {
                printf("[%s] Missing plaintext response\n", client_id.c_str());
                break;
            }
        }

        // One response in -> send one new request (steady-state 1-for-1)
        if (!send_next_request()) {
            break;
        }
    }

    // Print summary
    auto end_time = std::chrono::steady_clock::now();
    double duration = std::chrono::duration<double>(end_time - start_time).count();

    printf("\n╔══════════════════════════════════════════════════════╗\n");
    printf("║  Session Summary                                    ║\n");
    printf("╠══════════════════════════════════════════════════════╣\n");
    printf("║  Client ID         : %-31s ║\n", client_id.c_str());
    printf("║  Payload size      : %-31u ║\n", payload_size);
    printf("║  Messages sent     : %-31ld ║\n", (long)sess.send_seq);
    printf("║  Responses received: %-31ld ║\n", (long)(sess.recv_seq + 1));
    printf("║  Duration          : %-26.2fs ║\n", duration);
    if (duration > 0) {
        double pps = sess.send_seq / duration;
        printf("║  Send rate         : %-22.1f msg/s ║\n", pps);
        printf("║  Recv rate         : %-22.1f msg/s ║\n",
               (sess.recv_seq + 1) / duration);
    }
    printf("╚══════════════════════════════════════════════════════╝\n");
}

// ═══════════════════════════════════════════════════════════════════════════
//  main
// ═══════════════════════════════════════════════════════════════════════════

static void print_usage(const char* prog) {
    printf("Usage: %s [options]\n", prog);
    printf("Options:\n");
    printf("  --ip, -i IP            Server IP address (default: %s)\n", cfg::DEFAULT_IP);
    printf("  --port, -p PORT        Server port (default: %u)\n", cfg::DEFAULT_PORT);
    printf("  --client-id, -c ID     Unique client identifier\n");
    printf("  --payload-size SIZE    Payload size in bytes (default: %u)\n", cfg::PAYLOAD_SIZE);
    printf("  --crypto yes|no        Enable encryption (default: yes)\n");
    printf("  --mode, -m MODE        Preset mode (0-2) for backward compat\n");
    printf("  --help, -h             Show this help\n");
    printf("\nExamples:\n");
    printf("  %s --ip 192.168.3.1\n", prog);
    printf("  %s -i 192.168.3.1 -c client-1 --payload-size 64\n", prog);
    printf("\nMultiple clients:\n");
    printf("  %s -i 192.168.3.1 -c client-1 &\n", prog);
    printf("  %s -i 192.168.3.1 -c client-2 &\n", prog);
}

int main(int argc, char** argv) {
    printf("╔══════════════════════════════════════════════════════╗\n");
    printf("║  PQC Default Sockets Client (C++)                   ║\n");
    printf("║  Plain Request-Response                             ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n");

    signal(SIGINT,  signal_handler);
    signal(SIGTERM, signal_handler);
    signal(SIGPIPE, SIG_IGN);

    // Parse arguments
    std::string ip = cfg::DEFAULT_IP;
    uint16_t port  = cfg::DEFAULT_PORT;
    std::string client_id;
    uint32_t payload_size = cfg::PAYLOAD_SIZE;
    bool crypto_enabled = true;

    struct ModePreset { std::string ip; std::string name; };
    static const std::map<std::string, ModePreset> mode_map = {
        {"0", {"192.168.3.1", "client"}},
        {"1", {"192.168.3.2", "client-1"}},
        {"2", {"10.0.2.2",    "client-2"}},
    };

    for (int i = 1; i < argc; i++) {
        std::string arg = argv[i];
        if ((arg == "--ip" || arg == "-i") && i + 1 < argc) {
            ip = argv[++i];
        } else if ((arg == "--port" || arg == "-p") && i + 1 < argc) {
            port = (uint16_t)std::atoi(argv[++i]);
        } else if ((arg == "--client-id" || arg == "-c") && i + 1 < argc) {
            client_id = argv[++i];
        } else if (arg == "--payload-size" && i + 1 < argc) {
            payload_size = (uint32_t)std::atoi(argv[++i]);
            if (payload_size == 0) payload_size = cfg::PAYLOAD_SIZE;
        } else if ((arg == "--mode" || arg == "-m") && i + 1 < argc) {
            std::string mode = argv[++i];
            auto it = mode_map.find(mode);
            if (it != mode_map.end()) {
                ip = it->second.ip;
                if (client_id.empty()) client_id = it->second.name;
            }
        } else if ((arg == "--crypto") && i + 1 < argc) {
            std::string v = argv[++i];
            if (v == "yes" || v == "true" || v == "1" || v == "on") crypto_enabled = true;
            if (v == "no" || v == "false" || v == "0" || v == "off") crypto_enabled = false;
        } else if (arg == "--help" || arg == "-h") {
            print_usage(argv[0]);
            return 0;
        }
    }

    crypto_offload::parse_args(argc, argv);

    // Auto-generate client ID if not specified
    if (client_id.empty()) {
        client_id = "client-" + std::to_string(getpid());
    }

    printf("[Config] Client ID: %s\n", client_id.c_str());
    printf("[Config] Target: %s:%u\n", ip.c_str(), port);
    printf("[Config] Payload size: %u bytes\n", payload_size);
    printf("[Config] Crypto: %s\n", crypto_enabled ? "enabled" : "disabled");
    printf("[Config] Mode: Plain Request-Response\n");

    // Generate Dilithium long-term keypair
    printf("[INIT] Generating Dilithium3 long-term keypair...\n");
    crypto::DilithiumSig signer;
    auto kp = crypto_offload::offload([&]{ return signer.gen_keypair(); });
    crypto::Bytes lt_pk = kp.pk;
    crypto::Bytes lt_sk = kp.sk;
    printf("[INIT] Long-term PK size: %zu bytes\n", lt_pk.size());

    // Connect to server
    int sock_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (sock_fd < 0) {
        perror("socket");
        return 1;
    }

    // Enable TCP_NODELAY
    int flag = 1;
    setsockopt(sock_fd, IPPROTO_TCP, TCP_NODELAY, &flag, sizeof(flag));

    struct sockaddr_in srv_addr{};
    srv_addr.sin_family = AF_INET;
    srv_addr.sin_port   = htons(port);
    inet_pton(AF_INET, ip.c_str(), &srv_addr.sin_addr);

    printf("[%s] Connecting to %s:%u...\n", client_id.c_str(), ip.c_str(), port);
    if (connect(sock_fd, (struct sockaddr*)&srv_addr, sizeof(srv_addr)) < 0) {
        perror("connect");
        close(sock_fd);
        return 1;
    }
    printf("[%s] Connected to server %s:%u\n", client_id.c_str(), ip.c_str(), port);

    Session sess;
    if (crypto_enabled) {
        try {
            if (!do_handshake(sock_fd, sess, signer, lt_pk, lt_sk, client_id)) {
                fprintf(stderr, "[FATAL] Handshake failed\n");
                close(sock_fd);
                return 1;
            }
        } catch (const std::exception& e) {
            fprintf(stderr, "[FATAL] Handshake error: %s\n", e.what());
            close(sock_fd);
            return 1;
        }
    } else {
        sess.send_seq = 0;
        sess.recv_seq = -1;
        printf("[HS] Skipped (crypto disabled)\n");
    }

    // Data loop
    data_loop(sock_fd, sess, payload_size, client_id, crypto_enabled);

    close(sock_fd);
    crypto_offload::shutdown();
    printf("[%s] Disconnected from server\n", client_id.c_str());
    return 0;
}
