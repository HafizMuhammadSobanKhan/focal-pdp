// ═══════════════════════════════════════════════════════════════════════════
//  PQC DPDK Client — direct NIC-access C++ implementation
//
//  A single process that talks to the NIC directly via the DPDK PMD —
//  no forwarder process and no shared-memory ring.
//
//  Build:  make client
//  Run:    sudo ./client -- [app-args]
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
#include "dpdk_transport.hpp"
#include "../../common/crypto_offload.hpp"

// ═══════════════════════════════════════════════════════════════════════════
//  Handshake
// ═══════════════════════════════════════════════════════════════════════════

struct SessionState {
    crypto::Bytes client_key;
    crypto::Bytes server_key;
    crypto::Bytes client_iv;
    crypto::Bytes server_iv;

    int64_t       send_seq = 0;
    int64_t       recv_seq = -1;

    uint32_t      server_ip   = 0;
    uint16_t      server_port = 0;
    uint8_t       server_mac[6] = {};
};

static dpdk::Transport       g_tx;
static crypto::DilithiumSig  g_signer;
static crypto::Bytes         g_lt_pk;
static crypto::Bytes         g_lt_sk;
static std::string           g_client_id;

// Use a fixed client source port for simplicity
static const uint16_t CLIENT_SRC_PORT = 12345;

// Runtime-configurable payload size (default from config.hpp, override with --payload/--payload-size)
static uint32_t g_payload_size = cfg::PAYLOAD_SIZE;
static bool g_crypto_enabled = true;
static constexpr int PIPELINE_DEPTH = 32;
static constexpr size_t kDataBufCap = 17000;
static constexpr size_t kMaxCryptoPlaintext = kDataBufCap - 16;

// ─── do_handshake ────────────────────────────────────────────────────────

static SessionState do_handshake() {
    printf("[HS] Starting PQC handshake...\n");

    const std::string version = "1";
    const std::string alg_suite_id = cfg::ALGORITHM_SUITE_ID;

    // ── Step 1: CLIENT_HELLO ─────────────────────────────────────────────

    // Generate ephemeral KEM keypair
    crypto::KyberKEM kem;
    auto kp_kem = kem.gen_keypair();
    auto client_kem_pk = kp_kem.pk;
    auto client_kem_sk = kp_kem.sk;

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

    // Build ClientHello JSON (std::map → sorted keys)
    std::map<std::string, std::string> ch_map;
    ch_map["msg_type"]      = "CLIENT_HELLO";
    ch_map["version"]       = version;
    ch_map["alg_suite_id"]  = alg_suite_id;
    ch_map["client_id"]     = g_client_id;
    ch_map["client_nonce"]  = crypto::to_hex(client_nonce);
    ch_map["client_kem_pk"] = crypto::to_hex(client_kem_pk);
    ch_map["client_cert"]   = crypto::to_hex(g_lt_pk);
    ch_map["sig_c1"]        = crypto::to_hex(sig_c1);

    crypto::Bytes ch_serialized = proto::canonical_serialize(ch_map);
    printf("[HS] ClientHello size: %zu bytes\n", ch_serialized.size());

    // Build broadcast FrameBuilder for initial handshake
    uint8_t bcast_mac[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    proto::FrameBuilder fb_bcast;
    // We don't know own IP, use a placeholder source IP
    // The server uses promiscuous mode so MAC doesn't matter
    fb_bcast.init(g_tx.port_mac(), bcast_mac,
                  inet_addr(cfg::DATA_IP),       // src ip (network order)
                  inet_addr(cfg::SERVER_IP),        // dst ip (network order)
                  CLIENT_SRC_PORT, cfg::SERVER_PORT);

    // Send CLIENT_HELLO and receive SERVER_HELLO (with retry)
    uint32_t srv_ip = 0;
    uint16_t srv_port = 0;
    uint8_t  srv_mac[6] = {};

    printf("[HS] Sending ClientHello → %s:%u (fragmented, broadcast)\n",
           cfg::SERVER_IP, cfg::SERVER_PORT);

    crypto::Bytes srv_raw;
    for (int attempt = 0; attempt < cfg::HANDSHAKE_RETRIES; attempt++) {
        try {
            // Send fragmented ClientHello
            uint32_t msg_id = (uint32_t)rand();
            dpdk::send_fragmented(g_tx, fb_bcast, ch_serialized, msg_id);

            // Wait for fragmented ServerHello
            proto::FragmentAssembler assembler;
            auto deadline = std::chrono::steady_clock::now() +
                            std::chrono::duration<double>(cfg::HANDSHAKE_TIMEOUT);

            while (!dpdk::g_stop.load(std::memory_order_relaxed)) {
                double remaining = std::chrono::duration<double>(
                    deadline - std::chrono::steady_clock::now()).count();
                if (remaining <= 0) break;

                auto pkt = g_tx.recv_one(remaining);
                if (!pkt.valid) continue;

                // Server response should come to our src port
                if (pkt.dst_port != CLIENT_SRC_PORT) continue;

                if (proto::is_fragment(pkt.payload, pkt.payload_len)) {
                    auto res = assembler.add_fragment(
                        pkt.payload, pkt.payload_len,
                        pkt.src_ip, pkt.src_port, pkt.src_mac);
                    if (res.complete) {
                        srv_raw = res.data;
                        srv_ip  = res.src_ip;
                        srv_port = res.src_port;
                        std::memcpy(srv_mac, res.src_mac, 6);
                        goto got_server_hello;
                    }
                }
            }
        } catch (...) { }
        printf("[HS] ClientHello attempt %d/%d timed out\n",
               attempt + 1, cfg::HANDSHAKE_RETRIES);
    }
    throw std::runtime_error("Handshake failed: no ServerHello received");

got_server_hello:
    printf("[HS] Received ServerHello (%zu bytes) from %u:%u\n",
           srv_raw.size(), srv_ip, srv_port);

    // ── Step 2: Verify SERVER_HELLO ──────────────────────────────────────

    nlohmann::json sh;
    try {
        sh = nlohmann::json::parse(std::string(srv_raw.begin(), srv_raw.end()));
    } catch (...) {
        throw std::runtime_error("Failed to parse ServerHello JSON");
    }

    if (sh.value("msg_type", "") != "SERVER_HELLO")
        throw std::runtime_error("Expected SERVER_HELLO");

    crypto::Bytes server_nonce   = crypto::from_hex(sh.value("server_nonce", ""));
    crypto::Bytes server_kem_pk  = crypto::from_hex(sh.value("server_kem_pk", ""));
    crypto::Bytes server_cert    = crypto::from_hex(sh.value("server_cert", ""));
    crypto::Bytes sig_s1         = crypto::from_hex(sh.value("sig_s1", ""));

    // Verify sig_s1: hash = SHAKE256("S-hello||" + version + alg + server_nonce + server_kem_pk + ch_serialized)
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
        h2_input.insert(h2_input.end(), ch_serialized.begin(), ch_serialized.end());
    }
    crypto::Bytes h2 = crypto::shake256(h2_input, 64);

    static crypto::DilithiumSig verifier;
    bool sig_ok = crypto_offload::offload([&]{
        return verifier.verify(server_cert, h2, sig_s1);
    });
    if (!sig_ok) {
        throw std::runtime_error("ServerHello signature verification FAILED");
    }
    printf("[HS] ServerHello signature verified ✓\n");

    // ── Step 3: CLIENT_KEM ───────────────────────────────────────────────

    // Encapsulate to server's KEM pk → ct_c, ss_C
    auto encap_c = crypto_offload::offload([&]{
        return kem.encapsulate(server_kem_pk);
    });
    auto ct_c = encap_c.ct;
    auto ss_C = encap_c.ss;

    // transcript so far = CH || SH
    crypto::Bytes transcript = ch_serialized;
    transcript.insert(transcript.end(), srv_raw.begin(), srv_raw.end());

    // sig_c2 = sign(SHAKE256("C-kem||" + ct_c + transcript))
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

    crypto::Bytes ckem_serialized = proto::canonical_serialize(ckem_map);
    printf("[HS] ClientKEM size: %zu bytes\n", ckem_serialized.size());

    // Now use unicast to server MAC
    proto::FrameBuilder fb_srv;
    fb_srv.init(g_tx.port_mac(), srv_mac,
                inet_addr(cfg::DATA_IP),
                srv_ip,
                CLIENT_SRC_PORT, cfg::SERVER_PORT);

    // Send CLIENT_KEM and receive SERVER_KEM (with retry)
    crypto::Bytes skem_raw;

    printf("[HS] Sending ClientKEM → server (fragmented)\n");
    for (int attempt = 0; attempt < cfg::HANDSHAKE_RETRIES; attempt++) {
        try {
            uint32_t msg_id = (uint32_t)rand();
            dpdk::send_fragmented(g_tx, fb_srv, ckem_serialized, msg_id);

            proto::FragmentAssembler assembler;
            auto deadline = std::chrono::steady_clock::now() +
                            std::chrono::duration<double>(cfg::HANDSHAKE_TIMEOUT);

            while (!dpdk::g_stop.load(std::memory_order_relaxed)) {
                double remaining = std::chrono::duration<double>(
                    deadline - std::chrono::steady_clock::now()).count();
                if (remaining <= 0) break;

                auto pkt = g_tx.recv_one(remaining);
                if (!pkt.valid) continue;
                if (pkt.dst_port != CLIENT_SRC_PORT) continue;

                if (proto::is_fragment(pkt.payload, pkt.payload_len)) {
                    auto res = assembler.add_fragment(
                        pkt.payload, pkt.payload_len,
                        pkt.src_ip, pkt.src_port, pkt.src_mac);
                    if (res.complete) {
                        skem_raw = res.data;
                        goto got_server_kem;
                    }
                }
            }
        } catch (...) { }
        printf("[HS] ClientKEM attempt %d/%d timed out\n",
               attempt + 1, cfg::HANDSHAKE_RETRIES);
    }
    throw std::runtime_error("Handshake failed: no ServerKEM received");

got_server_kem:
    printf("[HS] Received ServerKEM (%zu bytes)\n", skem_raw.size());

    // ── Step 4: Verify SERVER_KEM, derive keys ───────────────────────────

    nlohmann::json sk_j;
    try {
        sk_j = nlohmann::json::parse(std::string(skem_raw.begin(), skem_raw.end()));
    } catch (...) {
        throw std::runtime_error("Failed to parse ServerKEM JSON");
    }

    if (sk_j.value("msg_type", "") != "SERVER_KEM")
        throw std::runtime_error("Expected SERVER_KEM");

    crypto::Bytes ct_s   = crypto::from_hex(sk_j.value("ct_s", ""));
    crypto::Bytes sig_s2 = crypto::from_hex(sk_j.value("sig_s2", ""));

    // Decapsulate ct_s → ss_S
    crypto::Bytes ss_S = crypto_offload::offload([&]{
        return kem.decapsulate(ct_s, client_kem_sk);
    });

    // transcript_before_skem = CH || SH || CKEM
    crypto::Bytes transcript_before_skem = transcript;
    transcript_before_skem.insert(transcript_before_skem.end(),
                                   ckem_serialized.begin(), ckem_serialized.end());

    // Verify sig_s2: hash = SHAKE256("S-kem||" + ct_s + transcript_before_skem)
    crypto::Bytes h4_input;
    {
        auto p = crypto::to_bytes("S-kem||");
        h4_input.insert(h4_input.end(), p.begin(), p.end());
        h4_input.insert(h4_input.end(), ct_s.begin(), ct_s.end());
        h4_input.insert(h4_input.end(), transcript_before_skem.begin(),
                         transcript_before_skem.end());
    }
    crypto::Bytes h4 = crypto::shake256(h4_input, 64);

    bool sig2_ok = crypto_offload::offload([&]{
        return verifier.verify(server_cert, h4, sig_s2);
    });
    if (!sig2_ok) {
        throw std::runtime_error("ServerKEM signature verification FAILED");
    }
    printf("[HS] ServerKEM signature verified ✓\n");

    // Full transcript = CH || SH || CKEM || SKEM
    crypto::Bytes full_transcript = transcript_before_skem;
    full_transcript.insert(full_transcript.end(),
                           skem_raw.begin(), skem_raw.end());

    // Derive session keys
    auto [ck, sk_key, ci, si] = crypto::derive_session_keys(ss_C, ss_S, full_transcript);

    SessionState sess;
    sess.client_key  = ck;
    sess.server_key  = sk_key;
    sess.client_iv   = ci;
    sess.server_iv   = si;
    sess.send_seq    = 0;
    sess.recv_seq    = -1;
    sess.server_ip   = srv_ip;
    sess.server_port = srv_port;
    std::memcpy(sess.server_mac, srv_mac, 6);

    printf("╔══════════════════════════════════════════════════════╗\n");
    printf("║  PQC Handshake COMPLETE                             ║\n");
    printf("║  Kyber768     : dual-encapsulation ✓                ║\n");
    printf("║  Dilithium3   : 4 signatures verified ✓             ║\n");
    printf("║  Session keys : derived via SHAKE256 HKDF ✓         ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n");

    return sess;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Data loop (32-deep pipeline)
// ═══════════════════════════════════════════════════════════════════════════

static void data_loop(SessionState& sess) {
    if (g_payload_size > kDataBufCap) {
        printf("[DATA] Payload too large: %u > %zu\n", g_payload_size, kDataBufCap);
        return;
    }
    if (g_crypto_enabled && g_payload_size > kMaxCryptoPlaintext) {
        printf("[DATA] Payload too large for ct_buf[%zu]: %u > %zu\n",
               kDataBufCap, g_payload_size, kMaxCryptoPlaintext);
        return;
    }

    printf("[DATA] Starting data loop (pipeline=%d) ...\n", PIPELINE_DEPTH);
    printf("[DATA] Payload size: %u bytes\n", g_payload_size);

    proto::FrameBuilder fb;
    fb.init(g_tx.port_mac(), sess.server_mac,
            inet_addr(cfg::DATA_IP),
            sess.server_ip,
            CLIENT_SRC_PORT, cfg::SERVER_PORT);

    auto send_one_request = [&]() -> bool {
        uint8_t pt_buf[kDataBufCap];
        if (RAND_bytes(pt_buf, static_cast<int>(g_payload_size)) != 1) {
            printf("[DATA] RAND_bytes failed\n");
            return false;
        }

        crypto::Bytes req_bytes;
        if (g_crypto_enabled) {
            uint8_t nonce[12];
            crypto::make_nonce_inplace(nonce, sess.client_iv,
                                       static_cast<uint64_t>(sess.send_seq));
            uint8_t aad_buf[32];
            size_t aad_len = crypto::build_aad_inplace(
                aad_buf, sizeof(aad_buf), static_cast<uint64_t>(sess.send_seq), 0);
            uint8_t ct_buf[kDataBufCap];

            int ct_len = 0;
            try {
                ct_len = crypto_offload::offload([&]{
                    return crypto::aes_gcm_encrypt_inplace(
                        ct_buf, sizeof(ct_buf),
                        sess.client_key.data(), nonce,
                        pt_buf, g_payload_size,
                        aad_buf, aad_len);
                });
            } catch (const std::exception& e) {
                printf("[DATA] Encrypt failed seq=%ld: %s\n",
                       (long)sess.send_seq, e.what());
                return false;
            }

            req_bytes = proto::build_data_message(sess.send_seq,
                                                  true,
                                                  ct_buf,
                                                  static_cast<size_t>(ct_len));
        } else {
            req_bytes = proto::build_data_message(sess.send_seq,
                                                  false,
                                                  pt_buf,
                                                  static_cast<size_t>(g_payload_size));
        }

        try {
            if (req_bytes.size() > cfg::MAX_UDP_PAYLOAD) {
                dpdk::send_fragmented(g_tx, fb, req_bytes, (uint32_t)rand());
            } else {
                std::vector<uint8_t> frame_buf(42 + req_bytes.size());
                size_t frame_len = fb.build(frame_buf.data(),
                                            req_bytes.data(),
                                            (uint16_t)req_bytes.size());
                g_tx.send_frame_retry(frame_buf.data(), (uint16_t)frame_len);
            }
        } catch (const std::exception& e) {
            printf("[DATA] Send failed seq=%ld: %s\n", (long)sess.send_seq, e.what());
            return false;
        }

        sess.send_seq++;
        return true;
    };

    auto start_time = std::chrono::steady_clock::now();
    uint64_t recv_count = 0;
    proto::FragmentAssembler resp_assembler;

    // Seed the 32-packet pipeline.
    for (int i = 0; i < PIPELINE_DEPTH && !dpdk::g_stop.load(std::memory_order_relaxed); i++) {
        if (!send_one_request()) {
            return;
        }
    }

    while (!dpdk::g_stop.load(std::memory_order_relaxed)) {
        auto pkt = g_tx.recv_one(cfg::DATA_RECV_TIMEOUT);
        if (!pkt.valid) {
            continue;
        }
        if (pkt.dst_port != CLIENT_SRC_PORT) {
            continue;
        }

        crypto::Bytes resp_raw;
        if (proto::is_fragment(pkt.payload, pkt.payload_len)) {
            auto res = resp_assembler.add_fragment(
                pkt.payload, pkt.payload_len,
                pkt.src_ip, pkt.src_port, pkt.src_mac);
            if (!res.complete) continue;
            resp_raw = std::move(res.data);
        } else if (proto::is_data_message(pkt.payload, pkt.payload_len)) {
            resp_raw.assign(pkt.payload, pkt.payload + pkt.payload_len);
        } else {
            continue;
        }

        int64_t ack_seq = -1;
        bool resp_encrypted = false;
        const uint8_t* resp_payload = nullptr;
        size_t resp_payload_len = 0;
        if (!proto::parse_data_message(resp_raw.data(),
                                       resp_raw.size(),
                                       ack_seq,
                                       resp_encrypted,
                                       resp_payload,
                                       resp_payload_len)) {
            continue;
        }
        if (ack_seq <= sess.recv_seq) {
            continue;
        }

        if (g_crypto_enabled) {
            if (!resp_encrypted || resp_payload_len < 16 || resp_payload_len > kDataBufCap) continue;

            uint8_t nonce[12];
            crypto::make_nonce_inplace(nonce, sess.server_iv, static_cast<uint64_t>(ack_seq));
            uint8_t aad_buf[32];
            size_t aad_len = crypto::build_aad_inplace(
                aad_buf, sizeof(aad_buf), static_cast<uint64_t>(ack_seq), 1);
            uint8_t pt_buf[kDataBufCap];

            try {
                (void)crypto_offload::offload([&]{
                    return crypto::aes_gcm_decrypt_inplace(
                        pt_buf, sizeof(pt_buf),
                        sess.server_key.data(), nonce,
                        resp_payload, resp_payload_len,
                        aad_buf, aad_len);
                });
            } catch (...) {
                continue;
            }
        } else {
            if (resp_encrypted || resp_payload_len > kDataBufCap) continue;
        }

        sess.recv_seq = ack_seq;
        recv_count++;

        // One response in -> one new request out (steady-state pipeline).
        if (!send_one_request()) {
            break;
        }

        if ((sess.send_seq & 0xFFFF) == 0) {
            int64_t loss = sess.send_seq - static_cast<int64_t>(recv_count);
            printf("[DATA] sent=%ld recv=%lu loss=%ld\n",
                   (long)sess.send_seq,
                   static_cast<unsigned long>(recv_count),
                   (long)loss);
        }
    }

    // Print summary
    auto end_time = std::chrono::steady_clock::now();
    double duration = std::chrono::duration<double>(end_time - start_time).count();

    printf("\n╔══════════════════════════════════════════════════════╗\n");
    printf("║  Session Summary                                    ║\n");
    printf("╠══════════════════════════════════════════════════════╣\n");
    printf("║  Payload size      : %-31u ║\n", g_payload_size);
    printf("║  Messages sent     : %-31ld ║\n", (long)sess.send_seq);
    printf("║  Responses received: %-31ld ║\n", (long)(sess.recv_seq + 1));
    int64_t loss = sess.send_seq - (sess.recv_seq + 1);
    double loss_pct = sess.send_seq > 0
        ? 100.0 * loss / sess.send_seq : 0.0;
    printf("║  Loss              : %-4ld (%.2f%%)%-18s ║\n",
           (long)loss, loss_pct, "");
    printf("║  Duration          : %-26.2fs ║\n", duration);
    if (duration > 0) {
        double pps = sess.send_seq / duration;
        // Approximate wire bytes: 42 (headers) + payload + crypto overhead
        double crypto_overhead = g_crypto_enabled ? 16.0 : 0.0;
        double approx_bytes_per_msg = 42.0 + (g_payload_size + crypto_overhead) * 2.0 + 25.0;
        double mbps = pps * approx_bytes_per_msg * 8.0 / 1e6;
        printf("║  Send rate         : %-22.1f msg/s ║\n", pps);
        printf("║  Recv rate         : %-22.1f msg/s ║\n",
               (sess.recv_seq + 1) / duration);
        printf("║  Approx throughput : %-22.1f Mbps  ║\n", mbps);
    }
    printf("╚══════════════════════════════════════════════════════╝\n");
}

// ═══════════════════════════════════════════════════════════════════════════
//  main
// ═══════════════════════════════════════════════════════════════════════════

int main(int argc, char** argv) {
    srand((unsigned)time(nullptr));

    printf("╔══════════════════════════════════════════════════════╗\n");
    printf("║  PQC DPDK Client (C++)                              ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n");

    signal(SIGINT,  dpdk::signal_handler);
    signal(SIGTERM, dpdk::signal_handler);

    // Pre-filter app-specific flags before passing to DPDK EAL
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
            if (v == "yes" || v == "true" || v == "1" || v == "on") g_crypto_enabled = true;
            if (v == "no" || v == "false" || v == "0" || v == "off") g_crypto_enabled = false;
            continue;
        }
        if (arg.rfind("--crypto=", 0) == 0) {
            std::string v = arg.substr(9);
            if (v == "yes" || v == "true" || v == "1" || v == "on") g_crypto_enabled = true;
            if (v == "no" || v == "false" || v == "0" || v == "off") g_crypto_enabled = false;
            continue;
        }
        if (arg == "--crypto-core" && i + 1 < argc) {
            ++i; // consumed by crypto_offload::parse_args later
            continue;
        }

        eal_argv.push_back(argv[i]);
    }

    // 1. Init DPDK with filtered args
    int eal_argc = (int)eal_argv.size();
    int eal_consumed = g_tx.init(eal_argc, eal_argv.data(), cfg::SERVER_PORT, /*server=*/false);
    (void)eal_consumed;

    crypto_offload::parse_args(argc, argv);

    printf("[INIT] Payload size: %u bytes\n", g_payload_size);
    printf("[INIT] Crypto: %s\n", g_crypto_enabled ? "enabled" : "disabled");

    // 2. Generate long-term Dilithium keypair
    printf("[INIT] Generating Dilithium3 long-term keypair...\n");
    auto kp = g_signer.gen_keypair();
    g_lt_pk = kp.pk;
    g_lt_sk = kp.sk;
    printf("[INIT] Long-term PK size: %zu bytes\n", g_lt_pk.size());

    g_client_id = "dpdk-cpp-client-" + crypto::to_hex(crypto::random_bytes(4));
    printf("[INIT] Client ID: %s\n", g_client_id.c_str());

    SessionState sess;
    if (g_crypto_enabled) {
        // 3. PQC Handshake
        try {
            sess = do_handshake();
        } catch (const std::exception& e) {
            fprintf(stderr, "[FATAL] Handshake failed: %s\n", e.what());
            g_tx.shutdown();
            rte_eal_cleanup();
            return 1;
        }
    } else {
        sess.send_seq = 0;
        sess.recv_seq = -1;
        sess.server_ip = inet_addr(cfg::SERVER_IP);
        sess.server_port = cfg::SERVER_PORT;
        std::memset(sess.server_mac, 0xFF, sizeof(sess.server_mac));
        printf("[HS] Skipped (crypto disabled)\n");
    }

    // 4. Data loop
    data_loop(sess);

    g_tx.shutdown();
    crypto_offload::shutdown();
    rte_eal_cleanup();
    return 0;
}
