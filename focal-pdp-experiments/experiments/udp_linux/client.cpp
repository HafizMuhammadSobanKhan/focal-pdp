// SPDX-License-Identifier: BSD-3-Clause
// Linux UDP socket baseline client (C++): UDP fragmented handshake + UDP data.

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <atomic>
#include <chrono>
#include <map>
#include <stdexcept>
#include <string>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#include <nlohmann/json.hpp>

#include "config.hpp"
#include "protocol.hpp"
#include "../dpdk/crypto.hpp"
#include "../../common/crypto_offload.hpp"

namespace {

using Bytes = crypto::Bytes;
using json = nlohmann::json;

struct SessionState {
    Bytes client_key;
    Bytes server_key;
    Bytes client_iv;
    Bytes server_iv;

    int64_t send_seq = 0;
    int64_t recv_seq = -1;

    uint32_t server_ip_n = 0;
    uint16_t server_port = 0;
};

std::atomic<bool> g_stop{false};
bool g_crypto_enabled = true;
uint32_t g_payload_size = cfg::PAYLOAD_SIZE;
int g_pipeline_depth = cfg::PIPELINE_DEPTH;

crypto::DilithiumSig g_signer;
Bytes g_lt_pk;
Bytes g_lt_sk;
std::string g_client_id;

void signal_handler(int) {
    g_stop.store(true, std::memory_order_relaxed);
}

bool parse_json(const Bytes& raw, json& out) {
    try {
        out = json::parse(std::string(raw.begin(), raw.end()));
        return true;
    } catch (...) {
        return false;
    }
}

bool recv_complete_message(int udp_fd,
                           uint32_t expected_ip_n,
                           uint16_t expected_port,
                           double timeout_sec,
                           proto::FragmentReassembler& reasm,
                           Bytes& out,
                           uint32_t& src_ip_n,
                           uint16_t& src_port) {
    auto deadline = std::chrono::steady_clock::now() +
        std::chrono::duration_cast<std::chrono::steady_clock::duration>(
            std::chrono::duration<double>(timeout_sec));

    while (!g_stop.load(std::memory_order_relaxed) && std::chrono::steady_clock::now() < deadline) {
        double remaining = std::chrono::duration<double>(deadline - std::chrono::steady_clock::now()).count();
        if (remaining <= 0.0) break;

        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(udp_fd, &rfds);

        timeval tv{};
        double wait_sec = std::min(remaining, 0.1);
        tv.tv_sec = static_cast<time_t>(wait_sec);
        tv.tv_usec = static_cast<suseconds_t>((wait_sec - static_cast<double>(tv.tv_sec)) * 1e6);

        int rc = select(udp_fd + 1, &rfds, nullptr, nullptr, &tv);
        if (rc <= 0) continue;

        uint8_t buf[65535];
        sockaddr_in src{};
        socklen_t slen = sizeof(src);
        ssize_t n = recvfrom(udp_fd,
                             buf,
                             sizeof(buf),
                             0,
                             reinterpret_cast<sockaddr*>(&src),
                             &slen);
        if (n <= 0) continue;

        src_ip_n = src.sin_addr.s_addr;
        src_port = ntohs(src.sin_port);

        if (expected_ip_n != 0 && src_ip_n != expected_ip_n) continue;
        if (expected_port != 0 && src_port != expected_port) continue;

        if (buf[0] == cfg::FRAG_MARKER) {
            auto full = reasm.add_fragment(src_ip_n, src_port, buf, static_cast<size_t>(n));
            if (!full.has_value()) continue;
            out = std::move(full.value());
            return true;
        }

        if (proto::is_data_message(buf, static_cast<size_t>(n))) {
            out.assign(buf, buf + n);
            return true;
        }
    }

    return false;
}

SessionState do_handshake(int udp_fd,
                          uint32_t server_ip_n,
                          uint16_t server_port) {
    std::printf("[HS] Starting UDP fragmented PQC handshake...\n");

    SessionState sess;

    crypto::KyberKEM kem;
    auto kp = crypto_offload::offload([&]{ return kem.gen_keypair(); });
    Bytes client_kem_pk = kp.pk;
    Bytes client_kem_sk = kp.sk;

    Bytes client_nonce = crypto::random_bytes(32);

    std::map<std::string, std::string> ch_map;
    ch_map["msg_type"] = "CLIENT_HELLO";
    ch_map["version"] = "1";
    ch_map["alg_suite_id"] = cfg::ALGORITHM_SUITE_ID;
    ch_map["client_id"] = g_client_id;
    ch_map["client_nonce"] = crypto::to_hex(client_nonce);
    ch_map["client_kem_pk"] = crypto::to_hex(client_kem_pk);
    ch_map["client_cert"] = crypto::to_hex(g_lt_pk);

    Bytes h1_input;
    {
        auto p = crypto::to_bytes("C-hello||");
        auto v = crypto::to_bytes("1");
        auto s = crypto::to_bytes(cfg::ALGORITHM_SUITE_ID);
        h1_input.insert(h1_input.end(), p.begin(), p.end());
        h1_input.insert(h1_input.end(), v.begin(), v.end());
        h1_input.insert(h1_input.end(), s.begin(), s.end());
        h1_input.insert(h1_input.end(), client_nonce.begin(), client_nonce.end());
        h1_input.insert(h1_input.end(), client_kem_pk.begin(), client_kem_pk.end());
        h1_input.insert(h1_input.end(), g_lt_pk.begin(), g_lt_pk.end());
    }
    Bytes h1 = crypto::shake256(h1_input, 64);
    Bytes sig_c1 = crypto_offload::offload([&]{ return g_signer.sign(g_lt_sk, h1); });
    ch_map["sig_c1"] = crypto::to_hex(sig_c1);

    Bytes ch_raw = proto::canonical_serialize(ch_map);
    std::printf("[HS] ClientHello size=%zu bytes\n", ch_raw.size());

    sockaddr_in server_addr = proto::make_sockaddr(server_ip_n, server_port);

    Bytes srv_raw;
    uint32_t srv_ip_n = 0;
    uint16_t srv_port = 0;

    for (int attempt = 0; attempt < cfg::HANDSHAKE_RETRIES; attempt++) {
        (void)proto::send_fragmented(udp_fd, ch_raw, server_addr,
                                     static_cast<uint32_t>(std::rand()));

        proto::FragmentReassembler reasm(cfg::FRAG_TIMEOUT_SEC);
        if (recv_complete_message(udp_fd,
                                  server_ip_n,
                                  server_port,
                                  cfg::HANDSHAKE_TIMEOUT_SEC,
                                  reasm,
                                  srv_raw,
                                  srv_ip_n,
                                  srv_port)) {
            break;
        }

        std::printf("[HS] ClientHello attempt %d/%d timed out\n",
                    attempt + 1, cfg::HANDSHAKE_RETRIES);
    }

    if (srv_raw.empty()) {
        throw std::runtime_error("No ServerHello received");
    }

    json srvh;
    if (!parse_json(srv_raw, srvh)) {
        throw std::runtime_error("Invalid ServerHello JSON");
    }

    Bytes server_nonce = crypto::from_hex(srvh.value("server_nonce", ""));
    Bytes server_kem_pk = crypto::from_hex(srvh.value("server_kem_pk", ""));
    Bytes server_cert = crypto::from_hex(srvh.value("server_cert", ""));
    Bytes sig_s1 = crypto::from_hex(srvh.value("sig_s1", ""));

    Bytes h2_input;
    {
        auto p = crypto::to_bytes("S-hello||");
        auto v = crypto::to_bytes(srvh.value("version", "1"));
        auto s = crypto::to_bytes(srvh.value("alg_suite_id", ""));
        h2_input.insert(h2_input.end(), p.begin(), p.end());
        h2_input.insert(h2_input.end(), v.begin(), v.end());
        h2_input.insert(h2_input.end(), s.begin(), s.end());
        h2_input.insert(h2_input.end(), server_nonce.begin(), server_nonce.end());
        h2_input.insert(h2_input.end(), server_kem_pk.begin(), server_kem_pk.end());
        h2_input.insert(h2_input.end(), ch_raw.begin(), ch_raw.end());
    }

    Bytes h2 = crypto::shake256(h2_input, 64);
    static crypto::DilithiumSig verifier;
    bool sh_ok = crypto_offload::offload([&]{ return verifier.verify(server_cert, h2, sig_s1); });
    if (!sh_ok) {
        throw std::runtime_error("ServerHello signature verification failed");
    }
    std::printf("[HS] ServerHello signature verified\n");

    Bytes transcript = ch_raw;
    transcript.insert(transcript.end(), srv_raw.begin(), srv_raw.end());

    auto encap_c = crypto_offload::offload([&]{ return kem.encapsulate(server_kem_pk); });
    Bytes ct_c = encap_c.ct;
    Bytes ss_c = encap_c.ss;

    Bytes h3_input;
    {
        auto p = crypto::to_bytes("C-kem||");
        h3_input.insert(h3_input.end(), p.begin(), p.end());
        h3_input.insert(h3_input.end(), ct_c.begin(), ct_c.end());
        h3_input.insert(h3_input.end(), transcript.begin(), transcript.end());
    }
    Bytes h3 = crypto::shake256(h3_input, 64);
    Bytes sig_c2 = crypto_offload::offload([&]{ return g_signer.sign(g_lt_sk, h3); });

    std::map<std::string, std::string> ckem_map;
    ckem_map["msg_type"] = "CLIENT_KEM";
    ckem_map["ct_c"] = crypto::to_hex(ct_c);
    ckem_map["sig_c2"] = crypto::to_hex(sig_c2);
    Bytes ckem_raw = proto::canonical_serialize(ckem_map);

    std::printf("[HS] ClientKEM size=%zu bytes\n", ckem_raw.size());

    Bytes skem_raw;
    for (int attempt = 0; attempt < cfg::HANDSHAKE_RETRIES; attempt++) {
        (void)proto::send_fragmented(udp_fd, ckem_raw, server_addr,
                                     static_cast<uint32_t>(std::rand()));

        proto::FragmentReassembler reasm(cfg::FRAG_TIMEOUT_SEC);
        if (recv_complete_message(udp_fd,
                                  server_ip_n,
                                  server_port,
                                  cfg::HANDSHAKE_TIMEOUT_SEC,
                                  reasm,
                                  skem_raw,
                                  srv_ip_n,
                                  srv_port)) {
            break;
        }

        std::printf("[HS] ClientKEM attempt %d/%d timed out\n",
                    attempt + 1, cfg::HANDSHAKE_RETRIES);
    }

    if (skem_raw.empty()) {
        throw std::runtime_error("No ServerKEM received");
    }

    json skemj;
    if (!parse_json(skem_raw, skemj)) {
        throw std::runtime_error("Invalid ServerKEM JSON");
    }

    Bytes ct_s = crypto::from_hex(skemj.value("ct_s", ""));
    Bytes sig_s2 = crypto::from_hex(skemj.value("sig_s2", ""));

    Bytes transcript_before_skem = transcript;
    transcript_before_skem.insert(transcript_before_skem.end(), ckem_raw.begin(), ckem_raw.end());

    Bytes h4_input;
    {
        auto p = crypto::to_bytes("S-kem||");
        h4_input.insert(h4_input.end(), p.begin(), p.end());
        h4_input.insert(h4_input.end(), ct_s.begin(), ct_s.end());
        h4_input.insert(h4_input.end(), transcript_before_skem.begin(), transcript_before_skem.end());
    }
    Bytes h4 = crypto::shake256(h4_input, 64);

    bool sk_ok = crypto_offload::offload([&]{ return verifier.verify(server_cert, h4, sig_s2); });
    if (!sk_ok) {
        throw std::runtime_error("ServerKEM signature verification failed");
    }
    std::printf("[HS] ServerKEM signature verified\n");

    Bytes ss_s = crypto_offload::offload([&]{ return kem.decapsulate(ct_s, client_kem_sk); });

    Bytes full_transcript = transcript_before_skem;
    full_transcript.insert(full_transcript.end(), skem_raw.begin(), skem_raw.end());

    auto keys = crypto_offload::offload([&]{ return crypto::derive_session_keys(ss_c, ss_s, full_transcript); });

    sess.client_key = keys.client_write_key;
    sess.server_key = keys.server_write_key;
    sess.client_iv = keys.client_base_iv;
    sess.server_iv = keys.server_base_iv;
    sess.send_seq = 0;
    sess.recv_seq = -1;
    sess.server_ip_n = srv_ip_n;
    sess.server_port = srv_port;

    std::printf("[HS] Handshake COMPLETE with %s:%u\n",
                proto::ip_to_string(srv_ip_n).c_str(), srv_port);
    return sess;
}

bool send_data_message(int udp_fd,
                       const sockaddr_in& dst,
                       const Bytes& payload,
                       uint64_t& sent_packets,
                       uint64_t& sent_bytes) {
    try {
        if (payload.size() > cfg::MAX_FRAG_PAYLOAD) {
            size_t frags = proto::send_fragmented(udp_fd,
                                                  payload,
                                                  dst,
                                                  static_cast<uint32_t>(std::rand()));
            sent_packets += frags;
            sent_bytes += payload.size();
        } else {
            ssize_t n = sendto(udp_fd,
                               payload.data(),
                               payload.size(),
                               0,
                               reinterpret_cast<const sockaddr*>(&dst),
                               sizeof(dst));
            if (n < 0) {
                std::perror("sendto");
                return false;
            }
            sent_packets++;
            sent_bytes += static_cast<uint64_t>(n);
        }
    } catch (const std::exception& e) {
        std::fprintf(stderr, "[DATA] send failed: %s\n", e.what());
        return false;
    }
    return true;
}

void data_loop(int udp_fd, SessionState& sess) {
    if (g_payload_size > cfg::CRYPTO_BUF_CAP) {
        std::fprintf(stderr, "[DATA] Payload too large: %u > %zu\n", g_payload_size, cfg::CRYPTO_BUF_CAP);
        return;
    }
    if (g_crypto_enabled && g_payload_size > cfg::MAX_CRYPTO_PLAINTEXT) {
        std::fprintf(stderr, "[DATA] Payload too large for ct_buf[%zu]: %u > %zu\n",
                     cfg::CRYPTO_BUF_CAP, g_payload_size, cfg::MAX_CRYPTO_PLAINTEXT);
        return;
    }
    if (g_pipeline_depth <= 0) {
        std::fprintf(stderr, "[DATA] Pipeline depth must be > 0\n");
        return;
    }

    std::printf("[DATA] Starting data loop payload=%u bytes pipeline=%d\n",
                g_payload_size, g_pipeline_depth);

    sockaddr_in dst = proto::make_sockaddr(sess.server_ip_n, sess.server_port);

    uint64_t sent_msgs = 0;
    uint64_t recv_msgs = 0;
    uint64_t sent_packets = 0;
    uint64_t recv_packets = 0;
    uint64_t sent_bytes = 0;
    uint64_t recv_bytes = 0;

    proto::FragmentReassembler resp_reasm(cfg::FRAG_TIMEOUT_SEC);

    auto send_one_request = [&]() -> bool {
        uint8_t pt_buf[cfg::CRYPTO_BUF_CAP];
        if (RAND_bytes(pt_buf, static_cast<int>(g_payload_size)) != 1) {
            std::fprintf(stderr, "[DATA] RAND_bytes failed\n");
            return false;
        }

        Bytes req_raw;
        if (g_crypto_enabled) {
            uint8_t nonce[12];
            crypto::make_nonce_inplace(nonce, sess.client_iv, static_cast<uint64_t>(sess.send_seq));
            uint8_t aad_buf[32];
            size_t aad_len = crypto::build_aad_inplace(aad_buf, sizeof(aad_buf),
                                                       static_cast<uint64_t>(sess.send_seq), 0);
            uint8_t ct_buf[cfg::CRYPTO_BUF_CAP];

            int ct_len = 0;
            try {
                ct_len = crypto_offload::offload([&]{ return crypto::aes_gcm_encrypt_inplace(
                    ct_buf, sizeof(ct_buf),
                    sess.client_key.data(), nonce,
                    pt_buf, g_payload_size,
                    aad_buf, aad_len); });
            } catch (const std::exception& e) {
                std::fprintf(stderr, "[DATA] Encrypt failed seq=%ld: %s\n",
                             static_cast<long>(sess.send_seq), e.what());
                return false;
            }
            req_raw = proto::build_data_message(sess.send_seq,
                                                true,
                                                ct_buf,
                                                static_cast<size_t>(ct_len));
        } else {
            req_raw = proto::build_data_message(sess.send_seq,
                                                false,
                                                pt_buf,
                                                static_cast<size_t>(g_payload_size));
        }

        if (!send_data_message(udp_fd, dst, req_raw, sent_packets, sent_bytes)) {
            return false;
        }

        sess.send_seq++;
        sent_msgs++;
        return true;
    };

    // Seed pipeline.
    for (int i = 0; i < g_pipeline_depth && !g_stop.load(std::memory_order_relaxed); i++) {
        if (!send_one_request()) {
            return;
        }
    }

    auto start_time = std::chrono::steady_clock::now();

    while (!g_stop.load(std::memory_order_relaxed)) {
        Bytes resp_raw;
        uint32_t src_ip_n = 0;
        uint16_t src_port = 0;
        if (!recv_complete_message(udp_fd,
                                   sess.server_ip_n,
                                   sess.server_port,
                                   cfg::DATA_RECV_TIMEOUT_SEC,
                                   resp_reasm,
                                   resp_raw,
                                   src_ip_n,
                                   src_port)) {
            continue;
        }

        recv_packets++;
        recv_bytes += resp_raw.size();

        int64_t ack_seq = -1;
        bool resp_encrypted = false;
        const uint8_t* resp_payload = nullptr;
        size_t resp_payload_len = 0;
        if (!proto::parse_data_message(resp_raw.data(),
                                       resp_raw.size(),
                                       ack_seq,
                                       resp_encrypted,
                                       resp_payload,
                                       resp_payload_len)) continue;
        if (ack_seq <= sess.recv_seq) continue;

        if (g_crypto_enabled) {
            if (!resp_encrypted || resp_payload_len < 16 || resp_payload_len > cfg::CRYPTO_BUF_CAP) continue;

            uint8_t nonce[12];
            crypto::make_nonce_inplace(nonce, sess.server_iv, static_cast<uint64_t>(ack_seq));
            uint8_t aad_buf[32];
            size_t aad_len = crypto::build_aad_inplace(aad_buf, sizeof(aad_buf),
                                                       static_cast<uint64_t>(ack_seq), 1);
            uint8_t pt_buf[cfg::CRYPTO_BUF_CAP];

            try {
                (void)crypto_offload::offload([&]{ return crypto::aes_gcm_decrypt_inplace(
                    pt_buf, sizeof(pt_buf),
                    sess.server_key.data(), nonce,
                    resp_payload, resp_payload_len,
                    aad_buf, aad_len); });
            } catch (...) {
                continue;
            }
        } else {
            if (resp_encrypted || resp_payload_len > cfg::CRYPTO_BUF_CAP) continue;
        }

        sess.recv_seq = ack_seq;
        recv_msgs++;

        if (!send_one_request()) {
            break;
        }

        if ((sent_msgs & 0xFFFF) == 0) {
            std::printf("[DATA] sent=%lu recv=%lu loss=%ld\n",
                        static_cast<unsigned long>(sent_msgs),
                        static_cast<unsigned long>(recv_msgs),
                        static_cast<long>(sent_msgs - recv_msgs));
        }
    }

    auto end_time = std::chrono::steady_clock::now();
    double duration = std::chrono::duration<double>(end_time - start_time).count();

    std::printf("\n╔══════════════════════════════════════════════════════╗\n");
    std::printf("║  Session Summary                                    ║\n");
    std::printf("╠══════════════════════════════════════════════════════╣\n");
    std::printf("║  Messages sent     : %-31lu ║\n", static_cast<unsigned long>(sent_msgs));
    std::printf("║  Responses received: %-31lu ║\n", static_cast<unsigned long>(recv_msgs));
    std::printf("║  UDP packets tx/rx : %-12lu / %-12lu   ║\n",
                static_cast<unsigned long>(sent_packets),
                static_cast<unsigned long>(recv_packets));
    std::printf("║  App bytes tx/rx   : %-12lu / %-12lu   ║\n",
                static_cast<unsigned long>(sent_bytes),
                static_cast<unsigned long>(recv_bytes));
    std::printf("║  Duration          : %-26.2fs ║\n", duration);
    if (duration > 0.0) {
        std::printf("║  Msg rate tx/rx    : %-10.1f / %-10.1f ║\n",
                    sent_msgs / duration, recv_msgs / duration);
    }
    std::printf("╚══════════════════════════════════════════════════════╝\n");
}

void print_usage(const char* prog) {
    std::printf("Usage: %s [ip|ip-token] [port] [--payload N|-p N] [--pipeline N] [--crypto yes|no] [--client-id ID]\n", prog);
}

}  // namespace

int main(int argc, char** argv) {
    std::string ip_arg = cfg::DEFAULT_IP;
    uint16_t port = cfg::DEFAULT_PORT;

    int positional = 0;
    for (int i = 1; i < argc; i++) {
        std::string arg = argv[i];
        if ((arg == "--payload" || arg == "--payload-size" || arg == "-p") && i + 1 < argc) {
            g_payload_size = static_cast<uint32_t>(std::atoi(argv[++i]));
            if (g_payload_size == 0) g_payload_size = cfg::PAYLOAD_SIZE;
        } else if (arg == "--pipeline" && i + 1 < argc) {
            g_pipeline_depth = std::max(1, std::atoi(argv[++i]));
        } else if (arg == "--crypto" && i + 1 < argc) {
            bool value = true;
            if (!proto::parse_bool_flag(argv[++i], value)) {
                std::fprintf(stderr, "--crypto must be yes|no\n");
                return 1;
            }
            g_crypto_enabled = value;
        } else if (arg == "--client-id" && i + 1 < argc) {
            g_client_id = argv[++i];
        } else if (arg == "--help" || arg == "-h") {
            print_usage(argv[0]);
            return 0;
        } else if (positional == 0) {
            ip_arg = arg;
            positional++;
        } else if (positional == 1) {
            port = static_cast<uint16_t>(std::atoi(arg.c_str()));
            positional++;
        } else {
            std::fprintf(stderr, "Unknown argument: %s\n", arg.c_str());
            print_usage(argv[0]);
            return 1;
        }
    }

    if (g_client_id.empty()) {
        g_client_id = "udp-linux-client-" + crypto::to_hex(crypto::random_bytes(4));
    }

    std::string ip = proto::map_ip_token(ip_arg);
    uint32_t server_ip_n = 0;
    try {
        server_ip_n = proto::ip_from_string(ip);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "%s\n", e.what());
        return 1;
    }

    std::signal(SIGINT, signal_handler);
    std::signal(SIGTERM, signal_handler);

    std::printf("╔══════════════════════════════════════════════════════╗\n");
    std::printf("║  Linux UDP Baseline Client (C++)                    ║\n");
    std::printf("╚══════════════════════════════════════════════════════╝\n");
    std::printf("[INIT] Target  : %s:%u\n", ip.c_str(), port);
    std::printf("[INIT] Client  : %s\n", g_client_id.c_str());
    std::printf("[INIT] Payload : %u\n", g_payload_size);
    std::printf("[INIT] Pipeline: %d\n", g_pipeline_depth);
    std::printf("[INIT] Crypto  : %s\n", g_crypto_enabled ? "enabled" : "disabled");

    int udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (udp_fd < 0) {
        std::perror("socket");
        return 1;
    }

    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = INADDR_ANY;
    local.sin_port = htons(0);
    if (bind(udp_fd, reinterpret_cast<sockaddr*>(&local), sizeof(local)) < 0) {
        std::perror("bind");
        close(udp_fd);
        return 1;
    }

    sockaddr_in bound{};
    socklen_t bound_len = sizeof(bound);
    if (getsockname(udp_fd, reinterpret_cast<sockaddr*>(&bound), &bound_len) < 0) {
        std::perror("getsockname");
        close(udp_fd);
        return 1;
    }
    std::printf("[INIT] Local UDP port: %u\n", ntohs(bound.sin_port));

    auto kp = g_signer.gen_keypair();
    g_lt_pk = kp.pk;
    g_lt_sk = kp.sk;

    crypto_offload::parse_args(argc, argv);

    SessionState sess;
    if (g_crypto_enabled) {
        try {
            sess = do_handshake(udp_fd, server_ip_n, port);
        } catch (const std::exception& e) {
            std::fprintf(stderr, "[FATAL] Handshake failed: %s\n", e.what());
            close(udp_fd);
            return 1;
        }
    } else {
        sess.send_seq = 0;
        sess.recv_seq = -1;
        sess.server_ip_n = server_ip_n;
        sess.server_port = port;
        std::printf("[HS] Skipped (crypto disabled)\n");
    }

    data_loop(udp_fd, sess);

    close(udp_fd);
    crypto_offload::shutdown();
    return 0;
}
