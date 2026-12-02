// SPDX-License-Identifier: BSD-3-Clause
// C++ eBPF/XDP AF_XDP client (raw UDP fragmented handshake + data loop).

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <atomic>
#include <map>
#include <stdexcept>
#include <string>

#include <nlohmann/json.hpp>

#include "../dpdk/crypto.hpp"
#include "ebpf_cpp_common.hpp"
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
uint32_t g_payload_size = ebpfcpp::kDefaultPayloadSize;
static constexpr int kPipelineDepth = 32;
static constexpr size_t kDataBufCap = 17000;
static constexpr size_t kMaxCryptoPlaintext = kDataBufCap - 16;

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

Bytes serialize_json(const json& obj) {
    return ebpfcpp::canonical_serialize(obj);
}

bool recv_complete_message(ebpfcpp::XdpReader& reader,
                           uint16_t local_port,
                           double timeout_sec,
                           ebpfcpp::FragmentReassembler& reasm,
                           Bytes& out,
                           uint32_t& src_ip_n,
                           uint16_t& src_port) {
    auto deadline = std::chrono::steady_clock::now() +
        std::chrono::duration_cast<std::chrono::steady_clock::duration>(
            std::chrono::duration<double>(timeout_sec));

    while (!g_stop.load(std::memory_order_relaxed) && std::chrono::steady_clock::now() < deadline) {
        Bytes frame;
        if (!reader.recv_frame(frame, 0.001)) {
            continue;
        }

        auto pkt = ebpfcpp::parse_udp_frame(frame);
        if (!pkt.valid) continue;
        if (local_port != 0 && pkt.dst_port != local_port) continue;
        if (pkt.payload.empty()) continue;

        src_ip_n = pkt.src_ip_n;
        src_port = pkt.src_port;

        if (pkt.payload[0] == ebpfcpp::kMsgTypeFrag) {
            auto full = reasm.add_fragment(pkt.src_ip_n,
                                           pkt.src_port,
                                           pkt.payload.data(),
                                           pkt.payload.size());
            if (!full.has_value()) continue;
            out = std::move(full.value());
            return true;
        }

        if (ebpfcpp::is_data_message(pkt.payload.data(), pkt.payload.size())) {
            out = std::move(pkt.payload);
            return true;
        }
    }

    return false;
}

SessionState do_handshake(int udp_fd,
                          ebpfcpp::XdpReader& reader,
                          uint32_t server_ip_n,
                          uint16_t server_port,
                          uint16_t local_port) {
    std::printf("[HS] Starting UDP fragmented PQC handshake...\n");

    SessionState sess;

    crypto::KyberKEM kem;
    auto kp = kem.gen_keypair();
    Bytes client_kem_pk = kp.pk;
    Bytes client_kem_sk = kp.sk;

    Bytes client_nonce = crypto::random_bytes(32);

    std::map<std::string, std::string> ch_map;
    ch_map["msg_type"] = "CLIENT_HELLO";
    ch_map["version"] = "1";
    ch_map["alg_suite_id"] = ebpfcpp::kAlgorithmSuite;
    ch_map["client_id"] = g_client_id;
    ch_map["client_nonce"] = crypto::to_hex(client_nonce);
    ch_map["client_kem_pk"] = crypto::to_hex(client_kem_pk);
    ch_map["client_cert"] = crypto::to_hex(g_lt_pk);

    Bytes h1_input;
    {
        auto p = crypto::to_bytes("C-hello||");
        auto v = crypto::to_bytes("1");
        auto s = crypto::to_bytes(ebpfcpp::kAlgorithmSuite);
        h1_input.insert(h1_input.end(), p.begin(), p.end());
        h1_input.insert(h1_input.end(), v.begin(), v.end());
        h1_input.insert(h1_input.end(), s.begin(), s.end());
        h1_input.insert(h1_input.end(), client_nonce.begin(), client_nonce.end());
        h1_input.insert(h1_input.end(), client_kem_pk.begin(), client_kem_pk.end());
        h1_input.insert(h1_input.end(), g_lt_pk.begin(), g_lt_pk.end());
    }
    Bytes h1 = crypto::shake256(h1_input, 64);
    Bytes sig_c1 = crypto_offload::offload([&]{
        return g_signer.sign(g_lt_sk, h1);
    });
    ch_map["sig_c1"] = crypto::to_hex(sig_c1);

    Bytes ch_raw = serialize_json(json(ch_map));
    std::printf("[HS] ClientHello size=%zu bytes\n", ch_raw.size());

    sockaddr_in server_addr = ebpfcpp::make_sockaddr(server_ip_n, server_port);

    Bytes srv_raw;
    uint32_t srv_ip_n = 0;
    uint16_t srv_port = 0;

    for (int attempt = 0; attempt < ebpfcpp::kHandshakeRetries; attempt++) {
        (void)ebpfcpp::send_fragmented(udp_fd, ch_raw, server_addr, ebpfcpp::random_u32(),
                                       ebpfcpp::kFragMaxPayload);

        ebpfcpp::FragmentReassembler reasm(ebpfcpp::kFragTimeoutSec);
        if (recv_complete_message(reader,
                                  local_port,
                                  ebpfcpp::kHandshakeTimeoutSec,
                                  reasm,
                                  srv_raw,
                                  srv_ip_n,
                                  srv_port)) {
            break;
        }

        std::printf("[HS] ClientHello attempt %d/%d timed out\n",
                    attempt + 1, ebpfcpp::kHandshakeRetries);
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
    bool sig_ok = crypto_offload::offload([&]{
        return verifier.verify(server_cert, h2, sig_s1);
    });
    if (!sig_ok) {
        throw std::runtime_error("ServerHello signature verification failed");
    }
    std::printf("[HS] ServerHello signature verified\n");

    Bytes transcript = ch_raw;
    transcript.insert(transcript.end(), srv_raw.begin(), srv_raw.end());

    auto encap_c = kem.encapsulate(server_kem_pk);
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
    Bytes sig_c2 = crypto_offload::offload([&]{
        return g_signer.sign(g_lt_sk, h3);
    });

    std::map<std::string, std::string> ckem_map;
    ckem_map["msg_type"] = "CLIENT_KEM";
    ckem_map["ct_c"] = crypto::to_hex(ct_c);
    ckem_map["sig_c2"] = crypto::to_hex(sig_c2);
    Bytes ckem_raw = serialize_json(json(ckem_map));

    std::printf("[HS] ClientKEM size=%zu bytes\n", ckem_raw.size());

    Bytes skem_raw;
    for (int attempt = 0; attempt < ebpfcpp::kHandshakeRetries; attempt++) {
        (void)ebpfcpp::send_fragmented(udp_fd, ckem_raw, server_addr, ebpfcpp::random_u32(),
                                       ebpfcpp::kFragMaxPayload);

        ebpfcpp::FragmentReassembler reasm(ebpfcpp::kFragTimeoutSec);
        if (recv_complete_message(reader,
                                  local_port,
                                  ebpfcpp::kHandshakeTimeoutSec,
                                  reasm,
                                  skem_raw,
                                  srv_ip_n,
                                  srv_port)) {
            break;
        }

        std::printf("[HS] ClientKEM attempt %d/%d timed out\n",
                    attempt + 1, ebpfcpp::kHandshakeRetries);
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

    bool sig_ok2 = crypto_offload::offload([&]{
        return verifier.verify(server_cert, h4, sig_s2);
    });
    if (!sig_ok2) {
        throw std::runtime_error("ServerKEM signature verification failed");
    }
    std::printf("[HS] ServerKEM signature verified\n");

    Bytes ss_s = kem.decapsulate(ct_s, client_kem_sk);

    Bytes full_transcript = transcript_before_skem;
    full_transcript.insert(full_transcript.end(), skem_raw.begin(), skem_raw.end());

    auto keys = crypto::derive_session_keys(ss_c, ss_s, full_transcript);

    sess.client_key = keys.client_write_key;
    sess.server_key = keys.server_write_key;
    sess.client_iv = keys.client_base_iv;
    sess.server_iv = keys.server_base_iv;
    sess.send_seq = 0;
    sess.recv_seq = -1;
    sess.server_ip_n = srv_ip_n;
    sess.server_port = srv_port;

    std::printf("[HS] Handshake COMPLETE with %s:%u\n",
                ebpfcpp::ip_to_string(srv_ip_n).c_str(), srv_port);
    return sess;
}

void data_loop(int udp_fd,
               ebpfcpp::XdpReader& reader,
               uint16_t local_port,
               SessionState& sess) {
    if (g_payload_size > kDataBufCap) {
        std::fprintf(stderr, "[DATA] Payload too large: %u > %zu\n", g_payload_size, kDataBufCap);
        return;
    }
    if (g_crypto_enabled && g_payload_size > kMaxCryptoPlaintext) {
        std::fprintf(stderr, "[DATA] Payload too large for ct_buf[%zu]: %u > %zu\n",
                     kDataBufCap, g_payload_size, kMaxCryptoPlaintext);
        return;
    }

    std::printf("[DATA] Starting data loop payload=%u bytes pipeline=%d\n",
                g_payload_size, kPipelineDepth);

    sockaddr_in dst = ebpfcpp::make_sockaddr(sess.server_ip_n, sess.server_port);

    uint64_t sent = 0;
    uint64_t recv = 0;
    ebpfcpp::FragmentReassembler resp_reasm(ebpfcpp::kFragTimeoutSec);

    auto send_one_request = [&]() -> bool {
        uint8_t pt_buf[kDataBufCap];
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
                std::fprintf(stderr, "[DATA] Encrypt failed seq=%ld: %s\n",
                             static_cast<long>(sess.send_seq), e.what());
                return false;
            }

            req_raw = ebpfcpp::build_data_message(sess.send_seq,
                                                  true,
                                                  ct_buf,
                                                  static_cast<size_t>(ct_len));
        } else {
            req_raw = ebpfcpp::build_data_message(sess.send_seq,
                                                  false,
                                                  pt_buf,
                                                  static_cast<size_t>(g_payload_size));
        }

        try {
            if (req_raw.size() > ebpfcpp::kFragMaxPayload) {
                (void)ebpfcpp::send_fragmented(udp_fd,
                                               req_raw,
                                               dst,
                                               ebpfcpp::random_u32(),
                                               ebpfcpp::kFragMaxPayload);
            } else {
                ssize_t n = sendto(udp_fd,
                                   req_raw.data(),
                                   req_raw.size(),
                                   0,
                                   reinterpret_cast<sockaddr*>(&dst),
                                   sizeof(dst));
                if (n < 0) {
                    std::perror("sendto");
                    return false;
                }
            }
        } catch (const std::exception& e) {
            std::fprintf(stderr, "[DATA] Send failed seq=%ld: %s\n",
                         static_cast<long>(sess.send_seq), e.what());
            return false;
        }

        sess.send_seq++;
        sent++;
        return true;
    };

    // Seed the 32-message pipeline.
    for (int i = 0; i < kPipelineDepth && !g_stop.load(std::memory_order_relaxed); i++) {
        if (!send_one_request()) {
            return;
        }
    }

    while (!g_stop.load(std::memory_order_relaxed)) {
        Bytes resp_raw;
        uint32_t src_ip_n = 0;
        uint16_t src_port = 0;
        if (!recv_complete_message(reader,
                                   local_port,
                                   ebpfcpp::kDataRecvTimeoutSec,
                                   resp_reasm,
                                   resp_raw,
                                   src_ip_n,
                                   src_port)) {
            continue;
        }

        if (src_ip_n != sess.server_ip_n || src_port != sess.server_port) {
            continue;
        }

        int64_t ack_seq = -1;
        bool resp_encrypted = false;
        const uint8_t* resp_payload = nullptr;
        size_t resp_payload_len = 0;
        if (!ebpfcpp::parse_data_message(resp_raw.data(),
                                         resp_raw.size(),
                                         ack_seq,
                                         resp_encrypted,
                                         resp_payload,
                                         resp_payload_len)) continue;
        if (ack_seq <= sess.recv_seq) continue;

        if (g_crypto_enabled) {
            if (!resp_encrypted || resp_payload_len < 16 || resp_payload_len > kDataBufCap) continue;

            uint8_t nonce[12];
            crypto::make_nonce_inplace(nonce, sess.server_iv, static_cast<uint64_t>(ack_seq));
            uint8_t aad_buf[32];
            size_t aad_len = crypto::build_aad_inplace(aad_buf, sizeof(aad_buf),
                                                       static_cast<uint64_t>(ack_seq), 1);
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
        recv++;

        // One response in -> one new request out.
        if (!send_one_request()) {
            break;
        }

        if ((sent & 0xFFFF) == 0) {
            std::printf("[DATA] sent=%lu recv=%lu loss=%ld\n",
                        static_cast<unsigned long>(sent),
                        static_cast<unsigned long>(recv),
                        static_cast<long>(sent - recv));
        }
    }
}

}  // namespace

int main(int argc, char** argv) {
    std::string ip_arg = ebpfcpp::kDefaultServerIp;
    uint16_t port = ebpfcpp::kDefaultPort;
    bool auto_start_xdp = true;

    int positional = 0;
    for (int i = 1; i < argc; i++) {
        std::string arg = argv[i];
        if ((arg == "--payload" || arg == "--payload-size" || arg == "-p") && i + 1 < argc) {
            g_payload_size = static_cast<uint32_t>(std::atoi(argv[++i]));
            if (g_payload_size == 0) g_payload_size = ebpfcpp::kDefaultPayloadSize;
        } else if (arg == "--crypto" && i + 1 < argc) {
            bool value = true;
            if (!ebpfcpp::parse_bool_flag(argv[++i], value)) {
                std::fprintf(stderr, "--crypto must be yes|no\n");
                return 1;
            }
            g_crypto_enabled = value;
        } else if (arg == "--no-xdp") {
            auto_start_xdp = false;
        } else if (arg == "--client-id" && i + 1 < argc) {
            g_client_id = argv[++i];
        } else if (arg == "--help" || arg == "-h") {
            std::printf("Usage: %s [ip|ip-token] [port] [--payload N|-p N] [--crypto yes|no] [--no-xdp] [--client-id ID]\n",
                        argv[0]);
            return 0;
        } else if (positional == 0) {
            ip_arg = arg;
            positional++;
        } else if (positional == 1) {
            port = static_cast<uint16_t>(std::atoi(arg.c_str()));
            positional++;
        } else {
            std::fprintf(stderr, "Unknown argument: %s\n", arg.c_str());
            return 1;
        }
    }

    if (g_client_id.empty()) {
        g_client_id = "ebpf-cpp-client-" + crypto::to_hex(crypto::random_bytes(4));
    }

    std::string ip = ebpfcpp::map_ip_token(ip_arg);
    uint32_t server_ip_n = 0;
    try {
        server_ip_n = ebpfcpp::ip_from_string(ip);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "%s\n", e.what());
        return 1;
    }

    std::signal(SIGINT, signal_handler);
    std::signal(SIGTERM, signal_handler);

    std::printf("╔══════════════════════════════════════════════════════╗\n");
    std::printf("║  C++ eBPF/XDP AF_XDP Client                         ║\n");
    std::printf("╚══════════════════════════════════════════════════════╝\n");
    std::printf("[INIT] Target  : %s:%u\n", ip.c_str(), port);
    std::printf("[INIT] Client  : %s\n", g_client_id.c_str());
    std::printf("[INIT] Payload : %u\n", g_payload_size);
    std::printf("[INIT] Crypto  : %s\n", g_crypto_enabled ? "enabled" : "disabled");
    crypto_offload::parse_args(argc, argv);
    std::printf("[INIT] Crypto offload: %s\n", crypto_offload::is_enabled() ? "enabled" : "disabled (inline)");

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
    uint16_t local_port = ntohs(bound.sin_port);
    std::printf("[INIT] Local UDP port: %u\n", local_port);

    ebpfcpp::XdpLoaderProcess loader;
    if (auto_start_xdp) {
        // Client receives server->client packets on destination=local_port,
        // so run xdp_loader in dst-port matching mode.
        if (!loader.start(ebpfcpp::kInterface,
                          ebpfcpp::kUnixPath,
                          local_port,
                          "server",
                          1)) {
            std::fprintf(stderr, "[FATAL] Failed to start xdp_loader\n");
            close(udp_fd);
            return 1;
        }
    } else {
        std::printf("[INIT] Auto-start disabled, expecting running xdp_loader\n");
    }

    ebpfcpp::XdpReader reader;
    if (!reader.connect_reader(ebpfcpp::kUnixPath, 0)) {
        std::fprintf(stderr, "[FATAL] Failed to connect XdpReader queue 0\n");
        close(udp_fd);
        return 1;
    }

    auto kp = g_signer.gen_keypair();
    g_lt_pk = kp.pk;
    g_lt_sk = kp.sk;

    SessionState sess;
    if (g_crypto_enabled) {
        try {
            sess = do_handshake(udp_fd, reader, server_ip_n, port, local_port);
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

    data_loop(udp_fd, reader, local_port, sess);

    crypto_offload::shutdown();
    close(udp_fd);
    return 0;
}
