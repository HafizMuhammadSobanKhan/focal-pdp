// SPDX-License-Identifier: BSD-3-Clause
// Linux UDP socket baseline server (C++): UDP fragmented handshake + UDP data.

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <atomic>
#include <chrono>
#include <fstream>
#include <map>
#include <string>
#include <thread>

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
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

struct AddrKey {
    uint32_t ip_n = 0;
    uint16_t port = 0;

    bool operator<(const AddrKey& o) const {
        if (ip_n != o.ip_n) return ip_n < o.ip_n;
        return port < o.port;
    }
};

struct HandshakeState {
    Bytes server_kem_sk;
    Bytes client_kem_pk;
    Bytes client_cert;
    Bytes transcript;
    Bytes server_hello_bytes;
};

struct Session {
    Bytes client_key;
    Bytes server_key;
    Bytes client_iv;
    Bytes server_iv;

    int64_t recv_seq = -1;
    int64_t send_seq = 0;

    Bytes last_response;
};

std::atomic<bool> g_stop{false};
int g_udp_fd = -1;
bool g_crypto_enabled = true;
bool g_small_response = false;

crypto::DilithiumSig g_signer;
crypto::DilithiumSig g_verifier;
Bytes g_lt_pk;
Bytes g_lt_sk;
std::string g_server_id;

std::map<AddrKey, HandshakeState> g_pending;
std::map<AddrKey, Session> g_sessions;
proto::FragmentReassembler g_reassembler(cfg::FRAG_TIMEOUT_SEC);

std::atomic<uint64_t> g_rx_packets{0};
std::atomic<uint64_t> g_tx_packets{0};
std::atomic<uint64_t> g_rx_bytes{0};
std::atomic<uint64_t> g_tx_bytes{0};

std::atomic<uint64_t> g_data_count{0};
std::atomic<uint64_t> g_hs_count{0};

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

class StatsLogger {
public:
    void start(const std::string& path, const std::string& iface) {
        path_ = path;
        iface_ = iface;
        running_.store(true, std::memory_order_relaxed);
        thread_ = std::thread([this]() { run(); });
    }

    void stop() {
        running_.store(false, std::memory_order_relaxed);
        if (thread_.joinable()) thread_.join();
    }

private:
    void run() {
        std::ofstream f(path_);
        if (!f.is_open()) {
            std::fprintf(stderr, "[Stats] Failed to open %s\n", path_.c_str());
            return;
        }

        f << "timestamp,iface,rx_pps,tx_pps,rx_mbps,tx_mbps\n";
        f.flush();

        uint64_t prev_rxp = 0, prev_txp = 0;
        uint64_t prev_rxb = 0, prev_txb = 0;
        auto prev_t = std::chrono::steady_clock::now();

        while (running_.load(std::memory_order_relaxed) &&
               !g_stop.load(std::memory_order_relaxed)) {
            std::this_thread::sleep_for(std::chrono::seconds(1));

            auto now_t = std::chrono::steady_clock::now();
            double dt = std::chrono::duration<double>(now_t - prev_t).count();
            if (dt <= 0.0) continue;

            uint64_t rxp = g_rx_packets.load(std::memory_order_relaxed);
            uint64_t txp = g_tx_packets.load(std::memory_order_relaxed);
            uint64_t rxb = g_rx_bytes.load(std::memory_order_relaxed);
            uint64_t txb = g_tx_bytes.load(std::memory_order_relaxed);

            double rx_pps = (rxp - prev_rxp) / dt;
            double tx_pps = (txp - prev_txp) / dt;
            double rx_mbps = (rxb - prev_rxb) * 8.0 / (dt * 1e6);
            double tx_mbps = (txb - prev_txb) * 8.0 / (dt * 1e6);

            auto ts = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
            char line[256];
            std::snprintf(line,
                          sizeof(line),
                          "%ld,%s,%d,%d,%.3f,%.3f\n",
                          static_cast<long>(ts),
                          iface_.c_str(),
                          static_cast<int>(std::max(0.0, rx_pps)),
                          static_cast<int>(std::max(0.0, tx_pps)),
                          std::max(0.0, rx_mbps),
                          std::max(0.0, tx_mbps));
            f << line;
            f.flush();

            prev_rxp = rxp;
            prev_txp = txp;
            prev_rxb = rxb;
            prev_txb = txb;
            prev_t = now_t;
        }
    }

    std::atomic<bool> running_{false};
    std::thread thread_;
    std::string path_;
    std::string iface_;
};

StatsLogger g_logger;

bool send_payload(const Bytes& payload,
                  uint32_t dst_ip_n,
                  uint16_t dst_port,
                  bool force_fragment = false) {
    sockaddr_in dst = proto::make_sockaddr(dst_ip_n, dst_port);

    if (force_fragment || payload.size() > cfg::MAX_FRAG_PAYLOAD) {
        try {
            size_t frags = proto::send_fragmented(g_udp_fd,
                                                  payload,
                                                  dst,
                                                  static_cast<uint32_t>(std::rand()));
            g_tx_packets.fetch_add(frags, std::memory_order_relaxed);
            g_tx_bytes.fetch_add(payload.size() + frags * cfg::FRAG_HEADER_SIZE,
                                 std::memory_order_relaxed);
            return true;
        } catch (const std::exception& e) {
            std::fprintf(stderr, "[TX] Fragmented send failed: %s\n", e.what());
            return false;
        }
    }

    ssize_t n = sendto(g_udp_fd,
                       payload.data(),
                       payload.size(),
                       0,
                       reinterpret_cast<const sockaddr*>(&dst),
                       sizeof(dst));
    if (n < 0) {
        std::perror("sendto");
        return false;
    }

    g_tx_packets.fetch_add(1, std::memory_order_relaxed);
    g_tx_bytes.fetch_add(static_cast<uint64_t>(n), std::memory_order_relaxed);
    return true;
}

void handle_client_hello(const Bytes& raw, uint32_t src_ip_n, uint16_t src_port) {
    AddrKey key{src_ip_n, src_port};

    auto pend_it = g_pending.find(key);
    if (pend_it != g_pending.end() && !pend_it->second.server_hello_bytes.empty()) {
        (void)send_payload(pend_it->second.server_hello_bytes, src_ip_n, src_port, true);
        return;
    }

    json ch;
    if (!parse_json(raw, ch)) {
        return;
    }

    if (!ch.contains("client_nonce") || !ch.contains("client_kem_pk") ||
        !ch.contains("client_cert") || !ch.contains("sig_c1")) {
        return;
    }

    std::string version = ch.value("version", "1");
    std::string alg_suite_id = ch.value("alg_suite_id", std::string(cfg::ALGORITHM_SUITE_ID));

    Bytes client_nonce = crypto::from_hex(ch.value("client_nonce", ""));
    Bytes client_kem_pk = crypto::from_hex(ch.value("client_kem_pk", ""));
    Bytes client_cert = crypto::from_hex(ch.value("client_cert", ""));
    Bytes sig_c1 = crypto::from_hex(ch.value("sig_c1", ""));

    if (client_nonce.empty() || client_kem_pk.empty() || client_cert.empty() || sig_c1.empty()) {
        return;
    }

    Bytes h1_input;
    {
        auto p = crypto::to_bytes("C-hello||");
        auto v = crypto::to_bytes(version);
        auto s = crypto::to_bytes(alg_suite_id);
        h1_input.insert(h1_input.end(), p.begin(), p.end());
        h1_input.insert(h1_input.end(), v.begin(), v.end());
        h1_input.insert(h1_input.end(), s.begin(), s.end());
        h1_input.insert(h1_input.end(), client_nonce.begin(), client_nonce.end());
        h1_input.insert(h1_input.end(), client_kem_pk.begin(), client_kem_pk.end());
        h1_input.insert(h1_input.end(), client_cert.begin(), client_cert.end());
    }

    Bytes h1 = crypto::shake256(h1_input, 64);
    bool ch_ok = crypto_offload::offload([&]{ return g_verifier.verify(client_cert, h1, sig_c1); });
    if (!ch_ok) {
        std::fprintf(stderr, "[HS] ClientHello signature FAILED from %s:%u\n",
                     proto::ip_to_string(src_ip_n).c_str(), src_port);
        return;
    }

    crypto::KyberKEM kem;
    auto kp = crypto_offload::offload([&]{ return kem.gen_keypair(); });
    Bytes server_kem_pk = kp.pk;
    Bytes server_kem_sk = kp.sk;
    Bytes server_nonce = crypto::random_bytes(32);

    Bytes h2_input;
    {
        auto p = crypto::to_bytes("S-hello||");
        auto v = crypto::to_bytes(version);
        auto s = crypto::to_bytes(cfg::ALGORITHM_SUITE_ID);
        h2_input.insert(h2_input.end(), p.begin(), p.end());
        h2_input.insert(h2_input.end(), v.begin(), v.end());
        h2_input.insert(h2_input.end(), s.begin(), s.end());
        h2_input.insert(h2_input.end(), server_nonce.begin(), server_nonce.end());
        h2_input.insert(h2_input.end(), server_kem_pk.begin(), server_kem_pk.end());
        h2_input.insert(h2_input.end(), raw.begin(), raw.end());
    }
    Bytes h2 = crypto::shake256(h2_input, 64);
    Bytes sig_s1 = crypto_offload::offload([&]{ return g_signer.sign(g_lt_sk, h2); });

    std::map<std::string, std::string> sh_map;
    sh_map["msg_type"] = "SERVER_HELLO";
    sh_map["version"] = version;
    sh_map["alg_suite_id"] = cfg::ALGORITHM_SUITE_ID;
    sh_map["server_id"] = g_server_id;
    sh_map["server_nonce"] = crypto::to_hex(server_nonce);
    sh_map["server_kem_pk"] = crypto::to_hex(server_kem_pk);
    sh_map["server_cert"] = crypto::to_hex(g_lt_pk);
    sh_map["sig_s1"] = crypto::to_hex(sig_s1);

    Bytes sh_raw = proto::canonical_serialize(sh_map);

    HandshakeState hs;
    hs.server_kem_sk = std::move(server_kem_sk);
    hs.client_kem_pk = std::move(client_kem_pk);
    hs.client_cert = std::move(client_cert);
    hs.transcript = raw;
    hs.transcript.insert(hs.transcript.end(), sh_raw.begin(), sh_raw.end());
    hs.server_hello_bytes = sh_raw;

    g_pending[key] = std::move(hs);

    (void)send_payload(sh_raw, src_ip_n, src_port, true);
    std::printf("[HS] Sent ServerHello to %s:%u (%zu bytes)\n",
                proto::ip_to_string(src_ip_n).c_str(), src_port, sh_raw.size());
}

void handle_client_kem(const Bytes& raw, uint32_t src_ip_n, uint16_t src_port) {
    AddrKey key{src_ip_n, src_port};
    auto it = g_pending.find(key);
    if (it == g_pending.end()) return;

    json ckem;
    if (!parse_json(raw, ckem)) return;
    if (!ckem.contains("ct_c") || !ckem.contains("sig_c2")) return;

    Bytes ct_c = crypto::from_hex(ckem.value("ct_c", ""));
    Bytes sig_c2 = crypto::from_hex(ckem.value("sig_c2", ""));
    if (ct_c.empty() || sig_c2.empty()) return;

    HandshakeState& hs = it->second;

    Bytes h3_input;
    {
        auto p = crypto::to_bytes("C-kem||");
        h3_input.insert(h3_input.end(), p.begin(), p.end());
        h3_input.insert(h3_input.end(), ct_c.begin(), ct_c.end());
        h3_input.insert(h3_input.end(), hs.transcript.begin(), hs.transcript.end());
    }
    Bytes h3 = crypto::shake256(h3_input, 64);

    bool ck_ok = crypto_offload::offload([&]{ return g_verifier.verify(hs.client_cert, h3, sig_c2); });
    if (!ck_ok) {
        std::fprintf(stderr, "[HS] ClientKEM signature FAILED from %s:%u\n",
                     proto::ip_to_string(src_ip_n).c_str(), src_port);
        return;
    }

    crypto::KyberKEM kem;
    Bytes ss_c = crypto_offload::offload([&]{ return kem.decapsulate(ct_c, hs.server_kem_sk); });
    auto encap = crypto_offload::offload([&]{ return kem.encapsulate(hs.client_kem_pk); });
    Bytes ct_s = encap.ct;
    Bytes ss_s = encap.ss;

    Bytes transcript_before_skem = hs.transcript;
    transcript_before_skem.insert(transcript_before_skem.end(), raw.begin(), raw.end());

    Bytes h4_input;
    {
        auto p = crypto::to_bytes("S-kem||");
        h4_input.insert(h4_input.end(), p.begin(), p.end());
        h4_input.insert(h4_input.end(), ct_s.begin(), ct_s.end());
        h4_input.insert(h4_input.end(), transcript_before_skem.begin(), transcript_before_skem.end());
    }
    Bytes h4 = crypto::shake256(h4_input, 64);
    Bytes sig_s2 = crypto_offload::offload([&]{ return g_signer.sign(g_lt_sk, h4); });

    std::map<std::string, std::string> skem_map;
    skem_map["msg_type"] = "SERVER_KEM";
    skem_map["ct_s"] = crypto::to_hex(ct_s);
    skem_map["sig_s2"] = crypto::to_hex(sig_s2);

    Bytes skem_raw = proto::canonical_serialize(skem_map);

    Bytes full_transcript = transcript_before_skem;
    full_transcript.insert(full_transcript.end(), skem_raw.begin(), skem_raw.end());

    auto keys = crypto_offload::offload([&]{ return crypto::derive_session_keys(ss_c, ss_s, full_transcript); });

    Session sess;
    sess.client_key = keys.client_write_key;
    sess.server_key = keys.server_write_key;
    sess.client_iv = keys.client_base_iv;
    sess.server_iv = keys.server_base_iv;
    sess.recv_seq = -1;
    sess.send_seq = 0;

    g_sessions[key] = std::move(sess);
    g_pending.erase(it);

    (void)send_payload(skem_raw, src_ip_n, src_port, true);
    g_hs_count.fetch_add(1, std::memory_order_relaxed);
    std::printf("[HS] Handshake COMPLETE with %s:%u (sessions=%zu)\n",
                proto::ip_to_string(src_ip_n).c_str(), src_port, g_sessions.size());
}

void handle_data(const Bytes& raw, uint32_t src_ip_n, uint16_t src_port) {
    AddrKey key{src_ip_n, src_port};
    auto it = g_sessions.find(key);
    if (it == g_sessions.end()) {
        if (!g_crypto_enabled) {
            Session plain;
            plain.recv_seq = -1;
            plain.send_seq = 0;
            g_sessions[key] = std::move(plain);
            it = g_sessions.find(key);
            std::printf("[HS] Skipped for %s:%u (crypto disabled)\n",
                        proto::ip_to_string(src_ip_n).c_str(), src_port);
        } else {
            return;
        }
    }

    Session& sess = it->second;

    int64_t seq = -1;
    bool msg_encrypted = false;
    const uint8_t* msg_payload = nullptr;
    size_t msg_payload_len = 0;
    if (!proto::parse_data_message(raw.data(),
                                   raw.size(),
                                   seq,
                                   msg_encrypted,
                                   msg_payload,
                                   msg_payload_len)) return;

    if (seq < 0) return;
    if (g_crypto_enabled && !msg_encrypted) return;
    if (!g_crypto_enabled && msg_encrypted) return;

    if (seq == sess.recv_seq) {
        if (!sess.last_response.empty()) {
            (void)send_payload(sess.last_response, src_ip_n, src_port, false);
        }
        return;
    }
    if (seq < sess.recv_seq) return;

    int pt_len = 0;
    uint8_t pt_buf[cfg::CRYPTO_BUF_CAP];
    if (g_crypto_enabled) {
        if (msg_payload_len < 16 || msg_payload_len > cfg::CRYPTO_BUF_CAP) return;

        try {
            uint8_t nonce[12];
            crypto::make_nonce_inplace(nonce, sess.client_iv, static_cast<uint64_t>(seq));
            uint8_t aad_buf[32];
            size_t aad_len = crypto::build_aad_inplace(aad_buf, sizeof(aad_buf),
                                                       static_cast<uint64_t>(seq), 0);
            pt_len = crypto_offload::offload([&]{ return crypto::aes_gcm_decrypt_inplace(
                pt_buf, sizeof(pt_buf),
                sess.client_key.data(), nonce,
                msg_payload, msg_payload_len,
                aad_buf, aad_len); });
        } catch (...) {
            std::fprintf(stderr, "[DATA] AES-GCM decrypt FAILED seq=%ld\n", static_cast<long>(seq));
            return;
        }
    } else {
        if (msg_payload_len > cfg::CRYPTO_BUF_CAP) return;
        pt_len = static_cast<int>(msg_payload_len);
    }

    sess.recv_seq = seq;

    if (pt_len < 0 || static_cast<size_t>(pt_len) > cfg::CRYPTO_BUF_CAP) return;

    int resp_len = g_small_response ? 16 : pt_len;
    uint8_t resp_pt_buf[cfg::CRYPTO_BUF_CAP];
    if (RAND_bytes(resp_pt_buf, resp_len) != 1) return;

    Bytes resp_raw;
    if (g_crypto_enabled) {
        if (static_cast<size_t>(resp_len) > cfg::MAX_CRYPTO_PLAINTEXT) return;

        uint8_t nonce[12];
        crypto::make_nonce_inplace(nonce, sess.server_iv, static_cast<uint64_t>(sess.send_seq));
        uint8_t aad_buf[32];
        size_t aad_len = crypto::build_aad_inplace(aad_buf, sizeof(aad_buf),
                                                   static_cast<uint64_t>(sess.send_seq), 1);
        uint8_t ct_buf[cfg::CRYPTO_BUF_CAP];

        int ct_len = 0;
        try {
            ct_len = crypto_offload::offload([&]{ return crypto::aes_gcm_encrypt_inplace(
                ct_buf, sizeof(ct_buf),
                sess.server_key.data(), nonce,
                resp_pt_buf, static_cast<size_t>(resp_len),
                aad_buf, aad_len); });
        } catch (...) {
            return;
        }

        resp_raw = proto::build_data_message(sess.send_seq,
                                             true,
                                             ct_buf,
                                             static_cast<size_t>(ct_len));
    } else {
        resp_raw = proto::build_data_message(sess.send_seq,
                                             false,
                                             resp_pt_buf,
                                             static_cast<size_t>(resp_len));
    }

    sess.last_response = resp_raw;
    (void)send_payload(resp_raw, src_ip_n, src_port, false);

    sess.send_seq++;
    auto count = g_data_count.fetch_add(1, std::memory_order_relaxed) + 1;

    if ((count & 0xFFFF) == 0) {
        std::printf("[DATA] Processed %lu packets, handshakes=%lu sessions=%zu\n",
                    static_cast<unsigned long>(count),
                    static_cast<unsigned long>(g_hs_count.load(std::memory_order_relaxed)),
                    g_sessions.size());
    }
}

void dispatch_complete_message(const Bytes& raw, uint32_t src_ip_n, uint16_t src_port) {
    if (proto::is_binary_data_message(raw.data(), raw.size())) {
        handle_data(raw, src_ip_n, src_port);
        return;
    }

    json j;
    if (!parse_json(raw, j)) return;

    if (j.contains("client_nonce") && j.contains("client_kem_pk") && j.contains("sig_c1")) {
        handle_client_hello(raw, src_ip_n, src_port);
        return;
    }
    if (j.contains("ct_c") && j.contains("sig_c2")) {
        handle_client_kem(raw, src_ip_n, src_port);
        return;
    }
}

void print_usage(const char* prog) {
    std::printf("Usage: %s [ip|ip-token] [port] [--output FILE] [--crypto yes|no]\n", prog);
}

}  // namespace

int main(int argc, char** argv) {
    std::string ip_arg = cfg::DEFAULT_IP;
    uint16_t port = cfg::DEFAULT_PORT;
    std::string output_file = cfg::LOG_FILE;
    bool reuse_port = false;
    int worker_id = -1;

    int positional = 0;
    for (int i = 1; i < argc; i++) {
        std::string arg = argv[i];
        if ((arg == "--output" || arg == "-o") && i + 1 < argc) {
            output_file = argv[++i];
        } else if (arg == "--reuse-port") {
            reuse_port = true;
        } else if (arg == "--worker-id" && i + 1 < argc) {
            worker_id = std::atoi(argv[++i]);
        } else if (arg == "--crypto" && i + 1 < argc) {
            bool value = true;
            if (!proto::parse_bool_flag(argv[++i], value)) {
                std::fprintf(stderr, "--crypto must be yes|no\n");
                return 1;
            }
            g_crypto_enabled = value;
        } else if (arg == "--small-response") {
            g_small_response = true;
        } else if (arg == "--workers" || arg == "--multi-core" || arg == "--pin-cores" ||
                   arg.rfind("--workers=", 0) == 0 || arg.rfind("--multi-core=", 0) == 0 ||
                   arg.rfind("--pin-cores=", 0) == 0) {
            std::fprintf(stderr, "[ERROR] %s is a launcher option. Use ./run_server.sh instead.\n",
                         arg.c_str());
            return 1;
        } else if (arg == "--help" || arg == "-h") {
            std::printf("Usage: %s [ip|ip-token] [port] [--output FILE] [--reuse-port] [--worker-id N] [--crypto yes|no] [--small-response]\n",
                        argv[0]);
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

    if (worker_id >= 0) {
        reuse_port = true;
    }

    std::string ip = proto::map_ip_token(ip_arg);
    uint32_t ip_n = 0;
    try {
        ip_n = proto::ip_from_string(ip);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "%s\n", e.what());
        return 1;
    }

    std::signal(SIGINT, signal_handler);
    std::signal(SIGTERM, signal_handler);

    std::printf("╔══════════════════════════════════════════════════════╗\n");
    std::printf("║  Linux UDP Baseline Server (C++)                    ║\n");
    std::printf("╚══════════════════════════════════════════════════════╝\n");
    std::printf("[INIT] Bind IP : %s:%u\n", ip.c_str(), port);
    std::printf("[INIT] Output  : %s\n", output_file.c_str());
    if (worker_id >= 0) {
        std::printf("[INIT] Worker  : %d\n", worker_id);
    }
    std::printf("[INIT] ReusePort: %s\n", reuse_port ? "enabled" : "disabled");
    std::printf("[INIT] Crypto  : %s\n", g_crypto_enabled ? "enabled" : "disabled");

    g_udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (g_udp_fd < 0) {
        std::perror("socket");
        return 1;
    }

    int one = 1;
    setsockopt(g_udp_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (reuse_port) {
#ifdef SO_REUSEPORT
        if (setsockopt(g_udp_fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) < 0) {
            std::perror("setsockopt(SO_REUSEPORT)");
            close(g_udp_fd);
            return 1;
        }
#else
        std::fprintf(stderr, "[ERROR] SO_REUSEPORT is not available on this platform\n");
        close(g_udp_fd);
        return 1;
#endif
    }

    timeval tv{};
    tv.tv_sec = 0;
    tv.tv_usec = 100000;
    setsockopt(g_udp_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    sockaddr_in bind_addr = proto::make_sockaddr(ip_n, port);
    if (bind(g_udp_fd, reinterpret_cast<sockaddr*>(&bind_addr), sizeof(bind_addr)) < 0) {
        std::perror("bind");
        close(g_udp_fd);
        return 1;
    }

    auto kp = g_signer.gen_keypair();
    g_lt_pk = kp.pk;
    g_lt_sk = kp.sk;
    g_server_id = "udp-linux-server-" + crypto::to_hex(crypto::random_bytes(4));
    std::printf("[INIT] Server ID: %s\n", g_server_id.c_str());
    std::printf("[INIT] Small response: %s\n", g_small_response ? "yes (16B)" : "no (echo size)");

    crypto_offload::parse_args(argc, argv);

    g_logger.start(output_file, cfg::MONITOR_INTERFACE);
    std::printf("[INIT] Stats logger -> %s\n", output_file.c_str());

    std::printf("[RUN] Listening (UDP handshake + UDP data) ...\n");

    while (!g_stop.load(std::memory_order_relaxed)) {
        uint8_t buf[65535];
        sockaddr_in src{};
        socklen_t slen = sizeof(src);
        ssize_t n = recvfrom(g_udp_fd,
                             buf,
                             sizeof(buf),
                             0,
                             reinterpret_cast<sockaddr*>(&src),
                             &slen);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            std::perror("recvfrom");
            break;
        }
        if (n == 0) continue;

        uint32_t src_ip_n = src.sin_addr.s_addr;
        uint16_t src_port = ntohs(src.sin_port);

        g_rx_packets.fetch_add(1, std::memory_order_relaxed);
        g_rx_bytes.fetch_add(static_cast<uint64_t>(n), std::memory_order_relaxed);

        if (buf[0] == cfg::FRAG_MARKER) {
            auto full = g_reassembler.add_fragment(src_ip_n,
                                                   src_port,
                                                   buf,
                                                   static_cast<size_t>(n));
            if (full.has_value()) {
                dispatch_complete_message(full.value(), src_ip_n, src_port);
            }
            continue;
        }

        if (proto::is_data_message(buf, static_cast<size_t>(n))) {
            Bytes raw(buf, buf + n);
            dispatch_complete_message(raw, src_ip_n, src_port);
        }
    }

    g_logger.stop();

    std::printf("[SHUTDOWN] Data packets=%lu Handshakes=%lu Sessions=%zu\n",
                static_cast<unsigned long>(g_data_count.load(std::memory_order_relaxed)),
                static_cast<unsigned long>(g_hs_count.load(std::memory_order_relaxed)),
                g_sessions.size());

    close(g_udp_fd);
    crypto_offload::shutdown();
    return 0;
}
