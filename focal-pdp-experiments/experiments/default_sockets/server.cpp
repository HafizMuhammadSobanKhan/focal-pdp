// ═══════════════════════════════════════════════════════════════════════════
//  PQC Default Sockets Server — C++ implementation
//
//  POSIX TCP baseline: the kernel-stack reference point against which every
//  kernel-bypass stack in this artifact is compared. Standard POSIX TCP
//  sockets with a PQC handshake and an AES-GCM data plane.
//
//  Same JSON serialization, same crypto constructions and same
//  length-prefixed framing as every other stack, so the wire format is
//  identical and only the network path differs.
//
//  Build:  make server
//  Run:    ./server --ip 10.10.0.2 --port 5020
// ═══════════════════════════════════════════════════════════════════════════

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#include <map>
#include <vector>
#include <algorithm>
#include <chrono>
#include <thread>
#include <atomic>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <csignal>
#include <memory>

#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>

#include "config.hpp"
#include "crypto.hpp"
#include "protocol.hpp"
#include "../../common/crypto_offload.hpp"

#include <iostream>
#include <thread>
#include <chrono>

// ─── Globals ─────────────────────────────────────────────────────────────

static std::atomic<bool> g_stop{false};
static std::atomic<uint64_t> g_data_count{0};
static std::atomic<uint64_t> g_hs_count{0};
static std::atomic<uint64_t> g_rx_messages{0};
static std::atomic<uint64_t> g_tx_messages{0};
static std::atomic<uint64_t> g_rx_bytes{0};
static std::atomic<uint64_t> g_tx_bytes{0};

static void signal_handler(int) {
    g_stop.store(true, std::memory_order_relaxed);
}

// ─── Session state ───────────────────────────────────────────────────────

struct Session {
    crypto::Bytes client_key;
    crypto::Bytes server_key;
    crypto::Bytes client_iv;
    crypto::Bytes server_iv;
    int64_t       recv_seq = -1;
    int64_t       send_seq = 0;
    crypto::Bytes resp_buf;
};

// ─── Internal stats logger (always writes pps_log.csv) ───────────────────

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
            printf("[Stats] Failed to open log file: %s\n", path_.c_str());
            return;
        }
        f << "timestamp,iface,rx_pps,tx_pps,rx_mbps,tx_mbps\n";
        f.flush();

        uint64_t prev_rx = 0, prev_tx = 0;
        uint64_t prev_rxb = 0, prev_txb = 0;
        auto prev_time = std::chrono::steady_clock::now();

        while (running_.load(std::memory_order_relaxed) &&
               !g_stop.load(std::memory_order_relaxed)) {
            std::this_thread::sleep_for(std::chrono::seconds(1));

            auto now = std::chrono::steady_clock::now();
            double dt = std::chrono::duration<double>(now - prev_time).count();
            if (dt <= 0.0) continue;

            uint64_t rx = g_rx_messages.load(std::memory_order_relaxed);
            uint64_t tx = g_tx_messages.load(std::memory_order_relaxed);
            uint64_t rxb = g_rx_bytes.load(std::memory_order_relaxed);
            uint64_t txb = g_tx_bytes.load(std::memory_order_relaxed);

            double rx_pps = (rx - prev_rx) / dt;
            double tx_pps = (tx - prev_tx) / dt;
            double rx_mbps = (rxb - prev_rxb) * 8.0 / (dt * 1e6);
            double tx_mbps = (txb - prev_txb) * 8.0 / (dt * 1e6);

            auto ts = std::chrono::system_clock::to_time_t(
                std::chrono::system_clock::now());

            char line[256];
            snprintf(line, sizeof(line), "%ld,%s,%d,%d,%.3f,%.3f\n",
                     (long)ts, iface_.c_str(),
                     (int)std::max(0.0, rx_pps),
                     (int)std::max(0.0, tx_pps),
                     std::max(0.0, rx_mbps),
                     std::max(0.0, tx_mbps));
            f << line;
            f.flush();

            prev_rx = rx;
            prev_tx = tx;
            prev_rxb = rxb;
            prev_txb = txb;
            prev_time = now;
        }
    }

    std::atomic<bool> running_{false};
    std::thread thread_;
    std::string path_;
    std::string iface_;
};

static StatsLogger g_logger;

class ComparisonMetricsLogger {
public:
    void start(const std::string& path, const std::string& iface) {
        path_ = path;
        iface_ = iface;
        running_.store(true, std::memory_order_relaxed);
        thread_ = std::thread([this]() { run(); });
    }

    void stop() {
        running_.store(false, std::memory_order_relaxed);
        if (thread_.joinable()) {
            thread_.join();
        }
    }

private:
    static bool read_counter(const std::string& path, uint64_t& value) {
        std::ifstream in(path);
        if (!in.is_open()) {
            return false;
        }
        in >> value;
        return !in.fail();
    }

    bool read_nic_counters(uint64_t& rxp,
                           uint64_t& txp,
                           uint64_t& rxb,
                           uint64_t& txb) const {
        const std::string base = "/sys/class/net/" + iface_ + "/statistics/";
        return read_counter(base + "rx_packets", rxp) &&
               read_counter(base + "tx_packets", txp) &&
               read_counter(base + "rx_bytes", rxb) &&
               read_counter(base + "tx_bytes", txb);
    }

    void run() {
        std::ofstream f(path_);
        if (!f.is_open()) {
            printf("[CompareStats] Failed to open log file: %s\n", path_.c_str());
            return;
        }

        f << "timestamp,iface,app_rx_mps,app_tx_mps,app_rx_mbps,app_tx_mbps,nic_rx_pps,nic_tx_pps,nic_rx_mbps,nic_tx_mbps\n";
        f.flush();

        uint64_t prev_app_rx = g_rx_messages.load(std::memory_order_relaxed);
        uint64_t prev_app_tx = g_tx_messages.load(std::memory_order_relaxed);
        uint64_t prev_app_rxb = g_rx_bytes.load(std::memory_order_relaxed);
        uint64_t prev_app_txb = g_tx_bytes.load(std::memory_order_relaxed);

        uint64_t prev_nic_rxp = 0;
        uint64_t prev_nic_txp = 0;
        uint64_t prev_nic_rxb = 0;
        uint64_t prev_nic_txb = 0;
        bool nic_ready = read_nic_counters(prev_nic_rxp, prev_nic_txp, prev_nic_rxb, prev_nic_txb);

        if (!nic_ready) {
            printf("[CompareStats] WARNING: unable to read NIC counters for '%s'\n",
                   iface_.c_str());
        }

        auto prev_time = std::chrono::steady_clock::now();

        while (running_.load(std::memory_order_relaxed) &&
               !g_stop.load(std::memory_order_relaxed)) {
            std::this_thread::sleep_for(std::chrono::seconds(1));

            const auto now = std::chrono::steady_clock::now();
            const double dt = std::chrono::duration<double>(now - prev_time).count();
            if (dt <= 0.0) {
                continue;
            }

            const uint64_t app_rx = g_rx_messages.load(std::memory_order_relaxed);
            const uint64_t app_tx = g_tx_messages.load(std::memory_order_relaxed);
            const uint64_t app_rxb = g_rx_bytes.load(std::memory_order_relaxed);
            const uint64_t app_txb = g_tx_bytes.load(std::memory_order_relaxed);

            const double app_rx_mps = (app_rx - prev_app_rx) / dt;
            const double app_tx_mps = (app_tx - prev_app_tx) / dt;
            const double app_rx_mbps = (app_rxb - prev_app_rxb) * 8.0 / (dt * 1e6);
            const double app_tx_mbps = (app_txb - prev_app_txb) * 8.0 / (dt * 1e6);

            double nic_rx_pps = 0.0;
            double nic_tx_pps = 0.0;
            double nic_rx_mbps = 0.0;
            double nic_tx_mbps = 0.0;

            uint64_t nic_rxp = 0;
            uint64_t nic_txp = 0;
            uint64_t nic_rxb = 0;
            uint64_t nic_txb = 0;
            const bool nic_ok = read_nic_counters(nic_rxp, nic_txp, nic_rxb, nic_txb);
            if (nic_ok && nic_ready) {
                nic_rx_pps = (nic_rxp - prev_nic_rxp) / dt;
                nic_tx_pps = (nic_txp - prev_nic_txp) / dt;
                nic_rx_mbps = (nic_rxb - prev_nic_rxb) * 8.0 / (dt * 1e6);
                nic_tx_mbps = (nic_txb - prev_nic_txb) * 8.0 / (dt * 1e6);
            }

            if (nic_ok) {
                prev_nic_rxp = nic_rxp;
                prev_nic_txp = nic_txp;
                prev_nic_rxb = nic_rxb;
                prev_nic_txb = nic_txb;
                nic_ready = true;
            } else if (!nic_warned_) {
                printf("[CompareStats] WARNING: NIC counters became unavailable for '%s'\n",
                       iface_.c_str());
                nic_warned_ = true;
            }

            const auto ts = std::chrono::system_clock::to_time_t(
                std::chrono::system_clock::now());

            char line[320];
            snprintf(line,
                     sizeof(line),
                     "%ld,%s,%.0f,%.0f,%.3f,%.3f,%.0f,%.0f,%.3f,%.3f\n",
                     (long)ts,
                     iface_.c_str(),
                     std::max(0.0, app_rx_mps),
                     std::max(0.0, app_tx_mps),
                     std::max(0.0, app_rx_mbps),
                     std::max(0.0, app_tx_mbps),
                     std::max(0.0, nic_rx_pps),
                     std::max(0.0, nic_tx_pps),
                     std::max(0.0, nic_rx_mbps),
                     std::max(0.0, nic_tx_mbps));
            f << line;
            f.flush();

            prev_app_rx = app_rx;
            prev_app_tx = app_tx;
            prev_app_rxb = app_rxb;
            prev_app_txb = app_txb;
            prev_time = now;
        }
    }

    std::atomic<bool> running_{false};
    std::thread thread_;
    std::string path_;
    std::string iface_;
    bool nic_warned_ = false;
};

static ComparisonMetricsLogger g_compare_logger;
static bool g_crypto_enabled = true;
static bool g_small_response = false;

// ─── PQC Handshake (server side) ─────────────────────────────────────────

static bool do_handshake(int conn_fd, Session& sess) {
    // ── Step 1: Receive ClientHello ──────────────────────────────────────

    crypto::Bytes ch_raw = proto::recv_message(conn_fd);
    g_rx_messages.fetch_add(1, std::memory_order_relaxed);
    g_rx_bytes.fetch_add(4 + ch_raw.size(), std::memory_order_relaxed);
    nlohmann::json ch;
    try {
        ch = nlohmann::json::parse(std::string(ch_raw.begin(), ch_raw.end()));
    } catch (...) {
        printf("[HS] Failed to parse ClientHello JSON\n");
        return false;
    }

    std::string client_id     = ch.value("client_id", "unknown");
    std::string msg_type      = ch.value("msg_type", "");
    std::string version       = ch.value("version", "1");
    std::string alg_suite_id  = ch.value("alg_suite_id", "");
    crypto::Bytes client_nonce   = crypto::from_hex(ch.value("client_nonce", ""));
    crypto::Bytes client_kem_pk  = crypto::from_hex(ch.value("client_kem_pk", ""));
    crypto::Bytes client_cert    = crypto::from_hex(ch.value("client_cert", ""));
    crypto::Bytes sig_c1         = crypto::from_hex(ch.value("sig_c1", ""));

    // Backward compatibility: older clients do not include msg_type.
    if (msg_type.empty()) msg_type = "CLIENT_HELLO";

    if (msg_type != "CLIENT_HELLO") {
        printf("[HS] Expected CLIENT_HELLO, got '%s'\n", msg_type.c_str());
        return false;
    }

    if (alg_suite_id != cfg::ALGORITHM_SUITE_ID) {
        printf("[HS] WARNING: client alg suite '%s' differs from server '%s'\n",
               alg_suite_id.c_str(), cfg::ALGORITHM_SUITE_ID);
    }

    if (client_cert.empty()) {
        printf("[HS] No client cert presented — aborting\n");
        return false;
    }

    // Verify client signature on ClientHello.
    // Some peers use Dilithium3 while others use ML-DSA-65.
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

    std::string client_sig_alg;
    auto try_verify = [&](const char* alg_name) -> bool {
        try {
            crypto::DilithiumSig verifier(alg_name);
            bool ok = crypto_offload::offload([&]{ return verifier.verify(client_cert, h1, sig_c1); });
            if (ok) {
                client_sig_alg = verifier.algorithm_name();
                return true;
            }
        } catch (...) {
            // Algorithm not available in this liboqs build.
        }
        return false;
    };

    bool verified = false;
    if (sig_c1.size() >= 3300) {
        verified = try_verify("ML-DSA-65") || try_verify("Dilithium3");
    } else {
        verified = try_verify("Dilithium3") || try_verify("ML-DSA-65");
    }

    if (!verified) {
        printf("[HS] Client signature verification FAILED "
               "(client_id=%s, cert_len=%zu, sig_len=%zu, kem_pk_len=%zu, alg_suite=%s)\n",
               client_id.c_str(), client_cert.size(), sig_c1.size(),
               client_kem_pk.size(), alg_suite_id.c_str());
        printf("[HS] Hint: client/server signature algorithm mismatch "
               "(Dilithium3 vs ML-DSA-65) is likely.\n");
        return false;
    }

 //   printf("[HS] Client %s signature verified using %s\n",
 //          client_id.c_str(), client_sig_alg.c_str());

    // Use the same signature family for server cert/signatures in this session.
    std::unique_ptr<crypto::DilithiumSig> signer;
    crypto::Bytes lt_pk;
    crypto::Bytes lt_sk;
    try {
        signer = std::make_unique<crypto::DilithiumSig>(client_sig_alg);
        auto server_lt = crypto_offload::offload([&]{ return signer->gen_keypair(); });
        lt_pk = std::move(server_lt.pk);
        lt_sk = std::move(server_lt.sk);
    } catch (const std::exception& e) {
        printf("[HS] Server cannot use signature algorithm '%s': %s\n",
               client_sig_alg.c_str(), e.what());
        return false;
    }

    crypto::Bytes transcript = ch_raw;

    // ── Step 2: Generate and send ServerHello ────────────────────────────

    crypto::KyberKEM kem;
    auto kp_s = crypto_offload::offload([&]{ return kem.gen_keypair(); });
    auto server_kem_pk = kp_s.pk;
    auto server_kem_sk = kp_s.sk;

    crypto::Bytes server_nonce = crypto::random_bytes(32);

    // Build signature input
    crypto::Bytes h2_input;
    {
        auto prefix = crypto::to_bytes("S-hello||");
        auto ver    = crypto::to_bytes(version);
        auto suite  = crypto::to_bytes(std::string(cfg::ALGORITHM_SUITE_ID));
        h2_input.insert(h2_input.end(), prefix.begin(), prefix.end());
        h2_input.insert(h2_input.end(), ver.begin(), ver.end());
        h2_input.insert(h2_input.end(), suite.begin(), suite.end());
        h2_input.insert(h2_input.end(), server_nonce.begin(), server_nonce.end());
        h2_input.insert(h2_input.end(), server_kem_pk.begin(), server_kem_pk.end());
        h2_input.insert(h2_input.end(), ch_raw.begin(), ch_raw.end());
    }
    crypto::Bytes h2 = crypto::shake256(h2_input, 64);
    crypto::Bytes sig_s1 = crypto_offload::offload([&]{ return signer->sign(lt_sk, h2); });

    // Build ServerHello JSON (std::map for sorted keys → canonical)
    std::map<std::string, std::string> sh_map;
    sh_map["msg_type"]     = "SERVER_HELLO";
    sh_map["version"]      = version;
    sh_map["alg_suite_id"] = cfg::ALGORITHM_SUITE_ID;
    sh_map["server_id"]    = "server-1";
    sh_map["server_nonce"] = crypto::to_hex(server_nonce);
    sh_map["server_kem_pk"]= crypto::to_hex(server_kem_pk);
    sh_map["server_cert"]  = crypto::to_hex(lt_pk);
    sh_map["sig_s1"]       = crypto::to_hex(sig_s1);

    crypto::Bytes sh_serialized = proto::canonical_serialize(sh_map);
    proto::send_message(conn_fd, sh_serialized);
    g_tx_messages.fetch_add(1, std::memory_order_relaxed);
    g_tx_bytes.fetch_add(4 + sh_serialized.size(), std::memory_order_relaxed);
    transcript.insert(transcript.end(), sh_serialized.begin(), sh_serialized.end());

   // printf("[HS] Sent ServerHello (%zu bytes)\n", sh_serialized.size());

    // ── Step 3: Receive ClientKEM ────────────────────────────────────────

    crypto::Bytes ckem_raw = proto::recv_message(conn_fd);
    g_rx_messages.fetch_add(1, std::memory_order_relaxed);
    g_rx_bytes.fetch_add(4 + ckem_raw.size(), std::memory_order_relaxed);
    nlohmann::json ckem;
    try {
        ckem = nlohmann::json::parse(std::string(ckem_raw.begin(), ckem_raw.end()));
    } catch (...) {
        printf("[HS] Failed to parse ClientKEM JSON\n");
        return false;
    }

    crypto::Bytes ct_c   = crypto::from_hex(ckem.value("ct_c", ""));
    crypto::Bytes sig_c2 = crypto::from_hex(ckem.value("sig_c2", ""));

    std::string ckem_type = ckem.value("msg_type", "");
    if (ckem_type.empty()) ckem_type = "CLIENT_KEM";
    if (ckem_type != "CLIENT_KEM") {
        printf("[HS] Expected CLIENT_KEM\n");
        return false;
    }

    // Verify sig_c2
    crypto::Bytes h3_input;
    {
        auto prefix = crypto::to_bytes("C-kem||");
        h3_input.insert(h3_input.end(), prefix.begin(), prefix.end());
        h3_input.insert(h3_input.end(), ct_c.begin(), ct_c.end());
        h3_input.insert(h3_input.end(), transcript.begin(), transcript.end());
    }
    crypto::Bytes h3 = crypto::shake256(h3_input, 64);

    bool sig_c2_ok = crypto_offload::offload([&]{ return signer->verify(client_cert, h3, sig_c2); });
    if (!sig_c2_ok) {
        printf("[HS] Client KEM signature verification FAILED\n");
        return false;
    }

    // Decapsulate ct_c → ss_C
    crypto::Bytes ss_C = crypto_offload::offload([&]{ return kem.decapsulate(ct_c, server_kem_sk); });
    transcript.insert(transcript.end(), ckem_raw.begin(), ckem_raw.end());

    // ── Step 4: Encapsulate to client and send ServerKEM ─────────────────

    auto encap_res = crypto_offload::offload([&]{ return kem.encapsulate(client_kem_pk); });
    auto ct_s = encap_res.ct;
    auto ss_S = encap_res.ss;

    // Sign ServerKEM
    crypto::Bytes h4_input;
    {
        auto prefix = crypto::to_bytes("S-kem||");
        h4_input.insert(h4_input.end(), prefix.begin(), prefix.end());
        h4_input.insert(h4_input.end(), ct_s.begin(), ct_s.end());
        h4_input.insert(h4_input.end(), transcript.begin(), transcript.end());
    }
    crypto::Bytes h4 = crypto::shake256(h4_input, 64);
    crypto::Bytes sig_s2 = crypto_offload::offload([&]{ return signer->sign(lt_sk, h4); });

    // Build ServerKEM JSON
    std::map<std::string, std::string> skem_map;
    skem_map["msg_type"] = "SERVER_KEM";
    skem_map["ct_s"]   = crypto::to_hex(ct_s);
    skem_map["sig_s2"] = crypto::to_hex(sig_s2);

    crypto::Bytes skem_serialized = proto::canonical_serialize(skem_map);
    proto::send_message(conn_fd, skem_serialized);
    g_tx_messages.fetch_add(1, std::memory_order_relaxed);
    g_tx_bytes.fetch_add(4 + skem_serialized.size(), std::memory_order_relaxed);
    transcript.insert(transcript.end(), skem_serialized.begin(), skem_serialized.end());

    // ── Derive session keys ──────────────────────────────────────────────

    auto [ck, sk, ci, si] = crypto_offload::offload([&]{ return crypto::derive_session_keys(ss_C, ss_S, transcript); });
    sess.client_key = ck;
    sess.server_key = sk;
    sess.client_iv  = ci;
    sess.server_iv  = si;
    sess.recv_seq   = -1;
    sess.send_seq   = 0;

    g_hs_count.fetch_add(1, std::memory_order_relaxed);
    printf("[HS] Handshake COMPLETE with client %s\n", client_id.c_str());
    return true;
}

// ─── Handle a single client connection ───────────────────────────────────

static void handle_client(int conn_fd, struct sockaddr_in client_addr) {
    char ip_str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &client_addr.sin_addr, ip_str, sizeof(ip_str));
    uint16_t port = ntohs(client_addr.sin_port);
    printf("[Server] New connection from %s:%u\n", ip_str, port);

    // Enable TCP_NODELAY (disable Nagle's algorithm for low latency)
    int flag = cfg::TCP_NODELAY_ON;
    setsockopt(conn_fd, IPPROTO_TCP, TCP_NODELAY, &flag, sizeof(flag));

    try {
        Session sess;
        if (g_crypto_enabled) {
            if (!do_handshake(conn_fd, sess)) {
                close(conn_fd);
                printf("[Server] %s:%u — handshake failed\n", ip_str, port);
                return;
            }
            printf("[Server] Secure session established with %s:%u\n", ip_str, port);
        } else {
            sess.recv_seq = -1;
            sess.send_seq = 0;
            printf("[HS] Skipped for %s:%u (crypto disabled)\n", ip_str, port);
        }

        // ── Main data loop: decrypt request → encrypt echo response ──────

        while (!g_stop.load(std::memory_order_relaxed)) {
            // Receive encrypted message
            //std::this_thread::sleep_for(std::chrono::milliseconds(1));
            crypto::Bytes enc_msg;
            try {
                enc_msg = proto::recv_message(conn_fd);
                g_rx_messages.fetch_add(1, std::memory_order_relaxed);
                g_rx_bytes.fetch_add(4 + enc_msg.size(), std::memory_order_relaxed);
            } catch (...) {
                break;  // Client disconnected
            }

            proto::DataMessage req_msg;
            if (!proto::parse_data_message(enc_msg, req_msg)) {
                printf("[Server] Failed to parse binary data frame\n");
                break;
            }
            if (req_msg.encrypted != g_crypto_enabled) {
                printf("[Server] Request encryption mode mismatch\n");
                break;
            }

            int64_t seq = (int64_t)req_msg.seq;

            // Anti-replay check
            if (seq <= sess.recv_seq) {
                printf("[Server] Replay/out-of-order seq=%ld — skipping\n", (long)seq);
                continue;
            }
            sess.recv_seq = seq;

            int pt_len = 0;
            if (g_crypto_enabled) {
                const crypto::Bytes& ct = req_msg.payload;
                if (ct.empty()) {
                    printf("[Server] Missing encrypted payload\n");
                    break;
                }
                uint8_t nonce[12];
                crypto::make_nonce_inplace(nonce, sess.client_iv, (uint64_t)seq);
                uint8_t aad_buf[32];
                size_t aad_len = crypto::build_aad_inplace(aad_buf, sizeof(aad_buf), (uint64_t)seq, 0);

                std::vector<uint8_t> pt_buf(ct.size());
                try {
                    pt_len = crypto_offload::offload([&]{ return crypto::aes_gcm_decrypt_inplace(pt_buf.data(), pt_buf.size(),
                        sess.client_key.data(), nonce, ct.data(), ct.size(), aad_buf, aad_len); });
                } catch (...) {
                    printf("[Server] AES-GCM decrypt FAILED seq=%ld\n", (long)seq);
                    break;
                }
            } else {
                if (req_msg.payload.empty()) {
                    printf("[Server] Missing plaintext payload\n");
                    break;
                }
                pt_len = (int)req_msg.payload.size();
            }

            // Reuse response payload buffer (initialize once per session size)
            size_t resp_size = g_small_response ? 16 : (size_t)pt_len;
            if (sess.resp_buf.size() != resp_size) {
                sess.resp_buf = crypto::random_bytes(resp_size);
            }

            crypto::Bytes resp_bytes;
            if (g_crypto_enabled) {
                crypto::Bytes resp_nonce = crypto::make_nonce(sess.server_iv, (uint64_t)sess.send_seq);
                crypto::Bytes resp_aad   = crypto::build_aad((uint64_t)sess.send_seq, 1);
                crypto::Bytes resp_ct    = crypto_offload::offload([&]{
                    return crypto::aes_gcm_encrypt(sess.server_key, resp_nonce, sess.resp_buf, resp_aad);
                });
                resp_bytes = proto::build_data_message((uint64_t)sess.send_seq, true, resp_ct);
            } else {
                resp_bytes = proto::build_data_message((uint64_t)sess.send_seq, false, sess.resp_buf);
            }
            proto::send_message(conn_fd, resp_bytes);
            g_tx_messages.fetch_add(1, std::memory_order_relaxed);
            g_tx_bytes.fetch_add(4 + resp_bytes.size(), std::memory_order_relaxed);

            sess.send_seq++;
            uint64_t count = g_data_count.fetch_add(1, std::memory_order_relaxed) + 1;

            if ((count & 0xFFFF) == 0) {
                printf("[Server] Processed %lu data packets, %lu handshakes\n",
                       (unsigned long)count,
                       (unsigned long)g_hs_count.load(std::memory_order_relaxed));
            }
        }
    } catch (const std::exception& e) {
        printf("[Server] Error with %s:%u: %s\n", ip_str, port, e.what());
    }

    close(conn_fd);
    printf("[Server] Client %s:%u disconnected\n", ip_str, port);
}

static std::string derive_metrics_output_path(const std::string& output_file) {
    std::filesystem::path metrics_path(output_file);
    std::string stem = metrics_path.stem().string();
    std::string ext = metrics_path.extension().string();

    if (ext.empty()) {
        ext = ".csv";
    }

    const std::string prefix = "pps_log";
    if (stem.rfind(prefix, 0) == 0) {
        stem.replace(0, prefix.size(), "metrics_log");
    } else {
        stem += "_metrics";
    }

    metrics_path.replace_filename(stem + ext);
    return metrics_path.string();
}

// ═══════════════════════════════════════════════════════════════════════════
//  main
// ═══════════════════════════════════════════════════════════════════════════

static void print_usage(const char* prog) {
    printf("Usage: %s [options]\n", prog);
    printf("Options:\n");
    printf("  --ip, -i IP        IP address to bind to (default: %s)\n", cfg::DEFAULT_IP);
    printf("  --port, -p PORT    Port to listen on (default: %u)\n", cfg::DEFAULT_PORT);
    printf("  --interface IFACE  Interface for NIC metrics (default: %s)\n", cfg::MONITOR_INTERFACE);
    printf("  --output, -o FILE  PPS log output file (default: %s)\n", cfg::OUTPUT_FILE);
    printf("  --metrics-output FILE\n");
    printf("                   Metrics log output file (default derived from --output)\n");
    printf("  --mode, -m MODE    Preset mode (0-3) for backward compatibility\n");
    printf("  --crypto yes|no    Enable encryption (default: yes)\n");
    printf("  --small-response   Server responds with 16-byte payload\n");
    printf("  --reuse-port       Enable SO_REUSEPORT on the listener\n");
    printf("  --worker-id ID     Worker identifier for launcher fanout\n");
    printf("  --help, -h         Show this help\n");
    printf("\nPreset modes (shorthand for --ip; see ../../testbed.env):\n");
    printf("  0: 192.168.3.1  (legacy)\n");
    printf("  1: 192.168.3.2  (legacy)\n");
    printf("  2: 10.10.0.1    (client)\n");
    printf("  3: 10.10.0.2    (server)\n");
}

int main(int argc, char** argv) {
    printf("╔══════════════════════════════════════════════════════╗\n");
    printf("║  PQC Default Sockets Server (C++)                   ║\n");
    printf("║  Plain Request-Response                             ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n");

    signal(SIGINT,  signal_handler);
    signal(SIGTERM, signal_handler);
    signal(SIGPIPE, SIG_IGN);

    // Parse arguments
    std::string ip = cfg::DEFAULT_IP;
    uint16_t port  = cfg::DEFAULT_PORT;
    std::string monitor_iface = cfg::MONITOR_INTERFACE;
    std::string output_file = cfg::OUTPUT_FILE;
    if (const char* env_log = std::getenv("PQC_LOG_FILE"); env_log && *env_log) {
        output_file = env_log;
    }

    std::string metrics_output_file;
    if (const char* env_metrics = std::getenv("PQC_METRICS_FILE"); env_metrics && *env_metrics) {
        metrics_output_file = env_metrics;
    }

    bool reuse_port = false;
    int worker_id = -1;

    static const std::map<std::string, std::string> mode_map = {
        {"0", "192.168.3.1"},
        {"1", "192.168.3.2"},
        {"2", "10.10.0.1"},
        {"3", "10.10.0.2"},
    };

    for (int i = 1; i < argc; i++) {
        std::string arg = argv[i];
        if ((arg == "--ip" || arg == "-i") && i + 1 < argc) {
            ip = argv[++i];
        } else if ((arg == "--port" || arg == "-p") && i + 1 < argc) {
            port = (uint16_t)std::atoi(argv[++i]);
        } else if ((arg == "--interface") && i + 1 < argc) {
            monitor_iface = argv[++i];
        } else if ((arg == "--output" || arg == "-o") && i + 1 < argc) {
            output_file = argv[++i];
        } else if (arg == "--metrics-output" && i + 1 < argc) {
            metrics_output_file = argv[++i];
        } else if ((arg == "--mode" || arg == "-m") && i + 1 < argc) {
            std::string mode = argv[++i];
            auto it = mode_map.find(mode);
            if (it != mode_map.end()) ip = it->second;
        } else if (arg == "--crypto" && i + 1 < argc) {
            std::string v = argv[++i];
            if (v == "yes" || v == "true" || v == "1" || v == "on") g_crypto_enabled = true;
            if (v == "no" || v == "false" || v == "0" || v == "off") g_crypto_enabled = false;
        } else if (arg == "--small-response") {
            g_small_response = true;
        } else if (arg == "--reuse-port") {
            reuse_port = true;
        } else if (arg == "--worker-id" && i + 1 < argc) {
            worker_id = std::atoi(argv[++i]);
        } else if (arg == "--workers" || arg == "--multi-core" || arg == "--pin-cores" ||
                   arg.rfind("--workers=", 0) == 0 || arg.rfind("--multi-core=", 0) == 0 ||
                   arg.rfind("--pin-cores=", 0) == 0) {
            fprintf(stderr, "[ERROR] %s is a launcher option. Use ./run_server.sh instead.\n",
                    arg.c_str());
            return 1;
        } else if (arg == "--help" || arg == "-h") {
            print_usage(argv[0]);
            return 0;
        }
    }

    if (worker_id >= 0) {
        reuse_port = true;
    }

    if (metrics_output_file.empty()) {
        metrics_output_file = derive_metrics_output_path(output_file);
    }

    crypto_offload::parse_args(argc, argv);
    printf("[Config] Server IP: %s\n", ip.c_str());
    printf("[Config] Server Port: %u\n", port);
    printf("[Config] Monitor interface: %s\n", monitor_iface.c_str());
    printf("[Config] Output file: %s\n", output_file.c_str());
    printf("[Config] Metrics output: %s\n", metrics_output_file.c_str());
    if (worker_id >= 0) {
        printf("[Config] Worker ID: %d\n", worker_id);
    }
    printf("[Config] SO_REUSEPORT: %s\n", reuse_port ? "enabled" : "disabled");
    printf("[Config] Crypto: %s\n", g_crypto_enabled ? "enabled" : "disabled");
    printf("[Config] Small response: %s\n", g_small_response ? "yes (16B)" : "no (echo size)");
    printf("[Config] Mode: Plain Request-Response\n");
    printf("[Config] Multi-client support: enabled\n");

        // Handshake selects signature algorithm per client (Dilithium3/ML-DSA-65).
        printf("[INIT] Signature algorithm auto-negotiation enabled "
            "(Dilithium3 / ML-DSA-65)\n");

    // Create TCP listening socket
    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        perror("socket");
        return 1;
    }

    int opt = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    if (reuse_port) {
#ifdef SO_REUSEPORT
        if (setsockopt(listen_fd, SOL_SOCKET, SO_REUSEPORT, &opt, sizeof(opt)) < 0) {
            perror("setsockopt(SO_REUSEPORT)");
            close(listen_fd);
            return 1;
        }
#else
        fprintf(stderr, "[ERROR] SO_REUSEPORT is not available on this platform\n");
        close(listen_fd);
        return 1;
#endif
    }

    struct sockaddr_in addr{};
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons(port);
    inet_pton(AF_INET, ip.c_str(), &addr.sin_addr);

    if (bind(listen_fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(listen_fd);
        return 1;
    }

    if (listen(listen_fd, cfg::LISTEN_BACKLOG) < 0) {
        perror("listen");
        close(listen_fd);
        return 1;
    }

    printf("[Server] Listening on %s:%u\n", ip.c_str(), port);
    printf("[Server] Ready to accept multiple clients\n");

    g_logger.start(output_file, monitor_iface);
    g_compare_logger.start(metrics_output_file, monitor_iface);
    printf("[Stats] Logging PPS/Mbps to %s\n", output_file.c_str());
    printf("[Stats] Logging app+NIC comparison metrics to %s\n", metrics_output_file.c_str());

    // Accept loop: one thread per client
    while (!g_stop.load(std::memory_order_relaxed)) {
        struct sockaddr_in client_addr{};
        socklen_t addr_len = sizeof(client_addr);
        int conn_fd = accept(listen_fd, (struct sockaddr*)&client_addr, &addr_len);
        if (conn_fd < 0) {
            if (errno == EINTR) continue;
            if (g_stop.load()) break;
            perror("accept");
            continue;
        }

        // Spawn thread to handle client
        std::thread client_thread(handle_client, conn_fd, client_addr);
        client_thread.detach();
    }

    g_compare_logger.stop();
    g_logger.stop();

    close(listen_fd);
    crypto_offload::shutdown();
    printf("\n[SHUTDOWN] Server stopping\n");
    printf("[SHUTDOWN] Data packets: %lu, Handshakes: %lu\n",
           (unsigned long)g_data_count.load(),
           (unsigned long)g_hs_count.load());
    return 0;
}
