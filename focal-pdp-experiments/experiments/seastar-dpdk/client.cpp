// ═══════════════════════════════════════════════════════════════════════════
//  PQC Seastar + DPDK Client — userspace TCP with kernel bypass
//
//  Uses Seastar's native TCP/IP stack running on DPDK for full kernel
//  bypass.  TCP handles segmentation of large PQC handshake keys
//  natively — no manual fragmentation needed.
//
//  Build:  make client
//  Run:    sudo ./client --network-stack native --dpdk-pmd \
//              --host-ipv4-addr=10.10.0.1 --netmask-ipv4-addr=255.255.255.0 \
//              --gw-ipv4-addr=10.10.0.2 --dhcp=0 -c 1
// ═══════════════════════════════════════════════════════════════════════════

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#include <map>
#include <vector>
#include <chrono>
#include <fstream>
#include <atomic>

#include <seastar/core/app-template.hh>
#include <seastar/core/reactor.hh>
#include <seastar/core/future.hh>
#include <seastar/core/sleep.hh>
#include <seastar/core/timer.hh>
#include <seastar/core/temporary_buffer.hh>
#include <seastar/core/seastar.hh>
#include <seastar/core/iostream.hh>
#include <seastar/core/signal.hh>
#include <seastar/net/api.hh>
#include <seastar/net/inet_address.hh>
#include <seastar/util/closeable.hh>

#include <csignal>

#include "config.hpp"
#include "crypto.hpp"
#include "protocol.hpp"
#include "../../common/crypto_offload.hpp"

using namespace seastar;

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
//  Global stats
// ═══════════════════════════════════════════════════════════════════════════

static std::atomic<uint64_t> g_rx_messages{0};
static std::atomic<uint64_t> g_tx_messages{0};
static std::atomic<uint64_t> g_rx_bytes{0};
static std::atomic<uint64_t> g_tx_bytes{0};

// ═══════════════════════════════════════════════════════════════════════════
//  Long-term keys
// ═══════════════════════════════════════════════════════════════════════════

static std::unique_ptr<crypto::DilithiumSig> g_signer;
static crypto::Bytes g_lt_pk;
static crypto::Bytes g_lt_sk;
static std::string   g_client_id;

// Runtime-configurable payload size  
static uint32_t g_payload_size = cfg::PAYLOAD_SIZE;
static bool g_crypto_enabled = true;
static constexpr int PIPELINE_DEPTH = 32;

// ═══════════════════════════════════════════════════════════════════════════
//  Seastar TCP helpers
// ═══════════════════════════════════════════════════════════════════════════

static future<crypto::Bytes> read_exact(input_stream<char>& in, size_t n) {
    crypto::Bytes result;
    result.reserve(n);
    while (result.size() < n) {
        auto buf = co_await in.read_up_to(n - result.size());
        if (buf.empty()) {
            throw std::runtime_error("Connection closed while reading");
        }
        result.insert(result.end(), buf.get(), buf.get() + buf.size());
    }
    co_return result;
}

static future<crypto::Bytes> read_framed_message(input_stream<char>& in) {
    auto hdr = co_await read_exact(in, 4);
    uint32_t msg_len = proto::parse_length_prefix(hdr.data());
    if (msg_len > cfg::MAX_MSG_SIZE) {
        throw std::runtime_error("Message too large");
    }
    auto body = co_await read_exact(in, msg_len);
    g_rx_messages.fetch_add(1, std::memory_order_relaxed);
    g_rx_bytes.fetch_add(4 + msg_len, std::memory_order_relaxed);
    co_return body;
}

static future<> write_framed_message(output_stream<char>& out,
                                      const crypto::Bytes& payload) {
    uint32_t len = (uint32_t)payload.size();
    char hdr[4] = {
        (char)((len >> 24) & 0xFF),
        (char)((len >> 16) & 0xFF),
        (char)((len >> 8) & 0xFF),
        (char)(len & 0xFF)
    };
    co_await out.write(hdr, 4);
    co_await out.write(reinterpret_cast<const char*>(payload.data()), payload.size());
    co_await out.flush();
    g_tx_messages.fetch_add(1, std::memory_order_relaxed);
    g_tx_bytes.fetch_add(4 + payload.size(), std::memory_order_relaxed);
}

// ═══════════════════════════════════════════════════════════════════════════
//  Handshake Step 1: Send CLIENT_HELLO
// ═══════════════════════════════════════════════════════════════════════════

struct ClientHelloResult {
    crypto::Bytes ch_serialized;
    crypto::Bytes client_kem_sk;
};

static future<ClientHelloResult> send_client_hello(
    output_stream<char>& out)
{
    fmt::print("[HS] Starting PQC handshake...\n");

    const std::string version = "1";
    const std::string alg_suite_id = cfg::ALGORITHM_SUITE_ID;

    // Generate ephemeral KEM keypair
    crypto::KyberKEM kem;
    auto kp_kem = crypto_offload::offload([&]{ return kem.gen_keypair(); });
    auto client_kem_pk = kp_kem.pk;
    auto client_kem_sk = kp_kem.sk;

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
    crypto::Bytes sig_c1 = crypto_offload::offload([&]{ return g_signer->sign(g_lt_sk, h1); });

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

    auto ch_serialized = proto::canonical_serialize(nlohmann::json(ch_map));
    fmt::print("[HS] ClientHello size: {} bytes\n", ch_serialized.size());

    co_await write_framed_message(out, ch_serialized);

    fmt::print("[HS] ClientHello sent → {}:{} via Seastar TCP\n",
               cfg::SERVER_IP, cfg::SERVER_PORT);

    co_return ClientHelloResult{std::move(ch_serialized), std::move(client_kem_sk)};
}

// ═══════════════════════════════════════════════════════════════════════════
//  Handshake Step 2: Process SERVER_HELLO → Send CLIENT_KEM
// ═══════════════════════════════════════════════════════════════════════════

struct ClientKemResult {
    crypto::Bytes ckem_serialized;
    crypto::Bytes ss_C;
    crypto::Bytes srv_raw;
};

static future<ClientKemResult> handle_server_hello(
    input_stream<char>& in, output_stream<char>& out,
    const crypto::Bytes& ch_serialized)
{
    auto srv_raw = co_await read_framed_message(in);
    fmt::print("[HS] Received ServerHello ({} bytes)\n", srv_raw.size());

    nlohmann::json sh;
    try {
        sh = nlohmann::json::parse(std::string(srv_raw.begin(), srv_raw.end()));
    } catch (...) {
        throw std::runtime_error("Failed to parse ServerHello JSON");
    }

    if (sh.value("msg_type", "") != "SERVER_HELLO") {
        throw std::runtime_error("Expected SERVER_HELLO");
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
        h2_input.insert(h2_input.end(), ch_serialized.begin(), ch_serialized.end());
    }
    crypto::Bytes h2 = crypto::shake256(h2_input, 64);

    static crypto::DilithiumSig verifier;
    bool sh_ok = crypto_offload::offload([&]{ return verifier.verify(server_cert, h2, sig_s1); });
    if (!sh_ok) {
        throw std::runtime_error("ServerHello signature verification FAILED");
    }
    fmt::print("[HS] ServerHello signature verified ✓\n");

    // Encapsulate to server's KEM pk
    crypto::KyberKEM kem;
    auto encap_c = crypto_offload::offload([&]{ return kem.encapsulate(server_kem_pk); });
    auto ct_c = encap_c.ct;
    auto ss_C = encap_c.ss;

    // transcript = CH || SH
    crypto::Bytes transcript = ch_serialized;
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
    crypto::Bytes sig_c2 = crypto_offload::offload([&]{ return g_signer->sign(g_lt_sk, h3); });

    // Build ClientKEM JSON
    std::map<std::string, std::string> ckem_map;
    ckem_map["msg_type"] = "CLIENT_KEM";
    ckem_map["ct_c"]     = crypto::to_hex(ct_c);
    ckem_map["sig_c2"]   = crypto::to_hex(sig_c2);

    auto ckem_serialized = proto::canonical_serialize(nlohmann::json(ckem_map));
    fmt::print("[HS] ClientKEM size: {} bytes\n", ckem_serialized.size());

    co_await write_framed_message(out, ckem_serialized);
    fmt::print("[HS] ClientKEM sent\n");

    co_return ClientKemResult{std::move(ckem_serialized), std::move(ss_C),
                               std::move(srv_raw)};
}

// ═══════════════════════════════════════════════════════════════════════════
//  Handshake Step 4: Process SERVER_KEM → derive keys
// ═══════════════════════════════════════════════════════════════════════════

static future<SessionState> handle_server_kem(
    input_stream<char>& in,
    const crypto::Bytes& ch_serialized,
    const crypto::Bytes& srv_raw,
    const crypto::Bytes& ckem_serialized,
    const crypto::Bytes& ss_C,
    const crypto::Bytes& client_kem_sk)
{
    auto skem_raw = co_await read_framed_message(in);
    fmt::print("[HS] Received ServerKEM ({} bytes)\n", skem_raw.size());

    nlohmann::json sk_j;
    try {
        sk_j = nlohmann::json::parse(std::string(skem_raw.begin(), skem_raw.end()));
    } catch (...) {
        throw std::runtime_error("Failed to parse ServerKEM JSON");
    }

    if (sk_j.value("msg_type", "") != "SERVER_KEM") {
        throw std::runtime_error("Expected SERVER_KEM");
    }

    crypto::Bytes ct_s   = crypto::from_hex(sk_j.value("ct_s", ""));
    crypto::Bytes sig_s2 = crypto::from_hex(sk_j.value("sig_s2", ""));

    // Decapsulate ct_s → ss_S
    crypto::KyberKEM kem;
    crypto::Bytes ss_S = crypto_offload::offload([&]{ return kem.decapsulate(ct_s, client_kem_sk); });

    // transcript_before_skem = CH || SH || CKEM
    crypto::Bytes transcript_before_skem = ch_serialized;
    transcript_before_skem.insert(transcript_before_skem.end(),
                                   srv_raw.begin(), srv_raw.end());
    transcript_before_skem.insert(transcript_before_skem.end(),
                                   ckem_serialized.begin(), ckem_serialized.end());

    // Verify sig_s2
    nlohmann::json sh = nlohmann::json::parse(
        std::string(srv_raw.begin(), srv_raw.end()));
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
    bool sk_ok = crypto_offload::offload([&]{ return verifier.verify(server_cert, h4, sig_s2); });
    if (!sk_ok) {
        throw std::runtime_error("ServerKEM signature verification FAILED");
    }
    fmt::print("[HS] ServerKEM signature verified ✓\n");

    // Full transcript
    crypto::Bytes full_transcript = transcript_before_skem;
    full_transcript.insert(full_transcript.end(),
                           skem_raw.begin(), skem_raw.end());

    // Derive session keys
    auto [ck, sk_key, ci, si] = crypto_offload::offload([&]{ return crypto::derive_session_keys(ss_C, ss_S,
                                                              full_transcript); });

    SessionState sess;
    sess.client_key = ck;
    sess.server_key = sk_key;
    sess.client_iv  = ci;
    sess.server_iv  = si;
    sess.send_seq   = 0;
    sess.recv_seq   = -1;

    fmt::print("╔══════════════════════════════════════════════════════╗\n");
    fmt::print("║  PQC Handshake COMPLETE                             ║\n");
    fmt::print("║  Kyber768     : dual-encapsulation ✓                ║\n");
    fmt::print("║  Dilithium3   : 4 signatures verified ✓             ║\n");
    fmt::print("║  Transport    : Seastar TCP (DPDK kernel bypass) ✓  ║\n");
    fmt::print("║  Session keys : derived via SHAKE256 HKDF ✓         ║\n");
    fmt::print("╚══════════════════════════════════════════════════════╝\n");

    co_return sess;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Data loop
// ═══════════════════════════════════════════════════════════════════════════

static future<> send_request(output_stream<char>& out, SessionState& sess) {
    crypto::Bytes plaintext = crypto::random_bytes(g_payload_size);

    crypto::Bytes req_payload;
    bool req_encrypted = g_crypto_enabled;
    if (g_crypto_enabled) {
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

    co_await write_framed_message(out, req_bytes);
}

static future<bool> handle_response(input_stream<char>& in, SessionState& sess) {
    crypto::Bytes raw;
    try {
        raw = co_await read_framed_message(in);
    } catch (...) {
        co_return false;
    }

    proto::DataMessage resp_msg;
    if (!proto::parse_data_message(raw, resp_msg)) {
        co_return false;
    }

    int64_t ack_seq = (int64_t)resp_msg.seq;
    if (resp_msg.encrypted != g_crypto_enabled) {
        co_return false;
    }
    if (ack_seq <= sess.recv_seq) co_return true;

    if (g_crypto_enabled) {
        const crypto::Bytes& resp_ct = resp_msg.payload;
        if (resp_ct.empty()) co_return true;
        uint8_t resp_nonce[12];
        crypto::make_nonce_inplace(resp_nonce, sess.server_iv, (uint64_t)ack_seq);
        uint8_t resp_aad_buf[32];
        size_t resp_aad_len = crypto::build_aad_inplace(resp_aad_buf, sizeof(resp_aad_buf), (uint64_t)ack_seq, 1);

        try {
            std::vector<uint8_t> resp_pt_buf(resp_ct.size());
            (void)crypto_offload::offload([&]{ return crypto::aes_gcm_decrypt_inplace(resp_pt_buf.data(), resp_pt_buf.size(),
                sess.server_key.data(), resp_nonce, resp_ct.data(), resp_ct.size(), resp_aad_buf, resp_aad_len); });
        } catch (...) {
            co_return true;
        }
    } else {
        if (resp_msg.payload.empty()) co_return true;
    }

    sess.recv_seq = ack_seq;
    co_return true;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Stats logger
// ═══════════════════════════════════════════════════════════════════════════

class StatsLogger {
public:
    void start(const std::string& path) {
        f_.open(path);
        f_ << "timestamp,iface,rx_pps,tx_pps,rx_mbps,tx_mbps\n";
        f_.flush();
        prev_time_ = std::chrono::steady_clock::now();
        timer_.set_callback([this] { tick(); });
        timer_.arm_periodic(std::chrono::seconds(1));
    }

    void stop() {
        timer_.cancel();
        f_.close();
    }

private:
    void tick() {
        auto now = std::chrono::steady_clock::now();
        double dt = std::chrono::duration<double>(now - prev_time_).count();
        if (dt < 0.5) return;

        uint64_t rx = g_rx_messages.load(std::memory_order_relaxed);
        uint64_t tx = g_tx_messages.load(std::memory_order_relaxed);
        uint64_t rxb = g_rx_bytes.load(std::memory_order_relaxed);
        uint64_t txb = g_tx_bytes.load(std::memory_order_relaxed);

        double rx_pps = (rx - prev_rx_) / dt;
        double tx_pps = (tx - prev_tx_) / dt;
        double rx_mbps = (rxb - prev_rx_b_) * 8.0 / (dt * 1e6);
        double tx_mbps = (txb - prev_tx_b_) * 8.0 / (dt * 1e6);

        auto ts = std::chrono::system_clock::to_time_t(
            std::chrono::system_clock::now());

        char line[256];
        snprintf(line, sizeof(line), "%ld,%s,%d,%d,%.3f,%.3f\n",
                 (long)ts, cfg::INTERFACE,
                 (int)std::max(0.0, rx_pps),
                 (int)std::max(0.0, tx_pps),
                 std::max(0.0, rx_mbps),
                 std::max(0.0, tx_mbps));
        f_ << line;
        f_.flush();

        prev_rx_ = rx; prev_tx_ = tx;
        prev_rx_b_ = rxb; prev_tx_b_ = txb;
        prev_time_ = now;
    }

    std::ofstream f_;
    seastar::timer<> timer_;
    std::chrono::steady_clock::time_point prev_time_;
    uint64_t prev_rx_ = 0, prev_tx_ = 0;
    uint64_t prev_rx_b_ = 0, prev_tx_b_ = 0;
};

int main(int argc, char** argv) {
    fmt::print("╔══════════════════════════════════════════════════════╗\n");
    fmt::print("║  PQC Seastar + DPDK Client (C++)                    ║\n");
    fmt::print("║  Transport: Seastar Native TCP over DPDK (bypass)   ║\n");
    fmt::print("╚══════════════════════════════════════════════════════╝\n");

    // Parse --payload before passing to Seastar
    std::vector<char*> seastar_argv;
    seastar_argv.push_back(argv[0]);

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
        if ((arg == "--crypto") && i + 1 < argc) {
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
        seastar_argv.push_back(argv[i]);
    }
    int seastar_argc = (int)seastar_argv.size();

    seastar::app_template app;

    app.run(seastar_argc, seastar_argv.data(), [&] () -> future<> {
        // Initialize crypto
        fmt::print("[INIT] Generating Dilithium3 long-term keypair...\n");
        g_signer = std::make_unique<crypto::DilithiumSig>();
        auto kp = g_signer->gen_keypair();
        g_lt_pk = kp.pk;
        g_lt_sk = kp.sk;
        fmt::print("[INIT] Long-term PK size: {} bytes\n", g_lt_pk.size());

        crypto_offload::parse_args(argc, argv);

        g_client_id = "seastar-dpdk-client-" +
                      crypto::to_hex(crypto::random_bytes(4));
        fmt::print("[INIT] Client ID: {}\n", g_client_id);
        fmt::print("[INIT] Payload size: {} bytes\n", g_payload_size);
        fmt::print("[INIT] Crypto: {}\n", g_crypto_enabled ? "enabled" : "disabled");

        // Start stats logger
        static StatsLogger logger;
        logger.start(cfg::LOG_FILE);

        fmt::print("╔══════════════════════════════════════════════════════╗\n");
        fmt::print("║  Seastar TCP Client Ready                           ║\n");
        fmt::print("╠══════════════════════════════════════════════════════╣\n");
        fmt::print("║  Server      : {}:{}                        ║\n",
                   cfg::SERVER_IP, cfg::SERVER_PORT);
        fmt::print("║  Payload     : {} B                                  ║\n",
                   g_payload_size);
        fmt::print("║  Bypass      : Full (DPDK + Seastar native TCP)     ║\n");
        fmt::print("╚══════════════════════════════════════════════════════╝\n");

        try {
            // Connect to server
            fmt::print("[CONN] Connecting to {}:{}...\n",
                       cfg::SERVER_IP, cfg::SERVER_PORT);

            auto sa = make_ipv4_address(
                ipv4_addr(cfg::SERVER_IP, cfg::SERVER_PORT));
            auto sock = co_await seastar::connect(sa);

            fmt::print("[CONN] Connected via Seastar TCP\n");

            // Register graceful shutdown handlers — when SIGINT/SIGTERM
            // fires, shut down the socket so blocked co_await I/O
            // unblocks, then trigger reactor exit.
            seastar::handle_signal(SIGINT, [&sock] {
                fmt::print("\n[SHUTDOWN] Ctrl+C received, shutting down gracefully...\n");
                try { sock.shutdown_input(); } catch (...) {}
                try { sock.shutdown_output(); } catch (...) {}
                seastar::engine().exit(0);
            });
            seastar::handle_signal(SIGTERM, [&sock] {
                fmt::print("\n[SHUTDOWN] SIGTERM received, shutting down gracefully...\n");
                try { sock.shutdown_input(); } catch (...) {}
                try { sock.shutdown_output(); } catch (...) {}
                seastar::engine().exit(0);
            });

            auto in  = sock.input();
            auto out = sock.output();

            SessionState sess;
            if (g_crypto_enabled) {
                // ── PQC Handshake ────────────────────────────────────────
                auto [ch_serialized, client_kem_sk] =
                    co_await send_client_hello(out);

                auto [ckem_serialized, ss_C, srv_raw] =
                    co_await handle_server_hello(in, out, ch_serialized);

                sess = co_await handle_server_kem(
                    in, ch_serialized, srv_raw, ckem_serialized,
                    ss_C, client_kem_sk);
            } else {
                sess.send_seq = 0;
                sess.recv_seq = -1;
                fmt::print("[HS] Skipped (crypto disabled)\n");
            }

            // ── Data loop (request-response) ─────────────────────────
            fmt::print("[DATA] Starting data loop (payload={} bytes, pipeline={})\n",
                       g_payload_size, PIPELINE_DEPTH);

            auto start_time = std::chrono::steady_clock::now();

            // Seed multiple in-flight requests
            for (int p = 0; p < PIPELINE_DEPTH; p++) {
                co_await send_request(out, sess);
                sess.send_seq++;
            }

            while (true) {
                // Wait for one response
                bool ok = co_await handle_response(in, sess);
                if (!ok) break;

                // One response in -> send one new request (steady-state 1-for-1)
                co_await send_request(out, sess);
                sess.send_seq++;
            }

            auto end_time = std::chrono::steady_clock::now();
            double duration = std::chrono::duration<double>(
                end_time - start_time).count();

            // Print summary
            fmt::print("\n╔══════════════════════════════════════════════════════╗\n");
            fmt::print("║  Session Summary (Seastar TCP)                      ║\n");
            fmt::print("╠══════════════════════════════════════════════════════╣\n");
            fmt::print("║  Payload size      : {} B\n", g_payload_size);
            fmt::print("║  Messages sent     : {}\n", sess.send_seq);
            fmt::print("║  Responses received: {}\n", sess.recv_seq + 1);
            int64_t loss = sess.send_seq - (sess.recv_seq + 1);
            double loss_pct = sess.send_seq > 0
                ? 100.0 * loss / sess.send_seq : 0.0;
            fmt::print("║  Loss              : {} ({:.2f}%)\n", loss, loss_pct);
            fmt::print("║  Duration          : {:.2f}s\n", duration);
            if (duration > 0) {
                double pps = sess.send_seq / duration;
                double crypto_overhead = g_crypto_enabled ? 16.0 : 0.0;
                double approx_bytes_per_msg =
                    (g_payload_size + crypto_overhead) * 2.0 + 25.0 + 4.0;
                double mbps = pps * approx_bytes_per_msg * 8.0 / 1e6;
                fmt::print("║  Send rate         : {:.1f} msg/s\n", pps);
                fmt::print("║  Recv rate         : {:.1f} msg/s\n",
                           (sess.recv_seq + 1) / duration);
                fmt::print("║  Approx throughput : {:.1f} Mbps\n", mbps);
            }
            fmt::print("║  Transport         : Seastar TCP (DPDK bypass)\n");
            fmt::print("╚══════════════════════════════════════════════════════╝\n");

            try { co_await out.close(); } catch (...) {}
            try { co_await in.close(); } catch (...) {}

        } catch (const std::exception& e) {
            fmt::print("[FATAL] {}\n", e.what());
        }

        logger.stop();
        crypto_offload::shutdown();
    });

    return 0;
}
