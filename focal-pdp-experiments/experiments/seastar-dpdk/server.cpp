// ═══════════════════════════════════════════════════════════════════════════
//  PQC Seastar + DPDK Server — userspace TCP with kernel bypass
//
//  Uses Seastar's native TCP/IP stack running on DPDK for full kernel
//  bypass.  Seastar's share-nothing per-core reactor model provides
//  maximum throughput with zero contention between cores.
//
//  Architecture:
//    NIC ←→ DPDK PMD ←→ Seastar Native TCP Stack ←→ Application
//
//  Build:  make server
//  Run:    sudo ./server --network-stack native --dpdk-pmd \
//              --host-ipv4-addr=10.10.0.2 --netmask-ipv4-addr=255.255.255.0 \
//              --gw-ipv4-addr=10.10.0.1 --dhcp=0 -c 1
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
#include <seastar/core/gate.hh>
#include <seastar/core/sleep.hh>
#include <seastar/core/timer.hh>
#include <seastar/core/temporary_buffer.hh>
#include <seastar/core/sharded.hh>
#include <seastar/core/seastar.hh>
#include <seastar/core/iostream.hh>
#include <seastar/core/signal.hh>
#include <seastar/net/api.hh>
#include <seastar/net/inet_address.hh>
#include <seastar/util/closeable.hh>

#include <csignal>
#include <algorithm>

#include "config.hpp"
#include "crypto.hpp"
#include "protocol.hpp"
#include "../../common/crypto_offload.hpp"

using namespace seastar;

// ═══════════════════════════════════════════════════════════════════════════
//  Session state
// ═══════════════════════════════════════════════════════════════════════════

struct Session {
    crypto::Bytes client_key;
    crypto::Bytes server_key;
    crypto::Bytes client_iv;
    crypto::Bytes server_iv;
    int64_t       recv_seq = -1;
    int64_t       send_seq = 0;
    crypto::Bytes resp_buf;
};

struct HandshakeCtx {
    int     phase = 0;
    crypto::Bytes ch_serialized;
    crypto::Bytes server_kem_pk;
    crypto::Bytes server_kem_sk;
    crypto::Bytes server_nonce;
    crypto::Bytes client_kem_pk;
    crypto::Bytes client_cert;
    crypto::Bytes sh_serialized;
    crypto::Bytes transcript;
};

// ═══════════════════════════════════════════════════════════════════════════
//  Global stats
// ═══════════════════════════════════════════════════════════════════════════

static std::atomic<uint64_t> g_data_count{0};
static std::atomic<uint64_t> g_hs_count{0};
static std::atomic<uint64_t> g_rx_messages{0};
static std::atomic<uint64_t> g_tx_messages{0};
static std::atomic<uint64_t> g_rx_bytes{0};
static std::atomic<uint64_t> g_tx_bytes{0};
static bool g_crypto_enabled = true;
static bool g_small_response = false;

// ═══════════════════════════════════════════════════════════════════════════
//  Seastar TCP helpers — read framed messages from input_stream
// ═══════════════════════════════════════════════════════════════════════════

// Read exactly N bytes from Seastar input_stream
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

// Read one length-prefixed framed message
static future<crypto::Bytes> read_framed_message(input_stream<char>& in) {
    // Read 4-byte length prefix
    auto hdr = co_await read_exact(in, 4);
    uint32_t msg_len = proto::parse_length_prefix(hdr.data());
    if (msg_len > cfg::MAX_MSG_SIZE) {
        throw std::runtime_error("Message too large");
    }
    // Read message body
    auto body = co_await read_exact(in, msg_len);
    g_rx_messages.fetch_add(1, std::memory_order_relaxed);
    g_rx_bytes.fetch_add(4 + msg_len, std::memory_order_relaxed);
    co_return body;
}

// Write one length-prefixed framed message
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
//  Long-term keys (per-server instance)
// ═══════════════════════════════════════════════════════════════════════════

static crypto::Bytes g_lt_pk;
static crypto::Bytes g_lt_sk;
static std::string   g_server_id;

static crypto::DilithiumSig& local_signer() {
    thread_local crypto::DilithiumSig signer;
    return signer;
}

static crypto::DilithiumSig& local_verifier() {
    thread_local crypto::DilithiumSig verifier;
    return verifier;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Handshake: process CLIENT_HELLO → send SERVER_HELLO
// ═══════════════════════════════════════════════════════════════════════════

static future<bool> handle_client_hello(
    output_stream<char>& out,
    HandshakeCtx& hs, const crypto::Bytes& raw)
{
    nlohmann::json ch;
    try {
        ch = nlohmann::json::parse(std::string(raw.begin(), raw.end()));
    } catch (...) {
        fmt::print("[HS] Failed to parse ClientHello JSON\n");
        co_return false;
    }

    if (ch.value("msg_type", "") != "CLIENT_HELLO") co_return false;

    std::string version      = ch.value("version", "1");
    std::string alg_suite_id = ch.value("alg_suite_id", "");
    std::string client_id    = ch.value("client_id", "");
    crypto::Bytes client_nonce  = crypto::from_hex(ch.value("client_nonce", ""));
    crypto::Bytes client_kem_pk = crypto::from_hex(ch.value("client_kem_pk", ""));
    crypto::Bytes client_cert   = crypto::from_hex(ch.value("client_cert", ""));
    crypto::Bytes sig_c1        = crypto::from_hex(ch.value("sig_c1", ""));

    // Verify sig_c1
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

    auto& verifier = local_verifier();
    bool ch_sig_ok = crypto_offload::offload([&]{ return verifier.verify(client_cert, h1, sig_c1); });
    if (!ch_sig_ok) {
        fmt::print("[HS] ClientHello signature verification FAILED\n");
        co_return false;
    }
    fmt::print("[HS] ClientHello verified ✓ from {}\n", client_id);

    // Generate server KEM keypair
    crypto::KyberKEM kem;
    auto kp_s = crypto_offload::offload([&]{ return kem.gen_keypair(); });

    // Generate server nonce
    crypto::Bytes server_nonce = crypto::random_bytes(32);

    // Build signature input
    crypto::Bytes h2_input;
    {
        auto prefix = crypto::to_bytes("S-hello||");
        auto ver    = crypto::to_bytes(version);
        auto suite  = crypto::to_bytes(cfg::ALGORITHM_SUITE_ID);
        h2_input.insert(h2_input.end(), prefix.begin(), prefix.end());
        h2_input.insert(h2_input.end(), ver.begin(), ver.end());
        h2_input.insert(h2_input.end(), suite.begin(), suite.end());
        h2_input.insert(h2_input.end(), server_nonce.begin(), server_nonce.end());
        h2_input.insert(h2_input.end(), kp_s.pk.begin(), kp_s.pk.end());
        h2_input.insert(h2_input.end(), raw.begin(), raw.end());
    }
    crypto::Bytes h2 = crypto::shake256(h2_input, 64);
    auto& signer = local_signer();
    crypto::Bytes sig_s1 = crypto_offload::offload([&]{ return signer.sign(g_lt_sk, h2); });

    // Build ServerHello JSON
    std::map<std::string, std::string> sh_map;
    sh_map["msg_type"]      = "SERVER_HELLO";
    sh_map["version"]       = version;
    sh_map["alg_suite_id"]  = cfg::ALGORITHM_SUITE_ID;
    sh_map["server_id"]     = g_server_id;
    sh_map["server_nonce"]  = crypto::to_hex(server_nonce);
    sh_map["server_kem_pk"] = crypto::to_hex(kp_s.pk);
    sh_map["server_cert"]   = crypto::to_hex(g_lt_pk);
    sh_map["sig_s1"]        = crypto::to_hex(sig_s1);

    crypto::Bytes sh_serialized = proto::canonical_serialize(nlohmann::json(sh_map));

    // Save handshake state
    hs.ch_serialized = raw;
    hs.server_kem_pk = kp_s.pk;
    hs.server_kem_sk = kp_s.sk;
    hs.server_nonce  = server_nonce;
    hs.client_kem_pk = client_kem_pk;
    hs.client_cert   = client_cert;
    hs.sh_serialized = sh_serialized;
    hs.transcript    = raw;
    hs.transcript.insert(hs.transcript.end(),
                          sh_serialized.begin(), sh_serialized.end());
    hs.phase = 1;

    // Send ServerHello
    co_await write_framed_message(out, sh_serialized);

    fmt::print("[HS] Sent ServerHello ({} bytes)\n", sh_serialized.size());
    co_return true;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Handshake: process CLIENT_KEM → send SERVER_KEM
// ═══════════════════════════════════════════════════════════════════════════

static future<std::optional<Session>> handle_client_kem(
    output_stream<char>& out,
    HandshakeCtx& hs, const crypto::Bytes& raw)
{
    nlohmann::json ckem;
    try {
        ckem = nlohmann::json::parse(std::string(raw.begin(), raw.end()));
    } catch (...) {
        fmt::print("[HS] Failed to parse ClientKEM JSON\n");
        co_return std::nullopt;
    }

    if (ckem.value("msg_type", "") != "CLIENT_KEM") co_return std::nullopt;

    crypto::Bytes ct_c   = crypto::from_hex(ckem.value("ct_c", ""));
    crypto::Bytes sig_c2 = crypto::from_hex(ckem.value("sig_c2", ""));

    // Verify sig_c2
    crypto::Bytes h3_input;
    {
        auto prefix = crypto::to_bytes("C-kem||");
        h3_input.insert(h3_input.end(), prefix.begin(), prefix.end());
        h3_input.insert(h3_input.end(), ct_c.begin(), ct_c.end());
        h3_input.insert(h3_input.end(), hs.transcript.begin(), hs.transcript.end());
    }
    crypto::Bytes h3 = crypto::shake256(h3_input, 64);

    auto& verifier = local_verifier();
    bool ck_sig_ok = crypto_offload::offload([&]{ return verifier.verify(hs.client_cert, h3, sig_c2); });
    if (!ck_sig_ok) {
        fmt::print("[HS] ClientKEM signature verification FAILED\n");
        co_return std::nullopt;
    }

    // Decapsulate ct_c → ss_C
    crypto::KyberKEM kem;
    crypto::Bytes ss_C = crypto_offload::offload([&]{ return kem.decapsulate(ct_c, hs.server_kem_sk); });

    // Encapsulate to client KEM pk → ct_s, ss_S
    auto encap_res = crypto_offload::offload([&]{ return kem.encapsulate(hs.client_kem_pk); });
    auto ct_s = encap_res.ct;
    auto ss_S = encap_res.ss;

    // transcript_before_skem = CH || SH || CKEM
    crypto::Bytes transcript_before_skem = hs.transcript;
    transcript_before_skem.insert(transcript_before_skem.end(),
                                   raw.begin(), raw.end());

    // sig_s2
    crypto::Bytes h4_input;
    {
        auto prefix = crypto::to_bytes("S-kem||");
        h4_input.insert(h4_input.end(), prefix.begin(), prefix.end());
        h4_input.insert(h4_input.end(), ct_s.begin(), ct_s.end());
        h4_input.insert(h4_input.end(), transcript_before_skem.begin(),
                         transcript_before_skem.end());
    }
    crypto::Bytes h4 = crypto::shake256(h4_input, 64);
    auto& signer = local_signer();
    crypto::Bytes sig_s2 = crypto_offload::offload([&]{ return signer.sign(g_lt_sk, h4); });

    // Build ServerKEM JSON
    std::map<std::string, std::string> skem_map;
    skem_map["msg_type"] = "SERVER_KEM";
    skem_map["ct_s"]     = crypto::to_hex(ct_s);
    skem_map["sig_s2"]   = crypto::to_hex(sig_s2);

    crypto::Bytes skem_serialized = proto::canonical_serialize(nlohmann::json(skem_map));

    // Full transcript
    crypto::Bytes full_transcript = transcript_before_skem;
    full_transcript.insert(full_transcript.end(),
                           skem_serialized.begin(), skem_serialized.end());

    // Derive session keys
    auto [ck, sk, ci, si] = crypto_offload::offload([&]{ return crypto::derive_session_keys(ss_C, ss_S, full_transcript); });

    Session sess;
    sess.client_key = ck;
    sess.server_key = sk;
    sess.client_iv  = ci;
    sess.server_iv  = si;
    sess.recv_seq   = -1;
    sess.send_seq   = 0;

    // Send ServerKEM
    co_await write_framed_message(out, skem_serialized);

    g_hs_count.fetch_add(1, std::memory_order_relaxed);

    fmt::print("╔══════════════════════════════════════════════════════╗\n");
    fmt::print("║  PQC Handshake COMPLETE                             ║\n");
    fmt::print("║  Kyber768     : dual-encapsulation ✓                ║\n");
    fmt::print("║  Dilithium3   : 4 signatures verified ✓             ║\n");
    fmt::print("║  Transport    : Seastar TCP (DPDK kernel bypass) ✓  ║\n");
    fmt::print("╚══════════════════════════════════════════════════════╝\n");

    co_return sess;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Data handler (post-handshake encrypted request-response)
// ═══════════════════════════════════════════════════════════════════════════

static future<> handle_data(output_stream<char>& out,
                             Session& sess, const crypto::Bytes& raw) {
    proto::DataMessage req_msg;
    if (!proto::parse_data_message(raw, req_msg)) co_return;
    if (req_msg.encrypted != g_crypto_enabled) co_return;

    int64_t seq = (int64_t)req_msg.seq;

    // Skip old packets
    if (seq <= sess.recv_seq) co_return;

    int pt_len = 0;
    if (g_crypto_enabled) {
        const crypto::Bytes& ct = req_msg.payload;
        if (ct.empty()) co_return;
        uint8_t nonce[12];
        crypto::make_nonce_inplace(nonce, sess.client_iv, (uint64_t)seq);
        uint8_t aad_buf[32];
        size_t aad_len = crypto::build_aad_inplace(aad_buf, sizeof(aad_buf), (uint64_t)seq, 0);

        std::vector<uint8_t> pt_buf(ct.size());
        try {
            pt_len = crypto_offload::offload([&]{ return crypto::aes_gcm_decrypt_inplace(pt_buf.data(), pt_buf.size(),
                sess.client_key.data(), nonce, ct.data(), ct.size(), aad_buf, aad_len); });
        } catch (...) {
            fmt::print("[DATA] AES-GCM decrypt FAILED seq={}\n", seq);
            co_return;
        }
    } else {
        if (req_msg.payload.empty()) co_return;
        pt_len = (int)req_msg.payload.size();
    }

    sess.recv_seq = seq;

    // Reuse response buffer to avoid random_bytes() cost on every packet.
    // Ciphertext is still unique due to per-packet nonce/seq.
    size_t resp_size = g_small_response ? 16 : (size_t)pt_len;
    if (sess.resp_buf.size() != resp_size) {
        sess.resp_buf = crypto::random_bytes(resp_size);
    }

    crypto::Bytes resp_bytes;
    if (g_crypto_enabled) {
        uint8_t resp_nonce[12];
        crypto::make_nonce_inplace(resp_nonce, sess.server_iv, (uint64_t)sess.send_seq);
        uint8_t resp_aad_buf[32];
        size_t resp_aad_len = crypto::build_aad_inplace(resp_aad_buf, sizeof(resp_aad_buf), (uint64_t)sess.send_seq, 1);
        std::vector<uint8_t> resp_ct_buf(sess.resp_buf.size() + 16);
        int resp_ct_len = crypto_offload::offload([&]{ return crypto::aes_gcm_encrypt_inplace(resp_ct_buf.data(), resp_ct_buf.size(),
            sess.server_key.data(), resp_nonce, sess.resp_buf.data(), sess.resp_buf.size(), resp_aad_buf, resp_aad_len); });
        crypto::Bytes resp_ct(resp_ct_buf.data(), resp_ct_buf.data() + resp_ct_len);
        resp_bytes = proto::build_data_message((uint64_t)sess.send_seq, true, resp_ct);
    } else {
        resp_bytes = proto::build_data_message((uint64_t)sess.send_seq, false, sess.resp_buf);
    }

    co_await write_framed_message(out, resp_bytes);

    sess.send_seq++;
    uint64_t count = g_data_count.fetch_add(1, std::memory_order_relaxed) + 1;

    if ((count & 0xFFFF) == 0) {
        fmt::print("[DATA] Processed {} data packets, {} handshakes\n",
                   count, g_hs_count.load(std::memory_order_relaxed));
    }
}

// ═══════════════════════════════════════════════════════════════════════════
//  Per-connection handler (runs as a coroutine per accepted client)
// ═══════════════════════════════════════════════════════════════════════════

static future<> handle_connection(std::vector<connected_socket*>& active_connections,
                                  connected_socket sock,
                                  socket_address addr) {
    fmt::print("[CONN] Shard {} accepted client from {}:{}\n",
               this_shard_id(), addr.addr(), addr.port());

    // Track this connection for graceful shutdown on the owning shard.
    active_connections.push_back(&sock);

    auto in  = sock.input();
    auto out = sock.output();

    try {
        Session sess;
        if (g_crypto_enabled) {
            // ── Phase 1: Handshake ───────────────────────────────────────
            HandshakeCtx hs;

            // Step 1: Read ClientHello
            auto ch_raw = co_await read_framed_message(in);
            if (!co_await handle_client_hello(out, hs, ch_raw)) {
                fmt::print("[HS] ClientHello processing failed\n");
                co_await out.close();
                co_return;
            }

            // Step 2: Read ClientKEM
            auto ckem_raw = co_await read_framed_message(in);
            auto sess_opt = co_await handle_client_kem(out, hs, ckem_raw);
            if (!sess_opt) {
                fmt::print("[HS] ClientKEM processing failed\n");
                co_await out.close();
                co_return;
            }

            sess = std::move(*sess_opt);
        } else {
            sess.recv_seq = -1;
            sess.send_seq = 0;
            fmt::print("[HS] Skipped (crypto disabled)\n");
        }

        // ── Phase 2: Data loop ───────────────────────────────────────
        while (true) {
            crypto::Bytes msg;
            try {
                msg = co_await read_framed_message(in);
            } catch (...) {
                break;  // Connection closed or error
            }
            co_await handle_data(out, sess, msg);
        }

    } catch (const std::exception& ex) {
        fmt::print("[CONN] Connection error: {}\n", ex.what());
    }

    try { co_await out.close(); } catch (...) {}

    // Unregister from shutdown tracking
    auto it = std::find(active_connections.begin(), active_connections.end(), &sock);
    if (it != active_connections.end()) active_connections.erase(it);

    fmt::print("[CONN] Shard {} client disconnected\n", this_shard_id());
}

// ═══════════════════════════════════════════════════════════════════════════
//  Stats logger (periodic timer)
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

class ShardedServer {
public:
    future<> start_listener(socket_address sa) {
        listen_options lo;
        lo.reuse_address = true;
        lo.proto = transport::TCP;

        _listener = seastar::listen(sa, lo);
        _stopping.store(false, std::memory_order_relaxed);
        _accept_loop = accept_loop();

        fmt::print("[INIT] Shard {} listening on {}:{}\n",
                   this_shard_id(), cfg::SERVER_IP, cfg::SERVER_PORT);
        co_return;
    }

    future<> stop() {
        if (_stopping.exchange(true, std::memory_order_relaxed)) {
            co_return;
        }

        try {
            _listener.abort_accept();
        } catch (...) {
        }

        for (auto* cs : _active_connections) {
            try { cs->shutdown_input(); } catch (...) {}
            try { cs->shutdown_output(); } catch (...) {}
        }

        co_await std::move(_accept_loop).handle_exception([shard = this_shard_id()](std::exception_ptr ep) {
            try {
                std::rethrow_exception(ep);
            } catch (const std::exception& e) {
                fmt::print("[SERVER] Shard {} accept loop stop error: {}\n", shard, e.what());
            } catch (...) {
                fmt::print("[SERVER] Shard {} accept loop stop error: unknown exception\n", shard);
            }
        });

        co_await _connections_gate.close();
    }

private:
    future<> accept_loop() {
        try {
            while (!_stopping.load(std::memory_order_relaxed)) {
                auto ar = co_await _listener.accept();
                auto connection = std::move(ar.connection);
                auto remote_address = std::move(ar.remote_address);
                (void)with_gate(_connections_gate,
                        [this,
                         connection = std::move(connection),
                         remote_address = std::move(remote_address)]() mutable {
                            return handle_connection(_active_connections,
                                                     std::move(connection),
                                                     std::move(remote_address));
                        })
                    .handle_exception([](std::exception_ptr ep) {
                        try {
                            std::rethrow_exception(ep);
                        } catch (const std::exception& e) {
                            fmt::print("[CONN] Shard {} connection handler error: {}\n",
                                       this_shard_id(), e.what());
                        } catch (...) {
                            fmt::print("[CONN] Shard {} connection handler error: unknown exception\n",
                                       this_shard_id());
                        }
                    });
            }
        } catch (const std::exception& e) {
            if (!_stopping.load(std::memory_order_relaxed)) {
                fmt::print("[SERVER] Shard {} accept loop ended: {}\n",
                           this_shard_id(), e.what());
            }
        } catch (...) {
            if (!_stopping.load(std::memory_order_relaxed)) {
                fmt::print("[SERVER] Shard {} accept loop ended with unknown exception\n",
                           this_shard_id());
            }
        }
    }

private:
    server_socket _listener;
    std::vector<connected_socket*> _active_connections;
    gate _connections_gate;
    future<> _accept_loop = make_ready_future<>();
    std::atomic<bool> _stopping{false};
};

// ═══════════════════════════════════════════════════════════════════════════
//  main
// ═══════════════════════════════════════════════════════════════════════════

int main(int argc, char** argv) {
    fmt::print("╔══════════════════════════════════════════════════════╗\n");
    fmt::print("║  PQC Seastar + DPDK Server (C++)                    ║\n");
    fmt::print("║  Transport: Seastar Native TCP over DPDK (bypass)   ║\n");
    fmt::print("╚══════════════════════════════════════════════════════╝\n");

    std::vector<char*> seastar_argv;
    seastar_argv.push_back(argv[0]);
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
        if (arg == "--small-response") {
            g_small_response = true;
            continue;
        }
        seastar_argv.push_back(argv[i]);
    }
    int seastar_argc = (int)seastar_argv.size();

    seastar::app_template app;

    app.run(seastar_argc, seastar_argv.data(), [&] () -> future<> {
        // Initialize crypto
        fmt::print("[INIT] Generating Dilithium3 long-term keypair...\n");
        auto kp = local_signer().gen_keypair();
        g_lt_pk = kp.pk;
        g_lt_sk = kp.sk;
        fmt::print("[INIT] Long-term PK size: {} bytes\n", g_lt_pk.size());

        crypto_offload::parse_args(argc, argv);

        g_server_id = "seastar-dpdk-server-" +
                      crypto::to_hex(crypto::random_bytes(4));
        fmt::print("[INIT] Server ID: {}\n", g_server_id);
        fmt::print("[INIT] Crypto: {}\n", g_crypto_enabled ? "enabled" : "disabled");
        fmt::print("[INIT] Small response: {}\n", g_small_response ? "yes (16B)" : "no (echo size)");

        // Start stats logger
        StatsLogger logger;
        logger.start(cfg::LOG_FILE);

        auto sa = make_ipv4_address(ipv4_addr(cfg::SERVER_IP, cfg::SERVER_PORT));
        sharded<ShardedServer> server;
        co_await server.start();
        co_await server.invoke_on_all([sa](ShardedServer& shard) mutable {
            return shard.start_listener(sa);
        });

        promise<> stop_promise;
        auto stop_future = stop_promise.get_future();
        std::atomic<bool> shutdown_started{false};

        auto request_shutdown = [&server, &logger, &stop_promise, &shutdown_started] {
            if (shutdown_started.exchange(true, std::memory_order_relaxed)) {
                return;
            }

            (void)server.stop().then([&logger] {
                logger.stop();
                crypto_offload::shutdown();
            }).then([&stop_promise] {
                stop_promise.set_value();
            }).handle_exception([&stop_promise](std::exception_ptr ep) {
                try {
                    stop_promise.set_exception(ep);
                } catch (...) {
                }
            });
        };

        seastar::handle_signal(SIGINT, [request_shutdown] {
            fmt::print("\n[SHUTDOWN] Ctrl+C received, shutting down gracefully...\n");
            request_shutdown();
        });
        seastar::handle_signal(SIGTERM, [request_shutdown] {
            fmt::print("\n[SHUTDOWN] SIGTERM received, shutting down gracefully...\n");
            request_shutdown();
        });

        fmt::print("╔══════════════════════════════════════════════════════╗\n");
        fmt::print("║  Seastar TCP Server Ready                           ║\n");
        fmt::print("╠══════════════════════════════════════════════════════╣\n");
        fmt::print("║  Listen      : {}:{}                        ║\n",
                   cfg::SERVER_IP, cfg::SERVER_PORT);
        fmt::print("║  Shards      : {:<37}║\n", smp::count);
        fmt::print("║  Bypass      : Full (DPDK + Seastar native TCP)     ║\n");
        fmt::print("╚══════════════════════════════════════════════════════╝\n");

        co_await std::move(stop_future);

        fmt::print("\n[SHUTDOWN] Data packets: {}, Handshakes: {}\n",
                   g_data_count.load(), g_hs_count.load());
    });

    return 0;
}
