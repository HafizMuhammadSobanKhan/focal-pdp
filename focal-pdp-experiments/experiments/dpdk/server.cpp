// ═══════════════════════════════════════════════════════════════════════════
//  PQC DPDK Server — direct NIC-access C++ implementation
//
//  A single process that talks to the NIC directly via the DPDK PMD —
//  no forwarder process and no shared-memory ring.
//
//  Build:  make server
//  Run:    sudo ./server -- [app-args]
// ═══════════════════════════════════════════════════════════════════════════

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <atomic>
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

// ─── Session & handshake state ───────────────────────────────────────────

struct HandshakeState {
    crypto::Bytes ch_serialized;           // CLIENT_HELLO raw bytes (transcript)
    crypto::Bytes server_kem_pk;
    crypto::Bytes server_kem_sk;
    crypto::Bytes server_nonce;
    crypto::Bytes client_kem_pk;
    crypto::Bytes client_cert;             // client long-term pk
    crypto::Bytes sh_serialized;           // SERVER_HELLO raw bytes
    crypto::Bytes transcript;              // accumulated CH||SH...

    // Sender info
    uint32_t  client_ip   = 0;
    uint16_t  client_port = 0;
    uint8_t   client_mac[6] = {};

    // Cached response for retransmission
    crypto::Bytes server_hello_bytes;
};

struct Session {
    crypto::Bytes client_key;
    crypto::Bytes server_key;
    crypto::Bytes client_iv;
    crypto::Bytes server_iv;

    int64_t       recv_seq = -1;
    int64_t       send_seq = 0;

    uint32_t      client_ip   = 0;
    uint16_t      client_port = 0;
    uint8_t       client_mac[6] = {};

    // Cached last response frame for retransmit
    std::vector<uint8_t> last_response_frame;
};

using AddrKey = std::pair<uint32_t, uint16_t>;  // (ip, port)

// ─── Globals ─────────────────────────────────────────────────────────────

static dpdk::Transport         g_tx;
static crypto::Bytes           g_lt_pk;
static crypto::Bytes           g_lt_sk;
static std::string             g_server_id;
static std::atomic<uint32_t>   g_fragment_msg_id{1};
static std::atomic<uint64_t>   g_data_count{0};
static std::atomic<uint64_t>   g_hs_count{0};
static bool g_crypto_enabled = true;
static bool g_small_response = false;
static constexpr size_t kDataBufCap = 17000;
static constexpr size_t kMaxCryptoPlaintext = kDataBufCap - 16;

struct WorkerState {
    uint16_t queue_id = 0;
    std::map<AddrKey, HandshakeState> pending;
    std::map<AddrKey, Session> sessions;
    proto::FragmentAssembler assembler;
    uint64_t total_rx = 0;
    uint64_t frag_rx = 0;
    uint64_t data_rx = 0;
    uint64_t other_rx = 0;
};

static crypto::DilithiumSig& local_signer() {
    thread_local crypto::DilithiumSig signer;
    return signer;
}

static crypto::DilithiumSig& local_verifier() {
    thread_local crypto::DilithiumSig verifier;
    return verifier;
}

static uint32_t next_fragment_id() {
    return g_fragment_msg_id.fetch_add(1, std::memory_order_relaxed);
}

// ─── Helpers ─────────────────────────────────────────────────────────────

static void send_fragmented_to(const crypto::Bytes& data,
                                uint32_t dst_ip, uint16_t dst_port,
                                const uint8_t dst_mac[6],
                                uint16_t queue_id) {
    // Build a temporary FrameBuilder targeting this client
    proto::FrameBuilder fb;
    fb.init(g_tx.port_mac(), dst_mac,
            inet_addr(cfg::DATA_IP), dst_ip,
            cfg::SERVER_PORT, dst_port);
    dpdk::send_fragmented(g_tx, fb, data, next_fragment_id(), queue_id);
}

static void send_data_frame(const crypto::Bytes& payload,
                             uint32_t dst_ip, uint16_t dst_port,
                             const uint8_t dst_mac[6],
                             std::vector<uint8_t>& out_frame,
                             uint16_t queue_id) {
    proto::FrameBuilder fb;
    fb.init(g_tx.port_mac(), dst_mac,
            inet_addr(cfg::DATA_IP), dst_ip,
            cfg::SERVER_PORT, dst_port);

    // If payload fits in a single UDP frame, send directly (fast path)
    if (payload.size() <= cfg::MAX_UDP_PAYLOAD) {
        std::vector<uint8_t> buf(42 + payload.size());
        size_t frame_len = fb.build(buf.data(), payload.data(), (uint16_t)payload.size());
        out_frame.assign(buf.data(), buf.data() + frame_len);
        g_tx.send_frame_retry(buf.data(), (uint16_t)frame_len, 10000, queue_id);
    } else {
        // Large payload: fragment it
        dpdk::send_fragmented(g_tx, fb, payload, next_fragment_id(), queue_id);
        out_frame.clear();  // can't cache fragmented response easily
    }
}

// ─── Handshake: CLIENT_HELLO handler ─────────────────────────────────────

static void handle_client_hello(WorkerState& worker,
                                 const uint8_t* data, size_t len,
                                 uint32_t src_ip, uint16_t src_port,
                                 const uint8_t src_mac[6]) {
    AddrKey key{src_ip, src_port};

    // If we already have a cached ServerHello for this client, retransmit
    auto it = worker.pending.find(key);
    if (it != worker.pending.end() && !it->second.server_hello_bytes.empty()) {
        printf("[HS] Retransmitting ServerHello to %u:%u\n", src_ip, src_port);
        send_fragmented_to(it->second.server_hello_bytes, src_ip, src_port, src_mac,
                           worker.queue_id);
        return;
    }

    // If session already exists for this client, delete it (reconnection)
    worker.sessions.erase(key);

    // Parse ClientHello JSON
    crypto::Bytes ch_raw(data, data + len);
    std::string ch_str(data, data + len);
    nlohmann::json ch;
    try {
        ch = nlohmann::json::parse(ch_str);
    } catch (...) {
        printf("[HS] Failed to parse ClientHello JSON\n");
        return;
    }

    if (ch.value("msg_type", "") != "CLIENT_HELLO") return;

    std::string version       = ch.value("version", "1");
    std::string alg_suite_id  = ch.value("alg_suite_id", "");
    std::string client_id     = ch.value("client_id", "");
    crypto::Bytes client_nonce   = crypto::from_hex(ch.value("client_nonce", ""));
    crypto::Bytes client_kem_pk  = crypto::from_hex(ch.value("client_kem_pk", ""));
    crypto::Bytes client_cert    = crypto::from_hex(ch.value("client_cert", ""));
    crypto::Bytes sig_c1         = crypto::from_hex(ch.value("sig_c1", ""));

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
    bool sig_ok = crypto_offload::offload([&]{
        return verifier.verify(client_cert, h1, sig_c1);
    });
    if (!sig_ok) {
        printf("[HS] ClientHello signature verification FAILED\n");
        return;
    }

    // Generate server KEM keypair
    crypto::KyberKEM kem;
    auto kp_s = crypto_offload::offload([&]{ return kem.gen_keypair(); });
    auto s_kem_pk = kp_s.pk;
    auto s_kem_sk = kp_s.sk;

    // Generate server nonce
    crypto::Bytes server_nonce = crypto::random_bytes(32);

    // Build ServerHello
    // Signature input: b"S-hello||" + version + alg_suite_id + server_nonce + server_kem_pk + transcript
    // transcript at this point = ch_raw
    crypto::Bytes h2_input;
    {
        auto prefix = crypto::to_bytes("S-hello||");
        auto ver    = crypto::to_bytes(version);
        auto suite  = crypto::to_bytes(cfg::ALGORITHM_SUITE_ID);
        h2_input.insert(h2_input.end(), prefix.begin(), prefix.end());
        h2_input.insert(h2_input.end(), ver.begin(), ver.end());
        h2_input.insert(h2_input.end(), suite.begin(), suite.end());
        h2_input.insert(h2_input.end(), server_nonce.begin(), server_nonce.end());
        h2_input.insert(h2_input.end(), s_kem_pk.begin(), s_kem_pk.end());
        h2_input.insert(h2_input.end(), ch_raw.begin(), ch_raw.end());
    }
    crypto::Bytes h2 = crypto::shake256(h2_input, 64);
    crypto::Bytes sig_s1 = crypto_offload::offload([&]{
        return local_signer().sign(g_lt_sk, h2);
    });

    // Build ServerHello JSON (use std::map for sorted keys → canonical_serialize)
    std::map<std::string, std::string> sh_map;
    sh_map["msg_type"]     = "SERVER_HELLO";
    sh_map["version"]      = version;
    sh_map["alg_suite_id"] = cfg::ALGORITHM_SUITE_ID;
    sh_map["server_id"]    = g_server_id;
    sh_map["server_nonce"] = crypto::to_hex(server_nonce);
    sh_map["server_kem_pk"]= crypto::to_hex(s_kem_pk);
    sh_map["server_cert"]  = crypto::to_hex(g_lt_pk);
    sh_map["sig_s1"]       = crypto::to_hex(sig_s1);

    crypto::Bytes sh_serialized = proto::canonical_serialize(sh_map);

    // Save state
    HandshakeState hs;
    hs.ch_serialized = ch_raw;
    hs.server_kem_pk = s_kem_pk;
    hs.server_kem_sk = s_kem_sk;
    hs.server_nonce  = server_nonce;
    hs.client_kem_pk = client_kem_pk;
    hs.client_cert   = client_cert;
    hs.sh_serialized = sh_serialized;
    hs.transcript    = ch_raw;  // will append SH after
    hs.transcript.insert(hs.transcript.end(), sh_serialized.begin(), sh_serialized.end());
    hs.client_ip     = src_ip;
    hs.client_port   = src_port;
    std::memcpy(hs.client_mac, src_mac, 6);
    hs.server_hello_bytes = sh_serialized;  // cache for retransmit

    worker.pending[key] = std::move(hs);

    // Send ServerHello (fragmented)
    send_fragmented_to(sh_serialized, src_ip, src_port, src_mac, worker.queue_id);
    printf("[HS] Sent ServerHello to %u:%u\n", src_ip, src_port);
}

// ─── Handshake: CLIENT_KEM handler ───────────────────────────────────────

static void handle_client_kem(WorkerState& worker,
                               const uint8_t* data, size_t len,
                               uint32_t src_ip, uint16_t src_port,
                               const uint8_t src_mac[6]) {
    AddrKey key{src_ip, src_port};
    auto it = worker.pending.find(key);
    if (it == worker.pending.end()) {
        printf("[HS] CLIENT_KEM from unknown client %u:%u\n", src_ip, src_port);
        return;
    }
    HandshakeState& hs = it->second;

    crypto::Bytes ckem_raw(data, data + len);
    std::string ckem_str(data, data + len);
    nlohmann::json ckem;
    try {
        ckem = nlohmann::json::parse(ckem_str);
    } catch (...) {
        printf("[HS] Failed to parse ClientKEM JSON\n");
        return;
    }

    if (ckem.value("msg_type", "") != "CLIENT_KEM") return;

    crypto::Bytes ct_c   = crypto::from_hex(ckem.value("ct_c", ""));
    crypto::Bytes sig_c2 = crypto::from_hex(ckem.value("sig_c2", ""));

    // Verify sig_c2:  hash = SHAKE256("C-kem||" + ct_c + transcript)
    // transcript = CH || SH
    crypto::Bytes h3_input;
    {
        auto prefix = crypto::to_bytes("C-kem||");
        h3_input.insert(h3_input.end(), prefix.begin(), prefix.end());
        h3_input.insert(h3_input.end(), ct_c.begin(), ct_c.end());
        h3_input.insert(h3_input.end(), hs.transcript.begin(), hs.transcript.end());
    }
    crypto::Bytes h3 = crypto::shake256(h3_input, 64);

    auto& verifier = local_verifier();
    bool sig_ok = crypto_offload::offload([&]{
        return verifier.verify(hs.client_cert, h3, sig_c2);
    });
    if (!sig_ok) {
        printf("[HS] ClientKEM signature verification FAILED\n");
        return;
    }

    // Decapsulate ct_c → ss_C
    crypto::KyberKEM kem;
    crypto::Bytes ss_C = crypto_offload::offload([&]{
        return kem.decapsulate(ct_c, hs.server_kem_sk);
    });

    // Encapsulate to client KEM pk → ct_s, ss_S
    auto encap_res = crypto_offload::offload([&]{
        return kem.encapsulate(hs.client_kem_pk);
    });
    auto ct_s = encap_res.ct;
    auto ss_S = encap_res.ss;

    // transcript_before_skem = CH || SH || CKEM
    crypto::Bytes transcript_before_skem = hs.transcript;
    transcript_before_skem.insert(transcript_before_skem.end(),
                                   ckem_raw.begin(), ckem_raw.end());

    // sig_s2: hash = SHAKE256("S-kem||" + ct_s + transcript_before_skem)
    crypto::Bytes h4_input;
    {
        auto prefix = crypto::to_bytes("S-kem||");
        h4_input.insert(h4_input.end(), prefix.begin(), prefix.end());
        h4_input.insert(h4_input.end(), ct_s.begin(), ct_s.end());
        h4_input.insert(h4_input.end(), transcript_before_skem.begin(),
                         transcript_before_skem.end());
    }
    crypto::Bytes h4 = crypto::shake256(h4_input, 64);
    crypto::Bytes sig_s2 = crypto_offload::offload([&]{
        return local_signer().sign(g_lt_sk, h4);
    });

    // Build ServerKEM JSON
    std::map<std::string, std::string> skem_map;
    skem_map["msg_type"] = "SERVER_KEM";
    skem_map["ct_s"]     = crypto::to_hex(ct_s);
    skem_map["sig_s2"]   = crypto::to_hex(sig_s2);

    crypto::Bytes skem_serialized = proto::canonical_serialize(skem_map);

    // Full transcript = CH || SH || CKEM || SKEM
    crypto::Bytes full_transcript = transcript_before_skem;
    full_transcript.insert(full_transcript.end(),
                           skem_serialized.begin(), skem_serialized.end());

    // Derive session keys
    auto [ck, sk, ci, si] = crypto::derive_session_keys(ss_C, ss_S, full_transcript);

    // Create session
    Session sess;
    sess.client_key  = ck;
    sess.server_key  = sk;
    sess.client_iv   = ci;
    sess.server_iv   = si;
    sess.recv_seq    = -1;
    sess.send_seq    = 0;
    sess.client_ip   = src_ip;
    sess.client_port = src_port;
    std::memcpy(sess.client_mac, src_mac, 6);

        worker.sessions[key] = std::move(sess);
        worker.pending.erase(key);

    // Send ServerKEM (fragmented)
        send_fragmented_to(skem_serialized, src_ip, src_port, src_mac, worker.queue_id);
        g_hs_count.fetch_add(1, std::memory_order_relaxed);
    printf("[HS] Handshake COMPLETE with %u:%u  (sessions=%zu)\n",
            src_ip, src_port, worker.sessions.size());
}

// ─── Data handler ────────────────────────────────────────────────────────

static void handle_data(WorkerState& worker,
                         const uint8_t* payload, size_t len,
                         uint32_t src_ip, uint16_t src_port,
                         const uint8_t src_mac[6]) {
    AddrKey key{src_ip, src_port};
    auto it = worker.sessions.find(key);
    if (it == worker.sessions.end()) {
        if (!g_crypto_enabled) {
            Session plain_sess;
            plain_sess.recv_seq = -1;
            plain_sess.send_seq = 0;
            plain_sess.client_ip = src_ip;
            plain_sess.client_port = src_port;
            std::memcpy(plain_sess.client_mac, src_mac, 6);
            worker.sessions[key] = std::move(plain_sess);
            it = worker.sessions.find(key);
            printf("[HS] Skipped for %u:%u (crypto disabled)\n", src_ip, src_port);
        } else {
            return;  // No secure session
        }
    }
    Session& sess = it->second;

    int64_t seq = -1;
    bool msg_encrypted = false;
    const uint8_t* msg_payload = nullptr;
    size_t msg_payload_len = 0;
    if (!proto::parse_data_message(payload,
                                   len,
                                   seq,
                                   msg_encrypted,
                                   msg_payload,
                                   msg_payload_len)) {
        return;
    }

    if (g_crypto_enabled && !msg_encrypted) return;
    if (!g_crypto_enabled && msg_encrypted) return;

    // Duplicate detection
    if (seq == sess.recv_seq) {
        // Retransmit cached response
        if (!sess.last_response_frame.empty()) {
            g_tx.send_frame_retry(sess.last_response_frame.data(),
                                   (uint16_t)sess.last_response_frame.size(),
                                   10000,
                                   worker.queue_id);
        }
        return;
    }
    if (seq < sess.recv_seq) return;  // Old packet

    int pt_len = 0;
    uint8_t pt_buf[kDataBufCap];
    if (g_crypto_enabled) {
        if (msg_payload_len < 16 || msg_payload_len > kDataBufCap) {
            return;
        }
        uint8_t nonce[12];
        crypto::make_nonce_inplace(nonce, sess.client_iv, (uint64_t)seq);
        uint8_t aad_buf[32];
        size_t aad_len = crypto::build_aad_inplace(aad_buf, sizeof(aad_buf), (uint64_t)seq, 0);
        try {
            pt_len = crypto_offload::offload([&]{
                return crypto::aes_gcm_decrypt_inplace(pt_buf, sizeof(pt_buf),
                    sess.client_key.data(), nonce, msg_payload, msg_payload_len, aad_buf, aad_len);
            });
        } catch (...) {
            printf("[DATA] AES-GCM decrypt FAILED seq=%ld\n", (long)seq);
            return;
        }
    } else {
        if (msg_payload_len > kDataBufCap) {
            return;
        }
        pt_len = (int)msg_payload_len;
    }

    sess.recv_seq = seq;

    if (pt_len < 0 || (size_t)pt_len > kDataBufCap) {
        return;
    }

    int resp_len = g_small_response ? 16 : pt_len;
    uint8_t resp_pt_buf[kDataBufCap];
    if (RAND_bytes(resp_pt_buf, resp_len) != 1) {
        return;
    }

    crypto::Bytes resp_raw;
    if (g_crypto_enabled) {
        if ((size_t)resp_len > kMaxCryptoPlaintext) {
            return;
        }

        uint8_t resp_nonce[12];
        crypto::make_nonce_inplace(resp_nonce, sess.server_iv, (uint64_t)sess.send_seq);
        uint8_t resp_aad_buf[32];
        size_t resp_aad_len = crypto::build_aad_inplace(
            resp_aad_buf, sizeof(resp_aad_buf), (uint64_t)sess.send_seq, 1);
        uint8_t resp_ct_buf[kDataBufCap];

        int ct_len = 0;
        try {
            ct_len = crypto_offload::offload([&]{
                return crypto::aes_gcm_encrypt_inplace(
                    resp_ct_buf, sizeof(resp_ct_buf),
                    sess.server_key.data(), resp_nonce,
                    resp_pt_buf, (size_t)resp_len,
                    resp_aad_buf, resp_aad_len);
            });
        } catch (...) {
            return;
        }

        resp_raw = proto::build_data_message(sess.send_seq,
                                             true,
                                             resp_ct_buf,
                                             static_cast<size_t>(ct_len));
    } else {
        resp_raw = proto::build_data_message(sess.send_seq,
                                             false,
                                             resp_pt_buf,
                                             static_cast<size_t>(resp_len));
    }

    // Send response
    send_data_frame(resp_raw, src_ip, src_port, src_mac,
                     sess.last_response_frame,
                     worker.queue_id);

    sess.send_seq++;
    uint64_t count = g_data_count.fetch_add(1, std::memory_order_relaxed) + 1;

    if ((count & 0xFFFF) == 0) {
        printf("[DATA] Processed %lu data packets, %lu handshakes, %zu sessions\n",
               (unsigned long)count,
               (unsigned long)g_hs_count.load(std::memory_order_relaxed),
               worker.sessions.size());
    }
}

// ─── Fragment assembly for handshake ─────────────────────────────────────

static void handle_fragment(WorkerState& worker,
                             const uint8_t* payload, size_t len,
                             uint32_t src_ip, uint16_t src_port,
                             const uint8_t src_mac[6]) {
    auto result = worker.assembler.add_fragment(payload, (uint16_t)len,
                                                src_ip, src_port, src_mac);
    if (!result.complete) return;

    if (proto::is_binary_data_message(result.data.data(), result.data.size())) {
        handle_data(worker, result.data.data(), result.data.size(),
                    src_ip, src_port, src_mac);
        return;
    }

    // We have a complete handshake message — dispatch by msg_type
    std::string msg_str(result.data.begin(), result.data.end());
    nlohmann::json j;
    try {
        j = nlohmann::json::parse(msg_str);
    } catch (...) {
        printf("[HS] Failed to parse reassembled message\n");
        return;
    }

    std::string msg_type = j.value("msg_type", "");
    if (msg_type == "CLIENT_HELLO") {
        handle_client_hello(worker, result.data.data(), result.data.size(),
                            src_ip, src_port, src_mac);
    } else if (msg_type == "CLIENT_KEM") {
        handle_client_kem(worker, result.data.data(), result.data.size(),
                          src_ip, src_port, src_mac);
    } else {
        printf("[FRAG] Unknown reassembled msg_type: %s\n", msg_type.c_str());
    }
}

// ═══════════════════════════════════════════════════════════════════════════
//  main
// ═══════════════════════════════════════════════════════════════════════════

static void print_usage(const char* prog) {
    std::printf("Usage: %s <EAL args...> [--] [app options]\n", prog);
    std::printf("App options:\n");
    std::printf("  --queues N         Number of RX/TX worker queues (default: 1)\n");
    std::printf("  --output FILE      Stats log output file (default: %s)\n", cfg::LOG_FILE);
    std::printf("  --crypto yes|no    Enable encryption (default: yes)\n");
    std::printf("  --small-response   Server responds with 16-byte payload\n");
    std::printf("  --help, -h         Show this help\n");
    std::printf("\nExamples:\n");
    std::printf("  sudo %s -l 0 -n 4 -- --queues 1\n", prog);
    std::printf("  sudo %s -l 0-11 -n 4 -- --queues 12 --crypto off\n", prog);
}

static std::vector<unsigned> collect_enabled_lcores() {
    std::vector<unsigned> lcores;
    lcores.push_back(rte_get_main_lcore());

    unsigned worker_lcore = 0;
    RTE_LCORE_FOREACH_WORKER(worker_lcore) {
        lcores.push_back(worker_lcore);
    }

    return lcores;
}

static void run_worker(WorkerState& worker) {
    std::printf("[RUN] DPDK worker queue=%u lcore=%u starting\n",
                worker.queue_id, rte_lcore_id());

    while (!dpdk::g_stop.load(std::memory_order_relaxed)) {
        auto pkt = g_tx.poll_one(worker.queue_id);
        if (!pkt.valid) continue;

        worker.total_rx++;

        if (pkt.dst_port != cfg::SERVER_PORT) continue;

        if (proto::is_fragment(pkt.payload, pkt.payload_len)) {
            worker.frag_rx++;
            if (worker.frag_rx <= 30) {
                auto fh = proto::parse_frag_header(pkt.payload, pkt.payload_len);
                std::printf("[RX q=%u] Fragment: msg_id=%u frag=%u/%u payload=%u from %08x:%u\n",
                            worker.queue_id,
                            fh.msg_id,
                            fh.frag_idx,
                            fh.total_frags,
                            pkt.payload_len,
                            pkt.src_ip,
                            pkt.src_port);
            }
            handle_fragment(worker, pkt.payload, pkt.payload_len,
                            pkt.src_ip, pkt.src_port, pkt.src_mac);
        } else if (proto::is_data_message(pkt.payload, pkt.payload_len)) {
            worker.data_rx++;
            handle_data(worker, pkt.payload, pkt.payload_len,
                        pkt.src_ip, pkt.src_port, pkt.src_mac);
        } else {
            worker.other_rx++;
            if (worker.other_rx <= 10) {
                std::printf("[RX q=%u] Unknown pkt type: first_byte=0x%02x len=%u from %08x:%u\n",
                            worker.queue_id,
                            pkt.payload[0],
                            pkt.payload_len,
                            pkt.src_ip,
                            pkt.src_port);
            }
        }
    }

    std::printf("[RUN] DPDK worker queue=%u stopping (sessions=%zu total=%lu frag=%lu data=%lu other=%lu)\n",
                worker.queue_id,
                worker.sessions.size(),
                static_cast<unsigned long>(worker.total_rx),
                static_cast<unsigned long>(worker.frag_rx),
                static_cast<unsigned long>(worker.data_rx),
                static_cast<unsigned long>(worker.other_rx));
}

static int worker_main(void* arg) {
    auto* worker = static_cast<WorkerState*>(arg);
    run_worker(*worker);
    return 0;
}

int main(int argc, char** argv) {
    printf("╔══════════════════════════════════════════════════════╗\n");
    printf("║  PQC DPDK Server (C++)                              ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n");

    // 1. Init DPDK
    signal(SIGINT,  dpdk::signal_handler);
    signal(SIGTERM, dpdk::signal_handler);

    uint16_t queue_count = 1;
    std::string output_file = cfg::LOG_FILE;

    // Pre-filter app-specific flags before passing to DPDK EAL
    std::vector<char*> eal_argv;
    eal_argv.push_back(argv[0]);
    for (int i = 1; i < argc; i++) {
        std::string arg = argv[i];
        if (arg == "--queues" && i + 1 < argc) {
            queue_count = static_cast<uint16_t>(std::max(1, std::atoi(argv[++i])));
        } else if (arg == "--output" && i + 1 < argc) {
            output_file = argv[++i];
        } else if (arg == "--crypto" && i + 1 < argc) {
            std::string v = argv[++i];
            if (v == "yes" || v == "true" || v == "1" || v == "on") g_crypto_enabled = true;
            if (v == "no" || v == "false" || v == "0" || v == "off") g_crypto_enabled = false;
        } else if (arg == "--small-response") {
            g_small_response = true;
        } else if (arg == "--crypto-core" && i + 1 < argc) {
            ++i; // consumed by crypto_offload::parse_args later
        } else if (arg == "--workers" || arg == "--multi-core" || arg == "--pin-cores" ||
                   arg.rfind("--workers=", 0) == 0 || arg.rfind("--multi-core=", 0) == 0 ||
                   arg.rfind("--pin-cores=", 0) == 0) {
            std::fprintf(stderr, "[ERROR] %s is a launcher option. Use ./run_server.sh instead.\n",
                         arg.c_str());
            return 1;
        } else if (arg == "--help" || arg == "-h") {
            print_usage(argv[0]);
            return 0;
        } else {
            eal_argv.push_back(argv[i]);
        }
    }
    int eal_argc = (int)eal_argv.size();

    int eal_consumed = g_tx.init(eal_argc, eal_argv.data(), cfg::SERVER_PORT,
                                 /*server=*/true, queue_count);
    (void)eal_consumed;

    auto enabled_lcores = collect_enabled_lcores();
    if (queue_count > enabled_lcores.size()) {
        std::fprintf(stderr,
                     "[ERROR] --queues=%u requires %u enabled EAL lcores, but only %zu are available.\n",
                     queue_count, queue_count, enabled_lcores.size());
        g_tx.shutdown();
        rte_eal_cleanup();
        return 1;
    }

    crypto_offload::parse_args(argc, argv);
    printf("[INIT] Queues: %u\n", queue_count);
    printf("[INIT] Crypto: %s\n", g_crypto_enabled ? "enabled" : "disabled");
    printf("[INIT] Small response: %s\n", g_small_response ? "yes (16B)" : "no (echo size)");
    printf("[INIT] Crypto offload: %s\n", crypto_offload::is_enabled() ? "enabled" : "disabled (inline)");

    // 2. Generate long-term Dilithium keypair
    printf("[INIT] Generating Dilithium3 long-term keypair...\n");
    auto kp = local_signer().gen_keypair();
    g_lt_pk = kp.pk;
    g_lt_sk = kp.sk;
    printf("[INIT] Long-term PK size: %zu bytes\n", g_lt_pk.size());

    g_server_id = "dpdk-cpp-server-" + crypto::to_hex(crypto::random_bytes(4));
    printf("[INIT] Server ID: %s\n", g_server_id.c_str());

    // 3. Start stats logger
    g_tx.start_stats_logger(output_file);
    printf("[INIT] Stats logger → %s\n", output_file.c_str());

    // 4. Launch one worker per queue/lcore
    printf("[RUN] Listening on UDP port %u with %u worker queue(s) ...\n",
           cfg::SERVER_PORT, queue_count);

    std::vector<WorkerState> workers(queue_count);
    for (uint16_t queue_id = 0; queue_id < queue_count; queue_id++) {
        workers[queue_id].queue_id = queue_id;
    }

    bool launch_failed = false;
    size_t launched_workers = 0;
    for (uint16_t queue_id = 1; queue_id < queue_count; queue_id++) {
        if (rte_eal_remote_launch(worker_main,
                                  &workers[queue_id],
                                  enabled_lcores[queue_id]) != 0) {
            std::fprintf(stderr,
                         "[ERROR] Failed to launch worker for queue %u on lcore %u\n",
                         queue_id,
                         enabled_lcores[queue_id]);
            dpdk::g_stop.store(true, std::memory_order_relaxed);
            launch_failed = true;
            break;
        }
        launched_workers++;
    }

    if (!launch_failed) {
        run_worker(workers[0]);
    }

    for (size_t idx = 1; idx <= launched_workers; idx++) {
        rte_eal_wait_lcore(enabled_lcores[idx]);
    }

    size_t total_sessions = 0;
    uint64_t total_rx = 0;
    uint64_t frag_rx = 0;
    uint64_t data_rx = 0;
    uint64_t other_rx = 0;
    for (const auto& worker : workers) {
        total_sessions += worker.sessions.size();
        total_rx += worker.total_rx;
        frag_rx += worker.frag_rx;
        data_rx += worker.data_rx;
        other_rx += worker.other_rx;
    }

    printf("\n[SHUTDOWN] Received signal\n");
    printf("[SHUTDOWN] Sessions: %zu, Data packets: %lu, Handshakes: %lu\n",
           total_sessions,
           (unsigned long)g_data_count.load(std::memory_order_relaxed),
           (unsigned long)g_hs_count.load(std::memory_order_relaxed));
    printf("[SHUTDOWN] RX breakdown: total=%lu frag=%lu data=%lu other=%lu\n",
           (unsigned long)total_rx, (unsigned long)frag_rx,
           (unsigned long)data_rx, (unsigned long)other_rx);

    g_tx.shutdown();
    crypto_offload::shutdown();
    rte_eal_cleanup();
    return 0;
}
