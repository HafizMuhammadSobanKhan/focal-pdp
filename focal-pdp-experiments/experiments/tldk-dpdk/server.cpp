// ═══════════════════════════════════════════════════════════════════════════
//  PQC TLDK + DPDK Server — userspace TCP with kernel bypass
//
//  Uses TLDK's lightweight TCP implementation running on DPDK for full
//  kernel bypass with real TCP semantics.  No manual fragmentation needed—
//  TCP handles segmentation of large PQC handshake messages natively.
//
//  Build:  make server
//  Run:    sudo ./server -l 0-1 -n 4 --allow=0000:02:00.1
// ═══════════════════════════════════════════════════════════════════════════

#include <cstdio>
#include <atomic>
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
#include "tldk_transport.hpp"
#include "../../common/crypto_offload.hpp"

// ═══════════════════════════════════════════════════════════════════════════
//  Session state
// ═══════════════════════════════════════════════════════════════════════════

struct HandshakeCtx {
    int     phase = 0;     // 0=waiting ClientHello, 1=waiting ClientKEM

    crypto::Bytes ch_serialized;
    crypto::Bytes server_kem_pk;
    crypto::Bytes server_kem_sk;
    crypto::Bytes server_nonce;
    crypto::Bytes client_kem_pk;
    crypto::Bytes client_cert;
    crypto::Bytes sh_serialized;
    crypto::Bytes transcript;
};

struct Session {
    crypto::Bytes client_key;
    crypto::Bytes server_key;
    crypto::Bytes client_iv;
    crypto::Bytes server_iv;
    crypto::Bytes resp_buf;

    int64_t       recv_seq = -1;
    int64_t       send_seq = 0;
};

struct ClientConn {
    struct tle_stream*   stream = nullptr;
    proto::StreamBuffer  sbuf;
    bool                 handshake_done = false;
    HandshakeCtx         hs;
    Session              sess;
};

struct TcpWorkerState {
    int                  worker_index = 0;
    unsigned int         lcore_id = 0;
    tldk::TldkContext    tc;
    struct tle_stream*   listen_stream = nullptr;
    std::vector<ClientConn> clients;
};

// ═══════════════════════════════════════════════════════════════════════════
//  Globals
// ═══════════════════════════════════════════════════════════════════════════

static crypto::Bytes           g_lt_pk;
static crypto::Bytes           g_lt_sk;
static std::string             g_server_id;

static tldk::TldkContext       g_tc;
static std::vector<TcpWorkerState> g_tcp_workers;

static std::atomic<uint64_t> g_data_count{0};
static std::atomic<uint64_t> g_hs_count{0};
static bool g_crypto_enabled = true;
static bool g_small_response = false;
static bool g_udp_mode       = false;
static bool g_multi_core     = false;
static int  g_multi_core_threads = 12;

static tldk::StatsLogger g_logger;

static uint64_t record_data_count() {
    return g_data_count.fetch_add(1, std::memory_order_relaxed) + 1;
}

static uint64_t record_handshake_count() {
    uint64_t total = g_hs_count.fetch_add(1, std::memory_order_relaxed) + 1;
    tldk::g_stats.handshakes.store(total, std::memory_order_relaxed);
    return total;
}

static crypto::DilithiumSig& local_signer() {
    thread_local crypto::DilithiumSig signer;
    return signer;
}

static crypto::DilithiumSig& local_verifier() {
    thread_local crypto::DilithiumSig verifier;
    return verifier;
}

static int enable_multi_core_crypto(int requested_total_cores) {
    int total_cores = requested_total_cores;
    if (total_cores <= 0) total_cores = 1;

    const int online_cores = cpu_affinity::get_online_cpus();
    if (total_cores > online_cores) total_cores = online_cores;

    if (total_cores > 1) {
        (void)cpu_affinity::pin_thread_to_core(0);
        crypto_offload::init_pool(1, total_cores - 1);
    }

    return total_cores;
}

// ── UDP mode state ─────────────────────────────────────────────────────
// In UDP mode, each worker owns its own TLDK UDP context/stream and DPDK
// queue pair. Clients are tracked per worker by (src_ip, src_port).

struct AddrKey {
    uint32_t ip_n = 0;
    uint16_t port = 0;
    bool operator<(const AddrKey& o) const {
        if (ip_n != o.ip_n) return ip_n < o.ip_n;
        return port < o.port;
    }
};

struct UdpHandshakeState {
    crypto::Bytes server_kem_sk;
    crypto::Bytes client_kem_pk;
    crypto::Bytes client_cert;
    crypto::Bytes transcript;
    crypto::Bytes server_hello_bytes;
};

struct UdpSession {
    crypto::Bytes client_key;
    crypto::Bytes server_key;
    crypto::Bytes client_iv;
    crypto::Bytes server_iv;
    int64_t       recv_seq = -1;
    int64_t       send_seq = 0;
    crypto::Bytes last_response;
};

struct UdpWorkerState {
    int                                   worker_index = 0;
    unsigned int                          lcore_id = 0;
    tldk::TldkContext                     tc;
    struct tle_stream*                    udp_stream = nullptr;
    std::map<AddrKey, UdpHandshakeState>  pending;
    std::map<AddrKey, UdpSession>         sessions;
    proto::FragmentReassembler            reassembler{cfg::FRAG_TIMEOUT_SEC};
    uint32_t                              next_frag_msg_id = 1;
};

static std::vector<UdpWorkerState>           g_udp_workers;

static bool send_udp_data_payload(UdpWorkerState& worker,
                                  const struct sockaddr_in& dst,
                                  const crypto::Bytes& payload) {
    return tldk::send_udp_message_auto(worker.udp_stream, worker.tc, payload,
                                       dst, worker.next_frag_msg_id++);
}

static void process_udp_data_message(UdpWorkerState& worker,
                                     const AddrKey& key,
                                     uint32_t src_ip_n,
                                     uint16_t src_port,
                                     const crypto::Bytes& raw) {
    auto sit = worker.sessions.find(key);
    if (sit == worker.sessions.end()) {
        if (!g_crypto_enabled) {
            UdpSession plain;
            worker.sessions[key] = std::move(plain);
            sit = worker.sessions.find(key);
        } else {
            return;
        }
    }

    UdpSession& sess = sit->second;
    proto::DataMessage req_msg;
    if (!proto::parse_data_message(raw, req_msg)) return;
    if (req_msg.encrypted != g_crypto_enabled) return;

    int64_t seq = (int64_t)req_msg.seq;
    if (seq <= sess.recv_seq) {
        // Retransmit last response
        if (!sess.last_response.empty()) {
            struct sockaddr_in dst{};
            dst.sin_family = AF_INET;
            dst.sin_addr.s_addr = src_ip_n;
            dst.sin_port = htons(src_port);
            (void)send_udp_data_payload(worker, dst, sess.last_response);
        }
        return;
    }

    int pt_len = 0;
    if (g_crypto_enabled) {
        const crypto::Bytes& ct = req_msg.payload;
        if (ct.empty()) return;
        uint8_t nonce[12];
        crypto::make_nonce_inplace(nonce, sess.client_iv, (uint64_t)seq);
        uint8_t aad_buf[32];
        size_t aad_len = crypto::build_aad_inplace(
            aad_buf, sizeof(aad_buf), (uint64_t)seq, 0);
        std::vector<uint8_t> pt_buf(ct.size());
        try {
            pt_len = crypto_offload::offload([&]{
                return crypto::aes_gcm_decrypt_inplace(
                    pt_buf.data(), pt_buf.size(),
                    sess.client_key.data(), nonce,
                    ct.data(), ct.size(), aad_buf, aad_len);
            });
        } catch (...) {
            return;
        }
    } else {
        pt_len = (int)req_msg.payload.size();
    }

    sess.recv_seq = seq;

    size_t resp_size = g_small_response ? 16 : (size_t)pt_len;
    crypto::Bytes resp_pt = crypto::random_bytes(resp_size);

    crypto::Bytes resp_raw;
    if (g_crypto_enabled) {
        crypto::Bytes resp_nonce = crypto::make_nonce(
            sess.server_iv, (uint64_t)sess.send_seq);
        crypto::Bytes resp_aad = crypto::build_aad(
            (uint64_t)sess.send_seq, 1);
        crypto::Bytes resp_ct = crypto_offload::offload([&]{
            return crypto::aes_gcm_encrypt(
                sess.server_key, resp_nonce, resp_pt, resp_aad);
        });
        resp_raw = proto::build_data_message(
            (uint64_t)sess.send_seq, true, resp_ct);
    } else {
        resp_raw = proto::build_data_message(
            (uint64_t)sess.send_seq, false, resp_pt);
    }

    sess.last_response = resp_raw;
    struct sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = src_ip_n;
    dst.sin_port = htons(src_port);
    if (!send_udp_data_payload(worker, dst, resp_raw)) {
        return;
    }

    sess.send_seq++;
    uint64_t total_data = record_data_count();

    if ((total_data & 0xFFFF) == 0) {
        printf("[DATA-UDP] Processed %lu packets, %lu handshakes, %zu sessions\n",
               (unsigned long)total_data,
               (unsigned long)g_hs_count.load(std::memory_order_relaxed),
               worker.sessions.size());
    }
}

// ═══════════════════════════════════════════════════════════════════════════
//  Handshake: process CLIENT_HELLO
// ═══════════════════════════════════════════════════════════════════════════

static bool handle_client_hello(TcpWorkerState& worker,
                                ClientConn& cc,
                                const crypto::Bytes& raw) {
    nlohmann::json ch;
    try {
        ch = nlohmann::json::parse(std::string(raw.begin(), raw.end()));
    } catch (...) {
        printf("[HS] Failed to parse ClientHello JSON\n");
        return false;
    }

    if (ch.value("msg_type", "") != "CLIENT_HELLO") return false;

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

    bool sig_ok = crypto_offload::offload([&]{
        return local_verifier().verify(client_cert, h1, sig_c1);
    });
    if (!sig_ok) {
        printf("[HS] ClientHello signature verification FAILED\n");
        return false;
    }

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
    crypto::Bytes sig_s1 = crypto_offload::offload([&]{
        return local_signer().sign(g_lt_sk, h2);
    });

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
    cc.hs.ch_serialized = raw;
    cc.hs.server_kem_pk = kp_s.pk;
    cc.hs.server_kem_sk = kp_s.sk;
    cc.hs.server_nonce  = server_nonce;
    cc.hs.client_kem_pk = client_kem_pk;
    cc.hs.client_cert   = client_cert;
    cc.hs.sh_serialized = sh_serialized;
    cc.hs.transcript    = raw;
    cc.hs.transcript.insert(cc.hs.transcript.end(),
                            sh_serialized.begin(), sh_serialized.end());
    cc.hs.phase = 1;

    // Send ServerHello (flush=true: handshake needs immediate delivery)
    if (!tldk::send_message(cc.stream, worker.tc, sh_serialized, true)) {
        printf("[HS] Failed to send ServerHello\n");
        return false;
    }

    printf("[HS] Sent ServerHello (%zu bytes)\n", sh_serialized.size());
    return true;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Handshake: process CLIENT_KEM
// ═══════════════════════════════════════════════════════════════════════════

static bool handle_client_kem(TcpWorkerState& worker,
                              ClientConn& cc,
                              const crypto::Bytes& raw) {
    nlohmann::json ckem;
    try {
        ckem = nlohmann::json::parse(std::string(raw.begin(), raw.end()));
    } catch (...) {
        printf("[HS] Failed to parse ClientKEM JSON\n");
        return false;
    }

    if (ckem.value("msg_type", "") != "CLIENT_KEM") return false;

    crypto::Bytes ct_c   = crypto::from_hex(ckem.value("ct_c", ""));
    crypto::Bytes sig_c2 = crypto::from_hex(ckem.value("sig_c2", ""));

    // Verify sig_c2
    crypto::Bytes h3_input;
    {
        auto prefix = crypto::to_bytes("C-kem||");
        h3_input.insert(h3_input.end(), prefix.begin(), prefix.end());
        h3_input.insert(h3_input.end(), ct_c.begin(), ct_c.end());
        h3_input.insert(h3_input.end(), cc.hs.transcript.begin(), cc.hs.transcript.end());
    }
    crypto::Bytes h3 = crypto::shake256(h3_input, 64);

    bool sig_ok = crypto_offload::offload([&]{
        return local_verifier().verify(cc.hs.client_cert, h3, sig_c2);
    });
    if (!sig_ok) {
        printf("[HS] ClientKEM signature verification FAILED\n");
        return false;
    }

    // Decapsulate ct_c → ss_C
    crypto::KyberKEM kem;
    crypto::Bytes ss_C = kem.decapsulate(ct_c, cc.hs.server_kem_sk);

    // Encapsulate to client KEM pk → ct_s, ss_S
    auto encap_res = kem.encapsulate(cc.hs.client_kem_pk);
    auto ct_s = encap_res.ct;
    auto ss_S = encap_res.ss;

    // transcript_before_skem = CH || SH || CKEM
    crypto::Bytes transcript_before_skem = cc.hs.transcript;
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
    crypto::Bytes sig_s2 = crypto_offload::offload([&]{
        return local_signer().sign(g_lt_sk, h4);
    });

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
    auto [ck, sk, ci, si] = crypto::derive_session_keys(ss_C, ss_S, full_transcript);

    cc.sess.client_key = ck;
    cc.sess.server_key = sk;
    cc.sess.client_iv  = ci;
    cc.sess.server_iv  = si;
    cc.sess.recv_seq   = -1;
    cc.sess.send_seq   = 0;

    // Send ServerKEM (flush=true: handshake needs immediate delivery)
    if (!tldk::send_message(cc.stream, worker.tc, skem_serialized, true)) {
        printf("[HS] Failed to send ServerKEM\n");
        return false;
    }

    cc.handshake_done = true;
    (void)record_handshake_count();

    printf("╔══════════════════════════════════════════════════════╗\n");
    printf("║  PQC Handshake COMPLETE                             ║\n");
    printf("║  Kyber768     : dual-encapsulation ✓                ║\n");
    printf("║  Dilithium3   : 4 signatures verified ✓             ║\n");
    printf("║  Transport    : TLDK TCP (DPDK kernel bypass) ✓     ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n");

    return true;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Data handler (post-handshake encrypted request-response)
// ═══════════════════════════════════════════════════════════════════════════

static void handle_data(TcpWorkerState& worker,
                        ClientConn& cc,
                        const crypto::Bytes& raw) {
    proto::DataMessage req_msg;
    if (!proto::parse_data_message(raw, req_msg)) return;
    if (req_msg.encrypted != g_crypto_enabled) return;

    int64_t seq = (int64_t)req_msg.seq;
    if (seq <= cc.sess.recv_seq) return;

    int pt_len = 0;
    if (g_crypto_enabled) {
        const crypto::Bytes& ct = req_msg.payload;
        if (ct.empty()) return;
        uint8_t nonce[12];
        crypto::make_nonce_inplace(nonce, cc.sess.client_iv, (uint64_t)seq);
        uint8_t aad_buf[32];
        size_t aad_len = crypto::build_aad_inplace(aad_buf, sizeof(aad_buf), (uint64_t)seq, 0);

        std::vector<uint8_t> pt_buf(ct.size());
        try {
            pt_len = crypto_offload::offload([&]{
                return crypto::aes_gcm_decrypt_inplace(pt_buf.data(), pt_buf.size(),
                    cc.sess.client_key.data(), nonce, ct.data(), ct.size(), aad_buf, aad_len);
            });
        } catch (...) {
            printf("[DATA] AES-GCM decrypt FAILED seq=%ld\n", (long)seq);
            return;
        }
    } else {
        if (req_msg.payload.empty()) return;
        pt_len = (int)req_msg.payload.size();
    }

    cc.sess.recv_seq = seq;

    // Build response
    size_t resp_size = g_small_response ? 16 : (size_t)pt_len;
    if (cc.sess.resp_buf.size() != resp_size) {
        cc.sess.resp_buf = crypto::random_bytes(resp_size);
    }

    crypto::Bytes resp_bytes;
    if (g_crypto_enabled) {
        crypto::Bytes resp_nonce = crypto::make_nonce(cc.sess.server_iv, (uint64_t)cc.sess.send_seq);
        crypto::Bytes resp_aad   = crypto::build_aad((uint64_t)cc.sess.send_seq, 1);
        crypto::Bytes resp_ct    = crypto_offload::offload([&]{
            return crypto::aes_gcm_encrypt(cc.sess.server_key, resp_nonce, cc.sess.resp_buf, resp_aad);
        });
        resp_bytes = proto::build_data_message((uint64_t)cc.sess.send_seq, true, resp_ct);
    } else {
        resp_bytes = proto::build_data_message((uint64_t)cc.sess.send_seq, false, cc.sess.resp_buf);
    }

    if (!tldk::send_message(cc.stream, worker.tc, resp_bytes)) {
        return;
    }

    cc.sess.send_seq++;
    uint64_t total_data = record_data_count();

    if ((total_data & 0xFFFF) == 0) {
        printf("[DATA] Processed %lu data packets, %lu handshakes, %zu clients\n",
               (unsigned long)total_data,
               (unsigned long)g_hs_count.load(std::memory_order_relaxed),
               worker.clients.size());
    }
}

// ═══════════════════════════════════════════════════════════════════════════
//  Client message dispatch
// ═══════════════════════════════════════════════════════════════════════════

static void process_client_data(TcpWorkerState& worker, ClientConn& cc) {
    crypto::Bytes msg;
    while (tldk::try_recv_message(cc.stream, cc.sbuf, msg)) {
        tldk::g_stats.rx_messages.fetch_add(1, std::memory_order_relaxed);

        if (!cc.handshake_done) {
            nlohmann::json probe;
            try {
                probe = nlohmann::json::parse(std::string(msg.begin(), msg.end()));
            } catch (...) {
                printf("[HS] Failed to parse handshake message\n");
                continue;
            }

            std::string msg_type = probe.value("msg_type", "");
            if (msg_type == "CLIENT_HELLO" && cc.hs.phase == 0) {
                if (!handle_client_hello(worker, cc, msg)) return;
            } else if (msg_type == "CLIENT_KEM" && cc.hs.phase == 1) {
                if (!handle_client_kem(worker, cc, msg)) return;
            } else {
                printf("[HS] Unexpected msg_type '%s' in phase %d\n",
                       msg_type.c_str(), cc.hs.phase);
            }
        } else {
            handle_data(worker, cc, msg);
        }
    }
}

static std::vector<unsigned int> collect_tcp_lcores(uint16_t queue_count) {
    std::vector<unsigned int> lcore_ids;
    lcore_ids.reserve(queue_count == 0 ? 1 : queue_count);

    lcore_ids.push_back(rte_get_main_lcore());
    unsigned int lcore_id = 0;
    RTE_LCORE_FOREACH_WORKER(lcore_id) {
        if (queue_count != 0 && lcore_ids.size() >= queue_count) {
            break;
        }
        lcore_ids.push_back(lcore_id);
    }

    if (queue_count != 0 && lcore_ids.size() > queue_count) {
        lcore_ids.resize(queue_count);
    }
    return lcore_ids;
}

static void destroy_tcp_workers() {
    for (auto& worker : g_tcp_workers) {
        for (auto& cc : worker.clients) {
            if (cc.stream) {
                tle_tcp_stream_close(cc.stream);
                cc.stream = nullptr;
            }
        }
        worker.clients.clear();
        if (worker.listen_stream) {
            tle_tcp_stream_close(worker.listen_stream);
            worker.listen_stream = nullptr;
        }
        if (worker.tc.ctx) {
            tle_ctx_destroy(worker.tc.ctx);
            worker.tc.ctx = nullptr;
        }
    }
    g_tcp_workers.clear();
}

static bool init_tcp_workers(const std::vector<unsigned int>& lcore_ids) {
    g_tcp_workers.clear();
    g_tcp_workers.resize(lcore_ids.size());

    for (size_t i = 0; i < lcore_ids.size(); i++) {
        auto& worker = g_tcp_workers[i];
        worker.worker_index = (int)i;
        worker.lcore_id = lcore_ids[i];
        worker.tc.port = g_tc.port;
        worker.tc.port.rx_queue_id = (uint16_t)i;
        worker.tc.port.tx_queue_id = (uint16_t)i;
        worker.tc.socket_id = rte_lcore_to_socket_id(worker.lcore_id);
        if (worker.tc.socket_id < 0) {
            worker.tc.socket_id = rte_socket_id();
        }

        if (!tldk::tldk_ctx_create(worker.tc, cfg::SERVER_IP)) {
            destroy_tcp_workers();
            return false;
        }

        worker.listen_stream = tldk::create_listen_stream(
            worker.tc, cfg::SERVER_IP, cfg::SERVER_PORT);
        if (!worker.listen_stream) {
            destroy_tcp_workers();
            return false;
        }

        printf("[INIT] TCP worker[%zu] lcore=%u rxq=%u txq=%u socket=%d\n",
               i, worker.lcore_id,
               worker.tc.port.rx_queue_id,
               worker.tc.port.tx_queue_id,
               worker.tc.socket_id);
    }

    return true;
}

static int tcp_worker_main(void* arg) {
    auto* worker = reinterpret_cast<TcpWorkerState*>(arg);
    if (!worker) return -1;

    auto last_dpdk_print = std::chrono::steady_clock::now();

    while (!tldk::g_stop.load(std::memory_order_relaxed)) {
        tldk::tldk_poll(worker->tc);

        while (true) {
            struct tle_stream* accepted =
                tldk::accept_stream(worker->tc, worker->listen_stream);
            if (!accepted) break;

            ClientConn cc;
            cc.stream = accepted;
            cc.handshake_done = !g_crypto_enabled;
            worker->clients.push_back(std::move(cc));
            printf("[CONN] Worker %d accepted client (stream %p)\n",
                   worker->worker_index, (void*)accepted);
        }

        for (auto& cc : worker->clients) {
            if (!cc.stream) continue;
            process_client_data(*worker, cc);
        }

        if (worker->worker_index == 0) {
            g_logger.tick();

            auto now = std::chrono::steady_clock::now();
            if (std::chrono::duration<double>(now - last_dpdk_print).count() >= 10.0) {
                tldk::print_dpdk_stats(worker->tc.port.port_id);
                last_dpdk_print = now;
            }
        }
    }

    return 0;
}

static void process_udp_datagram(UdpWorkerState& worker,
                                 const tldk::UdpDatagram& dg) {
    uint32_t src_ip_n = dg.src_addr.sin_addr.s_addr;
    uint16_t src_port = ntohs(dg.src_addr.sin_port);
    AddrKey key{src_ip_n, src_port};
    const uint8_t* payload = dg.payload.data();
    size_t plen = dg.payload.size();

    if (plen == 0) {
        return;
    }

    if (payload[0] == cfg::FRAG_MARKER) {
        auto full = worker.reassembler.add_fragment(src_ip_n, src_port,
                                                    payload, plen);
        if (!full.has_value()) {
            return;
        }

        auto& msg = full.value();
        nlohmann::json j;
        try {
            j = nlohmann::json::parse(std::string(msg.begin(), msg.end()));
        } catch (...) {
            if (proto::is_binary_data_message(msg.data(), msg.size())) {
                process_udp_data_message(worker, key, src_ip_n, src_port, msg);
            }
            return;
        }

        struct sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_addr.s_addr = src_ip_n;
        dst.sin_port = htons(src_port);

        std::string mt = j.value("msg_type", "");
        if (mt == "CLIENT_HELLO") {
            auto pend_it = worker.pending.find(key);
            if (pend_it != worker.pending.end() &&
                !pend_it->second.server_hello_bytes.empty()) {
                tldk::send_fragmented_udp(worker.udp_stream, worker.tc,
                                          pend_it->second.server_hello_bytes,
                                          dst, worker.next_frag_msg_id++);
                tldk::flush_tx_udp(worker.tc, 5);
                return;
            }

            std::string version = j.value("version", "1");
            std::string alg_suite_id = j.value("alg_suite_id", "");
            crypto::Bytes client_nonce = crypto::from_hex(j.value("client_nonce", ""));
            crypto::Bytes client_kem_pk = crypto::from_hex(j.value("client_kem_pk", ""));
            crypto::Bytes client_cert = crypto::from_hex(j.value("client_cert", ""));
            crypto::Bytes sig_c1 = crypto::from_hex(j.value("sig_c1", ""));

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
                h1_input.insert(h1_input.end(), client_cert.begin(), client_cert.end());
            }
            crypto::Bytes h1 = crypto::shake256(h1_input, 64);
            bool sig_ok = crypto_offload::offload([&]{
                return local_verifier().verify(client_cert, h1, sig_c1);
            });
            if (!sig_ok) {
                printf("[HS-UDP] ClientHello signature FAILED\n");
                return;
            }

            crypto::KyberKEM kem;
            auto kp_s = crypto_offload::offload([&]{ return kem.gen_keypair(); });
            crypto::Bytes server_nonce = crypto::random_bytes(32);

            crypto::Bytes h2_input;
            {
                auto p = crypto::to_bytes("S-hello||");
                auto v = crypto::to_bytes(version);
                auto s = crypto::to_bytes(cfg::ALGORITHM_SUITE_ID);
                h2_input.insert(h2_input.end(), p.begin(), p.end());
                h2_input.insert(h2_input.end(), v.begin(), v.end());
                h2_input.insert(h2_input.end(), s.begin(), s.end());
                h2_input.insert(h2_input.end(), server_nonce.begin(), server_nonce.end());
                h2_input.insert(h2_input.end(), kp_s.pk.begin(), kp_s.pk.end());
                h2_input.insert(h2_input.end(), msg.begin(), msg.end());
            }
            crypto::Bytes h2 = crypto::shake256(h2_input, 64);
            crypto::Bytes sig_s1 = crypto_offload::offload([&]{
                return local_signer().sign(g_lt_sk, h2);
            });

            std::map<std::string, std::string> sh_map;
            sh_map["msg_type"]      = "SERVER_HELLO";
            sh_map["version"]       = version;
            sh_map["alg_suite_id"]  = cfg::ALGORITHM_SUITE_ID;
            sh_map["server_id"]     = g_server_id;
            sh_map["server_nonce"]  = crypto::to_hex(server_nonce);
            sh_map["server_kem_pk"] = crypto::to_hex(kp_s.pk);
            sh_map["server_cert"]   = crypto::to_hex(g_lt_pk);
            sh_map["sig_s1"]        = crypto::to_hex(sig_s1);

            crypto::Bytes sh_raw = proto::canonical_serialize(nlohmann::json(sh_map));

            UdpHandshakeState hs;
            hs.server_kem_sk = kp_s.sk;
            hs.client_kem_pk = client_kem_pk;
            hs.client_cert = client_cert;
            hs.transcript = msg;
            hs.transcript.insert(hs.transcript.end(), sh_raw.begin(), sh_raw.end());
            hs.server_hello_bytes = sh_raw;
            worker.pending[key] = std::move(hs);

            tldk::send_fragmented_udp(worker.udp_stream, worker.tc, sh_raw, dst,
                                      worker.next_frag_msg_id++);
            tldk::flush_tx_udp(worker.tc, 5);
            printf("[HS-UDP] Sent ServerHello (%zu bytes)\n", sh_raw.size());
            return;
        }

        if (mt == "CLIENT_KEM") {
            auto it = worker.pending.find(key);
            if (it == worker.pending.end()) {
                return;
            }

            crypto::Bytes ct_c = crypto::from_hex(j.value("ct_c", ""));
            crypto::Bytes sig_c2 = crypto::from_hex(j.value("sig_c2", ""));
            UdpHandshakeState& hs = it->second;

            crypto::Bytes h3_input;
            {
                auto p = crypto::to_bytes("C-kem||");
                h3_input.insert(h3_input.end(), p.begin(), p.end());
                h3_input.insert(h3_input.end(), ct_c.begin(), ct_c.end());
                h3_input.insert(h3_input.end(), hs.transcript.begin(), hs.transcript.end());
            }
            crypto::Bytes h3 = crypto::shake256(h3_input, 64);
            bool sig_ok = crypto_offload::offload([&]{
                return local_verifier().verify(hs.client_cert, h3, sig_c2);
            });
            if (!sig_ok) {
                printf("[HS-UDP] ClientKEM signature FAILED\n");
                return;
            }

            crypto::KyberKEM kem;
            crypto::Bytes ss_C = kem.decapsulate(ct_c, hs.server_kem_sk);
            auto encap_res = kem.encapsulate(hs.client_kem_pk);

            crypto::Bytes transcript_before_skem = hs.transcript;
            transcript_before_skem.insert(transcript_before_skem.end(),
                                          msg.begin(), msg.end());

            crypto::Bytes h4_input;
            {
                auto p = crypto::to_bytes("S-kem||");
                h4_input.insert(h4_input.end(), p.begin(), p.end());
                h4_input.insert(h4_input.end(), encap_res.ct.begin(), encap_res.ct.end());
                h4_input.insert(h4_input.end(), transcript_before_skem.begin(),
                                transcript_before_skem.end());
            }
            crypto::Bytes h4 = crypto::shake256(h4_input, 64);
            crypto::Bytes sig_s2 = crypto_offload::offload([&]{
                return local_signer().sign(g_lt_sk, h4);
            });

            std::map<std::string, std::string> skem_map;
            skem_map["msg_type"] = "SERVER_KEM";
            skem_map["ct_s"]     = crypto::to_hex(encap_res.ct);
            skem_map["sig_s2"]   = crypto::to_hex(sig_s2);
            crypto::Bytes skem_raw = proto::canonical_serialize(nlohmann::json(skem_map));

            crypto::Bytes full_transcript = transcript_before_skem;
            full_transcript.insert(full_transcript.end(),
                                   skem_raw.begin(), skem_raw.end());

            auto [ck, sk, ci, si] = crypto::derive_session_keys(
                ss_C, encap_res.ss, full_transcript);

            UdpSession sess;
            sess.client_key = ck;
            sess.server_key = sk;
            sess.client_iv  = ci;
            sess.server_iv  = si;
            worker.sessions[key] = std::move(sess);
            worker.pending.erase(it);

            tldk::send_fragmented_udp(worker.udp_stream, worker.tc, skem_raw, dst,
                                      worker.next_frag_msg_id++);
            tldk::flush_tx_udp(worker.tc, 5);

            (void)record_handshake_count();

            printf("╔══════════════════════════════════════════════════════╗\n");
            printf("║  PQC Handshake COMPLETE (UDP)                       ║\n");
            printf("║  Kyber768     : dual-encapsulation ✓                ║\n");
            printf("║  Dilithium3   : 4 signatures verified ✓             ║\n");
            printf("║  Transport    : TLDK UDP (DPDK kernel bypass) ✓     ║\n");
            printf("╚══════════════════════════════════════════════════════╝\n");
        }
        return;
    }

    if (proto::is_binary_data_message(payload, plen)) {
        process_udp_data_message(worker, key, src_ip_n, src_port, dg.payload);
    }
}

static void destroy_udp_workers() {
    for (auto& worker : g_udp_workers) {
        worker.pending.clear();
        worker.sessions.clear();
        if (worker.udp_stream) {
            tle_udp_stream_close(worker.udp_stream);
            worker.udp_stream = nullptr;
        }
        if (worker.tc.ctx) {
            tle_ctx_destroy(worker.tc.ctx);
            worker.tc.ctx = nullptr;
        }
    }
    g_udp_workers.clear();
}

static bool init_udp_workers(const std::vector<unsigned int>& lcore_ids) {
    g_udp_workers.clear();
    g_udp_workers.resize(lcore_ids.size());

    for (size_t i = 0; i < lcore_ids.size(); i++) {
        auto& worker = g_udp_workers[i];
        worker.worker_index = (int)i;
        worker.lcore_id = lcore_ids[i];
        worker.tc.port = g_tc.port;
        worker.tc.port.rx_queue_id = (uint16_t)i;
        worker.tc.port.tx_queue_id = (uint16_t)i;
        worker.tc.socket_id = rte_lcore_to_socket_id(worker.lcore_id);
        if (worker.tc.socket_id < 0) {
            worker.tc.socket_id = rte_socket_id();
        }

        if (!tldk::tldk_ctx_create_udp(worker.tc, cfg::SERVER_IP)) {
            destroy_udp_workers();
            return false;
        }

        worker.udp_stream = tldk::create_udp_stream(worker.tc, cfg::SERVER_IP, cfg::SERVER_PORT);
        if (!worker.udp_stream) {
            destroy_udp_workers();
            return false;
        }

        printf("[INIT] UDP worker[%zu] lcore=%u rxq=%u txq=%u socket=%d\n",
               i, worker.lcore_id,
               worker.tc.port.rx_queue_id,
               worker.tc.port.tx_queue_id,
               worker.tc.socket_id);
    }

    return true;
}

static int udp_worker_main(void* arg) {
    auto* worker = reinterpret_cast<UdpWorkerState*>(arg);
    if (!worker) return -1;

    auto last_dpdk_print = std::chrono::steady_clock::now();

    while (!tldk::g_stop.load(std::memory_order_relaxed)) {
        tldk::tldk_poll_udp(worker->tc);

        tldk::UdpDatagram dgrams[64];
        uint16_t nb = tldk::tldk_recv_udp(worker->udp_stream, dgrams, 64);
        for (uint16_t i = 0; i < nb; i++) {
            process_udp_datagram(*worker, dgrams[i]);
        }

        if (worker->worker_index == 0) {
            g_logger.tick();

            auto now = std::chrono::steady_clock::now();
            if (std::chrono::duration<double>(now - last_dpdk_print).count() >= 10.0) {
                tldk::print_dpdk_stats(worker->tc.port.port_id);
                last_dpdk_print = now;
            }
        }
    }

    return 0;
}

// ═══════════════════════════════════════════════════════════════════════════
//  main
// ═══════════════════════════════════════════════════════════════════════════

int main(int argc, char** argv) {
    srand((unsigned)time(nullptr));

    signal(SIGINT,  tldk::signal_handler);
    signal(SIGTERM, tldk::signal_handler);

    // Parse app-level args before passing rest to DPDK EAL
    std::vector<char*> eal_argv;
    eal_argv.push_back(argv[0]);

    for (int i = 1; i < argc; i++) {
        const std::string arg = argv[i];
        if (arg == "--crypto" && i + 1 < argc) {
            std::string v = argv[++i];
            if (v == "yes" || v == "true" || v == "1" || v == "on")
                g_crypto_enabled = true;
            else if (v == "no" || v == "false" || v == "0" || v == "off")
                g_crypto_enabled = false;
            continue;
        }
        if (arg.rfind("--crypto=", 0) == 0) {
            std::string v = arg.substr(9);
            if (v == "yes" || v == "true" || v == "1" || v == "on")
                g_crypto_enabled = true;
            else if (v == "no" || v == "false" || v == "0" || v == "off")
                g_crypto_enabled = false;
            continue;
        }
        if (arg == "--small-response") {
            g_small_response = true;
            continue;
        }
        if (arg == "--udp") {
            g_udp_mode = true;
            continue;
        }
        if (arg == "--multi-core") {
            g_multi_core = true;
            if (i + 1 < argc) {
                const std::string next = argv[i + 1];
                if (!next.empty() && next.find('-') != 0) {
                    g_multi_core_threads = std::atoi(argv[++i]);
                }
            }
            continue;
        }
        if (arg.rfind("--multi-core=", 0) == 0) {
            g_multi_core = true;
            g_multi_core_threads = std::atoi(arg.c_str() + 13);
            continue;
        }
        eal_argv.push_back(argv[i]);
    }
    eal_argv.push_back(nullptr);
    int eal_argc = (int)(eal_argv.size() - 1);

    printf("╔══════════════════════════════════════════════════════╗\n");
    printf("║  PQC TLDK + DPDK Server (C++)                       ║\n");
    printf("║  Transport: TLDK %s over DPDK (full bypass)    ║\n",
           g_udp_mode ? "UDP" : "TCP");
    printf("╚══════════════════════════════════════════════════════╝\n");

    printf("[INIT] Crypto: %s\n", g_crypto_enabled ? "enabled" : "disabled");
    printf("[INIT] Small response: %s\n", g_small_response ? "yes (16B)" : "no (echo size)");
    if (g_multi_core) {
        g_multi_core_threads = enable_multi_core_crypto(g_multi_core_threads);
        printf("[INIT] Crypto multi-core flag: enabled (%d cores).\n", g_multi_core_threads);
        printf("[INIT] Crypto multi-core mode uses %d pinned crypto worker(s).\n",
               g_multi_core_threads > 1 ? g_multi_core_threads - 1 : 0);
    }
    if (!g_multi_core) {
        crypto_offload::parse_args(argc, argv);
    }
    printf("[INIT] Crypto offload: %s\n", crypto_offload::is_enabled() ? "enabled" : "disabled (inline)");

    // 1. Initialize DPDK
    printf("[INIT] Initializing DPDK + TLDK...\n");
    if (!tldk::dpdk_init(eal_argc, eal_argv.data(), g_tc.port, 0)) {
        fprintf(stderr, "[FATAL] DPDK init failed\n");
        return 1;
    }

    if (!g_udp_mode && g_multi_core && g_tc.port.rx_queue_count > 1) {
        fprintf(stderr,
                "[FATAL] --multi-core crypto offload is not supported together with\n"
                "        multi-queue TLDK TCP workers yet. Use multiple EAL lcores\n"
                "        for network fanout, or run a single TLDK queue with --multi-core.\n");
        return 1;
    }

    // 2. Create TLDK context (TCP or UDP)
    if (!g_udp_mode) {
        if (!tldk::tldk_ctx_create(g_tc, cfg::SERVER_IP)) {
            fprintf(stderr, "[FATAL] TLDK context creation failed\n");
            return 1;
        }
    }

    // 3. Generate long-term Dilithium keypair
    printf("[INIT] Generating Dilithium3 long-term keypair...\n");
    auto kp = local_signer().gen_keypair();
    g_lt_pk = kp.pk;
    g_lt_sk = kp.sk;
    printf("[INIT] Long-term PK size: %zu bytes\n", g_lt_pk.size());

    g_server_id = "tldk-dpdk-server-" + crypto::to_hex(crypto::random_bytes(4));
    printf("[INIT] Server ID: %s\n", g_server_id.c_str());
    printf("[INIT] Mode: %s\n", g_udp_mode ? "UDP" : "TCP");
    if (g_udp_mode) {
        printf("[INIT] UDP workers: %u (from enabled EAL lcores)\n",
               g_tc.port.rx_queue_count);
    } else {
        printf("[INIT] TCP workers: %u (from enabled EAL lcores)\n",
               g_tc.port.rx_queue_count);
    }

    if (g_udp_mode) {
        // ─── UDP mode ───────────────────────────────────────────────
        std::vector<unsigned int> lcore_ids = collect_tcp_lcores(g_tc.port.rx_queue_count);
        if (lcore_ids.empty()) {
            fprintf(stderr, "[FATAL] No enabled DPDK lcores available for UDP workers\n");
            return 1;
        }

        if (!init_udp_workers(lcore_ids)) {
            fprintf(stderr, "[FATAL] Could not initialize UDP worker contexts\n");
            return 1;
        }

        g_logger.init(cfg::LOG_FILE);
        printf("[INIT] Stats logger → %s\n", cfg::LOG_FILE);

        printf("╔══════════════════════════════════════════════════════╗\n");
        printf("║  TLDK UDP Server Ready                              ║\n");
        printf("╠══════════════════════════════════════════════════════╣\n");
        printf("║  Bind        : %s:%-25u  ║\n", cfg::SERVER_IP, cfg::SERVER_PORT);
        printf("║  Workers     : %-37u ║\n", (unsigned)g_udp_workers.size());
        printf("║  Bypass      : Full (DPDK + TLDK UDP userspace)     ║\n");
        printf("╚══════════════════════════════════════════════════════╝\n");

        int status = 0;
        for (size_t i = 1; i < g_udp_workers.size(); i++) {
            int rc = rte_eal_remote_launch(udp_worker_main,
                                           &g_udp_workers[i],
                                           g_udp_workers[i].lcore_id);
            if (rc != 0) {
                fprintf(stderr,
                        "[FATAL] Failed to launch UDP worker %zu on lcore %u (rc=%d)\n",
                        i, g_udp_workers[i].lcore_id, rc);
                tldk::g_stop.store(true, std::memory_order_relaxed);
                status = 1;
                break;
            }
        }

        if (status == 0) {
            status = udp_worker_main(&g_udp_workers[0]);
        }

        tldk::g_stop.store(true, std::memory_order_relaxed);
        for (size_t i = 1; i < g_udp_workers.size(); i++) {
            int rc = rte_eal_wait_lcore(g_udp_workers[i].lcore_id);
            if (rc != 0 && status == 0) {
                status = 1;
            }
        }

        // Cleanup (UDP)
        printf("\n[SHUTDOWN] Cleaning up...\n");
        size_t total_sessions = 0;
        for (const auto& worker : g_udp_workers) {
            total_sessions += worker.sessions.size();
        }
        printf("[SHUTDOWN] Data packets: %lu, Handshakes: %lu, Sessions: %zu\n",
             (unsigned long)g_data_count.load(std::memory_order_relaxed),
             (unsigned long)g_hs_count.load(std::memory_order_relaxed),
               total_sessions);

        g_logger.close();
        crypto_offload::shutdown();

        destroy_udp_workers();

        if (status != 0) {
            return status;
        }

    } else {
        // ─── TCP mode (original) ───────────────────────────────────────

        std::vector<unsigned int> lcore_ids = collect_tcp_lcores(g_tc.port.rx_queue_count);
        if (lcore_ids.empty()) {
            fprintf(stderr, "[FATAL] No enabled DPDK lcores available for TCP workers\n");
            return 1;
        }

        if (!init_tcp_workers(lcore_ids)) {
            fprintf(stderr, "[FATAL] Could not initialize TCP worker contexts\n");
            return 1;
        }

        // 5. Start stats logger
        g_logger.init(cfg::LOG_FILE);
        printf("[INIT] Stats logger → %s\n", cfg::LOG_FILE);

        printf("╔══════════════════════════════════════════════════════╗\n");
        printf("║  TLDK TCP Server Ready                              ║\n");
        printf("╠══════════════════════════════════════════════════════╣\n");
        printf("║  Listen      : %s:%-25u  ║\n", cfg::SERVER_IP, cfg::SERVER_PORT);
        printf("║  Workers     : %-37u ║\n", (unsigned)g_tcp_workers.size());
        printf("║  TCP Nodelay : %-37s ║\n",
               cfg::TCP_NODELAY_ENABLED ? "yes" : "no");
        printf("║  Bypass      : Full (DPDK + TLDK TCP userspace)     ║\n");
        printf("╚══════════════════════════════════════════════════════╝\n");

        int status = 0;
        for (size_t i = 1; i < g_tcp_workers.size(); i++) {
            int rc = rte_eal_remote_launch(tcp_worker_main,
                                           &g_tcp_workers[i],
                                           g_tcp_workers[i].lcore_id);
            if (rc != 0) {
                fprintf(stderr,
                        "[FATAL] Failed to launch TCP worker %zu on lcore %u (rc=%d)\n",
                        i, g_tcp_workers[i].lcore_id, rc);
                tldk::g_stop.store(true, std::memory_order_relaxed);
                status = 1;
                break;
            }
        }

        if (status == 0) {
            status = tcp_worker_main(&g_tcp_workers[0]);
        }

        tldk::g_stop.store(true, std::memory_order_relaxed);
        for (size_t i = 1; i < g_tcp_workers.size(); i++) {
            int rc = rte_eal_wait_lcore(g_tcp_workers[i].lcore_id);
            if (rc != 0 && status == 0) {
                status = 1;
            }
        }

        // Cleanup (TCP)
        printf("\n[SHUTDOWN] Cleaning up...\n");
        size_t total_clients = 0;
        for (const auto& worker : g_tcp_workers) {
            total_clients += worker.clients.size();
        }
        printf("[SHUTDOWN] Clients: %zu, Data packets: %lu, Handshakes: %lu\n",
               total_clients,
               (unsigned long)g_data_count.load(std::memory_order_relaxed),
               (unsigned long)g_hs_count.load(std::memory_order_relaxed));

        g_logger.close();
        crypto_offload::shutdown();

        destroy_tcp_workers();

        if (status != 0) {
            return status;
        }
    }

    return 0;
}
