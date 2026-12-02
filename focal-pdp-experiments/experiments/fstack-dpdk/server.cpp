// ═══════════════════════════════════════════════════════════════════════════
//  PQC F-Stack + DPDK Server — userspace TCP with kernel bypass
//
//  Uses F-Stack's FreeBSD TCP stack running on DPDK for full kernel
//  bypass with real TCP semantics.  No manual fragmentation needed —
//  TCP handles segmentation of large PQC handshake messages natively.
//
//  Build:  make server
//  Run:    sudo ./server --conf config.ini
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
#include <fstream>
#include <unistd.h>

#include "config.hpp"
#include "crypto.hpp"
#include "protocol.hpp"
#include "fstack_transport.hpp"
#include "../../common/crypto_offload.hpp"

// ═══════════════════════════════════════════════════════════════════════════
//  Session state
// ═══════════════════════════════════════════════════════════════════════════

// Handshake state per client (during 4-message PQC handshake)
struct HandshakeCtx {
    int     phase = 0;     // 0=waiting ClientHello, 1=waiting ClientKEM

    // Saved from ClientHello processing
    crypto::Bytes ch_serialized;
    crypto::Bytes server_kem_pk;
    crypto::Bytes server_kem_sk;
    crypto::Bytes server_nonce;
    crypto::Bytes client_kem_pk;
    crypto::Bytes client_cert;
    crypto::Bytes sh_serialized;
    crypto::Bytes transcript;    // CH||SH accumulated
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

// Per-client connection state
struct ClientConn {
    int                  fd = -1;
    proto::StreamBuffer  sbuf;
    bool                 handshake_done = false;
    HandshakeCtx         hs;
    Session              sess;
};

// ═══════════════════════════════════════════════════════════════════════════
//  Globals
// ═══════════════════════════════════════════════════════════════════════════

static crypto::Bytes           g_lt_pk;
static crypto::Bytes           g_lt_sk;
static std::string             g_server_id;

static int g_listen_fd = -1;
static int g_epoll_fd  = -1;

static std::map<int, ClientConn> g_clients;   // fd → client state

static uint64_t g_data_count = 0;
static uint64_t g_hs_count   = 0;
static bool g_crypto_enabled = true;
static bool g_small_response = false;
static bool g_multi_core = false;
static int  g_multi_core_threads = 12;
static int  g_worker_id = 0;
static std::string g_log_file = cfg::LOG_FILE;

static fstack::StatsLogger g_logger;

static std::string make_worker_log_path(const std::string& base_path, int worker_id) {
    if (worker_id <= 0) return base_path;

    const std::string suffix = ".worker" + std::to_string(worker_id);
    size_t dot = base_path.rfind('.');
    if (dot == std::string::npos) {
        return base_path + suffix;
    }
    return base_path.substr(0, dot) + suffix + base_path.substr(dot);
}

static std::string resolve_log_file() {
    const char* env_path = std::getenv("PQC_LOG_FILE");
    if (env_path && *env_path) {
        return env_path;
    }
    return make_worker_log_path(cfg::LOG_FILE, g_worker_id);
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

// ═══════════════════════════════════════════════════════════════════════════
//  Handshake: process CLIENT_HELLO
// ═══════════════════════════════════════════════════════════════════════════

static bool handle_client_hello(ClientConn& cc, const crypto::Bytes& raw) {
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
        printf("[HS] ClientHello signature verification FAILED (fd=%d)\n", cc.fd);
        return false;
    }
    // printf("[HS] ClientHello verified ✓ from %s (fd=%d)\n", client_id.c_str(), cc.fd);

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
    cc.hs.phase = 1;  // Now expecting CLIENT_KEM

    // Send ServerHello (TCP handles segmentation — no manual fragmentation!)
    if (!fstack::send_message(cc.fd, sh_serialized)) {
        printf("[HS] Failed to send ServerHello (fd=%d)\n", cc.fd);
        return false;
    }

    printf("[HS] Sent ServerHello (%zu bytes) to fd=%d\n",
           sh_serialized.size(), cc.fd);
    return true;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Handshake: process CLIENT_KEM
// ═══════════════════════════════════════════════════════════════════════════

static bool handle_client_kem(ClientConn& cc, const crypto::Bytes& raw) {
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
        printf("[HS] ClientKEM signature verification FAILED (fd=%d)\n", cc.fd);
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

    // Send ServerKEM
    if (!fstack::send_message(cc.fd, skem_serialized)) {
        printf("[HS] Failed to send ServerKEM (fd=%d)\n", cc.fd);
        return false;
    }

    cc.handshake_done = true;
    g_hs_count++;
    fstack::g_stats.handshakes = g_hs_count;

    printf("╔══════════════════════════════════════════════════════╗\n");
    printf("║  PQC Handshake COMPLETE (fd=%d)%-21s║\n", cc.fd, "");
    printf("║  Kyber768     : dual-encapsulation ✓                ║\n");
    printf("║  Dilithium3   : 4 signatures verified ✓             ║\n");
    printf("║  Transport    : F-Stack TCP (DPDK kernel bypass) ✓  ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n");

    return true;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Data handler (post-handshake encrypted request-response)
// ═══════════════════════════════════════════════════════════════════════════

static void handle_data(ClientConn& cc, const crypto::Bytes& raw) {
    proto::DataMessage req_msg;
    if (!proto::parse_data_message(raw, req_msg)) return;
    if (req_msg.encrypted != g_crypto_enabled) return;

    int64_t seq = (int64_t)req_msg.seq;

    // Skip old packets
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
            printf("[DATA] AES-GCM decrypt FAILED seq=%ld fd=%d\n", (long)seq, cc.fd);
            return;
        }
    } else {
        if (req_msg.payload.empty()) return;
        pt_len = (int)req_msg.payload.size();
    }

    cc.sess.recv_seq = seq;

    // Reuse response payload buffer (initialize once per session size)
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

    if (!fstack::send_message(cc.fd, resp_bytes)) {
        // Send buffer full — response dropped.  The client will
        // eventually time out or re-send.  Return so ff_run() can
        // drain the TCP send buffer before we attempt more sends.
        return;
    }

    cc.sess.send_seq++;
    g_data_count++;

    if ((g_data_count & 0xFFFF) == 0) {
        printf("[DATA] Processed %lu data packets, %lu handshakes, %zu clients\n",
               (unsigned long)g_data_count, (unsigned long)g_hs_count,
               g_clients.size());
    }
}

// ═══════════════════════════════════════════════════════════════════════════
//  Client message dispatch
// ═══════════════════════════════════════════════════════════════════════════

static void process_client_data(ClientConn& cc) {
    crypto::Bytes msg;
    while (fstack::try_recv_message(cc.fd, cc.sbuf, msg)) {
        fstack::g_stats.rx_messages++;

        if (!cc.handshake_done) {
            // In handshake phase
            nlohmann::json probe;
            try {
                probe = nlohmann::json::parse(std::string(msg.begin(), msg.end()));
            } catch (...) {
                printf("[HS] Failed to parse handshake message (fd=%d)\n", cc.fd);
                continue;
            }

            std::string msg_type = probe.value("msg_type", "");
            if (msg_type == "CLIENT_HELLO" && cc.hs.phase == 0) {
                if (!handle_client_hello(cc, msg)) {
                    // Handshake failed — will be cleaned up
                    return;
                }
            } else if (msg_type == "CLIENT_KEM" && cc.hs.phase == 1) {
                if (!handle_client_kem(cc, msg)) {
                    return;
                }
            } else {
                printf("[HS] Unexpected msg_type '%s' in phase %d (fd=%d)\n",
                       msg_type.c_str(), cc.hs.phase, cc.fd);
            }
        } else {
            // Data phase
            handle_data(cc, msg);
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════
//  F-Stack event loop callback
// ═══════════════════════════════════════════════════════════════════════════

static int server_loop(void* /*arg*/) {
    // We use a large event array for high connection counts
    struct epoll_event events[512];

    int nev = ff_epoll_wait(g_epoll_fd, events, 512, 0);

    for (int i = 0; i < nev; i++) {
        int fd = events[i].data.fd;

        if (fd == g_listen_fd) {
            // Accept new connections
            while (true) {
                struct sockaddr_in caddr{};
                socklen_t clen = sizeof(caddr);
                int cfd = ff_accept(g_listen_fd, (struct linux_sockaddr*)&caddr, &clen);
                if (cfd < 0) break;

                fstack::tune_socket(cfd);

                // Register with epoll
                struct epoll_event ev{};
                ev.data.fd = cfd;
                ev.events = EPOLLIN | EPOLLET;  // Edge-triggered for performance
                ff_epoll_ctl(g_epoll_fd, EPOLL_CTL_ADD, cfd, &ev);

                // Create client state
                ClientConn cc;
                cc.fd = cfd;
                cc.handshake_done = !g_crypto_enabled;
                g_clients[cfd] = std::move(cc);

                char ip_str[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &caddr.sin_addr, ip_str, sizeof(ip_str));
                printf("[CONN] Accepted client fd=%d from %s:%u\n",
                       cfd, ip_str, ntohs(caddr.sin_port));
            }
        } else if (events[i].events & EPOLLIN) {
            // Data available on client socket
            auto it = g_clients.find(fd);
            if (it == g_clients.end()) continue;

            process_client_data(it->second);
        }

        if (events[i].events & (EPOLLERR | EPOLLHUP)) {
            // Client disconnected or error
            printf("[CONN] Client fd=%d disconnected\n", fd);
            ff_epoll_ctl(g_epoll_fd, EPOLL_CTL_DEL, fd, nullptr);
            ff_close(fd);
            g_clients.erase(fd);
        }
    }

    // Periodic stats logging
    g_logger.tick();

    // Periodic DPDK port stats (every ~10s) for diagnostics
    {
        static auto last_dpdk_print = std::chrono::steady_clock::now();
        auto now = std::chrono::steady_clock::now();
        if (std::chrono::duration<double>(now - last_dpdk_print).count() >= 10.0) {
            fstack::print_dpdk_stats();
            last_dpdk_print = now;
        }
    }

    return 0;
}

// ═══════════════════════════════════════════════════════════════════════════
//  main
// ═══════════════════════════════════════════════════════════════════════════

int main(int argc, char** argv) {
    srand((unsigned)time(nullptr));

    printf("╔══════════════════════════════════════════════════════╗\n");
    printf("║  PQC F-Stack + DPDK Server (C++)                    ║\n");
    printf("║  Transport: FreeBSD TCP over DPDK (full bypass)     ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n");

    signal(SIGINT,  fstack::signal_handler);
    signal(SIGTERM, fstack::signal_handler);

    std::vector<char*> ff_argv;
    ff_argv.reserve((size_t)argc + 4);
    ff_argv.push_back(argv[0]);

    std::string conf_path = "config.ini";

    for (int i = 1; i < argc; i++) {
        const std::string arg = argv[i];
        if (arg == "--conf") {
            if (i + 1 >= argc) {
                fprintf(stderr, "[FATAL] --conf requires a value\n");
                return 1;
            }
            conf_path = argv[++i];
            continue;
        }
        if (arg.rfind("--conf=", 0) == 0) {
            conf_path = arg.substr(7);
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
        if (arg == "--worker-id" && i + 1 < argc) {
            g_worker_id = std::atoi(argv[++i]);
            continue;
        }
        if (arg.rfind("--worker-id=", 0) == 0) {
            g_worker_id = std::atoi(arg.c_str() + 12);
            continue;
        }
        ff_argv.push_back(argv[i]);
    }

    const std::string effective_conf_path = conf_path;
    ff_argv.push_back((char*)"--conf");
    ff_argv.push_back((char*)effective_conf_path.c_str());

    int ff_argc = (int)ff_argv.size();
    ff_argv.push_back(nullptr); // Ensure null-terminated for getopt
    g_log_file = resolve_log_file();
    printf("[INIT] Worker ID: %d\n", g_worker_id);
    printf("[INIT] Crypto: %s\n", g_crypto_enabled ? "enabled" : "disabled");
    printf("[INIT] Small response: %s\n", g_small_response ? "yes (16B)" : "no (echo size)");
    if (g_multi_core) {
        g_multi_core_threads = enable_multi_core_crypto(g_multi_core_threads);
        printf("[INIT] Multi-core: enabled (%d total cores, crypto workers=%d)\n",
               g_multi_core_threads,
               g_multi_core_threads > 1 ? g_multi_core_threads - 1 : 0);
    } else {
        printf("[INIT] Multi-core: disabled (conf=%s)\n", effective_conf_path.c_str());
    }
    if (!g_multi_core) {
        crypto_offload::parse_args(argc, argv);
    }
    printf("[INIT] Crypto offload: %s\n", crypto_offload::is_enabled() ? "enabled" : "disabled (inline)");

    // 1. Init F-Stack (which initializes DPDK internally)
    printf("[INIT] Initializing F-Stack (DPDK + FreeBSD TCP)...\n");
    int ret = ff_init(ff_argc, ff_argv.data());
    if (ret < 0) {
        fprintf(stderr, "[FATAL] ff_init failed (ret=%d)\n", ret);
        return 1;
    }

    // 2. Generate long-term Dilithium keypair
    printf("[INIT] Generating Dilithium3 long-term keypair...\n");
    auto kp = local_signer().gen_keypair();
    g_lt_pk = kp.pk;
    g_lt_sk = kp.sk;
    printf("[INIT] Long-term PK size: %zu bytes\n", g_lt_pk.size());

    g_server_id = "fstack-dpdk-server-" + crypto::to_hex(crypto::random_bytes(4));
    if (g_worker_id > 0) {
        g_server_id += "-w" + std::to_string(g_worker_id);
    }
    printf("[INIT] Server ID: %s\n", g_server_id.c_str());

    // 2b. Optional static ARP for client (disabled by default).
    // Dynamic ARP is safer when client MAC can vary across test hosts.
    const char* static_arp_env = std::getenv("FSTACK_STATIC_ARP");
    bool use_static_arp = static_arp_env && std::string(static_arp_env) == "1";
    if (use_static_arp) {
        printf("[ARP] Adding static ARP for client %s...\n", cfg::CLIENT_IP);
        fstack::add_static_arp(cfg::CLIENT_IP, cfg::CLIENT_MAC);
    } else {
        printf("[ARP] Static ARP disabled (set FSTACK_STATIC_ARP=1 to enable)\n");
    }
    fstack::print_dpdk_stats();

    // 3. Create listening socket
    g_listen_fd = fstack::create_listen_socket(cfg::SERVER_IP, cfg::SERVER_PORT);
    if (g_listen_fd < 0) {
        fprintf(stderr, "[FATAL] Could not create listen socket\n");
        return 1;
    }

    // 4. Create epoll instance
    g_epoll_fd = ff_epoll_create(1024);
    if (g_epoll_fd < 0) {
        fprintf(stderr, "[FATAL] ff_epoll_create failed\n");
        return 1;
    }

    // Register listen socket with epoll
    struct epoll_event ev{};
    ev.data.fd = g_listen_fd;
    ev.events = EPOLLIN;
    ff_epoll_ctl(g_epoll_fd, EPOLL_CTL_ADD, g_listen_fd, &ev);

    // 5. Start stats logger
    g_logger.init(g_log_file);
    printf("[INIT] Stats logger → %s\n", g_log_file.c_str());

    printf("╔══════════════════════════════════════════════════════╗\n");
    printf("║  F-Stack TCP Server Ready                           ║\n");
    printf("╠══════════════════════════════════════════════════════╣\n");
    printf("║  Listen      : %s:%-25u  ║\n", cfg::SERVER_IP, cfg::SERVER_PORT);
    printf("║  TCP Nodelay : %-37s ║\n",
           cfg::TCP_NODELAY_ENABLED ? "yes" : "no");
    printf("║  Send buffer : %-32d KB  ║\n", cfg::SNDBUF_SIZE / 1024);
    printf("║  Recv buffer : %-32d KB  ║\n", cfg::RCVBUF_SIZE / 1024);
    printf("║  Bypass      : Full (DPDK + FreeBSD TCP userspace)  ║\n");
    printf("╚══════════════════════════════════════════════════════╝\n");

    // 6. Enter F-Stack event loop (never returns)
    //    ff_run() calls server_loop() on every iteration of the DPDK
    //    poll loop.  This is where all networking happens.
    ff_run(server_loop, nullptr);

    // Cleanup (reached on signal)
    printf("\n[SHUTDOWN] Cleaning up...\n");
    printf("[SHUTDOWN] Sessions: %zu, Data packets: %lu, Handshakes: %lu\n",
           g_clients.size(), (unsigned long)g_data_count,
           (unsigned long)g_hs_count);

    g_logger.close();
    crypto_offload::shutdown();

    for (auto& [fd, cc] : g_clients) {
        ff_close(fd);
    }
    ff_close(g_listen_fd);

    return 0;
}
