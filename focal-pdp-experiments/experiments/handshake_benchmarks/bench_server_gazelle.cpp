// ═══════════════════════════════════════════════════════════════════════════
//  PQC Handshake Benchmark Server — Gazelle (lwIP + DPDK) via LD_PRELOAD
//
//  Serves repeated handshakes on a persistent TCP connection for the
//  Gazelle handshake benchmark client.  Uses standard POSIX sockets;
//  Gazelle kernel bypass is activated via LD_PRELOAD at runtime.
//
//  Build:  make bench_server_gazelle
//  Run:    sudo LD_PRELOAD=/usr/lib64/liblstack.so
//          LSTACK_CONF_FILE=../gazelle/lstack.conf
//          ./bench_server_gazelle
// ═══════════════════════════════════════════════════════════════════════════

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#include <map>
#include <thread>
#include <vector>
#include <atomic>
#include <stdexcept>

#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <csignal>

#include "../gazelle/benchmark_socket_io.hpp"
#include "../default_sockets/config.hpp"
#include "../default_sockets/crypto.hpp"
#include "../default_sockets/protocol.hpp"
#include "bench_common.hpp"
#include "../../common/crypto_offload.hpp"

static std::atomic<bool> g_stop{false};
static std::atomic<uint64_t> g_handshakes{0};
static bench::BenchConfig g_bench;

static void signal_handler(int) {
    g_stop.store(true, std::memory_order_relaxed);
}

static bool do_handshake(int conn_fd,
                         gazbench::StreamBuffer& stream,
                         crypto::DilithiumSig& signer,
                         const crypto::Bytes& lt_pk,
                         const crypto::Bytes& lt_sk) {
    crypto::Bytes ch_raw = gazbench::recv_message(conn_fd, stream);
    nlohmann::json ch = nlohmann::json::parse(std::string(ch_raw.begin(), ch_raw.end()));

    if (ch.value("msg_type", "") != "CLIENT_HELLO") {
        return false;
    }

    std::string version      = ch.value("version", "1");
    std::string alg_suite_id = ch.value("alg_suite_id", "");
    crypto::Bytes client_nonce  = crypto::from_hex(ch.value("client_nonce", ""));
    crypto::Bytes client_kem_pk = crypto::from_hex(ch.value("client_kem_pk", ""));
    crypto::Bytes client_cert   = crypto::from_hex(ch.value("client_cert", ""));
    crypto::Bytes sig_c1        = crypto::from_hex(ch.value("sig_c1", ""));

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

    crypto::DilithiumSig verifier(g_bench.sig_algorithm);
    bool ch_ok = crypto_offload::offload([&]{ return verifier.verify(client_cert, h1, sig_c1); });
    if (!ch_ok) {
        return false;
    }

    crypto::KyberKEM kem(g_bench.kem_algorithm);
    auto kp_s = crypto_offload::offload([&]{ return kem.gen_keypair(); });
    auto server_nonce = crypto::random_bytes(32);

    crypto::Bytes h2_input;
    {
        auto prefix = crypto::to_bytes("S-hello||");
        auto ver    = crypto::to_bytes(version);
        auto suite  = crypto::to_bytes(g_bench.algorithm_suite_id);
        h2_input.insert(h2_input.end(), prefix.begin(), prefix.end());
        h2_input.insert(h2_input.end(), ver.begin(), ver.end());
        h2_input.insert(h2_input.end(), suite.begin(), suite.end());
        h2_input.insert(h2_input.end(), server_nonce.begin(), server_nonce.end());
        h2_input.insert(h2_input.end(), kp_s.pk.begin(), kp_s.pk.end());
        h2_input.insert(h2_input.end(), ch_raw.begin(), ch_raw.end());
    }
    crypto::Bytes h2 = crypto::shake256(h2_input, 64);
    crypto::Bytes sig_s1 = crypto_offload::offload([&]{ return signer.sign(lt_sk, h2); });

    std::map<std::string, std::string> sh_map;
    sh_map["msg_type"]      = "SERVER_HELLO";
    sh_map["version"]       = version;
    sh_map["alg_suite_id"]  = g_bench.algorithm_suite_id;
    sh_map["server_id"]     = "bench-gazelle-server";
    sh_map["server_nonce"]  = crypto::to_hex(server_nonce);
    sh_map["server_kem_pk"] = crypto::to_hex(kp_s.pk);
    sh_map["server_cert"]   = crypto::to_hex(lt_pk);
    sh_map["sig_s1"]        = crypto::to_hex(sig_s1);

    crypto::Bytes sh_serialized = proto::canonical_serialize(sh_map);
    gazbench::send_message(conn_fd, sh_serialized);

    crypto::Bytes transcript = ch_raw;
    transcript.insert(transcript.end(), sh_serialized.begin(), sh_serialized.end());

    crypto::Bytes ckem_raw = gazbench::recv_message(conn_fd, stream);
    nlohmann::json ckem = nlohmann::json::parse(std::string(ckem_raw.begin(), ckem_raw.end()));
    if (ckem.value("msg_type", "") != "CLIENT_KEM") {
        return false;
    }

    crypto::Bytes ct_c   = crypto::from_hex(ckem.value("ct_c", ""));
    crypto::Bytes sig_c2 = crypto::from_hex(ckem.value("sig_c2", ""));

    crypto::Bytes h3_input;
    {
        auto prefix = crypto::to_bytes("C-kem||");
        h3_input.insert(h3_input.end(), prefix.begin(), prefix.end());
        h3_input.insert(h3_input.end(), ct_c.begin(), ct_c.end());
        h3_input.insert(h3_input.end(), transcript.begin(), transcript.end());
    }
    crypto::Bytes h3 = crypto::shake256(h3_input, 64);
    bool ck_ok = crypto_offload::offload([&]{ return verifier.verify(client_cert, h3, sig_c2); });
    if (!ck_ok) {
        return false;
    }

    crypto::Bytes ss_c = crypto_offload::offload([&]{ return kem.decapsulate(ct_c, kp_s.sk); });
    (void)ss_c;

    auto encap_res = crypto_offload::offload([&]{ return kem.encapsulate(client_kem_pk); });
    auto ct_s = encap_res.ct;
    auto ss_s = encap_res.ss;
    (void)ss_s;

    crypto::Bytes transcript_before_skem = transcript;
    transcript_before_skem.insert(transcript_before_skem.end(), ckem_raw.begin(), ckem_raw.end());

    crypto::Bytes h4_input;
    {
        auto prefix = crypto::to_bytes("S-kem||");
        h4_input.insert(h4_input.end(), prefix.begin(), prefix.end());
        h4_input.insert(h4_input.end(), ct_s.begin(), ct_s.end());
        h4_input.insert(h4_input.end(), transcript_before_skem.begin(), transcript_before_skem.end());
    }
    crypto::Bytes h4 = crypto::shake256(h4_input, 64);
    crypto::Bytes sig_s2 = crypto_offload::offload([&]{ return signer.sign(lt_sk, h4); });

    std::map<std::string, std::string> sk_map;
    sk_map["msg_type"] = "SERVER_KEM";
    sk_map["ct_s"] = crypto::to_hex(ct_s);
    sk_map["sig_s2"] = crypto::to_hex(sig_s2);

    crypto::Bytes sk_serialized = proto::canonical_serialize(sk_map);
    gazbench::send_message(conn_fd, sk_serialized);

    return true;
}

static void handle_client(int conn_fd,
                          crypto::DilithiumSig& signer,
                          const crypto::Bytes& lt_pk,
                          const crypto::Bytes& lt_sk) {
    gazbench::StreamBuffer stream;
    while (!g_stop.load(std::memory_order_relaxed)) {
        try {
            if (!do_handshake(conn_fd, stream, signer, lt_pk, lt_sk)) {
                break;
            }
            uint64_t c = g_handshakes.fetch_add(1, std::memory_order_relaxed) + 1;
            if ((c % 10) == 0) {
                printf("[HS] completed: %lu\n", (unsigned long)c);
            }
        } catch (const std::exception& ex) {
            fprintf(stderr, "[bench_server_gazelle] client fd=%d error: %s\n", conn_fd, ex.what());
            break;
        }
    }
    close(conn_fd);
}

int main(int argc, char** argv) {
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);

    crypto_offload::parse_args(argc, argv);

    g_bench = bench::config_from_env();

    printf("[bench_server_gazelle] Gazelle (lwIP + DPDK) PQC handshake server\n");

    const char* ld_preload = std::getenv("LD_PRELOAD");
    if (ld_preload) {
        printf("[bench_server_gazelle] LD_PRELOAD: %s\n", ld_preload);
    } else {
        printf("[bench_server_gazelle] WARNING: LD_PRELOAD not set — running with kernel sockets\n");
    }

    crypto::DilithiumSig signer(g_bench.sig_algorithm);
    auto kp = crypto_offload::offload([&]{ return signer.gen_keypair(); });
    auto lt_pk = kp.pk;
    auto lt_sk = kp.sk;

    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        perror("socket");
        return 1;
    }

    int one = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(listen_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(cfg::DEFAULT_PORT);
    addr.sin_addr.s_addr = inet_addr(cfg::DEFAULT_IP);

    if (bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        perror("bind");
        close(listen_fd);
        return 1;
    }

    if (listen(listen_fd, 128) < 0) {
        perror("listen");
        close(listen_fd);
        return 1;
    }

    printf("[bench_server_gazelle] listening on %s:%u\n", cfg::DEFAULT_IP, cfg::DEFAULT_PORT);
    printf("[bench_server_gazelle] KEM=%s SIG=%s Suite=%s\n",
        g_bench.kem_algorithm.c_str(),
        g_bench.sig_algorithm.c_str(),
        g_bench.algorithm_suite_id.c_str());

    while (!g_stop.load(std::memory_order_relaxed)) {
        sockaddr_in caddr{};
        socklen_t clen = sizeof(caddr);
        int cfd = accept(listen_fd, reinterpret_cast<sockaddr*>(&caddr), &clen);
        if (cfd < 0) {
            if (g_stop.load(std::memory_order_relaxed)) break;
            continue;
        }

        char client_ip[INET_ADDRSTRLEN] = {0};
        const char* ip_text = inet_ntop(AF_INET, &caddr.sin_addr, client_ip, sizeof(client_ip));
        printf("[bench_server_gazelle] accepted fd=%d from %s:%u\n",
               cfd,
               ip_text ? ip_text : "?",
               (unsigned)ntohs(caddr.sin_port));

         gazbench::tune_socket(cfd);

        // Keep Gazelle-managed sockets on the accept thread. Passing accepted
        // lwIP sockets into a fresh std::thread has been unreliable here and
        // manifests as immediate ENOTCONN on the peer's first send/recv.
        handle_client(cfd, signer, lt_pk, lt_sk);
    }

    close(listen_fd);
    crypto_offload::shutdown();
    printf("[bench_server_gazelle] total handshakes: %lu\n", (unsigned long)g_handshakes.load());
    return 0;
}
