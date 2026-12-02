// ═══════════════════════════════════════════════════════════════════════════
//  PQC Handshake Benchmark — Gazelle (lwIP + DPDK) via LD_PRELOAD
//
//  Benchmarks the PQC handshake (client side) using standard POSIX TCP
//  sockets.  At runtime, Gazelle intercepts socket calls via LD_PRELOAD
//  and routes them through a lwIP TCP/IP stack running on DPDK —
//  full kernel bypass with zero code changes.
//
//  Build:  make handshake_bench_gazelle
//  Run:    sudo LD_PRELOAD=/usr/lib64/liblstack.so
//          LSTACK_CONF_FILE=../gazelle/lstack_client.conf
//          ./handshake_bench_gazelle --ip 10.10.0.2 --port 5020 -n 100
// ═══════════════════════════════════════════════════════════════════════════

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cmath>
#include <ctime>
#include <string>
#include <vector>
#include <map>
#include <algorithm>
#include <numeric>
#include <chrono>
#include <stdexcept>
#include <fstream>
#include <getopt.h>

#include <sys/socket.h>
#include <sys/resource.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <linux/perf_event.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>

// Gazelle uses standard POSIX sockets — same wire protocol as default_sockets.
// We use default_sockets headers for blocking send/recv helpers.
#include "../gazelle/benchmark_socket_io.hpp"
#include "../default_sockets/crypto.hpp"
#include "../default_sockets/protocol.hpp"
#include "bench_common.hpp"
#include "../../common/crypto_offload.hpp"

// ═══════════════════════════════════════════════════════════════════════════
//  Constants
// ═══════════════════════════════════════════════════════════════════════════

static int  g_timeout_sec = 10;
static bool g_verbose     = false;

using bench::HandshakeResult;
using bench::CycleCounter;
using bench::PerfSnapshot;
using bench::now_ms;

static CycleCounter g_cycles;

// ═══════════════════════════════════════════════════════════════════════════
//  TCP helpers (standard POSIX — Gazelle intercepts at runtime)
// ═══════════════════════════════════════════════════════════════════════════

static int connect_with_timeout(const std::string& ip, uint16_t port,
                                int timeout_sec) {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0)
        throw std::runtime_error(std::string("socket(): ") + strerror(errno));

    int nodelay = 1;
    setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));

    struct sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(port);
    if (inet_pton(AF_INET, ip.c_str(), &addr.sin_addr) != 1) {
        ::close(sock);
        throw std::runtime_error("Invalid IP: " + ip);
    }

    // Blocking connect. Under gazelle (lwIP) a NON-blocking connect +
    // poll(POLLOUT) can report the socket writable BEFORE the TCP 3-way
    // handshake completes, so the first recv then fails with ENOTCONN
    // ("Transport endpoint is not connected"). A blocking connect waits for
    // tcp_connected (or a real error) and is reliable across gazelle and the
    // kernel -- it matches what the message-timing gazelle client already does.
    // SO_SNDTIMEO bounds the attempt (best effort) so a dead path fails rather
    // than hanging on SYN retransmits.
    struct timeval tv;
    tv.tv_sec  = timeout_sec;
    tv.tv_usec = 0;
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(sock, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0) {
        int e = errno;
        ::close(sock);
        throw std::runtime_error(std::string("connect(): ") + strerror(e));
    }

    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeout_sec);
    while (std::chrono::steady_clock::now() < deadline) {
        struct sockaddr_in peer_addr = {};
        socklen_t peer_len = sizeof(peer_addr);
        if (getpeername(sock, reinterpret_cast<struct sockaddr*>(&peer_addr), &peer_len) == 0) {
            break;
        }

        int peer_errno = errno;
        int sockerr = 0;
        socklen_t slen = sizeof(sockerr);
        if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &sockerr, &slen) == 0 && sockerr != 0) {
            ::close(sock);
            throw std::runtime_error(std::string("connect() failed: ") + strerror(sockerr));
        }
        if (peer_errno != ENOTCONN && peer_errno != EINVAL) {
            ::close(sock);
            throw std::runtime_error(std::string("getpeername(): ") + strerror(peer_errno));
        }

        struct pollfd pfd = {sock, POLLOUT | POLLERR | POLLHUP, 0};
        int pr = poll(&pfd, 1, 50);
        if (pr < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            ::close(sock);
            throw std::runtime_error(std::string("poll(): ") + strerror(e));
        }
    }

    struct sockaddr_in peer_addr = {};
    socklen_t peer_len = sizeof(peer_addr);
    if (getpeername(sock, reinterpret_cast<struct sockaddr*>(&peer_addr), &peer_len) != 0) {
        int e = errno;
        ::close(sock);
        throw std::runtime_error(std::string("connect() not established: ") + strerror(e));
    }

    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    return sock;
}

static PerfSnapshot take_snapshot() {
    return bench::take_snapshot(g_cycles);
}

// ═══════════════════════════════════════════════════════════════════════════
//  Single Handshake (on an already-connected socket)
// ═══════════════════════════════════════════════════════════════════════════

static HandshakeResult run_handshake(int sock,
                                     gazbench::StreamBuffer& stream,
                                     const std::string& client_id,
                                     const std::string& mode,
                                     const bench::BenchConfig& bcfg) {
    HandshakeResult r = {};
    r.mode = mode;

    PerfSnapshot snap_start = take_snapshot();

    if (g_verbose) fprintf(stderr, "  [%s] crypto init...\n", client_id.c_str());

    // ── Crypto init ──────────────────────────────────────────────────
    uint64_t c0 = g_cycles.read();
    double   t0 = now_ms();

    crypto::KyberKEM    kem(bcfg.kem_algorithm);
    crypto::DilithiumSig signer(bcfg.sig_algorithm);
    auto lt_kp = crypto_offload::offload([&]{ return signer.gen_keypair(); });
    crypto::Bytes lt_pk = lt_kp.pk;
    crypto::Bytes lt_sk = lt_kp.sk;

    r.crypto_init_ms  = now_ms() - t0;
    r.crypto_init_cyc = g_cycles.read() - c0;

    r.tcp_connect_ms  = 0;
    r.tcp_connect_cyc = 0;

    // ── KEM keygen ───────────────────────────────────────────────────
    c0 = g_cycles.read();
    t0 = now_ms();

    auto kem_kp       = crypto_offload::offload([&]{ return kem.gen_keypair(); });
    auto client_kem_pk = kem_kp.pk;
    auto client_kem_sk = kem_kp.sk;

    r.kem_keygen_ms  = now_ms() - t0;
    r.kem_keygen_cyc = g_cycles.read() - c0;

    crypto::Bytes client_nonce = crypto::random_bytes(32);

    // ── ClientHello sign ─────────────────────────────────────────────
    c0 = g_cycles.read();
    t0 = now_ms();

    crypto::Bytes h1_input;
    {
        auto prefix = crypto::to_bytes("C-hello||");
        auto ver    = crypto::to_bytes("1");
        auto suite  = crypto::to_bytes(bcfg.algorithm_suite_id);
        h1_input.insert(h1_input.end(), prefix.begin(), prefix.end());
        h1_input.insert(h1_input.end(), ver.begin(), ver.end());
        h1_input.insert(h1_input.end(), suite.begin(), suite.end());
        h1_input.insert(h1_input.end(), client_nonce.begin(), client_nonce.end());
        h1_input.insert(h1_input.end(), client_kem_pk.begin(), client_kem_pk.end());
        h1_input.insert(h1_input.end(), lt_pk.begin(), lt_pk.end());
    }
    crypto::Bytes h1 = crypto::shake256(h1_input, 64);
    crypto::Bytes sig_c1 = crypto_offload::offload([&]{ return signer.sign(lt_sk, h1); });

    std::map<std::string, std::string> ch_map;
    ch_map["msg_type"]      = "CLIENT_HELLO";
    ch_map["version"]       = "1";
    ch_map["alg_suite_id"]  = bcfg.algorithm_suite_id;
    ch_map["client_id"]     = client_id;
    ch_map["client_nonce"]  = crypto::to_hex(client_nonce);
    ch_map["client_kem_pk"] = crypto::to_hex(client_kem_pk);
    ch_map["client_cert"]   = crypto::to_hex(lt_pk);
    ch_map["sig_c1"]        = crypto::to_hex(sig_c1);

    crypto::Bytes ch_serialized = proto::canonical_serialize(ch_map);

    r.client_hello_sign_ms  = now_ms() - t0;
    r.client_hello_sign_cyc = g_cycles.read() - c0;

    // ── Send ClientHello ─────────────────────────────────────────────
    c0 = g_cycles.read();
    t0 = now_ms();

    gazbench::send_message(sock, ch_serialized);

    r.client_hello_send_ms  = now_ms() - t0;
    r.client_hello_send_cyc = g_cycles.read() - c0;

    if (g_verbose) fprintf(stderr, "  [%s] sent ClientHello (%zu bytes), waiting ServerHello...\n",
                           client_id.c_str(), ch_serialized.size());

    // ── Receive ServerHello ──────────────────────────────────────────
    c0 = g_cycles.read();
    t0 = now_ms();

    crypto::Bytes sh_raw = gazbench::recv_message(sock, stream);

    r.server_hello_recv_ms  = now_ms() - t0;
    r.server_hello_recv_cyc = g_cycles.read() - c0;

    // ── Verify ServerHello ───────────────────────────────────────────
    c0 = g_cycles.read();
    t0 = now_ms();

    nlohmann::json sh = nlohmann::json::parse(
        std::string(sh_raw.begin(), sh_raw.end()));

    crypto::Bytes server_nonce  = crypto::from_hex(sh.value("server_nonce", ""));
    crypto::Bytes server_kem_pk = crypto::from_hex(sh.value("server_kem_pk", ""));
    crypto::Bytes server_cert   = crypto::from_hex(sh.value("server_cert", ""));
    crypto::Bytes sig_s1        = crypto::from_hex(sh.value("sig_s1", ""));

    crypto::Bytes h2_input;
    {
        auto prefix = crypto::to_bytes("S-hello||");
        auto ver    = crypto::to_bytes(sh.value("version", "1"));
        auto suite  = crypto::to_bytes(sh.value("alg_suite_id", ""));
        h2_input.insert(h2_input.end(), prefix.begin(), prefix.end());
        h2_input.insert(h2_input.end(), ver.begin(), ver.end());
        h2_input.insert(h2_input.end(), suite.begin(), suite.end());
        h2_input.insert(h2_input.end(), server_nonce.begin(), server_nonce.end());
        h2_input.insert(h2_input.end(), server_kem_pk.begin(), server_kem_pk.end());
        h2_input.insert(h2_input.end(), ch_serialized.begin(), ch_serialized.end());
    }
    crypto::Bytes h2 = crypto::shake256(h2_input, 64);

    crypto::DilithiumSig verifier(bcfg.sig_algorithm);
    bool sh_ok = crypto_offload::offload([&]{ return verifier.verify(server_cert, h2, sig_s1); });
    if (!sh_ok)
        throw std::runtime_error("Server signature on ServerHello INVALID");

    r.server_hello_verify_ms  = now_ms() - t0;
    r.server_hello_verify_cyc = g_cycles.read() - c0;

    crypto::Bytes transcript = ch_serialized;
    transcript.insert(transcript.end(), sh_raw.begin(), sh_raw.end());

    // ── Client KEM encapsulation ─────────────────────────────────────
    c0 = g_cycles.read();
    t0 = now_ms();

    auto encap_res = crypto_offload::offload([&]{ return kem.encapsulate(server_kem_pk); });
    auto ct_c = encap_res.ct;
    auto ss_C = encap_res.ss;

    r.client_kem_encap_ms  = now_ms() - t0;
    r.client_kem_encap_cyc = g_cycles.read() - c0;

    // ── ClientKEM sign ───────────────────────────────────────────────
    c0 = g_cycles.read();
    t0 = now_ms();

    crypto::Bytes h3_input;
    {
        auto prefix = crypto::to_bytes("C-kem||");
        h3_input.insert(h3_input.end(), prefix.begin(), prefix.end());
        h3_input.insert(h3_input.end(), ct_c.begin(), ct_c.end());
        h3_input.insert(h3_input.end(), transcript.begin(), transcript.end());
    }
    crypto::Bytes h3 = crypto::shake256(h3_input, 64);
    crypto::Bytes sig_c2 = crypto_offload::offload([&]{ return signer.sign(lt_sk, h3); });

    std::map<std::string, std::string> ckem_map;
    ckem_map["msg_type"] = "CLIENT_KEM";
    ckem_map["ct_c"]     = crypto::to_hex(ct_c);
    ckem_map["sig_c2"]   = crypto::to_hex(sig_c2);

    crypto::Bytes ckem_serialized = proto::canonical_serialize(ckem_map);

    r.client_kem_sign_ms  = now_ms() - t0;
    r.client_kem_sign_cyc = g_cycles.read() - c0;

    // ── Send ClientKEM ───────────────────────────────────────────────
    c0 = g_cycles.read();
    t0 = now_ms();

    gazbench::send_message(sock, ckem_serialized);

    r.client_kem_send_ms  = now_ms() - t0;
    r.client_kem_send_cyc = g_cycles.read() - c0;

    if (g_verbose) fprintf(stderr, "  [%s] sent ClientKEM (%zu bytes), waiting ServerKEM...\n",
                           client_id.c_str(), ckem_serialized.size());

    transcript.insert(transcript.end(), ckem_serialized.begin(), ckem_serialized.end());

    // ── Receive ServerKEM ────────────────────────────────────────────
    c0 = g_cycles.read();
    t0 = now_ms();

    crypto::Bytes skem_raw = gazbench::recv_message(sock, stream);

    r.server_kem_recv_ms  = now_ms() - t0;
    r.server_kem_recv_cyc = g_cycles.read() - c0;

    // ── Verify ServerKEM ─────────────────────────────────────────────
    c0 = g_cycles.read();
    t0 = now_ms();

    nlohmann::json sk_j = nlohmann::json::parse(
        std::string(skem_raw.begin(), skem_raw.end()));

    crypto::Bytes ct_s   = crypto::from_hex(sk_j.value("ct_s", ""));
    crypto::Bytes sig_s2 = crypto::from_hex(sk_j.value("sig_s2", ""));

    crypto::Bytes h4_input;
    {
        auto prefix = crypto::to_bytes("S-kem||");
        h4_input.insert(h4_input.end(), prefix.begin(), prefix.end());
        h4_input.insert(h4_input.end(), ct_s.begin(), ct_s.end());
        h4_input.insert(h4_input.end(), transcript.begin(), transcript.end());
    }
    crypto::Bytes h4 = crypto::shake256(h4_input, 64);

    bool sk_ok = crypto_offload::offload([&]{ return verifier.verify(server_cert, h4, sig_s2); });
    if (!sk_ok)
        throw std::runtime_error("Server signature on ServerKEM INVALID");

    r.server_kem_verify_ms  = now_ms() - t0;
    r.server_kem_verify_cyc = g_cycles.read() - c0;

    // ── KEM decapsulate ──────────────────────────────────────────────
    c0 = g_cycles.read();
    t0 = now_ms();

    crypto::Bytes ss_S = crypto_offload::offload([&]{ return kem.decapsulate(ct_s, client_kem_sk); });

    r.client_kem_decap_ms  = now_ms() - t0;
    r.client_kem_decap_cyc = g_cycles.read() - c0;

    transcript.insert(transcript.end(), skem_raw.begin(), skem_raw.end());

    // ── Key derivation ───────────────────────────────────────────────
    c0 = g_cycles.read();
    t0 = now_ms();

    auto keys = crypto_offload::offload([&]{ return crypto::derive_session_keys(ss_C, ss_S, transcript); });
    (void)keys;

    r.key_derivation_ms  = now_ms() - t0;
    r.key_derivation_cyc = g_cycles.read() - c0;

    // ── Performance metrics ──────────────────────────────────────────
    PerfSnapshot snap_end = take_snapshot();
    r.compute_perf(snap_start, snap_end);
    r.compute_totals();

    return r;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Benchmark driver
// ═══════════════════════════════════════════════════════════════════════════

static void benchmark_handshake(const std::string& ip, uint16_t port,
                                int iterations, int warmup,
                                const std::string& mode,
                                const std::string& csv_path,
                                const bench::BenchConfig& bcfg) {
    std::string desc = "Gazelle (lwIP + DPDK, LD_PRELOAD)";

    printf("======================================================================\n");
    printf("  PQC Handshake Benchmark (C++) — %s\n", desc.c_str());
    printf("======================================================================\n");
    printf("  Server:      %s:%u\n", ip.c_str(), port);
    printf("  Mode:        %s (persistent connection)\n", mode.c_str());
    printf("  Iterations:  %d\n", iterations);
    printf("  Warmup:      %d\n", warmup);
    printf("  Timeout:     %ds\n", g_timeout_sec);
    printf("  Verbose:     %s\n", g_verbose ? "yes" : "no");
    printf("  KEM:         %s\n", bcfg.kem_algorithm.c_str());
    printf("  SIG:         %s\n", bcfg.sig_algorithm.c_str());
    printf("  Suite ID:    %s\n", bcfg.algorithm_suite_id.c_str());
    printf("  CPU cycles:  %s\n", g_cycles.available() ? "available" : "unavailable");

    const char* ld_preload = std::getenv("LD_PRELOAD");
    if (ld_preload) {
        printf("  LD_PRELOAD:  %s\n", ld_preload);
    } else {
        printf("  [WARN] LD_PRELOAD not set — running with standard kernel sockets\n");
    }
    printf("\n");

    // ── Connect once ─────────────────────────────────────────────────
    printf("Connecting to %s:%u...\n", ip.c_str(), port);
    int sock = connect_with_timeout(ip, port, g_timeout_sec);
    gazbench::tune_socket(sock);
    printf("Connected.\n\n");

    struct SockGuard {
        int fd;
        ~SockGuard() { if (fd >= 0) ::close(fd); }
    } guard{sock};
    gazbench::StreamBuffer stream;

    // ── Warmup ───────────────────────────────────────────────────────
    printf("Warming up (%d iterations)...\n", warmup);
    for (int i = 0; i < warmup; i++) {
        try {
            char cid[64];
            snprintf(cid, sizeof(cid), "warmup-%d", i);
            run_handshake(sock, stream, cid, mode, bcfg);
        } catch (const std::exception& e) {
            printf("  Warmup %d failed: %s\n", i, e.what());
        }
    }

    // ── Benchmark ────────────────────────────────────────────────────
    printf("Running %d iterations...\n", iterations);
    std::vector<HandshakeResult> results;
    results.reserve(iterations);
    int failures = 0;

    for (int i = 0; i < iterations; i++) {
        try {
            char cid[64];
            snprintf(cid, sizeof(cid), "bench-%d", i);
            auto res = run_handshake(sock, stream, cid, mode, bcfg);
            results.push_back(std::move(res));
        } catch (const std::exception& e) {
            failures++;
            printf("  Iteration %d failed: %s\n", i, e.what());
        }

        if ((i + 1) % 10 == 0)
            printf("  %d/%d completed\n", i + 1, iterations);
    }

    bench::print_results(desc, results, iterations, failures,
                         g_cycles.available(), csv_path);
}

// ═══════════════════════════════════════════════════════════════════════════
//  Usage / main
// ═══════════════════════════════════════════════════════════════════════════

static void usage(const char* prog) {
    printf("Usage: %s [OPTIONS]\n\n", prog);
    printf("Benchmark PQC handshake using Gazelle (lwIP + DPDK) kernel bypass.\n");
    printf("Uses standard POSIX sockets — Gazelle intercepts via LD_PRELOAD.\n\n");
    printf("Options:\n");
    printf("  --ip IP            Server IP address        [default: 10.10.0.2]\n");
    printf("  --port PORT        Server port              [default: 5020]\n");
    printf("  -n, --iterations N Number of iterations     [default: 100]\n");
    printf("  --warmup N         Warmup iterations        [default: 5]\n");
    printf("  --kem ALG          KEM: Kyber512/768/1024   [default: Kyber768]\n");
    printf("  --sig ALG          SIG: Dilithium2/3/5      [default: Dilithium3]\n");
    printf("  --timeout SECS     Socket timeout in secs   [default: 10]\n");
    printf("  -v, --verbose      Print per-phase progress [default: off]\n");
    printf("  -o, --output FILE  Output CSV file          [default: none]\n");
    printf("  -h, --help         Show this help\n");
    printf("\nExamples:\n");
    printf("  sudo LD_PRELOAD=/usr/lib64/liblstack.so LSTACK_CONF_FILE=lstack.conf \\\n");
    printf("    %s --ip 10.10.0.2 --port 5020 -n 100\n", prog);
}

int main(int argc, char* argv[]) {
    std::string ip   = "10.10.0.2";
    uint16_t port    = 5020;
    std::string mode = "gazelle";
    int iterations   = 100;
    int warmup       = 5;
    std::string csv_path;
    std::string kem_alg = "Kyber768";
    std::string sig_alg = "Dilithium3";

    // Read from environment first (for when CLI args are consumed by Gazelle)
    bench::BenchConfig env_cfg = bench::config_from_env();
    if (env_cfg.iterations != 100) iterations = env_cfg.iterations;
    if (env_cfg.warmup != 5) warmup = env_cfg.warmup;
    if (!env_cfg.output.empty()) csv_path = env_cfg.output;
    if (env_cfg.verbose) g_verbose = true;
    if (env_cfg.server_ip != "10.10.0.2") ip = env_cfg.server_ip;
    if (env_cfg.server_port != 5020) port = env_cfg.server_port;

    static struct option long_options[] = {
        {"ip",         required_argument, nullptr, 'I'},
        {"port",       required_argument, nullptr, 'P'},
        {"iterations", required_argument, nullptr, 'n'},
        {"warmup",     required_argument, nullptr, 'w'},
        {"kem",        required_argument, nullptr, 'k'},
        {"sig",        required_argument, nullptr, 's'},
        {"timeout",    required_argument, nullptr, 'T'},
        {"output",     required_argument, nullptr, 'o'},
        {"verbose",    no_argument,       nullptr, 'v'},
        {"help",       no_argument,       nullptr, 'h'},
        {nullptr,      0,                 nullptr,  0 },
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "n:o:k:s:vh", long_options, nullptr)) != -1) {
        switch (opt) {
        case 'I': ip   = optarg;          break;
        case 'P': port = static_cast<uint16_t>(atoi(optarg)); break;
        case 'n': iterations = atoi(optarg); break;
        case 'w': warmup = atoi(optarg);  break;
        case 'k': kem_alg = optarg;       break;
        case 's': sig_alg = optarg;       break;
        case 'T': g_timeout_sec = atoi(optarg); break;
        case 'o': csv_path = optarg;      break;
        case 'v': g_verbose = true;       break;
        case 'h': usage(argv[0]); return 0;
        default:  break; // Ignore unknown (Gazelle may consume some args)
        }
    }

    bench::BenchConfig bcfg;
    bcfg.kem_algorithm = bench::normalize_kem_algorithm(kem_alg);
    bcfg.sig_algorithm = bench::normalize_sig_algorithm(sig_alg);
    bcfg.algorithm_suite_id = bench::make_algorithm_suite_id(
        bcfg.kem_algorithm, bcfg.sig_algorithm);

    crypto_offload::parse_args(argc, argv);

    try {
        benchmark_handshake(ip, port, iterations, warmup, mode, csv_path, bcfg);
    } catch (const std::exception& e) {
        fprintf(stderr, "Fatal error: %s\n", e.what());
        return 1;
    }

    crypto_offload::shutdown();
    return 0;
}
