// ═══════════════════════════════════════════════════════════════════════════
//  PQC Handshake Benchmark — Seastar + DPDK
//
//  Benchmarks the PQC handshake using Seastar's native TCP stack on
//  DPDK for full kernel bypass on the client side.
//
//  Seastar uses a share-nothing reactor model with C++20 coroutines.
//  The handshake is written as a sequential coroutine function.
//
//  Uses a single persistent connection for all handshakes:
//    connect → handshake → handshake → ... → disconnect
//
//  Benchmark parameters are passed via environment variables:
//    BENCH_ITERATIONS  — number of measured iterations  [default: 100]
//    BENCH_WARMUP      — warmup iterations              [default: 5]
//    BENCH_OUTPUT      — CSV output file                [default: none]
//    BENCH_VERBOSE     — verbose output (0/1)           [default: 0]
//    BENCH_SERVER_IP   — server IP address              [default: 10.10.0.2]
//    BENCH_SERVER_PORT — server port                    [default: 5020]
//    BENCH_KEM_ALG     — KEM algorithm                  [default: Kyber768]
//    BENCH_SIG_ALG     — Signature algorithm            [default: Dilithium3]
//
//  Build:  make handshake_bench_seastar (uses CMake + Ninja)
//  Run:    sudo ./handshake_bench_seastar --network-stack native --dpdk-pmd
//              --host-ipv4-addr=10.10.0.1 --netmask-ipv4-addr=255.255.255.0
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
#include <stdexcept>

#include <seastar/core/app-template.hh>
#include <seastar/core/reactor.hh>
#include <seastar/core/future.hh>
#include <seastar/core/future-util.hh>
#include <seastar/core/lowres_clock.hh>
#include <seastar/core/sleep.hh>
#include <seastar/core/temporary_buffer.hh>
#include <seastar/core/seastar.hh>
#include <seastar/core/iostream.hh>
#include <seastar/core/signal.hh>
#include <seastar/net/api.hh>
#include <seastar/net/inet_address.hh>
#include <seastar/util/closeable.hh>

#include <csignal>

#include "../seastar-dpdk/config.hpp"
#include "../seastar-dpdk/crypto.hpp"
#include "../seastar-dpdk/protocol.hpp"

#include "bench_common.hpp"
#include "../../common/crypto_offload.hpp"

using namespace seastar;
using bench::HandshakeResult;
using bench::CycleCounter;
using bench::now_ms;

static CycleCounter g_cycles;
static bool g_stop_requested = false;

// Track the active per-iteration connection so the signal handler can
// shut it down and unblock any co_await on network I/O.
static connected_socket* g_active_conn = nullptr;

static std::chrono::milliseconds timeout_from_env() {
    const char* env = std::getenv("BENCH_TIMEOUT_MS");
    if (!env || !*env) return std::chrono::milliseconds(3000);
    long v = std::strtol(env, nullptr, 10);
    if (v <= 0) return std::chrono::milliseconds(3000);
    return std::chrono::milliseconds(v);
}

// ═══════════════════════════════════════════════════════════════════════════
//  Seastar TCP framing helpers
// ═══════════════════════════════════════════════════════════════════════════

static future<crypto::Bytes> read_exact(input_stream<char>& in, size_t n) {
    crypto::Bytes result;
    result.reserve(n);
    while (result.size() < n) {
        auto buf = co_await in.read_up_to(n - result.size());
        if (buf.empty())
            throw std::runtime_error("Connection closed while reading");
        result.insert(result.end(), buf.get(), buf.get() + buf.size());
    }
    co_return result;
}

static future<crypto::Bytes> read_framed_message(input_stream<char>& in) {
    auto hdr = co_await read_exact(in, 4);
    uint32_t msg_len = proto::parse_length_prefix(hdr.data());
    if (msg_len > cfg::MAX_MSG_SIZE)
        throw std::runtime_error("Message too large");
    auto body = co_await read_exact(in, msg_len);
    co_return body;
}

static future<> write_framed_message(output_stream<char>& out,
                                     const crypto::Bytes& payload) {
    uint32_t len = static_cast<uint32_t>(payload.size());
    char hdr[4] = {
        static_cast<char>((len >> 24) & 0xFF),
        static_cast<char>((len >> 16) & 0xFF),
        static_cast<char>((len >> 8) & 0xFF),
        static_cast<char>(len & 0xFF)
    };
    co_await out.write(hdr, 4);
    co_await out.write(reinterpret_cast<const char*>(payload.data()),
                       payload.size());
    co_await out.flush();
}

static future<connected_socket> connect_with_timeout(
    socket_address addr,
    std::chrono::milliseconds timeout) {
    co_return co_await seastar::connect(addr);
}

// ═══════════════════════════════════════════════════════════════════════════
//  Single handshake iteration (coroutine)
// ═══════════════════════════════════════════════════════════════════════════

static future<HandshakeResult> run_handshake_seastar(
    input_stream<char>& in,
    output_stream<char>& out,
    const std::string& client_id, bool verbose,
    std::chrono::milliseconds timeout,
    const bench::BenchConfig& bcfg)
{
    HandshakeResult r = {};
    r.mode = "seastar";

    // NOTE: We do NOT call bench::take_snapshot() here because it uses
    // fopen("/proc/self/status") and getrusage() — blocking kernel syscalls
    // that corrupt Seastar's reactor state when called from the DPDK
    // polling thread.  We rely on per-phase cycle counters and wall-clock
    // timing instead.

    double iter_start_ms [[maybe_unused]] = now_ms();
    uint64_t iter_start_cyc = g_cycles.read();

    // ── Crypto init ──────────────────────────────────────────────────
    uint64_t c0 = g_cycles.read();
    double   t0 = now_ms();

    crypto::DilithiumSig signer(bcfg.sig_algorithm);
    auto lt_kp = crypto_offload::offload([&]{ return signer.gen_keypair(); });
    crypto::Bytes lt_pk = lt_kp.pk;
    crypto::Bytes lt_sk = lt_kp.sk;

    r.crypto_init_ms  = now_ms() - t0;
    r.crypto_init_cyc = g_cycles.read() - c0;

    // tcp_connect is 0 for persistent connection
    r.tcp_connect_ms  = 0;
    r.tcp_connect_cyc = 0;

    // ── KEM keygen ───────────────────────────────────────────────────
    c0 = g_cycles.read();
    t0 = now_ms();

    crypto::KyberKEM kem_keygen(bcfg.kem_algorithm);
    auto kem_kp        = crypto_offload::offload([&]{ return kem_keygen.gen_keypair(); });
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

    try {
        co_await seastar::with_timeout(
            seastar::lowres_clock::now() + timeout,
            write_framed_message(out, ch_serialized));
    } catch (const seastar::timed_out_error&) {
        throw std::runtime_error("Timeout sending ClientHello");
    }

    r.client_hello_send_ms  = now_ms() - t0;
    r.client_hello_send_cyc = g_cycles.read() - c0;

    if (verbose)
        fmt::print(stderr, "  [{}] sent ClientHello ({} bytes)\n",
                   client_id, ch_serialized.size());

    // ── Receive ServerHello ──────────────────────────────────────────
    {
        c0 = g_cycles.read();
        t0 = now_ms();

        crypto::Bytes sh_raw;
        try {
            sh_raw = co_await seastar::with_timeout(
                seastar::lowres_clock::now() + timeout,
                read_framed_message(in));
        } catch (const seastar::timed_out_error&) {
            throw std::runtime_error("Timeout waiting for ServerHello");
        }

        r.server_hello_recv_ms  = now_ms() - t0;
        r.server_hello_recv_cyc = g_cycles.read() - c0;

        // ── Verify ServerHello ───────────────────────────────────────
        c0 = g_cycles.read();
        t0 = now_ms();

        nlohmann::json sh;
        try {
            sh = nlohmann::json::parse(std::string(sh_raw.begin(), sh_raw.end()));
        } catch (...) {
            throw std::runtime_error("Failed to parse ServerHello JSON");
        }

        if (sh.value("msg_type", "") != "SERVER_HELLO")
            throw std::runtime_error("Expected SERVER_HELLO");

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

        if (server_nonce.empty() || server_kem_pk.empty() ||
            server_cert.empty() || sig_s1.empty()) {
            throw std::runtime_error("ServerHello missing required fields");
        }

        crypto::DilithiumSig verifier_s1(bcfg.sig_algorithm);
        if (!crypto_offload::offload([&]{ return verifier_s1.verify(server_cert, h2, sig_s1); }))
            throw std::runtime_error("Server signature on ServerHello INVALID");

        r.server_hello_verify_ms  = now_ms() - t0;
        r.server_hello_verify_cyc = g_cycles.read() - c0;

        crypto::Bytes transcript = ch_serialized;
        transcript.insert(transcript.end(), sh_raw.begin(), sh_raw.end());

        // ── Client KEM encapsulation ─────────────────────────────────
        c0 = g_cycles.read();
        t0 = now_ms();

        crypto::KyberKEM kem_enc(bcfg.kem_algorithm);
        auto encap_res = crypto_offload::offload([&]{ return kem_enc.encapsulate(server_kem_pk); });
        auto ct_c = encap_res.ct;
        auto ss_C = encap_res.ss;

        r.client_kem_encap_ms  = now_ms() - t0;
        r.client_kem_encap_cyc = g_cycles.read() - c0;

        // ── ClientKEM sign ───────────────────────────────────────────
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
        crypto::DilithiumSig signer_c2(bcfg.sig_algorithm);
        crypto::Bytes sig_c2 = crypto_offload::offload([&]{ return signer_c2.sign(lt_sk, h3); });

        std::map<std::string, std::string> ckem_map;
        ckem_map["msg_type"] = "CLIENT_KEM";
        ckem_map["ct_c"]     = crypto::to_hex(ct_c);
        ckem_map["sig_c2"]   = crypto::to_hex(sig_c2);

        crypto::Bytes ckem_serialized = proto::canonical_serialize(ckem_map);

        r.client_kem_sign_ms  = now_ms() - t0;
        r.client_kem_sign_cyc = g_cycles.read() - c0;

        // ── Send ClientKEM ───────────────────────────────────────────
        c0 = g_cycles.read();
        t0 = now_ms();

        try {
            co_await seastar::with_timeout(
                seastar::lowres_clock::now() + timeout,
                write_framed_message(out, ckem_serialized));
        } catch (const seastar::timed_out_error&) {
            throw std::runtime_error("Timeout sending ClientKEM");
        }

        r.client_kem_send_ms  = now_ms() - t0;
        r.client_kem_send_cyc = g_cycles.read() - c0;

        if (verbose)
            fmt::print(stderr, "  [{}] sent ClientKEM ({} bytes)\n",
                       client_id, ckem_serialized.size());

        transcript.insert(transcript.end(),
                          ckem_serialized.begin(), ckem_serialized.end());

        // ── Receive ServerKEM ────────────────────────────────────────
        c0 = g_cycles.read();
        t0 = now_ms();

        crypto::Bytes skem_raw;
        try {
            skem_raw = co_await seastar::with_timeout(
                seastar::lowres_clock::now() + timeout,
                read_framed_message(in));
        } catch (const seastar::timed_out_error&) {
            throw std::runtime_error("Timeout waiting for ServerKEM");
        }

        r.server_kem_recv_ms  = now_ms() - t0;
        r.server_kem_recv_cyc = g_cycles.read() - c0;

        // ── Verify ServerKEM ─────────────────────────────────────────
        c0 = g_cycles.read();
        t0 = now_ms();

        nlohmann::json sk_j;
        try {
            sk_j = nlohmann::json::parse(std::string(skem_raw.begin(), skem_raw.end()));
        } catch (...) {
            throw std::runtime_error("Failed to parse ServerKEM JSON");
        }

        if (sk_j.value("msg_type", "") != "SERVER_KEM")
            throw std::runtime_error("Expected SERVER_KEM");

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

        if (ct_s.empty() || sig_s2.empty()) {
            throw std::runtime_error("ServerKEM missing required fields");
        }

        crypto::DilithiumSig verifier_s2(bcfg.sig_algorithm);
        if (!crypto_offload::offload([&]{ return verifier_s2.verify(server_cert, h4, sig_s2); }))
            throw std::runtime_error("Server signature on ServerKEM INVALID");

        r.server_kem_verify_ms  = now_ms() - t0;
        r.server_kem_verify_cyc = g_cycles.read() - c0;

        // ── KEM decapsulate ──────────────────────────────────────────
        c0 = g_cycles.read();
        t0 = now_ms();

        crypto::KyberKEM kem_dec(bcfg.kem_algorithm);
        crypto::Bytes ss_S = crypto_offload::offload([&]{ return kem_dec.decapsulate(ct_s, client_kem_sk); });

        r.client_kem_decap_ms  = now_ms() - t0;
        r.client_kem_decap_cyc = g_cycles.read() - c0;

        transcript.insert(transcript.end(), skem_raw.begin(), skem_raw.end());

        // ── Key derivation ───────────────────────────────────────────
        c0 = g_cycles.read();
        t0 = now_ms();

        auto keys = crypto_offload::offload([&]{ return crypto::derive_session_keys(ss_C, ss_S, transcript); });
        (void)keys;

        r.key_derivation_ms  = now_ms() - t0;
        r.key_derivation_cyc = g_cycles.read() - c0;
    }

    // Compute totals from per-phase timings (no PerfSnapshot — see note above)
    r.compute_totals();

    // Fill in cycle-level total from iteration bookkeeping
    r.total_handshake_cyc = g_cycles.read() - iter_start_cyc;

    co_return r;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Main — Seastar app_template
// ═══════════════════════════════════════════════════════════════════════════

static bench::BenchConfig g_config;
static std::chrono::milliseconds g_timeout;

int main(int argc, char* argv[]) {
    crypto_offload::parse_args(argc, argv);
    g_config = bench::config_from_env();
    auto bcfg = g_config;
    g_timeout = timeout_from_env();
    auto timeout = g_timeout;

    printf("======================================================================\n");
    printf("  PQC Handshake Benchmark (C++) — Seastar + DPDK\n");
    printf("======================================================================\n");
    printf("  Server:      %s:%u\n", bcfg.server_ip.c_str(), bcfg.server_port);
    printf("  Mode:        seastar (persistent connection)\n");
    printf("  Iterations:  %d\n", bcfg.iterations);
    printf("  Warmup:      %d\n", bcfg.warmup);
    printf("  Verbose:     %s\n", bcfg.verbose ? "yes" : "no");
    printf("  KEM:         %s\n", bcfg.kem_algorithm.c_str());
    printf("  SIG:         %s\n", bcfg.sig_algorithm.c_str());
    printf("  Suite ID:    %s\n", bcfg.algorithm_suite_id.c_str());
    printf("  Timeout:     %lld ms\n", (long long)timeout.count());
    printf("  CPU cycles:  %s\n", g_cycles.available() ? "available" : "unavailable");
    printf("\n");

    seastar::app_template app;

    app.run(argc, argv, [] () -> future<> {
        auto bcfg = g_config;
        auto timeout = g_timeout;
        std::vector<HandshakeResult> results;
        results.reserve(bcfg.iterations);
        int failures = 0;

        // Register graceful shutdown — shut down the active socket so
        // blocked co_await I/O unblocks, set the stop flag so loops
        // break, and trigger reactor exit.
        auto do_shutdown = [] {
            g_stop_requested = true;
            if (g_active_conn) {
                try { g_active_conn->shutdown_input(); } catch (...) {}
                try { g_active_conn->shutdown_output(); } catch (...) {}
            }
            engine().exit(0);
        };
        seastar::handle_signal(SIGINT, [do_shutdown] {
            fmt::print("\n[SHUTDOWN] Ctrl+C received, stopping benchmark...\n");
            do_shutdown();
        });
        seastar::handle_signal(SIGTERM, [do_shutdown] {
            fmt::print("\n[SHUTDOWN] SIGTERM received, stopping benchmark...\n");
            do_shutdown();
        });

        // Connect once (persistent connection for all iterations)
        fmt::print("Connecting to {}:{}...\n", bcfg.server_ip, bcfg.server_port);
        auto addr = make_ipv4_address(ipv4_addr(bcfg.server_ip, bcfg.server_port));
        g_active_conn = nullptr;
        auto conn = co_await connect_with_timeout(addr, timeout);
        g_active_conn = &conn;
        auto in  = conn.input();
        auto out = conn.output();
        fmt::print("Connected.\n\n");

        // Warmup
        fmt::print("Warming up ({} iterations)...\n", bcfg.warmup);
        for (int i = 0; i < bcfg.warmup && !g_stop_requested; i++) {
            try {
                auto cid = fmt::format("warmup-{}", i);
                co_await run_handshake_seastar(
                    in, out, cid, bcfg.verbose, timeout, bcfg);
                fmt::print("  Warmup {} completed\n", i);
            } catch (const std::exception& e) {
                fmt::print("  Warmup {} failed: {}\n", i, e.what());
            }
        }

        // Benchmark
        fmt::print("Running {} iterations...\n", bcfg.iterations);
        for (int i = 0; i < bcfg.iterations && !g_stop_requested; i++) {
            try {
                auto cid = fmt::format("bench-{}", i);
                auto res = co_await run_handshake_seastar(
                    in, out, cid, bcfg.verbose, timeout, bcfg);
                results.push_back(std::move(res));
            } catch (const std::exception& e) {
                failures++;
                fmt::print("  Iteration {} failed: {}\n", i, e.what());
            }

            if ((i + 1) % 10 == 0)
                fmt::print("  {}/{} completed\n", i + 1, bcfg.iterations);
        }

        // Graceful shutdown of persistent connection
        try {
            co_await seastar::with_timeout(
                seastar::lowres_clock::now() + timeout,
                out.close());
        } catch (...) {}
        try {
            co_await seastar::with_timeout(
                seastar::lowres_clock::now() + timeout,
                in.close());
        } catch (...) {}
        g_active_conn = nullptr;
        try { conn.shutdown_input(); } catch (...) {}
        try { conn.shutdown_output(); } catch (...) {}

        // Report results
        bench::print_results("Seastar + DPDK (kernel bypass client)",
                             results, bcfg.iterations, failures,
                             g_cycles.available(), bcfg.output);

        co_return;
    });

    crypto_offload::shutdown();
    return 0;
}
