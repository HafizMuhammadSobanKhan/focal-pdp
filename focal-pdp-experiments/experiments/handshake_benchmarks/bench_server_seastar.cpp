#include <string>
#include <map>
#include <vector>
#include <algorithm>

#include <seastar/core/app-template.hh>
#include <seastar/core/future.hh>
#include <seastar/core/seastar.hh>
#include <seastar/core/reactor.hh>
#include <seastar/core/iostream.hh>
#include <seastar/core/signal.hh>
#include <seastar/net/api.hh>
#include <seastar/net/inet_address.hh>

#include "../seastar-dpdk/config.hpp"
#include "../seastar-dpdk/crypto.hpp"
#include "../seastar-dpdk/protocol.hpp"
#include "bench_common.hpp"
#include "../../common/crypto_offload.hpp"

using namespace seastar;

struct HandshakeCtx {
    crypto::Bytes server_kem_sk;
    crypto::Bytes client_kem_pk;
    crypto::Bytes client_cert;
    crypto::Bytes transcript;
};

static std::unique_ptr<crypto::DilithiumSig> g_signer;
static crypto::Bytes g_lt_pk;
static crypto::Bytes g_lt_sk;
static uint64_t g_hs_count = 0;
static bench::BenchConfig g_bench;

static server_socket* g_listen_socket = nullptr;
static std::vector<connected_socket*> g_active_connections;

static future<crypto::Bytes> read_exact(input_stream<char>& in, size_t n) {
    crypto::Bytes result;
    result.reserve(n);
    while (result.size() < n) {
        auto buf = co_await in.read_up_to(n - result.size());
        if (buf.empty()) throw std::runtime_error("Connection closed while reading");
        result.insert(result.end(), buf.get(), buf.get() + buf.size());
    }
    co_return result;
}

static future<crypto::Bytes> read_framed_message(input_stream<char>& in) {
    auto hdr = co_await read_exact(in, 4);
    uint32_t msg_len = proto::parse_length_prefix(hdr.data());
    if (msg_len > cfg::MAX_MSG_SIZE) throw std::runtime_error("Message too large");
    co_return co_await read_exact(in, msg_len);
}

static future<> write_framed_message(output_stream<char>& out, const crypto::Bytes& payload) {
    uint32_t len = static_cast<uint32_t>(payload.size());
    char hdr[4] = {
        static_cast<char>((len >> 24) & 0xFF),
        static_cast<char>((len >> 16) & 0xFF),
        static_cast<char>((len >> 8) & 0xFF),
        static_cast<char>(len & 0xFF)
    };
    co_await out.write(hdr, 4);
    co_await out.write(reinterpret_cast<const char*>(payload.data()), payload.size());
    co_await out.flush();
}

static future<bool> handle_client_hello(output_stream<char>& out,
                                        HandshakeCtx& hs,
                                        const crypto::Bytes& raw) {
    nlohmann::json ch;
    try { ch = nlohmann::json::parse(std::string(raw.begin(), raw.end())); }
    catch (...) { co_return false; }

    if (ch.value("msg_type", "") != "CLIENT_HELLO") co_return false;

    std::string version      = ch.value("version", "1");
    std::string alg_suite_id = ch.value("alg_suite_id", "");
    auto client_nonce  = crypto::from_hex(ch.value("client_nonce", ""));
    auto client_kem_pk = crypto::from_hex(ch.value("client_kem_pk", ""));
    auto client_cert   = crypto::from_hex(ch.value("client_cert", ""));
    auto sig_c1        = crypto::from_hex(ch.value("sig_c1", ""));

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
    auto h1 = crypto::shake256(h1_input, 64);
    crypto::DilithiumSig verifier(g_bench.sig_algorithm);
    if (!crypto_offload::offload([&]{ return verifier.verify(client_cert, h1, sig_c1); })) co_return false;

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
        h2_input.insert(h2_input.end(), raw.begin(), raw.end());
    }
    auto h2 = crypto::shake256(h2_input, 64);
    auto sig_s1 = crypto_offload::offload([&]{ return g_signer->sign(g_lt_sk, h2); });

    std::map<std::string, std::string> sh_map;
    sh_map["msg_type"]      = "SERVER_HELLO";
    sh_map["version"]       = version;
    sh_map["alg_suite_id"]  = g_bench.algorithm_suite_id;
    sh_map["server_id"]     = "bench-seastar-server";
    sh_map["server_nonce"]  = crypto::to_hex(server_nonce);
    sh_map["server_kem_pk"] = crypto::to_hex(kp_s.pk);
    sh_map["server_cert"]   = crypto::to_hex(g_lt_pk);
    sh_map["sig_s1"]        = crypto::to_hex(sig_s1);

    auto sh_serialized = proto::canonical_serialize(sh_map);
    co_await write_framed_message(out, sh_serialized);

    hs.server_kem_sk = kp_s.sk;
    hs.client_kem_pk = client_kem_pk;
    hs.client_cert = client_cert;
    hs.transcript = raw;
    hs.transcript.insert(hs.transcript.end(), sh_serialized.begin(), sh_serialized.end());

    co_return true;
}

static future<bool> handle_client_kem(output_stream<char>& out,
                                      HandshakeCtx& hs,
                                      const crypto::Bytes& raw) {
    nlohmann::json ckem;
    try { ckem = nlohmann::json::parse(std::string(raw.begin(), raw.end())); }
    catch (...) { co_return false; }

    if (ckem.value("msg_type", "") != "CLIENT_KEM") co_return false;

    auto ct_c   = crypto::from_hex(ckem.value("ct_c", ""));
    auto sig_c2 = crypto::from_hex(ckem.value("sig_c2", ""));

    crypto::Bytes h3_input;
    {
        auto prefix = crypto::to_bytes("C-kem||");
        h3_input.insert(h3_input.end(), prefix.begin(), prefix.end());
        h3_input.insert(h3_input.end(), ct_c.begin(), ct_c.end());
        h3_input.insert(h3_input.end(), hs.transcript.begin(), hs.transcript.end());
    }
    auto h3 = crypto::shake256(h3_input, 64);
    crypto::DilithiumSig verifier(g_bench.sig_algorithm);
    if (!crypto_offload::offload([&]{ return verifier.verify(hs.client_cert, h3, sig_c2); })) co_return false;

    crypto::KyberKEM kem(g_bench.kem_algorithm);
    auto ss_c = crypto_offload::offload([&]{ return kem.decapsulate(ct_c, hs.server_kem_sk); });
    (void)ss_c;

    auto enc = crypto_offload::offload([&]{ return kem.encapsulate(hs.client_kem_pk); });
    auto ct_s = enc.ct;
    auto ss_s = enc.ss;
    (void)ss_s;

    auto transcript_before_skem = hs.transcript;
    transcript_before_skem.insert(transcript_before_skem.end(), raw.begin(), raw.end());

    crypto::Bytes h4_input;
    {
        auto prefix = crypto::to_bytes("S-kem||");
        h4_input.insert(h4_input.end(), prefix.begin(), prefix.end());
        h4_input.insert(h4_input.end(), ct_s.begin(), ct_s.end());
        h4_input.insert(h4_input.end(), transcript_before_skem.begin(), transcript_before_skem.end());
    }
    auto h4 = crypto::shake256(h4_input, 64);
    auto sig_s2 = crypto_offload::offload([&]{ return g_signer->sign(g_lt_sk, h4); });

    std::map<std::string, std::string> sk_map;
    sk_map["msg_type"] = "SERVER_KEM";
    sk_map["ct_s"] = crypto::to_hex(ct_s);
    sk_map["sig_s2"] = crypto::to_hex(sig_s2);

    auto sk_serialized = proto::canonical_serialize(sk_map);
    co_await write_framed_message(out, sk_serialized);

    g_hs_count++;
    if ((g_hs_count % 10) == 0) {
        fmt::print("[HS] completed: {}\n", g_hs_count);
    }

    co_return true;
}

static future<> handle_connection(connected_socket sock, socket_address addr) {
    fmt::print("[CONN] {}:{}\n", addr.addr(), addr.port());

    g_active_connections.push_back(&sock);

    auto in = sock.input();
    auto out = sock.output();

    try {
        while (true) {
            HandshakeCtx hs;
            auto ch_raw = co_await read_framed_message(in);
            if (!co_await handle_client_hello(out, hs, ch_raw)) break;

            auto ckem_raw = co_await read_framed_message(in);
            if (!co_await handle_client_kem(out, hs, ckem_raw)) break;
        }
    } catch (...) {
    }

    try { co_await out.close(); } catch (...) {}
    try { co_await in.close(); } catch (...) {}

    auto it = std::find(g_active_connections.begin(), g_active_connections.end(), &sock);
    if (it != g_active_connections.end()) g_active_connections.erase(it);
}

int main(int argc, char** argv) {
    seastar::app_template app;

    g_bench = bench::config_from_env();
    crypto_offload::parse_args(argc, argv);

    app.run(argc, argv, [] () -> future<> {
        g_signer = std::make_unique<crypto::DilithiumSig>(g_bench.sig_algorithm);
        auto kp = crypto_offload::offload([&]{ return g_signer->gen_keypair(); });
        g_lt_pk = kp.pk;
        g_lt_sk = kp.sk;

        listen_options lo;
        lo.reuse_address = true;
        lo.proto = transport::TCP;

        auto sa = make_ipv4_address(ipv4_addr(cfg::SERVER_IP, cfg::SERVER_PORT));
        server_socket ss = seastar::listen(sa, lo);
        g_listen_socket = &ss;

        auto do_shutdown = [] {
            if (g_listen_socket) {
                try { g_listen_socket->abort_accept(); } catch (...) {}
            }
            for (auto* cs : g_active_connections) {
                try { cs->shutdown_input(); } catch (...) {}
                try { cs->shutdown_output(); } catch (...) {}
            }
            engine().exit(0);
        };

        seastar::handle_signal(SIGINT, [do_shutdown] { do_shutdown(); });
        seastar::handle_signal(SIGTERM, [do_shutdown] { do_shutdown(); });

        fmt::print("[bench_server_seastar] listening on {}:{}\n", cfg::SERVER_IP, cfg::SERVER_PORT);
        fmt::print("[bench_server_seastar] KEM={} SIG={} Suite={}\n",
               g_bench.kem_algorithm, g_bench.sig_algorithm, g_bench.algorithm_suite_id);

        try {
            while (true) {
                auto ar = co_await ss.accept();
                (void)handle_connection(std::move(ar.connection), std::move(ar.remote_address));
            }
        } catch (...) {
        }

        co_return;
    });

    crypto_offload::shutdown();
    return 0;
}
