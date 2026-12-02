#include <stdexcept>
#include <string>
#include <vector>

#include <seastar/core/app-template.hh>
#include <seastar/core/future.hh>
#include <seastar/core/iostream.hh>
#include <seastar/core/reactor.hh>
#include <seastar/net/api.hh>
#include <seastar/net/inet_address.hh>

#include "../seastar-dpdk/crypto.hpp"
#include "../seastar-dpdk/protocol.hpp"
#include "message_timing_common.hpp"
#include "../../common/crypto_offload.hpp"

using namespace seastar;

static crypto::Bytes bench_key() {
    if (const char* hex = std::getenv("MSG_BENCH_KEY_HEX")) return crypto::from_hex(hex);
    return crypto::shake256(crypto::to_bytes("message-timing-benchmark-key"), 32);
}

static crypto::Bytes make_aad(uint64_t sequence) {
    crypto::Bytes aad = crypto::to_bytes("msg-bench||");
    for (int shift = 56; shift >= 0; shift -= 8) aad.push_back(static_cast<uint8_t>((sequence >> shift) & 0xff));
    return aad;
}

static future<mtbench::Bytes> read_exact(input_stream<char>& in, size_t bytes) {
    mtbench::Bytes out;
    out.reserve(bytes);
    while (out.size() < bytes) {
        temporary_buffer<char> chunk = co_await in.read_up_to(bytes - out.size());
        if (chunk.empty()) throw std::runtime_error("connection closed");
        out.insert(out.end(), chunk.begin(), chunk.end());
    }
    co_return out;
}

static future<mtbench::Bytes> recv_message(input_stream<char>& in) {
    auto header = co_await read_exact(in, 4);
    uint32_t len = proto::parse_length_prefix(header.data());
    co_return co_await read_exact(in, len);
}

static future<> send_message(output_stream<char>& out, const mtbench::Bytes& payload) {
    mtbench::Bytes framed = proto::frame_message(payload);
    co_await out.write(reinterpret_cast<const char*>(framed.data()), framed.size());
    co_await out.flush();
}

struct AckResult {
    mtbench::AckFrame ack;
    uint32_t wire_bytes = 0;
};

static future<AckResult> recv_ack(input_stream<char>& in) {
    mtbench::Bytes raw = co_await recv_message(in);
    AckResult r;
    r.wire_bytes = static_cast<uint32_t>(mtbench::kFramePrefixBytes + raw.size());
    if (!mtbench::parse_ack(raw, r.ack)) throw std::runtime_error("ACK parse failure");
    if (r.ack.status != 0) throw std::runtime_error("server returned error ACK");
    co_return r;
}

static future<mtbench::MessageResult> run_iteration(input_stream<char>& in, output_stream<char>& out, uint64_t sequence, int payload_size) {
    static const crypto::Bytes key = bench_key();
    uint64_t roundtrip_start = mtbench::now_mono_ns();
    crypto::Bytes plaintext = crypto::random_bytes(static_cast<size_t>(payload_size));
    crypto::Bytes iv = crypto::random_bytes(12);
    crypto::Bytes aad = make_aad(sequence);

    uint64_t encrypt_start = mtbench::now_mono_ns();
    crypto::Bytes ciphertext = crypto_offload::offload([&]{ return crypto::aes_gcm_encrypt(key, iv, plaintext, aad); });
    uint64_t encrypt_end = mtbench::now_mono_ns();

    mtbench::RequestFrame request;
    request.sequence = sequence;
    request.iv = {iv.begin(), iv.end()};
    request.aad = {aad.begin(), aad.end()};
    request.ciphertext = {ciphertext.begin(), ciphertext.end()};
    mtbench::Bytes payload = mtbench::serialize_request(request);

    uint64_t send_start = mtbench::now_mono_ns();
    co_await send_message(out, payload);
    uint64_t send_end = mtbench::now_mono_ns();

    AckResult ack = co_await recv_ack(in);
    uint64_t roundtrip_end = mtbench::now_mono_ns();

    mtbench::MessageResult result;
    result.sequence = sequence;
    result.payload_size = payload_size;
    result.encrypt_ns = encrypt_end - encrypt_start;
    result.send_ns = send_end - send_start;
    result.receive_ns = ack.ack.receive_duration_ns;
    result.decrypt_ns = ack.ack.decrypt_duration_ns;
    result.roundtrip_ns = roundtrip_end - roundtrip_start;
    result.request_wire_bytes = static_cast<uint32_t>(mtbench::kFramePrefixBytes + payload.size());
    result.response_wire_bytes = ack.wire_bytes;
    result.mode = "seastar";
    co_return result;
}

int main(int argc, char** argv) {
    crypto_offload::parse_args(argc, argv);
    seastar::app_template app;
    return app.run(argc, argv, []() -> future<int> {
        mtbench::BenchConfig cfg = mtbench::config_from_env();
        socket_address addr = make_ipv4_address(ipv4_addr(cfg.server_ip, cfg.server_port));
        connected_socket connection = co_await seastar::connect(addr);
        input_stream<char> in = connection.input();
        output_stream<char> out = connection.output();

        std::vector<mtbench::MessageResult> results;
        results.reserve(cfg.iterations);
        int failures = 0;

        for (int i = 0; i < cfg.warmup; ++i) {
            try {
                (void)co_await run_iteration(in, out, static_cast<uint64_t>(i), cfg.payload_size);
            } catch (...) {
            }
        }

        for (int i = 0; i < cfg.iterations; ++i) {
            try {
                results.push_back(co_await run_iteration(in, out, static_cast<uint64_t>(cfg.warmup + i), cfg.payload_size));
            } catch (const std::exception& ex) {
                ++failures;
                std::fprintf(stderr, "Iteration %d failed: %s\n", i, ex.what());
            }
        }

        co_await out.close();
        co_await in.close();
        mtbench::print_summary("Message Timing Benchmark - Seastar", results, failures, cfg.output);
        co_return failures == cfg.iterations ? 1 : 0;
    });
}