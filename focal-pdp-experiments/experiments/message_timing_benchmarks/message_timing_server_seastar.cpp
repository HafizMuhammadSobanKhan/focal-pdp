#include <map>
#include <stdexcept>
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

static future<mtbench::Bytes> read_exact(input_stream<char>& in, size_t bytes, uint64_t& first_byte_tai_ns, uint64_t& first_byte_mono_ns) {
    mtbench::Bytes out;
    out.reserve(bytes);
    while (out.size() < bytes) {
        temporary_buffer<char> chunk = co_await in.read_up_to(bytes - out.size());
        if (chunk.empty()) throw std::runtime_error("connection closed");
        if (first_byte_tai_ns == 0) {
            first_byte_tai_ns = mtbench::now_tai_ns();
            first_byte_mono_ns = mtbench::now_mono_ns();
        }
        out.insert(out.end(), chunk.begin(), chunk.end());
    }
    co_return out;
}

static future<mtbench::TimedReceive> recv_request_timed(input_stream<char>& in) {
    mtbench::TimedReceive timed;
    uint64_t first_byte_mono_ns = 0;
    mtbench::Bytes header = co_await read_exact(in, 4, timed.first_byte_tai_ns, first_byte_mono_ns);
    uint32_t len = proto::parse_length_prefix(header.data());
    timed.payload = co_await read_exact(in, len, timed.first_byte_tai_ns, first_byte_mono_ns);
    uint64_t done_mono_ns = mtbench::now_mono_ns();
    timed.frame_done_tai_ns = mtbench::now_tai_ns();
    timed.receive_duration_ns = done_mono_ns - first_byte_mono_ns;
    co_return timed;
}

static future<> send_message(output_stream<char>& out, const mtbench::Bytes& payload) {
    mtbench::Bytes framed = proto::frame_message(payload);
    co_await out.write(reinterpret_cast<const char*>(framed.data()), framed.size());
    co_await out.flush();
}

static future<> handle_connection(connected_socket connection) {
    input_stream<char> in = connection.input();
    output_stream<char> out = connection.output();
    crypto::Bytes key = bench_key();
    try {
        while (true) {
            mtbench::TimedReceive timed = co_await recv_request_timed(in);
            mtbench::RequestFrame request;
            if (!mtbench::parse_request(timed.payload, request)) throw std::runtime_error("parse failure");

            uint64_t decrypt_start_mono_ns = mtbench::now_mono_ns();
            uint64_t decrypt_start_tai_ns = mtbench::now_tai_ns();
            crypto::Bytes plaintext = crypto_offload::offload([&]{ return crypto::aes_gcm_decrypt(key, request.iv, request.ciphertext, request.aad); });
            (void)plaintext;
            uint64_t decrypt_done_mono_ns = mtbench::now_mono_ns();
            uint64_t decrypt_done_tai_ns = mtbench::now_tai_ns();

            mtbench::AckFrame ack;
            ack.sequence = request.sequence;
            ack.server_first_byte_tai_ns = timed.first_byte_tai_ns;
            ack.server_frame_done_tai_ns = timed.frame_done_tai_ns;
            ack.server_decrypt_start_tai_ns = decrypt_start_tai_ns;
            ack.server_decrypt_done_tai_ns = decrypt_done_tai_ns;
            ack.receive_duration_ns = timed.receive_duration_ns;
            ack.decrypt_duration_ns = decrypt_done_mono_ns - decrypt_start_mono_ns;
            ack.status = 0;
            co_await send_message(out, mtbench::serialize_ack(ack));
        }
    } catch (...) {
    }
    co_await out.close();
    co_await in.close();
}

int main(int argc, char** argv) {
    crypto_offload::parse_args(argc, argv);
    seastar::app_template app;
    return app.run(argc, argv, []() -> future<int> {
        listen_options options;
        options.reuse_address = true;
        options.proto = transport::TCP;
        socket_address bind_addr = make_ipv4_address(ipv4_addr(cfg::SERVER_IP, 5030));
        server_socket listener = seastar::listen(bind_addr, options);
        std::printf("[message_timing_server_seastar] listening on %s:%d\n", cfg::SERVER_IP, 5030);
        while (true) {
            accept_result accepted = co_await listener.accept();
            (void)handle_connection(std::move(accepted.connection));
        }
        co_return 0;
    });
}