#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../default_sockets/crypto.hpp"
#include "../default_sockets/protocol.hpp"
#include "message_timing_common.hpp"
#include "../../common/crypto_offload.hpp"

static crypto::Bytes bench_key() {
    if (const char* hex = std::getenv("MSG_BENCH_KEY_HEX")) {
        return crypto::from_hex(hex);
    }
    return crypto::shake256(crypto::to_bytes("message-timing-benchmark-key"), 32);
}

static bool recv_all_timed(int fd, void* buf, size_t len, uint64_t& first_byte_tai_ns, uint64_t& first_byte_mono_ns) {
    uint8_t* out = static_cast<uint8_t*>(buf);
    size_t have = 0;
    while (have < len) {
        ssize_t n = ::recv(fd, out + have, len - have, 0);
        if (n == 0) return false;
        if (n < 0) {
            if (errno == EINTR) continue;
            throw std::runtime_error(std::strerror(errno));
        }
        if (first_byte_tai_ns == 0) {
            first_byte_tai_ns = mtbench::now_tai_ns();
            first_byte_mono_ns = mtbench::now_mono_ns();
        }
        have += static_cast<size_t>(n);
    }
    return true;
}

static mtbench::TimedReceive recv_request_timed(int fd) {
    uint8_t header[4];
    mtbench::TimedReceive timed;
    uint64_t first_byte_mono_ns = 0;
    if (!recv_all_timed(fd, header, sizeof(header), timed.first_byte_tai_ns, first_byte_mono_ns)) {
        return timed;
    }

    uint32_t len = (static_cast<uint32_t>(header[0]) << 24) |
                   (static_cast<uint32_t>(header[1]) << 16) |
                   (static_cast<uint32_t>(header[2]) << 8) |
                   static_cast<uint32_t>(header[3]);
    timed.payload.resize(len);
    if (len > 0 && !recv_all_timed(fd, timed.payload.data(), len, timed.first_byte_tai_ns, first_byte_mono_ns)) {
        timed.payload.clear();
        return timed;
    }
    uint64_t frame_done_mono_ns = mtbench::now_mono_ns();
    timed.frame_done_tai_ns = mtbench::now_tai_ns();
    timed.receive_duration_ns = frame_done_mono_ns - first_byte_mono_ns;
    return timed;
}

static void handle_client(int fd) {
    crypto::Bytes key = bench_key();
    try {
        while (true) {
            mtbench::TimedReceive timed = recv_request_timed(fd);
            if (timed.payload.empty()) break;

            mtbench::RequestFrame request;
            if (!mtbench::parse_request(timed.payload, request)) {
                break;
            }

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

            crypto::Bytes payload = mtbench::serialize_ack(ack);
            proto::send_message(fd, payload);
        }
    } catch (...) {
    }
    ::close(fd);
}

int main(int argc, char** argv) {
    crypto_offload::parse_args(argc, argv);
    std::string bind_ip = "0.0.0.0";
    uint16_t port = 5030;
    for (int i = 1; i + 1 < argc; i += 2) {
        if (std::strcmp(argv[i], "--bind-ip") == 0) bind_ip = argv[i + 1];
        if (std::strcmp(argv[i], "--port") == 0) port = static_cast<uint16_t>(std::atoi(argv[i + 1]));
    }

    int listen_fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        std::perror("socket");
        return 1;
    }
    int one = 1;
    ::setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    ::setsockopt(listen_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (::inet_pton(AF_INET, bind_ip.c_str(), &addr.sin_addr) != 1) {
        std::fprintf(stderr, "Invalid bind IP\n");
        return 1;
    }
    if (::bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        std::perror("bind");
        return 1;
    }
    if (::listen(listen_fd, 128) < 0) {
        std::perror("listen");
        return 1;
    }

    std::printf("[message_timing_server] listening on %s:%u\n", bind_ip.c_str(), port);
    std::vector<std::thread> workers;
    while (true) {
        sockaddr_in client_addr{};
        socklen_t client_len = sizeof(client_addr);
        int client_fd = ::accept(listen_fd, reinterpret_cast<sockaddr*>(&client_addr), &client_len);
        if (client_fd < 0) {
            if (errno == EINTR) continue;
            std::perror("accept");
            break;
        }
        workers.emplace_back(handle_client, client_fd);
    }

    for (std::thread& worker : workers) {
        if (worker.joinable()) worker.join();
    }
    ::close(listen_fd);
    crypto_offload::shutdown();
    return 0;
}