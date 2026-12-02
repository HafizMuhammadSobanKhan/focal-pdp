#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <stdexcept>

#include "../fstack-dpdk/config.hpp"
#include "../fstack-dpdk/crypto.hpp"
#include "../fstack-dpdk/protocol.hpp"
#include "../fstack-dpdk/fstack_transport.hpp"
#include "message_timing_common.hpp"
#include "../../common/crypto_offload.hpp"

struct ClientConn {
    int fd = -1;
    proto::StreamBuffer sbuf;
};

static int g_listen_fd = -1;
static int g_epoll_fd = -1;
static std::map<int, ClientConn> g_clients;

static crypto::Bytes bench_key() {
    if (const char* hex = std::getenv("MSG_BENCH_KEY_HEX")) return crypto::from_hex(hex);
    return crypto::shake256(crypto::to_bytes("message-timing-benchmark-key"), 32);
}

static bool try_recv_timed(int fd, proto::StreamBuffer& sbuf, mtbench::TimedReceive& timed) {
    if (sbuf.try_extract(timed.payload)) {
        timed.first_byte_tai_ns = mtbench::now_tai_ns();
        timed.frame_done_tai_ns = timed.first_byte_tai_ns;
        timed.receive_duration_ns = 0;
        return true;
    }

    uint64_t first_byte_mono_ns = 0;
    uint8_t tmp[65536];
    while (true) {
        ssize_t n = ff_recv(fd, tmp, sizeof(tmp), 0);
        if (n > 0) {
            if (timed.first_byte_tai_ns == 0) {
                timed.first_byte_tai_ns = mtbench::now_tai_ns();
                first_byte_mono_ns = mtbench::now_mono_ns();
            }
            sbuf.append(tmp, static_cast<size_t>(n));
            if (sbuf.try_extract(timed.payload)) {
                uint64_t done_mono_ns = mtbench::now_mono_ns();
                timed.frame_done_tai_ns = mtbench::now_tai_ns();
                timed.receive_duration_ns = done_mono_ns - first_byte_mono_ns;
                return true;
            }
            continue;
        }
        break;
    }
    return false;
}

static int server_loop(void*) {
    crypto::Bytes key = bench_key();
    epoll_event events[256];
    int nev = ff_epoll_wait(g_epoll_fd, events, 256, 0);
    for (int i = 0; i < nev; ++i) {
        int fd = events[i].data.fd;
        if (fd == g_listen_fd) {
            while (true) {
                sockaddr_in addr{};
                socklen_t len = sizeof(addr);
                int client_fd = ff_accept(g_listen_fd, reinterpret_cast<linux_sockaddr*>(&addr), &len);
                if (client_fd < 0) break;
                fstack::tune_socket(client_fd);
                epoll_event ev{};
                ev.data.fd = client_fd;
                ev.events = EPOLLIN | EPOLLET;
                ff_epoll_ctl(g_epoll_fd, EPOLL_CTL_ADD, client_fd, &ev);
                g_clients[client_fd] = ClientConn{client_fd, proto::StreamBuffer{}};
            }
            continue;
        }

        auto it = g_clients.find(fd);
        if (it == g_clients.end()) continue;
        try {
            mtbench::TimedReceive timed;
            if (!try_recv_timed(fd, it->second.sbuf, timed)) continue;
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
            mtbench::Bytes response = mtbench::serialize_ack(ack);
            if (!fstack::send_message(fd, response)) throw std::runtime_error("send failure");
        } catch (...) {
            ff_epoll_ctl(g_epoll_fd, EPOLL_CTL_DEL, fd, nullptr);
            ff_close(fd);
            g_clients.erase(fd);
        }
    }
    return 0;
}

int main(int argc, char** argv) {
    crypto_offload::parse_args(argc, argv);
    ff_init(argc, argv);
    g_listen_fd = fstack::create_listen_socket(cfg::SERVER_IP, 5030);
    if (g_listen_fd < 0) return 1;
    g_epoll_fd = ff_epoll_create(1024);
    if (g_epoll_fd < 0) return 1;

    epoll_event ev{};
    ev.data.fd = g_listen_fd;
    ev.events = EPOLLIN;
    ff_epoll_ctl(g_epoll_fd, EPOLL_CTL_ADD, g_listen_fd, &ev);
    std::printf("[message_timing_server_fstack] listening on %s:%d\n", cfg::SERVER_IP, 5030);
    ff_run(server_loop, nullptr);
    return 0;
}