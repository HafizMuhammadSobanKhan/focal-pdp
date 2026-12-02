// SPDX-License-Identifier: BSD-3-Clause
// Transport helpers for the Gazelle (lwIP + DPDK) experiment.
//
// Gazelle (openEuler) intercepts POSIX socket calls at runtime via
// LD_PRELOAD of libos_api.so.  This means:
//   - We use STANDARD socket(), send(), recv(), epoll_wait(), etc.
//   - No special API (no ff_*, no tle_*, no seastar::*)
//   - At runtime, Gazelle's lstack daemon hijacks these calls and
//     routes them through a lwIP TCP/IP stack running on DPDK.
//   - The binary is compiled as a normal Linux application.
//
// Architecture:
//   Application (POSIX API) --LD_PRELOAD--> libos_api.so
//       --> shared memory ring --> lstack daemon (lwIP + DPDK)
//           --> NIC (kernel bypass)
//
// This transport layer is essentially identical to standard Linux
// TCP sockets — the kernel bypass happens transparently.

#pragma once

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cerrno>
#include <csignal>
#include <atomic>
#include <chrono>
#include <fstream>
#include <string>
#include <algorithm>

#include <unistd.h>
#include <sys/socket.h>
#include <sys/epoll.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <fcntl.h>

#include "config.hpp"
#include "crypto.hpp"
#include "protocol.hpp"

namespace gazelle {

// ═══════════════════════════════════════════════════════════════════════════
//  Global stats (lock-free counters)
// ═══════════════════════════════════════════════════════════════════════════

struct Stats {
    std::atomic<uint64_t> rx_messages{0};
    std::atomic<uint64_t> tx_messages{0};
    std::atomic<uint64_t> rx_bytes{0};
    std::atomic<uint64_t> tx_bytes{0};
    std::atomic<uint64_t> handshakes{0};
};

inline Stats g_stats;
inline std::atomic<bool> g_stop{false};

inline void signal_handler(int sig) {
    printf("\n[SIG] Caught signal %d, shutting down...\n", sig);
    g_stop.store(true, std::memory_order_relaxed);
}

// ═══════════════════════════════════════════════════════════════════════════
//  POSIX send_all — standard send() with loop (intercepted by Gazelle)
// ═══════════════════════════════════════════════════════════════════════════

inline ssize_t send_all(int fd, const void* buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = ::send(fd, (const uint8_t*)buf + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) return (ssize_t)sent;
            return -1;
        }
        if (n == 0) return -1;
        sent += (size_t)n;
    }
    return (ssize_t)sent;
}

// Per-fd pending-send buffer for data that could not be sent immediately.
struct PendingSend {
    crypto::Bytes buf;
    size_t        offset = 0;
    size_t remaining() const { return buf.size() - offset; }
};

// Flush as much of a pending-send buffer as possible.
// Returns true when the buffer is fully drained.
inline bool flush_pending(int fd, PendingSend& ps) {
    if (ps.remaining() == 0) return true;
    ssize_t n = send_all(fd, ps.buf.data() + ps.offset, ps.remaining());
    if (n < 0) return false;  // hard error
    ps.offset += (size_t)n;
    if (ps.remaining() == 0) {
        ps.buf.clear();
        ps.offset = 0;
        return true;
    }
    return false;  // still have unsent data
}

// Send a length-prefixed framed message.
inline bool send_message(int fd, const crypto::Bytes& payload) {
    crypto::Bytes frame = proto::frame_message(payload);
    ssize_t n = send_all(fd, frame.data(), frame.size());
    if (n < 0) return false;
    if ((size_t)n < frame.size()) return false;  // partial — buffer full
    g_stats.tx_messages++;
    g_stats.tx_bytes += frame.size();
    return true;
}

inline bool send_message(int fd, const std::string& payload) {
    crypto::Bytes b(payload.begin(), payload.end());
    return send_message(fd, b);
}

// Recv into a StreamBuffer, try to extract a complete message.
// Non-blocking: returns false immediately if no data available.
inline bool try_recv_message(int fd, proto::StreamBuffer& sbuf, crypto::Bytes& out) {
    if (sbuf.try_extract(out)) return true;

    uint8_t tmp[65536];
    while (true) {
        ssize_t n = ::recv(fd, tmp, sizeof(tmp), 0);
        if (n > 0) {
            sbuf.append(tmp, (size_t)n);
            g_stats.rx_bytes += (size_t)n;
        } else {
            break;
        }
    }
    return sbuf.try_extract(out);
}

// Blocking recv of one complete framed message (with timeout).
// Spins on recv() — suitable for the event loop.
inline crypto::Bytes recv_message_blocking(int fd, proto::StreamBuffer& sbuf,
                                            double timeout_sec = 0) {
    crypto::Bytes out;

    // Check buffered data first
    if (sbuf.try_extract(out)) return out;

    auto deadline = std::chrono::steady_clock::now() +
                    std::chrono::duration<double>(timeout_sec > 0 ? timeout_sec : 60.0);

    while (!g_stop.load(std::memory_order_relaxed)) {
        uint8_t tmp[65536];
        ssize_t n = ::recv(fd, tmp, sizeof(tmp), 0);
        if (n > 0) {
            sbuf.append(tmp, (size_t)n);
            g_stats.rx_bytes += (size_t)n;
            if (sbuf.try_extract(out)) return out;
        } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            break;  // Real error
        }

        if (timeout_sec > 0 && std::chrono::steady_clock::now() >= deadline)
            break;
    }
    return {};
}

// ═══════════════════════════════════════════════════════════════════════════
//  Socket setup helpers (standard POSIX — Gazelle intercepts at runtime)
// ═══════════════════════════════════════════════════════════════════════════

// Configure a TCP socket for maximum performance
inline void tune_socket(int fd) {
    // TCP_NODELAY — disable Nagle for minimum latency
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    // Enlarge socket buffers for high throughput
    int sndbuf = cfg::SNDBUF_SIZE;
    int rcvbuf = cfg::RCVBUF_SIZE;
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    // Non-blocking for epoll-driven I/O
    int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

// Create a server-side listening socket (standard POSIX)
inline int create_listen_socket(const char* bind_ip, uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        fprintf(stderr, "[GAZELLE] socket failed: %s\n", strerror(errno));
        return -1;
    }

    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));

    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = inet_addr(bind_ip);

    if (bind(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        fprintf(stderr, "[GAZELLE] bind failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }

    if (listen(fd, cfg::TCP_BACKLOG) < 0) {
        fprintf(stderr, "[GAZELLE] listen failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }

    // Non-blocking for epoll
    int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    printf("[GAZELLE] Listening on %s:%u (fd=%d)\n", bind_ip, port, fd);
    return fd;
}

// ═══════════════════════════════════════════════════════════════════════════
//  CSV stats logger
// ═══════════════════════════════════════════════════════════════════════════

class StatsLogger {
public:
    void init(const std::string& path) {
        f_.open(path);
        f_ << "timestamp,iface,rx_pps,tx_pps,rx_mbps,tx_mbps\n";
        f_.flush();
        prev_time_ = std::chrono::steady_clock::now();
    }

    // Call periodically from the event loop
    void tick() {
        auto now = std::chrono::steady_clock::now();
        double dt = std::chrono::duration<double>(now - prev_time_).count();
        if (dt < 1.0) return;  // Log at ~1 Hz

        double rx_pps = (g_stats.rx_messages - prev_rx_) / dt;
        double tx_pps = (g_stats.tx_messages - prev_tx_) / dt;
        double rx_mbps = (g_stats.rx_bytes - prev_rx_b_) * 8.0 / (dt * 1e6);
        double tx_mbps = (g_stats.tx_bytes - prev_tx_b_) * 8.0 / (dt * 1e6);

        auto ts = std::chrono::system_clock::to_time_t(
            std::chrono::system_clock::now());

        char line[256];
        snprintf(line, sizeof(line), "%ld,%s,%d,%d,%.3f,%.3f\n",
                 (long)ts, cfg::INTERFACE,
                 (int)std::max(0.0, rx_pps),
                 (int)std::max(0.0, tx_pps),
                 std::max(0.0, rx_mbps),
                 std::max(0.0, tx_mbps));
        f_ << line;
        f_.flush();

        prev_rx_ = g_stats.rx_messages;
        prev_tx_ = g_stats.tx_messages;
        prev_rx_b_ = g_stats.rx_bytes;
        prev_tx_b_ = g_stats.tx_bytes;
        prev_time_ = now;
    }

    void close() { f_.close(); }

private:
    std::ofstream f_;
    std::chrono::steady_clock::time_point prev_time_;
    uint64_t prev_rx_ = 0, prev_tx_ = 0;
    uint64_t prev_rx_b_ = 0, prev_tx_b_ = 0;
};

}  // namespace gazelle
