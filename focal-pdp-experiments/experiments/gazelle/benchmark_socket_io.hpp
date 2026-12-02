#pragma once

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

#include <fcntl.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../default_sockets/crypto.hpp"

namespace gazbench {

using Bytes = crypto::Bytes;

inline constexpr uint32_t kMaxFrameSize = 1u << 22;
inline constexpr int kSocketBufSize = 1 << 20;
inline constexpr int kPollSliceMs = 50;

class StreamBuffer {
public:
    void append(const uint8_t* data, size_t len) {
        buf_.insert(buf_.end(), data, data + len);
    }

    bool try_extract(Bytes& out) {
        if (buf_.size() < 4) return false;

        uint32_t len = (static_cast<uint32_t>(buf_[0]) << 24) |
                       (static_cast<uint32_t>(buf_[1]) << 16) |
                       (static_cast<uint32_t>(buf_[2]) << 8) |
                       static_cast<uint32_t>(buf_[3]);
        if (len > kMaxFrameSize) {
            throw std::runtime_error("Message too large: " + std::to_string(len));
        }
        if (buf_.size() < 4u + len) return false;

        out.assign(buf_.begin() + 4, buf_.begin() + 4 + len);
        buf_.erase(buf_.begin(), buf_.begin() + 4 + len);
        return true;
    }

private:
    Bytes buf_;
};

inline std::chrono::steady_clock::time_point deadline_after(int timeout_ms) {
    return std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
}

inline int current_socket_error(int fd) {
    int so_error = 0;
    socklen_t so_len = sizeof(so_error);
    if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_error, &so_len) != 0) {
        return errno;
    }
    return so_error;
}

inline void wait_for_event(int fd, short events,
                           const std::chrono::steady_clock::time_point& deadline,
                           const char* op_name) {
    while (true) {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            throw std::runtime_error(std::string(op_name) + " timed out");
        }

        int timeout_ms = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        if (timeout_ms > kPollSliceMs) timeout_ms = kPollSliceMs;
        if (timeout_ms < 1) timeout_ms = 1;

        struct pollfd pfd{};
        pfd.fd = fd;
        pfd.events = static_cast<short>(events | POLLERR | POLLHUP | POLLNVAL);
        int pr = ::poll(&pfd, 1, timeout_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            throw std::runtime_error(std::string("poll failed: ") + std::strerror(errno));
        }
        if (pr == 0) continue;

        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            int so_error = current_socket_error(fd);
            if (so_error != 0) {
                throw std::runtime_error(std::string(op_name) + " failed: " + std::strerror(so_error));
            }
            if (pfd.revents & POLLHUP) {
                throw std::runtime_error(std::string(op_name) + " failed: connection closed");
            }
        }

        if (pfd.revents & events) {
            return;
        }
    }
}

inline void tune_socket(int fd) {
    int one = 1;
    ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    int sndbuf = kSocketBufSize;
    int rcvbuf = kSocketBufSize;
    ::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
    ::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        throw std::runtime_error(std::string("fcntl(F_GETFL) failed: ") + std::strerror(errno));
    }
    if (::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        throw std::runtime_error(std::string("fcntl(F_SETFL) failed: ") + std::strerror(errno));
    }
}

inline void send_message(int fd, const Bytes& payload, int timeout_ms = 10000) {
    Bytes frame;
    frame.reserve(4 + payload.size());
    uint32_t len = static_cast<uint32_t>(payload.size());
    frame.push_back(static_cast<uint8_t>((len >> 24) & 0xff));
    frame.push_back(static_cast<uint8_t>((len >> 16) & 0xff));
    frame.push_back(static_cast<uint8_t>((len >> 8) & 0xff));
    frame.push_back(static_cast<uint8_t>(len & 0xff));
    frame.insert(frame.end(), payload.begin(), payload.end());

    size_t sent = 0;
    auto deadline = deadline_after(timeout_ms);
    while (sent < frame.size()) {
        ssize_t n = ::send(fd, frame.data() + sent, frame.size() - sent, MSG_NOSIGNAL);
        if (n > 0) {
            sent += static_cast<size_t>(n);
            continue;
        }
        if (n == 0) {
            throw std::runtime_error("connection closed during send");
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            wait_for_event(fd, POLLOUT, deadline, "send");
            continue;
        }
        throw std::runtime_error(std::string("send failed: ") + std::strerror(errno));
    }
}

inline Bytes recv_message(int fd, StreamBuffer& stream, int timeout_ms = 10000) {
    Bytes out;
    if (stream.try_extract(out)) return out;

    auto deadline = deadline_after(timeout_ms);
    uint8_t tmp[65536];
    while (true) {
        ssize_t n = ::recv(fd, tmp, sizeof(tmp), 0);
        if (n > 0) {
            stream.append(tmp, static_cast<size_t>(n));
            if (stream.try_extract(out)) return out;
            continue;
        }
        if (n == 0) {
            throw std::runtime_error("Connection closed during recv");
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            wait_for_event(fd, POLLIN, deadline, "recv");
            if (stream.try_extract(out)) return out;
            continue;
        }
        throw std::runtime_error(std::string("recv failed: ") + std::strerror(errno));
    }
}

}  // namespace gazbench