// SPDX-License-Identifier: BSD-3-Clause
// F-Stack transport layer — userspace TCP via FreeBSD stack on DPDK.
//
// F-Stack provides POSIX-like socket APIs (ff_socket, ff_connect,
// ff_send, ff_recv, etc.) that run entirely in userspace over DPDK.
//
// Key performance features:
//  - Full kernel bypass: NIC → DPDK PMD → FreeBSD TCP → application
//  - No system calls on the data path (everything is a function call)
//  - No context switches between kernel and userspace
//  - TCP handles segmentation, retransmission, congestion — no manual frag
//  - Epoll-like event model (ff_epoll) for I/O multiplexing
//
// Architecture vs raw DPDK:
//  - Raw DPDK:  app → custom UDP → DPDK PMD → NIC  (manual everything)
//  - F-Stack:   app → ff_socket TCP → FreeBSD TCP → DPDK PMD → NIC
//
// The F-Stack event loop must run on the DPDK lcore.  We use ff_run()
// which calls our loop function repeatedly — all I/O happens inside
// that callback.

#pragma once

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <atomic>
#include <chrono>
#include <functional>
#include <string>
#include <thread>
#include <fstream>
#include <vector>

#include <arpa/inet.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <unistd.h>

// F-Stack headers
#include <ff_api.h>
#include <ff_config.h>
#include <ff_epoll.h>

// DPDK headers (for port statistics)
#include <rte_ethdev.h>

#include "config.hpp"
#include "protocol.hpp"

namespace fstack {

// ═══════════════════════════════════════════════════════════════════════════
//  Global state
// ═══════════════════════════════════════════════════════════════════════════

inline std::atomic<bool> g_stop{false};

inline void signal_handler(int) { g_stop.store(true, std::memory_order_relaxed); }

// ═══════════════════════════════════════════════════════════════════════════
//  Stats tracking
// ═══════════════════════════════════════════════════════════════════════════

struct Stats {
    uint64_t rx_messages  = 0;
    uint64_t tx_messages  = 0;
    uint64_t rx_bytes     = 0;
    uint64_t tx_bytes     = 0;
    uint64_t handshakes   = 0;
};

inline Stats g_stats;

// ═══════════════════════════════════════════════════════════════════════════
//  TCP helpers — length-prefixed send/recv over F-Stack sockets
// ═══════════════════════════════════════════════════════════════════════════

// Send as many bytes as possible without blocking.
// Returns number of bytes actually sent (may be less than len on EAGAIN).
// Returns -1 on hard error.
inline ssize_t ff_send_all(int fd, const void* buf, size_t len) {
    const uint8_t* p = (const uint8_t*)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = ff_send(fd, p + sent, len - sent, 0);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                // Send buffer full — return what we sent so far so the
                // caller can return control to ff_run() and let the TCP
                // stack drain the buffer before retrying.
                break;
            }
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
    ssize_t n = ff_send_all(fd, ps.buf.data() + ps.offset, ps.remaining());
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
// Returns true if the entire message was accepted into the TCP send buffer.
// Returns false if the send buffer was full (EAGAIN) — the message is
// silently dropped.  Callers that need reliability should check the return
// value and stop sending until the next event-loop iteration.
inline bool send_message(int fd, const crypto::Bytes& payload) {
    crypto::Bytes frame = proto::frame_message(payload);
    ssize_t n = ff_send_all(fd, frame.data(), frame.size());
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
// Returns true if a message was extracted.
// Non-blocking: returns false immediately if no data available.
inline bool try_recv_message(int fd, proto::StreamBuffer& sbuf, crypto::Bytes& out) {
    if (sbuf.try_extract(out)) return true;

    uint8_t tmp[65536];
    while (true) {
        ssize_t n = ff_recv(fd, tmp, sizeof(tmp), 0);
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
// In F-Stack, "blocking" means we spin-poll within the event loop.
// Returns empty Bytes on timeout/error.
inline crypto::Bytes recv_message_blocking(int fd, proto::StreamBuffer& sbuf,
                                            double timeout_sec = 0) {
    crypto::Bytes out;

    // Check buffered data first
    if (sbuf.try_extract(out)) return out;

    auto deadline = std::chrono::steady_clock::now() +
                    std::chrono::duration<double>(timeout_sec > 0 ? timeout_sec : 60.0);

    while (!g_stop.load(std::memory_order_relaxed)) {
        uint8_t tmp[65536];
        ssize_t n = ff_recv(fd, tmp, sizeof(tmp), 0);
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
//  Socket setup helpers
// ═══════════════════════════════════════════════════════════════════════════

// Configure a TCP socket for maximum performance
inline void tune_socket(int fd) {
    // TCP_NODELAY — disable Nagle for minimum latency
    int one = 1;
    ff_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    // Enlarge socket buffers for high throughput
    int sndbuf = cfg::SNDBUF_SIZE;
    int rcvbuf = cfg::RCVBUF_SIZE;
    ff_setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
    ff_setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    // Non-blocking for epoll-driven I/O
    int flags = ff_fcntl(fd, F_GETFL, 0);
    ff_fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

// ═══════════════════════════════════════════════════════════════════════════
//  DPDK port statistics (bypasses F-Stack, queries NIC driver directly)
// ═══════════════════════════════════════════════════════════════════════════

inline void print_dpdk_stats(int port_id = 0) {
    struct rte_eth_stats stats;
    if (rte_eth_stats_get(port_id, &stats) == 0) {
        printf("[DPDK] port%d: TX_pkts=%lu RX_pkts=%lu | "
               "tx_err=%lu rx_err=%lu missed=%lu no_mbuf=%lu\n",
               port_id,
               (unsigned long)stats.opackets, (unsigned long)stats.ipackets,
               (unsigned long)stats.oerrors, (unsigned long)stats.ierrors,
               (unsigned long)stats.imissed, (unsigned long)stats.rx_nombuf);
    } else {
        printf("[DPDK] rte_eth_stats_get failed\n");
    }
}

// ═══════════════════════════════════════════════════════════════════════════
//  Static ARP entry via ff_rtioctl (FreeBSD routing message)
//
//  When both endpoints use DPDK (kernel bypass), the kernel ARP table
//  is not available.  F-Stack's FreeBSD TCP stack handles ARP, but
//  adding a static entry avoids the ARP request/reply exchange.
// ═══════════════════════════════════════════════════════════════════════════

// FreeBSD structures (manually defined — can't include FreeBSD kernel headers
// alongside Linux headers without conflicts)
namespace bsd {

struct rt_metrics {
    unsigned long rmx_locks, rmx_mtu, rmx_hopcount, rmx_expire;
    unsigned long rmx_recvpipe, rmx_sendpipe, rmx_ssthresh;
    unsigned long rmx_rtt, rmx_rttvar, rmx_pksent;
    unsigned long rmx_weight, rmx_nhidx, rmx_filler[2];
};

struct rt_msghdr {
    unsigned short rtm_msglen;
    unsigned char  rtm_version;
    unsigned char  rtm_type;
    unsigned short rtm_index;
    unsigned short _rtm_spare1;
    int            rtm_flags;
    int            rtm_addrs;
    int            rtm_pid;
    int            rtm_seq;
    int            rtm_errno;
    int            rtm_fmask;
    unsigned long  rtm_inits;
    struct rt_metrics rtm_rmx;
};

struct sockaddr_in_bsd {
    uint8_t        sin_len;
    uint8_t        sin_family;
    uint16_t       sin_port;
    struct in_addr sin_addr;
    char           sin_zero[8];
};

struct sockaddr_dl_bsd {
    uint8_t  sdl_len;
    uint8_t  sdl_family;
    uint16_t sdl_index;
    uint8_t  sdl_type;
    uint8_t  sdl_nlen;
    uint8_t  sdl_alen;
    uint8_t  sdl_slen;
    char     sdl_data[46];
};

constexpr int BSD_AF_LINK     = 18;
constexpr int BSD_IFT_ETHER   = 6;
constexpr int BSD_RTM_VERSION = 5;
constexpr int BSD_RTM_ADD     = 0x1;
constexpr int BSD_RTF_UP      = 0x1;
constexpr int BSD_RTF_HOST    = 0x4;
constexpr int BSD_RTF_LLDATA  = 0x400;
constexpr int BSD_RTF_STATIC  = 0x800;
constexpr int BSD_RTA_DST     = 0x1;
constexpr int BSD_RTA_GATEWAY = 0x2;

// FreeBSD SA_SIZE: round sa_len up to sizeof(long) alignment
inline size_t sa_size(const void* sa) {
    uint8_t len = ((const uint8_t*)sa)[0];
    if (len == 0) return sizeof(long);
    return 1 + ((len - 1) | (sizeof(long) - 1));
}

} // namespace bsd

inline int get_fstack_ifindex() {
    int sock = ff_socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) return 0;

    struct ifreq ifr{};
    const char* names[] = {"f-stack-0", cfg::INTERFACE, "dpdk0"};

    for (const char* name : names) {
        memset(&ifr, 0, sizeof(ifr));
        std::snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", name);
        if (ff_ioctl(sock, SIOCGIFINDEX, &ifr) == 0 && ifr.ifr_ifindex > 0) {
            ff_close(sock);
            return ifr.ifr_ifindex;
        }
    }

    ff_close(sock);
    return 0;
}

// Add a static ARP entry: tells F-Stack's FreeBSD TCP stack the MAC for an IP
inline bool add_static_arp(const char* ip, const uint8_t mac[6]) {
    uint8_t buf[512];
    memset(buf, 0, sizeof(buf));

    auto* rtm = (bsd::rt_msghdr*)buf;
    uint8_t* cp = buf + sizeof(bsd::rt_msghdr);

    // DST: target IP address (FreeBSD sockaddr_in with sa_len)
    auto* sin = (bsd::sockaddr_in_bsd*)cp;
    sin->sin_len    = sizeof(bsd::sockaddr_in_bsd);  // 16
    sin->sin_family = AF_INET;
    sin->sin_addr.s_addr = inet_addr(ip);
    cp += bsd::sa_size(sin);

    // GATEWAY: MAC address as sockaddr_dl
    auto* sdl = (bsd::sockaddr_dl_bsd*)cp;
    sdl->sdl_len    = 8 + 6;    // 8-byte header + 6-byte MAC = 14
    sdl->sdl_family = bsd::BSD_AF_LINK;
    sdl->sdl_index  = (uint16_t)get_fstack_ifindex();
    if (sdl->sdl_index == 0) {
        sdl->sdl_index = 1;
        printf("[ARP] Warning: could not resolve ifindex, using fallback ifindex=1\n");
    }
    sdl->sdl_type   = bsd::BSD_IFT_ETHER;
    sdl->sdl_nlen   = 0;
    sdl->sdl_alen   = 6;
    sdl->sdl_slen   = 0;
    memcpy(sdl->sdl_data, mac, 6);
    cp += bsd::sa_size(sdl);

    // Fill routing message header
    rtm->rtm_version = bsd::BSD_RTM_VERSION;
    rtm->rtm_type    = bsd::BSD_RTM_ADD;
    rtm->rtm_flags   = bsd::BSD_RTF_UP | bsd::BSD_RTF_HOST |
                       bsd::BSD_RTF_LLDATA | bsd::BSD_RTF_STATIC;
    rtm->rtm_addrs   = bsd::BSD_RTA_DST | bsd::BSD_RTA_GATEWAY;
    rtm->rtm_seq     = 1;
    rtm->rtm_msglen  = (unsigned short)(cp - buf);

    unsigned plen = rtm->rtm_msglen;
    int ret = ff_rtioctl(0, buf, &plen, sizeof(buf));

    // If rtioctl fails (e.g., permission denied), fall back to dynamic ARP
    if (ret != 0) {
        printf("[ARP] Static entry %s -> %02x:%02x:%02x:%02x:%02x:%02x : FAILED (%s), will use dynamic ARP\n",
               ip, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], strerror(errno));
        return true;  // Return true to continue - dynamic ARP will handle it
    }

    printf("[ARP] Static entry %s -> %02x:%02x:%02x:%02x:%02x:%02x : OK\n",
           ip, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return true;
}

// Create a server-side listening socket
inline int create_listen_socket(const char* bind_ip, uint16_t port) {
    int fd = ff_socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        fprintf(stderr, "[FSTACK] ff_socket failed: %s\n", strerror(errno));
        return -1;
    }

    int one = 1;
    ff_setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    ff_setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#ifdef SO_REUSEPORT_LB
    ff_setsockopt(fd, SOL_SOCKET, SO_REUSEPORT_LB, &one, sizeof(one));
#endif

    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = inet_addr(bind_ip);

    if (ff_bind(fd, (struct linux_sockaddr*)&addr, sizeof(addr)) < 0) {
        fprintf(stderr, "[FSTACK] ff_bind failed: %s\n", strerror(errno));
        ff_close(fd);
        return -1;
    }

    if (ff_listen(fd, cfg::TCP_BACKLOG) < 0) {
        fprintf(stderr, "[FSTACK] ff_listen failed: %s\n", strerror(errno));
        ff_close(fd);
        return -1;
    }

    // Non-blocking for epoll
    int flags = ff_fcntl(fd, F_GETFL, 0);
    ff_fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    printf("[FSTACK] Listening on %s:%u (fd=%d)\n", bind_ip, port, fd);
    return fd;
}

// ═══════════════════════════════════════════════════════════════════════════
//  CSV stats logger (runs in the F-Stack event loop)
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

}  // namespace fstack
