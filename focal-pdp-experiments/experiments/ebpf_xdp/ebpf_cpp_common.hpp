// SPDX-License-Identifier: BSD-3-Clause
// Shared helpers for C++ eBPF/XDP AF_XDP experiment binaries.

#pragma once

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <optional>
#include <random>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

namespace ebpfcpp {

using Bytes = std::vector<uint8_t>;

// Mirrors xdp_loader.c constants.
inline constexpr uint32_t kQueueSize = 16384;
inline constexpr uint32_t kQueueMask = kQueueSize - 1;
inline constexpr uint32_t kFrameSize = 4096;
inline constexpr uint32_t kNumFrames = 4096;

inline constexpr const char* kDefaultServerIp = "10.10.0.2";
inline constexpr uint16_t kDefaultPort = 5020;
// Kernel name of the data NIC that XDP attaches to. Override at build time:
//   make CXXFLAGS_EXTRA='-DPQC_IFACE=\"ens1f0\"'
// Default matches DATA_IFACE in testbed.env.example.
#ifndef PQC_IFACE
#  define PQC_IFACE "enp2s0f1np1"
#endif
inline constexpr const char* kInterface = PQC_IFACE;
inline constexpr const char* kUnixPath = "/tmp/xdp_sock";
inline constexpr const char* kAlgorithmSuite = "KYBER768+DILITHIUM3+SHAKE256+AESGCM";
inline constexpr uint32_t kDefaultPayloadSize = 12;
inline constexpr const char* kLogFile = "pps_log.csv";
inline constexpr int kMonitorDurationSec = 60;
inline constexpr int kMonitorDelaySec = 0;

inline constexpr uint8_t kMsgTypeFrag = 0x01;
inline constexpr size_t kFragHeaderSize = 9;      // 1 + 4 + 2 + 2
inline constexpr size_t kFragMaxPayload = 1400;
inline constexpr double kFragTimeoutSec = 5.0;
inline constexpr uint8_t kMsgTypeData = 0x44;     // 'D'
inline constexpr uint8_t kDataFlagEncrypted = 0x01;
inline constexpr size_t kDataHeaderSize = 14;     // marker + flags + seq_u64 + payload_len_u32

inline constexpr double kHandshakeTimeoutSec = 5.0;
inline constexpr int kHandshakeRetries = 5;
inline constexpr double kDataRecvTimeoutSec = 0.5;
inline constexpr int kDataMaxRetries = 5;

inline uint16_t read_be16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

inline uint32_t read_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

inline void write_be16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[1] = static_cast<uint8_t>(v & 0xFF);
}

inline void write_be32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[3] = static_cast<uint8_t>(v & 0xFF);
}

inline uint64_t read_be64(const uint8_t* p) {
    return ((uint64_t)p[0] << 56) |
           ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) |
           ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) |
           ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8) |
           (uint64_t)p[7];
}

inline void write_be64(uint8_t* p, uint64_t v) {
    p[0] = static_cast<uint8_t>((v >> 56) & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 48) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 40) & 0xFF);
    p[3] = static_cast<uint8_t>((v >> 32) & 0xFF);
    p[4] = static_cast<uint8_t>((v >> 24) & 0xFF);
    p[5] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[6] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[7] = static_cast<uint8_t>(v & 0xFF);
}

inline Bytes build_data_message(int64_t seq,
                                bool encrypted,
                                const uint8_t* payload,
                                size_t payload_len) {
    Bytes out(kDataHeaderSize + payload_len);
    out[0] = kMsgTypeData;
    out[1] = encrypted ? kDataFlagEncrypted : 0;
    write_be64(out.data() + 2, static_cast<uint64_t>(seq));
    out[10] = static_cast<uint8_t>((payload_len >> 24) & 0xFF);
    out[11] = static_cast<uint8_t>((payload_len >> 16) & 0xFF);
    out[12] = static_cast<uint8_t>((payload_len >> 8) & 0xFF);
    out[13] = static_cast<uint8_t>(payload_len & 0xFF);
    if (payload_len > 0) {
        std::memcpy(out.data() + kDataHeaderSize, payload, payload_len);
    }
    return out;
}

inline bool parse_data_message(const uint8_t* data,
                               size_t len,
                               int64_t& seq,
                               bool& encrypted,
                               const uint8_t*& payload,
                               size_t& payload_len) {
    if (len < kDataHeaderSize || data[0] != kMsgTypeData) {
        return false;
    }

    size_t wire_len = ((size_t)data[10] << 24) |
                      ((size_t)data[11] << 16) |
                      ((size_t)data[12] << 8) |
                      (size_t)data[13];
    if (len != kDataHeaderSize + wire_len) {
        return false;
    }

    seq = static_cast<int64_t>(read_be64(data + 2));
    encrypted = (data[1] & kDataFlagEncrypted) != 0;
    payload = data + kDataHeaderSize;
    payload_len = wire_len;
    return true;
}

inline bool is_binary_data_message(const uint8_t* payload, size_t len) {
    return len >= kDataHeaderSize && payload[0] == kMsgTypeData;
}

inline bool is_data_message(const uint8_t* payload, size_t len) {
    return len > 0 && (payload[0] == '{' || payload[0] == kMsgTypeData);
}

inline std::string executable_dir() {
    char buf[1024] = {};
    ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n <= 0) return ".";
    buf[n] = '\0';
    std::string p(buf);
    auto slash = p.find_last_of('/');
    if (slash == std::string::npos) return ".";
    return p.substr(0, slash);
}

inline std::string map_ip_token(const std::string& token) {
    if (token == "0") return "192.168.3.1";
    if (token == "1") return "10.10.0.1";
    if (token == "2") return "10.10.0.2";
    if (token == "3") return "10.219.10.242";
    return token;
}

inline bool parse_bool_flag(const std::string& value, bool& out) {
    std::string v = value;
    for (char& c : v) c = static_cast<char>(::tolower(c));
    if (v == "yes" || v == "true" || v == "1" || v == "on" || v == "enabled") {
        out = true;
        return true;
    }
    if (v == "no" || v == "false" || v == "0" || v == "off" || v == "disabled") {
        out = false;
        return true;
    }
    return false;
}

inline uint32_t random_u32() {
    static thread_local std::mt19937 rng(std::random_device{}());
    static thread_local std::uniform_int_distribution<uint32_t> dist;
    return dist(rng);
}

inline Bytes canonical_serialize(const nlohmann::json& obj) {
    std::string s = obj.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    return Bytes(s.begin(), s.end());
}

inline uint32_t ip_from_string(const std::string& ip) {
    uint32_t ip_n = 0;
    if (inet_pton(AF_INET, ip.c_str(), &ip_n) != 1) {
        throw std::runtime_error("Invalid IPv4 address: " + ip);
    }
    return ip_n;
}

inline std::string ip_to_string(uint32_t ip_n) {
    char out[INET_ADDRSTRLEN] = {};
    in_addr addr{};
    addr.s_addr = ip_n;
    if (!inet_ntop(AF_INET, &addr, out, sizeof(out))) return "0.0.0.0";
    return std::string(out);
}

inline sockaddr_in make_sockaddr(uint32_t ip_n, uint16_t port_h) {
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = ip_n;
    sa.sin_port = htons(port_h);
    return sa;
}

struct UdpDatagram {
    bool valid = false;
    Bytes payload;
    uint32_t src_ip_n = 0;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
};

inline UdpDatagram parse_udp_frame(const Bytes& frame) {
    UdpDatagram pkt;
    const uint8_t* data = frame.data();
    size_t len = frame.size();

    if (len < 42) return pkt;

    uint16_t eth_type = read_be16(data + 12);
    size_t ip_off = 14;
    if (eth_type == 0x8100) {
        if (len < 46) return pkt;
        eth_type = read_be16(data + 16);
        ip_off = 18;
    }
    if (eth_type != 0x0800) return pkt;
    if (ip_off + 20 > len) return pkt;

    uint8_t ihl = static_cast<uint8_t>((data[ip_off] & 0x0F) * 4);
    uint8_t proto = data[ip_off + 9];
    if (proto != 17) return pkt;

    size_t udp_off = ip_off + ihl;
    if (udp_off + 8 > len) return pkt;

    uint16_t src_port = read_be16(data + udp_off);
    uint16_t dst_port = read_be16(data + udp_off + 2);
    uint16_t udp_len = read_be16(data + udp_off + 4);
    if (udp_len < 8) return pkt;

    size_t payload_off = udp_off + 8;
    size_t payload_len = static_cast<size_t>(udp_len - 8);
    if (payload_off + payload_len > len) return pkt;

    uint32_t src_ip_n = 0;
    std::memcpy(&src_ip_n, data + ip_off + 12, sizeof(src_ip_n));

    pkt.valid = true;
    pkt.src_ip_n = src_ip_n;
    pkt.src_port = src_port;
    pkt.dst_port = dst_port;
    pkt.payload.assign(data + payload_off, data + payload_off + payload_len);
    return pkt;
}

class XdpLoaderProcess {
public:
    XdpLoaderProcess() = default;
    ~XdpLoaderProcess() { stop(); }

    static bool is_running(const std::string& unix_path) {
        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) return false;

        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", unix_path.c_str());
        bool ok = (connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
        close(fd);
        return ok;
    }

    bool start(const std::string& interface,
               const std::string& unix_path,
               uint16_t port,
               const std::string& mode,
               int queues = 1,
               const std::string& binary_path = "") {
        if (mode != "server" && mode != "client") {
            std::fprintf(stderr, "[xdp_loader] Invalid mode: %s\n", mode.c_str());
            return false;
        }

        if (is_running(unix_path)) {
            external_ = true;
            std::fprintf(stderr, "[xdp_loader] Reusing running loader at %s\n", unix_path.c_str());
            return true;
        }

        std::string bin = binary_path.empty() ? (executable_dir() + "/xdp_loader") : binary_path;
        if (access(bin.c_str(), X_OK) != 0) {
            std::fprintf(stderr, "[xdp_loader] Binary not executable: %s\n", bin.c_str());
            return false;
        }

        unlink(unix_path.c_str());

        pid_ = fork();
        if (pid_ < 0) {
            std::perror("fork");
            return false;
        }

        if (pid_ == 0) {
            std::string port_s = std::to_string(port);
            std::string queues_s = std::to_string(queues > 0 ? queues : 1);
            execl(bin.c_str(),
                  bin.c_str(),
                  interface.c_str(),
                  unix_path.c_str(),
                  port_s.c_str(),
                  mode.c_str(),
                  queues_s.c_str(),
                  static_cast<char*>(nullptr));
            std::perror("execl xdp_loader");
            _exit(127);
        }

        for (int i = 0; i < 80; i++) {
            if (is_running(unix_path)) {
                started_ = true;
                std::fprintf(stderr, "[xdp_loader] Started PID=%d\n", static_cast<int>(pid_));
                return true;
            }

            int status = 0;
            pid_t rc = waitpid(pid_, &status, WNOHANG);
            if (rc == pid_) {
                std::fprintf(stderr, "[xdp_loader] Exited early (status=%d)\n", status);
                pid_ = -1;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }

        stop();
        return false;
    }

    void stop() {
        if (external_) {
            external_ = false;
            return;
        }
        if (!started_ || pid_ <= 0) return;

        kill(pid_, SIGTERM);
        int status = 0;
        for (int i = 0; i < 30; i++) {
            pid_t rc = waitpid(pid_, &status, WNOHANG);
            if (rc == pid_) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        waitpid(pid_, &status, WNOHANG);
        started_ = false;
        pid_ = -1;
    }

private:
    pid_t pid_ = -1;
    bool started_ = false;
    bool external_ = false;
};

struct SharedControl {
    uint32_t queue_head;
    uint32_t queue_tail;
    uint32_t ready_queue[kQueueSize];
    uint32_t ready_lengths[kQueueSize];

    uint32_t frame_size;
    uint32_t frame_count;
    uint32_t version;
    uint32_t filter_port;

    uint32_t running;
    uint64_t packets_captured;
    uint64_t packets_dropped;
    uint64_t frames_recycled;

    char pad[64];
};

class XdpReader {
public:
    XdpReader() = default;
    ~XdpReader() { close_reader(); }

    bool connect_reader(const std::string& unix_path, uint32_t queue_id) {
        close_reader();

        unix_fd_ = socket(AF_UNIX, SOCK_STREAM, 0);
        if (unix_fd_ < 0) {
            std::perror("socket(AF_UNIX)");
            return false;
        }

        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", unix_path.c_str());
        if (connect(unix_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
            std::perror("connect(unix)");
            close_reader();
            return false;
        }

        uint32_t qid_n = htonl(queue_id);
        if (send_all(unix_fd_, &qid_n, sizeof(qid_n)) < 0) {
            std::perror("send queue_id");
            close_reader();
            return false;
        }

        umem_fd_ = recv_fd(unix_fd_);
        ctrl_fd_ = recv_fd(unix_fd_);
        if (umem_fd_ < 0 || ctrl_fd_ < 0) {
            std::fprintf(stderr, "[XdpReader] Failed to receive FDs\n");
            close_reader();
            return false;
        }

        uint32_t meta[3] = {};
        if (recv_all(unix_fd_, meta, sizeof(meta)) < 0) {
            std::fprintf(stderr, "[XdpReader] Failed to receive metadata\n");
            close_reader();
            return false;
        }

        frame_size_ = ntohl(meta[0]);
        frame_count_ = ntohl(meta[1]);
        version_ = ntohl(meta[2]);

        if (frame_size_ == 0 || frame_count_ == 0) {
            std::fprintf(stderr, "[XdpReader] Invalid metadata\n");
            close_reader();
            return false;
        }

        umem_size_ = static_cast<size_t>(frame_size_) * static_cast<size_t>(frame_count_);
        umem_ = static_cast<uint8_t*>(mmap(nullptr, umem_size_, PROT_READ | PROT_WRITE,
                                           MAP_SHARED, umem_fd_, 0));
        if (umem_ == MAP_FAILED) {
            std::perror("mmap umem");
            umem_ = nullptr;
            close_reader();
            return false;
        }

        struct stat st {};
        if (fstat(ctrl_fd_, &st) < 0 || st.st_size <= 0) {
            std::perror("fstat ctrl");
            close_reader();
            return false;
        }

        ctrl_size_ = static_cast<size_t>(st.st_size);
        ctrl_ = static_cast<SharedControl*>(mmap(nullptr, ctrl_size_, PROT_READ | PROT_WRITE,
                                                 MAP_SHARED, ctrl_fd_, 0));
        if (ctrl_ == MAP_FAILED) {
            std::perror("mmap ctrl");
            ctrl_ = nullptr;
            close_reader();
            return false;
        }

        local_tail_ = __atomic_load_n(&ctrl_->queue_tail, __ATOMIC_ACQUIRE);
        return true;
    }

    bool is_running() const {
        if (!ctrl_) return false;
        return __atomic_load_n(&ctrl_->running, __ATOMIC_ACQUIRE) != 0;
    }

    bool recv_frame(Bytes& out_frame, double timeout_sec) {
        out_frame.clear();
        if (!ctrl_ || !umem_) return false;

        auto deadline = std::chrono::steady_clock::now();
        bool has_deadline = (timeout_sec >= 0.0);
        if (has_deadline) {
            deadline += std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                std::chrono::duration<double>(timeout_sec));
        }

        while (is_running()) {
            uint32_t head = __atomic_load_n(&ctrl_->queue_head, __ATOMIC_ACQUIRE);
            if (local_tail_ != head) {
                uint32_t slot = local_tail_ & kQueueMask;
                uint32_t off = ctrl_->ready_queue[slot];
                uint32_t len = ctrl_->ready_lengths[slot];

                local_tail_++;
                __atomic_store_n(&ctrl_->queue_tail, local_tail_, __ATOMIC_RELEASE);

                if (len == 0) continue;
                if (static_cast<size_t>(off) + static_cast<size_t>(len) > umem_size_) continue;

                out_frame.assign(umem_ + off, umem_ + off + len);
                return true;
            }

            if (has_deadline && std::chrono::steady_clock::now() >= deadline) {
                return false;
            }

            std::this_thread::sleep_for(std::chrono::microseconds(50));
        }

        return false;
    }

    void close_reader() {
        if (ctrl_ && ctrl_ != MAP_FAILED) {
            __atomic_store_n(&ctrl_->queue_tail, local_tail_, __ATOMIC_RELEASE);
            munmap(ctrl_, ctrl_size_);
        }
        ctrl_ = nullptr;
        ctrl_size_ = 0;

        if (umem_ && umem_ != MAP_FAILED) munmap(umem_, umem_size_);
        umem_ = nullptr;
        umem_size_ = 0;

        if (umem_fd_ >= 0) close(umem_fd_);
        umem_fd_ = -1;
        if (ctrl_fd_ >= 0) close(ctrl_fd_);
        ctrl_fd_ = -1;
        if (unix_fd_ >= 0) close(unix_fd_);
        unix_fd_ = -1;
    }

private:
    static ssize_t send_all(int fd, const void* buf, size_t len) {
        size_t sent = 0;
        const uint8_t* p = static_cast<const uint8_t*>(buf);
        while (sent < len) {
            ssize_t n = send(fd, p + sent, len - sent, 0);
            if (n <= 0) return -1;
            sent += static_cast<size_t>(n);
        }
        return static_cast<ssize_t>(sent);
    }

    static ssize_t recv_all(int fd, void* buf, size_t len) {
        size_t got = 0;
        uint8_t* p = static_cast<uint8_t*>(buf);
        while (got < len) {
            ssize_t n = recv(fd, p + got, len - got, 0);
            if (n <= 0) return -1;
            got += static_cast<size_t>(n);
        }
        return static_cast<ssize_t>(got);
    }

    static int recv_fd(int fd) {
        char dummy = 0;
        iovec iov{};
        iov.iov_base = &dummy;
        iov.iov_len = 1;

        char cmsgbuf[CMSG_SPACE(sizeof(int))] = {};
        msghdr msg{};
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsgbuf;
        msg.msg_controllen = sizeof(cmsgbuf);

        if (recvmsg(fd, &msg, 0) <= 0) return -1;

        for (cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
             cmsg != nullptr;
             cmsg = CMSG_NXTHDR(&msg, cmsg)) {
            if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
                int received = -1;
                std::memcpy(&received, CMSG_DATA(cmsg), sizeof(received));
                return received;
            }
        }
        return -1;
    }

    int unix_fd_ = -1;
    int umem_fd_ = -1;
    int ctrl_fd_ = -1;

    uint8_t* umem_ = nullptr;
    size_t umem_size_ = 0;

    SharedControl* ctrl_ = nullptr;
    size_t ctrl_size_ = 0;

    uint32_t local_tail_ = 0;
    uint32_t frame_size_ = 0;
    uint32_t frame_count_ = 0;
    uint32_t version_ = 0;
};

inline size_t send_fragmented(int udp_fd,
                              const Bytes& data,
                              const sockaddr_in& dst,
                              uint32_t msg_id,
                              size_t max_payload = kFragMaxPayload) {
    size_t total = (data.size() + max_payload - 1) / max_payload;
    if (total == 0) total = 1;
    if (total > 0xFFFF) {
        throw std::runtime_error("Message too large for fragment format");
    }

    size_t sent = 0;
    for (size_t i = 0; i < total; i++) {
        size_t off = i * max_payload;
        size_t chunk_len = (off < data.size()) ? std::min(max_payload, data.size() - off) : 0;

        Bytes frag(kFragHeaderSize + chunk_len);
        frag[0] = kMsgTypeFrag;
        write_be32(frag.data() + 1, msg_id);
        write_be16(frag.data() + 5, static_cast<uint16_t>(i));
        write_be16(frag.data() + 7, static_cast<uint16_t>(total));
        if (chunk_len > 0) {
            std::memcpy(frag.data() + kFragHeaderSize, data.data() + off, chunk_len);
        }

        ssize_t n = sendto(udp_fd,
                           frag.data(),
                           frag.size(),
                           0,
                           reinterpret_cast<const sockaddr*>(&dst),
                           sizeof(dst));
        if (n < 0) {
            throw std::runtime_error("sendto(fragment) failed");
        }
        sent++;
    }
    return sent;
}

class FragmentReassembler {
public:
    explicit FragmentReassembler(double timeout_sec = kFragTimeoutSec)
        : timeout_(std::chrono::duration<double>(timeout_sec)) {}

    void reset() { pending_.clear(); }

    std::optional<Bytes> add_fragment(uint32_t src_ip_n,
                                      uint16_t src_port,
                                      const uint8_t* payload,
                                      size_t payload_len) {
        if (payload_len < kFragHeaderSize || payload[0] != kMsgTypeFrag) {
            return std::nullopt;
        }

        uint32_t msg_id = read_be32(payload + 1);
        uint16_t frag_idx = read_be16(payload + 5);
        uint16_t total = read_be16(payload + 7);

        if (total == 0 || frag_idx >= total) return std::nullopt;

        expire_old();

        FragKey key{src_ip_n, src_port, msg_id};
        auto& entry = pending_[key];
        if (entry.total == 0 || entry.total != total) {
            entry = FragEntry{};
            entry.total = total;
            entry.parts.resize(total);
            entry.seen.assign(total, 0);
            entry.count = 0;
        }

        if (!entry.seen[frag_idx]) {
            entry.parts[frag_idx].assign(payload + kFragHeaderSize,
                                         payload + payload_len);
            entry.seen[frag_idx] = 1;
            entry.count++;
        }
        entry.ts = std::chrono::steady_clock::now();

        if (entry.count != entry.total) return std::nullopt;

        Bytes out;
        size_t total_size = 0;
        for (const auto& p : entry.parts) total_size += p.size();
        out.reserve(total_size);
        for (const auto& p : entry.parts) {
            out.insert(out.end(), p.begin(), p.end());
        }
        pending_.erase(key);
        return out;
    }

private:
    struct FragKey {
        uint32_t src_ip_n;
        uint16_t src_port;
        uint32_t msg_id;

        bool operator==(const FragKey& o) const {
            return src_ip_n == o.src_ip_n && src_port == o.src_port && msg_id == o.msg_id;
        }
    };

    struct FragKeyHash {
        size_t operator()(const FragKey& k) const {
            size_t h1 = std::hash<uint32_t>{}(k.src_ip_n);
            size_t h2 = std::hash<uint16_t>{}(k.src_port);
            size_t h3 = std::hash<uint32_t>{}(k.msg_id);
            return h1 ^ (h2 << 1) ^ (h3 << 2);
        }
    };

    struct FragEntry {
        uint16_t total = 0;
        std::vector<Bytes> parts;
        std::vector<uint8_t> seen;
        uint16_t count = 0;
        std::chrono::steady_clock::time_point ts = std::chrono::steady_clock::now();
    };

    void expire_old() {
        auto now = std::chrono::steady_clock::now();
        for (auto it = pending_.begin(); it != pending_.end();) {
            if (now - it->second.ts > timeout_) {
                it = pending_.erase(it);
            } else {
                ++it;
            }
        }
    }

    std::chrono::duration<double> timeout_;
    std::unordered_map<FragKey, FragEntry, FragKeyHash> pending_;
};

}  // namespace ebpfcpp
