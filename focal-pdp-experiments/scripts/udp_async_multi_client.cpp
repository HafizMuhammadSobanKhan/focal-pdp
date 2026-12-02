/*
 * Async Multi-Client UDP Load Generator (C++ / epoll)
 *
 * Goals:
 * - Wire-compatible with the UDP PQC handshake and data path.
 * - Lower client-side overhead than Python for multi-client UDP benchmarking.
 * - Optional fixed payload mode to reduce client RNG cost.
 *
 * Build:
 *   g++ -std=c++17 -O3 -march=native -Wall -Wextra \
 *     -I$HOME/liboqs/build/include \
 *     scripts/udp_async_multi_client.cpp \
 *     -L$HOME/liboqs/build/lib -Wl,-rpath,$HOME/liboqs/build/lib \
 *     -loqs -lssl -lcrypto -lpthread -lrt -o scripts/udp_async_multi_client
 */

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <deque>
#include <exception>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <netdb.h>
#include <sstream>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <vector>

#include <arpa/inet.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <nlohmann/json.hpp>

#include "../experiments/udp_linux/config.hpp"
#include "../experiments/udp_linux/protocol.hpp"
#include "../experiments/dpdk/crypto.hpp"

using Clock = std::chrono::steady_clock;
using TimePoint = Clock::time_point;

enum class DataFormat {
    Binary,
};

struct Args {
    std::string host = cfg::DEFAULT_IP;
    int port = cfg::DEFAULT_PORT;
    int clients = 100;
    int workers = 1;
    double connect_rate = 200.0;
    double duration = 30.0;
    int messages_per_client = 0;
    int payload_size = static_cast<int>(cfg::PAYLOAD_SIZE);
    bool crypto_enabled = true;
    DataFormat data_format = DataFormat::Binary;
    std::string client_id_prefix = "udp-async-client";
    double handshake_timeout = cfg::HANDSHAKE_TIMEOUT_SEC;
    int handshake_retries = cfg::HANDSHAKE_RETRIES;
    double response_timeout = 1.0;
    double stats_interval = 2.0;
    int pipeline_depth = cfg::PIPELINE_DEPTH;
    bool random_payload = false;
    int sndbuf = 0;
    int rcvbuf = 0;
};

struct TargetAddress {
    sockaddr_in addr{};
    uint32_t ip_n = 0;
    uint16_t port = 0;
    std::string printable;
};

struct SessionState {
    crypto::Bytes client_key;
    crypto::Bytes server_key;
    crypto::Bytes client_iv;
    crypto::Bytes server_iv;
    uint64_t send_seq = 0;
    int64_t recv_seq = -1;
};

struct SharedClientIdentity {
    crypto::Bytes public_key;
    crypto::Bytes secret_key;
};

struct Metrics {
    TimePoint started_at = Clock::now();
    uint64_t connected = 0;
    uint64_t handshake_ok = 0;
    uint64_t connect_fail = 0;
    uint64_t handshake_fail = 0;
    uint64_t runtime_fail = 0;
    uint64_t sent = 0;
    uint64_t received = 0;
    uint64_t finished_clients = 0;
    std::vector<double> handshake_times_ms;
};

enum class ConnState {
    WaitServerHello,
    WaitServerKem,
    Running,
    Done,
    Failed,
};

struct ClientConn {
    int index = 0;
    int fd = -1;
    ConnState state = ConnState::Failed;
    bool connected_ok = false;
    bool handshake_ok = false;
    bool stop_requested = false;

    TimePoint opened_at{};
    TimePoint handshake_started{};
    TimePoint next_handshake_retry{};

    uint32_t epoll_events = 0;
    int handshake_attempts = 0;

    std::deque<crypto::Bytes> send_queue;
    proto::FragmentReassembler reassembler{};
    std::deque<TimePoint> outstanding_sent_at;

    uint64_t sent_local = 0;
    uint64_t received_local = 0;
    size_t outstanding = 0;

    std::unique_ptr<crypto::KyberKEM> kem;
    crypto::Bytes client_kem_sk;
    crypto::Bytes ch_serialized;
    crypto::Bytes transcript_before_skem;
    crypto::Bytes ss_c;
    crypto::Bytes server_cert;
    crypto::Bytes pending_handshake_payload;

    SessionState sess;
};

static std::atomic<bool> g_stop{false};

static const char* format_data_format(DataFormat fmt) {
    return fmt == DataFormat::Binary ? "binary" : "unknown";
}

static void signal_handler(int) {
    g_stop.store(true, std::memory_order_relaxed);
}

static bool parse_bool_value(const std::string& raw, bool& out) {
    std::string v;
    v.reserve(raw.size());
    for (char c : raw) {
        v.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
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

static void print_usage(const char* prog) {
    std::cout
        << "Usage: " << prog << " [options]\n"
        << "\n"
        << "Options:\n"
        << "  --host, -i <host>                Server IPv4 or token (default: " << cfg::DEFAULT_IP << ")\n"
        << "  --port, -p <port>                Server UDP port (default: " << cfg::DEFAULT_PORT << ")\n"
        << "  --clients, -c <n>                Concurrent clients (default: 100)\n"
        << "  --workers <n>                    Worker processes (default: 1)\n"
        << "  --connect-rate <n>               Client spawn rate clients/sec (default: 200)\n"
        << "  --duration <sec>                 Benchmark duration seconds (default: 30)\n"
        << "  --messages-per-client <n>        Per-client message cap; 0=unlimited\n"
        << "  --payload-size <bytes>           Payload size (default: " << cfg::PAYLOAD_SIZE << ")\n"
        << "  --crypto <yes|no>                Enable encrypted data phase (default: yes)\n"
        << "  --data-format <binary>           UDP data wire format (only binary is supported)\n"
        << "  --client-id-prefix <text>        Prefix for generated client IDs\n"
        << "  --handshake-timeout <sec>        Retry timeout per handshake leg (default: "
        << cfg::HANDSHAKE_TIMEOUT_SEC << ")\n"
        << "  --handshake-retries <n>          Retries per handshake leg (default: "
        << cfg::HANDSHAKE_RETRIES << ")\n"
        << "  --response-timeout <sec>         Drop stale in-flight slots after N sec (default: 1)\n"
        << "  --stats-interval <sec>           Progress print interval (default: 2)\n"
        << "  --pipeline-depth <n>             In-flight requests/client (default: " << cfg::PIPELINE_DEPTH << ")\n"
        << "  --random-payload                 Use fresh random payload per message\n"
        << "  --sndbuf <bytes>                 SO_SNDBUF override (0 keeps OS default)\n"
        << "  --rcvbuf <bytes>                 SO_RCVBUF override (0 keeps OS default)\n"
        << "  --help                           Show this help\n";
}

template <typename T>
static bool parse_number(const std::string& s, T& out) {
    try {
        if constexpr (std::is_integral<T>::value) {
            long long v = std::stoll(s);
            if (v < static_cast<long long>(std::numeric_limits<T>::min()) ||
                v > static_cast<long long>(std::numeric_limits<T>::max())) {
                return false;
            }
            out = static_cast<T>(v);
            return true;
        }
        out = static_cast<T>(std::stod(s));
        return true;
    } catch (...) {
        return false;
    }
}

static bool parse_args(int argc, char** argv, Args& args, std::string& err) {
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto require_value = [&](std::string& out) -> bool {
            if (i + 1 >= argc) return false;
            out = argv[++i];
            return true;
        };

        if (a == "--help" || a == "-h") {
            print_usage(argv[0]);
            std::exit(0);
        } else if (a == "--host" || a == "-i") {
            if (!require_value(args.host)) { err = "Missing value for --host"; return false; }
        } else if (a == "--port" || a == "-p") {
            std::string v;
            if (!require_value(v) || !parse_number(v, args.port)) { err = "Invalid --port"; return false; }
        } else if (a == "--clients" || a == "-c") {
            std::string v;
            if (!require_value(v) || !parse_number(v, args.clients)) { err = "Invalid --clients"; return false; }
        } else if (a == "--workers") {
            std::string v;
            if (!require_value(v) || !parse_number(v, args.workers)) { err = "Invalid --workers"; return false; }
        } else if (a == "--connect-rate") {
            std::string v;
            if (!require_value(v) || !parse_number(v, args.connect_rate)) { err = "Invalid --connect-rate"; return false; }
        } else if (a == "--duration") {
            std::string v;
            if (!require_value(v) || !parse_number(v, args.duration)) { err = "Invalid --duration"; return false; }
        } else if (a == "--messages-per-client") {
            std::string v;
            if (!require_value(v) || !parse_number(v, args.messages_per_client)) {
                err = "Invalid --messages-per-client";
                return false;
            }
        } else if (a == "--payload-size") {
            std::string v;
            if (!require_value(v) || !parse_number(v, args.payload_size)) { err = "Invalid --payload-size"; return false; }
        } else if (a == "--crypto") {
            std::string v;
            if (!require_value(v) || !parse_bool_value(v, args.crypto_enabled)) {
                err = "--crypto must be yes or no";
                return false;
            }
        } else if (a == "--data-format") {
            std::string v;
            if (!require_value(v)) { err = "Missing value for --data-format"; return false; }
            if (v != "binary") {
                err = "UDP async client only supports --data-format binary";
                return false;
            }
            args.data_format = DataFormat::Binary;
        } else if (a == "--client-id-prefix") {
            if (!require_value(args.client_id_prefix)) { err = "Missing value for --client-id-prefix"; return false; }
        } else if (a == "--handshake-timeout") {
            std::string v;
            if (!require_value(v) || !parse_number(v, args.handshake_timeout)) {
                err = "Invalid --handshake-timeout";
                return false;
            }
        } else if (a == "--handshake-retries") {
            std::string v;
            if (!require_value(v) || !parse_number(v, args.handshake_retries)) {
                err = "Invalid --handshake-retries";
                return false;
            }
        } else if (a == "--response-timeout") {
            std::string v;
            if (!require_value(v) || !parse_number(v, args.response_timeout)) {
                err = "Invalid --response-timeout";
                return false;
            }
        } else if (a == "--stats-interval") {
            std::string v;
            if (!require_value(v) || !parse_number(v, args.stats_interval)) { err = "Invalid --stats-interval"; return false; }
        } else if (a == "--pipeline-depth") {
            std::string v;
            if (!require_value(v) || !parse_number(v, args.pipeline_depth)) { err = "Invalid --pipeline-depth"; return false; }
        } else if (a == "--random-payload") {
            args.random_payload = true;
        } else if (a == "--sndbuf") {
            std::string v;
            if (!require_value(v) || !parse_number(v, args.sndbuf)) { err = "Invalid --sndbuf"; return false; }
        } else if (a == "--rcvbuf") {
            std::string v;
            if (!require_value(v) || !parse_number(v, args.rcvbuf)) { err = "Invalid --rcvbuf"; return false; }
        } else {
            err = "Unknown argument: " + a;
            return false;
        }
    }

    if (args.clients <= 0) {
        err = "--clients must be > 0";
        return false;
    }
    if (args.workers <= 0) {
        err = "--workers must be > 0";
        return false;
    }
    if (args.port <= 0 || args.port > 65535) {
        err = "--port must be between 1 and 65535";
        return false;
    }
    if (args.payload_size <= 0) {
        err = "--payload-size must be > 0";
        return false;
    }
    if (args.pipeline_depth <= 0) {
        err = "--pipeline-depth must be > 0";
        return false;
    }
    if (args.duration <= 0.0 && args.messages_per_client <= 0) {
        err = "Set either --duration > 0 or --messages-per-client > 0";
        return false;
    }
    if (args.connect_rate < 0.0) {
        err = "--connect-rate must be >= 0";
        return false;
    }
    if (args.handshake_timeout <= 0.0 || args.handshake_retries <= 0 ||
        args.response_timeout <= 0.0 || args.stats_interval <= 0.0) {
        err = "Timeout/interval values and handshake retries must be > 0";
        return false;
    }

    return true;
}

static bool resolve_target(const std::string& host, int port, TargetAddress& out, std::string& err) {
    std::string mapped = proto::map_ip_token(host);
    in_addr addr4{};
    if (inet_pton(AF_INET, mapped.c_str(), &addr4) == 1) {
        out.ip_n = addr4.s_addr;
        out.port = static_cast<uint16_t>(port);
        out.addr = proto::make_sockaddr(out.ip_n, out.port);
        out.printable = mapped + ":" + std::to_string(port);
        return true;
    }

    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;

    addrinfo* res = nullptr;
    std::string port_s = std::to_string(port);
    int rc = getaddrinfo(mapped.c_str(), port_s.c_str(), &hints, &res);
    if (rc != 0) {
        err = std::string("getaddrinfo failed: ") + gai_strerror(rc);
        return false;
    }

    std::unique_ptr<addrinfo, void (*)(addrinfo*)> guard(res, freeaddrinfo);
    for (addrinfo* p = res; p != nullptr; p = p->ai_next) {
        if (p->ai_family != AF_INET || p->ai_addrlen != sizeof(sockaddr_in)) {
            continue;
        }
        auto* sin = reinterpret_cast<sockaddr_in*>(p->ai_addr);
        out.addr = *sin;
        out.ip_n = sin->sin_addr.s_addr;
        out.port = ntohs(sin->sin_port);

        char hbuf[INET_ADDRSTRLEN] = {};
        if (!inet_ntop(AF_INET, &sin->sin_addr, hbuf, sizeof(hbuf))) {
            err = std::string("inet_ntop failed: ") + std::strerror(errno);
            return false;
        }

        out.printable = std::string(hbuf) + ":" + std::to_string(out.port);
        return true;
    }

    err = "No usable IPv4 UDP address resolved for target";
    return false;
}

static std::string format_ms_stats(const std::vector<double>& values) {
    if (values.empty()) return "n/a";

    std::vector<double> s = values;
    std::sort(s.begin(), s.end());

    auto pct = [&](double p) -> double {
        size_t idx = static_cast<size_t>(s.size() * p);
        if (idx >= s.size()) idx = s.size() - 1;
        return s[idx];
    };

    double sum = 0.0;
    for (double v : s) sum += v;
    double avg = sum / static_cast<double>(s.size());

    std::ostringstream oss;
    oss << std::fixed << std::setprecision(2)
        << "avg=" << avg << "ms "
        << "p50=" << pct(0.50) << "ms "
        << "p90=" << pct(0.90) << "ms "
        << "p99=" << pct(0.99) << "ms";
    return oss.str();
}

struct MetricsSnapshot {
    double elapsed = 0.0;
    uint64_t connected = 0;
    uint64_t handshake_ok = 0;
    uint64_t connect_fail = 0;
    uint64_t handshake_fail = 0;
    uint64_t runtime_fail = 0;
    uint64_t sent = 0;
    uint64_t received = 0;
    uint64_t finished_clients = 0;
    double tx_rate = 0.0;
    double rx_rate = 0.0;
};

static MetricsSnapshot snapshot_metrics(const Metrics& m) {
    MetricsSnapshot s;
    s.elapsed = std::max(1e-9, std::chrono::duration<double>(Clock::now() - m.started_at).count());
    s.connected = m.connected;
    s.handshake_ok = m.handshake_ok;
    s.connect_fail = m.connect_fail;
    s.handshake_fail = m.handshake_fail;
    s.runtime_fail = m.runtime_fail;
    s.sent = m.sent;
    s.received = m.received;
    s.finished_clients = m.finished_clients;
    s.tx_rate = static_cast<double>(m.sent) / s.elapsed;
    s.rx_rate = static_cast<double>(m.received) / s.elapsed;
    return s;
}

struct WorkerResultHeader {
    uint32_t version = 1;
    double elapsed = 0.0;
    uint64_t connected = 0;
    uint64_t handshake_ok = 0;
    uint64_t connect_fail = 0;
    uint64_t handshake_fail = 0;
    uint64_t runtime_fail = 0;
    uint64_t sent = 0;
    uint64_t received = 0;
    uint64_t finished_clients = 0;
    uint64_t handshake_count = 0;
};

struct WorkerResult {
    MetricsSnapshot snapshot;
    std::vector<double> handshake_times_ms;
};

struct WorkerAssignment {
    int worker_id = 0;
    int clients = 0;
    int client_index_base = 0;
    double connect_rate = 0.0;
    pid_t pid = -1;
    std::string result_path;
};

static bool update_epoll_interest(int epfd, ClientConn& c, std::string& err);
static void mark_client_done(int epfd, ClientConn& c, Metrics& m);
static void mark_client_failed(int epfd, ClientConn& c, Metrics& m);
static bool set_socket_options(int fd, const Args& args, std::string& err);
static bool start_handshake(ClientConn& c,
                            const Args& args,
                            const SharedClientIdentity& identity,
                            crypto::DilithiumSig& signer,
                            std::string& err);
static bool flush_writes(ClientConn& c, std::string& err);
static bool handle_readable(ClientConn& c,
                            const Args& args,
                            const SharedClientIdentity& identity,
                            crypto::DilithiumSig& signer,
                            const TargetAddress& target,
                            Metrics& metrics,
                            std::string& err);
static bool handle_incoming_message(ClientConn& c,
                                    const Args& args,
                                    const SharedClientIdentity& identity,
                                    crypto::DilithiumSig& signer,
                                    const crypto::Bytes& frame,
                                    Metrics& metrics,
                                    std::string& err);
static void maybe_fill_pipeline(ClientConn& c,
                                const Args& args,
                                const crypto::Bytes& fixed_payload,
                                Metrics& metrics,
                                bool duration_expired,
                                std::string& err,
                                bool& ok);

static void print_config(const Args& args, const TargetAddress& target, int active_workers) {
    std::cout << "[Config] target=" << target.printable << "\n";
    std::cout << "[Config] clients=" << args.clients << ", workers=" << active_workers
              << ", connect_rate=" << args.connect_rate << "/s\n";
    std::cout << "[Config] duration=" << args.duration << "s, messages_per_client="
              << args.messages_per_client << "\n";
    std::cout << "[Config] payload_size=" << args.payload_size << " bytes\n";
    std::cout << "[Config] crypto=" << (args.crypto_enabled ? "enabled" : "disabled") << "\n";
    std::cout << "[Config] data_format=" << format_data_format(args.data_format) << "\n";
    std::cout << "[Config] response decrypt=disabled (lightweight mode)\n";
    std::cout << "[Config] random_payload=" << (args.random_payload ? "enabled" : "disabled") << "\n";
    std::cout << "[Config] pipeline_depth=" << args.pipeline_depth << "\n";
}

static void print_final_results(const MetricsSnapshot& s, const std::vector<double>& handshake_times_ms) {
    std::cout << "\n=== Final Results ===\n";
    std::cout << "Elapsed:            " << std::fixed << std::setprecision(2) << s.elapsed << " s\n";
    std::cout << "Connected:          " << s.connected << "\n";
    std::cout << "Handshake success:  " << s.handshake_ok << "\n";
    std::cout << "Connect failures:   " << s.connect_fail << "\n";
    std::cout << "Handshake failures: " << s.handshake_fail << "\n";
    std::cout << "Runtime failures:   " << s.runtime_fail << "\n";
    std::cout << "Messages sent:      " << s.sent << "\n";
    std::cout << "Messages received:  " << s.received << "\n";
    std::cout << "TX rate:            " << std::fixed << std::setprecision(1) << s.tx_rate << " msg/s\n";
    std::cout << "RX rate:            " << std::fixed << std::setprecision(1) << s.rx_rate << " msg/s\n";
    std::cout << "Handshake latency:  " << format_ms_stats(handshake_times_ms) << "\n";
}

static MetricsSnapshot build_snapshot_from_totals(double elapsed,
                                                  uint64_t connected,
                                                  uint64_t handshake_ok,
                                                  uint64_t connect_fail,
                                                  uint64_t handshake_fail,
                                                  uint64_t runtime_fail,
                                                  uint64_t sent,
                                                  uint64_t received,
                                                  uint64_t finished_clients) {
    MetricsSnapshot s;
    s.elapsed = std::max(1e-9, elapsed);
    s.connected = connected;
    s.handshake_ok = handshake_ok;
    s.connect_fail = connect_fail;
    s.handshake_fail = handshake_fail;
    s.runtime_fail = runtime_fail;
    s.sent = sent;
    s.received = received;
    s.finished_clients = finished_clients;
    s.tx_rate = static_cast<double>(sent) / s.elapsed;
    s.rx_rate = static_cast<double>(received) / s.elapsed;
    return s;
}

static bool write_worker_result(const std::string& path, const WorkerResult& result, std::string& err) {
    FILE* fp = std::fopen(path.c_str(), "wb");
    if (!fp) {
        err = std::string("fopen(write) failed: ") + std::strerror(errno);
        return false;
    }

    WorkerResultHeader header;
    header.elapsed = result.snapshot.elapsed;
    header.connected = result.snapshot.connected;
    header.handshake_ok = result.snapshot.handshake_ok;
    header.connect_fail = result.snapshot.connect_fail;
    header.handshake_fail = result.snapshot.handshake_fail;
    header.runtime_fail = result.snapshot.runtime_fail;
    header.sent = result.snapshot.sent;
    header.received = result.snapshot.received;
    header.finished_clients = result.snapshot.finished_clients;
    header.handshake_count = static_cast<uint64_t>(result.handshake_times_ms.size());

    bool ok = std::fwrite(&header, sizeof(header), 1, fp) == 1;
    if (ok && !result.handshake_times_ms.empty()) {
        ok = std::fwrite(result.handshake_times_ms.data(),
                         sizeof(double),
                         result.handshake_times_ms.size(),
                         fp) == result.handshake_times_ms.size();
    }

    if (std::fclose(fp) != 0 && ok) {
        err = std::string("fclose(write) failed: ") + std::strerror(errno);
        return false;
    }
    if (!ok) {
        err = std::string("fwrite failed: ") + std::strerror(errno);
        return false;
    }
    return true;
}

static bool read_worker_result(const std::string& path, WorkerResult& result, std::string& err) {
    FILE* fp = std::fopen(path.c_str(), "rb");
    if (!fp) {
        err = std::string("fopen(read) failed: ") + std::strerror(errno);
        return false;
    }

    WorkerResultHeader header;
    if (std::fread(&header, sizeof(header), 1, fp) != 1) {
        std::fclose(fp);
        err = std::string("fread header failed: ") + std::strerror(errno);
        return false;
    }
    if (header.version != 1) {
        std::fclose(fp);
        err = "worker result version mismatch";
        return false;
    }

    result.snapshot = build_snapshot_from_totals(header.elapsed,
                                                 header.connected,
                                                 header.handshake_ok,
                                                 header.connect_fail,
                                                 header.handshake_fail,
                                                 header.runtime_fail,
                                                 header.sent,
                                                 header.received,
                                                 header.finished_clients);
    result.handshake_times_ms.resize(static_cast<size_t>(header.handshake_count));
    if (!result.handshake_times_ms.empty()) {
        if (std::fread(result.handshake_times_ms.data(),
                       sizeof(double),
                       result.handshake_times_ms.size(),
                       fp) != result.handshake_times_ms.size()) {
            std::fclose(fp);
            err = std::string("fread payload failed: ") + std::strerror(errno);
            return false;
        }
    }

    if (std::fclose(fp) != 0) {
        err = std::string("fclose(read) failed: ") + std::strerror(errno);
        return false;
    }
    return true;
}

static void queue_udp_payload(ClientConn& c, const crypto::Bytes& payload) {
    if (payload.size() <= cfg::MAX_FRAG_PAYLOAD) {
        c.send_queue.push_back(payload);
        return;
    }

    const uint32_t msg_id = static_cast<uint32_t>(std::rand());
    const size_t total = std::max<size_t>(1, (payload.size() + cfg::MAX_FRAG_PAYLOAD - 1) / cfg::MAX_FRAG_PAYLOAD);
    for (size_t i = 0; i < total; ++i) {
        size_t off = i * cfg::MAX_FRAG_PAYLOAD;
        size_t chunk_len = std::min(cfg::MAX_FRAG_PAYLOAD, payload.size() - off);

        crypto::Bytes frag(cfg::FRAG_HEADER_SIZE + chunk_len);
        frag[0] = cfg::FRAG_MARKER;
        proto::write_be32(frag.data() + 1, msg_id);
        proto::write_be16(frag.data() + 5, static_cast<uint16_t>(i));
        proto::write_be16(frag.data() + 7, static_cast<uint16_t>(total));
        std::memcpy(frag.data() + cfg::FRAG_HEADER_SIZE, payload.data() + off, chunk_len);
        c.send_queue.push_back(std::move(frag));
    }
}

static void drop_timed_out_requests(ClientConn& c, const Args& args, TimePoint now) {
    while (!c.outstanding_sent_at.empty()) {
        double age = std::chrono::duration<double>(now - c.outstanding_sent_at.front()).count();
        if (age <= args.response_timeout) {
            break;
        }
        c.outstanding_sent_at.pop_front();
        if (c.outstanding > 0) {
            c.outstanding--;
        }
    }
}

static int run_worker(const Args& args,
                      const TargetAddress& target,
                      int worker_id,
                      int client_index_base,
                      bool print_progress,
                      WorkerResult& out_result,
                      std::string& err) {
    std::srand(static_cast<unsigned int>(std::time(nullptr) ^ static_cast<std::time_t>(::getpid())));

    Metrics metrics;
    crypto::DilithiumSig signer;

    SharedClientIdentity identity;
    try {
        auto kp = signer.gen_keypair();
        identity.public_key = std::move(kp.pk);
        identity.secret_key = std::move(kp.sk);
    } catch (const std::exception& ex) {
        err = std::string("keypair generation failed: ") + ex.what();
        return 1;
    }

    crypto::Bytes fixed_payload(static_cast<size_t>(args.payload_size), 0x41);

    int epfd = epoll_create1(0);
    if (epfd < 0) {
        err = std::string("epoll_create1 failed: ") + std::strerror(errno);
        return 1;
    }

    std::vector<std::unique_ptr<ClientConn>> clients;
    clients.reserve(static_cast<size_t>(args.clients));

    TimePoint end_time{};
    bool has_end_time = false;
    if (args.duration > 0.0) {
        has_end_time = true;
        end_time = Clock::now() +
            std::chrono::duration_cast<Clock::duration>(std::chrono::duration<double>(args.duration));
    }

    TimePoint next_stats = Clock::now() +
        std::chrono::duration_cast<Clock::duration>(std::chrono::duration<double>(args.stats_interval));
    TimePoint next_spawn = Clock::now();
    Clock::duration spawn_step = Clock::duration::zero();
    if (args.connect_rate > 0.0) {
        spawn_step = std::chrono::duration_cast<Clock::duration>(std::chrono::duration<double>(1.0 / args.connect_rate));
        if (spawn_step <= Clock::duration::zero()) {
            spawn_step = std::chrono::microseconds(1);
        }
    }

    size_t launched = 0;

    auto spawn_client = [&](int local_index) -> bool {
        auto c = std::make_unique<ClientConn>();
        c->index = client_index_base + local_index;
        c->opened_at = Clock::now();

        int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, IPPROTO_UDP);
        if (fd < 0) {
            err = std::string("socket failed: ") + std::strerror(errno);
            return false;
        }
        c->fd = fd;

        if (!set_socket_options(fd, args, err)) {
            close(fd);
            c->fd = -1;
            return false;
        }

        if (connect(fd,
                    reinterpret_cast<const sockaddr*>(&target.addr),
                    sizeof(target.addr)) != 0) {
            err = std::string("connect failed: ") + std::strerror(errno);
            close(fd);
            c->fd = -1;
            return false;
        }

        c->connected_ok = true;
        metrics.connected++;

        if (!start_handshake(*c, args, identity, signer, err)) {
            close(fd);
            c->fd = -1;
            return false;
        }

        epoll_event ev{};
        ev.events = EPOLLIN | EPOLLERR | EPOLLHUP | EPOLLOUT;
        ev.data.ptr = c.get();
        if (epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev) != 0) {
            err = std::string("epoll_ctl(ADD) failed: ") + std::strerror(errno);
            close(fd);
            c->fd = -1;
            return false;
        }
        c->epoll_events = ev.events;

        if (!flush_writes(*c, err)) {
            epoll_ctl(epfd, EPOLL_CTL_DEL, fd, nullptr);
            close(fd);
            c->fd = -1;
            return false;
        }

        if (!update_epoll_interest(epfd, *c, err)) {
            epoll_ctl(epfd, EPOLL_CTL_DEL, fd, nullptr);
            close(fd);
            c->fd = -1;
            return false;
        }

        clients.push_back(std::move(c));
        return true;
    };

    std::array<epoll_event, 1024> events{};

    while (!g_stop.load(std::memory_order_relaxed) && metrics.finished_clients < static_cast<uint64_t>(args.clients)) {
        TimePoint now = Clock::now();

        while (!g_stop.load(std::memory_order_relaxed) && launched < static_cast<size_t>(args.clients)) {
            if (args.connect_rate > 0.0 && now < next_spawn) {
                break;
            }
            if (!spawn_client(static_cast<int>(launched))) {
                metrics.connect_fail++;
                metrics.finished_clients++;
                std::cerr << "[Warn][Worker " << worker_id << "] client spawn failed: " << err << "\n";
            }
            launched++;
            if (args.connect_rate > 0.0) {
                next_spawn += spawn_step;
                if (next_spawn < now - std::chrono::seconds(1)) {
                    next_spawn = now;
                }
            }
        }

        const bool duration_expired = has_end_time && now >= end_time;

        for (auto& up : clients) {
            ClientConn& c = *up;
            if (c.state == ConnState::Done || c.state == ConnState::Failed) {
                continue;
            }

            if ((c.state == ConnState::WaitServerHello || c.state == ConnState::WaitServerKem) &&
                now >= c.next_handshake_retry) {
                if (c.handshake_attempts >= args.handshake_retries) {
                    mark_client_failed(epfd, c, metrics);
                    continue;
                }
                c.send_queue.clear();
                queue_udp_payload(c, c.pending_handshake_payload);
                c.handshake_attempts++;
                c.next_handshake_retry = now +
                    std::chrono::duration_cast<Clock::duration>(std::chrono::duration<double>(args.handshake_timeout));
                if (!flush_writes(c, err)) {
                    mark_client_failed(epfd, c, metrics);
                    continue;
                }
            }

            if (c.state == ConnState::Running) {
                drop_timed_out_requests(c, args, now);
                bool ok = true;
                maybe_fill_pipeline(c, args, fixed_payload, metrics, duration_expired, err, ok);
                if (!ok) {
                    mark_client_failed(epfd, c, metrics);
                    continue;
                }
                if (c.stop_requested && c.outstanding == 0 && c.send_queue.empty()) {
                    mark_client_done(epfd, c, metrics);
                    continue;
                }
            }

            if (!update_epoll_interest(epfd, c, err)) {
                mark_client_failed(epfd, c, metrics);
                continue;
            }
        }

        int timeout_ms = 50;
        now = Clock::now();
        if (next_stats > now) {
            int ms = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(next_stats - now).count());
            timeout_ms = std::max(1, std::min(timeout_ms, ms));
        } else {
            timeout_ms = 0;
        }
        if (args.connect_rate > 0.0 && launched < static_cast<size_t>(args.clients) && next_spawn > now) {
            int ms = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(next_spawn - now).count());
            timeout_ms = std::max(1, std::min(timeout_ms, ms));
        }

        for (const auto& up : clients) {
            const ClientConn& c = *up;
            if (c.state == ConnState::Done || c.state == ConnState::Failed) {
                continue;
            }
            if (c.state == ConnState::WaitServerHello || c.state == ConnState::WaitServerKem) {
                if (c.next_handshake_retry > now) {
                    int ms = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(c.next_handshake_retry - now).count());
                    timeout_ms = std::max(0, std::min(timeout_ms, ms));
                } else {
                    timeout_ms = 0;
                }
            } else if (c.state == ConnState::Running && !c.outstanding_sent_at.empty()) {
                TimePoint next_drop = c.outstanding_sent_at.front() +
                    std::chrono::duration_cast<Clock::duration>(std::chrono::duration<double>(args.response_timeout));
                if (next_drop > now) {
                    int ms = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(next_drop - now).count());
                    timeout_ms = std::max(0, std::min(timeout_ms, ms));
                } else {
                    timeout_ms = 0;
                }
            }
        }

        int nev = epoll_wait(epfd, events.data(), static_cast<int>(events.size()), timeout_ms);
        if (nev < 0) {
            if (errno == EINTR) {
                continue;
            }
            err = std::string("epoll_wait failed: ") + std::strerror(errno);
            close(epfd);
            return 1;
        }

        for (int i = 0; i < nev; ++i) {
            ClientConn* cp = static_cast<ClientConn*>(events[static_cast<size_t>(i)].data.ptr);
            if (!cp) {
                continue;
            }

            ClientConn& c = *cp;
            if (c.state == ConnState::Done || c.state == ConnState::Failed) {
                continue;
            }

            const uint32_t ev = events[static_cast<size_t>(i)].events;
            if (ev & (EPOLLERR | EPOLLHUP)) {
                mark_client_failed(epfd, c, metrics);
                continue;
            }

            if (ev & EPOLLOUT) {
                if (!flush_writes(c, err)) {
                    mark_client_failed(epfd, c, metrics);
                    continue;
                }
            }

            if (ev & EPOLLIN) {
                if (!handle_readable(c, args, identity, signer, target, metrics, err)) {
                    mark_client_failed(epfd, c, metrics);
                    continue;
                }
            }

            if (c.state == ConnState::Running) {
                drop_timed_out_requests(c, args, Clock::now());
                bool ok = true;
                bool duration_now = has_end_time && Clock::now() >= end_time;
                maybe_fill_pipeline(c, args, fixed_payload, metrics, duration_now, err, ok);
                if (!ok) {
                    mark_client_failed(epfd, c, metrics);
                    continue;
                }
                if (c.stop_requested && c.outstanding == 0 && c.send_queue.empty()) {
                    mark_client_done(epfd, c, metrics);
                    continue;
                }
            }

            if (!update_epoll_interest(epfd, c, err)) {
                mark_client_failed(epfd, c, metrics);
                continue;
            }
        }

        now = Clock::now();
        if (print_progress && now >= next_stats) {
            MetricsSnapshot s = snapshot_metrics(metrics);
            std::cout
                << "[Progress] "
                << "t=" << std::fixed << std::setprecision(1) << s.elapsed << "s "
                << "connected=" << s.connected << " "
                << "hs_ok=" << s.handshake_ok << " "
                << "sent=" << s.sent << " recv=" << s.received << " "
                << "tx_rate=" << std::setprecision(1) << s.tx_rate << "/s "
                << "rx_rate=" << std::setprecision(1) << s.rx_rate << "/s"
                << "\n";
            next_stats += std::chrono::duration_cast<Clock::duration>(std::chrono::duration<double>(args.stats_interval));
            if (next_stats < now - std::chrono::duration_cast<Clock::duration>(std::chrono::duration<double>(args.stats_interval))) {
                next_stats = now;
            }
        }
    }

    for (auto& up : clients) {
        if (up->fd >= 0) {
            close(up->fd);
            up->fd = -1;
        }
    }
    close(epfd);

    out_result.snapshot = snapshot_metrics(metrics);
    out_result.handshake_times_ms = std::move(metrics.handshake_times_ms);
    return 0;
}

static bool update_epoll_interest(int epfd, ClientConn& c, std::string& err) {
    if (c.fd < 0) return true;

    uint32_t events = EPOLLIN | EPOLLERR | EPOLLHUP;
    if (!c.send_queue.empty()) {
        events |= EPOLLOUT;
    }
    if (events == c.epoll_events) {
        return true;
    }

    epoll_event ev{};
    ev.events = events;
    ev.data.ptr = &c;
    if (epoll_ctl(epfd, EPOLL_CTL_MOD, c.fd, &ev) != 0) {
        err = std::string("epoll_ctl(MOD) failed: ") + std::strerror(errno);
        return false;
    }
    c.epoll_events = events;
    return true;
}

static void close_client_socket(int epfd, ClientConn& c) {
    if (c.fd >= 0) {
        epoll_ctl(epfd, EPOLL_CTL_DEL, c.fd, nullptr);
        close(c.fd);
        c.fd = -1;
        c.epoll_events = 0;
    }
}

static void mark_client_done(int epfd, ClientConn& c, Metrics& m) {
    if (c.state == ConnState::Done || c.state == ConnState::Failed) return;
    c.state = ConnState::Done;
    close_client_socket(epfd, c);
    m.finished_clients++;
}

static void mark_client_failed(int epfd, ClientConn& c, Metrics& m) {
    if (c.state == ConnState::Done || c.state == ConnState::Failed) return;
    if (!c.connected_ok) {
        m.connect_fail++;
    } else if (!c.handshake_ok) {
        m.handshake_fail++;
    } else {
        m.runtime_fail++;
    }
    c.state = ConnState::Failed;
    close_client_socket(epfd, c);
    m.finished_clients++;
}

static bool set_socket_options(int fd, const Args& args, std::string& err) {
    if (args.sndbuf > 0) {
        if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &args.sndbuf, sizeof(args.sndbuf)) != 0) {
            err = std::string("setsockopt(SO_SNDBUF) failed: ") + std::strerror(errno);
            return false;
        }
    }
    if (args.rcvbuf > 0) {
        if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &args.rcvbuf, sizeof(args.rcvbuf)) != 0) {
            err = std::string("setsockopt(SO_RCVBUF) failed: ") + std::strerror(errno);
            return false;
        }
    }
    return true;
}

static bool start_handshake(ClientConn& c,
                            const Args& args,
                            const SharedClientIdentity& identity,
                            crypto::DilithiumSig& signer,
                            std::string& err) {
    try {
        c.handshake_started = Clock::now();
        c.kem = std::make_unique<crypto::KyberKEM>();

        auto kem_kp = c.kem->gen_keypair();
        crypto::Bytes client_kem_pk = std::move(kem_kp.pk);
        c.client_kem_sk = std::move(kem_kp.sk);

        crypto::Bytes client_nonce = crypto::random_bytes(32);

        crypto::Bytes h1_input;
        {
            auto p = crypto::to_bytes("C-hello||");
            auto v = crypto::to_bytes("1");
            auto s = crypto::to_bytes(cfg::ALGORITHM_SUITE_ID);
            h1_input.insert(h1_input.end(), p.begin(), p.end());
            h1_input.insert(h1_input.end(), v.begin(), v.end());
            h1_input.insert(h1_input.end(), s.begin(), s.end());
            h1_input.insert(h1_input.end(), client_nonce.begin(), client_nonce.end());
            h1_input.insert(h1_input.end(), client_kem_pk.begin(), client_kem_pk.end());
            h1_input.insert(h1_input.end(), identity.public_key.begin(), identity.public_key.end());
        }

        crypto::Bytes sig_c1 = signer.sign(identity.secret_key, crypto::shake256(h1_input, 64));

        std::map<std::string, std::string> ch;
        ch["msg_type"] = "CLIENT_HELLO";
        ch["version"] = "1";
        ch["alg_suite_id"] = cfg::ALGORITHM_SUITE_ID;
        ch["client_id"] = args.client_id_prefix + "-" + std::to_string(c.index);
        ch["client_nonce"] = crypto::to_hex(client_nonce);
        ch["client_kem_pk"] = crypto::to_hex(client_kem_pk);
        ch["client_cert"] = crypto::to_hex(identity.public_key);
        ch["sig_c1"] = crypto::to_hex(sig_c1);

        c.ch_serialized = proto::canonical_serialize(ch);
        c.pending_handshake_payload = c.ch_serialized;
        c.handshake_attempts = 1;
        c.next_handshake_retry = Clock::now() +
            std::chrono::duration_cast<Clock::duration>(std::chrono::duration<double>(args.handshake_timeout));
        c.state = ConnState::WaitServerHello;
        queue_udp_payload(c, c.pending_handshake_payload);
        return true;
    } catch (const std::exception& ex) {
        err = std::string("start_handshake failed: ") + ex.what();
        return false;
    }
}

static bool handle_server_hello(ClientConn& c,
                                const Args& args,
                                const crypto::Bytes& srv_raw,
                                const SharedClientIdentity& identity,
                                crypto::DilithiumSig& signer,
                                std::string& err) {
    try {
        nlohmann::json sh = nlohmann::json::parse(std::string(srv_raw.begin(), srv_raw.end()), nullptr, false);
        if (sh.is_discarded()) {
            err = "Failed to parse SERVER_HELLO JSON";
            return false;
        }
        if (sh.value("msg_type", "") != "SERVER_HELLO") {
            return true;
        }

        crypto::Bytes server_nonce = crypto::from_hex(sh.value("server_nonce", ""));
        crypto::Bytes server_kem_pk = crypto::from_hex(sh.value("server_kem_pk", ""));
        c.server_cert = crypto::from_hex(sh.value("server_cert", ""));
        crypto::Bytes sig_s1 = crypto::from_hex(sh.value("sig_s1", ""));

        crypto::Bytes h2_input;
        {
            auto p = crypto::to_bytes("S-hello||");
            auto v = crypto::to_bytes(sh.value("version", "1"));
            auto s = crypto::to_bytes(sh.value("alg_suite_id", ""));
            h2_input.insert(h2_input.end(), p.begin(), p.end());
            h2_input.insert(h2_input.end(), v.begin(), v.end());
            h2_input.insert(h2_input.end(), s.begin(), s.end());
            h2_input.insert(h2_input.end(), server_nonce.begin(), server_nonce.end());
            h2_input.insert(h2_input.end(), server_kem_pk.begin(), server_kem_pk.end());
            h2_input.insert(h2_input.end(), c.ch_serialized.begin(), c.ch_serialized.end());
        }

        crypto::Bytes h2 = crypto::shake256(h2_input, 64);
        if (!signer.verify(c.server_cert, h2, sig_s1)) {
            err = "SERVER_HELLO signature invalid";
            return false;
        }

        auto encap = c.kem->encapsulate(server_kem_pk);
        crypto::Bytes ct_c = std::move(encap.ct);
        c.ss_c = std::move(encap.ss);

        c.transcript_before_skem = c.ch_serialized;
        c.transcript_before_skem.insert(c.transcript_before_skem.end(), srv_raw.begin(), srv_raw.end());

        crypto::Bytes h3_input;
        {
            auto p = crypto::to_bytes("C-kem||");
            h3_input.insert(h3_input.end(), p.begin(), p.end());
            h3_input.insert(h3_input.end(), ct_c.begin(), ct_c.end());
            h3_input.insert(h3_input.end(), c.transcript_before_skem.begin(), c.transcript_before_skem.end());
        }
        crypto::Bytes sig_c2 = signer.sign(identity.secret_key, crypto::shake256(h3_input, 64));

        std::map<std::string, std::string> ckem;
        ckem["msg_type"] = "CLIENT_KEM";
        ckem["ct_c"] = crypto::to_hex(ct_c);
        ckem["sig_c2"] = crypto::to_hex(sig_c2);

        crypto::Bytes ckem_serialized = proto::canonical_serialize(ckem);
        c.transcript_before_skem.insert(c.transcript_before_skem.end(),
                                        ckem_serialized.begin(),
                                        ckem_serialized.end());

        c.send_queue.clear();
        c.pending_handshake_payload = ckem_serialized;
        c.handshake_attempts = 1;
        c.next_handshake_retry = Clock::now() +
            std::chrono::duration_cast<Clock::duration>(std::chrono::duration<double>(args.handshake_timeout));
        queue_udp_payload(c, c.pending_handshake_payload);

        c.state = ConnState::WaitServerKem;
        return true;
    } catch (const std::exception& ex) {
        err = std::string("handle_server_hello failed: ") + ex.what();
        return false;
    }
}

static bool handle_server_kem(ClientConn& c,
                              const crypto::Bytes& skem_raw,
                              Metrics& metrics,
                              std::string& err) {
    try {
        nlohmann::json sk = nlohmann::json::parse(std::string(skem_raw.begin(), skem_raw.end()), nullptr, false);
        if (sk.is_discarded()) {
            err = "Failed to parse SERVER_KEM JSON";
            return false;
        }
        if (sk.value("msg_type", "") != "SERVER_KEM") {
            return true;
        }

        crypto::Bytes ct_s = crypto::from_hex(sk.value("ct_s", ""));
        crypto::Bytes sig_s2 = crypto::from_hex(sk.value("sig_s2", ""));

        crypto::Bytes h4_input;
        {
            auto p = crypto::to_bytes("S-kem||");
            h4_input.insert(h4_input.end(), p.begin(), p.end());
            h4_input.insert(h4_input.end(), ct_s.begin(), ct_s.end());
            h4_input.insert(h4_input.end(), c.transcript_before_skem.begin(), c.transcript_before_skem.end());
        }
        crypto::Bytes h4 = crypto::shake256(h4_input, 64);

        static crypto::DilithiumSig verifier;
        if (!verifier.verify(c.server_cert, h4, sig_s2)) {
            err = "SERVER_KEM signature invalid";
            return false;
        }

        crypto::Bytes ss_s = c.kem->decapsulate(ct_s, c.client_kem_sk);

        crypto::Bytes full_transcript = c.transcript_before_skem;
        full_transcript.insert(full_transcript.end(), skem_raw.begin(), skem_raw.end());

        auto keys = crypto::derive_session_keys(c.ss_c, ss_s, full_transcript);
        c.sess.client_key = std::move(keys.client_write_key);
        c.sess.server_key = std::move(keys.server_write_key);
        c.sess.client_iv = std::move(keys.client_base_iv);
        c.sess.server_iv = std::move(keys.server_base_iv);
        c.sess.send_seq = 0;
        c.sess.recv_seq = -1;

        c.handshake_ok = true;
        metrics.handshake_ok++;
        double hs_ms = std::chrono::duration<double, std::milli>(Clock::now() - c.handshake_started).count();
        metrics.handshake_times_ms.push_back(hs_ms);

        c.kem.reset();
        c.client_kem_sk.clear();
        c.ch_serialized.clear();
        c.transcript_before_skem.clear();
        c.ss_c.clear();
        c.server_cert.clear();
        c.pending_handshake_payload.clear();
        c.send_queue.clear();
        c.handshake_attempts = 0;

        c.state = ConnState::Running;
        return true;
    } catch (const std::exception& ex) {
        err = std::string("handle_server_kem failed: ") + ex.what();
        return false;
    }
}

static bool flush_writes(ClientConn& c, std::string& err) {
    while (!c.send_queue.empty()) {
        crypto::Bytes& front = c.send_queue.front();
        ssize_t n = ::send(c.fd, front.data(), front.size(), MSG_NOSIGNAL);
        if (n == static_cast<ssize_t>(front.size())) {
            c.send_queue.pop_front();
            continue;
        }
        if (n >= 0) {
            err = "partial UDP send";
            return false;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS) {
            return true;
        }
        err = std::string("send failed: ") + std::strerror(errno);
        return false;
    }
    return true;
}

static bool send_one_request(ClientConn& c,
                             const Args& args,
                             const crypto::Bytes& fixed_payload,
                             Metrics& metrics,
                             std::string& err) {
    try {
        const uint64_t seq = c.sess.send_seq;
        const crypto::Bytes* payload_ptr = &fixed_payload;
        crypto::Bytes random_payload;
        if (args.random_payload) {
            random_payload = crypto::random_bytes(static_cast<size_t>(args.payload_size));
            payload_ptr = &random_payload;
        }
        const crypto::Bytes& payload = *payload_ptr;

        crypto::Bytes outbound;
        if (args.crypto_enabled) {
            crypto::Bytes nonce = crypto::make_nonce(c.sess.client_iv, seq);
            crypto::Bytes aad = crypto::build_aad(seq, 0);
            crypto::Bytes ct = crypto::aes_gcm_encrypt(c.sess.client_key, nonce, payload, aad);
            outbound = proto::build_data_message(static_cast<int64_t>(seq), true, ct.data(), ct.size());
        } else {
            outbound = proto::build_data_message(static_cast<int64_t>(seq), false, payload.data(), payload.size());
        }

        queue_udp_payload(c, outbound);
        c.sess.send_seq++;
        c.sent_local++;
        c.outstanding++;
        c.outstanding_sent_at.push_back(Clock::now());
        metrics.sent++;
        return true;
    } catch (const std::exception& ex) {
        err = std::string("send_one_request failed: ") + ex.what();
        return false;
    }
}

static bool handle_data_response(ClientConn& c,
                                 const Args& args,
                                 const crypto::Bytes& raw,
                                 Metrics& metrics,
                                 std::string& err) {
    int64_t ack_seq = -1;
    bool resp_encrypted = false;
    const uint8_t* resp_payload = nullptr;
    size_t resp_payload_len = 0;
    if (!proto::parse_data_message(raw.data(), raw.size(), ack_seq, resp_encrypted, resp_payload, resp_payload_len)) {
        err = "Binary response parse failed";
        return false;
    }
    if (resp_encrypted != args.crypto_enabled) {
        err = "Response encryption mode mismatch";
        return false;
    }
    if (resp_payload_len == 0) {
        err = "Response payload missing";
        return false;
    }
    if (ack_seq <= c.sess.recv_seq) {
        return true;
    }

    if (c.outstanding > 0) {
        c.outstanding--;
    }
    if (!c.outstanding_sent_at.empty()) {
        c.outstanding_sent_at.pop_front();
    }

    c.sess.recv_seq = ack_seq;
    c.received_local++;
    metrics.received++;
    return true;
}

static bool handle_incoming_message(ClientConn& c,
                                    const Args& args,
                                    const SharedClientIdentity& identity,
                                    crypto::DilithiumSig& signer,
                                    const crypto::Bytes& frame,
                                    Metrics& metrics,
                                    std::string& err) {
    if (frame.empty()) {
        return true;
    }
    if (c.state == ConnState::WaitServerHello) {
        if (frame[0] != '{') {
            return true;
        }
        return handle_server_hello(c, args, frame, identity, signer, err);
    }
    if (c.state == ConnState::WaitServerKem) {
        if (frame[0] != '{') {
            return true;
        }
        return handle_server_kem(c, frame, metrics, err);
    }
    if (c.state == ConnState::Running) {
        if (!proto::is_binary_data_message(frame.data(), frame.size())) {
            return true;
        }
        return handle_data_response(c, args, frame, metrics, err);
    }
    return true;
}

static bool handle_readable(ClientConn& c,
                            const Args& args,
                            const SharedClientIdentity& identity,
                            crypto::DilithiumSig& signer,
                            const TargetAddress& target,
                            Metrics& metrics,
                            std::string& err) {
    for (;;) {
        uint8_t buf[65535];
        ssize_t n = ::recv(c.fd, buf, sizeof(buf), 0);
        if (n > 0) {
            crypto::Bytes raw;
            if (buf[0] == cfg::FRAG_MARKER) {
                auto full = c.reassembler.add_fragment(target.ip_n, target.port, buf, static_cast<size_t>(n));
                if (!full.has_value()) {
                    continue;
                }
                raw = std::move(full.value());
            } else {
                raw.assign(buf, buf + n);
            }

            if (!handle_incoming_message(c, args, identity, signer, raw, metrics, err)) {
                return false;
            }
            continue;
        }
        if (n == 0) {
            continue;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return true;
        }
        err = std::string("recv failed: ") + std::strerror(errno);
        return false;
    }
}

static void maybe_fill_pipeline(ClientConn& c,
                                const Args& args,
                                const crypto::Bytes& fixed_payload,
                                Metrics& metrics,
                                bool duration_expired,
                                std::string& err,
                                bool& ok) {
    if (c.state != ConnState::Running) return;

    if (duration_expired) {
        c.stop_requested = true;
    }
    if (args.messages_per_client > 0 && static_cast<int>(c.sent_local) >= args.messages_per_client) {
        c.stop_requested = true;
    }

    if (c.stop_requested) return;

    while (c.state == ConnState::Running &&
           c.outstanding < static_cast<size_t>(args.pipeline_depth) &&
           !c.stop_requested) {
        if (args.messages_per_client > 0 && static_cast<int>(c.sent_local) >= args.messages_per_client) {
            c.stop_requested = true;
            break;
        }
        if (!send_one_request(c, args, fixed_payload, metrics, err)) {
            ok = false;
            return;
        }
    }
}

int main(int argc, char** argv) {
    std::signal(SIGINT, signal_handler);
    std::signal(SIGTERM, signal_handler);
    std::signal(SIGPIPE, SIG_IGN);

    Args args;
    std::string err;
    if (!parse_args(argc, argv, args, err)) {
        std::cerr << "[Error] " << err << "\n";
        std::cerr << "Use --help for usage.\n";
        return 2;
    }

    if (args.payload_size > static_cast<int>(cfg::CRYPTO_BUF_CAP)) {
        std::cerr << "[Error] --payload-size exceeds UDP buffer cap (" << cfg::CRYPTO_BUF_CAP << ")\n";
        return 2;
    }
    if (args.crypto_enabled && args.payload_size > static_cast<int>(cfg::MAX_CRYPTO_PLAINTEXT)) {
        std::cerr << "[Error] --payload-size exceeds encrypted UDP plaintext cap ("
                  << cfg::MAX_CRYPTO_PLAINTEXT << ")\n";
        return 2;
    }

    TargetAddress target;
    if (!resolve_target(args.host, args.port, target, err)) {
        std::cerr << "[Error] " << err << "\n";
        return 2;
    }

    int active_workers = std::min(args.workers, args.clients);
    if (active_workers == 1) {
        print_config(args, target, active_workers);
        WorkerResult result;
        int rc = run_worker(args, target, 0, 0, true, result, err);
        if (rc != 0) {
            std::cerr << "[Error] " << err << "\n";
            return rc;
        }
        print_final_results(result.snapshot, result.handshake_times_ms);
        return 0;
    }

    print_config(args, target, active_workers);
    std::cout << "[Config] mode=multi-process\n";

    std::vector<WorkerAssignment> assignments;
    assignments.reserve(static_cast<size_t>(active_workers));

    int base_clients = args.clients / active_workers;
    int remainder_clients = args.clients % active_workers;
    int next_client_index = 0;
    double assigned_rate = 0.0;

    for (int worker_id = 0; worker_id < active_workers; ++worker_id) {
        WorkerAssignment assignment;
        assignment.worker_id = worker_id;
        assignment.clients = base_clients + (worker_id < remainder_clients ? 1 : 0);
        assignment.client_index_base = next_client_index;
        next_client_index += assignment.clients;

        if (args.connect_rate > 0.0) {
            if (worker_id == active_workers - 1) {
                assignment.connect_rate = std::max(0.0, args.connect_rate - assigned_rate);
            } else {
                assignment.connect_rate = args.connect_rate *
                    (static_cast<double>(assignment.clients) / static_cast<double>(args.clients));
                assigned_rate += assignment.connect_rate;
            }
        }

        char result_template[] = "/tmp/udp_async_multi_client_worker_XXXXXX";
        int fd = mkstemp(result_template);
        if (fd < 0) {
            std::cerr << "[Error] mkstemp failed: " << std::strerror(errno) << "\n";
            return 1;
        }
        close(fd);
        assignment.result_path = result_template;

        pid_t pid = fork();
        if (pid < 0) {
            std::cerr << "[Error] fork failed: " << std::strerror(errno) << "\n";
            unlink(assignment.result_path.c_str());
            return 1;
        }
        if (pid == 0) {
            WorkerResult child_result;
            Args worker_args = args;
            worker_args.clients = assignment.clients;
            worker_args.connect_rate = assignment.connect_rate;

            std::string child_err;
            int rc = run_worker(worker_args,
                                target,
                                assignment.worker_id,
                                assignment.client_index_base,
                                false,
                                child_result,
                                child_err);
            if (rc == 0 && !write_worker_result(assignment.result_path, child_result, child_err)) {
                rc = 1;
            }
            if (rc != 0 && !child_err.empty()) {
                std::cerr << "[Worker " << assignment.worker_id << "] " << child_err << "\n";
            }
            _exit(rc);
        }

        assignment.pid = pid;
        assignments.push_back(std::move(assignment));
    }

    double total_elapsed = 0.0;
    uint64_t total_connected = 0;
    uint64_t total_handshake_ok = 0;
    uint64_t total_connect_fail = 0;
    uint64_t total_handshake_fail = 0;
    uint64_t total_runtime_fail = 0;
    uint64_t total_sent = 0;
    uint64_t total_received = 0;
    uint64_t total_finished_clients = 0;
    std::vector<double> all_handshake_times_ms;
    bool any_failures = false;

    for (auto& assignment : assignments) {
        int status = 0;
        if (waitpid(assignment.pid, &status, 0) < 0) {
            std::cerr << "[Error] waitpid failed for worker " << assignment.worker_id
                      << ": " << std::strerror(errno) << "\n";
            any_failures = true;
        }

        WorkerResult worker_result;
        std::string read_err;
        if (!read_worker_result(assignment.result_path, worker_result, read_err)) {
            std::cerr << "[Error] failed to read worker " << assignment.worker_id
                      << " result: " << read_err << "\n";
            any_failures = true;
        } else {
            total_elapsed = std::max(total_elapsed, worker_result.snapshot.elapsed);
            total_connected += worker_result.snapshot.connected;
            total_handshake_ok += worker_result.snapshot.handshake_ok;
            total_connect_fail += worker_result.snapshot.connect_fail;
            total_handshake_fail += worker_result.snapshot.handshake_fail;
            total_runtime_fail += worker_result.snapshot.runtime_fail;
            total_sent += worker_result.snapshot.sent;
            total_received += worker_result.snapshot.received;
            total_finished_clients += worker_result.snapshot.finished_clients;
            all_handshake_times_ms.insert(all_handshake_times_ms.end(),
                                          worker_result.handshake_times_ms.begin(),
                                          worker_result.handshake_times_ms.end());

            std::cout << "[Worker " << assignment.worker_id << "] clients=" << assignment.clients
                      << " connected=" << worker_result.snapshot.connected
                      << " hs_ok=" << worker_result.snapshot.handshake_ok
                      << " tx_rate=" << std::fixed << std::setprecision(1) << worker_result.snapshot.tx_rate
                      << "/s rx_rate=" << worker_result.snapshot.rx_rate << "/s\n";
        }

        if (!(WIFEXITED(status) && WEXITSTATUS(status) == 0)) {
            any_failures = true;
        }
        unlink(assignment.result_path.c_str());
    }

    MetricsSnapshot total_snapshot = build_snapshot_from_totals(total_elapsed,
                                                                total_connected,
                                                                total_handshake_ok,
                                                                total_connect_fail,
                                                                total_handshake_fail,
                                                                total_runtime_fail,
                                                                total_sent,
                                                                total_received,
                                                                total_finished_clients);
    print_final_results(total_snapshot, all_handshake_times_ms);

    return any_failures ? 1 : 0;
}