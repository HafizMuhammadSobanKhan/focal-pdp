// SPDX-License-Identifier: BSD-3-Clause
// C++ eBPF/XDP AF_XDP server (raw UDP handshake + encrypted data-plane).

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <atomic>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "../dpdk/crypto.hpp"
#include "ebpf_cpp_common.hpp"
#include "../../common/crypto_offload.hpp"

namespace {

using Bytes = crypto::Bytes;
using json = nlohmann::json;

struct AddrKey {
    uint32_t ip_n = 0;
    uint16_t port = 0;

    bool operator<(const AddrKey& o) const {
        if (ip_n != o.ip_n) return ip_n < o.ip_n;
        return port < o.port;
    }
};

struct HandshakeState {
    Bytes server_kem_sk;
    Bytes client_kem_pk;
    Bytes client_cert;
    Bytes transcript;
};

struct Session {
    Bytes client_key;
    Bytes server_key;
    Bytes client_iv;
    Bytes server_iv;

    int64_t recv_seq = -1;
    int64_t send_seq = 0;
};

std::atomic<bool> g_stop{false};
int g_udp_fd = -1;
bool g_crypto_enabled = true;
bool g_small_response = false;

Bytes g_lt_pk;
Bytes g_lt_sk;
std::string g_server_id;

struct WorkerState {
    uint16_t queue_id = 0;
    ebpfcpp::XdpReader* reader = nullptr;
    std::map<AddrKey, HandshakeState> pending;
    std::map<AddrKey, Session> sessions;
    ebpfcpp::FragmentReassembler frag_reassembler;
    uint64_t total_rx = 0;
    uint64_t frag_rx = 0;
    uint64_t data_rx = 0;
    uint64_t other_rx = 0;
};

std::atomic<uint64_t> g_data_count{0};
std::atomic<uint64_t> g_hs_count{0};
pid_t g_monitor_pid = -1;
static constexpr size_t kDataBufCap = 17000;
static constexpr size_t kMaxCryptoPlaintext = kDataBufCap - 16;

crypto::DilithiumSig& local_signer() {
    thread_local crypto::DilithiumSig signer;
    return signer;
}

crypto::DilithiumSig& local_verifier() {
    thread_local crypto::DilithiumSig verifier;
    return verifier;
}

void signal_handler(int) {
    g_stop.store(true, std::memory_order_relaxed);
}

bool parse_json(const Bytes& raw, json& out) {
    try {
        out = json::parse(std::string(raw.begin(), raw.end()));
        return true;
    } catch (...) {
        return false;
    }
}

Bytes serialize_json(const json& obj) {
    return ebpfcpp::canonical_serialize(obj);
}

std::string find_monitor_script() {
    std::string exe_dir = ebpfcpp::executable_dir();
    std::vector<std::string> candidates = {
        exe_dir + "/../../scripts/monitor_iface.sh",
        exe_dir + "/../../../scripts/monitor_iface.sh",
        "../../scripts/monitor_iface.sh",
        "../../../scripts/monitor_iface.sh",
    };

    for (const auto& p : candidates) {
        if (access(p.c_str(), X_OK) == 0) return p;
    }
    return "";
}

void stop_monitor_process() {
    if (g_monitor_pid <= 0) return;

    kill(g_monitor_pid, SIGTERM);
    int status = 0;
    for (int i = 0; i < 20; i++) {
        pid_t rc = waitpid(g_monitor_pid, &status, WNOHANG);
        if (rc == g_monitor_pid) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    waitpid(g_monitor_pid, &status, WNOHANG);
    g_monitor_pid = -1;
}

void start_monitor_process() {
    std::string monitor_script = find_monitor_script();
    if (monitor_script.empty()) {
        std::fprintf(stderr, "[Server] WARNING: monitor_iface.sh not found, skipping pps_log monitor\n");
        return;
    }

    std::string monitor_log_path = ebpfcpp::executable_dir() + "/" + ebpfcpp::kLogFile;

    pid_t pid = fork();
    if (pid < 0) {
        std::perror("fork monitor_iface.sh");
        return;
    }

    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }

        std::string duration = std::to_string(ebpfcpp::kMonitorDurationSec);
        std::string delay = std::to_string(ebpfcpp::kMonitorDelaySec);

        execl(monitor_script.c_str(),
              monitor_script.c_str(),
              ebpfcpp::kInterface,
              monitor_log_path.c_str(),
              duration.c_str(),
              delay.c_str(),
              static_cast<char*>(nullptr));
        _exit(127);
    }

    g_monitor_pid = pid;
    std::printf("[Server] Started packet monitor (PID=%d) -> %s\n",
                static_cast<int>(g_monitor_pid), monitor_log_path.c_str());
}

void send_payload(const Bytes& payload, uint32_t dst_ip_n, uint16_t dst_port, bool force_fragment = false) {
    sockaddr_in dst = ebpfcpp::make_sockaddr(dst_ip_n, dst_port);
    if (force_fragment || payload.size() > ebpfcpp::kFragMaxPayload) {
        (void)ebpfcpp::send_fragmented(g_udp_fd, payload, dst, ebpfcpp::random_u32(),
                                       ebpfcpp::kFragMaxPayload);
        return;
    }

    ssize_t n = sendto(g_udp_fd,
                       payload.data(),
                       payload.size(),
                       0,
                       reinterpret_cast<const sockaddr*>(&dst),
                       sizeof(dst));
    if (n < 0) {
        std::perror("sendto");
    }
}

void handle_client_hello(WorkerState& worker, const Bytes& raw, uint32_t src_ip_n, uint16_t src_port) {
    json ch;
    if (!parse_json(raw, ch)) {
        std::fprintf(stderr, "[HS] Invalid ClientHello JSON from %s:%u\n",
                     ebpfcpp::ip_to_string(src_ip_n).c_str(), src_port);
        return;
    }

    if (!ch.contains("client_nonce") || !ch.contains("client_kem_pk") ||
        !ch.contains("client_cert") || !ch.contains("sig_c1")) {
        return;
    }

    std::string version = ch.value("version", "1");
    std::string alg_suite_id = ch.value("alg_suite_id", std::string(ebpfcpp::kAlgorithmSuite));

    Bytes client_nonce = crypto::from_hex(ch.value("client_nonce", ""));
    Bytes client_kem_pk = crypto::from_hex(ch.value("client_kem_pk", ""));
    Bytes client_cert = crypto::from_hex(ch.value("client_cert", ""));
    Bytes sig_c1 = crypto::from_hex(ch.value("sig_c1", ""));

    if (client_nonce.empty() || client_kem_pk.empty() || client_cert.empty() || sig_c1.empty()) {
        return;
    }

    Bytes h1_input;
    {
        auto p = crypto::to_bytes("C-hello||");
        auto v = crypto::to_bytes(version);
        auto s = crypto::to_bytes(alg_suite_id);
        h1_input.insert(h1_input.end(), p.begin(), p.end());
        h1_input.insert(h1_input.end(), v.begin(), v.end());
        h1_input.insert(h1_input.end(), s.begin(), s.end());
        h1_input.insert(h1_input.end(), client_nonce.begin(), client_nonce.end());
        h1_input.insert(h1_input.end(), client_kem_pk.begin(), client_kem_pk.end());
        h1_input.insert(h1_input.end(), client_cert.begin(), client_cert.end());
    }

    Bytes h1 = crypto::shake256(h1_input, 64);
    bool sig_ok = crypto_offload::offload([&]{
        return local_verifier().verify(client_cert, h1, sig_c1);
    });
    if (!sig_ok) {
        std::fprintf(stderr, "[HS] ClientHello signature FAILED from %s:%u\n",
                     ebpfcpp::ip_to_string(src_ip_n).c_str(), src_port);
        return;
    }

    crypto::KyberKEM kem;
    auto kp = crypto_offload::offload([&]{ return kem.gen_keypair(); });
    Bytes server_kem_pk = kp.pk;
    Bytes server_kem_sk = kp.sk;
    Bytes server_nonce = crypto::random_bytes(32);

    Bytes h2_input;
    {
        auto p = crypto::to_bytes("S-hello||");
        auto v = crypto::to_bytes(version);
        auto s = crypto::to_bytes(ebpfcpp::kAlgorithmSuite);
        h2_input.insert(h2_input.end(), p.begin(), p.end());
        h2_input.insert(h2_input.end(), v.begin(), v.end());
        h2_input.insert(h2_input.end(), s.begin(), s.end());
        h2_input.insert(h2_input.end(), server_nonce.begin(), server_nonce.end());
        h2_input.insert(h2_input.end(), server_kem_pk.begin(), server_kem_pk.end());
        h2_input.insert(h2_input.end(), raw.begin(), raw.end());
    }
    Bytes h2 = crypto::shake256(h2_input, 64);
    Bytes sig_s1 = crypto_offload::offload([&]{
        return local_signer().sign(g_lt_sk, h2);
    });

    std::map<std::string, std::string> sh_map;
    sh_map["msg_type"] = "SERVER_HELLO";
    sh_map["version"] = version;
    sh_map["alg_suite_id"] = ebpfcpp::kAlgorithmSuite;
    sh_map["server_id"] = g_server_id;
    sh_map["server_nonce"] = crypto::to_hex(server_nonce);
    sh_map["server_kem_pk"] = crypto::to_hex(server_kem_pk);
    sh_map["server_cert"] = crypto::to_hex(g_lt_pk);
    sh_map["sig_s1"] = crypto::to_hex(sig_s1);

    Bytes sh_raw = serialize_json(json(sh_map));

    HandshakeState hs;
    hs.server_kem_sk = std::move(server_kem_sk);
    hs.client_kem_pk = std::move(client_kem_pk);
    hs.client_cert = std::move(client_cert);
    hs.transcript = raw;
    hs.transcript.insert(hs.transcript.end(), sh_raw.begin(), sh_raw.end());

    worker.pending[{src_ip_n, src_port}] = std::move(hs);

    send_payload(sh_raw, src_ip_n, src_port, true);
    std::printf("[HS] Sent ServerHello to %s:%u (%zu bytes)\n",
                ebpfcpp::ip_to_string(src_ip_n).c_str(), src_port, sh_raw.size());
}

void handle_client_kem(WorkerState& worker, const Bytes& raw, uint32_t src_ip_n, uint16_t src_port) {
    AddrKey key{src_ip_n, src_port};
    auto it = worker.pending.find(key);
    if (it == worker.pending.end()) {
        return;
    }

    json ckem;
    if (!parse_json(raw, ckem)) return;
    if (!ckem.contains("ct_c") || !ckem.contains("sig_c2")) return;

    Bytes ct_c = crypto::from_hex(ckem.value("ct_c", ""));
    Bytes sig_c2 = crypto::from_hex(ckem.value("sig_c2", ""));
    if (ct_c.empty() || sig_c2.empty()) return;

    HandshakeState& hs = it->second;

    Bytes h3_input;
    {
        auto p = crypto::to_bytes("C-kem||");
        h3_input.insert(h3_input.end(), p.begin(), p.end());
        h3_input.insert(h3_input.end(), ct_c.begin(), ct_c.end());
        h3_input.insert(h3_input.end(), hs.transcript.begin(), hs.transcript.end());
    }
    Bytes h3 = crypto::shake256(h3_input, 64);

    bool sig_ok2 = crypto_offload::offload([&]{
        return local_verifier().verify(hs.client_cert, h3, sig_c2);
    });
    if (!sig_ok2) {
        std::fprintf(stderr, "[HS] ClientKEM signature FAILED from %s:%u\n",
                     ebpfcpp::ip_to_string(src_ip_n).c_str(), src_port);
        return;
    }

    crypto::KyberKEM kem;
    Bytes ss_c = kem.decapsulate(ct_c, hs.server_kem_sk);
    auto encap = kem.encapsulate(hs.client_kem_pk);
    Bytes ct_s = encap.ct;
    Bytes ss_s = encap.ss;

    Bytes transcript_before_skem = hs.transcript;
    transcript_before_skem.insert(transcript_before_skem.end(), raw.begin(), raw.end());

    Bytes h4_input;
    {
        auto p = crypto::to_bytes("S-kem||");
        h4_input.insert(h4_input.end(), p.begin(), p.end());
        h4_input.insert(h4_input.end(), ct_s.begin(), ct_s.end());
        h4_input.insert(h4_input.end(), transcript_before_skem.begin(), transcript_before_skem.end());
    }
    Bytes h4 = crypto::shake256(h4_input, 64);
    Bytes sig_s2 = crypto_offload::offload([&]{
        return local_signer().sign(g_lt_sk, h4);
    });

    std::map<std::string, std::string> skem_map;
    skem_map["msg_type"] = "SERVER_KEM";
    skem_map["ct_s"] = crypto::to_hex(ct_s);
    skem_map["sig_s2"] = crypto::to_hex(sig_s2);

    Bytes skem_raw = serialize_json(json(skem_map));

    Bytes full_transcript = transcript_before_skem;
    full_transcript.insert(full_transcript.end(), skem_raw.begin(), skem_raw.end());

    auto keys = crypto::derive_session_keys(ss_c, ss_s, full_transcript);

    Session sess;
    sess.client_key = keys.client_write_key;
    sess.server_key = keys.server_write_key;
    sess.client_iv = keys.client_base_iv;
    sess.server_iv = keys.server_base_iv;
    sess.recv_seq = -1;
    sess.send_seq = 0;

    worker.sessions[key] = std::move(sess);
    worker.pending.erase(it);

    send_payload(skem_raw, src_ip_n, src_port, true);
    g_hs_count.fetch_add(1, std::memory_order_relaxed);
    std::printf("[HS] Handshake COMPLETE with %s:%u (sessions=%zu)\n",
                ebpfcpp::ip_to_string(src_ip_n).c_str(), src_port, worker.sessions.size());
}

void handle_data(WorkerState& worker, const Bytes& raw, uint32_t src_ip_n, uint16_t src_port) {
    AddrKey key{src_ip_n, src_port};
    auto it = worker.sessions.find(key);
    if (it == worker.sessions.end()) {
        if (!g_crypto_enabled) {
            Session plain;
            plain.recv_seq = -1;
            plain.send_seq = 0;
            worker.sessions[key] = std::move(plain);
            it = worker.sessions.find(key);
            std::printf("[HS] Skipped for %s:%u (crypto disabled)\n",
                        ebpfcpp::ip_to_string(src_ip_n).c_str(), src_port);
        } else {
            return;
        }
    }

    Session& sess = it->second;

    int64_t seq = -1;
    bool msg_encrypted = false;
    const uint8_t* msg_payload = nullptr;
    size_t msg_payload_len = 0;
    if (!ebpfcpp::parse_data_message(raw.data(),
                                     raw.size(),
                                     seq,
                                     msg_encrypted,
                                     msg_payload,
                                     msg_payload_len)) return;

    if (seq < 0) return;
    if (g_crypto_enabled && !msg_encrypted) return;
    if (!g_crypto_enabled && msg_encrypted) return;

    if (seq <= sess.recv_seq) return;

    int pt_len = 0;
    uint8_t pt_buf[kDataBufCap];
    if (g_crypto_enabled) {
        if (msg_payload_len < 16 || msg_payload_len > kDataBufCap) return;

        try {
            uint8_t nonce[12];
            crypto::make_nonce_inplace(nonce, sess.client_iv, static_cast<uint64_t>(seq));
            uint8_t aad_buf[32];
            size_t aad_len = crypto::build_aad_inplace(aad_buf, sizeof(aad_buf),
                                                       static_cast<uint64_t>(seq), 0);
            pt_len = crypto_offload::offload([&]{
                return crypto::aes_gcm_decrypt_inplace(
                    pt_buf, sizeof(pt_buf),
                    sess.client_key.data(), nonce,
                    msg_payload, msg_payload_len,
                    aad_buf, aad_len);
            });
        } catch (...) {
            std::fprintf(stderr, "[DATA] AES-GCM decrypt FAILED seq=%ld\n", static_cast<long>(seq));
            return;
        }
    } else {
        if (msg_payload_len > kDataBufCap) return;
        pt_len = static_cast<int>(msg_payload_len);
    }

    sess.recv_seq = seq;

    if (pt_len < 0 || (size_t)pt_len > kDataBufCap) {
        return;
    }

    int resp_len = g_small_response ? 16 : pt_len;
    uint8_t resp_pt_buf[kDataBufCap];
    if (RAND_bytes(resp_pt_buf, resp_len) != 1) {
        return;
    }

    Bytes resp_raw;
    if (g_crypto_enabled) {
        if ((size_t)resp_len > kMaxCryptoPlaintext) {
            return;
        }

        uint8_t nonce[12];
        crypto::make_nonce_inplace(nonce, sess.server_iv, static_cast<uint64_t>(sess.send_seq));
        uint8_t aad_buf[32];
        size_t aad_len = crypto::build_aad_inplace(aad_buf, sizeof(aad_buf),
                                                   static_cast<uint64_t>(sess.send_seq), 1);
        uint8_t ct_buf[kDataBufCap];

        int ct_len = 0;
        try {
            ct_len = crypto_offload::offload([&]{
                return crypto::aes_gcm_encrypt_inplace(
                    ct_buf, sizeof(ct_buf),
                    sess.server_key.data(), nonce,
                    resp_pt_buf, (size_t)resp_len,
                    aad_buf, aad_len);
            });
        } catch (...) {
            return;
        }

        resp_raw = ebpfcpp::build_data_message(sess.send_seq,
                                               true,
                                               ct_buf,
                                               static_cast<size_t>(ct_len));
    } else {
        resp_raw = ebpfcpp::build_data_message(sess.send_seq,
                                               false,
                                               resp_pt_buf,
                                               static_cast<size_t>(resp_len));
    }

    send_payload(resp_raw, src_ip_n, src_port, false);

    sess.send_seq++;
    uint64_t count = g_data_count.fetch_add(1, std::memory_order_relaxed) + 1;

    if ((count & 0xFFFF) == 0) {
        std::printf("[DATA] Processed %lu packets, handshakes=%lu sessions=%zu\n",
                    static_cast<unsigned long>(count),
                    static_cast<unsigned long>(g_hs_count.load(std::memory_order_relaxed)),
                    worker.sessions.size());
    }
}

void dispatch_complete_message(WorkerState& worker, const Bytes& raw, uint32_t src_ip_n, uint16_t src_port) {
    if (ebpfcpp::is_binary_data_message(raw.data(), raw.size())) {
        handle_data(worker, raw, src_ip_n, src_port);
        return;
    }

    json j;
    if (!parse_json(raw, j)) return;

    if (j.contains("client_nonce") && j.contains("client_kem_pk") && j.contains("sig_c1")) {
        handle_client_hello(worker, raw, src_ip_n, src_port);
        return;
    }
    if (j.contains("ct_c") && j.contains("sig_c2")) {
        handle_client_kem(worker, raw, src_ip_n, src_port);
        return;
    }
}

void print_usage(const char* prog) {
    std::printf("Usage: %s [ip|ip-token] [port] [--queues N] [--no-xdp] [--crypto yes|no] [--small-response]\n",
                prog);
}

void run_worker(WorkerState& worker, uint16_t port) {
    std::printf("[RUN] eBPF worker queue=%u starting\n", worker.queue_id);

    while (!g_stop.load(std::memory_order_relaxed)) {
        Bytes frame;
        if (!worker.reader->recv_frame(frame, 0.001)) {
            if (!worker.reader->is_running()) {
                break;
            }
            continue;
        }

        worker.total_rx++;

        auto pkt = ebpfcpp::parse_udp_frame(frame);
        if (!pkt.valid || pkt.dst_port != port || pkt.payload.empty()) {
            worker.other_rx++;
            continue;
        }

        if (pkt.payload[0] == ebpfcpp::kMsgTypeFrag) {
            worker.frag_rx++;
            auto full = worker.frag_reassembler.add_fragment(pkt.src_ip_n,
                                                             pkt.src_port,
                                                             pkt.payload.data(),
                                                             pkt.payload.size());
            if (full.has_value()) {
                dispatch_complete_message(worker, full.value(), pkt.src_ip_n, pkt.src_port);
            }
        } else if (ebpfcpp::is_data_message(pkt.payload.data(), pkt.payload.size())) {
            worker.data_rx++;
            dispatch_complete_message(worker, pkt.payload, pkt.src_ip_n, pkt.src_port);
        } else {
            worker.other_rx++;
        }
    }

    std::printf("[RUN] eBPF worker queue=%u stopping (sessions=%zu total=%lu frag=%lu data=%lu other=%lu)\n",
                worker.queue_id,
                worker.sessions.size(),
                static_cast<unsigned long>(worker.total_rx),
                static_cast<unsigned long>(worker.frag_rx),
                static_cast<unsigned long>(worker.data_rx),
                static_cast<unsigned long>(worker.other_rx));
}

}  // namespace

int main(int argc, char** argv) {
    std::string ip_arg = ebpfcpp::kDefaultServerIp;
    uint16_t port = ebpfcpp::kDefaultPort;
    int queues = 1;
    bool auto_start_xdp = true;

    int positional = 0;
    for (int i = 1; i < argc; i++) {
        std::string arg = argv[i];
        if (arg == "--queues" && i + 1 < argc) {
            queues = std::max(1, std::atoi(argv[++i]));
        } else if (arg == "--no-xdp") {
            auto_start_xdp = false;
        } else if (arg == "--crypto" && i + 1 < argc) {
            bool parsed = false;
            bool value = true;
            parsed = ebpfcpp::parse_bool_flag(argv[++i], value);
            if (!parsed) {
                std::fprintf(stderr, "--crypto must be yes|no\n");
                return 1;
            }
            g_crypto_enabled = value;
        } else if (arg == "--small-response") {
            g_small_response = true;
        } else if (arg == "--workers" || arg == "--multi-core" || arg == "--pin-cores" ||
                   arg.rfind("--workers=", 0) == 0 || arg.rfind("--multi-core=", 0) == 0 ||
                   arg.rfind("--pin-cores=", 0) == 0) {
            std::fprintf(stderr, "[ERROR] %s is a launcher option. Use ./run_server.sh instead.\n",
                         arg.c_str());
            return 1;
        } else if (arg == "--help" || arg == "-h") {
            print_usage(argv[0]);
            return 0;
        } else if (positional == 0) {
            ip_arg = arg;
            positional++;
        } else if (positional == 1) {
            port = static_cast<uint16_t>(std::atoi(arg.c_str()));
            positional++;
        } else {
            std::fprintf(stderr, "Unknown argument: %s\n", arg.c_str());
            return 1;
        }
    }

    std::string ip = ebpfcpp::map_ip_token(ip_arg);
    uint32_t ip_n = 0;
    try {
        ip_n = ebpfcpp::ip_from_string(ip);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "%s\n", e.what());
        return 1;
    }

    std::signal(SIGINT, signal_handler);
    std::signal(SIGTERM, signal_handler);

    std::printf("╔══════════════════════════════════════════════════════╗\n");
    std::printf("║  C++ eBPF/XDP AF_XDP Server                         ║\n");
    std::printf("╚══════════════════════════════════════════════════════╝\n");
    std::printf("[INIT] Bind IP: %s:%u\n", ip.c_str(), port);
    std::printf("[INIT] Queues : %d\n", queues);
    std::printf("[INIT] Crypto : %s\n", g_crypto_enabled ? "enabled" : "disabled");
    std::printf("[INIT] Small response: %s\n", g_small_response ? "yes (16B)" : "no (echo size)");
    crypto_offload::parse_args(argc, argv);
    std::printf("[INIT] Crypto offload: %s\n", crypto_offload::is_enabled() ? "enabled" : "disabled (inline)");

    g_udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (g_udp_fd < 0) {
        std::perror("socket");
        return 1;
    }
    int one = 1;
    setsockopt(g_udp_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    sockaddr_in bind_addr = ebpfcpp::make_sockaddr(ip_n, port);
    if (bind(g_udp_fd, reinterpret_cast<sockaddr*>(&bind_addr), sizeof(bind_addr)) < 0) {
        std::perror("bind");
        close(g_udp_fd);
        return 1;
    }

    auto kp = local_signer().gen_keypair();
    g_lt_pk = kp.pk;
    g_lt_sk = kp.sk;
    g_server_id = "ebpf-cpp-server-" + crypto::to_hex(crypto::random_bytes(4));
    std::printf("[INIT] Server ID: %s\n", g_server_id.c_str());

    ebpfcpp::XdpLoaderProcess loader;
    if (auto_start_xdp) {
        if (!loader.start(ebpfcpp::kInterface,
                          ebpfcpp::kUnixPath,
                          port,
                          "server",
                          queues)) {
            std::fprintf(stderr, "[FATAL] Failed to start xdp_loader\n");
            close(g_udp_fd);
            return 1;
        }
    } else {
        std::printf("[INIT] Auto-start disabled, expecting running xdp_loader\n");
    }

    std::vector<std::unique_ptr<ebpfcpp::XdpReader>> readers;
    readers.reserve(static_cast<size_t>(queues));
    for (int q = 0; q < queues; q++) {
        auto r = std::make_unique<ebpfcpp::XdpReader>();
        if (!r->connect_reader(ebpfcpp::kUnixPath, static_cast<uint32_t>(q))) {
            std::fprintf(stderr, "[FATAL] Failed to connect XdpReader queue %d\n", q);
            close(g_udp_fd);
            return 1;
        }
        std::printf("[INIT] Connected XdpReader Q%d\n", q);
        readers.push_back(std::move(r));
    }

    start_monitor_process();

    std::printf("[RUN] Listening (UDP handshake + data) with %d queue worker(s) ...\n", queues);

    std::vector<WorkerState> workers(static_cast<size_t>(queues));
    for (int q = 0; q < queues; q++) {
        workers[static_cast<size_t>(q)].queue_id = static_cast<uint16_t>(q);
        workers[static_cast<size_t>(q)].reader = readers[static_cast<size_t>(q)].get();
    }

    std::vector<std::thread> worker_threads;
    worker_threads.reserve(static_cast<size_t>(queues));
    for (int q = 0; q < queues; q++) {
        worker_threads.emplace_back([&workers, q, port]() {
            run_worker(workers[static_cast<size_t>(q)], port);
        });
    }

    for (auto& worker_thread : worker_threads) {
        if (worker_thread.joinable()) {
            worker_thread.join();
        }
    }

    size_t total_sessions = 0;
    uint64_t total_rx = 0;
    uint64_t frag_rx = 0;
    uint64_t data_rx = 0;
    uint64_t other_rx = 0;
    for (const auto& worker : workers) {
        total_sessions += worker.sessions.size();
        total_rx += worker.total_rx;
        frag_rx += worker.frag_rx;
        data_rx += worker.data_rx;
        other_rx += worker.other_rx;
    }

    std::printf("[SHUTDOWN] Data packets=%lu Handshakes=%lu Sessions=%zu\n",
                static_cast<unsigned long>(g_data_count.load(std::memory_order_relaxed)),
                static_cast<unsigned long>(g_hs_count.load(std::memory_order_relaxed)),
                total_sessions);
    std::printf("[SHUTDOWN] RX breakdown: total=%lu frag=%lu data=%lu other=%lu\n",
                static_cast<unsigned long>(total_rx),
                static_cast<unsigned long>(frag_rx),
                static_cast<unsigned long>(data_rx),
                static_cast<unsigned long>(other_rx));

    stop_monitor_process();
    crypto_offload::shutdown();
    close(g_udp_fd);
    return 0;
}
