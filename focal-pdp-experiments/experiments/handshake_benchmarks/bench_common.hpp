// ═══════════════════════════════════════════════════════════════════════════
//  bench_common.hpp — Shared benchmarking infrastructure
//
//  Provides timing types, CPU cycle counter, perf metrics, statistical
//  helpers, CSV output, and result reporting for all handshake benchmarks
//  (default sockets, F-Stack, Seastar, Gazelle, TLDK).
//
//  Each mode-specific benchmark includes this header and implements its
//  own run_handshake() using the native transport API.
// ═══════════════════════════════════════════════════════════════════════════

#pragma once

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cmath>
#include <ctime>
#include <string>
#include <vector>
#include <algorithm>
#include <numeric>
#include <chrono>
#include <fstream>
#include <cctype>

#include <sys/resource.h>
#include <unistd.h>
#include <linux/perf_event.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>

namespace bench {

// ═══════════════════════════════════════════════════════════════════════════
//  Benchmark configuration (from environment variables)
// ═══════════════════════════════════════════════════════════════════════════

inline std::string normalize_alg_token(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        if (std::isalnum(c)) out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

inline std::string normalize_kem_algorithm(const std::string& raw) {
    if (raw.empty()) return "Kyber768";
    const std::string t = normalize_alg_token(raw);
    if (t == "kyber512" || t == "mlkem512") return "Kyber512";
    if (t == "kyber768" || t == "mlkem768") return "Kyber768";
    if (t == "kyber1024" || t == "mlkem1024") return "Kyber1024";
    return raw;
}

inline std::string normalize_sig_algorithm(const std::string& raw) {
    if (raw.empty()) return "Dilithium3";
    const std::string t = normalize_alg_token(raw);
    if (t == "dilithium2" || t == "mldsa44") return "Dilithium2";
    if (t == "dilithium3" || t == "mldsa65") return "Dilithium3";
    if (t == "dilithium5" || t == "mldsa87") return "Dilithium5";
    return raw;
}

inline std::string kem_suite_label(const std::string& kem_algorithm) {
    const std::string t = normalize_alg_token(kem_algorithm);
    if (t == "kyber512" || t == "mlkem512") return "KYBER512";
    if (t == "kyber768" || t == "mlkem768") return "KYBER768";
    if (t == "kyber1024" || t == "mlkem1024") return "KYBER1024";
    return "CUSTOM-KEM";
}

inline std::string sig_suite_label(const std::string& sig_algorithm) {
    const std::string t = normalize_alg_token(sig_algorithm);
    if (t == "dilithium2" || t == "mldsa44") return "DILITHIUM2";
    if (t == "dilithium3" || t == "mldsa65") return "DILITHIUM3";
    if (t == "dilithium5" || t == "mldsa87") return "DILITHIUM5";
    return "CUSTOM-SIG";
}

inline std::string make_algorithm_suite_id(const std::string& kem_algorithm,
                                           const std::string& sig_algorithm) {
    return kem_suite_label(kem_algorithm) + "+" + sig_suite_label(sig_algorithm)
         + "+SHAKE256+AESGCM";
}

struct BenchConfig {
    int         iterations = 100;
    int         warmup     = 5;
    std::string output;
    bool        verbose    = false;
    std::string server_ip  = "10.10.0.2";
    uint16_t    server_port = 5020;
    std::string kem_algorithm = "Kyber768";
    std::string sig_algorithm = "Dilithium3";
    std::string algorithm_suite_id = "KYBER768+DILITHIUM3+SHAKE256+AESGCM";
};

// Read benchmark parameters from environment variables.
// Used by kernel-bypass modes where CLI args are consumed by the stack.
inline BenchConfig config_from_env() {
    BenchConfig cfg;
    if (auto* v = getenv("BENCH_ITERATIONS"))  cfg.iterations  = atoi(v);
    if (auto* v = getenv("BENCH_WARMUP"))      cfg.warmup      = atoi(v);
    if (auto* v = getenv("BENCH_OUTPUT"))       cfg.output      = v;
    if (auto* v = getenv("BENCH_VERBOSE"))      cfg.verbose     = (atoi(v) != 0);
    if (auto* v = getenv("BENCH_SERVER_IP"))    cfg.server_ip   = v;
    if (auto* v = getenv("BENCH_SERVER_PORT"))  cfg.server_port = static_cast<uint16_t>(atoi(v));
    if (auto* v = getenv("BENCH_KEM_ALG"))      cfg.kem_algorithm = normalize_kem_algorithm(v);
    if (auto* v = getenv("BENCH_SIG_ALG"))      cfg.sig_algorithm = normalize_sig_algorithm(v);
    cfg.algorithm_suite_id = make_algorithm_suite_id(cfg.kem_algorithm, cfg.sig_algorithm);
    if (auto* v = getenv("BENCH_ALG_SUITE_ID")) cfg.algorithm_suite_id = v;
    return cfg;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Hardware CPU Cycle Counter (perf_event_open)
// ═══════════════════════════════════════════════════════════════════════════

class CycleCounter {
public:
    CycleCounter() {
        struct perf_event_attr pe = {};
        pe.type           = PERF_TYPE_HARDWARE;
        pe.size           = sizeof(pe);
        pe.config         = PERF_COUNT_HW_CPU_CYCLES;
        pe.disabled       = 0;
        pe.exclude_kernel = 1;
        pe.exclude_hv     = 1;

        fd_ = static_cast<int>(syscall(SYS_perf_event_open, &pe,
                                       0, -1, -1, 0));
        available_ = (fd_ >= 0);
        if (available_) read();  // warmup
    }

    ~CycleCounter() { if (fd_ >= 0) close(fd_); }

    CycleCounter(const CycleCounter&) = delete;
    CycleCounter& operator=(const CycleCounter&) = delete;

    bool available() const { return available_; }

    uint64_t read() const {
        if (!available_) return 0;
        uint64_t val = 0;
        if (::read(fd_, &val, sizeof(val)) != sizeof(val)) return 0;
        return val;
    }

private:
    int  fd_        = -1;
    bool available_ = false;
};

// ═══════════════════════════════════════════════════════════════════════════
//  Performance Metrics (context switches, page faults)
// ═══════════════════════════════════════════════════════════════════════════

struct PerfSnapshot {
    struct rusage ru;
    long   voluntary_cs;
    long   involuntary_cs;
    double wall_time;
    uint64_t cycles;
};

inline PerfSnapshot take_snapshot(CycleCounter& cyc) {
    PerfSnapshot s = {};
    getrusage(RUSAGE_SELF, &s.ru);

    FILE* f = fopen("/proc/self/status", "r");
    if (f) {
        char line[256];
        while (fgets(line, sizeof(line), f)) {
            if (strncmp(line, "voluntary_ctxt_switches:", 24) == 0)
                s.voluntary_cs = atol(line + 24);
            else if (strncmp(line, "nonvoluntary_ctxt_switches:", 27) == 0)
                s.involuntary_cs = atol(line + 27);
        }
        fclose(f);
    }

    s.wall_time = std::chrono::duration<double>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    s.cycles = cyc.read();
    return s;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Timing / Result Structures
// ═══════════════════════════════════════════════════════════════════════════

struct HandshakeResult {
    // Timing (milliseconds)
    double crypto_init_ms        = 0;
    double tcp_connect_ms        = 0;
    double kem_keygen_ms         = 0;
    double client_hello_sign_ms  = 0;
    double client_hello_send_ms  = 0;
    double server_hello_recv_ms  = 0;
    double server_hello_verify_ms = 0;
    double client_kem_encap_ms   = 0;
    double client_kem_sign_ms    = 0;
    double client_kem_send_ms    = 0;
    double server_kem_recv_ms    = 0;
    double server_kem_verify_ms  = 0;
    double client_kem_decap_ms   = 0;
    double key_derivation_ms     = 0;
    double total_crypto_ms       = 0;
    double total_network_ms      = 0;
    double total_ms              = 0;

    // CPU cycles per phase
    uint64_t crypto_init_cyc        = 0;
    uint64_t tcp_connect_cyc        = 0;
    uint64_t kem_keygen_cyc         = 0;
    uint64_t client_hello_sign_cyc  = 0;
    uint64_t client_hello_send_cyc  = 0;
    uint64_t server_hello_recv_cyc  = 0;
    uint64_t server_hello_verify_cyc = 0;
    uint64_t client_kem_encap_cyc   = 0;
    uint64_t client_kem_sign_cyc    = 0;
    uint64_t client_kem_send_cyc    = 0;
    uint64_t server_kem_recv_cyc    = 0;
    uint64_t server_kem_verify_cyc  = 0;
    uint64_t client_kem_decap_cyc   = 0;
    uint64_t key_derivation_cyc     = 0;
    uint64_t total_crypto_cyc       = 0;
    uint64_t total_network_cyc      = 0;
    uint64_t total_handshake_cyc    = 0;

    // Performance metrics
    long   voluntary_ctx_switches   = 0;
    long   involuntary_ctx_switches = 0;
    long   minor_page_faults        = 0;
    long   major_page_faults        = 0;
    double user_time_ms             = 0;
    double system_time_ms           = 0;
    long   max_rss_kb               = 0;

    std::string mode;

    // Compute aggregate totals from individual phase timings
    void compute_totals() {
        total_crypto_ms = kem_keygen_ms + client_hello_sign_ms
                        + server_hello_verify_ms + client_kem_encap_ms
                        + client_kem_sign_ms + server_kem_verify_ms
                        + client_kem_decap_ms + key_derivation_ms;

        total_network_ms = tcp_connect_ms + client_hello_send_ms
                         + server_hello_recv_ms + client_kem_send_ms
                         + server_kem_recv_ms;

        total_ms = crypto_init_ms + total_crypto_ms + total_network_ms;

        total_crypto_cyc = kem_keygen_cyc + client_hello_sign_cyc
                         + server_hello_verify_cyc + client_kem_encap_cyc
                         + client_kem_sign_cyc + server_kem_verify_cyc
                         + client_kem_decap_cyc + key_derivation_cyc;

        total_network_cyc = tcp_connect_cyc + client_hello_send_cyc
                          + server_hello_recv_cyc + client_kem_send_cyc
                          + server_kem_recv_cyc;
    }

    // Compute perf deltas from start/end snapshots
    void compute_perf(const PerfSnapshot& start, const PerfSnapshot& end) {
        voluntary_ctx_switches   = end.voluntary_cs - start.voluntary_cs;
        involuntary_ctx_switches = end.involuntary_cs - start.involuntary_cs;
        minor_page_faults = end.ru.ru_minflt - start.ru.ru_minflt;
        major_page_faults = end.ru.ru_majflt - start.ru.ru_majflt;
        user_time_ms   = (end.ru.ru_utime.tv_sec  - start.ru.ru_utime.tv_sec) * 1000.0
                        + (end.ru.ru_utime.tv_usec - start.ru.ru_utime.tv_usec) / 1000.0;
        system_time_ms = (end.ru.ru_stime.tv_sec  - start.ru.ru_stime.tv_sec) * 1000.0
                        + (end.ru.ru_stime.tv_usec - start.ru.ru_stime.tv_usec) / 1000.0;
        max_rss_kb     = end.ru.ru_maxrss;
        total_handshake_cyc = end.cycles - start.cycles;
    }
};

// ═══════════════════════════════════════════════════════════════════════════
//  High-resolution timer
// ═══════════════════════════════════════════════════════════════════════════

inline double now_ms() {
    return std::chrono::duration<double, std::milli>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}

// ═══════════════════════════════════════════════════════════════════════════
//  Statistics helpers
// ═══════════════════════════════════════════════════════════════════════════

inline double vec_mean(const std::vector<double>& v) {
    if (v.empty()) return 0;
    return std::accumulate(v.begin(), v.end(), 0.0) / static_cast<double>(v.size());
}

inline double vec_stddev(const std::vector<double>& v) {
    if (v.size() < 2) return 0;
    double m = vec_mean(v);
    double sum = 0;
    for (double x : v) sum += (x - m) * (x - m);
    return std::sqrt(sum / static_cast<double>(v.size() - 1));
}

inline double vec_percentile(std::vector<double> v, double p) {
    if (v.empty()) return 0;
    std::sort(v.begin(), v.end());
    size_t idx = static_cast<size_t>(v.size() * p);
    if (idx >= v.size()) idx = v.size() - 1;
    return v[idx];
}

inline double vec_mean_u64(const std::vector<uint64_t>& v) {
    if (v.empty()) return 0;
    double sum = 0;
    for (auto x : v) sum += static_cast<double>(x);
    return sum / static_cast<double>(v.size());
}

inline double vec_stddev_u64(const std::vector<uint64_t>& v) {
    if (v.size() < 2) return 0;
    double m = vec_mean_u64(v);
    double sum = 0;
    for (auto x : v) { double d = static_cast<double>(x) - m; sum += d * d; }
    return std::sqrt(sum / static_cast<double>(v.size() - 1));
}

// ═══════════════════════════════════════════════════════════════════════════
//  CSV output
// ═══════════════════════════════════════════════════════════════════════════

inline void write_csv(const std::string& path,
                      const std::vector<HandshakeResult>& results) {
    std::ofstream f(path);
    if (!f) {
        fprintf(stderr, "Failed to open %s for writing\n", path.c_str());
        return;
    }

    f << "mode,crypto_init_ms,tcp_connect_ms,kem_keygen_ms,"
         "client_hello_sign_ms,client_hello_send_ms,server_hello_recv_ms,"
         "server_hello_verify_ms,client_kem_encap_ms,client_kem_sign_ms,"
         "client_kem_send_ms,server_kem_recv_ms,server_kem_verify_ms,"
         "client_kem_decap_ms,key_derivation_ms,"
         "total_crypto_ms,total_network_ms,total_ms,"
         "crypto_init_cyc,tcp_connect_cyc,kem_keygen_cyc,"
         "client_hello_sign_cyc,client_hello_send_cyc,"
         "server_hello_recv_cyc,server_hello_verify_cyc,"
         "client_kem_encap_cyc,client_kem_sign_cyc,"
         "client_kem_send_cyc,server_kem_recv_cyc,"
         "server_kem_verify_cyc,client_kem_decap_cyc,"
         "key_derivation_cyc,total_crypto_cyc,total_network_cyc,"
         "total_handshake_cyc,"
         "voluntary_ctx_switches,involuntary_ctx_switches,"
         "minor_page_faults,major_page_faults,"
         "user_time_ms,system_time_ms,max_rss_kb\n";

    for (auto& r : results) {
        f << r.mode << ","
          << r.crypto_init_ms << "," << r.tcp_connect_ms << ","
          << r.kem_keygen_ms << "," << r.client_hello_sign_ms << ","
          << r.client_hello_send_ms << "," << r.server_hello_recv_ms << ","
          << r.server_hello_verify_ms << "," << r.client_kem_encap_ms << ","
          << r.client_kem_sign_ms << "," << r.client_kem_send_ms << ","
          << r.server_kem_recv_ms << "," << r.server_kem_verify_ms << ","
          << r.client_kem_decap_ms << "," << r.key_derivation_ms << ","
          << r.total_crypto_ms << "," << r.total_network_ms << ","
          << r.total_ms << ","
          << r.crypto_init_cyc << "," << r.tcp_connect_cyc << ","
          << r.kem_keygen_cyc << "," << r.client_hello_sign_cyc << ","
          << r.client_hello_send_cyc << "," << r.server_hello_recv_cyc << ","
          << r.server_hello_verify_cyc << "," << r.client_kem_encap_cyc << ","
          << r.client_kem_sign_cyc << "," << r.client_kem_send_cyc << ","
          << r.server_kem_recv_cyc << "," << r.server_kem_verify_cyc << ","
          << r.client_kem_decap_cyc << "," << r.key_derivation_cyc << ","
          << r.total_crypto_cyc << "," << r.total_network_cyc << ","
          << r.total_handshake_cyc << ","
          << r.voluntary_ctx_switches << "," << r.involuntary_ctx_switches << ","
          << r.minor_page_faults << "," << r.major_page_faults << ","
          << r.user_time_ms << "," << r.system_time_ms << ","
          << r.max_rss_kb << "\n";
    }

    printf("Results saved to %s\n", path.c_str());
}

// ═══════════════════════════════════════════════════════════════════════════
//  Full results reporting
// ═══════════════════════════════════════════════════════════════════════════

inline void print_results(const std::string& mode_desc,
                          const std::vector<HandshakeResult>& results,
                          int total_iterations, int failures,
                          bool cycles_available,
                          const std::string& csv_path = "") {
    if (results.empty()) {
        printf("\nAll iterations failed!\n");
        return;
    }

    // Extract metric vectors
    #define EXTRACT_MS(field) \
        std::vector<double> v_##field; \
        v_##field.reserve(results.size()); \
        for (auto& r : results) v_##field.push_back(r.field##_ms);

    #define EXTRACT_CYC(field) \
        std::vector<uint64_t> vc_##field; \
        vc_##field.reserve(results.size()); \
        for (auto& r : results) vc_##field.push_back(r.field##_cyc);

    EXTRACT_MS(crypto_init)
    EXTRACT_MS(tcp_connect)
    EXTRACT_MS(kem_keygen)
    EXTRACT_MS(client_hello_sign)
    EXTRACT_MS(client_hello_send)
    EXTRACT_MS(server_hello_recv)
    EXTRACT_MS(server_hello_verify)
    EXTRACT_MS(client_kem_encap)
    EXTRACT_MS(client_kem_sign)
    EXTRACT_MS(client_kem_send)
    EXTRACT_MS(server_kem_recv)
    EXTRACT_MS(server_kem_verify)
    EXTRACT_MS(client_kem_decap)
    EXTRACT_MS(key_derivation)
    EXTRACT_MS(total_crypto)
    EXTRACT_MS(total_network)
    EXTRACT_MS(total)

    EXTRACT_CYC(crypto_init)
    EXTRACT_CYC(tcp_connect)
    EXTRACT_CYC(kem_keygen)
    EXTRACT_CYC(client_hello_sign)
    EXTRACT_CYC(client_hello_send)
    EXTRACT_CYC(server_hello_recv)
    EXTRACT_CYC(server_hello_verify)
    EXTRACT_CYC(client_kem_encap)
    EXTRACT_CYC(client_kem_sign)
    EXTRACT_CYC(client_kem_send)
    EXTRACT_CYC(server_kem_recv)
    EXTRACT_CYC(server_kem_verify)
    EXTRACT_CYC(client_kem_decap)
    EXTRACT_CYC(key_derivation)
    EXTRACT_CYC(total_crypto)
    EXTRACT_CYC(total_network)
    EXTRACT_CYC(total_handshake)

    #undef EXTRACT_MS
    #undef EXTRACT_CYC

    // Timing breakdown
    printf("\n");
    printf("======================================================================\n");
    printf("  RESULTS — %s\n", mode_desc.c_str());
    printf("======================================================================\n");
    printf("  Successful: %zu/%d   Failures: %d\n\n",
           results.size(), total_iterations, failures);

    printf("TIMING BREAKDOWN (milliseconds)\n");
    printf("-------------------------------------------------------------------------\n");
    printf("%-25s %12s %12s %12s %12s\n", "Phase", "Mean", "Std", "Min", "Max");
    printf("-------------------------------------------------------------------------\n");

    struct TimingRow { const char* name; std::vector<double>* vals; };
    TimingRow timing_rows[] = {
        {"crypto_init",         &v_crypto_init},
        {"tcp_connect",         &v_tcp_connect},
        {"kem_keygen",          &v_kem_keygen},
        {"client_hello_sign",   &v_client_hello_sign},
        {"client_hello_send",   &v_client_hello_send},
        {"server_hello_recv",   &v_server_hello_recv},
        {"server_hello_verify", &v_server_hello_verify},
        {"client_kem_encap",    &v_client_kem_encap},
        {"client_kem_sign",     &v_client_kem_sign},
        {"client_kem_send",     &v_client_kem_send},
        {"server_kem_recv",     &v_server_kem_recv},
        {"server_kem_verify",   &v_server_kem_verify},
        {"client_kem_decap",    &v_client_kem_decap},
        {"key_derivation",      &v_key_derivation},
        {"total_crypto",        &v_total_crypto},
        {"total_network",       &v_total_network},
        {"total",               &v_total},
    };

    for (auto& row : timing_rows) {
        auto& v = *row.vals;
        printf("%-25s %12.3f %12.3f %12.3f %12.3f\n",
               row.name,
               vec_mean(v), vec_stddev(v),
               *std::min_element(v.begin(), v.end()),
               *std::max_element(v.begin(), v.end()));
    }

    // CPU cycles breakdown
    if (cycles_available) {
        printf("\nCPU CYCLES BREAKDOWN (per handshake)\n");
        printf("-------------------------------------------------------------------------\n");
        printf("%-25s %14s %14s %14s %14s\n", "Phase", "Mean", "Std", "Min", "Max");
        printf("-------------------------------------------------------------------------\n");

        struct CycleRow { const char* name; std::vector<uint64_t>* vals; };
        CycleRow cycle_rows[] = {
            {"crypto_init",         &vc_crypto_init},
            {"tcp_connect",         &vc_tcp_connect},
            {"kem_keygen",          &vc_kem_keygen},
            {"client_hello_sign",   &vc_client_hello_sign},
            {"client_hello_send",   &vc_client_hello_send},
            {"server_hello_recv",   &vc_server_hello_recv},
            {"server_hello_verify", &vc_server_hello_verify},
            {"client_kem_encap",    &vc_client_kem_encap},
            {"client_kem_sign",     &vc_client_kem_sign},
            {"client_kem_send",     &vc_client_kem_send},
            {"server_kem_recv",     &vc_server_kem_recv},
            {"server_kem_verify",   &vc_server_kem_verify},
            {"client_kem_decap",    &vc_client_kem_decap},
            {"key_derivation",      &vc_key_derivation},
            {"total_crypto",        &vc_total_crypto},
            {"total_network",       &vc_total_network},
            {"total_handshake",     &vc_total_handshake},
        };

        for (auto& row : cycle_rows) {
            auto& v = *row.vals;
            double mn = vec_mean_u64(v);
            double sd = vec_stddev_u64(v);
            uint64_t lo = *std::min_element(v.begin(), v.end());
            uint64_t hi = *std::max_element(v.begin(), v.end());
            printf("%-25s %14.0f %14.0f %14lu %14lu\n",
                   row.name, mn, sd, lo, hi);
        }
    }

    // Summary
    printf("\n");
    printf("======================================================================\n");
    printf("  SUMMARY\n");
    printf("======================================================================\n");

    double mean_total   = vec_mean(v_total);
    double mean_crypto  = vec_mean(v_total_crypto);
    double mean_network = vec_mean(v_total_network);

    std::vector<double> recv_times;
    for (auto& r : results)
        recv_times.push_back(r.server_hello_recv_ms + r.server_kem_recv_ms);

    printf("  Total handshake time:    %.2f +/- %.2f ms\n",
           mean_total, vec_stddev(v_total));
    printf("  Crypto operations:       %.2f +/- %.2f ms\n",
           mean_crypto, vec_stddev(v_total_crypto));
    printf("  Network/IO time:         %.2f +/- %.2f ms\n",
           mean_network, vec_stddev(v_total_network));
    printf("  Receive time only:       %.2f +/- %.2f ms\n",
           vec_mean(recv_times), vec_stddev(recv_times));
    printf("\n");

    if (mean_total > 0) {
        printf("  Crypto %% of total:       %.1f%%\n",
               100.0 * mean_crypto / mean_total);
        printf("  Network %% of total:      %.1f%%\n",
               100.0 * mean_network / mean_total);
    }

    printf("\n  Percentiles:\n");
    printf("    P50 (median):          %.2f ms\n", vec_percentile(v_total, 0.50));
    printf("    P95:                   %.2f ms\n", vec_percentile(v_total, 0.95));
    printf("    P99:                   %.2f ms\n", vec_percentile(v_total, 0.99));

    // CPU cycle summary
    if (cycles_available) {
        double mean_tot_cyc = vec_mean_u64(vc_total_handshake);
        double mean_cry_cyc = vec_mean_u64(vc_total_crypto);
        double mean_net_cyc = vec_mean_u64(vc_total_network);

        printf("\n  CPU Cycles:\n");
        printf("    Total (hw counter):    %.0f +/- %.0f\n",
               mean_tot_cyc, vec_stddev_u64(vc_total_handshake));
        printf("    Crypto phases:         %.0f +/- %.0f\n",
               mean_cry_cyc, vec_stddev_u64(vc_total_crypto));
        printf("    Network/IO phases:     %.0f +/- %.0f\n",
               mean_net_cyc, vec_stddev_u64(vc_total_network));
        if (mean_tot_cyc > 0) {
            printf("    Crypto %% of total:     %.1f%%\n",
                   100.0 * mean_cry_cyc / mean_tot_cyc);
            printf("    Network %% of total:    %.1f%%\n",
                   100.0 * mean_net_cyc / mean_tot_cyc);
        }
    }

    // Performance metrics
    printf("\n");
    printf("======================================================================\n");
    printf("  PERFORMANCE METRICS (per handshake)\n");
    printf("======================================================================\n");

    {
        std::vector<double> vol_cs, invol_cs, total_cs;
        std::vector<double> minor_pf, major_pf;
        std::vector<double> user_t, sys_t;

        for (auto& r : results) {
            vol_cs.push_back(r.voluntary_ctx_switches);
            invol_cs.push_back(r.involuntary_ctx_switches);
            total_cs.push_back(r.voluntary_ctx_switches + r.involuntary_ctx_switches);
            minor_pf.push_back(r.minor_page_faults);
            major_pf.push_back(r.major_page_faults);
            user_t.push_back(r.user_time_ms);
            sys_t.push_back(r.system_time_ms);
        }

        printf("  Context Switches:\n");
        printf("    Total:                 %.1f +/- %.1f\n",
               vec_mean(total_cs), vec_stddev(total_cs));
        printf("    Voluntary:             %.1f +/- %.1f\n",
               vec_mean(vol_cs), vec_stddev(vol_cs));
        printf("    Involuntary:           %.1f +/- %.1f\n",
               vec_mean(invol_cs), vec_stddev(invol_cs));

        printf("  Page Faults:\n");
        printf("    Minor (soft):          %.1f +/- %.1f\n",
               vec_mean(minor_pf), vec_stddev(minor_pf));
        printf("    Major (hard):          %.1f +/- %.1f\n",
               vec_mean(major_pf), vec_stddev(major_pf));

        printf("  CPU Time (per handshake):\n");
        printf("    User time:             %.3f +/- %.3f ms\n",
               vec_mean(user_t), vec_stddev(user_t));
        printf("    System time:           %.3f +/- %.3f ms\n",
               vec_mean(sys_t), vec_stddev(sys_t));
        if (mean_total > 0) {
            printf("    User %% of wall time:   %.1f%%\n",
                   100.0 * vec_mean(user_t) / mean_total);
            printf("    System %% of wall time: %.1f%%\n",
                   100.0 * vec_mean(sys_t) / mean_total);
        }
    }

    // CSV output
    if (!csv_path.empty()) {
        write_csv(csv_path, results);
    }
}

} // namespace bench
