// SPDX-License-Identifier: BSD-3-Clause
// CPU affinity utilities for multi-core performance optimization.
//
// Provides cross-platform CPU detection and thread pinning to specific cores.
// Thread pinning eliminates CPU migration, improves cache locality, and
// enables predictable performance in high-throughput networking applications.

#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <mutex>
#include <queue>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#ifdef __linux__
#include <pthread.h>
#include <sched.h>
#include <unistd.h>
#endif

namespace cpu_affinity {

// ── CPU Detection ──────────────────────────────────────────────────────────

/// Get the number of available CPU cores on the system.
/// Returns hardware_concurrency() which typically equals the number of logical cores.
inline int get_num_cpus() {
    int n = static_cast<int>(std::thread::hardware_concurrency());
    return (n > 0) ? n : 1;
}

/// Get the number of online CPUs (may differ from hardware_concurrency on some systems).
inline int get_online_cpus() {
#ifdef __linux__
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return (n > 0) ? static_cast<int>(n) : get_num_cpus();
#else
    return get_num_cpus();
#endif
}

// ── Thread Pinning ─────────────────────────────────────────────────────────

/// Pin the current thread to a specific CPU core.
/// @param cpu_id The CPU core index (0-based).
/// @return true if pinning succeeded, false otherwise.
inline bool pin_thread_to_core(int cpu_id) {
#ifdef __linux__
    cpu_set_t cpuset;
    CPU_ZERO(&cpuset);
    CPU_SET(cpu_id, &cpuset);
    
    int rc = pthread_setaffinity_np(pthread_self(), sizeof(cpu_set_t), &cpuset);
    if (rc != 0) {
        std::fprintf(stderr, "[CPU_AFFINITY] Failed to pin thread to core %d: %d\n", cpu_id, rc);
        return false;
    }
    return true;
#else
    // No-op on non-Linux systems
    (void)cpu_id;
    std::fprintf(stderr, "[CPU_AFFINITY] Thread pinning not supported on this platform\n");
    return false;
#endif
}

/// Pin a std::thread to a specific CPU core.
/// @param t The thread to pin (must be joinable).
/// @param cpu_id The CPU core index (0-based).
/// @return true if pinning succeeded, false otherwise.
inline bool pin_thread_to_core(std::thread& t, int cpu_id) {
#ifdef __linux__
    if (!t.joinable()) {
        std::fprintf(stderr, "[CPU_AFFINITY] Cannot pin non-joinable thread\n");
        return false;
    }
    
    cpu_set_t cpuset;
    CPU_ZERO(&cpuset);
    CPU_SET(cpu_id, &cpuset);
    
    int rc = pthread_setaffinity_np(t.native_handle(), sizeof(cpu_set_t), &cpuset);
    if (rc != 0) {
        std::fprintf(stderr, "[CPU_AFFINITY] Failed to pin thread to core %d: %d\n", cpu_id, rc);
        return false;
    }
    return true;
#else
    (void)t;
    (void)cpu_id;
    std::fprintf(stderr, "[CPU_AFFINITY] Thread pinning not supported on this platform\n");
    return false;
#endif
}

/// Get the current thread's CPU affinity as a bitmask.
/// @return Vector of CPU IDs the thread is allowed to run on.
inline std::vector<int> get_thread_affinity() {
    std::vector<int> cpus;
#ifdef __linux__
    cpu_set_t cpuset;
    CPU_ZERO(&cpuset);
    
    if (pthread_getaffinity_np(pthread_self(), sizeof(cpu_set_t), &cpuset) == 0) {
        for (int i = 0; i < CPU_SETSIZE; i++) {
            if (CPU_ISSET(i, &cpuset)) {
                cpus.push_back(i);
            }
        }
    }
#endif
    return cpus;
}

// ── Thread Pool with CPU Pinning ───────────────────────────────────────────

/// A simple thread pool where each worker is pinned to a specific CPU core.
/// Workers process tasks from a shared queue with round-robin distribution.
class PinnedThreadPool {
public:
    /// Create a thread pool with workers pinned to consecutive CPU cores.
    /// @param num_threads Number of worker threads (default: number of CPUs).
    /// @param start_cpu First CPU core to use (default: 0).
    explicit PinnedThreadPool(int num_threads = 0, int start_cpu = 0)
        : stop_(false), next_worker_(0) {
        
        if (num_threads <= 0) {
            num_threads = get_num_cpus();
        }
        
        int max_cpu = get_online_cpus();
        
        // Pre-allocate per-worker resources
        queues_.resize(num_threads);
        mutexes_ = std::vector<std::mutex>(num_threads);
        cvs_ = std::vector<std::condition_variable>(num_threads);
        
        for (int i = 0; i < num_threads; i++) {
            int cpu_id = (start_cpu + i) % max_cpu;
            workers_.emplace_back([this, cpu_id, i] {
                // Pin this worker to its designated CPU
                if (pin_thread_to_core(cpu_id)) {
                    std::fprintf(stderr, "[POOL] Worker %d pinned to CPU %d\n", i, cpu_id);
                }
                worker_loop(i);
            });
            cpu_ids_.push_back(cpu_id);
        }
        
        std::fprintf(stderr, "[POOL] Started %d workers on CPUs %d-%d\n",
                     num_threads, start_cpu, (start_cpu + num_threads - 1) % max_cpu);
    }
    
    ~PinnedThreadPool() {
        shutdown();
    }
    
    /// Submit a task to the next worker (round-robin distribution).
    /// @param task The task to execute.
    template<typename F>
    void submit(F&& task) {
        int idx = next_worker_.fetch_add(1, std::memory_order_relaxed) % workers_.size();
        {
            std::unique_lock<std::mutex> lock(mutexes_[idx]);
            queues_[idx].push(std::forward<F>(task));
        }
        cvs_[idx].notify_one();
    }
    
    /// Submit a task to a specific worker by index.
    /// @param worker_idx The worker index (0-based).
    /// @param task The task to execute.
    template<typename F>
    void submit_to(int worker_idx, F&& task) {
        worker_idx = worker_idx % workers_.size();
        {
            std::unique_lock<std::mutex> lock(mutexes_[worker_idx]);
            queues_[worker_idx].push(std::forward<F>(task));
        }
        cvs_[worker_idx].notify_one();
    }
    
    /// Get the number of workers in the pool.
    int size() const { return static_cast<int>(workers_.size()); }
    
    /// Get the CPU ID assigned to a specific worker.
    int get_cpu_id(int worker_idx) const {
        return cpu_ids_[worker_idx % cpu_ids_.size()];
    }
    
    /// Shutdown the thread pool and wait for all workers to finish.
    void shutdown() {
        if (stop_.exchange(true)) {
            return;  // Already stopped
        }
        
        // Wake up all workers
        for (size_t i = 0; i < workers_.size(); i++) {
            cvs_[i].notify_all();
        }
        
        // Join all workers
        for (auto& w : workers_) {
            if (w.joinable()) {
                w.join();
            }
        }
    }

private:
    using Task = std::function<void()>;
    
    void worker_loop(int idx) {
        while (!stop_.load(std::memory_order_relaxed)) {
            Task task;
            {
                std::unique_lock<std::mutex> lock(mutexes_[idx]);
                cvs_[idx].wait(lock, [this, idx] {
                    return stop_.load(std::memory_order_relaxed) || !queues_[idx].empty();
                });
                
                if (stop_.load(std::memory_order_relaxed) && queues_[idx].empty()) {
                    return;
                }
                
                if (!queues_[idx].empty()) {
                    task = std::move(queues_[idx].front());
                    queues_[idx].pop();
                }
            }
            
            if (task) {
                task();
            }
        }
    }
    
    std::vector<std::thread> workers_;
    std::vector<int> cpu_ids_;
    std::vector<std::queue<Task>> queues_;
    std::vector<std::mutex> mutexes_;
    std::vector<std::condition_variable> cvs_;
    std::atomic<bool> stop_;
    std::atomic<int> next_worker_;
};

// ── Utility Functions ──────────────────────────────────────────────────────

/// Parse a CPU list string (e.g., "0,2,4-6") into a vector of CPU IDs.
/// @param cpu_list The CPU list string.
/// @return Vector of CPU IDs.
inline std::vector<int> parse_cpu_list(const std::string& cpu_list) {
    std::vector<int> cpus;
    
    size_t pos = 0;
    while (pos < cpu_list.size()) {
        // Skip whitespace and commas
        while (pos < cpu_list.size() && (cpu_list[pos] == ',' || cpu_list[pos] == ' ')) {
            pos++;
        }
        if (pos >= cpu_list.size()) break;
        
        // Parse first number
        size_t end;
        int start = std::stoi(cpu_list.substr(pos), &end);
        pos += end;
        
        // Check for range (e.g., "4-6")
        if (pos < cpu_list.size() && cpu_list[pos] == '-') {
            pos++;
            int range_end = std::stoi(cpu_list.substr(pos), &end);
            pos += end;
            for (int i = start; i <= range_end; i++) {
                cpus.push_back(i);
            }
        } else {
            cpus.push_back(start);
        }
    }
    
    return cpus;
}

/// Format a vector of CPU IDs as a human-readable string.
/// @param cpus The vector of CPU IDs.
/// @return String like "0,1,2,3" or "0-3".
inline std::string format_cpu_list(const std::vector<int>& cpus) {
    if (cpus.empty()) return "";
    
    std::string result;
    int range_start = cpus[0];
    int range_end = cpus[0];
    
    for (size_t i = 1; i <= cpus.size(); i++) {
        if (i < cpus.size() && cpus[i] == range_end + 1) {
            range_end = cpus[i];
        } else {
            if (!result.empty()) result += ",";
            if (range_start == range_end) {
                result += std::to_string(range_start);
            } else if (range_end == range_start + 1) {
                result += std::to_string(range_start) + "," + std::to_string(range_end);
            } else {
                result += std::to_string(range_start) + "-" + std::to_string(range_end);
            }
            if (i < cpus.size()) {
                range_start = range_end = cpus[i];
            }
        }
    }
    
    return result;
}

}  // namespace cpu_affinity
