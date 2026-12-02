// SPDX-License-Identifier: BSD-3-Clause
// Crypto offload — run cryptographic operations on a dedicated CPU core.
//
// When busy-polling network stacks (DPDK, F-Stack, Seastar, Gazelle, TLDK, eBPF/XDP)
// monopolize the main core, PQC and AES-GCM operations compete for CPU time.
// This module pins a worker thread to a separate core and dispatches all
// crypto work there, keeping the polling core free for I/O.
//
// Usage:
//   // At startup, after parsing --crypto-core <N>:
//   crypto_offload::init(N);
//
//   // All crypto calls go through offload():
//   auto sig = crypto_offload::offload([&]{
//       return signer.sign(sk, hash);
//   });
//
//   // When --crypto-core is not specified, init() is never called and
//   // offload() executes the lambda inline — zero overhead.

#pragma once

#include "cpu_affinity.hpp"

#include <atomic>
#include <condition_variable>
#include <cstdio>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <queue>
#include <stdexcept>
#include <thread>
#include <type_traits>
#include <vector>

namespace crypto_offload {

// ── Internal state ─────────────────────────────────────────────────────────

namespace detail {

struct Worker {
    std::thread              thread;
    std::mutex               mu;
    std::condition_variable  cv;
    std::queue<std::function<void()>> tasks;
    std::atomic<bool>        stop{false};
    int                      cpu_id = -1;

    void run() {
        if (cpu_id >= 0) {
            cpu_affinity::pin_thread_to_core(cpu_id);
        }
        std::fprintf(stderr, "[CRYPTO_OFFLOAD] Worker pinned to CPU %d\n", cpu_id);

        while (true) {
            std::function<void()> task;
            {
                std::unique_lock<std::mutex> lock(mu);
                cv.wait(lock, [this] {
                    return stop.load(std::memory_order_relaxed) || !tasks.empty();
                });
                if (stop.load(std::memory_order_relaxed) && tasks.empty())
                    return;
                task = std::move(tasks.front());
                tasks.pop();
            }
            task();
        }
    }

    void enqueue(std::function<void()> fn) {
        {
            std::lock_guard<std::mutex> lock(mu);
            tasks.push(std::move(fn));
        }
        cv.notify_one();
    }

    void shutdown() {
        stop.store(true, std::memory_order_relaxed);
        cv.notify_all();
        if (thread.joinable()) thread.join();
    }
};

inline Worker*& worker_ptr() {
    static Worker* w = nullptr;
    return w;
}

inline std::vector<std::unique_ptr<Worker>>& worker_pool() {
    static std::vector<std::unique_ptr<Worker>> workers;
    return workers;
}

inline std::atomic<size_t>& next_worker() {
    static std::atomic<size_t> index{0};
    return index;
}

inline std::atomic<bool>& enabled_flag() {
    static std::atomic<bool> e{false};
    return e;
}

}  // namespace detail

// ── Public API ─────────────────────────────────────────────────────────────

/// Initialize the crypto offload worker, pinned to the given CPU core.
/// Call once at startup.  Safe to call from any thread.
/// If called more than once, subsequent calls are ignored.
inline void init(int cpu_id) {
    if (detail::enabled_flag().load(std::memory_order_acquire))
        return;  // Already initialized

    auto* w = new detail::Worker();
    w->cpu_id = cpu_id;
    w->thread = std::thread([w] { w->run(); });
    detail::worker_ptr() = w;
    detail::worker_pool().clear();
    detail::worker_pool().emplace_back(w);
    detail::next_worker().store(0, std::memory_order_relaxed);
    detail::enabled_flag().store(true, std::memory_order_release);

    std::fprintf(stderr, "[CRYPTO_OFFLOAD] Initialized — crypto worker on CPU %d\n", cpu_id);
}

/// Initialize a pool of crypto workers pinned to consecutive CPU cores.
/// start_cpu is the first worker CPU, worker_count is the number of workers.
inline void init_pool(int start_cpu, int worker_count) {
    if (detail::enabled_flag().load(std::memory_order_acquire))
        return;

    if (worker_count <= 0)
        return;

    detail::worker_ptr() = nullptr;
    auto& workers = detail::worker_pool();
    workers.clear();
    workers.reserve((size_t)worker_count);

    for (int i = 0; i < worker_count; i++) {
        auto worker = std::make_unique<detail::Worker>();
        worker->cpu_id = start_cpu + i;
        auto* raw = worker.get();
        raw->thread = std::thread([raw] { raw->run(); });
        workers.push_back(std::move(worker));
    }

    detail::next_worker().store(0, std::memory_order_relaxed);
    detail::enabled_flag().store(true, std::memory_order_release);

    std::fprintf(stderr,
                 "[CRYPTO_OFFLOAD] Initialized pool — %d worker(s) on CPUs %d-%d\n",
                 worker_count, start_cpu, start_cpu + worker_count - 1);
}

/// Shut down the crypto offload worker.  Call at program exit.
inline void shutdown() {
    if (!detail::enabled_flag().load(std::memory_order_acquire))
        return;
    detail::enabled_flag().store(false, std::memory_order_release);
    auto& workers = detail::worker_pool();
    for (auto& worker : workers) {
        if (worker) worker->shutdown();
    }
    workers.clear();
    detail::worker_ptr() = nullptr;
    detail::next_worker().store(0, std::memory_order_relaxed);
}

/// Returns true if crypto offload has been initialized.
inline bool is_enabled() {
    return detail::enabled_flag().load(std::memory_order_acquire);
}

/// Offload a callable to the crypto worker and block until it completes.
/// If offload is not enabled, executes the callable inline (zero overhead).
///
/// @param fn  Any callable returning R (may be void).
/// @return    The value returned by fn.
///
/// Exceptions thrown inside fn are re-thrown in the caller's thread.
template <typename F>
auto offload(F&& fn) -> decltype(fn()) {
    using R = decltype(fn());

    // Fast path: no offload configured → run inline
    if (!detail::enabled_flag().load(std::memory_order_acquire)) {
        return fn();
    }

    auto promise = std::make_shared<std::promise<R>>();
    auto future = promise->get_future();

    detail::Worker* worker = detail::worker_ptr();
    auto& workers = detail::worker_pool();
    if (!workers.empty()) {
        size_t idx = detail::next_worker().fetch_add(1, std::memory_order_relaxed);
        worker = workers[idx % workers.size()].get();
    }

    worker->enqueue(
        [promise, f = std::forward<F>(fn)]() mutable {
            try {
                if constexpr (std::is_void_v<R>) {
                    f();
                    promise->set_value();
                } else {
                    promise->set_value(f());
                }
            } catch (...) {
                promise->set_exception(std::current_exception());
            }
        });

    return future.get();
}

// ── CLI helper ─────────────────────────────────────────────────────────────

/// Parse --crypto-core <N> from argv.  Returns the consumed arg count (0 or 2).
/// If found, calls init(N).
inline int parse_args(int argc, char** argv) {
    for (int i = 0; i < argc; i++) {
        if (std::string(argv[i]) == "--crypto-core" && i + 1 < argc) {
            int core = std::atoi(argv[i + 1]);
            init(core);
            return 2;  // consumed 2 args
        }
    }
    return 0;
}

}  // namespace crypto_offload
