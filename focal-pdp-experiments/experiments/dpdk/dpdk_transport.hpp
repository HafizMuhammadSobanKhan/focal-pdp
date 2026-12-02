// SPDX-License-Identifier: BSD-3-Clause
// DPDK transport layer — direct NIC access from the same process.
//
// This drives DPDK in-process: rte_eth_rx_burst() / rte_eth_tx_burst() are
// called inline in the application. An earlier design used a separate
// forwarder process connected over shared memory; that intermediary hop is
// gone.
//
// This gives us:
//  - Zero-copy on RX (we parse the mbuf in place)
//  - Single-copy on TX (we fill the mbuf directly)
//  - No shared-memory SPSC queue overhead
//  - No Unix socket FD passing
//  - No cross-process handoff

#pragma once

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <functional>
#include <string>
#include <thread>
#include <fstream>
#include <vector>

#include <arpa/inet.h>
#include <signal.h>
#include <unistd.h>

#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_mempool.h>
#include <rte_lcore.h>
#include <rte_cycles.h>
#include <rte_ip.h>
#include <rte_arp.h>
#include <rte_udp.h>
#include <rte_ether.h>

#include "config.hpp"
#include "protocol.hpp"

namespace dpdk {

// ═══════════════════════════════════════════════════════════════════════════
//  Global state
// ═══════════════════════════════════════════════════════════════════════════

inline std::atomic<bool> g_stop{false};

inline void signal_handler(int) { g_stop.store(true, std::memory_order_relaxed); }

// ═══════════════════════════════════════════════════════════════════════════
//  DPDK Transport — initialise port, send/recv directly
// ═══════════════════════════════════════════════════════════════════════════

class Transport {
public:
    Transport() = default;
    ~Transport() { shutdown(); }

    // Non-copyable
    Transport(const Transport&) = delete;
    Transport& operator=(const Transport&) = delete;

    // Initialise DPDK EAL + port.  Call once at startup.
    // argc/argv contain both EAL args and app args (after --).
    // Returns number of EAL args consumed.
    int init(int argc, char** argv, uint16_t filter_port, bool server_mode,
             uint16_t queue_count = 1) {
        // Init EAL
        int ret = rte_eal_init(argc, argv);
        if (ret < 0)
            rte_exit(EXIT_FAILURE, "EAL init failed\n");

        filter_port_ = filter_port;
        server_mode_ = server_mode;
        queue_count_ = std::max<uint16_t>(1, queue_count);
        local_ip_be_ = inet_addr(cfg::DATA_IP);

        uint16_t nb_ports = rte_eth_dev_count_avail();
        if (nb_ports == 0)
            rte_exit(EXIT_FAILURE,
                     "No DPDK-bound ports. Use dpdk-devbind.py.\n");

        port_id_ = 0;

        // Create mbuf pool
        pool_ = rte_pktmbuf_pool_create(
            "MBUF_POOL", cfg::MBUF_POOL_SIZE, cfg::MBUF_CACHE_SIZE, 0,
            RTE_MBUF_DEFAULT_BUF_SIZE, rte_socket_id());
        if (!pool_)
            rte_exit(EXIT_FAILURE, "Cannot create mbuf pool\n");

        // Configure port
        struct rte_eth_conf port_conf{};
        struct rte_eth_dev_info dev_info;
        rte_eth_dev_info_get(port_id_, &dev_info);

        if (queue_count_ > 1) {
            uint64_t rss_hf = RTE_ETH_RSS_NONFRAG_IPV4_UDP;
#ifdef RTE_ETH_RSS_FRAG_IPV4
            rss_hf |= RTE_ETH_RSS_FRAG_IPV4;
#endif
#ifdef RTE_ETH_RSS_NONFRAG_IPV4_OTHER
            rss_hf |= RTE_ETH_RSS_NONFRAG_IPV4_OTHER;
#endif
            rss_hf &= dev_info.flow_type_rss_offloads;
            if (rss_hf != 0) {
                port_conf.rxmode.mq_mode = RTE_ETH_MQ_RX_RSS;
                port_conf.rx_adv_conf.rss_conf.rss_hf = rss_hf;
            } else {
                std::fprintf(stderr,
                             "[DPDK] WARNING: UDP RSS not supported by NIC/driver; "
                             "multi-queue workers may not distribute flows evenly.\n");
            }
        }

        if (dev_info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_SCATTER)
            port_conf.rxmode.offloads |= RTE_ETH_RX_OFFLOAD_SCATTER;
        if (dev_info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_MULTI_SEGS)
            port_conf.txmode.offloads |= RTE_ETH_TX_OFFLOAD_MULTI_SEGS;

        ret = rte_eth_dev_configure(port_id_, queue_count_, queue_count_, &port_conf);
        if (ret != 0)
            rte_exit(EXIT_FAILURE, "Port configure failed: %s\n",
                     rte_strerror(-ret));

        uint16_t nb_rxd = cfg::NB_RXD, nb_txd = cfg::NB_TXD;
        rte_eth_dev_adjust_nb_rx_tx_desc(port_id_, &nb_rxd, &nb_txd);

        uint32_t pool_entries = cfg::MBUF_POOL_SIZE;
        uint32_t min_pool_entries =
            static_cast<uint32_t>(queue_count_) *
            static_cast<uint32_t>((nb_rxd + nb_txd) * 2) + 8192U;
        if (pool_entries < min_pool_entries) {
            pool_entries = min_pool_entries;
        }

        std::string pool_name = "MBUF_POOL_" + std::to_string(getpid());
        pool_ = rte_pktmbuf_pool_create(
            pool_name.c_str(), pool_entries, cfg::MBUF_CACHE_SIZE, 0,
            RTE_MBUF_DEFAULT_BUF_SIZE, rte_socket_id());
        if (!pool_)
            rte_exit(EXIT_FAILURE, "Cannot create mbuf pool\n");

        for (uint16_t queue_id = 0; queue_id < queue_count_; queue_id++) {
            ret = rte_eth_rx_queue_setup(port_id_, queue_id, nb_rxd,
                                          rte_eth_dev_socket_id(port_id_),
                                          nullptr, pool_);
            if (ret < 0)
                rte_exit(EXIT_FAILURE, "RX queue setup failed for queue %u\n", queue_id);

            ret = rte_eth_tx_queue_setup(port_id_, queue_id, nb_txd,
                                          rte_eth_dev_socket_id(port_id_),
                                          nullptr);
            if (ret < 0)
                rte_exit(EXIT_FAILURE, "TX queue setup failed for queue %u\n", queue_id);
        }

        rte_eth_promiscuous_enable(port_id_);

        ret = rte_eth_dev_start(port_id_);
        if (ret < 0)
            rte_exit(EXIT_FAILURE, "Port start failed\n");

        // Get MAC
        struct rte_ether_addr mac;
        rte_eth_macaddr_get(port_id_, &mac);
        std::memcpy(port_mac_, mac.addr_bytes, 6);

        // ── Wait for link to come up ─────────────────────────────────
        // Intel ice (100G) needs ~5-10s for link negotiation.
        // Without this wait, all TX/RX fails silently.
        printf("[DPDK] Waiting for link UP ...\n");
        {
            struct rte_eth_link link{};
            const int max_wait_sec = 30;
            for (int i = 0; i < max_wait_sec; i++) {
                rte_eth_link_get_nowait(port_id_, &link);
                if (link.link_status) {
                    printf("[DPDK] Link UP — speed %u Mbps, %s\n",
                           link.link_speed,
                           link.link_duplex ? "full-duplex" : "half-duplex");
                    break;
                }
                if (i == 0)
                    printf("[DPDK] Link still DOWN, waiting (up to %ds)...\n",
                           max_wait_sec);
                sleep(1);
            }
            if (!link.link_status) {
                printf("[DPDK] WARNING: Link still DOWN after %ds!\n"
                       "[DPDK] Check cable / peer / NIC driver.\n"
                       "[DPDK] Continuing anyway...\n", max_wait_sec);
            }
        }

        // Print status
        struct rte_eth_link link;
        rte_eth_link_get_nowait(port_id_, &link);

        printf("╔══════════════════════════════════════════════════════╗\n");
        printf("║  DPDK C++ Transport (direct NIC access)             ║\n");
        printf("╠══════════════════════════════════════════════════════╣\n");
        printf("║  Port       : %-37u ║\n", port_id_);
        printf("║  Link       : %s %u Mbps %-19s ║\n",
               link.link_status ? "UP" : "DOWN", link.link_speed,
               link.link_duplex ? "full-duplex" : "half-duplex");
        printf("║  MAC        : %02x:%02x:%02x:%02x:%02x:%02x"
               "                         ║\n",
               port_mac_[0], port_mac_[1], port_mac_[2],
               port_mac_[3], port_mac_[4], port_mac_[5]);
        printf("║  UDP filter : %-37u ║\n", filter_port_);
        printf("║  Mode       : %-37s ║\n",
               server_mode_ ? "server" : "client");
        printf("║  Queues     : %-37u ║\n", queue_count_);
        printf("║  RX burst   : %-37u ║\n", cfg::RX_BURST_SIZE);
        printf("║  Transport  : Direct DPDK PMD (zero intermediary)   ║\n");
        printf("╚══════════════════════════════════════════════════════╝\n");

        rx_rings_.assign(queue_count_, RingState{});
        ready_ = true;
        return ret;
    }

    const uint8_t* port_mac() const { return port_mac_; }
    uint16_t queue_count() const { return queue_count_; }

    // ── TX: Send a raw Ethernet frame ────────────────────────────────────

    bool send_frame(const uint8_t* data, uint16_t len, uint16_t queue_id = 0) {
        if (queue_id >= queue_count_) return false;

        struct rte_mbuf* m = rte_pktmbuf_alloc(pool_);
        if (!m) return false;

        char* d = rte_pktmbuf_append(m, len);
        if (!d) { rte_pktmbuf_free(m); return false; }
        rte_memcpy(d, data, len);

        uint16_t sent = rte_eth_tx_burst(port_id_, queue_id, &m, 1);
        if (sent == 0) { rte_pktmbuf_free(m); return false; }

        tx_packets_.fetch_add(1, std::memory_order_relaxed);
        tx_bytes_.fetch_add(len, std::memory_order_relaxed);
        return true;
    }

    // Send with brief spin retry
    bool send_frame_retry(const uint8_t* data, uint16_t len,
                           int max_spins = 10000,
                           uint16_t queue_id = 0) {
        for (int i = 0; i < max_spins; i++) {
            if (send_frame(data, len, queue_id)) return true;
            if (i < 100) { /* tight spin */ }
            else if (i < 1000) rte_pause();
            else { rte_pause(); rte_pause(); }
        }
        return false;
    }

    // ── RX: Poll for one matching UDP packet ─────────────────────────────

    // Non-blocking poll.  Returns one parsed packet or invalid.
    // Uses an internal ring buffer so that ALL matching packets from a
    // single rte_eth_rx_burst() are kept — none are silently dropped.
    // This is critical for fragment reassembly: if multiple handshake
    // fragments arrive in the same burst, they must ALL be preserved.
    proto::ParsedPacket poll_one(uint16_t queue_id = 0) {
        if (queue_id >= queue_count_) {
            proto::ParsedPacket empty{};
            empty.valid = false;
            return empty;
        }

        auto& ring = rx_rings_[queue_id];

        // 1. Return from internal buffer if available
        if (ring.rd < ring.wr) {
            auto& bp = ring.ring[ring.rd++];
            proto::ParsedPacket r = bp.hdr;
            r.payload = bp.payload;
            return r;
        }

        // 2. Internal buffer empty — do a new burst
        ring.rd = 0;
        ring.wr = 0;

        struct rte_mbuf* bufs[cfg::RX_BURST_SIZE];
        uint16_t nb_rx = rte_eth_rx_burst(port_id_, queue_id,
                                           bufs, cfg::RX_BURST_SIZE);

        for (uint16_t i = 0; i < nb_rx; i++) {
            uint8_t* pkt = rte_pktmbuf_mtod(bufs[i], uint8_t*);
            uint16_t pkt_len = rte_pktmbuf_pkt_len(bufs[i]);

            if (handle_arp_request(bufs[i], queue_id)) continue;

            auto p = proto::parse_udp(pkt, pkt_len);
            if (p.valid) {
                bool match = server_mode_
                    ? (p.dst_port == filter_port_)
                    : (p.src_port == filter_port_);
                if (match && ring.wr < RX_RING_CAP) {
                    auto& bp = ring.ring[ring.wr];
                    bp.hdr = p;
                    std::memcpy(bp.payload, p.payload, p.payload_len);
                    bp.hdr.payload = bp.payload; // point to our copy
                    ring.wr++;
                    rx_packets_.fetch_add(1, std::memory_order_relaxed);
                    rx_bytes_.fetch_add(pkt_len, std::memory_order_relaxed);
                }
            }
            rte_pktmbuf_free(bufs[i]);
        }

        // 3. Return first buffered packet (if any)
        if (ring.wr > 0) {
            auto& bp = ring.ring[0];
            ring.rd = 1;
            proto::ParsedPacket r = bp.hdr;
            r.payload = bp.payload;
            return r;
        }

        proto::ParsedPacket empty{};
        empty.valid = false;
        return empty;
    }

    // Blocking receive with timeout.  Returns parsed packet or invalid.
    proto::ParsedPacket recv_one(double timeout_sec = 0, uint16_t queue_id = 0) {
        if (timeout_sec <= 0) {
            // Blocking: spin until packet
            uint64_t idle = 0;
            while (!g_stop.load(std::memory_order_relaxed)) {
                auto p = poll_one(queue_id);
                if (p.valid) return p;
                idle++;
                if (idle < 200) { /* tight spin */ }
                else if (idle < 2000) rte_pause();
                else {
                    rte_pause();
                    idle = 200; // keep yielding, don't sleep
                }
            }
            return {};
        }

        // With timeout
        auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::duration<double>(timeout_sec);
        uint64_t spins = 0;
        while (!g_stop.load(std::memory_order_relaxed)) {
            auto p = poll_one(queue_id);
            if (p.valid) return p;
            spins++;
            if (spins < 200) { /* tight spin */ }
            else if (spins < 2000) rte_pause();
            else {
                rte_pause();
                if ((spins & 0xFF) == 0) {
                    if (std::chrono::steady_clock::now() >= deadline)
                        return {};
                }
            }
        }
        return {};
    }

    // ── Stats ────────────────────────────────────────────────────────────

    uint64_t rx_packets() const { return rx_packets_.load(std::memory_order_relaxed); }
    uint64_t tx_packets() const { return tx_packets_.load(std::memory_order_relaxed); }
    uint64_t rx_bytes()   const { return rx_bytes_.load(std::memory_order_relaxed); }
    uint64_t tx_bytes()   const { return tx_bytes_.load(std::memory_order_relaxed); }

    // ── CSV logger (pps_log.csv format, see results/README.md) ───────────

    void start_stats_logger(const std::string& path) {
        stats_running_ = true;
        stats_thread_ = std::thread([this, path]() {
            std::ofstream f(path);
            f << "timestamp,iface,rx_pps,tx_pps,rx_mbps,tx_mbps\n";
            f.flush();

            uint64_t prev_rx = 0, prev_tx = 0;
            uint64_t prev_rx_b = 0, prev_tx_b = 0;
            auto prev_time = std::chrono::steady_clock::now();

            while (stats_running_) {
                std::this_thread::sleep_for(std::chrono::seconds(1));
                auto now = std::chrono::steady_clock::now();
                double dt = std::chrono::duration<double>(now - prev_time).count();
                if (dt < 0.5) continue;

                uint64_t crx = rx_packets_.load(std::memory_order_relaxed);
                uint64_t ctx_val = tx_packets_.load(std::memory_order_relaxed);
                uint64_t crxb = rx_bytes_.load(std::memory_order_relaxed);
                uint64_t ctxb = tx_bytes_.load(std::memory_order_relaxed);

                double rx_pps = (crx - prev_rx) / dt;
                double tx_pps = (ctx_val - prev_tx) / dt;
                double rx_mbps = (crxb - prev_rx_b) * 8.0 / (dt * 1e6);
                double tx_mbps = (ctxb - prev_tx_b) * 8.0 / (dt * 1e6);

                auto ts = std::chrono::system_clock::to_time_t(
                    std::chrono::system_clock::now());

                char line[256];
                snprintf(line, sizeof(line), "%ld,%s,%d,%d,%.3f,%.3f\n",
                         (long)ts, cfg::INTERFACE,
                         (int)std::max(0.0, rx_pps),
                         (int)std::max(0.0, tx_pps),
                         std::max(0.0, rx_mbps),
                         std::max(0.0, tx_mbps));
                f << line;
                f.flush();

                prev_rx = crx; prev_tx = ctx_val;
                prev_rx_b = crxb; prev_tx_b = ctxb;
                prev_time = now;
            }
        });
    }

    void stop_stats_logger() {
        stats_running_ = false;
        if (stats_thread_.joinable()) stats_thread_.join();
    }

    // ── Shutdown ─────────────────────────────────────────────────────────

    void shutdown() {
        if (!ready_) return;
        stop_stats_logger();
        rte_eth_dev_stop(port_id_);
        rte_eth_dev_close(port_id_);
        ready_ = false;
    }

    bool ready() const { return ready_; }

private:
    bool handle_arp_request(struct rte_mbuf* mbuf, uint16_t queue_id) {
        if (!server_mode_ || !mbuf) return false;

        uint8_t* pkt = rte_pktmbuf_mtod(mbuf, uint8_t*);
        uint16_t pkt_len = rte_pktmbuf_pkt_len(mbuf);
        if (pkt_len < sizeof(struct rte_ether_hdr)) return false;

        uint16_t eth_type = ((uint16_t)pkt[12] << 8) | pkt[13];
        uint16_t arp_off = sizeof(struct rte_ether_hdr);
        if (eth_type == RTE_ETHER_TYPE_VLAN || eth_type == RTE_ETHER_TYPE_QINQ) {
            if (pkt_len < sizeof(struct rte_ether_hdr) + 4 + sizeof(struct rte_arp_hdr)) {
                rte_pktmbuf_free(mbuf);
                return true;
            }
            eth_type = ((uint16_t)pkt[16] << 8) | pkt[17];
            arp_off += 4;
        }

        if (eth_type != RTE_ETHER_TYPE_ARP) return false;
        if (pkt_len < arp_off + sizeof(struct rte_arp_hdr)) {
            rte_pktmbuf_free(mbuf);
            return true;
        }

        uint16_t hardware = ((uint16_t)pkt[arp_off] << 8) | pkt[arp_off + 1];
        uint16_t protocol = ((uint16_t)pkt[arp_off + 2] << 8) | pkt[arp_off + 3];
        uint8_t hlen = pkt[arp_off + 4];
        uint8_t plen = pkt[arp_off + 5];
        uint16_t opcode = ((uint16_t)pkt[arp_off + 6] << 8) | pkt[arp_off + 7];
        if (hardware != RTE_ARP_HRD_ETHER ||
            protocol != RTE_ETHER_TYPE_IPV4 ||
            hlen != RTE_ETHER_ADDR_LEN ||
            plen != sizeof(uint32_t)) {
            rte_pktmbuf_free(mbuf);
            return true;
        }

        if (opcode != RTE_ARP_OP_REQUEST ||
            std::memcmp(pkt + arp_off + 24, &local_ip_be_, sizeof(local_ip_be_)) != 0) {
            rte_pktmbuf_free(mbuf);
            return true;
        }

        uint8_t requester_mac[6];
        uint8_t requester_ip[4];
        std::memcpy(requester_mac, pkt + arp_off + 8, sizeof(requester_mac));
        std::memcpy(requester_ip, pkt + arp_off + 14, sizeof(requester_ip));

        std::memcpy(pkt + 0, requester_mac, sizeof(requester_mac));
        std::memcpy(pkt + 6, port_mac_, sizeof(port_mac_));
        pkt[arp_off + 6] = 0;
        pkt[arp_off + 7] = RTE_ARP_OP_REPLY;
        std::memcpy(pkt + arp_off + 8, port_mac_, sizeof(port_mac_));
        std::memcpy(pkt + arp_off + 14, &local_ip_be_, sizeof(local_ip_be_));
        std::memcpy(pkt + arp_off + 18, requester_mac, sizeof(requester_mac));
        std::memcpy(pkt + arp_off + 24, requester_ip, sizeof(requester_ip));

        struct rte_mbuf* out[1] = {mbuf};
        uint16_t sent = rte_eth_tx_burst(port_id_, queue_id, out, 1);
        if (sent == 1) {
            tx_packets_.fetch_add(1, std::memory_order_relaxed);
            tx_bytes_.fetch_add(pkt_len, std::memory_order_relaxed);
            return true;
        }

        rte_pktmbuf_free(mbuf);
        return true;
    }

    uint16_t             port_id_  = 0;
    struct rte_mempool*  pool_     = nullptr;
    uint16_t             filter_port_ = 0;
    uint16_t             queue_count_ = 1;
    uint32_t             local_ip_be_ = 0;
    bool                 server_mode_ = true;
    bool                 ready_    = false;
    uint8_t              port_mac_[6] = {};

    // ── Internal RX ring buffer ──────────────────────────────────────
    // Stores all matching packets from a single rte_eth_rx_burst()
    // so that none are lost.  Returned one at a time by poll_one().
    static constexpr uint16_t RX_RING_CAP = cfg::RX_BURST_SIZE;

    struct BufferedPacket {
        proto::ParsedPacket hdr;
        uint8_t payload[2048];
    };

    struct RingState {
        std::array<BufferedPacket, RX_RING_CAP> ring{};
        uint16_t rd = 0;
        uint16_t wr = 0;
    };

    std::vector<RingState> rx_rings_;

    // Stats
    std::atomic<uint64_t> rx_packets_{0};
    std::atomic<uint64_t> tx_packets_{0};
    std::atomic<uint64_t> rx_bytes_{0};
    std::atomic<uint64_t> tx_bytes_{0};

    // Stats logger
    std::atomic<bool>    stats_running_{false};
    std::thread          stats_thread_;
};

// ═══════════════════════════════════════════════════════════════════════════
//  Fragmented send (for PQC handshake messages exceeding MTU)
// ═══════════════════════════════════════════════════════════════════════════

inline void send_fragmented(Transport& tx, const proto::FrameBuilder& fb,
                             const crypto::Bytes& data, uint32_t msg_id,
                             uint16_t queue_id = 0) {
    uint16_t total_frags = (uint16_t)((data.size() + cfg::MAX_FRAG_DATA - 1) / cfg::MAX_FRAG_DATA);
    if (total_frags == 0) total_frags = 1;

    uint8_t frame_buf[2048];

    for (uint16_t i = 0; i < total_frags; i++) {
        size_t offset = (size_t)i * cfg::MAX_FRAG_DATA;
        size_t chunk_len = std::min((size_t)cfg::MAX_FRAG_DATA,
                                     data.size() - offset);

        // Build fragment payload: 9-byte header + chunk
        uint8_t frag_payload[cfg::MAX_FRAG_PACKET_SIZE];
        proto::build_frag_header(frag_payload, msg_id, i, total_frags);
        std::memcpy(frag_payload + cfg::FRAG_HEADER_SIZE,
                     data.data() + offset, chunk_len);
        uint16_t frag_total = cfg::FRAG_HEADER_SIZE + (uint16_t)chunk_len;

        size_t frame_len = fb.build(frame_buf, frag_payload, frag_total);
        tx.send_frame_retry((uint8_t*)frame_buf, (uint16_t)frame_len, 10000, queue_id);
    }
}

// Send fragmented message and receive fragmented response
inline crypto::Bytes send_and_recv_fragmented(
        Transport& tx, const proto::FrameBuilder& fb,
        const crypto::Bytes& data,
        uint16_t recv_port,
        double timeout, int max_retries,
        uint32_t& out_src_ip, uint16_t& out_src_port,
    uint8_t out_src_mac[6],
    uint16_t queue_id = 0) {

    proto::FragmentAssembler assembler;

    for (int attempt = 0; attempt < max_retries; attempt++) {
        uint32_t msg_id = (uint32_t)rand();
        send_fragmented(tx, fb, data, msg_id, queue_id);

        auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::duration<double>(timeout);

        while (!g_stop.load(std::memory_order_relaxed)) {
            auto remaining = std::chrono::duration<double>(
                deadline - std::chrono::steady_clock::now()).count();
            if (remaining <= 0) break;

            auto pkt = tx.recv_one(remaining, queue_id);
            if (!pkt.valid) continue;
            if (recv_port && pkt.dst_port != recv_port) continue;

            if (!proto::is_fragment(pkt.payload, pkt.payload_len))
                continue;

            auto result = assembler.add_fragment(
                pkt.payload, pkt.payload_len,
                pkt.src_ip, pkt.src_port, pkt.src_mac);

            if (result.complete) {
                out_src_ip   = result.src_ip;
                out_src_port = result.src_port;
                std::memcpy(out_src_mac, result.src_mac, 6);
                return result.data;
            }
        }

        if (attempt < max_retries - 1)
            printf("[Transport] Retry %d/%d (timeout %.1fs)\n",
                   attempt + 1, max_retries, timeout);
    }

    throw std::runtime_error("Handshake timed out after retries");
}

}  // namespace dpdk
