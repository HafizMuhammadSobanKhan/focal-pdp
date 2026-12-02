// SPDX-License-Identifier: BSD-3-Clause
// TLDK transport layer — userspace TCP via TLDK on DPDK.
//
// TLDK (Transport Layer Development Kit) provides a lightweight
// userspace TCP/UDP implementation running directly on DPDK.
// Unlike F-Stack (which embeds the entire FreeBSD TCP stack) or
// Seastar (which has its own reactor + TCP), TLDK is a minimal
// library focused on TCP/UDP contexts backed by DPDK rte_mbuf.
//
// Key features:
//  - Full kernel bypass: NIC → DPDK PMD → TLDK TCP → application
//  - Lightweight: ~10K LOC vs FreeBSD TCP (~100K+)
//  - Native rte_mbuf integration (zero-copy from NIC to app)
//  - Event-driven via tle_event notifications
//  - TCP handles segmentation, retransmission, congestion
//
// Architecture:
//  App → tle_tcp_stream_send/recv → TLDK TCP engine → DPDK PMD → NIC
//
// TLDK API overview (tle_* functions):
//  - tle_ctx_create()         — Create TLDK context (binds to DPDK port)
//  - tle_tcp_stream_open()    — Open a TCP stream (like socket())
//  - tle_tcp_stream_listen()  — Listen for incoming connections
//  - tle_tcp_stream_connect() — Initiate TCP connection
//  - tle_tcp_stream_send()    — Send data on a stream
//  - tle_tcp_stream_recv()    — Receive data from a stream
//  - tle_tcp_stream_close()   — Close a stream
//  - tle_tcp_rx_bulk()        — Feed received packets to TLDK engine
//  - tle_tcp_tx_bulk()        — Drain outgoing packets from TLDK engine

#pragma once

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cerrno>
#include <atomic>
#include <chrono>
#include <functional>
#include <string>
#include <thread>
#include <fstream>
#include <vector>

#include <arpa/inet.h>
#include <fcntl.h>
#include <signal.h>
#include <unistd.h>

// DPDK headers
#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_mempool.h>
#include <rte_ring.h>
#include <rte_cycles.h>
#include <rte_lcore.h>
#include <rte_ip.h>
#include <rte_tcp.h>
#include <rte_arp.h>
#include <rte_ether.h>
#include <rte_net.h>

// TLDK headers
#include <tle_ctx.h>
#include <tle_event.h>
#include <tle_tcp.h>
#include <tle_udp.h>

#include "config.hpp"
#include "protocol.hpp"

namespace tldk {

// ═══════════════════════════════════════════════════════════════════════════
//  Global state
// ═══════════════════════════════════════════════════════════════════════════

inline std::atomic<bool> g_stop{false};

inline void signal_handler(int) { g_stop.store(true, std::memory_order_relaxed); }

// ═══════════════════════════════════════════════════════════════════════════
//  Stats tracking
// ═══════════════════════════════════════════════════════════════════════════

struct Stats {
    std::atomic<uint64_t> rx_messages{0};
    std::atomic<uint64_t> tx_messages{0};
    std::atomic<uint64_t> rx_bytes{0};
    std::atomic<uint64_t> tx_bytes{0};
    std::atomic<uint64_t> handshakes{0};
};

inline Stats g_stats;

struct RxDebugStats {
    uint64_t raw_packets = 0;
    uint64_t tcp_packets = 0;
    uint64_t fed_packets = 0;
    uint64_t rejected_packets = 0;
    uint64_t dropped_non_tcp = 0;
    uint64_t tcp_zero_payload = 0;
    uint64_t tcp_nonzero_payload = 0;
    uint64_t l4_len_mismatch = 0;
    uint64_t tcp_ack_only = 0;
    uint64_t tcp_with_payload_ack = 0;
};

inline thread_local RxDebugStats g_rx_debug;

struct RxRejectStats {
    uint64_t einval = 0;
    uint64_t enoent = 0;
    uint64_t enodata = 0;
    uint64_t enobufs = 0;
    uint64_t other = 0;
};

inline thread_local RxRejectStats g_rx_reject;

struct TxDebugStats {
    uint64_t tx_bulk_calls = 0;     // how many times tle_tcp_tx_bulk called
    uint64_t tx_bulk_pkts = 0;      // total packets from tle_tcp_tx_bulk
    uint64_t tx_burst_sent = 0;     // packets actually sent by rte_eth_tx_burst
    uint64_t tx_burst_dropped = 0;  // unsent by rte_eth_tx_burst (freed)
    uint64_t process_calls = 0;     // tle_tcp_process calls
};

inline thread_local TxDebugStats g_tx_debug;

struct ArpDebugStats {
    uint64_t rx_arp = 0;
    uint64_t replied = 0;
    uint64_t dropped = 0;
};

inline thread_local ArpDebugStats g_arp_debug;

// Learned peer cache from observed RX packets (single-thread poll loop).
struct PeerMacEntry {
    uint32_t ip_be = 0;  // IPv4 in network byte order
    struct rte_ether_addr mac = {};
};

inline thread_local std::vector<PeerMacEntry> g_peer_cache;

inline void learn_peer_ipv4(uint32_t ip_be, const struct rte_ether_addr& mac) {
    if (ip_be == 0) return;
    for (auto& e : g_peer_cache) {
        if (e.ip_be == ip_be) {
            e.mac = mac;
            return;
        }
    }
    if (g_peer_cache.size() < 64) {
        PeerMacEntry e;
        e.ip_be = ip_be;
        e.mac = mac;
        g_peer_cache.push_back(e);
    }
}

inline bool lookup_peer_ipv4(uint32_t ip_be, struct rte_ether_addr& out_mac) {
    for (const auto& e : g_peer_cache) {
        if (e.ip_be == ip_be) {
            out_mac = e.mac;
            return true;
        }
    }
    return false;
}

// ═══════════════════════════════════════════════════════════════════════════
//  DPDK infrastructure
// ═══════════════════════════════════════════════════════════════════════════

struct DpdkPort {
    uint16_t             port_id = 0;
    uint16_t             rx_queue_id = 0;
    uint16_t             tx_queue_id = 0;
    uint16_t             rx_queue_count = 1;
    uint16_t             tx_queue_count = 1;
    struct rte_mempool*  mbuf_pool = nullptr;
    struct rte_ether_addr mac_addr = {};
    uint64_t             rx_offloads = 0;
    uint64_t             tx_offloads = 0;
};

// Initialize DPDK EAL and configure port 0
inline bool dpdk_init(int argc, char** argv, DpdkPort& port,
                      uint16_t requested_queue_count = 1) {
    int ret = rte_eal_init(argc, argv);
    if (ret < 0) {
        fprintf(stderr, "[DPDK] rte_eal_init failed: %s\n", rte_strerror(-ret));
        return false;
    }

    uint16_t nb_ports = rte_eth_dev_count_avail();
    if (nb_ports == 0) {
        fprintf(stderr, "[DPDK] No available Ethernet ports\n");
        return false;
    }
    printf("[DPDK] Found %u port(s)\n", nb_ports);

    port.port_id = 0;

    // Configure port
    struct rte_eth_conf port_conf = {};
    port_conf.txmode.mq_mode = RTE_ETH_MQ_TX_NONE;

    struct rte_eth_dev_info dev_info = {};
    ret = rte_eth_dev_info_get(port.port_id, &dev_info);
    if (ret != 0) {
        fprintf(stderr, "[DPDK] Cannot query port %u info: %s\n",
                port.port_id, rte_strerror(-ret));
        return false;
    }

    uint64_t wanted_rx_offloads = 0;
#ifdef RTE_ETH_RX_OFFLOAD_IPV4_CKSUM
    wanted_rx_offloads |= RTE_ETH_RX_OFFLOAD_IPV4_CKSUM;
#endif
#ifdef RTE_ETH_RX_OFFLOAD_TCP_CKSUM
    wanted_rx_offloads |= RTE_ETH_RX_OFFLOAD_TCP_CKSUM;
#endif

    uint64_t wanted_tx_offloads = 0;
#ifdef RTE_ETH_TX_OFFLOAD_IPV4_CKSUM
    wanted_tx_offloads |= RTE_ETH_TX_OFFLOAD_IPV4_CKSUM;
#endif
#ifdef RTE_ETH_TX_OFFLOAD_TCP_CKSUM
    wanted_tx_offloads |= RTE_ETH_TX_OFFLOAD_TCP_CKSUM;
#endif

    port.rx_offloads = wanted_rx_offloads & dev_info.rx_offload_capa;
    port.tx_offloads = wanted_tx_offloads & dev_info.tx_offload_capa;
    port_conf.rxmode.offloads = port.rx_offloads;
    port_conf.txmode.offloads = port.tx_offloads;

    uint16_t queue_count = requested_queue_count;
    if (queue_count == 0) {
        unsigned int enabled_lcores = rte_lcore_count();
        queue_count = enabled_lcores == 0 ? 1 : (uint16_t)enabled_lcores;
    }
    if (queue_count > dev_info.max_rx_queues) {
        printf("[DPDK] Requested %u RX queues, capped to NIC max %u\n",
               queue_count, dev_info.max_rx_queues);
        queue_count = dev_info.max_rx_queues;
    }
    if (queue_count > dev_info.max_tx_queues) {
        printf("[DPDK] Requested %u TX queues, capped to NIC max %u\n",
               queue_count, dev_info.max_tx_queues);
        queue_count = dev_info.max_tx_queues;
    }
    if (queue_count == 0) queue_count = 1;

    uint64_t rss_hf = 0;
    if (queue_count > 1 && dev_info.flow_type_rss_offloads != 0) {
        rss_hf = dev_info.flow_type_rss_offloads;
        port_conf.rxmode.mq_mode = RTE_ETH_MQ_RX_RSS;
        port_conf.rx_adv_conf.rss_conf.rss_key = nullptr;
        port_conf.rx_adv_conf.rss_conf.rss_hf = rss_hf;
    } else {
        port_conf.rxmode.mq_mode = RTE_ETH_MQ_RX_NONE;
        if (queue_count > 1) {
            printf("[DPDK] NIC does not expose RSS hash offloads; using a single RX queue\n");
            queue_count = 1;
        }
    }

    port.rx_queue_count = queue_count;
    port.tx_queue_count = queue_count;

    ret = rte_eth_dev_configure(port.port_id, port.rx_queue_count,
                                port.tx_queue_count, &port_conf);
    if (ret < 0) {
        fprintf(stderr, "[DPDK] Cannot configure port %u: %s\n",
                port.port_id, rte_strerror(-ret));
        return false;
    }

    // Adjust RX/TX descriptors
    uint16_t rx_desc = cfg::TLDK_RX_DESC;
    uint16_t tx_desc = cfg::TLDK_TX_DESC;
    ret = rte_eth_dev_adjust_nb_rx_tx_desc(port.port_id, &rx_desc, &tx_desc);
    if (ret < 0) {
        fprintf(stderr, "[DPDK] Cannot adjust descriptors: %s\n",
                rte_strerror(-ret));
        return false;
    }

    uint32_t min_pool_entries =
        (uint32_t)port.rx_queue_count * rx_desc +
        (uint32_t)port.tx_queue_count * tx_desc +
        cfg::TLDK_MAX_STREAMS * 8u + 8192u;
    uint32_t pool_entries = std::max<uint32_t>(cfg::TLDK_MBUF_POOL,
                                               min_pool_entries);
    int socket_id = rte_eth_dev_socket_id(port.port_id);
    if (socket_id < 0) socket_id = rte_socket_id();

    // Create mbuf pool after queue sizing so multi-queue runs reserve enough
    // buffers for all RX rings plus stream/TX headroom.
    port.mbuf_pool = rte_pktmbuf_pool_create(
        "TLDK_MBUF_POOL",
        pool_entries,
        256,    // cache size
        0,      // priv size
        RTE_MBUF_DEFAULT_BUF_SIZE,
        socket_id);
    if (!port.mbuf_pool) {
        fprintf(stderr,
                "[DPDK] Cannot create mbuf pool (%u entries for %u RX/%u TX queues): %s\n",
                pool_entries, port.rx_queue_count, port.tx_queue_count,
                rte_strerror(rte_errno));
        return false;
    }

    printf("[DPDK] Mbuf pool: %u entries (base=%u, min_required=%u)\n",
           pool_entries, cfg::TLDK_MBUF_POOL, min_pool_entries);

    printf("[DPDK] Configuring %u RX queue(s), %u TX queue(s)%s\n",
           port.rx_queue_count, port.tx_queue_count,
           rss_hf != 0 ? " with RSS" : "");

    // Setup RX queues
    struct rte_eth_rxconf rxq_conf = dev_info.default_rxconf;
    rxq_conf.offloads = port.rx_offloads;
    for (uint16_t queue_id = 0; queue_id < port.rx_queue_count; queue_id++) {
        ret = rte_eth_rx_queue_setup(port.port_id, queue_id, rx_desc,
                                     rte_eth_dev_socket_id(port.port_id),
                                     &rxq_conf, port.mbuf_pool);
        if (ret < 0) {
            fprintf(stderr, "[DPDK] RX queue %u setup failed: %s\n",
                    queue_id, rte_strerror(-ret));
            return false;
        }
    }

    // Setup TX queues
    struct rte_eth_txconf txq_conf = dev_info.default_txconf;
    txq_conf.offloads = port.tx_offloads;
    for (uint16_t queue_id = 0; queue_id < port.tx_queue_count; queue_id++) {
        ret = rte_eth_tx_queue_setup(port.port_id, queue_id, tx_desc,
                                     rte_eth_dev_socket_id(port.port_id),
                                     &txq_conf);
        if (ret < 0) {
            fprintf(stderr, "[DPDK] TX queue %u setup failed: %s\n",
                    queue_id, rte_strerror(-ret));
            return false;
        }
    }

    // Enable promiscuous mode
    rte_eth_promiscuous_enable(port.port_id);

    // Start the port
    ret = rte_eth_dev_start(port.port_id);
    if (ret < 0) {
        fprintf(stderr, "[DPDK] Cannot start port %u: %s\n",
                port.port_id, rte_strerror(-ret));
        return false;
    }

    // Get MAC
    rte_eth_macaddr_get(port.port_id, &port.mac_addr);
    printf("[DPDK] Port %u MAC: %02X:%02X:%02X:%02X:%02X:%02X\n",
           port.port_id,
           port.mac_addr.addr_bytes[0], port.mac_addr.addr_bytes[1],
           port.mac_addr.addr_bytes[2], port.mac_addr.addr_bytes[3],
           port.mac_addr.addr_bytes[4], port.mac_addr.addr_bytes[5]);

    // Check link status
    struct rte_eth_link link = {};
    ret = rte_eth_link_get_nowait(port.port_id, &link);
    if (ret == 0 && link.link_status == RTE_ETH_LINK_UP) {
        printf("[DPDK] Link UP — speed %u Mbps, %s\n",
               link.link_speed,
               link.link_duplex == RTE_ETH_LINK_FULL_DUPLEX ?
                   "full-duplex" : "half-duplex");
    } else {
        printf("[DPDK] Link DOWN (may come up after ARP/negotiation)\n");
    }

    printf("[DPDK] Offloads: RX=0x%llx TX=0x%llx "
           "(TX IPv4 csum=%s, TX TCP csum=%s)\n",
           (unsigned long long)port.rx_offloads,
           (unsigned long long)port.tx_offloads,
#ifdef RTE_ETH_TX_OFFLOAD_IPV4_CKSUM
           ((port.tx_offloads & RTE_ETH_TX_OFFLOAD_IPV4_CKSUM) != 0) ?
               "on" : "off",
#else
           "off",
#endif
#ifdef RTE_ETH_TX_OFFLOAD_TCP_CKSUM
           ((port.tx_offloads & RTE_ETH_TX_OFFLOAD_TCP_CKSUM) != 0) ?
               "on" : "off"
#else
           "off"
#endif
    );

    return true;
}

// ═══════════════════════════════════════════════════════════════════════════
//  TLDK context management
// ═══════════════════════════════════════════════════════════════════════════

struct TldkContext {
    struct tle_ctx*          ctx = nullptr;
    struct tle_dev*          dev = nullptr;
    struct tle_evq*          rxeq = nullptr;  // RX event queue
    struct tle_evq*          txeq = nullptr;  // TX event queue
    struct tle_evq*          ereq = nullptr;  // Error event queue
    DpdkPort                 port;
    uint32_t                 local_ip_be = 0;
    int                      socket_id = SOCKET_ID_ANY;
};

inline bool handle_arp_or_drop(TldkContext& tc, struct rte_mbuf* m) {
    if (!m) return true;

    if (m->pkt_len < sizeof(struct rte_ether_hdr)) {
        rte_pktmbuf_free(m);
        g_arp_debug.dropped++;
        return true;
    }

    auto* eth = rte_pktmbuf_mtod(m, struct rte_ether_hdr*);
    if (eth->ether_type != rte_cpu_to_be_16(RTE_ETHER_TYPE_ARP)) {
        return false;
    }

    g_arp_debug.rx_arp++;

    if (m->pkt_len < sizeof(struct rte_ether_hdr) + sizeof(struct rte_arp_hdr)) {
        rte_pktmbuf_free(m);
        g_arp_debug.dropped++;
        return true;
    }

    auto* arp = reinterpret_cast<struct rte_arp_hdr*>(eth + 1);
    if (arp->arp_hardware != rte_cpu_to_be_16(RTE_ARP_HRD_ETHER) ||
        arp->arp_protocol != rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4) ||
        arp->arp_hlen != RTE_ETHER_ADDR_LEN ||
        arp->arp_plen != sizeof(uint32_t)) {
        rte_pktmbuf_free(m);
        g_arp_debug.dropped++;
        return true;
    }

    // Learn peer mapping before first TCP packet arrives.
    learn_peer_ipv4(arp->arp_data.arp_sip, arp->arp_data.arp_sha);

    if (arp->arp_opcode != rte_cpu_to_be_16(RTE_ARP_OP_REQUEST) ||
        arp->arp_data.arp_tip != tc.local_ip_be) {
        rte_pktmbuf_free(m);
        g_arp_debug.dropped++;
        return true;
    }

    struct rte_ether_addr requester_mac = arp->arp_data.arp_sha;
    uint32_t requester_ip = arp->arp_data.arp_sip;

    rte_ether_addr_copy(&requester_mac, &eth->dst_addr);
    rte_ether_addr_copy(&tc.port.mac_addr, &eth->src_addr);

    arp->arp_opcode = rte_cpu_to_be_16(RTE_ARP_OP_REPLY);
    rte_ether_addr_copy(&tc.port.mac_addr, &arp->arp_data.arp_sha);
    arp->arp_data.arp_sip = tc.local_ip_be;
    rte_ether_addr_copy(&requester_mac, &arp->arp_data.arp_tha);
    arp->arp_data.arp_tip = requester_ip;

    struct rte_mbuf* out[1] = {m};
    uint16_t sent = rte_eth_tx_burst(tc.port.port_id, tc.port.tx_queue_id, out, 1);
    if (sent != 1) {
        rte_pktmbuf_free(m);
        g_arp_debug.dropped++;
        return true;
    }

    g_arp_debug.replied++;
    return true;
}

inline void print_dpdk_stats(int port_id);

inline int lookup4_dst(void* opaque, const struct in_addr* addr,
                       struct tle_dest* res) {
    auto* tc = reinterpret_cast<TldkContext*>(opaque);
    if (!tc || !addr || !res || !tc->dev) {
        return -EINVAL;
    }

    std::memset(res, 0, sizeof(*res));
    res->dev = tc->dev;
    res->head_mp = tc->port.mbuf_pool;
    uint16_t mtu = 1500;
    if (rte_eth_dev_get_mtu(tc->port.port_id, &mtu) != 0 || mtu == 0) {
        mtu = 1500;
    }
    res->mtu = mtu;
    res->l2_len = sizeof(struct rte_ether_hdr);
    res->l3_len = sizeof(struct rte_ipv4_hdr);

    auto* eth = reinterpret_cast<struct rte_ether_hdr*>(res->hdr);
    rte_ether_addr_copy(&tc->port.mac_addr, &eth->src_addr);

    struct rte_ether_addr peer_mac = {};
    if (addr->s_addr == inet_addr(cfg::SERVER_IP)) {
        std::memcpy(peer_mac.addr_bytes, cfg::SERVER_MAC,
                    sizeof(peer_mac.addr_bytes));
    } else if (addr->s_addr == inet_addr(cfg::CLIENT_IP)) {
        std::memcpy(peer_mac.addr_bytes, cfg::CLIENT_MAC,
                    sizeof(peer_mac.addr_bytes));
    } else if (!lookup_peer_ipv4(addr->s_addr, peer_mac)) {
        return -ENOENT;
    } else {
        // learned dynamically from observed RX traffic
    }

    rte_ether_addr_copy(&peer_mac, &eth->dst_addr);
    eth->ether_type = rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4);

    auto* ip4 = reinterpret_cast<struct rte_ipv4_hdr*>(eth + 1);
    ip4->version_ihl = static_cast<uint8_t>((4U << 4U) |
                       (sizeof(struct rte_ipv4_hdr) / RTE_IPV4_IHL_MULTIPLIER));
    ip4->time_to_live = 64;
    ip4->next_proto_id = IPPROTO_TCP;
    return 0;
}

// UDP variant: identical to lookup4_dst but sets IPPROTO_UDP
inline int lookup4_dst_udp(void* opaque, const struct in_addr* addr,
                           struct tle_dest* res) {
    int rc = lookup4_dst(opaque, addr, res);
    if (rc != 0) return rc;
    // Patch the protocol field from TCP to UDP
    auto* eth = reinterpret_cast<struct rte_ether_hdr*>(res->hdr);
    auto* ip4 = reinterpret_cast<struct rte_ipv4_hdr*>(eth + 1);
    ip4->next_proto_id = IPPROTO_UDP;
    return 0;
}

// Create a TLDK context bound to the given DPDK port.
// local_ip: the IP address this side binds to (in dotted notation).
inline bool tldk_ctx_create(TldkContext& tc, const char* local_ip) {
    int socket_id = tc.socket_id;
    if (socket_id < 0) socket_id = rte_socket_id();

    // Create event queues for RX, TX, and errors
    struct tle_evq_param evq_prm = {};
    evq_prm.socket_id = socket_id;
    evq_prm.max_events = cfg::TLDK_MAX_STREAMS;

    tc.rxeq = tle_evq_create(&evq_prm);
    tc.txeq = tle_evq_create(&evq_prm);
    tc.ereq = tle_evq_create(&evq_prm);
    if (!tc.rxeq || !tc.txeq || !tc.ereq) {
        fprintf(stderr, "[TLDK] tle_evq_create failed\n");
        return false;
    }

    // Create TLDK context
    struct tle_ctx_param ctx_prm = {};
    ctx_prm.socket_id = socket_id;
    ctx_prm.proto = TLE_PROTO_TCP;
    ctx_prm.max_streams = cfg::TLDK_MAX_STREAMS;
    ctx_prm.max_stream_rbufs = 0x800;   // receive ring size per stream
    ctx_prm.max_stream_sbufs = 0x800;   // send ring size per stream
    ctx_prm.lookup4 = lookup4_dst;
    ctx_prm.lookup4_data = &tc;

    tc.ctx = tle_ctx_create(&ctx_prm);
    if (!tc.ctx) {
        fprintf(stderr, "[TLDK] tle_ctx_create failed\n");
        return false;
    }

    // Add the DPDK port as a TLDK device
    struct tle_dev_param dev_prm = {};
    dev_prm.rx_offload = 0;
    dev_prm.tx_offload = 0;

#ifdef RTE_ETH_TX_OFFLOAD_TCP_CKSUM
    if ((tc.port.tx_offloads & RTE_ETH_TX_OFFLOAD_TCP_CKSUM) != 0)
        dev_prm.tx_offload |= RTE_ETH_TX_OFFLOAD_TCP_CKSUM;
#endif
#ifdef RTE_ETH_TX_OFFLOAD_UDP_CKSUM
    if ((tc.port.tx_offloads & RTE_ETH_TX_OFFLOAD_UDP_CKSUM) != 0)
        dev_prm.tx_offload |= RTE_ETH_TX_OFFLOAD_UDP_CKSUM;
#endif
#ifdef RTE_ETH_TX_OFFLOAD_IPV4_CKSUM
    if ((tc.port.tx_offloads & RTE_ETH_TX_OFFLOAD_IPV4_CKSUM) != 0)
        dev_prm.tx_offload |= RTE_ETH_TX_OFFLOAD_IPV4_CKSUM;
#endif
#ifdef RTE_ETH_RX_OFFLOAD_IPV4_CKSUM
    if ((tc.port.rx_offloads & RTE_ETH_RX_OFFLOAD_IPV4_CKSUM) != 0)
        dev_prm.rx_offload |= RTE_ETH_RX_OFFLOAD_IPV4_CKSUM;
#endif

    // Set local IPv4 address
    // NOTE: tle_dev_param.local_addr4 is struct in_addr (4 bytes),
    // NOT struct sockaddr_in — do NOT cast to sockaddr_in.
    tc.local_ip_be = inet_addr(local_ip);
    dev_prm.local_addr4.s_addr = tc.local_ip_be;

    // No blacklisted ports
    dev_prm.bl4.nb_port = 0;

    tc.dev = tle_add_dev(tc.ctx, &dev_prm);
    if (!tc.dev) {
        fprintf(stderr, "[TLDK] tle_add_dev failed\n");
        return false;
    }

        printf("[TLDK] Context created: local_ip=%s, max_streams=%u, "
            "dev_tx_offload=0x%llx\n",
            local_ip, cfg::TLDK_MAX_STREAMS,
            (unsigned long long)dev_prm.tx_offload);
    return true;
}

// Create a TLDK UDP context bound to the given DPDK port.
inline bool tldk_ctx_create_udp(TldkContext& tc, const char* local_ip) {
    int socket_id = tc.socket_id;
    if (socket_id < 0) socket_id = rte_socket_id();

    struct tle_evq_param evq_prm = {};
    evq_prm.socket_id = socket_id;
    evq_prm.max_events = cfg::TLDK_MAX_STREAMS;

    tc.rxeq = tle_evq_create(&evq_prm);
    tc.txeq = tle_evq_create(&evq_prm);
    tc.ereq = tle_evq_create(&evq_prm);
    if (!tc.rxeq || !tc.txeq || !tc.ereq) {
        fprintf(stderr, "[TLDK-UDP] tle_evq_create failed\n");
        return false;
    }

    struct tle_ctx_param ctx_prm = {};
    ctx_prm.socket_id = socket_id;
    ctx_prm.proto = TLE_PROTO_UDP;
    ctx_prm.max_streams = cfg::TLDK_MAX_STREAMS;
    ctx_prm.max_stream_rbufs = 0x800;
    ctx_prm.max_stream_sbufs = 0x800;
    ctx_prm.lookup4 = lookup4_dst_udp;
    ctx_prm.lookup4_data = &tc;

    tc.ctx = tle_ctx_create(&ctx_prm);
    if (!tc.ctx) {
        fprintf(stderr, "[TLDK-UDP] tle_ctx_create (UDP) failed\n");
        return false;
    }

    struct tle_dev_param dev_prm = {};
    dev_prm.rx_offload = 0;
    dev_prm.tx_offload = 0;

#ifdef RTE_ETH_TX_OFFLOAD_UDP_CKSUM
    if ((tc.port.tx_offloads & RTE_ETH_TX_OFFLOAD_UDP_CKSUM) != 0)
        dev_prm.tx_offload |= RTE_ETH_TX_OFFLOAD_UDP_CKSUM;
#endif
#ifdef RTE_ETH_TX_OFFLOAD_IPV4_CKSUM
    if ((tc.port.tx_offloads & RTE_ETH_TX_OFFLOAD_IPV4_CKSUM) != 0)
        dev_prm.tx_offload |= RTE_ETH_TX_OFFLOAD_IPV4_CKSUM;
#endif
#ifdef RTE_ETH_RX_OFFLOAD_IPV4_CKSUM
    if ((tc.port.rx_offloads & RTE_ETH_RX_OFFLOAD_IPV4_CKSUM) != 0)
        dev_prm.rx_offload |= RTE_ETH_RX_OFFLOAD_IPV4_CKSUM;
#endif

    tc.local_ip_be = inet_addr(local_ip);
    dev_prm.local_addr4.s_addr = tc.local_ip_be;
    dev_prm.bl4.nb_port = 0;

    tc.dev = tle_add_dev(tc.ctx, &dev_prm);
    if (!tc.dev) {
        fprintf(stderr, "[TLDK-UDP] tle_add_dev failed\n");
        return false;
    }

    printf("[TLDK-UDP] Context created: local_ip=%s, max_streams=%u, "
           "dev_tx_offload=0x%llx\n",
           local_ip, cfg::TLDK_MAX_STREAMS,
           (unsigned long long)dev_prm.tx_offload);
    return true;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Software packet classification for TLDK
// ═══════════════════════════════════════════════════════════════════════════
//
// TLDK requires l2_len/l3_len/l4_len and packet_type metadata on each RX
// mbuf before tle_tcp_rx_bulk(). DPDK PMDs generally don't populate
// header lengths on RX, so we parse in software with rte_net_get_ptype().

// Classify a single RX mbuf: set packet_type, l2_len, l3_len, l4_len.
// Returns the number of TCP packets placed in tcp_out[] (0 or 1).
// Non-TCP packets are freed immediately.
inline uint16_t classify_rx_pkt(struct rte_mbuf* m,
                                 struct rte_mbuf** tcp_out) {
    struct rte_net_hdr_lens lens = {};
    uint32_t ptype = rte_net_get_ptype(
        m, &lens, RTE_PTYPE_L2_MASK | RTE_PTYPE_L3_MASK | RTE_PTYPE_L4_MASK);

    uint32_t l3 = ptype & RTE_PTYPE_L3_MASK;
    uint32_t l4 = ptype & RTE_PTYPE_L4_MASK;

    // TLDK TCP path only accepts IPv4/IPv6 TCP packets.
    if (l4 != RTE_PTYPE_L4_TCP ||
        (l3 != RTE_PTYPE_L3_IPV4 && l3 != RTE_PTYPE_L3_IPV4_EXT &&
         l3 != RTE_PTYPE_L3_IPV4_EXT_UNKNOWN &&
         l3 != RTE_PTYPE_L3_IPV6 && l3 != RTE_PTYPE_L3_IPV6_EXT &&
         l3 != RTE_PTYPE_L3_IPV6_EXT_UNKNOWN)) {
        g_rx_debug.dropped_non_tcp++;
        rte_pktmbuf_free(m);
        return 0;
    }

    if (lens.l2_len == 0 || lens.l3_len == 0) {
        g_rx_debug.dropped_non_tcp++;
        rte_pktmbuf_free(m);
        return 0;
    }

    uint16_t l2_len = (uint16_t)lens.l2_len;
    uint16_t l3_len = (uint16_t)lens.l3_len;
    uint16_t l4_len = 0;

    if ((l3 == RTE_PTYPE_L3_IPV4 || l3 == RTE_PTYPE_L3_IPV4_EXT ||
         l3 == RTE_PTYPE_L3_IPV4_EXT_UNKNOWN) &&
        m->pkt_len >= (uint32_t)l2_len + sizeof(struct rte_ipv4_hdr)) {
        const auto* iph = rte_pktmbuf_mtod_offset(
            m, const struct rte_ipv4_hdr*, l2_len);
        uint16_t ihl = (uint16_t)((iph->version_ihl & 0x0F) * 4);
        if (ihl >= sizeof(struct rte_ipv4_hdr) &&
            m->pkt_len >= (uint32_t)l2_len + ihl + sizeof(struct rte_tcp_hdr)) {
            l3_len = ihl;
        }
    }

    if (m->pkt_len < (uint32_t)l2_len + l3_len + sizeof(struct rte_tcp_hdr)) {
        g_rx_debug.dropped_non_tcp++;
        rte_pktmbuf_free(m);
        return 0;
    }

    const auto* th = rte_pktmbuf_mtod_offset(
        m, const struct rte_tcp_hdr*, l2_len + l3_len);
    uint16_t tcp_hlen = (uint16_t)((th->data_off >> 4) * 4);
    if (tcp_hlen < sizeof(struct rte_tcp_hdr) ||
        m->pkt_len < (uint32_t)l2_len + l3_len + tcp_hlen) {
        g_rx_debug.dropped_non_tcp++;
        rte_pktmbuf_free(m);
        return 0;
    }
    l4_len = tcp_hlen;

    if (lens.l4_len != 0 && lens.l4_len != l4_len) {
        g_rx_debug.l4_len_mismatch++;
    }

    // Set header lengths explicitly for TLDK parser (get_pkt_info).
    m->packet_type = ptype;
    m->l2_len = l2_len;
    m->l3_len = l3_len;
    m->l4_len = l4_len;

    // Learn IPv4 peer MAC from observed traffic for robust reply routing.
    if (m->pkt_len >= l2_len + sizeof(struct rte_ipv4_hdr) &&
        (l3 == RTE_PTYPE_L3_IPV4 || l3 == RTE_PTYPE_L3_IPV4_EXT ||
         l3 == RTE_PTYPE_L3_IPV4_EXT_UNKNOWN) &&
        l2_len >= sizeof(struct rte_ether_hdr)) {
        const auto* eth = rte_pktmbuf_mtod(m, const struct rte_ether_hdr*);
        const auto* iph = rte_pktmbuf_mtod_offset(
            m, const struct rte_ipv4_hdr*, l2_len);
        learn_peer_ipv4(iph->src_addr, eth->src_addr);
    }

    // Normalize IPv4 packet length (trim Ethernet padding if present).
    if ((l3 == RTE_PTYPE_L3_IPV4 || l3 == RTE_PTYPE_L3_IPV4_EXT ||
         l3 == RTE_PTYPE_L3_IPV4_EXT_UNKNOWN) &&
        m->pkt_len >= l2_len + sizeof(struct rte_ipv4_hdr)) {
        const auto* iph = rte_pktmbuf_mtod_offset(
            m, const struct rte_ipv4_hdr*, l2_len);
        uint32_t ip_total = rte_be_to_cpu_16(iph->total_length) + l2_len;
        if (m->pkt_len > ip_total) {
            (void)rte_pktmbuf_trim(m, m->pkt_len - ip_total);
        }
    }

    uint32_t payload_len = 0;
    if (m->pkt_len > (uint32_t)(m->l2_len + m->l3_len + m->l4_len)) {
        payload_len = m->pkt_len - (uint32_t)(m->l2_len + m->l3_len + m->l4_len);
    }
    uint8_t flags = th->tcp_flags;
    if (payload_len == 0)
        g_rx_debug.tcp_zero_payload++;
    else
        g_rx_debug.tcp_nonzero_payload++;
    if (payload_len == 0 && flags == RTE_TCP_ACK_FLAG)
        g_rx_debug.tcp_ack_only++;
    if (payload_len > 0 && (flags & RTE_TCP_ACK_FLAG) != 0)
        g_rx_debug.tcp_with_payload_ack++;

    *tcp_out = m;
    return 1;
}

// Classify a single RX mbuf for UDP.  Same structure as TCP classify
// but accepts UDP packets instead.  Returns 0 or 1 (placed in udp_out[]).
inline uint16_t classify_rx_pkt_udp(struct rte_mbuf* m,
                                     struct rte_mbuf** udp_out) {
    struct rte_net_hdr_lens lens = {};
    uint32_t ptype = rte_net_get_ptype(
        m, &lens, RTE_PTYPE_L2_MASK | RTE_PTYPE_L3_MASK | RTE_PTYPE_L4_MASK);

    uint32_t l3 = ptype & RTE_PTYPE_L3_MASK;
    uint32_t l4 = ptype & RTE_PTYPE_L4_MASK;

    // TLDK UDP path only accepts IPv4 UDP packets.
    if (l4 != RTE_PTYPE_L4_UDP ||
        (l3 != RTE_PTYPE_L3_IPV4 && l3 != RTE_PTYPE_L3_IPV4_EXT &&
         l3 != RTE_PTYPE_L3_IPV4_EXT_UNKNOWN)) {
        g_rx_debug.dropped_non_tcp++;  // reuse counter for non-matching
        rte_pktmbuf_free(m);
        return 0;
    }

    if (lens.l2_len == 0 || lens.l3_len == 0) {
        g_rx_debug.dropped_non_tcp++;
        rte_pktmbuf_free(m);
        return 0;
    }

    uint16_t l2_len = (uint16_t)lens.l2_len;
    uint16_t l3_len = (uint16_t)lens.l3_len;

    if ((l3 == RTE_PTYPE_L3_IPV4 || l3 == RTE_PTYPE_L3_IPV4_EXT ||
         l3 == RTE_PTYPE_L3_IPV4_EXT_UNKNOWN) &&
        m->pkt_len >= (uint32_t)l2_len + sizeof(struct rte_ipv4_hdr)) {
        const auto* iph = rte_pktmbuf_mtod_offset(
            m, const struct rte_ipv4_hdr*, l2_len);
        uint16_t ihl = (uint16_t)((iph->version_ihl & 0x0F) * 4);
        if (ihl >= sizeof(struct rte_ipv4_hdr))
            l3_len = ihl;
    }

    // UDP header is fixed 8 bytes
    uint16_t l4_len = sizeof(struct rte_udp_hdr);
    if (m->pkt_len < (uint32_t)l2_len + l3_len + l4_len) {
        g_rx_debug.dropped_non_tcp++;
        rte_pktmbuf_free(m);
        return 0;
    }

    m->packet_type = ptype;
    m->l2_len = l2_len;
    m->l3_len = l3_len;
    m->l4_len = l4_len;

    // Learn peer MAC
    if (m->pkt_len >= l2_len + sizeof(struct rte_ipv4_hdr) &&
        l2_len >= sizeof(struct rte_ether_hdr)) {
        const auto* eth = rte_pktmbuf_mtod(m, const struct rte_ether_hdr*);
        const auto* iph = rte_pktmbuf_mtod_offset(
            m, const struct rte_ipv4_hdr*, l2_len);
        learn_peer_ipv4(iph->src_addr, eth->src_addr);
    }

    // Normalize IPv4 packet length (trim Ethernet padding if present).
    if (m->pkt_len >= l2_len + sizeof(struct rte_ipv4_hdr)) {
        const auto* iph = rte_pktmbuf_mtod_offset(
            m, const struct rte_ipv4_hdr*, l2_len);
        uint32_t ip_total = rte_be_to_cpu_16(iph->total_length) + l2_len;
        if (m->pkt_len > ip_total) {
            (void)rte_pktmbuf_trim(m, m->pkt_len - ip_total);
        }
    }

    *udp_out = m;
    return 1;
}

// ═══════════════════════════════════════════════════════════════════════════
//  TLDK poll loop — feed packets in/out of the TCP engine
// ═══════════════════════════════════════════════════════════════════════════

// Feed received Ethernet frames from DPDK RX into TLDK TCP engine,
// and drain TLDK TCP engine's outbound packets into DPDK TX.
inline void tldk_poll(TldkContext& tc) {
    struct rte_mbuf* rx_pkts[64];
    struct rte_mbuf* tx_pkts[64];

    // ── RX: NIC → DPDK → classify → TLDK ───────────────────────────
    uint16_t nb_rx = rte_eth_rx_burst(tc.port.port_id, tc.port.rx_queue_id, rx_pkts, 64);
    if (nb_rx > 0) {
        g_rx_debug.raw_packets += nb_rx;

        // Software packet classification: parse Ethernet/IP/TCP headers
        // and set l2_len, l3_len, l4_len, packet_type on each mbuf.
        // TLDK requires these fields — DPDK PMDs do NOT set l2/l3/l4_len
        // on the RX path.  Non-TCP packets are freed during classification.
        struct rte_mbuf* tcp_pkts[64];
        uint16_t nb_tcp = 0;
        for (uint16_t i = 0; i < nb_rx; i++) {
            if (handle_arp_or_drop(tc, rx_pkts[i])) {
                continue;
            }
            nb_tcp += classify_rx_pkt(rx_pkts[i], &tcp_pkts[nb_tcp]);
        }
        g_rx_debug.tcp_packets += nb_tcp;

        if (nb_tcp > 0) {
            struct rte_mbuf* rp[64];
            int32_t rc[64];
            uint16_t fed = tle_tcp_rx_bulk(tc.dev, tcp_pkts, rp, rc, nb_tcp);
            uint16_t rejected = nb_tcp - fed;
            g_rx_debug.fed_packets += fed;
            g_rx_debug.rejected_packets += rejected;

            for (uint16_t i = 0; i < rejected; i++) {
                int err = rc[i];
                if (err < 0) err = -err;
                switch (err) {
                    case EINVAL: g_rx_reject.einval++; break;
                    case ENOENT: g_rx_reject.enoent++; break;
                    case ENODATA: g_rx_reject.enodata++; break;
                    case ENOBUFS: g_rx_reject.enobufs++; break;
                    default: g_rx_reject.other++; break;
                }
                rte_pktmbuf_free(rp[i]);
            }
        }
    }

    // ── Internal timers: retransmissions, TIME_WAIT, etc. ──────────
    tle_tcp_process(tc.ctx, cfg::TLDK_MAX_STREAMS);
    g_tx_debug.process_calls++;

    // ── TX: TLDK → DPDK → NIC ──────────────────────────────────────
    uint16_t nb_tx_ready = tle_tcp_tx_bulk(tc.dev, tx_pkts, 64);
    g_tx_debug.tx_bulk_calls++;
    g_tx_debug.tx_bulk_pkts += nb_tx_ready;
    if (nb_tx_ready > 0) {
        uint16_t nb_sent = rte_eth_tx_burst(tc.port.port_id, tc.port.tx_queue_id,
                                             tx_pkts, nb_tx_ready);
        g_tx_debug.tx_burst_sent += nb_sent;
        g_tx_debug.tx_burst_dropped += (nb_tx_ready - nb_sent);
        // Free unsent mbufs
        for (uint16_t i = nb_sent; i < nb_tx_ready; i++) {
            rte_pktmbuf_free(tx_pkts[i]);
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════
//  TCP stream helpers — length-prefixed send/recv over TLDK streams
// ═══════════════════════════════════════════════════════════════════════════

// Send raw data over a TLDK TCP stream using rte_mbuf chain.
// Returns number of bytes sent or -1 on error.
inline ssize_t tldk_send(struct tle_stream* s, TldkContext& tc,
                          const void* buf, size_t len) {
    const uint8_t* p = (const uint8_t*)buf;
    size_t sent = 0;
    // Limit each mbuf to well under typical MSS (~1400) to avoid
    // triggering TLDK's internal tcp_segmentation() which requires
    // indirect mbufs. Keep chunks small and simple.
    const size_t max_chunk = 1024;

    while (sent < len) {
        struct rte_mbuf* m = rte_pktmbuf_alloc(tc.port.mbuf_pool);
        if (!m) {
            printf("[TLDK-TX] mbuf alloc failed at sent=%zu/%zu\n",
                   sent, len);
            break;
        }

        size_t avail = std::min(len - sent,
                                (size_t)rte_pktmbuf_tailroom(m));
        size_t chunk = std::min(avail, max_chunk);
        void* data = rte_pktmbuf_append(m, (uint16_t)chunk);
        if (!data) {
            rte_pktmbuf_free(m);
            break;
        }
        std::memcpy(data, p + sent, chunk);

        struct rte_mbuf* pkt = m;
        int rc = tle_tcp_stream_send(s, &pkt, 1);
        if (rc <= 0) {
            rte_pktmbuf_free(m);
            // Only log on first failure (not per-retry)
            if (sent == 0)
                printf("[TLDK-TX] stream_send failed: rc=%d errno=%d (%s) len=%zu\n",
                       rc, rte_errno, rte_strerror(rte_errno), len);
            break;
        }

        sent += chunk;
    }

    return sent > 0 ? (ssize_t)sent : -1;
}

// Aggressively flush the TLDK TX pipeline: run process+tx_bulk
// multiple times to push any queued data out the NIC.
// Use ONLY for large handshake messages, NOT for per-message data.
inline void flush_tx(TldkContext& tc, int rounds = 20) {
    uint64_t total_tx = 0;
    for (int r = 0; r < rounds; r++) {
        tle_tcp_process(tc.ctx, cfg::TLDK_MAX_STREAMS);
        struct rte_mbuf* tx_pkts[64];
        uint16_t nb = tle_tcp_tx_bulk(tc.dev, tx_pkts, 64);
        if (nb > 0) {
            uint16_t sent = rte_eth_tx_burst(tc.port.port_id, tc.port.tx_queue_id,
                                              tx_pkts, nb);
            for (uint16_t i = sent; i < nb; i++)
                rte_pktmbuf_free(tx_pkts[i]);
            total_tx += sent;
            g_tx_debug.tx_bulk_pkts += nb;
            g_tx_debug.tx_burst_sent += sent;
            g_tx_debug.tx_burst_dropped += (nb - sent);
        }
        // Also drain any RX that might trigger ACK/window updates
        struct rte_mbuf* rx_pkts[64];
        uint16_t nb_rx = rte_eth_rx_burst(tc.port.port_id, tc.port.rx_queue_id, rx_pkts, 64);
        if (nb_rx > 0) {
            struct rte_mbuf* tcp_pkts[64];
            uint16_t nb_tcp = 0;
            for (uint16_t i = 0; i < nb_rx; i++)
                nb_tcp += classify_rx_pkt(rx_pkts[i], &tcp_pkts[nb_tcp]);
            if (nb_tcp > 0) {
                struct rte_mbuf* rp[64];
                int32_t rc[64];
                uint16_t fed = tle_tcp_rx_bulk(tc.dev, tcp_pkts, rp, rc, nb_tcp);
                // Free rejected packets to prevent mbuf pool exhaustion
                uint16_t rejected = nb_tcp - fed;
                for (uint16_t i = 0; i < rejected; i++)
                    rte_pktmbuf_free(rp[i]);
            }
        }
    }
}

// Receive data from a TLDK TCP stream into a buffer.
// Returns number of bytes received (0 if nothing available), -1 on error.
inline ssize_t tldk_recv(struct tle_stream* s, void* buf, size_t len) {
    struct iovec iov = {};
    iov.iov_base = buf;
    iov.iov_len = len;

    return tle_tcp_stream_readv(s, &iov, 1);
}

// Send a length-prefixed framed message over a TLDK stream.
// For large handshake messages, set flush=true to force immediate TX drain.
// For small data messages, let the main poll loop handle TX naturally.
inline bool send_message(struct tle_stream* s, TldkContext& tc,
                          const crypto::Bytes& payload,
                          bool flush = false) {
    crypto::Bytes frame = proto::frame_message(payload);
    ssize_t n = tldk_send(s, tc, frame.data(), frame.size());
    if (n < 0 || (size_t)n < frame.size()) {
        printf("[TLDK-TX] send_message FAILED: n=%zd frame=%zu\n",
               n, frame.size());
        return false;
    }

    // Only flush for large handshake messages that need immediate delivery
    if (flush)
        flush_tx(tc, 50);

    g_stats.tx_messages.fetch_add(1, std::memory_order_relaxed);
    g_stats.tx_bytes.fetch_add(frame.size(), std::memory_order_relaxed);
    return true;
}

inline bool send_message(struct tle_stream* s, TldkContext& tc,
                          const std::string& payload,
                          bool flush = false) {
    crypto::Bytes b(payload.begin(), payload.end());
    return send_message(s, tc, b, flush);
}

// Try to receive a complete framed message from a TLDK stream.
// Non-blocking: returns false if no complete message yet.
inline bool try_recv_message(struct tle_stream* s,
                              proto::StreamBuffer& sbuf,
                              crypto::Bytes& out) {
    if (sbuf.try_extract(out)) return true;

    uint8_t tmp[65536];
    ssize_t n = tldk_recv(s, tmp, sizeof(tmp));
    if (n > 0) {
        sbuf.append(tmp, (size_t)n);
        g_stats.rx_bytes.fetch_add((size_t)n, std::memory_order_relaxed);
    }
    return sbuf.try_extract(out);
}

// Blocking-ish recv: spin-poll until a complete message arrives or timeout.
inline crypto::Bytes recv_message_blocking(struct tle_stream* s,
                                            TldkContext& tc,
                                            proto::StreamBuffer& sbuf,
                                            double timeout_sec = 0) {
    crypto::Bytes out;
    if (sbuf.try_extract(out)) return out;

    auto start = std::chrono::steady_clock::now();
    auto deadline = std::chrono::steady_clock::now() +
                    std::chrono::duration<double>(
                        timeout_sec > 0 ? timeout_sec : 60.0);
    auto next_diag = start + std::chrono::seconds(2);

    while (!g_stop.load(std::memory_order_relaxed)) {
        // Must poll TLDK to process packets
        tldk_poll(tc);

        uint8_t tmp[65536];
        ssize_t n = tldk_recv(s, tmp, sizeof(tmp));
        if (n > 0) {
            sbuf.append(tmp, (size_t)n);
            g_stats.rx_bytes.fetch_add((size_t)n, std::memory_order_relaxed);
            if (sbuf.try_extract(out)) return out;
        }

        auto now = std::chrono::steady_clock::now();
        if (now >= next_diag) {
            double elapsed = std::chrono::duration<double>(now - start).count();
            printf("[TLDK] waiting for framed message: elapsed=%.1fs buffered=%zu\n",
                   elapsed, sbuf.size());
            print_dpdk_stats(tc.port.port_id);
            next_diag = now + std::chrono::seconds(2);
        }

        if (timeout_sec > 0 && now >= deadline) {
            printf("[TLDK] recv timeout: buffered=%zu\n", sbuf.size());
            print_dpdk_stats(tc.port.port_id);
            break;
        }
    }
    return {};
}

// ═══════════════════════════════════════════════════════════════════════════
//  TCP stream creation helpers
// ═══════════════════════════════════════════════════════════════════════════

inline struct tle_event* alloc_stream_event(struct tle_evq* evq) {
    struct tle_event* ev = tle_event_alloc(evq, nullptr);
    if (ev) {
        // Events start in IDLE; arm to DOWN so tle_event_raise() can move
        // them to UP and queue them for tle_evq_get().
        tle_event_active(ev, TLE_SEV_DOWN);
    }
    return ev;
}

// Create and configure a TLDK TCP listening stream
inline struct tle_stream* create_listen_stream(TldkContext& tc,
                                                const char* bind_ip,
                                                uint16_t port) {
    struct tle_tcp_stream_param prm = {};

    // Local address
    auto* local = (struct sockaddr_in*)&prm.addr.local;
    local->sin_family = AF_INET;
    local->sin_port = htons(port);
    local->sin_addr.s_addr = inet_addr(bind_ip);

    // Remote address (any)
    auto* remote = (struct sockaddr_in*)&prm.addr.remote;
    remote->sin_family = AF_INET;
    remote->sin_port = 0;
    remote->sin_addr.s_addr = INADDR_ANY;

    // Event callbacks
    prm.cfg.err_ev = alloc_stream_event(tc.ereq);
    prm.cfg.recv_ev = alloc_stream_event(tc.rxeq);
    prm.cfg.send_ev = alloc_stream_event(tc.txeq);

    struct tle_stream* s = tle_tcp_stream_open(tc.ctx, &prm);
    if (!s) {
        fprintf(stderr, "[TLDK] tle_tcp_stream_open (listen) failed: "
                        "rte_errno=%d (%s)\n",
                        rte_errno, rte_strerror(rte_errno));
        return nullptr;
    }

    // Put into listen state
    int rc = tle_tcp_stream_listen(s);
    if (rc != 0) {
        fprintf(stderr, "[TLDK] tle_tcp_stream_listen failed: %d\n", rc);
        tle_tcp_stream_close(s);
        return nullptr;
    }

    printf("[TLDK] Listening on %s:%u\n", bind_ip, port);
    return s;
}

// Accept an incoming connection from a listening stream
inline struct tle_stream* accept_stream(TldkContext& tc,
                                         struct tle_stream* listen_s) {
    struct tle_stream* accepted_arr[1] = {nullptr};
    uint16_t n = tle_tcp_stream_accept(listen_s, accepted_arr, 1);
    if (n == 0 || !accepted_arr[0]) return nullptr;

    struct tle_tcp_stream_cfg cfg = {};
    cfg.err_ev = alloc_stream_event(tc.ereq);
    cfg.recv_ev = alloc_stream_event(tc.rxeq);
    cfg.send_ev = alloc_stream_event(tc.txeq);

    struct tle_stream* accepted = accepted_arr[0];
    struct tle_stream* stream_arr[1] = {accepted};
    uint32_t updated = tle_tcp_stream_update_cfg(stream_arr, &cfg, 1);
    if (updated != 1) {
        tle_tcp_stream_close(accepted);
        return nullptr;
    }
    return accepted;
}

// Create a TLDK TCP stream and initiate connect
inline struct tle_stream* create_connect_stream(TldkContext& tc,
                                                 const char* local_ip,
                                                 const char* remote_ip,
                                                 uint16_t remote_port) {
    struct tle_tcp_stream_param prm = {};

    // Local address (ephemeral port)
    auto* local = (struct sockaddr_in*)&prm.addr.local;
    local->sin_family = AF_INET;
    local->sin_port = 0;  // TLDK assigns ephemeral port
    local->sin_addr.s_addr = inet_addr(local_ip);

    // Remote address
    auto* remote = (struct sockaddr_in*)&prm.addr.remote;
    remote->sin_family = AF_INET;
    remote->sin_port = htons(remote_port);
    remote->sin_addr.s_addr = inet_addr(remote_ip);

    prm.cfg.err_ev = alloc_stream_event(tc.ereq);
    prm.cfg.recv_ev = alloc_stream_event(tc.rxeq);
    prm.cfg.send_ev = alloc_stream_event(tc.txeq);

    struct tle_stream* s = tle_tcp_stream_open(tc.ctx, &prm);
    if (!s) {
        fprintf(stderr, "[TLDK] tle_tcp_stream_open (connect) failed: "
                        "rte_errno=%d (%s)\n",
                        rte_errno, rte_strerror(rte_errno));
        return nullptr;
    }

    // Initiate TCP handshake
    int rc = tle_tcp_stream_connect(s,
                                     (const struct sockaddr*)remote);
    if (rc != 0 && rc != -EINPROGRESS) {
        fprintf(stderr, "[TLDK] tle_tcp_stream_connect failed: %d\n", rc);
        tle_tcp_stream_close(s);
        return nullptr;
    }

    printf("[TLDK] Connecting to %s:%u...\n", remote_ip, remote_port);
    return s;
}

// ═══════════════════════════════════════════════════════════════════════════
//  DPDK port statistics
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
        printf("[TLDK] RX classify: raw=%lu tcp=%lu fed=%lu rejected=%lu "
             "dropped_non_tcp=%lu zero_payload=%lu nonzero_payload=%lu "
             "ack_only=%lu data_ack=%lu l4_mismatch=%lu\n",
               (unsigned long)g_rx_debug.raw_packets,
               (unsigned long)g_rx_debug.tcp_packets,
               (unsigned long)g_rx_debug.fed_packets,
               (unsigned long)g_rx_debug.rejected_packets,
             (unsigned long)g_rx_debug.dropped_non_tcp,
             (unsigned long)g_rx_debug.tcp_zero_payload,
             (unsigned long)g_rx_debug.tcp_nonzero_payload,
             (unsigned long)g_rx_debug.tcp_ack_only,
             (unsigned long)g_rx_debug.tcp_with_payload_ack,
             (unsigned long)g_rx_debug.l4_len_mismatch);
        printf("[TLDK] reject_rc: EINVAL=%lu ENOENT=%lu ENODATA=%lu "
               "ENOBUFS=%lu OTHER=%lu\n",
               (unsigned long)g_rx_reject.einval,
               (unsigned long)g_rx_reject.enoent,
               (unsigned long)g_rx_reject.enodata,
               (unsigned long)g_rx_reject.enobufs,
               (unsigned long)g_rx_reject.other);
        printf("[TLDK] TX debug: process_calls=%lu tx_bulk_calls=%lu "
               "tx_bulk_pkts=%lu tx_burst_sent=%lu tx_burst_dropped=%lu\n",
               (unsigned long)g_tx_debug.process_calls,
               (unsigned long)g_tx_debug.tx_bulk_calls,
               (unsigned long)g_tx_debug.tx_bulk_pkts,
               (unsigned long)g_tx_debug.tx_burst_sent,
               (unsigned long)g_tx_debug.tx_burst_dropped);
        printf("[TLDK] ARP debug: rx=%lu replied=%lu dropped=%lu\n",
               (unsigned long)g_arp_debug.rx_arp,
               (unsigned long)g_arp_debug.replied,
               (unsigned long)g_arp_debug.dropped);
    } else {
        printf("[DPDK] rte_eth_stats_get failed\n");
    }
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

    void tick() {
        auto now = std::chrono::steady_clock::now();
        double dt = std::chrono::duration<double>(now - prev_time_).count();
        if (dt < 1.0) return;

        uint64_t rx_messages = g_stats.rx_messages.load(std::memory_order_relaxed);
        uint64_t tx_messages = g_stats.tx_messages.load(std::memory_order_relaxed);
        uint64_t rx_bytes = g_stats.rx_bytes.load(std::memory_order_relaxed);
        uint64_t tx_bytes = g_stats.tx_bytes.load(std::memory_order_relaxed);

        double rx_pps = (rx_messages - prev_rx_) / dt;
        double tx_pps = (tx_messages - prev_tx_) / dt;
        double rx_mbps = (rx_bytes - prev_rx_b_) * 8.0 / (dt * 1e6);
        double tx_mbps = (tx_bytes - prev_tx_b_) * 8.0 / (dt * 1e6);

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

        prev_rx_ = rx_messages;
        prev_tx_ = tx_messages;
        prev_rx_b_ = rx_bytes;
        prev_tx_b_ = tx_bytes;
        prev_time_ = now;
    }

    void close() { f_.close(); }

private:
    std::ofstream f_;
    std::chrono::steady_clock::time_point prev_time_;
    uint64_t prev_rx_ = 0, prev_tx_ = 0;
    uint64_t prev_rx_b_ = 0, prev_tx_b_ = 0;
};

// ═══════════════════════════════════════════════════════════════════════════
//  UDP poll loop — feed packets in/out of the TLDK UDP engine
// ═══════════════════════════════════════════════════════════════════════════

inline void tldk_poll_udp(TldkContext& tc) {
    struct rte_mbuf* rx_pkts[64];
    struct rte_mbuf* tx_pkts[64];

    // ── RX: NIC → DPDK → classify → TLDK UDP ──────────────────────
    uint16_t nb_rx = rte_eth_rx_burst(tc.port.port_id, tc.port.rx_queue_id, rx_pkts, 64);
    if (nb_rx > 0) {
        g_rx_debug.raw_packets += nb_rx;

        struct rte_mbuf* udp_pkts[64];
        uint16_t nb_udp = 0;
        for (uint16_t i = 0; i < nb_rx; i++) {
            if (handle_arp_or_drop(tc, rx_pkts[i])) {
                continue;
            }
            nb_udp += classify_rx_pkt_udp(rx_pkts[i], &udp_pkts[nb_udp]);
        }
        g_rx_debug.tcp_packets += nb_udp;  // reuse counter

        if (nb_udp > 0) {
            struct rte_mbuf* rp[64];
            int32_t rc[64];
            uint16_t fed = tle_udp_rx_bulk(tc.dev, udp_pkts, rp, rc, nb_udp);
            uint16_t rejected = nb_udp - fed;
            g_rx_debug.fed_packets += fed;
            g_rx_debug.rejected_packets += rejected;

            for (uint16_t i = 0; i < rejected; i++) {
                int err = rc[i];
                if (err < 0) err = -err;
                switch (err) {
                    case EINVAL: g_rx_reject.einval++; break;
                    case ENOENT: g_rx_reject.enoent++; break;
                    case ENODATA: g_rx_reject.enodata++; break;
                    case ENOBUFS: g_rx_reject.enobufs++; break;
                    default: g_rx_reject.other++; break;
                }
                rte_pktmbuf_free(rp[i]);
            }
        }
    }

    // No tle_tcp_process() needed for UDP — no timers/retransmissions.

    // ── TX: TLDK UDP → DPDK → NIC ─────────────────────────────────
    uint16_t nb_tx_ready = tle_udp_tx_bulk(tc.dev, tx_pkts, 64);
    g_tx_debug.tx_bulk_calls++;
    g_tx_debug.tx_bulk_pkts += nb_tx_ready;
    if (nb_tx_ready > 0) {
        uint16_t nb_sent = rte_eth_tx_burst(tc.port.port_id, tc.port.tx_queue_id,
                                             tx_pkts, nb_tx_ready);
        g_tx_debug.tx_burst_sent += nb_sent;
        g_tx_debug.tx_burst_dropped += (nb_tx_ready - nb_sent);
        for (uint16_t i = nb_sent; i < nb_tx_ready; i++) {
            rte_pktmbuf_free(tx_pkts[i]);
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════
//  UDP stream creation helpers
// ═══════════════════════════════════════════════════════════════════════════

// Create a TLDK UDP stream bound to a local address.
// Unlike TCP, there is no listen/accept/connect — just open and use.
inline struct tle_stream* create_udp_stream(TldkContext& tc,
                                             const char* local_ip,
                                             uint16_t local_port) {
    struct tle_udp_stream_param prm = {};

    auto* local = (struct sockaddr_in*)&prm.local_addr;
    local->sin_family = AF_INET;
    local->sin_port = htons(local_port);
    local->sin_addr.s_addr = inet_addr(local_ip);

    // Remote = any (connectionless)
    auto* remote = (struct sockaddr_in*)&prm.remote_addr;
    remote->sin_family = AF_INET;
    remote->sin_port = 0;
    remote->sin_addr.s_addr = INADDR_ANY;

    prm.recv_ev = alloc_stream_event(tc.rxeq);
    prm.send_ev = alloc_stream_event(tc.txeq);

    struct tle_stream* s = tle_udp_stream_open(tc.ctx, &prm);
    if (!s) {
        fprintf(stderr, "[TLDK-UDP] tle_udp_stream_open failed: "
                        "rte_errno=%d (%s)\n",
                        rte_errno, rte_strerror(rte_errno));
        return nullptr;
    }

    printf("[TLDK-UDP] Stream opened on %s:%u\n", local_ip, local_port);
    return s;
}

// ═══════════════════════════════════════════════════════════════════════════
//  UDP send/recv helpers
// ═══════════════════════════════════════════════════════════════════════════

// Send a raw buffer as a single UDP datagram via a TLDK UDP stream.
// dst_addr is required (connectionless).  Returns bytes sent or -1.
inline ssize_t tldk_send_udp(struct tle_stream* s, TldkContext& tc,
                              const void* buf, size_t len,
                              const struct sockaddr_in& dst) {
    if (len > UINT16_MAX) {
        printf("[TLDK-UDP-TX] datagram too large for UDP len=%zu\n", len);
        return -1;
    }

    struct rte_mbuf* m = rte_pktmbuf_alloc(tc.port.mbuf_pool);
    if (!m) {
        printf("[TLDK-UDP-TX] mbuf alloc failed len=%zu\n", len);
        return -1;
    }

    uint16_t tailroom = rte_pktmbuf_tailroom(m);
    if (len > tailroom) {
        rte_pktmbuf_free(m);
        printf("[TLDK-UDP-TX] payload exceeds mbuf tailroom len=%zu tailroom=%u\n",
               len, tailroom);
        return -1;
    }

    void* data = rte_pktmbuf_append(m, (uint16_t)len);
    if (!data) {
        rte_pktmbuf_free(m);
        printf("[TLDK-UDP-TX] pktmbuf_append failed len=%zu\n", len);
        return -1;
    }
    std::memcpy(data, buf, len);

    struct rte_mbuf* pkts[1] = {m};
    uint16_t sent = tle_udp_stream_send(s, pkts, 1,
                                         (const struct sockaddr*)&dst);
    if (sent == 0) {
        rte_pktmbuf_free(m);
        return -1;
    }

    g_stats.tx_messages.fetch_add(1, std::memory_order_relaxed);
    g_stats.tx_bytes.fetch_add(len, std::memory_order_relaxed);
    return (ssize_t)len;
}

// Send a Bytes vector as a single UDP datagram.
inline bool send_udp_datagram(struct tle_stream* s, TldkContext& tc,
                               const crypto::Bytes& payload,
                               const struct sockaddr_in& dst) {
    ssize_t n = tldk_send_udp(s, tc, payload.data(), payload.size(), dst);
    return n >= 0 && (size_t)n == payload.size();
}

// Send fragmented data over a TLDK UDP stream.
// Same wire format as udp_linux: [0x01 | msg_id:4 | frag_idx:2 | total:2 | payload].
inline size_t send_fragmented_udp(struct tle_stream* s, TldkContext& tc,
                                   const crypto::Bytes& data,
                                   const struct sockaddr_in& dst,
                                   uint32_t msg_id) {
    size_t total_frags = (data.size() + cfg::MAX_FRAG_PAYLOAD - 1) / cfg::MAX_FRAG_PAYLOAD;
    if (total_frags == 0) total_frags = 1;

    size_t sent = 0;
    for (size_t i = 0; i < total_frags; i++) {
        size_t off = i * cfg::MAX_FRAG_PAYLOAD;
        size_t chunk = std::min(cfg::MAX_FRAG_PAYLOAD, data.size() - off);

        crypto::Bytes frag(cfg::FRAG_HEADER_SIZE + chunk);
        frag[0] = cfg::FRAG_MARKER;
        frag[1] = (uint8_t)((msg_id >> 24) & 0xFF);
        frag[2] = (uint8_t)((msg_id >> 16) & 0xFF);
        frag[3] = (uint8_t)((msg_id >> 8) & 0xFF);
        frag[4] = (uint8_t)(msg_id & 0xFF);
        frag[5] = (uint8_t)(((uint16_t)i >> 8) & 0xFF);
        frag[6] = (uint8_t)((uint16_t)i & 0xFF);
        frag[7] = (uint8_t)(((uint16_t)total_frags >> 8) & 0xFF);
        frag[8] = (uint8_t)((uint16_t)total_frags & 0xFF);
        if (chunk > 0)
            std::memcpy(frag.data() + cfg::FRAG_HEADER_SIZE, data.data() + off, chunk);

        if (send_udp_datagram(s, tc, frag, dst))
            sent++;
    }
    return sent;
}

// Send payload as one UDP datagram when small, or fragment when needed.
inline bool send_udp_message_auto(struct tle_stream* s, TldkContext& tc,
                                   const crypto::Bytes& payload,
                                   const struct sockaddr_in& dst,
                                   uint32_t msg_id) {
    if (payload.size() <= cfg::MAX_FRAG_PAYLOAD)
        return send_udp_datagram(s, tc, payload, dst);

    size_t total_frags = (payload.size() + cfg::MAX_FRAG_PAYLOAD - 1) /
                         cfg::MAX_FRAG_PAYLOAD;
    size_t sent = send_fragmented_udp(s, tc, payload, dst, msg_id);
    return sent == total_frags;
}

// Flush the TLDK UDP TX pipeline (multiple rounds of tx_bulk + burst).
inline void flush_tx_udp(TldkContext& tc, int rounds = 10) {
    for (int r = 0; r < rounds; r++) {
        struct rte_mbuf* tx_pkts[64];
        uint16_t nb = tle_udp_tx_bulk(tc.dev, tx_pkts, 64);
        if (nb > 0) {
            uint16_t sent = rte_eth_tx_burst(tc.port.port_id, tc.port.tx_queue_id,
                                              tx_pkts, nb);
            for (uint16_t i = sent; i < nb; i++)
                rte_pktmbuf_free(tx_pkts[i]);
            g_tx_debug.tx_bulk_pkts += nb;
            g_tx_debug.tx_burst_sent += sent;
            g_tx_debug.tx_burst_dropped += (nb - sent);
        }
        // Also drain RX to process any incoming data
        struct rte_mbuf* rx_pkts[64];
        uint16_t nb_rx = rte_eth_rx_burst(tc.port.port_id, tc.port.rx_queue_id, rx_pkts, 64);
        if (nb_rx > 0) {
            struct rte_mbuf* udp_pkts[64];
            uint16_t nb_udp = 0;
            for (uint16_t i = 0; i < nb_rx; i++)
                nb_udp += classify_rx_pkt_udp(rx_pkts[i], &udp_pkts[nb_udp]);
            if (nb_udp > 0) {
                struct rte_mbuf* rp[64];
                int32_t rc[64];
                uint16_t fed = tle_udp_rx_bulk(tc.dev, udp_pkts, rp, rc, nb_udp);
                uint16_t rejected = nb_udp - fed;
                for (uint16_t i = 0; i < rejected; i++)
                    rte_pktmbuf_free(rp[i]);
            }
        }
    }
}

// Receive UDP datagrams from a TLDK UDP stream.
// Each received mbuf is one complete datagram.
// Extracts payload from each mbuf, fills recv_buf entries.
// Returns number of datagrams received (0 if none available).
struct UdpDatagram {
    crypto::Bytes payload;
    struct sockaddr_in src_addr;
};

inline uint16_t tldk_recv_udp(struct tle_stream* s,
                               UdpDatagram* out, uint16_t max_dgrams) {
    struct rte_mbuf* pkts[64];
    uint16_t max_recv = std::min(max_dgrams, (uint16_t)64);
    uint16_t nb = tle_udp_stream_recv(s, pkts, max_recv);

    for (uint16_t i = 0; i < nb; i++) {
        struct rte_mbuf* m = pkts[i];
        // TLDK positions data_off to the UDP payload start.
        uint8_t* data = rte_pktmbuf_mtod(m, uint8_t*);
        uint32_t data_len = rte_pktmbuf_data_len(m);

        out[i].payload.assign(data, data + data_len);

        // Extract source address from the mbuf's packet headers.
        // The mbuf still contains the full packet; data_off is set to
        // after L2+L3+L4 headers.  We need to walk back to get src IP/port.
        // TLDK leaves the original headers in the mbuf headroom.
        out[i].src_addr = {};
        out[i].src_addr.sin_family = AF_INET;

        // Access raw packet area before data_off for headers
        // TLDK adjusts data_off past headers, so we look at headroom
        if (m->data_off > (uint16_t)(sizeof(struct rte_ether_hdr) +
                                      sizeof(struct rte_ipv4_hdr) +
                                      sizeof(struct rte_udp_hdr))) {
            uint16_t hdr_off = m->data_off -
                               sizeof(struct rte_ether_hdr) -
                               sizeof(struct rte_ipv4_hdr) -
                               sizeof(struct rte_udp_hdr);
            auto* raw = (uint8_t*)m->buf_addr + hdr_off;
            auto* iph = (const struct rte_ipv4_hdr*)(raw + sizeof(struct rte_ether_hdr));
            auto* udph = (const struct rte_udp_hdr*)(raw + sizeof(struct rte_ether_hdr) +
                                                      sizeof(struct rte_ipv4_hdr));
            out[i].src_addr.sin_addr.s_addr = iph->src_addr;
            out[i].src_addr.sin_port = udph->src_port;  // already network byte order
        }

        g_stats.rx_messages.fetch_add(1, std::memory_order_relaxed);
        g_stats.rx_bytes.fetch_add(data_len, std::memory_order_relaxed);
        rte_pktmbuf_free(m);
    }

    return nb;
}

}  // namespace tldk
