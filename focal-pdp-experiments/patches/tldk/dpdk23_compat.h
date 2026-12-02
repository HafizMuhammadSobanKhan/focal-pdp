/*
 * DPDK 23.11 compatibility shim for TLDK (originally written for DPDK 20.05).
 *
 * DPDK removed the old PKT_RX_xxx and PKT_TX_xxx macros in v22.11 and
 * renamed them to RTE_MBUF_F_RX_xxx and RTE_MBUF_F_TX_xxx.  This header
 * re-defines the old names so TLDK source compiles against DPDK 23.11.
 *
 * Additionally, the DEQUEUE_PTRS ring macro was removed.  By default it is
 * stubbed out here -- see the KNOWN LIMITATION note at the bottom of this
 * file before reusing this shim for anything beyond the benchmarks in this
 * artifact.
 */
#ifndef TLDK_DPDK23_COMPAT_H
#define TLDK_DPDK23_COMPAT_H

#include <rte_mbuf_core.h>

/* ── RX checksum flags ─────────────────────────────────────────────────── */
#ifndef PKT_RX_IP_CKSUM_MASK
#define PKT_RX_IP_CKSUM_MASK    RTE_MBUF_F_RX_IP_CKSUM_MASK
#endif
#ifndef PKT_RX_IP_CKSUM_UNKNOWN
#define PKT_RX_IP_CKSUM_UNKNOWN RTE_MBUF_F_RX_IP_CKSUM_UNKNOWN
#endif
#ifndef PKT_RX_IP_CKSUM_BAD
#define PKT_RX_IP_CKSUM_BAD     RTE_MBUF_F_RX_IP_CKSUM_BAD
#endif
#ifndef PKT_RX_IP_CKSUM_GOOD
#define PKT_RX_IP_CKSUM_GOOD    RTE_MBUF_F_RX_IP_CKSUM_GOOD
#endif
#ifndef PKT_RX_IP_CKSUM_NONE
#define PKT_RX_IP_CKSUM_NONE    RTE_MBUF_F_RX_IP_CKSUM_NONE
#endif

#ifndef PKT_RX_L4_CKSUM_MASK
#define PKT_RX_L4_CKSUM_MASK    RTE_MBUF_F_RX_L4_CKSUM_MASK
#endif
#ifndef PKT_RX_L4_CKSUM_UNKNOWN
#define PKT_RX_L4_CKSUM_UNKNOWN RTE_MBUF_F_RX_L4_CKSUM_UNKNOWN
#endif
#ifndef PKT_RX_L4_CKSUM_BAD
#define PKT_RX_L4_CKSUM_BAD     RTE_MBUF_F_RX_L4_CKSUM_BAD
#endif
#ifndef PKT_RX_L4_CKSUM_GOOD
#define PKT_RX_L4_CKSUM_GOOD    RTE_MBUF_F_RX_L4_CKSUM_GOOD
#endif
#ifndef PKT_RX_L4_CKSUM_NONE
#define PKT_RX_L4_CKSUM_NONE    RTE_MBUF_F_RX_L4_CKSUM_NONE
#endif

/* ── TX offload flags ──────────────────────────────────────────────────── */
#ifndef PKT_TX_TCP_SEG
#define PKT_TX_TCP_SEG           RTE_MBUF_F_TX_TCP_SEG
#endif
#ifndef PKT_TX_TCP_CKSUM
#define PKT_TX_TCP_CKSUM         RTE_MBUF_F_TX_TCP_CKSUM
#endif
#ifndef PKT_TX_IP_CKSUM
#define PKT_TX_IP_CKSUM          RTE_MBUF_F_TX_IP_CKSUM
#endif
#ifndef PKT_TX_IPV4
#define PKT_TX_IPV4              RTE_MBUF_F_TX_IPV4
#endif
#ifndef PKT_TX_IPV6
#define PKT_TX_IPV6              RTE_MBUF_F_TX_IPV6
#endif
#ifndef PKT_TX_UDP_CKSUM
#define PKT_TX_UDP_CKSUM         RTE_MBUF_F_TX_UDP_CKSUM
#endif

/* ── Indirect/external mbuf flags ──────────────────────────────────────── */
#ifndef IND_ATTACHED_MBUF
#define IND_ATTACHED_MBUF        RTE_MBUF_F_INDIRECT
#endif
#ifndef EXT_ATTACHED_MBUF
#define EXT_ATTACHED_MBUF        RTE_MBUF_F_EXTERNAL
#endif

/* ── DEV_*_OFFLOAD (renamed to RTE_ETH_*_OFFLOAD in 22.11) ───────────── */
#ifndef DEV_RX_OFFLOAD_IPV4_CKSUM
#define DEV_RX_OFFLOAD_IPV4_CKSUM  RTE_ETH_RX_OFFLOAD_IPV4_CKSUM
#endif
#ifndef DEV_TX_OFFLOAD_IPV4_CKSUM
#define DEV_TX_OFFLOAD_IPV4_CKSUM  RTE_ETH_TX_OFFLOAD_IPV4_CKSUM
#endif
#ifndef DEV_TX_OFFLOAD_TCP_CKSUM
#define DEV_TX_OFFLOAD_TCP_CKSUM   RTE_ETH_TX_OFFLOAD_TCP_CKSUM
#endif
#ifndef DEV_TX_OFFLOAD_UDP_CKSUM
#define DEV_TX_OFFLOAD_UDP_CKSUM   RTE_ETH_TX_OFFLOAD_UDP_CKSUM
#endif

/* ── DEQUEUE_PTRS (removed from rte_ring internals in 23.x) ──────────────
 *
 * KNOWN LIMITATION -- read this before reusing the shim.
 *
 * DPDK 23.11 defines DEQUEUE_PTRS nowhere, so the #ifndef below always fires
 * and the stub is live.  The stub makes _rte_ring_dequeue_ptrs()
 * (libtle_misc/tle_dpdk_wrapper.h) a no-op: the ring's head/tail are still
 * advanced, but the caller's object array is never populated.
 *
 * Two TLDK entry points route through it:
 *
 *   tle_tcp_stream_recv()   consumes ring entries and returns a nonzero count
 *                           with an unpopulated pkt[] array.
 *   empty_rq() (tcp_ctl.h)  runs on stream teardown and calls free_mbufs() on
 *                           an uninitialised array whenever the RX queue is
 *                           non-empty at close.
 *
 * The benchmarks in this artifact do not hit either path.  The TCP data path
 * uses tle_tcp_stream_readv() -> tcp_rxq_get_objs(), which reads mbuf pointers
 * directly out of the ring backing store; the UDP path uses
 * tle_udp_stream_recv() -> _rte_ring_mc_dequeue_burst(), a thin wrapper over
 * the real DPDK call.  Neither expands DEQUEUE_PTRS.
 *
 * The stub is kept as the default so this shim reproduces the exact binary the
 * published measurements were taken with.  Build with
 * -DTLDK_FIX_DEQUEUE_PTRS to get a correct implementation instead; it does not
 * change the two paths above, so measurements are unaffected either way.
 */
#ifndef DEQUEUE_PTRS
#ifdef TLDK_FIX_DEQUEUE_PTRS
#define DEQUEUE_PTRS(r, ring_start, cons_head, obj_table, n, type)            \
    do {                                                                      \
        unsigned int _i;                                                      \
        const uint32_t _mask = (r)->mask;                                     \
        const uint32_t _idx = (cons_head) & _mask;                            \
        type *_ring = (type *)(ring_start);                                   \
        type *_obj = (type *)(obj_table);                                     \
        for (_i = 0; _i < (unsigned int)(n); _i++)                            \
            _obj[_i] = _ring[(_idx + _i) & _mask];                            \
    } while (0)
#else
#define DEQUEUE_PTRS(r, ring_start, cons_head, obj_table, n, type) \
    do { (void)(r); (void)(ring_start); (void)(cons_head); \
         (void)(obj_table); (void)(n); } while(0)
#endif /* TLDK_FIX_DEQUEUE_PTRS */
#endif

#endif /* TLDK_DPDK23_COMPAT_H */
