// SPDX-License-Identifier: GPL-2.0
// XDP eBPF program for TRUE kernel-bypass packet capture via AF_XDP
//
// Architecture:
//   - UDP packets matching the configured port → XDP_REDIRECT to AF_XDP (XSKMAP)
//     Packets go DIRECTLY from the NIC to userspace UMEM. No kernel stack.
//   - TCP packets → XDP_PASS (kernel handles PQC handshake normally)
//   - All other traffic → XDP_PASS
//
// The data plane uses UDP after the PQC handshake completes.
// This gives TRUE kernel bypass with zero-copy: NIC DMA → UMEM → Python.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

// ── XSKMAP: AF_XDP socket redirect target ─────────────────────────────────
struct {
    __uint(type, BPF_MAP_TYPE_XSKMAP);
    __uint(max_entries, 64);
    __type(key, __u32);
    __type(value, __u32);
} xsks_map SEC(".maps");

// ── Configuration: [0]=filter_port, [1]=mode (0=server/dst, 1=client/src) ──
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u32);
} xdp_config SEC(".maps");

// ── Per-CPU statistics ────────────────────────────────────────────────────
// [0]=UDP redirected, [1]=TCP passed, [2]=other passed, [3]=redirect failures
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u64);
} xdp_stats SEC(".maps");

static __always_inline void bump_stat(__u32 idx)
{
    __u64 *val = bpf_map_lookup_elem(&xdp_stats, &idx);
    if (val)
        __sync_fetch_and_add(val, 1);
}

SEC("xdp")
int xdp_sock_prog(struct xdp_md *ctx)
{
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    // ── Ethernet ──
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    __u16 eth_proto = bpf_ntohs(eth->h_proto);

    // Handle single VLAN tag
    void *l3_hdr = (void *)(eth + 1);
    if (eth_proto == ETH_P_8021Q) {
        l3_hdr += 4;
        if (l3_hdr + 2 > data_end)
            return XDP_PASS;
        eth_proto = bpf_ntohs(*(__u16 *)(l3_hdr - 2));
    }

    if (eth_proto != ETH_P_IP)
        return XDP_PASS;

    // ── IPv4 ──
    struct iphdr *ip = l3_hdr;
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    // TCP → always pass to kernel (for PQC handshake)
    if (ip->protocol != IPPROTO_UDP) {
        bump_stat(1);
        return XDP_PASS;
    }

    // ── UDP ──
    __u32 ip_hdr_len = ip->ihl * 4;
    if (ip_hdr_len < sizeof(struct iphdr))
        return XDP_PASS;

    struct udphdr *udp = l3_hdr + ip_hdr_len;
    if ((void *)(udp + 1) > data_end)
        return XDP_PASS;

    // ── Port matching ──
    __u32 key = 0;
    __u32 *filter_port = bpf_map_lookup_elem(&xdp_config, &key);
    if (!filter_port)
        return XDP_PASS;

    key = 1;
    __u32 *mode = bpf_map_lookup_elem(&xdp_config, &key);
    if (!mode)
        return XDP_PASS;

    __u16 src_port = bpf_ntohs(udp->source);
    __u16 dst_port = bpf_ntohs(udp->dest);

    int match = 0;
    if (*mode == 0)
        match = (dst_port == (__u16)*filter_port);
    else
        match = (src_port == (__u16)*filter_port);

    if (!match) {
        bump_stat(2);
        return XDP_PASS;
    }

    // ── Redirect matching UDP to AF_XDP socket ──
    // Use the packet's actual RX queue index so RSS can distribute
    // across multiple AF_XDP sockets (one per queue).  If no AF_XDP
    // socket is registered for this queue, the fallback is XDP_PASS.
    int ret = bpf_redirect_map(&xsks_map, ctx->rx_queue_index, XDP_PASS);
    if (ret == XDP_REDIRECT) {
        bump_stat(0);  // success
    } else {
        bump_stat(3);  // redirect failed, will XDP_PASS
    }
    return ret;
}

char _license[] SEC("license") = "GPL";
