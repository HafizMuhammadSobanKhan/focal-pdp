// TC ingress primitive: set skb priority from a policy map
// SPDX-License-Identifier: GPL-2.0

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 64);
    __type(key, __u32);
    __type(value, __u32);
} dscp_to_queue SEC(".maps");

static __always_inline int parse_ipv4(void *data, void *data_end, struct iphdr **iph)
{
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return 0;
    if (eth->h_proto != __constant_htons(ETH_P_IP))
        return 0;
    *iph = (void *)(eth + 1);
    if ((void *)(*iph + 1) > data_end)
        return 0;
    return 1;
}

SEC("classifier")
int tc_custom_queueing(struct __sk_buff *skb)
{
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    struct iphdr *iph = 0;

    if (!parse_ipv4(data, data_end, &iph))
        return TC_ACT_OK;

    __u32 dscp = (iph->tos >> 2) & 0x3f;
    __u32 *queue = bpf_map_lookup_elem(&dscp_to_queue, &dscp);
    if (queue)
        skb->priority = *queue;

    return TC_ACT_OK;
}

char LICENSE[] SEC("license") = "GPL";
