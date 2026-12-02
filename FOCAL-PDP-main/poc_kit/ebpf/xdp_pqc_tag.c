// XDP primitive: allowlist + crypto-mode routing + flow timestamp
//   + Level-1 verification evidence (execution record per flow)
// SPDX-License-Identifier: GPL-2.0

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>

// --- Verification evidence record (what the primitive did, per flow) ---
struct evidence_rec {
    __u64 flow_key;   // (src_ip << 32) | dst_ip
    __u64 ts_ns;      // time the decision was made
    __u64 seq;        // monotonic sequence number (enables gap/tamper detection)
    __u32 src_ip;     // source IPv4 (network order)
    __u32 mode;       // crypto mode decided: 0=classical 1=hybrid 2=pqc
    __u32 verdict;    // 0=pass 1=drop 2=redirect
    __u32 prim_id;    // primitive id (xdp_pqc_tag = 1)
    __u64 commit;     // seqlock: == seq when record fully written
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, __u64);
} allowlist SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, __u32);
} mode_by_src SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 3);
    __type(key, __u32);
    __type(value, __u32);
} mode_to_ifindex SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);
    __type(value, __u64);
} flow_ts SEC(".maps");

// Evidence ring: one record per sequence slot (seq % EV_RING)
#define EV_RING 1024
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, EV_RING);
    __type(key, __u32);
    __type(value, struct evidence_rec);
} evidence SEC(".maps");

// Global monotonic sequence counter (single entry)
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} evidence_seq SEC(".maps");

struct class_rec {
    __u64 session_id;
    __u64 packet_id;
    __u64 ts_ns;
    __u32 mode;
    __u32 policy_version;
    __u32 key_gen;
    __u32 present;
};
#define CLASS_RING 1024
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, CLASS_RING);
    __type(key, __u32);
    __type(value, struct class_rec);
} class_events SEC(".maps");

// --- G2': atomic versioned policy (allowlist+mode+routing in ONE struct, one selector) ---
struct pol_key { __u32 ver; __u32 src; };
struct pol_val { __u32 allow; __u32 mode; __u32 ifindex; };
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct pol_key);
    __type(value, struct pol_val);
} pol SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} active_pol SEC(".maps");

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

#define MODE_CLASSICAL 0
#define MODE_HYBRID 1
#define MODE_PQC 2

SEC("xdp")
int xdp_pqc_tag(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct iphdr *iph = 0;

    if (!parse_ipv4(data, data_end, &iph))
        return XDP_PASS;

    __u32 src = iph->saddr;

    // --- G2': read active policy version ONCE, then the whole policy in one lookup ---
    __u32 polz = 0, ver = 0;
    __u32 *verp = bpf_map_lookup_elem(&active_pol, &polz);
    if (verp)
        ver = *verp;
    struct pol_key pk = { .ver = ver, .src = src };
    struct pol_val *pvp = bpf_map_lookup_elem(&pol, &pk);

    __u32 allowed = 0, mode = MODE_CLASSICAL, ifx = 0;
    if (pvp) {                       // atomic versioned policy
        allowed = pvp->allow;
        mode    = pvp->mode;
        ifx     = pvp->ifindex;
    } else {                         // legacy fallback (pre-G2' maps)
        __u64 *ok = bpf_map_lookup_elem(&allowlist, &src);
        allowed = ok ? 1 : 0;
        __u32 *mv = bpf_map_lookup_elem(&mode_by_src, &src);
        if (mv) mode = *mv;
        __u32 *ix = bpf_map_lookup_elem(&mode_to_ifindex, &mode);
        ifx = ix ? *ix : 0;
    }
    if (!allowed)
        return XDP_PASS;
    if (mode > MODE_PQC)
        mode = MODE_CLASSICAL;
    if (ifx != 0)
        return bpf_redirect(ifx, 0);

    // Store first-seen timestamp per flow key (src|dst)
    __u64 key = ((__u64)iph->saddr << 32) | iph->daddr;
    __u64 now = bpf_ktime_get_ns();
    bpf_map_update_elem(&flow_ts, &key, &now, BPF_ANY);

    // --- cross-stage: per-packet classification event keyed by app packet_id ---
    if (iph->protocol == IPPROTO_UDP) {
        struct udphdr *uh = (void *)(iph + 1);
        if ((void *)(uh + 1) <= data_end) {
            __u8 *pl = (__u8 *)(uh + 1);
            if (pl + 8 <= (__u8 *)data_end) {
                __u64 pid = ((__u64)pl[0]<<56)|((__u64)pl[1]<<48)|((__u64)pl[2]<<40)|((__u64)pl[3]<<32)|((__u64)pl[4]<<24)|((__u64)pl[5]<<16)|((__u64)pl[6]<<8)|((__u64)pl[7]);
                __u32 cslot = (__u32)(pid % CLASS_RING);
                struct class_rec cr = {};
                cr.session_id = key; cr.packet_id = pid; cr.ts_ns = now;
                cr.mode = mode; cr.policy_version = ver; cr.key_gen = 1; cr.present = 1;
                bpf_map_update_elem(&class_events, &cslot, &cr, BPF_ANY);
            }
        }
    }

    // --- Level-1 verification evidence: record this execution ---
    __u32 zero = 0;
    __u64 seq = 0;
    __u64 *seqp = bpf_map_lookup_elem(&evidence_seq, &zero);
    if (seqp)
        seq = __sync_fetch_and_add(seqp, 1);

    struct evidence_rec rec = {};
    rec.flow_key = key;
    rec.ts_ns    = now;
    rec.seq      = seq;
    rec.src_ip   = iph->saddr;
    rec.mode     = mode;
    rec.verdict  = 0;   // XDP_PASS
    rec.prim_id  = 1;   // xdp_pqc_tag
    rec.commit   = seq; // written last: marks the record complete
    __u32 slot = (__u32)(seq % EV_RING);
    bpf_map_update_elem(&evidence, &slot, &rec, BPF_ANY);
    // --- end evidence ---

    return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
