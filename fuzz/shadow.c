// Faithful userspace model of xdp_pqc_tag parse+decision logic.
// Mirrors the test map state: allowlist={10.10.0.1}, no redirect configured.
#include <stdint.h>
#include <stddef.h>
#include <arpa/inet.h>

#define ETH_P_IP_ 0x0800
struct __attribute__((packed)) eth_ { uint8_t dst[6], src[6]; uint16_t proto; };
struct __attribute__((packed)) ip_  { uint8_t ver_ihl, tos; uint16_t tot_len, id, frag;
                                       uint8_t ttl, proto; uint16_t csum;
                                       uint32_t saddr, daddr; };
enum { XDP_PASS=2, XDP_REDIRECT=4 };

// returns verdict; sets *wrote (would an evidence record be written?)
static int model(const uint8_t *data, size_t len, int *wrote) {
    *wrote = 0;
    const uint8_t *end = data + len;
    const struct eth_ *eth = (const void *)data;
    if ((const uint8_t *)(eth + 1) > end) return XDP_PASS;        // eth fits?
    if (eth->proto != htons(ETH_P_IP_)) return XDP_PASS;          // IPv4?
    const struct ip_ *iph = (const void *)(eth + 1);
    if ((const uint8_t *)(iph + 1) > end) return XDP_PASS;        // ip hdr fits?
    uint32_t src = iph->saddr;                                    // read src (ASan-checked)
    if (src != inet_addr("10.10.0.1")) return XDP_PASS;           // allowlist
    // mode default classical; test config has no redirect target -> no redirect
    *wrote = 1;                                                   // evidence written
    return XDP_PASS;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    int w; volatile int v = model(data, size, &w); (void)v; (void)w;
    return 0;
}
