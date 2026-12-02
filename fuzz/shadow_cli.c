#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <arpa/inet.h>
#define ETH_P_IP_ 0x0800
struct __attribute__((packed)) eth_ { uint8_t dst[6], src[6]; uint16_t proto; };
struct __attribute__((packed)) ip_  { uint8_t ver_ihl, tos; uint16_t tot_len, id, frag;
                                       uint8_t ttl, proto; uint16_t csum; uint32_t saddr, daddr; };
enum { XDP_PASS=2 };
static int model(const uint8_t *data, size_t len, int *wrote) {
    *wrote = 0; const uint8_t *end = data + len;
    const struct eth_ *eth = (const void *)data;
    if ((const uint8_t *)(eth + 1) > end) return XDP_PASS;
    if (eth->proto != htons(ETH_P_IP_)) return XDP_PASS;
    const struct ip_ *iph = (const void *)(eth + 1);
    if ((const uint8_t *)(iph + 1) > end) return XDP_PASS;
    if (iph->saddr != inet_addr("10.10.0.1")) return XDP_PASS;
    *wrote = 1; return XDP_PASS;
}
int main(int argc, char **argv) {
    FILE *f = fopen(argv[1], "rb"); if (!f) return 2;
    uint8_t b[2048]; size_t n = fread(b, 1, sizeof(b), f); fclose(f);
    int w, v = model(b, n, &w); printf("%d %d\n", v, w); return 0;
}
