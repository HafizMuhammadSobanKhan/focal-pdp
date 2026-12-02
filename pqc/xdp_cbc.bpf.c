// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#ifndef __kptr
#define __kptr __attribute__((btf_type_tag("kptr")))
#endif
char _license[] SEC("license") = "GPL";

extern struct bpf_crypto_ctx *bpf_crypto_ctx_create(const struct bpf_crypto_params *p, __u32 sz, int *err) __ksym;
extern void bpf_crypto_ctx_release(struct bpf_crypto_ctx *ctx) __ksym;
extern int  bpf_crypto_encrypt(struct bpf_crypto_ctx *ctx, const struct bpf_dynptr *src,
                               const struct bpf_dynptr *dst, const struct bpf_dynptr *iv) __ksym;
extern int  bpf_dynptr_from_xdp(struct xdp_md *x, __u64 flags, struct bpf_dynptr *ptr) __ksym;
extern int  bpf_dynptr_adjust(const struct bpf_dynptr *p, __u32 start, __u32 end) __ksym;
/* bpf_dynptr_from_mem and bpf_kptr_xchg come from bpf_helper_defs.h */

struct crypto_ctx { struct bpf_crypto_ctx __kptr *ctx; };
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries,1);
         __type(key,__u32); __type(value, struct crypto_ctx); } ctx_map SEC(".maps");

__u8 g_key[32] = {};
int  setup_status = 0;
int  enc_ret = 0;
__u8 g_iv[16] = {};

SEC("syscall")
int setup(void *a){
    struct bpf_crypto_params p = { .type="skcipher", .key_len=32 };
    __builtin_memcpy(p.algo, "cbc(aes)", 9);
    __builtin_memcpy(p.key, g_key, 32);
    int err=0; __u32 z=0;
    struct bpf_crypto_ctx *c = bpf_crypto_ctx_create(&p, sizeof(p), &err);
    if(!c){ setup_status = err?err:-1; return 0; }
    struct crypto_ctx *v = bpf_map_lookup_elem(&ctx_map,&z);
    if(!v){ bpf_crypto_ctx_release(c); setup_status=-2; return 0; }
    struct bpf_crypto_ctx *old = bpf_kptr_xchg(&v->ctx, c);
    if(old) bpf_crypto_ctx_release(old);
    setup_status=0; return 0;
}

#define HDR 42
SEC("xdp")
int xdp_cbc(struct xdp_md *xdp){
    __u32 z=0;
    struct crypto_ctx *v = bpf_map_lookup_elem(&ctx_map,&z);
    if(!v) return XDP_PASS;
    struct bpf_crypto_ctx *c = v->ctx;
    if(!c) return XDP_PASS;

    __u32 len = xdp->data_end - xdp->data;
    if(len <= HDR + 16) return XDP_PASS;
    __u32 enc = ((len - HDR) / 16) * 16;     /* CBC needs a multiple of 16 */
    if(enc == 0) return XDP_PASS;

    struct bpf_dynptr psrc, pdst, piv;
    if(bpf_dynptr_from_xdp(xdp, 0, &psrc)) return XDP_PASS;
    if(bpf_dynptr_from_xdp(xdp, 0, &pdst)) return XDP_PASS;
    if(bpf_dynptr_adjust(&psrc, HDR, HDR+enc)) return XDP_PASS;
    if(bpf_dynptr_adjust(&pdst, HDR, HDR+enc)) return XDP_PASS;
    bpf_dynptr_from_mem(g_iv, sizeof(g_iv), 0, &piv);
    enc_ret = bpf_crypto_encrypt(c, &psrc, &pdst, &piv);
    return XDP_PASS;
}
