// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#ifndef __kptr
#define __kptr __attribute__((btf_type_tag("kptr")))
#endif

char _license[] SEC("license") = "GPL";

/* kfunc declarations */
extern struct bpf_crypto_ctx *bpf_crypto_ctx_create(const struct bpf_crypto_params *p,
                                                    __u32 p__sz, int *err) __ksym;
extern void bpf_crypto_ctx_release(struct bpf_crypto_ctx *ctx) __ksym;
extern int  bpf_crypto_encrypt(struct bpf_crypto_ctx *ctx, const struct bpf_dynptr *src,
                               const struct bpf_dynptr *dst, const struct bpf_dynptr *iv) __ksym;
/* bpf_dynptr_from_mem is a helper, prototyped via bpf_helpers.h */

struct crypto_ctx { struct bpf_crypto_ctx __kptr *ctx; };

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct crypto_ctx);
} ctx_map SEC(".maps");

/* globals shared with the userspace loader */
int   status  = 0;
int   enc_ret = 0;
int   g_psz   = 0;
char  g_algo[128] = {};
__u8  g_key[32] = {};
__u8  g_iv[16]  = {};
__u8  g_src[64] = {};
__u8  g_dst[64] = {};

SEC("syscall")
int setup(void *args)
{
    struct bpf_crypto_params params = {
        .type    = "skcipher",
        .key_len = 32,
    };
    __builtin_memcpy(params.algo, g_algo, sizeof(params.algo));
    g_psz = (int)sizeof(params);
    __builtin_memcpy(params.key, g_key, 32);

    int err = 0; __u32 zero = 0;
    struct bpf_crypto_ctx *cctx = bpf_crypto_ctx_create(&params, sizeof(params), &err);
    if (!cctx) { status = err ? err : -1; return 0; }

    struct crypto_ctx *v = bpf_map_lookup_elem(&ctx_map, &zero);
    if (!v) { bpf_crypto_ctx_release(cctx); status = -2; return 0; }

    struct bpf_crypto_ctx *old = bpf_kptr_xchg(&v->ctx, cctx);
    if (old) bpf_crypto_ctx_release(old);
    status = 0;
    return 0;
}

SEC("xdp")
int doit(struct xdp_md *ctx)
{
    __u32 zero = 0;
    struct crypto_ctx *v = bpf_map_lookup_elem(&ctx_map, &zero);
    if (!v)      { status = -10; return XDP_PASS; }
    struct bpf_crypto_ctx *cctx = v->ctx;
    if (!cctx)   { status = -11; return XDP_PASS; }

    struct bpf_dynptr psrc, pdst, piv;
    bpf_dynptr_from_mem(g_src, sizeof(g_src), 0, &psrc);
    bpf_dynptr_from_mem(g_dst, sizeof(g_dst), 0, &pdst);
    bpf_dynptr_from_mem(g_iv,  sizeof(g_iv),  0, &piv);

    enc_ret = bpf_crypto_encrypt(cctx, &psrc, &pdst, &piv);
    status  = 100;   /* reached end */
    return XDP_PASS;
}
