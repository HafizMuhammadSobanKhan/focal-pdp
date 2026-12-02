#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "crypto_test.skel.h"

static int pr(enum libbpf_print_level l, const char *f, va_list a){ return vfprintf(stderr,f,a); }

int main(void){
    libbpf_set_print(pr);
    struct crypto_test_bpf *skel = crypto_test_bpf__open_and_load();
    if(!skel){ fprintf(stderr,"open_and_load FAILED\n"); return 1; }

    for(int i=0;i<32;i++) skel->bss->g_key[i]=i;   /* key = 00 01 .. 1f */
    strncpy((char*)skel->bss->g_algo,"cbc(aes)",127);
    memset(skel->bss->g_iv,0,16);                   /* iv  = 0           */
    memset(skel->bss->g_src,0,64);                  /* plaintext = 0     */
    memset(skel->bss->g_dst,0,64);

    LIBBPF_OPTS(bpf_test_run_opts, o);
    int err = bpf_prog_test_run_opts(bpf_program__fd(skel->progs.setup), &o);
    printf("setup : err=%d status=%d psz=%d\n", err, skel->bss->status, skel->bss->g_psz);
    if(skel->bss->status!=0){ fprintf(stderr,"ctx_create FAILED (status=%d)\n",skel->bss->status); return 2; }

    unsigned char pkt[64]; memset(pkt,0,sizeof pkt);
    LIBBPF_OPTS(bpf_test_run_opts, x, .data_in=pkt, .data_size_in=sizeof pkt, .repeat=1);
    err = bpf_prog_test_run_opts(bpf_program__fd(skel->progs.doit), &x);
    printf("doit  : err=%d status=%d enc_ret=%d\n", err, skel->bss->status, skel->bss->enc_ret);

    printf("in-kernel ciphertext (g_dst):\n");
    for(int i=0;i<64;i++){ printf("%02x", skel->bss->g_dst[i]); if((i+1)%16==0) printf("\n"); }

    crypto_test_bpf__destroy(skel);
    return 0;
}
