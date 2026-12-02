#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "crypto_test.skel.h"
static int quiet(enum libbpf_print_level l,const char*f,va_list a){return 0;}
int main(void){
    libbpf_set_print(quiet);
    const char *algos[] = {"ctr(aes)","cbc(aes)","ecb(aes)","gcm(aes)","xts(aes)"};
    struct crypto_test_bpf *s = crypto_test_bpf__open_and_load();
    if(!s){ fprintf(stderr,"load failed\n"); return 1; }
    for(int i=0;i<32;i++) s->bss->g_key[i]=i;
    LIBBPF_OPTS(bpf_test_run_opts,o);
    for(unsigned i=0;i<sizeof(algos)/sizeof(*algos);i++){
        memset(s->bss->g_algo,0,128);
        strncpy((char*)s->bss->g_algo, algos[i], 127);
        s->bss->status=99999;
        bpf_prog_test_run_opts(bpf_program__fd(s->progs.setup), &o);
        printf("  %-10s -> result = %d  %s\n", algos[i], s->bss->status,
               s->bss->status==0 ? "OK (cipher created!)" : "");
    }
    crypto_test_bpf__destroy(s);
    return 0;
}
