#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "xdp_cbc.skel.h"
static int pr(enum libbpf_print_level l,const char*f,va_list a){return vfprintf(stderr,f,a);}
int main(void){
    libbpf_set_print(pr);
    struct xdp_cbc_bpf *s = xdp_cbc_bpf__open_and_load();
    if(!s){ fprintf(stderr,"load failed\n"); return 1; }
    for(int i=0;i<32;i++) s->bss->g_key[i]=i;

    LIBBPF_OPTS(bpf_test_run_opts,o);
    bpf_prog_test_run_opts(bpf_program__fd(s->progs.setup), &o);
    printf("setup_status=%d\n", s->bss->setup_status);
    if(s->bss->setup_status) return 2;

    unsigned char pkt[1400], out[2048];
    memset(pkt,0,42);
    memset(pkt+42,0xAB,sizeof(pkt)-42);
    memset(out,0,sizeof out);
    LIBBPF_OPTS(bpf_test_run_opts,x,.data_in=pkt,.data_size_in=sizeof pkt,
                .data_out=out,.data_size_out=sizeof out,.repeat=1);
    int err=bpf_prog_test_run_opts(bpf_program__fd(s->progs.xdp_cbc), &x);
    printf("xdp_cbc: err=%d retval=%u enc_ret=%d out_size=%u\n",
           err, x.retval, s->bss->enc_ret, x.data_size_out);
    printf("payload IN  [42..58]: "); for(int i=42;i<58;i++) printf("%02x",pkt[i]); printf("\n");
    printf("payload OUT [42..58]: "); for(int i=42;i<58;i++) printf("%02x",out[i]); printf("\n");
    printf("tail    OUT [1384..]: "); for(int i=1384;i<1400;i++) printf("%02x",out[i]); printf("  (last 14 stay AB)\n");
    xdp_cbc_bpf__destroy(s);
    return 0;
}
