#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <net/if.h>
#include <linux/if_link.h>
#include <linux/bpf.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "xdp_cbc.skel.h"
static volatile int stop=0;
static void onint(int s){ stop=1; }
int main(int argc,char**argv){
    if(argc<2){ fprintf(stderr,"usage: %s IFACE [SECONDS]\n",argv[0]); return 1; }
    unsigned ifindex = if_nametoindex(argv[1]);
    if(!ifindex){ perror("if_nametoindex"); return 1; }
    int secs = argc>2?atoi(argv[2]):20;

    struct xdp_cbc_bpf *s = xdp_cbc_bpf__open_and_load();
    if(!s){ fprintf(stderr,"load failed\n"); return 1; }
    for(int i=0;i<32;i++) s->bss->g_key[i]=i;

    LIBBPF_OPTS(bpf_test_run_opts,o);
    bpf_prog_test_run_opts(bpf_program__fd(s->progs.setup),&o);
    if(s->bss->setup_status){ fprintf(stderr,"setup failed %d\n",s->bss->setup_status); return 2; }

    int statsfd = bpf_enable_stats(BPF_STATS_RUN_TIME);
    if(statsfd<0) fprintf(stderr,"warn: enable_stats %d (try: sudo sysctl -w kernel.bpf_stats_enabled=1)\n",statsfd);

    int pfd = bpf_program__fd(s->progs.xdp_cbc);
    int err = bpf_xdp_attach(ifindex, pfd, XDP_FLAGS_DRV_MODE, NULL);
    if(err){ fprintf(stderr,"xdp attach: %s\n", strerror(-err)); return 3; }
    printf("xdp_cbc attached to %s for %ds — start the flood now.\n", argv[1], secs);

    struct bpf_prog_info info; __u32 ilen=sizeof info; memset(&info,0,sizeof info);
    bpf_prog_get_info_by_fd(pfd,&info,&ilen);
    unsigned long long c0=info.run_cnt, t0=info.run_time_ns;

    signal(SIGINT,onint); signal(SIGTERM,onint);
    for(int i=0;i<secs && !stop;i++) sleep(1);

    memset(&info,0,sizeof info); ilen=sizeof info;
    bpf_prog_get_info_by_fd(pfd,&info,&ilen);
    unsigned long long c1=info.run_cnt, t1=info.run_time_ns;

    bpf_xdp_detach(ifindex, XDP_FLAGS_DRV_MODE, NULL);
    unsigned long long dc=c1-c0, dt=t1-t0;
    printf("packets=%llu  total_ns=%llu  => %.1f ns/packet (in-kernel AES-256-CBC in XDP)\n",
           dc, dt, dc?(double)dt/dc:0.0);
    if(statsfd>=0) close(statsfd);
    xdp_cbc_bpf__destroy(s);
    return 0;
}
