#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <sys/socket.h>
#include <linux/if_link.h>
#include <xdp/xsk.h>
#include <bpf/bpf.h>

#define NUM_FRAMES 4096
#define FRAME_SIZE XSK_UMEM__DEFAULT_FRAME_SIZE
#define FQ_SIZE    XSK_RING_PROD__DEFAULT_NUM_DESCS
#define RX_BATCH   64

static double now_s(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return t.tv_sec + t.tv_nsec/1e9; }

int main(int argc, char **argv){
    if(argc < 3){ fprintf(stderr,"usage: %s IFACE QUEUE [SECONDS]\n", argv[0]); return 1; }
    const char *ifname = argv[1];
    int queue = atoi(argv[2]);
    double dur = argc>3 ? atof(argv[3]) : 10.0;

    void *bufs=NULL; size_t bufsz=(size_t)NUM_FRAMES*FRAME_SIZE;
    if(posix_memalign(&bufs, getpagesize(), bufsz)){ perror("posix_memalign"); return 1; }

    struct xsk_ring_prod fq; struct xsk_ring_cons cq; struct xsk_umem *umem=NULL;
    int err = xsk_umem__create(&umem, bufs, bufsz, &fq, &cq, NULL);
    if(err){ fprintf(stderr,"umem__create: %s\n", strerror(-err)); return 1; }

    struct xsk_ring_cons rx; struct xsk_ring_prod tx; struct xsk_socket *xsk=NULL;
    struct xsk_socket_config cfg = {
        .rx_size = XSK_RING_CONS__DEFAULT_NUM_DESCS,
        .tx_size = XSK_RING_PROD__DEFAULT_NUM_DESCS,
        .libbpf_flags = 0,
        .xdp_flags = XDP_FLAGS_DRV_MODE,
        .bind_flags = XDP_USE_NEED_WAKEUP,
    };
    err = xsk_socket__create(&xsk, ifname, queue, umem, &rx, &tx, &cfg);
    if(err){ fprintf(stderr,"socket__create(%s q%d): %s\n", ifname, queue, strerror(-err)); return 1; }

    __u32 idx=0;
    unsigned int n = xsk_ring_prod__reserve(&fq, FQ_SIZE, &idx);
    for(unsigned int i=0;i<n;i++) *xsk_ring_prod__fill_addr(&fq, idx++) = i*FRAME_SIZE;
    xsk_ring_prod__submit(&fq, n);

    int xfd = xsk_socket__fd(xsk);
    unsigned long long pkts=0, bytes=0, p_last=0, b_last=0;
    double t0=now_s(), tend=t0+dur, tnext=t0+1.0;
    fprintf(stderr,"AF_XDP RX on %s q%d for %.0fs ...\n", ifname, queue, dur);

    while(now_s() < tend){
        __u32 idx_rx=0, idx_fq=0;
        unsigned int rcvd = xsk_ring_cons__peek(&rx, RX_BATCH, &idx_rx);
        if(!rcvd){
            if(xsk_ring_prod__needs_wakeup(&fq)) recvfrom(xfd,NULL,0,MSG_DONTWAIT,NULL,NULL);
            continue;
        }
        unsigned int r = xsk_ring_prod__reserve(&fq, rcvd, &idx_fq);
        for(unsigned int i=0;i<rcvd;i++){
            const struct xdp_desc *d = xsk_ring_cons__rx_desc(&rx, idx_rx++);
            /* B2 will encrypt xsk_umem__get_data(bufs, d->addr) here */
            pkts++; bytes += d->len;
            if(i<r) *xsk_ring_prod__fill_addr(&fq, idx_fq++) = xsk_umem__extract_addr(d->addr);
        }
        xsk_ring_prod__submit(&fq, r);
        xsk_ring_cons__release(&rx, rcvd);

        double tn=now_s();
        if(tn>=tnext){
            fprintf(stderr,"  %6.3f Mpps  %6.2f Gbps\n",(pkts-p_last)/1e6,(bytes-b_last)*8/1e9);
            p_last=pkts; b_last=bytes; tnext+=1.0;
        }
    }
    double el=now_s()-t0;
    printf("TOTAL: %llu pkts %llu bytes in %.2fs => %.3f Mpps  %.2f Gbps\n",
           pkts,bytes,el,pkts/el/1e6,bytes*8/el/1e9);
    xsk_socket__delete(xsk); xsk_umem__delete(umem); free(bufs);
    return 0;
}
