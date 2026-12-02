#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <sys/socket.h>
#include <linux/if_link.h>
#include <arpa/inet.h>
#include <xdp/xsk.h>
#include <bpf/bpf.h>
#include <openssl/evp.h>

#define NUM_FRAMES 4096
#define FRAME_SIZE XSK_UMEM__DEFAULT_FRAME_SIZE
#define FQ_SIZE    XSK_RING_PROD__DEFAULT_NUM_DESCS
#define RX_BATCH   64
#define HDR_OFF    42            /* eth14 + ip20 + udp8 */

static double now_ns(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return t.tv_sec*1e9 + t.tv_nsec; }

int main(int argc, char **argv){
    if(argc < 3){ fprintf(stderr,"usage: %s IFACE QUEUE [SECONDS]\n", argv[0]); return 1; }
    const char *ifname=argv[1]; int queue=atoi(argv[2]); double dur=argc>3?atof(argv[3]):10.0;

    /* session key: prefer the PQC map, else a fixed demo key */
    unsigned char key[32]; for(int i=0;i<32;i++) key[i]=i;
    const char *ksrc="fixed demo key";
    int mfd=bpf_obj_get("/sys/fs/bpf/session_keys");
    if(mfd>=0){ __u32 ip=inet_addr("10.10.0.1"); unsigned char k[32];
        if(bpf_map_lookup_elem(mfd,&ip,k)==0){ memcpy(key,k,32); ksrc="PQC-derived key from session_keys map"; } }
    fprintf(stderr,"key source: %s\n", ksrc);

    EVP_CIPHER_CTX *cc=EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(cc,EVP_aes_256_gcm(),NULL,key,NULL);
    unsigned char iv[12]={0}, tag[16]; unsigned long long ivctr=0;

    void *bufs=NULL; size_t bufsz=(size_t)NUM_FRAMES*FRAME_SIZE;
    if(posix_memalign(&bufs,getpagesize(),bufsz)){ perror("posix_memalign"); return 1; }
    struct xsk_ring_prod fq; struct xsk_ring_cons cq; struct xsk_umem *umem=NULL;
    int err=xsk_umem__create(&umem,bufs,bufsz,&fq,&cq,NULL);
    if(err){ fprintf(stderr,"umem__create: %s\n",strerror(-err)); return 1; }
    struct xsk_ring_cons rx; struct xsk_ring_prod tx; struct xsk_socket *xsk=NULL;
    struct xsk_socket_config cfg={ .rx_size=XSK_RING_CONS__DEFAULT_NUM_DESCS,
        .tx_size=XSK_RING_PROD__DEFAULT_NUM_DESCS, .libbpf_flags=0,
        .xdp_flags=XDP_FLAGS_DRV_MODE, .bind_flags=XDP_USE_NEED_WAKEUP };
    err=xsk_socket__create(&xsk,ifname,queue,umem,&rx,&tx,&cfg);
    if(err){ fprintf(stderr,"socket__create: %s\n",strerror(-err)); return 1; }
    __u32 idx=0; unsigned int n=xsk_ring_prod__reserve(&fq,FQ_SIZE,&idx);
    for(unsigned int i=0;i<n;i++) *xsk_ring_prod__fill_addr(&fq,idx++)=i*FRAME_SIZE;
    xsk_ring_prod__submit(&fq,n);
    int xfd=xsk_socket__fd(xsk);

    unsigned long long pkts=0,bytes=0,cpkts=0; double crypto_ns=0;
    double t0=now_ns()/1e9, tend=t0+dur;
    fprintf(stderr,"AF_XDP RX+AES-256-GCM on %s q%d for %.0fs ...\n",ifname,queue,dur);

    while(now_ns()/1e9 < tend){
        __u32 idx_rx=0, idx_fq=0;
        unsigned int rcvd=xsk_ring_cons__peek(&rx,RX_BATCH,&idx_rx);
        if(!rcvd){ if(xsk_ring_prod__needs_wakeup(&fq)) recvfrom(xfd,NULL,0,MSG_DONTWAIT,NULL,NULL); continue; }
        unsigned int r=xsk_ring_prod__reserve(&fq,rcvd,&idx_fq);
        double c0=now_ns();
        for(unsigned int i=0;i<rcvd;i++){
            const struct xdp_desc *d=xsk_ring_cons__rx_desc(&rx,idx_rx++);
            __u64 addr=d->addr; __u32 len=d->len;
            if(len>HDR_OFF){
                unsigned char *p=xsk_umem__get_data(bufs,addr);
                int pl=len-HDR_OFF,l,fl;
                memcpy(iv,&ivctr,8); ivctr++;
                EVP_EncryptInit_ex(cc,NULL,NULL,NULL,iv);
                EVP_EncryptUpdate(cc,p+HDR_OFF,&l,p+HDR_OFF,pl);
                EVP_EncryptFinal_ex(cc,p+HDR_OFF+l,&fl);
                EVP_CIPHER_CTX_ctrl(cc,EVP_CTRL_GCM_GET_TAG,16,tag);
                cpkts++;
            }
            pkts++; bytes+=len;
            if(i<r) *xsk_ring_prod__fill_addr(&fq,idx_fq++)=xsk_umem__extract_addr(addr);
        }
        crypto_ns+=now_ns()-c0;
        xsk_ring_prod__submit(&fq,r);
        xsk_ring_cons__release(&rx,rcvd);
    }
    double el=now_ns()/1e9 - t0;
    printf("TOTAL    : %llu pkts %llu bytes in %.2fs => %.3f Mpps  %.2f Gbps\n",
           pkts,bytes,el,pkts/el/1e6,bytes*8/el/1e9);
    printf("ENCRYPTED: %llu pkts, fast-path cost %.0f ns/pkt (encrypt + loop bookkeeping)\n",
           cpkts, cpkts? crypto_ns/cpkts : 0.0);
    xsk_socket__delete(xsk); xsk_umem__delete(umem); free(bufs);
    return 0;
}
