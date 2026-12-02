#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <endian.h>
#include <arpa/inet.h>
#include <linux/if_link.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <xdp/xsk.h>
#include <bpf/bpf.h>
#include <openssl/evp.h>
#define NUM_FRAMES 64
#define FRAME_SIZE XSK_UMEM__DEFAULT_FRAME_SIZE
static unsigned short csum(void*d,int n){unsigned long s=0;unsigned short*p=d;while(n>1){s+=*p++;n-=2;}if(n)s+=*(unsigned char*)p;s=(s>>16)+(s&0xffff);s+=s>>16;return ~s;}
static int pmac(const char*s,unsigned char*m){return sscanf(s,"%hhx:%hhx:%hhx:%hhx:%hhx:%hhx",&m[0],&m[1],&m[2],&m[3],&m[4],&m[5])==6?0:-1;}
int main(int argc,char**argv){
  const char*ifn=argc>1?argv[1]:"enp2s0f1np1"; int q=argc>2?atoi(argv[2]):0;
  const char*dip=argc>3?argv[3]:"10.10.0.1"; const char*dmac=argc>4?argv[4]:"40:a6:b7:4a:a9:45";
  const char*sip=argc>5?argv[5]:"10.10.0.2"; int N=argc>6?atoi(argv[6]):5;
  unsigned char smac[6],dmc[6]; char mp[128],ms[32];
  snprintf(mp,sizeof mp,"/sys/class/net/%s/address",ifn); FILE*mf=fopen(mp,"r"); fgets(ms,sizeof ms,mf); fclose(mf); pmac(ms,smac); pmac(dmac,dmc);
  unsigned int sipn=inet_addr(sip),dipn=inet_addr(dip);
  unsigned char key[32]; int mfd=bpf_obj_get("/sys/fs/bpf/session_keys");
  if(mfd<0){perror("map");return 1;}
  if(bpf_map_lookup_elem(mfd,&dipn,key)){fprintf(stderr,"no key for %s\n",dip);return 1;}
  void*bufs; size_t bsz=(size_t)NUM_FRAMES*FRAME_SIZE;
  if(posix_memalign(&bufs,getpagesize(),bsz)){perror("memalign");return 1;}
  struct xsk_ring_prod fq,tx; struct xsk_ring_cons cq,rx; struct xsk_umem*umem;
  if(xsk_umem__create(&umem,bufs,bsz,&fq,&cq,NULL)){perror("umem");return 1;}
  struct xsk_socket*xsk; struct xsk_socket_config cfg={.rx_size=XSK_RING_CONS__DEFAULT_NUM_DESCS,.tx_size=XSK_RING_PROD__DEFAULT_NUM_DESCS,.libbpf_flags=0,.xdp_flags=XDP_FLAGS_DRV_MODE,.bind_flags=XDP_USE_NEED_WAKEUP};
  if(xsk_socket__create(&xsk,ifn,q,umem,&rx,&tx,&cfg)){perror("xsk_socket");return 1;}
  int xfd=xsk_socket__fd(xsk); EVP_CIPHER_CTX*c=EVP_CIPHER_CTX_new();
  for(uint64_t seq=1;seq<=(uint64_t)N;seq++){
    unsigned long long addr=((seq-1)%NUM_FRAMES)*FRAME_SIZE;
    unsigned char*fr=xsk_umem__get_data(bufs,addr);
    memcpy(fr,dmc,6); memcpy(fr+6,smac,6); fr[12]=0x08; fr[13]=0x00;
    struct iphdr*ip=(void*)(fr+14); struct udphdr*uh=(void*)(fr+34); unsigned char*pl=fr+42;
    uint64_t sb=htobe64(seq); memcpy(pl,&sb,8); unsigned char*tag=pl+8,*ct=pl+24;
    char msg[64]; int ml=snprintf(msg,sizeof msg,"FOCAL packet %llu",(unsigned long long)seq);
    unsigned char nonce[12]={0,0,0,1}; memcpy(nonce+4,&sb,8); int l,fl;
    EVP_EncryptInit_ex(c,EVP_aes_256_gcm(),NULL,key,nonce);
    EVP_EncryptUpdate(c,NULL,&l,(unsigned char*)&sb,8);
    EVP_EncryptUpdate(c,ct,&l,(unsigned char*)msg,ml); int clen=l;
    EVP_EncryptFinal_ex(c,ct+clen,&fl); clen+=fl;
    EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_GET_TAG,16,tag);
    int plen=24+clen;
    uh->source=htons(6000); uh->dest=htons(6000); uh->len=htons(8+plen); uh->check=0;
    memset(ip,0,20); ip->version=4; ip->ihl=5; ip->ttl=64; ip->protocol=17;
    ip->saddr=sipn; ip->daddr=dipn; ip->tot_len=htons(28+plen); ip->check=csum(ip,20);
    int fl2=42+plen; unsigned int idx;
    while(xsk_ring_prod__reserve(&tx,1,&idx)<1){unsigned int ci;unsigned nc=xsk_ring_cons__peek(&cq,NUM_FRAMES,&ci);if(nc)xsk_ring_cons__release(&cq,nc);}
    struct xdp_desc*d=xsk_ring_prod__tx_desc(&tx,idx); d->addr=addr; d->len=fl2; d->options=0;
    xsk_ring_prod__submit(&tx,1); sendto(xfd,NULL,0,MSG_DONTWAIT,NULL,0);
    unsigned int ci; unsigned nc=xsk_ring_cons__peek(&cq,NUM_FRAMES,&ci); if(nc)xsk_ring_cons__release(&cq,nc);
    printf("TX seq=%llu len=%d\n",(unsigned long long)seq,fl2); usleep(2000);
  }
  sendto(xfd,NULL,0,MSG_DONTWAIT,NULL,0); usleep(20000);
  xsk_socket__delete(xsk); xsk_umem__delete(umem); free(bufs); return 0;
}
