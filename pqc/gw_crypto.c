// gw_crypto.c — Step 6 gen-aware encryption gateway
// wire: [pid(8)][crypto_seq(8)][key_gen(4)][tag(16)][ct]
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <endian.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <bpf/bpf.h>
#include <openssl/evp.h>
#define KBG "/sys/fs/bpf/keys_by_gen"
#define AGEN "/sys/fs/bpf/active_gen"
#define GTR "/sys/fs/bpf/gen_transitions"
#define CEV "/sys/fs/bpf/crypto_events"
#define RING 1024
#define MAXTR 16
struct trans { unsigned long long cseq; unsigned int gen; unsigned int _pad; unsigned long long ts; };
struct crec { unsigned long long packet_id,ts_ns; unsigned mode_used,key_gen,ok,present; };
static unsigned long long now_ns(){struct timespec t;clock_gettime(CLOCK_REALTIME,&t);return (unsigned long long)t.tv_sec*1000000000ull+t.tv_nsec;}
#define CSEQ_PATH "/tmp/focal_cseq"
#define CSEQ_PERSIST 256
static unsigned long long cseq_load(void){ FILE*f=fopen(CSEQ_PATH,"rb"); if(!f)return 0; unsigned long long v=0; if(fread(&v,sizeof v,1,f)!=1)v=0; fclose(f); return v; }
static void cseq_save(unsigned long long v){ FILE*f=fopen(CSEQ_PATH,"wb"); if(!f)return; fwrite(&v,sizeof v,1,f); fclose(f); }
int main(int argc,char**argv){
  if(argc<4){fprintf(stderr,"usage: gw_crypto <lport> <dip> <dport>\n");return 1;}
  int lport=atoi(argv[1]); const char*dip=argv[2]; int dport=atoi(argv[3]);
  int kbg=bpf_obj_get(KBG),ag=bpf_obj_get(AGEN),gt=bpf_obj_get(GTR),cev=bpf_obj_get(CEV);
  if(kbg<0||ag<0||gt<0||cev<0){perror("bpf_obj_get (run genctl first + Step5 maps)");return 1;}
  int rs=socket(AF_INET,SOCK_DGRAM,0);
  struct sockaddr_in la={0}; la.sin_family=AF_INET; la.sin_port=htons(lport); la.sin_addr.s_addr=INADDR_ANY;
  if(bind(rs,(void*)&la,sizeof la)){perror("bind");return 1;}
  int ts=socket(AF_INET,SOCK_DGRAM,0);
  struct sockaddr_in da={0}; da.sin_family=AF_INET; da.sin_port=htons(dport); inet_pton(AF_INET,dip,&da.sin_addr);
  unsigned long long cseq=1; unsigned int last_gen=0; int tr_idx=0;
  { unsigned long long stored=cseq_load(); if(stored>=cseq) cseq=stored+2*CSEQ_PERSIST; cseq_save(cseq);
    fprintf(stderr,"[cseq] persisted=%llu -> start cseq=%llu (G7 nonce safety)\n",stored,cseq); }
  unsigned char in[2048],out[2048];
  printf("gw_crypto gen-aware: listen :%d -> %s:%d\n",lport,dip,dport); fflush(stdout);
  for(;;){
    int n=recvfrom(rs,in,sizeof in,0,NULL,NULL);
    if(n<8) continue;
    unsigned long long pidbe; memcpy(&pidbe,in,8); unsigned long long pid=be64toh(pidbe);
    // snapshot active generation ONCE for this packet
    unsigned int z=0,g=0; bpf_map_lookup_elem(ag,&z,&g);
    if(g!=last_gen){
      if(last_gen!=0 && tr_idx<MAXTR){struct trans t={cseq,g,0,now_ns()}; unsigned int k=tr_idx; bpf_map_update_elem(gt,&k,&t,0); tr_idx++; fprintf(stderr,"[transition] active_gen %u->%u at cseq=%llu\n",last_gen,g,cseq);}
      last_gen=g;
    }
    unsigned char key[32]={0}; bpf_map_lookup_elem(kbg,&g,key);
    int nz=0; for(int j=0;j<32;j++)nz|=key[j];
    unsigned int slot=pid%RING;
    if(!nz){ // active gen has no key -> REFUSE, never fall back to plaintext
      struct crec r={pid,now_ns(),0,g,0,1}; bpf_map_update_elem(cev,&slot,&r,0);
      fprintf(stderr,"[refuse] pid=%llu active_gen=%u has no key — dropped\n",pid,g); continue;
    }
    unsigned long long cs=cseq++; unsigned long long csbe=htobe64(cs);
    if(cs%CSEQ_PERSIST==0) cseq_save(cseq);
    unsigned char nonce[12]={0,0,0,2}; memcpy(nonce+4,&csbe,8);
    unsigned int gbe=htonl(g);
    memcpy(out,in,8); memcpy(out+8,&csbe,8); memcpy(out+16,&gbe,4);
    unsigned char*tag=out+20,*ct=out+36;
    EVP_CIPHER_CTX*c=EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(c,EVP_aes_256_gcm(),NULL,NULL,NULL);
    EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_SET_IVLEN,12,NULL);
    EVP_EncryptInit_ex(c,NULL,NULL,key,nonce);
    int l=0; EVP_EncryptUpdate(c,NULL,&l,(unsigned char*)&pidbe,8); // AAD=pid
    int clen=0; EVP_EncryptUpdate(c,ct,&clen,in,n);
    int fl=0; EVP_EncryptFinal_ex(c,ct+clen,&fl); clen+=fl;
    EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_GET_TAG,16,tag);
    EVP_CIPHER_CTX_free(c);
    sendto(ts,out,36+clen,0,(void*)&da,sizeof da);
    struct crec r={pid,now_ns(),2,g,1,1}; bpf_map_update_elem(cev,&slot,&r,0); // mode 2=PQC
  }
}
