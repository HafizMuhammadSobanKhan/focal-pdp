#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#define SA "/sys/fs/bpf/sess_active"
#define SK "/sys/fs/bpf/sess_keys"
struct skey { unsigned sess, gen; };
static void hkdf(unsigned char*o,const unsigned char*ss,const char*info){
  EVP_KDF*k=EVP_KDF_fetch(NULL,"HKDF",NULL);EVP_KDF_CTX*c=EVP_KDF_CTX_new(k);
  OSSL_PARAM p[4];int i=0;
  p[i++]=OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,"SHA256",0);
  p[i++]=OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,(void*)ss,32);
  p[i++]=OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,(void*)info,strlen(info));
  p[i++]=OSSL_PARAM_construct_end();
  EVP_KDF_derive(c,o,32,p);EVP_KDF_CTX_free(c);EVP_KDF_free(k);
}
static int openpin(const char*p,int t,int ks,int vs,int n){
  int fd=bpf_obj_get(p); if(fd>=0)return fd;
  fd=bpf_map_create(t,NULL,ks,vs,n,NULL);
  if(fd<0){fprintf(stderr,"create %s: %s\n",p,strerror(errno));return -1;}
  if(bpf_obj_pin(fd,p)){fprintf(stderr,"pin %s: %s\n",p,strerror(errno));return -1;}
  return fd;
}
static unsigned ip2u(const char*s){ struct in_addr a; inet_pton(AF_INET,s,&a); return a.s_addr; }
static void u2ip(unsigned v,char*b){ struct in_addr a; a.s_addr=v; inet_ntop(AF_INET,&a,b,16); }
int main(int argc,char**argv){
  int sa=openpin(SA,BPF_MAP_TYPE_HASH,4,4,256), sk=openpin(SK,BPF_MAP_TYPE_HASH,8,32,1024);
  if(sa<0||sk<0)return 1;
  if(argc>=4 && !strcmp(argv[1],"install")){
    unsigned sess=ip2u(argv[2]), g=atoi(argv[3]); unsigned char ss[32],key[32];
    FILE*f=fopen("/tmp/focal_sess.key","rb"); if(!f||fread(ss,1,32,f)!=32){fprintf(stderr,"no session key\n");return 1;} fclose(f);
    char info[48]; snprintf(info,sizeof info,"FOCAL sess %s gen %u",argv[2],g); hkdf(key,ss,info);
    struct skey k={sess,g}; if(bpf_map_update_elem(sk,&k,key,0)){perror("update");return 1;}
    printf("installed session %s gen %u\n",argv[2],g); return 0;
  }
  if(argc>=4 && !strcmp(argv[1],"activate")){
    unsigned sess=ip2u(argv[2]), g=atoi(argv[3]); struct skey k={sess,g}; unsigned char key[32];
    if(bpf_map_lookup_elem(sk,&k,key)){fprintf(stderr,"refuse: session %s gen %u not installed\n",argv[2],g);return 2;}
    if(bpf_map_update_elem(sa,&sess,&g,0)){perror("update");return 1;}
    printf("session %s ACTIVE gen = %u\n",argv[2],g); return 0;
  }
  if(argc>=2 && !strcmp(argv[1],"show")){
    unsigned cur,nxt; int have=0; char ip[16];
    printf("per-session applied state:\n");
    while(bpf_map_get_next_key(sa, have?&cur:NULL, &nxt)==0){ unsigned g=0; bpf_map_lookup_elem(sa,&nxt,&g); u2ip(nxt,ip); printf("  session %-13s active_gen = %u\n",ip,g); cur=nxt; have=1; }
    if(!have) printf("  (no sessions)\n");
    return 0;
  }
  fprintf(stderr,"usage: sessctl install <sess_ip> <gen> | activate <sess_ip> <gen> | show\n"); return 1;
}
