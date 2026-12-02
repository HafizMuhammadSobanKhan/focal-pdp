// genctl.c — Step 6 key-generation control plane
// maps: keys_by_gen(ARRAY u32->32B), active_gen(ARRAY 1xu32), gen_transitions(ARRAY 16xtrans)
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#define KBG "/sys/fs/bpf/keys_by_gen"
#define AGEN "/sys/fs/bpf/active_gen"
#define GTR "/sys/fs/bpf/gen_transitions"
#define MAXGEN 8
#define MAXTR 16
struct trans { unsigned long long cseq; unsigned int gen; unsigned int _pad; unsigned long long ts; };
static void hkdf(unsigned char*out,const unsigned char*ss,const char*info){
  EVP_KDF*k=EVP_KDF_fetch(NULL,"HKDF",NULL);EVP_KDF_CTX*c=EVP_KDF_CTX_new(k);
  OSSL_PARAM p[4];int i=0;
  p[i++]=OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,"SHA256",0);
  p[i++]=OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,(void*)ss,32);
  p[i++]=OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,(void*)info,strlen(info));
  p[i++]=OSSL_PARAM_construct_end();
  EVP_KDF_derive(c,out,32,p);EVP_KDF_CTX_free(c);EVP_KDF_free(k);
}
static int openpin(const char*path,int type,int ksz,int vsz,int maxent){
  int fd=bpf_obj_get(path); if(fd>=0)return fd;
  LIBBPF_OPTS(bpf_map_create_opts,o);
  fd=bpf_map_create(type,NULL,ksz,vsz,maxent,&o);
  if(fd<0){fprintf(stderr,"create %s: %s\n",path,strerror(errno));return -1;}
  if(bpf_obj_pin(fd,path)){fprintf(stderr,"pin %s: %s\n",path,strerror(errno));return -1;}
  return fd;
}
static int read_ss(unsigned char*ss){
  FILE*f=fopen("/tmp/focal_sess.key","rb"); if(!f){fprintf(stderr,"no /tmp/focal_sess.key (run handshake first)\n");return -1;}
  int n=fread(ss,1,32,f); fclose(f); if(n!=32){fprintf(stderr,"session key not 32B\n");return -1;} return 0;
}
int main(int argc,char**argv){
  int kbg=openpin(KBG,BPF_MAP_TYPE_ARRAY,4,32,MAXGEN);
  int ag =openpin(AGEN,BPF_MAP_TYPE_ARRAY,4,4,1);
  int gt =openpin(GTR,BPF_MAP_TYPE_ARRAY,4,sizeof(struct trans),MAXTR);
  if(kbg<0||ag<0||gt<0)return 1;
  if(argc<2){fprintf(stderr,"usage: genctl install <gen> | activate <gen> | show\n");return 1;}
  if(!strcmp(argv[1],"install")&&argc>=3){
    unsigned int g=atoi(argv[2]); if(g>=MAXGEN){fprintf(stderr,"gen out of range\n");return 1;}
    unsigned char ss[32],key[32]; if(read_ss(ss))return 1;
    char info[32]; snprintf(info,sizeof info,"FOCAL gen %u",g);
    hkdf(key,ss,info);
    if(bpf_map_update_elem(kbg,&g,key,0)){perror("update");return 1;}
    printf("installed gen %u (key=HKDF(ss,\"%s\"))\n",g,info); return 0;
  }
  if(!strcmp(argv[1],"activate")&&argc>=3){
    unsigned int g=atoi(argv[2]),z=0; if(g>=MAXGEN){fprintf(stderr,"gen out of range\n");return 1;}
    unsigned char key[32]={0}; bpf_map_lookup_elem(kbg,&g,key);
    int nz=0; for(int j=0;j<32;j++)nz|=key[j];
    if(!nz){fprintf(stderr,"refuse: gen %u not installed\n",g);return 2;}
    { int apf=bpf_obj_get("/sys/fs/bpf/active_pol"), prf=bpf_obj_get("/sys/fs/bpf/pol_reqgen");
      if(apf>=0&&prf>=0){ unsigned int zz=0,cv=0,req=0; bpf_map_lookup_elem(apf,&zz,&cv); bpf_map_lookup_elem(prf,&cv,&req);
        if(req!=0&&req!=g){ fprintf(stderr,"refuse (G6): active policy v%u requires gen %u, not %u\n",cv,req,g); return 3; } } }
    if(bpf_map_update_elem(ag,&z,&g,0)){perror("update");return 1;}
    printf("ACTIVE generation committed: %u\n",g); return 0;
  }
  if(!strcmp(argv[1],"show")){
    unsigned int z=0,g=0; bpf_map_lookup_elem(ag,&z,&g); printf("active_gen = %u\n",g);
    for(unsigned int i=0;i<MAXGEN;i++){unsigned char key[32]={0}; bpf_map_lookup_elem(kbg,&i,key); int nz=0;for(int j=0;j<32;j++)nz|=key[j]; if(nz)printf("  gen %u installed\n",i);}
    for(unsigned int i=0;i<MAXTR;i++){struct trans t={0}; bpf_map_lookup_elem(gt,&i,&t); if(t.gen)printf("  transition[%u]: at cseq=%llu -> gen %u (ts=%llu)\n",i,t.cseq,t.gen,t.ts);}
    return 0;
  }
  fprintf(stderr,"unknown cmd\n"); return 1;
}
