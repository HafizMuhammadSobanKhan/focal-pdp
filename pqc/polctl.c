#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <arpa/inet.h>
#include <bpf/bpf.h>
#define POL "/sys/fs/bpf/pol"
#define APOL "/sys/fs/bpf/active_pol"
#define AGEN "/sys/fs/bpf/active_gen"
#define PREQ "/sys/fs/bpf/pol_reqgen"
struct pol_key { unsigned ver, src; };
struct pol_val { unsigned allow, mode, ifindex; };
static int openpin(const char*p,int ksz,int vsz,int n){
  int fd=bpf_obj_get(p); if(fd>=0)return fd;
  fd=bpf_map_create(BPF_MAP_TYPE_ARRAY,NULL,ksz,vsz,n,NULL);
  if(fd<0){fprintf(stderr,"create %s: %s\n",p,strerror(errno));return -1;}
  if(bpf_obj_pin(fd,p)){fprintf(stderr,"pin %s: %s\n",p,strerror(errno));return -1;}
  return fd;
}
int main(int argc,char**argv){
  int pol=bpf_obj_get(POL), ap=bpf_obj_get(APOL);
  int preq=openpin(PREQ,4,4,16);
  if(pol<0||ap<0){fprintf(stderr,"pol/active_pol not pinned — attach XDP + pin first\n");return 1;}
  if(argc>=6 && !strcmp(argv[1],"stage")){
    struct pol_key k={ (unsigned)atoi(argv[2]), 0 };
    struct in_addr a; inet_pton(AF_INET, argv[3], &a); k.src=a.s_addr;
    struct pol_val v={ (unsigned)atoi(argv[5]), (unsigned)atoi(argv[4]), argc>=7?(unsigned)atoi(argv[6]):0 };
    if(bpf_map_update_elem(pol,&k,&v,0)){perror("update pol");return 1;}
    printf("staged ver %s src %s: mode=%s allow=%s\n",argv[2],argv[3],argv[4],argv[5]); return 0;
  }
  if(argc>=4 && !strcmp(argv[1],"reqgen")){
    unsigned int ver=atoi(argv[2]), g=atoi(argv[3]);
    if(bpf_map_update_elem(preq,&ver,&g,0)){perror("update pol_reqgen");return 1;}
    printf("policy v%u requires key gen %u\n",ver,g); return 0;
  }
  if(argc>=3 && !strcmp(argv[1],"commit")){
    unsigned z=0, ver=(unsigned)atoi(argv[2]), req=0;
    if(preq>=0) bpf_map_lookup_elem(preq,&ver,&req);
    if(req!=0){
      int agf=bpf_obj_get(AGEN); unsigned ag=0, zz=0;
      if(agf>=0) bpf_map_lookup_elem(agf,&zz,&ag);
      if(ag!=req){ fprintf(stderr,"refuse (G6): policy v%u requires key gen %u, active gen is %u\n",ver,req,ag); return 3; }
    }
    if(bpf_map_update_elem(ap,&z,&ver,0)){perror("update active_pol");return 1;}
    printf("COMMIT: active policy version = %u (atomic)\n",ver); return 0;
  }
  if(argc>=2 && !strcmp(argv[1],"show")){
    unsigned z=0, ver=0; bpf_map_lookup_elem(ap,&z,&ver); printf("active_pol = %u\n",ver); return 0;
  }
  fprintf(stderr,"usage: polctl stage <ver> <src_ip> <mode> <allow> [ifindex] | reqgen <ver> <gen> | commit <ver> | show\n"); return 1;
}
