#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <bpf/bpf.h>
#define EV_RING 1024
struct rec{ unsigned long long flow,ts,seq; unsigned src,mode,verd,prim; unsigned long long commit; };
static int getmap(const char*n,const char*p,int vsz,int me){
  int fd=bpf_obj_get(p); if(fd>=0) return fd;
  fd=bpf_map_create(BPF_MAP_TYPE_ARRAY,n,4,vsz,me,NULL);
  if(fd<0){perror("create");exit(1);} if(bpf_obj_pin(fd,p)){perror("pin");exit(1);} return fd;
}
int main(int c,char**v){
  int ev=getmap("evidence","/sys/fs/bpf/evidence",sizeof(struct rec),EV_RING);
  int sq=getmap("evidence_seq","/sys/fs/bpf/evidence_seq",8,1);
  unsigned z0=0; if(c<2) return 0;
  if(!strcmp(v[1],"fill")){
    long M=atol(v[2]); struct rec z={0}; unsigned i;
    for(i=0;i<EV_RING;i++) bpf_map_update_elem(ev,&i,&z,BPF_ANY);
    for(long s=0;s<M;s++){ struct rec r={0}; r.ts=1+s; r.seq=s; r.commit=s; r.flow=s; r.mode=2; r.prim=1;
      unsigned slot=s%EV_RING; bpf_map_update_elem(ev,&slot,&r,BPF_ANY);}
    unsigned long long h=M; bpf_map_update_elem(sq,&z0,&h,BPF_ANY); printf("filled %ld head=%ld\n",M,M);
  } else if(!strcmp(v[1],"append")){
    long K=atol(v[2]); unsigned long long h=0; bpf_map_lookup_elem(sq,&z0,&h);
    for(long s=h;s<(long)h+K;s++){ struct rec r={0}; r.ts=1+s; r.seq=s; r.commit=s; r.flow=s; r.mode=2; r.prim=1;
      unsigned slot=s%EV_RING; bpf_map_update_elem(ev,&slot,&r,BPF_ANY);}
    h+=K; bpf_map_update_elem(sq,&z0,&h,BPF_ANY);
  } else if(!strcmp(v[1],"zerorec")){
    long X=atol(v[2]); unsigned slot=X%EV_RING; struct rec z={0}; bpf_map_update_elem(ev,&slot,&z,BPF_ANY);
    printf("zeroed slot %u (seq %ld)\n",slot,X);
  } else if(!strcmp(v[1],"torn")){
    long X=atol(v[2]); unsigned slot=X%EV_RING; struct rec r={0}; r.ts=1+X; r.seq=X; r.commit=X+1; r.flow=X; r.mode=2; r.prim=1;
    bpf_map_update_elem(ev,&slot,&r,BPF_ANY); printf("torn slot %u seq=%ld commit=%ld\n",slot,X,X+1);
  }
  return 0;
}
