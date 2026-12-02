#include "hs_common.h"
int main(int argc,char**argv){
    const char*host=argc>1?argv[1]:"127.0.0.1"; int port=argc>2?atoi(argv[2]):5555; int N=argc>3?atoi(argv[3]):300;
    OQS_SIG *sig=OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    OQS_KEM *kem=OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    size_t DPK=sig->length_public_key, KPK=kem->length_public_key, SIG=sig->length_signature, CT=kem->length_ciphertext, SS=kem->length_shared_secret;
    double tot=0,mn=1e9,mx=0; int ok=0;
    uint8_t *dpk=malloc(DPK),*kpk=malloc(KPK),*sg=malloc(SIG),*ct=malloc(CT),*ss=malloc(SS);
    for(int i=0;i<N;i++){
        int s=socket(AF_INET,SOCK_STREAM,0); struct sockaddr_in a={0}; a.sin_family=AF_INET; a.sin_port=htons(port); inet_pton(AF_INET,host,&a.sin_addr);
        if(connect(s,(void*)&a,sizeof a)<0){ perror("connect"); return 1; }
        int opt=1; setsockopt(s,IPPROTO_TCP,TCP_NODELAY,&opt,sizeof opt);
        double t0=now_us();
        if(readn(s,dpk,DPK)||readn(s,kpk,KPK)||readn(s,sg,SIG)){ close(s); continue; }
        if(OQS_SIG_verify(sig,kpk,KPK,sg,SIG,dpk)!=OQS_SUCCESS){ printf("verify FAIL\n"); return 1; }
        OQS_KEM_encaps(kem,ct,ss,kpk);
        { FILE*kf=fopen("/tmp/focal_sess.key","wb"); if(kf){fwrite(ss,1,SS,kf);fclose(kf);} }
        writen(s,ct,CT);
        double dt=now_us()-t0; tot+=dt; if(dt<mn)mn=dt; if(dt>mx)mx=dt; ok++;
        close(s);
    }
    printf("handshakes ok: %d / %d\n", ok, N);
    printf("latency  avg %.1f us   min %.1f us   max %.1f us   (avg %.3f ms)\n", tot/ok, mn, mx, tot/ok/1000.0);
    return 0;
}
