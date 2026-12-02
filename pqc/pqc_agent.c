#include "hs_common.h"
#include <bpf/bpf.h>
int main(int argc,char**argv){
    int port = argc>1?atoi(argv[1]):5555;
    const char*mappath = argc>2?argv[2]:"/sys/fs/bpf/session_keys";
    int mapfd = bpf_obj_get(mappath);
    if(mapfd<0) fprintf(stderr,"WARN: cannot open map %s — continuing without writes\n", mappath);
    OQS_SIG *sig=OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    OQS_KEM *kem0=OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    size_t DPK=sig->length_public_key, KPK=kem0->length_public_key, SIG=sig->length_signature, CT=kem0->length_ciphertext, SS=kem0->length_shared_secret;
    uint8_t *dpk=malloc(DPK), *dsk=malloc(sig->length_secret_key);
    OQS_SIG_keypair(sig,dpk,dsk);
    int ls=socket(AF_INET,SOCK_STREAM,0); int opt=1; setsockopt(ls,SOL_SOCKET,SO_REUSEADDR,&opt,sizeof opt);
    struct sockaddr_in a={0}; a.sin_family=AF_INET; a.sin_addr.s_addr=INADDR_ANY; a.sin_port=htons(port);
    bind(ls,(void*)&a,sizeof a); listen(ls,32);
    printf("agent up on %d  (map fd=%d, shared-secret=%zu bytes)\n",port,mapfd,SS);
    for(;;){
        struct sockaddr_in cli; socklen_t cl=sizeof cli;
        int c=accept(ls,(struct sockaddr*)&cli,&cl); if(c<0)continue; setsockopt(c,IPPROTO_TCP,TCP_NODELAY,&opt,sizeof opt);
        uint32_t cip=cli.sin_addr.s_addr;
        OQS_KEM *kem=OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
        uint8_t *kpk=malloc(KPK), *ksk=malloc(kem->length_secret_key), *sg=malloc(SIG), *ct=malloc(CT), *ss=malloc(SS);
        size_t sl;
        OQS_KEM_keypair(kem,kpk,ksk);
        OQS_SIG_sign(sig,sg,&sl,kpk,KPK,dsk);
        writen(c,dpk,DPK); writen(c,kpk,KPK); writen(c,sg,SIG);
        if(readn(c,ct,CT)==0){
            OQS_KEM_decaps(kem,ss,ct,ksk);
            { FILE*kf=fopen("/tmp/focal_sess.key","wb"); if(kf){fwrite(ss,1,SS,kf);fclose(kf);} }
            if(mapfd>=0 && bpf_map_update_elem(mapfd,&cip,ss,0)==0){
                struct in_addr ia={cip}; printf("session key installed in kernel for %s\n", inet_ntoa(ia));
            }
        }
        free(kpk);free(ksk);free(sg);free(ct);free(ss); OQS_KEM_free(kem); close(c);
    }
}
