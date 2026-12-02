#include "hs_common.h"
int main(int argc,char**argv){
    int port = argc>1?atoi(argv[1]):5555;
    OQS_SIG *sig=OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    OQS_KEM *kem0=OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    size_t DPK=sig->length_public_key, KPK=kem0->length_public_key, SIG=sig->length_signature, CT=kem0->length_ciphertext, SS=kem0->length_shared_secret;
    uint8_t *dpk=malloc(DPK), *dsk=malloc(sig->length_secret_key);
    OQS_SIG_keypair(sig,dpk,dsk);                       /* long-term identity */
    int ls=socket(AF_INET,SOCK_STREAM,0); int opt=1; setsockopt(ls,SOL_SOCKET,SO_REUSEADDR,&opt,sizeof opt);
    struct sockaddr_in a={0}; a.sin_family=AF_INET; a.sin_addr.s_addr=INADDR_ANY; a.sin_port=htons(port);
    bind(ls,(void*)&a,sizeof a); listen(ls,32);
    printf("server up on %d (ML-KEM-768 + ML-DSA-65)\n",port);
    for(;;){
        int c=accept(ls,0,0); if(c<0)continue; setsockopt(c,IPPROTO_TCP,TCP_NODELAY,&opt,sizeof opt);
        OQS_KEM *kem=OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
        uint8_t *kpk=malloc(KPK), *ksk=malloc(kem->length_secret_key), *sg=malloc(SIG), *ct=malloc(CT), *ss=malloc(SS);
        size_t sl;
        OQS_KEM_keypair(kem,kpk,ksk);
        OQS_SIG_sign(sig,sg,&sl,kpk,KPK,dsk);
        writen(c,dpk,DPK); writen(c,kpk,KPK); writen(c,sg,SIG);
        if(readn(c,ct,CT)==0) OQS_KEM_decaps(kem,ss,ct,ksk);
        free(kpk);free(ksk);free(sg);free(ct);free(ss); OQS_KEM_free(kem); close(c);
    }
}
