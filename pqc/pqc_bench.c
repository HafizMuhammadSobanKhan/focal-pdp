#include <oqs/oqs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
static double now_us(){ struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return t.tv_sec*1e6 + t.tv_nsec/1e3; }
#define N 2000
int main(void){
    printf("liboqs %s\n", OQS_version());
    double t;
    // ---------- ML-KEM-768 ----------
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if(!kem){ printf("ML-KEM-768 not enabled\n"); return 1; }
    uint8_t *pk=malloc(kem->length_public_key), *sk=malloc(kem->length_secret_key);
    uint8_t *ct=malloc(kem->length_ciphertext), *s1=malloc(kem->length_shared_secret), *s2=malloc(kem->length_shared_secret);
    OQS_KEM_keypair(kem,pk,sk);
    t=now_us(); for(int i=0;i<N;i++) OQS_KEM_keypair(kem,pk,sk);        double k_kg=(now_us()-t)/N;
    t=now_us(); for(int i=0;i<N;i++) OQS_KEM_encaps(kem,ct,s1,pk);      double k_en=(now_us()-t)/N;
    t=now_us(); for(int i=0;i<N;i++) OQS_KEM_decaps(kem,s2,ct,sk);      double k_de=(now_us()-t)/N;
    printf("\nML-KEM-768  pk=%zu sk=%zu ct=%zu ss=%zu\n",kem->length_public_key,kem->length_secret_key,kem->length_ciphertext,kem->length_shared_secret);
    printf("  keygen %8.1f us   encaps %8.1f us   decaps %8.1f us\n", k_kg,k_en,k_de);
    // ---------- ML-DSA-65 ----------
    OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if(!sig){ printf("ML-DSA-65 not enabled\n"); return 1; }
    uint8_t *spk=malloc(sig->length_public_key), *ssk=malloc(sig->length_secret_key), *sg=malloc(sig->length_signature);
    size_t sl; uint8_t msg[64]; memset(msg,0xAB,sizeof msg);
    OQS_SIG_keypair(sig,spk,ssk);
    t=now_us(); for(int i=0;i<N;i++) OQS_SIG_keypair(sig,spk,ssk);                       double s_kg=(now_us()-t)/N;
    t=now_us(); for(int i=0;i<N;i++) OQS_SIG_sign(sig,sg,&sl,msg,sizeof msg,ssk);         double s_sn=(now_us()-t)/N;
    t=now_us(); for(int i=0;i<N;i++) OQS_SIG_verify(sig,msg,sizeof msg,sg,sl,spk);        double s_vf=(now_us()-t)/N;
    printf("\nML-DSA-65  pk=%zu sk=%zu sig=%zu\n",sig->length_public_key,sig->length_secret_key,sig->length_signature);
    printf("  keygen %8.1f us   sign   %8.1f us   verify %8.1f us\n", s_kg,s_sn,s_vf);
    double hs = k_kg+k_en+k_de+s_kg+s_sn+s_vf;
    printf("\n== Rough one-connection PQC handshake crypto cost ==\n");
    printf("   keygen+encaps+decaps + keygen+sign+verify = %.1f us  (%.3f ms)\n", hs, hs/1000.0);
    printf("   KPI3.1 'with encryption' target: < 1000 us (1 ms)\n");
    OQS_KEM_free(kem); OQS_SIG_free(sig);
    return 0;
}
