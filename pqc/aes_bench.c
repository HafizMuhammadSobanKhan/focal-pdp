#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
static double now_us(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return t.tv_sec*1e6+t.tv_nsec/1e3; }
int main(int argc,char**argv){
    int len = argc>1?atoi(argv[1]):1400;
    int N   = argc>2?atoi(argv[2]):200000;
    unsigned char key[32], iv[12], tag[16], *pt=malloc(len), *ct=malloc(len+16);
    RAND_bytes(key,32); RAND_bytes(iv,12); memset(pt,0xAB,len);
    EVP_CIPHER_CTX *c=EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(c,EVP_aes_256_gcm(),NULL,key,NULL);     /* key set once */
    double t=now_us();
    for(int i=0;i<N;i++){
        int l,fl; iv[0]=(unsigned char)i; iv[1]=(unsigned char)(i>>8);  /* fresh IV per packet */
        EVP_EncryptInit_ex(c,NULL,NULL,NULL,iv);
        EVP_EncryptUpdate(c,ct,&l,pt,len);
        EVP_EncryptFinal_ex(c,ct+l,&fl);
        EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_GET_TAG,16,tag);
    }
    double dt=now_us()-t, per=dt/N;
    printf("AES-256-GCM encrypt  %d B/packet  x %d\n", len, N);
    printf("  per packet : %.3f us  (%.0f ns)\n", per, per*1000);
    printf("  throughput : %.2f Gbps\n", (double)len*8*N/(dt*1e-6)/1e9);
    return 0;
}
