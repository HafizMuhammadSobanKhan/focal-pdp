#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <endian.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
static int loadkey(unsigned char*k){FILE*f=fopen("/tmp/focal_sess.key","rb");if(!f)return -1;size_t n=fread(k,1,32,f);fclose(f);return n==32?0:-1;}
static void hkdf(unsigned char*out,const unsigned char*ss,const char*info){EVP_KDF*k=EVP_KDF_fetch(NULL,"HKDF",NULL);EVP_KDF_CTX*c=EVP_KDF_CTX_new(k);OSSL_PARAM p[4];int i=0;p[i++]=OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,"SHA256",0);p[i++]=OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,(void*)ss,32);p[i++]=OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,(void*)info,strlen(info));p[i++]=OSSL_PARAM_construct_end();EVP_KDF_derive(c,out,32,p);EVP_KDF_CTX_free(c);EVP_KDF_free(k);}
int main(int argc,char**argv){
  const char*host=argc>1?argv[1]:"10.10.0.1"; int port=argc>2?atoi(argv[2]):6000;
  int N=argc>3?atoi(argv[3]):5; int tamper=(argc>4&&!strcmp(argv[4],"tamper"));
  unsigned char ss[32],key[32]; if(loadkey(ss)){fprintf(stderr,"no /tmp/focal_sess.key\n");return 1;} hkdf(key,ss,"FOCAL A2B");
  int s=socket(AF_INET,SOCK_DGRAM,0); struct sockaddr_in a={0};
  a.sin_family=AF_INET; a.sin_port=htons(port); inet_pton(AF_INET,host,&a.sin_addr);
  EVP_CIPHER_CTX*c=EVP_CIPHER_CTX_new();
  for(uint64_t seq=1;seq<=(uint64_t)N;seq++){
    uint64_t sb=htobe64(seq); unsigned char nonce[12]={0,0,0,1}; memcpy(nonce+4,&sb,8);
    char msg[128]; int ml=snprintf(msg,sizeof msg,"FOCAL packet %llu",(unsigned long long)seq);
    unsigned char out[2048]; memcpy(out,&sb,8); unsigned char*tag=out+8,*ct=out+24; int l,fl;
    EVP_EncryptInit_ex(c,EVP_aes_256_gcm(),NULL,key,nonce);
    EVP_EncryptUpdate(c,NULL,&l,(unsigned char*)&sb,8);
    EVP_EncryptUpdate(c,ct,&l,(unsigned char*)msg,ml); int clen=l;
    EVP_EncryptFinal_ex(c,ct+clen,&fl); clen+=fl;
    EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_GET_TAG,16,tag);
    if(tamper) ct[0]^=0xFF;
    sendto(s,out,24+clen,0,(struct sockaddr*)&a,sizeof a);
    printf("sent seq=%llu (%dB)%s\n",(unsigned long long)seq,clen,tamper?" [tampered]":"");
  }
  return 0;
}
