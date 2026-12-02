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
  int port=argc>1?atoi(argv[1]):6000;
  unsigned char ss[32],key[32]; if(loadkey(ss)){fprintf(stderr,"no /tmp/focal_sess.key\n");return 1;} hkdf(key,ss,"FOCAL A2B");
  int s=socket(AF_INET,SOCK_DGRAM,0); struct sockaddr_in a={0};
  a.sin_family=AF_INET; a.sin_addr.s_addr=INADDR_ANY; a.sin_port=htons(port);
  if(bind(s,(struct sockaddr*)&a,sizeof a)){perror("bind");return 1;}
  printf("recv on :%d\n",port);
  EVP_CIPHER_CTX*c=EVP_CIPHER_CTX_new(); uint64_t last=0;
  for(;;){
    unsigned char buf[2048]; int n=recvfrom(s,buf,sizeof buf,0,NULL,NULL);
    if(n<24) continue;
    uint64_t sb; memcpy(&sb,buf,8); uint64_t seq=be64toh(sb);
    unsigned char*tag=buf+8,*ct=buf+24; int clen=n-24,l,pl; unsigned char pt[2048];
    unsigned char nonce[12]={0,0,0,1}; memcpy(nonce+4,&sb,8);
    EVP_DecryptInit_ex(c,EVP_aes_256_gcm(),NULL,key,nonce);
    EVP_DecryptUpdate(c,NULL,&l,(unsigned char*)&sb,8);
    EVP_DecryptUpdate(c,pt,&l,ct,clen); pl=l;
    EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_SET_TAG,16,tag);
    int good=EVP_DecryptFinal_ex(c,pt+pl,&l);
    if(good<=0){ printf("seq=%llu  AUTH-FAIL -> rejected\n",(unsigned long long)seq); continue; }
    pl+=l; if(seq<=last){ printf("seq=%llu  REPLAY/OLD -> rejected\n",(unsigned long long)seq); continue; }
    last=seq; pt[pl]=0; printf("seq=%llu  OK: \"%s\"\n",(unsigned long long)seq,pt);
  }
}
