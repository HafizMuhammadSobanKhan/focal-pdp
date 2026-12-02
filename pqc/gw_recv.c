// gw_recv.c — Step 6 gen-aware receiver
// wire: [pid(8)][crypto_seq(8)][key_gen(4)][tag(16)][ct]
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <endian.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
static unsigned char SS[32];
static void hkdf(unsigned char*out,const char*info){
  EVP_KDF*k=EVP_KDF_fetch(NULL,"HKDF",NULL);EVP_KDF_CTX*c=EVP_KDF_CTX_new(k);
  OSSL_PARAM p[4];int i=0;
  p[i++]=OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,"SHA256",0);
  p[i++]=OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,SS,32);
  p[i++]=OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,(void*)info,strlen(info));
  p[i++]=OSSL_PARAM_construct_end();
  EVP_KDF_derive(c,out,32,p);EVP_KDF_CTX_free(c);EVP_KDF_free(k);
}
int main(int argc,char**argv){
  int lport=argc>1?atoi(argv[1]):7001;
  FILE*f=fopen("/tmp/focal_sess.key","rb"); if(!f){perror("sess key");return 1;} if(fread(SS,1,32,f)!=32){fprintf(stderr,"ss not 32B\n");return 1;} fclose(f);
  int s=socket(AF_INET,SOCK_DGRAM,0);
  struct sockaddr_in la={0}; la.sin_family=AF_INET; la.sin_port=htons(lport); la.sin_addr.s_addr=INADDR_ANY;
  if(bind(s,(void*)&la,sizeof la)){perror("bind");return 1;}
  FILE*rc=fopen("/tmp/receipts.txt","w");
  unsigned char in[2048],pt[2048];
  fprintf(stderr,"gw_recv gen-aware on :%d\n",lport);
  for(;;){
    int n=recvfrom(s,in,sizeof in,0,NULL,NULL);
    if(n<36) continue;
    unsigned long long pidbe; memcpy(&pidbe,in,8); unsigned long long pid=be64toh(pidbe);
    unsigned long long csbe; memcpy(&csbe,in+8,8);
    unsigned int gbe; memcpy(&gbe,in+16,4); unsigned int g=ntohl(gbe);
    unsigned char*tag=in+20,*ct=in+36; int ctlen=n-36;
    unsigned char key[32]; char info[32]; snprintf(info,sizeof info,"FOCAL gen %u",g); hkdf(key,info);
    unsigned char nonce[12]={0,0,0,2}; memcpy(nonce+4,&csbe,8);
    EVP_CIPHER_CTX*c=EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(c,EVP_aes_256_gcm(),NULL,NULL,NULL);
    EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_SET_IVLEN,12,NULL);
    EVP_DecryptInit_ex(c,NULL,NULL,key,nonce);
    int l=0; EVP_DecryptUpdate(c,NULL,&l,(unsigned char*)&pidbe,8); // AAD=pid
    int pl=0; EVP_DecryptUpdate(c,pt,&pl,ct,ctlen);
    EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_SET_TAG,16,tag);
    int fl=0; int ok=EVP_DecryptFinal_ex(c,pt+pl,&fl)>0;
    EVP_CIPHER_CTX_free(c);
    fprintf(rc,"%llu %s gen%u\n",pid, ok?"ok":"FAIL", g); fflush(rc);
    fprintf(stderr,"pid=%llu gen=%u %s\n",pid,g,ok?"ok":"FAIL");
  }
}
