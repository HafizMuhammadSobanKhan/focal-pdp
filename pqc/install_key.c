#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
static void hkdf(unsigned char*out,const unsigned char*ss,const char*info){EVP_KDF*k=EVP_KDF_fetch(NULL,"HKDF",NULL);EVP_KDF_CTX*c=EVP_KDF_CTX_new(k);OSSL_PARAM p[4];int i=0;p[i++]=OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,"SHA256",0);p[i++]=OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,(void*)ss,32);p[i++]=OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,(void*)info,strlen(info));p[i++]=OSSL_PARAM_construct_end();EVP_KDF_derive(c,out,32,p);EVP_KDF_CTX_free(c);EVP_KDF_free(k);}
int main(int argc,char**argv){
  const char*ip=argc>1?argv[1]:"10.10.0.1"; const char*path=argc>2?argv[2]:"/sys/fs/bpf/session_keys";
  unsigned char ss[32],key[32]; FILE*f=fopen("/tmp/focal_sess.key","rb");
  if(!f||fread(ss,1,32,f)!=32){fprintf(stderr,"no /tmp/focal_sess.key\n");return 1;} fclose(f);
  hkdf(key,ss,"FOCAL A2B");
  int fd=bpf_obj_get(path); if(fd<0){perror("map open");return 1;}
  unsigned int k=inet_addr(ip);
  if(bpf_map_update_elem(fd,&k,key,0)){perror("map update");return 1;}
  printf("installed A2B key for %s (k_ab %02x%02x..%02x)\n",ip,key[0],key[1],key[31]);
  return 0;
}
