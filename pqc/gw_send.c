#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <endian.h>
#include <arpa/inet.h>
#include <sys/socket.h>
int main(int argc,char**argv){
  const char*host=argc>1?argv[1]:"10.10.0.2"; int port=argc>2?atoi(argv[2]):7000;
  int N=argc>3?atoi(argv[3]):20; long start=argc>4?atol(argv[4]):0;
  int s=socket(AF_INET,SOCK_DGRAM,0); struct sockaddr_in a={0};
  a.sin_family=AF_INET; a.sin_port=htons(port); inet_pton(AF_INET,host,&a.sin_addr);
  for(long i=0;i<N;i++){ unsigned long long pid=htobe64((unsigned long long)(start+i));
    unsigned char buf[48]; memcpy(buf,&pid,8); memset(buf+8,0xAB,40);
    sendto(s,buf,48,0,(struct sockaddr*)&a,sizeof a); usleep(2000);
    printf("sent pid=%ld\n",start+i); }
  return 0;
}
