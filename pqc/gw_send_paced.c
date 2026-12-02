// gw_send_paced.c — paced plaintext sender: dip dport count start delay_us
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <endian.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
int main(int argc,char**argv){
  if(argc<5){fprintf(stderr,"usage: gw_send_paced <dip> <dport> <count> <start> [delay_us]\n");return 1;}
  const char*dip=argv[1]; int dport=atoi(argv[2]); int count=atoi(argv[3]);
  unsigned long long start=strtoull(argv[4],0,10); int delay=argc>5?atoi(argv[5]):0;
  int s=socket(AF_INET,SOCK_DGRAM,0);
  struct sockaddr_in da={0}; da.sin_family=AF_INET; da.sin_port=htons(dport); inet_pton(AF_INET,dip,&da.sin_addr);
  unsigned char buf[48];
  for(int i=0;i<count;i++){
    unsigned long long pid=start+i, be=htobe64(pid);
    memcpy(buf,&be,8); memset(buf+8,0xAB,40);
    sendto(s,buf,48,0,(void*)&da,sizeof da);
    if(delay) usleep(delay);
  }
  printf("paced-sent %d from %llu (delay %dus)\n",count,start,delay);
  return 0;
}
