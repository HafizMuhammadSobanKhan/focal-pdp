#include <oqs/oqs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
static double now_us(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return t.tv_sec*1e6 + t.tv_nsec/1e3; }
static int readn(int fd,void*b,size_t n){ size_t g=0; while(g<n){ ssize_t r=read(fd,(char*)b+g,n-g); if(r<=0)return -1; g+=r;} return 0; }
static int writen(int fd,const void*b,size_t n){ size_t s=0; while(s<n){ ssize_t w=write(fd,(const char*)b+s,n-s); if(w<=0)return -1; s+=w;} return 0; }
