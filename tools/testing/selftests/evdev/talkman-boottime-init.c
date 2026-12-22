#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <sys/mount.h>
#include <sys/wait.h>
#include <unistd.h>
static void check(int ok,const char*what){if(!ok){dprintf(2,"EVDEV CLOCK PAIR FAIL %s\n",what);_exit(1);}}
int main(void){if(getpid()!=1)return 77;int fd=open("/dev/kmsg",O_WRONLY);if(fd<0)return 88;check(dup2(fd,1)==1&&dup2(fd,2)==2,"kmsg");if(fd>2)close(fd);check(mount("devtmpfs","/dev","devtmpfs",0,NULL)==0,"private guest devtmpfs");const char *paths[]={"/a64","/a32"};for(int i=0;i<2;i++){int st;pid_t p=fork();check(p>=0,"fork");if(!p){execl(paths[i],paths[i],"guest-only",(char*)NULL);_exit(99);}check(waitpid(p,&st,0)==p&&WIFEXITED(st)&&WEXITSTATUS(st)==0,"child");}dprintf(1,"EVDEV CLOCK ABI PAIR PASS\n");for(;;)pause();}
