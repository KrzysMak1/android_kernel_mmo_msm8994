/* Ordinary, owned, non-secret anonymous VM data; no live system/crypto state. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#ifndef EXPECT_WIPE
#define EXPECT_WIPE 0
#endif
#ifndef MADV_WIPEONFORK
#define MADV_WIPEONFORK 18
#define MADV_KEEPONFORK 19
#endif
#if defined(__aarch64__)
#define ABI "ARM64"
#else
#define ABI "ARM32"
#endif
#define CHECK(e) do{if(!(e)){dprintf(2,"WIPE ABI %s FAIL line %d errno=%d %s\n",ABI,__LINE__,errno,#e);return 1;}}while(0)
static int all(const unsigned char *p,size_t n,unsigned char v){for(size_t i=0;i<n;i++)if(p[i]!=v)return 0;return 1;}
static int child_status(pid_t p){int st;return p>0&&waitpid(p,&st,0)==p&&WIFEXITED(st)&&WEXITSTATUS(st)==0;}
static int exercise(void){
 size_t pg=(size_t)sysconf(_SC_PAGESIZE);CHECK(pg==4096);
 unsigned char *p=mmap(NULL,pg*3,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);CHECK(p!=MAP_FAILED);
 memset(p,0x21,pg);memset(p+pg,0x72,pg);memset(p+2*pg,0x39,pg);
 errno=0;int rc=madvise(p+pg,pg,MADV_WIPEONFORK);
 if(!EXPECT_WIPE){CHECK(rc==-1&&errno==EINVAL);errno=0;CHECK(madvise(p+pg,pg,MADV_KEEPONFORK)==-1&&errno==EINVAL);}
 else CHECK(rc==0);
 pid_t c=fork();CHECK(c>=0);
 if(c==0){
  CHECK(all(p,pg,0x21)&&all(p+2*pg,pg,0x39));
  CHECK(all(p+pg,pg,EXPECT_WIPE?0:0x72));
  memset(p+pg,0x55,pg);
  pid_t g=fork();CHECK(g>=0);
  if(g==0){CHECK(all(p+pg,pg,EXPECT_WIPE?0:0x55));CHECK(all(p,pg,0x21)&&all(p+2*pg,pg,0x39));_exit(0);}CHECK(child_status(g));
  CHECK(all(p+pg,pg,0x55));
  if(EXPECT_WIPE){CHECK(madvise(p+pg,pg,MADV_KEEPONFORK)==0);g=fork();CHECK(g>=0);if(g==0){CHECK(all(p+pg,pg,0x55));_exit(0);}CHECK(child_status(g));}
  _exit(0);
 }
 CHECK(child_status(c));CHECK(all(p,pg,0x21)&&all(p+pg,pg,0x72)&&all(p+2*pg,pg,0x39));
 if(EXPECT_WIPE){CHECK(madvise(p+pg,pg,MADV_KEEPONFORK)==0);c=fork();CHECK(c>=0);if(c==0){CHECK(all(p+pg,pg,0x72));_exit(0);}CHECK(child_status(c));}
 CHECK(munmap(p,pg*3)==0);
 dprintf(1,"WIPE ABI %s %s PASS parent/neighbors and ordinary fork semantics\n",ABI,EXPECT_WIPE?"REAL":"OLD");return 0;
}
static int dontfork_independent(void){
 size_t pg=(size_t)sysconf(_SC_PAGESIZE);unsigned char *p=mmap(NULL,pg,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);CHECK(p!=MAP_FAILED);memset(p,0x6a,pg);
 if(EXPECT_WIPE)CHECK(madvise(p,pg,MADV_WIPEONFORK)==0);
 CHECK(madvise(p,pg,MADV_DONTFORK)==0);
 pid_t c=fork();CHECK(c>=0);if(c==0){unsigned char vec;errno=0;CHECK(mincore(p,pg,&vec)==-1&&errno==ENOMEM);_exit(0);}CHECK(child_status(c));CHECK(all(p,pg,0x6a));
 CHECK(madvise(p,pg,MADV_DOFORK)==0);c=fork();CHECK(c>=0);if(c==0){CHECK(all(p,pg,EXPECT_WIPE?0:0x6a));_exit(0);}CHECK(child_status(c));CHECK(all(p,pg,0x6a));CHECK(munmap(p,pg)==0);
 dprintf(1,"WIPE DONTFORK %s %s PASS independent existing advice\n",ABI,EXPECT_WIPE?"REAL":"OLD");return 0;
}
static int normal_shared(void){
 size_t pg=(size_t)sysconf(_SC_PAGESIZE);unsigned char *p=mmap(NULL,pg,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);CHECK(p!=MAP_FAILED);memset(p,0x33,pg);
 errno=0;CHECK(madvise(p,pg,MADV_WIPEONFORK)==-1&&errno==EINVAL);
 pid_t c=fork();CHECK(c>=0);if(c==0){CHECK(all(p,pg,0x33));_exit(0);}CHECK(child_status(c));CHECK(all(p,pg,0x33));CHECK(munmap(p,pg)==0);
 dprintf(1,"WIPE SHARED %s %s PASS valid shared mapping remains ordinary\n",ABI,EXPECT_WIPE?"REAL":"OLD");return 0;
}
int main(void){CHECK(getuid()==65534&&getgid()==65534);CHECK(exercise()==0);CHECK(dontfork_independent()==0);return normal_shared();}
