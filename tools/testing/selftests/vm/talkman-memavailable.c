#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#define CHECK(x) do { if (!(x)) {fprintf(stderr,"MEMAVAILABLE CLIENT FAIL line=%d\n",__LINE__);return 1;} } while(0)
#if defined(__aarch64__)
#define ABI "ARM64"
#elif defined(__arm__)
#define ABI "ARM32"
#else
#error Unsupported ABI
#endif
int main(void) {
  setvbuf(stdout,NULL,_IONBF,0);
  CHECK(getuid()==65534);
  FILE *f=fopen("/proc/meminfo","r"); CHECK(f);
  char *line=NULL;size_t cap=0;unsigned long total=0,free_kb=0,available=0;int seen=0,total_seen=0,free_seen=0;char key[64],unit[24];unsigned long n;
  while(getline(&line,&cap,f)>0){
    int fields=sscanf(line,"%63[^:]: %lu %23s",key,&n,unit); CHECK(fields>=2);
    printf("MEMAVAILABLE %s FIELD %s\n",ABI,key);
    if(!strcmp(key,"MemTotal")){CHECK(!total_seen++);CHECK(fields==3 && !strcmp(unit,"kB"));total=n;}
    if(!strcmp(key,"MemFree")){CHECK(!free_seen++);CHECK(fields==3 && !strcmp(unit,"kB"));free_kb=n;}
    if(!strcmp(key,"MemAvailable")){CHECK(!seen++);CHECK(fields==3 && !strcmp(unit,"kB"));available=n;}
  }
  CHECK(!ferror(f));CHECK(fclose(f)==0);free(line);
  CHECK(total_seen==1 && free_seen==1 && total>0 && free_kb>0 && free_kb<=total);
  long page_kb=sysconf(_SC_PAGESIZE)/1024; CHECK(page_kb>0 && total%(unsigned long)page_kb==0 && free_kb%(unsigned long)page_kb==0);
  if(seen){CHECK(available>0 && available<=total && available%(unsigned long)page_kb==0);printf("MEMAVAILABLE %s PRESENT PASS total=%lu free=%lu available=%lu kB\n",ABI,total,free_kb,available);}
  else printf("MEMAVAILABLE %s ABSENT PASS total=%lu free=%lu kB\n",ABI,total,free_kb);
  return 0;
}
