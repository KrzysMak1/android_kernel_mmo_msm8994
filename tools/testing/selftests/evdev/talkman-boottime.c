/* Only boot as PID 1 (or its private AArch32 child) in isolated QEMU.
 * No host devices, passthrough, keyboard events or live system input.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/uhid.h>
#include <time.h>
#ifndef EXPECT_INLINE
#define EXPECT_INLINE 0
#endif
#if defined(__aarch64__)
#define ABI "ARM64"
#else
#define ABI "ARM32"
#endif
#define LEGACY_EVENT_MAX 4108u
static const unsigned char descriptor[]={
    0x05,0x01,0x09,0x04,0xa1,0x01, /* generic joystick application */
    0x05,0x09,0x19,0x01,0x29,0x01, /* one button */
    0x15,0x00,0x25,0x01,0x75,0x01,0x95,0x01,0x81,0x02,
    0x75,0x07,0x95,0x01,0x81,0x03,0xc0
};
static void need(int yes, const char *why) {
    if(!yes){dprintf(2,"EVDEV CLOCK FAIL %s %s errno=%d\n",ABI,why,errno);_exit(1);}
}
static void sent(int fd,struct uhid_event *e,size_t size) {
    need(write(fd,e,size)==(ssize_t)size,"full ordinary write");
}
static unsigned scan_outputs;
static void wait_type(int fd,unsigned want) {
    int i;
    for(i=0;i<32;i++){
        struct pollfd p={fd,POLLIN,0};
        struct uhid_event e;
        ssize_t n;
        need(poll(&p,1,2000)==1 && (p.revents&POLLIN),"ordinary UHID event");
        memset(&e,0,sizeof(e));
        n=read(fd,&e,sizeof(e));
        need(n>=4 && n<=(ssize_t)LEGACY_EVENT_MAX,"legacy outbound envelope");
        dprintf(1,"EVDEV CLOCK %s LIFECYCLE expected=%u actual=%u bytes=%zd\n",ABI,want,e.type,n);
        if(e.type==want)return;
        if(e.type==__UHID_LEGACY_OUTPUT_EV){
            need(want==UHID_CLOSE && e.u.output_ev.type==EV_MSC && e.u.output_ev.code==MSC_SCAN && e.u.output_ev.value==0x90001,"own joystick MSC_SCAN output");scan_outputs++;
            dprintf(1,"EVDEV CLOCK %s OUTPUT type=%u code=%u value=%d\n",ABI,e.u.output_ev.type,e.u.output_ev.code,e.u.output_ev.value);
        }
        else need(0,"unexpected guest lifecycle event");
    }
    need(0,"required lifecycle event");
}
static int open_own_event(const char *name) {
    int attempt;
    for(attempt=0;attempt<30;attempt++){
        int id;
        for(id=0;id<32;id++){
            char node[40],found[128]={0};
            int fd;
            snprintf(node,sizeof(node),"/dev/input/event%d",id);
            fd=open(node,O_RDONLY|O_NONBLOCK|O_CLOEXEC);
            if(fd<0)continue;
            if(ioctl(fd,EVIOCGNAME(sizeof(found)),found)>0 && !strcmp(found,name))return fd;
            close(fd);
        }
        usleep(100000);
    }
    need(0,"own synthetic joystick event node");
    return -1;
}
static int64_t micros(clockid_t clk){struct timespec t;need(clock_gettime(clk,&t)==0,"clock_gettime");return (int64_t)t.tv_sec*1000000+t.tv_nsec/1000;}
static int64_t packet(int fd,int wanted,int want_drops){
 struct pollfd p={fd,POLLIN,0};struct input_event e[16];int drops=0,seen=0;int64_t result=-1;
 for(int i=0;i<5;i++){need(poll(&p,1,1000)==1&&(p.revents&POLLIN),"own joystick packet");ssize_t n=read(fd,e,sizeof(e));need(n>0&&n%(ssize_t)sizeof(*e)==0,"whole native input event");
 for(size_t j=0;j<(size_t)n/sizeof(*e);j++){
 if(e[j].type==EV_SYN&&e[j].code==SYN_DROPPED){drops++;continue;}
 if(e[j].type==EV_KEY&&e[j].code==BTN_TRIGGER){need(e[j].value==wanted&&!seen,"only requested new or preserved old button");need(e[j].input_event_usec>=0&&e[j].input_event_usec<1000000,"timeval usec");result=(int64_t)e[j].input_event_sec*1000000+e[j].input_event_usec;seen++;}
 if(e[j].type==EV_SYN&&e[j].code==SYN_REPORT&&seen){need(drops==want_drops,"exact SYN_DROPPED count");return result;}
 }}
 need(0,"own button event and complete packet");return -1;}
static int64_t button(int fd,int wanted){return packet(fd,wanted,0);}
static void input(int fd,int state){struct uhid_event e={0};e.type=UHID_INPUT2;e.u.input2.size=1;e.u.input2.data[0]=state;sent(fd,&e,4+__builtin_offsetof(struct uhid_input2_req,data)+1);}
static void in_range(int64_t v,int64_t a,int64_t b){need(v>=a-1&&v<=b+1,"event timestamp bounded by same clock");}
static void exercise(void){
 struct uhid_event e={0};char name[80];int fd=open("/dev/uhid",O_RDWR|O_NONBLOCK|O_CLOEXEC);need(fd>=0,"own guest UHID");snprintf(name,sizeof(name),"Talkman ordinary VM event clock %s",ABI);
 e.type=UHID_CREATE2;memcpy(e.u.create2.name,name,strlen(name)+1);e.u.create2.bus=BUS_BLUETOOTH;e.u.create2.rd_size=sizeof(descriptor);memcpy(e.u.create2.rd_data,descriptor,sizeof(descriptor));sent(fd,&e,4+__builtin_offsetof(struct uhid_create2_req,rd_data)+sizeof(descriptor));wait_type(fd,UHID_START);
 int clients[4];for(int i=0;i<4;i++)clients[i]=open_own_event(name);wait_type(fd,UHID_OPEN);
 int clk=CLOCK_MONOTONIC;need(ioctl(clients[1],EVIOCSCLOCKID,&clk)==0,"explicit MONOTONIC");clk=CLOCK_REALTIME;need(ioctl(clients[2],EVIOCSCLOCKID,&clk)==0,"explicit REALTIME");clk=CLOCK_BOOTTIME;errno=0;int b=ioctl(clients[3],EVIOCSCLOCKID,&clk);need(b==0||(b==-1&&errno==EINVAL),"old/new BOOTTIME");
 clk=CLOCK_PROCESS_CPUTIME_ID;errno=0;need(ioctl(clients[2],EVIOCSCLOCKID,&clk)==-1&&errno==EINVAL,"other clock rejected, REALTIME unchanged");
 for(int state=1;state>=0;state--){int64_t m=micros(CLOCK_MONOTONIC),r=micros(CLOCK_REALTIME),t=micros(CLOCK_BOOTTIME);input(fd,state);int64_t d=button(clients[0],state),x=button(clients[1],state),y=button(clients[2],state),z=button(clients[3],state);
 need(d==x,"default and explicit mono exact same batch");in_range(d,m,micros(CLOCK_MONOTONIC));in_range(y,r,micros(CLOCK_REALTIME));if(b==0)in_range(z,t,micros(CLOCK_BOOTTIME));else need(z==d,"rejected boot leaves default mono unchanged");}
 /* Legacy-to-legacy switch preserves the already queued real-time report. */
 int64_t r=micros(CLOCK_REALTIME);input(fd,1);button(clients[0],1);button(clients[1],1);button(clients[3],1);clk=CLOCK_MONOTONIC;need(ioctl(clients[2],EVIOCSCLOCKID,&clk)==0,"legacy switch with pending report");in_range(button(clients[2],1),r,micros(CLOCK_REALTIME));
 int64_t m=micros(CLOCK_MONOTONIC);input(fd,0);button(clients[0],0);button(clients[1],0);button(clients[3],0);in_range(button(clients[2],0),m,micros(CLOCK_MONOTONIC));
 if(b==0){
  /* Same BOOTTIME setting with a queued packet: no reset. */
  int64_t t=micros(CLOCK_BOOTTIME);input(fd,1);for(int i=0;i<3;i++)button(clients[i],1);clk=CLOCK_BOOTTIME;need(ioctl(clients[3],EVIOCSCLOCKID,&clk)==0,"repeat BOOT no-op");in_range(button(clients[3],1),t,micros(CLOCK_BOOTTIME));
  /* Only switching client loses its queued old-domain packet. */
  input(fd,0);for(int i=0;i<3;i++)button(clients[i],0);clk=CLOCK_REALTIME;need(ioctl(clients[3],EVIOCSCLOCKID,&clk)==0,"BOOT to REAL with pending report");struct pollfd pending={clients[3],POLLIN,0};need(poll(&pending,1,0)==0,"marker waits for complete new packet");r=micros(CLOCK_REALTIME);input(fd,1);for(int i=0;i<3;i++)button(clients[i],1);in_range(packet(clients[3],1,1),r,micros(CLOCK_REALTIME));
  /* Empty transition creates no marker. */
  clk=CLOCK_BOOTTIME;need(ioctl(clients[3],EVIOCSCLOCKID,&clk)==0,"empty REAL to BOOT");t=micros(CLOCK_BOOTTIME);input(fd,0);for(int i=0;i<3;i++)button(clients[i],0);in_range(button(clients[3],0),t,micros(CLOCK_BOOTTIME));
  /* Reverse pending transition: REAL to BOOT. */
  clk=CLOCK_REALTIME;need(ioctl(clients[3],EVIOCSCLOCKID,&clk)==0,"empty BOOT to REAL");input(fd,1);for(int i=0;i<3;i++)button(clients[i],1);clk=CLOCK_BOOTTIME;need(ioctl(clients[3],EVIOCSCLOCKID,&clk)==0,"REAL to BOOT with pending report");pending.revents=0;need(poll(&pending,1,0)==0,"reverse marker waits for complete new packet");t=micros(CLOCK_BOOTTIME);input(fd,0);for(int i=0;i<3;i++)button(clients[i],0);in_range(packet(clients[3],0,1),t,micros(CLOCK_BOOTTIME));
  dprintf(1,"EVDEV CLOCK %s QUEUE PRESENT PASS\n",ABI);
 }else dprintf(1,"EVDEV CLOCK %s QUEUE LEGACY PASS\n",ABI);
 for(int i=0;i<4;i++)need(close(clients[i])==0,"close own evdev");wait_type(fd,UHID_CLOSE);need(scan_outputs==(b==0?10u:4u),"one own scan output per input report");memset(&e,0,sizeof(e));e.type=UHID_DESTROY;sent(fd,&e,4);wait_type(fd,UHID_STOP);need(close(fd)==0,"close own UHID");
 dprintf(1,"EVDEV CLOCK %s MONO REAL PASS; BOOT %s\n",ABI,b==0?"PRESENT PASS":"ABSENT PASS");
}
int main(int argc,char **argv){if(getppid()!=1||argc!=2||strcmp(argv[1],"guest-only"))return 77;exercise();return 0;}
