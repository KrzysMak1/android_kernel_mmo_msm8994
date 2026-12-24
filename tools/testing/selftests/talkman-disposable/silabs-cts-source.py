#!/usr/bin/env python3
"""Extract genuine driver functions and compile against neutral transport model.
No kernel hardware, device or I2C operations are performed.
"""
import pathlib,re,subprocess,sys,tempfile
if len(sys.argv)>3: raise SystemExit('usage: script [KERNEL_REPO [REV]]')
repo=pathlib.Path(sys.argv[1]).resolve() if len(sys.argv)>1 else pathlib.Path(__file__).resolve().parents[4]
rev=sys.argv[2] if len(sys.argv)>2 else None
p="drivers/media/radio/silabs/radio-silabs"
def get(suffix):return subprocess.check_output(["git","-C",str(repo),"show",f"{rev}:{p}.{suffix}"],text=True) if rev else (repo/f"{p}.{suffix}").read_text()
src,header=get("c"),get("h")
def function(name):
    start=src.index("static int "+name+"(")
    end=src.index("\n}",start)+2
    return src[start:end]
functions="\n".join(function(name) for name in ("silabs_fm_i2c_read","silabs_fm_i2c_write","read_cts_bit","send_cmd"))
defs="\n".join(line for line in header.splitlines() if re.match(r'^#define (BAD_\w+|ERR_BIT_MASK|CTS_INT_BIT_MASK|READ_REG_NUM|WRITE_REG_NUM|CTS_RETRY_COUNT)\b',line))
harness=r'''
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
typedef uint8_t u8;
typedef uint16_t u16;
#define FMDERR(...) do {} while(0)
#define FMDBG(...) do {} while(0)
#define I2C_M_RD 1
struct i2c_msg { int addr,len,flags; u8 *buf; };
struct i2c_client { int addr; void *adapter; };
struct silabs_fm_device { struct i2c_client *client; u8 write_buf[WRITE_REG_NUM],read_buf[READ_REG_NUM],cmd; };
static int write_rc,read_before_rc,read_final_rc,read_stop,reads,writes,sleeps,status,err_code;
static int i2c_transfer(void *a, struct i2c_msg *msgs, int n) {
    (void)a;
    if(n!=1)return -EINVAL;
    if(msgs[0].flags & I2C_M_RD) {
        reads++;
        int step = (reads+1)/2;
        /* Use an independent per-outer-call counter when non-success invokes twice. */
        int rc = read_before_rc;
        if(read_before_rc == 1)step=reads;
        if(step>=read_stop)rc=read_final_rc;
        if(rc==1) {
            msgs[0].buf[0]=step>=read_stop?status:0;
            msgs[0].buf[1]=err_code;
        }
        return rc;
    }
    writes++;
    return write_rc;
}
static void msleep(int n) {if(n==100)sleeps++;}
'''
cases=r'''
static int good,total;
static void check(int predicate) { total++; if(predicate)good++; }
int main(void) {
    struct i2c_client client={0};
    struct silabs_fm_device radio={.client=&client};
    const int codes[]={BAD_CMD,BAD_ARG1,BAD_ARG2,BAD_ARG3,BAD_ARG4,BAD_ARG5,BAD_ARG6,BAD_ARG7,BAD_PROP,BAD_BOOT_MODE,0x55};
    for(int stop=1;stop<=CTS_RETRY_COUNT;stop++) {
      for(int st=0;st<256;st++) {
        for(int code=0;code<(int)(sizeof(codes)/sizeof(codes[0]));code++) {
          read_before_rc=read_final_rc=write_rc=1;
          read_stop=stop;status=st;err_code=codes[code];
          reads=writes=sleeps=0;
          memset(radio.read_buf,0xff,sizeof(radio.read_buf));
          int ret=send_cmd(&radio,1);
          int done=(st & (ERR_BIT_MASK|CTS_INT_BIT_MASK))?stop:CTS_RETRY_COUNT;
          int expect=(st&ERR_BIT_MASK)?-EINVAL:(st&CTS_INT_BIT_MASK)?1:-ETIMEDOUT;
          check(ret==expect);
          check(writes==1 && reads==done);
          check(sleeps==(done==CTS_RETRY_COUNT && !(st&(ERR_BIT_MASK|CTS_INT_BIT_MASK)) ? done : done-1));
          check(radio.read_buf[0]==st);
        }
      }
    }
    for(int ret=-5;ret<=0;ret++) {
      for(int outer=1;outer<=CTS_RETRY_COUNT;outer++) {
        read_before_rc=read_final_rc=ret;read_stop=outer;write_rc=1;
        reads=writes=sleeps=0;status=CTS_INT_BIT_MASK;
        int got=send_cmd(&radio,1);
        check(got==(ret<0?ret:-ETIMEDOUT));
        check(reads==2*CTS_RETRY_COUNT && writes==1);
        check(sleeps==(ret==0?CTS_RETRY_COUNT:0));
        check(radio.read_buf[0]==0);
      }
    }
    /* Standalone pre-POWER_UP polling remains exactly as it was. */
    read_before_rc=read_final_rc=write_rc=1;
    read_stop=1;status=0;reads=writes=sleeps=0;
    check(read_cts_bit(&radio)==1 && reads==CTS_RETRY_COUNT && writes==0);
    printf("%d/%d checks\\n",good,total);
    return good!=total;
}
'''
with tempfile.TemporaryDirectory() as d:
    c=pathlib.Path(d)/"test.c"; binary=pathlib.Path(d)/"test"
    c.write_text(defs+"\n"+harness+"\n"+functions+"\n"+cases.replace(r'\\n',r'\n'))
    subprocess.run(["cc","-O1","-g","-fsanitize=undefined","-fno-sanitize-recover=all",str(c),"-o",str(binary)],check=True)
    sys.exit(subprocess.run([str(binary)]).returncode)
