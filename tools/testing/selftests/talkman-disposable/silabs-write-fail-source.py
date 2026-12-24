#!/usr/bin/env python3
"""Exercise genuine driver functions with a neutral mocked transport.
Optional patch is applied only to a disposable copy. No device I2C operations.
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
static int write_rc[2],read_rc,read_stop,reads,writes,sleeps,status,err_code,malformed;
static int i2c_transfer(void *a, struct i2c_msg *msgs, int n) {
    (void)a;
    if(n!=1){malformed++;return -EINVAL;}
    if(msgs[0].flags & I2C_M_RD) {
        reads++;
        if(msgs[0].len!=READ_REG_NUM)malformed++;
        if(read_rc==1) {
            memset(msgs[0].buf,0,READ_REG_NUM);
            msgs[0].buf[0]=reads>=read_stop?status:0;
            msgs[0].buf[1]=err_code;
            msgs[0].buf[4]=0x57;
        }
        return read_rc;
    }
    if(msgs[0].len!=3 || msgs[0].buf[0]!=0x12 ||
       msgs[0].buf[1]!=0x34 || msgs[0].buf[2]!=0x56)malformed++;
    if(writes>=2){malformed++;return -EINVAL;}
    return write_rc[writes++];
}
static void msleep(int n) {if(n==100)sleeps++;else malformed++;}
'''
cases=r'''
static int good,total;
static void check(int predicate) { total++; if(predicate)good++; }
int main(void) {
    struct i2c_client client={0};
    struct silabs_fm_device radio={.client=&client,.write_buf={0x12,0x34,0x56}};
    const int results[]={-EAGAIN,-ENXIO,-EIO,-ETIMEDOUT,-EREMOTEIO,0,1,2};
    for(int first=0;first<(int)(sizeof(results)/sizeof(results[0]));first++)
    for(int second=0;second<(int)(sizeof(results)/sizeof(results[0]));second++)
    for(int stop=1;stop<=CTS_RETRY_COUNT;stop++)
    for(int st=0;st<256;st++) {
        write_rc[0]=results[first]; write_rc[1]=results[second];
        read_rc=1; read_stop=stop; status=st; err_code=BAD_CMD;
        reads=writes=sleeps=malformed=0;
        memset(radio.read_buf,0xff,sizeof(radio.read_buf));
        int ret=send_cmd(&radio,3);
        int write_result=write_rc[0]==1?1:write_rc[1];
        int expect_writes=write_rc[0]==1?1:2;
        check(writes==expect_writes);
        check(!malformed);
        if(write_result!=1) {
            const u8 empty[READ_REG_NUM]={0};
            check(ret==(write_result<0?write_result:-EIO));
            check(!reads && !sleeps);
            check(!memcmp(radio.read_buf,empty,READ_REG_NUM));
        } else {
            int done=(st & (ERR_BIT_MASK|CTS_INT_BIT_MASK))?stop:CTS_RETRY_COUNT;
            int expect=(st&ERR_BIT_MASK)?-EINVAL:(st&CTS_INT_BIT_MASK)?1:-ETIMEDOUT;
            check(ret==expect);
            check(reads==done);
            check(sleeps==(done==CTS_RETRY_COUNT && !(st&(ERR_BIT_MASK|CTS_INT_BIT_MASK)) ? done : done-1));
            check(radio.read_buf[0]==st && radio.read_buf[4]==0x57);
        }
    }
    for(int i=0;i<(int)(sizeof(results)/sizeof(results[0]));i++)
    for(int j=0;j<(int)(sizeof(results)/sizeof(results[0]));j++) {
        write_rc[0]=results[i];write_rc[1]=results[j];read_rc=-EREMOTEIO;
        reads=writes=sleeps=malformed=0;
        memset(radio.read_buf,0xff,sizeof(radio.read_buf));
        int ret=send_cmd(&radio,3),success=write_rc[0]==1||write_rc[1]==1;
        check(ret==(success?-EREMOTEIO:write_rc[1]<0?write_rc[1]:-EIO));
        check(reads==(success?2*CTS_RETRY_COUNT:0));
        check(!sleeps && !malformed);
        const u8 empty[READ_REG_NUM]={0};
        check(!memcmp(radio.read_buf,empty,READ_REG_NUM));
    }
    printf("%d/%d checks\n",good,total);
    return good!=total;
}
'''
with tempfile.TemporaryDirectory() as d:
    c=pathlib.Path(d)/"test.c"; binary=pathlib.Path(d)/"test"
    c.write_text(defs+"\n"+harness+"\n"+functions+"\n"+cases)
    subprocess.run(["cc","-O1","-g","-fsanitize=undefined","-fno-sanitize-recover=all",str(c),"-o",str(binary)],check=True)
    sys.exit(subprocess.run([str(binary)]).returncode)
