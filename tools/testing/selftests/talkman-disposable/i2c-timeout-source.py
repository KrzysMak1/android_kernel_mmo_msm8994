#!/usr/bin/env python3
"""Neutral test of actual I2C core/consumer statements, no kernel/device I/O."""
import pathlib, subprocess, re, sys, tempfile
if len(sys.argv)>3: raise SystemExit('usage: script [KERNEL_REPO [REV]]')
repo=pathlib.Path(sys.argv[1]).resolve() if len(sys.argv)>1 else pathlib.Path(__file__).resolve().parents[4]
rev=sys.argv[2] if len(sys.argv)>2 else None
def read(path):
 return subprocess.check_output(['git','-C',str(repo),'show',f'{rev}:{path}'],text=True) if rev else (repo/path).read_text()
core=read('drivers/i2c/i2c-core.c'); dev=read('drivers/i2c/i2c-dev.c'); nfc=read('drivers/nfc/nq-nci.c'); header=read('include/linux/i2c.h');
assert re.search(r'int timeout;\s*/\* in jiffies \*/',header)
def unique(pattern,text):
 m=re.findall(pattern,text,re.M|re.S); assert len(m)==1, pattern; return m[0]
register=unique(r'(if \(adap->timeout == 0\)\s*adap->timeout = [^;]+;)',core)
ioctl=unique(r'(client->adapter->timeout = msecs_to_jiffies\(arg \* 10\);)',dev)
nfcset=unique(r'(client->adapter->timeout = msecs_to_jiffies\(250\);)',nfc)
transfer=unique(r'(int __i2c_transfer\(struct i2c_adapter \*adap, struct i2c_msg \*msgs, int num\)\n\{.*?\n\})\nEXPORT_SYMBOL\(__i2c_transfer\);',core)
pre='''#include <assert.h>\n#include <stdio.h>\n#include <stdint.h>\n#include <limits.h>\n#include <errno.h>\n#define time_after(a,b) ((long)((b)-(a))<0)\nstatic unsigned long jiffies; static unsigned HZ;\n/* Exact small positive msec->jiffy ceiling; saturation not exercised. */\nstatic unsigned long msecs_to_jiffies(unsigned long n) { return (n*HZ+999)/1000; }\nstruct i2c_msg {int unused;}; struct i2c_adapter;\nstruct i2c_algorithm {int(*master_xfer)(struct i2c_adapter*,struct i2c_msg*,int);};\nstruct i2c_adapter {int timeout,retries; const struct i2c_algorithm *algo;};\nstruct i2c_client {struct i2c_adapter *adapter;};\nstatic unsigned calls,step,success_after;\nstatic int adapter_xfer(struct i2c_adapter *a,struct i2c_msg *m,int n) {(void)a;(void)m;calls++;jiffies+=step;return calls>=success_after?n:-EAGAIN;}\nstatic const struct i2c_algorithm algo = {adapter_xfer};\n'''
wrappers=f'\nstatic void reg_timeout(struct i2c_adapter *adap) {{ {register} }}\nstatic void ioctl_timeout(struct i2c_client *client,unsigned long arg) {{ {ioctl} }}\nstatic void nfc_timeout(struct i2c_client *client) {{ {nfcset} }}\n'
body='''
int main(void) { unsigned checks=0,errors=0; const unsigned clocks[]={100,250,300,1000}; const unsigned args[]={1,3,7,10,20,50,100,200,500};
for(unsigned h=0;h<sizeof(clocks)/sizeof(clocks[0]);h++){HZ=clocks[h];for(unsigned mode=0;mode<11;mode++){struct i2c_adapter a={0,20,&algo};struct i2c_client c={&a};unsigned long intended;
if(mode==0){reg_timeout(&a);intended=HZ;}else if(mode==1){nfc_timeout(&c);intended=msecs_to_jiffies(250);}else{ioctl_timeout(&c,args[mode-2]);intended=msecs_to_jiffies(args[mode-2]*10);}
if(mode!=0){int orig=a.timeout;reg_timeout(&a);assert(a.timeout==orig);}
for(unsigned w=0;w<2;w++)for(unsigned s=1;s<=4;s++)for(unsigned lim=0;lim<3;lim++)for(unsigned good=0;good<3;good++){
step=s*(unsigned)(intended/7+1); a.retries=lim==0?0:lim==1?3:20;success_after=good==0?UINT_MAX:good==1?1:4; calls=0;jiffies=w?ULONG_MAX-intended/2:1000;
unsigned maxcalls=(unsigned)a.retries+1;unsigned until=(unsigned)(intended/step)+1;if(until<maxcalls)maxcalls=until;if(success_after<maxcalls)maxcalls=success_after;
int expected=(maxcalls>=success_after)?1:-EAGAIN;int actual=__i2c_transfer(&a,NULL,1); checks++;if(calls!=maxcalls||actual!=expected){errors++;if(errors<=12)printf("HZ=%u mode=%u wrap=%u step=%u retries=%d expected %u/%d got %u/%d\\n",HZ,mode,w,step,a.retries,maxcalls,expected,calls,actual);}
}}} printf("%u / %u actual extracted source cases pass\\n",checks-errors,checks);return errors?1:0;}
'''
with tempfile.TemporaryDirectory() as t:
 p=pathlib.Path(t); (p/'candidate.c').write_text(pre+wrappers+transfer+body)
 subprocess.run(['cc','-Wall','-Wextra','-Werror','-std=c99','-fsanitize=undefined',str(p/'candidate.c'),'-o',str(p/'candidate')],check=True)
 raise SystemExit(subprocess.run([str(p/'candidate')]).returncode)
