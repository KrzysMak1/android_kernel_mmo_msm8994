#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Run the actual SDHCI MSM regulator functions against inert reference and clock records."""
import pathlib, re, subprocess, sys, tempfile
root=pathlib.Path(sys.argv[1]) if len(sys.argv)>1 else pathlib.Path(__file__).resolve().parents[4]
s=(root/'drivers/mmc/host/sdhci-msm.c').read_text()
def extract(name,struct=False):
    a=s.index(('struct ' if struct else 'static ')+name) if struct else re.search(r'^static [^\n]*\b'+name+r'\(',s,re.M).start()
    b=s.index('{',a)
    end=b+1
    n=1
    while n:
        n += (s[end]=='{')-(s[end]=='}'); end+=1
    return s[a:end]+(';' if struct else '')
structs='\n'.join(extract(n,True) for n in ('sdhci_msm_reg_data','sdhci_msm_slot_reg_data'))
fns='\n'.join(extract(n) for n in ('sdhci_msm_vreg_enable','sdhci_msm_vreg_disable','sdhci_msm_vdd_wait_off','sdhci_msm_vdd_note_off','sdhci_msm_setup_vreg') if re.search(r'^static [^\n]*\b'+n+r'\(',s,re.M))
constant=re.search(r'^#define SDHCI_MSM_VREG_MIN_OFF_US .*$',s,re.M)
c=r'''
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint32_t u32;
typedef int64_t s64, ktime_t;
#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))
#define pr_err(...) ((void)0)
#define pr_debug(...) ((void)0)
struct regulator { int use_count, shared, always, fail_enable, fail_disable, fail_status, fail_hpm, fail_voltage, n_enable,n_disable,n_hpm,n_voltage; };
STRUCTS
struct sdhci_msm_pltfm_data {struct sdhci_msm_slot_reg_data *vreg_data;};
static s64 now, wait_lo, wait_hi;
static int waits;
static ktime_t ktime_get(void){return now;}
static s64 ktime_us_delta(ktime_t a,ktime_t b){return a-b;}
static void usleep_range(s64 lo,s64 hi){wait_lo=lo;wait_hi=hi;waits++;now+=lo;}
static int regulator_enable(struct regulator*r){r->n_enable++;if(r->fail_enable)return r->fail_enable;if(!r->always)r->use_count++;return 0;}
static int regulator_disable(struct regulator*r){r->n_disable++;if(r->fail_disable)return r->fail_disable;if(!r->always){if(!r->use_count)return -1;r->use_count--;}return 0;}
static int regulator_is_enabled(struct regulator*r){return r->fail_status?r->fail_status:!!(r->always||r->shared||r->use_count);}
static int sdhci_msm_vreg_set_optimum_mode(struct sdhci_msm_reg_data*v,int x){v->reg->n_hpm++;return v->reg->fail_hpm;}
static int sdhci_msm_vreg_set_voltage(struct sdhci_msm_reg_data*v,int l,int h){v->reg->n_voltage++;return v->reg->fail_voltage;}
CONSTANT
FNS
static int checks, failures;
#define T(x) do{checks++;if(!(x)){failures++;printf("FAIL %s\n",#x);}}while(0)
struct unit {struct regulator r[2];struct sdhci_msm_reg_data v[2];struct sdhci_msm_slot_reg_data slot;struct sdhci_msm_pltfm_data p;};
static void init(struct unit*u){memset(u,0,sizeof(*u));u->v[0].reg=&u->r[0];u->v[1].reg=&u->r[1];u->slot.vdd_data=&u->v[0];u->slot.vdd_io_data=&u->v[1];u->p.vreg_data=&u->slot;now=100000;waits=0;wait_lo=wait_hi=0;}
static int on(struct unit*u){return sdhci_msm_setup_vreg(&u->p,true,false);}
static int off(struct unit*u){return sdhci_msm_setup_vreg(&u->p,false,false);}
int main(void){
 struct unit u;
 init(&u);T(!on(&u));T(!on(&u));T(u.r[0].n_hpm==2&&u.r[1].n_hpm==2);
 T(u.r[0].n_voltage==1&&u.r[1].n_voltage==1);
 T(u.r[0].n_enable==1&&u.r[1].n_enable==1);
 T(!off(&u));T(!u.r[0].use_count&&!u.r[1].use_count);
 const int offsets[]={0,1,34999,35000,35001,90000};
 for(unsigned i=0;i<sizeof(offsets)/sizeof(offsets[0]);i++){
  init(&u);T(!on(&u)&&!off(&u));now+=offsets[i];
  T(!on(&u));int left=35000-offsets[i];if(left>0)T(waits==1&&wait_lo==left&&wait_hi==left+1000);else T(!waits);
  int previous=waits;T(!on(&u)&&waits==previous);
 }
 init(&u);T(!on(&u)&&!off(&u));now+=20000;T(!off(&u));now+=5000;T(!on(&u));T(waits==1&&wait_lo==10000);
 init(&u);u.r[0].always=1;T(!on(&u)&&!off(&u)&&!on(&u)&&waits==0);
 init(&u);u.r[0].shared=1;T(!on(&u)&&!off(&u)&&!on(&u)&&waits==0);
 init(&u);u.r[0].fail_status=-5;T(!on(&u)&&!off(&u)&&!on(&u)&&waits==0);
 init(&u);u.slot.vdd_data=NULL;T(!on(&u)&&!off(&u)&&!on(&u)&&waits==0);
 init(&u);u.p.vreg_data=NULL;T(!on(&u)&&!off(&u)&&waits==0);
 init(&u);u.r[0].fail_hpm=-7;T(on(&u)==-7&&u.r[0].n_enable==0&&u.r[1].n_enable==0);
 init(&u);u.r[0].fail_voltage=-8;T(on(&u)==-8&&u.r[0].n_enable==0);
 init(&u);u.r[0].fail_enable=-9;T(on(&u)==-9&&!u.v[0].is_enabled);
 init(&u);T(!on(&u));u.r[1].fail_disable=-10;T(off(&u)==-10);u.r[1].fail_disable=0;T(!on(&u)&&waits==1&&wait_lo==35000);
 init(&u);T(!on(&u));u.r[0].fail_hpm=-7;T(off(&u)==-7&&!u.v[0].is_enabled&&!u.r[0].use_count);u.r[0].fail_hpm=0;now+=5000;T(!on(&u)&&waits==1&&wait_lo==30000);
 init(&u);T(!on(&u));u.r[0].fail_voltage=-8;T(off(&u)==-8&&!u.v[0].is_enabled&&!u.r[0].use_count);u.r[0].fail_voltage=0;now+=10000;T(!on(&u)&&waits==1&&wait_lo==25000);
 init(&u);T(!on(&u));u.r[0].fail_disable=-10;T(off(&u)==-10&&u.v[0].is_enabled&&u.r[0].use_count==1);u.r[0].fail_disable=0;T(!on(&u)&&!waits);
 init(&u);u.r[0].shared=1;T(!on(&u));u.r[1].fail_disable=-10;T(off(&u)==-10);u.r[1].fail_disable=0;T(!on(&u)&&!waits);
 init(&u);u.r[0].always=1;T(!on(&u));u.r[1].fail_disable=-10;T(off(&u)==-10);u.r[1].fail_disable=0;T(!on(&u)&&!waits);
 init(&u);u.r[0].fail_status=-5;T(!on(&u));u.r[1].fail_disable=-10;T(off(&u)==-10);u.r[1].fail_disable=0;T(!on(&u)&&!waits);
 init(&u);T(!on(&u));u.r[1].fail_disable=-10;T(off(&u)==-10);now+=20000;T(off(&u)==-10);u.r[1].fail_disable=0;now+=5000;T(!on(&u)&&waits==1&&wait_lo==10000);
 printf("SDHCI rail lifecycle: %d/%d neutral checks\n",checks-failures,checks);
 return !!failures;
}
'''.replace('STRUCTS',structs).replace('CONSTANT',constant.group() if constant else '').replace('FNS',fns)
with tempfile.TemporaryDirectory() as d:
 p=pathlib.Path(d);(p/'test.c').write_text(c)
 subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-Wno-unused-function','-Wno-unused-parameter','-Wno-sign-compare','-O2','-fsanitize=undefined','-fno-sanitize-recover=all',str(p/'test.c'),'-o',str(p/'test')],check=True)
 sys.exit(subprocess.run([str(p/'test')]).returncode)
