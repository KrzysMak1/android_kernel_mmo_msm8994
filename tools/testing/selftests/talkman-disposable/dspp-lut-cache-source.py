#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Neutral source/scalar check of accepted LUT input consistency; no user copies or display operations."""
from pathlib import Path
import itertools, re, subprocess, sys
ROOT = Path(sys.argv[1]).resolve() if len(sys.argv)>1 else Path(__file__).resolve().parents[4]
def read(p): return (ROOT/p).read_text()
def blob(sha): return subprocess.check_output(['git','-C',str(ROOT),'cat-file','blob',sha],text=True)
def fn(s,n):
 m = re.search(r'^[A-Za-z_][\w \t*]*?\b'+n+r'\([^;{}]*\)\s*\n\{',s,re.M)
 assert m,n
 return s[m.start():s.index('\n}',m.end())+2]
def cp(s): return re.sub(r'\s+','',re.sub(r'/\*.*?\*/','',s,flags=re.S))
old=blob('fc70cba2e07a07e1aaa36fd17bde0d24fef79901')
src=read('drivers/video/msm/mdss/mdss_mdp_pp.c')
names=('mdss_mdp_igc_lut_config','mdss_mdp_argc_config')
current={n:fn(src,n) for n in names}; expected={n:fn(old,n) for n in names}
def rep(n,a,b):
 assert expected[n].count(a)==1,(n,a)
 expected[n]=expected[n].replace(a,b)
igc,pgc=names
# Exact source projection permits only staging in the existing user branches.
rep(igc,'\t\t} else {\n\t\t\tif (copy_from_user(\n','\t\t} else {\n\t\t\t/* Shared staging is serialized by mdss_pp_mutex. */\n\t\t\tstatic u32 c0c1_staged[IGC_LUT_ENTRIES];\n\t\t\tstatic u32 c2_staged[IGC_LUT_ENTRIES];\n\n\t\t\tif (copy_from_user(\n')
for plane,staging in (('c0c1','c0c1_staged'),('c2','c2_staged')):
 rep(igc,'copy_from_user(\n\t\t\t\t&mdss_pp_res->igc_lut_'+plane+'[disp_num][0],','copy_from_user(\n\t\t\t\t'+staging+',')
rep(igc,'\t\t}\n\t\tmdss_pp_res->igc_disp_cfg[disp_num] = *config;',
 '\t\t\tmemcpy(&mdss_pp_res->igc_lut_c0c1[disp_num][0],\n\t\t\t\tc0c1_staged, config->len * sizeof(u32));\n\t\t\tmemcpy(&mdss_pp_res->igc_lut_c2[disp_num][0],\n\t\t\t\tc2_staged, config->len * sizeof(u32));\n\t\t}\n\t\tmdss_pp_res->igc_disp_cfg[disp_num] = *config;')
rep(pgc,'\t} else {\n\t\tr_size =','\t} else {\n\t\tstruct mdp_ar_gc_lut_data r_staged[GC_LUT_SEGMENTS];\n\t\tstruct mdp_ar_gc_lut_data g_staged[GC_LUT_SEGMENTS];\n\t\tstruct mdp_ar_gc_lut_data b_staged[GC_LUT_SEGMENTS];\n\n\t\tr_size =')
for plane in 'rgb':
 rep(pgc,'copy_from_user(&mdss_pp_res->gc_lut_'+plane+'[disp_num][0],','copy_from_user('+plane+'_staged,')
rep(pgc,'\n\t\t*pgc_ptr = *config;',
 '\n\t\tmemcpy(&mdss_pp_res->gc_lut_r[disp_num][0], r_staged, r_size);\n\t\tmemcpy(&mdss_pp_res->gc_lut_g[disp_num][0], g_staged, g_size);\n\t\tmemcpy(&mdss_pp_res->gc_lut_b[disp_num][0], b_staged, b_size);\n\n\t\t*pgc_ptr = *config;')
I,P=(cp(current[n]) for n in names)
fails=0
checks=0
def check(n,yes):
 global fails,checks
 checks+=1; fails+=not yes; print(('PASS ' if yes else 'FAIL ')+n)
for n in names: check('exact-source-function:'+n,current[n]==expected[n])
check('same-existing-input-counts',I.count('copy_from_user(')==2 and P.count('copy_from_user(')==3)
check('unchanged-mutex-region',all(s.count('mutex_lock(&mdss_pp_mutex);')==s.count('mutex_unlock(&mdss_pp_mutex);')==1 for s in (I,P)))
check('no-new-lock-dynamic-alloc-or-hardware-call',all(not any(t in s for t in ('kmalloc(','kzalloc(','vmalloc(','kfree(','mutex_init(')) for s in (I,P)))
def section(s,start,end): return s[s.index(start):s.index(end,s.index(start))]
# Entire input-kernel and all existing READ paths identical including clock
# and copyback/errno. On 32-bit compat this remains native input processing,
# not a guarantee of transactional outer ioctl output-copy or physical apply.
O_I,O_P=(cp(fn(old,n)) for n in names)
check('IGC-existing-read-and-kernel-input-unchanged',section(I,'if(config->ops&MDP_PP_OPS_READ)','}else{if(copy_from_kernel)')==section(O_I,'if(config->ops&MDP_PP_OPS_READ)','}else{if(copy_from_kernel)') and section(I,'if(copy_from_kernel){','}else{')==section(O_I,'if(copy_from_kernel){','}else{'))
check('PGC-existing-read-unchanged',section(P,'if(config->flags&MDP_PP_OPS_READ)','}else{')==section(O_P,'if(config->flags&MDP_PP_OPS_READ)','}else{'))
igc_user=section(I,'}else{if(copy_from_kernel)','mdss_pp_res->igc_disp_cfg[disp_num]=*config;')
pgc_user=section(P,'r_size=config->num_r_stages','*pgc_ptr=*config;')
igc_decl='staticu32c0c1_staged[IGC_LUT_ENTRIES];staticu32c2_staged[IGC_LUT_ENTRIES];' in I
pgc_decl=all('structmdp_ar_gc_lut_data'+p+'_staged[GC_LUT_SEGMENTS];' in P for p in 'rgb')
def after_inputs(s,copy_calls,publish_calls):
 if not all(s.count(c)==1 for c in copy_calls+publish_calls): return False
 return all(s.index(a)<s.index(b) for a,b in itertools.product(copy_calls,publish_calls)) and [s.index(c) for c in copy_calls]==sorted(s.index(c) for c in copy_calls) and [s.index(c) for c in publish_calls]==sorted(s.index(c) for c in publish_calls)
icopies=['copy_from_user('+p+'_staged,config->'+field+',config->len*sizeof(u32))' for p,field in (('c0c1','c0_c1_data'),('c2','c2_data'))]
ipub=['memcpy(&mdss_pp_res->igc_lut_'+p+'[disp_num][0],'+p+'_staged,config->len*sizeof(u32));' for p in ('c0c1','c2')]
pcopies=['copy_from_user('+p+'_staged,config->'+p+'_data,'+p+'_size)' for p in 'rgb']
ppub=['memcpy(&mdss_pp_res->gc_lut_'+p+'[disp_num][0],'+p+'_staged,'+p+'_size);' for p in 'rgb']
# Ignore the preserved IGC kernel memcpy branch, test only its user else.
user_i=igc_user[igc_user.index('}else{',igc_user.index('if(copy_from_kernel)')):]
# User-copy conditions are nested in if(...), giving an extra ')'.
igc_staged=igc_decl and after_inputs(user_i,icopies,ipub) and all(c+'){ret=-EFAULT;gotoigc_config_exit;}' in user_i for c in icopies)
pgc_staged=pgc_decl and after_inputs(pgc_user,pcopies,ppub) and all(c+'){ret=-EFAULT;gotoargc_config_exit;}' in pgc_user for c in pcopies)
check('IGC-existing-user-copies-only-private-serialized-stage',igc_staged and 'copy_from_user(&mdss_pp_res' not in user_i)
check('PGC-all-three-user-copies-before-any-live-publish',pgc_staged and 'copy_from_user(&mdss_pp_res' not in pgc_user)
check('PGC-existing-prefix-sizes-and-original-range',all(p+'_size=config->num_'+p+'_stages*sizeof(structmdp_ar_gc_lut_data);' in P for p in 'rgb') and 'if(r_size>tbl_size||g_size>tbl_size||b_size>tbl_size||r_size==0||g_size==0||b_size==0)' in P)
check('IGC-existing-exact-length', 'if(config->len!=IGC_LUT_ENTRIES)return-EINVAL;' in I)
check('metadata-pointers-dirty-after-input-path-unchanged',I[I.index('mdss_pp_res->igc_disp_cfg[disp_num]=*config;'):]==O_I[O_I.index('mdss_pp_res->igc_disp_cfg[disp_num]=*config;'):] and P[P.index('*pgc_ptr=*config;'):]==O_P[O_P.index('*pgc_ptr=*config;'):])
check('resource-shared-per-display-ownership-unchanged',section(src,'struct mdss_pp_res_type {','static DEFINE_MUTEX(mdss_pp_mutex);')==section(old,'struct mdss_pp_res_type {','static DEFINE_MUTEX(mdss_pp_mutex);'))
for n in ('pp_mixer_setup','pp_dspp_setup','mdss_mdp_pp_setup_locked','mdss_mdp_pp_resume','mdss_mdp_pp_init','mdss_mdp_pp_term','mdss_mdp_limited_lut_igc_config','mdss_mdp_pcc_config'):
 check('unchanged:'+n,fn(src,n)==fn(old,n))
setup=cp(fn(src,'mdss_mdp_pp_setup_locked'))
check('both-mixers-program-under-existing-config-mutex',setup.index('mutex_lock(&mdss_pp_mutex);')<setup.index('pp_mixer_setup(disp_num,ctl->mixer_left);')<setup.index('pp_dspp_setup(disp_num,ctl->mixer_right);')<setup.index('mutex_unlock(&mdss_pp_mutex);'))
header=read('include/uapi/linux/msm_mdp.h'); hw=read('drivers/video/msm/mdss/mdss_mdp_hwio.h')
check('real-bounded-native-layout',all('uint8_tnum_'+p+'_stages;' in cp(header) for p in 'rgb') and 'structmdp_ar_gc_lut_data{uint32_tx_start;uint32_tslope;uint32_toffset;};' in cp(header) and '#defineIGC_LUT_ENTRIES256' in cp(hw) and '#defineGC_LUT_SEGMENTS16' in cp(hw))
overlay=cp(read('drivers/video/msm/mdss/mdss_mdp_overlay.c')); compat=cp(read('drivers/video/msm/mdss/mdss_compat_utils.c'))
check('existing-dispatch-and-compat-entry', 'ret=mdss_mdp_igc_lut_config(' in overlay and 'ret=mdss_mdp_argc_config(' in overlay and 'ret=mdss_fb_do_ioctl(info,cmd,(unsignedlong)pp);' in compat and 'ret=__to_user_lut_cfg_data(' in compat)
# Integer-only accepted state identity. Each component's bits represent
# symbolic changed prefix entries, not bytes or actual LUT/cache content.
# User copy completion count is abstract. Rejection must preserve exact old
# accepted state; success changes exactly requested prefixes, not tails.
def result(counts,stop,stage):
 masks=tuple((1<<n)-1 for n in counts)
 if stop==len(counts): return masks,1
 # Old path can change earlier successfully accepted prefixes and an
 # abstract partial current prefix before returning error. Staging keeps
 # all rejected input outside accepted state. No copies performed here.
 return ((0,)*len(counts) if stage else tuple(m if i<stop else (1 if i==stop else 0) for i,m in enumerate(masks))),0
cases=bad=0
for counts,staged in [(p,pgc_staged) for p in itertools.product(range(1,17),repeat=3)]+[((256,256),igc_staged)]:
 for stop in range(len(counts)+1):
  actual,dirty=result(counts,stop,staged)
  success=stop==len(counts)
  wanted=tuple((1<<n)-1 for n in counts) if success else (0,)*len(counts)
  # Both independent destinations and old metadata labels stay the same;
  # next accepted request replaces just prefixes (no stale staged values).
  cases+=1; bad+=actual!=wanted or dirty!=int(success)
  retry,flag=result(counts,len(counts),staged)
  cases+=1; bad+=retry!=tuple((1<<n)-1 for n in counts) or flag!=1
print(f'Neutral integer outcomes: {cases-bad}/{cases}; mismatches={bad}')
print(f'Source invariants: {checks-fails}/{checks}')
raise SystemExit(bool(fails or bad))
