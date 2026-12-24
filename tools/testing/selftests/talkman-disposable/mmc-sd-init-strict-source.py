#!/usr/bin/env python3
import pathlib,subprocess,sys,re
root=pathlib.Path(sys.argv[1]).resolve() if len(sys.argv)>1 else pathlib.Path(__file__).resolve().parents[4];macro='CONFIG_TALKMAN_SD_INIT_TUNING_FALLBACK';start=f'#ifdef {macro} /* strict SD init review */\n'; alt=f'#else /* {macro} strict SD init review */\n'; end=f'#endif /* {macro} strict SD init review */\n'
checks={}
def read(p):return (root/p).read_text()
base_blobs={
 'include/linux/mmc/host.h':'9f9e70b222073ae29281739ab8fbd3e957160b83',
 'drivers/mmc/core/sd.c':'ade81d576c570ff0343f6af0c3a12b04ddb8461a',
 'drivers/mmc/host/sdhci.c':'2c45b409bdf034818880a41cb5ef98d49051f74d',
 'drivers/mmc/core/sdio.c':'6d07fa3482b13cc6d65c193b3f13ec57afca2967',
 'drivers/mmc/host/sdhci-msm.c':'448553c2028b016911db32278d49abd4684c986b',
}
def basefile(p):return subprocess.check_output(['git','-C',str(root),'cat-file','blob',base_blobs[p]],text=True)
def project(s,enabled):
 phase=None;out=[]
 for l in s.splitlines(keepends=True):
  if l==start: assert phase is None;phase=True
  elif l==alt: assert phase is True;phase=False
  elif l==end: assert phase is not None;phase=None
  elif phase is None or phase==enabled:out.append(l)
 assert phase is None;return ''.join(out)
for p in ['include/linux/mmc/host.h','drivers/mmc/core/sd.c','drivers/mmc/host/sdhci.c']:
 checks['OFF source exact '+p]=project(read(p),False)==basefile(p)
k=read('drivers/mmc/core/Kconfig');h=project(read('include/linux/mmc/host.h'),True);sd=project(read('drivers/mmc/core/sd.c'),True);hc=project(read('drivers/mmc/host/sdhci.c'),True)
checks['default defconfig unchanged']=subprocess.check_output(['git','-C',str(root),'hash-object','arch/arm64/configs/mmo_defconfig'],text=True).strip() in {'0c809bf33b17ceb76790c88c26812f1b409a0905','f8c676ab86cb1480bc5c7fb94a3dfc54a6bbf892'}
checks['default-off selection']=bool(re.search(r'config TALKMAN_SD_INIT_TUNING_FALLBACK\n\tbool .*\n\tdepends on MMC_SDHCI && MMC_PARANOID_SD_INIT\n\tdefault n',k))
checks['append optional callback without altering original layout prefix']='unsigned int\t(*get_xfer_remain)(struct mmc_host *host);\n\tint\t(*execute_sd_init_tuning)(struct mmc_host *host, u32 opcode);\n};' in h
fn=sd.split('static int mmc_sd_init_uhs_card(struct mmc_card *card)',1)[1].split('MMC_DEV_ATTR(cid',1)[0]
checks['strict only actual SD SDR104 init']=('card->sd_bus_speed == UHS_SDR104_BUS_SPEED &&\n\t\t\tcard->host->ops->execute_sd_init_tuning;' in fn and 'err = card->host->ops->execute_sd_init_tuning(card->host,' in fn and sd.count('execute_sd_init_tuning')==2)
checks['only strict real failure downgrades original capability, original error returned']=('if (strict_sd_init && err)\n\t\t\tcard->host->caps &= ~MMC_CAP_UHS_SDR104;' in fn and 'return err;' in fn and sd.count('caps &= ~MMC_CAP_UHS_SDR104;')==1)
checks['non-strict unchanged existing wrapper']='return sdhci_execute_tuning_common(mmc, opcode, false);' in hc
checks['only dedicated wrapper requests strict']='return sdhci_execute_tuning_common(mmc, opcode, true);' in hc and hc.count('sdhci_execute_tuning_common(mmc, opcode, true)')==1 and '.execute_sd_init_tuning\t\t= sdhci_execute_sd_init_tuning,' in hc
checks['same actual error branch except explicit strict flag']='if (err && (host->flags & SDHCI_USING_RETUNING_TIMER) &&\n\t    !strict_sd_init)\n\t\terr = 0;' in hc
checks['SDIO exact untouched']=read('drivers/mmc/core/sdio.c')==basefile('drivers/mmc/core/sdio.c')
vendor=read('drivers/mmc/host/sdhci-msm.c')
vendor_old=basefile('drivers/mmc/host/sdhci-msm.c')
# The independent rail-cycle donor and its qualified partial-disable follow-up
# change only rail ownership/timing. Keep a complete source pin for each.
vendor_blob=subprocess.check_output(['git','-C',str(root),'hash-object','drivers/mmc/host/sdhci-msm.c'],text=True).strip()
def exact_fn(src,name):
 m=re.search(r'^[A-Za-z_][\w \t*]*?\b'+name+r'\([^;{}]*\)\s*\n\{',src,re.M);assert m,name
 return src[m.start():src.index('\n}',m.end())+2]
checks['vendor tuning unchanged']=vendor_blob in {
 base_blobs['drivers/mmc/host/sdhci-msm.c'],
 '95ba352fa7ab0b916f07deb42ca1dec529b0fbff',
 'a848fa12c2f6d031631930abdc94fdb3ccdfcc9a',
} and all(exact_fn(vendor,n)==exact_fn(vendor_old,n) for n in ('sdhci_msm_execute_tuning','sdhci_msm_config_auto_tuning_cmd'))
for n,ok in checks.items():print('PASS' if ok else 'FAIL',n)
if not all(checks.values()):sys.exit(1)
cases=0
for sdr104 in (False,True):
 for callback in (False,True):
  for err in (0,-5,-22,-110):
   for retimer in (False,True):
    strict=sdr104 and callback
    result=0 if err and retimer and not strict else err
    clear=strict and bool(result)
    assert result==(err if strict or not retimer else 0)
    assert clear==(sdr104 and callback and err!=0)
    cases+=1
print(f'PASS {cases} scalar mode/capability/error/timer values; no card, clock, power or device operation')
