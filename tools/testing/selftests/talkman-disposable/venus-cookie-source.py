#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Exercise the actual firmware-cookie acquisition branch with opaque fake handles.
No actual firmware, clocks, IOMMU, or hardware are accessed."""
import pathlib, subprocess, sys, tempfile
root = pathlib.Path(sys.argv[1]) if len(sys.argv)>1 else pathlib.Path(__file__).resolve().parents[4]
s=(root/'drivers/media/platform/msm/vidc/venus_hfi.c').read_text()
p=s.index('static int venus_hfi_load_fw(void *dev)')
a=s.index('\tif ((!device->res->use_non_secure_pil && !device->res->firmware_base)',p)
b=s.index('\tdevice->power_enabled = true;',a)
branch=s[a:b]
c=r'''
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define ERR_PTR(x) ((void *)(intptr_t)(x))
#define PTR_ERR(x) ((long)(intptr_t)(x))
#define IS_ERR_OR_NULL(x) (!(x) || (uintptr_t)(x)>=(uintptr_t)-4095)
#define VIDC_ERR 0
#define dprintk(...) ((void)0)
struct res {int use_non_secure_pil, firmware_base;};
struct dev {struct res *res; struct {struct {void *cookie;} fw;} resources;};
static int token, calls, cleanup, checks, failures;
static void *next;
static void *subsystem_get(const char *n){if(strcmp(n,"venus")) return NULL;calls++;return next;}
static int selected(struct dev *device){int rc=0;
BRANCH
return rc;
fail_load_fw:cleanup++;return rc;}
#define CHECK(x) do { checks++; if (!(x)) { failures++; printf("FAIL %s\n",#x); } } while(0)
int main(void){
  struct res res={0,0};struct dev d={.res=&res};void *good=&token;
  next=ERR_PTR(-EAGAIN);CHECK(selected(&d)==-ENOMEM&&calls==1&&cleanup==1);CHECK(d.resources.fw.cookie==NULL);
  next=good;CHECK(selected(&d)==0&&calls==2&&d.resources.fw.cookie==good);
  CHECK(selected(&d)==0&&calls==2);
  d.resources.fw.cookie=0;calls=cleanup=0;next=0;
  CHECK(selected(&d)==-ENOMEM&&calls==1&&cleanup==1&&d.resources.fw.cookie==NULL);
  next=good;CHECK(selected(&d)==0&&calls==2&&d.resources.fw.cookie==good);
  d.resources.fw.cookie=0;res.firmware_base=1;CHECK(selected(&d)==0&&calls==2);
  res.use_non_secure_pil=1;next=ERR_PTR(-EIO);CHECK(selected(&d)==-ENOMEM&&calls==3&&cleanup==2&&d.resources.fw.cookie==NULL);
  next=ERR_PTR(-EAGAIN);CHECK(selected(&d)==-ENOMEM&&calls==4&&cleanup==3&&d.resources.fw.cookie==NULL);
  next=good;CHECK(selected(&d)==0&&calls==5&&cleanup==3&&d.resources.fw.cookie==good);
  printf("Venus branch: %d/%d neutral checks\n",checks-failures,checks);
  return !!failures;
}
'''.replace('BRANCH',branch)
with tempfile.TemporaryDirectory() as d:
    p=pathlib.Path(d)
    (p/'test.c').write_text(c)
    subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-O2','-fsanitize=undefined','-fno-sanitize-recover=all',str(p/'test.c'),'-o',str(p/'test')],check=True)
    sys.exit(subprocess.run([str(p/'test')]).returncode)
