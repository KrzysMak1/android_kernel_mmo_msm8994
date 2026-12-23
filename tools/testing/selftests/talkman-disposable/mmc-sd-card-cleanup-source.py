#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Read-only source/ownership ledger for SD initialization (no real MMC calls)."""
from pathlib import Path
import itertools
import re
import subprocess
import sys

ROOT = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[4]
def read(p): return (ROOT / p).read_text()
def blob(sha):
    return subprocess.check_output(['git', '-C', str(ROOT), 'cat-file', 'blob', sha], text=True)
def fn(src, name):
    m = re.search(r'^[A-Za-z_][\w \t*]*?\b'+name+r'\([^;{}]*\)\s*\n\{', src, re.M)
    if not m:
        raise ValueError(name)
    return src[m.start():src.index('\n}', m.end())+2]
def compact(s): return re.sub(r'\s+', '', re.sub(r'/\*.*?\*/','', s,flags=re.S))

sd = read('drivers/mmc/core/sd.c')
prior = blob('da970ce9d510b1d1ad3ecefb1ce35e258cfb6895')
f = fn(sd, 'mmc_sd_init_card')
old = fn(prior, 'mmc_sd_init_card')
bus = read('drivers/mmc/core/bus.c')
base = read('drivers/base/core.c')
kobject = read('lib/kobject.c')
core = read('drivers/mmc/core/core.c')
mmc_ops = read('drivers/mmc/core/mmc_ops.c')
sd_ops = read('drivers/mmc/core/sd_ops.c')
# Only this precise old function is pinned. Other independent source changes
# (including optional strict UHS init elsewhere in sd.c) can coexist.
commands = ['mmc_send_relative_addr(host, &card->rca)',
            'mmc_sd_get_csd(host, card)', 'mmc_select_card(card)']
expected = old
for cmd in commands:
    edge = 'err = ' + cmd + ';\n\t\tif (err)\n\t\t\treturn err;'
    assert expected.count(edge) == 1, cmd
    expected = expected.replace(edge, edge.replace('return err;', 'goto free_card;'))
fail = 0
def check(name, cond):
    global fail
    print(('PASS ' if cond else 'FAIL ') + name)
    fail += not cond
for cmd in commands:
    check('cleanup-edge:'+cmd, 'err = ' + cmd + ';\n\t\tif (err)\n\t\t\tgoto free_card;' in f)
check('entire-init-function-exact-donor-three-edges', f == expected)
check('pre-allocation-returns-unchanged', f[:f.index('card->type = MMC_TYPE_SD;')]==old[:old.index('card->type = MMC_TYPE_SD;')])
check('oldcard-is-borrowed-and-newcard-error-check', all(x in compact(f) for x in ('if(oldcard){if(memcmp(cid,oldcard->raw_cid,sizeof(cid))!=0)return-ENOENT;card=oldcard;', 'card=mmc_alloc_card(host,&sd_type);if(IS_ERR(card))returnPTR_ERR(card);')))
check('publish-on-success-and-free-only-new', 'host->card=card;return0;free_card:if(!oldcard)mmc_remove_card(card);returnerr;}' in compact(f))
# Actual software allocation/lifetime and existing unpublished cleanup, not
# execution of object allocation, driver or hardware operations.
alloc=compact(fn(bus,'mmc_alloc_card'))
remove=compact(fn(bus,'mmc_remove_card'))
release=compact(fn(bus,'mmc_release_card'))
check('backing-card-allocation-initializes-device-ref', 'card=kzalloc(sizeof(structmmc_card),GFP_KERNEL);' in alloc and 'device_initialize(&card->dev);' in alloc and 'card->dev.release=mmc_release_card;' in alloc)
check('existing-present-guard-before-device-del', 'if(mmc_card_present(card)){' in remove and remove.index('if(mmc_card_present(card)){') < remove.index('device_del(&card->dev);') < remove.index('put_device(&card->dev);'))
check('actual-release-chain-initial-then-put-ref', 'kobject_init(&dev->kobj,&device_ktype);' in compact(fn(base,'device_initialize')) and 'kref_init(&kobj->kref);' in compact(fn(kobject,'kobject_init_internal')) and 'atomic_set(&kref->refcount,1);' in compact(read('include/linux/kref.h')) and 'kobject_put(&dev->kobj);' in compact(fn(base,'put_device')) and 'kref_put(&kobj->kref,kobject_release);' in compact(fn(kobject,'kobject_put')) and 'dev->release(dev);' in compact(fn(base,'device_release')) and 'kfree(card);' in release)
check('unpublished-debugfs-and-empty-card-cleanup', 'debugfs_remove_recursive(card->debugfs_root);' in compact(fn(read('drivers/mmc/core/debugfs.c'),'mmc_remove_card_debugfs')) and 'if(IS_ERR_OR_NULL(dentry))return;' in compact(fn(read('fs/debugfs/inode.c'),'debugfs_remove_recursive')) and 'kfree(card->wr_pack_stats.packing_events);kfree(card->cached_ext_csd);put_device(&card->dev);' in remove and 'sdio_free_common_cis(card);kfree(card->info);kfree(card);' in release)
add=compact(fn(bus,'mmc_add_card'))
check('device-registration-after-host-publication', add.index('device_add(&card->dev)')<add.index('mmc_card_set_present(card);') and 'mmc_card_set_present(' not in f and compact(fn(sd,'mmc_attach_sd')).index('mmc_sd_init_card(host,host->ocr,NULL)')<compact(fn(sd,'mmc_attach_sd')).index('mmc_add_card(host->card)'))
check('all-existing-init-callers-preserved', all(fn(sd,n)==fn(prior,n) for n in ('mmc_sd_resume','mmc_sd_power_restore','mmc_attach_sd')))
check('native-command-synchronous-completion', 'mmc_wait_for_cmd(host,&cmd,MMC_CMD_RETRIES)' in compact(fn(sd_ops,'mmc_send_relative_addr')) and 'mmc_wait_for_cmd(host,&cmd,MMC_CMD_RETRIES)' in compact(fn(mmc_ops,'_mmc_select_card')) and 'mmc_wait_for_req(host,&mrq);returncmd->error;' in compact(fn(core,'mmc_wait_for_cmd')) and '__mmc_start_req(host,mrq);mmc_wait_for_req_done(host,mrq);' in compact(fn(core,'mmc_wait_for_req')))
check('csd-read-decode-before-cleanup', 'err=mmc_send_csd(card,card->raw_csd);if(err)returnerr;err=mmc_decode_csd(card);if(err)returnerr;' in compact(fn(sd,'mmc_sd_get_csd')) and 'MMC_SEND_CSD' in fn(mmc_ops,'mmc_send_csd'))

# Pure scalar model: derive the three real error edges and guarded common
# cleanup from source above. Model new/old/native/SPI and early/late errors.
# Ret/refs are integer tags only. No MMC calls, no card/device or IO.
edge = {}
for cmd in commands:
    # Distinguish exact adjacent error jump from other source text.
    m = re.search(r'err = '+re.escape(cmd)+r';\s*if \(err\)\s*(return err;|goto free_card;)',f)
    assert m, cmd
    edge[cmd] = m[1]=='goto free_card;'
cleanup_guard = 'free_card:if(!oldcard)mmc_remove_card(card);returnerr;}' in compact(f)
case_count=0; mismatches=[]
for oldcard,spi,uhs in itertools.product((False,True),repeat=3):
    # Oldcard retains one preexisting host-owned ref. New allocation adds one
    # private ref only after preallocation stages; branch-specific operations
    # are named scalar labels, not executed routines.
    steps = ['cid'] + (['mismatch'] if oldcard else ['alloc'])
    if not spi: steps += ['rca']
    if not oldcard: steps += ['csdread','csddecode']
    if not spi: steps += ['select']
    steps += ['setup'] + (['uhs'] if uhs else ['hs','width'])
    for first_error,err in itertools.product(steps+['success'],(-1,-5,-12,-84,-110)):
        case_count+=1
        held=int(oldcard); temporary=0; frees=0; published=int(oldcard); ret=0
        for stage in steps:
            if stage==first_error:
                ret=-2 if stage=='mismatch' else err
                if stage in ('rca','csdread','csddecode','select'):
                    cmd={'rca':commands[0], 'csdread':commands[1], 'csddecode':commands[1], 'select':commands[2]}[stage]
                    common=edge[cmd]
                else:
                    common=stage in ('setup','uhs','hs','width')
                if common and cleanup_guard and not oldcard:
                    frees+=temporary; temporary=0
                break
            if stage=='alloc': temporary=1
        else:
            published=1
            held+=temporary; temporary=0
        expect_frees=int(not oldcard and first_error not in ('cid','alloc','success'))
        expect_held=int(oldcard or first_error=='success')
        expect_pub=expect_held
        want=(0,expect_frees,expect_held,expect_pub,0 if first_error=='success' else -2 if first_error=='mismatch' else err)
        got=(temporary,frees,held,published,ret)
        if got!=want: mismatches.append((oldcard,spi,uhs,first_error,err,got,want))
check('symbolic-ownership-errors-and-success', not mismatches)
print(f'{case_count} pure scalar cases, {len(mismatches)} mismatches; no actual card/device/driver/IO operations.')
if mismatches: print('First mismatched symbolic state:',mismatches[0])
print(f'{fail} failed source/ledger clauses')
sys.exit(bool(fail))
