#!/usr/bin/env python3
"""Read-only actual source/no-replace scalar contracts; no real mapping calls."""
from pathlib import Path
import hashlib
import re
import subprocess
import sys

root = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[4]
def read(path): return (root/path).read_text()
def blob(sha):
    return subprocess.check_output(['git', '-C', str(root), 'cat-file', 'blob', sha],text=True)
def git_blob(path):
    data=(root/path).read_bytes()
    return hashlib.sha1(f'blob {len(data)}\0'.encode()+data).hexdigest()
def compact(s): return re.sub(r'\s+', '', re.sub(r'/\*.*?\*/', '', s, flags=re.S))
def fn(s,name):
    m=re.search(r'^(?:static )?(?:unsigned long|int|void)\s+'+name+r'\([^;{}]*\)\n\{',s,re.M)
    if not m: return ''
    return compact(s[m.start():s.index('\n}',m.end())+2])

mm=read('mm/mmap.c'); oldmm=blob('2b70159c4833c898be47532ee46fcbd653bdf5d6')
nommu=read('mm/nommu.c'); oldnommu=blob('c133a23b00e01c8b9b1b95176a85b9f8fb679029')
kgsl=read('drivers/gpu/msm/kgsl.c'); oldkgsl=blob('6d2c1e06e5ec0c70aeb27ae19106472c86a5383f')
common=read('include/uapi/asm-generic/mman-common.h')
config=read('init/Kconfig'); oldconfig=blob('469eb30c707db2905618cc20eb0742f1308a92f6')
# Standard donor names, including special independent arch ABI values, without
# accidentally treating alpha's MAP_HUGETLB as a no-replace request.
headers={
 'include/uapi/asm-generic/mman-common.h':('cffa24afa1b11b8a4559f09e605e89a4a418418d',0x100000),
 'arch/alpha/include/uapi/asm/mman.h':('89aa66d042446f66d2b3f0c7785306928d1a3d71',0x200000),
 'arch/mips/include/uapi/asm/mman.h':('2cc814051867b2ef9f685685b9a52dd65353b576',0x100000),
 'arch/parisc/include/uapi/asm/mman.h':('e09ac1523427caeacc0197b1e978f068bb4f2db0',0x100000),
 'arch/xtensa/include/uapi/asm/mman.h':('0fa4878a56b2825fd8c8fbf3d9e5d62f1589a0ae',0x100000),
}
def constant_matches(path,value):
    matches=re.findall(r'^#define\s+MAP_FIXED_NOREPLACE\s+(0x[0-9a-fA-F]+)',read(path),re.M)
    return len(matches)==1 and int(matches[0],16)==value

dom=fn(mm,'do_mmap_pgoff'); olddom=fn(oldmm,'do_mmap_pgoff')
area=fn(mm,'get_unmapped_area'); oldarea=fn(oldmm,'get_unmapped_area')
region=fn(mm,'__mmap_region'); oldregion=fn(oldmm,'mmap_region')
wrapper=fn(mm,'mmap_region')
nom=fn(nommu,'do_mmap_pgoff'); oldnom=fn(oldnommu,'do_mmap_pgoff')
kg=fn(kgsl,'kgsl_get_unmapped_area'); oldkg=fn(oldkgsl,'kgsl_get_unmapped_area')
assert dom and olddom and area and oldarea and oldregion and wrapper and nom and oldnom and kg and oldkg
flag='boolnoreplace=IS_ENABLED(CONFIG_TALKMAN_MAP_FIXED_NOREPLACE)&&(flags&MAP_FIXED_NOREPLACE);'
addr_decl='unsignedlongrequested_addr;'
off='if(noreplace&&!IS_ENABLED(CONFIG_TALKMAN_MAP_FIXED_NOREPLACE))return-EOPNOTSUPP;'
force='if(noreplace)flags|=MAP_FIXED;'
requested='requested_addr=addr;'
getarea='addr=get_unmapped_area(file,addr,len,pgoff,flags);if(addr&~PAGE_MASK)returnaddr;'
collision=('if(noreplace){if(addr!=requested_addr)return-EINVAL;'
           'if(find_vma_intersection(mm,addr,addr+len))return-EEXIST;}')
region_call='addr=__mmap_region(file,addr,len,vm_flags,pgoff,noreplace);'
region_sig='staticunsignedlong__mmap_region(structfile*file,unsignedlongaddr,unsignedlonglen,vm_flags_tvm_flags,unsignedlongpgoff,boolnoreplace)'
old_region_sig='unsignedlongmmap_region(structfile*file,unsignedlongaddr,unsignedlonglen,vm_flags_tvm_flags,unsignedlongpgoff)'
legacy_region=old_region_sig+'{return__mmap_region(file,addr,len,vm_flags,pgoff,false);}'
no_unmap='if(noreplace)return-EEXIST;'
kg_validate='ret=get_unmapped_area(NULL,addr,len,pgoff,flags);if(!ret||IS_ERR_VALUE(ret))gotoput;'
kg_check=('if(IS_ENABLED(CONFIG_TALKMAN_MAP_FIXED_NOREPLACE)&&(flags&MAP_FIXED_NOREPLACE)){'
          'if(ret!=addr){ret=-EINVAL;gotoput;}'
          'if(find_vma_intersection(current->mm,addr,addr+len)){ret=-EEXIST;gotoput;}}')
kg_map='ret_val=kgsl_check_gpu_addr_collision(private,entry,addr,len,0,0,0);'
normalized_dom=(dom.replace(flag,'',1).replace(addr_decl,'',1).replace(force,'',1)
    .replace(requested,'',1).replace(collision,'',1)
    .replace(region_call,'addr=mmap_region(file,addr,len,vm_flags,pgoff);',1))
normalized_region=(region.replace(region_sig,old_region_sig,1)
    .replace('if(noreplace||!(vm_flags&MAP_FIXED))','if(!(vm_flags&MAP_FIXED))',1)
    .replace(no_unmap,'',1))
section=re.search(r'^config TALKMAN_MAP_FIXED_NOREPLACE\n(.*?)(?=\nconfig |\Z)',config,re.M|re.S)
immutable={
 'mm/util.c':'f3b65d3ad199f3b2efb53bc07e155b8dc92f7629',
 'include/linux/mm.h':'02dda93149f49d203ef87e8ba52696dcc0814cd0',
 'arch/arm64/kernel/sys.c':'df20b79188549ef6771207c77d0b97e420c2fcd0',
 'arch/arm64/include/asm/unistd32.h':'fe6b42538132ff27168fd0bb222f976a853a11bc',
 'arch/arm64/include/asm/memory.h':'993bce527b8552d379c62b6082703b1438e80436',
 'mm/fremap.c':'1fb6bfe39d8cd54fdb9ff5333244623b84920cc6',
 'arch/tile/mm/elf.c':'743c951c61b061b516e1bb3ea06b397e42700d91',
 'security/security.c':'781bfbf26ac9bd5abbeada396a3a485672482821',
 'arch/arm64/mm/mmap.c':'d3cfc2df5de3e3c9c3f5ab2dce286a29caf5e910',
 'drivers/android/binder.c':'f1ad735e0fc6e79eac5a74a88463b82103f37f98',
 'arch/arm/include/uapi/asm/mman.h':'41f99c573b93c918843ccbcd50ea2640bcb5e3ac',
}
# Preserve the earlier exact unrelated freezer option as well as this
# fixture's originally pinned Kconfig. This is not a broad allowlist.
freezer_delta='config TALKMAN_CGROUP_V2_FREEZER\n\tbool "Talkman cgroup v2 freezer and cgroup.kill"\n\tdefault n\n\thelp\n\t  Add cgroup.freeze, cgroup.kill and the "frozen" key of\n\t  cgroup.events to the default (v2) hierarchy, as used by the\n\t  process management of current Android releases. The cgroup v1\n\t  freezer is not changed.\n\n\t  Say N if userspace does not require it.\n\n'
checks={
 'canonical-native-compat-and-independent-arch-uapi':all(constant_matches(p,v) for p,(_,v) in headers.items()),
 'no-other-uapi-flag-change':all(re.sub(r'^#define\s+MAP_FIXED_NOREPLACE[^\n]*\n','',read(p),flags=re.M)==blob(sha) for p,(sha,_) in headers.items()),
 'only-added-kconfig-option': bool(section and config.count(freezer_delta)==1 and config.replace(freezer_delta,'',1).replace(section.group(0)+'\n','',1)==oldconfig),
 'target-limited-default-off-option':bool(section and 'depends on ARM64 && MMU && !ARM64_64K_PAGES && !HUGETLBFS' in section.group(1) and 'default n' in section.group(1) and 'CONFIG_TALKMAN_MAP_FIXED_NOREPLACE=y' not in read('arch/arm64/configs/mmo_defconfig')),
 'disabled-mm-retains-old-hint-policy':flag in dom and off not in dom and normalized_dom==olddom and 'disabled the flag is ignored (ordinary mmap semantics)' in section.group(1),
 'nommu-unchanged-legacy-policy':nommu==oldnommu and 'MAP_FIXED_NOREPLACE' not in nom,
 'fixed-address-internal-before-rounding':force+'if(!(flags&MAP_FIXED))addr=round_hint_to_min(addr);' in dom,
 'original-request-after-existing-length-and-offset-validation':requested+getarea+collision in dom,
 'half-open-exact-range-after-real-area-validation':collision in dom and 'if(vma&&end_addr<=vma->vm_start)vma=NULL;' in compact(read('include/linux/mm.h')),
 'no-ordinary-mmap-validation-access-return-change':normalized_dom==olddom,
 'selected-real-address-validation-and-existing-lsm-unchanged':area==oldarea and 'if(addr>TASK_SIZE-len)return-ENOMEM;' in area and 'error=security_mmap_addr(addr);' in area,
 'region-new-request-ownership-forwarded':region_call in dom and region.startswith(region_sig),
 'new-request-no-reclaim-or-destructive-munmap':
     'if(noreplace||!(vm_flags&MAP_FIXED))return-ENOMEM;' in region and
     'if(find_vma_links(mm,addr,addr+len,&prev,&rb_link,&rb_parent)){'+no_unmap+'if(do_munmap(mm,addr,len))' in region,
 'existing-region-driver-behavior-unchanged':normalized_region==oldregion,
 'unchanged-public-legacy-region-wrapper':wrapper==legacy_region,
 'kgsl-only-after-existing-validated-fixed-address-before-real-gpu-map':kg_validate+kg_check+kg_map in kg,
 'kgsl-ordinary-map-and-put-flow-unchanged':kg.replace(kg_check,'',1)==oldkg,
 'exact-current-native-compat-lock-security-binder-external-callers':all(git_blob(p)==sha for p,sha in immutable.items()),
}
for name,ok in checks.items():print('PASS' if ok else 'FAIL',name)
assert all(checks.values()), f'{sum(checks.values())}/{len(checks)} source contracts'

# Hypothetical path labels and integer intervals only; actual source boundaries
# verified above. No operation on kernel, file, process or mapped memory.
from itertools import product
PAGE=4096
# Independently stated mathematical intersection for positive intervals.
def overlap(a,b,c,d):
    return max(a,c)<min(b,d)

def candidate_intersects(request,occupied):
    a,b=request
    # find_vma(start): first VMA with vm_end > start, then vm_start < end.
    vma=next((v for v in occupied if v[1]>a),None)
    return vma is not None and vma[0]<b

cases=0
for width in (32,39):
    cap=1<<width
    anchors=(0,1,PAGE,2*PAGE,4*PAGE,cap-2*PAGE,cap-PAGE,cap-1,cap)
    # Model actual alignment/bounds validation, not DAC/LSM decisions.
    for a,l in product(anchors,(0,1,PAGE-1,PAGE,PAGE+1,2*PAGE,cap-PAGE,cap,cap+1, (1<<64)-1)):
        rounded=((l+PAGE-1)&((1<<64)-1))&~(PAGE-1)
        valid=l>0 and rounded>0 and rounded<=cap and a<=cap-rounded and a%PAGE==0
        possible=l>0 and a%PAGE==0 and l<=cap and a>=0 and a+((l+PAGE-1)//PAGE)*PAGE<=cap
        assert valid==possible,(width,a,l,valid,possible)
        if valid:
            request=(a,a+rounded)
            # Include both endpoint adjacency, prefix, suffix, containment,
            # exact equality, interior, empty occupancy across finite bounds.
            xs=sorted(set(x for x in (0,a-PAGE,a,a+PAGE,a+rounded-PAGE,a+rounded,a+rounded+PAGE,cap) if 0<=x<=cap))
            spans=[(x,y) for x in xs for y in xs if x<y]
            for v in [()] + [(s,) for s in spans] + [(s,t) for s in spans for t in spans if s[1]<=t[0]]:
                expected=any(overlap(*request,*x) for x in v)
                assert candidate_intersects(request,v)==expected,(request,v)
                cases+=1
        else: cases+=1

# Source-order labels for actual selected KGSL branch and generic core. These
# are hypothetical outcomes, not a simulator of graphics/CPU memory.
# An unexpected second overlap tests the defensive CPU guard, not a claim
# that the selected locked path could actually acquire an overlapping VMA.
def path_sequence(enabled,flag,fixed,area_ok,relocated,collision,second_overlap):
    noreplace=flag and enabled
    if not area_ok:
        sequence=['existing-validation-error']
    elif noreplace and relocated:
        sequence=['validated','reject-other-area']
    elif noreplace and collision:
        sequence=['validated','cpu-conflict']
    else:
        sequence=['validated','gpu-branch-label']
        if noreplace and second_overlap:
            sequence+=['region-conflict']
        elif not noreplace and fixed and (collision or second_overlap):
            sequence+=['old-replace-label']
        else:
            sequence+=['old-map-label']
    return sequence

paths=0
for enabled, flag, fixed, area_ok, relocated, collision, second_overlap in product((False,True),repeat=7):
    noreplace=flag and enabled
    sequence=path_sequence(enabled,flag,fixed,area_ok,relocated,collision,second_overlap)
    if noreplace: assert 'old-replace-label' not in sequence
    if noreplace and (not area_ok or relocated or collision):
        assert 'gpu-branch-label' not in sequence
    if flag and not enabled:
        # Unknown-bit behavior: identical to the legacy mapping request.
        # An explicit MAP_FIXED still carries the old destructive contract.
        assert sequence==path_sequence(False,False,fixed,area_ok,relocated,collision,second_overlap)
        if area_ok and fixed and (collision or second_overlap):
            assert 'old-replace-label' in sequence
        if not fixed: assert 'old-replace-label' not in sequence
    paths+=1
print(f'PASS: {cases} pure integer native/compat alignment/size/intersection cases; {paths} symbolic path order combinations.')
print('Source contracts and scalar math only; no runtime or mapping operation.')
