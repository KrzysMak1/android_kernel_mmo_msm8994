#!/usr/bin/env python3
"""Read exact cleanup paths and count neutral ownership tokens; never allocate, mount, or fault-inject."""
import argparse,pathlib,re
p=argparse.ArgumentParser();p.add_argument('source',nargs='?',default=str(pathlib.Path(__file__).resolve().parents[4]/'fs/namespace.c'));a=p.parse_args();s=pathlib.Path(a.source).read_text()
def extract(start):
 i=s.index(start);j=s.index('\n}',i)+2;return s[i:j]
free=extract('static void free_vfsmnt(');alloc=extract('static struct mount *alloc_vfsmnt(');kern=extract('\nvfs_kern_mount(struct file_system_type');clone=extract('static struct mount *clone_mnt(');normal=extract('static inline void mntfree(')
assert free.count('kfree(mnt->mnt.data);')==1
assert free.count('mnt_free_id(mnt);')==1
assert free.count('kmem_cache_free(mnt_cache, mnt);')==1
assert alloc.count('mnt_free_id(mnt);')==1 and 'free_vfsmnt(mnt)' not in alloc
assert 'mnt->mnt.data = NULL;' in alloc
assert normal.count('free_vfsmnt(mnt);')==1 and 'deactivate_super(sb);' in normal
cases=[('data allocation error',re.search(r'if \(!mnt->mnt.data\)\s*\{[^}]+\}',kern).group(),True,False),('mount_fs error',re.search(r'if \(IS_ERR\(root\)\)\s*\{[^}]+\}',kern).group(),True,True),('clone out_free',clone[clone.index(' out_free:'):],True,True)]
failed=0
for name,body,has_id,may_data in cases:
 complete=body.count('free_vfsmnt(mnt);'); ids=body.count('mnt_free_id(mnt);')+complete; data=body.count('kfree(mnt->mnt.data);')+complete
 good=complete==1 and ids==1 and data==1 # complete owner handles NULL data as well as allocated data
 print(('PASS' if good else 'FAIL'),name,'complete',complete,'id cleanup',ids,'data cleanup',data)
 failed+=not good
assert 'mnt_alloc_group_id(mnt)' in clone and 'goto out_free;' in clone
assert 'return ERR_PTR(-ENOMEM);' in kern and 'return ERR_CAST(root);' in kern and 'return ERR_PTR(err);' in clone
assert not failed,f'{failed} cleanup paths duplicate complete owner releases'
print('Actual source ownership: three failure exits and normal release/partial allocator unchanged; no operations performed.')
