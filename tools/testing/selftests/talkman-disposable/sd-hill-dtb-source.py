#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Check optional Hill variant DTB structural difference; no device operations."""
import hashlib, pathlib, os, struct, subprocess, sys, tempfile
root=pathlib.Path(sys.argv[1]).resolve(); dtc=pathlib.Path(sys.argv[2]).resolve()
p=root/'arch/arm64/boot/dts/mmo/compat'
sha=lambda bs:hashlib.sha256(bs).hexdigest()
original=(p/'talkman-camera-duke.dtb').read_bytes()
city=(p/'cityman-preserved.dtb').read_bytes()
assert sha(original)=='937a740d154c3cd53364e075cb6635dbf5ce7e8e5785f01dca35f2f1a2a21c26'
assert sha(city)=='42303af184d71fa2521ffc1ad08a4426d52b6d95e93335367ba9366d0b7b7c7f'
def parse(data):
    magic,total,off,strings,res,version,compat,boot,ssize,size=struct.unpack_from('>10I',data)
    assert magic==0xd00dfeed and total==len(data)
    stack=[]; props={}; nodes=set(); i=off
    while i<off+size:
        op=struct.unpack_from('>I',data,i)[0]; i+=4
        if op==1:
            end=data.index(b'\0',i);stack.append(data[i:end].decode());i=(end+4)&~3
            nodes.add('/'.join(stack))
        elif op==2:stack.pop()
        elif op==3:
            ln,noff=struct.unpack_from('>2I',data,i);i+=8
            start=strings+noff; name=data[start:data.index(b'\0',start)].decode()
            props[('/'.join(stack),name)]=data[i:i+ln]; i=(i+ln+3)&~3
        elif op==4:continue
        elif op==9:break
        else:raise AssertionError(op)
    assert not stack
    return (version,compat,boot,data[res:off]),nodes,props
with tempfile.TemporaryDirectory() as td:
    old=pathlib.Path(td)/'old.py';old.write_bytes(subprocess.check_output(['git','-C',str(root),'show','dce19c6e494a80ff8dc3f4f1202c44fe2e1924eb:arch/arm64/boot/dts/mmo/compat/make-talkman-hill-dtb.py']))
    old_dtb=pathlib.Path(td)/'old.dtb';new_dtb=pathlib.Path(td)/'new.dtb'
    env=dict(os.environ);env.pop('TALKMAN_HILL_LOW_LEVEL',None);env.pop('TALKMAN_HILL_HIGH_LEVEL',None)
    for gen,out in ((old,old_dtb),(p/'make-talkman-hill-dtb.py',new_dtb)):
        subprocess.run([sys.executable,str(gen),str(dtc),str(p/'talkman-camera-duke.dtb'),str(out)],check=True,env=env)
    a=old_dtb.read_bytes(); b=new_dtb.read_bytes()
    h,n,x=parse(a); H,N,y=parse(b)
    missing=set(x)-set(y);added=set(y)-set(x);changed={k for k in set(x)&set(y) if x[k]!=y[k]}
    print('old',len(a),sha(a),'new',len(b),sha(b))
    print('nodes',len(n),'properties',len(x),'removed',sorted(missing),'added',sorted(added),'changed',sorted(changed))
    expected={(path,'regulator-always-on') for (path,k),v in x.items() if k=='regulator-name' and v in (b'pm8994_l13\0',b'pm8994_l21\0')}
    assert len(expected)==2 and h==H and n==N and not added and not changed
    assert missing==expected and all(x[k]==b'' for k in expected), 'expected precisely the two card supply properties removed'
    assert (p/'talkman-camera-duke.dtb').read_bytes()==original and (p/'cityman-preserved.dtb').read_bytes()==city
print('PASS: variant-only two property removals, pinned DTBs unchanged')
