#!/usr/bin/env python3
"""Extract exact existing remount propagation decision. Neutral node identities only; no mount or namespace operations."""
import argparse,pathlib,tempfile,subprocess
p=argparse.ArgumentParser();p.add_argument('source',nargs='?',default=str(pathlib.Path(__file__).resolve().parents[4]/'fs/pnode.c'));a=p.parse_args()
s=pathlib.Path(a.source).read_text();i=s.index('void propagate_remount(struct mount *mnt)\n{');j=s.index('\n}',i)+2;body=s[i:j]
h=r'''
#include <assert.h>
#include <stdio.h>
#include <stddef.h>
struct super_operations {void (*copy_mnt_data)(void *,void *);};
struct super_block {struct super_operations *s_op;};
struct vfsmount {struct super_block *mnt_sb;void *data;};
struct mount {struct mount *mnt_parent;struct vfsmount mnt;void *mnt_mountpoint;};
static struct mount *order[4],*child[4];static unsigned ncalls,nlookup,nnext;static void *point;
static struct mount *propagation_next(struct mount *p,struct mount *origin){nnext++;if(p==origin)return order[0];for(int i=0;i<3;i++)if(p==order[i])return order[i+1];return NULL;}
static struct mount *__lookup_mnt(struct vfsmount *p,void *d,int dir){nlookup++;assert(d==point&&dir==0);for(int i=0;i<4;i++)if(order[i]&&p==&order[i]->mnt)return child[i];return NULL;}
static void record(void *dst,void *src){assert(dst&&src);ncalls++;*(int*)dst=*(int*)src;}
#define CHECK(x) do{if(!(x)){fprintf(stderr,"line %d failed: %s\n",__LINE__,#x);return 1;}}while(0)
'''
main=r'''
int main(void){
 struct super_operations ops={record},none={NULL};struct super_block sb={&ops},foreign={&ops},nocopy={&none};
 struct mount parent={0},p0={0},p1={0},p2={0};int wanted=17,valid=0,unrelated=23;static int key;point=&key;
 struct mount root={&parent,{&sb,&wanted},&key},same={0,{&sb,&valid},0},different={0,{&foreign,&unrelated},0},empty={0,{&sb,NULL},0};
 order[0]=&p0;order[1]=&p1;order[2]=&p2;order[3]=NULL;child[0]=&same;child[1]=&different;child[2]=NULL;
 propagate_remount(&root);CHECK(ncalls==1&&valid==wanted&&unrelated==23&&nlookup==3&&nnext==4);
 ncalls=nlookup=nnext=0;child[1]=&empty;propagate_remount(&root);CHECK(ncalls==1&&unrelated==23);
 ncalls=nlookup=nnext=0;root.mnt.data=NULL;propagate_remount(&root);CHECK(ncalls==0&&nlookup==0&&nnext==0);
 root.mnt.data=&wanted;root.mnt.mnt_sb=&nocopy;propagate_remount(&root);CHECK(ncalls==0&&nlookup==0&&nnext==0);
 puts("actual neutral remount identity cases=4; original parent traversal retained");return 0;
}
'''
with tempfile.TemporaryDirectory() as d:
 f=pathlib.Path(d)/'t.c';f.write_text(h+'\n'+body+'\n'+main);out=f.with_suffix('');subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror',str(f),'-o',str(out)],check=True);subprocess.run([str(out)],check=True)
