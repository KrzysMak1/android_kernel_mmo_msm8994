#!/usr/bin/env python3
"""Source-derived scalar event test; no actual DMA, locks, files or module operations."""
from pathlib import Path
import subprocess
import tempfile
import sys

ROOT = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[4]


def main():
    core = (ROOT / 'drivers/base/dma-buf.c').read_text()
    anon = (ROOT / 'fs/anon_inodes.c').read_text()
    for name in ('ENODEV', 'ENOENT', 'ENOMEM'):
        assert f'ERR_PTR(-{name})' in anon
    start = 'struct dma_buf *dma_buf_export_with_info('
    assert start in core, 'must have actual distinct export-info API'
    # Execute exact production control-flow on scalar mock records. These
    # are not kernel objects and no collaborating operation touches hardware,
    # actual module refs, backing allocations, file descriptors or locks.
    flow = core[core.index(start):core.index('EXPORT_SYMBOL_GPL(dma_buf_export_with_info);')]
    old_start = core.index('struct dma_buf *dma_buf_export_named(')
    legacy = core[old_start:core.index('EXPORT_SYMBOL_GPL(dma_buf_export_named);')]
    release = core[core.index('static int dma_buf_release('):
                   core.index('static int dma_buf_mmap_internal(')]
    template = r'''
#include <assert.h>
#include <stdbool.h>
#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#define WARN_ON(x) (x)
#define BUG_ON(x) assert(!(x))
#define BUILD_BUG_ON(x) _Static_assert(!(x), #x)
#define ARCH_KMALLOC_MINALIGN 64
#define GFP_KERNEL 0
#define container_of(p,t,m) ((t *)((char *)(p) - offsetof(t,m)))
struct inode { int fixture_only; };
struct reservation_object { int initialized; };
struct module { bool live; unsigned refs; };
struct dma_buf;
struct file_operations { int fixture_only; };
struct file { const struct file_operations *f_op; void *private_data; };
struct dma_buf_ops {
    int map_dma_buf, unmap_dma_buf, kmap_atomic, kmap, mmap;
    void (*release)(struct dma_buf *);
};
struct dma_buf {
    struct file *file;
    struct reservation_object *resv;
    const struct dma_buf_ops *ops;
    const char *exp_name;
    size_t size;
    unsigned vmapping_counter;
    int lock, attachments, list_node;
    void *priv;
};
struct dma_buf_owned {
    struct dma_buf dmabuf;
    struct reservation_object reservation;
    struct module *owner;
    bool owns_reservation;
};
struct dma_buf_export_info {
    const char *exp_name;
    struct module *owner;
    const struct dma_buf_ops *ops;
    size_t size;
    int flags;
    struct reservation_object *resv;
    void *priv;
};
static struct dma_buf_owned storage;
#define wrapper (storage.dmabuf)
static struct reservation_object external_record;
static struct module owner_record;
static struct file_operations dma_buf_fops;
static struct file prior_file, good_file, wrong_file;
static int marker;
static struct { int lock, head; } db_list;
struct err_record { int code; };
static struct err_record errors[]={{-EINVAL},{-ENODEV},{-ENOENT},{-ENOMEM},{-ENFILE}};
static unsigned cases;
enum step { OWNER_GET=1, WRAPPER_ALLOC, RESV_INIT, FILE_ATTEMPT,
            RESV_FINI, WRAPPER_CLEANUP, WRAPPER_LOCK_INIT, ATTACHMENTS_INIT,
            LIST_LOCK, LIST_ADD, LIST_UNLOCK, EXPORTER_RELEASE, LIST_DELETE,
            OWNER_PUT };
static enum step trace[24];
static unsigned count;
static bool alloc_ok;
static int file_error;
static void record(enum step s) { assert(count < 24); trace[count++] = s; }
static void *err_ptr(int code)
{
    for (unsigned i=0;i<sizeof(errors)/sizeof(errors[0]);i++)
        if (errors[i].code == code) return &errors[i];
    assert(0);
    return NULL;
}
static int ptr_err(const void *p)
{
    for (unsigned i=0;i<sizeof(errors)/sizeof(errors[0]);i++)
        if (p == &errors[i]) return errors[i].code;
    return 0;
}
#define ERR_PTR(n) err_ptr(n)
#define PTR_ERR(p) ptr_err(p)
#define IS_ERR(p) (ptr_err(p) != 0)
static int try_module_get(struct module *owner)
{
    assert(owner == &owner_record && !owner->refs);
    record(OWNER_GET);
    if (!owner->live) return 0;
    owner->refs++;
    return 1;
}
static void module_put(struct module *owner)
{
    assert(owner == &owner_record && owner->refs == 1);
    owner->refs--;
    record(OWNER_PUT);
}
static void *kzalloc(size_t sz, int flags)
{
    assert(sz == sizeof(storage) && flags == GFP_KERNEL);
    record(WRAPPER_ALLOC);
    return alloc_ok ? &storage : NULL; /* never allocate anything */
}
static void kfree(struct dma_buf_owned *owned)
{
    assert(owned == &storage && !owned->reservation.initialized);
    record(WRAPPER_CLEANUP); /* never free anything */
}
static void reservation_object_init(struct reservation_object *reservation)
{
    assert(reservation == &storage.reservation && !reservation->initialized);
    assert(wrapper.resv == reservation && storage.owns_reservation);
    reservation->initialized = 1;
    record(RESV_INIT);
}
static void reservation_object_fini(struct reservation_object *reservation)
{
    assert(reservation == &storage.reservation && reservation->initialized);
    reservation->initialized = 0;
    record(RESV_FINI);
}
static void mock_exporter_release(struct dma_buf *dmabuf)
{
    assert(dmabuf == &wrapper && dmabuf->resv->initialized);
    if (storage.owner) assert(storage.owner->refs == 1);
    if (!storage.owns_reservation) {
        assert(dmabuf->resv == &external_record);
        /* Model the exporter dropping its last backing reference. */
        external_record.initialized = 0;
    }
    record(EXPORTER_RELEASE);
}
static const struct dma_buf_ops ops = {
    1,1,1,1,1,mock_exporter_release
};
static struct file *anon_inode_getfile(const char *name,
        const struct file_operations *fops, struct dma_buf *dmabuf, int flags)
{
    assert(strcmp(name, "dmabuf") == 0 && fops == &dma_buf_fops);
    assert(dmabuf == &wrapper && dmabuf->priv == &marker && flags == 2);
    assert(dmabuf->size == 32 && dmabuf->ops == &ops);
    assert(dmabuf->resv->initialized);
    assert(dmabuf->resv == (storage.owns_reservation ? &storage.reservation : &external_record));
    if (storage.owner) assert(storage.owner->refs == 1);
    record(FILE_ATTEMPT);
    if (file_error) return err_ptr(file_error);
    good_file.private_data = dmabuf;
    good_file.f_op = fops;
    return &good_file;
}
static int is_dma_buf_file(struct file *file) { return file->f_op == &dma_buf_fops; }
static void mutex_init(int *lock) { assert(lock == &wrapper.lock); record(WRAPPER_LOCK_INIT); }
static void INIT_LIST_HEAD(int *a) { assert(a == &wrapper.attachments); record(ATTACHMENTS_INIT); }
static void mutex_lock(int *lock) { assert(lock == &db_list.lock); record(LIST_LOCK); }
static void list_add(int *node, int *head) {
    assert(node == &wrapper.list_node && head == &db_list.head);
    record(LIST_ADD);
}
static void list_del(int *node) { assert(node == &wrapper.list_node); record(LIST_DELETE); }
static void mutex_unlock(int *lock) { assert(lock == &db_list.lock); record(LIST_UNLOCK); }
''' + flow + legacy + release + r'''
static void reset(void)
{
    memset(&storage, 0, sizeof(storage));
    memset(trace, 0, sizeof(trace));
    count = 0;
    alloc_ok = true;
    file_error = 0;
    owner_record.live = true;
    owner_record.refs = 0;
    external_record.initialized = 1;
    wrapper.file = &prior_file;
}
static struct dma_buf_export_info info(bool external, bool modular)
{
    return (struct dma_buf_export_info) {
        .exp_name="fixture", .owner=modular ? &owner_record : NULL,
        .ops=&ops, .size=32, .flags=2, .priv=&marker,
        .resv=external ? &external_record : NULL
    };
}
static void expect(const enum step *wanted, unsigned n)
{
    assert(count==n);
    assert(memcmp(trace,wanted,n*sizeof(*wanted))==0);
    assert(owner_record.refs<=1);
    cases++;
}
int main(void)
{
    struct dma_buf_export_info e;
    struct dma_buf *r;
    static const int file_errors[]={-ENODEV,-ENOENT,-ENOMEM,-ENFILE};
    enum step wanted[24];
    unsigned n;
    reset();
    assert(PTR_ERR(dma_buf_export_with_info(NULL))==-EINVAL);
    expect(wanted,0);
    reset();
    e=info(false,true); e.priv=NULL;
    assert(PTR_ERR(dma_buf_export_with_info(&e))==-EINVAL && !owner_record.refs);
    expect(wanted,0);
    for(unsigned bad=0;bad<7;bad++) {
        struct dma_buf_ops missing=ops;
        reset(); e=info(false,true);
        e.ops=&missing;
        switch(bad) {
        case 0:e.ops=NULL;break;
        case 1:missing.map_dma_buf=0;break;
        case 2:missing.unmap_dma_buf=0;break;
        case 3:missing.release=NULL;break;
        case 4:missing.kmap_atomic=0;break;
        case 5:missing.kmap=0;break;
        case 6:missing.mmap=0;break;
        }
        assert(PTR_ERR(dma_buf_export_with_info(&e))==-EINVAL && !owner_record.refs);
        expect(wanted,0);
    }
    reset();
    e=info(false,true); owner_record.live=false;
    assert(PTR_ERR(dma_buf_export_with_info(&e))==-ENOENT && !owner_record.refs);
    wanted[0]=OWNER_GET; expect(wanted,1);
    for (unsigned ext=0;ext<2;ext++)
        for (unsigned mod=0;mod<2;mod++) {
            reset(); e=info(ext,mod); alloc_ok=false; n=0;
            assert(PTR_ERR(dma_buf_export_with_info(&e))==-ENOMEM && !owner_record.refs);
            if(mod) wanted[n++]=OWNER_GET;
            wanted[n++]=WRAPPER_ALLOC;
            if(mod) wanted[n++]=OWNER_PUT;
            expect(wanted,n);
            for(unsigned k=0;k<sizeof(file_errors)/sizeof(*file_errors);k++) {
                reset();e=info(ext,mod);file_error=file_errors[k];n=0;
                r=dma_buf_export_with_info(&e);
                assert(PTR_ERR(r)==file_error);
                assert(wrapper.file==&prior_file && !owner_record.refs);
                assert(external_record.initialized && !storage.reservation.initialized);
                if(mod) wanted[n++]=OWNER_GET;
                wanted[n++]=WRAPPER_ALLOC;
                if(!ext) wanted[n++]=RESV_INIT;
                wanted[n++]=FILE_ATTEMPT;
                if(!ext) wanted[n++]=RESV_FINI;
                wanted[n++]=WRAPPER_CLEANUP;
                if(mod) wanted[n++]=OWNER_PUT;
                expect(wanted,n);
            }
            reset();e=info(ext,mod);n=0;
            r=dma_buf_export_with_info(&e);
            assert(r==&wrapper && wrapper.file==&good_file && owner_record.refs==mod);
            if(mod) wanted[n++]=OWNER_GET;
            wanted[n++]=WRAPPER_ALLOC;
            if(!ext) wanted[n++]=RESV_INIT;
            wanted[n++]=FILE_ATTEMPT;wanted[n++]=WRAPPER_LOCK_INIT;
            wanted[n++]=ATTACHMENTS_INIT;wanted[n++]=LIST_LOCK;
            wanted[n++]=LIST_ADD;wanted[n++]=LIST_UNLOCK;
            expect(wanted,n);
            count=0;n=0;
            assert(dma_buf_release(NULL,&good_file)==0);
            wanted[n++]=EXPORTER_RELEASE;wanted[n++]=LIST_LOCK;
            wanted[n++]=LIST_DELETE;wanted[n++]=LIST_UNLOCK;
            if(!ext) wanted[n++]=RESV_FINI;
            if(mod) wanted[n++]=OWNER_PUT;
            wanted[n++]=WRAPPER_CLEANUP;
            assert(!owner_record.refs && !storage.reservation.initialized);
            assert(external_record.initialized==!ext);
            expect(wanted,n);
        }
    reset(); alloc_ok=false;wanted[0]=WRAPPER_ALLOC;
    assert(PTR_ERR(dma_buf_export_named(&marker,&ops,32,2,"old_fixture"))==-ENOMEM);
    assert(!owner_record.refs);expect(wanted,1);
    for(unsigned k=0;k<sizeof(file_errors)/sizeof(*file_errors);k++) {
        reset();file_error=file_errors[k];n=0;
        assert(PTR_ERR(dma_buf_export_named(&marker,&ops,32,2,"old_fixture"))==file_error);
        wanted[n++]=WRAPPER_ALLOC;wanted[n++]=RESV_INIT;
        wanted[n++]=FILE_ATTEMPT;wanted[n++]=RESV_FINI;
        wanted[n++]=WRAPPER_CLEANUP;
        assert(!owner_record.refs && !storage.reservation.initialized);
        expect(wanted,n);
    }
    reset();n=0;
    r=dma_buf_export_named(&marker,&ops,32,2,"old_fixture");
    assert(r==&wrapper && !storage.owner && storage.owns_reservation);
    assert(!strcmp(wrapper.exp_name,"old_fixture") && !owner_record.refs);
    wanted[n++]=WRAPPER_ALLOC;wanted[n++]=RESV_INIT;
    wanted[n++]=FILE_ATTEMPT;wanted[n++]=WRAPPER_LOCK_INIT;
    wanted[n++]=ATTACHMENTS_INIT;wanted[n++]=LIST_LOCK;
    wanted[n++]=LIST_ADD;wanted[n++]=LIST_UNLOCK;
    expect(wanted,n);
    count=0;n=0;
    assert(dma_buf_release(NULL,&good_file)==0);
    wanted[n++]=EXPORTER_RELEASE;wanted[n++]=LIST_LOCK;
    wanted[n++]=LIST_DELETE;wanted[n++]=LIST_UNLOCK;
    wanted[n++]=RESV_FINI;wanted[n++]=WRAPPER_CLEANUP;
    expect(wanted,n);
    reset();
    assert(dma_buf_release(NULL,&wrong_file)==-EINVAL);
    expect(wanted,0);
    printf("PASS: %u neutral source-derived owner/default/external export cases\n",cases);
    return 0;
}
'''
    with tempfile.TemporaryDirectory() as d:
        src=Path(d)/'flow.c';exe=Path(d)/'flow'
        src.write_text(template)
        subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror',
                        '-Wno-unused-parameter','-fsanitize=undefined',
                        '-fno-sanitize-recover=all',str(src),'-o',str(exe)],check=True)
        subprocess.run([exe],check=True)
    print('PASS: no actual buffer, allocator, module operations, file or lock operations')


if __name__ == '__main__':
    main()
