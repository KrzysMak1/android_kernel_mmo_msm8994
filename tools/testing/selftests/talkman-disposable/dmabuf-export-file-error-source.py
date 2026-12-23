#!/usr/bin/env python3
"""DMA-BUF wrapper export error flow; static host metadata, no real buffers or files."""
from pathlib import Path
import subprocess
import tempfile
import sys

ROOT = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[4]


def main():
    core = (ROOT / 'drivers/base/dma-buf.c').read_text()
    anon = (ROOT / 'fs/anon_inodes.c').read_text()
    assert 'Returns the newly created file* or an error pointer.' in anon
    for name in ('ENODEV', 'ENOENT', 'ENOMEM'):
        assert f'ERR_PTR(-{name})' in anon
    # RED on the old wrapper: there is no reservation initialization before
    # the anonymous file is created; it cannot have a balanced lifetime.
    init = '\tdmabuf->resv = &owned->reservation;'
    assert init in core, 'an owned reservation must precede file publication'
    start = core.index(init)
    file_start = core.index('file = anon_inode_getfile("dmabuf", &dma_buf_fops, dmabuf, flags);')
    assert start < file_start
    end = core.index('\n\treturn dmabuf;', start) + len('\n\treturn dmabuf;')
    # The exact real source section from file creation through publication is
    # compiled, but all collaborating operations are ordinary host metadata
    # mocks. No kzalloc, real anon inode, buffer, list or lock is used.
    flow = core[start:end]
    release_start = core.index('\tdmabuf->ops->release(dmabuf);')
    release_end = core.index('\n\treturn 0;', release_start) + len('\n\treturn 0;')
    release_flow = core[release_start:release_end]
    template = r'''
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
struct file { int symbolic_error; };
struct file_operations { int fixture_only; };
/* Scalar test records only: no kernel reservation, actual lock, memory
 * allocation or backing buffer is touched by these fixtures. */
struct reservation_object { int initialized; };
struct dma_buf;
struct dma_buf_ops { void (*release)(struct dma_buf *); };
struct dma_buf {
    struct file *file;
    struct reservation_object *resv;
    const struct dma_buf_ops *ops;
    int lock, attachments, list_node;
    void *priv;
};
struct dma_buf_owned {
    struct dma_buf dmabuf;
    struct reservation_object reservation;
};
static struct dma_buf_owned wrapper_storage;
#define wrapper (wrapper_storage.dmabuf)
static struct file_operations dma_buf_fops;
static struct file prior_file, good_file;
static struct file errors[] = {{-ENODEV}, {-ENOENT}, {-ENOMEM}, {-ENFILE}};
static struct file *simulated_result;
static int marker;
static struct { int lock, head; } db_list;
enum step { RESV_INIT=1, FILE_ATTEMPT, RESV_FINI, WRAPPER_CLEANUP,
            WRAPPER_LOCK_INIT, ATTACHMENTS_INIT, LIST_LOCK, LIST_ADD,
            LIST_UNLOCK, EXPORTER_RELEASE, LIST_DELETE };
static enum step trace[16];
static unsigned count;
static void record(enum step s) { assert(count < 16); trace[count++] = s; }
static void reservation_object_init(struct reservation_object *reservation)
{
    assert(reservation == &wrapper_storage.reservation);
    assert(wrapper.resv == reservation && !reservation->initialized);
    reservation->initialized = 1;
    record(RESV_INIT);
}
static void reservation_object_fini(struct reservation_object *reservation)
{
    assert(reservation == &wrapper_storage.reservation);
    assert(reservation->initialized);
    reservation->initialized = 0;
    record(RESV_FINI);
}
static void mock_exporter_release(struct dma_buf *dmabuf)
{
    assert(dmabuf == &wrapper && dmabuf->resv->initialized);
    record(EXPORTER_RELEASE);
}
static const struct dma_buf_ops ops = {mock_exporter_release};
static struct file *anon_inode_getfile(const char *name,
        const struct file_operations *ops, struct dma_buf *dmabuf, int flags)
{
    assert(strcmp(name, "dmabuf") == 0 && ops == &dma_buf_fops);
    assert(dmabuf == &wrapper && flags == 2 && dmabuf->priv == &marker);
    assert(dmabuf->resv == &wrapper_storage.reservation && dmabuf->resv->initialized);
    record(FILE_ATTEMPT);
    return simulated_result;
}
/* Symbolic error handles are ordinary static test records, not encoded
 * kernel pointers. No actual file descriptor is created or accessed. */
#define IS_ERR(f) ((f)->symbolic_error != 0)
#define ERR_CAST(f) ((void *)(f))
static void mock_cleanup(struct dma_buf_owned *owned)
{
    assert(owned == &wrapper_storage && !owned->reservation.initialized);
    record(WRAPPER_CLEANUP);  /* never free anything */
}
#define kfree(p) mock_cleanup(p)
static void mutex_init(int *lock) { assert(lock == &wrapper.lock); record(WRAPPER_LOCK_INIT); }
static void INIT_LIST_HEAD(int *a) { assert(a == &wrapper.attachments); record(ATTACHMENTS_INIT); }
static void mutex_lock(int *lock) { assert(lock == &db_list.lock); record(LIST_LOCK); }
static void list_add(int *node, int *head) {
    assert(node == &wrapper.list_node && head == &db_list.head);
    record(LIST_ADD);
}
static void list_del(int *node) { assert(node == &wrapper.list_node); record(LIST_DELETE); }
static void mutex_unlock(int *lock) { assert(lock == &db_list.lock); record(LIST_UNLOCK); }
static struct dma_buf *exercise(struct dma_buf *dmabuf, int flags)
{
    struct file *file;
    struct dma_buf_owned *owned = &wrapper_storage;
''' + flow + r'''
}
static int exercise_release(struct dma_buf *dmabuf)
{
    struct dma_buf_owned *owned = &wrapper_storage;
''' + release_flow + r'''
}
static void reset(struct file *result)
{
    memset(&wrapper_storage, 0, sizeof(wrapper_storage));
    memset(trace, 0, sizeof(trace));
    count = 0;
    wrapper.file = &prior_file;
    wrapper.priv = &marker;
    wrapper.ops = &ops;
    simulated_result = result;
}
int main(void)
{
    static const enum step successful[] = {RESV_INIT, FILE_ATTEMPT,
          WRAPPER_LOCK_INIT, ATTACHMENTS_INIT, LIST_LOCK, LIST_ADD, LIST_UNLOCK};
    static const enum step released[] = {EXPORTER_RELEASE, LIST_LOCK,
          LIST_DELETE, LIST_UNLOCK, RESV_FINI, WRAPPER_CLEANUP};
    static const enum step failed[] = {RESV_INIT, FILE_ATTEMPT, RESV_FINI,
          WRAPPER_CLEANUP};
    unsigned i;
    struct dma_buf *result;
    reset(&good_file);
    result = exercise(&wrapper, 2);
    assert(result == &wrapper && wrapper.file == &good_file);
    assert(wrapper.priv == &marker);
    assert(count == sizeof(successful)/sizeof(successful[0]));
    assert(memcmp(trace, successful, sizeof(successful)) == 0);
    assert(wrapper.resv == &wrapper_storage.reservation && wrapper.resv->initialized);
    puts("PASS: owned reservation is initialized before existing success publication");
    count = 0;
    assert(exercise_release(&wrapper) == 0);
    assert(!wrapper_storage.reservation.initialized);
    assert(count == sizeof(released)/sizeof(released[0]));
    assert(memcmp(trace, released, sizeof(released)) == 0);
    puts("PASS: exporter release and list removal precede reservation fini and cleanup");
    for (i = 0; i < sizeof(errors)/sizeof(errors[0]); ++i) {
        reset(&errors[i]);
        result = exercise(&wrapper, 2);
        if ((void *)result != (void *)&errors[i]) {
            fputs("FAIL: symbolic file error was not propagated\n", stderr);
            return 1;
        }
        assert(wrapper.file == &prior_file && wrapper.priv == &marker);
        assert(!wrapper_storage.reservation.initialized);
        assert(count == sizeof(failed)/sizeof(failed[0]));
        assert(memcmp(trace, failed, sizeof(failed)) == 0);
    }
    puts("PASS: all four symbolic errors propagate; balanced unpublished reservation and wrapper cleanup; no publication");
    return 0;
}
'''
    with tempfile.TemporaryDirectory() as d:
        src = Path(d) / 'flow.c'; exe = Path(d) / 'flow'
        src.write_text(template)
        subprocess.run(['cc','-std=c99','-Wall','-Wextra','-Werror',
                        '-fsanitize=undefined','-fno-sanitize-recover=all',
                        str(src),'-o',str(exe)],check=True)
        subprocess.run([exe],check=True)
    print('PASS: 6 neutral source-derived control-flow cases; no actual buffers, reservation, file or lock operations')


if __name__ == '__main__':
    main()
