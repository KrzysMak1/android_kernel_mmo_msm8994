#!/usr/bin/env python3
"""DMA-BUF wrapper export error flow; static host metadata, no real buffers or files."""
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[4]


def main():
    core = (ROOT / 'drivers/base/dma-buf.c').read_text()
    anon = (ROOT / 'fs/anon_inodes.c').read_text()
    assert 'Returns the newly created file* or an error pointer.' in anon
    for name in ('ENODEV', 'ENOENT', 'ENOMEM'):
        assert f'ERR_PTR(-{name})' in anon
    start = core.index('file = anon_inode_getfile("dmabuf", &dma_buf_fops, dmabuf, flags);')
    end = core.index('\n\treturn dmabuf;', start) + len('\n\treturn dmabuf;')
    # The exact real source section from file creation through publication is
    # compiled, but all collaborating operations are ordinary host metadata
    # mocks. No kzalloc, real anon inode, buffer, list or lock is used.
    flow = core[start:end]
    template = r'''
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
struct file { int symbolic_error; };
struct file_operations { int fixture_only; };
struct dma_buf {
    struct file *file;
    int lock, attachments, list_node;
    void *priv;
};
static struct dma_buf wrapper;
static struct file_operations dma_buf_fops;
static struct file prior_file, good_file;
static struct file errors[] = {{-ENODEV}, {-ENOENT}, {-ENOMEM}, {-ENFILE}};
static struct file *simulated_result;
static int marker;
static struct { int lock, head; } db_list;
enum step { FILE_ATTEMPT=1, WRAPPER_CLEANUP, WRAPPER_LOCK_INIT,
            ATTACHMENTS_INIT, LIST_LOCK, LIST_ADD, LIST_UNLOCK };
static enum step trace[8];
static unsigned count;
static void record(enum step s) { assert(count < 8); trace[count++] = s; }
static struct file *anon_inode_getfile(const char *name,
        const struct file_operations *ops, struct dma_buf *dmabuf, int flags)
{
    assert(strcmp(name, "dmabuf") == 0 && ops == &dma_buf_fops);
    assert(dmabuf == &wrapper && flags == 2 && dmabuf->priv == &marker);
    record(FILE_ATTEMPT);
    return simulated_result;
}
/* Symbolic error handles are ordinary static test records, not encoded
 * kernel pointers. No actual file descriptor is created or accessed. */
#define IS_ERR(f) ((f)->symbolic_error != 0)
#define ERR_CAST(f) ((void *)(f))
static void __attribute__((unused)) mock_cleanup(struct dma_buf *dmabuf)
{
    assert(dmabuf == &wrapper);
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
static void mutex_unlock(int *lock) { assert(lock == &db_list.lock); record(LIST_UNLOCK); }
static struct dma_buf *exercise(struct dma_buf *dmabuf, int flags)
{
    struct file *file;
''' + flow + r'''
}
static void reset(struct file *result)
{
    memset(&wrapper, 0, sizeof(wrapper));
    memset(trace, 0, sizeof(trace));
    count = 0;
    wrapper.file = &prior_file;
    wrapper.priv = &marker;
    simulated_result = result;
}
int main(void)
{
    static const enum step successful[] = {FILE_ATTEMPT, WRAPPER_LOCK_INIT,
          ATTACHMENTS_INIT, LIST_LOCK, LIST_ADD, LIST_UNLOCK};
    unsigned i;
    struct dma_buf *result;
    reset(&good_file);
    result = exercise(&wrapper, 2);
    assert(result == &wrapper && wrapper.file == &good_file);
    assert(wrapper.priv == &marker);
    assert(count == sizeof(successful)/sizeof(successful[0]));
    assert(memcmp(trace, successful, sizeof(successful)) == 0);
    puts("PASS: existing success path trace unchanged");
    for (i = 0; i < sizeof(errors)/sizeof(errors[0]); ++i) {
        reset(&errors[i]);
        result = exercise(&wrapper, 2);
        if ((void *)result != (void *)&errors[i]) {
            fputs("FAIL: symbolic file error was not propagated\n", stderr);
            return 1;
        }
        assert(wrapper.file == &prior_file && wrapper.priv == &marker);
        assert(count == 2 && trace[0] == FILE_ATTEMPT && trace[1] == WRAPPER_CLEANUP);
    }
    puts("PASS: all four symbolic errors propagate; only unpublished wrapper cleanup; no publication");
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
    print('PASS: 5 neutral source-derived control-flow cases; no real buffers, files or locks')


if __name__ == '__main__':
    main()
