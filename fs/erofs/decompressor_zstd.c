// SPDX-License-Identifier: GPL-2.0-or-later
/* Bounded dormant page-wise Zstandard stream; inspired by the upstream
 * EROFS streaming decoder (Linux v6.18). No format admission or dispatcher.
 */
#include <linux/zstd.h>
#include <linux/vmalloc.h>
#include "zstd_workspace.h"

#define Z_EROFS_ZSTD_WINDOW 32768U
struct z_erofs_zstd_ctx {
	void *workspace;
	zstd_dstream *stream;
	u8 discard[PAGE_SIZE];
};
static DEFINE_MUTEX(zstd_workspace_mutex);
static struct z_erofs_zstd_ctx zstd_workspace;

void z_erofs_zstd_context_init(void)
{
	size_t size = zstd_dstream_workspace_bound(Z_EROFS_ZSTD_WINDOW);

	if (!size || zstd_is_error(size))
		return;
	zstd_workspace.workspace = vmalloc(size);
	if (!zstd_workspace.workspace)
		return;
	zstd_workspace.stream = zstd_init_dstream(Z_EROFS_ZSTD_WINDOW,
					 zstd_workspace.workspace, size);
	if (!zstd_workspace.stream) {
		vfree(zstd_workspace.workspace);
		zstd_workspace.workspace = NULL;
	}
}
void z_erofs_zstd_context_exit(void)
{
	vfree(zstd_workspace.workspace);
	zstd_workspace.workspace = NULL;
	zstd_workspace.stream = NULL;
}
bool z_erofs_zstd_context_ready(void)
{
	return zstd_workspace.stream != NULL;
}
struct z_erofs_zstd_ctx *z_erofs_zstd_context_get(void)
{
	if (!z_erofs_zstd_context_ready())
		return NULL;
	might_sleep();
	mutex_lock(&zstd_workspace_mutex);
	return &zstd_workspace;
}
void z_erofs_zstd_context_put(struct z_erofs_zstd_ctx *ctx)
{
	if (ctx)
		mutex_unlock(&zstd_workspace_mutex);
}
int z_erofs_zstd_decompress(const struct z_erofs_decompress_req *rq,
			     struct z_erofs_zstd_ctx *ctx)
{
	zstd_in_buffer in = {};
	zstd_out_buffer out = {};
	u8 *input;
	unsigned int pad = 0, remain, offset, nr = 0;
	size_t status = 1;
	int ret = -EIO;

	if (!ctx || !rq->in || !*rq->in || !rq->out ||
	    rq->inputsize != PAGE_SIZE || rq->pageofs_in ||
	    !rq->outputsize || rq->pageofs_out >= PAGE_SIZE ||
	    rq->outputsize > (8U << 20) - rq->pageofs_out ||
	    rq->metadata_input || rq->inplace_io)
		return -EINVAL;
	might_sleep();
	if (zstd_is_error(zstd_reset_dstream(ctx->stream)))
		return -EIO;
	input = kmap(*rq->in);
	while (pad < rq->inputsize && !input[pad])
		++pad;
	if (pad == rq->inputsize)
		goto out_input;
	in.src = input + pad;
	in.size = rq->inputsize - pad;
	offset = rq->pageofs_out;
	remain = rq->outputsize;
	while (remain) {
		struct page *page = rq->out[nr++];
		unsigned int len = min_t(unsigned int, remain, PAGE_SIZE - offset);
		u8 *mapped = page ? kmap(page) : NULL;

		out.dst = mapped ? mapped + offset : ctx->discard;
		out.pos = 0;
		out.size = len;
		while (out.pos < len) {
			size_t old_in = in.pos, old_out = out.pos;

			status = zstd_decompress_stream(ctx->stream, &out, &in);
			if (zstd_is_error(status) || !status ||
			    (old_in == in.pos && old_out == out.pos))
				break;
		}
		if (page)
			kunmap(page);
		if (zstd_is_error(status) || out.pos != len)
			goto out_input;
		remain -= len;
		offset = 0;
		if (remain && !status)
			goto out_input;
	}
	if (rq->partial_decoding) {
		ret = 0;
		goto out_input;
	}
	/* Finish frame metadata with no additional logical output. */
	while (status) {
		size_t old_in = in.pos;

		out.dst = ctx->discard;
		out.pos = 0;
		out.size = 1;
		status = zstd_decompress_stream(ctx->stream, &out, &in);
		if (zstd_is_error(status) || out.pos ||
		    (status && old_in == in.pos))
			goto out_input;
	}
	if (in.pos == in.size)
		ret = 0;
out_input:
	kunmap(*rq->in);
	return ret;
}
