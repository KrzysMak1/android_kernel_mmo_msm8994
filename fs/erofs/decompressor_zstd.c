// SPDX-License-Identifier: GPL-2.0-or-later
/* Bounded dormant page-wise Zstandard stream; inspired by the upstream
 * EROFS streaming decoder (Linux v6.18). No format admission or dispatcher.
 */
#include "z157/namespace.h"
#include "z157/zstd.h"
#include <linux/vmalloc.h>
#include "zstd_workspace.h"
#include "stream_input.h"
#include "codec_pool.h"

struct z_erofs_zstd_ctx {
	void *workspace;
	zstd_dstream *stream;
	u8 discard[PAGE_SIZE];
};
static struct z_erofs_codec_pool zstd_pool;
static struct z_erofs_zstd_ctx zstd_workspace[Z_EROFS_CODEC_POOL_SIZE];

void z_erofs_zstd_context_init(void)
{
	size_t size = zstd_dstream_workspace_bound(Z_EROFS_ZSTD_WINDOW);
	unsigned int i = 0;

	if (!size || zstd_is_error(size))
		goto out;
	for (; i < Z_EROFS_CODEC_POOL_SIZE; ++i) {
		struct z_erofs_zstd_ctx *ctx = &zstd_workspace[i];

		ctx->workspace = vmalloc(size);
		if (!ctx->workspace)
			break;
		ctx->stream = zstd_init_dstream(Z_EROFS_ZSTD_WINDOW,
						ctx->workspace, size);
		if (!ctx->stream) {
			vfree(ctx->workspace);
			ctx->workspace = NULL;
			break;
		}
	}
out:
	z_erofs_codec_pool_init(&zstd_pool, i);
	if (i < Z_EROFS_CODEC_POOL_SIZE)
		pr_warn("EROFS: Zstd workspace slots allocated: %u/%u\n",
			i, Z_EROFS_CODEC_POOL_SIZE);
}

void z_erofs_zstd_context_exit(void)
{
	unsigned int i;

	for (i = 0; i < zstd_pool.count; ++i) {
		vfree(zstd_workspace[i].workspace);
		zstd_workspace[i].workspace = NULL;
		zstd_workspace[i].stream = NULL;
	}
	zstd_pool.count = 0;
}

bool z_erofs_zstd_context_ready(void)
{
	return z_erofs_codec_pool_ready(&zstd_pool);
}

struct z_erofs_zstd_ctx *z_erofs_zstd_context_get(void)
{
	if (!z_erofs_zstd_context_ready())
		return NULL;
	return &zstd_workspace[z_erofs_codec_pool_get(&zstd_pool)];
}

void z_erofs_zstd_context_put(struct z_erofs_zstd_ctx *ctx)
{
	if (ctx)
		z_erofs_codec_pool_put(&zstd_pool, ctx - zstd_workspace);
}
static int __z_erofs_zstd_decompress(const struct z_erofs_decompress_req *rq,
			     struct z_erofs_zstd_ctx *ctx, bool wide)
{
	zstd_in_buffer in = {};
	zstd_out_buffer out = {};
	u8 *input;
	unsigned int pad = 0, remain, offset, nr = 0;
	size_t status = 1;
	int ret = -EIO;

	if (!ctx || !rq->in || !*rq->in || !rq->out ||
	    rq->inputsize != (wide ? 2 : 1) * PAGE_SIZE || rq->pageofs_in ||
	    !rq->outputsize || rq->pageofs_out >= PAGE_SIZE ||
	    rq->outputsize > (8U << 20) - rq->pageofs_out ||
	    rq->metadata_input || rq->inplace_io)
		return -EINVAL;
	might_sleep();
	if (zstd_is_error(zstd_reset_dstream(ctx->stream)))
		return -EIO;
	if (wide) {
		int err = z_erofs_stream_map_8k(rq,
					Z_EROFS_COMPRESSION_ZSTD_RUNTIME,
					&input);

		if (err)
			return err;
	} else {
		input = kmap(*rq->in);
	}
	while (pad < PAGE_SIZE && !input[pad])
		++pad;
	if (pad == PAGE_SIZE)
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
	if (wide)
		z_erofs_stream_unmap_8k(input);
	else
		kunmap(*rq->in);
	return ret;
}

int z_erofs_zstd_decompress(const struct z_erofs_decompress_req *rq,
			     struct z_erofs_zstd_ctx *ctx)
{
	return __z_erofs_zstd_decompress(rq, ctx, false);
}

/* Dormant lower-only entry; no current dispatcher or mount caller. */
int z_erofs_zstd_decompress_8k(const struct z_erofs_decompress_req *rq,
			     struct z_erofs_zstd_ctx *ctx)
{
	return __z_erofs_zstd_decompress(rq, ctx, true);
}
