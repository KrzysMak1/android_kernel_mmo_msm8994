// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Narrow raw DEFLATE decoder for a separately qualified one-page profile.
 * Based on the upstream EROFS raw-zlib decoder design, adapted to the old
 * 3.10 zlib workspace and caller-owned sleepable page mapping contract.
 */
#include <linux/zlib.h>
#include "deflate.h"
#include "stream_input.h"
#include "codec_pool.h"

static struct z_erofs_codec_pool deflate_pool;
static struct z_erofs_deflate_ctx deflate_workspace[Z_EROFS_CODEC_POOL_SIZE];

void z_erofs_deflate_context_init(void)
{
	unsigned int size = ALIGN(zlib_inflate_workspacesize(), sizeof(unsigned long));
	unsigned int i;

	for (i = 0; i < Z_EROFS_CODEC_POOL_SIZE; ++i) {
		struct z_erofs_deflate_ctx *ctx = &deflate_workspace[i];

		ctx->workspace = vmalloc(size + PAGE_SIZE);
		if (!ctx->workspace)
			break;
		ctx->scratch = (u8 *)ctx->workspace + size;
	}
	z_erofs_codec_pool_init(&deflate_pool, i);
	if (i < Z_EROFS_CODEC_POOL_SIZE)
		pr_warn("EROFS: DEFLATE workspace slots allocated: %u/%u\n",
			i, Z_EROFS_CODEC_POOL_SIZE);
}

void z_erofs_deflate_context_exit(void)
{
	unsigned int i;

	for (i = 0; i < deflate_pool.count; ++i) {
		vfree(deflate_workspace[i].workspace);
		deflate_workspace[i].workspace = NULL;
		deflate_workspace[i].scratch = NULL;
	}
	deflate_pool.count = 0;
}

bool z_erofs_deflate_context_ready(void)
{
	return z_erofs_codec_pool_ready(&deflate_pool);
}

struct z_erofs_deflate_ctx *z_erofs_deflate_context_get(void)
{
	if (!z_erofs_deflate_context_ready())
		return NULL;
	return &deflate_workspace[z_erofs_codec_pool_get(&deflate_pool)];
}

void z_erofs_deflate_context_put(struct z_erofs_deflate_ctx *ctx)
{
	if (ctx)
		z_erofs_codec_pool_put(&deflate_pool, ctx - deflate_workspace);
}

static int __z_erofs_deflate_decompress(const struct z_erofs_decompress_req *rq,
			      void *workspace, u8 *scratch, bool wide)
{
	z_stream z = { .workspace = workspace };
	u8 *input;
	unsigned int pad = 0, remain, offset, nr = 0;
	int ret = -EIO, state;

	if (!workspace || !scratch || !rq->in || !*rq->in || !rq->out ||
	    rq->inputsize != (wide ? 2 : 1) * PAGE_SIZE || rq->pageofs_in ||
	    !rq->outputsize || rq->pageofs_out >= PAGE_SIZE ||
	    rq->outputsize > (8U << 20) - rq->pageofs_out ||
	    rq->metadata_input || rq->inplace_io)
		return -EINVAL;

	might_sleep();
	if (wide) {
		int err = z_erofs_stream_map_8k(rq,
					Z_EROFS_COMPRESSION_DEFLATE_RUNTIME,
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

	if (zlib_inflateInit2(&z, -MAX_WBITS) != Z_OK)
		goto out_input;
	/* Input is right-aligned in the zero-padded physical cluster. */
	z.next_in = input + pad;
	z.avail_in = rq->inputsize - pad;
	offset = rq->pageofs_out;
	remain = rq->outputsize;
	state = Z_OK;
	while (remain) {
		struct page *page = rq->out[nr++];
		unsigned int len = min_t(unsigned int, remain, PAGE_SIZE - offset);
		u8 *out = page ? kmap(page) : scratch;

		z.next_out = out + offset;
		z.avail_out = len;
		while (z.avail_out) {
			unsigned int old_in = z.avail_in, old_out = z.avail_out;

			state = zlib_inflate(&z, Z_SYNC_FLUSH);
			if (state != Z_OK ||
			    (old_in == z.avail_in && old_out == z.avail_out))
				break;
		}
		if (page)
			kunmap(page);
		if (z.avail_out || (state != Z_OK && state != Z_STREAM_END))
			goto out_end;
		remain -= len;
		offset = 0;
		if (remain && state == Z_STREAM_END)
			goto out_end;
	}

	if (rq->partial_decoding) {
		ret = 0;
		goto out_end;
	}

	/* A full extent may finish while reading the end marker only. */
	if (state == Z_OK) {
		z.next_out = scratch;
		z.avail_out = 1;
		state = zlib_inflate(&z, Z_SYNC_FLUSH);
		if (!z.avail_out)
			goto out_end;
	}
	if (state == Z_STREAM_END && !z.avail_in &&
	    z.total_out == rq->outputsize)
		ret = 0;
out_end:
	if (zlib_inflateEnd(&z) != Z_OK)
		ret = -EIO;
out_input:
	if (wide)
		z_erofs_stream_unmap_8k(input);
	else
		kunmap(*rq->in);
	return ret;
}

int z_erofs_deflate_decompress(const struct z_erofs_decompress_req *rq,
			      void *workspace, u8 *scratch)
{
	return __z_erofs_deflate_decompress(rq, workspace, scratch, false);
}

/* Dormant lower-only entry; no current dispatcher or mount caller. */
int z_erofs_deflate_decompress_8k(const struct z_erofs_decompress_req *rq,
			      void *workspace, u8 *scratch)
{
	return __z_erofs_deflate_decompress(rq, workspace, scratch, true);
}
