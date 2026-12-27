// SPDX-License-Identifier: GPL-2.0-or-later
/* Bounded dormant page-wise Zstandard stream; inspired by the upstream
 * EROFS streaming decoder (Linux v6.18). No format admission or dispatcher.
 */
#include <linux/zstd.h>
#include <linux/vmalloc.h>
#include "zstd_workspace.h"
#include "stream_input.h"
#ifdef Z_EROFS_MIXED_ZTAIL_ZSTD_DIRECT
#include "mixed_identity.h"
#endif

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
#ifdef CONFIG_EROFS_FS_MIXED_CODEC_OWNER_PREP
/* Fixed native state allocated before taking the private payload lease. */
int z_erofs_mixed_ztail_zstd_prepare(
		struct z_erofs_mixed_ztail_zstd_owner *owner)
{
	struct z_erofs_zstd_ctx *ctx;
	size_t size;

	if (owner->ctx)
		return -EINVAL;
	might_sleep();
	size = zstd_dstream_workspace_bound(Z_EROFS_ZSTD_WINDOW);
	if (!size || zstd_is_error(size))
		return -EINVAL;
	ctx = vmalloc(sizeof(*ctx));
	if (!ctx)
		return -ENOMEM;
	ctx->workspace = vmalloc(size);
	if (!ctx->workspace)
		goto out_ctx;
	ctx->stream = zstd_init_dstream(Z_EROFS_ZSTD_WINDOW,
				       ctx->workspace, size);
	if (!ctx->stream)
		goto out_workspace;
	owner->ctx = ctx;
	return 0;

out_workspace:
	vfree(ctx->workspace);
out_ctx:
	vfree(ctx);
	return -ENOMEM;
}

/* Caller has completed the private payload put before releasing state. */
void z_erofs_mixed_ztail_zstd_release(
		struct z_erofs_mixed_ztail_zstd_owner *owner)
{
	if (owner->ctx) {
		might_sleep();
		/* The static stream resides in this caller-owned workspace. */
		vfree(owner->ctx->workspace);
		vfree(owner->ctx);
		owner->ctx = NULL;
	}
}
#endif

enum z_erofs_zstd_input {
	Z_EROFS_ZSTD_RAW1,
	Z_EROFS_ZSTD_RAW2,
	Z_EROFS_ZSTD_METADATA,
};

static int __z_erofs_zstd_decompress(const struct z_erofs_decompress_req *rq,
			     struct z_erofs_zstd_ctx *ctx,
			     enum z_erofs_zstd_input mode)
{
	zstd_in_buffer in = {};
	zstd_out_buffer out = {};
	u8 *input;
	unsigned int pad = 0, remain, offset, nr = 0, pad_limit;
	bool wide = mode == Z_EROFS_ZSTD_RAW2;
	bool metadata = mode == Z_EROFS_ZSTD_METADATA;
	size_t status = 1;
	int ret = -EIO;

	if (!ctx || !rq->in || !*rq->in || !rq->out ||
	    !rq->outputsize || rq->pageofs_out >= PAGE_SIZE ||
	    rq->outputsize > (8U << 20) - rq->pageofs_out || rq->inplace_io)
		return -EINVAL;
	if (metadata) {
		unsigned int i, nr_out;

		/* The caller owns a held metadata page and exclusive workspace. */
		if (rq->alg != Z_EROFS_COMPRESSION_ZSTD_RUNTIME ||
		    !rq->metadata_input || rq->pageofs_in >= PAGE_SIZE ||
		    !rq->inputsize || rq->inputsize >= PAGE_SIZE ||
		    rq->inputsize > PAGE_SIZE - rq->pageofs_in)
			return -EINVAL;
		nr_out = PAGE_ALIGN(rq->pageofs_out + rq->outputsize) >> PAGE_SHIFT;
		for (i = 0; i < nr_out; ++i)
			if (rq->out[i] == *rq->in)
				return -EINVAL;
	} else if (rq->inputsize != (wide ? 2 : 1) * PAGE_SIZE ||
		   rq->pageofs_in || rq->metadata_input) {
		return -EINVAL;
	}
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
	/* For metadata, scan only the declared byte span, never its neighbors. */
	if (metadata)
		input += rq->pageofs_in;
	pad_limit = metadata ? rq->inputsize : PAGE_SIZE;
	while (pad < pad_limit && !input[pad])
		++pad;
	if (pad == pad_limit)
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
	return __z_erofs_zstd_decompress(rq, ctx, Z_EROFS_ZSTD_RAW1);
}

/* Dormant lower-only entry; no current dispatcher or mount caller. */
int z_erofs_zstd_decompress_8k(const struct z_erofs_decompress_req *rq,
			     struct z_erofs_zstd_ctx *ctx)
{
	return __z_erofs_zstd_decompress(rq, ctx, Z_EROFS_ZSTD_RAW2);
}

/* Dormant lower-only metadata entry; no current dispatcher or mount caller. */
int z_erofs_zstd_decompress_metadata(const struct z_erofs_decompress_req *rq,
			     struct z_erofs_zstd_ctx *ctx)
{
	return __z_erofs_zstd_decompress(rq, ctx, Z_EROFS_ZSTD_METADATA);
}

#ifdef Z_EROFS_MIXED_ZTAIL_ZSTD_DIRECT
/*
 * Dormant private locked-page composition on the direct-map architecture.
 * The caller owns prepared output pages and state; no queue, allocation,
 * global codec lock or page ownership transfer occurs here.
 */
int z_erofs_mixed_ztail_zstd_decode(
		const struct z_erofs_mixed_ztail_zstd_owner *owner,
		const struct z_erofs_mixed_ztail_payload_lease *lease,
		const struct z_erofs_decompress_req *rq, unsigned int nr_out)
{
	const struct z_erofs_mixed_ztail_map_tag *tag = &lease->tag;
	struct super_block *sb = lease->sb;
	struct page *page = lease->page;
	unsigned int nr, i;

	if (PAGE_SIZE != EROFS_BLKSIZ || !owner->ctx ||
	    owner->ctx == &zstd_workspace ||
	    !owner->ctx->workspace || !owner->ctx->stream ||
	    !lease->inode || !sb || !page || !lease->mapping ||
	    lease->inode->i_sb != sb || rq->sb != sb ||
	    !(sb->s_flags & MS_RDONLY) ||
	    EROFS_SB(sb)->cache_strategy != EROFS_ZIP_CACHE_DISABLED ||
	    !sb->s_bdev || !sb->s_bdev->bd_inode ||
	    sb->s_bdev->bd_inode->i_mapping != lease->mapping ||
	    lease->mapping->host != sb->s_bdev->bd_inode ||
	    !PageLocked(page) || page->mapping != lease->mapping ||
	    page->index != tag->metadata_block || !PageUptodate(page) ||
	    PageError(page) || PageDirty(page) || PageWriteback(page) ||
	    tag->nid != EROFS_I(lease->inode)->nid ||
	    tag->headtype != Z_EROFS_VLE_CLUSTER_TYPE_HEAD ||
	    tag->runtime != Z_EROFS_COMPRESSION_ZSTD_RUNTIME ||
	    !tag->metadata_size || tag->metadata_size >= PAGE_SIZE ||
	    tag->metadata_offset >= PAGE_SIZE ||
	    tag->metadata_size > PAGE_SIZE - tag->metadata_offset ||
	    !tag->logical_size ||
	    tag->logical_start >= i_size_read(lease->inode) ||
	    tag->logical_size != i_size_read(lease->inode) - tag->logical_start ||
	    tag->logical_size > 2 * PAGE_SIZE -
			(tag->logical_start & (PAGE_SIZE - 1)) ||
	    !rq->metadata_input || rq->inplace_io ||
	    rq->alg != tag->runtime || !rq->in || *rq->in != page ||
	    rq->pageofs_in != tag->metadata_offset ||
	    rq->inputsize != tag->metadata_size ||
	    rq->pageofs_out != (tag->logical_start & (PAGE_SIZE - 1)) ||
	    !rq->outputsize || rq->outputsize > tag->logical_size ||
	    (!rq->partial_decoding && rq->outputsize != tag->logical_size) ||
	    !rq->out)
		return -EOPNOTSUPP;

	nr = PAGE_ALIGN(rq->pageofs_out + rq->outputsize) >> PAGE_SHIFT;
	if (nr_out != nr)
		return -EOPNOTSUPP;
	for (i = 0; i < nr; ++i)
		if (!rq->out[i] || rq->out[i] == page ||
		    (i && rq->out[i] == rq->out[0]))
			return -EOPNOTSUPP;

	return z_erofs_zstd_decompress_metadata(rq, owner->ctx);
}
#endif
