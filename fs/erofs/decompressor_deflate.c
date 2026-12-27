// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Narrow raw DEFLATE decoder for a separately qualified one-page profile.
 * Based on the upstream EROFS raw-zlib decoder design, adapted to the old
 * 3.10 zlib workspace and caller-owned sleepable page mapping contract.
 */
#include <linux/zlib.h>
#include "deflate.h"
#include "stream_input.h"
#ifdef Z_EROFS_MIXED_ZTAIL_DEFLATE_DIRECT
#include "mixed_identity.h"
#endif

static DEFINE_MUTEX(deflate_workspace_mutex);
static struct z_erofs_deflate_ctx deflate_workspace;

/* Called before filesystem registration; optional failure leaves it absent. */
void z_erofs_deflate_context_init(void)
{
	unsigned int size = ALIGN(zlib_inflate_workspacesize(), sizeof(unsigned long));

	deflate_workspace.workspace = vmalloc(size + PAGE_SIZE);
	if (deflate_workspace.workspace)
		deflate_workspace.scratch = (u8 *)deflate_workspace.workspace + size;
}

/* The filesystem is unregistered and its worker queue has drained. */
void z_erofs_deflate_context_exit(void)
{
	vfree(deflate_workspace.workspace);
	deflate_workspace.workspace = NULL;
	deflate_workspace.scratch = NULL;
}

bool z_erofs_deflate_context_ready(void)
{
	return deflate_workspace.workspace != NULL;
}

struct z_erofs_deflate_ctx *z_erofs_deflate_context_get(void)
{
	if (!z_erofs_deflate_context_ready())
		return NULL;
	might_sleep();
	mutex_lock(&deflate_workspace_mutex);
	return &deflate_workspace;
}

void z_erofs_deflate_context_put(struct z_erofs_deflate_ctx *ctx)
{
	if (ctx)
		mutex_unlock(&deflate_workspace_mutex);
}

#ifdef CONFIG_EROFS_FS_MIXED_CODEC_OWNER_PREP
/* Fixed native workspace and separate scratch span, before payload get. */
int z_erofs_mixed_ztail_deflate_prepare(
		struct z_erofs_mixed_ztail_deflate_owner *owner)
{
	unsigned int size = ALIGN(zlib_inflate_workspacesize(),
				  sizeof(unsigned long));

	if (owner->workspace || owner->scratch)
		return -EINVAL;
	might_sleep();
	owner->workspace = vmalloc(size + PAGE_SIZE);
	if (!owner->workspace)
		return -ENOMEM;
	owner->scratch = (u8 *)owner->workspace + size;
	return 0;
}

/* Caller has completed the private payload put before releasing state. */
void z_erofs_mixed_ztail_deflate_release(
		struct z_erofs_mixed_ztail_deflate_owner *owner)
{
	if (owner->workspace) {
		might_sleep();
		vfree(owner->workspace);
	}
	owner->workspace = NULL;
	owner->scratch = NULL;
}
#endif

enum z_erofs_deflate_input {
	Z_EROFS_DEFLATE_RAW1,
	Z_EROFS_DEFLATE_RAW2,
	Z_EROFS_DEFLATE_METADATA,
};

static int __z_erofs_deflate_decompress(const struct z_erofs_decompress_req *rq,
			      void *workspace, u8 *scratch,
			      enum z_erofs_deflate_input mode)
{
	z_stream z = { .workspace = workspace };
	u8 *input;
	unsigned int pad = 0, remain, offset, nr = 0, pad_limit;
	bool wide = mode == Z_EROFS_DEFLATE_RAW2;
	bool metadata = mode == Z_EROFS_DEFLATE_METADATA;
	int ret = -EIO, state;

	if (!workspace || !scratch || !rq->in || !*rq->in || !rq->out ||
	    !rq->outputsize || rq->pageofs_out >= PAGE_SIZE ||
	    rq->outputsize > (8U << 20) - rq->pageofs_out || rq->inplace_io)
		return -EINVAL;
	if (metadata) {
		unsigned int i, nr_out;

		/* The caller owns a held metadata page and exclusive workspace. */
		if (rq->alg != Z_EROFS_COMPRESSION_DEFLATE_RUNTIME ||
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
	if (wide) {
		int err = z_erofs_stream_map_8k(rq,
					Z_EROFS_COMPRESSION_DEFLATE_RUNTIME,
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

	if (zlib_inflateInit2(&z, -MAX_WBITS) != Z_OK)
		goto out_input;
	/* Skip padding within the physical or exact metadata input span. */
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
	return __z_erofs_deflate_decompress(rq, workspace, scratch, Z_EROFS_DEFLATE_RAW1);
}

/* Dormant lower-only entry; no current dispatcher or mount caller. */
int z_erofs_deflate_decompress_8k(const struct z_erofs_decompress_req *rq,
			      void *workspace, u8 *scratch)
{
	return __z_erofs_deflate_decompress(rq, workspace, scratch, Z_EROFS_DEFLATE_RAW2);
}

/* Dormant lower-only metadata entry; no current dispatcher or mount caller. */
int z_erofs_deflate_decompress_metadata(const struct z_erofs_decompress_req *rq,
			      void *workspace, u8 *scratch)
{
	return __z_erofs_deflate_decompress(rq, workspace, scratch,
					   Z_EROFS_DEFLATE_METADATA);
}

#ifdef Z_EROFS_MIXED_ZTAIL_DEFLATE_DIRECT
/*
 * Dormant private locked-page composition on the direct-map architecture.
 * The caller owns prepared output pages and state; no queue, allocation,
 * global codec lock or page ownership transfer occurs here.
 */
int z_erofs_mixed_ztail_deflate_decode(
		const struct z_erofs_mixed_ztail_deflate_owner *owner,
		const struct z_erofs_mixed_ztail_payload_lease *lease,
		const struct z_erofs_decompress_req *rq, unsigned int nr_out)
{
	const struct z_erofs_mixed_ztail_map_tag *tag = &lease->tag;
	struct super_block *sb = lease->sb;
	struct page *page = lease->page;
	unsigned int nr, i, j;

	if (PAGE_SIZE != EROFS_BLKSIZ || !owner->workspace || !owner->scratch ||
	    owner->workspace == deflate_workspace.workspace ||
	    owner->scratch == deflate_workspace.scratch ||
	    owner->scratch != (u8 *)owner->workspace +
		    ALIGN(zlib_inflate_workspacesize(), sizeof(unsigned long)) ||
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
	    tag->runtime != Z_EROFS_COMPRESSION_DEFLATE_RUNTIME ||
	    !tag->metadata_size || tag->metadata_size >= PAGE_SIZE ||
	    tag->metadata_offset >= PAGE_SIZE ||
	    tag->metadata_size > PAGE_SIZE - tag->metadata_offset ||
	    !tag->logical_size ||
	    tag->logical_start >= i_size_read(lease->inode) ||
	    tag->logical_size != i_size_read(lease->inode) - tag->logical_start ||
	    tag->logical_size > 12 * PAGE_SIZE -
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
	if (nr > 12 || nr_out != nr)
		return -EOPNOTSUPP;
	for (i = 0; i < nr; ++i) {
		if (!rq->out[i] || rq->out[i] == page)
			return -EOPNOTSUPP;
		for (j = 0; j < i; ++j)
			if (rq->out[i] == rq->out[j])
				return -EOPNOTSUPP;
	}

	return z_erofs_deflate_decompress_metadata(rq, owner->workspace,
						 owner->scratch);
}
#endif
