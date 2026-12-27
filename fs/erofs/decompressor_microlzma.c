// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Bounded MicroLZMA page-wise decoder using the upstream XZ_PREALLOC API.
 * Adapted from the upstream EROFS MicroLZMA decoder's sleepable context
 * ownership and streamed output; separate from the existing XZ/LZMA2 path.
 */
#include <linux/xz_microlzma.h>
#include "microlzma.h"
#include "stream_input.h"

static DEFINE_MUTEX(microlzma_workspace_mutex);
static struct xz_dec_microlzma *microlzma_workspace;

/* Optional allocation before filesystem registration. */
void z_erofs_microlzma_context_init(void)
{
	microlzma_workspace = xz_dec_microlzma_alloc(XZ_PREALLOC,
						    Z_EROFS_MICROLZMA_DICT_SIZE);
}

/* Filesystem unregistered and worker queue drained. */
void z_erofs_microlzma_context_exit(void)
{
	if (microlzma_workspace)
		xz_dec_microlzma_end(microlzma_workspace);
	microlzma_workspace = NULL;
}

bool z_erofs_microlzma_context_ready(void)
{
	return microlzma_workspace != NULL;
}

struct xz_dec_microlzma *z_erofs_microlzma_context_get(void)
{
	if (!z_erofs_microlzma_context_ready())
		return NULL;
	might_sleep();
	mutex_lock(&microlzma_workspace_mutex);
	return microlzma_workspace;
}

void z_erofs_microlzma_context_put(struct xz_dec_microlzma *state)
{
	if (state)
		mutex_unlock(&microlzma_workspace_mutex);
}

#ifdef CONFIG_EROFS_FS_MIXED_CODEC_OWNER_PREP
/* Fixed native state allocated before taking the private payload lease. */
int z_erofs_mixed_ztail_microlzma_prepare(
		struct z_erofs_mixed_ztail_microlzma_owner *owner)
{
	if (owner->state)
		return -EINVAL;
	might_sleep();
	owner->state = xz_dec_microlzma_alloc(XZ_PREALLOC,
					    Z_EROFS_MICROLZMA_DICT_SIZE);
	return owner->state ? 0 : -ENOMEM;
}

/* Caller has completed the private payload put before releasing state. */
void z_erofs_mixed_ztail_microlzma_release(
		struct z_erofs_mixed_ztail_microlzma_owner *owner)
{
	if (owner->state) {
		might_sleep();
		xz_dec_microlzma_end(owner->state);
		owner->state = NULL;
	}
}
#endif

enum z_erofs_microlzma_input {
	Z_EROFS_MICROLZMA_RAW1,
	Z_EROFS_MICROLZMA_RAW2,
	Z_EROFS_MICROLZMA_METADATA,
};

static int __z_erofs_microlzma_decompress(const struct z_erofs_decompress_req *rq,
			       struct xz_dec_microlzma *state,
			       enum z_erofs_microlzma_input mode)
{
	struct xz_buf buf = {};
	u8 *input;
	unsigned int pad = 0, remain, offset, nr = 0, pad_limit;
	bool wide = mode == Z_EROFS_MICROLZMA_RAW2;
	bool metadata = mode == Z_EROFS_MICROLZMA_METADATA;
	enum xz_ret status = XZ_OK;
	int ret = -EIO;

	if (!state || !rq->in || !*rq->in || !rq->out ||
	    !rq->outputsize || rq->pageofs_out >= PAGE_SIZE ||
	    rq->outputsize > (8U << 20) - rq->pageofs_out || rq->inplace_io)
		return -EINVAL;
	if (metadata) {
		unsigned int i, nr_out;

		/* The caller owns a held metadata page and the exclusive state. */
		if (rq->alg != Z_EROFS_COMPRESSION_MICROLZMA_RUNTIME ||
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
					Z_EROFS_COMPRESSION_MICROLZMA_RUNTIME,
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

	buf.in = input + pad;
	buf.in_size = rq->inputsize - pad;
	xz_dec_microlzma_reset(state, buf.in_size, rq->outputsize,
			      !rq->partial_decoding);

	offset = rq->pageofs_out;
	remain = rq->outputsize;
	while (remain) {
		struct page *page = rq->out[nr++];
		unsigned int len = min_t(unsigned int, remain, PAGE_SIZE - offset);
		u8 *out = page ? kmap(page) : NULL;

		buf.out = out ? out + offset : NULL;
		buf.out_pos = 0;
		buf.out_size = len;
		while (buf.out_pos < buf.out_size) {
			size_t old_in = buf.in_pos, old_out = buf.out_pos;

			status = xz_dec_microlzma_run(state, &buf);
			if (status != XZ_OK ||
			    (old_in == buf.in_pos && old_out == buf.out_pos))
				break;
		}
		if (page)
			kunmap(page);
		if (buf.out_pos != len ||
		    (status != XZ_OK && status != XZ_STREAM_END))
			goto out_input;
		remain -= len;
		offset = 0;
		if (remain && status == XZ_STREAM_END)
			goto out_input;
	}

	/* A full extent uses the native decoder's exact-size contract. */
	if (status == XZ_STREAM_END &&
	    (rq->partial_decoding || buf.in_pos == buf.in_size))
		ret = 0;
out_input:
	if (wide)
		z_erofs_stream_unmap_8k(input);
	else
		kunmap(*rq->in);
	return ret;
}

int z_erofs_microlzma_decompress(const struct z_erofs_decompress_req *rq,
			       struct xz_dec_microlzma *state)
{
	return __z_erofs_microlzma_decompress(rq, state, Z_EROFS_MICROLZMA_RAW1);
}

/* Dormant lower-only entry; no current dispatcher or mount caller. */
int z_erofs_microlzma_decompress_8k(const struct z_erofs_decompress_req *rq,
			       struct xz_dec_microlzma *state)
{
	return __z_erofs_microlzma_decompress(rq, state, Z_EROFS_MICROLZMA_RAW2);
}

/* Dormant lower-only metadata entry; no current dispatcher or mount caller. */
int z_erofs_microlzma_decompress_metadata(const struct z_erofs_decompress_req *rq,
			       struct xz_dec_microlzma *state)
{
	return __z_erofs_microlzma_decompress(rq, state,
					     Z_EROFS_MICROLZMA_METADATA);
}
