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

static int __z_erofs_microlzma_decompress(const struct z_erofs_decompress_req *rq,
			       struct xz_dec_microlzma *state, bool wide)
{
	struct xz_buf buf = {};
	u8 *input;
	unsigned int pad = 0, remain, offset, nr = 0;
	enum xz_ret status = XZ_OK;
	int ret = -EIO;

	if (!state || !rq->in || !*rq->in || !rq->out ||
	    rq->inputsize != (wide ? 2 : 1) * PAGE_SIZE || rq->pageofs_in ||
	    !rq->outputsize || rq->pageofs_out >= PAGE_SIZE ||
	    rq->outputsize > (8U << 20) - rq->pageofs_out ||
	    rq->metadata_input || rq->inplace_io)
		return -EINVAL;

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
	while (pad < PAGE_SIZE && !input[pad])
		++pad;
	if (pad == PAGE_SIZE)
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
	return __z_erofs_microlzma_decompress(rq, state, false);
}

/* Dormant lower-only entry; no current dispatcher or mount caller. */
int z_erofs_microlzma_decompress_8k(const struct z_erofs_decompress_req *rq,
			       struct xz_dec_microlzma *state)
{
	return __z_erofs_microlzma_decompress(rq, state, true);
}
