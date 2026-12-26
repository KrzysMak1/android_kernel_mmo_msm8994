// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Narrow raw DEFLATE decoder for a separately qualified one-page profile.
 * Based on the upstream EROFS raw-zlib decoder design, adapted to the old
 * 3.10 zlib workspace and caller-owned sleepable page mapping contract.
 */
#include <linux/zlib.h>
#include "deflate.h"

int z_erofs_deflate_decompress(const struct z_erofs_decompress_req *rq,
			      void *workspace, u8 *scratch)
{
	z_stream z = { .workspace = workspace };
	u8 *input;
	unsigned int pad = 0, remain, offset, nr = 0;
	int ret = -EIO, state;

	if (!workspace || !scratch || !rq->in || !*rq->in || !rq->out ||
	    rq->inputsize != PAGE_SIZE || rq->pageofs_in ||
	    !rq->outputsize || rq->pageofs_out >= PAGE_SIZE ||
	    rq->outputsize > (8U << 20) - rq->pageofs_out ||
	    rq->metadata_input || rq->inplace_io)
		return -EINVAL;

	might_sleep();
	input = kmap(*rq->in);
	while (pad < rq->inputsize && !input[pad])
		++pad;
	if (pad == rq->inputsize)
		goto out_input;

	if (zlib_inflateInit2(&z, -MAX_WBITS) != Z_OK)
		goto out_input;
	/* Input is right-aligned in the zero-padded physical page. */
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
	kunmap(*rq->in);
	return ret;
}
