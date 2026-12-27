/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __EROFS_STREAM_INPUT_H
#define __EROFS_STREAM_INPUT_H

#include "compress.h"

/*
 * Dormant two-physical-page stream view. The specific codec entry point
 * supplies the expected runtime identity, not an on-disk input-width
 * assertion. Its caller owns the exclusive sleepable codec lease and
 * the complete, disjoint page vectors. No page ownership is transferred.
 */
static inline int z_erofs_stream_map_8k(
		const struct z_erofs_decompress_req *rq,
		unsigned int runtime, u8 **input)
{
	unsigned int i, nr;

	if (rq->alg != runtime || rq->inputsize != 2 * PAGE_SIZE ||
	    rq->metadata_input || rq->inplace_io || rq->pageofs_in ||
	    !rq->in || !rq->in[0] || !rq->in[1] ||
	    rq->in[0] == rq->in[1] || !rq->out ||
	    !rq->outputsize || rq->pageofs_out >= PAGE_SIZE ||
	    rq->outputsize > (8U << 20) - rq->pageofs_out)
		return -EINVAL;
	nr = PAGE_ALIGN(rq->pageofs_out + rq->outputsize) >> PAGE_SHIFT;
	for (i = 0; i < nr; ++i)
		if (rq->out[i] == rq->in[0] || rq->out[i] == rq->in[1])
			return -EINVAL;

	might_sleep();
	*input = erofs_vm_map_ram(rq->in, 2);
	return *input ? 0 : -ENOMEM;
}

static inline void z_erofs_stream_unmap_8k(u8 *input)
{
	vm_unmap_ram(input, 2);
}

#endif
