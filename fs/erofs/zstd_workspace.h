/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef __EROFS_FS_ZSTD_WORKSPACE_H
#define __EROFS_FS_ZSTD_WORKSPACE_H
#include "compress.h"
struct z_erofs_zstd_ctx;
/* Caller owns exclusive sleepable state and distinct input/output pages.
 * Output array spans the requested offset and length; NULL slots discarded.
 */
int z_erofs_zstd_decompress(const struct z_erofs_decompress_req *rq,
			     struct z_erofs_zstd_ctx *ctx);
#ifdef CONFIG_EROFS_FS_ZIP_ZSTD_WORKSPACE
void z_erofs_zstd_context_init(void);
void z_erofs_zstd_context_exit(void);
bool z_erofs_zstd_context_ready(void);
struct z_erofs_zstd_ctx *z_erofs_zstd_context_get(void);
void z_erofs_zstd_context_put(struct z_erofs_zstd_ctx *ctx);
#else
static inline void z_erofs_zstd_context_init(void) {}
static inline void z_erofs_zstd_context_exit(void) {}
#endif
#endif
