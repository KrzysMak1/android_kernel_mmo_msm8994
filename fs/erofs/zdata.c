// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2018 HUAWEI, Inc.
 *             https://www.huawei.com/
 */
#include "zdata.h"
#include "deflate.h"
#include "microlzma.h"
#include "zstd_workspace.h"
#ifdef CONFIG_EROFS_FS_MIXED_CODEC_IDENTITY_HELPER
#include "mixed_identity.h"
#include "mixed_worker.h"
#endif
#include <linux/prefetch.h>

#include <trace/events/erofs.h>

/*
 * since pclustersize is variable for big pcluster feature, introduce slab
 * pools implementation for different pcluster sizes.
 */
struct z_erofs_pcluster_slab {
	struct kmem_cache *slab;
	unsigned int maxpages;
	char name[48];
};

#define _PCLP(n) { .maxpages = n }

static struct z_erofs_pcluster_slab pcluster_pool[] __read_mostly = {
	_PCLP(1), _PCLP(4), _PCLP(16), _PCLP(64), _PCLP(128),
	_PCLP(Z_EROFS_PCLUSTER_MAX_PAGES)
};

static void z_erofs_destroy_pcluster_pool(void)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(pcluster_pool); ++i) {
		if (!pcluster_pool[i].slab)
			continue;
		kmem_cache_destroy(pcluster_pool[i].slab);
		pcluster_pool[i].slab = NULL;
	}
}

static int z_erofs_create_pcluster_pool(void)
{
	struct z_erofs_pcluster_slab *pcs;
	struct z_erofs_pcluster *a;
	size_t size;

	for (pcs = pcluster_pool;
	     pcs < pcluster_pool + ARRAY_SIZE(pcluster_pool); ++pcs) {
		size_t slots = pcs->maxpages;

#ifdef CONFIG_EROFS_FS_LEGACY_DONTALLOC
		/* A bucket needs reserves only for physical input slots that
		 * can actually be admitted by the selected profile.
		 */
		size_t reserves = min_t(size_t, slots,
					    EROFS_LZ4_MAX_PCLUSTER_BLOCKS);

		if (slots > SIZE_MAX - reserves) {
			z_erofs_destroy_pcluster_pool();
			return -ENOMEM;
		}
		slots += reserves;
#endif
		/* Same flexible-array layout, with checked size on older kernels. */
		if (slots > (SIZE_MAX - sizeof(*a)) /
		    sizeof(a->compressed_pages[0])) {
			z_erofs_destroy_pcluster_pool();
			return -ENOMEM;
		}
		size = sizeof(*a) + slots * sizeof(a->compressed_pages[0]);

		sprintf(pcs->name, "erofs_pcluster-%u", pcs->maxpages);
		pcs->slab = kmem_cache_create(pcs->name, size, 0,
					      SLAB_RECLAIM_ACCOUNT, NULL);
		if (pcs->slab)
			continue;

		z_erofs_destroy_pcluster_pool();
		return -ENOMEM;
	}
	return 0;
}

static struct z_erofs_pcluster *z_erofs_alloc_pcluster(unsigned int nrpages)
{
	int i;

	BUILD_BUG_ON(EROFS_LZ4_MAX_PCLUSTER_BLOCKS > Z_EROFS_PCLUSTER_MAX_PAGES);
	BUILD_BUG_ON(EROFS_LZ4_MAX_PCLUSTER_BLOCKS > USHRT_MAX);
	if (!nrpages || nrpages > EROFS_LZ4_MAX_PCLUSTER_BLOCKS)
		return ERR_PTR(-EINVAL);
	for (i = 0; i < ARRAY_SIZE(pcluster_pool); ++i) {
		struct z_erofs_pcluster_slab *pcs = pcluster_pool + i;
		struct z_erofs_pcluster *pcl;

		if (nrpages > pcs->maxpages)
			continue;

		pcl = kmem_cache_zalloc(pcs->slab, GFP_NOFS);
		if (!pcl)
			return ERR_PTR(-ENOMEM);
		pcl->pclusterpages = nrpages;
		return pcl;
	}
	return ERR_PTR(-EINVAL);
}

#ifdef CONFIG_EROFS_FS_LEGACY_DONTALLOC
static void z_erofs_release_reserves(struct page **pages, unsigned int nr)
{
	unsigned int i;

	for (i = 0; i < nr; ++i) {
		if (pages[i]) {
			put_page(pages[i]);
			pages[i] = NULL;
		}
	}
}

static struct page *z_erofs_alloc_reserve_page(void)
{
	return alloc_page(GFP_NOFS | __GFP_NORETRY |
			  __GFP_NOWARN | __GFP_NOMEMALLOC);
}

static int z_erofs_reserve_pages(struct page **pages, unsigned int nr)
{
	unsigned int i;

	for (i = 0; i < nr; ++i) {
		pages[i] = z_erofs_alloc_reserve_page();
		if (!pages[i]) {
			z_erofs_release_reserves(pages, i);
			return -ENOMEM;
		}
	}
	return 0;
}

/* Unpublished ordinary pages own their private lru links.  This avoids
 * putting an array proportional to the physical pcluster cap on the stack.
 */
static void z_erofs_release_reserve_list(struct list_head *pages)
{
	while (!list_empty(pages)) {
		struct page *page = list_first_entry(pages, struct page, lru);

		list_del_init(&page->lru);
		put_page(page);
	}
}

static int z_erofs_reserve_list(struct list_head *pages, unsigned int nr)
{
	unsigned int i;

	for (i = 0; i < nr; ++i) {
		struct page *page = z_erofs_alloc_reserve_page();

		if (!page) {
			z_erofs_release_reserve_list(pages);
			return -ENOMEM;
		}
		list_add_tail(&page->lru, pages);
	}
	return 0;
}

/* The collection lock still owns the idle-to-active publication. */
static void z_erofs_publish_reserve_list(struct z_erofs_pcluster *pcl,
				       struct list_head *pages)
{
	unsigned int i;

	for (i = 0; i < pcl->pclusterpages; ++i) {
		struct page *page = list_first_entry(pages, struct page, lru);

		list_del_init(&page->lru);
		WRITE_ONCE(z_erofs_reserves(pcl)[i], page);
	}
	DBG_BUGON(!list_empty(pages));
}

static void z_erofs_assert_reserves_empty(struct z_erofs_pcluster *pcl)
{
	unsigned int i;

	for (i = 0; i < pcl->pclusterpages; ++i)
		DBG_BUGON(READ_ONCE(z_erofs_reserves(pcl)[i]));
}
#endif

static void z_erofs_free_pcluster(struct z_erofs_pcluster *pcl)
{
	int i;

#ifdef CONFIG_EROFS_FS_LEGACY_DONTALLOC
	z_erofs_assert_reserves_empty(pcl);
#endif
	for (i = 0; i < ARRAY_SIZE(pcluster_pool); ++i) {
		struct z_erofs_pcluster_slab *pcs = pcluster_pool + i;

		if (pcl->pclusterpages > pcs->maxpages)
			continue;

		kmem_cache_free(pcs->slab, pcl);
		return;
	}
	DBG_BUGON(1);
}

/*
 * a compressed_pages[] placeholder in order to avoid
 * being filled with file pages for in-place decompression.
 */
#define PAGE_UNALLOCATED     ((void *)0x5F0E4B1D)

/* how to allocate cached pages for a pcluster */
enum z_erofs_cache_alloctype {
	DONTALLOC,	/* don't allocate any cached pages */
	DELAYEDALLOC,	/* delayed allocation (at the time of submitting io) */
	/*
	 * try to use cached I/O if page allocation succeeds or fallback
	 * to in-place I/O instead to avoid any direct reclaim.
	 */
	TRYALLOC,
};

/*
 * tagged pointer with 1-bit tag for all compressed pages
 * tag 0 - the page is just found with an extra page reference
 */
typedef tagptr1_t compressed_page_t;

#define tag_compressed_page_justfound(page) \
	tagptr_fold(compressed_page_t, page, 1)

static struct workqueue_struct *z_erofs_workqueue __read_mostly;

void z_erofs_exit_zip_subsystem(void)
{
	destroy_workqueue(z_erofs_workqueue);
	z_erofs_zstd_context_exit();
	z_erofs_microlzma_context_exit();
	z_erofs_deflate_context_exit();
	/* Wait for the existing RCU pcluster-free callbacks before slab teardown. */
	rcu_barrier();
	z_erofs_destroy_pcluster_pool();
}

static inline int z_erofs_init_workqueue(void)
{
	const unsigned int onlinecpus = num_possible_cpus();

	/*
	 * no need to spawn too many threads, limiting threads could minimum
	 * scheduling overhead, perhaps per-CPU threads should be better?
	 */
	z_erofs_workqueue = alloc_workqueue("erofs_unzipd",
					    WQ_UNBOUND | WQ_HIGHPRI,
					    onlinecpus + onlinecpus / 4);
	return z_erofs_workqueue ? 0 : -ENOMEM;
}

int __init z_erofs_init_zip_subsystem(void)
{
	int err = z_erofs_create_pcluster_pool();

	if (err)
		return err;
	err = z_erofs_init_workqueue();
	if (err)
		z_erofs_destroy_pcluster_pool();
	else {
		z_erofs_deflate_context_init();
		z_erofs_microlzma_context_init();
		z_erofs_zstd_context_init();
	}
	return err;
}

enum z_erofs_collectmode {
	COLLECT_SECONDARY,
	COLLECT_PRIMARY,
	/*
	 * a weak form of COLLECT_PRIMARY_FOLLOWED, the difference is that it
	 * could be dispatched into bypass queue later due to uptodated managed
	 * pages. All related online pages cannot be reused for inplace I/O (or
	 * pagevec) since it can be directly decoded without I/O submission.
	 */
	COLLECT_PRIMARY_FOLLOWED_NOINPLACE,
	/*
	 * The current collection has been linked with the owned chain, and
	 * could also be linked with the remaining collections, which means
	 * if the processing page is the tail page of the collection, thus
	 * the current collection can safely use the whole page (since
	 * the previous collection is under control) for in-place I/O, as
	 * illustrated below:
	 *  ________________________________________________________________
	 * |  tail (partial) page |          head (partial) page           |
	 * |  (of the current cl) |      (of the previous collection)      |
	 * |  PRIMARY_FOLLOWED   |                                        |
	 * |______________________|____________PRIMARY_FOLLOWED____________|
	 *
	 * [  (*) the above page can be used as inplace I/O.               ]
	 */
	COLLECT_PRIMARY_FOLLOWED,
};

struct z_erofs_collector {
	struct z_erofs_pagevec_ctor vector;

	struct z_erofs_pcluster *pcl, *tailpcl;
	struct z_erofs_collection *cl;
	/* a pointer used to pick up inplace I/O pages */
	struct page **icpage_ptr;
	z_erofs_next_pcluster_t owned_head;

	enum z_erofs_collectmode mode;
	bool private_pending;
};

struct z_erofs_decompress_frontend {
	struct inode *const inode;

	struct z_erofs_collector clt;
	struct erofs_map_blocks map;

	bool readahead;
	/* used for applying cache strategy on the fly */
	bool backmost;
	erofs_off_t headoffset;
};

#define COLLECTOR_INIT() { \
	.owned_head = Z_EROFS_PCLUSTER_TAIL, \
	.mode = COLLECT_PRIMARY_FOLLOWED }

#define DECOMPRESS_FRONTEND_INIT(__i) { \
	.inode = __i, .clt = COLLECTOR_INIT(), \
	.backmost = true, }

static struct page *z_pagemap_global[Z_EROFS_VMAP_GLOBAL_PAGES];
static DEFINE_MUTEX(z_pagemap_global_lock);

static void preload_compressed_pages(struct z_erofs_collector *clt,
				     struct address_space *mc,
				     enum z_erofs_cache_alloctype type,
				     struct list_head *pagepool)
{
	struct z_erofs_pcluster *pcl = clt->pcl;
	bool standalone = true;
#ifndef CONFIG_EROFS_FS_LEGACY_DONTALLOC
	gfp_t gfp = (mapping_gfp_mask(mc) & ~__GFP_DIRECT_RECLAIM) |
			__GFP_NOMEMALLOC | __GFP_NORETRY | __GFP_NOWARN;
#endif
	struct page **pages;
	pgoff_t index;

	if (pcl->metadata_input || pcl->private_physical ||
	    clt->mode < COLLECT_PRIMARY_FOLLOWED)
		return;

	pages = pcl->compressed_pages;
	index = pcl->obj.index;
	for (; index < pcl->obj.index + pcl->pclusterpages; ++index, ++pages) {
		struct page *page;
		compressed_page_t t;
		struct page *newpage = NULL;

		/* the compressed page was loaded before */
		if (READ_ONCE(*pages))
			continue;

		page = find_get_page(mc, index);

		if (page) {
			t = tag_compressed_page_justfound(page);
		} else {
			/* I/O is needed, no possible to decompress directly */
			standalone = false;
			switch (type) {
			case DELAYEDALLOC:
				t = tagptr_init(compressed_page_t,
						PAGE_UNALLOCATED);
				break;
#ifndef CONFIG_EROFS_FS_LEGACY_DONTALLOC
			case TRYALLOC:
				newpage = erofs_allocpage(pagepool, gfp);
				if (!newpage)
					continue;
				set_page_private(newpage,
						 Z_EROFS_PREALLOCATED_PAGE);
				t = tag_compressed_page_justfound(newpage);
				break;
#endif
			default:        /* DONTALLOC */
				continue;
			}
		}

		if (!cmpxchg(pages, NULL, tagptr_cast_ptr(t)))
			continue;

		if (page) {
			put_page(page);
		} else if (newpage) {
			set_page_private(newpage, 0);
			list_add(&newpage->lru, pagepool);
		}
	}

	/*
	 * don't do inplace I/O if all compressed pages are available in
	 * managed cache since it can be moved to the bypass queue instead.
	 */
	if (standalone)
		clt->mode = COLLECT_PRIMARY_FOLLOWED_NOINPLACE;
}

/* called by erofs_shrinker to get rid of all compressed_pages */
int erofs_try_to_free_all_cached_pages(struct erofs_sb_info *sbi,
				       struct erofs_workgroup *grp)
{
	struct z_erofs_pcluster *const pcl =
		container_of(grp, struct z_erofs_pcluster, obj);
	struct address_space *const mapping = MNGD_MAPPING(sbi);
	int i;

	/*
	 * refcount of workgroup is now freezed as 1,
	 * therefore no need to worry about available decompression users.
	 */
	for (i = 0; i < pcl->pclusterpages; ++i) {
		struct page *page = pcl->compressed_pages[i];

		if (!page)
			continue;

		/* block other users from reclaiming or migrating the page */
		if (!trylock_page(page))
			return -EBUSY;

		if (page->mapping != mapping) {
			/* Do not release a workgroup with an unexpected attached page. */
			unlock_page(page);
			return -EBUSY;
		}

		/* barrier is implied in the following 'unlock_page' */
		WRITE_ONCE(pcl->compressed_pages[i], NULL);

		set_page_private(page, 0);
		ClearPagePrivate(page);
		unlock_page(page);
		put_page(page);
	}
	return 0;
}

int erofs_try_to_free_cached_page(struct address_space *mapping,
				  struct page *page)
{
	struct z_erofs_pcluster *const pcl = (void *)page_private(page);
	int ret = 0;	/* 0 - busy */

	if (erofs_workgroup_try_to_freeze(&pcl->obj, 1)) {
		unsigned int i;

		for (i = 0; i < pcl->pclusterpages; ++i) {
			if (pcl->compressed_pages[i] == page) {
				WRITE_ONCE(pcl->compressed_pages[i], NULL);
				ret = 1;
				break;
			}
		}
		erofs_workgroup_unfreeze(&pcl->obj, 1);

		if (ret) {
			set_page_private(page, 0);
			ClearPagePrivate(page);
			put_page(page);
		}
	}
	return ret;
}

/* page_type must be Z_EROFS_PAGE_TYPE_EXCLUSIVE */
static bool z_erofs_try_inplace_io(struct z_erofs_collector *clt,
				   struct page *page)
{
	struct z_erofs_pcluster *const pcl = clt->pcl;

	while (clt->icpage_ptr > pcl->compressed_pages)
		if (!cmpxchg(--clt->icpage_ptr, NULL, page))
			return true;
	return false;
}

/* callers must be with collection lock held */
static int z_erofs_attach_pagevec(struct z_erofs_collector *clt,
				  struct page *page,
				  enum z_erofs_page_type type,
				  bool pvec_safereuse)
{
	int ret = z_erofs_pagevec_enqueue(&clt->vector, page, type,
					 pvec_safereuse);

	clt->cl->vcnt += (unsigned int)ret;
	return ret ? 0 : -EAGAIN;
}

/* callers must be with collection lock held */
static int z_erofs_attach_page(struct z_erofs_collector *clt,
			       struct page *page, enum z_erofs_page_type type,
			       bool pvec_safereuse)
{

	/* give priority for inplaceio */
	if (clt->pcl->algorithmformat != Z_EROFS_COMPRESSION_DEFLATE_RUNTIME &&
	    clt->pcl->algorithmformat != Z_EROFS_COMPRESSION_MICROLZMA_RUNTIME &&
	    clt->pcl->algorithmformat != Z_EROFS_COMPRESSION_ZSTD_RUNTIME &&
	    clt->pcl->pclusterpages == 1 &&
	    clt->mode >= COLLECT_PRIMARY_FOLLOWED &&
	    type == Z_EROFS_PAGE_TYPE_EXCLUSIVE &&
	    z_erofs_try_inplace_io(clt, page))
		return 0;

	return z_erofs_attach_pagevec(clt, page, type, pvec_safereuse);
}

#ifdef CONFIG_EROFS_FS_MIXED_CODEC_IDENTITY_HELPER
/*
 * Dormant mixed attachment: even LZ4 and literal output never becomes a
 * physical input page. Pagevec retry/metadata reuse ownership is the same
 * as the existing append-only path; selected by the immutable config.
 */
int z_erofs_mixed_attach_page(const struct z_erofs_mixed_cfgs *cfg,
			      struct z_erofs_collector *clt,
			      struct page *page, enum z_erofs_page_type type,
			      bool pvec_safereuse)
{
	struct z_erofs_pcluster *pcl = clt->pcl;
	unsigned int i;

	if (pcl->metadata_input ||
	    !z_erofs_mixed_physical_blocks_allowed(cfg, pcl->algorithmformat,
						 pcl->pclusterpages))
		return -EOPNOTSUPP;
	for (i = 0; i < pcl->pclusterpages; ++i)
		if (READ_ONCE(pcl->compressed_pages[i]) == page)
			return -EOPNOTSUPP;
	return z_erofs_attach_pagevec(clt, page, type, pvec_safereuse);
}
#endif

/* Both frontend attachments share the same immutable ownership choice. */
static int z_erofs_attach_mapped_page(struct inode *inode,
				     struct z_erofs_collector *clt,
				     struct page *page,
				     enum z_erofs_page_type type,
				     bool pvec_safereuse)
{
#ifdef CONFIG_EROFS_FS_MIXED_CODEC_IDENTITY_HELPER
	const struct z_erofs_mixed_cfgs *cfg = erofs_mixed_config(inode->i_sb);

	if (cfg)
		return z_erofs_mixed_attach_page(cfg, clt, page, type, pvec_safereuse);
#endif
	if (erofs_extent_dedupe(EROFS_I_SB(inode))) {
		struct z_erofs_pcluster *pcl = clt->pcl;
		unsigned int i;

		if (!pcl->private_physical || pcl->metadata_input ||
		    !z_erofs_dedupe_blocks_allowed(EROFS_I_SB(inode),
				pcl->algorithmformat, pcl->pclusterpages))
			return -EOPNOTSUPP;
		for (i = 0; i < pcl->pclusterpages; ++i)
			if (READ_ONCE(pcl->compressed_pages[i]) == page)
				return -EOPNOTSUPP;
		return z_erofs_attach_pagevec(clt, page, type, pvec_safereuse);
	}
	if (z_erofs_compressed_fragment(inode)) {
		struct z_erofs_pcluster *pcl = clt->pcl;
		unsigned int i;

		if (pcl->metadata_input ||
		    !z_erofs_fragment_blocks_allowed(EROFS_I_SB(inode),
				pcl->algorithmformat, pcl->pclusterpages))
			return -EOPNOTSUPP;
		for (i = 0; i < pcl->pclusterpages; ++i)
			if (READ_ONCE(pcl->compressed_pages[i]) == page)
				return -EOPNOTSUPP;
		return z_erofs_attach_pagevec(clt, page, type, pvec_safereuse);
	}
	if (z_erofs_pure_stream_8k(EROFS_I_SB(inode))) {
		struct z_erofs_pcluster *pcl = clt->pcl;
		unsigned int i;

		if (pcl->metadata_input || !z_erofs_pure_stream_8k_blocks(
			EROFS_I_SB(inode), pcl->algorithmformat, pcl->pclusterpages))
			return -EOPNOTSUPP;
		for (i = 0; i < pcl->pclusterpages; ++i)
			if (READ_ONCE(pcl->compressed_pages[i]) == page)
				return -EOPNOTSUPP;
		return z_erofs_attach_pagevec(clt, page, type, pvec_safereuse);
	}
	return z_erofs_attach_page(clt, page, type, pvec_safereuse);
}

static void z_erofs_try_to_claim_pcluster(struct z_erofs_collector *clt)
{
	struct z_erofs_pcluster *pcl = clt->pcl;
	z_erofs_next_pcluster_t *owned_head = &clt->owned_head;

	/* type 1, nil pcluster (this pcluster doesn't belong to any chain.) */
	if (cmpxchg(&pcl->next, Z_EROFS_PCLUSTER_NIL,
		    *owned_head) == Z_EROFS_PCLUSTER_NIL) {
		if (*owned_head == Z_EROFS_PCLUSTER_TAIL)
			clt->tailpcl = pcl;
		*owned_head = &pcl->next;
		/* so we can attach this pcluster to our submission chain. */
		clt->mode = COLLECT_PRIMARY_FOLLOWED;
		return;
	}

	/* type 2, it belongs to an ongoing chain */
	clt->mode = COLLECT_PRIMARY;
}

static int z_erofs_lookup_collection(struct z_erofs_collector *clt,
				     struct inode *inode,
				     struct erofs_map_blocks *map)
{
	struct erofs_workgroup *grp;
	struct z_erofs_pcluster *pcl;
	struct z_erofs_collection *cl;
	unsigned int length;

	grp = erofs_find_workgroup(inode->i_sb, map->m_pa >> PAGE_SHIFT);
	if (!grp)
		return -ENOENT;

	pcl = container_of(grp, struct z_erofs_pcluster, obj);
	if (clt->owned_head == &pcl->next || pcl == clt->tailpcl) {
		DBG_BUGON(1);
		erofs_workgroup_put(grp);
		return -EFSCORRUPTED;
	}

	cl = z_erofs_primarycollection(pcl);
	if (cl->pageofs != (map->m_la & ~PAGE_MASK) ||
	    pcl->pclusterpages != map->m_plen >> PAGE_SHIFT ||
	    pcl->algorithmformat != map->m_algorithmformat) {
		DBG_BUGON(1);
		erofs_workgroup_put(grp);
		return -EFSCORRUPTED;
	}

	length = READ_ONCE(pcl->length);
	if (length & Z_EROFS_PCLUSTER_FULL_LENGTH) {
		if ((map->m_llen << Z_EROFS_PCLUSTER_LENGTH_BIT) > length) {
			DBG_BUGON(1);
			erofs_workgroup_put(grp);
			return -EFSCORRUPTED;
		}
	} else {
		unsigned int llen = map->m_llen << Z_EROFS_PCLUSTER_LENGTH_BIT;

		if (map->m_flags & EROFS_MAP_FULL_MAPPED)
			llen |= Z_EROFS_PCLUSTER_FULL_LENGTH;

		while (llen > length &&
		       length != cmpxchg(&pcl->length, length, llen)) {
			cpu_relax();
			length = READ_ONCE(pcl->length);
		}
	}
	mutex_lock(&cl->lock);
#ifdef CONFIG_EROFS_FS_LEGACY_DONTALLOC
	/* NIL can only become owned under cl->lock. Allocate outside it. */
	if (READ_ONCE(pcl->next) == Z_EROFS_PCLUSTER_NIL) {
		LIST_HEAD(reserve);
		int err;

		mutex_unlock(&cl->lock);
		err = z_erofs_reserve_list(&reserve, pcl->pclusterpages);
		mutex_lock(&cl->lock);
		if (READ_ONCE(pcl->next) == Z_EROFS_PCLUSTER_NIL) {
			if (err) {
				mutex_unlock(&cl->lock);
				erofs_workgroup_put(grp);
				return err;
			}
			z_erofs_assert_reserves_empty(pcl);
			z_erofs_publish_reserve_list(pcl, &reserve);
		}
		/* An already active collection keeps its original reserves. */
		z_erofs_release_reserve_list(&reserve);
	}
#endif
	clt->pcl = pcl;
	z_erofs_try_to_claim_pcluster(clt);
	clt->pcl = pcl;
	clt->cl = cl;
	return 0;
}

static int z_erofs_register_collection(struct z_erofs_collector *clt,
				       struct inode *inode,
				       struct erofs_map_blocks *map)
{
	struct z_erofs_pcluster *pcl;
	struct z_erofs_collection *cl;
	int err;

	/* no available pcluster, let's allocate one */
	pcl = z_erofs_alloc_pcluster(map->m_plen >> PAGE_SHIFT);
	if (IS_ERR(pcl))
		return PTR_ERR(pcl);
#ifdef CONFIG_EROFS_FS_LEGACY_DONTALLOC
	/* Reserve before making this workgroup visible or extending a chain. */
	if (z_erofs_reserve_pages(z_erofs_reserves(pcl), pcl->pclusterpages)) {
		z_erofs_free_pcluster(pcl);
		return -ENOMEM;
	}
#endif

	atomic_set(&pcl->obj.refcount, 1);
	pcl->obj.index = map->m_pa >> PAGE_SHIFT;

	pcl->length = (map->m_llen << Z_EROFS_PCLUSTER_LENGTH_BIT) |
		(map->m_flags & EROFS_MAP_FULL_MAPPED ?
			Z_EROFS_PCLUSTER_FULL_LENGTH : 0);

	pcl->algorithmformat = map->m_algorithmformat;

	/* new pclusters should be claimed as type 1, primary and followed */
	pcl->next = clt->owned_head;
	clt->mode = COLLECT_PRIMARY_FOLLOWED;

	cl = z_erofs_primarycollection(pcl);
	cl->pageofs = map->m_la & ~PAGE_MASK;

	/*
	 * lock all primary followed works before visible to others
	 * and mutex_trylock *never* fails for a new pcluster.
	 */
	mutex_init(&cl->lock);
	DBG_BUGON(!mutex_trylock(&cl->lock));

	if (erofs_extent_dedupe(EROFS_I_SB(inode))) {
		/* Separate logical owner despite shared physical address.
		 * Hold the reserved input and wait for a real output before
		 * linking this private collection into the foreground chain.
		 */
		pcl->private_physical = true;
		clt->mode = COLLECT_PRIMARY_FOLLOWED_NOINPLACE;
		clt->private_pending = true;
		clt->pcl = pcl;
		clt->cl = cl;
		return 0;
	}
	err = erofs_register_workgroup(inode->i_sb, &pcl->obj);
	if (err) {
		mutex_unlock(&cl->lock);
#ifdef CONFIG_EROFS_FS_LEGACY_DONTALLOC
		z_erofs_release_reserves(z_erofs_reserves(pcl), pcl->pclusterpages);
		z_erofs_free_pcluster(pcl);
		/* Retry only a competing registration, not a preload allocation error. */
		return err == -EEXIST ? -EAGAIN : err;
#else
		z_erofs_free_pcluster(pcl);
		return -EAGAIN;
#endif
	}
	/* Remember the tail of this owned chain for the existing sanity check. */
	if (clt->owned_head == Z_EROFS_PCLUSTER_TAIL)
		clt->tailpcl = pcl;
	clt->owned_head = &pcl->next;
	clt->pcl = pcl;
	clt->cl = cl;
	return 0;
}

/* The private collection holds a real metadata page before joining the chain. */
static int z_erofs_register_metadata_collection(struct z_erofs_collector *clt,
						struct inode *inode,
						struct erofs_map_blocks *map)
{
	struct z_erofs_pcluster *pcl;
	struct z_erofs_collection *cl;
	struct page *page;

	pcl = z_erofs_alloc_pcluster(1);
	if (IS_ERR(pcl))
		return PTR_ERR(pcl);
	page = erofs_get_meta_page(inode->i_sb, erofs_blknr(map->m_pa));
	if (IS_ERR(page)) {
		z_erofs_free_pcluster(pcl);
		return PTR_ERR(page);
	}
	unlock_page(page);

	pcl->metadata_input = true;
	pcl->metadata_offset = erofs_blkoff(map->m_pa);
	pcl->metadata_size = map->m_plen;
	pcl->compressed_pages[0] = page;
	/* The frontend may have shortened its remaining logical map. */
	pcl->length = ((inode->i_size - map->m_la) <<
		Z_EROFS_PCLUSTER_LENGTH_BIT) |
		Z_EROFS_PCLUSTER_FULL_LENGTH;
	pcl->algorithmformat = map->m_algorithmformat;
	pcl->next = clt->owned_head;

	cl = z_erofs_primarycollection(pcl);
	cl->pageofs = map->m_la & ~PAGE_MASK;
	mutex_init(&cl->lock);
	DBG_BUGON(!mutex_trylock(&cl->lock));
	/* No raw reservation, radix registration or cache preload is needed. */
	if (clt->owned_head == Z_EROFS_PCLUSTER_TAIL)
		clt->tailpcl = pcl;
	clt->owned_head = &pcl->next;
	clt->mode = COLLECT_PRIMARY_FOLLOWED_NOINPLACE;
	clt->pcl = pcl;
	clt->cl = cl;
	return 0;
}

static int z_erofs_collector_begin(struct z_erofs_collector *clt,
				   struct inode *inode,
				   struct erofs_map_blocks *map)
{
	int ret;

	DBG_BUGON(clt->cl);

	/* must be Z_EROFS_PCLUSTER_TAIL or pointed to previous collection */
	DBG_BUGON(clt->owned_head == Z_EROFS_PCLUSTER_NIL);
	DBG_BUGON(clt->owned_head == Z_EROFS_PCLUSTER_TAIL_CLOSED);

	if (map->m_flags & EROFS_MAP_META) {
		ret = z_erofs_register_metadata_collection(clt, inode, map);
		goto initialized;
	}

	if (!PAGE_ALIGNED(map->m_pa)) {
		DBG_BUGON(1);
		return -EINVAL;
	}

	if (erofs_extent_dedupe(EROFS_I_SB(inode))) {
		ret = z_erofs_register_collection(clt, inode, map);
		goto initialized;
	}
repeat:
	ret = z_erofs_lookup_collection(clt, inode, map);
	if (ret == -ENOENT) {
		ret = z_erofs_register_collection(clt, inode, map);

		/* someone registered at the same time, give another try */
		if (ret == -EAGAIN) {
			cond_resched();
			goto repeat;
		}
	}

initialized:
	if (ret)
		return ret;

	z_erofs_pagevec_ctor_init(&clt->vector, Z_EROFS_NR_INLINE_PAGEVECS,
				  clt->cl->pagevec, clt->cl->vcnt);

	/* since file-backed online pages are traversed in reverse order */
	clt->icpage_ptr = clt->pcl->compressed_pages +
		((clt->pcl->metadata_input || clt->pcl->private_physical) ?
		 0 : clt->pcl->pclusterpages);
	return 0;
}

/*
 * keep in mind that no referenced pclusters will be freed
 * only after a RCU grace period.
 */
static void z_erofs_rcu_callback(struct rcu_head *head)
{
	struct z_erofs_collection *const cl =
		container_of(head, struct z_erofs_collection, rcu);

	z_erofs_free_pcluster(container_of(cl, struct z_erofs_pcluster,
					   primary_collection));
}

void erofs_workgroup_free_rcu(struct erofs_workgroup *grp)
{
	struct z_erofs_pcluster *const pcl =
		container_of(grp, struct z_erofs_pcluster, obj);
	struct z_erofs_collection *const cl = z_erofs_primarycollection(pcl);

	call_rcu(&cl->rcu, z_erofs_rcu_callback);
}

static void z_erofs_collection_put(struct z_erofs_collection *cl)
{
	struct z_erofs_pcluster *const pcl =
		container_of(cl, struct z_erofs_pcluster, primary_collection);

	erofs_workgroup_put(&pcl->obj);
}

static bool z_erofs_collector_end(struct z_erofs_collector *clt)
{
	struct z_erofs_collection *cl = clt->cl;

	if (!cl)
		return false;

	z_erofs_pagevec_ctor_exit(&clt->vector, false);
#ifdef CONFIG_EROFS_FS_EXTENT_DEDUPE
	if (clt->private_pending) {
		struct z_erofs_pcluster *pcl = clt->pcl;

		clt->private_pending = false;
		if (!cl->nr_pages) {
			/* The fresh inline vector never needed a spill page. */
			DBG_BUGON(cl->vcnt);
			mutex_unlock(&cl->lock);
			z_erofs_release_reserves(z_erofs_reserves(pcl),
						 pcl->pclusterpages);
			z_erofs_free_pcluster(pcl);
			clt->cl = NULL;
			clt->pcl = NULL;
			clt->icpage_ptr = NULL;
			return true;
		}
		if (clt->owned_head == Z_EROFS_PCLUSTER_TAIL)
			clt->tailpcl = pcl;
		clt->owned_head = &pcl->next;
	}
#endif
	mutex_unlock(&cl->lock);

	/*
	 * if all pending pages are added, don't hold its reference
	 * any longer if the pcluster isn't hosted by ourselves.
	 */
	if (clt->mode < COLLECT_PRIMARY_FOLLOWED_NOINPLACE)
		z_erofs_collection_put(cl);

	clt->cl = NULL;
	return true;
}

#if !defined(CONFIG_EROFS_FS_LEGACY_DONTALLOC) || defined(CONFIG_EROFS_FS_LEGACY_DELAYED_CACHE)
static bool should_alloc_managed_pages(struct z_erofs_decompress_frontend *fe,
				       unsigned int cachestrategy,
				       erofs_off_t la)
{
	if (cachestrategy <= EROFS_ZIP_CACHE_DISABLED)
		return false;

	if (fe->backmost)
		return true;

	return cachestrategy >= EROFS_ZIP_CACHE_READAROUND &&
		la < fe->headoffset;
}
#endif

/*
 * Bound the physical cluster by the selected input reservation policy,
 * and the logical extent by the existing global pagemap. Validate the
 * actual map and requested index before collecting any page.
 */
static int z_erofs_map_index_contract(struct inode *inode,
				     const struct erofs_map_blocks *map,
				     struct page *page, u64 pos,
				     unsigned int *index,
				     u8 expected_runtime,
				     bool onepage_only, bool stream_8k)
{
	const u64 maxbytes = (u64)Z_EROFS_VMAP_GLOBAL_PAGES * PAGE_SIZE;
	const unsigned int pageofs = map->m_la & ~PAGE_MASK;
	unsigned int online_index;
	u64 relative;

	BUILD_BUG_ON(Z_EROFS_VMAP_GLOBAL_PAGES > USHRT_MAX);
	BUILD_BUG_ON((u64)Z_EROFS_VMAP_GLOBAL_PAGES * PAGE_SIZE >
		     (UINT_MAX >> Z_EROFS_PCLUSTER_LENGTH_BIT));

	/* Runtime IDs must agree with the caller's validated codec policy. */
	if (map->m_algorithmformat != expected_runtime)
		return -EOPNOTSUPP;
	if (onepage_only &&
	    ((map->m_flags & EROFS_MAP_META) || map->m_plen != PAGE_SIZE))
		return -EOPNOTSUPP;

	if (!map->m_llen || map->m_llen > maxbytes - pageofs) {
		erofs_err(inode->i_sb, "compressed mapping outside bounded profile");
		return -EOPNOTSUPP;
	}
	if (map->m_flags & EROFS_MAP_META) {
		const u64 devicebytes = blknr_to_addr((u64)EROFS_I_SB(inode)->blocks);
		const struct erofs_inode *vi = EROFS_I(inode);

		if (!erofs_sb_has_ztailpacking(EROFS_I_SB(inode)) ||
		    !(map->m_flags & EROFS_MAP_FULL_MAPPED) ||
		    !map->m_plen || map->m_plen != vi->z_idata_size ||
		    map->m_la >= inode->i_size ||
		    (map->m_la >> PAGE_SHIFT) != vi->z_tailextent_headlcn ||
		    inode->i_size - map->m_la > maxbytes - pageofs ||
		    map->m_llen > inode->i_size - map->m_la ||
		    (!(map->m_flags & EROFS_MAP_ZIPPED) &&
		     inode->i_size - map->m_la != map->m_plen) ||
		    map->m_pa != vi->z_idataoff || map->m_pa >= devicebytes ||
		    map->m_plen > devicebytes - map->m_pa ||
		    map->m_plen > PAGE_SIZE - erofs_blkoff(map->m_pa))
			return -EOPNOTSUPP;
	} else if (map->m_plen != PAGE_SIZE &&
		   (!(map->m_flags & EROFS_MAP_ZIPPED) ||
		    (!(stream_8k && map->m_plen == 2 * PAGE_SIZE) &&
		     !erofs_lz4_multiblock_supported(EROFS_I_SB(inode), map->m_plen)))) {
		erofs_err(inode->i_sb, "compressed mapping outside bounded profile");
		return -EOPNOTSUPP;
	} else if (erofs_sb_has_big_pcluster(EROFS_I_SB(inode)) ||
		   z_erofs_compressed_fragment(inode) ||
		   erofs_extent_dedupe(EROFS_I_SB(inode))) {
		const u64 devicebytes = blknr_to_addr((u64)EROFS_I_SB(inode)->blocks);

		if (!PAGE_ALIGNED(map->m_pa) || map->m_pa >= devicebytes ||
		    map->m_plen > devicebytes - map->m_pa)
			return -EFSCORRUPTED;
	}
	if (map->m_la > U64_MAX - map->m_llen ||
	    pos < map->m_la || pos - map->m_la >= map->m_llen)
		return -EFSCORRUPTED;
	relative = (pos >> PAGE_SHIFT) - (map->m_la >> PAGE_SHIFT);
	if (relative >= Z_EROFS_VMAP_GLOBAL_PAGES)
		return -EFSCORRUPTED;
	/*
	 * A partial head is decoded at index zero.  Otherwise an already
	 * assigned online index must agree with this relative index.
	 * Do this before creating or attaching to a collection.
	 */
	online_index = z_erofs_onlinepage_index(page);
	if ((relative || !pageofs) && online_index &&
	    online_index != relative)
		return -EFSCORRUPTED;
	*index = relative;
	return 0;
}

static int z_erofs_legacy_map_index(struct inode *inode,
				   const struct erofs_map_blocks *map,
				   struct page *page, u64 pos,
				   unsigned int *index)
{
	struct erofs_sb_info *sbi = EROFS_I_SB(inode);

	if (erofs_extent_dedupe(sbi)) {
		if ((map->m_flags & EROFS_MAP_META) || !PAGE_ALIGNED(map->m_plen) ||
		    !z_erofs_dedupe_blocks_allowed(sbi, map->m_algorithmformat,
						    map->m_plen >> PAGE_SHIFT) ||
		    (!(map->m_flags & EROFS_MAP_ZIPPED) && map->m_llen > PAGE_SIZE))
			return -EOPNOTSUPP;
		return z_erofs_map_index_contract(inode, map, page, pos, index,
			map->m_flags & EROFS_MAP_ZIPPED ? Z_EROFS_COMPRESSION_LZ4 :
			Z_EROFS_COMPRESSION_SHIFTED, map->m_plen == PAGE_SIZE, false);
	}
	if (z_erofs_compressed_fragment(inode)) {
		if ((map->m_flags & EROFS_MAP_META) || !PAGE_ALIGNED(map->m_plen) ||
		    !z_erofs_fragment_blocks_allowed(sbi, map->m_algorithmformat,
						    map->m_plen >> PAGE_SHIFT))
			return -EOPNOTSUPP;
		return z_erofs_map_index_contract(inode, map, page, pos, index,
			map->m_flags & EROFS_MAP_ZIPPED ? Z_EROFS_COMPRESSION_LZ4 :
			Z_EROFS_COMPRESSION_INTERLACED_RUNTIME,
			map->m_plen == PAGE_SIZE, false);
	}
	if (z_erofs_pure_stream_8k(sbi)) {
		if ((map->m_flags & EROFS_MAP_META) || !PAGE_ALIGNED(map->m_plen) ||
		    !z_erofs_pure_stream_8k_blocks(sbi, map->m_algorithmformat,
						map->m_plen >> PAGE_SHIFT))
			return -EOPNOTSUPP;
		return z_erofs_map_index_contract(inode, map, page, pos, index,
			z_erofs_pure_runtime_format(sbi, !!(map->m_flags & EROFS_MAP_ZIPPED), 0),
			map->m_plen == PAGE_SIZE, map->m_plen == 2 * PAGE_SIZE);
	}
	return z_erofs_map_index_contract(inode, map, page, pos, index,
		z_erofs_pure_runtime_format(sbi,
			!!(map->m_flags & EROFS_MAP_ZIPPED),
			Z_EROFS_COMPRESSION_LZ4),
		erofs_sb_uses_single_codec(sbi), false);
}

#ifdef CONFIG_EROFS_FS_MIXED_CODEC_IDENTITY_HELPER
/*
 * Mixed collector contract; the 8 KiB preparation has no mount caller.
 * The resolved head and inode identity must be owned by the map caller. No collection or page
 * reference is created here; the existing pure path is unchanged.
 */
int z_erofs_mixed_map_index(struct inode *inode,
			   const struct erofs_map_blocks *map,
			   const struct z_erofs_mixed_inode_identity *identity,
			   unsigned int headtype, struct page *page,
			   u64 pos, unsigned int *index)
{
	u8 runtime;
	int ret = z_erofs_mixed_resolved_runtime(identity, headtype, &runtime);

	if (ret)
		return ret;
	if (!!(map->m_flags & EROFS_MAP_ZIPPED) !=
	    (headtype == Z_EROFS_VLE_CLUSTER_TYPE_HEAD))
		return -EOPNOTSUPP;
	if ((map->m_flags & EROFS_MAP_META) || !PAGE_ALIGNED(map->m_plen) ||
	    !z_erofs_mixed_physical_blocks_allowed(erofs_mixed_config(inode->i_sb),
						runtime, map->m_plen >> PAGE_SHIFT))
		return -EOPNOTSUPP;
	return z_erofs_map_index_contract(inode, map, page, pos, index,
					 runtime, map->m_plen == PAGE_SIZE,
					 runtime != Z_EROFS_COMPRESSION_LZ4 &&
					 map->m_plen == 2 * PAGE_SIZE);
}
#endif

static int z_erofs_mapped_index(struct inode *inode,
				const struct erofs_map_blocks *map,
				struct page *page, u64 pos, unsigned int *index)
{
#ifdef CONFIG_EROFS_FS_MIXED_CODEC_IDENTITY_HELPER
	const struct z_erofs_mixed_cfgs *cfg = erofs_mixed_config(inode->i_sb);

	if (cfg) {
		struct z_erofs_mixed_inode_identity identity;
		int ret = z_erofs_mixed_identity_from_disk(cfg,
				EROFS_I(inode)->z_algorithmtype[0], &identity);

		if (ret)
			return ret;
		return z_erofs_mixed_map_index(inode, map, &identity,
			map->m_flags & EROFS_MAP_ZIPPED ? Z_EROFS_VLE_CLUSTER_TYPE_HEAD :
			Z_EROFS_VLE_CLUSTER_TYPE_PLAIN, page, pos, index);
	}
#endif
	return z_erofs_legacy_map_index(inode, map, page, pos, index);
}

static int z_erofs_do_read_page(struct z_erofs_decompress_frontend *fe,
				struct page *page, struct list_head *pagepool)
{
	struct inode *const inode = fe->inode;
	struct erofs_sb_info *const sbi = EROFS_I_SB(inode);
	struct erofs_map_blocks *const map = &fe->map;
	struct z_erofs_collector *const clt = &fe->clt;
	const loff_t offset = page_offset(page);
	bool tight = true, tail_protected = false;

	enum z_erofs_cache_alloctype cache_strategy;
	enum z_erofs_page_type page_type;
	unsigned int cur, end, spiltted, index;
	int err = 0;

	/* register locked file pages as online pages in pack */
	z_erofs_onlinepage_init(page);

	spiltted = 0;
	end = PAGE_SIZE;
repeat:
	cur = end - 1;

	/* lucky, within the range of the current map_blocks */
	if (offset + cur >= map->m_la &&
	    offset + cur < map->m_la + map->m_llen) {
		if (map->m_flags & EROFS_MAP_FRAGMENT)
			goto hitted;
		/* didn't get a valid collection previously (very rare) */
		if (!clt->cl)
			goto restart_now;
		if (map->m_flags & EROFS_MAP_MAPPED) {
			err = z_erofs_mapped_index(inode, map, page,
						offset + cur, &index);
			if (err)
				goto err_out;
		}
		goto hitted;
	}

	/* go ahead the next map_blocks */
	erofs_dbg("%s: [out-of-range] pos %llu", __func__, offset + cur);

	if (z_erofs_collector_end(clt))
		fe->backmost = false;

	map->m_la = offset + cur;
	map->m_llen = 0;
	err = z_erofs_map_blocks_iter(inode, map, 0);
	if (err)
		goto err_out;

restart_now:
	if (!(map->m_flags & EROFS_MAP_MAPPED) ||
	    (map->m_flags & EROFS_MAP_FRAGMENT))
		goto hitted;

	err = z_erofs_mapped_index(inode, map, page, offset + cur, &index);
	if (err)
		goto err_out;
	err = z_erofs_collector_begin(clt, inode, map);
	if (err)
		goto err_out;

	/* preload all compressed pages (maybe downgrade role if necessary) */
#ifdef CONFIG_EROFS_FS_LEGACY_DELAYED_CACHE
	/* Cache only from the actual reserved input when submitting I/O. */
	if (should_alloc_managed_pages(fe, sbi->cache_strategy, map->m_la))
		cache_strategy = DELAYEDALLOC;
	else
		cache_strategy = DONTALLOC;
#elif defined(CONFIG_EROFS_FS_LEGACY_DONTALLOC)
	/* Existing donor disabled-cache policy: no speculative allocation. */
	cache_strategy = DONTALLOC;
#else
	if (should_alloc_managed_pages(fe, sbi->cache_strategy, map->m_la))
		cache_strategy = TRYALLOC;
	else
		cache_strategy = DONTALLOC;
#endif

	preload_compressed_pages(clt, MNGD_MAPPING(sbi),
				 cache_strategy, pagepool);

hitted:
	/*
	 * Ensure the current partial page belongs to this submit chain rather
	 * than other concurrent submit chains or the noio(bypass) chain since
	 * those chains are handled asynchronously thus the page cannot be used
	 * for inplace I/O or pagevec (should be processed in strict order.)
	 */
	tight &= (clt->mode >= COLLECT_PRIMARY_FOLLOWED);

	cur = end - min_t(unsigned int, offset + end - map->m_la, end);
	if (!(map->m_flags & EROFS_MAP_MAPPED)) {
		zero_user_segment(page, cur, end);
		/* A physical input/pagevec must not overwrite those EOF bytes. */
		tail_protected = true;
		tight = false;
		goto next_part;
	}

#ifdef CONFIG_EROFS_FS_PARTIAL_FRAGMENTS
	if (map->m_flags & EROFS_MAP_FRAGMENT) {
		struct erofs_inode *vi = EROFS_I(inode);
		u64 logical = offset + cur;

		/* No collector lock or output-pagevec ownership for the
		 * synchronous tail. The next prefix part is nonexclusive;
		 * existing online-page completion still happens only once.
		 */
		if (!z_erofs_partial_fragment(inode) || clt->cl ||
		    logical < vi->fragment_tail_la || logical >= inode->i_size ||
		    end - cur > inode->i_size - logical) {
			err = -EOPNOTSUPP;
			goto err_out;
		}
		err = erofs_fragment_copy(inode, page, cur, end - cur,
			  vi->fragment_offset + logical - vi->fragment_tail_la);
		if (err)
			goto err_out;
		flush_dcache_page(page);
		tail_protected = true;
		tight = false;
		goto next_part;
	}
#endif

	/* let's derive page type */
	page_type = cur ? Z_EROFS_VLE_PAGE_TYPE_HEAD :
		(!spiltted && !tail_protected ? Z_EROFS_PAGE_TYPE_EXCLUSIVE :
			(tight ? Z_EROFS_PAGE_TYPE_EXCLUSIVE :
				Z_EROFS_VLE_PAGE_TYPE_TAIL_SHARED));

	if (cur)
		tight &= (clt->mode >= COLLECT_PRIMARY_FOLLOWED);

retry:
	err = z_erofs_attach_mapped_page(inode, clt, page, page_type,
				  clt->mode >= COLLECT_PRIMARY_FOLLOWED);
	/* should allocate an additional short-lived page for pagevec */
	if (err == -EAGAIN) {
		struct page *newpage;

		/* A private fresh output must fit the inline vector. */
		if (clt->private_pending && !clt->cl->nr_pages) {
			err = -EIO;
			goto err_out;
		}
		newpage = alloc_page(GFP_NOFS | __GFP_NOFAIL);

		if (!newpage) {
			err = -ENOMEM;
			goto err_out;
		}

		set_page_private(newpage, Z_EROFS_SHORTLIVED_PAGE);
		err = z_erofs_attach_mapped_page(inode, clt, newpage,
					  Z_EROFS_PAGE_TYPE_EXCLUSIVE, true);
		if (!err)
			goto retry;
		if (clt->private_pending)
			put_page(newpage);
	}

	if (err)
		goto err_out;

	z_erofs_onlinepage_fixup(page, index, true);

	/* bump up the number of spiltted parts of a page */
	++spiltted;
	/* also update nr_pages */
	clt->cl->nr_pages = max_t(pgoff_t, clt->cl->nr_pages, index + 1);
next_part:
	/* can be used for verification */
	map->m_llen = offset + cur - map->m_la;

	end = cur;
	if (end > 0)
		goto repeat;

out:
	z_erofs_onlinepage_endio(page);

	erofs_dbg("%s, finish page: %pK spiltted: %u map->m_llen %llu",
		  __func__, page, spiltted, map->m_llen);
	return err;

	/* if some error occurred while processing this page */
err_out:
	SetPageError(page);
	goto out;
}

static void z_erofs_decompressqueue_work(struct work_struct *work);
static void z_erofs_decompress_kickoff(struct z_erofs_decompressqueue *io,
				       bool sync, int bios)
{
	struct erofs_sb_info *const sbi = EROFS_SB(io->sb);

	/* wake up the caller thread for sync decompression */
	if (sync) {
		if (!atomic_add_return(bios, &io->pending_bios))
			complete(&io->u.done);
		return;
	}

	if (atomic_add_return(bios, &io->pending_bios))
		return;
	/* Use workqueue and sync decompression for atomic contexts only */
	if (in_atomic() || irqs_disabled()) {
		sbi->readahead_sync_decompress = true;
		queue_work(z_erofs_workqueue, &io->u.work);
		return;
	}
	z_erofs_decompressqueue_work(&io->u.work);
}

static bool z_erofs_page_is_invalidated(struct page *page)
{
	return !page->mapping && !z_erofs_is_shortlived_page(page);
}

static void z_erofs_decompressqueue_endio(struct bio *bio, int err)
{
	tagptr1_t t = tagptr_init(tagptr1_t, bio->bi_private);
	struct z_erofs_decompressqueue *q = tagptr_unfold_ptr(t);
	struct bio_vec *bvec;
	unsigned int i;

	bio_for_each_segment_all(bvec, bio, i) {
		struct page *page = bvec->bv_page;

		DBG_BUGON(PageUptodate(page));
		DBG_BUGON(z_erofs_page_is_invalidated(page));

		if (err)
			SetPageError(page);

		if (erofs_page_is_managed(EROFS_SB(q->sb), page)) {
			if (!err)
				SetPageUptodate(page);
			unlock_page(page);
		}
	}
	z_erofs_decompress_kickoff(q, tagptr_unfold_tags(t), -1);
	bio_put(bio);
}

static int z_erofs_decompress_pcluster(struct super_block *sb,
				       struct z_erofs_pcluster *pcl,
				       struct list_head *pagepool)
{
	struct erofs_sb_info *const sbi = EROFS_SB(sb);
	struct z_erofs_pagevec_ctor ctor;
	unsigned int i, inputsize, outputsize, llen, nr_pages, length;
	struct page *pages_onstack[Z_EROFS_VMAP_ONSTACK_PAGES];
	struct page **pages, **compressed_pages, *page;

	enum z_erofs_page_type page_type;
	bool overlapped, partial;
	struct z_erofs_collection *cl;
	struct z_erofs_deflate_ctx *deflate = NULL;
	struct xz_dec_microlzma *microlzma = NULL;
	struct z_erofs_zstd_ctx *zstd = NULL;
#ifdef CONFIG_EROFS_FS_MIXED_CODEC_IDENTITY_HELPER
	struct z_erofs_mixed_worker mixed_worker = {};
	bool mixed = erofs_mixed_config(sb) != NULL;
	int mixed_err = 0;
#endif
	int err;

	might_sleep();
	cl = z_erofs_primarycollection(pcl);
	DBG_BUGON(!READ_ONCE(cl->nr_pages));

	/* Acquire the private stream before either collection or pagemap lock. */
#ifdef CONFIG_EROFS_FS_MIXED_CODEC_IDENTITY_HELPER
	/*
	 * No admitted image owns a mixed config yet. The future physical
	 * pcluster owner must hold its workgroup through collection_put.
	 * A failed lease still follows the common collection cleanup.
	 */
	if (mixed)
		mixed_err = z_erofs_mixed_worker_get(sb, pcl->algorithmformat,
						     &mixed_worker);
	else
#endif
	if (pcl->algorithmformat == Z_EROFS_COMPRESSION_DEFLATE_RUNTIME)
		deflate = z_erofs_deflate_context_get();
	else if (pcl->algorithmformat == Z_EROFS_COMPRESSION_MICROLZMA_RUNTIME)
		microlzma = z_erofs_microlzma_context_get();
	else if (pcl->algorithmformat == Z_EROFS_COMPRESSION_ZSTD_RUNTIME)
		zstd = z_erofs_zstd_context_get();
	mutex_lock(&cl->lock);
	nr_pages = cl->nr_pages;
	/* All collected relative page indices were validated before attachment. */
	DBG_BUGON(nr_pages > Z_EROFS_VMAP_GLOBAL_PAGES);

	if (nr_pages <= Z_EROFS_VMAP_ONSTACK_PAGES) {
		pages = pages_onstack;
	} else if (nr_pages <= Z_EROFS_VMAP_GLOBAL_PAGES &&
		   mutex_trylock(&z_pagemap_global_lock)) {
		pages = z_pagemap_global;
	} else {
		/*
		 * Legacy profile: a fallible array, then the existing full
		 * global pagemap under its original lock.  No large NOFAIL.
		 */
		pages = kmalloc_array(nr_pages, sizeof(struct page *),
				      GFP_KERNEL | __GFP_NORETRY | __GFP_NOWARN);

		/* fallback to global pagemap for the lowmem scenario */
		if (!pages) {
			mutex_lock(&z_pagemap_global_lock);
			pages = z_pagemap_global;
		}
	}

	for (i = 0; i < nr_pages; ++i)
		pages[i] = NULL;

#ifdef CONFIG_EROFS_FS_MIXED_CODEC_IDENTITY_HELPER
	err = mixed_err;
#else
	err = 0;
#endif
	z_erofs_pagevec_ctor_init(&ctor, Z_EROFS_NR_INLINE_PAGEVECS,
				  cl->pagevec, 0);

	for (i = 0; i < cl->vcnt; ++i) {
		unsigned int pagenr;

		page = z_erofs_pagevec_dequeue(&ctor, &page_type);

		/* all pages in pagevec ought to be valid */
		DBG_BUGON(!page);
		DBG_BUGON(z_erofs_page_is_invalidated(page));

		if (z_erofs_put_shortlivedpage(pagepool, page))
			continue;

		if (page_type == Z_EROFS_VLE_PAGE_TYPE_HEAD)
			pagenr = 0;
		else
			pagenr = z_erofs_onlinepage_index(page);

		DBG_BUGON(pagenr >= nr_pages);

		/*
		 * currently EROFS doesn't support multiref(dedup),
		 * so here erroring out one multiref page.
		 */
		if (pages[pagenr]) {
			DBG_BUGON(1);
			SetPageError(pages[pagenr]);
			z_erofs_onlinepage_endio(pages[pagenr]);
			err = -EFSCORRUPTED;
		}
		pages[pagenr] = page;
	}
	z_erofs_pagevec_ctor_exit(&ctor, true);

	overlapped = false;
	compressed_pages = pcl->compressed_pages;
	if (pcl->metadata_input) {
		/* This page is neither managed-cache, online output nor short-lived. */
		if (!PageUptodate(compressed_pages[0]) ||
		    PageError(compressed_pages[0]))
			err = -EIO;
		goto decode_ready;
	}

	for (i = 0; i < pcl->pclusterpages; ++i) {
		unsigned int pagenr;

		page = compressed_pages[i];

		/* all compressed pages ought to be valid */
		DBG_BUGON(!page);
		DBG_BUGON(z_erofs_page_is_invalidated(page));

		if (!z_erofs_is_shortlived_page(page)) {
			if (erofs_page_is_managed(sbi, page)) {
				if (!PageUptodate(page))
					err = -EIO;
				continue;
			}

			/*
			 * only if non-head page can be selected
			 * for inplace decompression
			 */
			pagenr = z_erofs_onlinepage_index(page);

			DBG_BUGON(pagenr >= nr_pages);
			if (pages[pagenr]) {
				DBG_BUGON(1);
				SetPageError(pages[pagenr]);
				z_erofs_onlinepage_endio(pages[pagenr]);
				err = -EFSCORRUPTED;
			}
			pages[pagenr] = page;

			overlapped = true;
		}

		/* PG_error needs checking for all non-managed pages */
		if (PageError(page)) {
			DBG_BUGON(PageUptodate(page));
			err = -EIO;
		}
	}

decode_ready:
	if (err)
		goto out;

	/* Length and FULL describe the same observed collection state. */
	length = READ_ONCE(pcl->length);
	llen = length >> Z_EROFS_PCLUSTER_LENGTH_BIT;
	if (nr_pages << PAGE_SHIFT >= cl->pageofs + llen) {
		outputsize = llen;
		partial = !(length & Z_EROFS_PCLUSTER_FULL_LENGTH);
	} else {
		outputsize = (nr_pages << PAGE_SHIFT) - cl->pageofs;
		partial = true;
	}

	inputsize = pcl->metadata_input ? pcl->metadata_size :
		pcl->pclusterpages * PAGE_SIZE;
	{
		struct z_erofs_decompress_req rq = {
			.sb = sb,
			.in = compressed_pages,
			.out = pages,
			.pageofs_out = cl->pageofs,
			.pageofs_in = pcl->metadata_offset,
			.metadata_input = pcl->metadata_input,
			.inputsize = inputsize,
			.outputsize = outputsize,
			.alg = pcl->algorithmformat,
			.inplace_io = overlapped,
			.partial_decoding = partial,
		};
#ifdef CONFIG_EROFS_FS_MIXED_CODEC_IDENTITY_HELPER
		if (mixed)
			err = z_erofs_mixed_worker_decompress(&mixed_worker, &rq,
							       pagepool);
		else
#endif
			err = z_erofs_decompress(&rq, pagepool, deflate, microlzma, zstd);
	}

out:
#ifdef CONFIG_EROFS_FS_MIXED_CODEC_IDENTITY_HELPER
	/* Drop the typed lease before ending output pages or the workgroup. */
	if (mixed)
		z_erofs_mixed_worker_put(&mixed_worker);
	else
#endif
	{
		z_erofs_zstd_context_put(zstd);
		z_erofs_microlzma_context_put(microlzma);
		z_erofs_deflate_context_put(deflate);
	}
	/* Ordinary compressed pages are handled before ending output pages. */
	for (i = 0; !pcl->metadata_input && i < pcl->pclusterpages; ++i) {
		page = compressed_pages[i];

		if (erofs_page_is_managed(sbi, page))
			continue;

		/* recycle all individual short-lived pages */
		(void)z_erofs_put_shortlivedpage(pagepool, page);

		WRITE_ONCE(compressed_pages[i], NULL);
	}

	for (i = 0; i < nr_pages; ++i) {
		page = pages[i];
		if (!page)
			continue;

		DBG_BUGON(z_erofs_page_is_invalidated(page));

		/* recycle all individual short-lived pages */
		if (z_erofs_put_shortlivedpage(pagepool, page))
			continue;

		if (err)
			SetPageError(page);

		z_erofs_onlinepage_endio(page);
	}

	if (pages == z_pagemap_global)
		mutex_unlock(&z_pagemap_global_lock);
	else if (pages != pages_onstack)
		kvfree(pages);

	cl->nr_pages = 0;
	cl->vcnt = 0;

	/* all cl locks MUST be taken before the following line */
#ifdef CONFIG_EROFS_FS_LEGACY_DONTALLOC
	z_erofs_assert_reserves_empty(pcl);
#endif
	WRITE_ONCE(pcl->next, Z_EROFS_PCLUSTER_NIL);

	/* all cl locks SHOULD be released right now */
	mutex_unlock(&cl->lock);

	if (pcl->metadata_input) {
		/* Only this closed-chain owner held the metadata page and pcluster. */
		put_page(compressed_pages[0]);
		compressed_pages[0] = NULL;
		z_erofs_free_pcluster(pcl);
	} else if (pcl->private_physical) {
		/* The closed foreground chain alone owns this physical read. */
		z_erofs_free_pcluster(pcl);
	} else {
		z_erofs_collection_put(cl);
	}
	return err;
}

static void z_erofs_decompress_queue(const struct z_erofs_decompressqueue *io,
				     struct list_head *pagepool)
{
	z_erofs_next_pcluster_t owned = io->head;

	while (owned != Z_EROFS_PCLUSTER_TAIL_CLOSED) {
		struct z_erofs_pcluster *pcl;

		/* no possible that 'owned' equals Z_EROFS_WORK_TPTR_TAIL */
		DBG_BUGON(owned == Z_EROFS_PCLUSTER_TAIL);

		/* no possible that 'owned' equals NULL */
		DBG_BUGON(owned == Z_EROFS_PCLUSTER_NIL);

		pcl = container_of(owned, struct z_erofs_pcluster, next);
		owned = READ_ONCE(pcl->next);

		z_erofs_decompress_pcluster(io->sb, pcl, pagepool);
	}
}

static void z_erofs_decompressqueue_work(struct work_struct *work)
{
	struct z_erofs_decompressqueue *bgq =
		container_of(work, struct z_erofs_decompressqueue, u.work);
	LIST_HEAD(pagepool);

	DBG_BUGON(bgq->head == Z_EROFS_PCLUSTER_TAIL_CLOSED);
	z_erofs_decompress_queue(bgq, &pagepool);

	put_pages_list(&pagepool);
	kvfree(bgq);
}

static struct page *pickup_page_for_submission(struct z_erofs_pcluster *pcl,
					       unsigned int nr,
					       struct list_head *pagepool,
					       struct address_space *mc,
					       gfp_t gfp)
{
	const pgoff_t index = pcl->obj.index;
	bool tocache = false;

	struct address_space *mapping;
	struct page *oldpage, *page;

	compressed_page_t t;
	int justfound;

repeat:
	page = READ_ONCE(pcl->compressed_pages[nr]);
	oldpage = page;

	if (!page)
		goto out_allocpage;

	/*
	 * the cached page has not been allocated and
	 * an placeholder is out there, prepare it now.
	 */
	if (page == PAGE_UNALLOCATED) {
		tocache = true;
		goto out_allocpage;
	}

	/* process the target tagged pointer */
	t = tagptr_init(compressed_page_t, page);
	justfound = tagptr_unfold_tags(t);
	page = tagptr_unfold_ptr(t);

	/*
	 * preallocated cached pages, which is used to avoid direct reclaim
	 * otherwise, it will go inplace I/O path instead.
	 */
	if (page->private == Z_EROFS_PREALLOCATED_PAGE) {
		WRITE_ONCE(pcl->compressed_pages[nr], page);
		set_page_private(page, 0);
		tocache = true;
		goto out_tocache;
	}
	mapping = READ_ONCE(page->mapping);

	/*
	 * file-backed online pages in plcuster are all locked steady,
	 * therefore it is impossible for `mapping' to be NULL.
	 */
	if (mapping && mapping != mc)
		/* ought to be unmanaged pages */
		goto out;

	/* directly return for shortlived page as well */
	if (z_erofs_is_shortlived_page(page))
		goto out;

	lock_page(page);

	/* only true if page reclaim goes wrong, should never happen */
	DBG_BUGON(justfound && PagePrivate(page));

	/* the page is still in manage cache */
	if (page->mapping == mc) {
		WRITE_ONCE(pcl->compressed_pages[nr], page);

		ClearPageError(page);
		if (!PagePrivate(page)) {
			/*
			 * impossible to be !PagePrivate(page) for
			 * the current restriction as well if
			 * the page is already in compressed_pages[].
			 */
			DBG_BUGON(!justfound);

			justfound = 0;
			set_page_private(page, (unsigned long)pcl);
			SetPagePrivate(page);
		}

		/* no need to submit io if it is already up-to-date */
		if (PageUptodate(page)) {
			unlock_page(page);
			page = NULL;
		}
		goto out;
	}

	/*
	 * the managed page has been truncated, it's unsafe to
	 * reuse this one, let's allocate a new cache-managed page.
	 */
	DBG_BUGON(page->mapping);
	DBG_BUGON(!justfound);

	tocache = true;
	unlock_page(page);
	put_page(page);
out_allocpage:
#ifdef CONFIG_EROFS_FS_LEGACY_DONTALLOC
	/* The queue owner already holds a real page for this input slot. */
	page = READ_ONCE(z_erofs_reserves(pcl)[nr]);
	BUG_ON(!page); /* internal ownership invariant, not a format check */
#else
	page = erofs_allocpage(pagepool, gfp | __GFP_NOFAIL);
#endif
	if (oldpage != cmpxchg(&pcl->compressed_pages[nr], oldpage, page)) {
#ifndef CONFIG_EROFS_FS_LEGACY_DONTALLOC
		list_add(&page->lru, pagepool);
#endif
		cond_resched();
		goto repeat;
	}
#ifdef CONFIG_EROFS_FS_LEGACY_DONTALLOC
	/* The slot now owns the reserved page. No pagepool transfer on retry. */
	WRITE_ONCE(z_erofs_reserves(pcl)[nr], NULL);
#endif
out_tocache:
#ifdef CONFIG_EROFS_FS_LEGACY_DELAYED_CACHE
	/* 3.10 GFP_NOFS still permits direct reclaim. Cache is optional. */
	gfp = (gfp & ~__GFP_WAIT) | __GFP_NORETRY |
		__GFP_NOWARN | __GFP_NOMEMALLOC;
#endif
	if (!tocache || add_to_page_cache_lru(page, mc, index + nr, gfp)) {
		/* turn into temporary page if fails (1 ref) */
		set_page_private(page, Z_EROFS_SHORTLIVED_PAGE);
		goto out;
	}
	set_page_private(page, (unsigned long)pcl);
	SetPagePrivate(page);

out:	/* the only exit (for tracing and debugging) */
#ifdef CONFIG_EROFS_FS_LEGACY_DONTALLOC
	/* A valid existing input or cache hit made the reserve unnecessary. */
	{
		struct page *unused = READ_ONCE(z_erofs_reserves(pcl)[nr]);

		if (unused) {
			WRITE_ONCE(z_erofs_reserves(pcl)[nr], NULL);
			put_page(unused);
		}
	}
#endif
	return page;
}

static struct z_erofs_decompressqueue *
jobqueue_init(struct super_block *sb,
	      struct z_erofs_decompressqueue *fgq, bool *fg)
{
	struct z_erofs_decompressqueue *q;

	if (fg && !*fg) {
		/* The donor's kvzalloc uses slab only for sub-page objects. */
		BUILD_BUG_ON(sizeof(*q) > PAGE_SIZE);
		q = kzalloc(sizeof(*q), GFP_KERNEL | __GFP_NOWARN);
		if (!q) {
			*fg = true;
			goto fg_out;
		}
		INIT_WORK(&q->u.work, z_erofs_decompressqueue_work);
	} else {
fg_out:
		q = fgq;
		init_completion(&fgq->u.done);
		atomic_set(&fgq->pending_bios, 0);
	}
	q->sb = sb;
	q->head = Z_EROFS_PCLUSTER_TAIL_CLOSED;
	return q;
}

/* define decompression jobqueue types */
enum {
	JQ_BYPASS,
	JQ_SUBMIT,
	NR_JOBQUEUES,
};

static void *jobqueueset_init(struct super_block *sb,
			      struct z_erofs_decompressqueue *q[],
			      struct z_erofs_decompressqueue *fgq, bool *fg)
{
	/*
	 * if managed cache is enabled, bypass jobqueue is needed,
	 * no need to read from device for all pclusters in this queue.
	 */
	q[JQ_BYPASS] = jobqueue_init(sb, fgq + JQ_BYPASS, NULL);
	q[JQ_SUBMIT] = jobqueue_init(sb, fgq + JQ_SUBMIT, fg);

	return tagptr_cast_ptr(tagptr_fold(tagptr1_t, q[JQ_SUBMIT], *fg));
}

static void move_to_bypass_jobqueue(struct z_erofs_pcluster *pcl,
				    z_erofs_next_pcluster_t qtail[],
				    z_erofs_next_pcluster_t owned_head)
{
	z_erofs_next_pcluster_t *const submit_qtail = qtail[JQ_SUBMIT];
	z_erofs_next_pcluster_t *const bypass_qtail = qtail[JQ_BYPASS];

	DBG_BUGON(owned_head == Z_EROFS_PCLUSTER_TAIL_CLOSED);
	if (owned_head == Z_EROFS_PCLUSTER_TAIL)
		owned_head = Z_EROFS_PCLUSTER_TAIL_CLOSED;

	WRITE_ONCE(pcl->next, Z_EROFS_PCLUSTER_TAIL_CLOSED);

	WRITE_ONCE(*submit_qtail, owned_head);
	WRITE_ONCE(*bypass_qtail, &pcl->next);

	qtail[JQ_BYPASS] = &pcl->next;
}

static void z_erofs_submit_queue(struct super_block *sb,
				 struct z_erofs_decompress_frontend *f,
				 struct list_head *pagepool,
				 struct z_erofs_decompressqueue *fgq,
				 bool *force_fg)
{
	struct erofs_sb_info *const sbi = EROFS_SB(sb);
	z_erofs_next_pcluster_t qtail[NR_JOBQUEUES];
	struct z_erofs_decompressqueue *q[NR_JOBQUEUES];
	void *bi_private;
	z_erofs_next_pcluster_t owned_head = f->clt.owned_head;
	/* since bio will be NULL, no need to initialize last_index */
	pgoff_t last_index;
	unsigned int nr_bios = 0;
	struct bio *bio = NULL;

	bi_private = jobqueueset_init(sb, q, fgq, force_fg);
	qtail[JQ_BYPASS] = &q[JQ_BYPASS]->head;
	qtail[JQ_SUBMIT] = &q[JQ_SUBMIT]->head;

	/* by default, all need io submission */
	q[JQ_SUBMIT]->head = owned_head;

	do {
		struct z_erofs_pcluster *pcl;
		pgoff_t cur, end;
		unsigned int i = 0;
		bool bypass = true;

		/* no possible 'owned_head' equals the following */
		DBG_BUGON(owned_head == Z_EROFS_PCLUSTER_TAIL_CLOSED);
		DBG_BUGON(owned_head == Z_EROFS_PCLUSTER_NIL);

		pcl = container_of(owned_head, struct z_erofs_pcluster, next);

		cur = pcl->obj.index;
		end = cur + pcl->pclusterpages;

		/* close the main owned chain at first */
		owned_head = cmpxchg(&pcl->next, Z_EROFS_PCLUSTER_TAIL,
				     Z_EROFS_PCLUSTER_TAIL_CLOSED);
		if (pcl->metadata_input) {
			move_to_bypass_jobqueue(pcl, qtail, owned_head);
			continue;
		}

		do {
			struct page *page;

			page = pickup_page_for_submission(pcl, i++, pagepool,
							  MNGD_MAPPING(sbi),
							  GFP_NOFS);
			if (!page)
				continue;

			if (bio && cur != last_index + 1) {
submit_bio_retry:
				submit_bio(bio->bi_rw, bio);
				bio = NULL;
			}

			if (!bio) {
				bio = bio_alloc(GFP_NOIO, BIO_MAX_PAGES);

				bio->bi_end_io = z_erofs_decompressqueue_endio;
				bio->bi_bdev = sb->s_bdev;
				bio->bi_sector = (sector_t)cur <<
					LOG_SECTORS_PER_BLOCK;
				bio->bi_private = bi_private;
				bio->bi_rw = f->readahead ? READA : READ;
				++nr_bios;
			}

			if (bio_add_page(bio, page, PAGE_SIZE, 0) < PAGE_SIZE)
				goto submit_bio_retry;

			last_index = cur;
			bypass = false;
		} while (++cur < end);

		if (!bypass)
			qtail[JQ_SUBMIT] = &pcl->next;
		else
			move_to_bypass_jobqueue(pcl, qtail, owned_head);
	} while (owned_head != Z_EROFS_PCLUSTER_TAIL);

	if (bio)
		submit_bio(bio->bi_rw, bio);

	/*
	 * although background is preferred, no one is pending for submission.
	 * don't issue workqueue for decompression but drop it directly instead.
	 */
	if (!*force_fg && !nr_bios) {
		kvfree(q[JQ_SUBMIT]);
		return;
	}
	z_erofs_decompress_kickoff(q[JQ_SUBMIT], *force_fg, nr_bios);
}

static void z_erofs_runqueue(struct super_block *sb,
			     struct z_erofs_decompress_frontend *f,
			     struct list_head *pagepool, bool force_fg)
{
	struct z_erofs_decompressqueue io[NR_JOBQUEUES];

	if (f->clt.owned_head == Z_EROFS_PCLUSTER_TAIL)
		return;
#ifdef CONFIG_EROFS_FS_MIXED_CODEC_IDENTITY_HELPER
	/* Keep the mixed config and typed workspace within the foreground
	 * inode/read caller lifetime; no mixed decode from asynchronous endio.
	 */
	if (erofs_mixed_config(sb))
		force_fg = true;
#endif
	if (z_erofs_pure_stream_8k(EROFS_SB(sb)) ||
	    z_erofs_compressed_fragment(f->inode) ||
	    erofs_extent_dedupe(EROFS_SB(sb)))
		force_fg = true;
	z_erofs_submit_queue(sb, f, pagepool, io, &force_fg);

	/* handle bypass queue (no i/o pclusters) immediately */
	z_erofs_decompress_queue(&io[JQ_BYPASS], pagepool);

	if (!force_fg)
		return;

	/* wait until all bios are completed */
	wait_for_completion_io(&io[JQ_SUBMIT].u.done);

	/* handle synchronous decompress queue in the caller context */
	z_erofs_decompress_queue(&io[JQ_SUBMIT], pagepool);
}

static int z_erofs_readpage(struct file *file, struct page *page)
{
	struct inode *const inode = page->mapping->host;
	struct z_erofs_decompress_frontend f = DECOMPRESS_FRONTEND_INIT(inode);
	int err;
	LIST_HEAD(pagepool);

	trace_erofs_readpage(page, false);

	f.headoffset = (erofs_off_t)page->index << PAGE_SHIFT;

	err = z_erofs_do_read_page(&f, page, &pagepool);
	(void)z_erofs_collector_end(&f.clt);

	/* if some compressed cluster ready, need submit them anyway */
	z_erofs_runqueue(inode->i_sb, &f, &pagepool, true);

	if (err)
		erofs_err(inode->i_sb, "failed to read, err [%d]", err);

	if (f.map.mpage)
		put_page(f.map.mpage);

	/* clean up the remaining free pages */
	put_pages_list(&pagepool);
	return err;
}

static int z_erofs_readpages(struct file *filp, struct address_space *mapping,
			     struct list_head *pages, unsigned int nr_pages)
{
	struct inode *const inode = mapping->host;
	struct erofs_sb_info *const sbi = EROFS_I_SB(inode);

	bool sync = (sbi->readahead_sync_decompress &&
			nr_pages <= sbi->max_sync_decompress_pages);
	struct z_erofs_decompress_frontend f = DECOMPRESS_FRONTEND_INIT(inode);
	gfp_t gfp = mapping_gfp_mask(mapping) & GFP_KERNEL;
	struct page *head = NULL;
	LIST_HEAD(pagepool);

	trace_erofs_readpages(mapping->host, lru_to_page(pages),
			      nr_pages, false);

	f.readahead = true;
	f.headoffset = (erofs_off_t)lru_to_page(pages)->index << PAGE_SHIFT;

	for (; nr_pages; --nr_pages) {
		struct page *page = lru_to_page(pages);

		prefetchw(&page->flags);
		list_del(&page->lru);

		/*
		 * A pure asynchronous readahead is indicated if
		 * a PG_readahead marked page is hitted at first.
		 * Let's also do asynchronous decompression for this case.
		 */
		sync &= !(PageReadahead(page) && !head);

		if (add_to_page_cache_lru(page, mapping, page->index, gfp)) {
			list_add(&page->lru, &pagepool);
			continue;
		}

		set_page_private(page, (unsigned long)head);
		head = page;
	}

	while (head) {
		struct page *page = head;
		int err;

		/* traversal in reverse order */
		head = (void *)page_private(page);

		err = z_erofs_do_read_page(&f, page, &pagepool);
		if (err)
			erofs_err(inode->i_sb,
				  "readahead error at page %lu @ nid %llu",
				  page->index, EROFS_I(inode)->nid);
		put_page(page);
	}

	(void)z_erofs_collector_end(&f.clt);

	z_erofs_runqueue(inode->i_sb, &f, &pagepool, sync);

	if (f.map.mpage)
		put_page(f.map.mpage);

	/* clean up the remaining free pages */
	put_pages_list(&pagepool);
	return 0;
}

const struct address_space_operations z_erofs_aops = {
	.readpage = z_erofs_readpage,
	.readpages = z_erofs_readpages,
};
