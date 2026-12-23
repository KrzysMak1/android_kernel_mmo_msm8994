/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Ordinary page-backed system DMA-BUF heap.
 * Copyright (C) 2011 Google, Inc.
 * Copyright (C) 2019, 2020 Linaro Ltd.
 *
 * Adapted from the Linux v5.15 system heap and v5.6 order-0/fault mapping
 * implementation to the actual 3.10 DMA and DMA-BUF APIs. This is not a
 * physically contiguous heap and does not masquerade as an ION exporter.
 */
#include <linux/device.h>
#include <linux/dma-buf.h>
#include <linux/dma-heap.h>
#include <linux/dma-mapping.h>
#include <linux/highmem.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/scatterlist.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>

struct system_heap_buffer {
	unsigned long len;
	unsigned long npages;
	struct page **pages;
	/*
	 * Serializes live attachment DMA state, cache sync and the vmap
	 * alias. Importers must still hold the DMA-BUF reference and
	 * serialize detach against use of that attachment itself.
	 */
	struct mutex lock;
	struct list_head attachments;
	void *vaddr;
};

struct system_heap_attachment {
	struct device *dev;
	struct sg_table table;
	struct list_head list;
	unsigned int map_refs;
	enum dma_data_direction direction;
};

static bool system_heap_valid_dir(enum dma_data_direction direction)
{
	return direction == DMA_BIDIRECTIONAL || direction == DMA_TO_DEVICE ||
		direction == DMA_FROM_DEVICE;
}

static int system_heap_attach(struct dma_buf *dmabuf, struct device *dev,
			      struct dma_buf_attachment *attachment)
{
	struct system_heap_buffer *buffer = dmabuf->priv;
	struct system_heap_attachment *a;
	struct scatterlist *sg;
	int i, ret = -ENODEV;

	/*
	 * This exporter performs real streaming DMA mappings. A class
	 * device without a configured mask cannot satisfy that contract.
	 * A nonzero mask is necessary, not a guarantee of a direct map.
	 */
	if (!dev || !is_device_dma_capable(dev))
		return -ENODEV;

	a = kzalloc(sizeof(*a), GFP_KERNEL);
	if (!a)
		return -ENOMEM;

	a->dev = get_device(dev);
	if (!a->dev)
		goto err_attachment;
	ret = sg_alloc_table(&a->table, buffer->npages, GFP_KERNEL);
	if (ret)
		goto err_device;
	for_each_sg(a->table.sgl, sg, a->table.orig_nents, i)
		sg_set_page(sg, buffer->pages[i], PAGE_SIZE, 0);
	a->direction = DMA_NONE;

	mutex_lock(&buffer->lock);
	list_add_tail(&a->list, &buffer->attachments);
	attachment->priv = a;
	mutex_unlock(&buffer->lock);
	return 0;

err_device:
	/* sg_alloc_table() already freed any partial table on failure. */
	put_device(a->dev);
err_attachment:
	kfree(a);
	return ret;
}

/* The DMA API takes original entries and the direction used for the map. */
static void system_heap_unmap_locked(struct system_heap_attachment *a)
{
	dma_unmap_sg(a->dev, a->table.sgl, a->table.orig_nents,
		     a->direction);
	a->table.nents = a->table.orig_nents;
	a->map_refs = 0;
	a->direction = DMA_NONE;
}

static void system_heap_detach(struct dma_buf *dmabuf,
			       struct dma_buf_attachment *attachment)
{
	struct system_heap_buffer *buffer = dmabuf->priv;
	struct system_heap_attachment *a = attachment->priv;

	mutex_lock(&buffer->lock);
	list_del(&a->list);
	/* Detach requires a quiesced importer, even if it leaked map refs. */
	if (WARN_ON(a->map_refs))
		system_heap_unmap_locked(a);
	attachment->priv = NULL;
	mutex_unlock(&buffer->lock);

	sg_free_table(&a->table);
	put_device(a->dev);
	kfree(a);
}

static struct sg_table *system_heap_map_dma_buf(
		struct dma_buf_attachment *attachment,
		enum dma_data_direction direction)
{
	struct system_heap_buffer *buffer = attachment->dmabuf->priv;
	struct system_heap_attachment *a = attachment->priv;
	struct sg_table *result;
	struct scatterlist *sg;
	int i, mapped;

	if (!a || !system_heap_valid_dir(direction))
		return ERR_PTR(-EINVAL);

	mutex_lock(&buffer->lock);
	result = &a->table;
	if (a->map_refs) {
		if (a->direction != direction) {
			result = ERR_PTR(-EBUSY);
			goto out;
		}
		if (a->map_refs == UINT_MAX) {
			result = ERR_PTR(-EOVERFLOW);
			goto out;
		}
		a->map_refs++;
		goto out;
	}

	/*
	 * On this kernel's old IOMMU backend, unmap can leave the prior
	 * DMA output addresses in the table, and the next map consumes
	 * nonzero addresses as physical input. Restore our own unmapped
	 * page-backed table's initial state before a new map. Never clear
	 * sg_dma_len() when it aliases the original entry length.
	 */
	for_each_sg(a->table.sgl, sg, a->table.orig_nents, i) {
		sg_dma_address(sg) = 0;
#ifdef CONFIG_NEED_SG_DMA_LENGTH
		sg_dma_len(sg) = 0;
#endif
	}

	mapped = dma_map_sg(a->dev, a->table.sgl, a->table.orig_nents,
			    direction);
	if (!mapped) {
		result = ERR_PTR(-ENOMEM);
		goto out;
	}
	if (WARN_ON(mapped < 0)) {
		result = ERR_PTR(-EIO);
		goto out;
	}
	if (WARN_ON(mapped > a->table.orig_nents)) {
		dma_unmap_sg(a->dev, a->table.sgl, a->table.orig_nents,
			     direction);
		result = ERR_PTR(-EIO);
		goto out;
	}

	/* Importers traverse the DMA-mapped entries, not the original count. */
	a->table.nents = mapped;
	a->direction = direction;
	a->map_refs = 1;
out:
	mutex_unlock(&buffer->lock);
	return result;
}

static void system_heap_unmap_dma_buf(struct dma_buf_attachment *attachment,
				      struct sg_table *table,
				      enum dma_data_direction direction)
{
	struct system_heap_buffer *buffer = attachment->dmabuf->priv;
	struct system_heap_attachment *a = attachment->priv;

	mutex_lock(&buffer->lock);
	if (WARN_ON(!a || table != &a->table || !a->map_refs ||
		    a->direction != direction))
		goto out;
	if (--a->map_refs == 0)
		system_heap_unmap_locked(a);
out:
	mutex_unlock(&buffer->lock);
}

/*
 * An importer must coordinate its accesses with CPU users. Keep each cache
 * transition atomic with respect to the attachment map state; do not hold
 * the mutex across the user access. Validate every direction before the
 * first cache effect, since the legacy DMA API requires the mapped direction.
 */
static int system_heap_sync(struct dma_buf *dmabuf,
			    enum dma_data_direction direction, bool begin)
{
	struct system_heap_buffer *buffer = dmabuf->priv;
	struct system_heap_attachment *a;
	int ret = 0;

	if (!system_heap_valid_dir(direction))
		return -EINVAL;

	mutex_lock(&buffer->lock);
	list_for_each_entry(a, &buffer->attachments, list) {
		if (a->map_refs && a->direction != direction &&
		    a->direction != DMA_BIDIRECTIONAL) {
			ret = -EINVAL;
			goto out;
		}
	}

	if (buffer->vaddr) {
		if (begin)
			invalidate_kernel_vmap_range(buffer->vaddr, buffer->len);
		else
			flush_kernel_vmap_range(buffer->vaddr, buffer->len);
	}
	list_for_each_entry(a, &buffer->attachments, list) {
		if (!a->map_refs)
			continue;
		if (begin)
			dma_sync_sg_for_cpu(a->dev, a->table.sgl,
					    a->table.orig_nents, a->direction);
		else
			dma_sync_sg_for_device(a->dev, a->table.sgl,
					       a->table.orig_nents, a->direction);
	}
out:
	mutex_unlock(&buffer->lock);
	return ret;
}

static int system_heap_begin_cpu_access(struct dma_buf *dmabuf,
					enum dma_data_direction direction)
{
	return system_heap_sync(dmabuf, direction, true);
}

static int system_heap_end_cpu_access(struct dma_buf *dmabuf,
				      enum dma_data_direction direction)
{
	return system_heap_sync(dmabuf, direction, false);
}

static const struct dma_buf_full_sync_ops system_heap_sync_ops = {
	.begin = system_heap_begin_cpu_access,
	.end = system_heap_end_cpu_access,
};

/* The old range API's void END cannot report a direction conflict. */
static int system_heap_legacy_begin(struct dma_buf *dmabuf, size_t start,
				    size_t len, enum dma_data_direction direction)
{
	return -EOPNOTSUPP;
}

static void *system_heap_kmap(struct dma_buf *dmabuf, unsigned long page_num)
{
	struct system_heap_buffer *buffer = dmabuf->priv;

	if (page_num >= buffer->npages)
		return NULL;
	return kmap(buffer->pages[page_num]);
}

static void system_heap_kunmap(struct dma_buf *dmabuf, unsigned long page_num,
			       void *addr)
{
	struct system_heap_buffer *buffer = dmabuf->priv;

	if (WARN_ON(page_num >= buffer->npages))
		return;
	kunmap(buffer->pages[page_num]);
}

static void *system_heap_kmap_atomic(struct dma_buf *dmabuf,
				     unsigned long page_num)
{
	struct system_heap_buffer *buffer = dmabuf->priv;

	if (page_num >= buffer->npages)
		return NULL;
	return kmap_atomic(buffer->pages[page_num]);
}

static void system_heap_kunmap_atomic(struct dma_buf *dmabuf,
				      unsigned long page_num, void *addr)
{
	struct system_heap_buffer *buffer = dmabuf->priv;

	if (WARN_ON(page_num >= buffer->npages || !addr))
		return;
	kunmap_atomic(addr);
}

static void *system_heap_vmap(struct dma_buf *dmabuf)
{
	struct system_heap_buffer *buffer = dmabuf->priv;
	void *addr = NULL;

	/* The core already serializes and counts the first/last vmap users. */
	mutex_lock(&buffer->lock);
	if (WARN_ON(buffer->vaddr))
		goto out;
	addr = vmap(buffer->pages, buffer->npages, VM_MAP, PAGE_KERNEL);
	buffer->vaddr = addr;
out:
	mutex_unlock(&buffer->lock);
	return addr;
}

static void system_heap_vunmap(struct dma_buf *dmabuf, void *addr)
{
	struct system_heap_buffer *buffer = dmabuf->priv;

	mutex_lock(&buffer->lock);
	if (WARN_ON(!addr || buffer->vaddr != addr))
		goto out;
	vunmap(addr);
	buffer->vaddr = NULL;
out:
	mutex_unlock(&buffer->lock);
}

static int system_heap_fault(struct vm_area_struct *vma, struct vm_fault *vmf)
{
	struct system_heap_buffer *buffer = vma->vm_private_data;

	if (!buffer || vmf->pgoff >= buffer->npages)
		return VM_FAULT_SIGBUS;
	vmf->page = buffer->pages[vmf->pgoff];
	get_page(vmf->page);
	return 0;
}

static const struct vm_operations_struct system_heap_vm_ops = {
	.fault = system_heap_fault,
};

static int system_heap_mmap(struct dma_buf *dmabuf, struct vm_area_struct *vma)
{
	struct system_heap_buffer *buffer = dmabuf->priv;
	unsigned long npages;

	/* VM_MAYSHARE also permits a read-only shared file mapping. */
	if (!(vma->vm_flags & (VM_SHARED | VM_MAYSHARE)) ||
	    (vma->vm_flags & (VM_PFNMAP | VM_MIXEDMAP | VM_IO)) ||
	    vma->vm_end <= vma->vm_start ||
	    !IS_ALIGNED(vma->vm_end - vma->vm_start, PAGE_SIZE))
		return -EINVAL;
	npages = (vma->vm_end - vma->vm_start) >> PAGE_SHIFT;
	if (vma->vm_pgoff >= buffer->npages ||
	    npages > buffer->npages - vma->vm_pgoff)
		return -EINVAL;

	/* No partial PTE insertion; the file keeps backing alive for faults. */
	vma->vm_flags |= VM_DONTEXPAND | VM_DONTDUMP;
	vma->vm_ops = &system_heap_vm_ops;
	vma->vm_private_data = buffer;
	return 0;
}

static void system_heap_free(struct system_heap_buffer *buffer)
{
	while (buffer->npages)
		__free_page(buffer->pages[--buffer->npages]);
	vfree(buffer->pages);
	kfree(buffer);
}

static void system_heap_release(struct dma_buf *dmabuf)
{
	struct system_heap_buffer *buffer = dmabuf->priv;

	mutex_lock(&buffer->lock);
	/*
	 * Violated importer reference contract: do not infer that a live
	 * mapping has quiesced or free backing under a potentially active
	 * device. Retain the backing and attachment metadata in this case.
	 * This leak does NOT restore a dangling DMA-BUF or importer reference.
	 */
	if (WARN_ON(!list_empty(&buffer->attachments) || buffer->vaddr ||
		    dmabuf->vmapping_counter || dmabuf->vmap_ptr)) {
		mutex_unlock(&buffer->lock);
		return;
	}
	mutex_unlock(&buffer->lock);
	system_heap_free(buffer);
}

static const struct dma_buf_ops system_heap_buf_ops = {
	.attach = system_heap_attach,
	.detach = system_heap_detach,
	.map_dma_buf = system_heap_map_dma_buf,
	.unmap_dma_buf = system_heap_unmap_dma_buf,
	.release = system_heap_release,
	.begin_cpu_access = system_heap_legacy_begin,
	.kmap = system_heap_kmap,
	.kunmap = system_heap_kunmap,
	.kmap_atomic = system_heap_kmap_atomic,
	.kunmap_atomic = system_heap_kunmap_atomic,
	.mmap = system_heap_mmap,
	.vmap = system_heap_vmap,
	.vunmap = system_heap_vunmap,
};

static struct dma_buf *system_heap_allocate(struct dma_heap *heap,
					    unsigned long len,
					    unsigned long fd_flags,
					    unsigned long heap_flags)
{
	DEFINE_DMA_BUF_EXPORT_INFO(exp_info);
	struct system_heap_buffer *buffer;
	struct dma_buf *dmabuf;
	struct page *page;
	unsigned long npages;
	int ret;

	/* Old vmap cache helpers take int lengths. No claim of availability. */
	if (!len || !IS_ALIGNED(len, PAGE_SIZE) || len > INT_MAX || heap_flags)
		return ERR_PTR(-EINVAL);
	npages = len >> PAGE_SHIFT;
	if (npages > totalram_pages || npages > SIZE_MAX / sizeof(*buffer->pages))
		return ERR_PTR(-EINVAL);

	buffer = kzalloc(sizeof(*buffer), GFP_KERNEL);
	if (!buffer)
		return ERR_PTR(-ENOMEM);
	buffer->pages = vzalloc(npages * sizeof(*buffer->pages));
	if (!buffer->pages)
		goto err_buffer;
	buffer->len = len;
	mutex_init(&buffer->lock);
	INIT_LIST_HEAD(&buffer->attachments);

	while (buffer->npages < npages) {
		if (fatal_signal_pending(current)) {
			ret = -EINTR;
			goto err_pages;
		}
		page = alloc_page(GFP_HIGHUSER | __GFP_ZERO);
		if (!page) {
			ret = -ENOMEM;
			goto err_pages;
		}
		buffer->pages[buffer->npages++] = page;
	}

	exp_info.exp_name = dma_heap_get_name(heap);
	exp_info.ops = &system_heap_buf_ops;
	exp_info.size = len;
	exp_info.flags = fd_flags;
	exp_info.priv = buffer;
	exp_info.full_sync_ops = &system_heap_sync_ops;
	dmabuf = dma_buf_export_with_info(&exp_info);
	if (IS_ERR(dmabuf)) {
		ret = PTR_ERR(dmabuf);
		goto err_pages;
	}
	return dmabuf;

err_pages:
	system_heap_free(buffer);
	return ERR_PTR(ret);
err_buffer:
	kfree(buffer);
	return ERR_PTR(-ENOMEM);
}

static const struct dma_heap_ops system_heap_ops = {
	.allocate = system_heap_allocate,
};

static int __init system_heap_init(void)
{
	const struct dma_heap_export_info exp_info = {
		.name = "system",
		.ops = &system_heap_ops,
	};
	struct dma_heap *heap;

	heap = dma_heap_add(&exp_info);
	if (IS_ERR(heap))
		return PTR_ERR(heap);
	return 0;
}
device_initcall(system_heap_init);
