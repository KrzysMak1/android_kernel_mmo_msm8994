// SPDX-License-Identifier: GPL-2.0
/*
 * Framework for DMA-BUF heap allocations.
 *
 * Copyright (C) 2011 Google, Inc.
 * Copyright (C) 2019 Linaro Ltd.
 *
 * Based on the permanent DMA-BUF heap interfaces from c02a81fba74f
 * and c7f59e3dd603. Use the actual 3.10 IDR with one registry mutex
 * and a common char device. This avoids passing a partially registered
 * heap or freeing an embedded cdev while open holds a reference.
 * Preserve the allocation-result publication ordering of 30d0aff2c65a.
 */

#include <linux/device.h>
#include <linux/dma-buf.h>
#include <linux/dma-heap.h>
#include <linux/err.h>
#include <linux/file.h>
#include <linux/fcntl.h>
#include <linux/fs.h>
#include <linux/idr.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#ifdef CONFIG_COMPAT
#include <linux/compat.h>
#endif
#include <uapi/linux/dma-heap.h>

#define DMA_HEAP_DEVNAME "dma_heap"
#define NUM_HEAP_MINORS 128

struct dma_heap {
	const char *name;
	const struct dma_heap_ops *ops;
	void *priv;
	dev_t heap_devt;
	struct device *heap_dev;
	struct list_head list;
};

static LIST_HEAD(heap_list);
static DEFINE_IDR(dma_heap_minors);
static DEFINE_MUTEX(dma_heap_lock);
static struct class *dma_heap_class;
static int dma_heap_major;

static int dma_heap_open(struct inode *inode, struct file *file)
{
	unsigned int minor = iminor(inode);
	struct dma_heap *heap;
	int ret = -ENODEV;

	mutex_lock(&dma_heap_lock);
	if (!dma_heap_class || dma_heap_major <= 0 ||
	    imajor(inode) != dma_heap_major || minor >= NUM_HEAP_MINORS)
		goto out;

	heap = idr_find(&dma_heap_minors, minor);
	if (!heap)
		goto out;

	/* Only completed, permanent registrations can be visible here. */
	ret = nonseekable_open(inode, file);
	if (!ret)
		file->private_data = heap;
out:
	mutex_unlock(&dma_heap_lock);
	return ret;
}

static long dma_heap_ioctl(struct file *file, unsigned int cmd,
			   unsigned long arg)
{
	struct dma_heap *heap = file->private_data;
	struct dma_heap_allocation_data data;
	void __user *user = (void __user *)arg;
	struct dma_buf *dmabuf;
	size_t len;
	int fd;

	/* The initial public ABI has one fixed-size native/compat command. */
	if (cmd != DMA_HEAP_IOCTL_ALLOC)
		return -ENOTTY;
	if (!heap)
		return -ENODEV;

	if (copy_from_user(&data, user, sizeof(data)))
		return -EFAULT;

	if (data.fd || (data.fd_flags & ~DMA_HEAP_VALID_FD_FLAGS) ||
	    data.heap_flags != 0)
		return -EINVAL;

	/* Reject overflow before narrowing len on native 32-bit kernels. */
	if (!data.len || data.len > SIZE_MAX - (PAGE_SIZE - 1))
		return -EINVAL;
	len = PAGE_ALIGN((size_t)data.len);
	if (!len)
		return -EINVAL;

	/* The permanent heap itself provides real backing allocation. */
	dmabuf = heap->ops->allocate(heap, len, data.fd_flags,
				     data.heap_flags);
	if (IS_ERR(dmabuf))
		return PTR_ERR(dmabuf);
	if (WARN_ON(!dmabuf))
		return -EIO;

	fd = get_unused_fd_flags(data.fd_flags);
	if (fd < 0) {
		dma_buf_put(dmabuf);
		return fd;
	}

	data.fd = fd;
	if (copy_to_user(user, &data, sizeof(data))) {
		put_unused_fd(fd);
		dma_buf_put(dmabuf);
		return -EFAULT;
	}

	/*
	 * Transfer the owned reference to the file table only after the
	 * last fallible operation. The reserved fd is not yet a file.
	 */
	fd_install(fd, dmabuf->file);
	return 0;
}

#ifdef CONFIG_COMPAT
static long dma_heap_compat_ioctl(struct file *file, unsigned int cmd,
				  unsigned long arg)
{
	return dma_heap_ioctl(file, cmd, (unsigned long)compat_ptr(arg));
}
#endif

static const struct file_operations dma_heap_fops = {
	.owner = THIS_MODULE,
	.open = dma_heap_open,
	.unlocked_ioctl = dma_heap_ioctl,
#ifdef CONFIG_COMPAT
	.compat_ioctl = dma_heap_compat_ioctl,
#endif
};

void *dma_heap_get_drvdata(struct dma_heap *heap)
{
	return heap->priv;
}

const char *dma_heap_get_name(struct dma_heap *heap)
{
	return heap->name;
}

struct device *dma_heap_get_dev(struct dma_heap *heap)
{
	return heap->heap_dev;
}

static bool dma_heap_name_valid(const char *name)
{
	const unsigned char *p;

	if (!name || !*name || !strcmp(name, ".") || !strcmp(name, ".."))
		return false;
	for (p = (const unsigned char *)name; *p; p++) {
		if (*p == '/' || *p == '!' || *p < ' ' || *p == 0x7f)
			return false;
	}
	return true;
}

struct dma_heap *dma_heap_add(const struct dma_heap_export_info *exp_info)
{
	struct dma_heap *heap, *h;
	int minor, ret;

	if (!exp_info || !dma_heap_name_valid(exp_info->name) ||
	    !exp_info->ops || !exp_info->ops->allocate)
		return ERR_PTR(-EINVAL);

	heap = kzalloc(sizeof(*heap), GFP_KERNEL);
	if (!heap)
		return ERR_PTR(-ENOMEM);

	heap->name = kstrdup(exp_info->name, GFP_KERNEL);
	if (!heap->name) {
		kfree(heap);
		return ERR_PTR(-ENOMEM);
	}
	heap->ops = exp_info->ops;
	heap->priv = exp_info->priv;

	/*
	 * Serialize duplicate detection, minor allocation and node
	 * creation with open. An unsuccessful registration cannot leave
	 * a heap pointer accessible to an opener.
	 */
	mutex_lock(&dma_heap_lock);
	if (!dma_heap_class || dma_heap_major <= 0) {
		ret = -ENODEV;
		goto err_unlock;
	}
	list_for_each_entry(h, &heap_list, list) {
		if (!strcmp(h->name, heap->name)) {
			ret = -EINVAL;
			goto err_unlock;
		}
	}

	minor = idr_alloc(&dma_heap_minors, heap, 0, NUM_HEAP_MINORS,
			  GFP_KERNEL);
	if (minor < 0) {
		ret = minor;
		goto err_unlock;
	}

	heap->heap_devt = MKDEV(dma_heap_major, minor);
	heap->heap_dev = device_create(dma_heap_class, NULL,
				       heap->heap_devt, NULL, "%s",
				       heap->name);
	if (IS_ERR(heap->heap_dev)) {
		ret = PTR_ERR(heap->heap_dev);
		idr_remove(&dma_heap_minors, minor);
		goto err_unlock;
	}

	list_add_tail(&heap->list, &heap_list);
	mutex_unlock(&dma_heap_lock);
	return heap;

err_unlock:
	mutex_unlock(&dma_heap_lock);
	kfree(heap->name);
	kfree(heap);
	return ERR_PTR(ret);
}

static char *dma_heap_devnode(struct device *dev, umode_t *mode)
{
	return kasprintf(GFP_KERNEL, "dma_heap/%s", dev_name(dev));
}

static int __init dma_heap_init(void)
{
	int ret;

	mutex_lock(&dma_heap_lock);
	dma_heap_class = class_create(THIS_MODULE, DMA_HEAP_DEVNAME);
	if (IS_ERR(dma_heap_class)) {
		ret = PTR_ERR(dma_heap_class);
		dma_heap_class = NULL;
		goto out;
	}
	dma_heap_class->devnode = dma_heap_devnode;

	/*
	 * Old char core owns this common cdev and its kobject references
	 * for the whole minor range. Individual heaps are permanent.
	 */
	ret = __register_chrdev(0, 0, NUM_HEAP_MINORS,
			       DMA_HEAP_DEVNAME, &dma_heap_fops);
	if (ret < 0) {
		class_destroy(dma_heap_class);
		dma_heap_class = NULL;
		goto out;
	}

	dma_heap_major = ret;
	ret = 0;
out:
	mutex_unlock(&dma_heap_lock);
	return ret;
}
subsys_initcall(dma_heap_init);
