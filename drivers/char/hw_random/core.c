/*
        Added support for the AMD Geode LX RNG
	(c) Copyright 2004-2005 Advanced Micro Devices, Inc.

	derived from

 	Hardware driver for the Intel/AMD/VIA Random Number Generators (RNG)
	(c) Copyright 2003 Red Hat Inc <jgarzik@redhat.com>

 	derived from

        Hardware driver for the AMD 768 Random Number Generator (RNG)
        (c) Copyright 2001 Red Hat Inc <alan@redhat.com>

 	derived from

	Hardware driver for Intel i810 Random Number Generator (RNG)
	Copyright 2000,2001 Jeff Garzik <jgarzik@pobox.com>
	Copyright 2000,2001 Philipp Rumpf <prumpf@mandrakesoft.com>

	Added generic RNG API
	Copyright 2006 Michael Buesch <m@bues.ch>
	Copyright 2005 (c) MontaVista Software, Inc.

	Please read Documentation/hw_random.txt for details on use.

	----------------------------------------------------------
	This software may be used and distributed according to the terms
        of the GNU General Public License, incorporated herein by reference.

 */


#include <linux/device.h>
#include <linux/hw_random.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/sched.h>
#include <linux/init.h>
#include <linux/miscdevice.h>
#include <linux/kthread.h>
#include <linux/delay.h>
#include <linux/slab.h>
#include <asm/uaccess.h>


#define RNG_MODULE_NAME		"hw_random"
#define PFX			RNG_MODULE_NAME ": "
#define RNG_MISCDEV_MINOR	183 /* official */


static struct hwrng *current_rng;
static struct task_struct *hwrng_fill;
static LIST_HEAD(rng_list);
/* Control paths take lifecycle then rng_mutex. Readers and the worker
 * never take lifecycle. Never nest reading_mutex with rng_mutex.
 */
static DEFINE_MUTEX(lifecycle);
static DEFINE_MUTEX(rng_mutex);
static DEFINE_MUTEX(reading_mutex);
static DECLARE_WAIT_QUEUE_HEAD(provider_wait);
static bool core_ready;
static u64 selection;
static u64 buffer_selection;
static int data_avail;
static u8 *rng_buffer, *rng_fillbuf;
static unsigned short current_quality = 700; /* an arbitrary 70% */

module_param(current_quality, ushort, 0644);
MODULE_PARM_DESC(current_quality,
		 "current hwrng entropy estimation per mill");

static void start_khwrngd(void);

static size_t rng_buffer_size(void)
{
	return SMP_CACHE_BYTES < 32 ? 32 : SMP_CACHE_BYTES;
}

/* All generation changes and final cleanup run under rng_mutex. */
static void release_provider(struct kref *ref)
{
	struct hwrng *rng = container_of(ref, struct hwrng, refs);

	if (rng->cleanup)
		rng->cleanup(rng);
	complete(&rng->idle);
}

static void put_provider(struct hwrng *rng)
{
	mutex_lock(&rng_mutex);
	kref_put(&rng->refs, release_provider);
	mutex_unlock(&rng_mutex);
}

static struct hwrng *get_provider(u64 *generation)
{
	struct hwrng *rng;

	if (mutex_lock_interruptible(&rng_mutex))
		return ERR_PTR(-ERESTARTSYS);
	rng = current_rng;
	if (rng) {
		kref_get(&rng->refs);
		if (generation)
			*generation = selection;
	}
	mutex_unlock(&rng_mutex);
	return rng;
}

/* Caller holds both control locks. A failed explicit switch keeps old. */
static int select_provider(struct hwrng *rng)
{
	struct hwrng *old = current_rng;
	int err;

	if (old == rng)
		return 0;
	if (rng && !kref_get_unless_zero(&rng->refs)) {
		if (rng->init) {
			err = rng->init(rng);
			if (err)
				return err;
		}
		reinit_completion(&rng->idle);
		kref_init(&rng->refs);
	}
	++selection;
	ACCESS_ONCE(current_rng) = rng;
	if (old)
		kref_put(&old->refs, release_provider);
	return 0;
}

static int rng_dev_open(struct inode *inode, struct file *filp)
{
	/* enforce read-only access to this chrdev */
	if ((filp->f_mode & FMODE_READ) == 0)
		return -EINVAL;
	if (filp->f_mode & FMODE_WRITE)
		return -EINVAL;
	/* The permanent misc node is not evidence of a live provider. */
	if (!ACCESS_ONCE(current_rng))
		return -ENODEV;
	return 0;
}

static inline int rng_get_data(struct hwrng *rng, u8 *buffer, size_t size,
			int wait) {
	int present;

	if (rng->read)
		return rng->read(rng, (void *)buffer, size, wait);

	if (rng->data_present)
		present = rng->data_present(rng, wait);
	else
		present = 1;

	if (present)
		return rng->data_read(rng, (u32 *)buffer);

	return 0;
}

static ssize_t rng_dev_read(struct file *filp, char __user *buf,
			    size_t size, loff_t *offp)
{
	u8 tmp[SMP_CACHE_BYTES < 32 ? 32 : SMP_CACHE_BYTES];
	ssize_t ret = 0;
	int err = 0;

	while (size) {
		u64 generation;
		struct hwrng *rng = get_provider(&generation);
		int len = 0;

		if (IS_ERR_OR_NULL(rng)) {
			err = rng ? PTR_ERR(rng) : -ENODEV;
			break;
		}
		if (mutex_lock_interruptible(&reading_mutex)) {
			put_provider(rng);
			err = -ERESTARTSYS;
			break;
		}
		if (generation != buffer_selection) {
			buffer_selection = generation;
			data_avail = 0;
		}
		if (!data_avail) {
			int n = rng_get_data(rng, rng_buffer, rng_buffer_size(),
					     !(filp->f_flags & O_NONBLOCK));

			if (n < 0)
				err = n;
			else if (n > sizeof(tmp))
				err = -EIO;
			else if (!n && (filp->f_flags & O_NONBLOCK))
				err = -EAGAIN;
			else
				data_avail = n;
		}
		if (data_avail) {
			len = min_t(size_t, data_avail, size);
			data_avail -= len;
			memcpy(tmp, rng_buffer + data_avail, len);
		}
		mutex_unlock(&reading_mutex);
		put_provider(rng);
		if (err)
			break;
		if (len && copy_to_user(buf + ret, tmp, len)) {
			err = -EFAULT;
			break;
		}
		size -= len;
		ret += len;
		if (need_resched())
			schedule_timeout_interruptible(1);
		if (signal_pending(current)) {
			err = -ERESTARTSYS;
			break;
		}
	}
	memzero_explicit(tmp, sizeof(tmp));
	return ret ? : err;
}

static const struct file_operations rng_chrdev_ops = {
	.owner		= THIS_MODULE,
	.open		= rng_dev_open,
	.read		= rng_dev_read,
	.llseek		= noop_llseek,
};

static struct miscdevice rng_miscdev = {
	.minor		= RNG_MISCDEV_MINOR,
	.name		= RNG_MODULE_NAME,
	.nodename	= "hwrng",
	.fops		= &rng_chrdev_ops,
};


static ssize_t hwrng_attr_current_store(struct device *dev,
					struct device_attribute *attr,
					const char *buf, size_t len)
{
	int err;
	struct hwrng *rng;
	bool changed = false;

	if (mutex_lock_interruptible(&lifecycle))
		return -ERESTARTSYS;
	mutex_lock(&rng_mutex);
	err = -ENODEV;
	list_for_each_entry(rng, &rng_list, list) {
		if (!strcmp(rng->name, buf)) {
			changed = rng != current_rng;
			err = select_provider(rng);
			break;
		}
	}
	mutex_unlock(&rng_mutex);
	if (!err && changed)
		start_khwrngd();
	mutex_unlock(&lifecycle);
	return err ? : len;
}

static ssize_t hwrng_attr_current_show(struct device *dev,
				       struct device_attribute *attr,
				       char *buf)
{
	int err;
	ssize_t ret;
	const char *name = "none";

	err = mutex_lock_interruptible(&rng_mutex);
	if (err)
		return -ERESTARTSYS;
	if (current_rng)
		name = current_rng->name;
	ret = snprintf(buf, PAGE_SIZE, "%s\n", name);
	mutex_unlock(&rng_mutex);

	return ret;
}

static ssize_t hwrng_attr_available_show(struct device *dev,
					 struct device_attribute *attr,
					 char *buf)
{
	int err;
	ssize_t ret = 0;
	struct hwrng *rng;

	err = mutex_lock_interruptible(&rng_mutex);
	if (err)
		return -ERESTARTSYS;
	buf[0] = '\0';
	list_for_each_entry(rng, &rng_list, list) {
		strncat(buf, rng->name, PAGE_SIZE - ret - 1);
		ret += strlen(rng->name);
		strncat(buf, " ", PAGE_SIZE - ret - 1);
		ret++;
	}
	strncat(buf, "\n", PAGE_SIZE - ret - 1);
	ret++;
	mutex_unlock(&rng_mutex);

	return ret;
}

static DEVICE_ATTR(rng_current, S_IRUGO | S_IWUSR,
		   hwrng_attr_current_show,
		   hwrng_attr_current_store);
static DEVICE_ATTR(rng_available, S_IRUGO,
		   hwrng_attr_available_show,
		   NULL);


static void unregister_miscdev(void)
{
	device_remove_file(rng_miscdev.this_device, &dev_attr_rng_available);
	device_remove_file(rng_miscdev.this_device, &dev_attr_rng_current);
	misc_deregister(&rng_miscdev);
}

static int register_miscdev(void)
{
	int err;

	err = misc_register(&rng_miscdev);
	if (err)
		goto out;
	err = device_create_file(rng_miscdev.this_device,
				 &dev_attr_rng_current);
	if (err)
		goto err_misc_dereg;
	err = device_create_file(rng_miscdev.this_device,
				 &dev_attr_rng_available);
	if (err)
		goto err_remove_current;
out:
	return err;

err_remove_current:
	device_remove_file(rng_miscdev.this_device, &dev_attr_rng_current);
err_misc_dereg:
	misc_deregister(&rng_miscdev);
	goto out;
}

static int hwrng_fillfn(void *unused)
{
	while (!kthread_should_stop()) {
		struct hwrng *rng;
		long rc;

		wait_event_interruptible(provider_wait,
				kthread_should_stop() || ACCESS_ONCE(current_rng));
		if (kthread_should_stop())
			break;
		rng = get_provider(NULL);
		if (IS_ERR_OR_NULL(rng))
			continue;
		mutex_lock(&reading_mutex);
		rc = rng_get_data(rng, rng_fillbuf, rng_buffer_size(), 1);
		mutex_unlock(&reading_mutex);
		put_provider(rng);
		if (rc <= 0 || rc > rng_buffer_size()) {
			pr_warn("hwrng: no data available\n");
			wait_event_interruptible_timeout(provider_wait,
				kthread_should_stop() || !ACCESS_ONCE(current_rng),
				10 * HZ);
			continue;
		}
		/* Sole fill buffer writer. No provider or mutex held here. */
		add_hwgenerator_randomness((void *)rng_fillbuf, rc,
					   rc * current_quality * 8 >> 10);
	}
	return 0;
}

/* lifecycle stabilizes current_rng and owns the only task pointer. */
static void start_khwrngd(void)
{
	if (!current_rng)
		return;
	wake_up_all(&provider_wait);
	if (!current_quality || hwrng_fill)
		return;
	hwrng_fill = kthread_run(hwrng_fillfn, NULL, "hwrng");
	if (IS_ERR(hwrng_fill)) {
		pr_err("hwrng_fill thread creation failed");
		hwrng_fill = NULL;
	}
}

static void stop_khwrngd(void)
{
	struct task_struct *task = hwrng_fill;

	hwrng_fill = NULL;
	if (task)
		kthread_stop(task);
}

int hwrng_register(struct hwrng *rng)
{
	struct hwrng *tmp;
	int err = -ENODEV;

	if (!rng->name || (!rng->data_read && !rng->read))
		return -EINVAL;
	mutex_lock(&lifecycle);
	if (!core_ready)
		goto out;
	mutex_lock(&rng_mutex);
	err = -EEXIST;
	list_for_each_entry(tmp, &rng_list, list)
		if (tmp == rng || !strcmp(tmp->name, rng->name))
			goto unlock;

	/* Not selected yet: no generation to drain. */
	init_completion(&rng->idle);
	atomic_set(&rng->refs.refcount, 0);
	complete(&rng->idle);
	err = 0;
	if (!current_rng) {
		err = select_provider(rng);
		if (err)
			goto unlock;
	}
	list_add_tail(&rng->list, &rng_list);
unlock:
	mutex_unlock(&rng_mutex);
	if (!err && rng == current_rng)
		start_khwrngd();
out:
	mutex_unlock(&lifecycle);
	return err;
}
EXPORT_SYMBOL_GPL(hwrng_register);

void hwrng_unregister(struct hwrng *rng)
{
	struct hwrng *tmp;
	bool replaced = false;

	mutex_lock(&lifecycle);
	mutex_lock(&rng_mutex);
	list_for_each_entry(tmp, &rng_list, list)
		if (tmp == rng)
			goto found;
	mutex_unlock(&rng_mutex);
	mutex_unlock(&lifecycle);
	return;
found:
	list_del_init(&rng->list);
	if (current_rng == rng) {
		select_provider(NULL);
		if (!list_empty(&rng_list)) {
			tmp = list_entry(rng_list.prev, struct hwrng, list);
			replaced = !select_provider(tmp);
		}
	}
	mutex_unlock(&rng_mutex);
	wake_up_all(&provider_wait);
	if (list_empty(&rng_list))
		stop_khwrngd();
	else if (replaced)
		start_khwrngd();
	wait_for_completion(&rng->idle);
	mutex_unlock(&lifecycle);
}
EXPORT_SYMBOL_GPL(hwrng_unregister);

static void free_buffers(void)
{
	kfree(rng_fillbuf);
	kfree(rng_buffer);
	rng_fillbuf = rng_buffer = NULL;
}

static int __init hwrng_core_init(void)
{
	int err = -ENOMEM;

	rng_buffer = kmalloc(rng_buffer_size(), GFP_KERNEL);
	if (!rng_buffer)
		return err;
	rng_fillbuf = kmalloc(rng_buffer_size(), GFP_KERNEL);
	if (!rng_fillbuf)
		goto fail;
	/* misc_init is subsys_initcall. No provider until both attrs exist. */
	err = register_miscdev();
	if (err)
		goto fail;
	mutex_lock(&lifecycle);
	core_ready = true;
	mutex_unlock(&lifecycle);
	return 0;
fail:
	free_buffers();
	return err;
}
fs_initcall(hwrng_core_init);

static void __exit hwrng_exit(void)
{
	/* Providers pin the module through its exported symbols. Open files
	 * pin it through fops.owner. Drain active sysfs users without locks. */
	mutex_lock(&lifecycle);
	core_ready = false;
	BUG_ON(current_rng || !list_empty(&rng_list));
	stop_khwrngd();
	mutex_unlock(&lifecycle);
	unregister_miscdev();
	free_buffers();
}

module_exit(hwrng_exit);

MODULE_DESCRIPTION("H/W Random Number Generator (RNG) driver");
MODULE_LICENSE("GPL");
