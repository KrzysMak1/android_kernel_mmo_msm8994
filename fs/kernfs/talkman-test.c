/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Explicitly configured diagnostic consumer. No mount, controller or
 * device integration is performed at boot.
 */
#include <linux/atomic.h>
#include <linux/capability.h>
#include <linux/delay.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernfs.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/user_namespace.h>

#define TALKMAN_KERNFS_TEST_MAGIC 0x746b6673

struct test_group {
	atomic_t value;
};

static struct kernfs_root *test_root;
static atomic_t active_readers = ATOMIC_INIT(0);

static ssize_t test_read_bit(int bit, char *buf, size_t count, loff_t off)
{
	char text[2] = { '0' + bit, '\n' };

	if (off < 0)
		return -EINVAL;
	if (off >= sizeof(text))
		return 0;
	count = min_t(size_t, count, sizeof(text) - off);
	memcpy(buf, text + off, count);
	return count;
}

static ssize_t test_value_read(struct kernfs_open_file *of, char *buf,
			       size_t count, loff_t off)
{
	struct test_group *g = of->kn->priv;

	return test_read_bit(atomic_read(&g->value), buf, count, off);
}

static ssize_t test_value_write(struct kernfs_open_file *of, char *buf,
				size_t count, loff_t off)
{
	struct test_group *g = of->kn->priv;
	int value;

	if (off || !count || count > 2 || kstrtoint(buf, 10, &value) ||
	    (value != 0 && value != 1))
		return -EINVAL;

	if (atomic_xchg(&g->value, value) != value)
		kernfs_notify(of->kn);
	return count;
}

static ssize_t test_slow_read(struct kernfs_open_file *of, char *buf,
			      size_t count, loff_t off)
{
	ssize_t ret;

	if (off)
		return test_value_read(of, buf, count, off);
	atomic_inc(&active_readers);
	msleep(350);
	ret = test_value_read(of, buf, count, off);
	atomic_dec(&active_readers);
	return ret;
}

static ssize_t test_active_read(struct kernfs_open_file *of, char *buf,
				size_t count, loff_t off)
{
	return test_read_bit(!!atomic_read(&active_readers), buf, count, off);
}

static const struct kernfs_ops test_value_ops = {
	.read = test_value_read,
	.write = test_value_write,
	.atomic_write_len = 2,
};

static const struct kernfs_ops test_slow_ops = {
	.read = test_slow_read,
};

static const struct kernfs_ops test_active_ops = {
	.read = test_active_read,
};

static int test_mkdir(struct kernfs_node *parent, const char *name, umode_t mode)
{
	struct kernfs_node *dir, *value, *child;
	struct test_group *g;
	int ret;

	if (parent != test_root->kn)
		return -EPERM;

	g = kzalloc(sizeof(*g), GFP_KERNEL);
	if (!g)
		return -ENOMEM;
	atomic_set(&g->value, 0);

	dir = kernfs_create_dir(parent, name, mode & S_IALLUGO, g);
	if (IS_ERR(dir)) {
		ret = PTR_ERR(dir);
		goto free_group;
	}

	value = kernfs_create_file(dir, "value", 0644, 2, &test_value_ops, g);
	if (IS_ERR(value)) {
		ret = PTR_ERR(value);
		goto remove_dir;
	}

	child = kernfs_create_file(dir, "slow", 0444, 2, &test_slow_ops, g);
	if (IS_ERR(child)) {
		ret = PTR_ERR(child);
		goto remove_dir;
	}

	child = kernfs_create_link(dir, "value-link", value);
	if (IS_ERR(child)) {
		ret = PTR_ERR(child);
		goto remove_dir;
	}

	kernfs_activate(dir);
	return 0;

remove_dir:
	kernfs_remove(dir);
free_group:
	kfree(g);
	return ret;
}

static int test_rmdir(struct kernfs_node *kn)
{
	struct test_group *g = kn->priv;

	if (!g || kn->parent != test_root->kn)
		return -EPERM;

	/* The VFS still owns the directory dentry while doing rmdir. */
	kernfs_get(kn);
	kernfs_break_active_protection(kn);
	kernfs_remove(kn);
	kernfs_unbreak_active_protection(kn);
	kernfs_put(kn);

	/* Callbacks on all removed controls have completed. */
	kfree(g);
	return 0;
}

static int test_rename(struct kernfs_node *kn, struct kernfs_node *new_parent,
			const char *new_name)
{
	if (!kn->priv || new_parent != test_root->kn ||
	    kn->parent != new_parent)
		return -EPERM;

	return kernfs_rename(kn, new_parent, new_name);
}

static struct kernfs_syscall_ops test_syscall_ops = {
	.mkdir = test_mkdir,
	.rmdir = test_rmdir,
	.rename = test_rename,
};

static struct dentry *test_mount(struct file_system_type *type, int flags,
				const char *dev_name, void *data)
{
	if (!ns_capable(&init_user_ns, CAP_SYS_ADMIN))
		return ERR_PTR(-EPERM);
	if (data && *(char *)data)
		return ERR_PTR(-EINVAL);

	return kernfs_mount(type, flags, test_root, TALKMAN_KERNFS_TEST_MAGIC,
			    NULL);
}

static struct file_system_type test_fs = {
	.owner = THIS_MODULE,
	.name = "talkman-kernfs-test",
	.mount = test_mount,
	.kill_sb = kernfs_kill_sb,
};

static int __init test_fs_init(void)
{
	struct kernfs_node *kn;
	int ret;

	test_root = kernfs_create_root(&test_syscall_ops,
			KERNFS_ROOT_CREATE_DEACTIVATED |
			KERNFS_ROOT_EXTRA_OPEN_PERM_CHECK, NULL);
	if (IS_ERR(test_root))
		return PTR_ERR(test_root);

	kn = kernfs_create_file(test_root->kn, "active", 0444, 2,
				&test_active_ops, NULL);
	if (IS_ERR(kn)) {
		ret = PTR_ERR(kn);
		goto destroy_root;
	}

	kn = kernfs_create_empty_dir(test_root->kn, "reserved");
	if (IS_ERR(kn)) {
		ret = PTR_ERR(kn);
		goto destroy_root;
	}

	kernfs_activate(test_root->kn);
	ret = register_filesystem(&test_fs);
	if (ret)
		goto destroy_root;
	return 0;

destroy_root:
	kernfs_destroy_root(test_root);
	return ret;
}
late_initcall(test_fs_init);
