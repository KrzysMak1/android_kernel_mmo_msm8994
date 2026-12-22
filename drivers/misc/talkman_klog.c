/*
 * Talkman (Lumia 950) boot black box.
 *
 * Inert unless the kernel command line has talkman_klog=1. Then a kernel thread copies the
 * kernel log ring (which also carries first- and second-stage init messages) every 2 s to the
 * raw GPT partition named "metadata" on mmcblk0, which LineageOS 19.1 on this device never
 * mounts. It refuses to write unless the partition's GPT name is exactly "metadata" and its
 * size is exactly 2 MiB. To diagnose a hang it also logs the blocked (D-state) tasks at 60,
 * 120 and 180 s and every task once at 240 s. It stops after 15 minutes.
 *
 * Layout: block 0 = header (magic "TKLOG001", sequence, length, uptime ms), blocks 1..511 =
 * log text (newest records that fit, 2 MiB - 4 KiB). Read it in recovery with
 *   dd if=/dev/block/mmcblk0p48 bs=4096
 *
 * This program is free software; you can redistribute it and/or modify it under the terms of
 * the GNU General Public License version 2 as published by the Free Software Foundation.
 */
#include <linux/blkdev.h>
#include <linux/buffer_head.h>
#include <linux/delay.h>
#include <linux/fs.h>
#include <linux/genhd.h>
#include <linux/init.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/kmsg_dump.h>
#include <linux/kthread.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/vmalloc.h>

#define TKLOG_PART_BYTES	(2 * 1024 * 1024)
#define TKLOG_BLOCK		4096
#define TKLOG_DATA_BYTES	(TKLOG_PART_BYTES - TKLOG_BLOCK)
#define TKLOG_PERIOD_MS		2000
#define TKLOG_RUN_SECONDS	900

static int tklog_enable;

static int __init tklog_setup(char *s)
{
	tklog_enable = simple_strtol(s, NULL, 0) == 1;
	return 1;
}
__setup("talkman_klog=", tklog_setup);

struct tklog_header {
	char magic[8];
	u32 version;
	u32 sequence;
	u32 length;
	u32 uptime_ms;
	u32 data_offset;
	u32 reserved;
};

static int tklog_write_block(struct block_device *bdev, sector_t block, const void *data)
{
	struct buffer_head *bh = __getblk(bdev, block, TKLOG_BLOCK);
	int ret;

	if (!bh)
		return -ENOMEM;
	lock_buffer(bh);
	memcpy(bh->b_data, data, TKLOG_BLOCK);
	set_buffer_uptodate(bh);
	mark_buffer_dirty(bh);
	unlock_buffer(bh);
	ret = sync_dirty_buffer(bh);
	brelse(bh);
	return ret;
}

static struct block_device *tklog_open(void)
{
	struct block_device *bdev;
	dev_t devt = 0;
	int i;

	/* The eMMC probes asynchronously; wait up to 60 s for mmcblk0p48 to appear. */
	for (i = 0; i < 600 && !devt; i++) {
		devt = blk_lookup_devt("mmcblk0", 48);
		if (!devt)
			msleep(100);
	}
	if (!devt) {
		pr_err("talkman_klog: mmcblk0p48 not found\n");
		return NULL;
	}
	bdev = blkdev_get_by_dev(devt, FMODE_READ | FMODE_WRITE, NULL);
	if (IS_ERR(bdev)) {
		pr_err("talkman_klog: open failed %ld\n", PTR_ERR(bdev));
		return NULL;
	}
	if (!bdev->bd_part || !bdev->bd_part->info ||
	    strcmp((const char *)bdev->bd_part->info->volname, "metadata") ||
	    i_size_read(bdev->bd_inode) != TKLOG_PART_BYTES) {
		pr_err("talkman_klog: mmcblk0p48 is not the 2 MiB 'metadata' partition, not writing\n");
		blkdev_put(bdev, FMODE_READ | FMODE_WRITE);
		return NULL;
	}
	if (set_blocksize(bdev, TKLOG_BLOCK)) {
		pr_err("talkman_klog: set_blocksize failed\n");
		blkdev_put(bdev, FMODE_READ | FMODE_WRITE);
		return NULL;
	}
	return bdev;
}

static int tklog_thread(void *unused)
{
	static struct kmsg_dumper dumper;
	struct tklog_header *hdr;
	struct block_device *bdev;
	char *buf, *hdrbuf;
	unsigned long start = jiffies;
	u32 sequence = 0, last_blocks = 0;
	int dumps_done = 0;

	buf = vzalloc(TKLOG_DATA_BYTES);
	hdrbuf = kzalloc(TKLOG_BLOCK, GFP_KERNEL);
	if (!buf || !hdrbuf)
		goto out_free;
	bdev = tklog_open();
	if (!bdev)
		goto out_free;
	pr_info("talkman_klog: writing kernel log to metadata every %d ms\n", TKLOG_PERIOD_MS);
	hdr = (struct tklog_header *)hdrbuf;

	while (time_before(jiffies, start + TKLOG_RUN_SECONDS * HZ) && !kthread_should_stop()) {
		unsigned int seconds = jiffies_to_msecs(jiffies - start) / 1000;
		size_t len = 0;
		u32 blocks, b;

		if (dumps_done < 3 && seconds >= 60 * (dumps_done + 1)) {
			pr_info("talkman_klog: blocked tasks at %u s\n", seconds);
			show_state_filter(TASK_UNINTERRUPTIBLE);
			dumps_done++;
		} else if (dumps_done == 3 && seconds >= 240) {
			pr_info("talkman_klog: all tasks at %u s\n", seconds);
			show_state_filter(0);
			dumps_done++;
		}

		dumper.active = true;
		kmsg_dump_rewind(&dumper);
		memset(buf, 0, TKLOG_DATA_BYTES);
		kmsg_dump_get_buffer(&dumper, false, buf, TKLOG_DATA_BYTES, &len);
		dumper.active = false;

		/* Rewrite the used blocks, and once the blocks a longer earlier copy used. */
		blocks = DIV_ROUND_UP(len, TKLOG_BLOCK);
		for (b = 0; b < max(blocks, last_blocks); b++)
			if (tklog_write_block(bdev, 1 + b, buf + b * TKLOG_BLOCK))
				break;
		last_blocks = blocks;

		memset(hdrbuf, 0, TKLOG_BLOCK);
		memcpy(hdr->magic, "TKLOG001", 8);
		hdr->version = 1;
		hdr->sequence = ++sequence;
		hdr->length = len;
		hdr->uptime_ms = jiffies_to_msecs(jiffies - INITIAL_JIFFIES);
		hdr->data_offset = TKLOG_BLOCK;
		tklog_write_block(bdev, 0, hdrbuf);

		msleep(TKLOG_PERIOD_MS);
	}
	pr_info("talkman_klog: done after %u copies\n", sequence);
	blkdev_put(bdev, FMODE_READ | FMODE_WRITE);
out_free:
	vfree(buf);
	kfree(hdrbuf);
	return 0;
}

static int __init tklog_init(void)
{
	if (!tklog_enable)
		return 0;
	kthread_run(tklog_thread, NULL, "talkman_klog");
	return 0;
}
late_initcall(tklog_init);
