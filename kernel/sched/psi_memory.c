/* SPDX-License-Identifier: GPL-2.0 */
/*
 * System-wide memory PSI accounting, adapted to the Talkman 3.10 scheduler.
 *
 * The per-rq state, snapshot weighting and averages follow Linux PSI:
 * Copyright (c) 2018 Facebook, Inc.
 * Author: Johannes Weiner <hannes@cmpxchg.org>
 * Android kernel/msm 5d6ca6be692fffcedb630e33cc01be20586e9d80
 * contains the reference 4.9 implementation. This stage reports only
 * system-wide memory state. Optional global triggers are adapted
 * from the same donor (Suren Baghdasaryan, Copyright (c) 2018 Google).
 * Per-cgroup state is not part of this backport.
 */
#include <linux/bitops.h>
#include <linux/cpu.h>
#include <linux/init.h>
#include <linux/jiffies.h>
#include <linux/ktime.h>
#include <linux/math64.h>
#include <linux/mutex.h>
#include <linux/poll.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/percpu.h>
#include <linux/proc_fs.h>
#include <linux/psi_memory.h>
#include <linux/sched.h>
#include <linux/seq_file.h>
#include <linux/seqlock.h>
#include <linux/workqueue.h>

enum task_count {
	PSI_RUNNING,
	PSI_MEMSTALL,
	PSI_IOWAIT,
	PSI_TASK_COUNTS,
};

enum pressure_state {
	PSI_MEM_SOME,
	PSI_MEM_FULL,
	PSI_NONIDLE,
	PSI_STATES,
};

enum memory_pressure_aggregator {
	PSI_AVGS,
#ifdef CONFIG_TALKMAN_PSI_MEMORY_TRIGGER
	PSI_MONITOR,
#endif
	PSI_AGGREGATORS,
};

struct memory_pressure_cpu {
	seqcount_t seq;
	unsigned int count[PSI_TASK_COUNTS];
	unsigned int mask;
	u64 start;
	u64 time[PSI_STATES];
	u64 previous[PSI_AGGREGATORS][PSI_STATES] ____cacheline_aligned_in_smp;
	u64 delta_us[PSI_STATES];
};

static DEFINE_PER_CPU(struct memory_pressure_cpu, mem_cpu);
static DEFINE_MUTEX(avg_lock);
static struct delayed_work avg_work;
static bool accounting_ready __read_mostly;
static int averages_ready __read_mostly;
static const unsigned long avg_exponent[] = { 1677, 1981, 2034 };
static unsigned long averages[PSI_NONIDLE][ARRAY_SIZE(avg_exponent)];
static u64 total[PSI_AGGREGATORS][PSI_NONIDLE];
static u64 reported[PSI_NONIDLE];
static u64 avg_last, avg_next;
static u64 psi_period;

#define PSI_FREQ	(2 * HZ + 1)

#ifdef CONFIG_TALKMAN_PSI_MEMORY_TRIGGER
static struct workqueue_struct *monitor_wq;
static struct delayed_work monitor_work;
static LIST_HEAD(monitors);
static unsigned int monitor_count __read_mostly;
static u64 monitor_last[PSI_NONIDLE];
static u64 monitor_until;
static bool monitor_active;

static void psi_monitor_kick(void)
{
	struct workqueue_struct *wq = smp_load_acquire(&monitor_wq);

	/* Called with an rq lock. Only queue preallocated delayed work;
	 * nothing in this path takes the aggregation/registration mutex.
	 */
	if (wq && READ_ONCE(monitor_count) &&
	    !delayed_work_pending(&monitor_work))
		queue_delayed_work(wq, &monitor_work, 1);
}
#else
static inline void psi_monitor_kick(void) {}
#endif

static u64 psi_now(void)
{
	return ktime_to_ns(ktime_get());
}

/* Serialize writers using the runqueue lock and disable local interrupts. */
static void record_time(struct memory_pressure_cpu *pcpu, int cpu,
			bool reclaim_tick)
{
	u64 now = cpu_clock(cpu);
	u64 delta;

	if (now < pcpu->start)
		return;
	delta = now - pcpu->start;
	pcpu->start = now;
	if (pcpu->mask & BIT(PSI_MEM_SOME))
		pcpu->time[PSI_MEM_SOME] += delta;
	if (pcpu->mask & BIT(PSI_MEM_FULL))
		pcpu->time[PSI_MEM_FULL] += delta;
	else if (reclaim_tick && pcpu->mask & BIT(PSI_MEM_SOME))
		pcpu->time[PSI_MEM_FULL] += min_t(u64, delta,
						  (u64)jiffies_to_usecs(1) * NSEC_PER_USEC);
	if (pcpu->mask & BIT(PSI_NONIDLE))
		pcpu->time[PSI_NONIDLE] += delta;
}

static unsigned int test_states(struct memory_pressure_cpu *pcpu)
{
	unsigned int mask = 0;

	if (pcpu->count[PSI_MEMSTALL]) {
		mask |= BIT(PSI_MEM_SOME);
		if (!pcpu->count[PSI_RUNNING])
			mask |= BIT(PSI_MEM_FULL);
	}
	if (pcpu->count[PSI_RUNNING] || pcpu->count[PSI_MEMSTALL] ||
	    pcpu->count[PSI_IOWAIT])
		mask |= BIT(PSI_NONIDLE);
	return mask;
}

void psi_memory_set_task(struct task_struct *task, int cpu,
			 bool runnable, bool sleeping)
{
	struct memory_pressure_cpu *pcpu;
	unsigned int old, new, i, wake;

	if (!accounting_ready || !task->pid)
		return;

	old = task->psi_state;
	new = runnable ? BIT(PSI_RUNNING) : 0;
	if ((runnable || sleeping) && task->psi_memstall)
		new |= BIT(PSI_MEMSTALL);
	if (sleeping && task->in_iowait)
		new |= BIT(PSI_IOWAIT);
	if (old == new)
		return;

	pcpu = per_cpu_ptr(&mem_cpu, cpu);
	write_seqcount_begin(&pcpu->seq);
	wake = pcpu->mask;
	record_time(pcpu, cpu, false);
	for (i = 0; i < PSI_TASK_COUNTS; i++) {
		if ((old & BIT(i)) && !(new & BIT(i))) {
			if (!WARN_ON_ONCE(!pcpu->count[i]))
				pcpu->count[i]--;
		} else if ((new & BIT(i)) && !(old & BIT(i))) {
			pcpu->count[i]++;
		}
	}
	task->psi_state = new;
	pcpu->mask = test_states(pcpu);
	wake |= pcpu->mask;
	write_seqcount_end(&pcpu->seq);

	if (wake & BIT(PSI_MEM_SOME))
		psi_monitor_kick();

	/* Don't wake an idle system for runnable-only transitions. */
	if (smp_load_acquire(&averages_ready) && (wake & BIT(PSI_MEM_SOME)) &&
	    !delayed_work_pending(&avg_work))
		schedule_delayed_work(&avg_work, PSI_FREQ);
}

void psi_memory_tick(struct task_struct *task, int cpu)
{
	struct memory_pressure_cpu *pcpu;

	if (!accounting_ready || !task->psi_memstall)
		return;
	pcpu = per_cpu_ptr(&mem_cpu, cpu);
	write_seqcount_begin(&pcpu->seq);
	record_time(pcpu, cpu, true);
	write_seqcount_end(&pcpu->seq);
}

static void snapshot_times(int cpu, u64 time[PSI_STATES])
{
	struct memory_pressure_cpu *pcpu = per_cpu_ptr(&mem_cpu, cpu);
	u64 now, start, delta;
	unsigned int i, seq, mask;

	do {
		seq = read_seqcount_begin(&pcpu->seq);
		now = cpu_clock(cpu);
		memcpy(time, pcpu->time, sizeof(pcpu->time));
		mask = pcpu->mask;
		start = pcpu->start;
	} while (read_seqcount_retry(&pcpu->seq, seq));

	delta = now >= start ? now - start : 0;
	for (i = 0; i < PSI_STATES; i++)
		if (mask & BIT(i))
			time[i] += delta;
}

static bool collect_pressure(enum memory_pressure_aggregator agg)
{
	u64 weighted[PSI_NONIDLE] = { 0 };
	u64 nonidle = 0, max_stall = 0, max_nonidle = 0;
	unsigned int shift, weight_shift;
	int cpu, i;
	bool active = false;

	for_each_possible_cpu(cpu) {
		struct memory_pressure_cpu *pcpu = per_cpu_ptr(&mem_cpu, cpu);
		u64 time[PSI_STATES];

		snapshot_times(cpu, time);
		for (i = 0; i < PSI_STATES; i++) {
			u64 delta = 0;

			if (time[i] >= pcpu->previous[agg][i]) {
				delta = time[i] - pcpu->previous[agg][i];
				pcpu->previous[agg][i] = time[i];
			}
			pcpu->delta_us[i] = div_u64(delta, NSEC_PER_USEC);
			if (i == PSI_NONIDLE) {
				if (delta && !pcpu->delta_us[i])
					pcpu->delta_us[i] = 1;
				max_nonidle = max(max_nonidle, pcpu->delta_us[i]);
			} else {
				max_stall = max(max_stall, pcpu->delta_us[i]);
			}
			if (i == PSI_MEM_SOME)
				active |= !!delta;
		}
	}

	/*
	 * Non-idle weighting comes from the donor's collect_percpu_times().
	 * Keep at most 32 bits of stall and 16 of weight before multiplying.
	 * Scaling equally across CPUs cancels out; the delta shift is restored
	 * after division. This bounds products and their sum even if a reader
	 * or aggregator is delayed much longer than the expected two seconds.
	 */
	shift = max(fls64(max_stall) - 32, 0);
	weight_shift = max(fls64(max_nonidle) - 16, 0);
	for_each_possible_cpu(cpu) {
		struct memory_pressure_cpu *pcpu = per_cpu_ptr(&mem_cpu, cpu);
		u64 weight = pcpu->delta_us[PSI_NONIDLE] >> weight_shift;

		if (!weight && pcpu->delta_us[PSI_NONIDLE])
			weight = 1;
		nonidle += weight;
		for (i = 0; i < PSI_NONIDLE; i++)
			weighted[i] += (pcpu->delta_us[i] >> shift) * weight;
	}
	for (i = 0; i < PSI_NONIDLE; i++)
		total[agg][i] += (div64_u64(weighted[i], max_t(u64, nonidle, 1))
			     << shift) * NSEC_PER_USEC;
	return active;
}

static unsigned long fixed_power(unsigned long base, u64 n)
{
	unsigned long result = FIXED_1;

	while (n) {
		if (n & 1)
			result = (result * base + FIXED_1 / 2) >> FSHIFT;
		n >>= 1;
		if (n)
			base = (base * base + FIXED_1 / 2) >> FSHIFT;
	}
	return result;
}

static void update_averages(u64 now)
{
	u64 missed, period;
	int i, w;

	if (now < avg_next)
		return;
	missed = div64_u64(now - avg_next, psi_period);
	avg_next += (missed + 1) * psi_period;
	period = now - (avg_last + missed * psi_period);
	avg_last = now;

	for (i = 0; i < PSI_NONIDLE; i++) {
		u64 sample = min(total[PSI_AVGS][i] - reported[i], period);
		unsigned long pct = period ?
			div64_u64(sample * (100 * FIXED_1), period) : 0;

		reported[i] += sample;
		for (w = 0; w < ARRAY_SIZE(avg_exponent); w++) {
			unsigned long exp = avg_exponent[w];
			unsigned long avg = averages[i][w];

			if (missed)
				avg = (avg * fixed_power(exp, missed)) >> FSHIFT;
			averages[i][w] = (avg * exp + pct * (FIXED_1 - exp) +
					  FIXED_1 / 2) >> FSHIFT;
		}
	}
}

static void psi_avg_work(struct work_struct *work)
{
	u64 now, delay;
	bool active;

	mutex_lock(&avg_lock);
	now = psi_now();
	active = collect_pressure(PSI_AVGS);
	update_averages(now);
	delay = avg_next > now ? avg_next - now : psi_period;
	mutex_unlock(&avg_lock);
	if (active)
		schedule_delayed_work(&avg_work, nsecs_to_jiffies(delay) + 1);
}

static int psi_memory_show(struct seq_file *m, void *v)
{
	static const char *names[] = { "some", "full" };
	unsigned long reported_avg[PSI_NONIDLE][ARRAY_SIZE(avg_exponent)];
	u64 reported_total[PSI_NONIDLE];
	int i, w;

	mutex_lock(&avg_lock);
	collect_pressure(PSI_AVGS);
	update_averages(psi_now());
	memcpy(reported_avg, averages, sizeof(reported_avg));
	memcpy(reported_total, total[PSI_AVGS], sizeof(reported_total));
	mutex_unlock(&avg_lock);

	for (i = 0; i < PSI_NONIDLE; i++) {
		seq_puts(m, names[i]);
		for (w = 0; w < ARRAY_SIZE(avg_exponent); w++) {
			static const unsigned int intervals[] = { 10, 60, 300 };
			unsigned long avg = reported_avg[i][w];

			seq_printf(m, " avg%u=%lu.%02lu", intervals[w],
				   avg >> FSHIFT,
				   ((avg & (FIXED_1 - 1)) * 100) >> FSHIFT);
		}
		seq_printf(m, " total=%llu\n",
			   div_u64(reported_total[i], NSEC_PER_USEC));
	}
	return 0;
}

#ifdef CONFIG_TALKMAN_PSI_MEMORY_TRIGGER

/* The historical PSI trigger ABI, in microseconds on the wire. */
#define PSI_WINDOW_MIN_US	500000U
#define PSI_WINDOW_MAX_US	10000000U
#define PSI_UPDATES_PER_WINDOW	10
#define PSI_MAX_MONITORS	128

struct memory_pressure_window {
	u64 start_time;
	u64 start_value;
	u64 previous_growth;
};

struct memory_pressure_monitor {
	struct list_head node;
	wait_queue_head_t wait;
	struct memory_pressure_window win;
	u64 window;
	u64 threshold;
	u64 last_event;
	unsigned int state;
	unsigned int registered;
	int event;
};

static void reset_window(struct memory_pressure_monitor *monitor, u64 time)
{
	monitor->win.start_time = time;
	monitor->win.start_value = total[PSI_MONITOR][monitor->state];
	monitor->win.previous_growth = 0;
}

/* Model the retained fraction of the previous window by interpolation,
 * as in the upstream PSI sliding window. All units here are nanoseconds.
 */
static u64 window_growth(struct memory_pressure_monitor *m, u64 now, u64 value)
{
	struct memory_pressure_window *w = &m->win;
	u64 elapsed = now - w->start_time;
	u64 growth = value - w->start_value;

	if (elapsed > m->window) {
		w->start_time = now;
		w->start_value = value;
		w->previous_growth = min(growth, m->window);
	} else {
		u64 retained;

		/* Both factors are bounded at 10s. Scale a factor to
		 * microseconds to avoid overflowing the 64-bit product.
		 */
		retained = w->previous_growth *
			   div_u64(m->window - elapsed, NSEC_PER_USEC);
		growth += div64_u64(retained,
				   div_u64(m->window, NSEC_PER_USEC));
	}
	return min(growth, m->window);
}

static void psi_monitor_work(struct work_struct *work)
{
	struct memory_pressure_monitor *m;
	u64 now, cadence = ULLONG_MAX, window = 0;
	bool changed;

	mutex_lock(&avg_lock);
	if (list_empty(&monitors)) {
		monitor_active = false;
		goto out;
	}

	now = psi_now();
	collect_pressure(PSI_MONITOR);
	changed = memcmp(monitor_last, total[PSI_MONITOR],
			 sizeof(monitor_last)) != 0;

	if (!monitor_active && !changed)
		goto out;
	monitor_active = true;

	list_for_each_entry(m, &monitors, node) {
		u64 value = total[PSI_MONITOR][m->state];
		u64 growth;

		cadence = min(cadence, div_u64(m->window, PSI_UPDATES_PER_WINDOW));
		window = max(window, m->window);
		growth = window_growth(m, now, value);
		if (value == monitor_last[m->state] || growth < m->threshold)
			continue;

		if (m->last_event && now - m->last_event < m->window)
			continue;
		m->last_event = now;
		if (cmpxchg(&m->event, 0, 1) == 0)
			wake_up_interruptible(&m->wait);
	}

	memcpy(monitor_last, total[PSI_MONITOR], sizeof(monitor_last));
	if (changed)
		monitor_until = now + window;

	if (now < monitor_until) {
		queue_delayed_work(monitor_wq, &monitor_work,
				   nsecs_to_jiffies(cadence) + 1);
	} else {
		/* Do not carry pre-idle stall history into the next burst.
		 * Keep the total baseline so the first genuine delta is
		 * not discarded just because the worker was idle.
		 */
		list_for_each_entry(m, &monitors, node)
			reset_window(m, now);
		monitor_active = false;
	}
out:
	mutex_unlock(&avg_lock);
}

static char *next_token(char **remaining)
{
	char *token;

	do {
		token = strsep(remaining, " \t\n");
	} while (token && !*token);
	return token;
}

static ssize_t psi_memory_write(struct file *file, const char __user *ubuf,
				size_t len, loff_t *offset)
{
	struct seq_file *seq = file->private_data;
	struct memory_pressure_monitor *m = seq->private;
	char buf[32], *remaining = buf, *type, *threshold, *window, *end;
	unsigned int state, threshold_us, window_us;
	u64 now;
	ssize_t ret = -EINVAL;

	if (!m)
		return -EINVAL;
	if (smp_load_acquire(&m->registered))
		return -EBUSY;
	if (!len || len >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, len))
		return -EFAULT;
	end = memchr(buf, '\0', len);
	if (end && end != &buf[len - 1])
		return -EINVAL;
	buf[len] = '\0';

	type = next_token(&remaining);
	threshold = next_token(&remaining);
	window = next_token(&remaining);
	if (!type || !threshold || !window || next_token(&remaining))
		return -EINVAL;
	if (!strcmp(type, "some"))
		state = PSI_MEM_SOME;
	else if (!strcmp(type, "full"))
		state = PSI_MEM_FULL;
	else
		return -EINVAL;

	if (kstrtouint(threshold, 10, &threshold_us) ||
	    kstrtouint(window, 10, &window_us) ||
	    window_us < PSI_WINDOW_MIN_US || window_us > PSI_WINDOW_MAX_US ||
	    !threshold_us || threshold_us > window_us)
		return -EINVAL;

	mutex_lock(&avg_lock);
	if (m->registered) {
		ret = -EBUSY;
		goto out;
	}
	if (monitor_count >= PSI_MAX_MONITORS) {
		ret = -ENOSPC;
		goto out;
	}

	m->state = state;
	m->threshold = (u64)threshold_us * NSEC_PER_USEC;
	m->window = (u64)window_us * NSEC_PER_USEC;
	now = psi_now();
	collect_pressure(PSI_MONITOR);
	if (!monitor_count)
		memcpy(monitor_last, total[PSI_MONITOR], sizeof(monitor_last));
	reset_window(m, now);
	list_add_tail(&m->node, &monitors);
	WRITE_ONCE(monitor_count, monitor_count + 1);
	smp_store_release(&m->registered, 1);
	ret = len;

	/* Check an already active stall even if an accounting transition
	 * just preceded registration. Reschedule for a newly smaller window.
	 * This never generates an event itself.
	 */
	mod_delayed_work(monitor_wq, &monitor_work, 1);
out:
	mutex_unlock(&avg_lock);
	return ret;
}

static unsigned int psi_memory_poll(struct file *file, poll_table *wait)
{
	struct seq_file *seq = file->private_data;
	struct memory_pressure_monitor *m = seq->private;
	unsigned int mask = DEFAULT_POLLMASK;

	if (!m)
		return mask;

	poll_wait(file, &m->wait, wait);
	if (smp_load_acquire(&m->registered) &&
	    cmpxchg(&m->event, 1, 0) == 1)
		mask |= POLLPRI;
	return mask;
}

static int psi_memory_open(struct inode *inode, struct file *file)
{
	struct memory_pressure_monitor *m = NULL;
	int ret;

	if (file->f_mode & FMODE_WRITE) {
		m = kzalloc(sizeof(*m), GFP_KERNEL);
		if (!m)
			return -ENOMEM;
		init_waitqueue_head(&m->wait);
		INIT_LIST_HEAD(&m->node);
	}
	ret = single_open(file, psi_memory_show, m);
	if (ret)
		kfree(m);
	return ret;
}

static int psi_memory_release(struct inode *inode, struct file *file)
{
	struct seq_file *seq = file->private_data;
	struct memory_pressure_monitor *m = seq->private;

	/* The VFS removes epoll's waitqueue registrations and the last
	 * file reference before ->release. The worker and list removal
	 * share avg_lock, so it cannot use a freed per-open object.
	 */
	if (m) {
		mutex_lock(&avg_lock);
		if (m->registered) {
			list_del(&m->node);
			WRITE_ONCE(monitor_count, monitor_count - 1);
			if (!monitor_count)
				monitor_active = false;
		}
		mutex_unlock(&avg_lock);
		kfree(m);
	}
	return single_release(inode, file);
}
#else
static int psi_memory_open(struct inode *inode, struct file *file)
{
	return single_open(file, psi_memory_show, NULL);
}

#define psi_memory_release single_release
#endif

static const struct file_operations psi_memory_fops = {
	.open = psi_memory_open,
	.read = seq_read,
	.llseek = seq_lseek,
#ifdef CONFIG_TALKMAN_PSI_MEMORY_TRIGGER
	.write = psi_memory_write,
	.poll = psi_memory_poll,
#endif
	.release = psi_memory_release,
};

void __init psi_memory_init(void)
{
	int cpu;

	for_each_possible_cpu(cpu)
		seqcount_init(&per_cpu_ptr(&mem_cpu, cpu)->seq);
	accounting_ready = true;
}

static int __init init_memory_pressure(void)
{
	struct proc_dir_entry *directory;
	umode_t mode = 0444;

	psi_period = (u64)jiffies_to_usecs(PSI_FREQ) * NSEC_PER_USEC;
	avg_last = psi_now();
	avg_next = avg_last + psi_period;
	INIT_DELAYED_WORK(&avg_work, psi_avg_work);
#ifdef CONFIG_TALKMAN_PSI_MEMORY_TRIGGER
	{
		struct workqueue_struct *wq;

		wq = alloc_workqueue("talkman_psimon",
				     WQ_UNBOUND | WQ_HIGHPRI | WQ_MEM_RECLAIM, 1);
		if (!wq)
			return -ENOMEM;
		INIT_DELAYED_WORK(&monitor_work, psi_monitor_work);
		smp_store_release(&monitor_wq, wq);
		mode = 0644;
	}
#endif

	directory = proc_mkdir("pressure", NULL);
	if (!directory)
		goto fail;
	if (!proc_create("memory", mode, directory, &psi_memory_fops)) {
		proc_remove(directory);
		goto fail;
	}
	smp_store_release(&averages_ready, 1);
	return 0;
fail:
#ifdef CONFIG_TALKMAN_PSI_MEMORY_TRIGGER
	/* No user registration (or scheduler enqueue) was possible. */
	destroy_workqueue(monitor_wq);
	monitor_wq = NULL;
#endif
	return -ENOMEM;
}
fs_initcall(init_memory_pressure);
