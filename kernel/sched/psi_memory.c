/* SPDX-License-Identifier: GPL-2.0 */
/*
 * System-wide memory PSI accounting, adapted to the Talkman 3.10 scheduler.
 *
 * The per-rq state, snapshot weighting and averages follow Linux PSI:
 * Copyright (c) 2018 Facebook, Inc.
 * Author: Johannes Weiner <hannes@cmpxchg.org>
 * Android kernel/msm 5d6ca6be692fffcedb630e33cc01be20586e9d80
 * contains the reference 4.9 implementation. This stage reports only
 * system-wide memory state; no write/poll or cgroup ABI is advertised.
 */
#include <linux/bitops.h>
#include <linux/cpu.h>
#include <linux/init.h>
#include <linux/jiffies.h>
#include <linux/ktime.h>
#include <linux/math64.h>
#include <linux/mutex.h>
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

struct memory_pressure_cpu {
	seqcount_t seq;
	unsigned int count[PSI_TASK_COUNTS];
	unsigned int mask;
	u64 start;
	u64 time[PSI_STATES];
	u64 previous[PSI_STATES] ____cacheline_aligned_in_smp;
	u64 delta_us[PSI_STATES];
};

static DEFINE_PER_CPU(struct memory_pressure_cpu, mem_cpu);
static DEFINE_MUTEX(avg_lock);
static struct delayed_work avg_work;
static bool accounting_ready __read_mostly;
static int averages_ready __read_mostly;
static const unsigned long avg_exponent[] = { 1677, 1981, 2034 };
static unsigned long averages[PSI_NONIDLE][ARRAY_SIZE(avg_exponent)];
static u64 total[PSI_NONIDLE];
static u64 reported[PSI_NONIDLE];
static u64 avg_last, avg_next;
static u64 psi_period;

#define PSI_FREQ	(2 * HZ + 1)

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

static bool collect_pressure(void)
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

			if (time[i] >= pcpu->previous[i]) {
				delta = time[i] - pcpu->previous[i];
				pcpu->previous[i] = time[i];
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
		total[i] += (div64_u64(weighted[i], max_t(u64, nonidle, 1))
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
		u64 sample = min(total[i] - reported[i], period);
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
	active = collect_pressure();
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
	collect_pressure();
	update_averages(psi_now());
	memcpy(reported_avg, averages, sizeof(reported_avg));
	memcpy(reported_total, total, sizeof(reported_total));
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

static int psi_memory_open(struct inode *inode, struct file *file)
{
	return single_open(file, psi_memory_show, NULL);
}

static const struct file_operations psi_memory_fops = {
	.open = psi_memory_open,
	.read = seq_read,
	.llseek = seq_lseek,
	.release = single_release,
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

	psi_period = (u64)jiffies_to_usecs(PSI_FREQ) * NSEC_PER_USEC;
	avg_last = psi_now();
	avg_next = avg_last + psi_period;
	INIT_DELAYED_WORK(&avg_work, psi_avg_work);

	directory = proc_mkdir("pressure", NULL);
	if (!directory)
		return -ENOMEM;
	if (!proc_create("memory", 0444, directory, &psi_memory_fops)) {
		proc_remove(directory);
		return -ENOMEM;
	}
	smp_store_release(&averages_ready, 1);
	return 0;
}
fs_initcall(init_memory_pressure);
