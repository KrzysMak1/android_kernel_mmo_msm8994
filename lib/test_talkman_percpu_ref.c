/* SPDX-License-Identifier: GPL-2.0-only */
/* Optional, bounded SMP self-test. No userspace or device interface. */
#define pr_fmt(fmt) "VMREF " fmt

#include <linux/completion.h>
#include <linux/cpu.h>
#include <linux/delay.h>
#include <linux/init.h>
#include <linux/jiffies.h>
#include <linux/kthread.h>
#include <linux/percpu-refcount.h>
#include <linux/sched.h>

#define WAIT_MS 1500
#define RACE_ROUNDS 12
#define RACE_ITERATIONS 6000
#define LATE_TRIES 128

struct ref_fixture {
	struct percpu_ref ref;
	struct completion confirmed;
	struct completion released;
	atomic_t confirms;
	atomic_t releases;
	int finish_reader;
};

struct ref_worker {
	struct ref_fixture *f;
	struct task_struct *task;
	struct completion started;
	struct completion finished;
	unsigned int before;
	unsigned int after;
	int cpu;
	int err;
};

static struct ref_fixture guard_fixture, atomic_fixture, basic_fixture;
static struct ref_fixture race_fixtures[RACE_ROUNDS];
static DECLARE_COMPLETION(test_done);
static int control_cpu, reader_cpu;
static int test_result;

static void ref_confirm(struct percpu_ref *ref)
{
	struct ref_fixture *f = container_of(ref, struct ref_fixture, ref);

	atomic_inc(&f->confirms);
	complete_all(&f->confirmed);
}

static void ref_release(struct percpu_ref *ref)
{
	struct ref_fixture *f = container_of(ref, struct ref_fixture, ref);

	atomic_inc(&f->releases);
	complete_all(&f->released);
}

static bool wait_test(struct completion *c)
{
	return wait_for_completion_timeout(c, msecs_to_jiffies(WAIT_MS)) != 0;
}

static int init_fixture(struct ref_fixture *f, unsigned int flags)
{
	init_completion(&f->confirmed);
	init_completion(&f->released);
	atomic_set(&f->confirms, 0);
	atomic_set(&f->releases, 0);
	WRITE_ONCE(f->finish_reader, 0);
	return percpu_ref_init(&f->ref, ref_release, flags, GFP_KERNEL);
}

static int finish_fixture(struct ref_fixture *f, int expected_confirm)
{
	if (!wait_test(&f->released))
		return -ETIMEDOUT;
	rcu_barrier_sched();

	if (!percpu_ref_is_zero(&f->ref) || percpu_ref_tryget(&f->ref) ||
	    percpu_ref_tryget_live(&f->ref) ||
	    atomic_read(&f->confirms) != expected_confirm ||
	    atomic_read(&f->releases) != 1)
		return -EINVAL;

	percpu_ref_exit(&f->ref);
	return 0;
}

static void park_worker(void)
{
	while (!kthread_should_stop())
		schedule_timeout_interruptible(1);
}

static int guard_reader(void *arg)
{
	struct ref_worker *w = arg;
	struct ref_fixture *f = w->f;
	unsigned long end = jiffies + msecs_to_jiffies(750);
	int cpu;

	rcu_read_lock_sched();
	cpu = raw_smp_processor_id();
	if (cpu != w->cpu || !percpu_ref_tryget_live(&f->ref)) {
		w->err = -EINVAL;
	} else {
		/* Hand two CPU1 references to the CPU0 controller. */
		percpu_ref_get(&f->ref);
		w->before = 2;
	}

	complete(&w->started);
	while (!READ_ONCE(f->finish_reader) && !kthread_should_stop() &&
	       time_before(jiffies, end))
		cpu_relax();

	if (!READ_ONCE(f->finish_reader))
		w->err = -ETIMEDOUT;
	rcu_read_unlock_sched();
	complete(&w->finished);
	park_worker();
	return 0;
}

static int racer(void *arg)
{
	struct ref_worker *w = arg;
	struct ref_fixture *f = w->f;
	unsigned int n;
	bool held;

	held = percpu_ref_tryget_live(&f->ref);
	if (!held)
		w->err = -EINVAL;
	if (get_cpu() != w->cpu)
		w->err = -EINVAL;
	put_cpu();

	/* A held worker reference straddles the parent's kill. */
	if (held) {
		percpu_ref_get_many(&f->ref, 2);
		percpu_ref_put_many(&f->ref, 2);
		w->before++;
	}
	complete(&w->started);
	for (n = 0; n < RACE_ITERATIONS && !kthread_should_stop(); n++) {
		if (percpu_ref_tryget_live(&f->ref)) {
			w->before++;
			percpu_ref_get_many(&f->ref, 2);
			percpu_ref_put_many(&f->ref, 3);
		}
		if (completion_done(&f->confirmed))
			break;
		if (!(n & 31))
			cond_resched();
	}

	if (!wait_test(&f->confirmed)) {
		w->err = -ETIMEDOUT;
		goto out;
	}

	for (n = 0; n < LATE_TRIES; n++) {
		if (percpu_ref_tryget_live(&f->ref)) {
			percpu_ref_put(&f->ref);
			w->err = -EINVAL;
		} else {
			w->after++;
		}
	}

	if (!percpu_ref_tryget(&f->ref))
		w->err = -EINVAL;
	else
		percpu_ref_put(&f->ref);

out:
	if (held)
		percpu_ref_put(&f->ref);
	complete(&w->finished);
	park_worker();
	return 0;
}

static int start_worker(struct ref_worker *w, struct ref_fixture *f,
			int cpu, int (*fn)(void *))
{
	init_completion(&w->started);
	init_completion(&w->finished);
	w->f = f;
	w->cpu = cpu;
	w->task = kthread_create(fn, w, "talkman-ref/%d", cpu);
	if (IS_ERR(w->task))
		return PTR_ERR(w->task);
	kthread_bind(w->task, cpu);
	wake_up_process(w->task);
	return 0;
}

static int guard_case(void)
{
	struct ref_fixture *f = &guard_fixture;
	struct ref_worker w = {};
	bool killed = false;
	unsigned int drops = 0;
	unsigned long __percpu *counts;
	int ret = init_fixture(f, 0);

	if (ret)
		return ret;
	if (READ_ONCE(f->ref.percpu_count_ptr) & __PERCPU_REF_ATOMIC_DEAD) {
		percpu_ref_exit(&f->ref);
		return -EINVAL;
	}

	ret = start_worker(&w, f, reader_cpu, guard_reader);
	if (ret)
		goto finish;

	if (!wait_test(&w.started) || w.before != 2) {
		ret = -EINVAL;
		goto stop;
	}

	/* A CPU0 put of a CPU1 get exercises modulo per-CPU summation. */
	drops = 2;
	percpu_ref_put(&f->ref);
	drops--;
	counts = (unsigned long __percpu *)READ_ONCE(f->ref.percpu_count_ptr);
	if (READ_ONCE(*per_cpu_ptr(counts, reader_cpu)) != 2 ||
	    READ_ONCE(*per_cpu_ptr(counts, control_cpu)) != ~0UL) {
		ret = -EINVAL;
		goto stop;
	}
	percpu_ref_kill_and_confirm(&f->ref, ref_confirm);
	killed = true;
	msleep(30);

	if (completion_done(&w.finished) || completion_done(&f->confirmed) ||
	    completion_done(&f->released) || !percpu_ref_is_dying(&f->ref))
		ret = -EINVAL;

stop:
	WRITE_ONCE(f->finish_reader, 1);
	if (!wait_test(&w.finished))
		ret = -ETIMEDOUT;
	kthread_stop(w.task);
	if (w.err)
		ret = w.err;
	if (!killed && !drops)
		drops = w.before;
finish:
	if (!killed)
		percpu_ref_kill_and_confirm(&f->ref, ref_confirm);
	if (!wait_test(&f->confirmed))
		ret = -ETIMEDOUT;
	else if (!ret) {
		bool live = percpu_ref_tryget_live(&f->ref);
		bool valid = percpu_ref_tryget(&f->ref);

		if (live)
			percpu_ref_put(&f->ref);
		if (valid)
			percpu_ref_put(&f->ref);
		if (live || !valid)
			ret = -EINVAL;
	}

	if (!ret && completion_done(&f->released))
		ret = -EINVAL;
	if (drops)
		percpu_ref_put_many(&f->ref, drops);
	return finish_fixture(f, 1) ?: ret;
}

static int stress_case(struct ref_fixture *f)
{
	struct ref_worker a = {}, b = {};
	int ret = init_fixture(f, 0);
	bool a_started = false, b_started = false;

	if (ret)
		return ret;
	percpu_ref_get(&f->ref);		/* gate the last release explicitly */

	ret = start_worker(&a, f, control_cpu, racer);
	if (!ret) {
		a_started = true;
		ret = start_worker(&b, f, reader_cpu, racer);
		if (!ret)
			b_started = true;
	}

	if (!ret && (!wait_test(&a.started) || !wait_test(&b.started)))
		ret = -ETIMEDOUT;

	percpu_ref_kill_and_confirm(&f->ref, ref_confirm);
	if (!wait_test(&f->confirmed))
		ret = -ETIMEDOUT;
	if (a_started) {
		if (!wait_test(&a.finished))
			ret = -ETIMEDOUT;
		kthread_stop(a.task);
	}
	if (b_started) {
		if (!wait_test(&b.finished))
			ret = -ETIMEDOUT;
		kthread_stop(b.task);
	}

	if (!ret && (a.err || b.err || a.after != LATE_TRIES ||
		     b.after != LATE_TRIES || !a.before || !b.before ||
		     completion_done(&f->released)))
		ret = -EINVAL;
	percpu_ref_put(&f->ref);
	return finish_fixture(f, 1) ?: ret;
}

static int atomic_and_basic_cases(void)
{
	struct ref_fixture *f = &atomic_fixture;
	int ret;

	if (percpu_ref_init(&f->ref, ref_release, 0, GFP_ATOMIC) != -EINVAL ||
	    percpu_ref_init(&f->ref, ref_release, 2, GFP_KERNEL) != -EINVAL)
		return -EINVAL;

	ret = init_fixture(f, PERCPU_REF_INIT_ATOMIC);
	if (ret)
		return ret;
	percpu_ref_get(&f->ref);
	percpu_ref_kill_and_confirm(&f->ref, ref_confirm);
	ret = !wait_test(&f->confirmed) || completion_done(&f->released) ?
		-EINVAL : 0;
	percpu_ref_put(&f->ref);
	ret = finish_fixture(f, 1) ?: ret;
	if (ret)
		return ret;

	f = &basic_fixture;
	ret = init_fixture(f, 0);
	if (ret)
		return ret;
	percpu_ref_kill(&f->ref);
	return finish_fixture(f, 0);
}

static int coordinator(void *unused)
{
	unsigned int i;
	int ret;

	ret = guard_case();
	if (ret) {
		pr_err("held sched-RCU guard FAIL %d\n", ret);
		goto out;
	}
	pr_info("CPU%d held sched-RCU across CPU%d kill; cross-CPU count and callback ordering PASS\n",
		reader_cpu, control_cpu);

	for (i = 0; i < RACE_ROUNDS; i++) {
		ret = stress_case(&race_fixtures[i]);
		if (ret) {
			pr_err("SMP race round %u FAIL %d\n", i, ret);
			goto out;
		}
	}
	pr_info("%u SMP rounds: held refs, racing get/put, %u post-confirm denies, one zero/release per round PASS\n",
		RACE_ROUNDS, RACE_ROUNDS * LATE_TRIES * 2);

	ret = atomic_and_basic_cases();
	if (!ret)
		pr_info("atomic-init, plain kill and unsupported init rejection PASS\n");
out:
	test_result = ret;
	complete(&test_done);
	park_worker();
	return 0;
}

static int __init test_ref_init(void)
{
	struct task_struct *task;
	int ret;

	control_cpu = cpumask_first(cpu_online_mask);
	reader_cpu = cpumask_next(control_cpu, cpu_online_mask);
	if (reader_cpu >= nr_cpu_ids) {
		pr_err("RESULT FAIL: at least two online CPUs required\n");
		return -ENODEV;
	}

	task = kthread_create(coordinator, NULL, "talkman-ref-test");
	if (IS_ERR(task)) {
		pr_err("RESULT FAIL: could not start coordinator\n");
		return PTR_ERR(task);
	}
	kthread_bind(task, control_cpu);
	wake_up_process(task);
	ret = wait_for_completion_timeout(&test_done, msecs_to_jiffies(22000)) ?
		test_result : -ETIMEDOUT;
	kthread_stop(task);
	if (ret)
		pr_err("RESULT FAIL %d\n", ret);
	else
		pr_info("RESULT PASS\n");
	return ret;
}
late_initcall(test_ref_init);
