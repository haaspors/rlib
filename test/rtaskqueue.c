#include <rlib/rlib.h>
#include <rlib/ros.h>
#include "oomhook.h"

static void
simple_adder (rpointer data, RTaskQueue * tq, RTask * task)
{
  rauint * counter = data;
  (void) tq;
  (void) task;
  r_atomic_uint_fetch_add (counter, 1);
}

RTEST (rtaskqueue, new, RTEST_FAST)
{
  RTaskQueue * tq;
  rauint counter;
  RTask * t;

  r_assert_cmpptr (r_task_queue_new (0, 1), ==, NULL);
  r_assert_cmpptr (r_task_queue_new (1, 0), ==, NULL);

  r_assert_cmpptr ((tq = r_task_queue_new (1, 1)), !=, NULL);
  r_assert_cmpuint (r_task_queue_group_count (tq), ==, 1);
  r_assert_cmpuint (r_task_queue_thread_count (tq), ==, 1);

  r_atomic_uint_store (&counter, 0);
  r_assert_cmpptr ((t = r_task_queue_add (tq, simple_adder, (rpointer)&counter, NULL)), !=, NULL);
  r_assert (r_task_wait (t));
  r_assert_cmpuint (r_atomic_uint_load (&counter), ==, 1);

  r_task_unref (t);
  r_task_queue_unref (tq);
}
RTEST_END;

static void
store_current (rpointer data, RTaskQueue * tq, RTask * task)
{
  RTaskQueue ** cur = data;
  (void) tq;
  (void) task;
  *cur = r_task_queue_current ();
}

RTEST (rtaskqueue, current, RTEST_FAST)
{
  RTaskQueue * tq, * cur = NULL;
  RTask * t;

  r_assert_cmpptr ((tq = r_task_queue_new (1, 1)), !=, NULL);

  r_assert_cmpptr (r_task_queue_current (), ==, NULL);
  r_assert_cmpptr (cur, ==, NULL);
  r_assert_cmpptr ((t = r_task_queue_add (tq, store_current, &cur, NULL)), !=, NULL);
  r_assert (r_task_wait (t));
  r_assert_cmpptr (r_task_queue_current (), ==, NULL);
  r_assert_cmpptr (cur, ==, tq);
  r_task_unref (t);
  r_task_queue_unref (tq);
}
RTEST_END;

static void
chain_adder (rpointer data, RTaskQueue * tq, RTask * task)
{
  RTask * t;

  (void) task;

  r_thread_yield ();
  r_assert_cmpptr ((t = r_task_queue_add (tq, simple_adder, data, NULL)), !=, NULL);
  r_task_unref (t);
  r_thread_yield ();
  r_assert_cmpptr ((t = r_task_queue_add (tq, simple_adder, data, NULL)), !=, NULL);
  r_task_unref (t);
  r_thread_yield ();
  r_assert_cmpptr ((t = r_task_queue_add (tq, simple_adder, data, NULL)), !=, NULL);
  r_task_unref (t);
  r_thread_yield ();
}

RTEST (rtaskqueue, chain, RTEST_FAST)
{
  RTaskQueue * tq;
  rauint counter;
  RTask * t[3];

  r_atomic_uint_store (&counter, 0);
  r_assert_cmpptr ((tq = r_task_queue_new (1, 1)), !=, NULL);

  r_assert_cmpptr ((t[0] = r_task_queue_add (tq, chain_adder, (rpointer)&counter, NULL)), !=, NULL);
  r_assert_cmpptr ((t[1] = r_task_queue_add (tq, chain_adder, (rpointer)&counter, NULL)), !=, NULL);
  r_assert_cmpptr ((t[2] = r_task_queue_add (tq, chain_adder, (rpointer)&counter, NULL)), !=, NULL);

  /* We can't use r_task_wait, as new tasks are added, and we should wait for them. */
  while (r_atomic_uint_load (&counter) < 9)
    r_thread_yield ();

  r_task_unref (t[0]);
  r_task_unref (t[1]);
  r_task_unref (t[2]);

  r_task_queue_unref (tq);
}
RTEST_END;


typedef struct {
  rauint * counter;
  rauint it;
} RTQTestCtx;

static void
chain_ctx (rpointer data, RTaskQueue * tq, RTask * task)
{
  RTQTestCtx * ctx = data;
  ruint old, new;

  r_thread_yield ();
  task = r_task_queue_add (tq, simple_adder, (rpointer)ctx->counter, NULL);

  r_thread_yield ();
  old = r_atomic_uint_load (&ctx->it);
  if (old > 0) {
    do {
      new = old - 1;
    } while (!r_atomic_uint_cmp_xchg_weak (&ctx->it, &old, new));
    if (new > 0)
      r_task_unref (r_task_queue_add_full (tq, 0, chain_ctx, data, NULL, task, NULL));
  }

  r_task_unref (task);
}

RTEST (rtaskqueue, dep, RTEST_FAST)
{
  RTaskQueue * tq;
  rauint counter;
  RTask * t[3];
  RTQTestCtx ctx[3] = {
    { &counter, 4 },
    { &counter, 10 },
    { &counter, 6 },
  };

  r_atomic_uint_store (&counter, 0);
  r_assert_cmpptr ((tq = r_task_queue_new (1, 4)), !=, NULL);
  r_assert_cmpuint (r_task_queue_thread_count (tq), ==, 4);

  r_assert_cmpptr ((t[0] = r_task_queue_add_full (tq, 0, chain_ctx, &ctx[0], NULL, NULL)), !=, NULL);
  r_assert_cmpptr ((t[1] = r_task_queue_add_full (tq, 0, chain_ctx, &ctx[1], NULL, t[0], NULL)), !=, NULL);
  r_assert_cmpptr ((t[2] = r_task_queue_add_full (tq, 0, chain_ctx, &ctx[2], NULL, t[1], NULL)), !=, NULL);

  /* We can't use r_task_wait, as new tasks are added, and we should wait for them. */
  while (r_atomic_uint_load (&counter) < 20)
    r_thread_yield ();

  r_task_unref (t[0]);
  r_task_unref (t[1]);
  r_task_unref (t[2]);
  r_task_queue_unref (tq);
}
RTEST_END;

RTEST (rtaskqueue, allocate_manually, RTEST_FAST)
{
  RTaskQueue * tq;
  rauint counter;
  RTask * t[3];
  RTQTestCtx ctx[3] = {
    { &counter, 10 },
    { &counter, 10 },
    { &counter, 10 },
  };

  r_atomic_uint_store (&counter, 0);
  r_assert_cmpptr ((tq = r_task_queue_new (1, 4)), !=, NULL);

  r_assert_cmpptr ((t[0] = r_task_queue_allocate (tq, chain_ctx, &ctx[0], NULL)), !=, NULL);
  r_assert_cmpptr ((t[1] = r_task_queue_allocate (tq, chain_ctx, &ctx[1], NULL)), !=, NULL);
  r_assert_cmpptr ((t[2] = r_task_queue_allocate (tq, chain_ctx, &ctx[2], NULL)), !=, NULL);

  r_assert (!r_task_add_dep (t[2], t[1], t[0], NULL));
  r_assert (!r_task_add_dep (t[1], t[0], NULL));

  r_assert (r_task_queue_add_task (tq, t[0]));
  r_assert (r_task_add_dep (t[1], t[0], NULL));
  r_assert (r_task_queue_add_task (tq, t[1]));
  r_assert (r_task_add_dep (t[2], t[1], t[0], NULL));
  r_assert (r_task_queue_add_task (tq, t[2]));

  /* We can't use r_task_wait, as new tasks are added, and we should wait for them. */
  while (r_atomic_uint_load (&counter) < 30)
    r_thread_yield ();

  r_task_unref (t[0]);
  r_task_unref (t[1]);
  r_task_unref (t[2]);
  r_task_queue_unref (tq);
}
RTEST_END;

typedef struct {
  RMutex mutex;
  RCond cond;
  rboolean func_running, wait;
} RTQWaitCtx;

static void
wait_func (rpointer data, RTaskQueue * tq, RTask * task)
{
  RTQWaitCtx * wctx = data;
  (void) tq;
  (void) task;

  r_mutex_lock (&wctx->mutex);
  wctx->func_running = TRUE;
  r_cond_signal (&wctx->cond);
  while (wctx->wait)
    r_cond_wait (&wctx->cond, &wctx->mutex);
  wctx->func_running = FALSE;
  r_mutex_unlock (&wctx->mutex);
}


RTEST (rtaskqueue, cancel_task, RTEST_FAST)
{
  RTaskQueue * tq;
  RTask * t;
  rauint counter;
  RTQWaitCtx wctx;

  r_atomic_uint_store (&counter, 0);
  r_assert_cmpptr ((tq = r_task_queue_new (1, 1)), !=, NULL);
  r_assert_cmpptr ((t = r_task_queue_allocate (tq, simple_adder, (rpointer)&counter, NULL)), !=, NULL);

  r_assert (!r_task_cancel (t, TRUE));
  r_assert (r_task_queue_add_task (tq, t));
  r_assert (r_task_cancel (t, TRUE));
  r_assert_cmpuint (r_atomic_uint_load (&counter), <=, 1);
  r_task_unref (t);

  r_atomic_uint_store (&counter, 0);
  r_assert_cmpptr ((t = r_task_queue_add (tq, simple_adder, (rpointer)&counter, NULL)), !=, NULL);
  r_assert (r_task_cancel (t, TRUE));
  r_assert_cmpuint (r_atomic_uint_load (&counter), <=, 1);
  r_task_unref (t);

  r_mutex_init (&wctx.mutex);
  r_cond_init (&wctx.cond);
  wctx.func_running = FALSE;
  wctx.wait = TRUE;

  r_assert_cmpptr ((t = r_task_queue_add (tq, wait_func, &wctx, NULL)), !=, NULL);
  r_mutex_lock (&wctx.mutex);
  while (!wctx.func_running)
    r_cond_wait (&wctx.cond, &wctx.mutex);

  wctx.wait = FALSE;
  r_cond_signal (&wctx.cond);
  r_assert (wctx.func_running);
  r_mutex_unlock (&wctx.mutex);

  /* Cancel and make sure task is finished! */
  r_assert (r_task_cancel (t, TRUE));
  r_assert (!wctx.func_running);
  r_task_unref (t);

  r_cond_clear (&wctx.cond);
  r_mutex_clear (&wctx.mutex);

  r_task_queue_unref (tq);
}
RTEST_END;

/* NUMA-pinned task groups depend on node topology, which Android doesn't expose. */
#if !defined (R_OS_ANDROID)
RTEST (rtaskqueue, group_numa_node, RTEST_FAST)
{
  RTaskQueue * tq;
  rauint counter;
  RTask * t;

  r_atomic_uint_store (&counter, 0);
  r_assert_cmpptr ((tq = r_task_queue_new_pin_and_group_on_numa_node (NULL, 2)), !=, NULL);
  r_assert_cmpuint (r_task_queue_group_count (tq), ==, r_sys_node_count_with_allowed_cpus ());
  r_assert_cmpuint (r_task_queue_thread_count (tq), ==, r_sys_node_count_with_allowed_cpus () * 2);

  r_assert_cmpptr ((t = r_task_queue_add (tq, simple_adder, (rpointer)&counter, NULL)), !=, NULL);
  r_assert (r_task_wait (t));
  r_assert_cmpuint (r_atomic_uint_load (&counter), ==, 1);

  r_task_unref (t);
  r_task_queue_unref (tq);
}
RTEST_END;

RTEST (rtaskqueue, pin_on_cpu_group_numa_node, RTEST_FAST)
{
  RTaskQueue * tq;
  rauint counter;
  RTask * t;

  r_atomic_uint_store (&counter, 0);
  r_assert_cmpptr ((tq = r_task_queue_new_pin_on_cpu_group_numa_node (NULL)), !=, NULL);
  r_assert_cmpuint (r_task_queue_group_count (tq), ==, r_sys_node_count_with_allowed_cpus ());
  r_assert_cmpuint (r_task_queue_thread_count (tq), ==, r_sys_cpu_allowed_count ());

  r_assert_cmpptr ((t = r_task_queue_add (tq, simple_adder, (rpointer)&counter, NULL)), !=, NULL);
  r_assert (r_task_wait (t));
  r_assert_cmpuint (r_atomic_uint_load (&counter), ==, 1);

  r_task_unref (t);
  r_task_queue_unref (tq);
}
RTEST_END;
#endif /* !R_OS_ANDROID */

RTEST (rtaskqueue, pin_on_each_cpu, RTEST_FAST)
{
  RTaskQueue * tq;
  rauint counter;
  RTask * t;
  RBitset * cpuset;

  r_assert (r_bitset_init_stack (cpuset, r_sys_cpu_max_count ()));
  r_assert (r_sys_cpuset_allowed (cpuset));

  r_atomic_uint_store (&counter, 0);
  r_assert_cmpptr (r_task_queue_new_pin_on_each_cpu (NULL, 0), ==, NULL);
  r_assert_cmpptr ((tq = r_task_queue_new_pin_on_each_cpu (NULL, 2)), !=, NULL);
  r_assert_cmpuint (r_task_queue_group_count (tq), >, 0);
  r_assert_cmpuint (r_task_queue_group_count (tq), <=, 2);
  r_assert_cmpuint (r_task_queue_thread_count (tq), ==, r_bitset_popcount (cpuset));

  r_assert_cmpptr ((t = r_task_queue_add (tq, simple_adder, (rpointer)&counter, NULL)), !=, NULL);
  r_assert (r_task_wait (t));
  r_assert_cmpuint (r_atomic_uint_load (&counter), ==, 1);

  r_task_unref (t);
  r_task_queue_unref (tq);
}
RTEST_END;

static RTaskQueue *
r_test_tq_new_plain (void)
{
  return r_task_queue_new (2, 2);
}

#if !defined (R_OS_ANDROID)
static RTaskQueue *
r_test_tq_new_group_numa_node (void)
{
  return r_task_queue_new_pin_and_group_on_numa_node (NULL, 2);
}

static RTaskQueue *
r_test_tq_new_cpu_group_numa_node (void)
{
  return r_task_queue_new_pin_on_cpu_group_numa_node (NULL);
}

static RTaskQueue *
r_test_tq_new_each_cpu_group_numa_node (void)
{
  return r_task_queue_new_pin_on_each_cpu_group_numa_node (NULL);
}
#endif

static RTaskQueue *
r_test_tq_new_each_cpu (void)
{
  return r_task_queue_new_pin_on_each_cpu (NULL, 2);
}

/* With each second CPU, a group picked by the number of the CPU has none. */
static RTaskQueue *
r_test_tq_new_some_cpus (void)
{
  RBitset * cpuset;
  rsize i, n;

  r_assert (r_bitset_init_stack (cpuset, r_sys_cpuset_max ()));
  if (!r_sys_cpuset_allowed (cpuset))
    return NULL;
  for (i = n = 0; i < cpuset->bits; i++) {
    if (r_bitset_is_bit_set (cpuset, i))
      r_assert (r_bitset_set_bit (cpuset, i, (n++ % 2) == 0));
  }
  return r_task_queue_new_pin_on_each_cpu (cpuset, 2);
}

static const struct {
  RTaskQueue * (*create) (void);
  ruint oommax;
} r_test_tq_new_oom[] = {
  { r_test_tq_new_plain, 1 },
  { r_test_tq_new_plain, RUINT_MAX },
  { r_test_tq_new_each_cpu, 1 },
  { r_test_tq_new_each_cpu, RUINT_MAX },
#if !defined (R_OS_ANDROID)
  { r_test_tq_new_group_numa_node, 1 },
  { r_test_tq_new_group_numa_node, RUINT_MAX },
  { r_test_tq_new_cpu_group_numa_node, 1 },
  { r_test_tq_new_cpu_group_numa_node, RUINT_MAX },
  { r_test_tq_new_each_cpu_group_numa_node, 1 },
  { r_test_tq_new_each_cpu_group_numa_node, RUINT_MAX },
#endif
  { r_test_tq_new_some_cpus, 1 },
};

/* Each group of a queue runs its tasks, or there is no queue. */
RTEST_LOOP (rtaskqueue, new_out_of_memory, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tq_new_oom))
{
  ruint n = 0, failed;

  r_test_oom_install ();
  r_test_oom_max = r_test_tq_new_oom[__i].oommax;
  do {
    RTaskQueue * tq;
    rauint counter;
    ruint g;

    r_test_oom_arm (n++);
    tq = r_test_tq_new_oom[__i].create ();
    failed = r_test_oom_disarm ();
    r_assert (tq != NULL || failed > 0);

    r_atomic_uint_store (&counter, 0);
    for (g = 0; tq != NULL && g < r_task_queue_group_count (tq); g++) {
      RTask * t = r_task_queue_add_full (tq, g, simple_adder, (rpointer)&counter, NULL, NULL);
      r_assert_cmpptr (t, !=, NULL);
      r_assert (r_task_wait (t));
      r_task_unref (t);
      r_assert_cmpuint (r_atomic_uint_load (&counter), ==, g + 1);
    }
    if (tq != NULL)
      r_task_queue_unref (tq);
  } while (failed > 0);
  r_test_oom_uninstall ();
}
RTEST_END;

/* A task that can't be queued is refused, rather than never run. */
RTEST (rtaskqueue, add_out_of_memory, RTEST_FAST)
{
  RTaskQueue * tq;
  RTask * t;
  rauint counter;
  ruint n = 0, failed;

  r_test_oom_install ();
  r_assert_cmpptr ((tq = r_task_queue_new (1, 1)), !=, NULL);
  r_atomic_uint_store (&counter, 0);

  do {
    r_test_oom_arm (n++);
    t = r_task_queue_add (tq, simple_adder, (rpointer)&counter, NULL);
    failed = r_test_oom_disarm ();
    r_assert_cmpint (t != NULL, ==, failed == 0);
  } while (t == NULL);
  r_assert_cmpuint (n, >, 1);

  r_assert (r_task_wait (t));
  r_assert_cmpuint (r_atomic_uint_load (&counter), ==, 1);
  r_task_unref (t);
  r_task_queue_unref (tq);
  r_test_oom_uninstall ();
}
RTEST_END;

static void
r_test_tq_wait_for (rauint * v)
{
  while (r_atomic_uint_load (v) == 0)
    r_thread_yield ();
}

static void
r_test_tq_wait_task (rpointer data, RTaskQueue * tq, RTask * task)
{
  (void) tq;
  (void) task;
  r_test_tq_wait_for (data);
}

static const rboolean r_test_tq_dep_cancelled[] = { FALSE, TRUE };

/* A group gets to know when what it waits for in another one has finished. */
RTEST_LOOP (rtaskqueue, dep_in_other_group, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tq_dep_cancelled))
{
  RTaskQueue * tq;
  RTask * first, * dep, * task;
  rauint go, counter;

  r_atomic_uint_store (&go, 0);
  r_atomic_uint_store (&counter, 0);
  r_assert_cmpptr ((tq = r_task_queue_new (2, 1)), !=, NULL);
  r_assert_cmpptr ((first = r_task_queue_add_full (tq, 0, r_test_tq_wait_task, (rpointer) &go, NULL, NULL)), !=, NULL);
  r_assert_cmpptr ((dep = r_task_queue_add_full (tq, 0, simple_adder, (rpointer)&counter, NULL, NULL)), !=, NULL);
  r_assert_cmpptr ((task = r_task_queue_add_full (tq, 1, simple_adder, (rpointer)&counter, NULL, dep, NULL)), !=, NULL);
  r_thread_usleep (10 * 1000);
  r_assert_cmpuint (r_atomic_uint_load (&counter), ==, 0);

  if (r_test_tq_dep_cancelled[__i])
    r_assert (r_task_cancel (dep, FALSE));
  else
    r_atomic_uint_store (&go, 1);
  r_assert (r_task_wait (task));
  r_assert_cmpuint (r_atomic_uint_load (&counter), ==, r_test_tq_dep_cancelled[__i] ? 1 : 2);
  r_atomic_uint_store (&go, 1);

  r_task_unref (task);
  r_task_unref (dep);
  r_task_unref (first);
  r_task_queue_unref (tq);
}
RTEST_END;

typedef struct {
  rauint started, go, ended, seen;
} RTestTQRunning;

static void
r_test_tq_running_task (rpointer data, RTaskQueue * tq, RTask * task)
{
  RTestTQRunning * r = data;
  (void) tq;
  (void) task;
  r_atomic_uint_store (&r->started, 1);
  r_test_tq_wait_for (&r->go);
  r_thread_usleep (10 * 1000);
  r_atomic_uint_store (&r->ended, 1);
}

static void
r_test_tq_after_running_task (rpointer data, RTaskQueue * tq, RTask * task)
{
  RTestTQRunning * r = data;
  (void) tq;
  (void) task;
  r_atomic_uint_store (&r->seen, 1 + r_atomic_uint_load (&r->ended));
}

static rboolean
r_test_tq_cancel_and_wait (RTask * task)
{
  return r_task_cancel (task, TRUE);
}

static rboolean (* const r_test_tq_wait_funcs[]) (RTask *) = { r_task_wait, r_test_tq_cancel_and_wait };

/* What has started is only finished when it returns, for who waits and for what depends on it. */
RTEST_LOOP (rtaskqueue, cancel_running_task, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tq_wait_funcs))
{
  RTaskQueue * tq;
  RTask * running, * task;
  RTestTQRunning r;

  r_atomic_uint_store (&r.started, 0);
  r_atomic_uint_store (&r.go, 0);
  r_atomic_uint_store (&r.ended, 0);
  r_atomic_uint_store (&r.seen, 0);
  r_assert_cmpptr ((tq = r_task_queue_new (2, 1)), !=, NULL);
  r_assert_cmpptr ((running = r_task_queue_add_full (tq, 0, r_test_tq_running_task, &r, NULL, NULL)), !=, NULL);
  r_assert_cmpptr ((task = r_task_queue_add_full (tq, 1, r_test_tq_after_running_task, &r, NULL, running, NULL)), !=, NULL);
  r_test_tq_wait_for (&r.started);

  r_assert (r_task_cancel (running, FALSE));
  r_atomic_uint_store (&r.go, 1);
  r_assert (r_test_tq_wait_funcs[__i] (running));
  r_assert_cmpuint (r_atomic_uint_load (&r.ended), ==, 1);
  r_assert (r_task_wait (task));
  r_assert_cmpuint (r_atomic_uint_load (&r.seen), ==, 2);

  r_task_unref (task);
  r_task_unref (running);
  r_task_queue_unref (tq);
}
RTEST_END;

/* A task runs once, so it can't be added again, whatever has become of it. */
RTEST (rtaskqueue, add_twice, RTEST_FAST)
{
  RTaskQueue * tq;
  RTask * running, * queued, * cancelled;
  RTestTQRunning r;
  rauint counter;

  r_atomic_uint_store (&r.started, 0);
  r_atomic_uint_store (&r.go, 0);
  r_atomic_uint_store (&counter, 0);
  r_assert_cmpptr ((tq = r_task_queue_new (2, 1)), !=, NULL);
  r_assert_cmpptr ((running = r_task_queue_allocate (tq, r_test_tq_running_task, &r, NULL)), !=, NULL);
  r_assert_cmpptr ((queued = r_task_queue_allocate (tq, simple_adder, (rpointer)&counter, NULL)), !=, NULL);
  r_assert_cmpptr ((cancelled = r_task_queue_allocate (tq, simple_adder, (rpointer)&counter, NULL)), !=, NULL);
  r_assert (!r_task_queue_add_task_with_group (tq, running, 2));
  r_assert (r_task_queue_add_task_with_group (tq, running, 0));
  r_assert (r_task_queue_add_task_with_group (tq, queued, 0));
  r_assert (r_task_queue_add_task_with_group (tq, cancelled, 0));
  r_assert (r_task_cancel (cancelled, FALSE));
  r_test_tq_wait_for (&r.started);

  r_assert (!r_task_queue_add_task_with_group (tq, running, 1));
  r_assert (!r_task_queue_add_task_with_group (tq, queued, 1));
  r_assert (!r_task_queue_add_task_with_group (tq, cancelled, 1));
  r_assert_cmpuint (r_task_queue_queued_tasks (tq), ==, 2);

  r_atomic_uint_store (&r.go, 1);
  r_assert (r_task_wait (running));
  r_assert (r_task_wait (queued));
  r_assert (!r_task_queue_add_task (tq, running));
  r_assert (!r_task_queue_add_task (tq, queued));

  r_task_unref (cancelled);
  r_task_unref (queued);
  r_task_unref (running);
  r_task_queue_unref (tq);
  r_assert_cmpuint (r_atomic_uint_load (&counter), ==, 1);
}
RTEST_END;

RTEST (rtaskqueue, add_again_with_memory, RTEST_FAST)
{
  RTaskQueue * tq;
  RTask * task;
  rauint counter;

  r_atomic_uint_store (&counter, 0);
  r_test_oom_install ();
  r_assert_cmpptr ((tq = r_task_queue_new (1, 1)), !=, NULL);
  r_assert_cmpptr ((task = r_task_queue_allocate (tq, simple_adder, (rpointer)&counter, NULL)), !=, NULL);

  r_test_oom_arm (0);
  r_assert (!r_task_queue_add_task (tq, task));
  r_assert_cmpuint (r_test_oom_disarm (), >, 0);
  r_assert (!r_task_cancel (task, FALSE));

  r_assert (r_task_queue_add_task (tq, task));
  r_assert (r_task_wait (task));
  r_assert_cmpuint (r_atomic_uint_load (&counter), ==, 1);
  r_task_unref (task);
  r_task_queue_unref (tq);
  r_test_oom_uninstall ();
}
RTEST_END;

typedef struct {
  RTaskQueue * tq;
  RTask * task;
  rauint ready, added;
} RTestTQAdd;

static void
r_test_tq_add_task (RTestTQAdd * a, ruint group)
{
  r_atomic_uint_fetch_add (&a->ready, 1);
  while (r_atomic_uint_load (&a->ready) < 2)
    r_thread_yield ();
  if (r_task_queue_add_task_with_group (a->tq, a->task, group))
    r_atomic_uint_fetch_add (&a->added, 1);
}

static void
r_test_tq_adding_task (rpointer data, RTaskQueue * tq, RTask * task)
{
  (void) tq;
  (void) task;
  r_test_tq_add_task (data, 1);
}

/* Two threads add the same task, each to a group of its own. */
RTEST (rtaskqueue, add_twice_at_once, RTEST_FAST)
{
  RTaskQueue * other;
  RTestTQAdd a;
  rauint counter;
  ruint i;

  r_assert_cmpptr ((a.tq = r_task_queue_new (2, 1)), !=, NULL);
  r_assert_cmpptr ((other = r_task_queue_new (1, 1)), !=, NULL);
  for (i = 0; i < 1000; i++) {
    RTask * adding;

    r_atomic_uint_store (&a.ready, 0);
    r_atomic_uint_store (&a.added, 0);
    r_atomic_uint_store (&counter, 0);
    r_assert_cmpptr ((a.task = r_task_queue_allocate (a.tq, simple_adder, (rpointer)&counter, NULL)), !=, NULL);
    r_assert_cmpptr ((adding = r_task_queue_add (other, r_test_tq_adding_task, &a, NULL)), !=, NULL);
    r_test_tq_add_task (&a, 0);
    r_assert (r_task_wait (adding));
    r_assert (r_task_wait (a.task));
    r_assert_cmpuint (r_atomic_uint_load (&a.added), ==, 1);
    r_assert_cmpuint (r_atomic_uint_load (&counter), ==, 1);
    r_task_unref (adding);
    r_task_unref (a.task);
  }
  r_task_queue_unref (other);
  r_task_queue_unref (a.tq);
}
RTEST_END;

/* Those behind a cancelled task don't wait for what it depended on. */
RTEST (rtaskqueue, cancel_first_in_group, RTEST_FAST)
{
  RTaskQueue * tq;
  RTask * dep, * task, * behind;
  rauint go, counter;

  r_atomic_uint_store (&go, 0);
  r_atomic_uint_store (&counter, 0);
  r_assert_cmpptr ((tq = r_task_queue_new (2, 1)), !=, NULL);
  r_assert_cmpptr ((dep = r_task_queue_add_full (tq, 0, r_test_tq_wait_task, (rpointer) &go, NULL, NULL)), !=, NULL);
  r_assert_cmpptr ((task = r_task_queue_add_full (tq, 1, simple_adder, (rpointer)&counter, NULL, dep, NULL)), !=, NULL);
  r_assert_cmpptr ((behind = r_task_queue_add_full (tq, 1, simple_adder, (rpointer)&counter, NULL, NULL)), !=, NULL);
  r_thread_usleep (10 * 1000);
  r_assert_cmpuint (r_atomic_uint_load (&counter), ==, 0);

  r_assert (r_task_cancel (task, FALSE));
  r_assert (r_task_wait (behind));
  r_assert_cmpuint (r_atomic_uint_load (&counter), ==, 1);
  r_atomic_uint_store (&go, 1);

  r_task_unref (behind);
  r_task_unref (task);
  r_task_unref (dep);
  r_task_queue_unref (tq);
}
RTEST_END;

typedef struct {
  rauint counter;
  ruint seen;
} RTestTQSeen;

static void
r_test_tq_see (rpointer data, RTaskQueue * tq, RTask * task)
{
  RTestTQSeen * s = data;
  (void) tq;
  (void) task;
  s->seen = r_atomic_uint_load (&s->counter);
}

/* The threads of the group may start the task at any time. */
RTEST (rtaskqueue, dep_of_queued_task, RTEST_FAST)
{
  RTaskQueue * tq;
  RTask * dep, * task;
  RTestTQSeen s;
  ruint i;

  r_assert_cmpptr ((tq = r_task_queue_new (2, 2)), !=, NULL);
  for (i = 0; i < 1000; i++) {
    rboolean added;

    r_atomic_uint_store (&s.counter, 0);
    s.seen = 0;
    r_assert_cmpptr ((dep = r_task_queue_add_full (tq, 0, simple_adder, (rpointer)&s.counter, NULL, NULL)), !=, NULL);
    r_assert_cmpptr ((task = r_task_queue_add_full (tq, 1, r_test_tq_see, &s, NULL, NULL)), !=, NULL);
    added = r_task_add_dep (task, dep, NULL);
    r_assert (r_task_wait (task));
    r_assert (r_task_wait (dep));
    if (added)
      r_assert_cmpuint (s.seen, ==, 1);
    r_assert (!r_task_add_dep (task, dep, NULL));
    r_task_unref (task);
    r_task_unref (dep);
  }
  r_task_queue_unref (tq);
}
RTEST_END;

RTEST (rtaskqueue, queued_tasks, RTEST_FAST)
{
  RTaskQueue * tq;
  RTask * task;
  RTestTQRunning r;
  ruint i;

  r_atomic_uint_store (&r.started, 0);
  r_atomic_uint_store (&r.go, 0);
  r_atomic_uint_store (&r.seen, 0);
  r_assert_cmpptr ((tq = r_task_queue_new (2, 1)), !=, NULL);
  r_assert_cmpuint (r_task_queue_queued_tasks (tq), ==, 0);
  r_assert_cmpptr ((task = r_task_queue_add_full (tq, 0, r_test_tq_running_task, &r, NULL, NULL)), !=, NULL);
  r_test_tq_wait_for (&r.started);
  for (i = 0; i < r_task_queue_group_count (tq); i++) {
    RTask * t;
    r_assert_cmpptr ((t = r_task_queue_add_full (tq, i, simple_adder, (rpointer)&r.seen, NULL, task, NULL)), !=, NULL);
    r_task_unref (t);
    r_assert_cmpuint (r_task_queue_queued_tasks (tq), ==, i + 1);
  }

  r_atomic_uint_store (&r.go, 1);
  while (r_task_queue_queued_tasks (tq) > 0)
    r_thread_yield ();
  r_task_unref (task);
  r_task_queue_unref (tq);
}
RTEST_END;

/* Nobody would tell the queue that a task in another one has finished. */
RTEST (rtaskqueue, dep_in_other_queue, RTEST_FAST)
{
  RTaskQueue * tq, * other;
  RTask * dep;
  rauint counter;

  r_atomic_uint_store (&counter, 0);
  r_assert_cmpptr ((tq = r_task_queue_new (1, 1)), !=, NULL);
  r_assert_cmpptr ((other = r_task_queue_new (1, 1)), !=, NULL);
  r_assert_cmpptr ((dep = r_task_queue_add (other, simple_adder, (rpointer)&counter, NULL)), !=, NULL);
  r_assert_cmpptr (r_task_queue_add_full (tq, 0, simple_adder, (rpointer)&counter, NULL, dep, NULL), ==, NULL);
  r_assert (r_task_wait (dep));

  r_task_unref (dep);
  r_task_queue_unref (other);
  r_task_queue_unref (tq);
}
RTEST_END;

static void
r_test_tq_unref_task (rpointer data, RTaskQueue * tq, RTask * task)
{
  r_test_tq_wait_task (data, tq, task);
  r_task_queue_unref (tq);
}

static void
r_test_tq_nothing (rpointer data, RTaskQueue * tq, RTask * task)
{
  (void) data;
  (void) tq;
  (void) task;
}

static void
r_test_tq_set (rpointer data)
{
  r_atomic_uint_store ((rauint *)data, 1);
}

typedef struct {
  RTaskQueue * tq;
  ruint group, threads;
  rauint added, refused, counter;
} RTestTQNotify;

static void
r_test_tq_notify_init (RTestTQNotify * notify, RTaskQueue * tq, ruint group)
{
  notify->tq = tq;
  notify->group = group;
  notify->threads = RUINT_MAX;
  r_atomic_uint_store (&notify->added, 0);
  r_atomic_uint_store (&notify->refused, 0);
  r_atomic_uint_store (&notify->counter, 0);
}

static void
r_test_tq_notify_add (rpointer data)
{
  RTestTQNotify * notify = data;
  RTask * t;

  notify->threads = r_task_queue_thread_count (notify->tq);
  if ((t = r_task_queue_add_full (notify->tq, notify->group, simple_adder,
          (rpointer)&notify->counter, NULL, NULL)) != NULL) {
    r_task_unref (t);
    r_atomic_uint_store (&notify->added, 1);
  } else {
    r_atomic_uint_store (&notify->refused, 1);
  }
}

static const struct {
  ruint group;
  rboolean cancel;
} r_test_tq_notify[] = {
  { 0, FALSE },
  { 0, TRUE },
  { 1, FALSE },
  { 1, TRUE },
};

/* The data of a task is let go of by the queue, and that adds another task to it. */
RTEST_LOOP (rtaskqueue, add_in_datanotify, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tq_notify))
{
  RTaskQueue * tq;
  RTask * first, * task;
  RTestTQNotify notify;
  rauint go;

  r_atomic_uint_store (&go, 0);
  r_assert_cmpptr ((tq = r_task_queue_new (2, 1)), !=, NULL);
  r_test_tq_notify_init (&notify, tq, r_test_tq_notify[__i].group);
  r_assert_cmpptr ((first = r_task_queue_add_full (tq, 0, r_test_tq_wait_task, (rpointer) &go, NULL, NULL)), !=, NULL);
  r_assert_cmpptr ((task = r_task_queue_add_full (tq, 0, r_test_tq_nothing, &notify,
          r_test_tq_notify_add, NULL)), !=, NULL);
  if (r_test_tq_notify[__i].cancel)
    r_assert (r_task_cancel (task, FALSE));
  r_task_unref (task);
  r_task_unref (first);
  r_atomic_uint_store (&go, 1);

  r_test_tq_wait_for (&notify.counter);
  r_task_queue_unref (tq);
  r_assert_cmpuint (notify.threads, ==, 2);
  r_assert_cmpuint (r_atomic_uint_load (&notify.added), ==, 1);
  r_assert_cmpuint (r_atomic_uint_load (&notify.counter), ==, 1);
}
RTEST_END;

static const ruint r_test_tq_notify_groups[] = { 0, 1 };

/* The same for a task that is still there when the queue is freed: nothing would run the other. */
RTEST_LOOP (rtaskqueue, add_in_datanotify_when_freed, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tq_notify_groups))
{
  RTaskQueue * tq;
  RTask * first, * task, * last;
  RTestTQNotify notify;
  rauint go;

  r_atomic_uint_store (&go, 0);
  r_assert_cmpptr ((tq = r_task_queue_new (2, 1)), !=, NULL);
  r_test_tq_notify_init (&notify, tq, r_test_tq_notify_groups[__i]);
  r_assert_cmpptr ((first = r_task_queue_add_full (tq, 1, r_test_tq_wait_task, (rpointer) &go, NULL, NULL)), !=, NULL);
  r_assert_cmpptr ((task = r_task_queue_add_full (tq, 1, r_test_tq_nothing, &notify,
          r_test_tq_notify_add, NULL)), !=, NULL);
  r_assert_cmpptr ((last = r_task_queue_add_full (tq, 1, r_test_tq_nothing, NULL, NULL, NULL)), !=, NULL);
  /* It is never run, as it waits for the one behind it. */
  r_assert (r_task_add_dep (task, last, NULL));
  r_atomic_uint_store (&go, 1);
  r_assert (r_task_wait (first));
  r_task_unref (last);
  r_task_unref (task);
  r_task_unref (first);

  r_task_queue_unref (tq);
  r_assert_cmpuint (notify.threads, ==, 0);
  r_assert_cmpuint (r_atomic_uint_load (&notify.refused), ==, 1);
  r_assert_cmpuint (r_atomic_uint_load (&notify.added), ==, 0);
  r_assert_cmpuint (r_atomic_uint_load (&notify.counter), ==, 0);
}
RTEST_END;

/* The end of a long chain keeps all of it, which is too much to free on the stack at once. */
RTEST (rtaskqueue, free_long_chain, RTEST_FAST)
{
  RTaskQueue * tq;
  RTask * first, * head, * prev, * task;
  rauint go;
  ruint i;

  r_atomic_uint_store (&go, 0);
  r_assert_cmpptr ((tq = r_task_queue_new (1, 1)), !=, NULL);
  r_assert_cmpptr ((first = r_task_queue_add (tq, r_test_tq_wait_task, (rpointer) &go, NULL)), !=, NULL);
  r_assert_cmpptr ((head = r_task_queue_add (tq, r_test_tq_nothing, NULL, NULL)), !=, NULL);
  prev = r_task_ref (head);
  for (i = 0; i < 200000; i++) {
    r_assert_cmpptr ((task = r_task_queue_add_full (tq, 0, r_test_tq_nothing, NULL, NULL, prev, NULL)), !=, NULL);
    r_task_unref (prev);
    prev = task;
  }
  r_task_unref (prev);
  /* It is never run, as it waits for the one behind it. */
  r_assert_cmpptr ((task = r_task_queue_add (tq, r_test_tq_nothing, NULL, NULL)), !=, NULL);
  r_assert (r_task_add_dep (head, task, NULL));
  r_task_unref (task);
  r_task_unref (head);

  r_atomic_uint_store (&go, 1);
  r_assert (r_task_wait (first));
  r_task_unref (first);
  r_task_queue_unref (tq);
}
RTEST_END;

/* A task that was kept has either run or was cancelled when its queue is gone. */
RTEST (rtaskqueue, task_after_queue, RTEST_FAST)
{
  RTaskQueue * tq;
  RTask * first, * task, * last;
  RTestTQNotify notify;
  rauint go, counter;

  r_atomic_uint_store (&go, 0);
  r_atomic_uint_store (&counter, 0);
  r_assert_cmpptr ((tq = r_task_queue_new (1, 1)), !=, NULL);
  r_test_tq_notify_init (&notify, tq, 0);
  r_assert_cmpptr ((first = r_task_queue_add (tq, r_test_tq_wait_task, (rpointer) &go, NULL)), !=, NULL);
  r_assert_cmpptr ((task = r_task_queue_add (tq, r_test_tq_nothing, &notify, r_test_tq_notify_add)), !=, NULL);
  r_assert_cmpptr ((last = r_task_queue_add (tq, simple_adder, (rpointer)&counter, NULL)), !=, NULL);
  /* It is never run, as it waits for the one behind it. */
  r_assert (r_task_add_dep (task, last, NULL));
  r_atomic_uint_store (&go, 1);
  r_assert (r_task_wait (first));
  r_task_queue_unref (tq);

  r_assert (r_task_wait (first));
  r_assert (r_task_cancel (first, TRUE));
  r_assert (r_task_wait (task));
  r_assert (r_task_cancel (task, TRUE));
  r_assert (r_task_wait (last));
  r_assert_cmpuint (r_atomic_uint_load (&counter), ==, 0);
  r_task_unref (last);
  r_assert_cmpuint (r_atomic_uint_load (&notify.refused), ==, 0);
  r_task_unref (task);
  r_assert_cmpuint (r_atomic_uint_load (&notify.refused), ==, 1);
  r_assert_cmpuint (r_atomic_uint_load (&notify.added), ==, 0);
  r_task_unref (first);
}
RTEST_END;

static void
r_test_tq_start_and_unref_task (rpointer data, RTaskQueue * tq, RTask * task)
{
  (void) task;
  r_atomic_uint_store ((rauint *)data, 1);
  r_task_queue_unref (tq);
}

/* The queue is freed by another thread, and may be gone before the wait is over. */
RTEST_LOOP (rtaskqueue, wait_for_task_that_frees, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tq_wait_funcs))
{
  ruint i;

  for (i = 0; i < 200; i++) {
    RTaskQueue * tq;
    RTask * task;
    rauint started;

    r_atomic_uint_store (&started, 0);
    r_assert_cmpptr ((tq = r_task_queue_new (1, 1)), !=, NULL);
    r_assert_cmpptr ((task = r_task_queue_add (tq, r_test_tq_start_and_unref_task, (rpointer) &started, NULL)), !=, NULL);
    r_test_tq_wait_for (&started);
    r_assert (r_test_tq_wait_funcs[__i] (task));
    r_task_unref (task);
  }
}
RTEST_END;

static void
r_test_tq_unref_later_task (rpointer data, RTaskQueue * tq, RTask * task)
{
  (void) data;
  (void) task;
  r_thread_usleep (10 * 1000);
  r_task_queue_unref (tq);
}

/* What is waited for is never run, as the queue is freed. */
RTEST (rtaskqueue, wait_as_queue_is_freed, RTEST_FAST)
{
  RTaskQueue * tq;
  RTask * first, * task, * last, * freeing;
  rauint go, counter;

  r_atomic_uint_store (&go, 0);
  r_atomic_uint_store (&counter, 0);
  r_assert_cmpptr ((tq = r_task_queue_new (2, 1)), !=, NULL);
  r_assert_cmpptr ((first = r_task_queue_add_full (tq, 1, r_test_tq_wait_task, (rpointer) &go, NULL, NULL)), !=, NULL);
  r_assert_cmpptr ((task = r_task_queue_add_full (tq, 1, simple_adder, (rpointer)&counter, NULL, NULL)), !=, NULL);
  r_assert_cmpptr ((last = r_task_queue_add_full (tq, 1, simple_adder, (rpointer)&counter, NULL, NULL)), !=, NULL);
  /* It is never run, as it waits for the one behind it. */
  r_assert (r_task_add_dep (task, last, NULL));
  r_atomic_uint_store (&go, 1);
  r_assert (r_task_wait (first));

  r_assert_cmpptr ((freeing = r_task_queue_add_full (tq, 0, r_test_tq_unref_later_task, NULL, NULL, NULL)), !=, NULL);
  r_assert (r_task_wait (task));
  r_assert (r_task_wait (last));
  r_assert_cmpuint (r_atomic_uint_load (&counter), ==, 0);
  r_task_unref (freeing);
  r_task_unref (last);
  r_task_unref (task);
  r_task_unref (first);
}
RTEST_END;

static void
r_test_tq_add_until_refused_task (rpointer data, RTaskQueue * tq, RTask * task)
{
  RTask * t;
  (void) task;

  while ((t = r_task_queue_add_full (tq, 1, r_test_tq_nothing, NULL, NULL, NULL)) != NULL) {
    r_task_unref (t);
    r_atomic_uint_store ((rauint *)data, 1);
    r_thread_usleep (1000);
  }
}

/* Nothing that is added while the queue waits for its tasks to end would be run. */
RTEST (rtaskqueue, add_as_queue_is_freed, RTEST_FAST)
{
  RTaskQueue * tq;
  RTask * task;
  rauint added;

  r_atomic_uint_store (&added, 0);
  r_assert_cmpptr ((tq = r_task_queue_new (2, 1)), !=, NULL);
  r_assert_cmpptr ((task = r_task_queue_add_full (tq, 0, r_test_tq_add_until_refused_task, (rpointer) &added, NULL, NULL)), !=, NULL);
  r_task_unref (task);
  r_test_tq_wait_for (&added);
  r_task_queue_unref (tq);
}
RTEST_END;

/* A task has the last reference to the queue that runs it. */
RTEST (rtaskqueue, unref_in_task, RTEST_FAST)
{
  RTaskQueue * tq;
  RTask * first, * second;
  rauint go, freed;

  r_atomic_uint_store (&go, 0);
  r_atomic_uint_store (&freed, 0);
  r_assert_cmpptr ((tq = r_task_queue_new (1, 2)), !=, NULL);
  r_assert_cmpptr ((first = r_task_queue_add (tq, r_test_tq_unref_task, (rpointer) &go, NULL)), !=, NULL);
  r_assert_cmpptr ((second = r_task_queue_add_full (tq, 0, r_test_tq_nothing, (rpointer) &freed,
          r_test_tq_set, first, NULL)), !=, NULL);
  r_task_unref (first);
  r_task_unref (second);
  r_atomic_uint_store (&go, 1);
  /* Whether it is run or not. */
  r_test_tq_wait_for (&freed);
}
RTEST_END;
