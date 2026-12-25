#include <rlib/rlib.h>
#include <rlib/ros.h>

#ifdef RLIB_HAVE_THREADS
#include "oomhook.h"

RTEST_FIXTURE_STRUCT (rthreadpool)
{
  RCond startcond;
  RCond joincond;
  RMutex mutex;
  rboolean running;
};

RTEST_FIXTURE_SETUP (rthreadpool)
{
  r_mutex_init (&fixture->mutex);
  r_cond_init (&fixture->startcond);
  r_cond_init (&fixture->joincond);
  fixture->running = TRUE;
}

RTEST_FIXTURE_TEARDOWN (rthreadpool)
{
  r_cond_clear (&fixture->startcond);
  r_cond_clear (&fixture->joincond);
  r_mutex_clear (&fixture->mutex);
}

static rpointer
rthreadpool_test_wait_thread_func (rpointer common, rpointer spec)
{
  struct rthreadpool_data * fixture = common;
  (void) spec;

  r_mutex_lock (&fixture->mutex);
  /* Signal thread is started. */
  r_cond_signal (&fixture->startcond);

  while (fixture->running)
    r_cond_wait (&fixture->joincond, &fixture->mutex);
  r_mutex_unlock (&fixture->mutex);

  return RUINT_TO_POINTER (r_thread_get_id (r_thread_current ()));
}

static rpointer
rthreadpool_test_wait_thread_and_magic_func (rpointer common, rpointer spec)
{
  struct rthreadpool_data * fixture = common;
  rsize * magic = spec;

  r_mutex_lock (&fixture->mutex);
  /* Signal thread is started. */
  r_cond_signal (&fixture->startcond);

  *magic = 42;

  while (fixture->running)
    r_cond_wait (&fixture->joincond, &fixture->mutex);
  r_mutex_unlock (&fixture->mutex);

  return RUINT_TO_POINTER (r_thread_get_id (r_thread_current ()));
}

RTEST_F (rthreadpool, new, RTEST_FAST)
{
  RThreadPool * pool;

  r_mutex_lock (&fixture->mutex);
  r_assert_cmpptr (r_thread_pool_new (NULL, NULL, NULL), ==, NULL);
  r_assert_cmpptr (r_thread_pool_new ("pool", NULL, NULL), ==, NULL);

  r_assert_cmpptr ((pool = r_thread_pool_new ("pool",
          rthreadpool_test_wait_thread_func, NULL)), !=, NULL);
  r_mutex_unlock (&fixture->mutex);
  r_thread_pool_unref (pool);
}
RTEST_END;

RTEST_F (rthreadpool, start_thread, RTEST_FAST)
{
  RThreadPool * pool;

  r_mutex_lock (&fixture->mutex);
  r_assert_cmpptr ((pool = r_thread_pool_new ("pool",
          rthreadpool_test_wait_thread_func, fixture)), !=, NULL);
  r_assert_cmpuint (r_thread_pool_running_threads (pool), ==, 0);

  r_assert (!r_thread_pool_start_thread (NULL, NULL, NULL, NULL));
  r_assert (r_thread_pool_start_thread (pool, "1", NULL, NULL));
  r_assert_cmpuint (r_thread_pool_running_threads (pool), <=, 1);
  r_cond_wait (&fixture->startcond, &fixture->mutex); /* Wait for thread to start. */
  r_assert_cmpuint (r_thread_pool_running_threads (pool), ==, 1);

  fixture->running = FALSE;
  r_cond_signal (&fixture->joincond);
  r_mutex_unlock (&fixture->mutex);
  r_thread_pool_join (pool);
  r_assert_cmpuint (r_thread_pool_running_threads (pool), ==, 0);
  r_thread_pool_unref (pool);
}
RTEST_END;

RTEST_F (rthreadpool, specific_user_data, RTEST_FAST)
{
  RThreadPool * pool;
  rsize magic = 0;

  r_mutex_lock (&fixture->mutex);
  r_assert_cmpptr ((pool = r_thread_pool_new ("pool",
          rthreadpool_test_wait_thread_and_magic_func, fixture)), !=, NULL);
  r_assert (r_thread_pool_start_thread (pool, "1", NULL, &magic));
  r_assert_cmpuint (magic, ==, 0);
  r_cond_wait (&fixture->startcond, &fixture->mutex); /* Wait for thread to start. */

  fixture->running = FALSE;
  r_cond_signal (&fixture->joincond);
  r_mutex_unlock (&fixture->mutex);
  r_thread_pool_join (pool);

  r_assert_cmpuint (magic, ==, 42);
  r_thread_pool_unref (pool);
}
RTEST_END;

static rpointer
r_test_thread_pool_slow_count (rpointer common, rpointer spec)
{
  (void) spec;
  r_thread_usleep (20 * 1000);
  r_atomic_uint_fetch_add ((rauint *) common, 1);
  return NULL;
}

static const ruint r_test_thread_pool_oom_max[] = { 1, RUINT_MAX };

/* Each thread that was started is joined, even when there is no memory left. */
RTEST_LOOP (rthreadpool, out_of_memory, RTEST_FAST, 0, R_N_ELEMENTS (r_test_thread_pool_oom_max))
{
  RThreadPool * pool;
  RBitset * cpuset;
  rauint done;
  ruint n = 0, failed, started = 0;

  r_test_oom_install ();
  r_test_oom_max = r_test_thread_pool_oom_max[__i];
  r_atomic_uint_store (&done, 0);
  do {
    r_test_oom_arm (n++);
    pool = r_thread_pool_new (NULL, r_test_thread_pool_slow_count, (rpointer) &done);
    failed = r_test_oom_disarm ();
    r_assert_cmpint (pool == NULL, ==, failed > 0);
  } while (failed > 0);

  r_assert (r_bitset_init_stack (cpuset, r_sys_cpu_max_count ()));
  r_assert (r_sys_cpuset_allowed (cpuset));
  n = 0;
  do {
    r_test_oom_arm (n++);
    if (r_thread_pool_start_thread (pool, NULL, NULL, NULL))
      started++;
    if (r_thread_pool_start_thread_on_cpuset (pool, cpuset, NULL))
      started++;
    if (r_thread_pool_start_thread_on_cpuset (pool, NULL, NULL))
      started++;
    failed = r_test_oom_disarm ();
  } while (failed > 0);
  r_assert_cmpuint (started, >, 0);
  r_assert_cmpuint (started, <, 3 * n);

  r_test_oom_max = RUINT_MAX;
  r_test_oom_arm (0);
  r_assert (!r_thread_pool_start_thread_on_each_cpu (pool, cpuset, NULL));
  r_test_oom_disarm ();
  started += (ruint) r_bitset_popcount (cpuset);
  r_assert (r_thread_pool_start_thread_on_each_cpu (pool, cpuset, NULL));

  r_test_oom_arm (0);
  r_thread_pool_join (pool);
  r_test_oom_disarm ();
  r_assert_cmpuint (r_atomic_uint_load (&done), ==, started);
  r_assert_cmpuint (r_thread_pool_running_threads (pool), ==, 0);
  r_thread_pool_unref (pool);
  r_test_oom_uninstall ();
}
RTEST_END;

RTEST_F (rthreadpool, start_thread_on_cpuset, RTEST_FAST)
{
  RThreadPool * pool;
  RBitset * cpuset;

  r_mutex_lock (&fixture->mutex);
  r_assert_cmpptr ((pool = r_thread_pool_new ("pool",
          rthreadpool_test_wait_thread_func, fixture)), !=, NULL);
  r_assert_cmpuint (r_thread_pool_running_threads (pool), ==, 0);

  r_assert (!r_thread_pool_start_thread_on_cpuset (NULL, NULL, NULL));
  r_assert (r_thread_pool_start_thread_on_cpuset (pool, NULL, NULL));
  r_assert_cmpuint (r_thread_pool_running_threads (pool), <=, 1);

  /* Wait for threads to start. */
  while (r_thread_pool_running_threads (pool) < 1)
    r_cond_wait (&fixture->startcond, &fixture->mutex);
  r_assert_cmpuint (r_thread_pool_running_threads (pool), ==, 1);

  fixture->running = FALSE;
  r_cond_broadcast (&fixture->joincond);
  r_mutex_unlock (&fixture->mutex);
  r_thread_pool_join (pool);
  r_assert_cmpuint (r_thread_pool_running_threads (pool), ==, 0);
  r_thread_pool_unref (pool);


  /* Setup a cpuset which have half of the allowed cpus set */
  r_assert (r_bitset_init_stack (cpuset, r_sys_cpuset_max ()));
  r_assert (r_sys_cpuset_allowed (cpuset));
  if (r_bitset_popcount (cpuset) > 1) {
    rsize i, target = r_bitset_popcount (cpuset) / 2;
    for (i = 0; i < cpuset->bits && target < r_bitset_popcount (cpuset); i++)
      r_bitset_set_bit (cpuset, i, FALSE);
    r_assert_cmpuint (r_bitset_popcount (cpuset), ==, target);
  }

  fixture->running = TRUE;
  r_mutex_lock (&fixture->mutex);
  r_assert_cmpptr ((pool = r_thread_pool_new ("pool",
          rthreadpool_test_wait_thread_func, fixture)), !=, NULL);
  r_assert_cmpuint (r_thread_pool_running_threads (pool), ==, 0);

  r_assert (r_thread_pool_start_thread_on_cpuset (pool, cpuset, NULL));
  r_assert_cmpuint (r_thread_pool_running_threads (pool), <=, 1);

  /* Wait for threads to start. */
  while (r_thread_pool_running_threads (pool) < 1)
    r_cond_wait (&fixture->startcond, &fixture->mutex);
  r_assert_cmpuint (r_thread_pool_running_threads (pool), ==, 1);

  fixture->running = FALSE;
  r_cond_broadcast (&fixture->joincond);
  r_mutex_unlock (&fixture->mutex);
  r_thread_pool_join (pool);
  r_assert_cmpuint (r_thread_pool_running_threads (pool), ==, 0);
  r_thread_pool_unref (pool);
}
RTEST_END;

RTEST_F (rthreadpool, start_thread_on_each_cpu, RTEST_FAST)
{
  RThreadPool * pool;
  rsize cpus;

  r_assert_cmpuint ((cpus = r_sys_cpu_allowed_count ()), >, 0);

  r_mutex_lock (&fixture->mutex);
  r_assert_cmpptr ((pool = r_thread_pool_new ("pool",
          rthreadpool_test_wait_thread_func, fixture)), !=, NULL);
  r_assert_cmpuint (r_thread_pool_running_threads (pool), ==, 0);

  r_assert (!r_thread_pool_start_thread_on_each_cpu (NULL, NULL, NULL));
  r_assert (r_thread_pool_start_thread_on_each_cpu (pool, NULL, NULL));
  r_assert_cmpuint (r_thread_pool_running_threads (pool), <=, cpus);

  /* Wait for threads to start. */
  while (r_thread_pool_running_threads (pool) < cpus)
    r_cond_wait (&fixture->startcond, &fixture->mutex);

  fixture->running = FALSE;
  r_cond_broadcast (&fixture->joincond);
  r_mutex_unlock (&fixture->mutex);
  r_thread_pool_join (pool);
  r_assert_cmpuint (r_thread_pool_running_threads (pool), ==, 0);
  r_thread_pool_unref (pool);

  if (cpus > 2) {
    RBitset * cpuset;
    rsize i;

    fixture->running = TRUE;

    r_assert (r_bitset_init_stack (cpuset, cpus));
    for (i = 0; i < cpus; i += 2) {
      if (!r_bitset_set_bit (cpuset, i, TRUE))
        break;
    }
    r_assert_cmpuint (r_bitset_popcount (cpuset), >=, 2);

    r_mutex_lock (&fixture->mutex);
    r_assert_cmpptr ((pool = r_thread_pool_new ("pool",
            rthreadpool_test_wait_thread_func, fixture)), !=, NULL);
    r_assert_cmpuint (r_thread_pool_running_threads (pool), ==, 0);

    r_assert (r_thread_pool_start_thread_on_each_cpu (pool, cpuset, NULL));
    r_assert_cmpuint (r_thread_pool_running_threads (pool), <=,
        r_bitset_popcount (cpuset));

    /* Wait for threads to start. */
    while (r_thread_pool_running_threads (pool) < r_bitset_popcount (cpuset))
      r_cond_wait (&fixture->startcond, &fixture->mutex);

    fixture->running = FALSE;
    r_cond_broadcast (&fixture->joincond);
    r_mutex_unlock (&fixture->mutex);
    r_thread_pool_join (pool);
    r_assert_cmpuint (r_thread_pool_running_threads (pool), ==, 0);
    r_thread_pool_unref (pool);
  }
}
RTEST_END;

#else
RTEST (rthreadpool, dummy, RTEST_FAST)
{
  r_assert (TRUE);
}
RTEST_END;
#endif

