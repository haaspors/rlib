#include <rlib/rlib.h>
#include <rlib/rnet.h>
#include <rlib/ros.h>
#ifdef R_OS_LINUX
#include <sys/resource.h>
#endif
#ifdef R_OS_UNIX
#include <pthread.h>
#endif

#ifdef RLIB_HAVE_THREADS
#include "oomhook.h"

RTEST_FIXTURE_STRUCT (rthread)
{
  RCond cond;
  RMutex mutex;
  rboolean running;
};

RTEST_FIXTURE_SETUP (rthread)
{
  r_mutex_init (&fixture->mutex);
  r_cond_init (&fixture->cond);
  fixture->running = TRUE;
}

RTEST_FIXTURE_TEARDOWN (rthread)
{
  r_cond_clear (&fixture->cond);
  r_mutex_clear (&fixture->mutex);
}

static void
rthread_test_end_thread (struct rthread_data * fixture)
{
  fixture->running = FALSE;
  r_cond_signal (&fixture->cond); /* Signal the thread to end */
}

static rpointer
rthread_test_wait_thread_func (rpointer data)
{
  struct rthread_data * fixture = data;

  r_mutex_lock (&fixture->mutex);
  /* Signal thread is started. */
  r_cond_signal (&fixture->cond);

  while (fixture->running)
    r_cond_wait (&fixture->cond, &fixture->mutex);
  r_mutex_unlock (&fixture->mutex);

  return RUINT_TO_POINTER (r_thread_get_id (r_thread_current ()));
}

RTEST_F (rthread, new_join, RTEST_FAST)
{
  RThread * t;

  r_assert_cmpptr (r_thread_new (NULL, NULL, NULL), ==, NULL);
  r_assert_cmpptr (r_thread_new ("rthread-test", NULL, NULL), ==, NULL);

  r_mutex_lock (&fixture->mutex);
  r_assert_cmpptr ((t = r_thread_new ("rthread-test",
          rthread_test_wait_thread_func, fixture)), !=, NULL);
  r_cond_wait (&fixture->cond, &fixture->mutex); /* Wait for thread to start. */
  rthread_test_end_thread (fixture);
  r_mutex_unlock (&fixture->mutex);
  r_assert_cmpptr (r_thread_join (t), ==, RUINT_TO_POINTER (r_thread_get_id (t)));
  r_thread_unref (t);
}
RTEST_END;

static rpointer
rthread_test_join_itself (rpointer data)
{
  r_assert_cmpptr (r_thread_join (r_thread_current ()), ==, NULL);
  return data;
}

/* That it tried is nothing to the one that does join it. */
RTEST (rthread, join_itself, RTEST_FAST)
{
  RThread * t;
  ruint x;

  r_assert_cmpptr ((t = r_thread_new ("itself", rthread_test_join_itself, &x)), !=, NULL);
  r_assert_cmpptr (r_thread_join (t), ==, &x);
  r_assert_cmpptr (r_thread_join (t), ==, &x);
  r_thread_unref (t);
}
RTEST_END;

#ifdef R_OS_UNIX
static void *
rthread_test_foreign (void * data)
{
  r_atomic_ptr_store ((raptr *) data, r_thread_ref (r_thread_current ()));
  return data;
}

/* A thread that uses rlib is still for the one that created it to join. */
RTEST (rthread, foreign, RTEST_FAST)
{
  pthread_t thread;
  raptr handle;
  RThread * t;
  void * ret;

  r_atomic_ptr_store (&handle, NULL);
  r_assert_cmpint (pthread_create (&thread, NULL, rthread_test_foreign, (rpointer) &handle), ==, 0);
  while ((t = r_atomic_ptr_load (&handle)) == NULL)
    r_thread_yield ();
  r_assert_cmpptr (r_thread_join (t), ==, NULL);
  while (r_ref_refcount (t) > 1)
    r_thread_yield ();
  r_thread_unref (t);
  r_assert_cmpint (pthread_join (thread, &ret), ==, 0);
  r_assert_cmpptr (ret, ==, (rpointer) &handle);
}
RTEST_END;
#endif

#ifdef R_OS_LINUX
static rpointer
rthread_test_nothing (rpointer data)
{
  return data;
}

RTEST (rthread, new_fails, RTEST_FAST)
{
  struct rlimit lim, old;
  RThread * t;

  r_assert_cmpint (getrlimit (RLIMIT_NPROC, &old), ==, 0);
  lim = old;
  lim.rlim_cur = 0;
  r_assert_cmpint (setrlimit (RLIMIT_NPROC, &lim), ==, 0);
  t = r_thread_new ("rthread-test", rthread_test_nothing, NULL);
  r_assert_cmpint (setrlimit (RLIMIT_NPROC, &old), ==, 0);

  if (t != NULL) {    /* the limit doesn't hold for root */
    r_thread_join (t);
    r_thread_unref (t);
  }
}
RTEST_END;
#endif

RTEST_F (rthread, new_with_affinity, RTEST_FAST | RTEST_SYSTEM)
{
  RThread * t;
  RBitset * cpuset;
  rsize first;

  r_assert (r_bitset_init_stack (cpuset, r_sys_cpuset_max ()));

  r_assert_cmpptr (r_thread_new_full (NULL, NULL, NULL, NULL), ==, NULL);
  r_assert_cmpptr (r_thread_new_full ("rthread-test", NULL, NULL, NULL), ==, NULL);
  r_assert_cmpptr ((t = r_thread_new_full ("rthread-test", cpuset,
          rthread_test_wait_thread_func, fixture)), ==, NULL);

  r_assert (r_sys_cpuset_allowed (cpuset));
  r_assert_cmpuint (r_bitset_popcount (cpuset), >, 0);
  r_assert_cmpuint ((first = r_bitset_ctz (cpuset)), <, cpuset->bits);
  r_assert (r_bitset_clear (cpuset));
  r_assert (r_bitset_set_bit (cpuset, first, TRUE));
  r_assert_cmpuint (r_bitset_popcount (cpuset), ==, 1);
  r_mutex_lock (&fixture->mutex);
  r_assert_cmpptr ((t = r_thread_new_full ("rthread-test", cpuset,
          rthread_test_wait_thread_func, fixture)), !=, NULL);
  r_cond_wait (&fixture->cond, &fixture->mutex); /* Wait for thread to start. */
/* Android restricts sched_setaffinity, so affinity is a no-op there. */
#if defined (R_OS_LINUX) && !defined (R_OS_ANDROID)
  r_assert (r_thread_get_affinity (t, cpuset));
  r_assert_cmpuint (r_bitset_popcount (cpuset), ==, 1);
  r_assert (r_bitset_is_bit_set (cpuset, first));
#endif
  rthread_test_end_thread (fixture);
  r_mutex_unlock (&fixture->mutex);
  r_assert_cmpptr (r_thread_join (t), ==, RUINT_TO_POINTER (r_thread_get_id (t)));
  r_thread_unref (t);
}
RTEST_END;

RTEST_F (rthread, get_name, RTEST_FAST)
{
  RThread * t;

  r_mutex_lock (&fixture->mutex);
  r_assert_cmpptr ((t = r_thread_new ("rthread-test",
          rthread_test_wait_thread_func, fixture)), !=, NULL);
  r_cond_wait (&fixture->cond, &fixture->mutex); /* Wait for thread to start. */

  r_assert_cmpstr (r_thread_get_name (t), ==, "rthread-test");

  rthread_test_end_thread (fixture);
  r_mutex_unlock (&fixture->mutex);
  r_assert_cmpptr (r_thread_join (t), ==, RUINT_TO_POINTER (r_thread_get_id (t)));
  r_thread_unref (t);
}
RTEST_END;

/* Android restricts sched_{get,set}affinity for the app sandbox. */
#if !defined (R_OS_DARWIN) && !defined (R_OS_ANDROID)
RTEST_F (rthread, get_affinity, RTEST_FAST | RTEST_SYSTEM)
{
  RThread * t;
  RBitset * cpuset;

  r_assert (r_bitset_init_stack (cpuset, r_sys_cpu_max_count ()));

  r_mutex_lock (&fixture->mutex);
  r_assert_cmpptr ((t = r_thread_new ("rthread-test",
          rthread_test_wait_thread_func, fixture)), !=, NULL);
  r_cond_wait (&fixture->cond, &fixture->mutex); /* Wait for thread to start. */

  r_assert (r_thread_get_affinity (t, cpuset));
  r_assert_cmpuint (r_bitset_popcount (cpuset), >, 0);

  rthread_test_end_thread (fixture);
  r_mutex_unlock (&fixture->mutex);
  r_assert_cmpptr (r_thread_join (t), ==, RUINT_TO_POINTER (r_thread_get_id (t)));
  r_thread_unref (t);
}
RTEST_END;

static rpointer
rthread_test_own_affinity (rpointer data)
{
  RBitset * cpuset;

  (void) data;
  return RUINT_TO_POINTER (r_bitset_init_stack (cpuset, r_sys_cpu_max_count ()) &&
      r_thread_get_affinity (r_thread_current (), cpuset) &&
      r_thread_set_affinity (r_thread_current (), cpuset) &&
      r_bitset_popcount (cpuset) > 0);
}

/* A thread can do it for itself as the first thing. */
RTEST (rthread, own_affinity, RTEST_FAST | RTEST_SYSTEM)
{
  RThread * t;
  ruint i;

  for (i = 0; i < 50; i++) {
    r_assert_cmpptr ((t = r_thread_new ("rthread-test", rthread_test_own_affinity, NULL)), !=, NULL);
    r_assert_cmpptr (r_thread_join (t), !=, NULL);
    r_thread_unref (t);
  }
}
RTEST_END;

RTEST_F (rthread, set_affinity, RTEST_FAST | RTEST_SYSTEM)
{
  RThread * t;
  RBitset * cpuset;

  r_assert (r_bitset_init_stack (cpuset, r_sys_cpu_max_count ()));

  r_mutex_lock (&fixture->mutex);
  r_assert_cmpptr ((t = r_thread_new ("rthread-test",
          rthread_test_wait_thread_func, fixture)), !=, NULL);
  r_cond_wait (&fixture->cond, &fixture->mutex); /* Wait for thread to start. */

  r_assert (r_thread_get_affinity (t, cpuset));
  r_assert_cmpuint (r_bitset_popcount (cpuset), >, 0);

  if (r_bitset_popcount (cpuset) > 1) {
    rsize first = r_bitset_ctz (cpuset);
    r_assert (r_bitset_clear (cpuset));
    r_assert (r_bitset_set_bit (cpuset, first, TRUE));
    r_assert_cmpuint (r_bitset_popcount (cpuset), ==, 1);
    r_assert (r_thread_set_affinity (t, cpuset));

    r_thread_yield ();
    r_thread_yield ();

    r_assert (r_bitset_clear (cpuset));
    r_assert (r_thread_get_affinity (t, cpuset));
    r_assert_cmpuint (r_bitset_popcount (cpuset), ==, 1);
  }

  rthread_test_end_thread (fixture);
  r_mutex_unlock (&fixture->mutex);
  r_assert_cmpptr (r_thread_join (t), ==, RUINT_TO_POINTER (r_thread_get_id (t)));
  r_thread_unref (t);
}
RTEST_END;
#endif

/* One that failed can be cleared, and so can one that was cleared before. */
RTEST (rthread, init_out_of_memory, RTEST_FAST)
{
  RMutex mutex;
  RRMutex rmutex;
  RRWMutex rwmutex;
  RCond cond;
  rboolean ok[4];
  rsize i;

  r_test_oom_install ();
  r_test_oom_arm (0);
  ok[0] = r_mutex_init (&mutex);
  ok[1] = r_rmutex_init (&rmutex);
  ok[2] = r_rwmutex_init (&rwmutex);
  ok[3] = r_cond_init (&cond);
  r_test_oom_disarm ();
  r_test_oom_uninstall ();

  for (i = 0; i < R_N_ELEMENTS (ok); i++)
    r_assert (!ok[i]);
  for (i = 0; i < 2; i++) {
    r_mutex_clear (&mutex);
    r_rmutex_clear (&rmutex);
    r_rwmutex_clear (&rwmutex);
    r_cond_clear (&cond);
  }

  r_assert (r_mutex_init (&mutex));
  r_assert (r_rmutex_init (&rmutex));
  r_assert (r_rwmutex_init (&rwmutex));
  r_assert (r_cond_init (&cond));
  for (i = 0; i < 2; i++) {
    r_mutex_clear (&mutex);
    r_rmutex_clear (&rmutex);
    r_rwmutex_clear (&rwmutex);
    r_cond_clear (&cond);
  }
}
RTEST_END;

static rpointer
rthread_test_return_data (rpointer data)
{
  return data;
}

static rpointer
rthread_test_return_common (rpointer common, rpointer spec)
{
  (void) spec;
  return common;
}

static rpointer
rthread_test_new_thread (void)
{
  return r_thread_new ("oom", rthread_test_return_data, NULL);
}

static rpointer
rthread_test_new_pool (void)
{
  return r_thread_pool_new ("oom", rthread_test_return_common, NULL);
}

static rpointer
rthread_test_new_task_queue (void)
{
  return r_task_queue_new (1, 1);
}

static rpointer
rthread_test_new_test_clock (void)
{
  return r_test_clock_new (FALSE);
}

static rpointer
rthread_test_new_ticket_keys (void)
{
  return r_tls_session_ticket_keys_new ();
}

static const struct {
  rpointer (*create) (void);
  RDestroyNotify destroy;
  ruint oommax;
} rthread_test_new_cases[] = {
  { rthread_test_new_thread,      r_thread_join_unref, RUINT_MAX },
  { rthread_test_new_pool,        r_ref_unref, 1 },
  { rthread_test_new_pool,        r_ref_unref, RUINT_MAX },
  { rthread_test_new_task_queue,  r_ref_unref, 1 },
  { rthread_test_new_task_queue,  r_ref_unref, RUINT_MAX },
  { rthread_test_new_test_clock,  r_ref_unref, 1 },
  { rthread_test_new_test_clock,  r_ref_unref, RUINT_MAX },
  { rthread_test_new_ticket_keys, r_ref_unref, 1 },
  { rthread_test_new_ticket_keys, r_ref_unref, RUINT_MAX },
};

/* What has a mutex isn't created without it. */
RTEST_LOOP (rthread, new_out_of_memory, RTEST_FAST, 0, R_N_ELEMENTS (rthread_test_new_cases))
{
  ruint n = 0, failed;
  rpointer obj;

  r_test_oom_install ();
  r_test_oom_max = rthread_test_new_cases[__i].oommax;
  do {
    r_test_oom_arm (n);
    obj = rthread_test_new_cases[__i].create ();
    failed = r_test_oom_disarm ();
    r_assert (n > 0 || obj == NULL);
    r_assert (failed > 0 || obj != NULL);
    if (obj != NULL)
      rthread_test_new_cases[__i].destroy (obj);
    n++;
  } while (failed > 0);
  r_test_oom_uninstall ();

  r_assert_cmpuint (n, >, 2);
}
RTEST_END;

RTEST_STRESS (rthread, rwmutex_try, RTEST_FAST)
{
  RRWMutex mutex;
  r_rwmutex_init (&mutex);

  r_assert (r_rwmutex_tryrdlock (&mutex));
  r_assert (r_rwmutex_tryrdlock (&mutex));
  r_assert (!r_rwmutex_trywrlock (&mutex));
  r_rwmutex_rdunlock (&mutex);
  r_rwmutex_rdunlock (&mutex);

  r_assert (r_rwmutex_trywrlock (&mutex));
  r_assert (!r_rwmutex_tryrdlock (&mutex));
  r_rwmutex_wrunlock (&mutex);

  r_rwmutex_clear (&mutex);
}
RTEST_END;

typedef struct {
  RRWMutex mutex;
  rauint readers;
  rauint writers;
  raboolean running;
} RThreadsTestRWMutex;

static rpointer
rthread_test_rwmutex_reading (rpointer data)
{
  RThreadsTestRWMutex * test_ctx = data;
  ruint count = 0;

  for (; r_atomic_bool_load (&test_ctx->running); count++) {
    r_thread_yield();
    r_assert_cmpuint (r_atomic_uint_load (&test_ctx->writers), >=, 0);
    r_rwmutex_rdlock (&test_ctx->mutex);
    r_assert_cmpuint (r_atomic_uint_load (&test_ctx->writers), ==, 0);
    r_thread_yield();

    r_atomic_uint_fetch_add (&test_ctx->readers, 1);
    r_thread_yield();
    r_assert_cmpuint (r_atomic_uint_load (&test_ctx->readers), >, 0);
    r_atomic_uint_fetch_sub (&test_ctx->readers, 1);

    r_thread_yield();
    r_rwmutex_rdunlock (&test_ctx->mutex);
  }

  return RUINT_TO_POINTER (count);
}

static rpointer
rthread_test_rwmutex_writing (rpointer data)
{
  RThreadsTestRWMutex * test_ctx = data;
  ruint count = 0;

  for (; r_atomic_bool_load (&test_ctx->running); count++) {
    r_thread_yield();
    r_rwmutex_wrlock (&test_ctx->mutex);
    r_assert_cmpuint (r_atomic_uint_load (&test_ctx->readers), ==, 0);
    r_assert_cmpuint (r_atomic_uint_load (&test_ctx->writers), ==, 0);
    r_thread_yield();

    r_atomic_uint_fetch_add (&test_ctx->writers, 1);
    r_thread_yield();
    r_assert_cmpuint (r_atomic_uint_load (&test_ctx->writers), >, 0);
    r_atomic_uint_fetch_sub (&test_ctx->writers, 1);

    r_thread_yield();
    r_assert_cmpuint (r_atomic_uint_load (&test_ctx->readers), ==, 0);
    r_assert_cmpuint (r_atomic_uint_load (&test_ctx->writers), ==, 0);
    r_rwmutex_wrunlock (&test_ctx->mutex);
  }

  return RUINT_TO_POINTER (count);
}

RTEST_STRESS (rthread, rwmutex_stress, RTEST_FAST)
{
  RThreadsTestRWMutex test_ctx;
  RThread * trd[32];
  RThread * twr[8];
  rsize i;

  r_rwmutex_init (&test_ctx.mutex);
  r_atomic_uint_store (&test_ctx.readers, 0);
  r_atomic_uint_store (&test_ctx.writers, 0);
  r_atomic_bool_set (&test_ctx.running);

  for (i = 0; i < R_N_ELEMENTS (trd); i++)
    trd[i] = r_thread_new ("rwmutex_reader", rthread_test_rwmutex_reading, &test_ctx);
  for (i = 0; i < R_N_ELEMENTS (twr); i++)
    twr[i] = r_thread_new ("rwmutex_writer", rthread_test_rwmutex_writing, &test_ctx);

  r_thread_usleep (R_USEC_PER_SEC / 2);
  r_atomic_bool_unset (&test_ctx.running);

  for (i = 0; i < R_N_ELEMENTS (twr); i++) {
    r_assert_cmpuint (RPOINTER_TO_UINT (r_thread_join (twr[i])), >, 0);
    r_thread_unref (twr[i]);
  }
  for (i = 0; i < R_N_ELEMENTS (trd); i++) {
    r_assert_cmpuint (RPOINTER_TO_UINT (r_thread_join (trd[i])), >, 0);
    r_thread_unref (trd[i]);
  }

  r_rwmutex_clear (&test_ctx.mutex);
}
RTEST_END;

typedef struct {
  ROnce once;
  rauint invocations;
} RThreadsTestOnce;

#define RTHREAD_TEST_ONCE_SENTINEL  RUINT_TO_POINTER (0xcafef00d)

static rpointer
rthread_test_once_init (rpointer data)
{
  RThreadsTestOnce * ctx = data;
  r_atomic_uint_fetch_add (&ctx->invocations, 1);
  return RTHREAD_TEST_ONCE_SENTINEL;
}

RTEST (rthread, call_once_basic, RTEST_FAST)
{
  RThreadsTestOnce ctx = { R_ONCE_INIT, 0 };
  rsize i;

  for (i = 0; i < 16; i++) {
    r_assert_cmpptr (r_call_once (&ctx.once, rthread_test_once_init, &ctx),
        ==, RTHREAD_TEST_ONCE_SENTINEL);
  }
  r_assert_cmpuint (r_atomic_uint_load (&ctx.invocations), ==, 1);
}
RTEST_END;

static rpointer
rthread_test_once_caller (rpointer data)
{
  RThreadsTestOnce * ctx = data;
  /* Drive enough calls to exercise the slow path on first entry
   * and the fast path on every later entry. */
  rsize i;
  for (i = 0; i < 256; i++)
    r_assert_cmpptr (r_call_once (&ctx->once, rthread_test_once_init, ctx),
        ==, RTHREAD_TEST_ONCE_SENTINEL);
  return NULL;
}

RTEST_STRESS (rthread, call_once_concurrent, RTEST_FAST)
{
  RThreadsTestOnce ctx = { R_ONCE_INIT, 0 };
  RThread * thr[32];
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (thr); i++)
    thr[i] = r_thread_new ("once_caller", rthread_test_once_caller, &ctx);
  for (i = 0; i < R_N_ELEMENTS (thr); i++) {
    r_thread_join (thr[i]);
    r_thread_unref (thr[i]);
  }

  r_assert_cmpuint (r_atomic_uint_load (&ctx.invocations), ==, 1);
}
RTEST_END;

#else
RTEST (rthread, dummy, RTEST_FAST)
{
  r_assert (TRUE);
}
RTEST_END;
#endif

