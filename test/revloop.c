#include <rlib/rev.h>
#include <rlib/ros.h>
#include "oomhook.h"
#include "needs.h"
#ifdef R_OS_UNIX
#include <unistd.h>
#endif
#ifdef R_OS_LINUX
#include <sys/resource.h>
#endif

THREADS_RTEST (revloop, default, RTEST_FAST)
{
  REvLoop * loop;

  r_assert_cmpptr (r_ev_loop_default (), ==, NULL);

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr (r_ev_loop_default (), !=, NULL);
  r_assert_cmpuint (r_ev_loop_task_group_count (loop), >, 0);

  r_ev_loop_unref (loop);
  r_assert_cmpptr (r_ev_loop_default (), ==, NULL);
}
RTEST_END;

#ifdef R_OS_UNIX
/* A new descriptor gets the lowest free number. */
RTEST (revloop, closes_descriptors, RTEST_FAST)
{
  REvLoop * loop;
  int before, after;

  r_assert_cmpint ((before = dup (STDERR_FILENO)), >=, 0);
  close (before);
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_ev_loop_unref (loop);
  r_assert_cmpint ((after = dup (STDERR_FILENO)), >=, 0);
  close (after);
  r_assert_cmpint (after, ==, before);
}
RTEST_END;
#endif

static rboolean
prepare_cb (rpointer data, REvLoop * loop)
{
  (void) loop;
  (*((rsize *)data))++;
  return TRUE;
}

static rboolean
idle_cb (rpointer data, REvLoop * loop)
{
  (void) loop;
  return (*((rsize *)data))-- > 1;
}

RTEST (revloop, idle, RTEST_FAST)
{
  rsize count = 1;
  REvLoop * loop;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);

  r_assert (r_ev_loop_add_idle (loop, idle_cb, &count, NULL));
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (count, ==, 0);
  r_assert_cmpuint (r_ev_loop_get_idle_count (loop), ==, 1);

  r_ev_loop_unref (loop);
}
RTEST_END;

RTEST (revloop, stop, RTEST_FAST)
{
  REvLoop * loop;
  rsize count = 1;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);

  r_assert (r_ev_loop_add_idle (loop, idle_cb, &count, NULL));
  r_ev_loop_stop (loop);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 1);
  r_assert_cmpuint (count, ==, 1);
  r_assert_cmpuint (r_ev_loop_get_idle_count (loop), ==, 0);

  r_ev_loop_unref (loop);
}
RTEST_END;

RTEST (revloop, prepare, RTEST_FAST)
{
  REvLoop * loop;
  rsize count = 1, it = 0;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert (r_ev_loop_add_prepare (loop, prepare_cb, &it, NULL));
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (it, ==, 0);
  r_assert_cmpuint (r_ev_loop_get_iterations (loop), ==, 0);
  r_assert_cmpuint (r_ev_loop_get_idle_count (loop), ==, 0);

  r_assert (r_ev_loop_add_idle (loop, idle_cb, &count, NULL));
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (count, ==, 0);
  r_assert_cmpuint (it, ==, 1);
  r_assert_cmpuint (r_ev_loop_get_iterations (loop), ==, 1);
  r_assert_cmpuint (r_ev_loop_get_idle_count (loop), ==, 1);

  r_ev_loop_unref (loop);
}
RTEST_END;

static void
check_for_current (rpointer data, REvLoop * loop)
{
  (void) data;
  r_assert_cmpptr (r_ev_loop_current (), ==, loop);
}

RTEST (revloop, current, RTEST_FAST)
{
  REvLoop * loop;

  r_assert_cmpptr (r_ev_loop_current (), ==, NULL);

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);

  r_assert (r_ev_loop_add_callback (loop, TRUE, check_for_current, NULL, NULL));
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);

  r_assert_cmpptr (r_ev_loop_current (), ==, NULL);
  r_ev_loop_unref (loop);
}
RTEST_END;

static void
increment_rsize (rpointer data, REvLoop * loop)
{
  (void) loop;
  (*((rsize *)data))++;
}

RTEST (revloop, callback, RTEST_FAST)
{
  REvLoop * loop;
  rsize size = 0;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);

  r_assert (r_ev_loop_add_callback (loop, FALSE, increment_rsize, &size, NULL));
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (size, ==, 1);
  r_assert_cmpuint (r_ev_loop_get_iterations (loop), ==, 1);
  r_assert_cmpuint (r_ev_loop_get_idle_count (loop), ==, 1);

  r_assert (r_ev_loop_add_callback (loop, TRUE, increment_rsize, &size, NULL));
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (size, ==, 2);
  r_assert_cmpuint (r_ev_loop_get_iterations (loop), ==, 2);
  r_assert_cmpuint (r_ev_loop_get_idle_count (loop), ==, 2);

  r_ev_loop_unref (loop);
}
RTEST_END;

RTEST (revloop, callback_at, RTEST_FAST)
{
  REvLoop * loop;
  rsize size = 0;
  RClockTime deadline;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);

  deadline = r_time_get_ts_monotonic () + R_MSECOND / 2;
  r_assert (r_ev_loop_add_callback_at (loop, NULL, deadline,
        increment_rsize, &size, NULL));
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (size, ==, 1);
  r_assert_cmpuint (r_ev_loop_get_idle_count (loop), ==, 1);
  r_assert_cmpuint (r_ev_loop_get_iterations (loop), ==, 1);

  r_ev_loop_unref (loop);
}
RTEST_END;

RTEST (revloop, callback_at_early, RTEST_FAST)
{
  REvLoop * loop;
  rsize size = 0;
  RClockTime deadline;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);

  deadline = r_time_get_ts_monotonic () - R_MSECOND / 2;
  r_assert (r_ev_loop_add_callback_at (loop, NULL, deadline,
        increment_rsize, &size, NULL));
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (size, ==, 1);
  r_assert_cmpuint (r_ev_loop_get_idle_count (loop), ==, 1);
  r_assert_cmpuint (r_ev_loop_get_iterations (loop), ==, 1);

  r_ev_loop_unref (loop);
}
RTEST_END;

RTEST (revloop, callback_later, RTEST_FAST)
{
  REvLoop * loop;
  rsize size = 0;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);

  r_assert (r_ev_loop_add_callback_later (loop, NULL, R_MSECOND / 2,
        increment_rsize, &size, NULL));
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (size, ==, 1);
  r_assert_cmpuint (r_ev_loop_get_idle_count (loop), ==, 1);
  r_assert_cmpuint (r_ev_loop_get_iterations (loop), ==, 1);

  r_ev_loop_unref (loop);
}
RTEST_END;

static rboolean
update_clock_qmsec_func (rpointer data, REvLoop * loop)
{
  RClockTime ts;
  RClock * clock = data;
  (void) loop;

  ts = r_clock_get_time (clock);
  return r_test_clock_update_time (clock, ts + R_MSECOND / 4);
}

RTEST (revloop, timers, RTEST_FAST)
{
  REvLoop * loop;
  RClock * clock;
  rsize size = 0;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_assert (r_ev_loop_add_prepare (loop, update_clock_qmsec_func,
        r_clock_ref (clock), r_clock_unref));

  r_assert (r_ev_loop_add_callback_later (loop, NULL, R_MSECOND / 4,
        increment_rsize, &size, NULL));
  r_assert (r_ev_loop_add_callback_later (loop, NULL, R_MSECOND / 2,
        increment_rsize, &size, NULL));
  r_assert (r_ev_loop_add_callback_later (loop, NULL, (R_MSECOND / 4) * 3,
        increment_rsize, &size, NULL));
  r_assert (r_ev_loop_add_callback_later (loop, NULL, R_MSECOND,
        increment_rsize, &size, NULL));
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (size, ==, 4);
  r_assert_cmpuint (r_ev_loop_get_iterations (loop), ==, 4);
  r_assert_cmpuint (r_ev_loop_get_idle_count (loop), ==, 4);

  r_ev_loop_unref (loop);
  r_clock_unref (clock);
}
RTEST_END;

/* The delay is from now, even if the loop last looked at the clock a while ago. */
RTEST (revloop, callback_later_after_a_while, RTEST_FAST)
{
  REvLoop * loop;
  RClock * clock;
  rsize size = 0;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);

  r_assert (r_test_clock_update_time (clock, 3 * R_SECOND));
  r_assert (r_ev_loop_add_callback_later (loop, NULL, R_SECOND,
        increment_rsize, &size, NULL));
  r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
  r_assert_cmpuint (size, ==, 0);
  r_assert (r_test_clock_update_time (clock, 4 * R_SECOND));
  r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
  r_assert_cmpuint (size, ==, 1);

  r_ev_loop_unref (loop);
  r_clock_unref (clock);
}
RTEST_END;

static void
r_test_loop_advance_clock (rpointer data, REvLoop * loop)
{
  (void) loop;
  r_assert (r_test_clock_update_time (data, (3600 * R_SECOND)));
}

/* The time that a callback takes doesn't come on top of a timer. */
RTEST (revloop, timer_after_slow_callback, RTEST_FAST)
{
  REvLoop * loop;
  RClock * clock;
  rsize size = 0;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_assert (r_ev_loop_add_callback_at (loop, NULL, (3600 * R_SECOND), increment_rsize, &size, NULL));
  r_assert (r_ev_loop_add_callback (loop, TRUE, r_test_loop_advance_clock, clock, NULL));

  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE), ==, 0);
  r_assert_cmpuint (size, ==, 1);

  r_ev_loop_unref (loop);
  r_clock_unref (clock);
}
RTEST_END;

RTEST (revloop, callback_later_cancel, RTEST_FAST)
{
  REvLoop * loop;
  RClock * clock;
  rsize size = 0;
  RClockEntry * entry;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);

  r_assert (r_ev_loop_add_callback_later (loop, &entry, R_MSECOND,
        increment_rsize, &size, NULL));
  r_assert (r_ev_loop_add_callback_later (loop, NULL, R_MSECOND / 2,
        increment_rsize, &size, NULL));
  r_test_clock_update_time (clock, R_MSECOND / 2);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE), ==, 1);
  r_assert_cmpuint (size, ==, 1);
  r_assert_cmpuint (r_ev_loop_get_iterations (loop), ==, 1);
  r_assert_cmpuint (r_ev_loop_get_idle_count (loop), ==, 1);

  /* @entry is a borrowed handle owned by the clock; cancelling frees it. */
  r_assert (r_ev_loop_cancel_timer (loop, entry));
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);

  r_assert_cmpuint (size, ==, 1);
  r_assert_cmpuint (r_ev_loop_get_iterations (loop), ==, 1);
  r_assert_cmpuint (r_ev_loop_get_idle_count (loop), ==, 1);

  r_ev_loop_unref (loop);
  r_clock_unref (clock);
}
RTEST_END;

typedef struct {
  REvLoop * loop;
  RThread * thread;
  rsize count;
} RTestLoopTimers;

static void
r_test_loop_timer_cb (rpointer data, REvLoop * loop)
{
  RTestLoopTimers * t = data;

  r_assert_cmpptr (loop, ==, t->loop);
  r_assert_cmpptr (r_ev_loop_current (), ==, t->loop);
  r_assert_cmpptr (r_thread_current (), ==, t->thread);
  t->count++;
}

/* A loop neither runs the timers of another one nor waits for them. */
RTEST (revloop, timers_of_other_loop, RTEST_FAST)
{
  RTestLoopTimers a = { NULL, r_thread_current (), 0 }, b = { NULL, r_thread_current (), 0 };

  r_assert_cmpptr ((a.loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((b.loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr (r_ev_loop_get_clock (a.loop), !=, r_ev_loop_get_clock (b.loop));

  r_assert (r_ev_loop_add_callback_at (a.loop, NULL, 0, r_test_loop_timer_cb, &a, NULL));
  r_assert (r_ev_loop_add_callback_later (a.loop, NULL, R_SECOND * 3600,
        r_test_loop_timer_cb, &a, NULL));
  r_assert (r_ev_loop_add_callback_at (b.loop, NULL, 0, r_test_loop_timer_cb, &b, NULL));

  r_assert_cmpuint (r_ev_loop_run (b.loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (a.count, ==, 0);
  r_assert_cmpuint (b.count, ==, 1);
  r_assert_cmpuint (r_ev_loop_run (a.loop, R_EV_LOOP_RUN_NOWAIT), ==, 1);
  r_assert_cmpuint (a.count, ==, 1);
  r_assert_cmpuint (b.count, ==, 1);

  r_ev_loop_unref (b.loop);
  r_ev_loop_unref (a.loop);
}
RTEST_END;

static void
r_test_loop_timer_notify (rpointer data)
{
  (*(rsize *) data)++;
}

/* What is left goes with the loop. */
RTEST (revloop, unref_with_timers, RTEST_FAST)
{
  REvLoop * loop;
  RClock * clock;
  rsize count = 0, notified = 0;

  /* What others keep in the system clock has nothing to do with it. */
  r_assert_cmpptr ((clock = r_system_clock_get ()), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert (r_ev_loop_add_callback_at (loop, NULL, 0, increment_rsize, &count, NULL));
  r_assert (r_ev_loop_add_callback_later (loop, NULL, R_SECOND * 3600,
        increment_rsize, &notified, r_test_loop_timer_notify));
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT), ==, 1);
  r_assert_cmpuint (count, ==, 1);
  r_assert_cmpuint (notified, ==, 0);
  r_ev_loop_unref (loop);
  r_assert_cmpuint (notified, ==, 1);
  r_clock_unref (clock);
}
RTEST_END;

typedef struct {
  rsize first, second, timer;
  rsize order;
} RTestLoopNested;

static void
r_test_loop_nested_second (rpointer data, REvLoop * loop)
{
  RTestLoopNested * n = data;
  (void) loop;
  n->second = ++n->order;
}

static void
r_test_loop_nested_first (rpointer data, REvLoop * loop)
{
  RTestLoopNested * n = data;
  n->first = ++n->order;
  r_assert (r_ev_loop_add_callback (loop, TRUE, r_test_loop_nested_second, n, NULL));
}

static void
r_test_loop_nested_timer (rpointer data, REvLoop * loop)
{
  RTestLoopNested * n = data;
  (void) loop;
  n->timer = ++n->order;
}

/* A priority callback that another one adds is next, not after the wait for I/O. */
RTEST (revloop, callback_from_callback, RTEST_FAST)
{
  REvLoop * loop;
  RTestLoopNested n = { 0, 0, 0, 0 };

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert (r_ev_loop_add_callback_later (loop, NULL, 100 * R_MSECOND,
        r_test_loop_nested_timer, &n, NULL));
  r_assert (r_ev_loop_add_callback (loop, TRUE, r_test_loop_nested_first, &n, NULL));
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (n.first, ==, 1);
  r_assert_cmpuint (n.second, ==, 2);
  r_assert_cmpuint (n.timer, ==, 3);
  r_ev_loop_unref (loop);
}
RTEST_END;

static void
r_test_loop_add_due_timer (rpointer data, REvLoop * loop)
{
  RTestLoopNested * n = data;
  n->first = ++n->order;
  r_assert (r_ev_loop_add_callback_at (loop, NULL, 0, r_test_loop_nested_timer, n, NULL));
}

/* Priority callbacks come after the timers of an iteration, so one that is due
 * already has to wait for the next, and must not be waited for. */
RTEST (revloop, due_timer_from_callback, RTEST_FAST)
{
  REvLoop * loop;
  RClock * clock;
  RTestLoopNested n = { 0, 0, 0, 0 };

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert (r_test_clock_update_time (clock, R_SECOND));
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_assert (r_ev_loop_add_callback (loop, TRUE, r_test_loop_add_due_timer, &n, NULL));
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (n.first, ==, 1);
  r_assert_cmpuint (n.timer, ==, 2);
  r_ev_loop_unref (loop);
  r_clock_unref (clock);
}
RTEST_END;

#define R_TEST_LOOP_THREADS     4
#define R_TEST_LOOP_ROUNDS      50
#define R_TEST_LOOP_TIMERS      8

static rpointer
r_test_loop_timers_thread (rpointer data)
{
  RTestLoopTimers * t = data;
  RClockEntry * entry;
  rsize i, j;

  t->thread = r_thread_current ();
  r_assert_cmpptr ((t->loop = r_ev_loop_new ()), !=, NULL);
  for (i = 0; i < R_TEST_LOOP_ROUNDS; i++) {
    for (j = 0; j < R_TEST_LOOP_TIMERS; j++) {
      r_assert (r_ev_loop_add_callback_later (t->loop, NULL, (j % 3) * R_USECOND,
            r_test_loop_timer_cb, t, NULL));
      r_assert (r_ev_loop_add_callback_later (t->loop, &entry, R_SECOND * 3600,
            r_test_loop_timer_cb, t, NULL));
      r_assert (r_ev_loop_cancel_timer (t->loop, entry));
    }
    r_assert_cmpuint (r_ev_loop_run (t->loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  }
  r_ev_loop_unref (t->loop);

  return NULL;
}

THREADS_RTEST (revloop, timers_in_threads, RTEST_FAST)
{
  RTestLoopTimers t[R_TEST_LOOP_THREADS];
  RThread * threads[R_TEST_LOOP_THREADS];
  rsize i;

  r_memclear (t, sizeof (t));
  for (i = 0; i < R_N_ELEMENTS (threads); i++)
    r_assert_cmpptr ((threads[i] = r_thread_new (NULL, r_test_loop_timers_thread, &t[i])), !=, NULL);
  for (i = 0; i < R_N_ELEMENTS (threads); i++) {
    r_thread_join (threads[i]);
    r_thread_unref (threads[i]);
    r_assert_cmpuint (t[i].count, ==, R_TEST_LOOP_ROUNDS * R_TEST_LOOP_TIMERS);
  }
}
RTEST_END;

static void
register_thread_task (rpointer data, RTaskQueue * queue, RTask * task)
{
  (void) queue;
  (void) task;

  *((RThread **)data) = r_thread_current ();
}

static void
task_done (rpointer data, REvLoop * loop)
{
  (void) loop;

  r_assert_cmpptr (*(RThread **)data, !=, r_thread_current ());
}

typedef struct {
  RClockTime last, shortest;
  ruint left;
} RTestLoopRounds;

static void
r_test_loop_rounds_mark (RTestLoopRounds * r)
{
  RClockTime now = r_time_get_ts_monotonic ();

  r->shortest = MIN (r->shortest, now - r->last);
  r->last = now;
}

static void
r_test_loop_rounds_cb (rpointer data, REvLoop * loop)
{
  RTestLoopRounds * r = data;

  r_test_loop_rounds_mark (r);
  if (r->left-- > 0)
    r_assert (r_ev_loop_add_callback (loop, FALSE, r_test_loop_rounds_cb, r, NULL));
}

/* A round of the loop doesn't take any time by itself: neither one that isn't to wait
 * nor one with a callback to run. The shortest is the one that nothing else held up. */
RTEST (revloop, round_without_wait, RTEST_FAST)
{
  REvLoop * loop;
  RClockEntry * timer = NULL;
  RTestLoopRounds nowait = { 0, R_SECOND, 32 }, callback = { 0, R_SECOND, 32 };

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert (r_ev_loop_add_callback_later (loop, &timer, R_SECOND * 3600, r_test_loop_rounds_cb, NULL, NULL));

  for (nowait.last = r_time_get_ts_monotonic (); nowait.left > 0; nowait.left--) {
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
    r_test_loop_rounds_mark (&nowait);
  }
  r_assert_cmpuint (nowait.shortest, <, R_MSECOND);

  r_assert (r_ev_loop_cancel_timer (loop, timer));
  r_assert (r_ev_loop_add_callback (loop, FALSE, r_test_loop_rounds_cb, &callback, NULL));
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (callback.shortest, <, R_MSECOND);

  r_ev_loop_unref (loop);
}
RTEST_END;

static void
r_test_loop_slow_task (rpointer data, RTaskQueue * queue, RTask * task)
{
  r_thread_usleep (50 * 1000);
  register_thread_task (data, queue, task);
}

/* Some systems count the time to wait in ms and with 32 bits, where this timer is due
 * at once. */
THREADS_RTEST (revloop, far_timer, RTEST_FAST)
{
  REvLoop * loop;
  RClock * clock;
  RClockEntry * timer = NULL;
  RThread * thread = NULL;
  RTask * task;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_assert (r_ev_loop_add_callback_later (loop, &timer, RUINT32_MAX * R_MSECOND, r_test_loop_rounds_cb, NULL, NULL));

  r_assert_cmpptr ((task = r_ev_loop_add_task (loop, r_test_loop_slow_task, task_done, &thread, NULL)), !=, NULL);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE), ==, 1);
  r_assert_cmpuint (r_ev_loop_get_idle_count (loop), ==, 0);
  r_assert_cmpptr (thread, !=, NULL);
  r_task_unref (task);

  r_assert (r_ev_loop_cancel_timer (loop, timer));
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_ev_loop_unref (loop);
  r_clock_unref (clock);
}
RTEST_END;

THREADS_RTEST (revloop, add_task, RTEST_FAST)
{
  REvLoop * loop;
  RClock * clock;
  RThread * thread = NULL;
  RTask * task;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);

  r_assert_cmpptr ((task = r_ev_loop_add_task (loop, register_thread_task, task_done, &thread, NULL)), !=, NULL);

  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (r_ev_loop_get_iterations (loop), ==, 1);
  r_assert_cmpuint (r_ev_loop_get_idle_count (loop), ==, 0);
  r_assert_cmpptr (thread, !=, r_thread_current ());
  r_task_unref (task);

  thread = NULL;
  r_assert_cmpptr ((task = r_ev_loop_add_task (loop, register_thread_task, task_done, &thread, NULL)), !=, NULL);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (r_ev_loop_get_iterations (loop), ==, 2);
  r_assert_cmpuint (r_ev_loop_get_idle_count (loop), ==, 0);
  r_assert_cmpptr (thread, !=, r_thread_current ());
  r_task_unref (task);

  r_ev_loop_unref (loop);
  r_clock_unref (clock);
}
RTEST_END;

static void
r_test_loop_count_notify (rpointer data)
{
  (*(ruint *)data)++;
}

/* The data of a task that isn't added stays with the caller. */
THREADS_RTEST (revloop, add_task_no_such_group, RTEST_FAST)
{
  REvLoop * loop;
  RTaskQueue * tq;
  ruint notified = 0;

  r_assert_cmpptr ((tq = r_task_queue_new (1, 1)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (NULL, tq)), !=, NULL);
  r_assert_cmpptr (r_ev_loop_add_task_with_taskgroup (loop, r_task_queue_group_count (tq),
        register_thread_task, task_done, &notified, r_test_loop_count_notify), ==, NULL);
  r_assert_cmpptr (r_ev_loop_add_task_with_taskgroup (loop, r_task_queue_group_count (tq),
        register_thread_task, NULL, &notified, r_test_loop_count_notify), ==, NULL);
  r_assert_cmpuint (notified, ==, 0);

  r_ev_loop_unref (loop);
  r_task_queue_unref (tq);
}
RTEST_END;

static void
r_test_loop_wait_task (rpointer data, RTaskQueue * queue, RTask * task)
{
  rauint * go = data;
  (void) queue;
  (void) task;

  while (r_atomic_uint_load (go) == 0)
    r_thread_yield ();
}

typedef struct {
  ruint done, notified;
  RThread * notifier;
} RTestLoopCancelled;

static void
r_test_loop_cancelled_task (rpointer data, RTaskQueue * queue, RTask * task)
{
  (void) data;
  (void) queue;
  (void) task;
  r_assert_not_reached ();
}

static void
r_test_loop_cancelled_done (rpointer data, REvLoop * loop)
{
  RTestLoopCancelled * c = data;
  (void) loop;
  c->done++;
}

static void
r_test_loop_cancelled_notify (rpointer data)
{
  RTestLoopCancelled * c = data;
  c->notified++;
  c->notifier = r_thread_current ();
}

/* The loop doesn't wait for a task that will not run, whoever still holds it. */
THREADS_RTEST (revloop, cancel_task, RTEST_FAST)
{
  REvLoop * loop;
  RTaskQueue * tq;
  RTask * first, * task;
  RTestLoopCancelled c = { 0, 0, NULL };
  rauint go;

  r_atomic_uint_store (&go, 0);
  r_assert_cmpptr ((tq = r_task_queue_new (1, 1)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (NULL, tq)), !=, NULL);
  r_assert_cmpptr ((first = r_task_queue_add (tq, r_test_loop_wait_task, (rpointer) &go, NULL)), !=, NULL);
  r_assert_cmpptr ((task = r_ev_loop_add_task (loop, r_test_loop_cancelled_task,
          r_test_loop_cancelled_done, &c, r_test_loop_cancelled_notify)), !=, NULL);
  r_assert (r_task_cancel (task, FALSE));
  r_atomic_uint_store (&go, 1);

  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (c.done, ==, 0);
  r_assert_cmpuint (c.notified, ==, 1);
  r_assert_cmpptr (c.notifier, ==, r_thread_current ());
  r_task_unref (task);
  r_task_unref (first);
  r_assert_cmpuint (c.notified, ==, 1);

  r_assert_cmpuint (r_ref_refcount (loop), ==, 1);
  r_ev_loop_unref (loop);
  r_task_queue_unref (tq);
}
RTEST_END;

typedef struct {
  rauint go;    /* first, for r_test_loop_wait_task */
  rauint done, notified;
} RTestLoopUnref;

static void
r_test_loop_unref_done (rpointer data, REvLoop * loop)
{
  (void) loop;
  r_atomic_uint_store (&((RTestLoopUnref *)data)->done, 1);
}

static void
r_test_loop_unref_notify (rpointer data)
{
  r_atomic_uint_store (&((RTestLoopUnref *)data)->notified, 1);
}

typedef struct {
  rauint go;    /* first, for r_test_loop_wait_task */
  ruint called, notified;
} RTestLoopStop;

static void
r_test_loop_stop_notify (rpointer data)
{
  ((RTestLoopStop *)data)->notified++;
}

static void
r_test_loop_stop_last (rpointer data, REvLoop * loop)
{
  ((RTestLoopStop *)data)->called++;
  r_assert (!r_ev_loop_add_callback (loop, FALSE, r_test_loop_stop_last, data, r_test_loop_stop_notify));
}

static void
r_test_loop_stop_first (rpointer data, REvLoop * loop)
{
  r_ev_loop_stop (loop);
  r_assert (r_ev_loop_add_callback (loop, FALSE, r_test_loop_stop_last, data, r_test_loop_stop_notify));
  r_assert (r_ev_loop_add_callback (loop, TRUE, r_test_loop_stop_last, data, r_test_loop_stop_notify));
}

static rboolean
r_test_loop_stop_prepare (rpointer data, REvLoop * loop)
{
  (void) data;
  (void) loop;
  return TRUE;
}

/* What is queued as the loop stops is still called, and after that it takes nothing more. */
RTEST (revloop, stop_is_final, RTEST_FAST)
{
  REvLoop * loop;
  RTestLoopStop s;
  RClockEntry * timer = (RClockEntry *) &s;

  r_memset (&s, 0, sizeof (s));
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert (r_ev_loop_add_prepare (loop, r_test_loop_stop_prepare, &s, r_test_loop_stop_notify));
  r_assert (r_ev_loop_add_callback (loop, FALSE, r_test_loop_stop_first, &s, NULL));
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_assert_cmpuint (s.called, ==, 2);
  r_assert_cmpuint (s.notified, ==, 3);

  r_assert (!r_ev_loop_add_callback (loop, FALSE, r_test_loop_stop_last, &s, r_test_loop_stop_notify));
  r_assert (!r_ev_loop_add_callback_later (loop, &timer, 0, r_test_loop_stop_last, &s,
        r_test_loop_stop_notify));
  r_assert_cmpptr (timer, ==, NULL);
  r_assert (!r_ev_loop_add_prepare (loop, r_test_loop_stop_prepare, &s, r_test_loop_stop_notify));
  r_assert (!r_ev_loop_add_idle (loop, r_test_loop_stop_prepare, &s, r_test_loop_stop_notify));
  r_assert_cmpptr (r_ev_loop_add_task (loop, r_test_loop_wait_task, r_test_loop_stop_last, &s,
        r_test_loop_stop_notify), ==, NULL);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (s.called, ==, 2);
  r_assert_cmpuint (s.notified, ==, 3);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* A stopped loop doesn't wait for its tasks, so it takes another run to be done with them. */
THREADS_RTEST (revloop, stop_before_task_ends, RTEST_FAST)
{
  REvLoop * loop;
  RTestLoopStop s;
  RTask * task;

  r_memset (&s, 0, sizeof (s));
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((task = r_ev_loop_add_task (loop, r_test_loop_wait_task, r_test_loop_stop_last,
          &s, r_test_loop_stop_notify)), !=, NULL);
  r_ev_loop_stop (loop);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 1);
  r_assert_cmpuint (s.called, ==, 0);

  r_atomic_uint_store (&s.go, 1);
  r_assert (r_task_wait (task));
  r_task_unref (task);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_assert_cmpuint (s.called, ==, 1);
  r_assert_cmpuint (s.notified, ==, 1);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_ev_loop_unref (loop);
}
RTEST_END;

typedef struct {
  REvLoop * loop;
  ruint notified;
} RTestLoopFreed;

static void
r_test_loop_freed_notify (rpointer data)
{
  RTestLoopFreed * f = data;

  f->notified++;
  r_ev_loop_ref (f->loop);
  r_ev_loop_ref (f->loop);
  r_ev_loop_unref (f->loop);
  r_ev_loop_unref (f->loop);
  r_assert (!r_ev_loop_add_callback (f->loop, FALSE, r_test_loop_stop_last, NULL, NULL));
  r_assert (!r_ev_loop_add_callback_later (f->loop, NULL, 0, r_test_loop_stop_last, NULL, NULL));
  r_assert (!r_ev_loop_add_prepare (f->loop, r_test_loop_stop_prepare, NULL, NULL));
  r_assert (!r_ev_loop_add_idle (f->loop, r_test_loop_stop_prepare, NULL, NULL));
  r_assert_cmpptr (r_ev_loop_add_task (f->loop, r_test_loop_cancelled_task, r_test_loop_stop_last,
        NULL, NULL), ==, NULL);
}

/* What is let go of as the loop is freed can't add anything to it. */
THREADS_RTEST (revloop, add_in_datanotify_when_freed, RTEST_FAST)
{
  RTaskQueue * tq;
  RTask * first, * task, * last;
  RTestLoopFreed f = { NULL, 0 };
  rauint go;

  r_atomic_uint_store (&go, 0);
  r_assert_cmpptr ((tq = r_task_queue_new (1, 1)), !=, NULL);
  r_assert_cmpptr ((f.loop = r_ev_loop_new_full (NULL, tq)), !=, NULL);
  r_task_queue_unref (tq);
  r_assert (r_ev_loop_add_prepare (f.loop, r_test_loop_stop_prepare, &f, r_test_loop_freed_notify));

  r_assert_cmpptr ((first = r_ev_loop_add_task (f.loop, r_test_loop_wait_task, NULL, (rpointer) &go, NULL)), !=, NULL);
  r_assert_cmpptr ((task = r_ev_loop_add_task (f.loop, r_test_loop_cancelled_task, NULL, &f,
          r_test_loop_freed_notify)), !=, NULL);
  r_assert_cmpptr ((last = r_ev_loop_add_task (f.loop, r_test_loop_cancelled_task, NULL, NULL, NULL)), !=, NULL);
  /* It stays in the queue, as it waits for the one behind it. */
  r_assert (r_task_add_dep (task, last, NULL));
  r_atomic_uint_store (&go, 1);
  r_assert (r_task_wait (first));
  r_task_unref (last);
  r_task_unref (task);
  r_task_unref (first);

  r_ev_loop_unref (f.loop);
  r_assert_cmpuint (f.notified, ==, 2);
}
RTEST_END;

typedef struct {
  REvLoop * loop;
  ruint group;
  ruint added;
  rauint done, ended;
} RTestLoopAdder;

static void
r_test_loop_empty_task (rpointer data, RTaskQueue * queue, RTask * task)
{
  (void) data;
  (void) queue;
  (void) task;
}

static void
r_test_loop_adder_done (rpointer data, REvLoop * loop)
{
  (void) loop;
  r_atomic_uint_fetch_add (&((RTestLoopAdder *)data)->done, 1);
}

/* One at a time, so that no more than one is ever left. */
static rpointer
r_test_loop_adder_thread (rpointer data)
{
  RTestLoopAdder * a = data;
  RClockTime end = r_time_get_ts_monotonic () + R_SECOND / 2;
  RTask * task;
  ruint i = 0;

  do {
    if ((task = r_ev_loop_add_task_with_taskgroup (a->loop, a->group, r_test_loop_empty_task,
            r_test_loop_adder_done, a, NULL)) != NULL) {
      r_task_unref (task);
      a->added++;
      while (r_atomic_uint_load (&a->done) < a->added)
        r_thread_yield ();
    }
  } while (++i < 1000 && r_time_get_ts_monotonic () < end);
  r_atomic_uint_store (&a->ended, 1);

  return NULL;
}

static RThread *
r_test_loop_adder_start (RTestLoopAdder * a, REvLoop * loop, ruint group, const RBitset * cpuset)
{
  RThread * ret;

  a->loop = loop;
  a->group = group;
  a->added = 0;
  r_atomic_uint_store (&a->done, 0);
  r_atomic_uint_store (&a->ended, 0);
  r_assert_cmpptr ((ret = r_thread_new_full ("adder", cpuset, r_test_loop_adder_thread, a)), !=, NULL);

  return ret;
}

/* The loop can be done with a task before the thread that adds it goes on. That is more
 * likely if this one has to share its CPU with the thread of the queue. */
THREADS_RTEST (revloop, add_task_in_other_thread, RTEST_FAST)
{
  REvLoop * loop;
  RTaskQueue * tq = NULL;
  RClockEntry * timer = NULL;
  RTestLoopAdder a;
  RThread * thread;
  RBitset * cpuset;
  rsize cpu;
  ruint left;

  r_assert (r_bitset_init_stack (cpuset, r_sys_cpuset_max ()));
  if (r_sys_cpuset_allowed (cpuset) && (cpu = r_bitset_ctz (cpuset)) < cpuset->bits) {
    r_bitset_clear (cpuset);
    r_assert (r_bitset_set_bit (cpuset, cpu, TRUE));
    tq = r_task_queue_new_pin_on_each_cpu (cpuset, 1);
  }
  r_assert_cmpptr ((loop = r_ev_loop_new_full (NULL, tq)), !=, NULL);
  r_assert (r_ev_loop_add_callback_later (loop, &timer, R_SECOND * 3600, r_test_loop_rounds_cb, NULL, NULL));

  thread = r_test_loop_adder_start (&a, loop, 0, tq != NULL ? cpuset : NULL);
  while (r_atomic_uint_load (&a.ended) == 0) {
    left = r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
    r_assert_cmpuint (left, >=, 1);     /* the timer */
    r_assert_cmpuint (left, <=, 2);
    r_thread_yield ();
  }
  r_thread_join (thread);
  r_thread_unref (thread);
  r_assert_cmpuint (a.added, >, 0);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT), ==, 1);

  r_assert (r_ev_loop_cancel_timer (loop, timer));
  r_ev_loop_unref (loop);
  if (tq != NULL)
    r_task_queue_unref (tq);
}
RTEST_END;

/* The loop doesn't wait for a task that it was about to get. */
THREADS_RTEST (revloop, add_task_fails_in_other_thread, RTEST_FAST)
{
  REvLoop * loop;
  RTestLoopAdder a;
  RThread * thread;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  thread = r_test_loop_adder_start (&a, loop, r_ev_loop_task_group_count (loop), NULL);
  while (r_atomic_uint_load (&a.ended) == 0)
    r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_thread_join (thread);
  r_thread_unref (thread);
  r_assert_cmpuint (a.added, ==, 0);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_ev_loop_unref (loop);
}
RTEST_END;

static rpointer
r_test_loop_failing_adder_thread (rpointer data)
{
  REvLoop * loop = data;
  rsize i, added = 0;

  for (i = 0; i < 10; i++) {
    r_thread_usleep (1000);
    if (r_ev_loop_add_task_with_taskgroup (loop, r_ev_loop_task_group_count (loop),
          r_test_loop_empty_task, increment_rsize, &added, NULL) != NULL)
      added++;
  }

  return RSIZE_TO_POINTER (added);
}

/* If it waits for something else, it goes on waiting for that. */
THREADS_RTEST (revloop, add_task_fails_during_run_once, RTEST_FAST)
{
  REvLoop * loop;
  RThread * thread;
  rsize called = 0;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert (r_ev_loop_add_callback_later (loop, NULL, 50 * R_MSECOND, increment_rsize, &called, NULL));
  r_assert_cmpptr ((thread = r_thread_new ("adder", r_test_loop_failing_adder_thread, loop)), !=, NULL);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpuint (called, ==, 1);
  r_assert_cmpptr (r_thread_join (thread), ==, NULL);
  r_thread_unref (thread);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* Nor does it come back for that later on, as if something had happened. */
RTEST (revloop, add_task_fails_before_run_once, RTEST_FAST)
{
  REvLoop * loop;
  rsize called = 0;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert (r_ev_loop_add_callback_later (loop, NULL, 20 * R_MSECOND, increment_rsize, &called, NULL));
  r_assert_cmpptr (r_ev_loop_add_task_with_taskgroup (loop, r_ev_loop_task_group_count (loop),
        r_test_loop_empty_task, increment_rsize, &called, NULL), ==, NULL);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE), ==, 0);
  r_assert_cmpuint (called, ==, 1);
  r_ev_loop_unref (loop);
}
RTEST_END;

static const rboolean r_test_loop_shared_queue[] = { FALSE, TRUE };

/* The task has the last reference to the loop, and to the queue if that is the loop's. */
THREADS_RTEST_LOOP (revloop, unref_before_task_ends, RTEST_FAST, 0, R_N_ELEMENTS (r_test_loop_shared_queue))
{
  REvLoop * loop;
  RTaskQueue * tq = NULL;
  RTask * task;
  RTestLoopUnref c;

  r_atomic_uint_store (&c.go, 0);
  r_atomic_uint_store (&c.done, 0);
  r_atomic_uint_store (&c.notified, 0);
  if (r_test_loop_shared_queue[__i])
    r_assert_cmpptr ((tq = r_task_queue_new (1, 1)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (NULL, tq)), !=, NULL);
  r_assert_cmpptr ((task = r_ev_loop_add_task (loop, r_test_loop_wait_task,
          r_test_loop_unref_done, &c, r_test_loop_unref_notify)), !=, NULL);
  r_task_unref (task);
  r_ev_loop_unref (loop);
  r_assert_cmpuint (r_atomic_uint_load (&c.notified), ==, 0);

  r_atomic_uint_store (&c.go, 1);
  while (r_atomic_uint_load (&c.notified) == 0)
    r_thread_yield ();
  r_assert_cmpuint (r_atomic_uint_load (&c.done), ==, 0);
  if (tq != NULL)
    r_task_queue_unref (tq);
}
RTEST_END;

#ifdef R_OS_LINUX
static rpointer
r_test_loop_thread (rpointer data)
{
  return data;
}

/* A loop is of use without its queue, but takes no tasks. */
RTEST (revloop, no_threads, RTEST_FAST)
{
  struct rlimit lim, old;
  REvLoop * loop;
  RThread * thread;
  rsize count = 0;

  r_assert_cmpint (getrlimit (RLIMIT_NPROC, &old), ==, 0);
  lim = old;
  lim.rlim_cur = 0;
  r_assert_cmpint (setrlimit (RLIMIT_NPROC, &lim), ==, 0);
  loop = r_ev_loop_new ();
  thread = r_thread_new (NULL, r_test_loop_thread, NULL);
  r_assert_cmpint (setrlimit (RLIMIT_NPROC, &old), ==, 0);
  r_assert_cmpptr (loop, !=, NULL);

  if (thread != NULL) {   /* the limit doesn't hold for root */
    r_thread_join (thread);
    r_thread_unref (thread);
  } else {
    r_assert_cmpuint (r_ev_loop_task_group_count (loop), ==, 0);
    r_assert_cmpptr (r_ev_loop_add_task (loop, r_test_loop_cancelled_task, NULL, NULL, NULL), ==, NULL);
    r_assert_cmpptr (r_ev_loop_add_task (loop, r_test_loop_cancelled_task,
          r_test_loop_cancelled_done, NULL, NULL), ==, NULL);
  }
  r_assert (r_ev_loop_add_callback (loop, FALSE, increment_rsize, &count, NULL));
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (count, ==, 1);
  r_ev_loop_unref (loop);
}
RTEST_END;
#endif

static void
r_test_loop_use_up_memory_task (rpointer data, RTaskQueue * queue, RTask * task)
{
  (void) data;
  (void) queue;
  (void) task;
  r_test_oom_arm (0);
}

static void
r_test_loop_give_memory_back (rpointer data, REvLoop * loop)
{
  (void) data;
  (void) loop;
  r_test_oom_disarm ();
}

/* The end of a task gets to the loop, even if there is no memory left then. */
THREADS_RTEST (revloop, task_done_out_of_memory, RTEST_FAST)
{
  REvLoop * loop;
  RTask * task;

  r_test_oom_install ();
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((task = r_ev_loop_add_task (loop, r_test_loop_use_up_memory_task,
          r_test_loop_give_memory_back, NULL, NULL)), !=, NULL);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_task_unref (task);
  r_ev_loop_unref (loop);
  r_test_oom_uninstall ();
}
RTEST_END;

/* A loop has all it needs, or there is none. The clock and the queue stay with the caller. */
THREADS_RTEST (revloop, new_out_of_memory, RTEST_FAST)
{
  REvLoop * loop;
  RTaskQueue * tq;
  RClock * clock;
  ruint n = 0, failed;

  r_test_oom_install ();
  r_test_oom_max = 1;
  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((tq = r_task_queue_new (1, 1)), !=, NULL);

  do {
    r_test_oom_arm (n++);
    loop = r_ev_loop_new_full (clock, tq);
    failed = r_test_oom_disarm ();
    r_assert_cmpint (loop != NULL, ==, failed == 0);
    if (loop != NULL)
      r_ev_loop_unref (loop);
    r_assert_cmpuint (r_ref_refcount (clock), ==, 1);
    r_assert_cmpuint (r_ref_refcount (tq), ==, 1);
  } while (failed > 0);
  r_assert_cmpuint (n, >, 2);

  r_task_queue_unref (tq);
  r_clock_unref (clock);
  r_test_oom_uninstall ();
}
RTEST_END;

/* What isn't added stays with the caller. */
RTEST (revloop, add_out_of_memory, RTEST_FAST)
{
  REvLoop * loop;
  rboolean ret[4];
  ruint notified = 0;
  rsize i;

  r_test_oom_install ();
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_test_oom_arm (0);
  ret[0] = r_ev_loop_add_callback (loop, FALSE, increment_rsize, &notified, r_test_loop_count_notify);
  ret[1] = r_ev_loop_add_callback (loop, TRUE, increment_rsize, &notified, r_test_loop_count_notify);
  ret[2] = r_ev_loop_add_prepare (loop, update_clock_qmsec_func, &notified, r_test_loop_count_notify);
  ret[3] = r_ev_loop_add_idle (loop, update_clock_qmsec_func, &notified, r_test_loop_count_notify);
  r_test_oom_disarm ();

  for (i = 0; i < R_N_ELEMENTS (ret); i++)
    r_assert (!ret[i]);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_ev_loop_unref (loop);
  r_test_oom_uninstall ();
  r_assert_cmpuint (notified, ==, 0);
}
RTEST_END;

THREADS_RTEST (revloop, add_task_with_taskgroup, RTEST_FAST)
{
  REvLoop * loop;
  RClock * clock;
  RThread * thread[2] = { NULL, NULL };
  RTaskQueue * tq;
  RTask * task;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((tq = r_task_queue_new (2, 1)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, tq)), !=, NULL);

  r_assert_cmpptr ((task = r_ev_loop_add_task_with_taskgroup (loop, 0,
          register_thread_task, task_done, &thread[0], NULL)), !=, NULL);

  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (r_ev_loop_get_iterations (loop), ==, 1);
  r_assert_cmpuint (r_ev_loop_get_idle_count (loop), ==, 0);
  r_assert_cmpptr (thread[0], !=, r_thread_current ());
  r_task_unref (task);

  r_assert_cmpptr ((task = r_ev_loop_add_task_with_taskgroup (loop, 1,
          register_thread_task, task_done, &thread[1], NULL)), !=, NULL);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (r_ev_loop_get_iterations (loop), ==, 2);
  r_assert_cmpuint (r_ev_loop_get_idle_count (loop), ==, 0);
  r_assert_cmpptr (thread[1], !=, r_thread_current ());
  r_assert_cmpptr (thread[0], !=, thread[1]);
  r_task_unref (task);

  r_assert_cmpptr ((task = r_ev_loop_add_task_with_taskgroup (loop, 0,
          register_thread_task, task_done, &thread[1], NULL)), !=, NULL);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (r_ev_loop_get_iterations (loop), ==, 3);
  r_assert_cmpuint (r_ev_loop_get_idle_count (loop), ==, 0);
  r_assert_cmpptr (thread[1], !=, r_thread_current ());
  r_assert_cmpptr (thread[0], ==, thread[1]);
  r_task_unref (task);

  r_ev_loop_unref (loop);
  r_clock_unref (clock);
  r_task_queue_unref (tq);
}
RTEST_END;

