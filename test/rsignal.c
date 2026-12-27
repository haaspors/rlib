#include <rlib/ros.h>

/* rtest has a timer of its own, and not every system can have another one. */
#if (defined (R_OS_LINUX) || defined (R_OS_WIN32)) && defined (RLIB_HAVE_SIGNALS)
#include "oomhook.h"
#include <signal.h>

static const struct {
  RClockTime timeout;
  RClockTime interval;
} r_test_signal_timers[] = {
  { R_MSECOND, 0 },
  { 0, R_MSECOND },
  { R_MSECOND, R_MSECOND },
};

static volatile sig_atomic_t r_test_signal_alrms;

static void
r_test_signal_alrm (int sig)
{
  (void) sig;
  r_test_signal_alrms++;
}

/* There is none on Windows. */
static RSignalFunc
r_test_signal_alrm_handler (void)
{
#ifdef R_OS_LINUX
  struct sigaction sa;

  r_assert_cmpint (sigaction (SIGALRM, NULL, &sa), ==, 0);
  return sa.sa_handler;
#else
  return NULL;
#endif
}

RTEST_LOOP (rsignal, alrm_timer, RTEST_FAST, 0, R_N_ELEMENTS (r_test_signal_timers))
{
  RSignalFunc old = r_test_signal_alrm_handler ();
  RSigAlrmTimer * timer;
  RClockTime start = r_time_get_ts_monotonic ();
  int alrms = r_test_signal_timers[__i].interval > 0 ? 3 : 1;

  r_test_signal_alrms = 0;
  r_assert_cmpptr ((timer = r_sig_alrm_timer_new_interval_delayed (
          r_test_signal_timers[__i].timeout, r_test_signal_timers[__i].interval,
          r_test_signal_alrm)), !=, NULL);
  while (r_test_signal_alrms < alrms)
    r_thread_usleep (100);
  /* Or it was the timeout of the test, which is an alarm as well. */
  r_assert_cmpuint (r_time_get_ts_monotonic () - start, <, RTEST_TIMEOUT / 2);
  r_sig_alrm_timer_cancel (timer);
  r_assert (r_test_signal_alrm_handler () == old);
}
RTEST_END;

RTEST_LOOP (rsignal, alrm_timer_out_of_memory, RTEST_FAST, 0, R_N_ELEMENTS (r_test_signal_timers))
{
  RSignalFunc old = r_test_signal_alrm_handler ();
  RSigAlrmTimer * timer;
  ruint failed;

  r_test_oom_install ();
  r_test_oom_arm (0);
  timer = r_sig_alrm_timer_new_interval_delayed (r_test_signal_timers[__i].timeout,
      r_test_signal_timers[__i].interval, r_test_signal_alrm);
  failed = r_test_oom_disarm ();
  r_test_oom_uninstall ();

  r_assert_cmpuint (failed, ==, 1);
  r_assert_cmpptr (timer, ==, NULL);
  r_assert (r_test_signal_alrm_handler () == old);
}
RTEST_END;
#endif
