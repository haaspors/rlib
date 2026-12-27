#include <rlib/ros.h>

#if (defined (R_OS_UNIX) || defined (R_OS_WIN32)) && defined (RLIB_HAVE_SIGNALS)
#include <signal.h>
#if defined (R_OS_LINUX) || defined (R_OS_WIN32)
#include "oomhook.h"
#endif
#ifdef R_OS_LINUX
#include <sys/resource.h>
#include <sys/time.h>
#endif
#ifdef R_OS_UNIX
#include <errno.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

static volatile sig_atomic_t r_test_signal_alrms;

static void
r_test_signal_alrm (int sig)
{
  (void) sig;
  r_test_signal_alrms++;
}

#ifdef R_OS_UNIX
/* What the parent has is not in the way of that, such as the one that rtest has for this test. */
RTEST (rsignal, alrm_timer_in_child, RTEST_FAST)
{
  RSigAlrmTimer * timer;
  pid_t pid;
  int status = 0;
  ruint i;

  r_assert_cmpint ((pid = fork ()), >=, 0);
  if (pid == 0) {
    r_test_signal_alrms = 0;
    if ((timer = r_sig_alrm_timer_new_oneshot (R_MSECOND, r_test_signal_alrm)) == NULL)
      _exit (1);
    for (i = 0; i < 2000 && r_test_signal_alrms == 0; i++)
      usleep (1000);
    _exit (r_test_signal_alrms == 1 ? 0 : 2);
  }

  while (waitpid (pid, &status, 0) < 0)
    r_assert_cmpint (errno, ==, EINTR);
  r_assert (WIFEXITED (status));
  r_assert_cmpint (WEXITSTATUS (status), ==, 0);
}
RTEST_END;
#endif

/* rtest has a timer of its own, and not every system can have another one. */
#if defined (R_OS_LINUX) || defined (R_OS_WIN32)
static const struct {
  RClockTime timeout;
  RClockTime interval;
} r_test_signal_timers[] = {
  { R_MSECOND, 0 },
  { 0, R_MSECOND },
  { R_MSECOND, R_MSECOND },
#ifdef R_OS_WIN32   /* has them in ms */
  { R_USECOND, 0 },
  { 0, R_USECOND },
#endif
};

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

#ifdef R_OS_WIN32
RTEST (rsignal, alrm_timer_too_long, RTEST_FAST)
{
  const RClockTime most = (RUINT32_MAX - 1) * R_MSECOND;
  RSigAlrmTimer * timer;

  r_assert_cmpptr ((timer = r_sig_alrm_timer_new_interval (most, r_test_signal_alrm)), !=, NULL);
  r_sig_alrm_timer_cancel (timer);
  r_assert_cmpptr (r_sig_alrm_timer_new_oneshot (most + 1, r_test_signal_alrm), ==, NULL);
  r_assert_cmpptr (r_sig_alrm_timer_new_interval_delayed (R_MSECOND, most + 1,
        r_test_signal_alrm), ==, NULL);
}
RTEST_END;
#endif

#ifdef R_OS_LINUX
/* The alarm must not come when the old handler, which may be the default one, is back. */
RTEST (rsignal, alrm_timer_cancel_as_it_fires, RTEST_FAST)
{
  RSignalFunc old = r_test_signal_alrm_handler ();
  RClockTime i, ts;

  signal (SIGALRM, SIG_DFL);
  for (i = 0; i < 1000; i++) {
    RSigAlrmTimer * timer;

    r_test_signal_alrms = 0;
    r_assert_cmpptr ((timer = r_sig_alrm_timer_new_interval (100 * R_USECOND,
            r_test_signal_alrm)), !=, NULL);
    /* To ask for the time lets thread sanitizer deliver the signal. */
    do {
      ts = r_time_get_ts_monotonic ();
    } while (r_test_signal_alrms == 0);
    while (r_time_get_ts_monotonic () < ts + i * 100)
      ;
    r_sig_alrm_timer_cancel (timer);
    r_assert (r_test_signal_alrm_handler () == SIG_DFL);
  }
  signal (SIGALRM, old);
}
RTEST_END;

/* What the application has set by itself goes on. */
RTEST (rsignal, alrm_timer_cancel_leaves_itimer, RTEST_FAST)
{
  const struct itimerval off = { { 0, 0 }, { 0, 0 } };
  struct itimerval itv = { { 0, 0 }, { 60, 0 } };
  RSigAlrmTimer * timer;

  r_assert_cmpint (setitimer (ITIMER_REAL, &itv, NULL), ==, 0);
  r_assert_cmpptr ((timer = r_sig_alrm_timer_new_oneshot (60 * R_SECOND,
          r_test_signal_alrm)), !=, NULL);
  r_sig_alrm_timer_cancel (timer);
  r_assert_cmpint (setitimer (ITIMER_REAL, &off, &itv), ==, 0);
  r_assert_cmpint (itv.it_value.tv_sec, >, 0);
}
RTEST_END;

/* Nor is an alarm of that lost, as then the system wouldn't send another one. */
RTEST (rsignal, alrm_timer_cancel_leaves_pending_itimer, RTEST_FAST)
{
  struct itimerval itv = { { 0, 1000 }, { 0, 1000 } }, off = { { 0, 0 }, { 0, 0 } };
  RSignalFunc old = r_test_signal_alrm_handler ();
  RSigAlrmTimer * timer;
  sigset_t alrm, set;
  ruint i;

  sigemptyset (&alrm);
  sigaddset (&alrm, SIGALRM);
  signal (SIGALRM, r_test_signal_alrm);
  r_assert_cmpptr ((timer = r_sig_alrm_timer_new_oneshot (60 * R_SECOND,
          r_test_signal_alrm)), !=, NULL);
  r_assert_cmpint (sigprocmask (SIG_BLOCK, &alrm, NULL), ==, 0);
  r_assert_cmpint (setitimer (ITIMER_REAL, &itv, NULL), ==, 0);
  do {
    r_assert_cmpint (sigpending (&set), ==, 0);
  } while (sigismember (&set, SIGALRM) == 0);
  r_sig_alrm_timer_cancel (timer);

  r_test_signal_alrms = 0;
  r_assert_cmpint (sigprocmask (SIG_UNBLOCK, &alrm, NULL), ==, 0);
  for (i = 0; i < 2000 && r_test_signal_alrms < 3; i++)
    usleep (1000);
  r_assert_cmpint (setitimer (ITIMER_REAL, &off, NULL), ==, 0);
  signal (SIGALRM, old);
  r_assert_cmpint (r_test_signal_alrms, >=, 3);
}
RTEST_END;

/* The one that is left goes on, and has the handler until it goes. */
RTEST (rsignal, alrm_timer_cancel_first_one, RTEST_FAST)
{
  RSignalFunc old = r_test_signal_alrm_handler ();
  RSigAlrmTimer * first, * second, * third;

  signal (SIGALRM, SIG_DFL);
  r_assert_cmpptr ((first = r_sig_alrm_timer_new_oneshot (60 * R_SECOND, r_test_signal_alrm)), !=, NULL);
  r_assert_cmpptr ((second = r_sig_alrm_timer_new_oneshot (60 * R_SECOND, SIG_IGN)), !=, NULL);
  r_assert_cmpptr ((third = r_sig_alrm_timer_new_interval (R_MSECOND, r_test_signal_alrm)), !=, NULL);
  r_sig_alrm_timer_cancel (second);
  r_sig_alrm_timer_cancel (first);
  r_test_signal_alrms = 0;
  while (r_test_signal_alrms < 3)
    r_thread_usleep (100);
  r_sig_alrm_timer_cancel (third);
  r_assert (r_test_signal_alrm_handler () == SIG_DFL);
  signal (SIGALRM, old);
}
RTEST_END;

/* A child can let go of what it has from its parent. */
RTEST (rsignal, alrm_timer_of_parent_in_child, RTEST_FAST)
{
  RSignalFunc old = r_test_signal_alrm_handler ();
  RSigAlrmTimer * timer, * first, * own;
  pid_t pid;
  int status = 0;
  ruint i;

  signal (SIGALRM, SIG_DFL);
  r_assert_cmpptr ((timer = r_sig_alrm_timer_new_oneshot (60 * R_SECOND, r_test_signal_alrm)), !=, NULL);
  r_assert_cmpint ((pid = fork ()), >=, 0);
  if (pid == 0) {
    /* These get the same numbers as those of the parent, where rtest has the first one. */
    if ((first = r_sig_alrm_timer_new_oneshot (60 * R_SECOND, r_test_signal_alrm)) == NULL ||
        (own = r_sig_alrm_timer_new_interval (R_MSECOND, r_test_signal_alrm)) == NULL)
      _exit (1);
    r_sig_alrm_timer_delete (timer);
    r_test_signal_alrms = 0;
    for (i = 0; i < 2000 && r_test_signal_alrms < 3; i++)
      usleep (1000);
    if (r_test_signal_alrms < 3)
      _exit (2);
    r_sig_alrm_timer_delete (own);
    r_sig_alrm_timer_delete (first);
    _exit (r_test_signal_alrm_handler () == SIG_DFL ? 0 : 3);
  }

  while (waitpid (pid, &status, 0) < 0)
    r_assert_cmpint (errno, ==, EINTR);
  r_sig_alrm_timer_delete (timer);
  signal (SIGALRM, old);
  r_assert (WIFEXITED (status));
  r_assert_cmpint (WEXITSTATUS (status), ==, 0);
}
RTEST_END;

static void
r_test_signal_alrm_info (int sig, siginfo_t * info, void * ctx)
{
  (void) sig;
  (void) info;
  (void) ctx;
}

/* Not only the function of the old handler comes back. */
RTEST (rsignal, alrm_timer_keeps_sigaction, RTEST_FAST)
{
  struct sigaction sa, old;
  RSigAlrmTimer * timer;

  r_memset (&sa, 0, sizeof (sa));
  sa.sa_sigaction = r_test_signal_alrm_info;
  sa.sa_flags = SA_SIGINFO | SA_NODEFER;
  sigemptyset (&sa.sa_mask);
  sigaddset (&sa.sa_mask, SIGUSR1);
  r_assert_cmpint (sigaction (SIGALRM, &sa, &old), ==, 0);
  r_assert_cmpptr ((timer = r_sig_alrm_timer_new_oneshot (60 * R_SECOND,
          r_test_signal_alrm)), !=, NULL);
  r_sig_alrm_timer_cancel (timer);
  r_assert_cmpint (sigaction (SIGALRM, &old, &sa), ==, 0);
  r_assert (sa.sa_sigaction == r_test_signal_alrm_info);
  r_assert_cmpint (sa.sa_flags & (SA_SIGINFO | SA_NODEFER | SA_RESTART), ==, SA_SIGINFO | SA_NODEFER);
  r_assert_cmpint (sigismember (&sa.sa_mask, SIGUSR1), ==, 1);
}
RTEST_END;

RTEST_LOOP (rsignal, alrm_timer_fails, RTEST_FAST, 0, R_N_ELEMENTS (r_test_signal_timers))
{
  RSignalFunc old = r_test_signal_alrm_handler ();
  RSigAlrmTimer * timer;
  struct rlimit lim, olim;

  r_assert_cmpint (getrlimit (RLIMIT_SIGPENDING, &olim), ==, 0);
  lim = olim;
  lim.rlim_cur = 0;
  r_assert_cmpint (setrlimit (RLIMIT_SIGPENDING, &lim), ==, 0);
  timer = r_sig_alrm_timer_new_interval_delayed (r_test_signal_timers[__i].timeout,
      r_test_signal_timers[__i].interval, r_test_signal_alrm);
  r_assert_cmpint (setrlimit (RLIMIT_SIGPENDING, &olim), ==, 0);

  r_assert_cmpptr (timer, ==, NULL);
  r_assert (r_test_signal_alrm_handler () == old);
}
RTEST_END;
#endif
#endif
#endif
