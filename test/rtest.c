#include <rlib/rlib.h>
#include <rlib/ros.h>

#if defined (R_OS_UNIX) && defined (RLIB_HAVE_SIGNALS)
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

static ruint
dummy_use__counter__func (void)
{
  /* Internally rtest is using __COUNTER__ */
  /* Usage of __COUNTER__ before tests could screw up test definitions */
  return __COUNTER__;
}

RTEST (rtest, use__COUNTER__, RTEST_FAST)
{
  dummy_use__counter__func ();
}
RTEST_END;

RTEST (rtest, asserts, RTEST_FAST)
{
  int dummy = 42;
  int foobar = 0;

  r_assert (TRUE);
  r_assert_cmpint (42, ==, 21*3 - 21);
  r_assert_cmpuint (42, <, 21*3);
  r_assert_cmphex (0x42, >, 21*3);
  r_assert_cmpptr (&dummy, !=, &foobar); /* Does the stack grow up or down? :P */
  r_assert_cmpfloat (3.14f, !=, 3.141592f);
  r_assert_cmpfloat (3.14, ==, 3.1400);

  r_assert_cmpstr ("Hello", !=, "Foobar");

  r_assert_cmpstrn ("Hello", !=, "Foobar", 3);
  r_assert_cmpstrn ("Hello", !=, "Foobar", 5);
  r_assert_cmpstrn ("Foo", ==, "Foobar", 3);
  r_assert_cmpstrn ("foo", !=, "Foobar", 3);

  r_assert_cmpstrsize ("Hello", 5, !=, "Foobar", 6);
  r_assert_cmpstrsize ("Hello", -1, !=, "Foobar", -1);
  r_assert_cmpstrsize ("Hello", -1, ==, "Hello", -1);
}
RTEST_END;

RTEST (rtest, assert_cmpbuf, RTEST_FAST)
{
  RBuffer * a, * b, * c;

  r_assert_cmpptr ((a = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS ("Hello"))), !=, NULL);
  r_assert_cmpptr ((b = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS ("Foobar"))), !=, NULL);
  r_assert_cmpptr ((c = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS ("Foo"))), !=, NULL);

  r_assert_cmpbuf (a, 0, ==, a, 0, 5);
  r_assert_cmpbuf (a, 0, !=, b, 0, 5);
  r_assert_cmpbuf (a, 0, ==, b, 0, 0);

  r_assert_cmpbufsize (a, 0, 5, ==, a, 0, 5);
  r_assert_cmpbufsize (a, 0, -1, ==, a, 0, -1);
  r_assert_cmpbufsize (a, 0, 3, !=, a, 0, 5);
  r_assert_cmpbufsize (a, 0, -1, !=, b, 0, -1);
  r_assert_cmpbufsize (b, 0, 3, ==, c, 0, 3);

  r_assert_cmpbufmem (b, 0, -1, ==, "Foobar", 6);
  r_assert_cmpbufmem (b, 0, -1, !=, "Hello", 5);

  r_buffer_unref (a);
  r_buffer_unref (b);
  r_buffer_unref (c);
}
RTEST_END;

RTEST (rtest, sym_spacing, RTEST_FAST)
{
  const RTest * test1 = &_RTEST_DATA_NAME (rtest, asserts);
  const RTest * test2 = &_RTEST_DATA_NAME (rtest, sym_spacing);
  rsize diff;

  r_assert_cmpuint (sizeof (RTest), ==, RLIB_SIZEOF_RTEST);
  r_assert_cmpptr (test1, !=, test2);

  diff = ((test1 > test2) ?
        ((ruint8*)test1 - (ruint8*)test2) : ((ruint8*)test2 - (ruint8*)test1));
  r_assert_cmpuint (diff % sizeof (RTest), ==, 0);
}
RTEST_END;

RTEST (rtest, assert_logs, RTEST_FAST)
{
  R_LOG_CATEGORY_DEFINE (tmpcat, "foobar", "foobar category", R_CLR_BG_RED);
  r_log_category_register (&tmpcat);

  r_assert_logs_cat (R_LOG_CAT_LEVEL (&tmpcat, R_LOG_LEVEL_TRACE, "foobar"), &tmpcat);
  r_assert_logs_level (R_LOG_CAT_LEVEL (&tmpcat, R_LOG_LEVEL_INFO, "foobar"), R_LOG_LEVEL_INFO);
  r_assert_logs_msg (R_LOG_CAT_LEVEL (&tmpcat, R_LOG_LEVEL_DEBUG, "foobar"), "foobar");
  r_assert_logs_full (R_LOG_CAT_LEVEL (&tmpcat, R_LOG_LEVEL_FIXME, "foobar"), &tmpcat, R_LOG_LEVEL_FIXME, "foobar");

  r_log_category_unregister (&tmpcat);
}
RTEST_END;

#if defined (R_OS_UNIX) && defined (RLIB_HAVE_SIGNALS)
#define TEST_RTEST_ENV    "R_TEST_RTEST"    /* set for the tests that others run */

/* Runs the tests of @filter in a runner of their own, also those that are skipped. Returns
 * what waitpid () gives, and the start of what it printed in @out, unless that is NULL. */
static int
r_test_rtest_run (const rchar * filter, const rchar * multiplier, rboolean nofork,
    rchar * out, rsize size)
{
  rchar * exe;
  rsize used = 0;
  int status, fds[2];
  ssize_t n;
  pid_t pid;

  r_assert_cmpptr ((exe = r_proc_get_exe_path ()), !=, NULL);
  r_assert_cmpint (pipe (fds), ==, 0);
  r_assert_cmpint ((pid = fork ()), >=, 0);
  if (pid == 0) {
    int fd;

    /* The failures that are expected would look like those of this run, and a
     * runner takes over the signals of a terminal that it reads from. */
    if ((fd = open ("/dev/null", O_RDWR)) >= 0) {
      dup2 (fd, STDIN_FILENO);
      dup2 (out != NULL ? fds[1] : fd, STDOUT_FILENO);
      dup2 (fd, STDERR_FILENO);
    }
    close (fds[0]);
    close (fds[1]);

    r_setenv (TEST_RTEST_ENV, "1", TRUE);
    r_unsetenv ("RNOTIMEOUT");
    r_unsetenv ("RNOFORK");
    r_unsetenv ("RTIMEOUT_MULTIPLIER");
    r_unsetenv ("R_DEBUG_FILE");
    if (nofork)
      r_setenv ("RNOFORK", "1", TRUE);
    if (multiplier != NULL)
      r_setenv ("RTIMEOUT_MULTIPLIER", multiplier, TRUE);

    execl (exe, exe, "-i", "-f", filter, (char *) NULL);
    _exit (127);
  }

  close (fds[1]);
  if (out != NULL) {
    while ((n = read (fds[0], out + used, size - 1 - used)) > 0)
      used += (rsize) n;
    out[used] = 0;
  }
  close (fds[0]);

  r_assert_cmpint (waitpid (pid, &status, 0), ==, pid);
  r_assert (!WIFEXITED (status) || WEXITSTATUS (status) != 127);
  r_free (exe);
  return status;
}

/* What timeout_multiplier runs: it takes longer than its timeout, but only then.
 * Skipped otherwise, as a slow machine could go over so short a timeout. */
RTEST_DEFINE_TEST (rtest, timeout_multiplier_slow, R_TEST_SKIP_TEMP,
    RTEST_FAST | R_TEST_FLAG_LOOP, 100 * R_MSECOND, 0, 2)
{
  if (r_getenv (TEST_RTEST_ENV) != NULL)
    r_thread_usleep (300 * 1000);
}
RTEST_END;

static const struct {
  const rchar * multiplier;
  rboolean nofork;
  rboolean passes;
} test_timeout_multipliers[] = {
  { NULL,     FALSE,  FALSE },
  { NULL,     TRUE,   FALSE },
  { "50",     FALSE,  TRUE },
  { "50",     TRUE,   TRUE },
  /* Not valid, so the timeout is what it is without one. */
  { "0",      FALSE,  FALSE },
  { "-50",    FALSE,  FALSE },
  { "50x",    FALSE,  FALSE },
  { "65536",  FALSE,  FALSE },
};

RTEST_LOOP (rtest, timeout_multiplier, RTEST_SLOW, 0, R_N_ELEMENTS (test_timeout_multipliers))
{
  rchar out[4096];
  int status;

  /* What it runs would be traced as well, and has no timeouts then. */
  if (r_proc_is_debugger_attached ())
    return;

  status = r_test_rtest_run ("/rtest/timeout_multiplier_slow",
      test_timeout_multipliers[__i].multiplier, test_timeout_multipliers[__i].nofork, out, sizeof (out));
  /* With a sanitizer a timeout may also end it with a signal, or with another status. */
  if (test_timeout_multipliers[__i].passes) {
    r_assert (WIFEXITED (status) && WEXITSTATUS (status) == 0);
    r_assert_cmpptr (r_strstr (out, " 2 passed,"), !=, NULL);
  } else {
    r_assert (!WIFEXITED (status) || WEXITSTATUS (status) != 0);
    r_assert_cmpptr (r_strstr (out, " 1 passed,"), ==, NULL);
  }
}
RTEST_END;

#define TEST_RTEST_FAILURES   256

/* What exit_status runs. */
SKIP_RTEST_LOOP (rtest, exit_status_failure, RTEST_FAST, 0, TEST_RTEST_FAILURES)
{
  r_assert (r_getenv (TEST_RTEST_ENV) == NULL);
}
RTEST_END;

/* The system keeps 8 bits of it, so the number of failures can look like a success. */
RTEST (rtest, exit_status, RTEST_SLOW)
{
  int status = r_test_rtest_run ("/rtest/exit_status_failure", NULL, TRUE, NULL, 0);

  r_assert (WIFEXITED (status));
  r_assert_cmpint (WEXITSTATUS (status), ==, 1);
}
RTEST_END;
#endif

/********************************************************/
/* Main entry point and test runner                     */
/********************************************************/
RTEST_MAIN ("test build");
