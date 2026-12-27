/* RLIB - Convenience library for useful things
 * Copyright (C) 2015-2018 Haakon Sporsheim <haakon.sporsheim@gmail.com>
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 3.0 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library.
 * See the COPYING file at the root of the source repository.
 */

#include "config.h"
#include "rlib-private.h"
#include <rlib/rtest.h>

#include <rlib/os/rproc.h>
#include <rlib/os/rsignal.h>
#include <rlib/rio.h>

#include <rlib/concurrency/ratomic.h>
#include <rlib/rassert.h>
#include <rlib/os/renv.h>
#include <rlib/rlog.h>
#include <rlib/rmem.h>
#include <rlib/rstr.h>
#include <rlib/concurrency/rthreads.h>
#include <rlib/rtime.h>
#include <rlib/os/rtty.h>

#include <setjmp.h>
#ifdef HAVE_SIGNAL_H
#include <signal.h>
#endif

/* A jump out of a signal handler has to unblock the signal too. */
#if defined (R_OS_UNIX) && defined (RLIB_HAVE_SIGNALS)
typedef sigjmp_buf RTestJmpBuf;
#define r_test_setjmp(jb)         sigsetjmp (jb, 1)
#define r_test_longjmp(jb, val)   siglongjmp (jb, val)
#else
typedef jmp_buf RTestJmpBuf;
#define r_test_setjmp(jb)         setjmp (jb)
#define r_test_longjmp(jb, val)   longjmp (jb, val)
#endif

#if defined (HAVE_WINDOWS_H)
#include <windows.h>
#include <dbghelp.h>   /* linked via meson (Windows libs), for MSVC and mingw */
#endif

#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#ifdef HAVE_SYS_TYPES_H
#include <sys/types.h>
#endif
#ifdef HAVE_SYS_WAIT_H
#include <sys/wait.h>
#endif
#ifdef HAVE_FCNTL_H
#include <fcntl.h>
#endif

#if defined (R_OS_LINUX)
#if defined (__SANITIZE_ADDRESS__)
#define R_TEST_CHECK_LEAKS  1
#elif defined (__has_feature)
#if __has_feature (address_sanitizer)
#define R_TEST_CHECK_LEAKS  1
#endif
#endif
#endif
#ifdef R_TEST_CHECK_LEAKS
#include <sanitizer/lsan_interface.h>
#endif

#ifdef _r_test_mark_position
#undef _r_test_mark_position
#endif

/* FIXME: move forking/process stuff to rproc */
/* FIXME: move pipe stuff to rproc or rpipe? */
/* TODO: Gather test log, 1. r_log 2. r_print[err] 3. stdout/stderr? */

#define R_TEST_THREADS              10240

static RTss                         g__r_test_last_pos_tss = R_TSS_INIT (NULL);

#ifdef R_OS_UNIX
#define _DO_CLR(SGR)  (r_isatty (r_fileno (f))) ? SGR : ""
#else
#define _DO_CLR(SGR) ""
#endif

#define _RESET_CLR    _DO_CLR (R_TTY_SGR_RESET)
#define _TIME_CLR     _DO_CLR (R_TTY_SGR1 (R_TTY_SGR_FG_ARG (R_CLR_CYAN)))
#define _TIME_ERR_CLR _DO_CLR (R_TTY_SGR1 (R_TTY_SGR_FG_ARG (R_CLR_YELLOW)))
#define _RES_CLR(CLR) _DO_CLR (R_TTY_SGR2 (R_TTY_SGR_BOLD_ARG, R_TTY_SGR_FG_ARG(CLR)))

#define _SKIP_ARGS(COUNT)  (COUNT) ? (_RES_CLR (R_CLR_BLUE))    : "", COUNT, _RESET_CLR
#define _HEAVY_ARGS(COUNT) (COUNT) ? (_RES_CLR (R_CLR_CYAN))    : "", COUNT, _RESET_CLR
#define _BROKEN_ARGS(COUNT)(COUNT) ? (_RES_CLR (R_CLR_YELLOW))  : "", COUNT, _RESET_CLR
#define _SUCC_ARGS(COUNT)  (COUNT) ? (_RES_CLR (R_CLR_GREEN))   : "", COUNT, _RESET_CLR
#define _FAIL_ARGS(COUNT)  (COUNT) ? (_RES_CLR (R_CLR_RED))     : "", COUNT, _RESET_CLR
#define _ERR_ARGS(COUNT)   (COUNT) ? (_RES_CLR (R_CLR_MAGENTA)) : "", COUNT, _RESET_CLR

#if defined (R_OS_WIN32)
R_ATTR_UNUSED static const int g__r_test_sigs[] = {
  SIGABRT, SIGFPE, SIGSEGV, SIGILL
};
#elif defined (R_OS_UNIX) && defined (RLIB_HAVE_SIGNALS)
static const int g__r_test_sigs[] = {
  SIGQUIT, SIGILL, SIGTRAP, SIGABRT,
#ifdef SIGSTKFLT
  SIGSTKFLT,
#endif
  SIGFPE, SIGSEGV, SIGBUS, SIGSYS,
  /* SIGTERM / SIGINT are caught so that when meson (or a user)
   * terminates a running test, the handler can print the current
   * /<suite>/<name> before _exit-ing. SIGKILL of course can't be
   * caught; we get the diagnostic line within meson's grace period. */
  SIGTERM, SIGINT
#ifdef SIGXCPU
  , SIGXCPU
#endif
#ifdef SIGXFSZ
  , SIGXFSZ
#endif
};
#endif

typedef struct {
  RTestRunState state;

  RThread * thread;
  RSigAlrmTimer * timer;

#if defined (R_OS_WIN32)
  RTestLastPos * lastpos;
  RTestLastPos * failpos;
#elif defined (R_OS_UNIX)
  pid_t pid;
#endif
} RTestRunForkCtx;
#if defined (R_OS_WIN32) || defined (R_OS_UNIX)
static RTestRunForkCtx *    g__r_test_fork_ctx = NULL;
#endif

typedef struct {
  RThread * thread;
  RSigAlrmTimer * timer;

  RTestJmpBuf jb;

  /* The test currently in flight (for diagnostic signal handlers).
   * Set by r_test_run_nofork before test->func runs. */
  const RTest * test;
  rsize __i;
  RClockTime start_ts;

  /* <private> */
#ifdef RLIB_HAVE_SIGNALS
#if defined (R_OS_WIN32)
  LPTOP_LEVEL_EXCEPTION_FILTER ouef;
  void (*osigabrt) (int);
#else
#ifdef HAVE_SIGALTSTACK
  stack_t ss;
  stack_t oss;
#endif
#ifdef HAVE_SIGACTION
  struct sigaction sa, osa[R_N_ELEMENTS (g__r_test_sigs)];
#endif
#endif
#endif

  rsize maxposcount;
  RTestLastPos * pos;
  rauint poscount;

  RTestLastPos * lastpos;
  RTestLastPos * failpos;
} RTestRunNoForkCtx;
static RTestRunNoForkCtx *  g__r_test_nofork_ctx = NULL;
static void r_test_run_nofork_cleanup (RTestRunNoForkCtx * ctx);


R_LOG_CATEGORY_DEFINE_STATIC (rtest_logcat, "test", "Test logger",
    R_CLR_BG_MAGENTA | R_CLR_FMT_BOLD);
#define R_LOG_CAT_DEFAULT &rtest_logcat

/* Tracker for the in-progress report so async-ish handlers (timer,
 * SIGTERM) can dump what's been run, what's in flight, and recent
 * history. Set by r_test_run_tests_full while a suite is running. */
static RTestReport *  g__r_test_current_report = NULL;
static rsize          g__r_test_current_run_idx = 0;

/* From RTIMEOUT_MULTIPLIER. */
static ruint          g__r_test_timeout_multiplier = 1;

static RClockTime
r_test_get_timeout (const RTest * test, rboolean notimeout)
{
  if (notimeout || test->timeout == R_CLOCK_TIME_NONE)
    return R_CLOCK_TIME_NONE;

  return test->timeout * g__r_test_timeout_multiplier;
}

/* 16 bits, as the timer on Windows takes milliseconds in 32 bits. */
static ruint
r_test_parse_timeout_multiplier (const rchar * str)
{
  const rchar * end;
  RStrParse res;
  ruint16 ret;

  if (str == NULL)
    return 1;

  ret = r_str_to_uint16 (str, &end, 10, &res);
  if (res != R_STR_PARSE_OK || *end != 0 || ret == 0) {
    R_LOG_ERROR ("RTIMEOUT_MULTIPLIER must be from 1 to %u, not \"%s\"", RUINT16_MAX, str);
    return 1;
  }

  return ret;
}

static const rchar *
r_test_get_run_str (RTestRunState state, RTestSkipReason skip,
    const rchar ** runresclr, R_ATTR_UNUSED FILE * f)
{
  switch (state) {
    case R_TEST_RUN_STATE_SUCCESS:
      *runresclr = _RES_CLR (R_CLR_GREEN);
      return "SUCCESS:";
    case R_TEST_RUN_STATE_FAILED:
      *runresclr = _RES_CLR (R_CLR_RED);
      return "FAIL:";
    case R_TEST_RUN_STATE_ERROR:
      *runresclr = _RES_CLR (R_CLR_MAGENTA);
      return "ERROR:";
    case R_TEST_RUN_STATE_SKIP:
      if (skip == R_TEST_SKIP_HEAVY) {
        *runresclr = _RES_CLR (R_CLR_CYAN);
        return "HEAVY:";
      } else if (skip == R_TEST_SKIP_BROKEN) {
        *runresclr = _RES_CLR (R_CLR_YELLOW);
        return "BROKEN:";
      }
      *runresclr = _RES_CLR (R_CLR_BLUE);
      return "SKIP:";
    case R_TEST_RUN_STATE_TIMEOUT:
      *runresclr = _RES_CLR (R_CLR_MAGENTA);
      return "TIMEOUT:";
    default:
      *runresclr = _RES_CLR (R_CLR_CYAN);
      return "INTERR:";
  };
}

void
r_test_init (void)
{
  r_log_category_register (&rtest_logcat);
  if (r_log_category_get_threshold (R_LOG_CAT_DEFAULT) < R_LOG_LEVEL_ERROR)
    r_log_category_set_threshold (R_LOG_CAT_DEFAULT, R_LOG_LEVEL_ERROR);
}

#define R_TEST_DUMP_RECENT 10

/* Print the in-progress report to f: counts, the test currently running
 * (if any), and the last few completed runs for context. Cheap enough to
 * call from a timer / signal handler (modulo r_fprintf not being strictly
 * async-signal-safe -- matches the existing handlers' best-effort style). */
static void
_r_test_dump_progress (FILE * f)
{
  const RTestReport * rep = g__r_test_current_report;
  const RTestRun * run;
  rsize cur, i, start;

  if (rep == NULL)
    return;

  cur = g__r_test_current_run_idx;

  r_fprintf (f,
      "\nrtest progress snapshot:\n"
      "  ran %"RSIZE_FMT"/%"RSIZE_FMT
      " (success: %"RSIZE_FMT", fail: %"RSIZE_FMT
      ", error: %"RSIZE_FMT", skip: %"RSIZE_FMT")\n",
      rep->success + rep->fail + rep->error + rep->skip, rep->total,
      rep->success, rep->fail, rep->error, rep->skip);

  if (cur < rep->total) {
    run = &rep->runs[cur];
    if (run->state == R_TEST_RUN_STATE_RUNNING && run->test != NULL) {
      RClockTime elapsed = r_time_get_ts_monotonic () - run->start;
      r_fprintf (f, "  currently running: /%s/%s/%"RSIZE_FMT
          " (in flight for %"R_TIME_FORMAT")\n",
          run->test->suite, run->test->name, run->__i,
          R_TIME_ARGS (elapsed));
    }
  }

  start = (cur > R_TEST_DUMP_RECENT) ? (cur - R_TEST_DUMP_RECENT) : 0;
  if (cur > start)
    r_fprintf (f, "  last %"RSIZE_FMT" completed:\n", cur - start);
  for (i = start; i < cur; i++) {
    const rchar * runres, * runresclr;
    run = &rep->runs[i];
    if (run->test == NULL) continue;
    runres = r_test_get_run_str (run->state, run->test->skip, &runresclr, f);
    r_fprintf (f, "    %-9s [%"R_TIME_FORMAT"] /%s/%s/%"RSIZE_FMT"\n",
        runres, R_TIME_ARGS (run->end - run->start),
        run->test->suite, run->test->name, run->__i);
  }
  fflush (f);
}

#if defined (R_OS_UNIX) && defined (HAVE_SIGACTION)
/* Informational signal -- dump progress and keep running. Hook for
 * pkill -USR1 (Linux) / Ctrl-T (BSD / macOS SIGINFO) on a hung-looking
 * test suite. Installed for the duration of r_test_run_tests_full only;
 * outside that window the default action applies. */
static void
_r_test_info_handler (int sig)
{
  (void) sig;
  _r_test_dump_progress (stderr);
}
#endif

/* Press-Enter-for-progress trigger -- works the same on every supported
 * platform but is implemented two different ways to stay fork-safe:
 *
 *   POSIX: stdin is put in O_ASYNC mode and SIGIO is hooked. The kernel
 *   delivers SIGIO to our PID (set via F_SETOWN) when input is ready;
 *   the handler drains stdin and dumps progress. Survives the fork()
 *   per test cleanly -- no extra thread, no inherited locks. F_SETOWN
 *   is set to the runner's PID so children spawned by r_test_run_fork
 *   don't also receive SIGIO when the user types.
 *
 *   Windows: spawn a reader thread that read()s stdin via r_io_read.
 *   Windows has no SIGIO, but it also has no real fork() (the fork
 *   runner uses CreateThread), so a background reader in the parent
 *   doesn't poison test threads' heap. */

#if defined (R_OS_UNIX)
static int g__r_test_stdin_orig_flags = -1;
static struct sigaction g__r_test_sigio_old_sa;

static void
_r_test_sigio_handler (int sig)
{
  ruint8 buf[64];
  (void) sig;
  /* Drain whatever's queued on stdin (read returns immediately because
   * O_NONBLOCK is set); EAGAIN simply means we're done. */
  while (read (STDIN_FILENO, buf, sizeof (buf)) > 0)
    ;
  _r_test_dump_progress (stderr);
}

static void
_r_test_sigio_enable (void)
{
  struct sigaction sa;
  int flags;

  if (!r_isatty (STDIN_FILENO))
    return;
  if ((flags = fcntl (STDIN_FILENO, F_GETFL)) < 0)
    return;
  if (fcntl (STDIN_FILENO, F_SETFL, flags | O_ASYNC | O_NONBLOCK) < 0)
    return;
  if (fcntl (STDIN_FILENO, F_SETOWN, getpid ()) < 0) {
    fcntl (STDIN_FILENO, F_SETFL, flags);
    return;
  }
  g__r_test_stdin_orig_flags = flags;

  sa.sa_handler = _r_test_sigio_handler;
  sigemptyset (&sa.sa_mask);
  sa.sa_flags = SA_RESTART;
  sigaction (SIGIO, &sa, &g__r_test_sigio_old_sa);
}

static void
_r_test_sigio_disable (void)
{
  if (g__r_test_stdin_orig_flags < 0)
    return;
  sigaction (SIGIO, &g__r_test_sigio_old_sa, NULL);
  fcntl (STDIN_FILENO, F_SETFL, g__r_test_stdin_orig_flags);
  g__r_test_stdin_orig_flags = -1;
}
#endif /* R_OS_UNIX */

#if defined (R_OS_WIN32) && defined (RLIB_HAVE_THREADS)
static rpointer
_r_test_stdin_reader_thread (rpointer data)
{
  ruint8 buf[64];
  RIOHandle stdin_h = GetStdHandle (STD_INPUT_HANDLE);
  (void) data;
  while (r_io_read (stdin_h, buf, sizeof (buf)) > 0) {
    if (g__r_test_current_report == NULL) break;
    _r_test_dump_progress (stderr);
  }
  return NULL;
}
#endif

rboolean
_r_test_mark_position (const rchar * file, ruint line, const rchar * func,
    rboolean assert)
{
  RTestLastPos * lastpos;

  if (g__r_test_nofork_ctx == NULL)
    return FALSE;

  if (R_UNLIKELY ((lastpos = r_tss_get (&g__r_test_last_pos_tss)) == NULL)) {
    ruint idx;

    idx = r_atomic_uint_fetch_add (&g__r_test_nofork_ctx->poscount, 1);
    if (idx >= g__r_test_nofork_ctx->maxposcount)
      return FALSE;

    lastpos = &g__r_test_nofork_ctx->pos[idx];
    r_tss_set (&g__r_test_last_pos_tss, lastpos);
  }

  lastpos->ts = r_time_get_ts_monotonic ();
  lastpos->file = file;
  lastpos->line = line;
  lastpos->func = func;
  lastpos->assert = assert;

  if (assert)
    g__r_test_nofork_ctx->failpos = lastpos;

  return TRUE;
}

static inline R_ATTR_NORETURN void
r_test_abort (void)
{
  if (g__r_test_nofork_ctx != NULL && g__r_test_nofork_ctx->thread == r_thread_current ())
    r_test_longjmp (g__r_test_nofork_ctx->jb, R_TEST_RUN_STATE_FAILED);
  else
    abort ();
}

void
r_test_assertion (RLogCategory * cat,
    const rchar * file, ruint line, const rchar * func,
    const rchar * fmt, ...)
{
  va_list args;

  va_start (args, fmt);
  r_test_assertionv (cat, file, line, func, fmt, args);
  va_end (args);
}

void
r_test_assertionv (RLogCategory * cat,
    const rchar * file, ruint line, const rchar * func,
    const rchar * fmt, va_list args)
{
  rchar * msg = r_strvprintf (fmt, args);
  _r_test_mark_position (file, line, func, TRUE);
  r_log_msg (cat, R_LOG_LEVEL_ERROR, file, line, func, msg);
  r_free (msg);
  r_test_abort ();
}

void
r_test_assertion_msg (RLogCategory * cat,
    const rchar * file, ruint line, const rchar * func, const rchar * msg)
{
  _r_test_mark_position (file, line, func, TRUE);
  r_log_msg (cat, R_LOG_LEVEL_ERROR, file, line, func, msg);
  r_test_abort ();
}

rchar *
r_test_dup_path (const RTest * test)
{
  return r_strjoin ("/", "", test->suite, test->name, NULL);
}

rboolean
r_test_fill_path (const RTest * test, rchar * path, rsize size)
{
  return r_strnjoin (path, size, "/", "", test->suite, test->name, NULL) != NULL;
}

static const RTest *
r_test_get_module_tests_using_find_section (RMODULE mod, rsize * count)
{
  rpointer sec;
  rsize secsize = 0;

  sec = r_module_find_section (mod, R_STR_WITH_SIZE_ARGS (RTEST_SECTION), &secsize);
  if (count != NULL)
    *count = secsize / sizeof (RTest);

  R_LOG_INFO ("Find '"RTEST_SECTION"' section in module %p -> %p (0x%"RSIZE_MODIFIER"x)",
      mod, sec, secsize);

  return sec;
}

static const RTest *
r_test_get_module_tests_using_magic (RMODULE mod, rsize * count)
{
  rchar name[] = R_STRINGIFY (_RTEST_SYM_)"0";
  const RTest * begin = RSIZE_TO_POINTER (RSIZE_MAX), * end = NULL, * cur, ** sym;
  int i;

  R_LOG_INFO ("Trying to find '"R_STRINGIFY (_RTEST_SYM_)"' symbols"
      " then iterate looking for RTEST magic");
  for (i = 0; i < 10; i++) {
    name[sizeof (R_STRINGIFY (_RTEST_SYM_))-1] = '0' + i;
    if ((sym = r_module_lookup (mod, name)) != NULL &&
        (*sym)->magic == _RTEST_MAGIC) {
      R_LOG_DEBUG ("Resolved '%s': %p", name, *sym);
      begin = MIN (begin, *sym);
      end = MAX (end, *sym);
    } else {
      R_LOG_DEBUG ("Not found '%s'", name);
    }
  }

  if (end == NULL) {
    R_LOG_CRITICAL ("Didn't find any '"R_STRINGIFY (_RTEST_SYM_)"' symbols");
    return NULL;
  }

  for (cur = begin - 1; cur->magic == _RTEST_MAGIC; cur--)
    begin = cur;
  for (cur = end + 1; cur->magic == _RTEST_MAGIC; cur++)
    end = cur;

  R_LOG_INFO ("Found RTESTs: first %p, last %p"
      " (size: 0x%"RSIZE_MODIFIER"x / 0x%"RSIZE_MODIFIER"x == %"RSIZE_FMT")",
      begin, end, RPOINTER_TO_SIZE (end) - RPOINTER_TO_SIZE (begin), sizeof (RTest),
      (RPOINTER_TO_SIZE (end) - RPOINTER_TO_SIZE (begin)) / sizeof (RTest));

  if (count != NULL)
    *count = (end - begin) + 1;

  return begin;
}

const RTest *
r_test_get_module_tests (RMODULE mod, rsize * count)
{
  const RTest * ret;
  RMODULE closemod;

  if (mod == NULL) {
    if ((closemod = mod = r_module_open (NULL, TRUE, NULL)) == NULL)
      return NULL;
  } else {
    closemod = NULL;
  }

  /* Try the r_module_find_section based impl */
  if ((ret = r_test_get_module_tests_using_find_section (mod, count)) == NULL) {
    /* Fallback using the magic symbol */
    R_LOG_CRITICAL ("Use fallback when finding module tests (using RTEST magic)");
    ret = r_test_get_module_tests_using_magic (mod, count);
  }

  if (closemod != NULL)
    r_module_close (mod);

  return ret;
}

#if defined (R_OS_WIN32)
typedef struct {
  const RTest * test;
  rsize __i;
  rboolean notimeout;
  RTestLastPos * lastpos, * failpos;
} RTestWin32Run;

static rpointer
r_test_run_pseudo_fork (rpointer data)
{
  const RTestWin32Run * win32run = data;
  RTestRunState ret;

  ret = r_test_run_nofork (win32run->test, win32run->__i, win32run->notimeout,
      win32run->lastpos, win32run->failpos, NULL, NULL);

  return RINT_TO_POINTER (ret);
}

RTestRunState
r_test_run_fork (const RTest * test, rsize __i, rboolean notimeout,
    RTestLastPos * lastpos, RTestLastPos * failpos, int * pid, int * exitcode)
{
  RTestWin32Run win32run = { test, __i, notimeout, lastpos, failpos };
  RTestRunForkCtx ctx = { R_TEST_RUN_STATE_NONE, NULL, NULL, NULL, NULL };
  rpointer res;

  (void) pid;
  (void) exitcode;

  if (g__r_test_fork_ctx != NULL) abort (); /* Can't use r_assert* here */
  if (g__r_test_nofork_ctx != NULL) abort (); /* Can't use r_assert* here */

  g__r_test_fork_ctx = &ctx;
  if ((ctx.thread = r_thread_new (NULL, r_test_run_pseudo_fork, &win32run)) == NULL) {
    /* Without threads the test has to do with this one. */
    g__r_test_fork_ctx = NULL;
    return r_test_run_nofork (test, __i, notimeout, lastpos, failpos, NULL, NULL);
  }
  res = r_thread_join (ctx.thread);
  g__r_test_fork_ctx = NULL;

  if (ctx.timer != NULL)
    r_sig_alrm_timer_cancel (ctx.timer);

  if (ctx.state != R_TEST_RUN_STATE_NONE) {
    if (ctx.lastpos != NULL)
      r_memcpy (lastpos, ctx.lastpos, sizeof (RTestLastPos));
    if (ctx.failpos != NULL) {
      r_memcpy (failpos, ctx.failpos, sizeof (RTestLastPos));
      ctx.state = R_TEST_RUN_STATE_FAILED; /* Assert on some thread, set failed */
    }

    return ctx.state;
  }

  return (RTestRunState)RPOINTER_TO_INT (res);
}
#elif defined (R_OS_UNIX)
static void
_r_test_fork_timeout_handler (int sig)
{
  if (sig != SIGALRM || g__r_test_fork_ctx == NULL || g__r_test_fork_ctx->thread == NULL)
    return;

  if (g__r_test_fork_ctx->thread == r_thread_current ()) {
    g__r_test_fork_ctx->state = R_TEST_RUN_STATE_TIMEOUT;
    kill (g__r_test_fork_ctx->pid, SIGKILL);
  } else {
    R_LOG_INFO ("SIGALRM: fwd signal to thread %p", g__r_test_fork_ctx->thread);
    r_thread_kill (g__r_test_fork_ctx->thread, sig);
  }
}

static void
r_test_run_fork_setup (RTestRunForkCtx * ctx, pid_t pid, RClockTime timeout)
{
  if (g__r_test_fork_ctx != NULL) abort (); /* Can't use r_assert* here */

  ctx->pid = pid;
  ctx->state = R_TEST_RUN_STATE_NONE;

  ctx->thread = r_thread_ref (r_thread_current ());

  /* Since this is parent process parachute, add 100ms.
   * Meaning; if nofork timeout timer fails, this will kick inn 100ms later
   */
  if (timeout != 0 && timeout != R_CLOCK_TIME_NONE)
    timeout += 100*R_MSECOND;
  ctx->timer = r_sig_alrm_timer_new_oneshot (timeout,
      _r_test_fork_timeout_handler);

  g__r_test_fork_ctx = ctx;
}

static void
r_test_run_fork_cleanup (RTestRunForkCtx * ctx)
{
  if (g__r_test_fork_ctx != ctx)
    return;
  g__r_test_fork_ctx = NULL;

  if (ctx->timer != NULL)
    r_sig_alrm_timer_cancel (ctx->timer);

  r_thread_unref (ctx->thread);
  ctx->thread = NULL;
}

RTestRunState
r_test_run_fork (const RTest * test, rsize __i, rboolean notimeout,
    RTestLastPos * lastpos, RTestLastPos * failpos, int * pidout, int * exitcode)
{
  RTestRunState ret = R_TEST_RUN_STATE_ERROR;
  pid_t pid, wpid;
  int fdp[2];

  if (R_UNLIKELY (test == NULL))
    return ret;

  if (R_UNLIKELY (pipe (fdp) != 0))
    return ret;

  lastpos->ts = r_time_get_ts_monotonic ();
  lastpos->file = __FILE__;
  lastpos->line = __LINE__;
  lastpos->func = R_STRFUNC;
  lastpos->assert = FALSE;

  if ((pid = fork ()) > 0) {
    RTestRunForkCtx ctx;
    int status;

    r_io_close (fdp[1]);
    *pidout = (int)pid;
    r_test_run_fork_setup (&ctx, pid, r_test_get_timeout (test, notimeout));
    wpid = waitpid (pid, &status, 0);
    r_test_run_fork_cleanup (&ctx);

    /* This allocates, so it isn't for the signal handler. */
    if (ctx.state == R_TEST_RUN_STATE_TIMEOUT) {
      R_LOG_WARNING ("SIGALRM: killed forked process %u", pid);
      _r_test_dump_progress (stderr);
    }

    if (wpid == pid) {
      if (WIFEXITED (status) && (*exitcode = WEXITSTATUS (status)) == 0) {
        if (r_io_read (fdp[0], &ret, sizeof (RTestRunState)) != sizeof (RTestRunState)) {
          R_LOG_WARNING ("Failed to read from pipe to forked child");
          ret = R_TEST_RUN_STATE_ERROR;
        }
        r_io_read (fdp[0], lastpos, sizeof (RTestLastPos));
        r_io_read (fdp[0], failpos, sizeof (RTestLastPos));
      }
    }
    r_io_close (fdp[0]);

    if (ctx.state != R_TEST_RUN_STATE_NONE)
      ret = ctx.state;
  } else if (pid == 0) {
    r_io_close (fdp[0]);
    ret = r_test_run_nofork (test, __i, notimeout, lastpos, failpos, NULL, NULL);
#ifdef R_TEST_CHECK_LEAKS
    /* _exit () skips the check at exit. A failed test leaks what it held. */
    if (ret == R_TEST_RUN_STATE_SUCCESS && __lsan_do_recoverable_leak_check () != 0)
      ret = R_TEST_RUN_STATE_ERROR;
#endif

    if (r_io_write (fdp[1], &ret, sizeof (RTestRunState)) != sizeof (RTestRunState))
      R_LOG_ERROR ("Failed to write to pipe to parent (forker)");
    if (r_io_write (fdp[1], lastpos, sizeof (RTestLastPos)) != sizeof (RTestLastPos))
      R_LOG_ERROR ("Failed to write to pipe to parent (forker)");
    if (r_io_write (fdp[1], failpos, sizeof (RTestLastPos)) != sizeof (RTestLastPos))
      R_LOG_ERROR ("Failed to write to pipe to parent (forker)");
    r_io_close (fdp[1]);
    _exit (0);
  } else {
    R_LOG_ERROR ("Failed to fork test /%s/%s/%"RSIZE_FMT,
        test->suite, test->name, __i);
    r_io_close (fdp[0]);
    r_io_close (fdp[1]);
  }

  return ret;
}
#endif

#ifdef R_OS_WIN32
static void
_r_test_nofork_win32_kill_test_thread (RTestRunState state)
{
  HANDLE h;

  if (g__r_test_fork_ctx == NULL)
    return;

  h = OpenThread (THREAD_TERMINATE, FALSE,
      r_thread_get_id (g__r_test_fork_ctx->thread));
  g__r_test_fork_ctx->state = state;
  if (h != NULL) {
    SuspendThread (h);

    /* Transfer over lastpos and failpos */
    g__r_test_fork_ctx->lastpos = g__r_test_nofork_ctx->lastpos;
    g__r_test_fork_ctx->failpos = g__r_test_nofork_ctx->failpos;

    /* Cross your fingers and hope this will work.... */
    /* If this came from the win32 timer thread we can't cancel the timer.
     * So this will defer the cancel */
    g__r_test_fork_ctx->timer = g__r_test_nofork_ctx->timer;
    g__r_test_nofork_ctx->timer = NULL;
    r_test_run_nofork_cleanup (g__r_test_nofork_ctx);

    TerminateThread (h, (DWORD)state);
  }
  CloseHandle (h);
}
#endif

static void
_r_test_nofork_timeout_handler (int sig)
{
#ifdef R_OS_UNIX
  if (R_UNLIKELY (sig != SIGALRM))
    return;
#else
    (void) sig;
#endif
  if (R_UNLIKELY (g__r_test_nofork_ctx == NULL))
    return;

  r_log (R_LOG_CAT_DEFAULT, R_LOG_LEVEL_WARNING, "???", 0, "???", "test timeout");
  _r_test_dump_progress (stderr);
  if (g__r_test_nofork_ctx->thread == r_thread_current ()) {
    r_test_longjmp (g__r_test_nofork_ctx->jb, R_TEST_RUN_STATE_TIMEOUT);
  } else {
    /* SIGALRM could be raised in any thread, so marshal it over! */
    R_LOG_WARNING ("SIGALRM - Kill test thread %p", g__r_test_nofork_ctx->thread);
#if defined (R_OS_WIN32)
    _r_test_nofork_win32_kill_test_thread (R_TEST_RUN_STATE_TIMEOUT);
#elif defined (R_OS_UNIX)
    r_thread_kill (g__r_test_nofork_ctx->thread, sig);
#endif
  }
}

#if defined (R_OS_WIN32) && defined (RLIB_HAVE_SIGNALS)
#define R_TEST_WIN32_STACK_FRAMES 32
#define R_TEST_WIN32_SYM_MAX_NAME 256

/* dbghelp's whole symbol API is documented as single-threaded; the abort
 * handler may fire from worker threads or from SetUnhandledExceptionFilter,
 * so serialize. Best-effort: this runs after the test has already aborted. */
static RMutex g__r_test_win32_sym_mutex;

static rpointer
_r_test_win32_sym_init (rpointer data)
{
  (void) data;
  if (!r_mutex_init (&g__r_test_win32_sym_mutex))
    return NULL;
  SymSetOptions (SymGetOptions () | SYMOPT_LOAD_LINES | SYMOPT_DEFERRED_LOADS);
  SymInitialize (GetCurrentProcess (), NULL, TRUE);
  return &g__r_test_win32_sym_mutex;
}

static void
_r_test_win32_log_stack (void)
{
  static ROnce sym_once = R_ONCE_INIT;
  rpointer frames[R_TEST_WIN32_STACK_FRAMES];
  ULONG64 buf[(sizeof (SYMBOL_INFO) + R_TEST_WIN32_SYM_MAX_NAME
      + sizeof (ULONG64) - 1) / sizeof (ULONG64)];
  SYMBOL_INFO * sym = (SYMBOL_INFO *) buf;
  HANDLE proc;
  USHORT i, n;

  if (r_call_once (&sym_once, _r_test_win32_sym_init, NULL) == NULL)
    return;

  proc = GetCurrentProcess ();
  sym->SizeOfStruct = sizeof (SYMBOL_INFO);
  sym->MaxNameLen = R_TEST_WIN32_SYM_MAX_NAME;

  n = CaptureStackBackTrace (1, R_TEST_WIN32_STACK_FRAMES, frames, NULL);

  r_mutex_lock (&g__r_test_win32_sym_mutex);
  for (i = 0; i < n; i++) {
    DWORD64 displ = 0;
    if (SymFromAddr (proc, (DWORD64)(ruintptr)frames[i], &displ, sym)) {
      R_LOG_ERROR ("  #%u %p %s+0x%"RINT64_MODIFIER"x",
          i, frames[i], sym->Name, (ruint64) displ);
    } else {
      R_LOG_ERROR ("  #%u %p ???", i, frames[i]);
    }
  }
  r_mutex_unlock (&g__r_test_win32_sym_mutex);
}

static const rchar *
_r_test_win32_exception_name (DWORD code)
{
  switch (code) {
    case EXCEPTION_ACCESS_VIOLATION:      return "ACCESS_VIOLATION";
    case EXCEPTION_IN_PAGE_ERROR:         return "IN_PAGE_ERROR";
    case EXCEPTION_STACK_OVERFLOW:        return "STACK_OVERFLOW";
    case EXCEPTION_ILLEGAL_INSTRUCTION:   return "ILLEGAL_INSTRUCTION";
    case EXCEPTION_PRIV_INSTRUCTION:      return "PRIV_INSTRUCTION";
    case EXCEPTION_INT_DIVIDE_BY_ZERO:    return "INT_DIVIDE_BY_ZERO";
    case EXCEPTION_INT_OVERFLOW:          return "INT_OVERFLOW";
    case EXCEPTION_FLT_DIVIDE_BY_ZERO:    return "FLT_DIVIDE_BY_ZERO";
    case EXCEPTION_DATATYPE_MISALIGNMENT: return "DATATYPE_MISALIGNMENT";
    case EXCEPTION_ARRAY_BOUNDS_EXCEEDED: return "ARRAY_BOUNDS_EXCEEDED";
    default:                              return "exception";
  }
}

/* Identify the test in flight for crash diagnostics. */
static void
_r_test_win32_cur_test (const rchar ** suite, const rchar ** name, rsize * __i)
{
  *suite = "???"; *name = "???"; *__i = 0;
  if (g__r_test_nofork_ctx != NULL && g__r_test_nofork_ctx->test != NULL) {
    *suite = g__r_test_nofork_ctx->test->suite;
    *name  = g__r_test_nofork_ctx->test->name;
    *__i   = g__r_test_nofork_ctx->__i;
  }
}

/* Marshal the failure to the test runner: longjmp back when we're still on
 * the test thread, otherwise terminate that thread from this one. */
static void
_r_test_win32_abort_current (RTestRunState state)
{
  if (R_UNLIKELY (g__r_test_nofork_ctx == NULL))
    return;

  if (g__r_test_nofork_ctx->thread == r_thread_current ()) {
    r_test_longjmp (g__r_test_nofork_ctx->jb, state);
  } else {
    _r_test_nofork_win32_kill_test_thread (state);
    r_thread_exit (RINT_TO_POINTER (state));
  }
}

/* One unmistakable line naming the test, the exception and where it faulted. */
static void
_r_test_win32_log_crash (PEXCEPTION_POINTERS ep)
{
  PEXCEPTION_RECORD er = ep->ExceptionRecord;
  const rchar * suite, * name;
  rsize __i;

  _r_test_win32_cur_test (&suite, &name, &__i);

  if (er->ExceptionCode == EXCEPTION_ACCESS_VIOLATION ||
      er->ExceptionCode == EXCEPTION_IN_PAGE_ERROR) {
    R_LOG_ERROR ("TEST CRASHED: /%s/%s/%"RSIZE_FMT" -- %s %s %p (at %p)",
        suite, name, __i, _r_test_win32_exception_name (er->ExceptionCode),
        er->ExceptionInformation[0] == 0 ? "reading" :
        er->ExceptionInformation[0] == 1 ? "writing" : "executing",
        (rpointer) er->ExceptionInformation[1], er->ExceptionAddress);
  } else {
    R_LOG_ERROR ("TEST CRASHED: /%s/%s/%"RSIZE_FMT" -- %s (0x%08lx at %p)",
        suite, name, __i, _r_test_win32_exception_name (er->ExceptionCode),
        (unsigned long) er->ExceptionCode, er->ExceptionAddress);
  }

  /* The stack walk needs stack of its own; skip it when that is what blew. */
  if (er->ExceptionCode != EXCEPTION_STACK_OVERFLOW)
    _r_test_win32_log_stack ();
}

/* SIGABRT (abort()/assert) -- no EXCEPTION_POINTERS, log what we can. */
static void
_r_test_win32_err_handler (int sig)
{
  const rchar * suite, * name;
  rsize __i;

  if (R_UNLIKELY (g__r_test_nofork_ctx == NULL))
    return;

  _r_test_win32_cur_test (&suite, &name, &__i);
  R_LOG_ERROR ("TEST ABORTED: /%s/%s/%"RSIZE_FMT" -- signal %d",
      suite, name, __i, sig);
  _r_test_win32_log_stack ();

  _r_test_win32_abort_current (R_TEST_RUN_STATE_ERROR);
}

static LONG WINAPI
_r_test_win32_exception_filter (PEXCEPTION_POINTERS ep)
{
  _r_test_win32_log_crash (ep);
  _r_test_win32_abort_current (R_TEST_RUN_STATE_ERROR);
  return EXCEPTION_CONTINUE_SEARCH;
}
#elif defined (R_OS_UNIX) && defined (RLIB_HAVE_SIGNALS)
#ifdef HAVE_SIGACTION
static void
_r_test_nofork_signalhandler (int sig, siginfo_t * si, rpointer uctx)
{
  (void) uctx;

  if (R_UNLIKELY (g__r_test_nofork_ctx == NULL))
    return;

  /* SIGTERM / SIGINT typically arrive from outside the runner: meson hit
   * its own timeout, the user pressed Ctrl-C, etc. We can't longjmp out
   * (the test framework would treat it as a normal failure and keep
   * going), and we don't want to be hostile to the signal source. Just
   * print which test we were in so the diagnostic is in the captured
   * log, then _exit. */
  if (sig == SIGTERM || sig == SIGINT) {
    const RTest * test = g__r_test_nofork_ctx->test;
    if (test != NULL) {
      RClockTime elapsed = r_time_get_ts_monotonic () -
          g__r_test_nofork_ctx->start_ts;
      r_fprintf (stderr,
          "\n*** rtest: signal %d received while in "
          "/%s/%s/%"RSIZE_FMT" (after %"R_TIME_FORMAT")\n",
          sig, test->suite, test->name, g__r_test_nofork_ctx->__i,
          R_TIME_ARGS (elapsed));
    } else {
      r_fprintf (stderr,
          "\n*** rtest: signal %d received (no test active)\n", sig);
    }
    _r_test_dump_progress (stderr);
    fflush (stderr);
    _exit (128 + sig);
  }

  if (R_UNLIKELY (sig == SIGALRM)) {
    _r_test_nofork_timeout_handler (sig);
    return;
  }

  if (g__r_test_nofork_ctx->thread != r_thread_current ()) {
    /* Because abort() fiddles with the sig mask we must reset manually */
    if (sig == SIGABRT) {
      sigset_t sset;
      sigemptyset (&sset);
      sigaddset (&sset, SIGABRT);
      sigprocmask (SIG_UNBLOCK, &sset, NULL);
    }

    r_thread_kill (g__r_test_nofork_ctx->thread, sig);
#ifdef HAVE_SIGINFO_T_SI_STATUS
    r_thread_exit (RINT_TO_POINTER (si->si_status));
#else
    r_thread_exit (RINT_TO_POINTER (si->si_value.sival_int));
#endif
  } else {
    int val;
    const rchar * errfile = "???";
    const rchar * errfunc = "???";
    ruint errline = 0;

    if (g__r_test_nofork_ctx->failpos) {
      val = R_TEST_RUN_STATE_FAILED;
      errfile = g__r_test_nofork_ctx->failpos->file;
      errline = g__r_test_nofork_ctx->failpos->line;
      errfunc = g__r_test_nofork_ctx->failpos->func;
    } else {
      val = R_TEST_RUN_STATE_ERROR;
    }

#ifdef HAVE_SYS_SIGLIST
    r_log (R_LOG_CAT_DEFAULT, R_LOG_LEVEL_ERROR, errfile, errline, errfunc,
        "%s (%d)", sys_siglist[sig], sig);
#else
    r_log (R_LOG_CAT_DEFAULT, R_LOG_LEVEL_ERROR, errfile, errline, errfunc,
        "signal: %d", sig);
#endif
    r_test_longjmp (g__r_test_nofork_ctx->jb, val);
  }
}
#endif
#endif

#ifdef RLIB_HAVE_SIGNALS
#if defined (R_OS_UNIX) && defined (HAVE_SIGALTSTACK)
static rpointer
_r_test_alloc_sigstack (rpointer data)
{
  (void) data;
  return r_malloc0 (SIGSTKSZ);
}
#endif
#endif

static void
r_test_run_nofork_setup (RTestRunNoForkCtx * ctx, RClockTime timeout)
{
#ifdef RLIB_HAVE_SIGNALS
#if defined (R_OS_UNIX)
#ifdef HAVE_SIGALTSTACK
  static ROnce _r_test_sigstackonce = R_ONCE_INIT;
#endif
#ifdef HAVE_SIGACTION
  rsize i;
#endif
#endif
#endif
  static RTestLastPos _r_test_lastpos[R_TEST_THREADS];

  if (g__r_test_nofork_ctx != NULL) abort (); /* Can't use r_assert* here */

  ctx->test = NULL;
  ctx->__i = 0;
  ctx->start_ts = 0;
  ctx->thread = r_thread_ref (r_thread_current ());

#ifdef RLIB_HAVE_SIGNALS
#if defined (R_OS_WIN32)
  ctx->ouef = SetUnhandledExceptionFilter (_r_test_win32_exception_filter);
#ifdef HAVE__SET_ABORT_BEHAVIOR
  _set_abort_behavior (0, _CALL_REPORTFAULT | _WRITE_ABORT_MSG);
#endif
  ctx->osigabrt = signal (SIGABRT, _r_test_win32_err_handler);
#elif defined (R_OS_UNIX)
#ifdef HAVE_SIGALTSTACK
  ctx->ss.ss_size = SIGSTKSZ;
  ctx->ss.ss_sp = r_call_once (&_r_test_sigstackonce, _r_test_alloc_sigstack,
      NULL);
  ctx->ss.ss_flags = 0;
  sigaltstack (&ctx->ss, &ctx->oss);
#endif

#ifdef HAVE_SIGACTION
  ctx->sa.sa_sigaction = _r_test_nofork_signalhandler;
  sigemptyset (&ctx->sa.sa_mask);
  ctx->sa.sa_flags = SA_SIGINFO | SA_ONSTACK;

  for (i = 0; i < R_N_ELEMENTS (g__r_test_sigs); i++)
    sigaction (g__r_test_sigs[i], &ctx->sa, &ctx->osa[i]);
#endif
#endif
#endif

  ctx->timer = r_sig_alrm_timer_new_oneshot (timeout,
      _r_test_nofork_timeout_handler);

  r_memset (_r_test_lastpos, 0, sizeof (_r_test_lastpos));
  ctx->pos = _r_test_lastpos;
  ctx->maxposcount = R_TEST_THREADS;
  ctx->poscount = 0;
  ctx->failpos = NULL;

  r_tss_set (&g__r_test_last_pos_tss, NULL);
  g__r_test_nofork_ctx = ctx;
  if (!_r_test_mark_position (NULL, 0, "test-entry-setup", FALSE))
    abort ();
  ctx->lastpos = r_tss_get (&g__r_test_last_pos_tss);
}

static void
r_test_run_nofork_cleanup (RTestRunNoForkCtx * ctx)
{
#ifdef RLIB_HAVE_SIGNALS
#if defined (R_OS_UNIX)
#ifdef HAVE_SIGACTION
  rsize i;
#endif
#endif
#endif

  if (R_UNLIKELY (ctx == NULL))
    return;
  if (ctx != g__r_test_nofork_ctx)
    return;
  g__r_test_nofork_ctx = NULL;

  if (ctx->timer != NULL)
    r_sig_alrm_timer_cancel (ctx->timer);

#ifdef RLIB_HAVE_SIGNALS
#if defined (R_OS_WIN32)
  signal (SIGABRT, ctx->osigabrt);
  SetUnhandledExceptionFilter (ctx->ouef);
#elif defined (R_OS_UNIX)
#ifdef HAVE_SIGACTION
  for (i = R_N_ELEMENTS (g__r_test_sigs); i > 0; i--)
    sigaction (g__r_test_sigs[i-1], &ctx->osa[i-1], NULL);
#endif

#ifdef HAVE_SIGALTSTACK
  sigaltstack (&ctx->oss, NULL);
#endif
#endif
#endif

  r_thread_unref (ctx->thread);
  ctx->thread = NULL;
}

/* Body of a single test run: position marker, optional setup, the test, and
 * optional teardown. Returns the non-aborted outcome; asserts and timeouts
 * longjmp out past this to the runner's setjmp. */
static RTestRunState
_r_test_run_body (const RTest * test, rsize __i, RTestRunNoForkCtx * ctx)
{
  _r_test_mark_position (test->name, (ruint)__i, test->suite, FALSE);
  if (test->setup != NULL)    test->setup (test->fdata);
  test->func (__i, test->fdata);
  if (test->teardown != NULL) test->teardown (test->fdata);

  return (ctx->failpos != NULL) ? R_TEST_RUN_STATE_FAILED
                                : R_TEST_RUN_STATE_SUCCESS;
}

#if defined (_MSC_VER)
static LONG
_r_test_win32_seh_filter (PEXCEPTION_POINTERS ep)
{
  _r_test_win32_log_crash (ep);
  return EXCEPTION_EXECUTE_HANDLER;
}

/* MSVC catches the hardware fault with SEH and unwinds cleanly, rather than
 * longjmp-ing out of SetUnhandledExceptionFilter (which skips unwinding and
 * can leak whatever the faulting test held). gcc/clang lack working __try for
 * this target and fall back to that filter + longjmp. */
static RTestRunState
_r_test_run_guarded (const RTest * test, rsize __i, RTestRunNoForkCtx * ctx)
{
  __try {
    return _r_test_run_body (test, __i, ctx);
  } __except (_r_test_win32_seh_filter (GetExceptionInformation ())) {
    return R_TEST_RUN_STATE_ERROR;
  }
}
#endif

RTestRunState
r_test_run_nofork (const RTest * test, rsize __i, rboolean notimeout,
    RTestLastPos * lastpos, RTestLastPos * failpos, int * pid, int * exitcode)
{
  RTestRunState ret = R_TEST_RUN_STATE_ERROR;
  RTestRunNoForkCtx ctx;
  int jmpres;

  (void) pid;
  (void) exitcode;

  if (R_UNLIKELY (test == NULL))
    return ret;

  lastpos->ts = r_time_get_ts_monotonic ();
  lastpos->file = __FILE__;
  lastpos->line = __LINE__;
  lastpos->func = R_STRFUNC;
  lastpos->assert = FALSE;

  r_test_run_nofork_setup (&ctx, r_test_get_timeout (test, notimeout));
  ctx.test = test;
  ctx.__i = __i;
  ctx.start_ts = r_time_get_ts_monotonic ();
  R_LOG_DEBUG ("About to run: /%s/%s/%"RSIZE_FMT, test->suite, test->name, __i);
  if ((jmpres = r_test_setjmp (ctx.jb)) == 0) {
#if defined (_MSC_VER)
    ret = _r_test_run_guarded (test, __i, &ctx);
#else
    ret = _r_test_run_body (test, __i, &ctx);
#endif
  } else {
    ret = (RTestRunState)jmpres;
  }

  r_memcpy (lastpos, ctx.lastpos ? ctx.lastpos : ctx.pos, sizeof (RTestLastPos));
  if (ctx.failpos != NULL)
    r_memcpy (failpos, ctx.failpos, sizeof (RTestLastPos));
  else
    r_memset (failpos, 0, sizeof (RTestLastPos));
  r_test_run_nofork_cleanup (&ctx);

  R_LOG_TRACE ("/%s/%s/%"RSIZE_FMT": %u", test->suite, test->name, __i, ret);
  return ret;
}

RTestReport *
r_test_run_tests_full (const RTest * tests, rsize count, RTestRunFlag flags, FILE * f,
    RTestFilterFunc filter, rpointer data)
{
  typedef RTestRunState (*RTestRunFunc) (const RTest *, rsize, rboolean,
      RTestLastPos *, RTestLastPos *, int * pid, int * exitcode);
  RTestRunFunc runner = r_test_run_nofork;
  RTestReport * ret;
  rboolean notimeout;

  if (r_getenv ("RNOFORK") == NULL)
    runner = r_test_run_fork;
  notimeout = (r_getenv ("RNOTIMEOUT") != NULL);
  g__r_test_timeout_multiplier = r_test_parse_timeout_multiplier (r_getenv ("RTIMEOUT_MULTIPLIER"));

  if (r_proc_is_debugger_attached ()) {
    runner = r_test_run_nofork;
    notimeout = TRUE;
  }

  if (filter != NULL) {
    rsize i, cur = 0;
#if defined (R_OS_UNIX) && defined (HAVE_SIGACTION)
    struct sigaction sa_info, osa_usr1;
#ifdef SIGINFO
    struct sigaction osa_info;
#endif
#endif

    ret = r_malloc0 (sizeof (RTestReport) + (sizeof (RTestRun) * count * 2));
    g__r_test_current_report = ret;

    ret->total = count * 2;
    ret->start = r_time_get_ts_monotonic ();

#if defined (R_OS_UNIX) && defined (HAVE_SIGACTION)
    /* Informational dump-on-signal: SIGUSR1 (Linux convention) and
     * SIGINFO (BSD / macOS, Ctrl-T). Handler returns; the suite keeps
     * running. Distinct from the SIGTERM/SIGINT path which exits. */
    sa_info.sa_handler = _r_test_info_handler;
    sigemptyset (&sa_info.sa_mask);
    sa_info.sa_flags = SA_RESTART;
    sigaction (SIGUSR1, &sa_info, &osa_usr1);
#ifdef SIGINFO
    sigaction (SIGINFO, &sa_info, &osa_info);
#endif
#endif

    /* Press-Enter-for-progress. POSIX uses SIGIO (fork-safe); Windows
     * spawns a reader thread (no fork involved on Windows). */
#if defined (R_OS_UNIX)
    _r_test_sigio_enable ();
#elif defined (RLIB_HAVE_THREADS)
    if (r_isatty (r_fileno (stdin))) {
      RThread * tinput = r_thread_new ("rtest-stdin",
          _r_test_stdin_reader_thread, NULL);
      if (tinput != NULL)
        r_thread_unref (tinput);
    }
#endif
    for (i = 0; i < count; i++) {
      rsize it_start, it_end, it;

      if (tests[i].magic != _RTEST_MAGIC) continue;

      if (tests[i].type & R_TEST_FLAG_LOOP) {
        it_start = tests[i].loop_start;
        it_end = tests[i].loop_end;
      } else {
        it_start = 0;
        it_end = 1;
      }

      if (cur + it_end - it_start > ret->total) {
        ret->total = (cur * 2) + it_end - it_start;
        ret = r_realloc (ret,
            sizeof (RTestReport) + (sizeof (RTestRun) * ret->total));
        g__r_test_current_report = ret;
      }

      for (it = it_start; it < it_end; it++, cur++) {
        r_memset (&ret->runs[cur], 0, sizeof (RTestRun));
        ret->runs[cur].__i = it;
        ret->runs[cur].test = &tests[i];

        if (filter (&tests[i], it, data)) {
          ret->run++;
          ret->runs[cur].state = R_TEST_RUN_STATE_RUNNING;
          ret->runs[cur].start = r_time_get_ts_monotonic ();
          g__r_test_current_run_idx = cur;
          ret->runs[cur].lastpos.ts = ret->runs[cur].start;
          ret->runs[cur].lastpos.file = __FILE__;
          ret->runs[cur].lastpos.line = __LINE__;
          ret->runs[cur].lastpos.func = R_STRFUNC;
          ret->runs[cur].lastpos.assert = FALSE;
          ret->runs[cur].pid = r_proc_get_id ();
          ret->runs[cur].exitcode = 0;
          ret->runs[cur].state = runner (ret->runs[cur].test, it, notimeout,
              &ret->runs[cur].lastpos, &ret->runs[cur].failpos,
              &ret->runs[cur].pid, &ret->runs[cur].exitcode);
          ret->runs[cur].end = r_time_get_ts_monotonic ();

          switch (ret->runs[cur].state) {
            case R_TEST_RUN_STATE_SKIP:
              /* This shouldn't happen */
              ret->run--;
              ret->skip++;
              if (tests[i].skip == R_TEST_SKIP_HEAVY) ret->skip_heavy++;
              else if (tests[i].skip == R_TEST_SKIP_BROKEN) ret->skip_broken++;
              break;
            case R_TEST_RUN_STATE_SUCCESS:
              ret->success++;
              break;
            case R_TEST_RUN_STATE_FAILED:
              ret->fail++;
              break;
            case R_TEST_RUN_STATE_ERROR:
            default:
              ret->error++;
              break;
          }

          if (flags & R_TEST_RUN_FLAG_PRINT) {
            const rchar * runres, * runresclr;

            runres = r_test_get_run_str (ret->runs[cur].state,
                ret->runs[cur].test->skip, &runresclr, f);

            if (ret->runs[cur].test->type & R_TEST_FLAG_LOOP) {
              r_fprintf (f, "%s%-9s%s[%s%"R_TIME_FORMAT"%s] %s/%s/%s/%"RSIZE_FMT"%s [pid: %d, exit: %d]\n",
                  runresclr, runres, _RESET_CLR,
                  _TIME_CLR, R_TIME_ARGS (ret->runs[cur].end - ret->runs[cur].start), _RESET_CLR,
                  runresclr, ret->runs[cur].test->suite, ret->runs[cur].test->name, ret->runs[cur].__i, _RESET_CLR,
                  ret->runs[cur].pid, ret->runs[cur].exitcode);
            } else {
              r_fprintf (f, "%s%-9s%s[%s%"R_TIME_FORMAT"%s] %s/%s/%s%s [pid: %d, exit: %d]\n",
                  runresclr, runres, _RESET_CLR,
                  _TIME_CLR, R_TIME_ARGS (ret->runs[cur].end - ret->runs[cur].start), _RESET_CLR,
                  runresclr, ret->runs[cur].test->suite, ret->runs[cur].test->name, _RESET_CLR,
                  ret->runs[cur].pid, ret->runs[cur].exitcode);
            }
            /* The next test would inherit what is still buffered. */
            fflush (f);
          }
        } else {
          ret->runs[cur].start = ret->runs[cur].end = r_time_get_ts_monotonic ();
          ret->runs[cur].state = R_TEST_RUN_STATE_SKIP;
          /* Only count tests that are gated by a SKIP / HEAVY / BROKEN
           * marker. Tests filtered out by name pattern or type mask
           * also land in this branch but aren't interesting to the
           * per-run summary; they're inferrable from
           * (total - run - skip). */
          if (tests[i].skip != R_TEST_NO_SKIP) {
            ret->skip++;
            if (tests[i].skip == R_TEST_SKIP_HEAVY) ret->skip_heavy++;
            else if (tests[i].skip == R_TEST_SKIP_BROKEN) ret->skip_broken++;
          } else {
            ret->filtered++;
          }
        }
      }
    }
    ret->end = r_time_get_ts_monotonic ();
    ret->total = cur;
    g__r_test_current_report = NULL;

#if defined (R_OS_UNIX) && defined (HAVE_SIGACTION)
    sigaction (SIGUSR1, &osa_usr1, NULL);
#ifdef SIGINFO
    sigaction (SIGINFO, &osa_info, NULL);
#endif
#endif
#if defined (R_OS_UNIX)
    _r_test_sigio_disable ();
#endif
  } else {
    ret = NULL;
  }

  return ret;
}

typedef struct {
  RTestType type;
  rchar * const * filters;
  RTestRunFlag flags;
  /* Side-channel for r_test_run_tests so it can publish a breakdown
   * of which rejection source dropped each filtered test. Bumped only
   * for tests the runner would itself count as filtered (i.e. those
   * with R_TEST_NO_SKIP - skip-gated tests are counted as skip, not
   * filtered, even when the default filter is what rejected them). */
  rsize filtered_pattern;
  rsize filtered_type;
} RTestFilterCtx;

static rboolean
r_test_filter_default (const RTest * test, rsize __i, rpointer data)
{
  RTestFilterCtx * ctx = data;
  rchar fullname[1024];
  rsize i;

  (void)__i;

  if ((ctx->type & test->type) == 0) {
    if (test->skip == R_TEST_NO_SKIP)
      ctx->filtered_type++;
    return FALSE;
  }
  if (test->skip) {
    /* One INCLUDE_* flag per skip category, independently gated so
     * e.g. a --heavy nightly doesn't drag BROKEN tests in with it. */
    rboolean include;
    switch (test->skip) {
      case R_TEST_SKIP_TEMP:
        include = (ctx->flags & R_TEST_RUN_FLAG_INCLUDE_SKIP) != 0;
        break;
      case R_TEST_SKIP_HEAVY:
        include = (ctx->flags & R_TEST_RUN_FLAG_INCLUDE_HEAVY) != 0;
        break;
      case R_TEST_SKIP_BROKEN:
        include = (ctx->flags & R_TEST_RUN_FLAG_INCLUDE_BROKEN) != 0;
        break;
      default:
        include = FALSE;
        break;
    }
    if (!include)
      return FALSE;
  }
  if (ctx->filters == NULL || ctx->filters[0] == NULL)
    return TRUE;

  fullname[0] = 0;
  r_test_fill_path (test, fullname, sizeof (fullname));
  for (i = 0; ctx->filters[i] != NULL; i++) {
    rchar * wf = r_strprintf ("*%s*", ctx->filters[i]);
    rboolean matched = r_str_match_simple_pattern (fullname, -1, wf);
    r_free (wf);
    if (matched)
      return TRUE;
  }

  if (test->skip == R_TEST_NO_SKIP)
    ctx->filtered_pattern++;
  return FALSE;
}

RTestReport *
r_test_run_tests (const RTest * tests, rsize count, RTestRunFlag flags, FILE * f,
    RTestType type, rchar * const * filters)
{
  RTestFilterCtx ctx = { type, filters, flags, 0, 0 };
  RTestReport * ret = r_test_run_tests_full (tests, count, flags, f,
      r_test_filter_default, &ctx);
  if (ret != NULL) {
    ret->filtered_pattern = ctx.filtered_pattern;
    ret->filtered_type = ctx.filtered_type;
  }
  return ret;
}

void
r_test_report_print (RTestReport * report, RTestReportFlag flags, FILE * f)
{
  rsize i;
  RClockTime elapsed;
  const rchar * runresclr;

  if ((flags & R_TEST_REPORT_FLAG_VERBOSE) == R_TEST_REPORT_FLAG_VERBOSE) {
    r_fprintf (f,
        "================================================================================\n"
        "Test report:\n"
        "================================================================================\n");
  }

  for (i = 0; i < report->total; i++) {
    RTestRun * run = &report->runs[i];
    rsize loop_skip_count = 1;

    /* A skipped LOOP test produces one SKIP entry per iteration, but
     * to a human they all say the same thing: "the whole loop didn't
     * run". Collapse a run of consecutive SKIP entries from the same
     * loop test into a single summary line. The runner skips or runs
     * an entire loop atomically (filtering is per-test, not per-
     * iteration), so consecutive matching entries are always the
     * full set. */
    if (run->state == R_TEST_RUN_STATE_SKIP &&
        (run->test->type & R_TEST_FLAG_LOOP) &&
        i > 0 &&
        report->runs[i - 1].state == R_TEST_RUN_STATE_SKIP &&
        report->runs[i - 1].test == run->test)
      continue;

    if (run->state > R_TEST_RUN_STATE_SUCCESS ||
        (flags & R_TEST_REPORT_FLAG_VERBOSE) == R_TEST_REPORT_FLAG_VERBOSE) {
      elapsed = run->end - run->start;
      const rchar * runres;
      rchar * extra, * name;

      if (run->state == R_TEST_RUN_STATE_SKIP &&
          (run->test->type & R_TEST_FLAG_LOOP)) {
        rsize j = i + 1;
        while (j < report->total &&
               report->runs[j].state == R_TEST_RUN_STATE_SKIP &&
               report->runs[j].test == run->test) {
          loop_skip_count++;
          j++;
        }
      }

      runres = r_test_get_run_str (run->state, run->test->skip, &runresclr, f);
      if (loop_skip_count > 1)
        name = r_strprintf ("/%s/%s (%"RSIZE_FMT" iterations)",
            run->test->suite, run->test->name, loop_skip_count);
      else if (run->test->type & R_TEST_FLAG_LOOP)
        name = r_strprintf ("/%s/%s/%"RSIZE_FMT,
            run->test->suite, run->test->name, run->__i);
      else
        name = r_strprintf ("/%s/%s",
            run->test->suite, run->test->name);

      if (run->state > R_TEST_RUN_STATE_SUCCESS) {
        RClockTime attime = run->lastpos.ts - run->start;
        extra = r_strprintf ("\n%9s[%s%"R_TIME_FORMAT"%s] @ %s:%u -> %s()",
            "last ", _TIME_ERR_CLR, R_TIME_ARGS (attime), _RESET_CLR,
            run->lastpos.file, run->lastpos.line, run->lastpos.func);
        if (run->failpos.ts != 0 &&
            r_memcmp (&run->lastpos, &run->failpos, sizeof (RTestLastPos)) != 0) {
          rchar * prev = extra;
          attime = run->failpos.ts - run->start;
          extra = r_strprintf ("%s\n%9s[%s%"R_TIME_FORMAT"%s] @ %s:%u -> %s()",
              prev, "fail ", _TIME_ERR_CLR, R_TIME_ARGS (attime), _RESET_CLR,
              run->failpos.file, run->failpos.line, run->failpos.func);
          r_free (prev);
        }
      } else {
        extra = r_strdup ("");
      }

      r_fprintf (f, "%s%-9s%s[%s%"R_TIME_FORMAT"%s] %s%s%s [pid: %d, exit: %d]%s\n",
          runresclr, runres, _RESET_CLR,
          _TIME_CLR, R_TIME_ARGS (elapsed), _RESET_CLR,
          runresclr, name, _RESET_CLR, run->pid, run->exitcode, extra);
      r_free (name);
      r_free (extra);
    }
  }

  elapsed = report->end - report->start;
  /* Two-line summary so the run result and the gated count stay on
   * different axes. The "Gated:" line is omitted when nothing's
   * gated, to keep the trivial case quiet. */
  r_fprintf (f,
      "%s\n"
      "Result:   %s%"RSIZE_FMT" passed%s, %s%"RSIZE_FMT" failed%s, "
          "%s%"RSIZE_FMT" errors%s   [%s%"R_TIME_FORMAT"%s]\n",
      "================================================================================",
      _SUCC_ARGS (report->success),
      _FAIL_ARGS (report->fail),
      _ERR_ARGS (report->error),
      _TIME_CLR, R_TIME_ARGS (elapsed), _RESET_CLR);

  if (report->filtered > 0) {
    /* Default filter populates the sub-buckets so we can name the
     * rejection source; custom filters via r_test_run_tests_full
     * leave both at zero - fall back to the plain total there. */
    if (report->filtered_pattern + report->filtered_type ==
        report->filtered) {
      if (report->filtered_pattern > 0 && report->filtered_type > 0) {
        r_fprintf (f,
            "Filtered: %s%"RSIZE_FMT"%s by -f, %s%"RSIZE_FMT"%s by type mask\n",
            _SKIP_ARGS (report->filtered_pattern),
            _SKIP_ARGS (report->filtered_type));
      } else if (report->filtered_pattern > 0) {
        r_fprintf (f, "Filtered: %s%"RSIZE_FMT"%s by -f\n",
            _SKIP_ARGS (report->filtered_pattern));
      } else {
        r_fprintf (f, "Filtered: %s%"RSIZE_FMT"%s by type mask\n",
            _SKIP_ARGS (report->filtered_type));
      }
    } else {
      r_fprintf (f, "Filtered: %s%"RSIZE_FMT"%s\n",
          _SKIP_ARGS (report->filtered));
    }
  }

  if (report->skip > 0) {
    /* report->skip is the grand total. Subtract the sub-bucket
     * counters to recover the SKIP_RTEST_* (temp) count. */
    r_fprintf (f,
        "Gated:    %s%"RSIZE_FMT" skip%s, %s%"RSIZE_FMT" heavy%s, "
            "%s%"RSIZE_FMT" broken%s   (--include-skip / --heavy / --broken to opt in)\n",
        _SKIP_ARGS (report->skip - report->skip_heavy - report->skip_broken),
        _HEAVY_ARGS (report->skip_heavy),
        _BROKEN_ARGS (report->skip_broken));
  }

  r_fprintf (f, "[%"RSIZE_FMT" tests total]\n", report->total);
}

