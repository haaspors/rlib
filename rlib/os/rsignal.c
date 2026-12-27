/* RLIB - Convenience library for useful things
 * Copyright (C) 2015  Haakon Sporsheim <haakon.sporsheim@gmail.com>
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
#include <rlib/os/rsignal.h>

#include <rlib/rmem.h>

#ifdef RLIB_HAVE_SIGNALS

#ifdef HAVE_SIGNAL_H
#include <signal.h>
#endif
#include <time.h>
#ifdef HAVE_SYS_TIME_H
#include <sys/time.h>
#endif
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif

#if defined (HAVE_WINDOWS_H)
#include <windows.h>
#ifndef SIGALRM
#define SIGALRM 14
#endif
#endif


#if !defined (R_OS_WIN32) && !defined (HAVE_TIMER_CREATE)
#define R_SIG_ALRM_ONLY_ONE   /* timer in a process */
#endif

struct RSigAlrmTimer {
#ifndef R_OS_WIN32
  RSigAlrmTimer * below;    /* which had the handler before */
#endif
#if !defined (R_OS_WIN32) && defined (HAVE_SIGACTION)
  struct sigaction osa;
#else
  RSignalFunc ofunc;
#endif
#ifndef R_OS_WIN32
  pid_t pid;    /* a child after fork doesn't have it */
#endif
#if defined (R_OS_WIN32)
  HANDLE timer;
#elif defined (HAVE_TIMER_CREATE)
  timer_t timer;
  struct sigevent sigev;
  struct itimerspec its;
#elif defined (HAVE_SETITIMER)
  struct itimerval itv;
#elif defined (HAVE_ALARM)
  ruint secs;
#elif !defined (RLIB_HAVE_SIGNALS)
#error "Not implemented"
#endif
};

#ifdef R_SIG_ALRM_ONLY_ONE
static pid_t g__r_sig_alrm_pid = 0;     /* of who has it */
#endif

#ifdef R_OS_WIN32
static VOID CALLBACK
_r_sig_alrm_win32_cb (PVOID data, BOOLEAN timeout)
{
  (void) timeout;
  /* This is actually threadsafe! See r_sig_alrm_timer_delete */
  ((RSigAlrmTimer *)data)->ofunc (SIGALRM);
}
#else
static RSigAlrmTimer * g__r_sig_alrm_top = NULL;    /* has the handler */

/* The old handler can have flags and a mask, which signal knows nothing about. */
static R_ATTR_UNUSED void
r_sig_alrm_take_handler (RSigAlrmTimer * timer, RSignalFunc func)
{
#ifdef HAVE_SIGACTION
  struct sigaction sa;

  r_memset (&sa, 0, sizeof (sa));
  sa.sa_handler = func;
  sa.sa_flags = SA_RESTART;
  sigemptyset (&sa.sa_mask);
  sigaction (SIGALRM, &sa, &timer->osa);
#else
  timer->ofunc = signal (SIGALRM, func);
#endif
  timer->below = g__r_sig_alrm_top;
  g__r_sig_alrm_top = timer;
}

static void
r_sig_alrm_give_handler_back (RSigAlrmTimer * timer)
{
  RSigAlrmTimer * above;

  if (timer == g__r_sig_alrm_top) {
    g__r_sig_alrm_top = timer->below;
#ifdef HAVE_SIGACTION
    /* An alarm that another thread has yet to take would end the process now. It is
     * dropped when it is ignored, which can also stop what others have set. */
    if (timer->osa.sa_handler == SIG_DFL)
      signal (SIGALRM, SIG_IGN);
    sigaction (SIGALRM, &timer->osa, NULL);
#else
    if (timer->ofunc == SIG_DFL)
      signal (SIGALRM, SIG_IGN);
    signal (SIGALRM, timer->ofunc);
#endif
    return;
  }

  /* The next one has the handler, and gives back what was there before this one. */
  for (above = g__r_sig_alrm_top; above != NULL; above = above->below) {
    if (above->below == timer) {
      above->below = timer->below;
#ifdef HAVE_SIGACTION
      above->osa = timer->osa;
#else
      above->ofunc = timer->ofunc;
#endif
      return;
    }
  }
}
#endif

/* Rounded down, a short time would be 0, which is none. */
#define R_SIG_ALRM_ROUND_UP(time, unit)   ((time) / (unit) + ((time) % (unit) > 0 ? 1 : 0))

/* Without an @interval it fires once. The handler is only taken over by a timer that runs. */
static RSigAlrmTimer *
r_sig_alrm_timer_new (RClockTime timeout, RClockTime interval, RSignalFunc func)
{
  RSigAlrmTimer * ret;

#ifdef R_SIG_ALRM_ONLY_ONE
  if (g__r_sig_alrm_pid == getpid ())
    return NULL;
#ifndef HAVE_SETITIMER
  if (interval > 0)   /* alarm can't do that */
    return NULL;
#endif
#endif
  if (R_UNLIKELY ((ret = r_mem_new0 (RSigAlrmTimer)) == NULL))
    return NULL;
#ifndef R_OS_WIN32
  ret->pid = getpid ();
#endif

#if defined (R_OS_WIN32)
  ret->ofunc = func;
  /* It has them in ms, and in 32 bits, of which the largest means never. */
  if (MAX (timeout, interval) <= (RUINT32_MAX - 1) * R_MSECOND &&
      CreateTimerQueueTimer (&ret->timer, NULL, _r_sig_alrm_win32_cb, ret,
        (DWORD)R_SIG_ALRM_ROUND_UP (timeout, R_MSECOND),
        (DWORD)R_SIG_ALRM_ROUND_UP (interval, R_MSECOND),
        WT_EXECUTEINTIMERTHREAD | (interval > 0 ? 0 : WT_EXECUTEONLYONCE)))
    return ret;
#elif defined (HAVE_TIMER_CREATE)
  ret->sigev.sigev_notify = SIGEV_SIGNAL;
  ret->sigev.sigev_signo = SIGALRM;
  ret->sigev.sigev_value.sival_ptr = &ret->timer;
  if (timer_create (CLOCK_MONOTONIC, &ret->sigev, &ret->timer) == 0) {
    r_sig_alrm_take_handler (ret, func);
    R_TIME_TO_TIMESPEC (timeout, ret->its.it_value);
    R_TIME_TO_TIMESPEC (interval, ret->its.it_interval);
    if (timer_settime (ret->timer, 0, &ret->its, NULL) == 0)
      return ret;
    r_sig_alrm_give_handler_back (ret);
    timer_delete (ret->timer);
  }
#elif defined (HAVE_SETITIMER)
  r_sig_alrm_take_handler (ret, func);
  R_TIME_TO_TIMEVAL (R_SIG_ALRM_ROUND_UP (timeout, R_USECOND) * R_USECOND, ret->itv.it_value);
  R_TIME_TO_TIMEVAL (R_SIG_ALRM_ROUND_UP (interval, R_USECOND) * R_USECOND, ret->itv.it_interval);
  if (setitimer (ITIMER_REAL, &ret->itv, NULL) == 0) {
    g__r_sig_alrm_pid = ret->pid;
    return ret;
  }
  r_sig_alrm_give_handler_back (ret);
#elif defined (HAVE_ALARM)
  r_sig_alrm_take_handler (ret, func);
  ret->secs = R_SIG_ALRM_ROUND_UP (timeout, R_SECOND);
  alarm (ret->secs);
  g__r_sig_alrm_pid = ret->pid;
  return ret;
#else
  (void) timeout;
  (void) func;
#endif

  r_free (ret);
  return NULL;
}

RSigAlrmTimer *
r_sig_alrm_timer_new_oneshot (RClockTime timeout, RSignalFunc func)
{
  if (timeout == 0 || timeout == R_CLOCK_TIME_NONE)
    return NULL;

  return r_sig_alrm_timer_new (timeout, 0, func);
}

RSigAlrmTimer *
r_sig_alrm_timer_new_interval (RClockTime interval, RSignalFunc func)
{
  if (interval == 0 || interval == R_CLOCK_TIME_NONE)
    return NULL;

  return r_sig_alrm_timer_new (interval, interval, func);
}

RSigAlrmTimer *
r_sig_alrm_timer_new_interval_delayed (RClockTime timeout,
    RClockTime interval, RSignalFunc func)
{
  if (timeout == 0 || timeout == R_CLOCK_TIME_NONE)
    return r_sig_alrm_timer_new_interval (interval, func);
  if (interval == 0 || interval == R_CLOCK_TIME_NONE)
    return r_sig_alrm_timer_new_oneshot (timeout, func);

  return r_sig_alrm_timer_new (timeout, interval, func);
}

void
r_sig_alrm_timer_cancel (RSigAlrmTimer * timer)
{
  r_sig_alrm_timer_delete (timer);
}

void
r_sig_alrm_timer_delete (RSigAlrmTimer * timer)
{
  if (timer == NULL)
    return;

#if defined (R_OS_WIN32)
  /* This waits for a callback that runs, so that we can free the RSigAlrmTimer. */
  DeleteTimerQueueTimer (NULL, timer->timer, INVALID_HANDLE_VALUE);
#else
  /* It has to stop before the old handler is back, as that may be the default one,
   * which ends the process. */
  if (timer->pid == getpid ()) {
#if defined (HAVE_TIMER_CREATE)
    timer_delete (timer->timer);
#elif defined (HAVE_SETITIMER)
    r_memset (&timer->itv, 0, sizeof (timer->itv));
    setitimer (ITIMER_REAL, &timer->itv, NULL);
#elif defined (HAVE_ALARM)
    alarm (0);
#endif
  }
  r_sig_alrm_give_handler_back (timer);
#endif
#ifdef R_SIG_ALRM_ONLY_ONE
  if (g__r_sig_alrm_pid == timer->pid)
    g__r_sig_alrm_pid = 0;
#endif
  r_free (timer);
}

#else

RSigAlrmTimer *
r_sig_alrm_timer_new_oneshot (RClockTime timeout, RSignalFunc func)
{
  (void) timeout;
  (void) func;
  return NULL;
}

RSigAlrmTimer *
r_sig_alrm_timer_new_interval (RClockTime interval, RSignalFunc func)
{
  (void) interval;
  (void) func;
  return NULL;
}

RSigAlrmTimer *
r_sig_alrm_timer_new_interval_delayed (RClockTime timeout,
    RClockTime interval, RSignalFunc func)
{
  (void) timeout;
  (void) interval;
  (void) func;
  return NULL;
}

void
r_sig_alrm_timer_cancel (RSigAlrmTimer * timer)
{
  (void) timer;
}

void
r_sig_alrm_timer_delete (RSigAlrmTimer * timer)
{
  (void) timer;
}

#endif

