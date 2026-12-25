/* RLIB - Convenience library for useful things
 * Copyright (C) 2016-2018 Haakon Sporsheim <haakon.sporsheim@gmail.com>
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
#include "rclock-private.h"

#include "data/rtimeoutcblist-private.h"

#include <rlib/rassert.h>
#include <rlib/rmem.h>
#include <rlib/concurrency/rthreads.h>

typedef RClockTime (*RClockGetTimeFunc) (const RClock * clock);
typedef RClockTime (*RClockWaitFunc) (RClock * clock, RClockTime ts);

struct RClock {
  RRef ref;
  RClockGetTimeFunc get_time;
  RClockWaitFunc wait;
  rboolean is_synthetic;

  RTimeoutCBList timers;
};

typedef struct {
  RClock clock;
  rboolean update_on_wait;
  RClockTime ts;
  RMutex mutex;
  RCond cond;
} RTestClock;

#define R_CLOCK_IS_SYSTEM_CLOCK(clock) ((clock)->get_time == r_time_get_ts_monotonic)
#define R_CLOCK_IS_TEST_CLOCK(clock) ((clock)->get_time == r_test_clock_get_time)

struct RClockEntry {
  RToCB tocb;
};

static void
r_clock_clear (rpointer clock)
{
  r_timeout_cblist_clear (&((RClock *)clock)->timers);
}

RClockTime
r_clock_get_time (const RClock * clock)
{
  return clock->get_time (clock);
}

RClockTime
r_clock_wait (RClock * clock, RClockTime ts)
{
  return clock->wait (clock, ts);
}

static void
r_clock_entry_free (RClockEntry * entry)
{
  r_to_cb_deinit (&entry->tocb);
  r_free (entry);
}

RClockEntry *
r_clock_add_timeout_callback (RClock * clock,
    RClockTime ts, RFunc cb, rpointer data, RDestroyNotify datanotify,
    rpointer user, RDestroyNotify usernotify)
{
  RClockEntry * ret;
  if ((ret = r_mem_new (RClockEntry)) != NULL) {
    r_ref_init (ret, r_clock_entry_free);
    r_to_cb_init (&ret->tocb, ts, cb, data, datanotify, user, usernotify);

    r_timeout_cblist_internal_insert (&clock->timers,
        r_to_cb_ref (ret));
  }

  return ret;
}

RClockEntry *
r_clock_entry_new (RFunc cb, rpointer data, rpointer user)
{
  RClockEntry * ret;

  if ((ret = r_mem_new (RClockEntry)) != NULL) {
    r_ref_init (ret, r_clock_entry_free);
    r_to_cb_init (&ret->tocb, 0, cb, data, NULL, user, NULL);
    ret->tocb.lst = NULL;
  }

  return ret;
}

void
r_clock_add_entry (RClock * clock, RClockEntry * entry, RClockTime ts)
{
  entry->tocb.ts = ts;
  r_timeout_cblist_internal_insert (&clock->timers, r_to_cb_ref (entry));
}

rboolean
r_clock_cancel_entry (RClock * clock, RClockEntry * entry)
{
  if (R_UNLIKELY (clock == NULL || entry == NULL)) return FALSE;
  return r_timeout_cblist_cancel (&clock->timers, &entry->tocb);
}

rsize
r_clock_timeout_count (const RClock * clock)
{
  return r_timeout_cblist_len (&clock->timers);
}

rboolean
r_clock_is_synthetic (const RClock * clock)
{
  return clock->is_synthetic;
}

RClockTime
r_clock_first_timeout (RClock * clock)
{
  return r_timeout_cblist_first_timeout (&clock->timers);
}

ruint
r_clock_process_entries (RClock * clock, RClockTime * tsout)
{
  RClockTime ts = r_clock_get_time (clock);

  if (tsout != NULL)
    *tsout = ts;

  return (ruint) r_timeout_cblist_update (&clock->timers, ts);
}



/* System clock */
static RClockTime
r_system_clock_get_time (const RClock * clock)
{
  (void) clock;
  return r_time_get_ts_monotonic ();
}

static RClockTime
r_system_clock_wait (RClock * clock, RClockTime ts)
{
  RClockTime now;

  while ((now = r_clock_get_time (clock)) < ts)
    r_thread_usleep ((rulong) R_TIME_AS_USECONDS (ts - now));

  return now;
}

static RClock g__r_sysclock = {
  R_REF_STATIC_INIT (r_clock_clear),
  r_system_clock_get_time,
  r_system_clock_wait,
  FALSE,

  R_TIMEOUT_CBLIST_INIT,
};

RClock *
r_system_clock_get (void)
{
  return r_clock_ref (&g__r_sysclock);
}

static void
r_system_clock_free (RClock * clock)
{
  r_clock_clear (clock);
  r_free (clock);
}

RClock *
r_system_clock_new (void)
{
  RClock * ret;

  if ((ret = r_mem_new (RClock)) != NULL) {
    r_ref_init (ret, r_system_clock_free);
    ret->get_time = r_system_clock_get_time;
    ret->wait = r_system_clock_wait;
    ret->is_synthetic = FALSE;
    r_timeout_cblist_init (&ret->timers);
  }

  return ret;
}



/* Test clock */
static RClockTime
r_test_clock_get_time (const RClock * clock)
{
  return ((RTestClock *)clock)->ts;
}

static RClockTime
r_test_clock_wait (RClock * clock, RClockTime ts)
{
  RTestClock * testclock;
  RClockTime now;

  /* Segfault or assert if test misuses the clock */
  r_assert (R_CLOCK_IS_TEST_CLOCK (clock));
  testclock = (RTestClock *) clock;

  if (testclock->update_on_wait) {
    r_test_clock_update_time (clock, ts);
    now = testclock->ts;
  } else {
    r_mutex_lock (&testclock->mutex);
    while ((now = r_clock_get_time (clock)) < ts)
      r_cond_wait (&testclock->cond, &testclock->mutex);
    r_mutex_unlock (&testclock->mutex);
  }

  return now;
}

static void
r_test_clock_free (RTestClock * clock)
{
  r_clock_clear (clock);

  r_cond_clear (&clock->cond);
  r_mutex_clear (&clock->mutex);
  r_free (clock);
}

RClock *
r_test_clock_new (rboolean update_on_wait)
{
  RTestClock * ret;

  if ((ret = r_mem_new0 (RTestClock)) != NULL) {
    r_ref_init (ret, r_test_clock_free);
    ret->clock.get_time = r_test_clock_get_time;
    ret->clock.wait = r_test_clock_wait;
    ret->clock.is_synthetic = TRUE;
    ret->update_on_wait = update_on_wait;
    r_timeout_cblist_init (&ret->clock.timers);
    ret->ts = 0;
    if (R_UNLIKELY (!r_mutex_init (&ret->mutex) || !r_cond_init (&ret->cond))) {
      r_clock_unref (ret);
      ret = NULL;
    }
  }

  return (RClock *)ret;
}

rboolean
r_test_clock_update_time (RClock * clock, RClockTime ts)
{
  RTestClock * testclock;
  rboolean ret;

  /* Segfault or assert if test misuses the clock */
  r_assert (R_CLOCK_IS_TEST_CLOCK (clock));
  testclock = (RTestClock *) clock;

  r_mutex_lock (&testclock->mutex);
  if ((ret = (ts >= testclock->ts))) {
    testclock->ts = ts;
    r_cond_broadcast (&testclock->cond);
  }
  r_mutex_unlock (&testclock->mutex);

  return ret;
}

