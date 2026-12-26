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
/* Before rlib-private.h: pulls in <winsock2.h> ahead of any <windows.h>. */
#include "rev-iocp-private.h"
#include "../rlib-private.h"
#include "../rclock-private.h"
#include "rev-private.h"
#include "../concurrency/rtaskqueue-private.h"

#include <rlib/rassert.h>
#include <rlib/concurrency/ratomic.h>
#include <rlib/rio.h>
#include <rlib/rmem.h>
#include <rlib/rpoll.h>
#include <rlib/concurrency/rthreads.h>

#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#ifdef HAVE_SYS_EVENT_H
#include <sys/event.h>
#endif
#ifdef HAVE_SYS_EPOLL_H
#include <sys/epoll.h>
#endif
#ifdef HAVE_SYS_TIME_H
#include <sys/time.h>
#endif

#include <errno.h>


/* Setup MACROS to select evloop backend!
 * R_EV_USE_RPOLL (-Drpoll) forces the readiness/poll backend on any platform;
 * otherwise it is kqueue, epoll, IOCP on Windows, and poll as the fallback. */
#if defined (R_EV_USE_RPOLL)
#define USE_RPOLL   1
#define USE_WAKEUP  1
#elif defined (HAVE_KQUEUE)
#define USE_KQUEUE  1
#elif defined (HAVE_EPOLL_CTL)
#define USE_EPOLL   1
#define USE_WAKEUP  1
#elif defined (R_OS_WIN32)
/* IOCP wakes via PostQueuedCompletionStatus, so no separate USE_WAKEUP. */
#define USE_IOCP    1
#else
#define USE_RPOLL   1
#define USE_WAKEUP  1
#endif


R_LOG_CATEGORY_DEFINE (revlogcat, "ev", "RLib EvLoop",
    R_CLR_BG_CYAN | R_CLR_FG_RED | R_CLR_FMT_BOLD);
#define R_LOG_CAT_DEFAULT &revlogcat

void
r_ev_loop_init (void)
{
  r_log_category_register (&revlogcat);
}

void
r_ev_loop_deinit (void)
{
}

static raptr g__r_ev_loop_default; /* (REvLoop *) */
static RTss  g__r_ev_loop_tss = R_TSS_INIT (NULL);

#ifdef USE_WAKEUP
static void r_ev_loop_wakeup_cb (rpointer data, REvIOEvents events, REvIO * evio);
#endif


struct REvLoop {
  RRef ref;

  rsize iterations;
  rsize idle_count;

  rboolean stop_request;
  rboolean ended;   /* it has stopped, so it takes nothing more */
  rboolean ending;  /* but still closes sockets */
  RClockTime ts;
  RClock * clock;

  RTaskQueue * tq;
  rauint tqitems;
  rauint waiting;   /* only for tqitems */
  RCBQueue dcbs;
  RMutex done_mutex;

  /* Wakeup handle for backends not supporting it natively */
#ifdef USE_WAKEUP
  REvWakeup evio_wakeup;
#endif

  /* For various callbacks */
  RCBQueue acbs;
  RCBQueue bcbs;
  RCBRList * prepare;
  RCBRList * idle;

  /* For IO events */
  RIOHandle handle;
#ifdef USE_RPOLL
  RPollSet pollset;
#endif
#ifdef USE_IOCP
  /* In-flight overlapped ops; keeps the loop alive until they all complete
   * (the completion backend has no 'active' readiness watchers). */
  rsize iocp_inflight;
  /* Ops whose completion was taken off the port, but not called back for */
  REvIOCPOp * iocp_done, * iocp_done_last;
#endif
  RQueue active;
  RQueue chg;
  RQueue held;
  RQueue ends;
};

static void
r_ev_loop_free (REvLoop * loop)
{
  REvLoop * prev = loop;

  /* What is let go of here may try to add something. */
  loop->stop_request = loop->ended = TRUE;
  r_atomic_ptr_cmp_xchg_strong (&g__r_ev_loop_default, &prev, NULL);

#ifdef USE_RPOLL
  r_poll_set_clear (&loop->pollset);
#endif

#ifdef USE_WAKEUP
  r_ev_wakeup_clear (&loop->evio_wakeup);
#endif
  /* It may also hold the loop for a while, and must not let go of the last reference again. */
  r_atomic_uint_store (&loop->ref.refcount, 1);

  r_queue_clear (&loop->active, NULL);
  r_cbrlist_destroy (loop->prepare);  loop->prepare = NULL;
  r_cbrlist_destroy (loop->idle);     loop->idle = NULL;
  r_cbqueue_clear (&loop->acbs);
  r_cbqueue_clear (&loop->bcbs);

  if (loop->tq != NULL) {
    r_task_queue_unref (loop->tq);
    loop->tq = NULL;
  }
  r_mutex_lock (&loop->done_mutex);
  r_cbqueue_clear (&loop->dcbs);
  r_mutex_unlock (&loop->done_mutex);
  r_mutex_clear (&loop->done_mutex);
  /* The data of a task may ask for the time, or cancel a timer. */
  r_clock_unref (loop->clock);    loop->clock = NULL;

  if (loop->handle != R_IO_HANDLE_INVALID) {
    r_io_close (loop->handle);
    loop->handle = R_IO_HANDLE_INVALID;
  }

  r_free (loop);
}

/* Takes the reference to @clock. FALSE if the loop couldn't be woken up or wait for I/O, but
 * it can be freed. */
static rboolean
r_ev_loop_setup (REvLoop * loop, RClock * clock, RTaskQueue * tq)
{
  rboolean ret = TRUE;

  loop->iterations = loop->idle_count = 0;
  loop->stop_request = loop->ended = loop->ending = FALSE;
  r_cbqueue_init (&loop->dcbs);
  r_cbqueue_init (&loop->bcbs);
  r_cbqueue_init (&loop->acbs);
  loop->prepare = loop->idle = NULL;
  r_queue_init (&loop->active);
  r_queue_init (&loop->chg);
  r_queue_init (&loop->held);
  r_queue_init (&loop->ends);

  loop->clock = clock;
  loop->ts = r_clock_get_time (loop->clock);

  loop->tq = tq != NULL ? r_task_queue_ref (tq) :
    r_task_queue_new (1, R_EV_LOOP_DEFAULT_TASK_THREADS);
  r_atomic_uint_store (&loop->tqitems, 0);
  r_atomic_uint_store (&loop->waiting, 0);

#ifdef USE_WAKEUP
  r_ev_wakeup_init (&loop->evio_wakeup, loop, NULL);
  /* Mark the wakeup source internal */
  loop->evio_wakeup.evio.flags |= R_EV_IO_INTERNAL;
  r_ev_loop_unref (loop);
  if (R_UNLIKELY (r_ev_io_start (&loop->evio_wakeup.evio, R_EV_IO_READABLE,
        r_ev_loop_wakeup_cb, loop, NULL) == NULL)) {
    R_LOG_ERROR ("Failed to add wakeup for loop %p", loop);
    ret = FALSE;
  }
#endif

#if defined (USE_KQUEUE)
  if ((loop->handle = kqueue ()) != R_IO_HANDLE_INVALID) {
    struct kevent ev;
    EV_SET (&ev, 1, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
    if (kevent (loop->handle, &ev, 1, NULL, 0, NULL) != 0) {
      R_LOG_ERROR ("Failed to initialize EVFILT_USER for loop %p", loop);
      abort ();
    }
  } else {
    R_LOG_ERROR ("Failed to create kqueue for loop %p", loop);
    ret = FALSE;
  }
#elif defined (USE_EPOLL)
  if (R_UNLIKELY ((loop->handle = epoll_create1 (0)) == R_IO_HANDLE_INVALID)) {
    R_LOG_ERROR ("Failed to create epoll for loop %p", loop);
    ret = FALSE;
  }
#elif defined (USE_IOCP)
  loop->iocp_inflight = 0;
  loop->iocp_done = loop->iocp_done_last = NULL;
  loop->handle = (RIOHandle) CreateIoCompletionPort (INVALID_HANDLE_VALUE,
      NULL, 0, 0);
  if (R_UNLIKELY (loop->handle == NULL)) {
    R_LOG_ERROR ("Failed to create IOCP port for loop %p (%lu)",
        loop, (unsigned long) GetLastError ());
    loop->handle = R_IO_HANDLE_INVALID;
    ret = FALSE;
  }
#else
  loop->handle = R_IO_HANDLE_INVALID;
#endif

  return ret;
}

REvLoop *
r_ev_loop_new_private (RClock * clock, RTaskQueue * tq)
{
  REvLoop * loop;

  /* The timers are in the clock, so that loops in different threads can't share one. */
  if ((clock = clock != NULL ? r_clock_ref (clock) : r_system_clock_new ()) == NULL)
    return NULL;

  if ((loop = r_mem_new (REvLoop)) == NULL || !r_mutex_init (&loop->done_mutex)) {
    r_free (loop);
    r_clock_unref (clock);
    return NULL;
  }
#ifdef USE_RPOLL
  if (R_UNLIKELY (!r_poll_set_init (&loop->pollset, 0))) {
    r_mutex_clear (&loop->done_mutex);
    r_free (loop);
    r_clock_unref (clock);
    return NULL;
  }
#endif

  r_ref_init (loop, r_ev_loop_free);
  if (R_UNLIKELY (!r_ev_loop_setup (loop, clock, tq))) {
    r_ev_loop_unref (loop);
    return NULL;
  }
  return loop;
}

REvLoop *
r_ev_loop_new_full (RClock * clock, RTaskQueue * tq)
{
  REvLoop * loop, * prev = NULL;

  if ((loop = r_ev_loop_new_private (clock, tq)) != NULL)
    r_atomic_ptr_cmp_xchg_strong (&g__r_ev_loop_default, &prev, loop);

  return loop;
}

REvLoop *
r_ev_loop_default (void)
{
  return r_atomic_ptr_load (&g__r_ev_loop_default);
}

REvLoop *
r_ev_loop_current (void)
{
  return r_tss_get (&g__r_ev_loop_tss);
}

static inline void
r_ev_loop_prepare (REvLoop * loop)
{
  loop->prepare = r_cbrlist_call (loop->prepare);
}

static inline void
r_ev_loop_idle (REvLoop * loop)
{
  loop->idle = r_cbrlist_call (loop->idle);
}

static void
r_ev_loop_update_timers (REvLoop * loop)
{
  r_clock_process_entries (loop->clock, &loop->ts);
}

static void
r_ev_loop_move_done_callbacks (REvLoop * loop)
{
  r_mutex_lock (&loop->done_mutex);
  R_LOG_TRACE ("loop %p - Move callbacks: %"RSIZE_FMT,
      loop, r_cbqueue_size (&loop->dcbs));
  r_cbqueue_merge (&loop->acbs, &loop->dcbs);
  r_mutex_unlock (&loop->done_mutex);
}

static RClockTime
r_ev_loop_next_deadline (REvLoop * loop, REvLoopRunMode mode)
{
  if (mode == R_EV_LOOP_RUN_NOWAIT) return loop->ts;
  if (loop->stop_request) return loop->ts;
  if (loop->idle != NULL) return loop->ts;
  if (r_cbqueue_size (&loop->acbs) > 0) return loop->ts;
  if (r_cbqueue_size (&loop->bcbs) > 0) return loop->ts;
  if (r_clock_timeout_count (loop->clock) == 0 &&
#ifdef USE_IOCP
      loop->iocp_inflight == 0 &&
#endif
      r_queue_size (&loop->active) == 0) {
    r_atomic_uint_store (&loop->waiting, 1);
    if (r_atomic_uint_load (&loop->tqitems) == 0)
      return loop->ts;
  }

  /* It may be due already, if one of the callbacks just added it. */
  return MAX (r_clock_first_timeout (loop->clock), loop->ts);
}

static inline REvIOEvents
r_ev_io_get_iocbq_events (REvIO * evio)
{
  REvIOEvents ret = 0;
  REvIOCBNode * it;

  for (it = evio->iocbq.head; it != NULL; it = it->next)
    ret |= it->events;

  return ret;
}

/* The links are a part of the watcher, as the loop would go on polling for what was stopped
 * if there was no memory for one. */
static void
r_ev_io_link (RQueue * q, RList * lnk, rpointer data)
{
  lnk->data = data;
  lnk->next = NULL;
  if ((lnk->prev = q->tail) != NULL)
    q->tail->next = lnk;
  else
    q->head = lnk;
  q->tail = lnk;
  q->size++;
}

static void
r_ev_io_unlink (RQueue * q, RList * lnk)
{
  if (q->tail == lnk)
    q->tail = lnk->prev;
  q->head = r_list_remove_link (q->head, lnk);
  q->size--;
  lnk->data = NULL;
}

static void
r_ev_io_change (REvIO * evio)
{
  if (R_EV_IO_IS_CHANGING (evio))
    return;

  evio->flags |= R_EV_IO_CHANGING;
  r_ev_io_link (&evio->loop->chg, &evio->chglnk, evio);
}

static void
r_ev_io_change_done (REvIO * evio)
{
  if (!R_EV_IO_IS_CHANGING (evio))
    return;

  evio->flags &= ~R_EV_IO_CHANGING;
  r_ev_io_unlink (&evio->loop->chg, &evio->chglnk);
}

void
r_ev_io_hold (REvIO * evio)
{
  if (evio->holds++ == 0 && !evio->loop->ended)
    r_ev_io_link (&evio->loop->held, &evio->heldlnk, evio);
}

void
r_ev_io_release (REvIO * evio)
{
  if (--evio->holds == 0 && evio->heldlnk.data != NULL)
    r_ev_io_unlink (&evio->loop->held, &evio->heldlnk);
}

#if defined (USE_KQUEUE)
static int
r_ev_loop_io_wait (REvLoop * loop, RClockTime deadline)
{
  REvIO * evio;
  int ret, i;

  struct kevent events[R_EV_LOOP_MAX_EVENTS], * ev;
  struct timespec spec = { 0, 0 }, * pspec;
  int nev = 0;
  REvIOEvents pending, add, del;

  while ((evio = r_queue_peek (&loop->chg)) != NULL) {
    r_ev_io_change_done (evio);
    if (R_UNLIKELY (evio->handle == R_IO_HANDLE_INVALID))
      continue;
    if (R_UNLIKELY (R_EV_IO_IS_CLOSED (evio))) {
      evio->handle = R_IO_HANDLE_INVALID;
      continue;
    }

    pending = r_ev_io_get_iocbq_events (evio);
    R_LOG_DEBUG ("loop %p changes evio "R_EV_IO_FORMAT" %4x->%x",
        loop, R_EV_IO_ARGS (evio), evio->events, pending);

    /* Events dropped and wanted again are deleted and added anew: data which
     * arrived in between will not trigger another edge on the old filter. */
    del = evio->events & (~pending | evio->dropped);
    add = pending & (~evio->events | evio->dropped);
    evio->dropped = 0;
    if (del & R_EV_IO_READABLE)
      EV_SET (&events[nev++], evio->handle, EVFILT_READ, EV_DELETE, 0, 0, evio);
    if (del & R_EV_IO_WRITABLE)
      EV_SET (&events[nev++], evio->handle, EVFILT_WRITE, EV_DELETE, 0, 0, evio);
    if (add & R_EV_IO_READABLE)
      EV_SET (&events[nev++], evio->handle, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, evio);
    if (add & R_EV_IO_WRITABLE)
      EV_SET (&events[nev++], evio->handle, EVFILT_WRITE, EV_ADD | EV_CLEAR, 0, 0, evio);

    if ((evio->events = pending) != 0)
      evio->flags |= R_EV_IO_ADDED;
    else
      evio->flags &= ~R_EV_IO_ADDED;

    if (R_UNLIKELY (nev > (R_EV_LOOP_MAX_EVENTS - 4))) {
      if (kevent (loop->handle, events, nev, NULL, 0, NULL) != 0) {
        rchar errbuf[64];
        R_LOG_ERROR ("kevent for loop %p failed %d: \"%s\" with %d changes",
            loop, errno, r_strerror (errno, errbuf, sizeof (errbuf)), nev);
        abort ();
      }
      nev = 0;
    }
  }

  if (deadline != R_CLOCK_TIME_INFINITE) {
    R_TIME_TO_TIMESPEC (deadline - loop->ts, spec);
    pspec = &spec;
  } else {
    pspec = NULL;
  }

  do {
    R_LOG_TRACE ("executing kevent for loop %p with changelst of %d events", loop, nev);
    ret = kevent (loop->handle, events, nev, events, R_N_ELEMENTS (events), pspec);
  } while (ret < 0 && errno == EINTR);

  if (ret >= 0) {
    R_LOG_DEBUG ("kevent for loop %p with eventlst of %d events", loop, ret);
    /* Ref every watcher in the batch up front: a callback may abort and free a
     * sibling still pending later in this same batch, which would otherwise
     * dangle. EVFILT_USER carries no watcher (udata == NULL). */
    for (i = 0; i < ret; i++) {
      if (events[i].udata != NULL)
        r_ev_io_ref ((REvIO *) events[i].udata);
    }
    for (i = 0; i < ret; i++) {
      REvIOEvents rev = 0;
      ev = &events[i];

      if (ev->flags & EV_ERROR)
        rev |= R_EV_IO_ERROR;
      if ((evio = ev->udata) != NULL) {
        if ((ev->flags & EV_EOF) && (evio->events & R_EV_IO_HANGUP))
          rev |= R_EV_IO_HANGUP;
      }

      switch (ev->filter) {
        case EVFILT_READ:
          R_LOG_DEBUG ("evio "R_EV_IO_FORMAT" gives READ"
              " flags: 0x%"RINT16_MODIFIER"x fflags: 0x%"RINT32_MODIFIER"x",
              R_EV_IO_ARGS (evio), ev->flags, ev->fflags);
          rev |= R_EV_IO_READABLE;
          break;
        case EVFILT_WRITE:
          R_LOG_DEBUG ("evio "R_EV_IO_FORMAT" gives WRITE"
              " flags: 0x%"RINT16_MODIFIER"x fflags: 0x%"RINT32_MODIFIER"x",
              R_EV_IO_ARGS (evio), ev->flags, ev->fflags);
          rev |= R_EV_IO_WRITABLE;
          break;
        case EVFILT_USER:
          R_LOG_DEBUG ("USER flags: 0x%"RINT16_MODIFIER"x fflags: 0x%"RINT32_MODIFIER"x",
              ev->flags, ev->fflags);
          r_ev_loop_move_done_callbacks (loop);
          continue;
        default:
          R_LOG_DEBUG ("evio "R_EV_IO_FORMAT" gives filter: %"RINT16_FMT
              " flags: 0x%"RINT16_MODIFIER"x fflags: 0x%"RINT32_MODIFIER"x",
              R_EV_IO_ARGS (evio), ev->filter, ev->flags, ev->fflags);
          if (rev == 0)
            continue;
      }

      if (!R_EV_IO_IS_CLOSED (evio))
        r_ev_io_invoke_iocb (evio, rev);
    }
    for (i = 0; i < ret; i++) {
      if (events[i].udata != NULL)
        r_ev_io_unref ((REvIO *) events[i].udata);
    }
  } else {
    R_LOG_ERROR ("kevent for loop %p failed with error %d", loop, ret);
  }

  return ret;
}
#elif defined (USE_EPOLL)
static int
r_ev_loop_io_wait (REvLoop * loop, RClockTime deadline)
{
  REvIO * evio;
  int ret, i, tms;

  struct epoll_event events[R_EV_LOOP_MAX_EVENTS], * ev = events;

  while ((evio = r_queue_peek (&loop->chg)) != NULL) {
    REvIOEvents pending = 0;
    int op;

    r_ev_io_change_done (evio);
    if (R_UNLIKELY (evio->handle == R_IO_HANDLE_INVALID))
      continue;
    if (R_UNLIKELY (evio->flags & R_EV_IO_CLOSED)) {
      evio->handle = R_IO_HANDLE_INVALID;
      continue;
    }

    /* Don't skip unchanged events: after a stop and start, EPOLL_CTL_MOD reports
     * data which arrived in between and will not trigger another edge. */
    pending = r_ev_io_get_iocbq_events (evio);
    R_LOG_DEBUG ("loop %p changes evio "R_EV_IO_FORMAT" %4x->%x",
        loop, R_EV_IO_ARGS (evio), evio->events, pending);

    ev->data.ptr = evio;
    ev->events = EPOLLET;
    if (pending & R_EV_IO_READABLE) ev->events |= EPOLLIN;
    if (pending & R_EV_IO_WRITABLE) ev->events |= EPOLLOUT;
    if (pending & R_EV_IO_HANGUP)   ev->events |= EPOLLRDHUP;

    if (R_EV_IO_IS_ADDED (evio))
      op = (pending == 0) ? EPOLL_CTL_DEL : EPOLL_CTL_MOD;
    else if (pending == 0)
      continue;
    else
      op = EPOLL_CTL_ADD;

    /* Failing to remove a handle means that it was closed, which removes it. */
    if (epoll_ctl (loop->handle, op, evio->handle, ev) == 0 || op == EPOLL_CTL_DEL) {
      evio->events = pending;
      switch (op) {
      case EPOLL_CTL_ADD:
        evio->flags |= R_EV_IO_ADDED;
        break;
      case EPOLL_CTL_DEL:
        evio->flags &= ~R_EV_IO_ADDED;
        break;
      }
    } else {
      rchar errbuf[64];
      R_LOG_ERROR ("epoll_ctl for loop %p failed %d: \"%s\" with operation %d for fd: %d",
          loop, errno, r_strerror (errno, errbuf, sizeof (errbuf)), op, evio->handle);

      if (errno == EPERM)
        r_ev_io_invoke_iocb (evio, R_EV_IO_ERROR);
      else
        abort ();
      /*r_ev_io_change (evio)*/
    }
  }

  if (deadline == R_CLOCK_TIME_INFINITE)
    tms = -1;
  else if (deadline > loop->ts)
    tms = (int) MIN (R_TIME_AS_MSECONDS (deadline - loop->ts), RINT_MAX - 1) + 1;
  else
    tms = 0;

  do {
    R_LOG_TRACE ("executing epoll_wait for loop %p with timeout %d", loop, tms);
    ret = epoll_wait (loop->handle, events, R_N_ELEMENTS (events), tms);
  } while (ret < 0 && errno == EINTR);

  if (ret >= 0) {
    R_LOG_DEBUG ("epoll_wait for loop %p with %d events", loop, ret);
    /* Ref every watcher in the batch up front: a callback may abort and free a
     * sibling still pending later in this same batch, which would otherwise
     * dangle. Skip any that a callback has since closed. */
    for (i = 0; i < ret; i++)
      r_ev_io_ref ((REvIO *) events[i].data.ptr);
    for (i = 0; i < ret; i++) {
      REvIOEvents rev = 0;
      ev = &events[i];
      evio = ev->data.ptr;

      if (ev->events & EPOLLERR)  rev |= R_EV_IO_ERROR;
      if (ev->events & EPOLLHUP)  rev |= R_EV_IO_HANGUP;
      if (ev->events & EPOLLIN)   rev |= R_EV_IO_READABLE;
      if (ev->events & EPOLLOUT)  rev |= R_EV_IO_WRITABLE;

      if (R_LIKELY (rev != 0) && !R_EV_IO_IS_CLOSED (evio))
        r_ev_io_invoke_iocb (evio, rev);
    }
    for (i = 0; i < ret; i++)
      r_ev_io_unref ((REvIO *) events[i].data.ptr);
  } else {
    R_LOG_ERROR ("epoll_wait for loop %p failed with error %d", loop, ret);
  }

  return ret;
}
#elif defined (USE_RPOLL)
static int
r_ev_loop_io_wait (REvLoop * loop, RClockTime deadline)
{
  REvIO * evio;
  RClockTime timeout;
  rboolean retry = FALSE;
  rsize changes;
  int ret;
  ruint i;

  for (changes = r_queue_size (&loop->chg); changes > 0; changes--) {
    REvIOEvents pending;

    evio = r_queue_peek (&loop->chg);
    r_ev_io_change_done (evio);
    if (R_UNLIKELY (evio->handle == R_IO_HANDLE_INVALID))
      continue;
    if (R_UNLIKELY (R_EV_IO_IS_CLOSED (evio))) {
      if (R_EV_IO_IS_ADDED (evio)) {
        R_LOG_DEBUG ("loop %p closed evio "R_EV_IO_FORMAT, loop, R_EV_IO_ARGS (evio));
        /* Only drop the entry if it still belongs to this evio: the handle
         * value may have been recycled to a new socket whose entry replaced
         * ours in the set, and removing by handle would evict the new owner. */
        if (r_poll_set_get_user (&loop->pollset, evio->handle) == evio)
          r_poll_set_remove (&loop->pollset, evio->handle);
        evio->flags &= ~R_EV_IO_ADDED;
      }
      evio->handle = R_IO_HANDLE_INVALID;
      continue;
    }

    pending = r_ev_io_get_iocbq_events (evio);
    if (R_UNLIKELY (evio->events == pending))
      continue;
    R_LOG_DEBUG ("loop %p changes evio "R_EV_IO_FORMAT" %4x->%x",
        loop, R_EV_IO_ARGS (evio), evio->events, pending);

    if ((evio->events = pending) != 0) {
      rushort events = 0;

      if (pending & R_EV_IO_ERROR)    events |= R_IO_ERR;
      if (pending & R_EV_IO_READABLE) events |= R_IO_IN;
      if (pending & R_EV_IO_WRITABLE) events |= R_IO_OUT;
      if (pending & R_EV_IO_HANGUP)   events |= R_IO_HUP;

      if (!R_EV_IO_IS_ADDED (evio)) {
        if (r_poll_set_add (&loop->pollset, evio->handle, events, evio) >= 0) {
          evio->flags |= R_EV_IO_ADDED;
        } else {
          R_LOG_ERROR ("Couldn't add %"R_IO_HANDLE_FMT" evio "R_EV_IO_FORMAT" to pollset",
              evio->handle, R_EV_IO_ARGS (evio));
          evio->events = 0;
          r_ev_io_change (evio);
          retry = TRUE;
        }
      } else if (!r_poll_set_modify (&loop->pollset, evio->handle, events)) {
        R_LOG_ERROR ("Couldn't update events on evio "R_EV_IO_FORMAT,
            R_EV_IO_ARGS (evio));
      }
    } else if (R_EV_IO_IS_ADDED (evio)) {
      /* Only evict the slot if it is still ours. The OS can recycle a closed
       * handle's value into a new socket whose evio re-adds it (the add path
       * updates the slot in place); removing it purely by handle here would then
       * strand that newer evio -- added and active but no longer in the set, so
       * the loop never polls it yet never drains. Mirror r_ev_io_close's guard. */
      if (r_poll_set_get_user (&loop->pollset, evio->handle) != evio) {
        evio->flags &= ~R_EV_IO_ADDED;
      } else if (r_poll_set_remove (&loop->pollset, evio->handle)) {
        evio->flags &= ~R_EV_IO_ADDED;
      } else {
        R_LOG_ERROR ("Couldn't remove fd: %"R_IO_HANDLE_FMT" evio "R_EV_IO_FORMAT,
            evio->handle, R_EV_IO_ARGS (evio));
      }
    }
  }

  if (deadline != R_CLOCK_TIME_INFINITE)
    timeout = deadline - loop->ts;
  else
    timeout = R_CLOCK_TIME_INFINITE;
  /* Nobody would wake the loop up once there is memory to poll it. */
  if (R_UNLIKELY (retry) && timeout > 10 * R_MSECOND)
    timeout = 10 * R_MSECOND;

  ret = r_poll (loop->pollset.handles, loop->pollset.count, timeout);
  if (ret >= 0) {
    /* Snapshot what to dispatch before invoking any iocb: a callback
     * may mutate the pollset, and reading loop->pollset.handles[i] in
     * the same pass that fires callbacks risks landing on a slot whose
     * handle / hash mapping has shifted underneath us. */
    struct {
      REvIO * evio;
      REvIOEvents rev;
      RIOHandle handle;
    } dispatch[R_EV_LOOP_MAX_EVENTS];
    RIOHandle dead[R_EV_LOOP_MAX_EVENTS];
    int ndispatch = 0;
    int ndead = 0;
    int j;

    R_LOG_DEBUG ("r_poll for loop %p with %d events", loop, ret);
    for (i = 0; i < loop->pollset.count && ndispatch < ret &&
        ndispatch < R_EV_LOOP_MAX_EVENTS; i++) {
      REvIOEvents rev = 0;
      RIOHandle handle = loop->pollset.handles[i].handle;
      rushort revents = loop->pollset.handles[i].revents;
      loop->pollset.handles[i].revents = 0;

      if (revents & R_IO_ERR)  rev |= R_EV_IO_ERROR;
      if (revents & R_IO_HUP)  rev |= R_EV_IO_HANGUP;
      if (revents & R_IO_IN)   rev |= R_EV_IO_READABLE;
      if (revents & R_IO_OUT)  rev |= R_EV_IO_WRITABLE;

      if (rev == 0)
        continue;

      evio = r_poll_set_get_user (&loop->pollset, handle);
      if (R_UNLIKELY (evio == NULL || R_EV_IO_IS_CLOSED (evio))) {
        /* The handle has gone invalid -- e.g. a closed socket whose arming
         * fell back to a bare wait, which then fails WaitForMultipleObjectsEx
         * on every call. Drop it from the set (after dispatch, so the set is
         * not mutated mid-scan) or the loop spins on it. */
        R_LOG_DEBUG ("loop %p: pruning dead handle %"R_IO_HANDLE_FMT" from pollset",
            loop, handle);
        if (ndead < R_EV_LOOP_MAX_EVENTS)
          dead[ndead++] = handle;
        continue;
      }

      /* Ref the snapshot entry: a callback may abort and free a sibling that is
       * also queued in this batch, which would otherwise dangle here. */
      dispatch[ndispatch].evio = r_ev_io_ref (evio);
      dispatch[ndispatch].rev = rev;
      dispatch[ndispatch].handle = handle;
      ndispatch++;
    }

    for (j = 0; j < ndispatch; j++) {
      R_LOG_INFO ("r_poll for loop %p handle %"R_IO_HANDLE_FMT" evio: "R_EV_IO_FORMAT" - %u",
          loop, dispatch[j].handle, R_EV_IO_ARGS (dispatch[j].evio),
          (ruint)dispatch[j].rev);
      if (!R_EV_IO_IS_CLOSED (dispatch[j].evio))
        r_ev_io_invoke_iocb (dispatch[j].evio, dispatch[j].rev);
    }
    for (j = 0; j < ndispatch; j++) {
      evio = dispatch[j].evio;
      /* A hangup with nothing to read or write is reported for good. Leave the
       * handle out until its watchers change, e.g. as it gets connected. */
      if (dispatch[j].rev == R_EV_IO_HANGUP && R_EV_IO_IS_ADDED (evio) &&
          !R_EV_IO_IS_CHANGING (evio) &&
          r_poll_set_get_user (&loop->pollset, evio->handle) == evio) {
        r_poll_set_remove (&loop->pollset, evio->handle);
        evio->flags &= ~R_EV_IO_ADDED;
        evio->events = 0;
      }
      r_ev_io_unref (evio);
    }

    for (j = 0; j < ndead; j++) {
      /* A callback during dispatch may have closed this handle and the OS
       * recycled its value into a brand-new socket that was then added to the
       * set; only prune it if it is still unowned or owned by a closed evio,
       * never a live recycled entry. */
      REvIO * d = r_poll_set_get_user (&loop->pollset, dead[j]);
      if (d == NULL || R_EV_IO_IS_CLOSED (d))
        r_poll_set_remove (&loop->pollset, dead[j]);
    }
  } else {
    R_LOG_ERROR ("r_poll for loop %p failed with error %d", loop, ret);
  }

  return ret;
}
#elif defined (USE_IOCP)
/* Take what is complete off the port, and wait for up to @timeout ms if nothing is.
 * Returns how many there were, or -1. */
static int
r_ev_loop_iocp_collect (REvLoop * loop, DWORD timeout)
{
  OVERLAPPED_ENTRY entries[R_EV_LOOP_MAX_EVENTS];
  ULONG count = 0, i;

  if (!GetQueuedCompletionStatusEx (loop->handle, entries,
        (ULONG) R_N_ELEMENTS (entries), &count, timeout, FALSE)) {
    DWORD err = GetLastError ();
    if (err == WAIT_TIMEOUT)
      return 0;
    R_LOG_ERROR ("GetQueuedCompletionStatusEx for loop %p failed (%lu)",
        loop, (unsigned long) err);
    return -1;
  }

  R_LOG_DEBUG ("IOCP for loop %p with %lu completions", loop,
      (unsigned long) count);
  for (i = 0; i < count; i++) {
    OVERLAPPED_ENTRY * e = &entries[i];
    REvIOCPOp * op;

    /* A NULL overlapped on the reserved key is a r_ev_loop_wakeup post. */
    if (e->lpOverlapped == NULL) {
      if (e->lpCompletionKey == R_EV_IOCP_WAKEUP_KEY)
        r_ev_loop_move_done_callbacks (loop);
      continue;
    }

    op = CONTAINING_RECORD (e->lpOverlapped, REvIOCPOp, overlapped);
    op->done = TRUE;
    op->bytes = (rsize) e->dwNumberOfBytesTransferred;
    op->next = NULL;
    if (loop->iocp_done == NULL)
      loop->iocp_done = op;
    else
      loop->iocp_done_last->next = op;
    loop->iocp_done_last = op;
  }

  return (int) count;
}

rboolean
r_ev_loop_iocp_is_done (REvLoop * loop, const REvIOCPOp * op)
{
  while (!op->done && r_ev_loop_iocp_collect (loop, 0) > 0)
    ;
  return op->done;
}

static int
r_ev_loop_io_wait (REvLoop * loop, RClockTime deadline)
{
  DWORD timeout;
  int ret, total = 0;

  if (loop->iocp_done != NULL)
    timeout = 0;
  else if (deadline == R_CLOCK_TIME_INFINITE)
    timeout = INFINITE;
  else if (deadline > loop->ts)
    timeout = (DWORD) MIN (R_TIME_AS_MSECONDS (deadline - loop->ts), INFINITE - 2) + 1;
  else
    timeout = 0;

  /* Block (up to the deadline) for the first batch, then drain every other
   * completion that is already ready with a non-blocking poll. This keeps one
   * loop iteration from leaving a ready completion behind -- e.g. a loopback
   * datagram whose recv completes just after the send that triggered it. */
  do {
    if ((ret = r_ev_loop_iocp_collect (loop, timeout)) > 0)
      total += ret;
    timeout = 0;

    while (loop->iocp_done != NULL) {
      REvIOCPOp * op = loop->iocp_done;

      loop->iocp_done = op->next;
      r_ev_loop_iocp_unsubmit (op->data);
      op->cb (op, loop, op->bytes);
      total = MAX (total, 1);
    }
  } while (ret > 0);

  return total > 0 ? total : ret;
}
#else
/* No IO backend (e.g. bare metal): the loop still drives timers / callbacks. */
static int
r_ev_loop_io_wait (REvLoop * loop, RClockTime deadline)
{
  int ret = -1;

  (void) loop;
  (void) deadline;

  return ret;
}
#endif

#ifdef USE_IOCP
rboolean
r_ev_loop_iocp_associate (REvLoop * loop, RIOHandle handle)
{
  if (CreateIoCompletionPort ((HANDLE) handle, loop->handle, 0, 0) == NULL) {
    R_LOG_ERROR ("Failed to associate handle %p with loop %p port (%lu)",
        handle, loop, (unsigned long) GetLastError ());
    return FALSE;
  }
  return TRUE;
}

void
r_ev_loop_iocp_submit (REvIO * evio)
{
  evio->loop->iocp_inflight++;
  r_ev_io_hold (evio);
}

void
r_ev_loop_iocp_unsubmit (REvIO * evio)
{
  evio->loop->iocp_inflight--;
  r_ev_io_release (evio);
}
#endif

static rsize
r_ev_loop_outstanding_events (REvLoop * loop)
{
  return r_cbrlist_len (loop->idle) +
    r_cbqueue_size (&loop->acbs) +
    r_cbqueue_size (&loop->bcbs) +
    loop->tqitems +
    r_clock_timeout_count (loop->clock) +
#ifdef USE_IOCP
    loop->iocp_inflight +
#endif
    r_queue_size (&loop->active);
}

rboolean
r_ev_loop_is_stopping (const REvLoop * loop)
{
  return loop->stop_request;
}

rboolean
r_ev_loop_has_ended (const REvLoop * loop)
{
  return loop->ended;
}

void
r_ev_loop_add_end (REvLoop * loop, REvLoopEnd * end, void (*func) (rpointer data), rpointer data)
{
  end->func = func;
  end->data = data;
  r_ev_io_link (&loop->ends, &end->lnk, end);
}

void
r_ev_loop_remove_end (REvLoop * loop, REvLoopEnd * end)
{
  if (end->lnk.data != NULL)
    r_ev_io_unlink (&loop->ends, &end->lnk);
}

/* What is queued may hold a socket, and that holds the loop. It is called rather than
 * dropped, as it can be what lets go of the socket. What was sent is tried first, so that
 * a socket that was closed after it doesn't lose it. */
static void
r_ev_loop_end (REvLoop * loop)
{
  REvIO * evio;
  REvLoopEnd * end;

  loop->ended = loop->ending = TRUE;
  r_cbqueue_call_pop (&loop->bcbs);
  while ((evio = r_queue_peek (&loop->held)) != NULL) {
    r_ev_io_unlink (&loop->held, &evio->heldlnk);
    evio->loop_ended (evio);
  }
#ifdef USE_IOCP
  /* All of them have been cancelled, and hold their sockets until they complete. */
  while (loop->iocp_inflight > 0 && r_ev_loop_io_wait (loop, R_CLOCK_TIME_INFINITE) > 0)
    ;
#endif
  while ((end = r_queue_peek (&loop->ends)) != NULL) {
    r_ev_loop_remove_end (loop, end);
    end->func (end->data);
  }

  do {
    r_ev_loop_move_done_callbacks (loop);
    r_cbqueue_call_pop (&loop->bcbs);
    r_cbqueue_call_pop (&loop->acbs);
  } while (r_cbqueue_size (&loop->acbs) > 0);
  loop->ending = FALSE;

  r_cbrlist_destroy (loop->prepare);  loop->prepare = NULL;
  r_cbrlist_destroy (loop->idle);     loop->idle = NULL;
}

ruint
r_ev_loop_run (REvLoop * loop, REvLoopRunMode mode)
{
  ruint ret;
  RClockTime deadline;
  int res = 0;

  R_LOG_DEBUG ("EvLoop %p mode %d", loop, mode);
  if (R_UNLIKELY (r_tss_get (&g__r_ev_loop_tss) != NULL)) {
    R_LOG_ERROR ("Nested event loops not really supported %p ---> %p",
        loop, r_tss_get (&g__r_ev_loop_tss));
  }

  r_tss_set (&g__r_ev_loop_tss, loop);
  ret = (ruint) r_ev_loop_outstanding_events (loop);
  while (!loop->stop_request && ret != 0 && res >= 0) {
    r_ev_loop_prepare (loop);
    r_ev_loop_update_timers (loop);

    r_ev_loop_move_done_callbacks (loop);

    r_cbqueue_call_pop (&loop->bcbs);
    loop->ts = r_clock_get_time (loop->clock);
    deadline = r_ev_loop_next_deadline (loop, mode);
    r_assert_cmpuint (deadline, >=, loop->ts);
    R_LOG_TRACE ("loop %p: now %"R_TIME_FORMAT" WAIT until %"R_TIME_FORMAT,
        loop, R_TIME_ARGS (loop->ts), R_TIME_ARGS (deadline));
    while ((res = r_ev_loop_io_wait (loop, deadline)) == 0) {
      /* Make sure we actually wait until deadline: some systems return early,
       * or can't wait for that long. */
      loop->ts = r_clock_get_time (loop->clock);
      if (r_clock_is_synthetic (loop->clock) || deadline <= loop->ts) {
        r_ev_loop_idle (loop);
        loop->idle_count++;
        break;
      }
    }
    r_atomic_uint_store (&loop->waiting, 0);
    r_cbqueue_call_pop (&loop->acbs);

    r_ev_loop_update_timers (loop);
    loop->iterations++;

    ret = (ruint) r_ev_loop_outstanding_events (loop);
    if (mode != R_EV_LOOP_RUN_LOOP)
      break;
  }
  if (loop->stop_request)
    r_ev_loop_end (loop);
  r_tss_set (&g__r_ev_loop_tss, NULL);

  return ret;
}

void
r_ev_loop_stop (REvLoop * loop)
{
  R_LOG_DEBUG ("EvLoop %p requesting stop", loop);
  loop->stop_request = TRUE;
}

RClock *
r_ev_loop_get_clock (const REvLoop * loop)
{
  return loop->clock;
}

rsize
r_ev_loop_get_iterations (const REvLoop * loop)
{
  return loop->iterations;
}

rsize
r_ev_loop_get_idle_count (const REvLoop * loop)
{
  return loop->idle_count;
}

ruint
r_ev_loop_task_group_count (REvLoop * loop)
{
  return loop->tq != NULL ? r_task_queue_group_count (loop->tq) : 0;
}

ruint
r_ev_loop_task_count (REvLoop * loop)
{
  return r_atomic_uint_load (&loop->tqitems);
}

rboolean
r_ev_loop_add_prepare (REvLoop * loop, REvFuncReturn prepare_cb,
    rpointer data, RDestroyNotify datanotify)
{
  RCBRList * old;

  if (R_UNLIKELY (loop == NULL)) return FALSE;
  if (R_UNLIKELY (prepare_cb == NULL)) return FALSE;
  if (R_UNLIKELY (loop->ended)) return FALSE;

  old = loop->prepare;
  loop->prepare = r_cbrlist_prepend_full (loop->prepare, (RFuncReturn)prepare_cb,
      data, datanotify, loop, NULL);

  return loop->prepare != old;
}

rboolean
r_ev_loop_add_idle (REvLoop * loop, REvFuncReturn idle_cb,
    rpointer data, RDestroyNotify datanotify)
{
  RCBRList * old;

  if (R_UNLIKELY (loop == NULL)) return FALSE;
  if (R_UNLIKELY (idle_cb == NULL)) return FALSE;
  if (R_UNLIKELY (loop->ended)) return FALSE;

  old = loop->idle;
  loop->idle = r_cbrlist_prepend_full (loop->idle, (RFuncReturn)idle_cb,
      data, datanotify, loop, NULL);

  return loop->idle != old;
}

rboolean
r_ev_loop_add_callback (REvLoop * loop, rboolean pri,
    REvFunc cb, rpointer data, RDestroyNotify datanotify)
{
  if (R_UNLIKELY (loop == NULL)) return FALSE;
  if (R_UNLIKELY (cb == NULL)) return FALSE;
  if (R_UNLIKELY (loop->ended)) return FALSE;

  return r_cbqueue_push (pri ? &loop->bcbs : &loop->acbs,
      (RFunc)cb, data, datanotify, loop, NULL) != NULL;
}

void
r_ev_loop_add_link_after (REvLoop * loop, RCBList ** link, RFunc func,
    rpointer data, RDestroyNotify datanotify, rpointer user, RDestroyNotify usernotify)
{
  RCBQueue q = { *link, *link, 1 };

  r_func_callback_ctx_init (&(*link)->data, func, data, datanotify, user, usernotify);
  *link = NULL;
  if (R_LIKELY (!loop->ended || loop->ending))
    r_cbqueue_merge (&loop->acbs, &q);
  else
    r_cbqueue_clear (&q);
}

rboolean
r_ev_loop_add_callback_at (REvLoop * loop, RClockEntry ** timer,
    RClockTime deadline, REvFunc cb, rpointer data, RDestroyNotify datanotify)
{
  RClockEntry * entry;
  if (R_UNLIKELY (loop == NULL)) return FALSE;
  if (R_UNLIKELY (loop->ended)) {
    if (timer != NULL)
      *timer = NULL;
    return FALSE;
  }
  entry = r_clock_add_timeout_callback (loop->clock,
      deadline, (RFunc)cb, data, datanotify, loop, NULL);
  /* The clock's own list reference keeps the entry alive; @timer, when given,
   * is a borrowed handle for cancellation that callers clear (they do not
   * unref it), so drop the reference this returned in both cases. */
  if (timer != NULL)
    *timer = entry;
  if (entry != NULL)
    r_clock_entry_unref (entry);
  return entry != NULL;
}

rboolean
r_ev_loop_add_callback_later (REvLoop * loop, RClockEntry ** timer,
    RClockTimeDiff delay, REvFunc cb, rpointer data, RDestroyNotify datanotify)
{
  if (R_UNLIKELY (loop == NULL)) return FALSE;
  return r_ev_loop_add_callback_at (loop, timer, r_clock_get_time (loop->clock) + delay,
      cb, data, datanotify);
}

void
r_ev_loop_add_entry_later (REvLoop * loop, RClockEntry * entry, RClockTimeDiff delay)
{
  r_clock_add_entry (loop->clock, entry, r_clock_get_time (loop->clock) + delay);
}

rboolean
r_ev_loop_cancel_timer (REvLoop * loop, RClockEntry * timer)
{
  if (R_UNLIKELY (loop == NULL)) return FALSE;
  return r_clock_cancel_entry (loop->clock, timer);
}

#ifdef USE_WAKEUP
static void
r_ev_loop_wakeup_cb (rpointer data, REvIOEvents events, REvIO * evio)
{
  REvLoop * loop = data;

  if (events & R_EV_IO_ERROR) {
    R_LOG_ERROR ("Wakeup evio "R_EV_IO_FORMAT" received error event for loop %p",
        R_EV_IO_ARGS (evio), loop);
  }

  if (events & R_EV_IO_READABLE) {
    r_ev_wakeup_read (&loop->evio_wakeup);

#if !defined (R_OS_WIN32)
    if (errno != EAGAIN && errno != EWOULDBLOCK) {
      R_LOG_ERROR ("Read from wakeup eventfd failed, errno: %d for loop %p",
          errno, loop);
      abort ();
    }
#endif

    r_ev_loop_move_done_callbacks (loop);
  }
}
#endif

static void
r_ev_loop_wakeup (REvLoop * loop)
{
#if defined (USE_KQUEUE)
  struct kevent ev;
  int res;

  EV_SET (&ev, 1, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
  res = kevent (loop->handle, &ev, 1, NULL, 0, NULL);
  R_LOG_DEBUG ("loop %p wakeup! res %d", loop, res);
#elif defined (USE_WAKEUP)
  if (r_ev_wakeup_signal (&loop->evio_wakeup))
    R_LOG_DEBUG ("loop %p wakeup!", loop);
  else
    R_LOG_ERROR ("Wakeup signalling failed for loop %p", loop);
#elif defined (USE_IOCP)
  if (!PostQueuedCompletionStatus (loop->handle, 0, R_EV_IOCP_WAKEUP_KEY, NULL))
    R_LOG_ERROR ("Wakeup signalling failed for loop %p (%lu)",
        loop, (unsigned long) GetLastError ());
#else
#error No wakeup mechanism
#endif
}

typedef struct {
  REvLoop * loop;
  RTaskFunc task;
  REvFunc done;
  rpointer data;
  RDestroyNotify datanotify;
  RCBList * link;   /* to be queued at the end, when there may be no memory */
} REvLoopTaskCtx;

static void
r_ev_loop_task_ctx_free (REvLoopTaskCtx * ctx)
{
  if (ctx->link != NULL)
    r_cblist_free1 (ctx->link);
  if (ctx->datanotify != NULL)    /* the loop was freed before it got to it */
    ctx->datanotify (ctx->data);
  r_free (ctx);
}

static void
r_ev_loop_task_done (rpointer data, rpointer user)
{
  REvLoopTaskCtx * ctx = data;
  RDestroyNotify datanotify = ctx->datanotify;
  (void) user;

  /* This is a barrier, so after this barrier - task_proxy is done and
   * the loop is unrefed!*/
  r_mutex_lock (&ctx->loop->done_mutex);
  r_mutex_unlock (&ctx->loop->done_mutex);

  R_LOG_TRACE ("loop %p task done: %p", ctx->loop, ctx->done);

  if (ctx->done != NULL)
    ctx->done (ctx->data, ctx->loop);

  ctx->datanotify = NULL;
  if (datanotify != NULL)
    datanotify (ctx->data);

  r_atomic_uint_fetch_sub (&ctx->loop->tqitems, 1);
}

static void
r_ev_loop_task_finish (REvLoopTaskCtx * ctx, RTask * t)
{
  REvLoop * loop = ctx->loop;
  RCBQueue q = { ctx->link, ctx->link, 1 };
  rboolean wakeup;
  ruint refs;

  ctx->link->data.user = r_task_ref (t);
  ctx->link->data.usernotify = r_task_unref;
  ctx->link = NULL;

  r_mutex_lock (&loop->done_mutex);
  wakeup = r_cbqueue_is_empty (&loop->dcbs);
  R_LOG_TRACE ("loop %p push r_ev_loop_task_done", loop);
  r_cbqueue_merge (&loop->dcbs, &q);

  if (wakeup)
    r_ev_loop_wakeup (loop);
  /* Freeing the loop takes the lock, so drop the last reference without it. */
  refs = r_ref_refcount (loop);
  while (refs > 1 && !r_atomic_uint_cmp_xchg_weak (&loop->ref.refcount, &refs, refs - 1));
  r_mutex_unlock (&loop->done_mutex);
  if (refs == 1)
    r_ev_loop_unref (loop);
}

static void
r_ev_loop_task_proxy (rpointer data, RTaskQueue * q, RTask * t)
{
  REvLoopTaskCtx * ctx = data;

  ctx->task (ctx->data, q, t);
  r_ev_loop_task_finish (ctx, t);
}

static void
r_ev_loop_task_skipped (rpointer data, RTaskQueue * q, RTask * t)
{
  REvLoopTaskCtx * ctx = data;
  (void) q;

  ctx->done = NULL;
  r_ev_loop_task_finish (ctx, t);
}

RTask *
r_ev_loop_add_task_full (REvLoop * loop, ruint taskgroup,
    RTaskFunc task, REvFunc done, rpointer data, RDestroyNotify datanotify, ...)
{
  RTask * ret;
  va_list args;

  va_start (args, datanotify);
  ret = r_ev_loop_add_task_full_v (loop, taskgroup, task, done, data, datanotify, args);
  va_end (args);

  return ret;
}

RTask *
r_ev_loop_add_task_full_v (REvLoop * loop, ruint taskgroup,
    RTaskFunc task, REvFunc done, rpointer data, RDestroyNotify datanotify,
    va_list args)
{
  RTask * ret;
  REvLoopTaskCtx * ctx;

  if (R_UNLIKELY (loop == NULL)) return NULL;

  if (done == NULL) {
    ret = r_task_queue_add_full_v (loop->tq, taskgroup,
        task, data, datanotify, args);
  } else if (!loop->ended && (ctx = r_mem_new (REvLoopTaskCtx)) != NULL) {
    ctx->loop = r_ev_loop_ref (loop);
    ctx->task = task;
    ctx->done = done;
    ctx->data = data;
    ctx->datanotify = datanotify;
    /* The loop may be done with it before it is known here that it was added. */
    r_atomic_uint_fetch_add (&loop->tqitems, 1);
    if ((ctx->link = r_cblist_alloc (r_ev_loop_task_done, ctx, NULL)) == NULL ||
        (ret = r_task_queue_add_with_skip_v (loop->tq, taskgroup,
            r_ev_loop_task_proxy, r_ev_loop_task_skipped, ctx,
            (RDestroyNotify) r_ev_loop_task_ctx_free, args)) == NULL) {
      /* The loop may wait for it by now, if this is another thread. */
      if (r_atomic_uint_fetch_sub (&loop->tqitems, 1) == 1 &&
          r_atomic_uint_load (&loop->waiting) != 0 && r_ev_loop_current () != loop)
        r_ev_loop_wakeup (loop);
      r_ev_loop_unref (loop);
      ctx->datanotify = NULL;   /* the data stays with the caller */
      r_ev_loop_task_ctx_free (ctx);
      ret = NULL;
    }
  } else {
    ret = NULL;
  }

  return ret;
}

void
r_ev_io_clear (REvIO * evio)
{
  if (R_UNLIKELY (R_EV_IO_IS_ACTIVE (evio))) {
    R_LOG_ERROR ("REvIO instance "R_EV_IO_FORMAT" still active when freeing",
        R_EV_IO_ARGS (evio));
    r_queue_remove_link (&evio->loop->active, evio->alnk);
  }

  if (evio->usernotify != NULL)
    evio->usernotify (evio->user);

  r_ev_io_change_done (evio);
  evio->alnk = NULL;

#if defined (USE_RPOLL)
  /* A watcher must never reach free still in the readiness set: the set keeps
   * the now-freed evio as a slot's user, which the next poll's prune then
   * dereferences (and on Windows select() fails outright on the dead fd). Every
   * orderly close removes the slot first; this is the backstop for any path
   * that frees a watcher while it is still added. Skip the internal wakeup: it
   * is embedded in the loop and torn down after the pollset has already been
   * cleared, so the set is gone by the time it is freed. */
  if (R_EV_IO_IS_ADDED (evio) && !R_EV_IO_IS_INTERNAL (evio) && evio->loop != NULL) {
    if (r_poll_set_get_user (&evio->loop->pollset, evio->handle) == evio)
      r_poll_set_remove (&evio->loop->pollset, evio->handle);
    evio->flags &= ~R_EV_IO_ADDED;
  }
#endif

  r_ev_iocb_queue_clear (&evio->iocbq);
  if (evio->close_link != NULL)
    r_cblist_free1 (evio->close_link);

  if (evio->loop != NULL)
    r_ev_loop_unref (evio->loop);
}

rboolean
r_ev_io_validate_taskgroup (REvIO * evio, ruint taskgroup)
{
  return (taskgroup == RUINT_MAX) ||
    (taskgroup < r_ev_loop_task_group_count (evio->loop));
}

void
r_ev_io_init (REvIO * evio, REvLoop * loop, RIOHandle handle, RDestroyNotify notify)
{
  r_ref_init (evio, notify);

  if (loop != NULL)
    r_ev_loop_ref (loop);
  evio->loop = loop;
  evio->alnk = NULL;
  evio->handle = handle;
  evio->events = evio->dropped = 0;
  evio->flags = R_EV_IO_FLAGS_NONE;
  evio->iocbq.head = evio->iocbq.tail = NULL;
  evio->iocbq.size = 0;
  evio->iocbq.dispatching = 0;
  evio->close_link = NULL;
  evio->heldlnk.data = NULL;
  evio->holds = 0;
  evio->loop_ended = NULL;
  evio->user = NULL;
  evio->usernotify = NULL;

#ifdef R_OS_UNIX
  if (handle != R_IO_HANDLE_INVALID)
    r_io_unix_set_nonblocking (handle, TRUE);
#endif
}

static void
r_ev_io_free (REvIO * evio)
{
  r_ev_io_clear (evio);
  r_free (evio);
}

REvIO *
r_ev_io_new (REvLoop * loop, RIOHandle handle)
{
  REvIO * ret;

  if (R_UNLIKELY (loop == NULL)) return NULL;
  if (R_UNLIKELY (handle == R_IO_HANDLE_INVALID)) return NULL;

  if ((ret = r_mem_new0 (REvIO)) != NULL)
    r_ev_io_init (ret, loop, handle, (RDestroyNotify)r_ev_io_free);

  return ret;
}

void
r_ev_io_set_user (REvIO * evio, rpointer user, RDestroyNotify notify)
{
  if (evio->usernotify != NULL)
    evio->usernotify (evio->user);
  evio->user = user;
  evio->usernotify = notify;
}

rpointer
r_ev_io_get_user (REvIO * evio)
{
  return evio->user;
}

rpointer
r_ev_io_start (REvIO * evio, REvIOEvents events, REvIOCB io_cb,
    rpointer data, RDestroyNotify datanotify)
{
  rpointer ret;

  if (R_UNLIKELY (evio == NULL)) return NULL;
  if (R_UNLIKELY (evio->handle == R_IO_HANDLE_INVALID)) return NULL;
  if (R_UNLIKELY (events == 0)) return NULL;
  if (R_UNLIKELY (io_cb == NULL)) return NULL;
  if (R_UNLIKELY (evio->loop->stop_request)) return NULL;

  R_LOG_TRACE ("loop %p start evio "R_EV_IO_FORMAT" %4x + %x",
      evio->loop, R_EV_IO_ARGS (evio), evio->events, events);
  if (R_UNLIKELY ((ret = r_ev_iocb_queue_push (&evio->iocbq,
            io_cb, data, datanotify, events)) == NULL))
    return NULL;
  if (!R_EV_IO_IS_ACTIVE (evio) && !R_EV_IO_IS_INTERNAL (evio) &&
      (evio->alnk = r_queue_push (&evio->loop->active, evio)) == NULL) {
    r_ev_iocb_queue_remove (&evio->iocbq, ret);
    return NULL;
  }
  if ((evio->events & events) != events)
    r_ev_io_change (evio);

  return ret;
}

RSocketStatus
r_ev_io_start_error (const REvIO * evio)
{
  return evio->loop->stop_request ? R_SOCKET_CANCELED : R_SOCKET_OOM;
}

rboolean
r_ev_io_stop (REvIO * evio, rpointer ctx)
{
  REvIOCBNode * node = ctx;
  RDestroyNotify datanotify;
  rpointer data;

  if (R_UNLIKELY (evio == NULL)) return FALSE;
  if (R_UNLIKELY (ctx == NULL)) return FALSE;

  R_LOG_TRACE ("loop %p stop evio "R_EV_IO_FORMAT" %4x - %x",
      evio->loop, R_EV_IO_ARGS (evio), evio->events, node->events);
  datanotify = node->datanotify;
  data = node->data;
  r_ev_iocb_queue_remove (&evio->iocbq, node);

  if (R_EV_IO_IS_ACTIVE (evio) || R_EV_IO_IS_INTERNAL (evio)) {
    REvIOEvents events;

    if ((events = r_ev_io_get_iocbq_events (evio)) == 0) {
      r_queue_remove_link (&evio->loop->active, evio->alnk);
      evio->alnk = NULL;
    }

    evio->dropped |= evio->events & ~events;
    if (evio->events != events)
      r_ev_io_change (evio);
  }

  /* Last: it may stop or start watchers, or drop the last reference. */
  if (datanotify != NULL)
    datanotify (data);

  return TRUE;
}

rboolean
r_ev_io_close (REvIO * evio, REvIOFunc close_cb,
    rpointer data, RDestroyNotify datanotify)
{
  if (R_UNLIKELY (evio == NULL)) return FALSE;
  if (R_UNLIKELY (evio->close_link == NULL &&
        (evio->close_link = r_cblist_alloc (NULL, NULL, NULL)) == NULL))
    return FALSE;

  R_LOG_TRACE ("loop %p evio "R_EV_IO_FORMAT, evio->loop, R_EV_IO_ARGS (evio));

  if (evio->handle != R_IO_HANDLE_INVALID && !R_EV_IO_IS_CLOSED (evio)) {
    r_io_close (evio->handle);
    evio->flags |= R_EV_IO_CLOSED;
  }

  if (R_EV_IO_IS_ACTIVE (evio)) {
    r_queue_remove_link (&evio->loop->active, evio->alnk);
    evio->alnk = NULL;
  }

#if defined (USE_RPOLL)
  /* Remove the entry from the readiness set now, not via the change queue.
   * Leaving a closed fd's entry until a later poll trips on it keeps the freed
   * evio referenced as the entry's user -- a stale-pointer deref in the reactive
   * prune -- and on Windows makes select() fail with WSAENOTSOCK until it is
   * pruned. The run loop snapshots its dispatch list before invoking callbacks,
   * so removing here is safe even from within one. The get_user guard avoids
   * evicting a newer evio that has already taken over a recycled handle. */
  r_ev_io_change_done (evio);
  if (R_EV_IO_IS_ADDED (evio)) {
    if (r_poll_set_get_user (&evio->loop->pollset, evio->handle) == evio)
      r_poll_set_remove (&evio->loop->pollset, evio->handle);
    evio->flags &= ~R_EV_IO_ADDED;
  }
#else
  if (R_EV_IO_IS_ACTIVE (evio) || R_EV_IO_IS_INTERNAL (evio))
    r_ev_io_change (evio);
#endif

  r_ev_loop_add_link_after (evio->loop, &evio->close_link, (RFunc)close_cb,
      data, datanotify, r_ev_io_ref (evio), r_ev_io_unref);

  return TRUE;
}

