/* RLIB - Convenience library for useful things
 * Copyright (C) 2016 Haakon Sporsheim <haakon.sporsheim@gmail.com>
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
#ifndef __R_EV_PRIV_H__
#define __R_EV_PRIV_H__

#if !defined(RLIB_COMPILATION)
#error "rev-private.h should only be used internally in rlib!"
#endif

#include <rlib/ev/revio.h>
#include <rlib/ev/revloop.h>
#include <rlib/ev/revtcp.h>
#include <rlib/ev/revwakeup.h>

#include <rlib/data/rlist.h>
#include <rlib/data/rqueue.h>
#include <rlib/os/rsys.h>

#include <rlib/rclock.h>
#include <rlib/rlog.h>

R_BEGIN_DECLS

R_API_HIDDEN R_LOG_CATEGORY_DEFINE_EXTERN (revlogcat);

#define R_EV_LOOP_MAX_EVENTS              1024
#define R_EV_LOOP_DEFAULT_TASK_THREADS    r_sys_cpu_physical_count ()

/* A loop that never becomes the default one. */
R_API_HIDDEN REvLoop * r_ev_loop_new_private (RClock * clock, RTaskQueue * tq) R_ATTR_MALLOC;

/* Calls back after the I/O of this iteration, even when there is no memory left by then, as
 * the link comes from r_cblist_alloc beforehand. Takes the link and sets it to NULL. */
R_API_HIDDEN void r_ev_loop_add_link_after (REvLoop * loop, RCBList ** link, RFunc func,
    rpointer data, RDestroyNotify datanotify, rpointer user, RDestroyNotify usernotify);

/* Has @entry, from r_clock_entry_new, call back in a while. */
R_API_HIDDEN void r_ev_loop_add_entry_later (REvLoop * loop, RClockEntry * entry,
    RClockTimeDiff delay);

/* Tasks with a done that it hasn't got to yet. */
R_API_HIDDEN ruint r_ev_loop_task_count (REvLoop * loop);

/* From r_ev_loop_stop on. The round that the loop finishes can't watch another socket. */
R_API_HIDDEN rboolean r_ev_loop_is_stopping (const REvLoop * loop);
/* A loop that was stopped finishes what it has, but takes nothing more. */
R_API_HIDDEN rboolean r_ev_loop_has_ended (const REvLoop * loop);

/* For who has something under way that a loop which ends won't finish. @func is called once,
 * when what was sent has gone out, and can still close sockets. All of it is up to the owner,
 * who removes it before it is freed. */
typedef struct {
  RList lnk;
  void (*func) (rpointer data);
  rpointer data;
} REvLoopEnd;

R_API_HIDDEN void r_ev_loop_add_end (REvLoop * loop, REvLoopEnd * end,
    void (*func) (rpointer data), rpointer data);
R_API_HIDDEN void r_ev_loop_remove_end (REvLoop * loop, REvLoopEnd * end);

/* I/O readiness event bits (reactor backends: epoll / kqueue / rpoll). */
typedef enum {
  R_EV_IO_READABLE    = (1 << 0), /* Handle is readable. */
  /*R_EV_IO_PRI         = (1 << 1),*/
  R_EV_IO_WRITABLE    = (1 << 2), /* Handle is writable. */
  R_EV_IO_ERROR       = (1 << 3), /* Error condition on the handle. */
  R_EV_IO_HANGUP      = (1 << 4), /* Peer hung up / handle closed. */
} REvIOEvent;
/* Bitwise-OR of REvIOEvent values. */
typedef ruint REvIOEvents;
/* Readiness callback; events is the set that fired. */
typedef void (*REvIOCB) (rpointer data, REvIOEvents events, REvIO * evio);

typedef enum {
  R_EV_IO_FLAGS_NONE  = 0,
  R_EV_IO_ADDED       = (1 << 0),
  R_EV_IO_INTERNAL    = (1 << 1),
  R_EV_IO_CLOSED      = (1 << 2),
  R_EV_IO_CHANGING    = (1 << 3),
} REvIOFlag;
typedef ruint32 REvIOFlags;

typedef struct REvIOCBNode REvIOCBNode;
struct REvIOCBNode {
  REvIOCBNode * next;
  REvIOCBNode * prev;
  REvIOCB cb;
  rpointer data;
  RDestroyNotify datanotify;
  REvIOEvents events;
};

typedef struct {
  REvIOCBNode * head;
  REvIOCBNode * tail;
  rsize size;
  ruint dispatching;  /* nodes removed meanwhile stay linked, without a cb */
} REvIOCBQueue;

static inline REvIOCBNode * r_ev_iocb_queue_push (REvIOCBQueue * q,
    REvIOCB cb, rpointer data, RDestroyNotify datanotify, REvIOEvents events)
{
  REvIOCBNode * n;

  if (R_UNLIKELY ((n = r_mem_new (REvIOCBNode)) == NULL))
    return NULL;
  n->cb = cb;
  n->data = data;
  n->datanotify = datanotify;
  n->events = events;
  n->next = NULL;
  n->prev = q->tail;
  if (q->tail != NULL)
    q->tail->next = n;
  else
    q->head = n;
  q->tail = n;
  q->size++;
  return n;
}

static inline void r_ev_iocb_queue_unlink (REvIOCBQueue * q, REvIOCBNode * n)
{
  if (n->prev != NULL)
    n->prev->next = n->next;
  else
    q->head = n->next;
  if (n->next != NULL)
    n->next->prev = n->prev;
  else
    q->tail = n->prev;
  r_free (n);
}

/* Leaves the node's datanotify to the caller. */
static inline void r_ev_iocb_queue_remove (REvIOCBQueue * q, REvIOCBNode * n)
{
  q->size--;
  if (q->dispatching > 0) {
    n->cb = NULL;
    n->datanotify = NULL;
    n->events = 0;
  } else {
    r_ev_iocb_queue_unlink (q, n);
  }
}

static inline void r_ev_iocb_queue_clear (REvIOCBQueue * q)
{
  REvIOCBNode * n;
  while ((n = q->head) != NULL) {
    q->head = n->next;
    if (n->datanotify != NULL)
      n->datanotify (n->data);
    r_free (n);
  }
  q->tail = NULL;
  q->size = 0;
}

struct REvIO {
  RRef ref;

  REvLoop * loop;
  RList * alnk; /* If NULL -> inactive, else -> link in REvLoop::active queue */
  RList chglnk; /* When changing -> link in REvLoop::chg queue */
  RList heldlnk; /* With data -> link in REvLoop::held queue */
  ruint holds;
  void (*loop_ended) (REvIO * evio); /* Lets go of what it was held for */

  RIOHandle handle;
  REvIOEvents events;
  REvIOEvents dropped; /* kqueue: unwatched since the last applied change */
  REvIOFlags flags;
  REvIOCBQueue iocbq;
  RCBList * close_link; /* If not NULL -> closing can't fail */

  rpointer user;
  RDestroyNotify usernotify;
};

#define R_EV_IO_FORMAT        "%p [%"R_IO_HANDLE_FMT"]"
#define R_EV_IO_ARGS(evio)    evio, (evio != NULL ? ((REvIO *)evio)->handle : R_IO_HANDLE_INVALID)

#define R_EV_IO_IS_INTERNAL(evio)   (evio->flags & R_EV_IO_INTERNAL)
#define R_EV_IO_IS_CLOSED(evio)     (evio->flags & R_EV_IO_CLOSED)
#define R_EV_IO_IS_ADDED(evio)      (evio->flags & R_EV_IO_ADDED)
#define R_EV_IO_IS_ACTIVE(evio)     ((evio->alnk) != NULL)
#define R_EV_IO_IS_CHANGING(evio)   (evio->flags & R_EV_IO_CHANGING)

R_API_HIDDEN void r_ev_io_init (REvIO * evio, REvLoop * loop, RIOHandle handle,
    RDestroyNotify notify);
R_API_HIDDEN void r_ev_io_clear (REvIO * evio);
R_API_HIDDEN rboolean r_ev_io_validate_taskgroup (REvIO * evio, ruint taskgroup);

/* Around the time that @evio has a reference to itself, or that what it is to send may have one,
 * and only some event lets go of it. A loop that ends has no more of those, and calls loop_ended
 * for it instead. */
R_API_HIDDEN void r_ev_io_hold (REvIO * evio);
R_API_HIDDEN void r_ev_io_release (REvIO * evio);

/* Low-level readiness watcher API -- internal: applications use r_evtcp /
 * r_evudp. Readiness has no equivalent on a completion (IOCP) backend. */
R_API_HIDDEN REvIO * r_ev_io_new (REvLoop * loop, RIOHandle handle);
#define r_ev_io_ref r_ref_ref
#define r_ev_io_unref r_ref_unref
R_API_HIDDEN void r_ev_io_set_user (REvIO * evio, rpointer user, RDestroyNotify notify);
R_API_HIDDEN rpointer r_ev_io_get_user (REvIO * evio) R_ATTR_WARN_UNUSED_RESULT;
R_API_HIDDEN rpointer r_ev_io_start (REvIO * evio, REvIOEvents events, REvIOCB io_cb,
    rpointer data, RDestroyNotify datanotify) R_ATTR_WARN_UNUSED_RESULT;
/* Why r_ev_io_start failed with arguments that are right. */
R_API_HIDDEN RSocketStatus r_ev_io_start_error (const REvIO * evio);
R_API_HIDDEN rboolean r_ev_io_stop (REvIO * evio, rpointer ctx);
/* Does nothing when it returns FALSE, for lack of memory. */
R_API_HIDDEN rboolean r_ev_io_close (REvIO * evio, REvIOFunc close_cb,
    rpointer data, RDestroyNotify datanotify);

/* TRUE if something has come that the receive callback hasn't had yet: data, the end
 * of the stream or an error. */
R_API_HIDDEN rboolean r_ev_tcp_has_input (REvTCP * evtcp);
/* How many bytes the peer has got so far. The system can hold megabytes that it hasn't,
 * and those count where it doesn't tell (Windows). */
R_API_HIDDEN ruint64 r_ev_tcp_get_taken (REvTCP * evtcp);
/* How many bytes wait here for the system to take them. */
R_API_HIDDEN ruint64 r_ev_tcp_get_queued (const REvTCP * evtcp);
/* Shut down the write side, which what the peer has got is counted without. */
R_API_HIDDEN void r_ev_tcp_send_end (REvTCP * evtcp);
/* TRUE if the system says that there is something the peer hasn't got. */
R_API_HIDDEN rboolean r_ev_tcp_has_rest (const REvTCP * evtcp);
/* Write @buf at once, for when the loop may never run again. What a full socket doesn't take
 * is lost. So is all of it if something that was sent before is still queued, as the peer
 * can't make sense of the one without the other. */
R_API_HIDDEN void r_ev_tcp_send_now (REvTCP * evtcp, RBuffer * buf);

/* A callback may stop any watcher on @evio, start new ones, or drop the last
 * reference. Stopped ones are kept until the outermost dispatch is done, and
 * new ones wait for the next event. */
static inline void
r_ev_io_invoke_iocb (REvIO * evio, REvIOEvents events)
{
  REvIOCBQueue * q = &evio->iocbq;
  REvIOCBNode * it, * next, * last;

  if ((last = q->tail) == NULL)
    return;

  r_ev_io_ref (evio);
  q->dispatching++;
  for (it = q->head; it != NULL; it = (it != last) ? it->next : NULL) {
    if (it->cb != NULL)
      it->cb (it->data, events, evio);
  }
  if (--q->dispatching == 0) {
    for (it = q->head; it != NULL; it = next) {
      next = it->next;
      if (it->cb == NULL)
        r_ev_iocb_queue_unlink (q, it);
    }
  }
  r_ev_io_unref (evio);
}

struct REvWakeup {
  REvIO evio;
  RIOHandle close_handle;
  RIOHandle signal_handle;
};

R_API_HIDDEN void r_ev_wakeup_init (REvWakeup * wakeup, REvLoop * loop, RDestroyNotify notify);
R_API_HIDDEN void r_ev_wakeup_clear (REvWakeup * wakeup);
R_API_HIDDEN void r_ev_wakeup_read (REvWakeup * wakeup);

R_END_DECLS

#endif /* __R_EV_PRIV_H__ */

