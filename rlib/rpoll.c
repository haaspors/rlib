/* RLIB - Convenience library for useful things
 * Copyright (C) 2018 Haakon Sporsheim <haakon.sporsheim@gmail.com>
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
#include <rlib/rpoll.h>

#include <rlib/rassert.h>
#include <rlib/rlog.h>
#include <rlib/rmem.h>
#include <rlib/rtime.h>
#include <rlib/concurrency/rthreads.h>

#ifdef HAVE_POLL_H
#include <poll.h>
#endif
#ifdef HAVE_SYS_SELECT_H
#include <sys/select.h>
#endif
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#if defined (HAVE_WINDOWS_H)
#include <winsock2.h>
#include <windows.h>
#endif
#include <errno.h>

#define R_LOG_CAT_DEFAULT &rlib_logcat

#define R_POLL_SET_MIN_INCREASE     64

#if defined (HAVE_PPOLL)
int
r_poll (RPoll * handles, ruint count, RClockTime timeout)
{
  int ret;
  struct timespec ts, * pts;

  if (timeout != R_CLOCK_TIME_INFINITE) {
    R_TIME_TO_TIMESPEC (timeout, ts);
    pts = &ts;
  } else {
    pts = NULL;
  }

  do {
    ret = ppoll ((struct pollfd *)handles, count, pts, NULL);
  } while (ret < 0 && errno == EINTR);

  return ret;
}
#elif defined (HAVE_POLL)
int
r_poll (RPoll * handles, ruint count, RClockTime timeout)
{
  int ret, t;

  if (timeout == R_CLOCK_TIME_INFINITE) {
    t = -1;
  } else if (timeout != 0) {
    t = (int) MIN (R_TIME_AS_MSECONDS (timeout), RINT_MAX - 1) + 1;
  } else {
    t = 0;
  }

  do {
    ret = poll ((struct pollfd *)handles, count, t);
  } while (ret < 0 && errno == EINTR);

  return ret;
}
#elif defined (R_OS_WIN32)
/* winsock select() operates on SOCKETs only: its fd_set is an array of SOCKET
 * handles and select() ignores the nfds argument. Every entry here is therefore
 * a socket -- including the loop wakeup, which is a loopback socketpair (see
 * revwakeup.c) rather than an event handle, precisely so it can sit in the read
 * set. A peer close shows up as readable (recv then returns 0), level-triggered,
 * exactly as on the poll()/select() backends above; a failed connect or socket
 * error shows up in the except set. The header's fd_set is capped at FD_SETSIZE
 * (64), so build our own sized to the entry count. */
typedef struct {
  u_int  fd_count;
  SOCKET fd_array[1];   /* over-allocated to hold fd_count sockets */
} RWinFdSet;

#define R_WIN_FD_SET_SIZE(count)  (offsetof (RWinFdSet, fd_array) + (rsize) (count) * sizeof (SOCKET))
#define R_WIN_POLL_FEW            64u

/* Sets that take no memory, for few sockets. */
typedef union {
  RWinFdSet set;
  ruint8 mem[R_WIN_FD_SET_SIZE (R_WIN_POLL_FEW)];
} RWinFewFdSet;

static rboolean
r_win_fd_isset (SOCKET s, const RWinFdSet * set)
{
  u_int i;
  for (i = 0; i < set->fd_count; i++) {
    if (set->fd_array[i] == s)
      return TRUE;
  }
  return FALSE;
}

static int
r_win_select (RPoll * handles, ruint count, RClockTime timeout,
    RWinFdSet * rset, RWinFdSet * wset, RWinFdSet * xset)
{
  struct timeval tv, * ptv;
  ruint i;
  int ret, nready = 0;

  rset->fd_count = wset->fd_count = xset->fd_count = 0;

  for (i = 0; i < count; i++) {
    SOCKET s = (SOCKET) (ruintptr) handles[i].handle;
    if (handles[i].events & R_IO_IN)
      rset->fd_array[rset->fd_count++] = s;
    if (handles[i].events & R_IO_OUT)
      wset->fd_array[wset->fd_count++] = s;
    /* Always watch the except set: Windows reports a failed connect / socket
     * error there, not as readable or writable. */
    xset->fd_array[xset->fd_count++] = s;
  }

  if (timeout == R_CLOCK_TIME_INFINITE) {
    ptv = NULL;
  } else {
    R_TIME_TO_TIMEVAL (timeout, tv);
    ptv = &tv;
  }

  /* nfds is ignored on Windows; the fd_count fields drive the call. */
  ret = select (0, (fd_set *) rset, (fd_set *) wset, (fd_set *) xset, ptv);

  if (ret == SOCKET_ERROR && WSAGetLastError () == WSAENOTSOCK) {
    /* select() fails atomically if any descriptor is not a socket -- which
     * happens whenever a socket was closed but its entry is not pruned from the
     * set yet. Don't fail the whole wait (the loop would never make progress
     * and never prune it): probe each entry and report the dead ones as errors
     * so the owner tears them down; the rest re-poll on the next call. */
    for (i = 0; i < count; i++) {
      int sotype, solen = (int) sizeof (sotype);
      if (getsockopt ((SOCKET) (ruintptr) handles[i].handle, SOL_SOCKET,
            SO_TYPE, (char *)&sotype, &solen) == SOCKET_ERROR) {
        handles[i].revents = R_IO_ERR;
        nready++;
      }
    }
  } else if (ret > 0) {
    for (i = 0; i < count; i++) {
      SOCKET s = (SOCKET) (ruintptr) handles[i].handle;
      rushort rev = 0;

      if ((handles[i].events & R_IO_IN) && r_win_fd_isset (s, rset))
        rev |= R_IO_IN;
      if ((handles[i].events & R_IO_OUT) && r_win_fd_isset (s, wset))
        rev |= R_IO_OUT;
      if (r_win_fd_isset (s, xset))
        rev |= R_IO_ERR;

      if (rev != 0) {
        handles[i].revents = rev;
        nready++;
      }
    }
  }

  /* A genuine error with no dead entry to report stays an error. */
  return (ret == SOCKET_ERROR && nready == 0) ? -1 : nready;
}

int
r_poll (RPoll * handles, ruint count, RClockTime timeout)
{
  RWinFewFdSet few[3];
  RWinFdSet * rset, * wset = NULL, * xset = NULL;
  RClockTime nap;
  rsize setsz;
  ruint i;
  int ret, nready = 0;

  for (i = 0; i < count; i++)
    handles[i].revents = 0;

  /* select() rejects a call with no descriptors; just honour the timeout. */
  if (R_UNLIKELY (count == 0)) {
    if (timeout != 0 && timeout != R_CLOCK_TIME_INFINITE)
      Sleep ((DWORD) MIN (R_TIME_AS_MSECONDS (timeout), INFINITE - 1));
    return 0;
  }

  if (count <= R_WIN_POLL_FEW)
    return r_win_select (handles, count, timeout, &few[0].set, &few[1].set, &few[2].set);

  setsz = R_WIN_FD_SET_SIZE (count);
  if (R_LIKELY ((rset = r_malloc (setsz)) != NULL && (wset = r_malloc (setsz)) != NULL &&
        (xset = r_malloc (setsz)) != NULL)) {
    ret = r_win_select (handles, count, timeout, rset, wset, xset);
    r_free (rset); r_free (wset); r_free (xset);
    return ret;
  }
  r_free (rset); r_free (wset);

  /* Without memory for all of them, look at a few at a time until one is ready. */
  for (;;) {
    for (i = 0; i < count; i += R_WIN_POLL_FEW) {
      if ((ret = r_win_select (handles + i, MIN (count - i, R_WIN_POLL_FEW), 0,
              &few[0].set, &few[1].set, &few[2].set)) < 0)
        return nready > 0 ? nready : -1;
      nready += ret;
    }
    if (nready > 0 || timeout == 0)
      return nready;

    nap = MIN (timeout, 10 * R_MSECOND);
    Sleep ((DWORD) MAX (R_TIME_AS_MSECONDS (nap), 1));
    if (timeout != R_CLOCK_TIME_INFINITE)
      timeout -= nap;
  }
}
#elif defined (HAVE_SELECT)
static inline int
r_select (int nfds, fd_set * r, fd_set * w, fd_set * e, struct timeval * t)
{
  int ret;

  do {
    ret = select (nfds, r, w, e, t);
  } while (ret < 0 && errno == EINTR);

  return ret;
}

int
r_poll (RPoll * handles, ruint count, RClockTime timeout)
{
  ruint i;
  fd_set rset, wset, xset;
  struct timeval tv, * ptv;
  int ret, maxfd = 0;

  FD_ZERO (&rset);
  FD_ZERO (&wset);
  FD_ZERO (&xset);

  for (i = 0; i < count; i++) {
    if (handles[i].handle >= 0) {
      if (handles[i].events & R_IO_IN)
        FD_SET (handles[i].handle, &rset);
      if (handles[i].events & R_IO_OUT)
        FD_SET (handles[i].handle, &wset);
      if (handles[i].events & R_IO_PRI)
        FD_SET (handles[i].handle, &xset);
      if (handles[i].handle > maxfd && (handles[i].events & (R_IO_IN|R_IO_OUT|R_IO_PRI)))
        maxfd = handles[i].handle;
    }
  }

  if (timeout != R_CLOCK_TIME_INFINITE) {
    R_TIME_TO_TIMEVAL (timeout, tv);
    ptv = &tv;
  } else {
    ptv = NULL;
  }

  if ((ret = r_select (maxfd + 1, &rset, &wset, &xset, ptv)) > 0) {
    for (i = 0; i < count; i++) {
      handles[i].revents = 0;
      if (handles[i].handle >= 0) {
        if (FD_ISSET (handles[i].handle, &rset))
          handles[i].revents |= R_IO_IN;
        if (FD_ISSET (handles[i].handle, &wset))
          handles[i].revents |= R_IO_OUT;
        if (FD_ISSET (handles[i].handle, &xset))
          handles[i].revents |= R_IO_PRI;
      }
    }
  }

  return ret;
}
#else
#error Need either 'poll' or 'select'
#endif

/* A poll set is owned by a single thread (the loop that drives it); every
 * mutation must come from that thread. In debug builds, latch the first
 * mutator's thread and assert the rest match -- this catches accidental
 * cross-thread (or re-entrant) use, which would silently corrupt the set, with
 * zero cost in release builds. */
#ifndef NDEBUG
static void
r_poll_set_check_owner (RPollSet * ps)
{
  rpointer cur = (rpointer) r_thread_current ();
  if (ps->owner == NULL) {
    R_LOG_DEBUG ("RPollSet %p owner latched to thread %p", ps, cur);
    ps->owner = cur;
  } else {
    r_assert (ps->owner == cur);
  }
}
#define R_POLL_SET_CHECK_OWNER(ps)  r_poll_set_check_owner (ps)
#else
#define R_POLL_SET_CHECK_OWNER(ps)  R_STMT_START { } R_STMT_END
#endif

rboolean
r_poll_set_init (RPollSet * ps, ruint alloc)
{
  ps->handle_user = r_hash_table_new (NULL, NULL);
  ps->handle_idx = r_hash_table_new (NULL, NULL);
  ps->count = 0;
  ps->alloc = MAX (alloc, R_POLL_SET_MIN_INCREASE);
  ps->handles = r_mem_new0_n (RPoll, ps->alloc);
  ps->owner = NULL;

  if (R_UNLIKELY (ps->handle_user == NULL || ps->handle_idx == NULL ||
        ps->handles == NULL)) {
    r_poll_set_clear (ps);
    return FALSE;
  }

  return TRUE;
}

void
r_poll_set_clear (RPollSet * ps)
{
  r_free (ps->handles);
  if (ps->handle_idx != NULL)
    r_hash_table_unref (ps->handle_idx);
  if (ps->handle_user != NULL)
    r_hash_table_unref (ps->handle_user);

  r_memclear (ps, sizeof (RPollSet));
}

int
r_poll_set_find (RPollSet * ps, RIOHandle handle)
{
  rpointer val;

  if (ps != NULL && r_hash_table_lookup_full (ps->handle_idx,
        RIO_HANDLE_TO_POINTER (handle), NULL, &val) == R_HASH_TABLE_OK)
    return RPOINTER_TO_UINT (val);

  return RUINT_MAX;
}

rpointer
r_poll_set_get_user (RPollSet * ps, RIOHandle handle)
{
  if (R_UNLIKELY (ps == NULL)) return NULL;

  return r_hash_table_lookup (ps->handle_user, RIO_HANDLE_TO_POINTER (handle));
}

/* Only fails for a handle that isn't in the set. */
static rboolean
r_poll_set_update (RPollSet * ps, ruint idx, RIOHandle handle, rushort events, rpointer user)
{
  if (R_UNLIKELY (R_HASH_TABLE_IS_ERROR (r_hash_table_insert (ps->handle_user,
              RIO_HANDLE_TO_POINTER (handle), user))))
    return FALSE;
  if (R_UNLIKELY (R_HASH_TABLE_IS_ERROR (r_hash_table_insert (ps->handle_idx,
              RIO_HANDLE_TO_POINTER (handle), RUINT_TO_POINTER (idx))))) {
    r_hash_table_remove (ps->handle_user, RIO_HANDLE_TO_POINTER (handle));
    return FALSE;
  }

  ps->handles[idx].handle = handle;
  ps->handles[idx].events = events;
  ps->handles[idx].revents = 0;
  return TRUE;
}

int
r_poll_set_add (RPollSet * ps, RIOHandle handle, rushort events, rpointer user)
{
  ruint idx;

  if (R_UNLIKELY (ps == NULL)) return -1;
  if (R_UNLIKELY (handle == R_IO_HANDLE_INVALID)) return -1;
  R_POLL_SET_CHECK_OWNER (ps);

  /* One slot per handle. If this handle is already present -- e.g. a closed fd
   * whose entry has not been pruned yet, and whose value the OS recycled into a
   * new socket -- update that slot in place. Appending a second slot for the
   * same handle leaves an orphan that remove-by-handle can never reach (it only
   * unmaps the one the index points at), and select() then spins on the dead
   * duplicate (WSAENOTSOCK). */
  {
    int existing = r_poll_set_find (ps, handle);
    if (existing >= 0) {
      r_poll_set_update (ps, (ruint) existing, handle, events, user);
      return existing;
    }
  }

  if (ps->count >= ps->alloc) {
    ruint nalloc = ps->alloc;
    RPoll * nhandles;
    do {
      nalloc += R_POLL_SET_MIN_INCREASE;
    } while (ps->count >= nalloc);
    /* realloc into a temporary so a failure leaves the set intact (the old
     * buffer is still valid) rather than nulling ps->handles. */
    if (R_UNLIKELY ((nhandles = r_realloc (ps->handles,
              sizeof (RPoll) * nalloc)) == NULL))
      return -1;
    ps->handles = nhandles;
    ps->alloc = nalloc;
  }

  idx = ps->count;
  if (R_UNLIKELY (!r_poll_set_update (ps, idx, handle, events, user)))
    return -1;
  ps->count++;
  return (int)idx;
}

static rboolean
r_poll_set_remove_idx (RPollSet * ps, int idx)
{
  ruint last;

  if (R_UNLIKELY (idx < 0)) return FALSE;
  if (R_UNLIKELY ((ruint)idx >= ps->count)) return FALSE;

  /* Drop the removed handle's two mappings. */
  r_hash_table_remove (ps->handle_user,
      RIO_HANDLE_TO_POINTER (ps->handles[idx].handle));
  r_hash_table_remove (ps->handle_idx,
      RIO_HANDLE_TO_POINTER (ps->handles[idx].handle));

  /* Swap the last live entry into the vacated slot. Its handle->user mapping is
   * unchanged -- only its index moves -- so repoint handle_idx alone. Looking
   * the user up again and bailing on a miss was the bug: it returned with the
   * removed handle still in a live slot, stranding a dead fd that select() then
   * spins on. Finally clear the now-dead tail slot so no duplicate handle
   * lingers past count for a later find or compaction to trip on. */
  last = --ps->count;
  if ((ruint)idx < last) {
    ps->handles[idx] = ps->handles[last];
    r_hash_table_insert (ps->handle_idx,
        RIO_HANDLE_TO_POINTER (ps->handles[idx].handle),
        RUINT_TO_POINTER ((ruint)idx));
  }
  ps->handles[last].handle = R_IO_HANDLE_INVALID;
  ps->handles[last].events = 0;
  ps->handles[last].revents = 0;

  return TRUE;
}

rboolean
r_poll_set_remove (RPollSet * ps, RIOHandle handle)
{
  if (R_UNLIKELY (ps == NULL)) return FALSE;
  R_POLL_SET_CHECK_OWNER (ps);
  return r_poll_set_remove_idx (ps, r_poll_set_find (ps, handle));
}

rboolean
r_poll_set_modify (RPollSet * ps, RIOHandle handle, rushort events)
{
  int idx;

  if (R_UNLIKELY (ps == NULL)) return FALSE;
  R_POLL_SET_CHECK_OWNER (ps);
  if ((idx = r_poll_set_find (ps, handle)) < 0)
    return FALSE;

  ps->handles[idx].events = events;
  return TRUE;
}

