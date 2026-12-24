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

#include "config.h"
#include "rtimeoutcblist-private.h"

#include <rlib/rmem.h>

static void
r_to_cb_free (RToCB * cb)
{
  r_to_cb_deinit (cb);
  r_free (cb);
}

static RToCB *
r_to_cb_alloc (RClockTime ts, RFunc cb,
    rpointer data, RDestroyNotify datanotify, rpointer user, RDestroyNotify usernotify)
{
  RToCB * ret;
  if ((ret = r_mem_new (RToCB)) != NULL) {
    r_ref_init (ret, r_to_cb_free);
    r_to_cb_init (ret, ts, cb, data, datanotify, user, usernotify);
  }
  return ret;
}

/* Callbacks and notifies may change the list, so an entry always leaves it first.
 * The reference of the list goes to the caller. */
static void
r_timeout_cblist_unlink (RTimeoutCBList * lst, RToCB * cb)
{
  if (cb->prev != NULL)
    cb->prev->next = cb->next;
  else
    lst->head = cb->next;
  if (cb->next != NULL)
    cb->next->prev = cb->prev;
  else
    lst->tail = cb->prev;

  cb->next = cb->prev = NULL;
  cb->lst = NULL;
  lst->size--;
}

void
r_timeout_cblist_clear (RTimeoutCBList * lst)
{
  RToCB * cur;

  while ((cur = lst->head) != NULL) {
    r_timeout_cblist_unlink (lst, cur);
    r_to_cb_unref (cur);
  }
}

rboolean
r_timeout_cblist_insert (RTimeoutCBList * lst,
    RToCB ** out, RClockTime ts, RFunc cb,
    rpointer data, RDestroyNotify datanotify, rpointer user, RDestroyNotify usernotify)
{
  RToCB * tocb;

  if ((tocb = r_to_cb_alloc (ts, cb, data, datanotify, user, usernotify)) != NULL) {
    r_timeout_cblist_internal_insert (lst, tocb);
    if (out != NULL)
      *out = r_to_cb_ref (tocb);
    return TRUE;
  }

  if (out != NULL)
    *out = NULL;
  return FALSE;
}

rboolean
r_timeout_cblist_cancel (RTimeoutCBList * lst, RToCB * cb)
{
  if (R_UNLIKELY (cb == NULL)) return FALSE;
  if (R_UNLIKELY (cb->lst != lst)) return FALSE;

  r_timeout_cblist_unlink (lst, cb);
  r_to_cb_unref (cb);
  return TRUE;
}

RClockTime
r_timeout_cblist_first_timeout (RTimeoutCBList * lst)
{
  return (lst->head != NULL) ? lst->head->ts : R_CLOCK_TIME_NONE;
}

rsize
r_timeout_cblist_update (RTimeoutCBList * lst, RClockTime ts)
{
  RToCB * cur;
  rsize ret = 0;

  while ((cur = lst->head) != NULL && cur->ts <= ts) {
    r_timeout_cblist_unlink (lst, cur);
    if (R_LIKELY (cur->cb != NULL))
      cur->cb (cur->data, cur->user);
    r_to_cb_unref (cur);
    ret++;
  }

  return ret;
}

