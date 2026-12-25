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
#include <rlib/concurrency/rthreadpool.h>

#include <rlib/data/rlist.h>
#include <rlib/os/rsys.h>

#include <rlib/rassert.h>
#include <rlib/rmem.h>
#include <rlib/rstr.h>


struct RThreadPool
{
  RRef ref;
  rchar * prefix;
  RThreadPoolFunc func;
  rpointer data;

  rauint counter, running;

  RMutex mutex;
  RCond cond;
  RThread * waiting_for_thread;
  RSList * threads;   /* all that were started, the last one first; only added to */
};

static void
r_thread_pool_free (RThreadPool * pool)
{
  if (R_LIKELY (pool != NULL)) {
    r_mutex_lock (&pool->mutex);
    r_assert_cmpptr (pool->waiting_for_thread, ==, NULL);
    r_assert_cmpuint (r_atomic_uint_load (&pool->running), ==, 0);
    r_slist_destroy_full (pool->threads, r_thread_unref);
    pool->threads = NULL;
    r_mutex_unlock (&pool->mutex);
    r_mutex_clear (&pool->mutex);
    r_cond_clear (&pool->cond);

    r_free (pool->prefix);
    r_free (pool);
  }
}

RThreadPool *
r_thread_pool_new (const rchar * prefix, RThreadPoolFunc func, rpointer data)
{
  RThreadPool * ret;

  if (R_UNLIKELY (func == NULL)) return NULL;

  if ((ret = r_mem_new0 (RThreadPool)) != NULL) {
    if (R_UNLIKELY (!r_mutex_init (&ret->mutex) || !r_cond_init (&ret->cond))) {
      r_mutex_clear (&ret->mutex);
      r_free (ret);
      return NULL;
    }

    r_ref_init (ret, r_thread_pool_free);
    if (R_UNLIKELY ((ret->prefix = r_strdup (prefix != NULL ? prefix : "rthreadpool")) == NULL)) {
      r_thread_pool_unref (ret);
      return NULL;
    }
    ret->func = func;
    ret->data = data;

    r_atomic_uint_store (&ret->counter, 0);
    r_atomic_uint_store (&ret->running, 0);
  }

  return ret;
}

static rpointer
r_thread_pool_proxy (rpointer data)
{
  RThreadPool * pool = ((rpointer *)data)[0];
  RThread * t = r_thread_current ();
  rpointer ret, spec = ((rpointer *)data)[1];

  r_mutex_lock (&pool->mutex);
  r_assert_cmpptr (pool->waiting_for_thread, ==, t);
  pool->waiting_for_thread = NULL;
  r_cond_signal (&pool->cond);
  r_atomic_uint_fetch_add (&pool->running, 1);
  r_mutex_unlock (&pool->mutex);

  ret = pool->func (pool->data, spec);

  r_mutex_lock (&pool->mutex);
  r_atomic_uint_fetch_sub (&pool->running, 1);
  r_mutex_unlock (&pool->mutex);

  return ret;
}

static RThread *
r_thread_pool_start_thread_internal (RThreadPool * pool,
    const rchar * fullname, const RBitset * affinity, rpointer data)
{
  RThread * ret;
  RSList * link;
  rpointer p[] = { pool, data };

  if (affinity != NULL)
    r_assert_cmpuint (r_bitset_popcount (affinity), >, 0);

  /* Beforehand, as there is no way back once the thread runs. */
  if (R_UNLIKELY ((link = r_slist_alloc0 ()) == NULL))
    return NULL;

  r_mutex_lock (&pool->mutex);
  r_assert_cmpptr (pool->waiting_for_thread, ==, NULL);
  if ((ret = r_thread_new (fullname, r_thread_pool_proxy, p)) != NULL) {
    if (affinity != NULL)
      r_thread_set_affinity (ret, affinity);

    link->data = ret;
    link->next = pool->threads;
    pool->threads = link;
    pool->waiting_for_thread = ret;
    do {
      r_cond_wait (&pool->cond, &pool->mutex);
    } while (pool->waiting_for_thread != NULL);
  } else {
    r_slist_free1 (link);
  }
  r_mutex_unlock (&pool->mutex);
  return ret;
}

rboolean
r_thread_pool_start_thread (RThreadPool * pool, const rchar * name,
    const RBitset * affinity, rpointer data)
{
  RThread * t;
  rchar * fullname;
  rchar tmp[16];
  ruint n;

  if (R_UNLIKELY (pool == NULL)) return FALSE;

  n = r_atomic_uint_fetch_add (&pool->counter, 1);
  if (name == NULL) {
    r_snprintf (tmp, sizeof (tmp), "%u", n);
    name = tmp;
  }

  fullname = r_strprintf ("%s-%s", pool->prefix, name);
  t = r_thread_pool_start_thread_internal (pool, fullname, affinity, data);
  r_free (fullname);

  return t != NULL;
}

rboolean
r_thread_pool_start_thread_on_cpu (RThreadPool * pool, rsize cpuidx, rpointer data)
{
  RThread * t;
  rchar * fullname;
  RBitset * cpuset;

  if (R_UNLIKELY (pool == NULL)) return FALSE;

  if (R_UNLIKELY (!r_bitset_init_stack (cpuset, cpuidx + 1) ||
        !r_bitset_set_bit (cpuset, cpuidx, TRUE)))
    return FALSE;

  r_atomic_uint_fetch_add (&pool->counter, 1);

  fullname = r_strprintf ("%s-idx-%"RSIZE_FMT, pool->prefix, cpuidx);
  t = r_thread_pool_start_thread_internal (pool, fullname, cpuset, data);
  r_free (fullname);

  return t != NULL;
}

rboolean
r_thread_pool_start_thread_on_cpuset (RThreadPool * pool,
    const RBitset * cpuset, rpointer data)
{
  RThread * t;
  rchar * fullname, * setstr;

  if (R_UNLIKELY (pool == NULL)) return FALSE;

  if (cpuset == NULL) {
    RBitset * cpuset_allowed;
    if (R_UNLIKELY (!r_bitset_init_stack (cpuset_allowed, r_sys_cpu_max_count ())))
      return FALSE;
    if (!r_sys_cpuset_allowed (cpuset_allowed))
      return FALSE;
    cpuset = cpuset_allowed;
  }

  if (R_UNLIKELY (r_bitset_popcount (cpuset) == 0)) return FALSE;

  r_atomic_uint_fetch_add (&pool->counter, 1);
  setstr = r_bitset_to_human_readable (cpuset);
  fullname = setstr != NULL ? r_strprintf ("%s-set-%s", pool->prefix, setstr) : NULL;
  r_free (setstr);
  t = r_thread_pool_start_thread_internal (pool, fullname, cpuset, data);
  r_free (fullname);

  return t != NULL;
}

static void
r_thread_pool_start_thread_on_cpu_swapped (rsize cpu, rpointer data)
{
  rpointer * p = data;
  if (R_UNLIKELY (!r_thread_pool_start_thread_on_cpu ((RThreadPool *)p[0], cpu, p[1])))
    *(rboolean *)p[2] = FALSE;
}

rboolean
r_thread_pool_start_thread_on_each_cpu (RThreadPool * pool,
    const RBitset * cpuset, rpointer data)
{
  rboolean ret = TRUE;
  rpointer p[] = { pool, data, &ret };

  if (R_UNLIKELY (pool == NULL)) return FALSE;

  if (cpuset != NULL) {
    r_bitset_foreach (cpuset, TRUE, r_thread_pool_start_thread_on_cpu_swapped, p);
  } else {
    RBitset * bitset;
    if (R_UNLIKELY (!r_bitset_init_stack (bitset, r_sys_cpu_max_count ())))
      return FALSE;
    if (!r_sys_cpuset_allowed (bitset))
      return FALSE;
    r_bitset_foreach (bitset, TRUE, r_thread_pool_start_thread_on_cpu_swapped, p);
  }

  return ret;
}

void
r_thread_pool_join (RThreadPool * pool)
{
  RSList * it;

  /* Those started from here on come in front, so what follows stays as it is. */
  r_mutex_lock (&pool->mutex);
  it = pool->threads;
  r_mutex_unlock (&pool->mutex);

  for (; it != NULL; it = it->next)
    r_thread_join (it->data);
}

ruint
r_thread_pool_running_threads (RThreadPool * pool)
{
  return r_atomic_uint_load (&pool->running);
}

