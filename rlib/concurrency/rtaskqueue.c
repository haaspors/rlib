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
#include "rtaskqueue-private.h"

#include <rlib/data/rlist.h>
#include <rlib/data/rqueue.h>

#include <rlib/os/rsys.h>

#include <rlib/concurrency/ratomic.h>
#include <rlib/rassert.h>
#include <rlib/rlog.h>
#include <rlib/concurrency/rthreadpool.h>

R_LOG_CATEGORY_DEFINE_STATIC (tqcat, "taskqueue", "RLib TaskQueue",
    R_CLR_BG_BLUE);
#define R_LOG_CAT_DEFAULT &tqcat

static RTss  g__r_task_queue_tss = R_TSS_INIT (NULL);

typedef enum {
  R_TASK_NONE     = 0x00,
  R_TASK_ADDING   = 0x01,
  R_TASK_QUEUED   = 0x02,
  R_TASK_RUNNING  = 0x03,
  R_TASK_DONE     = 0xf0,
  R_TASK_CANCELED = 0xf1,
} RTaskState;

struct RTask {
  RRef ref;
  rauint state;

  RTaskQueue * queue;
  ruint group;
  RTaskFunc func, skip;
  rpointer data;
  RDestroyNotify datanotify;

  RSList * dep;
  rboolean awaited;     /* others depend on it; see wait_mutex */
};

typedef struct {
  RQueue *  q;
  ruint     threads;
  rboolean  running;
  RCond     cond;
  RMutex    mutex;
} RTQCtx;

struct RTaskQueue {
  RRef ref;
  rauint users;     /* of the memory: the queue until it is freed, and each of its tasks */

  RThreadPool * pool;
  RDestroyNotify stop;

  RCond   wait_cond;
  RMutex  wait_mutex;

  ruint ctxcount;
  RTQCtx * ctx;
};


void
r_task_queue_init (void)
{
  r_log_category_register (&tqcat);
}


static rpointer r_task_queue_loop (rpointer data, rpointer spec);

/* Any group may have a task at its head that depends on one that has finished. */
static void
r_task_queue_wake_groups (RTaskQueue * queue)
{
  ruint i;

  for (i = 0; i < queue->ctxcount; i++) {
    r_mutex_lock (&queue->ctx[i].mutex);
    r_cond_broadcast (&queue->ctx[i].cond);
    r_mutex_unlock (&queue->ctx[i].mutex);
  }
}

rboolean
r_task_add_dep (RTask * task, RTask * dep, ...)
{
  rboolean ret;
  va_list args;

  va_start (args, dep);
  ret = r_task_add_dep_v (task, dep, args);
  va_end (args);

  return ret;
}

rboolean
r_task_add_dep_v (RTask * task, RTask * dep, va_list args)
{
  RMutex * mutex = NULL;
  ruint state = r_atomic_uint_load (&task->state);
  rboolean ret = TRUE;

  if (R_UNLIKELY (state > R_TASK_QUEUED))
    return FALSE;
  /* Once it is queued, the threads of its group look at what it depends on. */
  if (state == R_TASK_QUEUED) {
    mutex = &task->queue->ctx[task->group].mutex;
    r_mutex_lock (mutex);
    ret = r_atomic_uint_load (&task->state) == R_TASK_QUEUED;
  }

  for (; ret && dep != NULL; dep = va_arg (args, RTask *)) {
    RSList * link;

    if (R_UNLIKELY (dep->queue != task->queue ||
          r_atomic_uint_load (&dep->state) < R_TASK_QUEUED ||
          (link = r_slist_alloc_copy (dep)) == NULL)) {
      ret = FALSE;
      break;
    }
    r_task_ref (dep);
    task->dep = r_slist_prepend_link (task->dep, link);
    r_mutex_lock (&dep->queue->wait_mutex);
    dep->awaited = TRUE;
    r_mutex_unlock (&dep->queue->wait_mutex);
  }

  if (mutex != NULL)
    r_mutex_unlock (mutex);

  return ret;
}

rboolean
r_task_cancel (RTask * task, rboolean wait_if_running)
{
  RTQCtx * ctx;
  ruint state;
  rboolean awaited = FALSE;

  if (R_UNLIKELY (task == NULL || task->queue == NULL)) return FALSE;
  /* It has no group before it is added. */
  if (r_atomic_uint_load (&task->state) < R_TASK_QUEUED) return FALSE;

  ctx = &task->queue->ctx[task->group];

  r_mutex_lock (&(ctx)->mutex);
  if ((state = r_atomic_uint_load (&task->state)) == R_TASK_QUEUED) {
    r_mutex_lock (&task->queue->wait_mutex);
    r_atomic_uint_store (&task->state, R_TASK_CANCELED);
    awaited = task->awaited;
    r_cond_broadcast (&task->queue->wait_cond);
    r_mutex_unlock (&task->queue->wait_mutex);
    r_cond_broadcast (&(ctx)->cond);
  }
  r_mutex_unlock (&(ctx)->mutex);
  if (awaited)
    r_task_queue_wake_groups (task->queue);
  if (state == R_TASK_RUNNING && wait_if_running && r_task_queue_current () == NULL)
    r_task_wait (task);

  return state >= R_TASK_QUEUED;
}

rboolean
r_task_wait (RTask * task)
{
  if (R_UNLIKELY (task == NULL || task->queue == NULL)) return FALSE;
  if (R_UNLIKELY (r_task_queue_current () != NULL)) {
    R_LOG_ERROR ("Do NOT wait for a task (%p) from a task callback!", task);
    abort ();
    return FALSE;
  }

  r_mutex_lock (&task->queue->wait_mutex);
  while (r_atomic_uint_load (&task->state) < R_TASK_DONE)
    r_cond_wait (&task->queue->wait_cond, &task->queue->wait_mutex);
  r_mutex_unlock (&task->queue->wait_mutex);

  return TRUE;
}

static void
r_task_queue_release (RTaskQueue * queue)
{
  if (r_atomic_uint_fetch_sub (&queue->users, 1) == 1) {
    ruint i;

    for (i = 0; i < queue->ctxcount; i++) {
      r_queue_free (queue->ctx[i].q, NULL);
      r_cond_clear (&queue->ctx[i].cond);
      r_mutex_clear (&queue->ctx[i].mutex);
    }

    r_cond_clear (&queue->wait_cond);
    r_mutex_clear (&queue->wait_mutex);

    r_free (queue->ctx);
    r_free (queue);
  }
}

static void r_task_queue_free (RTaskQueue * queue);

static rpointer
r_task_queue_free_func (rpointer data)
{
  r_task_queue_free (data);
  return NULL;
}

static void
r_task_queue_free (RTaskQueue * queue)
{
  if (queue != NULL) {
    ruint i;

    if (r_task_queue_current () == queue) {
      /* A task has dropped the last reference. Its thread can't wait for itself. */
      RThread * thread = r_thread_new ("taskqueue-free", r_task_queue_free_func, queue);

      if (thread != NULL)
        r_thread_unref (thread);
      else
        R_LOG_ERROR ("TQ: %p can't be freed from one of its tasks", queue);
      return;
    }

    for (i = 0; i < queue->ctxcount; i++) {
      r_mutex_lock (&queue->ctx[i].mutex);
      R_LOG_TRACE ("TQ: %p [%p] - stop", queue, &queue->ctx[i]);
      queue->ctx[i].running = FALSE;
      r_cond_broadcast (&queue->ctx[i].cond);
      r_mutex_unlock (&queue->ctx[i].mutex);
    }

    if (queue->pool != NULL) {
      r_thread_pool_join (queue->pool);
      r_thread_pool_unref (queue->pool);
      queue->pool = NULL;
    }

    /* The dependencies go first, or a chain of tasks is freed from its end, each one
     * within the other. */
    for (i = 0; i < queue->ctxcount; i++) {
      RTask * task;

      while ((task = r_queue_pop (queue->ctx[i].q)) != NULL) {
        RSList * dep;

        r_task_cancel (task, FALSE);
        dep = task->dep;
        task->dep = NULL;
        r_slist_destroy_full (dep, r_task_unref);
        r_task_unref (task);
      }
    }

    r_task_queue_release (queue);
  }
}

static RTaskQueue *
r_task_queue_alloc (rsize ctxcount)
{
  RTaskQueue * ret;

  if ((ret = r_mem_new0 (RTaskQueue)) != NULL) {
    r_ref_init (ret, r_task_queue_free);
    r_atomic_uint_store (&ret->users, 1);

    if (r_mutex_init (&ret->wait_mutex) && r_cond_init (&ret->wait_cond) &&
        (ret->ctx = r_mem_new_n (RTQCtx, ctxcount)) != NULL) {
      RTQCtx * ctx;

      for (ctx = ret->ctx; ret->ctxcount < ctxcount; ctx++, ret->ctxcount++) {
        if ((ctx->q = r_queue_new ()) == NULL)
          break;
        if (R_UNLIKELY (!r_mutex_init (&ctx->mutex) || !r_cond_init (&ctx->cond))) {
          r_mutex_clear (&ctx->mutex);
          r_queue_free (ctx->q, NULL);
          break;
        }
        ctx->threads = 0;
        ctx->running = TRUE;
      }
    }

    if (ret->ctxcount < ctxcount ||
        (ret->pool = r_thread_pool_new ("taskqueue", r_task_queue_loop, ret)) == NULL) {
      r_task_queue_unref (ret);
      ret = NULL;
    }
  }

  return ret;
}

static void
r_task_queue_start_on_each_cpu (RTaskQueue * queue, const RBitset * cpuset, RTQCtx * ctx)
{
  rsize i;

  for (i = 0; i < cpuset->bits; i++) {
    if (r_bitset_is_bit_set (cpuset, i) &&
        r_thread_pool_start_thread_on_cpu (queue->pool, i, ctx))
      ctx->threads++;
  }
}

/* The tasks of a group that has got no threads would never run. */
static RTaskQueue *
r_task_queue_started (RTaskQueue * queue)
{
  rsize i;

  for (i = 0; i < queue->ctxcount; i++) {
    if (R_UNLIKELY (queue->ctx[i].threads == 0)) {
      R_LOG_WARNING ("TQ: %p [%"RSIZE_FMT"] has no threads", queue, i);
      r_task_queue_unref (queue);
      return NULL;
    }
  }

  return queue;
}

RTaskQueue *
r_task_queue_new (ruint groups, ruint threads_per_group)
{
  RTaskQueue * ret;

  if (R_UNLIKELY (groups == 0)) return NULL;
  if (R_UNLIKELY (threads_per_group == 0)) return NULL;

  if ((ret = r_task_queue_alloc (groups)) != NULL) {
    ruint g, t;
    for (g = 0; g < groups; g++) {
      for (t = 0; t < threads_per_group; t++) {
        if (r_thread_pool_start_thread (ret->pool, NULL, NULL, &ret->ctx[g]))
          ret->ctx[g].threads++;
      }
    }
    ret = r_task_queue_started (ret);
  }

  return ret;
}

RTaskQueue *
r_task_queue_new_pin_and_group_on_numa_node (const RBitset * nodeset, ruint threads_per_group)
{
  RTaskQueue * ret;
  RBitset * cpuset, * cpuset_allowed, * nodeset_allowed;
  rsize i, g, groups;

  if (R_UNLIKELY (!r_bitset_init_stack (cpuset, r_sys_cpuset_max ()) ||
        !r_bitset_init_stack (cpuset_allowed, r_sys_cpuset_max ()) ||
        !r_bitset_init_stack (nodeset_allowed, r_sys_nodeset_max ())))
      return NULL;

  if (R_UNLIKELY (threads_per_group == 0)) return NULL;
  if (R_UNLIKELY (!r_sys_cpuset_allowed (cpuset_allowed))) return NULL;
  if (R_UNLIKELY (!r_sys_nodeset_for_cpuset (nodeset_allowed, cpuset_allowed))) return NULL;
  if (nodeset != NULL)
    r_bitset_and (nodeset_allowed, nodeset_allowed, nodeset);
  if (R_UNLIKELY ((groups = r_bitset_popcount (nodeset_allowed)) == 0)) return NULL;

  if ((ret = r_task_queue_alloc (groups)) != NULL) {
    for (i = g = 0; i < nodeset_allowed->bits; i++) {
      r_bitset_clear (cpuset);
      if (r_bitset_is_bit_set (nodeset_allowed, i) &&
          r_sys_cpuset_for_node (cpuset, (ruint)i) &&
          r_bitset_and (cpuset, cpuset, cpuset_allowed) &&
          r_bitset_popcount (cpuset) > 0) {
        ruint j;
        for (j = 0; j < threads_per_group; j++) {
          if (r_thread_pool_start_thread_on_cpuset (ret->pool, cpuset, &ret->ctx[g]))
            ret->ctx[g].threads++;
        }
        g++;
      }
    }
    ret = r_task_queue_started (ret);
  }

  return ret;
}

RTaskQueue *
r_task_queue_new_pin_on_cpu_group_numa_node (const RBitset * nodeset)
{
  RTaskQueue * ret;
  RBitset * cpuset, * cpuset_allowed, * nodeset_allowed;
  rsize i, g, groups;

  if (R_UNLIKELY (!r_bitset_init_stack (cpuset, r_sys_cpuset_max ()) ||
        !r_bitset_init_stack (cpuset_allowed, r_sys_cpuset_max ()) ||
        !r_bitset_init_stack (nodeset_allowed, r_sys_nodeset_max ())))
      return NULL;

  if (R_UNLIKELY (!r_sys_cpuset_allowed (cpuset_allowed))) return NULL;
  if (R_UNLIKELY (!r_sys_nodeset_for_cpuset (nodeset_allowed, cpuset_allowed))) return NULL;
  if (nodeset != NULL)
    r_bitset_and (nodeset_allowed, nodeset_allowed, nodeset);
  if (R_UNLIKELY ((groups = r_bitset_popcount (nodeset_allowed)) == 0)) return NULL;

  if ((ret = r_task_queue_alloc (groups)) != NULL) {
    for (i = g = 0; i < nodeset_allowed->bits; i++) {
      r_bitset_clear (cpuset);
      if (r_bitset_is_bit_set (nodeset_allowed, i) &&
          r_sys_cpuset_for_node (cpuset, (ruint)i) &&
          r_bitset_and (cpuset, cpuset, cpuset_allowed) &&
          r_bitset_popcount (cpuset) > 0)
        r_task_queue_start_on_each_cpu (ret, cpuset, &ret->ctx[g++]);
    }
    ret = r_task_queue_started (ret);
  }

  return ret;
}

RTaskQueue *
r_task_queue_new_pin_on_each_cpu (const RBitset * cpuset, ruint groups)
{
  RTaskQueue * ret;
  RBitset * cpuset_allowed;

  if (R_UNLIKELY (groups == 0)) return NULL;
  if (R_UNLIKELY (!r_bitset_init_stack (cpuset_allowed, r_sys_cpuset_max ()))) return NULL;
  if (R_UNLIKELY (!r_sys_cpuset_allowed (cpuset_allowed))) return NULL;
  if (cpuset != NULL)
    r_bitset_and (cpuset_allowed, cpuset_allowed, cpuset);
  if (R_UNLIKELY (r_bitset_popcount (cpuset_allowed) == 0)) return NULL;
  if (groups > r_bitset_popcount (cpuset_allowed))
    groups = (ruint)r_bitset_popcount (cpuset_allowed);

  if ((ret = r_task_queue_alloc (groups)) != NULL) {
    rsize i, g;
    for (i = g = 0; i < cpuset_allowed->bits; i++) {
      if (r_bitset_is_bit_set (cpuset_allowed, i)) {
        RTQCtx * ctx = &ret->ctx[g++ % groups];
        if (r_thread_pool_start_thread_on_cpu (ret->pool, i, ctx))
          ctx->threads++;
      }
    }
    ret = r_task_queue_started (ret);
  }

  return ret;
}

RTaskQueue *
r_task_queue_new_pin_on_each_cpu_group_numa_node (const RBitset * cpuset)
{
  RTaskQueue * ret;
  RBitset * cpuset_allowed, * nodeset_allowed, * cpuset_node;
  rsize i, g, groups;

  if (R_UNLIKELY (!r_bitset_init_stack (cpuset_allowed, r_sys_cpuset_max ()) ||
        !r_bitset_init_stack (nodeset_allowed, r_sys_nodeset_max ()) ||
        !r_bitset_init_stack (cpuset_node, r_sys_cpuset_max ())))
      return NULL;

  if (R_UNLIKELY (!r_sys_cpuset_allowed (cpuset_allowed))) return NULL;
  if (cpuset != NULL)
    r_bitset_and (cpuset_allowed, cpuset_allowed, cpuset);
  if (R_UNLIKELY (r_bitset_popcount (cpuset_allowed) == 0)) return NULL;
  if (R_UNLIKELY (!r_sys_nodeset_for_cpuset (nodeset_allowed, cpuset_allowed))) return NULL;
  if (R_UNLIKELY ((groups = r_bitset_popcount (nodeset_allowed)) == 0)) return NULL;

  if ((ret = r_task_queue_alloc (groups)) != NULL) {
    for (i = g = 0; i < nodeset_allowed->bits; i++) {
      r_bitset_clear (cpuset_node);
      if (r_bitset_is_bit_set (nodeset_allowed, i) &&
          r_sys_cpuset_for_node (cpuset_node, (ruint)i) &&
          r_bitset_and (cpuset_node, cpuset_node, cpuset_allowed) &&
          r_bitset_popcount (cpuset_node) > 0)
        r_task_queue_start_on_each_cpu (ret, cpuset_node, &ret->ctx[g++]);
    }
    ret = r_task_queue_started (ret);
  }

  return ret;
}

RTaskQueue *
r_task_queue_current (void)
{
  return r_tss_get (&g__r_task_queue_tss);
}

static void
r_task_free (RTask * task)
{
  if (R_LIKELY (task != NULL)) {
    if (task->datanotify != NULL)
      task->datanotify (task->data);
    r_slist_destroy_full (task->dep, r_task_unref);
    if (task->queue != NULL)
      r_task_queue_release (task->queue);
    r_free (task);
  }
}

RTask *
r_task_queue_allocate (RTaskQueue * queue, RTaskFunc func,
    rpointer data, RDestroyNotify datanotify)
{
  RTask * ret;

  /* FIXME: Add taskpool to avoid to many malloc/free ? */
  if ((ret = r_mem_new0 (RTask)) != NULL) {
    r_ref_init (ret, r_task_free);

    if ((ret->queue = queue) != NULL)
      r_atomic_uint_fetch_add (&queue->users, 1);
    ret->func = func;
    ret->data = data;
    ret->datanotify = datanotify;
  }

  return ret;
}

rboolean
r_task_queue_add_task_with_group (RTaskQueue * queue,
    RTask * task, ruint group)
{
  RTQCtx * ctx;
  ruint state = R_TASK_NONE;
  rboolean ret;

  if (R_UNLIKELY (queue == NULL)) return FALSE;
  if (R_UNLIKELY (task == NULL)) return FALSE;
  if (R_UNLIKELY (task->queue != queue)) return FALSE;
  if (group == RUINT_MAX) group = 0;
  else if (R_UNLIKELY (group >= queue->ctxcount)) return FALSE;
  /* Another thread may be adding it to another group, with the mutex of that. */
  if (R_UNLIKELY (!r_atomic_uint_cmp_xchg_strong (&task->state, &state, R_TASK_ADDING)))
    return FALSE;

  ctx = &queue->ctx[group];
  r_mutex_lock (&ctx->mutex);
  R_LOG_DEBUG ("TQ: %p [%u] - push task %p", queue, group, task);
  if ((ret = ctx->running && r_queue_push (ctx->q, task) != NULL)) {
    r_task_ref (task);
    task->group = group;
    r_atomic_uint_store (&task->state, R_TASK_QUEUED);
    r_cond_signal (&ctx->cond);
  } else {
    r_atomic_uint_store (&task->state, R_TASK_NONE);
  }
  r_mutex_unlock (&ctx->mutex);

  return ret;
}

RTask *
r_task_queue_add_full (RTaskQueue * queue, ruint group,
    RTaskFunc func, rpointer data, RDestroyNotify datanotify, ...)
{
  RTask * ret;
  va_list args;

  va_start (args, datanotify);
  ret = r_task_queue_add_full_v (queue, group, func, data, datanotify, args);
  va_end (args);

  return ret;
}

RTask *
r_task_queue_add_full_v (RTaskQueue * queue, ruint group,
    RTaskFunc func, rpointer data, RDestroyNotify datanotify, va_list args)
{
  return r_task_queue_add_with_skip_v (queue, group, func, NULL, data, datanotify, args);
}

RTask *
r_task_queue_add_with_skip_v (RTaskQueue * queue, ruint group,
    RTaskFunc func, RTaskFunc skip, rpointer data, RDestroyNotify datanotify,
    va_list args)
{
  RTask * ret = NULL;

  if ((ret = r_task_queue_allocate (queue, func, data, datanotify)) != NULL) {
    RTask * dep = va_arg (args, RTask *);

    ret->skip = skip;
    if (!r_task_add_dep_v (ret, dep, args) ||
        !r_task_queue_add_task_with_group (queue, ret, group)) {
      ret->datanotify = NULL;   /* the data stays with the caller */
      r_task_unref (ret);
      ret = NULL;
    }
  }

  return ret;
}

static RTask *
r_task_queue_ctx_pop_locked (RTQCtx * ctx)
{
  RTask * t, * dep;

  /* FIXME: Traverse the queue internally to pick the first task with all
   * deps satisfied ?? */
  if ((t = r_queue_peek (ctx->q)) != NULL) {
    RSList * it;
    /* One that was cancelled isn't run, so it waits for nothing. */
    for (it = t->dep; it != NULL && r_atomic_uint_load (&t->state) == R_TASK_QUEUED; it = it->next) {
      dep = it->data;
      if (r_atomic_uint_load (&dep->state) < R_TASK_DONE)
        return NULL;
    }

    return r_queue_pop (ctx->q);
  }

  return NULL;
}

static rpointer
r_task_queue_loop (rpointer common, rpointer spec)
{
  RTaskQueue * queue = common;
  RTQCtx * ctx = spec;
  RTask * task;

  if (R_UNLIKELY (r_tss_get (&g__r_task_queue_tss) != NULL)) {
    R_LOG_ERROR ("Nested task queue???? %p ---> %p",
        queue, r_tss_get (&g__r_task_queue_tss));
    abort ();
  }

  R_LOG_DEBUG ("TQ: %p - start thread for ctx %p", queue, ctx);
  r_tss_set (&g__r_task_queue_tss, queue);
  r_mutex_lock (&(ctx)->mutex);
  while (ctx->running) {
    if (R_LIKELY ((task = r_task_queue_ctx_pop_locked (ctx)) != NULL)) {
      RSList * dep = task->dep;
      rboolean awaited = FALSE;

      task->dep = NULL;
      if (r_atomic_uint_load (&task->state) == R_TASK_QUEUED) {
        r_atomic_uint_store (&task->state, R_TASK_RUNNING);
        r_mutex_unlock (&(ctx)->mutex);
        {
          r_slist_destroy_full (dep, r_task_unref);
          R_LOG_TRACE ("TQ: %p [%p] - process task %p", queue, ctx, task);
          task->func (task->data, queue, task);
        }
        r_mutex_lock (&(ctx)->mutex);
        r_mutex_lock (&queue->wait_mutex);
        r_atomic_uint_store (&task->state, R_TASK_DONE);
        awaited = task->awaited;
        r_cond_broadcast (&queue->wait_cond);
        r_mutex_unlock (&queue->wait_mutex);
        r_mutex_unlock (&(ctx)->mutex);
      } else {
        R_LOG_DEBUG ("TQ: %p [%p] - process task %p - not queued 0x%.2x",
            queue, ctx, task, r_atomic_uint_load (&task->state));
        r_mutex_unlock (&(ctx)->mutex);
        r_slist_destroy_full (dep, r_task_unref);
        if (task->skip != NULL)
          task->skip (task->data, queue, task);
      }
      /* Without the mutex, as its datanotify may add a task. */
      r_task_unref (task);
      if (awaited)
        r_task_queue_wake_groups (queue);
      r_mutex_lock (&(ctx)->mutex);
    } else {
      R_LOG_TRACE ("TQ: %p [%p] - wait", queue, ctx);
      r_cond_wait (&(ctx)->cond, &(ctx)->mutex);
    }
  }
  r_mutex_unlock (&(ctx)->mutex);
  r_tss_set (&g__r_task_queue_tss, NULL);
  R_LOG_DEBUG ("TQ: %p - end thread for ctx %p", queue, ctx);

  return NULL;
}

rsize
r_task_queue_queued_tasks (const RTaskQueue * queue)
{
  ruint i;
  rsize ret = 0;

  for (i = 0; i < queue->ctxcount; i++) {
    r_mutex_lock (&queue->ctx[i].mutex);
    ret += r_queue_size (queue->ctx[i].q);
    r_mutex_unlock (&queue->ctx[i].mutex);
  }

  return ret;
}

ruint
r_task_queue_group_count (const RTaskQueue * queue)
{
  return queue->ctxcount;
}

ruint
r_task_queue_thread_count (const RTaskQueue * queue)
{
  return queue->pool != NULL ? r_thread_pool_running_threads (queue->pool) : 0;
}

