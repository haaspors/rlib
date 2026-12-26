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
#ifndef __R_EV_LOOP_H__
#define __R_EV_LOOP_H__

#if !defined(__RLIB_H_INCLUDE_GUARD__) && !defined(RLIB_COMPILATION)
#error "#include <rlib.h> only please."
#endif

/**
 * @file rlib/ev/revloop.h
 * @brief The event loop: run modes, timers, idle / prepare / callback
 * hooks and task-queue integration.
 */

#include <rlib/rclock.h>
#include <rlib/rref.h>
#include <rlib/concurrency/rtaskqueue.h>

#include <stdarg.h>

/**
 * @defgroup r_evloop Event loop (REvLoop)
 * @ingroup r_ev
 *
 * @brief The core loop object: drive it with @ref r_ev_loop_run, and
 * schedule timers, idle / prepare hooks, immediate callbacks and
 * off-thread tasks on it.
 *
 * An @ref REvLoop owns an @ref RClock (for timers) and optionally an
 * @ref RTaskQueue (for offloading work via @ref r_ev_loop_add_task).
 * I/O sources (@ref r_evtcp, @ref r_evudp, @ref r_evresolve) register
 * against it and fire their callbacks on the loop thread, so callbacks must not block —
 * push long-running work to a task group instead.
 *
 * @{
 */

R_BEGIN_DECLS

/** @brief How far @ref r_ev_loop_run advances before returning. */
typedef enum {
  R_EV_LOOP_RUN_LOOP,   /**< Run until the loop is stopped. */
  R_EV_LOOP_RUN_ONCE,   /**< Block for and process one round of events. */
  R_EV_LOOP_RUN_NOWAIT, /**< Process ready events without blocking. */
} REvLoopRunMode;

/** @brief Opaque, refcounted event loop. */
typedef struct REvLoop REvLoop;
/** @brief Loop callback. */
typedef void (*REvFunc) (rpointer data, REvLoop * loop);
/** @brief Loop callback returning whether it should remain registered. */
typedef rboolean (*REvFuncReturn) (rpointer data, REvLoop * loop);

/** @brief Create a loop with a system clock and a task queue of its own. */
#define r_ev_loop_new() r_ev_loop_new_full (NULL, NULL)
/**
 * @brief Create a loop with an explicit @p clock and task queue @p tq; it gets
 * one of its own for each that is @c NULL.
 *
 * The loop keeps its timers in @p clock. Loops that are given the same clock
 * therefore run each other's timers and wait for them, so they have to run in
 * the same thread. That goes for @ref r_system_clock_get as well. Timers also
 * stay in @p clock when the loop is freed, so cancel those that are left if
 * the clock is used after that.
 */
R_API REvLoop * r_ev_loop_new_full (RClock * clock, RTaskQueue * tq) R_ATTR_MALLOC;
/**
 * @brief Return the process-wide default loop.
 *
 * That is the loop which was created while there was no default one, until it is
 * freed.
 * @return The loop, without a reference, or @c NULL if there is none.
 */
R_API REvLoop * r_ev_loop_default (void);
/** @brief Return the loop running on the calling thread, or @c NULL. */
R_API REvLoop * r_ev_loop_current (void);
/** @brief Take a reference (alias for @ref r_ref_ref). */
#define r_ev_loop_ref r_ref_ref
/** @brief Drop a reference (alias for @ref r_ref_unref). */
#define r_ev_loop_unref r_ref_unref

/**
 * @brief Run the loop in @p mode.
 *
 * The caller needs a reference to the loop.
 * @return Number of events still outstanding when the loop returned
 *         (0 once it has fully drained). When the loop was stopped, that is
 *         what it had left at the time.
 */
R_API ruint r_ev_loop_run (REvLoop * loop, REvLoopRunMode mode);
/**
 * @brief Have the loop stop: @ref r_ev_loop_run finishes its round and returns.
 *
 * Call it on the loop's thread, as it doesn't wake a loop that waits.
 *
 * A stop is final. The callbacks that are queued are still called before the
 * loop returns, but can't add anything to it themselves. What was sent goes
 * out as far as the sockets take it at once, and those that are being closed
 * are closed. After that:
 * - Nothing can be added to the loop: no callback, timer, socket to watch, or
 *   task with a @c done.
 * - Closing a socket is done at once, and only calls the @c datanotify.
 * - Running the loop again calls the @c done of tasks that have ended since.
 *
 * The loop can be freed then, once its sockets are closed and its timers cancelled.
 */
R_API void r_ev_loop_stop (REvLoop * loop);

/** @brief The loop's clock (for timers); borrowed, owned by the loop. */
R_API RClock * r_ev_loop_get_clock (const REvLoop * loop);
/** @brief Total iterations the loop has run. */
R_API rsize r_ev_loop_get_iterations (const REvLoop * loop);
/** @brief Number of registered idle callbacks. */
R_API rsize r_ev_loop_get_idle_count (const REvLoop * loop);

/**
 * @brief Number of task groups in the loop's task queue; 0 if no threads could be
 * started for it, in which case the loop takes no tasks.
 */
R_API ruint r_ev_loop_task_group_count (REvLoop * loop);

/**
 * @brief Run @p prepare_cb before each poll; returns whether to stay registered.
 * @return @c FALSE if there is no memory, and @p datanotify isn't called then.
 *         That goes for the other functions that add a callback, too.
 */
R_API rboolean r_ev_loop_add_prepare (REvLoop * loop, REvFuncReturn prepare_cb,
    rpointer data, RDestroyNotify datanotify);
/**
 * @brief Run @p idle_cb when the loop is otherwise idle; returns whether to stay registered.
 *
 * As long as it is registered the loop doesn't wait for anything, so one that stays
 * keeps a CPU busy.
 */
R_API rboolean r_ev_loop_add_idle (REvLoop * loop, REvFuncReturn idle_cb,
    rpointer data, RDestroyNotify datanotify);
/**
 * @brief Queue a one-shot callback to run on the next loop iteration;
 * @p pri @c TRUE runs it ahead of non-priority callbacks.
 */
R_API rboolean r_ev_loop_add_callback (REvLoop * loop, rboolean pri,
    REvFunc cb, rpointer data, RDestroyNotify datanotify);

/**
 * @brief Schedule @p cb to fire at absolute time @p deadline; the
 * optional @p entry out-pointer receives a cancellable timer handle.
 */
R_API rboolean r_ev_loop_add_callback_at (REvLoop * loop, RClockEntry ** entry,
    RClockTime deadline, REvFunc cb, rpointer data, RDestroyNotify datanotify);
/** @brief Schedule @p cb to fire after @p delay from now. */
R_API rboolean r_ev_loop_add_callback_later (REvLoop * loop, RClockEntry ** entry,
    RClockTimeDiff delay, REvFunc cb, rpointer data, RDestroyNotify datanotify);
/** @brief Cancel a timer entry from @ref r_ev_loop_add_callback_at / @ref r_ev_loop_add_callback_later. */
R_API rboolean r_ev_loop_cancel_timer (REvLoop * loop, RClockEntry * entry);

/** @brief Queue a task on any group, with @p done fired on the loop thread when it completes. */
#define r_ev_loop_add_task(loop, task, done, data, datanotify)                \
  r_ev_loop_add_task_full (loop, RUINT_MAX, task, done, data, datanotify, NULL)
/** @brief @ref r_ev_loop_add_task pinned to a specific task @p group. */
#define r_ev_loop_add_task_with_taskgroup(loop, group, task, done, data, datanotify)  \
  r_ev_loop_add_task_full (loop, group, task, done, data, datanotify, NULL)
/**
 * @brief Queue @p task on @p taskgroup; @p done runs on the loop
 * thread once it finishes. Trailing args are @c RTask dependencies
 * (@c NULL-terminated).
 *
 * If the task is cancelled before it runs, @p done isn't called.
 * @p datanotify is called on the loop thread either way. The task keeps the
 * loop, but if that has no other reference left when the task ends, nobody runs
 * it, so @p done isn't called and @p datanotify is by the thread of the task.
 *
 * Without a @p done the task has nothing to do with the loop but its queue. A
 * loop that runs doesn't wait for the task, which doesn't keep the loop either.
 * If the queue goes with the loop, the task is waited for or never run, as
 * @ref r_task_queue_unref does it.
 * @p datanotify is called by the thread that drops the last reference to the
 * task then, mostly the one that ran it.
 * @return The task, or @c NULL if there is no such group or no memory, or if
 *         a dependency can't be used; see @ref r_task_add_dep.
 *         @p datanotify isn't called then.
 */
R_API RTask * r_ev_loop_add_task_full (REvLoop * loop, ruint taskgroup,
    RTaskFunc task, REvFunc done, rpointer data, RDestroyNotify datanotify,
    ...) R_ATTR_NULL_TERMINATED;
/** @brief @c va_list variant of @ref r_ev_loop_add_task_full. */
R_API RTask * r_ev_loop_add_task_full_v (REvLoop * loop, ruint taskgroup,
    RTaskFunc task, REvFunc done, rpointer data, RDestroyNotify datanotify,
    va_list args);

R_END_DECLS

/** @} */

#endif /* __R_EV_LOOP_H__ */

