/* RLIB - Convenience library for useful things
 * Copyright (C) 2026 Haakon Sporsheim <haakon.sporsheim@gmail.com>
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
#ifndef __R_TASK_QUEUE_PRIV_H__
#define __R_TASK_QUEUE_PRIV_H__

#if !defined(RLIB_COMPILATION)
#error "rtaskqueue-private.h should only be used internally in rlib!"
#endif

#include <rlib/concurrency/rtaskqueue.h>

R_BEGIN_DECLS

/* As r_task_queue_add_full_v. If the task is cancelled before it runs, @skip is
 * called in its place. */
R_API_HIDDEN RTask * r_task_queue_add_with_skip_v (RTaskQueue * queue, ruint group,
    RTaskFunc func, RTaskFunc skip, rpointer data, RDestroyNotify datanotify,
    va_list args) R_ATTR_WARN_UNUSED_RESULT;

R_END_DECLS

#endif /* __R_TASK_QUEUE_PRIV_H__ */
