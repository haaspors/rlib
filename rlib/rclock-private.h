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
#ifndef __R_CLOCK_PRIV_H__
#define __R_CLOCK_PRIV_H__

#if !defined(RLIB_COMPILATION)
#error "rclock-private.h should only be used internally in rlib!"
#endif

#include <rlib/rclock.h>

R_BEGIN_DECLS

/* An entry that isn't on any clock yet, for what has to be timed even when there is no
 * memory left by then. */
R_API_HIDDEN RClockEntry * r_clock_entry_new (RFunc cb, rpointer data, rpointer user) R_ATTR_MALLOC;
/* Puts it on @clock, which it must not be on. That can be done again once it has called
 * back, or was cancelled. */
R_API_HIDDEN void r_clock_add_entry (RClock * clock, RClockEntry * entry, RClockTime ts);

R_END_DECLS

#endif /* __R_CLOCK_PRIV_H__ */
