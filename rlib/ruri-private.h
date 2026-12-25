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
#ifndef __R_URI_PRIV_H__
#define __R_URI_PRIV_H__

#if !defined(RLIB_COMPILATION)
#error "ruri-private.h should only be used internally in rlib!"
#endif

#include <rlib/ruri.h>

R_BEGIN_DECLS

/* Sets @oom when that is why there is no URI, and leaves it as it was when @uri isn't
 * valid. */
R_API_HIDDEN RUri * r_uri_new_escaped_full (const rchar * uri, rssize size, rboolean * oom) R_ATTR_MALLOC;

R_END_DECLS

#endif /* __R_URI_PRIV_H__ */
