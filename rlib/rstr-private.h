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
#ifndef __R_STR_PRIV_H__
#define __R_STR_PRIV_H__

#if !defined(RLIB_COMPILATION)
#error "rstr-private.h should only be used internally in rlib!"
#endif

#include <rlib/rstr.h>

R_BEGIN_DECLS

#define R_STR_REPLACE_MAX   6

/* A string to replace, and what with. */
typedef struct {
  rchar ** dst;
  const rchar * src;
  rssize size;
} RStrReplace;

/* Replaces all of the strings with copies, or none of them when out of memory. */
R_API_HIDDEN rboolean r_str_replace_all (const RStrReplace * strs, rsize count);

R_END_DECLS

#endif /* __R_STR_PRIV_H__ */
