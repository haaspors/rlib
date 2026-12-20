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
#ifndef __R_BUILTIN_DSA_PRIVATE_H__
#define __R_BUILTIN_DSA_PRIVATE_H__

#include "../../data/rmpint-private.h"

/* The integer DSA (FIPS 186-4 section 4.6) and ECDSA (SEC 1 section 4.1.3)
 * sign: the leftmost bits of the hash, as many as the group order q has.
 * z is uninitialised on entry. */
static inline void
r_dsa_hash_to_mpint (rmpint * z, const rmpint * q,
    const ruint8 * hash, rsize hashsize)
{
  rsize bits = MIN (r_mpint_bits_used (q), hashsize * 8);

  r_mpint_init_binary (z, hash, (bits + 7) / 8);
  if ((bits & 7) != 0)
    r_mpint_shr (z, z, 8 - (bits & 7));
}

#endif /* __R_BUILTIN_DSA_PRIVATE_H__ */
