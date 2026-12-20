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

#include "config.h"
#include "../rcrypto-backend-private.h"

typedef struct {
  const rmpint * p;
  const rmpint * x;
} RDhBuiltin;

static rboolean
r_dh_builtin_setup (rpointer state, const RDhKeyParams * params)
{
  RDhBuiltin * s = state;

  s->p = params->p;
  s->x = params->x;
  return TRUE;
}

static RCryptoResult
r_dh_builtin_derive (rconstpointer state, const rmpint * peer_y,
    ruint8 * out, rsize size)
{
  const RDhBuiltin * s = state;
  RCryptoResult ret = R_CRYPTO_ERROR;
  rmpint shared;

  r_mpint_init_secure (&shared);
  if (r_mpint_expmod (&shared, peer_y, s->x, s->p) &&
      r_mpint_to_binary_with_size (&shared, out, size))
    ret = R_CRYPTO_OK;
  r_mpint_clear (&shared);
  return ret;
}

static rboolean
r_dh_builtin_public_from_private (const rmpint * p, const rmpint * g,
    const rmpint * x, rmpint * y)
{
  return r_mpint_expmod (y, g, x, p);
}

static const RDhOps g__r_dh_builtin_ops = {
  { sizeof (RDhBuiltin), NULL },
  r_dh_builtin_public_from_private,
  r_dh_builtin_setup,
  r_dh_builtin_derive,
};

const RDhOps *
r_dh_builtin_ops (void)
{
  return &g__r_dh_builtin_ops;
}
