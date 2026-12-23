/* RLIB - Convenience library for useful things
 * Copyright (C) 2016  Haakon Sporsheim <haakon.sporsheim@gmail.com>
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

#include <rlib/crypto/recurve-montgomery.h>
#include <rlib/rmem.h>
#include <rlib/rrand.h>

typedef struct {
  REcurveMontgomery curve;
  const ruint8 * scalar;
} RXdhBuiltin;

static rboolean
r_xdh_builtin_setup (rpointer state, REcurveID curve, const ruint8 * scalar)
{
  RXdhBuiltin * s = state;

  s->scalar = scalar;
  return r_ecurve_montgomery_init (&s->curve, curve);
}

static void
r_xdh_builtin_clear (rpointer state)
{
  RXdhBuiltin * s = state;

  r_ecurve_montgomery_clear (&s->curve);
}

static rboolean
r_xdh_builtin_public_from_private (REcurveID curve, const ruint8 * scalar,
    ruint8 * pub_u)
{
  REcurveMontgomery params;
  ruint8 basepoint[56] = { 0 };
  rboolean ok;

  if (!r_ecurve_montgomery_init (&params, curve))
    return FALSE;
  basepoint[0] = (curve == R_ECURVE_ID_X25519) ? 9u : 5u;
  ok = r_ecurve_montgomery_ladder (pub_u, scalar, basepoint, &params);
  r_ecurve_montgomery_clear (&params);
  return ok;
}

static RCryptoResult
r_xdh_builtin_derive (rconstpointer state, const ruint8 * peer_u, ruint8 * out)
{
  const RXdhBuiltin * s = state;

  return r_ecurve_montgomery_ladder (out, s->scalar, peer_u, &s->curve) ?
    R_CRYPTO_OK : R_CRYPTO_INVAL;
}

static rboolean
r_xdh_builtin_generate (REcurveID curve, RPrng * prng, ruint8 * scalar)
{
  return r_prng_fill (prng, scalar, curve == R_ECURVE_ID_X25519 ? 32 : 56);
}

static const RXdhOps r_xdh_builtin = {
  { sizeof (RXdhBuiltin), r_xdh_builtin_clear },
  NULL,
  r_xdh_builtin_generate,
  r_xdh_builtin_public_from_private,
  r_xdh_builtin_setup,
  r_xdh_builtin_derive,
};

const RXdhOps *
r_xdh_builtin_ops (void)
{
  return &r_xdh_builtin;
}
