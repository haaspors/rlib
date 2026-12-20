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

static rboolean
r_xdh_builtin_setup (rpointer state, REcurveID curve, const ruint8 * scalar)
{
  (void) scalar;
  return r_ecurve_montgomery_init (state, curve);
}

static void
r_xdh_builtin_clear (rpointer state)
{
  r_ecurve_montgomery_clear (state);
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

static rboolean
r_xdh_builtin_derive (rconstpointer state, REcurveID curve, const ruint8 * scalar,
    const ruint8 * peer_u, ruint8 * out)
{
  (void) curve;
  return r_ecurve_montgomery_ladder (out, scalar, peer_u, state);
}

static const RXdhOps r_xdh_builtin = {
  { sizeof (REcurveMontgomery), r_xdh_builtin_clear },
  r_xdh_builtin_public_from_private,
  r_xdh_builtin_setup,
  r_xdh_builtin_derive,
};

const RXdhOps *
r_xdh_builtin_ops (void)
{
  return &r_xdh_builtin;
}
