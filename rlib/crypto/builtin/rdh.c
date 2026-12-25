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

#include <rlib/rmem.h>
#include <rlib/rrand.h>

typedef struct {
  const rmpint * p;
  const rmpint * x;
} RDhBuiltin;

/* g^x mod p, constant time in x but for its length in whole digits. */
static rboolean
r_dh_builtin_modexp (rmpint * dst, const rmpint * g, const rmpint * x,
    const rmpint * p)
{
  return r_mpint_expmod_ct (dst, g, x, p,
      r_mpint_digits_used (x) * (ruint)sizeof (rmpint_digit) * 8);
}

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
  if (r_dh_builtin_modexp (&shared, peer_y, s->x, s->p) &&
      r_mpint_to_binary_with_size (&shared, out, size))
    ret = R_CRYPTO_OK;
  r_mpint_clear (&shared);
  return ret;
}

static rboolean
r_dh_builtin_public_from_private (const rmpint * p, const rmpint * g,
    const rmpint * x, rmpint * y)
{
  return r_dh_builtin_modexp (y, g, x, p);
}

static rboolean
r_dh_builtin_generate (const rmpint * p, const rmpint * g, ruint ebits,
    RPrng * prng, rmpint * x, rmpint * y)
{
  rsize xbytes;
  ruint8 * xbuf;
  rboolean ok;
  rmpint p_2;

  if (ebits == 0) {
    /* Full width: draw x of the byte length of p and resample until
     * 2 <= x <= p-2. On a real group this converges immediately. */
    xbytes = (r_mpint_bits_used (p) + 7) / 8;
    xbuf = r_alloca (xbytes);
    r_mpint_init (&p_2);
    ok = r_mpint_sub_i32 (&p_2, p, 2);
    while (ok && (ok = r_prng_fill (prng, xbuf, xbytes))) {
      r_mpint_set_binary (x, xbuf, xbytes);
      if (!(ok = !r_mpint_isoom (x)))
        break;
      if (r_mpint_cmp_i32 (x, 2) >= 0 && r_mpint_cmp (x, &p_2) <= 0)
        break;
    }
    r_mpint_clear (&p_2);
  } else {
    /* Short exponent: exactly ebits random bits with the top bit set, so
     * the exponent length, and the ~2^(ebits/2) kangaroo cost that bounds
     * its security, is guaranteed. */
    ruint topbits = ebits & 7u;
    xbytes = (ebits + 7) / 8;
    xbuf = r_alloca (xbytes);
    if ((ok = r_prng_fill (prng, xbuf, xbytes))) {
      if (topbits != 0)
        xbuf[0] = (ruint8)((xbuf[0] & ((1u << topbits) - 1u)) | (1u << (topbits - 1u)));
      else
        xbuf[0] |= 0x80u;
      r_mpint_set_binary (x, xbuf, xbytes);
    }
  }

  r_memclear_secure (xbuf, xbytes);
  return ok && r_dh_builtin_public_from_private (p, g, x, y);
}

static const RDhOps g__r_dh_builtin_ops = {
  { sizeof (RDhBuiltin), NULL },
  NULL,
  r_dh_builtin_generate,
  r_dh_builtin_public_from_private,
  r_dh_builtin_setup,
  r_dh_builtin_derive,
};

const RDhOps *
r_dh_builtin_ops (void)
{
  return &g__r_dh_builtin_ops;
}
