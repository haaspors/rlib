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
#include "rossl-private.h"

BIGNUM *
r_ossl_bn_from_mpint (const rmpint * x, rboolean secret)
{
  rsize size = (r_mpint_bits_used (x) + 7) / 8;
  ruint8 * buf;
  BIGNUM * bn;

  if (r_mpint_isneg (x) || (buf = r_malloc (size > 0 ? size : 1)) == NULL)
    return NULL;
  if ((bn = secret ? BN_secure_new () : BN_new ()) != NULL &&
      (!r_mpint_to_binary_with_size (x, buf, size) ||
       BN_bin2bn (buf, (int) size, bn) == NULL)) {
    BN_clear_free (bn);
    bn = NULL;
  }
  r_memclear_secure (buf, size);
  r_free (buf);
  return bn;
}

rboolean
r_ossl_param_push_mpint (OSSL_PARAM_BLD * bld, const rchar * key,
    const rmpint * x, rboolean secret, BIGNUM ** bn)
{
  return (*bn = r_ossl_bn_from_mpint (x, secret)) != NULL &&
    OSSL_PARAM_BLD_push_BN (bld, key, *bn) == 1;
}
