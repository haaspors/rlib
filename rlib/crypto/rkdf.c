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
#include <rlib/crypto/rkdf.h>

#include "rcrypto-backend-private.h"

static const RKdfOps *
r_kdf_ops (void)
{
#ifdef R_CRYPTO_BACKEND_OPENSSL
  return r_kdf_openssl_ops ();
#else
  return r_kdf_builtin_ops ();
#endif
}

rboolean
r_kdf_pbkdf2 (RMsgDigestType prf, const ruint8 * password, rsize passlen,
    const ruint8 * salt, rsize saltlen, ruint iterations,
    ruint8 * out, rsize outlen)
{
  rsize hlen = r_msg_digest_type_size (prf);

  if (R_UNLIKELY (password == NULL || salt == NULL || out == NULL ||
        outlen == 0 || iterations == 0 || hlen == 0 || hlen > R_KDF_MAX_HASH))
    return FALSE;
  return r_kdf_ops ()->pbkdf2 (prf, password, passlen, salt, saltlen,
      iterations, out, outlen);
}

rboolean
r_hkdf_extract (RMsgDigestType hash, const ruint8 * salt, rsize saltlen,
    const ruint8 * ikm, rsize ikmlen, ruint8 * prk)
{
  rsize hlen = r_msg_digest_type_size (hash);

  if (R_UNLIKELY (ikm == NULL || prk == NULL || hlen == 0 ||
        hlen > R_KDF_MAX_HASH || (salt == NULL && saltlen != 0)))
    return FALSE;
  return r_kdf_ops ()->hkdf_extract (hash, salt, saltlen, ikm, ikmlen, prk);
}

rboolean
r_hkdf_expand (RMsgDigestType hash, const ruint8 * prk, rsize prklen,
    const ruint8 * info, rsize infolen, ruint8 * out, rsize outlen)
{
  rsize hlen = r_msg_digest_type_size (hash);

  if (R_UNLIKELY (prk == NULL || out == NULL || outlen == 0 || hlen == 0 ||
        hlen > R_KDF_MAX_HASH || (info == NULL && infolen != 0)))
    return FALSE;
  if (R_UNLIKELY (outlen > 255 * hlen))     /* RFC 5869: L <= 255*HashLen */
    return FALSE;
  return r_kdf_ops ()->hkdf_expand (hash, prk, prklen, info, infolen, out, outlen);
}
