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

#include <openssl/core_names.h>
#include <openssl/kdf.h>

static const rchar *
r_ossl_kdf_md (RMsgDigestType type)
{
  const RMsgDigestOps * md = r_msg_digest_openssl_ops (type);

  return md != NULL ? md->priv : NULL;
}

/* Run the KDF name with params into out, keeping errors off the caller's
 * queue. */
static rboolean
r_ossl_kdf_derive (const rchar * name, const OSSL_PARAM * params,
    ruint8 * out, rsize outlen)
{
  EVP_KDF * kdf;
  EVP_KDF_CTX * ctx = NULL;
  rboolean ok;

  ERR_set_mark ();
  ok = (kdf = EVP_KDF_fetch (NULL, name, NULL)) != NULL &&
    (ctx = EVP_KDF_CTX_new (kdf)) != NULL &&
    EVP_KDF_derive (ctx, out, outlen, params) == 1;
  EVP_KDF_CTX_free (ctx);
  EVP_KDF_free (kdf);
  r_ossl_err_discard ();
  return ok;
}

static rboolean
r_ossl_kdf_pbkdf2 (RMsgDigestType prf, const ruint8 * password, rsize passlen,
    const ruint8 * salt, rsize saltlen, ruint iterations,
    ruint8 * out, rsize outlen)
{
  const rchar * md;
  OSSL_PARAM params[5];
  uint64_t iter = iterations;

  if ((md = r_ossl_kdf_md (prf)) == NULL)
    return FALSE;
  params[0] = OSSL_PARAM_construct_utf8_string (OSSL_KDF_PARAM_DIGEST, (rchar *) md, 0);
  params[1] = OSSL_PARAM_construct_octet_string (OSSL_KDF_PARAM_PASSWORD,
      (ruint8 *) password, passlen);
  params[2] = OSSL_PARAM_construct_octet_string (OSSL_KDF_PARAM_SALT,
      (ruint8 *) salt, saltlen);
  params[3] = OSSL_PARAM_construct_uint64 (OSSL_KDF_PARAM_ITER, &iter);
  params[4] = OSSL_PARAM_construct_end ();
  return r_ossl_kdf_derive ("PBKDF2", params, out, outlen);
}

static rboolean
r_ossl_kdf_hkdf (RMsgDigestType hash, int mode, const ruint8 * salt,
    rsize saltlen, const ruint8 * key, rsize keylen, const ruint8 * info,
    rsize infolen, ruint8 * out, rsize outlen)
{
  static const ruint8 empty[1] = { 0 };
  const rchar * md;
  OSSL_PARAM params[6], * p = params;

  if ((md = r_ossl_kdf_md (hash)) == NULL)
    return FALSE;
  *p++ = OSSL_PARAM_construct_utf8_string (OSSL_KDF_PARAM_DIGEST, (rchar *) md, 0);
  *p++ = OSSL_PARAM_construct_int (OSSL_KDF_PARAM_MODE, &mode);
  *p++ = OSSL_PARAM_construct_octet_string (OSSL_KDF_PARAM_KEY,
      (ruint8 *) (keylen > 0 ? key : empty), keylen);
  if (saltlen > 0)
    *p++ = OSSL_PARAM_construct_octet_string (OSSL_KDF_PARAM_SALT,
        (ruint8 *) salt, saltlen);
  if (infolen > 0)
    *p++ = OSSL_PARAM_construct_octet_string (OSSL_KDF_PARAM_INFO,
        (ruint8 *) info, infolen);
  *p = OSSL_PARAM_construct_end ();
  return r_ossl_kdf_derive ("HKDF", params, out, outlen);
}

static rboolean
r_ossl_kdf_hkdf_extract (RMsgDigestType hash, const ruint8 * salt,
    rsize saltlen, const ruint8 * ikm, rsize ikmlen, ruint8 * prk)
{
  return r_ossl_kdf_hkdf (hash, EVP_KDF_HKDF_MODE_EXTRACT_ONLY, salt, saltlen,
      ikm, ikmlen, NULL, 0, prk, r_msg_digest_type_size (hash));
}

static rboolean
r_ossl_kdf_hkdf_expand (RMsgDigestType hash, const ruint8 * prk,
    rsize prklen, const ruint8 * info, rsize infolen, ruint8 * out,
    rsize outlen)
{
  return r_ossl_kdf_hkdf (hash, EVP_KDF_HKDF_MODE_EXPAND_ONLY, NULL, 0,
      prk, prklen, info, infolen, out, outlen);
}

static const RKdfOps r_ossl_kdf = {
  r_ossl_kdf_pbkdf2,
  r_ossl_kdf_hkdf_extract,
  r_ossl_kdf_hkdf_expand,
};

const RKdfOps *
r_kdf_openssl_ops (void)
{
  return &r_ossl_kdf;
}
