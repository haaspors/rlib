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

typedef struct {
  EVP_MAC_CTX * ctx;
} ROsslHmac;

static rboolean
r_ossl_hmac_init_key (ROsslHmac * s, RMsgDigestType type, rconstpointer key,
    rsize keysize)
{
  static const ruint8 empty[1] = { 0 };
  const RMsgDigestOps * md;
  OSSL_PARAM params[2];
  EVP_MAC * mac;

  if ((md = r_msg_digest_openssl_ops (type)) == NULL || md->priv == NULL)
    return FALSE;
  if ((mac = EVP_MAC_fetch (NULL, "HMAC", NULL)) == NULL)
    return FALSE;
  s->ctx = EVP_MAC_CTX_new (mac);
  EVP_MAC_free (mac);
  if (s->ctx == NULL)
    return FALSE;

  params[0] = OSSL_PARAM_construct_utf8_string (OSSL_MAC_PARAM_DIGEST,
      (rchar *) md->priv, 0);
  params[1] = OSSL_PARAM_construct_end ();
  return EVP_MAC_init (s->ctx, keysize > 0 ? key : empty, keysize, params) == 1;
}

static rboolean
r_ossl_hmac_setup (rpointer state, RMsgDigestType type, rconstpointer key,
    rsize keysize)
{
  rboolean ok;

  ERR_set_mark ();
  ok = r_ossl_hmac_init_key (state, type, key, keysize);
  r_ossl_err_discard ();
  return ok;
}

/* A NULL key restarts the MAC on the key setup gave it. */
static rboolean
r_ossl_hmac_init (rpointer state)
{
  return EVP_MAC_init (((ROsslHmac *) state)->ctx, NULL, 0, NULL) == 1;
}

static rboolean
r_ossl_hmac_update (rpointer state, rconstpointer data, rsize size)
{
  return EVP_MAC_update (((ROsslHmac *) state)->ctx, data, size) == 1;
}

static rboolean
r_ossl_hmac_final (rpointer state, ruint8 * out, rsize size)
{
  size_t len = 0;

  return EVP_MAC_final (((ROsslHmac *) state)->ctx, out, &len, size) == 1 &&
    len == size;
}

static void
r_ossl_hmac_clear (rpointer state)
{
  EVP_MAC_CTX_free (((ROsslHmac *) state)->ctx);
}

static const RHmacOps r_ossl_hmac = {
  sizeof (ROsslHmac),
  r_ossl_hmac_setup,
  r_ossl_hmac_init,
  r_ossl_hmac_update,
  r_ossl_hmac_final,
  r_ossl_hmac_clear,
};

const RHmacOps *
r_hmac_openssl_ops (void)
{
  return &r_ossl_hmac;
}
