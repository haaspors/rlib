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
#include <openssl/dh.h>
#include <openssl/evp.h>

typedef struct {
  const rmpint * p;
  const rmpint * g;
  EVP_PKEY * pkey;
} ROsslDh;

/* Derivation fails for any other p. */
static rboolean
r_ossl_dh_takes_modulus (const rmpint * p)
{
  ruint bits = r_mpint_bits_used (p);

  return bits >= 512 && bits <= OPENSSL_DH_MAX_MODULUS_BITS && r_mpint_isodd (p);
}

static EVP_PKEY *
r_ossl_dh_pkey (const rmpint * p, const rmpint * g, const rmpint * y,
    const rmpint * x)
{
  const rchar * names[] = {
    OSSL_PKEY_PARAM_FFC_P, OSSL_PKEY_PARAM_FFC_G,
    OSSL_PKEY_PARAM_PUB_KEY, OSSL_PKEY_PARAM_PRIV_KEY,
  };
  const rmpint * values[] = { p, g, y, x };
  BIGNUM * bns[R_N_ELEMENTS (names)] = { NULL };
  rsize i, count = x != NULL ? 4 : 3;
  OSSL_PARAM_BLD * bld;
  OSSL_PARAM * params = NULL;
  EVP_PKEY_CTX * ctx = NULL;
  EVP_PKEY * pkey = NULL;
  rboolean ok;

  if ((bld = OSSL_PARAM_BLD_new ()) == NULL)
    return NULL;
  for (i = 0, ok = TRUE; ok && i < count; i++)
    ok = r_ossl_param_push_mpint (bld, names[i], values[i], i == 3, &bns[i]);

  if (ok && (params = OSSL_PARAM_BLD_to_param (bld)) != NULL &&
      (ctx = EVP_PKEY_CTX_new_from_name (NULL, "DH", NULL)) != NULL &&
      EVP_PKEY_fromdata_init (ctx) == 1) {
    if (EVP_PKEY_fromdata (ctx, &pkey,
          x != NULL ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, params) != 1)
      pkey = NULL;
  }

  EVP_PKEY_CTX_free (ctx);
  OSSL_PARAM_free (params);
  for (i = 0; i < count; i++)
    BN_clear_free (bns[i]);
  OSSL_PARAM_BLD_free (bld);
  return pkey;
}

static rboolean
r_ossl_dh_setup (rpointer state, const RDhKeyParams * params)
{
  ROsslDh * s = state;

  if (!r_ossl_dh_takes_modulus (params->p))
    return FALSE;
  s->p = params->p;
  s->g = params->g;
  return (s->pkey = r_ossl_dh_pkey (params->p, params->g, params->y, params->x)) != NULL;
}

static void
r_ossl_dh_clear (rpointer state)
{
  ROsslDh * s = state;

  EVP_PKEY_free (s->pkey);
}

static RCryptoResult
r_ossl_dh_derive (rconstpointer state, const rmpint * peer_y, ruint8 * out,
    rsize size)
{
  const ROsslDh * s = state;
  EVP_PKEY_CTX * ctx = NULL;
  EVP_PKEY * peer;
  rsize len = size;
  RCryptoResult ret = R_CRYPTO_ERROR;

  if ((peer = r_ossl_dh_pkey (s->p, s->g, peer_y, NULL)) == NULL)
    return R_CRYPTO_ERROR;

  if ((ctx = EVP_PKEY_CTX_new_from_pkey (NULL, s->pkey, NULL)) == NULL) {
    ret = R_CRYPTO_ERROR;
  } else if (EVP_PKEY_derive_init (ctx) != 1 ||
      EVP_PKEY_CTX_set_dh_pad (ctx, 1) != 1) {
    ret = R_CRYPTO_NOT_AVAILABLE;
  } else if (EVP_PKEY_derive_set_peer (ctx, peer) == 1 &&
      EVP_PKEY_derive (ctx, out, &len) == 1 && len == size) {
    ret = R_CRYPTO_OK;
  }

  EVP_PKEY_CTX_free (ctx);
  EVP_PKEY_free (peer);
  return ret;
}

static const RDhOps r_ossl_dh = {
  { sizeof (ROsslDh), r_ossl_dh_clear },
  r_ossl_dh_setup,
  r_ossl_dh_derive,
};

const RDhOps *
r_dh_openssl_ops (void)
{
  return &r_ossl_dh;
}
