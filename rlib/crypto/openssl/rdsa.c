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
#include <openssl/dsa.h>
#include <openssl/evp.h>

typedef struct {
  EVP_PKEY * pkey;
} ROsslDsa;

static rboolean
r_ossl_dsa_setup (rpointer state, const RDsaKeyParams * params)
{
  ROsslDsa * s = state;
  const rchar * names[] = {
    OSSL_PKEY_PARAM_FFC_P, OSSL_PKEY_PARAM_FFC_Q, OSSL_PKEY_PARAM_FFC_G,
    OSSL_PKEY_PARAM_PUB_KEY, OSSL_PKEY_PARAM_PRIV_KEY,
  };
  const rmpint * values[] = {
    params->p, params->q, params->g, params->y, params->x,
  };
  BIGNUM * bns[R_N_ELEMENTS (names)] = { NULL };
  rsize i, count = params->x != NULL ? 5 : 4;
  ruint qbits;
  OSSL_PARAM_BLD * bld;
  OSSL_PARAM * ossl = NULL;
  EVP_PKEY_CTX * ctx = NULL;
  rboolean ok;

  /* Signing and verifying fail for these. */
  qbits = r_mpint_bits_used (params->q);
  if ((qbits != 160 && qbits != 224 && qbits != 256) ||
      r_mpint_bits_used (params->p) > OPENSSL_DSA_MAX_MODULUS_BITS ||
      !r_mpint_isodd (params->p))
    return FALSE;

  if ((bld = OSSL_PARAM_BLD_new ()) == NULL)
    return FALSE;
  for (i = 0, ok = TRUE; ok && i < count; i++)
    ok = r_ossl_param_push_mpint (bld, names[i], values[i], i == 4, &bns[i]);

  if (ok && (ossl = OSSL_PARAM_BLD_to_param (bld)) != NULL &&
      (ctx = EVP_PKEY_CTX_new_from_name (NULL, "DSA", NULL)) != NULL &&
      EVP_PKEY_fromdata_init (ctx) == 1) {
    if (EVP_PKEY_fromdata (ctx, &s->pkey,
          params->x != NULL ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, ossl) != 1)
      s->pkey = NULL;
  }

  EVP_PKEY_CTX_free (ctx);
  OSSL_PARAM_free (ossl);
  for (i = 0; i < count; i++)
    BN_clear_free (bns[i]);
  OSSL_PARAM_BLD_free (bld);
  return s->pkey != NULL;
}

static void
r_ossl_dsa_clear (rpointer state)
{
  ROsslDsa * s = state;

  EVP_PKEY_free (s->pkey);
}

static RCryptoResult
r_ossl_dsa_sign (rconstpointer state, RPrng * prng,
    const ruint8 * hash, rsize hashsize, ruint8 * sig, rsize * sigsize)
{
  const ROsslDsa * s = state;
  EVP_PKEY_CTX * ctx;
  ruint8 * buf = NULL;
  rsize len = 0;
  RCryptoResult ret = R_CRYPTO_SIGN_FAILED;

  (void) prng;

  if ((ctx = EVP_PKEY_CTX_new_from_pkey (NULL, s->pkey, NULL)) == NULL)
    return R_CRYPTO_SIGN_FAILED;
  if (EVP_PKEY_sign_init (ctx) != 1)
    ret = R_CRYPTO_NOT_AVAILABLE;
  else if (EVP_PKEY_sign (ctx, NULL, &len, hash, hashsize) == 1 &&
      (buf = r_malloc (len)) != NULL &&
      EVP_PKEY_sign (ctx, buf, &len, hash, hashsize) == 1) {
    if (*sigsize < len) {
      ret = R_CRYPTO_BUFFER_TOO_SMALL;
    } else {
      r_memcpy (sig, buf, len);
      *sigsize = len;
      ret = R_CRYPTO_OK;
    }
  }

  r_free (buf);
  EVP_PKEY_CTX_free (ctx);
  return ret;
}

static RCryptoResult
r_ossl_dsa_verify (rconstpointer state, const ruint8 * hash, rsize hashsize,
    rconstpointer sig, rsize sigsize, const rmpint * r, const rmpint * s)
{
  const ROsslDsa * st = state;
  EVP_PKEY_CTX * ctx;
  RCryptoResult ret = R_CRYPTO_VERIFY_FAILED;

  (void) r;
  (void) s;

  if ((ctx = EVP_PKEY_CTX_new_from_pkey (NULL, st->pkey, NULL)) == NULL)
    return R_CRYPTO_ERROR;
  if (EVP_PKEY_verify_init (ctx) != 1)
    ret = R_CRYPTO_NOT_AVAILABLE;
  else if (EVP_PKEY_verify (ctx, sig, sigsize, hash, hashsize) == 1)
    ret = R_CRYPTO_OK;
  EVP_PKEY_CTX_free (ctx);
  return ret;
}

static const RDsaOps r_ossl_dsa = {
  { sizeof (ROsslDsa), r_ossl_dsa_clear },
  r_ossl_dsa_setup,
  r_ossl_dsa_sign,
  r_ossl_dsa_verify,
};

const RDsaOps *
r_dsa_openssl_ops (void)
{
  return &r_ossl_dsa;
}
