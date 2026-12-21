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
#include <openssl/evp.h>
#include <openssl/rsa.h>

typedef struct {
  EVP_PKEY * pkey;
} ROsslRsa;

static rboolean
r_ossl_rsa_setup (rpointer state, const RRsaKeyParams * params)
{
  ROsslRsa * s = state;
  static const rchar * const names[] = {
    OSSL_PKEY_PARAM_RSA_N, OSSL_PKEY_PARAM_RSA_E, OSSL_PKEY_PARAM_RSA_D,
    OSSL_PKEY_PARAM_RSA_FACTOR1, OSSL_PKEY_PARAM_RSA_FACTOR2,
    OSSL_PKEY_PARAM_RSA_EXPONENT1, OSSL_PKEY_PARAM_RSA_EXPONENT2,
    OSSL_PKEY_PARAM_RSA_COEFFICIENT1,
  };
  const rmpint * values[] = {
    params->n, params->e, params->d, params->p, params->q,
    params->dp, params->dq, params->qp,
  };
  rsize count = 2;

  /* Every operation fails for these. */
  if (r_mpint_bits_used (params->n) > OPENSSL_RSA_MAX_MODULUS_BITS ||
      !r_mpint_isodd (params->n) ||
      r_mpint_ucmp (params->e, params->n) >= 0 ||
      (r_mpint_bits_used (params->n) > 3072 && r_mpint_bits_used (params->e) > 64))
    return FALSE;

  if (params->d != NULL) {
    count = 3;
    if (!r_mpint_iszero (params->p) && !r_mpint_iszero (params->q) &&
        !r_mpint_iszero (params->dp) && !r_mpint_iszero (params->dq) &&
        !r_mpint_iszero (params->qp))
      count = R_N_ELEMENTS (names);
  }

  s->pkey = r_ossl_pkey_from_mpints ("RSA",
      params->d != NULL ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY,
      names, values, count, 2);
  return s->pkey != NULL;
}

static void
r_ossl_rsa_clear (rpointer state)
{
  ROsslRsa * s = state;

  EVP_PKEY_free (s->pkey);
}

/* The front-end's width can exceed the modulus length; in < n, so the
 * extra leading bytes of in are zero, and out gets them back as zeros. */
static RCryptoResult
r_ossl_rsa_op (const ROsslRsa * s, rboolean private_op,
    const ruint8 * in, ruint8 * out, rsize size, RCryptoResult failed)
{
  EVP_PKEY_CTX * ctx = NULL;
  rsize nbytes = (rsize) EVP_PKEY_get_size (s->pkey);
  rsize off = size - nbytes, len = nbytes;
  ruint8 * buf;
  RCryptoResult ret = failed;

  if (nbytes == 0 || size < nbytes)
    return R_CRYPTO_INVAL;
  buf = r_alloca (nbytes);

  ERR_set_mark ();
  if ((ctx = EVP_PKEY_CTX_new_from_pkey (NULL, s->pkey, NULL)) == NULL) {
    ret = R_CRYPTO_ERROR;
  } else if ((private_op ? EVP_PKEY_decrypt_init (ctx) : EVP_PKEY_encrypt_init (ctx)) != 1 ||
      EVP_PKEY_CTX_set_rsa_padding (ctx, RSA_NO_PADDING) != 1) {
    ret = R_CRYPTO_NOT_AVAILABLE;
  } else if ((private_op ? EVP_PKEY_decrypt (ctx, buf, &len, in + off, nbytes) :
                    EVP_PKEY_encrypt (ctx, buf, &len, in + off, nbytes)) == 1 &&
      len == nbytes) {
    r_memset (out, 0, off);
    r_memcpy (out + off, buf, nbytes);
    ret = R_CRYPTO_OK;
  }

  r_ossl_err_discard ();

  r_memclear_secure (buf, nbytes);
  EVP_PKEY_CTX_free (ctx);
  return ret;
}

static RCryptoResult
r_ossl_rsa_public_op (rconstpointer state, const ruint8 * in, ruint8 * out,
    rsize size)
{
  return r_ossl_rsa_op (state, FALSE, in, out, size, R_CRYPTO_ENCRYPT_FAILED);
}

static RCryptoResult
r_ossl_rsa_private_op (rconstpointer state, RPrng * prng, const ruint8 * in,
    ruint8 * out, rsize size)
{
  (void) prng;
  return r_ossl_rsa_op (state, TRUE, in, out, size, R_CRYPTO_DECRYPT_FAILED);
}

static rboolean
r_ossl_rsa_keygen (rsize bits, const rmpint * e, const RRsaKeyGen * k)
{
  static const rchar * const names[] = {
    OSSL_PKEY_PARAM_RSA_N, OSSL_PKEY_PARAM_RSA_D,
    OSSL_PKEY_PARAM_RSA_FACTOR1, OSSL_PKEY_PARAM_RSA_FACTOR2,
    OSSL_PKEY_PARAM_RSA_EXPONENT1, OSSL_PKEY_PARAM_RSA_EXPONENT2,
    OSSL_PKEY_PARAM_RSA_COEFFICIENT1,
  };
  rmpint * values[] = { k->n, k->d, k->p, k->q, k->dp, k->dq, k->qp };
  EVP_PKEY_CTX * ctx = NULL;
  EVP_PKEY * pkey = NULL;
  OSSL_PARAM_BLD * bld;
  OSSL_PARAM * params = NULL;
  BIGNUM * bn = NULL;
  rboolean ok;
  rsize i;

  if ((bld = OSSL_PARAM_BLD_new ()) == NULL)
    return FALSE;
  ok = OSSL_PARAM_BLD_push_size_t (bld, OSSL_PKEY_PARAM_RSA_BITS, bits) == 1 &&
    r_ossl_param_push_mpint (bld, OSSL_PKEY_PARAM_RSA_E, e, FALSE, &bn) &&
    (params = OSSL_PARAM_BLD_to_param (bld)) != NULL &&
    (ctx = EVP_PKEY_CTX_new_from_name (NULL, "RSA", NULL)) != NULL &&
    EVP_PKEY_keygen_init (ctx) == 1 &&
    EVP_PKEY_CTX_set_params (ctx, params) == 1 &&
    EVP_PKEY_generate (ctx, &pkey) == 1;
  EVP_PKEY_CTX_free (ctx);
  OSSL_PARAM_free (params);
  OSSL_PARAM_BLD_free (bld);
  BN_clear_free (bn);
  bn = NULL;

  for (i = 0; ok && i < R_N_ELEMENTS (names); i++) {
    ok = EVP_PKEY_get_bn_param (pkey, names[i], &bn) == 1 &&
      r_ossl_bn_to_mpint (bn, values[i]);
    BN_clear_free (bn);
    bn = NULL;
  }

  EVP_PKEY_free (pkey);
  return ok && r_mpint_bits_used (k->n) == bits;
}

/* Draws its randomness from OpenSSL, not prng. */
static rboolean
r_ossl_rsa_generate (rsize bits, const rmpint * e, RPrng * prng,
    const RRsaKeyGen * k)
{
  rboolean ok;

  (void) prng;
  ERR_set_mark ();
  ok = r_ossl_rsa_keygen (bits, e, k);
  r_ossl_err_discard ();
  return ok;
}

static const RRsaOps r_ossl_rsa = {
  { sizeof (ROsslRsa), r_ossl_rsa_clear },
  r_ossl_rsa_generate,
  r_ossl_rsa_setup,
  r_ossl_rsa_public_op,
  r_ossl_rsa_private_op,
};

const RRsaOps *
r_rsa_openssl_ops (void)
{
  return &r_ossl_rsa;
}
