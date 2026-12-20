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
  const rchar * names[] = {
    OSSL_PKEY_PARAM_RSA_N, OSSL_PKEY_PARAM_RSA_E, OSSL_PKEY_PARAM_RSA_D,
    OSSL_PKEY_PARAM_RSA_FACTOR1, OSSL_PKEY_PARAM_RSA_FACTOR2,
    OSSL_PKEY_PARAM_RSA_EXPONENT1, OSSL_PKEY_PARAM_RSA_EXPONENT2,
    OSSL_PKEY_PARAM_RSA_COEFFICIENT1,
  };
  const rmpint * values[] = {
    params->n, params->e, params->d, params->p, params->q,
    params->dp, params->dq, params->qp,
  };
  BIGNUM * bns[R_N_ELEMENTS (names)] = { NULL };
  OSSL_PARAM_BLD * bld;
  OSSL_PARAM * ossl = NULL;
  EVP_PKEY_CTX * ctx = NULL;
  rsize i, count = 2;
  rboolean ok;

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

  if ((bld = OSSL_PARAM_BLD_new ()) == NULL)
    return FALSE;
  for (i = 0, ok = TRUE; ok && i < count; i++)
    ok = r_ossl_param_push_mpint (bld, names[i], values[i], i >= 2, &bns[i]);

  if (ok && (ossl = OSSL_PARAM_BLD_to_param (bld)) != NULL &&
      (ctx = EVP_PKEY_CTX_new_from_name (NULL, "RSA", NULL)) != NULL &&
      EVP_PKEY_fromdata_init (ctx) == 1) {
    if (EVP_PKEY_fromdata (ctx, &s->pkey,
          params->d != NULL ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, ossl) != 1)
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
  EVP_PKEY_CTX * ctx;
  rsize nbytes = (rsize) EVP_PKEY_get_size (s->pkey);
  rsize off = size - nbytes, len = nbytes;
  ruint8 * buf;
  RCryptoResult ret = failed;

  if (nbytes == 0 || size < nbytes)
    return R_CRYPTO_INVAL;
  if ((ctx = EVP_PKEY_CTX_new_from_pkey (NULL, s->pkey, NULL)) == NULL)
    return failed;
  buf = r_alloca (nbytes);

  if ((private_op ? EVP_PKEY_decrypt_init (ctx) : EVP_PKEY_encrypt_init (ctx)) != 1 ||
      EVP_PKEY_CTX_set_rsa_padding (ctx, RSA_NO_PADDING) != 1) {
    ret = R_CRYPTO_NOT_AVAILABLE;
  } else if ((private_op ? EVP_PKEY_decrypt (ctx, buf, &len, in + off, nbytes) :
                    EVP_PKEY_encrypt (ctx, buf, &len, in + off, nbytes)) == 1 &&
      len == nbytes) {
    r_memset (out, 0, off);
    r_memcpy (out + off, buf, nbytes);
    ret = R_CRYPTO_OK;
  }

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

static const RRsaOps r_ossl_rsa = {
  { sizeof (ROsslRsa), r_ossl_rsa_clear },
  r_ossl_rsa_setup,
  r_ossl_rsa_public_op,
  r_ossl_rsa_private_op,
};

const RRsaOps *
r_rsa_openssl_ops (void)
{
  return &r_ossl_rsa;
}
