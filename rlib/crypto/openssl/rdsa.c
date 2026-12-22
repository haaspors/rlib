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
  static const rchar * const names[] = {
    OSSL_PKEY_PARAM_FFC_P, OSSL_PKEY_PARAM_FFC_Q, OSSL_PKEY_PARAM_FFC_G,
    OSSL_PKEY_PARAM_PUB_KEY, OSSL_PKEY_PARAM_PRIV_KEY,
  };
  const rmpint * values[] = {
    params->p, params->q, params->g, params->y, params->x,
  };
  ruint qbits = r_mpint_bits_used (params->q);

  /* Signing and verifying fail for these. */
  if ((qbits != 160 && qbits != 224 && qbits != 256) ||
      r_mpint_bits_used (params->p) > OPENSSL_DSA_MAX_MODULUS_BITS ||
      !r_mpint_isodd (params->p))
    return FALSE;

  s->pkey = r_ossl_pkey_from_mpints ("DSA",
      params->x != NULL ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY,
      names, values, params->x != NULL ? 5 : 4, 4);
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

  (void) prng;
  return r_ossl_pkey_sign_hash (s->pkey, hash, hashsize, sig, sigsize);
}

static RCryptoResult
r_ossl_dsa_verify (rconstpointer state, const ruint8 * hash, rsize hashsize,
    rconstpointer sig, rsize sigsize, const rmpint * r, const rmpint * s)
{
  const ROsslDsa * st = state;

  (void) r;
  (void) s;
  return r_ossl_pkey_verify_hash (st->pkey, hash, hashsize, sig, sigsize);
}

static rboolean
r_ossl_dsa_keygen (rsize L, rsize N, const RDsaKeyGen * k)
{
  EVP_PKEY_CTX * ctx, * kctx = NULL;
  EVP_PKEY * params = NULL, * pkey = NULL;
  OSSL_PARAM bits[4];
  size_t pbits = L, qbits = N;
  rboolean ok;

  bits[0] = OSSL_PARAM_construct_size_t (OSSL_PKEY_PARAM_FFC_PBITS, &pbits);
  bits[1] = OSSL_PARAM_construct_size_t (OSSL_PKEY_PARAM_FFC_QBITS, &qbits);
  bits[2] = OSSL_PARAM_construct_utf8_string (OSSL_PKEY_PARAM_FFC_TYPE,
      (rchar *) "fips186_4", 0);
  bits[3] = OSSL_PARAM_construct_end ();

  if ((ctx = EVP_PKEY_CTX_new_from_name (NULL, "DSA", NULL)) == NULL)
    return FALSE;
  ok = EVP_PKEY_paramgen_init (ctx) == 1 &&
    EVP_PKEY_CTX_set_params (ctx, bits) == 1 &&
    EVP_PKEY_generate (ctx, &params) == 1 &&
    (kctx = EVP_PKEY_CTX_new_from_pkey (NULL, params, NULL)) != NULL &&
    EVP_PKEY_keygen_init (kctx) == 1 &&
    EVP_PKEY_generate (kctx, &pkey) == 1 &&
    r_ossl_pkey_get_mpint (pkey, OSSL_PKEY_PARAM_FFC_P, k->p) &&
    r_ossl_pkey_get_mpint (pkey, OSSL_PKEY_PARAM_FFC_Q, k->q) &&
    r_ossl_pkey_get_mpint (pkey, OSSL_PKEY_PARAM_FFC_G, k->g) &&
    r_ossl_pkey_get_mpint (pkey, OSSL_PKEY_PARAM_PUB_KEY, k->y) &&
    r_ossl_pkey_get_mpint (pkey, OSSL_PKEY_PARAM_PRIV_KEY, k->x);

  EVP_PKEY_free (pkey);
  EVP_PKEY_CTX_free (kctx);
  EVP_PKEY_free (params);
  EVP_PKEY_CTX_free (ctx);
  return ok;
}

/* Draws its randomness from OpenSSL, not prng. */
static rboolean
r_ossl_dsa_generate (rsize L, rsize N, RPrng * prng, const RDsaKeyGen * k)
{
  rboolean ok;

  (void) prng;
  ERR_set_mark ();
  ok = r_ossl_dsa_keygen (L, N, k);
  r_ossl_err_discard ();
  return ok;
}

/* y = g^x mod p for an odd p, constant time in x. Unlike DH, DSA has no
 * operation that gives this in a provider. */
static rboolean
r_ossl_dsa_public_from_private (const rmpint * p, const rmpint * q,
    const rmpint * g, const rmpint * x, rmpint * y)
{
  BIGNUM * bp, * bg, * bx, * by = NULL;
  BN_CTX * ctx = NULL;
  rboolean ok;

  (void) q;
  if (r_mpint_bits_used (p) > OPENSSL_DSA_MAX_MODULUS_BITS)
    return FALSE;

  ERR_set_mark ();
  bp = r_ossl_bn_from_mpint (p, FALSE);
  bg = r_ossl_bn_from_mpint (g, FALSE);
  bx = r_ossl_bn_from_mpint (x, TRUE);
  ok = bp != NULL && bg != NULL && bx != NULL &&
    (by = BN_new ()) != NULL && (ctx = BN_CTX_secure_new ()) != NULL &&
    BN_mod_exp_mont_consttime (by, bg, bx, bp, ctx, NULL) == 1 &&
    r_ossl_bn_to_mpint (by, y);

  BN_CTX_free (ctx);
  BN_free (by);
  BN_clear_free (bx);
  BN_free (bg);
  BN_free (bp);
  r_ossl_err_discard ();
  return ok;
}

static const RDsaOps r_ossl_dsa = {
  { sizeof (ROsslDsa), r_ossl_dsa_clear },
  r_ossl_dsa_generate,
  r_ossl_dsa_public_from_private,
  r_ossl_dsa_setup,
  r_ossl_dsa_sign,
  r_ossl_dsa_verify,
};

const RDsaOps *
r_dsa_openssl_ops (void)
{
  return &r_ossl_dsa;
}
