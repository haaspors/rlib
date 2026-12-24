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

#include <openssl/err.h>
#include <openssl/evp.h>

typedef struct {
  EVP_PKEY * pkey;
} ROsslEdDsa;

typedef struct {
  const rchar * name;
  rsize keysize;
  rsize sigsize;
} ROsslEdDsaAlgo;

static const ROsslEdDsaAlgo r_ossl_ed25519_algo = { "ED25519", 32, 64 };
static const ROsslEdDsaAlgo r_ossl_ed448_algo = { "ED448", 57, 114 };

static void
r_ossl_eddsa_clear (rpointer state)
{
  ROsslEdDsa * s = state;

  EVP_PKEY_free (s->pkey);
}

static rboolean
r_ossl_eddsa_setup_public (const ROsslEdDsaAlgo * algo, rpointer state,
    const ruint8 * pub)
{
  ROsslEdDsa * s = state;

  ERR_set_mark ();
  s->pkey = EVP_PKEY_new_raw_public_key_ex (NULL, algo->name, NULL, pub,
      algo->keysize);
  r_ossl_err_discard ();
  return s->pkey != NULL;
}

static rboolean
r_ossl_eddsa_setup_private (const ROsslEdDsaAlgo * algo, rpointer state,
    const ruint8 * seed, ruint8 * pub)
{
  ROsslEdDsa * s = state;
  rsize len = algo->keysize;
  rboolean ok;

  ERR_set_mark ();
  ok = (s->pkey = EVP_PKEY_new_raw_private_key_ex (NULL, algo->name, NULL,
          seed, algo->keysize)) != NULL &&
    EVP_PKEY_get_raw_public_key (s->pkey, pub, &len) == 1 && len == algo->keysize;
  r_ossl_err_discard ();
  return ok;
}

static RCryptoResult
r_ossl_eddsa_sign (const ROsslEdDsaAlgo * algo, rconstpointer state,
    const ruint8 * msg, rsize size, ruint8 * sig)
{
  const ROsslEdDsa * s = state;
  static const ruint8 empty[1] = { 0 };
  EVP_MD_CTX * ctx;
  rsize siglen = algo->sigsize;
  RCryptoResult ret;

  ERR_set_mark ();
  if ((ctx = EVP_MD_CTX_new ()) == NULL) {
    r_ossl_err_discard ();
    return R_CRYPTO_ERROR;
  }
  if (EVP_DigestSignInit_ex (ctx, NULL, NULL, NULL, NULL, s->pkey, NULL) != 1)
    ret = R_CRYPTO_NOT_AVAILABLE;
  else if (EVP_DigestSign (ctx, sig, &siglen, msg != NULL ? msg : empty, size) == 1 &&
      siglen == algo->sigsize)
    ret = R_CRYPTO_OK;
  else
    ret = R_CRYPTO_SIGN_FAILED;
  r_ossl_err_discard ();
  EVP_MD_CTX_free (ctx);
  return ret;
}

static RCryptoResult
r_ossl_eddsa_verify (const ROsslEdDsaAlgo * algo, rconstpointer state,
    const ruint8 * msg, rsize size, const ruint8 * sig)
{
  const ROsslEdDsa * s = state;
  static const ruint8 empty[1] = { 0 };
  EVP_MD_CTX * ctx;
  RCryptoResult ret;

  ERR_set_mark ();
  if ((ctx = EVP_MD_CTX_new ()) == NULL) {
    r_ossl_err_discard ();
    return R_CRYPTO_ERROR;
  }
  if (EVP_DigestVerifyInit_ex (ctx, NULL, NULL, NULL, NULL, s->pkey, NULL) != 1) {
    ret = R_CRYPTO_NOT_AVAILABLE;
  } else {
    ret = EVP_DigestVerify (ctx, sig, algo->sigsize,
        msg != NULL ? msg : empty, size) == 1 ?
      R_CRYPTO_OK : R_CRYPTO_VERIFY_FAILED;
  }
  r_ossl_err_discard ();
  EVP_MD_CTX_free (ctx);
  return ret;
}

#define R_OSSL_EDDSA_OPS(n)                                                   \
static rboolean                                                               \
r_ossl_##n##_generate (RPrng * prng, ruint8 * seed)                           \
{                                                                             \
  (void) prng;                                                                \
  return r_ossl_raw_keygen (r_ossl_##n##_algo.name, seed,                     \
      r_ossl_##n##_algo.keysize);                                             \
}                                                                             \
static rboolean                                                               \
r_ossl_##n##_setup_public (rpointer state, const ruint8 * pub)                \
{                                                                             \
  return r_ossl_eddsa_setup_public (&r_ossl_##n##_algo, state, pub);          \
}                                                                             \
static rboolean                                                               \
r_ossl_##n##_setup_private (rpointer state, const ruint8 * seed, ruint8 * pub)\
{                                                                             \
  return r_ossl_eddsa_setup_private (&r_ossl_##n##_algo, state, seed, pub);   \
}                                                                             \
static RCryptoResult                                                          \
r_ossl_##n##_sign (rconstpointer state, const ruint8 * msg, rsize size,       \
    ruint8 * sig)                                                             \
{                                                                             \
  return r_ossl_eddsa_sign (&r_ossl_##n##_algo, state, msg, size, sig);       \
}                                                                             \
static RCryptoResult                                                          \
r_ossl_##n##_verify (rconstpointer state, const ruint8 * msg, rsize size,     \
    const ruint8 * sig)                                                       \
{                                                                             \
  return r_ossl_eddsa_verify (&r_ossl_##n##_algo, state, msg, size, sig);     \
}                                                                             \
static rboolean                                                               \
r_ossl_##n##_available (void)                                                 \
{                                                                             \
  return r_ossl_signature_available (r_ossl_##n##_algo.name);                 \
}                                                                             \
static const REdDsaOps r_ossl_##n = {                                         \
  { sizeof (ROsslEdDsa), r_ossl_eddsa_clear },                                \
  r_ossl_##n##_generate,                                                      \
  r_ossl_##n##_setup_public, r_ossl_##n##_setup_private,                      \
  r_ossl_##n##_sign, r_ossl_##n##_verify, r_ossl_##n##_available,             \
};                                                                            \
const REdDsaOps *                                                             \
r_##n##_openssl_ops (void)                                                    \
{                                                                             \
  return &r_ossl_##n;                                                         \
}

R_OSSL_EDDSA_OPS (ed25519)
R_OSSL_EDDSA_OPS (ed448)
