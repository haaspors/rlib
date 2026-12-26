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
  rboolean apart;       /* The private exponent doesn't belong to the public one. */
} ROsslRsa;

static rboolean r_ossl_rsa_try_exponents (ROsslRsa * s);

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
  if (s->pkey == NULL)
    return FALSE;
  s->apart = FALSE;
  if (params->d != NULL && !r_ossl_rsa_try_exponents (s)) {
    EVP_PKEY_free (s->pkey);
    s->pkey = NULL;
    return FALSE;
  }
  return TRUE;
}

static void
r_ossl_rsa_clear (rpointer state)
{
  ROsslRsa * s = state;

  EVP_PKEY_free (s->pkey);
}

static rboolean
r_ossl_rsa_size_ok (const ROsslRsa * s, rsize size)
{
  return (rsize) EVP_PKEY_get_size (s->pkey) == size;
}

static RCryptoResult
r_ossl_rsa_op (const ROsslRsa * s, rboolean private_op,
    const ruint8 * in, ruint8 * out, rsize size, RCryptoResult failed)
{
  EVP_PKEY_CTX * ctx = NULL;
  rsize len = size;
  ruint8 * buf;
  RCryptoResult ret = failed;

  if (!r_ossl_rsa_size_ok (s, size))
    return R_CRYPTO_INVAL;
  buf = r_alloca (size);

  ERR_set_mark ();
  if ((ctx = EVP_PKEY_CTX_new_from_pkey (NULL, s->pkey, NULL)) == NULL) {
    ret = R_CRYPTO_ERROR;
  } else if ((private_op ? EVP_PKEY_decrypt_init (ctx) : EVP_PKEY_encrypt_init (ctx)) != 1 ||
      EVP_PKEY_CTX_set_rsa_padding (ctx, RSA_NO_PADDING) != 1) {
    ret = R_CRYPTO_NOT_AVAILABLE;
  } else if ((private_op ? EVP_PKEY_decrypt (ctx, buf, &len, in, size) :
                    EVP_PKEY_encrypt (ctx, buf, &len, in, size)) == 1 &&
      len == size) {
    r_memcpy (out, buf, size);
    ret = R_CRYPTO_OK;
  }

  ret = r_ossl_err_result (ret);

  r_memclear_secure (buf, size);
  EVP_PKEY_CTX_free (ctx);
  return ret;
}

/* OpenSSL decrypts to garbage if they are apart, and says nothing about it. To check each
 * result would show in the time it takes, so this is done once, when the key is made. FALSE if
 * there was no memory to find out. */
static rboolean
r_ossl_rsa_try_exponents (ROsslRsa * s)
{
  rsize size;
  ruint8 * in, * out;
  RCryptoResult ret;

  /* The size is looked up when the key is made, and that too can fail. */
  ERR_set_mark ();
  size = (rsize) EVP_PKEY_get_size (s->pkey);
  ERR_pop_to_mark ();
  if (size == 0)
    return FALSE;
  in = r_alloca0 (size);
  out = r_alloca (size);
  in[size - 1] = 2;
  if ((ret = r_ossl_rsa_op (s, TRUE, in, out, size, R_CRYPTO_DECRYPT_FAILED)) == R_CRYPTO_OK &&
      (ret = r_ossl_rsa_op (s, FALSE, out, out, size, R_CRYPTO_ENCRYPT_FAILED)) == R_CRYPTO_OK)
    s->apart = r_memcmp (in, out, size) != 0;
  return ret != R_CRYPTO_ERROR;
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
  const ROsslRsa * s = state;

  (void) prng;
  if (R_UNLIKELY (s->apart))
    return R_CRYPTO_DECRYPT_FAILED;
  return r_ossl_rsa_op (s, TRUE, in, out, size, R_CRYPTO_DECRYPT_FAILED);
}

typedef enum {
  R_OSSL_RSA_ENCRYPT,
  R_OSSL_RSA_DECRYPT,
  R_OSSL_RSA_SIGN,
  R_OSSL_RSA_RECOVER,
  R_OSSL_RSA_VERIFY,
} ROsslRsaOp;

static rchar *
r_ossl_rsa_digest_name (RMsgDigestType mdtype)
{
  const RMsgDigestOps * md = r_msg_digest_openssl_ops (mdtype);

  return md != NULL ? (rchar *) md->priv : NULL;
}

/* Only PSS takes pss, and only OAEP takes oaep.
 * PKCS#1 v1.5 decryption reports bad padding instead of returning a
 * synthetic message. Call inside an ERR mark; NULL sets *ret. */
static EVP_PKEY_CTX *
r_ossl_rsa_ctx_new (const ROsslRsa * s, ROsslRsaOp op, int padding,
    const RRsaPssParams * pss, const RRsaOaepParams * oaep, RCryptoResult * ret)
{
  EVP_PKEY_CTX * ctx;
  OSSL_PARAM params[4], * p = params;
  unsigned int implicit = 0;
  rchar * md, * mgf1;
  int r = 0, saltlen;

  if (padding == RSA_PKCS1_PSS_PADDING) {
    if ((md = r_ossl_rsa_digest_name (pss->mdtype)) == NULL ||
        (mgf1 = r_ossl_rsa_digest_name (pss->mgf1)) == NULL) {
      *ret = R_CRYPTO_NOT_AVAILABLE;
      return NULL;
    }
    *p++ = OSSL_PARAM_construct_utf8_string (OSSL_SIGNATURE_PARAM_DIGEST, md, 0);
    *p++ = OSSL_PARAM_construct_utf8_string (OSSL_SIGNATURE_PARAM_MGF1_DIGEST, mgf1, 0);
    saltlen = (int) pss->saltlen;
    *p++ = OSSL_PARAM_construct_int (OSSL_SIGNATURE_PARAM_PSS_SALTLEN, &saltlen);
  } else if (padding == RSA_PKCS1_OAEP_PADDING) {
    if ((md = r_ossl_rsa_digest_name (oaep->mdtype)) == NULL ||
        (mgf1 = r_ossl_rsa_digest_name (oaep->mgf1)) == NULL) {
      *ret = R_CRYPTO_NOT_AVAILABLE;
      return NULL;
    }
    *p++ = OSSL_PARAM_construct_utf8_string (OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST, md, 0);
    *p++ = OSSL_PARAM_construct_utf8_string (OSSL_ASYM_CIPHER_PARAM_MGF1_DIGEST, mgf1, 0);
    if (oaep->labelsize > 0)
      *p++ = OSSL_PARAM_construct_octet_string (OSSL_ASYM_CIPHER_PARAM_OAEP_LABEL,
          (rpointer) oaep->label, oaep->labelsize);
  } else if (op == R_OSSL_RSA_DECRYPT) {
    *p++ = OSSL_PARAM_construct_uint (OSSL_ASYM_CIPHER_PARAM_IMPLICIT_REJECTION,
        &implicit);
  }
  *p = OSSL_PARAM_construct_end ();

  if ((ctx = EVP_PKEY_CTX_new_from_pkey (NULL, s->pkey, NULL)) == NULL) {
    *ret = R_CRYPTO_ERROR;
    return NULL;
  }

  switch (op) {
    case R_OSSL_RSA_ENCRYPT: r = EVP_PKEY_encrypt_init (ctx); break;
    case R_OSSL_RSA_DECRYPT: r = EVP_PKEY_decrypt_init (ctx); break;
    case R_OSSL_RSA_SIGN:    r = EVP_PKEY_sign_init (ctx); break;
    case R_OSSL_RSA_RECOVER: r = EVP_PKEY_verify_recover_init (ctx); break;
    case R_OSSL_RSA_VERIFY:  r = EVP_PKEY_verify_init (ctx); break;
  }

  if (r != 1 || EVP_PKEY_CTX_set_rsa_padding (ctx, padding) != 1 ||
      (p != params && EVP_PKEY_CTX_set_params (ctx, params) != 1)) {
    EVP_PKEY_CTX_free (ctx);
    *ret = R_CRYPTO_NOT_AVAILABLE;
    return NULL;
  }
  return ctx;
}

static RCryptoResult
r_ossl_rsa_encrypt (const ROsslRsa * s, int padding,
    const RRsaOaepParams * oaep, const ruint8 * m, rsize msize, ruint8 * out, rsize size)
{
  EVP_PKEY_CTX * ctx;
  RCryptoResult ret = R_CRYPTO_ENCRYPT_FAILED;
  rsize len;

  if (!r_ossl_rsa_size_ok (s, size))
    return R_CRYPTO_INVAL;

  ERR_set_mark ();
  if ((ctx = r_ossl_rsa_ctx_new (s, R_OSSL_RSA_ENCRYPT, padding,
          NULL, oaep, &ret)) != NULL) {
    len = size;
    if (EVP_PKEY_encrypt (ctx, out, &len, m, msize) == 1 && len == size)
      ret = R_CRYPTO_OK;
    EVP_PKEY_CTX_free (ctx);
  }
  ret = r_ossl_err_result (ret);
  return ret;
}

static RCryptoResult
r_ossl_rsa_decrypt (const ROsslRsa * s, int padding,
    const RRsaOaepParams * oaep, const ruint8 * in, rsize size, ruint8 * out, rsize * outsize)
{
  EVP_PKEY_CTX * ctx;
  RCryptoResult ret = R_CRYPTO_INVALID_PADDING;
  rsize len;
  ruint8 * buf;

  if (!r_ossl_rsa_size_ok (s, size))
    return R_CRYPTO_INVAL;
  if (R_UNLIKELY (s->apart))
    return R_CRYPTO_DECRYPT_FAILED;
  buf = r_alloca (size);

  ERR_set_mark ();
  if ((ctx = r_ossl_rsa_ctx_new (s, R_OSSL_RSA_DECRYPT, padding,
          NULL, oaep, &ret)) != NULL) {
    len = size;
    if (EVP_PKEY_decrypt (ctx, buf, &len, in, size) == 1) {
      if (len > *outsize) {
        ret = R_CRYPTO_BUFFER_TOO_SMALL;
      } else {
        r_memcpy (out, buf, len);
        *outsize = len;
        ret = R_CRYPTO_OK;
      }
    }
    EVP_PKEY_CTX_free (ctx);
  }
  ret = r_ossl_err_result (ret);

  r_memclear_secure (buf, size);
  return ret;
}

static RCryptoResult
r_ossl_rsa_pkcs1_encrypt (rconstpointer state, RPrng * prng,
    const ruint8 * m, rsize msize, ruint8 * out, rsize size)
{
  (void) prng;
  return r_ossl_rsa_encrypt (state, RSA_PKCS1_PADDING, NULL, m, msize, out, size);
}

static RCryptoResult
r_ossl_rsa_pkcs1_decrypt (rconstpointer state, const ruint8 * in,
    rsize size, ruint8 * out, rsize * outsize)
{
  return r_ossl_rsa_decrypt (state, RSA_PKCS1_PADDING, NULL, in, size, out, outsize);
}

static RCryptoResult
r_ossl_rsa_oaep_encrypt (rconstpointer state, RPrng * prng,
    const RRsaOaepParams * oaep, const ruint8 * m, rsize msize,
    ruint8 * out, rsize size)
{
  (void) prng;
  return r_ossl_rsa_encrypt (state, RSA_PKCS1_OAEP_PADDING, oaep, m, msize, out, size);
}

static RCryptoResult
r_ossl_rsa_oaep_decrypt (rconstpointer state, const RRsaOaepParams * oaep,
    const ruint8 * in, rsize size, ruint8 * out, rsize * outsize)
{
  return r_ossl_rsa_decrypt (state, RSA_PKCS1_OAEP_PADDING, oaep, in, size, out, outsize);
}

static RCryptoResult
r_ossl_rsa_verify (const ROsslRsa * s, int padding, const RRsaPssParams * pss,
    const ruint8 * t, rsize tsize, const ruint8 * sig, rsize size)
{
  EVP_PKEY_CTX * ctx;
  RCryptoResult ret = R_CRYPTO_VERIFY_FAILED;

  if (!r_ossl_rsa_size_ok (s, size))
    return R_CRYPTO_VERIFY_FAILED;

  ERR_set_mark ();
  if ((ctx = r_ossl_rsa_ctx_new (s, R_OSSL_RSA_VERIFY, padding, pss, NULL, &ret)) != NULL) {
    if (EVP_PKEY_verify (ctx, sig, size, t, tsize) == 1)
      ret = R_CRYPTO_OK;
    EVP_PKEY_CTX_free (ctx);
  }
  ret = r_ossl_err_result (ret);
  return ret;
}

/* OpenSSL signs with a private exponent that doesn't belong to the public one, so the
 * signature only gets out if it is right. */
static RCryptoResult
r_ossl_rsa_sign (const ROsslRsa * s, int padding, const RRsaPssParams * pss,
    const ruint8 * t, rsize tsize, ruint8 * sig, rsize size)
{
  EVP_PKEY_CTX * ctx;
  RCryptoResult ret = R_CRYPTO_SIGN_FAILED;
  rsize len;
  ruint8 * buf;

  if (!r_ossl_rsa_size_ok (s, size))
    return R_CRYPTO_INVAL;
  buf = r_alloca (size);

  ERR_set_mark ();
  if ((ctx = r_ossl_rsa_ctx_new (s, R_OSSL_RSA_SIGN, padding, pss, NULL, &ret)) != NULL) {
    len = size;
    if (EVP_PKEY_sign (ctx, buf, &len, t, tsize) == 1 && len == size &&
        (ret = r_ossl_rsa_verify (s, padding, pss, t, tsize, buf, size)) == R_CRYPTO_OK)
      r_memcpy (sig, buf, size);
    EVP_PKEY_CTX_free (ctx);
  }
  ret = r_ossl_err_result (ret);

  r_memclear_secure (buf, size);
  return ret;
}

/* Without a digest the signature covers t as given. */
static RCryptoResult
r_ossl_rsa_pkcs1_sign (rconstpointer state, RPrng * prng,
    const ruint8 * t, rsize tsize, ruint8 * sig, rsize size)
{
  (void) prng;
  return r_ossl_rsa_sign (state, RSA_PKCS1_PADDING, NULL,
      t, tsize, sig, size);
}

static RCryptoResult
r_ossl_rsa_pkcs1_recover (rconstpointer state, const ruint8 * sig,
    rsize size, ruint8 * t, rsize * tsize)
{
  EVP_PKEY_CTX * ctx;
  RCryptoResult ret = R_CRYPTO_VERIFY_FAILED;
  rsize len;

  if (!r_ossl_rsa_size_ok (state, size))
    return R_CRYPTO_VERIFY_FAILED;

  ERR_set_mark ();
  if ((ctx = r_ossl_rsa_ctx_new (state, R_OSSL_RSA_RECOVER, RSA_PKCS1_PADDING,
          NULL, NULL, &ret)) != NULL) {
    len = size;
    if (EVP_PKEY_verify_recover (ctx, t, &len, sig, size) == 1) {
      *tsize = len;
      ret = R_CRYPTO_OK;
    }
    EVP_PKEY_CTX_free (ctx);
  }
  ret = r_ossl_err_result (ret);
  return ret;
}

static RCryptoResult
r_ossl_rsa_pss_sign (rconstpointer state, RPrng * prng,
    const RRsaPssParams * pss, const ruint8 * hash, rsize hlen,
    ruint8 * sig, rsize size)
{
  (void) prng;
  return r_ossl_rsa_sign (state, RSA_PKCS1_PSS_PADDING, pss,
      hash, hlen, sig, size);
}

static RCryptoResult
r_ossl_rsa_pss_verify (rconstpointer state, const RRsaPssParams * pss,
    const ruint8 * hash, rsize hlen, const ruint8 * sig, rsize size)
{
  return r_ossl_rsa_verify (state, RSA_PKCS1_PSS_PADDING, pss, hash, hlen, sig, size);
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

/* A factor of n, from m = e * d - 1, by SP 800-56B appendix C.1. m is 2^t * r, and a multiple of
 * the order of g. So squaring g^r ends at 1, and what came before is a square root of 1. If it
 * isn't n - 1 it is 1 modulo one of the primes. */
static rboolean
r_ossl_rsa_find_factor (BIGNUM * p, const BIGNUM * n, const BIGNUM * m, BN_CTX * ctx)
{
  BIGNUM * r, * g, * x, * y, * n_1;
  rboolean ok, found = FALSE;
  rsize i;
  int j, t = 0;

  BN_CTX_start (ctx);
  r = BN_CTX_get (ctx);
  g = BN_CTX_get (ctx);
  x = BN_CTX_get (ctx);
  y = BN_CTX_get (ctx);
  if ((ok = (n_1 = BN_CTX_get (ctx)) != NULL &&
        BN_copy (n_1, n) != NULL && BN_sub_word (n_1, 1) == 1)) {
    while (!BN_is_bit_set (m, t)) t++;
    ok = BN_rshift (r, m, t) == 1;
  }

  for (i = 0; ok && !found && i < R_RSA_FIND_PRIMES_TRIES; i++) {
    ok = BN_rand_range (g, n) == 1 && BN_mod_exp_mont_consttime (y, g, r, n, ctx, NULL) == 1;
    for (j = 0; ok && j < t && !BN_is_one (y) && BN_cmp (y, n_1) != 0; j++)
      ok = BN_copy (x, y) != NULL && BN_mod_sqr (y, y, n, ctx) == 1;
    if (ok && BN_is_one (y))
      found = j > 0;
    else if (ok && BN_cmp (y, n_1) != 0) /* d is wrong, or n and the base share a factor. */
      ok = BN_gcd (g, g, n, ctx) == 1 && !BN_is_one (g);
  }

  ok = ok && found && BN_sub_word (x, 1) == 1 && BN_gcd (p, x, n, ctx) == 1;
  BN_CTX_end (ctx);
  return ok;
}

static rboolean
r_ossl_rsa_compute_primes (const BIGNUM * n, const BIGNUM * e, const BIGNUM * d,
    const RRsaKeyGen * k, BN_CTX * ctx)
{
  BIGNUM * m, * p, * q, * p_1, * q_1, * v;
  rboolean ok;

  BN_CTX_start (ctx);
  m = BN_CTX_get (ctx);
  p = BN_CTX_get (ctx);
  q = BN_CTX_get (ctx);
  p_1 = BN_CTX_get (ctx);
  q_1 = BN_CTX_get (ctx);
  ok = (v = BN_CTX_get (ctx)) != NULL &&
    BN_mul (m, e, d, ctx) == 1 && BN_sub_word (m, 1) == 1 &&
    r_ossl_rsa_find_factor (p, n, m, ctx) && BN_div (q, NULL, n, p, ctx) == 1;
  if (ok) {
    if (BN_cmp (p, q) < 0)
      BN_swap (p, q);
    BN_set_flags (p, BN_FLG_CONSTTIME);
    BN_set_flags (q, BN_FLG_CONSTTIME);
  }

  /* RFC 8017 section 3.2: e * dp is 1 modulo p - 1, and so for q. Not if there are more primes. */
  ok = ok && BN_copy (p_1, p) != NULL && BN_sub_word (p_1, 1) == 1 &&
    BN_copy (q_1, q) != NULL && BN_sub_word (q_1, 1) == 1 &&
    BN_mod (v, m, p_1, ctx) == 1 && BN_is_zero (v) &&
    BN_mod (v, m, q_1, ctx) == 1 && BN_is_zero (v) &&
    r_ossl_bn_to_mpint (p, k->p) && r_ossl_bn_to_mpint (q, k->q) &&
    BN_mod (v, d, p_1, ctx) == 1 && r_ossl_bn_to_mpint (v, k->dp) &&
    BN_mod (v, d, q_1, ctx) == 1 && r_ossl_bn_to_mpint (v, k->dq) &&
    BN_mod_inverse (v, q, p, ctx) != NULL && r_ossl_bn_to_mpint (v, k->qp);
  BN_CTX_end (ctx);
  return ok;
}

/* No operation of a provider gives the primes. */
static RCryptoResult
r_ossl_rsa_find_primes (const rmpint * n, const rmpint * e, const rmpint * d,
    const RRsaKeyGen * k)
{
  BIGNUM * bn, * be, * bd;
  BN_CTX * ctx = NULL;
  RCryptoResult ret;

  ERR_set_mark ();
  bn = r_ossl_bn_from_mpint (n, FALSE);
  be = r_ossl_bn_from_mpint (e, FALSE);
  bd = r_ossl_bn_from_mpint (d, TRUE);
  ret = bn != NULL && be != NULL && bd != NULL && (ctx = BN_CTX_secure_new ()) != NULL &&
    r_ossl_rsa_compute_primes (bn, be, bd, k, ctx) ? R_CRYPTO_OK : R_CRYPTO_NOT_AVAILABLE;
  ret = r_ossl_err_result (ret);

  BN_CTX_free (ctx);
  BN_clear_free (bd);
  BN_free (be);
  BN_free (bn);
  return ret;
}

static const RRsaOps r_ossl_rsa = {
  { sizeof (ROsslRsa), r_ossl_rsa_clear },
  r_ossl_rsa_generate,
  r_ossl_rsa_find_primes,
  r_ossl_rsa_setup,
  r_ossl_rsa_public_op,
  r_ossl_rsa_private_op,
  r_ossl_rsa_pkcs1_encrypt,
  r_ossl_rsa_pkcs1_decrypt,
  r_ossl_rsa_pkcs1_sign,
  r_ossl_rsa_pkcs1_recover,
  r_ossl_rsa_pss_sign,
  r_ossl_rsa_pss_verify,
  r_ossl_rsa_oaep_encrypt,
  r_ossl_rsa_oaep_decrypt,
};

const RRsaOps *
r_rsa_openssl_ops (void)
{
  return &r_ossl_rsa;
}
