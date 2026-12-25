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
#include "../../rlib-private.h"

#include <rlib/rlog.h>

R_LOG_CATEGORY_DEFINE_STATIC (rossl_logcat, "openssl", "OpenSSL crypto backend",
    R_CLR_FG_CYAN);
#define R_LOG_CAT_DEFAULT &rossl_logcat

void
r_crypto_openssl_init (void)
{
  r_log_category_register (&rossl_logcat);
}

/* Whether one of the errors since the mark is a lack of memory. Leaves at least one. */
static rboolean
r_ossl_err_is_oom (void)
{
  int n;

  for (n = ERR_count_to_mark (); n > 0; n--) {
    if (ERR_GET_REASON (ERR_peek_last_error ()) == ERR_R_MALLOC_FAILURE)
      return TRUE;
    if (n > 1)
      ERR_pop ();
  }
  return FALSE;
}

void
r_ossl_err_discard_from (const rchar * func)
{
  if (ERR_count_to_mark () > 0) {
    const char * data = NULL, * reason;
    int flags = 0;

    reason = ERR_reason_error_string (ERR_peek_last_error_data (&data, &flags));
    R_LOG_DEBUG ("%s: %s%s%s", func, reason != NULL ? reason : "unknown error",
        (flags & ERR_TXT_STRING) != 0 ? ": " : "",
        (flags & ERR_TXT_STRING) != 0 ? data : "");
    if (r_ossl_err_is_oom ())
      r_mem_failed ();
  }
  ERR_pop_to_mark ();
}

RCryptoResult
r_ossl_err_result_from (const rchar * func, RCryptoResult ret)
{
  if (ret != R_CRYPTO_OK && r_ossl_err_is_oom ())
    ret = R_CRYPTO_ERROR;
  r_ossl_err_discard_from (func);
  return ret;
}

BIGNUM *
r_ossl_bn_from_mpint (const rmpint * x, rboolean secret)
{
  rsize size = (r_mpint_bits_used (x) + 7) / 8;
  ruint8 * buf;
  BIGNUM * bn;

  if (r_mpint_isneg (x) || (buf = r_malloc (size > 0 ? size : 1)) == NULL)
    return NULL;
  if ((bn = secret ? BN_secure_new () : BN_new ()) != NULL &&
      (!r_mpint_to_binary_with_size (x, buf, size) ||
       BN_bin2bn (buf, (int) size, bn) == NULL)) {
    BN_clear_free (bn);
    bn = NULL;
  }
  r_memclear_secure (buf, size);
  r_free (buf);
  return bn;
}

rboolean
r_ossl_bn_to_mpint (const BIGNUM * bn, rmpint * x)
{
  rsize size = (rsize) BN_num_bytes (bn);
  ruint8 * buf;
  rboolean ok;

  if (size == 0) {
    r_mpint_zero (x);
    return TRUE;
  }
  if ((buf = r_malloc (size)) == NULL)
    return FALSE;
  if ((ok = BN_bn2binpad (bn, buf, (int) size) == (int) size)) {
    r_mpint_set_binary (x, buf, size);
    ok = !r_mpint_isoom (x);
  }
  r_memclear_secure (buf, size);
  r_free (buf);
  return ok;
}

rboolean
r_ossl_param_push_mpint (OSSL_PARAM_BLD * bld, const rchar * key,
    const rmpint * x, rboolean secret, BIGNUM ** bn)
{
  return (*bn = r_ossl_bn_from_mpint (x, secret)) != NULL &&
    OSSL_PARAM_BLD_push_BN (bld, key, *bn) == 1;
}

rboolean
r_ossl_pkey_get_mpint (const EVP_PKEY * pkey, const rchar * name, rmpint * x)
{
  BIGNUM * bn = NULL;
  rboolean ok;

  ok = EVP_PKEY_get_bn_param (pkey, name, &bn) == 1 && r_ossl_bn_to_mpint (bn, x);
  BN_clear_free (bn);
  return ok;
}

rboolean
r_ossl_keyexch_available (const rchar * type, const rchar * exch)
{
  EVP_KEYMGMT * keymgmt;
  EVP_KEYEXCH * keyexch = NULL;
  rboolean ok;

  ERR_set_mark ();
  ok = (keymgmt = EVP_KEYMGMT_fetch (NULL, type, NULL)) != NULL &&
    (keyexch = EVP_KEYEXCH_fetch (NULL, exch, NULL)) != NULL;
  EVP_KEYEXCH_free (keyexch);
  EVP_KEYMGMT_free (keymgmt);
  r_ossl_err_discard ();
  return ok;
}

rboolean
r_ossl_signature_available (const rchar * name)
{
  EVP_KEYMGMT * keymgmt;
  EVP_SIGNATURE * sig = NULL;
  rboolean ok;

  ERR_set_mark ();
  ok = (keymgmt = EVP_KEYMGMT_fetch (NULL, name, NULL)) != NULL &&
    (sig = EVP_SIGNATURE_fetch (NULL, name, NULL)) != NULL;
  EVP_SIGNATURE_free (sig);
  EVP_KEYMGMT_free (keymgmt);
  r_ossl_err_discard ();
  return ok;
}

rboolean
r_ossl_raw_keygen (const rchar * type, ruint8 * priv, rsize size)
{
  EVP_PKEY * pkey;
  size_t len = size;
  rboolean ok;

  ERR_set_mark ();
  ok = (pkey = EVP_PKEY_Q_keygen (NULL, NULL, type)) != NULL &&
    EVP_PKEY_get_raw_private_key (pkey, priv, &len) == 1 && len == size;
  EVP_PKEY_free (pkey);
  r_ossl_err_discard ();
  return ok;
}

EVP_PKEY *
r_ossl_pkey_fromdata (const rchar * type, OSSL_PARAM_BLD * bld, int selection)
{
  OSSL_PARAM * params;
  EVP_PKEY_CTX * ctx = NULL;
  EVP_PKEY * pkey = NULL;

  if ((params = OSSL_PARAM_BLD_to_param (bld)) != NULL &&
      (ctx = EVP_PKEY_CTX_new_from_name (NULL, type, NULL)) != NULL &&
      EVP_PKEY_fromdata_init (ctx) == 1 &&
      EVP_PKEY_fromdata (ctx, &pkey, selection, params) != 1)
    pkey = NULL;

  EVP_PKEY_CTX_free (ctx);
  OSSL_PARAM_free (params);
  return pkey;
}

EVP_PKEY *
r_ossl_pkey_from_mpints (const rchar * type, int selection,
    const rchar * const * names, const rmpint * const * values, rsize count,
    rsize secret_from)
{
  BIGNUM * bns[8] = { NULL };
  OSSL_PARAM_BLD * bld;
  EVP_PKEY * pkey = NULL;
  rboolean ok;
  rsize i;

  if (count > R_N_ELEMENTS (bns))
    return NULL;
  ERR_set_mark ();
  if ((bld = OSSL_PARAM_BLD_new ()) != NULL) {
    for (i = 0, ok = TRUE; ok && i < count; i++)
      ok = r_ossl_param_push_mpint (bld, names[i], values[i], i >= secret_from, &bns[i]);
    if (ok)
      pkey = r_ossl_pkey_fromdata (type, bld, selection);
    for (i = 0; i < count; i++)
      BN_clear_free (bns[i]);
    OSSL_PARAM_BLD_free (bld);
  }
  r_ossl_err_discard ();
  return pkey;
}

RCryptoResult
r_ossl_pkey_sign_hash (EVP_PKEY * pkey, const ruint8 * hash, rsize hashsize,
    ruint8 * sig, rsize * sigsize)
{
  EVP_PKEY_CTX * ctx = NULL;
  ruint8 * buf = NULL;
  rsize len = 0;
  RCryptoResult ret;

  ERR_set_mark ();
  if ((ctx = EVP_PKEY_CTX_new_from_pkey (NULL, pkey, NULL)) == NULL) {
    ret = R_CRYPTO_ERROR;
  } else if (EVP_PKEY_sign_init (ctx) != 1) {
    ret = R_CRYPTO_NOT_AVAILABLE;
  } else if (EVP_PKEY_sign (ctx, NULL, &len, hash, hashsize) != 1) {
    ret = R_CRYPTO_SIGN_FAILED;
  } else if ((buf = r_malloc (len)) == NULL) {
    ret = R_CRYPTO_ERROR;
  } else if (EVP_PKEY_sign (ctx, buf, &len, hash, hashsize) != 1) {
    ret = R_CRYPTO_SIGN_FAILED;
  } else if (*sigsize < len) {
    ret = R_CRYPTO_BUFFER_TOO_SMALL;
  } else {
    r_memcpy (sig, buf, len);
    *sigsize = len;
    ret = R_CRYPTO_OK;
  }
  ret = r_ossl_err_result (ret);

  r_free (buf);
  EVP_PKEY_CTX_free (ctx);
  return ret;
}

RCryptoResult
r_ossl_pkey_verify_hash (EVP_PKEY * pkey, const ruint8 * hash, rsize hashsize,
    const ruint8 * sig, rsize sigsize)
{
  EVP_PKEY_CTX * ctx;
  RCryptoResult ret;

  ERR_set_mark ();
  if ((ctx = EVP_PKEY_CTX_new_from_pkey (NULL, pkey, NULL)) == NULL)
    ret = R_CRYPTO_ERROR;
  else if (EVP_PKEY_verify_init (ctx) != 1)
    ret = R_CRYPTO_NOT_AVAILABLE;
  else if (EVP_PKEY_verify (ctx, sig, sigsize, hash, hashsize) == 1)
    ret = R_CRYPTO_OK;
  else
    ret = R_CRYPTO_VERIFY_FAILED;
  ret = r_ossl_err_result (ret);
  EVP_PKEY_CTX_free (ctx);
  return ret;
}
