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

#include <rlib/concurrency/ratomic.h>
#include <rlib/rmem.h>

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>

#define R_OSSL_CHUNK  (1 << 30)

/* Keyed encrypt and decrypt templates, copied for a call so a cipher can be
 * used from several threads. idle holds one finished context per direction
 * for the next call to take, so a cipher used from one thread copies once.
 * CCM fixes the nonce and tag lengths at key setup, so it keeps the raw key
 * and keys a fresh context per call; ECB keeps it for key wrap, a separate
 * OpenSSL cipher. */
typedef struct {
  EVP_CIPHER * cipher;
  EVP_CIPHER_CTX * enc;
  EVP_CIPHER_CTX * dec;
  raptr idle[2];
  RCryptoCipherMode mode;
  rsize keysize;
  ruint8 key[32];
} ROsslCipher;

static EVP_CIPHER_CTX *
r_ossl_cipher_template (const ROsslCipher * s, const ruint8 * key, int enc)
{
  EVP_CIPHER_CTX * ctx;

  if ((ctx = EVP_CIPHER_CTX_new ()) != NULL) {
    if (EVP_CipherInit_ex2 (ctx, s->cipher, key, NULL, enc, NULL) != 1 ||
        EVP_CIPHER_CTX_set_padding (ctx, 0) != 1) {
      EVP_CIPHER_CTX_free (ctx);
      ctx = NULL;
    }
  }

  return ctx;
}

static rboolean
r_ossl_cipher_init (ROsslCipher * s, const RCryptoCipherInfo * info,
    const ruint8 * key)
{
  if (R_UNLIKELY (info->keybits / 8u > sizeof (s->key)))
    return FALSE;
  if ((s->cipher = EVP_CIPHER_fetch (NULL, info->strtype, NULL)) == NULL)
    return FALSE;
  if ((rsize) EVP_CIPHER_get_key_length (s->cipher) != info->keybits / 8u)
    return FALSE;

  s->mode = info->mode;
  s->keysize = info->keybits / 8;
  if (info->mode == R_CRYPTO_CIPHER_MODE_CCM || info->mode == R_CRYPTO_CIPHER_MODE_ECB)
    r_memcpy (s->key, key, s->keysize);
  if (info->mode == R_CRYPTO_CIPHER_MODE_CCM)
    return TRUE;

  return (s->enc = r_ossl_cipher_template (s, key, 1)) != NULL &&
    (s->dec = r_ossl_cipher_template (s, key, 0)) != NULL;
}

static rboolean
r_ossl_cipher_setup (rpointer state, const RCryptoCipherInfo * info,
    const ruint8 * key)
{
  rboolean ok;

  ERR_set_mark ();
  ok = r_ossl_cipher_init (state, info, key);
  r_ossl_err_discard ();
  return ok;
}

static void
r_ossl_cipher_clear (rpointer state)
{
  ROsslCipher * s = state;

  EVP_CIPHER_CTX_free (s->enc);
  EVP_CIPHER_CTX_free (s->dec);
  EVP_CIPHER_CTX_free (r_atomic_ptr_exchange (&s->idle[0], NULL));
  EVP_CIPHER_CTX_free (r_atomic_ptr_exchange (&s->idle[1], NULL));
  EVP_CIPHER_free (s->cipher);
}

/* A context for one call, restarted on iv (NULL for ECB) so nothing from an
 * earlier call carries over. The state is const to the ops, but idle is
 * only touched atomically. */
static EVP_CIPHER_CTX *
r_ossl_cipher_ctx_take (const ROsslCipher * s, int enc, const ruint8 * iv)
{
  EVP_CIPHER_CTX * ctx;

  if ((ctx = r_atomic_ptr_exchange ((raptr *) &s->idle[enc], NULL)) == NULL &&
      (ctx = EVP_CIPHER_CTX_new ()) != NULL &&
      EVP_CIPHER_CTX_copy (ctx, enc ? s->enc : s->dec) != 1) {
    EVP_CIPHER_CTX_free (ctx);
    return NULL;
  }

  if (ctx != NULL && EVP_CipherInit_ex2 (ctx, NULL, NULL, iv, -1, NULL) != 1) {
    EVP_CIPHER_CTX_free (ctx);
    ctx = NULL;
  }
  return ctx;
}

/* Keeps ctx for the next call unless the call failed or another context
 * is already waiting. */
static void
r_ossl_cipher_ctx_give (const ROsslCipher * s, int enc, EVP_CIPHER_CTX * ctx,
    rboolean ok)
{
  rpointer none = NULL;

  if (!ok || !r_atomic_ptr_cmp_xchg_strong ((raptr *) &s->idle[enc], &none, ctx))
    EVP_CIPHER_CTX_free (ctx);
}

static rboolean
r_ossl_cipher_update (EVP_CIPHER_CTX * ctx, ruint8 * dst, const ruint8 * src, rsize size)
{
  int outl;

  while (size > 0) {
    int n = (int) MIN (size, (rsize) R_OSSL_CHUNK);
    if (EVP_CipherUpdate (ctx, dst, &outl, src, n) != 1)
      return FALSE;
    if (dst != NULL)
      dst += n;
    src += n;
    size -= n;
  }

  return TRUE;
}

static RCryptoCipherResult
r_ossl_cipher_op (rconstpointer state, int enc,
    ruint8 * dst, rsize size, rconstpointer data, ruint8 * iv)
{
  const ROsslCipher * s = state;
  EVP_CIPHER_CTX * ctx;
  ruint8 feedback[16];
  rsize full = size - (size % 16);
  rboolean ok;

  ERR_set_mark ();
  if ((ctx = r_ossl_cipher_ctx_take (s, enc,
          s->mode == R_CRYPTO_CIPHER_MODE_ECB ? NULL : iv)) == NULL) {
    r_ossl_err_discard ();
    return R_CRYPTO_CIPHER_OOM;
  }

  /* CFB carries the last whole ciphertext block, which in place decryption
   * is about to overwrite. */
  if (s->mode == R_CRYPTO_CIPHER_MODE_CFB && !enc && full > 0)
    r_memcpy (feedback, (const ruint8 *) data + full - 16, 16);

  ok = r_ossl_cipher_update (ctx, dst, data, size);

  if (ok) {
    switch (s->mode) {
      case R_CRYPTO_CIPHER_MODE_CBC:
      case R_CRYPTO_CIPHER_MODE_CTR:
      case R_CRYPTO_CIPHER_MODE_OFB:
        ok = EVP_CIPHER_CTX_get_updated_iv (ctx, iv, 16) == 1;
        break;
      case R_CRYPTO_CIPHER_MODE_CFB:
        if (full > 0)
          r_memcpy (iv, enc ? dst + full - 16 : feedback, 16);
        break;
      default:
        break;
    }
  }

  r_ossl_cipher_ctx_give (s, enc, ctx, ok);
  r_ossl_err_discard ();
  return ok ? R_CRYPTO_CIPHER_OK : R_CRYPTO_CIPHER_INVAL;
}

static RCryptoCipherResult
r_ossl_cipher_encrypt (rconstpointer state,
    ruint8 * dst, rsize size, rconstpointer data, ruint8 * iv, rsize ivsize)
{
  (void) ivsize;
  return r_ossl_cipher_op (state, 1, dst, size, data, iv);
}

static RCryptoCipherResult
r_ossl_cipher_decrypt (rconstpointer state,
    ruint8 * dst, rsize size, rconstpointer data, ruint8 * iv, rsize ivsize)
{
  (void) ivsize;
  return r_ossl_cipher_op (state, 0, dst, size, data, iv);
}

static rboolean
r_ossl_cipher_block (const ROsslCipher * s, int enc, ruint8 * dst, const ruint8 * src)
{
  EVP_CIPHER_CTX * ctx;
  rboolean ok;

  ERR_set_mark ();
  if ((ok = (ctx = r_ossl_cipher_ctx_take (s, enc, NULL)) != NULL)) {
    ok = r_ossl_cipher_update (ctx, dst, src, 16);
    r_ossl_cipher_ctx_give (s, enc, ctx, ok);
  }
  r_ossl_err_discard ();
  return ok;
}

static rboolean
r_ossl_cipher_encrypt_block (rconstpointer state, ruint8 * dst, const ruint8 * src)
{
  return r_ossl_cipher_block (state, 1, dst, src);
}

static rboolean
r_ossl_cipher_decrypt_block (rconstpointer state, ruint8 * dst, const ruint8 * src)
{
  return r_ossl_cipher_block (state, 0, dst, src);
}

static rboolean
r_ossl_cipher_tag (EVP_CIPHER_CTX * ctx, int enc, ruint8 * tag, rsize tagsize)
{
  OSSL_PARAM params[2];

  params[0] = OSSL_PARAM_construct_octet_string (OSSL_CIPHER_PARAM_AEAD_TAG,
      tag, tagsize);
  params[1] = OSSL_PARAM_construct_end ();
  return enc ? EVP_CIPHER_CTX_get_params (ctx, params) == 1 :
    EVP_CIPHER_CTX_set_params (ctx, params) == 1;
}

static RCryptoCipherResult
r_ossl_cipher_aead_finish (EVP_CIPHER_CTX * ctx, int enc, rboolean ok,
    ruint8 * tag, rsize tagsize)
{
  RCryptoCipherResult ret;
  ruint8 tail[16];
  int outl;

  if (!ok) {
    ret = R_CRYPTO_CIPHER_INVAL;
  } else if (enc) {
    ret = EVP_CipherFinal_ex (ctx, tail, &outl) == 1 &&
      r_ossl_cipher_tag (ctx, enc, tag, tagsize) ?
      R_CRYPTO_CIPHER_OK : R_CRYPTO_CIPHER_INVAL;
  } else {
    ret = EVP_CipherFinal_ex (ctx, tail, &outl) == 1 ?
      R_CRYPTO_CIPHER_OK : R_CRYPTO_CIPHER_AUTH_FAILED;
  }

  return ret;
}

static RCryptoCipherResult
r_ossl_cipher_aead (rconstpointer state, int enc,
    ruint8 * dst, rsize size, rconstpointer data,
    rconstpointer aad, rsize aadsize,
    ruint8 * iv, rsize ivsize, ruint8 * tag, rsize tagsize)
{
  const ROsslCipher * s = state;
  EVP_CIPHER_CTX * ctx;
  rboolean ok;

  RCryptoCipherResult ret;

  (void) ivsize;

  if ((ctx = r_ossl_cipher_ctx_take (s, enc, iv)) == NULL)
    return R_CRYPTO_CIPHER_OOM;

  ok = (enc || r_ossl_cipher_tag (ctx, enc, tag, tagsize)) &&
    r_ossl_cipher_update (ctx, NULL, aad, aadsize) &&
    r_ossl_cipher_update (ctx, dst, data, size);

  ret = r_ossl_cipher_aead_finish (ctx, enc, ok, tag, tagsize);
  r_ossl_cipher_ctx_give (s, enc, ctx, ret == R_CRYPTO_CIPHER_OK);
  return ret;
}

static RCryptoCipherResult
r_ossl_cipher_aead_encrypt (rconstpointer state,
    ruint8 * dst, rsize size, rconstpointer data,
    rconstpointer aad, rsize aadsize,
    ruint8 * iv, rsize ivsize, ruint8 * tag, rsize tagsize)
{
  RCryptoCipherResult ret;

  ERR_set_mark ();
  ret = r_ossl_cipher_aead (state, 1, dst, size, data,
      aad, aadsize, iv, ivsize, tag, tagsize);
  r_ossl_err_discard ();
  return ret;
}

static RCryptoCipherResult
r_ossl_cipher_aead_decrypt (rconstpointer state,
    ruint8 * dst, rsize size, rconstpointer data,
    rconstpointer aad, rsize aadsize,
    ruint8 * iv, rsize ivsize, ruint8 * tag, rsize tagsize)
{
  RCryptoCipherResult ret;

  ERR_set_mark ();
  ret = r_ossl_cipher_aead (state, 0, dst, size, data,
      aad, aadsize, iv, ivsize, tag, tagsize);
  r_ossl_err_discard ();
  return ret;
}

static RCryptoCipherResult
r_ossl_cipher_ccm (rconstpointer state, int enc,
    ruint8 * dst, rsize size, rconstpointer data,
    rconstpointer aad, rsize aadsize,
    ruint8 * iv, rsize ivsize, ruint8 * tag, rsize tagsize)
{
  const ROsslCipher * s = state;
  EVP_CIPHER_CTX * ctx;
  OSSL_PARAM params[3];
  ruint8 empty[1];
  RCryptoCipherResult ret;
  int outl;
  rboolean ok;

  /* CCM takes the message and the AAD in one call each. */
  if (size > RINT_MAX || aadsize > RINT_MAX)
    return R_CRYPTO_CIPHER_INVAL;
  if ((ctx = EVP_CIPHER_CTX_new ()) == NULL)
    return R_CRYPTO_CIPHER_OOM;

  params[0] = OSSL_PARAM_construct_size_t (OSSL_CIPHER_PARAM_AEAD_IVLEN, &ivsize);
  params[1] = OSSL_PARAM_construct_octet_string (OSSL_CIPHER_PARAM_AEAD_TAG,
      enc ? NULL : tag, tagsize);
  params[2] = OSSL_PARAM_construct_end ();

  ok = EVP_CipherInit_ex2 (ctx, s->cipher, NULL, NULL, enc, params) == 1 &&
    EVP_CipherInit_ex2 (ctx, NULL, s->key, iv, enc, NULL) == 1 &&
    EVP_CipherUpdate (ctx, NULL, &outl, NULL, (int) size) == 1 &&
    (aadsize == 0 || EVP_CipherUpdate (ctx, NULL, &outl, aad, (int) aadsize) == 1);

  if (ok && EVP_CipherUpdate (ctx, size > 0 ? dst : empty, &outl,
          size > 0 ? data : empty, (int) size) != 1) {
    if (!enc) {
      EVP_CIPHER_CTX_free (ctx);
      return R_CRYPTO_CIPHER_AUTH_FAILED;
    }
    ok = FALSE;
  }

  if (!enc) {
    EVP_CIPHER_CTX_free (ctx);
    return ok ? R_CRYPTO_CIPHER_OK : R_CRYPTO_CIPHER_INVAL;
  }
  ret = r_ossl_cipher_aead_finish (ctx, enc, ok, tag, tagsize);
  EVP_CIPHER_CTX_free (ctx);
  return ret;
}

static RCryptoCipherResult
r_ossl_cipher_ccm_encrypt (rconstpointer state,
    ruint8 * dst, rsize size, rconstpointer data,
    rconstpointer aad, rsize aadsize,
    ruint8 * iv, rsize ivsize, ruint8 * tag, rsize tagsize)
{
  RCryptoCipherResult ret;

  ERR_set_mark ();
  ret = r_ossl_cipher_ccm (state, 1, dst, size, data,
      aad, aadsize, iv, ivsize, tag, tagsize);
  r_ossl_err_discard ();
  return ret;
}

static RCryptoCipherResult
r_ossl_cipher_ccm_decrypt (rconstpointer state,
    ruint8 * dst, rsize size, rconstpointer data,
    rconstpointer aad, rsize aadsize,
    ruint8 * iv, rsize ivsize, ruint8 * tag, rsize tagsize)
{
  RCryptoCipherResult ret;

  ERR_set_mark ();
  ret = r_ossl_cipher_ccm (state, 0, dst, size, data,
      aad, aadsize, iv, ivsize, tag, tagsize);
  r_ossl_err_discard ();
  return ret;
}

static rboolean
r_ossl_cipher_wrap (const ROsslCipher * s, rboolean pad, int enc, ruint8 * out,
    rsize * outsize, const ruint8 * in, rsize insize)
{
  static const rchar * const names[2][3] = {
    { "AES-128-WRAP", "AES-192-WRAP", "AES-256-WRAP" },
    { "AES-128-WRAP-PAD", "AES-192-WRAP-PAD", "AES-256-WRAP-PAD" },
  };
  EVP_CIPHER * cipher;
  EVP_CIPHER_CTX * ctx = NULL;
  int outl = 0, finl = 0;
  rboolean ok;

  /* Only ECB keeps the raw key. */
  if (s->mode != R_CRYPTO_CIPHER_MODE_ECB || insize > RINT_MAX ||
      (s->keysize != 16 && s->keysize != 24 && s->keysize != 32))
    return FALSE;

  ERR_set_mark ();
  ok = (cipher = EVP_CIPHER_fetch (NULL, names[pad ? 1 : 0][(s->keysize - 16) / 8], NULL)) != NULL &&
    (ctx = EVP_CIPHER_CTX_new ()) != NULL &&
    EVP_CipherInit_ex2 (ctx, cipher, s->key, NULL, enc, NULL) == 1 &&
    EVP_CipherUpdate (ctx, out, &outl, in, (int) insize) == 1 && outl > 0 &&
    EVP_CipherFinal_ex (ctx, out + outl, &finl) == 1;
  EVP_CIPHER_CTX_free (ctx);
  EVP_CIPHER_free (cipher);
  r_ossl_err_discard ();

  if (ok && outsize != NULL)
    *outsize = (rsize) outl + (rsize) finl;
  return ok;
}

static rboolean
r_ossl_cipher_key_wrap (rconstpointer state, rboolean pad, ruint8 * out,
    const ruint8 * in, rsize insize)
{
  return r_ossl_cipher_wrap (state, pad, 1, out, NULL, in, insize);
}

static rboolean
r_ossl_cipher_key_unwrap (rconstpointer state, rboolean pad, ruint8 * out,
    rsize * outsize, const ruint8 * in, rsize insize)
{
  return r_ossl_cipher_wrap (state, pad, 0, out, outsize, in, insize);
}

static const RCryptoCipherOps r_ossl_cipher_ops = {
  sizeof (ROsslCipher), r_ossl_cipher_setup,
  r_ossl_cipher_encrypt, r_ossl_cipher_decrypt, NULL, NULL,
  r_ossl_cipher_encrypt_block, r_ossl_cipher_decrypt_block,
  r_ossl_cipher_key_wrap, r_ossl_cipher_key_unwrap, r_ossl_cipher_clear
};

static const RCryptoCipherOps r_ossl_cipher_aead_ops = {
  sizeof (ROsslCipher), r_ossl_cipher_setup,
  NULL, NULL, r_ossl_cipher_aead_encrypt, r_ossl_cipher_aead_decrypt,
  NULL, NULL, NULL, NULL, r_ossl_cipher_clear
};

static const RCryptoCipherOps r_ossl_cipher_ccm_ops = {
  sizeof (ROsslCipher), r_ossl_cipher_setup,
  NULL, NULL, r_ossl_cipher_ccm_encrypt, r_ossl_cipher_ccm_decrypt,
  NULL, NULL, NULL, NULL, r_ossl_cipher_clear
};

const RCryptoCipherOps *
r_crypto_cipher_openssl_ops (const RCryptoCipherInfo * info)
{
  switch (info->type) {
    case R_CRYPTO_CIPHER_ALGO_AES:
      switch (info->mode) {
        case R_CRYPTO_CIPHER_MODE_ECB:
        case R_CRYPTO_CIPHER_MODE_CBC:
        case R_CRYPTO_CIPHER_MODE_CTR:
        case R_CRYPTO_CIPHER_MODE_CFB:
        case R_CRYPTO_CIPHER_MODE_OFB:
          return &r_ossl_cipher_ops;
        case R_CRYPTO_CIPHER_MODE_GCM:
          return &r_ossl_cipher_aead_ops;
        case R_CRYPTO_CIPHER_MODE_CCM:
          return &r_ossl_cipher_ccm_ops;
        default:
          return NULL;
      }
    case R_CRYPTO_CIPHER_ALGO_CHACHA20:
      switch (info->mode) {
        case R_CRYPTO_CIPHER_MODE_STREAM:
          return &r_ossl_cipher_ops;
        case R_CRYPTO_CIPHER_MODE_POLY1305:
          return &r_ossl_cipher_aead_ops;
        default:
          return NULL;
      }
    default:
      return NULL;
  }
}
