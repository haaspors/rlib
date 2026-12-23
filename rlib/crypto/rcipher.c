/* RLIB - Convenience library for useful things
 * Copyright (C) 2016 Haakon Sporsheim <haakon.sporsheim@gmail.com>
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
#include "rcrypto-private.h"
#include "rcrypto-backend-private.h"

#include <rlib/rmem.h>

#include <rlib/rstr.h>

static RCryptoCipherResult
r_crypto_cipher_null_func (const RCryptoCipher * cipher,
    ruint8 * dst, rsize size, rconstpointer data, ruint8 * iv, rsize ivsize)
{
  (void) cipher;
  (void) iv;
  (void) ivsize;

  if (dst != data)
    r_memmove (dst, data, size);

  return R_CRYPTO_CIPHER_OK;
}

const RCryptoCipherInfo g__r_crypto_null_cipher = { "NULL",
  R_CRYPTO_CIPHER_ALGO_NULL, R_CRYPTO_CIPHER_MODE_STREAM, 0, 0, 1,
  r_crypto_cipher_null_func, r_crypto_cipher_null_func,
  NULL, NULL
};

const RCryptoCipherInfo * g__r_crypto_ciphers[] = {
  &g__r_crypto_null_cipher,
  &g__r_crypto_cipher_aes_128_ecb,
  &g__r_crypto_cipher_aes_192_ecb,
  &g__r_crypto_cipher_aes_256_ecb,
  &g__r_crypto_cipher_aes_128_cbc,
  &g__r_crypto_cipher_aes_192_cbc,
  &g__r_crypto_cipher_aes_256_cbc,
  &g__r_crypto_cipher_aes_128_ctr,
  &g__r_crypto_cipher_aes_192_ctr,
  &g__r_crypto_cipher_aes_256_ctr,
  &g__r_crypto_cipher_aes_128_cfb,
  &g__r_crypto_cipher_aes_192_cfb,
  &g__r_crypto_cipher_aes_256_cfb,
  &g__r_crypto_cipher_aes_128_ofb,
  &g__r_crypto_cipher_aes_192_ofb,
  &g__r_crypto_cipher_aes_256_ofb,
  &g__r_crypto_cipher_aes_128_gcm,
  &g__r_crypto_cipher_aes_192_gcm,
  &g__r_crypto_cipher_aes_256_gcm,
  &g__r_crypto_cipher_aes_128_ccm,
  &g__r_crypto_cipher_aes_192_ccm,
  &g__r_crypto_cipher_aes_256_ccm,
  &g__r_crypto_cipher_chacha20,
  &g__r_crypto_cipher_chacha20_poly1305,
};

const RCryptoCipherInfo *
r_crypto_cipher_find_by_str (const rchar * str)
{
  int i, count;

  if (R_UNLIKELY (str == NULL)) return NULL;

  count = R_N_ELEMENTS (g__r_crypto_ciphers);
  for (i = 0; i < count; i++) {
    if (r_str_equals (str, g__r_crypto_ciphers[i]->strtype))
      return g__r_crypto_ciphers[i];
  }

  return NULL;
}

const RCryptoCipherInfo *
r_crypto_cipher_find_by_type (RCryptoCipherAlgorithm algo, RCryptoCipherMode mode, ruint16 bits)
{
  int i, count;

  count = R_N_ELEMENTS (g__r_crypto_ciphers);
  for (i = 0; i < count; i++) {
    if (algo == g__r_crypto_ciphers[i]->type &&
        mode == g__r_crypto_ciphers[i]->mode &&
        (g__r_crypto_ciphers[i]->keybits <= 1 ||
         bits == g__r_crypto_ciphers[i]->keybits))
      return g__r_crypto_ciphers[i];
  }

  return NULL;
}

RCryptoCipher *
r_crypto_cipher_null_new ()
{
  RCryptoCipher * ret;

  if ((ret = r_mem_new (RCryptoCipher)) != NULL) {
    r_ref_init (ret, r_free);
    ret->info = &g__r_crypto_null_cipher;
  }

  return ret;
}

static void
r_crypto_cipher_impl_free (rpointer data)
{
  RCryptoCipherImpl * impl = data;
  const RCryptoCipherOps * ops = impl->ops;
  rpointer state = (ruint8 *) impl + R_CRYPTO_CIPHER_IMPL_SIZE;

  if (ops->clear != NULL)
    ops->clear (state);
  r_memclear_secure (impl, R_CRYPTO_CIPHER_IMPL_SIZE + ops->statesize);
  r_free (impl);
}

static const RCryptoCipherOps *
r_crypto_cipher_ops (const RCryptoCipherInfo * info)
{
#ifdef R_CRYPTO_BACKEND_OPENSSL
  return r_crypto_cipher_openssl_ops (info);
#else
  return r_crypto_cipher_builtin_ops (info);
#endif
}

RCryptoCipher *
r_crypto_cipher_new (const RCryptoCipherInfo * info, const ruint8 * key)
{
  RCryptoCipherImpl * impl;
  const RCryptoCipherOps * ops;

  if (R_UNLIKELY (info == NULL)) return NULL;
  if (info->type == R_CRYPTO_CIPHER_ALGO_NULL)
    return r_crypto_cipher_null_new ();
  if (R_UNLIKELY (key == NULL) || (ops = r_crypto_cipher_ops (info)) == NULL)
    return NULL;

  if ((impl = r_malloc0 (R_CRYPTO_CIPHER_IMPL_SIZE + ops->statesize)) != NULL) {
    r_ref_init (impl, r_crypto_cipher_impl_free);
    impl->cipher.info = info;
    impl->ops = ops;
    if (!ops->setup ((ruint8 *) impl + R_CRYPTO_CIPHER_IMPL_SIZE, info, key)) {
      r_crypto_cipher_unref ((RCryptoCipher *) impl);
      impl = NULL;
    }
  }

  return (RCryptoCipher *) impl;
}

rboolean
r_crypto_cipher_is_available (const RCryptoCipherInfo * info)
{
  static const ruint8 key[32] = { 0 };
  RCryptoCipher * cipher;

  if ((cipher = r_crypto_cipher_new (info, key)) == NULL)
    return FALSE;
  r_crypto_cipher_unref (cipher);
  return TRUE;
}

rboolean
r_crypto_cipher_is_aead (const RCryptoCipher * cipher)
{
  if (R_UNLIKELY (cipher == NULL)) return FALSE;
  return cipher->info->mode == R_CRYPTO_CIPHER_MODE_GCM ||
         cipher->info->mode == R_CRYPTO_CIPHER_MODE_CCM ||
         cipher->info->mode == R_CRYPTO_CIPHER_MODE_POLY1305;
}

RCryptoCipherResult
r_crypto_cipher_encrypt (const RCryptoCipher * cipher,
    ruint8 * dst, rsize size, rconstpointer data, ruint8 * iv, rsize ivsize)
{
  if (R_UNLIKELY (cipher == NULL)) return R_CRYPTO_CIPHER_INVAL;
  if (R_UNLIKELY (r_crypto_cipher_is_aead (cipher)))
    return R_CRYPTO_CIPHER_NEEDS_AEAD;
  return cipher->info->enc (cipher, dst, size, data, iv, ivsize);
}

RCryptoCipherResult
r_crypto_cipher_decrypt (const RCryptoCipher * cipher,
    ruint8 * dst, rsize size, rconstpointer data, ruint8 * iv, rsize ivsize)
{
  if (R_UNLIKELY (cipher == NULL)) return R_CRYPTO_CIPHER_INVAL;
  if (R_UNLIKELY (r_crypto_cipher_is_aead (cipher)))
    return R_CRYPTO_CIPHER_NEEDS_AEAD;
  return cipher->info->dec (cipher, dst, size, data, iv, ivsize);
}

RCryptoCipherResult
r_crypto_cipher_encrypt_aead (const RCryptoCipher * cipher,
    ruint8 * dst, rsize size, rconstpointer data,
    rconstpointer aad, rsize aadsize,
    ruint8 * iv, rsize ivsize,
    ruint8 * tag, rsize tagsize)
{
  if (R_UNLIKELY (cipher == NULL)) return R_CRYPTO_CIPHER_INVAL;
  if (R_UNLIKELY (!r_crypto_cipher_is_aead (cipher)))
    return R_CRYPTO_CIPHER_NOT_AEAD;
  return cipher->info->aead_enc (cipher, dst, size, data,
      aad, aadsize, iv, ivsize, tag, tagsize);
}

RCryptoCipherResult
r_crypto_cipher_decrypt_aead (const RCryptoCipher * cipher,
    ruint8 * dst, rsize size, rconstpointer data,
    rconstpointer aad, rsize aadsize,
    ruint8 * iv, rsize ivsize,
    ruint8 * tag, rsize tagsize)
{
  if (R_UNLIKELY (cipher == NULL)) return R_CRYPTO_CIPHER_INVAL;
  if (R_UNLIKELY (!r_crypto_cipher_is_aead (cipher)))
    return R_CRYPTO_CIPHER_NOT_AEAD;
  return cipher->info->aead_dec (cipher, dst, size, data,
      aad, aadsize, iv, ivsize, tag, tagsize);
}

