/* RLIB - Convenience library for useful things
 * Copyright (C) 2026  Haakon Sporsheim <haakon.sporsheim@gmail.com>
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
#include <rlib/crypto/rchacha20poly1305.h>

#include "rcrypto-private.h"
#include "rcrypto-backend-private.h"

#include <rlib/crypto/rpoly1305.h>
#include <rlib/rmem.h>

static RCryptoCipherResult
r_cipher_chacha20_poly1305_check (const RCryptoCipher * cipher,
    ruint8 * dst, rsize size, rconstpointer data,
    rconstpointer aad, rsize aadsize,
    const ruint8 * iv, rsize ivsize, const ruint8 * tag, rsize tagsize)
{
  if (R_UNLIKELY (cipher == NULL ||
        cipher->info->type != R_CRYPTO_CIPHER_ALGO_CHACHA20 || iv == NULL || tag == NULL))
    return R_CRYPTO_CIPHER_INVAL;
  if (R_UNLIKELY (size > 0 && (data == NULL || dst == NULL)))
    return R_CRYPTO_CIPHER_INVAL;
  if (R_UNLIKELY (aadsize > 0 && aad == NULL))
    return R_CRYPTO_CIPHER_INVAL;
  if (R_UNLIKELY (ivsize != R_CHACHA20POLY1305_NONCE_SIZE))
    return R_CRYPTO_CIPHER_INVAL;
  if (R_UNLIKELY (tagsize == 0 || tagsize > R_POLY1305_TAG_SIZE))
    return R_CRYPTO_CIPHER_INVAL;

  return R_CRYPTO_CIPHER_OK;
}

#define R_CHACHA20_POLY1305_FUNC(name, op)                                    \
static RCryptoCipherResult                                                    \
name (const RCryptoCipher * cipher,                                           \
    ruint8 * dst, rsize size, rconstpointer data,                             \
    rconstpointer aad, rsize aadsize,                                         \
    ruint8 * iv, rsize ivsize, ruint8 * tag, rsize tagsize)                   \
{                                                                             \
  RCryptoCipherResult res;                                                    \
  if ((res = r_cipher_chacha20_poly1305_check (cipher, dst, size, data,       \
          aad, aadsize, iv, ivsize, tag, tagsize)) != R_CRYPTO_CIPHER_OK)     \
    return res;                                                               \
  res = R_CRYPTO_CIPHER_OPS (cipher)->op (R_CRYPTO_CIPHER_STATE (cipher),     \
      dst, size, data, aad, aadsize, iv, ivsize, tag, tagsize);               \
  if (res == R_CRYPTO_CIPHER_AUTH_FAILED && size > 0)                         \
    r_memclear_secure (dst, size);                                            \
  return res;                                                                 \
}

R_CHACHA20_POLY1305_FUNC (r_cipher_chacha20_poly1305_encrypt, aead_encrypt)
R_CHACHA20_POLY1305_FUNC (r_cipher_chacha20_poly1305_decrypt, aead_decrypt)

const RCryptoCipherInfo g__r_crypto_cipher_chacha20_poly1305 = { "CHACHA20-POLY1305",
  R_CRYPTO_CIPHER_ALGO_CHACHA20, R_CRYPTO_CIPHER_MODE_POLY1305, 256, 12, 1,
  NULL, NULL,
  r_cipher_chacha20_poly1305_encrypt, r_cipher_chacha20_poly1305_decrypt
};

RCryptoCipher *
r_cipher_chacha20_poly1305_new (const ruint8 * key)
{
  return r_crypto_cipher_new (&g__r_crypto_cipher_chacha20_poly1305, key);
}
