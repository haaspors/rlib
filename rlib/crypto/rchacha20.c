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
#include <rlib/crypto/rchacha20.h>

#include "rcrypto-private.h"
#include "rcrypto-backend-private.h"

#include <rlib/rmem.h>

rboolean
r_chacha20_block (ruint8 * out,
    const ruint8 * key, ruint32 counter, const ruint8 * nonce)
{
#ifdef R_CRYPTO_BACKEND_OPENSSL
  static const ruint8 zeros[R_CHACHA20_BLOCK_SIZE] = { 0 };
  return r_chacha20_openssl_xor (out, zeros, R_CHACHA20_BLOCK_SIZE, key, counter, nonce);
#else
  r_chacha20_builtin_block (out, key, counter, nonce);
  return TRUE;
#endif
}

rboolean
r_chacha20_xor (ruint8 * dst, const ruint8 * src, rsize size,
    const ruint8 * key, ruint32 counter, const ruint8 * nonce)
{
#ifdef R_CRYPTO_BACKEND_OPENSSL
  return r_chacha20_openssl_xor (dst, src, size, key, counter, nonce);
#else
  r_chacha20_builtin_xor (dst, src, size, key, counter, nonce);
  return TRUE;
#endif
}

static RCryptoCipherResult
r_cipher_chacha20_xor (const RCryptoCipher * cipher,
    ruint8 * dst, rsize size, rconstpointer data, ruint8 * iv, rsize ivsize)
{
  ruint64 blocks;

  if (R_UNLIKELY (cipher == NULL || cipher->info->type != R_CRYPTO_CIPHER_ALGO_CHACHA20 ||
        cipher->info->mode != R_CRYPTO_CIPHER_MODE_STREAM || iv == NULL))
    return R_CRYPTO_CIPHER_INVAL;
  if (R_UNLIKELY (ivsize != R_CHACHA20_CIPHER_IV_SIZE))
    return R_CRYPTO_CIPHER_INVAL;
  if (size == 0)
    return R_CRYPTO_CIPHER_OK;
  if (R_UNLIKELY (data == NULL || dst == NULL))
    return R_CRYPTO_CIPHER_INVAL;

  /* Backends disagree past the 32-bit block counter: one wraps it, the
   * other carries into the nonce. */
  blocks = ((ruint64) size + R_CHACHA20_BLOCK_SIZE - 1) / R_CHACHA20_BLOCK_SIZE;
  if (R_UNLIKELY (blocks > ((ruint64) 1 << 32) - r_load_le32 (iv)))
    return R_CRYPTO_CIPHER_INVAL;

  return R_CRYPTO_CIPHER_OPS (cipher)->encrypt (R_CRYPTO_CIPHER_STATE (cipher),
      dst, size, data, iv, ivsize);
}

const RCryptoCipherInfo g__r_crypto_cipher_chacha20 = { "CHACHA20",
  R_CRYPTO_CIPHER_ALGO_CHACHA20, R_CRYPTO_CIPHER_MODE_STREAM, 256,
  R_CHACHA20_CIPHER_IV_SIZE, 1,
  r_cipher_chacha20_xor, r_cipher_chacha20_xor,
  NULL, NULL
};

RCryptoCipher *
r_cipher_chacha20_new (const ruint8 * key)
{
  return r_crypto_cipher_new (&g__r_crypto_cipher_chacha20, key);
}
