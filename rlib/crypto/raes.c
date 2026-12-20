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

#include <rlib/crypto/raes.h>

#include <rlib/rmem.h>
#include <rlib/rstr.h>

static rboolean
r_aes_cipher_is (const RCryptoCipher * cipher, RCryptoCipherMode mode)
{
  return cipher != NULL && cipher->info->type == R_CRYPTO_CIPHER_ALGO_AES &&
    cipher->info->mode == mode;
}

static RCryptoCipherResult
r_aes_check (const RCryptoCipher * cipher, RCryptoCipherMode mode,
    ruint8 * dst, rsize size, rconstpointer data, const ruint8 * iv, rsize ivsize)
{
  if (R_UNLIKELY (!r_aes_cipher_is (cipher, mode))) return R_CRYPTO_CIPHER_INVAL;
  if (R_UNLIKELY (data == NULL || dst == NULL)) return R_CRYPTO_CIPHER_INVAL;
  if (mode == R_CRYPTO_CIPHER_MODE_ECB || mode == R_CRYPTO_CIPHER_MODE_CBC) {
    if (R_UNLIKELY ((size % R_AES_BLOCK_BYTES) > 0))
      return R_CRYPTO_CIPHER_WRONG_BLOCK_SIZE;
  }
  if (mode != R_CRYPTO_CIPHER_MODE_ECB &&
      R_UNLIKELY (iv == NULL || ivsize != R_AES_BLOCK_BYTES))
    return R_CRYPTO_CIPHER_INVAL;
  return R_CRYPTO_CIPHER_OK;
}

#define R_AES_MODE_FUNC(name, mode, op)                                       \
RCryptoCipherResult                                                           \
name (const RCryptoCipher * cipher,                                           \
    ruint8 * dst, rsize size, rconstpointer data, ruint8 * iv, rsize ivsize)  \
{                                                                             \
  RCryptoCipherResult res;                                                    \
  if ((res = r_aes_check (cipher, mode, dst, size, data, iv, ivsize)) !=          \
      R_CRYPTO_CIPHER_OK)                                                     \
    return res;                                                               \
  return R_CRYPTO_CIPHER_OPS (cipher)->op (R_CRYPTO_CIPHER_STATE (cipher),    \
      dst, size, data, iv, ivsize);                                           \
}

R_AES_MODE_FUNC (r_cipher_aes_ecb_encrypt, R_CRYPTO_CIPHER_MODE_ECB, encrypt)
R_AES_MODE_FUNC (r_cipher_aes_ecb_decrypt, R_CRYPTO_CIPHER_MODE_ECB, decrypt)
R_AES_MODE_FUNC (r_cipher_aes_cbc_encrypt, R_CRYPTO_CIPHER_MODE_CBC, encrypt)
R_AES_MODE_FUNC (r_cipher_aes_cbc_decrypt, R_CRYPTO_CIPHER_MODE_CBC, decrypt)
R_AES_MODE_FUNC (r_cipher_aes_ctr_encrypt, R_CRYPTO_CIPHER_MODE_CTR, encrypt)
R_AES_MODE_FUNC (r_cipher_aes_cfb_encrypt, R_CRYPTO_CIPHER_MODE_CFB, encrypt)
R_AES_MODE_FUNC (r_cipher_aes_cfb_decrypt, R_CRYPTO_CIPHER_MODE_CFB, decrypt)
R_AES_MODE_FUNC (r_cipher_aes_ofb_encrypt, R_CRYPTO_CIPHER_MODE_OFB, encrypt)

static RCryptoCipherResult
r_aes_aead_check (const RCryptoCipher * cipher, RCryptoCipherMode mode,
    ruint8 * dst, rsize size, rconstpointer data,
    rconstpointer aad, rsize aadsize,
    const ruint8 * iv, rsize ivsize, const ruint8 * tag, rsize tagsize)
{
  if (R_UNLIKELY (!r_aes_cipher_is (cipher, mode) || iv == NULL || tag == NULL))
    return R_CRYPTO_CIPHER_INVAL;
  if (R_UNLIKELY (size > 0 && (data == NULL || dst == NULL)))
    return R_CRYPTO_CIPHER_INVAL;
  if (R_UNLIKELY (aadsize > 0 && aad == NULL))
    return R_CRYPTO_CIPHER_INVAL;

  if (mode == R_CRYPTO_CIPHER_MODE_GCM) {
    /* Only the 96-bit IV; other lengths need the GHASH-derived J0. */
    if (R_UNLIKELY (ivsize != 12))
      return R_CRYPTO_CIPHER_INVAL;
    if (R_UNLIKELY (tagsize == 0 || tagsize > R_AES_BLOCK_BYTES))
      return R_CRYPTO_CIPHER_INVAL;
  } else {
    rsize L = 15 - ivsize;
    if (R_UNLIKELY (ivsize < 7 || ivsize > 13))
      return R_CRYPTO_CIPHER_INVAL;
    if (R_UNLIKELY (tagsize < 4 || tagsize > R_AES_BLOCK_BYTES || (tagsize & 1) != 0))
      return R_CRYPTO_CIPHER_INVAL;
    /* The message length must fit in the L-byte length field. */
    if (L < sizeof (rsize) && size >= ((rsize) 1 << (8 * L)))
      return R_CRYPTO_CIPHER_INVAL;
    /* Not every backend takes CCM input beyond an int in one call. */
    if (R_UNLIKELY (size > RINT_MAX || aadsize > RINT_MAX))
      return R_CRYPTO_CIPHER_INVAL;
  }

  return R_CRYPTO_CIPHER_OK;
}

#define R_AES_AEAD_FUNC(name, mode, op)                                       \
RCryptoCipherResult                                                           \
name (const RCryptoCipher * cipher,                                           \
    ruint8 * dst, rsize size, rconstpointer data,                             \
    rconstpointer aad, rsize aadsize,                                         \
    ruint8 * iv, rsize ivsize, ruint8 * tag, rsize tagsize)                   \
{                                                                             \
  RCryptoCipherResult res;                                                    \
  if ((res = r_aes_aead_check (cipher, mode, dst, size, data,                 \
          aad, aadsize, iv, ivsize, tag, tagsize)) != R_CRYPTO_CIPHER_OK)     \
    return res;                                                               \
  res = R_CRYPTO_CIPHER_OPS (cipher)->op (R_CRYPTO_CIPHER_STATE (cipher),     \
      dst, size, data, aad, aadsize, iv, ivsize, tag, tagsize);               \
  if (res == R_CRYPTO_CIPHER_AUTH_FAILED && size > 0)                         \
    r_memclear_secure (dst, size);                                            \
  return res;                                                                 \
}

R_AES_AEAD_FUNC (r_cipher_aes_gcm_encrypt, R_CRYPTO_CIPHER_MODE_GCM, aead_encrypt)
R_AES_AEAD_FUNC (r_cipher_aes_gcm_decrypt, R_CRYPTO_CIPHER_MODE_GCM, aead_decrypt)
R_AES_AEAD_FUNC (r_cipher_aes_ccm_encrypt, R_CRYPTO_CIPHER_MODE_CCM, aead_encrypt)
R_AES_AEAD_FUNC (r_cipher_aes_ccm_decrypt, R_CRYPTO_CIPHER_MODE_CCM, aead_decrypt)

rboolean
r_cipher_aes_ecb_encrypt_block (const RCryptoCipher * cipher,
    ruint8 ciphertxt[R_AES_BLOCK_BYTES], const ruint8 plaintxt[R_AES_BLOCK_BYTES])
{
  if (R_UNLIKELY (!r_aes_cipher_is (cipher, R_CRYPTO_CIPHER_MODE_ECB) ||
        ciphertxt == NULL || plaintxt == NULL))
    return FALSE;
  return R_CRYPTO_CIPHER_OPS (cipher)->encrypt_block (R_CRYPTO_CIPHER_STATE (cipher),
      ciphertxt, plaintxt);
}

rboolean
r_cipher_aes_ecb_decrypt_block (const RCryptoCipher * cipher,
    ruint8 plaintxt[R_AES_BLOCK_BYTES], const ruint8 ciphertxt[R_AES_BLOCK_BYTES])
{
  if (R_UNLIKELY (!r_aes_cipher_is (cipher, R_CRYPTO_CIPHER_MODE_ECB) ||
        plaintxt == NULL || ciphertxt == NULL))
    return FALSE;
  return R_CRYPTO_CIPHER_OPS (cipher)->decrypt_block (R_CRYPTO_CIPHER_STATE (cipher),
      plaintxt, ciphertxt);
}

const RCryptoCipherInfo g__r_crypto_cipher_aes_128_ecb =  { "AES-128-ECB",
  R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_ECB, 128, 16, 16,
  r_cipher_aes_ecb_encrypt, r_cipher_aes_ecb_decrypt,
  NULL, NULL
};
const RCryptoCipherInfo g__r_crypto_cipher_aes_192_ecb = { "AES-192-ECB",
  R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_ECB, 192, 16, 16,
  r_cipher_aes_ecb_encrypt, r_cipher_aes_ecb_decrypt,
  NULL, NULL
};
const RCryptoCipherInfo g__r_crypto_cipher_aes_256_ecb = { "AES-256-ECB",
  R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_ECB, 256, 16, 16,
  r_cipher_aes_ecb_encrypt, r_cipher_aes_ecb_decrypt,
  NULL, NULL
};
const RCryptoCipherInfo g__r_crypto_cipher_aes_128_cbc = { "AES-128-CBC",
  R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_CBC, 128, 16, 16,
  r_cipher_aes_cbc_encrypt, r_cipher_aes_cbc_decrypt,
  NULL, NULL
};
const RCryptoCipherInfo g__r_crypto_cipher_aes_192_cbc = { "AES-192-CBC",
  R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_CBC, 192, 16, 16,
  r_cipher_aes_cbc_encrypt, r_cipher_aes_cbc_decrypt,
  NULL, NULL
};
const RCryptoCipherInfo g__r_crypto_cipher_aes_256_cbc = { "AES-256-CBC",
  R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_CBC, 256, 16, 16,
  r_cipher_aes_cbc_encrypt, r_cipher_aes_cbc_decrypt,
  NULL, NULL
};

const RCryptoCipherInfo g__r_crypto_cipher_aes_128_ctr = { "AES-128-CTR",
  R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_CTR, 128, 16, 16,
  r_cipher_aes_ctr_encrypt, r_cipher_aes_ctr_decrypt,
  NULL, NULL
};
const RCryptoCipherInfo g__r_crypto_cipher_aes_192_ctr = { "AES-192-CTR",
  R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_CTR, 192, 16, 16,
  r_cipher_aes_ctr_encrypt, r_cipher_aes_ctr_decrypt,
  NULL, NULL
};
const RCryptoCipherInfo g__r_crypto_cipher_aes_256_ctr = { "AES-256-CTR",
  R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_CTR, 256, 16, 16,
  r_cipher_aes_ctr_encrypt, r_cipher_aes_ctr_decrypt,
  NULL, NULL
};

const RCryptoCipherInfo g__r_crypto_cipher_aes_128_cfb = { "AES-128-CFB",
  R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_CFB, 128, 16, 16,
  r_cipher_aes_cfb_encrypt, r_cipher_aes_cfb_decrypt,
  NULL, NULL
};
const RCryptoCipherInfo g__r_crypto_cipher_aes_192_cfb = { "AES-192-CFB",
  R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_CFB, 192, 16, 16,
  r_cipher_aes_cfb_encrypt, r_cipher_aes_cfb_decrypt,
  NULL, NULL
};
const RCryptoCipherInfo g__r_crypto_cipher_aes_256_cfb = { "AES-256-CFB",
  R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_CFB, 256, 16, 16,
  r_cipher_aes_cfb_encrypt, r_cipher_aes_cfb_decrypt,
  NULL, NULL
};

const RCryptoCipherInfo g__r_crypto_cipher_aes_128_ofb = { "AES-128-OFB",
  R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_OFB, 128, 16, 16,
  r_cipher_aes_ofb_encrypt, r_cipher_aes_ofb_decrypt,
  NULL, NULL
};
const RCryptoCipherInfo g__r_crypto_cipher_aes_192_ofb = { "AES-192-OFB",
  R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_OFB, 192, 16, 16,
  r_cipher_aes_ofb_encrypt, r_cipher_aes_ofb_decrypt,
  NULL, NULL
};
const RCryptoCipherInfo g__r_crypto_cipher_aes_128_gcm = { "AES-128-GCM",
  R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_GCM, 128, 12, 16,
  NULL, NULL,
  r_cipher_aes_gcm_encrypt, r_cipher_aes_gcm_decrypt
};
const RCryptoCipherInfo g__r_crypto_cipher_aes_192_gcm = { "AES-192-GCM",
  R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_GCM, 192, 12, 16,
  NULL, NULL,
  r_cipher_aes_gcm_encrypt, r_cipher_aes_gcm_decrypt
};
const RCryptoCipherInfo g__r_crypto_cipher_aes_256_gcm = { "AES-256-GCM",
  R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_GCM, 256, 12, 16,
  NULL, NULL,
  r_cipher_aes_gcm_encrypt, r_cipher_aes_gcm_decrypt
};

/* CCM advertises ivsize == 0 because the nonce length is caller-
 * chosen per call within 7..13; r_aes_aead_check validates it. */
const RCryptoCipherInfo g__r_crypto_cipher_aes_128_ccm = { "AES-128-CCM",
  R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_CCM, 128, 0, 16,
  NULL, NULL,
  r_cipher_aes_ccm_encrypt, r_cipher_aes_ccm_decrypt
};
const RCryptoCipherInfo g__r_crypto_cipher_aes_192_ccm = { "AES-192-CCM",
  R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_CCM, 192, 0, 16,
  NULL, NULL,
  r_cipher_aes_ccm_encrypt, r_cipher_aes_ccm_decrypt
};
const RCryptoCipherInfo g__r_crypto_cipher_aes_256_ccm = { "AES-256-CCM",
  R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_CCM, 256, 0, 16,
  NULL, NULL,
  r_cipher_aes_ccm_encrypt, r_cipher_aes_ccm_decrypt
};

const RCryptoCipherInfo g__r_crypto_cipher_aes_256_ofb = { "AES-256-OFB",
  R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_OFB, 256, 16, 16,
  r_cipher_aes_ofb_encrypt, r_cipher_aes_ofb_decrypt,
  NULL, NULL
};


RCryptoCipher *
r_cipher_aes_128_ecb_new (const ruint8 * key)
{
  return r_crypto_cipher_new (&g__r_crypto_cipher_aes_128_ecb, key);
}

RCryptoCipher *
r_cipher_aes_192_ecb_new (const ruint8 * key)
{
  return r_crypto_cipher_new (&g__r_crypto_cipher_aes_192_ecb, key);
}

RCryptoCipher *
r_cipher_aes_256_ecb_new (const ruint8 * key)
{
  return r_crypto_cipher_new (&g__r_crypto_cipher_aes_256_ecb, key);
}

RCryptoCipher *
r_cipher_aes_128_cbc_new (const ruint8 * key)
{
  return r_crypto_cipher_new (&g__r_crypto_cipher_aes_128_cbc, key);
}

RCryptoCipher *
r_cipher_aes_192_cbc_new (const ruint8 * key)
{
  return r_crypto_cipher_new (&g__r_crypto_cipher_aes_192_cbc, key);
}

RCryptoCipher *
r_cipher_aes_256_cbc_new (const ruint8 * key)
{
  return r_crypto_cipher_new (&g__r_crypto_cipher_aes_256_cbc, key);
}

RCryptoCipher *
r_cipher_aes_128_ctr_new (const ruint8 * key)
{
  return r_crypto_cipher_new (&g__r_crypto_cipher_aes_128_ctr, key);
}

RCryptoCipher *
r_cipher_aes_192_ctr_new (const ruint8 * key)
{
  return r_crypto_cipher_new (&g__r_crypto_cipher_aes_192_ctr, key);
}

RCryptoCipher *
r_cipher_aes_256_ctr_new (const ruint8 * key)
{
  return r_crypto_cipher_new (&g__r_crypto_cipher_aes_256_ctr, key);
}

RCryptoCipher *
r_cipher_aes_128_cfb_new (const ruint8 * key)
{
  return r_crypto_cipher_new (&g__r_crypto_cipher_aes_128_cfb, key);
}

RCryptoCipher *
r_cipher_aes_192_cfb_new (const ruint8 * key)
{
  return r_crypto_cipher_new (&g__r_crypto_cipher_aes_192_cfb, key);
}

RCryptoCipher *
r_cipher_aes_256_cfb_new (const ruint8 * key)
{
  return r_crypto_cipher_new (&g__r_crypto_cipher_aes_256_cfb, key);
}

RCryptoCipher *
r_cipher_aes_128_ofb_new (const ruint8 * key)
{
  return r_crypto_cipher_new (&g__r_crypto_cipher_aes_128_ofb, key);
}

RCryptoCipher *
r_cipher_aes_192_ofb_new (const ruint8 * key)
{
  return r_crypto_cipher_new (&g__r_crypto_cipher_aes_192_ofb, key);
}

RCryptoCipher *
r_cipher_aes_256_ofb_new (const ruint8 * key)
{
  return r_crypto_cipher_new (&g__r_crypto_cipher_aes_256_ofb, key);
}

RCryptoCipher *
r_cipher_aes_128_gcm_new (const ruint8 * key)
{
  return r_crypto_cipher_new (&g__r_crypto_cipher_aes_128_gcm, key);
}

RCryptoCipher *
r_cipher_aes_192_gcm_new (const ruint8 * key)
{
  return r_crypto_cipher_new (&g__r_crypto_cipher_aes_192_gcm, key);
}

RCryptoCipher *
r_cipher_aes_256_gcm_new (const ruint8 * key)
{
  return r_crypto_cipher_new (&g__r_crypto_cipher_aes_256_gcm, key);
}

RCryptoCipher *
r_cipher_aes_128_ccm_new (const ruint8 * key)
{
  return r_crypto_cipher_new (&g__r_crypto_cipher_aes_128_ccm, key);
}

RCryptoCipher *
r_cipher_aes_192_ccm_new (const ruint8 * key)
{
  return r_crypto_cipher_new (&g__r_crypto_cipher_aes_192_ccm, key);
}

RCryptoCipher *
r_cipher_aes_256_ccm_new (const ruint8 * key)
{
  return r_crypto_cipher_new (&g__r_crypto_cipher_aes_256_ccm, key);
}

RCryptoCipher *
r_cipher_aes_new (RCryptoCipherMode mode, ruint bits, const ruint8 * key)
{
  switch (bits) {
    case 128:
      switch (mode) {
        case R_CRYPTO_CIPHER_MODE_ECB:
          return r_cipher_aes_128_ecb_new (key);
        case R_CRYPTO_CIPHER_MODE_CBC:
          return r_cipher_aes_128_cbc_new (key);
        case R_CRYPTO_CIPHER_MODE_CTR:
          return r_cipher_aes_128_ctr_new (key);
        case R_CRYPTO_CIPHER_MODE_CFB:
          return r_cipher_aes_128_cfb_new (key);
        case R_CRYPTO_CIPHER_MODE_OFB:
          return r_cipher_aes_128_ofb_new (key);
        case R_CRYPTO_CIPHER_MODE_GCM:
          return r_cipher_aes_128_gcm_new (key);
        case R_CRYPTO_CIPHER_MODE_CCM:
          return r_cipher_aes_128_ccm_new (key);
        default:
          break;
      }
      break;
    case 192:
      switch (mode) {
        case R_CRYPTO_CIPHER_MODE_ECB:
          return r_cipher_aes_192_ecb_new (key);
        case R_CRYPTO_CIPHER_MODE_CBC:
          return r_cipher_aes_192_cbc_new (key);
        case R_CRYPTO_CIPHER_MODE_CTR:
          return r_cipher_aes_192_ctr_new (key);
        case R_CRYPTO_CIPHER_MODE_CFB:
          return r_cipher_aes_192_cfb_new (key);
        case R_CRYPTO_CIPHER_MODE_OFB:
          return r_cipher_aes_192_ofb_new (key);
        case R_CRYPTO_CIPHER_MODE_GCM:
          return r_cipher_aes_192_gcm_new (key);
        case R_CRYPTO_CIPHER_MODE_CCM:
          return r_cipher_aes_192_ccm_new (key);
        default:
          break;
      }
      break;
    case 256:
      switch (mode) {
        case R_CRYPTO_CIPHER_MODE_ECB:
          return r_cipher_aes_256_ecb_new (key);
        case R_CRYPTO_CIPHER_MODE_CBC:
          return r_cipher_aes_256_cbc_new (key);
        case R_CRYPTO_CIPHER_MODE_CTR:
          return r_cipher_aes_256_ctr_new (key);
        case R_CRYPTO_CIPHER_MODE_CFB:
          return r_cipher_aes_256_cfb_new (key);
        case R_CRYPTO_CIPHER_MODE_OFB:
          return r_cipher_aes_256_ofb_new (key);
        case R_CRYPTO_CIPHER_MODE_GCM:
          return r_cipher_aes_256_gcm_new (key);
        case R_CRYPTO_CIPHER_MODE_CCM:
          return r_cipher_aes_256_ccm_new (key);
        default:
          break;
      }
      break;
    default:
      break;
  }

  return NULL;
}

RCryptoCipher *
r_cipher_aes_new_from_hex (RCryptoCipherMode mode, const rchar * hexkey)
{
  RCryptoCipher * ret;
  ruint8 * key;
  rsize size;

  if ((key = r_str_hex_mem (hexkey, &size)) != NULL) {
    ret = r_cipher_aes_new (mode, (ruint)(size * 8), key);
    r_free (key);
  } else {
    ret = NULL;
  }

  return ret;
}


/* RFC 3394 default integrity check value. */
static const ruint8 r_aes_kw_iv[8] = {
  0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6
};

/* XOR the 64-bit round counter @p t into @p a, big-endian (RFC 3394 2.2.1). */
static inline void
r_aes_kw_xor_t (ruint8 a[8], ruint64 t)
{
  a[7] ^= (ruint8)(t      ); a[6] ^= (ruint8)(t >>  8);
  a[5] ^= (ruint8)(t >> 16); a[4] ^= (ruint8)(t >> 24);
  a[3] ^= (ruint8)(t >> 32); a[2] ^= (ruint8)(t >> 40);
  a[1] ^= (ruint8)(t >> 48); a[0] ^= (ruint8)(t >> 56);
}

/* RFC 3394 2.2.1 wrapping loop over the @p n 64-bit blocks at @p r (in place),
 * carrying the integrity register @p a. */
static rboolean
r_aes_kw_wrap_core (const RCryptoCipher * cipher, ruint8 a[8], ruint8 * r, rsize n)
{
  ruint8 b[R_AES_BLOCK_BYTES];
  rboolean ok = TRUE;
  rsize i, j;

  for (j = 0; ok && j < 6; j++) {
    for (i = 0; ok && i < n; i++) {
      r_memcpy (b, a, 8);
      r_memcpy (b + 8, r + i * 8, 8);
      ok = r_cipher_aes_ecb_encrypt_block (cipher, b, b);
      r_memcpy (a, b, 8);
      r_aes_kw_xor_t (a, (ruint64) n * j + (i + 1));
      r_memcpy (r + i * 8, b + 8, 8);
    }
  }

  r_memclear (b, sizeof (b));
  return ok;
}

/* Inverse of r_aes_kw_wrap_core; leaves the recovered integrity register in @p a. */
static rboolean
r_aes_kw_unwrap_core (const RCryptoCipher * cipher, ruint8 a[8], ruint8 * r, rsize n)
{
  ruint8 b[R_AES_BLOCK_BYTES];
  rboolean ok = TRUE;
  rsize i, j;

  for (j = 6; ok && j-- > 0; ) {
    for (i = n; ok && i-- > 0; ) {
      r_memcpy (b, a, 8);
      r_aes_kw_xor_t (b, (ruint64) n * j + (i + 1));
      r_memcpy (b + 8, r + i * 8, 8);
      ok = r_cipher_aes_ecb_decrypt_block (cipher, b, b);
      r_memcpy (a, b, 8);
      r_memcpy (r + i * 8, b + 8, 8);
    }
  }

  r_memclear (b, sizeof (b));
  return ok;
}

rboolean
r_cipher_aes_key_wrap (const RCryptoCipher * cipher, ruint8 * out,
    const ruint8 * in, rsize insize)
{
  ruint8 a[8];

  if (R_UNLIKELY (!r_aes_cipher_is (cipher, R_CRYPTO_CIPHER_MODE_ECB) || out == NULL || in == NULL)) return FALSE;
  if (R_UNLIKELY (insize < 16 || (insize & 7) != 0)) return FALSE;

  r_memcpy (a, r_aes_kw_iv, 8);
  r_memmove (out + 8, in, insize);
  if (!r_aes_kw_wrap_core (cipher, a, out + 8, insize / 8)) {
    r_memclear_secure (out, insize + 8);
    return FALSE;
  }
  r_memcpy (out, a, 8);
  return TRUE;
}

rboolean
r_cipher_aes_key_unwrap (const RCryptoCipher * cipher, ruint8 * out,
    const ruint8 * in, rsize insize)
{
  ruint8 a[8];

  if (R_UNLIKELY (!r_aes_cipher_is (cipher, R_CRYPTO_CIPHER_MODE_ECB) || out == NULL || in == NULL)) return FALSE;
  if (R_UNLIKELY (insize < 24 || (insize & 7) != 0)) return FALSE;

  r_memcpy (a, in, 8);
  r_memmove (out, in + 8, insize - 8);
  if (!r_aes_kw_unwrap_core (cipher, a, out, (insize - 8) / 8)) {
    r_memclear_secure (out, insize - 8);
    return FALSE;
  }
  if (r_memcmp_ct (a, r_aes_kw_iv, 8) != 0) {
    r_memclear_secure (out, insize - 8);
    return FALSE;
  }
  return TRUE;
}

/* Build the RFC 5649 4.1 Alternative Initial Value: 0xA65959A6 || MLI. */
static inline void
r_aes_kw_pad_aiv (ruint8 aiv[8], rsize mli)
{
  aiv[0] = 0xa6; aiv[1] = 0x59; aiv[2] = 0x59; aiv[3] = 0xa6;
  aiv[4] = (ruint8)(mli >> 24); aiv[5] = (ruint8)(mli >> 16);
  aiv[6] = (ruint8)(mli >>  8); aiv[7] = (ruint8)(mli      );
}

rboolean
r_cipher_aes_key_wrap_pad (const RCryptoCipher * cipher, ruint8 * out,
    const ruint8 * in, rsize insize)
{
  ruint8 aiv[8];
  rsize padded;
  rboolean ok;

  if (R_UNLIKELY (!r_aes_cipher_is (cipher, R_CRYPTO_CIPHER_MODE_ECB) || out == NULL || in == NULL)) return FALSE;
  if (R_UNLIKELY (insize < 1 || insize > RUINT32_MAX)) return FALSE;

  r_aes_kw_pad_aiv (aiv, insize);
  padded = (insize + 7) & ~(rsize) 7;

  if (padded == 8) {
    /* One 64-bit block after padding: a single AES-ECB block of AIV || P. */
    ruint8 block[R_AES_BLOCK_BYTES];
    r_memcpy (block, aiv, 8);
    r_memcpy (block + 8, in, insize);
    r_memclear (block + 8 + insize, 8 - insize);
    ok = r_cipher_aes_ecb_encrypt_block (cipher, out, block);
    r_memclear (block, sizeof (block));
  } else {
    r_memcpy (out, aiv, 8);
    r_memcpy (out + 8, in, insize);
    r_memclear (out + 8 + insize, padded - insize);
    ok = r_aes_kw_wrap_core (cipher, out, out + 8, padded / 8);
  }

  if (!ok)
    r_memclear_secure (out, padded + 8);
  return ok;
}

rboolean
r_cipher_aes_key_unwrap_pad (const RCryptoCipher * cipher, ruint8 * out,
    rsize * outsize, const ruint8 * in, rsize insize)
{
  ruint8 aiv[8];
  rsize n8, mli, i;
  rboolean ok;

  if (R_UNLIKELY (!r_aes_cipher_is (cipher, R_CRYPTO_CIPHER_MODE_ECB) || out == NULL || outsize == NULL || in == NULL))
    return FALSE;
  if (R_UNLIKELY (insize < 16 || (insize & 7) != 0)) return FALSE;

  n8 = insize - 8;              /* length of the padded plaintext */

  if (insize == 16) {
    ruint8 block[R_AES_BLOCK_BYTES];
    ok = r_cipher_aes_ecb_decrypt_block (cipher, block, in);
    r_memcpy (aiv, block, 8);
    r_memcpy (out, block + 8, 8);
    r_memclear (block, sizeof (block));
  } else {
    r_memcpy (aiv, in, 8);
    r_memmove (out, in + 8, n8);
    ok = r_aes_kw_unwrap_core (cipher, aiv, out, n8 / 8);
  }
  if (R_UNLIKELY (!ok)) {
    r_memclear_secure (out, n8);
    return FALSE;
  }

  /* Verify the AIV header, then that MLI leaves 0..7 zero pad octets, then
   * that those pad octets are zero. Accumulate so a forgery cannot be probed
   * bit by bit through early returns. */
  mli = ((rsize) aiv[4] << 24) | ((rsize) aiv[5] << 16) |
        ((rsize) aiv[6] << 8) | (rsize) aiv[7];
  ok = (aiv[0] == 0xa6) & (aiv[1] == 0x59) & (aiv[2] == 0x59) & (aiv[3] == 0xa6);
  ok &= (mli <= n8) & (mli + 8 > n8) & (mli > 0);
  for (i = mli; i < n8; i++)
    ok &= (out[i] == 0);

  if (R_UNLIKELY (!ok)) {
    r_memclear_secure (out, n8);
    return FALSE;
  }

  *outsize = mli;
  return TRUE;
}

