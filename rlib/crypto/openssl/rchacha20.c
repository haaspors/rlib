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

#include <rlib/crypto/rchacha20.h>
#include <rlib/rmem.h>

#include <openssl/evp.h>

/* OpenSSL carries a block counter overflow into the nonce, while the raw
 * keystream wraps it, so a run that reaches the wrap restarts at zero. */
rboolean
r_chacha20_openssl_xor (ruint8 * dst, const ruint8 * src, rsize size,
    const ruint8 * key, ruint32 counter, const ruint8 * nonce)
{
  EVP_CIPHER * cipher;
  EVP_CIPHER_CTX * ctx = NULL;
  ruint8 iv[16];
  rboolean ok;

  if (size == 0)
    return TRUE;

  ERR_set_mark ();
  ok = (cipher = EVP_CIPHER_fetch (NULL, "ChaCha20", NULL)) != NULL &&
    (ctx = EVP_CIPHER_CTX_new ()) != NULL;

  r_memcpy (iv + 4, nonce, R_CHACHA20_NONCE_SIZE);
  while (ok && size > 0) {
    ruint64 wrap = (((ruint64) 1 << 32) - counter) * R_CHACHA20_BLOCK_SIZE;
    rsize run = (ruint64) size > wrap ? (rsize) wrap : size;

    r_store_le32 (iv, counter);
    ok = EVP_EncryptInit_ex2 (ctx, cipher, key, iv, NULL) == 1;
    size -= run;
    while (ok && run > 0) {
      rsize n = MIN (run, (rsize) 1 << 30);
      int outl;

      ok = EVP_EncryptUpdate (ctx, dst, &outl, src, (int) n) == 1 && (rsize) outl == n;
      dst += n;
      src += n;
      run -= n;
    }
    counter = 0;
  }

  EVP_CIPHER_CTX_free (ctx);
  EVP_CIPHER_free (cipher);
  r_ossl_err_discard ();
  return ok;
}
