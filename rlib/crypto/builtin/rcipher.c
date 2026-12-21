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
#include "../rcrypto-backend-private.h"

const RCryptoCipherOps *
r_crypto_cipher_builtin_ops (const RCryptoCipherInfo * info)
{
  switch (info->type) {
    case R_CRYPTO_CIPHER_ALGO_AES:
      return r_aes_builtin_ops (info);
    case R_CRYPTO_CIPHER_ALGO_CHACHA20:
      return info->mode == R_CRYPTO_CIPHER_MODE_STREAM ?
        r_chacha20_builtin_ops (info) : r_chacha20_poly1305_builtin_ops (info);
    default:
      return NULL;
  }
}
