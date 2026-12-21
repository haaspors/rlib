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

#include <rlib/crypto/rchacha20.h>
#include <rlib/rmem.h>

static rboolean
r_chacha20_builtin_setup (rpointer state, const RCryptoCipherInfo * info,
    const ruint8 * key)
{
  (void) info;
  r_memcpy (state, key, R_CHACHA20_KEY_SIZE);
  return TRUE;
}

static RCryptoCipherResult
r_chacha20_builtin_xor (rconstpointer state,
    ruint8 * dst, rsize size, rconstpointer data, ruint8 * iv, rsize ivsize)
{
  (void) ivsize;
  r_chacha20_xor (dst, data, size, state, r_load_le32 (iv), iv + 4);
  return R_CRYPTO_CIPHER_OK;
}

static const RCryptoCipherOps r_chacha20_builtin = {
  R_CHACHA20_KEY_SIZE, r_chacha20_builtin_setup,
  r_chacha20_builtin_xor, r_chacha20_builtin_xor, NULL, NULL,
  NULL, NULL, NULL, NULL, NULL
};

const RCryptoCipherOps *
r_chacha20_builtin_ops (const RCryptoCipherInfo * info)
{
  return info->mode == R_CRYPTO_CIPHER_MODE_STREAM ? &r_chacha20_builtin : NULL;
}
