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
#include "rcrypto-backend-private.h"

#include <rlib/crypto/rpoly1305.h>

rboolean
r_poly1305_mac (ruint8 tag[R_POLY1305_TAG_SIZE],
    const ruint8 * msg, rsize size, const ruint8 key[R_POLY1305_KEY_SIZE])
{
#ifdef R_CRYPTO_BACKEND_OPENSSL
  return r_poly1305_openssl_mac (tag, msg, size, key);
#else
  r_poly1305_builtin_mac (tag, msg, size, key);
  return TRUE;
#endif
}
