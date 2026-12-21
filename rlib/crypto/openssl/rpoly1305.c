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

#include <rlib/crypto/rpoly1305.h>

#include <openssl/evp.h>

rboolean
r_poly1305_openssl_mac (ruint8 * tag, const ruint8 * msg, rsize size,
    const ruint8 * key)
{
  EVP_MAC * mac;
  EVP_MAC_CTX * ctx = NULL;
  size_t len = 0;
  rboolean ok;

  ERR_set_mark ();
  ok = (mac = EVP_MAC_fetch (NULL, "POLY1305", NULL)) != NULL &&
    (ctx = EVP_MAC_CTX_new (mac)) != NULL &&
    EVP_MAC_init (ctx, key, R_POLY1305_KEY_SIZE, NULL) == 1 &&
    (size == 0 || EVP_MAC_update (ctx, msg, size) == 1) &&
    EVP_MAC_final (ctx, tag, &len, R_POLY1305_TAG_SIZE) == 1 &&
    len == R_POLY1305_TAG_SIZE;
  EVP_MAC_CTX_free (ctx);
  EVP_MAC_free (mac);
  r_ossl_err_discard ();
  return ok;
}
