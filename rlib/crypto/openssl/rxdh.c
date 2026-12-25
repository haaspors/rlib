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

#include <openssl/err.h>
#include <openssl/evp.h>

typedef struct {
  EVP_PKEY * pkey;
  REcurveID curve;
} ROsslXdh;

static const rchar *
r_ossl_xdh_name (REcurveID curve, rsize * size)
{
  switch (curve) {
    case R_ECURVE_ID_X25519:
      *size = 32;
      return "X25519";
    case R_ECURVE_ID_X448:
      *size = 56;
      return "X448";
    default:
      return NULL;
  }
}

static rboolean
r_ossl_xdh_available (REcurveID curve)
{
  rsize size;
  const rchar * name = r_ossl_xdh_name (curve, &size);

  return name != NULL && r_ossl_keyexch_available (name, name);
}

static EVP_PKEY *
r_ossl_xdh_pkey (REcurveID curve, const ruint8 * scalar, const ruint8 * pub_u)
{
  const rchar * name;
  rsize size;

  if ((name = r_ossl_xdh_name (curve, &size)) == NULL)
    return NULL;
  return scalar != NULL ?
    EVP_PKEY_new_raw_private_key_ex (NULL, name, NULL, scalar, size) :
    EVP_PKEY_new_raw_public_key_ex (NULL, name, NULL, pub_u, size);
}

static rboolean
r_ossl_xdh_setup (rpointer state, REcurveID curve, const ruint8 * scalar)
{
  ROsslXdh * s = state;

  s->curve = curve;
  ERR_set_mark ();
  s->pkey = r_ossl_xdh_pkey (curve, scalar, NULL);
  r_ossl_err_discard ();
  return s->pkey != NULL;
}

static void
r_ossl_xdh_clear (rpointer state)
{
  ROsslXdh * s = state;

  EVP_PKEY_free (s->pkey);
}

static rboolean
r_ossl_xdh_public_from_private (REcurveID curve, const ruint8 * scalar,
    ruint8 * pub_u)
{
  EVP_PKEY * pkey;
  rsize size, len;
  rboolean ok;

  if (r_ossl_xdh_name (curve, &size) == NULL)
    return FALSE;

  ERR_set_mark ();
  len = size;
  ok = (pkey = r_ossl_xdh_pkey (curve, scalar, NULL)) != NULL &&
    EVP_PKEY_get_raw_public_key (pkey, pub_u, &len) == 1 && len == size;
  EVP_PKEY_free (pkey);
  r_ossl_err_discard ();
  return ok;
}

static RCryptoResult
r_ossl_xdh_derive (rconstpointer state, const ruint8 * peer_u, ruint8 * out)
{
  const ROsslXdh * s = state;
  EVP_PKEY_CTX * ctx = NULL;
  EVP_PKEY * peer;
  RCryptoResult ret;
  rsize size, len;

  if (r_ossl_xdh_name (s->curve, &size) == NULL)
    return R_CRYPTO_ERROR;

  ERR_set_mark ();
  if ((peer = r_ossl_xdh_pkey (s->curve, NULL, peer_u)) == NULL ||
      (ctx = EVP_PKEY_CTX_new_from_pkey (NULL, s->pkey, NULL)) == NULL) {
    ret = R_CRYPTO_ERROR;
  } else if (EVP_PKEY_derive_init (ctx) != 1) {
    ret = R_CRYPTO_NOT_AVAILABLE;
  } else {
    /* Derivation fails on the all-zero shared secret. */
    len = size;
    ret = EVP_PKEY_derive_set_peer (ctx, peer) == 1 &&
      EVP_PKEY_derive (ctx, out, &len) == 1 && len == size ?
      R_CRYPTO_OK : R_CRYPTO_INVAL;
  }

  EVP_PKEY_CTX_free (ctx);
  EVP_PKEY_free (peer);
  ret = r_ossl_err_result (ret);
  return ret;
}

/* Draws its randomness from OpenSSL, not prng. */
static rboolean
r_ossl_xdh_generate (REcurveID curve, RPrng * prng, ruint8 * scalar)
{
  const rchar * name;
  rsize size;

  (void) prng;
  return (name = r_ossl_xdh_name (curve, &size)) != NULL &&
    r_ossl_raw_keygen (name, scalar, size);
}

static const RXdhOps r_ossl_xdh = {
  { sizeof (ROsslXdh), r_ossl_xdh_clear },
  r_ossl_xdh_available,
  r_ossl_xdh_generate,
  r_ossl_xdh_public_from_private,
  r_ossl_xdh_setup,
  r_ossl_xdh_derive,
};

const RXdhOps *
r_xdh_openssl_ops (void)
{
  return &r_ossl_xdh;
}
