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

#include <openssl/core_names.h>
#include <openssl/evp.h>

typedef struct {
  const REcurve * curve;
  const rchar * group;
  EVP_PKEY * pkey;
} ROsslEcc;

static const rchar *
r_ossl_ecc_group (REcurveID id)
{
  switch (id) {
    case R_ECURVE_ID_SECP192R1: return "P-192";
    case R_ECURVE_ID_SECP224R1: return "P-224";
    case R_ECURVE_ID_SECP256R1: return "P-256";
    case R_ECURVE_ID_SECP384R1: return "P-384";
    case R_ECURVE_ID_SECP521R1: return "P-521";
    case R_ECURVE_ID_SECP256K1: return "secp256k1";
    default: return NULL;
  }
}

static rboolean
r_ossl_ecc_pkey_get_public (const EVP_PKEY * pkey, const REcurve * curve,
    REcurveAffinePoint * q)
{
  rsize size = 1 + 2 * curve->coord_bytes, len = 0;
  ruint8 * buf = r_alloca (size);

  return EVP_PKEY_get_octet_string_param (pkey, OSSL_PKEY_PARAM_PUB_KEY,
        buf, size, &len) == 1 && len == size &&
    r_ecurve_point_from_uncompressed (buf, size, curve, q);
}

/* Without the encoded public point and d, the key has only its group. */
static EVP_PKEY *
r_ossl_ecc_pkey_from_encoded (const rchar * group, const ruint8 * ecp,
    rsize ecpsize, const rmpint * d)
{
  OSSL_PARAM_BLD * bld;
  EVP_PKEY * pkey = NULL;
  BIGNUM * bn = NULL;

  ERR_set_mark ();
  if ((bld = OSSL_PARAM_BLD_new ()) != NULL) {
    if (OSSL_PARAM_BLD_push_utf8_string (bld, OSSL_PKEY_PARAM_GROUP_NAME,
          group, 0) == 1 &&
        (ecp == NULL ||
         OSSL_PARAM_BLD_push_octet_string (bld, OSSL_PKEY_PARAM_PUB_KEY,
           ecp, ecpsize) == 1) &&
        (d == NULL ||
         r_ossl_param_push_mpint (bld, OSSL_PKEY_PARAM_PRIV_KEY, d, TRUE, &bn)))
      pkey = r_ossl_pkey_fromdata ("EC", bld,
          d != NULL ? EVP_PKEY_KEYPAIR :
          ecp != NULL ? EVP_PKEY_PUBLIC_KEY : EVP_PKEY_KEY_PARAMETERS);
    BN_clear_free (bn);
    OSSL_PARAM_BLD_free (bld);
  }
  r_ossl_err_discard ();
  return pkey;
}

static rboolean
r_ossl_ecc_available (REcurveID id)
{
  const rchar * group = r_ossl_ecc_group (id);
  EVP_PKEY * pkey;

  if (group == NULL || !r_ossl_keyexch_available ("EC", "ECDH") ||
      (pkey = r_ossl_ecc_pkey_from_encoded (group, NULL, 0, NULL)) == NULL)
    return FALSE;
  EVP_PKEY_free (pkey);
  return TRUE;
}

static EVP_PKEY *
r_ossl_ecc_pkey (const ROsslEcc * s, const REcurveAffinePoint * q,
    const rmpint * d)
{
  rsize ecpsize = 1 + 2 * s->curve->coord_bytes;
  ruint8 * ecp = r_alloca (ecpsize);

  if (!r_ecurve_point_to_uncompressed (q, s->curve, ecp, &ecpsize))
    return NULL;
  return r_ossl_ecc_pkey_from_encoded (s->group, ecp, ecpsize, d);
}

static rboolean
r_ossl_ecc_setup (rpointer state, RCryptoAlgorithm algo, REcurveID id,
    const REcurve * curve, const REcurveAffinePoint * q, const rmpint * d)
{
  ROsslEcc * s = state;

  (void) algo;
  if ((s->group = r_ossl_ecc_group (id)) == NULL)
    return FALSE;
  s->curve = curve;
  return (s->pkey = r_ossl_ecc_pkey (s, q, d)) != NULL;
}

static void
r_ossl_ecc_clear (rpointer state)
{
  ROsslEcc * s = state;

  EVP_PKEY_free (s->pkey);
}

static RCryptoResult
r_ossl_ecc_sign (rconstpointer state, RPrng * prng,
    const ruint8 * hash, rsize hashsize, ruint8 * sig, rsize * sigsize)
{
  const ROsslEcc * s = state;

  (void) prng;
  return r_ossl_pkey_sign_hash (s->pkey, hash, hashsize, sig, sigsize);
}

static RCryptoResult
r_ossl_ecc_verify (rconstpointer state, const ruint8 * hash, rsize hashsize,
    rconstpointer sig, rsize sigsize, const rmpint * r, const rmpint * s)
{
  const ROsslEcc * st = state;

  (void) r;
  (void) s;
  return r_ossl_pkey_verify_hash (st->pkey, hash, hashsize, sig, sigsize);
}

static RCryptoResult
r_ossl_ecc_derive (rconstpointer state, const REcurveAffinePoint * peer,
    ruint8 * out)
{
  const ROsslEcc * s = state;
  EVP_PKEY_CTX * ctx = NULL;
  EVP_PKEY * peerkey;
  rsize len = s->curve->coord_bytes;
  RCryptoResult ret;

  if ((peerkey = r_ossl_ecc_pkey (s, peer, NULL)) == NULL)
    return R_CRYPTO_ERROR;

  ERR_set_mark ();
  if ((ctx = EVP_PKEY_CTX_new_from_pkey (NULL, s->pkey, NULL)) == NULL)
    ret = R_CRYPTO_ERROR;
  else if (EVP_PKEY_derive_init (ctx) != 1)
    ret = R_CRYPTO_NOT_AVAILABLE;
  else if (EVP_PKEY_derive_set_peer (ctx, peerkey) == 1 &&
      EVP_PKEY_derive (ctx, out, &len) == 1 && len == s->curve->coord_bytes)
    ret = R_CRYPTO_OK;
  else
    ret = R_CRYPTO_INVAL;
  ret = r_ossl_err_result (ret);

  EVP_PKEY_CTX_free (ctx);
  EVP_PKEY_free (peerkey);
  return ret;
}

/* Does the public key of pkey belong to its private key? */
static rboolean
r_ossl_ecc_pkey_is_pair (EVP_PKEY * pkey)
{
  EVP_PKEY_CTX * ctx;
  rboolean ok;

  ERR_set_mark ();
  ok = (ctx = EVP_PKEY_CTX_new_from_pkey (NULL, pkey, NULL)) != NULL &&
    EVP_PKEY_pairwise_check (ctx) == 1;
  EVP_PKEY_CTX_free (ctx);
  r_ossl_err_discard ();
  return ok;
}

/* A provider has no operation for this. But the x-coordinate of Q = dG is what
 * d derives with a peer whose public point is G, and checking the key pair
 * tells which of the two points with that x is Q. */
static rboolean
r_ossl_ecc_public_from_private (REcurveID id, const REcurve * curve,
    const rmpint * d, REcurveAffinePoint * q)
{
  ROsslEcc s = { curve, r_ossl_ecc_group (id), NULL };
  rsize size = 1 + curve->coord_bytes;
  ruint8 * ecp = r_alloca (size);
  EVP_PKEY * pkey;
  rboolean ok = FALSE;

  if (s.group == NULL ||
      (s.pkey = r_ossl_ecc_pkey_from_encoded (s.group, NULL, 0, d)) == NULL)
    return FALSE;

  if (r_ossl_ecc_derive (&s, &curve->G, &ecp[1]) == R_CRYPTO_OK) {
    /* Compressed, with an even and with an odd y */
    for (ecp[0] = 2; !ok && ecp[0] <= 3; ecp[0]++) {
      pkey = r_ossl_ecc_pkey_from_encoded (s.group, ecp, size, d);
      ok = pkey != NULL && r_ossl_ecc_pkey_is_pair (pkey) &&
        r_ossl_ecc_pkey_get_public (pkey, curve, q);
      EVP_PKEY_free (pkey);
    }
  }
  EVP_PKEY_free (s.pkey);
  return ok;
}

/* Draws its randomness from OpenSSL, not prng. */
static rboolean
r_ossl_ecc_generate (REcurveID id, const REcurve * curve, RPrng * prng,
    rmpint * d, REcurveAffinePoint * q)
{
  const rchar * group;
  EVP_PKEY * pkey;
  rboolean ok;

  (void) prng;
  if ((group = r_ossl_ecc_group (id)) == NULL)
    return FALSE;

  ERR_set_mark ();
  ok = (pkey = EVP_PKEY_Q_keygen (NULL, NULL, "EC", group)) != NULL &&
    r_ossl_pkey_get_mpint (pkey, OSSL_PKEY_PARAM_PRIV_KEY, d) &&
    r_ossl_ecc_pkey_get_public (pkey, curve, q);
  EVP_PKEY_free (pkey);
  r_ossl_err_discard ();
  return ok;
}

static const REccOps r_ossl_ecc = {
  { sizeof (ROsslEcc), r_ossl_ecc_clear },
  r_ossl_ecc_available,
  r_ossl_ecc_generate,
  r_ossl_ecc_public_from_private,
  r_ossl_ecc_setup,
  r_ossl_ecc_sign,
  r_ossl_ecc_verify,
  r_ossl_ecc_derive,
};

const REccOps *
r_ecc_openssl_ops (void)
{
  return &r_ossl_ecc;
}
