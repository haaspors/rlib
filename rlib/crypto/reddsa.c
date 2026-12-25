/* RLIB - Convenience library for useful things
 * Copyright (C) 2016  Haakon Sporsheim <haakon.sporsheim@gmail.com>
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

#include <rlib/crypto/red25519.h>
#include <rlib/crypto/red448.h>
#include <rlib/crypto/recurve-edwards.h>

#include <rlib/format/rasn1.h>
#include <rlib/format/roid.h>

#include <rlib/rmem.h>
#include <rlib/rrand.h>

/* A public key, a seed, R and S all have the curve's encoding size; a
 * signature is R followed by S. */
#define R_EDDSA_MAX_SIZE    R_ED448_PUB_KEY_SIZE

typedef struct {
  RCryptoKey key;
  ruint8 pub_enc[R_EDDSA_MAX_SIZE];
} REdDsaPubKey;

typedef struct {
  REdDsaPubKey pub;
  ruint8 seed[R_EDDSA_MAX_SIZE];
} REdDsaPrivKey;

typedef struct {
  RCryptoAlgoInfo pub_info;
  RCryptoAlgoInfo priv_info;
  REcurveID curve;
  ruint bits;
  rsize size;
  const ruint8 * order;   /* L, big-endian */
  rsize ordersize;
  const rchar * oid;
} REdDsaParams;

#define R_EDDSA_KEY_OPS(k) ((const REdDsaOps *) (k)->backend)

static RCryptoResult r_eddsa_sign_vt (const RCryptoKey * key, RPrng * prng,
    RMsgDigestType mdtype, rconstpointer hash, rsize hashsize,
    rpointer sig, rsize * sigsize);
static RCryptoResult r_eddsa_verify_vt (const RCryptoKey * key,
    RMsgDigestType mdtype, rconstpointer hash, rsize hashsize,
    rconstpointer sig, rsize sigsize);
static RCryptoResult r_eddsa_pub_key_export (const RCryptoKey * key,
    RAsn1BinEncoder * enc);
static RCryptoResult r_eddsa_priv_key_export (const RCryptoKey * key,
    RAsn1BinEncoder * enc);

static const ruint8 ed25519_L_be[32] = {
  0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x14, 0xde, 0xf9, 0xde, 0xa2, 0xf7, 0x9c, 0xd6,
  0x58, 0x12, 0x63, 0x1a, 0x5c, 0xf5, 0xd3, 0xed,
};

static const ruint8 ed448_L_be[56] = {
  0x3f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0xff, 0xff, 0xff, 0xff, 0x7c, 0xca, 0x23, 0xe9,
  0xc4, 0x4e, 0xdb, 0x49, 0xae, 0xd6, 0x36, 0x90,
  0x21, 0x6c, 0xc2, 0x72, 0x8d, 0xc5, 0x8f, 0x55,
  0x23, 0x78, 0xc2, 0x92, 0xab, 0x58, 0x44, 0xf3,
};

static const REdDsaParams g_ed25519 = {
  { R_CRYPTO_ALGO_ED25519, R_ED25519_STR, NULL, NULL, NULL, r_eddsa_verify_vt,
    r_eddsa_pub_key_export, r_eddsa_pub_key_export },
  { R_CRYPTO_ALGO_ED25519, R_ED25519_STR, NULL, NULL, r_eddsa_sign_vt, r_eddsa_verify_vt,
    r_eddsa_priv_key_export, r_eddsa_pub_key_export },
  R_ECURVE_ID_X25519, 255, R_ED25519_PUB_KEY_SIZE, ed25519_L_be, sizeof (ed25519_L_be),
  R_RFC8410_OID_ED25519,
};

static const REdDsaParams g_ed448 = {
  { R_CRYPTO_ALGO_ED448, R_ED448_STR, NULL, NULL, NULL, r_eddsa_verify_vt,
    r_eddsa_pub_key_export, r_eddsa_pub_key_export },
  { R_CRYPTO_ALGO_ED448, R_ED448_STR, NULL, NULL, r_eddsa_sign_vt, r_eddsa_verify_vt,
    r_eddsa_priv_key_export, r_eddsa_pub_key_export },
  R_ECURVE_ID_X448, 448, R_ED448_PUB_KEY_SIZE, ed448_L_be, sizeof (ed448_L_be),
  R_RFC8410_OID_ED448,
};

static const REdDsaOps *
r_eddsa_ops (const REdDsaParams * params)
{
#ifdef R_CRYPTO_BACKEND_OPENSSL
  return params == &g_ed448 ? r_ed448_openssl_ops () : r_ed25519_openssl_ops ();
#else
  return params == &g_ed448 ? r_ed448_builtin_ops () : r_ed25519_builtin_ops ();
#endif
}

static rboolean
r_eddsa_is_available (const REdDsaOps * ops)
{
  return ops->available == NULL || ops->available ();
}

rboolean
r_ed25519_is_available (void)
{
  return r_eddsa_is_available (r_eddsa_ops (&g_ed25519));
}

rboolean
r_ed448_is_available (void)
{
  return r_eddsa_is_available (r_eddsa_ops (&g_ed448));
}

/* RFC 8032 requires S < L. S is little-endian and may be longer than L. */
static rboolean
r_eddsa_s_is_canonical (const REdDsaParams * params, const ruint8 * s)
{
  rsize i;

  for (i = params->ordersize; i < params->size; i++) {
    if (s[i] != 0)
      return FALSE;
  }
  for (i = 0; i < params->ordersize; i++) {
    ruint8 sb = s[params->ordersize - 1 - i], lb = params->order[i];
    if (sb != lb)
      return sb < lb;
  }
  return FALSE;
}

static rboolean
r_eddsa_point_is_valid (const REdDsaParams * params, const ruint8 * enc)
{
  REcurveEdwards curve;
  REcurveEdwardsPoint P;
  rboolean ret;

  if (!r_ecurve_edwards_init (&curve, params->curve))
    return FALSE;
  ret = r_ecurve_edwards_point_decode (&P, enc, &curve);
  r_ecurve_edwards_clear (&curve);
  return ret;
}

static void
r_eddsa_pub_key_free (rpointer data)
{
  REdDsaPubKey * key;
  if ((key = data) != NULL) {
    r_crypto_key_destroy ((RCryptoKey *)key);
    r_free (key);
  }
}

static void
r_eddsa_priv_key_free (rpointer data)
{
  REdDsaPrivKey * key;
  if ((key = data) != NULL) {
    r_crypto_key_destroy ((RCryptoKey *)key);
    r_memclear_secure (key->seed, sizeof (key->seed));
    r_free (key);
  }
}

static RCryptoKey *
r_eddsa_pub_key_new (const REdDsaParams * params, rconstpointer pub, rsize pubsize)
{
  const REdDsaOps * ops = r_eddsa_ops (params);
  const ruint failures = r_mem_failures ();
  REdDsaPubKey * ret;

  if (R_UNLIKELY (pub == NULL || pubsize != params->size))
    return NULL;
  if (!r_eddsa_point_is_valid (params, pub))
    return NULL;
  if ((ret = r_mem_new0 (REdDsaPubKey)) == NULL) return NULL;

  r_ref_init (&ret->key, r_eddsa_pub_key_free);
  ret->key.type = R_CRYPTO_PUBLIC_KEY;
  ret->key.algo = &params->pub_info;
  ret->key.bits = params->bits;
  r_memcpy (ret->pub_enc, pub, params->size);

  if (!r_crypto_key_backend_init (&ret->key, &ops->base) ||
      !ops->setup_public (ret->key.state, ret->pub_enc))
    r_crypto_key_destroy (&ret->key);

  return r_crypto_key_unless_oom ((RCryptoKey *)ret, failures);
}

static RCryptoKey *
r_eddsa_priv_key_new (const REdDsaParams * params, rconstpointer seed, rsize seedsize)
{
  const REdDsaOps * ops = r_eddsa_ops (params);
  REdDsaPrivKey * ret;

  if (R_UNLIKELY (seed == NULL || seedsize != params->size))
    return NULL;
  if ((ret = r_mem_new0 (REdDsaPrivKey)) == NULL) return NULL;

  r_ref_init (&ret->pub.key, r_eddsa_priv_key_free);
  ret->pub.key.type = R_CRYPTO_PRIVATE_KEY;
  ret->pub.key.algo = &params->priv_info;
  ret->pub.key.bits = params->bits;
  r_memcpy (ret->seed, seed, params->size);

  if (!r_crypto_key_backend_init (&ret->pub.key, &ops->base) ||
      !ops->setup_private (ret->pub.key.state, ret->seed, ret->pub.pub_enc)) {
    r_crypto_key_unref ((RCryptoKey *)ret);
    return NULL;
  }

  return (RCryptoKey *)ret;
}

static RCryptoKey *
r_eddsa_priv_key_new_gen (const REdDsaParams * params, RPrng * prng)
{
  ruint8 seed[R_EDDSA_MAX_SIZE];
  RCryptoKey * key = NULL;

  if (!r_crypto_keygen_prng_ref (&prng)) return NULL;
  if (r_eddsa_ops (params)->generate (prng, seed))
    key = r_eddsa_priv_key_new (params, seed, params->size);

  r_memclear_secure (seed, sizeof (seed));
  r_crypto_keygen_prng_unref (prng);
  return key;
}

static rboolean
r_eddsa_key_get_pub (const REdDsaParams * params, const RCryptoKey * key,
    const ruint8 ** pub, rsize * size)
{
  if (R_UNLIKELY (key == NULL || pub == NULL || size == NULL))
    return FALSE;
  if (R_UNLIKELY (key->algo->algo != params->pub_info.algo))
    return FALSE;
  *pub = ((const REdDsaPubKey *)key)->pub_enc;
  *size = params->size;
  return TRUE;
}

static RCryptoResult
r_eddsa_sign (const REdDsaParams * params, const RCryptoKey * key,
    rconstpointer msg, rsize msgsize, ruint8 * sig, rsize * sigsize)
{
  RCryptoResult ret;

  if (R_UNLIKELY (key == NULL || sig == NULL || sigsize == NULL))
    return R_CRYPTO_INVAL;
  if (R_UNLIKELY (msg == NULL && msgsize != 0))
    return R_CRYPTO_INVAL;
  if (R_UNLIKELY (key->algo->algo != params->pub_info.algo ||
        key->type != R_CRYPTO_PRIVATE_KEY))
    return R_CRYPTO_WRONG_TYPE;
  if (R_UNLIKELY (*sigsize < 2 * params->size))
    return R_CRYPTO_BUFFER_TOO_SMALL;
  if (key->backend == NULL)
    return R_CRYPTO_NOT_AVAILABLE;

  if ((ret = R_EDDSA_KEY_OPS (key)->sign (key->state, msg, msgsize, sig)) == R_CRYPTO_OK)
    *sigsize = 2 * params->size;
  return ret;
}

static RCryptoResult
r_eddsa_verify (const REdDsaParams * params, const RCryptoKey * key,
    rconstpointer msg, rsize msgsize, rconstpointer sig, rsize sigsize)
{
  const ruint failures = r_mem_failures ();
  RCryptoResult ret;

  if (R_UNLIKELY (key == NULL || sig == NULL))
    return R_CRYPTO_INVAL;
  if (R_UNLIKELY (msg == NULL && msgsize != 0))
    return R_CRYPTO_INVAL;
  if (R_UNLIKELY (sigsize != 2 * params->size))
    return R_CRYPTO_INVAL;
  if (R_UNLIKELY (key->algo->algo != params->pub_info.algo ||
        key->type != R_CRYPTO_PUBLIC_KEY))
    return R_CRYPTO_WRONG_TYPE;
  if (!r_eddsa_s_is_canonical (params, (const ruint8 *) sig + params->size))
    return R_CRYPTO_INVAL;
  if (key->backend == NULL)
    return r_eddsa_point_is_valid (params, sig) ? R_CRYPTO_NOT_AVAILABLE : R_CRYPTO_INVAL;

  /* Decoding R costs as much as a verify, so only a failed one pays for
   * telling a malformed R from a signature that doesn't verify. */
  ret = R_EDDSA_KEY_OPS (key)->verify (key->state, msg, msgsize, sig);
  if (ret == R_CRYPTO_VERIFY_FAILED && !r_eddsa_point_is_valid (params, sig))
    ret = R_CRYPTO_INVAL;
  if (ret != R_CRYPTO_OK && r_mem_failures () != failures)
    ret = R_CRYPTO_ERROR;
  return ret;
}

/* The key operations of RCryptoAlgoInfo. EdDSA here is "pure": it signs the
 * message itself, so mdtype is ignored and the hash argument is the
 * message. */
static const REdDsaParams *
r_eddsa_params (const RCryptoKey * key)
{
  return key->algo->algo == R_CRYPTO_ALGO_ED448 ? &g_ed448 : &g_ed25519;
}

static RCryptoResult
r_eddsa_sign_vt (const RCryptoKey * key, RPrng * prng, RMsgDigestType mdtype,
    rconstpointer hash, rsize hashsize, rpointer sig, rsize * sigsize)
{
  (void)prng;
  (void)mdtype;
  return r_eddsa_sign (r_eddsa_params (key), key, hash, hashsize, sig, sigsize);
}

static RCryptoResult
r_eddsa_verify_vt (const RCryptoKey * key, RMsgDigestType mdtype,
    rconstpointer hash, rsize hashsize, rconstpointer sig, rsize sigsize)
{
  (void)mdtype;
  return r_eddsa_verify (r_eddsa_params (key), key, hash, hashsize, sig, sigsize);
}

/* An AlgorithmIdentifier without parameters (RFC 8410 section 3). */
static rboolean
r_eddsa_write_algorithm (const REdDsaParams * params, RAsn1BinEncoder * enc)
{
  const ruint8 seq = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE);

  return r_asn1_bin_encoder_begin_constructed (enc, seq, 0) == R_ASN1_ENCODER_OK &&
    r_asn1_bin_encoder_add_oid_rawsz (enc, params->oid) == R_ASN1_ENCODER_OK &&
    r_asn1_bin_encoder_end_constructed (enc) == R_ASN1_ENCODER_OK;
}

static RCryptoResult
r_eddsa_pub_key_export (const RCryptoKey * key, RAsn1BinEncoder * enc)
{
  const ruint8 seq = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE);
  const REdDsaParams * params = r_eddsa_params (key);

  return r_asn1_bin_encoder_begin_constructed (enc, seq, 0) == R_ASN1_ENCODER_OK &&
    r_eddsa_write_algorithm (params, enc) &&
    r_asn1_bin_encoder_add_bit_string_raw (enc, ((const REdDsaPubKey *)key)->pub_enc,
        params->size) == R_ASN1_ENCODER_OK &&
    r_asn1_bin_encoder_end_constructed (enc) == R_ASN1_ENCODER_OK ? R_CRYPTO_OK : R_CRYPTO_ERROR;
}

/* PKCS#8 whose private key is a CurvePrivateKey, an OCTET STRING with the seed in it
 * (RFC 8410 section 7). */
static RCryptoResult
r_eddsa_priv_key_export (const RCryptoKey * key, RAsn1BinEncoder * enc)
{
  const ruint8 seq = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE);
  const ruint8 octet = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_PRIMITIVE, R_ASN1_ID_OCTET_STRING);
  const REdDsaParams * params = r_eddsa_params (key);

  return r_asn1_bin_encoder_begin_constructed (enc, seq, 0) == R_ASN1_ENCODER_OK &&
    r_asn1_bin_encoder_add_integer_i32 (enc, 0) == R_ASN1_ENCODER_OK &&
    r_eddsa_write_algorithm (params, enc) &&
    r_asn1_bin_encoder_begin_octet_string (enc, 0) == R_ASN1_ENCODER_OK &&
    r_asn1_bin_encoder_add_raw (enc, octet, ((const REdDsaPrivKey *)key)->seed,
        params->size) == R_ASN1_ENCODER_OK &&
    r_asn1_bin_encoder_end_octet_string (enc) == R_ASN1_ENCODER_OK &&
    r_asn1_bin_encoder_end_constructed (enc) == R_ASN1_ENCODER_OK ? R_CRYPTO_OK : R_CRYPTO_ERROR;
}

RCryptoKey *
r_ed25519_pub_key_new (rconstpointer pub, rsize pubsize)
{
  return r_eddsa_pub_key_new (&g_ed25519, pub, pubsize);
}

RCryptoKey *
r_ed25519_priv_key_new (rconstpointer seed, rsize seedsize)
{
  return r_eddsa_priv_key_new (&g_ed25519, seed, seedsize);
}

RCryptoKey *
r_ed25519_priv_key_new_gen (RPrng * prng)
{
  return r_eddsa_priv_key_new_gen (&g_ed25519, prng);
}

rboolean
r_ed25519_key_get_pub (const RCryptoKey * key, const ruint8 ** pub, rsize * size)
{
  return r_eddsa_key_get_pub (&g_ed25519, key, pub, size);
}

RCryptoResult
r_ed25519_sign (const RCryptoKey * key, rconstpointer msg, rsize msgsize,
    ruint8 * sig, rsize * sigsize)
{
  return r_eddsa_sign (&g_ed25519, key, msg, msgsize, sig, sigsize);
}

RCryptoResult
r_ed25519_verify (const RCryptoKey * key, rconstpointer msg, rsize msgsize,
    rconstpointer sig, rsize sigsize)
{
  return r_eddsa_verify (&g_ed25519, key, msg, msgsize, sig, sigsize);
}

RCryptoKey *
r_ed448_pub_key_new (rconstpointer pub, rsize pubsize)
{
  return r_eddsa_pub_key_new (&g_ed448, pub, pubsize);
}

RCryptoKey *
r_ed448_priv_key_new (rconstpointer seed, rsize seedsize)
{
  return r_eddsa_priv_key_new (&g_ed448, seed, seedsize);
}

RCryptoKey *
r_ed448_priv_key_new_gen (RPrng * prng)
{
  return r_eddsa_priv_key_new_gen (&g_ed448, prng);
}

rboolean
r_ed448_key_get_pub (const RCryptoKey * key, const ruint8 ** pub, rsize * size)
{
  return r_eddsa_key_get_pub (&g_ed448, key, pub, size);
}

RCryptoResult
r_ed448_sign (const RCryptoKey * key, rconstpointer msg, rsize msgsize,
    ruint8 * sig, rsize * sigsize)
{
  return r_eddsa_sign (&g_ed448, key, msg, msgsize, sig, sigsize);
}

RCryptoResult
r_ed448_verify (const RCryptoKey * key, rconstpointer msg, rsize msgsize,
    rconstpointer sig, rsize sigsize)
{
  return r_eddsa_verify (&g_ed448, key, msg, msgsize, sig, sigsize);
}
