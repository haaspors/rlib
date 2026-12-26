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

#include <rlib/crypto/rdh.h>

#include <rlib/format/roid.h>
#include <rlib/rmem.h>

#include "rdh-groups.inc"

#define R_DH_MAX_P_BITS         10000

typedef struct {
  const ruint8 * p;
  rsize p_len;
  ruint8 g;
  /* Estimated security strength in bits (RFC 7919 App. A / NIST SP
   * 800-57), used as a conservative lower bound to size the short
   * private exponent (2*strength) in r_dh_priv_key_gen. */
  ruint16 strength;
} RDhGroupParams;

static const RDhGroupParams g__dh_groups[R_DH_GROUP_COUNT] = {
  { rfc3526_group14_p, sizeof (rfc3526_group14_p), 2, 112 },
  { rfc3526_group15_p, sizeof (rfc3526_group15_p), 2, 125 },
  { rfc3526_group16_p, sizeof (rfc3526_group16_p), 2, 150 },
  { rfc3526_group17_p, sizeof (rfc3526_group17_p), 2, 175 },
  { rfc3526_group18_p, sizeof (rfc3526_group18_p), 2, 192 },
  { rfc7919_ffdhe2048_p, sizeof (rfc7919_ffdhe2048_p), 2, 103 },
  { rfc7919_ffdhe3072_p, sizeof (rfc7919_ffdhe3072_p), 2, 125 },
  { rfc7919_ffdhe4096_p, sizeof (rfc7919_ffdhe4096_p), 2, 150 },
  { rfc7919_ffdhe6144_p, sizeof (rfc7919_ffdhe6144_p), 2, 175 },
  { rfc7919_ffdhe8192_p, sizeof (rfc7919_ffdhe8192_p), 2, 192 },
};

typedef struct {
  RCryptoKey key;

  rmpint p;
  rmpint g;
  rmpint q;   /* 0 unless it is an X9.42 key */
  rmpint y;
} RDhPubKey;

typedef struct {
  RDhPubKey pub;

  rint32 ver;
  rmpint x;
} RDhPrivKey;

static void
r_dh_pub_key_free (rpointer data)
{
  RDhPubKey * key;

  if ((key = data) != NULL) {
    r_crypto_key_destroy ((RCryptoKey *)key);
    r_mpint_clear (&key->p);
    r_mpint_clear (&key->g);
    r_mpint_clear (&key->q);
    r_mpint_clear (&key->y);
    r_free (key);
  }
}

/* FALSE if there wasn't memory for them all */
static rboolean
r_dh_pub_key_has_values (const RDhPubKey * pub)
{
  return !r_mpint_isoom (&pub->p) && !r_mpint_isoom (&pub->g) &&
    !r_mpint_isoom (&pub->q) && !r_mpint_isoom (&pub->y);
}

/* A group can come from a peer, and computing with one this large takes seconds. */
static rboolean
r_dh_group_costs_too_much (const rmpint * p)
{
  return r_mpint_bits_used (p) > R_DH_MAX_P_BITS;
}

static RCryptoResult
r_dh_pub_key_export (const RCryptoKey * key, RAsn1BinEncoder * enc)
{
  RCryptoResult ret = R_CRYPTO_ERROR;
  const RDhPubKey * pk = (const RDhPubKey *)key;
  ruint8 id = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE);

  /* SubjectPublicKeyInfo ::= SEQUENCE {
   *   AlgorithmIdentifier { dhKeyAgreement, DHParameter { p, g } } or
   *     { dhpublicnumber, DomainParameters { p, g, q } },
   *   BIT STRING (INTEGER y)  -- DHPublicKey, RFC 3279 / PKCS#3 */
  if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) != R_ASN1_ENCODER_OK)
    return ret;

  if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
    if (r_mpint_iszero (&pk->q))
      r_asn1_bin_encoder_add_oid_rawsz (enc, R_RSA_OID_DH_KEY_AGREEMENT);
    else
      r_asn1_bin_encoder_add_oid_rawsz (enc, R_X9_42_OID_DH_PUBLIC_NUMBER);
    if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
      r_asn1_bin_encoder_add_integer_mpint (enc, &pk->p);
      r_asn1_bin_encoder_add_integer_mpint (enc, &pk->g);
      if (!r_mpint_iszero (&pk->q))
        r_asn1_bin_encoder_add_integer_mpint (enc, &pk->q);
      r_asn1_bin_encoder_end_constructed (enc);
    }
    r_asn1_bin_encoder_end_constructed (enc);
  }

  if (r_asn1_bin_encoder_begin_bit_string (enc, 0) == R_ASN1_ENCODER_OK) {
    if (r_asn1_bin_encoder_add_integer_mpint (enc, &pk->y) == R_ASN1_ENCODER_OK)
      ret = R_CRYPTO_OK;
    r_asn1_bin_encoder_end_bit_string (enc);
  }

  r_asn1_bin_encoder_end_constructed (enc);
  return ret;
}

static RCryptoResult
r_dh_priv_key_export (const RCryptoKey * key, RAsn1BinEncoder * enc)
{
  /* Self-describing payload mirroring how rlib treats DSA: a single
   * SEQUENCE { ver, p, g, x, q OPTIONAL } so the importer doesn't have to
   * thread (p, g) down from a wrapping AlgorithmIdentifier. */
  ruint8 id = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE);

  if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
    const RDhPrivKey * pk = (const RDhPrivKey *)key;
    if (r_asn1_bin_encoder_add_integer_i32 (enc, pk->ver) == R_ASN1_ENCODER_OK &&
        r_asn1_bin_encoder_add_integer_mpint (enc, &pk->pub.p) == R_ASN1_ENCODER_OK &&
        r_asn1_bin_encoder_add_integer_mpint (enc, &pk->pub.g) == R_ASN1_ENCODER_OK &&
        r_asn1_bin_encoder_add_integer_mpint (enc, &pk->x) == R_ASN1_ENCODER_OK &&
        (r_mpint_iszero (&pk->pub.q) ||
         r_asn1_bin_encoder_add_integer_mpint (enc, &pk->pub.q) == R_ASN1_ENCODER_OK)) {
      r_asn1_bin_encoder_end_constructed (enc);
      return R_CRYPTO_OK;
    }
    r_asn1_bin_encoder_end_constructed (enc);
  }

  return R_CRYPTO_ERROR;
}

static void
r_dh_pub_key_init (RCryptoKey * key, ruint bits)
{
  static const RCryptoAlgoInfo dh_pub_key_info = {
    R_CRYPTO_ALGO_DH, R_DH_STR,
    NULL, NULL, NULL, NULL, r_dh_pub_key_export, r_dh_pub_key_export
  };

  r_ref_init (key, r_dh_pub_key_free);
  key->type = R_CRYPTO_PUBLIC_KEY;
  key->algo = &dh_pub_key_info;
  key->bits = bits;
}

static void
r_dh_priv_key_free (rpointer data)
{
  RDhPrivKey * key;

  if ((key = data) != NULL) {
    r_crypto_key_destroy ((RCryptoKey *)key);
    r_mpint_clear (&key->x);
    r_dh_pub_key_free (key);
  }
}

#define R_DH_KEY_OPS(k) ((const RDhOps *) (k)->backend)

static const RDhOps *
r_dh_ops (void)
{
#ifdef R_CRYPTO_BACKEND_OPENSSL
  return r_dh_openssl_ops ();
#else
  return r_dh_builtin_ops ();
#endif
}

rboolean
r_dh_is_available (void)
{
  const RDhOps * ops = r_dh_ops ();

  return ops->available == NULL || ops->available ();
}

/* Called once the key's fields are final. A key whose backend can't take
 * it keeps no backend, and r_dh_compute_shared then returns
 * R_CRYPTO_NOT_AVAILABLE. FALSE if there is no memory for it. */
static rboolean
r_dh_priv_key_setup (RCryptoKey * key, ruint bits)
{
  RDhPrivKey * priv = (RDhPrivKey *) key;
  const RDhOps * ops = r_dh_ops ();
  const ruint failures = r_mem_failures ();
  RDhKeyParams params = { &priv->pub.p, &priv->pub.g, &priv->pub.y, &priv->x };

  static const RCryptoAlgoInfo dh_priv_key_info = {
    R_CRYPTO_ALGO_DH, R_DH_STR,
    NULL, NULL, NULL, NULL, r_dh_priv_key_export, r_dh_pub_key_export
  };

  r_ref_init (key, r_dh_priv_key_free);
  key->type = R_CRYPTO_PRIVATE_KEY;
  key->algo = &dh_priv_key_info;
  key->bits = bits;

  if (r_dh_group_costs_too_much (&priv->pub.p) ||
      !r_crypto_key_backend_init (key, &ops->base) ||
      !ops->setup (key->state, &params))
    r_crypto_key_destroy (key);
  return r_mem_failures () == failures;
}

RCryptoKey *
r_dh_pub_key_new (const rmpint * p, const rmpint * g, const rmpint * y)
{
  RDhPubKey * ret;

  if (R_UNLIKELY (p == NULL || g == NULL || y == NULL))
    return NULL;

  if ((ret = r_mem_new0 (RDhPubKey)) != NULL) {
    r_mpint_init_copy (&ret->p, p);
    r_mpint_init_copy (&ret->g, g);
    r_mpint_init (&ret->q);
    r_mpint_init_copy (&ret->y, y);
    if (!r_dh_pub_key_has_values (ret)) {
      r_dh_pub_key_free (ret);
      return NULL;
    }
    r_dh_pub_key_init (&ret->key, r_mpint_bits_used (&ret->p));
  }

  return (RCryptoKey *)ret;
}

static rboolean
r_dh_q_is_usable (const rmpint * p, const rmpint * q)
{
  return r_mpint_cmp_i32 (q, 1) > 0 && r_mpint_cmp (q, p) < 0;
}

/* There is no key without its q: it would pass for one of PKCS#3. */
static RCryptoKey *
r_dh_key_set_q (RCryptoKey * key, const rmpint * q)
{
  RDhPubKey * pub = (RDhPubKey *) key;

  if (pub != NULL) {
    r_mpint_set (&pub->q, q);
    if (r_mpint_isoom (&pub->q)) {
      r_crypto_key_unref (key);
      key = NULL;
    }
  }

  return key;
}

RCryptoKey *
r_dh_pub_key_new_with_q (const rmpint * p, const rmpint * g, const rmpint * q,
    const rmpint * y)
{
  if (!r_dh_q_is_usable (p, q))
    return NULL;
  return r_dh_key_set_q (r_dh_pub_key_new (p, g, y), q);
}

RCryptoKey *
r_dh_pub_key_new_binary (rconstpointer p, rsize psize,
    rconstpointer g, rsize gsize,
    rconstpointer y, rsize ysize)
{
  RDhPubKey * ret;

  if (R_UNLIKELY (p == NULL || psize == 0 || g == NULL || gsize == 0 ||
      y == NULL || ysize == 0))
    return NULL;

  if ((ret = r_mem_new0 (RDhPubKey)) != NULL) {
    r_mpint_init_binary (&ret->p, p, psize);
    r_mpint_init_binary (&ret->g, g, gsize);
    r_mpint_init (&ret->q);
    r_mpint_init_binary (&ret->y, y, ysize);
    if (!r_dh_pub_key_has_values (ret)) {
      r_dh_pub_key_free (ret);
      return NULL;
    }
    r_dh_pub_key_init (&ret->key, r_mpint_bits_used (&ret->p));
  }

  return (RCryptoKey *)ret;
}

/* x has to be in [1, p-2] (PKCS#3 section 7.1). */
static rboolean
r_dh_priv_key_is_in_range (const rmpint * p, const rmpint * g, const rmpint * x)
{
  rmpint p_1;
  rboolean ret;

  r_mpint_init (&p_1);
  ret = r_mpint_isodd (p) && r_mpint_sub_i32 (&p_1, p, 1) &&
    r_mpint_cmp_i32 (g, 1) > 0 && r_mpint_cmp (g, &p_1) < 0 &&
    r_mpint_cmp_i32 (x, 1) >= 0 && r_mpint_cmp (x, &p_1) < 0;
  r_mpint_clear (&p_1);
  return ret;
}

RCryptoKey *
r_dh_priv_key_new (const rmpint * p, const rmpint * g,
    const rmpint * y, const rmpint * x)
{
  RDhPrivKey * ret;

  if (R_UNLIKELY (p == NULL || g == NULL || y == NULL || x == NULL))
    return NULL;

  if ((ret = r_mem_new0 (RDhPrivKey)) != NULL) {
    ret->ver = 0;
    r_mpint_init_copy (&ret->pub.p, p);
    r_mpint_init_copy (&ret->pub.g, g);
    r_mpint_init (&ret->pub.q);
    r_mpint_init_copy (&ret->pub.y, y);
    r_mpint_init_copy_secure (&ret->x, x);
    if (!r_dh_pub_key_has_values (&ret->pub) || r_mpint_isoom (&ret->x) ||
        !r_dh_priv_key_is_in_range (&ret->pub.p, &ret->pub.g, &ret->x)) {
      r_dh_priv_key_free (ret);
      return NULL;
    }
    if (!r_dh_priv_key_setup (&ret->pub.key, r_mpint_bits_used (&ret->pub.p))) {
      r_dh_priv_key_free (ret);
      return NULL;
    }
  }

  return (RCryptoKey *)ret;
}

/* Compute the y of a private key which comes without it. One of 1 or p-1 is a
 * y that no peer may accept. */
static rboolean
r_dh_public_from_private (const rmpint * p, const rmpint * g, const rmpint * x,
    rmpint * y)
{
  rmpint p_1;
  rboolean ok;

  r_mpint_init (&p_1);
  ok = !r_dh_group_costs_too_much (p) && r_dh_priv_key_is_in_range (p, g, x) &&
    r_mpint_sub_i32 (&p_1, p, 1) &&
    r_dh_ops ()->public_from_private (p, g, x, y) &&
    r_mpint_cmp_i32 (y, 1) > 0 && r_mpint_cmp (y, &p_1) < 0;
  r_mpint_clear (&p_1);

  return ok;
}

/* Whether x is one for the q of an X9.42 key, [1, q-1]. */
static rboolean
r_dh_x_is_below_q (const rmpint * p, const rmpint * q, const rmpint * x)
{
  return r_dh_q_is_usable (p, q) && r_mpint_cmp (x, q) < 0;
}

RCryptoKey *
r_dh_priv_key_new_from_x (const rmpint * p, const rmpint * g, const rmpint * q,
    const rmpint * x)
{
  RCryptoKey * ret = NULL;
  rmpint y;

  if (q != NULL && !r_dh_x_is_below_q (p, q, x))
    return NULL;

  r_mpint_init (&y);
  if (r_dh_public_from_private (p, g, x, &y)) {
    ret = r_dh_priv_key_new (p, g, &y, x);
    if (q != NULL)
      ret = r_dh_key_set_q (ret, q);
  }
  r_mpint_clear (&y);

  return ret;
}

RCryptoKey *
r_dh_priv_key_new_binary (rconstpointer p, rsize psize,
    rconstpointer g, rsize gsize,
    rconstpointer y, rsize ysize,
    rconstpointer x, rsize xsize)
{
  RDhPrivKey * ret;

  if (R_UNLIKELY (p == NULL || psize == 0 || g == NULL || gsize == 0 ||
      y == NULL || ysize == 0 || x == NULL || xsize == 0))
    return NULL;

  if ((ret = r_mem_new0 (RDhPrivKey)) != NULL) {
    ret->ver = 0;
    r_mpint_init_binary (&ret->pub.p, p, psize);
    r_mpint_init_binary (&ret->pub.g, g, gsize);
    r_mpint_init (&ret->pub.q);
    r_mpint_init_binary (&ret->pub.y, y, ysize);
    r_mpint_init_binary_secure (&ret->x, x, xsize);
    if (!r_dh_pub_key_has_values (&ret->pub) || r_mpint_isoom (&ret->x) ||
        !r_dh_priv_key_is_in_range (&ret->pub.p, &ret->pub.g, &ret->x)) {
      r_dh_priv_key_free (ret);
      return NULL;
    }
    if (!r_dh_priv_key_setup (&ret->pub.key, r_mpint_bits_used (&ret->pub.p))) {
      r_dh_priv_key_free (ret);
      return NULL;
    }
  }

  return (RCryptoKey *)ret;
}

/* Generate a DH private key on group (p, g). @ebits caps the private
 * exponent's bit length; 0 (or a value >= the modulus width) means a
 * full-width exponent, the conservative default for arbitrary,
 * possibly non-safe-prime groups. A short exponent is only requested
 * for the named safe-prime groups (see r_dh_priv_key_new_gen_named). */
static RCryptoKey *
r_dh_priv_key_gen (const rmpint * p, const rmpint * g, ruint ebits, RPrng * prng)
{
  RDhPrivKey * ret;
  rmpint p_2;

  if (R_UNLIKELY (p == NULL || g == NULL))
    return NULL;
  if (R_UNLIKELY (r_mpint_cmp_i32 (p, 5) < 0 || r_mpint_iseven (p) || r_dh_group_costs_too_much (p)))
    return NULL;

  if (!r_crypto_keygen_prng_ref (&prng))
    return NULL;

  if ((ret = r_mem_new0 (RDhPrivKey)) == NULL)
    goto out;

  ret->ver = 0;
  r_mpint_init_copy (&ret->pub.p, p);
  r_mpint_init_copy (&ret->pub.g, g);
  r_mpint_init (&ret->pub.q);
  r_mpint_init (&ret->pub.y);
  r_mpint_init_secure (&ret->x);

  if (ebits >= r_mpint_bits_used (p))
    ebits = 0;
  r_mpint_init (&p_2);

  if (!r_mpint_sub_i32 (&p_2, p, 2) ||
      !r_dh_ops ()->generate (p, g, ebits, prng, &ret->x, &ret->pub.y) ||
      !r_dh_pub_key_has_values (&ret->pub) ||
      r_mpint_cmp_i32 (&ret->x, 2) < 0 || r_mpint_cmp (&ret->x, &p_2) > 0) {
    r_dh_priv_key_free (ret);
    ret = NULL;
  } else if (!r_dh_priv_key_setup (&ret->pub.key, r_mpint_bits_used (&ret->pub.p))) {
    r_dh_priv_key_free (ret);
    ret = NULL;
  }

  r_mpint_clear (&p_2);

out:
  r_crypto_keygen_prng_unref (prng);

  return (RCryptoKey *)ret;
}

RCryptoKey *
r_dh_priv_key_new_gen (const rmpint * p, const rmpint * g, RPrng * prng)
{
  return r_dh_priv_key_gen (p, g, 0, prng);
}

rboolean
r_dh_pub_key_get_p (const RCryptoKey * key, rmpint * p)
{
  if (R_UNLIKELY (key == NULL || p == NULL)) return FALSE;
  if (R_UNLIKELY (key->algo->algo != R_CRYPTO_ALGO_DH)) return FALSE;

  r_mpint_set (p, &((const RDhPubKey *)key)->p);
  return !r_mpint_isoom (p);
}

rboolean
r_dh_pub_key_get_g (const RCryptoKey * key, rmpint * g)
{
  if (R_UNLIKELY (key == NULL || g == NULL)) return FALSE;
  if (R_UNLIKELY (key->algo->algo != R_CRYPTO_ALGO_DH)) return FALSE;

  r_mpint_set (g, &((const RDhPubKey *)key)->g);
  return !r_mpint_isoom (g);
}

rboolean
r_dh_pub_key_get_q (const RCryptoKey * key, rmpint * q)
{
  if (R_UNLIKELY (key == NULL || q == NULL)) return FALSE;
  if (R_UNLIKELY (key->algo->algo != R_CRYPTO_ALGO_DH)) return FALSE;
  if (r_mpint_iszero (&((const RDhPubKey *)key)->q)) return FALSE;

  r_mpint_set (q, &((const RDhPubKey *)key)->q);
  return !r_mpint_isoom (q);
}

rboolean
r_dh_pub_key_get_y (const RCryptoKey * key, rmpint * y)
{
  if (R_UNLIKELY (key == NULL || y == NULL)) return FALSE;
  if (R_UNLIKELY (key->algo->algo != R_CRYPTO_ALGO_DH)) return FALSE;

  r_mpint_set (y, &((const RDhPubKey *)key)->y);
  return !r_mpint_isoom (y);
}

rboolean
r_dh_priv_key_get_x (const RCryptoKey * key, rmpint * x)
{
  if (R_UNLIKELY (key == NULL || x == NULL)) return FALSE;
  if (R_UNLIKELY (key->algo->algo != R_CRYPTO_ALGO_DH)) return FALSE;
  if (R_UNLIKELY (key->type != R_CRYPTO_PRIVATE_KEY)) return FALSE;

  r_mpint_set (x, &((const RDhPrivKey *)key)->x);
  return !r_mpint_isoom (x);
}

/* RFC 2631 section 2.1.5: y^q mod p is 1 for a y in the subgroup of order q.
 * With any other the secret would be one of the few in a small subgroup, and
 * tell the peer x modulo its order. */
static RCryptoResult
r_dh_check_subgroup (const rmpint * p, const rmpint * q, const rmpint * y)
{
  RCryptoResult ret = R_CRYPTO_ERROR;
  rmpint v;

  r_mpint_init (&v);
  if (r_mpint_expmod (&v, y, q, p))
    ret = r_mpint_cmp_i32 (&v, 1) == 0 ? R_CRYPTO_OK : R_CRYPTO_INVAL;
  r_mpint_clear (&v);

  return ret;
}

RCryptoResult
r_dh_compute_shared (const RCryptoKey * priv, const RCryptoKey * peer_pub,
    ruint8 * out, rsize * outsize)
{
  const RDhPrivKey * me;
  const RDhPubKey * peer;
  rmpint p_1;
  rsize pbytes;
  RCryptoResult ret;

  if (R_UNLIKELY (priv == NULL || peer_pub == NULL))
    return R_CRYPTO_INVAL;
  if (R_UNLIKELY (out == NULL || outsize == NULL))
    return R_CRYPTO_INVAL;
  if (R_UNLIKELY (priv->algo->algo != R_CRYPTO_ALGO_DH))
    return R_CRYPTO_WRONG_TYPE;
  if (R_UNLIKELY (peer_pub->algo->algo != R_CRYPTO_ALGO_DH))
    return R_CRYPTO_WRONG_TYPE;
  if (R_UNLIKELY (priv->type != R_CRYPTO_PRIVATE_KEY))
    return R_CRYPTO_WRONG_TYPE;

  me = (const RDhPrivKey *)priv;
  peer = (const RDhPubKey *)peer_pub;

  /* The two sides must share the same group; otherwise the shared secret
   * is meaningless and the modexp may even succeed silently. */
  if (r_mpint_cmp (&me->pub.p, &peer->p) != 0 ||
      r_mpint_cmp (&me->pub.g, &peer->g) != 0)
    return R_CRYPTO_WRONG_TYPE;
  if (!r_mpint_iszero (&me->pub.q) && !r_mpint_iszero (&peer->q) &&
      r_mpint_cmp (&me->pub.q, &peer->q) != 0)
    return R_CRYPTO_WRONG_TYPE;

  pbytes = (r_mpint_bits_used (&me->pub.p) + 7) / 8;
  if (*outsize < pbytes)
    return R_CRYPTO_BUFFER_TOO_SMALL;

  /* Reject peer pubkeys that fall outside (1, p-1). These would either
   * trivially leak the secret (y in {0, 1, p-1}) or have to come from a
   * non-conformant party — drop them rather than compute. */
  r_mpint_init (&p_1);
  if (!r_mpint_sub_i32 (&p_1, &me->pub.p, 1)) {
    ret = R_CRYPTO_ERROR;
  } else if (r_mpint_cmp_i32 (&peer->y, 1) <= 0 || r_mpint_cmp (&peer->y, &p_1) >= 0) {
    ret = R_CRYPTO_INVAL;
  } else if (priv->backend == NULL) {
    ret = R_CRYPTO_NOT_AVAILABLE;
  } else if (!r_mpint_iszero (&me->pub.q) &&
      (ret = r_dh_check_subgroup (&me->pub.p, &me->pub.q, &peer->y)) != R_CRYPTO_OK) {
    r_mpint_clear (&p_1);
    return ret;
  } else if ((ret = R_DH_KEY_OPS (priv)->derive (priv->state, &peer->y, out, pbytes)) == R_CRYPTO_OK) {
    /* A peer y of small order outside a safe-prime group gives a shared
     * secret of 1 or p-1, which carries no secret at all. */
    rmpint z;

    r_mpint_init_binary_secure (&z, out, pbytes);
    if (r_mpint_isoom (&z)) {
      r_memclear_secure (out, pbytes);
      ret = R_CRYPTO_ERROR;
    } else if (r_mpint_cmp_i32 (&z, 1) == 0 || r_mpint_cmp (&z, &p_1) == 0) {
      r_memclear_secure (out, pbytes);
      ret = R_CRYPTO_INVAL;
    } else {
      *outsize = pbytes;
    }
    r_mpint_clear (&z);
  }
  r_mpint_clear (&p_1);
  return ret;
}

RCryptoKey *
r_dh_priv_key_new_from_asn1 (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv)
{
  RDhPrivKey * ret;
  RAsn1DecoderStatus status;

  if (R_UNLIKELY (dec == NULL || tlv == NULL))
    return NULL;
  if ((ret = r_mem_new0 (RDhPrivKey)) == NULL)
    return NULL;

  r_mpint_init (&ret->pub.p);
  r_mpint_init (&ret->pub.g);
  r_mpint_init (&ret->pub.q);
  r_mpint_init (&ret->pub.y);
  r_mpint_init_secure (&ret->x);

  /* DHPrivateKey ::= SEQUENCE { ver INTEGER, p INTEGER, g INTEGER, x INTEGER,
   *   q INTEGER OPTIONAL }
   * Caller positioned the decoder at the wrapping SEQUENCE. */
  if (!r_crypto_asn1_enter (dec, tlv, R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE) ||
      !r_crypto_asn1_read_i32 (tlv, &ret->ver) || ret->ver != 0 ||
      r_asn1_bin_decoder_next (dec, tlv) != R_ASN1_DECODER_OK ||
      !r_crypto_asn1_read_mpint (tlv, &ret->pub.p) ||
      r_asn1_bin_decoder_next (dec, tlv) != R_ASN1_DECODER_OK ||
      !r_crypto_asn1_read_mpint (tlv, &ret->pub.g) ||
      r_asn1_bin_decoder_next (dec, tlv) != R_ASN1_DECODER_OK ||
      !r_crypto_asn1_read_mpint (tlv, &ret->x)) {
    r_dh_priv_key_free (ret);
    return NULL;
  }

  status = r_asn1_bin_decoder_next (dec, tlv);
  if (status != R_ASN1_DECODER_EOC && !R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_EOC) &&
      (status != R_ASN1_DECODER_OK ||
       !r_crypto_asn1_read_mpint (tlv, &ret->pub.q) ||
       !r_dh_x_is_below_q (&ret->pub.p, &ret->pub.q, &ret->x))) {
    r_dh_priv_key_free (ret);
    return NULL;
  }

  /* Recover y from (g, x, p) so the caller has a complete key without
   * having to compute it themselves. */
  if (!r_dh_public_from_private (&ret->pub.p, &ret->pub.g, &ret->x, &ret->pub.y)) {
    r_dh_priv_key_free (ret);
    return NULL;
  }

  if (!r_dh_priv_key_setup (&ret->pub.key, r_mpint_bits_used (&ret->pub.p))) {
    r_dh_priv_key_free (ret);
    return NULL;
  }
  return (RCryptoKey *)ret;
}

rboolean
r_dh_named_group_get_params (RDhNamedGroup group, rmpint * p, rmpint * g)
{
  const RDhGroupParams * gp;

  if (R_UNLIKELY (group < 0 || group >= R_DH_GROUP_COUNT))
    return FALSE;
  if (R_UNLIKELY (p == NULL || g == NULL))
    return FALSE;

  gp = &g__dh_groups[group];
  r_mpint_init_binary (p, gp->p, gp->p_len);
  r_mpint_init (g);
  r_mpint_set_u32 (g, gp->g);
  if (R_UNLIKELY (r_mpint_isoom (p) || r_mpint_isoom (g))) {
    r_mpint_clear (p);
    r_mpint_clear (g);
    return FALSE;
  }
  return TRUE;
}

RCryptoKey *
r_dh_priv_key_new_gen_named (RDhNamedGroup group, RPrng * prng)
{
  rmpint p, g;
  RCryptoKey * ret;

  if (!r_dh_named_group_get_params (group, &p, &g))
    return NULL;
  /* The named groups are RFC 3526 / RFC 7919 safe primes, so a short
   * private exponent is sound: the best attack on g^x with x from an
   * N-bit range is Pollard's kangaroo at ~2^(N/2) work. Sizing the
   * exponent at 2*strength keeps it from being the weak link while
   * shrinking the modexp ladder (one iteration per exponent bit)
   * roughly log2(p)/(2*strength)-fold. */
  ret = r_dh_priv_key_gen (&p, &g, 2u * g__dh_groups[group].strength, prng);
  r_mpint_clear (&p);
  r_mpint_clear (&g);
  return ret;
}
