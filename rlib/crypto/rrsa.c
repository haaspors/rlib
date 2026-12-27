/* RLIB - Convenience library for useful things
 * Copyright (C) 2016-2017 Haakon Sporsheim <haakon.sporsheim@gmail.com>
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

#include <rlib/crypto/rrsa.h>

#include <rlib/crypto/rhmac.h>

#include <rlib/format/rasn1.h>
#include <rlib/format/roid.h>
#include <rlib/rmem.h>

#define R_RSA_EME_PKCS1         0x02

#define R_RSA_MAX_MODULUS_BITS        16384
#define R_RSA_MAX_BITS_ANY_EXPONENT   3072    /* a wider modulus takes a short exponent only */

typedef struct {
  RCryptoKey key;
  RRsaPadding padding;
  rboolean pss_only;      /* id-RSASSA-PSS (RFC 4055 section 1.2) */
  RRsaPssParams pss;      /* mdtype is NONE if it takes any */

  rmpint n;
  rmpint e;
} RRsaPubKey;

typedef struct {
  RRsaPubKey pub;

  rint32 ver;

  rmpint d;
  rmpint p;
  rmpint q;

  rmpint dp;
  rmpint dq;
  rmpint qp;
} RRsaPrivKey;

static RCryptoResult
r_rsa_encrypt (const RCryptoKey * key, RPrng * prng,
    rconstpointer data, rsize size, rpointer out, rsize * outsize)
{
  switch (((const RRsaPubKey *)key)->padding) {
    case R_RSA_PADDING_PKCS1_V15:
      return r_rsa_pkcs1v1_5_encrypt (key, prng, data, size, out, outsize);
    case R_RSA_PADDING_PKCS1_V21:
      return r_rsa_oaep_encrypt (key, prng, data, size, out, outsize);
    default:
      return R_CRYPTO_NOT_AVAILABLE;
  }
}

static RCryptoResult
r_rsa_decrypt (const RCryptoKey * key, RPrng * prng,
    rconstpointer data, rsize size, rpointer out, rsize * outsize)
{
  (void) prng;

  switch (((const RRsaPubKey *)key)->padding) {
    case R_RSA_PADDING_PKCS1_V15:
      return r_rsa_pkcs1v1_5_decrypt (key, data, size, out, outsize);
    case R_RSA_PADDING_PKCS1_V21:
      return r_rsa_oaep_decrypt (key, data, size, out, outsize);
    default:
      return R_CRYPTO_NOT_AVAILABLE;
  }
}

static RCryptoResult
r_rsa_sign (const RCryptoKey * key, RPrng * prng, RMsgDigestType mdtype,
    rconstpointer hash, rsize hashsize, rpointer sig, rsize * sigsize)
{
  switch (((const RRsaPubKey *)key)->padding) {
    case R_RSA_PADDING_PKCS1_V15:
      return r_rsa_pkcs1v1_5_sign_msg_hash (key, prng,
          mdtype, hash, hashsize, sig, sigsize);
    case R_RSA_PADDING_PKCS1_V21:
      return r_rsa_pss_sign_hash (key, prng, mdtype, hash, hashsize, sig, sigsize);
    default:
      return R_CRYPTO_NOT_AVAILABLE;
  }
}

static RCryptoResult
r_rsa_verify (const RCryptoKey * key,
    RMsgDigestType mdtype, rconstpointer hash, rsize hashsize,
    rconstpointer sig, rsize sigsize)
{
  switch (((const RRsaPubKey *)key)->padding) {
    case R_RSA_PADDING_PKCS1_V15:
      return r_rsa_pkcs1v1_5_verify_msg_with_hash (key, mdtype, hash, hashsize, sig, sigsize);
    case R_RSA_PADDING_PKCS1_V21:
      return r_rsa_pss_verify_hash (key, mdtype, hash, hashsize, sig, sigsize);
    default:
      return R_CRYPTO_NOT_AVAILABLE;
  }
}

static RCryptoResult
r_rsa_pub_key_export (const RCryptoKey * key, RAsn1BinEncoder * enc)
{
  RCryptoResult ret = R_CRYPTO_ERROR;

  ruint8 id = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE);
  if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {

    if (((const RRsaPubKey *)key)->pss_only) {
      if (!r_rsa_pss_params_write (enc, &((const RRsaPubKey *)key)->pss))
        return ret;
    } else if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
      r_asn1_bin_encoder_add_oid_rawsz (enc, R_RSA_OID_RSA_ENCRYPTION);
      r_asn1_bin_encoder_add_null (enc);
      r_asn1_bin_encoder_end_constructed (enc);
    }

    if (r_asn1_bin_encoder_begin_bit_string (enc, 0) == R_ASN1_ENCODER_OK) {
      if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
        const RRsaPubKey * pk = (const RRsaPubKey *)key;
        if (r_asn1_bin_encoder_add_integer_mpint (enc, &pk->n) == R_ASN1_ENCODER_OK &&
            r_asn1_bin_encoder_add_integer_mpint (enc, &pk->e) == R_ASN1_ENCODER_OK) {
          ret = R_CRYPTO_OK;
        }
        r_asn1_bin_encoder_end_constructed (enc);
      }
      r_asn1_bin_encoder_end_bit_string (enc);
    }
    r_asn1_bin_encoder_end_constructed (enc);
  }

  return ret;
}

static void
r_rsa_pub_key_free (rpointer data)
{
  RRsaPubKey * key;

  if ((key = data) != NULL) {
    r_crypto_key_destroy ((RCryptoKey *)key);
    r_mpint_clear (&key->n);
    r_mpint_clear (&key->e);
    r_free (key);
  }
}

static void
r_rsa_pub_key_init (RCryptoKey * key, ruint bits)
{
  static const RCryptoAlgoInfo rsa_pub_key_info = {
    R_CRYPTO_ALGO_RSA, R_RSA_STR,
    r_rsa_encrypt, r_rsa_decrypt, NULL, r_rsa_verify, r_rsa_pub_key_export, r_rsa_pub_key_export
  };

  r_ref_init (key, r_rsa_pub_key_free);
  key->type = R_CRYPTO_PUBLIC_KEY;
  key->algo = &rsa_pub_key_info;
  key->bits = bits;
}

#define R_RSA_KEY_OPS(k) ((const RRsaOps *) (k)->backend)

static const RRsaOps *
r_rsa_ops (void)
{
#ifdef R_CRYPTO_BACKEND_OPENSSL
  return r_rsa_openssl_ops ();
#else
  return r_rsa_builtin_ops ();
#endif
}

/* A peer can send a key which takes seconds to use. */
static rboolean
r_rsa_key_costs_too_much (const RRsaPubKey * pub)
{
  ruint bits = r_mpint_bits_used (&pub->n);

  return bits > R_RSA_MAX_MODULUS_BITS ||
    (bits > R_RSA_MAX_BITS_ANY_EXPONENT && r_mpint_bits_used (&pub->e) > 64);
}

/* RSAPrivateKey (RFC 8017 appendix A.1.2) has all of the values, so what the key came without is
 * computed. Readers take a zero for a prime, and then can't use the key. */
static RCryptoResult
r_rsa_priv_key_export (const RCryptoKey * key, RAsn1BinEncoder * enc)
{
  const ruint8 id = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE);
  const RRsaPrivKey * pk = (const RRsaPrivKey *)key;
  const ruint failures = r_mem_failures ();
  const rmpint * values[] = {
    &pk->pub.n, &pk->pub.e, &pk->d, &pk->p, &pk->q, &pk->dp, &pk->dq, &pk->qp,
  };
  rmpint crt[5];
  const RRsaKeyGen k = { NULL, NULL, &crt[0], &crt[1], &crt[2], &crt[3], &crt[4] };
  RCryptoResult ret = R_CRYPTO_OK;
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (crt); i++)
    r_mpint_init_secure (&crt[i]);

  if (r_mpint_iszero (&pk->p) || r_mpint_iszero (&pk->q) || r_mpint_iszero (&pk->dp) ||
      r_mpint_iszero (&pk->dq) || r_mpint_iszero (&pk->qp)) {
    ret = r_rsa_key_costs_too_much (&pk->pub) ? R_CRYPTO_NOT_AVAILABLE :
      r_rsa_ops ()->find_primes (&pk->pub.n, &pk->pub.e, &pk->d, &k);
    if (ret != R_CRYPTO_OK && r_mem_failures () != failures)
      ret = R_CRYPTO_ERROR;
    for (i = 0; i < R_N_ELEMENTS (crt); i++)
      values[R_N_ELEMENTS (values) - R_N_ELEMENTS (crt) + i] = &crt[i];
  }

  if (ret == R_CRYPTO_OK) {
    ret = R_CRYPTO_ERROR;
    if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
      if (r_asn1_bin_encoder_add_integer_i32 (enc, pk->ver) == R_ASN1_ENCODER_OK) {
        for (i = 0; i < R_N_ELEMENTS (values) &&
            r_asn1_bin_encoder_add_integer_mpint (enc, values[i]) == R_ASN1_ENCODER_OK; i++);
        if (i == R_N_ELEMENTS (values))
          ret = R_CRYPTO_OK;
      }
      r_asn1_bin_encoder_end_constructed (enc);
    }
  }

  for (i = 0; i < R_N_ELEMENTS (crt); i++)
    r_mpint_clear (&crt[i]);
  return ret;
}

/* RFC 8017, sections 3.1 and 3.2, for both e and d: their product is 1 modulo an even
 * number, so neither is even. With an exponent of 1 a signature is the padded message
 * itself, so anyone can make one. */
static rboolean
r_rsa_exponent_is_valid (const rmpint * x, const rmpint * n)
{
  return r_mpint_isodd (x) && r_mpint_cmp_i32 (x, 3) >= 0 && r_mpint_cmp (x, n) < 0;
}

/* Attach the backend once the key's fields are final; priv is NULL for a
 * public key. Returns FALSE only for a key rlib itself rejects, or has no
 * memory for. */
static rboolean
r_rsa_key_setup (RRsaPubKey * pub, RRsaPrivKey * priv)
{
  const RRsaOps * ops = r_rsa_ops ();
  const ruint failures = r_mem_failures ();
  RRsaKeyParams params = { &pub->n, &pub->e, NULL, NULL, NULL, NULL, NULL, NULL };

  if (!r_mpint_isodd (&pub->n) || !r_rsa_exponent_is_valid (&pub->e, &pub->n))
    return FALSE;
  if (priv != NULL) {
    if (priv->ver < 0 || priv->ver > 1 || !r_rsa_exponent_is_valid (&priv->d, &pub->n))
      return FALSE;
    if (priv->ver == 1) {
      /* The first two primes are of no use without the others. */
      r_mpint_zero (&priv->p);
      r_mpint_zero (&priv->q);
      r_mpint_zero (&priv->dp);
      r_mpint_zero (&priv->dq);
      r_mpint_zero (&priv->qp);
      priv->ver = 0;
    }
    if (r_mpint_isoom (&priv->p) || r_mpint_isoom (&priv->q) ||
        r_mpint_isoom (&priv->dp) || r_mpint_isoom (&priv->dq) || r_mpint_isoom (&priv->qp))
      return FALSE;
    if (r_mpint_isneg (&priv->p) || r_mpint_isneg (&priv->q) ||
        r_mpint_isneg (&priv->dp) || r_mpint_isneg (&priv->dq) || r_mpint_isneg (&priv->qp))
      return FALSE;
    /* n is odd, so these are no factors of it, and the backends compute with odd moduli alone. */
    if ((r_mpint_iseven (&priv->p) && !r_mpint_iszero (&priv->p)) ||
        (r_mpint_iseven (&priv->q) && !r_mpint_iszero (&priv->q)))
      return FALSE;
    params.d = &priv->d;
    params.p = &priv->p;
    params.q = &priv->q;
    params.dp = &priv->dp;
    params.dq = &priv->dq;
    params.qp = &priv->qp;
  }
  if (r_rsa_key_costs_too_much (pub) ||
      !r_crypto_key_backend_init (&pub->key, &ops->base) ||
      !ops->setup (pub->key.state, &params))
    r_crypto_key_destroy (&pub->key);
  return r_mem_failures () == failures;
}

static void
r_rsa_priv_key_free (rpointer data)
{
  RRsaPrivKey * key;

  if ((key = data) != NULL) {
    r_crypto_key_destroy ((RCryptoKey *)key);
    r_mpint_clear (&key->d);
    r_mpint_clear (&key->p);
    r_mpint_clear (&key->q);
    r_mpint_clear (&key->dp);
    r_mpint_clear (&key->dq);
    r_mpint_clear (&key->qp);

    r_rsa_pub_key_free (data);
  }
}

static void
r_rsa_priv_key_init (RCryptoKey * key, ruint bits)
{
  static const RCryptoAlgoInfo rsa_priv_key_info = {
    R_CRYPTO_ALGO_RSA, R_RSA_STR,
    r_rsa_encrypt, r_rsa_decrypt, r_rsa_sign, r_rsa_verify, r_rsa_priv_key_export, r_rsa_pub_key_export
  };

  r_ref_init (key, r_rsa_priv_key_free);
  key->type = R_CRYPTO_PRIVATE_KEY;
  key->algo = &rsa_priv_key_info;
  key->bits = bits;
}

RCryptoKey *
r_rsa_pub_key_new (const rmpint * n, const rmpint * e)
{
  RRsaPubKey * ret;

  if (n != NULL && e != NULL) {
    if ((ret = r_mem_new0 (RRsaPubKey)) != NULL) {
      r_mpint_init_copy (&ret->n, n);
      r_mpint_init_copy (&ret->e, e);
      ret->padding = R_RSA_PADDING_PKCS1_V15;
      r_rsa_pub_key_init (&ret->key, r_mpint_bits_used (&ret->n));
      if (!r_rsa_key_setup (ret, NULL)) {
        r_crypto_key_unref ((RCryptoKey *)ret);
        return NULL;
      }
    }
  } else {
    ret = NULL;
  }

  return (RCryptoKey *)ret;
}

RCryptoKey *
r_rsa_pub_key_new_binary (rconstpointer n, rsize nsize,
    rconstpointer e, rsize esize)
{
  RRsaPubKey * ret;

  if (n != NULL && nsize > 0 && e != NULL && esize > 0) {
    if ((ret = r_mem_new0 (RRsaPubKey)) != NULL) {
      r_mpint_init_binary (&ret->n, n, nsize);
      r_mpint_init_binary (&ret->e, e, esize);
      ret->padding = R_RSA_PADDING_PKCS1_V15;
      r_rsa_pub_key_init (&ret->key, r_mpint_bits_used (&ret->n));
      if (!r_rsa_key_setup (ret, NULL)) {
        r_crypto_key_unref ((RCryptoKey *)ret);
        return NULL;
      }
    }
  } else {
    ret = NULL;
  }

  return (RCryptoKey *)ret;
}

RCryptoKey *
r_rsa_priv_key_new (const rmpint * n, const rmpint * e, const rmpint * d)
{
  RRsaPrivKey * ret;

  if (n != NULL && e != NULL && d != NULL) {
    if ((ret = r_mem_new0 (RRsaPrivKey)) != NULL) {
      r_mpint_init_copy (&ret->pub.n, n);
      r_mpint_init_copy (&ret->pub.e, e);
      r_mpint_init_copy_secure (&ret->d, d);
      r_mpint_init_secure (&ret->p);
      r_mpint_init_secure (&ret->q);
      r_mpint_init_secure (&ret->dp);
      r_mpint_init_secure (&ret->dq);
      r_mpint_init_secure (&ret->qp);
      ret->pub.padding = R_RSA_PADDING_PKCS1_V15;
      r_rsa_priv_key_init (&ret->pub.key, r_mpint_bits_used (&ret->pub.n));
      if (!r_rsa_key_setup (&ret->pub, ret)) {
        r_crypto_key_unref ((RCryptoKey *)ret);
        return NULL;
      }
    }
  } else {
    ret = NULL;
  }

  return (RCryptoKey *)ret;
}

RCryptoKey *
r_rsa_priv_key_new_full (rint32 ver, const rmpint * n, const rmpint * e,
    const rmpint * d, const rmpint * p, const rmpint * q,
    const rmpint * dp, const rmpint * dq, const rmpint * qp)
{
  RRsaPrivKey * ret;

  if (n != NULL && e != NULL && d != NULL) {
    if ((ret = r_mem_new0 (RRsaPrivKey)) != NULL) {
      ret->ver = ver;
      r_mpint_init_copy (&ret->pub.n, n);
      r_mpint_init_copy (&ret->pub.e, e);
      r_mpint_init_copy_secure (&ret->d, d);
      if (p != NULL)  r_mpint_init_copy_secure (&ret->p, p);
      else            r_mpint_init_secure (&ret->p);
      if (q != NULL)  r_mpint_init_copy_secure (&ret->q, q);
      else            r_mpint_init_secure (&ret->q);
      if (dp != NULL) r_mpint_init_copy_secure (&ret->dp, dp);
      else            r_mpint_init_secure (&ret->dp);
      if (dq != NULL) r_mpint_init_copy_secure (&ret->dq, dq);
      else            r_mpint_init_secure (&ret->dq);
      if (qp != NULL) r_mpint_init_copy_secure (&ret->qp, qp);
      else            r_mpint_init_secure (&ret->qp);
      ret->pub.padding = R_RSA_PADDING_PKCS1_V15;
      r_rsa_priv_key_init (&ret->pub.key, r_mpint_bits_used (&ret->pub.n));
      if (!r_rsa_key_setup (&ret->pub, ret)) {
        r_crypto_key_unref ((RCryptoKey *)ret);
        return NULL;
      }
    }
  } else {
    ret = NULL;
  }

  return (RCryptoKey *)ret;
}

RCryptoKey *
r_rsa_priv_key_new_binary (rconstpointer n, rsize nsize,
    rconstpointer e, rsize esize, rconstpointer d, rsize dsize)
{
  RRsaPrivKey * ret;

  if (n != NULL && e != NULL && d != NULL) {
    if ((ret = r_mem_new0 (RRsaPrivKey)) != NULL) {
      r_mpint_init_binary (&ret->pub.n, n, nsize);
      r_mpint_init_binary (&ret->pub.e, e, esize);
      r_mpint_init_binary_secure (&ret->d, d, dsize);
      r_mpint_init_secure (&ret->p);
      r_mpint_init_secure (&ret->q);
      r_mpint_init_secure (&ret->dp);
      r_mpint_init_secure (&ret->dq);
      r_mpint_init_secure (&ret->qp);
      ret->pub.padding = R_RSA_PADDING_PKCS1_V15;
      r_rsa_priv_key_init (&ret->pub.key, r_mpint_bits_used (&ret->pub.n));
      if (!r_rsa_key_setup (&ret->pub, ret)) {
        r_crypto_key_unref ((RCryptoKey *)ret);
        return NULL;
      }
    }
  } else {
    ret = NULL;
  }

  return (RCryptoKey *)ret;
}

RCryptoKey *
r_rsa_priv_key_new_from_asn1 (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv)
{
  RRsaPrivKey * ret;

  if (R_UNLIKELY (dec == NULL || tlv == NULL))
    return NULL;

  if ((ret = r_mem_new0 (RRsaPrivKey)) != NULL) {
    r_rsa_priv_key_init (&ret->pub.key, 0);
    r_mpint_init (&ret->pub.n);
    r_mpint_init (&ret->pub.e);
    r_mpint_init_secure (&ret->d);
    r_mpint_init_secure (&ret->p);
    r_mpint_init_secure (&ret->q);
    r_mpint_init_secure (&ret->dp);
    r_mpint_init_secure (&ret->dq);
    r_mpint_init_secure (&ret->qp);

    if (!r_crypto_asn1_enter (dec, tlv, R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE) ||
        !r_crypto_asn1_read_i32 (tlv, &ret->ver) ||
        r_asn1_bin_decoder_next (dec, tlv) != R_ASN1_DECODER_OK ||
        !r_crypto_asn1_read_mpint (tlv, &ret->pub.n) ||
        r_asn1_bin_decoder_next (dec, tlv) != R_ASN1_DECODER_OK ||
        !r_crypto_asn1_read_mpint (tlv, &ret->pub.e) ||
        r_asn1_bin_decoder_next (dec, tlv) != R_ASN1_DECODER_OK ||
        !r_crypto_asn1_read_mpint (tlv, &ret->d) ||
        r_asn1_bin_decoder_next (dec, tlv) != R_ASN1_DECODER_OK ||
        !r_crypto_asn1_read_mpint (tlv, &ret->p) ||
        r_asn1_bin_decoder_next (dec, tlv) != R_ASN1_DECODER_OK ||
        !r_crypto_asn1_read_mpint (tlv, &ret->q) ||
        r_asn1_bin_decoder_next (dec, tlv) != R_ASN1_DECODER_OK ||
        !r_crypto_asn1_read_mpint (tlv, &ret->dp) ||
        r_asn1_bin_decoder_next (dec, tlv) != R_ASN1_DECODER_OK ||
        !r_crypto_asn1_read_mpint (tlv, &ret->dq) ||
        r_asn1_bin_decoder_next (dec, tlv) != R_ASN1_DECODER_OK ||
        !r_crypto_asn1_read_mpint (tlv, &ret->qp)) {
      r_crypto_key_unref ((RCryptoKey *)ret);
      ret = NULL;
    } else {
      ret->pub.padding = R_RSA_PADDING_PKCS1_V15;
      ret->pub.key.bits = r_mpint_bits_used (&ret->pub.n);
      if (!r_rsa_key_setup (&ret->pub, ret)) {
        r_crypto_key_unref ((RCryptoKey *)ret);
        ret = NULL;
      }
    }
  }

  return (RCryptoKey *)ret;
}

RCryptoKey *
r_rsa_priv_key_new_gen (rsize bits, ruint64 e, RPrng * prng)
{
  RRsaPrivKey * ret;
  RRsaKeyGen k;

  if (R_UNLIKELY (bits < 128)) return NULL;
  if (R_UNLIKELY (e < 3 || (e & 1) == 0)) return NULL;

  if ((ret = r_mem_new0 (RRsaPrivKey)) == NULL)
    return NULL;

  r_rsa_priv_key_init (&ret->pub.key, (ruint)bits);
  r_mpint_init (&ret->pub.e);
  r_mpint_set_u64 (&ret->pub.e, e);
  r_mpint_init (&ret->pub.n);
  r_mpint_init_secure (&ret->d);
  r_mpint_init_secure (&ret->p);
  r_mpint_init_secure (&ret->q);
  r_mpint_init_secure (&ret->dp);
  r_mpint_init_secure (&ret->dq);
  r_mpint_init_secure (&ret->qp);
  ret->pub.padding = R_RSA_PADDING_PKCS1_V15;

  if (!r_crypto_keygen_prng_ref (&prng)) {
    r_crypto_key_unref ((RCryptoKey *)ret);
    return NULL;
  }

  k.n = &ret->pub.n;
  k.d = &ret->d;
  k.p = &ret->p;
  k.q = &ret->q;
  k.dp = &ret->dp;
  k.dq = &ret->dq;
  k.qp = &ret->qp;
  if (!r_rsa_ops ()->generate (bits, &ret->pub.e, prng, &k) ||
      !r_rsa_key_setup (&ret->pub, ret)) {
    r_crypto_key_unref ((RCryptoKey *)ret);
    ret = NULL;
  }

  r_crypto_keygen_prng_unref (prng);
  return (RCryptoKey *)ret;
}

rboolean
r_rsa_pub_key_set_padding (RCryptoKey * key, RRsaPadding padding)
{
  if (R_UNLIKELY (key == NULL)) return FALSE;
  if (R_UNLIKELY (key->algo->algo != R_CRYPTO_ALGO_RSA)) return FALSE;
  if (R_UNLIKELY (((RRsaPubKey*)key)->pss_only && padding != R_RSA_PADDING_PKCS1_V21))
    return FALSE;

  ((RRsaPubKey*)key)->padding = padding;
  return TRUE;
}

RRsaPadding
r_rsa_pub_key_get_padding (const RCryptoKey * key)
{
  if (R_UNLIKELY (key == NULL)) return R_RSA_PADDING_UNKNOWN;
  if (R_UNLIKELY (key->algo->algo != R_CRYPTO_ALGO_RSA)) return R_RSA_PADDING_UNKNOWN;

  return ((const RRsaPubKey*)key)->padding;
}

rboolean
r_rsa_pub_key_get_e (const RCryptoKey * key, rmpint * e)
{
  if (R_UNLIKELY (key == NULL || e == NULL)) return FALSE;
  if (R_UNLIKELY (key->algo->algo != R_CRYPTO_ALGO_RSA)) return FALSE;

  r_mpint_set (e, &((const RRsaPubKey*)key)->e);
  return !r_mpint_isoom (e);
}

rboolean
r_rsa_pub_key_get_n (const RCryptoKey * key, rmpint * n)
{
  if (R_UNLIKELY (key == NULL || n == NULL)) return FALSE;
  if (R_UNLIKELY (key->algo->algo != R_CRYPTO_ALGO_RSA)) return FALSE;

  r_mpint_set (n, &((const RRsaPubKey*)key)->n);
  return !r_mpint_isoom (n);
}

rboolean
r_rsa_priv_key_get_d (const RCryptoKey * key, rmpint * d)
{
  if (R_UNLIKELY (key == NULL || d == NULL)) return FALSE;
  if (R_UNLIKELY (key->algo->algo != R_CRYPTO_ALGO_RSA)) return FALSE;
  if (R_UNLIKELY (key->type != R_CRYPTO_PRIVATE_KEY)) return FALSE;

  r_mpint_set (d, &((const RRsaPrivKey*)key)->d);
  return !r_mpint_isoom (d);
}

rboolean
r_rsa_priv_key_get_p (const RCryptoKey * key, rmpint * p)
{
  if (R_UNLIKELY (key == NULL || p == NULL)) return FALSE;
  if (R_UNLIKELY (key->algo->algo != R_CRYPTO_ALGO_RSA)) return FALSE;
  if (R_UNLIKELY (key->type != R_CRYPTO_PRIVATE_KEY)) return FALSE;

  r_mpint_set (p, &((const RRsaPrivKey*)key)->p);
  return !r_mpint_isoom (p);
}

rboolean
r_rsa_priv_key_get_q (const RCryptoKey * key, rmpint * q)
{
  if (R_UNLIKELY (key == NULL || q == NULL)) return FALSE;
  if (R_UNLIKELY (key->algo->algo != R_CRYPTO_ALGO_RSA)) return FALSE;
  if (R_UNLIKELY (key->type != R_CRYPTO_PRIVATE_KEY)) return FALSE;

  r_mpint_set (q, &((const RRsaPrivKey*)key)->q);
  return !r_mpint_isoom (q);
}

rboolean
r_rsa_priv_key_get_dp (const RCryptoKey * key, rmpint * dp)
{
  if (R_UNLIKELY (key == NULL || dp == NULL)) return FALSE;
  if (R_UNLIKELY (key->algo->algo != R_CRYPTO_ALGO_RSA)) return FALSE;
  if (R_UNLIKELY (key->type != R_CRYPTO_PRIVATE_KEY)) return FALSE;

  r_mpint_set (dp, &((const RRsaPrivKey*)key)->dp);
  return !r_mpint_isoom (dp);
}

rboolean
r_rsa_priv_key_get_dq (const RCryptoKey * key, rmpint * dq)
{
  if (R_UNLIKELY (key == NULL || dq == NULL)) return FALSE;
  if (R_UNLIKELY (key->algo->algo != R_CRYPTO_ALGO_RSA)) return FALSE;
  if (R_UNLIKELY (key->type != R_CRYPTO_PRIVATE_KEY)) return FALSE;

  r_mpint_set (dq, &((const RRsaPrivKey*)key)->dq);
  return !r_mpint_isoom (dq);
}

rboolean
r_rsa_priv_key_get_qp (const RCryptoKey * key, rmpint * qp)
{
  if (R_UNLIKELY (key == NULL || qp == NULL)) return FALSE;
  if (R_UNLIKELY (key->algo->algo != R_CRYPTO_ALGO_RSA)) return FALSE;
  if (R_UNLIKELY (key->type != R_CRYPTO_PRIVATE_KEY)) return FALSE;

  r_mpint_set (qp, &((const RRsaPrivKey*)key)->qp);
  return !r_mpint_isoom (qp);
}

/* Whether the key is an RSA one that isn't for RSASSA-PSS alone. */
static rboolean
r_rsa_key_is_unrestricted (const RCryptoKey * key)
{
  return key->algo->algo == R_CRYPTO_ALGO_RSA && !((const RRsaPubKey *)key)->pss_only;
}

/* RFC 8017 k: the length of n in octets, which every block has. */
static rsize
r_rsa_modulus_size (const RRsaPubKey * key)
{
  return (r_mpint_bits_used (&key->n) + 7) / 8;
}

/* RFC 8017 RSAEP / RSADP require the representative in [0, n-1]; zero is
 * refused as well, since it is its own image. */
static RCryptoResult
r_rsa_check_representative (const RRsaPubKey * key, rconstpointer data,
    rsize size)
{
  RCryptoResult ret = R_CRYPTO_OK;
  rmpint x;

  if (size != r_rsa_modulus_size (key))
    return R_CRYPTO_INVAL;

  r_mpint_init_binary (&x, data, size);
  if (r_mpint_isoom (&x))
    ret = R_CRYPTO_ERROR;
  else if (r_mpint_iszero (&x))
    ret = R_CRYPTO_WRONG_SIZE;
  else if (r_mpint_cmp (&x, &key->n) >= 0)
    ret = R_CRYPTO_INVAL;
  r_mpint_clear (&x);
  return ret;
}

static RCryptoResult
r_rsa_raw_encrypt_internal (const RRsaPubKey * key,
    rconstpointer data, ruint8 * out, rsize size)
{
  RCryptoResult ret;

  if ((ret = r_rsa_check_representative (key, data, size)) != R_CRYPTO_OK)
    return ret;
  if (key->key.backend == NULL)
    return R_CRYPTO_NOT_AVAILABLE;
  return R_RSA_KEY_OPS (&key->key)->public_op (key->key.state, data, out, size);
}

/* @failures is what r_mem_failures told before. */
static RCryptoResult
r_rsa_verify_result (RCryptoResult ret, ruint failures)
{
  switch (ret) {
    case R_CRYPTO_OK:
    case R_CRYPTO_NOT_AVAILABLE:
    case R_CRYPTO_ERROR:
      return ret;
    default:
      return r_mem_failures () == failures ? R_CRYPTO_VERIFY_FAILED : R_CRYPTO_ERROR;
  }
}

/* RFC 8017 RSAVP1: a signature that is no valid representative is an
 * invalid signature. On success t holds the EMSA-PKCS1-v1_5 payload. */
static RCryptoResult
r_rsa_pkcs1v1_5_recover (const RCryptoKey * key, rconstpointer sig,
    rsize sigsize, ruint8 * t, rsize * tsize)
{
  const ruint failures = r_mem_failures ();
  RCryptoResult ret;

  if ((ret = r_rsa_check_representative ((const RRsaPubKey *)key, sig, sigsize)) == R_CRYPTO_OK)
    ret = R_RSA_KEY_OPS (key)->pkcs1_recover (key->state, sig, sigsize, t, tsize);
  return r_rsa_verify_result (ret, failures);
}

RCryptoResult
r_rsa_raw_encrypt (const RCryptoKey * key, RPrng * prng,
    rconstpointer data, rsize size, ruint8 * out, rsize * outsize)
{
  RCryptoResult ret;

  (void) prng;

  if (R_UNLIKELY (key == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (!r_rsa_key_is_unrestricted (key))) return R_CRYPTO_WRONG_TYPE;

  if (R_UNLIKELY (data == NULL || out == NULL || outsize == NULL))
    return R_CRYPTO_INVAL;

  if (*outsize < size)
    return R_CRYPTO_BUFFER_TOO_SMALL;

  if ((ret = r_rsa_raw_encrypt_internal ((const RRsaPubKey *)key, data, out, size)) == R_CRYPTO_OK)
    *outsize = size;

  return ret;
}

static RCryptoResult
r_rsa_raw_decrypt_internal (const RRsaPrivKey * key, RPrng * prng,
    rconstpointer data, ruint8 * out, rsize size)
{
  RCryptoResult ret;

  if ((ret = r_rsa_check_representative (&key->pub, data, size)) != R_CRYPTO_OK)
    return ret;
  if (key->pub.key.backend == NULL)
    return R_CRYPTO_NOT_AVAILABLE;
  return R_RSA_KEY_OPS (&key->pub.key)->private_op (key->pub.key.state, prng,
      data, out, size);
}

RCryptoResult
r_rsa_raw_decrypt (const RCryptoKey * key,
    rconstpointer data, rsize size, ruint8 * out, rsize * outsize)
{
  RCryptoResult ret;

  if (R_UNLIKELY (key == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (!r_rsa_key_is_unrestricted (key))) return R_CRYPTO_WRONG_TYPE;
  if (R_UNLIKELY (key->type != R_CRYPTO_PRIVATE_KEY)) return R_CRYPTO_WRONG_TYPE;

  if (R_UNLIKELY (data == NULL || out == NULL || outsize == NULL))
    return R_CRYPTO_INVAL;

  if (*outsize < size)
    return R_CRYPTO_BUFFER_TOO_SMALL;

  if ((ret = r_rsa_raw_decrypt_internal ((const RRsaPrivKey*)key, NULL, data, out, size)) == R_CRYPTO_OK)
    *outsize = size;

  return ret;
}

RCryptoResult
r_rsa_oaep_encrypt (const RCryptoKey * key, RPrng * prng,
    rconstpointer data, rsize size, ruint8 * out, rsize * outsize)
{
  return r_rsa_oaep_encrypt_full (key, prng, R_MSG_DIGEST_TYPE_SHA1,
      R_MSG_DIGEST_TYPE_SHA1, NULL, 0, data, size, out, outsize);
}

RCryptoResult
r_rsa_oaep_decrypt (const RCryptoKey * key,
    rconstpointer data, rsize size, ruint8 * out, rsize * outsize)
{
  return r_rsa_oaep_decrypt_full (key, R_MSG_DIGEST_TYPE_SHA1,
      R_MSG_DIGEST_TYPE_SHA1, NULL, 0, data, size, out, outsize);
}

RCryptoResult
r_rsa_oaep_encrypt_full (const RCryptoKey * key, RPrng * prng,
    RMsgDigestType mdtype, RMsgDigestType mgf1,
    rconstpointer label, rsize labelsize,
    rconstpointer data, rsize size, ruint8 * out, rsize * outsize)
{
  RRsaOaepParams oaep = { mdtype, mgf1, label, labelsize };
  RCryptoResult ret;
  rsize k, hlen;

  if (R_UNLIKELY (key == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (!r_rsa_key_is_unrestricted (key))) return R_CRYPTO_WRONG_TYPE;
  if (R_UNLIKELY (key->type != R_CRYPTO_PRIVATE_KEY &&
        key->type != R_CRYPTO_PUBLIC_KEY)) return R_CRYPTO_WRONG_TYPE;

  if (R_UNLIKELY (prng == NULL || out == NULL || outsize == NULL))
    return R_CRYPTO_INVAL;
  if (R_UNLIKELY ((data == NULL && size > 0) || (label == NULL && labelsize > 0)))
    return R_CRYPTO_INVAL;
  if (R_UNLIKELY ((hlen = r_msg_digest_type_size (mdtype)) == 0 ||
        r_msg_digest_type_size (mgf1) == 0))
    return R_CRYPTO_INVAL;

  k = r_rsa_modulus_size ((const RRsaPubKey *)key);
  if (k < 2 * hlen + 2 || size > k - 2 * hlen - 2)
    return R_CRYPTO_WRONG_SIZE;
  if (*outsize < k)
    return R_CRYPTO_BUFFER_TOO_SMALL;
  if (key->backend == NULL)
    return R_CRYPTO_NOT_AVAILABLE;

  if ((ret = R_RSA_KEY_OPS (key)->oaep_encrypt (key->state, prng, &oaep,
          data, size, out, k)) == R_CRYPTO_OK)
    *outsize = k;

  return ret;
}

RCryptoResult
r_rsa_oaep_decrypt_full (const RCryptoKey * key,
    RMsgDigestType mdtype, RMsgDigestType mgf1,
    rconstpointer label, rsize labelsize,
    rconstpointer data, rsize size, ruint8 * out, rsize * outsize)
{
  RRsaOaepParams oaep = { mdtype, mgf1, label, labelsize };
  RCryptoResult ret;
  rsize hlen;

  if (R_UNLIKELY (key == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (!r_rsa_key_is_unrestricted (key))) return R_CRYPTO_WRONG_TYPE;
  if (R_UNLIKELY (key->type != R_CRYPTO_PRIVATE_KEY)) return R_CRYPTO_WRONG_TYPE;

  if (R_UNLIKELY (data == NULL || out == NULL || outsize == NULL))
    return R_CRYPTO_INVAL;
  if (R_UNLIKELY (label == NULL && labelsize > 0))
    return R_CRYPTO_INVAL;
  if (R_UNLIKELY ((hlen = r_msg_digest_type_size (mdtype)) == 0 ||
        r_msg_digest_type_size (mgf1) == 0))
    return R_CRYPTO_INVAL;
  if (size != r_rsa_modulus_size ((const RRsaPubKey *)key) || size < 2 * hlen + 2)
    return R_CRYPTO_WRONG_SIZE;

  if ((ret = r_rsa_check_representative ((const RRsaPubKey *)key, data, size)) != R_CRYPTO_OK)
    return ret == R_CRYPTO_ERROR ? ret : R_CRYPTO_INVALID_PADDING;
  if (key->backend == NULL)
    return R_CRYPTO_NOT_AVAILABLE;
  return R_RSA_KEY_OPS (key)->oaep_decrypt (key->state, &oaep, data, size, out, outsize);
}

RCryptoResult
r_rsa_pkcs1v1_5_encrypt (const RCryptoKey * key, RPrng * prng,
    rconstpointer data, rsize size, ruint8 * out, rsize * outsize)
{
  RCryptoResult ret;
  rsize k;

  if (R_UNLIKELY (key == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (!r_rsa_key_is_unrestricted (key))) return R_CRYPTO_WRONG_TYPE;
  /* Encryption is a public-key operation, so a private key works too. */
  if (R_UNLIKELY (key->type != R_CRYPTO_PRIVATE_KEY &&
        key->type != R_CRYPTO_PUBLIC_KEY)) return R_CRYPTO_WRONG_TYPE;

  if (R_UNLIKELY (prng == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (data == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (out == NULL || outsize == NULL)) return R_CRYPTO_INVAL;

  k = r_rsa_modulus_size ((const RRsaPubKey *)key);
  if (k < 11 || size > k - 11)
    return R_CRYPTO_WRONG_SIZE;
  if (*outsize < k)
    return R_CRYPTO_BUFFER_TOO_SMALL;
  if (key->backend == NULL)
    return R_CRYPTO_NOT_AVAILABLE;

  if ((ret = R_RSA_KEY_OPS (key)->pkcs1_encrypt (key->state, prng, data, size, out, k)) == R_CRYPTO_OK)
    *outsize = k;

  return ret;
}

RCryptoResult
r_rsa_pkcs1v1_5_decrypt (const RCryptoKey * key,
    rconstpointer data, rsize size, ruint8 * out, rsize * outsize)
{
  RCryptoResult ret;

  if (R_UNLIKELY (key == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (!r_rsa_key_is_unrestricted (key))) return R_CRYPTO_WRONG_TYPE;
  if (R_UNLIKELY (key->type != R_CRYPTO_PRIVATE_KEY)) return R_CRYPTO_WRONG_TYPE;

  if (R_UNLIKELY (data == NULL || out == NULL || outsize == NULL))
    return R_CRYPTO_INVAL;
  if (size != r_rsa_modulus_size ((const RRsaPubKey *)key))
    return R_CRYPTO_WRONG_SIZE;

  if ((ret = r_rsa_check_representative ((const RRsaPubKey *)key, data, size)) != R_CRYPTO_OK)
    return ret;
  if (key->backend == NULL)
    return R_CRYPTO_NOT_AVAILABLE;
  return R_RSA_KEY_OPS (key)->pkcs1_decrypt (key->state, data, size, out, outsize);
}

/* HKDF-Expand-style stretching of HMAC-SHA256 (private exponent,
 * counter || ciphertext) into out_size bytes of deterministic
 * synthetic plaintext. Same (key, ciphertext) always produces the
 * same byte stream, so replaying a chosen ciphertext yields the
 * same output as before - an attacker can't tell whether the
 * apparent random data came from a padding failure or from a
 * different ciphertext that happened to decrypt to it. */
static rboolean
r_rsa_pkcs1v1_5_synthetic (const rmpint * d, rconstpointer ciphertext,
    rsize ct_size, ruint8 * out, rsize out_size)
{
  ruint8 * d_bytes;
  rsize d_size;
  RHmac * hmac;
  ruint8 block[32];
  rsize block_size;
  ruint8 counter;
  rsize emitted;
  rboolean ok = TRUE;

  d_size = r_mpint_bytes_used (d);
  if (R_UNLIKELY (d_size == 0))
    return FALSE;
  d_bytes = r_alloca (d_size);
  if (R_UNLIKELY (!r_mpint_to_binary_with_size (d, d_bytes, d_size))) {
    r_memclear_secure (d_bytes, d_size);
    return FALSE;
  }

  for (counter = 1, emitted = 0; emitted < out_size && ok; counter++) {
    block_size = sizeof (block);
    if ((hmac = r_hmac_new (R_MSG_DIGEST_TYPE_SHA256, d_bytes, d_size)) == NULL) {
      ok = FALSE;
      break;
    }
    ok = r_hmac_update (hmac, &counter, sizeof (counter)) &&
         r_hmac_update (hmac, ciphertext, ct_size) &&
         r_hmac_get_data (hmac, block, sizeof (block), &block_size);
    r_hmac_free (hmac);
    if (ok) {
      rsize take = MIN (block_size, out_size - emitted);
      r_memcpy (out + emitted, block, take);
      emitted += take;
    }
  }

  r_memclear_secure (d_bytes, d_size);
  r_memclear_secure (block, sizeof (block));
  return ok;
}

RCryptoResult
r_rsa_pkcs1v1_5_decrypt_implicit (const RCryptoKey * key,
    rconstpointer data, rsize size, ruint8 * out, rsize out_size)
{
  RCryptoResult ret;
  const RRsaPrivKey * pk;
  ruint8 * em;
  ruint8 * synth;
  rsize k, i;
  ruint32 valid;
  ruint32 zero_seen;
  ruint32 zero_pos;

  if (R_UNLIKELY (key == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (!r_rsa_key_is_unrestricted (key))) return R_CRYPTO_WRONG_TYPE;
  if (R_UNLIKELY (key->type != R_CRYPTO_PRIVATE_KEY)) return R_CRYPTO_WRONG_TYPE;
  if (R_UNLIKELY (data == NULL || out == NULL)) return R_CRYPTO_INVAL;

  pk = (const RRsaPrivKey *)key;
  k = r_rsa_modulus_size (&pk->pub);
  if (R_UNLIKELY (size != k)) return R_CRYPTO_WRONG_SIZE;
  /* PKCS#1 v1.5 requires |PS| >= 8 plus the 0x00 0x02 prefix and the
   * 0x00 separator, so the message can be at most k - 11 bytes. */
  if (R_UNLIKELY (k < 11 || out_size == 0 || out_size > k - 11))
    return R_CRYPTO_WRONG_SIZE;

  em = r_alloca (size);
  synth = r_alloca (out_size);

  /* Raw decrypt: out-of-range / zero ciphertexts surface as an error
   * here. Bleichenbacher candidates are always in [0, n), so this
   * doesn't expose a useful oracle - it's input validation, not a
   * padding check. */
  if ((ret = r_rsa_raw_decrypt_internal (pk, NULL, data, em, size)) != R_CRYPTO_OK) {
    r_memclear_secure (em, size);
    return ret;
  }

  if (!r_rsa_pkcs1v1_5_synthetic (&pk->d, data, size, synth, out_size)) {
    r_memclear_secure (em, size);
    return R_CRYPTO_ERROR;
  }

  /* Padding shape:
   *   em[0] == 0x00
   *   em[1] == 0x02
   *   em[2..k-1] = PS || 0x00 || M, |PS| >= 8
   * To match the requested out_size, the 0x00 separator must be at
   * position k - out_size - 1. The scan accumulates the position of
   * the FIRST 0x00 in em[2..k-1] using a once-set "zero_seen" mask;
   * a too-early zero (PS shorter than 8) trips the position check
   * against k - out_size - 1, which we enforced to be >= 10 above. */
  valid = r_ct_byte_eq (em[0], 0x00) & r_ct_byte_eq (em[1], R_RSA_EME_PKCS1);

  zero_seen = 0;
  zero_pos = 0;
  for (i = 2; i < size; i++) {
    ruint32 is_zero = r_ct_byte_eq (em[i], 0x00);
    ruint32 first_zero = is_zero & ~zero_seen;
    zero_pos = r_ct_u32_select (first_zero, (ruint32)i, zero_pos);
    zero_seen |= is_zero;
  }

  valid &= zero_seen;
  valid &= r_ct_u32_eq (zero_pos, (ruint32)(k - out_size - 1));

  /* Constant-time select: out[i] = valid ? em[k - out_size + i]
   *                                      : synth[i]. The load from
   * em is always at the same offset regardless of where the real
   * message would actually start, so a malformed em can't tilt the
   * memory-access pattern. */
  for (i = 0; i < out_size; i++) {
    ruint32 real_byte = (ruint32)em[k - out_size + i];
    ruint32 synth_byte = (ruint32)synth[i];
    out[i] = (ruint8)r_ct_u32_select (valid, real_byte, synth_byte);
  }

  r_memclear_secure (em, size);
  r_memclear_secure (synth, out_size);
  return R_CRYPTO_OK;
}

RCryptoResult
r_rsa_pkcs1v1_5_sign_msg (const RCryptoKey * key, RPrng * prng,
    RMsgDigestType mdtype, rconstpointer msg, rsize msgsize,
    rpointer sig, rsize * sigsize)
{
  RMsgDigest * md;
  RCryptoResult ret;

  if (R_UNLIKELY (msg == NULL || msgsize == 0))
    return R_CRYPTO_INVAL;

  if ((md = r_msg_digest_new (mdtype)) != NULL) {
    rsize hashsize = r_msg_digest_size (md);
    ruint8 * hash = r_alloca (hashsize);

    if (r_msg_digest_update (md, msg, msgsize) && r_msg_digest_get_data (md, hash, hashsize, NULL)) {
      ret = r_rsa_pkcs1v1_5_sign_msg_hash (key, prng, mdtype, hash, hashsize, sig, sigsize);
    } else {
      ret = R_CRYPTO_HASH_FAILED;
    }

    r_msg_digest_free (md);
  } else {
    ret = R_CRYPTO_WRONG_TYPE;
  }

  return ret;
}

static rsize
r_rsa_oid_from_msg_digest (RMsgDigestType mdtype, ruint8 oid[16])
{
  switch (mdtype) {
    case R_MSG_DIGEST_TYPE_MD5: /* 1.2.840.113549.2.5  */
      r_memcpy (oid, "\x2a\x86\x48\x86\xf7\x0d\x02\x05", 8);
      return 8;
    case R_MSG_DIGEST_TYPE_SHA1: /* 1.3.14.3.2.26  */
      r_memcpy (oid, "\x2b\x0e\x03\x02\x1a", 5);
      return 5;
    case R_MSG_DIGEST_TYPE_SHA256: /* 2.16.840.1.101.3.4.2.1  */
      r_memcpy (oid, "\x60\x86\x48\x01\x65\x03\x04\x02\x01", 9);
      return 9;
    case R_MSG_DIGEST_TYPE_SHA384: /* 2.16.840.1.101.3.4.2.2  */
      r_memcpy (oid, "\x60\x86\x48\x01\x65\x03\x04\x02\x02", 9);
      return 9;
    case R_MSG_DIGEST_TYPE_SHA512: /* 2.16.840.1.101.3.4.2.3  */
      r_memcpy (oid, "\x60\x86\x48\x01\x65\x03\x04\x02\x03", 9);
      return 9;
    case R_MSG_DIGEST_TYPE_SHA224: /* 2.16.840.1.101.3.4.2.4  */
      r_memcpy (oid, "\x60\x86\x48\x01\x65\x03\x04\x02\x04", 9);
      return 9;
    default:
      break;
  }
  return 0;
}

/* The DER DigestInfo of hash (RFC 8017 section 9.2), to be freed, or NULL.
 *   DigestInfo ::= SEQUENCE { algorithm AlgorithmIdentifier, digest OCTET STRING }
 *   AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters NULL } */
static ruint8 *
r_rsa_pkcs1v1_5_digest_info (RMsgDigestType mdtype, rconstpointer hash,
    rsize hashsize, rsize * size)
{
  static const ruint8 seq = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE);
  RAsn1BinEncoder * enc;
  ruint8 * di = NULL, oid[16];
  rsize oidsize;

  if ((oidsize = r_rsa_oid_from_msg_digest (mdtype, oid)) == 0 ||
      (enc = r_asn1_bin_encoder_new (R_ASN1_DER)) == NULL)
    return NULL;

  if (r_asn1_bin_encoder_begin_constructed (enc, seq, 0) == R_ASN1_ENCODER_OK &&
      r_asn1_bin_encoder_begin_constructed (enc, seq, 0) == R_ASN1_ENCODER_OK &&
      r_asn1_bin_encoder_add_raw (enc,
          R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_PRIMITIVE, R_ASN1_ID_OBJECT_IDENTIFIER),
          oid, oidsize) == R_ASN1_ENCODER_OK &&
      r_asn1_bin_encoder_add_null (enc) == R_ASN1_ENCODER_OK &&
      r_asn1_bin_encoder_end_constructed (enc) == R_ASN1_ENCODER_OK &&
      r_asn1_bin_encoder_add_raw (enc,
          R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_PRIMITIVE, R_ASN1_ID_OCTET_STRING),
          hash, hashsize) == R_ASN1_ENCODER_OK &&
      r_asn1_bin_encoder_end_constructed (enc) == R_ASN1_ENCODER_OK)
    di = r_asn1_bin_encoder_get_data (enc, size);

  r_asn1_bin_encoder_unref (enc);
  return di;
}

/* Whether t is exactly the DigestInfo of hash. Parsing t and comparing only
 * the digest would leave bytes a forger can choose: with e = 3 a cube root
 * then makes a valid signature without the private key. */
static RCryptoResult
r_rsa_pkcs1v1_5_check_digest_info (const ruint8 * t, rsize tsize,
    RMsgDigestType mdtype, rconstpointer hash, rsize hashsize)
{
  RCryptoResult ret;
  rsize size;
  ruint8 * di;

  if ((di = r_rsa_pkcs1v1_5_digest_info (mdtype, hash, hashsize, &size)) == NULL)
    return R_CRYPTO_ERROR;
  ret = size == tsize && r_memcmp (di, t, size) == 0 ?
    R_CRYPTO_OK : R_CRYPTO_VERIFY_FAILED;
  r_free (di);
  return ret;
}

/* A backend's refusal keeps its own code; other failures are SIGN_FAILED. */
static RCryptoResult
r_rsa_sign_result (RCryptoResult ret)
{
  switch (ret) {
    case R_CRYPTO_OK:
    case R_CRYPTO_NOT_AVAILABLE:
    case R_CRYPTO_ERROR:
      return ret;
    default:
      return R_CRYPTO_SIGN_FAILED;
  }
}

static RCryptoResult
r_rsa_pkcs1v1_5_sign_payload (const RCryptoKey * key, RPrng * prng,
    const ruint8 * t, rsize tsize, ruint8 * sig, rsize k)
{
  if (key->backend == NULL)
    return R_CRYPTO_NOT_AVAILABLE;
  return r_rsa_sign_result (R_RSA_KEY_OPS (key)->pkcs1_sign (key->state, prng, t, tsize, sig, k));
}

RCryptoResult
r_rsa_pkcs1v1_5_sign_msg_hash (const RCryptoKey * key, RPrng * prng,
    RMsgDigestType mdtype, rconstpointer hash, rsize hashsize,
    rpointer sig, rsize * sigsize)
{
  rsize k, di_size;
  ruint8 * di, oidbuf[16];
  RCryptoResult ret;

  (void) prng;

  if (R_UNLIKELY (key == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (!r_rsa_key_is_unrestricted (key))) return R_CRYPTO_WRONG_TYPE;
  if (R_UNLIKELY (key->type != R_CRYPTO_PRIVATE_KEY)) return R_CRYPTO_WRONG_TYPE;
  if (R_UNLIKELY (hash == NULL || hashsize == 0 || sig == NULL || sigsize == NULL))
    return R_CRYPTO_INVAL;

  if (*sigsize < (k = r_rsa_modulus_size ((const RRsaPubKey *)key)))
    return R_CRYPTO_BUFFER_TOO_SMALL;
  if (r_rsa_oid_from_msg_digest (mdtype, oidbuf) == 0)
    return R_CRYPTO_HASH_FAILED;
  if (R_UNLIKELY (hashsize != r_msg_digest_type_size (mdtype)))
    return R_CRYPTO_INVAL;

  if ((di = r_rsa_pkcs1v1_5_digest_info (mdtype, hash, hashsize, &di_size)) == NULL)
    return R_CRYPTO_SIGN_FAILED;

  if (R_UNLIKELY (di_size + 11 > k)) {
    r_free (di);
    return R_CRYPTO_BUFFER_TOO_SMALL;
  }

  *sigsize = k;
  ret = r_rsa_pkcs1v1_5_sign_payload (key, prng, di, di_size, sig, k);
  r_free (di);
  return ret;
}

RCryptoResult
r_rsa_pkcs1v1_5_sign_hash (const RCryptoKey * key, RPrng * prng,
    rconstpointer hash, rsize hashsize, rpointer sig, rsize * sigsize)
{
  rsize k;

  if (R_UNLIKELY (key == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (!r_rsa_key_is_unrestricted (key))) return R_CRYPTO_WRONG_TYPE;
  if (R_UNLIKELY (key->type != R_CRYPTO_PRIVATE_KEY)) return R_CRYPTO_WRONG_TYPE;
  if (R_UNLIKELY (hash == NULL || hashsize == 0 || sig == NULL || sigsize == NULL))
    return R_CRYPTO_INVAL;

  if (*sigsize < (k = r_rsa_modulus_size ((const RRsaPubKey *)key)))
    return R_CRYPTO_BUFFER_TOO_SMALL;
  if (R_UNLIKELY (hashsize + 11 > k))
    return R_CRYPTO_BUFFER_TOO_SMALL;

  *sigsize = k;
  return r_rsa_pkcs1v1_5_sign_payload (key, prng, hash, hashsize, sig, k);
}

RCryptoResult
r_rsa_pkcs1v1_5_verify_msg (const RCryptoKey * key,
    rconstpointer msg, rsize msgsize, rconstpointer sig, rsize sigsize)
{
  RCryptoResult ret;
  ruint8 * buffer;
  rsize tsize;

  if (R_UNLIKELY (key == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (!r_rsa_key_is_unrestricted (key))) return R_CRYPTO_WRONG_TYPE;

  if (key->backend == NULL)
    return R_CRYPTO_NOT_AVAILABLE;
  if (sigsize != r_rsa_modulus_size ((const RRsaPubKey *)key))
    return R_CRYPTO_VERIFY_FAILED;
  buffer = r_alloca (sigsize);

  if ((ret = r_rsa_pkcs1v1_5_recover (key, sig, sigsize, buffer, &tsize)) == R_CRYPTO_OK) {
    RAsn1BinDecoder * dec;

    if ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, buffer, tsize)) != NULL) {
      RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
      RMsgDigestType mdtype;

      if ((r_asn1_bin_decoder_next (dec, &tlv) == R_ASN1_DECODER_OK) &&
            (r_asn1_bin_decoder_into (dec, &tlv) == R_ASN1_DECODER_OK) &&
            (r_asn1_bin_decoder_into (dec, &tlv) == R_ASN1_DECODER_OK) &&
            (r_asn1_bin_tlv_parse_oid_to_msg_digest_type (&tlv, &mdtype) == R_ASN1_DECODER_OK) &&
            (r_asn1_bin_decoder_out (dec, &tlv) == R_ASN1_DECODER_OK)) {
        RMsgDigest * md;
        ruint8 hash[64];
        rsize hashsize;

        if ((md = r_msg_digest_new (mdtype)) == NULL) {
          ret = R_CRYPTO_NOT_AVAILABLE;
        } else if ((hashsize = r_msg_digest_size (md)) == tlv.len && hashsize <= sizeof (hash)) {
          ret = r_msg_digest_update (md, msg, msgsize) &&
            r_msg_digest_get_data (md, hash, hashsize, NULL) ?
            r_rsa_pkcs1v1_5_check_digest_info (buffer, tsize, mdtype, hash, hashsize) :
            R_CRYPTO_VERIFY_FAILED;
        } else {
          ret = R_CRYPTO_VERIFY_FAILED;
        }

        r_msg_digest_free (md);
      } else {
        ret = R_CRYPTO_VERIFY_FAILED;
      }

      r_asn1_bin_decoder_unref (dec);
    } else {
      ret = R_CRYPTO_ERROR;
    }
  }

  return ret;
}

RCryptoResult
r_rsa_pkcs1v1_5_verify_msg_with_hash (const RCryptoKey * key,
    RMsgDigestType mdtype, rconstpointer hash, rsize hashsize,
    rconstpointer sig, rsize sigsize)
{
  RCryptoResult ret;
  ruint8 * buffer;
  rsize tsize;

  if (R_UNLIKELY (key == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (!r_rsa_key_is_unrestricted (key))) return R_CRYPTO_WRONG_TYPE;
  if (R_UNLIKELY (hashsize == 0 || hashsize != r_msg_digest_type_size (mdtype)))
    return R_CRYPTO_INVAL;

  if (key->backend == NULL)
    return R_CRYPTO_NOT_AVAILABLE;
  if (sigsize != r_rsa_modulus_size ((const RRsaPubKey *)key))
    return R_CRYPTO_VERIFY_FAILED;
  buffer = r_alloca (sigsize);

  if ((ret = r_rsa_pkcs1v1_5_recover (key, sig, sigsize, buffer, &tsize)) == R_CRYPTO_OK) {
    RAsn1BinDecoder * dec;

    if ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, buffer, tsize)) != NULL) {
      RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
      RMsgDigestType md;

      if ((r_asn1_bin_decoder_next (dec, &tlv) == R_ASN1_DECODER_OK) &&
            (r_asn1_bin_decoder_into (dec, &tlv) == R_ASN1_DECODER_OK) &&
            (r_asn1_bin_decoder_into (dec, &tlv) == R_ASN1_DECODER_OK) &&
            (r_asn1_bin_tlv_parse_oid_to_msg_digest_type (&tlv, &md) == R_ASN1_DECODER_OK) &&
            (r_asn1_bin_decoder_out (dec, &tlv) == R_ASN1_DECODER_OK)) {
        ret = mdtype == md && hashsize == tlv.len ?
          r_rsa_pkcs1v1_5_check_digest_info (buffer, tsize, md, hash, hashsize) :
          R_CRYPTO_VERIFY_FAILED;
      } else {
        ret = R_CRYPTO_VERIFY_FAILED;
      }
      r_asn1_bin_decoder_unref (dec);
    } else {
      ret = R_CRYPTO_ERROR;
    }
  }

  return ret;
}

RCryptoResult
r_rsa_pkcs1v1_5_verify_hash (const RCryptoKey * key,
    rconstpointer hash, rsize hashsize, rconstpointer sig, rsize sigsize)
{
  RCryptoResult ret;
  ruint8 * buffer;
  rsize tsize;

  if (R_UNLIKELY (key == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (!r_rsa_key_is_unrestricted (key))) return R_CRYPTO_WRONG_TYPE;

  if (key->backend == NULL)
    return R_CRYPTO_NOT_AVAILABLE;
  if (sigsize != r_rsa_modulus_size ((const RRsaPubKey *)key))
    return R_CRYPTO_VERIFY_FAILED;
  buffer = r_alloca (sigsize);

  if ((ret = r_rsa_pkcs1v1_5_recover (key, sig, sigsize, buffer, &tsize)) == R_CRYPTO_OK) {
    if (tsize != hashsize || r_memcmp (buffer, hash, hashsize) != 0)
      ret = R_CRYPTO_VERIFY_FAILED;
  }

  return ret;
}

/* The length of the EMSA-PSS encoded message, RFC 8017 section 9.1.1, or 0 if
 * it can't hold the digest and the salt. */
static rsize
r_rsa_pss_encoded_size (const RRsaPubKey * pub, rsize hlen, rsize saltlen)
{
  rsize emlen = (r_mpint_bits_used (&pub->n) + 6) / 8;

  return emlen >= hlen + 2 && saltlen <= emlen - hlen - 2 ? emlen : 0;
}

/* RFC 4055 section 3.3: everything is as the key says, but the salt may be longer. */
static rboolean
r_rsa_key_takes_pss (const RRsaPubKey * pub, const RRsaPssParams * pss)
{
  return !pub->pss_only || pub->pss.mdtype == R_MSG_DIGEST_TYPE_NONE ||
      (pub->pss.mdtype == pss->mdtype && pub->pss.mgf1 == pss->mgf1 &&
       pub->pss.saltlen <= pss->saltlen);
}

RCryptoResult
r_rsa_pss_sign_hash (const RCryptoKey * key, RPrng * prng,
    RMsgDigestType mdtype, rconstpointer hash, rsize hashsize,
    rpointer sig, rsize * sigsize)
{
  return r_rsa_pss_sign_hash_full (key, prng, mdtype, mdtype,
      r_msg_digest_type_size (mdtype), hash, hashsize, sig, sigsize);
}

RCryptoResult
r_rsa_pss_verify_hash (const RCryptoKey * key,
    RMsgDigestType mdtype, rconstpointer hash, rsize hashsize,
    rconstpointer sig, rsize sigsize)
{
  return r_rsa_pss_verify_hash_full (key, mdtype, mdtype,
      r_msg_digest_type_size (mdtype), hash, hashsize, sig, sigsize);
}

RCryptoResult
r_rsa_pss_sign_hash_full (const RCryptoKey * key, RPrng * prng,
    RMsgDigestType mdtype, RMsgDigestType mgf1, rsize saltlen,
    rconstpointer hash, rsize hashsize, rpointer sig, rsize * sigsize)
{
  RRsaPssParams pss = { mdtype, mgf1, saltlen };
  RCryptoResult ret;
  rsize k, hlen;

  if (R_UNLIKELY (key == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (key->algo->algo != R_CRYPTO_ALGO_RSA)) return R_CRYPTO_WRONG_TYPE;
  if (R_UNLIKELY (key->type != R_CRYPTO_PRIVATE_KEY)) return R_CRYPTO_WRONG_TYPE;
  if (R_UNLIKELY (prng == NULL || hash == NULL || sig == NULL || sigsize == NULL))
    return R_CRYPTO_INVAL;

  hlen = r_msg_digest_type_size (mdtype);
  if (R_UNLIKELY (hlen == 0 || hashsize != hlen || r_msg_digest_type_size (mgf1) == 0))
    return R_CRYPTO_INVAL;

  if (!r_rsa_key_takes_pss ((const RRsaPubKey *)key, &pss))
    return R_CRYPTO_WRONG_TYPE;

  k = r_rsa_modulus_size ((const RRsaPubKey *)key);
  if (R_UNLIKELY (*sigsize < k))
    return R_CRYPTO_BUFFER_TOO_SMALL;
  if (R_UNLIKELY (r_rsa_pss_encoded_size ((const RRsaPubKey *)key, hlen, saltlen) == 0))
    return R_CRYPTO_BUFFER_TOO_SMALL;

  if (key->backend == NULL)
    return R_CRYPTO_NOT_AVAILABLE;
  if ((ret = r_rsa_sign_result (R_RSA_KEY_OPS (key)->pss_sign (key->state,
            prng, &pss, hash, hlen, sig, k))) == R_CRYPTO_OK)
    *sigsize = k;
  return ret;
}

RCryptoResult
r_rsa_pss_verify_hash_full (const RCryptoKey * key,
    RMsgDigestType mdtype, RMsgDigestType mgf1, rsize saltlen,
    rconstpointer hash, rsize hashsize, rconstpointer sig, rsize sigsize)
{
  const ruint failures = r_mem_failures ();
  RRsaPssParams pss = { mdtype, mgf1, saltlen };
  RCryptoResult ret;
  rsize k, hlen;

  if (R_UNLIKELY (key == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (key->algo->algo != R_CRYPTO_ALGO_RSA)) return R_CRYPTO_WRONG_TYPE;
  if (R_UNLIKELY (hash == NULL || sig == NULL)) return R_CRYPTO_INVAL;

  hlen = r_msg_digest_type_size (mdtype);
  if (R_UNLIKELY (hlen == 0 || hashsize != hlen || r_msg_digest_type_size (mgf1) == 0))
    return R_CRYPTO_INVAL;

  if (!r_rsa_key_takes_pss ((const RRsaPubKey *)key, &pss))
    return R_CRYPTO_WRONG_TYPE;
  if (key->backend == NULL)
    return R_CRYPTO_NOT_AVAILABLE;

  k = r_rsa_modulus_size ((const RRsaPubKey *)key);
  if (R_UNLIKELY (sigsize != k ||
        r_rsa_pss_encoded_size ((const RRsaPubKey *)key, hlen, saltlen) == 0))
    return R_CRYPTO_VERIFY_FAILED;

  if ((ret = r_rsa_check_representative ((const RRsaPubKey *) key, sig, k)) == R_CRYPTO_OK)
    ret = R_RSA_KEY_OPS (key)->pss_verify (key->state, &pss, hash, hlen, sig, k);
  return r_rsa_verify_result (ret, failures);
}

void
r_rsa_key_set_pss (RCryptoKey * key, const RRsaPssParams * pss)
{
  RRsaPubKey * pub = (RRsaPubKey *)key;

  pub->padding = R_RSA_PADDING_PKCS1_V21;
  pub->pss_only = TRUE;
  pub->pss = *pss;
}

const RRsaPssParams *
r_rsa_key_get_pss (const RCryptoKey * key)
{
  return key->algo->algo == R_CRYPTO_ALGO_RSA && ((const RRsaPubKey *)key)->pss_only ?
    &((const RRsaPubKey *)key)->pss : NULL;
}

#define R_RSA_PSS_DEFAULT_SALT_SIZE   20

/* Does nothing follow in the element that the decoder is in? */
static rboolean
r_rsa_pss_is_end (RAsn1DecoderStatus status, const RAsn1BinTLV * tlv)
{
  return status == R_ASN1_DECODER_EOC || status == R_ASN1_DECODER_EOS ||
      (status == R_ASN1_DECODER_OK && R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_EOC));
}

/* An AlgorithmIdentifier of one of the digests in RFC 4055 section 2.1, whose parameters
 * are NULL or left out. */
static rboolean
r_rsa_pss_read_digest (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv, RMsgDigestType * mdtype)
{
  static const RMsgDigestType types[] = {
    R_MSG_DIGEST_TYPE_SHA1, R_MSG_DIGEST_TYPE_SHA224, R_MSG_DIGEST_TYPE_SHA256,
    R_MSG_DIGEST_TYPE_SHA384, R_MSG_DIGEST_TYPE_SHA512,
  };
  RAsn1DecoderStatus status;
  ruint8 oid[16];
  rsize i;

  if (!r_crypto_asn1_enter (dec, tlv, R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE) ||
      !R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_OBJECT_IDENTIFIER))
    return FALSE;
  for (i = 0; i < R_N_ELEMENTS (types); i++) {
    if (tlv->len == r_rsa_oid_from_msg_digest (types[i], oid) &&
        r_memcmp (tlv->value, oid, tlv->len) == 0)
      break;
  }
  if (i == R_N_ELEMENTS (types))
    return FALSE;
  *mdtype = types[i];

  /* The parameters are NULL or absent. */
  if ((status = r_asn1_bin_decoder_next (dec, tlv)) == R_ASN1_DECODER_OK &&
      R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_NULL))
    status = r_asn1_bin_decoder_next (dec, tlv);
  return r_rsa_pss_is_end (status, tlv) && r_rsa_pss_is_end (r_asn1_bin_decoder_out (dec, tlv), tlv);
}

/* RSASSA-PSS-params ::= SEQUENCE  {
 *   hashAlgorithm      [0] HashAlgorithm DEFAULT sha1Identifier,
 *   maskGenAlgorithm   [1] MaskGenAlgorithm DEFAULT mgf1SHA1Identifier,
 *   saltLength         [2] INTEGER DEFAULT 20,
 *   trailerField       [3] INTEGER DEFAULT 1  } */
rboolean
r_rsa_pss_params_read (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv, RRsaPssParams * pss)
{
  RAsn1DecoderStatus status;
  rint32 v;
  ruint field;

  pss->mdtype = R_MSG_DIGEST_TYPE_NONE;
  pss->mgf1 = R_MSG_DIGEST_TYPE_NONE;
  pss->saltlen = 0;

  status = r_asn1_bin_decoder_next (dec, tlv);
  if (status == R_ASN1_DECODER_EOC || R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_EOC))
    return r_asn1_bin_decoder_out (dec, tlv) == R_ASN1_DECODER_OK;
  if (status != R_ASN1_DECODER_OK || !R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE))
    return FALSE;

  pss->mdtype = R_MSG_DIGEST_TYPE_SHA1;
  pss->mgf1 = R_MSG_DIGEST_TYPE_SHA1;
  pss->saltlen = R_RSA_PSS_DEFAULT_SALT_SIZE;

  if ((status = r_asn1_bin_decoder_into (dec, tlv)) == R_ASN1_DECODER_EOC)
    return r_rsa_pss_is_end (r_asn1_bin_decoder_next (dec, tlv), tlv) &&
        r_asn1_bin_decoder_out (dec, tlv) == R_ASN1_DECODER_OK;
  for (field = 0; field < 4 && status == R_ASN1_DECODER_OK; field++) {
    if (!R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_CONTEXT | R_ASN1_ID_CONSTRUCTED | field))
      continue;
    if (r_asn1_bin_decoder_into (dec, tlv) != R_ASN1_DECODER_OK)
      return FALSE;
    switch (field) {
      case 0:
        if (!r_rsa_pss_read_digest (dec, tlv, &pss->mdtype))
          return FALSE;
        break;
      case 1:
        if (!r_crypto_asn1_enter (dec, tlv, R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE) ||
            !R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_OBJECT_IDENTIFIER) ||
            !r_asn1_oid_bin_equals (tlv->value, tlv->len, R_RSA_OID_MGF1_WITH_RSA) ||
            r_asn1_bin_decoder_next (dec, tlv) != R_ASN1_DECODER_OK ||
            !r_rsa_pss_read_digest (dec, tlv, &pss->mgf1) ||
            !r_rsa_pss_is_end (r_asn1_bin_decoder_out (dec, tlv), tlv))
          return FALSE;
        break;
      case 2:
        if (!r_crypto_asn1_read_i32 (tlv, &v) || v < 0 ||
            !r_rsa_pss_is_end (r_asn1_bin_decoder_next (dec, tlv), tlv))
          return FALSE;
        pss->saltlen = (rsize)v;
        break;
      default:
        if (!r_crypto_asn1_read_i32 (tlv, &v) || v != 1 ||
            !r_rsa_pss_is_end (r_asn1_bin_decoder_next (dec, tlv), tlv))
          return FALSE;
        break;
    }
    status = r_asn1_bin_decoder_out (dec, tlv);
  }
  /* Something that isn't one of these, or not where it belongs. */
  return r_rsa_pss_is_end (status, tlv) && r_rsa_pss_is_end (r_asn1_bin_decoder_out (dec, tlv), tlv) &&
      r_asn1_bin_decoder_out (dec, tlv) == R_ASN1_DECODER_OK;
}

static rboolean
r_rsa_pss_write_digest (RAsn1BinEncoder * enc, RMsgDigestType mdtype)
{
  ruint8 oid[16];
  rsize oidsize = r_rsa_oid_from_msg_digest (mdtype, oid);

  return r_asn1_bin_encoder_begin_constructed (enc,
        R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE, 0) == R_ASN1_ENCODER_OK &&
      r_asn1_bin_encoder_add_raw (enc, R_ASN1_ID_OBJECT_IDENTIFIER, oid, oidsize) == R_ASN1_ENCODER_OK &&
      r_asn1_bin_encoder_add_null (enc) == R_ASN1_ENCODER_OK &&
      r_asn1_bin_encoder_end_constructed (enc) == R_ASN1_ENCODER_OK;
}

/* What has its default value is left out. */
rboolean
r_rsa_pss_params_write (RAsn1BinEncoder * enc, const RRsaPssParams * pss)
{
  const ruint8 seq = R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE;
  const ruint8 field = R_ASN1_ID_CONTEXT | R_ASN1_ID_CONSTRUCTED;

  if (r_asn1_bin_encoder_begin_constructed (enc, seq, 0) != R_ASN1_ENCODER_OK ||
      r_asn1_bin_encoder_add_oid_rawsz (enc, R_RSA_OID_RSASSA_PSS) != R_ASN1_ENCODER_OK)
    return FALSE;
  if (pss->mdtype == R_MSG_DIGEST_TYPE_NONE)
    return r_asn1_bin_encoder_end_constructed (enc) == R_ASN1_ENCODER_OK;

  if (r_asn1_bin_encoder_begin_constructed (enc, seq, 0) != R_ASN1_ENCODER_OK)
    return FALSE;
  if (pss->mdtype != R_MSG_DIGEST_TYPE_SHA1 &&
      (r_asn1_bin_encoder_begin_constructed (enc, field | 0, 0) != R_ASN1_ENCODER_OK ||
       !r_rsa_pss_write_digest (enc, pss->mdtype) ||
       r_asn1_bin_encoder_end_constructed (enc) != R_ASN1_ENCODER_OK))
    return FALSE;
  if (pss->mgf1 != R_MSG_DIGEST_TYPE_SHA1 &&
      (r_asn1_bin_encoder_begin_constructed (enc, field | 1, 0) != R_ASN1_ENCODER_OK ||
       r_asn1_bin_encoder_begin_constructed (enc, seq, 0) != R_ASN1_ENCODER_OK ||
       r_asn1_bin_encoder_add_oid_rawsz (enc, R_RSA_OID_MGF1_WITH_RSA) != R_ASN1_ENCODER_OK ||
       !r_rsa_pss_write_digest (enc, pss->mgf1) ||
       r_asn1_bin_encoder_end_constructed (enc) != R_ASN1_ENCODER_OK ||
       r_asn1_bin_encoder_end_constructed (enc) != R_ASN1_ENCODER_OK))
    return FALSE;
  if (pss->saltlen != R_RSA_PSS_DEFAULT_SALT_SIZE &&
      (r_asn1_bin_encoder_begin_constructed (enc, field | 2, 0) != R_ASN1_ENCODER_OK ||
       r_asn1_bin_encoder_add_integer_u32 (enc, (ruint32)pss->saltlen) != R_ASN1_ENCODER_OK ||
       r_asn1_bin_encoder_end_constructed (enc) != R_ASN1_ENCODER_OK))
    return FALSE;

  return r_asn1_bin_encoder_end_constructed (enc) == R_ASN1_ENCODER_OK &&
      r_asn1_bin_encoder_end_constructed (enc) == R_ASN1_ENCODER_OK;
}
