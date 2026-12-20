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

#include <rlib/crypto/rdsa.h>

#include "../data/rmpint-private.h"

#include <rlib/format/roid.h>
#include <rlib/rmem.h>

typedef struct {
  RCryptoKey key;

  rmpint p;
  rmpint q;
  rmpint g;
  rmpint y;
} RDsaPubKey;

/* Per-key Montgomery context for mod-q arithmetic. r_dsa_sign needs
 * a CT Mont context, R^2 mod q, the Fermat exponent (q - 2) and x in
 * Mont form on every call; precomputing these once at key construction
 * lets repeated signs by the same key skip the per-call setup work. */
typedef struct {
  RDsaPubKey pub;

  rint32 ver;
  rmpint x;

  RMpintFEMontCtx ctx_q;
  RMpintFE mont_r_sq_q;
  RMpintFE q_minus_2_fe;
  RMpintFE x_M;
  ruint q_minus_2_bits;
  ruint q_bits;
} RDsaPrivKey;

static void
r_dsa_pub_key_free (rpointer data)
{
  RDsaPubKey * key;

  if ((key = data) != NULL) {
    r_mpint_clear (&key->p);
    r_mpint_clear (&key->q);
    r_mpint_clear (&key->g);
    r_mpint_clear (&key->y);
    r_crypto_key_destroy ((RCryptoKey *)key);
    r_free (key);
  }
}

/* FIPS 186-4 §4.6: the integer z fed to the sign/verify equations is
 * formed from the leftmost min(N, outlen) bits of the message hash,
 * where N is the bit length of q. The mpint is assumed uninitialised
 * on entry. */
static void
r_dsa_hash_to_mpint (rmpint * z, const rmpint * q,
    const ruint8 * hash, rsize hashsize)
{
  ruint qbits = r_mpint_bits_used (q);
  rsize hashbits = hashsize * 8;
  rsize use_bits = qbits < hashbits ? qbits : hashbits;
  rsize use_bytes = (use_bits + 7) / 8;

  r_mpint_init_binary (z, hash, use_bytes);
  if ((use_bits & 7) != 0)
    r_mpint_shr (z, z, 8 - (use_bits & 7));
}

/* Decode Dss-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER } (RFC 3279
 * §2.2.2) from sig/sigsize. Caller owns r and s; both are initialised
 * here on success. */
static rboolean
r_dsa_decode_sig (rconstpointer sig, rsize sigsize, rmpint * r, rmpint * s)
{
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  rboolean ok = FALSE;

  /* RFC 3279 §2.2.2 mandates DER. */
  if ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, sig, sigsize)) == NULL)
    return FALSE;

  /* DER requires INTEGERs in their minimum-byte form: a leading 0x00
   * is allowed only when the next byte has the high bit set (would
   * otherwise be interpreted as negative). Rejecting non-minimal
   * encoding closes a signature-malleability gap. */
#define MINIMAL_POS_INT(tlv) \
    ((tlv).len >= 1 && \
     !((tlv).len >= 2 && (tlv).value[0] == 0 && ((tlv).value[1] & 0x80) == 0))

  r_mpint_init (r);
  r_mpint_init (s);
  if (r_asn1_bin_decoder_next (dec, &tlv) == R_ASN1_DECODER_OK &&
      R_ASN1_BIN_TLV_ID_TAG (&tlv) == R_ASN1_ID_SEQUENCE &&
      tlv.value + tlv.len == (const ruint8 *)sig + sigsize &&
      r_asn1_bin_decoder_into (dec, &tlv) == R_ASN1_DECODER_OK &&
      MINIMAL_POS_INT (tlv) &&
      r_asn1_bin_tlv_parse_integer_mpint (&tlv, r) == R_ASN1_DECODER_OK &&
      r_asn1_bin_decoder_next (dec, &tlv) == R_ASN1_DECODER_OK &&
      MINIMAL_POS_INT (tlv) &&
      r_asn1_bin_tlv_parse_integer_mpint (&tlv, s) == R_ASN1_DECODER_OK &&
      r_asn1_bin_decoder_next (dec, &tlv) == R_ASN1_DECODER_EOC) {
    ok = TRUE;
  }
#undef MINIMAL_POS_INT
  r_asn1_bin_decoder_unref (dec);
  if (!ok) {
    r_mpint_clear (r);
    r_mpint_clear (s);
  }
  return ok;
}

static RCryptoResult
r_dsa_sign (const RCryptoKey * key, RPrng * prng, RMsgDigestType mdtype,
    rconstpointer hash, rsize hashsize, rpointer sig, rsize * sigsize)
{
  const RDsaPrivKey * pk = (const RDsaPrivKey *)key;
  rmpint k, r, s, z;
  RMpintFE k_fe, k_M, kinv_M, z_fe, z_M, r_fe, r_M;
  RMpintFE xr_M, zr_M, s_M, s_fe;
  ruint8 id = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE);
  RAsn1BinEncoder * enc = NULL;
  ruint8 * sigbuf = NULL;
  rsize qbytes, kbytes, sigbufsize;
  ruint8 * kbuf;
  rboolean own_prng = FALSE;
  rboolean ok = FALSE;
  RCryptoResult ret;

  (void) mdtype;  /* DSA signs the raw hash; mdtype is purely informational. */

  if (R_UNLIKELY (key->type != R_CRYPTO_PRIVATE_KEY))
    return R_CRYPTO_WRONG_TYPE;
  if (R_UNLIKELY (hash == NULL || hashsize == 0))
    return R_CRYPTO_INVAL;
  if (R_UNLIKELY (r_mpint_iszero (&pk->pub.p) || r_mpint_iszero (&pk->pub.q) ||
        r_mpint_iszero (&pk->pub.g) || r_mpint_iszero (&pk->x)))
    return R_CRYPTO_INVAL;

  if (prng == NULL) {
    if ((prng = r_rand_prng_new ()) == NULL)
      return R_CRYPTO_ERROR;
    own_prng = TRUE;
  } else {
    r_prng_ref (prng);
  }

  /* Sample 64 extra bits beyond q before reducing — FIPS 186-4
   * Appendix B.2.1's "Extra Random Bits" technique. Reducing N+64
   * uniform bits modulo q drops the resulting bias on k from
   * (2^N - q)/2^N down to ~2^-64, which is cryptographically
   * negligible. The naive "sample N bits then reduce" approach skews
   * the low end of [1, q-1] in a way that leaks a fraction of a bit
   * per signature and stacks across many signatures. */
  qbytes = (r_mpint_bits_used (&pk->pub.q) + 7) / 8;
  kbytes = qbytes + 8;
  kbuf = r_alloca (kbytes);

  /* k is the per-signature secret nonce; everything derived from it
   * (kinv_M, s_M, the FE temporaries) is equally sensitive. The
   * rmpints want secure-clear so they don't linger in freed heap;
   * the inline-storage FEs get memclear_secure'd at function exit.
   * The mod-q Montgomery context and x_M are precomputed on the
   * private key (cached in r_dsa_priv_key_precompute_cache) so this
   * function doesn't pay the setup cost per signature. */
  r_mpint_init_secure (&k);
  r_mpint_init (&r);
  r_mpint_init (&s);
  r_dsa_hash_to_mpint (&z, &pk->pub.q, hash, hashsize);

  /* z is loop-invariant - it depends only on the hash input, not on
   * k - so the FE / Mont lift happens once outside the retry. */
  r_mpint_fe_from_mpint (&z_fe, &z, pk->ctx_q.n_digits);
  r_mpint_fe_mont_in (&z_M, &z_fe, &pk->mont_r_sq_q, &pk->ctx_q);

  for (;;) {
    do {
      if (!r_prng_fill (prng, kbuf, kbytes))
        goto cleanup;
      r_mpint_set_binary (&k, kbuf, kbytes);
      if (!r_mpint_mod (&k, &k, &pk->pub.q))
        goto cleanup;
    } while (r_mpint_iszero (&k));

    /* r = (g^k mod p) mod q. The CT expmod processes exactly
     * bit_count(q) bits of k regardless of k's actual value, so the
     * iteration count doesn't leak k's bit length. */
    if (!r_mpint_expmod_ct (&r, &pk->pub.g, &k, &pk->pub.p, pk->q_bits) ||
        !r_mpint_mod (&r, &r, &pk->pub.q))
      goto cleanup;
    if (r_mpint_iszero (&r))
      continue;

    /* CT s = k^-1 * (z + x*r) mod q. All arithmetic runs through the
     * fixed-width FE primitives; k^-1 uses Fermat instead of the
     * extended-Euclidean ladder so the inversion itself no longer
     * leaks k. The multiplicative blinding the old path used as
     * defence-in-depth is dropped - the CT inverter is the actual
     * fix. */
    r_mpint_fe_from_mpint (&k_fe, &k, pk->ctx_q.n_digits);
    r_mpint_fe_from_mpint (&r_fe, &r, pk->ctx_q.n_digits);
    r_mpint_fe_mont_in (&k_M, &k_fe, &pk->mont_r_sq_q, &pk->ctx_q);
    r_mpint_fe_mont_in (&r_M, &r_fe, &pk->mont_r_sq_q, &pk->ctx_q);
    r_mpint_fe_invmod_mont (&kinv_M, &k_M, &pk->q_minus_2_fe,
        pk->q_minus_2_bits, &pk->mont_r_sq_q, &pk->ctx_q);
    r_mpint_fe_mul_mont (&xr_M, &pk->x_M, &r_M, &pk->ctx_q);
    r_mpint_fe_add (&zr_M, &z_M, &xr_M, &pk->ctx_q);
    r_mpint_fe_mul_mont (&s_M, &kinv_M, &zr_M, &pk->ctx_q);
    r_mpint_fe_mont_out (&s_fe, &s_M, &pk->ctx_q);
    if (!r_mpint_fe_to_mpint (&s, &s_fe, pk->ctx_q.n_digits))
      goto cleanup;
    if (!r_mpint_iszero (&s))
      break;
  }

  /* Dss-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER } */
  if ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)) == NULL)
    goto cleanup;
  if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) != R_ASN1_ENCODER_OK)
    goto cleanup;
  if (r_asn1_bin_encoder_add_integer_mpint (enc, &r) != R_ASN1_ENCODER_OK ||
      r_asn1_bin_encoder_add_integer_mpint (enc, &s) != R_ASN1_ENCODER_OK) {
    r_asn1_bin_encoder_end_constructed (enc);
    goto cleanup;
  }
  r_asn1_bin_encoder_end_constructed (enc);

  if ((sigbuf = r_asn1_bin_encoder_get_data (enc, &sigbufsize)) == NULL)
    goto cleanup;

  if (*sigsize < sigbufsize) {
    ret = R_CRYPTO_BUFFER_TOO_SMALL;
    goto cleanup_with_ret;
  }
  r_memcpy (sig, sigbuf, sigbufsize);
  *sigsize = sigbufsize;
  ok = TRUE;

cleanup:
  ret = ok ? R_CRYPTO_OK : R_CRYPTO_SIGN_FAILED;
cleanup_with_ret:
  r_free (sigbuf);
  if (enc != NULL) r_asn1_bin_encoder_unref (enc);
  r_mpint_clear (&k);
  r_mpint_clear (&r);
  r_mpint_clear (&s);
  r_mpint_clear (&z);
  /* Inline-storage FE temporaries derived from k live on the stack
   * and would survive the function frame until overwritten; wipe
   * them explicitly so they don't leak into a later allocation. The
   * key-cached fields (ctx_q, mont_r_sq_q, q_minus_2_fe, x_M) stay
   * around with the key and get wiped in r_dsa_priv_key_free. */
  r_memclear_secure (&k_fe, sizeof (k_fe));
  r_memclear_secure (&k_M, sizeof (k_M));
  r_memclear_secure (&kinv_M, sizeof (kinv_M));
  r_memclear_secure (&z_fe, sizeof (z_fe));
  r_memclear_secure (&z_M, sizeof (z_M));
  r_memclear_secure (&r_fe, sizeof (r_fe));
  r_memclear_secure (&r_M, sizeof (r_M));
  r_memclear_secure (&xr_M, sizeof (xr_M));
  r_memclear_secure (&zr_M, sizeof (zr_M));
  r_memclear_secure (&s_M, sizeof (s_M));
  r_memclear_secure (&s_fe, sizeof (s_fe));
  r_prng_unref (prng);
  (void) own_prng;
  return ret;
}

static RCryptoResult
r_dsa_verify (const RCryptoKey * key, RMsgDigestType mdtype,
    rconstpointer hash, rsize hashsize, rconstpointer sig, rsize sigsize)
{
  const RDsaPubKey * pk = (const RDsaPubKey *)key;
  rmpint r, s, z, w, u1, u2, gu1, yu2, v;
  RCryptoResult ret = R_CRYPTO_VERIFY_FAILED;

  (void) mdtype;

  if (R_UNLIKELY (hash == NULL || hashsize == 0 || sig == NULL || sigsize == 0))
    return R_CRYPTO_INVAL;
  if (R_UNLIKELY (r_mpint_iszero (&pk->p) || r_mpint_iszero (&pk->q) ||
        r_mpint_iszero (&pk->g) || r_mpint_iszero (&pk->y)))
    return R_CRYPTO_INVAL;

  if (!r_dsa_decode_sig (sig, sigsize, &r, &s))
    return R_CRYPTO_VERIFY_FAILED;

  /* Reject 0 < r < q and 0 < s < q out-of-range signatures up front. */
  if (r_mpint_iszero (&r) || r_mpint_cmp (&r, &pk->q) >= 0 ||
      r_mpint_iszero (&s) || r_mpint_cmp (&s, &pk->q) >= 0)
    goto out;

  r_dsa_hash_to_mpint (&z, &pk->q, hash, hashsize);
  r_mpint_init (&w);
  r_mpint_init (&u1);
  r_mpint_init (&u2);
  r_mpint_init (&gu1);
  r_mpint_init (&yu2);
  r_mpint_init (&v);

  /* v = ((g^u1 * y^u2) mod p) mod q  where u1 = z*w, u2 = r*w, w = s^-1 mod q */
  if (r_mpint_invmod (&w, &s, &pk->q) &&
      r_mpint_mul (&u1, &z, &w) && r_mpint_mod (&u1, &u1, &pk->q) &&
      r_mpint_mul (&u2, &r, &w) && r_mpint_mod (&u2, &u2, &pk->q) &&
      r_mpint_expmod (&gu1, &pk->g, &u1, &pk->p) &&
      r_mpint_expmod (&yu2, &pk->y, &u2, &pk->p) &&
      r_mpint_mul (&v, &gu1, &yu2) &&
      r_mpint_mod (&v, &v, &pk->p) &&
      r_mpint_mod (&v, &v, &pk->q) &&
      r_mpint_cmp (&v, &r) == 0) {
    ret = R_CRYPTO_OK;
  }

  r_mpint_clear (&z);
  r_mpint_clear (&w);
  r_mpint_clear (&u1);
  r_mpint_clear (&u2);
  r_mpint_clear (&gu1);
  r_mpint_clear (&yu2);
  r_mpint_clear (&v);

out:
  r_mpint_clear (&r);
  r_mpint_clear (&s);
  return ret;
}

static RCryptoResult
r_dsa_pub_key_export (const RCryptoKey * key, RAsn1BinEncoder * enc)
{
  RCryptoResult ret = R_CRYPTO_ERROR;
  const RDsaPubKey * pk = (const RDsaPubKey *)key;
  ruint8 id = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE);

  /* SubjectPublicKeyInfo ::= SEQUENCE {
   *   AlgorithmIdentifier { dsaEncryption, Dss-Parms { p, q, g } },
   *   BIT STRING (INTEGER y)  -- DSAPublicKey, RFC 3279 §2.3.2 */
  if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) != R_ASN1_ENCODER_OK)
    return ret;

  if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
    r_asn1_bin_encoder_add_oid_rawsz (enc, R_X9CM_OID_DSA);
    if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
      r_asn1_bin_encoder_add_integer_mpint (enc, &pk->p);
      r_asn1_bin_encoder_add_integer_mpint (enc, &pk->q);
      r_asn1_bin_encoder_add_integer_mpint (enc, &pk->g);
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
r_dsa_priv_key_export (const RCryptoKey * key, RAsn1BinEncoder * enc)
{
  /* Traditional OpenSSL DSAPrivateKey payload — a single self-describing
   *   SEQUENCE { ver, p, q, g, y, x }
   * matching the import side in r_dsa_priv_key_new_from_asn1. */
  ruint8 id = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE);

  if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
    const RDsaPrivKey * pk = (const RDsaPrivKey *)key;
    if (r_asn1_bin_encoder_add_integer_i32 (enc, pk->ver) == R_ASN1_ENCODER_OK &&
        r_asn1_bin_encoder_add_integer_mpint (enc, &pk->pub.p) == R_ASN1_ENCODER_OK &&
        r_asn1_bin_encoder_add_integer_mpint (enc, &pk->pub.q) == R_ASN1_ENCODER_OK &&
        r_asn1_bin_encoder_add_integer_mpint (enc, &pk->pub.g) == R_ASN1_ENCODER_OK &&
        r_asn1_bin_encoder_add_integer_mpint (enc, &pk->pub.y) == R_ASN1_ENCODER_OK &&
        r_asn1_bin_encoder_add_integer_mpint (enc, &pk->x) == R_ASN1_ENCODER_OK) {
      r_asn1_bin_encoder_end_constructed (enc);
      return R_CRYPTO_OK;
    }
    r_asn1_bin_encoder_end_constructed (enc);
  }

  return R_CRYPTO_ERROR;
}

static void
r_dsa_pub_key_init (RCryptoKey * key, ruint bits)
{
  static const RCryptoAlgoInfo dsa_pub_key_info = {
    R_CRYPTO_ALGO_DSA, R_DSA_STR,
    NULL, NULL, NULL, r_dsa_verify, r_dsa_pub_key_export
  };

  r_ref_init (key, r_dsa_pub_key_free);
  key->type = R_CRYPTO_PUBLIC_KEY;
  key->algo = &dsa_pub_key_info;
  key->bits = bits;
}

/* Populate the per-key Montgomery cache (ctx_q, mont_r_sq_q,
 * q_minus_2_fe, q_bits, q_minus_2_bits, x_M) from pub.q + x. Callers
 * invoke this from each construction path once q and x are final.
 * Returns FALSE if q is even (Mont setup requires gcd(q, 2)=1) or
 * doesn't fit in the FE storage; for any real DSA key both hold. */
static rboolean
r_dsa_priv_key_precompute_cache (RDsaPrivKey * pk)
{
  rmpint q_minus_2;
  RMpintFE x_fe;
  rboolean ok = FALSE;

  if (!r_mpint_fe_mont_ctx_init (&pk->ctx_q, &pk->pub.q))
    return FALSE;
  if (!r_mpint_fe_compute_r_squared (&pk->mont_r_sq_q, &pk->pub.q,
        pk->ctx_q.n_digits))
    return FALSE;

  r_mpint_init (&q_minus_2);
  if (r_mpint_sub_i32 (&q_minus_2, &pk->pub.q, 2)) {
    r_mpint_fe_from_mpint (&pk->q_minus_2_fe, &q_minus_2, pk->ctx_q.n_digits);
    pk->q_minus_2_bits = r_mpint_bits_used (&q_minus_2);
    pk->q_bits = r_mpint_bits_used (&pk->pub.q);

    r_mpint_fe_from_mpint (&x_fe, &pk->x, pk->ctx_q.n_digits);
    r_mpint_fe_mont_in (&pk->x_M, &x_fe, &pk->mont_r_sq_q, &pk->ctx_q);
    r_memclear_secure (&x_fe, sizeof (x_fe));
    ok = TRUE;
  }
  r_mpint_clear (&q_minus_2);
  return ok;
}

static void
r_dsa_priv_key_free (rpointer data)
{
  RDsaPrivKey * key;

  if ((key = data) != NULL) {
    /* The cached FE fields hold values derived from the secret x (and
     * the long-term modulus q); wipe before the freeing the struct so
     * they don't linger on the heap. */
    r_memclear_secure (&key->ctx_q, sizeof (key->ctx_q));
    r_memclear_secure (&key->mont_r_sq_q, sizeof (key->mont_r_sq_q));
    r_memclear_secure (&key->q_minus_2_fe, sizeof (key->q_minus_2_fe));
    r_memclear_secure (&key->x_M, sizeof (key->x_M));
    r_mpint_clear (&key->x);
    r_dsa_pub_key_free (key);
  }
}

static void
r_dsa_priv_key_init (RCryptoKey * key, ruint bits)
{
  static const RCryptoAlgoInfo dsa_priv_key_info = {
    R_CRYPTO_ALGO_DSA, R_DSA_STR,
    NULL, NULL, r_dsa_sign, r_dsa_verify, r_dsa_priv_key_export
  };

  r_ref_init (key, r_dsa_priv_key_free);
  key->type = R_CRYPTO_PRIVATE_KEY;
  key->algo = &dsa_priv_key_info;
  key->bits = bits;
}

RCryptoKey *
r_dsa_pub_key_new_full (const rmpint * p, const rmpint * q,
    const rmpint * g, const rmpint * y)
{
  RDsaPubKey * ret;

  if (y != NULL) {
    if ((ret = r_mem_new0 (RDsaPubKey)) != NULL) {
      if (p != NULL)  r_mpint_init_copy (&ret->p, p);
      else            r_mpint_init (&ret->p);
      if (q != NULL)  r_mpint_init_copy (&ret->q, q);
      else            r_mpint_init (&ret->q);
      if (g != NULL)  r_mpint_init_copy (&ret->g, g);
      else            r_mpint_init (&ret->g);
      r_mpint_init_copy (&ret->y, y);
      r_dsa_pub_key_init (&ret->key, r_mpint_bits_used (&ret->y));
    }
  } else {
    ret = NULL;
  }

  return (RCryptoKey *)ret;
}

RCryptoKey *
r_dsa_pub_key_new_binary (rconstpointer p, rsize psize,
    rconstpointer q, rsize qsize, rconstpointer g, rsize gsize,
    rconstpointer y, rsize ysize)
{
  RDsaPubKey * ret;

  if (p != NULL && psize > 0 && q != NULL && qsize > 0 &&
      g != NULL && gsize > 0 && y != NULL && ysize > 0) {
    if ((ret = r_mem_new0 (RDsaPubKey)) != NULL) {
      r_mpint_init_binary (&ret->p, p, psize);
      r_mpint_init_binary (&ret->q, q, qsize);
      r_mpint_init_binary (&ret->g, g, gsize);
      r_mpint_init_binary (&ret->y, y, ysize);
      r_dsa_pub_key_init (&ret->key, r_mpint_bits_used (&ret->y));
    }
  } else {
    ret = NULL;
  }

  return (RCryptoKey *)ret;
}

RCryptoKey *
r_dsa_priv_key_new (const rmpint * p, const rmpint * q,
    const rmpint * g, const rmpint * y, const rmpint * x)
{
  RDsaPrivKey * ret;

  if (p != NULL && q != NULL && g != NULL && y != NULL && x != NULL) {
    if ((ret = r_mem_new0 (RDsaPrivKey)) != NULL) {
      ret->ver = 0;
      r_mpint_init_copy (&ret->pub.p, p);
      r_mpint_init_copy (&ret->pub.q, q);
      r_mpint_init_copy (&ret->pub.g, g);
      r_mpint_init_copy (&ret->pub.y, y);
      r_mpint_init_copy_secure (&ret->x, x);
      r_dsa_priv_key_init (&ret->pub.key, r_mpint_bits_used (&ret->pub.y));
      if (!r_dsa_priv_key_precompute_cache (ret)) {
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
r_dsa_priv_key_new_binary (rconstpointer p, rsize psize,
    rconstpointer q, rsize qsize, rconstpointer g, rsize gsize,
    rconstpointer y, rsize ysize, rconstpointer x, rsize xsize)
{
  RDsaPrivKey * ret;

  if (p != NULL && psize > 0 && q != NULL && qsize > 0 && g != NULL && gsize > 0 &&
      y != NULL && ysize > 0 && x != NULL && xsize > 0) {
    if ((ret = r_mem_new0 (RDsaPrivKey)) != NULL) {
      ret->ver = 0;
      r_mpint_init_binary (&ret->pub.p, p, psize);
      r_mpint_init_binary (&ret->pub.q, q, qsize);
      r_mpint_init_binary (&ret->pub.g, g, gsize);
      r_mpint_init_binary (&ret->pub.y, y, ysize);
      r_mpint_init_binary_secure (&ret->x, x, xsize);
      r_dsa_priv_key_init (&ret->pub.key, r_mpint_bits_used (&ret->pub.y));
      if (!r_dsa_priv_key_precompute_cache (ret)) {
        r_crypto_key_unref ((RCryptoKey *)ret);
        return NULL;
      }
    }
  } else {
    ret = NULL;
  }

  return (RCryptoKey *)ret;
}

/* FIPS 186-4 §4.2 — the approved (L, N) pairs. */
static rboolean
r_dsa_size_pair_supported (rsize L, rsize N)
{
  return (L == 1024 && N == 160) ||
         (L == 2048 && N == 224) ||
         (L == 2048 && N == 256) ||
         (L == 3072 && N == 256);
}

/* Search for an L-bit prime p such that q divides (p-1).
 * Picks a random even (L-N)-bit multiplier m, sets p = m*q + 1, and
 * keeps retrying until both length and primality match. With ~1/L
 * prime density the expected iteration count is O(L), each iteration
 * dominated by the Miller-Rabin probability tests on the candidate. */
/* Two-stage primality: first the small-witness sieve via the public
 * isprime_t (cheap rejection of most composites), then random-witness
 * Miller-Rabin against the prng. r_mpint_gen_prime's non-safe path
 * uses only the small-witness stage, which can let crafted pseudo-
 * primes through; for DSA we need p with p-1 divisible by q to give
 * a group of exact order q, so a single non-prime slipping through
 * breaks the math (g^q !≡ 1 mod p). */
static rboolean
r_dsa_strong_isprime (const rmpint * p, RPrng * prng)
{
  return r_mpint_isprime_t (p, 8) > R_MPINT_NON_PRIME &&
      r_mpint_prime_miller_rabin_full (p, prng) > R_MPINT_NON_PRIME;
}

static rboolean
r_dsa_gen_prime_p (rmpint * p, const rmpint * q, rsize L, RPrng * prng)
{
  rmpint m;
  rsize N = r_mpint_bits_used (q);
  rsize mbytes;
  ruint8 * mbuf;

  if (L <= N)
    return FALSE;

  mbytes = (L - N + 7) / 8;
  mbuf = r_alloca (mbytes);
  r_mpint_init (&m);

  for (;;) {
    if (!r_prng_fill (prng, mbuf, mbytes))
      break;
    /* Force m even so m * q is even and p = m * q + 1 is odd. */
    mbuf[mbytes - 1] &= 0xfe;
    r_mpint_set_binary (&m, mbuf, mbytes);
    if (!r_mpint_mul (p, &m, q) || !r_mpint_add_i32 (p, p, 1))
      break;
    /* Reject candidates that fall short of L bits (m * q happened
     * to land below 2^(L-1)). Statistically ~50% of samples make
     * the cut and we move on to the expensive primality test. */
    if (r_mpint_bits_used (p) != L)
      continue;
    if (r_dsa_strong_isprime (p, prng)) {
      r_mpint_clear (&m);
      return TRUE;
    }
  }

  r_mpint_clear (&m);
  return FALSE;
}

/* FIPS 186-4 §A.2.1 — pick g of order q in (Z/pZ)*: sample h in
 * [2, p-2], compute g = h^((p-1)/q) mod p, retry while g == 1. */
static rboolean
r_dsa_gen_generator (rmpint * g, const rmpint * p, const rmpint * q,
    RPrng * prng)
{
  rmpint e, h, pm1;
  rsize pbytes = (r_mpint_bits_used (p) + 7) / 8;
  ruint8 * hbuf;
  rboolean ok = FALSE;

  r_mpint_init (&e);
  r_mpint_init (&h);
  r_mpint_init (&pm1);
  hbuf = r_alloca (pbytes);

  /* Two-step compute to dodge aliasing: r_mpint_div doesn't take its
   * numerator and quotient as the same mpint. */
  if (!r_mpint_sub_i32 (&pm1, p, 1) || !r_mpint_div (&e, NULL, &pm1, q))
    goto out;

  for (;;) {
    if (!r_prng_fill (prng, hbuf, pbytes))
      break;
    r_mpint_set_binary (&h, hbuf, pbytes);
    r_mpint_mod (&h, &h, p);
    if (r_mpint_cmp_i32 (&h, 2) < 0)
      continue;
    if (!r_mpint_expmod (g, &h, &e, p))
      break;
    if (r_mpint_cmp_i32 (g, 1) != 0) {
      ok = TRUE;
      break;
    }
  }

out:
  r_mpint_clear (&e);
  r_mpint_clear (&h);
  r_mpint_clear (&pm1);
  return ok;
}

RCryptoKey *
r_dsa_priv_key_new_gen (rsize L, rsize N, RPrng * prng)
{
  RDsaPrivKey * ret;
  rsize xbytes;
  ruint8 * xbuf;

  if (R_UNLIKELY (!r_dsa_size_pair_supported (L, N)))
    return NULL;

  if ((ret = r_mem_new0 (RDsaPrivKey)) == NULL)
    return NULL;

  r_dsa_priv_key_init (&ret->pub.key, (ruint) L);
  r_mpint_init (&ret->pub.p);
  r_mpint_init (&ret->pub.q);
  r_mpint_init (&ret->pub.g);
  r_mpint_init (&ret->pub.y);
  r_mpint_init_secure (&ret->x);

  if (prng != NULL) {
    r_prng_ref (prng);
  } else if ((prng = r_rand_prng_new ()) == NULL) {
    r_crypto_key_unref ((RCryptoKey *) ret);
    return NULL;
  }

  /* gen_prime uses the lenient small-witness sieve only; re-test with
   * random witnesses to catch the rare crafted-or-unlucky composite. */
  for (;;) {
    if (!r_mpint_gen_prime (&ret->pub.q, N, prng))
      goto fail;
    if (r_dsa_strong_isprime (&ret->pub.q, prng))
      break;
  }
  if (!r_dsa_gen_prime_p (&ret->pub.p, &ret->pub.q, L, prng))
    goto fail;
  if (!r_dsa_gen_generator (&ret->pub.g, &ret->pub.p, &ret->pub.q, prng))
    goto fail;

  /* Defensive: assert g actually has order q. If p was prime and the
   * arithmetic was correct, g^q ≡ 1 mod p by Fermat — failure here
   * means either a composite slipped through both primality tests or
   * mpint arithmetic went sideways, and shipping such a key would
   * produce signatures that can't be verified. */
  {
    rmpint t;
    rboolean ok;
    r_mpint_init (&t);
    ok = r_mpint_expmod (&t, &ret->pub.g, &ret->pub.q, &ret->pub.p) &&
        r_mpint_cmp_i32 (&t, 1) == 0;
    r_mpint_clear (&t);
    if (!ok)
      goto fail;
  }

  /* Sample x via the same "Extra Random Bits" technique used for k in
   * r_dsa_sign (FIPS 186-4 §B.2.1): N+64 random bits reduced mod q,
   * reject 0. */
  xbytes = (N + 7) / 8 + 8;
  xbuf = r_alloca (xbytes);
  for (;;) {
    if (!r_prng_fill (prng, xbuf, xbytes))
      goto fail;
    r_mpint_set_binary (&ret->x, xbuf, xbytes);
    if (!r_mpint_mod (&ret->x, &ret->x, &ret->pub.q))
      goto fail;
    if (!r_mpint_iszero (&ret->x))
      break;
  }

  if (!r_mpint_expmod (&ret->pub.y, &ret->pub.g, &ret->x, &ret->pub.p))
    goto fail;

  if (!r_dsa_priv_key_precompute_cache (ret))
    goto fail;

  r_prng_unref (prng);
  return (RCryptoKey *) ret;

fail:
  r_prng_unref (prng);
  r_crypto_key_unref ((RCryptoKey *) ret);
  return NULL;
}

RCryptoKey *
r_dsa_priv_key_new_from_asn1 (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv)
{
  RDsaPrivKey * ret;

  if ((ret = r_mem_new0 (RDsaPrivKey)) != NULL) {
    r_mpint_init (&ret->pub.p);
    r_mpint_init (&ret->pub.q);
    r_mpint_init (&ret->pub.g);
    r_mpint_init (&ret->pub.y);
    r_mpint_init_secure (&ret->x);

    if (r_asn1_bin_decoder_into (dec, tlv) != R_ASN1_DECODER_OK ||
        r_asn1_bin_tlv_parse_integer_i32 (tlv, &ret->ver) != R_ASN1_DECODER_OK ||
        r_asn1_bin_decoder_next (dec, tlv) != R_ASN1_DECODER_OK ||
        r_asn1_bin_tlv_parse_integer_mpint (tlv, &ret->pub.p) != R_ASN1_DECODER_OK ||
        r_asn1_bin_decoder_next (dec, tlv) != R_ASN1_DECODER_OK ||
        r_asn1_bin_tlv_parse_integer_mpint (tlv, &ret->pub.q) != R_ASN1_DECODER_OK ||
        r_asn1_bin_decoder_next (dec, tlv) != R_ASN1_DECODER_OK ||
        r_asn1_bin_tlv_parse_integer_mpint (tlv, &ret->pub.g) != R_ASN1_DECODER_OK ||
        r_asn1_bin_decoder_next (dec, tlv) != R_ASN1_DECODER_OK ||
        r_asn1_bin_tlv_parse_integer_mpint (tlv, &ret->pub.y) != R_ASN1_DECODER_OK ||
        r_asn1_bin_decoder_next (dec, tlv) != R_ASN1_DECODER_OK ||
        r_asn1_bin_tlv_parse_integer_mpint (tlv, &ret->x) != R_ASN1_DECODER_OK) {
      r_crypto_key_unref ((RCryptoKey *)ret);
      ret = NULL;
    } else {
      r_dsa_priv_key_init (&ret->pub.key, r_mpint_bits_used (&ret->pub.y));
      if (!r_dsa_priv_key_precompute_cache (ret)) {
        r_crypto_key_unref ((RCryptoKey *)ret);
        ret = NULL;
      }
    }
  }

  return (RCryptoKey *)ret;
}

rboolean
r_dsa_pub_key_get_p (const RCryptoKey * key, rmpint * p)
{
  if (R_UNLIKELY (key == NULL || p == NULL)) return FALSE;
  if (R_UNLIKELY (key->algo->algo != R_CRYPTO_ALGO_DSA)) return FALSE;

  r_mpint_set (p, &((RDsaPubKey*)key)->p);
  return TRUE;
}

rboolean
r_dsa_pub_key_get_q (const RCryptoKey * key, rmpint * q)
{
  if (R_UNLIKELY (key == NULL || q == NULL)) return FALSE;
  if (R_UNLIKELY (key->algo->algo != R_CRYPTO_ALGO_DSA)) return FALSE;

  r_mpint_set (q, &((RDsaPubKey*)key)->q);
  return TRUE;
}

rboolean
r_dsa_pub_key_get_g (const RCryptoKey * key, rmpint * g)
{
  if (R_UNLIKELY (key == NULL || g == NULL)) return FALSE;
  if (R_UNLIKELY (key->algo->algo != R_CRYPTO_ALGO_DSA)) return FALSE;

  r_mpint_set (g, &((RDsaPubKey*)key)->g);
  return TRUE;
}

rboolean
r_dsa_pub_key_get_y (const RCryptoKey * key, rmpint * y)
{
  if (R_UNLIKELY (key == NULL || y == NULL)) return FALSE;
  if (R_UNLIKELY (key->algo->algo != R_CRYPTO_ALGO_DSA)) return FALSE;

  r_mpint_set (y, &((RDsaPubKey*)key)->y);
  return TRUE;
}

rboolean
r_dsa_priv_key_get_x (const RCryptoKey * key, rmpint * x)
{
  if (R_UNLIKELY (key == NULL || x == NULL)) return FALSE;
  if (R_UNLIKELY (key->algo->algo != R_CRYPTO_ALGO_DSA)) return FALSE;
  if (R_UNLIKELY (key->type != R_CRYPTO_PRIVATE_KEY)) return FALSE;

  r_mpint_set (x, &((RDsaPrivKey*)key)->x);
  return TRUE;
}

/* Drive RMsgDigest from mdtype over (msg, msgsize), writing the digest
 * to a caller-supplied buffer (64 bytes is enough for SHA-512).
 * Returns the digest size on success, 0 on failure. */
static rsize
r_dsa_compute_hash (RMsgDigestType mdtype, rconstpointer msg, rsize msgsize,
    ruint8 * hashbuf, rsize hashbuf_max)
{
  RMsgDigest * md;
  rsize hashsize;

  if ((md = r_msg_digest_new (mdtype)) == NULL)
    return 0;
  hashsize = r_msg_digest_size (md);
  if (hashsize == 0 || hashsize > hashbuf_max ||
      !r_msg_digest_update (md, msg, msgsize) ||
      !r_msg_digest_get_data (md, hashbuf, hashsize, NULL)) {
    r_msg_digest_free (md);
    return 0;
  }
  r_msg_digest_free (md);
  return hashsize;
}

RCryptoResult
r_dsa_sign_msg_hash (const RCryptoKey * key, RPrng * prng,
    RMsgDigestType mdtype, rconstpointer hash, rsize hashsize,
    rpointer sig, rsize * sigsize)
{
  /* The algo->sign callback already accepts a pre-computed hash; this
   * is just a name-symmetric shortcut to match the RSA shape. */
  return r_crypto_key_sign (key, prng, mdtype, hash, hashsize, sig, sigsize);
}

RCryptoResult
r_dsa_sign_msg (const RCryptoKey * key, RPrng * prng,
    RMsgDigestType mdtype, rconstpointer msg, rsize msgsize,
    rpointer sig, rsize * sigsize)
{
  ruint8 hash[64];
  rsize hashsize;

  if (R_UNLIKELY (msg == NULL || msgsize == 0))
    return R_CRYPTO_INVAL;
  if ((hashsize = r_dsa_compute_hash (mdtype, msg, msgsize, hash, sizeof (hash))) == 0)
    return R_CRYPTO_HASH_FAILED;
  return r_crypto_key_sign (key, prng, mdtype, hash, hashsize, sig, sigsize);
}

RCryptoResult
r_dsa_verify_msg_with_hash (const RCryptoKey * key,
    RMsgDigestType mdtype, rconstpointer hash, rsize hashsize,
    rconstpointer sig, rsize sigsize)
{
  return r_crypto_key_verify (key, mdtype, hash, hashsize, sig, sigsize);
}

RCryptoResult
r_dsa_verify_msg (const RCryptoKey * key,
    RMsgDigestType mdtype, rconstpointer msg, rsize msgsize,
    rconstpointer sig, rsize sigsize)
{
  ruint8 hash[64];
  rsize hashsize;

  if (R_UNLIKELY (msg == NULL || msgsize == 0))
    return R_CRYPTO_INVAL;
  if ((hashsize = r_dsa_compute_hash (mdtype, msg, msgsize, hash, sizeof (hash))) == 0)
    return R_CRYPTO_HASH_FAILED;
  return r_crypto_key_verify (key, mdtype, hash, hashsize, sig, sigsize);
}
