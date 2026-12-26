#include "config.h"
#include <rlib/rcrypto.h>
#include "oomhook.h"

#include "wycheproof_dsa.h"

/* FIPS 186-2 Appendix 5 sample DSA-1024 / SHA-1 parameters: p is a
 * 1024-bit prime, q is a 160-bit prime dividing p-1, g has order q
 * in (Z/pZ)*. (x, y) is a valid keypair: y = g^x mod p. */
static const rchar dsa_p_str[] =
    "0x8df2a494492276aa3d25759bb06869cbeac0d83afb8d0cf7"
    "cbb8324f0d7882e5d0762fc5b7210eafc2e9adac32ab7aac"
    "49693dfbf83724c2ec0736ee31c80291";
static const rchar dsa_q_str[] = "0xc773218c737ec8ee993b4f2ded30f48edace915f";
static const rchar dsa_g_str[] =
    "0x626d027839ea0a13413163a55b4cb500299d5522956cefcb"
    "3bff10f399ce2c2e71cb9de5fa24babf58e5b79521925c9c"
    "c42e9f6f464b088cc572af53e6d78802";
static const rchar dsa_y_str[] =
    "0x19131871d75b1612a819f29d78d1b0d7346f7aa77bb62a85"
    "9bfd6c5675da9d212d3a36ef1672ef660b8c7c255cc0ec74"
    "858fba33f44c06699630a76b030ee333";
static const rchar dsa_x_str[] = "0x2070b3223dba372fde1c0ffc7b2e3b498b260614";

static void
init_dsa_mpints (rmpint * p, rmpint * q, rmpint * g, rmpint * y, rmpint * x)
{
  r_mpint_init_str (p, dsa_p_str, NULL, 16);
  r_mpint_init_str (q, dsa_q_str, NULL, 16);
  r_mpint_init_str (g, dsa_g_str, NULL, 16);
  r_mpint_init_str (y, dsa_y_str, NULL, 16);
  r_mpint_init_str (x, dsa_x_str, NULL, 16);
}

static void
clear_dsa_mpints (rmpint * p, rmpint * q, rmpint * g, rmpint * y, rmpint * x)
{
  r_mpint_clear (p);
  r_mpint_clear (q);
  r_mpint_clear (g);
  r_mpint_clear (y);
  r_mpint_clear (x);
}

RTEST (rdsa, asn1_pub_roundtrip, RTEST_FAST)
{
  rmpint p, q, g, y, x, got;
  RCryptoKey * orig, * decoded;
  RAsn1BinEncoder * enc;
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  ruint8 * buf;
  rsize bufsize;

  init_dsa_mpints (&p, &q, &g, &y, &x);
  r_mpint_init (&got);

  r_assert_cmpptr ((orig = r_dsa_pub_key_new_full (&p, &q, &g, &y)), !=, NULL);

  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
  r_assert_cmpuint (r_crypto_key_to_asn1 (orig, enc), ==, R_CRYPTO_OK);
  r_assert_cmpptr ((buf = r_asn1_bin_encoder_get_data (enc, &bufsize)), !=, NULL);
  r_asn1_bin_encoder_unref (enc);

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_BER, buf, bufsize)), !=, NULL);
  r_assert_cmpuint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpptr ((decoded = r_crypto_key_from_asn1_public_key (dec, &tlv)), !=, NULL);
  r_asn1_bin_decoder_unref (dec);
  r_free (buf);

  r_assert_cmpuint (r_crypto_key_get_algo (decoded), ==, R_CRYPTO_ALGO_DSA);
  r_assert_cmpuint (r_crypto_key_get_type (decoded), ==, R_CRYPTO_PUBLIC_KEY);
  r_assert (r_dsa_pub_key_get_p (decoded, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &p), ==, 0);
  r_assert (r_dsa_pub_key_get_q (decoded, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &q), ==, 0);
  r_assert (r_dsa_pub_key_get_g (decoded, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &g), ==, 0);
  r_assert (r_dsa_pub_key_get_y (decoded, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &y), ==, 0);

  r_crypto_key_unref (orig);
  r_crypto_key_unref (decoded);
  clear_dsa_mpints (&p, &q, &g, &y, &x);
  r_mpint_clear (&got);
}
RTEST_END;

RTEST (rdsa, asn1_priv_roundtrip, RTEST_FAST)
{
  rmpint p, q, g, y, x, got;
  RCryptoKey * orig, * decoded;
  RAsn1BinEncoder * enc;
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  ruint8 * buf;
  rsize bufsize;

  init_dsa_mpints (&p, &q, &g, &y, &x);
  r_mpint_init (&got);

  r_assert_cmpptr ((orig = r_dsa_priv_key_new (&p, &q, &g, &y, &x)), !=, NULL);

  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
  r_assert_cmpuint (r_crypto_key_to_asn1 (orig, enc), ==, R_CRYPTO_OK);
  r_assert_cmpptr ((buf = r_asn1_bin_encoder_get_data (enc, &bufsize)), !=, NULL);
  r_asn1_bin_encoder_unref (enc);

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_BER, buf, bufsize)), !=, NULL);
  r_assert_cmpuint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpptr ((decoded = r_dsa_priv_key_new_from_asn1 (dec, &tlv)), !=, NULL);
  r_asn1_bin_decoder_unref (dec);
  r_free (buf);

  r_assert_cmpuint (r_crypto_key_get_type (decoded), ==, R_CRYPTO_PRIVATE_KEY);
  r_assert (r_dsa_pub_key_get_p (decoded, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &p), ==, 0);
  r_assert (r_dsa_pub_key_get_q (decoded, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &q), ==, 0);
  r_assert (r_dsa_pub_key_get_g (decoded, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &g), ==, 0);
  r_assert (r_dsa_pub_key_get_y (decoded, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &y), ==, 0);
  r_assert (r_dsa_priv_key_get_x (decoded, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &x), ==, 0);

  r_crypto_key_unref (orig);
  r_crypto_key_unref (decoded);
  clear_dsa_mpints (&p, &q, &g, &y, &x);
  r_mpint_clear (&got);
}
RTEST_END;

RTEST (rdsa, asn1_priv_truncated, RTEST_FAST)
{
  /* SEQUENCE { INTEGER 0 } */
  static const ruint8 der[] = { 0x30, 0x03, 0x02, 0x01, 0x00 };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, der, sizeof (der))), !=, NULL);
  r_assert_cmpuint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpptr (r_dsa_priv_key_new_from_asn1 (dec, &tlv), ==, NULL);
  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

typedef enum {
  DSA_PKCS8_PARAMS,
  DSA_PKCS8_PARAMS_NO_G,
  DSA_PKCS8_NULL_PARAMS,
  DSA_PKCS8_NO_PARAMS,
} DsaPkcs8Params;

/* PrivateKeyInfo with the given domain parameters. The private key is the
 * INTEGER x or, when y is set, a whole DSAPrivateKey. */
static ruint8 *
dsa_pkcs8 (DsaPkcs8Params params, const rmpint * p, const rmpint * q,
    const rmpint * g, const rmpint * y, const rmpint * x, rsize * size)
{
  const ruint8 seq = R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE;
  RAsn1BinEncoder * enc;
  ruint8 * ret;

  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
  r_asn1_bin_encoder_begin_constructed (enc, seq, 0);
  r_asn1_bin_encoder_add_integer_i32 (enc, 0);
  r_asn1_bin_encoder_begin_constructed (enc, seq, 0);
  r_asn1_bin_encoder_add_oid_rawsz (enc, R_X9CM_OID_DSA);
  if (params == DSA_PKCS8_NULL_PARAMS) {
    r_asn1_bin_encoder_add_null (enc);
  } else if (params != DSA_PKCS8_NO_PARAMS) {
    r_asn1_bin_encoder_begin_constructed (enc, seq, 0);
    r_asn1_bin_encoder_add_integer_mpint (enc, p);
    r_asn1_bin_encoder_add_integer_mpint (enc, q);
    if (params != DSA_PKCS8_PARAMS_NO_G)
      r_asn1_bin_encoder_add_integer_mpint (enc, g);
    r_asn1_bin_encoder_end_constructed (enc);
  }
  r_asn1_bin_encoder_end_constructed (enc);
  r_asn1_bin_encoder_begin_constructed (enc, R_ASN1_ID_OCTET_STRING, 0);
  if (y != NULL) {
    r_asn1_bin_encoder_begin_constructed (enc, seq, 0);
    r_asn1_bin_encoder_add_integer_i32 (enc, 0);
    r_asn1_bin_encoder_add_integer_mpint (enc, p);
    r_asn1_bin_encoder_add_integer_mpint (enc, q);
    r_asn1_bin_encoder_add_integer_mpint (enc, g);
    r_asn1_bin_encoder_add_integer_mpint (enc, y);
    r_asn1_bin_encoder_add_integer_mpint (enc, x);
    r_asn1_bin_encoder_end_constructed (enc);
  } else {
    r_asn1_bin_encoder_add_integer_mpint (enc, x);
  }
  r_asn1_bin_encoder_end_constructed (enc);
  r_asn1_bin_encoder_end_constructed (enc);
  r_assert_cmpptr ((ret = r_asn1_bin_encoder_get_data (enc, size)), !=, NULL);
  r_asn1_bin_encoder_unref (enc);
  return ret;
}

static RCryptoKey *
dsa_pkcs8_read (const ruint8 * der, rsize size)
{
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  RCryptoKey * ret = NULL;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, der, size)), !=, NULL);
  if (r_asn1_bin_decoder_next (dec, &tlv) == R_ASN1_DECODER_OK)
    ret = r_crypto_key_from_asn1_private_key (dec, &tlv);
  r_asn1_bin_decoder_unref (dec);
  return ret;
}

static RCryptoKey *
dsa_pkcs8_import (DsaPkcs8Params params, const rmpint * p, const rmpint * q,
    const rmpint * g, const rmpint * y, const rmpint * x)
{
  RCryptoKey * ret;
  ruint8 * der;
  rsize size;

  der = dsa_pkcs8 (params, p, q, g, y, x, &size);
  ret = dsa_pkcs8_read (der, size);
  r_free (der);
  return ret;
}

RTEST (rdsa, pkcs8_priv_key, RTEST_FAST)
{
  rmpint p, q, g, y, x, got;
  RCryptoKey * key;

  init_dsa_mpints (&p, &q, &g, &y, &x);
  r_mpint_init (&got);

  /* y is not in the encoding, so it must be computed. */
  r_assert_cmpptr ((key = dsa_pkcs8_import (DSA_PKCS8_PARAMS, &p, &q, &g, NULL, &x)), !=, NULL);
  r_assert_cmpuint (r_crypto_key_get_type (key), ==, R_CRYPTO_PRIVATE_KEY);
  r_assert (r_dsa_pub_key_get_y (key, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &y), ==, 0);
  r_assert (r_dsa_priv_key_get_x (key, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &x), ==, 0);
  r_crypto_key_unref (key);

  /* A wrapped DSAPrivateKey needs no algorithm parameters. */
  r_assert_cmpptr ((key = dsa_pkcs8_import (DSA_PKCS8_NULL_PARAMS, &p, &q, &g, &y, &x)), !=, NULL);
  r_assert (r_dsa_pub_key_get_y (key, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &y), ==, 0);
  r_crypto_key_unref (key);

  /* The smallest and largest x: g^1 = g and g^(q-1) = g^-1. */
  r_mpint_set_i32 (&x, 1);
  r_assert_cmpptr ((key = dsa_pkcs8_import (DSA_PKCS8_PARAMS, &p, &q, &g, NULL, &x)), !=, NULL);
  r_assert (r_dsa_pub_key_get_y (key, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &g), ==, 0);
  r_crypto_key_unref (key);
  r_mpint_sub_i32 (&x, &q, 1);
  r_assert_cmpptr ((key = dsa_pkcs8_import (DSA_PKCS8_PARAMS, &p, &q, &g, NULL, &x)), !=, NULL);
  r_assert (r_dsa_pub_key_get_y (key, &got));
  r_assert (r_mpint_mulmod (&got, &got, &g, &p));
  r_assert_cmpint (r_mpint_cmp_i32 (&got, 1), ==, 0);
  r_crypto_key_unref (key);

  clear_dsa_mpints (&p, &q, &g, &y, &x);
  r_mpint_clear (&got);
}
RTEST_END;

RTEST (rdsa, pkcs8_priv_key_malformed, RTEST_FAST)
{
  rmpint p, q, g, y, x, bad;
  ruint8 * der;
  rsize size, i;

  init_dsa_mpints (&p, &q, &g, &y, &x);
  r_mpint_init (&bad);

  r_assert_cmpptr (dsa_pkcs8_import (DSA_PKCS8_NO_PARAMS, &p, &q, &g, NULL, &x), ==, NULL);
  r_assert_cmpptr (dsa_pkcs8_import (DSA_PKCS8_NULL_PARAMS, &p, &q, &g, NULL, &x), ==, NULL);
  r_assert_cmpptr (dsa_pkcs8_import (DSA_PKCS8_PARAMS_NO_G, &p, &q, &g, NULL, &x), ==, NULL);

  /* x outside [1, q-1] */
  r_mpint_set_i32 (&bad, 0);
  r_assert_cmpptr (dsa_pkcs8_import (DSA_PKCS8_PARAMS, &p, &q, &g, NULL, &bad), ==, NULL);
  r_mpint_set_i32 (&bad, -1);
  r_assert_cmpptr (dsa_pkcs8_import (DSA_PKCS8_PARAMS, &p, &q, &g, NULL, &bad), ==, NULL);
  r_assert_cmpptr (dsa_pkcs8_import (DSA_PKCS8_PARAMS, &p, &q, &g, NULL, &q), ==, NULL);

  /* Domain parameters that define no group. */
  r_mpint_set_i32 (&bad, 0);
  r_assert_cmpptr (dsa_pkcs8_import (DSA_PKCS8_PARAMS, &bad, &q, &g, NULL, &x), ==, NULL);
  r_assert_cmpptr (dsa_pkcs8_import (DSA_PKCS8_PARAMS, &p, &bad, &g, NULL, &x), ==, NULL);
  r_assert_cmpptr (dsa_pkcs8_import (DSA_PKCS8_PARAMS, &p, &q, &bad, NULL, &x), ==, NULL);
  r_mpint_set_i32 (&bad, 1);
  r_assert_cmpptr (dsa_pkcs8_import (DSA_PKCS8_PARAMS, &p, &q, &bad, NULL, &x), ==, NULL);
  r_assert_cmpptr (dsa_pkcs8_import (DSA_PKCS8_PARAMS, &p, &q, &p, NULL, &x), ==, NULL);
  r_assert_cmpptr (dsa_pkcs8_import (DSA_PKCS8_PARAMS, &q, &p, &g, NULL, &x), ==, NULL);
  r_mpint_sub_i32 (&bad, &p, 1);
  r_assert_cmpptr (dsa_pkcs8_import (DSA_PKCS8_PARAMS, &bad, &q, &g, NULL, &x), ==, NULL);
  r_mpint_sub_i32 (&bad, &q, 1);
  r_assert_cmpptr (dsa_pkcs8_import (DSA_PKCS8_PARAMS, &p, &bad, &g, NULL, &x), ==, NULL);

  /* Cut short anywhere; the copy is exactly as long, so an over-read shows. */
  der = dsa_pkcs8 (DSA_PKCS8_PARAMS, &p, &q, &g, NULL, &x, &size);
  for (i = 1; i < size; i++) {
    ruint8 * cut = r_memdup (der, i);
    r_assert_cmpptr (dsa_pkcs8_read (cut, i), ==, NULL);
    r_free (cut);
  }
  /* A damaged tag or length must not crash; a value byte may still parse. */
  for (i = 0; i < size; i++) {
    RCryptoKey * key;
    der[i] ^= 0xff;
    if ((key = dsa_pkcs8_read (der, size)) != NULL)
      r_crypto_key_unref (key);
    der[i] ^= 0xff;
  }
  r_free (der);

  clear_dsa_mpints (&p, &q, &g, &y, &x);
  r_mpint_clear (&bad);
}
RTEST_END;

RTEST (rdsa, pub_key_new_full_rejects_null_y, RTEST_FAST)
{
  rmpint p, q, g;
  RCryptoKey * key;

  r_mpint_init_str (&p, dsa_p_str, NULL, 16);
  r_mpint_init_str (&q, dsa_q_str, NULL, 16);
  r_mpint_init_str (&g, dsa_g_str, NULL, 16);

  /* y is required; the params themselves are documented optional via
   * the r_dsa_pub_key_new(y) shortcut, but a NULL y must still fail. */
  r_assert_cmpptr ((key = r_dsa_pub_key_new_full (&p, &q, &g, NULL)), ==, NULL);

  r_mpint_clear (&p);
  r_mpint_clear (&q);
  r_mpint_clear (&g);
}
RTEST_END;

RTEST (rdsa, pub_key_new_shortcut_only_y, RTEST_FAST)
{
  /* The r_dsa_pub_key_new(y) macro builds a public key with no group
   * parameters — useful when the verifier already knows (p, q, g) from
   * a peer's full key and only needs y to validate signatures. */
  rmpint y, got;
  RCryptoKey * key;

  r_mpint_init_str (&y, dsa_y_str, NULL, 16);
  r_mpint_init (&got);

  r_assert_cmpptr ((key = r_dsa_pub_key_new (&y)), !=, NULL);
  r_assert_cmpuint (r_crypto_key_get_algo (key), ==, R_CRYPTO_ALGO_DSA);
  r_assert_cmpuint (r_crypto_key_get_type (key), ==, R_CRYPTO_PUBLIC_KEY);

  r_assert (r_dsa_pub_key_get_y (key, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &y), ==, 0);

  /* Unset params come back as zero rather than uninitialised. */
  r_assert (r_dsa_pub_key_get_p (key, &got));
  r_assert (r_mpint_iszero (&got));
  r_assert (r_dsa_pub_key_get_q (key, &got));
  r_assert (r_mpint_iszero (&got));
  r_assert (r_dsa_pub_key_get_g (key, &got));
  r_assert (r_mpint_iszero (&got));

  r_crypto_key_unref (key);
  r_mpint_clear (&y);
  r_mpint_clear (&got);
}
RTEST_END;

RTEST (rdsa, pub_key_new_binary, RTEST_FAST)
{
  /* Round-trip through the byte-array constructor: encode each field
   * with r_mpint_to_binary_new, build a key, and assert the getters
   * return the same value. */
  rmpint p, q, g, y, x, got;
  RCryptoKey * key;
  ruint8 * pb, * qb, * gb, * yb;
  rsize psize, qsize, gsize, ysize;

  init_dsa_mpints (&p, &q, &g, &y, &x);
  r_mpint_init (&got);

  pb = r_mpint_to_binary_new (&p, &psize);
  qb = r_mpint_to_binary_new (&q, &qsize);
  gb = r_mpint_to_binary_new (&g, &gsize);
  yb = r_mpint_to_binary_new (&y, &ysize);
  r_assert (pb != NULL && qb != NULL && gb != NULL && yb != NULL);

  r_assert_cmpptr ((key = r_dsa_pub_key_new_binary (pb, psize, qb, qsize,
          gb, gsize, yb, ysize)), !=, NULL);
  r_assert_cmpuint (r_crypto_key_get_algo (key), ==, R_CRYPTO_ALGO_DSA);

  r_assert (r_dsa_pub_key_get_p (key, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &p), ==, 0);
  r_assert (r_dsa_pub_key_get_q (key, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &q), ==, 0);
  r_assert (r_dsa_pub_key_get_g (key, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &g), ==, 0);
  r_assert (r_dsa_pub_key_get_y (key, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &y), ==, 0);

  r_free (pb); r_free (qb); r_free (gb); r_free (yb);
  r_crypto_key_unref (key);
  clear_dsa_mpints (&p, &q, &g, &y, &x);
  r_mpint_clear (&got);
}
RTEST_END;

RTEST (rdsa, priv_key_new_rejects_null, RTEST_FAST)
{
  rmpint p, q, g, y, x;
  RCryptoKey * key;
  init_dsa_mpints (&p, &q, &g, &y, &x);

  r_assert_cmpptr ((key = r_dsa_priv_key_new (NULL, &q, &g, &y, &x)), ==, NULL);
  r_assert_cmpptr ((key = r_dsa_priv_key_new (&p, NULL, &g, &y, &x)), ==, NULL);
  r_assert_cmpptr ((key = r_dsa_priv_key_new (&p, &q, NULL, &y, &x)), ==, NULL);
  r_assert_cmpptr ((key = r_dsa_priv_key_new (&p, &q, &g, NULL, &x)), ==, NULL);
  r_assert_cmpptr ((key = r_dsa_priv_key_new (&p, &q, &g, &y, NULL)), ==, NULL);

  clear_dsa_mpints (&p, &q, &g, &y, &x);
}
RTEST_END;

/* An x outside [1, q-1] belongs to no key, or to that of another x. */
RTEST (rdsa, priv_key_new_rejects_x_out_of_range, RTEST_FAST)
{
  rmpint p, q, g, y, x;
  ruint8 pb[64], qb[20], gb[64], yb[64];
  rsize psize = sizeof (pb), qsize = sizeof (qb), gsize = sizeof (gb), ysize = sizeof (yb);
  RCryptoKey * key;

  init_dsa_mpints (&p, &q, &g, &y, &x);
  r_assert (r_mpint_to_binary (&p, pb, &psize));
  r_assert (r_mpint_to_binary (&q, qb, &qsize));
  r_assert (r_mpint_to_binary (&g, gb, &gsize));
  r_assert (r_mpint_to_binary (&y, yb, &ysize));

  r_assert_cmpptr (r_dsa_priv_key_new (&p, &q, &g, &y, &q), ==, NULL);
  r_assert_cmpptr (r_dsa_priv_key_new_binary (pb, psize, qb, qsize, gb, gsize, yb, ysize, qb, qsize), ==, NULL);
  r_assert (r_mpint_add (&x, &x, &q));
  r_assert_cmpptr (r_dsa_priv_key_new (&p, &q, &g, &y, &x), ==, NULL);
  r_mpint_set_i32 (&x, 0);
  r_assert_cmpptr (r_dsa_priv_key_new (&p, &q, &g, &y, &x), ==, NULL);
  r_mpint_set_i32 (&x, -1);
  r_assert_cmpptr (r_dsa_priv_key_new (&p, &q, &g, &y, &x), ==, NULL);

  r_mpint_set_i32 (&x, 1);
  r_assert_cmpptr (r_dsa_priv_key_new (&p, &x, &g, &g, &x), ==, NULL);  /* a q of 1 */
  r_assert_cmpptr ((key = r_dsa_priv_key_new (&p, &q, &g, &g, &x)), !=, NULL);
  r_crypto_key_unref (key);
  r_assert (r_mpint_sub_i32 (&x, &q, 1));
  r_assert_cmpptr ((key = r_dsa_priv_key_new (&p, &q, &g, &y, &x)), !=, NULL);
  r_crypto_key_unref (key);

  clear_dsa_mpints (&p, &q, &g, &y, &x);
}
RTEST_END;

RTEST (rdsa, priv_key_new_rejects_even_q, RTEST_FAST)
{
  /* Mont setup needs gcd(q, 2)=1, so even q has no Montgomery inverse.
   * The per-key precompute that runs inside every constructor rejects
   * it - test the rejection propagates so we don't return a key whose
   * first sign would dereference an uninitialised Mont context. Not
   * reachable with a real DSA key (q is always prime), purely a guard
   * against the precompute chain silently rotting. */
  rmpint p, q, g, y, x;
  RCryptoKey * key;

  r_mpint_init_str (&p, "10007", NULL, 10);
  r_mpint_init_str (&q, "100", NULL, 10);
  r_mpint_init_str (&g, "2", NULL, 10);
  r_mpint_init_str (&y, "3", NULL, 10);
  r_mpint_init_str (&x, "5", NULL, 10);

  r_assert_cmpptr ((key = r_dsa_priv_key_new (&p, &q, &g, &y, &x)), ==, NULL);

  r_mpint_clear (&p);
  r_mpint_clear (&q);
  r_mpint_clear (&g);
  r_mpint_clear (&y);
  r_mpint_clear (&x);
}
RTEST_END;

RTEST (rdsa, priv_key_new_binary, RTEST_FAST)
{
  rmpint p, q, g, y, x, got;
  RCryptoKey * key;
  ruint8 * pb, * qb, * gb, * yb, * xb;
  rsize psize, qsize, gsize, ysize, xsize;

  init_dsa_mpints (&p, &q, &g, &y, &x);
  r_mpint_init (&got);

  pb = r_mpint_to_binary_new (&p, &psize);
  qb = r_mpint_to_binary_new (&q, &qsize);
  gb = r_mpint_to_binary_new (&g, &gsize);
  yb = r_mpint_to_binary_new (&y, &ysize);
  xb = r_mpint_to_binary_new (&x, &xsize);

  r_assert_cmpptr ((key = r_dsa_priv_key_new_binary (pb, psize, qb, qsize,
          gb, gsize, yb, ysize, xb, xsize)), !=, NULL);
  r_assert_cmpuint (r_crypto_key_get_type (key), ==, R_CRYPTO_PRIVATE_KEY);

  r_assert (r_dsa_pub_key_get_p (key, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &p), ==, 0);
  r_assert (r_dsa_priv_key_get_x (key, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &x), ==, 0);

  r_free (pb); r_free (qb); r_free (gb); r_free (yb); r_free (xb);
  r_crypto_key_unref (key);
  clear_dsa_mpints (&p, &q, &g, &y, &x);
  r_mpint_clear (&got);
}
RTEST_END;

RTEST (rdsa, getter_guards, RTEST_FAST)
{
  /* Getters must reject NULL args, wrong-algorithm keys (RSA here), and
   * — for priv_key_get_x — keys that are public-only. */
  rmpint p, q, g, y, x, n, e, got;
  RCryptoKey * pub, * priv, * rsa_key;

  init_dsa_mpints (&p, &q, &g, &y, &x);
  r_mpint_init_str (&n, dsa_p_str, NULL, 16);
  r_mpint_init_str (&e, "65537", NULL, 10);
  r_mpint_init (&got);

  r_assert_cmpptr ((pub  = r_dsa_pub_key_new_full (&p, &q, &g, &y)), !=, NULL);
  r_assert_cmpptr ((priv = r_dsa_priv_key_new (&p, &q, &g, &y, &x)), !=, NULL);
  r_assert_cmpptr ((rsa_key = r_rsa_pub_key_new (&n, &e)), !=, NULL);

  /* NULL args. */
  r_assert (!r_dsa_pub_key_get_p (NULL, &got));
  r_assert (!r_dsa_pub_key_get_p (pub, NULL));
  r_assert (!r_dsa_pub_key_get_q (NULL, &got));
  r_assert (!r_dsa_pub_key_get_g (NULL, &got));
  r_assert (!r_dsa_pub_key_get_y (NULL, &got));
  r_assert (!r_dsa_priv_key_get_x (NULL, &got));
  r_assert (!r_dsa_priv_key_get_x (priv, NULL));

  /* Wrong algorithm. */
  r_assert (!r_dsa_pub_key_get_p (rsa_key, &got));
  r_assert (!r_dsa_priv_key_get_x (rsa_key, &got));

  /* Public-only key does not expose x. */
  r_assert (!r_dsa_priv_key_get_x (pub, &got));

  r_crypto_key_unref (pub);
  r_crypto_key_unref (priv);
  r_crypto_key_unref (rsa_key);
  clear_dsa_mpints (&p, &q, &g, &y, &x);
  r_mpint_clear (&n);
  r_mpint_clear (&e);
  r_mpint_clear (&got);
}
RTEST_END;

/* The 160-bit q in our test parameters matches SHA-1's output size, so
 * a 20-byte hash maps directly to z without truncation. */
static const ruint8 dsa_hash_a[20] = {
  0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e,
  0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d
};
static const ruint8 dsa_hash_b[20] = {
  0x84, 0x98, 0x3e, 0x44, 0x1c, 0x3b, 0xd2, 0x6e, 0xba, 0xae,
  0x4a, 0xa1, 0xf9, 0x51, 0x29, 0xe5, 0xe5, 0x46, 0x70, 0xf1
};

RTEST (rdsa, sign_verify_roundtrip, RTEST_FAST)
{
  rmpint p, q, g, y, x;
  RCryptoKey * priv, * pub;
  RPrng * prng;
  ruint8 sig[64];
  rsize sigsize = sizeof (sig);

  init_dsa_mpints (&p, &q, &g, &y, &x);
  r_assert_cmpptr ((priv = r_dsa_priv_key_new (&p, &q, &g, &y, &x)), !=, NULL);
  r_assert_cmpptr ((pub  = r_dsa_pub_key_new_full (&p, &q, &g, &y)), !=, NULL);
  r_assert_cmpptr ((prng = r_rand_prng_new ()), !=, NULL);

  r_assert_cmpint (r_crypto_key_sign (priv, prng, R_MSG_DIGEST_TYPE_SHA1,
        dsa_hash_a, sizeof (dsa_hash_a), sig, &sigsize), ==, R_CRYPTO_OK);
  r_assert_cmpuint (sigsize, >, 0);
  r_assert_cmpint (r_crypto_key_verify (pub, R_MSG_DIGEST_TYPE_SHA1,
        dsa_hash_a, sizeof (dsa_hash_a), sig, sigsize), ==, R_CRYPTO_OK);

  /* Verifying with the priv key (which exposes the public half) also
   * works — algo info has verify on both pub and priv. */
  r_assert_cmpint (r_crypto_key_verify (priv, R_MSG_DIGEST_TYPE_SHA1,
        dsa_hash_a, sizeof (dsa_hash_a), sig, sigsize), ==, R_CRYPTO_OK);

  r_crypto_key_unref (priv);
  r_crypto_key_unref (pub);
  r_prng_unref (prng);
  clear_dsa_mpints (&p, &q, &g, &y, &x);
}
RTEST_END;

RTEST (rdsa, verify_rejects_tampered_hash, RTEST_FAST)
{
  /* Signature is for hash_a; verifying against hash_b must fail. */
  rmpint p, q, g, y, x;
  RCryptoKey * priv, * pub;
  RPrng * prng;
  ruint8 sig[64];
  rsize sigsize = sizeof (sig);

  init_dsa_mpints (&p, &q, &g, &y, &x);
  r_assert_cmpptr ((priv = r_dsa_priv_key_new (&p, &q, &g, &y, &x)), !=, NULL);
  r_assert_cmpptr ((pub  = r_dsa_pub_key_new_full (&p, &q, &g, &y)), !=, NULL);
  r_assert_cmpptr ((prng = r_rand_prng_new ()), !=, NULL);

  r_assert_cmpint (r_crypto_key_sign (priv, prng, R_MSG_DIGEST_TYPE_SHA1,
        dsa_hash_a, sizeof (dsa_hash_a), sig, &sigsize), ==, R_CRYPTO_OK);
  r_assert_cmpint (r_crypto_key_verify (pub, R_MSG_DIGEST_TYPE_SHA1,
        dsa_hash_b, sizeof (dsa_hash_b), sig, sigsize), ==, R_CRYPTO_VERIFY_FAILED);

  r_crypto_key_unref (priv);
  r_crypto_key_unref (pub);
  r_prng_unref (prng);
  clear_dsa_mpints (&p, &q, &g, &y, &x);
}
RTEST_END;

RTEST (rdsa, verify_rejects_malformed_signature, RTEST_FAST)
{
  /* Garbage bytes that aren't a valid Dss-Sig-Value SEQUENCE must
   * surface as VERIFY_FAILED rather than crashing the ASN.1 decoder. */
  rmpint p, q, g, y, x;
  RCryptoKey * pub;
  static const ruint8 junk[] = { 0xde, 0xad, 0xbe, 0xef };
  /* A well-formed SEQUENCE whose r is 0 — must be rejected by the
   * 0 < r < q check before any modexp work. */
  static const ruint8 r_zero[] = { 0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01 };

  init_dsa_mpints (&p, &q, &g, &y, &x);
  r_assert_cmpptr ((pub = r_dsa_pub_key_new_full (&p, &q, &g, &y)), !=, NULL);

  r_assert_cmpint (r_crypto_key_verify (pub, R_MSG_DIGEST_TYPE_SHA1,
        dsa_hash_a, sizeof (dsa_hash_a), junk, sizeof (junk)),
      ==, R_CRYPTO_VERIFY_FAILED);
  r_assert_cmpint (r_crypto_key_verify (pub, R_MSG_DIGEST_TYPE_SHA1,
        dsa_hash_a, sizeof (dsa_hash_a), r_zero, sizeof (r_zero)),
      ==, R_CRYPTO_VERIFY_FAILED);

  r_crypto_key_unref (pub);
  clear_dsa_mpints (&p, &q, &g, &y, &x);
}
RTEST_END;

/* The right tag numbers in another class or form are not the DER encoding, and
 * accepting them would give one signature several valid encodings. */
RTEST (rdsa, verify_rejects_wrong_tag_class, RTEST_FAST)
{
  static const struct { rsize off; ruint8 bits; } alt[] = {
    { 0, 0x40 }, { 0, 0x80 }, { 0, 0x20 }, { 2, 0x40 }, { 2, 0x80 }, { 2, 0x20 }
  };
  rmpint p, q, g, y, x;
  RCryptoKey * priv;
  RPrng * prng;
  ruint8 sig[128];
  rsize sigsize = sizeof (sig), i;

  init_dsa_mpints (&p, &q, &g, &y, &x);
  r_assert_cmpptr ((priv = r_dsa_priv_key_new (&p, &q, &g, &y, &x)), !=, NULL);
  r_assert_cmpptr ((prng = r_rand_prng_new ()), !=, NULL);
  r_assert_cmpint (r_crypto_key_sign (priv, prng, R_MSG_DIGEST_TYPE_SHA1,
        dsa_hash_a, sizeof (dsa_hash_a), sig, &sigsize), ==, R_CRYPTO_OK);

  for (i = 0; i < R_N_ELEMENTS (alt); i++) {
    sig[alt[i].off] ^= alt[i].bits;
    r_assert_cmpint (r_crypto_key_verify (priv, R_MSG_DIGEST_TYPE_SHA1,
          dsa_hash_a, sizeof (dsa_hash_a), sig, sigsize), ==, R_CRYPTO_VERIFY_FAILED);
    sig[alt[i].off] ^= alt[i].bits;
  }
  r_assert_cmpint (r_crypto_key_verify (priv, R_MSG_DIGEST_TYPE_SHA1,
        dsa_hash_a, sizeof (dsa_hash_a), sig, sigsize), ==, R_CRYPTO_OK);

  r_prng_unref (prng);
  r_crypto_key_unref (priv);
  clear_dsa_mpints (&p, &q, &g, &y, &x);
}
RTEST_END;

/* -s would make a second signature out of one. */
RTEST (rdsa, verify_rejects_negated_s, RTEST_FAST)
{
  rmpint p, q, g, y, x;
  RCryptoKey * priv;
  RPrng * prng;
  ruint8 sig[128];
  rsize sigsize = sizeof (sig), i;
  ruint carry = 1;

  init_dsa_mpints (&p, &q, &g, &y, &x);
  r_assert_cmpptr ((priv = r_dsa_priv_key_new (&p, &q, &g, &y, &x)), !=, NULL);
  r_assert_cmpptr ((prng = r_rand_prng_new ()), !=, NULL);
  r_assert_cmpint (r_crypto_key_sign (priv, prng, R_MSG_DIGEST_TYPE_SHA1,
        dsa_hash_a, sizeof (dsa_hash_a), sig, &sigsize), ==, R_CRYPTO_OK);

  /* SEQUENCE { INTEGER r, INTEGER s }, all with short lengths; s is what is left. */
  for (i = sigsize - 1; i >= 2 + 2 + (rsize) sig[3] + 2; i--) {
    carry += (ruint8) ~sig[i];
    sig[i] = (ruint8) carry;
    carry >>= 8;
  }
  r_assert_cmpint (r_crypto_key_verify (priv, R_MSG_DIGEST_TYPE_SHA1,
        dsa_hash_a, sizeof (dsa_hash_a), sig, sigsize), ==, R_CRYPTO_VERIFY_FAILED);

  r_prng_unref (prng);
  r_crypto_key_unref (priv);
  clear_dsa_mpints (&p, &q, &g, &y, &x);
}
RTEST_END;

/* Such keys can come from a peer, and take seconds for each signature. */
RTEST (rdsa, public_key_too_costly, RTEST_FAST)
{
  static const struct { rsize pbits, qbits; RCryptoResult expected; } cases[] = {
    { 10000, 256, R_CRYPTO_VERIFY_FAILED },
    { 10008, 256, R_CRYPTO_NOT_AVAILABLE },
    {  3072, 264, R_CRYPTO_NOT_AVAILABLE },
  };
  static const ruint8 sig[] = { 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01 };
  ruint8 buf[10008 / 8];
  RCryptoKey * key;
  rmpint p, q, g, y;
  rsize i;

  r_memset (buf, 0xff, sizeof (buf));
  r_mpint_init_str (&g, "2", NULL, 10);
  r_mpint_init_str (&y, "4", NULL, 10);
  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    r_mpint_init_binary (&p, buf, cases[i].pbits / 8);
    r_mpint_init_binary (&q, buf, cases[i].qbits / 8);
    r_assert_cmpptr ((key = r_dsa_pub_key_new_full (&p, &q, &g, &y)), !=, NULL);
    r_assert_cmpint (r_crypto_key_verify (key, R_MSG_DIGEST_TYPE_SHA1,
          dsa_hash_a, sizeof (dsa_hash_a), sig, sizeof (sig)), ==, cases[i].expected);
    r_crypto_key_unref (key);
    r_mpint_clear (&p);
    r_mpint_clear (&q);
  }
  r_mpint_clear (&g);
  r_mpint_clear (&y);
}
RTEST_END;

#ifdef R_CRYPTO_BACKEND_OPENSSL
#define R_TEST_DSA_BAD_PARAMETERS   R_CRYPTO_NOT_AVAILABLE
#else
#define R_TEST_DSA_BAD_PARAMETERS   R_CRYPTO_SIGN_FAILED
#endif

/* r is zero whatever the nonce is, as g is a multiple of q and p too. */
RTEST (rdsa, sign_gives_up_on_bad_parameters, RTEST_FAST)
{
  static const struct { const rchar * p, * q, * g; } params[] = {
    { "15009", "5003", "5003" },
    { "25015", "5003", "10006" },
  };
  RCryptoKey * key;
  RPrng * prng;
  ruint8 sig[64];
  rmpint p, q, g, y, x;
  rsize i, sigsize;

  r_assert_cmpptr ((prng = r_prng_new_crypto ()), !=, NULL);
  r_mpint_init_str (&y, "4", NULL, 10);
  r_mpint_init_str (&x, "2", NULL, 10);
  for (i = 0; i < R_N_ELEMENTS (params); i++) {
    r_mpint_init_str (&p, params[i].p, NULL, 10);
    r_mpint_init_str (&q, params[i].q, NULL, 10);
    r_mpint_init_str (&g, params[i].g, NULL, 10);
    r_assert_cmpptr ((key = r_dsa_priv_key_new (&p, &q, &g, &y, &x)), !=, NULL);
    sigsize = sizeof (sig);
    r_assert_cmpint (r_crypto_key_sign (key, prng, R_MSG_DIGEST_TYPE_SHA1,
          dsa_hash_a, sizeof (dsa_hash_a), sig, &sigsize), ==, R_TEST_DSA_BAD_PARAMETERS);
    r_crypto_key_unref (key);
    r_mpint_clear (&p);
    r_mpint_clear (&q);
    r_mpint_clear (&g);
  }
  r_mpint_clear (&y);
  r_mpint_clear (&x);
  r_prng_unref (prng);
}
RTEST_END;

RTEST (rdsa, sign_fresh_k_each_call, RTEST_FAST)
{
  /* Signing the same hash twice must yield different (r, s) pairs —
   * deterministic outputs would mean a constant k, which leaks x. */
  rmpint p, q, g, y, x;
  RCryptoKey * priv;
  RPrng * prng;
  ruint8 sig1[64], sig2[64];
  rsize sig1size = sizeof (sig1), sig2size = sizeof (sig2);

  init_dsa_mpints (&p, &q, &g, &y, &x);
  r_assert_cmpptr ((priv = r_dsa_priv_key_new (&p, &q, &g, &y, &x)), !=, NULL);
  r_assert_cmpptr ((prng = r_rand_prng_new ()), !=, NULL);

  r_assert_cmpint (r_crypto_key_sign (priv, prng, R_MSG_DIGEST_TYPE_SHA1,
        dsa_hash_a, sizeof (dsa_hash_a), sig1, &sig1size), ==, R_CRYPTO_OK);
  r_assert_cmpint (r_crypto_key_sign (priv, prng, R_MSG_DIGEST_TYPE_SHA1,
        dsa_hash_a, sizeof (dsa_hash_a), sig2, &sig2size), ==, R_CRYPTO_OK);
  r_assert (sig1size != sig2size || r_memcmp (sig1, sig2, sig1size) != 0);

  r_crypto_key_unref (priv);
  r_prng_unref (prng);
  clear_dsa_mpints (&p, &q, &g, &y, &x);
}
RTEST_END;

/* Hash msg with mdtype, build the corresponding RCryptoKey from a
 * Wycheproof DsaKey row, then call r_crypto_key_verify. Factored out
 * so the per-vector loop body stays focused on the assertion logic. */
static RCryptoResult
wp_dsa_verify_one (const WycheproofDsaKey * k, RMsgDigestType mdtype,
    const ruint8 * msg, rsize msg_len, const ruint8 * sig, rsize sig_len)
{
  RMsgDigest * md;
  RCryptoKey * pub;
  ruint8 * hash;
  rsize hash_len;
  RCryptoResult ret;

  if ((md = r_msg_digest_new (mdtype)) == NULL)
    return R_CRYPTO_ERROR;
  hash_len = r_msg_digest_size (md);
  hash = r_alloca (hash_len);
  if (!r_msg_digest_update (md, msg, msg_len) ||
      !r_msg_digest_get_data (md, hash, hash_len, NULL)) {
    r_msg_digest_free (md);
    return R_CRYPTO_HASH_FAILED;
  }
  r_msg_digest_free (md);

  if ((pub = r_dsa_pub_key_new_binary (k->p, k->p_len, k->q, k->q_len,
          k->g, k->g_len, k->y, k->y_len)) == NULL)
    return R_CRYPTO_ERROR;
  ret = r_crypto_key_verify (pub, mdtype, hash, hash_len, sig, sig_len);
  r_crypto_key_unref (pub);
  return ret;
}

/* Walk every Wycheproof DSA-2048/256 + SHA-256 verify vector. "valid"
 * entries must verify; "invalid" entries must produce a non-OK result;
 * "acceptable" entries are allowed either outcome (those flag spec-
 * legal-but-discouraged signature encodings). Vectors cover the bait
 * historically used to break DSA verifiers: leading-zero / padding /
 * length-prefix games on r and s, signatures with r or s out of range,
 * BER-vs-DER quirks, edge cases for the modexp identities, etc. */
RTEST_LOOP (rdsa, wycheproof_2048_256_sha256_verify, RTEST_SLOW,
    0, R_N_ELEMENTS (wp_dsa_2048_256_sha256_tests))
{
  const WycheproofDsaTest * t = &wp_dsa_2048_256_sha256_tests[__i];
  const WycheproofDsaKey * k = &wp_dsa_2048_256_sha256_keys[t->key_idx];
  RCryptoResult res = wp_dsa_verify_one (k, R_MSG_DIGEST_TYPE_SHA256,
      t->msg, t->msg_len, t->sig, t->sig_len);

  switch (t->expected) {
    case WYCHEPROOF_VALID:
      r_assert_cmpint (res, ==, R_CRYPTO_OK);
      break;
    case WYCHEPROOF_INVALID:
      r_assert_cmpint (res, !=, R_CRYPTO_OK);
      break;
    case WYCHEPROOF_ACCEPTABLE:
      /* Either outcome is spec-conformant. */
      break;
  }
}
RTEST_END;

/* Key and signatures with a q of 224 bits, from Wycheproof dsa_2048_224_<digest>_test.json */
static const rchar dsa_2048_224_p[] =
  "8f7935d9b9aae9bfabed887acf4951b6f32ec59e3baf3718e8eac4961f3efd3606e74351a9c4183339b809e7c2ae1c53"
  "9ba7475b85d011adb8b47987754984695cac0e8f14b3360828a22ffa27110a3d62a993453409a0fe696c4658f84bdd20"
  "819c3709a01057b195adcd00233dba5484b6291f9d648ef883448677979cec04b434a6ac2e75e9985de23db0292fc111"
  "8c9ffa9d8181e7338db792b730d7b9e349592f68099872153915ea3d6b8b4653c633458f803b32a4c2e0f27290256e4e"
  "3f8a3b0838a1c450e4e18c1a29a37ddf5ea143de4b66ff04903ed5cf1623e158d487c608e97f211cd81dca23cb6e3807"
  "65f822e342be484c05763939601cd667";
static const rchar dsa_2048_224_q[] =
  "baf696a68578f7dfdee7fa67c977c785ef32b233bae580c0bcd5695d";
static const rchar dsa_2048_224_g[] =
  "16a65c58204850704e7502a39757040d34da3a3478c154d4e4a5c02d242ee04f96e61e4bd0904abdac8f37eeb1e09f31"
  "82d23c9043cb642f88004160edf9ca09b32076a79c32a627f2473e91879ba2c4e744bd2081544cb55b802c368d1fa83e"
  "d489e94e0fa0688e32428a5c78c478c68d0527b71c9a3abb0b0be12c44689639e7d3ce74db101a65aa2b87f64c6826db"
  "3ec72f4b5599834bb4edb02f7c90e9a496d3a55d535bebfc45d4f619f63f3dedbb873925c2f224e07731296da887ec1e"
  "4748f87efb5fdeb75484316b2232dee553ddaf02112b0d1f02da30973224fe27aeda8b9d4b2922d9ba8be39ed9e103a6"
  "3c52810bc688b7e2ed4316e1ef17dbde";
static const rchar dsa_2048_224_y[] =
  "1e77f842b1ae0fcd9929d394161d41e14614ff7507a9a31f4a1f14d22e2a627a1f4e596624883f1a5b168e9425146f22"
  "d5f6ee28757414714bb994ba1129f015d6e04a717edf9b530a5d5cab94f14631e8b4cf79aeb358cc741845553841e8ac"
  "461630e804a62f43676ba6794af66899c377b869ea612a7b9fe6611aa96be52eb8b62c979117bbbcca8a7ec1e1ffab1c"
  "7dfcfc7048700d3ae3858136e897701d7c2921b5dfef1d1f897f50d96ca1b5c2edc58cada18919e35642f0807eebfa00"
  "c99a32f4d095c3188f78ed54711be0325c4b532aeccd6540a567c327225440ea15319bde06510479a1861799e25b57de"
  "cc73c036d75a0702bd373ca231349931";

static const struct {
  RMsgDigestType mdtype;
  const rchar * msg, * sig;
} dsa_2048_224_test_data[] = {
  { R_MSG_DIGEST_TYPE_SHA224, "313233343030",
    "303d021d00a545d62d6e336775fb6a9b8495721646a54bd8c6173fc0a2295a1b7b021c068259cf902e5d55eb26e7bf850a82d40fc5456b3a902679612ea4a8" }, /* sha224 2 */
  { R_MSG_DIGEST_TYPE_SHA224, "32323534363238393834",
    "303d021d00ae0bf0ce838e2edb37604efa49b6cd1d5f900c3c64e5736c673339b8021c18ef9233f76217a6ad249b1f08c59457918a60ea86e8c2a277938c89" }, /* sha224 291 */
  { R_MSG_DIGEST_TYPE_SHA256, "313233343030",
    "303d021d00a545d62d6e336775fb6a9b8495721646a54bd8c6173fc0a2295a1b7b021c3be6bae0e8763818840a9151ad8ed2b3b348e4a2c488d3fbdbbca844" }, /* sha256 2, digest wider than q */
};

RTEST_LOOP (rdsa, verify_2048_224, RTEST_FAST, 0, R_N_ELEMENTS (dsa_2048_224_test_data))
{
  const RMsgDigestType mdtype = dsa_2048_224_test_data[__i].mdtype;
  ruint8 * p, * q, * g, * y, * msg, * sig;
  rsize psize, qsize, gsize, ysize, msgsize, sigsize;
  RCryptoKey * key;

  r_assert_cmpptr ((p = r_str_hex_mem (dsa_2048_224_p, &psize)), !=, NULL);
  r_assert_cmpptr ((q = r_str_hex_mem (dsa_2048_224_q, &qsize)), !=, NULL);
  r_assert_cmpptr ((g = r_str_hex_mem (dsa_2048_224_g, &gsize)), !=, NULL);
  r_assert_cmpptr ((y = r_str_hex_mem (dsa_2048_224_y, &ysize)), !=, NULL);
  r_assert_cmpptr ((msg = r_str_hex_mem (dsa_2048_224_test_data[__i].msg, &msgsize)), !=, NULL);
  r_assert_cmpptr ((sig = r_str_hex_mem (dsa_2048_224_test_data[__i].sig, &sigsize)), !=, NULL);

  r_assert_cmpptr ((key = r_dsa_pub_key_new_binary (p, psize, q, qsize, g, gsize, y, ysize)), !=, NULL);
  r_assert_cmpint (r_dsa_verify_msg (key, mdtype, msg, msgsize, sig, sigsize), ==, R_CRYPTO_OK);
  msg[0] ^= 1;
  r_assert_cmpint (r_dsa_verify_msg (key, mdtype, msg, msgsize, sig, sigsize), ==, R_CRYPTO_VERIFY_FAILED);

  r_crypto_key_unref (key);
  r_free (p);
  r_free (q);
  r_free (g);
  r_free (y);
  r_free (msg);
  r_free (sig);
}
RTEST_END;

static const RMsgDigestType dsa_2048_224_digests[] = {
  R_MSG_DIGEST_TYPE_SHA1, R_MSG_DIGEST_TYPE_SHA224, R_MSG_DIGEST_TYPE_SHA256, R_MSG_DIGEST_TYPE_SHA512
};

RTEST_LOOP (rdsa, sign_2048_224, RTEST_FAST, 0, R_N_ELEMENTS (dsa_2048_224_digests))
{
  static const ruint8 msg[] = "q of 224 bits";
  rmpint p, q, g, y, x;
  RCryptoKey * key;
  RPrng * prng;
  ruint8 sig[72];
  rsize sigsize = sizeof (sig);

  r_mpint_init_str (&p, dsa_2048_224_p, NULL, 16);
  r_mpint_init_str (&q, dsa_2048_224_q, NULL, 16);
  r_mpint_init_str (&g, dsa_2048_224_g, NULL, 16);
  r_mpint_init_str (&x, "0123456789abcdef0123456789abcdef0123456789abcdef01234567", NULL, 16);
  r_mpint_init (&y);
  r_assert (r_mpint_expmod (&y, &g, &x, &p));

  r_assert_cmpptr ((prng = r_prng_new_crypto ()), !=, NULL);
  r_assert_cmpptr ((key = r_dsa_priv_key_new (&p, &q, &g, &y, &x)), !=, NULL);
  r_assert_cmpint (r_dsa_sign_msg (key, prng, dsa_2048_224_digests[__i], msg, sizeof (msg), sig, &sigsize), ==, R_CRYPTO_OK);
  r_assert_cmpint (r_dsa_verify_msg (key, dsa_2048_224_digests[__i], msg, sizeof (msg), sig, sigsize), ==, R_CRYPTO_OK);

  r_crypto_key_unref (key);
  r_prng_unref (prng);
  clear_dsa_mpints (&p, &q, &g, &y, &x);
}
RTEST_END;

RTEST (rdsa, sign_msg_verify_msg_roundtrip, RTEST_FAST)
{
  /* The _msg helpers hash internally and produce signatures verify-able
   * both by the matching _msg verifier and by the pre-hashed verifier
   * path. */
  static const ruint8 message[] =
      "The quick brown fox jumps over the lazy dog.";
  rmpint p, q, g, y, x;
  RCryptoKey * priv, * pub;
  RPrng * prng;
  ruint8 sig[64];
  rsize sigsize = sizeof (sig);

  init_dsa_mpints (&p, &q, &g, &y, &x);
  r_assert_cmpptr ((priv = r_dsa_priv_key_new (&p, &q, &g, &y, &x)), !=, NULL);
  r_assert_cmpptr ((pub  = r_dsa_pub_key_new_full (&p, &q, &g, &y)), !=, NULL);
  r_assert_cmpptr ((prng = r_rand_prng_new ()), !=, NULL);

  r_assert_cmpint (r_dsa_sign_msg (priv, prng, R_MSG_DIGEST_TYPE_SHA1,
        message, sizeof (message) - 1, sig, &sigsize), ==, R_CRYPTO_OK);
  r_assert_cmpuint (sigsize, >, 0);

  r_assert_cmpint (r_dsa_verify_msg (pub, R_MSG_DIGEST_TYPE_SHA1,
        message, sizeof (message) - 1, sig, sigsize), ==, R_CRYPTO_OK);

  /* Cross-check: hashing manually and using verify_msg_with_hash must
   * land on the same internal hash and so accept the same sig. */
  {
    RMsgDigest * md;
    ruint8 hash[20];
    rsize hashsize;
    r_assert_cmpptr ((md = r_msg_digest_new (R_MSG_DIGEST_TYPE_SHA1)), !=, NULL);
    hashsize = r_msg_digest_size (md);
    r_assert_cmpuint (hashsize, ==, sizeof (hash));
    r_assert (r_msg_digest_update (md, message, sizeof (message) - 1));
    r_assert (r_msg_digest_get_data (md, hash, hashsize, NULL));
    r_msg_digest_free (md);

    r_assert_cmpint (r_dsa_verify_msg_with_hash (pub, R_MSG_DIGEST_TYPE_SHA1,
          hash, hashsize, sig, sigsize), ==, R_CRYPTO_OK);
  }

  r_crypto_key_unref (priv);
  r_crypto_key_unref (pub);
  r_prng_unref (prng);
  clear_dsa_mpints (&p, &q, &g, &y, &x);
}
RTEST_END;

RTEST (rdsa, sign_msg_hash_matches_crypto_key_sign, RTEST_FAST)
{
  /* r_dsa_sign_msg_hash and r_dsa_verify_msg_with_hash are name-
   * symmetric thin shells over r_crypto_key_sign / _verify. Confirm
   * they round-trip and that tampered hashes are still rejected via
   * the shortcut. */
  rmpint p, q, g, y, x;
  RCryptoKey * priv, * pub;
  RPrng * prng;
  ruint8 sig[64];
  rsize sigsize = sizeof (sig);

  init_dsa_mpints (&p, &q, &g, &y, &x);
  r_assert_cmpptr ((priv = r_dsa_priv_key_new (&p, &q, &g, &y, &x)), !=, NULL);
  r_assert_cmpptr ((pub  = r_dsa_pub_key_new_full (&p, &q, &g, &y)), !=, NULL);
  r_assert_cmpptr ((prng = r_rand_prng_new ()), !=, NULL);

  r_assert_cmpint (r_dsa_sign_msg_hash (priv, prng, R_MSG_DIGEST_TYPE_SHA1,
        dsa_hash_a, sizeof (dsa_hash_a), sig, &sigsize), ==, R_CRYPTO_OK);
  r_assert_cmpint (r_dsa_verify_msg_with_hash (pub, R_MSG_DIGEST_TYPE_SHA1,
        dsa_hash_a, sizeof (dsa_hash_a), sig, sigsize), ==, R_CRYPTO_OK);
  r_assert_cmpint (r_dsa_verify_msg_with_hash (pub, R_MSG_DIGEST_TYPE_SHA1,
        dsa_hash_b, sizeof (dsa_hash_b), sig, sigsize),
      ==, R_CRYPTO_VERIFY_FAILED);

  r_crypto_key_unref (priv);
  r_crypto_key_unref (pub);
  r_prng_unref (prng);
  clear_dsa_mpints (&p, &q, &g, &y, &x);
}
RTEST_END;

RTEST (rdsa, sign_msg_rejects_empty, RTEST_FAST)
{
  /* msg == NULL / msgsize == 0 must be refused up front rather than
   * silently signing the empty hash. */
  rmpint p, q, g, y, x;
  RCryptoKey * priv, * pub;
  RPrng * prng;
  ruint8 sig[64];
  rsize sigsize = sizeof (sig);

  init_dsa_mpints (&p, &q, &g, &y, &x);
  r_assert_cmpptr ((priv = r_dsa_priv_key_new (&p, &q, &g, &y, &x)), !=, NULL);
  r_assert_cmpptr ((pub  = r_dsa_pub_key_new_full (&p, &q, &g, &y)), !=, NULL);
  r_assert_cmpptr ((prng = r_rand_prng_new ()), !=, NULL);

  r_assert_cmpint (r_dsa_sign_msg (priv, prng, R_MSG_DIGEST_TYPE_SHA1,
        NULL, 0, sig, &sigsize), ==, R_CRYPTO_INVAL);
  r_assert_cmpint (r_dsa_verify_msg (pub, R_MSG_DIGEST_TYPE_SHA1,
        NULL, 0, sig, sigsize), ==, R_CRYPTO_INVAL);

  r_crypto_key_unref (priv);
  r_crypto_key_unref (pub);
  r_prng_unref (prng);
  clear_dsa_mpints (&p, &q, &g, &y, &x);
}
RTEST_END;

HEAVY_RTEST (rdsa, gen_sign_verify_roundtrip, RTEST_SLOW)
{
  /* Generate a fresh DSA-1024 / N=160 keypair, sign a SHA-1-sized hash
   * with it, verify with the matching public view. Exercises the full
   * keygen pipeline (q + p + g + x + y) plus the sign / verify math
   * against parameters we didn't precompute. The 1024 / 160 size is
   * chosen to keep the probable-prime search inside an acceptable test
   * runtime; larger combinations are validated by the FIPS sample
   * keypair tests above. */
  RCryptoKey * priv, * pub;
  RPrng * prng;
  rmpint p, q, g, y;
  ruint8 sig[64];
  rsize sigsize = sizeof (sig);

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((priv = r_dsa_priv_key_new_gen (1024, 160, prng)), !=, NULL);
  r_assert_cmpuint (r_crypto_key_get_algo (priv), ==, R_CRYPTO_ALGO_DSA);
  r_assert_cmpuint (r_crypto_key_get_type (priv), ==, R_CRYPTO_PRIVATE_KEY);
  r_assert_cmpuint (r_crypto_key_get_bitsize (priv), ==, 1024);

  /* Sanity-check the generated parameter shape. */
  r_mpint_init (&p);
  r_mpint_init (&q);
  r_mpint_init (&g);
  r_mpint_init (&y);
  r_assert (r_dsa_pub_key_get_p (priv, &p));
  r_assert (r_dsa_pub_key_get_q (priv, &q));
  r_assert (r_dsa_pub_key_get_g (priv, &g));
  r_assert (r_dsa_pub_key_get_y (priv, &y));
  r_assert_cmpuint (r_mpint_bits_used (&p), ==, 1024);
  r_assert_cmpuint (r_mpint_bits_used (&q), ==, 160);
  r_assert_cmpint (r_mpint_cmp_i32 (&g, 1), >, 0);
  r_assert_cmpint (r_mpint_cmp (&g, &p), <, 0);

  /* q divides p - 1. */
  {
    rmpint pminus1, rem;
    r_mpint_init (&pminus1);
    r_mpint_init (&rem);
    r_assert (r_mpint_sub_i32 (&pminus1, &p, 1));
    r_assert (r_mpint_mod (&rem, &pminus1, &q));
    r_assert (r_mpint_iszero (&rem));
    r_mpint_clear (&pminus1);
    r_mpint_clear (&rem);
  }

  /* g has order q in (Z/pZ)*: g^q ≡ 1 mod p, and g != 1. */
  {
    rmpint t;
    r_mpint_init (&t);
    r_assert (r_mpint_expmod (&t, &g, &q, &p));
    r_assert_cmpint (r_mpint_cmp_i32 (&t, 1), ==, 0);
    r_mpint_clear (&t);
  }

  /* y = g^x mod p for the generated x. */
  {
    rmpint x, t;
    r_mpint_init (&x);
    r_mpint_init (&t);
    r_assert (r_dsa_priv_key_get_x (priv, &x));
    r_assert (r_mpint_expmod (&t, &g, &x, &p));
    r_assert_cmpint (r_mpint_cmp (&t, &y), ==, 0);
    r_mpint_clear (&x);
    r_mpint_clear (&t);
  }

  /* p and q are prime (or at least not composite per Miller-Rabin). */
  r_assert_cmpint (r_mpint_isprime (&p), !=, R_MPINT_NON_PRIME);
  r_assert_cmpint (r_mpint_isprime (&q), !=, R_MPINT_NON_PRIME);

  r_assert_cmpptr ((pub = r_dsa_pub_key_new_full (&p, &q, &g, &y)), !=, NULL);

  r_assert_cmpint (r_crypto_key_sign (priv, prng, R_MSG_DIGEST_TYPE_SHA1,
        dsa_hash_a, sizeof (dsa_hash_a), sig, &sigsize), ==, R_CRYPTO_OK);
  r_assert_cmpint (r_crypto_key_verify (pub, R_MSG_DIGEST_TYPE_SHA1,
        dsa_hash_a, sizeof (dsa_hash_a), sig, sigsize), ==, R_CRYPTO_OK);

  /* Tampered hash must still fail with the freshly-generated key. */
  r_assert_cmpint (r_crypto_key_verify (pub, R_MSG_DIGEST_TYPE_SHA1,
        dsa_hash_b, sizeof (dsa_hash_b), sig, sigsize),
      ==, R_CRYPTO_VERIFY_FAILED);

  r_crypto_key_unref (priv);
  r_crypto_key_unref (pub);
  r_prng_unref (prng);
  r_mpint_clear (&p);
  r_mpint_clear (&q);
  r_mpint_clear (&g);
  r_mpint_clear (&y);
}
RTEST_END;

RTEST (rdsa, gen_rejects_unsupported_sizes, RTEST_FAST)
{
  /* Only the four FIPS-approved (L, N) pairs are accepted. */
  r_assert_cmpptr (r_dsa_priv_key_new_gen (1024, 224, NULL), ==, NULL);
  r_assert_cmpptr (r_dsa_priv_key_new_gen (2048, 160, NULL), ==, NULL);
  r_assert_cmpptr (r_dsa_priv_key_new_gen ( 512, 160, NULL), ==, NULL);
  r_assert_cmpptr (r_dsa_priv_key_new_gen (4096, 256, NULL), ==, NULL);
}
RTEST_END;

/* What is added to 0 or to p */
static const struct {
  rboolean p;
  rint32 add;
  rboolean valid;
} r_test_dsa_ranges[] = {
  { FALSE, -2, FALSE }, { FALSE, -1, FALSE }, { FALSE, 1, FALSE }, { FALSE, 2, TRUE }, { FALSE, 3, TRUE },
  { TRUE, -3, TRUE }, { TRUE, -2, TRUE }, { TRUE, -1, FALSE }, { TRUE, 0, FALSE }, { TRUE, 1, FALSE },
  { TRUE, 2, FALSE },
};

/* Anyone can make a signature that verifies with a g or y of 1, and one in two tries with p - 1. */
RTEST_LOOP (rdsa, key_new_checks_range_of_g_and_y, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dsa_ranges))
{
  const rboolean valid = r_test_dsa_ranges[__i].valid;
  rmpint p, q, g, y, x, v;
  ruint8 pb[64], qb[20], gb[65], yb[65], xb[20];
  RCryptoKey * keys[4];
  rsize i, j;

  init_dsa_mpints (&p, &q, &g, &y, &x);
  r_mpint_init (&v);
  if (r_test_dsa_ranges[__i].p)
    r_mpint_set (&v, &p);
  r_assert (r_mpint_add_i32 (&v, &v, r_test_dsa_ranges[__i].add));

  for (i = 0; i < 2; i++) {
    const rmpint * kg = i == 0 ? &v : &g, * ky = i == 0 ? &y : &v;

    keys[0] = r_dsa_pub_key_new_full (&p, &q, kg, ky);
    keys[1] = r_dsa_priv_key_new (&p, &q, kg, ky, &x);
    keys[2] = keys[3] = NULL;
    if (!r_mpint_isneg (&v)) {
      r_assert (r_mpint_to_binary_with_size (&p, pb, sizeof (pb)));
      r_assert (r_mpint_to_binary_with_size (&q, qb, sizeof (qb)));
      r_assert (r_mpint_to_binary_with_size (kg, gb, sizeof (gb)));
      r_assert (r_mpint_to_binary_with_size (ky, yb, sizeof (yb)));
      r_assert (r_mpint_to_binary_with_size (&x, xb, sizeof (xb)));
      keys[2] = r_dsa_pub_key_new_binary (pb, sizeof (pb), qb, sizeof (qb),
          gb, sizeof (gb), yb, sizeof (yb));
      keys[3] = r_dsa_priv_key_new_binary (pb, sizeof (pb), qb, sizeof (qb),
          gb, sizeof (gb), yb, sizeof (yb), xb, sizeof (xb));
    }
    for (j = 0; j < R_N_ELEMENTS (keys); j++) {
      r_assert_cmpint (keys[j] != NULL, ==, valid);
      if (keys[j] != NULL)
        r_crypto_key_unref (keys[j]);
    }
  }

  r_mpint_clear (&v);
  clear_dsa_mpints (&p, &q, &g, &y, &x);
}
RTEST_END;

static const struct {
  rboolean p;
  rint32 add;
  rboolean valid;
} r_test_dsa_ranges_of_q[] = {
  { FALSE, -3, FALSE }, { FALSE, 1, FALSE }, { FALSE, 2, FALSE }, { FALSE, 3, TRUE }, { FALSE, 4, FALSE },
  { TRUE, -2, TRUE }, { TRUE, -1, FALSE }, { TRUE, 0, FALSE }, { TRUE, 2, FALSE },
};

RTEST_LOOP (rdsa, key_new_checks_range_of_q, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dsa_ranges_of_q))
{
  rmpint p, q, g, y, x, even;
  RCryptoKey * key;

  init_dsa_mpints (&p, &q, &g, &y, &x);
  if (r_test_dsa_ranges_of_q[__i].p)
    r_mpint_set (&q, &p);
  else
    r_mpint_zero (&q);
  r_assert (r_mpint_add_i32 (&q, &q, r_test_dsa_ranges_of_q[__i].add));

  key = r_dsa_pub_key_new_full (&p, &q, &g, &y);
  r_assert_cmpint (key != NULL, ==, r_test_dsa_ranges_of_q[__i].valid);
  if (key != NULL)
    r_crypto_key_unref (key);

  r_mpint_init (&even);
  r_assert (r_mpint_add_i32 (&even, &p, 1));
  r_assert_cmpptr (r_dsa_pub_key_new_full (&even, &q, &g, &y), ==, NULL);
  r_mpint_clear (&even);
  clear_dsa_mpints (&p, &q, &g, &y, &x);
}
RTEST_END;

/* That q is a prime isn't checked. If s has no inverse modulo q there is no signature. */
RTEST (rdsa, verify_s_without_inverse, RTEST_FAST)
{
  static const ruint8 sig[] = { 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x03 };
  static const ruint8 hash[20] = { 0x2a };
  rmpint p, q, g, y, x;
  RCryptoKey * key;

  init_dsa_mpints (&p, &q, &g, &y, &x);
  /* 160 bits, and a multiple of 3 */
  r_mpint_clear (&q);
  r_mpint_init_str (&q, "0xc000000000000000000000000000000000000003", NULL, 16);
  r_assert_cmpptr ((key = r_dsa_pub_key_new_full (&p, &q, &g, &y)), !=, NULL);
  r_assert_cmpint (r_crypto_key_verify (key, R_MSG_DIGEST_TYPE_SHA1, hash, sizeof (hash),
        sig, sizeof (sig)), ==, R_CRYPTO_VERIFY_FAILED);
  r_crypto_key_unref (key);
  clear_dsa_mpints (&p, &q, &g, &y, &x);
}
RTEST_END;

/* A key has all of its domain parameters, or takes them from elsewhere. */
RTEST (rdsa, key_new_with_some_parameters, RTEST_FAST)
{
  rmpint v[3], y, x, zero;
  RCryptoKey * key;
  rsize i, j;

  init_dsa_mpints (&v[0], &v[1], &v[2], &y, &x);
  r_mpint_init (&zero);
  for (i = 0; i < R_N_ELEMENTS (v); i++) {
    const rmpint * with[3] = { NULL, NULL, NULL }, * without[3], * with_zero[3];

    for (j = 0; j < R_N_ELEMENTS (v); j++) {
      without[j] = i == j ? NULL : &v[j];
      with_zero[j] = i == j ? &zero : &v[j];
    }
    with[i] = &v[i];
    r_assert_cmpptr (r_dsa_pub_key_new_full (with[0], with[1], with[2], &y), ==, NULL);
    r_assert_cmpptr (r_dsa_pub_key_new_full (without[0], without[1], without[2], &y), ==, NULL);
    r_assert_cmpptr (r_dsa_priv_key_new (with_zero[0], with_zero[1], with_zero[2], &y, &x), ==, NULL);
  }
  r_assert_cmpptr ((key = r_dsa_pub_key_new_full (&v[0], &v[1], &v[2], &y)), !=, NULL);
  r_crypto_key_unref (key);
  r_mpint_clear (&zero);
  clear_dsa_mpints (&v[0], &v[1], &v[2], &y, &x);
}
RTEST_END;

/* A y of zero is out of range too, but without p there is no range. */
RTEST (rdsa, key_new_y_of_zero, RTEST_FAST)
{
  rmpint p, q, g, y, x;
  RCryptoKey * key;

  init_dsa_mpints (&p, &q, &g, &y, &x);
  r_mpint_zero (&y);
  r_assert_cmpptr (r_dsa_pub_key_new_full (&p, &q, &g, &y), ==, NULL);
  r_assert_cmpptr (r_dsa_priv_key_new (&p, &q, &g, &y, &x), ==, NULL);
  r_assert_cmpptr ((key = r_dsa_pub_key_new (&y)), !=, NULL);
  r_crypto_key_unref (key);
  clear_dsa_mpints (&p, &q, &g, &y, &x);
}
RTEST_END;

/* A key has all of its values or there is no key. */
RTEST_LOOP (rdsa, key_new_out_of_memory, RTEST_FAST, 0, R_N_ELEMENTS (r_test_oom_maxes))
{
  rmpint p, q, g, y, x, got;
  RCryptoKey * priv, * pub, * noparams;
  ruint n = 0, failed;
  rboolean ret;

  init_dsa_mpints (&p, &q, &g, &y, &x);
  r_test_oom_install ();
  r_test_oom_max = r_test_oom_maxes[__i];
  do {
    r_test_oom_arm (n);
    priv = r_dsa_priv_key_new (&p, &q, &g, &y, &x);
    pub = r_dsa_pub_key_new_full (&p, &q, &g, &y);
    noparams = r_dsa_pub_key_new_full (NULL, NULL, NULL, &y);
    failed = r_test_oom_disarm ();

    if (failed == 0) {
      r_assert_cmpptr (priv, !=, NULL);
      r_assert_cmpptr (pub, !=, NULL);
      r_assert_cmpptr (noparams, !=, NULL);
    }
    if (priv != NULL) {
      r_mpint_init (&got);
      r_assert (r_dsa_priv_key_get_x (priv, &got));
      r_assert_cmpint (r_mpint_cmp (&got, &x), ==, 0);
      r_mpint_clear (&got);

      r_test_oom_arm (0);
      r_mpint_init (&got);
      ret = r_dsa_priv_key_get_x (priv, &got);
      r_test_oom_disarm ();
      r_assert (!ret || r_mpint_cmp (&got, &x) == 0);
      r_mpint_clear (&got);
      r_crypto_key_unref (priv);
    }
    if (pub != NULL) {
      r_mpint_init (&got);
      r_assert (r_dsa_pub_key_get_p (pub, &got));
      r_assert_cmpint (r_mpint_cmp (&got, &p), ==, 0);
      r_assert (r_dsa_pub_key_get_q (pub, &got));
      r_assert_cmpint (r_mpint_cmp (&got, &q), ==, 0);
      r_assert (r_dsa_pub_key_get_g (pub, &got));
      r_assert_cmpint (r_mpint_cmp (&got, &g), ==, 0);
      r_assert (r_dsa_pub_key_get_y (pub, &got));
      r_assert_cmpint (r_mpint_cmp (&got, &y), ==, 0);
      r_mpint_clear (&got);
      r_crypto_key_unref (pub);
    }
    if (noparams != NULL)
      r_crypto_key_unref (noparams);
    n += 1 + n / 16;
  } while (failed > 0);
  r_test_oom_uninstall ();
  clear_dsa_mpints (&p, &q, &g, &y, &x);
}
RTEST_END;

/* A value that isn't whole isn't given out. */
RTEST_LOOP (rdsa, getters_out_of_memory, RTEST_FAST, 0, R_N_ELEMENTS (r_test_oom_maxes))
{
  static rboolean (* const getters[]) (const RCryptoKey *, rmpint *) = {
    r_dsa_pub_key_get_p, r_dsa_pub_key_get_q, r_dsa_pub_key_get_g, r_dsa_pub_key_get_y,
    r_dsa_priv_key_get_x,
  };
  rmpint p, q, g, y, x, got;
  const rmpint * expected[] = { &p, &q, &g, &y, &x };
  RCryptoKey * key;
  rboolean ret;
  ruint n;
  rsize i;

  init_dsa_mpints (&p, &q, &g, &y, &x);
  r_assert_cmpptr ((key = r_dsa_priv_key_new (&p, &q, &g, &y, &x)), !=, NULL);

  r_test_oom_install ();
  r_test_oom_max = r_test_oom_maxes[__i];
  for (i = 0; i < R_N_ELEMENTS (getters); i++) {
    n = 0;
    do {
      r_test_oom_arm (n++);
      r_mpint_init (&got);
      ret = getters[i] (key, &got);
      r_test_oom_disarm ();
      r_assert (!ret || r_mpint_cmp (&got, expected[i]) == 0);
      r_mpint_clear (&got);
    } while (r_test_oom_failed > 0);
    r_assert (ret);
  }
  r_test_oom_uninstall ();

  r_crypto_key_unref (key);
  clear_dsa_mpints (&p, &q, &g, &y, &x);
}
RTEST_END;

RTEST_LOOP (rdsa, sign_verify_out_of_memory, RTEST_SLOW, 0, R_N_ELEMENTS (r_test_oom_maxes))
{
  rmpint p, q, g, y, x;
  RCryptoKey * key;
  RPrng * prng;
  RCryptoResult ret;
  ruint8 sig[64];
  rsize size;
  ruint n, failed;

  init_dsa_mpints (&p, &q, &g, &y, &x);
  r_assert_cmpptr ((key = r_dsa_priv_key_new (&p, &q, &g, &y, &x)), !=, NULL);
  r_assert_cmpptr ((prng = r_prng_new_crypto ()), !=, NULL);

  r_test_oom_install ();
  r_test_oom_max = r_test_oom_maxes[__i];
  n = 0;
  do {
    size = sizeof (sig);
    r_test_oom_arm (n);
    ret = r_crypto_key_sign (key, prng, R_MSG_DIGEST_TYPE_SHA1,
        dsa_hash_a, sizeof (dsa_hash_a), sig, &size);
    failed = r_test_oom_disarm ();
    if (failed == 0)
      r_assert_cmpint (ret, ==, R_CRYPTO_OK);
    if (ret == R_CRYPTO_OK)
      r_assert_cmpint (r_crypto_key_verify (key, R_MSG_DIGEST_TYPE_SHA1,
            dsa_hash_a, sizeof (dsa_hash_a), sig, size), ==, R_CRYPTO_OK);
    n += 1 + n / 16;
  } while (failed > 0);

  n = 0;
  do {
    r_test_oom_arm (n);
    ret = r_crypto_key_verify (key, R_MSG_DIGEST_TYPE_SHA1,
        dsa_hash_b, sizeof (dsa_hash_b), sig, size);
    failed = r_test_oom_disarm ();
    r_assert_cmpint (ret, !=, R_CRYPTO_OK);

    r_test_oom_arm (n);
    ret = r_crypto_key_verify (key, R_MSG_DIGEST_TYPE_SHA1,
        dsa_hash_a, sizeof (dsa_hash_a), sig, size);
    failed += r_test_oom_disarm ();
    if (failed == 0 || ret != R_CRYPTO_ERROR)
      r_assert_cmpint (ret, ==, R_CRYPTO_OK);
    n += 1 + n / 16;
  } while (failed > 0);
  r_test_oom_uninstall ();

  r_prng_unref (prng);
  r_crypto_key_unref (key);
  clear_dsa_mpints (&p, &q, &g, &y, &x);
}
RTEST_END;

#ifndef R_CRYPTO_BACKEND_OPENSSL
static const ruint r_test_dsa_gen_allocs[] = { 0, 1, 2, 5, 10, 20, 50, 100 };

/* Doesn't look for primes for ever. */
RTEST_LOOP (rdsa, gen_out_of_memory, RTEST_SLOW, 0, R_N_ELEMENTS (r_test_dsa_gen_allocs))
{
  RCryptoKey * key;
  RPrng * prng;
  ruint failed;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_test_oom_install ();
  r_test_oom_arm (r_test_dsa_gen_allocs[__i]);
  key = r_dsa_priv_key_new_gen (1024, 160, prng);
  failed = r_test_oom_disarm ();
  if (failed == 0)
    r_assert_cmpptr (key, !=, NULL);
  if (key != NULL)
    r_crypto_key_unref (key);
  r_test_oom_uninstall ();
  r_prng_unref (prng);
}
RTEST_END;
#endif
