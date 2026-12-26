#include <rlib/rcrypto.h>
#include "oomhook.h"

/* A safe prime of 512 bits, the least that OpenSSL takes. */
static const rchar dh_safe_p[] =
    "0xfeba4b77e0e12d8aefa16ec115f5744a81f3ef8981b168dc356783e055028775"
    "5184ba27e7973bf1e2f44751e6b0c6be79a9501fca217d35d723cedc3620972f";

RTEST (rdh, key_new_and_getters, RTEST_FAST)
{
  rmpint p, g, y, x, tmp;
  RCryptoKey * pub;
  RCryptoKey * priv;

  r_mpint_init_str (&p, "0x17", NULL, 16);    /* small toy values; */
  r_mpint_init_str (&g, "0x05", NULL, 16);    /* mathematical validity */
  r_mpint_init_str (&y, "0x0a", NULL, 16);    /* doesn't matter here.  */
  r_mpint_init_str (&x, "0x07", NULL, 16);
  r_mpint_init (&tmp);

  r_assert_cmpptr ((pub = r_dh_pub_key_new (NULL, &g, &y)), ==, NULL);
  r_assert_cmpptr ((pub = r_dh_pub_key_new (&p, NULL, &y)), ==, NULL);
  r_assert_cmpptr ((pub = r_dh_pub_key_new (&p, &g, NULL)), ==, NULL);

  r_assert_cmpptr ((pub = r_dh_pub_key_new (&p, &g, &y)), !=, NULL);
  r_assert_cmpuint (r_crypto_key_get_algo (pub), ==, R_CRYPTO_ALGO_DH);
  r_assert_cmpuint (r_crypto_key_get_type (pub), ==, R_CRYPTO_PUBLIC_KEY);
  r_assert (r_dh_pub_key_get_p (pub, &tmp));
  r_assert_cmpint (r_mpint_cmp (&tmp, &p), ==, 0);
  r_assert (r_dh_pub_key_get_g (pub, &tmp));
  r_assert_cmpint (r_mpint_cmp (&tmp, &g), ==, 0);
  r_assert (r_dh_pub_key_get_y (pub, &tmp));
  r_assert_cmpint (r_mpint_cmp (&tmp, &y), ==, 0);
  /* x is not exposed on a public-only key. */
  r_assert (!r_dh_priv_key_get_x (pub, &tmp));

  r_assert_cmpptr ((priv = r_dh_priv_key_new (&p, &g, &y, &x)), !=, NULL);
  r_assert_cmpuint (r_crypto_key_get_type (priv), ==, R_CRYPTO_PRIVATE_KEY);
  r_assert (r_dh_priv_key_get_x (priv, &tmp));
  r_assert_cmpint (r_mpint_cmp (&tmp, &x), ==, 0);

  r_crypto_key_unref (pub);
  r_crypto_key_unref (priv);
  r_mpint_clear (&p);
  r_mpint_clear (&g);
  r_mpint_clear (&y);
  r_mpint_clear (&x);
  r_mpint_clear (&tmp);
}
RTEST_END;

RTEST (rdh, gen_and_exchange_roundtrip, RTEST_SLOW)
{
  /* Alice and Bob each generate a private key in RFC 3526 group 14, then
   * compute the shared secret from each side; both must match. */
  rmpint p, g;
  RCryptoKey * a_priv = NULL, * a_pub = NULL;
  RCryptoKey * b_priv = NULL, * b_pub = NULL;
  RPrng * prng;
  ruint8 a_shared[256], b_shared[256];
  rsize a_size = sizeof (a_shared), b_size = sizeof (b_shared);
  rmpint tmp;

  r_assert (r_dh_named_group_get_params (R_DH_GROUP_MODP_2048, &p, &g));
  r_assert_cmpptr ((prng = r_rand_prng_new ()), !=, NULL);

  r_assert_cmpptr ((a_priv = r_dh_priv_key_new_gen (&p, &g, prng)), !=, NULL);
  r_assert_cmpptr ((b_priv = r_dh_priv_key_new_gen (&p, &g, prng)), !=, NULL);

  /* Build a public-only view of each side's key for the peer. */
  r_mpint_init (&tmp);
  r_assert (r_dh_pub_key_get_y (a_priv, &tmp));
  r_assert_cmpptr ((a_pub = r_dh_pub_key_new (&p, &g, &tmp)), !=, NULL);
  r_assert (r_dh_pub_key_get_y (b_priv, &tmp));
  r_assert_cmpptr ((b_pub = r_dh_pub_key_new (&p, &g, &tmp)), !=, NULL);
  r_mpint_clear (&tmp);

  r_assert_cmpint (r_dh_compute_shared (a_priv, b_pub, a_shared, &a_size),
      ==, R_CRYPTO_OK);
  r_assert_cmpint (r_dh_compute_shared (b_priv, a_pub, b_shared, &b_size),
      ==, R_CRYPTO_OK);
  r_assert_cmpuint (a_size, ==, 256);
  r_assert_cmpuint (b_size, ==, 256);
  r_assert_cmpmem (a_shared, ==, b_shared, 256);

  r_crypto_key_unref (a_priv);
  r_crypto_key_unref (a_pub);
  r_crypto_key_unref (b_priv);
  r_crypto_key_unref (b_pub);
  r_prng_unref (prng);
  r_mpint_clear (&p);
  r_mpint_clear (&g);
}
RTEST_END;

RTEST (rdh, compute_shared_known_answer, RTEST_SLOW)
{
  /* Fixed (x_a, x_b) pair in RFC 3526 group 14 — both directions must
   * agree, and the secret must be deterministic across runs. */
  rmpint p, g, x_a, x_b, y_a, y_b;
  RCryptoKey * a_priv, * b_priv, * a_pub, * b_pub;
  ruint8 a_shared[256], b_shared[256];
  rsize a_size = sizeof (a_shared), b_size = sizeof (b_shared);

  r_assert (r_dh_named_group_get_params (R_DH_GROUP_MODP_2048, &p, &g));
  r_mpint_init_str (&x_a,
      "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      NULL, 16);
  r_mpint_init_str (&x_b,
      "0xfedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
      NULL, 16);

  r_mpint_init (&y_a);
  r_mpint_init (&y_b);
  r_assert (r_mpint_expmod (&y_a, &g, &x_a, &p));
  r_assert (r_mpint_expmod (&y_b, &g, &x_b, &p));

  r_assert_cmpptr ((a_priv = r_dh_priv_key_new (&p, &g, &y_a, &x_a)), !=, NULL);
  r_assert_cmpptr ((b_priv = r_dh_priv_key_new (&p, &g, &y_b, &x_b)), !=, NULL);
  r_assert_cmpptr ((a_pub  = r_dh_pub_key_new  (&p, &g, &y_a)), !=, NULL);
  r_assert_cmpptr ((b_pub  = r_dh_pub_key_new  (&p, &g, &y_b)), !=, NULL);

  r_assert_cmpint (r_dh_compute_shared (a_priv, b_pub, a_shared, &a_size),
      ==, R_CRYPTO_OK);
  r_assert_cmpint (r_dh_compute_shared (b_priv, a_pub, b_shared, &b_size),
      ==, R_CRYPTO_OK);
  r_assert_cmpuint (a_size, ==, 256);
  r_assert_cmpmem (a_shared, ==, b_shared, 256);

  r_crypto_key_unref (a_priv);
  r_crypto_key_unref (b_priv);
  r_crypto_key_unref (a_pub);
  r_crypto_key_unref (b_pub);
  r_mpint_clear (&p);
  r_mpint_clear (&g);
  r_mpint_clear (&x_a);
  r_mpint_clear (&x_b);
  r_mpint_clear (&y_a);
  r_mpint_clear (&y_b);
}
RTEST_END;

RTEST (rdh, compute_shared_rejects_bad_peer, RTEST_FAST)
{
  /* y values 0, 1, p-1 (or anything outside the open interval) leak the
   * secret trivially or come from a non-conformant party — must error
   * out before the modexp. */
  rmpint p, g, x, bad_y, p_1;
  RCryptoKey * priv, * peer;
  ruint8 out[64];
  rsize outsize = sizeof (out);

  r_mpint_init_str (&p, "0x1707", NULL, 16);
  r_mpint_init_str (&g, "0x02", NULL, 16);
  r_mpint_init_str (&x, "0x05", NULL, 16);
  r_mpint_init (&bad_y);
  r_mpint_init (&p_1);

  /* Build a real private key. y here is a placeholder; the receiver
   * doesn't read its own y during the exchange. */
  {
    rmpint y;
    r_mpint_init_str (&y, "0x42", NULL, 16);
    r_assert_cmpptr ((priv = r_dh_priv_key_new (&p, &g, &y, &x)), !=, NULL);
    r_mpint_clear (&y);
  }

  /* peer.y = 0 */
  r_mpint_set_i32 (&bad_y, 0);
  r_assert_cmpptr ((peer = r_dh_pub_key_new (&p, &g, &bad_y)), !=, NULL);
  outsize = sizeof (out);
  r_assert_cmpint (r_dh_compute_shared (priv, peer, out, &outsize),
      ==, R_CRYPTO_INVAL);
  r_crypto_key_unref (peer);

  /* peer.y = 1 */
  r_mpint_set_i32 (&bad_y, 1);
  r_assert_cmpptr ((peer = r_dh_pub_key_new (&p, &g, &bad_y)), !=, NULL);
  outsize = sizeof (out);
  r_assert_cmpint (r_dh_compute_shared (priv, peer, out, &outsize),
      ==, R_CRYPTO_INVAL);
  r_crypto_key_unref (peer);

  /* peer.y = p - 1 */
  r_mpint_sub_i32 (&p_1, &p, 1);
  r_assert_cmpptr ((peer = r_dh_pub_key_new (&p, &g, &p_1)), !=, NULL);
  outsize = sizeof (out);
  r_assert_cmpint (r_dh_compute_shared (priv, peer, out, &outsize),
      ==, R_CRYPTO_INVAL);
  r_crypto_key_unref (peer);

  r_crypto_key_unref (priv);
  r_mpint_clear (&p);
  r_mpint_clear (&g);
  r_mpint_clear (&x);
  r_mpint_clear (&bad_y);
  r_mpint_clear (&p_1);
}
RTEST_END;

RTEST (rdh, compute_shared_rejects_mismatched_group, RTEST_FAST)
{
  /* If the two sides advertise different (p, g) groups the exchange is
   * meaningless; the API must refuse rather than silently compute. */
  rmpint p1, p2, g, x, y;
  RCryptoKey * priv, * peer;
  ruint8 out[64];
  rsize outsize = sizeof (out);

  r_mpint_init_str (&p1, "0x1707", NULL, 16);
  r_mpint_init_str (&p2, "0x17fb", NULL, 16);
  r_mpint_init_str (&g,  "0x02",   NULL, 16);
  r_mpint_init_str (&x,  "0x05",   NULL, 16);
  r_mpint_init_str (&y,  "0x10",   NULL, 16);

  r_assert_cmpptr ((priv = r_dh_priv_key_new (&p1, &g, &y, &x)), !=, NULL);
  r_assert_cmpptr ((peer = r_dh_pub_key_new  (&p2, &g, &y)), !=, NULL);
  r_assert_cmpint (r_dh_compute_shared (priv, peer, out, &outsize),
      ==, R_CRYPTO_WRONG_TYPE);

  r_crypto_key_unref (priv);
  r_crypto_key_unref (peer);
  r_mpint_clear (&p1);
  r_mpint_clear (&p2);
  r_mpint_clear (&g);
  r_mpint_clear (&x);
  r_mpint_clear (&y);
}
RTEST_END;

RTEST (rdh, named_group_get_params, RTEST_FAST)
{
  rmpint p, g;
  RDhNamedGroup grp;
  /* Per-group reference bit lengths from RFC 3526 and RFC 7919. */
  static const struct {
    RDhNamedGroup grp;
    ruint expected_bits;
  } cases[] = {
    { R_DH_GROUP_MODP_2048,  2048 },
    { R_DH_GROUP_MODP_3072,  3072 },
    { R_DH_GROUP_MODP_4096,  4096 },
    { R_DH_GROUP_MODP_6144,  6144 },
    { R_DH_GROUP_MODP_8192,  8192 },
    { R_DH_GROUP_FFDHE_2048, 2048 },
    { R_DH_GROUP_FFDHE_3072, 3072 },
    { R_DH_GROUP_FFDHE_4096, 4096 },
    { R_DH_GROUP_FFDHE_6144, 6144 },
    { R_DH_GROUP_FFDHE_8192, 8192 },
  };
  rsize i;

  /* Invalid sentinel / out-of-range values are refused. */
  r_assert (!r_dh_named_group_get_params (R_DH_GROUP_UNKNOWN, &p, &g));
  r_assert (!r_dh_named_group_get_params (R_DH_GROUP_COUNT, &p, &g));

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    grp = cases[i].grp;
    r_assert (r_dh_named_group_get_params (grp, &p, &g));
    r_assert_cmpuint (r_mpint_bits_used (&p), ==, cases[i].expected_bits);
    r_assert_cmpint (r_mpint_cmp_i32 (&g, 2), ==, 0);
    r_mpint_clear (&p);
    r_mpint_clear (&g);
  }
}
RTEST_END;

RTEST (rdh, gen_named_roundtrip, RTEST_SLOW)
{
  /* The convenience generator + exchange must agree both ways, exercising
   * a different group (ffdhe2048) than the MODP-based roundtrip above. */
  RCryptoKey * a_priv, * b_priv, * a_pub, * b_pub;
  RPrng * prng;
  rmpint y;
  ruint8 a_shared[256], b_shared[256];
  rsize a_size = sizeof (a_shared), b_size = sizeof (b_shared);

  r_assert_cmpptr ((prng = r_rand_prng_new ()), !=, NULL);
  r_assert_cmpptr ((a_priv = r_dh_priv_key_new_gen_named (R_DH_GROUP_FFDHE_2048, prng)),
      !=, NULL);
  r_assert_cmpptr ((b_priv = r_dh_priv_key_new_gen_named (R_DH_GROUP_FFDHE_2048, prng)),
      !=, NULL);

  /* Named groups use a short exponent. */
  r_mpint_init (&y);
  r_assert (r_dh_priv_key_get_x (a_priv, &y));
  r_assert_cmpuint (r_mpint_bits_used (&y), >=, 160);
  r_assert_cmpuint (r_mpint_bits_used (&y), <=, 256);
  r_mpint_clear (&y);

  /* Public-only view for the peer; reuse the priv key's (p, g). */
  {
    rmpint p, g;
    r_mpint_init (&p);
    r_mpint_init (&g);
    r_mpint_init (&y);
    r_assert (r_dh_pub_key_get_p (a_priv, &p));
    r_assert (r_dh_pub_key_get_g (a_priv, &g));
    r_assert (r_dh_pub_key_get_y (a_priv, &y));
    r_assert_cmpptr ((a_pub = r_dh_pub_key_new (&p, &g, &y)), !=, NULL);
    r_assert (r_dh_pub_key_get_y (b_priv, &y));
    r_assert_cmpptr ((b_pub = r_dh_pub_key_new (&p, &g, &y)), !=, NULL);
    r_mpint_clear (&p);
    r_mpint_clear (&g);
    r_mpint_clear (&y);
  }

  r_assert_cmpint (r_dh_compute_shared (a_priv, b_pub, a_shared, &a_size),
      ==, R_CRYPTO_OK);
  r_assert_cmpint (r_dh_compute_shared (b_priv, a_pub, b_shared, &b_size),
      ==, R_CRYPTO_OK);
  r_assert_cmpuint (a_size, ==, 256);
  r_assert_cmpmem (a_shared, ==, b_shared, 256);

  r_crypto_key_unref (a_priv);
  r_crypto_key_unref (b_priv);
  r_crypto_key_unref (a_pub);
  r_crypto_key_unref (b_pub);
  r_prng_unref (prng);
}
RTEST_END;

static RCryptoKey *
encode_then_decode_pub (const RCryptoKey * pub)
{
  RAsn1BinEncoder * enc;
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  ruint8 * buf;
  rsize bufsize;
  RCryptoKey * decoded = NULL;

  if ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)) == NULL)
    return NULL;
  if (r_crypto_key_to_asn1 (pub, enc) != R_CRYPTO_OK) {
    r_asn1_bin_encoder_unref (enc);
    return NULL;
  }
  buf = r_asn1_bin_encoder_get_data (enc, &bufsize);
  r_asn1_bin_encoder_unref (enc);
  if (buf == NULL)
    return NULL;

  if ((dec = r_asn1_bin_decoder_new (R_ASN1_BER, buf, bufsize)) != NULL) {
    if (r_asn1_bin_decoder_next (dec, &tlv) == R_ASN1_DECODER_OK)
      decoded = r_crypto_key_from_asn1_public_key (dec, &tlv);
    r_asn1_bin_decoder_unref (dec);
  }
  r_free (buf);
  return decoded;
}

RTEST (rdh, asn1_pub_roundtrip, RTEST_FAST)
{
  /* Build a DH public key, export to ASN.1 (SubjectPublicKeyInfo), parse
   * back through r_crypto_key_from_asn1_public_key and assert every
   * field matches the original. */
  rmpint p, g, y, got;
  RCryptoKey * orig, * decoded;

  r_mpint_init_str (&p, "0xFEDCBA9876543210FEDCBA9876543211", NULL, 16);
  r_mpint_init_str (&g, "0x02", NULL, 16);
  r_mpint_init_str (&y, "0x0123456789abcdef0123456789abcdef", NULL, 16);
  r_mpint_init (&got);

  r_assert_cmpptr ((orig = r_dh_pub_key_new (&p, &g, &y)), !=, NULL);
  r_assert_cmpptr ((decoded = encode_then_decode_pub (orig)), !=, NULL);

  r_assert_cmpuint (r_crypto_key_get_algo (decoded), ==, R_CRYPTO_ALGO_DH);
  r_assert_cmpuint (r_crypto_key_get_type (decoded), ==, R_CRYPTO_PUBLIC_KEY);
  r_assert (r_dh_pub_key_get_p (decoded, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &p), ==, 0);
  r_assert (r_dh_pub_key_get_g (decoded, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &g), ==, 0);
  r_assert (r_dh_pub_key_get_y (decoded, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &y), ==, 0);

  r_crypto_key_unref (orig);
  r_crypto_key_unref (decoded);
  r_mpint_clear (&p);
  r_mpint_clear (&g);
  r_mpint_clear (&y);
  r_mpint_clear (&got);
}
RTEST_END;

RTEST (rdh, asn1_priv_roundtrip, RTEST_FAST)
{
  /* Same shape as the pub round-trip, but via the
   * SEQUENCE { ver, p, g, x } payload that r_dh_priv_key_new_from_asn1
   * accepts. */
  rmpint p, g, y, x, got;
  RCryptoKey * orig, * decoded;
  RAsn1BinEncoder * enc;
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  ruint8 * buf;
  rsize bufsize;

  r_mpint_init_str (&p, dh_safe_p, NULL, 16);
  r_mpint_init_str (&g, "0x02", NULL, 16);
  r_mpint_init_str (&x, "0x0a0b0c0d0e0f10", NULL, 16);
  r_mpint_init (&y);
  r_assert (r_mpint_expmod (&y, &g, &x, &p));
  r_mpint_init (&got);

  r_assert_cmpptr ((orig = r_dh_priv_key_new (&p, &g, &y, &x)), !=, NULL);

  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
  r_assert_cmpuint (r_crypto_key_to_asn1 (orig, enc), ==, R_CRYPTO_OK);
  r_assert_cmpptr ((buf = r_asn1_bin_encoder_get_data (enc, &bufsize)), !=, NULL);
  r_asn1_bin_encoder_unref (enc);

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_BER, buf, bufsize)), !=, NULL);
  r_assert_cmpuint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpptr ((decoded = r_dh_priv_key_new_from_asn1 (dec, &tlv)), !=, NULL);
  r_asn1_bin_decoder_unref (dec);
  r_free (buf);

  r_assert_cmpuint (r_crypto_key_get_type (decoded), ==, R_CRYPTO_PRIVATE_KEY);
  r_assert (r_dh_pub_key_get_p (decoded, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &p), ==, 0);
  r_assert (r_dh_pub_key_get_g (decoded, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &g), ==, 0);
  r_assert (r_dh_priv_key_get_x (decoded, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &x), ==, 0);
  /* y is reconstructed from (g, x, p) on the decode side. */
  r_assert (r_dh_pub_key_get_y (decoded, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &y), ==, 0);

  r_crypto_key_unref (orig);
  r_crypto_key_unref (decoded);
  r_mpint_clear (&p);
  r_mpint_clear (&g);
  r_mpint_clear (&y);
  r_mpint_clear (&x);
  r_mpint_clear (&got);
}
RTEST_END;

/* What the algorithm parameters hold. */
typedef enum {
  DH_PKCS8_PARAMS,
  DH_PKCS8_PARAMS_LENGTH,
  DH_PKCS8_PARAMS_NO_G,
  DH_PKCS8_NULL_PARAMS,
  DH_PKCS8_NO_PARAMS,
} DhPkcs8Params;

/* PrivateKeyInfo with the given parameters. The private key is the INTEGER x
 * or, when wrapped, the { version, p, g, x } that rlib used to write. */
static ruint8 *
dh_pkcs8 (DhPkcs8Params params, rboolean wrapped, const rmpint * p,
    const rmpint * g, const rmpint * x, rsize * size)
{
  const ruint8 seq = R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE;
  RAsn1BinEncoder * enc;
  ruint8 * ret;

  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
  r_asn1_bin_encoder_begin_constructed (enc, seq, 0);
  r_asn1_bin_encoder_add_integer_i32 (enc, 0);
  r_asn1_bin_encoder_begin_constructed (enc, seq, 0);
  r_asn1_bin_encoder_add_oid_rawsz (enc, R_RSA_OID_DH_KEY_AGREEMENT);
  if (params == DH_PKCS8_NULL_PARAMS) {
    r_asn1_bin_encoder_add_null (enc);
  } else if (params != DH_PKCS8_NO_PARAMS) {
    r_asn1_bin_encoder_begin_constructed (enc, seq, 0);
    r_asn1_bin_encoder_add_integer_mpint (enc, p);
    if (params != DH_PKCS8_PARAMS_NO_G)
      r_asn1_bin_encoder_add_integer_mpint (enc, g);
    if (params == DH_PKCS8_PARAMS_LENGTH)
      r_asn1_bin_encoder_add_integer_u32 (enc, r_mpint_bits_used (x));
    r_asn1_bin_encoder_end_constructed (enc);
  }
  r_asn1_bin_encoder_end_constructed (enc);
  r_asn1_bin_encoder_begin_constructed (enc, R_ASN1_ID_OCTET_STRING, 0);
  if (wrapped) {
    r_asn1_bin_encoder_begin_constructed (enc, seq, 0);
    r_asn1_bin_encoder_add_integer_i32 (enc, 0);
    r_asn1_bin_encoder_add_integer_mpint (enc, p);
    r_asn1_bin_encoder_add_integer_mpint (enc, g);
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
dh_pkcs8_read (const ruint8 * der, rsize size)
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
dh_pkcs8_import (DhPkcs8Params params, rboolean wrapped, const rmpint * p,
    const rmpint * g, const rmpint * x)
{
  RCryptoKey * ret;
  ruint8 * der;
  rsize size;

  der = dh_pkcs8 (params, wrapped, p, g, x, &size);
  ret = dh_pkcs8_read (der, size);
  r_free (der);
  return ret;
}

/* What is added to 0 or to p */
static const struct {
  rboolean p;
  rint32 add;
  rboolean x_ok, g_ok;
} r_test_dh_ranges[] = {
  { FALSE, -2, FALSE, FALSE }, { FALSE, -1, FALSE, FALSE }, { FALSE, 0, FALSE, FALSE }, { FALSE, 1, TRUE, FALSE },
  { FALSE, 2, TRUE, TRUE }, { TRUE, -2, TRUE, TRUE }, { TRUE, -1, FALSE, FALSE }, { TRUE, 0, FALSE, FALSE },
  { TRUE, 1, FALSE, FALSE },
};

RTEST_LOOP (rdh, priv_key_new_checks_range, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dh_ranges))
{
  ruint8 buf[4][65];
  rmpint p, g, y, x, v;
  RCryptoKey * keys[2];
  rsize i, j;

  r_assert (r_dh_named_group_get_params (R_DH_GROUP_MODP_2048, &p, &g));
  r_mpint_shr (&p, &p, 2048 - 512);
  r_mpint_init_str (&y, "8", NULL, 10);
  r_mpint_init_str (&x, "3", NULL, 10);
  r_mpint_init (&v);
  if (r_test_dh_ranges[__i].p)
    r_mpint_set (&v, &p);
  r_assert (r_mpint_add_i32 (&v, &v, r_test_dh_ranges[__i].add));

  for (i = 0; i < 2; i++) {
    const rmpint * const values[] = { &p, i == 0 ? &g : &v, &y, i == 0 ? &v : &x };

    keys[0] = r_dh_priv_key_new (values[0], values[1], values[2], values[3]);
    keys[1] = NULL;
    if (!r_mpint_isneg (&v)) {
      for (j = 0; j < R_N_ELEMENTS (values); j++)
        r_assert (r_mpint_to_binary_with_size (values[j], buf[j], sizeof (buf[j])));
      keys[1] = r_dh_priv_key_new_binary (buf[0], sizeof (buf[0]), buf[1], sizeof (buf[1]),
          buf[2], sizeof (buf[2]), buf[3], sizeof (buf[3]));
    }
    for (j = 0; j < R_N_ELEMENTS (keys); j++) {
      r_assert_cmpint (keys[j] != NULL, ==, i == 0 ? r_test_dh_ranges[__i].x_ok : r_test_dh_ranges[__i].g_ok);
      if (keys[j] != NULL)
        r_crypto_key_unref (keys[j]);
    }
  }

  r_assert (r_mpint_add_i32 (&p, &p, 1));
  r_assert_cmpptr (r_dh_priv_key_new (&p, &g, &y, &x), ==, NULL);
  r_assert_cmpptr (r_dh_priv_key_new_gen (&p, &g, NULL), ==, NULL);

  r_mpint_clear (&p);
  r_mpint_clear (&g);
  r_mpint_clear (&y);
  r_mpint_clear (&x);
  r_mpint_clear (&v);
}
RTEST_END;

/* A group can come from a peer. */
RTEST (rdh, group_too_costly, RTEST_FAST)
{
  static const struct { rsize bits; RCryptoResult expected; } cases[] = {
    { 10000, R_CRYPTO_OK }, { 10008, R_CRYPTO_NOT_AVAILABLE },
  };
  ruint8 buf[10008 / 8], out[sizeof (buf)];
  RCryptoKey * priv, * peer;
  rmpint p, g, y, x;
  rsize i, outsize;

  r_memset (buf, 0xff, sizeof (buf));
  r_mpint_init_str (&g, "2", NULL, 10);
  r_mpint_init_str (&x, "3", NULL, 10);
  r_mpint_init_str (&y, "8", NULL, 10);
  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    r_mpint_init_binary (&p, buf, cases[i].bits / 8);
    r_assert_cmpptr ((priv = r_dh_priv_key_new (&p, &g, &y, &x)), !=, NULL);
    r_assert_cmpptr ((peer = r_dh_pub_key_new (&p, &g, &y)), !=, NULL);
    outsize = sizeof (out);
    r_assert_cmpint (r_dh_compute_shared (priv, peer, out, &outsize), ==, cases[i].expected);
    if (cases[i].expected != R_CRYPTO_OK)
      r_assert_cmpptr (r_dh_priv_key_new_gen (&p, &g, NULL), ==, NULL);
    r_crypto_key_unref (priv);
    r_crypto_key_unref (peer);
    r_mpint_clear (&p);
  }
  r_mpint_clear (&g);
  r_mpint_clear (&y);
  r_mpint_clear (&x);
}
RTEST_END;

RTEST (rdh, pkcs8_priv_key, RTEST_FAST)
{
  static const struct { DhPkcs8Params params; rboolean wrapped; } cases[] = {
    { DH_PKCS8_PARAMS, FALSE }, { DH_PKCS8_PARAMS_LENGTH, FALSE },
    { DH_PKCS8_PARAMS, TRUE }, { DH_PKCS8_NULL_PARAMS, TRUE },
  };
  rmpint p, g, y, x, got;
  RCryptoKey * key;
  rsize i;

  r_mpint_init_str (&p, dh_safe_p, NULL, 16);
  r_mpint_init_str (&g, "0x05", NULL, 16);
  r_mpint_init_str (&x, "0x8a0b0c0d0e0f10", NULL, 16);
  r_mpint_init (&y);
  r_mpint_init (&got);
  r_assert (r_mpint_expmod (&y, &g, &x, &p));

  /* y is not in the encoding, so it must be computed. */
  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    r_assert_cmpptr ((key = dh_pkcs8_import (cases[i].params, cases[i].wrapped,
            &p, &g, &x)), !=, NULL);
    r_assert_cmpuint (r_crypto_key_get_type (key), ==, R_CRYPTO_PRIVATE_KEY);
    r_assert (r_dh_pub_key_get_p (key, &got));
    r_assert_cmpint (r_mpint_cmp (&got, &p), ==, 0);
    r_assert (r_dh_pub_key_get_g (key, &got));
    r_assert_cmpint (r_mpint_cmp (&got, &g), ==, 0);
    r_assert (r_dh_pub_key_get_y (key, &got));
    r_assert_cmpint (r_mpint_cmp (&got, &y), ==, 0);
    r_assert (r_dh_priv_key_get_x (key, &got));
    r_assert_cmpint (r_mpint_cmp (&got, &x), ==, 0);
    r_crypto_key_unref (key);
  }

  /* The smallest and largest x (PKCS#3 section 7.1: 0 < x < p-1). */
  r_mpint_set_i32 (&x, 1);
  r_assert_cmpptr ((key = dh_pkcs8_import (DH_PKCS8_PARAMS, FALSE, &p, &g, &x)), !=, NULL);
  r_assert (r_dh_pub_key_get_y (key, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &g), ==, 0);
  r_crypto_key_unref (key);
  r_mpint_sub_i32 (&x, &p, 2);
  r_assert (r_mpint_expmod (&y, &g, &x, &p));
  r_assert_cmpptr ((key = dh_pkcs8_import (DH_PKCS8_PARAMS, FALSE, &p, &g, &x)), !=, NULL);
  r_assert (r_dh_pub_key_get_y (key, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &y), ==, 0);
  r_crypto_key_unref (key);

  r_mpint_clear (&p);
  r_mpint_clear (&g);
  r_mpint_clear (&y);
  r_mpint_clear (&x);
  r_mpint_clear (&got);
}
RTEST_END;

/* Of the { version, p, g, x } that is particular to rlib there is version 0 alone. */
RTEST (rdh, priv_key_version, RTEST_FAST)
{
  static const ruint8 versions[] = { 0, 1, 0xff /* -1 */ };
  RAsn1BinEncoder * enc;
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  RCryptoKey * key;
  rmpint p, g, x;
  ruint8 * der;
  rsize size, version, i;

  r_mpint_init_str (&p, dh_safe_p, NULL, 16);
  r_mpint_init_str (&g, "0x05", NULL, 16);
  r_mpint_init_str (&x, "0x0a0b0c0d0e0f10", NULL, 16);
  r_assert_cmpptr ((key = dh_pkcs8_import (DH_PKCS8_PARAMS, FALSE, &p, &g, &x)), !=, NULL);
  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
  r_assert_cmpint (r_crypto_key_to_asn1 (key, enc), ==, R_CRYPTO_OK);
  r_assert_cmpptr ((der = r_asn1_bin_encoder_get_data (enc, &size)), !=, NULL);
  r_asn1_bin_encoder_unref (enc);
  r_crypto_key_unref (key);

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, der, size)), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmphex (*tlv.start, ==, R_ASN1_ID_INTEGER);
  version = RPOINTER_TO_SIZE (tlv.value - der);
  r_asn1_bin_decoder_unref (dec);

  for (i = 0; i < R_N_ELEMENTS (versions); i++) {
    der[version] = versions[i];
    r_memset (&tlv, 0, sizeof (tlv));
    r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, der, size)), !=, NULL);
    r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
    key = r_dh_priv_key_new_from_asn1 (dec, &tlv);
    r_assert_cmpint (key != NULL, ==, versions[i] == 0);
    if (key != NULL)
      r_crypto_key_unref (key);
    r_asn1_bin_decoder_unref (dec);
  }

  r_free (der);
  r_mpint_clear (&p);
  r_mpint_clear (&g);
  r_mpint_clear (&x);
}
RTEST_END;

RTEST (rdh, pkcs8_priv_key_malformed, RTEST_FAST)
{
  static const rint32 no_generator[] = { -5, 0, 1 };
  rmpint p, g, x, bad;
  ruint8 * der;
  rsize size, i;
  rboolean wrapped;

  r_mpint_init_str (&p, dh_safe_p, NULL, 16);
  r_mpint_init_str (&g, "0x05", NULL, 16);
  r_mpint_init_str (&x, "0x0a0b0c0d0e0f10", NULL, 16);
  r_mpint_init (&bad);

  r_assert_cmpptr (dh_pkcs8_import (DH_PKCS8_NO_PARAMS, FALSE, &p, &g, &x), ==, NULL);
  r_assert_cmpptr (dh_pkcs8_import (DH_PKCS8_NULL_PARAMS, FALSE, &p, &g, &x), ==, NULL);
  r_assert_cmpptr (dh_pkcs8_import (DH_PKCS8_PARAMS_NO_G, FALSE, &p, &g, &x), ==, NULL);

  for (wrapped = FALSE; wrapped <= TRUE; wrapped++) {
    /* x outside [1, p-2] */
    r_mpint_set_i32 (&bad, 0);
    r_assert_cmpptr (dh_pkcs8_import (DH_PKCS8_PARAMS, wrapped, &p, &g, &bad), ==, NULL);
    r_mpint_set_i32 (&bad, -1);
    r_assert_cmpptr (dh_pkcs8_import (DH_PKCS8_PARAMS, wrapped, &p, &g, &bad), ==, NULL);
    r_mpint_sub_i32 (&bad, &p, 1);
    r_assert_cmpptr (dh_pkcs8_import (DH_PKCS8_PARAMS, wrapped, &p, &g, &bad), ==, NULL);
    r_assert_cmpptr (dh_pkcs8_import (DH_PKCS8_PARAMS, wrapped, &p, &g, &p), ==, NULL);

    /* Parameters that define no group. */
    r_assert_cmpptr (dh_pkcs8_import (DH_PKCS8_PARAMS, wrapped, &bad, &g, &x), ==, NULL);
    r_assert_cmpptr (dh_pkcs8_import (DH_PKCS8_PARAMS, wrapped, &p, &bad, &x), ==, NULL);
    r_assert_cmpptr (dh_pkcs8_import (DH_PKCS8_PARAMS, wrapped, &p, &p, &x), ==, NULL);
    r_mpint_add_i32 (&bad, &p, 5);
    r_assert_cmpptr (dh_pkcs8_import (DH_PKCS8_PARAMS, wrapped, &p, &bad, &x), ==, NULL);
    r_mpint_set_i32 (&bad, 0);
    r_assert_cmpptr (dh_pkcs8_import (DH_PKCS8_PARAMS, wrapped, &bad, &g, &x), ==, NULL);
    r_mpint_set_i32 (&bad, -5);
    r_assert_cmpptr (dh_pkcs8_import (DH_PKCS8_PARAMS, wrapped, &bad, &g, &x), ==, NULL);
    for (i = 0; i < R_N_ELEMENTS (no_generator); i++) {
      r_mpint_set_i32 (&bad, no_generator[i]);
      r_assert_cmpptr (dh_pkcs8_import (DH_PKCS8_PARAMS, wrapped, &p, &bad, &x), ==, NULL);
    }

    /* A y of 1, or of p-1, from x = (p-1)/2 */
    r_mpint_sub_i32 (&bad, &p, 1);
    r_mpint_shr (&bad, &bad, 1);
    r_mpint_set_i32 (&g, 4);
    r_assert_cmpptr (dh_pkcs8_import (DH_PKCS8_PARAMS, wrapped, &p, &g, &bad), ==, NULL);
    r_mpint_set_i32 (&g, 5);
    r_assert_cmpptr (dh_pkcs8_import (DH_PKCS8_PARAMS, wrapped, &p, &g, &bad), ==, NULL);
  }

  /* Cut short anywhere; the copy is exactly as long, so an over-read shows. */
  der = dh_pkcs8 (DH_PKCS8_PARAMS, FALSE, &p, &g, &x, &size);
  for (i = 1; i < size; i++) {
    ruint8 * cut = r_memdup (der, i);
    r_assert_cmpptr (dh_pkcs8_read (cut, i), ==, NULL);
    r_free (cut);
  }
  /* A damaged tag or length must not crash; a value byte may still parse. */
  for (i = 0; i < size; i++) {
    RCryptoKey * key;
    der[i] ^= 0xff;
    if ((key = dh_pkcs8_read (der, size)) != NULL)
      r_crypto_key_unref (key);
    der[i] ^= 0xff;
  }
  r_free (der);

  r_mpint_clear (&p);
  r_mpint_clear (&g);
  r_mpint_clear (&x);
  r_mpint_clear (&bad);
}
RTEST_END;

RTEST (rdh, compute_shared_rejects_degenerate_secret, RTEST_FAST)
{
  RCryptoKey * priv, * peer;
  rmpint p, g, x, y;
  ruint8 out[256];
  rsize outsize = sizeof (out);
  rsize i;

  /* The order of 4 is (p-1)/2, so with that x the shared secret is 1. */
  r_assert (r_dh_named_group_get_params (R_DH_GROUP_MODP_2048, &p, &g));
  r_mpint_init (&x);
  r_assert (r_mpint_shr (&x, &p, 1));
  r_mpint_init (&y);
  r_mpint_set_i32 (&y, 4);
  r_assert_cmpptr ((priv = r_dh_priv_key_new (&p, &g, &g, &x)), !=, NULL);
  r_assert_cmpptr ((peer = r_dh_pub_key_new (&p, &g, &y)), !=, NULL);

  r_memset (out, 0xaa, sizeof (out));
  r_assert_cmpint (r_dh_compute_shared (priv, peer, out, &outsize), ==, R_CRYPTO_INVAL);
  r_assert_cmpuint (outsize, ==, sizeof (out));
  /* The secret 1 must not be left in out. */
  for (i = 0; i + 1 < sizeof (out) && out[i] == 0; i++);
  r_assert (i + 1 < sizeof (out) || out[i] != 1);

  r_crypto_key_unref (priv);
  r_crypto_key_unref (peer);
  r_mpint_clear (&p);
  r_mpint_clear (&g);
  r_mpint_clear (&x);
  r_mpint_clear (&y);
}
RTEST_END;

RTEST (rdh, gen_full_width_on_named_group, RTEST_SLOW)
{
  RCryptoKey * key;
  RPrng * prng;
  rmpint p, g, x;

  r_mpint_init (&x);
  r_assert_cmpptr ((prng = r_prng_new_crypto ()), !=, NULL);
  r_assert (r_dh_named_group_get_params (R_DH_GROUP_FFDHE_2048, &p, &g));
  r_assert_cmpptr ((key = r_dh_priv_key_new_gen (&p, &g, prng)), !=, NULL);
  r_assert (r_dh_priv_key_get_x (key, &x));
  r_assert_cmpuint (r_mpint_bits_used (&x), >, 2000);
  r_crypto_key_unref (key);
  r_prng_unref (prng);
  r_mpint_clear (&x);
  r_mpint_clear (&g);
  r_mpint_clear (&p);
}
RTEST_END;

/* A 512 bit p with a q of 160 bits that divides p-1, and a g of order q. */
static const rchar dh_x942_p[] =
    "0x870aa254d9ee792f6c46b7d2e24cd8ce1f69b031f3edf196af6590fc6ab579da"
    "af4169704ff23e0ac5975ad498aaacff3300a31112765ea051f4aa6cbc9555db";
static const rchar dh_x942_g[] =
    "0x390a11a6429f715286452a2b3ee542ef9b79899021f97efc5a1ddf15221bf3c0"
    "5025268db921f2a42051392adf9e35bf910c565bdfb9a7aa4373cb916a20588a";
static const rchar dh_x942_q[] = "0x9d6ce4dba8872be3a429707e4ed57e5e5268fb25";

typedef enum {
  R_TEST_DH_X942_PGQ,         /* no more than p, g and q */
  R_TEST_DH_X942_ALL,         /* with j and validationParms */
  R_TEST_DH_X942_NO_Q,
  R_TEST_DH_X942_WRAPPED,     /* { version, p, g, x } instead of x */
} RTestDhX942Form;

/* A PrivateKeyInfo, or a SubjectPublicKeyInfo, that holds v. */
static ruint8 *
r_test_dh_x942_encode (RTestDhX942Form form, rboolean priv, const rmpint * p,
    const rmpint * g, const rmpint * q, const rmpint * v, rsize * size)
{
  static const ruint8 seed[20] = { 0x17, 0x2a };
  const ruint8 seq = R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE;
  RAsn1BinEncoder * enc;
  ruint8 * der;

  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
  r_asn1_bin_encoder_begin_constructed (enc, seq, 0);
  if (priv)
    r_asn1_bin_encoder_add_integer_i32 (enc, 0);
  r_asn1_bin_encoder_begin_constructed (enc, seq, 0);
  r_asn1_bin_encoder_add_oid_rawsz (enc, R_X9_42_OID_DH_PUBLIC_NUMBER);
  r_asn1_bin_encoder_begin_constructed (enc, seq, 0);
  r_asn1_bin_encoder_add_integer_mpint (enc, p);
  r_asn1_bin_encoder_add_integer_mpint (enc, g);
  if (form != R_TEST_DH_X942_NO_Q)
    r_asn1_bin_encoder_add_integer_mpint (enc, q);
  if (form == R_TEST_DH_X942_ALL) {
    r_asn1_bin_encoder_add_integer_i32 (enc, 42);
    r_asn1_bin_encoder_begin_constructed (enc, seq, 0);
    r_asn1_bin_encoder_add_bit_string_raw (enc, seed, sizeof (seed));
    r_asn1_bin_encoder_add_integer_i32 (enc, 91);
    r_asn1_bin_encoder_end_constructed (enc);
  }
  r_asn1_bin_encoder_end_constructed (enc);
  r_asn1_bin_encoder_end_constructed (enc);
  if (priv)
    r_asn1_bin_encoder_begin_constructed (enc, R_ASN1_ID_OCTET_STRING, 0);
  else
    r_asn1_bin_encoder_begin_bit_string (enc, 0);
  if (form == R_TEST_DH_X942_WRAPPED) {
    r_asn1_bin_encoder_begin_constructed (enc, seq, 0);
    r_asn1_bin_encoder_add_integer_i32 (enc, 0);
    r_asn1_bin_encoder_add_integer_mpint (enc, p);
    r_asn1_bin_encoder_add_integer_mpint (enc, g);
    r_asn1_bin_encoder_add_integer_mpint (enc, v);
    r_asn1_bin_encoder_end_constructed (enc);
  } else {
    r_asn1_bin_encoder_add_integer_mpint (enc, v);
  }
  if (priv)
    r_asn1_bin_encoder_end_constructed (enc);
  else
    r_asn1_bin_encoder_end_bit_string (enc);
  r_asn1_bin_encoder_end_constructed (enc);
  r_assert_cmpptr ((der = r_asn1_bin_encoder_get_data (enc, size)), !=, NULL);
  r_asn1_bin_encoder_unref (enc);
  return der;
}

/* NULL without memory for it as well. */
static RCryptoKey *
r_test_dh_x942_decode (const ruint8 * der, rsize size, rboolean priv)
{
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  RCryptoKey * ret;

  if ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, der, size)) == NULL)
    return NULL;
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  ret = priv ? r_crypto_key_from_asn1_private_key (dec, &tlv) :
    r_crypto_key_from_asn1_public_key (dec, &tlv);
  r_asn1_bin_decoder_unref (dec);
  return ret;
}

static RCryptoKey *
r_test_dh_x942_import (RTestDhX942Form form, rboolean priv, const rmpint * p,
    const rmpint * g, const rmpint * q, const rmpint * v)
{
  RCryptoKey * ret;
  ruint8 * der;
  rsize size;

  der = r_test_dh_x942_encode (form, priv, p, g, q, v, &size);
  ret = r_test_dh_x942_decode (der, size, priv);
  r_free (der);
  return ret;
}

RTEST (rdh, x942_import, RTEST_FAST)
{
  static const RTestDhX942Form forms[] = { R_TEST_DH_X942_PGQ, R_TEST_DH_X942_ALL };
  rmpint p, g, q, x, y, got;
  RCryptoKey * key;
  rsize i;
  rboolean priv;

  r_mpint_init_str (&p, dh_x942_p, NULL, 16);
  r_mpint_init_str (&g, dh_x942_g, NULL, 16);
  r_mpint_init_str (&q, dh_x942_q, NULL, 16);
  r_mpint_init_str (&x, "0x8a0b0c0d0e0f10", NULL, 16);
  r_mpint_init (&y);
  r_mpint_init (&got);
  r_assert (r_mpint_expmod (&y, &g, &x, &p));

  for (i = 0; i < R_N_ELEMENTS (forms); i++) {
    for (priv = FALSE; priv <= TRUE; priv++) {
      r_assert_cmpptr ((key = r_test_dh_x942_import (forms[i], priv, &p, &g, &q,
              priv ? &x : &y)), !=, NULL);
      r_assert_cmpuint (r_crypto_key_get_algo (key), ==, R_CRYPTO_ALGO_DH);
      r_assert (r_dh_pub_key_get_p (key, &got));
      r_assert_cmpint (r_mpint_cmp (&got, &p), ==, 0);
      r_assert (r_dh_pub_key_get_g (key, &got));
      r_assert_cmpint (r_mpint_cmp (&got, &g), ==, 0);
      r_assert (r_dh_pub_key_get_q (key, &got));
      r_assert_cmpint (r_mpint_cmp (&got, &q), ==, 0);
      r_assert (r_dh_pub_key_get_y (key, &got));
      r_assert_cmpint (r_mpint_cmp (&got, &y), ==, 0);
      r_crypto_key_unref (key);
    }
  }

  for (priv = FALSE; priv <= TRUE; priv++) {
    r_assert_cmpptr (r_test_dh_x942_import (R_TEST_DH_X942_NO_Q, priv, &p, &g, &q, &x), ==, NULL);
    r_assert_cmpptr (r_test_dh_x942_import (R_TEST_DH_X942_WRAPPED, priv, &p, &g, &q, &x), ==, NULL);
    /* A q outside [2, p-1] */
    r_assert_cmpptr (r_test_dh_x942_import (R_TEST_DH_X942_PGQ, priv, &p, &g, &p, &x), ==, NULL);
    r_mpint_set_i32 (&got, 1);
    r_assert_cmpptr (r_test_dh_x942_import (R_TEST_DH_X942_PGQ, priv, &p, &g, &got, &got), ==, NULL);
    r_mpint_set_i32 (&got, 0);
    r_assert_cmpptr (r_test_dh_x942_import (R_TEST_DH_X942_PGQ, priv, &p, &g, &got, &x), ==, NULL);
    r_mpint_set_i32 (&got, -7);
    r_assert_cmpptr (r_test_dh_x942_import (R_TEST_DH_X942_PGQ, priv, &p, &g, &got, &x), ==, NULL);
  }

  /* The largest x, and those outside [1, q-1] */
  r_mpint_sub_i32 (&got, &q, 1);
  r_assert_cmpptr ((key = r_test_dh_x942_import (R_TEST_DH_X942_PGQ, TRUE, &p, &g, &q, &got)), !=, NULL);
  r_crypto_key_unref (key);
  r_assert_cmpptr (r_test_dh_x942_import (R_TEST_DH_X942_PGQ, TRUE, &p, &g, &q, &q), ==, NULL);
  r_mpint_add_i32 (&got, &q, 1);
  r_assert_cmpptr (r_test_dh_x942_import (R_TEST_DH_X942_PGQ, TRUE, &p, &g, &q, &got), ==, NULL);
  r_mpint_set_i32 (&got, 0);
  r_assert_cmpptr (r_test_dh_x942_import (R_TEST_DH_X942_PGQ, TRUE, &p, &g, &q, &got), ==, NULL);
  r_mpint_set_i32 (&got, -1);
  r_assert_cmpptr (r_test_dh_x942_import (R_TEST_DH_X942_PGQ, TRUE, &p, &g, &q, &got), ==, NULL);

  r_mpint_clear (&p);
  r_mpint_clear (&g);
  r_mpint_clear (&q);
  r_mpint_clear (&x);
  r_mpint_clear (&y);
  r_mpint_clear (&got);
}
RTEST_END;

/* rlib's own form of a private key takes q along. */
RTEST (rdh, x942_asn1_priv_roundtrip, RTEST_FAST)
{
  rmpint p, g, q, x, got;
  RCryptoKey * key, * again;
  RAsn1BinEncoder * enc;
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  ruint8 * der;
  rsize size;

  r_mpint_init_str (&p, dh_x942_p, NULL, 16);
  r_mpint_init_str (&g, dh_x942_g, NULL, 16);
  r_mpint_init_str (&q, dh_x942_q, NULL, 16);
  r_mpint_init_str (&x, "0x8a0b0c0d0e0f10", NULL, 16);
  r_mpint_init (&got);
  r_assert_cmpptr ((key = r_test_dh_x942_import (R_TEST_DH_X942_PGQ, TRUE, &p, &g, &q, &x)), !=, NULL);

  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
  r_assert_cmpint (r_crypto_key_to_asn1 (key, enc), ==, R_CRYPTO_OK);
  r_assert_cmpptr ((der = r_asn1_bin_encoder_get_data (enc, &size)), !=, NULL);
  r_asn1_bin_encoder_unref (enc);

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, der, size)), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpptr ((again = r_dh_priv_key_new_from_asn1 (dec, &tlv)), !=, NULL);
  r_asn1_bin_decoder_unref (dec);
  r_assert (r_dh_pub_key_get_q (again, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &q), ==, 0);
  r_assert (r_dh_priv_key_get_x (again, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &x), ==, 0);
  r_crypto_key_unref (again);

  /* q is last, and its first byte is the sign. */
  der[size - 21] = 0xff;
  r_memset (&tlv, 0, sizeof (tlv));
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, der, size)), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpptr (r_dh_priv_key_new_from_asn1 (dec, &tlv), ==, NULL);
  r_asn1_bin_decoder_unref (dec);

  r_free (der);
  r_crypto_key_unref (key);
  r_mpint_clear (&p);
  r_mpint_clear (&g);
  r_mpint_clear (&q);
  r_mpint_clear (&x);
  r_mpint_clear (&got);
}
RTEST_END;

RTEST (rdh, x942_peer_outside_of_subgroup, RTEST_FAST)
{
  rmpint p, g, q, x, y, y_out, tmp;
  RCryptoKey * key, * plain, * peer;
  ruint8 out[64], out2[64];
  rsize size;

  r_mpint_init_str (&p, dh_x942_p, NULL, 16);
  r_mpint_init_str (&g, dh_x942_g, NULL, 16);
  r_mpint_init_str (&q, dh_x942_q, NULL, 16);
  r_mpint_init_str (&x, "0x8a0b0c0d0e0f10", NULL, 16);
  r_mpint_init (&y);
  r_mpint_init (&y_out);
  r_mpint_init (&tmp);
  r_assert (r_mpint_expmod (&y, &g, &x, &p));
  /* -y has the order 2q. */
  r_mpint_sub (&y_out, &p, &y);

  r_assert_cmpptr ((key = r_test_dh_x942_import (R_TEST_DH_X942_PGQ, TRUE, &p, &g, &q, &x)), !=, NULL);
  r_assert_cmpptr ((plain = r_dh_priv_key_new (&p, &g, &y, &x)), !=, NULL);
  r_assert (!r_dh_pub_key_get_q (plain, &tmp));
  r_assert (!r_dh_pub_key_get_q (NULL, &tmp));
  r_assert (!r_dh_pub_key_get_q (key, NULL));

  /* It is the private key's q that counts, the peer's may be missing. */
  r_assert_cmpptr ((peer = r_dh_pub_key_new (&p, &g, &y)), !=, NULL);
  size = sizeof (out);
  r_assert_cmpint (r_dh_compute_shared (key, peer, out, &size), ==, R_CRYPTO_OK);
  size = sizeof (out2);
  r_assert_cmpint (r_dh_compute_shared (plain, peer, out2, &size), ==, R_CRYPTO_OK);
  r_assert_cmpmem (out, ==, out2, sizeof (out));
  r_crypto_key_unref (peer);

  r_assert_cmpptr ((peer = r_dh_pub_key_new (&p, &g, &y_out)), !=, NULL);
  size = sizeof (out);
  r_assert_cmpint (r_dh_compute_shared (key, peer, out, &size), ==, R_CRYPTO_INVAL);
  r_assert_cmpint (r_dh_compute_shared (plain, peer, out, &size), ==, R_CRYPTO_OK);
  r_crypto_key_unref (peer);
  r_assert_cmpptr ((peer = r_test_dh_x942_import (R_TEST_DH_X942_PGQ, FALSE, &p, &g, &q, &y_out)), !=, NULL);
  size = sizeof (out);
  r_assert_cmpint (r_dh_compute_shared (key, peer, out, &size), ==, R_CRYPTO_INVAL);
  r_crypto_key_unref (peer);

  /* Another q is another group. */
  r_mpint_sub_i32 (&tmp, &q, 2);
  r_assert_cmpptr ((peer = r_test_dh_x942_import (R_TEST_DH_X942_PGQ, FALSE, &p, &g, &tmp, &y)), !=, NULL);
  size = sizeof (out);
  r_assert_cmpint (r_dh_compute_shared (key, peer, out, &size), ==, R_CRYPTO_WRONG_TYPE);
  r_crypto_key_unref (peer);

  r_crypto_key_unref (key);
  r_crypto_key_unref (plain);
  r_mpint_clear (&p);
  r_mpint_clear (&g);
  r_mpint_clear (&q);
  r_mpint_clear (&x);
  r_mpint_clear (&y);
  r_mpint_clear (&y_out);
  r_mpint_clear (&tmp);
}
RTEST_END;

/* A key has all of its values, and q above all, or there is no key. */
RTEST_LOOP (rdh, key_new_out_of_memory, RTEST_SLOW, 0, R_N_ELEMENTS (r_test_oom_maxes))
{
  rmpint p, g, q, x, y, got;
  RCryptoKey * priv, * pub;
  ruint8 * privder, * pubder;
  rsize privsize, pubsize;
  ruint n = 0, failed;
  rboolean ok;

  r_mpint_init_str (&p, dh_x942_p, NULL, 16);
  r_mpint_init_str (&g, dh_x942_g, NULL, 16);
  r_mpint_init_str (&q, dh_x942_q, NULL, 16);
  r_mpint_init_str (&x, "0x8a0b0c0d0e0f10", NULL, 16);
  r_mpint_init (&y);
  r_assert (r_mpint_expmod (&y, &g, &x, &p));
  privder = r_test_dh_x942_encode (R_TEST_DH_X942_PGQ, TRUE, &p, &g, &q, &x, &privsize);
  pubder = r_test_dh_x942_encode (R_TEST_DH_X942_PGQ, FALSE, &p, &g, &q, &y, &pubsize);

  r_test_oom_install ();
  r_test_oom_max = r_test_oom_maxes[__i];
  do {
    r_test_oom_arm (n);
    pub = r_test_dh_x942_decode (pubder, pubsize, FALSE);
    priv = r_test_dh_x942_decode (privder, privsize, TRUE);
    failed = r_test_oom_disarm ();

    if (failed == 0) {
      r_assert_cmpptr (pub, !=, NULL);
      r_assert_cmpptr (priv, !=, NULL);
    }
    r_mpint_init (&got);
    if (pub != NULL) {
      r_assert (r_dh_pub_key_get_p (pub, &got));
      r_assert_cmpint (r_mpint_cmp (&got, &p), ==, 0);
      r_assert (r_dh_pub_key_get_g (pub, &got));
      r_assert_cmpint (r_mpint_cmp (&got, &g), ==, 0);
      r_assert (r_dh_pub_key_get_q (pub, &got));
      r_assert_cmpint (r_mpint_cmp (&got, &q), ==, 0);
      r_assert (r_dh_pub_key_get_y (pub, &got));
      r_assert_cmpint (r_mpint_cmp (&got, &y), ==, 0);
      r_crypto_key_unref (pub);
    }
    if (priv != NULL) {
      r_assert (r_dh_pub_key_get_q (priv, &got));
      r_assert_cmpint (r_mpint_cmp (&got, &q), ==, 0);
      r_assert (r_dh_pub_key_get_y (priv, &got));
      r_assert_cmpint (r_mpint_cmp (&got, &y), ==, 0);
      r_assert (r_dh_priv_key_get_x (priv, &got));
      r_assert_cmpint (r_mpint_cmp (&got, &x), ==, 0);
      r_crypto_key_unref (priv);
    }
    r_mpint_clear (&got);
    n += 1 + n / 16;
  } while (failed > 0);

  r_free (privder);
  r_free (pubder);
  r_mpint_clear (&y);
  r_mpint_clear (&x);
  r_mpint_clear (&q);
  r_mpint_clear (&g);
  r_mpint_clear (&p);

  r_test_oom_arm (0);
  ok = r_dh_named_group_get_params (R_DH_GROUP_MODP_2048, &p, &g);
  r_test_oom_disarm ();
  r_assert (!ok);
  r_test_oom_uninstall ();
}
RTEST_END;

/* A peer that gives the secret away isn't let through for lack of memory. */
RTEST_LOOP (rdh, compute_shared_out_of_memory, RTEST_SLOW, 0, R_N_ELEMENTS (r_test_oom_maxes))
{
  rmpint p, g, x, y, p_1;
  RCryptoKey * priv, * peer, * bad;
  RCryptoResult ret;
  ruint8 secret[64], out[64];
  rsize secretsize = sizeof (secret), size;
  ruint n = 0, failed;

  r_mpint_init_str (&p, dh_x942_p, NULL, 16);
  r_mpint_init_str (&g, dh_x942_g, NULL, 16);
  r_mpint_init_str (&x, "0x8a0b0c0d0e0f10", NULL, 16);
  r_mpint_init (&y);
  r_mpint_init (&p_1);
  r_assert (r_mpint_expmod (&y, &g, &x, &p));
  r_assert (r_mpint_sub_i32 (&p_1, &p, 1));
  r_assert_cmpptr ((priv = r_dh_priv_key_new (&p, &g, &y, &x)), !=, NULL);
  r_assert_cmpptr ((peer = r_dh_pub_key_new (&p, &g, &y)), !=, NULL);
  r_assert_cmpptr ((bad = r_dh_pub_key_new (&p, &g, &p_1)), !=, NULL);
  r_assert_cmpint (r_dh_compute_shared (priv, peer, secret, &secretsize), ==, R_CRYPTO_OK);

  r_test_oom_install ();
  r_test_oom_max = r_test_oom_maxes[__i];
  do {
    size = sizeof (out);
    r_test_oom_arm (n);
    ret = r_dh_compute_shared (priv, bad, out, &size);
    failed = r_test_oom_disarm ();
    r_assert_cmpint (ret, !=, R_CRYPTO_OK);

    size = sizeof (out);
    r_test_oom_arm (n);
    ret = r_dh_compute_shared (priv, peer, out, &size);
    failed += r_test_oom_disarm ();
    if (failed == 0)
      r_assert_cmpint (ret, ==, R_CRYPTO_OK);
    if (ret == R_CRYPTO_OK)
      r_assert_cmpmemsize (out, size, ==, secret, secretsize);
    n += 1 + n / 16;
  } while (failed > 0);
  r_test_oom_uninstall ();

  r_crypto_key_unref (bad);
  r_crypto_key_unref (peer);
  r_crypto_key_unref (priv);
  r_mpint_clear (&p_1);
  r_mpint_clear (&y);
  r_mpint_clear (&x);
  r_mpint_clear (&g);
  r_mpint_clear (&p);
}
RTEST_END;

/* A value that isn't whole isn't given out. */
RTEST_LOOP (rdh, getters_out_of_memory, RTEST_FAST, 0, R_N_ELEMENTS (r_test_oom_maxes))
{
  static rboolean (* const getters[]) (const RCryptoKey *, rmpint *) = {
    r_dh_pub_key_get_p, r_dh_pub_key_get_g, r_dh_pub_key_get_q, r_dh_pub_key_get_y,
    r_dh_priv_key_get_x,
  };
  rmpint p, g, q, y, x, got;
  const rmpint * expected[] = { &p, &g, &q, &y, &x };
  RCryptoKey * key;
  rboolean ret;
  ruint n;
  rsize i;

  r_mpint_init_str (&p, dh_x942_p, NULL, 16);
  r_mpint_init_str (&g, dh_x942_g, NULL, 16);
  r_mpint_init_str (&q, dh_x942_q, NULL, 16);
  r_mpint_init_str (&x, "0x8a0b0c0d0e0f10", NULL, 16);
  r_mpint_init (&y);
  r_assert (r_mpint_expmod (&y, &g, &x, &p));
  r_assert_cmpptr ((key = r_test_dh_x942_import (R_TEST_DH_X942_PGQ, TRUE, &p, &g, &q, &x)), !=, NULL);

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
  r_mpint_clear (&y);
  r_mpint_clear (&x);
  r_mpint_clear (&q);
  r_mpint_clear (&g);
  r_mpint_clear (&p);
}
RTEST_END;

/* A peer isn't taken for one outside of the subgroup. */
RTEST_LOOP (rdh, x942_compute_shared_out_of_memory, RTEST_SLOW, 0, R_N_ELEMENTS (r_test_oom_maxes))
{
  rmpint p, g, q, x, y;
  RCryptoKey * priv, * pub;
  RCryptoResult ret;
  ruint8 expected[64], out[64];
  rsize expected_size = sizeof (expected), size;
  ruint n = 0, failed;

  r_mpint_init_str (&p, dh_x942_p, NULL, 16);
  r_mpint_init_str (&g, dh_x942_g, NULL, 16);
  r_mpint_init_str (&q, dh_x942_q, NULL, 16);
  r_mpint_init_str (&x, "0x8a0b0c0d0e0f10", NULL, 16);
  r_mpint_init (&y);
  r_assert (r_mpint_expmod (&y, &g, &x, &p));
  r_assert_cmpptr ((priv = r_test_dh_x942_import (R_TEST_DH_X942_PGQ, TRUE, &p, &g, &q, &x)), !=, NULL);
  r_assert_cmpptr ((pub = r_test_dh_x942_import (R_TEST_DH_X942_PGQ, FALSE, &p, &g, &q, &y)), !=, NULL);
  r_assert_cmpint (r_dh_compute_shared (priv, pub, expected, &expected_size), ==, R_CRYPTO_OK);

  r_test_oom_install ();
  r_test_oom_max = r_test_oom_maxes[__i];
  do {
    size = sizeof (out);
    r_test_oom_arm (n);
    ret = r_dh_compute_shared (priv, pub, out, &size);
    failed = r_test_oom_disarm ();
    if (failed == 0 || ret != R_CRYPTO_ERROR) {
      r_assert_cmpint (ret, ==, R_CRYPTO_OK);
      r_assert_cmpmemsize (out, size, ==, expected, expected_size);
    }
    n += 1 + n / 16;
  } while (failed > 0);
  r_test_oom_uninstall ();

  r_crypto_key_unref (priv);
  r_crypto_key_unref (pub);
  r_mpint_clear (&y);
  r_mpint_clear (&x);
  r_mpint_clear (&q);
  r_mpint_clear (&g);
  r_mpint_clear (&p);
}
RTEST_END;

/* Doesn't draw exponents for ever. */
RTEST (rdh, gen_out_of_memory, RTEST_SLOW)
{
  RCryptoKey * key;
  RPrng * prng;
  rmpint p, g, y;
  ruint n = 0, failed;

  r_mpint_init_str (&p, dh_safe_p, NULL, 16);
  r_mpint_init (&g);
  r_mpint_set_i32 (&g, 2);
  r_assert_cmpptr ((prng = r_prng_new_crypto ()), !=, NULL);

  r_test_oom_install ();
  do {
    r_test_oom_arm (n);
    key = r_dh_priv_key_new_gen (&p, &g, prng);
    failed = r_test_oom_disarm ();
    if (failed == 0)
      r_assert_cmpptr (key, !=, NULL);
    if (key != NULL) {
      r_mpint_init (&y);
      r_assert (r_dh_pub_key_get_y (key, &y));
      r_assert_cmpint (r_mpint_cmp_i32 (&y, 1), >, 0);
      r_mpint_clear (&y);
      r_crypto_key_unref (key);
    }
    n += 1 + n / 16;
  } while (failed > 0);
  r_test_oom_uninstall ();

  r_prng_unref (prng);
  r_mpint_clear (&g);
  r_mpint_clear (&p);
}
RTEST_END;
