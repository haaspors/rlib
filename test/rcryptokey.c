#include <rlib/rcrypto.h>

RTEST (rcryptokey, import_ssh_public_key, RTEST_FAST)
{
  RCryptoKey * key;
  rmpint res, ex;
  static const rchar ssh_pk[] = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDJlkED"
    "b6yg76tKpi4TuTxPnsMI5Wz8q/cNBovF4qiV41Ztu+iQ+OsfZSR8SOpOhzxFy1+gPG+dcMcI"
    "wt9PBH/4PoZkWqXg5+2bnc70/CrMy6JXr2t8QPvZhzLjyB1vcsFWjJ1+HzdyW99S7oBIKN01"
    "mdUY8Qy9kfRfTFJGqmBJWw== test@rlib";
  static const ruint8 pk_m[] = {
    0xc9, 0x96, 0x41, 0x03, 0x6f, 0xac, 0xa0, 0xef, 0xab, 0x4a, 0xa6, 0x2e, 0x13, 0xb9, 0x3c, 0x4f,
    0x9e, 0xc3, 0x08, 0xe5, 0x6c, 0xfc, 0xab, 0xf7, 0x0d, 0x06, 0x8b, 0xc5, 0xe2, 0xa8, 0x95, 0xe3,
    0x56, 0x6d, 0xbb, 0xe8, 0x90, 0xf8, 0xeb, 0x1f, 0x65, 0x24, 0x7c, 0x48, 0xea, 0x4e, 0x87, 0x3c,
    0x45, 0xcb, 0x5f, 0xa0, 0x3c, 0x6f, 0x9d, 0x70, 0xc7, 0x08, 0xc2, 0xdf, 0x4f, 0x04, 0x7f, 0xf8,
    0x3e, 0x86, 0x64, 0x5a, 0xa5, 0xe0, 0xe7, 0xed, 0x9b, 0x9d, 0xce, 0xf4, 0xfc, 0x2a, 0xcc, 0xcb,
    0xa2, 0x57, 0xaf, 0x6b, 0x7c, 0x40, 0xfb, 0xd9, 0x87, 0x32, 0xe3, 0xc8, 0x1d, 0x6f, 0x72, 0xc1,
    0x56, 0x8c, 0x9d, 0x7e, 0x1f, 0x37, 0x72, 0x5b, 0xdf, 0x52, 0xee, 0x80, 0x48, 0x28, 0xdd, 0x35,
    0x99, 0xd5, 0x18, 0xf1, 0x0c, 0xbd, 0x91, 0xf4, 0x5f, 0x4c, 0x52, 0x46, 0xaa, 0x60, 0x49, 0x5b };

  r_assert_cmpptr ((key = r_crypto_key_import_ssh_public_key (ssh_pk, sizeof (ssh_pk))), !=, NULL);
  r_assert_cmpuint (r_crypto_key_get_type (key), ==, R_CRYPTO_PUBLIC_KEY);
  r_assert_cmpuint (r_crypto_key_get_algo (key), ==, R_CRYPTO_ALGO_RSA);
  r_assert_cmpuint (r_crypto_key_get_bitsize (key), ==, sizeof (pk_m) * 8);

  r_mpint_init (&res);
  r_mpint_init_binary (&ex, pk_m, sizeof (pk_m));
  r_assert (r_rsa_pub_key_get_n (key, &res));
  r_assert_cmpmem (res.data, ==, ex.data, sizeof (rmpint_digit) * r_mpint_digits_used (&res));
  r_assert_cmpint (r_mpint_cmp (&res, &ex), ==, 0);

  r_mpint_set_u32 (&ex, 0x010001);
  r_assert (r_rsa_pub_key_get_e(key, &res));
  r_assert_cmpint (r_mpint_cmp (&res, &ex), ==, 0);

  r_mpint_clear (&res);
  r_mpint_clear (&ex);

  r_crypto_key_unref (key);
}
RTEST_END;

RTEST (rcryptokey, import_ssh_public_key_invalid, RTEST_FAST)
{
  static const rchar ssh_pk[] = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDJlkED";
  r_assert_cmpptr (r_crypto_key_import_ssh_public_key (NULL, 1),      ==, NULL);
  r_assert_cmpptr (r_crypto_key_import_ssh_public_key ("ssh-rsa", 1), ==, NULL);
  r_assert_cmpptr (r_crypto_key_import_ssh_public_key ("ssh-rsa", 0), ==, NULL);
  r_assert_cmpptr (r_crypto_key_import_ssh_public_key (ssh_pk, sizeof (ssh_pk)), ==, NULL);
  r_assert_cmpptr (r_crypto_key_import_ssh_public_key ("ssh-rsa AAAABw==", 0), ==, NULL);
  r_assert_cmpptr (r_crypto_key_import_ssh_public_key ("ssh-rsa ", 0), ==, NULL);
  r_assert_cmpptr (r_crypto_key_import_ssh_public_key ("ssh-rsa  \n ", 0), ==, NULL);
}
RTEST_END;

static const rchar * const r_test_ssh_comments[] = {
  "", "\n", " me", " me\n", " me@host", "\tme and you", " \r\n", "\r\nme", "\nssh-rsa AAAAB3NzaC1yc2EAAAADAQAB",
};

/* The words after a key aren't part of it, also when a cut key would be whole with them. */
RTEST_LOOP (rcryptokey, import_ssh_public_key_comment, RTEST_FAST, 0, R_N_ELEMENTS (r_test_ssh_comments))
{
  static const struct { const rchar * before, * end; rboolean valid; } keys[] = {
    { "ssh-rsa ", "Ww==", TRUE },
    { "ssh-rsa ", "Ww", TRUE },
    { "ssh-rsa  \t ", "Ww==", TRUE },
    { "ssh-rsa\t", "Ww==", TRUE },
    { "\n ssh-rsa ", "Ww==", TRUE },
    { "ssh-rsa ", "", FALSE },
    { "ssh-rsa ", "WwAA", FALSE },
    { "ssh-rsa\n", "Ww==", FALSE },
    { "ssh-dss ", "Ww==", FALSE },
    { "ssh-ed25519 ", "Ww==", FALSE },
    { "ssh-rs ", "Ww==", FALSE },
    { "", "Ww==", FALSE },
  };
  static const rchar b64[] = "AAAAB3NzaC1yc2EAAAADAQABAAAAgQDJlkED"
    "b6yg76tKpi4TuTxPnsMI5Wz8q/cNBovF4qiV41Ztu+iQ+OsfZSR8SOpOhzxFy1+gPG+dcMcI"
    "wt9PBH/4PoZkWqXg5+2bnc70/CrMy6JXr2t8QPvZhzLjyB1vcsFWjJ1+HzdyW99S7oBIKN01"
    "mdUY8Qy9kfRfTFJGqmBJ";
  RCryptoKey * key;
  rchar * line;
  rmpint n;
  rsize i, j;

  for (i = 0; i < R_N_ELEMENTS (keys); i++) {
    r_assert_cmpptr ((line = r_strprintf ("%s%s%s%s", keys[i].before, b64, keys[i].end,
            r_test_ssh_comments[__i])), !=, NULL);
    /* without a size, with it, and with a size that counts the end of the string */
    for (j = 0; j < 3; j++) {
      key = r_crypto_key_import_ssh_public_key (line, j == 0 ? 0 : r_strlen (line) + j - 1);
      r_assert_cmpint (key != NULL, ==, keys[i].valid);
      if (key != NULL) {
        r_mpint_init (&n);
        r_assert (r_rsa_pub_key_get_n (key, &n));
        r_assert_cmpuint (r_mpint_get_digit (&n, 0) & 0xff, ==, 0x5b);
        r_assert_cmpuint (r_mpint_bits_used (&n), ==, 1024);
        r_mpint_clear (&n);
        r_crypto_key_unref (key);
      }
    }
    r_free (line);
  }
}
RTEST_END;

static const struct {
  const rchar * algo;
  rsize n;
  struct { rsize size; ruint8 data[8]; } v[4];
  rboolean valid;
} r_test_ssh_values[] = {
  { "ssh-rsa", 2, { { 1, { 3 } }, { 5, { 0, 0xc5, 1, 3, 5 } } }, TRUE },
  { "ssh-rsa", 2, { { 3, { 0, 0, 3 } }, { 7, { 0, 0, 0, 0xc5, 1, 3, 5 } } }, TRUE },
  { "ssh-rsa", 2, { { 1, { 3 } }, { 4, { 0xc5, 1, 3, 5 } } }, FALSE },        /* n is below zero */
  { "ssh-rsa", 2, { { 1, { 0x83 } }, { 5, { 0, 0xc5, 1, 3, 5 } } }, FALSE },
  { "ssh-rsa", 2, { { 0, { 0 } }, { 5, { 0, 0xc5, 1, 3, 5 } } }, FALSE },
  { "ssh-rsa", 3, { { 1, { 3 } }, { 5, { 0, 0xc5, 1, 3, 5 } }, { 1, { 1 } } }, FALSE },
  { "ssh-dss", 4, { { 1, { 23 } }, { 1, { 11 } }, { 1, { 4 } }, { 1, { 18 } } }, TRUE },
  { "ssh-dss", 4, { { 1, { 23 } }, { 1, { 11 } }, { 1, { 4 } }, { 1, { 0x92 } } }, FALSE },
  { "ssh-dss", 3, { { 1, { 23 } }, { 1, { 11 } }, { 1, { 4 } } }, FALSE },
  { "ssh-dss", 4, { { 1, { 0 } }, { 1, { 0 } }, { 1, { 0 } }, { 1, { 5 } } }, FALSE },
};

/* RFC 4251 section 5: the first bit of a number is its sign. */
RTEST_LOOP (rcryptokey, import_ssh_public_key_values, RTEST_FAST, 0, R_N_ELEMENTS (r_test_ssh_values))
{
  const rchar * algo = r_test_ssh_values[__i].algo;
  ruint8 blob[64] = { 0, 0, 0, 7 };
  RCryptoKey * key;
  rchar * b64, * line;
  rsize i, size = 4 + 7;

  r_memcpy (blob + 4, algo, 7);
  for (i = 0; i < r_test_ssh_values[__i].n; i++) {
    blob[size + 3] = (ruint8)r_test_ssh_values[__i].v[i].size;
    r_memcpy (blob + size + 4, r_test_ssh_values[__i].v[i].data, r_test_ssh_values[__i].v[i].size);
    size += 4 + r_test_ssh_values[__i].v[i].size;
  }
  r_assert_cmpptr ((b64 = r_base64_encode_dup (blob, size, NULL)), !=, NULL);
  r_assert_cmpptr ((line = r_strprintf ("%s %s", algo, b64)), !=, NULL);
  key = r_crypto_key_import_ssh_public_key (line, 0);
  r_assert_cmpint (key != NULL, ==, r_test_ssh_values[__i].valid);
  if (key != NULL)
    r_crypto_key_unref (key);
  r_free (b64);
  r_free (line);
}
RTEST_END;

static const struct {
  rboolean dsa;
  rsize pbits, qbits;
  rboolean loads;
} r_test_key_pkcs8_sizes[] = {
  { TRUE, 10000, 256, TRUE }, { TRUE, 10008, 256, FALSE }, { TRUE, 3072, 264, FALSE },
  { FALSE, 10000, 0, TRUE }, { FALSE, 10008, 0, FALSE },
};

/* The public value has to be computed for these, which takes seconds or minutes if p is too large. */
RTEST_LOOP (rcryptokey, pkcs8_too_costly, RTEST_FAST, 0, R_N_ELEMENTS (r_test_key_pkcs8_sizes))
{
  const ruint8 seq = R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE;
  const rboolean dsa = r_test_key_pkcs8_sizes[__i].dsa;
  RAsn1BinEncoder * enc;
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  RCryptoKey * key;
  ruint8 buf[10008 / 8], * der;
  rmpint p, q;
  rsize size;

  r_memset (buf, 0xff, sizeof (buf));
  r_mpint_init_binary (&p, buf, r_test_key_pkcs8_sizes[__i].pbits / 8);
  r_mpint_init_binary (&q, buf, r_test_key_pkcs8_sizes[__i].qbits / 8);

  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
  r_asn1_bin_encoder_begin_constructed (enc, seq, 0);
  r_asn1_bin_encoder_add_integer_i32 (enc, 0);
  r_asn1_bin_encoder_begin_constructed (enc, seq, 0);
  r_asn1_bin_encoder_add_oid_rawsz (enc, dsa ? R_X9CM_OID_DSA : R_RSA_OID_DH_KEY_AGREEMENT);
  r_asn1_bin_encoder_begin_constructed (enc, seq, 0);
  r_asn1_bin_encoder_add_integer_mpint (enc, &p);
  if (dsa)
    r_asn1_bin_encoder_add_integer_mpint (enc, &q);
  r_asn1_bin_encoder_add_integer_i32 (enc, 2);
  r_asn1_bin_encoder_end_constructed (enc);
  r_asn1_bin_encoder_end_constructed (enc);
  r_asn1_bin_encoder_begin_constructed (enc, R_ASN1_ID_OCTET_STRING, 0);
  r_asn1_bin_encoder_add_integer_i32 (enc, 3);
  r_asn1_bin_encoder_end_constructed (enc);
  r_asn1_bin_encoder_end_constructed (enc);
  r_assert_cmpptr ((der = r_asn1_bin_encoder_get_data (enc, &size)), !=, NULL);
  r_asn1_bin_encoder_unref (enc);

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, der, size)), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  key = r_crypto_key_from_asn1_private_key (dec, &tlv);
  r_assert_cmpint (key != NULL, ==, r_test_key_pkcs8_sizes[__i].loads);
  if (key != NULL)
    r_crypto_key_unref (key);
  r_asn1_bin_decoder_unref (dec);
  r_free (der);
  r_mpint_clear (&p);
  r_mpint_clear (&q);
}
RTEST_END;

typedef enum {
  R_TEST_KEY_SPKI_PARAMS,
  R_TEST_KEY_SPKI_PARAMS_NULL,
  R_TEST_KEY_SPKI_PARAMS_LEFT_OUT,
  R_TEST_KEY_SPKI_PARAMS_INDEFINITE,        /* as one of indefinite length, in one too */
} RTestKeySpkiParams;

/* SubjectPublicKeyInfo with n numbers as parameters: 101, 99, 97... and a public value
 * of 42. */
static rsize
r_test_key_spki_new (ruint8 buf[128], const ruint8 * oid, rsize oidsize, RTestKeySpkiParams params, ruint n)
{
  ruint8 algo[64], * a = algo;
  static const ruint8 value[] = { 0x03, 0x04, 0x00, 0x02, 0x01, 42 };
  ruint i;

  *a++ = 0x06;
  *a++ = (ruint8)oidsize;
  r_memcpy (a, oid, oidsize);
  a += oidsize;
  if (params == R_TEST_KEY_SPKI_PARAMS_NULL) {
    *a++ = 0x05;
    *a++ = 0x00;
  } else if (params != R_TEST_KEY_SPKI_PARAMS_LEFT_OUT) {
    *a++ = 0x30;
    *a++ = params == R_TEST_KEY_SPKI_PARAMS_INDEFINITE ? 0x80 : (ruint8)(n * 3);
    for (i = 0; i < n; i++) {
      *a++ = 0x02;
      *a++ = 0x01;
      *a++ = (ruint8)(101 - 2 * i);
    }
  }
  if (params == R_TEST_KEY_SPKI_PARAMS_INDEFINITE) {
    r_memset (a, 0, 4);
    a += 4;
  }

  i = (ruint)(a - algo);
  buf[0] = 0x30;
  buf[1] = (ruint8)(2 + i + sizeof (value));
  buf[2] = 0x30;
  buf[3] = params == R_TEST_KEY_SPKI_PARAMS_INDEFINITE ? 0x80 : (ruint8)i;
  r_memcpy (&buf[4], algo, i);
  r_memcpy (&buf[4 + i], value, sizeof (value));
  return 4 + i + sizeof (value);
}

static const struct {
  RCryptoAlgorithm algo;
  RTestKeySpkiParams params;
  ruint n;
  rboolean ok;
} r_test_key_spki_params[] = {
  { R_CRYPTO_ALGO_DSA, R_TEST_KEY_SPKI_PARAMS, 3, TRUE },
  { R_CRYPTO_ALGO_DSA, R_TEST_KEY_SPKI_PARAMS_INDEFINITE, 3, TRUE },
  { R_CRYPTO_ALGO_DSA, R_TEST_KEY_SPKI_PARAMS_LEFT_OUT, 0, TRUE },
  { R_CRYPTO_ALGO_DSA, R_TEST_KEY_SPKI_PARAMS, 2, FALSE },
  { R_CRYPTO_ALGO_DSA, R_TEST_KEY_SPKI_PARAMS, 1, FALSE },
  { R_CRYPTO_ALGO_DSA, R_TEST_KEY_SPKI_PARAMS, 0, FALSE },
  { R_CRYPTO_ALGO_DSA, R_TEST_KEY_SPKI_PARAMS_INDEFINITE, 2, FALSE },
  { R_CRYPTO_ALGO_DSA, R_TEST_KEY_SPKI_PARAMS_NULL, 0, FALSE },
  { R_CRYPTO_ALGO_DH, R_TEST_KEY_SPKI_PARAMS, 2, TRUE },
  { R_CRYPTO_ALGO_DH, R_TEST_KEY_SPKI_PARAMS, 3, TRUE },    /* privateValueLength */
  { R_CRYPTO_ALGO_DH, R_TEST_KEY_SPKI_PARAMS_INDEFINITE, 2, TRUE },
  { R_CRYPTO_ALGO_DH, R_TEST_KEY_SPKI_PARAMS, 1, FALSE },
  { R_CRYPTO_ALGO_DH, R_TEST_KEY_SPKI_PARAMS, 0, FALSE },
  { R_CRYPTO_ALGO_DH, R_TEST_KEY_SPKI_PARAMS_INDEFINITE, 1, FALSE },
  { R_CRYPTO_ALGO_DH, R_TEST_KEY_SPKI_PARAMS_LEFT_OUT, 0, FALSE },
  { R_CRYPTO_ALGO_DH, R_TEST_KEY_SPKI_PARAMS_NULL, 0, FALSE },
};

/* A parameter that isn't there must not get the value of another. */
RTEST_LOOP (rcryptokey, public_key_params, RTEST_FAST, 0, R_N_ELEMENTS (r_test_key_spki_params))
{
  static const ruint8 oid_dsa[] = { 0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01 };
  static const ruint8 oid_dh[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x03, 0x01 };
  const rboolean dsa = r_test_key_spki_params[__i].algo == R_CRYPTO_ALGO_DSA;
  const rint32 first = r_test_key_spki_params[__i].n > 0 ? 101 : 0;
  ruint8 buf[128];
  rsize size;
  RAsn1BinDecoder * dec;
  RAsn1BinEncoder * enc;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  RCryptoKey * key;
  ruint8 * der;
  rsize dersize;
  rmpint v;

  size = r_test_key_spki_new (buf, dsa ? oid_dsa : oid_dh, dsa ? sizeof (oid_dsa) : sizeof (oid_dh),
      r_test_key_spki_params[__i].params, r_test_key_spki_params[__i].n);
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_BER, buf, size)), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  key = r_crypto_key_from_asn1_public_key (dec, &tlv);
  r_asn1_bin_decoder_unref (dec);

  if (!r_test_key_spki_params[__i].ok) {
    r_assert_cmpptr (key, ==, NULL);
  } else {
    r_assert_cmpptr (key, !=, NULL);
    r_assert_cmpuint (r_crypto_key_get_algo (key), ==, r_test_key_spki_params[__i].algo);
    /* 101, or 42 when there is no p */
    r_assert_cmpuint (r_crypto_key_get_bitsize (key), ==, first > 0 ? 7 : 6);
    r_mpint_init (&v);
    if (dsa) {
      r_assert (r_dsa_pub_key_get_p (key, &v));
      r_assert_cmpint (r_mpint_cmp_i32 (&v, first), ==, 0);
      r_assert (r_dsa_pub_key_get_q (key, &v));
      r_assert_cmpint (r_mpint_cmp_i32 (&v, first > 0 ? 99 : 0), ==, 0);
      r_assert (r_dsa_pub_key_get_g (key, &v));
      r_assert_cmpint (r_mpint_cmp_i32 (&v, first > 0 ? 97 : 0), ==, 0);
      r_assert (r_dsa_pub_key_get_y (key, &v));
    } else {
      r_assert (r_dh_pub_key_get_p (key, &v));
      r_assert_cmpint (r_mpint_cmp_i32 (&v, 101), ==, 0);
      r_assert (r_dh_pub_key_get_g (key, &v));
      r_assert_cmpint (r_mpint_cmp_i32 (&v, 99), ==, 0);
      r_assert (r_dh_pub_key_get_y (key, &v));
    }
    r_assert_cmpint (r_mpint_cmp_i32 (&v, 42), ==, 0);
    r_mpint_clear (&v);
    if (dsa && r_test_key_spki_params[__i].params != R_TEST_KEY_SPKI_PARAMS_INDEFINITE) {
      r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
      r_assert_cmpint (r_crypto_key_to_asn1 (key, enc), ==, R_CRYPTO_OK);
      r_assert_cmpptr ((der = r_asn1_bin_encoder_get_data (enc, &dersize)), !=, NULL);
      r_assert_cmpmemsize (der, dersize, ==, buf, size);
      r_free (der);
      r_asn1_bin_encoder_unref (enc);
    }
    r_crypto_key_unref (key);
  }
}
RTEST_END;

/* A PrivateKeyInfo for P-256 with an ECPrivateKey that has @more after its scalar */
static ruint8 *
r_test_key_ec_pkcs8 (const rchar * scalar, const rchar * more, rsize * size)
{
  static const rchar algo[] = "301306072a8648ce3d020106082a8648ce3d030107";
  const ruint scalarsize = (ruint)(r_strlen (scalar) / 2);
  const ruint inner = 3 + 2 + scalarsize + (ruint)(r_strlen (more) / 2);
  rchar * hex;
  ruint8 * ret;

  r_assert_cmpuint (inner, <, 0x80 - 28);
  r_assert_cmpptr ((hex = r_strprintf ("30%02x020100%s04%02x30%02x02010104%02x%s%s",
          3 + 21 + 2 + 2 + inner, algo, 2 + inner, inner, scalarsize, scalar, more)), !=, NULL);
  r_assert_cmpptr ((ret = r_str_hex_mem (hex, size)), !=, NULL);
  r_free (hex);
  return ret;
}

static RCryptoKey *
r_test_key_private_of_der (const ruint8 * der, rsize size)
{
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  RCryptoKey * ret;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, der, size)), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  ret = r_crypto_key_from_asn1_private_key (dec, &tlv);
  r_asn1_bin_decoder_unref (dec);
  return ret;
}

static const struct { const rchar * more; rboolean loads; } r_test_key_ec_curves[] = {
  /* no parameters, the same curve, and what comes after them */
  { "", TRUE },
  { "a00a06082a8648ce3d030107", TRUE },
  { "a10403020004", TRUE },
  /* P-384, an OID that is no curve, an INTEGER, nothing, and one that is cut short */
  { "a00706052b81040022", FALSE },
  { "a00506032b6570", FALSE },
  { "a003020101", FALSE },
  { "a000", FALSE },
  { "a00a06082a8648ce3d0301", FALSE },
};

/* The curve is in the algorithm, and may be in the ECPrivateKey as well. */
RTEST_LOOP (rcryptokey, ec_private_key_curves, RTEST_FAST, 0, R_N_ELEMENTS (r_test_key_ec_curves))
{
  RCryptoKey * key;
  ruint8 * der;
  rsize size;

  der = r_test_key_ec_pkcs8 ("0102", r_test_key_ec_curves[__i].more, &size);
  key = r_test_key_private_of_der (der, size);
  r_assert_cmpint (key != NULL, ==, r_test_key_ec_curves[__i].loads);
  if (key != NULL) {
    r_assert_cmpint (r_ecc_key_get_curve (key), ==, R_ECURVE_ID_SECP256R1);
    r_crypto_key_unref (key);
  }
  r_free (der);
}
RTEST_END;

/* The scalar is written with as many octets as the order of the curve has (RFC 5915 section 3), not
 * with as many as it was read with. */
RTEST (rcryptokey, ec_private_key_scalar_size, RTEST_FAST)
{
  static const rchar * const scalars[] = {
    "0000000000000000000000000000000000000000000000000000000000000102",
    "0102", "000102", "00000000000000000000000000000000000000000000000000000000000000000102",
  };
  /* the version and the scalar */
  static const ruint8 expected[3 + 2 + 32] = { 0x02, 0x01, 0x01, 0x04, 0x20, [35] = 0x01, [36] = 0x02 };
  RAsn1BinEncoder * enc;
  RCryptoKey * key;
  ruint8 * der, * first = NULL, * out;
  rsize size, firstsize = 0, outsize, i;

  for (i = 0; i < R_N_ELEMENTS (scalars); i++) {
    der = r_test_key_ec_pkcs8 (scalars[i], "", &size);
    r_assert_cmpptr ((key = r_test_key_private_of_der (der, size)), !=, NULL);
    r_free (der);

    r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
    r_assert_cmpint (r_crypto_key_to_asn1 (key, enc), ==, R_CRYPTO_OK);
    r_assert_cmpptr ((out = r_asn1_bin_encoder_get_data (enc, &outsize)), !=, NULL);
    r_asn1_bin_encoder_unref (enc);
    r_crypto_key_unref (key);
    if (i == 0) {
      r_assert_cmpuint (outsize, >, 31 + sizeof (expected));
      r_assert_cmpmem (out + 31, ==, expected, sizeof (expected));
      first = out;
      firstsize = outsize;
    } else {
      r_assert_cmpmemsize (out, outsize, ==, first, firstsize);
      r_free (out);
    }
  }
  r_free (first);
}
RTEST_END;
