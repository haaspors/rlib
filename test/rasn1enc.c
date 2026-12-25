#include <rlib/rlib.h>
#include "oomhook.h"

RTEST (rasn1enc_ber, add, RTEST_FAST)
{
  static ruint8 expected_ber[] = {
    0x01, 0x01, 0xff,       /* BOOL */
    0x02, 0x01, 0x2a,       /* INTEGER */
    0x02, 0x02, 0xc0, 0xff, /* INTEGER (signed, negative) */
  };
  RAsn1BinEncoder * enc;
  ruint8 * out;
  rsize size;

  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_BER)), !=, NULL);
  r_assert_cmpptr ((out = r_asn1_bin_encoder_get_data (enc, &size)), ==, NULL);

  r_assert_cmpint (r_asn1_bin_encoder_add_boolean (enc, TRUE), ==, R_ASN1_ENCODER_OK);
  r_assert_cmpint (r_asn1_bin_encoder_add_integer_i32 (enc, 42), ==, R_ASN1_ENCODER_OK);
  r_assert_cmpint (r_asn1_bin_encoder_add_integer_i32 (enc, -16129), ==, R_ASN1_ENCODER_OK);

  r_assert_cmpptr (r_asn1_bin_encoder_get_data (NULL, NULL), ==, NULL);
  r_assert_cmpptr ((out = r_asn1_bin_encoder_get_data (enc, &size)), !=, NULL);
  r_assert_cmpuint (size, ==, sizeof (expected_ber));
  r_assert_cmpmem (out, ==, expected_ber, size);

  r_free (out);
  r_asn1_bin_encoder_unref (enc);
}
RTEST_END;

RTEST (rasn1enc_ber, constructed, RTEST_FAST)
{
  static ruint8 expected_ber[] = { 0x30, 0x80,
    0x01, 0x01, 0xff, /* BOOL */
    0x02, 0x01, 0x2a, /* INTEGER */
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05, /* OBEJCT IDENTIFIER */
    0x00, 0x00 };
  RAsn1BinEncoder * enc;
  ruint8 * out;
  rsize size;

  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_BER)), !=, NULL);
  r_assert_cmpptr ((out = r_asn1_bin_encoder_get_data (enc, &size)), ==, NULL);

  r_assert_cmpint (r_asn1_bin_encoder_begin_constructed (enc,
        R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE),
        0), ==, R_ASN1_ENCODER_OK);
  r_assert_cmpint (r_asn1_bin_encoder_add_boolean (enc, TRUE), ==, R_ASN1_ENCODER_OK);
  r_assert_cmpint (r_asn1_bin_encoder_add_integer_i32 (enc, 42), ==, R_ASN1_ENCODER_OK);
  r_assert_cmpint (r_asn1_bin_encoder_add_oid_rawsz (enc, R_RSA_OID_SHA1_WITH_RSA), ==, R_ASN1_ENCODER_OK);
  r_assert_cmpint (r_asn1_bin_encoder_end_constructed (enc), ==, R_ASN1_ENCODER_OK);

  r_assert_cmpptr (r_asn1_bin_encoder_get_data (NULL, NULL), ==, NULL);
  r_assert_cmpptr ((out = r_asn1_bin_encoder_get_data (enc, &size)), !=, NULL);
  r_assert_cmpuint (size, ==, sizeof (expected_ber));
  r_assert_cmpmem (out, ==, expected_ber, size);

  r_free (out);
  r_asn1_bin_encoder_unref (enc);
}
RTEST_END;

RTEST (rasn1enc_der, add, RTEST_FAST)
{
  static ruint8 expected_der[] = {
    0x01, 0x01, 0x00, /* BOOL */
    0x02, 0x01, 0x2a, /* INTEGER */
  };
  RAsn1BinEncoder * enc;
  ruint8 * out;
  rsize size;

  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
  r_assert_cmpptr ((out = r_asn1_bin_encoder_get_data (enc, &size)), ==, NULL);

  r_assert_cmpint (r_asn1_bin_encoder_add_boolean (enc, FALSE), ==, R_ASN1_ENCODER_OK);
  r_assert_cmpint (r_asn1_bin_encoder_add_integer_i32 (enc, 42), ==, R_ASN1_ENCODER_OK);

  r_assert_cmpptr (r_asn1_bin_encoder_get_data (NULL, NULL), ==, NULL);
  r_assert_cmpptr ((out = r_asn1_bin_encoder_get_data (enc, &size)), !=, NULL);
  r_assert_cmpuint (size, ==, sizeof (expected_der));
  r_assert_cmpmem (out, ==, expected_der, size);

  r_free (out);
  r_asn1_bin_encoder_unref (enc);
}
RTEST_END;

RTEST (rasn1enc_der, constructed, RTEST_FAST)
{
  static ruint8 expected_der[] = { 0x30, 0x23,
    0x01, 0x01, 0x00, /* BOOL */
    0x02, 0x01, 0x2a, /* INTEGER */
    0x02, 0x10, 0x2f, 0xa1, 0x76, 0xb3, 0x6e, 0xe9, 0xf0, 0x49,
    0xf4, 0x44, 0xb4, 0x00, 0x99, 0x66, 0x19, 0x45, /* INTEGER */
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05, /* OBEJCT IDENTIFIER */
    };
  RAsn1BinEncoder * enc;
  ruint8 * out;
  rsize size;
  rmpint mpi;
  r_mpint_init_str (&mpi, "0x2fa176b36ee9f049f444b40099661945", NULL, 16);

  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
  r_assert_cmpptr ((out = r_asn1_bin_encoder_get_data (enc, &size)), ==, NULL);

  r_assert_cmpint (r_asn1_bin_encoder_begin_constructed (enc,
        R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE),
        0), ==, R_ASN1_ENCODER_OK);
  r_assert_cmpint (r_asn1_bin_encoder_add_boolean (enc, FALSE), ==, R_ASN1_ENCODER_OK);
  r_assert_cmpint (r_asn1_bin_encoder_add_integer_i32 (enc, 42), ==, R_ASN1_ENCODER_OK);
  r_assert_cmpint (r_asn1_bin_encoder_add_integer_mpint (enc, &mpi), ==, R_ASN1_ENCODER_OK);
  r_assert_cmpint (r_asn1_bin_encoder_add_oid_rawsz (enc, R_RSA_OID_SHA1_WITH_RSA), ==, R_ASN1_ENCODER_OK);
  r_assert_cmpint (r_asn1_bin_encoder_end_constructed (enc), ==, R_ASN1_ENCODER_OK);

  r_assert_cmpptr (r_asn1_bin_encoder_get_data (NULL, NULL), ==, NULL);
  r_assert_cmpptr ((out = r_asn1_bin_encoder_get_data (enc, &size)), !=, NULL);
  r_assert_cmpuint (size, ==, sizeof (expected_der));
  r_assert_cmpmem (out, ==, expected_der, size);

  r_mpint_clear (&mpi);
  r_free (out);
  r_asn1_bin_encoder_unref (enc);
}
RTEST_END;

RTEST (rasn1enc_der, distinguished_name, RTEST_FAST)
{
  static ruint8 expected_der[] = { 0x30, 0x40,
    0x31, 0x0b,
      0x30, 0x09,
        0x06, 0x03, 0x55, 0x04, 0x06,
        0x0c, 0x02, 0x55, 0x53,
    0x31, 0x1f,
      0x30, 0x1d,
        0x06, 0x03, 0x55, 0x04, 0x0a,
        0x0c, 0x16, 0x54, 0x65, 0x73, 0x74, 0x20, 0x43, 0x65, 0x72, 0x74, 0x69, 0x66, 0x69, 0x63, 0x61, 0x74, 0x65, 0x73, 0x20, 0x32, 0x30, 0x31, 0x31,
    0x31, 0x10,
      0x30, 0x0e,
        0x06, 0x03, 0x55, 0x04, 0x03,
        0x0c, 0x07, 0x47, 0x6f, 0x6f, 0x64, 0x20, 0x43, 0x41
  };
  RAsn1BinEncoder * enc;
  ruint8 * out;
  rsize size;

  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);

  r_assert_cmpint (r_asn1_bin_encoder_add_distinguished_name (enc,
        "CN=Good CA,O=Test Certificates 2011,C=US"), ==, R_ASN1_ENCODER_OK);

  r_assert_cmpptr (r_asn1_bin_encoder_get_data (NULL, NULL), ==, NULL);
  r_assert_cmpptr ((out = r_asn1_bin_encoder_get_data (enc, &size)), !=, NULL);
  r_assert_cmpuint (size, ==, sizeof (expected_der));
  r_assert_cmpmem (out, ==, expected_der, size);

  r_free (out);
  r_asn1_bin_encoder_unref (enc);
}
RTEST_END;


RTEST (rasn1enc_der, distinguished_name_escaped_comma, RTEST_FAST)
{
  /* DN value with an escaped comma: backslash escapes in the input
   * must be stripped before the value is written as a UTF8String,
   * so the CN value should be the literal "Foo,Bar" (7 bytes), not
   * "Foo\,Bar" (8 bytes). RDNs are emitted innermost-first; here that
   * is O=Acme followed by CN=Foo,Bar. */
  static const ruint8 expected_der[] = {
    0x30, 0x21,
      0x31, 0x0d,
        0x30, 0x0b,
          0x06, 0x03, 0x55, 0x04, 0x0a,                /* OID 2.5.4.10 (O) */
          0x0c, 0x04, 'A', 'c', 'm', 'e',
      0x31, 0x10,
        0x30, 0x0e,
          0x06, 0x03, 0x55, 0x04, 0x03,                /* OID 2.5.4.3 (CN) */
          0x0c, 0x07, 'F', 'o', 'o', ',', 'B', 'a', 'r'
  };
  RAsn1BinEncoder * enc;
  ruint8 * out;
  rsize size;

  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
  r_assert_cmpint (r_asn1_bin_encoder_add_distinguished_name (enc,
        "CN=Foo\\,Bar,O=Acme"), ==, R_ASN1_ENCODER_OK);
  r_assert_cmpptr ((out = r_asn1_bin_encoder_get_data (enc, &size)), !=, NULL);
  r_assert_cmpuint (size, ==, sizeof (expected_der));
  r_assert_cmpmem (out, ==, expected_der, size);

  r_free (out);
  r_asn1_bin_encoder_unref (enc);
}
RTEST_END;

RTEST (rasn1enc_der, utc_time_with_seconds, RTEST_FAST)
{
  /* UTC_TIME with non-zero seconds writes "YYMMDDhhmmssZ" via
   * r_sprintf (13 chars + NUL = 14 bytes) but the encoder maps
   * only 2 + 12 + 1 = 15 bytes total, with 13 reserved for the
   * string. The NUL byte overflows by one. */
  RAsn1BinEncoder * enc;
  ruint8 * out;
  rsize size;
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  ruint64 t = 1224083021ULL;  /* 2008-10-15 15:03:41 UTC */
  ruint64 round = 0;

  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
  r_assert_cmpint (r_asn1_bin_encoder_add_utc_time (enc, t), ==, R_ASN1_ENCODER_OK);
  r_assert_cmpptr ((out = r_asn1_bin_encoder_get_data (enc, &size)), !=, NULL);

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, out, size)), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_tlv_parse_time (&tlv, &round), ==, R_ASN1_DECODER_OK);
  r_assert_cmpuint (round, ==, t);

  r_asn1_bin_decoder_unref (dec);
  r_free (out);
  r_asn1_bin_encoder_unref (enc);
}
RTEST_END;

RTEST (rasn1enc_der, integer_roundtrip_u32, RTEST_FAST)
{
  /* Roundtrip various unsigned 32-bit values through encoder/decoder. */
  static const ruint32 cases[] = {
    0, 1, 127, 128, 255, 256, 0x12FF, 0x80, 0x8000, 0x800000, 0x80000000,
    0x12345678, 0x12FF, 0xCAFEBABEu, 0xFFFFFFFFu,
  };
  ruint i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    RAsn1BinEncoder * enc;
    RAsn1BinDecoder * dec;
    RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
    ruint8 * out;
    rsize size;
    ruint32 round = 0;

    r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
    r_assert_cmpint (r_asn1_bin_encoder_add_integer_u32 (enc, cases[i]),
        ==, R_ASN1_ENCODER_OK);
    r_assert_cmpptr ((out = r_asn1_bin_encoder_get_data (enc, &size)), !=, NULL);

    r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, out, size)), !=, NULL);
    r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
    r_assert (R_ASN1_BIN_TLV_ID_IS_TAG (&tlv, R_ASN1_ID_INTEGER));
    r_assert_cmpint (r_asn1_bin_tlv_parse_integer_u32 (&tlv, &round),
        ==, R_ASN1_DECODER_OK);
    r_assert_cmpuint (round, ==, cases[i]);

    r_asn1_bin_decoder_unref (dec);
    r_free (out);
    r_asn1_bin_encoder_unref (enc);
  }
}
RTEST_END;

RTEST (rasn1enc_der, integer_roundtrip_u64, RTEST_FAST)
{
  static const ruint64 cases[] = {
    0, 1, 127, 128, 255, 256, 0x12FF, 0x8000, 0x800000,
    RUINT64_CONSTANT (0x80000000),
    RUINT64_CONSTANT (0x8000000000),
    RUINT64_CONSTANT (0x800000000000),
    RUINT64_CONSTANT (0x80000000000000),
    RUINT64_CONSTANT (0x8000000000000000),
    RUINT64_CONSTANT (0xFFFFFFFFFFFFFFFF),
  };
  ruint i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    RAsn1BinEncoder * enc;
    RAsn1BinDecoder * dec;
    RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
    ruint8 * out;
    rsize size;
    ruint64 round = 0;

    r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
    r_assert_cmpint (r_asn1_bin_encoder_add_integer_u64 (enc, cases[i]),
        ==, R_ASN1_ENCODER_OK);
    r_assert_cmpptr ((out = r_asn1_bin_encoder_get_data (enc, &size)), !=, NULL);

    r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, out, size)), !=, NULL);
    r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
    r_assert (R_ASN1_BIN_TLV_ID_IS_TAG (&tlv, R_ASN1_ID_INTEGER));
    r_assert_cmpint (r_asn1_bin_tlv_parse_integer_u64 (&tlv, &round),
        ==, R_ASN1_DECODER_OK);
    r_assert_cmpuint (round, ==, cases[i]);

    r_asn1_bin_decoder_unref (dec);
    r_free (out);
    r_asn1_bin_encoder_unref (enc);
  }
}
RTEST_END;

RTEST (rasn1enc_der, integer_roundtrip_negative, RTEST_FAST)
{
  static const rint64 cases[] = {
    -1, -127, -128, -129, -255, -256, -32768, -32769,
    -8388608LL, -8388609LL,
    -2147483647LL - 1,
    -2147483648LL - 1LL,
    -549755813888LL,
    -140737488355328LL,
  };
  ruint i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    RAsn1BinEncoder * enc;
    RAsn1BinDecoder * dec;
    RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
    ruint8 * out;
    rsize size;
    rint64 round = 0;

    r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
    r_assert_cmpint (r_asn1_bin_encoder_add_integer_i64 (enc, cases[i]),
        ==, R_ASN1_ENCODER_OK);
    r_assert_cmpptr ((out = r_asn1_bin_encoder_get_data (enc, &size)), !=, NULL);

    r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, out, size)), !=, NULL);
    r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
    r_assert (R_ASN1_BIN_TLV_ID_IS_TAG (&tlv, R_ASN1_ID_INTEGER));
    r_assert_cmpint (r_asn1_bin_tlv_parse_integer_i64 (&tlv, &round),
        ==, R_ASN1_DECODER_OK);
    r_assert_cmpint (round, ==, cases[i]);

    r_asn1_bin_decoder_unref (dec);
    r_free (out);
    r_asn1_bin_encoder_unref (enc);
  }
}
RTEST_END;

RTEST (rasn1enc_der, integer_roundtrip_negative_mpint, RTEST_FAST)
{
  /* Encode negative mpints; verify the bytes match the expected DER and
   * round-trip back through the mpint decoder. */
  static const struct {
    const rchar * magnitude;  /* decimal string of |value| */
    rsize expected_size;      /* total DER bytes including tag+len */
    ruint8 expected[12];
  } cases[] = {
    /* -1 */
    { "1", 3, { 0x02, 0x01, 0xff } },
    /* -127: 0x81 */
    { "127", 3, { 0x02, 0x01, 0x81 } },
    /* -128: 0x80 (magnitude is exact power of 2) */
    { "128", 3, { 0x02, 0x01, 0x80 } },
    /* -129: 0xFF 0x7F (extra byte needed) */
    { "129", 4, { 0x02, 0x02, 0xff, 0x7f } },
    /* -256: 0xFF 0x00 */
    { "256", 4, { 0x02, 0x02, 0xff, 0x00 } },
    /* -32768: 0x80 0x00 (exact power of 2) */
    { "32768", 4, { 0x02, 0x02, 0x80, 0x00 } },
    /* -2^40 = 0xFF 00 00 00 00 00 (six bytes) */
    { "1099511627776", 8, { 0x02, 0x06, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00 } },
  };
  ruint i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    RAsn1BinEncoder * enc;
    RAsn1BinDecoder * dec;
    RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
    rmpint v, round;
    ruint8 * out;
    rsize size;

    r_mpint_init_str (&v, cases[i].magnitude, NULL, 10);
    v.sign = 1;  /* make it negative */

    r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
    r_assert_cmpint (r_asn1_bin_encoder_add_integer_mpint (enc, &v),
        ==, R_ASN1_ENCODER_OK);
    r_assert_cmpptr ((out = r_asn1_bin_encoder_get_data (enc, &size)), !=, NULL);
    r_assert_cmpuint (size, ==, cases[i].expected_size);
    r_assert_cmpmem (out, ==, cases[i].expected, size);

    r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, out, size)), !=, NULL);
    r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
    r_mpint_init (&round);
    r_assert_cmpint (r_asn1_bin_tlv_parse_integer_mpint (&tlv, &round),
        ==, R_ASN1_DECODER_OK);
    r_assert_cmpuint (round.sign, ==, 1);
    r_assert_cmpint (r_mpint_ucmp (&round, &v), ==, 0);

    r_asn1_bin_decoder_unref (dec);
    r_free (out);
    r_asn1_bin_encoder_unref (enc);
    r_mpint_clear (&v);
    r_mpint_clear (&round);
  }
}
RTEST_END;

static const RAsn1EncodingRules r_test_asn1enc_rules[] = { R_ASN1_DER, R_ASN1_BER };

/* Checks nothing but the outcome, as most users of an encoder do. */
static ruint8 *
r_test_asn1enc_encode (RAsn1EncodingRules rules, const rmpint * value, rsize * size)
{
  static const ruint8 raw[5000] = { 0x2a };
  const ruint8 id = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE);
  RAsn1BinEncoder * enc;
  ruint8 * ret;

  if ((enc = r_asn1_bin_encoder_new (rules)) == NULL)
    return NULL;

  r_asn1_bin_encoder_begin_constructed (enc, id, 0);
  r_asn1_bin_encoder_add_boolean (enc, TRUE);
  r_asn1_bin_encoder_begin_constructed (enc, id, 64);
  r_asn1_bin_encoder_add_oid_rawsz (enc, R_RSA_OID_SHA1_WITH_RSA);
  r_asn1_bin_encoder_add_null (enc);
  r_asn1_bin_encoder_end_constructed (enc);
  r_asn1_bin_encoder_add_distinguished_name (enc, "CN=Example CA,DC=example,DC=com");
  r_asn1_bin_encoder_add_integer_mpint (enc, value);
  r_asn1_bin_encoder_add_raw (enc, R_ASN1_ID_OCTET_STRING, raw, sizeof (raw));
  r_asn1_bin_encoder_end_constructed (enc);
  r_asn1_bin_encoder_add_integer_i32 (enc, 42);

  ret = r_asn1_bin_encoder_get_data (enc, size);
  r_asn1_bin_encoder_unref (enc);
  return ret;
}

RTEST_LOOP (rasn1enc, out_of_memory, RTEST_FAST, 0,
    R_N_ELEMENTS (r_test_asn1enc_rules) * R_N_ELEMENTS (r_test_oom_maxes))
{
  const rsize idx = __i / R_N_ELEMENTS (r_test_oom_maxes);
  ruint8 * expected, * out;
  rsize expected_size, size;
  rmpint value;
  ruint sign, n, failed;

  r_mpint_init_str (&value, "1099511627776", NULL, 10);
  r_test_oom_install ();
  r_test_oom_max = r_test_oom_maxes[__i % R_N_ELEMENTS (r_test_oom_maxes)];
  for (sign = 0; sign < 2; sign++) {
    value.sign = sign;
    r_assert_cmpptr ((expected = r_test_asn1enc_encode (r_test_asn1enc_rules[idx], &value, &expected_size)), !=, NULL);

    n = 0;
    do {
      size = 0;
      r_test_oom_arm (n);
      out = r_test_asn1enc_encode (r_test_asn1enc_rules[idx], &value, &size);
      failed = r_test_oom_disarm ();

      if (failed == 0)
        r_assert_cmpptr (out, !=, NULL);
      if (out != NULL) {
        r_assert_cmpuint (size, ==, expected_size);
        r_assert_cmpmem (out, ==, expected, size);
        r_free (out);
      }
      n += 1 + n / 16;
    } while (failed > 0);
    r_free (expected);
  }
  r_test_oom_uninstall ();
  r_mpint_clear (&value);
}
RTEST_END;

RTEST_LOOP (rasn1enc, get_buffer_out_of_memory, RTEST_FAST, 0, R_N_ELEMENTS (r_test_oom_maxes))
{
  static const ruint8 encoded[] = { 0x02, 0x01, 0x2a };
  RAsn1BinEncoder * enc;
  RAsn1EncoderStatus ret;
  RBuffer * buf;
  ruint n = 0, failed;

  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
  r_assert_cmpint (r_asn1_bin_encoder_add_integer_i32 (enc, 42), ==, R_ASN1_ENCODER_OK);

  r_test_oom_install ();
  r_test_oom_max = r_test_oom_maxes[__i];
  do {
    buf = NULL;
    r_test_oom_arm (n++);
    ret = r_asn1_bin_encoder_get_buffer (enc, &buf);
    failed = r_test_oom_disarm ();
    if (failed == 0 || ret != R_ASN1_ENCODER_OOM) {
      r_assert_cmpint (ret, ==, R_ASN1_ENCODER_OK);
      r_assert_cmpbufmem (buf, 0, -1, ==, encoded, sizeof (encoded));
      r_buffer_unref (buf);
    } else {
      r_assert_cmpptr (buf, ==, NULL);
    }
  } while (failed > 0);
  r_test_oom_uninstall ();
  r_asn1_bin_encoder_unref (enc);
}
RTEST_END;

RTEST_LOOP (rasn1enc, integer_without_value, RTEST_FAST, 0, R_N_ELEMENTS (r_test_asn1enc_rules))
{
  RAsn1BinEncoder * enc;
  RBuffer * buf = NULL;
  rmpint none;
  rsize size;

  r_test_oom_install ();
  r_test_oom_arm (0);
  r_mpint_init (&none);
  r_test_oom_disarm ();
  r_assert (r_mpint_isoom (&none));

  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (r_test_asn1enc_rules[__i])), !=, NULL);
  r_assert_cmpint (r_asn1_bin_encoder_add_boolean (enc, TRUE), ==, R_ASN1_ENCODER_OK);
  r_assert_cmpint (r_asn1_bin_encoder_add_integer_mpint (enc, &none), ==, R_ASN1_ENCODER_OOM);
  r_assert_cmpint (r_asn1_bin_encoder_add_boolean (enc, TRUE), ==, R_ASN1_ENCODER_OK);
  r_assert_cmpptr (r_asn1_bin_encoder_get_data (enc, &size), ==, NULL);
  r_assert_cmpint (r_asn1_bin_encoder_get_buffer (enc, &buf), ==, R_ASN1_ENCODER_OOM);
  r_assert_cmpptr (buf, ==, NULL);

  r_asn1_bin_encoder_unref (enc);
  r_mpint_clear (&none);
  r_test_oom_uninstall ();
}
RTEST_END;
