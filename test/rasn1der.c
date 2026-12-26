#include <rlib/rlib.h>
#include "oomhook.h"

RTEST (rasn1der, into_out, RTEST_FAST)
{
  static ruint8 der_encoded[] = {
    0x30, 0x11,
      0x31, 0x0f,
        0x30, 0x03,
          0x01, 0x01, 0xff, /* BOOL */
        0x30, 0x03,
          0x01, 0x01, 0xff, /* BOOL */
        0x30, 0x03,
          0x01, 0x01, 0xff  /* BOOL */
  };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER,
          der_encoded, sizeof (der_encoded))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_CLASS (&tlv), ==, R_ASN1_ID_UNIVERSAL);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_PC (&tlv), ==, R_ASN1_ID_CONSTRUCTED);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_TAG (&tlv), ==, R_ASN1_ID_SEQUENCE);

  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_CLASS (&tlv), ==, R_ASN1_ID_UNIVERSAL);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_PC (&tlv), ==, R_ASN1_ID_CONSTRUCTED);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_TAG (&tlv), ==, R_ASN1_ID_SET);

  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_CLASS (&tlv), ==, R_ASN1_ID_UNIVERSAL);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_PC (&tlv), ==, R_ASN1_ID_CONSTRUCTED);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_TAG (&tlv), ==, R_ASN1_ID_SEQUENCE);

  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_CLASS (&tlv), ==, R_ASN1_ID_UNIVERSAL);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_PC (&tlv), ==, R_ASN1_ID_PRIMITIVE);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_TAG (&tlv), ==, R_ASN1_ID_BOOLEAN);

  /* next gives EOC, so we will need to go out */
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_EOC);
  r_assert_cmpint (r_asn1_bin_decoder_out (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_CLASS (&tlv), ==, R_ASN1_ID_UNIVERSAL);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_PC (&tlv), ==, R_ASN1_ID_CONSTRUCTED);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_TAG (&tlv), ==, R_ASN1_ID_SEQUENCE);

  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_CLASS (&tlv), ==, R_ASN1_ID_UNIVERSAL);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_PC (&tlv), ==, R_ASN1_ID_PRIMITIVE);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_TAG (&tlv), ==, R_ASN1_ID_BOOLEAN);

  r_assert_cmpint (r_asn1_bin_decoder_out (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_CLASS (&tlv), ==, R_ASN1_ID_UNIVERSAL);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_PC (&tlv), ==, R_ASN1_ID_CONSTRUCTED);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_TAG (&tlv), ==, R_ASN1_ID_SEQUENCE);

  r_assert_cmpint (r_asn1_bin_decoder_out (dec, &tlv), ==, R_ASN1_DECODER_EOS);
  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

RTEST (rasn1der, time, RTEST_FAST)
{
  static const struct {
    ruint64 expected;
    const ruint8 data[25];
  } cases[] = {
    /* UTC-TIME in form YYMMDDhhmmssZ */
    { 1262334600, { 0x17, 0x0d, 0x31, 0x30, 0x30, 0x31, 0x30, 0x31, 0x30, 0x38, 0x33, 0x30, 0x30, 0x30, 0x5a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } },
    { 1924936200, { 0x17, 0x0d, 0x33, 0x30, 0x31, 0x32, 0x33, 0x31, 0x30, 0x38, 0x33, 0x30, 0x30, 0x30, 0x5a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } },
    { 1224083021, { 0x17, 0x0d, 0x30, 0x38, 0x31, 0x30, 0x31, 0x35, 0x31, 0x35, 0x30, 0x33, 0x34, 0x31, 0x5a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } },
    /* UTC-TIME in form YYMMDDhhmmZ */
    { 1262334600, { 0x17, 0x0b, 0x31, 0x30, 0x30, 0x31, 0x30, 0x31, 0x30, 0x38, 0x33, 0x30, 0x5a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } },
    { 1924936200, { 0x17, 0x0b, 0x33, 0x30, 0x31, 0x32, 0x33, 0x31, 0x30, 0x38, 0x33, 0x30, 0x5a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } },
    { 1224082980, { 0x17, 0x0b, 0x30, 0x38, 0x31, 0x30, 0x31, 0x35, 0x31, 0x35, 0x30, 0x33, 0x5a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } },
    /* UTC-TIME in form YYMMDDhhmmss[+\-]hhmm */
    { 1262327400, { 0x17, 0x11, 0x31, 0x30, 0x30, 0x31, 0x30, 0x31, 0x30, 0x38, 0x33, 0x30, 0x30, 0x30, 0x2b, 0x30, 0x32, 0x30, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } },
    { 1924900200, { 0x17, 0x11, 0x33, 0x30, 0x31, 0x32, 0x33, 0x31, 0x30, 0x36, 0x33, 0x30, 0x30, 0x30, 0x2b, 0x30, 0x38, 0x30, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } },
    { 1224126221, { 0x17, 0x11, 0x30, 0x38, 0x31, 0x30, 0x31, 0x35, 0x32, 0x33, 0x30, 0x33, 0x34, 0x31, 0x2d, 0x30, 0x34, 0x30, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } },

    /* GENERALIZED-TIME */
    {  978296399, { 0x18, 0x13, 0x32, 0x30, 0x30, 0x30, 0x31, 0x32, 0x33, 0x31, 0x32, 0x30, 0x35, 0x39, 0x35, 0x39, 0x2e, 0x39, 0x39, 0x39, 0x5a, 0x00, 0x00, 0x00, 0x00 } },
    {  978289199, { 0x18, 0x17, 0x32, 0x30, 0x30, 0x30, 0x31, 0x32, 0x33, 0x31, 0x32, 0x30, 0x35, 0x39, 0x35, 0x39, 0x2e, 0x39, 0x39, 0x39, 0x2b, 0x30, 0x32, 0x30, 0x30 } },
    {  978289199, { 0x18, 0x13, 0x32, 0x30, 0x30, 0x30, 0x31, 0x32, 0x33, 0x31, 0x32, 0x30, 0x35, 0x39, 0x35, 0x39, 0x2b, 0x30, 0x32, 0x30, 0x30, 0x00, 0x00, 0x00, 0x00 } },
    {  978289140, { 0x18, 0x11, 0x32, 0x30, 0x30, 0x30, 0x31, 0x32, 0x33, 0x31, 0x32, 0x30, 0x35, 0x39, 0x2b, 0x30, 0x32, 0x30, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } },
    {  978285600, { 0x18, 0x0f, 0x32, 0x30, 0x30, 0x30, 0x31, 0x32, 0x33, 0x31, 0x32, 0x30, 0x2b, 0x30, 0x32, 0x30, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } },
  };
  ruint i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    RAsn1BinDecoder * dec;
    RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
    ruint64 res;

    r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER,
            cases[i].data, sizeof (cases[i].data))), !=, NULL);
    r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);

    r_assert_cmpint (r_asn1_bin_tlv_parse_time (&tlv, &res), ==, R_ASN1_DECODER_OK);
    r_assert_cmpuint (res, ==, cases[i].expected);
    r_asn1_bin_decoder_unref (dec);
  }
}
RTEST_END;

RTEST (rasn1der, x500_distinguished_name, RTEST_FAST)
{
  static ruint8 der_encoded[] = { 0x30, 0x43,
    0x31, 0x13, 0x30, 0x11,
      /* oid 0.9.2342.19200300.100.1.25 */
      0x06, 0x0a, 0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x19,
      0x16, 0x03, 0x63, 0x6f, 0x6d, /* "com" */
    0x31, 0x17, 0x30, 0x15,
      /* oid 0.9.2342.19200300.100.1.25 */
      0x06, 0x0a, 0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x19,
      0x16, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, /* "example" */
    0x31, 0x13, 0x30, 0x11,
      0x06, 0x03, 0x55, 0x04, 0x03, /* oid 2.5.4.3 */
      /* "Example CA" */
      0x13, 0x0a, 0x45, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x20, 0x43, 0x41
  };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  rchar * dn;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER,
          der_encoded, sizeof (der_encoded))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);

  r_assert_cmpint (r_asn1_bin_tlv_parse_distinguished_name (dec, &tlv, &dn), ==,
      R_ASN1_DECODER_EOS);
  r_assert_cmpstr (dn, ==, "CN=Example CA,DC=example,DC=com");
  r_free (dn);

  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

/* Names of one attribute. RFC 4514 section 2.4 has a form for a type without a name, and for a
 * value that isn't text. Text that looks like it, or that ends early, mustn't pass for another. */
static const struct { const rchar * oid, * value, * name; } r_test_x500_attributes[] = {
  { "060355040a",               "0c0161",     "O=a" },
  { "060355040a",               "0c00",       "O=" },
  { "0603550405",               "13023132",   "serialNumber=12" },
  { "060355042e",               "130161",     "dnQualifier=a" },
  { "0603550461",               "0c0161",     "organizationIdentifier=a" },
  { "06092a864886f70d010901",   "1603614062", "emailAddress=a@b" },
  { "06022a03",                 "0c0161",     "1.2.3=#0c0161" },
  { "06022a03",                 "020105",     "1.2.3=#020105" },
  { "0603550403",               "1e020061",   "CN=#1e020061" },
  { "0603550403",               "0c03610062", "CN=#0c03610062" },
  { "0603550403",               "0c03233061", "CN=\\#0a" },
  /* The characters that are escaped, wherever they are, or at the start and the end */
  { "0603550403",               "0c05612c4f3d62",           "CN=a\\,O=b" },
  { "0603550403",               "0c08222b2c3b3c3e5c3d",     "CN=\\\"\\+\\,\\;\\<\\>\\\\=" },
  { "0603550403",               "0c0720206120622020",       "CN=\\  a b \\ " },
  { "0603550403",               "0c0120",                   "CN=\\ " },
  { "0603550403",               "0c03612362",               "CN=a#b" },
  { "0603550403",               "0c02c3a9",                 "CN=\xc3\xa9" },
  /* Not UTF-8, which the name is */
  { "0603550403",               "0c0261ff",                 "CN=#0c0261ff" },
  { "0603550403",               "1601e9",                   "CN=#1601e9" },
  /* Tags that only look like that of a string */
  { "0603550403",               "930161",                   "CN=#930161" },
  { "0603550403",               "2c030c0161",               "CN=#2c030c0161" },
};

RTEST_LOOP (rasn1der, x500_distinguished_name_attribute, RTEST_FAST, 0, R_N_ELEMENTS (r_test_x500_attributes))
{
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  RAsn1DecoderStatus ret;
  ruint8 der[64], * oid, * value;
  rsize oidsize, valsize;
  rchar * dn;

  r_assert_cmpptr ((oid = r_str_hex_mem (r_test_x500_attributes[__i].oid, &oidsize)), !=, NULL);
  r_assert_cmpptr ((value = r_str_hex_mem (r_test_x500_attributes[__i].value, &valsize)), !=, NULL);
  der[0] = 0x30; der[1] = (ruint8) (oidsize + valsize + 4);
  der[2] = 0x31; der[3] = (ruint8) (oidsize + valsize + 2);
  der[4] = 0x30; der[5] = (ruint8) (oidsize + valsize);
  r_memcpy (der + 6, oid, oidsize);
  r_memcpy (der + 6 + oidsize, value, valsize);
  r_free (value);
  r_free (oid);

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, der, 6 + oidsize + valsize)), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  ret = r_asn1_bin_tlv_parse_distinguished_name (dec, &tlv, &dn);
  r_assert (R_ASN1_DECODER_STATUS_SUCCESS (ret));
  r_assert_cmpstr (dn, ==, r_test_x500_attributes[__i].name);
  r_free (dn);
  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

RTEST (rasn1der, parse_bit_string, RTEST_FAST)
{
  static ruint8 der_encoded[] = { 0x03, 0x02, 0x04, 0xf0 };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  RBitset * bitset = NULL;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER,
          der_encoded, sizeof (der_encoded))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);

  r_assert_cmpuint (tlv.len, ==, 2);
  r_assert_cmpint (r_asn1_bin_tlv_parse_bit_string (&tlv, &bitset), ==,
      R_ASN1_DECODER_OK);
  r_assert_cmpptr (bitset, !=, NULL);
  r_assert_cmpuint (bitset->bits, ==, 4);
  r_assert_cmpuint (r_bitset_popcount (bitset), ==, 4);
  r_free (bitset);

  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

RTEST (rasn1der, parse_integer_small, RTEST_FAST)
{
  static const ruint8 int_u8[] = { 0x02, 0x01, 0x02 };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  ruint bits;
  rboolean unsign;
  rint32 i32;
  ruint32 u32;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, int_u8, sizeof (int_u8))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);

  r_assert_cmpint (R_ASN1_DECODER_OK, ==,
      r_asn1_bin_tlv_parse_integer_bits (&tlv, &bits, &unsign));
  r_assert_cmpuint (bits, ==, 8);
  r_assert (unsign);
  r_assert_cmpint (R_ASN1_DECODER_OK, ==,
      r_asn1_bin_tlv_parse_integer_i32 (&tlv, &i32));
  r_assert_cmpint (i32, ==, 2);
  r_assert_cmpint (R_ASN1_DECODER_OK, ==,
      r_asn1_bin_tlv_parse_integer_u32 (&tlv, &u32));
  r_assert_cmpuint (u32, ==, 2);

  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

RTEST (rasn1der, parse_integer_negative, RTEST_FAST)
{
  /* Various negative integers including INT32_MIN / INT64_MIN, plus
   * a negative i64 whose magnitude exceeds RINT32_MAX (which the
   * original (rint32) cast in parse_integer_i64 would truncate). */
  static const struct {
    rint64 expected;
    rsize size;
    ruint8 data[12];
  } cases[] = {
    /* -1 */
    {                       -1, 3,  { 0x02, 0x01, 0xff } },
    /* -128 */
    {                     -128, 3,  { 0x02, 0x01, 0x80 } },
    /* -1000: 0xFC 0x18 */
    {                    -1000, 4,  { 0x02, 0x02, 0xfc, 0x18 } },
    /* INT32_MIN = -2^31 = 0x80 00 00 00 */
    {              -2147483647LL - 1, 6,
                                    { 0x02, 0x04, 0x80, 0x00, 0x00, 0x00 } },
    /* -4294967296 = -2^32, encoded as FF 00 00 00 00 (5 bytes) */
    {              -4294967296LL, 7,
                                    { 0x02, 0x05, 0xff, 0x00, 0x00, 0x00, 0x00 } },
  };
  ruint i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    RAsn1BinDecoder * dec;
    RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
    rint64 v64 = 0;

    r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER,
            cases[i].data, cases[i].size)), !=, NULL);
    r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);

    r_assert_cmpint (r_asn1_bin_tlv_parse_integer_i64 (&tlv, &v64),
        ==, R_ASN1_DECODER_OK);
    r_assert_cmpint (v64, ==, cases[i].expected);

    /* i32 path: only the values that fit. */
    if (cases[i].expected >= -2147483647LL - 1) {
      rint32 v32 = 0;
      r_assert_cmpint (r_asn1_bin_tlv_parse_integer_i32 (&tlv, &v32),
          ==, R_ASN1_DECODER_OK);
      r_assert_cmpint (v32, ==, (rint32)cases[i].expected);
    }

    r_asn1_bin_decoder_unref (dec);
  }
}
RTEST_END;

RTEST (rasn1der, parse_integer_mpint_negative, RTEST_FAST)
{
  /* Negative two's-complement INTEGER values must decode into an mpint
   * with the sign flag set and the correct magnitude (instead of the
   * old OVERFLOW return). */
  static const struct {
    rsize size;
    ruint8 data[12];
    const rchar * magnitude;  /* decimal string of |value| */
  } cases[] = {
    /* -1 */
    { 3, { 0x02, 0x01, 0xff }, "1" },
    /* -128 */
    { 3, { 0x02, 0x01, 0x80 }, "128" },
    /* -1000: 0xFC 0x18 */
    { 4, { 0x02, 0x02, 0xfc, 0x18 }, "1000" },
    /* INT32_MIN = -2^31 = 0x80 00 00 00 */
    { 6, { 0x02, 0x04, 0x80, 0x00, 0x00, 0x00 }, "2147483648" },
    /* -2^40 = 0xFF 00 00 00 00 00 (high bit set, six bytes) */
    { 8, { 0x02, 0x06, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00 },
      "1099511627776" },
  };
  ruint i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    RAsn1BinDecoder * dec;
    RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
    rmpint v, expected;
    rchar * actual_str;

    r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER,
            cases[i].data, cases[i].size)), !=, NULL);
    r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);

    r_mpint_init (&v);
    r_assert_cmpint (r_asn1_bin_tlv_parse_integer_mpint (&tlv, &v),
        ==, R_ASN1_DECODER_OK);
    r_assert_cmpuint (v.sign, ==, 1);

    r_mpint_init_str (&expected, cases[i].magnitude, NULL, 10);
    /* expected.sign is 0 (positive); compare absolute magnitudes via ucmp. */
    r_assert_cmpint (r_mpint_ucmp (&v, &expected), ==, 0);

    actual_str = r_mpint_to_str (&v);
    r_free (actual_str);

    r_mpint_clear (&v);
    r_mpint_clear (&expected);
    r_asn1_bin_decoder_unref (dec);
  }
}
RTEST_END;

RTEST (rasn1der, parse_integer_mpint_keeps_secure_flag, RTEST_FAST)
{
  static const ruint8 pos[] = { 0x02, 0x02, 0x12, 0x34 };
  static const ruint8 neg[] = { 0x02, 0x02, 0xff, 0x7f };
  static const struct { const ruint8 * der; rsize size; rint32 v; } cases[] = {
    { pos, sizeof (pos), 0x1234 },
    { neg, sizeof (neg), -129 },
  };
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    RAsn1BinDecoder * dec;
    RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
    rmpint plain, secure;

    r_mpint_init (&plain);
    r_mpint_init_secure (&secure);

    r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER,
            cases[i].der, cases[i].size)), !=, NULL);
    r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
    r_assert_cmpint (r_asn1_bin_tlv_parse_integer_mpint (&tlv, &plain), ==, R_ASN1_DECODER_OK);
    r_assert_cmpint (r_asn1_bin_tlv_parse_integer_mpint (&tlv, &secure), ==, R_ASN1_DECODER_OK);

    r_assert_cmpint (r_mpint_cmp_i32 (&plain, cases[i].v), ==, 0);
    r_assert_cmpint (r_mpint_cmp_i32 (&secure, cases[i].v), ==, 0);
    r_assert_cmpuint (plain.flags & R_MPINT_FLAG_SECURE_CLEAR, ==, 0);
    r_assert_cmpuint (secure.flags & R_MPINT_FLAG_SECURE_CLEAR, !=, 0);

    r_mpint_clear (&plain);
    r_mpint_clear (&secure);
    r_asn1_bin_decoder_unref (dec);
  }
}
RTEST_END;

RTEST (rasn1der, parse_integer_mpint_too_large, RTEST_FAST)
{
  /* 262148 content octets, whose digit count wraps to 1 in 16 bits. */
  static const ruint8 hdr[] = { 0x02, 0x83, 0x04, 0x00, 0x04 };
  const rsize size = sizeof (hdr) + 262148;
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  ruint8 * data;
  rmpint v;

  r_assert_cmpptr ((data = r_malloc (size)), !=, NULL);
  r_memset (data, 0x7f, size);
  r_memcpy (data, hdr, sizeof (hdr));

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, data, size)), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpuint (tlv.len, ==, 262148);

  r_mpint_init (&v);
  r_assert_cmpint (r_asn1_bin_tlv_parse_integer_mpint (&tlv, &v), ==, R_ASN1_DECODER_OVERFLOW);
  r_mpint_clear (&v);

  r_asn1_bin_decoder_unref (dec);
  r_free (data);
}
RTEST_END;

/* Two digits are a year of 1950 to 2049, and what is before 1970 is 0. If it were later, a
 * certificate that ended then would be good for decades. */
RTEST (rasn1der, parse_time_first_and_last, RTEST_FAST)
{
  static const struct { const rchar * str; ruint8 id; ruint64 expected; } cases[] = {
    { "491231235959Z",        R_ASN1_ID_UTC_TIME,         RUINT64_CONSTANT (2524607999) },
    { "500101000000Z",        R_ASN1_ID_UTC_TIME,         0 },
    { "691231235959Z",        R_ASN1_ID_UTC_TIME,         0 },
    { "600101000000+0100",    R_ASN1_ID_UTC_TIME,         0 },
    { "700101000001Z",        R_ASN1_ID_UTC_TIME,         1 },
    { "700101003000+0100",    R_ASN1_ID_UTC_TIME,         0 },
    { "700101013000+0100",    R_ASN1_ID_UTC_TIME,         1800 },
    { "700101000000-0100",    R_ASN1_ID_UTC_TIME,         3600 },
    { "240229000000Z",        R_ASN1_ID_UTC_TIME,         1709164800 },
    { "00010101000000Z",      R_ASN1_ID_GENERALIZED_TIME, 0 },
    { "19600101000000+0100",  R_ASN1_ID_GENERALIZED_TIME, 0 },
    { "99991231235959Z",      R_ASN1_ID_GENERALIZED_TIME, RUINT64_CONSTANT (253402300799) },
  };
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    RAsn1BinDecoder * dec;
    RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
    ruint8 der[32];
    const rsize size = r_strlen (cases[i].str);
    ruint64 res;

    der[0] = cases[i].id;
    der[1] = (ruint8)size;
    r_memcpy (der + 2, cases[i].str, size);
    r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, der, size + 2)), !=, NULL);
    r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
    r_assert_cmpint (r_asn1_bin_tlv_parse_time (&tlv, &res), ==, R_ASN1_DECODER_OK);
    r_assert_cmpuint (res, ==, cases[i].expected);
    r_asn1_bin_decoder_unref (dec);
  }
}
RTEST_END;

RTEST (rasn1der, parse_time_out_of_range, RTEST_FAST)
{
  /* Hour, minute, second, and timezone offset components have spec
   * ranges that the parser must reject when violated. *time must not
   * be written on the error path. */
  static const struct {
    rsize size;
    ruint8 data[20];
  } cases[] = {
    /* UTC-TIME hh=25 (>= 24): 250101253000Z */
    { 15, { 0x17, 0x0d, '2','5','0','1','0','1','2','5','3','0','0','0','Z' } },
    /* UTC-TIME mm=60 (>= 60): 100101086000Z */
    { 15, { 0x17, 0x0d, '1','0','0','1','0','1','0','8','6','0','0','0','Z' } },
    /* UTC-TIME ss=60 (>= 60): 100101083060Z */
    { 15, { 0x17, 0x0d, '1','0','0','1','0','1','0','8','3','0','6','0','Z' } },
    /* UTC-TIME offset hd=25 (>= 24): 100101083000+2500 */
    { 19, { 0x17, 0x11, '1','0','0','1','0','1','0','8','3','0','0','0',
            '+','2','5','0','0' } },
    /* UTC-TIME offset md=60 (>= 60): 100101083000+0260 */
    { 19, { 0x17, 0x11, '1','0','0','1','0','1','0','8','3','0','0','0',
            '+','0','2','6','0' } },
    /* Dates that there aren't: 251301, 250001, 250229, 250431 and 250100 */
    { 15, { 0x17, 0x0d, '2','5','1','3','0','1','0','8','3','0','0','0','Z' } },
    { 15, { 0x17, 0x0d, '2','5','0','0','0','1','0','8','3','0','0','0','Z' } },
    { 15, { 0x17, 0x0d, '2','5','0','2','2','9','0','8','3','0','0','0','Z' } },
    { 15, { 0x17, 0x0d, '2','5','0','4','3','1','0','8','3','0','0','0','Z' } },
    { 15, { 0x17, 0x0d, '2','5','0','1','0','0','0','8','3','0','0','0','Z' } },
  };
  ruint i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    RAsn1BinDecoder * dec;
    RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
    ruint64 res = 0xdeadbeef;

    r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER,
            cases[i].data, cases[i].size)), !=, NULL);
    r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
    r_assert_cmpint (r_asn1_bin_tlv_parse_time (&tlv, &res), !=, R_ASN1_DECODER_OK);
    r_assert_cmpuint (res, ==, 0xdeadbeef);
    r_asn1_bin_decoder_unref (dec);
  }
}
RTEST_END;

/* Only what is in the element is read, and only digits are taken for numbers. */
RTEST (rasn1der, parse_time_syntax, RTEST_FAST)
{
  static const struct { ruint8 id; const rchar * str; RAsn1DecoderStatus res; ruint64 expected; } cases[] = {
    { R_ASN1_ID_UTC_TIME,         "9604221000",            R_ASN1_DECODER_OK, 830167200 },
    { R_ASN1_ID_UTC_TIME,         "9604221000+0130",       R_ASN1_DECODER_OK, 830161800 },
    { R_ASN1_ID_UTC_TIME,         "960422100",             R_ASN1_DECODER_OVERFLOW, 0 },
    { R_ASN1_ID_UTC_TIME,         "",                      R_ASN1_DECODER_OVERFLOW, 0 },
    { R_ASN1_ID_UTC_TIME,         "25 1 1 1 1 1Z",         R_ASN1_DECODER_OVERFLOW, 0 },
    { R_ASN1_ID_UTC_TIME,         "25+1+1+1+1+1Z",         R_ASN1_DECODER_OVERFLOW, 0 },
    { R_ASN1_ID_UTC_TIME,         "2501011010 1Z",         R_ASN1_DECODER_OVERFLOW, 0 },
    { R_ASN1_ID_UTC_TIME,         "250101101001+ 1 1",     R_ASN1_DECODER_OVERFLOW, 0 },
    { R_ASN1_ID_UTC_TIME,         "250101101001 0100",     R_ASN1_DECODER_WRONG_TYPE, 0 },
    { R_ASN1_ID_UTC_TIME,         "250101101001ZZ",        R_ASN1_DECODER_OVERFLOW, 0 },
    { R_ASN1_ID_GENERALIZED_TIME, "20250101",              R_ASN1_DECODER_OVERFLOW, 0 },
    { R_ASN1_ID_GENERALIZED_TIME, " 202 1 1 1Z",           R_ASN1_DECODER_OVERFLOW, 0 },
    { R_ASN1_ID_GENERALIZED_TIME, "2025010110",            R_ASN1_DECODER_PARSE_ERROR, 0 },
    { R_ASN1_ID_GENERALIZED_TIME, "202501011001",          R_ASN1_DECODER_PARSE_ERROR, 0 },
    { R_ASN1_ID_GENERALIZED_TIME, "20250101100101",        R_ASN1_DECODER_PARSE_ERROR, 0 },
    { R_ASN1_ID_GENERALIZED_TIME, "20250101100101.5",      R_ASN1_DECODER_PARSE_ERROR, 0 },
    { R_ASN1_ID_GENERALIZED_TIME, "20250101100101.Z",      R_ASN1_DECODER_OVERFLOW, 0 },
    { R_ASN1_ID_GENERALIZED_TIME, "2025010110010Z",        R_ASN1_DECODER_OVERFLOW, 0 },
    { R_ASN1_ID_GENERALIZED_TIME, "20250101100101.5Z",     R_ASN1_DECODER_OK, 1735725661 },
    { R_ASN1_ID_GENERALIZED_TIME, "20250101100101.0625-0100", R_ASN1_DECODER_OK, 1735729261 },
  };
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    const rsize size = r_strlen (cases[i].str);
    ruint8 * buf = r_malloc (size + 2);
    RAsn1BinDecoder * dec;
    RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
    ruint64 t = 0;

    r_assert_cmpptr (buf, !=, NULL);
    buf[0] = cases[i].id;
    buf[1] = (ruint8)size;
    r_memcpy (buf + 2, cases[i].str, size);
    r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, buf, size + 2)), !=, NULL);
    r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
    r_assert_cmpint (r_asn1_bin_tlv_parse_time (&tlv, &t), ==, cases[i].res);
    r_assert_cmpuint (t, ==, cases[i].expected);
    r_asn1_bin_decoder_unref (dec);
    r_free (buf);
  }
}
RTEST_END;

RTEST (rasn1der, parse_time_generalized_local, RTEST_FAST)
{
  /* GeneralizedTime with Z (UTC) or a +/-hhmm offset resolves to an
   * instant; a bare value with no zone is ambiguous and is rejected. */
  static const ruint8 gt_utc[] = { 0x18, 0x0f,
      '2','0','2','3','1','2','0','1','0','8','3','0','0','0','Z' };
  static const ruint8 gt_offset[] = { 0x18, 0x13,
      '2','0','2','3','1','2','0','1','0','8','3','0','0','0','+','0','1','0','0' };
  static const ruint8 gt_local[] = { 0x18, 0x0a,
      '2','0','2','3','1','2','0','1','0','8' };
  static const struct { const ruint8 * der; rsize len; RAsn1DecoderStatus exp; }
  cases[] = {
    { gt_utc,    sizeof (gt_utc),    R_ASN1_DECODER_OK },
    { gt_offset, sizeof (gt_offset), R_ASN1_DECODER_OK },
    { gt_local,  sizeof (gt_local),  R_ASN1_DECODER_PARSE_ERROR },
  };
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    RAsn1BinDecoder * dec;
    RAsn1BinTLV tlv = (RAsn1BinTLV)R_ASN1_BIN_TLV_INIT;
    ruint64 t = 0;

    r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER,
            cases[i].der, cases[i].len)), !=, NULL);
    r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
    r_assert (R_ASN1_BIN_TLV_ID_IS_TAG (&tlv, R_ASN1_ID_GENERALIZED_TIME));
    r_assert_cmpint (r_asn1_bin_tlv_parse_time (&tlv, &t), ==, cases[i].exp);
    r_asn1_bin_decoder_unref (dec);
  }
}
RTEST_END;

RTEST (rasn1der, parse_empty_bit_string, RTEST_FAST)
{
  /* BIT STRING with zero content bytes. parse_bit_string_bits used
   * to dereference tlv->value[0] unconditionally and compute
   * (tlv->len - 1) * 8 - value[0] which wraps when tlv->len == 0. */
  static const ruint8 encoded[] = { 0x03, 0x00 };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  rsize bits;
  RBitset * bitset = NULL;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER,
          encoded, sizeof (encoded))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert (R_ASN1_BIN_TLV_ID_IS_TAG (&tlv, R_ASN1_ID_BIT_STRING));
  r_assert_cmpuint (tlv.len, ==, 0);

  r_assert_cmpint (r_asn1_bin_tlv_parse_bit_string_bits (&tlv, &bits),
      !=, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_tlv_parse_bit_string (&tlv, &bitset),
      !=, R_ASN1_DECODER_OK);
  r_assert_cmpptr (bitset, ==, NULL);

  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

RTEST (rasn1der, parse_oid_malformed, RTEST_FAST)
{
  /* Three malformed OID encodings the parser must reject. */
  static const ruint8 empty[]      = { 0x06, 0x00 };
  static const ruint8 trailing_c[] = { 0x06, 0x01, 0x80 };
  static const ruint8 all_c[]      = { 0x06, 0x03, 0x80, 0x80, 0x80 };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv;
  ruint32 v[8];
  rsize n;

  tlv = (RAsn1BinTLV)R_ASN1_BIN_TLV_INIT;
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER,
          empty, sizeof (empty))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert (R_ASN1_BIN_TLV_ID_IS_TAG (&tlv, R_ASN1_ID_OBJECT_IDENTIFIER));
  n = R_N_ELEMENTS (v);
  r_assert_cmpint (r_asn1_bin_tlv_parse_oid (&tlv, v, &n), !=, R_ASN1_DECODER_OK);
  r_asn1_bin_decoder_unref (dec);

  tlv = (RAsn1BinTLV)R_ASN1_BIN_TLV_INIT;
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER,
          trailing_c, sizeof (trailing_c))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert (R_ASN1_BIN_TLV_ID_IS_TAG (&tlv, R_ASN1_ID_OBJECT_IDENTIFIER));
  n = R_N_ELEMENTS (v);
  r_assert_cmpint (r_asn1_bin_tlv_parse_oid (&tlv, v, &n), !=, R_ASN1_DECODER_OK);
  r_asn1_bin_decoder_unref (dec);

  tlv = (RAsn1BinTLV)R_ASN1_BIN_TLV_INIT;
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER,
          all_c, sizeof (all_c))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert (R_ASN1_BIN_TLV_ID_IS_TAG (&tlv, R_ASN1_ID_OBJECT_IDENTIFIER));
  n = R_N_ELEMENTS (v);
  r_assert_cmpint (r_asn1_bin_tlv_parse_oid (&tlv, v, &n), !=, R_ASN1_DECODER_OK);
  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

/* An OID has one encoding, and there is no limit to its components, only to each of them. */
static const struct { const rchar * der, * dot; RAsn1DecoderStatus ret; } r_test_asn1_oids[] = {
  { "06022a03", "1.2.3", R_ASN1_DECODER_OK },
  { "06022a00", "1.2.0", R_ASN1_DECODER_OK },
  { "060488378100", "2.999.128", R_ASN1_DECODER_OK },
  { "06062a8fffffff7f", "1.2.4294967295", R_ASN1_DECODER_OK },
  { "06062a9080808000", "1.2.4294967296", R_ASN1_DECODER_OK },
  { "06062a83dceb9400", "1.2.1000000000", R_ASN1_DECODER_OK },
  { "060b2a8df0add6babb90800503", "1.2.1000000000000000005.3", R_ASN1_DECODER_OK },
  { "06146983ffffffffffffffffffffffffffffffffff7f", "2.25.340282366920938463463374607431768211455", R_ASN1_DECODER_OK },
  { "06138480808080808080808080808080808080804f", "2.340282366920938463463374607431768211455", R_ASN1_DECODER_OK },
  { "060583dceb9450", "2.1000000000", R_ASN1_DECODER_OK },
  { "060583dceb9400", "2.999999920", R_ASN1_DECODER_OK },
  { "060127", "0.39", R_ASN1_DECODER_OK },
  { "060128", "1.0", R_ASN1_DECODER_OK },
  { "06014f", "1.39", R_ASN1_DECODER_OK },
  { "060150", "2.0", R_ASN1_DECODER_OK },
  { "06017f", "2.47", R_ASN1_DECODER_OK },
  { "06028100", "2.48", R_ASN1_DECODER_OK },
  { "06047f7f7f7f", "2.47.127.127.127", R_ASN1_DECODER_OK },
  { "06412affffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "1.2.726838724295606890549323807888004534353641360687318060281490199180639288113397923326191050713763565560762521606266177933534601628614655", R_ASN1_DECODER_OK },
  { "0640ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "2.726838724295606890549323807888004534353641360687318060281490199180639288113397923326191050713763565560762521606266177933534601628614575", R_ASN1_DECODER_OK },
  { "06422a8180808080808080808080808080808080808080808080808080808080808080808080808080808080808080808080808080808080808080808080808080808000", NULL, R_ASN1_DECODER_OVERFLOW },
  { "06418180808080808080808080808080808080808080808080808080808080808080808080808080808080808080808080808080808080808080808080808080808000", NULL, R_ASN1_DECODER_OVERFLOW },
  { "061d2a030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e",
    "1.2.3.4.5.6.7.8.9.10.11.12.13.14.15.16.17.18.19.20.21.22.23.24.25.26.27.28.29.30", R_ASN1_DECODER_OK },
  { "06032a8003", NULL, R_ASN1_DECODER_PARSE_ERROR },
  { "06042a808003", NULL, R_ASN1_DECODER_PARSE_ERROR },
  { "0603802a03", NULL, R_ASN1_DECODER_PARSE_ERROR },
  { "06042a038000", NULL, R_ASN1_DECODER_PARSE_ERROR },
  { "06022a83", NULL, R_ASN1_DECODER_PARSE_ERROR },
  { "0600", NULL, R_ASN1_DECODER_PARSE_ERROR },
  { "04022a03", NULL, R_ASN1_DECODER_WRONG_TYPE },
};

RTEST_LOOP (rasn1der, parse_oid_to_dot, RTEST_FAST, 0, R_N_ELEMENTS (r_test_asn1_oids))
{
  const rchar * expected = r_test_asn1_oids[__i].dot;
  rchar unset[] = "unset";
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  RAsn1DecoderStatus ret;
  ruint8 * der;
  rsize size;
  rchar * dot = unset;

  r_assert_cmpptr ((der = r_str_hex_mem (r_test_asn1_oids[__i].der, &size)), !=, NULL);
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new_with_data (R_ASN1_DER, der, size)), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  ret = r_asn1_bin_tlv_parse_oid_to_dot (&tlv, &dot);
  r_assert_cmpint (ret, ==, r_test_asn1_oids[__i].ret);
  if (expected != NULL) {
    r_assert_cmpstr (dot, ==, expected);
    r_free (dot);
  } else {
    r_assert_cmpptr (dot, ==, unset);
  }
  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

RTEST (rasn1der, parse_empty_integer, RTEST_FAST)
{
  /* An INTEGER TLV with length 0 is malformed per spec, but the
   * decoder currently accepts it. Parse functions must not read
   * tlv->value[0] when tlv->len is 0. */
  static const ruint8 encoded[] = { 0x02, 0x00 };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  rint32 i32;
  ruint32 u32;
  rint64 i64;
  ruint64 u64;
  ruint bits;
  rboolean unsign;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER,
          encoded, sizeof (encoded))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert (R_ASN1_BIN_TLV_ID_IS_TAG (&tlv, R_ASN1_ID_INTEGER));
  r_assert_cmpuint (tlv.len, ==, 0);

  r_assert_cmpint (r_asn1_bin_tlv_parse_integer_bits (&tlv, &bits, &unsign),
      !=, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_tlv_parse_integer_i32 (&tlv, &i32),
      !=, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_tlv_parse_integer_u32 (&tlv, &u32),
      !=, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_tlv_parse_integer_i64 (&tlv, &i64),
      !=, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_tlv_parse_integer_u64 (&tlv, &u64),
      !=, R_ASN1_DECODER_OK);

  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

RTEST (rasn1der, length_long_form_truncated, RTEST_FAST)
{
  /* Long-form length declares N value-bytes follow, but the buffer
   * has fewer than N trailing bytes. The decoder must reject without
   * reading past the end of the input. */
  static const ruint8 trunc_1[] = { 0x04, 0x81 };
  static const ruint8 trunc_2[] = { 0x04, 0x82, 0x00 };
  static const ruint8 trunc_4[] = { 0x04, 0x84, 0x00, 0x00, 0x00 };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv;

  tlv = (RAsn1BinTLV)R_ASN1_BIN_TLV_INIT;
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER,
          trunc_1, sizeof (trunc_1))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OVERFLOW);
  r_asn1_bin_decoder_unref (dec);

  tlv = (RAsn1BinTLV)R_ASN1_BIN_TLV_INIT;
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER,
          trunc_2, sizeof (trunc_2))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OVERFLOW);
  r_asn1_bin_decoder_unref (dec);

  tlv = (RAsn1BinTLV)R_ASN1_BIN_TLV_INIT;
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER,
          trunc_4, sizeof (trunc_4))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OVERFLOW);
  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

RTEST (rasn1der, parse_integer_unsigned_16, RTEST_FAST)
{
  static const ruint8 int_s8[] = { 0x02, 0x02, 0xc0, 0xff };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  ruint bits;
  rboolean unsign;
  rint32 i32;
  ruint32 u32;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, int_s8, sizeof (int_s8))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);

  r_assert_cmpint (R_ASN1_DECODER_OK, ==,
      r_asn1_bin_tlv_parse_integer_bits (&tlv, &bits, &unsign));
  r_assert_cmpuint (bits, ==, 16);
  r_assert (!unsign);
  r_assert_cmpint (R_ASN1_DECODER_OK, ==,
      r_asn1_bin_tlv_parse_integer_i32 (&tlv, &i32));
  r_assert_cmpint (i32, ==, -16129);
  r_assert_cmpint (R_ASN1_DECODER_OVERFLOW, ==,
      r_asn1_bin_tlv_parse_integer_u32 (&tlv, &u32));

  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

RTEST (rasn1der, parse_integer_unsigned_64_full, RTEST_FAST)
{
  static const ruint8 int_64[] = { 0x02, 0x09, 0x00, 0x83, 0x72, 0x37, 0xd9, 0xef, 0x01, 0xd1, 0x2f };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  ruint bits;
  rboolean unsign;
  rint32 i32;
  ruint32 u32;
  rint64 i64;
  ruint64 u64;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, int_64, sizeof (int_64))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);

  r_assert_cmpint (R_ASN1_DECODER_OK, ==,
      r_asn1_bin_tlv_parse_integer_bits (&tlv, &bits, &unsign));
  r_assert_cmpuint (bits, ==, 64);
  r_assert (unsign);
  r_assert_cmpint (R_ASN1_DECODER_OVERFLOW, ==,
      r_asn1_bin_tlv_parse_integer_i32 (&tlv, &i32));
  r_assert_cmpint (R_ASN1_DECODER_OVERFLOW, ==,
      r_asn1_bin_tlv_parse_integer_u32 (&tlv, &u32));
  r_assert_cmpint (R_ASN1_DECODER_OVERFLOW, ==,
      r_asn1_bin_tlv_parse_integer_i64 (&tlv, &i64));
  r_assert_cmpint (R_ASN1_DECODER_OK, ==,
      r_asn1_bin_tlv_parse_integer_u64 (&tlv, &u64));
  r_assert_cmpuint (u64, ==, RUINT64_CONSTANT (9471694375470879023));

  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

RTEST (rasn1der, parse_string, RTEST_FAST)
{
  /* "hello" encoded as a UTF8String, a PrintableString and an IA5String,
   * each driving r_asn1_bin_tlv_parse_string.  Non-string TLVs should
   * be rejected, and NULL inputs return INVALID_ARG without crashing. */
  static const ruint8 utf8_hello[]     = { 0x0c, 0x05, 'h', 'e', 'l', 'l', 'o' };
  static const ruint8 print_hello[]    = { 0x13, 0x05, 'h', 'e', 'l', 'l', 'o' };
  static const ruint8 ia5_hello[]      = { 0x16, 0x05, 'h', 'e', 'l', 'l', 'o' };
  static const ruint8 bool_true[]      = { 0x01, 0x01, 0xff };
  static const ruint8 utf8_empty[]     = { 0x0c, 0x00 };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv;
  rchar * str;

  /* UTF8String. */
  tlv = (RAsn1BinTLV)R_ASN1_BIN_TLV_INIT;
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, utf8_hello, sizeof (utf8_hello))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_tlv_parse_string (&tlv, &str), ==, R_ASN1_DECODER_OK);
  r_assert_cmpstr (str, ==, "hello");
  r_free (str);
  r_asn1_bin_decoder_unref (dec);

  /* PrintableString. */
  tlv = (RAsn1BinTLV)R_ASN1_BIN_TLV_INIT;
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, print_hello, sizeof (print_hello))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_tlv_parse_string (&tlv, &str), ==, R_ASN1_DECODER_OK);
  r_assert_cmpstr (str, ==, "hello");
  r_free (str);
  r_asn1_bin_decoder_unref (dec);

  /* IA5String. */
  tlv = (RAsn1BinTLV)R_ASN1_BIN_TLV_INIT;
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, ia5_hello, sizeof (ia5_hello))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_tlv_parse_string (&tlv, &str), ==, R_ASN1_DECODER_OK);
  r_assert_cmpstr (str, ==, "hello");
  r_free (str);
  r_asn1_bin_decoder_unref (dec);

  /* Empty UTF8String -> empty C string. */
  tlv = (RAsn1BinTLV)R_ASN1_BIN_TLV_INIT;
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, utf8_empty, sizeof (utf8_empty))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_tlv_parse_string (&tlv, &str), ==, R_ASN1_DECODER_OK);
  r_assert_cmpstr (str, ==, "");
  r_free (str);
  r_asn1_bin_decoder_unref (dec);

  /* BOOLEAN -> WRONG_TYPE. */
  tlv = (RAsn1BinTLV)R_ASN1_BIN_TLV_INIT;
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, bool_true, sizeof (bool_true))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_tlv_parse_string (&tlv, &str), ==, R_ASN1_DECODER_WRONG_TYPE);
  r_asn1_bin_decoder_unref (dec);

  /* NULL inputs. */
  r_assert_cmpint (r_asn1_bin_tlv_parse_string (NULL, &str), ==, R_ASN1_DECODER_INVALID_ARG);
  r_assert_cmpint (r_asn1_bin_tlv_parse_string (&tlv, NULL), ==, R_ASN1_DECODER_INVALID_ARG);
}
RTEST_END;

RTEST (rasn1der, parse_string_rejects_malformed_utf8, RTEST_FAST)
{
  /* UTF8String with a 2-byte lead byte followed by no continuation -
   * malformed UTF-8 per RFC 3629 §3. X.680 requires UTF8String values
   * to be valid UTF-8; parse_string surfaces the rejection via
   * R_ASN1_DECODER_PARSE_ERROR. */
  static const ruint8 utf8_bad_incomplete[] = { 0x0c, 0x01, 0xc2 };
  /* UTF8String containing an overlong "/" (\xC0\xAF) - RFC 3629 §3. */
  static const ruint8 utf8_bad_overlong[]   = { 0x0c, 0x02, 0xc0, 0xaf };
  /* UTF8String containing a 3-byte UTF-8 sequence that decodes to
   * U+D800 - bit-valid but a surrogate codepoint, RFC 3629 §3. */
  static const ruint8 utf8_bad_surrogate[]  = { 0x0c, 0x03, 0xed, 0xa0, 0x80 };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv;
  rchar * str;

  tlv = (RAsn1BinTLV)R_ASN1_BIN_TLV_INIT;
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER,
        utf8_bad_incomplete, sizeof (utf8_bad_incomplete))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_tlv_parse_string (&tlv, &str),
      ==, R_ASN1_DECODER_PARSE_ERROR);
  r_asn1_bin_decoder_unref (dec);

  tlv = (RAsn1BinTLV)R_ASN1_BIN_TLV_INIT;
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER,
        utf8_bad_overlong, sizeof (utf8_bad_overlong))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_tlv_parse_string (&tlv, &str),
      ==, R_ASN1_DECODER_PARSE_ERROR);
  r_asn1_bin_decoder_unref (dec);

  tlv = (RAsn1BinTLV)R_ASN1_BIN_TLV_INIT;
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER,
        utf8_bad_surrogate, sizeof (utf8_bad_surrogate))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_tlv_parse_string (&tlv, &str),
      ==, R_ASN1_DECODER_PARSE_ERROR);
  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

RTEST (rasn1der, parse_string_charset, RTEST_FAST)
{
  /* PrintableString punctuation that IS in the X.680 set ("a-b.c") is
   * accepted; "@" is not, and must be rejected. NumericString rejects a
   * letter; IA5String rejects a byte > 0x7f. */
  static const ruint8 print_ok[]   = { 0x13, 0x05, 'a', '-', 'b', '.', 'c' };
  static const ruint8 print_bad[]  = { 0x13, 0x03, 'a', '@', 'b' };
  static const ruint8 numeric_ok[] = { 0x12, 0x03, '1', ' ', '2' };
  static const ruint8 numeric_bad[]= { 0x12, 0x02, '1', 'a' };
  static const ruint8 ia5_bad[]    = { 0x16, 0x02, 'a', 0x80 };
  static const struct { const ruint8 * der; rsize len; RAsn1DecoderStatus exp; }
  cases[] = {
    { print_ok,    sizeof (print_ok),    R_ASN1_DECODER_OK },
    { print_bad,   sizeof (print_bad),   R_ASN1_DECODER_PARSE_ERROR },
    { numeric_ok,  sizeof (numeric_ok),  R_ASN1_DECODER_OK },
    { numeric_bad, sizeof (numeric_bad), R_ASN1_DECODER_PARSE_ERROR },
    { ia5_bad,     sizeof (ia5_bad),     R_ASN1_DECODER_PARSE_ERROR },
  };
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    RAsn1BinDecoder * dec;
    RAsn1BinTLV tlv = (RAsn1BinTLV)R_ASN1_BIN_TLV_INIT;
    rchar * str = NULL;

    r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER,
          cases[i].der, cases[i].len)), !=, NULL);
    r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
    r_assert_cmpint (r_asn1_bin_tlv_parse_string (&tlv, &str), ==, cases[i].exp);
    r_free (str);
    r_asn1_bin_decoder_unref (dec);
  }
}
RTEST_END;

RTEST (rasn1der, parse_string_nul, RTEST_FAST)
{
  static const ruint8 utf8[]       = { 0x0c, 0x03, 'a', 0, 'b' };
  static const ruint8 utf8_last[]  = { 0x0c, 0x02, 'a', 0 };
  static const ruint8 numeric[]    = { 0x12, 0x03, '1', 0, '2' };
  static const ruint8 printable[]  = { 0x13, 0x03, 'a', 0, 'b' };
  static const ruint8 t61[]        = { 0x14, 0x03, 'a', 0, 'b' };
  static const ruint8 ia5[]        = { 0x16, 0x03, 'a', 0, 'b' };
  static const ruint8 visible[]    = { 0x1a, 0x03, 'a', 0, 'b' };
  static const ruint8 universal[]  = { 0x1c, 0x08, 0, 0, 0, 'a', 0, 0, 0, 0 };
  static const ruint8 bmp[]        = { 0x1e, 0x06, 0, 'a', 0, 0, 0, 'b' };
  /* What isn't well-formed either: half a surrogate pair, and lengths that don't fit. */
  static const ruint8 bmp_high[]   = { 0x1e, 0x04, 0xd8, 0, 0, 0 };
  static const ruint8 bmp_odd[]    = { 0x1e, 0x03, 0, 0, 0 };
  static const ruint8 univ_odd[]   = { 0x1c, 0x06, 0, 0, 0, 0, 0, 0 };
  static const struct { const ruint8 * der; rsize len; } cases[] = {
    { utf8, sizeof (utf8) }, { utf8_last, sizeof (utf8_last) }, { numeric, sizeof (numeric) },
    { printable, sizeof (printable) }, { t61, sizeof (t61) }, { ia5, sizeof (ia5) },
    { visible, sizeof (visible) }, { universal, sizeof (universal) }, { bmp, sizeof (bmp) },
    { bmp_high, sizeof (bmp_high) }, { bmp_odd, sizeof (bmp_odd) }, { univ_odd, sizeof (univ_odd) },
  };
  /* The zeros in these are parts of a and U+6100. */
  static const ruint8 universal_a[] = { 0x1c, 0x04, 0, 0, 0, 'a' };
  static const ruint8 bmp_6100[]    = { 0x1e, 0x04, 0x61, 0, 0, 'a' };
  static const struct { const ruint8 * der; rsize len; const rchar * str; } good[] = {
    { universal_a, sizeof (universal_a), "a" }, { bmp_6100, sizeof (bmp_6100), "\xe6\x84\x80" "a" },
  };
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    RAsn1BinDecoder * dec;
    RAsn1BinTLV tlv = (RAsn1BinTLV)R_ASN1_BIN_TLV_INIT;
    rchar * str = NULL;

    r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, cases[i].der, cases[i].len)), !=, NULL);
    r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
    r_assert_cmpint (r_asn1_bin_tlv_parse_string (&tlv, &str), ==, R_ASN1_DECODER_PARSE_ERROR);
    r_assert_cmpptr (str, ==, NULL);
    r_asn1_bin_decoder_unref (dec);
  }

  for (i = 0; i < R_N_ELEMENTS (good); i++) {
    RAsn1BinDecoder * dec;
    RAsn1BinTLV tlv = (RAsn1BinTLV)R_ASN1_BIN_TLV_INIT;
    rchar * str = NULL;

    r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, good[i].der, good[i].len)), !=, NULL);
    r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
    r_assert_cmpint (r_asn1_bin_tlv_parse_string (&tlv, &str), ==, R_ASN1_DECODER_OK);
    r_assert_cmpstr (str, ==, good[i].str);
    r_free (str);
    r_asn1_bin_decoder_unref (dec);
  }
}
RTEST_END;

RTEST (rasn1der, parse_string_bmp_universal, RTEST_FAST)
{
  /* BMPString is UTF-16BE.  "hello" + U+00E5 ('å'): ASCII chars expand
   * to one UTF-8 byte each; å (0xE5) expands to two UTF-8 bytes 0xC3
   * 0xA5.  UniversalString is UTF-32BE -- four bytes per codepoint.
   * U+1F600 (grinning face) lets us exercise the 4-byte UTF-8 branch. */
  static const ruint8 bmp_hello_aa[] = {
    0x1e, 0x0c,
    0x00, 'h', 0x00, 'e', 0x00, 'l', 0x00, 'l', 0x00, 'o',
    0x00, 0xe5
  };
  static const ruint8 uni_grin[] = {
    0x1c, 0x04,
    0x00, 0x01, 0xf6, 0x00
  };
  static const ruint8 bmp_empty[] = { 0x1e, 0x00 };
  static const ruint8 bmp_odd_len[] = {
    0x1e, 0x03, 0x00, 'h', 0x00
  };
  static const ruint8 uni_surrogate[] = {
    0x1c, 0x04, 0x00, 0x00, 0xd8, 0x00
  };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv;
  rchar * str;

  /* BMPString -> UTF-8 "helloå". */
  tlv = (RAsn1BinTLV)R_ASN1_BIN_TLV_INIT;
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, bmp_hello_aa, sizeof (bmp_hello_aa))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_tlv_parse_string (&tlv, &str), ==, R_ASN1_DECODER_OK);
  r_assert_cmpstr (str, ==, "hello\xc3\xa5");
  r_free (str);
  r_asn1_bin_decoder_unref (dec);

  /* Empty BMPString -> "". */
  tlv = (RAsn1BinTLV)R_ASN1_BIN_TLV_INIT;
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, bmp_empty, sizeof (bmp_empty))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_tlv_parse_string (&tlv, &str), ==, R_ASN1_DECODER_OK);
  r_assert_cmpstr (str, ==, "");
  r_free (str);
  r_asn1_bin_decoder_unref (dec);

  /* Odd byte length isn't a valid BMPString. */
  tlv = (RAsn1BinTLV)R_ASN1_BIN_TLV_INIT;
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, bmp_odd_len, sizeof (bmp_odd_len))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  str = NULL;
  r_assert_cmpint (r_asn1_bin_tlv_parse_string (&tlv, &str), ==, R_ASN1_DECODER_PARSE_ERROR);
  r_assert_cmpptr (str, ==, NULL);
  r_asn1_bin_decoder_unref (dec);

  /* UniversalString containing U+1F600 -> UTF-8 F0 9F 98 80. */
  tlv = (RAsn1BinTLV)R_ASN1_BIN_TLV_INIT;
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, uni_grin, sizeof (uni_grin))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_tlv_parse_string (&tlv, &str), ==, R_ASN1_DECODER_OK);
  r_assert_cmpstr (str, ==, "\xf0\x9f\x98\x80");
  r_free (str);
  r_asn1_bin_decoder_unref (dec);

  /* Surrogate codepoint (U+D800) is not a valid Unicode scalar. */
  tlv = (RAsn1BinTLV)R_ASN1_BIN_TLV_INIT;
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, uni_surrogate, sizeof (uni_surrogate))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  str = NULL;
  r_assert_cmpint (r_asn1_bin_tlv_parse_string (&tlv, &str), ==, R_ASN1_DECODER_PARSE_ERROR);
  r_assert_cmpptr (str, ==, NULL);
  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;


static const RAsn1EncodingRules r_test_asn1_rules[] = { R_ASN1_DER, R_ASN1_BER };

RTEST_LOOP (rasn1der, parse_string_constructed, RTEST_FAST, 0, R_N_ELEMENTS (r_test_asn1_rules))
{
  static const ruint8 encoded[] = { 0x2c, 0x05, 0x0c, 0x03, 'a', 'b', 'c' };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  rchar * str = NULL;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (r_test_asn1_rules[__i], encoded, sizeof (encoded))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_tlv_parse_string (&tlv, &str), ==, R_ASN1_DECODER_WRONG_TYPE);
  r_assert_cmpptr (str, ==, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_tlv_parse_string (&tlv, &str), ==, R_ASN1_DECODER_OK);
  r_assert_cmpstr (str, ==, "abc");
  r_free (str);
  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

static RAsn1DecoderStatus
r_test_asn1_read_boolean (const RAsn1BinTLV * tlv)
{
  rboolean v;
  return r_asn1_bin_tlv_parse_boolean (tlv, &v);
}

static RAsn1DecoderStatus
r_test_asn1_read_integer_bits (const RAsn1BinTLV * tlv)
{
  ruint bits;
  rboolean unsign;
  return r_asn1_bin_tlv_parse_integer_bits (tlv, &bits, &unsign);
}

static RAsn1DecoderStatus
r_test_asn1_read_i32 (const RAsn1BinTLV * tlv)
{
  rint32 v;
  return r_asn1_bin_tlv_parse_integer_i32 (tlv, &v);
}

static RAsn1DecoderStatus
r_test_asn1_read_u32 (const RAsn1BinTLV * tlv)
{
  ruint32 v;
  return r_asn1_bin_tlv_parse_integer_u32 (tlv, &v);
}

static RAsn1DecoderStatus
r_test_asn1_read_i64 (const RAsn1BinTLV * tlv)
{
  rint64 v;
  return r_asn1_bin_tlv_parse_integer_i64 (tlv, &v);
}

static RAsn1DecoderStatus
r_test_asn1_read_u64 (const RAsn1BinTLV * tlv)
{
  ruint64 v;
  return r_asn1_bin_tlv_parse_integer_u64 (tlv, &v);
}

static RAsn1DecoderStatus
r_test_asn1_read_mpint (const RAsn1BinTLV * tlv)
{
  RAsn1DecoderStatus ret;
  rmpint v;

  r_mpint_init (&v);
  ret = r_asn1_bin_tlv_parse_integer_mpint (tlv, &v);
  r_mpint_clear (&v);
  return ret;
}

static RAsn1DecoderStatus
r_test_asn1_read_oid (const RAsn1BinTLV * tlv)
{
  ruint32 v[8];
  rsize n = R_N_ELEMENTS (v);
  return r_asn1_bin_tlv_parse_oid (tlv, v, &n);
}

static RAsn1DecoderStatus
r_test_asn1_read_oid_to_dot (const RAsn1BinTLV * tlv)
{
  rchar * dot = NULL;
  RAsn1DecoderStatus ret = r_asn1_bin_tlv_parse_oid_to_dot (tlv, &dot);
  r_free (dot);
  return ret;
}

static RAsn1DecoderStatus
r_test_asn1_read_oid_to_msg_digest_type (const RAsn1BinTLV * tlv)
{
  RMsgDigestType md;
  return r_asn1_bin_tlv_parse_oid_to_msg_digest_type (tlv, &md);
}

static RAsn1DecoderStatus
r_test_asn1_read_time (const RAsn1BinTLV * tlv)
{
  ruint64 t;
  return r_asn1_bin_tlv_parse_time (tlv, &t);
}

static RAsn1DecoderStatus
r_test_asn1_read_bit_string (const RAsn1BinTLV * tlv)
{
  RBitset * bitset = NULL;
  RAsn1DecoderStatus ret = r_asn1_bin_tlv_parse_bit_string (tlv, &bitset);
  r_free (bitset);
  return ret;
}

static RAsn1DecoderStatus
r_test_asn1_read_bit_string_bits (const RAsn1BinTLV * tlv)
{
  rsize bits;
  return r_asn1_bin_tlv_parse_bit_string_bits (tlv, &bits);
}

static RAsn1DecoderStatus
r_test_asn1_read_string (const RAsn1BinTLV * tlv)
{
  rchar * str = NULL;
  RAsn1DecoderStatus ret = r_asn1_bin_tlv_parse_string (tlv, &str);
  r_free (str);
  return ret;
}

static const struct {
  RAsn1DecoderStatus (* read) (const RAsn1BinTLV *);
  ruint8 tag;
  const rchar * value;
  rsize size;
} r_test_asn1_readers[] = {
  { r_test_asn1_read_boolean, R_ASN1_ID_BOOLEAN, R_STR_WITH_SIZE_ARGS ("\xff") },
  { r_test_asn1_read_integer_bits, R_ASN1_ID_INTEGER, R_STR_WITH_SIZE_ARGS ("\x2a") },
  { r_test_asn1_read_i32, R_ASN1_ID_INTEGER, R_STR_WITH_SIZE_ARGS ("\x2a") },
  { r_test_asn1_read_i32, R_ASN1_ID_ENUMERATED, R_STR_WITH_SIZE_ARGS ("\x2a") },
  { r_test_asn1_read_u32, R_ASN1_ID_INTEGER, R_STR_WITH_SIZE_ARGS ("\x2a") },
  { r_test_asn1_read_u32, R_ASN1_ID_ENUMERATED, R_STR_WITH_SIZE_ARGS ("\x2a") },
  { r_test_asn1_read_i64, R_ASN1_ID_INTEGER, R_STR_WITH_SIZE_ARGS ("\x2a") },
  { r_test_asn1_read_u64, R_ASN1_ID_INTEGER, R_STR_WITH_SIZE_ARGS ("\x2a") },
  { r_test_asn1_read_mpint, R_ASN1_ID_INTEGER, R_STR_WITH_SIZE_ARGS ("\x2a") },
  { r_test_asn1_read_oid, R_ASN1_ID_OBJECT_IDENTIFIER, R_STR_WITH_SIZE_ARGS ("\x2a\x03") },
  { r_test_asn1_read_oid_to_dot, R_ASN1_ID_OBJECT_IDENTIFIER, R_STR_WITH_SIZE_ARGS ("\x2a\x03") },
  { r_test_asn1_read_oid_to_msg_digest_type, R_ASN1_ID_OBJECT_IDENTIFIER, R_STR_WITH_SIZE_ARGS ("\x2a\x03") },
  { r_test_asn1_read_time, R_ASN1_ID_UTC_TIME, R_STR_WITH_SIZE_ARGS ("260101000000Z") },
  { r_test_asn1_read_time, R_ASN1_ID_GENERALIZED_TIME, R_STR_WITH_SIZE_ARGS ("20260101000000Z") },
  { r_test_asn1_read_bit_string, R_ASN1_ID_BIT_STRING, R_STR_WITH_SIZE_ARGS ("\x01\xfe") },
  { r_test_asn1_read_bit_string_bits, R_ASN1_ID_BIT_STRING, R_STR_WITH_SIZE_ARGS ("\x01\xfe") },
  { r_test_asn1_read_string, R_ASN1_ID_UTF8_STRING, R_STR_WITH_SIZE_ARGS ("abc") },
};

RTEST_LOOP (rasn1der, parse_end_of_data, RTEST_FAST, 0, R_N_ELEMENTS (r_test_asn1_readers))
{
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;

  r_assert_cmpint (r_test_asn1_readers[__i].read (&tlv), ==, R_ASN1_DECODER_WRONG_TYPE);
}
RTEST_END;

/* A value is only read from a primitive element, and its class is left to the caller. */
RTEST_LOOP (rasn1der, parse_constructed, RTEST_FAST, 0, R_N_ELEMENTS (r_test_asn1_readers))
{
  static const struct { ruint8 id; RAsn1DecoderStatus ret; } cases[] = {
    { R_ASN1_ID_UNIVERSAL | R_ASN1_ID_PRIMITIVE,    R_ASN1_DECODER_OK },
    { R_ASN1_ID_CONTEXT | R_ASN1_ID_PRIMITIVE,      R_ASN1_DECODER_OK },
    { R_ASN1_ID_UNIVERSAL | R_ASN1_ID_CONSTRUCTED,  R_ASN1_DECODER_WRONG_TYPE },
    { R_ASN1_ID_CONTEXT | R_ASN1_ID_CONSTRUCTED,    R_ASN1_DECODER_WRONG_TYPE },
  };
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    const ruint8 id = (ruint8)(cases[i].id | r_test_asn1_readers[__i].tag);
    RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;

    tlv.start = &id;
    tlv.len = r_test_asn1_readers[__i].size;
    tlv.value = (const ruint8 *)r_test_asn1_readers[__i].value;
    r_assert_cmpint (r_test_asn1_readers[__i].read (&tlv), ==, cases[i].ret);

    /* As it is for one that is empty or of indefinite length */
    if (cases[i].ret != R_ASN1_DECODER_OK) {
      tlv.len = 0;
      r_assert_cmpint (r_test_asn1_readers[__i].read (&tlv), ==, cases[i].ret);
    }
  }
}
RTEST_END;

RTEST (rasn1der, parse_string_out_of_memory, RTEST_FAST)
{
  static const struct { ruint8 der[6]; rsize len; } cases[] = {
    { { 0x0c, 0x01, 'a' }, 3 }, { { 0x1e, 0x02, 0, 'a' }, 4 }, { { 0x1c, 0x04, 0, 0, 0, 'a' }, 6 },
  };
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    RAsn1BinDecoder * dec;
    RAsn1BinTLV tlv = (RAsn1BinTLV)R_ASN1_BIN_TLV_INIT;
    RAsn1DecoderStatus ret;
    rchar * str = NULL;
    ruint failed;

    r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, cases[i].der, cases[i].len)), !=, NULL);
    r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
    r_test_oom_install ();
    r_test_oom_arm (0);
    ret = r_asn1_bin_tlv_parse_string (&tlv, &str);
    failed = r_test_oom_disarm ();
    r_test_oom_uninstall ();
    r_assert_cmpuint (failed, >, 0);
    r_assert_cmpint (ret, ==, R_ASN1_DECODER_OOM);
    r_assert_cmpptr (str, ==, NULL);
    r_asn1_bin_decoder_unref (dec);
  }
}
RTEST_END;

RTEST (rasn1der, tlv_kept_when_length_does_not_fit, RTEST_FAST)
{
  static const ruint8 encoded[] = { 0x02, 0x01, 0x2a, 0x02, 0x84, 0x7f, 0xff, 0xff, 0xff };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, encoded, sizeof (encoded))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OVERFLOW);
  r_assert_cmpptr (tlv.start, ==, encoded);
  r_assert_cmpptr (tlv.value, ==, encoded + 2);
  r_assert_cmpuint (tlv.len, ==, 1);
  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

RTEST (rasn1der, no_id_at_the_end, RTEST_FAST)
{
  static const ruint8 encoded[] = { 0x02, 0x01, 0x2a };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, encoded, sizeof (encoded))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert (R_ASN1_BIN_TLV_IS_ID (&tlv, R_ASN1_ID_INTEGER));
  r_assert (R_ASN1_BIN_TLV_ID_IS_TAG (&tlv, R_ASN1_ID_INTEGER));
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_EOS);
  r_assert (!R_ASN1_BIN_TLV_IS_ID (&tlv, R_ASN1_ID_EOC));
  r_assert (!R_ASN1_BIN_TLV_ID_IS_TAG (&tlv, R_ASN1_ID_EOC));
  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

RTEST (rasn1der, parse_bit_string_without_bits, RTEST_FAST)
{
  static const ruint8 encoded[] = { 0x03, 0x01, 0x00 };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  RBitset * bitset = NULL;
  rsize bits = 42;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, encoded, sizeof (encoded))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_tlv_parse_bit_string_bits (&tlv, &bits), ==, R_ASN1_DECODER_OK);
  r_assert_cmpuint (bits, ==, 0);
  r_assert_cmpint (r_asn1_bin_tlv_parse_bit_string (&tlv, &bitset), ==, R_ASN1_DECODER_OK);
  r_assert_cmpptr (bitset, !=, NULL);
  r_assert_cmpuint (bitset->bits, ==, 0);
  r_free (bitset);
  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

/* What was last inside an element isn't what comes after it. */
RTEST_LOOP (rasn1der, out_of_last_element, RTEST_FAST, 0, R_N_ELEMENTS (r_test_asn1_rules))
{
  /* SEQUENCE { SEQUENCE { 5 } }, 6 */
  static const ruint8 data[] = { 0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x05, 0x02, 0x01, 0x06 };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  rint32 v;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (r_test_asn1_rules[__i], data, sizeof (data))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert (R_ASN1_BIN_TLV_ID_IS_TAG (&tlv, R_ASN1_ID_INTEGER));
  r_assert_cmpint (r_asn1_bin_decoder_out (dec, &tlv), ==, R_ASN1_DECODER_EOC);
  r_assert_cmpptr (tlv.start, ==, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_INVALID_ARG);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_EOC);
  r_assert_cmpint (r_asn1_bin_decoder_out (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_tlv_parse_integer_i32 (&tlv, &v), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (v, ==, 6);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_EOS);
  r_asn1_bin_decoder_unref (dec);

  /* The same when it is stepped over. */
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (r_test_asn1_rules[__i], data, sizeof (data))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_EOC);
  r_assert_cmpptr (tlv.start, ==, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_EOC);
  r_assert_cmpint (r_asn1_bin_decoder_out (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_tlv_parse_integer_i32 (&tlv, &v), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (v, ==, 6);
  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

/* An element that claims more than is left of the one that it is in. */
RTEST_LOOP (rasn1der, longer_than_parent, RTEST_FAST, 0, R_N_ELEMENTS (r_test_asn1_rules))
{
  /* SEQUENCE { SEQUENCE { NULL, OCTET STRING } }, whose last length takes in what follows */
  static const ruint8 data[] = { 0x30, 0x06, 0x30, 0x04, 0x05, 0x00, 0x04, 0x05, 0x02, 0x01, 0x2a, 0x05, 0x00 };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  rint32 v;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (r_test_asn1_rules[__i], data, sizeof (data))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert (R_ASN1_BIN_TLV_ID_IS_TAG (&tlv, R_ASN1_ID_NULL));
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OVERFLOW);
  r_assert_cmpint (r_asn1_bin_decoder_out (dec, &tlv), ==, R_ASN1_DECODER_EOC);
  r_assert_cmpint (r_asn1_bin_decoder_out (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_tlv_parse_integer_i32 (&tlv, &v), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (v, ==, 42);
  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

static const struct {
  rsize size;
  ruint8 data[10];
} r_test_asn1_tag_zero[] = {
  { 8, { 0x30, 0x06, 0x00, 0x01, 0x07, 0x02, 0x01, 0x2a } },
  { 7, { 0x30, 0x05, 0x00, 0x00, 0x02, 0x01, 0x2a } },
  { 7, { 0x30, 0x05, 0x20, 0x00, 0x02, 0x01, 0x2a } },
  { 9, { 0x30, 0x07, 0x05, 0x00, 0x00, 0x00, 0x02, 0x01, 0x2a } },
};

/* An element of definite length has no end-of-contents that could hide the rest of it, and
 * nothing else has that tag. */
RTEST_LOOP (rasn1der, tag_zero, RTEST_FAST, 0, R_N_ELEMENTS (r_test_asn1_rules) * R_N_ELEMENTS (r_test_asn1_tag_zero))
{
  const RAsn1EncodingRules rules = r_test_asn1_rules[__i % R_N_ELEMENTS (r_test_asn1_rules)];
  const ruint8 * data = r_test_asn1_tag_zero[__i / R_N_ELEMENTS (r_test_asn1_rules)].data;
  rsize size = r_test_asn1_tag_zero[__i / R_N_ELEMENTS (r_test_asn1_rules)].size;
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (rules, data, size)), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  if (data[2] == 0x05) {
    r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
    r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_PARSE_ERROR);
  } else {
    r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_PARSE_ERROR);
  }
  r_asn1_bin_decoder_unref (dec);

  /* As the outermost one, and after one. */
  r_memclear (&tlv, sizeof (tlv));
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (rules, data + 2, size - 2)), !=, NULL);
  if (data[2] == 0x05)
    r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_PARSE_ERROR);
  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

RTEST (rasn1der, ber_unterminated, RTEST_FAST)
{
  /* SEQUENCE { 5 with no end-of-contents */
  static const ruint8 data[] = { 0x30, 0x80, 0x02, 0x01, 0x05 };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_BER, data, sizeof (data))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OVERFLOW);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OVERFLOW);
  r_assert_cmpint (r_asn1_bin_decoder_out (dec, &tlv), ==, R_ASN1_DECODER_OVERFLOW);
  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

/* What comes after an empty element isn't in it. */
RTEST_LOOP (rasn1der, into_empty_element, RTEST_FAST, 0, R_N_ELEMENTS (r_test_asn1_rules))
{
  static const struct {
    ruint8 data[8];
    rsize size;
  } cases[] = {
    { { 0x30, 0x00, 0x02, 0x01, 0x2a }, 5 },              /* SEQUENCE */
    { { 0x04, 0x00, 0x02, 0x01, 0x2a }, 5 },              /* OCTET STRING */
    { { 0x03, 0x01, 0x00, 0x02, 0x01, 0x2a }, 6 },        /* BIT STRING */
  };
  ruint i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    RAsn1BinDecoder * dec;
    RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
    rint32 v = 0;

    r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (r_test_asn1_rules[__i],
            cases[i].data, cases[i].size)), !=, NULL);
    r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
    r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_EOC);
    r_assert_cmpptr (tlv.start, ==, cases[i].data);
    r_assert_cmpint (r_asn1_bin_decoder_out (dec, &tlv), ==, R_ASN1_DECODER_INVALID_ARG);
    r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
    r_assert_cmpint (r_asn1_bin_tlv_parse_integer_i32 (&tlv, &v), ==, R_ASN1_DECODER_OK);
    r_assert_cmpint (v, ==, 42);
    r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_EOS);
    r_asn1_bin_decoder_unref (dec);
  }
}
RTEST_END;

RTEST_LOOP (rasn1der, x500_distinguished_name_empty, RTEST_FAST, 0, R_N_ELEMENTS (r_test_asn1_rules))
{
  static const struct {
    ruint8 data[24];
    rsize size;
    const rchar * name;
  } cases[] = {
    /* RFC 5280 allows an empty subject */
    { { 0x30, 0x02, 0x30, 0x00 }, 4, "" },
    { { 0x30, 0x05, 0x30, 0x00, 0x02, 0x01, 0x2a }, 7, "" },
    /* An empty RelativeDistinguishedName, alone and after CN=a */
    { { 0x30, 0x04, 0x30, 0x02, 0x31, 0x00 }, 6, NULL },
    { { 0x30, 0x10, 0x30, 0x0e,
        0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x01, 0x61,
        0x31, 0x00 }, 18, NULL },
    /* An empty AttributeTypeAndValue */
    { { 0x30, 0x06, 0x30, 0x04, 0x31, 0x02, 0x30, 0x00 }, 8, NULL },
    /* An empty name before something that is too long */
    { { 0x30, 0x04, 0x30, 0x00, 0x02, 0x7f }, 6, NULL },
  };
  ruint i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    RAsn1BinDecoder * dec;
    RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
    RAsn1DecoderStatus ret;
    rchar * dn = NULL;

    r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (r_test_asn1_rules[__i],
            cases[i].data, cases[i].size)), !=, NULL);
    r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
    r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
    ret = r_asn1_bin_tlv_parse_distinguished_name (dec, &tlv, &dn);
    if (cases[i].name != NULL) {
      r_assert (R_ASN1_DECODER_STATUS_SUCCESS (ret));
      r_assert_cmpstr (dn, ==, cases[i].name);
      if (cases[i].size > 4) {
        r_assert_cmpint (ret, ==, R_ASN1_DECODER_OK);
        r_assert (R_ASN1_BIN_TLV_ID_IS_TAG (&tlv, R_ASN1_ID_INTEGER));
      }
      r_free (dn);
    } else {
      r_assert (!R_ASN1_DECODER_STATUS_SUCCESS (ret));
      r_assert_cmpptr (dn, ==, NULL);
    }
    r_asn1_bin_decoder_unref (dec);
  }
}
RTEST_END;

/* A decoder that can't remember what it goes into stays where it is. */
RTEST_LOOP (rasn1der, into_out_of_memory, RTEST_FAST, 0,
    R_N_ELEMENTS (r_test_asn1_rules) * R_N_ELEMENTS (r_test_oom_maxes))
{
  const rsize idx = __i / R_N_ELEMENTS (r_test_oom_maxes);
  /* SEQUENCE { 5 }, 6 */
  static const ruint8 data[] = { 0x30, 0x03, 0x02, 0x01, 0x05, 0x02, 0x01, 0x06 };
  RAsn1DecoderStatus ret;
  ruint n = 0, failed;
  rint32 v;

  r_test_oom_install ();
  r_test_oom_max = r_test_oom_maxes[__i % R_N_ELEMENTS (r_test_oom_maxes)];
  do {
    RAsn1BinDecoder * dec;
    RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;

    r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (r_test_asn1_rules[idx], data, sizeof (data))), !=, NULL);
    r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);

    r_test_oom_arm (n++);
    ret = r_asn1_bin_decoder_into (dec, &tlv);
    failed = r_test_oom_disarm ();

    if (failed > 0) {
      r_assert_cmpint (ret, ==, R_ASN1_DECODER_OOM);
      r_assert_cmpptr (tlv.start, ==, data);
      r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
    } else {
      r_assert_cmpint (ret, ==, R_ASN1_DECODER_OK);
    }
    r_assert_cmpint (r_asn1_bin_tlv_parse_integer_i32 (&tlv, &v), ==, R_ASN1_DECODER_OK);
    r_assert_cmpint (v, ==, 5);
    r_assert_cmpint (r_asn1_bin_decoder_out (dec, &tlv), ==, R_ASN1_DECODER_OK);
    r_assert_cmpint (r_asn1_bin_tlv_parse_integer_i32 (&tlv, &v), ==, R_ASN1_DECODER_OK);
    r_assert_cmpint (v, ==, 6);
    r_assert_cmpint (r_asn1_bin_decoder_out (dec, &tlv), ==, R_ASN1_DECODER_INVALID_ARG);

    r_asn1_bin_decoder_unref (dec);
  } while (failed > 0);
  r_test_oom_uninstall ();
}
RTEST_END;

/* All of a name or none of it, never one without some of its attributes. */
RTEST_LOOP (rasn1der, x500_distinguished_name_out_of_memory, RTEST_FAST, 0,
    R_N_ELEMENTS (r_test_asn1_rules) * R_N_ELEMENTS (r_test_oom_maxes))
{
  const rsize idx = __i / R_N_ELEMENTS (r_test_oom_maxes);
  static const ruint8 cn[] = { 0x31, 0x13, 0x30, 0x11,
    0x06, 0x03, 0x55, 0x04, 0x03, /* oid 2.5.4.3 */
    /* "Example CA" */
    0x13, 0x0a, 0x45, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x20, 0x43, 0x41 };
  static const ruint8 unnamed[] = { 0x31, 0x09, 0x30, 0x07,
    0x06, 0x02, 0x2a, 0x03,       /* oid 1.2.3 */
    0x0c, 0x01, 0x61 };
  ruint8 data[4 + 20 * sizeof (cn) + sizeof (unnamed)];
  const rsize size = sizeof (data) - 4;
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  RAsn1DecoderStatus ret;
  rchar * expected = NULL, * dn;
  ruint i, n = 0, failed;

  data[0] = 0x30;
  data[1] = 0x82;
  data[2] = (ruint8) (size >> 8);
  data[3] = (ruint8) (size & 0xff);
  for (i = 0; i < 20; i++)
    r_memcpy (&data[4 + i * sizeof (cn)], cn, sizeof (cn));
  r_memcpy (&data[4 + 20 * sizeof (cn)], unnamed, sizeof (unnamed));

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (r_test_asn1_rules[idx], data, sizeof (data))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_tlv_parse_distinguished_name (dec, &tlv, &expected), ==, R_ASN1_DECODER_EOS);
  r_assert (r_str_has_prefix (expected, "1.2.3=#0c0161,CN=Example CA,CN="));
  r_asn1_bin_decoder_unref (dec);

  r_test_oom_install ();
  r_test_oom_max = r_test_oom_maxes[__i % R_N_ELEMENTS (r_test_oom_maxes)];
  do {
    r_memset (&tlv, 0, sizeof (tlv));
    r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (r_test_asn1_rules[idx], data, sizeof (data))), !=, NULL);
    r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);

    dn = NULL;
    r_test_oom_arm (n);
    ret = r_asn1_bin_tlv_parse_distinguished_name (dec, &tlv, &dn);
    failed = r_test_oom_disarm ();

    if (failed == 0)
      r_assert (R_ASN1_DECODER_STATUS_SUCCESS (ret));
    if (R_ASN1_DECODER_STATUS_SUCCESS (ret)) {
      r_assert_cmpstr (dn, ==, expected);
      r_free (dn);
    } else {
      r_assert_cmpint (ret, ==, R_ASN1_DECODER_OOM);
      r_assert_cmpptr (dn, ==, NULL);
    }
    r_asn1_bin_decoder_unref (dec);
    n += 1 + n / 16;
  } while (failed > 0);
  r_test_oom_uninstall ();
  r_free (expected);
}
RTEST_END;

RTEST_LOOP (rasn1der, parse_integer_mpint_out_of_memory, RTEST_FAST, 0, R_N_ELEMENTS (r_test_oom_maxes))
{
  static const ruint8 first[] = { 0x7f, 0x80 };
  ruint8 value[256];
  RAsn1BinTLV tlv;
  RAsn1DecoderStatus ret;
  rmpint expected, v;
  ruint i, n, failed;
  ruint8 id = R_ASN1_ID_INTEGER;

  tlv.start = &id;
  tlv.len = sizeof (value);
  tlv.value = value;

  r_test_oom_install ();
  r_test_oom_max = r_test_oom_maxes[__i];
  for (i = 0; i < R_N_ELEMENTS (first); i++) {
    r_memset (value, 0x5a, sizeof (value));
    value[0] = first[i];
    r_mpint_init (&expected);
    r_assert_cmpint (r_asn1_bin_tlv_parse_integer_mpint (&tlv, &expected), ==, R_ASN1_DECODER_OK);

    n = 0;
    do {
      r_test_oom_arm (n++);
      r_mpint_init (&v);
      ret = r_asn1_bin_tlv_parse_integer_mpint (&tlv, &v);
      failed = r_test_oom_disarm ();

      if (failed == 0)
        r_assert_cmpint (ret, ==, R_ASN1_DECODER_OK);
      if (ret == R_ASN1_DECODER_OK) {
        r_assert_cmpint (r_mpint_cmp (&v, &expected), ==, 0);
      } else {
        r_assert_cmpint (ret, ==, R_ASN1_DECODER_OOM);
        r_assert (r_mpint_isoom (&v));
      }
      r_mpint_clear (&v);
    } while (failed > 0);
    r_mpint_clear (&expected);
  }
  r_test_oom_uninstall ();
}
RTEST_END;

RTEST_LOOP (rasn1der, parse_oid_to_dot_out_of_memory, RTEST_FAST, 0, R_N_ELEMENTS (r_test_oom_maxes))
{
  static const ruint8 data[] = { 0x06, 0x02, 0x2a, 0x03 };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  RAsn1DecoderStatus ret;
  rchar * dot = NULL;

  r_test_oom_install ();
  r_test_oom_max = r_test_oom_maxes[__i];
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, data, sizeof (data))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);

  r_test_oom_arm (0);
  ret = r_asn1_bin_tlv_parse_oid_to_dot (&tlv, &dot);
  r_test_oom_disarm ();
  r_assert_cmpint (ret, ==, R_ASN1_DECODER_OOM);
  r_assert_cmpptr (dot, ==, NULL);

  r_assert_cmpint (r_asn1_bin_tlv_parse_oid_to_dot (&tlv, &dot), ==, R_ASN1_DECODER_OK);
  r_assert_cmpstr (dot, ==, "1.2.3");
  r_free (dot);
  r_asn1_bin_decoder_unref (dec);
  r_test_oom_uninstall ();
}
RTEST_END;

/* Whatever a name has that isn't in its string makes it look like another one, so that is an
 * error. */
static const struct { const rchar * der, * name; rboolean ber; } r_test_x500_names[] = {
  /* All attributes of a relative distinguished name, and all of these */
  { "3023310b30090603550406130255533114300806035504030c01613008060355040a0c0162", "CN=a+O=b,C=US", FALSE },
  { "301f311d300806035504030c01613008060355040a0c0162300706022a030c0163", "CN=a+O=b+1.2.3=#0c0163", FALSE },
  { "3010310e300c06035504030c05612b4f3d62", "CN=a\\+O=b", FALSE },
  /* What isn't one, first or after another */
  { "30163008060355040a0c0162310a300806035504030c0161", NULL, FALSE },
  { "3016310a300806035504030c01613008060355040a0c0162", NULL, FALSE },
  { "3022310a300806035504030c01613008060355040a0c0162310a3008060355040a0c0162", NULL, FALSE },
  { "300f310a300806035504030c0161020101", NULL, FALSE },
  { "3018310a300806035504030c0161b10a3008060355040a0c0162", NULL, FALSE },
  /* Attributes: a SET, none, no value, something after the value, a type that isn't an OID */
  { "30163114300806035504030c01613108060355040a0c0162", NULL, FALSE },
  { "300e310c300806035504030c01613000", NULL, FALSE },
  { "3009310730050603550403", NULL, FALSE },
  { "3015310a300806035504030c016131073005060355040a", NULL, FALSE },
  { "3021310a300806035504030c016131073005060355040a310a3008060355040a0c0162", NULL, FALSE },
  { "300f310d300b06035504030c01610c0162", NULL, FALSE },
  { "300a310830060c01610c0162", NULL, FALSE },
  /* A name that is a SET, or has another class */
  { "310c310a300806035504030c0161", NULL, FALSE },
  { "b00c310a300806035504030c0161", NULL, FALSE },
  /* Indefinite lengths, which only BER has */
  { "30803180308006035504030c016100003008060355040a0c01620000310b30090603550406130255530000", "C=US,CN=a+O=b", TRUE },
  { "308031803080060355040324800401610000000000000000", "CN=#24800401610000", TRUE },
  { "3010310e300c060355040324800401620000", "CN=#24800401620000", TRUE },
  { "3080318030800603550403000000000000", NULL, TRUE },
  { "3080310a300806035504030c0161318000000000", NULL, TRUE },
};

RTEST_LOOP (rasn1der, x500_distinguished_name_whole, RTEST_FAST, 0,
    R_N_ELEMENTS (r_test_x500_names) * R_N_ELEMENTS (r_test_asn1_rules))
{
  const RAsn1EncodingRules rules = r_test_asn1_rules[__i % R_N_ELEMENTS (r_test_asn1_rules)];
  const rsize idx = __i / R_N_ELEMENTS (r_test_asn1_rules);
  const rchar * expected = r_test_x500_names[idx].name;
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  RAsn1DecoderStatus ret;
  ruint8 * der;
  rsize size;
  rchar * dn = NULL;

  if (r_test_x500_names[idx].ber && rules != R_ASN1_BER)
    expected = NULL;

  r_assert_cmpptr ((der = r_str_hex_mem (r_test_x500_names[idx].der, &size)), !=, NULL);
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new_with_data (rules, der, size)), !=, NULL);
  if ((ret = r_asn1_bin_decoder_next (dec, &tlv)) == R_ASN1_DECODER_OK)
    ret = r_asn1_bin_tlv_parse_distinguished_name (dec, &tlv, &dn);
  r_assert_cmpint (R_ASN1_DECODER_STATUS_SUCCESS (ret), ==, expected != NULL);
  r_assert_cmpstr (dn, ==, expected);
  r_free (dn);
  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;
