#include <rlib/rlib.h>

RTEST (rasn1ber, new, RTEST_FAST)
{
  static ruint8 foobar[] = { 0x30, 0x80, 0x00, 0x00 };
  RAsn1BinDecoder * dec;

  r_assert_cmpptr (r_asn1_bin_decoder_new (R_ASN1_BER, NULL, 42), ==, NULL);
  r_assert_cmpptr (r_asn1_bin_decoder_new (R_ASN1_BER, foobar, 0), ==, NULL);
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_BER,
          foobar, sizeof (foobar))), !=, NULL);
  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

RTEST (rasn1ber, oversized_length_rejected, RTEST_FAST)
{
  /* Long-form length (8 octets, all 0xff) declares ~2^64 bytes of
   * content in a 10-byte buffer -- the pointer math for value+len wraps,
   * so this must be rejected rather than parsed into an OOB read. */
  static ruint8 huge_len[] = {
    0x04, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
  /* Length-of-length count that can't fit in an rsize (9 octets). */
  static ruint8 toobig_nlen[] = {
    0x04, 0x89, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  RAsn1BinTLV tlv2 = R_ASN1_BIN_TLV_INIT;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_BER,
          huge_len, sizeof (huge_len))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OVERFLOW);
  r_asn1_bin_decoder_unref (dec);

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_BER,
          toobig_nlen, sizeof (toobig_nlen))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv2), ==, R_ASN1_DECODER_OVERFLOW);
  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

RTEST (rasn1ber, sequence_primitives, RTEST_FAST)
{
  static ruint8 ber_encoded[] = { 0x30, 0x80,
    0x01, 0x01, 0xff, /* BOOL */
    0x02, 0x01, 0x2a, /* INTEGER */
    0x02, 0x10, 0x2f, 0xa1, 0x76, 0xb3, 0x6e, 0xe9, 0xf0, 0x49,
    0xf4, 0x44, 0xb4, 0x00, 0x99, 0x66, 0x19, 0x45, /* INTEGER */
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, /* OBEJCT IDENTIFIER */
    0x00, 0x00 };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  rboolean v_bool;
  rint32 v_int;
  rmpint v_mpint;
  ruint32 v_oid[8];
  rsize size_oid = R_N_ELEMENTS (v_oid);
  rchar * str_oid;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_BER,
          ber_encoded, sizeof (ber_encoded))), !=, NULL);

  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_CLASS (&tlv), ==, R_ASN1_ID_UNIVERSAL);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_PC (&tlv), ==, R_ASN1_ID_CONSTRUCTED);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_TAG (&tlv), ==, R_ASN1_ID_SEQUENCE);

  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_CLASS (&tlv), ==, R_ASN1_ID_UNIVERSAL);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_PC (&tlv), ==, R_ASN1_ID_PRIMITIVE);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_TAG (&tlv), ==, R_ASN1_ID_BOOLEAN);
  r_assert_cmpint (r_asn1_bin_tlv_parse_integer_i32 (&tlv, &v_int), ==, R_ASN1_DECODER_WRONG_TYPE);
  r_assert_cmpint (r_asn1_bin_tlv_parse_boolean (&tlv, &v_bool), ==, R_ASN1_DECODER_OK);
  r_assert (v_bool);

  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_CLASS (&tlv), ==, R_ASN1_ID_UNIVERSAL);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_PC (&tlv), ==, R_ASN1_ID_PRIMITIVE);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_TAG (&tlv), ==, R_ASN1_ID_INTEGER);
  r_assert_cmpint (r_asn1_bin_tlv_parse_integer_i32 (&tlv, &v_int), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (v_int, ==, 42);

  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_CLASS (&tlv), ==, R_ASN1_ID_UNIVERSAL);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_PC (&tlv), ==, R_ASN1_ID_PRIMITIVE);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_TAG (&tlv), ==, R_ASN1_ID_INTEGER);
  r_mpint_init (&v_mpint);
  r_assert_cmpint (r_asn1_bin_tlv_parse_boolean (&tlv, &v_bool), ==, R_ASN1_DECODER_WRONG_TYPE);
  r_assert_cmpint (r_asn1_bin_tlv_parse_integer_i32 (&tlv, &v_int), ==, R_ASN1_DECODER_OVERFLOW);
  r_assert_cmpint (r_asn1_bin_tlv_parse_integer_mpint (&tlv, &v_mpint), ==, R_ASN1_DECODER_OK);
  r_mpint_clear (&v_mpint);

  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_CLASS (&tlv), ==, R_ASN1_ID_UNIVERSAL);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_PC (&tlv), ==, R_ASN1_ID_PRIMITIVE);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_TAG (&tlv), ==, R_ASN1_ID_OBJECT_IDENTIFIER);
  r_assert_cmpint (r_asn1_bin_tlv_parse_oid (&tlv, v_oid, &size_oid), ==, R_ASN1_DECODER_OK);
  /* 1.2.840.113549.1.7.1 */
  r_assert_cmpuint (size_oid, ==, 7);
  r_assert_cmpuint (v_oid[0], ==, 1);
  r_assert_cmpuint (v_oid[1], ==, 2);
  r_assert_cmpuint (v_oid[2], ==, 840);
  r_assert_cmpuint (v_oid[3], ==, 113549);
  r_assert_cmpuint (v_oid[4], ==, 1);
  r_assert_cmpuint (v_oid[5], ==, 7);
  r_assert_cmpuint (v_oid[6], ==, 1);
  r_assert_cmpint (r_asn1_bin_tlv_parse_oid_to_dot (&tlv, &str_oid), ==, R_ASN1_DECODER_OK);
  r_assert_cmpstr (str_oid, ==, "1.2.840.113549.1.7.1");
  r_free (str_oid);

  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_CLASS (&tlv), ==, R_ASN1_ID_UNIVERSAL);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_PC (&tlv), ==, R_ASN1_ID_PRIMITIVE);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_TAG (&tlv), ==, R_ASN1_ID_EOC);

  r_assert_cmpint (r_asn1_bin_decoder_out (dec, &tlv), ==, R_ASN1_DECODER_EOS);
  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

RTEST (rasn1ber, parse_oid_2_100_3, RTEST_FAST)
{
  /* 2.100.3 - From example in X.690 */
  static ruint8 ber_encoded[] = {
    0x06, 0x03, 0x81, 0x34, 0x03, /* OBEJCT IDENTIFIER */
  };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  ruint32 v_oid[8];
  rsize size_oid = R_N_ELEMENTS (v_oid);
  rchar * str_oid;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_BER,
          ber_encoded, sizeof (ber_encoded))), !=, NULL);

  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_tlv_parse_oid (&tlv, v_oid, &size_oid), ==, R_ASN1_DECODER_OK);
  r_assert_cmpuint (size_oid, ==, 3);
  r_assert_cmpuint (v_oid[0], ==, 2);
  r_assert_cmpuint (v_oid[1], ==, 100);
  r_assert_cmpuint (v_oid[2], ==, 3);

  r_assert_cmpint (r_asn1_bin_tlv_parse_oid_to_dot (&tlv, &str_oid), ==, R_ASN1_DECODER_OK);
  r_assert_cmpstr (str_oid, ==, "2.100.3");
  r_free (str_oid);
  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

RTEST (rasn1ber, parse_oid_2_999, RTEST_FAST)
{
  /* 2.999 - example?? */
  static ruint8 ber_encoded[] = {
    0x06, 0x02, 0x88, 0x37, /* OBEJCT IDENTIFIER */
  };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  ruint32 v_oid[8];
  rsize size_oid = R_N_ELEMENTS (v_oid);
  rchar * str_oid;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_BER,
          ber_encoded, sizeof (ber_encoded))), !=, NULL);

  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_tlv_parse_oid (&tlv, v_oid, &size_oid), ==, R_ASN1_DECODER_OK);
  r_assert_cmpuint (size_oid, ==, 2);
  r_assert_cmpuint (v_oid[0], ==, 2);
  r_assert_cmpuint (v_oid[1], ==, 999);

  r_assert_cmpint (r_asn1_bin_tlv_parse_oid_to_dot (&tlv, &str_oid), ==, R_ASN1_DECODER_OK);
  r_assert_cmpstr (str_oid, ==, "2.999");
  r_free (str_oid);
  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

RTEST (rasn1ber, invalid_decode_args, RTEST_FAST)
{
  static ruint8 ber_encoded[] = { 0x30, 0x80,
    0x01, 0x01, 0xff, /* BOOL */
    0x00, 0x00 };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_BER,
          ber_encoded, sizeof (ber_encoded))), !=, NULL);

  r_assert_cmpint (r_asn1_bin_decoder_next (NULL, &tlv), ==, R_ASN1_DECODER_INVALID_ARG);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, NULL), ==, R_ASN1_DECODER_INVALID_ARG);

  r_assert_cmpint (r_asn1_bin_decoder_into (NULL, &tlv), ==, R_ASN1_DECODER_INVALID_ARG);
  r_assert_cmpint (r_asn1_bin_decoder_into (dec, NULL), ==, R_ASN1_DECODER_INVALID_ARG);
  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_INVALID_ARG);

  r_assert_cmpint (r_asn1_bin_decoder_out (NULL, &tlv), ==, R_ASN1_DECODER_INVALID_ARG);
  r_assert_cmpint (r_asn1_bin_decoder_out (dec, NULL), ==, R_ASN1_DECODER_INVALID_ARG);
  r_assert_cmpint (r_asn1_bin_decoder_out (dec, &tlv), ==, R_ASN1_DECODER_INVALID_ARG);

  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_decoder_out (dec, &tlv), ==, R_ASN1_DECODER_INVALID_ARG);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_EOS);

  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

RTEST (rasn1ber, incomplete_stream, RTEST_FAST)
{
  static ruint8 ber_encoded[] = { 0x30, 0x80,
    0x01, 0x01, 0xff, /* BOOL */
    0x02, 0x01, 0x2a, /* INTEGER */
    /*0x00, 0x00*/ };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_BER,
          ber_encoded, sizeof (ber_encoded))), !=, NULL);

  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OVERFLOW);

  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

RTEST (rasn1ber, sequence_definite_length, RTEST_FAST)
{
  static ruint8 ber_encoded[] = { 0x30, 0x80,
    0x30, 0x06,
      0x01, 0x01, 0xff, /* BOOL */
      0x02, 0x01, 0x2a, /* INTEGER */
    0x02, 0x01, 0x02, /* INTEGER */
    0x00, 0x00 };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  rint32 v_int;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_BER,
          ber_encoded, sizeof (ber_encoded))), !=, NULL);

  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert (R_ASN1_BIN_TLV_IS_ID (&tlv, R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE));
  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert (R_ASN1_BIN_TLV_IS_ID (&tlv, R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE));
  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert (R_ASN1_BIN_TLV_ID_IS_TAG (&tlv, R_ASN1_ID_BOOLEAN));
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert (R_ASN1_BIN_TLV_ID_IS_TAG (&tlv, R_ASN1_ID_INTEGER));
  r_assert_cmpint (r_asn1_bin_tlv_parse_integer_i32 (&tlv, &v_int), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (v_int, ==, 42);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_EOC);
  r_assert_cmpint (r_asn1_bin_decoder_out (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert (R_ASN1_BIN_TLV_ID_IS_TAG (&tlv, R_ASN1_ID_INTEGER));
  r_assert_cmpint (r_asn1_bin_tlv_parse_integer_i32 (&tlv, &v_int), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (v_int, ==, 2);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert (R_ASN1_BIN_TLV_ID_IS_TAG (&tlv, R_ASN1_ID_EOC));
  r_assert_cmpint (r_asn1_bin_decoder_out (dec, &tlv), ==, R_ASN1_DECODER_EOS);

  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

RTEST (rasn1ber, stop_no_leak, RTEST_FAST)
{
  static ruint8 ber_encoded[] = { 0x30, 0x80,
    0x30, 0x06,
      0x01, 0x01, 0xff, /* BOOL */
      0x02, 0x01, 0x2a, /* INTEGER */
    0x02, 0x01, 0x02, /* INTEGER */
    0x00, 0x00 };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_BER,
          ber_encoded, sizeof (ber_encoded))), !=, NULL);

  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert (R_ASN1_BIN_TLV_IS_ID (&tlv, R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE));
  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert (R_ASN1_BIN_TLV_IS_ID (&tlv, R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE));
  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert (R_ASN1_BIN_TLV_ID_IS_TAG (&tlv, R_ASN1_ID_BOOLEAN));
  r_assert_cmpint (r_asn1_bin_decoder_out (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert (R_ASN1_BIN_TLV_ID_IS_TAG (&tlv, R_ASN1_ID_INTEGER));

  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

RTEST (rasn1ber, constructed_definite_long_form, RTEST_FAST)
{
  static ruint8 ber_encoded[] = {
    0x30, 0x81, 0x06,
      0x01, 0x01, 0xff, /* BOOL */
      0x02, 0x01, 0x2a /* INTEGER */
    };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_BER,
          ber_encoded, sizeof (ber_encoded))), !=, NULL);

  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert (R_ASN1_BIN_TLV_IS_ID (&tlv, R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE));
  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert (R_ASN1_BIN_TLV_ID_IS_TAG (&tlv, R_ASN1_ID_BOOLEAN));
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert (R_ASN1_BIN_TLV_ID_IS_TAG (&tlv, R_ASN1_ID_INTEGER));

  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

RTEST (rasn1ber, decoder_into_failure_no_stack_push, RTEST_FAST)
{
  /* BIT_STRING with len=2: one unused-bits byte (0x00) and one
   * content byte (0xFF). decoder_into uses the rest (1 byte) as a
   * sub-TLV, which can't possibly succeed (tlv_init needs >= 2).
   * The stack must NOT have been pushed in this failure path - if
   * it was, decoder_out would find a stale entry and return EOS
   * instead of the correct INVALID_ARG. */
  static const ruint8 encoded[] = { 0x03, 0x02, 0x00, 0xFF };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_BER,
          encoded, sizeof (encoded))), !=, NULL);

  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert (R_ASN1_BIN_TLV_ID_IS_TAG (&tlv, R_ASN1_ID_BIT_STRING));

  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), !=, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_decoder_out (dec, &tlv), ==, R_ASN1_DECODER_INVALID_ARG);

  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

RTEST (rasn1ber, empty_constructed_then_sibling, RTEST_FAST)
{
  /* Empty SEQUENCE (definite length 0) followed by an INTEGER as a
   * sibling. The decoder must NOT treat the zero-length SEQUENCE as
   * indefinite-length and absorb the sibling as its content. */
  static const ruint8 ber_encoded[] = {
    0x30, 0x00,             /* empty SEQUENCE */
    0x02, 0x01, 0x2a        /* INTEGER 42 */
  };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  rint32 v_int = 0;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_BER,
          ber_encoded, sizeof (ber_encoded))), !=, NULL);

  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert (R_ASN1_BIN_TLV_IS_ID (&tlv, R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE));
  r_assert_cmpuint (tlv.len, ==, 0);

  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert (R_ASN1_BIN_TLV_ID_IS_TAG (&tlv, R_ASN1_ID_INTEGER));
  r_assert_cmpint (r_asn1_bin_tlv_parse_integer_i32 (&tlv, &v_int), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (v_int, ==, 42);

  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

RTEST (rasn1ber, length_long_form_truncated, RTEST_FAST)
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
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_BER,
          trunc_1, sizeof (trunc_1))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OVERFLOW);
  r_asn1_bin_decoder_unref (dec);

  tlv = (RAsn1BinTLV)R_ASN1_BIN_TLV_INIT;
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_BER,
          trunc_2, sizeof (trunc_2))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OVERFLOW);
  r_asn1_bin_decoder_unref (dec);

  tlv = (RAsn1BinTLV)R_ASN1_BIN_TLV_INIT;
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_BER,
          trunc_4, sizeof (trunc_4))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OVERFLOW);
  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;


/* What contains the last element is longer than what there is, as is that element. */
RTEST (rasn1ber, out_of_element_past_the_end, RTEST_FAST)
{
  static const ruint8 encoded[] = { 0x30, 0x80, 0x7f, 0x80, 0x00, 0x00, 0x02, 0x04 };
  ruint8 * heap;
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;

  r_assert_cmpptr ((heap = r_memdup (encoded, sizeof (encoded))), !=, NULL);
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_BER, heap, sizeof (encoded))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_decoder_out (dec, &tlv), ==, R_ASN1_DECODER_OVERFLOW);
  r_assert_cmpptr (tlv.value + tlv.len, <=, heap + sizeof (encoded));
  r_asn1_bin_decoder_out (dec, &tlv);
  r_asn1_bin_decoder_unref (dec);
  r_free (heap);
}
RTEST_END;

/* The input decides how deep elements of indefinite length are nested. */
RTEST (rasn1ber, indefinite_length_nested_deep, RTEST_FAST)
{
  const rsize depth = 1000 * 1000;
  ruint8 * data;
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  rint32 v = 0;
  rsize i;

  /* depth SEQUENCEs in each other, then an INTEGER */
  r_assert_cmpptr ((data = r_malloc0 (depth * 4 + 3)), !=, NULL);
  for (i = 0; i < depth; i++) {
    data[i * 2] = 0x30;
    data[i * 2 + 1] = 0x80;
  }
  data[depth * 4] = 0x02;
  data[depth * 4 + 1] = 0x01;
  data[depth * 4 + 2] = 0x2a;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_BER, data, depth * 4 + 3)), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_tlv_parse_integer_i32 (&tlv, &v), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (v, ==, 42);
  r_asn1_bin_decoder_unref (dec);

  tlv = (RAsn1BinTLV)R_ASN1_BIN_TLV_INIT;
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_BER, data, depth * 4 + 3)), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_decoder_out (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert (R_ASN1_BIN_TLV_ID_IS_TAG (&tlv, R_ASN1_ID_INTEGER));
  r_asn1_bin_decoder_unref (dec);

  /* One EOC short */
  tlv = (RAsn1BinTLV)R_ASN1_BIN_TLV_INIT;
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_BER, data, depth * 4 - 2)), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OVERFLOW);
  r_asn1_bin_decoder_unref (dec);

  r_free (data);
}
RTEST_END;

/* Only what is constructed can have an indefinite length (X.690 8.1.3.2). */
RTEST (rasn1ber, indefinite_length_primitive, RTEST_FAST)
{
  static const struct {
    rsize size;
    ruint8 data[12];
  } cases[] = {
    { 7, { 0x02, 0x80, 0x01, 0x01, 0xff, 0x00, 0x00 } },                         /* INTEGER */
    { 7, { 0x04, 0x80, 0x04, 0x01, 0xff, 0x00, 0x00 } },                         /* OCTET STRING */
    { 8, { 0x03, 0x80, 0x00, 0x01, 0x01, 0xff, 0x00, 0x00 } },                   /* BIT STRING */
    { 7, { 0x80, 0x80, 0x01, 0x01, 0xff, 0x00, 0x00 } },                         /* [0] */
    { 9, { 0x30, 0x80, 0x02, 0x80, 0x00, 0x00, 0x00, 0x00, 0x05 } },             /* in a SEQUENCE */
  };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    r_memset (&tlv, 0, sizeof (tlv));
    r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_BER, cases[i].data, cases[i].size)), !=, NULL);
    if (cases[i].data[0] == 0x30) {
      r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
      r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_PARSE_ERROR);
    }
    r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_PARSE_ERROR);
    r_asn1_bin_decoder_unref (dec);
  }
}
RTEST_END;

static const struct {
  rsize size;
  ruint8 data[16];
} bad_eoc[] = {
  { 11, { 0x30, 0x80, 0x01, 0x01, 0xff, 0x00, 0x01, 0x07, 0x02, 0x01, 0x2a } },
  { 11, { 0x30, 0x80, 0x01, 0x01, 0xff, 0x00, 0x81, 0x00, 0x02, 0x01, 0x2a } },
  { 10, { 0x30, 0x80, 0x01, 0x01, 0xff, 0x20, 0x00, 0x02, 0x01, 0x2a } },
};

/* An end-of-contents has no contents, and says so in one octet (X.690 8.1.5). */
RTEST_LOOP (rasn1ber, end_of_contents_with_length, RTEST_FAST, 0, R_N_ELEMENTS (bad_eoc))
{
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT, seq;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_BER,
          bad_eoc[__i].data, bad_eoc[__i].size)), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  seq = tlv;

  /* Stepping over it, through it and out of it. */
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_PARSE_ERROR);
  tlv = seq;
  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert (R_ASN1_BIN_TLV_ID_IS_TAG (&tlv, R_ASN1_ID_BOOLEAN));
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_PARSE_ERROR);
  r_assert_cmpint (r_asn1_bin_decoder_out (dec, &tlv), ==, R_ASN1_DECODER_PARSE_ERROR);

  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

/* An element of indefinite length that is the last one of a definite length. */
RTEST (rasn1ber, indefinite_length_in_definite, RTEST_FAST)
{
  static const ruint8 encoded[] = {
    0x30, 0x0a,
      0x30, 0x80, 0x01, 0x01, 0xff, 0x00, 0x00, /* SEQUENCE with a BOOL */
      0x02, 0x01, 0x07,
    0x30, 0x07,
      0x30, 0x80, 0x01, 0x01, 0xff, 0x00, 0x00,
    0x02, 0x01, 0x2a };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT, last;
  rint32 v = 0;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_BER, encoded, sizeof (encoded))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_tlv_parse_integer_i32 (&tlv, &v), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (v, ==, 7);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_EOC);
  r_assert_cmpint (r_asn1_bin_decoder_out (dec, &tlv), ==, R_ASN1_DECODER_OK);

  /* Stepping over the last one, and out of it, both stop at the end of what contains it */
  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
  last = tlv;
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_EOC);
  tlv = last;
  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert (R_ASN1_BIN_TLV_ID_IS_TAG (&tlv, R_ASN1_ID_BOOLEAN));
  r_assert_cmpint (r_asn1_bin_decoder_out (dec, &tlv), ==, R_ASN1_DECODER_EOC);
  r_assert_cmpint (r_asn1_bin_decoder_out (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_tlv_parse_integer_i32 (&tlv, &v), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (v, ==, 42);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_EOS);
  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;
