#include <rlib/rcrypto.h>
#include "oomhook.h"

#include "wipewitness.h"

static const rchar pem_invalid[] =
  "---BEGIN PRIVATE KEY-----\n"
  "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCqGKukO1De7zhZj6+H0qtjTkVxwTCpvKe4eCZ0\n"
  "FPqri0cb2JZfXJ/DgYSF6vUpwmJG8wVQZKjeGcjDOL5UlsuusFncCzWBQ7RKNUSesmQRMSGkVb1/\n"
  "3j+skZ6UtW+5u09lHNsj6tQ51s1SPrCBkedbNf0Tp0GbMJDyR4e9T04ZZwIDAQAB\n"
  "-----END PRIVATE KEY-----\n";

RTEST (rcryptopem, invalid, RTEST_FAST)
{
  RPemParser * parser;

  r_assert_cmpptr (
      (parser = r_pem_parser_new (pem_invalid, sizeof (pem_invalid))), !=, NULL);
  r_assert_cmpptr (r_pem_parser_next_block (parser), == , NULL);

  r_pem_parser_unref (parser);
}
RTEST_END;

RTEST (rcryptopem, end_shares_dashes_with_begin, RTEST_FAST)
{
  static const rchar pem[] = "-----BEGIN CERTIFICATE-----END CERTIFICATE-----\n";
  RPemParser * parser;

  r_assert_cmpptr ((parser = r_pem_parser_new (R_STR_WITH_SIZE_ARGS (pem))), !=, NULL);
  r_assert_cmpptr (r_pem_parser_next_block (parser), ==, NULL);
  r_pem_parser_unref (parser);
}
RTEST_END;

static const rchar pem_rsa_pubkey[] =
  "-----BEGIN PUBLIC KEY-----\n"
  "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCqGKukO1De7zhZj6+H0qtjTkVxwTCpvKe4eCZ0\n"
  "FPqri0cb2JZfXJ/DgYSF6vUpwmJG8wVQZKjeGcjDOL5UlsuusFncCzWBQ7RKNUSesmQRMSGkVb1/\n"
  "3j+skZ6UtW+5u09lHNsj6tQ51s1SPrCBkedbNf0Tp0GbMJDyR4e9T04ZZwIDAQAB\n"
  "-----END PUBLIC KEY-----\n";
static const ruint8 raw_pubkey[] =
{
  0x30, 0x81, 0x9f, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
  0x05, 0x00, 0x03, 0x81, 0x8d, 0x00, 0x30, 0x81, 0x89, 0x02, 0x81, 0x81, 0x00, 0xaa, 0x18, 0xab,
  0xa4, 0x3b, 0x50, 0xde, 0xef, 0x38, 0x59, 0x8f, 0xaf, 0x87, 0xd2, 0xab, 0x63, 0x4e, 0x45, 0x71,
  0xc1, 0x30, 0xa9, 0xbc, 0xa7, 0xb8, 0x78, 0x26, 0x74, 0x14, 0xfa, 0xab, 0x8b, 0x47, 0x1b, 0xd8,
  0x96, 0x5f, 0x5c, 0x9f, 0xc3, 0x81, 0x84, 0x85, 0xea, 0xf5, 0x29, 0xc2, 0x62, 0x46, 0xf3, 0x05,
  0x50, 0x64, 0xa8, 0xde, 0x19, 0xc8, 0xc3, 0x38, 0xbe, 0x54, 0x96, 0xcb, 0xae, 0xb0, 0x59, 0xdc,
  0x0b, 0x35, 0x81, 0x43, 0xb4, 0x4a, 0x35, 0x44, 0x9e, 0xb2, 0x64, 0x11, 0x31, 0x21, 0xa4, 0x55,
  0xbd, 0x7f, 0xde, 0x3f, 0xac, 0x91, 0x9e, 0x94, 0xb5, 0x6f, 0xb9, 0xbb, 0x4f, 0x65, 0x1c, 0xdb,
  0x23, 0xea, 0xd4, 0x39, 0xd6, 0xcd, 0x52, 0x3e, 0xb0, 0x81, 0x91, 0xe7, 0x5b, 0x35, 0xfd, 0x13,
  0xa7, 0x41, 0x9b, 0x30, 0x90, 0xf2, 0x47, 0x87, 0xbd, 0x4f, 0x4e, 0x19, 0x67, 0x02, 0x03, 0x01,
  0x00, 0x01
};

RTEST (rcryptopem, parser_block_basics, RTEST_FAST)
{
  RPemParser * parser;
  RPemBlock * block;
  rchar * base64;
  ruint8 * raw;
  rsize size;
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  ruint32 oid[8];
  const ruint32 rsapubkeyoid[] = { 1, 2, 840, 113549, 1, 1, 1 };

  r_assert_cmpptr (
      (parser = r_pem_parser_new (pem_rsa_pubkey, sizeof (pem_rsa_pubkey))), !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), != , NULL);
  r_assert_cmpuint (r_pem_block_get_type (block), ==, R_PEM_TYPE_PUBLIC_KEY);
  r_assert (r_pem_block_is_key (block));
  r_assert (!r_pem_block_is_encrypted (block));
  r_assert_cmpuint (r_pem_block_get_blob_size (block), ==, 219);
  r_assert_cmpuint (r_pem_block_get_base64_size (block), ==, 219);

  r_assert_cmpptr ((base64 = r_pem_block_get_base64 (block, &size)), !=, NULL);
  r_assert_cmpuint (size, ==, 219);
  r_assert_cmpstr (base64, ==,
      "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCqGKukO1De7zhZj6+H0qtjTkVxwTCpvKe4eCZ0\n"
      "FPqri0cb2JZfXJ/DgYSF6vUpwmJG8wVQZKjeGcjDOL5UlsuusFncCzWBQ7RKNUSesmQRMSGkVb1/\n"
      "3j+skZ6UtW+5u09lHNsj6tQ51s1SPrCBkedbNf0Tp0GbMJDyR4e9T04ZZwIDAQAB\n");
  r_free (base64);

  r_assert_cmpptr ((raw = r_pem_block_decode_base64 (block, &size)), !=, NULL);
  r_assert_cmpuint (size, ==, ((219 - 3) / 4 ) * 3); /* = 162 */
  r_assert_cmpmem (raw, ==, raw_pubkey, size);
  r_free (raw);

  r_assert_cmpptr ((dec = r_pem_block_get_asn1_decoder (block)), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_PC (&tlv), ==, R_ASN1_ID_CONSTRUCTED);
  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_PC (&tlv), ==, R_ASN1_ID_CONSTRUCTED);
  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
  size = sizeof (oid);
  r_assert_cmpint (r_asn1_bin_tlv_parse_oid (&tlv, oid, &size), ==, R_ASN1_DECODER_OK);
  r_assert_cmpuint (size, ==, 7);
  r_assert_cmpmem (oid, ==, rsapubkeyoid, size);
  r_assert_cmpint (r_asn1_bin_decoder_out (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_TAG (&tlv), ==, R_ASN1_ID_BIT_STRING);
  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_PC (&tlv), ==, R_ASN1_ID_CONSTRUCTED);
  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_TAG (&tlv), ==, R_ASN1_ID_INTEGER);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpuint (R_ASN1_BIN_TLV_ID_TAG (&tlv), ==, R_ASN1_ID_INTEGER);
  r_asn1_bin_decoder_unref (dec);

  r_pem_block_unref (block);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), == , NULL);
  r_pem_parser_unref (parser);
}
RTEST_END;

/* What comes before and after a whole block */
static const struct { const rchar * before, * after; } r_test_pem_damaged[] = {
  { "", "" },
  { "-----BEGIN CERTIFICATE-----\nQUJD\n", "" },
  { "-----BEGIN PUBLIC KEY-----\nQUJD\n", "" },
  { "-----BEGIN PUBLIC KEY-----\nQUJD\n-----END PUBLIC KEY\n", "" },
  { "-----BEGIN PUBLIC KEY-----\nQUJD\n-----END PRIVATE KEY-----\n", "" },
  { "-----BEGIN PUBLIC KEY\nQUJD\n-----END PUBLIC KEY-----\n", "" },
  { "-----BEGIN PUBLIC KEY\r\n", "" },
  { "-----BEGIN PUBLIC", "" },
  { "-----BEGIN ", "" },
  { "-----BEGIN CERTIFICATE-----\nQUJD\n-----BEGIN PUBLIC KEY-----\nQUJD\n", "" },
  { "", "-----BEGIN PUBLIC KEY-----\nQUJD\n" },
  { "", "-----BEGIN PUBLIC KEY" },
};

RTEST_LOOP (rcryptopem, block_beside_damaged_one, RTEST_FAST, 0, R_N_ELEMENTS (r_test_pem_damaged))
{
  RPemParser * parser;
  RPemBlock * block;
  RCryptoKey * key;
  rchar * pem;
  rsize i;

  r_assert_cmpptr ((pem = r_strprintf ("%s%s%s", r_test_pem_damaged[__i].before, pem_rsa_pubkey,
          r_test_pem_damaged[__i].after)), !=, NULL);
  r_assert_cmpptr ((parser = r_pem_parser_new (pem, -1)), !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), !=, NULL);
  r_assert_cmpptr ((key = r_pem_block_get_key (block, NULL, 0)), !=, NULL);
  r_crypto_key_unref (key);
  r_pem_block_unref (block);
  for (i = 0; i < 2; i++)
    r_assert_cmpptr (r_pem_parser_next_block (parser), ==, NULL);
  r_pem_parser_unref (parser);
  r_free (pem);
}
RTEST_END;

RTEST (rcryptopem, get_base64_with_nul, RTEST_FAST)
{
  static const rchar pem[] = "-----BEGIN PUBLIC KEY-----\nQU\0JD\n-----END PUBLIC KEY-----\n";
  RPemParser * parser;
  RPemBlock * block;
  rchar * b64;
  rsize size = 0;

  r_assert_cmpptr ((parser = r_pem_parser_new (pem, sizeof (pem) - 1)), !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), !=, NULL);
  r_assert_cmpptr ((b64 = r_pem_block_get_base64 (block, &size)), !=, NULL);
  r_assert_cmpmemsize (b64, size, ==, "QU\0JD\n", 6);
  r_assert_cmpint (b64[size], ==, 0);
  r_free (b64);
  r_pem_block_unref (block);
  r_pem_parser_unref (parser);
}
RTEST_END;

/* The dashes of an END line can belong to the BEGIN line after it as well. */
RTEST (rcryptopem, end_shares_dashes_with_next_begin, RTEST_FAST)
{
  static const rchar pem[] = "-----BEGIN A-----\nQUJD\n-----END A-----BEGIN B-----\nQUJD\n-----END B-----\n";
  RPemParser * parser;
  RPemBlock * block;

  r_assert_cmpptr ((parser = r_pem_parser_new (R_STR_WITH_SIZE_ARGS (pem))), !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), !=, NULL);
  r_assert_cmpuint (r_pem_block_get_base64_size (block), ==, 5);
  r_pem_block_unref (block);
  r_assert_cmpptr (r_pem_parser_next_block (parser), ==, NULL);
  r_pem_parser_unref (parser);
}
RTEST_END;

static const rchar pem_multiple[] =
  "-----BEGIN PUBLIC KEY-----\n"
  "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCqGKukO1De7zhZj6+H0qtjTkVxwTCpvKe4eCZ0\n"
  "FPqri0cb2JZfXJ/DgYSF6vUpwmJG8wVQZKjeGcjDOL5UlsuusFncCzWBQ7RKNUSesmQRMSGkVb1/\n"
  "3j+skZ6UtW+5u09lHNsj6tQ51s1SPrCBkedbNf0Tp0GbMJDyR4e9T04ZZwIDAQAB\n"
  "-----END PUBLIC KEY-----\n"
  "-----BEGIN RSA PRIVATE KEY-----\n"
  "MIICXAIBAAKBgQCqGKukO1De7zhZj6+H0qtjTkVxwTCpvKe4eCZ0FPqri0cb2JZfXJ/DgYSF6vUp\n"
  "wmJG8wVQZKjeGcjDOL5UlsuusFncCzWBQ7RKNUSesmQRMSGkVb1/3j+skZ6UtW+5u09lHNsj6tQ5\n"
  "1s1SPrCBkedbNf0Tp0GbMJDyR4e9T04ZZwIDAQABAoGAFijko56+qGyN8M0RVyaRAXz++xTqHBLh\n"
  "3tx4VgMtrQ+WEgCjhoTwo23KMBAuJGSYnRmoBZM3lMfTKevIkAidPExvYCdm5dYq3XToLkkLv5L2\n"
  "pIIVOFMDG+KESnAFV7l2c+cnzRMW0+b6f8mR1CJzZuxVLL6Q02fvLi55/mbSYxECQQDeAw6fiIQX\n"
  "GukBI4eMZZt4nscy2o12KyYner3VpoeE+Np2q+Z3pvAMd/aNzQ/W9WaI+NRfcxUJrmfPwIGm63il\n"
  "AkEAxCL5HQb2bQr4ByorcMWm/hEP2MZzROV73yF41hPsRC9m66KrheO9HPTJuo3/9s5p+sqGxOlF\n"
  "L0NDt4SkosjgGwJAFklyR1uZ/wPJjj611cdBcztlPdqoxssQGnh85BzCj/u3WqBpE2vjvyyvyI5k\n"
  "X6zk7S0ljKtt2jny2+00VsBerQJBAJGC1Mg5Oydo5NwD6BiROrPxGo2bpTbu/fhrT8ebHkTz2epl\n"
  "U9VQQSQzY1oZMVX8i1m5WUTLPz2yLJIBQVdXqhMCQBGoiuSoSjafUhV7i1cEGpb88h5NBYZzWXGZ\n"
  "37sJ5QsW+sJyoNde3xH8vdXhzU7eT82D6X/scw9RZz+/6rCJ4p0=\n"
  "-----END RSA PRIVATE KEY-----\n";
RTEST (rcryptopem, multiple_blocks, RTEST_FAST)
{
  RPemParser * parser;
  RPemBlock * block;

  r_assert_cmpptr (
      (parser = r_pem_parser_new (pem_multiple, sizeof (pem_multiple))), !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), != , NULL);
  r_assert_cmpuint (r_pem_block_get_type (block), ==, R_PEM_TYPE_PUBLIC_KEY);
  r_assert (r_pem_block_is_key (block));
  r_pem_block_unref (block);

  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), != , NULL);
  r_assert_cmpuint (r_pem_block_get_type (block), ==, R_PEM_TYPE_RSA_PRIVATE_KEY);
  r_assert (r_pem_block_is_key (block));
  r_pem_block_unref (block);

  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), == , NULL);
  r_pem_parser_unref (parser);
}
RTEST_END;

RTEST (rcryptopem, rsa_pubkey, RTEST_FAST)
{
  RPemParser * parser;
  RPemBlock * block;
  RCryptoKey * key;
  rmpint mpint, mod;

  r_mpint_init (&mpint);
  r_mpint_init_str (&mod,
      "0x00aa18aba43b50deef38598faf87d2ab634e4571c130a9bca7b878267414faab8b47"
      "1bd8965f5c9fc3818485eaf529c26246f3055064a8de19c8c338be5496cbaeb059dc0b"
      "358143b44a35449eb264113121a455bd7fde3fac919e94b56fb9bb4f651cdb23ead439"
      "d6cd523eb08191e75b35fd13a7419b3090f24787bd4f4e1967", NULL, 16);

  r_assert_cmpptr (
      (parser = r_pem_parser_new (pem_rsa_pubkey, sizeof (pem_rsa_pubkey))), !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), != , NULL);
  r_assert_cmpuint (r_pem_block_get_type (block), ==, R_PEM_TYPE_PUBLIC_KEY);
  r_assert (r_pem_block_is_key (block));

  r_assert_cmpptr (r_pem_block_get_key (NULL, NULL, 0), ==, NULL);
  r_assert_cmpptr ((key = r_pem_block_get_key (block, NULL, 0)), !=, NULL);
  r_pem_block_unref (block);

  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), == , NULL);
  r_pem_parser_unref (parser);

  r_assert_cmpuint (r_crypto_key_get_type (key), ==, R_CRYPTO_PUBLIC_KEY);
  r_assert_cmpuint (r_crypto_key_get_algo (key), ==, R_CRYPTO_ALGO_RSA);
  r_assert_cmpuint (r_crypto_key_get_bitsize (key), ==, 1024);
  r_assert (r_rsa_pub_key_get_e (key, &mpint));
  r_assert_cmpint (r_mpint_ucmp_u32 (&mpint, 65537), ==, 0);
  r_assert (r_rsa_pub_key_get_n (key, &mpint));
  r_assert_cmpint (r_mpint_cmp (&mpint, &mod), ==, 0);

  r_mpint_clear (&mod);
  r_mpint_clear (&mpint);
  r_crypto_key_unref (key);
}
RTEST_END;

static const rchar pem_rsa_privkey[] =
  "-----BEGIN RSA PRIVATE KEY-----\n"
  "MIICXAIBAAKBgQCqGKukO1De7zhZj6+H0qtjTkVxwTCpvKe4eCZ0FPqri0cb2JZfXJ/DgYSF6vUp\n"
  "wmJG8wVQZKjeGcjDOL5UlsuusFncCzWBQ7RKNUSesmQRMSGkVb1/3j+skZ6UtW+5u09lHNsj6tQ5\n"
  "1s1SPrCBkedbNf0Tp0GbMJDyR4e9T04ZZwIDAQABAoGAFijko56+qGyN8M0RVyaRAXz++xTqHBLh\n"
  "3tx4VgMtrQ+WEgCjhoTwo23KMBAuJGSYnRmoBZM3lMfTKevIkAidPExvYCdm5dYq3XToLkkLv5L2\n"
  "pIIVOFMDG+KESnAFV7l2c+cnzRMW0+b6f8mR1CJzZuxVLL6Q02fvLi55/mbSYxECQQDeAw6fiIQX\n"
  "GukBI4eMZZt4nscy2o12KyYner3VpoeE+Np2q+Z3pvAMd/aNzQ/W9WaI+NRfcxUJrmfPwIGm63il\n"
  "AkEAxCL5HQb2bQr4ByorcMWm/hEP2MZzROV73yF41hPsRC9m66KrheO9HPTJuo3/9s5p+sqGxOlF\n"
  "L0NDt4SkosjgGwJAFklyR1uZ/wPJjj611cdBcztlPdqoxssQGnh85BzCj/u3WqBpE2vjvyyvyI5k\n"
  "X6zk7S0ljKtt2jny2+00VsBerQJBAJGC1Mg5Oydo5NwD6BiROrPxGo2bpTbu/fhrT8ebHkTz2epl\n"
  "U9VQQSQzY1oZMVX8i1m5WUTLPz2yLJIBQVdXqhMCQBGoiuSoSjafUhV7i1cEGpb88h5NBYZzWXGZ\n"
  "37sJ5QsW+sJyoNde3xH8vdXhzU7eT82D6X/scw9RZz+/6rCJ4p0=\n"
  "-----END RSA PRIVATE KEY-----\n";
RTEST (rcryptopem, rsa_privkey, RTEST_FAST)
{
  RPemParser * parser;
  RPemBlock * block;
  RCryptoKey * key;
  rmpint mpint, expected;

  r_mpint_init (&mpint);

  r_assert_cmpptr (
      (parser = r_pem_parser_new (pem_rsa_privkey, sizeof (pem_rsa_privkey))), !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), != , NULL);
  r_assert_cmpuint (r_pem_block_get_type (block), ==, R_PEM_TYPE_RSA_PRIVATE_KEY);
  r_assert (r_pem_block_is_key (block));

  r_assert_cmpptr (r_pem_block_get_key (NULL, NULL, 0), ==, NULL);
  r_assert_cmpptr ((key = r_pem_block_get_key (block, NULL, 0)), !=, NULL);
  r_pem_block_unref (block);

  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), == , NULL);
  r_pem_parser_unref (parser);

  r_assert_cmpuint (r_crypto_key_get_type (key), ==, R_CRYPTO_PRIVATE_KEY);
  r_assert_cmpuint (r_crypto_key_get_algo (key), ==, R_CRYPTO_ALGO_RSA);
  r_assert_cmpuint (r_crypto_key_get_bitsize (key), ==, 1024);

  r_assert (r_rsa_priv_key_get_e (key, &mpint));
  r_assert_cmpint (r_mpint_ucmp_u32 (&mpint, 65537), ==, 0);

  r_assert (r_rsa_pub_key_get_n (key, &mpint));
  r_mpint_init_str (&expected,
      "0x00aa18aba43b50deef38598faf87d2ab634e4571c130a9bca7b878267414faab8b47"
      "1bd8965f5c9fc3818485eaf529c26246f3055064a8de19c8c338be5496cbaeb059dc0b"
      "358143b44a35449eb264113121a455bd7fde3fac919e94b56fb9bb4f651cdb23ead439"
      "d6cd523eb08191e75b35fd13a7419b3090f24787bd4f4e1967", NULL, 16);
  r_assert_cmpint (r_mpint_cmp (&mpint, &expected), ==, 0);
  r_mpint_clear (&expected);

  r_assert (r_rsa_priv_key_get_d (key, &mpint));
  r_mpint_init_str (&expected,
      "0x1628e4a39ebea86c8df0cd11572691017cfefb14ea1c12e1dedc7856032dad0f9612"
      "00a38684f0a36dca30102e2464989d19a805933794c7d329ebc890089d3c4c6f602766"
      "e5d62add74e82e490bbf92f6a482153853031be2844a700557b97673e727cd1316d3e6"
      "fa7fc991d4227366ec552cbe90d367ef2e2e79fe66d26311", NULL, 16);
  r_assert_cmpint (r_mpint_cmp (&mpint, &expected), ==, 0);
  r_mpint_clear (&expected);
  r_mpint_clear (&mpint);

  /* Verify all RSA priv key intermediates */
  {
    rmpint qp, dp, dq, q, p, n, e, d, tmp;
    r_mpint_init (&tmp);
    r_mpint_init (&d);
    r_mpint_init (&e);
    r_mpint_init (&n);
    r_mpint_init (&q);
    r_mpint_init (&p);
    r_mpint_init (&dp);
    r_mpint_init (&dq);
    r_mpint_init (&qp);

    r_assert (r_rsa_pub_key_get_n (key, &n));
    r_assert (r_rsa_pub_key_get_e (key, &e));
    r_assert (r_rsa_priv_key_get_d (key, &d));
    r_assert (r_rsa_priv_key_get_q (key, &q));
    r_assert (r_rsa_priv_key_get_p (key, &p));
    r_assert (r_rsa_priv_key_get_dp (key, &dp));
    r_assert (r_rsa_priv_key_get_dq (key, &dq));
    r_assert (r_rsa_priv_key_get_qp (key, &qp));

    r_assert_cmpuint (r_mpint_isprime (&q), >=, R_MPINT_CERTAIN_PRIME);
    r_assert_cmpuint (r_mpint_isprime (&p), >=, R_MPINT_CERTAIN_PRIME);

    r_assert (r_mpint_mul (&tmp, &p, &q));
    r_assert_cmpint (r_mpint_cmp (&tmp, &n), ==, 0);

    r_assert (r_mpint_invmod (&tmp, &q, &p));
    r_assert_cmpint (r_mpint_cmp (&tmp, &qp), ==, 0);

    r_mpint_sub_i32 (&p, &p, 1);
    r_mpint_sub_i32 (&q, &q, 1);
    r_mpint_mul (&tmp, &p, &q);
    r_assert (r_mpint_invmod (&tmp, &e, &tmp));
    r_assert_cmpint (r_mpint_cmp (&tmp, &d), ==, 0);

    r_assert (r_mpint_mod (&tmp, &d, &p));
    r_assert_cmpint (r_mpint_cmp (&tmp, &dp), ==, 0);
    r_assert (r_mpint_mod (&tmp, &d, &q));
    r_assert_cmpint (r_mpint_cmp (&tmp, &dq), ==, 0);
    r_mpint_add_i32 (&p, &p, 1);
    r_mpint_add_i32 (&q, &q, 1);

    r_mpint_clear (&qp);
    r_mpint_clear (&dq);
    r_mpint_clear (&dp);
    r_mpint_clear (&p);
    r_mpint_clear (&q);
    r_mpint_clear (&e);
    r_mpint_clear (&n);
    r_mpint_clear (&d);
    r_mpint_clear (&tmp);
  }

  r_crypto_key_unref (key);
}
RTEST_END;

static const rchar pem_dsa_privkey[] =
  "-----BEGIN DSA PRIVATE KEY-----\n"
  "MIIDVgIBAAKCAQEAxua7q5J1lZHGc7k+14BHPkiet0zu8lp3Mlxj1Kl/RwCFQNbI\n"
  "g0KtQOfyHxCNsyIDF34Tu/k3zlNt++tb7+DuVhp7sMHS5fTZHDb3Kgr5MT/Oc1M2\n"
  "rod0+f8fiWXvu4mqmRaBDBeABDeoMpG/3pBpN+t9JdhHEb028rNQGz1LtahvLsro\n"
  "+CHv8SaB6I4cpJfj1cP6KG+QVFIV14vmpXmHMN96l+TwaGXRzIr2Okz/IqVG5RSQ\n"
  "/WlIzBSsKum3JGmqpeZqbRR8W4WExPZInI1PKjZJ+fJlvvyVthxUslAskD47eXjr\n"
  "144fc52/8+rtu86y0EqD3pDuKbPm3SGid/rcQwIhALDsV5jRBBvFZjL4wjz/SbaS\n"
  "JHMiu4DxFQ9wSziKXWbDAoIBAHhbdAt6lBFNaFHr1e/58LkksQPKeDD0oRqUqiuW\n"
  "Dqjhn2EBIxsUzAQKOVdkLEp380WNQxu09yswKhr8q5qpG8cuzZup73hflVHiVYK/\n"
  "RKA66coGPnyOdW4386SQu7hxJlD+OJr/I+R1wy/DxmMXvOM9cZWGH1cLRBT2KlV+\n"
  "ut4ZoFI37TM4MpjlPJAjzgWxkVk1605MhPQdPZJ8gNEZhov/TEx9DHTvRnTtx1NO\n"
  "6JvMkdWvfyqMqoQOLABTKNdV0T4YnXlkPh3noR/SqBGnMOa69SM62/W3wevY7YdM\n"
  "AGpEy0ApmwsRU+PCekqlxK2LF+DS4g8ZUgpt6PgXMcek7psCggEBAJNRaaTFe253\n"
  "sOVm/JmUgsO1QB5GI5hOEWLpC8KHxgwnnf/GQUaJLrN8TT4hXgJM2CdvdAkY6et1\n"
  "HpT6BUoz1cYTgsE3ToIsbH3SzPJvU7jzcPOvY1jQv+xVBrU8Ydw2D8pydbAcw/L6\n"
  "JZnGpFBqeHa1iFAQc0B8ToXEgxnmGAdPIOAKAHX0S4m6CrP5fKwYbmzu8WuWO4bR\n"
  "qvX7QJofrs2RaGFESulw0VrMFffJ/gufHTvhDaMW7TSCKo1tBZK9SdEbWCQN2stn\n"
  "fnRSyZFQ+v02oyQtLg+3vSuCx4PS9DM9/Uh3r9JDDH3GveUMbqw8Dmy6WH9iV3oO\n"
  "Jt8aVF8F4CMCIH86vMIuSZ2+Lmo2YYJXTrVLQq2cRCcDjFYOtRtQYtyb\n"
  "-----END DSA PRIVATE KEY-----\n";
RTEST (rcryptopem, dsa_privkey, RTEST_FAST)
{
  RPemParser * parser;
  RPemBlock * block;
  RCryptoKey * key;
  rmpint mpint, expected;

  r_mpint_init (&mpint);

  r_assert_cmpptr (
      (parser = r_pem_parser_new (pem_dsa_privkey, sizeof (pem_dsa_privkey))), !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), != , NULL);
  r_assert_cmpuint (r_pem_block_get_type (block), ==, R_PEM_TYPE_DSA_PRIVATE_KEY);
  r_assert (r_pem_block_is_key (block));

  r_assert_cmpptr (r_pem_block_get_key (NULL, NULL, 0), ==, NULL);
  r_assert_cmpptr ((key = r_pem_block_get_key (block, NULL, 0)), !=, NULL);
  r_pem_block_unref (block);

  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), == , NULL);
  r_pem_parser_unref (parser);

  r_assert_cmpuint (r_crypto_key_get_type (key), ==, R_CRYPTO_PRIVATE_KEY);
  r_assert_cmpuint (r_crypto_key_get_algo (key), ==, R_CRYPTO_ALGO_DSA);
  r_assert_cmpuint (r_crypto_key_get_bitsize (key), ==, 2048);

  r_assert (r_dsa_pub_key_get_p (key, &mpint));
  r_mpint_init_str (&expected,
      "0x00c6e6bbab92759591c673b93ed780473e489eb74ceef25a77325c63d4a97f470085"
      "40d6c88342ad40e7f21f108db32203177e13bbf937ce536dfbeb5befe0ee561a7bb0c1"
      "d2e5f4d91c36f72a0af9313fce735336ae8774f9ff1f8965efbb89aa9916810c178004"
      "37a83291bfde906937eb7d25d84711bd36f2b3501b3d4bb5a86f2ecae8f821eff12681"
      "e88e1ca497e3d5c3fa286f90545215d78be6a5798730df7a97e4f06865d1cc8af63a4c"
      "ff22a546e51490fd6948cc14ac2ae9b72469aaa5e66a6d147c5b8584c4f6489c8d4f2a"
      "3649f9f265befc95b61c54b2502c903e3b7978ebd78e1f739dbff3eaedbbceb2d04a83"
      "de90ee29b3e6dd21a277fadc43", NULL, 16);
  r_assert_cmpint (r_mpint_cmp (&mpint, &expected), ==, 0);
  r_mpint_clear (&expected);

  r_assert (r_dsa_pub_key_get_y (key, &mpint));
  r_mpint_init_str (&expected,
      "0x00935169a4c57b6e77b0e566fc999482c3b5401e4623984e1162e90bc287c60c279d"
      "ffc64146892eb37c4d3e215e024cd8276f740918e9eb751e94fa054a33d5c61382c137"
      "4e822c6c7dd2ccf26f53b8f370f3af6358d0bfec5506b53c61dc360fca7275b01cc3f2"
      "fa2599c6a4506a7876b588501073407c4e85c48319e618074f20e00a0075f44b89ba0a"
      "b3f97cac186e6ceef16b963b86d1aaf5fb409a1faecd916861444ae970d15acc15f7c9"
      "fe0b9f1d3be10da316ed34822a8d6d0592bd49d11b58240ddacb677e7452c99150fafd"
      "36a3242d2e0fb7bd2b82c783d2f4333dfd4877afd2430c7dc6bde50c6eac3c0e6cba58"
      "7f62577a0e26df1a545f05e023", NULL, 16);
  r_assert_cmpint (r_mpint_cmp (&mpint, &expected), ==, 0);
  r_mpint_clear (&expected);

  r_assert (r_dsa_priv_key_get_x (key, &mpint));
  r_assert_cmpuint (mpint.flags & R_MPINT_FLAG_SECURE_CLEAR, !=, 0);
  r_mpint_init_str (&expected,
      "0x7f3abcc22e499dbe2e6a366182574eb54b42ad9c4427038c560eb51b5062dc9b",
      NULL, 16);
  r_assert_cmpint (r_mpint_cmp (&mpint, &expected), ==, 0);
  r_mpint_clear (&expected);
  r_mpint_clear (&mpint);
  r_crypto_key_unref (key);
}
RTEST_END;

static const rchar pem_dsa_pubkey[] =
  "-----BEGIN PUBLIC KEY-----\n"
  "MIIDRzCCAjkGByqGSM44BAEwggIsAoIBAQDG5rurknWVkcZzuT7XgEc+SJ63TO7y\n"
  "WncyXGPUqX9HAIVA1siDQq1A5/IfEI2zIgMXfhO7+TfOU23761vv4O5WGnuwwdLl\n"
  "9NkcNvcqCvkxP85zUzauh3T5/x+JZe+7iaqZFoEMF4AEN6gykb/ekGk3630l2EcR\n"
  "vTbys1AbPUu1qG8uyuj4Ie/xJoHojhykl+PVw/oob5BUUhXXi+aleYcw33qX5PBo\n"
  "ZdHMivY6TP8ipUblFJD9aUjMFKwq6bckaaql5mptFHxbhYTE9kicjU8qNkn58mW+\n"
  "/JW2HFSyUCyQPjt5eOvXjh9znb/z6u27zrLQSoPekO4ps+bdIaJ3+txDAiEAsOxX\n"
  "mNEEG8VmMvjCPP9JtpIkcyK7gPEVD3BLOIpdZsMCggEAeFt0C3qUEU1oUevV7/nw\n"
  "uSSxA8p4MPShGpSqK5YOqOGfYQEjGxTMBAo5V2QsSnfzRY1DG7T3KzAqGvyrmqkb\n"
  "xy7Nm6nveF+VUeJVgr9EoDrpygY+fI51bjfzpJC7uHEmUP44mv8j5HXDL8PGYxe8\n"
  "4z1xlYYfVwtEFPYqVX663hmgUjftMzgymOU8kCPOBbGRWTXrTkyE9B09knyA0RmG\n"
  "i/9MTH0MdO9GdO3HU07om8yR1a9/KoyqhA4sAFMo11XRPhideWQ+HeehH9KoEacw\n"
  "5rr1Izrb9bfB69jth0wAakTLQCmbCxFT48J6SqXErYsX4NLiDxlSCm3o+Bcxx6Tu\n"
  "mwOCAQYAAoIBAQCTUWmkxXtud7DlZvyZlILDtUAeRiOYThFi6QvCh8YMJ53/xkFG\n"
  "iS6zfE0+IV4CTNgnb3QJGOnrdR6U+gVKM9XGE4LBN06CLGx90szyb1O483Dzr2NY\n"
  "0L/sVQa1PGHcNg/KcnWwHMPy+iWZxqRQanh2tYhQEHNAfE6FxIMZ5hgHTyDgCgB1\n"
  "9EuJugqz+XysGG5s7vFrljuG0ar1+0CaH67NkWhhRErpcNFazBX3yf4Lnx074Q2j\n"
  "Fu00giqNbQWSvUnRG1gkDdrLZ350UsmRUPr9NqMkLS4Pt70rgseD0vQzPf1Id6/S\n"
  "Qwx9xr3lDG6sPA5sulh/Yld6DibfGlRfBeAj\n"
  "-----END PUBLIC KEY-----\n";

RTEST (rcryptopem, dsa_pubkey, RTEST_FAST)
{
  RPemParser * parser;
  RPemBlock * block;
  RCryptoKey * key;
  rmpint mpint, expected;

  r_mpint_init (&mpint);

  r_assert_cmpptr (
      (parser = r_pem_parser_new (pem_dsa_pubkey, sizeof (pem_dsa_pubkey))), !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), != , NULL);
  r_assert_cmpuint (r_pem_block_get_type (block), ==, R_PEM_TYPE_PUBLIC_KEY);
  r_assert (r_pem_block_is_key (block));

  r_assert_cmpptr (r_pem_block_get_key (NULL, NULL, 0), ==, NULL);
  r_assert_cmpptr ((key = r_pem_block_get_key (block, NULL, 0)), !=, NULL);
  r_assert_cmpuint (r_crypto_key_get_type (key), ==, R_CRYPTO_PUBLIC_KEY);
  r_assert_cmpuint (r_crypto_key_get_algo (key), ==, R_CRYPTO_ALGO_DSA);
  r_assert_cmpuint (r_crypto_key_get_bitsize (key), ==, 2048);
  r_pem_block_unref (block);

  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), == , NULL);
  r_pem_parser_unref (parser);

  r_assert (r_dsa_pub_key_get_p (key, &mpint));
  r_assert (!r_mpint_iszero (&mpint));
  r_assert (r_dsa_pub_key_get_q (key, &mpint));
  r_assert (!r_mpint_iszero (&mpint));
  r_assert (r_dsa_pub_key_get_g (key, &mpint));
  r_assert (!r_mpint_iszero (&mpint));

  r_assert (r_dsa_pub_key_get_y (key, &mpint));
  r_mpint_init_str (&expected,
      "0x00935169a4c57b6e77b0e566fc999482c3b5401e4623984e1162e90bc287c60c279d"
      "ffc64146892eb37c4d3e215e024cd8276f740918e9eb751e94fa054a33d5c61382c137"
      "4e822c6c7dd2ccf26f53b8f370f3af6358d0bfec5506b53c61dc360fca7275b01cc3f2"
      "fa2599c6a4506a7876b588501073407c4e85c48319e618074f20e00a0075f44b89ba0a"
      "b3f97cac186e6ceef16b963b86d1aaf5fb409a1faecd916861444ae970d15acc15f7c9"
      "fe0b9f1d3be10da316ed34822a8d6d0592bd49d11b58240ddacb677e7452c99150fafd"
      "36a3242d2e0fb7bd2b82c783d2f4333dfd4877afd2430c7dc6bde50c6eac3c0e6cba58"
      "7f62577a0e26df1a545f05e023", NULL, 16);
  r_assert_cmpint (r_mpint_cmp (&mpint, &expected), ==, 0);
  r_mpint_clear (&expected);

  r_mpint_clear (&mpint);
  r_crypto_key_unref (key);
}
RTEST_END;

RTEST (rcryptopem, write_rsa_pub_key, RTEST_FAST)
{
  RCryptoKey * key;
  rchar * pem;
  rsize size;
  rmpint n, e;

  r_mpint_init_str (&n,
      "0x00aa18aba43b50deef38598faf87d2ab634e4571c130a9bca7b878267414faab8b47"
      "1bd8965f5c9fc3818485eaf529c26246f3055064a8de19c8c338be5496cbaeb059dc0b"
      "358143b44a35449eb264113121a455bd7fde3fac919e94b56fb9bb4f651cdb23ead439"
      "d6cd523eb08191e75b35fd13a7419b3090f24787bd4f4e1967", NULL, 16);
  r_mpint_init_str (&e, "0x10001", NULL, 16);

  r_assert_cmpptr ((key = r_rsa_pub_key_new (&n, &e)), !=, NULL);
  r_mpint_clear (&n);
  r_mpint_clear (&e);

  r_assert_cmpptr ((pem = r_pem_write_public_key_dup (key, 76, &size)), !=, NULL);
  r_assert_cmpuint (sizeof (pem_rsa_pubkey) - 1, ==, size);
  r_assert_cmpmem (pem_rsa_pubkey, ==, pem, size);

  r_crypto_key_unref (key);
  r_free (pem);
}
RTEST_END;

const rchar pem_rsa_x509[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIIC8TCCAdmgAwIBAgIJALoi/+XOQDHjMA0GCSqGSIb3DQEBCwUAMA8xDTALBgNV\n"
  "BAMMBHJsaWIwHhcNMTYxMTE1MTMzNjI0WhcNMTcxMTE1MTMzNjI0WjAPMQ0wCwYD\n"
  "VQQDDARybGliMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwjolUmQU\n"
  "r9Q2FZ7O3qau+Z6+VvuJROvxzjt1aIQLLO/hF0Ya56BZCZD5aKyqQM//fTm97VTb\n"
  "CQYBaNg03D20XPDIWmr7EdHxYK+YI+jz7DrWqhM4jwSvvteXXXWD7bVdCq+RyveD\n"
  "NrgoGZqL5UCiWS1BWkB9nS/KQtgxrT3hWSOlG1xRh6hfeIy4H2CB3Qk/Q3PHjMcH\n"
  "7CKhCj+ctbqR3r2K3BLL3fgZKnfQdCPsZplN8Ey4hSOc/67NQK/yn/S0JgeHmjb8\n"
  "D5xbaDiOloOHJJg6dm1QU0UuEpiK2Uda0VR6TGu9Ci05h5U3HoV9CbyAGQhmFSem\n"
  "NreAELYv89sMgwIDAQABo1AwTjAdBgNVHQ4EFgQUXFVr3x4Bcglp/MP0ZFEk/Ntz\n"
  "wJYwHwYDVR0jBBgwFoAUXFVr3x4Bcglp/MP0ZFEk/NtzwJYwDAYDVR0TBAUwAwEB\n"
  "/zANBgkqhkiG9w0BAQsFAAOCAQEAL4ZKyDRXP3+Jr/GN+p6WbFW3tHuhxWxy8rMy\n"
  "W7OHX/sHASzJiaEmjtIlPx/7uFFowktEmXyybEmBvYp64UZ2mo2v+CCm+236wPTS\n"
  "gGfpcp9nP2RI0VFdJLHuqWapa5CQJZISRAO/tj7UqflOWBohm04EvmJe53JGEq+4\n"
  "Dk41kC+z3jVPGHG+jR3uYOw7JCmFT+bt4P5EDxGAKe9eoweLHBJ8vlJ7cUdHhBv1\n"
  "BUCMVR86kPZFzHKVQtWNXt26H/khgz7RA/qUSJA17Nk2h0h60b1AbkljkduWWIMZ\n"
  "5B2DUz4MEDUHjppHF9+A2q5ZN+25eOYbrkS5Dq50VPNrvd8dSQ==\n"
  "-----END CERTIFICATE-----\n";
RTEST (rcryptopem, rsa_x509_cert, RTEST_FAST)
{
  RPemParser * parser;
  RPemBlock * block;
  RCryptoCert * cert;
  rchar * pemout;
  rsize size;

  r_assert_cmpptr (
      (parser = r_pem_parser_new (pem_rsa_x509, sizeof (pem_rsa_x509))), !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), != , NULL);
  r_assert_cmpuint (r_pem_block_get_type (block), ==, R_PEM_TYPE_CERTIFICATE);

  r_assert_cmpptr ((cert = r_pem_block_get_cert (block)), !=, NULL);
  r_pem_block_unref (block);
  r_pem_parser_unref (parser);

  r_assert_cmpuint (r_crypto_cert_get_type (cert), ==, R_CRYPTO_CERT_X509);
  r_assert_cmpuint (r_crypto_x509_cert_serial_number (cert),
      ==, RUINT64_CONSTANT (13412564002735665635));

  r_assert_cmpptr ((pemout = r_pem_write_cert_dup (cert, 64, &size)), !=, NULL);
  r_crypto_cert_unref (cert);

  r_assert_cmpuint (sizeof (pem_rsa_x509) - 1, ==, size);
  r_assert_cmpstr (pem_rsa_x509, ==, pemout);
  r_free (pemout);
}
RTEST_END;

RTEST (rcryptopem, write_cert_tight_buffer, RTEST_FAST)
{
  /* r_pem_write_cert used to compute its size check with sizeof(END)-1
   * but the END copy went through r_stpncpy with sizeof(END), so the
   * trailing NUL plus the conditional newline could overflow a tight
   * caller-supplied buffer by up to two bytes. Probe with a buffer
   * sized to the strlen of the documented output - the function must
   * refuse to write rather than overflow. */
  RPemParser * parser;
  RPemBlock * block;
  RCryptoCert * cert;
  rchar * buf;
  rsize tight, written = 0xdeadbeef;

  r_assert_cmpptr (
      (parser = r_pem_parser_new (pem_rsa_x509, sizeof (pem_rsa_x509))), !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), !=, NULL);
  r_assert_cmpptr ((cert = r_pem_block_get_cert (block)), !=, NULL);
  r_pem_block_unref (block);
  r_pem_parser_unref (parser);

  /* Tight = the strlen of the canonical PEM. The buggy implementation
   * accepted this size and then wrote the trailing NUL one byte past
   * the end. */
  tight = sizeof (pem_rsa_x509) - 1;
  buf = r_malloc (tight);
  r_assert (!r_pem_write_cert (cert, buf, tight, 64, &written));
  r_assert_cmpuint (written, ==, 0xdeadbeef);
  r_free (buf);

  r_crypto_cert_unref (cert);
}
RTEST_END;


RTEST (rcryptopem, write_oversized_pub_key_dup, RTEST_FAST)
{
  /* PEM output for a ~32 Kbit RSA modulus exceeds the legacy 4096-byte
   * scratch buffer.  r_pem_write_public_key_dup must size its buffer
   * to fit any key, not refuse with NULL. */
  RCryptoKey * key;
  rmpint n, e;
  rchar * pem;
  rsize size;
  rchar * big_n;
  rsize bn_hex_size = 8192;  /* 32768 bits */
  rsize i;

  big_n = r_malloc (bn_hex_size + 1);
  /* Leading nibble 7 keeps the high bit (sign) clear in DER. */
  big_n[0] = '7';
  for (i = 1; i < bn_hex_size; i++)
    big_n[i] = 'f';
  big_n[bn_hex_size] = '\0';

  r_mpint_init_str (&n, big_n, NULL, 16);
  r_mpint_init_str (&e, "0x10001", NULL, 16);
  r_free (big_n);

  r_assert_cmpptr ((key = r_rsa_pub_key_new (&n, &e)), !=, NULL);
  r_mpint_clear (&n);
  r_mpint_clear (&e);

  r_assert_cmpptr ((pem = r_pem_write_public_key_dup (key, 76, &size)),
      !=, NULL);
  r_assert_cmpuint (size, >, 4096);
  r_free (pem);
  r_crypto_key_unref (key);
}
RTEST_END;

/* Generated with:
 *   openssl genrsa 1024 | openssl rsa -aes128 -passout pass:test123 -traditional
 * and the same key encrypted with -aes256.  pem_legacy_unenc is the same
 * private key in clear PKCS#1 form for direct round-trip comparison. */
static const rchar pem_legacy_unenc[] =
  "-----BEGIN RSA PRIVATE KEY-----\n"
  "MIICXAIBAAKBgQDGVQV6eG2r8ZQ3y8+KkYqweaKw4GiX7Ce/w1+XR+rSpeSFuo2I\n"
  "I4645ISjZ0rf6YCkEKb5u7RZo/UGQh8aRmBUtV2vU4O6S6sO1yoA1rTmtXVNtcz+\n"
  "sAdz0UNZ0ocSHf01OUDBAX5i8v7NfDuyP2OU6Nr1iUTwqmFpIc6r/jf90wIDAQAB\n"
  "AoGANWkWFZoy5rgjEzeWx5lUQRwwnPOCF0+okLLbnlDmwx2bwguwK7ZvrAkWUy7w\n"
  "8gXe98/oN569/dnylWHfIGNNc2iLcZGhVHODjWNQPFCuUgG+IRqk4b73MWoCsemA\n"
  "gGoKRHs/TyMgwieDNZZLeG1Vx9KaFufpVIenQnpBN77qYuECQQD4E9to23EZe33g\n"
  "Bw58xiacayMPyrICP8sIlXg1V68Z9YOQ8ct1YzKtarRq+QGhDdZPpL6UowgVrijA\n"
  "eEuMfOxxAkEAzKp5M2qQz1G2bxWbfwNLSZ1/L/PRW+Karpj3U0Lh//G5yY6dyQdt\n"
  "thqD1PoCUFpIRmsI5uhAcDVf5GyVgHsAgwJBAIUF8NMrSFxHsdmdLxGNF0ssz+I5\n"
  "6HX4SyDRNWI1IHmlAuWIIndRt+zxmMj7uPnpd4/BYUhGm6E0gDmkx64PlqECQApT\n"
  "By4q0AdFTfiolGGB3whlo4bdu8/wzHDGUqOmmhP5M7ARO7BqaYRoLgJOYlN/WmoC\n"
  "+D39tVJzvtSdDaWfjtUCQAwNOpsXWARsfWotrxtkH3HoFiYBINEfCo7gw4KvDEPY\n"
  "QuMnseY1HLsFVtDaDr2MbZORjmF9XengxVPXzDPc+v0=\n"
  "-----END RSA PRIVATE KEY-----\n";

static const rchar pem_legacy_enc_aes128[] =
  "-----BEGIN RSA PRIVATE KEY-----\n"
  "Proc-Type: 4,ENCRYPTED\n"
  "DEK-Info: AES-128-CBC,0C5C4D4C3B5ACD3CCFCD1D8F481723CF\n"
  "\n"
  "F7p4G2R0sXHjnZ1gjlS5+pdvYamM8bfA5POaMMoRSFXlq2cUJaahpfKaXRMWtEX/\n"
  "zRJVsnMV26C+Z0BJid09xIiVMzDyl9I07gWxm+LvCkTt2JcmQuEM1xEoDypGrn2S\n"
  "cKc3lKkgiLmQikdkDr+WBwfVuHY+Ry78NjEzDkA1GZXKZy4v+aXir8Hz61zU3kTc\n"
  "Zq+pFUIm9TjX3/fesQiPuiU9+ZOeqX9OvhntB2fNDsP53u8sQhnjVyhCOPFYrR/K\n"
  "ucIc2eKzVULBjFofw3PLl3k3qD+ExZFPAXHqpBsZFqExSIdjDH/2jR0+756uu7Jo\n"
  "VosQ1aC8FFS/4vD9VIRVpGQd+XvRnB8g1XB27KqODOlz4KiflJvoeDy6KLsDpy2x\n"
  "Q+L3ukdQWNHpet3WiqucoWlLaBjjBTtmbG3krOxsdM6qMGEDzQUQrszQXGHIhUpW\n"
  "AEjcYgves2APSOyihiaoS0SHPd/Ob96NuN7IVloiktPknV7RsTsIM1SV4CKSWTFP\n"
  "W6qNzzfpuY2lpgOuVr9Y1xG5mu8QPRUNqme8GKjPCBUWTeta/dF6RYnnj4rvPr+p\n"
  "ndnOnqC3o8QrUtDMf35X9ZJ7/avUFSKvO/A9SlAY4AOhuMu3HSnS/XzQzNGoybQB\n"
  "0VQxnsVaTzNSfA3Q7vTnDWd3oveNnq7esS63NP5tgK/BKTxIhlHYPIfQsA+OL5Ir\n"
  "CuDFDpukwlwnJUvKi4y8LSGdB2WUkdO6Qyc6r4KBhyQ3+oIdZaNGvcp/KF7U3/55\n"
  "zvZycLPtSYEa3AfrwrJPbcdqfqQxpvZrQMb3DW09+y3Jd/vFQr5hrgNcGIEyOcmH\n"
  "-----END RSA PRIVATE KEY-----\n";

static const rchar pem_legacy_enc_aes256[] =
  "-----BEGIN RSA PRIVATE KEY-----\n"
  "Proc-Type: 4,ENCRYPTED\n"
  "DEK-Info: AES-256-CBC,06907D8AA80018D282C36B6ED265D0D3\n"
  "\n"
  "dZBUPOVnMBDmT+ljiThPL+FS3YzQPWrmqvRQkXDIfaOx3kcYUKi4/So4Cghx9l5R\n"
  "bKLsJHxVKPXMdGgyRGvxIvvsiZsvhlbH/3APoIlfuRKz+/R4x6GycyWcAnig6AjF\n"
  "wdADWj43X2WoEmGhAArjNrTiyhJ6OV9+wK1QGwxRqj0z2oLbCKeEQqLHLu7nGEfr\n"
  "o+y7tL5qdDn0mQDvfdn7JyGfba5eUjBb7/7kxeQxbCFMXeL1YTeN7phB+iB73b7u\n"
  "27OU6sIGx3k+AnO+sj4qhKWrHvMrLnkrCihNOQdQPd/AREXdGKQcmaNk7RhYKm+d\n"
  "C93Z5QS0q/urFkuTqm8w2QsUi34+ootR0VnoSHVrYveX9XUbvrKCpoCla7W3plv6\n"
  "6j7TSaGlMs+vpF688SjwR1WIL35Sybyo+5D0iQJzexHiybQtqXV4eqLCAztGBv+i\n"
  "XNW4Ck8FFhSLDZoFx2FbgsNwJE3hb0DLfx6u6i39NcpUdfXpJzlAU7IF4GHnaEJD\n"
  "Tjc6qpIE0UwjptuzjWrRrF27Q503wKXLwMUNZCz5+Sk+0HBpT7ViqbvWmLomqvIu\n"
  "M0NGCIb2lX2tpUpVo9zwLGCMmTmbAlzTsN19mH0Sb+CK0VaXdDSNibt3h6ow+1Wk\n"
  "si4y3+oM8aZLlVPTrBPiU+86dL8wF0StH+8ScwHLEIGu0jaKk+I6pSWIJFmYz9yY\n"
  "vV8LwjVqNuej2d8SEDuiP7MShyc/+HIGXTACSLXiyz7gF1SdjL97uJZ8sM3WD8ux\n"
  "5XrWKW1gIxSmrqYgXFCs1IoczC/NcCfBNK4tZliVYPDPXVVgWDj76T+YQCseLLA/\n"
  "-----END RSA PRIVATE KEY-----\n";

static void
verify_legacy_pem (const rchar * pem, rsize size, const rchar * pass)
{
  RPemParser * parser;
  RPemBlock * block;
  RCryptoKey * key, * expected;
  rmpint n, e;

  /* Decode the unencrypted reference key. */
  r_assert_cmpptr (
      (parser = r_pem_parser_new (pem_legacy_unenc, sizeof (pem_legacy_unenc))),
      !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), !=, NULL);
  r_assert (!r_pem_block_is_encrypted (block));
  r_assert_cmpptr ((expected = r_pem_block_get_key (block, NULL, 0)), !=, NULL);
  r_pem_block_unref (block);
  r_pem_parser_unref (parser);

  /* Wrong passphrase must fail; correct passphrase must produce the same key. */
  r_assert_cmpptr ((parser = r_pem_parser_new (pem, size)), !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), !=, NULL);
  r_assert (r_pem_block_is_encrypted (block));
  r_assert_cmpptr (r_pem_block_get_key (block, NULL, 0), ==, NULL);
  r_assert_cmpptr (r_pem_block_get_key (block, "wrongpass", 9), ==, NULL);

  r_assert_cmpptr ((key = r_pem_block_get_key (block, pass, r_strlen (pass))),
      !=, NULL);

  /* Compare modulus + exponent of decrypted key vs reference key. */
  r_mpint_init (&n);
  r_mpint_init (&e);
  r_assert (r_rsa_pub_key_get_n (key, &n));
  r_assert (r_rsa_pub_key_get_e (key, &e));
  {
    rmpint en, ee;
    r_mpint_init (&en);
    r_mpint_init (&ee);
    r_assert (r_rsa_pub_key_get_n (expected, &en));
    r_assert (r_rsa_pub_key_get_e (expected, &ee));
    r_assert_cmpint (r_mpint_cmp (&n, &en), ==, 0);
    r_assert_cmpint (r_mpint_cmp (&e, &ee), ==, 0);
    r_mpint_clear (&en);
    r_mpint_clear (&ee);
  }
  r_mpint_clear (&n);
  r_mpint_clear (&e);

  r_crypto_key_unref (key);
  r_crypto_key_unref (expected);
  r_pem_block_unref (block);
  r_pem_parser_unref (parser);
}

RTEST (rcryptopem, legacy_encrypted_rsa_aes128, RTEST_FAST)
{
  verify_legacy_pem (pem_legacy_enc_aes128, sizeof (pem_legacy_enc_aes128),
      "test123");
}
RTEST_END;

RTEST (rcryptopem, legacy_encrypted_rsa_aes256, RTEST_FAST)
{
  verify_legacy_pem (pem_legacy_enc_aes256, sizeof (pem_legacy_enc_aes256),
      "test123");
}
RTEST_END;

static const rsize r_test_pem_linesizes[] = { 0, 1, 4, 5, 64, 76, 1000, RSIZE_MAX - 3, RSIZE_MAX };

/* What is written with any size of line is read again. */
RTEST_LOOP (rcryptopem, write_linesize, RTEST_FAST, 0, R_N_ELEMENTS (r_test_pem_linesizes))
{
  const rsize linesize = r_test_pem_linesizes[__i];
  RCryptoKey * key, * read;
  RCryptoCert * cert;
  rchar * pem[3];
  rsize i;

  r_assert_cmpptr ((key = r_pem_parse_key_from_data (pem_rsa_privkey, -1, NULL, 0)), !=, NULL);
  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (pem_rsa_x509, -1)), !=, NULL);
  pem[0] = r_pem_write_public_key_dup (key, linesize, NULL);
  pem[1] = r_pem_write_private_key_dup (key, linesize, NULL);
  pem[2] = r_pem_write_cert_dup (cert, linesize, NULL);
  r_crypto_key_unref (key);
  r_crypto_cert_unref (cert);

  for (i = 0; i < 2; i++) {
    r_assert_cmpptr (pem[i], !=, NULL);
    r_assert_cmpptr ((read = r_pem_parse_key_from_data (pem[i], -1, NULL, 0)), !=, NULL);
    r_crypto_key_unref (read);
    r_free (pem[i]);
  }
  r_assert_cmpptr (pem[2], !=, NULL);
  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (pem[2], -1)), !=, NULL);
  r_crypto_cert_unref (cert);
  r_free (pem[2]);
}
RTEST_END;

static const rchar * const r_test_pem_line_ends[] = { "\r\n", "\r", " \n", "\t \r\n" };

RTEST_LOOP (rcryptopem, legacy_encrypted_line_ends, RTEST_FAST, 0, R_N_ELEMENTS (r_test_pem_line_ends))
{
  RString * str;

  r_assert_cmpptr ((str = r_string_new_sized (2 * sizeof (pem_legacy_enc_aes256))), !=, NULL);
  {
    const rchar * p;
    for (p = pem_legacy_enc_aes256; *p != 0; p++) {
      if (*p == '\n')
        r_string_append (str, r_test_pem_line_ends[__i]);
      else
        r_string_append_c (str, *p);
    }
  }
  {
    rsize size = r_string_length (str);
    rchar * pem = r_string_free_keep (str);
    verify_legacy_pem (pem, size, "test123");
    r_free (pem);
  }
}
RTEST_END;

/* A key that is encrypted, in a way that rlib hasn't got or that can't be read, isn't one without
 * a passphrase. */
static const rchar * const r_test_pem_legacy_headers[] = {
  "DEK-Info: DES-EDE3-CBC,0123456789ABCDEF\n\n",
  "DEK-Info: AES-128-CBC,0123\n\n",
  "DEK-Info: AES-128-CBC,000102030405060708090A0B0C0D0E0G\n\n",
  "DEK-Info: AES-128-CBC\n\n",
  "DEK-Info: AES-128-CBC,000102030405060708090A0B0C0D0E0F 00\n\n",
  "DEK-Info: AES-128-CBC,000102030405060708090A0B0C0D0E0F\n",
  "\n",
};

RTEST_LOOP (rcryptopem, legacy_encrypted_unknown, RTEST_FAST, 0, R_N_ELEMENTS (r_test_pem_legacy_headers))
{
  RPemParser * parser;
  RPemBlock * block;
  rchar * pem;

  r_assert_cmpptr ((pem = r_strprintf ("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n%s"
          "MAUCAQACAQA=\n-----END RSA PRIVATE KEY-----\n", r_test_pem_legacy_headers[__i])), !=, NULL);
  r_assert_cmpptr ((parser = r_pem_parser_new (pem, -1)), !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), !=, NULL);
  r_assert (r_pem_block_is_encrypted (block));
  r_assert_cmpptr (r_pem_block_get_key (block, "test123", 7), ==, NULL);
  r_assert_cmpptr (r_pem_block_get_key (block, NULL, 0), ==, NULL);
  r_pem_block_unref (block);
  r_pem_parser_unref (parser);
  r_free (pem);
}
RTEST_END;

static const struct {
  const rchar * text;
  rboolean valid;
} r_test_pem_inserts[] = {
  { "", TRUE }, { " ", TRUE }, { "\n\n", TRUE }, { "\r\n\t\v\f", TRUE },
  { "!", FALSE }, { "\n!!!!\n", FALSE }, { ".", FALSE }, { "-", FALSE }, { "\x80", FALSE },
  { "=\nQUJD\n", FALSE }, { "==A", FALSE },
};

/* What isn't Base64 is refused wherever it is, not taken for the end of the data. */
RTEST_LOOP (rcryptopem, not_base64, RTEST_FAST, 0, R_N_ELEMENTS (r_test_pem_inserts))
{
  static const rsize from_end[] = { 0, 1, 70, 150 };
  const rchar * const pems[] = {
    pem_rsa_pubkey, pem_rsa_privkey, pem_legacy_enc_aes128, pem_rsa_x509,
  };
  const rboolean valid = r_test_pem_inserts[__i].valid;
  RPemParser * parser;
  RPemBlock * block;
  RAsn1BinDecoder * dec;
  RCryptoKey * key;
  RCryptoCert * cert;
  ruint8 * der;
  rchar * pem;
  rsize i, j, at, size;

  for (i = 0; i < R_N_ELEMENTS (pems); i++) {
    for (j = 0; j < R_N_ELEMENTS (from_end); j++) {
      at = RPOINTER_TO_SIZE (r_strstr (pems[i], "-----END ") - pems[i]) - from_end[j];
      r_assert_cmpptr ((pem = r_strprintf ("%.*s%s%s", (int)at, pems[i], r_test_pem_inserts[__i].text,
              &pems[i][at])), !=, NULL);
      r_assert_cmpptr ((parser = r_pem_parser_new (pem, -1)), !=, NULL);
      r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), !=, NULL);

      der = r_pem_block_decode_base64 (block, &size);
      dec = r_pem_block_get_asn1_decoder (block);
      key = r_pem_block_get_key (block, "test123", 7);
      cert = r_pem_block_get_cert (block);
      r_assert_cmpint (der != NULL, ==, valid);
      r_assert_cmpint (dec != NULL, ==, valid);
      r_assert_cmpint (key != NULL, ==, valid && pems[i] != pem_rsa_x509);
      r_assert_cmpint (cert != NULL, ==, valid && pems[i] == pem_rsa_x509);

      r_free (der);
      if (dec != NULL) r_asn1_bin_decoder_unref (dec);
      if (key != NULL) r_crypto_key_unref (key);
      if (cert != NULL) r_crypto_cert_unref (cert);
      r_pem_block_unref (block);
      r_pem_parser_unref (parser);
      r_free (pem);
    }
  }
}
RTEST_END;

/* The same RSA key as pem_legacy_unenc, re-wrapped as PKCS#8
 * EncryptedPrivateKeyInfo with PBES2 (PBKDF2 + AES-CBC), generated with:
 *   openssl pkcs8 -topk8 -v2 <cipher> -v2prf <prf> -passout pass:test123
 * The three fixtures exercise AES-128/192/256 and the SHA1/256/512 PRFs. */
static const rchar pem_pkcs8_aes256_sha256[] =
  "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
  "MIIC5TBfBgkqhkiG9w0BBQ0wUjAxBgkqhkiG9w0BBQwwJAQQz2Q59bpbOyvHjcFU\n"
  "G0uP0gICCAAwDAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEEPMhOdTSTYGk355Z\n"
  "ApZAcLEEggKAsCkU8aBDR7j++/m1GCiJdQNORzfzNpU7SFR9vFEojfeMCkTejnN/\n"
  "XjcXYrFedQJGWnmbrKwofHgl9fpoEJzeCONm6crXywnFd3P5REIIctbjdwmYgNtx\n"
  "SgiHyeWoCVV0JlFf5u24OOqGpltYg6idV3y9c2PuFg2G2Nhu6H42L1oxVVp66qV4\n"
  "8LFlK1ttPhdtymE7+4r9qld1W12ZZklBc4sQYJciBJrT8p8WLP71cfh8x4XqmiNy\n"
  "I/EPrOyn5BOGLNplsOAJ3+/MwYLYogXwZ8iyO1DrlzyM5iNyQsP+cdDKQlTsqy2H\n"
  "h27l0NybgW8TC1KbTBuHkEKC7MPwYA6EWwxUF9geOQbVp0QGyRmb3voPFkirrY3D\n"
  "sXlOwlRz7lkmUkObRSGJhAoNF0W0a9fsQaw+xsStqBPcHyy2KJoiAusZa8hr8QH/\n"
  "sRKmdGSfN/cL5GajfZNPUKqMb7Om4hWvSg1Zo3TTqf+v8B3d6kxZErmPPhzW+Jjx\n"
  "clJjpCzU1QGCAuTIzqO65EwP2Ngr5wIvsrNuD2aaJMgWK2EKjh19HObjj7pFZksZ\n"
  "vz0IQMbRp7teuQl5j86Bxf6FcFgY9VtPKSZqfIIUVCsTN41vpIVdn2HDx82Vgayi\n"
  "LvLgNPlU+teKrCt1MqadXrAFPh2iSKs5dIkjM6KmDqOh8YKQY6/+9MfKS5pBxKRe\n"
  "NmwNaaicEToOAT+BGntlXxuvyjmPA6nqx5aKKhlqVT9COL4EHomzx0od/DGyGC/h\n"
  "CcvBRtoe5nKXoSTMhwSKsISUyhGyFuFYgFaa48shnpvacQ/KvmQU8+37LcTFhMvN\n"
  "DvSM2QybDXybh2g/h4VEnxSM23UGju6NgQ==\n"
  "-----END ENCRYPTED PRIVATE KEY-----\n";

static const rchar pem_pkcs8_aes128_sha1[] =
  "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
  "MIIC1zBRBgkqhkiG9w0BBQ0wRDAjBgkqhkiG9w0BBQwwFgQQXnPAyk3QKZyXru4G\n"
  "kcSzBQICCAAwHQYJYIZIAWUDBAECBBAdK/50ZfvVm0xjR3xIg9ugBIICgCZl9NYU\n"
  "cOlphrsbjzSSEVKo4I5LUO0ty9umQNYrdsY9EoxmFTtP6LA7PUmY6dkRkFFGa7/B\n"
  "J1tW4G2CKndAEKyQu0hfFIBd+GSMdgssl8cluQHjZuKQc9ygycSK6KzHJKM527vu\n"
  "RaVxr30pdYVaic+U91NgI16kKiGu2AhWvIutWiVYrUWPxmLWqiUlA1OFPWwTFgXf\n"
  "HpnlpyufqVaFid7Y5FeBeswZq9nxYBrbcaKn4hTAUfXT6ua59kNm3UHVzSQrOnR+\n"
  "ynpTQOoxRtCKZ2hHKnyPx9zUE1GCYfBRPzHIVnE91UM+TmHP4YHxqfSjNTJRUeI5\n"
  "flwXfho8K9ko8l7ELOfuFpATOrrWwPcq9NzZeZYitk1pQiMQAGOENdIyYoPmIQaX\n"
  "dCI5eZD9C3X45JFsHIsPjYs0jAx6iRMBUgt8q64ovlryc8AtAbbWpILWmuj2f1Dp\n"
  "zMw02t19xn2C6WGdlOTXQD9k1gEfmrFsHH707fbu57LLMJlilycZeAP0Fzltz9yh\n"
  "Am3l35CnuT5zlSVWrpKwe71eeTY3qxjmUz8puEainADG95J6Eao03V4LIxVxmvFL\n"
  "BLQ9VcxYnBpGzl72cVYGJNBkAMjQcbq8/dYtTFhiR0ShRJy9zPotluDJ/VHCF80M\n"
  "owP3856TfM1sNUQ/tlMAE+EAlA9hJIGhIcLSf7C4HvYO8vPVF/y15wthFyeyqnkd\n"
  "TrA2yH+gYaHbzzET76ztaoJnhuOwPQDoaUt1ZpQj6lhw1BbJvb0hvRVI/04ey3na\n"
  "pFogUIGlzotUvMiVT+BjTH6hf106qEAYkP8g0WdIt9q2pVQU+DOXYwcT+gSCYKny\n"
  "yUBmcsv1nv/smHU=\n"
  "-----END ENCRYPTED PRIVATE KEY-----\n";

static const rchar pem_pkcs8_aes192_sha512[] =
  "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
  "MIIC5TBfBgkqhkiG9w0BBQ0wUjAxBgkqhkiG9w0BBQwwJAQQ1iexcuZI77yRGtme\n"
  "ObeJVgICCAAwDAYIKoZIhvcNAgsFADAdBglghkgBZQMEARYEEC5pcG2S8Z33xDqZ\n"
  "0ZbuCWEEggKAX+L1ipgZtQfTCSuV+TdpeWM+b8x5LHmd/NKpvDe2o+CD6eW8foWZ\n"
  "KMHM76HT0Xin/rHEVVCCUTcWiBNNWBS+gOh8zL2/WDI9xg5loqexRviuAYQpr7FP\n"
  "GtN9OAKnnwHMK40U5g9pcCD/6nG/Z3/WSeyTOlEqM2cFZL+XEO0FLneAwuF8C/of\n"
  "P5XjjuxKpFsAgsUIB3hvYgk72wgfs7BIy2+Y9YRu8YK8JFUBCtk067mQEmJoYfe5\n"
  "0/MfSgCzoGT+V3MLNCDclWzmcEUNOASrJqvNrhwRfvJ1lTxgs2hp82+lxX7PdGWb\n"
  "SAk3pDrztn2ziIita772Z0auoCCT2dcGOqJ4grpHE3Vr0VOvkfIGs96j765r3sA0\n"
  "V5eCSE2ODmFlYM9JIIu4UP+4nycl3bdUG6Ha2Q89QiJ0QkIuOlEC9pCGC/XHuxXm\n"
  "tD0dAZcXOUAyzJ+EkmSQ5jAaAiOl2+flprmhx9tug+XlEthVnHUFkBL1OYGuQdWI\n"
  "t4Ar3T4fLDtlbL+h12NmVaBFD8o3YbeX77kDZYMMmOBYg6UXSfHojewBRgtfen+L\n"
  "iO9C7acYhAPkpZOadl07W+g3loNmek5MQbnOz++DCFUbex+0Y1vYloGbQE4joNQr\n"
  "ijSuLJmtlvhmIt/mCbtcyP6fT/gIfq0n0QLMJvJPUKEj2+hpry/jytxr1ahrV/cg\n"
  "ZrOZmkT4IfmLfsBjpneKmFfbWTMYVuJkACpw0I/vSUgALxXl/DjXKpkBjYZwOO8e\n"
  "e5Jjm5fVT0YRttx2tdfeU156yR6FLn++8hg8+m/lg7tVELJnJQgeDC6pzUA4n0Gm\n"
  "Cf/XksbXfELWPpuNBbiseaJKd3jss3Cxnw==\n"
  "-----END ENCRYPTED PRIVATE KEY-----\n";

static void
verify_pkcs8_pbes2_pem (const rchar * pem, rsize size, const rchar * pass)
{
  RPemParser * parser;
  RPemBlock * block;
  RCryptoKey * key, * expected;
  rmpint n, e;

  /* Decode the unencrypted reference key. */
  r_assert_cmpptr (
      (parser = r_pem_parser_new (pem_legacy_unenc, sizeof (pem_legacy_unenc))),
      !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), !=, NULL);
  r_assert_cmpptr ((expected = r_pem_block_get_key (block, NULL, 0)), !=, NULL);
  r_pem_block_unref (block);
  r_pem_parser_unref (parser);

  r_assert_cmpptr ((parser = r_pem_parser_new (pem, size)), !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), !=, NULL);
  r_assert_cmpint (r_pem_block_get_type (block), ==,
      R_PEM_TYPE_ENCRYPTED_PRIVATE_KEY);
  /* A missing or wrong passphrase must fail without producing a key. */
  r_assert_cmpptr (r_pem_block_get_key (block, NULL, 0), ==, NULL);
  r_assert_cmpptr (r_pem_block_get_key (block, "wrongpass", 9), ==, NULL);

  r_assert_cmpptr ((key = r_pem_block_get_key (block, pass, r_strlen (pass))),
      !=, NULL);

  /* Compare modulus + exponent of decrypted key vs reference key. */
  r_mpint_init (&n);
  r_mpint_init (&e);
  r_assert (r_rsa_pub_key_get_n (key, &n));
  r_assert (r_rsa_pub_key_get_e (key, &e));
  {
    rmpint en, ee;
    r_mpint_init (&en);
    r_mpint_init (&ee);
    r_assert (r_rsa_pub_key_get_n (expected, &en));
    r_assert (r_rsa_pub_key_get_e (expected, &ee));
    r_assert_cmpint (r_mpint_cmp (&n, &en), ==, 0);
    r_assert_cmpint (r_mpint_cmp (&e, &ee), ==, 0);
    r_mpint_clear (&en);
    r_mpint_clear (&ee);
  }
  r_mpint_clear (&n);
  r_mpint_clear (&e);

  r_crypto_key_unref (key);
  r_crypto_key_unref (expected);
  r_pem_block_unref (block);
  r_pem_parser_unref (parser);
}

RTEST (rcryptopem, pkcs8_pbes2_aes256_sha256, RTEST_FAST)
{
  verify_pkcs8_pbes2_pem (pem_pkcs8_aes256_sha256,
      sizeof (pem_pkcs8_aes256_sha256), "test123");
}
RTEST_END;

RTEST (rcryptopem, pkcs8_pbes2_aes128_sha1, RTEST_FAST)
{
  verify_pkcs8_pbes2_pem (pem_pkcs8_aes128_sha1,
      sizeof (pem_pkcs8_aes128_sha1), "test123");
}
RTEST_END;

RTEST (rcryptopem, pkcs8_pbes2_aes192_sha512, RTEST_FAST)
{
  verify_pkcs8_pbes2_pem (pem_pkcs8_aes192_sha512,
      sizeof (pem_pkcs8_aes192_sha512), "test123");
}
RTEST_END;

/* The bytes that come after an unencrypted key. The encrypted ones have theirs. */
static const struct { const rchar * pem; rsize n; ruint8 after[2]; rboolean loads; } r_test_pem_after_key[] = {
  { pem_rsa_pubkey, 0, { 0 }, TRUE },
  { pem_rsa_pubkey, 1, { 0 }, FALSE },
  { pem_rsa_pubkey, 2, { 0, 0 }, FALSE },
  { pem_rsa_pubkey, 2, { 0x05, 0 }, FALSE },
  { pem_rsa_pubkey, 1, { 0x30 }, FALSE },
  { pem_rsa_privkey, 0, { 0 }, TRUE },
  { pem_rsa_privkey, 1, { 0 }, FALSE },
  /* Ed25519 with PBES2, without and with a zero after it */
  {
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
    "MIGbMFcGCSqGSIb3DQEFDTBKMCkGCSqGSIb3DQEFDDAcBAgBAgMEBQYHCAICA+gw\n"
    "DAYIKoZIhvcNAgkFADAdBglghkgBZQMEAQIEEBAREhMUFRYXGBkaGxwdHh8EQKmI\n"
    "g4vbACdWD7wMgVyEktpud/Ehuk8elQYtKzkYtsopBLFtQh0gK+TLmBej0aNRodO4\n"
    "YzdF4sSCBHJ2an5+Uag=\n"
    "-----END ENCRYPTED PRIVATE KEY-----\n", 0, { 0 }, TRUE },
  {
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
    "MIGbMFcGCSqGSIb3DQEFDTBKMCkGCSqGSIb3DQEFDDAcBAgBAgMEBQYHCAICA+gw\n"
    "DAYIKoZIhvcNAgkFADAdBglghkgBZQMEAQIEEBAREhMUFRYXGBkaGxwdHh8EQKmI\n"
    "g4vbACdWD7wMgVyEktpud/Ehuk8elQYtKzkYtsopBLFtQh0gK+TLmBej0aNRoY9O\n"
    "KGQRRIc5y1DJjoq/Cp0=\n"
    "-----END ENCRYPTED PRIVATE KEY-----\n", 0, { 0 }, FALSE },
  /* P-256 with the headers of RFC 1421, without and with one */
  {
    "-----BEGIN EC PRIVATE KEY-----\n"
    "Proc-Type: 4,ENCRYPTED\n"
    "DEK-Info: AES-128-CBC,101112131415161718191A1B1C1D1E1F\n"
    "\n"
    "gOGZCL/567+RmqST0h6jD/pDvwLtXfg8vNbQ/t0QppuEkm6XTz0lzoCpJXF/OGhM\n"
    "QYnNY53+gy15pW3tiNimUg1ecJD3U4nHtwwr4bgHb0azWEv4pMpAUyKl9c0jy8Wu\n"
    "ZC3sOoXSkYOeEjPvuqzOQ/JS5w0/H83pzY+lJmlvN7E=\n"
    "-----END EC PRIVATE KEY-----\n", 0, { 0 }, TRUE },
  {
    "-----BEGIN EC PRIVATE KEY-----\n"
    "Proc-Type: 4,ENCRYPTED\n"
    "DEK-Info: AES-128-CBC,101112131415161718191A1B1C1D1E1F\n"
    "\n"
    "gOGZCL/567+RmqST0h6jD/pDvwLtXfg8vNbQ/t0QppuEkm6XTz0lzoCpJXF/OGhM\n"
    "QYnNY53+gy15pW3tiNimUg1ecJD3U4nHtwwr4bgHb0azWEv4pMpAUyKl9c0jy8Wu\n"
    "ZC3sOoXSkYOeEjPvuqzOQwm1c+yCLkANENy6GT8ismA=\n"
    "-----END EC PRIVATE KEY-----\n", 0, { 0 }, FALSE },
};

RTEST_LOOP (rcryptopem, more_after_key, RTEST_FAST, 0, R_N_ELEMENTS (r_test_pem_after_key))
{
  const rchar * orig = r_test_pem_after_key[__i].pem;
  const rsize n = r_test_pem_after_key[__i].n;
  RPemParser * parser;
  RPemBlock * block;
  RCryptoKey * key;
  ruint8 * der;
  rchar * b64, * pem = NULL;
  rsize size, head;

  if (n > 0) {
    r_assert_cmpptr ((parser = r_pem_parser_new (orig, -1)), !=, NULL);
    r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), !=, NULL);
    r_assert_cmpptr ((der = r_pem_block_decode_base64 (block, &size)), !=, NULL);
    r_pem_block_unref (block);
    r_pem_parser_unref (parser);
    r_assert_cmpptr ((der = r_realloc (der, size + n)), !=, NULL);
    r_memcpy (der + size, r_test_pem_after_key[__i].after, n);
    r_assert_cmpptr ((b64 = r_base64_encode_dup (der, size + n, NULL)), !=, NULL);
    head = RPOINTER_TO_SIZE (r_strstr (orig, "\n") - orig);
    r_assert_cmpptr ((pem = r_strprintf ("%.*s\n%s\n%s", (int)head, orig, b64, r_strstr (orig, "-----END "))), !=, NULL);
    r_free (b64);
    r_free (der);
  }

  key = r_pem_parse_key_from_data (pem != NULL ? pem : orig, -1, "test123", 7);
  r_assert_cmpint (key != NULL, ==, r_test_pem_after_key[__i].loads);
  if (key != NULL)
    r_crypto_key_unref (key);
  r_free (pem);
}
RTEST_END;

RTEST (rcryptopem, pkcs8_pbes2_plaintext_wiped, RTEST_FAST)
{
  /* The PBES2 path AES-decrypts into a buffer holding the recovered
   * PrivateKeyInfo DER, which r_pem_block_get_key must wipe before
   * freeing. Same modulus byte-run needle as the legacy wipe test. */
  RPemParser * parser;
  RPemBlock * block;
  RCryptoKey * key;
  rmpint n;
  ruint8 modulus[128];

  r_assert_cmpptr (
      (parser = r_pem_parser_new (pem_legacy_unenc, sizeof (pem_legacy_unenc))),
      !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), !=, NULL);
  r_assert_cmpptr ((key = r_pem_block_get_key (block, NULL, 0)), !=, NULL);
  r_mpint_init (&n);
  r_assert (r_rsa_pub_key_get_n (key, &n));
  r_assert (r_mpint_to_binary_with_size (&n, modulus, sizeof (modulus)));
  r_mpint_clear (&n);
  r_crypto_key_unref (key);
  r_pem_block_unref (block);
  r_pem_parser_unref (parser);

  r_wipe_witness_install ();
  r_assert_cmpptr ((parser = r_pem_parser_new (pem_pkcs8_aes256_sha256,
          sizeof (pem_pkcs8_aes256_sha256))), !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), !=, NULL);
  r_assert_cmpptr ((key = r_pem_block_get_key (block, "test123", 7)), !=, NULL);
  r_crypto_key_unref (key);
  r_pem_block_unref (block);
  r_pem_parser_unref (parser);
  r_wipe_witness_uninstall ();

  r_assert (!r_wipe_witness_freed_contains (modulus + 16, 32));
}
RTEST_END;

RTEST (rcryptopem, legacy_decrypted_plaintext_wiped, RTEST_FAST)
{
  /* Decrypt a legacy-encrypted PEM and verify that the DER-encoded
   * plaintext (the buffer r_pem_decrypt_legacy returned) does not
   * survive in any freed allocation. The modulus bytes are a
   * convenient long-enough needle that lives inside the decrypted
   * DER but not in any non-secret intermediate. */
  RPemParser * parser;
  RPemBlock * block;
  RCryptoKey * key;
  rmpint n;
  ruint8 modulus[128];

  /* Pull the modulus bytes from the unencrypted reference key first,
   * outside the hook so the allocation noise doesn't end up in the
   * captured pile. */
  r_assert_cmpptr (
      (parser = r_pem_parser_new (pem_legacy_unenc, sizeof (pem_legacy_unenc))),
      !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), !=, NULL);
  r_assert_cmpptr ((key = r_pem_block_get_key (block, NULL, 0)), !=, NULL);
  r_mpint_init (&n);
  r_assert (r_rsa_pub_key_get_n (key, &n));
  r_assert (r_mpint_to_binary_with_size (&n, modulus, sizeof (modulus)));
  r_mpint_clear (&n);
  r_crypto_key_unref (key);
  r_pem_block_unref (block);
  r_pem_parser_unref (parser);

  r_wipe_witness_install ();
  r_assert_cmpptr ((parser = r_pem_parser_new (pem_legacy_enc_aes128,
          sizeof (pem_legacy_enc_aes128))), !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), !=, NULL);
  r_assert_cmpptr ((key = r_pem_block_get_key (block, "test123", 7)), !=, NULL);
  r_crypto_key_unref (key);
  r_pem_block_unref (block);
  r_pem_parser_unref (parser);
  r_wipe_witness_uninstall ();

  /* A 32-byte run of the modulus is uniquely identifying and gives a
   * clean signal: present in the DER plaintext, absent from every
   * non-secret intermediate that flowed through the allocator. */
  r_assert (!r_wipe_witness_freed_contains (modulus + 16, 32));
}
RTEST_END;

RTEST (rcryptopem, unencrypted_privkey_der_wiped, RTEST_FAST)
{
  /* The unencrypted private-key path decodes its DER into a buffer that
   * r_pem_block_get_key must wipe before freeing, just like the legacy
   * decrypt path above. Same modulus byte-run needle (big-endian, so it
   * lives only in the DER, not in the parsed n's word storage). */
  RPemParser * parser;
  RPemBlock * block;
  RCryptoKey * key;
  rmpint n;
  ruint8 modulus[128];

  r_assert_cmpptr (
      (parser = r_pem_parser_new (pem_legacy_unenc, sizeof (pem_legacy_unenc))),
      !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), !=, NULL);
  r_assert_cmpptr ((key = r_pem_block_get_key (block, NULL, 0)), !=, NULL);
  r_mpint_init (&n);
  r_assert (r_rsa_pub_key_get_n (key, &n));
  r_assert (r_mpint_to_binary_with_size (&n, modulus, sizeof (modulus)));
  r_mpint_clear (&n);
  r_crypto_key_unref (key);
  r_pem_block_unref (block);
  r_pem_parser_unref (parser);

  r_wipe_witness_install ();
  r_assert_cmpptr (
      (parser = r_pem_parser_new (pem_legacy_unenc, sizeof (pem_legacy_unenc))),
      !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), !=, NULL);
  r_assert_cmpptr ((key = r_pem_block_get_key (block, NULL, 0)), !=, NULL);
  r_crypto_key_unref (key);
  r_pem_block_unref (block);
  r_pem_parser_unref (parser);
  r_wipe_witness_uninstall ();

  r_assert (!r_wipe_witness_freed_contains (modulus + 16, 32));
}
RTEST_END;

RTEST (rcryptopem, asn1_decoder_wipes_privkey, RTEST_FAST)
{
  RPemParser * parser;
  RPemBlock * block;
  RAsn1BinDecoder * dec;
  ruint8 * der, needle[32];
  rsize size;

  r_assert_cmpptr ((parser = r_pem_parser_new (pem_rsa_privkey, sizeof (pem_rsa_privkey))), !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), !=, NULL);
  r_assert_cmpptr ((der = r_pem_block_decode_base64 (block, &size)), !=, NULL);
  r_assert_cmpuint (size, >, 2 * sizeof (needle));
  r_memcpy (needle, der + size - 2 * sizeof (needle), sizeof (needle));
  r_free (der);

  r_wipe_witness_install ();
  r_assert_cmpptr ((dec = r_pem_block_get_asn1_decoder (block)), !=, NULL);
  r_asn1_bin_decoder_unref (dec);
  r_wipe_witness_uninstall ();
  r_assert (!r_wipe_witness_freed_contains (needle, sizeof (needle)));

  r_pem_block_unref (block);
  r_pem_parser_unref (parser);
}
RTEST_END;

/* PKCS#8 DSA key: p, q and g are algorithm parameters and the private key is
 * x alone. Generated with openssl genpkey, pkey -pubout and
 * pkcs8 -topk8 -v2 aes-256-cbc -passout pass:test123 */
static const rchar pem_dsa_pkcs8[] =
  "-----BEGIN PRIVATE KEY-----\n"
  "MIIBSwIBADCCASsGByqGSM44BAEwggEeAoGBAKtwCNhRnVebZgB27lwlqlboQTLJ\n"
  "rCj9flJmCTz4+bkI+i+ud7cPSP4UWfTrGZtSh9cPMhiOQK01LsGvF9hniwYYiNNs\n"
  "O0rivCQGAgmdcjHIx+BmKX2Fgcyv4u5lulaOPCOM1bSX1oFSBhaNUxnRuRiEnu20\n"
  "Nrd8Dvf+ueiyvTgbAhUAkYGBgJQmL3OWgnugdovDJ0SypuMCgYAJVNHcD4WWZJ/H\n"
  "RrzcWQ2ucWH/yb4OnYOVtPepB2ScpJN6iMFitOEdJMDx+r5fyUFt8UaU5jsF9/zK\n"
  "D2ancDwYGDOsb5cKcMJhyQe3Jep/IKEz+cNloGKBc+mqVlmYnArm+7N9I9k4T1Bh\n"
  "JAcRk78pjLfsv93m//q3gPQ4/mugvwQXAhUAjvErC+cOKVJGTUS2IKIxmOzAjn8=\n"
  "-----END PRIVATE KEY-----\n";
static const rchar pem_dsa_pkcs8_pub[] =
  "-----BEGIN PUBLIC KEY-----\n"
  "MIIBtzCCASsGByqGSM44BAEwggEeAoGBAKtwCNhRnVebZgB27lwlqlboQTLJrCj9\n"
  "flJmCTz4+bkI+i+ud7cPSP4UWfTrGZtSh9cPMhiOQK01LsGvF9hniwYYiNNsO0ri\n"
  "vCQGAgmdcjHIx+BmKX2Fgcyv4u5lulaOPCOM1bSX1oFSBhaNUxnRuRiEnu20Nrd8\n"
  "Dvf+ueiyvTgbAhUAkYGBgJQmL3OWgnugdovDJ0SypuMCgYAJVNHcD4WWZJ/HRrzc\n"
  "WQ2ucWH/yb4OnYOVtPepB2ScpJN6iMFitOEdJMDx+r5fyUFt8UaU5jsF9/zKD2an\n"
  "cDwYGDOsb5cKcMJhyQe3Jep/IKEz+cNloGKBc+mqVlmYnArm+7N9I9k4T1BhJAcR\n"
  "k78pjLfsv93m//q3gPQ4/mugvwOBhQACgYEAm27PHis32Bqf+DZWfPh3uTIwwxd9\n"
  "zcNPeUaWGY5D3oijCDSEOTGjGnSD0D8oHVEXr4DVVYwm6KVVHYg1XVsp6IhOBdD0\n"
  "MnV5ZNh0qeKe25TT6uPjdPWvv4ESzWiTQRZrMnHrwu1l7jvlFcJ6ssFCC0fJyKuP\n"
  "3bbBn4El8yi9RP8=\n"
  "-----END PUBLIC KEY-----\n";
static const rchar pem_dsa_pkcs8_enc[] =
  "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
  "MIIBtTBfBgkqhkiG9w0BBQ0wUjAxBgkqhkiG9w0BBQwwJAQQWaqGkRVx8UBYt5f/\n"
  "q+Z+kwICCAAwDAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEEGnmjrLtbGk8cd2Y\n"
  "WBopXkQEggFQj06r1apuYs5+KINuQUaTvCt665/7WD1pbxjhjU3fX+44OInvMNBP\n"
  "VoX1gztrppQz64Cf1Znn6fNjdH0xBFjWZQrwiclq+18nVtK1O1JOqDl+GASxgKcF\n"
  "XugwKcqP4Nwl0t3NO6TZ5ziNz7SdXArSPCm6dDazhPV5bPa5VFNGkufq0EIFxgIS\n"
  "AjBVntAy2xyZs13Qgcr9GGTGZSErBssu+vxDo/f1CSvnTYNs3s5JbyyR7nsSr8cR\n"
  "mt4WDG9zZpV2k51tAhxUgDcsEZ/FGgbNYOfuJX92BJMg1ZCrNzp19TbWgP0/98Tx\n"
  "cbCkZiUralRS9UgSixxO+xfswTpj7Fx5MrPg3j+36G2VEQ4NjS9BLbYMaJrmVEO1\n"
  "Cg0tuxsQ49jzmbjo7c+UoIO/L7LAf9RO62ZmbSc6BqrcQTsgYRcHpZ5qzxT757Ym\n"
  "n24589dcfTZ8\n"
  "-----END ENCRYPTED PRIVATE KEY-----\n";

static RCryptoKey *
read_pem_key (const rchar * pem, rsize size, const rchar * pass)
{
  RPemParser * parser;
  RPemBlock * block;
  RCryptoKey * key;

  r_assert_cmpptr ((parser = r_pem_parser_new (pem, size)), !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), !=, NULL);
  key = r_pem_block_get_key (block, pass, pass != NULL ? r_strlen (pass) : 0);
  r_pem_block_unref (block);
  r_pem_parser_unref (parser);
  return key;
}

RTEST (rcryptopem, dsa_pkcs8_private_key, RTEST_FAST)
{
  static const struct { const rchar * pem; rsize size; const rchar * pass; } cases[] = {
    { pem_dsa_pkcs8, sizeof (pem_dsa_pkcs8), NULL },
    { pem_dsa_pkcs8_enc, sizeof (pem_dsa_pkcs8_enc), "test123" },
  };
  static const ruint8 hash[20] = { 0x5a, 0x01, 0x02, 0x03 };
  RCryptoKey * pub;
  RPrng * prng;
  rmpint a, b, x;
  rsize i;

  r_assert_cmpptr ((prng = r_prng_new_crypto ()), !=, NULL);
  r_mpint_init (&a);
  r_mpint_init (&b);
  r_mpint_init_str (&x, "0x8ef12b0be70e2952464d44b620a23198ecc08e7f", NULL, 16);
  r_assert_cmpptr ((pub = read_pem_key (pem_dsa_pkcs8_pub,
          sizeof (pem_dsa_pkcs8_pub), NULL)), !=, NULL);

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    RCryptoKey * key;
    ruint8 sig[128];
    rsize sigsize = sizeof (sig);

    r_assert_cmpptr ((key = read_pem_key (cases[i].pem, cases[i].size,
            cases[i].pass)), !=, NULL);
    r_assert_cmpuint (r_crypto_key_get_type (key), ==, R_CRYPTO_PRIVATE_KEY);
    r_assert_cmpuint (r_crypto_key_get_algo (key), ==, R_CRYPTO_ALGO_DSA);

    r_assert (r_dsa_pub_key_get_p (key, &a) && r_dsa_pub_key_get_p (pub, &b));
    r_assert_cmpint (r_mpint_cmp (&a, &b), ==, 0);
    r_assert (r_dsa_pub_key_get_q (key, &a) && r_dsa_pub_key_get_q (pub, &b));
    r_assert_cmpint (r_mpint_cmp (&a, &b), ==, 0);
    r_assert (r_dsa_pub_key_get_g (key, &a) && r_dsa_pub_key_get_g (pub, &b));
    r_assert_cmpint (r_mpint_cmp (&a, &b), ==, 0);
    r_assert (r_dsa_pub_key_get_y (key, &a) && r_dsa_pub_key_get_y (pub, &b));
    r_assert_cmpint (r_mpint_cmp (&a, &b), ==, 0);
    r_assert (r_dsa_priv_key_get_x (key, &a));
    r_assert_cmpint (r_mpint_cmp (&a, &x), ==, 0);
    r_assert_cmpuint (a.flags & R_MPINT_FLAG_SECURE_CLEAR, !=, 0);

    r_assert_cmpint (r_crypto_key_sign (key, prng, R_MSG_DIGEST_TYPE_SHA1,
          hash, sizeof (hash), sig, &sigsize), ==, R_CRYPTO_OK);
    r_assert_cmpint (r_crypto_key_verify (pub, R_MSG_DIGEST_TYPE_SHA1,
          hash, sizeof (hash), sig, sigsize), ==, R_CRYPTO_OK);

    r_crypto_key_unref (key);
  }

  r_crypto_key_unref (pub);
  r_prng_unref (prng);
  r_mpint_clear (&a);
  r_mpint_clear (&b);
  r_mpint_clear (&x);
}
RTEST_END;

/* PKCS#8 DH key: p and g are algorithm parameters and the private key is x
 * alone. Generated with openssl genpkey, pkey -pubout and
 * pkcs8 -topk8 -v2 aes-256-cbc -passout pass:test123 */
static const rchar pem_dh_pkcs8[] =
  "-----BEGIN PRIVATE KEY-----\n"
  "MIGcAgEAMFMGCSqGSIb3DQEDATBGAkEAs0/pgxvLLizWGdClzrt4F6OtnMyvN35d\n"
  "G1QDsGdEN6apEdrhsaOKTX8WTbFpLm1oYwhqSF5wiG3yphmjujcuhwIBAgRCAkAx\n"
  "I/uOK+Oi26XrDnVdot637JERnymaYps1iMlGQZjYUb1pQv7PrbcFWhVrAxLklLXY\n"
  "JCRfKlJRhCd8SS9KgK2z\n"
  "-----END PRIVATE KEY-----\n";
static const rchar pem_dh_pkcs8_pub[] =
  "-----BEGIN PUBLIC KEY-----\n"
  "MIGaMFMGCSqGSIb3DQEDATBGAkEAs0/pgxvLLizWGdClzrt4F6OtnMyvN35dG1QD\n"
  "sGdEN6apEdrhsaOKTX8WTbFpLm1oYwhqSF5wiG3yphmjujcuhwIBAgNDAAJAIqy8\n"
  "7AT9PvWOWV9dmeKVCt4lvY1KTpFNBL2+jMqo6mKEqS8ZfBV9piKq9tc7e+ad8seP\n"
  "NeKhbOP2V+qsL46uVQ==\n"
  "-----END PUBLIC KEY-----\n";
static const rchar pem_dh_pkcs8_enc[] =
  "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
  "MIIBBDBfBgkqhkiG9w0BBQ0wUjAxBgkqhkiG9w0BBQwwJAQQScCwaqMtEpmrUjL+\n"
  "hersqQICCAAwDAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEEBx/mF9fy1HpkS0s\n"
  "S7JkZ4IEgaC/t9ksF5M48iBNdwd7sP3JrZby8Ora9eepmIGMV1ujCD3ZQzdA682u\n"
  "l9XNJ4IFlrX/HmkC5s2kkBrx/zk7jgyWrIHZz1fqY5/7cNpNssbSziC+wN5gXYg5\n"
  "UZIPatu8LIn0n4Y+n+tkX4okRE2ZWYNowTptcYV/HJgbRwtX+9HyIbSIrNuiFoYg\n"
  "N/OFMp4rwNSA9TCjDX12OiYAC6q/gmw8\n"
  "-----END ENCRYPTED PRIVATE KEY-----\n";
static const rchar pem_dh_peer_pub[] =
  "-----BEGIN PUBLIC KEY-----\n"
  "MIGaMFMGCSqGSIb3DQEDATBGAkEAs0/pgxvLLizWGdClzrt4F6OtnMyvN35dG1QD\n"
  "sGdEN6apEdrhsaOKTX8WTbFpLm1oYwhqSF5wiG3yphmjujcuhwIBAgNDAAJALKos\n"
  "v7Bw/rmfLdzWxV9/PGYGyhjfNEEUWpV4m862j8IF5WuyG4K+8SmQuwBvYMuxub6g\n"
  "xPwL39IDeQ2ct527yA==\n"
  "-----END PUBLIC KEY-----\n";

static void
assert_dh_keypair (const RCryptoKey * key, const RCryptoKey * pub)
{
  rmpint a, b;

  r_mpint_init (&a);
  r_mpint_init (&b);
  r_assert_cmpuint (r_crypto_key_get_type (key), ==, R_CRYPTO_PRIVATE_KEY);
  r_assert_cmpuint (r_crypto_key_get_algo (key), ==, R_CRYPTO_ALGO_DH);
  r_assert (r_dh_pub_key_get_p (key, &a) && r_dh_pub_key_get_p (pub, &b));
  r_assert_cmpint (r_mpint_cmp (&a, &b), ==, 0);
  r_assert (r_dh_pub_key_get_g (key, &a) && r_dh_pub_key_get_g (pub, &b));
  r_assert_cmpint (r_mpint_cmp (&a, &b), ==, 0);
  r_assert (r_dh_pub_key_get_y (key, &a) && r_dh_pub_key_get_y (pub, &b));
  r_assert_cmpint (r_mpint_cmp (&a, &b), ==, 0);
  r_mpint_clear (&a);
  r_mpint_clear (&b);
}

RTEST (rcryptopem, dh_pkcs8_private_key, RTEST_FAST)
{
  static const struct { const rchar * pem; rsize size; const rchar * pass; } cases[] = {
    { pem_dh_pkcs8, sizeof (pem_dh_pkcs8), NULL },
    { pem_dh_pkcs8_enc, sizeof (pem_dh_pkcs8_enc), "test123" },
  };
  /* openssl pkeyutl -derive */
  static const ruint8 secret[] = {
    0x5a, 0xb2, 0xd3, 0x92, 0x49, 0xe6, 0xde, 0xb0, 0x5b, 0x08, 0xe1, 0xef,
    0x39, 0xf3, 0x69, 0xc4, 0x29, 0x2a, 0xc6, 0xbc, 0xd5, 0x16, 0x7a, 0x05,
    0x6b, 0xf9, 0x74, 0xaa, 0xe5, 0x07, 0xe6, 0xbc, 0xd7, 0x64, 0x36, 0x5f,
    0x3d, 0x40, 0x18, 0x46, 0x04, 0x9b, 0xa1, 0xe3, 0xee, 0x11, 0xae, 0x9f,
    0xb6, 0x2f, 0xef, 0xcf, 0x74, 0xf3, 0xd5, 0xb4, 0xb7, 0x21, 0x88, 0x76,
    0x95, 0x8d, 0x46, 0x23,
  };
  RCryptoKey * pub, * peer;
  rsize i;

  r_assert_cmpptr ((pub = read_pem_key (pem_dh_pkcs8_pub,
          sizeof (pem_dh_pkcs8_pub), NULL)), !=, NULL);
  r_assert_cmpptr ((peer = read_pem_key (pem_dh_peer_pub,
          sizeof (pem_dh_peer_pub), NULL)), !=, NULL);

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    RCryptoKey * key;
    ruint8 out[64];
    rsize outsize = sizeof (out);
    rchar * pem;
    rmpint x;

    r_assert_cmpptr ((key = read_pem_key (cases[i].pem, cases[i].size,
            cases[i].pass)), !=, NULL);
    assert_dh_keypair (key, pub);

    r_mpint_init (&x);
    r_assert (r_dh_priv_key_get_x (key, &x));
    r_assert_cmpuint (x.flags & R_MPINT_FLAG_SECURE_CLEAR, !=, 0);
    r_mpint_clear (&x);

    r_assert_cmpint (r_dh_compute_shared (key, peer, out, &outsize), ==, R_CRYPTO_OK);
    r_assert_cmpmemsize (out, outsize, ==, secret, sizeof (secret));

    /* Written out again it is what others read. */
    r_assert_cmpptr ((pem = r_pem_write_private_key_dup (key, 64, NULL)), !=, NULL);
    r_assert_cmpstr (pem, ==, pem_dh_pkcs8);
    r_free (pem);

    r_crypto_key_unref (key);
  }

  r_crypto_key_unref (pub);
  r_crypto_key_unref (peer);
}
RTEST_END;

/* X9.42 (dhpublicnumber) keys in a group with a 160 bit q:
 *   openssl genpkey -genparam -algorithm DHX -pkeyopt pbits:1024 -pkeyopt qbits:160
 *   openssl genpkey -paramfile ...
 *   openssl pkey -pubout */
static const rchar pem_dh_x942[] =
  "-----BEGIN PRIVATE KEY-----\n"
  "MIIBSgIBADCCASsGByqGSM4+AgEwggEeAoGBALSe7QLrA4XJi7TahKZBELHX0PX+\n"
  "qZWMA5lCaPtlZXjZcj2MQiRuvGdMxoLuEv6Ml7bT6f9T8zw5nBwewkwAFMV6fv95\n"
  "drZOv69gNG92Lp72EaqcUirqdWNt9sNamdofrLJgJErwHWciHL1iqZO1l30mqP5i\n"
  "m1eRASVSVpvqguFFAoGAQTihwHZqposic9Yzz+uG59JSNcMJBDOskGk3Sfy/tQKg\n"
  "Uu9pC4jDjn6NTrBzjqIpjO1ih4uNTd3PUDaOeNNgMJZaT94w69cW0ka8tIuu86z6\n"
  "o/aGiA6J7EdnCFvmAnfyxkjRBbtzgIVnqjA8HlmHOGU1YQPVy/wuq0QEgl+VBfgC\n"
  "FQCJ769+JZrjoo+FAa5zdRC2kfrSSwQWAhRoQ+IhZXUuow2CLb+5oFNBXDJOHw==\n"
  "-----END PRIVATE KEY-----\n";
static const rchar pem_dh_x942_pub[] =
  "-----BEGIN PUBLIC KEY-----\n"
  "MIIBtjCCASsGByqGSM4+AgEwggEeAoGBALSe7QLrA4XJi7TahKZBELHX0PX+qZWM\n"
  "A5lCaPtlZXjZcj2MQiRuvGdMxoLuEv6Ml7bT6f9T8zw5nBwewkwAFMV6fv95drZO\n"
  "v69gNG92Lp72EaqcUirqdWNt9sNamdofrLJgJErwHWciHL1iqZO1l30mqP5im1eR\n"
  "ASVSVpvqguFFAoGAQTihwHZqposic9Yzz+uG59JSNcMJBDOskGk3Sfy/tQKgUu9p\n"
  "C4jDjn6NTrBzjqIpjO1ih4uNTd3PUDaOeNNgMJZaT94w69cW0ka8tIuu86z6o/aG\n"
  "iA6J7EdnCFvmAnfyxkjRBbtzgIVnqjA8HlmHOGU1YQPVy/wuq0QEgl+VBfgCFQCJ\n"
  "769+JZrjoo+FAa5zdRC2kfrSSwOBhAACgYAnDMyAsNtYGekGndAL87Qt0cC3bZWh\n"
  "TsQfB/MSy1SWdt/vkJURzj7yssizHFH+6csbXtHXcJiPdGyCO2sOy9Q5K9GF4Ot0\n"
  "fP36VfC0u8XwOYsPxCAyiE/35UD9NKkJxa/j7v44ybtjCip9rEjuxoEzmgeku7KF\n"
  "39pXf2qZrcCkcw==\n"
  "-----END PUBLIC KEY-----\n";
static const rchar pem_dh_x942_peer_pub[] =
  "-----BEGIN PUBLIC KEY-----\n"
  "MIIBtjCCASsGByqGSM4+AgEwggEeAoGBALSe7QLrA4XJi7TahKZBELHX0PX+qZWM\n"
  "A5lCaPtlZXjZcj2MQiRuvGdMxoLuEv6Ml7bT6f9T8zw5nBwewkwAFMV6fv95drZO\n"
  "v69gNG92Lp72EaqcUirqdWNt9sNamdofrLJgJErwHWciHL1iqZO1l30mqP5im1eR\n"
  "ASVSVpvqguFFAoGAQTihwHZqposic9Yzz+uG59JSNcMJBDOskGk3Sfy/tQKgUu9p\n"
  "C4jDjn6NTrBzjqIpjO1ih4uNTd3PUDaOeNNgMJZaT94w69cW0ka8tIuu86z6o/aG\n"
  "iA6J7EdnCFvmAnfyxkjRBbtzgIVnqjA8HlmHOGU1YQPVy/wuq0QEgl+VBfgCFQCJ\n"
  "769+JZrjoo+FAa5zdRC2kfrSSwOBhAACgYA9KJcX7SJgabAbUr5anDFrCrtx6ULD\n"
  "Vb2oTM+DYmcnJiuuftQ74Ufz/+H47qR6PilHDNkF5R3RlnJKQWpg8ZZrEinucqcI\n"
  "PKxTEDLckgysW+yvwo0LeCNwDaolEmEsytgUvUtU7BQFar03tSWZpzl9zuOJQcdo\n"
  "z+uKon/5CYHxJA==\n"
  "-----END PUBLIC KEY-----\n";

RTEST (rcryptopem, dh_x942_private_key, RTEST_FAST)
{
  /* openssl pkeyutl -derive */
  static const ruint8 secret[] = {
    0x32, 0x50, 0x33, 0x35, 0x7b, 0x72, 0x97, 0xf8, 0xc5, 0x4d, 0xb6, 0xbd,
    0xfa, 0x63, 0xf4, 0x78, 0x2b, 0x41, 0x1b, 0x2c, 0x7a, 0xb5, 0x94, 0x70,
    0x63, 0x8f, 0xc4, 0xfa, 0x47, 0x16, 0x7a, 0xdc, 0x28, 0x89, 0x9d, 0x7d,
    0x77, 0xc9, 0x44, 0xf2, 0x16, 0xff, 0x90, 0xe0, 0xaa, 0x91, 0x3d, 0x43,
    0x26, 0xfa, 0x10, 0x2a, 0x06, 0xca, 0x57, 0x15, 0x3e, 0x44, 0x9b, 0xc0,
    0xf6, 0xa3, 0x1b, 0xad, 0xcd, 0x50, 0x8d, 0x73, 0x98, 0xf7, 0x2c, 0x1d,
    0xa8, 0x25, 0x8b, 0x99, 0x52, 0x1b, 0x0c, 0x1e, 0xc3, 0x22, 0xe4, 0x88,
    0xf1, 0x5d, 0x8d, 0x5f, 0x97, 0xcd, 0x35, 0xbc, 0x2d, 0xb8, 0x0a, 0xc1,
    0x02, 0xa5, 0xcb, 0xda, 0xb2, 0xb0, 0x67, 0x5d, 0x95, 0x16, 0x49, 0xe3,
    0x92, 0x87, 0xbb, 0x17, 0x42, 0x40, 0xe7, 0x6e, 0x55, 0x82, 0x87, 0x1f,
    0x3c, 0x78, 0x32, 0xcb, 0x2b, 0xa8, 0xf4, 0xcc,
  };
  RCryptoKey * key, * pub, * peer;
  ruint8 out[128];
  rsize outsize = sizeof (out);
  rmpint q, got;
  rchar * pem;

  r_assert_cmpptr ((key = read_pem_key (pem_dh_x942, sizeof (pem_dh_x942), NULL)), !=, NULL);
  r_assert_cmpptr ((pub = read_pem_key (pem_dh_x942_pub, sizeof (pem_dh_x942_pub), NULL)), !=, NULL);
  r_assert_cmpptr ((peer = read_pem_key (pem_dh_x942_peer_pub, sizeof (pem_dh_x942_peer_pub), NULL)), !=, NULL);
  assert_dh_keypair (key, pub);

  r_mpint_init_str (&q, "0x89efaf7e259ae3a28f8501ae737510b691fad24b", NULL, 16);
  r_mpint_init (&got);
  r_assert (r_dh_pub_key_get_q (key, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &q), ==, 0);
  r_assert (r_dh_pub_key_get_q (pub, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &q), ==, 0);
  r_mpint_clear (&q);
  r_mpint_clear (&got);

  r_assert_cmpint (r_dh_compute_shared (key, peer, out, &outsize), ==, R_CRYPTO_OK);
  r_assert_cmpmemsize (out, outsize, ==, secret, sizeof (secret));

  /* Written out again they are what others read. */
  r_assert_cmpptr ((pem = r_pem_write_private_key_dup (key, 64, NULL)), !=, NULL);
  r_assert_cmpstr (pem, ==, pem_dh_x942);
  r_free (pem);
  r_assert_cmpptr ((pem = r_pem_write_public_key_dup (pub, 64, NULL)), !=, NULL);
  r_assert_cmpstr (pem, ==, pem_dh_x942_pub);
  r_free (pem);

  r_crypto_key_unref (key);
  r_crypto_key_unref (pub);
  r_crypto_key_unref (peer);
}
RTEST_END;

/* Keys for RSASSA-PSS alone (RFC 4055 section 1.2):
 *   openssl genpkey -algorithm RSA-PSS -pkeyopt rsa_keygen_bits:1024
 *   the same with -pkeyopt rsa_pss_keygen_md:sha256 -pkeyopt rsa_pss_keygen_mgf1_md:sha256
 *     -pkeyopt rsa_pss_keygen_saltlen:32 */
static const rchar pem_rsa_pss_any[] =
  "-----BEGIN PRIVATE KEY-----\n"
  "MIICcwIBADALBgkqhkiG9w0BAQoEggJfMIICWwIBAAKBgQC5P7cu3/I0//r9QiAH\n"
  "LRJQS5CBelF4nad5KNMazC/DVBXck7utpZPCiNveBeJVPDDYC2O1++coBgsNkt80\n"
  "8bbrNSltj4RCw3IIaZwxiiFQrdYyKb+Umq28Z4gz9XLGgB4TVq1T2uXtzHa55FC6\n"
  "pw91ymt0vLCsXe0JwFOIDQe1WQIDAQABAoGADQt+k89zV+Yav5DTfo3e90aK84Mw\n"
  "j4TSkUadrwpn5qJaM8E3ex/oys8mZHkXmhb1/ZC3wc3uVjQuvRL1ot3OmpzfVyL9\n"
  "GtS6GjgCQaJb6trQkz7bKyc/7DeYQL4iph/Jj1Hka5LKDRL2a8/6Fwm5SoIUtLSm\n"
  "H/YkCOzCxuMPw3ECQQDiS1jJp2CGl5KgxbzDzM/F8J/o4/+gLFW7U1yZ7eHsoXeL\n"
  "Ez91fJ2QRB59I5OQCWUSqlYvW7Oa/BP3Bc4W6yulAkEA0ZEH8Nb1VEQUl7giFp82\n"
  "JTlilF/hZQ/FHJCu14f8IJFZUM2H/Jdq6oQ3wSf+N8n6Hs7jWDMn5bjRy/uXzM4E\n"
  "pQJAfVykWUJCNQ2vCyXABvBlghBlZg04xbEJ5Xau7A9eg0qIASGunBVm7E7wXP7i\n"
  "dn7d4VM/34h7nTZckRJEM2ogiQJAfNjdFTLKdsgUSIqu7DEvbZ+xRdmVCsMJV8ou\n"
  "D0L5BmHxBr1bLTT7wfjAynbL8WqHcsEoGYxoUWf4vIAHYEC/7QJAY93EeOR9aTVp\n"
  "ky7znURMTAE1Mkxg/9pIwndXdD3pUOUn7U4n94Me5zkhXG+lnmOOo1UHu32pZew6\n"
  "YFKCdrTK3A==\n"
  "-----END PRIVATE KEY-----\n";
static const rchar pem_rsa_pss_any_pub[] =
  "-----BEGIN PUBLIC KEY-----\n"
  "MIGdMAsGCSqGSIb3DQEBCgOBjQAwgYkCgYEAuT+3Lt/yNP/6/UIgBy0SUEuQgXpR\n"
  "eJ2neSjTGswvw1QV3JO7raWTwojb3gXiVTww2AtjtfvnKAYLDZLfNPG26zUpbY+E\n"
  "QsNyCGmcMYohUK3WMim/lJqtvGeIM/VyxoAeE1atU9rl7cx2ueRQuqcPdcprdLyw\n"
  "rF3tCcBTiA0HtVkCAwEAAQ==\n"
  "-----END PUBLIC KEY-----\n";
static const rchar pem_rsa_pss_sha256[] =
  "-----BEGIN PRIVATE KEY-----\n"
  "MIICqQIBADBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQCAQUAoRwwGgYJKoZI\n"
  "hvcNAQEIMA0GCWCGSAFlAwQCAQUAogMCASAEggJfMIICWwIBAAKBgQC0NpAroIPl\n"
  "fx9QgbN4uHpuowidpl8i5/ocRKGJFN+WlVZtGdpDNcFBd1LXc1OIHlZUtLoK4CdT\n"
  "DAK871gtkrEPqDT+aSkL9Qj8I/qTpkwKS9NFj44sztcF8GNOGPzmV3T3n2Koc1fS\n"
  "RAkSFClSdAz76pzProC0JhkN3jd4VFYUqwIDAQABAoGAagNDEncNwD7lE/4IrvaP\n"
  "B3CfC+aoRqeCiYiSIksGMNZPDkVMEYeY1UM1l4q/U+7MyG28l9M/Lup83dpK3BxU\n"
  "Ta3h0iTKkjGDSo3N/1UWSrkStAqPWMuO/oDMc1gb6DAqXBxfGWsCYH3N8U5Vg9tR\n"
  "Mueulqug7dzhOfrn5vSiujECQQDZmZzx/HgHlAgwrol/DfclqKL3pNCGG1xBo6Ix\n"
  "cK8oONNRQaNCPrgseskgFrLrtspHEHxtzMivHLcdpPWwINWjAkEA1APxpZ/Rm6BW\n"
  "8SYJbc97vkVf3u7DZNeruqsPMRs146HrzjDP5ZEpBJvAJmS4sYTXA5ol1Q+f3FJD\n"
  "nUD54fvlWQJAEqBtqOE9vRhU4yXtqyyc3WJkIOLA3tn0ucGyHp1QwRasMCZ4PTF1\n"
  "Pol8Mfz/b+IDyrWEkTmYbDT/D9CRH3SQFQJAauR6JvkG4yHZ88crpdOgHfQ4O9vB\n"
  "Y8xg5sJr7GQ9rUDr9I8joiint40XOcQ6YjYJeeV0AZHZFWnccSJbWhZ4MQJAejef\n"
  "D68DqT0qnqJu2XMiTQsusy44y3HxelW+2C3/RL7yFQdVjg0EfTtveZPe4Aqz6YId\n"
  "qi0bLbhA0Q3QqEM7tQ==\n"
  "-----END PRIVATE KEY-----\n";
static const rchar pem_rsa_pss_sha256_pub[] =
  "-----BEGIN PUBLIC KEY-----\n"
  "MIHTMEEGCSqGSIb3DQEBCjA0oA8wDQYJYIZIAWUDBAIBBQChHDAaBgkqhkiG9w0B\n"
  "AQgwDQYJYIZIAWUDBAIBBQCiAwIBIAOBjQAwgYkCgYEAtDaQK6CD5X8fUIGzeLh6\n"
  "bqMInaZfIuf6HEShiRTflpVWbRnaQzXBQXdS13NTiB5WVLS6CuAnUwwCvO9YLZKx\n"
  "D6g0/mkpC/UI/CP6k6ZMCkvTRY+OLM7XBfBjThj85ld0959iqHNX0kQJEhQpUnQM\n"
  "++qcz66AtCYZDd43eFRWFKsCAwEAAQ==\n"
  "-----END PUBLIC KEY-----\n";

RTEST (rcryptopem, rsa_pss_private_key, RTEST_FAST)
{
  static const struct {
    const rchar * pem, * pub;
    rsize size, pubsize;
    RCryptoResult sha384;
  } cases[] = {
    { pem_rsa_pss_any, pem_rsa_pss_any_pub,
      sizeof (pem_rsa_pss_any), sizeof (pem_rsa_pss_any_pub), R_CRYPTO_OK },
    { pem_rsa_pss_sha256, pem_rsa_pss_sha256_pub,
      sizeof (pem_rsa_pss_sha256), sizeof (pem_rsa_pss_sha256_pub), R_CRYPTO_WRONG_TYPE },
  };
  static const ruint8 hash[48] = { 0x5a, 0x01, 0x02, 0x03 };
  const RMsgDigestType md = R_MSG_DIGEST_TYPE_SHA256;
  RPrng * prng;
  rsize i;

  r_assert_cmpptr ((prng = r_prng_new_crypto ()), !=, NULL);
  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    RCryptoKey * key, * pub;
    ruint8 sig[128], out[128];
    rsize size = sizeof (sig), outsize = sizeof (out);
    rchar * pem;

    r_assert_cmpptr ((key = read_pem_key (cases[i].pem, cases[i].size, NULL)), !=, NULL);
    r_assert_cmpptr ((pub = read_pem_key (cases[i].pub, cases[i].pubsize, NULL)), !=, NULL);
    r_assert_cmpint (r_crypto_key_get_algo (key), ==, R_CRYPTO_ALGO_RSA);
    r_assert_cmpint (r_crypto_key_get_type (key), ==, R_CRYPTO_PRIVATE_KEY);

    r_assert_cmpint (r_crypto_key_sign (key, prng, md, hash, 32, sig, &size), ==, R_CRYPTO_OK);
    r_assert_cmpint (r_crypto_key_verify (pub, md, hash, 32, sig, size), ==, R_CRYPTO_OK);
    r_assert_cmpint (r_rsa_pss_verify_hash (pub, md, hash, 32, sig, size), ==, R_CRYPTO_OK);
    size = sizeof (sig);
    r_assert_cmpint (r_crypto_key_sign (key, prng, R_MSG_DIGEST_TYPE_SHA384, hash, 48,
          sig, &size), ==, cases[i].sha384);
    r_assert_cmpint (r_crypto_key_verify (pub, R_MSG_DIGEST_TYPE_SHA384, hash, 48,
          sig, size), ==, cases[i].sha384);

    /* Nothing but RSASSA-PSS. */
    r_assert (!r_rsa_pub_key_set_padding (key, R_RSA_PADDING_PKCS1_V15));
    r_assert (r_rsa_pub_key_set_padding (key, R_RSA_PADDING_PKCS1_V21));
    size = sizeof (sig);
    r_assert_cmpint (r_crypto_key_encrypt (pub, prng, hash, 16, out, &outsize), ==, R_CRYPTO_WRONG_TYPE);
    r_assert_cmpint (r_crypto_key_decrypt (key, prng, sig, size, out, &outsize), ==, R_CRYPTO_WRONG_TYPE);
    r_assert_cmpint (r_rsa_raw_encrypt (pub, prng, sig, size, out, &outsize), ==, R_CRYPTO_WRONG_TYPE);
    r_assert_cmpint (r_rsa_raw_decrypt (key, sig, size, out, &outsize), ==, R_CRYPTO_WRONG_TYPE);
    r_assert_cmpint (r_rsa_pkcs1v1_5_encrypt (pub, prng, hash, 16, out, &outsize), ==, R_CRYPTO_WRONG_TYPE);
    r_assert_cmpint (r_rsa_pkcs1v1_5_decrypt (key, sig, size, out, &outsize), ==, R_CRYPTO_WRONG_TYPE);
    r_assert_cmpint (r_rsa_pkcs1v1_5_decrypt_implicit (key, sig, size, out, 48), ==, R_CRYPTO_WRONG_TYPE);
    r_assert_cmpint (r_rsa_pkcs1v1_5_sign_msg_hash (key, prng, md, hash, 32, sig, &size), ==, R_CRYPTO_WRONG_TYPE);
    r_assert_cmpint (r_rsa_pkcs1v1_5_sign_msg (key, prng, md, hash, 32, sig, &size), ==, R_CRYPTO_WRONG_TYPE);
    r_assert_cmpint (r_rsa_pkcs1v1_5_sign_hash (key, prng, hash, 32, sig, &size), ==, R_CRYPTO_WRONG_TYPE);
    r_assert_cmpint (r_rsa_pkcs1v1_5_verify_msg_with_hash (pub, md, hash, 32, sig, size), ==, R_CRYPTO_WRONG_TYPE);
    r_assert_cmpint (r_rsa_pkcs1v1_5_verify_msg (pub, hash, 32, sig, size), ==, R_CRYPTO_WRONG_TYPE);
    r_assert_cmpint (r_rsa_pkcs1v1_5_verify_hash (pub, hash, 32, sig, size), ==, R_CRYPTO_WRONG_TYPE);

    /* Written out again they are what others read. */
    r_assert_cmpptr ((pem = r_pem_write_private_key_dup (key, 64, NULL)), !=, NULL);
    r_assert_cmpstr (pem, ==, cases[i].pem);
    r_free (pem);
    r_assert_cmpptr ((pem = r_pem_write_public_key_dup (pub, 64, NULL)), !=, NULL);
    r_assert_cmpstr (pem, ==, cases[i].pub);
    r_free (pem);

    r_crypto_key_unref (key);
    r_crypto_key_unref (pub);
  }
  r_prng_unref (prng);
}
RTEST_END;

/* PKCS#8 EC private key (P-256), generated with:
 *   openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
 *     | openssl pkcs8 -topk8 -nocrypt
 * The private scalar (32 bytes) sits inside the OCTET STRING that wraps
 * the inner ECPrivateKey. */
static const rchar pem_ec_p256_pkcs8[] =
  "-----BEGIN PRIVATE KEY-----\n"
  "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgkrW+cPvQewP+Uc8n\n"
  "E0gKjCC8vQ5s8wzAZZucsoER8yShRANCAAQOqBZfSIoQYPr4uX9Y4gY3JmxmZGya\n"
  "6JgmCzqvDbfOffP/3sj3F0/hk1OE18EWbsHBQePKozLCnHh/fM0PYZZZ\n"
  "-----END PRIVATE KEY-----\n";
/* openssl pkey -pubout */
static const rchar pem_ec_p256_spki[] =
  "-----BEGIN PUBLIC KEY-----\n"
  "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEDqgWX0iKEGD6+Ll/WOIGNyZsZmRs\n"
  "muiYJgs6rw23zn3z/97I9xdP4ZNThNfBFm7BwUHjyqMywpx4f3zND2GWWQ==\n"
  "-----END PUBLIC KEY-----\n";


RTEST (rcryptopem, ec_p256_pkcs8_private_key, RTEST_FAST)
{
  RPemParser * parser;
  RPemBlock * block;
  RCryptoKey * key;
  const ruint8 * scalar = NULL;
  rsize scalarsize = 0;
  static const ruint8 expected_scalar[] = {
    0x92, 0xb5, 0xbe, 0x70, 0xfb, 0xd0, 0x7b, 0x03, 0xfe, 0x51, 0xcf, 0x27,
    0x13, 0x48, 0x0a, 0x8c, 0x20, 0xbc, 0xbd, 0x0e, 0x6c, 0xf3, 0x0c, 0xc0,
    0x65, 0x9b, 0x9c, 0xb2, 0x81, 0x11, 0xf3, 0x24
  };

  r_assert_cmpptr (
      (parser = r_pem_parser_new (pem_ec_p256_pkcs8, sizeof (pem_ec_p256_pkcs8))),
      !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), !=, NULL);

  r_assert_cmpptr ((key = r_pem_block_get_key (block, NULL, 0)), !=, NULL);
  r_assert_cmpint (r_crypto_key_get_type (key), ==, R_CRYPTO_PRIVATE_KEY);
  r_assert_cmpint (r_crypto_key_get_algo (key), ==, R_CRYPTO_ALGO_ECDSA);
  r_assert_cmpint (r_ecc_key_get_curve (key), ==, R_ECURVE_ID_SECP256R1);

  r_assert (r_ecc_priv_key_get_scalar (key, &scalar, &scalarsize));
  r_assert_cmpuint (scalarsize, ==, sizeof (expected_scalar));
  r_assert_cmpmem (scalar, ==, expected_scalar, scalarsize);

  r_crypto_key_unref (key);
  r_pem_block_unref (block);
  r_pem_parser_unref (parser);
}
RTEST_END;

/* EC private keys (RFC 5915) from "openssl ecparam -genkey" and "openssl ec", and what
 * "openssl pkcs8 -topk8 -nocrypt" makes of them. */
static const rchar pem_ec_p256[] =
  "-----BEGIN EC PARAMETERS-----\n"
  "BggqhkjOPQMBBw==\n"
  "-----END EC PARAMETERS-----\n"
  "-----BEGIN EC PRIVATE KEY-----\n"
  "MHcCAQEEINLWvP0pv8lR8zj8aqj0zVeNZ+SG/vSMUbJeRx8cIycZoAoGCCqGSM49\n"
  "AwEHoUQDQgAE2rLtjUB++GP6Ai9ypItLF+nggZNWXtG9ukdOKNjBLhzcQmboQsjf\n"
  "Do00ns9GiVcDtrWZtnC10SAgGM4urvEL5w==\n"
  "-----END EC PRIVATE KEY-----\n";
static const rchar pem_ec_p256_no_public[] =
  "-----BEGIN EC PRIVATE KEY-----\n"
  "MDECAQEEINLWvP0pv8lR8zj8aqj0zVeNZ+SG/vSMUbJeRx8cIycZoAoGCCqGSM49\n"
  "AwEH\n"
  "-----END EC PRIVATE KEY-----\n";
static const rchar pem_ec_p256_encrypted[] =
  "-----BEGIN EC PRIVATE KEY-----\n"
  "Proc-Type: 4,ENCRYPTED\n"
  "DEK-Info: AES-128-CBC,65DAAFF50E79986A4542DB8D3E251001\n"
  "\n"
  "Bk04p3NyObyaevdOdf+GK/FhytxsXMmknDIrS78JMGaj7WX50NwpLIKl3E2pDYNg\n"
  "U8TCNgjaCIViUDhf3Qx+CbGbUTOmv9fp/vsK8YF59V+Z6/T6sxJYrRCvG/oDcX3g\n"
  "5XXebS+63ZlI4VzIiV9N/5Dnzh96M4hFIwF6ZB/vgXc=\n"
  "-----END EC PRIVATE KEY-----\n";
static const rchar pem_ec_p256_as_pkcs8[] =
  "-----BEGIN PRIVATE KEY-----\n"
  "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg0ta8/Sm/yVHzOPxq\n"
  "qPTNV41n5Ib+9IxRsl5HHxwjJxmhRANCAATasu2NQH74Y/oCL3Kki0sX6eCBk1Ze\n"
  "0b26R04o2MEuHNxCZuhCyN8OjTSez0aJVwO2tZm2cLXRICAYzi6u8Qvn\n"
  "-----END PRIVATE KEY-----\n";
static const rchar pem_ec_p384[] =
  "-----BEGIN EC PRIVATE KEY-----\n"
  "MIGkAgEBBDBer/fLv9kjkJtV4xwjs80psrshM6Vpn7wFgF3RKTs4GZGWBtKI8hTG\n"
  "16VbXRz6C2GgBwYFK4EEACKhZANiAASAzQ3cNIf3w3Yfd0YhDd+yINDLB8908KoF\n"
  "oEawl5B2m5C3vciZ1mHpZHcA99ohaN+5ZKfkOfTLxHcXbP9W9d0b2euxo9X1CA97\n"
  "lBZB1pCP9dQkQSYHkjmwX4scB1Hj3Bk=\n"
  "-----END EC PRIVATE KEY-----\n";
static const rchar pem_ec_p384_as_pkcs8[] =
  "-----BEGIN PRIVATE KEY-----\n"
  "MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDBer/fLv9kjkJtV4xwj\n"
  "s80psrshM6Vpn7wFgF3RKTs4GZGWBtKI8hTG16VbXRz6C2GhZANiAASAzQ3cNIf3\n"
  "w3Yfd0YhDd+yINDLB8908KoFoEawl5B2m5C3vciZ1mHpZHcA99ohaN+5ZKfkOfTL\n"
  "xHcXbP9W9d0b2euxo9X1CA97lBZB1pCP9dQkQSYHkjmwX4scB1Hj3Bk=\n"
  "-----END PRIVATE KEY-----\n";
static const rchar pem_ec_p521[] =
  "-----BEGIN EC PRIVATE KEY-----\n"
  "MIHcAgEBBEIAs24KdKw7cDcP07VJJgQfzlfMkZFbZymA09w+sw74ExsiC48tmTR8\n"
  "jnXoOCYU7WkleFwrotWLNbAPOe5/6iS6LvagBwYFK4EEACOhgYkDgYYABAEHBrxk\n"
  "kiLB9Gbkh6Cc2P4vnOGqriGYnlFc8J/z3aKK4xq8N+kkYgdLxOAb1Bf4HPpcZyJQ\n"
  "Zlx5BErlHPqG52FKZQB95PneyavHe6Qv+s5veR02aUmObQB2VebCOZID9VPn0Xuh\n"
  "dkh2sj78XjLd4xAa44RkkWmEwy2XqMSAx4QJWv39MA==\n"
  "-----END EC PRIVATE KEY-----\n";
static const rchar pem_ec_p521_as_pkcs8[] =
  "-----BEGIN PRIVATE KEY-----\n"
  "MIHuAgEAMBAGByqGSM49AgEGBSuBBAAjBIHWMIHTAgEBBEIAs24KdKw7cDcP07VJ\n"
  "JgQfzlfMkZFbZymA09w+sw74ExsiC48tmTR8jnXoOCYU7WkleFwrotWLNbAPOe5/\n"
  "6iS6LvahgYkDgYYABAEHBrxkkiLB9Gbkh6Cc2P4vnOGqriGYnlFc8J/z3aKK4xq8\n"
  "N+kkYgdLxOAb1Bf4HPpcZyJQZlx5BErlHPqG52FKZQB95PneyavHe6Qv+s5veR02\n"
  "aUmObQB2VebCOZID9VPn0Xuhdkh2sj78XjLd4xAa44RkkWmEwy2XqMSAx4QJWv39\n"
  "MA==\n"
  "-----END PRIVATE KEY-----\n";

static const struct { const rchar * pem, * passphrase, * pkcs8; } r_test_pem_ec[] = {
  { pem_ec_p256, NULL, pem_ec_p256_as_pkcs8 },
  { pem_ec_p256_no_public, NULL, pem_ec_p256_as_pkcs8 },
  { pem_ec_p256_encrypted, "secret", pem_ec_p256_as_pkcs8 },
  { pem_ec_p384, NULL, pem_ec_p384_as_pkcs8 },
  { pem_ec_p521, NULL, pem_ec_p521_as_pkcs8 },
};

RTEST_LOOP (rcryptopem, ec_private_key, RTEST_FAST, 0, R_N_ELEMENTS (r_test_pem_ec))
{
  const rchar * passphrase = r_test_pem_ec[__i].passphrase;
  RCryptoKey * key;
  rchar * pem;

  r_assert_cmpptr ((key = r_pem_parse_key_from_data (r_test_pem_ec[__i].pem, -1,
          passphrase, passphrase != NULL ? r_strlen (passphrase) : 0)), !=, NULL);
  r_assert_cmpint (r_crypto_key_get_type (key), ==, R_CRYPTO_PRIVATE_KEY);
  r_assert_cmpint (r_crypto_key_get_algo (key), ==, R_CRYPTO_ALGO_ECDSA);
  r_assert_cmpptr ((pem = r_pem_write_private_key_dup (key, 64, NULL)), !=, NULL);
  r_assert_cmpstr (pem, ==, r_test_pem_ec[__i].pkcs8);
  r_free (pem);
  r_crypto_key_unref (key);
}
RTEST_END;

/* A key that doesn't tell its curve, or by its parameters rather than its name. */
static const rchar pem_ec_p256_no_curve[] =
  "-----BEGIN EC PRIVATE KEY-----\n"
  "MGsCAQEEINLWvP0pv8lR8zj8aqj0zVeNZ+SG/vSMUbJeRx8cIycZoUQDQgAE2rLt\n"
  "jUB++GP6Ai9ypItLF+nggZNWXtG9ukdOKNjBLhzcQmboQsjfDo00ns9GiVcDtrWZ\n"
  "tnC10SAgGM4urvEL5w==\n"
  "-----END EC PRIVATE KEY-----\n";
static const rchar pem_ec_p256_explicit[] =
  "-----BEGIN EC PRIVATE KEY-----\n"
  "MIIBaAIBAQQgU+ooWNjEO4dz0SRFo7KqirOtfY/4ZBOnQVm1ashi9pCggfowgfcC\n"
  "AQEwLAYHKoZIzj0BAQIhAP////8AAAABAAAAAAAAAAAAAAAA////////////////\n"
  "MFsEIP////8AAAABAAAAAAAAAAAAAAAA///////////////8BCBaxjXYqjqT57Pr\n"
  "vVV2mIa8ZR0GsMxTsPY7zjw+J9JgSwMVAMSdNgiG5wSTamZ44ROdJreBn36QBEEE\n"
  "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpZP40Li/hp/m47n60p8D54W\n"
  "K84zV2sxXs7LtkBoN79R9QIhAP////8AAAAA//////////+85vqtpxeehPO5ysL8\n"
  "YyVRAgEBoUQDQgAEgvGJvSkT/gs/DMZeGLFGvozYnlmByb/oWybD9cBwf2fGIQKJ\n"
  "wAEEG5kWnPduGgZyndkBQz08WgVLy/gh9dbO9g==\n"
  "-----END EC PRIVATE KEY-----\n";

static const rchar * const r_test_pem_ec_bad[] = { pem_ec_p256_no_curve, pem_ec_p256_explicit };

RTEST_LOOP (rcryptopem, ec_private_key_without_curve_name, RTEST_FAST, 0, R_N_ELEMENTS (r_test_pem_ec_bad))
{
  r_assert_cmpptr (r_pem_parse_key_from_data (r_test_pem_ec_bad[__i], -1, NULL, 0), ==, NULL);
}
RTEST_END;

static const rchar pem_ed25519_pkcs8[] =
  "-----BEGIN PRIVATE KEY-----\n"
  "MC4CAQAwBQYDK2VwBCIEIHt7K2fM0GArAkMamRMg/Y18t/UCIUwZJdaW4QqWSIOY\n"
  "-----END PRIVATE KEY-----\n";
static const rchar pem_ed25519_spki[] =
  "-----BEGIN PUBLIC KEY-----\n"
  "MCowBQYDK2VwAyEAgjHFjqoJ7PWTP+zwNxlCxaphvg9bJy232B2czSre8tY=\n"
  "-----END PUBLIC KEY-----\n";
static const ruint8 ed25519_pub[] = {
  0x82, 0x31, 0xc5, 0x8e, 0xaa, 0x09, 0xec, 0xf5, 0x93, 0x3f, 0xec, 0xf0,
  0x37, 0x19, 0x42, 0xc5, 0xaa, 0x61, 0xbe, 0x0f, 0x5b, 0x27, 0x2d, 0xb7,
  0xd8, 0x1d, 0x9c, 0xcd, 0x2a, 0xde, 0xf2, 0xd6
};

RTEST (rcryptopem, ed25519_pkcs8_private_key, RTEST_FAST)
{
  RPemParser * parser;
  RPemBlock * block;
  RCryptoKey * key;
  const ruint8 * pub = NULL;
  rsize pubsize = 0;

  r_assert_cmpptr (
      (parser = r_pem_parser_new (pem_ed25519_pkcs8, sizeof (pem_ed25519_pkcs8))),
      !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), !=, NULL);

  r_assert_cmpptr ((key = r_pem_block_get_key (block, NULL, 0)), !=, NULL);
  r_assert_cmpint (r_crypto_key_get_type (key), ==, R_CRYPTO_PRIVATE_KEY);
  r_assert_cmpint (r_crypto_key_get_algo (key), ==, R_CRYPTO_ALGO_ED25519);

  /* The seed derives the public key -- check it matches the known pair. */
  r_assert (r_ed25519_key_get_pub (key, &pub, &pubsize));
  r_assert_cmpuint (pubsize, ==, sizeof (ed25519_pub));
  r_assert_cmpmem (pub, ==, ed25519_pub, pubsize);

  r_crypto_key_unref (key);
  r_pem_block_unref (block);
  r_pem_parser_unref (parser);
}
RTEST_END;

RTEST (rcryptopem, ed25519_spki_public_key, RTEST_FAST)
{
  RPemParser * parser;
  RPemBlock * block;
  RCryptoKey * key;
  const ruint8 * pub = NULL;
  rsize pubsize = 0;

  r_assert_cmpptr (
      (parser = r_pem_parser_new (pem_ed25519_spki, sizeof (pem_ed25519_spki))),
      !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), !=, NULL);

  r_assert_cmpptr ((key = r_pem_block_get_key (block, NULL, 0)), !=, NULL);
  r_assert_cmpint (r_crypto_key_get_type (key), ==, R_CRYPTO_PUBLIC_KEY);
  r_assert_cmpint (r_crypto_key_get_algo (key), ==, R_CRYPTO_ALGO_ED25519);

  r_assert (r_ed25519_key_get_pub (key, &pub, &pubsize));
  r_assert_cmpuint (pubsize, ==, sizeof (ed25519_pub));
  r_assert_cmpmem (pub, ==, ed25519_pub, pubsize);

  r_crypto_key_unref (key);
  r_pem_block_unref (block);
  r_pem_parser_unref (parser);
}
RTEST_END;

static const rchar pem_ed448_pkcs8[] =
  "-----BEGIN PRIVATE KEY-----\n"
  "MEcCAQAwBQYDK2VxBDsEORtAq9iHLGotJ4Nctu8X08dMYN9OVyGG7L7/uhFDrJ7q\n"
  "dLpCuWG+OY9CEHXZFz+l0DOgJkvQiK+drg==\n"
  "-----END PRIVATE KEY-----\n";
static const rchar pem_ed448_spki[] =
  "-----BEGIN PUBLIC KEY-----\n"
  "MEMwBQYDK2VxAzoAuxgkouGhiulctzT81PgVMefe589Nio31w2oeg7gb7+dvLPu0\n"
  "N+dzTBRjrShX1b6V3gi4+IOcWH6A\n"
  "-----END PUBLIC KEY-----\n";
static const ruint8 ed448_pub[] = {
  0xbb, 0x18, 0x24, 0xa2, 0xe1, 0xa1, 0x8a, 0xe9, 0x5c, 0xb7, 0x34, 0xfc,
  0xd4, 0xf8, 0x15, 0x31, 0xe7, 0xde, 0xe7, 0xcf, 0x4d, 0x8a, 0x8d, 0xf5,
  0xc3, 0x6a, 0x1e, 0x83, 0xb8, 0x1b, 0xef, 0xe7, 0x6f, 0x2c, 0xfb, 0xb4,
  0x37, 0xe7, 0x73, 0x4c, 0x14, 0x63, 0xad, 0x28, 0x57, 0xd5, 0xbe, 0x95,
  0xde, 0x08, 0xb8, 0xf8, 0x83, 0x9c, 0x58, 0x7e, 0x80
};

RTEST (rcryptopem, ed448_pkcs8_private_key, RTEST_FAST)
{
  RPemParser * parser;
  RPemBlock * block;
  RCryptoKey * key;
  const ruint8 * pub = NULL;
  rsize pubsize = 0;

  r_assert_cmpptr (
      (parser = r_pem_parser_new (pem_ed448_pkcs8, sizeof (pem_ed448_pkcs8))),
      !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), !=, NULL);

  r_assert_cmpptr ((key = r_pem_block_get_key (block, NULL, 0)), !=, NULL);
  r_assert_cmpint (r_crypto_key_get_type (key), ==, R_CRYPTO_PRIVATE_KEY);
  r_assert_cmpint (r_crypto_key_get_algo (key), ==, R_CRYPTO_ALGO_ED448);

  /* The seed derives the public key -- check it matches the known pair. */
  r_assert (r_ed448_key_get_pub (key, &pub, &pubsize));
  r_assert_cmpuint (pubsize, ==, sizeof (ed448_pub));
  r_assert_cmpmem (pub, ==, ed448_pub, pubsize);

  r_crypto_key_unref (key);
  r_pem_block_unref (block);
  r_pem_parser_unref (parser);
}
RTEST_END;

RTEST (rcryptopem, ed448_spki_public_key, RTEST_FAST)
{
  RPemParser * parser;
  RPemBlock * block;
  RCryptoKey * key;
  const ruint8 * pub = NULL;
  rsize pubsize = 0;

  r_assert_cmpptr (
      (parser = r_pem_parser_new (pem_ed448_spki, sizeof (pem_ed448_spki))),
      !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), !=, NULL);

  r_assert_cmpptr ((key = r_pem_block_get_key (block, NULL, 0)), !=, NULL);
  r_assert_cmpint (r_crypto_key_get_type (key), ==, R_CRYPTO_PUBLIC_KEY);
  r_assert_cmpint (r_crypto_key_get_algo (key), ==, R_CRYPTO_ALGO_ED448);

  r_assert (r_ed448_key_get_pub (key, &pub, &pubsize));
  r_assert_cmpuint (pubsize, ==, sizeof (ed448_pub));
  r_assert_cmpmem (pub, ==, ed448_pub, pubsize);

  r_crypto_key_unref (key);
  r_pem_block_unref (block);
  r_pem_parser_unref (parser);
}
RTEST_END;

/* Round-trip the given key through r_pem_write_private_key_dup +
 * r_pem_parser_new, returning the decoded key. Caller owns it. */
static RCryptoKey *
roundtrip_priv_pem (const RCryptoKey * orig, RPemType expected_type)
{
  RPemParser * parser;
  RPemBlock * block;
  RCryptoKey * decoded = NULL;
  rchar * pem;
  rsize pem_size = 0;

  if ((pem = r_pem_write_private_key_dup (orig, 64, &pem_size)) == NULL)
    return NULL;
  if ((parser = r_pem_parser_new (pem, pem_size)) != NULL) {
    if ((block = r_pem_parser_next_block (parser)) != NULL) {
      if (r_pem_block_get_type (block) == expected_type)
        decoded = r_pem_block_get_key (block, NULL, 0);
      r_pem_block_unref (block);
    }
    r_pem_parser_unref (parser);
  }
  r_free (pem);
  return decoded;
}

static RCryptoKey *
r_test_pem_get_key (const rchar * pem, rsize size)
{
  RPemParser * parser;
  RPemBlock * block;
  RCryptoKey * key;

  r_assert_cmpptr ((parser = r_pem_parser_new (pem, size)), !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), !=, NULL);
  r_assert_cmpptr ((key = r_pem_block_get_key (block, NULL, 0)), !=, NULL);
  r_pem_block_unref (block);
  r_pem_parser_unref (parser);

  return key;
}

/* Each of these keys ends with a secret, so its last bytes, and the last
 * characters of the base64, must not be left in anything that is freed. */
static const struct { const rchar * pem; rsize size; } r_test_pem_secrets[] = {
  { pem_rsa_privkey, sizeof (pem_rsa_privkey) },
  { pem_dsa_privkey, sizeof (pem_dsa_privkey) },
  { pem_dh_pkcs8, sizeof (pem_dh_pkcs8) },
  { pem_ed25519_pkcs8, sizeof (pem_ed25519_pkcs8) },
  { pem_ed448_pkcs8, sizeof (pem_ed448_pkcs8) },
};

RTEST_LOOP (rcryptopem, written_privkey_wiped, RTEST_FAST, 0, R_N_ELEMENTS (r_test_pem_secrets))
{
  RPemParser * parser;
  RPemBlock * block;
  RCryptoKey * key;
  rchar * expected, * pem, * b64, small[64];
  ruint8 * der;
  rsize dersize, b64size;

  key = r_test_pem_get_key (r_test_pem_secrets[__i].pem, r_test_pem_secrets[__i].size);
  r_assert_cmpptr ((expected = r_pem_write_private_key_dup (key, 0, NULL)), !=, NULL);
  r_assert_cmpptr ((parser = r_pem_parser_new (expected, r_strlen (expected))), !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), !=, NULL);
  r_assert_cmpptr ((der = r_pem_block_decode_base64 (block, &dersize)), !=, NULL);
  r_assert_cmpptr ((b64 = r_pem_block_get_base64 (block, NULL)), !=, NULL);
  b64size = r_strlen (r_str_strip (b64, "\n"));
  r_assert_cmpuint (dersize, >, 16);
  r_assert_cmpuint (b64size, >, 16);

  r_wipe_witness_install ();
  pem = r_pem_write_private_key_dup (key, 0, NULL);
  r_assert (!r_pem_write_private_key (key, small, sizeof (small), 0, NULL));
  r_wipe_witness_uninstall ();

  r_assert_cmpstr (pem, ==, expected);
  r_assert (!r_wipe_witness_freed_contains (der + dersize - 16, 16));
  r_assert (!r_wipe_witness_freed_contains ((const ruint8 *) b64 + b64size - 16, 16));

  r_free (pem);
  r_free (b64);
  r_free (der);
  r_free (expected);
  r_pem_block_unref (block);
  r_pem_parser_unref (parser);
  r_crypto_key_unref (key);
}
RTEST_END;

RTEST (rcryptopem, exported_ec_privkey_wiped, RTEST_FAST)
{
  RCryptoKey * key;
  RAsn1BinEncoder * enc;
  RBuffer * buf;
  const ruint8 * scalar = NULL;
  rsize size = 0;

  key = r_test_pem_get_key (pem_ec_p256_pkcs8, sizeof (pem_ec_p256_pkcs8));
  r_assert (r_ecc_priv_key_get_scalar (key, &scalar, &size));

  r_wipe_witness_install ();
  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
  r_assert_cmpint (r_crypto_key_to_asn1 (key, enc), ==, R_CRYPTO_OK);
  r_assert_cmpint (r_asn1_bin_encoder_get_buffer (enc, &buf), ==, R_ASN1_ENCODER_OK);
  r_asn1_bin_encoder_unref (enc);
  r_buffer_unref (buf);
  r_wipe_witness_uninstall ();

  r_assert (!r_wipe_witness_freed_contains (scalar, size));
  r_crypto_key_unref (key);
}
RTEST_END;

/* Keys that openssl wrote, which have to come out the same. */
static const rchar * const r_test_pem_pkcs8[] = {
  pem_ec_p256_pkcs8, pem_ed25519_pkcs8, pem_ed448_pkcs8, pem_dh_x942, pem_rsa_pss_any
};

RTEST_LOOP (rcryptopem, pkcs8_writer, RTEST_FAST, 0, R_N_ELEMENTS (r_test_pem_pkcs8))
{
  RCryptoKey * key;
  rchar * pem;

  r_assert_cmpptr ((key = r_pem_parse_key_from_data (r_test_pem_pkcs8[__i], -1, NULL, 0)), !=, NULL);
  r_assert_cmpptr ((pem = r_pem_write_private_key_dup (key, 64, NULL)), !=, NULL);
  r_assert_cmpstr (pem, ==, r_test_pem_pkcs8[__i]);
  r_free (pem);
  r_crypto_key_unref (key);
}
RTEST_END;

RTEST (rcryptopem, ecdh_privkey_writer_roundtrip, RTEST_FAST)
{
  RPrng * prng;
  RCryptoKey * orig, * decoded;
  const ruint8 * a, * b;
  rsize asize, bsize;

  r_assert_cmpptr ((prng = r_prng_new_crypto ()), !=, NULL);
  r_assert_cmpptr ((orig = r_ecdh_priv_key_new_gen (R_ECURVE_ID_SECP256R1, prng)), !=, NULL);
  r_assert_cmpptr ((decoded = roundtrip_priv_pem (orig, R_PEM_TYPE_PRIVATE_KEY)), !=, NULL);
  r_assert_cmpuint (r_crypto_key_get_algo (decoded), ==, R_CRYPTO_ALGO_ECDH);
  r_assert (r_ecc_priv_key_get_scalar (orig, &a, &asize));
  r_assert (r_ecc_priv_key_get_scalar (decoded, &b, &bsize));
  r_assert_cmpmemsize (a, asize, ==, b, bsize);
  r_crypto_key_unref (decoded);
  r_crypto_key_unref (orig);
  r_prng_unref (prng);
}
RTEST_END;

/* A private key and the SubjectPublicKeyInfo of its public side. */
static const struct { const rchar * priv, * pub; } r_test_pem_public_sides[] = {
  { pem_rsa_privkey, pem_rsa_pubkey },
  { pem_dsa_pkcs8, pem_dsa_pkcs8_pub },
  { pem_dh_pkcs8, pem_dh_pkcs8_pub },
  { pem_dh_x942, pem_dh_x942_pub },
  { pem_rsa_pss_any, pem_rsa_pss_any_pub },
  { pem_ec_p256_pkcs8, pem_ec_p256_spki },
  { pem_ed25519_pkcs8, pem_ed25519_spki },
  { pem_ed448_pkcs8, pem_ed448_spki },
};

RTEST_LOOP (rcryptopem, public_side_of_privkey, RTEST_FAST, 0, R_N_ELEMENTS (r_test_pem_public_sides))
{
  RCryptoKey * key, * pub;
  rchar * pem, * expected;

  r_assert_cmpptr ((key = r_pem_parse_key_from_data (r_test_pem_public_sides[__i].priv, -1, NULL, 0)), !=, NULL);
  r_assert_cmpptr ((pub = r_pem_parse_key_from_data (r_test_pem_public_sides[__i].pub, -1, NULL, 0)), !=, NULL);
  r_assert_cmpint (r_crypto_key_get_type (key), ==, R_CRYPTO_PRIVATE_KEY);
  r_assert_cmpint (r_crypto_key_get_type (pub), ==, R_CRYPTO_PUBLIC_KEY);

  r_assert_cmpptr ((expected = r_pem_write_public_key_dup (pub, 64, NULL)), !=, NULL);
  r_assert_cmpptr ((pem = r_pem_write_public_key_dup (key, 64, NULL)), !=, NULL);
  r_assert_cmpstr (pem, ==, expected);
  r_free (pem);
  r_free (expected);
  r_crypto_key_unref (key);
  r_crypto_key_unref (pub);
}
RTEST_END;

RTEST (rcryptopem, rsa_privkey_writer_roundtrip, RTEST_FAST)
{
  /* Build a 1024-bit RSA private key, write it as PEM, parse it back,
   * and assert every field round-trips. The writer should produce an
   * "RSA PRIVATE KEY" block carrying the raw RSAPrivateKey SEQUENCE. */
  rmpint n, e, d, got;
  RCryptoKey * orig, * decoded;

  r_mpint_init_str (&n,
      "0x00aa18aba43b50deef38598faf87d2ab634e4571c130a9bca7b878267414faab8b47"
      "1bd8965f5c9fc3818485eaf529c26246f3055064a8de19c8c338be5496cbaeb059dc0b"
      "358143b44a35449eb264113121a455bd7fde3fac919e94b56fb9bb4f651cdb23ead439"
      "d6cd523eb08191e75b35fd13a7419b3090f24787bd4f4e1967", NULL, 16);
  r_mpint_init_str (&e, "65537", NULL, 10);
  r_mpint_init_str (&d,
      "0x1628e4a39ebea86c8df0cd11572691017cfefb14ea1c12e1dedc7856032dad0f9612"
      "00a38684f0a36dca30102e2464989d19a805933794c7d329ebc890089d3c4c6f602766"
      "e5d62add74e82e490bbf92f6a482153853031be2844a700557b97673e727cd1316d3e6"
      "fa7fc991d4227366ec552cbe90d367ef2e2e79fe66d26311", NULL, 16);
  r_mpint_init (&got);

  r_assert_cmpptr ((orig = r_rsa_priv_key_new (&n, &e, &d)), !=, NULL);
  r_assert_cmpptr ((decoded = roundtrip_priv_pem (orig, R_PEM_TYPE_RSA_PRIVATE_KEY)),
      !=, NULL);

  r_assert_cmpuint (r_crypto_key_get_algo (decoded), ==, R_CRYPTO_ALGO_RSA);
  r_assert_cmpuint (r_crypto_key_get_type (decoded), ==, R_CRYPTO_PRIVATE_KEY);
  r_assert (r_rsa_pub_key_get_n (decoded, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &n), ==, 0);
  r_assert (r_rsa_pub_key_get_e (decoded, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &e), ==, 0);
  r_assert (r_rsa_priv_key_get_d (decoded, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &d), ==, 0);

  r_crypto_key_unref (orig);
  r_crypto_key_unref (decoded);
  r_mpint_clear (&n);
  r_mpint_clear (&e);
  r_mpint_clear (&d);
  r_mpint_clear (&got);
}
RTEST_END;

RTEST (rcryptopem, dsa_privkey_writer_roundtrip, RTEST_FAST)
{
  /* The writer should produce a "DSA PRIVATE KEY" block carrying the
   * raw DSAPrivateKey SEQUENCE { ver, p, q, g, y, x }. */
  rmpint p, q, g, y, x, got;
  RCryptoKey * orig, * decoded;

  r_mpint_init_str (&p,
      "0x8df2a494492276aa3d25759bb06869cbeac0d83afb8d0cf7"
      "cbb8324f0d7882e5d0762fc5b7210eafc2e9adac32ab7aac"
      "49693dfbf83724c2ec0736ee31c80291", NULL, 16);
  r_mpint_init_str (&q, "0xc773218c737ec8ee993b4f2ded30f48edace915f", NULL, 16);
  r_mpint_init_str (&g,
      "0x626d027839ea0a13413163a55b4cb500299d5522956cefcb"
      "3bff10f399ce2c2e71cb9de5fa24babf58e5b79521925c9c"
      "c42e9f6f464b088cc572af53e6d78802", NULL, 16);
  r_mpint_init_str (&y,
      "0x19131871d75b1612a819f29d78d1b0d7346f7aa77bb62a85"
      "9bfd6c5675da9d212d3a36ef1672ef660b8c7c255cc0ec74"
      "858fba33f44c06699630a76b030ee333", NULL, 16);
  r_mpint_init_str (&x, "0x2070b3223dba372fde1c0ffc7b2e3b498b260614", NULL, 16);
  r_mpint_init (&got);

  r_assert_cmpptr ((orig = r_dsa_priv_key_new (&p, &q, &g, &y, &x)), !=, NULL);
  r_assert_cmpptr ((decoded = roundtrip_priv_pem (orig, R_PEM_TYPE_DSA_PRIVATE_KEY)),
      !=, NULL);

  r_assert_cmpuint (r_crypto_key_get_algo (decoded), ==, R_CRYPTO_ALGO_DSA);
  r_assert_cmpuint (r_crypto_key_get_type (decoded), ==, R_CRYPTO_PRIVATE_KEY);
  r_assert (r_dsa_pub_key_get_p (decoded, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &p), ==, 0);
  r_assert (r_dsa_pub_key_get_y (decoded, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &y), ==, 0);
  r_assert (r_dsa_priv_key_get_x (decoded, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &x), ==, 0);

  r_crypto_key_unref (orig);
  r_crypto_key_unref (decoded);
  r_mpint_clear (&p);
  r_mpint_clear (&q);
  r_mpint_clear (&g);
  r_mpint_clear (&y);
  r_mpint_clear (&x);
  r_mpint_clear (&got);
}
RTEST_END;

RTEST (rcryptopem, dh_privkey_writer_roundtrip, RTEST_FAST)
{
  /* DH lacks a dedicated "DH PRIVATE KEY" label; the writer wraps the
   * key in PKCS#8 PrivateKeyInfo and emits a generic "PRIVATE KEY"
   * block instead. The existing r_crypto_key_from_asn1_private_key
   * dispatcher handles the wrap on the read side. */
  rmpint p, g, x, y, got;
  RCryptoKey * orig, * decoded;

  /* The smallest group that OpenSSL takes is enough — the writer/reader path
   * is what's under test, not the math. */
  r_mpint_init_str (&p,
      "0xfeba4b77e0e12d8aefa16ec115f5744a81f3ef8981b168dc356783e055028775"
      "5184ba27e7973bf1e2f44751e6b0c6be79a9501fca217d35d723cedc3620972f", NULL, 16);
  r_mpint_init_str (&g, "0x02", NULL, 16);
  r_mpint_init_str (&x, "0x0a0b0c0d0e0f10", NULL, 16);
  r_mpint_init (&y);
  r_assert (r_mpint_expmod (&y, &g, &x, &p));
  r_mpint_init (&got);

  r_assert_cmpptr ((orig = r_dh_priv_key_new (&p, &g, &y, &x)), !=, NULL);
  r_assert_cmpptr ((decoded = roundtrip_priv_pem (orig, R_PEM_TYPE_PRIVATE_KEY)),
      !=, NULL);

  r_assert_cmpuint (r_crypto_key_get_algo (decoded), ==, R_CRYPTO_ALGO_DH);
  r_assert_cmpuint (r_crypto_key_get_type (decoded), ==, R_CRYPTO_PRIVATE_KEY);
  r_assert (r_dh_pub_key_get_p (decoded, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &p), ==, 0);
  r_assert (r_dh_pub_key_get_g (decoded, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &g), ==, 0);
  r_assert (r_dh_priv_key_get_x (decoded, &got));
  r_assert_cmpint (r_mpint_cmp (&got, &x), ==, 0);

  r_crypto_key_unref (orig);
  r_crypto_key_unref (decoded);
  r_mpint_clear (&p);
  r_mpint_clear (&g);
  r_mpint_clear (&x);
  r_mpint_clear (&y);
  r_mpint_clear (&got);
}
RTEST_END;

RTEST (rcryptopem, privkey_writer_rejects_pub_only, RTEST_FAST)
{
  /* The writer is for private keys; handing it a pub-only key must fail
   * cleanly rather than emit a bogus PEM. */
  rmpint n, e;
  RCryptoKey * pub;
  rchar pem[512];

  r_mpint_init_str (&n, "0xC0FFEF", NULL, 16);
  r_mpint_init_str (&e, "65537", NULL, 10);
  r_assert_cmpptr ((pub = r_rsa_pub_key_new (&n, &e)), !=, NULL);

  r_assert_cmpptr (r_pem_write_private_key_dup (pub, 64, NULL), ==, NULL);
  r_assert (!r_pem_write_private_key (pub, pem, sizeof (pem), 64, NULL));

  r_crypto_key_unref (pub);
  r_mpint_clear (&n);
  r_mpint_clear (&e);
}
RTEST_END;

/* Public keys that end right after the algorithm. */
static const rchar * const r_test_pub_key_cut_short[] = {
  "-----BEGIN PUBLIC KEY-----\nMIAwgAYJKoZIhvcNAQEB\n-----END PUBLIC KEY-----\n", /* RSA */
  "-----BEGIN PUBLIC KEY-----\nMBUwEwYHKoZIzj0CAQYIKoZIzj0DAQc=\n-----END PUBLIC KEY-----\n", /* EC */
  "-----BEGIN PUBLIC KEY-----\nMIAwgAYJKoZIhvcNAQMB\n-----END PUBLIC KEY-----\n", /* DH */
  "-----BEGIN PUBLIC KEY-----\nMIAwgAYHKoZIzjgEAQ==\n-----END PUBLIC KEY-----\n", /* DSA */
};

RTEST_LOOP (rcryptopem, public_key_cut_short, RTEST_FAST, 0, R_N_ELEMENTS (r_test_pub_key_cut_short))
{
  r_assert_cmpptr (r_pem_parse_key_from_data (r_test_pub_key_cut_short[__i], -1, NULL, 0), ==, NULL);
}
RTEST_END;

static const struct { const rchar * pem, * other; } r_test_pem_whole_keys[] = {
  { pem_rsa_privkey, pem_rsa_pubkey }, { pem_rsa_pubkey, pem_rsa_privkey },
  { pem_rsa_pss_sha256, pem_rsa_pss_sha256_pub }, { pem_rsa_pss_sha256_pub, pem_rsa_pss_sha256 },
  { pem_dsa_pkcs8, pem_dsa_pkcs8_pub }, { pem_dsa_pkcs8_pub, pem_dsa_pkcs8 },
  { pem_dh_pkcs8, pem_dh_pkcs8_pub }, { pem_dh_pkcs8_pub, pem_dh_pkcs8 },
  { pem_dh_x942, pem_dh_x942_pub }, { pem_dh_x942_pub, pem_dh_x942 },
  { pem_ec_p256_pkcs8, pem_ec_p256_spki }, { pem_ec_p256_spki, pem_ec_p256_pkcs8 },
  { pem_ec_p256, pem_ec_p256 }, { pem_ec_p256_no_public, pem_ec_p256 },
  { pem_ed25519_pkcs8, pem_ed25519_spki }, { pem_ed25519_spki, pem_ed25519_pkcs8 },
  { pem_ed448_pkcs8, pem_ed448_spki }, { pem_ed448_spki, pem_ed448_pkcs8 },
};

/* Where the identifiers are in DER, also of the one element that an OCTET STRING or a BIT STRING
 * may have in it. */
static rsize
r_test_pem_find_identifiers (const ruint8 * der, rsize size, rsize * pos, rsize max)
{
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT, up;
  RAsn1DecoderStatus st;
  rsize n = 0;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, der, size)), !=, NULL);
  for (st = r_asn1_bin_decoder_next (dec, &tlv); st == R_ASN1_DECODER_OK;) {
    r_assert_cmpuint (n, <, max);
    pos[n++] = (rsize)(tlv.start - der);
    up = tlv;
    if (r_asn1_bin_decoder_into (dec, &tlv) != R_ASN1_DECODER_OK)
      st = r_asn1_bin_decoder_next (dec, &tlv);
    else if (R_ASN1_BIN_TLV_ID_PC (&up) == R_ASN1_ID_PRIMITIVE && tlv.value + tlv.len != up.value + up.len)
      st = r_asn1_bin_decoder_out (dec, &tlv);
    while (st == R_ASN1_DECODER_EOC)
      st = r_asn1_bin_decoder_out (dec, &tlv);
  }
  r_assert_cmpint (st, ==, R_ASN1_DECODER_EOS);
  r_asn1_bin_decoder_unref (dec);

  return n;
}

/* The key of DER, in a PEM block of the type that @pem has. */
static RCryptoKey *
r_test_pem_key_of_der (const rchar * pem, const ruint8 * der, rsize size, const rchar * pass)
{
  const rchar * end = r_strstr (pem, "-----END");
  rchar * base64, * str;
  RCryptoKey * key;

  r_assert_cmpptr (end, !=, NULL);
  r_assert_cmpptr ((base64 = r_base64_encode_dup (der, size, NULL)), !=, NULL);
  r_assert_cmpptr ((str = r_strprintf ("%.*s\n%s\n%s", (int)(r_strchr (pem, '\n') - pem), pem, base64, end)), !=, NULL);
  key = r_pem_parse_key_from_data (str, -1, pass, pass != NULL ? r_strlen (pass) : 0);
  r_free (base64);
  r_free (str);
  return key;
}

/* How many of its elements are of no use to rlib: the NULL that is the parameters of an algorithm
 * without any, and the public key in an ECPrivateKey. */
static const struct { const rchar * pem, * passphrase; rsize skipped; } r_test_pem_identifiers[] = {
  { pem_rsa_privkey, NULL, 0 },
  { pem_rsa_pubkey, NULL, 1 },
  { pem_rsa_pss_sha256, NULL, 0 },
  { pem_rsa_pss_sha256_pub, NULL, 0 },
  { pem_dsa_privkey, NULL, 0 },
  { pem_dsa_pkcs8, NULL, 0 },
  { pem_dsa_pkcs8_pub, NULL, 0 },
  { pem_dh_pkcs8, NULL, 0 },
  { pem_dh_pkcs8_pub, NULL, 0 },
  { pem_dh_x942, NULL, 0 },
  { pem_dh_x942_pub, NULL, 0 },
  { pem_ec_p256_pkcs8, NULL, 2 },
  { pem_ec_p256_spki, NULL, 0 },
  { pem_ec_p256_no_public, NULL, 0 },
  { pem_ed25519_pkcs8, NULL, 0 },
  { pem_ed25519_spki, NULL, 0 },
  { pem_ed448_pkcs8, NULL, 0 },
  { pem_ed448_spki, NULL, 0 },
  { pem_pkcs8_aes128_sha1, "test123", 0 },
  { pem_pkcs8_aes256_sha256, "test123", 1 },
};

/* An element of another class, or a constructed one that has to be primitive, is another one. */
RTEST_LOOP (rcryptopem, key_identifiers, RTEST_FAST, 0, R_N_ELEMENTS (r_test_pem_identifiers))
{
  static const ruint8 bits[] = { R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_APPLICATION, R_ASN1_ID_CONTEXT };
  const rchar * pem = r_test_pem_identifiers[__i].pem, * pass = r_test_pem_identifiers[__i].passphrase;
  RPemParser * parser;
  RPemBlock * block;
  RCryptoKey * key;
  ruint8 * der;
  rsize pos[32], size, n, i, j, loads, skipped = 0;

  r_assert_cmpptr ((parser = r_pem_parser_new (pem, -1)), !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), !=, NULL);
  r_assert_cmpptr ((der = r_pem_block_decode_base64 (block, &size)), !=, NULL);
  r_pem_block_unref (block);
  r_pem_parser_unref (parser);

  r_assert_cmpptr ((key = r_test_pem_key_of_der (pem, der, size, pass)), !=, NULL);
  r_crypto_key_unref (key);
  n = r_test_pem_find_identifiers (der, size, pos, R_N_ELEMENTS (pos));
  for (i = 0; i < n; i++) {
    for (j = loads = 0; j < R_N_ELEMENTS (bits); j++) {
      der[pos[i]] ^= bits[j];
      if ((key = r_test_pem_key_of_der (pem, der, size, pass)) != NULL) {
        r_crypto_key_unref (key);
        loads++;
      }
      der[pos[i]] ^= bits[j];
    }
    r_assert (loads == 0 || loads == R_N_ELEMENTS (bits));
    if (loads > 0)
      skipped++;
  }
  r_assert_cmpuint (skipped, ==, r_test_pem_identifiers[__i].skipped);
  r_free (der);
}
RTEST_END;

static const rchar * const r_test_pem_eddsa[] = {
  pem_ed25519_pkcs8, pem_ed25519_spki, pem_ed448_pkcs8, pem_ed448_spki,
};

/* The algorithm is of an OID alone (RFC 8410 section 3). */
RTEST_LOOP (rcryptopem, eddsa_parameters, RTEST_FAST, 0, R_N_ELEMENTS (r_test_pem_eddsa))
{
  /* nothing, a NULL, a SEQUENCE, and an element that is cut short */
  static const struct { ruint8 bytes[2]; rsize size; rboolean loads; } cases[] = {
    { { 0 }, 0, TRUE }, { { 0x05, 0x00 }, 2, FALSE }, { { 0x30, 0x00 }, 2, FALSE }, { { 0x05 }, 1, FALSE },
  };
  const rchar * pem = r_test_pem_eddsa[__i];
  RPemParser * parser;
  RPemBlock * block;
  RCryptoKey * key;
  ruint8 * der, with[128];
  rsize pos[32], size, algo, end, i;

  r_assert_cmpptr ((parser = r_pem_parser_new (pem, -1)), !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), !=, NULL);
  r_assert_cmpptr ((der = r_pem_block_decode_base64 (block, &size)), !=, NULL);
  r_pem_block_unref (block);
  r_pem_parser_unref (parser);

  r_assert_cmpuint (r_test_pem_find_identifiers (der, size, pos, R_N_ELEMENTS (pos)), >, 3);
  algo = der[pos[1]] == R_ASN1_ID_INTEGER ? pos[2] : pos[1];
  r_assert_cmphex (der[algo], ==, R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE);
  end = algo + 2 + der[algo + 1];
  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    r_assert_cmpuint (size + cases[i].size, <=, sizeof (with));
    r_memcpy (with, der, end);
    r_memcpy (with + end, cases[i].bytes, cases[i].size);
    r_memcpy (with + end + cases[i].size, der + end, size - end);
    with[1] = (ruint8) (with[1] + cases[i].size);
    with[algo + 1] = (ruint8) (with[algo + 1] + cases[i].size);
    key = r_test_pem_key_of_der (pem, with, size + cases[i].size, NULL);
    r_assert_cmpint (key != NULL, ==, cases[i].loads);
    if (key != NULL)
      r_crypto_key_unref (key);
  }
  r_free (der);
}
RTEST_END;

/* Which versions from 0 to 2 a private key can have, as bits */
static const struct { const rchar * pem; ruint versions; } r_test_pem_versions[] = {
  { pem_rsa_privkey, 0x3 }, { pem_dsa_privkey, 0x1 }, { pem_ec_p256_no_public, 0x2 },
  { pem_rsa_pss_sha256, 0x3 }, { pem_dsa_pkcs8, 0x3 }, { pem_dh_pkcs8, 0x3 }, { pem_dh_x942, 0x3 },
  { pem_ec_p256_pkcs8, 0x3 }, { pem_ed25519_pkcs8, 0x3 }, { pem_ed448_pkcs8, 0x3 },
};

RTEST_LOOP (rcryptopem, private_key_versions, RTEST_FAST, 0, R_N_ELEMENTS (r_test_pem_versions))
{
  static const ruint8 versions[] = { 0, 1, 2, 0xff /* -1 */ };
  const rchar * pem = r_test_pem_versions[__i].pem;
  RPemParser * parser;
  RPemBlock * block;
  RCryptoKey * key;
  ruint8 * der;
  rsize pos[32], size, i;

  r_assert_cmpptr ((parser = r_pem_parser_new (pem, -1)), !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), !=, NULL);
  r_assert_cmpptr ((der = r_pem_block_decode_base64 (block, &size)), !=, NULL);
  r_pem_block_unref (block);
  r_pem_parser_unref (parser);

  r_assert_cmpuint (r_test_pem_find_identifiers (der, size, pos, R_N_ELEMENTS (pos)), >, 1);
  r_assert_cmphex (der[pos[1]], ==, R_ASN1_ID_INTEGER);
  for (i = 0; i < R_N_ELEMENTS (versions); i++) {
    der[pos[1] + 2] = versions[i];
    key = r_test_pem_key_of_der (pem, der, size, NULL);
    r_assert_cmpint (key != NULL, ==, versions[i] < 8 && (r_test_pem_versions[__i].versions & (1u << versions[i])) != 0);
    if (key != NULL)
      r_crypto_key_unref (key);
  }
  r_free (der);
}
RTEST_END;

/* The keys of a SEQUENCE OF them are read one after the other, also past one that rlib has no use for. */
static const rchar * const r_test_pem_info_keys[] = {
  pem_rsa_pubkey, pem_rsa_pss_sha256, pem_rsa_pss_sha256_pub, pem_dsa_pkcs8, pem_dsa_pkcs8_pub,
  pem_dh_pkcs8, pem_dh_pkcs8_pub, pem_dh_x942, pem_dh_x942_pub, pem_ec_p256_pkcs8, pem_ec_p256_spki,
  pem_ed25519_pkcs8, pem_ed25519_spki, pem_ed448_pkcs8, pem_ed448_spki,
};

RTEST_LOOP (rcryptopem, keys_in_a_sequence, RTEST_FAST, 0, R_N_ELEMENTS (r_test_pem_info_keys))
{
  static const RAsn1EncodingRules rules[] = { R_ASN1_DER, R_ASN1_BER };
  RCryptoKey * (* from_asn1) (RAsn1BinDecoder *, RAsn1BinTLV *);
  RPemParser * parser;
  RPemBlock * block;
  RAsn1BinEncoder * enc;
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  RCryptoKey * key;
  ruint8 * der, * seq;
  rsize pos[32], size, seqsize, i, j, known;

  r_assert_cmpptr ((parser = r_pem_parser_new (r_test_pem_info_keys[__i], -1)), !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), !=, NULL);
  r_assert_cmpptr ((der = r_pem_block_decode_base64 (block, &size)), !=, NULL);
  from_asn1 = r_pem_block_get_type (block) == R_PEM_TYPE_PUBLIC_KEY ?
    r_crypto_key_from_asn1_public_key : r_crypto_key_from_asn1_private_key;
  r_pem_block_unref (block);
  r_pem_parser_unref (parser);

  for (known = 0; known < 2; known++) {
    r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
    r_assert_cmpint (r_asn1_bin_encoder_begin_constructed (enc,
          R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE, 0), ==, R_ASN1_ENCODER_OK);
    /* the first one has another algorithm, and then not */
    r_assert_cmpuint (r_test_pem_find_identifiers (der, size, pos, R_N_ELEMENTS (pos)), >, 3);
    i = der[pos[2]] == R_ASN1_ID_OBJECT_IDENTIFIER ? pos[2] : pos[3];
    r_assert_cmphex (der[i], ==, R_ASN1_ID_OBJECT_IDENTIFIER);
    der[i + 2] ^= known ? 0 : 0x01;
    r_assert_cmpint (r_asn1_bin_encoder_add_raw (enc, der[0], der + pos[1], size - pos[1]), ==, R_ASN1_ENCODER_OK);
    der[i + 2] ^= known ? 0 : 0x01;
    r_assert_cmpint (r_asn1_bin_encoder_add_raw (enc, der[0], der + pos[1], size - pos[1]), ==, R_ASN1_ENCODER_OK);
    r_assert_cmpint (r_asn1_bin_encoder_add_integer_i32 (enc, 42), ==, R_ASN1_ENCODER_OK);
    r_assert_cmpint (r_asn1_bin_encoder_end_constructed (enc), ==, R_ASN1_ENCODER_OK);
    r_assert_cmpptr ((seq = r_asn1_bin_encoder_get_data (enc, &seqsize)), !=, NULL);
    r_asn1_bin_encoder_unref (enc);

    for (i = 0; i < R_N_ELEMENTS (rules); i++) {
      r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (rules[i], seq, seqsize)), !=, NULL);
      r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
      r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
      for (j = 0; j < 2; j++) {
        key = from_asn1 (dec, &tlv);
        r_assert_cmpint (key != NULL, ==, known || j > 0);
        if (key != NULL)
          r_crypto_key_unref (key);
      }
      r_assert_cmphex (*tlv.start, ==, R_ASN1_ID_INTEGER);
      r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_EOC);
      r_asn1_bin_decoder_unref (dec);
    }
    r_free (seq);
  }
  r_free (der);
}
RTEST_END;

/* What follows the salt and the iterations of PBKDF2, and whether they are of an indefinite length */
static const struct { const rchar * hex; rboolean indefinite, loads; } r_test_pem_pbkdf2_params[] = {
  { "", FALSE, TRUE },
  /* keyLength, a prf, and both */
  { "020110", FALSE, TRUE },
  { "300c06082a864886f70d02070500", FALSE, TRUE },
  { "020110300c06082a864886f70d02070500", FALSE, TRUE },
  { "0000", TRUE, TRUE },
  { "0201100000", TRUE, TRUE },
  { "300c06082a864886f70d020705000000", TRUE, TRUE },
  /* a NULL in place of them, and after them */
  { "0500", FALSE, FALSE },
  { "0201100500", FALSE, FALSE },
  { "300c06082a864886f70d020705000500", FALSE, FALSE },
  { "05000000", TRUE, FALSE },
  { "300c06082a864886f70d0207050005000000", TRUE, FALSE },
  /* keyLength twice, and after the prf */
  { "020110020110", FALSE, FALSE },
  { "300c06082a864886f70d02070500020110", FALSE, FALSE },
  /* an element that is cut short */
  { "057f", FALSE, FALSE },
  { "020110057f", FALSE, FALSE },
};

RTEST_LOOP (rcryptopem, pkcs8_pbkdf2_params, RTEST_FAST, 0, R_N_ELEMENTS (r_test_pem_pbkdf2_params))
{
  static const rsize end = 56;  /* of the iterations */
  RPemParser * parser;
  RPemBlock * block;
  RCryptoKey * key;
  ruint8 * der, * params, * all;
  rsize size, add = 0;

  r_assert_cmpptr ((parser = r_pem_parser_new (pem_pkcs8_aes128_sha1, -1)), !=, NULL);
  r_assert_cmpptr ((block = r_pem_parser_next_block (parser)), !=, NULL);
  r_assert_cmpptr ((der = r_pem_block_decode_base64 (block, &size)), !=, NULL);
  params = r_str_hex_mem (r_test_pem_pbkdf2_params[__i].hex, &add);

  r_assert_cmpptr ((all = r_malloc (size + add)), !=, NULL);
  r_memcpy (all, der, end);
  if (add > 0)
    r_memcpy (all + end, params, add);
  r_memcpy (all + end + add, der + end, size - end);

  /* EncryptedPrivateKeyInfo, AlgorithmIdentifier, PBES2-params, keyDerivationFunc, PBKDF2-params */
  r_assert_cmphex (all[1], ==, 0x82);
  size += add;
  all[2] = (ruint8) ((size - 4) >> 8);
  all[3] = (ruint8) ((size - 4) & 0xff);
  all[5] = (ruint8) (all[5] + add);
  all[18] = (ruint8) (all[18] + add);
  all[20] = (ruint8) (all[20] + add);
  all[33] = r_test_pem_pbkdf2_params[__i].indefinite ? 0x80 : (ruint8) (all[33] + add);

  key = r_test_pem_key_of_der (pem_pkcs8_aes128_sha1, all, size, "test123");
  r_assert_cmpint (key != NULL, ==, r_test_pem_pbkdf2_params[__i].loads);
  if (key != NULL)
    r_crypto_key_unref (key);

  r_free (all);
  r_free (params);
  r_free (der);
  r_pem_block_unref (block);
  r_pem_parser_unref (parser);
}
RTEST_END;

static rchar *
r_test_pem_write_key_dup (const RCryptoKey * key)
{
  return r_crypto_key_has_private_key (key) ?
    r_pem_write_private_key_dup (key, 64, NULL) : r_pem_write_public_key_dup (key, 64, NULL);
}

/* The two are of the same key pair. */
static void
r_test_pem_assert_keys_work (const RCryptoKey * key, const RCryptoKey * other, RPrng * prng)
{
  static const ruint8 hash[32] = { 0x5a, 0x01, 0x02, 0x03 };
  const RCryptoKey * priv = r_crypto_key_has_private_key (key) ? key : other;
  const RCryptoKey * pub = priv == key ? other : key;
  RMsgDigestType md = R_MSG_DIGEST_TYPE_SHA256;
  ruint8 out[512];
  rsize size = sizeof (out);

  switch (r_crypto_key_get_algo (key)) {
    case R_CRYPTO_ALGO_DH:
      r_assert_cmpint (r_dh_compute_shared (priv, pub, out, &size), ==, R_CRYPTO_OK);
      return;
    case R_CRYPTO_ALGO_ED25519:
    case R_CRYPTO_ALGO_ED448:
      md = R_MSG_DIGEST_TYPE_NONE;
      break;
    default:
      break;
  }
  r_assert_cmpint (r_crypto_key_sign (priv, prng, md, hash, sizeof (hash), out, &size), ==, R_CRYPTO_OK);
  r_assert_cmpint (r_crypto_key_verify (pub, md, hash, sizeof (hash), out, size), ==, R_CRYPTO_OK);
}

/* What is read is the whole key, or there is none. */
RTEST_LOOP (rcryptopem, read_key_out_of_memory, RTEST_SLOW, 0,
    R_N_ELEMENTS (r_test_pem_whole_keys) * R_N_ELEMENTS (r_test_oom_maxes))
{
  const rsize idx = __i / R_N_ELEMENTS (r_test_oom_maxes);
  RCryptoKey * key, * other;
  RPrng * prng;
  rchar * expected, * pem;
  ruint n = 0, failed;

  r_assert_cmpptr ((prng = r_prng_new_crypto ()), !=, NULL);
  r_assert_cmpptr ((other = r_pem_parse_key_from_data (r_test_pem_whole_keys[idx].other, -1, NULL, 0)), !=, NULL);
  r_assert_cmpptr ((key = r_pem_parse_key_from_data (r_test_pem_whole_keys[idx].pem, -1, NULL, 0)), !=, NULL);
  r_assert_cmpptr ((expected = r_test_pem_write_key_dup (key)), !=, NULL);
  r_crypto_key_unref (key);

  r_test_oom_install ();
  r_test_oom_max = r_test_oom_maxes[__i % R_N_ELEMENTS (r_test_oom_maxes)];
  do {
    r_test_oom_arm (n);
    key = r_pem_parse_key_from_data (r_test_pem_whole_keys[idx].pem, -1, NULL, 0);
    failed = r_test_oom_disarm ();
    if (failed == 0)
      r_assert_cmpptr (key, !=, NULL);
    if (key != NULL) {
      r_assert_cmpptr ((pem = r_test_pem_write_key_dup (key)), !=, NULL);
      r_assert_cmpstr (pem, ==, expected);
      r_free (pem);
      r_test_pem_assert_keys_work (key, other, prng);
      r_crypto_key_unref (key);
    }
    n += 1 + n / 16;
  } while (failed > 0);
  r_test_oom_uninstall ();
  r_free (expected);
  r_crypto_key_unref (other);
  r_prng_unref (prng);
}
RTEST_END;

RTEST_LOOP (rcryptopem, write_key_out_of_memory, RTEST_FAST, 0,
    R_N_ELEMENTS (r_test_pem_public_sides) * R_N_ELEMENTS (r_test_oom_maxes))
{
  const rsize idx = __i / R_N_ELEMENTS (r_test_oom_maxes);
  RCryptoKey * key;
  rchar * priv, * pub, * pem;
  ruint n = 0, failed;

  r_assert_cmpptr ((key = r_pem_parse_key_from_data (r_test_pem_public_sides[idx].priv, -1, NULL, 0)), !=, NULL);
  r_assert_cmpptr ((priv = r_pem_write_private_key_dup (key, 64, NULL)), !=, NULL);
  r_assert_cmpptr ((pub = r_pem_write_public_key_dup (key, 64, NULL)), !=, NULL);

  r_test_oom_install ();
  r_test_oom_max = r_test_oom_maxes[__i % R_N_ELEMENTS (r_test_oom_maxes)];
  do {
    r_test_oom_arm (n);
    pem = r_pem_write_private_key_dup (key, 64, NULL);
    failed = r_test_oom_disarm ();
    if (failed == 0)
      r_assert_cmpptr (pem, !=, NULL);
    if (pem != NULL) {
      r_assert_cmpstr (pem, ==, priv);
      r_free (pem);
    }

    r_test_oom_arm (n);
    pem = r_pem_write_public_key_dup (key, 64, NULL);
    failed += r_test_oom_disarm ();
    if (failed == 0)
      r_assert_cmpptr (pem, !=, NULL);
    if (pem != NULL) {
      r_assert_cmpstr (pem, ==, pub);
      r_free (pem);
    }
    n += 1 + n / 16;
  } while (failed > 0);
  r_test_oom_uninstall ();

  r_free (priv);
  r_free (pub);
  r_crypto_key_unref (key);
}
RTEST_END;
