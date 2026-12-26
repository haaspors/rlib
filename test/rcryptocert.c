#include <rlib/rcrypto.h>

#include "oomhook.h"
#include "rtlstestcerts.h"

#define cert_of(pem)  r_pem_parse_cert_from_data (pem, -1)

RTEST (rcryptocert, self_signed_x509v3, RTEST_FAST)
{
  static const ruint8 x509v3[] = {
    0x30, 0x82, 0x02, 0x3e, 0x30, 0x82, 0x01, 0xa7, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x11,
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05, 0x05, 0x00, 0x30,
    0x43, 0x31, 0x13, 0x30, 0x11, 0x06, 0x0a, 0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01,
    0x19, 0x16, 0x03, 0x63, 0x6f, 0x6d, 0x31, 0x17, 0x30, 0x15, 0x06, 0x0a, 0x09, 0x92, 0x26, 0x89,
    0x93, 0xf2, 0x2c, 0x64, 0x01, 0x19, 0x16, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x31,
    0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x0a, 0x45, 0x78, 0x61, 0x6d, 0x70, 0x6c,
    0x65, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x30, 0x34, 0x30, 0x34, 0x33, 0x30, 0x31, 0x34,
    0x32, 0x35, 0x33, 0x34, 0x5a, 0x17, 0x0d, 0x30, 0x35, 0x30, 0x34, 0x33, 0x30, 0x31, 0x34, 0x32,
    0x35, 0x33, 0x34, 0x5a, 0x30, 0x43, 0x31, 0x13, 0x30, 0x11, 0x06, 0x0a, 0x09, 0x92, 0x26, 0x89,
    0x93, 0xf2, 0x2c, 0x64, 0x01, 0x19, 0x16, 0x03, 0x63, 0x6f, 0x6d, 0x31, 0x17, 0x30, 0x15, 0x06,
    0x0a, 0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x19, 0x16, 0x07, 0x65, 0x78, 0x61,
    0x6d, 0x70, 0x6c, 0x65, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x0a, 0x45,
    0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x20, 0x43, 0x41, 0x30, 0x81, 0x9f, 0x30, 0x0d, 0x06, 0x09,
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x81, 0x8d, 0x00, 0x30,
    0x81, 0x89, 0x02, 0x81, 0x81, 0x00, 0xc2, 0xd7, 0x97, 0x6d, 0x28, 0x70, 0xaa, 0x5b, 0xcf, 0x23,
    0x2e, 0x80, 0x70, 0x39, 0xee, 0xdb, 0x6f, 0xd5, 0x2d, 0xd5, 0x6a, 0x4f, 0x7a, 0x34, 0x2d, 0xf9,
    0x22, 0x72, 0x47, 0x70, 0x1d, 0xef, 0x80, 0xe9, 0xca, 0x30, 0x8c, 0x00, 0xc4, 0x9a, 0x6e, 0x5b,
    0x45, 0xb4, 0x6e, 0xa5, 0xe6, 0x6c, 0x94, 0x0d, 0xfa, 0x91, 0xe9, 0x40, 0xfc, 0x25, 0x9d, 0xc7,
    0xb7, 0x68, 0x19, 0x56, 0x8f, 0x11, 0x70, 0x6a, 0xd7, 0xf1, 0xc9, 0x11, 0x4f, 0x3a, 0x7e, 0x3f,
    0x99, 0x8d, 0x6e, 0x76, 0xa5, 0x74, 0x5f, 0x5e, 0xa4, 0x55, 0x53, 0xe5, 0xc7, 0x68, 0x36, 0x53,
    0xc7, 0x1d, 0x3b, 0x12, 0xa6, 0x85, 0xfe, 0xbd, 0x6e, 0xa1, 0xca, 0xdf, 0x35, 0x50, 0xac, 0x08,
    0xd7, 0xb9, 0xb4, 0x7e, 0x5c, 0xfe, 0xe2, 0xa3, 0x2c, 0xd1, 0x23, 0x84, 0xaa, 0x98, 0xc0, 0x9b,
    0x66, 0x18, 0x9a, 0x68, 0x47, 0xe9, 0x02, 0x03, 0x01, 0x00, 0x01, 0xa3, 0x42, 0x30, 0x40, 0x30,
    0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0x08, 0x68, 0xaf, 0x85, 0x33, 0xc8,
    0x39, 0x4a, 0x7a, 0xf8, 0x82, 0x93, 0x8e, 0x70, 0x6a, 0x4a, 0x20, 0x84, 0x2c, 0x32, 0x30, 0x0e,
    0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x01, 0x06, 0x30, 0x0f,
    0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30,
    0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05, 0x05, 0x00, 0x03, 0x81,
    0x81, 0x00, 0x6c, 0xf8, 0x02, 0x74, 0xa6, 0x61, 0xe2, 0x64, 0x04, 0xa6, 0x54, 0x0c, 0x6c, 0x72,
    0x13, 0xad, 0x3c, 0x47, 0xfb, 0xf6, 0x65, 0x13, 0xa9, 0x85, 0x90, 0x33, 0xea, 0x76, 0xa3, 0x26,
    0xd9, 0xfc, 0xd1, 0x0e, 0x15, 0x5f, 0x28, 0xb7, 0xef, 0x93, 0xbf, 0x3c, 0xf3, 0xe2, 0x3e, 0x7c,
    0xb9, 0x52, 0xfc, 0x16, 0x6e, 0x29, 0xaa, 0xe1, 0xf4, 0x7a, 0x6f, 0xd5, 0x7f, 0xef, 0xb3, 0x95,
    0xca, 0xf3, 0x66, 0x88, 0x83, 0x4e, 0xa1, 0x35, 0x45, 0x84, 0xcb, 0xbc, 0x9b, 0xb8, 0xc8, 0xad,
    0xc5, 0x5e, 0x46, 0xd9, 0x0b, 0x0e, 0x8d, 0x80, 0xe1, 0x33, 0x2b, 0xdc, 0xbe, 0x2b, 0x92, 0x7e,
    0x4a, 0x43, 0xa9, 0x6a, 0xef, 0x8a, 0x63, 0x61, 0xb3, 0x6e, 0x47, 0x38, 0xbe, 0xe8, 0x0d, 0xa3,
    0x67, 0x5d, 0xf3, 0xfa, 0x91, 0x81, 0x3c, 0x92, 0xbb, 0xc5, 0x5f, 0x25, 0x25, 0xeb, 0x7c, 0xe7,
    0xd8, 0xa1
  };
  RCryptoCert * cert;
  RCryptoKey * pk;
  RMsgDigestType signalgo;
  rsize size;

  r_assert_cmpptr ((cert = r_crypto_x509_cert_new (x509v3, sizeof (x509v3))), !=, NULL);
  r_assert_cmpuint (r_crypto_cert_get_type (cert), ==, R_CRYPTO_CERT_X509);
  r_assert_cmpstr (r_crypto_cert_get_strtype (cert), ==, "X.509");
  r_assert_cmpptr (r_crypto_cert_get_signature (cert, &signalgo, &size), !=, NULL);
  r_assert_cmpuint (size, ==, 1024);
  r_assert_cmpuint (signalgo, ==, R_MSG_DIGEST_TYPE_SHA1);
  r_assert_cmpuint (r_crypto_x509_cert_version (cert), ==, R_X509_VERSION_V3);
  r_assert_cmpuint (r_crypto_x509_cert_serial_number (cert), ==, 17);
  r_assert_cmpstr (r_crypto_x509_cert_issuer (cert),   ==, "CN=Example CA,DC=example,DC=com");
  r_assert_cmpstr (r_crypto_x509_cert_subject (cert),  ==, "CN=Example CA,DC=example,DC=com");
  r_assert_cmpuint (r_crypto_cert_get_valid_from (cert),  ==, r_time_create_unix_time (2004, 4, 30, 14, 25, 34));
  r_assert_cmpuint (r_crypto_cert_get_valid_to (cert),    ==, r_time_create_unix_time (2005, 4, 30, 14, 25, 34));

  r_assert_cmpptr ((pk = r_crypto_cert_get_public_key (cert)), !=, NULL);
  r_assert_cmpuint (r_crypto_key_get_type (pk), ==, R_CRYPTO_PUBLIC_KEY);
  r_assert_cmpuint (r_crypto_key_get_algo (pk), ==, R_CRYPTO_ALGO_RSA);
  r_assert_cmpuint (r_crypto_key_get_bitsize (pk), ==, 1024);
  r_crypto_key_unref (pk);

  /* BIT STRING bytes 0x03 0x02 0x01 0x06: unused=1, content=0x06.
   * Per RFC 5280 / X.690 that's bits 5 and 6 (counted from the MSB)
   * = keyCertSign | cRLSign, the usual CA-cert combination. */
  r_assert_cmphex (r_crypto_x509_cert_key_usage (cert), ==,
      R_X509_KEY_USAGE_KEY_CERT_SIGN | R_X509_KEY_USAGE_CRL_SIGN);
  r_assert_cmphex (r_crypto_x509_cert_ext_key_usage (cert), ==,
      R_X509_EXT_KEY_USAGE_NONE);
  r_assert_cmpptr (r_crypto_x509_cert_issuer_unique_id (cert, NULL), ==, NULL);
  r_assert_cmpptr (r_crypto_x509_cert_subject_unique_id (cert, NULL), ==, NULL);
  r_assert_cmpptr (r_crypto_x509_cert_subject_key_id (cert, &size), !=, NULL);
  r_assert_cmpuint (size, ==, 20);

  r_assert (r_crypto_x509_cert_is_ca (cert));
  r_assert (r_crypto_x509_cert_is_self_issued (cert));
  r_assert (r_crypto_x509_cert_is_self_signed (cert));

  /* This is just for fun. Basically SubjectKeyIdentifier is what RFC5280 discribes;
   *  (1) The keyIdentifier is composed of the 160-bit SHA-1 hash of the
   *       value of the BIT STRING subjectPublicKey (excluding the tag,
   *       length, and number of unused bits).
   */
  {
    RMsgDigest * md = r_sha1_new ();
    ruint8 sha1[20];

    r_assert (r_msg_digest_update (md, x509v3 + 223, 140));
    r_assert (r_msg_digest_get_data (md, sha1, sizeof (sha1), &size));
    r_assert_cmpmem (r_crypto_x509_cert_subject_key_id (cert, NULL), ==, sha1, size);

    r_msg_digest_free (md);
  }

  r_assert_cmpuint (r_crypto_x509_cert_verify_signature (cert, cert), ==, R_CRYPTO_OK);

  r_crypto_cert_unref (cert);
}
RTEST_END;

RTEST (rcryptocert, valid_x509v3, RTEST_FAST)
{
  static const ruint8 x509v3[] = {
    0x30, 0x82, 0x03, 0x79, 0x30, 0x82, 0x02, 0x61, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01,
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x30,
    0x40, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x1f,
    0x30, 0x1d, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x13, 0x16, 0x54, 0x65, 0x73, 0x74, 0x20, 0x43, 0x65,
    0x72, 0x74, 0x69, 0x66, 0x69, 0x63, 0x61, 0x74, 0x65, 0x73, 0x20, 0x32, 0x30, 0x31, 0x31, 0x31,
    0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x07, 0x47, 0x6f, 0x6f, 0x64, 0x20, 0x43,
    0x41, 0x30, 0x1e, 0x17, 0x0d, 0x31, 0x30, 0x30, 0x31, 0x30, 0x31, 0x30, 0x38, 0x33, 0x30, 0x30,
    0x30, 0x5a, 0x17, 0x0d, 0x33, 0x30, 0x31, 0x32, 0x33, 0x31, 0x30, 0x38, 0x33, 0x30, 0x30, 0x30,
    0x5a, 0x30, 0x53, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53,
    0x31, 0x1f, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x13, 0x16, 0x54, 0x65, 0x73, 0x74, 0x20,
    0x43, 0x65, 0x72, 0x74, 0x69, 0x66, 0x69, 0x63, 0x61, 0x74, 0x65, 0x73, 0x20, 0x32, 0x30, 0x31,
    0x31, 0x31, 0x23, 0x30, 0x21, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x1a, 0x56, 0x61, 0x6c, 0x69,
    0x64, 0x20, 0x45, 0x45, 0x20, 0x43, 0x65, 0x72, 0x74, 0x69, 0x66, 0x69, 0x63, 0x61, 0x74, 0x65,
    0x20, 0x54, 0x65, 0x73, 0x74, 0x31, 0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86,
    0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00, 0x30, 0x82,
    0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xd9, 0xdc, 0x77, 0x18, 0x10, 0x10, 0x18, 0x60, 0x41,
    0xfb, 0xe7, 0x78, 0x10, 0x0f, 0xf8, 0x84, 0x77, 0x70, 0xef, 0x2d, 0x6e, 0x55, 0x3b, 0x11, 0xa6,
    0x99, 0x52, 0x3f, 0x6d, 0xf4, 0xbd, 0xa1, 0x97, 0xfa, 0x36, 0x1e, 0x6e, 0x44, 0x42, 0x11, 0xc8,
    0x53, 0xfe, 0x75, 0x86, 0x9b, 0x5e, 0x37, 0x12, 0x88, 0xa2, 0x7d, 0xd9, 0x71, 0x08, 0xd4, 0x49,
    0x35, 0x71, 0xce, 0x46, 0xcf, 0x5b, 0xd0, 0x59, 0x8e, 0x65, 0x1f, 0xeb, 0x42, 0x3d, 0xca, 0x0e,
    0xdc, 0x4c, 0x90, 0xd8, 0x54, 0x69, 0xcf, 0x5e, 0x38, 0xb2, 0x20, 0x60, 0xdd, 0x83, 0x51, 0x2e,
    0xdf, 0xdb, 0xd5, 0x5b, 0x38, 0x91, 0x5a, 0x2d, 0xcf, 0x9a, 0x33, 0xb4, 0x6f, 0x96, 0x90, 0xe5,
    0x76, 0x14, 0x62, 0x43, 0x69, 0x84, 0x10, 0xcf, 0x54, 0x41, 0xf9, 0x35, 0xea, 0x9e, 0xd4, 0x5a,
    0x97, 0x9d, 0x5e, 0x10, 0x59, 0xbd, 0xe0, 0xe4, 0xc3, 0x59, 0x89, 0xd7, 0xde, 0xf2, 0x79, 0xb0,
    0x87, 0x6b, 0x02, 0xc0, 0x59, 0xa1, 0x2a, 0x00, 0x82, 0x15, 0x6f, 0x6b, 0x11, 0x11, 0x00, 0x53,
    0x34, 0x74, 0x3d, 0xf4, 0xe1, 0xcc, 0x56, 0x62, 0xa2, 0xe4, 0x65, 0xe8, 0x23, 0xb1, 0x83, 0x1d,
    0x58, 0x53, 0x08, 0xb2, 0x33, 0x2d, 0x96, 0xbe, 0xe5, 0x7d, 0x33, 0x9e, 0x10, 0x5a, 0x27, 0x73,
    0x53, 0xdd, 0x5d, 0x98, 0xe2, 0x4b, 0x11, 0x53, 0x58, 0x91, 0x8f, 0xea, 0x72, 0x11, 0xec, 0xbb,
    0x94, 0xf2, 0x0d, 0x0f, 0x50, 0xad, 0xf2, 0x16, 0xb5, 0x1a, 0x00, 0x24, 0x31, 0xe5, 0x15, 0xbd,
    0x17, 0x06, 0x90, 0xaa, 0x24, 0xb1, 0xac, 0xdd, 0x0c, 0x52, 0x1e, 0xf0, 0x8b, 0x6a, 0xab, 0xb8,
    0xf7, 0xed, 0xdf, 0x63, 0xb4, 0xce, 0x94, 0x68, 0xbf, 0x5e, 0x96, 0xd0, 0x44, 0x96, 0xf1, 0xf8,
    0xf4, 0x7a, 0x3a, 0x0a, 0x79, 0x15, 0x53, 0x02, 0x03, 0x01, 0x00, 0x01, 0xa3, 0x6b, 0x30, 0x69,
    0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x58, 0x01, 0x84,
    0x24, 0x1b, 0xbc, 0x2b, 0x52, 0x94, 0x4a, 0x3d, 0xa5, 0x10, 0x72, 0x14, 0x51, 0xf5, 0xaf, 0x3a,
    0xc9, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xa8, 0x3c, 0x09, 0x9d,
    0x67, 0xf6, 0xd8, 0x47, 0xba, 0xa2, 0xd0, 0xfc, 0x18, 0x72, 0x56, 0x88, 0x40, 0x6d, 0x95, 0x95,
    0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x04, 0xf0,
    0x30, 0x17, 0x06, 0x03, 0x55, 0x1d, 0x20, 0x04, 0x10, 0x30, 0x0e, 0x30, 0x0c, 0x06, 0x0a, 0x60,
    0x86, 0x48, 0x01, 0x65, 0x03, 0x02, 0x01, 0x30, 0x01, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48,
    0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x03, 0x82, 0x01, 0x01, 0x00, 0x1e, 0x5a, 0xd9,
    0x0f, 0xaf, 0x62, 0xa5, 0xb9, 0x52, 0xbc, 0xbc, 0xec, 0x0c, 0x61, 0x88, 0x13, 0x01, 0xaa, 0x0a,
    0x0f, 0x0d, 0x47, 0xa3, 0x9e, 0xa9, 0xb2, 0x17, 0x1b, 0xf8, 0xa3, 0xd9, 0x2c, 0xd2, 0x8d, 0x38,
    0xbe, 0x3b, 0xb2, 0xcf, 0xd4, 0x31, 0x88, 0xcf, 0xce, 0x69, 0xf4, 0x8e, 0xc7, 0xb9, 0x70, 0x05,
    0x51, 0xc0, 0x06, 0x87, 0xc6, 0x95, 0xb4, 0xf6, 0x6a, 0xfa, 0x31, 0x9e, 0x2d, 0xc4, 0x17, 0xb3,
    0xed, 0xe5, 0x7a, 0x19, 0x61, 0x18, 0x6e, 0x8c, 0xd1, 0xe4, 0x0e, 0xda, 0x9b, 0x6d, 0x6c, 0x8d,
    0x06, 0x90, 0xee, 0x2c, 0xd1, 0x79, 0x58, 0xd8, 0x84, 0xcd, 0x9b, 0x41, 0xd3, 0x18, 0xe2, 0xfe,
    0x91, 0xc6, 0x5f, 0x00, 0x27, 0x14, 0x65, 0x7b, 0x12, 0xfa, 0x2f, 0xbd, 0xa8, 0xbf, 0x34, 0x8e,
    0x2d, 0xcf, 0x17, 0x4c, 0x58, 0x5b, 0x30, 0x0f, 0x2e, 0x69, 0x66, 0x45, 0x26, 0x26, 0x21, 0x98,
    0xd3, 0xf3, 0x90, 0xae, 0x29, 0x87, 0x5a, 0x4e, 0xc6, 0xbd, 0xe8, 0x28, 0x7e, 0x0f, 0xa0, 0x94,
    0xe6, 0xff, 0x5c, 0xb5, 0x5c, 0x4f, 0xdd, 0x8a, 0x61, 0x59, 0x0e, 0x05, 0xd2, 0xff, 0xc5, 0x69,
    0xc0, 0xd3, 0x89, 0x4a, 0xd1, 0xc2, 0xe5, 0xc8, 0xf4, 0xc8, 0x08, 0xc3, 0xfd, 0x2a, 0x23, 0x4f,
    0x84, 0x00, 0x5c, 0x2c, 0x44, 0x2d, 0x83, 0x8a, 0xc2, 0x3d, 0x22, 0xc7, 0x3c, 0x60, 0xf2, 0x8a,
    0x78, 0xe3, 0x1b, 0x46, 0x65, 0xda, 0x99, 0x8f, 0xf8, 0x63, 0xc1, 0xd4, 0x7a, 0xa0, 0x70, 0xa6,
    0x7a, 0xa7, 0x10, 0x9b, 0x9d, 0xac, 0x7f, 0xbe, 0x14, 0xf0, 0x44, 0x23, 0x87, 0x58, 0xac, 0x10,
    0x15, 0xe8, 0xf3, 0xa0, 0xbf, 0x1e, 0x25, 0xcb, 0x36, 0xab, 0x02, 0x69, 0x5a, 0xae, 0xff, 0xc0,
    0x6e, 0xb0, 0x43, 0x9e, 0x08, 0x9e, 0x19, 0x3c, 0xa7, 0x30, 0x6e, 0x8d, 0xc2
  };
  RCryptoCert * cert;
  RCryptoKey * pk;
  RMsgDigestType signalgo;
  rsize size;


  r_assert_cmpptr ((cert = r_crypto_x509_cert_new (x509v3, sizeof (x509v3))), !=, NULL);
  r_assert_cmpuint (r_crypto_cert_get_type (cert), ==, R_CRYPTO_CERT_X509);
  r_assert_cmpstr (r_crypto_cert_get_strtype (cert), ==, "X.509");
  r_assert_cmpptr (r_crypto_cert_get_signature (cert, &signalgo, &size), !=, NULL);
  r_assert_cmpuint (size, ==, 2048);
  r_assert_cmpuint (signalgo, ==, R_MSG_DIGEST_TYPE_SHA256);
  r_assert_cmpuint (r_crypto_x509_cert_version (cert), ==, R_X509_VERSION_V3);
  r_assert_cmpuint (r_crypto_x509_cert_serial_number (cert), ==, 1);
  r_assert_cmpstr (r_crypto_x509_cert_issuer (cert),   ==, "CN=Good CA,O=Test Certificates 2011,C=US");
  r_assert_cmpstr (r_crypto_x509_cert_subject (cert),  ==, "CN=Valid EE Certificate Test1,O=Test Certificates 2011,C=US");
  r_assert_cmpuint (r_crypto_cert_get_valid_from (cert),  ==, r_time_create_unix_time (2010,  1,  1, 8, 30, 0));
  r_assert_cmpuint (r_crypto_cert_get_valid_to (cert),    ==, r_time_create_unix_time (2030, 12, 31, 8, 30, 0));

  r_assert_cmpptr ((pk = r_crypto_cert_get_public_key (cert)), !=, NULL);
  r_assert_cmpuint (r_crypto_key_get_type (pk), ==, R_CRYPTO_PUBLIC_KEY);
  r_assert_cmpuint (r_crypto_key_get_algo (pk), ==, R_CRYPTO_ALGO_RSA);
  r_assert_cmpuint (r_crypto_key_get_bitsize (pk), ==, 2048);
  r_crypto_key_unref (pk);

  r_assert_cmphex (r_crypto_x509_cert_key_usage (cert), ==,
      R_X509_KEY_USAGE_DIGITAL_SIGNATURE | R_X509_KEY_USAGE_NON_REPUDIATION |
      R_X509_KEY_USAGE_KEY_ENCIPHERMENT  | R_X509_KEY_USAGE_DATA_ENCIPHERMENT);
  r_assert_cmpptr (r_crypto_x509_cert_issuer_unique_id (cert, NULL), ==, NULL);
  r_assert_cmpptr (r_crypto_x509_cert_subject_unique_id (cert, NULL), ==, NULL);
  r_assert_cmpptr (r_crypto_x509_cert_subject_key_id (cert, &size), !=, NULL);
  r_assert_cmpuint (size, ==, 20);
  r_assert_cmpptr (r_crypto_x509_cert_authority_key_id (cert, &size), !=, NULL);
  r_assert_cmpuint (size, ==, 20);
  r_assert (r_crypto_x509_cert_has_policy (cert, "2.16.840.1.101.3.2.1.48.1")); /* nistTestPolicy1 */

  r_assert (!r_crypto_x509_cert_is_ca (cert));
  r_assert (!r_crypto_x509_cert_is_self_issued (cert));
  r_assert (!r_crypto_x509_cert_is_self_signed (cert));

  r_assert_cmpuint (r_crypto_x509_cert_verify_signature (cert, cert), ==, R_CRYPTO_VERIFY_FAILED);

  r_crypto_cert_unref (cert);
}
RTEST_END;


RTEST (rcryptocert, openssl_gen_x509_rsa_1024, RTEST_FAST)
{
  static const ruint8 x509v3[] = {
    0x30, 0x82, 0x02, 0xAA, 0x30, 0x82, 0x02, 0x13, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x09, 0x00,
    0x83, 0x72, 0x37, 0xD9, 0xEF, 0x01, 0xD1, 0x2F, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86,
    0xF7, 0x0D, 0x01, 0x01, 0x05, 0x05, 0x00, 0x30, 0x43, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55,
    0x04, 0x06, 0x13, 0x02, 0x4E, 0x4F, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x08, 0x13,
    0x0A, 0x53, 0x6F, 0x6D, 0x65, 0x2D, 0x53, 0x74, 0x61, 0x74, 0x65, 0x31, 0x10, 0x30, 0x0E, 0x06,
    0x03, 0x55, 0x04, 0x0A, 0x13, 0x07, 0x38, 0x32, 0x20, 0x62, 0x69, 0x74, 0x73, 0x31, 0x0D, 0x30,
    0x0B, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x04, 0x69, 0x65, 0x65, 0x69, 0x30, 0x1E, 0x17, 0x0D,
    0x31, 0x36, 0x31, 0x30, 0x30, 0x35, 0x31, 0x38, 0x30, 0x35, 0x34, 0x36, 0x5A, 0x17, 0x0D, 0x31,
    0x36, 0x31, 0x31, 0x30, 0x34, 0x31, 0x38, 0x30, 0x35, 0x34, 0x36, 0x5A, 0x30, 0x43, 0x31, 0x0B,
    0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x4E, 0x4F, 0x31, 0x13, 0x30, 0x11, 0x06,
    0x03, 0x55, 0x04, 0x08, 0x13, 0x0A, 0x53, 0x6F, 0x6D, 0x65, 0x2D, 0x53, 0x74, 0x61, 0x74, 0x65,
    0x31, 0x10, 0x30, 0x0E, 0x06, 0x03, 0x55, 0x04, 0x0A, 0x13, 0x07, 0x38, 0x32, 0x20, 0x62, 0x69,
    0x74, 0x73, 0x31, 0x0D, 0x30, 0x0B, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x04, 0x69, 0x65, 0x65,
    0x69, 0x30, 0x81, 0x9F, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01,
    0x01, 0x05, 0x00, 0x03, 0x81, 0x8D, 0x00, 0x30, 0x81, 0x89, 0x02, 0x81, 0x81, 0x00, 0xA0, 0xA7,
    0xEC, 0x29, 0x00, 0x9D, 0xF3, 0x06, 0x84, 0x95, 0xAB, 0xD3, 0xE5, 0x01, 0x59, 0x66, 0x48, 0x84,
    0x18, 0x11, 0x63, 0xB6, 0x49, 0x2C, 0xFD, 0x08, 0x8E, 0x9C, 0xC5, 0xB4, 0x13, 0x7E, 0x53, 0x1B,
    0x07, 0xA0, 0xD9, 0xC6, 0x9F, 0x54, 0x04, 0x64, 0x0E, 0x0C, 0x78, 0x0F, 0x1A, 0xC3, 0xDD, 0x50,
    0xEA, 0xF9, 0xB9, 0xD1, 0x6B, 0xF0, 0xC9, 0xB1, 0x31, 0xC3, 0x3C, 0x6B, 0x54, 0x5E, 0x37, 0x65,
    0xAE, 0x3E, 0xF5, 0xC3, 0x14, 0xFD, 0x9C, 0xFA, 0xAC, 0x5D, 0x4B, 0x02, 0xB5, 0xC7, 0xFC, 0x97,
    0xC3, 0xD9, 0x49, 0xE7, 0xE3, 0x95, 0x52, 0x60, 0x38, 0x0B, 0x92, 0x1B, 0x81, 0xEF, 0x5A, 0x1B,
    0xF8, 0x0E, 0x63, 0x10, 0xB1, 0x30, 0x6C, 0xC6, 0x07, 0x47, 0xEF, 0xFF, 0x30, 0x51, 0xD1, 0xFF,
    0xB2, 0x66, 0x5D, 0xC0, 0x1C, 0x62, 0x65, 0x9B, 0x7A, 0xBC, 0x64, 0x32, 0xF3, 0xD1, 0x02, 0x03,
    0x01, 0x00, 0x01, 0xA3, 0x81, 0xA5, 0x30, 0x81, 0xA2, 0x30, 0x1D, 0x06, 0x03, 0x55, 0x1D, 0x0E,
    0x04, 0x16, 0x04, 0x14, 0x9E, 0x5C, 0xA0, 0xDA, 0xD7, 0x3B, 0x42, 0x80, 0x3A, 0xEA, 0xC1, 0x79,
    0x0C, 0x5A, 0x6C, 0x8F, 0xC8, 0xAC, 0x60, 0x0C, 0x30, 0x73, 0x06, 0x03, 0x55, 0x1D, 0x23, 0x04,
    0x6C, 0x30, 0x6A, 0x80, 0x14, 0x9E, 0x5C, 0xA0, 0xDA, 0xD7, 0x3B, 0x42, 0x80, 0x3A, 0xEA, 0xC1,
    0x79, 0x0C, 0x5A, 0x6C, 0x8F, 0xC8, 0xAC, 0x60, 0x0C, 0xA1, 0x47, 0xA4, 0x45, 0x30, 0x43, 0x31,
    0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x4E, 0x4F, 0x31, 0x13, 0x30, 0x11,
    0x06, 0x03, 0x55, 0x04, 0x08, 0x13, 0x0A, 0x53, 0x6F, 0x6D, 0x65, 0x2D, 0x53, 0x74, 0x61, 0x74,
    0x65, 0x31, 0x10, 0x30, 0x0E, 0x06, 0x03, 0x55, 0x04, 0x0A, 0x13, 0x07, 0x38, 0x32, 0x20, 0x62,
    0x69, 0x74, 0x73, 0x31, 0x0D, 0x30, 0x0B, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x04, 0x69, 0x65,
    0x65, 0x69, 0x82, 0x09, 0x00, 0x83, 0x72, 0x37, 0xD9, 0xEF, 0x01, 0xD1, 0x2F, 0x30, 0x0C, 0x06,
    0x03, 0x55, 0x1D, 0x13, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xFF, 0x30, 0x0D, 0x06, 0x09, 0x2A,
    0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05, 0x05, 0x00, 0x03, 0x81, 0x81, 0x00, 0x92, 0x6A,
    0xE8, 0xF8, 0xF7, 0x07, 0xF8, 0x4E, 0x5B, 0x1C, 0x09, 0x0C, 0x65, 0x4E, 0xAB, 0x0F, 0x41, 0x47,
    0x20, 0x0C, 0xF1, 0x33, 0x22, 0xCF, 0x74, 0x8F, 0xD4, 0x4A, 0x2E, 0xBC, 0x2E, 0xB9, 0x09, 0x03,
    0x1E, 0xE1, 0x68, 0x40, 0x42, 0x78, 0xB1, 0xE0, 0xD2, 0x3A, 0xEF, 0x25, 0xD3, 0x66, 0xC1, 0xCF,
    0x71, 0x98, 0xFD, 0xAC, 0x28, 0x20, 0xC2, 0x2D, 0x20, 0x78, 0x9E, 0xD6, 0xE6, 0x1F, 0xD0, 0x70,
    0x84, 0x74, 0x4C, 0x94, 0x4F, 0xF5, 0xEA, 0x10, 0xC9, 0x12, 0x2C, 0xEB, 0x89, 0x69, 0x5C, 0x45,
    0x48, 0xF6, 0x09, 0x90, 0xE4, 0x81, 0xDA, 0xF6, 0x28, 0x65, 0x15, 0xA9, 0x94, 0x4E, 0x4E, 0xD2,
    0xB7, 0x43, 0x80, 0xBB, 0xFF, 0x3D, 0x6D, 0x37, 0x3A, 0xFA, 0xE5, 0xA3, 0x7B, 0x45, 0x60, 0x31,
    0x6F, 0x1F, 0x40, 0xF2, 0x7F, 0xB6, 0xB5, 0x32, 0x84, 0x5E, 0x37, 0x66, 0x6A, 0xD9
  };
  RCryptoCert * cert;
  RCryptoKey * pk;
  RMsgDigestType signalgo;
  rsize size;

  r_assert_cmpptr ((cert = r_crypto_x509_cert_new (x509v3, sizeof (x509v3))), !=, NULL);
  r_assert_cmpuint (r_crypto_cert_get_type (cert), ==, R_CRYPTO_CERT_X509);
  r_assert_cmpstr (r_crypto_cert_get_strtype (cert), ==, "X.509");
  r_assert_cmpptr (r_crypto_cert_get_signature (cert, &signalgo, &size), !=, NULL);
  r_assert_cmpuint (size, ==, 1024);
  r_assert_cmpuint (signalgo, ==, R_MSG_DIGEST_TYPE_SHA1);
  r_assert_cmpuint (r_crypto_x509_cert_version (cert), ==, R_X509_VERSION_V3);
  r_assert_cmpuint (r_crypto_x509_cert_serial_number (cert), ==, RUINT64_CONSTANT (9471694375470879023));
  r_assert_cmpstr (r_crypto_x509_cert_issuer (cert),   ==, "CN=ieei,O=82 bits,ST=Some-State,C=NO");
  r_assert_cmpstr (r_crypto_x509_cert_subject (cert),  ==, "CN=ieei,O=82 bits,ST=Some-State,C=NO");
  r_assert_cmpuint (r_crypto_cert_get_valid_from (cert),  ==, r_time_create_unix_time (2016, 10, 5, 18, 5, 46));
  r_assert_cmpuint (r_crypto_cert_get_valid_to (cert),    ==, r_time_create_unix_time (2016, 11, 4, 18, 5, 46));

  r_assert_cmpptr ((pk = r_crypto_cert_get_public_key (cert)), !=, NULL);
  r_assert_cmpuint (r_crypto_key_get_type (pk), ==, R_CRYPTO_PUBLIC_KEY);
  r_assert_cmpuint (r_crypto_key_get_algo (pk), ==, R_CRYPTO_ALGO_RSA);
  r_assert_cmpuint (r_crypto_key_get_bitsize (pk), ==, 1024);
  r_crypto_key_unref (pk);

  r_assert (r_crypto_x509_cert_is_ca (cert));
  r_assert (r_crypto_x509_cert_is_self_issued (cert));
  r_assert (r_crypto_x509_cert_is_self_signed (cert));

  r_assert_cmpuint (r_crypto_x509_cert_verify_signature (cert, cert), ==, R_CRYPTO_OK);

  r_crypto_cert_unref (cert);
}
RTEST_END;

RTEST (rcryptocert, nodejs_pem_gen_x509_self_signed_rsa_2048_days_1, RTEST_FAST)
{
  static const rchar * x509_base64 =
    "MIICpDCCAYwCCQDz+4pqXkrUmjANBgkqhkiG9w0BAQsFADAUMRIwEAYDVQQDEwls"
    "b2NhbGhvc3QwHhcNMTYxMDA1MjEwMzU1WhcNMTYxMDA2MjEwMzU1WjAUMRIwEAYD"
    "VQQDEwlsb2NhbGhvc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDR"
    "TOEwF+M6sw5AKOTf8ID4douHxYmhhZ/b8y7WzoTUTOh76ZzEO3FKYBK7zDwV2TC1"
    "p1nazr8vHpR773UdST6dsVzU+6EGRrzOUVq88shcA9uMJ6xK2TzbbXogyBXvsKtR"
    "8x0TbCY8r74nT8OGjKTSgvTQtaPJZNw0BN8owUhbX3MHcBBwzbWWzbsj6GvOWLrS"
    "tT8pyw1DHMvz4OlEE2Q0h+BCk2ikgyedSRTfK05syVwkoVk2VinxNa/adIqW4jHX"
    "/bSlCemhWb/FCEsdnmKNhB5OF9KJnooOpXRPemRG+WdVYtKcV67GfTI5aGO//6yY"
    "GKfQzLmsufvyycky/w1fAgMBAAEwDQYJKoZIhvcNAQELBQADggEBACMVM7zZxdxn"
    "X+cWml5gErov30W4LoeGM4R3/kI6kXke+HI86f6tPqIjRualHlxGy//QZgS7bZZJ"
    "QTz8emBzY4ZyP6b3wSKdHdJ0u+DKQ5gv3bK8sGw7IN08xSRGx0snYWbSrWhTHZTJ"
    "H8z1fkHNDdAFcCsvWSF9S/WiTDyJw1v4Lcxr+2nZxpUOWEfSE6r7rDSIs93fGlG4"
    "XozSfCUV2AQAO9gcQYrwG7nh2b4uzfirF3Srh+3l3upw8MpNsZzeaEhb/wvZqwHY"
    "jZUavcNP8pWiVYmNaGnP9jL24wZpv+gExknNFMheiFiSwMFFLNY81TSFhFG0n4Zw"
    "pKbc1ltQGjw=";
  rsize size;
  ruint8 * x509v3;
  RCryptoCert * cert;
  RCryptoKey * pk;
  RMsgDigestType signalgo;

  r_assert_cmpptr ((x509v3 = r_base64_decode_dup (x509_base64, -1, &size)), !=, NULL);

  r_assert_cmpptr ((cert = r_crypto_x509_cert_new (x509v3, size)), !=, NULL);
  r_free (x509v3);

  r_assert_cmpuint (r_crypto_cert_get_type (cert), ==, R_CRYPTO_CERT_X509);
  r_assert_cmpstr (r_crypto_cert_get_strtype (cert), ==, "X.509");
  r_assert_cmpptr (r_crypto_cert_get_signature (cert, &signalgo, &size), !=, NULL);
  r_assert_cmpuint (size, ==, 2048);
  r_assert_cmpuint (signalgo, ==, R_MSG_DIGEST_TYPE_SHA256);
  r_assert_cmpuint (r_crypto_x509_cert_version (cert), ==, R_X509_VERSION_V1);
  r_assert_cmpuint (r_crypto_x509_cert_serial_number (cert), ==, RUINT64_CONSTANT (17580797759823991962));
  r_assert_cmpstr (r_crypto_x509_cert_issuer (cert),   ==, "CN=localhost");
  r_assert_cmpstr (r_crypto_x509_cert_subject (cert),  ==, "CN=localhost");
  r_assert_cmpuint (r_crypto_cert_get_valid_from (cert),  ==, r_time_create_unix_time (2016, 10, 5, 21, 3, 55));
  r_assert_cmpuint (r_crypto_cert_get_valid_to (cert),    ==, r_time_create_unix_time (2016, 10, 6, 21, 3, 55));

  r_assert_cmpptr ((pk = r_crypto_cert_get_public_key (cert)), !=, NULL);
  r_assert_cmpuint (r_crypto_key_get_type (pk), ==, R_CRYPTO_PUBLIC_KEY);
  r_assert_cmpuint (r_crypto_key_get_algo (pk), ==, R_CRYPTO_ALGO_RSA);
  r_assert_cmpuint (r_crypto_key_get_bitsize (pk), ==, 2048);
  r_crypto_key_unref (pk);

  r_assert (!r_crypto_x509_cert_is_ca (cert));
  r_assert (r_crypto_x509_cert_is_self_issued (cert));
  r_assert (r_crypto_x509_cert_is_self_signed (cert));

  r_assert_cmpuint (r_crypto_x509_cert_verify_signature (cert, cert), ==, R_CRYPTO_OK);

  r_crypto_cert_unref (cert);
}
RTEST_END;

RTEST (rcryptocert, chrome_ec_secp256r1_dtls, RTEST_FAST)
{
  static const ruint8 x509v3[] = {
    0x30, 0x82, 0x01, 0x16, 0x30, 0x81, 0xbd, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x09, 0x00, 0x94,
    0x84, 0xce, 0x95, 0xcd, 0x99, 0x57, 0x01, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d,
    0x04, 0x03, 0x02, 0x30, 0x11, 0x31, 0x0f, 0x30, 0x0d, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x06,
    0x57, 0x65, 0x62, 0x52, 0x54, 0x43, 0x30, 0x1e, 0x17, 0x0d, 0x31, 0x36, 0x31, 0x30, 0x31, 0x31,
    0x30, 0x37, 0x32, 0x38, 0x31, 0x31, 0x5a, 0x17, 0x0d, 0x31, 0x36, 0x31, 0x31, 0x31, 0x31, 0x30,
    0x37, 0x32, 0x38, 0x31, 0x31, 0x5a, 0x30, 0x11, 0x31, 0x0f, 0x30, 0x0d, 0x06, 0x03, 0x55, 0x04,
    0x03, 0x0c, 0x06, 0x57, 0x65, 0x62, 0x52, 0x54, 0x43, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    0x03, 0x42, 0x00, 0x04, 0xc6, 0x46, 0xf4, 0x5a, 0xd1, 0x8f, 0x65, 0x19, 0x82, 0x21, 0xc9, 0x7f,
    0x92, 0xed, 0xd7, 0x1c, 0x3b, 0x11, 0xca, 0x9d, 0xaf, 0x09, 0x21, 0x71, 0x8f, 0x0d, 0x13, 0xe8,
    0xc8, 0x7e, 0xfc, 0x53, 0xf2, 0x6d, 0x66, 0x80, 0xc7, 0x3f, 0x97, 0x67, 0x57, 0x6c, 0x49, 0x40,
    0x1a, 0x1f, 0x8f, 0x8a, 0x4a, 0xc7, 0x96, 0xc1, 0x8c, 0x5d, 0x9f, 0xed, 0xf4, 0x3d, 0xd9, 0xa3,
    0x77, 0x76, 0x44, 0xe2, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
    0x03, 0x48, 0x00, 0x30, 0x45, 0x02, 0x20, 0x6d, 0x4b, 0x86, 0x9a, 0x19, 0x5b, 0xea, 0xa2, 0x34,
    0x6f, 0xfc, 0xf1, 0xb5, 0x09, 0x30, 0x95, 0x5e, 0x02, 0x0d, 0x51, 0x3c, 0xb3, 0xb0, 0xce, 0xd3,
    0xc3, 0xed, 0x71, 0xc3, 0x55, 0x53, 0x44, 0x02, 0x21, 0x00, 0xdf, 0x9d, 0x78, 0x7e, 0xab, 0xbd,
    0x15, 0x37, 0x08, 0x75, 0x9e, 0xad, 0xbd, 0x18, 0x94, 0x14, 0xdc, 0x4c, 0x35, 0xff, 0x10, 0x5f,
    0xdf, 0x8d, 0x75, 0x00, 0x17, 0x12, 0x76, 0x82, 0x66, 0x34
  };

  RCryptoCert * cert;
  RCryptoKey * pk;
  RMsgDigestType signalgo;
  rsize size;

  r_assert_cmpptr ((cert = r_crypto_x509_cert_new (x509v3, sizeof (x509v3))), !=, NULL);
  r_assert_cmpuint (r_crypto_cert_get_type (cert), ==, R_CRYPTO_CERT_X509);
  r_assert_cmpstr (r_crypto_cert_get_strtype (cert), ==, "X.509");
  r_assert_cmpptr (r_crypto_cert_get_signature (cert, &signalgo, &size), !=, NULL);
  r_assert_cmpuint (size, ==, 568);
  r_assert_cmpuint (signalgo, ==, R_MSG_DIGEST_TYPE_SHA256);
  r_assert_cmpuint (r_crypto_x509_cert_version (cert), ==, R_X509_VERSION_V3);
  r_assert_cmpuint (r_crypto_x509_cert_serial_number (cert), ==, RUINT64_CONSTANT (10701905757333968641));
  r_assert_cmpstr (r_crypto_x509_cert_issuer (cert),   ==, "CN=WebRTC");
  r_assert_cmpstr (r_crypto_x509_cert_subject (cert),  ==, "CN=WebRTC");
  r_assert_cmpuint (r_crypto_cert_get_valid_from (cert),  ==, r_time_create_unix_time (2016, 10, 11,  7, 28, 11));
  r_assert_cmpuint (r_crypto_cert_get_valid_to (cert),    ==, r_time_create_unix_time (2016, 11, 11,  7, 28, 11));

  r_assert_cmpptr ((pk = r_crypto_cert_get_public_key (cert)), !=, NULL);
  r_assert_cmpuint (r_crypto_key_get_type (pk), ==, R_CRYPTO_PUBLIC_KEY);
  r_assert_cmpuint (r_crypto_key_get_algo (pk), ==, R_CRYPTO_ALGO_ECDSA);
  r_assert_cmpuint (r_crypto_key_get_bitsize (pk), ==, 256);
  r_assert_cmphex (r_ecc_key_get_curve (pk), ==, R_ECURVE_ID_SECP256R1);
  r_crypto_key_unref (pk);

  r_crypto_cert_unref (cert);
}
RTEST_END;

RTEST (rcryptocert, export_and_fingerprint, RTEST_FAST)
{
  static const rchar * x509_base64 =
    "MIIC8TCCAdmgAwIBAgIJALoi/+XOQDHjMA0GCSqGSIb3DQEBCwUAMA8xDTALBgNV"
    "BAMMBHJsaWIwHhcNMTYxMTE1MTMzNjI0WhcNMTcxMTE1MTMzNjI0WjAPMQ0wCwYD"
    "VQQDDARybGliMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwjolUmQU"
    "r9Q2FZ7O3qau+Z6+VvuJROvxzjt1aIQLLO/hF0Ya56BZCZD5aKyqQM//fTm97VTb"
    "CQYBaNg03D20XPDIWmr7EdHxYK+YI+jz7DrWqhM4jwSvvteXXXWD7bVdCq+RyveD"
    "NrgoGZqL5UCiWS1BWkB9nS/KQtgxrT3hWSOlG1xRh6hfeIy4H2CB3Qk/Q3PHjMcH"
    "7CKhCj+ctbqR3r2K3BLL3fgZKnfQdCPsZplN8Ey4hSOc/67NQK/yn/S0JgeHmjb8"
    "D5xbaDiOloOHJJg6dm1QU0UuEpiK2Uda0VR6TGu9Ci05h5U3HoV9CbyAGQhmFSem"
    "NreAELYv89sMgwIDAQABo1AwTjAdBgNVHQ4EFgQUXFVr3x4Bcglp/MP0ZFEk/Ntz"
    "wJYwHwYDVR0jBBgwFoAUXFVr3x4Bcglp/MP0ZFEk/NtzwJYwDAYDVR0TBAUwAwEB"
    "/zANBgkqhkiG9w0BAQsFAAOCAQEAL4ZKyDRXP3+Jr/GN+p6WbFW3tHuhxWxy8rMy"
    "W7OHX/sHASzJiaEmjtIlPx/7uFFowktEmXyybEmBvYp64UZ2mo2v+CCm+236wPTS"
    "gGfpcp9nP2RI0VFdJLHuqWapa5CQJZISRAO/tj7UqflOWBohm04EvmJe53JGEq+4"
    "Dk41kC+z3jVPGHG+jR3uYOw7JCmFT+bt4P5EDxGAKe9eoweLHBJ8vlJ7cUdHhBv1"
    "BUCMVR86kPZFzHKVQtWNXt26H/khgz7RA/qUSJA17Nk2h0h60b1AbkljkduWWIMZ"
    "5B2DUz4MEDUHjppHF9+A2q5ZN+25eOYbrkS5Dq50VPNrvd8dSQ==";
  rsize sizein, sizeout;
  ruint8 * x509v3in, * x509v3out;
  RCryptoCert * cert;
  RAsn1BinEncoder * enc;
  rchar * fingerprint;

  r_assert_cmpptr ((x509v3in = r_base64_decode_dup (x509_base64, -1, &sizein)), !=, NULL);
  r_assert_cmpptr ((cert = r_crypto_x509_cert_new (x509v3in, sizein)), !=, NULL);

  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
  r_assert_cmpint (r_crypto_cert_export (cert, enc), ==, R_CRYPTO_OK);

  r_assert_cmpptr ((x509v3out = r_asn1_bin_encoder_get_data (enc, &sizeout)), !=, NULL);
  r_asn1_bin_encoder_unref (enc);

  r_assert_cmpuint (sizein, ==, sizeout);
  r_assert_cmpmem (x509v3in, ==, x509v3out, sizeout);

  r_free (x509v3out);
  r_free (x509v3in);

  r_assert_cmpstr ((fingerprint = r_crypto_cert_fingerprint_str (cert, R_MSG_DIGEST_TYPE_SHA256, ":", 1)),
      ==, "74:ac:bd:23:74:28:88:33:67:89:4a:3e:05:12:24:55:c1:1c:71:c4:de:00:c7:47:d3:5d:98:51:36:a8:0a:b8");
  r_free (fingerprint);

  r_crypto_cert_unref (cert);
}
RTEST_END;

/* Self-signed RSA-1024 cert carrying a multi-valued SubjectAltName
 * (DNS x2, e-mail, URI, IPv4, IPv6), a three-purpose ExtendedKeyUsage
 * and a two-OID certificatePolicies. Generated with:
 *   openssl req -new -x509 -key k.pem -outform DER -config <cfg> with
 *   subjectAltName=DNS:a.example.com,DNS:b.example.com,email:foo@example.com,
 *     URI:https://example.com/p,IP:192.0.2.1,IP:2001:db8::1
 *   extendedKeyUsage=serverAuth,clientAuth,codeSigning
 *   certificatePolicies=1.2.3.4,1.2.3.5
 * The multi-valued EKU/policies also exercise the SEQUENCE OF iteration. */
RTEST (rcryptocert, x509_subject_alt_name, RTEST_FAST)
{
  static const ruint8 x509v3[] = {
    0x30, 0x82, 0x02, 0xbf, 0x30, 0x82, 0x02, 0x28, 0xa0, 0x03, 0x02, 0x01,
    0x02, 0x02, 0x01, 0x01, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
    0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x30, 0x3b, 0x31, 0x0b, 0x30,
    0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x12,
    0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x09, 0x72, 0x6c, 0x69,
    0x62, 0x20, 0x74, 0x65, 0x73, 0x74, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03,
    0x55, 0x04, 0x03, 0x0c, 0x0f, 0x73, 0x61, 0x6e, 0x2e, 0x65, 0x78, 0x61,
    0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x30, 0x1e, 0x17, 0x0d,
    0x32, 0x36, 0x30, 0x36, 0x30, 0x32, 0x31, 0x34, 0x31, 0x32, 0x34, 0x35,
    0x5a, 0x17, 0x0d, 0x33, 0x36, 0x30, 0x35, 0x33, 0x30, 0x31, 0x34, 0x31,
    0x32, 0x34, 0x35, 0x5a, 0x30, 0x3b, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03,
    0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x12, 0x30, 0x10, 0x06,
    0x03, 0x55, 0x04, 0x0a, 0x0c, 0x09, 0x72, 0x6c, 0x69, 0x62, 0x20, 0x74,
    0x65, 0x73, 0x74, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03,
    0x0c, 0x0f, 0x73, 0x61, 0x6e, 0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c,
    0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x30, 0x81, 0x9f, 0x30, 0x0d, 0x06, 0x09,
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03,
    0x81, 0x8d, 0x00, 0x30, 0x81, 0x89, 0x02, 0x81, 0x81, 0x00, 0xac, 0xe9,
    0x9c, 0xc0, 0x74, 0xa4, 0x25, 0x82, 0x74, 0xba, 0x24, 0x1b, 0x91, 0x4f,
    0x58, 0x67, 0xd3, 0x7e, 0x81, 0x4b, 0x25, 0xd2, 0x60, 0xf2, 0x48, 0x8d,
    0xfc, 0xd2, 0x50, 0xeb, 0x34, 0x77, 0x6a, 0x37, 0xcc, 0x3a, 0x04, 0x2a,
    0x3e, 0xce, 0x63, 0x70, 0x06, 0x24, 0x87, 0x66, 0x19, 0xfd, 0xd7, 0x99,
    0x51, 0x42, 0xf0, 0x33, 0x29, 0x4b, 0x66, 0xb9, 0xe3, 0x47, 0xb2, 0xb4,
    0x31, 0x48, 0xe1, 0xf0, 0xb2, 0xfe, 0xd9, 0x6b, 0xff, 0x3f, 0xfa, 0x7d,
    0x4e, 0x61, 0xea, 0xda, 0x57, 0x2f, 0x6f, 0xbc, 0xf3, 0xb1, 0x7a, 0xf9,
    0x58, 0xce, 0xe0, 0x9f, 0xd7, 0x33, 0x47, 0x84, 0x93, 0xb6, 0x39, 0xa7,
    0x40, 0x48, 0x91, 0x10, 0x01, 0x7d, 0x51, 0x74, 0xc1, 0x3d, 0x4e, 0x8a,
    0x38, 0x44, 0xb7, 0xa1, 0x0f, 0x80, 0xc2, 0x72, 0x33, 0x03, 0xb0, 0x64,
    0x2e, 0x8b, 0xd5, 0x8e, 0x19, 0xcd, 0x02, 0x03, 0x01, 0x00, 0x01, 0xa3,
    0x81, 0xd2, 0x30, 0x81, 0xcf, 0x30, 0x6c, 0x06, 0x03, 0x55, 0x1d, 0x11,
    0x04, 0x65, 0x30, 0x63, 0x82, 0x0d, 0x61, 0x2e, 0x65, 0x78, 0x61, 0x6d,
    0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x82, 0x0d, 0x62, 0x2e, 0x65,
    0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x81, 0x0f,
    0x66, 0x6f, 0x6f, 0x40, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e,
    0x63, 0x6f, 0x6d, 0x86, 0x15, 0x68, 0x74, 0x74, 0x70, 0x73, 0x3a, 0x2f,
    0x2f, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
    0x2f, 0x70, 0x87, 0x04, 0xc0, 0x00, 0x02, 0x01, 0x87, 0x10, 0x20, 0x01,
    0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x88, 0x03, 0x2a, 0x03, 0x04, 0x30, 0x27, 0x06, 0x03, 0x55,
    0x1d, 0x25, 0x04, 0x20, 0x30, 0x1e, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05,
    0x05, 0x07, 0x03, 0x01, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07,
    0x03, 0x02, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03,
    0x30, 0x17, 0x06, 0x03, 0x55, 0x1d, 0x20, 0x04, 0x10, 0x30, 0x0e, 0x30,
    0x05, 0x06, 0x03, 0x2a, 0x03, 0x04, 0x30, 0x05, 0x06, 0x03, 0x2a, 0x03,
    0x05, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14,
    0x62, 0x3a, 0x67, 0x35, 0xa1, 0xa2, 0x8c, 0x84, 0xf1, 0xd1, 0xab, 0x16,
    0xa2, 0xb3, 0x2e, 0x64, 0xb3, 0x92, 0xa9, 0x9b, 0x30, 0x0d, 0x06, 0x09,
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x03,
    0x81, 0x81, 0x00, 0x1a, 0x1e, 0xf1, 0x39, 0xca, 0x29, 0xb4, 0xf3, 0xa8,
    0xd3, 0x71, 0xb2, 0x5b, 0xff, 0x6f, 0x38, 0x35, 0xba, 0x50, 0x32, 0x86,
    0xf6, 0x13, 0xb0, 0x6c, 0x4e, 0xee, 0x47, 0x46, 0x45, 0xb3, 0xe9, 0x94,
    0x7a, 0xef, 0xe5, 0x5d, 0xe8, 0x91, 0xc0, 0x3a, 0xb1, 0x21, 0x64, 0xba,
    0x8e, 0xc3, 0x95, 0x24, 0xde, 0xab, 0xb1, 0xe3, 0x86, 0xc2, 0xe8, 0x6a,
    0xf8, 0x0c, 0x21, 0x94, 0x0a, 0xa8, 0xd0, 0x68, 0x21, 0xf0, 0x61, 0x88,
    0x5b, 0x89, 0x18, 0x09, 0x97, 0xa4, 0xcc, 0xe7, 0x94, 0x16, 0x65, 0xc3,
    0xaa, 0x47, 0x80, 0x86, 0xc9, 0x7e, 0xd3, 0xd5, 0x06, 0x1c, 0x9b, 0x4e,
    0xaa, 0x26, 0x84, 0x11, 0x1d, 0x77, 0xc3, 0x91, 0x83, 0x60, 0x74, 0x0b,
    0x81, 0xdc, 0x1c, 0x01, 0x6a, 0x1f, 0x9c, 0xf3, 0x1c, 0x1d, 0xec, 0x9a,
    0xaa, 0xc1, 0x4e, 0xca, 0x30, 0x92, 0x04, 0xf9, 0x8a, 0x7f, 0xa9,
  };
  RCryptoCert * cert;
  const RX509GeneralName * gn;
  const ruint8 * ip;
  rsize ipsize;

  r_assert_cmpptr ((cert = r_crypto_x509_cert_new (x509v3, sizeof (x509v3))), !=, NULL);

  r_assert_cmpuint (r_crypto_x509_cert_subject_alt_name_count (cert), ==, 7);
  r_assert_cmpptr ((gn = r_crypto_x509_cert_subject_alt_name (cert, 0)), !=, NULL);
  r_assert_cmpuint (r_x509_general_name_type (gn), ==, R_X509_GENERAL_NAME_DNS);
  r_assert_cmpstr (r_x509_general_name_as_string (gn), ==, "a.example.com");
  r_assert_cmpstr (r_x509_general_name_as_string (
        r_crypto_x509_cert_subject_alt_name (cert, 1)), ==, "b.example.com");
  r_assert_cmpptr ((gn = r_crypto_x509_cert_subject_alt_name (cert, 2)), !=, NULL);
  r_assert_cmpuint (r_x509_general_name_type (gn), ==, R_X509_GENERAL_NAME_RFC822);
  r_assert_cmpstr (r_x509_general_name_as_string (gn), ==, "foo@example.com");
  r_assert_cmpptr ((gn = r_crypto_x509_cert_subject_alt_name (cert, 3)), !=, NULL);
  r_assert_cmpuint (r_x509_general_name_type (gn), ==, R_X509_GENERAL_NAME_URI);
  r_assert_cmpstr (r_x509_general_name_as_string (gn), ==, "https://example.com/p");
  r_assert_cmpptr ((gn = r_crypto_x509_cert_subject_alt_name (cert, 4)), !=, NULL);
  r_assert_cmpuint (r_x509_general_name_type (gn), ==, R_X509_GENERAL_NAME_IP);
  r_assert_cmpptr ((ip = r_x509_general_name_as_ip (gn, &ipsize)), !=, NULL);
  r_assert_cmpuint (ipsize, ==, 4);
  r_assert_cmpmem (ip, ==, "\xc0\x00\x02\x01", 4);
  r_assert_cmpptr ((gn = r_crypto_x509_cert_subject_alt_name (cert, 5)), !=, NULL);
  r_assert_cmpuint (r_x509_general_name_type (gn), ==, R_X509_GENERAL_NAME_IP);
  r_assert_cmpptr (r_x509_general_name_as_ip (gn, &ipsize), !=, NULL);
  r_assert_cmpuint (ipsize, ==, 16);
  /* Type-mismatched accessors return NULL. */
  r_assert_cmpptr (r_x509_general_name_as_string (gn), ==, NULL);
  r_assert_cmpptr ((gn = r_crypto_x509_cert_subject_alt_name (cert, 6)), !=, NULL);
  r_assert_cmpuint (r_x509_general_name_type (gn), ==, R_X509_GENERAL_NAME_REGISTERED_ID);
  {
    rchar * oid = r_x509_general_name_as_oid (gn);
    r_assert_cmpstr (oid, ==, "1.2.3.4");
    r_free (oid);
  }
  r_assert_cmpptr (r_crypto_x509_cert_subject_alt_name (cert, 7), ==, NULL);

  /* Multi-valued EKU and certificatePolicies (iteration fix). */
  r_assert_cmphex (r_crypto_x509_cert_ext_key_usage (cert), ==,
      R_X509_EXT_KEY_USAGE_SERVER_AUTH | R_X509_EXT_KEY_USAGE_CLIENT_AUTH |
      R_X509_EXT_KEY_USAGE_CODE_SIGNING);
  r_assert (r_crypto_x509_cert_has_policy (cert, "1.2.3.4"));
  r_assert (r_crypto_x509_cert_has_policy (cert, "1.2.3.5"));

  r_crypto_cert_unref (cert);
}
RTEST_END;

/* Self-signed RSA-1024 CA cert carrying NameConstraints (permitted
 * DNS + IP, excluded e-mail), PolicyMappings (two OID pairs) and an
 * AuthorityKeyIdentifier with authorityCertIssuer (directoryName).
 * Generated with openssl req -new -x509 and:
 *   nameConstraints=critical,permitted;DNS:.example.com,
 *     permitted;IP:192.0.2.0/255.255.255.0,excluded;email:.evil.example
 *   policyMappings=1.2.3.4:1.2.3.5,1.2.3.6:1.2.3.7
 *   authorityKeyIdentifier=keyid:always,issuer:always */
RTEST (rcryptocert, x509_name_constraints_policy_mappings, RTEST_FAST)
{
  static const ruint8 x509v3[] = {
    0x30, 0x82, 0x02, 0xe4, 0x30, 0x82, 0x02, 0x4d, 0xa0, 0x03, 0x02, 0x01,
    0x02, 0x02, 0x01, 0x02, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
    0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x30, 0x3a, 0x31, 0x0b, 0x30,
    0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x12,
    0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x09, 0x72, 0x6c, 0x69,
    0x62, 0x20, 0x74, 0x65, 0x73, 0x74, 0x31, 0x17, 0x30, 0x15, 0x06, 0x03,
    0x55, 0x04, 0x03, 0x0c, 0x0e, 0x63, 0x6f, 0x6e, 0x73, 0x74, 0x72, 0x61,
    0x69, 0x6e, 0x74, 0x73, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32,
    0x36, 0x30, 0x36, 0x30, 0x32, 0x31, 0x33, 0x35, 0x37, 0x31, 0x36, 0x5a,
    0x17, 0x0d, 0x33, 0x36, 0x30, 0x35, 0x33, 0x30, 0x31, 0x33, 0x35, 0x37,
    0x31, 0x36, 0x5a, 0x30, 0x3a, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55,
    0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x12, 0x30, 0x10, 0x06, 0x03,
    0x55, 0x04, 0x0a, 0x0c, 0x09, 0x72, 0x6c, 0x69, 0x62, 0x20, 0x74, 0x65,
    0x73, 0x74, 0x31, 0x17, 0x30, 0x15, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c,
    0x0e, 0x63, 0x6f, 0x6e, 0x73, 0x74, 0x72, 0x61, 0x69, 0x6e, 0x74, 0x73,
    0x20, 0x43, 0x41, 0x30, 0x81, 0x9f, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86,
    0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x81, 0x8d,
    0x00, 0x30, 0x81, 0x89, 0x02, 0x81, 0x81, 0x00, 0xac, 0xe9, 0x9c, 0xc0,
    0x74, 0xa4, 0x25, 0x82, 0x74, 0xba, 0x24, 0x1b, 0x91, 0x4f, 0x58, 0x67,
    0xd3, 0x7e, 0x81, 0x4b, 0x25, 0xd2, 0x60, 0xf2, 0x48, 0x8d, 0xfc, 0xd2,
    0x50, 0xeb, 0x34, 0x77, 0x6a, 0x37, 0xcc, 0x3a, 0x04, 0x2a, 0x3e, 0xce,
    0x63, 0x70, 0x06, 0x24, 0x87, 0x66, 0x19, 0xfd, 0xd7, 0x99, 0x51, 0x42,
    0xf0, 0x33, 0x29, 0x4b, 0x66, 0xb9, 0xe3, 0x47, 0xb2, 0xb4, 0x31, 0x48,
    0xe1, 0xf0, 0xb2, 0xfe, 0xd9, 0x6b, 0xff, 0x3f, 0xfa, 0x7d, 0x4e, 0x61,
    0xea, 0xda, 0x57, 0x2f, 0x6f, 0xbc, 0xf3, 0xb1, 0x7a, 0xf9, 0x58, 0xce,
    0xe0, 0x9f, 0xd7, 0x33, 0x47, 0x84, 0x93, 0xb6, 0x39, 0xa7, 0x40, 0x48,
    0x91, 0x10, 0x01, 0x7d, 0x51, 0x74, 0xc1, 0x3d, 0x4e, 0x8a, 0x38, 0x44,
    0xb7, 0xa1, 0x0f, 0x80, 0xc2, 0x72, 0x33, 0x03, 0xb0, 0x64, 0x2e, 0x8b,
    0xd5, 0x8e, 0x19, 0xcd, 0x02, 0x03, 0x01, 0x00, 0x01, 0xa3, 0x81, 0xf9,
    0x30, 0x81, 0xf6, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01,
    0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x3d, 0x06, 0x03,
    0x55, 0x1d, 0x1e, 0x01, 0x01, 0xff, 0x04, 0x33, 0x30, 0x31, 0xa0, 0x1c,
    0x30, 0x0e, 0x82, 0x0c, 0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65,
    0x2e, 0x63, 0x6f, 0x6d, 0x30, 0x0a, 0x87, 0x08, 0xc0, 0x00, 0x02, 0x00,
    0xff, 0xff, 0xff, 0x00, 0xa1, 0x11, 0x30, 0x0f, 0x81, 0x0d, 0x2e, 0x65,
    0x76, 0x69, 0x6c, 0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x30,
    0x21, 0x06, 0x03, 0x55, 0x1d, 0x21, 0x04, 0x1a, 0x30, 0x18, 0x30, 0x0a,
    0x06, 0x03, 0x2a, 0x03, 0x04, 0x06, 0x03, 0x2a, 0x03, 0x05, 0x30, 0x0a,
    0x06, 0x03, 0x2a, 0x03, 0x06, 0x06, 0x03, 0x2a, 0x03, 0x07, 0x30, 0x1d,
    0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0x62, 0x3a, 0x67,
    0x35, 0xa1, 0xa2, 0x8c, 0x84, 0xf1, 0xd1, 0xab, 0x16, 0xa2, 0xb3, 0x2e,
    0x64, 0xb3, 0x92, 0xa9, 0x9b, 0x30, 0x62, 0x06, 0x03, 0x55, 0x1d, 0x23,
    0x04, 0x5b, 0x30, 0x59, 0x80, 0x14, 0x62, 0x3a, 0x67, 0x35, 0xa1, 0xa2,
    0x8c, 0x84, 0xf1, 0xd1, 0xab, 0x16, 0xa2, 0xb3, 0x2e, 0x64, 0xb3, 0x92,
    0xa9, 0x9b, 0xa1, 0x3e, 0xa4, 0x3c, 0x30, 0x3a, 0x31, 0x0b, 0x30, 0x09,
    0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x12, 0x30,
    0x10, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x09, 0x72, 0x6c, 0x69, 0x62,
    0x20, 0x74, 0x65, 0x73, 0x74, 0x31, 0x17, 0x30, 0x15, 0x06, 0x03, 0x55,
    0x04, 0x03, 0x0c, 0x0e, 0x63, 0x6f, 0x6e, 0x73, 0x74, 0x72, 0x61, 0x69,
    0x6e, 0x74, 0x73, 0x20, 0x43, 0x41, 0x82, 0x01, 0x02, 0x30, 0x0d, 0x06,
    0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
    0x03, 0x81, 0x81, 0x00, 0x4d, 0xb7, 0x00, 0xc6, 0xd1, 0x1a, 0xfd, 0xd4,
    0xa2, 0x9a, 0x8d, 0xe8, 0xc5, 0x72, 0xa6, 0x88, 0x5e, 0x74, 0x35, 0x15,
    0x93, 0x7a, 0xd7, 0xe5, 0xd7, 0xb9, 0x36, 0x6a, 0x7d, 0xbd, 0xa1, 0xd3,
    0x80, 0x6a, 0x6f, 0x04, 0xcd, 0xc7, 0x90, 0xe5, 0xbf, 0xe5, 0xfa, 0xa1,
    0xcd, 0x26, 0xe4, 0x92, 0x63, 0xb5, 0x83, 0x66, 0xcd, 0xb8, 0xb6, 0xf6,
    0x65, 0x69, 0x67, 0x66, 0xa7, 0xa2, 0xda, 0x23, 0x71, 0xcd, 0xa7, 0x25,
    0xf0, 0x9e, 0xf4, 0x4f, 0x0e, 0x68, 0x0f, 0x0e, 0xa6, 0xaf, 0xcc, 0x39,
    0xb4, 0x67, 0xdc, 0x6e, 0xe2, 0x53, 0x95, 0x19, 0x8a, 0xa3, 0xf6, 0xa1,
    0x72, 0x7e, 0x4e, 0x43, 0x6f, 0xa6, 0xc8, 0xcd, 0xd5, 0x25, 0x1e, 0x4d,
    0x87, 0x2b, 0x13, 0x0d, 0x6d, 0x0b, 0x32, 0x8a, 0x13, 0x41, 0x0a, 0xc8,
    0xa0, 0x6e, 0xfa, 0x48, 0xab, 0xa8, 0xa5, 0x67, 0x5d, 0x8a, 0x20, 0x76,
  };
  RCryptoCert * cert;
  const RX509GeneralName * gn;
  const rchar * iss, * subj;
  rsize ipsize;

  r_assert_cmpptr ((cert = r_crypto_x509_cert_new (x509v3, sizeof (x509v3))), !=, NULL);
  r_assert (r_crypto_x509_cert_is_ca (cert));

  /* NameConstraints. */
  r_assert_cmpuint (r_crypto_x509_cert_name_constraint_permitted_count (cert), ==, 2);
  r_assert_cmpptr ((gn = r_crypto_x509_cert_name_constraint_permitted (cert, 0)), !=, NULL);
  r_assert_cmpuint (r_x509_general_name_type (gn), ==, R_X509_GENERAL_NAME_DNS);
  r_assert_cmpstr (r_x509_general_name_as_string (gn), ==, ".example.com");
  r_assert_cmpptr ((gn = r_crypto_x509_cert_name_constraint_permitted (cert, 1)), !=, NULL);
  r_assert_cmpuint (r_x509_general_name_type (gn), ==, R_X509_GENERAL_NAME_IP);
  r_assert_cmpptr (r_x509_general_name_as_ip (gn, &ipsize), !=, NULL);
  r_assert_cmpuint (ipsize, ==, 8);  /* CIDR: address + mask */
  r_assert_cmpuint (r_crypto_x509_cert_name_constraint_excluded_count (cert), ==, 1);
  r_assert_cmpptr ((gn = r_crypto_x509_cert_name_constraint_excluded (cert, 0)), !=, NULL);
  r_assert_cmpuint (r_x509_general_name_type (gn), ==, R_X509_GENERAL_NAME_RFC822);
  r_assert_cmpstr (r_x509_general_name_as_string (gn), ==, ".evil.example");

  /* PolicyMappings. */
  r_assert_cmpuint (r_crypto_x509_cert_policy_mapping_count (cert), ==, 2);
  r_assert (r_crypto_x509_cert_policy_mapping (cert, 0, &iss, &subj));
  r_assert_cmpstr (iss, ==, "1.2.3.4");
  r_assert_cmpstr (subj, ==, "1.2.3.5");
  r_assert (r_crypto_x509_cert_policy_mapping (cert, 1, &iss, &subj));
  r_assert_cmpstr (iss, ==, "1.2.3.6");
  r_assert_cmpstr (subj, ==, "1.2.3.7");
  r_assert (!r_crypto_x509_cert_policy_mapping (cert, 2, &iss, &subj));

  /* AuthorityKeyIdentifier authorityCertIssuer (directoryName). */
  r_assert_cmpuint (r_crypto_x509_cert_authority_cert_issuer_count (cert), ==, 1);
  r_assert_cmpptr ((gn = r_crypto_x509_cert_authority_cert_issuer (cert, 0)), !=, NULL);
  r_assert_cmpuint (r_x509_general_name_type (gn), ==, R_X509_GENERAL_NAME_DIRECTORY);
  r_assert_cmpstr (r_x509_general_name_as_dn (gn), ==, r_crypto_x509_cert_issuer (cert));

  r_crypto_cert_unref (cert);
}
RTEST_END;


/* A serial number wider than 64 bits must parse (it previously overflowed the
 * u64 serial field and the whole certificate was rejected). */
RTEST (rcryptocert, large_serial_number, RTEST_FAST)
{
  static const rchar pem[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBgzCCASmgAwIBAgIQAQIDBAUGBwgJCgsMDQ4PEDAKBggqhkjOPQQDAjAZMRcw\n"
    "FQYDVQQDDA5ybGliLWJpZ3NlcmlhbDAeFw0yNjA2MTAxNjU4NTNaFw00ODA1MDUx\n"
    "NjU4NTNaMBkxFzAVBgNVBAMMDnJsaWItYmlnc2VyaWFsMFkwEwYHKoZIzj0CAQYI\n"
    "KoZIzj0DAQcDQgAEeZzmWbJzB6dXsL7tny2nA0fhap8JgTaeDMtryafQwr5R4aQA\n"
    "4yPfR0+dF31jaaLvKlWjXLRoBv8clgX+rrPimKNTMFEwHQYDVR0OBBYEFHpcETZT\n"
    "uc0D232WXkBpwyzhtNlrMB8GA1UdIwQYMBaAFHpcETZTuc0D232WXkBpwyzhtNlr\n"
    "MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIhAIs3sQ66PVSEa3Zz\n"
    "69V8QF/rUyBhZBjU+UbnPyi54i7fAiACsrLc5IeFA+oV63FqXmtbDyAETvj8Dcs7\n"
    "wagHoyomfA==\n"
    "-----END CERTIFICATE-----\n";
  static const ruint8 expected[] = {
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10
  };
  RCryptoCert * cert;
  const ruint8 * serial;
  rsize size = 0;

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (pem, -1)), !=, NULL);
  r_assert_cmpptr ((serial = r_crypto_x509_cert_serial (cert, &size)), !=, NULL);
  r_assert_cmpuint (size, ==, sizeof (expected));
  r_assert_cmpmem (serial, ==, expected, sizeof (expected));
  /* The 64-bit view returns the low 8 bytes. */
  r_assert_cmpuint (r_crypto_x509_cert_serial_number (cert), ==,
      RUINT64_CONSTANT (0x090a0b0c0d0e0f10));
  r_crypto_cert_unref (cert);
}
RTEST_END;

/* A self-signed Ed25519 certificate (RFC 8410): the subjectPublicKeyInfo and
 * the signatureAlgorithm are both ed25519. PureEdDSA signs the TBSCertificate
 * directly, so verify_signature checks the raw content rather than a pre-hash. */
RTEST (rcryptocert, self_signed_ed25519, RTEST_FAST)
{
  static const rchar pem[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBLzCB4qADAgECAgEBMAUGAytlcDAXMRUwEwYDVQQDDAxybGliLWVkMjU1MTkw\n"
    "HhcNMjYwNzI3MjIwNzU4WhcNNDgwNjIxMjIwNzU4WjAXMRUwEwYDVQQDDAxybGli\n"
    "LWVkMjU1MTkwKjAFBgMrZXADIQCraKuX/GZ695ZdM5IWppcYyHKCHa0bsPum1mxl\n"
    "7Su9C6NTMFEwHQYDVR0OBBYEFEejUEmkmH4KhOFQbwqykULLE34rMB8GA1UdIwQY\n"
    "MBaAFEejUEmkmH4KhOFQbwqykULLE34rMA8GA1UdEwEB/wQFMAMBAf8wBQYDK2Vw\n"
    "A0EA+pW3yQXXbirkFdrSS/h4ks261980uyvLB38wOrxsg8y9C2EljrtAcTWOLFQH\n"
    "2Fvt0wDLNP+pQlXYPoqsZL3vDw==\n"
    "-----END CERTIFICATE-----\n";
  RCryptoCert * cert;
  RCryptoKey * pk;

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (pem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_crypto_cert_get_public_key (cert)), !=, NULL);
  r_assert_cmpint (r_crypto_key_get_algo (pk), ==, R_CRYPTO_ALGO_ED25519);
  r_crypto_key_unref (pk);

  r_assert (r_crypto_x509_cert_is_self_issued (cert));
  r_assert (r_crypto_x509_cert_is_self_signed (cert));
  r_assert_cmpuint (r_crypto_x509_cert_verify_signature (cert, cert), ==, R_CRYPTO_OK);

  r_crypto_cert_unref (cert);
}
RTEST_END;

/* A self-signed Ed448 certificate (RFC 8410): the subjectPublicKeyInfo and
 * the signatureAlgorithm are both ed448. PureEdDSA signs the TBSCertificate
 * directly, so verify_signature checks the raw content rather than a pre-hash. */
RTEST (rcryptocert, self_signed_ed448, RTEST_FAST)
{
  static const rchar pem[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBdjCB96ADAgECAgEBMAUGAytlcTAVMRMwEQYDVQQDDApybGliLWVkNDQ4MB4X\n"
    "DTI2MDcyNzIyMzgzNVoXDTQ4MDYyMTIyMzgzNVowFTETMBEGA1UEAwwKcmxpYi1l\n"
    "ZDQ0ODBDMAUGAytlcQM6ALsYJKLhoYrpXLc0/NT4FTHn3ufPTYqN9cNqHoO4G+/n\n"
    "byz7tDfnc0wUY60oV9W+ld4IuPiDnFh+gKNTMFEwHQYDVR0OBBYEFI+7lKgPHo4r\n"
    "16us3Oy20G7dAsKAMB8GA1UdIwQYMBaAFI+7lKgPHo4r16us3Oy20G7dAsKAMA8G\n"
    "A1UdEwEB/wQFMAMBAf8wBQYDK2VxA3MAw/4wBzJpHCJX9A9gGQTJ3kWNtR5q35Nu\n"
    "wC4AAgcxa3P1YVGA7WNyH4HMJkIeCXeQj2/1P9938r4AzHws10Sew1lxXLfnq+/t\n"
    "0zq0Q0xz1qzYfW0Ct/03IBoCDoHfhDx1qMdSEL4q3lRlGnE+kCFlLQ8A\n"
    "-----END CERTIFICATE-----\n";
  RCryptoCert * cert;
  RCryptoKey * pk;

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (pem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_crypto_cert_get_public_key (cert)), !=, NULL);
  r_assert_cmpint (r_crypto_key_get_algo (pk), ==, R_CRYPTO_ALGO_ED448);
  r_crypto_key_unref (pk);

  r_assert (r_crypto_x509_cert_is_self_issued (cert));
  r_assert (r_crypto_x509_cert_is_self_signed (cert));
  r_assert_cmpuint (r_crypto_x509_cert_verify_signature (cert, cert), ==, R_CRYPTO_OK);

  r_crypto_cert_unref (cert);
}
RTEST_END;

/* r_crypto_x509_cert_verify_host: RFC 6125 SAN matching (DNS + IP, wildcard),
 * exercised directly on the certificate. */
RTEST (rcryptocert, x509_verify_host_dns, RTEST_FAST)
{
  RCryptoCert * leaf;
  r_assert_cmpptr ((leaf = cert_of (rtest_leaf_pem)), !=, NULL);

  r_assert (r_crypto_x509_cert_verify_host (leaf, "localhost"));
  r_assert (r_crypto_x509_cert_verify_host (leaf, "LOCALHOST"));   /* case-insensitive */
  r_assert (r_crypto_x509_cert_verify_host (leaf, "localhost."));  /* fully qualified */
  r_assert (!r_crypto_x509_cert_verify_host (leaf, "localhost.."));
  r_assert (!r_crypto_x509_cert_verify_host (leaf, ".localhost"));
  r_assert (!r_crypto_x509_cert_verify_host (leaf, "."));
  r_assert (!r_crypto_x509_cert_verify_host (leaf, "example.com"));
  r_assert (!r_crypto_x509_cert_verify_host (leaf, ""));
  r_assert (!r_crypto_x509_cert_verify_host (leaf, NULL));

  r_crypto_cert_unref (leaf);
}
RTEST_END;

RTEST (rcryptocert, x509_verify_host_ip, RTEST_FAST)
{
  RCryptoCert * leaf;
  rboolean same, other;

  r_assert_cmpptr ((leaf = cert_of (rtest_leaf_pem)), !=, NULL);

  r_assert (r_crypto_x509_cert_verify_host (leaf, "127.0.0.1"));
  r_assert (!r_crypto_x509_cert_verify_host (leaf, "127.0.0.2"));
  r_assert (!r_crypto_x509_cert_verify_host (leaf, "::1"));        /* no IPv6 SAN */

  /* It must not depend on memory whether this is an address. */
  r_test_oom_install ();
  r_test_oom_arm (0);
  same = r_crypto_x509_cert_verify_host (leaf, "127.0.0.1");
  other = r_crypto_x509_cert_verify_host (leaf, "127.0.0.2");
  r_test_oom_disarm ();
  r_test_oom_uninstall ();
  r_assert (same);
  r_assert (!other);

  r_crypto_cert_unref (leaf);
}
RTEST_END;

RTEST (rcryptocert, x509_verify_host_wildcard, RTEST_FAST)
{
  RCryptoCert * wild;
  r_assert_cmpptr ((wild = cert_of (rtest_leaf_wild_pem)), !=, NULL);

  r_assert (r_crypto_x509_cert_verify_host (wild, "a.example.com"));
  r_assert (r_crypto_x509_cert_verify_host (wild, "A.EXAMPLE.COM"));
  r_assert (r_crypto_x509_cert_verify_host (wild, "a.example.com."));
  r_assert (!r_crypto_x509_cert_verify_host (wild, "a.example.com.."));
  r_assert (!r_crypto_x509_cert_verify_host (wild, "example.com."));
  r_assert (!r_crypto_x509_cert_verify_host (wild, ".example.com."));
  r_assert (!r_crypto_x509_cert_verify_host (wild, "a."));
  r_assert (!r_crypto_x509_cert_verify_host (wild, "example.com"));    /* no label */
  r_assert (!r_crypto_x509_cert_verify_host (wild, "a.b.example.com")); /* spans a dot */
  r_assert (!r_crypto_x509_cert_verify_host (wild, "a.example.org"));

  r_crypto_cert_unref (wild);
}
RTEST_END;

/* r_crypto_x509_host_match_dns: the dNSName matcher exposed for SNI vhost
 * selection -- same RFC 6125 semantics, a host against a single pattern. */
RTEST (rcryptocert, x509_host_match_dns, RTEST_FAST)
{
  r_assert (r_crypto_x509_host_match_dns ("example.com", "example.com"));
  r_assert (r_crypto_x509_host_match_dns ("Example.COM", "example.com")); /* case */
  r_assert (!r_crypto_x509_host_match_dns ("example.org", "example.com"));

  r_assert (r_crypto_x509_host_match_dns ("a.example.com", "*.example.com"));
  r_assert (r_crypto_x509_host_match_dns ("A.EXAMPLE.COM", "*.example.com"));
  r_assert (!r_crypto_x509_host_match_dns ("example.com", "*.example.com"));     /* no label */
  r_assert (!r_crypto_x509_host_match_dns ("a.b.example.com", "*.example.com")); /* spans dot */
  r_assert (!r_crypto_x509_host_match_dns ("a.example.org", "*.example.com"));

  r_assert (!r_crypto_x509_host_match_dns (NULL, "example.com"));
  r_assert (!r_crypto_x509_host_match_dns ("example.com", NULL));
  r_assert (!r_crypto_x509_host_match_dns ("", "example.com"));
  r_assert (!r_crypto_x509_host_match_dns ("example.com", ""));
}
RTEST_END;

/* r_crypto_x509_cert_path_len: the BasicConstraints pathLenConstraint, or -1
 * when absent. */
RTEST (rcryptocert, x509_path_len, RTEST_FAST)
{
  RCryptoCert * root, * inter, * leaf;
  r_assert_cmpptr ((root = cert_of (rtest_root_pem)), !=, NULL);
  r_assert_cmpptr ((inter = cert_of (rtest_inter_pem)), !=, NULL);
  r_assert_cmpptr ((leaf = cert_of (rtest_leaf_pem)), !=, NULL);

  r_assert_cmpint (r_crypto_x509_cert_path_len (root), ==, 1);    /* pathlen:1 */
  r_assert_cmpint (r_crypto_x509_cert_path_len (inter), ==, 0);   /* pathlen:0 */
  r_assert_cmpint (r_crypto_x509_cert_path_len (leaf), ==, -1);   /* absent */

  r_crypto_cert_unref (root);
  r_crypto_cert_unref (inter);
  r_crypto_cert_unref (leaf);
}
RTEST_END;

/* Certificates that end too early, with lengths that fit what there is. Each is in a
 * buffer of its own size, for the sanitizers. */
static const rchar * const r_test_cert_cut_short[] = {
  "30073005a003020102",                         /* after the version */
  "300d300ba00302010202847fffffff",             /* in the length of the serial number */
  "300a3008a003020102020101",                   /* after the serial number */
  "3011300fa003020102020101300506032b6570",     /* after the signature algorithm */
  "301f301da003020102020101300506032b6570300c310a300806035504030c0178",   /* after the issuer */
  "303f303da003020102020101300506032b6570300c310a300806035504030c0178301e170d32353031303130303030"
    "30305a170d3335303130313030303030305a",      /* after the validity */
  "304d304ba003020102020101300506032b6570300c310a300806035504030c0178301e170d32353031303130303030"
    "30305a170d3335303130313030303030305a300c310a300806035504030c0178",   /* after the subject */
  "30563054a003020102020101300506032b6570300c310a300806035504030c0178301e170d32353031303130303030"
    "30305a170d3335303130313030303030305a300c310a300806035504030c01783007300506032b6570",
                                                /* after the key's algorithm */
  "30793077a003020102020101300506032b6570300c310a300806035504030c0178301e170d32353031303130303030"
    "30305a170d3335303130313030303030305a300c310a300806035504030c0178302a300506032b6570032100010203"
    "0405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",         /* after the key */
};

RTEST_LOOP (rcryptocert, x509_cut_short, RTEST_FAST, 0, R_N_ELEMENTS (r_test_cert_cut_short))
{
  ruint8 * der;
  rsize size;

  r_assert_cmpptr ((der = r_str_hex_mem (r_test_cert_cut_short[__i], &size)), !=, NULL);
  r_assert_cmpptr (r_crypto_x509_cert_new (der, size), ==, NULL);
  r_free (der);
}
RTEST_END;

/* Self-signed certificates with RSASSA-PSS (RFC 4055), made with openssl. The keys are:
 *   openssl genpkey -algorithm RSA-PSS -pkeyopt rsa_keygen_bits:1024
 *   the same with -pkeyopt rsa_pss_keygen_md:sha256 -pkeyopt rsa_pss_keygen_mgf1_md:sha256
 *     -pkeyopt rsa_pss_keygen_saltlen:32
 *   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024 (the last two) */
static const rchar pem_pss_any[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIICPzCCAXSgAwIBAgIBATBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQCAgUA\n"
  "oRwwGgYJKoZIhvcNAQEIMA0GCWCGSAFlAwQCAgUAogMCATAwEjEQMA4GA1UEAwwH\n"
  "cHNzLWFueTAeFw0yNjEyMjUwMTEyMzhaFw00NjEyMjAwMTEyMzhaMBIxEDAOBgNV\n"
  "BAMMB3Bzcy1hbnkwgZ0wCwYJKoZIhvcNAQEKA4GNADCBiQKBgQC5P7cu3/I0//r9\n"
  "QiAHLRJQS5CBelF4nad5KNMazC/DVBXck7utpZPCiNveBeJVPDDYC2O1++coBgsN\n"
  "kt808bbrNSltj4RCw3IIaZwxiiFQrdYyKb+Umq28Z4gz9XLGgB4TVq1T2uXtzHa5\n"
  "5FC6pw91ymt0vLCsXe0JwFOIDQe1WQIDAQABoz8wPTAdBgNVHQ4EFgQU5zX5BGPF\n"
  "LvX5pkYBzf/JXjn2lU4wDAYDVR0TBAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwQQYJ\n"
  "KoZIhvcNAQEKMDSgDzANBglghkgBZQMEAgIFAKEcMBoGCSqGSIb3DQEBCDANBglg\n"
  "hkgBZQMEAgIFAKIDAgEwA4GBAI9ibSQVMNs9bvPiAbZmb1AB20Fn/aNeiMfjSwLn\n"
  "/LLU5a8BuVdGunPDhMK1IeY2OD34UC5jXnOyOICoYVzR/4W9J17Kc3HlDLT+ITaF\n"
  "NxuvebPO8eRAgkM5jjKzxeKkqDIU6wczbNTBmYyCxDNLAyrF4n4MsycY6D6D0tpu\n"
  "eYsh\n"
  "-----END CERTIFICATE-----\n";
static const rchar pem_pss_sha256[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIICezCCAbCgAwIBAgIBATBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQCAQUA\n"
  "oRwwGgYJKoZIhvcNAQEIMA0GCWCGSAFlAwQCAQUAogMCASAwFTETMBEGA1UEAwwK\n"
  "cHNzLXNoYTI1NjAeFw0yNjEyMjUwMTEyMzhaFw00NjEyMjAwMTEyMzhaMBUxEzAR\n"
  "BgNVBAMMCnBzcy1zaGEyNTYwgdMwQQYJKoZIhvcNAQEKMDSgDzANBglghkgBZQME\n"
  "AgEFAKEcMBoGCSqGSIb3DQEBCDANBglghkgBZQMEAgEFAKIDAgEgA4GNADCBiQKB\n"
  "gQC0NpAroIPlfx9QgbN4uHpuowidpl8i5/ocRKGJFN+WlVZtGdpDNcFBd1LXc1OI\n"
  "HlZUtLoK4CdTDAK871gtkrEPqDT+aSkL9Qj8I/qTpkwKS9NFj44sztcF8GNOGPzm\n"
  "V3T3n2Koc1fSRAkSFClSdAz76pzProC0JhkN3jd4VFYUqwIDAQABoz8wPTAdBgNV\n"
  "HQ4EFgQUl9iFcEysdWDRdeSEqJKdibh0m8swDAYDVR0TBAUwAwEB/zAOBgNVHQ8B\n"
  "Af8EBAMCAQYwQQYJKoZIhvcNAQEKMDSgDzANBglghkgBZQMEAgEFAKEcMBoGCSqG\n"
  "SIb3DQEBCDANBglghkgBZQMEAgEFAKIDAgEgA4GBAK9p2POOooyjIbaDZn8WQUj4\n"
  "YgKIrVRQFxbZtAZBbdenjw8iSSAeh2PDM3IZ8IFNh+lkqx04TdUDWiCfbf3w2T8k\n"
  "+dllGvYvAj9uOoQGrZps32sSqnm6keoL6VoLtm9JnVCtLpsllG1oa8Vx7+sH1Qsv\n"
  "KAdoMHpNnoUpuxj6iTS6\n"
  "-----END CERTIFICATE-----\n";
static const rchar pem_pss_default[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIIB4TCCAUqgAwIBAgIBATANBgkqhkiG9w0BAQowADAWMRQwEgYDVQQDDAtwc3Mt\n"
  "ZGVmYXVsdDAeFw0yNjEyMjUwMTEyMzhaFw00NjEyMjAwMTEyMzhaMBYxFDASBgNV\n"
  "BAMMC3Bzcy1kZWZhdWx0MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDWFOvn\n"
  "VounC+UUXeTT5ykfkh+x4wiARIriLmguF6zP+7+TqrQiajUo1eT4kZh00WB6ALWI\n"
  "SG84HxjUkCJcMfMHREXfGJmqWNRcMCvyNjuN/MbBDf/SssQn/fBaCGSMPxToibxx\n"
  "Yykg5rXtjeQ5I9aBD5M1Pb7Yvo28Kdj0Hqea/wIDAQABoz8wPTAdBgNVHQ4EFgQU\n"
  "qIJMhTZ2PCC1eshOvmNnOmIGaNIwDAYDVR0TBAUwAwEB/zAOBgNVHQ8BAf8EBAMC\n"
  "AQYwDQYJKoZIhvcNAQEKMAADgYEA0GFxQtv1X1KQc6oyTnUm+O5TteJ4+EkcfX3i\n"
  "82KuvsRdJ869m9zSyODK5sWuVJVXAOQmEyCG34wAxpzPCN8gQ63vQjyVD9RELYsh\n"
  "KAhyS1IqecZ0FfncNhn0//I0ycDsKUt2mX7z+V5H7qpVvjn9eu8jUuXQ1OTzoEID\n"
  "dAWzJKs=\n"
  "-----END CERTIFICATE-----\n";
static const rchar pem_pss_mixed[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIICRTCCAXqgAwIBAgIBATBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQCAwUA\n"
  "oRwwGgYJKoZIhvcNAQEIMA0GCWCGSAFlAwQCAQUAogMCASEwFDESMBAGA1UEAwwJ\n"
  "cHNzLW1peGVkMB4XDTI2MTIyNTAxMTIzOFoXDTQ2MTIyMDAxMTIzOFowFDESMBAG\n"
  "A1UEAwwJcHNzLW1peGVkMIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDWFOvn\n"
  "VounC+UUXeTT5ykfkh+x4wiARIriLmguF6zP+7+TqrQiajUo1eT4kZh00WB6ALWI\n"
  "SG84HxjUkCJcMfMHREXfGJmqWNRcMCvyNjuN/MbBDf/SssQn/fBaCGSMPxToibxx\n"
  "Yykg5rXtjeQ5I9aBD5M1Pb7Yvo28Kdj0Hqea/wIDAQABoz8wPTAdBgNVHQ4EFgQU\n"
  "qIJMhTZ2PCC1eshOvmNnOmIGaNIwDAYDVR0TBAUwAwEB/zAOBgNVHQ8BAf8EBAMC\n"
  "AQYwQQYJKoZIhvcNAQEKMDSgDzANBglghkgBZQMEAgMFAKEcMBoGCSqGSIb3DQEB\n"
  "CDANBglghkgBZQMEAgEFAKIDAgEhA4GBAA8/lo4f7qLo1fuYBC60fJ8h/yHWBugd\n"
  "DmVkwuejYXUBVQitWZwTCQsO18VTF8FHwCftkPvtXbH6NWi82Yn0V/DvviblAjWW\n"
  "L2yQ7a/DN6rk2sK1HNbnU90STeerAPxjeuNhpa9n+MMO0DyoaB+rRU3OuPN4XCTT\n"
  "E2+Seel9LGn2\n"
  "-----END CERTIFICATE-----\n";

RTEST (rcryptocert, x509_rsassa_pss, RTEST_FAST)
{
  static const struct { const rchar * pem; RMsgDigestType signalgo; RRsaPadding padding; } cases[] = {
    { pem_pss_any, R_MSG_DIGEST_TYPE_SHA384, R_RSA_PADDING_PKCS1_V21 },
    { pem_pss_sha256, R_MSG_DIGEST_TYPE_SHA256, R_RSA_PADDING_PKCS1_V21 },
    { pem_pss_default, R_MSG_DIGEST_TYPE_SHA1, R_RSA_PADDING_PKCS1_V15 },
    { pem_pss_mixed, R_MSG_DIGEST_TYPE_SHA512, R_RSA_PADDING_PKCS1_V15 },
  };
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    RCryptoCert * cert, * bad;
    RCryptoKey * pk;
    RAsn1BinEncoder * enc;
    RMsgDigestType signalgo;
    ruint8 * der, * again;
    rsize bits, size, againsize;

    r_assert_cmpptr ((cert = cert_of (cases[i].pem)), !=, NULL);
    r_assert_cmpptr (r_crypto_cert_get_signature (cert, &signalgo, &bits), !=, NULL);
    r_assert_cmpint (signalgo, ==, cases[i].signalgo);
    r_assert_cmpuint (bits, ==, 1024);
    r_assert_cmpptr ((pk = r_crypto_cert_get_public_key (cert)), !=, NULL);
    r_assert_cmpint (r_crypto_key_get_algo (pk), ==, R_CRYPTO_ALGO_RSA);
    r_assert_cmpint (r_rsa_pub_key_get_padding (pk), ==, cases[i].padding);
    r_crypto_key_unref (pk);
    r_assert_cmpint (r_crypto_x509_cert_verify_signature (cert, cert), ==, R_CRYPTO_OK);

    r_assert_cmpptr ((der = r_crypto_cert_dup_data (cert, &size)), !=, NULL);
    r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
    r_assert_cmpint (r_crypto_cert_export (cert, enc), ==, R_CRYPTO_OK);
    r_assert_cmpptr ((again = r_asn1_bin_encoder_get_data (enc, &againsize)), !=, NULL);
    r_asn1_bin_encoder_unref (enc);
    r_assert_cmpmemsize (again, againsize, ==, der, size);
    r_free (again);

    der[size - 1] ^= 1;
    r_assert_cmpptr ((bad = r_crypto_x509_cert_new (der, size)), !=, NULL);
    r_assert_cmpint (r_crypto_x509_cert_verify_signature (bad, cert), ==, R_CRYPTO_VERIFY_FAILED);
    r_crypto_cert_unref (bad);
    r_free (der);
    r_crypto_cert_unref (cert);
  }
}
RTEST_END;

/* An AlgorithmIdentifier of oid and then params. */
static ruint8 *
r_test_cert_algorithm (const rchar * oid, const ruint8 * params, rsize paramsize, rsize * size)
{
  RAsn1BinEncoder * enc;
  ruint8 * alg, * ret;
  rsize algsize;

  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
  r_assert_cmpint (r_asn1_bin_encoder_add_oid_rawsz (enc, oid), ==, R_ASN1_ENCODER_OK);
  r_assert_cmpptr ((alg = r_asn1_bin_encoder_get_data (enc, &algsize)), !=, NULL);
  r_asn1_bin_encoder_unref (enc);

  /* The size takes one byte. */
  r_assert_cmpuint (algsize + paramsize, <, 128);
  *size = 2 + algsize + paramsize;
  r_assert_cmpptr ((ret = r_malloc (*size)), !=, NULL);
  ret[0] = R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE;
  ret[1] = (ruint8)(algsize + paramsize);
  r_memcpy (ret + 2, alg, algsize);
  if (paramsize > 0)
    r_memcpy (ret + 2 + algsize, params, paramsize);
  r_free (alg);
  return ret;
}

/* The TBSCertificate of a certificate, with that algorithm as its signature field. */
static ruint8 *
r_test_cert_dup_tbs (const RCryptoCert * cert, const rchar * oid,
    const ruint8 * params, rsize paramsize, rsize * size)
{
  RAsn1BinDecoder * dec;
  RAsn1BinEncoder * enc;
  RAsn1BinTLV tbs = R_ASN1_BIN_TLV_INIT, tlv;
  const ruint8 * rest;
  ruint8 * der, * alg, * body, * ret;
  rsize dersize, algsize, before, after;

  r_assert_cmpptr ((der = r_crypto_cert_dup_data (cert, &dersize)), !=, NULL);
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, der, dersize)), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tbs), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tbs), ==, R_ASN1_DECODER_OK);
  tlv = tbs;
  /* version, serialNumber, signature */
  r_assert_cmpint (r_asn1_bin_decoder_into (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  rest = tlv.value + tlv.len;
  before = (rsize)(tlv.start - tbs.value);
  after = tbs.len - (rsize)(rest - tbs.value);
  r_asn1_bin_decoder_unref (dec);

  alg = r_test_cert_algorithm (oid, params, paramsize, &algsize);
  r_assert_cmpptr ((body = r_malloc (before + algsize + after)), !=, NULL);
  r_memcpy (body, tbs.value, before);
  r_memcpy (body + before, alg, algsize);
  r_memcpy (body + before + algsize, rest, after);
  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
  r_assert_cmpint (r_asn1_bin_encoder_add_raw (enc, R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE,
        body, before + algsize + after), ==, R_ASN1_ENCODER_OK);
  r_assert_cmpptr ((ret = r_asn1_bin_encoder_get_data (enc, size)), !=, NULL);
  r_asn1_bin_encoder_unref (enc);
  r_free (body);
  r_free (alg);
  r_free (der);
  return ret;
}

/* A certificate of the TBSCertificate, whose signatureAlgorithm is oid and then params. */
static RCryptoCert *
r_test_cert_new_signed (const ruint8 * tbs, rsize tbssize, const rchar * oid,
    const ruint8 * params, rsize paramsize, const ruint8 * sig, rsize sigsize)
{
  RAsn1BinEncoder * enc;
  RCryptoCert * ret;
  ruint8 * alg, * der, * body, * p;
  rsize algsize, size;

  alg = r_test_cert_algorithm (oid, params, paramsize, &algsize);
  /* The BIT STRING has a size that takes one byte. */
  r_assert_cmpuint (sigsize, ==, 128);
  r_assert_cmpptr ((body = r_malloc (tbssize + algsize + 4 + sigsize)), !=, NULL);
  p = body;
  r_memcpy (p, tbs, tbssize);
  p += tbssize;
  r_memcpy (p, alg, algsize);
  p += algsize;
  *p++ = R_ASN1_ID_BIT_STRING;
  *p++ = 0x81;
  *p++ = (ruint8)(sigsize + 1);
  *p++ = 0;
  r_memcpy (p, sig, sigsize);
  p += sigsize;

  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
  r_assert_cmpint (r_asn1_bin_encoder_add_raw (enc, R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE,
        body, (rsize)(p - body)), ==, R_ASN1_ENCODER_OK);
  r_assert_cmpptr ((der = r_asn1_bin_encoder_get_data (enc, &size)), !=, NULL);
  r_asn1_bin_encoder_unref (enc);
  ret = r_crypto_x509_cert_new (der, size);
  r_free (der);
  r_free (body);
  r_free (alg);
  return ret;
}

#define R_TEST_PSS_SHA256   "300d06096086480165030402010500"
#define R_TEST_PSS_MGF1     "06092a864886f70d010108"

/* The parameters of id-RSASSA-PSS: what a signature takes, and what a key does. */
static const struct { const rchar * params; rboolean sig, key; } r_test_cert_pss_params[] = {
  { "", FALSE, TRUE },
  { "0500", FALSE, FALSE },
  { "3000", TRUE, TRUE },
  { "3005a203020120", TRUE, TRUE },
  { "3005a303020101", TRUE, TRUE },
  { "3011a00f" R_TEST_PSS_SHA256, TRUE, TRUE },
  { "300fa00d300b0609608648016503040201", TRUE, TRUE },       /* SHA-256 without NULL */
  { "301ea11c301a" R_TEST_PSS_MGF1 R_TEST_PSS_SHA256, TRUE, TRUE },
  { "3005a303020102", FALSE, FALSE },                         /* trailer field */
  { "3005a2030201ff", FALSE, FALSE },                         /* negative salt length */
  { "3009a207020500ffffffff", FALSE, FALSE },
  { "300aa303020101a203020120", FALSE, FALSE },               /* not in order */
  { "300aa203020120a203020120", FALSE, FALSE },
  { "3005a403020101", FALSE, FALSE },
  { "30058203020120", FALSE, FALSE },
  { "3010a00e300c06082a864886f70d02050500", FALSE, FALSE },   /* MD5 */
  { "3011a00f300d06092a864886f70d01010b0500", FALSE, FALSE }, /* sha256WithRSAEncryption */
  { "3012a010300e0609608648016503040201020101", FALSE, FALSE },   /* SHA-256 with a number */
  { "3011a00f310d06096086480165030402010500", FALSE, FALSE }, /* a SET */
  { "300fa10d300b" R_TEST_PSS_MGF1, FALSE, FALSE },           /* no digest for MGF1 */
  { "301ea11c301a06092a864886f70d010109" R_TEST_PSS_SHA256, FALSE, FALSE },  /* not MGF1 */
  { "3002a000", FALSE, FALSE },
  { "3002a100", FALSE, FALSE },
  { "3002a200", FALSE, FALSE },
  /* A NULL too many: after the parameters, in each field, and in what is in there. */
  { "30000500", FALSE, FALSE },
  { "3005a2030201200500", FALSE, FALSE },
  { "3013a011" R_TEST_PSS_SHA256 "0500", FALSE, FALSE },
  { "3020a11e301a" R_TEST_PSS_MGF1 R_TEST_PSS_SHA256 "0500", FALSE, FALSE },
  { "3007a2050201200500", FALSE, FALSE },
  { "3007a3050201010500", FALSE, FALSE },
  { "3013a011300f060960864801650304020105000500", FALSE, FALSE },
  { "3020a11e301c" R_TEST_PSS_MGF1 R_TEST_PSS_SHA256 "0500", FALSE, FALSE },
};

RTEST_LOOP (rcryptocert, x509_rsassa_pss_params, RTEST_FAST, 0, R_N_ELEMENTS (r_test_cert_pss_params))
{
  static const ruint8 oid[] = { 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a };
  static const ruint8 sig[128] = { 0x01 };
  RCryptoCert * cert, * made;
  RCryptoKey * pk, * key;
  RAsn1BinEncoder * enc;
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  rmpint n, e;
  ruint8 * params = NULL, * tbs, * der;
  rsize paramsize = 0, size;

  if (r_test_cert_pss_params[__i].params[0] != 0)
    r_assert_cmpptr ((params = r_str_hex_mem (r_test_cert_pss_params[__i].params, &paramsize)), !=, NULL);
  r_assert_cmpptr ((cert = cert_of (pem_pss_default)), !=, NULL);
  r_assert_cmpptr ((tbs = r_test_cert_dup_tbs (cert, R_RSA_OID_RSASSA_PSS, params, paramsize, &size)), !=, NULL);

  made = r_test_cert_new_signed (tbs, size, R_RSA_OID_RSASSA_PSS, params, paramsize, sig, sizeof (sig));
  r_assert_cmpint (made != NULL, ==, r_test_cert_pss_params[__i].sig);
  if (made != NULL)
    r_crypto_cert_unref (made);
  r_free (tbs);

  /* A SubjectPublicKeyInfo with them, and the numbers of the certificate's key. */
  r_mpint_init (&n);
  r_mpint_init (&e);
  r_assert_cmpptr ((pk = r_crypto_cert_get_public_key (cert)), !=, NULL);
  r_assert (r_rsa_pub_key_get_n (pk, &n) && r_rsa_pub_key_get_e (pk, &e));
  r_crypto_key_unref (pk);
  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
  r_asn1_bin_encoder_begin_constructed (enc, R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE, 0);
  {
    ruint8 alg[128];

    r_memcpy (alg, oid, sizeof (oid));
    if (paramsize > 0)
      r_memcpy (alg + sizeof (oid), params, paramsize);
    r_asn1_bin_encoder_add_raw (enc, R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE, alg, sizeof (oid) + paramsize);
  }
  r_asn1_bin_encoder_begin_bit_string (enc, 0);
  r_asn1_bin_encoder_begin_constructed (enc, R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE, 0);
  r_asn1_bin_encoder_add_integer_mpint (enc, &n);
  r_asn1_bin_encoder_add_integer_mpint (enc, &e);
  r_asn1_bin_encoder_end_constructed (enc);
  r_asn1_bin_encoder_end_bit_string (enc);
  r_asn1_bin_encoder_end_constructed (enc);
  r_assert_cmpptr ((der = r_asn1_bin_encoder_get_data (enc, &size)), !=, NULL);
  r_asn1_bin_encoder_unref (enc);

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, der, size)), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  key = r_crypto_key_from_asn1_public_key (dec, &tlv);
  r_asn1_bin_decoder_unref (dec);
  r_assert_cmpint (key != NULL, ==, r_test_cert_pss_params[__i].key);
  if (key != NULL) {
    r_assert_cmpint (r_rsa_pub_key_get_padding (key), ==, R_RSA_PADDING_PKCS1_V21);
    r_crypto_key_unref (key);
  }

  r_free (der);
  r_mpint_clear (&n);
  r_mpint_clear (&e);
  r_free (params);
  r_crypto_cert_unref (cert);
}
RTEST_END;

static const rchar pem_pss_sha256_key[] =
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

/* What the issuer's key is limited to goes for the certificates it signs. The signatures
 * are made with the same numbers as a key without a limit. */
RTEST (rcryptocert, x509_rsassa_pss_issuer_params, RTEST_FAST)
{
  static const struct {
    const rchar * params;
    RMsgDigestType mdtype, mgf1;
    rsize saltlen;
    RCryptoResult expected;
  } cases[] = {
    { "3034a00f" R_TEST_PSS_SHA256 "a11c301a" R_TEST_PSS_MGF1 R_TEST_PSS_SHA256 "a203020120",
      R_MSG_DIGEST_TYPE_SHA256, R_MSG_DIGEST_TYPE_SHA256, 32, R_CRYPTO_OK },
    { "3034a00f" R_TEST_PSS_SHA256 "a11c301a" R_TEST_PSS_MGF1 R_TEST_PSS_SHA256 "a203020128",
      R_MSG_DIGEST_TYPE_SHA256, R_MSG_DIGEST_TYPE_SHA256, 40, R_CRYPTO_OK },
    { "3034a00f" R_TEST_PSS_SHA256 "a11c301a" R_TEST_PSS_MGF1 R_TEST_PSS_SHA256 "a20302011f",
      R_MSG_DIGEST_TYPE_SHA256, R_MSG_DIGEST_TYPE_SHA256, 31, R_CRYPTO_WRONG_TYPE },
    { "3016a00f" R_TEST_PSS_SHA256 "a203020120",
      R_MSG_DIGEST_TYPE_SHA256, R_MSG_DIGEST_TYPE_SHA1, 32, R_CRYPTO_WRONG_TYPE },
    { "3023a11c301a" R_TEST_PSS_MGF1 R_TEST_PSS_SHA256 "a203020120",
      R_MSG_DIGEST_TYPE_SHA1, R_MSG_DIGEST_TYPE_SHA256, 32, R_CRYPTO_WRONG_TYPE },
    { "0500", R_MSG_DIGEST_TYPE_SHA256, R_MSG_DIGEST_TYPE_NONE, 0, R_CRYPTO_WRONG_TYPE },
  };
  RCryptoCert * issuer, * plain, * cert;
  RCryptoKey * key, * limited;
  RPrng * prng;
  rmpint n, e, d;
  ruint8 * tbs, * params;
  rsize i, tbssize, paramsize;

  r_mpint_init (&n);
  r_mpint_init (&e);
  r_mpint_init (&d);
  r_assert_cmpptr ((prng = r_prng_new_crypto ()), !=, NULL);
  r_assert_cmpptr ((issuer = cert_of (pem_pss_sha256)), !=, NULL);
  r_assert_cmpptr ((plain = cert_of (pem_pss_any)), !=, NULL);
  r_assert_cmpptr ((limited = r_pem_parse_key_from_data (pem_pss_sha256_key, -1, NULL, 0)), !=, NULL);
  r_assert (r_rsa_pub_key_get_n (limited, &n) && r_rsa_pub_key_get_e (limited, &e) &&
      r_rsa_priv_key_get_d (limited, &d));
  r_assert_cmpptr ((key = r_rsa_priv_key_new (&n, &e, &d)), !=, NULL);

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    const rboolean pss = cases[i].mgf1 != R_MSG_DIGEST_TYPE_NONE;
    const rchar * oid = pss ? R_RSA_OID_RSASSA_PSS : R_RSA_OID_SHA256_WITH_RSA;
    RMsgDigest * md;
    ruint8 hash[64], sig[128];
    rsize hashsize, sigsize = sizeof (sig);

    r_assert_cmpptr ((params = r_str_hex_mem (cases[i].params, &paramsize)), !=, NULL);
    r_assert_cmpptr ((tbs = r_test_cert_dup_tbs (issuer, oid, params, paramsize, &tbssize)), !=, NULL);
    r_assert_cmpptr ((md = r_msg_digest_new (cases[i].mdtype)), !=, NULL);
    r_assert (r_msg_digest_update (md, tbs, tbssize));
    r_assert (r_msg_digest_get_data (md, hash, sizeof (hash), &hashsize));
    r_msg_digest_free (md);
    if (pss) {
      r_assert_cmpint (r_rsa_pss_sign_hash_full (key, prng, cases[i].mdtype, cases[i].mgf1,
            cases[i].saltlen, hash, hashsize, sig, &sigsize), ==, R_CRYPTO_OK);
    } else {
      r_assert_cmpint (r_rsa_pkcs1v1_5_sign_msg_hash (key, prng, cases[i].mdtype,
            hash, hashsize, sig, &sigsize), ==, R_CRYPTO_OK);
    }

    r_assert_cmpptr ((cert = r_test_cert_new_signed (tbs, tbssize, oid,
            params, paramsize, sig, sigsize)), !=, NULL);
    r_assert_cmpint (r_crypto_x509_cert_verify_signature (cert, issuer), ==, cases[i].expected);
    /* Another issuer whose key takes any parameters, but isn't the one that signed. */
    r_assert_cmpint (r_crypto_x509_cert_verify_signature (cert, plain), ==,
        pss ? R_CRYPTO_VERIFY_FAILED : R_CRYPTO_WRONG_TYPE);
    r_crypto_cert_unref (cert);
    r_free (params);
    r_free (tbs);
  }

  r_mpint_clear (&n);
  r_mpint_clear (&e);
  r_mpint_clear (&d);
  r_crypto_key_unref (key);
  r_crypto_key_unref (limited);
  r_crypto_cert_unref (issuer);
  r_crypto_cert_unref (plain);
  r_prng_unref (prng);
}
RTEST_END;

/* The algorithm that is signed, and the one next to the signature (RFC 5280 section 4.1.1.2). */
static const struct { const rchar * tbs, * tbsparams, * sig, * sigparams; rboolean loads; } r_test_cert_algorithms[] = {
  { R_RSA_OID_SHA256_WITH_RSA, "0500", R_RSA_OID_SHA256_WITH_RSA, "0500", TRUE },
  { R_RSA_OID_SHA1_WITH_RSA, "0500", R_RSA_OID_SHA256_WITH_RSA, "0500", FALSE },
  { R_RSA_OID_SHA256_WITH_RSA, "0500", R_RSA_OID_SHA1_WITH_RSA, "0500", FALSE },
  { R_RSA_OID_SHA256_WITH_RSA, "0500", R_RSA_OID_RSASSA_PSS, "3000", FALSE },
  { R_RSA_OID_RSASSA_PSS, "3005a203020120", R_RSA_OID_RSASSA_PSS, "3005a203020120", TRUE },
  { R_RSA_OID_RSASSA_PSS, "3005a203020120", R_RSA_OID_RSASSA_PSS, "3005a203020121", FALSE },
  { R_RSA_OID_RSASSA_PSS, "3005a203020120", R_RSA_OID_RSASSA_PSS, "3000", FALSE },
};

RTEST_LOOP (rcryptocert, x509_signature_algorithms, RTEST_FAST, 0, R_N_ELEMENTS (r_test_cert_algorithms))
{
  static const ruint8 sig[128] = { 0x01 };
  RCryptoCert * cert, * made;
  ruint8 * tbs, * params;
  rsize tbssize, paramsize;

  r_assert_cmpptr ((cert = cert_of (rtest_root_pem)), !=, NULL);
  r_assert_cmpptr ((params = r_str_hex_mem (r_test_cert_algorithms[__i].tbsparams, &paramsize)), !=, NULL);
  r_assert_cmpptr ((tbs = r_test_cert_dup_tbs (cert, r_test_cert_algorithms[__i].tbs,
          params, paramsize, &tbssize)), !=, NULL);
  r_free (params);
  r_crypto_cert_unref (cert);

  r_assert_cmpptr ((params = r_str_hex_mem (r_test_cert_algorithms[__i].sigparams, &paramsize)), !=, NULL);
  made = r_test_cert_new_signed (tbs, tbssize, r_test_cert_algorithms[__i].sig,
      params, paramsize, sig, sizeof (sig));
  r_assert_cmpint (made != NULL, ==, r_test_cert_algorithms[__i].loads);
  if (made != NULL)
    r_crypto_cert_unref (made);
  r_free (params);
  r_free (tbs);
}
RTEST_END;

/* The element with that content, all of it in hex. */
static rchar *
r_test_cert_hex_element (ruint8 id, const rchar * content)
{
  rsize size = r_strlen (content) / 2;

  r_assert_cmpuint (size, <=, RUINT16_MAX);
  return r_strprintf (size < 0x80 ? "%02x%02x%s" : size < 0x100 ? "%02x81%02x%s" : "%02x82%04x%s",
      id, (ruint)size, content);
}

/* A certificate for a 1024-bit RSA key, with more after the RSAPublicKey, after the BIT STRING
 * which that is in and after the SubjectPublicKeyInfo. Its signature isn't one. */
static RCryptoCert *
r_test_cert_new_version_with (const rchar * version, const rchar * afterkey,
    const rchar * afterbits, const rchar * afterspki)
{
  static const ruint8 params[] = { 0x05, 0x00 }, sig[128] = { 0x01 };
  RCryptoCert * cert;
  rchar modulus[2 * 128 + 1], * key, * bits, * spki, * tbs, * tmp;
  ruint8 * der;
  rsize size;

  r_memset (modulus, 'b', sizeof (modulus) - 1);
  modulus[sizeof (modulus) - 1] = 0;
  /* n, e */
  tmp = r_strprintf ("02818100%s0203010001", modulus);
  key = r_test_cert_hex_element (0x30, tmp);
  r_free (tmp);
  tmp = r_strprintf ("00%s%s", key, afterkey);
  bits = r_test_cert_hex_element (0x03, tmp);
  r_free (tmp);
  /* rsaEncryption */
  tmp = r_strprintf ("300d06092a864886f70d0101010500%s%s", bits, afterbits);
  spki = r_test_cert_hex_element (0x30, tmp);
  r_free (tmp);
  /* 1, sha256WithRSAEncryption, CN=a, 2025-01-01 to 2035-01-01, CN=b */
  tmp = r_strprintf ("%s" "020101" "300d06092a864886f70d01010b0500" "300c310a300806035504030c0161"
      "301e170d3235303130313030303030305a170d3335303130313030303030305a"
      "300c310a300806035504030c0162" "%s%s", version, spki, afterspki);
  tbs = r_test_cert_hex_element (0x30, tmp);
  r_free (tmp);

  r_assert_cmpptr ((der = r_str_hex_mem (tbs, &size)), !=, NULL);
  cert = r_test_cert_new_signed (der, size, R_RSA_OID_SHA256_WITH_RSA, params, sizeof (params), sig, sizeof (sig));
  r_free (der);
  r_free (key);
  r_free (bits);
  r_free (spki);
  r_free (tbs);
  return cert;
}

static RCryptoCert *
r_test_cert_new_with (const rchar * afterkey, const rchar * afterbits, const rchar * afterspki)
{
  return r_test_cert_new_version_with ("a003020102", afterkey, afterbits, afterspki);
}

static void
r_test_cert_assert_data (const RCryptoCert * cert, const ruint8 * der, rsize size)
{
  RAsn1BinEncoder * enc;
  RMsgDigest * md;
  ruint8 * again, hash[2][32];
  rsize againsize;

  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
  r_assert_cmpint (r_crypto_cert_export (cert, enc), ==, R_CRYPTO_OK);
  r_assert_cmpptr ((again = r_asn1_bin_encoder_get_data (enc, &againsize)), !=, NULL);
  r_asn1_bin_encoder_unref (enc);
  r_assert_cmpmemsize (again, againsize, ==, der, size);
  r_free (again);

  r_assert_cmpptr ((again = r_crypto_cert_dup_data (cert, &againsize)), !=, NULL);
  r_assert_cmpmemsize (again, againsize, ==, der, size);
  r_free (again);

  r_assert_cmpptr ((md = r_msg_digest_new_sha256 ()), !=, NULL);
  r_assert (r_msg_digest_update (md, der, size));
  r_assert (r_msg_digest_get_data (md, hash[0], sizeof (hash[0]), NULL));
  r_msg_digest_free (md);
  r_assert_cmpint (r_crypto_cert_fingerprint (cert, hash[1], sizeof (hash[1]),
        R_MSG_DIGEST_TYPE_SHA256, NULL), ==, R_CRYPTO_OK);
  r_assert_cmpmem (hash[0], ==, hash[1], sizeof (hash[0]));
}

/* What is exported is what was parsed, and after the data was dropped it is that or nothing. */
static void
r_test_cert_assert_export (RCryptoCert * cert, rboolean again)
{
  RAsn1BinEncoder * enc;
  ruint8 * der, hash[32];
  rsize size, none = 0;

  r_assert_cmpptr ((der = r_crypto_cert_dup_data (cert, &size)), !=, NULL);
  r_test_cert_assert_data (cert, der, size);
  r_crypto_cert_clear_data (cert);
  r_crypto_cert_clear_data (cert);

  if (again) {
    r_test_cert_assert_data (cert, der, size);
  } else {
    r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
    r_assert_cmpint (r_crypto_cert_export (cert, enc), ==, R_CRYPTO_ERROR);
    r_free (r_asn1_bin_encoder_get_data (enc, &none));
    r_assert_cmpuint (none, ==, 0);
    r_asn1_bin_encoder_unref (enc);
    r_assert_cmpptr (r_crypto_cert_get_data_buffer (cert), ==, NULL);
    r_assert_cmpptr (r_crypto_cert_dup_data (cert, &none), ==, NULL);
    r_assert_cmpint (r_crypto_cert_fingerprint (cert, hash, sizeof (hash),
          R_MSG_DIGEST_TYPE_SHA256, NULL), ==, R_CRYPTO_ERROR);
    r_assert_cmpptr (r_crypto_cert_fingerprint_str (cert, R_MSG_DIGEST_TYPE_SHA256, NULL, 0), ==, NULL);
    r_assert_cmpptr (r_pem_write_cert_dup (cert, 64, NULL), ==, NULL);
  }
  r_free (der);
}

/* [3] { SEQUENCE { basicConstraints, critical, cA TRUE } } */
#define R_TEST_CERT_CA_EXTENSION  "a3133011300f0603551d130101ff040530030101ff"

/* The one asking for a certificate chooses the key, and an issuer may sign it as it is. What is
 * in there, but not part of the key, mustn't be taken for extensions. */
RTEST (rcryptocert, x509_extensions_in_public_key, RTEST_FAST)
{
  static const struct { const rchar * afterkey, * afterbits, * afterspki; rboolean ca; } cases[] = {
    { "", "", "", FALSE },
    { "", "", R_TEST_CERT_CA_EXTENSION, TRUE },
    { R_TEST_CERT_CA_EXTENSION, "", "", FALSE },
    { "", R_TEST_CERT_CA_EXTENSION, "", FALSE },
  };
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    RCryptoCert * cert = r_test_cert_new_with (cases[i].afterkey, cases[i].afterbits, cases[i].afterspki);

    /* Refusing it is as good. */
    if (cert == NULL) {
      r_assert_cmpuint (r_strlen (cases[i].afterkey) + r_strlen (cases[i].afterbits), >, 0);
      continue;
    }
    r_assert_cmpint (r_crypto_x509_cert_is_ca (cert), ==, cases[i].ca);
    r_crypto_cert_unref (cert);
  }
}
RTEST_END;

/* What follows the public key in hex, and the unique identifiers in there. Those have
 * implicit tags. */
static const struct { const rchar * hex, * issuer, * subject; rboolean loads, ca; } r_test_cert_unique_ids[] = {
  { "810300aabb" "820200cc" R_TEST_CERT_CA_EXTENSION, "aabb", "cc", TRUE, TRUE },
  { "810300aabb" R_TEST_CERT_CA_EXTENSION, "aabb", NULL, TRUE, TRUE },
  { "820200cc", NULL, "cc", TRUE, FALSE },
  /* Not whole bytes, and nothing. */
  { "810204a0" "820100" R_TEST_CERT_CA_EXTENSION, NULL, NULL, TRUE, TRUE },
  { "810208a0", NULL, NULL, FALSE, FALSE },
  { "8100", NULL, NULL, FALSE, FALSE },
};

static void
r_test_cert_assert_unique_ids (const RCryptoCert * cert, const rchar * issuer, const rchar * subject)
{
  const ruint8 * id;
  rchar * hex;
  rsize size;

  hex = (id = r_crypto_x509_cert_issuer_unique_id (cert, &size)) != NULL ? r_str_mem_hex (id, size) : NULL;
  r_assert_cmpstr (hex, ==, issuer);
  r_free (hex);
  hex = (id = r_crypto_x509_cert_subject_unique_id (cert, &size)) != NULL ? r_str_mem_hex (id, size) : NULL;
  r_assert_cmpstr (hex, ==, subject);
  r_free (hex);
}

RTEST_LOOP (rcryptocert, x509_unique_ids, RTEST_FAST, 0, R_N_ELEMENTS (r_test_cert_unique_ids))
{
  RCryptoCert * cert = r_test_cert_new_with ("", "", r_test_cert_unique_ids[__i].hex);

  r_assert_cmpint (cert != NULL, ==, r_test_cert_unique_ids[__i].loads);
  if (cert != NULL) {
    r_assert_cmpint (r_crypto_x509_cert_is_ca (cert), ==, r_test_cert_unique_ids[__i].ca);
    r_test_cert_assert_unique_ids (cert, r_test_cert_unique_ids[__i].issuer, r_test_cert_unique_ids[__i].subject);
    r_crypto_cert_unref (cert);
  }
}
RTEST_END;

/* What follows the public key, and whether what is parsed of it is all there is. */
static const struct { const rchar * hex; rboolean again; } r_test_cert_encoded[] = {
  /* unique identifiers, basicConstraints cA */
  { "810300aabb820200cca310300e300c0603551d13040530030101ff", TRUE },
  /* cA, pathLen 0 */
  { "a3133011300f0603551d13040830060101ff020100", TRUE },
  /* pathLen 3 and no cA */
  { "a310300e300c0603551d1304053003020103", TRUE },
  /* keyUsage in one byte, and in two */
  { "a3123010300e0603551d0f0101ff040403020204", TRUE },
  { "a3133011300f0603551d0f0101ff04050303070680", TRUE },
  /* subjectKeyIdentifier, authorityKeyIdentifier of all fields */
  { "a3333031300b0603551d0e04040402aabb30220603551d23041b30198002ccdda110a40e300c310a300806035504030c0161820105", TRUE },
  /* all key purposes that are known */
  { "a34f304d304b0603551d25044430420604551d250006082b0601050507030106082b0601050507030206082b0601050507030306082b06"
    "01050507030406082b0601050507030806082b06010505070309", TRUE },
  /* policyConstraints */
  { "a316301430120603551d240101ff04083006800103810100", TRUE },
  { "a314301230100603551d240101ff0406300481020080", TRUE },
  { "a31a301830160603551d240101ff040c300a80047fffffff81020100", TRUE },
  { "a317301530130603551d240101ff0409300780050080000000", FALSE },
  /* certificatePolicies */
  { "a31d301b30190603551d2004123010300506032a0304300706058837818000", TRUE },
  /* subjectAltName */
  { "a32c302a30280603551d110421301f8203612e628704c0000201a40e300c310a300806035504030c016188022a03", TRUE },
  /* nameConstraints */
  { "a32d302b30290603551d1e0101ff041f301da01330058203612e62300a87080a000000ff000000a106300481022e63", TRUE },
  /* subjectAltName and nameConstraints of an empty name */
  { "a30f300d300b0603551d11040430028200", TRUE },
  { "a316301430120603551d1e0101ff04083006a10430028200", TRUE },
  /* policyMappings */
  { "a325302330210603551d21041a3018300a06032a030406032a0305300a06032a030606032a0307", TRUE },
  { "a319301730150603551d21040e300c300a06032a800406032a0305", FALSE },
  /* all of them */
  { "a382011e3082011a300b0603551d0e04040402aabb300d0603551d23040630048002ccdd300c0603551d13040530030101ff300e060355"
    "1d0f0101ff040403020204304b0603551d25044430420604551d250006082b0601050507030106082b0601050507030206082b06010505"
    "07030306082b0601050507030406082b0601050507030806082b0601050507030930190603551d2004123010300506032a030430070605"
    "883781800030280603551d110421301f8203612e628704c0000201a40e300c310a300806035504030c016188022a0330290603551d1e01"
    "01ff041f301da01330058203612e62300a87080a000000ff000000a106300481022e6330210603551d21041a3018300a06032a03040603"
    "2a0305300a06032a030606032a0307", TRUE },
  /* in another order */
  { "a320301e300e0603551d0f0101ff040403020204300c0603551d13040530030101ff", FALSE },
  /* critical, where it need not be */
  { "a3133011300f0603551d130101ff040530030101ff", FALSE },
  /* not critical, where it should be */
  { "a30f300d300b0603551d0f040403020204", FALSE },
  /* an unknown one, and that critical */
  { "a31a3018300c0603551d13040530030101ff300806022a0304020500", FALSE },
  { "a31d301b300c0603551d13040530030101ff300b06022a030101ff04020500", FALSE },
  /* a key purpose that is unknown */
  { "a31b301930170603551d250410300e06082b0601050507030106022a03", FALSE },
};

/* Without its data it's the same certificate or none. */
RTEST_LOOP (rcryptocert, x509_export_cleared, RTEST_FAST, 0, R_N_ELEMENTS (r_test_cert_encoded))
{
  RCryptoCert * cert;

  r_assert_cmpptr ((cert = r_test_cert_new_with ("", "", r_test_cert_encoded[__i].hex)), !=, NULL);
  r_test_cert_assert_export (cert, r_test_cert_encoded[__i].again);
  r_crypto_cert_unref (cert);
}
RTEST_END;

RTEST (rcryptocert, x509_export_version, RTEST_FAST)
{
  static const struct { const rchar * version, * afterspki; rboolean again; } cases[] = {
    { "", "", TRUE },
    { "a003020101", "", TRUE },
    { "a003020101", "810300aabb820200cc", TRUE },
    { "a003020102", "820204a0", FALSE },
    /* v1 is the default, so it isn't written */
    { "a003020100", "", FALSE },
    { "a003020102", "", FALSE },
  };
  RCryptoCert * cert;
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    r_assert_cmpptr ((cert = r_test_cert_new_version_with (cases[i].version, "", "", cases[i].afterspki)), !=, NULL);
    r_test_cert_assert_export (cert, cases[i].again);
    r_crypto_cert_unref (cert);
  }
}
RTEST_END;

/* What follows the public key, and what a certificate with that is good for if it loads. A CA
 * comes first in most, for something to be missed when the rest is skipped. */
static const struct {
  const rchar * hex;
  rboolean loads, ca;
  rint32 pathlen;
  RX509KeyUsage usage;
  rsize excluded;                     /* nameConstraints */
} r_test_cert_extensions[] = {
  /* CA, keyUsage keyCertSign */
  { "a3233021300f0603551d130101ff040530030101ff300e0603551d0f0101ff040403020204", TRUE, TRUE, -1, R_X509_KEY_USAGE_KEY_CERT_SIGN, 0 },
  /* basicConstraints {} */
  { "a30d300b30090603551d1304023000", TRUE, FALSE, -1, R_X509_KEY_USAGE_NONE, 0 },
  /* cA FALSE, which DER leaves out */
  { "a310300e300c0603551d1304053003010100", TRUE, FALSE, -1, R_X509_KEY_USAGE_NONE, 0 },
  /* pathLen 0 */
  { "a316301430120603551d130101ff040830060101ff020100", TRUE, TRUE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* pathLen -1 */
  { "a316301430120603551d130101ff040830060101ff0201ff", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* pathLen 2^32 */
  { "a31a301830160603551d130101ff040c300a0101ff02050100000000", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* cA of no bytes */
  { "a3123010300e0603551d130101ff040430020100", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* basicConstraints that is a BOOLEAN */
  { "a311300f300d0603551d130101ff04030101ff", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* nothing in extnValue */
  { "a31f301d300f0603551d130101ff040530030101ff300a0603551d0f0101ff0400", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* an empty extension in between */
  { "a3253023300f0603551d130101ff040530030101ff3000300e0603551d0f0101ff040403020204", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* no extnValue */
  { "a31d301b300f0603551d130101ff040530030101ff30080603551d0f0101ff", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* critical of no bytes */
  { "a3223020300f0603551d130101ff040530030101ff300d0603551d0f0100040403020204", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* keyUsage that is an INTEGER */
  { "a3223020300f0603551d130101ff040530030101ff300d0603551d0f0101ff0403020104", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* keyUsage without a bit */
  { "a3233021300f0603551d130101ff040530030101ff300e0603551d0f0101ff040403020700", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* twice */
  { "a3333031300f0603551d130101ff040530030101ff300e0603551d0f0101ff040403020204300e0603551d0f0101ff040403020204", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* one that is unknown, with anything in it */
  { "a31c301a300806022a03040230ff300e0603551d0f0101ff040403020204", TRUE, FALSE, -1, R_X509_KEY_USAGE_KEY_CERT_SIGN, 0 },
  /* nameConstraints: excluded */
  { "a32a3028300f0603551d130101ff040530030101ff30150603551d1e0101ff040b3009a10730058203612e62", TRUE, TRUE, -1, R_X509_KEY_USAGE_NONE, 1 },
  /* nameConstraints: permitted {}, excluded */
  { "a32c302a300f0603551d130101ff040530030101ff30170603551d1e0101ff040d300ba000a10730058203612e62", TRUE, TRUE, -1, R_X509_KEY_USAGE_NONE, 1 },
  /* nameConstraints: {} */
  { "a321301f300f0603551d130101ff040530030101ff300c0603551d1e0101ff04023000", TRUE, TRUE, -1, R_X509_KEY_USAGE_NONE, 0 },
  /* nameConstraints: a subtree without a name */
  { "a32c302a300f0603551d130101ff040530030101ff30170603551d1e0101ff040d300ba109300030058203612e62", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* nameConstraints: a name that is no subtree */
  { "a3283026300f0603551d130101ff040530030101ff30130603551d1e0101ff04093007a1058203612e62", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* inhibitAnyPolicy: 1 with padding, -1, and no INTEGER */
  { "a320301e300f0603551d130101ff040530030101ff300b0603551d36040402020001", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  { "a31f301d300f0603551d130101ff040530030101ff300a0603551d3604030201ff", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  { "a31f301d300f0603551d130101ff040530030101ff300a0603551d360403010100", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* policyConstraints of 5 bytes */
  { "a3283026300f0603551d130101ff040530030101ff30130603551d240101ff0409300780050000000000", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* policyConstraints: requireExplicitPolicy 0 */
  { "a3243022300f0603551d130101ff040530030101ff300f0603551d240101ff04053003800100", TRUE, TRUE, -1, R_X509_KEY_USAGE_NONE, 0 },
  /* policyConstraints: inhibitPolicyMapping 0 */
  { "a3243022300f0603551d130101ff040530030101ff300f0603551d240101ff04053003810100", TRUE, TRUE, -1, R_X509_KEY_USAGE_NONE, 0 },
  /* policyConstraints: both */
  { "a3283026300f0603551d130101ff040530030101ff30130603551d240101ff0409300780010381020100", TRUE, TRUE, -1, R_X509_KEY_USAGE_NONE, 0 },
  /* policyConstraints: nothing */
  { "a321301f300f0603551d130101ff040530030101ff300c0603551d240101ff04023000", TRUE, TRUE, -1, R_X509_KEY_USAGE_NONE, 0 },
  /* policyConstraints: -1 */
  { "a3243022300f0603551d130101ff040530030101ff300f0603551d240101ff040530038001ff", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* policyConstraints: 2^32, and 2^31 */
  { "a3283026300f0603551d130101ff040530030101ff30130603551d240101ff0409300780050100000000", TRUE, TRUE, -1, R_X509_KEY_USAGE_NONE, 0 },
  { "a3283026300f0603551d130101ff040530030101ff30130603551d240101ff0409300780050080000000", TRUE, TRUE, -1, R_X509_KEY_USAGE_NONE, 0 },
  /* policyConstraints: no INTEGER */
  { "a3233021300f0603551d130101ff040530030101ff300e0603551d240101ff040430028000", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* policyConstraints: a [0] that is constructed */
  { "a3263024300f0603551d130101ff040530030101ff30110603551d240101ff04073005a003020103", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* policyConstraints: in the wrong order */
  { "a3273025300f0603551d130101ff040530030101ff30120603551d240101ff04083006810101800103", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* policyConstraints: something more */
  { "a3273025300f0603551d130101ff040530030101ff30120603551d240101ff04083006800103820100", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* Extensions {} */
  { "a3023000", TRUE, FALSE, -1, R_X509_KEY_USAGE_NONE, 0 },
  /* no Extensions */
  { "a300", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* Extensions that are a SET */
  { "a3133111300f0603551d130101ff040530030101ff", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* a primitive [3] */
  { "83133011300f0603551d130101ff040530030101ff", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* something in front, and after */
  { "8400a3133011300f0603551d130101ff040530030101ff", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  { "a3133011300f0603551d130101ff040530030101ff8400", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* something after the Extensions */
  { "a32c3011300f0603551d130101ff040530030101ff301730150603551d1e0101ff040b3009a10730058203612e62", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* something malformed in place of the Extensions: a length that isn't the shortest one, an indefinite one, and
   * an element that is cut short */
  { "a381133011300f0603551d130101ff040530030101ff", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  { "a3803011300f0603551d130101ff040530030101ff0000", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  { "05", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* the same after extnValue, also of one that is unknown */
  { "a314301230100603551d130101ff040530030101ff05", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  { "a30e300c300a06022a03040302010505", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* critical after extnValue, and something else */
  { "a320301e300f0603551d130101ff040530030101ff300b06022a03040205000101ff", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  { "a3233021300f0603551d130101ff040530030101ff300e0603551d0f0404030202040101ff", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* something after what is in extnValue: an empty basicConstraints and one with cA, and the other way around */
  { "a3123010300e0603551d130407300030030101ff", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  { "a3123010300e0603551d13040730030101ff3000", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  { "a321301f300f0603551d130101ff040530030101ff300c0603551d0f04050302020400", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* basicConstraints: something after pathLen, a pathLen in front of cA, and one that is [2] */
  { "a315301330110603551d13040a30080101ff0201000500", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  { "a3133011300f0603551d13040830060201000101ff", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  { "a3133011300f0603551d13040830060101ff820100", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* keyUsage that is a [3] */
  { "a320301e300f0603551d130101ff040530030101ff300b0603551d0f040483020204", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* extKeyUsage: something that is no OID, and an element that is cut short */
  { "a32a3028300f0603551d130101ff040530030101ff30150603551d25040e300c06082b060105050703010500", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  { "a3283026300f0603551d130101ff040530030101ff30130603551d25040c300a86082b06010505070301", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  { "a32c302a300f0603551d130101ff040530030101ff30170603551d250410300e06082b0601050507030106082b06", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* subjectAltName: a name that is cut short, one that is no GeneralName, and one of the wrong form */
  { "a3273025300f0603551d130101ff040530030101ff30120603551d11040b30098203612e628205612e", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  { "a3283026300f0603551d130101ff040530030101ff30130603551d11040c300a8203612e620203612e62", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  { "a3233021300f0603551d130101ff040530030101ff300e0603551d1104073005a203612e62", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  { "a3233021300f0603551d130101ff040530030101ff300e0603551d11040730058903612e62", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* nameConstraints: a name that is no GeneralName */
  { "a32a3028300f0603551d130101ff040530030101ff30150603551d1e0101ff040b3009a10730050203612e62", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* authorityKeyIdentifier: a keyIdentifier, all that there can be, and nothing */
  { "a3223020300f0603551d130101ff040530030101ff300d0603551d23040630048002ccdd", TRUE, TRUE, -1, R_X509_KEY_USAGE_NONE, 0 },
  { "a32c302a300f0603551d130101ff040530030101ff30170603551d230410300e8002ccdda1058203612e62820101", TRUE, TRUE, -1, R_X509_KEY_USAGE_NONE, 0 },
  { "a31e301c300f0603551d130101ff040530030101ff30090603551d2304023000", TRUE, TRUE, -1, R_X509_KEY_USAGE_NONE, 0 },
  /* authorityKeyIdentifier: a SET, an OCTET STRING, something more, in the wrong order, and cut short */
  { "a3223020300f0603551d130101ff040530030101ff300d0603551d23040631048002ccdd", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  { "a3223020300f0603551d130101ff040530030101ff300d0603551d23040604048002ccdd", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  { "a3243022300f0603551d130101ff040530030101ff300f0603551d23040830068002ccdd0500", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  { "a3253023300f0603551d130101ff040530030101ff30100603551d23040930078201018002ccdd", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  { "a3233021300f0603551d130101ff040530030101ff300e0603551d23040730058002ccdd05", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* certificatePolicies: one without a policyIdentifier, and one that is cut short */
  { "a3223020300f0603551d130101ff040530030101ff300d0603551d200406300430020500", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  { "a3283026300f0603551d130101ff040530030101ff30130603551d20040c300a300406022a0330050602", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* policyMappings: one policy, three, and one that is no OID */
  { "a3243022300f0603551d130101ff040530030101ff300f0603551d2104083006300406022a03", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  { "a32c302a300f0603551d130101ff040530030101ff30170603551d210410300e300c06022a0306022a0406022a05", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  { "a3263024300f0603551d130101ff040530030101ff30110603551d21040a3008300606022a030500", FALSE, FALSE, 0, R_X509_KEY_USAGE_NONE, 0 },
  /* policies of an OID that has no string */
  { "a3323030300f0603551d130101ff040530030101ff301d0603551d200416301430080606690102030405300806062a8fffffff7f", TRUE, TRUE, -1, R_X509_KEY_USAGE_NONE, 0 },
};

RTEST_LOOP (rcryptocert, x509_extensions, RTEST_FAST, 0, R_N_ELEMENTS (r_test_cert_extensions))
{
  RCryptoCert * cert = r_test_cert_new_with ("", "", r_test_cert_extensions[__i].hex);

  r_assert_cmpint (cert != NULL, ==, r_test_cert_extensions[__i].loads);
  if (cert != NULL) {
    r_assert_cmpint (r_crypto_x509_cert_is_ca (cert), ==, r_test_cert_extensions[__i].ca);
    r_assert_cmpint (r_crypto_x509_cert_path_len (cert), ==, r_test_cert_extensions[__i].pathlen);
    r_assert_cmphex (r_crypto_x509_cert_key_usage (cert), ==, r_test_cert_extensions[__i].usage);
    r_assert_cmpuint (r_crypto_x509_cert_name_constraint_permitted_count (cert), ==, 0);
    r_assert_cmpuint (r_crypto_x509_cert_name_constraint_excluded_count (cert), ==,
        r_test_cert_extensions[__i].excluded);
    r_crypto_cert_unref (cert);
  }
}
RTEST_END;

enum {
  R_TEST_CERT_VERSION,
  R_TEST_CERT_SERIAL,
  R_TEST_CERT_ALGORITHM,
  R_TEST_CERT_ISSUER,
  R_TEST_CERT_VALIDITY,
  R_TEST_CERT_SUBJECT,
  R_TEST_CERT_KEY,
  R_TEST_CERT_EXTENSIONS,
  R_TEST_CERT_TBS_PARTS,
  R_TEST_CERT_SIGNATURE_ALGORITHM = R_TEST_CERT_TBS_PARTS,
  R_TEST_CERT_SIGNATURE,
  R_TEST_CERT_PARTS,
  R_TEST_CERT_ALGORITHMS        /* both of them, as they have to be the same */
};

/* A certificate with something else in place of one of its parts. */
static const struct { ruint8 certid, tbsid; ruint part; const rchar * hex; rboolean loads; } r_test_cert_parts[] = {
  { 0x30, 0x30, R_TEST_CERT_PARTS, "", TRUE },
  { 0x31, 0x30, R_TEST_CERT_PARTS, "", FALSE },
  { 0xa0, 0x30, R_TEST_CERT_PARTS, "", FALSE },
  { 0x30, 0x31, R_TEST_CERT_PARTS, "", FALSE },
  { 0x30, 0xa5, R_TEST_CERT_PARTS, "", FALSE },
  /* a version in a SEQUENCE, in a [1], two of them, none, and one that is a [2] */
  { 0x30, 0x30, R_TEST_CERT_VERSION, "3003020102", FALSE },
  { 0x30, 0x30, R_TEST_CERT_VERSION, "a103020102", FALSE },
  { 0x30, 0x30, R_TEST_CERT_VERSION, "a006020102020100", FALSE },
  { 0x30, 0x30, R_TEST_CERT_VERSION, "a000", FALSE },
  { 0x30, 0x30, R_TEST_CERT_VERSION, "a003820102", FALSE },
  { 0x30, 0x30, R_TEST_CERT_SERIAL, "820101", FALSE },
  { 0x30, 0x30, R_TEST_CERT_ALGORITHM, "310506032b6570", FALSE },
  { 0x30, 0x30, R_TEST_CERT_SIGNATURE_ALGORITHM, "310506032b6570", FALSE },
  /* a validity that is a SET, has a third time, and is of one */
  { 0x30, 0x30, R_TEST_CERT_VALIDITY, "311e170d3235303130313030303030305a170d3335303130313030303030305a", FALSE },
  { 0x30, 0x30, R_TEST_CERT_VALIDITY, "302d170d3235303130313030303030305a170d3335303130313030303030305a170d3236303130313030303030305a", FALSE },
  { 0x30, 0x30, R_TEST_CERT_VALIDITY, "300f170d3235303130313030303030305a", FALSE },
  /* a GeneralizedTime, and times that are a [23], a [24] and constructed */
  { 0x30, 0x30, R_TEST_CERT_VALIDITY, "3020170d3235303130313030303030305a180f32303335303130313030303030305a", TRUE },
  { 0x30, 0x30, R_TEST_CERT_VALIDITY, "301e970d3235303130313030303030305a170d3335303130313030303030305a", FALSE },
  { 0x30, 0x30, R_TEST_CERT_VALIDITY, "301e170d3235303130313030303030305a970d3335303130313030303030305a", FALSE },
  { 0x30, 0x30, R_TEST_CERT_VALIDITY, "3020170d3235303130313030303030305a980f32303335303130313030303030305a", FALSE },
  { 0x30, 0x30, R_TEST_CERT_VALIDITY, "301e370d3235303130313030303030305a170d3335303130313030303030305a", FALSE },
  /* a signature algorithm that is a constructed one, an OCTET STRING and a [6] */
  { 0x30, 0x30, R_TEST_CERT_ALGORITHMS, "300506032b6570", TRUE },
  { 0x30, 0x30, R_TEST_CERT_ALGORITHMS, "300526032b6570", FALSE },
  { 0x30, 0x30, R_TEST_CERT_ALGORITHMS, "300504032b6570", FALSE },
  { 0x30, 0x30, R_TEST_CERT_ALGORITHMS, "300586032b6570", FALSE },
  /* the same for RSASSA-PSS, with a salt of 32 bytes */
  { 0x30, 0x30, R_TEST_CERT_ALGORITHMS, "301206092a864886f70d01010a3005a203020120", TRUE },
  { 0x30, 0x30, R_TEST_CERT_ALGORITHMS, "301226092a864886f70d01010a3005a203020120", FALSE },
  { 0x30, 0x30, R_TEST_CERT_ALGORITHMS, "301204092a864886f70d01010a3005a203020120", FALSE },
  { 0x30, 0x30, R_TEST_CERT_ALGORITHMS, "301286092a864886f70d01010a3005a203020120", FALSE },
  /* a signature of 12 bits, of 7, and of none */
  { 0x30, 0x30, R_TEST_CERT_SIGNATURE, "0303040110", FALSE },
  { 0x30, 0x30, R_TEST_CERT_SIGNATURE, "03020180", FALSE },
  { 0x30, 0x30, R_TEST_CERT_SIGNATURE, "030100", FALSE },
  /* a signature that is a [3], and something after it */
  { 0x30, 0x30, R_TEST_CERT_SIGNATURE, "83020001", FALSE },
  { 0x30, 0x30, R_TEST_CERT_SIGNATURE, "030200010500", FALSE },
  { 0x30, 0x30, R_TEST_CERT_SIGNATURE, "03020001a30d300b30090603551d1304023000", FALSE },
  /* an attribute type with a UUID in it, and with a number of more than 64 octets */
  { 0x30, 0x30, R_TEST_CERT_SUBJECT, "301d311b301906146983ffffffffffffffffffffffffffffffffff7f0c0161", TRUE },
  { 0x30, 0x30, R_TEST_CERT_SUBJECT, "304b3149304706426981808080808080808080808080808080808080808080808080808080808080808080808080808080808080808080808080808080808080808080808080808080000c0161", FALSE },
};

static RCryptoCert *
r_test_cert_new_parts (ruint8 certid, ruint8 tbsid, ruint part, const rchar * with)
{
  static const rchar * const parts[R_TEST_CERT_PARTS] = {
    "a003020102", "020101", "300506032b6570", "300c310a300806035504030c0161",
    "301e170d3235303130313030303030305a170d3335303130313030303030305a", "300c310a300806035504030c0162",
    "302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    "a310300e300c0603551d13040530030101ff", "300506032b6570", "03020001",
  };
  RString * str[2];
  rchar * tbs, * hex, * content[2];
  RCryptoCert * cert;
  ruint8 * der;
  rsize size;
  ruint i;

  for (i = 0; i < R_N_ELEMENTS (str); i++)
    r_assert_cmpptr ((str[i] = r_string_new ("")), !=, NULL);
  for (i = 0; i < R_TEST_CERT_PARTS; i++)
    r_string_append (str[i < R_TEST_CERT_TBS_PARTS ? 0 : 1], i == part || (part == R_TEST_CERT_ALGORITHMS &&
          (i == R_TEST_CERT_ALGORITHM || i == R_TEST_CERT_SIGNATURE_ALGORITHM)) ? with : parts[i]);
  for (i = 0; i < R_N_ELEMENTS (str); i++)
    content[i] = r_string_free_keep (str[i]);
  tbs = r_test_cert_hex_element (tbsid, content[0]);
  r_assert_cmpptr ((hex = r_strprintf ("%s%s", tbs, content[1])), !=, NULL);
  r_free (tbs);
  tbs = r_test_cert_hex_element (certid, hex);
  r_free (hex);
  for (i = 0; i < R_N_ELEMENTS (content); i++)
    r_free (content[i]);

  r_assert_cmpptr ((der = r_str_hex_mem (tbs, &size)), !=, NULL);
  r_free (tbs);
  cert = r_crypto_x509_cert_new (der, size);
  r_free (der);
  return cert;
}

RTEST_LOOP (rcryptocert, x509_parts, RTEST_FAST, 0, R_N_ELEMENTS (r_test_cert_parts))
{
  RCryptoCert * cert = r_test_cert_new_parts (r_test_cert_parts[__i].certid, r_test_cert_parts[__i].tbsid,
      r_test_cert_parts[__i].part, r_test_cert_parts[__i].hex);

  r_assert_cmpint (cert != NULL, ==, r_test_cert_parts[__i].loads);
  if (cert != NULL)
    r_crypto_cert_unref (cert);
}
RTEST_END;

RTEST (rcryptocert, x509_uuid_oid, RTEST_FAST)
{
  static const rchar uuid[] = "2.25.340282366920938463463374607431768211455";
  RCryptoCert * cert = r_test_cert_new_parts (0x30, 0x30, R_TEST_CERT_SUBJECT,
      "301d311b301906146983ffffffffffffffffffffffffffffffffff7f0c0161");
  rchar * expected;

  r_assert_cmpptr (cert, !=, NULL);
  r_assert_cmpptr ((expected = r_strprintf ("%s=#0c0161", uuid)), !=, NULL);
  r_assert_cmpstr (r_crypto_x509_cert_subject (cert), ==, expected);
  r_free (expected);
  r_crypto_cert_unref (cert);

  /* certificatePolicies */
  r_assert_cmpptr ((cert = r_test_cert_new_with ("", "", "a325302330210603551d20041a3018301606146983ffffffffffffffffffffffffffffffffff7f")), !=, NULL);
  r_assert (r_crypto_x509_cert_has_policy (cert, uuid));
  r_test_cert_assert_export (cert, TRUE);
  r_crypto_cert_unref (cert);
}
RTEST_END;

/* A subjectAltName, the string of the name in it, and whether it is good for "a.b". */
static const struct { const rchar * hex, * str; rboolean host; } r_test_cert_names[] = {
  { "a3123010300e0603551d11040730058203612e62", "a.b", TRUE },
  { "a3133011300f0603551d11040830068204612e6200", NULL, FALSE },
  { "a314301230100603551d11040930078205612e620063", NULL, FALSE },
  { "a314301230100603551d110409300781057840612e62", "x@a.b", FALSE },
  { "a316301430120603551d11040b300981077840612e620063", NULL, FALSE },
  { "a31b301930170603551d110410300e860c68747470733a2f2f612e622f", "https://a.b/", FALSE },
  { "a31d301b30190603551d1104123010860e68747470733a2f2f612e6200632f", NULL, FALSE },
  { "a30f300d300b0603551d11040430028200", "", FALSE },
};

RTEST_LOOP (rcryptocert, x509_name_with_nul, RTEST_FAST, 0, R_N_ELEMENTS (r_test_cert_names))
{
  RCryptoCert * cert;
  const RX509GeneralName * gn;

  r_assert_cmpptr ((cert = r_test_cert_new_with ("", "", r_test_cert_names[__i].hex)), !=, NULL);
  r_assert_cmpuint (r_crypto_x509_cert_subject_alt_name_count (cert), ==, 1);
  r_assert_cmpptr ((gn = r_crypto_x509_cert_subject_alt_name (cert, 0)), !=, NULL);
  r_assert_cmpstr (r_x509_general_name_as_string (gn), ==, r_test_cert_names[__i].str);
  r_assert_cmpint (r_crypto_x509_cert_verify_host (cert, "a.b"), ==, r_test_cert_names[__i].host);
  r_test_cert_assert_export (cert, TRUE);
  r_crypto_cert_unref (cert);
}
RTEST_END;

static const struct { const rchar * der, * serial; ruint64 number; } r_test_cert_serials[] = {
  { "020100", "00", 0 },
  { "02020080", "80", 0x80 },
  { "0214" "7f02030405060708090a0b0c0d0e0f1011121314", "7f02030405060708090a0b0c0d0e0f1011121314",
      RUINT64_CONSTANT (0x0d0e0f1011121314) },
  { "0216" "00ff030405060708090a0b0c0d0e0f10111213141516", "ff030405060708090a0b0c0d0e0f10111213141516",
      RUINT64_CONSTANT (0x0f10111213141516) },
  { "0200", NULL, 0 },
};

RTEST_LOOP (rcryptocert, x509_serial, RTEST_FAST, 0, R_N_ELEMENTS (r_test_cert_serials))
{
  RCryptoCert * cert = r_test_cert_new_parts (0x30, 0x30, R_TEST_CERT_SERIAL, r_test_cert_serials[__i].der);
  const ruint8 * serial;
  rchar * hex;
  rsize size;

  r_assert_cmpint (cert != NULL, ==, r_test_cert_serials[__i].serial != NULL);
  if (cert != NULL) {
    r_assert_cmpptr ((serial = r_crypto_x509_cert_serial (cert, &size)), !=, NULL);
    r_assert_cmpptr ((hex = r_str_mem_hex (serial, size)), !=, NULL);
    r_assert_cmpstr (hex, ==, r_test_cert_serials[__i].serial);
    r_free (hex);
    r_assert_cmpuint (r_crypto_x509_cert_serial_number (cert), ==, r_test_cert_serials[__i].number);
    r_test_cert_assert_export (cert, TRUE);
    r_crypto_cert_unref (cert);
  }
}
RTEST_END;

/* NULL without memory for it. */
static ruint8 *
r_test_cert_dup_export (const RCryptoCert * cert, rsize * size)
{
  RAsn1BinEncoder * enc;
  ruint8 * ret = NULL;

  if ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)) != NULL) {
    if (r_crypto_cert_export (cert, enc) == R_CRYPTO_OK)
      ret = r_asn1_bin_encoder_get_data (enc, size);
    r_asn1_bin_encoder_unref (enc);
  }
  return ret;
}

/* Something left out may be what the certificate isn't good for, so there is all of it or no
 * certificate. */
RTEST_LOOP (rcryptocert, x509_out_of_memory, RTEST_FAST, 0, R_N_ELEMENTS (r_test_oom_maxes))
{
  static const rchar hex[] = "810200aa" "820200bb" "a38194308191"
    /* authorityKeyIdentifier { 0102, CN=a, 5 }, subjectKeyIdentifier 0304 */
    "30220603551d23041b301980020102a110a40e300c310a300806035504030c0161820105"
    "300b0603551d0e040404020304"
    /* certificatePolicies 1.2.3.4 and 1.2.3.5, policyMappings 1.2.3.4 to 1.2.3.6 */
    "30170603551d200410300e300506032a0304300506032a0305"
    "30150603551d21040e300c300a06032a030406032a0306"
    /* subjectAltName a.b and c.d, nameConstraints { permitted .a, excluded .b } */
    "30130603551d11040c300a8203612e628203632e64"
    "30190603551d1e04123010a006300482022e61a106300482022e62";
  RCryptoCert * cert;
  const RX509GeneralName * gn;
  const rchar * from, * to;
  const ruint8 * id;
  ruint8 * der, * all, * some;
  rsize dersize, allsize, somesize, idsize;
  ruint n, failed;

  r_assert_cmpptr ((cert = r_test_cert_new_with ("", "", hex)), !=, NULL);
  r_assert_cmpptr ((der = r_crypto_cert_dup_data (cert, &dersize)), !=, NULL);
  r_assert_cmpptr ((all = r_test_cert_dup_export (cert, &allsize)), !=, NULL);

  r_test_oom_install ();
  r_test_oom_max = r_test_oom_maxes[__i];
  n = 0;
  do {
    r_test_oom_arm (n++);
    some = r_test_cert_dup_export (cert, &somesize);
    failed = r_test_oom_disarm ();

    if (failed == 0)
      r_assert_cmpptr (some, !=, NULL);
    if (some != NULL)
      r_assert_cmpmemsize (some, somesize, ==, all, allsize);
    r_free (some);
  } while (failed > 0);
  r_crypto_cert_unref (cert);
  r_free (all);

  n = 0;
  do {
    r_test_oom_arm (n++);
    cert = r_crypto_x509_cert_new (der, dersize);
    failed = r_test_oom_disarm ();

    if (failed == 0)
      r_assert_cmpptr (cert, !=, NULL);
    if (cert == NULL)
      continue;

    r_assert_cmpstr (r_crypto_x509_cert_issuer (cert), ==, "CN=a");
    r_assert_cmpstr (r_crypto_x509_cert_subject (cert), ==, "CN=b");
    r_test_cert_assert_unique_ids (cert, "aa", "bb");
    r_assert_cmpptr ((id = r_crypto_x509_cert_authority_key_id (cert, &idsize)), !=, NULL);
    r_assert_cmpmemsize (id, idsize, ==, "\x01\x02", 2);
    r_assert_cmpuint (r_crypto_x509_cert_authority_cert_issuer_count (cert), ==, 1);
    r_assert_cmpptr ((gn = r_crypto_x509_cert_authority_cert_issuer (cert, 0)), !=, NULL);
    r_assert_cmpstr (r_x509_general_name_as_dn (gn), ==, "CN=a");
    r_assert_cmpptr ((id = r_crypto_x509_cert_subject_key_id (cert, &idsize)), !=, NULL);
    r_assert_cmpmemsize (id, idsize, ==, "\x03\x04", 2);
    r_assert (r_crypto_x509_cert_has_policy (cert, "1.2.3.4"));
    r_assert (r_crypto_x509_cert_has_policy (cert, "1.2.3.5"));
    r_assert_cmpuint (r_crypto_x509_cert_policy_mapping_count (cert), ==, 1);
    r_assert (r_crypto_x509_cert_policy_mapping (cert, 0, &from, &to));
    r_assert_cmpstr (from, ==, "1.2.3.4");
    r_assert_cmpstr (to, ==, "1.2.3.6");
    r_assert_cmpuint (r_crypto_x509_cert_subject_alt_name_count (cert), ==, 2);
    r_assert (r_crypto_x509_cert_verify_host (cert, "a.b"));
    r_assert (r_crypto_x509_cert_verify_host (cert, "c.d"));
    r_assert_cmpuint (r_crypto_x509_cert_name_constraint_permitted_count (cert), ==, 1);
    r_assert_cmpptr ((gn = r_crypto_x509_cert_name_constraint_permitted (cert, 0)), !=, NULL);
    r_assert_cmpstr (r_x509_general_name_as_string (gn), ==, ".a");
    r_assert_cmpuint (r_crypto_x509_cert_name_constraint_excluded_count (cert), ==, 1);
    r_assert_cmpptr ((gn = r_crypto_x509_cert_name_constraint_excluded (cert, 0)), !=, NULL);
    r_assert_cmpstr (r_x509_general_name_as_string (gn), ==, ".b");
    r_crypto_cert_unref (cert);
  } while (failed > 0);
  r_test_oom_uninstall ();

  r_free (der);
}
RTEST_END;

/* Self-signed with ECDSA and a P-256 key, made with openssl. */
static const rchar pem_p256_root[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIIBTTCB9aADAgECAhQVxurneZMwM5mqLBwudaU/Trj7ozAKBggqhkjOPQQDAjAU\n"
  "MRIwEAYDVQQDDAlybGliIHJvb3QwIBcNMTUwMTAxMDAwMDAwWhgPMjEyNTAxMDEw\n"
  "MDAwMDBaMBQxEjAQBgNVBAMMCXJsaWIgcm9vdDBZMBMGByqGSM49AgEGCCqGSM49\n"
  "AwEHA0IABPYbr/Zrva/mXr2z5bw/t1qhan1JQAyih2mzYjz8/18pthp7s8HwVaqA\n"
  "FJhmeujnAzLBxSjrR8IShnByG/tdE+2jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYD\n"
  "VR0PAQH/BAQDAgIEMAoGCCqGSM49BAMCA0cAMEQCIFKoiPorxro7IgjQaENcLOLJ\n"
  "6a9XDq2h9dea5ElyX3C8AiA4NGsAAz9HwI91mQCV/qbhdh62+0mbnFjtkMwQ45ga\n"
  "EA==\n"
  "-----END CERTIFICATE-----\n";

/* A key of another type can't have made the signature, which is something else than a signature
 * that isn't good. */
RTEST (rcryptocert, x509_issuer_key_type, RTEST_FAST)
{
  static const rchar * const pems[] = { rtest_root_pem, pem_p256_root, rtest_ed448_root_pem, pem_pss_default };
  static const RCryptoAlgorithm algos[] = {
    R_CRYPTO_ALGO_RSA, R_CRYPTO_ALGO_ECDSA, R_CRYPTO_ALGO_ED448, R_CRYPTO_ALGO_RSA };
  RCryptoCert * certs[R_N_ELEMENTS (pems)];
  rsize i, j;

  for (i = 0; i < R_N_ELEMENTS (pems); i++)
    r_assert_cmpptr ((certs[i] = cert_of (pems[i])), !=, NULL);
  for (i = 0; i < R_N_ELEMENTS (pems); i++) {
    for (j = 0; j < R_N_ELEMENTS (pems); j++) {
      r_assert_cmpint (r_crypto_x509_cert_verify_signature (certs[i], certs[j]), ==,
          i == j ? R_CRYPTO_OK : algos[i] == algos[j] ? R_CRYPTO_VERIFY_FAILED : R_CRYPTO_WRONG_TYPE);
    }
  }
  for (i = 0; i < R_N_ELEMENTS (pems); i++)
    r_crypto_cert_unref (certs[i]);
}
RTEST_END;

/* RSASSA-PSS needs an RSA key, and the padding set on a key doesn't matter. */
RTEST (rcryptocert, x509_rsassa_pss_issuer_key, RTEST_FAST)
{
  RCryptoCert * cert, * ec, * rsa;
  RCryptoKey * pk;

  r_assert_cmpptr ((cert = cert_of (pem_pss_default)), !=, NULL);
  r_assert_cmpptr ((ec = cert_of (rtest_ed448_root_pem)), !=, NULL);
  r_assert_cmpptr ((rsa = cert_of (rtest_root_pem)), !=, NULL);
  r_assert_cmpint (r_crypto_x509_cert_verify_signature (cert, ec), ==, R_CRYPTO_WRONG_TYPE);

  r_assert_cmpptr ((pk = r_crypto_cert_get_public_key (rsa)), !=, NULL);
  r_assert (r_rsa_pub_key_set_padding (pk, R_RSA_PADDING_PKCS1_V21));
  r_crypto_key_unref (pk);
  r_assert_cmpint (r_crypto_x509_cert_verify_signature (rsa, rsa), ==, R_CRYPTO_OK);

  r_crypto_cert_unref (cert);
  r_crypto_cert_unref (ec);
  r_crypto_cert_unref (rsa);
}
RTEST_END;

/* With each type of key, and signature. Most have a critical basicConstraints, and that isn't kept. */
RTEST (rcryptocert, x509_export, RTEST_FAST)
{
  static const struct { const rchar * pem; rboolean again; } cases[] = {
    { rtest_root_pem, FALSE }, { rtest_leaf_pem, FALSE }, { pem_p256_root, FALSE }, { rtest_ed448_root_pem, FALSE },
    { pem_pss_any, TRUE }, { pem_pss_sha256, TRUE }, { pem_pss_default, TRUE }, { pem_pss_mixed, TRUE },
  };
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    RCryptoCert * cert;
    ruint8 * der, * more;
    rsize size;

    r_assert_cmpptr ((cert = cert_of (cases[i].pem)), !=, NULL);
    r_assert_cmpptr ((der = r_crypto_cert_dup_data (cert, &size)), !=, NULL);
    r_test_cert_assert_export (cert, cases[i].again);
    r_crypto_cert_unref (cert);

    /* No more than that, if there is more in the data. */
    r_assert_cmpptr ((more = r_malloc0 (size + 8)), !=, NULL);
    r_memcpy (more, der, size);
    r_assert_cmpptr ((cert = r_crypto_x509_cert_new_take (more, size + 8)), !=, NULL);
    r_test_cert_assert_data (cert, der, size);
    r_test_cert_assert_export (cert, cases[i].again);
    r_crypto_cert_unref (cert);
    r_free (der);
  }
}
RTEST_END;

/* The key in the certificate is one of RSA, whatever it is signed with. */
static const struct { const rchar * oid, * params; rboolean again; } r_test_cert_signed_with[] = {
  { R_RSA_OID_MD5_WITH_RSA, "0500", TRUE },
  { R_RSA_OID_SHA1_WITH_RSA, "0500", TRUE },
  { R_RSA_OID_SHA224_WITH_RSA, "0500", TRUE },
  { R_RSA_OID_SHA256_WITH_RSA, "0500", TRUE },
  { R_RSA_OID_SHA384_WITH_RSA, "0500", TRUE },
  { R_RSA_OID_SHA512_WITH_RSA, "0500", TRUE },
  { R_X9CM_OID_DSA_WITH_SHA1, "", TRUE },
  { R_ECDSA_OID_SHA1, "", TRUE },
  { R_ECDSA_OID_SHA224, "", TRUE },
  { R_ECDSA_OID_SHA256, "", TRUE },
  { R_ECDSA_OID_SHA384, "", TRUE },
  { R_ECDSA_OID_SHA512, "", TRUE },
  { R_RFC8410_OID_ED25519, "", TRUE },
  { R_RFC8410_OID_ED448, "", TRUE },
  { R_RSA_OID_RSASSA_PSS, "3005a203020120", TRUE },
  /* Other ways to write what is one of the above */
  { R_RSA_OID_SHA256_WITH_RSA, "", FALSE },
  { R_ECDSA_OID_SHA256, "0500", FALSE },
  { R_OIW_SECSIG_OID_SHA1_RSA, "0500", FALSE },
};

RTEST_LOOP (rcryptocert, x509_export_signed_with, RTEST_FAST, 0, R_N_ELEMENTS (r_test_cert_signed_with))
{
  static const ruint8 sig[128] = { 0x01 };
  RCryptoCert * cert;
  ruint8 * tbs, * params = NULL;
  rsize tbssize, paramsize = 0;

  if (*r_test_cert_signed_with[__i].params != 0)
    r_assert_cmpptr ((params = r_str_hex_mem (r_test_cert_signed_with[__i].params, &paramsize)), !=, NULL);
  r_assert_cmpptr ((cert = r_test_cert_new_with ("", "", "a310300e300c0603551d13040530030101ff")), !=, NULL);
  tbs = r_test_cert_dup_tbs (cert, r_test_cert_signed_with[__i].oid, params, paramsize, &tbssize);
  r_crypto_cert_unref (cert);

  r_assert_cmpptr ((cert = r_test_cert_new_signed (tbs, tbssize, r_test_cert_signed_with[__i].oid,
          params, paramsize, sig, sizeof (sig))), !=, NULL);
  r_test_cert_assert_export (cert, r_test_cert_signed_with[__i].again);
  r_crypto_cert_unref (cert);
  r_free (params);
  r_free (tbs);
}
RTEST_END;
