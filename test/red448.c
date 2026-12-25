#include <rlib/rcrypto.h>
#include "oomhook.h"

/* RFC 8032 §7.4 Ed448 test vectors. Pure Ed448 (empty context). */

/* "Blank" - empty message. */
static const ruint8 t1_seed[57] = {
  0x6c, 0x82, 0xa5, 0x62, 0xcb, 0x80, 0x8d, 0x10,
  0xd6, 0x32, 0xbe, 0x89, 0xc8, 0x51, 0x3e, 0xbf,
  0x6c, 0x92, 0x9f, 0x34, 0xdd, 0xfa, 0x8c, 0x9f,
  0x63, 0xc9, 0x96, 0x0e, 0xf6, 0xe3, 0x48, 0xa3,
  0x52, 0x8c, 0x8a, 0x3f, 0xcc, 0x2f, 0x04, 0x4e,
  0x39, 0xa3, 0xfc, 0x5b, 0x94, 0x49, 0x2f, 0x8f,
  0x03, 0x2e, 0x75, 0x49, 0xa2, 0x00, 0x98, 0xf9,
  0x5b,
};
static const ruint8 t1_pub[57] = {
  0x5f, 0xd7, 0x44, 0x9b, 0x59, 0xb4, 0x61, 0xfd,
  0x2c, 0xe7, 0x87, 0xec, 0x61, 0x6a, 0xd4, 0x6a,
  0x1d, 0xa1, 0x34, 0x24, 0x85, 0xa7, 0x0e, 0x1f,
  0x8a, 0x0e, 0xa7, 0x5d, 0x80, 0xe9, 0x67, 0x78,
  0xed, 0xf1, 0x24, 0x76, 0x9b, 0x46, 0xc7, 0x06,
  0x1b, 0xd6, 0x78, 0x3d, 0xf1, 0xe5, 0x0f, 0x6c,
  0xd1, 0xfa, 0x1a, 0xbe, 0xaf, 0xe8, 0x25, 0x61,
  0x80,
};
static const ruint8 t1_sig[114] = {
  0x53, 0x3a, 0x37, 0xf6, 0xbb, 0xe4, 0x57, 0x25,
  0x1f, 0x02, 0x3c, 0x0d, 0x88, 0xf9, 0x76, 0xae,
  0x2d, 0xfb, 0x50, 0x4a, 0x84, 0x3e, 0x34, 0xd2,
  0x07, 0x4f, 0xd8, 0x23, 0xd4, 0x1a, 0x59, 0x1f,
  0x2b, 0x23, 0x3f, 0x03, 0x4f, 0x62, 0x82, 0x81,
  0xf2, 0xfd, 0x7a, 0x22, 0xdd, 0xd4, 0x7d, 0x78,
  0x28, 0xc5, 0x9b, 0xd0, 0xa2, 0x1b, 0xfd, 0x39,
  0x80, 0xff, 0x0d, 0x20, 0x28, 0xd4, 0xb1, 0x8a,
  0x9d, 0xf6, 0x3e, 0x00, 0x6c, 0x5d, 0x1c, 0x2d,
  0x34, 0x5b, 0x92, 0x5d, 0x8d, 0xc0, 0x0b, 0x41,
  0x04, 0x85, 0x2d, 0xb9, 0x9a, 0xc5, 0xc7, 0xcd,
  0xda, 0x85, 0x30, 0xa1, 0x13, 0xa0, 0xf4, 0xdb,
  0xb6, 0x11, 0x49, 0xf0, 0x5a, 0x73, 0x63, 0x26,
  0x8c, 0x71, 0xd9, 0x58, 0x08, 0xff, 0x2e, 0x65,
  0x26, 0x00,
};

/* "1 octet" - one-byte message 0x03. */
static const ruint8 t2_seed[57] = {
  0xc4, 0xea, 0xb0, 0x5d, 0x35, 0x70, 0x07, 0xc6,
  0x32, 0xf3, 0xdb, 0xb4, 0x84, 0x89, 0x92, 0x4d,
  0x55, 0x2b, 0x08, 0xfe, 0x0c, 0x35, 0x3a, 0x0d,
  0x4a, 0x1f, 0x00, 0xac, 0xda, 0x2c, 0x46, 0x3a,
  0xfb, 0xea, 0x67, 0xc5, 0xe8, 0xd2, 0x87, 0x7c,
  0x5e, 0x3b, 0xc3, 0x97, 0xa6, 0x59, 0x94, 0x9e,
  0xf8, 0x02, 0x1e, 0x95, 0x4e, 0x0a, 0x12, 0x27,
  0x4e,
};
static const ruint8 t2_pub[57] = {
  0x43, 0xba, 0x28, 0xf4, 0x30, 0xcd, 0xff, 0x45,
  0x6a, 0xe5, 0x31, 0x54, 0x5f, 0x7e, 0xcd, 0x0a,
  0xc8, 0x34, 0xa5, 0x5d, 0x93, 0x58, 0xc0, 0x37,
  0x2b, 0xfa, 0x0c, 0x6c, 0x67, 0x98, 0xc0, 0x86,
  0x6a, 0xea, 0x01, 0xeb, 0x00, 0x74, 0x28, 0x02,
  0xb8, 0x43, 0x8e, 0xa4, 0xcb, 0x82, 0x16, 0x9c,
  0x23, 0x51, 0x60, 0x62, 0x7b, 0x4c, 0x3a, 0x94,
  0x80,
};
static const ruint8 t2_msg[1] = { 0x03 };
/* "11 octets" - 11-byte message. Exercises the absorb path across
 * the SHAKE256 rate boundary indirectly via the longer dom4 + R + A
 * + msg input to the second hash. */
static const ruint8 t3_seed[57] = {
  0xcd, 0x23, 0xd2, 0x4f, 0x71, 0x42, 0x74, 0xe7,
  0x44, 0x34, 0x32, 0x37, 0xb9, 0x32, 0x90, 0xf5,
  0x11, 0xf6, 0x42, 0x5f, 0x98, 0xe6, 0x44, 0x59,
  0xff, 0x20, 0x3e, 0x89, 0x85, 0x08, 0x3f, 0xfd,
  0xf6, 0x05, 0x00, 0x55, 0x3a, 0xbc, 0x0e, 0x05,
  0xcd, 0x02, 0x18, 0x4b, 0xdb, 0x89, 0xc4, 0xcc,
  0xd6, 0x7e, 0x18, 0x79, 0x51, 0x26, 0x7e, 0xb3,
  0x28,
};
static const ruint8 t3_pub[57] = {
  0xdc, 0xea, 0x9e, 0x78, 0xf3, 0x5a, 0x1b, 0xf3,
  0x49, 0x9a, 0x83, 0x1b, 0x10, 0xb8, 0x6c, 0x90,
  0xaa, 0xc0, 0x1c, 0xd8, 0x4b, 0x67, 0xa0, 0x10,
  0x9b, 0x55, 0xa3, 0x6e, 0x93, 0x28, 0xb1, 0xe3,
  0x65, 0xfc, 0xe1, 0x61, 0xd7, 0x1c, 0xe7, 0x13,
  0x1a, 0x54, 0x3e, 0xa4, 0xcb, 0x5f, 0x7e, 0x9f,
  0x1d, 0x8b, 0x00, 0x69, 0x64, 0x47, 0x00, 0x14,
  0x00,
};
static const ruint8 t3_msg[11] = {
  0x0c, 0x3e, 0x54, 0x40, 0x74, 0xec, 0x63, 0xb0,
  0x26, 0x5e, 0x0c,
};
static const ruint8 t3_sig[114] = {
  0x1f, 0x0a, 0x88, 0x88, 0xce, 0x25, 0xe8, 0xd4,
  0x58, 0xa2, 0x11, 0x30, 0x87, 0x9b, 0x84, 0x0a,
  0x90, 0x89, 0xd9, 0x99, 0xaa, 0xba, 0x03, 0x9e,
  0xaf, 0x3e, 0x3a, 0xfa, 0x09, 0x0a, 0x09, 0xd3,
  0x89, 0xdb, 0xa8, 0x2c, 0x4f, 0xf2, 0xae, 0x8a,
  0xc5, 0xcd, 0xfb, 0x7c, 0x55, 0xe9, 0x4d, 0x5d,
  0x96, 0x1a, 0x29, 0xfe, 0x01, 0x09, 0x94, 0x1e,
  0x00, 0xb8, 0xdb, 0xde, 0xea, 0x6d, 0x3b, 0x05,
  0x10, 0x68, 0xdf, 0x72, 0x54, 0xc0, 0xcd, 0xc1,
  0x29, 0xcb, 0xe6, 0x2d, 0xb2, 0xdc, 0x95, 0x7d,
  0xbb, 0x47, 0xb5, 0x1f, 0xd3, 0xf2, 0x13, 0xfb,
  0x86, 0x98, 0xf0, 0x64, 0x77, 0x42, 0x50, 0xa5,
  0x02, 0x89, 0x61, 0xc9, 0xbf, 0x8f, 0xfd, 0x97,
  0x3f, 0xe5, 0xd5, 0xc2, 0x06, 0x49, 0x2b, 0x14,
  0x0e, 0x00,
};

static const ruint8 t2_sig[114] = {
  0x26, 0xb8, 0xf9, 0x17, 0x27, 0xbd, 0x62, 0x89,
  0x7a, 0xf1, 0x5e, 0x41, 0xeb, 0x43, 0xc3, 0x77,
  0xef, 0xb9, 0xc6, 0x10, 0xd4, 0x8f, 0x23, 0x35,
  0xcb, 0x0b, 0xd0, 0x08, 0x78, 0x10, 0xf4, 0x35,
  0x25, 0x41, 0xb1, 0x43, 0xc4, 0xb9, 0x81, 0xb7,
  0xe1, 0x8f, 0x62, 0xde, 0x8c, 0xcd, 0xf6, 0x33,
  0xfc, 0x1b, 0xf0, 0x37, 0xab, 0x7c, 0xd7, 0x79,
  0x80, 0x5e, 0x0d, 0xbc, 0xc0, 0xaa, 0xe1, 0xcb,
  0xce, 0xe1, 0xaf, 0xb2, 0xe0, 0x27, 0xdf, 0x36,
  0xbc, 0x04, 0xdc, 0xec, 0xbf, 0x15, 0x43, 0x36,
  0xc1, 0x9f, 0x0a, 0xf7, 0xe0, 0xa6, 0x47, 0x29,
  0x05, 0xe7, 0x99, 0xf1, 0x95, 0x3d, 0x2a, 0x0f,
  0xf3, 0x34, 0x8a, 0xb2, 0x1a, 0xa4, 0xad, 0xaf,
  0xd1, 0xd2, 0x34, 0x44, 0x1c, 0xf8, 0x07, 0xc0,
  0x3a, 0x00,
};

#define RUN_RFC_VECTOR(seed_, pub_, msg_, msgsize_, sig_) do { \
  RCryptoKey * priv, * pub_k; \
  const ruint8 * pub_borrow = NULL; \
  rsize pub_size = 0; \
  ruint8 sig_out[114]; \
  rsize sig_outsize = sizeof (sig_out); \
  priv = r_ed448_priv_key_new (seed_, 57); \
  r_assert_cmpptr (priv, !=, NULL); \
  r_assert (r_ed448_key_get_pub (priv, &pub_borrow, &pub_size)); \
  r_assert_cmpuint (pub_size, ==, 57); \
  r_assert_cmpmem (pub_borrow, ==, pub_, 57); \
  r_assert_cmpint (r_ed448_sign (priv, msg_, msgsize_, sig_out, &sig_outsize), \
      ==, R_CRYPTO_OK); \
  r_assert_cmpuint (sig_outsize, ==, 114); \
  r_assert_cmpmem (sig_out, ==, sig_, 114); \
  pub_k = r_ed448_pub_key_new (pub_, 57); \
  r_assert_cmpptr (pub_k, !=, NULL); \
  r_assert_cmpint (r_ed448_verify (pub_k, msg_, msgsize_, sig_, 114), \
      ==, R_CRYPTO_OK); \
  r_crypto_key_unref (priv); \
  r_crypto_key_unref (pub_k); \
} while (0)

RTEST (red448, rfc8032_test1_empty, RTEST_FAST)
{
  RUN_RFC_VECTOR (t1_seed, t1_pub, NULL, 0, t1_sig);
}
RTEST_END;

RTEST (red448, rfc8032_test2_one_byte, RTEST_FAST)
{
  RUN_RFC_VECTOR (t2_seed, t2_pub, t2_msg, sizeof (t2_msg), t2_sig);
}
RTEST_END;

RTEST (red448, rfc8032_test3_11_octets, RTEST_FAST)
{
  RUN_RFC_VECTOR (t3_seed, t3_pub, t3_msg, sizeof (t3_msg), t3_sig);
}
RTEST_END;

RTEST (red448, verify_pub_at_low_order_point_fails, RTEST_FAST)
{
  /* Encoded all-zero bytes decodes to (x = 0, y = 1) - the
   * group identity, an order-1 small-subgroup point on
   * edwards448. RFC 8032 §5.2.7 doesn't require rejecting it at
   * decode time; the cofactored verify equation makes [4]kA == O
   * for any k, so verifying ANY otherwise-valid signature against
   * this public key reduces to [4]SB == [4]R, which fails for
   * the (R, S) pair we re-use from test 2. */
  ruint8 small_order_pub[57] = { 0 };
  RCryptoKey * pub;
  RCryptoResult ret;

  small_order_pub[0] = 0x01;     /* y = 1, sign(x) = 0. */
  pub = r_ed448_pub_key_new (small_order_pub, 57);
  r_assert_cmpptr (pub, !=, NULL);
  ret = r_ed448_verify (pub, t2_msg, sizeof (t2_msg), t2_sig, 114);
  r_assert_cmpint (ret, ==, R_CRYPTO_VERIFY_FAILED);
  r_crypto_key_unref (pub);
}
RTEST_END;

RTEST (red448, rejects_non_canonical_last_octet, RTEST_FAST)
{
  ruint8 pub[57], sig[114];
  RCryptoKey * key;
  ruint b;

  /* RFC 8032 5.2.3: the low seven bits of the last octet belong to y, and
   * any of them set makes y >= p. */
  for (b = 0; b < 7; b++) {
    r_memcpy (pub, t2_pub, sizeof (pub));
    pub[56] |= (ruint8) (1u << b);
    r_assert_cmpptr (r_ed448_pub_key_new (pub, sizeof (pub)), ==, NULL);
  }

  r_assert_cmpptr ((key = r_ed448_pub_key_new (t2_pub, sizeof (t2_pub))), !=, NULL);
  r_memcpy (sig, t2_sig, sizeof (sig));
  sig[56] |= 0x01;
  r_assert_cmpint (r_ed448_verify (key, t2_msg, sizeof (t2_msg), sig, sizeof (sig)),
      ==, R_CRYPTO_INVAL);
  r_crypto_key_unref (key);
}
RTEST_END;

RTEST (red448, verify_rejects_tampered_signature, RTEST_FAST)
{
  RCryptoKey * pub = r_ed448_pub_key_new (t2_pub, 57);
  ruint8 bad_sig[114];
  RCryptoResult ret;

  r_assert_cmpptr (pub, !=, NULL);

  r_memcpy (bad_sig, t2_sig, 114);
  bad_sig[0] ^= 1;
  ret = r_ed448_verify (pub, t2_msg, sizeof (t2_msg), bad_sig, 114);
  r_assert (ret == R_CRYPTO_INVAL || ret == R_CRYPTO_VERIFY_FAILED);

  r_memcpy (bad_sig, t2_sig, 114);
  bad_sig[70] ^= 1;
  ret = r_ed448_verify (pub, t2_msg, sizeof (t2_msg), bad_sig, 114);
  r_assert (ret == R_CRYPTO_INVAL || ret == R_CRYPTO_VERIFY_FAILED);

  /* y = 2 is canonical but not on the curve: malformed on every backend. */
  r_memcpy (bad_sig, t2_sig, 114);
  r_memset (bad_sig, 0, 57);
  bad_sig[0] = 2;
  r_assert_cmpint (r_ed448_verify (pub, t2_msg, sizeof (t2_msg), bad_sig, 114),
      ==, R_CRYPTO_INVAL);

  /* y = 1 is the neutral element, x = 0, which has no negative. */
  bad_sig[0] = 1;
  bad_sig[56] = 0x80;
  r_assert_cmpint (r_ed448_verify (pub, t2_msg, sizeof (t2_msg), bad_sig, 114),
      ==, R_CRYPTO_INVAL);

  r_crypto_key_unref (pub);
}
RTEST_END;

RTEST (red448, verify_rejects_tampered_message, RTEST_FAST)
{
  RCryptoKey * pub = r_ed448_pub_key_new (t2_pub, 57);
  ruint8 bad_msg[1] = { 0x04 };

  r_assert_cmpptr (pub, !=, NULL);
  r_assert_cmpint (r_ed448_verify (pub, bad_msg, sizeof (bad_msg),
        t2_sig, 114), ==, R_CRYPTO_VERIFY_FAILED);
  r_crypto_key_unref (pub);
}
RTEST_END;

RTEST (red448, verify_rejects_malleable_S, RTEST_FAST)
{
  /* S' = S + L is congruent mod L but not in canonical range
   * [0, L). RFC 8032 §5.2.7 requires rejection. L in LE bytes: */
  static const ruint8 L_le[57] = {
    0xf3, 0x44, 0x58, 0xab, 0x92, 0xc2, 0x78, 0x23,
    0x55, 0x8f, 0xc5, 0x8d, 0x72, 0xc2, 0x6c, 0x21,
    0x90, 0x36, 0xd6, 0xae, 0x49, 0xdb, 0x4e, 0xc4,
    0xe9, 0x23, 0xca, 0x7c, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f,
    0x00,
  };
  RCryptoKey * pub = r_ed448_pub_key_new (t2_pub, 57);
  ruint8 mal_sig[114];
  rsize i;
  ruint16 carry = 0;

  r_assert_cmpptr (pub, !=, NULL);
  r_memcpy (mal_sig, t2_sig, 114);
  /* mal_sig.S += L (LE add). */
  for (i = 0; i < 57; i++) {
    ruint16 sum = (ruint16)mal_sig[57 + i] + L_le[i] + carry;
    mal_sig[57 + i] = (ruint8)(sum & 0xff);
    carry = (ruint16)(sum >> 8);
  }
  r_assert_cmpint (r_ed448_verify (pub, t2_msg, sizeof (t2_msg),
        mal_sig, 114), ==, R_CRYPTO_INVAL);
  r_crypto_key_unref (pub);
}
RTEST_END;

/* RFC 8032 5.2.3: what is and isn't a point on the curve */
static const struct {
  const rchar * pub;
  rboolean ok;
} ed448_point_test_data[] = {
  { "030000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", TRUE }, /* y = 3 */
  { "030000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000080", TRUE }, /* y = 3, the other x */
  { "020000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", FALSE }, /* y = 2 is not on the curve */
  { "020000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000080", FALSE },
  { "010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", TRUE }, /* y = 1, so x = 0 */
  { "010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000080", FALSE }, /* x = 0 has no sign */
  { "fefffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffff00", TRUE }, /* y = -1, so x = 0 */
  { "fefffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffff80", FALSE },
  { "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffff00", FALSE }, /* y isn't below p */
  { "00000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff00", FALSE },
  { "02000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff00", FALSE },
  { "030000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001", FALSE }, /* the last octet has only the sign */
};

RTEST_LOOP (red448, pub_key_is_a_point, RTEST_FAST, 0, R_N_ELEMENTS (ed448_point_test_data))
{
  RCryptoKey * key;
  ruint8 pub[57];

  r_assert_cmpuint (r_str_hex_to_binary (ed448_point_test_data[__i].pub, pub, sizeof (pub)), ==, sizeof (pub));
  key = r_ed448_pub_key_new (pub, sizeof (pub));
  r_assert_cmpuint (key != NULL, ==, ed448_point_test_data[__i].ok);
  if (key != NULL)
    r_crypto_key_unref (key);
}
RTEST_END;

RTEST (red448, ctor_rejects_bad_inputs, RTEST_FAST)
{
  ruint8 bad[57] = { 0 };
  r_assert_cmpptr (r_ed448_pub_key_new (NULL, 57), ==, NULL);
  r_assert_cmpptr (r_ed448_pub_key_new (bad, 56), ==, NULL);
  r_assert_cmpptr (r_ed448_priv_key_new (NULL, 57), ==, NULL);
  r_assert_cmpptr (r_ed448_priv_key_new (bad, 56), ==, NULL);
}
RTEST_END;

RTEST (red448, keygen_roundtrip, RTEST_FAST)
{
  RCryptoKey * priv = r_ed448_priv_key_new_gen (NULL);
  RCryptoKey * pub;
  const ruint8 * pub_bytes = NULL;
  rsize pub_size = 0;
  ruint8 msg[16];
  ruint8 sig[114];
  rsize sigsize = sizeof (sig);
  rsize i;

  r_assert_cmpptr (priv, !=, NULL);
  r_assert (r_ed448_key_get_pub (priv, &pub_bytes, &pub_size));
  r_assert_cmpuint (pub_size, ==, 57);

  pub = r_ed448_pub_key_new (pub_bytes, 57);
  r_assert_cmpptr (pub, !=, NULL);

  for (i = 0; i < sizeof (msg); i++) msg[i] = (ruint8)i;
  r_assert_cmpint (r_ed448_sign (priv, msg, sizeof (msg), sig, &sigsize),
      ==, R_CRYPTO_OK);
  r_assert_cmpint (r_ed448_verify (pub, msg, sizeof (msg), sig, sigsize),
      ==, R_CRYPTO_OK);

  r_crypto_key_unref (priv);
  r_crypto_key_unref (pub);
}
RTEST_END;

RTEST (red448, metadata, RTEST_FAST)
{
  RCryptoKey * pub = r_ed448_pub_key_new (t1_pub, 57);
  r_assert_cmpptr (pub, !=, NULL);
  r_assert_cmpint (r_crypto_key_get_algo (pub), ==, R_CRYPTO_ALGO_ED448);
  r_assert_cmpstr (r_crypto_key_get_strtype (pub), ==, R_ED448_STR);
  r_assert_cmpint (r_crypto_key_get_type (pub), ==, R_CRYPTO_PUBLIC_KEY);
  r_crypto_key_unref (pub);
}
RTEST_END;

RTEST_LOOP (red448, out_of_memory, RTEST_SLOW, 0, R_N_ELEMENTS (r_test_oom_maxes))
{
  static const ruint8 bad_msg[1] = { 0x73 };
  RCryptoKey * priv, * pub, * key;
  const ruint8 * got;
  ruint8 sig[114];
  rsize size;
  RCryptoResult ret;
  ruint n, failed;

  r_assert_cmpptr ((priv = r_ed448_priv_key_new (t2_seed, sizeof (t2_seed))), !=, NULL);
  r_assert_cmpptr ((pub = r_ed448_pub_key_new (t2_pub, sizeof (t2_pub))), !=, NULL);

  r_test_oom_install ();
  r_test_oom_max = r_test_oom_maxes[__i];
  n = 0;
  do {
    r_test_oom_arm (n);
    key = r_ed448_priv_key_new (t2_seed, sizeof (t2_seed));
    failed = r_test_oom_disarm ();
    if (failed == 0)
      r_assert_cmpptr (key, !=, NULL);
    if (key != NULL) {
      r_assert (r_ed448_key_get_pub (key, &got, &size));
      r_assert_cmpmemsize (got, size, ==, t2_pub, sizeof (t2_pub));
      r_crypto_key_unref (key);
    }
    n += 1 + n / 16;
  } while (failed > 0);

  n = 0;
  do {
    size = sizeof (sig);
    r_test_oom_arm (n);
    ret = r_ed448_sign (priv, t2_msg, sizeof (t2_msg), sig, &size);
    failed = r_test_oom_disarm ();
    if (failed == 0)
      r_assert_cmpint (ret, ==, R_CRYPTO_OK);
    if (ret == R_CRYPTO_OK)
      r_assert_cmpmemsize (sig, size, ==, t2_sig, sizeof (t2_sig));
    n += 1 + n / 16;
  } while (failed > 0);

  n = 0;
  do {
    r_test_oom_arm (n);
    ret = r_ed448_verify (pub, bad_msg, sizeof (bad_msg), t2_sig, sizeof (t2_sig));
    failed = r_test_oom_disarm ();
    r_assert_cmpint (ret, !=, R_CRYPTO_OK);

    r_test_oom_arm (n);
    ret = r_ed448_verify (pub, t2_msg, sizeof (t2_msg), t2_sig, sizeof (t2_sig));
    failed += r_test_oom_disarm ();
    if (failed == 0 || ret != R_CRYPTO_ERROR)
      r_assert_cmpint (ret, ==, R_CRYPTO_OK);
    n += 1 + n / 16;
  } while (failed > 0);
  r_test_oom_uninstall ();

  r_crypto_key_unref (priv);
  r_crypto_key_unref (pub);
}
RTEST_END;
