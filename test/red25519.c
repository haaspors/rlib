#include <rlib/rcrypto.h>
#include "oomhook.h"

/* RFC 8032 §7.1 test vectors. */

/* TEST 1: empty message. */
static const ruint8 t1_seed[32] = {
  0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
  0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
  0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
  0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
};
static const ruint8 t1_pub[32] = {
  0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7,
  0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
  0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25,
  0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
};
static const ruint8 t1_sig[64] = {
  0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72,
  0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82, 0x8a,
  0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74,
  0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55,
  0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac,
  0xc6, 0x1e, 0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b,
  0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24,
  0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b,
};

/* TEST 2: one-byte message. */
static const ruint8 t2_seed[32] = {
  0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda,
  0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11, 0x4e, 0x0f,
  0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24,
  0xda, 0x8c, 0xf6, 0xed, 0x4f, 0xb8, 0xa6, 0xfb,
};
static const ruint8 t2_pub[32] = {
  0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a,
  0x92, 0xb7, 0x0a, 0xa7, 0x4d, 0x1b, 0x7e, 0xbc,
  0x9c, 0x98, 0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c,
  0xc0, 0xcd, 0x55, 0xf1, 0x2a, 0xf4, 0x66, 0x0c,
};
static const ruint8 t2_msg[1] = { 0x72 };
static const ruint8 t2_sig[64] = {
  0x92, 0xa0, 0x09, 0xa9, 0xf0, 0xd4, 0xca, 0xb8,
  0x72, 0x0e, 0x82, 0x0b, 0x5f, 0x64, 0x25, 0x40,
  0xa2, 0xb2, 0x7b, 0x54, 0x16, 0x50, 0x3f, 0x8f,
  0xb3, 0x76, 0x22, 0x23, 0xeb, 0xdb, 0x69, 0xda,
  0x08, 0x5a, 0xc1, 0xe4, 0x3e, 0x15, 0x99, 0x6e,
  0x45, 0x8f, 0x36, 0x13, 0xd0, 0xf1, 0x1d, 0x8c,
  0x38, 0x7b, 0x2e, 0xae, 0xb4, 0x30, 0x2a, 0xee,
  0xb0, 0x0d, 0x29, 0x16, 0x12, 0xbb, 0x0c, 0x00,
};

/* TEST SHA(abc): the 64-byte SHA-512 of the ASCII string "abc",
 * signed as a message. Exercises the path where the message is
 * larger than a SHA-512 block but smaller than 1 KiB. */
static const ruint8 t_sha_abc_seed[32] = {
  0x83, 0x3f, 0xe6, 0x24, 0x09, 0x23, 0x7b, 0x9d,
  0x62, 0xec, 0x77, 0x58, 0x75, 0x20, 0x91, 0x1e,
  0x9a, 0x75, 0x9c, 0xec, 0x1d, 0x19, 0x75, 0x5b,
  0x7d, 0xa9, 0x01, 0xb9, 0x6d, 0xca, 0x3d, 0x42,
};
static const ruint8 t_sha_abc_pub[32] = {
  0xec, 0x17, 0x2b, 0x93, 0xad, 0x5e, 0x56, 0x3b,
  0xf4, 0x93, 0x2c, 0x70, 0xe1, 0x24, 0x50, 0x34,
  0xc3, 0x54, 0x67, 0xef, 0x2e, 0xfd, 0x4d, 0x64,
  0xeb, 0xf8, 0x19, 0x68, 0x34, 0x67, 0xe2, 0xbf,
};
static const ruint8 t_sha_abc_msg[64] = {
  0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba,
  0xcc, 0x41, 0x73, 0x49, 0xae, 0x20, 0x41, 0x31,
  0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2,
  0x0a, 0x9e, 0xee, 0xe6, 0x4b, 0x55, 0xd3, 0x9a,
  0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8,
  0x36, 0xba, 0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd,
  0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e,
  0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f,
};
static const ruint8 t_sha_abc_sig[64] = {
  0xdc, 0x2a, 0x44, 0x59, 0xe7, 0x36, 0x96, 0x33,
  0xa5, 0x2b, 0x1b, 0xf2, 0x77, 0x83, 0x9a, 0x00,
  0x20, 0x10, 0x09, 0xa3, 0xef, 0xbf, 0x3e, 0xcb,
  0x69, 0xbe, 0xa2, 0x18, 0x6c, 0x26, 0xb5, 0x89,
  0x09, 0x35, 0x1f, 0xc9, 0xac, 0x90, 0xb3, 0xec,
  0xfd, 0xfb, 0xc7, 0xc6, 0x64, 0x31, 0xe0, 0x30,
  0x3d, 0xca, 0x17, 0x9c, 0x13, 0x8a, 0xc1, 0x7a,
  0xd9, 0xbe, 0xf1, 0x17, 0x73, 0x31, 0xa7, 0x04,
};

/* TEST 3: two-byte message. */
static const ruint8 t3_seed[32] = {
  0xc5, 0xaa, 0x8d, 0xf4, 0x3f, 0x9f, 0x83, 0x7b,
  0xed, 0xb7, 0x44, 0x2f, 0x31, 0xdc, 0xb7, 0xb1,
  0x66, 0xd3, 0x85, 0x35, 0x07, 0x6f, 0x09, 0x4b,
  0x85, 0xce, 0x3a, 0x2e, 0x0b, 0x44, 0x58, 0xf7,
};
static const ruint8 t3_pub[32] = {
  0xfc, 0x51, 0xcd, 0x8e, 0x62, 0x18, 0xa1, 0xa3,
  0x8d, 0xa4, 0x7e, 0xd0, 0x02, 0x30, 0xf0, 0x58,
  0x08, 0x16, 0xed, 0x13, 0xba, 0x33, 0x03, 0xac,
  0x5d, 0xeb, 0x91, 0x15, 0x48, 0x90, 0x80, 0x25,
};
static const ruint8 t3_msg[2] = { 0xaf, 0x82 };
static const ruint8 t3_sig[64] = {
  0x62, 0x91, 0xd6, 0x57, 0xde, 0xec, 0x24, 0x02,
  0x48, 0x27, 0xe6, 0x9c, 0x3a, 0xbe, 0x01, 0xa3,
  0x0c, 0xe5, 0x48, 0xa2, 0x84, 0x74, 0x3a, 0x44,
  0x5e, 0x36, 0x80, 0xd7, 0xdb, 0x5a, 0xc3, 0xac,
  0x18, 0xff, 0x9b, 0x53, 0x8d, 0x16, 0xf2, 0x90,
  0xae, 0x67, 0xf7, 0x60, 0x98, 0x4d, 0xc6, 0x59,
  0x4a, 0x7c, 0x15, 0xe9, 0x71, 0x6e, 0xd2, 0x8d,
  0xc0, 0x27, 0xbe, 0xce, 0xea, 0x1e, 0xc4, 0x0a,
};

#define RUN_RFC_VECTOR(seed_, pub_, msg_, msgsize_, sig_) do { \
  RCryptoKey * priv, * pub_k; \
  const ruint8 * pub_borrow = NULL; \
  rsize pub_size = 0; \
  ruint8 sig_out[64]; \
  rsize sig_outsize = sizeof (sig_out); \
  priv = r_ed25519_priv_key_new (seed_, 32); \
  r_assert_cmpptr (priv, !=, NULL); \
  r_assert (r_ed25519_key_get_pub (priv, &pub_borrow, &pub_size)); \
  r_assert_cmpuint (pub_size, ==, 32); \
  r_assert_cmpmem (pub_borrow, ==, pub_, 32); \
  r_assert_cmpint (r_ed25519_sign (priv, msg_, msgsize_, sig_out, &sig_outsize), \
      ==, R_CRYPTO_OK); \
  r_assert_cmpuint (sig_outsize, ==, 64); \
  r_assert_cmpmem (sig_out, ==, sig_, 64); \
  pub_k = r_ed25519_pub_key_new (pub_, 32); \
  r_assert_cmpptr (pub_k, !=, NULL); \
  r_assert_cmpint (r_ed25519_verify (pub_k, msg_, msgsize_, sig_, 64), \
      ==, R_CRYPTO_OK); \
  r_crypto_key_unref (priv); \
  r_crypto_key_unref (pub_k); \
} while (0)

RTEST (red25519, rfc8032_test1_empty, RTEST_FAST)
{
  RUN_RFC_VECTOR (t1_seed, t1_pub, NULL, 0, t1_sig);
}
RTEST_END;

RTEST (red25519, rfc8032_test2_one_byte, RTEST_FAST)
{
  RUN_RFC_VECTOR (t2_seed, t2_pub, t2_msg, sizeof (t2_msg), t2_sig);
}
RTEST_END;

RTEST (red25519, rfc8032_test3_two_bytes, RTEST_FAST)
{
  RUN_RFC_VECTOR (t3_seed, t3_pub, t3_msg, sizeof (t3_msg), t3_sig);
}
RTEST_END;

RTEST (red25519, rfc8032_test_sha_abc, RTEST_FAST)
{
  RUN_RFC_VECTOR (t_sha_abc_seed, t_sha_abc_pub,
      t_sha_abc_msg, sizeof (t_sha_abc_msg), t_sha_abc_sig);
}
RTEST_END;

RTEST (red25519, verify_pub_at_low_order_point_fails, RTEST_FAST)
{
  /* Encoded `00..00` decodes to y = 0, x = ±sqrt(-1) - one of the
   * order-4 points on edwards25519. RFC 8032 does not require
   * rejecting these at decode time; the cofactored verify equation
   * makes [8]kA == O for any k, so verifying ANY otherwise-valid
   * signature against this public key reduces to [8]SB == [8]R,
   * which fails for the (R, S) pair we re-use from test 2. */
  ruint8 small_order_pub[32] = { 0 };
  RCryptoKey * pub = r_ed25519_pub_key_new (small_order_pub, 32);
  RCryptoResult ret;

  r_assert_cmpptr (pub, !=, NULL);
  ret = r_ed25519_verify (pub, t2_msg, sizeof (t2_msg), t2_sig, 64);
  r_assert_cmpint (ret, ==, R_CRYPTO_VERIFY_FAILED);
  r_crypto_key_unref (pub);
}
RTEST_END;

RTEST (red25519, verify_rejects_tampered_signature, RTEST_FAST)
{
  /* Two tampers: byte 0 of R (usually turns R into a non-on-curve
   * point -> INVAL); a byte deep in S (stays a valid scalar in
   * range -> VERIFY_FAILED). Both must reject; accept either
   * INVAL or VERIFY_FAILED. */
  RCryptoKey * pub = r_ed25519_pub_key_new (t2_pub, 32);
  ruint8 bad_sig[64];
  RCryptoResult ret;

  r_assert_cmpptr (pub, !=, NULL);

  r_memcpy (bad_sig, t2_sig, 64);
  bad_sig[0] ^= 1;
  ret = r_ed25519_verify (pub, t2_msg, sizeof (t2_msg), bad_sig, 64);
  r_assert (ret == R_CRYPTO_INVAL || ret == R_CRYPTO_VERIFY_FAILED);

  r_memcpy (bad_sig, t2_sig, 64);
  bad_sig[40] ^= 1;
  ret = r_ed25519_verify (pub, t2_msg, sizeof (t2_msg), bad_sig, 64);
  r_assert (ret == R_CRYPTO_INVAL || ret == R_CRYPTO_VERIFY_FAILED);

  /* y = 2 is canonical but not on the curve: malformed on every backend. */
  r_memcpy (bad_sig, t2_sig, 64);
  r_memset (bad_sig, 0, 32);
  bad_sig[0] = 2;
  r_assert_cmpint (r_ed25519_verify (pub, t2_msg, sizeof (t2_msg), bad_sig, 64),
      ==, R_CRYPTO_INVAL);

  /* y = 1 is the neutral element, x = 0, which has no negative. */
  bad_sig[0] = 1;
  bad_sig[31] = 0x80;
  r_assert_cmpint (r_ed25519_verify (pub, t2_msg, sizeof (t2_msg), bad_sig, 64),
      ==, R_CRYPTO_INVAL);

  r_crypto_key_unref (pub);
}
RTEST_END;

RTEST (red25519, verify_rejects_tampered_message, RTEST_FAST)
{
  RCryptoKey * pub = r_ed25519_pub_key_new (t2_pub, 32);
  ruint8 bad_msg[1] = { 0x73 };

  r_assert_cmpptr (pub, !=, NULL);
  r_assert_cmpint (r_ed25519_verify (pub, bad_msg, sizeof (bad_msg),
        t2_sig, 64), ==, R_CRYPTO_VERIFY_FAILED);
  r_crypto_key_unref (pub);
}
RTEST_END;

RTEST (red25519, verify_rejects_malleable_S, RTEST_FAST)
{
  /* S' = S + L is congruent mod L but not in the canonical range
   * [0, L). RFC 8032 §5.1.7 requires rejection. */
  static const ruint8 ed25519_L_le[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
  };
  RCryptoKey * pub = r_ed25519_pub_key_new (t2_pub, 32);
  ruint8 mal_sig[64];
  rsize i;
  ruint16 carry = 0;

  r_assert_cmpptr (pub, !=, NULL);
  r_memcpy (mal_sig, t2_sig, 64);
  /* mal_sig.S += L (little-endian add). */
  for (i = 0; i < 32; i++) {
    ruint16 sum = (ruint16)mal_sig[32 + i] + ed25519_L_le[i] + carry;
    mal_sig[32 + i] = (ruint8)(sum & 0xff);
    carry = (ruint16)(sum >> 8);
  }
  r_assert_cmpint (r_ed25519_verify (pub, t2_msg, sizeof (t2_msg),
        mal_sig, 64), ==, R_CRYPTO_INVAL);
  r_crypto_key_unref (pub);
}
RTEST_END;

/* RFC 8032 5.1.3: what is and isn't a point on the curve */
static const struct {
  const rchar * pub;
  rboolean ok;
} ed25519_point_test_data[] = {
  { "0300000000000000000000000000000000000000000000000000000000000000", TRUE }, /* y = 3 */
  { "0300000000000000000000000000000000000000000000000000000000000080", TRUE }, /* y = 3, the other x */
  { "0200000000000000000000000000000000000000000000000000000000000000", FALSE }, /* y = 2 is not on the curve */
  { "0200000000000000000000000000000000000000000000000000000000000080", FALSE },
  { "0100000000000000000000000000000000000000000000000000000000000000", TRUE }, /* y = 1, so x = 0 */
  { "0100000000000000000000000000000000000000000000000000000000000080", FALSE }, /* x = 0 has no sign */
  { "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", TRUE }, /* y = -1, so x = 0 */
  { "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", FALSE },
  { "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", FALSE }, /* y isn't below p */
  { "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", FALSE },
  { "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", FALSE },
};

RTEST_LOOP (red25519, pub_key_is_a_point, RTEST_FAST, 0, R_N_ELEMENTS (ed25519_point_test_data))
{
  RCryptoKey * key;
  ruint8 pub[32];

  r_assert_cmpuint (r_str_hex_to_binary (ed25519_point_test_data[__i].pub, pub, sizeof (pub)), ==, sizeof (pub));
  key = r_ed25519_pub_key_new (pub, sizeof (pub));
  r_assert_cmpuint (key != NULL, ==, ed25519_point_test_data[__i].ok);
  if (key != NULL)
    r_crypto_key_unref (key);
}
RTEST_END;

RTEST (red25519, ctor_rejects_bad_inputs, RTEST_FAST)
{
  ruint8 bad[32] = { 0 };
  r_assert_cmpptr (r_ed25519_pub_key_new (NULL, 32), ==, NULL);
  r_assert_cmpptr (r_ed25519_pub_key_new (bad, 31), ==, NULL);
  r_assert_cmpptr (r_ed25519_priv_key_new (NULL, 32), ==, NULL);
  r_assert_cmpptr (r_ed25519_priv_key_new (bad, 31), ==, NULL);
}
RTEST_END;

RTEST (red25519, keygen_roundtrip, RTEST_FAST)
{
  RCryptoKey * priv = r_ed25519_priv_key_new_gen (NULL);
  RCryptoKey * pub;
  const ruint8 * pub_bytes = NULL;
  rsize pub_size = 0;
  ruint8 msg[16];
  ruint8 sig[64];
  rsize sigsize = sizeof (sig);
  rsize i;

  r_assert_cmpptr (priv, !=, NULL);
  r_assert (r_ed25519_key_get_pub (priv, &pub_bytes, &pub_size));
  r_assert_cmpuint (pub_size, ==, 32);

  pub = r_ed25519_pub_key_new (pub_bytes, 32);
  r_assert_cmpptr (pub, !=, NULL);

  for (i = 0; i < sizeof (msg); i++) msg[i] = (ruint8)i;
  r_assert_cmpint (r_ed25519_sign (priv, msg, sizeof (msg), sig, &sigsize),
      ==, R_CRYPTO_OK);
  r_assert_cmpint (r_ed25519_verify (pub, msg, sizeof (msg), sig, sigsize),
      ==, R_CRYPTO_OK);

  r_crypto_key_unref (priv);
  r_crypto_key_unref (pub);
}
RTEST_END;

RTEST (red25519, metadata, RTEST_FAST)
{
  RCryptoKey * pub = r_ed25519_pub_key_new (t1_pub, 32);
  r_assert_cmpptr (pub, !=, NULL);
  r_assert_cmpint (r_crypto_key_get_algo (pub), ==, R_CRYPTO_ALGO_ED25519);
  r_assert_cmpstr (r_crypto_key_get_strtype (pub), ==, R_ED25519_STR);
  r_assert_cmpint (r_crypto_key_get_type (pub), ==, R_CRYPTO_PUBLIC_KEY);
  r_crypto_key_unref (pub);
}
RTEST_END;

RTEST_LOOP (red25519, out_of_memory, RTEST_SLOW, 0, R_N_ELEMENTS (r_test_oom_maxes))
{
  static const ruint8 bad_msg[1] = { 0x73 };
  RCryptoKey * priv, * pub, * key;
  const ruint8 * got;
  ruint8 sig[64];
  rsize size;
  RCryptoResult ret;
  ruint n, failed;

  r_assert_cmpptr ((priv = r_ed25519_priv_key_new (t2_seed, sizeof (t2_seed))), !=, NULL);
  r_assert_cmpptr ((pub = r_ed25519_pub_key_new (t2_pub, sizeof (t2_pub))), !=, NULL);

  r_test_oom_install ();
  r_test_oom_max = r_test_oom_maxes[__i];
  n = 0;
  do {
    r_test_oom_arm (n);
    key = r_ed25519_priv_key_new (t2_seed, sizeof (t2_seed));
    failed = r_test_oom_disarm ();
    if (failed == 0)
      r_assert_cmpptr (key, !=, NULL);
    if (key != NULL) {
      r_assert (r_ed25519_key_get_pub (key, &got, &size));
      r_assert_cmpmemsize (got, size, ==, t2_pub, sizeof (t2_pub));
      r_crypto_key_unref (key);
    }
    n += 1 + n / 16;
  } while (failed > 0);

  n = 0;
  do {
    size = sizeof (sig);
    r_test_oom_arm (n);
    ret = r_ed25519_sign (priv, t2_msg, sizeof (t2_msg), sig, &size);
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
    ret = r_ed25519_verify (pub, bad_msg, sizeof (bad_msg), t2_sig, sizeof (t2_sig));
    failed = r_test_oom_disarm ();
    r_assert_cmpint (ret, !=, R_CRYPTO_OK);

    r_test_oom_arm (n);
    ret = r_ed25519_verify (pub, t2_msg, sizeof (t2_msg), t2_sig, sizeof (t2_sig));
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
