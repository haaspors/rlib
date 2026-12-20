#include "config.h"
#include <rlib/rlib.h>
#include <rlib/rcrypto.h>

/* rlib accepts these toy groups, but the OpenSSL backend refuses them at
 * setup: the keys construct, and their operations report
 * R_CRYPTO_NOT_AVAILABLE. */
RTEST (rcryptobackend, refused_key, RTEST_FAST)
{
  static const ruint8 p[] = { 23 }, g[] = { 5 }, q[] = { 11 }, dsa_g[] = { 4 };
  static const ruint8 xa[] = { 6 }, ya[] = { 8 }, yb[] = { 19 };
  static const ruint8 dsa_x[] = { 3 }, dsa_y[] = { 18 };
  ruint8 hash[20] = { 0 }, out[64];
  RCryptoKey * a, * b;
  RPrng * prng;
  rsize n;

  r_assert_cmpptr ((prng = r_rand_prng_new ()), !=, NULL);
  r_assert_cmpptr ((a = r_dh_priv_key_new_binary (p, 1, g, 1, ya, 1, xa, 1)), !=, NULL);
  r_assert_cmpptr ((b = r_dh_pub_key_new_binary (p, 1, g, 1, yb, 1)), !=, NULL);
  n = sizeof (out);
#ifdef R_CRYPTO_BACKEND_OPENSSL
  r_assert_cmpint (r_dh_compute_shared (a, b, out, &n), ==, R_CRYPTO_NOT_AVAILABLE);
#else
  r_assert_cmpint (r_dh_compute_shared (a, b, out, &n), ==, R_CRYPTO_OK);
  r_assert_cmpuint (n, ==, 1);
  r_assert_cmpuint (out[0], ==, 2);
#endif
  r_crypto_key_unref (a);
  r_crypto_key_unref (b);

  r_assert_cmpptr ((a = r_dsa_priv_key_new_binary (p, 1, q, 1, dsa_g, 1, dsa_y, 1, dsa_x, 1)), !=, NULL);
  n = sizeof (out);
#ifdef R_CRYPTO_BACKEND_OPENSSL
  r_assert_cmpint (r_dsa_sign_msg_hash (a, prng, R_MSG_DIGEST_TYPE_SHA1,
        hash, sizeof (hash), out, &n), ==, R_CRYPTO_NOT_AVAILABLE);
#else
  r_assert_cmpint (r_dsa_sign_msg_hash (a, prng, R_MSG_DIGEST_TYPE_SHA1,
        hash, sizeof (hash), out, &n), ==, R_CRYPTO_OK);
#endif
  r_crypto_key_unref (a);
  r_prng_unref (prng);
}
RTEST_END;
