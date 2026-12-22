#include <rlib/rlib.h>
#include <rlib/rcrypto.h>
#include "failprng.h"

/* What happens when the PRNG a caller hands to an operation fails: the
 * operation must too, and not leave the message it was given in the output.
 * A backend may use its own generator instead, and then never sees the
 * failure. */

static const ruint8 test_msg[] = "a secret message";
static const ruint8 test_hash[32] = { 0x5a, 0x01, 0x02, 0x03 };

typedef RCryptoKey * (*RTestKeyGen) (RPrng * prng);

/* Move the point of failure through a key generation, in steps that grow so
 * that a long one is covered too, and then through its last draws, which may
 * make the private value. Returns a key made without a failure. */
static RCryptoKey *
r_test_key_gen_failing_prng (RTestKeyGen gen, rboolean once)
{
  RCryptoKey * ret;
  RFailPrng fail;
  RPrng * prng;
  rsize draws, total;

  prng = r_fail_prng_new (&fail, RSIZE_MAX, once);
  r_assert_cmpptr ((ret = gen (prng)), !=, NULL);
  r_prng_unref (prng);
  total = RSIZE_MAX - fail.left;

  for (draws = 0; draws < total;
      draws += draws + 4 >= total ? 1 : MIN (1 + draws, total - 4 - draws)) {
    prng = r_fail_prng_new (&fail, draws, once);
    r_assert_cmpptr (gen (prng), ==, NULL);
    r_assert_cmpuint (fail.failed, >, 0);
    r_prng_unref (prng);
  }

  return ret;
}

typedef RCryptoResult (*RTestKeyOp) (const RCryptoKey * key, RPrng * prng,
    ruint8 * out, rsize * size);

/* The same, draw by draw, for an operation with a key. The last result, made
 * without a failure, is left in out. */
static void
r_test_key_op_failing_prng (const RCryptoKey * key, RTestKeyOp op,
    ruint8 * out, rsize * size)
{
  RFailPrng fail;
  RPrng * prng;
  RCryptoResult res;
  rsize draws, cap = *size;
  int once;

  for (once = 1; once >= 0; once--) {
    for (draws = 0, res = R_CRYPTO_ERROR; res != R_CRYPTO_OK; draws++) {
      r_memset (out, 0, cap);
      *size = cap;
      prng = r_fail_prng_new (&fail, draws, once);
      res = op (key, prng, out, size);
      r_assert_cmpint (res == R_CRYPTO_OK, ==, fail.failed == 0);
      r_assert_cmpptr (r_mem_scan_data (out, cap, test_msg, sizeof (test_msg)), ==, NULL);
      r_prng_unref (prng);
    }
  }
}

static RCryptoKey *
r_test_gen_rsa (RPrng * prng)
{
  return r_rsa_priv_key_new_gen (512, 65537, prng);
}

static RCryptoResult
r_test_rsa_pkcs1_encrypt (const RCryptoKey * key, RPrng * prng, ruint8 * out, rsize * size)
{
  return r_rsa_pkcs1v1_5_encrypt (key, prng, test_msg, sizeof (test_msg), out, size);
}

static RCryptoResult
r_test_rsa_oaep_encrypt (const RCryptoKey * key, RPrng * prng, ruint8 * out, rsize * size)
{
  return r_rsa_oaep_encrypt (key, prng, test_msg, sizeof (test_msg), out, size);
}

static RCryptoResult
r_test_rsa_pkcs1_sign (const RCryptoKey * key, RPrng * prng, ruint8 * out, rsize * size)
{
  return r_rsa_pkcs1v1_5_sign_msg_hash (key, prng, R_MSG_DIGEST_TYPE_SHA256,
      test_hash, sizeof (test_hash), out, size);
}

static RCryptoResult
r_test_rsa_pss_sign (const RCryptoKey * key, RPrng * prng, ruint8 * out, rsize * size)
{
  return r_rsa_pss_sign_hash (key, prng, R_MSG_DIGEST_TYPE_SHA256,
      test_hash, sizeof (test_hash), out, size);
}

RTEST (rcryptoprng, rsa_key_gen, RTEST_FAST)
{
  r_crypto_key_unref (r_test_key_gen_failing_prng (r_test_gen_rsa, TRUE));
  r_crypto_key_unref (r_test_key_gen_failing_prng (r_test_gen_rsa, FALSE));
}
RTEST_END;

RTEST (rcryptoprng, rsa, RTEST_FAST)
{
  RCryptoKey * key;
  RPrng * prng;
  ruint8 out[128], plain[128];
  rsize size, psize;

  r_assert_cmpptr ((prng = r_prng_new_mt_with_seed (1)), !=, NULL);
  r_assert_cmpptr ((key = r_rsa_priv_key_new_gen (1024, 65537, prng)), !=, NULL);
  r_prng_unref (prng);

  size = sizeof (out);
  r_test_key_op_failing_prng (key, r_test_rsa_pkcs1_encrypt, out, &size);
  psize = sizeof (plain);
  r_assert_cmpint (r_rsa_pkcs1v1_5_decrypt (key, out, size, plain, &psize), ==, R_CRYPTO_OK);
  r_assert_cmpmemsize (plain, psize, ==, test_msg, sizeof (test_msg));

  size = sizeof (out);
  r_test_key_op_failing_prng (key, r_test_rsa_oaep_encrypt, out, &size);
  psize = sizeof (plain);
  r_assert_cmpint (r_rsa_oaep_decrypt (key, out, size, plain, &psize), ==, R_CRYPTO_OK);
  r_assert_cmpmemsize (plain, psize, ==, test_msg, sizeof (test_msg));

  /* Signing blinds the private key operation. */
  size = sizeof (out);
  r_test_key_op_failing_prng (key, r_test_rsa_pkcs1_sign, out, &size);
  r_assert_cmpint (r_rsa_pkcs1v1_5_verify_msg_with_hash (key, R_MSG_DIGEST_TYPE_SHA256,
        test_hash, sizeof (test_hash), out, size), ==, R_CRYPTO_OK);

  size = sizeof (out);
  r_test_key_op_failing_prng (key, r_test_rsa_pss_sign, out, &size);
  r_assert_cmpint (r_rsa_pss_verify_hash (key, R_MSG_DIGEST_TYPE_SHA256,
        test_hash, sizeof (test_hash), out, size), ==, R_CRYPTO_OK);

  r_crypto_key_unref (key);
}
RTEST_END;

static RCryptoResult
r_test_key_sign (const RCryptoKey * key, RPrng * prng, ruint8 * out, rsize * size)
{
  return r_crypto_key_sign (key, prng, R_MSG_DIGEST_TYPE_SHA256,
      test_hash, sizeof (test_hash), out, size);
}

static RCryptoKey *
r_test_gen_dsa (RPrng * prng)
{
  return r_dsa_priv_key_new_gen (1024, 160, prng);
}

/* A failure while testing a candidate prime discards the candidate, so
 * generation may well survive failing just once. */
RTEST (rcryptoprng, dsa, RTEST_FAST)
{
  RCryptoKey * key = r_test_key_gen_failing_prng (r_test_gen_dsa, FALSE);
  ruint8 out[128];
  rsize size = sizeof (out);

  r_test_key_op_failing_prng (key, r_test_key_sign, out, &size);
  r_assert_cmpint (r_crypto_key_verify (key, R_MSG_DIGEST_TYPE_SHA256,
        test_hash, sizeof (test_hash), out, size), ==, R_CRYPTO_OK);
  r_crypto_key_unref (key);
}
RTEST_END;

static RCryptoKey *
r_test_gen_ec (RPrng * prng)
{
  return r_ecdh_priv_key_new_gen (R_ECURVE_ID_SECP256R1, prng);
}

RTEST (rcryptoprng, ec, RTEST_FAST)
{
  RCryptoKey * key, * ecdh;
  const ruint8 * scalar;
  rsize scalarsize, size;
  ruint8 out[128];

  r_crypto_key_unref (r_test_key_gen_failing_prng (r_test_gen_ec, TRUE));
  ecdh = r_test_key_gen_failing_prng (r_test_gen_ec, FALSE);
  r_assert (r_ecc_priv_key_get_scalar (ecdh, &scalar, &scalarsize));
  r_assert_cmpptr ((key = r_ecdsa_priv_key_new (R_ECURVE_ID_SECP256R1,
          NULL, 0, scalar, scalarsize)), !=, NULL);
  r_crypto_key_unref (ecdh);

  size = sizeof (out);
  r_test_key_op_failing_prng (key, r_test_key_sign, out, &size);
  r_assert_cmpint (r_crypto_key_verify (key, R_MSG_DIGEST_TYPE_SHA256,
        test_hash, sizeof (test_hash), out, size), ==, R_CRYPTO_OK);
  r_crypto_key_unref (key);
}
RTEST_END;

static RCryptoKey *
r_test_gen_dh (RPrng * prng)
{
  return r_dh_priv_key_new_gen_named (R_DH_GROUP_MODP_2048, prng);
}

static RCryptoKey *
r_test_gen_x25519 (RPrng * prng)
{
  return r_xdh_priv_key_new_gen (R_ECURVE_ID_X25519, prng);
}

static RCryptoKey *
r_test_gen_x448 (RPrng * prng)
{
  return r_xdh_priv_key_new_gen (R_ECURVE_ID_X448, prng);
}

RTEST (rcryptoprng, key_gen, RTEST_FAST)
{
  static const RTestKeyGen gen[] = {
    r_test_gen_dh, r_test_gen_x25519, r_test_gen_x448,
    r_ed25519_priv_key_new_gen, r_ed448_priv_key_new_gen,
  };
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (gen); i++) {
    r_crypto_key_unref (r_test_key_gen_failing_prng (gen[i], TRUE));
    r_crypto_key_unref (r_test_key_gen_failing_prng (gen[i], FALSE));
  }
}
RTEST_END;
