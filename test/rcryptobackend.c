#include "config.h"
#include <rlib/rlib.h>
#include <rlib/rcrypto.h>

#ifdef R_CRYPTO_BACKEND_OPENSSL
#include <openssl/err.h>
#endif

/* { version, p, g, x }, without the y that p, g and x give */
static RCryptoKey *
r_test_dh_key_without_y (ruint8 p, ruint8 g, ruint8 x)
{
  const ruint8 der[] = { 0x30, 12, 2, 1, 0, 2, 1, p, 2, 1, g, 2, 1, x };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  RCryptoKey * ret;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, der, sizeof (der))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  ret = r_dh_priv_key_new_from_asn1 (dec, &tlv);
  r_asn1_bin_decoder_unref (dec);
  return ret;
}

/* rlib accepts these toy groups, but the OpenSSL backend refuses them at
 * setup: the keys construct, and their operations report
 * R_CRYPTO_NOT_AVAILABLE. A key that needs its public value computed doesn't
 * construct. */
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

#ifdef R_CRYPTO_BACKEND_OPENSSL
  r_assert_cmpptr (r_test_dh_key_without_y (p[0], g[0], xa[0]), ==, NULL);
#else
  r_assert_cmpptr ((a = r_test_dh_key_without_y (p[0], g[0], xa[0])), !=, NULL);
  r_crypto_key_unref (a);
#endif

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

#ifdef R_CRYPTO_BACKEND_OPENSSL
  r_assert_cmpptr (r_rsa_priv_key_new_gen (256, 65537, prng), ==, NULL);
#else
  r_assert_cmpptr ((a = r_rsa_priv_key_new_gen (256, 65537, prng)), !=, NULL);
  r_crypto_key_unref (a);
#endif
  r_prng_unref (prng);
}
RTEST_END;

#ifdef R_CRYPTO_BACKEND_OPENSSL
/* Failures that are an expected outcome must not leave errors on the
 * calling thread's OpenSSL error queue. */
RTEST (rcryptobackend, error_queue, RTEST_FAST)
{
  static const ruint8 one = 1;
  ruint8 key[32] = { 1 }, iv[12] = { 0 }, data[16] = { 0 }, out[64], tag[16], rsa[128];
  const ruint8 * pub;
  RCryptoCipher * cipher;
  RCryptoKey * a, * b;
  RPrng * prng;
  rsize n;

  ERR_clear_error ();
  r_assert_cmpptr ((prng = r_rand_prng_new ()), !=, NULL);

  r_assert_cmpptr ((cipher = r_cipher_chacha20_poly1305_new (key)), !=, NULL);
  r_assert_cmpint (r_crypto_cipher_encrypt_aead (cipher, out, sizeof (data), data,
        NULL, 0, iv, sizeof (iv), tag, sizeof (tag)), ==, R_CRYPTO_CIPHER_OK);
  tag[0] ^= 1;
  r_assert_cmpint (r_crypto_cipher_decrypt_aead (cipher, out, sizeof (data), out,
        NULL, 0, iv, sizeof (iv), tag, sizeof (tag)), ==, R_CRYPTO_CIPHER_AUTH_FAILED);
  r_crypto_cipher_unref (cipher);

  r_assert_cmpptr ((cipher = r_cipher_aes_128_ecb_new (key)), !=, NULL);
  r_assert (r_cipher_aes_key_wrap (cipher, out, data, sizeof (data)));
  out[3] ^= 0x80;
  r_assert (!r_cipher_aes_key_unwrap (cipher, out + 32, out, 24));
  r_assert (!r_cipher_aes_key_unwrap_pad (cipher, out + 32, &n, out, 24));
  r_crypto_cipher_unref (cipher);

  r_assert_cmpptr ((a = r_ed25519_priv_key_new_gen (prng)), !=, NULL);
  r_assert (r_ed25519_key_get_pub (a, &pub, &n));
  r_assert_cmpptr ((b = r_ed25519_pub_key_new (pub, n)), !=, NULL);
  n = sizeof (out);
  r_assert_cmpint (r_ed25519_sign (a, data, sizeof (data), out, &n), ==, R_CRYPTO_OK);
  data[0] ^= 1;
  r_assert_cmpint (r_ed25519_verify (b, data, sizeof (data), out, n), ==, R_CRYPTO_VERIFY_FAILED);
  r_crypto_key_unref (a);
  r_crypto_key_unref (b);

  r_assert_cmpptr ((a = r_xdh_priv_key_new_gen (R_ECURVE_ID_X25519, prng)), !=, NULL);
  r_memset (out, 0, 32);
  r_assert_cmpptr ((b = r_xdh_pub_key_new (R_ECURVE_ID_X25519, out, 32)), !=, NULL);
  n = sizeof (out);
  r_assert_cmpint (r_xdh_compute_shared (a, b, out, &n), ==, R_CRYPTO_INVAL);
  r_crypto_key_unref (a);
  r_crypto_key_unref (b);

  /* Q = G has an odd y, so the even one that is tried first is refused. */
  r_assert_cmpptr ((a = r_ecdh_priv_key_new (R_ECURVE_ID_SECP256R1, NULL, 0, &one, 1)), !=, NULL);
  r_crypto_key_unref (a);

  r_assert_cmpptr (r_rsa_priv_key_new_gen (256, 0x10001, prng), ==, NULL);
  r_assert_cmpptr ((a = r_rsa_priv_key_new_gen (1024, 0x10001, prng)), !=, NULL);
  r_memset (rsa, 0x55, sizeof (rsa));
  rsa[0] = 0x00;
  rsa[1] = 0x03;
  n = sizeof (rsa);
  r_assert_cmpint (r_rsa_raw_encrypt (a, prng, rsa, sizeof (rsa), rsa, &n), ==, R_CRYPTO_OK);
  n = sizeof (rsa);
  r_assert_cmpint (r_rsa_pkcs1v1_5_decrypt (a, rsa, sizeof (rsa), rsa, &n), ==, R_CRYPTO_INVALID_PADDING);
  n = sizeof (rsa);
  r_assert_cmpint (r_rsa_pkcs1v1_5_sign_hash (a, prng, key, 32, rsa, &n), ==, R_CRYPTO_OK);
  r_assert_cmpint (r_rsa_pkcs1v1_5_verify_hash (a, iv, 12, rsa, n), ==, R_CRYPTO_VERIFY_FAILED);
  n = sizeof (rsa);
  r_assert_cmpint (r_rsa_pss_sign_hash (a, prng, R_MSG_DIGEST_TYPE_SHA256, key, 32, rsa, &n), ==, R_CRYPTO_OK);
  key[0] ^= 1;
  r_assert_cmpint (r_rsa_pss_verify_hash (a, R_MSG_DIGEST_TYPE_SHA256, key, 32, rsa, n), ==, R_CRYPTO_VERIFY_FAILED);
  r_crypto_key_unref (a);

  r_prng_unref (prng);
  r_assert_cmpuint (ERR_peek_error (), ==, 0);
}
RTEST_END;
#endif
