#include "config.h"
#include <rlib/rlib.h>
#include <rlib/rcrypto.h>

#ifdef R_CRYPTO_BACKEND_OPENSSL
#include <openssl/crypto.h>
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

/* The key generators make a PRNG when they aren't given one, or need none. */
RTEST (rcryptobackend, keygen_without_prng, RTEST_FAST)
{
  RCryptoKey * keys[7];
  rmpint p, g;
  rsize i;

  r_assert (r_dh_named_group_get_params (R_DH_GROUP_FFDHE_2048, &p, &g));
  keys[0] = r_rsa_priv_key_new_gen (512, 65537, NULL);
  keys[1] = r_dh_priv_key_new_gen (&p, &g, NULL);
  keys[2] = r_dh_priv_key_new_gen_named (R_DH_GROUP_FFDHE_2048, NULL);
  keys[3] = r_ecdh_priv_key_new_gen (R_ECURVE_ID_SECP256R1, NULL);
  keys[4] = r_xdh_priv_key_new_gen (R_ECURVE_ID_X25519, NULL);
  keys[5] = r_ed25519_priv_key_new_gen (NULL);
  keys[6] = r_ed448_priv_key_new_gen (NULL);
  for (i = 0; i < R_N_ELEMENTS (keys); i++) {
    r_assert_cmpptr (keys[i], !=, NULL);
    r_assert_cmpuint (r_crypto_key_get_type (keys[i]), ==, R_CRYPTO_PRIVATE_KEY);
    r_crypto_key_unref (keys[i]);
  }
  r_mpint_clear (&p);
  r_mpint_clear (&g);
}
RTEST_END;

/* There is no telling whether a signature is good when the key can't be used, so whatever
 * the signature looks like, that is the result. */
RTEST (rcryptobackend, verify_with_refused_key, RTEST_FAST)
{
  static const struct { rsize size; ruint8 sig[8]; } sigs[] = {
    { 8, { 0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x05 } },  /* well-formed Dss-Sig-Value */
    { 8, { 0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x7f } },  /* s out of range */
    { 4, { 0xff, 0xff, 0xff, 0xff } },
    { 1, { 0x05 } }, { 1, { 0x00 } }, { 1, { 0xff } },
  };
  static const ruint8 hash[20] = { 1 }, small[] = { 2 };
  /* A SubjectPublicKeyInfo for DSA with y but no parameters, which are the issuer's then. */
  static const ruint8 spki[] = { 0x30, 0x11, 0x30, 0x09, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01,
    0x03, 0x04, 0x00, 0x02, 0x01, 0x05 };
  ruint8 buf[2056];
  RCryptoKey * dsa, * bare, * rsa;
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  rsize i;

  /* Both backends refuse to work with numbers this long. */
  r_memset (buf, 0xff, sizeof (buf));
  r_assert_cmpptr ((dsa = r_dsa_pub_key_new_binary (buf, sizeof (buf), buf, 32, small, 1, small, 1)), !=, NULL);
  r_assert_cmpptr ((rsa = r_rsa_pub_key_new_binary (buf, sizeof (buf), buf, 9)), !=, NULL);
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, spki, sizeof (spki))), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpptr ((bare = r_crypto_key_from_asn1_public_key (dec, &tlv)), !=, NULL);
  r_asn1_bin_decoder_unref (dec);
  for (i = 0; i < R_N_ELEMENTS (sigs); i++) {
    r_assert_cmpint (r_dsa_verify_msg_with_hash (dsa, R_MSG_DIGEST_TYPE_SHA1, hash, sizeof (hash),
          sigs[i].sig, sigs[i].size), ==, R_CRYPTO_NOT_AVAILABLE);
    r_assert_cmpint (r_dsa_verify_msg_with_hash (bare, R_MSG_DIGEST_TYPE_SHA1, hash, sizeof (hash),
          sigs[i].sig, sigs[i].size), ==, R_CRYPTO_NOT_AVAILABLE);
    r_assert_cmpint (r_rsa_pkcs1v1_5_verify_msg (rsa, hash, sizeof (hash),
          sigs[i].sig, sigs[i].size), ==, R_CRYPTO_NOT_AVAILABLE);
    r_assert_cmpint (r_rsa_pkcs1v1_5_verify_hash (rsa, hash, sizeof (hash),
          sigs[i].sig, sigs[i].size), ==, R_CRYPTO_NOT_AVAILABLE);
    r_assert_cmpint (r_rsa_pkcs1v1_5_verify_msg_with_hash (rsa, R_MSG_DIGEST_TYPE_SHA1,
          hash, sizeof (hash), sigs[i].sig, sigs[i].size), ==, R_CRYPTO_NOT_AVAILABLE);
    r_assert_cmpint (r_rsa_pss_verify_hash (rsa, R_MSG_DIGEST_TYPE_SHA1, hash, sizeof (hash),
          sigs[i].sig, sigs[i].size), ==, R_CRYPTO_NOT_AVAILABLE);
  }
  r_crypto_key_unref (dsa);
  r_crypto_key_unref (bare);
  r_crypto_key_unref (rsa);
}
RTEST_END;

#ifdef R_CRYPTO_BACKEND_OPENSSL
static rsize g__test_ossl_allocs, g__test_ossl_alloc_fails;

static void *
r_test_ossl_malloc (size_t size, const char * file, int line)
{
  (void) file;
  (void) line;
  return ++g__test_ossl_allocs == g__test_ossl_alloc_fails ? NULL : r_malloc (size);
}

/* Doesn't fail: OpenSSL 3.5 adds no error when a realloc () that isn't its own does. */
static void *
r_test_ossl_realloc (void * ptr, size_t size, const char * file, int line)
{
  (void) file;
  (void) line;
  return r_realloc (ptr, size);
}

static void
r_test_ossl_free (void * ptr, const char * file, int line)
{
  (void) file;
  (void) line;
  r_free (ptr);
}

/* Agree on a secret, or sign and verify with those keys that can. */
static RCryptoResult
r_test_ossl_op (rsize op, RPrng * prng, const RCryptoKey * a, const RCryptoKey * b,
    ruint8 * sig, rsize * sigsize)
{
  static const ruint8 hash[32] = { 1, 2, 3 };
  ruint8 out[256];
  rsize size = sizeof (out);

  switch (op) {
    case 0:
      return r_xdh_compute_shared (a, b, out, &size);
    case 1:
      return r_ecdh_compute_shared (a, b, out, &size);
    case 2:
      return r_dh_compute_shared (a, b, out, &size);
    case 3:
      *sigsize = R_ED25519_SIG_SIZE;
      return r_ed25519_sign (a, hash, sizeof (hash), sig, sigsize);
    case 4:
      return r_ed25519_verify (b, hash, sizeof (hash), sig, *sigsize);
    case 5:
    case 7:
      *sigsize = 256;
      return r_crypto_key_sign (a, prng, R_MSG_DIGEST_TYPE_SHA256, hash, sizeof (hash), sig, sigsize);
    default:
      return r_crypto_key_verify (a, R_MSG_DIGEST_TYPE_SHA256, hash, sizeof (hash), sig, *sigsize);
  }
}

/* Running out of memory is neither the peer's fault nor a bad signature. */
RTEST (rcryptobackend, allocation_fails, RTEST_FAST)
{
  static const ruint8 d[] = { 42 };
  RCryptoKey * keys[9][2] = { { NULL } };
  RPrng * prng;
  REcurve curve;
  const ruint8 * u;
  ruint8 sig[256], ecp[65], in[128] = { 0, 1 }, out[128];
  rmpint m, e, x;
  rsize i, n, size, sigsize;
  rboolean used;
  RCryptoResult ret;

  /* Only possible before the first allocation, so not when tests share a process. */
  if (CRYPTO_set_mem_functions (r_test_ossl_malloc, r_test_ossl_realloc, r_test_ossl_free) != 1)
    return;

  r_assert_cmpptr ((keys[0][0] = r_xdh_priv_key_new_gen (R_ECURVE_ID_X25519, NULL)), !=, NULL);
  r_assert (r_xdh_key_get_pub_u (keys[0][0], &u, &n));
  r_assert_cmpptr ((keys[0][1] = r_xdh_pub_key_new (R_ECURVE_ID_X25519, u, n)), !=, NULL);
  r_assert_cmpptr ((keys[1][0] = r_ecdh_priv_key_new_gen (R_ECURVE_ID_SECP256R1, NULL)), !=, NULL);
  r_assert (r_ecurve_init (&curve, R_ECURVE_ID_SECP256R1));
  n = sizeof (ecp);
  r_assert (r_ecurve_point_to_uncompressed (&curve.G, &curve, ecp, &n));
  r_ecurve_clear (&curve);
  r_assert_cmpptr ((keys[1][1] = r_ecdh_pub_key_new (R_ECURVE_ID_SECP256R1, ecp, n)), !=, NULL);
  r_assert_cmpptr ((keys[2][0] = r_dh_priv_key_new_gen_named (R_DH_GROUP_FFDHE_2048, NULL)), !=, NULL);
  keys[2][1] = r_crypto_key_ref (keys[2][0]);
  r_assert_cmpptr ((prng = r_prng_new_crypto ()), !=, NULL);
  r_assert_cmpptr ((keys[3][0] = r_ed25519_priv_key_new_gen (prng)), !=, NULL);
  r_assert (r_ed25519_key_get_pub (keys[3][0], &u, &n));
  r_assert_cmpptr ((keys[3][1] = r_ed25519_pub_key_new (u, n)), !=, NULL);
  r_assert_cmpptr ((keys[5][0] = r_ecdsa_priv_key_new (R_ECURVE_ID_SECP256R1, NULL, 0, d, sizeof (d))), !=, NULL);
  r_assert_cmpptr ((keys[7][0] = r_rsa_priv_key_new_gen (1024, 0x10001, prng)), !=, NULL);
  keys[4][0] = r_crypto_key_ref (keys[3][0]);
  keys[4][1] = r_crypto_key_ref (keys[3][1]);
  keys[6][0] = r_crypto_key_ref (keys[5][0]);
  keys[8][0] = r_crypto_key_ref (keys[7][0]);

  for (i = 0; i < R_N_ELEMENTS (keys); i++) {
    /* What is allocated only once is there after this. */
    r_assert_cmpint (r_test_ossl_op (i, prng, keys[i][0], keys[i][1], sig, &sigsize), ==, R_CRYPTO_OK);

    for (n = 1; ; n++) {
      g__test_ossl_allocs = 0;
      g__test_ossl_alloc_fails = n;
      ret = r_test_ossl_op (i, prng, keys[i][0], keys[i][1], sig, &sigsize);
      g__test_ossl_alloc_fails = 0;
      if (g__test_ossl_allocs < n)
        break;
      if (ret != R_CRYPTO_OK)
        r_assert_cmpint (ret, ==, R_CRYPTO_ERROR);
    }
    r_assert_cmpint (ret, ==, R_CRYPTO_OK);
    r_assert_cmpuint (n, >, 1);
  }

  /* Making a key tries the private exponent. If that can't be done there is no telling that the
   * key is good, so it isn't used. */
  r_mpint_init (&m);
  r_mpint_init (&e);
  r_mpint_init (&x);
  r_assert (r_rsa_pub_key_get_n (keys[7][0], &m) && r_rsa_pub_key_get_e (keys[7][0], &e) &&
      r_rsa_priv_key_get_d (keys[7][0], &x));
  r_mpint_add_i32 (&x, &x, 2);
  for (n = 1, used = FALSE; !used; n++) {
    RCryptoKey * key;

    g__test_ossl_allocs = 0;
    g__test_ossl_alloc_fails = n;
    key = r_rsa_priv_key_new (&m, &e, &x);
    g__test_ossl_alloc_fails = 0;
    used = g__test_ossl_allocs < n;
    r_assert_cmpptr (key, !=, NULL);
    size = sizeof (out);
    /* Some allocations can be done without. */
    if ((ret = r_rsa_raw_decrypt (key, in, sizeof (in), out, &size)) != R_CRYPTO_DECRYPT_FAILED) {
      r_assert_cmpint (ret, ==, R_CRYPTO_NOT_AVAILABLE);
      r_assert (!used);
    }
    r_crypto_key_unref (key);
  }
  r_mpint_clear (&m);
  r_mpint_clear (&e);
  r_mpint_clear (&x);

  for (i = 0; i < R_N_ELEMENTS (keys); i++) {
    r_crypto_key_unref (keys[i][0]);
    if (keys[i][1] != NULL)
      r_crypto_key_unref (keys[i][1]);
  }
  r_prng_unref (prng);
  r_assert_cmpuint (ERR_peek_error (), ==, 0);
}
RTEST_END;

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
