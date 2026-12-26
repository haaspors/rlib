#include "config.h"
#include <rlib/rcrypto.h>
#include "oomhook.h"
#include "wipewitness.h"

#include "wycheproof_rsa_oaep.h"
#include "wycheproof_rsa_pkcs1.h"
#include "wycheproof_rsa_pss.h"

RTEST (rrsa, pub_key_init, RTEST_FAST)
{
  rmpint n, e;
  RCryptoKey * key;

  r_mpint_init_str (&n, "988672111837205085526346618740053", 0, 10);
  r_mpint_init_str (&e, "65537", 0, 10);
  r_assert_cmpptr ((key = r_rsa_pub_key_new (NULL, &e)), ==, NULL);
  r_assert_cmpptr ((key = r_rsa_pub_key_new (&n, NULL)), ==, NULL);

  r_assert_cmpptr ((key = r_rsa_pub_key_new (&n, &e)), !=, NULL);
  r_mpint_clear (&n);
  r_mpint_clear (&e);

  r_crypto_key_unref (key);
}
RTEST_END;

static const ruint8 rsa_encrypted[] = {
  0x07, 0x19, 0xde, 0x9c, 0xbf, 0xea, 0x34, 0xbd, 0x0f, 0x9a, 0x15, 0x6f, 0x13, 0xa6, 0x3e, 0xb6,
  0xc3, 0x23, 0x5f, 0x08, 0x73, 0x4a, 0x8e, 0x25, 0x31, 0xea, 0xa7, 0xbc, 0xd3, 0x62, 0x4a, 0x53,
  0xc3, 0x6f, 0xa7, 0x76, 0xad, 0x91, 0xda, 0xe1, 0x44, 0x52, 0xa4, 0x75, 0x63, 0x25, 0x88, 0x00,
  0xa8, 0xe6, 0xbd, 0xa3, 0x3b, 0xeb, 0xc9, 0xfe, 0x5b, 0x67, 0x51, 0xdf, 0x11, 0xf4, 0xdb, 0xa2,
  0x47, 0x20, 0x54, 0x4c, 0x3f, 0x8f, 0x94, 0x24, 0x20, 0x71, 0xdf, 0xde, 0x44, 0x87, 0xc4, 0x36,
  0x8e, 0x9c, 0x09, 0x45, 0x3e, 0x86, 0xf5, 0x8a, 0x60, 0x4b, 0x66, 0x3f, 0x90, 0x8c, 0x71, 0x39,
  0xe0, 0x97, 0xbb, 0xf9, 0x81, 0xaf, 0xa5, 0xb2, 0x44, 0xa0, 0x84, 0x09, 0xd2, 0x3e, 0x9c, 0xf0,
  0x98, 0x4d, 0xc9, 0xa7, 0xe2, 0x67, 0x37, 0x42, 0x23, 0xc3, 0x3e, 0xfb, 0x06, 0xdf, 0x6a, 0xb2
};
RTEST (rrsa, decrypt_raw, RTEST_FAST)
{
  static const ruint8 expected[] = {
    0x00, 0x02, 0x7b, 0xd2, 0xaf, 0x47, 0xbf, 0xc4, 0x5a, 0x7a, 0x94, 0x2f, 0x1d, 0x21, 0xee, 0x75,
    0xc7, 0x78, 0x33, 0xe0, 0x97, 0x36, 0x0c, 0xf8, 0x2a, 0x26, 0xec, 0x1e, 0x44, 0xe2, 0xe8, 0x5a,
    0x41, 0x06, 0x69, 0xcc, 0x61, 0x3d, 0x0e, 0xd8, 0x1b, 0x43, 0x94, 0x5d, 0x71, 0xba, 0xc4, 0xd8,
    0xe7, 0x9c, 0x12, 0x79, 0x21, 0x83, 0xbd, 0x30, 0xa5, 0xe8, 0x5e, 0x3f, 0x89, 0x9b, 0x6b, 0xa4,
    0xe3, 0xea, 0x32, 0xd7, 0x9e, 0xdc, 0xfb, 0xa8, 0xe9, 0xc2, 0x38, 0xfd, 0xc1, 0x39, 0x7c, 0xf8,
    0x4e, 0xb2, 0xc3, 0x67, 0xa8, 0xd9, 0x5e, 0xa0, 0x42, 0xe2, 0x5c, 0xf4, 0x56, 0xe8, 0xa2, 0x1d,
    0x95, 0xc9, 0xf0, 0x7d, 0x31, 0x6c, 0xbc, 0xa6, 0x9e, 0x7d, 0x4c, 0x58, 0xeb, 0xde, 0xf5, 0xa3,
    0xa1, 0x52, 0x14, 0xd5, 0x47, 0xd5, 0x16, 0x82, 0x00, 0x66, 0x6f, 0x6f, 0x62, 0x61, 0x72, 0x0a
  };

  ruint8 decrypted[sizeof (expected)];
  rmpint n, e, d;
  RCryptoKey * key;
  rsize size = sizeof (expected);

  r_mpint_init_str (&n,
      "0x00aa18aba43b50deef38598faf87d2ab634e4571c130a9bca7b878267414faab8b47"
      "1bd8965f5c9fc3818485eaf529c26246f3055064a8de19c8c338be5496cbaeb059dc0b"
      "358143b44a35449eb264113121a455bd7fde3fac919e94b56fb9bb4f651cdb23ead439"
      "d6cd523eb08191e75b35fd13a7419b3090f24787bd4f4e1967", NULL, 16);
  r_mpint_init_str (&d,
      "0x1628e4a39ebea86c8df0cd11572691017cfefb14ea1c12e1dedc7856032dad0f9612"
      "00a38684f0a36dca30102e2464989d19a805933794c7d329ebc890089d3c4c6f602766"
      "e5d62add74e82e490bbf92f6a482153853031be2844a700557b97673e727cd1316d3e6"
      "fa7fc991d4227366ec552cbe90d367ef2e2e79fe66d26311", NULL, 16);
  r_mpint_init_str (&e, "65537", NULL, 10);

  r_assert_cmpptr ((key = r_rsa_priv_key_new (&n, &e, &d)), !=, NULL);
  r_assert_cmpuint (r_rsa_raw_decrypt (key, rsa_encrypted, sizeof (rsa_encrypted),
        decrypted, &size), ==, R_CRYPTO_OK);
  r_assert_cmpuint (size, ==, sizeof (expected));
  r_assert_cmpmem (decrypted, ==, expected, sizeof (expected));

  r_mpint_clear (&n);
  r_mpint_clear (&d);
  r_mpint_clear (&e);

  r_crypto_key_unref (key);
}
RTEST_END;

RTEST (rrsa, decrypt_pkcs, RTEST_FAST)
{
  rchar expected[] = "foobar\n";
  ruint8 decrypted[sizeof (expected)];
  rmpint n, e, d;
  RCryptoKey * key;
  rsize size = sizeof (expected);

  r_mpint_init_str (&n,
      "0x00aa18aba43b50deef38598faf87d2ab634e4571c130a9bca7b878267414faab8b47"
      "1bd8965f5c9fc3818485eaf529c26246f3055064a8de19c8c338be5496cbaeb059dc0b"
      "358143b44a35449eb264113121a455bd7fde3fac919e94b56fb9bb4f651cdb23ead439"
      "d6cd523eb08191e75b35fd13a7419b3090f24787bd4f4e1967", NULL, 16);
  r_mpint_init_str (&d,
      "0x1628e4a39ebea86c8df0cd11572691017cfefb14ea1c12e1dedc7856032dad0f9612"
      "00a38684f0a36dca30102e2464989d19a805933794c7d329ebc890089d3c4c6f602766"
      "e5d62add74e82e490bbf92f6a482153853031be2844a700557b97673e727cd1316d3e6"
      "fa7fc991d4227366ec552cbe90d367ef2e2e79fe66d26311", NULL, 16);
  r_mpint_init_str (&e, "65537", NULL, 10);

  r_assert_cmpptr ((key = r_rsa_priv_key_new (&n, &e, &d)), !=, NULL);
  r_assert_cmpuint (r_rsa_pkcs1v1_5_decrypt (key, rsa_encrypted, sizeof (rsa_encrypted),
        decrypted, &size), ==, R_CRYPTO_OK);
  r_assert_cmpuint (size, ==, r_strlen (expected));
  r_assert_cmpmem (decrypted, ==, expected, r_strlen (expected));

  r_mpint_clear (&n);
  r_mpint_clear (&d);
  r_mpint_clear (&e);

  r_crypto_key_unref (key);
}
RTEST_END;

RTEST (rrsa, encrypt_pkcs_with_public_key, RTEST_FAST)
{
  static const ruint8 plain[] = { 'h', 'e', 'l', 'l', 'o', ' ', 'r', 's', 'a' };
  rmpint n, e, d;
  RCryptoKey * pub, * priv;
  RPrng * prng;
  ruint8 enc[256], dec[sizeof (plain)];
  rsize enclen = sizeof (enc), declen = sizeof (dec);

  r_mpint_init_str (&n,
      "0x00aa18aba43b50deef38598faf87d2ab634e4571c130a9bca7b878267414faab8b47"
      "1bd8965f5c9fc3818485eaf529c26246f3055064a8de19c8c338be5496cbaeb059dc0b"
      "358143b44a35449eb264113121a455bd7fde3fac919e94b56fb9bb4f651cdb23ead439"
      "d6cd523eb08191e75b35fd13a7419b3090f24787bd4f4e1967", NULL, 16);
  r_mpint_init_str (&d,
      "0x1628e4a39ebea86c8df0cd11572691017cfefb14ea1c12e1dedc7856032dad0f9612"
      "00a38684f0a36dca30102e2464989d19a805933794c7d329ebc890089d3c4c6f602766"
      "e5d62add74e82e490bbf92f6a482153853031be2844a700557b97673e727cd1316d3e6"
      "fa7fc991d4227366ec552cbe90d367ef2e2e79fe66d26311", NULL, 16);
  r_mpint_init_str (&e, "65537", NULL, 10);

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((pub = r_rsa_pub_key_new (&n, &e)), !=, NULL);
  r_assert_cmpptr ((priv = r_rsa_priv_key_new (&n, &e, &d)), !=, NULL);

  /* Encrypting with the PUBLIC key must succeed (it previously rejected
   * anything but a private key) and round-trip through the private key. */
  r_assert_cmpuint (r_crypto_key_encrypt (pub, prng, plain, sizeof (plain), enc, &enclen),
      ==, R_CRYPTO_OK);
  r_assert_cmpuint (r_rsa_pkcs1v1_5_decrypt (priv, enc, enclen, dec, &declen),
      ==, R_CRYPTO_OK);
  r_assert_cmpuint (declen, ==, sizeof (plain));
  r_assert_cmpmem (dec, ==, plain, sizeof (plain));

  r_mpint_clear (&n);
  r_mpint_clear (&e);
  r_mpint_clear (&d);
  r_crypto_key_unref (pub);
  r_crypto_key_unref (priv);
  r_prng_unref (prng);
}
RTEST_END;

/* The encrypted plaintext for `rsa_encrypted` above is "foobar\n",
 * 7 bytes. The implicit-rejection variant takes a fixed out_size
 * and returns either the real plaintext (when padding valid AND
 * length matches out_size) or a deterministic synthetic of the
 * same shape. */
#define _DECRYPT_IMPLICIT_INIT(_key)                                              \
  rmpint __n, __e, __d;                                                           \
  r_mpint_init_str (&__n,                                                         \
      "0x00aa18aba43b50deef38598faf87d2ab634e4571c130a9bca7b878267414faab8b47"    \
      "1bd8965f5c9fc3818485eaf529c26246f3055064a8de19c8c338be5496cbaeb059dc0b"    \
      "358143b44a35449eb264113121a455bd7fde3fac919e94b56fb9bb4f651cdb23ead439"    \
      "d6cd523eb08191e75b35fd13a7419b3090f24787bd4f4e1967", NULL, 16);            \
  r_mpint_init_str (&__d,                                                         \
      "0x1628e4a39ebea86c8df0cd11572691017cfefb14ea1c12e1dedc7856032dad0f9612"    \
      "00a38684f0a36dca30102e2464989d19a805933794c7d329ebc890089d3c4c6f602766"    \
      "e5d62add74e82e490bbf92f6a482153853031be2844a700557b97673e727cd1316d3e6"    \
      "fa7fc991d4227366ec552cbe90d367ef2e2e79fe66d26311", NULL, 16);              \
  r_mpint_init_str (&__e, "65537", NULL, 10);                                     \
  r_assert_cmpptr (((_key) = r_rsa_priv_key_new (&__n, &__e, &__d)), !=, NULL)

#define _DECRYPT_IMPLICIT_FINI(_key)                                              \
  r_mpint_clear (&__n);                                                           \
  r_mpint_clear (&__d);                                                           \
  r_mpint_clear (&__e);                                                           \
  r_crypto_key_unref ((_key))

RTEST (rrsa, decrypt_pkcs_implicit_valid, RTEST_FAST)
{
  /* The "foobar\n" plaintext is 7 bytes; ask the implicit-rejection
   * API for exactly that, and the real plaintext must come back. */
  static const rchar expected[] = "foobar\n";
  ruint8 out[7];
  RCryptoKey * key;

  _DECRYPT_IMPLICIT_INIT (key);
  r_assert_cmpuint (r_rsa_pkcs1v1_5_decrypt_implicit (key,
        rsa_encrypted, sizeof (rsa_encrypted), out, sizeof (out)),
      ==, R_CRYPTO_OK);
  r_assert_cmpmem (out, ==, expected, sizeof (out));
  _DECRYPT_IMPLICIT_FINI (key);
}
RTEST_END;

RTEST (rrsa, decrypt_pkcs_implicit_wrong_length_synthetic, RTEST_FAST)
{
  /* Same valid ciphertext but the caller asks for a different
   * length than the real plaintext (7 bytes). The function must
   * still return R_CRYPTO_OK with the requested-length synthetic
   * - no error-code divergence, no length divergence, no oracle. */
  static const rchar real_pt[] = "foobar\n";
  ruint8 out_short[3];
  ruint8 out_long[16];
  RCryptoKey * key;

  _DECRYPT_IMPLICIT_INIT (key);
  r_assert_cmpuint (r_rsa_pkcs1v1_5_decrypt_implicit (key,
        rsa_encrypted, sizeof (rsa_encrypted), out_short, sizeof (out_short)),
      ==, R_CRYPTO_OK);
  /* The synthetic must not coincide with a prefix of the real
   * plaintext - the chance of collision on 3 random bytes drawn
   * from HMAC-SHA256 is 2^-24, fine for a single test. */
  r_assert_cmpmem (out_short, !=, real_pt, sizeof (out_short));

  r_assert_cmpuint (r_rsa_pkcs1v1_5_decrypt_implicit (key,
        rsa_encrypted, sizeof (rsa_encrypted), out_long, sizeof (out_long)),
      ==, R_CRYPTO_OK);
  _DECRYPT_IMPLICIT_FINI (key);
}
RTEST_END;

RTEST (rrsa, decrypt_pkcs_implicit_bad_padding_synthetic, RTEST_FAST)
{
  /* Flip the first ciphertext byte: with overwhelming probability
   * the recovered em no longer starts with 0x00 0x02, so the
   * padding check fails. The function must still return R_CRYPTO_OK
   * with a synthetic of the requested length, and the synthetic
   * must NOT match the real plaintext. */
  static const rchar real_pt[] = "foobar\n";
  ruint8 corrupt_ct[sizeof (rsa_encrypted)];
  ruint8 out[7];
  RCryptoKey * key;

  r_memcpy (corrupt_ct, rsa_encrypted, sizeof (rsa_encrypted));
  corrupt_ct[0] ^= 0x55;

  _DECRYPT_IMPLICIT_INIT (key);
  r_assert_cmpuint (r_rsa_pkcs1v1_5_decrypt_implicit (key,
        corrupt_ct, sizeof (corrupt_ct), out, sizeof (out)),
      ==, R_CRYPTO_OK);
  r_assert_cmpmem (out, !=, real_pt, sizeof (out));
  _DECRYPT_IMPLICIT_FINI (key);
}
RTEST_END;

RTEST (rrsa, decrypt_pkcs_implicit_synthetic_deterministic, RTEST_FAST)
{
  /* Same (key, ciphertext, out_size) must produce the same
   * synthetic across calls - replay protection. An attacker
   * submitting the same crafted ciphertext repeatedly gets the
   * same bytes back as if it were a deterministic decrypt. */
  ruint8 corrupt_ct[sizeof (rsa_encrypted)];
  ruint8 out_a[32], out_b[32];
  RCryptoKey * key;

  r_memcpy (corrupt_ct, rsa_encrypted, sizeof (rsa_encrypted));
  corrupt_ct[0] ^= 0xA5;

  _DECRYPT_IMPLICIT_INIT (key);
  r_assert_cmpuint (r_rsa_pkcs1v1_5_decrypt_implicit (key,
        corrupt_ct, sizeof (corrupt_ct), out_a, sizeof (out_a)),
      ==, R_CRYPTO_OK);
  r_assert_cmpuint (r_rsa_pkcs1v1_5_decrypt_implicit (key,
        corrupt_ct, sizeof (corrupt_ct), out_b, sizeof (out_b)),
      ==, R_CRYPTO_OK);
  r_assert_cmpmem (out_a, ==, out_b, sizeof (out_a));
  _DECRYPT_IMPLICIT_FINI (key);
}
RTEST_END;

RTEST (rrsa, decrypt_pkcs_implicit_synthetic_varies_by_ct, RTEST_FAST)
{
  /* Different ciphertexts (both failing padding) must produce
   * different synthetics - otherwise the synthetic itself becomes
   * an oracle (an attacker who finds two CTs with matching output
   * learns something about the key). */
  ruint8 ct_a[sizeof (rsa_encrypted)];
  ruint8 ct_b[sizeof (rsa_encrypted)];
  ruint8 out_a[32], out_b[32];
  RCryptoKey * key;

  r_memcpy (ct_a, rsa_encrypted, sizeof (rsa_encrypted));
  r_memcpy (ct_b, rsa_encrypted, sizeof (rsa_encrypted));
  ct_a[0] ^= 0x11;
  ct_b[0] ^= 0x22;

  _DECRYPT_IMPLICIT_INIT (key);
  r_assert_cmpuint (r_rsa_pkcs1v1_5_decrypt_implicit (key,
        ct_a, sizeof (ct_a), out_a, sizeof (out_a)), ==, R_CRYPTO_OK);
  r_assert_cmpuint (r_rsa_pkcs1v1_5_decrypt_implicit (key,
        ct_b, sizeof (ct_b), out_b, sizeof (out_b)), ==, R_CRYPTO_OK);
  r_assert_cmpmem (out_a, !=, out_b, sizeof (out_a));
  _DECRYPT_IMPLICIT_FINI (key);
}
RTEST_END;

RTEST (rrsa, decrypt_pkcs_implicit_arg_validation, RTEST_FAST)
{
  /* NULL / wrong-type / wrong-size / over-long out_size all
   * surface as input errors. These checks happen before the raw
   * decrypt so they don't interact with the constant-time path. */
  ruint8 out[7];
  RCryptoKey * key;

  _DECRYPT_IMPLICIT_INIT (key);
  r_assert_cmpuint (r_rsa_pkcs1v1_5_decrypt_implicit (NULL,
        rsa_encrypted, sizeof (rsa_encrypted), out, sizeof (out)),
      ==, R_CRYPTO_INVAL);
  r_assert_cmpuint (r_rsa_pkcs1v1_5_decrypt_implicit (key,
        NULL, sizeof (rsa_encrypted), out, sizeof (out)),
      ==, R_CRYPTO_INVAL);
  r_assert_cmpuint (r_rsa_pkcs1v1_5_decrypt_implicit (key,
        rsa_encrypted, sizeof (rsa_encrypted), NULL, sizeof (out)),
      ==, R_CRYPTO_INVAL);
  r_assert_cmpuint (r_rsa_pkcs1v1_5_decrypt_implicit (key,
        rsa_encrypted, sizeof (rsa_encrypted) - 1, out, sizeof (out)),
      ==, R_CRYPTO_WRONG_SIZE);
  /* out_size == 0 is rejected. */
  r_assert_cmpuint (r_rsa_pkcs1v1_5_decrypt_implicit (key,
        rsa_encrypted, sizeof (rsa_encrypted), out, 0),
      ==, R_CRYPTO_WRONG_SIZE);
  /* out_size > k - 11 (where k = 128 for this 1024-bit modulus) is
   * rejected: a message that big can't fit any valid PKCS#1 padding. */
  r_assert_cmpuint (r_rsa_pkcs1v1_5_decrypt_implicit (key,
        rsa_encrypted, sizeof (rsa_encrypted), out, 128 - 10),
      ==, R_CRYPTO_WRONG_SIZE);
  _DECRYPT_IMPLICIT_FINI (key);
}
RTEST_END;


RTEST (rrsa, pkcs1v1_5_decrypt_buffer_too_small, RTEST_FAST)
{
  rmpint n, e, d;
  RCryptoKey * key;
  ruint8 dst[1];
  rsize size = 0;

  r_mpint_init_str (&n,
      "0x00aa18aba43b50deef38598faf87d2ab634e4571c130a9bca7b878267414faab8b47"
      "1bd8965f5c9fc3818485eaf529c26246f3055064a8de19c8c338be5496cbaeb059dc0b"
      "358143b44a35449eb264113121a455bd7fde3fac919e94b56fb9bb4f651cdb23ead439"
      "d6cd523eb08191e75b35fd13a7419b3090f24787bd4f4e1967", NULL, 16);
  r_mpint_init_str (&d,
      "0x1628e4a39ebea86c8df0cd11572691017cfefb14ea1c12e1dedc7856032dad0f9612"
      "00a38684f0a36dca30102e2464989d19a805933794c7d329ebc890089d3c4c6f602766"
      "e5d62add74e82e490bbf92f6a482153853031be2844a700557b97673e727cd1316d3e6"
      "fa7fc991d4227366ec552cbe90d367ef2e2e79fe66d26311", NULL, 16);
  r_mpint_init_str (&e, "65537", NULL, 10);

  r_assert_cmpptr ((key = r_rsa_priv_key_new (&n, &e, &d)), !=, NULL);
  /* outsize=0 forces the scratch-buffer path; padding strips fine but
   * the output buffer can't hold the plaintext, so the function must
   * still reach the out_wipe label and return BUFFER_TOO_SMALL. */
  r_assert_cmpuint (r_rsa_pkcs1v1_5_decrypt (key, rsa_encrypted, sizeof (rsa_encrypted),
        dst, &size), ==, R_CRYPTO_BUFFER_TOO_SMALL);

  r_mpint_clear (&n);
  r_mpint_clear (&d);
  r_mpint_clear (&e);
  r_crypto_key_unref (key);
}
RTEST_END;

RTEST (rrsa, priv_key_new_marks_d_secure, RTEST_FAST)
{
  rmpint n, e, d, out;
  RCryptoKey * key;

  r_mpint_init_str (&n,
      "0x00aa18aba43b50deef38598faf87d2ab634e4571c130a9bca7b878267414faab8b47"
      "1bd8965f5c9fc3818485eaf529c26246f3055064a8de19c8c338be5496cbaeb059dc0b"
      "358143b44a35449eb264113121a455bd7fde3fac919e94b56fb9bb4f651cdb23ead439"
      "d6cd523eb08191e75b35fd13a7419b3090f24787bd4f4e1967", NULL, 16);
  r_mpint_init_str (&d,
      "0x1628e4a39ebea86c8df0cd11572691017cfefb14ea1c12e1dedc7856032dad0f9612"
      "00a38684f0a36dca30102e2464989d19a805933794c7d329ebc890089d3c4c6f602766"
      "e5d62add74e82e490bbf92f6a482153853031be2844a700557b97673e727cd1316d3e6"
      "fa7fc991d4227366ec552cbe90d367ef2e2e79fe66d26311", NULL, 16);
  r_mpint_init_str (&e, "65537", NULL, 10);
  r_mpint_init (&out);

  r_assert_cmpptr ((key = r_rsa_priv_key_new (&n, &e, &d)), !=, NULL);
  r_assert (r_rsa_priv_key_get_d (key, &out));
  r_assert_cmpuint (out.flags & R_MPINT_FLAG_SECURE_CLEAR, !=, 0);

  r_mpint_clear (&out);
  r_mpint_clear (&n);
  r_mpint_clear (&d);
  r_mpint_clear (&e);
  r_crypto_key_unref (key);
}
RTEST_END;

/* RFC 8017, section 3.1: n is odd, and e is odd and between 3 and n - 1. */
static const struct {
  const rchar * n, * e;
  rboolean valid;
} r_test_rsa_pub_values[] = {
  { "0xc00000000000000b", "3",                   TRUE  },
  { "0xc00000000000000b", "0x10001",             TRUE  },
  { "0xc00000000000000b", "0xc000000000000009",  TRUE  },
  { "0xc00000000000000b", "0xc00000000000000b",  FALSE },
  { "0xc00000000000000b", "0xc00000000000000d",  FALSE },
  { "0xc00000000000000b", "0",                   FALSE },
  { "0xc00000000000000b", "1",                   FALSE },
  { "0xc00000000000000b", "2",                   FALSE },
  { "0xc00000000000000b", "0x10000",             FALSE },
  { "0xc00000000000000a", "3",                   FALSE },
  { "0",                  "3",                   FALSE },
};

RTEST_LOOP (rrsa, key_new_checks_public_values, RTEST_FAST,
    0, R_N_ELEMENTS (r_test_rsa_pub_values))
{
  const rboolean valid = r_test_rsa_pub_values[__i].valid;
  ruint8 nbuf[16], ebuf[16];
  const ruint8 dbuf[] = { 7 };
  RCryptoKey * keys[5];
  rmpint n, e, d;
  rsize i;

  r_mpint_init_str (&n, r_test_rsa_pub_values[__i].n, NULL, 0);
  r_mpint_init_str (&e, r_test_rsa_pub_values[__i].e, NULL, 0);
  r_mpint_init_str (&d, "7", NULL, 0);
  r_assert (r_mpint_to_binary_with_size (&n, nbuf, sizeof (nbuf)));
  r_assert (r_mpint_to_binary_with_size (&e, ebuf, sizeof (ebuf)));

  keys[0] = r_rsa_pub_key_new (&n, &e);
  keys[1] = r_rsa_pub_key_new_binary (nbuf, sizeof (nbuf), ebuf, sizeof (ebuf));
  keys[2] = r_rsa_priv_key_new (&n, &e, &d);
  keys[3] = r_rsa_priv_key_new_full (0, &n, &e, &d, NULL, NULL, NULL, NULL, NULL);
  keys[4] = r_rsa_priv_key_new_binary (nbuf, sizeof (nbuf), ebuf, sizeof (ebuf),
      dbuf, sizeof (dbuf));
  for (i = 0; i < R_N_ELEMENTS (keys); i++) {
    r_assert_cmpint (keys[i] != NULL, ==, valid);
    if (keys[i] != NULL)
      r_crypto_key_unref (keys[i]);
  }

  r_mpint_clear (&n);
  r_mpint_clear (&e);
  r_mpint_clear (&d);
}
RTEST_END;

/* RFC 8017, section 3.2: d is less than n, and odd since e * d is 1 modulo an even number. */
static const struct {
  const rchar * d;
  rboolean valid;
} r_test_rsa_priv_exponents[] = {
  { "3",                   TRUE  },
  { "0xc000000000000009",  TRUE  },
  { "0xc00000000000000b",  FALSE },
  { "0xc00000000000000d",  FALSE },
  { "0",                   FALSE },
  { "1",                   FALSE },
  { "2",                   FALSE },
  { "0xc000000000000008",  FALSE },
};

RTEST_LOOP (rrsa, key_new_checks_private_exponent, RTEST_FAST,
    0, R_N_ELEMENTS (r_test_rsa_priv_exponents))
{
  static const ruint8 nbuf[] = { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0b }, ebuf[] = { 3 };
  ruint8 dbuf[16];
  RCryptoKey * keys[3];
  rmpint n, e, d;
  rsize i;

  r_mpint_init_binary (&n, nbuf, sizeof (nbuf));
  r_mpint_init_binary (&e, ebuf, sizeof (ebuf));
  r_mpint_init_str (&d, r_test_rsa_priv_exponents[__i].d, NULL, 0);
  r_assert (r_mpint_to_binary_with_size (&d, dbuf, sizeof (dbuf)));

  keys[0] = r_rsa_priv_key_new (&n, &e, &d);
  keys[1] = r_rsa_priv_key_new_full (0, &n, &e, &d, NULL, NULL, NULL, NULL, NULL);
  keys[2] = r_rsa_priv_key_new_binary (nbuf, sizeof (nbuf), ebuf, sizeof (ebuf),
      dbuf, sizeof (dbuf));
  for (i = 0; i < R_N_ELEMENTS (keys); i++) {
    r_assert_cmpint (keys[i] != NULL, ==, r_test_rsa_priv_exponents[__i].valid);
    if (keys[i] != NULL)
      r_crypto_key_unref (keys[i]);
  }

  r_mpint_clear (&n);
  r_mpint_clear (&e);
  r_mpint_clear (&d);
}
RTEST_END;

RTEST (rrsa, asn1_pub_checks_public_values, RTEST_FAST)
{
  /* SubjectPublicKeyInfo with a modulus of 8 bytes, which starts at 25, and an
   * exponent of 3 bytes, which starts at 35. */
  static const ruint8 der[] = {
    0x30, 0x24, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    0x03, 0x13, 0x00, 0x30, 0x10, 0x02, 0x09, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0b,
    0x02, 0x03, 0x01, 0x00, 0x01
  };
  static const struct { rsize pos; ruint8 value; rboolean valid; } cases[] = {
    { 35, 0x01, TRUE  }, /* unchanged */
    { 35, 0x00, FALSE }, /* e = 1 */
    { 37, 0x00, FALSE }, /* e = 0x10000 */
    { 35, 0xff, FALSE }, /* e is negative */
    { 32, 0x0a, FALSE }, /* n is even */
    { 24, 0xff, FALSE }, /* n is negative */
  };
  ruint8 buf[sizeof (der)];
  RAsn1BinDecoder * dec;
  RCryptoKey * key;
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;

    r_memcpy (buf, der, sizeof (buf));
    buf[cases[i].pos] = cases[i].value;
    r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, buf, sizeof (buf))), !=, NULL);
    r_assert_cmpuint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
    key = r_crypto_key_from_asn1_public_key (dec, &tlv);
    r_assert_cmpint (key != NULL, ==, cases[i].valid);
    if (key != NULL)
      r_crypto_key_unref (key);
    r_asn1_bin_decoder_unref (dec);
  }
}
RTEST_END;

RTEST (rrsa, asn1_priv_checks_values, RTEST_FAST)
{
  /* RSAPrivateKey with e at 18 and d at 21, and 0 for all the CRT values. */
  static const ruint8 der[] = {
    0x30, 0x23, 0x02, 0x01, 0x00, 0x02, 0x09, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0b,
    0x02, 0x01, 0x03, 0x02, 0x01, 0x07,
    0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00
  };
  static const struct { rsize pos; ruint8 value; rboolean valid; } cases[] = {
    { 21, 0x07, TRUE  }, /* unchanged */
    { 21, 0x00, FALSE }, /* d = 0 */
    { 21, 0x06, FALSE }, /* d is even */
    { 21, 0xf9, FALSE }, /* d is negative */
    { 18, 0x01, FALSE }, /* e = 1 */
    { 15, 0x0a, FALSE }, /* n is even */
  };
  ruint8 buf[sizeof (der)];
  RAsn1BinDecoder * dec;
  RCryptoKey * key;
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;

    r_memcpy (buf, der, sizeof (buf));
    buf[cases[i].pos] = cases[i].value;
    r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, buf, sizeof (buf))), !=, NULL);
    r_assert_cmpuint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
    key = r_rsa_priv_key_new_from_asn1 (dec, &tlv);
    r_assert_cmpint (key != NULL, ==, cases[i].valid);
    if (key != NULL)
      r_crypto_key_unref (key);
    r_asn1_bin_decoder_unref (dec);
  }
}
RTEST_END;

RTEST (rrsa, asn1_priv_truncated, RTEST_FAST)
{
  /* SEQUENCE { INTEGER 0 } */
  static const ruint8 der[] = { 0x30, 0x03, 0x02, 0x01, 0x00 };
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, der, sizeof (der))), !=, NULL);
  r_assert_cmpuint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  r_assert_cmpptr (r_rsa_priv_key_new_from_asn1 (dec, &tlv), ==, NULL);
  r_asn1_bin_decoder_unref (dec);
}
RTEST_END;

RTEST (rrsa, encrypt_decrypt_1024, RTEST_FAST)
{
  rchar before[] = "foobar\n";
  ruint8 intermediate[128];
  ruint8 after[sizeof (before)];
  rsize size = sizeof (intermediate);
  rmpint n, e, d;
  RCryptoKey * key;
  RPrng * prng;

  r_mpint_init_str (&n,
      "0x00aa18aba43b50deef38598faf87d2ab634e4571c130a9bca7b878267414faab8b47"
      "1bd8965f5c9fc3818485eaf529c26246f3055064a8de19c8c338be5496cbaeb059dc0b"
      "358143b44a35449eb264113121a455bd7fde3fac919e94b56fb9bb4f651cdb23ead439"
      "d6cd523eb08191e75b35fd13a7419b3090f24787bd4f4e1967", NULL, 16);
  r_mpint_init_str (&d,
      "0x1628e4a39ebea86c8df0cd11572691017cfefb14ea1c12e1dedc7856032dad0f9612"
      "00a38684f0a36dca30102e2464989d19a805933794c7d329ebc890089d3c4c6f602766"
      "e5d62add74e82e490bbf92f6a482153853031be2844a700557b97673e727cd1316d3e6"
      "fa7fc991d4227366ec552cbe90d367ef2e2e79fe66d26311", NULL, 16);
  r_mpint_init_str (&e, "65537", NULL, 10);

  r_assert_cmpptr ((key = r_rsa_priv_key_new (&n, &e, &d)), !=, NULL);
  r_assert_cmpptr ((prng = r_rand_prng_new ()), !=, NULL);
  r_assert_cmpuint (r_rsa_pkcs1v1_5_encrypt (key, prng,
        before, r_strlen (before), intermediate, &size), ==, R_CRYPTO_OK);
  r_assert_cmpuint (size, ==, 128);
  size = sizeof (after);
  r_assert_cmpuint (r_rsa_pkcs1v1_5_decrypt (key,
        intermediate, 128, after, &size), ==, R_CRYPTO_OK);

  r_mpint_clear (&n);
  r_mpint_clear (&d);
  r_mpint_clear (&e);

  r_prng_unref (prng);
  r_crypto_key_unref (key);
}
RTEST_END;

RTEST (rrsa, decrypt_raw_stable_under_blinding, RTEST_FAST)
{
  /* Each call re-rolls the blinding factor, so the per-call intermediate
   * timing/state differs; the plaintext must still come out identical. */
  static const ruint8 rsa_n[] = {
    0xaa, 0x18, 0xab, 0xa4, 0x3b, 0x50, 0xde, 0xef, 0x38, 0x59, 0x8f, 0xaf,
    0x87, 0xd2, 0xab, 0x63, 0x4e, 0x45, 0x71, 0xc1, 0x30, 0xa9, 0xbc, 0xa7,
    0xb8, 0x78, 0x26, 0x74, 0x14, 0xfa, 0xab, 0x8b, 0x47, 0x1b, 0xd8, 0x96,
    0x5f, 0x5c, 0x9f, 0xc3, 0x81, 0x84, 0x85, 0xea, 0xf5, 0x29, 0xc2, 0x62,
    0x46, 0xf3, 0x05, 0x50, 0x64, 0xa8, 0xde, 0x19, 0xc8, 0xc3, 0x38, 0xbe,
    0x54, 0x96, 0xcb, 0xae, 0xb0, 0x59, 0xdc, 0x0b, 0x35, 0x81, 0x43, 0xb4,
    0x4a, 0x35, 0x44, 0x9e, 0xb2, 0x64, 0x11, 0x31, 0x21, 0xa4, 0x55, 0xbd,
    0x7f, 0xde, 0x3f, 0xac, 0x91, 0x9e, 0x94, 0xb5, 0x6f, 0xb9, 0xbb, 0x4f,
    0x65, 0x1c, 0xdb, 0x23, 0xea, 0xd4, 0x39, 0xd6, 0xcd, 0x52, 0x3e, 0xb0,
    0x81, 0x91, 0xe7, 0x5b, 0x35, 0xfd, 0x13, 0xa7, 0x41, 0x9b, 0x30, 0x90,
    0xf2, 0x47, 0x87, 0xbd, 0x4f, 0x4e, 0x19, 0x67
  };
  static const ruint8 rsa_e[] = { 0x01, 0x00, 0x01 };
  static const ruint8 rsa_d[] = {
    0x16, 0x28, 0xe4, 0xa3, 0x9e, 0xbe, 0xa8, 0x6c, 0x8d, 0xf0, 0xcd, 0x11,
    0x57, 0x26, 0x91, 0x01, 0x7c, 0xfe, 0xfb, 0x14, 0xea, 0x1c, 0x12, 0xe1,
    0xde, 0xdc, 0x78, 0x56, 0x03, 0x2d, 0xad, 0x0f, 0x96, 0x12, 0x00, 0xa3,
    0x86, 0x84, 0xf0, 0xa3, 0x6d, 0xca, 0x30, 0x10, 0x2e, 0x24, 0x64, 0x98,
    0x9d, 0x19, 0xa8, 0x05, 0x93, 0x37, 0x94, 0xc7, 0xd3, 0x29, 0xeb, 0xc8,
    0x90, 0x08, 0x9d, 0x3c, 0x4c, 0x6f, 0x60, 0x27, 0x66, 0xe5, 0xd6, 0x2a,
    0xdd, 0x74, 0xe8, 0x2e, 0x49, 0x0b, 0xbf, 0x92, 0xf6, 0xa4, 0x82, 0x15,
    0x38, 0x53, 0x03, 0x1b, 0xe2, 0x84, 0x4a, 0x70, 0x05, 0x57, 0xb9, 0x76,
    0x73, 0xe7, 0x27, 0xcd, 0x13, 0x16, 0xd3, 0xe6, 0xfa, 0x7f, 0xc9, 0x91,
    0xd4, 0x22, 0x73, 0x66, 0xec, 0x55, 0x2c, 0xbe, 0x90, 0xd3, 0x67, 0xef,
    0x2e, 0x2e, 0x79, 0xfe, 0x66, 0xd2, 0x63, 0x11
  };
  rchar before[] = "blinded round-trip";
  ruint8 ct[128];
  ruint8 after1[128], after2[128];
  rsize size;
  RCryptoKey * key;
  RPrng * prng;

  r_assert_cmpptr ((key = r_rsa_priv_key_new_binary (rsa_n, sizeof (rsa_n),
      rsa_e, sizeof (rsa_e), rsa_d, sizeof (rsa_d))), !=, NULL);
  r_assert_cmpptr ((prng = r_rand_prng_new ()), !=, NULL);

  size = sizeof (ct);
  r_assert_cmpuint (r_rsa_pkcs1v1_5_encrypt (key, prng, before, r_strlen (before),
        ct, &size), ==, R_CRYPTO_OK);
  r_assert_cmpuint (size, ==, 128);

  size = sizeof (after1);
  r_assert_cmpuint (r_rsa_raw_decrypt (key, ct, 128, after1, &size), ==, R_CRYPTO_OK);
  size = sizeof (after2);
  r_assert_cmpuint (r_rsa_raw_decrypt (key, ct, 128, after2, &size), ==, R_CRYPTO_OK);
  r_assert_cmpmem (after1, ==, after2, 128);

  r_prng_unref (prng);
  r_crypto_key_unref (key);
}
RTEST_END;

RTEST (rrsa, verify_rejects_non_representative, RTEST_FAST)
{
  static const ruint8 rsa_n[] = {
    0xaa, 0x18, 0xab, 0xa4, 0x3b, 0x50, 0xde, 0xef, 0x38, 0x59, 0x8f, 0xaf,
    0x87, 0xd2, 0xab, 0x63, 0x4e, 0x45, 0x71, 0xc1, 0x30, 0xa9, 0xbc, 0xa7,
    0xb8, 0x78, 0x26, 0x74, 0x14, 0xfa, 0xab, 0x8b, 0x47, 0x1b, 0xd8, 0x96,
    0x5f, 0x5c, 0x9f, 0xc3, 0x81, 0x84, 0x85, 0xea, 0xf5, 0x29, 0xc2, 0x62,
    0x46, 0xf3, 0x05, 0x50, 0x64, 0xa8, 0xde, 0x19, 0xc8, 0xc3, 0x38, 0xbe,
    0x54, 0x96, 0xcb, 0xae, 0xb0, 0x59, 0xdc, 0x0b, 0x35, 0x81, 0x43, 0xb4,
    0x4a, 0x35, 0x44, 0x9e, 0xb2, 0x64, 0x11, 0x31, 0x21, 0xa4, 0x55, 0xbd,
    0x7f, 0xde, 0x3f, 0xac, 0x91, 0x9e, 0x94, 0xb5, 0x6f, 0xb9, 0xbb, 0x4f,
    0x65, 0x1c, 0xdb, 0x23, 0xea, 0xd4, 0x39, 0xd6, 0xcd, 0x52, 0x3e, 0xb0,
    0x81, 0x91, 0xe7, 0x5b, 0x35, 0xfd, 0x13, 0xa7, 0x41, 0x9b, 0x30, 0x90,
    0xf2, 0x47, 0x87, 0xbd, 0x4f, 0x4e, 0x19, 0x67
  };
  static const ruint8 rsa_e[] = { 0x01, 0x00, 0x01 };
  ruint8 hash[32] = { 0 }, sig[128];
  RCryptoKey * key;
  rsize i;

  r_assert_cmpptr ((key = r_rsa_pub_key_new_binary (rsa_n, sizeof (rsa_n),
      rsa_e, sizeof (rsa_e))), !=, NULL);
  /* RFC 8017 RSAVP1: s >= n is an invalid signature, and so is s = 0,
   * which the primitive refuses as its own image. */
  for (i = 0; i < 3; i++) {
    if (i == 0)
      r_memcpy (sig, rsa_n, sizeof (sig));
    else
      r_memset (sig, i == 1 ? 0xff : 0x00, sizeof (sig));
    r_assert_cmpint (r_rsa_pkcs1v1_5_verify_msg_with_hash (key,
          R_MSG_DIGEST_TYPE_SHA256, hash, sizeof (hash), sig, sizeof (sig)),
        ==, R_CRYPTO_VERIFY_FAILED);
    r_assert_cmpint (r_rsa_pss_verify_hash (key, R_MSG_DIGEST_TYPE_SHA256,
          hash, sizeof (hash), sig, sizeof (sig)), ==, R_CRYPTO_VERIFY_FAILED);
  }
  r_assert_cmpint (r_rsa_pkcs1v1_5_verify_msg_with_hash (key,
        R_MSG_DIGEST_TYPE_SHA256, hash, sizeof (hash), sig, sizeof (sig) - 1),
      ==, R_CRYPTO_VERIFY_FAILED);
  r_assert_cmpint (r_rsa_pss_verify_hash (key, R_MSG_DIGEST_TYPE_SHA256,
        hash, sizeof (hash), sig, sizeof (sig) - 1), ==, R_CRYPTO_VERIFY_FAILED);

  r_crypto_key_unref (key);
}
RTEST_END;

RTEST (rrsa, sign_FIPS_186_3_SHA256, RTEST_SLOW)
{
  rmpint n, e, d;
  RCryptoKey * key;
  ruint8 * msg, * expected, sig[2048];
  rsize msgsize, expectedsize, sigsize = sizeof (sig);
  RPrng * prng;

  r_mpint_init_str (&n, "0xcea80475324c1dc8347827818da58bac069d3419c614a6ea1a"
      "c6a3b510dcd72cc516954905e9fef908d45e13006adf27d467a7d83c111d1a5df15ef2"
      "93771aefb920032a5bb989f8e4f5e1b05093d3f130f984c07a772a3683f4dc6fb28a96"
      "815b32123ccdd13954f19d5b8b24a103e771a34c328755c65ed64e1924ffd04d30b214"
      "2cc262f6e0048fef6dbc652f21479ea1c4b1d66d28f4d46ef7185e390cbfa2e0238058"
      "2f3188bb94ebbf05d31487a09aff01fcbb4cd4bfd1f0a833b38c11813c84360bb53c7d"
      "4481031c40bad8713bb6b835cb08098ed15ba31ee4ba728a8c8e10f7294e1b4163b7ae"
      "e57277bfd881a6f9d43e02c6925aa3a043fb7fb78d", NULL, 16);
  r_mpint_init_str (&d, "0x0997634c477c1a039d44c810b2aaa3c7862b0b88d3708272e1"
      "e15f66fc9389709f8a11f3ea6a5af7effa2d01c189c50f0d5bcbe3fa272e56cfc4a4e1"
      "d388a9dcd65df8628902556c8b6bb6a641709b5a35dd2622c73d4640bfa1359d0e76e1"
      "f219f8e33eb9bd0b59ec198eb2fccaae0346bd8b401e12e3c67cb629569c185a2e0f35"
      "a2f741644c1cca5ebb139d77a89a2953fc5e30048c0e619f07c8d21d1e56b8af07193d"
      "0fdf3f49cd49f2ef3138b5138862f1470bd2d16e34a2b9e7777a6c8c8d4cb94b4e8b5d"
      "616cd5393753e7b0f31cc7da559ba8e98d888914e334773baf498ad88d9631eb5fe32e"
      "53a4145bf0ba548bf2b0a50c63f67b14e398a34b0d", NULL, 16);
  r_mpint_init_str (&e, "0x260445", NULL, 16);
  r_assert_cmpptr ((key = r_rsa_priv_key_new (&n, &e, &d)), !=, NULL);
  r_assert_cmpptr ((prng = r_rand_prng_new ()), !=, NULL);

  r_assert_cmpptr ((msg = r_str_hex_mem (
          "0xc43011f3ee88c9c9adcac8bf37221afa31769d347dec705e53aca98993e74606"
          "591867ccd289ba1b4f19365f983e0c578346da76c5e2228a07e4fc9b3d48071633"
          "71a52b68b66873201dc7d6b56616ac2e4cb522120787df7f15a5e8763a54c179c6"
          "35d65816bc19485de3eb35a52040591094fe0e6485a7e0c60e38e7c61551",
          &msgsize)), !=, NULL);
  r_assert_cmpptr ((expected = r_str_hex_mem (
          "0xaa3a4e12eb87596c711c9a22bcabcb9dadffcabcecbd16228889e9bb457d5d22"
          "571a72f034be4783384f43ce6fffc60534b8331cdd5d7c77f49180bfd194b5fd43"
          "a508c66d786c558876735894e6a9300952de792f747045e74d87fd50980230707a"
          "34a4df013ce050bbff0d6f570885c9c7bf8dc499132caee071b41d81ff91b8ce21"
          "aa2f282cbf52389f239afe1490890be21f9d808b3d70b97efd59c0b60e466088bb"
          "42714f212bc90db7e942ebcee60e7b107fff44fb3564ff07d6d02850215fd357d8"
          "97c4d32bef8661689f2d84ff897637fb6d5568a7270e783426b74b7037493e5155"
          "fd7cb3ddddfd36bd8a9c877d71d2a966057c08263d2939c84987",
          &expectedsize)), !=, NULL);

  r_assert_cmpuint (r_rsa_pkcs1v1_5_sign_msg (key, prng, R_MSG_DIGEST_TYPE_SHA256,
        msg, msgsize, sig, &sigsize), ==, R_CRYPTO_OK);
  r_assert_cmpuint (sigsize, ==, expectedsize);
  r_assert_cmpmem (sig, ==, expected, sigsize);

  r_mpint_clear (&n);
  r_mpint_clear (&d);
  r_mpint_clear (&e);

  r_prng_unref (prng);
  r_crypto_key_unref (key);
  r_free (msg);
  r_free (expected);
}
RTEST_END;

RTEST (rrsa, verify_FIPS_186_3_SHA1, RTEST_SLOW)
{
  rmpint n, e;
  RCryptoKey * key;
  ruint8 * msg, * expected;
  rsize msgsize, expectedsize;

  r_mpint_init_str (&n,
      "0xdd07f43534adefb5407cc163aacc7abe9f93cb749643eaec22a3ef16e77813d77df2"
      "0e84a755088872fde21d3d3192f9a78d726ef3d0daa9d6bc19daf6822eb834fbf837ed"
      "03d0f84a7fc7709be382e880e77ba3ce3d91ca1cbf567fc2e62169843489188a128ec8"
      "53079e7942e6590508ea2faab1cf87b860b21b9546442455", NULL, 16);
  r_mpint_init_str (&e, "0xfe3fa1", NULL, 16);
  r_assert_cmpptr ((msg = r_str_hex_mem (
          "0x73ef115a1dec6d91e1aa51c5e11708ead45b2419fb0313d9565ff39e1928a78f"
          "5a662b8c0c91247030f7bc934a5dac9412e99a556d40a6469beb40e7b2ff3c884b"
          "fd28537bf7dd8d05f45419cd96bb3e90fac8aad3e04eb6190c0eeb59eccfc5af7a"
          "b1b85264be71c66ac25e53085c70b5565620152c32b0388905b3f73689cf",
          &msgsize)), !=, NULL);
  r_assert_cmpptr ((expected = r_str_hex_mem (
          "0x25493b7d70cc07e9269a248632c2c89c8514fe8298ed84319ec664f01db980e2"
          "4bbb59eea5867316792fec36cbe9ee9d3c69346b992377f35c08d19de0d6dd3748"
          "2074cf5d3c5cd2b54d09a3ed296187f4ee5b30926a7aa794c88a2c0f9d09f72143"
          "6e5a9bd4fef62e20e43095faee7f5f1e6ce87705c27aa5cdb08d50bd2cf0",
          &expectedsize)), !=, NULL);

  r_assert_cmpptr ((key = r_rsa_pub_key_new (&n, &e)), !=, NULL);

  r_assert_cmpuint (r_rsa_pkcs1v1_5_verify_msg (key, msg, msgsize,
        expected, expectedsize), ==, R_CRYPTO_OK);
  {
    RMsgDigest * md = r_sha1_new ();
    ruint8 hash[20];
    rsize hashsize;
    r_assert (r_msg_digest_update (md, msg, msgsize));
    r_assert (r_msg_digest_get_data (md, hash, sizeof (hash), &hashsize));
    r_assert_cmpuint (r_rsa_pkcs1v1_5_verify_msg_with_hash (key,
          R_MSG_DIGEST_TYPE_SHA1, hash, hashsize, expected, expectedsize), ==, R_CRYPTO_OK);
    r_msg_digest_free (md);
  }

  r_mpint_clear (&n);
  r_mpint_clear (&e);

  r_crypto_key_unref (key);
  r_free (msg);
  r_free (expected);
}
RTEST_END;

RTEST (rrsa, sign_verify_hash_roundtrip, RTEST_FAST)
{
  /* Exercises the bare PKCS#1 v1.5 sign/verify path (no DigestInfo wrapping). */
  rmpint n, e, d;
  RCryptoKey * key;
  RPrng * prng;
  ruint8 hash[32];
  ruint8 sig[128];
  rsize sigsize = sizeof (sig);
  rsize i;

  for (i = 0; i < sizeof (hash); i++)
    hash[i] = (ruint8) (i * 7 + 1);

  r_mpint_init_str (&n,
      "0x00aa18aba43b50deef38598faf87d2ab634e4571c130a9bca7b878267414faab8b47"
      "1bd8965f5c9fc3818485eaf529c26246f3055064a8de19c8c338be5496cbaeb059dc0b"
      "358143b44a35449eb264113121a455bd7fde3fac919e94b56fb9bb4f651cdb23ead439"
      "d6cd523eb08191e75b35fd13a7419b3090f24787bd4f4e1967", NULL, 16);
  r_mpint_init_str (&d,
      "0x1628e4a39ebea86c8df0cd11572691017cfefb14ea1c12e1dedc7856032dad0f9612"
      "00a38684f0a36dca30102e2464989d19a805933794c7d329ebc890089d3c4c6f602766"
      "e5d62add74e82e490bbf92f6a482153853031be2844a700557b97673e727cd1316d3e6"
      "fa7fc991d4227366ec552cbe90d367ef2e2e79fe66d26311", NULL, 16);
  r_mpint_init_str (&e, "65537", NULL, 10);

  r_assert_cmpptr ((key = r_rsa_priv_key_new (&n, &e, &d)), !=, NULL);
  r_assert_cmpptr ((prng = r_rand_prng_new ()), !=, NULL);

  r_assert_cmpuint (r_rsa_pkcs1v1_5_sign_hash (key, prng,
        hash, sizeof (hash), sig, &sigsize), ==, R_CRYPTO_OK);
  r_assert_cmpuint (sigsize, ==, 128);

  r_assert_cmpuint (r_rsa_pkcs1v1_5_verify_hash (key,
        hash, sizeof (hash), sig, sigsize), ==, R_CRYPTO_OK);

  hash[0] ^= 0x01;
  r_assert_cmpuint (r_rsa_pkcs1v1_5_verify_hash (key,
        hash, sizeof (hash), sig, sigsize), ==, R_CRYPTO_VERIFY_FAILED);

  r_mpint_clear (&n);
  r_mpint_clear (&d);
  r_mpint_clear (&e);

  r_prng_unref (prng);
  r_crypto_key_unref (key);
}
RTEST_END;

RTEST (rrsa, pss_sign_verify_roundtrip, RTEST_FAST)
{
  /* RSASSA-PSS round-trip (sLen = hLen, MGF1-SHA256) on a 1024-bit key, both via
   * the explicit entry points and via the r_crypto_key_* dispatch with the key's
   * padding set to PKCS#1 v2.1. PSS is randomized, so two signatures over the
   * same digest differ yet both verify. */
  rmpint n, e, d;
  RCryptoKey * key;
  RPrng * prng;
  ruint8 hash[32];
  ruint8 sig1[128], sig2[128];
  rsize sigsize1 = sizeof (sig1), sigsize2 = sizeof (sig2);
  rsize i;

  for (i = 0; i < sizeof (hash); i++)
    hash[i] = (ruint8) (i * 7 + 1);

  r_mpint_init_str (&n,
      "0x00aa18aba43b50deef38598faf87d2ab634e4571c130a9bca7b878267414faab8b47"
      "1bd8965f5c9fc3818485eaf529c26246f3055064a8de19c8c338be5496cbaeb059dc0b"
      "358143b44a35449eb264113121a455bd7fde3fac919e94b56fb9bb4f651cdb23ead439"
      "d6cd523eb08191e75b35fd13a7419b3090f24787bd4f4e1967", NULL, 16);
  r_mpint_init_str (&d,
      "0x1628e4a39ebea86c8df0cd11572691017cfefb14ea1c12e1dedc7856032dad0f9612"
      "00a38684f0a36dca30102e2464989d19a805933794c7d329ebc890089d3c4c6f602766"
      "e5d62add74e82e490bbf92f6a482153853031be2844a700557b97673e727cd1316d3e6"
      "fa7fc991d4227366ec552cbe90d367ef2e2e79fe66d26311", NULL, 16);
  r_mpint_init_str (&e, "65537", NULL, 10);

  r_assert_cmpptr ((key = r_rsa_priv_key_new (&n, &e, &d)), !=, NULL);
  r_assert_cmpptr ((prng = r_rand_prng_new ()), !=, NULL);

  r_assert_cmpuint (r_rsa_pss_sign_hash (key, prng, R_MSG_DIGEST_TYPE_SHA256,
        hash, sizeof (hash), sig1, &sigsize1), ==, R_CRYPTO_OK);
  r_assert_cmpuint (sigsize1, ==, 128);
  r_assert_cmpuint (r_rsa_pss_verify_hash (key, R_MSG_DIGEST_TYPE_SHA256,
        hash, sizeof (hash), sig1, sigsize1), ==, R_CRYPTO_OK);

  /* A fresh signature uses a fresh salt: different bytes, still valid. */
  r_assert_cmpuint (r_rsa_pss_sign_hash (key, prng, R_MSG_DIGEST_TYPE_SHA256,
        hash, sizeof (hash), sig2, &sigsize2), ==, R_CRYPTO_OK);
  r_assert (r_memcmp (sig1, sig2, sizeof (sig1)) != 0);
  r_assert_cmpuint (r_rsa_pss_verify_hash (key, R_MSG_DIGEST_TYPE_SHA256,
        hash, sizeof (hash), sig2, sigsize2), ==, R_CRYPTO_OK);

  /* A flipped signature byte fails. */
  sig1[64] ^= 0x01;
  r_assert_cmpuint (r_rsa_pss_verify_hash (key, R_MSG_DIGEST_TYPE_SHA256,
        hash, sizeof (hash), sig1, sigsize1), ==, R_CRYPTO_VERIFY_FAILED);
  sig1[64] ^= 0x01;

  /* A different digest fails. */
  hash[0] ^= 0x01;
  r_assert_cmpuint (r_rsa_pss_verify_hash (key, R_MSG_DIGEST_TYPE_SHA256,
        hash, sizeof (hash), sig1, sigsize1), ==, R_CRYPTO_VERIFY_FAILED);
  hash[0] ^= 0x01;

  /* Same path through the algorithm dispatch (padding = PKCS#1 v2.1 = PSS). */
  r_assert (r_rsa_priv_key_set_padding (key, R_RSA_PADDING_PKCS1_V21));
  sigsize1 = sizeof (sig1);
  r_assert_cmpuint (r_crypto_key_sign (key, prng, R_MSG_DIGEST_TYPE_SHA256,
        hash, sizeof (hash), sig1, &sigsize1), ==, R_CRYPTO_OK);
  r_assert_cmpuint (r_crypto_key_verify (key, R_MSG_DIGEST_TYPE_SHA256,
        hash, sizeof (hash), sig1, sigsize1), ==, R_CRYPTO_OK);

  r_mpint_clear (&n);
  r_mpint_clear (&d);
  r_mpint_clear (&e);

  r_prng_unref (prng);
  r_crypto_key_unref (key);
}
RTEST_END;

RTEST (rrsa, pss_verify_openssl_kat, RTEST_FAST)
{
  /* Interop known-answer: a SHA-256 RSASSA-PSS signature produced by OpenSSL 3
   * (rsa_pss_saltlen:digest) over a 2048-bit key. Verifying foreign bytes pins
   * the MGF1 / salt-length / encoding to be wire-compatible -- something a
   * self-consistent round-trip cannot catch. Only the public key is needed. */
  static const ruint8 mhash[32] = {
      0x90, 0xec, 0x7d, 0x20, 0xf6, 0xc5, 0x32, 0x3a, 0x3a, 0x10, 0x13, 0x1b,
      0x89, 0x3d, 0x04, 0x3a, 0xd1, 0x84, 0xc2, 0x75, 0xe7, 0x02, 0xed, 0x4f,
      0x2d, 0x6a, 0xa9, 0xd3, 0x47, 0x8d, 0x14, 0x64 };
  static const ruint8 sig[256] = {
      0x71, 0x5a, 0xbf, 0x4e, 0x4a, 0xde, 0xaf, 0x10, 0xef, 0x4d, 0x1d, 0xd5,
      0xd6, 0xb5, 0xc1, 0xc7, 0xb5, 0xa0, 0x32, 0xa2, 0x2f, 0xc1, 0x5c, 0xd4,
      0x27, 0xa3, 0x48, 0x50, 0xd2, 0xe1, 0x87, 0xfc, 0x35, 0xa4, 0x2c, 0x9c,
      0x70, 0x1b, 0x56, 0x70, 0x69, 0x61, 0xd6, 0x08, 0xdd, 0x5f, 0x87, 0xc2,
      0x38, 0xc8, 0x92, 0x2f, 0x28, 0x3c, 0x66, 0x34, 0x9f, 0xd0, 0x6d, 0x58,
      0xaf, 0x60, 0x6e, 0x92, 0xf9, 0x0f, 0x62, 0x86, 0xd4, 0x26, 0x99, 0x37,
      0x9c, 0x90, 0x33, 0x39, 0x80, 0x66, 0xa1, 0x21, 0x18, 0x38, 0xdb, 0xea,
      0xf7, 0x2a, 0x65, 0x95, 0x91, 0x22, 0x32, 0x2f, 0x2f, 0xdb, 0x8c, 0x77,
      0xee, 0x45, 0x20, 0x87, 0x8d, 0xe3, 0xa8, 0xf5, 0xa7, 0x46, 0xe0, 0x5b,
      0xed, 0x30, 0xd1, 0x40, 0x84, 0x74, 0x49, 0x2e, 0x23, 0xc6, 0xe7, 0xe7,
      0x7b, 0x69, 0xa8, 0x41, 0x8c, 0x3a, 0xe7, 0xb5, 0xcf, 0xf3, 0x38, 0xf6,
      0x28, 0x09, 0xe1, 0x32, 0x9f, 0xaf, 0x9f, 0xd8, 0x5c, 0xb5, 0xe6, 0x60,
      0x12, 0x2c, 0xbc, 0x78, 0xb2, 0x0a, 0xb1, 0xb5, 0x14, 0x5d, 0xe0, 0xdd,
      0xbd, 0xfb, 0x5d, 0xf7, 0x22, 0x31, 0x0b, 0x69, 0x8f, 0x7c, 0x61, 0xa8,
      0x5a, 0x2d, 0x95, 0xf7, 0x6a, 0xcc, 0x77, 0x2a, 0x58, 0x50, 0xc7, 0xf3,
      0xb2, 0x92, 0x65, 0xd0, 0xfc, 0x70, 0x6c, 0x28, 0xbc, 0x87, 0xc4, 0xb1,
      0xa7, 0xb7, 0x68, 0xa9, 0x37, 0x1c, 0xfd, 0x18, 0x7a, 0xb7, 0xb9, 0x60,
      0x03, 0xdf, 0x3e, 0x3b, 0x57, 0xf4, 0x4f, 0x42, 0x93, 0xfd, 0x89, 0x5a,
      0xd4, 0xae, 0xc9, 0x12, 0x20, 0x97, 0x86, 0xdd, 0x84, 0xcc, 0x1d, 0x70,
      0xc5, 0xd4, 0x97, 0xbf, 0x3c, 0x9f, 0x22, 0x35, 0x7b, 0x26, 0xa6, 0xfb,
      0x78, 0x40, 0x0f, 0x2c, 0x8e, 0x61, 0xb7, 0xc7, 0xb6, 0x87, 0xd1, 0x6b,
      0x7c, 0x51, 0xbd, 0x1e };
  rmpint n, e;
  RCryptoKey * pub;
  ruint8 bad[32];

  r_mpint_init_str (&n,
      "0xC405FBFCA050EA5F8321D3853A52730080BF088B3BD0316F565E61E3BCAA40EA"
      "380AB0706FB477A3EDE56A296738A0F57E4CD498C24CB4B333041DBDC0B5E84BF"
      "910ADDEC7D18177F977CA36DBA959485AAF9027A19347266ED9696E57C6AAAAD"
      "B3D1BAFD149D80346BD396012CAFFD6AD01CC6B16819944741089CAA159AD5E2"
      "074FEDCDEB5AE8B14888676B983060FDFF02F22CFDBA4DD3BB5BDA25695EE5F4E"
      "5D2CCC2C79CE57460D02443EB3470DE7580A39B83FDFEE9A93F54797B6199FB7"
      "FD48DA5041FF807B28A51F0C694D9CAC8EE8472D02D19973061F6E8BEDF3C2D8"
      "46B63631869D7DFA7156904DA41784CD4039A8E6299EAB4D0B2FA20A53A6AD", NULL, 16);
  r_mpint_init_str (&e, "65537", NULL, 10);

  r_assert_cmpptr ((pub = r_rsa_pub_key_new (&n, &e)), !=, NULL);

  r_assert_cmpuint (r_rsa_pss_verify_hash (pub, R_MSG_DIGEST_TYPE_SHA256,
        mhash, sizeof (mhash), sig, sizeof (sig)), ==, R_CRYPTO_OK);

  /* A different digest must not verify against this signature. */
  r_memcpy (bad, mhash, sizeof (bad));
  bad[0] ^= 0x01;
  r_assert_cmpuint (r_rsa_pss_verify_hash (pub, R_MSG_DIGEST_TYPE_SHA256,
        bad, sizeof (bad), sig, sizeof (sig)), ==, R_CRYPTO_VERIFY_FAILED);

  r_mpint_clear (&n);
  r_mpint_clear (&e);
  r_crypto_key_unref (pub);
}
RTEST_END;

RTEST (rrsa, verify_msg_malformed_no_zero_separator, RTEST_FAST)
{
  /* Construct a signature whose decrypted EM is 00 01 ff..ff with no zero
   * separator byte; the verifier must reject rather than read past the
   * buffer searching for a separator. */
  rmpint n, e, d;
  RCryptoKey * priv, * pub;
  ruint8 em[128];
  ruint8 sig[128];
  ruint8 hash[20];
  rsize size = sizeof (sig);
  rsize i;

  r_memset (em, 0xff, sizeof (em));
  em[0] = 0x00;
  em[1] = 0x01;

  for (i = 0; i < sizeof (hash); i++)
    hash[i] = (ruint8) i;

  r_mpint_init_str (&n,
      "0x00aa18aba43b50deef38598faf87d2ab634e4571c130a9bca7b878267414faab8b47"
      "1bd8965f5c9fc3818485eaf529c26246f3055064a8de19c8c338be5496cbaeb059dc0b"
      "358143b44a35449eb264113121a455bd7fde3fac919e94b56fb9bb4f651cdb23ead439"
      "d6cd523eb08191e75b35fd13a7419b3090f24787bd4f4e1967", NULL, 16);
  r_mpint_init_str (&d,
      "0x1628e4a39ebea86c8df0cd11572691017cfefb14ea1c12e1dedc7856032dad0f9612"
      "00a38684f0a36dca30102e2464989d19a805933794c7d329ebc890089d3c4c6f602766"
      "e5d62add74e82e490bbf92f6a482153853031be2844a700557b97673e727cd1316d3e6"
      "fa7fc991d4227366ec552cbe90d367ef2e2e79fe66d26311", NULL, 16);
  r_mpint_init_str (&e, "65537", NULL, 10);

  r_assert_cmpptr ((priv = r_rsa_priv_key_new (&n, &e, &d)), !=, NULL);
  r_assert_cmpptr ((pub = r_rsa_pub_key_new (&n, &e)), !=, NULL);

  /* sig = em^d mod n  -- this is the bare RSA private-key op */
  r_assert_cmpuint (r_rsa_raw_decrypt (priv, em, sizeof (em),
        sig, &size), ==, R_CRYPTO_OK);
  r_assert_cmpuint (size, ==, sizeof (sig));

  /* Both verify paths must safely reject without OOB. */
  r_assert_cmpuint (r_rsa_pkcs1v1_5_verify_msg_with_hash (pub,
        R_MSG_DIGEST_TYPE_SHA1, hash, sizeof (hash),
        sig, sizeof (sig)), ==, R_CRYPTO_VERIFY_FAILED);
  r_assert_cmpuint (r_rsa_pkcs1v1_5_verify_msg (pub,
        "msg", 3, sig, sizeof (sig)), ==, R_CRYPTO_VERIFY_FAILED);

  r_mpint_clear (&n);
  r_mpint_clear (&d);
  r_mpint_clear (&e);

  r_crypto_key_unref (priv);
  r_crypto_key_unref (pub);
}
RTEST_END;

RTEST (rrsa, gen_key, RTEST_SLOW)
{
  RCryptoKey * key;
  RPrng * prng;
  ruint8 in[] = { 0x42, 0x00, 0x01, 0x02, 0x04, 0x42, 0x11, 0x22, 0x33, 0x44 };
  ruint8 ct[1024 / 8], pt[1024 / 8];
  rsize size;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr (r_rsa_priv_key_new_gen (1024, 0x10000, prng), ==, NULL);
  r_assert_cmpptr ((key = r_rsa_priv_key_new_gen (1024, 0x10001, prng)), !=, NULL);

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

    /* Sticky-propagation: secret components from the gen'd key carry
     * the secure-clear flag, so r_mpint_set into a plain caller mpint
     * inherits it. Public components must not. */
    r_assert_cmpuint (n.flags & R_MPINT_FLAG_SECURE_CLEAR, ==, 0);
    r_assert_cmpuint (e.flags & R_MPINT_FLAG_SECURE_CLEAR, ==, 0);
    r_assert_cmpuint (d.flags  & R_MPINT_FLAG_SECURE_CLEAR, !=, 0);
    r_assert_cmpuint (p.flags  & R_MPINT_FLAG_SECURE_CLEAR, !=, 0);
    r_assert_cmpuint (q.flags  & R_MPINT_FLAG_SECURE_CLEAR, !=, 0);
    r_assert_cmpuint (dp.flags & R_MPINT_FLAG_SECURE_CLEAR, !=, 0);
    r_assert_cmpuint (dq.flags & R_MPINT_FLAG_SECURE_CLEAR, !=, 0);
    r_assert_cmpuint (qp.flags & R_MPINT_FLAG_SECURE_CLEAR, !=, 0);

    r_assert_cmpuint (r_mpint_isprime (&q), >=, R_MPINT_CERTAIN_PRIME);
    r_assert_cmpuint (r_mpint_isprime (&p), >=, R_MPINT_CERTAIN_PRIME);

    r_assert (r_mpint_mul (&tmp, &p, &q));
    r_assert_cmpint (r_mpint_cmp (&tmp, &n), ==, 0);

    r_assert (r_mpint_invmod (&tmp, &q, &p));
    r_assert_cmpint (r_mpint_cmp (&tmp, &qp), ==, 0);

    /* d inverts e modulo both p - 1 and q - 1; a backend may reduce it
     * modulo lcm (p - 1, q - 1) rather than (p - 1) (q - 1). */
    r_mpint_sub_i32 (&p, &p, 1);
    r_mpint_sub_i32 (&q, &q, 1);
    r_assert (r_mpint_mul (&tmp, &d, &e));
    r_assert (r_mpint_mod (&tmp, &tmp, &p));
    r_assert_cmpint (r_mpint_cmp_i32 (&tmp, 1), ==, 0);
    r_assert (r_mpint_mul (&tmp, &d, &e));
    r_assert (r_mpint_mod (&tmp, &tmp, &q));
    r_assert_cmpint (r_mpint_cmp_i32 (&tmp, 1), ==, 0);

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

  size = sizeof (ct);
  r_assert_cmpint (r_crypto_key_encrypt (key, prng, in, sizeof (in), ct, &size), ==, R_CRYPTO_OK);
  r_assert_cmpint (r_crypto_key_decrypt (key, prng, ct, size, pt, &size), ==, R_CRYPTO_OK);
  r_assert_cmpuint (size, ==, sizeof (in));
  r_assert_cmpmem (pt, ==, in, size);

  r_prng_unref (prng);
  r_crypto_key_unref (key);
}
RTEST_END;

/* One Wycheproof RsaesPkcs1Decrypt vector per iteration: "valid" entries
 * must round-trip to the expected plaintext; "invalid" entries must
 * produce a non-OK result. The point is broad correctness coverage on
 * inputs that historically broke RSA implementations (padding oracles,
 * malformed CTs, Montgomery edges, etc.) — see test/wycheproof_rsa_pkcs1.h
 * for the vector source. Each iteration is its own test with its own
 * timeout, so a single 2048-bit decrypt comfortably fits the SLOW
 * budget even under TSan / ASan. */
RTEST_LOOP (rrsa, wycheproof_pkcs1_decrypt, RTEST_SLOW,
    0, R_N_ELEMENTS (wp_rsa_pkcs1_tests))
{
  const WycheproofRsaPkcs1Test * t = &wp_rsa_pkcs1_tests[__i];
  const WycheproofRsaKey * k = &wp_rsa_keys[t->key_idx];
  RCryptoKey * key;
  ruint8 pt[512];
  rsize ptsize = sizeof (pt);
  RCryptoResult res;

  r_assert_cmpptr ((key = r_rsa_priv_key_new_binary (k->n, k->n_len,
          k->e, k->e_len, k->d, k->d_len)), !=, NULL);

  res = r_rsa_pkcs1v1_5_decrypt (key, t->ct, t->ct_len, pt, &ptsize);

  if (t->valid) {
    r_assert_cmpint (res, ==, R_CRYPTO_OK);
    r_assert_cmpuint (ptsize, ==, t->msg_len);
    r_assert_cmpmem (pt, ==, t->msg, ptsize);
  } else {
    r_assert_cmpint (res, !=, R_CRYPTO_OK);
  }

  r_crypto_key_unref (key);
}
RTEST_END;

/* Parallel Wycheproof sweep against the implicit-rejection API:
 * valid vectors must yield the real plaintext when out_size matches
 * msg_len; invalid vectors must produce R_CRYPTO_OK (raw decrypt
 * succeeded) with a synthetic that doesn't coincide with the
 * expected message. Vectors whose ciphertext is mathematically
 * out-of-range (c == 0 or c >= n) surface as a non-OK error
 * because the raw decrypt step rejects them before any padding
 * inspection - those aren't Bleichenbacher candidates. */
RTEST_LOOP (rrsa, wycheproof_pkcs1_decrypt_implicit, RTEST_SLOW,
    0, R_N_ELEMENTS (wp_rsa_pkcs1_tests))
{
  const WycheproofRsaPkcs1Test * t = &wp_rsa_pkcs1_tests[__i];
  const WycheproofRsaKey * k = &wp_rsa_keys[t->key_idx];
  RCryptoKey * key;
  ruint8 pt[512];
  rsize out_size;
  RCryptoResult res;

  r_assert_cmpptr ((key = r_rsa_priv_key_new_binary (k->n, k->n_len,
          k->e, k->e_len, k->d, k->d_len)), !=, NULL);

  /* Wycheproof has valid vectors with msg_len == 0 (empty plaintext
   * with a full PS field), but the implicit API requires out_size
   * >= 1 - empty output buffers don't fit any well-formed PKCS#1
   * padding. Skip those vectors; the regular pkcs1_decrypt loop
   * still exercises them via the variable-length API. */
  if (t->valid && t->msg_len == 0) {
    r_crypto_key_unref (key);
    return;
  }

  /* For valid vectors ask for exactly msg_len; for invalid vectors
   * pick an arbitrary modest length the synthetic generator can
   * always satisfy. */
  out_size = t->valid ? t->msg_len : 32;
  if (out_size > k->n_len - 11) {
    r_crypto_key_unref (key);
    return;
  }

  res = r_rsa_pkcs1v1_5_decrypt_implicit (key, t->ct, t->ct_len, pt, out_size);

  if (t->valid) {
    r_assert_cmpint (res, ==, R_CRYPTO_OK);
    r_assert_cmpmem (pt, ==, t->msg, out_size);
  } else if (res == R_CRYPTO_OK) {
    /* Synthetic returned: a few invalid vectors carry an msg_len
     * (the "what the attacker hoped to recover" plaintext) - the
     * synthetic must NOT coincide with that. */
    if (t->msg_len == out_size && t->msg_len > 0 && t->msg != NULL)
      r_assert_cmpmem (pt, !=, t->msg, out_size);
  }
  /* res != R_CRYPTO_OK is acceptable for invalid vectors with
   * malformed ciphertexts (c out of range, etc.) - not an oracle
   * because the same error fires for any same-shape malformed input. */

  r_crypto_key_unref (key);
}
RTEST_END;


RTEST (rrsa, pkcs1v1_5_buffers, RTEST_FAST)
{
  static const ruint8 msg[] = "in place";
  ruint8 buf[1024 / 8], out[1024 / 8] = { 0 }, fives[1024 / 8], hash[1024 / 8 - 10];
  rmpint n, e, d;
  RCryptoKey * key;
  RPrng * prng;
  rsize size;

  r_mpint_init_str (&n,
      "0x00aa18aba43b50deef38598faf87d2ab634e4571c130a9bca7b878267414faab8b47"
      "1bd8965f5c9fc3818485eaf529c26246f3055064a8de19c8c338be5496cbaeb059dc0b"
      "358143b44a35449eb264113121a455bd7fde3fac919e94b56fb9bb4f651cdb23ead439"
      "d6cd523eb08191e75b35fd13a7419b3090f24787bd4f4e1967", NULL, 16);
  r_mpint_init_str (&d,
      "0x1628e4a39ebea86c8df0cd11572691017cfefb14ea1c12e1dedc7856032dad0f9612"
      "00a38684f0a36dca30102e2464989d19a805933794c7d329ebc890089d3c4c6f602766"
      "e5d62add74e82e490bbf92f6a482153853031be2844a700557b97673e727cd1316d3e6"
      "fa7fc991d4227366ec552cbe90d367ef2e2e79fe66d26311", NULL, 16);
  r_mpint_init_str (&e, "65537", NULL, 10);
  r_assert_cmpptr ((key = r_rsa_priv_key_new (&n, &e, &d)), !=, NULL);
  r_assert_cmpptr ((prng = r_prng_new_crypto ()), !=, NULL);

  /* Message and output may alias. */
  r_memcpy (buf, msg, sizeof (msg));
  size = sizeof (buf);
  r_assert_cmpint (r_rsa_pkcs1v1_5_encrypt (key, prng, buf, sizeof (msg), buf, &size), ==, R_CRYPTO_OK);
  size = sizeof (buf);
  r_assert_cmpint (r_rsa_pkcs1v1_5_decrypt (key, buf, sizeof (buf), buf, &size), ==, R_CRYPTO_OK);
  r_assert_cmpuint (size, ==, sizeof (msg));
  r_assert_cmpmem (buf, ==, msg, sizeof (msg));

  /* Bad padding leaves no plaintext behind. */
  r_memset (fives, 0x55, sizeof (fives));
  r_memcpy (buf, fives, sizeof (buf));
  buf[0] = 0x00;
  buf[1] = 0x03;
  size = sizeof (buf);
  r_assert_cmpint (r_rsa_raw_encrypt (key, prng, buf, sizeof (buf), buf, &size), ==, R_CRYPTO_OK);
  size = sizeof (out);
  r_assert_cmpint (r_rsa_pkcs1v1_5_decrypt (key, buf, sizeof (buf), out, &size), ==, R_CRYPTO_INVALID_PADDING);
  r_assert_cmpmem (out + 2, !=, fives, sizeof (out) - 2);

  /* At least 8 bytes of padding. */
  r_memset (hash, 0x42, sizeof (hash));
  size = sizeof (buf);
  r_assert_cmpint (r_rsa_pkcs1v1_5_sign_hash (key, prng, hash, sizeof (hash), buf, &size), ==, R_CRYPTO_BUFFER_TOO_SMALL);
  size = sizeof (buf);
  r_assert_cmpint (r_rsa_pkcs1v1_5_sign_hash (key, prng, hash, sizeof (hash) - 1, buf, &size), ==, R_CRYPTO_OK);
  r_assert_cmpint (r_rsa_pkcs1v1_5_verify_hash (key, hash, sizeof (hash) - 1, buf, size), ==, R_CRYPTO_OK);

  /* The hash may alias the signature. */
  r_memset (buf, 0x42, sizeof (hash) - 1);
  size = sizeof (buf);
  r_assert_cmpint (r_rsa_pkcs1v1_5_sign_hash (key, prng, buf, sizeof (hash) - 1, buf, &size), ==, R_CRYPTO_OK);
  r_assert_cmpint (r_rsa_pkcs1v1_5_verify_hash (key, hash, sizeof (hash) - 1, buf, size), ==, R_CRYPTO_OK);

  r_prng_unref (prng);
  r_crypto_key_unref (key);
  r_mpint_clear (&n);
  r_mpint_clear (&d);
  r_mpint_clear (&e);
}
RTEST_END;

RTEST (rrsa, odd_modulus_sizes, RTEST_SLOW)
{
  static const rsize bits[] = { 1025, 1032 };
  static const ruint8 msg[] = "odd modulus";
  ruint8 hash[32], sig[136], ct[136], pt[136];
  RCryptoKey * key;
  RPrng * prng;
  rsize i, k, size;

  r_memset (hash, 0x42, sizeof (hash));
  r_assert_cmpptr ((prng = r_prng_new_crypto ()), !=, NULL);
  for (i = 0; i < R_N_ELEMENTS (bits); i++) {
    k = (bits[i] + 7) / 8;
    r_assert_cmpptr ((key = r_rsa_priv_key_new_gen (bits[i], 0x10001, prng)), !=, NULL);

    size = sizeof (ct);
    r_assert_cmpint (r_rsa_pkcs1v1_5_encrypt (key, prng, msg, sizeof (msg), ct, &size), ==, R_CRYPTO_OK);
    r_assert_cmpuint (size, ==, k);
    size = sizeof (pt);
    r_assert_cmpint (r_rsa_pkcs1v1_5_decrypt (key, ct, k, pt, &size), ==, R_CRYPTO_OK);
    r_assert_cmpmem (pt, ==, msg, sizeof (msg));

    size = sizeof (ct);
    r_assert_cmpint (r_rsa_oaep_encrypt (key, prng, msg, sizeof (msg), ct, &size), ==, R_CRYPTO_OK);
    r_assert_cmpuint (size, ==, k);
    size = sizeof (pt);
    r_assert_cmpint (r_rsa_oaep_decrypt (key, ct, k, pt, &size), ==, R_CRYPTO_OK);
    r_assert_cmpuint (size, ==, sizeof (msg));
    r_assert_cmpmem (pt, ==, msg, sizeof (msg));

    size = sizeof (sig);
    r_assert_cmpint (r_rsa_pkcs1v1_5_sign_msg (key, prng, R_MSG_DIGEST_TYPE_SHA256,
          msg, sizeof (msg), sig, &size), ==, R_CRYPTO_OK);
    r_assert_cmpuint (size, ==, k);
    r_assert_cmpint (r_rsa_pkcs1v1_5_verify_msg (key, msg, sizeof (msg), sig, size), ==, R_CRYPTO_OK);

    size = sizeof (sig);
    r_assert_cmpint (r_rsa_pss_sign_hash (key, prng, R_MSG_DIGEST_TYPE_SHA256,
          hash, sizeof (hash), sig, &size), ==, R_CRYPTO_OK);
    r_assert_cmpuint (size, ==, k);
    r_assert_cmpint (r_rsa_pss_verify_hash (key, R_MSG_DIGEST_TYPE_SHA256,
          hash, sizeof (hash), sig, size), ==, R_CRYPTO_OK);

    r_crypto_key_unref (key);
  }
  r_prng_unref (prng);
}
RTEST_END;

RTEST (rrsa, pss_rejects_leading_octet, RTEST_SLOW)
{
  ruint8 hash[32] = { 7 }, sig[129], em[129];
  RCryptoKey * key;
  RPrng * prng;
  rsize i, size;

  /* With 8j + 1 bits the encoded message is an octet shorter than n. */
  r_assert_cmpptr ((prng = r_prng_new_crypto ()), !=, NULL);
  r_assert_cmpptr ((key = r_rsa_priv_key_new_gen (1025, 0x10001, prng)), !=, NULL);
  for (i = 0; i < 32; i++) {
    size = sizeof (sig);
    r_assert_cmpint (r_rsa_pss_sign_hash (key, prng, R_MSG_DIGEST_TYPE_SHA256,
          hash, sizeof (hash), sig, &size), ==, R_CRYPTO_OK);
    r_assert_cmpint (r_rsa_raw_encrypt (key, prng, sig, size, em, &size), ==, R_CRYPTO_OK);
    r_assert_cmpuint (em[0], ==, 0);
    em[0] = 1;
    /* Not every encoded message plus 2^1024 is below n. */
    if (r_rsa_raw_decrypt (key, em, size, sig, &size) == R_CRYPTO_OK)
      r_assert_cmpint (r_rsa_pss_verify_hash (key, R_MSG_DIGEST_TYPE_SHA256,
            hash, sizeof (hash), sig, size), ==, R_CRYPTO_VERIFY_FAILED);
  }
  r_crypto_key_unref (key);
  r_prng_unref (prng);
}
RTEST_END;

static RCryptoKey *
r_test_rsa_1024_key_new (void)
{
  rmpint n, e, d;
  RCryptoKey * key;

  r_mpint_init_str (&n,
      "0x00aa18aba43b50deef38598faf87d2ab634e4571c130a9bca7b878267414faab8b47"
      "1bd8965f5c9fc3818485eaf529c26246f3055064a8de19c8c338be5496cbaeb059dc0b"
      "358143b44a35449eb264113121a455bd7fde3fac919e94b56fb9bb4f651cdb23ead439"
      "d6cd523eb08191e75b35fd13a7419b3090f24787bd4f4e1967", NULL, 16);
  r_mpint_init_str (&d,
      "0x1628e4a39ebea86c8df0cd11572691017cfefb14ea1c12e1dedc7856032dad0f9612"
      "00a38684f0a36dca30102e2464989d19a805933794c7d329ebc890089d3c4c6f602766"
      "e5d62add74e82e490bbf92f6a482153853031be2844a700557b97673e727cd1316d3e6"
      "fa7fc991d4227366ec552cbe90d367ef2e2e79fe66d26311", NULL, 16);
  r_mpint_init_str (&e, "65537", NULL, 10);
  key = r_rsa_priv_key_new (&n, &e, &d);
  r_mpint_clear (&n);
  r_mpint_clear (&d);
  r_mpint_clear (&e);
  return key;
}

/* A key with a p of 480 bits and a q of 544. */
static const rchar * const r_test_rsa_uneven[] = {
  /* n */
  "0xc20e2829bd39acb5d9f2d655604279c85c16049803e1a20721962934b81359c70377"
  "c206e910a177b0c97bbafecf8ca3a988bb1e46e6ee3788b263a8fa9cd59b03b5d05b6c"
  "1e639b21a6a94b559db67a0a486926ed99291fdfb0a8ad2ec45b0bf89cdea12a91ef1e"
  "3d0250dd56043095d957b0d6cc852f4ea28df8080832e17d",
  /* e */
  "0x010001",
  /* d */
  "0x154c6a7a124bb73a0a5ecdc9771434bb99e7ccbf4685c83bd222e208e83f2f76595a"
  "16909d99f6aee55767de214374632e2354ae4107ed9368cc7385aaae77d31431574f51"
  "a2c067b405c440bd7ace834c73a72e8f6dfbb506b37a05a140a7d1e844fa71c6d750b8"
  "fbb918e9afa5e16d8a0e9ed0aab258dc85033318c164bd21",
  /* p */
  "0xdcab3f58136bd8e537281b9b72632fa12b04721e6fbd993c189f7d0a6761703d4da9"
  "9d70836ac193a690e51c01a1493822ad1e92ed668b0ac54df3a9",
  /* q */
  "0xe12012a8a518bc93e5e5503c35019c6236ad44aa98ede2da560c14529a9aaa0aa5f4"
  "2446d2946ab28ae78d35d769e916e9f0bf57b1c489e20474bfbc1a86573ecd09a3b5",
  /* dp */
  "0x8052b9785f7ae4db8eb2ad333d56be98ebaa1f2ee1ee10d128c47e737160f16344e9"
  "70dbc02071c78a22528971cd380603ec468e4cadc807906b5f59",
  /* dq */
  "0xbbc9302742c7f68d7c08233c858e996f0762d2d3670b8fde46467f31444b5d29d2b2"
  "6b0c349d9ebeddc536724204d36ccca988425343b92c32415caa4089ecfeb2b3a6bd",
  /* qp */
  "0x101aec27ffeb4993d0ea97238070ce3a0cb53c26cfc305fd7cb345c9ebb02a3e04d5"
  "c1a01e90ff7bb4ce6036c9f46bd283806d94b21257f2f45ebb21"
};
enum { N, E, D, P, Q, DP, DQ, QP };

RTEST (rrsa, crt_uneven_primes, RTEST_FAST)
{
  rmpint v[R_N_ELEMENTS (r_test_rsa_uneven)], pq;
  RCryptoKey * keys[3];
  ruint8 in[128], out[3][128];
  rsize i, j, size;

  for (i = 0; i < R_N_ELEMENTS (r_test_rsa_uneven); i++)
    r_mpint_init_str (&v[i], r_test_rsa_uneven[i], NULL, 16);
  r_mpint_init (&pq);
  r_assert (r_mpint_invmod (&pq, &v[P], &v[Q]));

  r_assert_cmpptr ((keys[0] = r_rsa_priv_key_new (&v[N], &v[E], &v[D])), !=, NULL);
  r_assert_cmpptr ((keys[1] = r_rsa_priv_key_new_full (0, &v[N], &v[E], &v[D],
          &v[P], &v[Q], &v[DP], &v[DQ], &v[QP])), !=, NULL);
  r_assert_cmpptr ((keys[2] = r_rsa_priv_key_new_full (0, &v[N], &v[E], &v[D],
          &v[Q], &v[P], &v[DQ], &v[DP], &pq)), !=, NULL);

  for (i = 0; i < 16; i++) {
    r_memset (in, (int)(i * 11), sizeof (in));
    in[sizeof (in) - 1] = 2;
    for (j = 0; j < R_N_ELEMENTS (keys); j++) {
      size = sizeof (out[j]);
      r_assert_cmpint (r_rsa_raw_decrypt (keys[j], in, sizeof (in), out[j], &size), ==, R_CRYPTO_OK);
      r_assert_cmpuint (size, ==, sizeof (out[j]));
    }
    r_assert_cmpmem (out[1], ==, out[0], sizeof (out[0]));
    r_assert_cmpmem (out[2], ==, out[0], sizeof (out[0]));
  }

  for (i = 0; i < R_N_ELEMENTS (keys); i++)
    r_crypto_key_unref (keys[i]);
  for (i = 0; i < R_N_ELEMENTS (r_test_rsa_uneven); i++)
    r_mpint_clear (&v[i]);
  r_mpint_clear (&pq);
}
RTEST_END;

/* The key above with a third prime. */
static const rchar r_test_rsa_three_n[] =
  "0xa9f0a97881e0607696dc0788435a69f89c755dcd46cb0d76a777a09e81e7b56bad57"
  "d3e62dec15d55460e94eaee96386fd08a710823dfae4d253a25a12f6737daeeb76679e"
  "13a947b41348315bff1bd94399d54f75f1b6c7098505af5b4d2b801c95edef52f57b6e"
  "fe1274dbaf1da458619241b8ee99a72c6acdc8096a39272c90ae49f68e74dcf9207c0a"
  "108a267fca38b6e1238d8e425925fd034c3c46b569";
static const rchar r_test_rsa_three_d[] =
  "0x02f40fb941b63cd84419553dadb5a56c1349af0c7007a6721fe95d069d8416fe6c27"
  "4d7cb81a2cfd7059a24add79053756dc24a29d5d3ce8f711d1e846d1bff9084faf245b"
  "06c4331457cbeaaf3c79720eeb50be2ef4ca3b034e8141c74745f3f79ba276af7b755a"
  "dfc77be7248f02815ba0f064ac3ee6fba0cdc01f24d879a2bd01464c9b60350eab499c"
  "f360707969e657ee5410268482e15949f3724a57b1";

/* The CRT values don't belong to the modulus. A wrong result would give a factor of the
 * modulus away. */
RTEST (rrsa, crt_values_of_another_key, RTEST_FAST)
{
  enum { THREE_PRIMES, WRONG_QP, WRONG_DP, SWAPPED, CASES };
  static const rsize swapped[] = { N, E, D, Q, P, DQ, DP, QP };
  rmpint v[R_N_ELEMENTS (r_test_rsa_uneven)];
  RCryptoKey * plain, * key;
  ruint8 in[1280 / 8], expected[sizeof (in)], out[sizeof (in)];
  rsize i, j, k, size;

  for (i = 0; i < CASES; i++) {
    for (j = 0; j < R_N_ELEMENTS (r_test_rsa_uneven); j++) {
      r_mpint_init_str (&v[j], i == THREE_PRIMES && j == N ? r_test_rsa_three_n :
          i == THREE_PRIMES && j == D ? r_test_rsa_three_d :
          r_test_rsa_uneven[i == SWAPPED ? swapped[j] : j], NULL, 16);
    }
    if (i == WRONG_QP)
      r_mpint_add_i32 (&v[QP], &v[QP], 1);
    if (i == WRONG_DP)
      r_mpint_add_i32 (&v[DP], &v[DP], 2);
    k = (r_mpint_bits_used (&v[N]) + 7) / 8;

    r_assert_cmpptr ((plain = r_rsa_priv_key_new (&v[N], &v[E], &v[D])), !=, NULL);
    r_assert_cmpptr ((key = r_rsa_priv_key_new_full (0, &v[N], &v[E], &v[D],
            &v[P], &v[Q], &v[DP], &v[DQ], &v[QP])), !=, NULL);
    r_memset (in, 0x2a, sizeof (in));
    size = sizeof (expected);
    r_assert_cmpint (r_rsa_raw_decrypt (plain, in, k, expected, &size), ==, R_CRYPTO_OK);
    size = sizeof (out);
    r_assert_cmpint (r_rsa_raw_decrypt (key, in, k, out, &size), ==, R_CRYPTO_OK);
    r_assert_cmpuint (size, ==, k);
    r_assert_cmpmem (out, ==, expected, k);

    r_crypto_key_unref (key);
    r_crypto_key_unref (plain);
    for (j = 0; j < R_N_ELEMENTS (r_test_rsa_uneven); j++)
      r_mpint_clear (&v[j]);
  }
}
RTEST_END;

/* An RSAPrivateKey (RFC 8017 appendix A.1.2) for either of the keys above */
static ruint8 *
r_test_rsa_private_key_der (rint32 version, rboolean three, rsize * size)
{
  const ruint8 seq = R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE;
  RAsn1BinEncoder * enc;
  rmpint v;
  ruint8 * der;
  rsize i;

  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
  r_assert_cmpint (r_asn1_bin_encoder_begin_constructed (enc, seq, 0), ==, R_ASN1_ENCODER_OK);
  r_assert_cmpint (r_asn1_bin_encoder_add_integer_i32 (enc, version), ==, R_ASN1_ENCODER_OK);
  for (i = 0; i < R_N_ELEMENTS (r_test_rsa_uneven); i++) {
    r_mpint_init_str (&v, three && i == N ? r_test_rsa_three_n : three && i == D ? r_test_rsa_three_d :
        r_test_rsa_uneven[i], NULL, 16);
    r_assert_cmpint (r_asn1_bin_encoder_add_integer_mpint (enc, &v), ==, R_ASN1_ENCODER_OK);
    r_mpint_clear (&v);
  }
  if (three) {
    /* otherPrimeInfos, of one that isn't the third prime */
    r_assert_cmpint (r_asn1_bin_encoder_begin_constructed (enc, seq, 0), ==, R_ASN1_ENCODER_OK);
    r_assert_cmpint (r_asn1_bin_encoder_begin_constructed (enc, seq, 0), ==, R_ASN1_ENCODER_OK);
    for (i = 0; i < 3; i++)
      r_assert_cmpint (r_asn1_bin_encoder_add_integer_i32 (enc, 3), ==, R_ASN1_ENCODER_OK);
    r_assert_cmpint (r_asn1_bin_encoder_end_constructed (enc), ==, R_ASN1_ENCODER_OK);
    r_assert_cmpint (r_asn1_bin_encoder_end_constructed (enc), ==, R_ASN1_ENCODER_OK);
  }
  r_assert_cmpint (r_asn1_bin_encoder_end_constructed (enc), ==, R_ASN1_ENCODER_OK);
  r_assert_cmpptr ((der = r_asn1_bin_encoder_get_data (enc, size)), !=, NULL);
  r_asn1_bin_encoder_unref (enc);
  return der;
}

static void
r_test_rsa_assert_export (const RCryptoKey * key, const ruint8 * der, rsize size)
{
  RAsn1BinEncoder * enc;
  ruint8 * out;
  rsize outsize;

  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
  r_assert_cmpint (r_crypto_key_to_asn1 (key, enc), ==, R_CRYPTO_OK);
  r_assert_cmpptr ((out = r_asn1_bin_encoder_get_data (enc, &outsize)), !=, NULL);
  r_asn1_bin_encoder_unref (enc);
  r_assert_cmpmemsize (out, outsize, ==, der, size);
  r_free (out);
}

/* There is nothing written then, not a part of it either. */
static void
r_test_rsa_assert_no_export (const RCryptoKey * key)
{
  RAsn1BinEncoder * enc;
  ruint8 * out;
  rsize outsize = 0;

  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
  r_assert_cmpint (r_crypto_key_to_asn1 (key, enc), ==, R_CRYPTO_NOT_AVAILABLE);
  out = r_asn1_bin_encoder_get_data (enc, &outsize);
  r_assert_cmpuint (outsize, ==, 0);
  r_free (out);
  r_asn1_bin_encoder_unref (enc);
  r_assert_cmpptr (r_pem_write_private_key_dup (key, 64, NULL), ==, NULL);
}

static const struct { rint32 version; rboolean three, loads; } r_test_rsa_versions[] = {
  { 0, FALSE, TRUE }, { 1, TRUE, TRUE }, { 2, FALSE, FALSE }, { 2, TRUE, FALSE }, { -1, FALSE, FALSE },
};

/* Without all of its primes a key is of n, e and d alone. */
RTEST_LOOP (rrsa, private_key_version, RTEST_FAST, 0, R_N_ELEMENTS (r_test_rsa_versions))
{
  const rboolean three = r_test_rsa_versions[__i].three;
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  RCryptoKey * keys[2], * plain;
  rmpint v[R_N_ELEMENTS (r_test_rsa_uneven)];
  ruint8 * der, in[1280 / 8], expected[sizeof (in)], out[sizeof (in)];
  rsize i, k, size;

  der = r_test_rsa_private_key_der (r_test_rsa_versions[__i].version, three, &size);
  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, der, size)), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  keys[0] = r_rsa_priv_key_new_from_asn1 (dec, &tlv);
  r_asn1_bin_decoder_unref (dec);

  for (i = 0; i < R_N_ELEMENTS (v); i++) {
    r_mpint_init_str (&v[i], three && i == N ? r_test_rsa_three_n : three && i == D ? r_test_rsa_three_d :
        r_test_rsa_uneven[i], NULL, 16);
  }
  keys[1] = r_rsa_priv_key_new_full (r_test_rsa_versions[__i].version, &v[N], &v[E], &v[D],
      &v[P], &v[Q], &v[DP], &v[DQ], &v[QP]);
  r_assert_cmpptr ((plain = r_rsa_priv_key_new (&v[N], &v[E], &v[D])), !=, NULL);
  k = (r_mpint_bits_used (&v[N]) + 7) / 8;
  for (i = 0; i < R_N_ELEMENTS (v); i++)
    r_mpint_clear (&v[i]);

  r_memset (in, 0x2a, sizeof (in));
  i = sizeof (expected);
  r_assert_cmpint (r_rsa_raw_decrypt (plain, in, k, expected, &i), ==, R_CRYPTO_OK);
  r_crypto_key_unref (plain);

  for (i = 0; i < R_N_ELEMENTS (keys); i++) {
    rsize outsize = sizeof (out);

    r_assert_cmpint (keys[i] != NULL, ==, r_test_rsa_versions[__i].loads);
    if (keys[i] == NULL)
      continue;
    r_assert_cmpint (r_rsa_raw_decrypt (keys[i], in, k, out, &outsize), ==, R_CRYPTO_OK);
    r_assert_cmpmemsize (out, outsize, ==, expected, k);
    if (three)
      r_test_rsa_assert_no_export (keys[i]);
    else
      r_test_rsa_assert_export (keys[i], der, size);
    r_crypto_key_unref (keys[i]);
  }
  r_free (der);
}
RTEST_END;

/* Writes key, and checks that what is read has its n, e and d, and the CRT values that belong
 * to them (RFC 8017 section 3.2). */
static void
r_test_rsa_assert_export_is_whole (const RCryptoKey * key)
{
  static rboolean (* const getters[]) (const RCryptoKey *, rmpint *) = {
    r_rsa_pub_key_get_n, r_rsa_pub_key_get_e, r_rsa_priv_key_get_d, r_rsa_priv_key_get_p,
    r_rsa_priv_key_get_q, r_rsa_priv_key_get_dp, r_rsa_priv_key_get_dq, r_rsa_priv_key_get_qp,
  };
  RCryptoKey * read;
  rchar * pem;
  rmpint v[R_N_ELEMENTS (getters)], t, m;
  rsize i;

  r_assert_cmpptr ((pem = r_pem_write_private_key_dup (key, 64, NULL)), !=, NULL);
  r_assert_cmpptr ((read = r_pem_parse_key_from_data (pem, -1, NULL, 0)), !=, NULL);
  r_free (pem);

  r_mpint_init (&t);
  r_mpint_init (&m);
  for (i = 0; i < R_N_ELEMENTS (v); i++) {
    r_mpint_init (&v[i]);
    r_assert (getters[i] (read, &v[i]));
    if (i <= D) {
      r_assert (getters[i] (key, &t));
      r_assert_cmpint (r_mpint_cmp (&v[i], &t), ==, 0);
    }
  }
  r_crypto_key_unref (read);

  r_assert_cmpint (r_mpint_cmp_i32 (&v[Q], 1), >, 0);
  r_assert_cmpint (r_mpint_cmp (&v[P], &v[Q]), >, 0);
  r_assert (r_mpint_mul (&t, &v[P], &v[Q]));
  r_assert_cmpint (r_mpint_cmp (&t, &v[N]), ==, 0);
  for (i = P; i <= Q; i++) {
    r_assert (r_mpint_sub_i32 (&m, &v[i], 1));
    r_assert_cmpint (r_mpint_cmp (&v[i + DP - P], &m), <, 0);
    r_assert (r_mpint_mulmod (&t, &v[E], &v[i + DP - P], &m));
    r_assert_cmpint (r_mpint_cmp_i32 (&t, 1), ==, 0);
  }
  r_assert_cmpint (r_mpint_cmp (&v[QP], &v[P]), <, 0);
  r_assert (r_mpint_mulmod (&t, &v[QP], &v[Q], &v[P]));
  r_assert_cmpint (r_mpint_cmp_i32 (&t, 1), ==, 0);

  r_mpint_clear (&t);
  r_mpint_clear (&m);
  for (i = 0; i < R_N_ELEMENTS (v); i++)
    r_mpint_clear (&v[i]);
}

/* One of n, e and d alone, or with a value left out, is written with all of them. */
RTEST (rrsa, export_without_crt_values, RTEST_FAST)
{
  rmpint v[R_N_ELEMENTS (r_test_rsa_uneven)];
  RCryptoKey * key;
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (v); i++)
    r_mpint_init_str (&v[i], r_test_rsa_uneven[i], NULL, 16);

  r_assert_cmpptr ((key = r_rsa_priv_key_new (&v[N], &v[E], &v[D])), !=, NULL);
  r_test_rsa_assert_export_is_whole (key);
  /* The key itself is as it was. */
  r_assert (r_rsa_priv_key_get_p (key, &v[P]));
  r_assert (r_mpint_iszero (&v[P]));
  r_crypto_key_unref (key);

  r_mpint_clear (&v[P]);
  r_mpint_init_str (&v[P], r_test_rsa_uneven[P], NULL, 16);
  for (i = P; i < R_N_ELEMENTS (v); i++) {
    r_assert_cmpptr ((key = r_rsa_priv_key_new_full (0, &v[N], &v[E], &v[D], i == P ? NULL : &v[P],
            i == Q ? NULL : &v[Q], i == DP ? NULL : &v[DP], i == DQ ? NULL : &v[DQ], i == QP ? NULL : &v[QP])), !=, NULL);
    r_test_rsa_assert_export_is_whole (key);
    r_crypto_key_unref (key);
  }

  /* This d isn't the inverse of e. */
  r_assert (r_mpint_add_i32 (&v[D], &v[D], 2));
  r_assert_cmpptr ((key = r_rsa_priv_key_new (&v[N], &v[E], &v[D])), !=, NULL);
  r_test_rsa_assert_no_export (key);
  r_crypto_key_unref (key);

  for (i = 0; i < R_N_ELEMENTS (v); i++)
    r_mpint_clear (&v[i]);
}
RTEST_END;

static const struct {
  const rchar * p, * q, * e;
} r_test_rsa_primes[] = {
  /* p - 1 and q - 1 have one factor of two each, two, twenty, or twenty and one */
  { "0x9600a35a099950df", "0x90c192cfd3ac94af", "65537" },
  { "0x8141c3583517c6b5", "0xd9e5d1f0809d7b45", "65537" },
  { "0x9d1de2a05d100001", "0xfa529ba3fe300001", "65537" },
  { "0x9d1de2a05d100001", "0x9600a35a099950df", "65537" },
  /* One in three bases has a factor of n */
  { "0xb", "0x3", "3" },
  /* No product of primes below 312 finds these: each is a square modulo both, or modulo neither */
  { "0xdd63908e61f4a4c986811d16b660532d7c0df02f0c0def129b96ab1137073d9f4bc7498be483134151de40f97e81f8a2e45bc00d7",
    "0x1bac7211cc3e949930d023a2d6cc0a65af81be05e181bde25372d56226e0e7b3e978e9317c9062682a3bc81f2fd03f145c8b7801af",
    "65537" },
};

RTEST_LOOP (rrsa, export_finds_primes, RTEST_FAST, 0, R_N_ELEMENTS (r_test_rsa_primes))
{
  RCryptoKey * key;
  rmpint p, q, n, e, d, m[2];
  rsize i, j;

  r_mpint_init_str (&p, r_test_rsa_primes[__i].p, NULL, 16);
  r_mpint_init_str (&q, r_test_rsa_primes[__i].q, NULL, 16);
  r_mpint_init_str (&e, r_test_rsa_primes[__i].e, NULL, 10);
  r_mpint_init (&n);
  r_mpint_init (&d);
  r_mpint_init (&m[0]);
  r_mpint_init (&m[1]);
  r_assert (r_mpint_mul (&n, &p, &q));
  r_assert (r_mpint_sub_i32 (&p, &p, 1) && r_mpint_sub_i32 (&q, &q, 1));

  /* d can be the inverse of e modulo either (RFC 8017 section 3.2) */
  r_assert (r_mpint_mul (&m[0], &p, &q));
  r_assert (r_mpint_lcm (&m[1], &p, &q));
  for (i = 0; i < R_N_ELEMENTS (m); i++) {
    r_assert (r_mpint_invmod (&d, &e, &m[i]));
    r_assert_cmpptr ((key = r_rsa_priv_key_new (&n, &e, &d)), !=, NULL);
    /* The bases are random. */
    for (j = 0; j < 8; j++)
      r_test_rsa_assert_export_is_whole (key);
    r_crypto_key_unref (key);
    r_mpint_clear (&m[i]);
  }

  r_mpint_clear (&p);
  r_mpint_clear (&q);
  r_mpint_clear (&n);
  r_mpint_clear (&e);
  r_mpint_clear (&d);
}
RTEST_END;

RTEST (rrsa, export_wipes_primes, RTEST_FAST)
{
  rmpint v[R_N_ELEMENTS (r_test_rsa_uneven)];
  RCryptoKey * key;
  rchar * pem;
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (v); i++)
    r_mpint_init_str (&v[i], r_test_rsa_uneven[i], NULL, 16);
  r_assert_cmpptr ((key = r_rsa_priv_key_new (&v[N], &v[E], &v[D])), !=, NULL);
  /* The larger prime is the one that is written first. */
  r_assert_cmpint (r_mpint_cmp (&v[P], &v[Q]), <, 0);
  r_assert (r_mpint_invmod (&v[QP], &v[P], &v[Q]));

  r_wipe_witness_install ();
  pem = r_pem_write_private_key_dup (key, 64, NULL);
  r_wipe_witness_uninstall ();

  r_assert_cmpptr (pem, !=, NULL);
  for (i = P; i < R_N_ELEMENTS (v); i++) {
    r_assert_cmpuint (r_mpint_digits_used (&v[i]), >=, 8);
    r_assert (!r_wipe_witness_freed_contains ((const ruint8 *)v[i].data, 8 * sizeof (rmpint_digit)));
  }

  r_free (pem);
  r_crypto_key_unref (key);
  for (i = 0; i < R_N_ELEMENTS (v); i++)
    r_mpint_clear (&v[i]);
}
RTEST_END;

/* A modulus that is a prime, or that takes too long to use, isn't looked at forever. */
RTEST (rrsa, export_without_primes_to_find, RTEST_FAST)
{
  ruint8 buf[2056];
  RCryptoKey * key;
  rmpint n, e, d;

  /* 2^127 - 1, and an e and d with a product of 1 modulo n - 1 */
  r_mpint_init_str (&n, "0x7fffffffffffffffffffffffffffffff", NULL, 16);
  r_mpint_init_str (&e, "5", NULL, 10);
  r_mpint_init (&d);
  r_assert (r_mpint_sub_i32 (&d, &n, 1));
  r_assert (r_mpint_invmod (&d, &e, &d));
  r_assert_cmpptr ((key = r_rsa_priv_key_new (&n, &e, &d)), !=, NULL);
  r_test_rsa_assert_no_export (key);
  r_crypto_key_unref (key);

  r_memset (buf, 0xff, sizeof (buf));
  r_mpint_set_binary (&n, buf, sizeof (buf));
  r_assert_cmpptr ((key = r_rsa_priv_key_new (&n, &e, &d)), !=, NULL);
  r_test_rsa_assert_no_export (key);
  r_crypto_key_unref (key);

  r_mpint_clear (&n);
  r_mpint_clear (&e);
  r_mpint_clear (&d);
}
RTEST_END;

/* A DER INTEGER can be negative. Any of the values can be left out. */
RTEST (rrsa, crt_values_below_zero, RTEST_FAST)
{
  rmpint v[R_N_ELEMENTS (r_test_rsa_uneven)];
  RCryptoKey * key;
  ruint8 in[128], out[128];
  rsize i, size;

  for (i = 0; i < R_N_ELEMENTS (v); i++)
    r_mpint_init_str (&v[i], r_test_rsa_uneven[i], NULL, 16);
  r_memset (in, 0x2a, sizeof (in));

  for (i = P; i < R_N_ELEMENTS (v); i++) {
    v[i].sign = 1;
    r_assert_cmpptr (r_rsa_priv_key_new_full (0, &v[N], &v[E], &v[D],
          &v[P], &v[Q], &v[DP], &v[DQ], &v[QP]), ==, NULL);
    v[i].sign = 0;
    r_assert_cmpptr ((key = r_rsa_priv_key_new_full (0, &v[N], &v[E], &v[D], i == P ? NULL : &v[P],
            i == Q ? NULL : &v[Q], i == DP ? NULL : &v[DP], i == DQ ? NULL : &v[DQ], i == QP ? NULL : &v[QP])), !=, NULL);
    size = sizeof (out);
    r_assert_cmpint (r_rsa_raw_decrypt (key, in, sizeof (in), out, &size), ==, R_CRYPTO_OK);
    r_crypto_key_unref (key);
  }

  for (i = 0; i < R_N_ELEMENTS (v); i++)
    r_mpint_clear (&v[i]);
}
RTEST_END;

/* A value other than 0 that is even, like this one, isn't left out. */
RTEST (rrsa, even_prime, RTEST_FAST)
{
  rmpint v[R_N_ELEMENTS (r_test_rsa_uneven)], even;
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (v); i++)
    r_mpint_init_str (&v[i], r_test_rsa_uneven[i], NULL, 16);
  r_mpint_init (&even);
  for (i = P; i <= Q; i++) {
    r_assert (r_mpint_add_i32 (&even, &v[i], 1));
    r_assert_cmpptr (r_rsa_priv_key_new_full (0, &v[N], &v[E], &v[D], i == P ? &even : &v[P],
          i == Q ? &even : &v[Q], &v[DP], &v[DQ], &v[QP]), ==, NULL);
  }
  r_mpint_clear (&even);
  for (i = 0; i < R_N_ELEMENTS (v); i++)
    r_mpint_clear (&v[i]);
}
RTEST_END;

/* The exponents don't belong together: one is off, or both are, with and without the
 * primes. There is no signature then, rather than one that doesn't verify. */
RTEST (rrsa, sign_with_exponents_apart, RTEST_FAST)
{
  static const struct { rint32 add_d, add_e; rboolean primes; } cases[] = {
    { 2, 0, FALSE }, { 0, 2, FALSE }, { 0, 2, TRUE },
  };
  static const RRsaPadding paddings[] = { R_RSA_PADDING_PKCS1_V15, R_RSA_PADDING_PKCS1_V21 };
  static const ruint8 hash[32] = { 1 };
  rmpint v[R_N_ELEMENTS (r_test_rsa_uneven)];
  RCryptoKey * key;
  RPrng * prng;
  ruint8 sig[128];
  rsize i, j, size;

  r_assert_cmpptr ((prng = r_prng_new_crypto ()), !=, NULL);
  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    for (j = 0; j < R_N_ELEMENTS (r_test_rsa_uneven); j++)
      r_mpint_init_str (&v[j], r_test_rsa_uneven[j], NULL, 16);
    r_mpint_add_i32 (&v[D], &v[D], cases[i].add_d);
    r_mpint_add_i32 (&v[E], &v[E], cases[i].add_e);
    if (cases[i].primes)
      key = r_rsa_priv_key_new_full (0, &v[N], &v[E], &v[D], &v[P], &v[Q], &v[DP], &v[DQ], &v[QP]);
    else
      key = r_rsa_priv_key_new (&v[N], &v[E], &v[D]);
    r_assert_cmpptr (key, !=, NULL);
    for (j = 0; j < R_N_ELEMENTS (paddings); j++) {
      r_assert (r_rsa_priv_key_set_padding (key, paddings[j]));
      size = sizeof (sig);
      r_assert_cmpint (r_crypto_key_sign (key, prng, R_MSG_DIGEST_TYPE_SHA256, hash, sizeof (hash),
            sig, &size), ==, R_CRYPTO_SIGN_FAILED);
    }
    r_crypto_key_unref (key);
    for (j = 0; j < R_N_ELEMENTS (r_test_rsa_uneven); j++)
      r_mpint_clear (&v[j]);
  }
  r_prng_unref (prng);
}
RTEST_END;

/* Nor does such a key decrypt to garbage. */
RTEST (rrsa, decrypt_with_exponents_apart, RTEST_FAST)
{
  static const struct { rint32 add_d, add_e, add_dp; rboolean primes; RCryptoResult expected; } cases[] = {
    { 0, 0, 0, FALSE, R_CRYPTO_OK }, { 0, 0, 0, TRUE, R_CRYPTO_OK },
    { 2, 0, 0, FALSE, R_CRYPTO_DECRYPT_FAILED }, { 2, 0, 2, TRUE, R_CRYPTO_DECRYPT_FAILED },
    { 0, 2, 0, FALSE, R_CRYPTO_DECRYPT_FAILED }, { 0, 2, 0, TRUE, R_CRYPTO_DECRYPT_FAILED },
  };
  rmpint v[R_N_ELEMENTS (r_test_rsa_uneven)];
  RCryptoKey * key, * pub;
  RPrng * prng;
  ruint8 msg[] = { 1, 2, 3 }, raw[128], pkcs[128], oaep[128], out[128];
  rsize i, j, size;

  r_assert_cmpptr ((prng = r_prng_new_crypto ()), !=, NULL);
  r_memset (raw, 0x2a, sizeof (raw));
  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    for (j = 0; j < R_N_ELEMENTS (r_test_rsa_uneven); j++)
      r_mpint_init_str (&v[j], r_test_rsa_uneven[j], NULL, 16);
    if (i == 0) {
      r_assert_cmpptr ((pub = r_rsa_pub_key_new (&v[N], &v[E])), !=, NULL);
      size = sizeof (pkcs);
      r_assert_cmpint (r_rsa_pkcs1v1_5_encrypt (pub, prng, msg, sizeof (msg), pkcs, &size), ==, R_CRYPTO_OK);
      size = sizeof (oaep);
      r_assert_cmpint (r_rsa_oaep_encrypt (pub, prng, msg, sizeof (msg), oaep, &size), ==, R_CRYPTO_OK);
      r_crypto_key_unref (pub);
    }
    r_mpint_add_i32 (&v[D], &v[D], cases[i].add_d);
    r_mpint_add_i32 (&v[E], &v[E], cases[i].add_e);
    r_mpint_add_i32 (&v[DP], &v[DP], cases[i].add_dp);
    if (cases[i].primes)
      key = r_rsa_priv_key_new_full (0, &v[N], &v[E], &v[D], &v[P], &v[Q], &v[DP], &v[DQ], &v[QP]);
    else
      key = r_rsa_priv_key_new (&v[N], &v[E], &v[D]);
    r_assert_cmpptr (key, !=, NULL);

    size = sizeof (out);
    r_assert_cmpint (r_rsa_raw_decrypt (key, raw, sizeof (raw), out, &size), ==, cases[i].expected);
    size = sizeof (out);
    r_assert_cmpint (r_rsa_pkcs1v1_5_decrypt (key, pkcs, sizeof (pkcs), out, &size), ==, cases[i].expected);
    size = sizeof (out);
    r_assert_cmpint (r_rsa_oaep_decrypt (key, oaep, sizeof (oaep), out, &size), ==, cases[i].expected);
    r_assert_cmpint (r_rsa_pkcs1v1_5_decrypt_implicit (key, pkcs, sizeof (pkcs), out, sizeof (msg)), ==, cases[i].expected);
    if (cases[i].expected == R_CRYPTO_OK)
      r_assert_cmpmem (out, ==, msg, sizeof (msg));

    r_crypto_key_unref (key);
    for (j = 0; j < R_N_ELEMENTS (r_test_rsa_uneven); j++)
      r_mpint_clear (&v[j]);
  }
  r_prng_unref (prng);
}
RTEST_END;

RTEST (rrsa, checks_hash_size, RTEST_FAST)
{
  static const struct { RMsgDigestType md; rsize size; RCryptoResult expected; } cases[] = {
    { R_MSG_DIGEST_TYPE_SHA256, 32, R_CRYPTO_OK },
    { R_MSG_DIGEST_TYPE_SHA256, 31, R_CRYPTO_INVAL },
    { R_MSG_DIGEST_TYPE_SHA256, 33, R_CRYPTO_INVAL },
    { R_MSG_DIGEST_TYPE_SHA256, 20, R_CRYPTO_INVAL },
    { R_MSG_DIGEST_TYPE_SHA1,   20, R_CRYPTO_OK },
    { R_MSG_DIGEST_TYPE_SHA1,   32, R_CRYPTO_INVAL },
  };
  static const RRsaPadding paddings[] = { R_RSA_PADDING_PKCS1_V15, R_RSA_PADDING_PKCS1_V21 };
  static const ruint8 cut[] = {
    0x30, 0x15, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00,
    0x04, 0x04, 0x01, 0x02, 0x03, 0x04
  };
  ruint8 hash[33] = { 1 }, sig[1024 / 8];
  RCryptoKey * key;
  RPrng * prng;
  rsize i, j, size;

  r_assert_cmpptr ((prng = r_prng_new_crypto ()), !=, NULL);
  r_assert_cmpptr ((key = r_test_rsa_1024_key_new ()), !=, NULL);
  for (i = 0; i < R_N_ELEMENTS (paddings); i++) {
    r_assert (r_rsa_priv_key_set_padding (key, paddings[i]));
    for (j = 0; j < R_N_ELEMENTS (cases); j++) {
      size = sizeof (sig);
      r_assert_cmpint (r_crypto_key_sign (key, prng, cases[j].md, hash, cases[j].size,
            sig, &size), ==, cases[j].expected);
      r_assert_cmpint (r_crypto_key_verify (key, cases[j].md, hash, cases[j].size,
            sig, sizeof (sig)), ==, cases[j].expected);
    }
  }

  /* A signature of a hash that is cut short. */
  size = sizeof (sig);
  r_assert_cmpint (r_rsa_pkcs1v1_5_sign_hash (key, prng, cut, sizeof (cut), sig, &size), ==, R_CRYPTO_OK);
  r_assert_cmpint (r_rsa_pkcs1v1_5_verify_msg_with_hash (key, R_MSG_DIGEST_TYPE_SHA256,
        cut + sizeof (cut) - 4, 4, sig, size), ==, R_CRYPTO_INVAL);
  r_assert_cmpint (r_rsa_pkcs1v1_5_verify_msg_with_hash (key, R_MSG_DIGEST_TYPE_SHA256,
        hash, 32, sig, size), ==, R_CRYPTO_VERIFY_FAILED);
  r_assert_cmpint (r_rsa_pkcs1v1_5_verify_msg (key, hash, 32, sig, size), ==, R_CRYPTO_VERIFY_FAILED);

  /* One of another digest: the key is fine, the signature isn't. */
  r_assert_cmpint (r_rsa_pkcs1v1_5_sign_msg_hash (key, prng, R_MSG_DIGEST_TYPE_SHA1, hash, 20, sig, &size), ==, R_CRYPTO_OK);
  r_assert_cmpint (r_rsa_pkcs1v1_5_verify_msg_with_hash (key, R_MSG_DIGEST_TYPE_SHA256,
        hash, 32, sig, size), ==, R_CRYPTO_VERIFY_FAILED);
  r_crypto_key_unref (key);
  r_prng_unref (prng);
}
RTEST_END;

RTEST (rrsa, raw_encrypt_with_public_key, RTEST_FAST)
{
  ruint8 in[sizeof (rsa_encrypted)] = { 0 }, enc[sizeof (in)], out[sizeof (in)];
  RCryptoKey * priv, * pub;
  rmpint n, e;
  rsize size = sizeof (enc);

  r_mpint_init (&n);
  r_mpint_init (&e);
  r_assert_cmpptr ((priv = r_test_rsa_1024_key_new ()), !=, NULL);
  r_assert (r_rsa_pub_key_get_n (priv, &n));
  r_assert (r_rsa_pub_key_get_e (priv, &e));
  r_assert_cmpptr ((pub = r_rsa_pub_key_new (&n, &e)), !=, NULL);

  in[sizeof (in) - 1] = 42;
  r_assert_cmpint (r_rsa_raw_encrypt (pub, NULL, in, sizeof (in), enc, &size), ==, R_CRYPTO_OK);
  r_assert_cmpuint (size, ==, sizeof (enc));
  size = sizeof (out);
  r_assert_cmpint (r_rsa_raw_decrypt (pub, enc, sizeof (enc), out, &size), ==, R_CRYPTO_WRONG_TYPE);
  r_assert_cmpint (r_rsa_raw_decrypt (priv, enc, sizeof (enc), out, &size), ==, R_CRYPTO_OK);
  r_assert_cmpmem (out, ==, in, sizeof (in));

  r_crypto_key_unref (pub);
  r_crypto_key_unref (priv);
  r_mpint_clear (&n);
  r_mpint_clear (&e);
}
RTEST_END;

RTEST (rrsa, raw_output_buffer_too_small, RTEST_FAST)
{
  ruint8 in[sizeof (rsa_encrypted)] = { 0 }, * out;
  RCryptoKey * key;
  rsize size = sizeof (in) - 1;

  in[sizeof (in) - 1] = 2;
  r_assert_cmpptr ((key = r_test_rsa_1024_key_new ()), !=, NULL);
  r_assert_cmpptr ((out = r_malloc (size)), !=, NULL);
  r_assert_cmpint (r_rsa_raw_encrypt (key, NULL, in, sizeof (in), out, &size), ==, R_CRYPTO_BUFFER_TOO_SMALL);
  r_assert_cmpint (r_rsa_raw_decrypt (key, in, sizeof (in), out, &size), ==, R_CRYPTO_BUFFER_TOO_SMALL);
  r_assert_cmpuint (size, ==, sizeof (in) - 1);
  r_free (out);
  r_crypto_key_unref (key);
}
RTEST_END;

/* Such keys can come from a peer, and take seconds for each signature. */
RTEST (rrsa, public_key_too_costly, RTEST_FAST)
{
  static const struct { rsize nbits, ebits; RCryptoResult expected; } cases[] = {
    {  3072, 3064, R_CRYPTO_VERIFY_FAILED },
    {  3080,   64, R_CRYPTO_VERIFY_FAILED },
    {  3080,   72, R_CRYPTO_NOT_AVAILABLE },
    { 16384,   16, R_CRYPTO_VERIFY_FAILED },
    { 16392,   16, R_CRYPTO_NOT_AVAILABLE },
  };
  static const ruint8 hash[32] = { 1 };
  ruint8 buf[16392 / 8], sig[16392 / 8];
  RCryptoKey * key;
  rmpint n, e;
  rsize i;

  r_memset (buf, 0xff, sizeof (buf));
  r_memset (sig, 0x01, sizeof (sig));
  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    r_mpint_init_binary (&n, buf, cases[i].nbits / 8);
    r_mpint_init_binary (&e, buf, cases[i].ebits / 8);
    r_assert_cmpptr ((key = r_rsa_pub_key_new (&n, &e)), !=, NULL);
    r_assert_cmpint (r_rsa_pkcs1v1_5_verify_msg_with_hash (key, R_MSG_DIGEST_TYPE_SHA256,
          hash, sizeof (hash), sig, cases[i].nbits / 8), ==, cases[i].expected);
    r_crypto_key_unref (key);
    r_mpint_clear (&n);
    r_mpint_clear (&e);
  }
}
RTEST_END;

RTEST (rrsa, crt_primes_too_wide, RTEST_FAST)
{
  /* Each prime fits a field element, but the product doesn't. */
  static const rsize sizes[] = { 516, 1028 };
  ruint8 * wide, out[sizeof (rsa_encrypted)], expected[sizeof (rsa_encrypted)];
  RCryptoKey * plain, * key;
  rmpint n, e, d, x;
  rsize i, size;

  r_mpint_init (&n);
  r_mpint_init (&e);
  r_mpint_init (&d);
  r_assert_cmpptr ((plain = r_test_rsa_1024_key_new ()), !=, NULL);
  r_assert (r_rsa_pub_key_get_n (plain, &n));
  r_assert (r_rsa_pub_key_get_e (plain, &e));
  r_assert (r_rsa_priv_key_get_d (plain, &d));
  size = sizeof (expected);
  r_assert_cmpint (r_rsa_raw_decrypt (plain, rsa_encrypted, sizeof (rsa_encrypted),
        expected, &size), ==, R_CRYPTO_OK);

  for (i = 0; i < R_N_ELEMENTS (sizes); i++) {
    r_assert_cmpptr ((wide = r_malloc (sizes[i])), !=, NULL);
    r_memset (wide, 0xff, sizes[i]);
    r_mpint_init_binary (&x, wide, sizes[i]);
    r_free (wide);

    r_assert_cmpptr ((key = r_rsa_priv_key_new_full (0, &n, &e, &d,
            &x, &x, &x, &x, &x)), !=, NULL);
    size = sizeof (out);
#ifdef R_CRYPTO_BACKEND_OPENSSL
    r_assert_cmpint (r_rsa_raw_decrypt (key, rsa_encrypted, sizeof (rsa_encrypted),
          out, &size), !=, R_CRYPTO_OK);
#else
    r_assert_cmpint (r_rsa_raw_decrypt (key, rsa_encrypted, sizeof (rsa_encrypted),
          out, &size), ==, R_CRYPTO_OK);
    r_assert_cmpmem (out, ==, expected, sizeof (expected));
#endif
    r_crypto_key_unref (key);
    r_mpint_clear (&x);
  }

  r_crypto_key_unref (plain);
  r_mpint_clear (&n);
  r_mpint_clear (&e);
  r_mpint_clear (&d);
}
RTEST_END;

RTEST (rrsa, tiny_modulus_and_oversized_signature, RTEST_FAST)
{
  ruint8 buf[48] = { 1 }, out[64], n[8] = { 0xc0, 0, 0, 0, 0, 0, 0, 0x0b }, e[1] = { 3 };
  ruint8 * big;
  const rsize bigsize = 64 * 1024 * 1024;
  RCryptoKey * key;
  RPrng * prng;
  rsize size = sizeof (out);

  r_assert_cmpptr ((prng = r_prng_new_crypto ()), !=, NULL);
  r_assert_cmpptr ((key = r_rsa_pub_key_new_binary (n, sizeof (n), e, sizeof (e))), !=, NULL);
  r_assert_cmpint (r_rsa_pkcs1v1_5_encrypt (key, prng, buf, sizeof (buf), out, &size), ==, R_CRYPTO_WRONG_SIZE);
  r_crypto_key_unref (key);

  /* Larger than any stack: refused before it sizes a buffer. */
  r_assert_cmpptr ((key = r_test_rsa_1024_key_new ()), !=, NULL);
  size = sizeof (out);
  r_assert_cmpint (r_rsa_pkcs1v1_5_encrypt (key, prng, buf, sizeof (buf), out, &size), ==, R_CRYPTO_BUFFER_TOO_SMALL);
  r_assert_cmpptr ((big = r_malloc0 (bigsize)), !=, NULL);
  r_assert_cmpint (r_rsa_pkcs1v1_5_verify_msg (key, "msg", 3, big, bigsize), ==, R_CRYPTO_VERIFY_FAILED);
  r_assert_cmpint (r_rsa_pkcs1v1_5_verify_hash (key, buf, 32, big, bigsize), ==, R_CRYPTO_VERIFY_FAILED);
  r_assert_cmpint (r_rsa_pkcs1v1_5_verify_msg_with_hash (key, R_MSG_DIGEST_TYPE_SHA256,
        buf, 32, big, bigsize), ==, R_CRYPTO_VERIFY_FAILED);
  r_free (big);
  r_crypto_key_unref (key);
  r_prng_unref (prng);
}
RTEST_END;

RTEST (rrsa, verify_requires_exact_digest_info, RTEST_FAST)
{
  static const ruint8 prefix[] = { 0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86,
    0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20 };
  static const ruint8 noparams[] = { 0x30, 0x2f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86,
    0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x04, 0x20 };
  ruint8 hash[32], t[96], sig[128];
  RCryptoKey * key;
  rsize tsize, size, i;

  r_assert_cmpptr ((key = r_test_rsa_1024_key_new ()), !=, NULL);
  r_assert (r_msg_digest_type_size (R_MSG_DIGEST_TYPE_SHA256) == sizeof (hash));
  {
    RMsgDigest * md = r_msg_digest_new_sha256 ();
    r_assert (r_msg_digest_update (md, "msg", 3));
    r_assert (r_msg_digest_get_data (md, hash, sizeof (hash), NULL));
    r_msg_digest_free (md);
  }

  for (i = 0; i < 6; i++) {
    RCryptoResult expected = i == 0 ? R_CRYPTO_OK : R_CRYPTO_VERIFY_FAILED;

    r_memset (t, 0, sizeof (t));
    if (i == 5) {
      r_memcpy (t, noparams, sizeof (noparams));
      r_memcpy (t + sizeof (noparams), hash, sizeof (hash));
      tsize = sizeof (noparams) + sizeof (hash);
    } else {
      r_memcpy (t, prefix, sizeof (prefix));
      r_memcpy (t + sizeof (prefix), hash, sizeof (hash));
      tsize = sizeof (prefix) + sizeof (hash);
    }
    switch (i) {
      case 1: tsize += 1; break;                      /* trailing octet */
      case 2: tsize = sizeof (t); break;              /* trailing garbage */
      case 3: t[17] = 0x02; break;                    /* not an OCTET STRING */
      case 4: t[15] = 0x04; break;                    /* parameters not NULL */
      default: break;
    }

    size = sizeof (sig);
    r_assert_cmpint (r_rsa_pkcs1v1_5_sign_hash (key, NULL, t, tsize, sig, &size), ==, R_CRYPTO_OK);
    r_assert_cmpint (r_rsa_pkcs1v1_5_verify_msg_with_hash (key,
          R_MSG_DIGEST_TYPE_SHA256, hash, sizeof (hash), sig, size), ==, expected);
    r_assert_cmpint (r_rsa_pkcs1v1_5_verify_msg (key, "msg", 3, sig, size), ==, expected);
  }
  r_crypto_key_unref (key);
}
RTEST_END;

RTEST (rrsa, md5_digest_info, RTEST_FAST)
{
  static const ruint8 prefix[] = { 0x00, 0x30, 0x20, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86,
    0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05, 0x05, 0x00, 0x04, 0x10 };
  ruint8 hash[16] = { 1, 2, 3 }, sig[128], em[128];
  RCryptoKey * key;
  rsize size = sizeof (sig);

  r_assert_cmpptr ((key = r_test_rsa_1024_key_new ()), !=, NULL);
  r_assert_cmpint (r_rsa_pkcs1v1_5_sign_msg_hash (key, NULL, R_MSG_DIGEST_TYPE_MD5,
        hash, sizeof (hash), sig, &size), ==, R_CRYPTO_OK);
  r_assert_cmpint (r_rsa_raw_encrypt (key, NULL, sig, sizeof (sig), em, &size), ==, R_CRYPTO_OK);
  r_assert_cmpmem (em + sizeof (em) - sizeof (hash) - sizeof (prefix), ==, prefix, sizeof (prefix));
  r_assert_cmpint (r_rsa_pkcs1v1_5_verify_msg_with_hash (key, R_MSG_DIGEST_TYPE_MD5,
        hash, sizeof (hash), sig, sizeof (sig)), ==, R_CRYPTO_OK);
  r_crypto_key_unref (key);
}
RTEST_END;

static RCryptoKey *
r_test_rsa_1024_pub_key_new (const RCryptoKey * priv)
{
  RCryptoKey * pub;
  rmpint n, e;

  r_mpint_init (&n);
  r_mpint_init (&e);
  r_assert (r_rsa_pub_key_get_n (priv, &n));
  r_assert (r_rsa_pub_key_get_e (priv, &e));
  pub = r_rsa_pub_key_new (&n, &e);
  r_mpint_clear (&n);
  r_mpint_clear (&e);
  return pub;
}

RTEST (rrsa, oaep_roundtrip, RTEST_FAST)
{
  static const struct {
    RMsgDigestType mdtype, mgf1;
    const rchar * label;
  } params[] = {
    { R_MSG_DIGEST_TYPE_SHA1,   R_MSG_DIGEST_TYPE_SHA1,   NULL },
    { R_MSG_DIGEST_TYPE_SHA1,   R_MSG_DIGEST_TYPE_SHA256, "a label" },
    { R_MSG_DIGEST_TYPE_SHA224, R_MSG_DIGEST_TYPE_SHA224, "" },
    { R_MSG_DIGEST_TYPE_SHA256, R_MSG_DIGEST_TYPE_SHA1,   NULL },
    { R_MSG_DIGEST_TYPE_SHA256, R_MSG_DIGEST_TYPE_SHA512, "a label" },
    { R_MSG_DIGEST_TYPE_SHA384, R_MSG_DIGEST_TYPE_SHA384, "a label" },
  };
  ruint8 msg[128], ct[128], ct2[128], pt[128];
  RCryptoKey * priv, * pub;
  RPrng * prng;
  rsize i, j, size;

  for (i = 0; i < sizeof (msg); i++)
    msg[i] = (ruint8) (i % 3);

  r_assert_cmpptr ((prng = r_prng_new_crypto ()), !=, NULL);
  r_assert_cmpptr ((priv = r_test_rsa_1024_key_new ()), !=, NULL);
  r_assert_cmpptr ((pub = r_test_rsa_1024_pub_key_new (priv)), !=, NULL);

  for (i = 0; i < R_N_ELEMENTS (params); i++) {
    RMsgDigestType md = params[i].mdtype, mgf1 = params[i].mgf1;
    const rchar * label = params[i].label;
    rsize labelsize = label != NULL ? r_strlen (label) : 0;
    rsize max = 128 - 2 * r_msg_digest_type_size (md) - 2;
    const rsize sizes[] = { 0, 1, max - 1, max };

    for (j = 0; j < R_N_ELEMENTS (sizes); j++) {
      size = sizeof (ct);
      r_assert_cmpint (r_rsa_oaep_encrypt_full (pub, prng, md, mgf1, label, labelsize,
            sizes[j] > 0 ? msg : NULL, sizes[j], ct, &size), ==, R_CRYPTO_OK);
      r_assert_cmpuint (size, ==, sizeof (ct));

      r_memset (pt, 0xa5, sizeof (pt));
      size = sizeof (pt);
      r_assert_cmpint (r_rsa_oaep_decrypt_full (priv, md, mgf1, label, labelsize,
            ct, sizeof (ct), pt, &size), ==, R_CRYPTO_OK);
      r_assert_cmpuint (size, ==, sizes[j]);
      r_assert_cmpmem (pt, ==, msg, size);
      r_assert_cmpuint (pt[size], ==, 0xa5);

      /* The seed is fresh every time. */
      size = sizeof (ct2);
      r_assert_cmpint (r_rsa_oaep_encrypt_full (priv, prng, md, mgf1, label, labelsize,
            msg, sizes[j], ct2, &size), ==, R_CRYPTO_OK);
      r_assert_cmpmem (ct, !=, ct2, sizeof (ct));

      /* Every parameter has to match. */
      size = sizeof (pt);
      r_assert_cmpint (r_rsa_oaep_decrypt_full (priv, md, mgf1, "other", 5,
            ct, sizeof (ct), pt, &size), ==, R_CRYPTO_INVALID_PADDING);
      r_assert_cmpint (r_rsa_oaep_decrypt_full (priv, md, R_MSG_DIGEST_TYPE_MD5, label, labelsize,
            ct, sizeof (ct), pt, &size), ==, R_CRYPTO_INVALID_PADDING);
      r_assert_cmpint (r_rsa_oaep_decrypt_full (priv, R_MSG_DIGEST_TYPE_MD5, mgf1, label, labelsize,
            ct, sizeof (ct), pt, &size), ==, R_CRYPTO_INVALID_PADDING);
      r_assert_cmpuint (size, ==, sizeof (pt));
    }
    size = sizeof (ct);
    r_assert_cmpint (r_rsa_oaep_encrypt_full (pub, prng, md, mgf1, label, labelsize,
          msg, max + 1, ct, &size), ==, R_CRYPTO_WRONG_SIZE);
  }

  r_crypto_key_unref (pub);
  r_crypto_key_unref (priv);
  r_prng_unref (prng);
}
RTEST_END;

RTEST (rrsa, oaep_defaults, RTEST_FAST)
{
  static const ruint8 msg[] = "sha1, mgf1 with sha1 and no label";
  ruint8 ct[128], pt[128];
  RCryptoKey * priv, * pub;
  RPrng * prng;
  rsize size;

  r_assert_cmpptr ((prng = r_prng_new_crypto ()), !=, NULL);
  r_assert_cmpptr ((priv = r_test_rsa_1024_key_new ()), !=, NULL);
  r_assert_cmpptr ((pub = r_test_rsa_1024_pub_key_new (priv)), !=, NULL);

  size = sizeof (ct);
  r_assert_cmpint (r_rsa_oaep_encrypt (pub, prng, msg, sizeof (msg), ct, &size), ==, R_CRYPTO_OK);
  size = sizeof (pt);
  r_assert_cmpint (r_rsa_oaep_decrypt_full (priv, R_MSG_DIGEST_TYPE_SHA1, R_MSG_DIGEST_TYPE_SHA1,
        NULL, 0, ct, sizeof (ct), pt, &size), ==, R_CRYPTO_OK);
  r_assert_cmpuint (size, ==, sizeof (msg));
  r_assert_cmpmem (pt, ==, msg, sizeof (msg));

  /* The generic calls use OAEP once the key asks for PKCS#1 v2. */
  r_assert (r_rsa_pub_key_set_padding (pub, R_RSA_PADDING_PKCS1_V21));
  r_assert (r_rsa_priv_key_set_padding (priv, R_RSA_PADDING_PKCS1_V21));
  size = sizeof (ct);
  r_assert_cmpint (r_crypto_key_encrypt (pub, prng, msg, sizeof (msg), ct, &size), ==, R_CRYPTO_OK);
  size = sizeof (pt);
  r_assert_cmpint (r_rsa_oaep_decrypt (priv, ct, sizeof (ct), pt, &size), ==, R_CRYPTO_OK);
  r_assert_cmpuint (size, ==, sizeof (msg));
  r_assert_cmpmem (pt, ==, msg, sizeof (msg));
  size = sizeof (pt);
  r_assert_cmpint (r_crypto_key_decrypt (priv, prng, ct, sizeof (ct), pt, &size), ==, R_CRYPTO_OK);
  r_assert_cmpuint (size, ==, sizeof (msg));
  r_assert_cmpmem (pt, ==, msg, sizeof (msg));

  r_crypto_key_unref (pub);
  r_crypto_key_unref (priv);
  r_prng_unref (prng);
}
RTEST_END;

RTEST (rrsa, oaep_buffers, RTEST_FAST)
{
  static const ruint8 msg[] = "in place", label[] = "label";
  const RMsgDigestType md = R_MSG_DIGEST_TYPE_SHA256;
  ruint8 buf[128], out[128], filled[128];
  RCryptoKey * key;
  RPrng * prng;
  rsize size;

  r_assert_cmpptr ((prng = r_prng_new_crypto ()), !=, NULL);
  r_assert_cmpptr ((key = r_test_rsa_1024_key_new ()), !=, NULL);
  r_memset (filled, 0xa5, sizeof (filled));

  /* Message, label and output may alias. */
  r_memcpy (buf, msg, sizeof (msg));
  r_memcpy (buf + sizeof (buf) - sizeof (label), label, sizeof (label));
  size = sizeof (buf);
  r_assert_cmpint (r_rsa_oaep_encrypt_full (key, prng, md, md,
        buf + sizeof (buf) - sizeof (label), sizeof (label), buf, sizeof (msg), buf, &size), ==, R_CRYPTO_OK);
  r_memcpy (out, buf, sizeof (out));
  size = sizeof (out);
  r_assert_cmpint (r_rsa_oaep_decrypt_full (key, md, md, label, sizeof (label),
        out, sizeof (out), out, &size), ==, R_CRYPTO_OK);
  r_assert_cmpuint (size, ==, sizeof (msg));
  r_assert_cmpmem (out, ==, msg, sizeof (msg));

  /* The message has to fit, and only it. */
  r_memcpy (out, filled, sizeof (out));
  size = sizeof (msg) - 1;
  r_assert_cmpint (r_rsa_oaep_decrypt_full (key, md, md, label, sizeof (label),
        buf, sizeof (buf), out, &size), ==, R_CRYPTO_BUFFER_TOO_SMALL);
  r_assert_cmpmem (out, ==, filled, sizeof (out));
  size = sizeof (msg);
  r_assert_cmpint (r_rsa_oaep_decrypt_full (key, md, md, label, sizeof (label),
        buf, sizeof (buf), out, &size), ==, R_CRYPTO_OK);
  r_assert_cmpmem (out, ==, msg, sizeof (msg));
  r_assert_cmpmem (out + size, ==, filled, sizeof (out) - size);

  /* A short buffer doesn't tell a bad encoding from a good one's length. */
  buf[7] ^= 0x01;
  size = 0;
  r_assert_cmpint (r_rsa_oaep_decrypt_full (key, md, md, label, sizeof (label),
        buf, sizeof (buf), out, &size), ==, R_CRYPTO_INVALID_PADDING);

  size = sizeof (buf) - 1;
  r_assert_cmpint (r_rsa_oaep_encrypt (key, prng, msg, sizeof (msg), buf, &size), ==, R_CRYPTO_BUFFER_TOO_SMALL);

  /* Two SHA-512 digests don't fit in a 1024-bit block. */
  size = sizeof (buf);
  r_assert_cmpint (r_rsa_oaep_encrypt_full (key, prng, R_MSG_DIGEST_TYPE_SHA512, md, NULL, 0,
        NULL, 0, buf, &size), ==, R_CRYPTO_WRONG_SIZE);
  r_assert_cmpint (r_rsa_oaep_decrypt_full (key, R_MSG_DIGEST_TYPE_SHA512, md, NULL, 0,
        buf, sizeof (buf), out, &size), ==, R_CRYPTO_WRONG_SIZE);

  r_crypto_key_unref (key);
  r_prng_unref (prng);
}
RTEST_END;

RTEST (rrsa, oaep_arg_validation, RTEST_FAST)
{
  const RMsgDigestType md = R_MSG_DIGEST_TYPE_SHA256, none = R_MSG_DIGEST_TYPE_NONE;
  ruint8 ct[128] = { 1 }, out[128];
  RCryptoKey * priv, * pub, * other;
  RPrng * prng;
  rsize size = sizeof (out);

  r_assert_cmpptr ((prng = r_prng_new_crypto ()), !=, NULL);
  r_assert_cmpptr ((priv = r_test_rsa_1024_key_new ()), !=, NULL);
  r_assert_cmpptr ((pub = r_test_rsa_1024_pub_key_new (priv)), !=, NULL);
  r_assert_cmpptr ((other = r_ed25519_priv_key_new_gen (prng)), !=, NULL);

  r_assert_cmpint (r_rsa_oaep_encrypt (NULL, prng, ct, 1, out, &size), ==, R_CRYPTO_INVAL);
  r_assert_cmpint (r_rsa_oaep_encrypt (other, prng, ct, 1, out, &size), ==, R_CRYPTO_WRONG_TYPE);
  r_assert_cmpint (r_rsa_oaep_encrypt (pub, NULL, ct, 1, out, &size), ==, R_CRYPTO_INVAL);
  r_assert_cmpint (r_rsa_oaep_encrypt (pub, prng, NULL, 1, out, &size), ==, R_CRYPTO_INVAL);
  r_assert_cmpint (r_rsa_oaep_encrypt (pub, prng, ct, 1, NULL, &size), ==, R_CRYPTO_INVAL);
  r_assert_cmpint (r_rsa_oaep_encrypt (pub, prng, ct, 1, out, NULL), ==, R_CRYPTO_INVAL);
  r_assert_cmpint (r_rsa_oaep_encrypt_full (pub, prng, md, md, NULL, 1, ct, 1, out, &size), ==, R_CRYPTO_INVAL);
  r_assert_cmpint (r_rsa_oaep_encrypt_full (pub, prng, none, md, NULL, 0, ct, 1, out, &size), ==, R_CRYPTO_INVAL);
  r_assert_cmpint (r_rsa_oaep_encrypt_full (pub, prng, md, none, NULL, 0, ct, 1, out, &size), ==, R_CRYPTO_INVAL);

  r_assert_cmpint (r_rsa_oaep_decrypt (NULL, ct, sizeof (ct), out, &size), ==, R_CRYPTO_INVAL);
  r_assert_cmpint (r_rsa_oaep_decrypt (other, ct, sizeof (ct), out, &size), ==, R_CRYPTO_WRONG_TYPE);
  r_assert_cmpint (r_rsa_oaep_decrypt (pub, ct, sizeof (ct), out, &size), ==, R_CRYPTO_WRONG_TYPE);
  r_assert_cmpint (r_rsa_oaep_decrypt (priv, NULL, sizeof (ct), out, &size), ==, R_CRYPTO_INVAL);
  r_assert_cmpint (r_rsa_oaep_decrypt (priv, ct, sizeof (ct), NULL, &size), ==, R_CRYPTO_INVAL);
  r_assert_cmpint (r_rsa_oaep_decrypt (priv, ct, sizeof (ct), out, NULL), ==, R_CRYPTO_INVAL);
  r_assert_cmpint (r_rsa_oaep_decrypt_full (priv, md, md, NULL, 1, ct, sizeof (ct), out, &size), ==, R_CRYPTO_INVAL);
  r_assert_cmpint (r_rsa_oaep_decrypt_full (priv, none, md, NULL, 0, ct, sizeof (ct), out, &size), ==, R_CRYPTO_INVAL);
  r_assert_cmpint (r_rsa_oaep_decrypt_full (priv, md, none, NULL, 0, ct, sizeof (ct), out, &size), ==, R_CRYPTO_INVAL);
  r_assert_cmpint (r_rsa_oaep_decrypt (priv, ct, sizeof (ct) - 1, out, &size), ==, R_CRYPTO_WRONG_SIZE);

  r_crypto_key_unref (other);
  r_crypto_key_unref (pub);
  r_crypto_key_unref (priv);
  r_prng_unref (prng);
}
RTEST_END;

/* The invalid vectors alter the first octet, the label hash and the padding;
 * all of them have to look the same to the caller. */
RTEST_LOOP (rrsa, wycheproof_oaep_decrypt, RTEST_SLOW,
    0, R_N_ELEMENTS (wp_rsa_oaep_tests))
{
  const WycheproofRsaOaepTest * t = &wp_rsa_oaep_tests[__i];
  const WycheproofRsaOaepKey * k = &wp_rsa_oaep_keys[t->key_idx];
  RCryptoKey * key;
  ruint8 pt[512], filled[512];
  rsize ptsize = sizeof (pt);
  RCryptoResult res;

  r_memset (filled, 0xa5, sizeof (filled));
  r_memcpy (pt, filled, sizeof (pt));
  r_assert_cmpptr ((key = r_rsa_priv_key_new_binary (k->n, k->n_len,
          k->e, k->e_len, k->d, k->d_len)), !=, NULL);

  res = r_rsa_oaep_decrypt_full (key, k->mdtype, k->mgf1, t->label, t->label_len,
      t->ct, t->ct_len, pt, &ptsize);

  if (t->valid) {
    r_assert_cmpint (res, ==, R_CRYPTO_OK);
    r_assert_cmpuint (ptsize, ==, t->msg_len);
    r_assert_cmpmem (pt, ==, t->msg, ptsize);
  } else {
    r_assert_cmpint (res, ==, t->ct_len == k->n_len ?
        R_CRYPTO_INVALID_PADDING : R_CRYPTO_WRONG_SIZE);
    r_assert_cmpuint (ptsize, ==, sizeof (pt));
    r_assert_cmpmem (pt, ==, filled, sizeof (pt));
  }

  r_crypto_key_unref (key);
}
RTEST_END;

RTEST_LOOP (rrsa, wycheproof_pss_verify, RTEST_FAST,
    0, R_N_ELEMENTS (wp_rsa_pss_tests))
{
  const WycheproofRsaPssTest * t = &wp_rsa_pss_tests[__i];
  const WycheproofRsaPssKey * k = &wp_rsa_pss_keys[t->key_idx];
  RCryptoKey * key;
  RMsgDigest * md;
  ruint8 hash[64];
  rsize hashsize;

  r_assert_cmpptr ((key = r_rsa_pub_key_new_binary (k->n, k->n_len,
          k->e, k->e_len)), !=, NULL);
  r_assert_cmpptr ((md = r_msg_digest_new (k->mdtype)), !=, NULL);
  r_assert (t->msg_len == 0 || r_msg_digest_update (md, t->msg, t->msg_len));
  r_assert (r_msg_digest_get_data (md, hash, sizeof (hash), &hashsize));
  r_msg_digest_free (md);

  r_assert_cmpint (r_rsa_pss_verify_hash_full (key, k->mdtype, k->mgf1, k->saltlen,
        hash, hashsize, t->sig, t->sig_len), ==,
      t->valid ? R_CRYPTO_OK : R_CRYPTO_VERIFY_FAILED);

  r_crypto_key_unref (key);
}
RTEST_END;

/* The keys as SubjectPublicKeyInfo with id-RSASSA-PSS and their parameters. */
static RCryptoKey *
r_test_rsa_pss_key_new (const WycheproofRsaPssKey * k)
{
  RCryptoKey * ret;
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;

  r_assert_cmpptr ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, k->spki, k->spki_len)), !=, NULL);
  r_assert_cmpint (r_asn1_bin_decoder_next (dec, &tlv), ==, R_ASN1_DECODER_OK);
  ret = r_crypto_key_from_asn1_public_key (dec, &tlv);
  r_asn1_bin_decoder_unref (dec);
  return ret;
}

RTEST_LOOP (rrsa, wycheproof_pss_key, RTEST_FAST, 0, R_N_ELEMENTS (wp_rsa_pss_keys))
{
  const WycheproofRsaPssKey * k = &wp_rsa_pss_keys[__i];
  static const ruint8 hash[64], sig[256] = { 0x01 };
  const rsize hlen = r_msg_digest_type_size (k->mdtype);
  RCryptoKey * key;
  RAsn1BinEncoder * enc;
  ruint8 * der;
  rsize i, size;

  r_assert_cmpptr ((key = r_test_rsa_pss_key_new (k)), !=, NULL);

  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
  r_assert_cmpint (r_crypto_key_to_asn1 (key, enc), ==, R_CRYPTO_OK);
  r_assert_cmpptr ((der = r_asn1_bin_encoder_get_data (enc, &size)), !=, NULL);
  r_asn1_bin_encoder_unref (enc);
  r_assert_cmpmemsize (der, size, ==, k->spki, k->spki_len);
  r_free (der);

  /* A longer salt is all right, anything else has to be as the key says. */
  r_assert_cmpint (r_rsa_pss_verify_hash_full (key, k->mdtype, k->mgf1, k->saltlen + 1,
        hash, hlen, sig, sizeof (sig)), ==, R_CRYPTO_VERIFY_FAILED);
  if (k->saltlen > 0)
    r_assert_cmpint (r_rsa_pss_verify_hash_full (key, k->mdtype, k->mgf1, k->saltlen - 1,
          hash, hlen, sig, sizeof (sig)), ==, R_CRYPTO_WRONG_TYPE);
  for (i = R_MSG_DIGEST_TYPE_SHA1; i <= R_MSG_DIGEST_TYPE_SHA512; i++) {
    const RMsgDigestType md = (RMsgDigestType)i;

    if (md != k->mdtype)
      r_assert_cmpint (r_rsa_pss_verify_hash_full (key, md, k->mgf1, k->saltlen,
            hash, r_msg_digest_type_size (md), sig, sizeof (sig)), ==, R_CRYPTO_WRONG_TYPE);
    if (md != k->mgf1)
      r_assert_cmpint (r_rsa_pss_verify_hash_full (key, k->mdtype, md, k->saltlen,
            hash, hlen, sig, sizeof (sig)), ==, R_CRYPTO_WRONG_TYPE);
  }

  r_crypto_key_unref (key);
}
RTEST_END;

RTEST (rrsa, pss_chosen_parameters, RTEST_FAST)
{
  static const struct { RMsgDigestType mdtype, mgf1; rsize saltlen; } cases[] = {
    { R_MSG_DIGEST_TYPE_SHA256, R_MSG_DIGEST_TYPE_SHA256, 0 },
    { R_MSG_DIGEST_TYPE_SHA256, R_MSG_DIGEST_TYPE_SHA1, 20 },
    { R_MSG_DIGEST_TYPE_SHA1, R_MSG_DIGEST_TYPE_SHA512, 33 },
    { R_MSG_DIGEST_TYPE_SHA256, R_MSG_DIGEST_TYPE_SHA256, 128 - 32 - 2 },
  };
  const RMsgDigestType md = R_MSG_DIGEST_TYPE_SHA256;
  static const ruint8 hash[32] = { 0x5a, 0x01, 0x02, 0x03 };
  RCryptoKey * key;
  RPrng * prng;
  ruint8 sig[128];
  rsize i, size;

  r_assert_cmpptr ((prng = r_prng_new_crypto ()), !=, NULL);
  r_assert_cmpptr ((key = r_test_rsa_1024_key_new ()), !=, NULL);

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    const rsize hlen = r_msg_digest_type_size (cases[i].mdtype);

    size = sizeof (sig);
    r_assert_cmpint (r_rsa_pss_sign_hash_full (key, prng, cases[i].mdtype, cases[i].mgf1,
          cases[i].saltlen, hash, hlen, sig, &size), ==, R_CRYPTO_OK);
    r_assert_cmpuint (size, ==, sizeof (sig));
    r_assert_cmpint (r_rsa_pss_verify_hash_full (key, cases[i].mdtype, cases[i].mgf1,
          cases[i].saltlen, hash, hlen, sig, size), ==, R_CRYPTO_OK);
    /* A salt of another length, or another mask, isn't what was signed. */
    r_assert_cmpint (r_rsa_pss_verify_hash_full (key, cases[i].mdtype, cases[i].mgf1,
          cases[i].saltlen + 1, hash, hlen, sig, size), ==, R_CRYPTO_VERIFY_FAILED);
    r_assert_cmpint (r_rsa_pss_verify_hash_full (key, cases[i].mdtype, R_MSG_DIGEST_TYPE_SHA384,
          cases[i].saltlen, hash, hlen, sig, size), ==, R_CRYPTO_VERIFY_FAILED);
  }

  size = sizeof (sig);
  r_assert_cmpint (r_rsa_pss_sign_hash_full (key, prng, md, md, 128 - 32 - 1,
        hash, sizeof (hash), sig, &size), ==, R_CRYPTO_BUFFER_TOO_SMALL);
  r_assert_cmpint (r_rsa_pss_sign_hash_full (key, prng, md, md, RSIZE_MAX,
        hash, sizeof (hash), sig, &size), ==, R_CRYPTO_BUFFER_TOO_SMALL);
  r_assert_cmpint (r_rsa_pss_verify_hash_full (key, md, md, RSIZE_MAX,
        hash, sizeof (hash), sig, sizeof (sig)), ==, R_CRYPTO_VERIFY_FAILED);
  r_assert_cmpint (r_rsa_pss_sign_hash_full (key, prng, md, R_MSG_DIGEST_TYPE_NONE, 32,
        hash, sizeof (hash), sig, &size), ==, R_CRYPTO_INVAL);
  r_assert_cmpint (r_rsa_pss_verify_hash_full (key, md, R_MSG_DIGEST_TYPE_NONE, 32,
        hash, sizeof (hash), sig, sizeof (sig)), ==, R_CRYPTO_INVAL);

  r_crypto_key_unref (key);
  r_prng_unref (prng);
}
RTEST_END;

/* A key has all of its values or there is no key. */
RTEST_LOOP (rrsa, key_new_out_of_memory, RTEST_FAST, 0, R_N_ELEMENTS (r_test_oom_maxes))
{
  static const struct {
    rboolean (*get) (const RCryptoKey * key, rmpint * value);
    ruint value;
  } getters[] = {
    { r_rsa_pub_key_get_n, N }, { r_rsa_pub_key_get_e, E }, { r_rsa_priv_key_get_d, D },
    { r_rsa_priv_key_get_p, P }, { r_rsa_priv_key_get_q, Q }, { r_rsa_priv_key_get_dp, DP },
    { r_rsa_priv_key_get_dq, DQ }, { r_rsa_priv_key_get_qp, QP },
  };
  rmpint v[R_N_ELEMENTS (r_test_rsa_uneven)], got;
  RCryptoKey * priv, * pub;
  ruint n = 0, failed;
  rboolean ret;
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (r_test_rsa_uneven); i++)
    r_mpint_init_str (&v[i], r_test_rsa_uneven[i], NULL, 16);

  r_test_oom_install ();
  r_test_oom_max = r_test_oom_maxes[__i];
  do {
    r_test_oom_arm (n);
    priv = r_rsa_priv_key_new_full (0, &v[N], &v[E], &v[D],
        &v[P], &v[Q], &v[DP], &v[DQ], &v[QP]);
    pub = r_rsa_pub_key_new (&v[N], &v[E]);
    failed = r_test_oom_disarm ();

    if (failed == 0) {
      r_assert_cmpptr (priv, !=, NULL);
      r_assert_cmpptr (pub, !=, NULL);
    }
    for (i = 0; priv != NULL && i < R_N_ELEMENTS (getters); i++) {
      r_mpint_init (&got);
      r_assert (getters[i].get (priv, &got));
      r_assert_cmpint (r_mpint_cmp (&got, &v[getters[i].value]), ==, 0);
      r_mpint_clear (&got);

      r_test_oom_arm (0);
      r_mpint_init (&got);
      ret = getters[i].get (priv, &got);
      r_test_oom_disarm ();
      r_assert (!ret || r_mpint_cmp (&got, &v[getters[i].value]) == 0);
      r_mpint_clear (&got);
    }
    if (priv != NULL)
      r_crypto_key_unref (priv);
    if (pub != NULL)
      r_crypto_key_unref (pub);
    n += 1 + n / 16;
  } while (failed > 0);
  r_test_oom_uninstall ();

  for (i = 0; i < R_N_ELEMENTS (r_test_rsa_uneven); i++)
    r_mpint_clear (&v[i]);
}
RTEST_END;

RTEST_LOOP (rrsa, export_out_of_memory, RTEST_SLOW, 0, R_N_ELEMENTS (r_test_oom_maxes))
{
  RCryptoKey * key;
  RAsn1BinEncoder * enc;
  ruint8 * expected, * out;
  rsize size, outsize;
  ruint n = 0, failed;
  RCryptoResult ret;

  r_assert_cmpptr ((key = r_test_rsa_1024_key_new ()), !=, NULL);
  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
  r_assert_cmpint (r_crypto_key_to_asn1 (key, enc), ==, R_CRYPTO_OK);
  r_assert_cmpptr ((expected = r_asn1_bin_encoder_get_data (enc, &size)), !=, NULL);
  r_asn1_bin_encoder_unref (enc);

  r_test_oom_install ();
  r_test_oom_max = r_test_oom_maxes[__i];
  do {
    r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
    r_test_oom_arm (n);
    ret = r_crypto_key_to_asn1 (key, enc);
    failed = r_test_oom_disarm ();
    if (failed == 0 || ret == R_CRYPTO_OK) {
      r_assert_cmpint (ret, ==, R_CRYPTO_OK);
      r_assert_cmpptr ((out = r_asn1_bin_encoder_get_data (enc, &outsize)), !=, NULL);
      r_assert_cmpmemsize (out, outsize, ==, expected, size);
      r_free (out);
    } else {
      r_assert_cmpint (ret, ==, R_CRYPTO_ERROR);
    }
    r_asn1_bin_encoder_unref (enc);
    n += 1 + n / 16;
  } while (failed > 0);
  r_test_oom_uninstall ();

  r_free (expected);
  r_crypto_key_unref (key);
}
RTEST_END;

RTEST_LOOP (rrsa, decrypt_out_of_memory, RTEST_SLOW, 0, R_N_ELEMENTS (r_test_oom_maxes))
{
  rmpint v[R_N_ELEMENTS (r_test_rsa_uneven)];
  ruint8 in[128] = { 0 }, raw[128], oaep[128], out[128];
  RCryptoKey * key;
  RPrng * prng;
  RCryptoResult ret;
  ruint n, failed;
  rsize i, size;

  for (i = 0; i < R_N_ELEMENTS (r_test_rsa_uneven); i++)
    r_mpint_init_str (&v[i], r_test_rsa_uneven[i], NULL, 16);
  r_assert_cmpptr ((prng = r_prng_new_crypto ()), !=, NULL);
  r_assert_cmpptr ((key = r_rsa_priv_key_new_full (0, &v[N], &v[E], &v[D],
          &v[P], &v[Q], &v[DP], &v[DQ], &v[QP])), !=, NULL);

  r_memset (&in[1], 0x5a, sizeof (in) - 1);
  size = sizeof (raw);
  r_assert_cmpint (r_rsa_raw_encrypt (key, prng, in, sizeof (in), raw, &size), ==, R_CRYPTO_OK);
  size = sizeof (oaep);
  r_assert_cmpint (r_rsa_oaep_encrypt (key, prng, &in[1], 16, oaep, &size), ==, R_CRYPTO_OK);

  r_test_oom_install ();
  r_test_oom_max = r_test_oom_maxes[__i];
  n = 0;
  do {
    size = sizeof (out);
    r_test_oom_arm (n);
    ret = r_rsa_raw_decrypt (key, raw, sizeof (raw), out, &size);
    failed = r_test_oom_disarm ();
    if (failed == 0)
      r_assert_cmpint (ret, ==, R_CRYPTO_OK);
    if (ret == R_CRYPTO_OK) {
      r_assert_cmpuint (size, ==, sizeof (in));
      r_assert_cmpmem (out, ==, in, size);
    }
    n += 1 + n / 16;
  } while (failed > 0);

  n = 0;
  do {
    size = sizeof (out);
    r_test_oom_arm (n);
    ret = r_rsa_oaep_decrypt (key, oaep, sizeof (oaep), out, &size);
    failed = r_test_oom_disarm ();
    if (failed == 0)
      r_assert_cmpint (ret, ==, R_CRYPTO_OK);
    if (ret == R_CRYPTO_OK) {
      r_assert_cmpuint (size, ==, 16);
      r_assert_cmpmem (out, ==, &in[1], size);
    }
    n += 1 + n / 16;
  } while (failed > 0);
  r_test_oom_uninstall ();

  r_crypto_key_unref (key);
  r_prng_unref (prng);
  for (i = 0; i < R_N_ELEMENTS (r_test_rsa_uneven); i++)
    r_mpint_clear (&v[i]);
}
RTEST_END;

RTEST_LOOP (rrsa, sign_verify_out_of_memory, RTEST_SLOW, 0, R_N_ELEMENTS (r_test_oom_maxes))
{
  ruint8 hash[32], other[32], sig[128];
  RCryptoKey * key;
  RPrng * prng;
  RCryptoResult ret;
  ruint n, failed;
  rsize size;

  r_memset (hash, 0x5a, sizeof (hash));
  r_memset (other, 0xa5, sizeof (other));
  r_assert_cmpptr ((prng = r_prng_new_crypto ()), !=, NULL);
  r_assert_cmpptr ((key = r_test_rsa_1024_key_new ()), !=, NULL);

  r_test_oom_install ();
  r_test_oom_max = r_test_oom_maxes[__i];
  n = 0;
  do {
    size = sizeof (sig);
    r_test_oom_arm (n);
    ret = r_rsa_pkcs1v1_5_sign_hash (key, prng, hash, sizeof (hash), sig, &size);
    failed = r_test_oom_disarm ();
    if (failed == 0)
      r_assert_cmpint (ret, ==, R_CRYPTO_OK);
    if (ret == R_CRYPTO_OK)
      r_assert_cmpint (r_rsa_pkcs1v1_5_verify_hash (key, hash, sizeof (hash), sig, size), ==, R_CRYPTO_OK);
    n += 1 + n / 16;
  } while (failed > 0);

  n = 0;
  do {
    r_test_oom_arm (n);
    ret = r_rsa_pkcs1v1_5_verify_hash (key, other, sizeof (other), sig, size);
    failed = r_test_oom_disarm ();
    r_assert_cmpint (ret, !=, R_CRYPTO_OK);

    r_test_oom_arm (n);
    ret = r_rsa_pkcs1v1_5_verify_hash (key, hash, sizeof (hash), sig, size);
    failed += r_test_oom_disarm ();
    if (failed == 0 || ret != R_CRYPTO_ERROR)
      r_assert_cmpint (ret, ==, R_CRYPTO_OK);
    n += 1 + n / 16;
  } while (failed > 0);
  r_test_oom_uninstall ();

  r_crypto_key_unref (key);
  r_prng_unref (prng);
}
RTEST_END;

static const ruint r_test_rsa_gen_allocs[] = { 0, 1, 2, 5, 10, 20, 50, 100 };

/* Doesn't look for primes for ever. */
RTEST_LOOP (rrsa, gen_out_of_memory, RTEST_SLOW, 0, R_N_ELEMENTS (r_test_rsa_gen_allocs))
{
  RCryptoKey * key;
  RPrng * prng;
  ruint failed;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_test_oom_install ();
  r_test_oom_arm (r_test_rsa_gen_allocs[__i]);
  key = r_rsa_priv_key_new_gen (1024, 0x10001, prng);
  failed = r_test_oom_disarm ();
  if (failed == 0)
    r_assert_cmpptr (key, !=, NULL);
  if (key != NULL)
    r_crypto_key_unref (key);
  r_test_oom_uninstall ();
  r_prng_unref (prng);
}
RTEST_END;

#ifdef R_CRYPTO_BACKEND_OPENSSL
RTEST (rrsa, sign_reports_backend_refusal, RTEST_FAST)
{
  ruint8 hash[16] = { 0 }, sig[128];
  RCryptoKey * key;
  RPrng * prng;
  rsize size = sizeof (sig);

  r_assert_cmpptr ((prng = r_prng_new_crypto ()), !=, NULL);
  r_assert_cmpptr ((key = r_test_rsa_1024_key_new ()), !=, NULL);
  r_assert_cmpint (r_rsa_pss_sign_hash (key, prng, R_MSG_DIGEST_TYPE_MD2,
        hash, sizeof (hash), sig, &size), ==, R_CRYPTO_NOT_AVAILABLE);
  r_assert_cmpint (r_rsa_pss_sign_hash_full (key, prng, R_MSG_DIGEST_TYPE_MD5,
        R_MSG_DIGEST_TYPE_MD2, 16, hash, sizeof (hash), sig, &size), ==, R_CRYPTO_NOT_AVAILABLE);
  r_crypto_key_unref (key);
  r_prng_unref (prng);
}
RTEST_END;

RTEST (rrsa, oaep_reports_backend_refusal, RTEST_FAST)
{
  const RMsgDigestType md = R_MSG_DIGEST_TYPE_SHA1, md2 = R_MSG_DIGEST_TYPE_MD2;
  ruint8 ct[128] = { 1 }, out[128];
  RCryptoKey * key;
  RPrng * prng;
  rsize size = sizeof (out);

  r_assert_cmpptr ((prng = r_prng_new_crypto ()), !=, NULL);
  r_assert_cmpptr ((key = r_test_rsa_1024_key_new ()), !=, NULL);
  r_assert_cmpint (r_rsa_oaep_encrypt_full (key, prng, md2, md, NULL, 0,
        ct, 1, out, &size), ==, R_CRYPTO_NOT_AVAILABLE);
  r_assert_cmpint (r_rsa_oaep_decrypt_full (key, md, md2, NULL, 0,
        ct, sizeof (ct), out, &size), ==, R_CRYPTO_NOT_AVAILABLE);
  r_crypto_key_unref (key);
  r_prng_unref (prng);
}
RTEST_END;
#endif
