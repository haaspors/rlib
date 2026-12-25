#include <rlib/rcrypto.h>

RTEST (rcipher, new_args, RTEST_FAST)
{
  r_assert_cmpptr (r_crypto_cipher_new (NULL, NULL), ==, NULL);
  r_assert_cmpptr (r_crypto_cipher_new (NULL, NULL), ==, NULL);
}
RTEST_END;

RTEST (rcipher, find_by_type, RTEST_FAST)
{
  r_assert_cmpptr (r_crypto_cipher_find_by_type (R_CRYPTO_CIPHER_ALGO_NULL, R_CRYPTO_CIPHER_MODE_ECB, 128), ==, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_type (R_CRYPTO_CIPHER_ALGO_NULL, R_CRYPTO_CIPHER_MODE_CBC, 192), ==, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_type (R_CRYPTO_CIPHER_ALGO_NULL, R_CRYPTO_CIPHER_MODE_CTR, 256), ==, NULL);

  r_assert_cmpptr (r_crypto_cipher_find_by_type (R_CRYPTO_CIPHER_ALGO_NULL, R_CRYPTO_CIPHER_MODE_STREAM, 1), !=, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_type (R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_ECB, 128), !=, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_type (R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_ECB, 192), !=, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_type (R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_ECB, 256), !=, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_type (R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_CBC, 128), !=, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_type (R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_CBC, 192), !=, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_type (R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_CBC, 256), !=, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_type (R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_CTR, 128), !=, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_type (R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_CTR, 192), !=, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_type (R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_CTR, 256), !=, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_type (R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_CFB, 128), !=, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_type (R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_CFB, 192), !=, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_type (R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_CFB, 256), !=, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_type (R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_OFB, 128), !=, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_type (R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_OFB, 192), !=, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_type (R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_OFB, 256), !=, NULL);
}
RTEST_END;

RTEST (rcipher, find_by_str, RTEST_FAST)
{
  r_assert_cmpptr (r_crypto_cipher_find_by_str (NULL), ==, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_str (""), ==, NULL);

  r_assert_cmpptr (r_crypto_cipher_find_by_str ("NULL"), !=, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_str ("AES-128-ECB"), !=, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_str ("AES-192-ECB"), !=, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_str ("AES-256-ECB"), !=, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_str ("AES-128-CBC"), !=, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_str ("AES-192-CBC"), !=, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_str ("AES-256-CBC"), !=, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_str ("AES-128-CTR"), !=, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_str ("AES-192-CTR"), !=, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_str ("AES-256-CTR"), !=, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_str ("AES-128-CFB"), !=, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_str ("AES-192-CFB"), !=, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_str ("AES-256-CFB"), !=, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_str ("AES-128-OFB"), !=, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_str ("AES-192-OFB"), !=, NULL);
  r_assert_cmpptr (r_crypto_cipher_find_by_str ("AES-256-OFB"), !=, NULL);
}
RTEST_END;

RTEST (rcipher, aead_misuse_guards, RTEST_FAST)
{
  RCryptoCipher * cipher;
  const ruint8 key[128 / 8] = { 0 };
  ruint8 iv[R_AES_BLOCK_BYTES] = { 0 };
  ruint8 dst[R_AES_BLOCK_BYTES];
  ruint8 src[R_AES_BLOCK_BYTES] = { 0 };
  ruint8 tag[R_AES_BLOCK_BYTES];

  cipher = r_cipher_aes_128_cbc_new (key);
  r_assert_cmpptr (cipher, !=, NULL);

  /* Non-AEAD cipher reports is_aead = FALSE. */
  r_assert (!r_crypto_cipher_is_aead (cipher));

  /* Calling the AEAD entry points on a non-AEAD cipher returns
   * NOT_AEAD rather than silently dropping authentication. */
  r_assert_cmpint (r_crypto_cipher_encrypt_aead (cipher, dst, sizeof (dst),
        src, NULL, 0, iv, sizeof (iv), tag, sizeof (tag)),
      ==, R_CRYPTO_CIPHER_NOT_AEAD);
  r_assert_cmpint (r_crypto_cipher_decrypt_aead (cipher, dst, sizeof (dst),
        src, NULL, 0, iv, sizeof (iv), tag, sizeof (tag)),
      ==, R_CRYPTO_CIPHER_NOT_AEAD);

  /* NULL cipher hits the parameter guard first. */
  r_assert (!r_crypto_cipher_is_aead (NULL));
  r_assert_cmpint (r_crypto_cipher_encrypt_aead (NULL, dst, sizeof (dst),
        src, NULL, 0, iv, sizeof (iv), tag, sizeof (tag)),
      ==, R_CRYPTO_CIPHER_INVAL);

  r_crypto_cipher_unref (cipher);
}
RTEST_END;

static const struct {
  RCryptoCipherMode mode;
  ruint keybits;
} r_test_cipher_aeads[] = {
  { R_CRYPTO_CIPHER_MODE_GCM, 128 }, { R_CRYPTO_CIPHER_MODE_GCM, 192 }, { R_CRYPTO_CIPHER_MODE_GCM, 256 },
  { R_CRYPTO_CIPHER_MODE_CCM, 128 }, { R_CRYPTO_CIPHER_MODE_CCM, 192 }, { R_CRYPTO_CIPHER_MODE_CCM, 256 },
  { R_CRYPTO_CIPHER_MODE_POLY1305, 256 },
};

/* Whatever is altered, the message is refused and nothing of it is left in the output. */
RTEST_LOOP (rcipher, aead_rejects_alterations, RTEST_FAST, 0, R_N_ELEMENTS (r_test_cipher_aeads))
{
  static const rsize sizes[] = { 1, 16, 65, 200 };
  static const ruint8 zero[200] = { 0 };
  ruint8 key[32], iv[12], aad[20], tag[16], in[200], ct[200], out[200];
  /* The first and the last octet of each */
  struct { ruint8 * data; rsize size; } parts[] = {
    { ct, 0 }, { tag, sizeof (tag) }, { aad, sizeof (aad) }, { iv, sizeof (iv) },
  };
  RCryptoCipher * cipher;
  rsize i, j, k, pos;

  r_memset (key, 0x42, sizeof (key));
  r_memset (iv, 0x24, sizeof (iv));
  r_memset (aad, 0x11, sizeof (aad));
  r_memset (in, 0x5a, sizeof (in));
  cipher = r_test_cipher_aeads[__i].mode == R_CRYPTO_CIPHER_MODE_POLY1305 ? r_cipher_chacha20_poly1305_new (key) :
    r_cipher_aes_new (r_test_cipher_aeads[__i].mode, r_test_cipher_aeads[__i].keybits, key);
  r_assert_cmpptr (cipher, !=, NULL);

  for (i = 0; i < R_N_ELEMENTS (sizes); i++) {
    r_assert_cmpint (r_crypto_cipher_encrypt_aead (cipher, ct, sizes[i], in, aad, sizeof (aad),
          iv, sizeof (iv), tag, sizeof (tag)), ==, R_CRYPTO_CIPHER_OK);
    parts[0].size = sizes[i];
    for (j = 0; j < R_N_ELEMENTS (parts); j++) {
      for (k = 0; k < 2; k++) {
        pos = k * (parts[j].size - 1);
        parts[j].data[pos] ^= 0x80;
        r_memset (out, 0xaa, sizeof (out));
        r_assert_cmpint (r_crypto_cipher_decrypt_aead (cipher, out, sizes[i], ct, aad, sizeof (aad),
              iv, sizeof (iv), tag, sizeof (tag)), ==, R_CRYPTO_CIPHER_AUTH_FAILED);
        r_assert_cmpmem (out, ==, zero, sizes[i]);
        /* In place */
        r_memcpy (out, ct, sizes[i]);
        r_assert_cmpint (r_crypto_cipher_decrypt_aead (cipher, out, sizes[i], out, aad, sizeof (aad),
              iv, sizeof (iv), tag, sizeof (tag)), ==, R_CRYPTO_CIPHER_AUTH_FAILED);
        r_assert_cmpmem (out, ==, zero, sizes[i]);
        parts[j].data[pos] ^= 0x80;
      }
    }
    r_assert_cmpint (r_crypto_cipher_decrypt_aead (cipher, out, sizes[i], ct, aad, sizeof (aad),
          iv, sizeof (iv), tag, sizeof (tag)), ==, R_CRYPTO_CIPHER_OK);
    r_assert_cmpmem (out, ==, in, sizes[i]);
  }
  r_crypto_cipher_unref (cipher);
}
RTEST_END;

RTEST (rcipher, null, RTEST_FAST)
{
  RCryptoCipher * cipher;
  ruint8 in[32];
  ruint8 out[32];

  r_memset (in, 42, sizeof (out));
  r_memclear (out, sizeof (out));
  r_assert_cmpptr ((cipher = r_crypto_cipher_null_new ()), !=, NULL);

  r_assert_cmpmem (in, !=, out, sizeof (in));

  r_assert_cmpint (r_crypto_cipher_encrypt (cipher, out, sizeof (out), in, NULL, 0), ==, R_CRYPTO_CIPHER_OK);
  r_assert_cmpmem (in, ==, out, sizeof (in));

  r_memclear (out, sizeof (out));
  r_assert_cmpmem (in, !=, out, sizeof (in));

  r_assert_cmpint (r_crypto_cipher_decrypt (cipher, out, sizeof (out), in, NULL, 0), ==, R_CRYPTO_CIPHER_OK);
  r_assert_cmpmem (in, ==, out, sizeof (in));

  r_crypto_cipher_unref (cipher);
}
RTEST_END;

/* Find more AES tests in the AES testsuite */
RTEST (rcipher, aes_ecb_simple, RTEST_FAST)
{
  RCryptoCipher * cipher;
  const ruint8 key[128 / 8] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
  const ruint8 plaintxt[R_AES_BLOCK_BYTES] = {
    0xf3, 0x44, 0x81, 0xec, 0x3c, 0xc6, 0x27, 0xba, 0xcd, 0x5d, 0xc3, 0xfb, 0x08, 0xf2, 0x73, 0xe6
  };
  const ruint8 ciphertxt[R_AES_BLOCK_BYTES] = {
    0x03, 0x36, 0x76, 0x3e, 0x96, 0x6d, 0x92, 0x59, 0x5a, 0x56, 0x7c, 0xc9, 0xce, 0x53, 0x7f, 0x5e
  };

  ruint8 iv[R_AES_BLOCK_BYTES];
  ruint8 out[R_AES_BLOCK_BYTES];

  r_memclear (iv, sizeof (iv));
  r_memclear (out, sizeof (out));
  r_assert_cmpptr ((cipher = r_cipher_aes_128_ecb_new (key)), !=, NULL);

  r_assert_cmpint (r_crypto_cipher_encrypt (cipher, out, sizeof (out),
        plaintxt, iv, sizeof (iv)), ==, R_CRYPTO_CIPHER_OK);
  r_assert_cmpmem (ciphertxt, ==, out, sizeof (out));

  r_assert_cmpint (r_crypto_cipher_decrypt (cipher, out, sizeof (out),
        ciphertxt, iv, sizeof (iv)), ==, R_CRYPTO_CIPHER_OK);
  r_assert_cmpmem (plaintxt, ==, out, sizeof (out));

  r_crypto_cipher_unref (cipher);
}
RTEST_END;

RTEST (rcipher, aes_cbc_simple, RTEST_FAST)
{
  RCryptoCipher * cipher;
  const ruint8 key[128 / 8] = {
    0x1f, 0x8e, 0x49, 0x73, 0x95, 0x3f, 0x3f, 0xb0, 0xbd, 0x6b, 0x16, 0x66, 0x2e, 0x9a, 0x3c, 0x17
  };
  const ruint8 ivstart[R_AES_BLOCK_BYTES] = {
    0x2f, 0xe2, 0xb3, 0x33, 0xce, 0xda, 0x8f, 0x98, 0xf4, 0xa9, 0x9b, 0x40, 0xd2, 0xcd, 0x34, 0xa8
  };
  const ruint8 plaintxt[R_AES_BLOCK_BYTES] = {
    0x45, 0xcf, 0x12, 0x96, 0x4f, 0xc8, 0x24, 0xab, 0x76, 0x61, 0x6a, 0xe2, 0xf4, 0xbf, 0x08, 0x22
  };
  const ruint8 ciphertxt[R_AES_BLOCK_BYTES] = {
    0x0f, 0x61, 0xc4, 0xd4, 0x4c, 0x51, 0x47, 0xc0, 0x3c, 0x19, 0x5a, 0xd7, 0xe2, 0xcc, 0x12, 0xb2
  };

  ruint8 iv[R_AES_BLOCK_BYTES];
  ruint8 out[R_AES_BLOCK_BYTES];

  r_memcpy (iv, ivstart, sizeof (iv));
  r_memclear (out, sizeof (out));
  r_assert_cmpptr ((cipher = r_cipher_aes_128_cbc_new (key)), !=, NULL);

  r_assert_cmpint (r_crypto_cipher_encrypt (cipher, out, sizeof (out),
        plaintxt, iv, sizeof (iv)), ==, R_CRYPTO_CIPHER_OK);
  r_assert_cmpmem (ciphertxt, ==, out, sizeof (out));

  r_memcpy (iv, ivstart, sizeof (iv));
  r_assert_cmpint (r_crypto_cipher_decrypt (cipher, out, sizeof (out),
        ciphertxt, iv, sizeof (iv)), ==, R_CRYPTO_CIPHER_OK);
  r_assert_cmpmem (plaintxt, ==, out, sizeof (out));

  r_crypto_cipher_unref (cipher);
}
RTEST_END;

