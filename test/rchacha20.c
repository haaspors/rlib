#include <rlib/rcrypto.h>
#include <rlib/rstr.h>

typedef struct {
  const rchar * key;
  ruint32       counter;
  const rchar * nonce;
  const rchar * keystream;
} RChaCha20BlockTestData;

/* Block-function known-answer vectors from RFC 8439 (sec 2.3.2 and
 * appendix A.1). */
static const RChaCha20BlockTestData block_test_data[] = {
  { /* RFC 8439 A.1 Test Vector #1 */
    "0000000000000000000000000000000000000000000000000000000000000000",
    0, "000000000000000000000000",
    "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7"
    "da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586" },
  { /* RFC 8439 A.1 Test Vector #2 */
    "0000000000000000000000000000000000000000000000000000000000000000",
    1, "000000000000000000000000",
    "9f07e7be5551387a98ba977c732d080dcb0f29a048e3656912c6533e32ee7aed"
    "29b721769ce64e43d57133b074d839d531ed1f28510afb45ace10a1f4b794d6f" },
  { /* RFC 8439 sec 2.3.2 */
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    1, "000000090000004a00000000",
    "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
    "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e" },
};

RTEST_LOOP (rchacha20, block, RTEST_FAST, 0, R_N_ELEMENTS (block_test_data))
{
  const RChaCha20BlockTestData * data = &block_test_data[__i];
  ruint8 key[R_CHACHA20_KEY_SIZE];
  ruint8 nonce[R_CHACHA20_NONCE_SIZE];
  ruint8 expected[R_CHACHA20_BLOCK_SIZE];
  ruint8 out[R_CHACHA20_BLOCK_SIZE];

  r_assert_cmpuint (r_str_hex_to_binary (data->key, key, sizeof (key)),
      ==, sizeof (key));
  r_assert_cmpuint (r_str_hex_to_binary (data->nonce, nonce, sizeof (nonce)),
      ==, sizeof (nonce));
  r_assert_cmpuint (r_str_hex_to_binary (data->keystream, expected, sizeof (expected)),
      ==, sizeof (expected));

  r_assert (r_chacha20_block (out, key, data->counter, nonce));
  r_assert_cmpmem (out, ==, expected, sizeof (expected));
}
RTEST_END;

RTEST (rchacha20, xor, RTEST_FAST)
{
  /* RFC 8439 sec 2.4.2 encryption test vector. */
  static const rchar plaintext[] =
      "Ladies and Gentlemen of the class of '99: If I could offer you "
      "only one tip for the future, sunscreen would be it.";
  static const rchar ciphertext_hex[] =
      "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
      "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
      "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
      "5af90bbf74a35be6b40b8eedf2785e42874d";
  ruint8 key[R_CHACHA20_KEY_SIZE];
  ruint8 nonce[R_CHACHA20_NONCE_SIZE];
  ruint8 expected[114];
  ruint8 out[114];
  rsize size = r_strlen (plaintext);

  r_assert_cmpuint (size, ==, sizeof (expected));
  r_assert_cmpuint (r_str_hex_to_binary (
      "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
      key, sizeof (key)), ==, sizeof (key));
  r_assert_cmpuint (r_str_hex_to_binary (
      "000000000000004a00000000", nonce, sizeof (nonce)), ==, sizeof (nonce));
  r_assert_cmpuint (r_str_hex_to_binary (ciphertext_hex, expected,
      sizeof (expected)), ==, sizeof (expected));

  /* Encrypt: keystream XOR plaintext == ciphertext. */
  r_assert (r_chacha20_xor (out, (const ruint8 *) plaintext, size, key, 1, nonce));
  r_assert_cmpmem (out, ==, expected, size);

  /* Decrypt is the same operation, recovering the plaintext. */
  r_assert (r_chacha20_xor (out, out, size, key, 1, nonce));
  r_assert_cmpmem (out, ==, plaintext, size);
}
RTEST_END;

RTEST (rchacha20, cipher, RTEST_FAST)
{
  /* RFC 8439 sec 2.4.2 again, through the crypto backend: counter 1,
   * little-endian, then the nonce. */
  static const rchar plaintext[] =
      "Ladies and Gentlemen of the class of '99: If I could offer you "
      "only one tip for the future, sunscreen would be it.";
  ruint8 key[R_CHACHA20_KEY_SIZE];
  ruint8 iv[R_CHACHA20_CIPHER_IV_SIZE];
  ruint8 expected[114];
  ruint8 out[114];
  RCryptoCipher * cipher;
  rsize size = r_strlen (plaintext);

  r_assert_cmpuint (r_str_hex_to_binary (
      "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
      key, sizeof (key)), ==, sizeof (key));
  r_assert_cmpuint (r_str_hex_to_binary (
      "01000000000000000000004a00000000", iv, sizeof (iv)), ==, sizeof (iv));
  r_assert_cmpuint (r_str_hex_to_binary (
      "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
      "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
      "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
      "5af90bbf74a35be6b40b8eedf2785e42874d", expected, sizeof (expected)),
      ==, sizeof (expected));

  r_assert_cmpptr (r_crypto_cipher_find_by_str ("CHACHA20"), !=, NULL);
  r_assert_cmpptr ((cipher = r_cipher_chacha20_new (key)), !=, NULL);
  r_assert (!r_crypto_cipher_is_aead (cipher));
  r_assert_cmpint (r_crypto_cipher_encrypt (cipher, out, size,
        plaintext, iv, sizeof (iv)), ==, R_CRYPTO_CIPHER_OK);
  r_assert_cmpmem (out, ==, expected, size);
  r_assert_cmpmem (iv, ==, "\x01\x00\x00\x00", 4);
  r_assert_cmpint (r_crypto_cipher_decrypt (cipher, out, size,
        out, iv, sizeof (iv)), ==, R_CRYPTO_CIPHER_OK);
  r_assert_cmpmem (out, ==, plaintext, size);

  r_assert_cmpint (r_crypto_cipher_encrypt (cipher, out, size,
        plaintext, iv, 12), ==, R_CRYPTO_CIPHER_INVAL);
  r_assert_cmpint (r_crypto_cipher_encrypt (cipher, out, size,
        plaintext, NULL, sizeof (iv)), ==, R_CRYPTO_CIPHER_INVAL);
  r_assert_cmpint (r_crypto_cipher_encrypt (cipher, out, 0,
        NULL, iv, sizeof (iv)), ==, R_CRYPTO_CIPHER_OK);
  r_crypto_cipher_unref (cipher);
}
RTEST_END;

RTEST (rchacha20, cipher_counter_limit, RTEST_FAST)
{
  /* The last block, counter 2^32 - 1, is usable; one byte more is not. */
  static const ruint8 nonce[R_CHACHA20_NONCE_SIZE] = { 1, 2, 3 };
  ruint8 key[R_CHACHA20_KEY_SIZE] = { 7 };
  ruint8 iv[R_CHACHA20_CIPHER_IV_SIZE] = { 0xff, 0xff, 0xff, 0xff };
  ruint8 zero[R_CHACHA20_BLOCK_SIZE + 1] = { 0 };
  ruint8 out[R_CHACHA20_BLOCK_SIZE + 1], block[R_CHACHA20_BLOCK_SIZE];
  RCryptoCipher * cipher;

  r_memcpy (iv + 4, nonce, sizeof (nonce));
  r_assert (r_chacha20_block (block, key, RUINT32_MAX, nonce));

  r_assert_cmpptr ((cipher = r_cipher_chacha20_new (key)), !=, NULL);
  r_assert_cmpint (r_crypto_cipher_encrypt (cipher, out, R_CHACHA20_BLOCK_SIZE,
        zero, iv, sizeof (iv)), ==, R_CRYPTO_CIPHER_OK);
  r_assert_cmpmem (out, ==, block, R_CHACHA20_BLOCK_SIZE);
  r_assert_cmpint (r_crypto_cipher_encrypt (cipher, out, R_CHACHA20_BLOCK_SIZE + 1,
        zero, iv, sizeof (iv)), ==, R_CRYPTO_CIPHER_INVAL);
  r_crypto_cipher_unref (cipher);
}
RTEST_END;

RTEST (rchacha20, xor_counter_wraps, RTEST_FAST)
{
  static const ruint8 nonce[R_CHACHA20_NONCE_SIZE] = { 1, 2, 3 };
  static const ruint8 key[R_CHACHA20_KEY_SIZE] = { 7 };
  ruint8 zero[2 * R_CHACHA20_BLOCK_SIZE + 1] = { 0 };
  ruint8 out[sizeof (zero)], expected[3 * R_CHACHA20_BLOCK_SIZE];

  r_assert (r_chacha20_block (expected, key, RUINT32_MAX, nonce));
  r_assert (r_chacha20_block (expected + R_CHACHA20_BLOCK_SIZE, key, 0, nonce));
  r_assert (r_chacha20_block (expected + 2 * R_CHACHA20_BLOCK_SIZE, key, 1, nonce));
  r_assert (r_chacha20_xor (out, zero, sizeof (zero), key, RUINT32_MAX, nonce));
  r_assert_cmpmem (out, ==, expected, sizeof (out));
}
RTEST_END;

RTEST (rchacha20, reused_cipher_matches_fresh, RTEST_FAST)
{
  static const rsize sizes[] = { 64, 0, 5, 130, 1, 200 };
  ruint8 key[R_CHACHA20_KEY_SIZE], in[200], a[200], b[200];
  ruint8 iva[R_CHACHA20_CIPHER_IV_SIZE], ivb[R_CHACHA20_CIPHER_IV_SIZE];
  RCryptoCipher * c, * fresh;
  rsize i;

  r_memset (key, 0x42, sizeof (key));
  for (i = 0; i < sizeof (in); i++)
    in[i] = (ruint8) (i * 7 + 1);

  r_assert_cmpptr ((c = r_cipher_chacha20_new (key)), !=, NULL);
  for (i = 0; i < R_N_ELEMENTS (sizes); i++) {
    r_assert_cmpptr ((fresh = r_cipher_chacha20_new (key)), !=, NULL);
    r_memset (iva, (int) i, sizeof (iva));
    r_memset (ivb, (int) i, sizeof (ivb));
    r_memcpy (a, in, sizeof (a));
    r_assert_cmpint (r_crypto_cipher_encrypt (c, a, sizes[i], a, iva, sizeof (iva)), ==, R_CRYPTO_CIPHER_OK);
    r_assert_cmpint (r_crypto_cipher_encrypt (fresh, b, sizes[i], in, ivb, sizeof (ivb)), ==, R_CRYPTO_CIPHER_OK);
    r_assert_cmpmem (a, ==, b, sizes[i]);
    r_assert_cmpmem (a + sizes[i], ==, in + sizes[i], sizeof (a) - sizes[i]);
    r_crypto_cipher_unref (fresh);
  }
  r_crypto_cipher_unref (c);
}
RTEST_END;
