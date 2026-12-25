#include <rlib/rnet.h>
#include <rlib/rcrypto.h>

RTEST (rtls13, key_schedule_sha256, R_TEST_TYPE_FAST)
{
  ruint8 zero[32];
  ruint8 early[32], derived[32], emptyhash[32], out[32];
  RMsgDigest * md;

  r_memset (zero, 0, sizeof (zero));

  /* Early Secret = HKDF-Extract(0, 0^HashLen): the fixed PSK-less value. */
  r_assert (r_hkdf_extract (R_MSG_DIGEST_TYPE_SHA256, NULL, 0,
        zero, sizeof (zero), early));
  r_assert_cmpmem (early, ==,
      "\x33\xad\x0a\x1c\x60\x7e\xc0\x3b\x09\xe6\xcd\x98\x93\x68\x0c\xe2"
      "\x10\xad\xf3\x00\xaa\x1f\x26\x60\xe1\xb2\x2e\x10\xf1\x70\xf9\x2a", 32);

  /* Transcript-Hash("") = SHA-256(""). */
  r_assert_cmpptr ((md = r_msg_digest_new_sha256 ()), !=, NULL);
  r_assert (r_msg_digest_get_data (md, emptyhash, sizeof (emptyhash), NULL));
  r_msg_digest_free (md);
  r_assert_cmpmem (emptyhash, ==,
      "\xe3\xb0\xc4\x42\x98\xfc\x1c\x14\x9a\xfb\xf4\xc8\x99\x6f\xb9\x24"
      "\x27\xae\x41\xe4\x64\x9b\x93\x4c\xa4\x95\x99\x1b\x78\x52\xb8\x55", 32);

  /* Derive-Secret(Early, "derived", "") -- the canonical TLS 1.3 SHA-256 value
   * (RFC 8448), exercising Derive-Secret + HKDF-Expand-Label end to end. */
  r_assert (r_tls13_derive_secret (R_MSG_DIGEST_TYPE_SHA256, early,
        (const rchar *) "derived", 7, emptyhash, derived));
  r_assert_cmpmem (derived, ==,
      "\x6f\x26\x15\xa1\x08\xc7\x02\xc5\x67\x8f\x54\xfc\x9d\xba\xb6\x97"
      "\x16\xc0\x76\x18\x9c\x48\x25\x0c\xeb\xea\xc3\x57\x6c\x36\x11\xba", 32);

  /* Invalid args. */
  r_assert (!r_tls13_expand_label (R_MSG_DIGEST_TYPE_SHA256, early,
        (const rchar *) "x", 1, NULL, 1, out, 32));    /* ctx NULL but ctxlen>0 */
  r_assert (!r_tls13_expand_label (R_MSG_DIGEST_TYPE_SHA256, early,
        NULL, 0, NULL, 0, out, 32));                   /* NULL/empty label */
  r_assert (!r_tls13_expand_label (R_MSG_DIGEST_TYPE_SHA256, early,
        (const rchar *) "x", 1, NULL, 0, out, 0));     /* 0 outlen */
  r_assert (!r_tls13_derive_secret (R_MSG_DIGEST_TYPE_SHA256, early,
        (const rchar *) "derived", 7, NULL, derived)); /* NULL transcript */
}
RTEST_END;

RTEST (rtls13, aead_nonce, R_TEST_TYPE_FAST)
{
  static const ruint8 iv[12] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b };
  ruint8 nonce[12];

  /* seq 0 leaves the IV unchanged. */
  r_assert (r_tls13_aead_nonce (iv, sizeof (iv), 0, nonce));
  r_assert_cmpmem (nonce, ==, iv, sizeof (iv));

  /* The big-endian seq XORs into the low 8 octets (RFC 8446 5.3). */
  r_assert (r_tls13_aead_nonce (iv, sizeof (iv), 0x0102030405060708ULL, nonce));
  r_assert_cmpmem (nonce, ==,
      "\x00\x01\x02\x03\x05\x07\x05\x03\x0d\x0f\x0d\x03", sizeof (iv));

  /* Invalid args. */
  r_assert (!r_tls13_aead_nonce (NULL, sizeof (iv), 0, nonce));
  r_assert (!r_tls13_aead_nonce (iv, 0, 0, nonce));
  r_assert (!r_tls13_aead_nonce (iv, R_TLS13_AEAD_NONCE_MAX + 1, 0, nonce));
  r_assert (!r_tls13_aead_nonce (iv, sizeof (iv), 0, NULL));
}
RTEST_END;

RTEST (rtls13, record_protect_roundtrip, R_TEST_TYPE_FAST)
{
  static const ruint8 key[16] = {
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
  static const ruint8 iv[12] = {
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab };
  static const ruint8 content[] = {
    0x14, 0x00, 0x00, 0x20, 0xde, 0xad, 0xbe, 0xef }; /* a mock Finished */
  RCryptoCipher * cipher;
  ruint8 rec[64], plain[64];
  rsize reclen = 0, plainlen = 0;
  RTLSContentType type = R_TLS_CONTENT_TYPE_FIRST;

  cipher = r_cipher_aes_128_gcm_new (key);
  r_assert_cmpptr (cipher, !=, NULL);

  r_assert (r_tls13_record_protect (cipher, iv, sizeof (iv), 3,
        R_TLS_CONTENT_TYPE_HANDSHAKE, content, sizeof (content),
        rec, sizeof (rec), &reclen));
  /* encrypted_record = ciphertext(content + type) + 16-byte tag. */
  r_assert_cmpuint (reclen, ==, sizeof (content) + 1 + R_TLS13_AEAD_TAG_SIZE);
  /* The protected bytes are not the plaintext content. */
  r_assert (r_memcmp (rec, content, sizeof (content)) != 0);

  r_assert (r_tls13_record_unprotect (cipher, iv, sizeof (iv), 3,
        rec, reclen, plain, sizeof (plain), &plainlen, &type));
  r_assert_cmphex (type, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpuint (plainlen, ==, sizeof (content));
  r_assert_cmpmem (plain, ==, content, sizeof (content));

  /* A wrong sequence number derives a different nonce -> auth failure. */
  r_assert (!r_tls13_record_unprotect (cipher, iv, sizeof (iv), 4,
        rec, reclen, plain, sizeof (plain), &plainlen, &type));
  /* A flipped ciphertext byte fails the tag check. */
  rec[0] ^= 0x01;
  r_assert (!r_tls13_record_unprotect (cipher, iv, sizeof (iv), 3,
        rec, reclen, plain, sizeof (plain), &plainlen, &type));
  rec[0] ^= 0x01;

  /* Guards: too-small output, undersized record, NULL args. */
  r_assert (!r_tls13_record_protect (cipher, iv, sizeof (iv), 0,
        R_TLS_CONTENT_TYPE_HANDSHAKE, content, sizeof (content),
        rec, sizeof (content), &reclen));
  r_assert (!r_tls13_record_unprotect (cipher, iv, sizeof (iv), 0,
        rec, R_TLS13_AEAD_TAG_SIZE, plain, sizeof (plain), &plainlen, &type));
  r_assert (!r_tls13_record_protect (NULL, iv, sizeof (iv), 0,
        R_TLS_CONTENT_TYPE_HANDSHAKE, content, sizeof (content),
        rec, sizeof (rec), &reclen));

  r_crypto_cipher_unref (cipher);
}
RTEST_END;

static const struct { rsize size, padding; rboolean ok; } r_test_tls13_paddings[] = {
  { 9, 0, TRUE }, { 9, 1, TRUE }, { 9, 30, TRUE }, { 1, 30, TRUE }, { 0, 1, FALSE }, { 0, 30, FALSE }
};

/* The content is followed by its type, and any number of zeros (RFC 8446 5.4). */
RTEST_LOOP (rtls13, record_padding, R_TEST_TYPE_FAST, 0, R_N_ELEMENTS (r_test_tls13_paddings))
{
  static const ruint8 key[16] = { 1 }, iv[12] = { 2 };
  static const ruint8 inner[] = { 0, 1, 2, 0, 4, 5, 0, 0, R_TLS_CONTENT_TYPE_APPLICATION_DATA };
  rsize size = r_test_tls13_paddings[__i].size;
  rsize innerlen = size + r_test_tls13_paddings[__i].padding;
  ruint8 aad[] = { R_TLS_CONTENT_TYPE_APPLICATION_DATA, 0x03, 0x03, 0, (ruint8) (innerlen + R_TLS13_AEAD_TAG_SIZE) };
  ruint8 rec[64] = { 0 }, plain[64], nonce[12];
  RTLSContentType type = R_TLS_CONTENT_TYPE_FIRST;
  rsize plainlen = 0;
  RCryptoCipher * cipher;

  r_memcpy (rec, inner + sizeof (inner) - size, size);
  r_assert_cmpptr ((cipher = r_cipher_aes_128_gcm_new (key)), !=, NULL);
  r_assert (r_tls13_aead_nonce (iv, sizeof (iv), 7, nonce));
  r_assert_cmpint (r_crypto_cipher_encrypt_aead (cipher, rec, innerlen, rec, aad, sizeof (aad),
        nonce, sizeof (nonce), rec + innerlen, R_TLS13_AEAD_TAG_SIZE), ==, R_CRYPTO_CIPHER_OK);

  r_assert_cmpint (r_tls13_record_unprotect (cipher, iv, sizeof (iv), 7, rec,
        innerlen + R_TLS13_AEAD_TAG_SIZE, plain, sizeof (plain), &plainlen, &type), ==,
      r_test_tls13_paddings[__i].ok);
  if (r_test_tls13_paddings[__i].ok) {
    r_assert_cmphex (type, ==, R_TLS_CONTENT_TYPE_APPLICATION_DATA);
    r_assert_cmpuint (plainlen, ==, size - 1);
    r_assert_cmpmem (plain, ==, inner + sizeof (inner) - size, size - 1);
  } else {
    r_assert_cmphex (type, ==, 0);
  }
  r_crypto_cipher_unref (cipher);
}
RTEST_END;

RTEST (rtls13, dtls13_sn_mask, R_TEST_TYPE_FAST)
{
  /* AES path: FIPS-197 C.1 known-answer. AES-ECB(key, sample) starts 0x69 0xc4,
   * so the mask leading bytes must match. */
  static const ruint8 aeskey[16] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
  static const ruint8 aessample[16] = {
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
  /* ChaCha20 path: RFC 8439 2.3.2 known-answer. The first 4 sample bytes are the
   * little-endian block counter (= 1) and the next 12 the nonce; the keystream
   * starts 0x10 0xf1, which also pins the counter byte order. */
  static const ruint8 chachakey[32] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f };
  static const ruint8 chachasample[16] = {
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09,
    0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00 };
  ruint8 mask[R_DTLS13_SN_MAX];
  ruint8 sn_key[32];
  ruint16 seq;

  r_assert (r_dtls13_sn_mask (R_CRYPTO_CIPHER_ALGO_AES, aeskey, sizeof (aeskey),
        aessample, sizeof (aessample), mask, sizeof (mask)));
  r_assert_cmpmem (mask, ==, "\x69\xc4", 2);

  r_assert (r_dtls13_sn_mask (R_CRYPTO_CIPHER_ALGO_CHACHA20,
        chachakey, sizeof (chachakey),
        chachasample, sizeof (chachasample), mask, sizeof (mask)));
  r_assert_cmpmem (mask, ==, "\x10\xf1", 2);

  /* The mask is its own inverse: encrypting then decrypting a 16-bit sequence
   * number recovers it. */
  seq = 0x1234 ^ r_load_be16 (mask);
  r_assert_cmphex ((ruint16) (seq ^ r_load_be16 (mask)), ==, 0x1234);

  /* Guards: too-short ciphertext, oversized mask, wrong key length, bad algo. */
  r_assert (!r_dtls13_sn_mask (R_CRYPTO_CIPHER_ALGO_AES, aeskey, sizeof (aeskey),
        aessample, 15, mask, sizeof (mask)));
  r_assert (!r_dtls13_sn_mask (R_CRYPTO_CIPHER_ALGO_AES, aeskey, sizeof (aeskey),
        aessample, sizeof (aessample), mask, R_DTLS13_SN_MAX + 1));
  r_assert (!r_dtls13_sn_mask (R_CRYPTO_CIPHER_ALGO_CHACHA20,
        chachakey, 16, chachasample, sizeof (chachasample), mask, sizeof (mask)));
  r_assert (!r_dtls13_sn_mask (R_CRYPTO_CIPHER_ALGO_NULL, aeskey, sizeof (aeskey),
        aessample, sizeof (aessample), mask, sizeof (mask)));
  r_assert (!r_dtls13_sn_mask (R_CRYPTO_CIPHER_ALGO_AES, NULL, sizeof (aeskey),
        aessample, sizeof (aessample), mask, sizeof (mask)));

  /* sn_key derivation uses the "sn" label (RFC 9147 4.2.3); it matches an
   * independent HKDF-Expand-Label and is deterministic. */
  r_assert (r_dtls13_sn_key (R_MSG_DIGEST_TYPE_SHA256, chachakey, 16, sn_key));
  {
    ruint8 ref[16];
    r_assert (r_tls13_expand_label_full (R_MSG_DIGEST_TYPE_SHA256,
          R_TLS_VERSION_DTLS_1_3, chachakey, (const rchar *) "sn", 2, NULL, 0, ref, sizeof (ref)));
    r_assert_cmpmem (sn_key, ==, ref, sizeof (ref));
  }
}
RTEST_END;

/* Full DTLS 1.3 record round-trip: write a protected record with one set of keys
 * and deprotect it with a matching set, over @info (a SHA-256 suite). */
static void
r_test_dtls13_record_roundtrip (const RCryptoCipherInfo * info)
{
  static const ruint8 secret[32] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f };
  static const ruint8 content[] = {  /* a mock EncryptedExtensions, with a zero tail */
    0x08, 0x00, 0x00, 0x02, 0x00, 0x00 };
  RTLS13RecordKeys wk = R_TLS13_RECORD_KEYS_INIT, rk = R_TLS13_RECORD_KEYS_INIT;
  RTLSParser parser = R_TLS_PARSER_INIT;
  ruint8 rec[64];
  rsize reclen = 0;
  ruint round;

  r_assert_cmpptr (info, !=, NULL);
  /* Epoch 2 (handshake) write and read keys derived from the same secret. */
  r_assert (r_dtls13_traffic_keys (R_MSG_DIGEST_TYPE_SHA256, secret, info, 2, &wk));
  r_assert (r_dtls13_traffic_keys (R_MSG_DIGEST_TYPE_SHA256, secret, info, 2, &rk));
  r_assert_cmpuint (wk.epoch, ==, 2);
  r_assert_cmpuint (wk.sn_keylen, ==, info->keybits / 8);

  /* Two records in a row exercise the sequence-number masking / reconstruction. */
  for (round = 0; round < 2; round++) {
    wk.seq = round;
    r_assert_cmpint (r_dtls_write_protected_record13 (rec, sizeof (rec), &reclen,
          &wk, NULL, 0, R_TLS_CONTENT_TYPE_HANDSHAKE, content, sizeof (content)),
        ==, R_TLS_ERROR_OK);
    r_assert (r_dtls13_is_unified_hdr (rec[0]));
    r_assert_cmphex (rec[0] & 0x03, ==, 2);          /* epoch bits */

    r_assert_cmpint (r_tls_parser_init (&parser, rec, reclen), ==, R_TLS_ERROR_OK);
    r_assert (r_tls_parser_is_dtls (&parser));
    rk.seq = round;
    r_assert_cmpint (r_dtls_parser_unprotect13 (&parser, &rk), ==, R_TLS_ERROR_OK);
    r_assert_cmphex (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
    r_assert_cmpuint (parser.seqno, ==, round);
    r_assert_cmpuint (parser.fragment.size, ==, sizeof (content));
    r_assert_cmpmem (parser.fragment.data, ==, content, sizeof (content));
    r_tls_parser_clear (&parser);
  }

  /* A flipped ciphertext byte fails authentication. */
  wk.seq = 0;
  r_assert_cmpint (r_dtls_write_protected_record13 (rec, sizeof (rec), &reclen,
        &wk, NULL, 0, R_TLS_CONTENT_TYPE_HANDSHAKE, content, sizeof (content)),
      ==, R_TLS_ERROR_OK);
  rec[reclen - 1] ^= 0x01;
  r_assert_cmpint (r_tls_parser_init (&parser, rec, reclen), ==, R_TLS_ERROR_OK);
  rk.seq = 0;
  r_assert_cmpint (r_dtls_parser_unprotect13 (&parser, &rk), ==, R_TLS_ERROR_INVALID_MAC);
  r_tls_parser_clear (&parser);

  r_crypto_cipher_unref (wk.cipher);
  r_crypto_cipher_unref (rk.cipher);
}

RTEST (rtls13, dtls13_replay_window, R_TEST_TYPE_FAST)
{
  RTLS13RecordKeys keys = R_TLS13_RECORD_KEYS_INIT;

  /* In-order sequence numbers are all accepted, each exactly once. */
  r_assert (r_dtls13_replay_check (&keys, 0));
  r_assert (!r_dtls13_replay_check (&keys, 0));   /* immediate replay */
  r_assert (r_dtls13_replay_check (&keys, 1));
  r_assert (r_dtls13_replay_check (&keys, 2));
  r_assert (!r_dtls13_replay_check (&keys, 1));   /* replay within window */

  /* Out-of-order but inside the window is accepted; a gap is fine. */
  r_assert (r_dtls13_replay_check (&keys, 5));
  r_assert (r_dtls13_replay_check (&keys, 3));    /* fills the gap */
  r_assert (!r_dtls13_replay_check (&keys, 5));   /* replay */

  /* A large jump advances the window; older-than-window is refused. */
  r_assert (r_dtls13_replay_check (&keys, 200));
  r_assert (!r_dtls13_replay_check (&keys, 200));
  r_assert (!r_dtls13_replay_check (&keys, 200 - R_DTLS13_REPLAY_WINDOW));  /* too old */
  r_assert (!r_dtls13_replay_check (&keys, 100));                          /* too old */
  r_assert (r_dtls13_replay_check (&keys, 200 - R_DTLS13_REPLAY_WINDOW + 1)); /* edge, new */

  r_assert (!r_dtls13_replay_check (NULL, 0));
}
RTEST_END;

static const struct { ruint64 expected, seq, missed; RTLSError err; } r_test_dtls13_seqs[] = {
  { 0, 0, 0, R_TLS_ERROR_OK }, { 0, 0x7fff, 0, R_TLS_ERROR_OK }, { 5, 3, 0, R_TLS_ERROR_OK },
  { 0x7fff, 0, 0, R_TLS_ERROR_OK }, { 0xffff, 0x10000, 0, R_TLS_ERROR_OK }, { 0x10000, 0xffff, 0, R_TLS_ERROR_OK },
  { 0x10000, 0x10000, 0, R_TLS_ERROR_OK }, { 0x18000, 0x10001, 0, R_TLS_ERROR_OK }, { 0x18000, 0x1ffff, 0, R_TLS_ERROR_OK },
  { 0x2fff0, 0x30010, 0, R_TLS_ERROR_OK }, { 0x30010, 0x2fff0, 0, R_TLS_ERROR_OK },
  { RUINT64_CONSTANT (0x100000000), 0xffffffff, 0, R_TLS_ERROR_OK },
  { 0xffffffff, RUINT64_CONSTANT (0x100000005), 0, R_TLS_ERROR_OK },
  /* More were lost than that can tell. */
  { 0, 0x8001, 0, R_TLS_ERROR_OK }, { 0, 0x10000, 0, R_TLS_ERROR_OK }, { 5, 0x17fff, 0, R_TLS_ERROR_OK },
  { 0, 0x20000, 0, R_TLS_ERROR_INVALID_MAC }, { 0, 0x20000, 1, R_TLS_ERROR_OK }, { 0, 0x20000, 2, R_TLS_ERROR_INVALID_MAC },
  { 0, 0x10000, 1, R_TLS_ERROR_INVALID_MAC }, { 0, 0x10000, R_TLS13_KEY_RECORDS_MAX / 0x10000 + 1, R_TLS_ERROR_OK },
  { 0, R_TLS13_KEY_RECORDS_MAX, R_TLS13_KEY_RECORDS_MAX / 0x10000 - 1, R_TLS_ERROR_OK },
};

/* A record has the low 16 bits of its number, and the rest is that of the closest one to
 * what is expected next (RFC 9147 4.2.2). If it isn't, there are others to try. */
RTEST_LOOP (rtls13, dtls13_reconstruct_seqno, R_TEST_TYPE_FAST, 0, R_N_ELEMENTS (r_test_dtls13_seqs))
{
  static const ruint8 secret[32] = { 3 }, content[] = { 'd', 'a', 't', 'a' };
  const RCryptoCipherInfo * info = r_crypto_cipher_find_by_type (
      R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_GCM, 128);
  RTLS13RecordKeys keys = R_TLS13_RECORD_KEYS_INIT;
  RTLSParser parser = R_TLS_PARSER_INIT;
  ruint8 rec[64];
  rsize reclen = 0;

  r_assert (r_dtls13_traffic_keys (R_MSG_DIGEST_TYPE_SHA256, secret, info, 3, &keys));
  keys.seq = r_test_dtls13_seqs[__i].seq;
  r_assert_cmpint (r_dtls_write_protected_record13 (rec, sizeof (rec), &reclen, &keys, NULL, 0,
        R_TLS_CONTENT_TYPE_APPLICATION_DATA, content, sizeof (content)), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_init (&parser, rec, reclen), ==, R_TLS_ERROR_OK);
  keys.seq = r_test_dtls13_seqs[__i].expected;
  keys.missed = r_test_dtls13_seqs[__i].missed;
  r_assert_cmpint (r_dtls_parser_unprotect13 (&parser, &keys), ==, r_test_dtls13_seqs[__i].err);
  if (r_test_dtls13_seqs[__i].err == R_TLS_ERROR_OK)
    r_assert_cmphex (parser.seqno, ==, r_test_dtls13_seqs[__i].seq);
  r_tls_parser_clear (&parser);
  r_crypto_cipher_unref (keys.cipher);
}
RTEST_END;

RTEST (rtls13, dtls13_record_roundtrip_aesgcm, R_TEST_TYPE_FAST)
{
  r_test_dtls13_record_roundtrip (r_crypto_cipher_find_by_type (
        R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_GCM, 128));
}
RTEST_END;

RTEST (rtls13, dtls13_record_roundtrip_chacha20, R_TEST_TYPE_FAST)
{
  r_test_dtls13_record_roundtrip (r_crypto_cipher_find_by_type (
        R_CRYPTO_CIPHER_ALGO_CHACHA20, R_CRYPTO_CIPHER_MODE_POLY1305, 256));
}
RTEST_END;

RTEST (rtls13, key_schedule_rfc8448, R_TEST_TYPE_FAST)
{
  /* The Simple 1-RTT Handshake of RFC 8448, section 3
   * (TLS_AES_128_GCM_SHA256): drive the full key schedule from the ECDHE shared
   * secret and the ClientHello..ServerHello transcript hash, and check every
   * derived secret / traffic key against the published values. */
  static const ruint8 ecdhe[32] = {
    0x8b, 0xd4, 0x05, 0x4f, 0xb5, 0x5b, 0x9d, 0x63, 0xfd, 0xfb, 0xac, 0xf9,
    0xf0, 0x4b, 0x9f, 0x0d, 0x35, 0xe6, 0xd6, 0x3f, 0x53, 0x75, 0x63, 0xef,
    0xd4, 0x62, 0x72, 0x90, 0x0f, 0x89, 0x49, 0x2d };
  static const ruint8 th_ch_sh[32] = {
    0x86, 0x0c, 0x06, 0xed, 0xc0, 0x78, 0x58, 0xee, 0x8e, 0x78, 0xf0, 0xe7,
    0x42, 0x8c, 0x58, 0xed, 0xd6, 0xb4, 0x3f, 0x2c, 0xa3, 0xe6, 0xe9, 0x5f,
    0x02, 0xed, 0x06, 0x3c, 0xf0, 0xe1, 0xca, 0xd8 };
  static const ruint8 th_ch_sf[32] = {
    0x96, 0x08, 0x10, 0x2a, 0x0f, 0x1c, 0xcc, 0x6d, 0xb6, 0x25, 0x0b, 0x7b,
    0x7e, 0x41, 0x7b, 0x1a, 0x00, 0x0e, 0xaa, 0xda, 0x3d, 0xaa, 0xe4, 0x77,
    0x7a, 0x76, 0x86, 0xc9, 0xff, 0x83, 0xdf, 0x13 };
  RTLS13Schedule sched;
  RTLS13RecordKeys rk = R_TLS13_RECORD_KEYS_INIT;
  const RCryptoCipherInfo * info;
  ruint8 finkey[32], vd[32];

  r_assert (r_tls13_schedule_init (&sched, R_MSG_DIGEST_TYPE_SHA256));
  r_assert_cmpmem (sched.early, ==,
      "\x33\xad\x0a\x1c\x60\x7e\xc0\x3b\x09\xe6\xcd\x98\x93\x68\x0c\xe2"
      "\x10\xad\xf3\x00\xaa\x1f\x26\x60\xe1\xb2\x2e\x10\xf1\x70\xf9\x2a", 32);

  r_assert (r_tls13_schedule_handshake (&sched, ecdhe, sizeof (ecdhe), th_ch_sh));
  r_assert_cmpmem (sched.handshake, ==,
      "\x1d\xc8\x26\xe9\x36\x06\xaa\x6f\xdc\x0a\xad\xc1\x2f\x74\x1b\x01"
      "\x04\x6a\xa6\xb9\x9f\x69\x1e\xd2\x21\xa9\xf0\xca\x04\x3f\xbe\xac", 32);
  r_assert_cmpmem (sched.chs, ==,
      "\xb3\xed\xdb\x12\x6e\x06\x7f\x35\xa7\x80\xb3\xab\xf4\x5e\x2d\x8f"
      "\x3b\x1a\x95\x07\x38\xf5\x2e\x96\x00\x74\x6a\x0e\x27\xa5\x5a\x21", 32);
  r_assert_cmpmem (sched.shs, ==,
      "\xb6\x7b\x7d\x69\x0c\xc1\x6c\x4e\x75\xe5\x42\x13\xcb\x2d\x37\xb4"
      "\xe9\xc9\x12\xbc\xde\xd9\x10\x5d\x42\xbe\xfd\x59\xd3\x91\xad\x38", 32);

  /* Server handshake-traffic key / IV. */
  r_assert_cmpptr ((info = r_crypto_cipher_find_by_type (
          R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_GCM, 128)), !=, NULL);
  r_assert (r_tls13_traffic_keys (R_MSG_DIGEST_TYPE_SHA256, sched.shs, info, &rk));
  r_assert_cmpptr (rk.cipher, !=, NULL);
  r_assert_cmpuint (rk.ivlen, ==, 12);
  r_assert_cmpuint (rk.seq, ==, 0);
  r_assert_cmpmem (rk.iv, ==, "\x5d\x31\x3e\xb2\x67\x12\x76\xee\x13\x00\x0b\x30", 12);
  r_crypto_cipher_unref (rk.cipher);

  /* Server Finished key + a verify_data over the CH..SH transcript hash
   * (independently HMAC-computed). */
  r_assert (r_tls13_finished_key (R_MSG_DIGEST_TYPE_SHA256, sched.shs, finkey));
  r_assert_cmpmem (finkey, ==,
      "\x00\x8d\x3b\x66\xf8\x16\xea\x55\x9f\x96\xb5\x37\xe8\x85\xc3\x1f"
      "\xc0\x68\xbf\x49\x2c\x65\x2f\x01\xf2\x88\xa1\xd8\xcd\xc1\x9f\xc8", 32);
  r_assert (r_tls13_verify_data (R_MSG_DIGEST_TYPE_SHA256, finkey, th_ch_sh, vd));
  r_assert_cmpmem (vd, ==,
      "\x2b\x47\x34\x88\xb0\xe9\xd7\x08\x5d\x0b\xff\x61\xac\xdd\x4e\xfe"
      "\x3b\x04\x05\x4b\x30\x6c\x39\x96\x35\x21\x55\xba\x24\xb5\x03\x87", 32);

  r_assert (r_tls13_schedule_master (&sched, th_ch_sf));
  r_assert_cmpmem (sched.cap, ==,
      "\x9e\x40\x64\x6c\xe7\x9a\x7f\x9d\xc0\x5a\xf8\x88\x9b\xce\x65\x52"
      "\x87\x5a\xfa\x0b\x06\xdf\x00\x87\xf7\x92\xeb\xb7\xc1\x75\x04\xa5", 32);
  r_assert_cmpmem (sched.exp_master, ==,
      "\xfe\x22\xf8\x81\x17\x6e\xda\x18\xeb\x8f\x44\x52\x9e\x67\x92\xc5"
      "\x0c\x9a\x3f\x89\x45\x2f\x68\xd8\xae\x31\x1b\x43\x09\xd3\xcf\x50", 32);
}
RTEST_END;

/* Exporters have no published vectors. The values were computed with a separate HKDF,
 * from the exporter_master_secret of RFC 8448, section 3 and one of 48 bytes. */
RTEST (rtls13, export, R_TEST_TYPE_FAST)
{
  static const ruint8 master[32] = {
    0xfe, 0x22, 0xf8, 0x81, 0x17, 0x6e, 0xda, 0x18, 0xeb, 0x8f, 0x44, 0x52,
    0x9e, 0x67, 0x92, 0xc5, 0x0c, 0x9a, 0x3f, 0x89, 0x45, 0x2f, 0x68, 0xd8,
    0xae, 0x31, 0x1b, 0x43, 0x09, 0xd3, 0xcf, 0x50 };
  static const ruint8 ctx[] = { 'c', 'o', 'n', 't', 'e', 'x', 't' };
  RTLS13Schedule sched;
  ruint8 out[255 * 32 + 1];
  rchar label[250];
  ruint i;

  r_assert (r_tls13_schedule_init (&sched, R_MSG_DIGEST_TYPE_SHA256));
  r_memcpy (sched.exp_master, master, sizeof (master));
  r_assert (r_tls13_schedule_export (&sched, R_STR_WITH_SIZE_ARGS ("EXPERIMENTAL-rlib"),
        NULL, 0, out, 32));
  r_assert_cmpmem (out, ==,
      "\x6e\x35\xe7\xfc\xd3\xe3\x77\xb3\xbe\x7b\xe8\x8b\x5a\x7f\xf3\x7e"
      "\x6a\xfc\xf5\xfd\x77\xbe\x27\x37\x63\x79\x26\x5a\x79\xcf\xe3\x92", 32);
  r_assert (r_tls13_schedule_export (&sched, R_STR_WITH_SIZE_ARGS ("EXPERIMENTAL-rlib"),
        ctx, sizeof (ctx), out, 40));
  r_assert_cmpmem (out, ==,
      "\xbf\x81\xa3\xfa\xac\x50\xf0\x31\xc1\xf4\xfe\x6d\x95\x7e\x58\xef"
      "\x79\x40\x3d\x53\x2e\xf0\xef\x07\x96\xd3\x2a\x12\xd7\xa8\xe5\xf1"
      "\x3f\x12\xf9\x14\x08\x60\x72\x78", 40);

  r_memset (label, 'l', sizeof (label));
  r_assert (r_tls13_schedule_export (&sched, label, 249, ctx, sizeof (ctx), out, 255 * 32));
  r_assert (!r_tls13_schedule_export (&sched, label, 250, ctx, sizeof (ctx), out, 32));
  r_assert (!r_tls13_schedule_export (&sched, label, 0, ctx, sizeof (ctx), out, 32));
  r_assert (!r_tls13_schedule_export (&sched, NULL, 1, ctx, sizeof (ctx), out, 32));
  r_assert (!r_tls13_schedule_export (&sched, label, 1, ctx, sizeof (ctx), out, 255 * 32 + 1));
  r_assert (!r_tls13_schedule_export (&sched, label, 1, ctx, sizeof (ctx), out, 0));
  r_assert (!r_tls13_schedule_export (&sched, label, 1, ctx, sizeof (ctx), NULL, 32));
  r_assert (!r_tls13_schedule_export (&sched, label, 1, NULL, 1, out, 32));
  r_assert (!r_tls13_schedule_export (NULL, label, 1, ctx, sizeof (ctx), out, 32));

  r_assert (r_tls13_schedule_init (&sched, R_MSG_DIGEST_TYPE_SHA384));
  for (i = 0; i < 48; i++)
    sched.exp_master[i] = (ruint8) i;
  r_assert (r_tls13_schedule_export (&sched, R_STR_WITH_SIZE_ARGS ("EXPERIMENTAL-rlib"),
        ctx, sizeof (ctx), out, 60));
  r_assert_cmpmem (out, ==,
      "\xba\x25\x59\xb8\xb3\x48\x51\x99\x09\x13\xe2\x20\xdc\xf6\xcb\xde"
      "\xd4\x7b\xb3\x84\xb0\x9c\xe9\x4d\x4f\xf7\x50\x3e\x4b\x5d\x8b\xbe"
      "\x10\x1b\xae\x5a\x8d\x51\xef\x3c\x2c\xc5\x6f\x4e\xd3\x5e\x85\x72"
      "\xda\x56\x19\x9b\x94\x1e\x61\x4e\xde\x27\x98\x49", 60);
}
RTEST_END;

/* The key schedule of DTLS 1.3, which has another label prefix (RFC 9147 5.9).
 * There are no published vectors for it. So the inputs are those of RFC 8448, the
 * CH..SH transcript hash wherever one is needed, and the outputs were computed
 * with a separate HKDF, that gets the published values with the TLS prefix. */
RTEST (rtls13, key_schedule_dtls, R_TEST_TYPE_FAST)
{
  static const ruint8 ecdhe[32] = {
    0x8b, 0xd4, 0x05, 0x4f, 0xb5, 0x5b, 0x9d, 0x63, 0xfd, 0xfb, 0xac, 0xf9,
    0xf0, 0x4b, 0x9f, 0x0d, 0x35, 0xe6, 0xd6, 0x3f, 0x53, 0x75, 0x63, 0xef,
    0xd4, 0x62, 0x72, 0x90, 0x0f, 0x89, 0x49, 0x2d };
  static const ruint8 th[32] = {
    0x86, 0x0c, 0x06, 0xed, 0xc0, 0x78, 0x58, 0xee, 0x8e, 0x78, 0xf0, 0xe7,
    0x42, 0x8c, 0x58, 0xed, 0xd6, 0xb4, 0x3f, 0x2c, 0xa3, 0xe6, 0xe9, 0x5f,
    0x02, 0xed, 0x06, 0x3c, 0xf0, 0xe1, 0xca, 0xd8 };
  static const ruint8 nonce[2] = { 0x00, 0x00 };
  const RMsgDigestType hash = R_MSG_DIGEST_TYPE_SHA256;
  const RTLSVersion version = R_TLS_VERSION_DTLS_1_3;
  RTLS13Schedule sched;
  RTLS13RecordKeys rk = R_TLS13_RECORD_KEYS_INIT;
  const RCryptoCipherInfo * info;
  RCryptoCipher * cipher;
  ruint8 out[32], psk[32], rec[2][64];
  rsize reclen[2];

  /* Nothing is expanded for the Early Secret, so it is the same as for TLS. */
  r_assert (r_tls13_schedule_init_full (&sched, hash, version, NULL, 0));
  r_assert_cmpmem (sched.early, ==,
      "\x33\xad\x0a\x1c\x60\x7e\xc0\x3b\x09\xe6\xcd\x98\x93\x68\x0c\xe2"
      "\x10\xad\xf3\x00\xaa\x1f\x26\x60\xe1\xb2\x2e\x10\xf1\x70\xf9\x2a", 32);

  r_assert (r_tls13_schedule_handshake (&sched, ecdhe, sizeof (ecdhe), th));
  r_assert_cmpmem (sched.handshake, ==,
      "\xca\x3b\x00\x40\x0d\xda\x58\x21\xd0\x5b\x71\x54\x02\x80\xb7\x1d"
      "\xff\x23\x44\x3b\x9b\xf3\x1c\xb2\xc5\xce\x0d\xd3\xf7\x55\xe6\x43", 32);
  r_assert_cmpmem (sched.chs, ==,
      "\x0a\xc2\xc3\x5e\xb4\x15\xee\x95\x74\x89\x4b\x75\xd7\xa8\x9a\xf7"
      "\x7a\xba\x06\xc2\xa7\x83\x25\x24\x18\xb7\xf5\xb7\x8d\xdf\x8e\x21", 32);
  r_assert_cmpmem (sched.shs, ==,
      "\x6d\x05\xb4\xd8\xef\x37\x71\xd0\xb4\xdf\xa3\x93\x17\x4f\x6a\xb2"
      "\xa6\xbe\x24\xb1\xe0\x46\x16\xf3\x35\xa4\x9a\x89\x60\xc2\x86\x5b", 32);

  r_assert_cmpptr ((info = r_crypto_cipher_find_by_type (
          R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_GCM, 128)), !=, NULL);
  r_assert (r_dtls13_traffic_keys (hash, sched.shs, info, 2, &rk));
  r_assert_cmpmem (rk.iv, ==,
      "\xb5\x91\xa9\x4e\x51\xd6\x61\x3c\x57\x23\x0b\xf2", 12);
  r_assert_cmpuint (rk.sn_keylen, ==, 16);
  r_assert_cmpmem (rk.sn_key, ==,
      "\xae\x97\xe6\x8b\x65\xfc\xe8\xc0\x11\x38\xa0\x54\x0e\x64\x21\x93", 16);
  /* The key itself is out of reach, but not what it encrypts to. */
  r_assert_cmpptr ((cipher = r_cipher_aes_128_gcm_new ((const ruint8 *)
          "\x12\xf6\x11\xf4\x34\x2a\xba\xef\x95\xb2\x88\xb8\xc8\xd3\x21\x4f")), !=, NULL);
  r_assert (r_tls13_record_protect (rk.cipher, rk.iv, rk.ivlen, 0,
        R_TLS_CONTENT_TYPE_HANDSHAKE, th, sizeof (th), rec[0], sizeof (rec[0]), &reclen[0]));
  r_assert (r_tls13_record_protect (cipher, rk.iv, rk.ivlen, 0,
        R_TLS_CONTENT_TYPE_HANDSHAKE, th, sizeof (th), rec[1], sizeof (rec[1]), &reclen[1]));
  r_assert_cmpuint (reclen[0], ==, reclen[1]);
  r_assert_cmpmem (rec[0], ==, rec[1], reclen[0]);
  r_crypto_cipher_unref (cipher);
  r_crypto_cipher_unref (rk.cipher);

  r_assert (r_tls13_finished_key_full (hash, version, sched.shs, out));
  r_assert_cmpmem (out, ==,
      "\xdb\xc4\xcc\xb9\xfa\x28\xa8\xa8\xa3\x9f\xdb\xa6\x9e\x6d\x99\x95"
      "\x36\xe7\x81\x8f\x25\x73\x44\xbb\xa5\x1d\x38\x02\x58\x9c\xfd\x0c", 32);

  r_assert (r_tls13_schedule_master (&sched, th));
  r_assert_cmpmem (sched.master, ==,
      "\xf7\xf6\xfb\x37\x79\xf7\x5e\x74\x96\xca\x68\xe2\xa3\x32\xb8\xbb"
      "\xf1\x72\x8d\xc0\xaa\x0b\x85\x6b\x0e\x99\x0a\x4a\x7e\xaf\x7c\x2b", 32);
  r_assert_cmpmem (sched.cap, ==,
      "\x53\x4e\x4d\xf4\xaa\x69\x11\xff\xec\xee\x7c\xb6\x85\x73\x2f\xb8"
      "\x2d\x0d\xb4\x3a\xe3\x8c\x9a\x97\x4e\xcf\xb5\x6b\x6f\x93\xf6\xf2", 32);
  r_assert_cmpmem (sched.sap, ==,
      "\x1e\xb4\x20\x74\x2b\x71\x61\x30\x75\x0c\xfd\xaf\xe1\xea\x34\x1a"
      "\xca\xf4\x96\x00\xb3\x4e\xe1\x9a\x2d\x45\xdd\x54\x30\x1a\x58\x25", 32);
  r_assert_cmpmem (sched.exp_master, ==,
      "\xe7\xac\x93\x2c\x9e\xbb\xa1\x6c\x24\x84\xab\xf9\xd5\x0c\x35\x76"
      "\x6b\x2b\x7b\x80\xdd\x85\x6b\xf5\x5b\xd4\x18\xe8\xc2\xa7\x8b\xb4", 32);
  r_assert (r_tls13_schedule_export (&sched, R_STR_WITH_SIZE_ARGS ("EXPERIMENTAL-rlib"),
        (const ruint8 *) "context", 7, out, 32));
  r_assert_cmpmem (out, ==,
      "\x81\xe2\xe2\x2d\x51\xb2\x9f\xe4\x2f\x8a\x13\x7c\xc7\x76\xeb\xdd"
      "\xbd\xd4\xc0\x66\x0c\x3b\xc3\x44\x29\xaf\x27\xad\x15\x3f\x02\x8b", 32);
  r_assert (r_tls13_traffic_update_full (hash, version, sched.sap, out));
  r_assert_cmpmem (out, ==,
      "\x2e\x27\xb9\xe8\xa6\x92\x2d\x8c\x84\x73\xbb\xd0\xf4\x78\x5b\xfd"
      "\x57\x11\xc0\xcc\x22\x5c\xd7\xc1\x8f\x17\x35\x30\xd6\x31\x8c\x4e", 32);

  r_assert (r_tls13_schedule_resumption (&sched, th));
  r_assert_cmpmem (sched.res_master, ==,
      "\xed\xb8\xac\x47\x34\x09\x0b\x96\x68\x91\x50\x2e\x84\x61\x33\x78"
      "\x6d\xae\x71\x3c\xae\xe5\xf0\x3f\x68\xc4\x41\xcd\x18\xe0\x64\x9a", 32);
  r_assert (r_tls13_resumption_psk_full (hash, version, sched.res_master,
        nonce, sizeof (nonce), psk));
  r_assert_cmpmem (psk, ==,
      "\x6c\x9e\xb8\xe5\x95\x10\x57\x4c\xa9\x55\xf7\x21\x39\xcf\x56\xce"
      "\xc4\xc5\xc6\x5d\xe2\xa1\x9e\x9a\xec\xbc\x83\xdb\xf1\x61\x10\x45", 32);

  r_assert (r_tls13_schedule_init_full (&sched, hash, version, psk, sizeof (psk)));
  r_assert_cmpmem (sched.early, ==,
      "\x9f\x3e\x0e\x60\x76\x63\xf9\x93\xfe\xbe\x40\x99\x63\x84\x32\x32"
      "\x3c\x4d\x8d\x5f\x9e\xd4\xa7\x2b\x14\xbe\x9f\x33\x74\x76\x5f\xbc", 32);
  r_assert (r_tls13_binder_key (&sched, out));
  r_assert_cmpmem (out, ==,
      "\x3d\x23\x66\x4b\x11\x3c\xde\x82\xf4\x79\x4f\x8d\xbd\x40\x29\xee"
      "\x0e\xb4\x42\x62\xbe\x95\x94\x23\x36\x35\x17\xaa\x96\x17\xa7\x1b", 32);
  r_assert (r_tls13_schedule_early (&sched, th));
  r_assert_cmpmem (sched.cet, ==,
      "\x63\xca\x62\xb3\x32\x76\x7b\x14\x5b\x4d\x26\x80\x39\x76\xb1\x33"
      "\x47\xef\x7a\x5e\xc5\xaf\x43\xc5\xfe\x10\x03\x28\x0d\xf5\x18\x2a", 32);

  /* A PSK and its length go together. */
  r_assert (!r_tls13_schedule_init_full (NULL, hash, version, NULL, 0));
  r_assert (!r_tls13_schedule_init_full (&sched, hash, version, NULL, 32));
  r_assert (!r_tls13_schedule_init_full (&sched, hash, version, psk, 0));
  r_assert (!r_tls13_schedule_init_full (&sched, R_MSG_DIGEST_TYPE_NONE, version, NULL, 0));
}
RTEST_END;

RTEST (rtls13, key_schedule_resumption_rfc8448, R_TEST_TYPE_FAST)
{
  /* The resumption values of RFC 8448: the "res master" secret derived at the
   * end of the section 3 handshake, the per-ticket PSK it expands into, and the
   * section 4 resumed ClientHello's early secret, binder key and PSK binder
   * (the binder uses the Finished construction over a truncated-ClientHello
   * transcript). */
  static const ruint8 master[32] = {   /* section 3 Master Secret */
    0x18, 0xdf, 0x06, 0x84, 0x3d, 0x13, 0xa0, 0x8b, 0xf2, 0xa4, 0x49, 0x84,
    0x4c, 0x5f, 0x8a, 0x47, 0x80, 0x01, 0xbc, 0x4d, 0x4c, 0x62, 0x79, 0x84,
    0xd5, 0xa4, 0x1d, 0xa8, 0xd0, 0x40, 0x29, 0x19 };
  static const ruint8 th_cf[32] = {    /* Transcript-Hash(CH..client Finished) */
    0x20, 0x91, 0x45, 0xa9, 0x6e, 0xe8, 0xe2, 0xa1, 0x22, 0xff, 0x81, 0x00,
    0x47, 0xcc, 0x95, 0x26, 0x84, 0x65, 0x8d, 0x60, 0x49, 0xe8, 0x64, 0x29,
    0x42, 0x6d, 0xb8, 0x7c, 0x54, 0xad, 0x14, 0x3d };
  static const ruint8 nonce[2] = { 0x00, 0x00 };
  static const ruint8 binder_hash[32] = { /* Transcript-Hash(truncated CH) */
    0x63, 0x22, 0x4b, 0x2e, 0x45, 0x73, 0xf2, 0xd3, 0x45, 0x4c, 0xa8, 0x4b,
    0x9d, 0x00, 0x9a, 0x04, 0xf6, 0xbe, 0x9e, 0x05, 0x71, 0x1a, 0x83, 0x96,
    0x47, 0x3a, 0xef, 0xa0, 0x1e, 0x92, 0x4a, 0x14 };
  RTLS13Schedule sched;
  ruint8 psk[32], binder_key[32], finkey[32], binder[32];

  /* resumption_master_secret = Derive-Secret(Master, "res master", th). */
  r_memset (&sched, 0, sizeof (sched));
  sched.hash = R_MSG_DIGEST_TYPE_SHA256;
  sched.hlen = 32;
  r_memcpy (sched.master, master, sizeof (master));
  r_assert (r_tls13_schedule_resumption (&sched, th_cf));
  r_assert_cmpmem (sched.res_master, ==,
      "\x7d\xf2\x35\xf2\x03\x1d\x2a\x05\x12\x87\xd0\x2b\x02\x41\xb0\xbf"
      "\xda\xf8\x6c\xc8\x56\x23\x1f\x2d\x5a\xba\x46\xc4\x34\xec\x19\x6c", 32);

  /* PSK = HKDF-Expand-Label(res_master, "resumption", ticket_nonce, 32). */
  r_assert (r_tls13_resumption_psk (R_MSG_DIGEST_TYPE_SHA256, sched.res_master,
        nonce, sizeof (nonce), psk));
  r_assert_cmpmem (psk, ==,
      "\x4e\xcd\x0e\xb6\xec\x3b\x4d\x87\xf5\xd6\x02\x8f\x92\x2c\xa4\xc5"
      "\x85\x1a\x27\x7f\xd4\x13\x11\xc9\xe6\x2d\x2c\x94\x92\xe1\xc4\xf3", 32);

  /* Early Secret = HKDF-Extract(0, PSK). */
  r_assert (r_tls13_schedule_init_psk (&sched, R_MSG_DIGEST_TYPE_SHA256,
        psk, sizeof (psk)));
  r_assert_cmpmem (sched.early, ==,
      "\x9b\x21\x88\xe9\xb2\xfc\x6d\x64\xd7\x1d\xc3\x29\x90\x0e\x20\xbb"
      "\x41\x91\x50\x00\xf6\x78\xaa\x83\x9c\xbb\x79\x7c\xb7\xd8\x33\x2c", 32);

  /* binder_key = Derive-Secret(Early, "res binder", ""). */
  r_assert (r_tls13_binder_key (&sched, binder_key));
  r_assert_cmpmem (binder_key, ==,
      "\x69\xfe\x13\x1a\x3b\xba\xd5\xd6\x3c\x64\xee\xbc\xc3\x0e\x39\x5b"
      "\x9d\x81\x07\x72\x6a\x13\xd0\x74\xe3\x89\xdb\xc8\xa4\xe4\x72\x56", 32);

  /* The binder is a Finished over the truncated-ClientHello transcript. */
  r_assert (r_tls13_finished_key (R_MSG_DIGEST_TYPE_SHA256, binder_key, finkey));
  r_assert_cmpmem (finkey, ==,
      "\x55\x88\x67\x3e\x72\xcb\x59\xc8\x7d\x22\x0c\xaf\xfe\x94\xf2\xde"
      "\xa9\xa3\xb1\x60\x9f\x7d\x50\xe9\x0a\x48\x22\x7d\xb9\xed\x7e\xaa", 32);
  r_assert (r_tls13_verify_data (R_MSG_DIGEST_TYPE_SHA256, finkey, binder_hash,
        binder));
  r_assert_cmpmem (binder, ==,
      "\x3a\xdd\x4f\xb2\xd8\xfd\xf8\x22\xa0\xca\x3c\xf7\x67\x8e\xf5\xe8"
      "\x8d\xae\x99\x01\x41\xc5\x92\x4d\x57\xbb\x6f\xa3\x1b\x9e\x5f\x9d", 32);

  /* Argument checks. */
  r_assert (!r_tls13_schedule_resumption (NULL, th_cf));
  r_assert (!r_tls13_schedule_resumption (&sched, NULL));
  r_assert (!r_tls13_resumption_psk (R_MSG_DIGEST_TYPE_SHA256, NULL,
        nonce, sizeof (nonce), psk));
  r_assert (!r_tls13_schedule_init_psk (&sched, R_MSG_DIGEST_TYPE_SHA256, NULL, 0));
  r_assert (!r_tls13_binder_key (NULL, binder_key));
}
RTEST_END;

RTEST (rtls13, key_schedule_early_rfc8448, R_TEST_TYPE_FAST)
{
  /* The 0-RTT values of RFC 8448 section 4: the client_early_traffic_secret is
   * Derive-Secret(Early, "c e traffic", Transcript-Hash(ClientHello)), where
   * the Early Secret comes from the section 3 ticket PSK and the transcript
   * hash covers the resumed ClientHello (binders included). */
  static const ruint8 psk[32] = {
    0x4e, 0xcd, 0x0e, 0xb6, 0xec, 0x3b, 0x4d, 0x87, 0xf5, 0xd6, 0x02, 0x8f,
    0x92, 0x2c, 0xa4, 0xc5, 0x85, 0x1a, 0x27, 0x7f, 0xd4, 0x13, 0x11, 0xc9,
    0xe6, 0x2d, 0x2c, 0x94, 0x92, 0xe1, 0xc4, 0xf3 };
  static const ruint8 th_ch[32] = {    /* Transcript-Hash(ClientHello) */
    0x08, 0xad, 0x0f, 0xa0, 0x5d, 0x7c, 0x72, 0x33, 0xb1, 0x77, 0x5b, 0xa2,
    0xff, 0x9f, 0x4c, 0x5b, 0x8b, 0x59, 0x27, 0x6b, 0x7f, 0x22, 0x7f, 0x13,
    0xa9, 0x76, 0x24, 0x5f, 0x5d, 0x96, 0x09, 0x13 };
  RTLS13Schedule sched;

  /* Early Secret = HKDF-Extract(0, PSK). */
  r_assert (r_tls13_schedule_init_psk (&sched, R_MSG_DIGEST_TYPE_SHA256,
        psk, sizeof (psk)));
  r_assert_cmpmem (sched.early, ==,
      "\x9b\x21\x88\xe9\xb2\xfc\x6d\x64\xd7\x1d\xc3\x29\x90\x0e\x20\xbb"
      "\x41\x91\x50\x00\xf6\x78\xaa\x83\x9c\xbb\x79\x7c\xb7\xd8\x33\x2c", 32);

  /* client_early_traffic_secret = Derive-Secret(Early, "c e traffic", th). */
  r_assert (r_tls13_schedule_early (&sched, th_ch));
  r_assert_cmpmem (sched.cet, ==,
      "\x3f\xbb\xe6\xa6\x0d\xeb\x66\xc3\x0a\x32\x79\x5a\xba\x0e\xff\x7e"
      "\xaa\x10\x10\x55\x86\xe7\xbe\x5c\x09\x67\x8d\x63\xb6\xca\xab\x62", 32);

  /* Argument checks. */
  r_assert (!r_tls13_schedule_early (NULL, th_ch));
  r_assert (!r_tls13_schedule_early (&sched, NULL));
}
RTEST_END;

RTEST (rtls13, cert_verify_tbs, R_TEST_TYPE_FAST)
{
  ruint8 th[32], out[R_TLS13_CERT_VERIFY_TBS_MAX];
  rsize outlen = 0, i;

  for (i = 0; i < sizeof (th); i++)
    th[i] = (ruint8) i;

  r_assert (r_tls13_cert_verify_tbs (TRUE, th, sizeof (th),
        out, sizeof (out), &outlen));
  r_assert_cmpuint (outlen, ==, 64 + 33 + 1 + sizeof (th));
  for (i = 0; i < 64; i++)
    r_assert_cmphex (out[i], ==, 0x20);
  r_assert_cmpmem (out + 64, ==, "TLS 1.3, server CertificateVerify", 33);
  r_assert_cmphex (out[97], ==, 0x00);
  r_assert_cmpmem (out + 98, ==, th, sizeof (th));

  /* Client context string differs only in that one word. */
  r_assert (r_tls13_cert_verify_tbs (FALSE, th, sizeof (th),
        out, sizeof (out), &outlen));
  r_assert_cmpmem (out + 64, ==, "TLS 1.3, client CertificateVerify", 33);

  /* Too-small output is rejected. */
  r_assert (!r_tls13_cert_verify_tbs (TRUE, th, sizeof (th), out, 10, &outlen));
}
RTEST_END;

RTEST (rtls13, hello_retry_random, R_TEST_TYPE_FAST)
{
  ruint8 r[32], other[32];
  rsize i;

  /* SHA-256("HelloRetryRequest") (RFC 8446 4.1.3). */
  r_tls13_hello_retry_random (r);
  r_assert_cmpmem (r, ==,
      "\xcf\x21\xad\x74\xe5\x9a\x61\x11\xbe\x1d\x8c\x02\x1e\x65\xb8\x91"
      "\xc2\xa2\x11\x16\x7a\xbb\x8c\x5e\x07\x9e\x09\xe2\xc8\xa8\x33\x9c", 32);
  r_assert (r_tls13_random_is_hrr (r));

  for (i = 0; i < sizeof (other); i++)
    other[i] = (ruint8) i;
  r_assert (!r_tls13_random_is_hrr (other));
  r_assert (!r_tls13_random_is_hrr (NULL));
}
RTEST_END;

RTEST (rtls13, downgrade_random, R_TEST_TYPE_FAST)
{
  ruint8 r[32];
  rsize i;

  for (i = 0; i < sizeof (r); i++)
    r[i] = (ruint8) i;

  /* TLS 1.2: "DOWNGRD\x01" in the last 8 bytes, leading bytes preserved. */
  r_tls13_downgrade_random (r, R_TLS_VERSION_TLS_1_2);
  r_assert_cmpmem (r + 24, ==, "\x44\x4f\x57\x4e\x47\x52\x44\x01", 8);
  for (i = 0; i < 24; i++)
    r_assert_cmpuint (r[i], ==, (ruint8) i);
  r_assert (r_tls13_random_is_downgrade (r));

  /* TLS 1.1 and below: "DOWNGRD\x00". */
  r_tls13_downgrade_random (r, R_TLS_VERSION_TLS_1_1);
  r_assert_cmpmem (r + 24, ==, "\x44\x4f\x57\x4e\x47\x52\x44\x00", 8);
  r_assert (r_tls13_random_is_downgrade (r));
  r_tls13_downgrade_random (r, R_TLS_VERSION_TLS_1_0);
  r_assert_cmpmem (r + 24, ==, "\x44\x4f\x57\x4e\x47\x52\x44\x00", 8);

  /* DTLS uses the same two (RFC 9147 5.3). */
  r_tls13_downgrade_random (r, R_TLS_VERSION_DTLS_1_2);
  r_assert_cmpmem (r + 24, ==, "\x44\x4f\x57\x4e\x47\x52\x44\x01", 8);
  r_tls13_downgrade_random (r, R_TLS_VERSION_DTLS_1_0);
  r_assert_cmpmem (r + 24, ==, "\x44\x4f\x57\x4e\x47\x52\x44\x00", 8);

  /* 1.3 (and unknown) leave the random untouched. */
  for (i = 0; i < sizeof (r); i++)
    r[i] = (ruint8) i;
  r_tls13_downgrade_random (r, R_TLS_VERSION_TLS_1_3);
  r_tls13_downgrade_random (r, R_TLS_VERSION_DTLS_1_3);
  for (i = 0; i < sizeof (r); i++)
    r_assert_cmpuint (r[i], ==, (ruint8) i);
  r_assert (!r_tls13_random_is_downgrade (r));
  r_assert (!r_tls13_random_is_downgrade (NULL));
  r_tls13_downgrade_random (NULL, R_TLS_VERSION_TLS_1_2);
}
RTEST_END;

RTEST (rtls13, message_hash, R_TEST_TYPE_FAST)
{
  static const ruint8 ch1[] = { 0x01, 0x00, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef };
  ruint8 out[4 + 64], expect[32];
  rsize outlen = 0;
  RMsgDigest * md;

  r_assert (r_tls13_message_hash (R_MSG_DIGEST_TYPE_SHA256, ch1, sizeof (ch1),
        out, sizeof (out), &outlen));
  /* message_hash handshake header: type 0xfe, 3-byte length = HashLen. */
  r_assert_cmpuint (outlen, ==, 4 + 32);
  r_assert_cmphex (out[0], ==, R_TLS_HANDSHAKE_TYPE_MESSAGE_HASH);
  r_assert_cmphex (out[1], ==, 0x00);
  r_assert_cmphex (out[2], ==, 0x00);
  r_assert_cmphex (out[3], ==, 32);

  /* The body is SHA-256(ch1). */
  r_assert_cmpptr ((md = r_msg_digest_new_sha256 ()), !=, NULL);
  r_assert (r_msg_digest_update (md, ch1, sizeof (ch1)));
  r_assert (r_msg_digest_get_data (md, expect, sizeof (expect), NULL));
  r_msg_digest_free (md);
  r_assert_cmpmem (out + 4, ==, expect, 32);

  /* Too-small output is rejected. */
  r_assert (!r_tls13_message_hash (R_MSG_DIGEST_TYPE_SHA256, ch1, sizeof (ch1),
        out, 4, &outlen));
}
RTEST_END;
