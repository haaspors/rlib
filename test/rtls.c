#include <rlib/rnet.h>
#include <rlib/rcrypto.h>

RTEST (rtls, parse_errors, RTEST_FAST)
{
  static const ruint8 pkt_bogus[] = { 0x16, 0x11, 0x12, 0x00, 0x04 };
  RTLSParser parser = R_TLS_PARSER_INIT;

  r_assert_cmpint (R_TLS_ERROR_INVAL, ==, r_tls_parser_init (NULL, NULL, 0));
  r_assert_cmpint (R_TLS_ERROR_INVAL, ==, r_tls_parser_init (&parser, NULL, 0));
  r_assert_cmpint (R_TLS_ERROR_BUF_TOO_SMALL, ==, r_tls_parser_init (&parser, pkt_bogus, 0));
  r_assert_cmpint (R_TLS_ERROR_BUF_TOO_SMALL, ==, r_tls_parser_init (&parser, pkt_bogus, 2));
  r_assert_cmpint (R_TLS_ERROR_VERSION, ==, r_tls_parser_init (&parser, pkt_bogus, sizeof (pkt_bogus)));
}
RTEST_END;

/* A record with protection is longer than what it holds, by 2048 at the most
 * (RFC 5246, section 6.2.3). */
RTEST (rtls, parse_max_length, RTEST_FAST)
{
  RTLSParser parser = R_TLS_PARSER_INIT;
  ruint8 * rec;
  rsize hdr;

  r_assert_cmpptr ((rec = r_malloc0 (R_DTLS_RECORD_HDR_SIZE + R_TLS_MAX_CIPHERTEXT + 1)), !=, NULL);
  rec[0] = R_TLS_CONTENT_TYPE_APPLICATION_DATA;
  for (hdr = R_TLS_RECORD_HDR_SIZE; hdr <= R_DTLS_RECORD_HDR_SIZE; hdr += R_TLS_RECORD_EXTRA_DTLS_SIZE) {
    r_store_be16 (rec + 1, hdr == R_TLS_RECORD_HDR_SIZE ? R_TLS_VERSION_TLS_1_2 : R_TLS_VERSION_DTLS_1_2);
    r_store_be16 (rec + hdr - 2, R_TLS_MAX_CIPHERTEXT);
    r_assert_cmpint (r_tls_parser_init (&parser, rec, hdr + R_TLS_MAX_CIPHERTEXT), ==, R_TLS_ERROR_OK);
    r_assert_cmpuint (parser.fragment.size, ==, R_TLS_MAX_CIPHERTEXT);
    r_tls_parser_clear (&parser);
    r_store_be16 (rec + hdr - 2, R_TLS_MAX_CIPHERTEXT + 1);
    r_assert_cmpint (r_tls_parser_init (&parser, rec, hdr + R_TLS_MAX_CIPHERTEXT + 1), ==,
        R_TLS_ERROR_RECORD_OVERFLOW);
    r_memclear (rec + hdr - 2, 2);
  }
  r_free (rec);
}
RTEST_END;

RTEST (rtls, dtls13_unified_hdr, RTEST_FAST)
{
  ruint8 buf[16];
  rsize hdrlen = 0;
  RDtls13RecordHdr hdr;

  /* Minimal header: 8-bit seq, no length, no CID, epoch 2. */
  r_assert_cmpint (r_dtls13_write_unified_hdr (buf, sizeof (buf), &hdrlen,
        2, NULL, 0, 0x42, 1, FALSE, 0), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (hdrlen, ==, 2);
  r_assert_cmphex (buf[0], ==, 0x22);      /* 001 0 0 0 10 */
  r_assert_cmphex (buf[1], ==, 0x42);

  /* Full header: 16-bit seq + length, epoch 3. */
  r_assert_cmpint (r_dtls13_write_unified_hdr (buf, sizeof (buf), &hdrlen,
        3, NULL, 0, 0x1234, 2, TRUE, 8), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (hdrlen, ==, 5);
  r_assert_cmphex (buf[0], ==, 0x2f);      /* 001 0 1 1 11 */
  r_assert_cmphex (buf[1], ==, 0x12);
  r_assert_cmphex (buf[2], ==, 0x34);
  r_assert_cmphex (buf[3], ==, 0x00);
  r_assert_cmphex (buf[4], ==, 0x08);

  /* Parse it back (needs hdrlen + length bytes available). */
  r_assert_cmpint (r_dtls13_parse_unified_hdr (buf, sizeof (buf), 0, &hdr),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (hdr.hdrlen, ==, 5);
  r_assert_cmpuint (hdr.epoch_bits, ==, 3);
  r_assert_cmpuint (hdr.seqlen, ==, 2);
  r_assert_cmpuint (hdr.seqoff, ==, 1);
  r_assert_cmphex (hdr.seq, ==, 0x1234);
  r_assert (hdr.has_length);
  r_assert_cmpuint (hdr.length, ==, 8);
  r_assert_cmpuint (hdr.cidlen, ==, 0);

  /* No-length header: length is the rest of the buffer. */
  {
    static const ruint8 rec[] = { 0x21, 0x05, 0, 0, 0, 0, 0, 0 };
    r_assert_cmpint (r_dtls13_parse_unified_hdr (rec, sizeof (rec), 0, &hdr),
        ==, R_TLS_ERROR_OK);
    r_assert_cmpuint (hdr.hdrlen, ==, 2);
    r_assert_cmpuint (hdr.epoch_bits, ==, 1);
    r_assert_cmpuint (hdr.seqlen, ==, 1);
    r_assert_cmphex (hdr.seq, ==, 0x05);
    r_assert (!hdr.has_length);
    r_assert_cmpuint (hdr.length, ==, sizeof (rec) - 2);
  }

  /* Errors: empty, non-unified first byte, CID present with unknown length,
   * and a truncated length field. */
  r_assert_cmpint (r_dtls13_parse_unified_hdr (buf, 0, 0, &hdr),
      ==, R_TLS_ERROR_BUF_TOO_SMALL);
  r_assert_cmpint (r_dtls13_parse_unified_hdr ((const ruint8 *) "\x16", 1, 0, &hdr),
      ==, R_TLS_ERROR_INVALID_RECORD);
  r_assert_cmpint (r_dtls13_parse_unified_hdr ((const ruint8 *) "\x31\x00", 2, 0, &hdr),
      ==, R_TLS_ERROR_INVALID_RECORD);   /* C bit, cidlen 0 */
  r_assert_cmpint (r_dtls13_parse_unified_hdr ((const ruint8 *) "\x2f\x00\x00\x00", 4, 0, &hdr),
      ==, R_TLS_ERROR_BUF_TOO_SMALL);    /* L set, header truncated */

  /* Write guards. */
  r_assert_cmpint (r_dtls13_write_unified_hdr (NULL, sizeof (buf), &hdrlen,
        0, NULL, 0, 0, 1, FALSE, 0), ==, R_TLS_ERROR_INVAL);
  r_assert_cmpint (r_dtls13_write_unified_hdr (buf, sizeof (buf), &hdrlen,
        0, NULL, 0, 0, 3, FALSE, 0), ==, R_TLS_ERROR_INVAL);   /* seqlen 3 */
  r_assert_cmpint (r_dtls13_write_unified_hdr (buf, 1, &hdrlen,
        0, NULL, 0, 0, 2, FALSE, 0), ==, R_TLS_ERROR_BUF_TOO_SMALL);
}
RTEST_END;

RTEST (rtls, dtls13_parse_protected_record, RTEST_FAST)
{
  /* A unified-header record (epoch 2, 8-bit seq 0) with an 18-byte ciphertext:
   * the parser surfaces the ciphertext framing without a version on the wire. */
  ruint8 rec[2 + 18];
  RTLSParser parser = R_TLS_PARSER_INIT;
  rsize i;

  rec[0] = 0x22;   /* 001 0 0 0 10 : epoch 2, 8-bit seq, no length, no cid */
  rec[1] = 0x00;
  for (i = 0; i < 18; i++)
    rec[2 + i] = (ruint8) (0xa0 + i);

  r_assert_cmpint (r_tls_parser_init (&parser, rec, sizeof (rec)), ==, R_TLS_ERROR_OK);
  r_assert (r_tls_parser_is_dtls (&parser));
  r_assert_cmphex (parser.content, ==, 0x22);
  r_assert_cmphex (parser.version, ==, R_TLS_VERSION_DTLS_1_3);
  r_assert_cmpuint (parser.epoch, ==, 2);
  r_assert_cmpuint (parser.seqno, ==, 0);
  r_assert_cmpuint (parser.offset, ==, 2);
  r_assert_cmpuint (parser.recsize, ==, sizeof (rec));
  r_assert_cmpuint (parser.fragment.size, ==, 18);
  r_assert_cmpmem (parser.fragment.data, ==, rec + 2, 18);
  r_tls_parser_clear (&parser);
}
RTEST_END;

/* The DTLS 1.3 unified-header demux (first byte 001xxxxx) must never fire on a
 * classic DTLS 1.2 record: those carry a real content type (0x14..0x18) and are
 * parsed with the 13-byte DTLSPlaintext header. A guard for the DTLS 1.2 record
 * path against the unified-header detection added for DTLS 1.3. */
RTEST (rtls, dtls12_record_demux_guard, RTEST_FAST)
{
  /* A DTLS 1.2 handshake record: type 0x16, version 0xfefd, epoch 1, seqno 7. */
  ruint8 rec[R_DTLS_RECORD_HDR_SIZE + 5];
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSContentType ct;

  rec[0] = R_TLS_CONTENT_TYPE_HANDSHAKE;      /* 0x16 */
  rec[1] = 0xfe; rec[2] = 0xfd;               /* DTLS 1.2 */
  rec[3] = 0x00; rec[4] = 0x01;               /* epoch */
  rec[5] = 0; rec[6] = 0; rec[7] = 0; rec[8] = 0; rec[9] = 0; rec[10] = 7;  /* seqno */
  rec[11] = 0x00; rec[12] = 0x05;             /* fragment length */
  rec[13] = 0xaa; rec[14] = 0xbb; rec[15] = 0xcc; rec[16] = 0xdd; rec[17] = 0xee;

  r_assert (!r_dtls13_is_unified_hdr (rec[0]));   /* 0x16 is not a unified header */
  r_assert_cmpint (r_tls_parser_init (&parser, rec, sizeof (rec)), ==, R_TLS_ERROR_OK);
  r_assert (r_tls_parser_is_dtls (&parser));
  r_assert_cmphex (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmphex (parser.version, ==, R_TLS_VERSION_DTLS_1_2);
  r_assert_cmpuint (parser.epoch, ==, 1);
  r_assert_cmpuint (parser.seqno, ==, 7);
  r_assert_cmpuint (parser.offset, ==, R_DTLS_RECORD_HDR_SIZE);   /* 13, not a unified header */
  r_assert_cmpuint (parser.fragment.size, ==, 5);
  r_tls_parser_clear (&parser);

  /* The demux boundary: every real content type is classic, only 0x20..0x3f is
   * the unified header. */
  for (ct = R_TLS_CONTENT_TYPE_FIRST; ct <= R_TLS_CONTENT_TYPE_LAST; ct++)
    r_assert (!r_dtls13_is_unified_hdr ((ruint8) ct));
  r_assert (r_dtls13_is_unified_hdr (0x20));
  r_assert (r_dtls13_is_unified_hdr (0x3f));
}
RTEST_END;

RTEST (rtls, dtls13_ack_roundtrip, RTEST_FAST)
{
  static const RDtls13RecordNumber nums[] = {
    { 2, 0 }, { 2, 1 }, { 3, 0x0102030405060708ULL }
  };
  ruint8 buf[2 + 3 * 16];
  RDtls13RecordNumber out[4];
  rsize written = 0, count;

  r_assert_cmpint (r_dtls13_write_ack (buf, sizeof (buf), &written,
        nums, R_N_ELEMENTS (nums)), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (written, ==, 2 + 3 * 16);
  r_assert_cmphex (buf[0], ==, 0x00);
  r_assert_cmphex (buf[1], ==, 3 * 16);        /* byte-count prefix */

  /* Count-only probe. */
  count = 0;
  r_assert_cmpint (r_dtls13_parse_ack (buf, written, NULL, &count), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (count, ==, 3);

  count = R_N_ELEMENTS (out);
  r_assert_cmpint (r_dtls13_parse_ack (buf, written, out, &count), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (count, ==, 3);
  r_assert_cmpuint (out[0].epoch, ==, 2);   r_assert_cmpuint (out[0].seq, ==, 0);
  r_assert_cmpuint (out[1].epoch, ==, 2);   r_assert_cmpuint (out[1].seq, ==, 1);
  r_assert_cmpuint (out[2].epoch, ==, 3);
  r_assert_cmphex (out[2].seq, ==, 0x0102030405060708ULL);

  /* An empty ACK is well-formed (zero record numbers). */
  r_assert_cmpint (r_dtls13_write_ack (buf, sizeof (buf), &written, NULL, 0),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (written, ==, 2);
  count = R_N_ELEMENTS (out);
  r_assert_cmpint (r_dtls13_parse_ack (buf, written, out, &count), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (count, ==, 0);

  /* Guards: short buffer, too-small output, a length not a multiple of 16. */
  r_assert_cmpint (r_dtls13_write_ack (buf, 4, &written, nums, 3), ==, R_TLS_ERROR_BUF_TOO_SMALL);
  count = 1;
  r_assert_cmpint (r_dtls13_parse_ack (buf, 2, out, &count), ==, R_TLS_ERROR_OK);  /* empty fits */
  {
    static const ruint8 bad[] = { 0x00, 0x08, 0, 0, 0, 0, 0, 0, 0, 0 };  /* len 8, not %16 */
    count = R_N_ELEMENTS (out);
    r_assert_cmpint (r_dtls13_parse_ack (bad, sizeof (bad), out, &count),
        ==, R_TLS_ERROR_CORRUPT_RECORD);
  }
}
RTEST_END;

RTEST (rtls, parse_dtls_client_hello, RTEST_FAST)
{
  static const ruint8 pkt_dtls_client_hallo[] = {
    0x16, 0xfe, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x9e, 0x01, 0x00, 0x00,
    0x92, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x92, 0xfe, 0xfd, 0x69, 0x03, 0x27, 0x0d, 0xab,
    0x7e, 0x39, 0x4d, 0x78, 0x67, 0x5c, 0x98, 0x4b, 0x7b, 0x2e, 0xf5, 0xeb, 0x3f, 0x2a, 0xaf, 0x8f,
    0xf7, 0xfa, 0x55, 0xbd, 0x0b, 0x6b, 0x97, 0xf3, 0x91, 0x4a, 0x34, 0x00, 0x00, 0x00, 0x22, 0xc0,
    0x2b, 0xc0, 0x2f, 0x00, 0x9e, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0x14, 0xcc, 0x13, 0xc0, 0x09, 0xc0,
    0x13, 0x00, 0x33, 0xc0, 0x0a, 0xc0, 0x14, 0x00, 0x39, 0x00, 0x9c, 0x00, 0x2f, 0x00, 0x35, 0x00,
    0x0a, 0x01, 0x00, 0x00, 0x46, 0xff, 0x01, 0x00, 0x01, 0x00, 0x00, 0x17, 0x00, 0x00, 0x00, 0x23,
    0x00, 0x00, 0x00, 0x0d, 0x00, 0x18, 0x00, 0x16, 0x08, 0x06, 0x06, 0x01, 0x06, 0x03, 0x08, 0x05,
    0x05, 0x01, 0x05, 0x03, 0x08, 0x04, 0x04, 0x01, 0x04, 0x03, 0x02, 0x01, 0x02, 0x03, 0x00, 0x0e,
    0x00, 0x07, 0x00, 0x04, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, 0x00,
    0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18
  };
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHandshakeType hstype;
  ruint32 hslen;
  RTLSHelloMsg msg;
  RTLSHelloExt ext;

  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_parser_init (&parser, pkt_dtls_client_hallo, sizeof (pkt_dtls_client_hallo)));
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpuint (parser.version, ==, R_TLS_VERSION_DTLS_1_0);
  r_assert_cmpuint (parser.epoch, ==, 0);
  r_assert_cmpuint (parser.seqno, ==, 0);
  r_assert_cmpuint (parser.fragment.size, ==, 158);

  r_assert (r_tls_parser_dtls_is_complete_handshake_fragment (&parser));
  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_parser_parse_handshake (&parser, &hstype, &hslen));
  r_assert_cmpuint (hstype, ==, R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO);
  r_assert_cmpuint (hslen, ==, 146);
  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_parser_parse_hello (&parser, &msg));
  r_assert_cmpuint (msg.version, ==, R_TLS_VERSION_DTLS_1_2);
  r_assert_cmpuint (msg.sidlen, ==, 0);
  r_assert_cmpuint (msg.cookielen, ==, 0);
  r_assert_cmpuint (msg.cslen, ==, 34);
  r_assert_cmpuint (msg.complen, ==, 1);
  r_assert_cmpuint (msg.extlen, ==, 70);

  r_assert_cmpuint (r_tls_hello_msg_cipher_suite_count (&msg), ==, 17);
  r_assert_cmphex (r_tls_hello_msg_cipher_suite (&msg,  0), ==, R_TLS_CS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);
  r_assert_cmphex (r_tls_hello_msg_cipher_suite (&msg,  1), ==, R_TLS_CS_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
  r_assert_cmphex (r_tls_hello_msg_cipher_suite (&msg,  2), ==, R_TLS_CS_DHE_RSA_WITH_AES_128_GCM_SHA256);
  r_assert_cmphex (r_tls_hello_msg_cipher_suite (&msg,  3), ==, R_TLS_CS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256);
  r_assert_cmphex (r_tls_hello_msg_cipher_suite (&msg,  4), ==, R_TLS_CS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256);
  r_assert_cmphex (r_tls_hello_msg_cipher_suite (&msg,  5), ==, R_TLS_CS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256_OLD);
  r_assert_cmphex (r_tls_hello_msg_cipher_suite (&msg,  6), ==, R_TLS_CS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256_OLD);
  r_assert_cmphex (r_tls_hello_msg_cipher_suite (&msg,  7), ==, R_TLS_CS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA);
  r_assert_cmphex (r_tls_hello_msg_cipher_suite (&msg,  8), ==, R_TLS_CS_ECDHE_RSA_WITH_AES_128_CBC_SHA);
  r_assert_cmphex (r_tls_hello_msg_cipher_suite (&msg,  9), ==, R_TLS_CS_DHE_RSA_WITH_AES_128_CBC_SHA);
  r_assert_cmphex (r_tls_hello_msg_cipher_suite (&msg, 10), ==, R_TLS_CS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA);
  r_assert_cmphex (r_tls_hello_msg_cipher_suite (&msg, 11), ==, R_TLS_CS_ECDHE_RSA_WITH_AES_256_CBC_SHA);
  r_assert_cmphex (r_tls_hello_msg_cipher_suite (&msg, 12), ==, R_TLS_CS_DHE_RSA_WITH_AES_256_CBC_SHA);
  r_assert_cmphex (r_tls_hello_msg_cipher_suite (&msg, 13), ==, R_TLS_CS_RSA_WITH_AES_128_GCM_SHA256);
  r_assert_cmphex (r_tls_hello_msg_cipher_suite (&msg, 14), ==, R_TLS_CS_RSA_WITH_AES_128_CBC_SHA);
  r_assert_cmphex (r_tls_hello_msg_cipher_suite (&msg, 15), ==, R_TLS_CS_RSA_WITH_AES_256_CBC_SHA);
  r_assert_cmphex (r_tls_hello_msg_cipher_suite (&msg, 16), ==, R_TLS_CS_RSA_WITH_3DES_EDE_CBC_SHA);
  r_assert (r_tls_hello_msg_has_cipher_suite (&msg, R_TLS_CS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA));
  r_assert (!r_tls_hello_msg_has_cipher_suite (&msg, R_TLS_CS_ECDHE_PSK_WITH_3DES_EDE_CBC_SHA));
  r_assert_cmpuint (r_tls_hello_msg_compression_count (&msg), ==, 1);
  r_assert_cmpuint (r_tls_hello_msg_compression_method (&msg, 0), ==, R_TLS_COMPRESSION_NULL);

  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_hello_msg_extension_first (&msg, &ext));
  r_assert_cmpuint (ext.type, ==, R_TLS_EXT_TYPE_RENEGOTIATION_INFO);
  r_assert_cmpuint (ext.len, ==, 1);
  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_hello_msg_extension_next (&msg, &ext));
  r_assert_cmpuint (ext.type, ==, R_TLS_EXT_TYPE_EXTENDED_MASTER_SECRET);
  r_assert_cmpuint (ext.len, ==, 0);
  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_hello_msg_extension_next (&msg, &ext));
  r_assert_cmpuint (ext.type, ==, R_TLS_EXT_TYPE_SESSION_TICKET);
  r_assert_cmpuint (ext.len, ==, 0);
  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_hello_msg_extension_next (&msg, &ext));
  r_assert_cmpuint (ext.type, ==, R_TLS_EXT_TYPE_SIGNATURE_ALGORITHMS);
  r_assert_cmpuint (ext.len, ==, 24);
  r_assert_cmpuint (r_tls_hello_ext_sign_scheme_count (&ext), ==, 11);
  r_assert_cmphex (r_tls_hello_ext_sign_scheme (&ext,  0), ==, R_TLS_SIGN_SCHEME_RSA_PSS_SHA512);
  r_assert_cmphex (r_tls_hello_ext_sign_scheme (&ext,  1), ==, R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA512);
  r_assert_cmphex (r_tls_hello_ext_sign_scheme (&ext,  2), ==, R_TLS_SIGN_SCHEME_ECDSA_SECP521R1_SHA512);
  r_assert_cmphex (r_tls_hello_ext_sign_scheme (&ext,  3), ==, R_TLS_SIGN_SCHEME_RSA_PSS_SHA384);
  r_assert_cmphex (r_tls_hello_ext_sign_scheme (&ext,  4), ==, R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA384);
  r_assert_cmphex (r_tls_hello_ext_sign_scheme (&ext,  5), ==, R_TLS_SIGN_SCHEME_ECDSA_SECP384R1_SHA384);
  r_assert_cmphex (r_tls_hello_ext_sign_scheme (&ext,  6), ==, R_TLS_SIGN_SCHEME_RSA_PSS_SHA256);
  r_assert_cmphex (r_tls_hello_ext_sign_scheme (&ext,  7), ==, R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA256);
  r_assert_cmphex (r_tls_hello_ext_sign_scheme (&ext,  8), ==, R_TLS_SIGN_SCHEME_ECDSA_SECP256R1_SHA256);
  r_assert_cmphex (r_tls_hello_ext_sign_scheme (&ext,  9), ==, R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA1);
  r_assert_cmphex (r_tls_hello_ext_sign_scheme (&ext, 10), ==, R_TLS_SIGN_SCHEME_ECDSA_SHA1);
  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_hello_msg_extension_next (&msg, &ext));
  r_assert_cmpuint (ext.type, ==, R_TLS_EXT_TYPE_USE_SRTP);
  r_assert_cmpuint (ext.len, ==, 7);
  r_assert_cmpuint (r_tls_hello_ext_use_srtp_profile_count (&ext), ==, 2);
  r_assert_cmphex (r_tls_hello_ext_use_srtp_profile (&ext, 0), ==, R_SRTP_CS_AES_128_CM_HMAC_SHA1_32);
  r_assert_cmphex (r_tls_hello_ext_use_srtp_profile (&ext, 1), ==, R_SRTP_CS_AES_128_CM_HMAC_SHA1_80);
  r_assert_cmpuint (r_tls_hello_ext_use_srtp_mki_size (&ext), ==, 0);
  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_hello_msg_extension_next (&msg, &ext));
  r_assert_cmpuint (ext.type, ==, R_TLS_EXT_TYPE_EC_POINT_FORMATS);
  r_assert_cmpuint (ext.len, ==, 2);
  r_assert_cmpuint (r_tls_hello_ext_ec_point_format_count (&ext), ==, 1);
  r_assert_cmphex (r_tls_hello_ext_ec_point_format (&ext, 0), ==, R_TLS_EC_POINT_FORMAT_UNCOMPRESSED);
  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_hello_msg_extension_next (&msg, &ext));
  r_assert_cmpuint (ext.type, ==, R_TLS_EXT_TYPE_SUPPORTED_GROUPS);
  r_assert_cmpuint (ext.len, ==, 8);
  r_assert_cmpuint (r_tls_hello_ext_supported_groups_count (&ext), ==, 3);
  r_assert_cmphex (r_tls_hello_ext_supported_group (&ext, 0), ==, R_TLS_SUPPORTED_GROUP_X25519);
  r_assert_cmphex (r_tls_hello_ext_supported_group (&ext, 1), ==, R_TLS_SUPPORTED_GROUP_SECP256R1);
  r_assert_cmphex (r_tls_hello_ext_supported_group (&ext, 2), ==, R_TLS_SUPPORTED_GROUP_SECP384R1);
  r_assert_cmpint (R_TLS_ERROR_EOB, ==, r_tls_hello_msg_extension_next (&msg, &ext));

  r_tls_parser_clear (&parser);
}
RTEST_END;

RTEST (rtls, parse_tls_server_hello, RTEST_FAST)
{
  static const ruint8 pkt_tls_server_hallo[] = {
    0x16, 0x03, 0x03, 0x00, 0x41, 0x02, 0x00, 0x00, 0x3d, 0x03, 0x03, 0xe2, 0xbf, 0xfe, 0xd7, 0x55,
    0x11, 0xa0, 0x9a, 0xa0, 0x63, 0x7b, 0x10, 0x01, 0xe7, 0xec, 0x32, 0x24, 0xe2, 0x94, 0x48, 0xfd,
    0x6e, 0x9b, 0x56, 0xa1, 0xc1, 0xfc, 0x6a, 0xd1, 0x60, 0x4b, 0x65, 0x00, 0xc0, 0x2f, 0x00, 0x00,
    0x15, 0x00, 0x00, 0x00, 0x00, 0xff, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0b, 0x00, 0x04, 0x03, 0x00,
    0x01, 0x02, 0x00, 0x23, 0x00, 0x00
  };
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHandshakeType hstype;
  ruint32 hslen;
  RTLSHelloMsg msg;
  RTLSHelloExt ext;

  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_parser_init (&parser, pkt_tls_server_hallo, sizeof (pkt_tls_server_hallo)));
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpuint (parser.version, ==, R_TLS_VERSION_TLS_1_2);
  r_assert_cmpuint (parser.fragment.size, ==, 65);

  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_parser_parse_handshake (&parser, &hstype, &hslen));
  r_assert_cmpuint (hstype, ==, R_TLS_HANDSHAKE_TYPE_SERVER_HELLO);
  r_assert_cmpuint (hslen, ==, 61);
  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_parser_parse_hello (&parser, &msg));
  r_assert_cmpuint (msg.version, ==, R_TLS_VERSION_TLS_1_2);
  r_assert_cmpuint (msg.sidlen, ==, 0);
  r_assert_cmpuint (msg.cookielen, ==, 0);
  r_assert_cmpuint (msg.cslen, ==, 2);
  r_assert_cmpuint (msg.complen, ==, 1);
  r_assert_cmpuint (msg.extlen, ==, 21);

  r_assert_cmpuint (r_tls_hello_msg_cipher_suite_count (&msg), ==, 1);
  r_assert_cmphex (r_tls_hello_msg_cipher_suite (&msg,  0), ==, R_TLS_CS_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
  r_assert_cmpuint (r_tls_hello_msg_compression_count (&msg), ==, 1);
  r_assert_cmpuint (r_tls_hello_msg_compression_method (&msg, 0), ==, R_TLS_COMPRESSION_NULL);

  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_hello_msg_extension_first (&msg, &ext));
  r_assert_cmpuint (ext.type, ==, R_TLS_EXT_TYPE_SERVER_NAME);
  r_assert_cmpuint (ext.len, ==, 0);
  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_hello_msg_extension_next (&msg, &ext));
  r_assert_cmpuint (ext.type, ==, R_TLS_EXT_TYPE_RENEGOTIATION_INFO);
  r_assert_cmpuint (ext.len, ==, 1);
  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_hello_msg_extension_next (&msg, &ext));
  r_assert_cmpuint (ext.type, ==, R_TLS_EXT_TYPE_EC_POINT_FORMATS);
  r_assert_cmpuint (ext.len, ==, 4);
  r_assert_cmpuint (r_tls_hello_ext_ec_point_format_count (&ext), ==, 3);
  r_assert_cmphex (r_tls_hello_ext_ec_point_format (&ext, 0), ==, R_TLS_EC_POINT_FORMAT_UNCOMPRESSED);
  r_assert_cmphex (r_tls_hello_ext_ec_point_format (&ext, 1), ==, R_TLS_EC_POINT_FORMAT_ANSIX962_COMPRESSED_PRIME);
  r_assert_cmphex (r_tls_hello_ext_ec_point_format (&ext, 2), ==, R_TLS_EC_POINT_FORMAT_ANSIX962_COMPRESSED_CHAR2);
  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_hello_msg_extension_next (&msg, &ext));
  r_assert_cmpuint (ext.type, ==, R_TLS_EXT_TYPE_SESSION_TICKET);
  r_assert_cmpuint (ext.len, ==, 0);
  r_assert_cmpint (R_TLS_ERROR_EOB, ==, r_tls_hello_msg_extension_next (&msg, &ext));

  r_tls_parser_clear (&parser);
}
RTEST_END;

RTEST (rtls, parse_dtls_certificate, RTEST_FAST)
{
  static const ruint8 pkt_dtls_certificate[] = {
    0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0xba, 0x0b, 0x00, 0x02,
    0xae, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x02, 0xae, 0x00, 0x02, 0xab, 0x00, 0x02, 0xa8, 0x30,
    0x82, 0x02, 0xa4, 0x30, 0x82, 0x01, 0x8c, 0x02, 0x09, 0x00, 0xa0, 0x7c, 0xaa, 0xd1, 0x5f, 0x10,
    0x9a, 0xef, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05,
    0x00, 0x30, 0x14, 0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x09, 0x6c, 0x6f,
    0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74, 0x30, 0x1e, 0x17, 0x0d, 0x31, 0x36, 0x31, 0x30, 0x31,
    0x31, 0x31, 0x33, 0x34, 0x35, 0x32, 0x38, 0x5a, 0x17, 0x0d, 0x31, 0x37, 0x31, 0x30, 0x31, 0x31,
    0x31, 0x33, 0x34, 0x35, 0x32, 0x38, 0x5a, 0x30, 0x14, 0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55,
    0x04, 0x03, 0x0c, 0x09, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74, 0x30, 0x82, 0x01,
    0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    0x03, 0x82, 0x01, 0x0f, 0x00, 0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xc5, 0xe6,
    0x9c, 0xc4, 0x2c, 0x83, 0x7b, 0xe1, 0xaa, 0x3e, 0xa0, 0x83, 0x62, 0x86, 0x87, 0xea, 0x3b, 0xf9,
    0x6e, 0x3f, 0x3a, 0xdf, 0xb1, 0xf2, 0x5a, 0x3f, 0xa4, 0xf1, 0xef, 0x13, 0x3e, 0x93, 0xe9, 0x61,
    0x90, 0x2b, 0xe3, 0x90, 0x96, 0x2a, 0x53, 0x31, 0x54, 0x13, 0xe1, 0x76, 0xd7, 0xb8, 0xc6, 0xe5,
    0xbd, 0x97, 0xc5, 0x5c, 0x5f, 0xb2, 0xef, 0x7f, 0x2c, 0x02, 0x72, 0xc4, 0xd1, 0x8c, 0xd5, 0x43,
    0x29, 0x8d, 0xae, 0xae, 0xc2, 0x37, 0x35, 0xb6, 0x1e, 0x35, 0x6c, 0x17, 0x92, 0x26, 0x60, 0x8f,
    0xae, 0x42, 0x08, 0x2e, 0x8d, 0x8a, 0x43, 0x91, 0x64, 0xc7, 0x08, 0xfd, 0xb7, 0x07, 0x63, 0x6e,
    0x33, 0xca, 0x10, 0x53, 0x06, 0x4a, 0x74, 0x38, 0x8a, 0xe1, 0xc9, 0xdf, 0x8f, 0xb6, 0x68, 0xcb,
    0x31, 0xfb, 0x56, 0xc6, 0x39, 0x9e, 0x3b, 0xd7, 0xa9, 0xed, 0x6f, 0x6b, 0x8a, 0xb7, 0x2d, 0x9e,
    0x4a, 0x1d, 0xa1, 0x83, 0x1c, 0xe7, 0x21, 0x2f, 0x79, 0xad, 0x1a, 0x9f, 0x9d, 0xe8, 0x26, 0xc3,
    0xad, 0x69, 0xdc, 0x72, 0x83, 0x8c, 0x29, 0xd2, 0xe7, 0xfe, 0xaa, 0x85, 0x07, 0x96, 0x39, 0x3e,
    0x13, 0x04, 0x68, 0xd2, 0xa7, 0x03, 0x83, 0x2a, 0x1f, 0x3f, 0xab, 0x10, 0x03, 0x89, 0x39, 0xe5,
    0x84, 0xc9, 0xad, 0xa3, 0x6e, 0x5f, 0xaa, 0xd8, 0x2b, 0xbb, 0xf9, 0x71, 0xd8, 0x1c, 0x29, 0xca,
    0xf0, 0x71, 0xad, 0x4e, 0xa3, 0x43, 0x1b, 0x46, 0x73, 0x3e, 0x3a, 0x92, 0x01, 0x92, 0x65, 0xd4,
    0xf7, 0x56, 0x71, 0xad, 0xa2, 0x10, 0xb9, 0x54, 0x2d, 0x1f, 0xf5, 0xa1, 0x2b, 0xe3, 0x66, 0x7a,
    0xea, 0xfb, 0x51, 0x22, 0xf4, 0x67, 0x19, 0x52, 0x5e, 0xf0, 0xfe, 0x7d, 0xf7, 0x56, 0x4f, 0x11,
    0x0e, 0xcc, 0x5b, 0x2c, 0xdf, 0xce, 0xf8, 0x6a, 0x4e, 0xac, 0x7f, 0x06, 0x1b, 0x63, 0x02, 0x03,
    0x01, 0x00, 0x01, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
    0x05, 0x00, 0x03, 0x82, 0x01, 0x01, 0x00, 0x90, 0x3c, 0xae, 0x57, 0xa6, 0xa4, 0x80, 0x45, 0x9d,
    0x0e, 0x11, 0xc2, 0xeb, 0x77, 0x97, 0x66, 0x9a, 0x2c, 0xdb, 0x8a, 0x76, 0xaf, 0x19, 0x2f, 0x11,
    0x74, 0x1c, 0x2a, 0x7c, 0x61, 0x25, 0x17, 0xc0, 0x54, 0xe7, 0xae, 0x1a, 0xe0, 0x3e, 0x81, 0xaa,
    0x4c, 0x01, 0xcb, 0x16, 0x84, 0xe8, 0x74, 0x2c, 0xad, 0xff, 0xce, 0xaa, 0x49, 0x48, 0xcf, 0x21,
    0x45, 0x1d, 0xfc, 0x44, 0x5a, 0x60, 0xf5, 0x51, 0xaa, 0x2d, 0x63, 0x50, 0xb9, 0xca, 0x70, 0x48,
    0x06, 0x32, 0x5e, 0x9b, 0xf3, 0xfa, 0xec, 0x42, 0x01, 0x74, 0xc8, 0x7b, 0x74, 0xcb, 0xc8, 0x37,
    0xa7, 0xa3, 0x65, 0xca, 0x15, 0x98, 0xab, 0x4f, 0x95, 0xc2, 0xdb, 0xcf, 0xa2, 0x28, 0xe1, 0x99,
    0x87, 0xac, 0xd5, 0xa6, 0xcf, 0x4f, 0xad, 0xe7, 0xeb, 0x2f, 0xf2, 0xcc, 0xf8, 0xdc, 0xcf, 0xf0,
    0xef, 0xf9, 0xf6, 0x61, 0xcc, 0x1c, 0x84, 0x35, 0x4d, 0xff, 0x8f, 0x66, 0xda, 0x40, 0x46, 0x01,
    0x22, 0xf3, 0x1e, 0xf6, 0xe8, 0x48, 0x0f, 0x6e, 0xdd, 0x4a, 0x21, 0x61, 0x66, 0x62, 0xe2, 0xc1,
    0xe6, 0x10, 0x39, 0xe1, 0xaa, 0x38, 0x2c, 0x30, 0x80, 0x13, 0xd3, 0xa7, 0x17, 0x08, 0x07, 0x3a,
    0xa5, 0xf3, 0x0a, 0x6e, 0x00, 0xe1, 0x20, 0x58, 0x42, 0xd3, 0x45, 0x62, 0x04, 0x95, 0x1d, 0xa5,
    0xab, 0x26, 0x4d, 0x94, 0xde, 0xfd, 0x25, 0x6e, 0xd2, 0xc7, 0x82, 0x0f, 0x73, 0xe1, 0x7d, 0xeb,
    0x8f, 0x38, 0x72, 0xd9, 0xd6, 0x1b, 0x1f, 0x93, 0xe0, 0x2e, 0xf7, 0x77, 0xe5, 0x59, 0x24, 0xfe,
    0x83, 0xda, 0xe0, 0x71, 0x4a, 0xa2, 0x93, 0x28, 0x86, 0x8f, 0xa5, 0xd2, 0x00, 0xec, 0x67, 0x64,
    0xb4, 0x46, 0x54, 0xc0, 0xb5, 0xe8, 0x89, 0x8c, 0x3b, 0x77, 0xaa, 0xda, 0x4d, 0x20, 0x19, 0xa8,
    0xc1, 0x3e, 0x3c, 0x9e, 0x22, 0x0a, 0x85
  };

  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHandshakeType hstype;
  ruint32 hslen;
  RTLSCertificate tlscert = R_TLS_CERTIFICATE_INIT;
  RCryptoCert * cert;
  RCryptoKey * pk;

  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_parser_init (&parser, pkt_dtls_certificate, sizeof (pkt_dtls_certificate)));
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpuint (parser.version, ==, R_TLS_VERSION_DTLS_1_2);
  r_assert_cmpuint (parser.epoch, ==, 0);
  r_assert_cmpuint (parser.seqno, ==, 1);
  r_assert_cmpuint (parser.fragment.size, ==, 698);

  r_assert (r_tls_parser_dtls_is_complete_handshake_fragment (&parser));
  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_parser_parse_handshake (&parser, &hstype, &hslen));
  r_assert_cmpuint (hstype, ==, R_TLS_HANDSHAKE_TYPE_CERTIFICATE);
  r_assert_cmpuint (hslen, ==, 686);

  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_parser_parse_certificate_next (&parser, &tlscert));
  r_assert_cmpptr ((cert = r_tls_certificate_get_cert (&tlscert)), !=, NULL);
  r_assert_cmpint (R_TLS_ERROR_EOB, ==,
      r_tls_parser_parse_certificate_next (&parser, &tlscert));

  r_assert_cmpint (r_crypto_cert_get_type (cert), ==, R_CRYPTO_CERT_X509);
  r_assert_cmpstr (r_crypto_x509_cert_issuer (cert), ==, "CN=localhost");
  r_assert_cmpstr (r_crypto_x509_cert_subject (cert), ==, "CN=localhost");
  r_assert (r_crypto_x509_cert_is_self_issued (cert));
  r_assert (r_crypto_x509_cert_is_self_signed (cert));

  r_assert_cmpptr ((pk = r_crypto_cert_get_public_key (cert)), !=, NULL);
  r_crypto_cert_unref (cert);

  r_assert (!r_crypto_key_has_private_key (pk));
  r_assert_cmpuint (r_crypto_key_get_algo (pk), ==, R_CRYPTO_ALGO_RSA);
  r_assert_cmpuint (r_crypto_key_get_bitsize (pk), ==, 2048);

  r_crypto_key_unref (pk);

  r_tls_parser_clear (&parser);
}
RTEST_END;

RTEST (rtls, write_hs_encrypted_extensions, RTEST_FAST)
{
  ruint8 buf[16];
  rsize out = 0;

  /* Empty list: just a uint16 length of 0. */
  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_write_hs_encrypted_extensions (buf, sizeof (buf), &out, NULL, 0));
  r_assert_cmpuint (out, ==, 2);
  r_assert_cmphex (buf[0], ==, 0x00);
  r_assert_cmphex (buf[1], ==, 0x00);

  /* A 3-byte payload is length-prefixed verbatim. */
  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_write_hs_encrypted_extensions (
        buf, sizeof (buf), &out, (const ruint8 *) "\xab\xcd\xef", 3));
  r_assert_cmpuint (out, ==, 5);
  r_assert_cmpmem (buf, ==, "\x00\x03\xab\xcd\xef", 5);

  r_assert_cmpint (R_TLS_ERROR_BUF_TOO_SMALL, ==,
      r_tls_write_hs_encrypted_extensions (buf, 1, &out, NULL, 0));
}
RTEST_END;

RTEST (rtls, write_hs_finished, RTEST_FAST)
{
  static const ruint8 vd[32] = {
    0x2b, 0x47, 0x34, 0x88, 0xb0, 0xe9, 0xd7, 0x08 };
  ruint8 buf[32];
  rsize out = 0;

  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_write_hs_finished (buf, sizeof (buf), &out, vd, sizeof (vd)));
  r_assert_cmpuint (out, ==, sizeof (vd));
  r_assert_cmpmem (buf, ==, vd, sizeof (vd));

  r_assert_cmpint (R_TLS_ERROR_BUF_TOO_SMALL, ==,
      r_tls_write_hs_finished (buf, 8, &out, vd, sizeof (vd)));
}
RTEST_END;

RTEST (rtls, write_parse_certificate13_roundtrip, RTEST_FAST)
{
  /* Build a TLS 1.3 Certificate record around a stand-in DER blob and read the
   * single entry back with the 1.3 parser, which must skip the leading
   * certificate_request_context and the trailing per-entry extensions. */
  static const ruint8 der[] = {
    0x30, 0x82, 0x01, 0x0a, 0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44 };
  ruint8 rec[64];
  rsize hssize = 0, bodylen = 0;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSCertificate tlscert = R_TLS_CERTIFICATE_INIT;

  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_write_handshake (rec, sizeof (rec),
        &hssize, R_TLS_VERSION_TLS_1_3, R_TLS_HANDSHAKE_TYPE_CERTIFICATE, 0));
  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_write_hs_certificate13 (
        rec + hssize, sizeof (rec) - hssize, &bodylen, NULL, 0, der, sizeof (der), NULL, 0));
  /* context(1) + list<3> + entry{ cert<3> + der + ext<2> }. */
  r_assert_cmpuint (bodylen, ==, 1 + 3 + (3 + sizeof (der) + 2));
  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_update_handshake_len (rec, sizeof (rec), (ruint16) bodylen));

  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_parser_init (&parser, rec, hssize + bodylen));
  r_assert_cmpuint (parser.version, ==, R_TLS_VERSION_TLS_1_3);

  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_parser_parse_certificate13_first (&parser, &tlscert));
  r_assert_cmpuint (tlscert.len, ==, sizeof (der));
  r_assert_cmpmem (tlscert.cert, ==, der, sizeof (der));
  r_assert_cmpuint (tlscert.extlen, ==, 0);
  /* Only one entry: the next walk reports end-of-buffer. */
  r_assert_cmpint (R_TLS_ERROR_EOB, ==,
      r_tls_parser_parse_certificate13_next (&parser, &tlscert));

  r_tls_parser_clear (&parser);
}
RTEST_END;

/* The body of a Certificate, and what comes after its first @n entries. The second entry is
 * often one that is cut short, which isn't the end of the list. */
static const struct { rboolean tls13; const rchar * body; ruint n; RTLSError end; } r_test_certificate_lists[] = {
  { FALSE, "000000",                          0, R_TLS_ERROR_EOB },
  { FALSE, "0000",                            0, R_TLS_ERROR_CORRUPT_RECORD },
  { FALSE, "00000000",                        0, R_TLS_ERROR_CORRUPT_RECORD },
  { FALSE, "0000050000023000",                1, R_TLS_ERROR_EOB },
  { FALSE, "000005000002300000",              0, R_TLS_ERROR_CORRUPT_RECORD },
  { FALSE, "0000060000023000",                0, R_TLS_ERROR_CORRUPT_RECORD },
  { FALSE, "000006000002300000",              1, R_TLS_ERROR_CORRUPT_RECORD },
  { FALSE, "00000700000230000000",            1, R_TLS_ERROR_CORRUPT_RECORD },
  { FALSE, "0000080000023000000001",          1, R_TLS_ERROR_CORRUPT_RECORD },
  { FALSE, "00000a00000230000000023000",      2, R_TLS_ERROR_EOB },
  { TRUE,  "00000000",                        0, R_TLS_ERROR_EOB },
  { TRUE,  "0000000000",                      0, R_TLS_ERROR_CORRUPT_RECORD },
  { TRUE,  "05000000",                        0, R_TLS_ERROR_CORRUPT_RECORD },
  { TRUE,  "000000050000023000",              0, R_TLS_ERROR_CORRUPT_RECORD },
  { TRUE,  "0000000700000230000001",          0, R_TLS_ERROR_CORRUPT_RECORD },
  { TRUE,  "0000000700000230000000",          1, R_TLS_ERROR_EOB },
  { TRUE,  "000000070000023000000000",        0, R_TLS_ERROR_CORRUPT_RECORD },
  { TRUE,  "000000080000023000000000",        1, R_TLS_ERROR_CORRUPT_RECORD },
  { TRUE,  "0000000a00000230000000000001",    1, R_TLS_ERROR_CORRUPT_RECORD },
  { TRUE,  "0000000b0000023000000000000130",  1, R_TLS_ERROR_CORRUPT_RECORD },
  { TRUE,  "0000000e0000023000000000000230000000", 2, R_TLS_ERROR_EOB },
};

RTEST_LOOP (rtls, certificate_list, RTEST_FAST, 0, R_N_ELEMENTS (r_test_certificate_lists))
{
  rboolean tls13 = r_test_certificate_lists[__i].tls13;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSCertificate cert = R_TLS_CERTIFICATE_INIT;
  RTLSError err;
  ruint8 rec[64], * body;
  rsize hdrsize, size;
  ruint n = 0;

  r_assert_cmpptr ((body = r_str_hex_mem (r_test_certificate_lists[__i].body, &size)), !=, NULL);
  r_assert_cmpint (r_tls_write_handshake (rec, sizeof (rec), &hdrsize, R_TLS_VERSION_TLS_1_2,
        R_TLS_HANDSHAKE_TYPE_CERTIFICATE, (ruint16) size), ==, R_TLS_ERROR_OK);
  r_memcpy (rec + hdrsize, body, size);
  r_free (body);
  r_assert_cmpint (r_tls_parser_init (&parser, rec, hdrsize + size), ==, R_TLS_ERROR_OK);

  while ((err = tls13 ? r_tls_parser_parse_certificate13_next (&parser, &cert) :
        r_tls_parser_parse_certificate_next (&parser, &cert)) == R_TLS_ERROR_OK) {
    r_assert_cmpuint (cert.len, ==, 2);
    n++;
  }
  r_assert_cmpint (err, ==, r_test_certificate_lists[__i].end);
  r_assert_cmpuint (n, ==, r_test_certificate_lists[__i].n);
  r_tls_parser_clear (&parser);
}
RTEST_END;

RTEST (rtls, write_parse_certificate_request13_roundtrip, RTEST_FAST)
{
  /* Build a TLS 1.3 CertificateRequest with a non-empty context and a
   * signature_algorithms list, then read the context and schemes back. */
  static const ruint8 ctx[] = { 0xa1, 0xb2, 0xc3, 0xd4 };
  static const RTLSSignatureScheme schemes[] = {
    R_TLS_SIGN_SCHEME_ECDSA_SECP256R1_SHA256, R_TLS_SIGN_SCHEME_RSA_PSS_SHA256 };
  ruint8 rec[64];
  rsize hssize = 0, bodylen = 0;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSCertReq13 req = { 0, NULL, 0, NULL };

  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_write_handshake (rec, sizeof (rec),
        &hssize, R_TLS_VERSION_TLS_1_3, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST, 0));
  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_write_hs_certificate_request13 (
        rec + hssize, sizeof (rec) - hssize, &bodylen, ctx, sizeof (ctx),
        schemes, R_N_ELEMENTS (schemes)));
  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_update_handshake_len (rec, sizeof (rec), (ruint16) bodylen));

  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_parser_init (&parser, rec, hssize + bodylen));
  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_parser_parse_certificate_request13 (&parser, &req));
  r_assert_cmpuint (req.contextlen, ==, sizeof (ctx));
  r_assert_cmpmem (req.context, ==, ctx, sizeof (ctx));
  r_assert_cmpuint (req.signschemecount, ==, R_N_ELEMENTS (schemes));
  r_assert_cmpuint (r_tls_cert_req13_sign_scheme (&req, 0), ==, schemes[0]);
  r_assert_cmpuint (r_tls_cert_req13_sign_scheme (&req, 1), ==, schemes[1]);

  r_tls_parser_clear (&parser);
}
RTEST_END;

RTEST (rtls, write_parse_certificate13_context_roundtrip, RTEST_FAST)
{
  /* A post-handshake Certificate echoes a non-empty context; the context reader
   * returns it and the entry walker still finds the leaf past it. */
  static const ruint8 ctx[] = { 0x11, 0x22, 0x33 };
  static const ruint8 der[] = { 0x30, 0x82, 0x01, 0x0a, 0xde, 0xad, 0xbe, 0xef };
  ruint8 rec[64];
  rsize hssize = 0, bodylen = 0;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSCertificate tlscert = R_TLS_CERTIFICATE_INIT;
  const ruint8 * rctx = NULL;
  ruint8 rctxlen = 0;

  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_write_handshake (rec, sizeof (rec),
        &hssize, R_TLS_VERSION_TLS_1_3, R_TLS_HANDSHAKE_TYPE_CERTIFICATE, 0));
  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_write_hs_certificate13 (
        rec + hssize, sizeof (rec) - hssize, &bodylen, ctx, sizeof (ctx),
        der, sizeof (der), NULL, 0));
  r_assert_cmpuint (bodylen, ==, 1 + sizeof (ctx) + 3 + (3 + sizeof (der) + 2));
  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_update_handshake_len (rec, sizeof (rec), (ruint16) bodylen));

  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_parser_init (&parser, rec, hssize + bodylen));
  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_parser_parse_certificate13_context (&parser, &rctx, &rctxlen));
  r_assert_cmpuint (rctxlen, ==, sizeof (ctx));
  r_assert_cmpmem (rctx, ==, ctx, sizeof (ctx));
  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_parser_parse_certificate13_first (&parser, &tlscert));
  r_assert_cmpuint (tlscert.len, ==, sizeof (der));
  r_assert_cmpmem (tlscert.cert, ==, der, sizeof (der));

  r_tls_parser_clear (&parser);
}
RTEST_END;

RTEST (rtls, write_parse_new_session_ticket13_roundtrip, RTEST_FAST)
{
  /* Build a TLS 1.3 NewSessionTicket around a stand-in ticket and read the
   * lifetime, age_add, nonce and ticket back with the 1.3 parser. */
  static const ruint8 nonce[] = { 0x00, 0x00 };
  static const ruint8 ticket[] = { 0x2c, 0x03, 0x5d, 0x82, 0x93, 0x59, 0xee };
  ruint8 rec[128];
  rsize hssize = 0, bodylen = 0;
  RTLSParser parser = R_TLS_PARSER_INIT;
  ruint32 lifetime = 0, age_add = 0, max_early = 0xffff;
  const ruint8 * np = NULL, * tp = NULL;
  ruint8 nlen = 0;
  ruint16 tlen = 0;

  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_write_handshake (rec, sizeof (rec),
        &hssize, R_TLS_VERSION_TLS_1_3, R_TLS_HANDSHAKE_TYPE_NEW_SESSION_TICKET, 0));
  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_write_hs_new_session_ticket13 (
        rec + hssize, sizeof (rec) - hssize, &bodylen, 30, 0xfad6aac5,
        nonce, sizeof (nonce), ticket, sizeof (ticket), 0));
  /* lifetime(4) + age_add(4) + nonce{1+2} + ticket{2+7} + ext<2>. */
  r_assert_cmpuint (bodylen, ==, 4 + 4 + (1 + 2) + (2 + sizeof (ticket)) + 2);
  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_update_handshake_len (rec, sizeof (rec), (ruint16) bodylen));

  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_parser_init (&parser, rec, hssize + bodylen));
  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_parser_parse_new_session_ticket13 (
        &parser, &lifetime, &age_add, &np, &nlen, &tp, &tlen, &max_early));
  r_assert_cmpuint (lifetime, ==, 30);
  r_assert_cmphex (age_add, ==, 0xfad6aac5);
  r_assert_cmpuint (nlen, ==, sizeof (nonce));
  r_assert_cmpmem (np, ==, nonce, sizeof (nonce));
  r_assert_cmpuint (tlen, ==, sizeof (ticket));
  r_assert_cmpmem (tp, ==, ticket, sizeof (ticket));
  r_assert_cmpuint (max_early, ==, 0);   /* no early_data extension */
  r_tls_parser_clear (&parser);

  /* With max_early_data set the ticket carries an early_data extension whose
   * max_early_data_size the parser surfaces. */
  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_write_hs_new_session_ticket13 (
        rec + hssize, sizeof (rec) - hssize, &bodylen, 30, 0xfad6aac5,
        nonce, sizeof (nonce), ticket, sizeof (ticket), 0x4000));
  /* ext<2> now holds one early_data extension: 2(type) + 2(len) + 4(size). */
  r_assert_cmpuint (bodylen, ==, 4 + 4 + (1 + 2) + (2 + sizeof (ticket)) + 2 + 8);
  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_update_handshake_len (rec, sizeof (rec), (ruint16) bodylen));
  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_parser_init (&parser, rec, hssize + bodylen));
  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_parser_parse_new_session_ticket13 (
        &parser, NULL, NULL, NULL, NULL, &tp, &tlen, &max_early));
  r_assert_cmpuint (tlen, ==, sizeof (ticket));
  r_assert_cmpmem (tp, ==, ticket, sizeof (ticket));
  r_assert_cmphex (max_early, ==, 0x4000);
  r_tls_parser_clear (&parser);

  /* A zero-length ticket is rejected (ticket<1..2^16-1>). */
  r_assert_cmpint (R_TLS_ERROR_INVAL, ==, r_tls_write_hs_new_session_ticket13 (
        rec, sizeof (rec), &bodylen, 30, 0, NULL, 0, ticket, 0, 0));
}
RTEST_END;

RTEST (rtls, parse_pre_shared_key_extension, RTEST_FAST)
{
  /* An OfferedPsks body: one identity (a 4-byte ticket + obfuscated age) and
   * its 32-byte binder, plus a psk_key_exchange_modes body. Exercise the parse
   * accessors against a hand-built extension. */
  static const ruint8 psk[] = {
    0x00, 0x0a,                             /* identities_length = 10 */
    0x00, 0x04, 0xde, 0xad, 0xbe, 0xef,     /* identity<4> */
    0x01, 0x02, 0x03, 0x04,                 /* obfuscated_ticket_age */
    0x00, 0x21, 0x20,                       /* binders_length=33, entry len=32 */
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
    0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
    0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7,
    0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf };
  static const ruint8 modes[] = { 0x02, 0x00, 0x01 };  /* psk_ke, psk_dhe_ke */
  RTLSHelloExt ext = R_TLS_HELLO_EXT_INIT;
  RTLSPskIdentity ident = R_TLS_PSK_IDENTITY_INIT;
  const ruint8 * binder = NULL;
  ruint8 binderlen = 0;

  ext.type = R_TLS_EXT_TYPE_PRE_SHARED_KEY;
  ext.data = psk;
  ext.len = sizeof (psk);

  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_hello_ext_psk_identity_first (&ext, &ident));
  r_assert_cmpuint (ident.len, ==, 4);
  r_assert_cmpmem (ident.identity, ==, "\xde\xad\xbe\xef", 4);
  r_assert_cmphex (ident.age, ==, 0x01020304);
  /* Only one identity. */
  r_assert_cmpint (R_TLS_ERROR_EOB, ==,
      r_tls_hello_ext_psk_identity_next (&ext, &ident));

  /* The binder transcript truncates at the binders-list length field. */
  r_assert_cmpptr (r_tls_hello_ext_psk_binders_start (&ext), ==, psk + 12);

  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_hello_ext_psk_binder (&ext, 0, &binder, &binderlen));
  r_assert_cmpuint (binderlen, ==, 32);
  r_assert_cmpmem (binder, ==, psk + 15, 32);
  /* No second binder. */
  r_assert_cmpint (R_TLS_ERROR_EOB, ==,
      r_tls_hello_ext_psk_binder (&ext, 1, &binder, &binderlen));

  ext.type = R_TLS_EXT_TYPE_PSK_KEY_EXCHANGE_MODES;
  ext.data = modes;
  ext.len = sizeof (modes);
  r_assert (r_tls_hello_ext_psk_ke_modes_contains (&ext,
        R_TLS_PSK_KE_MODE_PSK_DHE_KE));
  r_assert (r_tls_hello_ext_psk_ke_modes_contains (&ext,
        R_TLS_PSK_KE_MODE_PSK_KE));
  r_assert (!r_tls_hello_ext_psk_ke_modes_contains (&ext, 0x02));
}
RTEST_END;

RTEST (rtls, parse_dtls_certificate_request, RTEST_FAST)
{
  static const ruint8 pkt_dtls_certificate_request[] = {
    0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x32, 0x0d, 0x00, 0x00,
    0x26, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x26, 0x03, 0x01, 0x02, 0x40, 0x00, 0x1e, 0x06,
    0x01, 0x06, 0x02, 0x06, 0x03, 0x05, 0x01, 0x05, 0x02, 0x05, 0x03, 0x04, 0x01, 0x04, 0x02, 0x04,
    0x03, 0x03, 0x01, 0x03, 0x02, 0x03, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x03, 0x00, 0x00
  };

  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHandshakeType hstype;
  ruint32 hslen;
  RTLSCertReq req;

  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_parser_init (&parser,
        pkt_dtls_certificate_request, sizeof (pkt_dtls_certificate_request)));
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpuint (parser.version, ==, R_TLS_VERSION_DTLS_1_2);
  r_assert_cmpuint (parser.epoch, ==, 0);
  r_assert_cmpuint (parser.seqno, ==, 3);
  r_assert_cmpuint (parser.fragment.size, ==, 50);

  r_assert (r_tls_parser_dtls_is_complete_handshake_fragment (&parser));
  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_parser_parse_handshake (&parser, &hstype, &hslen));
  r_assert_cmpuint (hstype, ==, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST);
  r_assert_cmpuint (hslen, ==, 38);

  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_parser_parse_certificate_request (&parser, &req));

  r_assert_cmpuint (req.certtypecount, ==, 3);
  r_assert_cmphex (r_tls_cert_req_cert_type (&req, 0), ==, R_TLS_CLIENT_CERT_TYPE_RSA_SIGN);
  r_assert_cmphex (r_tls_cert_req_cert_type (&req, 1), ==, R_TLS_CLIENT_CERT_TYPE_DSS_SIGN);
  r_assert_cmphex (r_tls_cert_req_cert_type (&req, 2), ==, R_TLS_CLIENT_CERT_TYPE_ECDSA_SIGN);

  r_assert_cmpuint (req.signschemecount, ==, 15);
  r_assert_cmphex (r_tls_cert_req_sign_scheme (&req,  0), ==, R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA512);
  r_assert_cmphex (r_tls_cert_req_sign_scheme (&req,  1), ==, R_TLS_SIGN_SCHEME_DSA_SHA512);
  r_assert_cmphex (r_tls_cert_req_sign_scheme (&req,  2), ==, R_TLS_SIGN_SCHEME_ECDSA_SECP521R1_SHA512);
  r_assert_cmphex (r_tls_cert_req_sign_scheme (&req,  3), ==, R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA384);
  r_assert_cmphex (r_tls_cert_req_sign_scheme (&req,  4), ==, R_TLS_SIGN_SCHEME_DSA_SHA384);
  r_assert_cmphex (r_tls_cert_req_sign_scheme (&req,  5), ==, R_TLS_SIGN_SCHEME_ECDSA_SECP384R1_SHA384);
  r_assert_cmphex (r_tls_cert_req_sign_scheme (&req,  6), ==, R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA256);
  r_assert_cmphex (r_tls_cert_req_sign_scheme (&req,  7), ==, R_TLS_SIGN_SCHEME_DSA_SHA256);
  r_assert_cmphex (r_tls_cert_req_sign_scheme (&req,  8), ==, R_TLS_SIGN_SCHEME_ECDSA_SECP256R1_SHA256);
  r_assert_cmphex (r_tls_cert_req_sign_scheme (&req,  9), ==, R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA224);
  r_assert_cmphex (r_tls_cert_req_sign_scheme (&req, 10), ==, R_TLS_SIGN_SCHEME_DSA_SHA224);
  r_assert_cmphex (r_tls_cert_req_sign_scheme (&req, 11), ==, R_TLS_SIGN_SCHEME_ECDSA_SECP224R1_SHA224);
  r_assert_cmphex (r_tls_cert_req_sign_scheme (&req, 12), ==, R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA1);
  r_assert_cmphex (r_tls_cert_req_sign_scheme (&req, 13), ==, R_TLS_SIGN_SCHEME_DSA_SHA1);
  r_assert_cmphex (r_tls_cert_req_sign_scheme (&req, 14), ==, R_TLS_SIGN_SCHEME_ECDSA_SHA1);

  r_assert_cmpuint (req.cacount, ==, 0);

  r_tls_parser_clear (&parser);
}
RTEST_END;

static const ruint8 pkt_dtls_hello_done[] = {
  0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x0c, 0x0e, 0x00, 0x00,
  0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

RTEST (rtls, parse_dtls_hello_done, RTEST_FAST)
{
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHandshakeType hstype;
  ruint32 hslen;

  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_parser_init (&parser,
        pkt_dtls_hello_done, sizeof (pkt_dtls_hello_done)));
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpuint (parser.version, ==, R_TLS_VERSION_DTLS_1_2);
  r_assert_cmpuint (parser.epoch, ==, 0);
  r_assert_cmpuint (parser.seqno, ==, 4);
  r_assert_cmpuint (parser.fragment.size, ==, 12);

  r_assert (r_tls_parser_dtls_is_complete_handshake_fragment (&parser));
  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_parser_parse_handshake (&parser, &hstype, &hslen));
  r_assert_cmpuint (hstype, ==, R_TLS_HANDSHAKE_TYPE_SERVER_HELLO_DONE);
  r_assert_cmpuint (hslen, ==, 0);

  r_tls_parser_clear (&parser);
}
RTEST_END;

static const ruint8 pkt_tls_ccs[] = {
  0x14, 0x03, 0x03, 0x00, 0x01, 0x01
};
static const ruint8 pkt_dtls_ccs[] = {
  0x14, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x01, 0x01
};

RTEST (rtls, parse_dtls_change_cipher_spec, RTEST_FAST)
{
  RTLSParser parser = R_TLS_PARSER_INIT;

  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_parser_init (&parser,
        pkt_dtls_ccs, sizeof (pkt_dtls_ccs)));
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC);
  r_assert_cmpuint (parser.version, ==, R_TLS_VERSION_DTLS_1_2);
  r_assert_cmpuint (parser.epoch, ==, 0);
  r_assert_cmpuint (parser.seqno, ==, 4);
  r_assert_cmpuint (parser.fragment.size, ==, 1);
  r_assert_cmpuint (parser.fragment.data[0], ==, 1);

  r_tls_parser_clear (&parser);
}
RTEST_END;

RTEST (rtls, parse_dtls_new_session_ticket, RTEST_FAST)
{
  static const ruint8 pkt_dtls_new_session_ticket[] = {
    0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x01, 0xd2, 0x04, 0x00, 0x01,
    0xc6, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x01, 0xc6, 0x00, 0x00, 0x1c, 0x20, 0x01, 0xc0, 0x8a,
    0xb1, 0x5f, 0x2d, 0x9b, 0x5e, 0x2a, 0x3b, 0x67, 0x5a, 0x6f, 0xc6, 0x27, 0x6a, 0xab, 0xcb, 0xe3,
    0x9e, 0x04, 0xda, 0x78, 0xd4, 0x96, 0xc9, 0x03, 0xcb, 0x3b, 0xba, 0x6e, 0x56, 0x4b, 0x89, 0x28,
    0x5c, 0xdd, 0xdb, 0x2b, 0x26, 0xf4, 0xec, 0x37, 0xea, 0xbf, 0x06, 0xd6, 0xf4, 0xff, 0x56, 0x9c,
    0x4e, 0xd2, 0x36, 0x83, 0xac, 0x0a, 0xc9, 0xa1, 0x57, 0x88, 0x02, 0xf2, 0x83, 0xa7, 0x1b, 0xb6,
    0x1c, 0x36, 0x29, 0x4a, 0xaf, 0x37, 0x22, 0x13, 0xd5, 0xd7, 0x0f, 0xc9, 0x21, 0xd1, 0x52, 0xd1,
    0x17, 0x17, 0x09, 0x15, 0xba, 0x07, 0x3d, 0xf1, 0xce, 0xf6, 0x46, 0x70, 0x57, 0xea, 0xfd, 0xd3,
    0x9b, 0x1e, 0x2e, 0x0d, 0x81, 0x4e, 0xe2, 0x7e, 0xb0, 0x1b, 0xd7, 0xc9, 0x65, 0x1f, 0x8f, 0xa0,
    0xc9, 0x97, 0x0d, 0x6a, 0x44, 0xab, 0xe3, 0xc8, 0x9c, 0xf0, 0x1b, 0x3d, 0x74, 0x89, 0x06, 0x54,
    0xf1, 0xe3, 0x2b, 0x5e, 0xc1, 0x65, 0x25, 0xe4, 0xa0, 0xcd, 0x30, 0x91, 0x5e, 0xf2, 0x06, 0x99,
    0xe6, 0x5e, 0xdc, 0xca, 0x27, 0x85, 0x2e, 0x84, 0x50, 0x0b, 0x69, 0x28, 0xca, 0xab, 0xb8, 0x16,
    0xab, 0x21, 0xc1, 0x61, 0x7e, 0x2f, 0xd0, 0x17, 0x71, 0x7d, 0xd1, 0x28, 0x8e, 0x04, 0xf9, 0xbd,
    0xc2, 0xe3, 0x40, 0x6a, 0x81, 0x81, 0xe3, 0x1c, 0x84, 0x5e, 0x49, 0x76, 0x1b, 0xf3, 0xdf, 0xbd,
    0xe6, 0x70, 0x7b, 0x0d, 0x39, 0x18, 0x74, 0x76, 0xec, 0xd7, 0x20, 0x1a, 0x4c, 0x57, 0x8c, 0x24,
    0xbb, 0x95, 0xb8, 0x9e, 0xbf, 0xe3, 0xfd, 0x12, 0xf5, 0x6e, 0xde, 0x8d, 0x25, 0x06, 0x35, 0x93,
    0x5d, 0xb5, 0x67, 0x44, 0xda, 0x5e, 0x4c, 0x02, 0x2c, 0xda, 0xd2, 0x7b, 0x67, 0xd2, 0xbe, 0x3f,
    0x5d, 0xdc, 0x3a, 0xcb, 0x70, 0xfd, 0xa6, 0xf2, 0x53, 0x40, 0x35, 0x75, 0xc4, 0xfa, 0x45, 0xfc,
    0xa7, 0xd7, 0xbb, 0x45, 0x4d, 0xcf, 0x39, 0x0c, 0x36, 0x61, 0xf0, 0xd5, 0x5a, 0x7b, 0xae, 0x41,
    0xd3, 0x75, 0xba, 0xa3, 0x5f, 0x22, 0x3e, 0x41, 0xf9, 0x09, 0x20, 0x87, 0xea, 0x41, 0x23, 0x70,
    0x40, 0x5b, 0x06, 0xb5, 0x3b, 0xba, 0x5d, 0x8c, 0x1b, 0x63, 0x11, 0x43, 0x7a, 0xe1, 0xbf, 0xb9,
    0x57, 0x98, 0x66, 0x1a, 0x48, 0x34, 0xba, 0x23, 0x6f, 0x77, 0xa8, 0x05, 0xc8, 0x9e, 0xd1, 0x71,
    0xf8, 0x72, 0x5e, 0x03, 0xee, 0xa8, 0xdb, 0xf6, 0x8e, 0x45, 0xd4, 0xed, 0xe8, 0x65, 0x92, 0xb5,
    0xec, 0xf8, 0xe0, 0xf2, 0xe9, 0x36, 0x20, 0x31, 0x38, 0x54, 0x18, 0xb2, 0x50, 0x2c, 0x95, 0xf4,
    0xb4, 0x9e, 0x1e, 0xaa, 0x0c, 0x11, 0x08, 0xbf, 0x5f, 0x33, 0xc7, 0xab, 0x5a, 0xd4, 0x24, 0xa2,
    0xe1, 0xe5, 0xe4, 0xf9, 0x37, 0xba, 0x8e, 0xbe, 0xa0, 0xd3, 0x11, 0xdb, 0x2e, 0x4a, 0x91, 0x5b,
    0x99, 0xa0, 0x02, 0x78, 0x5c, 0xc7, 0x26, 0x8d, 0x73, 0x26, 0xfb, 0xde, 0x25, 0x79, 0x9f, 0x58,
    0xf9, 0xb8, 0xbe, 0xb2, 0x72, 0x61, 0xc8, 0xba, 0x75, 0xba, 0x83, 0xf9, 0x5e, 0xaf, 0xbc, 0xd6,
    0xc7, 0x1a, 0x27, 0x3e, 0xd2, 0x9e, 0xd9, 0x76, 0x69, 0x55, 0xbd, 0xd0, 0xd1, 0x90, 0xc0, 0xd0,
    0x61, 0x38, 0xb0, 0x50, 0x37, 0x26, 0x1d, 0x2a, 0x42, 0xf6, 0x40, 0x02, 0x7c, 0xb9, 0xea
  };
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHandshakeType hstype;
  ruint32 hslen, lifetime;
  ruint16 ticketsize;
  const ruint8 * ticket;

  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_parser_init (&parser,
        pkt_dtls_new_session_ticket, sizeof (pkt_dtls_new_session_ticket)));
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpuint (parser.version, ==, R_TLS_VERSION_DTLS_1_2);
  r_assert_cmpuint (parser.epoch, ==, 0);
  r_assert_cmpuint (parser.seqno, ==, 5);
  r_assert_cmpuint (parser.fragment.size, ==, 466);

  r_assert (r_tls_parser_dtls_is_complete_handshake_fragment (&parser));
  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_parser_parse_handshake (&parser, &hstype, &hslen));
  r_assert_cmpuint (hstype, ==, R_TLS_HANDSHAKE_TYPE_NEW_SESSION_TICKET);
  r_assert_cmpuint (hslen, ==, 454);

  r_assert_cmpint (r_tls_parser_parse_new_session_ticket (&parser, &lifetime,
        &ticket, &ticketsize), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (lifetime, ==, 7200);
  r_assert_cmpuint (ticketsize, ==, 448);
  r_assert_cmpptr (ticket, !=, NULL);

  r_tls_parser_clear (&parser);
}
RTEST_END;

RTEST (rtls, parse_dtls_certificate_verify, RTEST_FAST)
{
  static const ruint8 pkt_dtls_certificate_verify[] = {
    0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x58, 0x0f, 0x00, 0x00,
    0x4c, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4c, 0x06, 0x03, 0x00, 0x48, 0x30, 0x46, 0x02,
    0x21, 0x00, 0x8c, 0x05, 0xbf, 0xc6, 0x6d, 0xd6, 0x7f, 0x2e, 0xd7, 0x59, 0xbb, 0x89, 0x02, 0x89,
    0xd7, 0xb7, 0x61, 0x48, 0xa0, 0xa8, 0xb5, 0x89, 0x69, 0x60, 0x23, 0x2e, 0x5f, 0x15, 0x35, 0x57,
    0xd7, 0xce, 0x02, 0x21, 0x00, 0xb2, 0xca, 0x11, 0x2e, 0x14, 0xdb, 0xbd, 0x88, 0x6e, 0xaf, 0x59,
    0x50, 0x1a, 0xbc, 0x12, 0xeb, 0x0e, 0x02, 0xeb, 0xed, 0xe9, 0xca, 0xa8, 0xd3, 0xa6, 0x8b, 0xf3,
    0xd9, 0xb2, 0xc8, 0x69, 0xc8
  };
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHandshakeType hstype;
  ruint32 hslen;
  RTLSSignatureScheme sigscheme;
  ruint16 sigsize;
  const ruint8 * sig;

  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_parser_init (&parser,
        pkt_dtls_certificate_verify, sizeof (pkt_dtls_certificate_verify)));
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpuint (parser.version, ==, R_TLS_VERSION_DTLS_1_2);
  r_assert_cmpuint (parser.epoch, ==, 0);
  r_assert_cmpuint (parser.seqno, ==, 3);
  r_assert_cmpuint (parser.fragment.size, ==, 88);

  r_assert (r_tls_parser_dtls_is_complete_handshake_fragment (&parser));
  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_parser_parse_handshake (&parser, &hstype, &hslen));
  r_assert_cmpuint (hstype, ==, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_VERIFY);
  r_assert_cmpuint (hslen, ==, 76);

  r_assert_cmpint (r_tls_parser_parse_certificate_verify (&parser, &sigscheme,
        &sig, &sigsize), ==, R_TLS_ERROR_OK);
  r_assert_cmphex (sigscheme, ==, R_TLS_SIGN_SCHEME_ECDSA_SECP521R1_SHA512);
  r_assert_cmpuint (sigsize, ==, 72);
  r_assert_cmpptr (sig, !=, NULL);

  r_tls_parser_clear (&parser);
}
RTEST_END;

RTEST (rtls, parse_dtls_multiple, RTEST_FAST)
{
  static const ruint8 pkt_dtls_multiple[] = {
    0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4e, 0x02, 0x00, 0x00,
    0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x42, 0xfe, 0xfd, 0x36, 0xa8, 0x50, 0xac, 0x7b,
    0x7d, 0x7f, 0x50, 0x37, 0x04, 0x36, 0x7b, 0x25, 0xd1, 0x18, 0x3b, 0x00, 0x28, 0x77, 0x02, 0xec,
    0x70, 0xb1, 0x9f, 0x6a, 0xf2, 0xc8, 0xbe, 0x0a, 0x5f, 0x2a, 0x63, 0x00, 0xc0, 0x2f, 0x00, 0x00,
    0x1a, 0xff, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0b, 0x00, 0x04, 0x03, 0x00, 0x01, 0x02, 0x00, 0x23,
    0x00, 0x00, 0x00, 0x0e, 0x00, 0x05, 0x00, 0x02, 0x00, 0x01, 0x00,

    /* Skipped two records (CERTIFICATE and Server KEY EXCHANGE) because of size */

    0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x32, 0x0d, 0x00, 0x00,
    0x26, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x26, 0x03, 0x01, 0x02, 0x40, 0x00, 0x1e, 0x06,
    0x01, 0x06, 0x02, 0x06, 0x03, 0x05, 0x01, 0x05, 0x02, 0x05, 0x03, 0x04, 0x01, 0x04, 0x02, 0x04,
    0x03, 0x03, 0x01, 0x03, 0x02, 0x03, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x03, 0x00, 0x00,

    0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x0c, 0x0e, 0x00, 0x00,
    0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
  };
  RTLSParser parser = R_TLS_PARSER_INIT;

  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_parser_init (&parser,
        pkt_dtls_multiple, sizeof (pkt_dtls_multiple)));
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmphex (parser.version, ==, R_TLS_VERSION_DTLS_1_2);
  r_assert_cmpuint (parser.epoch, ==, 0);
  r_assert_cmpuint (parser.seqno, ==, 0);
  r_assert_cmpuint (parser.fragment.size, ==, 78);
  r_assert_cmpuint (parser.recsize, ==, 91);

  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_parser_init_next (&parser, NULL));
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmphex (parser.version, ==, R_TLS_VERSION_DTLS_1_2);
  r_assert_cmpuint (parser.epoch, ==, 0);
  r_assert_cmpuint (parser.seqno, ==, 3);
  r_assert_cmpuint (parser.fragment.size, ==, 50);
  r_assert_cmpuint (parser.recsize, ==, 63);

  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_parser_init_next (&parser, NULL));
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmphex (parser.version, ==, R_TLS_VERSION_DTLS_1_2);
  r_assert_cmpuint (parser.epoch, ==, 0);
  r_assert_cmpuint (parser.seqno, ==, 4);
  r_assert_cmpuint (parser.fragment.size, ==, 12);
  r_assert_cmpuint (parser.recsize, ==, 25);

  r_assert_cmpint (R_TLS_ERROR_EOB, ==, r_tls_parser_init_next (&parser, NULL));
  r_tls_parser_clear (&parser);
}
RTEST_END;

RTEST (rtls, parse_dtls_alert, RTEST_FAST)
{
  static const ruint8 pkt_dtls_alert[] = {
    0x15, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x02, 0x32
  };

  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSAlertLevel lvl;
  RTLSAlertType typ;

  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_parser_init (&parser,
        pkt_dtls_alert, sizeof (pkt_dtls_alert)));
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_ALERT);
  r_assert_cmphex (parser.version, ==, R_TLS_VERSION_DTLS_1_2);
  r_assert_cmpuint (parser.epoch, ==, 0);
  r_assert_cmpuint (parser.seqno, ==, 1);
  r_assert_cmpuint (parser.recsize, ==, 15);
  r_assert_cmpuint (parser.fragment.size, ==, 2);

  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_parser_parse_alert (&parser, &lvl, &typ));
  r_assert_cmphex (lvl, ==, R_TLS_ALERT_LEVEL_FATAL);
  r_assert_cmphex (typ, ==, R_TLS_ALERT_TYPE_DECODE_ERROR);

  r_assert_cmpint (R_TLS_ERROR_EOB, ==, r_tls_parser_init_next (&parser, NULL));
  r_tls_parser_clear (&parser);
}
RTEST_END;

RTEST (rtls, parse_dtls_client_key_exchange_rsa, RTEST_FAST)
{
  static const ruint8 pkt_dtls_cli_key_exch_rsa[] = {
    0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0b, 0x01, 0x0e, 0x10, 0x00, 0x01,
    0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x01, 0x00, 0x4e, 0xa0, 0x0a, 0x97, 0x33,
    0x3a, 0xd7, 0x8c, 0x76, 0x4b, 0x89, 0xf3, 0xed, 0xf6, 0xb8, 0x54, 0x35, 0xf0, 0x04, 0x1b, 0x5b,
    0x05, 0xba, 0x20, 0x4e, 0x90, 0x56, 0x84, 0x3b, 0x12, 0x1c, 0x0d, 0x37, 0x16, 0xc9, 0x1a, 0x43,
    0x72, 0x63, 0xf1, 0x18, 0xcf, 0xe2, 0x43, 0x2e, 0x9f, 0xef, 0x0b, 0x77, 0xfd, 0x05, 0x9b, 0x56,
    0x20, 0x13, 0x4d, 0xf9, 0x36, 0xa6, 0x65, 0xc0, 0x6b, 0x66, 0x22, 0xb1, 0x74, 0x8e, 0x23, 0x4a,
    0x5f, 0xb4, 0xf5, 0x77, 0x5c, 0xf9, 0xb6, 0x6f, 0x44, 0x77, 0x49, 0xb1, 0x52, 0x16, 0xf2, 0x05,
    0x44, 0x8c, 0x03, 0xcf, 0xc3, 0xf9, 0x6d, 0xe2, 0xd1, 0x06, 0x96, 0x2a, 0xbe, 0xb1, 0x3d, 0xd7,
    0xf6, 0xf6, 0x6b, 0x71, 0xf3, 0xcb, 0x19, 0x0b, 0xb2, 0x2f, 0x52, 0x12, 0x97, 0x5a, 0xfc, 0x02,
    0x05, 0xa1, 0xcd, 0x59, 0x71, 0xa1, 0x19, 0x30, 0xf1, 0x68, 0x37, 0xa7, 0xf1, 0x9a, 0x8c, 0xcc,
    0x52, 0xc7, 0x12, 0x09, 0x37, 0x7a, 0x67, 0xe4, 0x5e, 0xb4, 0xe7, 0x43, 0xc4, 0x2e, 0x0a, 0xa6,
    0xd4, 0xaa, 0x67, 0xde, 0xc2, 0x16, 0x2e, 0x85, 0x18, 0x30, 0xf6, 0x31, 0x99, 0xe6, 0x3b, 0x7c,
    0x23, 0x5f, 0xe8, 0xe7, 0xb0, 0x6c, 0xda, 0xe8, 0xcd, 0x66, 0xe2, 0x84, 0x76, 0xcc, 0x6c, 0xde,
    0x42, 0xce, 0xb1, 0x98, 0x25, 0x10, 0x14, 0xbe, 0x79, 0xf4, 0x1e, 0xad, 0x5f, 0xbd, 0xc8, 0x8e,
    0x2d, 0x63, 0x28, 0x12, 0xca, 0x83, 0x18, 0x67, 0xbf, 0x6e, 0xa7, 0xeb, 0x57, 0xcb, 0x79, 0x6a,
    0x6f, 0x9b, 0x5e, 0x75, 0x3c, 0xd2, 0xa3, 0x7a, 0x5c, 0x99, 0xad, 0xd3, 0x77, 0x14, 0x47, 0x26,
    0x96, 0x99, 0x6f, 0x77, 0xef, 0x00, 0x51, 0xc0, 0x1e, 0x2f, 0x7f, 0x57, 0xdc, 0x65, 0x69, 0x8c,
    0x0d, 0x95, 0x10, 0x3a, 0x2e, 0x00, 0xaf, 0x9f, 0xab, 0xf1, 0x5b,
  };
  RTLSParser parser = R_TLS_PARSER_INIT;
  rsize size;
  const ruint8 * enc_pre_master_secret;

  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_parser_init (&parser, pkt_dtls_cli_key_exch_rsa, sizeof (pkt_dtls_cli_key_exch_rsa)));
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpuint (parser.version, ==, R_TLS_VERSION_DTLS_1_2);
  r_assert_cmpuint (parser.epoch, ==, 0);
  r_assert_cmpuint (parser.seqno, ==, 11);
  r_assert_cmpuint (parser.recsize, ==, sizeof (pkt_dtls_cli_key_exch_rsa));
  r_assert_cmpuint (parser.fragment.size, ==, 270);

  r_assert_cmpint (r_tls_parser_parse_client_key_exchange_rsa (&parser,
        &enc_pre_master_secret, &size), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr (enc_pre_master_secret, !=, NULL);
  r_assert_cmpuint (size, ==, 256);

  r_assert_cmpint (R_TLS_ERROR_EOB, ==, r_tls_parser_init_next (&parser, NULL));
  r_tls_parser_clear (&parser);
}
RTEST_END;

static const struct {
  rsize keybytes;
  rboolean prefix;      /* SSL 3.0 clients leave it out (RFC 5246 7.4.7.1) */
} r_test_rsa_key_exchanges[] = {
  { 128, TRUE }, { 256, TRUE }, { 257, TRUE }, { 384, TRUE }, { 512, TRUE }, { 1024, TRUE },
  { 128, FALSE }, { 256, FALSE }, { 384, FALSE }, { 512, FALSE },
};

RTEST_LOOP (rtls, parse_client_key_exchange_rsa_sizes, RTEST_FAST, 0, R_N_ELEMENTS (r_test_rsa_key_exchanges))
{
  const rsize keybytes = r_test_rsa_key_exchanges[__i].keybytes;
  const rsize prefix = r_test_rsa_key_exchanges[__i].prefix ? sizeof (ruint16) : 0;
  RTLSParser parser = R_TLS_PARSER_INIT;
  ruint8 rec[1100];
  const ruint8 * encpms;
  rsize hs, size;

  r_assert_cmpint (r_tls_write_handshake (rec, sizeof (rec), &hs, R_TLS_VERSION_TLS_1_2,
        R_TLS_HANDSHAKE_TYPE_CLIENT_KEY_EXCHANGE, (ruint16) (prefix + keybytes)), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (hs + prefix + keybytes, <=, sizeof (rec));
  if (prefix > 0)
    r_store_be16 (rec + hs, (ruint16) keybytes);
  r_memset (rec + hs + prefix, 0x5a, keybytes);

  r_assert_cmpint (r_tls_parser_init (&parser, rec, hs + prefix + keybytes), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_client_key_exchange_rsa (&parser, &encpms, &size), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (size, ==, keybytes);
  r_assert_cmpptr (encpms, ==, parser.fragment.data + R_TLS_HS_HDR_SIZE + prefix);
  r_tls_parser_clear (&parser);
}
RTEST_END;

static const struct { RTLSVersion version; ruint8 bodysize; } r_test_short_hellos[] = {
  { R_TLS_VERSION_TLS_1_2, 0 }, { R_TLS_VERSION_TLS_1_2, 1 }, { R_TLS_VERSION_TLS_1_2, 2 },
  { R_TLS_VERSION_TLS_1_2, 34 },
  { R_TLS_VERSION_DTLS_1_2, 0 }, { R_TLS_VERSION_DTLS_1_2, 1 }, { R_TLS_VERSION_DTLS_1_2, 2 },
  { R_TLS_VERSION_DTLS_1_2, 34 },
};

/* A hello that ends before what it must have. */
RTEST_LOOP (rtls, parse_short_hello, RTEST_FAST, 0, R_N_ELEMENTS (r_test_short_hellos))
{
  static const RTLSHandshakeType types[] = {
    R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO, R_TLS_HANDSHAKE_TYPE_SERVER_HELLO,
  };
  const RTLSVersion version = r_test_short_hellos[__i].version;
  const ruint8 bodysize = r_test_short_hellos[__i].bodysize;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHelloMsg msg;
  ruint8 rec[64] = { 0 };
  rsize hs, i;

  for (i = 0; i < R_N_ELEMENTS (types); i++) {
    if (r_tls_version_is_dtls (version))
      r_assert_cmpint (r_dtls_write_handshake (rec, sizeof (rec), &hs, version, types[i], bodysize,
            0, 0, 0, 0, bodysize), ==, R_TLS_ERROR_OK);
    else
      r_assert_cmpint (r_tls_write_handshake (rec, sizeof (rec), &hs, version, types[i], bodysize),
          ==, R_TLS_ERROR_OK);
    r_assert_cmpint (r_tls_parser_init (&parser, rec, hs + bodysize), ==, R_TLS_ERROR_OK);
    r_assert_cmpint (r_tls_parser_parse_hello (&parser, &msg), ==, R_TLS_ERROR_CORRUPT_RECORD);
    r_tls_parser_clear (&parser);
  }
}
RTEST_END;

/* What comes before the extensions in each of the messages that end with some. */
static const struct {
  RTLSHandshakeType type;
  ruint8 body[48];
  rsize size;
} r_test_tls_ext_messages[] = {
  { R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO, { 0x03, 0x03, [35] = 0x00, 0x02, 0x13, 0x01, 0x01, 0x00 }, 41 },
  { R_TLS_HANDSHAKE_TYPE_SERVER_HELLO, { 0x03, 0x03, [35] = 0x13, 0x01, 0x00 }, 38 },
  { R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST, { 0x00 }, 1 },
  { R_TLS_HANDSHAKE_TYPE_NEW_SESSION_TICKET, { [9] = 0x00, 0x01, 0x17 }, 12 },
  { R_TLS_HANDSHAKE_TYPE_CERTIFICATE, { [6] = 0x01, 0x17 }, 8 },
};

static const struct {
  ruint8 data[10];
  rsize size;
  RTLSError err;
} r_test_tls_ext_blocks[] = {
  { { 0x00, 0x08, 0xfa, 0xfa, 0x00, 0x00, 0xfa, 0xfb, 0x00, 0x00 }, 10, R_TLS_ERROR_OK },
  { { 0x00, 0x08, 0x00, 0x17, 0x00, 0x00, 0x00, 0x17, 0x00, 0x00 }, 10, R_TLS_ERROR_ILLEGAL_PARAMETER },
  { { 0x00 }, 1, R_TLS_ERROR_CORRUPT_RECORD },
  { { 0x00, 0x03, 0xfa, 0xfa, 0x00 }, 5, R_TLS_ERROR_CORRUPT_RECORD },
  { { 0x00, 0x04, 0xfa, 0xfa, 0x00, 0x01 }, 6, R_TLS_ERROR_CORRUPT_RECORD },
  { { 0x00, 0x05, 0xfa, 0xfa, 0x00, 0x00, 0x00 }, 7, R_TLS_ERROR_CORRUPT_RECORD },
  { { 0x00, 0x04, 0xfa, 0xfa, 0x00, 0x00, 0x00 }, 7, R_TLS_ERROR_CORRUPT_RECORD },
  { { 0x00, 0x05, 0xfa, 0xfa, 0x00, 0x00 }, 6, R_TLS_ERROR_CORRUPT_RECORD },
};

/* Extensions that aren't the end of their message, or of which one isn't all there or is
 * there twice. */
RTEST_LOOP (rtls, parse_extension_blocks, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ext_messages) * R_N_ELEMENTS (r_test_tls_ext_blocks))
{
  rsize msg = (rsize) __i / R_N_ELEMENTS (r_test_tls_ext_blocks), size = r_test_tls_ext_messages[msg].size;
  rsize block = (rsize) __i % R_N_ELEMENTS (r_test_tls_ext_blocks), hs;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSCertificate cert = R_TLS_CERTIFICATE_INIT;
  RTLSCertReq13 req;
  RTLSHelloMsg hello;
  RTLSError err;
  ruint8 rec[128];

  r_assert_cmpint (r_tls_write_handshake (rec, sizeof (rec), &hs, R_TLS_VERSION_TLS_1_2,
        r_test_tls_ext_messages[msg].type, (ruint16) (size + r_test_tls_ext_blocks[block].size)), ==, R_TLS_ERROR_OK);
  r_memcpy (rec + hs, r_test_tls_ext_messages[msg].body, size);
  r_memcpy (rec + hs + size, r_test_tls_ext_blocks[block].data, r_test_tls_ext_blocks[block].size);
  size += r_test_tls_ext_blocks[block].size;
  if (r_test_tls_ext_messages[msg].type == R_TLS_HANDSHAKE_TYPE_CERTIFICATE)
    rec[hs + 3] = (ruint8) (size - 4);        /* the length of its list */

  r_assert_cmpint (r_tls_parser_init (&parser, rec, hs + size), ==, R_TLS_ERROR_OK);
  switch (r_test_tls_ext_messages[msg].type) {
    case R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST:
      err = r_tls_parser_parse_certificate_request13 (&parser, &req);
      break;
    case R_TLS_HANDSHAKE_TYPE_NEW_SESSION_TICKET:
      err = r_tls_parser_parse_new_session_ticket13 (&parser, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
      break;
    case R_TLS_HANDSHAKE_TYPE_CERTIFICATE:
      while ((err = r_tls_parser_parse_certificate13_next (&parser, &cert)) == R_TLS_ERROR_OK);
      if (err == R_TLS_ERROR_EOB)
        err = R_TLS_ERROR_OK;
      break;
    default:
      err = r_tls_parser_parse_hello (&parser, &hello);
      break;
  }
  r_assert_cmpint (err, ==, r_test_tls_ext_blocks[block].err);
  r_tls_parser_clear (&parser);
}
RTEST_END;

RTEST (rtls, parse_dtls_finished, RTEST_FAST)
{
  static const ruint8 pkt_dtls_finished[] = {
    0x16, 0xfe, 0xfd, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18,
    0x14, 0x00, 0x00, 0x0c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x7b, 0xa5, 0x9f, 0x35,
    0xf3, 0x2a, 0x8e, 0xf2, 0xbe, 0x47, 0x3d, 0x20,
  };
  RTLSParser parser = R_TLS_PARSER_INIT;
  const ruint8 * verify_data;
  rsize size;

  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_parser_init (&parser, pkt_dtls_finished, sizeof (pkt_dtls_finished)));
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpuint (parser.version, ==, R_TLS_VERSION_DTLS_1_2);
  r_assert_cmpuint (parser.epoch, ==, 1);
  r_assert_cmpuint (parser.seqno, ==, 0);
  r_assert_cmpuint (parser.recsize, ==, sizeof (pkt_dtls_finished));
  r_assert_cmpuint (parser.fragment.size, ==, 24);

  r_assert_cmpint (r_tls_parser_parse_finished (&parser, &verify_data, &size),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (size, ==, 12);

  r_tls_parser_clear (&parser);
}
RTEST_END;

RTEST (rtls, pkt_dtls_finished_encrypted, RTEST_FAST)
{
  static const ruint8 pkt_dtls_finished[] = {
    0x16, 0xfe, 0xfd, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x9d, 0x96, 0x76,
    0xcd, 0xa1, 0x00, 0x53, 0x13, 0xc7, 0x0a, 0x0d, 0x15, 0xb8, 0x5e, 0xab, 0x98, 0x15, 0x8c, 0xd7,
    0x2e, 0x1f, 0x1d, 0x58, 0xb2, 0x34, 0x3a, 0x41, 0x90, 0x28, 0xd0, 0x4b, 0x25, 0x1d, 0x26, 0xd8,
    0xb6, 0xc8, 0x1a, 0xdc, 0x53, 0x7e, 0x37, 0xd8, 0x75, 0xc8, 0x97, 0xcd, 0x8e, 0xe4, 0xdc, 0xe0,
    0xd3, 0xc9, 0x73, 0x94, 0x43, 0x3d, 0xb8, 0x83, 0xf7, 0xbb, 0x41, 0x63, 0x74,
  };
  static const ruint8 aes_128_cbc_key[] = {
    0x55, 0x31, 0xc8, 0xfe, 0x41, 0x64, 0x94, 0x1d, 0xdd, 0xbd, 0x51, 0x25, 0x24, 0x28, 0xbf, 0xe5
  };
  static const ruint8 sha1_mac_key[] = {
    0xe3, 0xc1, 0x7b, 0x6a, 0x6a, 0x06, 0x31, 0x96, 0xba, 0xc4, 0x26, 0x4a, 0xea, 0x99, 0x26, 0x12,
    0x4a, 0x4b, 0xe3, 0x2f
  };
  RTLSParser parser = R_TLS_PARSER_INIT;
  const ruint8 * verify_data;
  rsize size;
  RCryptoCipher * cipher;
  RHmac * hmac;

  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_parser_init (&parser, pkt_dtls_finished, sizeof (pkt_dtls_finished)));
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpuint (parser.version, ==, R_TLS_VERSION_DTLS_1_2);
  r_assert_cmpuint (parser.epoch, ==, 1);
  r_assert_cmpuint (parser.seqno, ==, 0);
  r_assert_cmpuint (parser.recsize, ==, sizeof (pkt_dtls_finished));
  r_assert_cmpuint (parser.fragment.size, ==, 64);
  r_assert_cmpuint (parser.recsize, ==, R_DTLS_RECORD_HDR_SIZE + parser.fragment.size);

  r_assert_cmpptr ((cipher = r_cipher_aes_128_cbc_new (aes_128_cbc_key)), !=, NULL);
  r_assert_cmpptr ((hmac = r_hmac_new (R_MSG_DIGEST_TYPE_SHA1, sha1_mac_key, sizeof (sha1_mac_key))), !=, NULL);

  r_assert_cmpint (r_tls_parser_decrypt (&parser, cipher, hmac, FALSE, NULL),
      ==, R_TLS_ERROR_OK);

  r_assert_cmpint (r_tls_parser_parse_finished (&parser, &verify_data, &size),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (size, ==, 12);

  r_assert_cmpuint (parser.fragment.size, ==, 24);
  r_assert_cmpuint (parser.recsize, ==, sizeof (pkt_dtls_finished) - 40);
  /* 40 = 16 (IV size) + 20 (MAC size) + 4 (padding) */
  r_assert_cmpuint (parser.recsize, ==, R_DTLS_RECORD_HDR_SIZE + parser.fragment.size);

  r_crypto_cipher_unref (cipher);
  r_hmac_free (hmac);
  r_tls_parser_clear (&parser);
}
RTEST_END;

/* RFC 7905 TLS 1.2 record round-trip: encrypt a plaintext record with the
 * ChaCha20-Poly1305 AEAD (no explicit nonce, 12-byte fixed IV XOR seq) and
 * recover it through the parser decrypt path. A tampered ciphertext byte
 * must fail authentication. */
RTEST (rtls, tls12_chacha20_poly1305_record_roundtrip, RTEST_FAST)
{
  static const ruint8 key[R_CHACHA20POLY1305_KEY_SIZE] = {
    0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
    0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f
  };
  static const ruint8 fixediv[R_CHACHA20POLY1305_NONCE_SIZE] = {
    0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47
  };
  static const ruint8 appdata[] = {
    'h', 'e', 'l', 'l', 'o', ' ', 'c', 'h', 'a', 'c', 'h', 'a'
  };
  RCryptoCipher * enc, * dec;
  RBuffer * plainbuf, * record;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RTLSParser parser = R_TLS_PARSER_INIT;
  ruint8 * p;

  r_assert_cmpptr ((enc = r_cipher_chacha20_poly1305_new (key)), !=, NULL);

  /* Build a plaintext record: hdr(type, version, length) || fragment. */
  r_assert_cmpptr ((plainbuf = r_buffer_new_alloc (NULL,
          R_TLS_RECORD_HDR_SIZE + sizeof (appdata), NULL)), !=, NULL);
  r_assert (r_buffer_map (plainbuf, &info, R_MEM_MAP_WRITE));
  p = info.data;
  p[0] = R_TLS_CONTENT_TYPE_APPLICATION_DATA;
  p[1] = (R_TLS_VERSION_TLS_1_2 >> 8) & 0xff;
  p[2] = (R_TLS_VERSION_TLS_1_2     ) & 0xff;
  p[3] = (sizeof (appdata) >> 8) & 0xff;
  p[4] = (sizeof (appdata)     ) & 0xff;
  r_memcpy (p + R_TLS_RECORD_HDR_SIZE, appdata, sizeof (appdata));
  r_buffer_unmap (plainbuf, &info);

  r_assert_cmpptr ((record = r_tls_encrypt_buffer_aead (plainbuf, 0, enc, fixediv)),
      !=, NULL);
  r_buffer_unref (plainbuf);

  /* The record is hdr || ciphertext || tag with no explicit nonce. */
  r_assert (r_buffer_map (record, &info, R_MEM_MAP_READ));
  r_assert_cmpuint (info.size, ==,
      R_TLS_RECORD_HDR_SIZE + sizeof (appdata) + R_CHACHA20POLY1305_TAG_SIZE);
  r_buffer_unmap (record, &info);

  r_assert_cmpint (r_tls_parser_init_buffer (&parser, record), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_APPLICATION_DATA);
  r_assert_cmpptr ((dec = r_cipher_chacha20_poly1305_new (key)), !=, NULL);
  r_assert_cmpint (r_tls_parser_decrypt (&parser, dec, NULL, FALSE, fixediv),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.fragment.size, ==, sizeof (appdata));
  r_assert_cmpint (r_memcmp (parser.fragment.data, appdata, sizeof (appdata)), ==, 0);
  r_tls_parser_clear (&parser);

  /* Flip a ciphertext byte: authentication must fail. */
  r_assert (r_buffer_map (record, &info, R_MEM_MAP_RW));
  info.data[R_TLS_RECORD_HDR_SIZE] ^= 0x01;
  r_buffer_unmap (record, &info);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, record), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_decrypt (&parser, dec, NULL, FALSE, fixediv),
      ==, R_TLS_ERROR_INVALID_MAC);
  r_tls_parser_clear (&parser);

  r_crypto_cipher_unref (enc);
  r_crypto_cipher_unref (dec);
  r_buffer_unref (record);
}
RTEST_END;

/* PRF test vectors taken from IETF mailing list,
 * email from Joseph Birr-Pixton <jbp at ncipher.com> */
RTEST (rtls, prf_sha224, RTEST_FAST)
{
  const ruint8 secret[] = {
    0xe1, 0x88, 0x28, 0x74, 0x03, 0x52, 0xb5, 0x30, 0xd6, 0x9b, 0x34, 0xc6, 0x59, 0x7d, 0xea, 0x2e
  };
  const ruint8 seed[] = {
    0xf5, 0xa3, 0xfe, 0x6d, 0x34, 0xe2, 0xe2, 0x85, 0x60, 0xfd, 0xca, 0xf6, 0x82, 0x3f, 0x90, 0x91
  };
  const rchar label[] = "test label";
  const ruint8 expected[] = {
    0x22, 0x4d, 0x8a, 0xf3, 0xc0, 0x45, 0x33, 0x93, 0xa9, 0x77, 0x97, 0x89, 0xd2, 0x1c, 0xf7, 0xda,
    0x5e, 0xe6, 0x2a, 0xe6, 0xb6, 0x17, 0x87, 0x3d, 0x48, 0x94, 0x28, 0xef, 0xc8, 0xdd, 0x58, 0xd1,
    0x56, 0x6e, 0x70, 0x29, 0xe2, 0xca, 0x3a, 0x5e, 0xcd, 0x35, 0x5d, 0xc6, 0x4d, 0x4d, 0x92, 0x7e,
    0x2f, 0xbd, 0x78, 0xc4, 0x23, 0x3e, 0x86, 0x04, 0xb1, 0x47, 0x49, 0xa7, 0x7a, 0x92, 0xa7, 0x0f,
    0xdd, 0xf6, 0x14, 0xbc, 0x0d, 0xf6, 0x23, 0xd7, 0x98, 0x60, 0x4e, 0x4c, 0xa5, 0x51, 0x27, 0x94,
    0xd8, 0x02, 0xa2, 0x58, 0xe8, 0x2f, 0x86, 0xcf
  };
  ruint8 * actual = r_alloca0 (sizeof (expected));

  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_1_2_prf_sha224 (actual, sizeof (expected), secret, sizeof (secret),
        (const ruint8 *)label, (rsize)r_strlen (label), seed, sizeof (seed),
        NULL));
  r_assert_cmpmem (actual, ==, expected, sizeof (expected));
}
RTEST_END;

RTEST (rtls, prf_sha256, RTEST_FAST)
{
  const ruint8 secret[] = {
    0x9b, 0xbe, 0x43, 0x6b, 0xa9, 0x40, 0xf0, 0x17, 0xb1, 0x76, 0x52, 0x84, 0x9a, 0x71, 0xdb, 0x35
  };
  const ruint8 seed[] = {
    0xa0, 0xba, 0x9f, 0x93, 0x6c, 0xda, 0x31, 0x18, 0x27, 0xa6, 0xf7, 0x96, 0xff, 0xd5, 0x19, 0x8c
  };
  const rchar label[] = "test label";
  const ruint8 expected[] = {
    0xe3, 0xf2, 0x29, 0xba, 0x72, 0x7b, 0xe1, 0x7b, 0x8d, 0x12, 0x26, 0x20, 0x55, 0x7c, 0xd4, 0x53,
    0xc2, 0xaa, 0xb2, 0x1d, 0x07, 0xc3, 0xd4, 0x95, 0x32, 0x9b, 0x52, 0xd4, 0xe6, 0x1e, 0xdb, 0x5a,
    0x6b, 0x30, 0x17, 0x91, 0xe9, 0x0d, 0x35, 0xc9, 0xc9, 0xa4, 0x6b, 0x4e, 0x14, 0xba, 0xf9, 0xaf,
    0x0f, 0xa0, 0x22, 0xf7, 0x07, 0x7d, 0xef, 0x17, 0xab, 0xfd, 0x37, 0x97, 0xc0, 0x56, 0x4b, 0xab,
    0x4f, 0xbc, 0x91, 0x66, 0x6e, 0x9d, 0xef, 0x9b, 0x97, 0xfc, 0xe3, 0x4f, 0x79, 0x67, 0x89, 0xba,
    0xa4, 0x80, 0x82, 0xd1, 0x22, 0xee, 0x42, 0xc5, 0xa7, 0x2e, 0x5a, 0x51, 0x10, 0xff, 0xf7, 0x01,
    0x87, 0x34, 0x7b, 0x66
  };
  ruint8 * actual = r_alloca0 (sizeof (expected));

  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_1_2_prf_sha256 (actual, sizeof (expected), secret, sizeof (secret),
        (const ruint8 *)label, (rsize)r_strlen (label), seed, sizeof (seed),
        NULL));
  r_assert_cmpmem (actual, ==, expected, sizeof (expected));
}
RTEST_END;

RTEST (rtls, prf_sha384, RTEST_FAST)
{
  const ruint8 secret[] = {
    0xb8, 0x0b, 0x73, 0x3d, 0x6c, 0xee, 0xfc, 0xdc, 0x71, 0x56, 0x6e, 0xa4, 0x8e, 0x55, 0x67, 0xdf
  };
  const ruint8 seed[] = {
    0xcd, 0x66, 0x5c, 0xf6, 0xa8, 0x44, 0x7d, 0xd6, 0xff, 0x8b, 0x27, 0x55, 0x5e, 0xdb, 0x74, 0x65
  };
  const rchar label[] = "test label";
  const ruint8 expected[] = {
    0x7b, 0x0c, 0x18, 0xe9, 0xce, 0xd4, 0x10, 0xed, 0x18, 0x04, 0xf2, 0xcf, 0xa3, 0x4a, 0x33, 0x6a,
    0x1c, 0x14, 0xdf, 0xfb, 0x49, 0x00, 0xbb, 0x5f, 0xd7, 0x94, 0x21, 0x07, 0xe8, 0x1c, 0x83, 0xcd,
    0xe9, 0xca, 0x0f, 0xaa, 0x60, 0xbe, 0x9f, 0xe3, 0x4f, 0x82, 0xb1, 0x23, 0x3c, 0x91, 0x46, 0xa0,
    0xe5, 0x34, 0xcb, 0x40, 0x0f, 0xed, 0x27, 0x00, 0x88, 0x4f, 0x9d, 0xc2, 0x36, 0xf8, 0x0e, 0xdd,
    0x8b, 0xfa, 0x96, 0x11, 0x44, 0xc9, 0xe8, 0xd7, 0x92, 0xec, 0xa7, 0x22, 0xa7, 0xb3, 0x2f, 0xc3,
    0xd4, 0x16, 0xd4, 0x73, 0xeb, 0xc2, 0xc5, 0xfd, 0x4a, 0xbf, 0xda, 0xd0, 0x5d, 0x91, 0x84, 0x25,
    0x9b, 0x5b, 0xf8, 0xcd, 0x4d, 0x90, 0xfa, 0x0d, 0x31, 0xe2, 0xde, 0xc4, 0x79, 0xe4, 0xf1, 0xa2,
    0x60, 0x66, 0xf2, 0xee, 0xa9, 0xa6, 0x92, 0x36, 0xa3, 0xe5, 0x26, 0x55, 0xc9, 0xe9, 0xae, 0xe6,
    0x91, 0xc8, 0xf3, 0xa2, 0x68, 0x54, 0x30, 0x8d, 0x5e, 0xaa, 0x3b, 0xe8, 0x5e, 0x09, 0x90, 0x70,
    0x3d, 0x73, 0xe5, 0x6f
  };
  ruint8 * actual = r_alloca0 (sizeof (expected));

  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_1_2_prf_sha384 (actual, sizeof (expected), secret, sizeof (secret),
        (const ruint8 *)label, (rsize)r_strlen (label), seed, sizeof (seed),
        NULL));
  r_assert_cmpmem (actual, ==, expected, sizeof (expected));
}
RTEST_END;

RTEST (rtls, tls12_sha256_pms2ms, RTEST_FAST)
{
  static const ruint8 pms[] = {
    0xfe, 0xfd, 0xc7, 0xd0, 0xe2, 0x2e, 0x66, 0x25, 0x56, 0xd2, 0x1b, 0x71, 0xbf, 0x74, 0x3d, 0xf5,
    0x8d, 0xe2, 0xdc, 0x03, 0xe2, 0x64, 0x37, 0x2c, 0xbb, 0x9f, 0x35, 0x32, 0x5d, 0xa3, 0xf8, 0xe7,
    0x89, 0x1a, 0x1c, 0x7c, 0x46, 0x62, 0xee, 0x9a, 0x2e, 0xcb, 0xe2, 0x2b, 0x12, 0x85, 0xf2, 0xd8,
  };
  static const ruint8 clirand[] = {
    0x39, 0x2d, 0x9a, 0x6f, 0x09, 0x64, 0x7b, 0x95, 0xaf, 0xf0, 0x88, 0x77, 0x57, 0xd3, 0xab, 0x7f,
    0x39, 0xdd, 0x65, 0x83, 0x02, 0xd5, 0xee, 0xa3, 0x66, 0x37, 0x48, 0x8f, 0xa7, 0x0f, 0x31, 0xe4,
  };
  static const ruint8 srvrand[] = {
    0x58, 0x45, 0x70, 0x13, 0xae, 0x83, 0xc4, 0xca, 0xa9, 0xd8, 0x4a, 0xed, 0xdf, 0x97, 0x42, 0x01,
    0x72, 0x7d, 0xb2, 0x94, 0xf4, 0xdb, 0x22, 0xe7, 0xbc, 0xc2, 0xad, 0xfe, 0xbd, 0xf5, 0x3f, 0xb3,
  };
  static const ruint8 ms_expected[] = {
    0x14, 0xde, 0x31, 0xb6, 0x22, 0xfa, 0x8b, 0xcc, 0x7a, 0xd0, 0x97, 0x96, 0x12, 0xde, 0xc6, 0xe1,
    0x8c, 0x81, 0xe4, 0x4f, 0x26, 0x21, 0xef, 0xde, 0x5f, 0x05, 0x7d, 0xe8, 0x72, 0x62, 0xd7, 0x30,
    0xd7, 0x0d, 0x32, 0x42, 0xe7, 0xcd, 0xcd, 0x47, 0xa1, 0x79, 0xd3, 0x8d, 0x8e, 0xa9, 0x72, 0xcc,
  };
  static const ruint8 keyblock_expected[] = {
    0xe3, 0xc1, 0x7b, 0x6a, 0x6a, 0x06, 0x31, 0x96, 0xba, 0xc4, 0x26, 0x4a, 0xea, 0x99, 0x26, 0x12,
    0x4a, 0x4b, 0xe3, 0x2f, 0x75, 0xed, 0x30, 0x95, 0xd8, 0x36, 0xda, 0xec, 0x4b, 0x16, 0x01, 0x94,
    0x13, 0x2e, 0xd4, 0x73, 0x47, 0x67, 0x27, 0xaf, 0x55, 0x31, 0xc8, 0xfe, 0x41, 0x64, 0x94, 0x1d,
    0xdd, 0xbd, 0x51, 0x25, 0x24, 0x28, 0xbf, 0xe5, 0xa5, 0x37, 0x92, 0xf0, 0xc0, 0xdd, 0xe3, 0xc6,
    0x7f, 0x6c, 0xae, 0xed, 0x7c, 0x81, 0x5a, 0x39, 0xf2, 0xf1, 0x74, 0x81, 0x7c, 0x0a, 0x6a, 0xcf,
    0x94, 0x9e, 0x1b, 0xb0, 0x46, 0xbb, 0x8b, 0x3f, 0xff, 0xcb, 0xec, 0x02, 0xdd, 0x0e, 0xb4, 0xb2,
    0xe4, 0xf5, 0x97, 0x02, 0x2a, 0x6d, 0x7b, 0x63,
  };
  ruint8 ms[48];
  ruint8 keyblock[256];

  r_assert_cmpint (r_tls_1_2_prf_sha256 (ms, sizeof (ms),
        pms, sizeof (pms), "master secret", (rsize)13,
        clirand, sizeof (clirand), srvrand, sizeof (srvrand), NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpmem (ms, ==, ms_expected, sizeof (ms));

  r_assert_cmpint (r_tls_1_2_prf_sha256 (keyblock, sizeof (keyblock),
        ms, sizeof (ms), "key expansion", (rsize)13,
        srvrand, sizeof (srvrand), clirand, sizeof (clirand), NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpmem (keyblock, ==, keyblock_expected, sizeof (keyblock_expected));
}
RTEST_END;

RTEST (rtls, prf_sha512, RTEST_FAST)
{
  const ruint8 secret[] = {
    0xb0, 0x32, 0x35, 0x23, 0xc1, 0x85, 0x35, 0x99, 0x58, 0x4d, 0x88, 0x56, 0x8b, 0xbb, 0x05, 0xeb
  };
  const ruint8 seed[] = {
    0xd4, 0x64, 0x0e, 0x12, 0xe4, 0xbc, 0xdb, 0xfb, 0x43, 0x7f, 0x03, 0xe6, 0xae, 0x41, 0x8e, 0xe5
  };
  const rchar label[] = "test label";
  const ruint8 expected[] = {
    0x12, 0x61, 0xf5, 0x88, 0xc7, 0x98, 0xc5, 0xc2, 0x01, 0xff, 0x03, 0x6e, 0x7a, 0x9c, 0xb5, 0xed,
    0xcd, 0x7f, 0xe3, 0xf9, 0x4c, 0x66, 0x9a, 0x12, 0x2a, 0x46, 0x38, 0xd7, 0xd5, 0x08, 0xb2, 0x83,
    0x04, 0x2d, 0xf6, 0x78, 0x98, 0x75, 0xc7, 0x14, 0x7e, 0x90, 0x6d, 0x86, 0x8b, 0xc7, 0x5c, 0x45,
    0xe2, 0x0e, 0xb4, 0x0c, 0x1c, 0xf4, 0xa1, 0x71, 0x3b, 0x27, 0x37, 0x1f, 0x68, 0x43, 0x25, 0x92,
    0xf7, 0xdc, 0x8e, 0xa8, 0xef, 0x22, 0x3e, 0x12, 0xea, 0x85, 0x07, 0x84, 0x13, 0x11, 0xbf, 0x68,
    0x65, 0x3d, 0x0c, 0xfc, 0x40, 0x56, 0xd8, 0x11, 0xf0, 0x25, 0xc4, 0x5d, 0xdf, 0xa6, 0xe6, 0xfe,
    0xc7, 0x02, 0xf0, 0x54, 0xb4, 0x09, 0xd6, 0xf2, 0x8d, 0xd0, 0xa3, 0x23, 0x3e, 0x49, 0x8d, 0xa4,
    0x1a, 0x3e, 0x75, 0xc5, 0x63, 0x0e, 0xed, 0xbe, 0x22, 0xfe, 0x25, 0x4e, 0x33, 0xa1, 0xb0, 0xe9,
    0xf6, 0xb9, 0x82, 0x66, 0x75, 0xbe, 0xc7, 0xd0, 0x1a, 0x84, 0x56, 0x58, 0xdc, 0x9c, 0x39, 0x75,
    0x45, 0x40, 0x1d, 0x40, 0xb9, 0xf4, 0x6c, 0x7a, 0x40, 0x0e, 0xe1, 0xb8, 0xf8, 0x1c, 0xa0, 0xa6,
    0x0d, 0x1a, 0x39, 0x7a, 0x10, 0x28, 0xbf, 0xf5, 0xd2, 0xef, 0x50, 0x66, 0x12, 0x68, 0x42, 0xfb,
    0x8d, 0xa4, 0x19, 0x76, 0x32, 0xbd, 0xb5, 0x4f, 0xf6, 0x63, 0x3f, 0x86, 0xbb, 0xc8, 0x36, 0xe6,
    0x40, 0xd4, 0xd8, 0x98
  };
  ruint8 * actual = r_alloca0 (sizeof (expected));

  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_1_2_prf_sha512 (actual, sizeof (expected), secret, sizeof (secret),
        (const ruint8 *)label, (rsize)r_strlen (label), seed, sizeof (seed),
        NULL));
  r_assert_cmpmem (actual, ==, expected, sizeof (expected));
}
RTEST_END;

RTEST (rtls, write_tls_hello_done, RTEST_FAST)
{
  static const ruint8 pkt_tls_hello_done[] = {
    0x16, 0x03, 0x03, 0x00, 0x04, 0x0e, 0x00, 0x00, 0x00
  };
  ruint8 data[32];
  rsize size = sizeof (data);

  r_memclear (data, size);

  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_write_handshake (data, size, &size,
        R_TLS_VERSION_TLS_1_2, R_TLS_HANDSHAKE_TYPE_SERVER_HELLO_DONE, 0));

  r_assert_cmpuint (size, ==, sizeof (pkt_tls_hello_done));
  r_assert_cmpmem (pkt_tls_hello_done, ==, data, size);
}
RTEST_END;

RTEST (rtls, write_dtls_hello_done, RTEST_FAST)
{
  ruint8 data[32];
  rsize size = sizeof (data);
  ruint16 epoch = 0;
  ruint64 seqno = 4;
  ruint16 msgseq = 4;

  r_memclear (data, size);

  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_dtls_write_handshake (data, size, &size,
        R_TLS_VERSION_DTLS_1_2, R_TLS_HANDSHAKE_TYPE_SERVER_HELLO_DONE, 0,
        epoch, seqno, msgseq, 0, 0));

  r_assert_cmpuint (size, ==, sizeof (pkt_dtls_hello_done));
  r_assert_cmpmem (pkt_dtls_hello_done, ==, data, size);
}
RTEST_END;

RTEST (rtls, write_tls_change_cipher, RTEST_FAST)
{
  ruint8 data[32];
  rsize size = sizeof (data);

  r_memclear (data, size);

  r_assert_cmpint (r_tls_write_change_cipher (data, size, &size,
        R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);

  r_assert_cmpuint (size, ==, sizeof (pkt_tls_ccs));
  r_assert_cmpmem (pkt_tls_ccs, ==, data, size);
}
RTEST_END;

RTEST (rtls, write_dtls_change_cipher, RTEST_FAST)
{
  ruint8 data[32];
  rsize size = sizeof (data);
  ruint16 epoch = 0;
  ruint64 seqno = 4;

  r_memclear (data, size);

  r_assert_cmpint (r_dtls_write_change_cipher (data, size, &size,
        R_TLS_VERSION_DTLS_1_2, epoch, seqno), ==, R_TLS_ERROR_OK);

  r_assert_cmpuint (size, ==, sizeof (pkt_dtls_ccs));
  r_assert_cmpmem (pkt_dtls_ccs, ==, data, size);
}
RTEST_END;

RTEST (rtls, write_certificate_request, RTEST_FAST)
{
  static const ruint8 certtypes[] = { R_TLS_CLIENT_CERT_TYPE_RSA_SIGN };
  static const RTLSSignatureScheme schemes[] = { R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA256 };
  ruint8 body[64], rec[96];
  rsize bodylen = sizeof (body), hs, reclen;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHandshakeType hstype;
  ruint32 hslen;
  RTLSCertReq req;

  r_assert_cmpint (r_tls_write_hs_certificate_request (body, sizeof (body), &bodylen,
        certtypes, R_N_ELEMENTS (certtypes), schemes, R_N_ELEMENTS (schemes), NULL, 0),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_write_handshake (rec, sizeof (rec), &hs, R_TLS_VERSION_TLS_1_2,
        R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST, (ruint16)bodylen), ==, R_TLS_ERROR_OK);
  r_memcpy (rec + hs, body, bodylen);
  reclen = hs + bodylen;

  r_assert_cmpint (r_tls_parser_init (&parser, rec, reclen), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_handshake (&parser, &hstype, &hslen), ==, R_TLS_ERROR_OK);
  r_assert_cmphex (hstype, ==, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST);
  r_assert_cmpint (r_tls_parser_parse_certificate_request (&parser, &req), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (req.certtypecount, ==, 1);
  r_assert_cmphex (r_tls_cert_req_cert_type (&req, 0), ==, R_TLS_CLIENT_CERT_TYPE_RSA_SIGN);
  r_assert_cmpuint (req.signschemecount, ==, 1);
  r_assert_cmphex (r_tls_cert_req_sign_scheme (&req, 0), ==, R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA256);
  r_assert_cmpuint (req.cacount, ==, 0);
  r_tls_parser_clear (&parser);
}
RTEST_END;

RTEST (rtls, write_certificate_verify, RTEST_FAST)
{
  static const ruint8 sigbytes[] = { 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03 };
  ruint8 body[64], rec[96];
  rsize bodylen = sizeof (body), hs, reclen;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHandshakeType hstype;
  ruint32 hslen;
  RTLSSignatureScheme scheme;
  const ruint8 * sig;
  ruint16 sigsize;

  r_assert_cmpint (r_tls_write_hs_certificate_verify (body, sizeof (body), &bodylen,
        R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA256, sigbytes, sizeof (sigbytes)), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_write_handshake (rec, sizeof (rec), &hs, R_TLS_VERSION_TLS_1_2,
        R_TLS_HANDSHAKE_TYPE_CERTIFICATE_VERIFY, (ruint16)bodylen), ==, R_TLS_ERROR_OK);
  r_memcpy (rec + hs, body, bodylen);
  reclen = hs + bodylen;

  r_assert_cmpint (r_tls_parser_init (&parser, rec, reclen), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_handshake (&parser, &hstype, &hslen), ==, R_TLS_ERROR_OK);
  r_assert_cmphex (hstype, ==, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_VERIFY);
  r_assert_cmpint (r_tls_parser_parse_certificate_verify (&parser, &scheme, &sig, &sigsize),
      ==, R_TLS_ERROR_OK);
  r_assert_cmphex (scheme, ==, R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA256);
  r_assert_cmpuint (sigsize, ==, sizeof (sigbytes));
  r_assert_cmpmem (sig, ==, sigbytes, sigsize);
  r_tls_parser_clear (&parser);
}
RTEST_END;

RTEST (rtls, write_certificate, RTEST_FAST)
{
  static const ruint8 der[] = { 0x30, 0x05, 0x02, 0x03, 0x0a, 0x0b, 0x0c };
  ruint8 body[64], rec[96];
  rsize bodylen = sizeof (body), hs, reclen;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHandshakeType hstype;
  ruint32 hslen;
  RTLSCertificate tlscert = R_TLS_CERTIFICATE_INIT;

  r_assert_cmpint (r_tls_write_hs_certificate (body, sizeof (body), &bodylen,
        der, sizeof (der)), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_write_handshake (rec, sizeof (rec), &hs, R_TLS_VERSION_TLS_1_2,
        R_TLS_HANDSHAKE_TYPE_CERTIFICATE, (ruint16)bodylen), ==, R_TLS_ERROR_OK);
  r_memcpy (rec + hs, body, bodylen);
  reclen = hs + bodylen;

  r_assert_cmpint (r_tls_parser_init (&parser, rec, reclen), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_handshake (&parser, &hstype, &hslen), ==, R_TLS_ERROR_OK);
  r_assert_cmphex (hstype, ==, R_TLS_HANDSHAKE_TYPE_CERTIFICATE);
  r_assert_cmpint (r_tls_parser_parse_certificate_next (&parser, &tlscert), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (tlscert.len, ==, sizeof (der));
  r_assert_cmpmem (tlscert.cert, ==, der, sizeof (der));
  r_assert_cmpint (r_tls_parser_parse_certificate_next (&parser, &tlscert), ==, R_TLS_ERROR_EOB);
  r_tls_parser_clear (&parser);

  /* An empty Certificate is just the 3-byte zero certificate_list length. */
  bodylen = sizeof (body);
  r_assert_cmpint (r_tls_write_hs_certificate (body, sizeof (body), &bodylen, NULL, 0),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (bodylen, ==, 3);
}
RTEST_END;

RTEST (rtls, dtls_encrypt, RTEST_FAST)
{
  static const ruint8 aes_128_cbc_key[] = {
    0xa5, 0x37, 0x92, 0xf0, 0xc0, 0xdd, 0xe3, 0xc6, 0x7f, 0x6c, 0xae, 0xed, 0x7c, 0x81, 0x5a, 0x39
  };
  static const ruint8 sha1_mac_key[] = {
    0x75, 0xed, 0x30, 0x95, 0xd8, 0x36, 0xda, 0xec, 0x4b, 0x16, 0x01, 0x94, 0x13, 0x2e, 0xd4, 0x73,
    0x47, 0x67, 0x27, 0xaf
  };
  static const ruint8 iv[] = {
    0x0b, 0x0d, 0x20, 0x44, 0xf5, 0x24, 0xaa, 0xcc, 0x7a, 0x49, 0xea, 0x18, 0xc7, 0xce, 0xd2, 0xf5
  };
  static const ruint8 plaintxt[] = {
    0x16, 0xfe, 0xfd, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x14, 0x00, 0x00,
    0x0c, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x73, 0xa6, 0x0a, 0x3e, 0x33, 0xde, 0xd5,
    0x65, 0xc4, 0x73, 0x4f, 0x34
  };
  static const ruint8 expected[] = {
    0x16, 0xfe, 0xfd, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x0b, 0x0d, 0x20,
    0x44, 0xf5, 0x24, 0xaa, 0xcc, 0x7a, 0x49, 0xea, 0x18, 0xc7, 0xce, 0xd2, 0xf5, 0xf8, 0x29, 0xf1,
    0x6d, 0xb1, 0xa9, 0x5c, 0xdf, 0x11, 0xa1, 0x71, 0x15, 0xf5, 0x1e, 0x71, 0x24, 0x05, 0xae, 0xf9,
    0x05, 0x19, 0x7f, 0x07, 0x3f, 0xcf, 0x9c, 0x43, 0xfc, 0x0d, 0xe3, 0xf3, 0xac, 0x2b, 0x3d, 0x66,
    0x4f, 0x08, 0xe3, 0x9b, 0x1a, 0xd1, 0x1c, 0xa9, 0x96, 0x63, 0x9e, 0x19, 0x37
  };
  RBuffer * buf, * encbuf;
  RCryptoCipher * cipher;
  RHmac * hmac;
  RTLSParser parser = R_TLS_PARSER_INIT;

  r_assert_cmpptr ((cipher = r_cipher_aes_128_cbc_new (aes_128_cbc_key)), !=, NULL);
  r_assert_cmpptr ((hmac = r_hmac_new (R_MSG_DIGEST_TYPE_SHA1, sha1_mac_key, sizeof (sha1_mac_key))), !=, NULL);

  r_assert_cmpptr ((buf = r_buffer_new_wrapped (R_MEM_FLAG_NONE, (rpointer)plaintxt, sizeof (plaintxt), sizeof (plaintxt), 0, NULL, NULL)), !=, NULL);
  r_assert_cmpptr ((encbuf = r_dtls_encrypt_buffer (buf, cipher, iv, hmac, FALSE)), !=, NULL);
  r_buffer_unref (buf);

  r_assert_cmpbufmem (encbuf, 0, -1, ==, expected, sizeof (expected));

  r_assert_cmpint (r_tls_parser_init_buffer (&parser, encbuf), ==, R_TLS_ERROR_OK);
  r_buffer_unref (encbuf);

  r_assert_cmpint (r_tls_parser_decrypt (&parser, cipher, hmac, FALSE, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpmem (parser.fragment.data, ==, plaintxt + R_DTLS_RECORD_HDR_SIZE,
      parser.fragment.size);

  r_assert_cmpint (r_tls_parser_init_next (&parser, NULL), ==, R_TLS_ERROR_EOB);
  r_tls_parser_clear (&parser);

  r_crypto_cipher_unref (cipher);
  r_hmac_free (hmac);
}
RTEST_END;

RTEST (rtls, dtls_encrypt_then_mac, RTEST_FAST)
{
  static const ruint8 aes_128_cbc_key[] = {
    0xa5, 0x37, 0x92, 0xf0, 0xc0, 0xdd, 0xe3, 0xc6, 0x7f, 0x6c, 0xae, 0xed, 0x7c, 0x81, 0x5a, 0x39
  };
  static const ruint8 sha1_mac_key[] = {
    0x75, 0xed, 0x30, 0x95, 0xd8, 0x36, 0xda, 0xec, 0x4b, 0x16, 0x01, 0x94, 0x13, 0x2e, 0xd4, 0x73,
    0x47, 0x67, 0x27, 0xaf
  };
  static const ruint8 iv[] = {
    0x0b, 0x0d, 0x20, 0x44, 0xf5, 0x24, 0xaa, 0xcc, 0x7a, 0x49, 0xea, 0x18, 0xc7, 0xce, 0xd2, 0xf5
  };
  static const ruint8 plaintxt[] = {
    0x16, 0xfe, 0xfd, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x14, 0x00, 0x00,
    0x0c, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x73, 0xa6, 0x0a, 0x3e, 0x33, 0xde, 0xd5,
    0x65, 0xc4, 0x73, 0x4f, 0x34
  };
  RBuffer * buf, * encbuf;
  RCryptoCipher * cipher;
  RHmac * hmac;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RTLSParser parser = R_TLS_PARSER_INIT;

  r_assert_cmpptr ((cipher = r_cipher_aes_128_cbc_new (aes_128_cbc_key)), !=, NULL);
  r_assert_cmpptr ((hmac = r_hmac_new (R_MSG_DIGEST_TYPE_SHA1, sha1_mac_key, sizeof (sha1_mac_key))), !=, NULL);

  /* encrypt-then-MAC round trip recovers the plaintext fragment */
  r_assert_cmpptr ((buf = r_buffer_new_wrapped (R_MEM_FLAG_NONE, (rpointer)plaintxt, sizeof (plaintxt), sizeof (plaintxt), 0, NULL, NULL)), !=, NULL);
  r_assert_cmpptr ((encbuf = r_dtls_encrypt_buffer (buf, cipher, iv, hmac, TRUE)), !=, NULL);
  r_buffer_unref (buf);

  r_assert_cmpint (r_tls_parser_init_buffer (&parser, encbuf), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_decrypt (&parser, cipher, hmac, TRUE, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpmem (parser.fragment.data, ==, plaintxt + R_DTLS_RECORD_HDR_SIZE,
      parser.fragment.size);
  r_tls_parser_clear (&parser);
  r_buffer_unref (encbuf);

  /* tampering with the ciphertext is caught by the MAC before decryption */
  r_assert_cmpptr ((buf = r_buffer_new_wrapped (R_MEM_FLAG_NONE, (rpointer)plaintxt, sizeof (plaintxt), sizeof (plaintxt), 0, NULL, NULL)), !=, NULL);
  r_assert_cmpptr ((encbuf = r_dtls_encrypt_buffer (buf, cipher, iv, hmac, TRUE)), !=, NULL);
  r_buffer_unref (buf);

  r_assert (r_buffer_map (encbuf, &info, R_MEM_MAP_WRITE));
  info.data[R_DTLS_RECORD_HDR_SIZE + sizeof (iv)] ^= 0xff; /* first ciphertext byte */
  r_buffer_unmap (encbuf, &info);

  r_assert_cmpint (r_tls_parser_init_buffer (&parser, encbuf), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_decrypt (&parser, cipher, hmac, TRUE, NULL), ==, R_TLS_ERROR_INVALID_MAC);
  r_tls_parser_clear (&parser);
  r_buffer_unref (encbuf);

  r_crypto_cipher_unref (cipher);
  r_hmac_free (hmac);
}
RTEST_END;

static const rboolean r_test_tls_etm[] = { FALSE, TRUE };

RTEST_LOOP (rtls, decrypt_empty_record, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_etm))
{
  static const ruint8 key[20] = { 0x0f }, iv[16] = { 0x1e };
  static const ruint8 plaintxt[] = { R_TLS_CONTENT_TYPE_APPLICATION_DATA, 0x03, 0x03, 0x00, 0x00 };
  RBuffer * buf, * encbuf;
  RCryptoCipher * cipher;
  RHmac * hmac;
  RTLSParser parser = R_TLS_PARSER_INIT;

  r_assert_cmpptr ((cipher = r_cipher_aes_128_cbc_new (key)), !=, NULL);
  r_assert_cmpptr ((hmac = r_hmac_new (R_MSG_DIGEST_TYPE_SHA1, key, sizeof (key))), !=, NULL);

  r_assert_cmpptr ((buf = r_buffer_new_dup (plaintxt, sizeof (plaintxt))), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.fragment.size, ==, 0);
  r_assert_cmpint (r_tls_parser_init_next (&parser, NULL), ==, R_TLS_ERROR_EOB);
  r_tls_parser_clear (&parser);

  r_assert_cmpptr ((encbuf = r_tls_encrypt_buffer (buf, 0, cipher, iv, hmac, r_test_tls_etm[__i])), !=, NULL);
  r_buffer_unref (buf);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, encbuf), ==, R_TLS_ERROR_OK);
  r_buffer_unref (encbuf);
  r_assert_cmpint (r_tls_parser_decrypt (&parser, cipher, hmac, r_test_tls_etm[__i], NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.fragment.size, ==, 0);
  r_assert_cmpint (r_tls_parser_init_next (&parser, NULL), ==, R_TLS_ERROR_EOB);
  r_tls_parser_clear (&parser);

  r_crypto_cipher_unref (cipher);
  r_hmac_free (hmac);
}
RTEST_END;

static const struct { ruint8 data[R_DTLS_RECORD_HDR_SIZE]; rsize size; } r_test_empty_handshakes[] = {
  { { R_TLS_CONTENT_TYPE_HANDSHAKE, 0x03, 0x03, 0, 0 }, R_TLS_RECORD_HDR_SIZE },
  { { R_TLS_CONTENT_TYPE_HANDSHAKE, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0 }, R_DTLS_RECORD_HDR_SIZE },
};

/* A record without a message in it has no type of message. */
RTEST_LOOP (rtls, parse_empty_handshake, RTEST_FAST, 0, R_N_ELEMENTS (r_test_empty_handshakes))
{
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHandshakeType type;

  r_assert_cmpint (r_tls_parser_init (&parser, r_test_empty_handshakes[__i].data,
        r_test_empty_handshakes[__i].size), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.fragment.size, ==, 0);
  r_assert_cmpint (r_tls_parser_parse_handshake_peek_type (&parser, &type), ==, R_TLS_ERROR_BUF_TOO_SMALL);
  r_tls_parser_clear (&parser);
}
RTEST_END;

/* A TLS or DTLS 1.2 record of size bytes, sealed with AES-CBC and padding
 * bytes of padding. The byte flip from the end of what is encrypted is changed
 * after the MAC is made, unless flip is 0. */
static rsize
r_test_tls_cbc_record (ruint8 * rec, const RCryptoCipher * cipher, RHmac * hmac,
    rboolean dtls, rboolean etm, rsize size, rsize padding, rsize flip)
{
  rsize hdrsize = dtls ? R_DTLS_RECORD_HDR_SIZE : R_TLS_RECORD_HDR_SIZE;
  rsize macsize = r_hmac_size (hmac), ivsize = cipher->info->ivsize, n, i;
  ruint16 version = dtls ? R_TLS_VERSION_DTLS_1_2 : R_TLS_VERSION_TLS_1_2;
  ruint8 header[13] = { 0 }, iv[16], * p = rec + hdrsize;

  r_memset (rec, 0, hdrsize);
  header[8] = rec[0] = R_TLS_CONTENT_TYPE_APPLICATION_DATA;
  r_store_be16 (rec + 1, version);
  r_store_be16 (header + 9, version);
  if (dtls)
    header[1] = rec[4] = 1; /* epoch */

  r_memset (iv, 0x1e, ivsize);
  r_memcpy (p, iv, ivsize);
  n = ivsize;
  for (i = 0; i < size; i++)
    p[n++] = (ruint8) (i * 7 + 3);
  r_hmac_reset (hmac);
  if (!etm) {
    r_store_be16 (header + 11, (ruint16) size);
    r_assert (r_hmac_update (hmac, header, sizeof (header)));
    r_assert (r_hmac_update (hmac, p + ivsize, size));
    r_assert (r_hmac_get_data (hmac, p + n, macsize, NULL));
    n += macsize;
  }
  r_memset (p + n, (int) padding - 1, padding);
  n += padding;
  if (flip > 0)
    p[n - flip] ^= 0x10;

  r_assert_cmpuint ((n - ivsize) % ivsize, ==, 0);
  r_assert_cmpint (r_crypto_cipher_encrypt (cipher, p + ivsize, n - ivsize,
        p + ivsize, iv, ivsize), ==, R_CRYPTO_CIPHER_OK);
  if (etm) {
    r_store_be16 (header + 11, (ruint16) n);
    r_assert (r_hmac_update (hmac, header, sizeof (header)));
    r_assert (r_hmac_update (hmac, p, n));
    r_assert (r_hmac_get_data (hmac, p + n, macsize, NULL));
    n += macsize;
  }
  r_store_be16 (rec + hdrsize - 2, (ruint16) n);
  return hdrsize + n;
}

static RTLSError
r_test_tls_cbc_open (const ruint8 * rec, rsize recsize, const RCryptoCipher * cipher,
    RHmac * hmac, rboolean etm, rsize size)
{
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSError ret;
  rsize i, bad = 0;

  r_assert_cmpint (r_tls_parser_init (&parser, rec, recsize), ==, R_TLS_ERROR_OK);
  if ((ret = r_tls_parser_decrypt (&parser, cipher, hmac, etm, NULL)) == R_TLS_ERROR_OK) {
    r_assert_cmpuint (parser.fragment.size, ==, size);
    for (i = 0; i < size; i++)
      bad += parser.fragment.data[i] != (ruint8) (i * 7 + 3);
    r_assert_cmpuint (bad, ==, 0);
  }
  r_tls_parser_clear (&parser);
  return ret;
}

static const RMsgDigestType g__cbc_digests[] = {
  R_MSG_DIGEST_TYPE_SHA1, R_MSG_DIGEST_TYPE_SHA224, R_MSG_DIGEST_TYPE_SHA256,
  R_MSG_DIGEST_TYPE_SHA384, R_MSG_DIGEST_TYPE_SHA512,
};

/* Every length of padding that is allowed, after contents that end anywhere
 * in a block of the digest. */
RTEST_LOOP (rtls, cbc_padding_lengths, RTEST_FAST, 0, R_N_ELEMENTS (g__cbc_digests))
{
  static const ruint8 key[16] = { 0x0f }, mackey[32] = { 0x2d };
  static const rsize offsets[] = { 0, 1000, 16384 - 140 };
  ruint8 * rec = r_malloc (R_DTLS_RECORD_HDR_SIZE + 16 + 16384 + 64 + 256);
  RCryptoCipher * cipher;
  RHmac * hmac;
  rsize i, j, size, padding;

  r_assert_cmpptr (rec, !=, NULL);
  r_assert_cmpptr ((cipher = r_cipher_aes_128_cbc_new (key)), !=, NULL);
  r_assert_cmpptr ((hmac = r_hmac_new (g__cbc_digests[__i], mackey, sizeof (mackey))), !=, NULL);

  for (i = 0; i < R_N_ELEMENTS (offsets); i++) {
    for (j = 0; j <= 140; j += (i == 0) ? 1 : 9) {
      size = offsets[i] + j;
      for (padding = 16 - (size + r_hmac_size (hmac)) % 16; padding <= 256; padding += 16) {
        rsize n = r_test_tls_cbc_record (rec, cipher, hmac, (padding & 16) != 0,
            FALSE, size, padding, 0);
        r_assert_cmpint (r_test_tls_cbc_open (rec, n, cipher, hmac, FALSE, size),
            ==, R_TLS_ERROR_OK);
      }
    }
  }

  r_crypto_cipher_unref (cipher);
  r_hmac_free (hmac);
  r_free (rec);
}
RTEST_END;

static const struct { rboolean dtls, etm; } r_test_tls_cbc_modes[] = {
  { FALSE, FALSE }, { TRUE, FALSE }, { FALSE, TRUE }, { TRUE, TRUE }
};

/* A wrong byte in the padding is refused wherever it is, and can't be told
 * from one in the MAC. */
RTEST_LOOP (rtls, cbc_junk_padding, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_cbc_modes))
{
  static const ruint8 key[16] = { 0x0f }, mackey[32] = { 0x2d };
  static const rsize sizes[] = { 0, 1, 60, 300 };
  rboolean dtls = r_test_tls_cbc_modes[__i].dtls, etm = r_test_tls_cbc_modes[__i].etm;
  RTLSError bad = etm ? R_TLS_ERROR_CORRUPT_RECORD : R_TLS_ERROR_INVALID_MAC;
  ruint8 rec[R_DTLS_RECORD_HDR_SIZE + 16 + 300 + 32 + 256];
  RCryptoCipher * cipher;
  RHmac * hmac;
  rsize i, n, size, padding, flip, macsize;

  r_assert_cmpptr ((cipher = r_cipher_aes_128_cbc_new (key)), !=, NULL);
  r_assert_cmpptr ((hmac = r_hmac_new (R_MSG_DIGEST_TYPE_SHA256, mackey, sizeof (mackey))), !=, NULL);
  macsize = etm ? 0 : r_hmac_size (hmac);

  for (i = 0; i < R_N_ELEMENTS (sizes); i++) {
    size = sizes[i];
    for (padding = 16 - (size + macsize) % 16; padding <= 256; padding += 80) {
      for (flip = 0; flip <= padding + macsize; flip++) {
        n = r_test_tls_cbc_record (rec, cipher, hmac, dtls, etm, size, padding, flip);
        r_assert_cmpint (r_test_tls_cbc_open (rec, n, cipher, hmac, etm, size),
            ==, flip == 0 ? R_TLS_ERROR_OK : bad);
      }
    }
  }

  r_crypto_cipher_unref (cipher);
  r_hmac_free (hmac);
}
RTEST_END;

/* A record of one repeated byte, which also is all of its padding: there is
 * room for less than that when the byte is large. */
RTEST (rtls, cbc_padding_longer_than_record, RTEST_FAST)
{
  static const ruint8 key[16] = { 0x0f }, mackey[32] = { 0x2d };
  ruint8 rec[R_TLS_RECORD_HDR_SIZE + 16 + 64], * ct = rec + R_TLS_RECORD_HDR_SIZE + 16;
  RCryptoCipher * cipher;
  RHmac * hmac;
  rsize size, pad;

  r_assert_cmpptr ((cipher = r_cipher_aes_128_cbc_new (key)), !=, NULL);
  r_assert_cmpptr ((hmac = r_hmac_new (R_MSG_DIGEST_TYPE_SHA256, mackey, sizeof (mackey))), !=, NULL);

  for (size = 16; size <= 64; size += 16) {
    for (pad = 0; pad < 256; pad++) {
      RTLSParser parser = R_TLS_PARSER_INIT;
      ruint8 iv[16] = { 0 };

      r_memclear (rec, sizeof (rec));
      rec[0] = R_TLS_CONTENT_TYPE_APPLICATION_DATA;
      r_store_be16 (rec + 1, R_TLS_VERSION_TLS_1_2);
      r_store_be16 (rec + 3, (ruint16) (sizeof (iv) + size));
      r_memset (ct, (int) pad, size);
      r_assert_cmpint (r_crypto_cipher_encrypt (cipher, ct, size, ct, iv, sizeof (iv)),
          ==, R_CRYPTO_CIPHER_OK);

      r_assert_cmpint (r_tls_parser_init (&parser, rec, (rsize) (ct - rec) + size), ==, R_TLS_ERROR_OK);
      r_assert_cmpint (r_tls_parser_decrypt (&parser, cipher, hmac, FALSE, NULL),
          ==, R_TLS_ERROR_INVALID_MAC);
      r_tls_parser_clear (&parser);

      r_assert_cmpint (r_tls_parser_init (&parser, rec, (rsize) (ct - rec) + size), ==, R_TLS_ERROR_OK);
      if (pad < size) {
        r_assert_cmpint (r_tls_parser_decrypt (&parser, cipher, NULL, FALSE, NULL),
            ==, R_TLS_ERROR_OK);
        r_assert_cmpuint (parser.fragment.size, ==, size - pad - 1);
      } else {
        r_assert_cmpint (r_tls_parser_decrypt (&parser, cipher, NULL, FALSE, NULL),
            ==, R_TLS_ERROR_CORRUPT_RECORD);
      }
      r_tls_parser_clear (&parser);
    }
  }

  r_crypto_cipher_unref (cipher);
  r_hmac_free (hmac);
}
RTEST_END;

RTEST (rtls, parser_decrypt_fragment_shorter_than_iv, RTEST_FAST)
{
  /* fragment.size (8) < ivsize (16): a naive subtraction wraps rsize and
   * leads to huge contentsize / OOB reads downstream. */
  static const ruint8 aes_key[16] = { 0 };
  /* TLS 1.0 record header: app_data, version, length=8, then 8 bytes payload. */
  static const ruint8 short_record[5 + 8] = {
    0x17, 0x03, 0x01, 0x00, 0x08,
    0, 0, 0, 0, 0, 0, 0, 0
  };
  RCryptoCipher * cipher;
  RTLSParser parser = R_TLS_PARSER_INIT;

  r_assert_cmpptr ((cipher = r_cipher_aes_128_cbc_new (aes_key)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init (&parser, short_record, sizeof (short_record)),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_decrypt (&parser, cipher, NULL, FALSE, NULL),
      ==, R_TLS_ERROR_CORRUPT_RECORD);

  r_tls_parser_clear (&parser);
  r_crypto_cipher_unref (cipher);
}
RTEST_END;


RTEST (rtls, write_server_key_exchange_ecdhe, RTEST_FAST)
{
  /* A plausible secp256r1 ECPoint (0x04 || X || Y) and a dummy signature. */
  static const ruint8 point[] = {
    0x04,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
    0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
    0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
    0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58,
    0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78,
    0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88,
  };
  static const ruint8 sigbytes[] = { 0xca, 0xfe, 0xba, 0xbe, 0x55, 0xaa };
  ruint8 body[256], rec[320];
  rsize bodylen = sizeof (body), hs, reclen;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHandshakeType hstype;
  ruint32 hslen;
  RTLSEcCurveType curve_type;
  RTLSSupportedGroup named_curve;
  const ruint8 * gotpoint, * sig, * signed_params;
  ruint8 pointlen;
  RTLSSignatureScheme scheme;
  ruint16 sigsize;
  rsize signed_params_len;

  r_assert_cmpint (r_tls_write_hs_server_key_exchange_ecdhe (body, sizeof (body), &bodylen,
        R_TLS_EC_TYPE_NAMED_CURVE, R_TLS_SUPPORTED_GROUP_SECP256R1,
        point, sizeof (point), R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA256,
        sigbytes, sizeof (sigbytes)), ==, R_TLS_ERROR_OK);
  /* curve_type(1)+named_curve(2)+plen(1)+point + scheme(2)+siglen(2)+sig */
  r_assert_cmpuint (bodylen, ==, 1 + 2 + 1 + sizeof (point) + 2 + 2 + sizeof (sigbytes));

  r_assert_cmpint (r_tls_write_handshake (rec, sizeof (rec), &hs, R_TLS_VERSION_TLS_1_2,
        R_TLS_HANDSHAKE_TYPE_SERVER_KEY_EXCHANGE, (ruint16)bodylen), ==, R_TLS_ERROR_OK);
  r_memcpy (rec + hs, body, bodylen);
  reclen = hs + bodylen;

  r_assert_cmpint (r_tls_parser_init (&parser, rec, reclen), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_handshake (&parser, &hstype, &hslen), ==, R_TLS_ERROR_OK);
  r_assert_cmphex (hstype, ==, R_TLS_HANDSHAKE_TYPE_SERVER_KEY_EXCHANGE);
  r_assert_cmpint (r_tls_parser_parse_server_key_exchange_ecdhe (&parser, &curve_type,
        &named_curve, &gotpoint, &pointlen, &scheme, &sig, &sigsize,
        &signed_params, &signed_params_len), ==, R_TLS_ERROR_OK);
  r_assert_cmphex (curve_type, ==, R_TLS_EC_TYPE_NAMED_CURVE);
  r_assert_cmphex (named_curve, ==, R_TLS_SUPPORTED_GROUP_SECP256R1);
  r_assert_cmpuint (pointlen, ==, sizeof (point));
  r_assert_cmpmem (gotpoint, ==, point, sizeof (point));
  r_assert_cmphex (scheme, ==, R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA256);
  r_assert_cmpuint (sigsize, ==, sizeof (sigbytes));
  r_assert_cmpmem (sig, ==, sigbytes, sigsize);
  /* signed_params spans the verbatim ECParameters||ECPoint bytes. */
  r_assert_cmpuint (signed_params_len, ==, 1 + 2 + 1 + sizeof (point));
  r_assert_cmphex (signed_params[0], ==, R_TLS_EC_TYPE_NAMED_CURVE);
  r_assert_cmpmem (signed_params + 4, ==, point, sizeof (point));
  r_tls_parser_clear (&parser);
}
RTEST_END;

RTEST (rtls, parse_client_key_exchange_ecdhe, RTEST_FAST)
{
  static const ruint8 point[] = {
    0x04,
    0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98,
    0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8,
  };
  ruint8 body[64], rec[96];
  rsize hs, reclen;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHandshakeType hstype;
  ruint32 hslen;
  const ruint8 * gotpoint;
  ruint8 pointlen;

  /* The client frames the ECDHE CKE body inline: point_len(1) || point. */
  body[0] = (ruint8)sizeof (point);
  r_memcpy (body + 1, point, sizeof (point));

  r_assert_cmpint (r_tls_write_handshake (rec, sizeof (rec), &hs, R_TLS_VERSION_TLS_1_2,
        R_TLS_HANDSHAKE_TYPE_CLIENT_KEY_EXCHANGE, (ruint16)(1 + sizeof (point))),
      ==, R_TLS_ERROR_OK);
  r_memcpy (rec + hs, body, 1 + sizeof (point));
  reclen = hs + 1 + sizeof (point);

  r_assert_cmpint (r_tls_parser_init (&parser, rec, reclen), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_handshake (&parser, &hstype, &hslen), ==, R_TLS_ERROR_OK);
  r_assert_cmphex (hstype, ==, R_TLS_HANDSHAKE_TYPE_CLIENT_KEY_EXCHANGE);
  r_assert_cmpint (r_tls_parser_parse_client_key_exchange_ecdhe (&parser, &gotpoint, &pointlen),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (pointlen, ==, sizeof (point));
  r_assert_cmpmem (gotpoint, ==, point, sizeof (point));
  r_tls_parser_clear (&parser);
}
RTEST_END;

/* The hello-extension list accessors must clamp their entry count to the
 * extension's own length, so a bogus inner list-length cannot drive a
 * consumer's loop past ext->data[ext->len] (ASan would catch the over-read). */
RTEST (rtls, hello_ext_list_bounds, RTEST_FAST)
{
  RTLSHelloExt ext = R_TLS_HELLO_EXT_INIT;
  ruint16 i, n;
  /* uint16 list-length prefix declaring 0x7ffe entries, but the extension only
   * holds two 2-byte entries after the prefix. */
  static const ruint8 over16[] = { 0xff, 0xfe, 0x00, 0x01, 0x00, 0x02 };
  /* uint8 list-length prefix declaring 255 formats, only two present. */
  static const ruint8 over8[] = { 0xff, 0x00, 0x01 };
  /* A well-formed list that under-declares relative to the buffer. */
  static const ruint8 fits[] = { 0x00, 0x02, 0x00, 0x01, 0xde, 0xad };

  ext.data = over16;
  ext.len = sizeof (over16);
  r_assert_cmpuint (r_tls_hello_ext_sign_scheme_count (&ext), ==, 2);
  r_assert_cmpuint (r_tls_hello_ext_supported_groups_count (&ext), ==, 2);
  r_assert_cmpuint (r_tls_hello_ext_use_srtp_profile_count (&ext), ==, 2);
  /* Looping the getter over the clamped count stays in bounds. */
  n = r_tls_hello_ext_sign_scheme_count (&ext);
  for (i = 0; i < n; i++) {
    (void) r_tls_hello_ext_sign_scheme (&ext, i);
    (void) r_tls_hello_ext_supported_group (&ext, i);
    (void) r_tls_hello_ext_use_srtp_profile (&ext, i);
  }

  ext.data = over8;
  ext.len = sizeof (over8);
  n = r_tls_hello_ext_ec_point_format_count (&ext);
  r_assert_cmpuint (n, ==, 2);
  for (i = 0; i < n; i++)
    (void) r_tls_hello_ext_ec_point_format (&ext, i);

  /* A buffer shorter than the length prefix yields zero, not an over-read. */
  ext.data = over16;
  ext.len = 0;
  r_assert_cmpuint (r_tls_hello_ext_sign_scheme_count (&ext), ==, 0);
  ext.len = 1;
  r_assert_cmpuint (r_tls_hello_ext_sign_scheme_count (&ext), ==, 0);
  r_assert_cmpuint (r_tls_hello_ext_ec_point_format_count (&ext), ==, 0);

  /* Well-formed: the declared count is returned, not over-trimmed. */
  ext.data = fits;
  ext.len = sizeof (fits);
  r_assert_cmpuint (r_tls_hello_ext_sign_scheme_count (&ext), ==, 1);
}
RTEST_END;

RTEST (rtls, hello_ext_supported_versions, RTEST_FAST)
{
  RTLSHelloExt ext = R_TLS_HELLO_EXT_INIT;
  /* ClientHello form: uint8 list-length, then ProtocolVersion (uint16)*:
   * { TLS 1.3, TLS 1.2 }. */
  static const ruint8 ch[] = { 0x04, 0x03, 0x04, 0x03, 0x03 };
  /* ServerHello / HelloRetryRequest form: a single selected version. */
  static const ruint8 sh[] = { 0x03, 0x04 };
  /* list-length prefix over-declaring relative to the extension length. */
  static const ruint8 over[] = { 0xfe, 0x03, 0x04 };

  ext.data = ch;
  ext.len = sizeof (ch);
  r_assert_cmpuint (r_tls_hello_ext_supported_versions_count (&ext), ==, 2);
  r_assert_cmphex (r_tls_hello_ext_supported_version (&ext, 0), ==, R_TLS_VERSION_TLS_1_3);
  r_assert_cmphex (r_tls_hello_ext_supported_version (&ext, 1), ==, R_TLS_VERSION_TLS_1_2);
  r_assert (r_tls_hello_ext_supported_versions_contains (&ext, R_TLS_VERSION_TLS_1_3));
  r_assert (r_tls_hello_ext_supported_versions_contains (&ext, R_TLS_VERSION_TLS_1_2));
  r_assert (!r_tls_hello_ext_supported_versions_contains (&ext, R_TLS_VERSION_TLS_1_0));

  ext.data = sh;
  ext.len = sizeof (sh);
  r_assert_cmphex (r_tls_hello_ext_selected_version (&ext), ==, R_TLS_VERSION_TLS_1_3);

  /* An over-long list prefix never reads past the extension. */
  ext.data = over;
  ext.len = sizeof (over);
  r_assert_cmpuint (r_tls_hello_ext_supported_versions_count (&ext), ==, 1);
  r_assert (!r_tls_hello_ext_supported_versions_contains (&ext, R_TLS_VERSION_TLS_1_3));

  /* Buffers shorter than the prefix yield empty / unknown, not an over-read. */
  ext.len = 0;
  r_assert_cmpuint (r_tls_hello_ext_supported_versions_count (&ext), ==, 0);
  r_assert_cmphex (r_tls_hello_ext_selected_version (&ext), ==, R_TLS_VERSION_UNKNOWN);
  r_assert (!r_tls_hello_ext_supported_versions_contains (&ext, R_TLS_VERSION_TLS_1_3));
  r_assert (!r_tls_hello_ext_supported_versions_contains (NULL, R_TLS_VERSION_TLS_1_3));
}
RTEST_END;

RTEST (rtls, hello_ext_key_share, RTEST_FAST)
{
  RTLSHelloExt ext = R_TLS_HELLO_EXT_INIT;
  RTLSKeyShareEntry entry = R_TLS_KEY_SHARE_ENTRY_INIT;
  /* ClientHello form: uint16 client_shares_len, then KeyShareEntry records.
   * Two entries: X25519 (4-byte key) and SECP256R1 (2-byte key). */
  static const ruint8 ch[] = {
    0x00, 0x0e,                               /* client_shares length = 14 */
    0x00, 0x1d, 0x00, 0x04, 0xaa, 0xbb, 0xcc, 0xdd, /* X25519, 4-byte key */
    0x00, 0x17, 0x00, 0x02, 0xee, 0xff        /* SECP256R1, 2-byte key */
  };
  /* ServerHello form: a single entry, no list prefix. */
  static const ruint8 sh[] = { 0x00, 0x1d, 0x00, 0x02, 0x12, 0x34 };
  /* HelloRetryRequest form: just the selected group. */
  static const ruint8 hrr[] = { 0x00, 0x17 };
  /* key_exchange length over-declaring relative to the extension. */
  static const ruint8 over[] = { 0x00, 0x06, 0x00, 0x1d, 0xff, 0xff, 0x00 };

  ext.data = ch;
  ext.len = sizeof (ch);
  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_hello_ext_key_share_first (&ext, &entry));
  r_assert_cmphex (entry.group, ==, R_TLS_SUPPORTED_GROUP_X25519);
  r_assert_cmpuint (entry.len, ==, 4);
  r_assert_cmphex (entry.key[0], ==, 0xaa);
  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_hello_ext_key_share_next (&ext, &entry));
  r_assert_cmphex (entry.group, ==, R_TLS_SUPPORTED_GROUP_SECP256R1);
  r_assert_cmpuint (entry.len, ==, 2);
  r_assert_cmphex (entry.key[0], ==, 0xee);
  r_assert_cmpint (R_TLS_ERROR_EOB, ==, r_tls_hello_ext_key_share_next (&ext, &entry));

  ext.data = sh;
  ext.len = sizeof (sh);
  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_hello_ext_key_share_server (&ext, &entry));
  r_assert_cmphex (entry.group, ==, R_TLS_SUPPORTED_GROUP_X25519);
  r_assert_cmpuint (entry.len, ==, 2);
  r_assert_cmphex (entry.key[1], ==, 0x34);

  ext.data = hrr;
  ext.len = sizeof (hrr);
  r_assert_cmphex (r_tls_hello_ext_key_share_group (&ext), ==, R_TLS_SUPPORTED_GROUP_SECP256R1);

  /* An over-long key_exchange length never reads past the extension. */
  ext.data = over;
  ext.len = sizeof (over);
  r_assert_cmpint (R_TLS_ERROR_EOB, ==, r_tls_hello_ext_key_share_first (&ext, &entry));

  /* Buffers shorter than a prefix / header yield EOB, not an over-read. */
  ext.len = 1;
  r_assert_cmpint (R_TLS_ERROR_EOB, ==, r_tls_hello_ext_key_share_first (&ext, &entry));
  r_assert_cmpint (R_TLS_ERROR_INVAL, ==, r_tls_hello_ext_key_share_first (NULL, &entry));
}
RTEST_END;
