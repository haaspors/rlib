#include <rlib/rnet.h>
#include <rlib/crypto/raes.h>
#include <rlib/crypto/rhmac.h>
#include "oomhook.h"

#ifdef R_OS_LINUX
#include <sys/mman.h>
#include <unistd.h>
#endif

/* SRTP-AES-128-CM-HMAC-SHA1-80 */
/* a=ssrc:3027665466 cname:ceiNLmy6VHSE5Ja7 */
static const ruint8 masterkey[] = {
  0x3c, 0x39, 0xa8, 0x5c, 0x2d, 0xf0, 0x5e, 0x52, 0x7e, 0x79, 0x12, 0xba, 0x60, 0xc5, 0x25, 0xfe,
  0x29, 0xf7, 0x97, 0xd9, 0xda, 0xa3, 0x17, 0x60, 0xdf, 0x34, 0xb9, 0x5f, 0x87, 0xd3
};
static const ruint8 masterkey2[] = {
  0x91, 0x0e, 0x4f, 0x2b, 0xc7, 0x83, 0x1a, 0x6d, 0x40, 0x22, 0xf9, 0x0c, 0x55, 0xe8, 0x37, 0xb4,
  0x1c, 0x6a, 0x08, 0xd3, 0xe5, 0x59, 0x72, 0x84, 0xbe, 0x11, 0xa7, 0x3f, 0x02, 0x9c
};
static const ruint32 ssrc = 0xb476823a;
static const rchar cname[] = "ceiNLmy6VHSE5Ja7";

static const ruint8 pkt_srtp_aes_128_cm_opus[] = {
  0x90, 0xef, 0x41, 0xcd, 0x55, 0x50, 0xbe, 0x52, 0xb4, 0x76, 0x82, 0x3a, 0xbe, 0xde, 0x00, 0x02,
  0x32, 0x54, 0xe1, 0xe1, 0x10, 0xaa, 0x00, 0x00, 0xd7, 0x3e, 0xf0, 0x0e, 0x5a, 0xef, 0x66, 0x95,
  0x24, 0x99, 0x30, 0xb0, 0x99, 0xd6, 0xd1, 0x35, 0x10, 0x22, 0xd8, 0x30, 0xb1, 0x45, 0x30, 0xc9,
  0x49, 0x6f, 0xdc, 0xd6, 0x80, 0x31, 0xfe, 0x29, 0x8d, 0x6d, 0x56, 0xa9, 0xa3, 0x93, 0xa5, 0x10,
  0x89, 0x89, 0x57, 0xb8, 0xbf, 0x8c, 0xb3, 0x5f, 0x0c, 0xe7, 0xc0, 0x89, 0x8d, 0x99, 0x3a, 0xaa,
  0xbd, 0xc1, 0xbd, 0x7f, 0x5a, 0xd1, 0xec, 0x9a, 0x26, 0xd8, 0x31, 0x0a, 0x20, 0xa1, 0xcf, 0x6a,
  0x08, 0xd2, 0x3e, 0x15, 0xcf, 0x0e, 0xfb, 0xdb, 0xe1, 0x64, 0x49, 0x7e, 0x9a
};

static const ruint8 pkt_rtp_opus[] = {
  0x90, 0xef, 0x41, 0xcd, 0x55, 0x50, 0xbe, 0x52, 0xb4, 0x76, 0x82, 0x3a, 0xbe, 0xde, 0x00, 0x02,
  0x32, 0x54, 0xe1, 0xe1, 0x10, 0xaa, 0x00, 0x00, 0x78, 0x03, 0x9c, 0xdb, 0x17, 0x91, 0x6b, 0xe3,
  0xb1, 0x02, 0x0a, 0xf1, 0xa5, 0x56, 0xe1, 0xc4, 0xf0, 0x2d, 0xf0, 0x1c, 0x90, 0x16, 0x0f, 0x34,
  0x2e, 0xc2, 0x34, 0xab, 0x93, 0xfc, 0xf9, 0xde, 0x7f, 0x94, 0xb3, 0x10, 0xaf, 0x10, 0xf3, 0x23,
  0x3b, 0xce, 0xd7, 0x9f, 0x55, 0xa0, 0x70, 0x33, 0x62, 0x9a, 0x72, 0xe9, 0x28, 0xcd, 0x40, 0xa5,
  0xae, 0x61, 0xca, 0xa1, 0xf6, 0x72, 0x7c, 0x10, 0xce, 0x6e, 0xd6, 0xd9, 0x87, 0x16, 0xb1, 0xe8,
  0x22, 0x66, 0x28
};

static const ruint8 pkt_srtcp_aes_128_cm[] = {
  0x80, 0xc8, 0x00, 0x06, 0xb4, 0x76, 0x82, 0x3a, 0x47, 0x9b, 0xb7, 0x9d, 0x9e, 0x09, 0x15, 0xca,
  0x10, 0x80, 0x43, 0x20, 0x32, 0x7d, 0x42, 0xd9, 0xc9, 0x49, 0xe8, 0x6b, 0x1f, 0xd1, 0x78, 0xe2,
  0xd7, 0xc3, 0x7e, 0x3b, 0x23, 0x6d, 0x4b, 0x99, 0x96, 0x81, 0x5a, 0x7d, 0xbb, 0x18, 0x17, 0xf8,
  0x57, 0x3e, 0xe4, 0x3a, 0x02, 0xce, 0xb6, 0x24, 0x80, 0x00, 0x00, 0x01, 0x65, 0x89, 0xe9, 0xde,
  0x21, 0x01, 0x61, 0xb5, 0xde, 0xbe
};

static const ruint8 pkt_rtcp_sr_sdes[] = {
  0x80, 0xc8, 0x00, 0x06, 0xb4, 0x76, 0x82, 0x3a, 0xdc, 0x23, 0x27, 0xb2, 0xac, 0x34, 0x8f, 0x54,
  0x55, 0x50, 0xcd, 0x92, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x01, 0x75, 0x81, 0xca, 0x00, 0x06,
  0xb4, 0x76, 0x82, 0x3a, 0x01, 0x10, 0x63, 0x65, 0x69, 0x4e, 0x4c, 0x6d, 0x79, 0x36, 0x56, 0x48,
  0x53, 0x45, 0x35, 0x4a, 0x61, 0x37, 0x00, 0x00
};

RTEST (rsrtp, no_crypto_ctx, RTEST_FAST)
{
  RSRTPCtx * ctx;
  RBuffer * buf;
  RSRTPError err;

  r_assert_cmpptr ((ctx = r_srtp_ctx_new ()), !=, NULL);

  r_assert_cmpptr ((buf = r_buffer_new_dup (pkt_rtp_opus, sizeof (pkt_rtp_opus))), !=, NULL);
  r_assert_cmpptr (r_srtp_encrypt_rtp (ctx, buf, &err), ==, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_NO_CRYPTO_CTX);
  r_buffer_unref (buf);

  r_assert_cmpptr ((buf = r_buffer_new_dup (pkt_rtcp_sr_sdes, sizeof (pkt_rtcp_sr_sdes))), !=, NULL);
  r_assert_cmpptr (r_srtp_encrypt_rtcp (ctx, buf, &err), ==, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_NO_CRYPTO_CTX);
  r_buffer_unref (buf);

  r_srtp_ctx_unref (ctx);
}
RTEST_END;

RTEST (rsrtp, add_crypto_ctx, RTEST_FAST)
{
  RSRTPCtx * ctx;

  r_assert_cmpptr ((ctx = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (ctx, 0xcafebabe,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey), ==, R_SRTP_ERROR_OK);
  r_srtp_ctx_unref (ctx);
}
RTEST_END;

RTEST (rsrtp, decrypt_aes_128_cm, RTEST_FAST)
{
  RSRTPCtx * ctx;
  RBuffer * buf, * res;
  RSRTPError err;

  r_assert_cmpptr ((ctx = r_srtp_ctx_new ()), !=, NULL);

  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (ctx, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey), ==, R_SRTP_ERROR_OK);

  r_assert_cmpptr ((buf = r_buffer_new_dup (pkt_srtp_aes_128_cm_opus, sizeof (pkt_srtp_aes_128_cm_opus))), !=, NULL);

  r_assert_cmpptr ((res = r_srtp_decrypt_rtp (ctx, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  r_assert_cmpbufmem (res, 0, -1, ==, pkt_rtp_opus, sizeof (pkt_rtp_opus));
  r_buffer_unref (res);

  /* Replaying the packet should yield R_SRTP_ERROR_REPLAYED */
  r_assert_cmpptr ((res = r_srtp_decrypt_rtp (ctx, buf, &err)), ==, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_REPLAYED);

  r_buffer_unref (buf);
  r_srtp_ctx_unref (ctx);
}
RTEST_END;

/* Padding is encrypted as the payload is, and what comes last in the protected packet says
 * nothing of it (RFC 3711 3.1). */
RTEST_LOOP (rsrtp, padding, RTEST_FAST, 0, 256)
{
  RSRTPCtx * enc, * dec, * plain;
  RBuffer * buf, * res, * whole, * out;
  RSRTPError err;
  ruint8 raw[64], one[64 + 10], other[64 + 10];

  r_memset (raw, 0x5a, sizeof (raw));
  r_memcpy (raw, pkt_rtp_opus, 12);
  raw[0] = 0xa0;                            /* padding, and no extension */
  raw[3] = (ruint8) __i;
  raw[sizeof (raw) - 1] = 8;

  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((plain = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (enc, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (dec, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (plain, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey), ==, R_SRTP_ERROR_OK);

  r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sizeof (raw))), !=, NULL);
  r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
  r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, res, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  r_assert_cmpbufmem (out, 0, -1, ==, raw, sizeof (raw));
  r_buffer_unref (out);
  r_buffer_unref (buf);

  raw[0] = 0x80;
  r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sizeof (raw))), !=, NULL);
  r_assert_cmpptr ((whole = r_srtp_encrypt_rtp (plain, buf, &err)), !=, NULL);
  r_assert_cmpuint (r_buffer_extract (res, 0, one, sizeof (one)), ==, sizeof (one));
  r_assert_cmpuint (r_buffer_extract (whole, 0, other, sizeof (other)), ==, sizeof (other));
  r_assert_cmpmem (one + 12, ==, other + 12, sizeof (raw) - 12);
  r_buffer_unref (whole);
  r_buffer_unref (res);
  r_buffer_unref (buf);
  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (dec);
  r_srtp_ctx_unref (plain);
}
RTEST_END;

/* A packet can be sent for its header alone. */
RTEST_LOOP (rsrtp, no_payload, RTEST_FAST, 0, 4)
{
  static const ruint8 pkt[] = {
    0x90, 0x6f, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0xca, 0xfe, 0xba, 0xbe,
    0xbe, 0xde, 0x00, 0x01, 0x10, 0x2a, 0x00, 0x00
  };
  RSRTPCtx * enc, * dec;
  RBuffer * buf, * res, * out;
  RSRTPError err;
  ruint8 raw[sizeof (pkt)];
  rsize size = (__i & 1) ? sizeof (pkt) : R_RTP_HDR_SIZE;

  r_memcpy (raw, pkt, sizeof (pkt));
  if (size == R_RTP_HDR_SIZE)
    raw[0] = 0x80;

  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (enc, 0xcafebabe,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (dec, 0xcafebabe,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey), ==, R_SRTP_ERROR_OK);
  if (__i & 2) {
    r_assert_cmpint (r_srtp_set_encrypted_header_extension (enc, 1, TRUE), ==, R_SRTP_ERROR_OK);
    r_assert_cmpint (r_srtp_set_encrypted_header_extension (dec, 1, TRUE), ==, R_SRTP_ERROR_OK);
  }

  r_assert_cmpptr ((buf = r_buffer_new_dup (raw, size)), !=, NULL);
  r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  r_assert_cmpuint (r_buffer_get_size (res), ==, size + 10);
  r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, res, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  r_assert_cmpbufmem (out, 0, -1, ==, raw, size);
  r_buffer_unref (out);

  /* It's authentic all the same. */
  r_assert_cmpptr (r_srtp_decrypt_rtp (dec, res, &err), ==, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_REPLAYED);
  r_buffer_unref (res);
  r_buffer_unref (buf);

  /* The shortest SRTCP packet is just the sender's SSRC. */
  r_memcpy (raw, "\x80\xc9\x00\x01\xca\xfe\xba\xbe", 8);
  r_assert_cmpptr ((buf = r_buffer_new_dup (raw, 8)), !=, NULL);
  r_assert_cmpptr ((res = r_srtp_encrypt_rtcp (enc, buf, &err)), !=, NULL);
  r_assert_cmpptr ((out = r_srtp_decrypt_rtcp (dec, res, &err)), !=, NULL);
  r_assert_cmpbufmem (out, 0, -1, ==, raw, 8);
  r_buffer_unref (out);
  r_buffer_unref (res);
  r_buffer_unref (buf);

  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (dec);
}
RTEST_END;

RTEST (rsrtp, encrypt_aes_128_cm, RTEST_FAST)
{
  RSRTPCtx * ctx;
  RBuffer * buf, * res;
  RSRTPError err;

  r_assert_cmpptr ((ctx = r_srtp_ctx_new ()), !=, NULL);

  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (ctx, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey), ==, R_SRTP_ERROR_OK);

  r_assert_cmpptr ((buf = r_buffer_new_dup (pkt_rtp_opus, sizeof (pkt_rtp_opus))), !=, NULL);

  r_assert_cmpptr ((res = r_srtp_encrypt_rtp (ctx, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  r_assert_cmpbufmem (res, 0, -1, ==, pkt_srtp_aes_128_cm_opus, sizeof (pkt_srtp_aes_128_cm_opus));
  r_buffer_unref (res);

  /* Replaying the packet should yield R_SRTP_ERROR_REPLAYED */
  r_assert_cmpptr ((res = r_srtp_encrypt_rtp (ctx, buf, &err)), ==, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_REPLAYED);

  r_buffer_unref (buf);
  r_srtp_ctx_unref (ctx);
}
RTEST_END;

/* It only differs in how much of the tag is sent. */
RTEST (rsrtp, aes_128_cm_with_32_bit_tag, RTEST_FAST)
{
  const rsize size = sizeof (pkt_srtp_aes_128_cm_opus) - (80 - 32) / 8;
  RSRTPCtx * enc, * dec;
  RBuffer * buf, * res, * out;
  RSRTPError err;

  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (enc, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_32, masterkey), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (dec, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_32, masterkey), ==, R_SRTP_ERROR_OK);

  r_assert_cmpptr ((buf = r_buffer_new_dup (pkt_rtp_opus, sizeof (pkt_rtp_opus))), !=, NULL);
  r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
  r_assert_cmpbufmem (res, 0, -1, ==, pkt_srtp_aes_128_cm_opus, size);
  r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, res, &err)), !=, NULL);
  r_assert_cmpbufmem (out, 0, -1, ==, pkt_rtp_opus, sizeof (pkt_rtp_opus));

  r_buffer_unref (out);
  r_buffer_unref (res);
  r_buffer_unref (buf);
  r_srtp_ctx_unref (dec);
  r_srtp_ctx_unref (enc);
}
RTEST_END;

RTEST (rsrtp, bidirectional_keys, RTEST_FAST)
{
  RSRTPCtx * a, * b;
  RBuffer * buf, * enc, * dec;
  RSRTPError err;

  /* RFC 5764 4.2: send and receive use different keys. Peer A sends with
   * masterkey and receives with masterkey2; peer B is the mirror. A must
   * encrypt with its send key, so the ciphertext matches the masterkey
   * vector -- not the receive key it would reuse under the bug. */
  r_assert_cmpptr ((a = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((b = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_srtp_add_crypto_context_with_filter_dual (a, R_SRTP_FILTER_ANY,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey2, masterkey), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_crypto_context_with_filter_dual (b, R_SRTP_FILTER_ANY,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey, masterkey2), ==, R_SRTP_ERROR_OK);

  r_assert_cmpptr ((buf = r_buffer_new_dup (pkt_rtp_opus, sizeof (pkt_rtp_opus))), !=, NULL);

  /* A encrypts outbound with its send key (masterkey). */
  r_assert_cmpptr ((enc = r_srtp_encrypt_rtp (a, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  r_assert_cmpbufmem (enc, 0, -1, ==, pkt_srtp_aes_128_cm_opus, sizeof (pkt_srtp_aes_128_cm_opus));

  /* B decrypts inbound with its receive key (also masterkey). */
  r_assert_cmpptr ((dec = r_srtp_decrypt_rtp (b, enc, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  r_assert_cmpbufmem (dec, 0, -1, ==, pkt_rtp_opus, sizeof (pkt_rtp_opus));
  r_buffer_unref (dec);

  r_buffer_unref (enc);
  r_buffer_unref (buf);
  r_srtp_ctx_unref (a);
  r_srtp_ctx_unref (b);
}
RTEST_END;

static const struct {
  RBuffer * (*encrypt) (RSRTPCtx * ctx, RBuffer * packet, RSRTPError * err);
  RBuffer * (*decrypt) (RSRTPCtx * ctx, RBuffer * packet, RSRTPError * err);
  const ruint8 * plain;
  rsize size;
  rsize seqno;          /* where the sequence number ends, 0 for SRTCP, which gets one when encrypted */
} r_test_srtp_protos[] = {
  { r_srtp_encrypt_rtp,  r_srtp_decrypt_rtp,  pkt_rtp_opus, sizeof (pkt_rtp_opus), 3 },
  { r_srtp_encrypt_rtcp, r_srtp_decrypt_rtcp, pkt_rtcp_sr_sdes, sizeof (pkt_rtcp_sr_sdes), 0 },
};

/* The packet to send after the plain one. */
static RBuffer *
r_test_srtp_proto_next (rsize idx)
{
  ruint8 raw[256];

  r_memcpy (raw, r_test_srtp_protos[idx].plain, r_test_srtp_protos[idx].size);
  if (r_test_srtp_protos[idx].seqno > 0)
    raw[r_test_srtp_protos[idx].seqno]++;
  return r_buffer_new_dup (raw, r_test_srtp_protos[idx].size);
}

/* The two ends each choose an SSRC, and for one that only sends receiver reports it's often 1. */
RTEST_LOOP (rsrtp, same_ssrc_in_both_directions, RTEST_FAST, 0, R_N_ELEMENTS (r_test_srtp_protos))
{
  RSRTPCtx * ctx[2];
  RBuffer * buf, * enc[2], * dec;
  RSRTPError err;
  ruint i;

  for (i = 0; i < R_N_ELEMENTS (ctx); i++) {
    r_assert_cmpptr ((ctx[i] = r_srtp_ctx_new ()), !=, NULL);
    r_assert_cmpint (r_srtp_add_crypto_context_with_filter_dual (ctx[i], R_SRTP_FILTER_ANY,
          R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, i == 0 ? masterkey2 : masterkey,
          i == 0 ? masterkey : masterkey2), ==, R_SRTP_ERROR_OK);
  }

  r_assert_cmpptr ((buf = r_buffer_new_dup (r_test_srtp_protos[__i].plain, r_test_srtp_protos[__i].size)), !=, NULL);
  for (i = 0; i < R_N_ELEMENTS (ctx); i++) {
    r_assert_cmpptr ((enc[i] = r_test_srtp_protos[__i].encrypt (ctx[i], buf, &err)), !=, NULL);
    r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  }
  for (i = 0; i < R_N_ELEMENTS (ctx); i++) {
    /* What we sent ourselves is authentic only at the other end. */
    r_assert_cmpptr (r_test_srtp_protos[__i].decrypt (ctx[i], enc[i], &err), ==, NULL);
    r_assert_cmpint (err, ==, R_SRTP_ERROR_AUTH);
    r_assert_cmpptr ((dec = r_test_srtp_protos[__i].decrypt (ctx[i], enc[1 - i], &err)), !=, NULL);
    r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
    r_assert_cmpbufmem (dec, 0, -1, ==, r_test_srtp_protos[__i].plain, r_test_srtp_protos[__i].size);
    r_buffer_unref (dec);
  }

  r_buffer_unref (enc[0]);
  r_buffer_unref (enc[1]);
  r_buffer_unref (buf);
  r_srtp_ctx_unref (ctx[0]);
  r_srtp_ctx_unref (ctx[1]);
}
RTEST_END;

/* With one key for both directions, only the one that comes first can use the SSRC. The other
 * would have the same keystream, and take the packets of the first if they're sent back. */
RTEST_LOOP (rsrtp, same_key_in_both_directions, RTEST_FAST, 0, R_N_ELEMENTS (r_test_srtp_protos))
{
  static const ruint8 mki[] = { 0xaa }, mki2[] = { 0xbb };
  RSRTPCtx * a, * b;
  RBuffer * buf, * enc, * dec;
  RSRTPError err;

  r_assert_cmpptr ((buf = r_buffer_new_dup (r_test_srtp_protos[__i].plain, r_test_srtp_protos[__i].size)), !=, NULL);
  r_assert_cmpptr ((a = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((b = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_srtp_add_crypto_context_with_filter (a, R_SRTP_FILTER_ANY,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_crypto_context_with_filter (b, R_SRTP_FILTER_ANY,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey), ==, R_SRTP_ERROR_OK);

  r_assert_cmpptr ((enc = r_test_srtp_protos[__i].encrypt (a, buf, &err)), !=, NULL);
  r_assert_cmpptr (r_test_srtp_protos[__i].decrypt (a, enc, &err), ==, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_WRONG_DIRECTION);
  r_assert_cmpptr ((dec = r_test_srtp_protos[__i].decrypt (b, enc, &err)), !=, NULL);
  r_buffer_unref (dec);
  r_assert_cmpptr (r_test_srtp_protos[__i].encrypt (b, buf, &err), ==, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_WRONG_DIRECTION);
  r_buffer_unref (enc);
  r_srtp_ctx_unref (a);
  r_srtp_ctx_unref (b);

  /* That goes for a key that the first direction no longer uses too. */
  r_assert_cmpptr ((a = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((b = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc_with_mki (a, ssrc, R_SRTP_CS_AES_128_CM_HMAC_SHA1_80,
        sizeof (mki), masterkey, masterkey, mki), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_master_key (a, ssrc, masterkey2, masterkey2, mki2), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc_with_mki (b, ssrc, R_SRTP_CS_AES_128_CM_HMAC_SHA1_80,
        sizeof (mki), masterkey, masterkey, mki), ==, R_SRTP_ERROR_OK);
  r_assert_cmpptr ((enc = r_test_srtp_protos[__i].encrypt (b, buf, &err)), !=, NULL);
  r_assert_cmpint (r_srtp_set_send_master_key (a, ssrc, mki2), ==, R_SRTP_ERROR_OK);
  r_assert_cmpptr ((dec = r_test_srtp_protos[__i].encrypt (a, buf, &err)), !=, NULL);
  r_buffer_unref (dec);
  r_assert_cmpptr (r_test_srtp_protos[__i].decrypt (a, enc, &err), ==, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_WRONG_DIRECTION);
  r_buffer_unref (enc);
  r_srtp_ctx_unref (a);
  r_srtp_ctx_unref (b);
  r_buffer_unref (buf);
}
RTEST_END;

/* A packet that isn't authentic doesn't make a direction the first. */
RTEST_LOOP (rsrtp, forged_packet_with_new_key, RTEST_FAST, 0, R_N_ELEMENTS (r_test_srtp_protos))
{
  RSRTPCtx * a, * b;
  RBuffer * buf, * enc, * dec;
  RSRTPError err;
  ruint8 key[sizeof (masterkey)];

  r_memset (key, 0x5a, sizeof (key));
  r_assert_cmpptr ((buf = r_buffer_new_dup (r_test_srtp_protos[__i].plain, r_test_srtp_protos[__i].size)), !=, NULL);
  r_assert_cmpptr ((a = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((b = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_srtp_add_crypto_context_with_filter_dual (a, R_SRTP_FILTER_ANY,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey, masterkey2), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_crypto_context_with_filter_dual (b, R_SRTP_FILTER_ANY,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey2, masterkey), ==, R_SRTP_ERROR_OK);

  r_assert_cmpptr ((enc = r_test_srtp_protos[__i].encrypt (b, buf, &err)), !=, NULL);
  r_assert_cmpptr ((dec = r_test_srtp_protos[__i].decrypt (a, enc, &err)), !=, NULL);
  r_buffer_unref (dec);
  r_buffer_unref (enc);

  /* That goes for a stream which is there from before too. */
  r_assert_cmpint (r_srtp_update_crypto_context_for_ssrc (a, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, key), ==, R_SRTP_ERROR_OK);
  r_buffer_unref (buf);
  r_assert_cmpptr ((buf = r_test_srtp_proto_next (__i)), !=, NULL);
  r_assert_cmpptr ((enc = r_test_srtp_protos[__i].encrypt (b, buf, &err)), !=, NULL);
  r_assert_cmpptr (r_test_srtp_protos[__i].decrypt (a, enc, &err), ==, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_AUTH);
  r_buffer_unref (enc);

  r_assert_cmpptr ((enc = r_test_srtp_protos[__i].encrypt (a, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  r_assert_cmpptr (r_test_srtp_protos[__i].decrypt (a, enc, &err), ==, NULL);
  r_buffer_unref (enc);

  r_buffer_unref (buf);
  r_srtp_ctx_unref (a);
  r_srtp_ctx_unref (b);
}
RTEST_END;

/* RFC 6904 Appendix A: AES-CM header-extension encryption. The key is the
 * RFC 3711 Appendix B.3 master key (16 bytes) followed by the master salt
 * (14 bytes), matching how a crypto context is keyed. */
static const ruint8 rfc6904_key[] = {
  0xe1, 0xf9, 0x7a, 0x0d, 0x3e, 0x01, 0x8b, 0xe0, 0xd6, 0x4f, 0xa3, 0x2c, 0x06, 0xde, 0x41, 0x39,
  0x0e, 0xc6, 0x75, 0xad, 0x49, 0x8a, 0xfe, 0xeb, 0xb6, 0x96, 0x0b, 0x3a, 0xab, 0xe6
};

/* SSRC 0xcafebabe, seq 0x1234, ROC 0, one-byte (0xBEDE) extension of six
 * words holding elements with IDs 1..4, then an 8-byte payload. */
static const ruint8 rfc6904_rtp[] = {
  0x90, 0x00, 0x12, 0x34, 0x00, 0x00, 0x00, 0x00, 0xca, 0xfe, 0xba, 0xbe,
  0xbe, 0xde, 0x00, 0x06,
  0x17, 0x41, 0x42, 0x73, 0xa4, 0x75, 0x26, 0x27, 0x48, 0x22, 0x00, 0x00, 0xc8, 0x30, 0x8e, 0x46,
  0x55, 0x99, 0x63, 0x86, 0xb3, 0x95, 0xfb, 0x00,
  0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0x00, 0x01
};

/* The extension bodies of IDs 1, 3 and 4 encrypted; ID 2's body (0000c8),
 * every element header and the trailing padding byte stay in the clear. */
static const ruint8 rfc6904_ext_cipher[] = {
  0x17, 0x58, 0x8a, 0x92, 0x70, 0xf4, 0xe1, 0x5e, 0x1c, 0x22, 0x00, 0x00, 0xc8, 0x30, 0x95, 0x46,
  0xa9, 0x94, 0xf0, 0xbc, 0x54, 0x78, 0x97, 0x00
};

static void
rfc6904_add_ids (RSRTPCtx * ctx)
{
  r_assert_cmpint (r_srtp_set_encrypted_header_extension (ctx, 1, TRUE), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_set_encrypted_header_extension (ctx, 3, TRUE), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_set_encrypted_header_extension (ctx, 4, TRUE), ==, R_SRTP_ERROR_OK);
}

RTEST (rsrtp, hdr_ext_bad_id, RTEST_FAST)
{
  RSRTPCtx * ctx;

  r_assert_cmpptr ((ctx = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_srtp_set_encrypted_header_extension (NULL, 1, TRUE), ==, R_SRTP_ERROR_INVAL);
  r_assert_cmpint (r_srtp_set_encrypted_header_extension (ctx, 0, TRUE), ==, R_SRTP_ERROR_INVAL);
  /* Clearing an ID on a context that never enabled encryption is a no-op. */
  r_assert_cmpint (r_srtp_set_encrypted_header_extension (ctx, 5, FALSE), ==, R_SRTP_ERROR_OK);
  r_srtp_ctx_unref (ctx);
}
RTEST_END;

RTEST (rsrtp, encrypt_hdr_ext_rfc6904, RTEST_FAST)
{
  RSRTPCtx * ctx;
  RBuffer * buf, * res;
  RSRTPError err;

  r_assert_cmpptr ((ctx = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (ctx, 0xcafebabe,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, rfc6904_key), ==, R_SRTP_ERROR_OK);
  rfc6904_add_ids (ctx);

  r_assert_cmpptr ((buf = r_buffer_new_dup (rfc6904_rtp, sizeof (rfc6904_rtp))), !=, NULL);
  r_assert_cmpptr ((res = r_srtp_encrypt_rtp (ctx, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);

  /* The 4-byte extension header (BEDE 0006) is not encrypted. */
  r_assert_cmpbufmem (res, 12, 4, ==, rfc6904_rtp + 12, 4);
  /* The 24-byte extension data matches the RFC 6904 A.2 ciphertext exactly. */
  r_assert_cmpbufmem (res, 16, sizeof (rfc6904_ext_cipher), ==,
      rfc6904_ext_cipher, sizeof (rfc6904_ext_cipher));

  r_buffer_unref (res);
  r_buffer_unref (buf);
  r_srtp_ctx_unref (ctx);
}
RTEST_END;

RTEST (rsrtp, hdr_ext_roundtrip, RTEST_FAST)
{
  RSRTPCtx * enc, * dec;
  RBuffer * buf, * res, * out;
  RSRTPError err;

  /* Distinct contexts: encrypt marks the stream outbound, decrypt inbound. */
  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (enc, 0xcafebabe,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, rfc6904_key), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (dec, 0xcafebabe,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, rfc6904_key), ==, R_SRTP_ERROR_OK);
  rfc6904_add_ids (enc);
  rfc6904_add_ids (dec);

  r_assert_cmpptr ((buf = r_buffer_new_dup (rfc6904_rtp, sizeof (rfc6904_rtp))), !=, NULL);
  r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  r_assert_cmpbufmem (res, 16, sizeof (rfc6904_ext_cipher), ==,
      rfc6904_ext_cipher, sizeof (rfc6904_ext_cipher));

  /* Decrypting restores the original packet, extension and all. */
  r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, res, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  r_assert_cmpbufmem (out, 0, -1, ==, rfc6904_rtp, sizeof (rfc6904_rtp));

  r_buffer_unref (out);
  r_buffer_unref (res);
  r_buffer_unref (buf);
  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (dec);
}
RTEST_END;

RTEST (rsrtp, hdr_ext_auth_covers_ciphertext, RTEST_FAST)
{
  RSRTPCtx * enc, * dec;
  RBuffer * buf, * res, * tampered;
  RSRTPError err;
  ruint8 raw[128];
  rsize size;

  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (enc, 0xcafebabe,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, rfc6904_key), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (dec, 0xcafebabe,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, rfc6904_key), ==, R_SRTP_ERROR_OK);
  rfc6904_add_ids (enc);
  rfc6904_add_ids (dec);

  r_assert_cmpptr ((buf = r_buffer_new_dup (rfc6904_rtp, sizeof (rfc6904_rtp))), !=, NULL);
  r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);

  /* Flip a byte of the encrypted extension: the auth tag covers the encrypted
   * form (RFC 6904), so verification must fail before any decryption. */
  size = r_buffer_get_size (res);
  r_assert_cmpuint (r_buffer_extract (res, 0, raw, size), ==, size);
  raw[16] ^= 0xff;
  r_assert_cmpptr ((tampered = r_buffer_new_dup (raw, size)), !=, NULL);
  r_assert_cmpptr (r_srtp_decrypt_rtp (dec, tampered, &err), ==, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_AUTH);

  r_buffer_unref (tampered);
  r_buffer_unref (res);
  r_buffer_unref (buf);
  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (dec);
}
RTEST_END;

RTEST (rsrtp, hdr_ext_late_registration_ignored, RTEST_FAST)
{
  RSRTPCtx * ctx;
  RBuffer * buf, * res;
  RSRTPError err;
  ruint8 raw[sizeof (rfc6904_rtp)];

  /* The per-stream keys are derived when the stream is first used, so an ID
   * registered after that has no effect on the existing stream: its extension
   * stays in the clear. This documents the "configure before traffic" contract. */
  r_assert_cmpptr ((ctx = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (ctx, 0xcafebabe,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, rfc6904_key), ==, R_SRTP_ERROR_OK);

  /* First packet creates the stream while no IDs are registered. */
  r_assert_cmpptr ((buf = r_buffer_new_dup (rfc6904_rtp, sizeof (rfc6904_rtp))), !=, NULL);
  r_assert_cmpptr ((res = r_srtp_encrypt_rtp (ctx, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  r_assert_cmpbufmem (res, 16, 24, ==, rfc6904_rtp + 16, 24);
  r_buffer_unref (res);
  r_buffer_unref (buf);

  /* Registering now must not retroactively key the already-created stream. */
  rfc6904_add_ids (ctx);
  r_memcpy (raw, rfc6904_rtp, sizeof (rfc6904_rtp));
  raw[3] = 0x35;                 /* bump the sequence so it is not a replay */
  r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sizeof (raw))), !=, NULL);
  r_assert_cmpptr ((res = r_srtp_encrypt_rtp (ctx, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  r_assert_cmpbufmem (res, 16, 24, ==, rfc6904_rtp + 16, 24);
  r_buffer_unref (res);
  r_buffer_unref (buf);

  r_srtp_ctx_unref (ctx);
}
RTEST_END;

/* Two-byte header form (profile 0x100x): ID 1 len 4 (deadbeef) then padding. */
static const ruint8 twobyte_rtp[] = {
  0x90, 0x00, 0x11, 0x11, 0x00, 0x00, 0x00, 0x00, 0xca, 0xfe, 0xba, 0xbe,
  0x10, 0x00, 0x00, 0x02,
  0x01, 0x04, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x00,
  0xaa, 0xbb, 0xcc, 0xdd
};

RTEST (rsrtp, hdr_ext_twobyte_roundtrip, RTEST_FAST)
{
  RSRTPCtx * enc, * dec;
  RBuffer * buf, * res, * out;
  RSRTPError err;
  ruint8 raw[128];

  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (enc, 0xcafebabe,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, rfc6904_key), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (dec, 0xcafebabe,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, rfc6904_key), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_set_encrypted_header_extension (enc, 1, TRUE), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_set_encrypted_header_extension (dec, 1, TRUE), ==, R_SRTP_ERROR_OK);

  r_assert_cmpptr ((buf = r_buffer_new_dup (twobyte_rtp, sizeof (twobyte_rtp))), !=, NULL);
  r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);

  /* The 2-byte element header (01 04) and the trailing padding stay clear,
   * while the 4-byte body is transformed. */
  r_assert_cmpbufmem (res, 16, 2, ==, twobyte_rtp + 16, 2);
  r_assert_cmpuint (r_buffer_extract (res, 0, raw, r_buffer_get_size (res)), >, 0);
  r_assert_cmpmem (raw + 18, !=, twobyte_rtp + 18, 4);

  r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, res, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  r_assert_cmpbufmem (out, 0, -1, ==, twobyte_rtp, sizeof (twobyte_rtp));

  r_buffer_unref (out);
  r_buffer_unref (res);
  r_buffer_unref (buf);
  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (dec);
}
RTEST_END;

/* ID 0 is for padding, which has no length. With one it ends the extension (RFC 8285 4.1.2). */
RTEST (rsrtp, hdr_ext_id_zero_ends_it, RTEST_FAST)
{
  static const ruint8 raw[] = {
    0x90, 0x00, 0x11, 0x11, 0x00, 0x00, 0x00, 0x00, 0xca, 0xfe, 0xba, 0xbe,
    0xbe, 0xde, 0x00, 0x03,
    0x11, 0xde, 0xad, 0x00, 0x02, 0xaa, 0xbb, 0xcc, 0x12, 0xbe, 0xef, 0xff,
    0xaa, 0xbb, 0xcc, 0xdd
  };
  RSRTPCtx * ctx;
  RBuffer * buf, * res;
  RSRTPError err;
  ruint8 out[sizeof (raw)];

  r_assert_cmpptr ((ctx = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (ctx, 0xcafebabe,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, rfc6904_key), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_set_encrypted_header_extension (ctx, 1, TRUE), ==, R_SRTP_ERROR_OK);
  r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sizeof (raw))), !=, NULL);
  r_assert_cmpptr ((res = r_srtp_encrypt_rtp (ctx, buf, &err)), !=, NULL);
  r_assert_cmpuint (r_buffer_extract (res, 0, out, sizeof (out)), ==, sizeof (out));
  r_assert_cmpmem (out + 17, !=, raw + 17, 2);
  r_assert_cmpmem (out + 19, ==, raw + 19, 9);
  r_buffer_unref (res);
  r_buffer_unref (buf);
  r_srtp_ctx_unref (ctx);
}
RTEST_END;

/* MKI (RFC 3711 3.1) tags each master key so a context can roll keys. */
static const ruint8 mki4_one[] = { 0x00, 0x00, 0x00, 0x01 };
static const ruint8 mkiA[] = { 0xaa, 0xaa };
static const ruint8 mkiB[] = { 0xbb, 0xbb };

/* Two staged keys sharing an ssrc: MKI A -> masterkey, MKI B -> masterkey2,
 * each keyed identically in both directions so enc/dec contexts mirror. */
static void
mki_add_two (RSRTPCtx * ctx)
{
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc_with_mki (ctx, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, sizeof (mkiA),
        masterkey, masterkey, mkiA), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_master_key (ctx, ssrc,
        masterkey2, masterkey2, mkiB), ==, R_SRTP_ERROR_OK);
}

RTEST (rsrtp, mki_invalid_args, RTEST_FAST)
{
  RSRTPCtx * ctx;

  r_assert_cmpptr ((ctx = r_srtp_ctx_new ()), !=, NULL);

  /* Bad ctx / size / NULL MKI on the constructor. */
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc_with_mki (NULL, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, 2, masterkey, masterkey, mkiA), ==, R_SRTP_ERROR_INVAL);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc_with_mki (ctx, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, 0, masterkey, masterkey, mkiA), ==, R_SRTP_ERROR_INVAL);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc_with_mki (ctx, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, R_SRTP_MAX_MKI_SIZE + 1,
        masterkey, masterkey, mkiA), ==, R_SRTP_ERROR_INVAL);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc_with_mki (ctx, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, 2, masterkey, masterkey, NULL), ==, R_SRTP_ERROR_INVAL);

  /* Staging a key on a missing context, or on one that has no MKI. */
  r_assert_cmpint (r_srtp_add_master_key (ctx, 0xdeadbeef,
        masterkey, masterkey, mkiA), ==, R_SRTP_ERROR_NO_CRYPTO_CTX);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (ctx, 0x1234,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_master_key (ctx, 0x1234,
        masterkey, masterkey, mkiA), ==, R_SRTP_ERROR_NO_CRYPTO_CTX);

  /* A real MKI context: duplicate MKI and unknown send selection are refused. */
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc_with_mki (ctx, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, 2, masterkey, masterkey, mkiA), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_master_key (ctx, ssrc,
        masterkey2, masterkey2, mkiA), ==, R_SRTP_ERROR_CRYPTO_CTX_EXISTS);
  r_assert_cmpint (r_srtp_set_send_master_key (ctx, ssrc, mkiB), ==, R_SRTP_ERROR_NO_CRYPTO_CTX);
  r_assert_cmpint (r_srtp_add_master_key (ctx, ssrc,
        masterkey2, masterkey2, mkiB), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_set_send_master_key (ctx, ssrc, mkiB), ==, R_SRTP_ERROR_OK);

  r_srtp_ctx_unref (ctx);
}
RTEST_END;

RTEST (rsrtp, mki_rtp_wire, RTEST_FAST)
{
  RSRTPCtx * ctx;
  RBuffer * buf, * res;
  RSRTPError err;
  rsize plain = sizeof (pkt_srtp_aes_128_cm_opus);
  rsize tag = 10;                  /* HMAC-SHA1-80 */

  r_assert_cmpptr ((ctx = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc_with_mki (ctx, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, sizeof (mki4_one),
        masterkey, masterkey, mki4_one), ==, R_SRTP_ERROR_OK);

  r_assert_cmpptr ((buf = r_buffer_new_dup (pkt_rtp_opus, sizeof (pkt_rtp_opus))), !=, NULL);
  r_assert_cmpptr ((res = r_srtp_encrypt_rtp (ctx, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);

  /* The MKI is inserted between the ciphertext and the auth tag, and the tag
   * does not cover it (RFC 3711 3.1). So header, ext, ciphertext and tag are
   * byte-for-byte the non-MKI vector, only pushed apart by the MKI. */
  r_assert_cmpuint (r_buffer_get_size (res), ==, plain + sizeof (mki4_one));
  r_assert_cmpbufmem (res, 0, plain - tag, ==, pkt_srtp_aes_128_cm_opus, plain - tag);
  r_assert_cmpbufmem (res, plain - tag, sizeof (mki4_one), ==, mki4_one, sizeof (mki4_one));
  r_assert_cmpbufmem (res, plain - tag + sizeof (mki4_one), tag, ==,
      pkt_srtp_aes_128_cm_opus + plain - tag, tag);

  r_buffer_unref (res);
  r_buffer_unref (buf);
  r_srtp_ctx_unref (ctx);
}
RTEST_END;

RTEST (rsrtp, mki_rollover, RTEST_FAST)
{
  RSRTPCtx * enc, * dec;
  RBuffer * buf, * res, * out;
  RSRTPError err;
  ruint8 raw[sizeof (pkt_rtp_opus)];
  rsize sz = sizeof (pkt_rtp_opus);
  rsize tag = 10, mkipos;

  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  mki_add_two (enc);
  mki_add_two (dec);

  /* First generation: the sender defaults to the first key (MKI A). */
  r_assert_cmpptr ((buf = r_buffer_new_dup (pkt_rtp_opus, sz)), !=, NULL);
  r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  mkipos = r_buffer_get_size (res) - tag - sizeof (mkiA);
  r_assert_cmpbufmem (res, mkipos, sizeof (mkiA), ==, mkiA, sizeof (mkiA));
  r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, res, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  r_assert_cmpbufmem (out, 0, -1, ==, pkt_rtp_opus, sz);
  r_buffer_unref (out);
  r_buffer_unref (res);
  r_buffer_unref (buf);

  /* Roll the sender to MKI B; the receiver follows by reading the MKI, and the
   * same context (replay window, ROC) carries over the key change. */
  r_assert_cmpint (r_srtp_set_send_master_key (enc, ssrc, mkiB), ==, R_SRTP_ERROR_OK);
  r_memcpy (raw, pkt_rtp_opus, sz);
  raw[3] = 0xce;                   /* bump the sequence so it is not a replay */
  r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sz)), !=, NULL);
  r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  mkipos = r_buffer_get_size (res) - tag - sizeof (mkiB);
  r_assert_cmpbufmem (res, mkipos, sizeof (mkiB), ==, mkiB, sizeof (mkiB));
  r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, res, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  r_assert_cmpbufmem (out, 0, -1, ==, raw, sz);
  r_buffer_unref (out);
  r_buffer_unref (res);
  r_buffer_unref (buf);

  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (dec);
}
RTEST_END;

RTEST (rsrtp, mki_rollover_key_index_independent, RTEST_FAST)
{
  RSRTPCtx * a, * c;
  RBuffer * buf, * ra, * rc;
  RSRTPError err;
  ruint8 raw[sizeof (pkt_rtp_opus)];
  rsize sz = sizeof (pkt_rtp_opus);
  ruint8 pa[256], pc[256];
  rsize na, nc;

  /* A rolls to MKI B before sending anything, so B is derived at stream
   * index 0. */
  r_assert_cmpptr ((a = r_srtp_ctx_new ()), !=, NULL);
  mki_add_two (a);
  r_assert_cmpint (r_srtp_set_send_master_key (a, ssrc, mkiB), ==, R_SRTP_ERROR_OK);
  r_memcpy (raw, pkt_rtp_opus, sz);
  raw[2] = 0x41; raw[3] = 0xff;    /* seq 0x41ff */
  r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sz)), !=, NULL);
  r_assert_cmpptr ((ra = r_srtp_encrypt_rtp (a, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  r_buffer_unref (buf);

  /* C sends once with MKI A (advancing its index), then rolls to B and sends
   * the same seq. The B key is thus re-derived at a nonzero index. Session-key
   * derivation must not depend on the packet index (RFC 3711 4.3.1, KDR 0), so
   * the same plaintext / SSRC / index / master key must encrypt identically. */
  r_assert_cmpptr ((c = r_srtp_ctx_new ()), !=, NULL);
  mki_add_two (c);
  r_assert_cmpptr ((buf = r_buffer_new_dup (pkt_rtp_opus, sz)), !=, NULL);   /* seq 0x41cd, MKI A */
  r_assert_cmpptr ((rc = r_srtp_encrypt_rtp (c, buf, &err)), !=, NULL);
  r_buffer_unref (rc);
  r_buffer_unref (buf);
  r_assert_cmpint (r_srtp_set_send_master_key (c, ssrc, mkiB), ==, R_SRTP_ERROR_OK);
  r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sz)), !=, NULL);            /* seq 0x41ff, MKI B */
  r_assert_cmpptr ((rc = r_srtp_encrypt_rtp (c, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  r_buffer_unref (buf);

  na = r_buffer_extract (ra, 0, pa, sizeof (pa));
  nc = r_buffer_extract (rc, 0, pc, sizeof (pc));
  r_assert_cmpuint (na, ==, nc);
  r_assert_cmpmem (pa, ==, pc, na);

  r_buffer_unref (ra);
  r_buffer_unref (rc);
  r_srtp_ctx_unref (a);
  r_srtp_ctx_unref (c);
}
RTEST_END;

RTEST (rsrtp, mki_unknown_rejected, RTEST_FAST)
{
  RSRTPCtx * enc, * dec;
  RBuffer * buf, * res;
  RSRTPError err;

  /* enc knows A and B and sends with B; dec only knows A. */
  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  mki_add_two (enc);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc_with_mki (dec, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, sizeof (mkiA),
        masterkey, masterkey, mkiA), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_set_send_master_key (enc, ssrc, mkiB), ==, R_SRTP_ERROR_OK);

  r_assert_cmpptr ((buf = r_buffer_new_dup (pkt_rtp_opus, sizeof (pkt_rtp_opus))), !=, NULL);
  r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);

  /* dec has no master key for MKI B: rejected before any auth/decrypt. */
  r_assert_cmpptr (r_srtp_decrypt_rtp (dec, res, &err), ==, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_NO_CRYPTO_CTX);

  r_buffer_unref (res);
  r_buffer_unref (buf);
  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (dec);
}
RTEST_END;

/* EKT (RFC 8870): a 128-bit AES Key Wrap key-encryption key. */
static const ruint8 ektkek128[16] = {
  0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
  0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff
};
#define EKT_SPI 0x1234
static const ruint8 ektkek128b[16] = {
  0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
  0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0
};
#define EKT_SPI2 0x5678

/* Full EKT field size for AES-128-CM: AESKW-pad(1 + 16 + 8) + 7 trailer. */
#define EKT_FULL_LEN (((1 + 16 + 8 + 7) & ~7u) + 8 + 7)

RTEST (rsrtp, ekt_roundtrip, RTEST_FAST)
{
  RSRTPCtx * enc, * dec;
  RBuffer * buf, * res, * out;
  RSRTPError err;
  rsize plain = sizeof (pkt_srtp_aes_128_cm_opus);
  ruint8 tail;

  /* Sender: keyed for its SSRC and set to emit Full EKT fields under EKT_SPI.
   * Receiver: only the matching EKTKey; it learns the master key in-band. The
   * EKT master salt is the salt half of the 30-byte master key blob. */
  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (enc, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_ekt_key (enc, EKT_SPI, R_SRTP_EKT_CIPHER_AESKW_128,
        ektkek128, R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey + 16, 14), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_set_ekt_send_key (enc, EKT_SPI), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_ekt_key (dec, EKT_SPI, R_SRTP_EKT_CIPHER_AESKW_128,
        ektkek128, R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey + 16, 14), ==, R_SRTP_ERROR_OK);

  r_assert_cmpptr ((buf = r_buffer_new_dup (pkt_rtp_opus, sizeof (pkt_rtp_opus))), !=, NULL);
  r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);

  /* The SRTP packet is unchanged; a Full EKT field (type 0x02) trails it. */
  r_assert_cmpuint (r_buffer_get_size (res), ==, plain + EKT_FULL_LEN);
  r_assert_cmpbufmem (res, 0, plain, ==, pkt_srtp_aes_128_cm_opus, plain);
  r_assert_cmpuint (r_buffer_extract (res, r_buffer_get_size (res) - 1, &tail, 1), ==, 1);
  r_assert_cmphex (tail, ==, 0x02);

  /* The receiver ingests the wrapped key and decrypts with it. */
  r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, res, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  r_assert_cmpbufmem (out, 0, -1, ==, pkt_rtp_opus, sizeof (pkt_rtp_opus));

  r_buffer_unref (out);
  r_buffer_unref (res);
  r_buffer_unref (buf);
  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (dec);
}
RTEST_END;

/* A receiver takes suite and salt from the EKTKey, so no one could decrypt what we send with
 * others. */
static const struct {
  RSRTPCipherSuite cs;
  RSRTPCipherSuite ektcs;
  rsize salt;             /* where it is in the master key */
  rboolean fits;
} r_test_srtp_ekt_suites[] = {
  { R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, 16, TRUE },
  { R_SRTP_CS_AES_128_CM_HMAC_SHA1_32, R_SRTP_CS_AES_128_CM_HMAC_SHA1_32, 16, TRUE },
  { R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, R_SRTP_CS_AES_128_CM_HMAC_SHA1_32, 16, FALSE },
  { R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, 15, FALSE },
};

RTEST_LOOP (rsrtp, ekt_suite, RTEST_FAST, 0, R_N_ELEMENTS (r_test_srtp_ekt_suites))
{
  RSRTPCtx * enc, * dec;
  RBuffer * buf, * res, * out;
  RSRTPError err;

  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (enc, ssrc,
        r_test_srtp_ekt_suites[__i].cs, masterkey), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_ekt_key (enc, EKT_SPI, R_SRTP_EKT_CIPHER_AESKW_128, ektkek128,
        r_test_srtp_ekt_suites[__i].ektcs, masterkey + r_test_srtp_ekt_suites[__i].salt, 14), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_ekt_key (dec, EKT_SPI, R_SRTP_EKT_CIPHER_AESKW_128, ektkek128,
        r_test_srtp_ekt_suites[__i].ektcs, masterkey + r_test_srtp_ekt_suites[__i].salt, 14), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_set_ekt_send_key (enc, EKT_SPI), ==, R_SRTP_ERROR_OK);

  r_assert_cmpptr ((buf = r_buffer_new_dup (pkt_rtp_opus, sizeof (pkt_rtp_opus))), !=, NULL);
  res = r_srtp_encrypt_rtp (enc, buf, &err);
  if (r_test_srtp_ekt_suites[__i].fits) {
    r_assert_cmpptr (res, !=, NULL);
    r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, res, &err)), !=, NULL);
    r_assert_cmpbufmem (out, 0, -1, ==, pkt_rtp_opus, sizeof (pkt_rtp_opus));
    r_buffer_unref (out);
    r_buffer_unref (res);
  } else {
    r_assert_cmpptr (res, ==, NULL);
    r_assert_cmpint (err, ==, R_SRTP_ERROR_INVAL);
  }

  r_buffer_unref (buf);
  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (dec);
}
RTEST_END;

RTEST (rsrtp, ekt_burst_then_short, RTEST_FAST)
{
  RSRTPCtx * enc, * dec;
  RBuffer * buf, * res, * out;
  RSRTPError err;
  ruint8 raw[sizeof (pkt_rtp_opus)], tail;
  rsize plain = sizeof (pkt_srtp_aes_128_cm_opus);
  ruint i;

  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (enc, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_ekt_key (enc, EKT_SPI, R_SRTP_EKT_CIPHER_AESKW_128,
        ektkek128, R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey + 16, 14), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_set_ekt_send_key (enc, EKT_SPI), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_ekt_key (dec, EKT_SPI, R_SRTP_EKT_CIPHER_AESKW_128,
        ektkek128, R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey + 16, 14), ==, R_SRTP_ERROR_OK);

  r_memcpy (raw, pkt_rtp_opus, sizeof (raw));

  /* The first three packets carry a Full field (0x02), the rest a Short (0x00);
   * every one decrypts, and the duplicate-epoch Full fields are not replays. */
  for (i = 0; i < 5; i++) {
    raw[2] = (ruint8)(0x41 + i);       /* bump the sequence each packet */
    r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sizeof (raw))), !=, NULL);
    r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
    r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
    r_assert_cmpuint (r_buffer_extract (res, r_buffer_get_size (res) - 1, &tail, 1), ==, 1);
    if (i < 3) {
      r_assert_cmphex (tail, ==, 0x02);
      r_assert_cmpuint (r_buffer_get_size (res), ==, plain + EKT_FULL_LEN);
    } else {
      r_assert_cmphex (tail, ==, 0x00);
      r_assert_cmpuint (r_buffer_get_size (res), ==, plain + 1);
    }
    r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, res, &err)), !=, NULL);
    r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
    r_assert_cmpbufmem (out, 0, -1, ==, raw, sizeof (raw));
    r_buffer_unref (out);
    r_buffer_unref (res);
    r_buffer_unref (buf);
  }

  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (dec);
}
RTEST_END;

RTEST (rsrtp, ekt_bad_args, RTEST_FAST)
{
  RSRTPCtx * ctx;

  r_assert_cmpptr ((ctx = r_srtp_ctx_new ()), !=, NULL);

  /* NULL key, wrong salt size for the suite, and an unknown suite are refused. */
  r_assert_cmpint (r_srtp_add_ekt_key (ctx, EKT_SPI, R_SRTP_EKT_CIPHER_AESKW_128,
        NULL, R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey + 16, 14), ==, R_SRTP_ERROR_INVAL);
  r_assert_cmpint (r_srtp_add_ekt_key (ctx, EKT_SPI, R_SRTP_EKT_CIPHER_AESKW_128,
        ektkek128, R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey + 16, 12), ==, R_SRTP_ERROR_INVAL);

  /* Selecting a send key before any is configured fails. */
  r_assert_cmpint (r_srtp_set_ekt_send_key (ctx, EKT_SPI), ==, R_SRTP_ERROR_NO_CRYPTO_CTX);

  /* A valid add, then a duplicate SPI and an unknown send SPI. */
  r_assert_cmpint (r_srtp_add_ekt_key (ctx, EKT_SPI, R_SRTP_EKT_CIPHER_AESKW_128,
        ektkek128, R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey + 16, 14), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_ekt_key (ctx, EKT_SPI, R_SRTP_EKT_CIPHER_AESKW_128,
        ektkek128, R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey + 16, 14), ==, R_SRTP_ERROR_CRYPTO_CTX_EXISTS);
  r_assert_cmpint (r_srtp_set_ekt_send_key (ctx, 0x9999), ==, R_SRTP_ERROR_NO_CRYPTO_CTX);
  r_assert_cmpint (r_srtp_set_ekt_send_key (ctx, EKT_SPI), ==, R_SRTP_ERROR_OK);

  r_srtp_ctx_unref (ctx);
}
RTEST_END;

RTEST (rsrtp, ekt_mki_mutually_exclusive, RTEST_FAST)
{
  RSRTPCtx * a, * b;

  /* EKT on a context bars adding an MKI crypto context, and vice versa: an
   * EKT-ingested key installs an MKI-less context, so the two cannot coexist. */
  r_assert_cmpptr ((a = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_srtp_add_ekt_key (a, EKT_SPI, R_SRTP_EKT_CIPHER_AESKW_128,
        ektkek128, R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey + 16, 14), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc_with_mki (a, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, 2, masterkey, masterkey, mkiA), ==, R_SRTP_ERROR_INVAL);
  r_assert_cmpint (r_srtp_add_crypto_context_with_filter_with_mki (a, R_SRTP_FILTER_ANY,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, 2, masterkey, masterkey, mkiA), ==, R_SRTP_ERROR_INVAL);

  r_assert_cmpptr ((b = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc_with_mki (b, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, 2, masterkey, masterkey, mkiA), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_ekt_key (b, EKT_SPI, R_SRTP_EKT_CIPHER_AESKW_128,
        ektkek128, R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey + 16, 14), ==, R_SRTP_ERROR_INVAL);

  r_srtp_ctx_unref (a);
  r_srtp_ctx_unref (b);
}
RTEST_END;

static RSRTPError
r_test_srtp_add_ssrc (RSRTPCtx * ctx)
{
  return r_srtp_add_crypto_context_for_ssrc (ctx, ssrc,
      R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey);
}

static void
ekt_setup (RSRTPCtx * enc, RSRTPCtx * dec)
{
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (enc, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_ekt_key (enc, EKT_SPI, R_SRTP_EKT_CIPHER_AESKW_128,
        ektkek128, R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey + 16, 14), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_set_ekt_send_key (enc, EKT_SPI), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_ekt_key (dec, EKT_SPI, R_SRTP_EKT_CIPHER_AESKW_128,
        ektkek128, R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey + 16, 14), ==, R_SRTP_ERROR_OK);
}

RTEST (rsrtp, ekt_periodic, RTEST_FAST)
{
  RSRTPCtx * enc, * dec;
  RBuffer * buf, * res, * out;
  RSRTPError err;
  ruint8 raw[sizeof (pkt_rtp_opus)], tail;
  ruint i, fulls = 0;

  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  ekt_setup (enc, dec);
  /* Smallest interval: the monotonic clock advances between packets, so a Full
   * field is re-sent beyond the initial burst. */
  r_assert_cmpint (r_srtp_set_ekt_full_interval (enc, 1), ==, R_SRTP_ERROR_OK);

  r_memcpy (raw, pkt_rtp_opus, sizeof (raw));
  for (i = 0; i < 8; i++) {
    raw[2] = (ruint8)(0x41 + i);
    r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sizeof (raw))), !=, NULL);
    r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
    r_assert_cmpuint (r_buffer_extract (res, r_buffer_get_size (res) - 1, &tail, 1), ==, 1);
    if (tail == 0x02)
      fulls++;
    r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, res, &err)), !=, NULL);
    r_assert_cmpbufmem (out, 0, -1, ==, raw, sizeof (raw));
    r_buffer_unref (out);
    r_buffer_unref (res);
    r_buffer_unref (buf);
  }
  /* The burst is three; periodic re-sends push the total higher. */
  r_assert_cmpuint (fulls, >, 3);

  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (dec);
}
RTEST_END;

/* The ROC in the field is that of the packet, whatever its sequence number is. */
RTEST (rsrtp, ekt_join_after_rollover, RTEST_FAST)
{
  static const ruint16 seqs[] = { 0xf000, 0x3000, 0x9000 };
  RSRTPCtx * enc, * dec;
  RBuffer * buf, * res, * out;
  RSRTPError err;
  ruint8 raw[sizeof (pkt_rtp_opus)];
  rsize i, first;

  r_memcpy (raw, pkt_rtp_opus, sizeof (raw));
  for (first = 0; first < R_N_ELEMENTS (seqs); first++) {
    r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
    r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
    ekt_setup (enc, dec);
    for (i = 0; i < R_N_ELEMENTS (seqs); i++) {
      r_store_be16 (raw + 2, seqs[i]);
      r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sizeof (raw))), !=, NULL);
      r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
      if (i >= first) {
        r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, res, &err)), !=, NULL);
        r_assert_cmpbufmem (out, 0, -1, ==, raw, sizeof (raw));
        r_buffer_unref (out);
        r_assert_cmpptr (r_srtp_decrypt_rtp (dec, res, &err), ==, NULL);
        r_assert_cmpint (err, ==, R_SRTP_ERROR_REPLAYED);
      }
      r_buffer_unref (res);
      r_buffer_unref (buf);
    }
    r_srtp_ctx_unref (enc);
    r_srtp_ctx_unref (dec);
  }
}
RTEST_END;

/* The key can come with a packet that is damaged, before a rollover that the first good one is
 * behind. */
RTEST (rsrtp, ekt_rollover_before_first_packet, RTEST_FAST)
{
  static const ruint16 seqs[] = { 0xffff, 0x0000, 0x0001 };
  RSRTPCtx * enc, * dec;
  RBuffer * buf, * res, * out;
  RSRTPError err;
  ruint8 raw[sizeof (pkt_rtp_opus)], pkt[256];
  rsize i, size;

  r_memcpy (raw, pkt_rtp_opus, sizeof (raw));
  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  ekt_setup (enc, dec);
  for (i = 0; i < R_N_ELEMENTS (seqs); i++) {
    r_store_be16 (raw + 2, seqs[i]);
    r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sizeof (raw))), !=, NULL);
    r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
    r_buffer_unref (buf);
    if (i == 0) {
      size = r_buffer_extract (res, 0, pkt, sizeof (pkt));
      r_buffer_unref (res);
      pkt[sizeof (raw) - 1] ^= 1;
      r_assert_cmpptr ((res = r_buffer_new_dup (pkt, size)), !=, NULL);
      r_assert_cmpptr (r_srtp_decrypt_rtp (dec, res, &err), ==, NULL);
      r_assert_cmpint (err, ==, R_SRTP_ERROR_AUTH);
    } else {
      r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, res, &err)), !=, NULL);
      r_assert_cmpbufmem (out, 0, -1, ==, raw, sizeof (raw));
      r_buffer_unref (out);
    }
    r_buffer_unref (res);
  }
  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (dec);
}
RTEST_END;

/* The sender goes on with its old key for a while after it has told of the new one, and the sequence
 * numbers can wrap around in that time, before the last field or after it. */
RTEST_LOOP (rsrtp, ekt_rollover_before_new_key, RTEST_FAST, 0, 2)
{
  static const ruint16 seqs[] = { 0xfff0, 0xfff1, 0xfff2, 0xffff, 0x0000, 0xfffe, 0x0001, 0x0002, 0x0003, 0x0004 };
  const rsize told = 3 + __i;   /* the last packet with a field, of those under the old key */
  RSRTPCtx * enc, * dec;
  RBuffer * buf, * srtp[R_N_ELEMENTS (seqs)], * out;
  RSRTPError err;
  ruint8 raw[sizeof (pkt_rtp_opus)], key[sizeof (masterkey)], pkt[256];
  rsize i, size, newsize;

  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  ekt_setup (enc, dec);
  r_memcpy (key, masterkey2, 16);
  r_memcpy (key + 16, masterkey + 16, 14);

  r_memcpy (raw, pkt_rtp_opus, sizeof (raw));
  for (i = 0; i < R_N_ELEMENTS (seqs); i++) {
    if (i == 5) {
      r_assert_cmpint (r_srtp_update_crypto_context_for_ssrc (enc, ssrc,
            R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, key), ==, R_SRTP_ERROR_OK);
    }
    r_store_be16 (raw + 2, seqs[i]);
    r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sizeof (raw))), !=, NULL);
    r_assert_cmpptr ((srtp[i] = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
    r_buffer_unref (buf);
  }

  /* The fields with the new key, those of packets 5 and 6, go with 3 and 4. */
  for (i = 3; i <= told; i++) {
    size = r_buffer_get_size (srtp[i]) - 1;
    newsize = r_buffer_get_size (srtp[i + 2]) - EKT_FULL_LEN;
    r_assert_cmpuint (r_buffer_extract (srtp[i], 0, pkt, size), ==, size);
    r_assert_cmpuint (r_buffer_extract (srtp[i + 2], newsize, pkt + size, EKT_FULL_LEN), ==, EKT_FULL_LEN);
    r_buffer_unref (srtp[i]);
    r_assert_cmpptr ((srtp[i] = r_buffer_new_dup (pkt, size + EKT_FULL_LEN)), !=, NULL);
  }

  for (i = 0; i < R_N_ELEMENTS (seqs); i++) {
    if (i < 5 || i > 7) {       /* those with short fields come under the new key first */
      r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, srtp[i], &err)), !=, NULL);
      r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
      r_assert_cmpbufmem (out, 4, -1, ==, raw + 4, sizeof (raw) - 4);
      r_buffer_unref (out);
      r_assert_cmpptr (r_srtp_decrypt_rtp (dec, srtp[i], &err), ==, NULL);
      r_assert_cmpint (err, ==, i < 5 && i >= 3 ? R_SRTP_ERROR_AUTH : R_SRTP_ERROR_REPLAYED);
    }
    r_buffer_unref (srtp[i]);
  }

  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (dec);
}
RTEST_END;

/* The packets of a receiver may stop while those of the sender go on, as for one that a
 * conference doesn't show. If the sequence numbers wrap around meanwhile, only a field can tell. */
RTEST (rsrtp, ekt_rollover_unseen, RTEST_FAST)
{
  static const struct { ruint16 seq; rboolean lost; } pkts[] = {
    { 0xfff0, FALSE }, { 0x5000, TRUE }, { 0xa000, TRUE }, { 0xf000, TRUE }, { 0x4000, TRUE },
    { 0x4001, FALSE }, { 0x4002, FALSE }
  };
  RSRTPCtx * enc, * dec;
  RBuffer * buf, * res, * first = NULL, * out;
  RSRTPError err;
  ruint8 raw[sizeof (pkt_rtp_opus)];
  rsize i;

  r_memcpy (raw, pkt_rtp_opus, sizeof (raw));
  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  ekt_setup (enc, dec);
  r_assert_cmpint (r_srtp_set_ekt_full_interval (enc, 1), ==, R_SRTP_ERROR_OK);
  for (i = 0; i < R_N_ELEMENTS (pkts); i++) {
    r_store_be16 (raw + 2, pkts[i].seq);
    r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sizeof (raw))), !=, NULL);
    if (i + 1 == R_N_ELEMENTS (pkts))       /* a Short field again */
      r_assert_cmpint (r_srtp_set_ekt_full_interval (enc, 0), ==, R_SRTP_ERROR_OK);
    r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
    if (!pkts[i].lost) {
      r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, res, &err)), !=, NULL);
      r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
      r_assert_cmpbufmem (out, 0, -1, ==, raw, sizeof (raw));
      r_buffer_unref (out);
      r_assert_cmpptr (r_srtp_decrypt_rtp (dec, res, &err), ==, NULL);
      r_assert_cmpint (err, ==, R_SRTP_ERROR_REPLAYED);
    }
    if (i == 0)
      first = r_buffer_ref (res);
    r_buffer_unref (res);
    r_buffer_unref (buf);
  }

  r_assert_cmpptr (r_srtp_decrypt_rtp (dec, first, &err), ==, NULL);
  r_buffer_unref (first);
  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (dec);
}
RTEST_END;

/* All have the same EKTKey, so our own field is good if someone sends it back to us. */
RTEST (rsrtp, ekt_own_field_comes_back, RTEST_FAST)
{
  RSRTPCtx * enc, * dec;
  RBuffer * buf, * res, * out;
  RSRTPError err;
  ruint8 raw[sizeof (pkt_rtp_opus)];
  ruint i;

  r_memcpy (raw, pkt_rtp_opus, sizeof (raw));
  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  ekt_setup (enc, dec);
  for (i = 0; i < 3; i++) {
    raw[2] = (ruint8)(0x41 + i);
    r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sizeof (raw))), !=, NULL);
    r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
    r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
    r_assert_cmpptr (r_srtp_decrypt_rtp (enc, res, &err), ==, NULL);
    r_assert_cmpint (err, ==, R_SRTP_ERROR_WRONG_DIRECTION);
    r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, res, &err)), !=, NULL);
    r_assert_cmpbufmem (out, 0, -1, ==, raw, sizeof (raw));
    r_buffer_unref (out);
    r_buffer_unref (res);
    r_buffer_unref (buf);
  }
  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (dec);
}
RTEST_END;

/* A key that came with EKT is for what its sender sends. It's not in place of the one that we
 * have for that SSRC, nor the other way around. */
RTEST (rsrtp, ekt_key_is_for_receiving, RTEST_FAST)
{
  RSRTPCtx * enc, * dec;
  RBuffer * buf, * res, * out;
  RSRTPError err;
  ruint8 raw[sizeof (pkt_rtp_opus)];
  ruint i;

  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  ekt_setup (enc, dec);

  r_memcpy (raw, pkt_rtp_opus, sizeof (raw));
  for (i = 0; i < 6; i++) {
    raw[3]++;
    r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sizeof (raw))), !=, NULL);
    r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
    r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, res, &err)), !=, NULL);
    r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
    r_assert_cmpbufmem (out, 0, -1, ==, raw, sizeof (raw));
    r_buffer_unref (out);
    r_buffer_unref (res);

    if (i == 0) {
      r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (dec, ssrc,
            R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey), ==, R_SRTP_ERROR_OK);
      r_assert_cmpptr (r_srtp_encrypt_rtp (dec, buf, &err), ==, NULL);
      r_assert_cmpint (err, ==, R_SRTP_ERROR_WRONG_DIRECTION);
    } else if (i == 1) {
      r_assert_cmpint (r_srtp_update_crypto_context_for_ssrc (dec, ssrc,
            R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey2), ==, R_SRTP_ERROR_OK);
      r_assert_cmpptr ((res = r_srtp_encrypt_rtp (dec, buf, &err)), !=, NULL);
      r_buffer_unref (res);
    }
    r_buffer_unref (buf);
  }

  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (dec);
}
RTEST_END;

/* The peer has sent with the key of the app before it told of its own, so we can't. */
RTEST (rsrtp, ekt_key_after_that_of_app, RTEST_FAST)
{
  RSRTPCtx * enc, * dec;
  RBuffer * buf, * res, * out;
  RSRTPError err;
  ruint8 raw[sizeof (pkt_rtp_opus)], key[sizeof (masterkey)];
  ruint i;

  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  ekt_setup (enc, dec);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (dec, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey), ==, R_SRTP_ERROR_OK);
  /* The salt is that of the EKTKey. */
  r_memcpy (key, masterkey2, 16);
  r_memcpy (key + 16, masterkey + 16, 14);

  r_memcpy (raw, pkt_rtp_opus, sizeof (raw));
  for (i = 0; i < 6; i++) {
    raw[3]++;
    r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sizeof (raw))), !=, NULL);
    if (i == 5) {
      r_assert_cmpint (r_srtp_update_crypto_context_for_ssrc (enc, ssrc,
            R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, key), ==, R_SRTP_ERROR_OK);
    }
    r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
    if (i >= 3) {                           /* after the burst for the first key */
      r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, res, &err)), !=, NULL);
      r_assert_cmpbufmem (out, 0, -1, ==, raw, sizeof (raw));
      r_buffer_unref (out);
      r_assert_cmpptr (r_srtp_encrypt_rtp (dec, buf, &err), ==, NULL);
      r_assert_cmpint (err, ==, R_SRTP_ERROR_WRONG_DIRECTION);
    }
    r_buffer_unref (res);
    r_buffer_unref (buf);
  }

  /* With another one we can. */
  r_assert_cmpint (r_srtp_update_crypto_context_for_ssrc (dec, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey2), ==, R_SRTP_ERROR_OK);
  r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sizeof (raw))), !=, NULL);
  r_assert_cmpptr ((res = r_srtp_encrypt_rtp (dec, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  r_buffer_unref (res);
  r_buffer_unref (buf);

  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (dec);
}
RTEST_END;

/* The key that a peer tells of can be the one that the app has for it already, and may have been
 * used. It's as good as any other, and stays if the app goes on to another. */
RTEST_LOOP (rsrtp, ekt_key_that_app_has, RTEST_FAST, 0, 2)
{
  const rboolean used = __i == 1;
  RSRTPCtx * enc, * dec;
  RBuffer * buf, * res, * out;
  RSRTPError err;
  ruint8 raw[sizeof (pkt_rtp_opus)], pkt[256];
  rsize size;
  ruint i;

  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  ekt_setup (enc, dec);
  r_assert_cmpint (r_srtp_set_ekt_full_interval (enc, 1), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_test_srtp_add_ssrc (dec), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_set_ekt_send_key (dec, EKT_SPI), ==, R_SRTP_ERROR_OK);

  r_memcpy (raw, pkt_rtp_opus, sizeof (raw));
  for (i = 0; i < 6; i++) {
    raw[3]++;
    if (i == 3) {
      r_assert_cmpint (r_srtp_update_crypto_context_for_ssrc (dec, ssrc,
            R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey2), ==, R_SRTP_ERROR_OK);
    }
    r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sizeof (raw))), !=, NULL);
    r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
    r_buffer_unref (buf);
    if (i == 0 && used) {
      size = r_buffer_extract (res, 0, pkt, sizeof (pkt)) - EKT_FULL_LEN;
      pkt[size++] = 0x00;
      r_buffer_unref (res);
      r_assert_cmpptr ((res = r_buffer_new_dup (pkt, size)), !=, NULL);
    }
    r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, res, &err)), !=, NULL);
    r_assert_cmpbufmem (out, 0, -1, ==, raw, sizeof (raw));
    r_buffer_unref (out);
    r_assert_cmpptr (r_srtp_decrypt_rtp (dec, res, &err), ==, NULL);
    r_assert_cmpint (err, ==, R_SRTP_ERROR_REPLAYED);
    r_buffer_unref (res);
  }

  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (dec);
}
RTEST_END;

static const struct {
  ruint8 field[8];
  rsize size;
  RSRTPError err;
} r_test_srtp_ekt_fields[] = {
  { { 0xaa, 0x00, 0x04, 0x03 }, 4, R_SRTP_ERROR_OK },
  { { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x00, 0x08, 0xff }, 8, R_SRTP_ERROR_OK },
  { { 0x00, 0x03, 0x03 }, 3, R_SRTP_ERROR_INVAL },
  { { 0xaa, 0xff, 0xff, 0x03 }, 4, R_SRTP_ERROR_INVAL },
  { { 0xaa, 0x00, 0x04, 0x01 }, 4, R_SRTP_ERROR_INVAL },
};

/* A field that isn't known is ignored, but not the packet. */
RTEST_LOOP (rsrtp, ekt_unknown_field, RTEST_FAST, 0, R_N_ELEMENTS (r_test_srtp_ekt_fields))
{
  RSRTPCtx * enc, * dec;
  RBuffer * buf, * res, * out;
  RSRTPError err;
  ruint8 raw[sizeof (pkt_rtp_opus)], pkt[256];
  rsize size;
  ruint i;

  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  ekt_setup (enc, dec);

  r_memcpy (raw, pkt_rtp_opus, sizeof (raw));
  for (i = 0; i < 4; i++) {
    raw[2] = (ruint8)(0x41 + i);
    r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sizeof (raw))), !=, NULL);
    r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
    size = r_buffer_extract (res, 0, pkt, sizeof (pkt));
    r_buffer_unref (res);
    r_buffer_unref (buf);
    if (i == 3) {
      /* It has a ShortEKTField by now. */
      r_assert_cmphex (pkt[--size], ==, 0x00);
      r_memcpy (pkt + size, r_test_srtp_ekt_fields[__i].field, r_test_srtp_ekt_fields[__i].size);
      size += r_test_srtp_ekt_fields[__i].size;
    }
    r_assert_cmpptr ((buf = r_buffer_new_dup (pkt, size)), !=, NULL);
    out = r_srtp_decrypt_rtp (dec, buf, &err);
    r_assert_cmpint (err, ==, i == 3 ? r_test_srtp_ekt_fields[__i].err : R_SRTP_ERROR_OK);
    if (err == R_SRTP_ERROR_OK) {
      r_assert_cmpbufmem (out, 0, -1, ==, raw, sizeof (raw));
      r_buffer_unref (out);
    } else {
      r_assert_cmpptr (out, ==, NULL);
    }
    r_buffer_unref (buf);
  }

  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (dec);
}
RTEST_END;

RTEST (rsrtp, ekt_rekey, RTEST_FAST)
{
  RSRTPCtx * enc, * dec;
  RBuffer * buf, * res, * out;
  RSRTPError err;
  ruint8 raw[sizeof (pkt_rtp_opus)], rekey[30];
  ruint i;

  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  ekt_setup (enc, dec);

  r_memcpy (raw, pkt_rtp_opus, sizeof (raw));

  /* First generation: the receiver learns masterkey via the burst. */
  for (i = 0; i < 4; i++) {
    raw[2] = (ruint8)(0x41 + i);
    r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sizeof (raw))), !=, NULL);
    r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
    r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, res, &err)), !=, NULL);
    r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
    r_assert_cmpbufmem (out, 0, -1, ==, raw, sizeof (raw));
    r_buffer_unref (out);
    r_buffer_unref (res);
    r_buffer_unref (buf);
  }

  /* Roll the sender's key. EKT transports only the master key; the salt is
   * fixed per EKTKey, so the new key reuses the configured salt half. EKT bumps
   * the epoch and re-announces, and the receiver decrypts the following packets
   * only if it ingests the new key -- which the higher epoch lets it do. */
  r_memcpy (rekey, masterkey2, 16);           /* new master key */
  r_memcpy (rekey + 16, masterkey + 16, 14);  /* same master salt as the EKTKey */
  r_assert_cmpint (r_srtp_update_crypto_context_for_ssrc (enc, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, rekey), ==, R_SRTP_ERROR_OK);
  for (i = 4; i < 7; i++) {
    raw[2] = (ruint8)(0x41 + i);
    r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sizeof (raw))), !=, NULL);
    r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
    r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, res, &err)), !=, NULL);
    r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
    r_assert_cmpbufmem (out, 0, -1, ==, raw, sizeof (raw));
    r_buffer_unref (out);
    r_buffer_unref (res);
    r_buffer_unref (buf);
  }

  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (dec);
}
RTEST_END;

/* A sender may go on with its old key for a while after it has told of the new one, and what it
 * sent before can come late. */
RTEST_LOOP (rsrtp, ekt_old_key_goes_on, RTEST_SLOW, 0, 2)
{
  const rboolean expires = __i == 1;
  RSRTPCtx * enc, * dec;
  RBuffer * buf, * srtp[9], * srtcp[2], * out;
  RSRTPError err;
  ruint8 raw[sizeof (pkt_rtp_opus)], key[sizeof (masterkey)], pkt[256];
  rsize i, size, newsize;

  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  ekt_setup (enc, dec);
  r_memcpy (key, masterkey2, 16);
  r_memcpy (key + 16, masterkey + 16, 14);

  r_memcpy (raw, pkt_rtp_opus, sizeof (raw));
  raw[3] = 0x10;
  for (i = 0; i < R_N_ELEMENTS (srtp); i++) {
    if (i == 7) {
      r_assert_cmpint (r_srtp_update_crypto_context_for_ssrc (enc, ssrc,
            R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, key), ==, R_SRTP_ERROR_OK);
    }
    raw[3]++;
    r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sizeof (raw))), !=, NULL);
    r_assert_cmpptr ((srtp[i] = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
    r_buffer_unref (buf);
    if (i == 0 || i == 7) {
      r_assert_cmpptr ((buf = r_buffer_new_dup (pkt_rtcp_sr_sdes, sizeof (pkt_rtcp_sr_sdes))), !=, NULL);
      r_assert_cmpptr ((srtcp[i / 7] = r_srtp_encrypt_rtcp (enc, buf, &err)), !=, NULL);
      r_buffer_unref (buf);
    }
  }

  r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, srtp[0], &err)), !=, NULL);
  r_buffer_unref (out);

  /* The field with the new key in place of the short one that this packet has. */
  size = r_buffer_get_size (srtp[4]) - 1;
  newsize = r_buffer_get_size (srtp[7]) - EKT_FULL_LEN;
  r_assert_cmpuint (size, ==, newsize);
  r_assert_cmpuint (r_buffer_extract (srtp[4], 0, pkt, size), ==, size);
  r_assert_cmpuint (r_buffer_extract (srtp[7], newsize, pkt + size, EKT_FULL_LEN), ==, EKT_FULL_LEN);
  r_assert_cmpptr ((buf = r_buffer_new_dup (pkt, size + EKT_FULL_LEN)), !=, NULL);
  r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  r_assert_cmpbufmem (out, 4, -1, ==, raw + 4, sizeof (raw) - 4);
  r_buffer_unref (out);
  r_assert_cmpptr (r_srtp_decrypt_rtp (dec, buf, &err), ==, NULL);
  r_buffer_unref (buf);
  r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, srtp[5], &err)), !=, NULL);
  r_buffer_unref (out);

  /* The first one with the new key, from when the old one has some time left. */
  r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, srtp[7], &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  r_buffer_unref (out);
  if (expires)
    r_thread_usleep (R_USEC_PER_SEC + R_USEC_PER_SEC / 20);

  for (i = 0; i < 2; i++) {
    out = i == 0 ? r_srtp_decrypt_rtp (dec, srtp[6], &err) : r_srtp_decrypt_rtcp (dec, srtcp[0], &err);
    if (expires) {
      r_assert_cmpptr (out, ==, NULL);
      r_assert_cmpint (err, ==, R_SRTP_ERROR_AUTH);
    } else {
      r_assert_cmpptr (out, !=, NULL);
      r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
      r_buffer_unref (out);
    }
  }
  r_assert_cmpptr ((out = r_srtp_decrypt_rtcp (dec, srtcp[1], &err)), !=, NULL);
  r_buffer_unref (out);
  r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, srtp[8], &err)), !=, NULL);
  r_buffer_unref (out);

  /* No packet counts twice, whichever key it came under. */
  for (i = 4; i < R_N_ELEMENTS (srtp); i++)
    r_assert_cmpptr (r_srtp_decrypt_rtp (dec, srtp[i], &err), ==, NULL);

  for (i = 0; i < R_N_ELEMENTS (srtp); i++)
    r_buffer_unref (srtp[i]);
  r_buffer_unref (srtcp[0]);
  r_buffer_unref (srtcp[1]);
  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (dec);
}
RTEST_END;

/* A key that nothing came under yet doesn't take the place of the one that is in use. */
RTEST (rsrtp, ekt_two_new_keys, RTEST_FAST)
{
  RSRTPCtx * enc, * dec;
  RBuffer * buf, * srtp[6], * out;
  RSRTPError err;
  ruint8 raw[sizeof (pkt_rtp_opus)], key[sizeof (masterkey)], pkt[256];
  rsize i, size;

  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  ekt_setup (enc, dec);
  r_memcpy (key, masterkey2, 16);
  r_memcpy (key + 16, masterkey + 16, 14);

  r_memcpy (raw, pkt_rtp_opus, sizeof (raw));
  raw[3] = 0x10;
  for (i = 0; i < R_N_ELEMENTS (srtp); i++) {
    if (i >= 2 && i <= 4) {
      key[0]++;
      r_assert_cmpint (r_srtp_update_crypto_context_for_ssrc (enc, ssrc,
            R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, key), ==, R_SRTP_ERROR_OK);
    }
    raw[3]++;
    r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sizeof (raw))), !=, NULL);
    r_assert_cmpptr ((srtp[i] = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
    r_buffer_unref (buf);
  }

  r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, srtp[0], &err)), !=, NULL);
  r_buffer_unref (out);
  for (i = 2; i < 4; i++) {
    size = r_buffer_extract (srtp[i], 0, pkt, sizeof (pkt));
    pkt[20] ^= 1;
    r_assert_cmpptr ((buf = r_buffer_new_dup (pkt, size)), !=, NULL);
    r_assert_cmpptr (r_srtp_decrypt_rtp (dec, buf, &err), ==, NULL);
    r_assert_cmpint (err, ==, R_SRTP_ERROR_AUTH);
    r_buffer_unref (buf);
  }
  r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, srtp[1], &err)), !=, NULL);
  r_buffer_unref (out);
  for (i = 4; i < R_N_ELEMENTS (srtp); i++) {
    r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, srtp[i], &err)), !=, NULL);
    r_buffer_unref (out);
  }

  for (i = 0; i < R_N_ELEMENTS (srtp); i++)
    r_buffer_unref (srtp[i]);
  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (dec);
}
RTEST_END;

RTEST (rsrtp, ekt_multi_spi_no_downgrade, RTEST_FAST)
{
  RSRTPCtx * enca, * encb, * dec;
  RBuffer * buf, * res, * replay, * out;
  RSRTPError err;
  ruint8 rawa[sizeof (pkt_rtp_opus)], rawb[sizeof (pkt_rtp_opus)];
  ruint8 keyb[30], cap[256];
  rsize caplen;

  /* Two senders on the same SSRC under different SPIs; the receiver knows both.
   * keyb reuses masterkey2's own salt (paired with SPI2's EKTKey). */
  r_memcpy (keyb, masterkey2, 30);

  r_assert_cmpptr ((enca = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((encb = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (enca, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_ekt_key (enca, EKT_SPI, R_SRTP_EKT_CIPHER_AESKW_128,
        ektkek128, R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey + 16, 14), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_set_ekt_send_key (enca, EKT_SPI), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (encb, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, keyb), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_ekt_key (encb, EKT_SPI2, R_SRTP_EKT_CIPHER_AESKW_128,
        ektkek128b, R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, keyb + 16, 14), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_set_ekt_send_key (encb, EKT_SPI2), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_ekt_key (dec, EKT_SPI, R_SRTP_EKT_CIPHER_AESKW_128,
        ektkek128, R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey + 16, 14), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_ekt_key (dec, EKT_SPI2, R_SRTP_EKT_CIPHER_AESKW_128,
        ektkek128b, R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, keyb + 16, 14), ==, R_SRTP_ERROR_OK);

  /* Sender A (SPI1) keys the receiver; capture its Full-field packet. */
  r_memcpy (rawa, pkt_rtp_opus, sizeof (rawa));
  rawa[2] = 0x41; rawa[3] = 0x10;
  r_assert_cmpptr ((buf = r_buffer_new_dup (rawa, sizeof (rawa))), !=, NULL);
  r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enca, buf, &err)), !=, NULL);
  caplen = r_buffer_get_size (res);
  r_assert_cmpuint (r_buffer_extract (res, 0, cap, caplen), ==, caplen);
  r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, res, &err)), !=, NULL);
  r_assert_cmpbufmem (out, 0, -1, ==, rawa, sizeof (rawa));
  r_buffer_unref (out);
  r_buffer_unref (res);
  r_buffer_unref (buf);

  /* Sender B (SPI2) rekeys the receiver to keyb. */
  r_memcpy (rawb, pkt_rtp_opus, sizeof (rawb));
  rawb[2] = 0x42; rawb[3] = 0x20;
  r_assert_cmpptr ((buf = r_buffer_new_dup (rawb, sizeof (rawb))), !=, NULL);
  r_assert_cmpptr ((res = r_srtp_encrypt_rtp (encb, buf, &err)), !=, NULL);
  r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, res, &err)), !=, NULL);
  r_assert_cmpbufmem (out, 0, -1, ==, rawb, sizeof (rawb));
  r_buffer_unref (out);
  r_buffer_unref (res);
  r_buffer_unref (buf);

  /* Replay A's captured Full field. It came under an EKTKey from before the
   * current one, so the receiver does NOT downgrade back to key A: the replayed
   * packet no longer decrypts. */
  r_assert_cmpptr ((replay = r_buffer_new_dup (cap, caplen)), !=, NULL);
  r_assert_cmpptr (r_srtp_decrypt_rtp (dec, replay, &err), ==, NULL);
  r_buffer_unref (replay);

  r_srtp_ctx_unref (enca);
  r_srtp_ctx_unref (encb);
  r_srtp_ctx_unref (dec);
}
RTEST_END;

/* A field that never got here may be sent again once there is a newer key, and the stream has to
 * go on. */
RTEST (rsrtp, ekt_old_field_comes_late, RTEST_FAST)
{
  RSRTPCtx * enc, * enc2, * dec;
  RBuffer * buf, * res, * late, * out;
  RSRTPError err;
  ruint8 raw[sizeof (pkt_rtp_opus)];
  ruint i;

  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((enc2 = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  ekt_setup (enc, dec);
  r_assert_cmpint (r_srtp_add_ekt_key (dec, EKT_SPI2, R_SRTP_EKT_CIPHER_AESKW_128,
        ektkek128b, R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey2 + 16, 14), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (enc2, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey2), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_ekt_key (enc2, EKT_SPI2, R_SRTP_EKT_CIPHER_AESKW_128,
        ektkek128b, R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey2 + 16, 14), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_set_ekt_send_key (enc2, EKT_SPI2), ==, R_SRTP_ERROR_OK);

  r_memcpy (raw, pkt_rtp_opus, sizeof (raw));
  r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sizeof (raw))), !=, NULL);
  r_assert_cmpptr ((late = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
  r_buffer_unref (buf);

  for (i = 0; i < 5; i++) {
    raw[3]++;
    r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sizeof (raw))), !=, NULL);
    r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc2, buf, &err)), !=, NULL);
    r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, res, &err)), !=, NULL);
    r_assert_cmpbufmem (out, 0, -1, ==, raw, sizeof (raw));
    r_buffer_unref (out);
    r_buffer_unref (res);
    r_buffer_unref (buf);

    r_assert_cmpptr (r_srtp_decrypt_rtp (dec, late, &err), ==, NULL);
    r_assert_cmpint (err, ==, R_SRTP_ERROR_AUTH);
  }

  r_buffer_unref (late);
  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (enc2);
  r_srtp_ctx_unref (dec);
}
RTEST_END;

/* A field that brings the key that is there already doesn't bring back the packets so far. */
RTEST (rsrtp, ekt_same_key_again, RTEST_FAST)
{
  RSRTPCtx * enc, * enc2, * dec;
  RBuffer * buf, * res, * first, * out;
  RSRTPError err;
  ruint8 raw[sizeof (pkt_rtp_opus)];

  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((enc2 = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  ekt_setup (enc, dec);
  r_assert_cmpint (r_srtp_add_ekt_key (dec, EKT_SPI2, R_SRTP_EKT_CIPHER_AESKW_128,
        ektkek128b, R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey + 16, 14), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_test_srtp_add_ssrc (enc2), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_ekt_key (enc2, EKT_SPI2, R_SRTP_EKT_CIPHER_AESKW_128,
        ektkek128b, R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey + 16, 14), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_set_ekt_send_key (enc2, EKT_SPI2), ==, R_SRTP_ERROR_OK);

  r_memcpy (raw, pkt_rtp_opus, sizeof (raw));
  r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sizeof (raw))), !=, NULL);
  r_assert_cmpptr ((first = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
  r_buffer_unref (buf);
  r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, first, &err)), !=, NULL);
  r_buffer_unref (out);

  raw[3]++;
  r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sizeof (raw))), !=, NULL);
  r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc2, buf, &err)), !=, NULL);
  r_buffer_unref (buf);
  r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, res, &err)), !=, NULL);
  r_assert_cmpbufmem (out, 0, -1, ==, raw, sizeof (raw));
  r_buffer_unref (out);
  r_buffer_unref (res);

  r_assert_cmpptr (r_srtp_decrypt_rtp (dec, first, &err), ==, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_REPLAYED);

  r_buffer_unref (first);
  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (enc2);
  r_srtp_ctx_unref (dec);
}
RTEST_END;

RTEST (rsrtp, ekt_ttl_expires, RTEST_FAST)
{
  RSRTPCtx * enc, * dec;
  RBuffer * buf, * res, * out;
  RSRTPError err;
  ruint8 raw[sizeof (pkt_rtp_opus)], tail;
  ruint i, fulls = 0;

  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  ekt_setup (enc, dec);
  /* More than there is time for is no limit. */
  r_assert_cmpint (r_srtp_set_ekt_key_ttl (enc, EKT_SPI, RUINT64_MAX), ==, R_SRTP_ERROR_OK);

  r_memcpy (raw, pkt_rtp_opus, sizeof (raw));
  for (i = 0; i < 5; i++) {
    raw[2] = (ruint8)(0x41 + i);
    r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sizeof (raw))), !=, NULL);
    r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
    r_assert_cmpuint (r_buffer_extract (res, r_buffer_get_size (res) - 1, &tail, 1), ==, 1);
    if (tail == 0x02)
      fulls++;
    /* Every packet still decrypts: the receiver keyed off the first Full. */
    r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, res, &err)), !=, NULL);
    r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
    r_assert_cmpbufmem (out, 0, -1, ==, raw, sizeof (raw));
    r_buffer_unref (out);
    r_buffer_unref (res);
    r_buffer_unref (buf);

    /* The lifetime ends within the startup burst, which would carry three:
     * Full fields stop and degrade to Short. For the receiver it ends before
     * that, and what repeats the key that it has does no harm. */
    if (i == 0)
      r_assert_cmpint (r_srtp_set_ekt_key_ttl (dec, EKT_SPI, 1), ==, R_SRTP_ERROR_OK);
    else if (i == 1)
      r_assert_cmpint (r_srtp_set_ekt_key_ttl (enc, EKT_SPI, 1), ==, R_SRTP_ERROR_OK);
  }
  r_assert_cmpuint (fulls, ==, 2);

  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (dec);
}
RTEST_END;

/* Someone who has left may still have the old EKTKey, so no key is taken under it any longer. */
RTEST (rsrtp, ekt_ttl_expires_for_receiving, RTEST_FAST)
{
  RSRTPCtx * enc, * dec;
  RBuffer * buf, * res, * out;
  RSRTPError err;

  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  ekt_setup (enc, dec);
  r_assert_cmpptr ((buf = r_buffer_new_dup (pkt_rtp_opus, sizeof (pkt_rtp_opus))), !=, NULL);
  r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);

  r_assert_cmpint (r_srtp_set_ekt_key_ttl (dec, EKT_SPI, 1), ==, R_SRTP_ERROR_OK);
  r_assert_cmpptr (r_srtp_decrypt_rtp (dec, res, &err), ==, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_NO_CRYPTO_CTX);

  r_assert_cmpint (r_srtp_set_ekt_key_ttl (dec, EKT_SPI, R_SECOND * 60), ==, R_SRTP_ERROR_OK);
  r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, res, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);

  r_buffer_unref (out);
  r_buffer_unref (res);
  r_buffer_unref (buf);
  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (dec);
}
RTEST_END;

/* The SSRC is announced again under a new EKTKey, with epochs that start over, whether its key
 * changes too or not. */
RTEST_LOOP (rsrtp, ekt_new_send_key, RTEST_FAST, 0, 2)
{
  static const ruint8 tails[] = { 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x00 };
  static const ruint8 epochs[] = { 0, 1, 1, 1, 0, 0, 0, 0 };
  RSRTPCtx * enc, * dec, * late;
  RBuffer * buf, * res, * out;
  RSRTPError err;
  ruint8 raw[sizeof (pkt_rtp_opus)], key[sizeof (masterkey)], field[7];
  ruint i;

  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((late = r_srtp_ctx_new ()), !=, NULL);
  ekt_setup (enc, dec);
  r_assert_cmpint (r_srtp_add_ekt_key (enc, EKT_SPI2, R_SRTP_EKT_CIPHER_AESKW_128,
        ektkek128b, R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey + 16, 14), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_ekt_key (dec, EKT_SPI2, R_SRTP_EKT_CIPHER_AESKW_128,
        ektkek128b, R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey + 16, 14), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_ekt_key (late, EKT_SPI2, R_SRTP_EKT_CIPHER_AESKW_128,
        ektkek128b, R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey + 16, 14), ==, R_SRTP_ERROR_OK);

  r_memcpy (key, masterkey2, 16);
  r_memcpy (key + 16, masterkey + 16, 14);
  r_memcpy (raw, pkt_rtp_opus, sizeof (raw));
  for (i = 0; i < R_N_ELEMENTS (tails); i++) {
    raw[3]++;
    if (i == 4)
      r_assert_cmpint (r_srtp_set_ekt_send_key (enc, EKT_SPI2), ==, R_SRTP_ERROR_OK);
    if (i == 1 || (i == 4 && __i == 1)) {
      key[0]++;
      r_assert_cmpint (r_srtp_update_crypto_context_for_ssrc (enc, ssrc,
            R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, key), ==, R_SRTP_ERROR_OK);
    }
    r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sizeof (raw))), !=, NULL);
    r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
    r_buffer_unref (buf);
    r_assert_cmpuint (r_buffer_extract (res, r_buffer_get_size (res) - 7, field, 7), ==, 7);
    r_assert_cmphex (field[6], ==, tails[i]);
    if (tails[i] == 0x02) {
      r_assert_cmphex (r_load_be16 (field), ==, i < 4 ? EKT_SPI : EKT_SPI2);
      r_assert_cmpuint (r_load_be16 (field + 2), ==, epochs[i]);
    }

    r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, res, &err)), !=, NULL);
    r_assert_cmpbufmem (out, 0, -1, ==, raw, sizeof (raw));
    r_buffer_unref (out);
    if (i >= 4) {
      r_assert_cmpptr ((out = r_srtp_decrypt_rtp (late, res, &err)), !=, NULL);
      r_buffer_unref (out);
    }
    r_buffer_unref (res);
  }

  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (dec);
  r_srtp_ctx_unref (late);
}
RTEST_END;

RTEST (rsrtp, ekt_remove_key, RTEST_FAST)
{
  RSRTPCtx * enc, * enc2, * dec;
  RBuffer * buf, * res, * out;
  RSRTPError err;
  ruint8 raw[sizeof (pkt_rtp_opus)], tail;
  ruint i;

  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((enc2 = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_srtp_remove_ekt_key (NULL, EKT_SPI), ==, R_SRTP_ERROR_INVAL);
  r_assert_cmpint (r_srtp_remove_ekt_key (dec, EKT_SPI), ==, R_SRTP_ERROR_NO_CRYPTO_CTX);
  ekt_setup (enc, dec);
  r_assert_cmpint (r_srtp_add_ekt_key (dec, EKT_SPI2, R_SRTP_EKT_CIPHER_AESKW_128,
        ektkek128b, R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey + 16, 14), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_remove_ekt_key (dec, 0x9999), ==, R_SRTP_ERROR_NO_CRYPTO_CTX);

  /* The stream that has a key goes on without the EKTKey, which each end removes in turn. */
  r_memcpy (raw, pkt_rtp_opus, sizeof (raw));
  for (i = 0; i < 4; i++) {
    raw[3]++;
    r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sizeof (raw))), !=, NULL);
    r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
    r_assert_cmpuint (r_buffer_extract (res, r_buffer_get_size (res) - 1, &tail, 1), ==, 1);
    r_assert_cmphex (tail, ==, i == 0 ? 0x02 : 0x00);
    r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, res, &err)), !=, NULL);
    r_assert_cmpbufmem (out, 0, -1, ==, raw, sizeof (raw));
    r_buffer_unref (out);
    r_buffer_unref (res);
    r_buffer_unref (buf);
    if (i == 0)
      r_assert_cmpint (r_srtp_remove_ekt_key (enc, EKT_SPI), ==, R_SRTP_ERROR_OK);
    else if (i == 1)
      r_assert_cmpint (r_srtp_remove_ekt_key (dec, EKT_SPI), ==, R_SRTP_ERROR_OK);
  }
  r_assert_cmpint (r_srtp_set_ekt_send_key (enc, EKT_SPI), ==, R_SRTP_ERROR_NO_CRYPTO_CTX);
  r_assert_cmpint (r_srtp_remove_ekt_key (dec, EKT_SPI), ==, R_SRTP_ERROR_NO_CRYPTO_CTX);

  /* Someone who joins under it gets nowhere. */
  r_assert_cmpint (r_test_srtp_add_ssrc (enc2), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_ekt_key (enc2, EKT_SPI, R_SRTP_EKT_CIPHER_AESKW_128,
        ektkek128, R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey + 16, 14), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_set_ekt_send_key (enc2, EKT_SPI), ==, R_SRTP_ERROR_OK);
  raw[3]++;
  r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sizeof (raw))), !=, NULL);
  r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc2, buf, &err)), !=, NULL);
  r_assert_cmpptr (r_srtp_decrypt_rtp (dec, res, &err), ==, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_NO_CRYPTO_CTX);
  r_buffer_unref (res);
  r_buffer_unref (buf);

  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (enc2);
  r_srtp_ctx_unref (dec);
}
RTEST_END;

RTEST (rsrtp, ekt_ttl_bad_args, RTEST_FAST)
{
  RSRTPCtx * ctx;

  r_assert_cmpptr ((ctx = r_srtp_ctx_new ()), !=, NULL);
  /* No EKT configured yet, then an unknown SPI. */
  r_assert_cmpint (r_srtp_set_ekt_key_ttl (ctx, EKT_SPI, 1000), ==, R_SRTP_ERROR_NO_CRYPTO_CTX);
  r_assert_cmpint (r_srtp_add_ekt_key (ctx, EKT_SPI, R_SRTP_EKT_CIPHER_AESKW_128,
        ektkek128, R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey + 16, 14), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_set_ekt_key_ttl (ctx, 0x9999, 1000), ==, R_SRTP_ERROR_NO_CRYPTO_CTX);
  r_assert_cmpint (r_srtp_set_ekt_key_ttl (ctx, EKT_SPI, 1000), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_set_ekt_key_ttl (NULL, EKT_SPI, 1000), ==, R_SRTP_ERROR_INVAL);

  r_srtp_ctx_unref (ctx);
}
RTEST_END;

/* The tag of SRTCP has 80 bits with both (RFC 5764 4.1.2). */
static const RSRTPCipherSuite r_test_srtcp_suites[] = {
  R_SRTP_CS_AES_128_CM_HMAC_SHA1_80,
  R_SRTP_CS_AES_128_CM_HMAC_SHA1_32,
};

RTEST_LOOP (rsrtcp, decrypt_aes_128_cm, RTEST_FAST, 0, R_N_ELEMENTS (r_test_srtcp_suites))
{
  RSRTPCtx * ctx;
  RBuffer * buf, * res;
  RSRTPError err;
  RRTCPBuffer rtcp = R_RTCP_BUFFER_INIT;
  RRTCPPacket * packet;
  RRTCPSenderInfo srinfo;
  RRTCPSDESChunk * chunk;
  RRTCPSDESItem item = R_RTCP_SDES_ITEM_INIT;

  r_assert_cmpptr ((ctx = r_srtp_ctx_new ()), !=, NULL);

  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (ctx, ssrc,
        r_test_srtcp_suites[__i], masterkey), ==, R_SRTP_ERROR_OK);

  r_assert_cmpptr ((buf = r_buffer_new_dup (pkt_srtcp_aes_128_cm, sizeof (pkt_srtcp_aes_128_cm))), !=, NULL);

  r_assert_cmpptr ((res = r_srtp_decrypt_rtcp (ctx, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  r_assert_cmpbufmem (res, 0, -1, ==, pkt_rtcp_sr_sdes, sizeof (pkt_rtcp_sr_sdes));


  r_assert (r_rtcp_buffer_map (&rtcp, res, R_MEM_MAP_READ));
  r_assert_cmpuint (r_rtcp_buffer_get_packet_count (&rtcp), ==, 2);
  r_assert_cmpptr ((packet = r_rtcp_buffer_get_first_packet (&rtcp)), !=, NULL);
  r_assert_cmpint (r_rtcp_packet_get_type (packet), ==, R_RTCP_PT_SR);
  r_assert_cmpuint (r_rtcp_packet_get_count (packet), ==, 0);
  r_assert (r_rtcp_packet_sr_get_sender_info (packet, &srinfo));
  r_assert_cmphex (srinfo.ssrc, ==, ssrc);
  r_assert_cmpuint (srinfo.ntptime, ==, RUINT64_CONSTANT (0xdc2327b2ac348f54));
  r_assert_cmpuint (srinfo.rtptime, ==, 0x5550cd92);
  r_assert_cmpuint (srinfo.packets, ==, 5);
  r_assert_cmpuint (srinfo.bytes, ==, 0x0175);

  r_assert_cmpptr ((packet = r_rtcp_buffer_get_next_packet (&rtcp, packet)), !=, NULL);
  r_assert_cmpuint (r_rtcp_packet_get_count (packet), ==, 1);
  r_assert_cmpint (r_rtcp_packet_get_type (packet), ==, R_RTCP_PT_SDES);
  r_assert_cmpptr ((chunk = r_rtcp_packet_sdes_get_first_chunk (packet)), !=, NULL);
  r_assert_cmphex (r_rtcp_packet_sdes_chunk_get_ssrc (packet, chunk), ==, 0xb476823a);
  r_assert_cmpint (r_rtcp_packet_sdes_chunk_get_next_item (packet, chunk, &item), ==, R_RTCP_PARSE_OK);
  r_assert_cmphex (item.type, ==, R_RTCP_SDES_CNAME);
  r_assert_cmpuint (item.len, ==, 16);
  r_assert_cmpmem (item.data, ==, cname, item.len);

  r_assert (r_rtcp_buffer_unmap (&rtcp, res));
  r_buffer_unref (res);

  /* Replaying the packet should yield R_SRTP_ERROR_REPLAYED */
  r_assert_cmpptr ((res = r_srtp_decrypt_rtcp (ctx, buf, &err)), ==, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_REPLAYED);

  r_buffer_unref (buf);
  r_srtp_ctx_unref (ctx);
}
RTEST_END;

RTEST_LOOP (rsrtcp, encrypt_aes_128_cm, RTEST_FAST, 0, R_N_ELEMENTS (r_test_srtcp_suites))
{
  RSRTPCtx * ctx;
  RBuffer * buf, * res;
  RSRTPError err;

  r_assert_cmpptr ((ctx = r_srtp_ctx_new ()), !=, NULL);

  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (ctx, ssrc,
        r_test_srtcp_suites[__i], masterkey), ==, R_SRTP_ERROR_OK);

  r_assert_cmpptr ((buf = r_buffer_new_dup (pkt_rtcp_sr_sdes, sizeof (pkt_rtcp_sr_sdes))), !=, NULL);

  r_assert_cmpptr ((res = r_srtp_encrypt_rtcp (ctx, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  r_assert_cmpbufmem (res, 0, -1, ==, pkt_srtcp_aes_128_cm, sizeof (pkt_srtcp_aes_128_cm));
  r_buffer_unref (res);

  r_buffer_unref (buf);
  r_srtp_ctx_unref (ctx);
}
RTEST_END;

/* What is as old as the window is long can't be told from a replay (RFC 3711 3.3.2). */
RTEST (rsrtcp, replay_behind_window, RTEST_FAST)
{
  static const struct { ruint sent; RSRTPError err; } replays[] = {
    { 1024, R_SRTP_ERROR_REPLAYED }, { 1025, R_SRTP_ERROR_REPLAY_TOO_OLD }, { 1026, R_SRTP_ERROR_REPLAY_TOO_OLD },
  };
  RSRTPCtx * enc, * dec;
  RBuffer * buf, * res, * first, * out;
  RSRTPError err;
  rsize i, sent;

  r_assert_cmpptr ((buf = r_buffer_new_dup (pkt_rtcp_sr_sdes, sizeof (pkt_rtcp_sr_sdes))), !=, NULL);
  for (i = 0; i < R_N_ELEMENTS (replays); i++) {
    r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
    r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
    r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (enc, ssrc,
          R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey), ==, R_SRTP_ERROR_OK);
    r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (dec, ssrc,
          R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey), ==, R_SRTP_ERROR_OK);

    first = NULL;
    for (sent = 0; sent < replays[i].sent; sent++) {
      r_assert_cmpptr ((res = r_srtp_encrypt_rtcp (enc, buf, &err)), !=, NULL);
      r_assert_cmpptr ((out = r_srtp_decrypt_rtcp (dec, res, &err)), !=, NULL);
      r_buffer_unref (out);
      if (first == NULL)
        first = res;
      else
        r_buffer_unref (res);
    }
    r_assert_cmpptr (r_srtp_decrypt_rtcp (dec, first, &err), ==, NULL);
    r_assert_cmpint (err, ==, replays[i].err);

    r_buffer_unref (first);
    r_srtp_ctx_unref (enc);
    r_srtp_ctx_unref (dec);
  }
  r_buffer_unref (buf);
}
RTEST_END;

/* The index is then not where a 32-bit word can be read. */
RTEST (rsrtcp, decrypt_odd_size, RTEST_FAST)
{
  RSRTPCtx * ctx;
  RBuffer * buf;
  RSRTPError err;
  ruint8 pkt[sizeof (pkt_srtcp_aes_128_cm) + 1];

  r_memcpy (pkt, pkt_srtcp_aes_128_cm, sizeof (pkt_srtcp_aes_128_cm));
  pkt[sizeof (pkt_srtcp_aes_128_cm)] = 0;
  r_assert_cmpptr ((ctx = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (ctx, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey), ==, R_SRTP_ERROR_OK);
  r_assert_cmpptr ((buf = r_buffer_new_dup (pkt, sizeof (pkt))), !=, NULL);
  r_assert_cmpptr (r_srtp_decrypt_rtcp (ctx, buf, &err), ==, NULL);
  r_assert_cmpint (err, !=, R_SRTP_ERROR_OK);
  r_buffer_unref (buf);
  r_srtp_ctx_unref (ctx);
}
RTEST_END;

/* SRTCP needs the sender SSRC, which some packet types can be without. */
RTEST (rsrtcp, encrypt_without_ssrc, RTEST_FAST)
{
  static const ruint8 bye[] = {
    0x80, 0xcb, 0x00, 0x00,                             /* no sources */
    0x80, 0xc9, 0x00, 0x01, 0xb4, 0x76, 0x82, 0x3a
  };
  RSRTPCtx * ctx;
  RBuffer * buf;
  RSRTPError err;
  rsize size;

  r_assert_cmpptr ((ctx = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_srtp_add_crypto_context_with_filter (ctx, R_SRTP_FILTER_ANY,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey), ==, R_SRTP_ERROR_OK);

  for (size = 4; size <= sizeof (bye); size += 4) {
    r_assert_cmpptr ((buf = r_buffer_new_dup (bye, size)), !=, NULL);
    r_assert_cmpptr (r_srtp_encrypt_rtcp (ctx, buf, &err), ==, NULL);
    r_assert_cmpint (err, ==, R_SRTP_ERROR_BAD_RTCP_HDR);
    r_buffer_unref (buf);
  }

  r_srtp_ctx_unref (ctx);
}
RTEST_END;

/* What a peer that has @key can send: @data, which isn't encrypted, with
 * whatever comes after it in an SRTCP packet, and a valid tag. */
static RBuffer *
test_srtcp_seal (const ruint8 * key, ruint32 index, const ruint8 * data, rsize size,
    const ruint8 * mki, rsize mkisize)
{
  ruint8 idx[4];
  RCryptoCipher * kdf;
  RHmac * hmac;
  RBuffer * ret;
  ruint8 iv[16] = { 0 }, authkey[20] = { 0 }, tag[20], pkt[64];
  rsize tagsize;

  /* The SRTCP authentication key has label 4 (RFC 3711 4.3.2). */
  r_memcpy (iv, key + 16, 14);
  iv[7] ^= 0x04;
  r_assert_cmpptr ((kdf = r_cipher_aes_128_ctr_new (key)), !=, NULL);
  r_assert_cmpint (r_crypto_cipher_encrypt (kdf, authkey, sizeof (authkey), authkey,
        iv, sizeof (iv)), ==, R_CRYPTO_CIPHER_OK);
  r_crypto_cipher_unref (kdf);

  r_assert_cmpuint (size + sizeof (idx) + mkisize + 10, <=, sizeof (pkt));
  r_store_be32 (idx, index | 0x80000000);
  r_memcpy (pkt, data, size);
  r_memcpy (pkt + size, idx, sizeof (idx));
  size += sizeof (idx);
  r_assert_cmpptr ((hmac = r_hmac_new (R_MSG_DIGEST_TYPE_SHA1, authkey, sizeof (authkey))), !=, NULL);
  r_assert (r_hmac_update (hmac, pkt, size));
  r_assert (r_hmac_get_data (hmac, tag, sizeof (tag), &tagsize));
  r_hmac_free (hmac);
  r_memcpy (pkt + size, mki, mkisize);
  size += mkisize;
  r_memcpy (pkt + size, tag, 10);
  size += 10;

  r_assert_cmpptr ((ret = r_buffer_new_dup (pkt, size)), !=, NULL);
  return ret;
}

static const ruint8 test_srtcp_mki_sizes[] = { 0, sizeof (mki4_one) };

/* Without and with an MKI. */
RTEST_LOOP (rsrtcp, decrypt_without_ssrc, RTEST_FAST, 0, R_N_ELEMENTS (test_srtcp_mki_sizes))
{
  static const ruint8 rr[] = { 0x80, 0xc9, 0x00, 0x01, 0xb4, 0x76, 0x82, 0x3a };
  static const ruint8 bye[] = { 0x80, 0xcb, 0x00, 0x00, 0x80, 0xcb, 0x00, 0x00 };
  ruint8 mkisize = test_srtcp_mki_sizes[__i];
  RSRTPCtx * ctx;
  RBuffer * buf, * res;
  RSRTPError err;
  rsize size;

  r_assert_cmpptr ((ctx = r_srtp_ctx_new ()), !=, NULL);
  err = mkisize == 0 ?
      r_srtp_add_crypto_context_with_filter (ctx, R_SRTP_FILTER_ANY,
          R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey) :
      r_srtp_add_crypto_context_with_filter_with_mki (ctx, R_SRTP_FILTER_ANY,
          R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, mkisize, masterkey, masterkey, mki4_one);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);

  /* A header that says it has an SSRC, but is cut off before the end of it. */
  for (size = 0; size < sizeof (rr); size++) {
    buf = test_srtcp_seal (masterkey, 1, rr, size, mki4_one, mkisize);
    r_assert_cmpptr (r_srtp_decrypt_rtcp (ctx, buf, &err), ==, NULL);
    r_assert_cmpint (err, !=, R_SRTP_ERROR_OK);
    r_buffer_unref (buf);
  }

  /* One that says it has none. */
  buf = test_srtcp_seal (masterkey, 1, bye, sizeof (bye), mki4_one, mkisize);
  r_assert_cmpptr (r_srtp_decrypt_rtcp (ctx, buf, &err), ==, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_BAD_RTCP_HDR);
  r_buffer_unref (buf);

  /* The shortest there is. */
  buf = test_srtcp_seal (masterkey, 1, rr, sizeof (rr), mki4_one, mkisize);
  r_assert_cmpptr ((res = r_srtp_decrypt_rtcp (ctx, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  r_assert_cmpbufmem (res, 0, -1, ==, rr, sizeof (rr));
  r_buffer_unref (res);
  r_buffer_unref (buf);

  r_srtp_ctx_unref (ctx);
}
RTEST_END;

static RSRTPError
r_test_srtcp_receive (RSRTPCtx * ctx, const ruint8 * key, ruint32 index, const ruint8 * mki, rsize mkisize)
{
  static const ruint8 rr[] = { 0x80, 0xc9, 0x00, 0x01, 0xb4, 0x76, 0x82, 0x3a };
  RBuffer * buf = test_srtcp_seal (key, index, rr, sizeof (rr), mki, mkisize);
  RBuffer * res;
  RSRTPError ret;

  if ((res = r_srtp_decrypt_rtcp (ctx, buf, &ret)) != NULL) {
    r_assert_cmpint (ret, ==, R_SRTP_ERROR_OK);
    r_buffer_unref (res);
  } else {
    r_assert_cmpint (ret, !=, R_SRTP_ERROR_OK);
  }
  r_buffer_unref (buf);

  return ret;
}

/* The index goes on from 0 under a new key, and under the old one until it's where that began. */
RTEST (rsrtcp, index_wraps, RTEST_FAST)
{
  static const struct {
    ruint key;
    ruint32 index;
    RSRTPError err;
  } steps[] = {
    { 0, 1,          R_SRTP_ERROR_OK },
    { 0, 0x40000000, R_SRTP_ERROR_OK },
    { 0, 0x7ffffffd, R_SRTP_ERROR_OK },
    { 0, 1,          R_SRTP_ERROR_REPLAY_TOO_OLD },
    { 0, 0x7fffffff, R_SRTP_ERROR_OK },
    { 0, 0,          R_SRTP_ERROR_OK },
    { 0, 1,          R_SRTP_ERROR_REPLAY_TOO_OLD },
    { 0, 2,          R_SRTP_ERROR_REPLAY_TOO_OLD },
    { 1, 3,          R_SRTP_ERROR_OK },
    { 0, 1,          R_SRTP_ERROR_REPLAY_TOO_OLD },
    { 1, 1,          R_SRTP_ERROR_OK },
    { 1, 1,          R_SRTP_ERROR_REPLAYED },
    { 0, 0x7ffffffe, R_SRTP_ERROR_OK },
    { 0, 0x7ffffffe, R_SRTP_ERROR_REPLAYED },
    { 0, 2,          R_SRTP_ERROR_REPLAY_TOO_OLD },
    { 0, 0x40000000, R_SRTP_ERROR_REPLAY_TOO_OLD },
    { 1, 0x40000000, R_SRTP_ERROR_OK },
    { 1, 0x7fffffff, R_SRTP_ERROR_OK },
    { 1, 1,          R_SRTP_ERROR_REPLAY_TOO_OLD },
    { 1, 0,          R_SRTP_ERROR_OK },
    { 1, 1,          R_SRTP_ERROR_REPLAY_TOO_OLD },
  };
  const ruint8 * keys[] = { masterkey, masterkey2 }, * mkis[] = { mkiA, mkiB };
  RSRTPCtx * ctx;
  rsize i;

  r_assert_cmpptr ((ctx = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc_with_mki (ctx, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, sizeof (mkiA), masterkey, masterkey, mkiA), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_master_key (ctx, ssrc, masterkey2, masterkey2, mkiB), ==, R_SRTP_ERROR_OK);

  for (i = 0; i < R_N_ELEMENTS (steps); i++) {
    r_assert_cmpint (r_test_srtcp_receive (ctx, keys[steps[i].key], steps[i].index,
          mkis[steps[i].key], sizeof (mkiA)), ==, steps[i].err);
  }

  r_srtp_ctx_unref (ctx);
}
RTEST_END;

/* A stream may begin anywhere, and what is sent just before its first packet may come after it. */
RTEST (rsrtcp, index_wraps_at_once, RTEST_FAST)
{
  RSRTPCtx * ctx;

  r_assert_cmpptr ((ctx = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_test_srtp_add_ssrc (ctx), ==, R_SRTP_ERROR_OK);

  r_assert_cmpint (r_test_srtcp_receive (ctx, masterkey, 0, NULL, 0), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_test_srtcp_receive (ctx, masterkey, 0x7fffffff, NULL, 0), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_test_srtcp_receive (ctx, masterkey, 0x7fffffff, NULL, 0), ==, R_SRTP_ERROR_REPLAYED);
  r_assert_cmpint (r_test_srtcp_receive (ctx, masterkey, 0, NULL, 0), ==, R_SRTP_ERROR_REPLAYED);
  r_assert_cmpint (r_test_srtcp_receive (ctx, masterkey, 0x3ffffff0, NULL, 0), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_test_srtcp_receive (ctx, masterkey, 0x7ffffffe, NULL, 0), ==, R_SRTP_ERROR_REPLAY_TOO_OLD);
  r_assert_cmpint (r_test_srtcp_receive (ctx, masterkey, 0x40000000, NULL, 0), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_test_srtcp_receive (ctx, masterkey, 0x7fffffff, NULL, 0), ==, R_SRTP_ERROR_REPLAY_TOO_OLD);

  r_srtp_ctx_unref (ctx);
}
RTEST_END;

/* If the app sets the key that is there already, the packets of before are still replays. */
RTEST (rsrtcp, index_wraps_after_update, RTEST_FAST)
{
  RSRTPCtx * ctx;

  r_assert_cmpptr ((ctx = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_test_srtp_add_ssrc (ctx), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_test_srtcp_receive (ctx, masterkey, 5, NULL, 0), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_test_srtcp_receive (ctx, masterkey, 0x40000000, NULL, 0), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_test_srtcp_receive (ctx, masterkey, 0x7fffffff, NULL, 0), ==, R_SRTP_ERROR_OK);

  r_assert_cmpint (r_srtp_update_crypto_context_for_ssrc (ctx, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_test_srtcp_receive (ctx, masterkey, 5, NULL, 0), ==, R_SRTP_ERROR_REPLAY_TOO_OLD);

  r_assert_cmpint (r_srtp_update_crypto_context_for_ssrc (ctx, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey2), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_test_srtcp_receive (ctx, masterkey, 5, NULL, 0), ==, R_SRTP_ERROR_AUTH);
  r_assert_cmpint (r_test_srtcp_receive (ctx, masterkey2, 5, NULL, 0), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_test_srtcp_receive (ctx, masterkey2, 5, NULL, 0), ==, R_SRTP_ERROR_REPLAYED);

  r_srtp_ctx_unref (ctx);
}
RTEST_END;

/* The same if it comes with EKT. */
RTEST (rsrtcp, index_wraps_after_ekt, RTEST_FAST)
{
  RSRTPCtx * enc, * dec;
  RBuffer * buf, * res, * out;
  RSRTPError err;

  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  ekt_setup (enc, dec);
  r_assert_cmpint (r_test_srtp_add_ssrc (dec), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_test_srtcp_receive (dec, masterkey, 5, NULL, 0), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_test_srtcp_receive (dec, masterkey, 0x40000000, NULL, 0), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_test_srtcp_receive (dec, masterkey, 0x7fffffff, NULL, 0), ==, R_SRTP_ERROR_OK);

  r_assert_cmpptr ((buf = r_buffer_new_dup (pkt_rtp_opus, sizeof (pkt_rtp_opus))), !=, NULL);
  r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
  r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, res, &err)), !=, NULL);
  r_buffer_unref (out);
  r_buffer_unref (res);
  r_buffer_unref (buf);

  r_assert_cmpint (r_test_srtcp_receive (dec, masterkey, 5, NULL, 0), ==, R_SRTP_ERROR_REPLAY_TOO_OLD);
  r_assert_cmpint (r_test_srtcp_receive (dec, masterkey, 0, NULL, 0), ==, R_SRTP_ERROR_OK);

  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (dec);
}
RTEST_END;

RTEST (rsrtcp, mki_roundtrip, RTEST_FAST)
{
  RSRTPCtx * enc, * dec;
  RBuffer * buf, * res, * out;
  RSRTPError err;

  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc_with_mki (enc, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, sizeof (mkiA),
        masterkey, masterkey, mkiA), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc_with_mki (dec, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, sizeof (mkiA),
        masterkey, masterkey, mkiA), ==, R_SRTP_ERROR_OK);

  r_assert_cmpptr ((buf = r_buffer_new_dup (pkt_rtcp_sr_sdes, sizeof (pkt_rtcp_sr_sdes))), !=, NULL);
  r_assert_cmpptr ((res = r_srtp_encrypt_rtcp (enc, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  /* The MKI sits just before the 10-byte auth tag (RFC 3711 3.4). */
  r_assert_cmpbufmem (res, r_buffer_get_size (res) - 10 - sizeof (mkiA),
      sizeof (mkiA), ==, mkiA, sizeof (mkiA));

  r_assert_cmpptr ((out = r_srtp_decrypt_rtcp (dec, res, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  r_assert_cmpbufmem (out, 0, -1, ==, pkt_rtcp_sr_sdes, sizeof (pkt_rtcp_sr_sdes));

  r_buffer_unref (out);
  r_buffer_unref (res);
  r_buffer_unref (buf);
  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (dec);
}
RTEST_END;


/* The new context has no MKI, and neither has a packet of a stream from before it. */
RTEST (rsrtp, update_context_with_mki, RTEST_FAST)
{
  RSRTPCtx * enc, * dec, * peer;
  RBuffer * buf, * res, * out;
  RSRTPError err;
  ruint8 raw[sizeof (pkt_rtp_opus)];

  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((peer = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc_with_mki (enc, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, sizeof (mkiA), masterkey, masterkey, mkiA), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc_with_mki (dec, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, sizeof (mkiA), masterkey, masterkey, mkiA), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc (peer, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey2), ==, R_SRTP_ERROR_OK);

  r_memcpy (raw, pkt_rtp_opus, sizeof (raw));
  r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sizeof (raw))), !=, NULL);
  r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
  r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, res, &err)), !=, NULL);
  r_buffer_unref (out);
  r_buffer_unref (res);
  r_buffer_unref (buf);

  r_assert_cmpint (r_srtp_update_crypto_context_for_ssrc (enc, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey2), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_update_crypto_context_for_ssrc (dec, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey2), ==, R_SRTP_ERROR_OK);

  raw[3]++;
  r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sizeof (raw))), !=, NULL);
  r_assert_cmpptr ((res = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
  r_assert_cmpuint (r_buffer_get_size (res), ==, sizeof (raw) + 10);
  r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, res, &err)), !=, NULL);
  r_assert_cmpbufmem (out, 0, -1, ==, raw, sizeof (raw));
  r_buffer_unref (out);
  r_assert_cmpptr ((out = r_srtp_decrypt_rtp (peer, res, &err)), !=, NULL);
  r_buffer_unref (out);
  r_buffer_unref (res);
  r_buffer_unref (buf);

  r_assert_cmpptr ((buf = r_buffer_new_dup (pkt_rtcp_sr_sdes, sizeof (pkt_rtcp_sr_sdes))), !=, NULL);
  r_assert_cmpptr ((res = r_srtp_encrypt_rtcp (enc, buf, &err)), !=, NULL);
  r_assert_cmpuint (r_buffer_get_size (res), ==, sizeof (pkt_rtcp_sr_sdes) + 4 + 10);
  r_assert_cmpptr ((out = r_srtp_decrypt_rtcp (dec, res, &err)), !=, NULL);
  r_assert_cmpbufmem (out, 0, -1, ==, pkt_rtcp_sr_sdes, sizeof (pkt_rtcp_sr_sdes));
  r_buffer_unref (out);
  r_buffer_unref (res);
  r_buffer_unref (buf);

  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (dec);
  r_srtp_ctx_unref (peer);
}
RTEST_END;

/* RFC 8870 has no EKT field for SRTCP, so the key has to come with SRTP. */
RTEST (rsrtcp, ekt_key_from_rtp, RTEST_FAST)
{
  RSRTPCtx * enc, * dec;
  RBuffer * rtp, * rtcp, * srtp, * srtcp, * out;
  RSRTPError err;

  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  ekt_setup (enc, dec);
  r_assert_cmpptr ((rtp = r_buffer_new_dup (pkt_rtp_opus, sizeof (pkt_rtp_opus))), !=, NULL);
  r_assert_cmpptr ((rtcp = r_buffer_new_dup (pkt_rtcp_sr_sdes, sizeof (pkt_rtcp_sr_sdes))), !=, NULL);

  r_assert_cmpptr ((srtcp = r_srtp_encrypt_rtcp (enc, rtcp, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  r_assert_cmpbufmem (srtcp, 0, -1, ==, pkt_srtcp_aes_128_cm, sizeof (pkt_srtcp_aes_128_cm));
  r_assert_cmpptr (r_srtp_decrypt_rtcp (dec, srtcp, &err), ==, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_NO_CRYPTO_CTX);

  r_assert_cmpptr ((srtp = r_srtp_encrypt_rtp (enc, rtp, &err)), !=, NULL);
  r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, srtp, &err)), !=, NULL);
  r_buffer_unref (out);

  r_assert_cmpptr ((out = r_srtp_decrypt_rtcp (dec, srtcp, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  r_assert_cmpbufmem (out, 0, -1, ==, pkt_rtcp_sr_sdes, sizeof (pkt_rtcp_sr_sdes));
  r_buffer_unref (out);

  r_buffer_unref (srtp);
  r_buffer_unref (srtcp);
  r_buffer_unref (rtp);
  r_buffer_unref (rtcp);
  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (dec);
}
RTEST_END;

static RSRTPError
r_test_srtp_add_filter (RSRTPCtx * ctx)
{
  return r_srtp_add_crypto_context_with_filter (ctx, R_SRTP_FILTER_ANY,
      R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey);
}

static RSRTPError
r_test_srtp_add_ssrc_with_mki (RSRTPCtx * ctx)
{
  return r_srtp_add_crypto_context_for_ssrc_with_mki (ctx, ssrc,
      R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, 2, masterkey, masterkey, mkiA);
}

static RSRTPError
r_test_srtp_add_filter_with_mki (RSRTPCtx * ctx)
{
  return r_srtp_add_crypto_context_with_filter_with_mki (ctx, R_SRTP_FILTER_ANY,
      R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, 2, masterkey, masterkey, mkiA);
}

static RSRTPError
r_test_srtp_update_ssrc (RSRTPCtx * ctx)
{
  return r_srtp_update_crypto_context_for_ssrc (ctx, ssrc,
      R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey);
}

static RSRTPError
r_test_srtp_add_ekt (RSRTPCtx * ctx)
{
  return r_srtp_add_ekt_key (ctx, EKT_SPI, R_SRTP_EKT_CIPHER_AESKW_128, ektkek128,
      R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey + 16, 14);
}

static RSRTPError (* const r_test_srtp_adds[]) (RSRTPCtx *) = {
  r_test_srtp_add_ssrc, r_test_srtp_add_filter, r_test_srtp_add_ssrc_with_mki,
  r_test_srtp_add_filter_with_mki, r_test_srtp_update_ssrc, r_test_srtp_add_ekt
};

/* A key that there is no memory for isn't reported as added, and can be added later. */
RTEST_LOOP (rsrtp, add_out_of_memory, RTEST_FAST, 0, R_N_ELEMENTS (r_test_srtp_adds))
{
  RSRTPCtx * ctx;
  RSRTPError err;
  ruint n = 0, failed;

  r_test_oom_install ();
  r_test_oom_max = 1;
  do {
    r_assert_cmpptr ((ctx = r_srtp_ctx_new ()), !=, NULL);
    r_test_oom_arm (n++);
    err = r_test_srtp_adds[__i] (ctx);
    failed = r_test_oom_disarm ();
    r_assert_cmpint (err, ==, failed > 0 ? R_SRTP_ERROR_OOM : R_SRTP_ERROR_OK);
    if (failed > 0)
      r_assert_cmpint (r_test_srtp_adds[__i] (ctx), ==, R_SRTP_ERROR_OK);
    r_srtp_ctx_unref (ctx);
  } while (failed > 0);
  r_test_oom_uninstall ();
  r_assert_cmpuint (n, >, 2);
}
RTEST_END;

RTEST (rsrtp, new_out_of_memory, RTEST_FAST)
{
  RSRTPCtx * ctx;
  ruint n = 0, failed;

  r_test_oom_install ();
  r_test_oom_max = 1;
  do {
    r_test_oom_arm (n++);
    ctx = r_srtp_ctx_new ();
    failed = r_test_oom_disarm ();
    r_assert_cmpint (ctx == NULL, ==, failed > 0);
  } while (failed > 0);
  r_test_oom_uninstall ();

  r_srtp_ctx_unref (ctx);
}
RTEST_END;

/* The packets of a stream go on with the key it has. */
RTEST (rsrtp, rekey_out_of_memory, RTEST_FAST)
{
  RSRTPCtx * ctx;
  RBuffer * buf, * res;
  RSRTPError err;
  ruint n = 0, failed;

  r_assert_cmpptr ((buf = r_buffer_new_dup (pkt_rtp_opus, sizeof (pkt_rtp_opus))), !=, NULL);
  r_assert_cmpptr ((ctx = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_test_srtp_add_ssrc (ctx), ==, R_SRTP_ERROR_OK);

  r_test_oom_install ();
  r_test_oom_max = 1;
  do {
    r_test_oom_arm (n++);
    err = r_srtp_update_crypto_context_for_ssrc (ctx, ssrc,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, masterkey2);
    failed = r_test_oom_disarm ();
    r_assert_cmpint (err, ==, failed > 0 ? R_SRTP_ERROR_OOM : R_SRTP_ERROR_OK);
    if (n == 1) {
      r_assert_cmpptr ((res = r_srtp_encrypt_rtp (ctx, buf, &err)), !=, NULL);
      r_assert_cmpbufmem (res, 0, -1, ==, pkt_srtp_aes_128_cm_opus, sizeof (pkt_srtp_aes_128_cm_opus));
      r_buffer_unref (res);
    }
  } while (failed > 0);
  r_test_oom_uninstall ();
  r_assert_cmpuint (n, >, 1);

  r_srtp_ctx_unref (ctx);
  r_buffer_unref (buf);
}
RTEST_END;

/* A stream that couldn't be keyed for another master key isn't left with half of the state that
 * it had for the one before, which it may go back to. */
RTEST_LOOP (rsrtp, key_change_out_of_memory, RTEST_FAST, 0, 4)
{
  const rboolean decrypts = (__i & 1) != 0, rtcp = (__i & 2) != 0;
  RBuffer * (*encrypt) (RSRTPCtx *, RBuffer *, RSRTPError *) = rtcp ? r_srtp_encrypt_rtcp : r_srtp_encrypt_rtp;
  RBuffer * (*decrypt) (RSRTPCtx *, RBuffer *, RSRTPError *) = rtcp ? r_srtp_decrypt_rtcp : r_srtp_decrypt_rtp;
  ruint8 raw[sizeof (pkt_rtp_opus)];
  RSRTPCtx * ctx[2];
  RBuffer * plain, * srtp, * bad, * out;
  RSRTPError err;
  ruint8 last;
  ruint i, n = 0, failed;

  r_test_oom_install ();
  r_test_oom_max = 1;
  do {
    for (i = 0; i < R_N_ELEMENTS (ctx); i++) {
      r_assert_cmpptr ((ctx[i] = r_srtp_ctx_new ()), !=, NULL);
      r_assert_cmpint (r_srtp_add_crypto_context_for_ssrc_with_mki (ctx[i], ssrc,
            R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, sizeof (mkiA), masterkey, masterkey, mkiA), ==, R_SRTP_ERROR_OK);
      r_assert_cmpint (r_srtp_add_master_key (ctx[i], ssrc, masterkey2, masterkey2, mkiB), ==, R_SRTP_ERROR_OK);
      r_assert_cmpint (r_srtp_set_encrypted_header_extension (ctx[i], 1, TRUE), ==, R_SRTP_ERROR_OK);
    }

    /* The first key, the second one that there is no memory for, and the first again. */
    r_memcpy (raw, pkt_rtp_opus, sizeof (raw));
    for (failed = 0, i = 0; i < 3; i++) {
      raw[3]++;
      plain = rtcp ? r_buffer_new_dup (pkt_rtcp_sr_sdes, sizeof (pkt_rtcp_sr_sdes)) :
          r_buffer_new_dup (raw, sizeof (raw));
      r_assert_cmpptr (plain, !=, NULL);
      r_assert_cmpint (r_srtp_set_send_master_key (ctx[0], ssrc, i == 1 ? mkiB : mkiA), ==, R_SRTP_ERROR_OK);

      if (i == 1 && !decrypts)
        r_test_oom_arm (n++);
      srtp = encrypt (ctx[0], plain, &err);
      if (i == 1 && !decrypts)
        failed = r_test_oom_disarm ();
      else
        r_assert_cmpptr (srtp, !=, NULL);

      if (srtp != NULL) {
        if (i != 1) {
          /* Whatever is left of a state, it's none that takes a forged packet. */
          r_assert_cmpuint (r_buffer_extract (srtp, r_buffer_get_size (srtp) - 1, &last, 1), ==, 1);
          last ^= 0x01;
          r_assert_cmpptr ((bad = r_buffer_copy (srtp, 0, -1)), !=, NULL);
          r_assert_cmpuint (r_buffer_fill (bad, r_buffer_get_size (bad) - 1, &last, 1), ==, 1);
          r_assert_cmpptr (decrypt (ctx[1], bad, &err), ==, NULL);
          r_assert_cmpint (err, ==, R_SRTP_ERROR_AUTH);
          r_buffer_unref (bad);
        }

        if (i == 1 && decrypts)
          r_test_oom_arm (n++);
        out = decrypt (ctx[1], srtp, &err);
        if (i == 1 && decrypts) {
          failed = r_test_oom_disarm ();
          if (out != NULL)
            r_buffer_unref (out);
        } else {
          r_assert_cmpptr (out, !=, NULL);
          r_buffer_unref (out);
        }
        r_buffer_unref (srtp);
      }
      r_buffer_unref (plain);
    }

    r_srtp_ctx_unref (ctx[0]);
    r_srtp_ctx_unref (ctx[1]);
  } while (failed > 0);
  r_test_oom_uninstall ();
  r_assert_cmpuint (n, >, 6);
}
RTEST_END;

/* If there is no memory for a new key, the next field brings it, and the old one goes on. */
RTEST (rsrtp, ekt_rekey_out_of_memory, RTEST_FAST)
{
  RSRTPCtx * enc, * dec;
  RBuffer * buf, * srtp[4], * out;
  RSRTPError err;
  ruint8 raw[sizeof (pkt_rtp_opus)], key[sizeof (masterkey)];
  ruint i, n = 0, failed;

  r_memcpy (key, masterkey2, 16);
  r_memcpy (key + 16, masterkey + 16, 14);
  r_memcpy (raw, pkt_rtp_opus, sizeof (raw));

  r_test_oom_install ();
  r_test_oom_max = 1;
  do {
    r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
    r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
    ekt_setup (enc, dec);

    for (i = 0; i < R_N_ELEMENTS (srtp); i++) {
      if (i == 2) {
        r_assert_cmpint (r_srtp_update_crypto_context_for_ssrc (enc, ssrc,
              R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, key), ==, R_SRTP_ERROR_OK);
      }
      raw[3] = (ruint8) i;
      r_assert_cmpptr ((buf = r_buffer_new_dup (raw, sizeof (raw))), !=, NULL);
      r_assert_cmpptr ((srtp[i] = r_srtp_encrypt_rtp (enc, buf, &err)), !=, NULL);
      r_buffer_unref (buf);
    }

    r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, srtp[0], &err)), !=, NULL);
    r_buffer_unref (out);
    r_test_oom_arm (n++);
    out = r_srtp_decrypt_rtp (dec, srtp[2], &err);
    failed = r_test_oom_disarm ();
    r_assert_cmpint (out == NULL, ==, failed > 0);
    if (out != NULL)
      r_buffer_unref (out);

    r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, srtp[1], &err)), !=, NULL);
    r_buffer_unref (out);
    r_assert_cmpptr ((out = r_srtp_decrypt_rtp (dec, srtp[3], &err)), !=, NULL);
    r_buffer_unref (out);

    for (i = 0; i < R_N_ELEMENTS (srtp); i++)
      r_buffer_unref (srtp[i]);
    r_srtp_ctx_unref (enc);
    r_srtp_ctx_unref (dec);
  } while (failed > 0);
  r_test_oom_uninstall ();
  r_assert_cmpuint (n, >, 6);
}
RTEST_END;

static const struct {
  RBuffer * (*encrypt) (RSRTPCtx * ctx, RBuffer * packet, RSRTPError * err);
  RBuffer * (*decrypt) (RSRTPCtx * ctx, RBuffer * packet, RSRTPError * err);
  const ruint8 * plain;
  rsize size;
  rboolean decrypts;      /* which of them there is no memory for */
  rboolean ekt;
} r_test_srtp_packets[] = {
  { r_srtp_encrypt_rtp,  r_srtp_decrypt_rtp,  pkt_rtp_opus, sizeof (pkt_rtp_opus), FALSE, FALSE },
  { r_srtp_encrypt_rtp,  r_srtp_decrypt_rtp,  pkt_rtp_opus, sizeof (pkt_rtp_opus), TRUE,  FALSE },
  { r_srtp_encrypt_rtcp, r_srtp_decrypt_rtcp, pkt_rtcp_sr_sdes, sizeof (pkt_rtcp_sr_sdes), FALSE, FALSE },
  { r_srtp_encrypt_rtcp, r_srtp_decrypt_rtcp, pkt_rtcp_sr_sdes, sizeof (pkt_rtcp_sr_sdes), TRUE,  FALSE },
  { r_srtp_encrypt_rtp,  r_srtp_decrypt_rtp,  pkt_rtp_opus, sizeof (pkt_rtp_opus), FALSE, TRUE },
  { r_srtp_encrypt_rtp,  r_srtp_decrypt_rtp,  pkt_rtp_opus, sizeof (pkt_rtp_opus), TRUE,  TRUE },
};

/* The first packet of a stream is lost if there is no memory for it, but not the ones
 * after it. */
RTEST_LOOP (rsrtp, packet_out_of_memory, RTEST_FAST, 0, R_N_ELEMENTS (r_test_srtp_packets))
{
  const rboolean decrypts = r_test_srtp_packets[__i].decrypts;
  const rsize size = r_test_srtp_packets[__i].size;
  ruint8 raw[sizeof (pkt_rtp_opus)];
  RSRTPCtx * enc, * dec;
  RBuffer * plain, * srtp, * out;
  RSRTPError err;
  ruint i, n = 0, failed;

  r_test_oom_install ();
  r_test_oom_max = 1;
  do {
    r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
    r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
    if (r_test_srtp_packets[__i].ekt) {
      ekt_setup (enc, dec);
    } else {
      r_assert_cmpint (r_test_srtp_add_ssrc (enc), ==, R_SRTP_ERROR_OK);
      r_assert_cmpint (r_test_srtp_add_filter (dec), ==, R_SRTP_ERROR_OK);
    }

    r_memcpy (raw, r_test_srtp_packets[__i].plain, size);
    for (failed = 0, i = 0; i < 2; i++) {
      if (r_test_srtp_packets[__i].plain == pkt_rtp_opus)
        raw[2] = (ruint8) (0x41 + i);       /* the sequence number */
      r_assert_cmpptr ((plain = r_buffer_new_dup (raw, size)), !=, NULL);

      if (i == 0 && !decrypts)
        r_test_oom_arm (n++);
      srtp = r_test_srtp_packets[__i].encrypt (enc, plain, &err);
      if (i == 0 && !decrypts) {
        failed = r_test_oom_disarm ();
        r_assert_cmpint (srtp == NULL, ==, failed > 0);
      } else {
        r_assert_cmpptr (srtp, !=, NULL);
      }

      if (srtp != NULL) {
        if (i == 0 && decrypts)
          r_test_oom_arm (n++);
        out = r_test_srtp_packets[__i].decrypt (dec, srtp, &err);
        if (i == 0 && decrypts) {
          failed = r_test_oom_disarm ();
          r_assert_cmpint (out == NULL, ==, failed > 0);
        } else {
          r_assert_cmpptr (out, !=, NULL);
        }
        if (out != NULL) {
          r_assert_cmpbufmem (out, 0, -1, ==, raw, size);
          r_buffer_unref (out);
        }
        r_buffer_unref (srtp);
      }
      if (i == 0 && failed > 0) {
        r_assert_cmpint (err, !=, R_SRTP_ERROR_OK);
        r_assert_cmpint (err, !=, R_SRTP_ERROR_NO_CRYPTO_CTX);
      } else {
        r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
      }
      r_buffer_unref (plain);
    }

    r_srtp_ctx_unref (enc);
    r_srtp_ctx_unref (dec);
  } while (failed > 0);
  r_test_oom_uninstall ();
  r_assert_cmpuint (n, >, 2);
}
RTEST_END;

typedef RBuffer * (*TestSrtpFunc) (RSRTPCtx * ctx, RBuffer * packet, RSRTPError * err);

static RMemVTable test_srtp_mem;
static rssize test_srtp_blocks;           /* allocated and not freed */

static rpointer
test_srtp_malloc (rsize size)
{
  test_srtp_blocks++;
  return test_srtp_mem.malloc (size);
}

static rpointer
test_srtp_calloc (rsize count, rsize size)
{
  test_srtp_blocks++;
  return test_srtp_mem.calloc (count, size);
}

static rpointer
test_srtp_realloc (rpointer ptr, rsize size)
{
  if (ptr == NULL)
    test_srtp_blocks++;
  return test_srtp_mem.realloc (ptr, size);
}

static void
test_srtp_free (rpointer ptr)
{
  if (ptr != NULL)
    test_srtp_blocks--;
  test_srtp_mem.free (ptr);
}

static void
test_srtp_count_blocks (void)
{
  static RMemVTable vtable = {
    test_srtp_malloc, test_srtp_calloc, test_srtp_realloc, test_srtp_free
  };

  r_mem_get_vtable (&test_srtp_mem);
  r_mem_set_vtable (&vtable);
  test_srtp_blocks = 0;
}

static const struct {
  TestSrtpFunc encrypt;
  TestSrtpFunc decrypt;
  const ruint8 * plain;
  rsize size;
} test_srtp_kinds[] = {
  { r_srtp_encrypt_rtp,  r_srtp_decrypt_rtp,  pkt_rtp_opus,     sizeof (pkt_rtp_opus) },
  { r_srtp_encrypt_rtcp, r_srtp_decrypt_rtcp, pkt_rtcp_sr_sdes, sizeof (pkt_rtcp_sr_sdes) },
};

/* Anyone can send one, with any SSRC, so nothing may be left of it. It can be the SSRC that we
 * are about to send with ourselves. */
RTEST_LOOP (rsrtp, forged_packet_leaves_nothing, RTEST_FAST, 0, R_N_ELEMENTS (test_srtp_kinds))
{
  RSRTPCtx * peer, * ctx;
  RBuffer * plain, * srtp, * out;
  RSRTPError err;
  ruint8 pkt[256];
  rsize size;
  ruint i;

  r_assert_cmpptr ((peer = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((ctx = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_test_srtp_add_filter (peer), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_test_srtp_add_filter (ctx), ==, R_SRTP_ERROR_OK);

  r_assert_cmpptr ((plain = r_buffer_new_dup (test_srtp_kinds[__i].plain, test_srtp_kinds[__i].size)), !=, NULL);
  r_assert_cmpptr ((srtp = test_srtp_kinds[__i].encrypt (peer, plain, &err)), !=, NULL);
  size = r_buffer_extract (srtp, 0, pkt, sizeof (pkt));
  r_buffer_unref (srtp);
  pkt[size - 1] ^= 1;

  for (i = 0; i < 3; i++) {
    r_assert_cmpptr ((srtp = r_buffer_new_dup (pkt, size)), !=, NULL);
    test_srtp_count_blocks ();
    out = test_srtp_kinds[__i].decrypt (ctx, srtp, &err);
    r_mem_set_vtable (&test_srtp_mem);
    r_assert_cmpptr (out, ==, NULL);
    r_assert_cmpint (err, ==, R_SRTP_ERROR_AUTH);
    r_assert_cmpint (test_srtp_blocks, ==, 0);
    r_buffer_unref (srtp);
  }

  r_assert_cmpptr ((srtp = test_srtp_kinds[__i].encrypt (ctx, plain, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
  r_buffer_unref (srtp);

  r_buffer_unref (plain);
  r_srtp_ctx_unref (peer);
  r_srtp_ctx_unref (ctx);
}
RTEST_END;

#ifdef R_OS_LINUX
static const struct {
  TestSrtpFunc encrypt;
  TestSrtpFunc decrypt;
  rboolean decrypts;      /* which of them is under test */
  ruint ciphers;          /* cipher calls it makes for a packet */
} test_srtp_ops[] = {
  { r_srtp_encrypt_rtp, r_srtp_decrypt_rtp, FALSE, 2 },   /* header extension, payload */
  { r_srtp_encrypt_rtp, r_srtp_decrypt_rtp, TRUE, 2 },
  { r_srtp_encrypt_rtcp, r_srtp_decrypt_rtcp, FALSE, 1 },
  { r_srtp_encrypt_rtcp, r_srtp_decrypt_rtcp, TRUE, 1 },
};

static RCryptoCipherInfo test_srtp_cipher;
static ruint test_srtp_failing;           /* cipher call that fails, or 0 */

static RCryptoCipherResult
test_srtp_cipher_encrypt (const RCryptoCipher * cipher, ruint8 * dst, rsize size,
    rconstpointer data, ruint8 * iv, rsize ivsize)
{
  if (test_srtp_failing > 0 && --test_srtp_failing == 0)
    return R_CRYPTO_CIPHER_INVAL;
  return test_srtp_cipher.enc (cipher, dst, size, data, iv, ivsize);
}

static RCryptoCipherResult
test_srtp_cipher_decrypt (const RCryptoCipher * cipher, ruint8 * dst, rsize size,
    rconstpointer data, ruint8 * iv, rsize ivsize)
{
  if (test_srtp_failing > 0 && --test_srtp_failing == 0)
    return R_CRYPTO_CIPHER_INVAL;
  return test_srtp_cipher.dec (cipher, dst, size, data, iv, ivsize);
}

/* Has cipher call @failing of the operation fail. That is on the second packet,
 * as the keys are derived with the first one. It may only return a packet when
 * there was no error, and has to free everything else. */
static RSRTPError
test_srtp_run (rsize op, ruint failing)
{
  RSRTPCtx * enc, * dec;
  RBuffer * plain, * srtp, * out;
  RSRTPError err = R_SRTP_ERROR_OK;
  ruint8 pkt[sizeof (rfc6904_rtp)];
  ruint i;

  r_assert_cmpptr ((enc = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpptr ((dec = r_srtp_ctx_new ()), !=, NULL);
  r_assert_cmpint (r_srtp_add_crypto_context_with_filter (enc, R_SRTP_FILTER_ANY,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, rfc6904_key), ==, R_SRTP_ERROR_OK);
  r_assert_cmpint (r_srtp_add_crypto_context_with_filter (dec, R_SRTP_FILTER_ANY,
        R_SRTP_CS_AES_128_CM_HMAC_SHA1_80, rfc6904_key), ==, R_SRTP_ERROR_OK);
  rfc6904_add_ids (enc);
  rfc6904_add_ids (dec);

  r_memcpy (pkt, rfc6904_rtp, sizeof (pkt));
  for (i = 0; i < 2; i++) {
    pkt[3] = (ruint8) i;
    r_assert_cmpptr ((plain = test_srtp_ops[op].encrypt == r_srtp_encrypt_rtp ?
          r_buffer_new_dup (pkt, sizeof (pkt)) :
          r_buffer_new_dup (pkt_rtcp_sr_sdes, sizeof (pkt_rtcp_sr_sdes))), !=, NULL);

    if (i == 0 || test_srtp_ops[op].decrypts) {
      r_assert_cmpptr ((srtp = test_srtp_ops[op].encrypt (enc, plain, &err)), !=, NULL);
      r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
    } else {
      srtp = r_buffer_ref (plain);
    }

    if (i == 0) {
      r_assert_cmpptr ((out = test_srtp_ops[op].decrypt (dec, srtp, &err)), !=, NULL);
      r_assert_cmpint (err, ==, R_SRTP_ERROR_OK);
      r_buffer_unref (out);
    } else {
      test_srtp_count_blocks ();
      test_srtp_failing = failing;
      if (test_srtp_ops[op].decrypts)
        out = test_srtp_ops[op].decrypt (dec, srtp, &err);
      else
        out = test_srtp_ops[op].encrypt (enc, srtp, &err);
      test_srtp_failing = 0;
      if (out != NULL)
        r_buffer_unref (out);
      r_mem_set_vtable (&test_srtp_mem);

      r_assert_cmpint (err == R_SRTP_ERROR_OK, ==, out != NULL);
      r_assert_cmpint (test_srtp_blocks, ==, 0);
    }
    r_buffer_unref (srtp);
    r_buffer_unref (plain);
  }

  r_srtp_ctx_unref (enc);
  r_srtp_ctx_unref (dec);
  return err;
}

/* No input makes the cipher fail, so its descriptor is overwritten. */
RTEST_LOOP (rsrtp, cipher_failure, RTEST_FAST, 0, R_N_ELEMENTS (test_srtp_ops))
{
  const RSRTPCipherSuiteInfo * suite;
  RCryptoCipherInfo * info;
  rsize pagesize = (rsize) sysconf (_SC_PAGESIZE);
  ruint8 * page;
  ruint i;

  r_assert_cmpptr ((suite = r_srtp_cipher_suite_get_info (R_SRTP_CS_AES_128_CM_HMAC_SHA1_80)), !=, NULL);
  info = (RCryptoCipherInfo *) suite->cipher;
  page = (ruint8 *) info - (rsize) info % pagesize;
  r_assert_cmpint (mprotect (page, (rsize) ((ruint8 *) (info + 1) - page),
        PROT_READ | PROT_WRITE), ==, 0);
  test_srtp_cipher = *info;
  info->enc = test_srtp_cipher_encrypt;
  info->dec = test_srtp_cipher_decrypt;

  for (i = 1; i <= test_srtp_ops[__i].ciphers; i++)
    r_assert_cmpint (test_srtp_run (__i, i), ==, R_SRTP_ERROR_INTERNAL);
  r_assert_cmpint (test_srtp_run (__i, i), ==, R_SRTP_ERROR_OK);

  *info = test_srtp_cipher;
}
RTEST_END;
#endif
