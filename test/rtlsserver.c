#include <rlib/rnet.h>
#include <rlib/rcrypto.h>
#include "failprng.h"

const rchar testcertpem[] =
  "-----BEGIN CERTIFICATE-----\r\n"
  "MIIC8TCCAdmgAwIBAgIJALoi/+XOQDHjMA0GCSqGSIb3DQEBCwUAMA8xDTALBgNV\r\n"
  "BAMMBHJsaWIwHhcNMTYxMTE1MTMzNjI0WhcNMTcxMTE1MTMzNjI0WjAPMQ0wCwYD\r\n"
  "VQQDDARybGliMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwjolUmQU\r\n"
  "r9Q2FZ7O3qau+Z6+VvuJROvxzjt1aIQLLO/hF0Ya56BZCZD5aKyqQM//fTm97VTb\r\n"
  "CQYBaNg03D20XPDIWmr7EdHxYK+YI+jz7DrWqhM4jwSvvteXXXWD7bVdCq+RyveD\r\n"
  "NrgoGZqL5UCiWS1BWkB9nS/KQtgxrT3hWSOlG1xRh6hfeIy4H2CB3Qk/Q3PHjMcH\r\n"
  "7CKhCj+ctbqR3r2K3BLL3fgZKnfQdCPsZplN8Ey4hSOc/67NQK/yn/S0JgeHmjb8\r\n"
  "D5xbaDiOloOHJJg6dm1QU0UuEpiK2Uda0VR6TGu9Ci05h5U3HoV9CbyAGQhmFSem\r\n"
  "NreAELYv89sMgwIDAQABo1AwTjAdBgNVHQ4EFgQUXFVr3x4Bcglp/MP0ZFEk/Ntz\r\n"
  "wJYwHwYDVR0jBBgwFoAUXFVr3x4Bcglp/MP0ZFEk/NtzwJYwDAYDVR0TBAUwAwEB\r\n"
  "/zANBgkqhkiG9w0BAQsFAAOCAQEAL4ZKyDRXP3+Jr/GN+p6WbFW3tHuhxWxy8rMy\r\n"
  "W7OHX/sHASzJiaEmjtIlPx/7uFFowktEmXyybEmBvYp64UZ2mo2v+CCm+236wPTS\r\n"
  "gGfpcp9nP2RI0VFdJLHuqWapa5CQJZISRAO/tj7UqflOWBohm04EvmJe53JGEq+4\r\n"
  "Dk41kC+z3jVPGHG+jR3uYOw7JCmFT+bt4P5EDxGAKe9eoweLHBJ8vlJ7cUdHhBv1\r\n"
  "BUCMVR86kPZFzHKVQtWNXt26H/khgz7RA/qUSJA17Nk2h0h60b1AbkljkduWWIMZ\r\n"
  "5B2DUz4MEDUHjppHF9+A2q5ZN+25eOYbrkS5Dq50VPNrvd8dSQ==\r\n"
  "-----END CERTIFICATE-----\r\n";

const rchar testpkpem[] =
  "-----BEGIN PRIVATE KEY-----\r\n"
  "MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQDCOiVSZBSv1DYV\r\n"
  "ns7epq75nr5W+4lE6/HOO3VohAss7+EXRhrnoFkJkPlorKpAz/99Ob3tVNsJBgFo\r\n"
  "2DTcPbRc8MhaavsR0fFgr5gj6PPsOtaqEziPBK++15dddYPttV0Kr5HK94M2uCgZ\r\n"
  "movlQKJZLUFaQH2dL8pC2DGtPeFZI6UbXFGHqF94jLgfYIHdCT9Dc8eMxwfsIqEK\r\n"
  "P5y1upHevYrcEsvd+Bkqd9B0I+xmmU3wTLiFI5z/rs1Ar/Kf9LQmB4eaNvwPnFto\r\n"
  "OI6Wg4ckmDp2bVBTRS4SmIrZR1rRVHpMa70KLTmHlTcehX0JvIAZCGYVJ6Y2t4AQ\r\n"
  "ti/z2wyDAgMBAAECggEABJZzAzsx8eVFUcVqhX/SajsBq/RNDb+0+nYVE97qlKkl\r\n"
  "2/Lf99ClycAO5BYP/2/qTP7sKYrzkYb+yYcx2HHsrLVTRi94trcKyIndQhvihxXs\r\n"
  "tB+4Gki2Df/xp1d7QkYiaHo1K2IlS0mWSOSJoWShcRHMlWEolmnmkSWiJsFrbTuL\r\n"
  "sxB/6lVmD6Bbez/ob5JzK4QBAEREd0QbUCQiDssFvf0nlDmtKrxosLFuu86z0nIR\r\n"
  "3OKyr9n6IW64r7x7Ccv/5pY3Cmkg0/knF4bi60ssm2byY2TW3wnOT0inVrp0UUQP\r\n"
  "ex9Dse3izVyMLaeqLh6GCQhLFROE85qslLmOYb56YQKBgQD7HHWdsrNDtkHkXvyz\r\n"
  "TWi8dPVMVk4/X/G3vPr2nBRHj9MzXX/ZgoFpklMsR/EtKh9LBBh9vY9YnXhIGUrc\r\n"
  "vwt1PSUIsjUuHBfhxnHxcZEu2ROw18LJmSRp6duZADFcH8ApPFg1dVZ2APyHyS4J\r\n"
  "tTL/DIeQ6ASq0EENjuO5VgM5PwKBgQDGAiz9c3/1OPZNiENyCYbrqOzduzkoisX7\r\n"
  "yGYFiJpLdsmrRsztqJktwiDEYYrJoV+AHmKa79Iexp6vvq9gQFN3XvFw6U1XXF5D\r\n"
  "RtLHHqWgoj9yFIpmVXfcdFICfNdPcVn7NAE0CQBRNgBJGSvRoSeTpOyjVmF9Mu18\r\n"
  "h2wUK0L3vQKBgBms7kXCmNvKjfA42iPHPXdPiilVBckrGT8NPqfqi5RJm3G8FK97\r\n"
  "zZmq0YBMltdkYDC+aXap5DdOWpccpu/tRNGm/9tkxVVCoBqAvPPQBeVBYucJGKye\r\n"
  "UP/XXpHFWEawJGjS9733knCcZzXHF0L82QsFD/N8FcYVZyFow9YWelvnAoGAIj8o\r\n"
  "FuIOJJSojPpfZ+7b5hB+f08tcKSn34dmldhtj1XJRZVmRkidzbtAvZZ9UahWgys+\r\n"
  "NLv75JTHx2+8l3IovYGvUq8XUF/Kcepi9EuJrAHD5XBGC7MGmxuHP6Tl/HiHbpot\r\n"
  "Bxnzcxha7kmrOYOc+71PrGR5UhUn3Bz0BX0CBSUCgYAKxDbgtJ1NZgf33yMQb1BG\r\n"
  "vgLQWiysO9t1dXFN9YiPsZ1Rkyj9iOdROG47T1ifcrCw45mqBF71COM23zplWz64\r\n"
  "wUg8Baom8FExrgLtVDeyQO7qkiOoP96r9Fm34Y4Sgv1/oiO9f5KYckMcSig9zCQA\r\n"
  "VFwqM04nD9RsYGRKy6NhrA==\r\n"
  "-----END PRIVATE KEY-----\r\n";


RTEST_FIXTURE_STRUCT (rtlsserver)
{
  RTLSServer * server;
  RTLSSessionTicketKeys * ticket_keys;
  rboolean hs_done;
  rboolean got_error;
  rboolean closed;
  RTLSAlertType last_alert;
  ruint peer_cert_seen;        /* times verify_cert was invoked */
  rboolean reject_peer_cert;   /* make verify_cert reject the chain */
  rboolean prefer_ecdhe;       /* server offers only ECDHE_RSA */

  RClock * clock;
  REvLoop * evloop;
  RPrng * prng;

  RQueue qout;
  RQueue qapp;
};

/* Pin the suite explicitly: most tests drive the server with hand-rolled RSA
 * clients and must not follow the library default (ECDHE-first). */
static rboolean
r_tlsserver_test_prefer_ecdhe (rpointer ctx, RTLSVersion ver,
    RTLSCipherSuite * cs, rsize * count)
{
  RTEST_FIXTURE_STRUCT (rtlsserver) * fixture = ctx;
  (void) ver;
  *count = 1;
  cs[0] = fixture->prefer_ecdhe ?
      R_TLS_CS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 :
      R_TLS_CS_RSA_WITH_AES_128_CBC_SHA;
  return TRUE;
}

static void
r_tlsserver_test_hs_done (rpointer ctx, rpointer session)
{
  RTEST_FIXTURE_STRUCT (rtlsserver) * fixture = ctx;
  (void) session;
  fixture->hs_done = TRUE;
}

static void
r_tlsserver_test_error (rpointer ctx, RTLSAlertType alert, rpointer session)
{
  RTEST_FIXTURE_STRUCT (rtlsserver) * fixture = ctx;
  (void) session;
  fixture->got_error = TRUE;
  fixture->last_alert = alert;
}

static void
r_tlsserver_test_closed (rpointer ctx, rpointer session)
{
  RTEST_FIXTURE_STRUCT (rtlsserver) * fixture = ctx;
  (void) session;
  fixture->closed = TRUE;
}

static rboolean
r_tlsserver_test_verify_cert (rpointer ctx, RCryptoCert * const * chain, ruint count)
{
  RTEST_FIXTURE_STRUCT (rtlsserver) * fixture = ctx;
  (void) chain;
  (void) count;
  fixture->peer_cert_seen++;
  return !fixture->reject_peer_cert;
}

static rboolean
r_tlsserver_test_buffer_out (rpointer ctx, RBuffer * buf, rpointer session)
{
  RTEST_FIXTURE_STRUCT (rtlsserver) * fixture = ctx;
  (void) session;

  return r_queue_push (&fixture->qout, r_buffer_ref (buf)) != NULL;
}

static rboolean
r_tlsserver_test_buffer_appdata (rpointer ctx, RBuffer * buf, rpointer session)
{
  RTEST_FIXTURE_STRUCT (rtlsserver) * fixture = ctx;
  (void) session;

  return r_queue_push (&fixture->qapp, r_buffer_ref (buf)) != NULL;
}

RTEST_FIXTURE_SETUP (rtlsserver)
{
  static RTLSCallbacks cbs = {
    r_tlsserver_test_prefer_ecdhe,
    r_tlsserver_test_hs_done,
    r_tlsserver_test_buffer_out,
    r_tlsserver_test_buffer_appdata,
    r_tlsserver_test_error,
    r_tlsserver_test_verify_cert,
    r_tlsserver_test_closed,
    NULL,
  };
  RCryptoCert * cert;
  RCryptoKey * pk;

  r_assert_cmpptr ((fixture->prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((fixture->clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((fixture->evloop = r_ev_loop_new_full (fixture->clock, NULL)), !=, NULL);
  fixture->hs_done = FALSE;
  fixture->got_error = FALSE;
  fixture->closed = FALSE;
  fixture->last_alert = R_TLS_ALERT_TYPE_CLOSE_NOTIFY;
  fixture->peer_cert_seen = 0;
  fixture->reject_peer_cert = FALSE;
  fixture->prefer_ecdhe = FALSE;

  r_queue_init (&fixture->qout);
  r_queue_init (&fixture->qapp);
  r_assert_cmpptr ((fixture->server = r_tls_server_new (&cbs, fixture, NULL)), !=, NULL);

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);
  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_server_set_cert (fixture->server, cert, pk));
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);

  /* Shared key store the ticket-issuing / resuming tests attach to a server;
   * the fixture leaves it detached so the default server issues no tickets. */
  r_assert_cmpptr ((fixture->ticket_keys = r_tls_session_ticket_keys_new ()), !=, NULL);
}

RTEST_FIXTURE_TEARDOWN (rtlsserver)
{
  r_tls_session_ticket_keys_unref (fixture->ticket_keys);
  r_tls_server_unref (fixture->server);

  r_queue_clear (&fixture->qout, r_buffer_unref);
  r_queue_clear (&fixture->qapp, r_buffer_unref);
  r_ev_loop_unref (fixture->evloop);
  r_clock_unref (fixture->clock);
  r_prng_unref (fixture->prng);
}

static RBuffer *
r_test_tls_server_queue_agg (RQueue * q)
{
  RBuffer * ret, * cur;

  if (R_UNLIKELY (q == NULL)) return NULL;
  if (R_UNLIKELY (r_queue_is_empty (q))) return NULL;

  if ((ret = r_buffer_new ()) != NULL) {
    while ((cur = r_queue_pop (q)) != NULL) {
      r_buffer_append_mem_from_buffer (ret, cur);
      r_buffer_unref (cur);
    }
  }

  return ret;
}

#define r_test_tls_server_incoming_data(b) R_STMT_START {                     \
  RBuffer * buf;                                                              \
  r_assert_cmpptr ((buf = r_buffer_new_wrapped (R_MEM_FLAG_NONE,              \
          (rpointer)(b), sizeof (b), sizeof (b), 0, NULL, NULL)), !=, NULL);  \
  r_assert (r_tls_server_incoming_data (fixture->server, buf));               \
  r_buffer_unref (buf);                                                       \
} R_STMT_END

static const ruint8 pkt_dtls_client_hallo[] = {
  0x16, 0xfe, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x9a, 0x01, 0x00, 0x00,
  0x8e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x8e, 0xfe, 0xfd, 0x0e, 0x49, 0x7a, 0xe5, 0x2a,
  0x41, 0xa1, 0xfe, 0x3a, 0x13, 0x53, 0x11, 0x37, 0xf8, 0x97, 0xa7, 0x79, 0xa6, 0xab, 0xb1, 0x6c,
  0xdd, 0x9e, 0x4b, 0xf1, 0x2b, 0xbd, 0x5b, 0xa1, 0xe1, 0x3f, 0xf0, 0x00, 0x00, 0x00, 0x22, 0xc0,
  0x2b, 0xc0, 0x2f, 0x00, 0x9e, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0x14, 0xcc, 0x13, 0xc0, 0x09, 0xc0,
  0x13, 0x00, 0x33, 0xc0, 0x0a, 0xc0, 0x14, 0x00, 0x39, 0x00, 0x9c, 0x00, 0x2f, 0x00, 0x35, 0x00,
  0x0a, 0x01, 0x00, 0x00, 0x42, 0xff, 0x01, 0x00, 0x01, 0x00, 0x00, 0x17, 0x00, 0x00, 0x00, 0x23,
  0x00, 0x00, 0x00, 0x0d, 0x00, 0x14, 0x00, 0x12, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03,
  0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01, 0x02, 0x01, 0x00, 0x0e, 0x00, 0x07, 0x00, 0x04,
  0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, 0x00, 0x0a, 0x00, 0x08, 0x00,
  0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18
};

/* Wrap a raw byte range in a buffer and feed it to the server. */
static void
r_test_tls_server_feed (RTLSServer * server, const ruint8 * data, rsize size)
{
  RBuffer * buf;

  r_assert_cmpptr ((buf = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer)data, size, size, 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_server_incoming_data (server, buf));
  r_buffer_unref (buf);
}

/* Absorb one (D)TLS record's handshake fragment into a transcript hash,
 * exactly as the server does, so a test client can reproduce the
 * handshake hashes. */
static void
r_test_tls_hash_record (RMsgDigest * md, const ruint8 * data, rsize size)
{
  RTLSParser parser = R_TLS_PARSER_INIT;
  RBuffer * buf;

  r_assert_cmpptr ((buf = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer)data, size, size, 0, NULL, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_msg_digest_update (md, parser.fragment.data, parser.fragment.size);
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);
}

/* Build a minimal DTLS 1.2 ClientHello (RSA-AES128-CBC-SHA, null
 * compression) into @out; returns its length. @scsv adds the
 * TLS_EMPTY_RENEGOTIATION_INFO_SCSV cipher; @renego_ext appends a
 * renegotiation_info extension carrying a @renegolen-byte
 * renegotiated_connection; @ems appends the extended_master_secret
 * extension; @etm appends the encrypt_then_mac extension; @session_ticket
 * appends an empty session_ticket extension. */
static rsize
r_test_tls_build_dtls_client_hello (RPrng * prng, ruint8 * out, rsize outsz,
    rboolean ems, rboolean etm, rboolean scsv, rboolean renego_ext,
    const ruint8 * renego, ruint8 renegolen, rboolean session_ticket)
{
  ruint8 body[256];
  ruint8 * p = body;
  ruint8 * extlenp;
  rsize bodylen, hs, nsuites;

  *p++ = 0xfe; *p++ = 0xfd;                  /* client_version DTLS 1.2 */
  r_prng_fill (prng, p, R_TLS_HELLO_RANDOM_BYTES); p += R_TLS_HELLO_RANDOM_BYTES;
  *p++ = 0;                                  /* session id length */
  *p++ = 0;                                  /* cookie length (DTLS) */
  nsuites = scsv ? 2 : 1;
  r_store_be16 (p, (ruint16)(nsuites * sizeof (ruint16))); p += 2;
  r_store_be16 (p, (ruint16)R_TLS_CS_RSA_WITH_AES_128_CBC_SHA); p += 2;
  if (scsv) {
    r_store_be16 (p, (ruint16)R_TLS_CS_EMPTY_RENEGOTIATION_INFO_SCSV); p += 2;
  }
  *p++ = 1; *p++ = 0;                        /* compression: null */
  extlenp = p; p += 2;                       /* extensions length placeholder */
  if (renego_ext) {
    r_store_be16 (p, (ruint16)R_TLS_EXT_TYPE_RENEGOTIATION_INFO); p += 2;
    r_store_be16 (p, (ruint16)(1 + renegolen)); p += 2;
    *p++ = renegolen;
    if (renegolen > 0) { r_memcpy (p, renego, renegolen); p += renegolen; }
  }
  if (ems) {
    r_store_be16 (p, (ruint16)R_TLS_EXT_TYPE_EXTENDED_MASTER_SECRET); p += 2;
    r_store_be16 (p, 0); p += 2;
  }
  if (etm) {
    r_store_be16 (p, (ruint16)R_TLS_EXT_TYPE_ENCRYPT_THEN_MAC); p += 2;
    r_store_be16 (p, 0); p += 2;
  }
  if (session_ticket) {
    r_store_be16 (p, (ruint16)R_TLS_EXT_TYPE_SESSION_TICKET); p += 2;
    r_store_be16 (p, 0); p += 2;
  }
  r_store_be16 (extlenp, (ruint16)(p - (extlenp + 2)));
  bodylen = (rsize)(p - body);

  r_assert_cmpint (r_dtls_write_handshake (out, outsz, &hs,
        R_TLS_VERSION_DTLS_1_2, R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO,
        (ruint16)bodylen, 0, 0, 0, 0, (ruint32)bodylen), ==, R_TLS_ERROR_OK);
  r_memcpy (out + hs, body, bodylen);
  return hs + bodylen;
}

/* A DTLS 1.2 ClientHello (null compression, empty renegotiation_info) carrying
 * an ALPN extension advertising @protos (n names). */
static rsize
r_test_tls_build_dtls_client_hello_alpn (RPrng * prng, ruint8 * out, rsize outsz,
    const rchar * const * protos, rsize n)
{
  ruint8 body[256];
  ruint8 * p = body;
  ruint8 * extlenp, * alpnlenp, * listlenp;
  rsize bodylen, hs, i;

  *p++ = 0xfe; *p++ = 0xfd;
  r_prng_fill (prng, p, R_TLS_HELLO_RANDOM_BYTES); p += R_TLS_HELLO_RANDOM_BYTES;
  *p++ = 0;                                  /* session id length */
  *p++ = 0;                                  /* cookie length (DTLS) */
  r_store_be16 (p, (ruint16) sizeof (ruint16)); p += 2;
  r_store_be16 (p, (ruint16) R_TLS_CS_RSA_WITH_AES_128_CBC_SHA); p += 2;
  *p++ = 1; *p++ = 0;                        /* compression: null */
  extlenp = p; p += 2;
  r_store_be16 (p, (ruint16) R_TLS_EXT_TYPE_RENEGOTIATION_INFO); p += 2;
  r_store_be16 (p, 1); p += 2; *p++ = 0;
  r_store_be16 (p, (ruint16) R_TLS_EXT_TYPE_APPLICATION_LAYER_PROTOCOL_NEGOTIATION); p += 2;
  alpnlenp = p; p += 2;                       /* ALPN ext data length */
  listlenp = p; p += 2;                       /* ProtocolNameList length */
  for (i = 0; i < n; i++) {
    ruint8 l = (ruint8) r_strlen (protos[i]);
    *p++ = l;
    r_memcpy (p, protos[i], l); p += l;
  }
  r_store_be16 (listlenp, (ruint16) (p - (listlenp + 2)));
  r_store_be16 (alpnlenp, (ruint16) (p - (alpnlenp + 2)));
  r_store_be16 (extlenp, (ruint16) (p - (extlenp + 2)));
  bodylen = (rsize) (p - body);

  r_assert_cmpint (r_dtls_write_handshake (out, outsz, &hs,
        R_TLS_VERSION_DTLS_1_2, R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO,
        (ruint16) bodylen, 0, 0, 0, 0, (ruint32) bodylen), ==, R_TLS_ERROR_OK);
  r_memcpy (out + hs, body, bodylen);
  return hs + bodylen;
}

/* A DTLS 1.2 ClientHello (null compression, empty renegotiation_info) that has
 * @exts too. */
static rsize
r_test_tls_build_dtls_client_hello_exts (RPrng * prng, ruint8 * out, rsize outsz,
    const ruint8 * exts, rsize extssize)
{
  ruint8 body[1024];
  ruint8 * p = body;
  ruint8 * extlenp;
  rsize bodylen, hs;

  *p++ = 0xfe; *p++ = 0xfd;
  r_prng_fill (prng, p, R_TLS_HELLO_RANDOM_BYTES); p += R_TLS_HELLO_RANDOM_BYTES;
  *p++ = 0;                                  /* session id length */
  *p++ = 0;                                  /* cookie length (DTLS) */
  r_store_be16 (p, (ruint16) sizeof (ruint16)); p += 2;
  r_store_be16 (p, (ruint16) R_TLS_CS_RSA_WITH_AES_128_CBC_SHA); p += 2;
  *p++ = 1; *p++ = 0;                        /* compression: null */
  extlenp = p; p += 2;
  r_store_be16 (p, (ruint16) R_TLS_EXT_TYPE_RENEGOTIATION_INFO); p += 2;
  r_store_be16 (p, 1); p += 2; *p++ = 0;
  r_memcpy (p, exts, extssize); p += extssize;
  r_store_be16 (extlenp, (ruint16) (p - (extlenp + 2)));
  bodylen = (rsize) (p - body);

  r_assert_cmpint (r_dtls_write_handshake (out, outsz, &hs,
        R_TLS_VERSION_DTLS_1_2, R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO,
        (ruint16) bodylen, 0, 0, 0, 0, (ruint32) bodylen), ==, R_TLS_ERROR_OK);
  r_memcpy (out + hs, body, bodylen);
  return hs + bodylen;
}

/* One with a max_fragment_length extension with the 1-byte @value. */
static rsize
r_test_tls_build_dtls_client_hello_mfl (RPrng * prng, ruint8 * out, rsize outsz,
    ruint8 value)
{
  const ruint8 ext[] = { 0x00, 0x01, 0x00, 0x01, value };

  return r_test_tls_build_dtls_client_hello_exts (prng, out, outsz, ext, sizeof (ext));
}

/* Minimal DTLS 1.2 RSA client completing a handshake against the server
 * under test. It mirrors the server's transcript hashing by feeding the
 * same handshake-message fragments, derives the master secret per RFC 7627
 * when the ServerHello negotiated extended master secret (else the legacy
 * client+server-random seed), then sends ClientKeyExchange,
 * ChangeCipherSpec and an encrypted Finished. The handshake completing
 * therefore proves the server derived the same master secret. The negotiated
 * server write keys are returned via @srv_cipher / @srv_hmac so the caller
 * can decrypt the server's Finished. When @hs_md is non-NULL the transcript
 * hash (folded through the client Finished) and the master secret are handed
 * back via @hs_md / @ms_out so the caller can fold any trailing handshake
 * messages and verify the server Finished; the caller then owns @hs_md. */
static void
r_test_tls_dtls_client_complete (RTLSServer * server, RPrng * prng,
    const ruint8 * ch, rsize chlen, const ruint8 * srvflight, rsize srvlen,
    rboolean ems, rboolean etm, RCryptoCipher ** srv_cipher, RHmac ** srv_hmac,
    RMsgDigest ** hs_md, ruint8 * ms_out,
    RCryptoCipher ** cli_cipher, RHmac ** cli_hmac)
{
  RCryptoKey * pk;
  RBuffer * buf;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHelloMsg hello;
  RMsgDigest * md;
  ruint8 crand[R_TLS_HELLO_RANDOM_BYTES], srand[R_TLS_HELLO_RANDOM_BYTES];
  ruint8 pms[48], ms[48], kb[128], vd[12], iv[16];
  ruint8 sh[64];
  ruint8 enc[512];
  ruint8 ckebuf[512], finbuf[64], ccsbuf[32];
  rsize enclen = sizeof (enc), shlen, ckehs, ckelen, finhs, ccslen;
  RCryptoCipher * cipher;
  RHmac * hmac;
  RBuffer * plain, * encbuf;
  rboolean seen_ems = FALSE, seen_etm = FALSE;
  RTLSError e;

  /* The server's RSA key: rlib's r_crypto_key_encrypt drives the public
   * operation off the private key object (only the public exponent is used),
   * which is exactly what a client encrypting to the cert's key needs. */
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);
  r_assert_cmpptr ((md = r_msg_digest_new_sha256 ()), !=, NULL);

  /* transcript += ClientHello, and capture the client random */
  r_assert_cmpptr ((buf = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer)ch, chlen, chlen, 0, NULL, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_msg_digest_update (md, parser.fragment.data, parser.fragment.size);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &hello), ==, R_TLS_ERROR_OK);
  r_memcpy (crand, hello.random, sizeof (crand));
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);

  /* transcript += server flight; capture server random and EMS negotiation */
  r_assert_cmpptr ((buf = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer)srvflight, srvlen, srvlen, 0, NULL, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_msg_digest_update (md, parser.fragment.data, parser.fragment.size);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &hello), ==, R_TLS_ERROR_OK);
  r_memcpy (srand, hello.random, sizeof (srand));
  {
    RTLSHelloExt ext;
    for (e = r_tls_hello_msg_extension_first (&hello, &ext); e == R_TLS_ERROR_OK;
        e = r_tls_hello_msg_extension_next (&hello, &ext)) {
      if (ext.type == R_TLS_EXT_TYPE_EXTENDED_MASTER_SECRET)
        seen_ems = TRUE;
      else if (ext.type == R_TLS_EXT_TYPE_ENCRYPT_THEN_MAC)
        seen_etm = TRUE;
    }
  }
  while (r_tls_parser_init_next (&parser, NULL) == R_TLS_ERROR_OK)
    r_msg_digest_update (md, parser.fragment.data, parser.fragment.size);
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);
  r_assert_cmpint (seen_ems, ==, ems);
  r_assert_cmpint (seen_etm, ==, etm);

  /* ClientKeyExchange: RSA-encrypt a 48-byte pre-master secret */
  pms[0] = 0xfe; pms[1] = 0xfd;
  r_prng_fill (prng, pms + 2, sizeof (pms) - 2);
  r_assert_cmpint (r_crypto_key_encrypt (pk, prng, pms, sizeof (pms), enc, &enclen),
      ==, R_CRYPTO_OK);
  r_assert_cmpint (r_dtls_write_handshake (ckebuf, sizeof (ckebuf), &ckehs,
        R_TLS_VERSION_DTLS_1_2, R_TLS_HANDSHAKE_TYPE_CLIENT_KEY_EXCHANGE,
        (ruint16)(2 + enclen), 0, 1, 1, 0, (ruint32)(2 + enclen)), ==, R_TLS_ERROR_OK);
  r_store_be16 (ckebuf + ckehs, (ruint16)enclen);
  r_memcpy (ckebuf + ckehs + 2, enc, enclen);
  ckelen = ckehs + 2 + enclen;
  r_test_tls_hash_record (md, ckebuf, ckelen);

  /* session hash (transcript through ClientKeyExchange) drives EMS */
  shlen = r_msg_digest_size (md);
  r_assert (r_msg_digest_get_data (md, sh, shlen, NULL));

  if (ems)
    r_assert_cmpint (r_tls_1_2_prf_sha256 (ms, sizeof (ms), pms, sizeof (pms),
          R_STR_WITH_SIZE_ARGS ("extended master secret"), sh, shlen, NULL),
        ==, R_TLS_ERROR_OK);
  else
    r_assert_cmpint (r_tls_1_2_prf_sha256 (ms, sizeof (ms), pms, sizeof (pms),
          R_STR_WITH_SIZE_ARGS ("master secret"),
          crand, sizeof (crand), srand, sizeof (srand), NULL), ==, R_TLS_ERROR_OK);

  r_assert_cmpint (r_tls_1_2_prf_sha256 (kb, sizeof (kb), ms, sizeof (ms),
        R_STR_WITH_SIZE_ARGS ("key expansion"),
        srand, sizeof (srand), crand, sizeof (crand), NULL), ==, R_TLS_ERROR_OK);
  /* keyblock: client MAC | server MAC | client key | server key */
  r_assert_cmpint (r_tls_1_2_prf_sha256 (vd, sizeof (vd), ms, sizeof (ms),
        R_STR_WITH_SIZE_ARGS ("client finished"), sh, shlen, NULL), ==, R_TLS_ERROR_OK);

  /* encrypted Finished (epoch 1) */
  r_assert_cmpint (r_dtls_write_handshake (finbuf, sizeof (finbuf), &finhs,
        R_TLS_VERSION_DTLS_1_2, R_TLS_HANDSHAKE_TYPE_FINISHED, sizeof (vd),
        1, 0, 2, 0, sizeof (vd)), ==, R_TLS_ERROR_OK);
  r_memcpy (finbuf + finhs, vd, sizeof (vd));
  /* The client Finished joins the transcript that the server's Finished is
   * computed over (the caller folds any messages the server emits after it). */
  r_test_tls_hash_record (md, finbuf, finhs + sizeof (vd));
  r_assert_cmpptr ((plain = r_buffer_new_wrapped (R_MEM_FLAG_NONE, finbuf,
          finhs + sizeof (vd), finhs + sizeof (vd), 0, NULL, NULL)), !=, NULL);
  r_assert_cmpptr ((cipher = r_cipher_aes_128_cbc_new (kb + 40)), !=, NULL);
  r_assert_cmpptr ((hmac = r_hmac_new (R_MSG_DIGEST_TYPE_SHA1, kb, 20)), !=, NULL);
  r_prng_fill (prng, iv, sizeof (iv));
  r_assert_cmpptr ((encbuf = r_dtls_encrypt_buffer (plain, cipher, iv, hmac, etm)), !=, NULL);
  r_buffer_unref (plain);
  /* Hand the client write keys back so the caller can encrypt a later record
   * (e.g. a renegotiation ClientHello), else free them. */
  if (cli_cipher != NULL) {
    *cli_cipher = cipher;
    *cli_hmac = hmac;
  } else {
    r_hmac_free (hmac);
    r_crypto_cipher_unref (cipher);
  }

  /* ChangeCipherSpec (epoch 0) */
  r_assert_cmpint (r_dtls_write_change_cipher (ccsbuf, sizeof (ccsbuf), &ccslen,
        R_TLS_VERSION_DTLS_1_2, 0, 2), ==, R_TLS_ERROR_OK);

  /* server write keys, for the caller to decrypt the server Finished */
  r_assert_cmpptr ((*srv_cipher = r_cipher_aes_128_cbc_new (kb + 56)), !=, NULL);
  r_assert_cmpptr ((*srv_hmac = r_hmac_new (R_MSG_DIGEST_TYPE_SHA1, kb + 20, 20)), !=, NULL);

  /* send the client flight */
  r_test_tls_server_feed (server, ckebuf, ckelen);
  r_test_tls_server_feed (server, ccsbuf, ccslen);
  r_assert (r_tls_server_incoming_data (server, encbuf));
  r_buffer_unref (encbuf);

  r_memclear_secure (pms, sizeof (pms));
  r_memclear_secure (kb, sizeof (kb));
  if (hs_md != NULL) {
    *hs_md = md;                /* transfer the transcript hash to the caller */
    r_memcpy (ms_out, ms, sizeof (ms));
  } else {
    r_msg_digest_free (md);
  }
  r_memclear_secure (ms, sizeof (ms));
  r_crypto_key_unref (pk);
}


/* Drive the server through a full DTLS handshake using the captured
 * ClientHello (which offers extended_master_secret and use_srtp) and the
 * in-test client, then verify the negotiated state and decrypt the server
 * Finished. Exercises EMS end to end: the handshake only completes if the
 * server derived the same RFC 7627 master secret as the client. */
RTEST_F (rtlsserver, dtls_srtp_valid_handshake, RTEST_FAST)
{
  RTLSParser parser = R_TLS_PARSER_INIT;
  RCryptoCipher * cipher = NULL;
  RHmac * hmac = NULL;
  RBuffer * buf;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RTLSHandshakeType hs;
  ruint32 l;
  ruint16 msgseq;
  rboolean seen_ems, seen_session_ticket;
  const RTLSCipherSuiteInfo * csinfo;
  RMsgDigest * hs_md = NULL;
  ruint8 ms[48], expected_vd[12];
  static const ruint8 dtls_server_random[] = {
    0x58, 0x49, 0x81, 0x6a, 0x57, 0xc3, 0x49, 0x00, 0x29, 0x52, 0x8f, 0xac, 0xc7, 0x48, 0x57, 0x9e,
    0x26, 0x41, 0x87, 0xa6, 0xde, 0xd2, 0xe6, 0x72, 0x1a, 0x38, 0x08, 0x72, 0xdb, 0xd2, 0x09, 0x94
  };

  r_assert_cmpint (r_tls_server_set_random (fixture->server, dtls_server_random),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server,
        fixture->ticket_keys), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert (!fixture->hs_done);

  r_test_tls_server_incoming_data (pkt_dtls_client_hallo);

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);

  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpuint (parser.version, ==, R_TLS_VERSION_DTLS_1_2);
  r_assert_cmpuint (parser.epoch, ==, 0);
  r_assert_cmpuint (parser.seqno, ==, 0);
  /* 66 bytes pre-extension; the echoed extended_master_secret and
   * session_ticket extensions add 4 each */
  r_assert_cmpuint (parser.fragment.size, ==, 74);
  r_assert_cmpint (r_tls_parser_parse_handshake_full (&parser, &hs, &l,
        &msgseq, NULL, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmphex (hs, ==, R_TLS_HANDSHAKE_TYPE_SERVER_HELLO);
  r_assert_cmpuint (msgseq, ==, 0);
  r_assert_cmpuint (l, ==, 62);
  {
    RTLSHelloMsg msg;
    RTLSHelloExt ext;
    RTLSError e;

    r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_parser_parse_hello (&parser, &msg));
    r_assert_cmpuint (msg.version, ==, R_TLS_VERSION_DTLS_1_2);
    r_assert_cmpuint (msg.sidlen, ==, 0);
    r_assert_cmpuint (msg.cookielen, ==, 0);
    r_assert_cmpuint (msg.complen, ==, 1);
    r_assert_cmpuint (msg.cslen, ==, 2);
    r_assert_cmpuint (msg.extlen, >, 0);

    seen_ems = FALSE;
    seen_session_ticket = FALSE;
    for (e = r_tls_hello_msg_extension_first (&msg, &ext); e == R_TLS_ERROR_OK;
        e = r_tls_hello_msg_extension_next (&msg, &ext)) {
      if (ext.type == R_TLS_EXT_TYPE_EXTENDED_MASTER_SECRET) {
        seen_ems = TRUE;
        r_assert_cmpuint (ext.len, ==, 0);
      } else if (ext.type == R_TLS_EXT_TYPE_SESSION_TICKET) {
        seen_session_ticket = TRUE;
        r_assert_cmpuint (ext.len, ==, 0);
      }
    }
    r_assert (seen_ems);
    r_assert (seen_session_ticket);
  }

  {
    RTLSCertificate tlscert = R_TLS_CERTIFICATE_INIT;

    r_assert_cmpint (r_tls_parser_init_next (&parser, NULL), ==, R_TLS_ERROR_OK);
    r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
    r_assert_cmpuint (parser.version, ==, R_TLS_VERSION_DTLS_1_2);
    r_assert_cmpuint (parser.epoch, ==, 0);
    r_assert_cmpuint (parser.seqno, ==, 1);
    r_assert_cmpint (r_tls_parser_parse_handshake_full (&parser, &hs, &l,
          &msgseq, NULL, NULL), ==, R_TLS_ERROR_OK);
    r_assert_cmphex (hs, ==, R_TLS_HANDSHAKE_TYPE_CERTIFICATE);
    r_assert_cmpuint (msgseq, ==, 1);
    r_assert_cmpuint (l, >, 0);

    r_assert_cmpint (r_tls_parser_parse_certificate_next (&parser, &tlscert), ==, R_TLS_ERROR_OK);
    r_assert_cmpuint (tlscert.len, ==, 757);
  }

  r_assert_cmpint (r_tls_parser_init_next (&parser, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpuint (parser.version, ==, R_TLS_VERSION_DTLS_1_2);
  r_assert_cmpuint (parser.epoch, ==, 0);
  r_assert_cmpuint (parser.seqno, ==, 2);
  r_assert_cmpint (r_tls_parser_parse_handshake_full (&parser, &hs, &l,
        &msgseq, NULL, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmphex (hs, ==, R_TLS_HANDSHAKE_TYPE_SERVER_HELLO_DONE);
  r_assert_cmpuint (msgseq, ==, 2);
  r_assert_cmpuint (l, ==, 0);

  r_assert_cmpint (r_tls_parser_init_next (&parser, NULL), ==, R_TLS_ERROR_EOB);
  r_tls_parser_clear (&parser);

  /* Complete the handshake with the in-test client over the server flight. */
  r_assert (!fixture->hs_done);
  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));
  r_test_tls_dtls_client_complete (fixture->server, fixture->prng,
      pkt_dtls_client_hallo, sizeof (pkt_dtls_client_hallo), info.data, info.size,
      TRUE, FALSE, &cipher, &hmac, &hs_md, ms, NULL, NULL);
  r_buffer_unmap (buf, &info);
  r_buffer_unref (buf);
  r_assert (fixture->hs_done);

  r_assert_cmphex (r_tls_server_get_version (fixture->server), ==, R_TLS_VERSION_DTLS_1_2);
  r_assert_cmpptr ((csinfo = r_tls_server_get_cipher_suite (fixture->server)), !=, NULL);
  r_assert_cmpstr (csinfo->str, ==, "TLS-RSA-WITH-AES-128-CBC-SHA");
  r_assert_cmphex (r_tls_server_get_dtls_srtp_profile (fixture->server), ==,
      R_SRTP_CS_AES_128_CM_HMAC_SHA1_80);

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);

  /* The session_ticket the client offered draws a NewSessionTicket carrying a
   * non-empty (encrypted) ticket ahead of the ChangeCipherSpec. */
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpuint (parser.version, ==, R_TLS_VERSION_DTLS_1_2);
  r_assert_cmpuint (parser.epoch, ==, 0);
  r_assert_cmpuint (parser.seqno, ==, 3);
  /* The NewSessionTicket is part of the server Finished's transcript hash. */
  r_msg_digest_update (hs_md, parser.fragment.data, parser.fragment.size);
  r_assert_cmpint (r_tls_parser_parse_handshake_full (&parser, &hs, &l,
        &msgseq, NULL, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmphex (hs, ==, R_TLS_HANDSHAKE_TYPE_NEW_SESSION_TICKET);
  r_assert_cmpuint (msgseq, ==, 3);
  {
    ruint32 lifetime;
    const ruint8 * ticket;
    ruint16 ticketsize;

    r_assert_cmpint (r_tls_parser_parse_new_session_ticket (&parser, &lifetime,
          &ticket, &ticketsize), ==, R_TLS_ERROR_OK);
    r_assert_cmpuint (lifetime, ==, R_TLS_SESSION_TICKET_LIFETIME);
    r_assert_cmpuint (ticketsize, >, 0);
  }

  /* Expected server verify_data over the full transcript (now including the
   * NewSessionTicket); compared against the decrypted server Finished below. */
  {
    ruint8 hash[64];
    rsize hashsize = r_msg_digest_size (hs_md);

    r_assert (r_msg_digest_get_data (hs_md, hash, hashsize, NULL));
    r_assert_cmpint (r_tls_1_2_prf_sha256 (expected_vd, sizeof (expected_vd),
          ms, sizeof (ms), R_STR_WITH_SIZE_ARGS ("server finished"),
          hash, hashsize, NULL), ==, R_TLS_ERROR_OK);
  }

  r_assert_cmpint (r_tls_parser_init_next (&parser, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC);
  r_assert_cmpuint (parser.version, ==, R_TLS_VERSION_DTLS_1_2);
  r_assert_cmpuint (parser.epoch, ==, 0);
  r_assert_cmpuint (parser.seqno, ==, 4);
  r_assert_cmpuint (parser.fragment.size, ==, 1);
  r_assert_cmpuint (parser.fragment.data[0], ==, 1);

  r_assert_cmpint (r_tls_parser_init_next (&parser, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpuint (parser.version, ==, R_TLS_VERSION_DTLS_1_2);
  r_assert_cmpuint (parser.epoch, ==, 1);
  r_assert_cmpuint (parser.seqno, ==, 0);

  /* The server Finished is encrypted; decrypt it with the keys the client
   * derived from the shared (EMS) master secret. */
  r_assert_cmpint (r_tls_parser_decrypt (&parser, cipher, hmac, FALSE, NULL), ==, R_TLS_ERROR_OK);
  {
    const ruint8 * verify_data;
    rsize verify_size;

    r_assert_cmpint (r_tls_parser_parse_finished (&parser, &verify_data, &verify_size),
        ==, R_TLS_ERROR_OK);
    r_assert_cmpuint (verify_size, ==, 12);
    r_assert_cmpint (r_memcmp (verify_data, expected_vd, verify_size), ==, 0);
  }

  r_assert_cmpint (r_tls_parser_init_next (&parser, NULL), ==, R_TLS_ERROR_EOB);
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);

  r_msg_digest_free (hs_md);
  r_memclear_secure (ms, sizeof (ms));
  r_hmac_free (hmac);
  r_crypto_cipher_unref (cipher);
}
RTEST_END;

/* Search the ServerHello in the server's first flight for a session_ticket
 * extension; assert it is present (when @expect) or absent, and empty when
 * present. */
static void
r_test_tls_assert_session_ticket_ext (RQueue * qout, rboolean expect)
{
  RTLSParser parser = R_TLS_PARSER_INIT;
  RBuffer * buf;
  RTLSHelloMsg msg;
  RTLSHelloExt ext;
  RTLSError e;
  rboolean seen = FALSE;

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &msg), ==, R_TLS_ERROR_OK);
  for (e = r_tls_hello_msg_extension_first (&msg, &ext); e == R_TLS_ERROR_OK;
      e = r_tls_hello_msg_extension_next (&msg, &ext)) {
    if (ext.type == R_TLS_EXT_TYPE_SESSION_TICKET) {
      seen = TRUE;
      r_assert_cmpuint (ext.len, ==, 0);
    }
  }
  r_assert_cmpint (seen, ==, expect);
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);
}

/* Assert the ServerHello in @qout carries an ALPN extension selecting @expected
 * (@len bytes), or no ALPN extension at all when @expected is NULL. */
static void
r_test_tls_assert_alpn_ext (RQueue * qout, const rchar * expected, rsize len)
{
  RTLSParser parser = R_TLS_PARSER_INIT;
  RBuffer * buf;
  RTLSHelloMsg msg;
  RTLSHelloExt ext;
  RTLSError e;
  rboolean seen = FALSE;

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &msg), ==, R_TLS_ERROR_OK);
  for (e = r_tls_hello_msg_extension_first (&msg, &ext); e == R_TLS_ERROR_OK;
      e = r_tls_hello_msg_extension_next (&msg, &ext)) {
    if (ext.type == R_TLS_EXT_TYPE_APPLICATION_LAYER_PROTOCOL_NEGOTIATION) {
      seen = TRUE;
      /* ProtocolNameList: list_len(2) + name_len(1) + name. */
      r_assert_cmpuint (ext.len, ==, 3 + len);
      r_assert_cmpuint (r_load_be16 (ext.data), ==, 1 + len);
      r_assert_cmpuint (ext.data[2], ==, len);
      r_assert_cmpint (r_memcmp (&ext.data[3], expected, len), ==, 0);
    }
  }
  r_assert_cmpint (seen, ==, (expected != NULL));
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);
}

/* A ClientHello that offers the session_ticket extension must draw an empty
 * session_ticket extension in the ServerHello (the "a NewSessionTicket will
 * follow" signal). */
RTEST_F (rtlsserver, dtls_session_ticket_extension_echoed, RTEST_FAST)
{
  ruint8 ch[256];
  rsize chlen;

  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server,
        fixture->ticket_keys), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  chlen = r_test_tls_build_dtls_client_hello (fixture->prng, ch, sizeof (ch),
      FALSE, FALSE, FALSE, TRUE, NULL, 0, TRUE);
  r_test_tls_server_feed (fixture->server, ch, chlen);

  r_test_tls_assert_session_ticket_ext (&fixture->qout, TRUE);
}
RTEST_END;

/* With no key store configured the server cannot seal a ticket, so even a
 * ClientHello that offers session_ticket must not draw the extension. */
RTEST_F (rtlsserver, dtls_session_ticket_no_keys_no_echo, RTEST_FAST)
{
  ruint8 ch[256];
  rsize chlen;

  /* deliberately no r_tls_server_set_session_ticket_keys */
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  chlen = r_test_tls_build_dtls_client_hello (fixture->prng, ch, sizeof (ch),
      FALSE, FALSE, FALSE, TRUE, NULL, 0, TRUE);
  r_test_tls_server_feed (fixture->server, ch, chlen);

  r_test_tls_assert_session_ticket_ext (&fixture->qout, FALSE);
}
RTEST_END;

static const RTLSClientCertMode r_test_client_cert_modes[] = {
  R_TLS_CLIENT_CERT_MODE_REQUEST, R_TLS_CLIENT_CERT_MODE_REQUIRE,
};

/* Nor from a server that wants a client certificate, as it wouldn't take the ticket. */
RTEST_LOOP_F (rtlsserver, dtls_session_ticket_mtls_no_echo, RTEST_FAST, 0, R_N_ELEMENTS (r_test_client_cert_modes))
{
  ruint8 ch[256];
  rsize chlen;

  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server,
        fixture->ticket_keys), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        r_test_client_cert_modes[__i]), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  chlen = r_test_tls_build_dtls_client_hello (fixture->prng, ch, sizeof (ch),
      FALSE, FALSE, FALSE, TRUE, NULL, 0, TRUE);
  r_test_tls_server_feed (fixture->server, ch, chlen);

  r_test_tls_assert_session_ticket_ext (&fixture->qout, FALSE);
}
RTEST_END;

/* A ClientHello that does not offer the session_ticket extension must not draw
 * one in the ServerHello. */
RTEST_F (rtlsserver, dtls_session_ticket_extension_absent, RTEST_FAST)
{
  ruint8 ch[256];
  rsize chlen;

  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server,
        fixture->ticket_keys), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  chlen = r_test_tls_build_dtls_client_hello (fixture->prng, ch, sizeof (ch),
      FALSE, FALSE, FALSE, TRUE, NULL, 0, FALSE);
  r_test_tls_server_feed (fixture->server, ch, chlen);

  r_test_tls_assert_session_ticket_ext (&fixture->qout, FALSE);
}
RTEST_END;

/* A ClientHello that does not offer extended_master_secret must complete on
 * the legacy client+server-random master secret, and the ServerHello must
 * not echo the extension. */
RTEST_F (rtlsserver, dtls_handshake_without_ems, RTEST_FAST)
{
  RTLSParser parser = R_TLS_PARSER_INIT;
  RCryptoCipher * cipher = NULL;
  RHmac * hmac = NULL;
  RBuffer * buf;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  ruint8 ch[256];
  rsize chlen;
  RTLSHelloMsg msg;
  RTLSHelloExt ext;
  RTLSError e;
  rboolean seen_ems = FALSE;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  chlen = r_test_tls_build_dtls_client_hello (fixture->prng, ch, sizeof (ch),
      FALSE, FALSE, FALSE, TRUE, NULL, 0, FALSE);
  r_test_tls_server_feed (fixture->server, ch, chlen);

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &msg), ==, R_TLS_ERROR_OK);
  for (e = r_tls_hello_msg_extension_first (&msg, &ext); e == R_TLS_ERROR_OK;
      e = r_tls_hello_msg_extension_next (&msg, &ext)) {
    if (ext.type == R_TLS_EXT_TYPE_EXTENDED_MASTER_SECRET)
      seen_ems = TRUE;
  }
  r_assert (!seen_ems);
  r_tls_parser_clear (&parser);

  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));
  r_test_tls_dtls_client_complete (fixture->server, fixture->prng,
      ch, chlen, info.data, info.size, FALSE, FALSE, &cipher, &hmac, NULL, NULL, NULL, NULL);
  r_buffer_unmap (buf, &info);
  r_buffer_unref (buf);

  r_assert (fixture->hs_done);

  r_hmac_free (hmac);
  r_crypto_cipher_unref (cipher);
}
RTEST_END;

/* RFC 7366: a ClientHello offering encrypt_then_mac (with a CBC suite) must
 * have the extension echoed and the handshake complete with encrypt-then-MAC
 * record protection in both directions. */
RTEST_F (rtlsserver, dtls_encrypt_then_mac_handshake, RTEST_FAST)
{
  RTLSParser parser = R_TLS_PARSER_INIT;
  RCryptoCipher * cipher = NULL;
  RHmac * hmac = NULL;
  RBuffer * buf;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RTLSHelloMsg msg;
  RTLSHelloExt ext;
  RTLSError e;
  ruint8 ch[256];
  rsize chlen;
  rboolean seen_etm = FALSE;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  chlen = r_test_tls_build_dtls_client_hello (fixture->prng, ch, sizeof (ch),
      FALSE, TRUE, FALSE, TRUE, NULL, 0, FALSE);
  r_test_tls_server_feed (fixture->server, ch, chlen);

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &msg), ==, R_TLS_ERROR_OK);
  for (e = r_tls_hello_msg_extension_first (&msg, &ext); e == R_TLS_ERROR_OK;
      e = r_tls_hello_msg_extension_next (&msg, &ext)) {
    if (ext.type == R_TLS_EXT_TYPE_ENCRYPT_THEN_MAC) {
      seen_etm = TRUE;
      r_assert_cmpuint (ext.len, ==, 0);
    }
  }
  r_assert (seen_etm);
  r_tls_parser_clear (&parser);

  /* Complete the handshake; the in-test client uses EtM record protection.
   * hs_done implies the server accepted the EtM-protected client Finished. */
  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));
  r_test_tls_dtls_client_complete (fixture->server, fixture->prng,
      ch, chlen, info.data, info.size, FALSE, TRUE, &cipher, &hmac, NULL, NULL, NULL, NULL);
  r_buffer_unmap (buf, &info);
  r_buffer_unref (buf);
  r_assert (fixture->hs_done);

  /* The server Finished must be EtM-protected: decrypt it with EtM. */
  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC);
  r_assert_cmpint (r_tls_parser_init_next (&parser, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.epoch, ==, 1);
  r_assert_cmpint (r_tls_parser_decrypt (&parser, cipher, hmac, TRUE, NULL), ==, R_TLS_ERROR_OK);
  {
    const ruint8 * verify_data;
    rsize verify_size;

    r_assert_cmpint (r_tls_parser_parse_finished (&parser, &verify_data, &verify_size),
        ==, R_TLS_ERROR_OK);
    r_assert_cmpuint (verify_size, ==, 12);
  }

  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);

  r_hmac_free (hmac);
  r_crypto_cipher_unref (cipher);
}
RTEST_END;


RTEST_F (rtlsserver, dtls_handshake_error_alert, RTEST_FAST)
{
  /* A ClientHello without a body. */
  static const ruint8 pkt_bad_hs[] = {
    0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c,
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
  };
  RBuffer * buf;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSAlertLevel alevel;
  RTLSAlertType atype;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  r_test_tls_server_incoming_data (pkt_bad_hs);

  /* The error callback fired with the alert that was sent. */
  r_assert (fixture->got_error);
  r_assert_cmpuint (fixture->last_alert, ==, R_TLS_ALERT_TYPE_DECODE_ERROR);
  r_assert (!fixture->hs_done);

  /* A fatal alert record was emitted to the peer. */
  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_ALERT);
  r_assert_cmpint (r_tls_parser_parse_alert (&parser, &alevel, &atype), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (alevel, ==, R_TLS_ALERT_LEVEL_FATAL);
  r_assert_cmpuint (atype, ==, R_TLS_ALERT_TYPE_DECODE_ERROR);

  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);
}
RTEST_END;

static const ruint8 r_test_tls_certificate[] = {
  0x16, 0x03, 0x03, 0x00, 0x04, 0x0b, 0x00, 0x00, 0x00
};
/* One with extensions that a ClientHello has, and a suite that we can do. */
static const ruint8 r_test_tls_server_hello[] = {
  0x16, 0x03, 0x03, 0x00, 0x4d, 0x02, 0x00, 0x00, 0x49, 0x03, 0x03,
  0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
  0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
  0x00, 0xc0, 0x2f, 0x00, 0x00, 0x21,
  0x00, 0x17, 0x00, 0x00,
  0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d,
  0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x08, 0x04, 0x04, 0x01,
  0x00, 0x0b, 0x00, 0x02, 0x01, 0x00,
  0xff, 0x01, 0x00, 0x01, 0x00
};
static const struct { const ruint8 * data; rsize size; } r_test_tls_no_client_hellos[] = {
  { r_test_tls_certificate, sizeof (r_test_tls_certificate) },
  { r_test_tls_server_hello, sizeof (r_test_tls_server_hello) },
};

RTEST_LOOP_F (rtlsserver, tls_handshake_error_alert, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_no_client_hellos))
{
  /* As above but over a (non-DTLS) TLS 1.2 record, exercising the
   * r_tls_write_alert framing path. Neither is expected in the hello state. */
  RBuffer * buf;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSAlertLevel alevel;
  RTLSAlertType atype;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  r_assert_cmpptr ((buf = r_buffer_new_dup (r_test_tls_no_client_hellos[__i].data,
          r_test_tls_no_client_hellos[__i].size)), !=, NULL);
  r_assert (r_tls_server_incoming_data (fixture->server, buf));
  r_buffer_unref (buf);

  r_assert (fixture->got_error);
  r_assert_cmpuint (fixture->last_alert, ==, R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE);
  r_assert (!fixture->hs_done);

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_ALERT);
  r_assert (!r_tls_parser_is_dtls (&parser));
  r_assert_cmpint (r_tls_parser_parse_alert (&parser, &alevel, &atype), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (alevel, ==, R_TLS_ALERT_LEVEL_FATAL);
  r_assert_cmpuint (atype, ==, R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE);

  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);
}
RTEST_END;

/* RFC 5746: a non-empty renegotiated_connection in the initial ClientHello
 * (rlib does not renegotiate) must abort with a fatal handshake_failure. */
RTEST_F (rtlsserver, dtls_renegotiation_info_not_empty, RTEST_FAST)
{
  static const ruint8 renego[] = { 0xde, 0xad, 0xbe, 0xef };
  ruint8 ch[256];
  rsize chlen;
  RBuffer * buf;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSAlertLevel alevel;
  RTLSAlertType atype;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  chlen = r_test_tls_build_dtls_client_hello (fixture->prng, ch, sizeof (ch),
      FALSE, FALSE, FALSE, TRUE, renego, sizeof (renego), FALSE);
  r_test_tls_server_feed (fixture->server, ch, chlen);

  r_assert (fixture->got_error);
  r_assert_cmpuint (fixture->last_alert, ==, R_TLS_ALERT_TYPE_HANDSHAKE_FAILURE);
  r_assert (!fixture->hs_done);

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_ALERT);
  r_assert_cmpint (r_tls_parser_parse_alert (&parser, &alevel, &atype), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (alevel, ==, R_TLS_ALERT_LEVEL_FATAL);
  r_assert_cmpuint (atype, ==, R_TLS_ALERT_TYPE_HANDSHAKE_FAILURE);

  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);
}
RTEST_END;

/* RFC 5746 3.6: TLS_EMPTY_RENEGOTIATION_INFO_SCSV signals secure
 * renegotiation like an empty renegotiation_info extension, so the
 * ServerHello must echo a renegotiation_info extension. */
RTEST_F (rtlsserver, dtls_renegotiation_info_scsv, RTEST_FAST)
{
  ruint8 ch[256];
  rsize chlen;
  RBuffer * buf;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHelloMsg msg;
  RTLSHelloExt ext;
  RTLSError e;
  rboolean seen_renego = FALSE;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  chlen = r_test_tls_build_dtls_client_hello (fixture->prng, ch, sizeof (ch),
      FALSE, FALSE, TRUE, FALSE, NULL, 0, FALSE);
  r_test_tls_server_feed (fixture->server, ch, chlen);

  r_assert (!fixture->got_error);

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &msg), ==, R_TLS_ERROR_OK);
  for (e = r_tls_hello_msg_extension_first (&msg, &ext); e == R_TLS_ERROR_OK;
      e = r_tls_hello_msg_extension_next (&msg, &ext)) {
    if (ext.type == R_TLS_EXT_TYPE_RENEGOTIATION_INFO) {
      seen_renego = TRUE;
      r_assert_cmpuint (ext.len, ==, 1);  /* empty renegotiated_connection */
      r_assert_cmpuint (ext.data[0], ==, 0);
    }
  }
  r_assert (seen_renego);

  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);
}
RTEST_END;

static const RTLSVersion r_test_tls12_versions[] = { R_TLS_VERSION_TLS_1_2, R_TLS_VERSION_DTLS_1_2 };

/* A TLS or DTLS 1.2 ClientHello (RSA-AES128-CBC-SHA, null compression, empty
 * renegotiation_info) that additionally lists TLS_FALLBACK_SCSV, marking the
 * offer as a deliberate downgrade (RFC 7507). */
static rsize
r_test_tls_build_client_hello_fallback (RPrng * prng, RTLSVersion version, ruint8 * ch, rsize chcap)
{
  ruint8 body[256];
  ruint8 * p = body;
  ruint8 * extlenp;
  rsize bodylen, hssz;

  r_store_be16 (p, (ruint16) version); p += 2;
  r_prng_fill (prng, p, R_TLS_HELLO_RANDOM_BYTES); p += R_TLS_HELLO_RANDOM_BYTES;
  *p++ = 0;                                  /* session id length */
  if (r_tls_version_is_dtls (version))
    *p++ = 0;                                /* cookie length */
  r_store_be16 (p, 4); p += 2;               /* cipher-suites length (2 entries) */
  r_store_be16 (p, (ruint16) R_TLS_CS_RSA_WITH_AES_128_CBC_SHA); p += 2;
  r_store_be16 (p, (ruint16) R_TLS_CS_FALLBACK_SCSV); p += 2;
  *p++ = 1; *p++ = 0;                        /* compression: null */
  extlenp = p; p += 2;
  r_store_be16 (p, (ruint16) R_TLS_EXT_TYPE_RENEGOTIATION_INFO); p += 2;
  r_store_be16 (p, 1); p += 2; *p++ = 0;
  r_store_be16 (extlenp, (ruint16) (p - (extlenp + 2)));
  bodylen = (rsize) (p - body);

  if (r_tls_version_is_dtls (version))
    r_assert_cmpint (r_dtls_write_handshake (ch, chcap, &hssz, version,
          R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO, (ruint16) bodylen, 0, 0, 0, 0, (ruint32) bodylen), ==, R_TLS_ERROR_OK);
  else
    r_assert_cmpint (r_tls_write_handshake (ch, chcap, &hssz, version,
          R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO, (ruint16) bodylen), ==, R_TLS_ERROR_OK);
  r_memcpy (ch + hssz, body, bodylen);
  return hssz + bodylen;
}

/* RFC 7507: a ClientHello that lists TLS_FALLBACK_SCSV while offering only
 * 1.2 to a server that also speaks 1.3 has been downgraded below the
 * highest common version; the server aborts with a fatal inappropriate_fallback
 * alert. */
RTEST_LOOP_F (rtlsserver, tls_fallback_scsv_rejected, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls12_versions))
{
  ruint8 ch[256];
  rsize chlen;
  RBuffer * buf;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSAlertLevel alevel;
  RTLSAlertType atype;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  chlen = r_test_tls_build_client_hello_fallback (fixture->prng, r_test_tls12_versions[__i], ch, sizeof (ch));
  r_test_tls_server_feed (fixture->server, ch, chlen);

  r_assert (fixture->got_error);
  r_assert_cmpuint (fixture->last_alert, ==, R_TLS_ALERT_TYPE_INAPPROPRIATE_FALLBACK);
  r_assert (!fixture->hs_done);

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_ALERT);
  r_assert_cmpint (r_tls_parser_parse_alert (&parser, &alevel, &atype), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (alevel, ==, R_TLS_ALERT_LEVEL_FATAL);
  r_assert_cmpuint (atype, ==, R_TLS_ALERT_TYPE_INAPPROPRIATE_FALLBACK);
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);
}
RTEST_END;

/* When the server's own maximum is TLS 1.2 the fallback SCSV is not a downgrade
 * signal -- the client offered the server's best version -- so the handshake
 * proceeds to a ServerHello rather than aborting (RFC 7507). */
RTEST_LOOP_F (rtlsserver, tls_fallback_scsv_at_max_version_ok, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls12_versions))
{
  ruint8 ch[256];
  rsize chlen;
  RBuffer * buf;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHelloMsg msg;

  r_assert_cmpint (r_tls_server_set_version_range (fixture->server,
        R_TLS_VERSION_TLS_1_2, R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  chlen = r_test_tls_build_client_hello_fallback (fixture->prng, r_test_tls12_versions[__i], ch, sizeof (ch));
  r_test_tls_server_feed (fixture->server, ch, chlen);

  r_assert (!fixture->got_error);
  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &msg), ==, R_TLS_ERROR_OK);
  r_assert (!r_tls13_random_is_downgrade (msg.random));
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);
}
RTEST_END;

/* RFC 9147 5.3: a server that does DTLS 1.3 says so in the random of a 1.2 ServerHello. */
RTEST_F (rtlsserver, dtls_downgrade_sentinel, RTEST_FAST)
{
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHelloMsg msg;
  RBuffer * buf;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_test_tls_server_incoming_data (pkt_dtls_client_hallo);

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &msg), ==, R_TLS_ERROR_OK);
  r_assert_cmpmem (msg.random + R_TLS_HELLO_RANDOM_BYTES - 8, ==, "DOWNGRD\x01", 8);
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);
}
RTEST_END;

/* A ClientHello whose trailing extension declares a body that isn't present. */
RTEST_F (rtlsserver, dtls_clienthello_truncated_extension, RTEST_FAST)
{
  ruint8 body[128];
  ruint8 * p = body;
  ruint8 * extlenp;
  ruint8 ch[256];
  rsize bodylen, hs, chlen;

  *p++ = 0xfe; *p++ = 0xfd;                  /* client_version DTLS 1.2 */
  r_prng_fill (fixture->prng, p, R_TLS_HELLO_RANDOM_BYTES); p += R_TLS_HELLO_RANDOM_BYTES;
  *p++ = 0;                                  /* session id length */
  *p++ = 0;                                  /* cookie length */
  r_store_be16 (p, 2); p += 2;
  r_store_be16 (p, (ruint16)R_TLS_CS_RSA_WITH_AES_128_CBC_SHA); p += 2;
  *p++ = 1; *p++ = 0;                        /* compression: null */
  extlenp = p; p += 2;
  /* valid empty renegotiation_info */
  r_store_be16 (p, (ruint16)R_TLS_EXT_TYPE_RENEGOTIATION_INFO); p += 2;
  r_store_be16 (p, 1); p += 2; *p++ = 0;
  /* trailing renegotiation_info declaring 10 bytes with none present */
  r_store_be16 (p, (ruint16)R_TLS_EXT_TYPE_RENEGOTIATION_INFO); p += 2;
  r_store_be16 (p, 10); p += 2;
  r_store_be16 (extlenp, (ruint16)(p - (extlenp + 2)));
  bodylen = (rsize)(p - body);

  r_assert_cmpint (r_dtls_write_handshake (ch, sizeof (ch), &hs,
        R_TLS_VERSION_DTLS_1_2, R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO,
        (ruint16)bodylen, 0, 0, 0, 0, (ruint32)bodylen), ==, R_TLS_ERROR_OK);
  r_memcpy (ch + hs, body, bodylen);
  chlen = hs + bodylen;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_test_tls_server_feed (fixture->server, ch, chlen);

  r_assert (fixture->got_error);
  r_assert_cmpuint (fixture->last_alert, ==, R_TLS_ALERT_TYPE_DECODE_ERROR);
}
RTEST_END;

/* After the handshake the server can encrypt and emit application data via
 * r_tls_server_send_appdata; the record decrypts back to the sent bytes. */
RTEST_F (rtlsserver, dtls_send_appdata, RTEST_FAST)
{
  RTLSParser parser = R_TLS_PARSER_INIT;
  RCryptoCipher * cipher = NULL;
  RHmac * hmac = NULL;
  RBuffer * buf, * app;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  ruint8 ch[256];
  rsize chlen;
  static const ruint8 appdata[] = {
    'h', 'e', 'l', 'l', 'o', ' ', 'a', 'p', 'p', 'd', 'a', 't', 'a'
  };

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  chlen = r_test_tls_build_dtls_client_hello (fixture->prng, ch, sizeof (ch),
      FALSE, FALSE, FALSE, TRUE, NULL, 0, FALSE);
  r_test_tls_server_feed (fixture->server, ch, chlen);

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));
  r_test_tls_dtls_client_complete (fixture->server, fixture->prng,
      ch, chlen, info.data, info.size, FALSE, FALSE, &cipher, &hmac, NULL, NULL, NULL, NULL);
  r_buffer_unmap (buf, &info);
  r_buffer_unref (buf);
  r_assert (fixture->hs_done);

  /* Drop the server's ChangeCipherSpec + Finished flight. */
  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_buffer_unref (buf);

  /* Send application data and recover it from the emitted record. */
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer)appdata, sizeof (appdata), sizeof (appdata), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_server_send_appdata (fixture->server, app));
  r_buffer_unref (app);

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_APPLICATION_DATA);
  r_assert_cmpuint (parser.epoch, ==, 1);
  r_assert_cmpint (r_tls_parser_decrypt (&parser, cipher, hmac, FALSE, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.fragment.size, ==, sizeof (appdata));
  r_assert_cmpint (r_memcmp (parser.fragment.data, appdata, sizeof (appdata)), ==, 0);

  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);

  r_hmac_free (hmac);
  r_crypto_cipher_unref (cipher);
}
RTEST_END;

/* r_tls_server_close cleanly shuts an established session down: it emits an
 * (encrypted) warning close_notify, refuses further application data, and does
 * not fire the closed callback (that signals a peer-initiated close). */
RTEST_F (rtlsserver, dtls_server_close_emits_close_notify, RTEST_FAST)
{
  RTLSParser parser = R_TLS_PARSER_INIT;
  RCryptoCipher * cipher = NULL;
  RHmac * hmac = NULL;
  RBuffer * buf, * app;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  ruint8 ch[256];
  rsize chlen;
  RTLSAlertLevel level = 0;
  RTLSAlertType type = 0;
  static const ruint8 payload[] = { 'x' };

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  chlen = r_test_tls_build_dtls_client_hello (fixture->prng, ch, sizeof (ch),
      FALSE, FALSE, FALSE, TRUE, NULL, 0, FALSE);
  r_test_tls_server_feed (fixture->server, ch, chlen);

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));
  r_test_tls_dtls_client_complete (fixture->server, fixture->prng,
      ch, chlen, info.data, info.size, FALSE, FALSE, &cipher, &hmac, NULL, NULL, NULL, NULL);
  r_buffer_unmap (buf, &info);
  r_buffer_unref (buf);
  r_assert (fixture->hs_done);

  /* Drop the server's ChangeCipherSpec + Finished flight. */
  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_buffer_unref (buf);

  /* Cleanly close; a second call is a no-op. */
  r_assert (r_tls_server_close (fixture->server));
  r_assert (!r_tls_server_close (fixture->server));

  /* The emitted record is an encrypted warning close_notify at epoch 1. */
  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_ALERT);
  r_assert_cmpuint (parser.epoch, ==, 1);
  r_assert_cmpint (r_tls_parser_decrypt (&parser, cipher, hmac, FALSE, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_alert (&parser, &level, &type), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (level, ==, R_TLS_ALERT_LEVEL_WARNING);
  r_assert_cmpuint (type, ==, R_TLS_ALERT_TYPE_CLOSE_NOTIFY);
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);

  /* Closed: no further application data, and we initiated so closed never fired. */
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer)payload, sizeof (payload), sizeof (payload), 0, NULL, NULL)), !=, NULL);
  r_assert (!r_tls_server_send_appdata (fixture->server, app));
  r_buffer_unref (app);
  r_assert (!fixture->closed);
  r_assert (!fixture->got_error);

  r_hmac_free (hmac);
  r_crypto_cipher_unref (cipher);
}
RTEST_END;

/* A post-handshake ClientHello is a renegotiation attempt: the server declines
 * with a warning no_renegotiation (RFC 5246 7.2.1) and keeps the session up. */
RTEST_F (rtlsserver, dtls_no_renegotiation_warning, RTEST_FAST)
{
  RTLSParser parser = R_TLS_PARSER_INIT;
  RCryptoCipher * scipher = NULL, * ccipher = NULL;
  RHmac * shmac = NULL, * chmac = NULL;
  RBuffer * buf, * plain, * enc;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  ruint8 ch[256], reneg[64], iv[16];
  rsize chlen, hslen;
  RTLSAlertLevel level = 0;
  RTLSAlertType type = 0;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  chlen = r_test_tls_build_dtls_client_hello (fixture->prng, ch, sizeof (ch),
      FALSE, FALSE, FALSE, TRUE, NULL, 0, FALSE);
  r_test_tls_server_feed (fixture->server, ch, chlen);

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));
  r_test_tls_dtls_client_complete (fixture->server, fixture->prng,
      ch, chlen, info.data, info.size, FALSE, FALSE, &scipher, &shmac, NULL, NULL,
      &ccipher, &chmac);
  r_buffer_unmap (buf, &info);
  r_buffer_unref (buf);
  r_assert (fixture->hs_done);

  /* Drop the server's ChangeCipherSpec + Finished flight. */
  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_buffer_unref (buf);

  /* Encrypt a minimal renegotiation ClientHello (epoch 1) and feed it. The
   * appdata handler only peeks the handshake type, so an empty body suffices. */
  r_assert_cmpint (r_dtls_write_handshake (reneg, sizeof (reneg), &hslen,
        R_TLS_VERSION_DTLS_1_2, R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO, 0,
        1, 1, 3, 0, 0), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((plain = r_buffer_new_wrapped (R_MEM_FLAG_NONE, reneg, hslen,
          hslen, 0, NULL, NULL)), !=, NULL);
  r_prng_fill (fixture->prng, iv, sizeof (iv));
  r_assert_cmpptr ((enc = r_dtls_encrypt_buffer (plain, ccipher, iv, chmac, FALSE)), !=, NULL);
  r_buffer_unref (plain);
  r_assert (r_tls_server_incoming_data (fixture->server, enc));
  r_buffer_unref (enc);

  /* The reply is an encrypted warning no_renegotiation and the session lives on. */
  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_ALERT);
  r_assert_cmpint (r_tls_parser_decrypt (&parser, scipher, shmac, FALSE, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_alert (&parser, &level, &type), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (level, ==, R_TLS_ALERT_LEVEL_WARNING);
  r_assert_cmpuint (type, ==, R_TLS_ALERT_TYPE_NO_RENEGOTIATION);
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);

  r_assert (fixture->hs_done);
  r_assert (!fixture->got_error);

  r_hmac_free (shmac); r_crypto_cipher_unref (scipher);
  r_hmac_free (chmac); r_crypto_cipher_unref (ccipher);
}
RTEST_END;

/* A ClientHello whose compression list omits null compression is well-formed
 * but illegal (RFC 5246 7.4.1.4): the server aborts with illegal_parameter. */
RTEST_F (rtlsserver, dtls_clienthello_no_null_compression, RTEST_FAST)
{
  RTLSParser parser = R_TLS_PARSER_INIT;
  RBuffer * buf;
  RTLSAlertLevel level = 0;
  RTLSAlertType type = 0;
  ruint8 body[128], ch[256];
  ruint8 * p = body;
  ruint8 * extlenp;
  rsize bodylen, hs;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  /* DTLS 1.2 ClientHello, compression = [deflate] only (no null). */
  *p++ = 0xfe; *p++ = 0xfd;
  r_prng_fill (fixture->prng, p, R_TLS_HELLO_RANDOM_BYTES); p += R_TLS_HELLO_RANDOM_BYTES;
  *p++ = 0;                                  /* session id length */
  *p++ = 0;                                  /* cookie length (DTLS) */
  r_store_be16 (p, (ruint16) sizeof (ruint16)); p += 2;
  r_store_be16 (p, (ruint16) R_TLS_CS_RSA_WITH_AES_128_CBC_SHA); p += 2;
  *p++ = 1; *p++ = 1;                        /* compression: deflate only, no null */
  extlenp = p; p += 2;
  r_store_be16 (p, (ruint16) R_TLS_EXT_TYPE_RENEGOTIATION_INFO); p += 2;
  r_store_be16 (p, 1); p += 2; *p++ = 0;
  r_store_be16 (extlenp, (ruint16) (p - (extlenp + 2)));
  bodylen = (rsize) (p - body);

  r_assert_cmpint (r_dtls_write_handshake (ch, sizeof (ch), &hs,
        R_TLS_VERSION_DTLS_1_2, R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO,
        (ruint16) bodylen, 0, 0, 0, 0, (ruint32) bodylen), ==, R_TLS_ERROR_OK);
  r_memcpy (ch + hs, body, bodylen);
  r_test_tls_server_feed (fixture->server, ch, hs + bodylen);

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_ALERT);
  r_assert_cmpint (r_tls_parser_parse_alert (&parser, &level, &type), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (level, ==, R_TLS_ALERT_LEVEL_FATAL);
  r_assert_cmpuint (type, ==, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER);
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);

  r_assert (!fixture->hs_done);
  r_assert (fixture->got_error);
  r_assert_cmpuint (fixture->last_alert, ==, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER);
}
RTEST_END;

/* The server selects the first of its own configured ALPN protocols that the
 * client also offered (server preference), not the client's first choice, and
 * echoes it in the ServerHello. */
RTEST_F (rtlsserver, dtls_alpn_selects_server_preference, RTEST_FAST)
{
  static const rchar * srv[] = { "h2", "http/1.1" };
  static const rchar * cli[] = { "http/1.1", "h2" };
  ruint8 ch[256];
  rsize chlen, sel = 0;
  const rchar * p;

  r_assert_cmpint (r_tls_server_set_alpn_protocols (fixture->server, srv,
        R_N_ELEMENTS (srv)), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  chlen = r_test_tls_build_dtls_client_hello_alpn (fixture->prng, ch, sizeof (ch),
      cli, R_N_ELEMENTS (cli));
  r_test_tls_server_feed (fixture->server, ch, chlen);

  r_assert (!fixture->got_error);
  r_assert_cmpptr ((p = r_tls_server_get_alpn_selected (fixture->server, &sel)), !=, NULL);
  r_assert_cmpuint (sel, ==, 2);
  r_assert_cmpint (r_memcmp (p, "h2", 2), ==, 0);
  r_test_tls_assert_alpn_ext (&fixture->qout, "h2", 2);
}
RTEST_END;

/* The client offers ALPN but shares no protocol with the configured server:
 * the handshake aborts with a fatal no_application_protocol alert. */
RTEST_F (rtlsserver, dtls_alpn_no_overlap_fatal, RTEST_FAST)
{
  static const rchar * srv[] = { "h2" };
  static const rchar * cli[] = { "http/1.1" };
  RTLSParser parser = R_TLS_PARSER_INIT;
  RBuffer * buf;
  RTLSAlertLevel level = 0;
  RTLSAlertType type = 0;
  ruint8 ch[256];
  rsize chlen;

  r_assert_cmpint (r_tls_server_set_alpn_protocols (fixture->server, srv,
        R_N_ELEMENTS (srv)), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  chlen = r_test_tls_build_dtls_client_hello_alpn (fixture->prng, ch, sizeof (ch),
      cli, R_N_ELEMENTS (cli));
  r_test_tls_server_feed (fixture->server, ch, chlen);

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_ALERT);
  r_assert_cmpint (r_tls_parser_parse_alert (&parser, &level, &type), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (level, ==, R_TLS_ALERT_LEVEL_FATAL);
  r_assert_cmpuint (type, ==, R_TLS_ALERT_TYPE_NO_APPLICATION_PROTOCOL);
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);

  r_assert (!fixture->hs_done);
  r_assert (fixture->got_error);
  r_assert_cmpuint (fixture->last_alert, ==, R_TLS_ALERT_TYPE_NO_APPLICATION_PROTOCOL);
}
RTEST_END;

/* With no ALPN configured the server ignores the client's offer: no extension
 * is echoed and the handshake proceeds. */
RTEST_F (rtlsserver, dtls_alpn_not_configured_ignored, RTEST_FAST)
{
  static const rchar * cli[] = { "h2" };
  ruint8 ch[256];
  rsize chlen, sel = 1;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  chlen = r_test_tls_build_dtls_client_hello_alpn (fixture->prng, ch, sizeof (ch),
      cli, R_N_ELEMENTS (cli));
  r_test_tls_server_feed (fixture->server, ch, chlen);

  r_assert (!fixture->got_error);
  r_assert_cmpptr (r_tls_server_get_alpn_selected (fixture->server, &sel), ==, NULL);
  r_assert_cmpuint (sel, ==, 0);
  r_test_tls_assert_alpn_ext (&fixture->qout, NULL, 0);
}
RTEST_END;

/* A negotiated max_fragment_length is echoed verbatim in the ServerHello. */
RTEST_F (rtlsserver, dtls_max_fragment_echoed, RTEST_FAST)
{
  RTLSParser parser = R_TLS_PARSER_INIT;
  RBuffer * buf;
  RTLSHelloMsg msg;
  RTLSHelloExt ext;
  RTLSError e;
  rboolean seen = FALSE;
  ruint8 ch[256];
  rsize chlen;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  chlen = r_test_tls_build_dtls_client_hello_mfl (fixture->prng, ch, sizeof (ch), 2);
  r_test_tls_server_feed (fixture->server, ch, chlen);

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &msg), ==, R_TLS_ERROR_OK);
  for (e = r_tls_hello_msg_extension_first (&msg, &ext); e == R_TLS_ERROR_OK;
      e = r_tls_hello_msg_extension_next (&msg, &ext)) {
    if (ext.type == R_TLS_EXT_TYPE_MAX_FRAGMENT_LENGTH) {
      seen = TRUE;
      r_assert_cmpuint (ext.len, ==, 1);
      r_assert_cmpuint (ext.data[0], ==, 2);
    }
  }
  r_assert (seen);
  r_assert (!fixture->got_error);
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);
}
RTEST_END;

/* An out-of-range max_fragment_length value aborts with illegal_parameter. */
RTEST_F (rtlsserver, dtls_max_fragment_invalid_value, RTEST_FAST)
{
  RTLSParser parser = R_TLS_PARSER_INIT;
  RBuffer * buf;
  RTLSAlertLevel level = 0;
  RTLSAlertType type = 0;
  ruint8 ch[256];
  rsize chlen;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  chlen = r_test_tls_build_dtls_client_hello_mfl (fixture->prng, ch, sizeof (ch), 5);
  r_test_tls_server_feed (fixture->server, ch, chlen);

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_ALERT);
  r_assert_cmpint (r_tls_parser_parse_alert (&parser, &level, &type), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (level, ==, R_TLS_ALERT_LEVEL_FATAL);
  r_assert_cmpuint (type, ==, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER);
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);

  r_assert (!fixture->hs_done);
  r_assert (fixture->got_error);
}
RTEST_END;

/* With a 512-byte cap negotiated, the 757-byte server Certificate must be
 * fragmented: no emitted record exceeds the cap, and the Certificate message is
 * split into contiguous fragments (same msgseq) that reassemble to its full
 * length. */
RTEST_F (rtlsserver, dtls_max_fragment_fragments_handshake, RTEST_FAST)
{
  RTLSParser parser = R_TLS_PARSER_INIT;
  RBuffer * buf;
  ruint8 ch[256];
  rsize chlen;
  RTLSError e;
  ruint32 cert_msglen = 0, cert_next_off = 0;
  ruint cert_frags = 0;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  chlen = r_test_tls_build_dtls_client_hello_mfl (fixture->prng, ch, sizeof (ch), 1);
  r_test_tls_server_feed (fixture->server, ch, chlen);

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  for (e = r_tls_parser_init_buffer (&parser, buf); e == R_TLS_ERROR_OK;
      e = r_tls_parser_init_next (&parser, NULL)) {
    r_assert_cmpuint (parser.fragment.size, <=, 512);
    if (parser.content == R_TLS_CONTENT_TYPE_HANDSHAKE) {
      RTLSHandshakeType t;
      ruint32 mlen = 0, foff = 0, flen = 0;
      ruint16 mseq = 0;

      if (r_tls_parser_parse_handshake_full (&parser, &t, &mlen, &mseq, &foff, &flen)
            == R_TLS_ERROR_OK && t == R_TLS_HANDSHAKE_TYPE_CERTIFICATE) {
        if (cert_frags == 0)
          cert_msglen = mlen;
        r_assert_cmpuint (mlen, ==, cert_msglen);     /* same total length */
        r_assert_cmpuint (foff, ==, cert_next_off);   /* contiguous */
        cert_next_off += flen;
        cert_frags++;
      }
    }
  }
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);

  r_assert_cmpuint (cert_frags, >, 1);                /* it was split */
  r_assert_cmpuint (cert_next_off, ==, cert_msglen);  /* and reassembles */
  r_assert (!fixture->got_error);
}
RTEST_END;

/* Application data larger than the negotiated cap is split into multiple <=cap
 * records that reassemble to the original payload. */
RTEST_F (rtlsserver, dtls_max_fragment_fragments_appdata, RTEST_FAST)
{
  RTLSParser parser = R_TLS_PARSER_INIT;
  RCryptoCipher * cipher = NULL;
  RHmac * hmac = NULL;
  RBuffer * buf, * app;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  ruint8 ch[256], payload[5000], got[5200];
  rsize chlen, gotlen = 0, i;
  ruint nrec = 0;
  RTLSError e;

  for (i = 0; i < sizeof (payload); i++)
    payload[i] = (ruint8) (i & 0xff);

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  /* Cap 4096: the handshake flight fits (no handshake fragmentation), so the
   * in-test client completes normally; the 5000-byte appdata then splits. */
  chlen = r_test_tls_build_dtls_client_hello_mfl (fixture->prng, ch, sizeof (ch), 4);
  r_test_tls_server_feed (fixture->server, ch, chlen);

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));
  r_test_tls_dtls_client_complete (fixture->server, fixture->prng,
      ch, chlen, info.data, info.size, FALSE, FALSE, &cipher, &hmac, NULL, NULL, NULL, NULL);
  r_buffer_unmap (buf, &info);
  r_buffer_unref (buf);
  r_assert (fixture->hs_done);

  /* Drop the server's ChangeCipherSpec + Finished flight. */
  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_buffer_unref (buf);

  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          payload, sizeof (payload), sizeof (payload), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_server_send_appdata (fixture->server, app));
  r_buffer_unref (app);

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  for (e = r_tls_parser_init_buffer (&parser, buf); e == R_TLS_ERROR_OK;
      e = r_tls_parser_init_next (&parser, NULL)) {
    r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_APPLICATION_DATA);
    r_assert_cmpint (r_tls_parser_decrypt (&parser, cipher, hmac, FALSE, NULL), ==, R_TLS_ERROR_OK);
    r_assert_cmpuint (parser.fragment.size, <=, 4096);
    r_assert_cmpuint (gotlen + parser.fragment.size, <=, sizeof (got));
    r_memcpy (got + gotlen, parser.fragment.data, parser.fragment.size);
    gotlen += parser.fragment.size;
    nrec++;
  }
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);

  r_assert_cmpuint (nrec, >, 1);
  r_assert_cmpuint (gotlen, ==, sizeof (payload));
  r_assert_cmpint (r_memcmp (got, payload, sizeof (payload)), ==, 0);

  r_hmac_free (hmac);
  r_crypto_cipher_unref (cipher);
}
RTEST_END;

/* An incoming record whose plaintext exceeds the negotiated cap is rejected
 * with a fatal record_overflow. */
RTEST_F (rtlsserver, dtls_max_fragment_incoming_overflow, RTEST_FAST)
{
  static const ruint sizes[] = { 4096, 4097 };
  RCryptoCipher * srv_cipher, * cli_cipher;
  RHmac * srv_hmac, * cli_hmac;
  RBuffer * buf, * enc;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  ruint8 ch[256], rec[R_DTLS_RECORD_HDR_SIZE + 4097], iv[16], data[4097] = { 0 };
  rsize chlen, reclen;
  ruint i;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  chlen = r_test_tls_build_dtls_client_hello_mfl (fixture->prng, ch, sizeof (ch), 4);
  r_test_tls_server_feed (fixture->server, ch, chlen);

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));
  r_test_tls_dtls_client_complete (fixture->server, fixture->prng,
      ch, chlen, info.data, info.size, FALSE, FALSE, &srv_cipher, &srv_hmac, NULL, NULL,
      &cli_cipher, &cli_hmac);
  r_buffer_unmap (buf, &info);
  r_buffer_unref (buf);
  r_assert (fixture->hs_done);

  for (i = 0; i < R_N_ELEMENTS (sizes); i++) {
    r_assert (!fixture->got_error);
    r_assert_cmpint (r_dtls_write_application_data (rec, sizeof (rec), &reclen,
          R_TLS_VERSION_DTLS_1_2, 1, 1 + i, data, sizes[i]), ==, R_TLS_ERROR_OK);
    r_assert_cmpptr ((buf = r_buffer_new_dup (rec, reclen)), !=, NULL);
    r_prng_fill (fixture->prng, iv, sizeof (iv));
    r_assert_cmpptr ((enc = r_dtls_encrypt_buffer (buf, cli_cipher, iv, cli_hmac, FALSE)), !=, NULL);
    r_buffer_unref (buf);
    r_tls_server_incoming_data (fixture->server, enc);
    r_buffer_unref (enc);
  }
  r_assert (fixture->got_error);
  r_assert_cmpuint (fixture->last_alert, ==, R_TLS_ALERT_TYPE_RECORD_OVERFLOW);

  r_hmac_free (srv_hmac);
  r_crypto_cipher_unref (srv_cipher);
  r_hmac_free (cli_hmac);
  r_crypto_cipher_unref (cli_cipher);
}
RTEST_END;

/* In the handshake it can come from anyone, and doesn't end that. */
RTEST_F (rtlsserver, dtls_max_fragment_large_in_the_clear, RTEST_FAST)
{
  ruint8 ch[256], big[R_DTLS_RECORD_HDR_SIZE + 4097] = { R_TLS_CONTENT_TYPE_HEARTBEAT, 0xfe, 0xfd };
  RCryptoCipher * cipher;
  RHmac * hmac;
  RBuffer * buf;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  rsize chlen;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  chlen = r_test_tls_build_dtls_client_hello_mfl (fixture->prng, ch, sizeof (ch), 4);
  r_test_tls_server_feed (fixture->server, ch, chlen);

  big[10] = 1;                               /* sequence number */
  r_store_be16 (&big[11], 4097);             /* fragment length */
  r_assert_cmpptr ((buf = r_buffer_new_dup (big, sizeof (big))), !=, NULL);
  r_tls_server_incoming_data (fixture->server, buf);
  r_buffer_unref (buf);
  r_assert (!fixture->got_error);

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));
  r_test_tls_dtls_client_complete (fixture->server, fixture->prng,
      ch, chlen, info.data, info.size, FALSE, FALSE, &cipher, &hmac, NULL, NULL, NULL, NULL);
  r_buffer_unmap (buf, &info);
  r_buffer_unref (buf);
  r_assert (fixture->hs_done);

  r_hmac_free (hmac);
  r_crypto_cipher_unref (cipher);
}
RTEST_END;

/* The ClientHello can be larger than what it asks for. When the server's flight is lost it
 * comes again as it was, and is answered. */
RTEST_F (rtlsserver, dtls_max_fragment_large_client_hello, RTEST_FAST)
{
  ruint8 exts[5 + 4 + 600] = { 0x00, 0x01, 0x00, 0x01, 0x01, 0x00, 0x15, 0x02, 0x58 };   /* and padding */
  ruint8 ch[1024];
  rsize chlen, flight;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  chlen = r_test_tls_build_dtls_client_hello_exts (fixture->prng, ch, sizeof (ch), exts, sizeof (exts));
  r_test_tls_server_feed (fixture->server, ch, chlen);
  r_assert_cmpuint ((flight = r_queue_size (&fixture->qout)), >, 0);
  r_queue_clear (&fixture->qout, r_buffer_unref);

  ch[10] = 1;                                /* sequence number */
  r_test_tls_server_feed (fixture->server, ch, chlen);
  r_assert (!fixture->got_error);
  r_assert_cmpuint (r_queue_size (&fixture->qout), ==, flight);
}
RTEST_END;

static const struct {
  ruint8 exts[11];
  rboolean ok;
} r_test_tls_both_limits[] = {
  { { 0x00, 0x01, 0x00, 0x01, 0x01, 0x00, 0x1c, 0x00, 0x02, 0x40, 0x00 }, TRUE },
  { { 0x00, 0x1c, 0x00, 0x02, 0x40, 0x00, 0x00, 0x01, 0x00, 0x01, 0x01 }, TRUE },
  { { 0x00, 0x01, 0x00, 0x01, 0x05, 0x00, 0x1c, 0x00, 0x02, 0x00, 0x40 }, TRUE },
  { { 0x00, 0x01, 0x00, 0x01, 0x01, 0x00, 0x1c, 0x00, 0x02, 0x00, 0x3f }, FALSE },
};

/* A server with a record_size_limit ignores max_fragment_length from a client that offers
 * both, whatever its value is (RFC 8449, section 5). */
RTEST_LOOP_F (rtlsserver, dtls_record_size_limit_ignores_max_fragment, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_both_limits))
{
  ruint8 ch[256];
  rsize chlen;

  r_assert_cmpint (r_tls_server_set_record_size_limit (fixture->server, 64), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  chlen = r_test_tls_build_dtls_client_hello_exts (fixture->prng, ch, sizeof (ch),
      r_test_tls_both_limits[__i].exts, sizeof (r_test_tls_both_limits[__i].exts));
  r_test_tls_server_feed (fixture->server, ch, chlen);

  r_assert_cmpint (fixture->got_error, ==, !r_test_tls_both_limits[__i].ok);
  if (!r_test_tls_both_limits[__i].ok)
    r_assert_cmpuint (fixture->last_alert, ==, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER);
}
RTEST_END;

/* The ServerHello has no max_fragment_length then. The client is held to the limit, which is
 * for the data alone in 1.2. */
RTEST_F (rtlsserver, dtls_record_size_limit_incoming_overflow, RTEST_FAST)
{
  static const ruint8 exts[] = { 0x00, 0x01, 0x00, 0x01, 0x01, 0x00, 0x1c, 0x00, 0x02, 0x40, 0x00 };
  static const ruint sizes[] = { 64, 65 };
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHelloMsg hello;
  RTLSHelloExt ext;
  RCryptoCipher * srv_cipher, * cli_cipher;
  RHmac * srv_hmac, * cli_hmac;
  RBuffer * buf, * enc;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  ruint8 ch[256], rec[R_DTLS_RECORD_HDR_SIZE + 65], iv[16], data[65] = { 0 };
  rsize chlen, reclen;
  ruint16 limit = 0;
  RTLSError e;
  ruint i;

  r_assert_cmpint (r_tls_server_set_record_size_limit (fixture->server, 64), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  chlen = r_test_tls_build_dtls_client_hello_exts (fixture->prng, ch, sizeof (ch), exts, sizeof (exts));
  r_test_tls_server_feed (fixture->server, ch, chlen);

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &hello), ==, R_TLS_ERROR_OK);
  for (e = r_tls_hello_msg_extension_first (&hello, &ext); e == R_TLS_ERROR_OK;
      e = r_tls_hello_msg_extension_next (&hello, &ext)) {
    r_assert_cmpuint (ext.type, !=, R_TLS_EXT_TYPE_MAX_FRAGMENT_LENGTH);
    if (ext.type == R_TLS_EXT_TYPE_RECORD_SIZE_LIMIT && ext.len == sizeof (ruint16))
      limit = r_load_be16 (ext.data);
  }
  r_assert_cmpuint (limit, ==, 64);
  r_tls_parser_clear (&parser);

  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));
  r_test_tls_dtls_client_complete (fixture->server, fixture->prng,
      ch, chlen, info.data, info.size, FALSE, FALSE, &srv_cipher, &srv_hmac, NULL, NULL,
      &cli_cipher, &cli_hmac);
  r_buffer_unmap (buf, &info);
  r_buffer_unref (buf);
  r_assert (fixture->hs_done);

  for (i = 0; i < R_N_ELEMENTS (sizes); i++) {
    r_assert (!fixture->got_error);
    r_assert_cmpint (r_dtls_write_application_data (rec, sizeof (rec), &reclen,
          R_TLS_VERSION_DTLS_1_2, 1, 1 + i, data, sizes[i]), ==, R_TLS_ERROR_OK);
    r_assert_cmpptr ((buf = r_buffer_new_dup (rec, reclen)), !=, NULL);
    r_prng_fill (fixture->prng, iv, sizeof (iv));
    r_assert_cmpptr ((enc = r_dtls_encrypt_buffer (buf, cli_cipher, iv, cli_hmac, FALSE)), !=, NULL);
    r_buffer_unref (buf);
    r_tls_server_incoming_data (fixture->server, enc);
    r_buffer_unref (enc);
  }
  r_assert (fixture->got_error);
  r_assert_cmpuint (fixture->last_alert, ==, R_TLS_ALERT_TYPE_RECORD_OVERFLOW);

  r_hmac_free (srv_hmac);
  r_crypto_cipher_unref (srv_cipher);
  r_hmac_free (cli_hmac);
  r_crypto_cipher_unref (cli_cipher);
}
RTEST_END;

/* Over a (non-DTLS) TLS connection the record sequence number is implicit and
 * must advance per record: the client Finished is read seqno 0, the first
 * application_data record is seqno 1. A regression where the server MAC'd
 * every TLS record with seqno 0 completed the handshake (Finished is 0) but
 * dropped the first appdata record. Drive a full TLS RSA handshake with an
 * in-test client, then send one appdata record and assert it is delivered. */
RTEST_F (rtlsserver, tls_appdata_second_record_seqno, RTEST_FAST)
{
  RCryptoKey * pk;
  RMsgDigest * md;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHelloMsg hello;
  RBuffer * buf, * plain, * enc;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RCryptoCipher * ccipher;
  RHmac * chmac;
  ruint8 chbody[128], ch[256];
  ruint8 crand[R_TLS_HELLO_RANDOM_BYTES], srand[R_TLS_HELLO_RANDOM_BYTES];
  ruint8 pms[48], ms[48], kb[128], vd[12], iv[16], sh[64];
  ruint8 encpms[512], cke[512], fin[64], ccs[16];
  rsize chlen, chbodylen, hs, enclen = sizeof (encpms), ckelen, finhs, ccslen, shlen;
  ruint8 * p = chbody;
  ruint8 * extlenp;
  static const ruint8 appdata[] = { 'p', 'i', 'n', 'g' };

  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);
  r_assert_cmpptr ((md = r_msg_digest_new_sha256 ()), !=, NULL);

  /* TLS 1.2 ClientHello (RSA-AES128-CBC-SHA, null compression, empty
   * renegotiation_info; no extended_master_secret -> legacy key derivation). */
  *p++ = 0x03; *p++ = 0x03;
  r_prng_fill (fixture->prng, p, R_TLS_HELLO_RANDOM_BYTES);
  r_memcpy (crand, p, R_TLS_HELLO_RANDOM_BYTES); p += R_TLS_HELLO_RANDOM_BYTES;
  *p++ = 0;                                  /* session id length */
  r_store_be16 (p, 2); p += 2;
  r_store_be16 (p, (ruint16)R_TLS_CS_RSA_WITH_AES_128_CBC_SHA); p += 2;
  *p++ = 1; *p++ = 0;                        /* compression: null */
  extlenp = p; p += 2;
  r_store_be16 (p, (ruint16)R_TLS_EXT_TYPE_RENEGOTIATION_INFO); p += 2;
  r_store_be16 (p, 1); p += 2; *p++ = 0;
  r_store_be16 (extlenp, (ruint16)(p - (extlenp + 2)));
  chbodylen = (rsize)(p - chbody);

  r_assert_cmpint (r_tls_write_handshake (ch, sizeof (ch), &hs, R_TLS_VERSION_TLS_1_2,
        R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO, (ruint16)chbodylen), ==, R_TLS_ERROR_OK);
  r_memcpy (ch + hs, chbody, chbodylen);
  chlen = hs + chbodylen;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_test_tls_server_feed (fixture->server, ch, chlen);
  r_test_tls_hash_record (md, ch, chlen);

  /* server flight: ServerHello (capture server random) + Certificate + HelloDone */
  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_msg_digest_update (md, parser.fragment.data, parser.fragment.size);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &hello), ==, R_TLS_ERROR_OK);
  r_memcpy (srand, hello.random, sizeof (srand));
  while (r_tls_parser_init_next (&parser, NULL) == R_TLS_ERROR_OK)
    r_msg_digest_update (md, parser.fragment.data, parser.fragment.size);
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);

  /* ClientKeyExchange */
  pms[0] = 0x03; pms[1] = 0x03;
  r_prng_fill (fixture->prng, pms + 2, sizeof (pms) - 2);
  r_assert_cmpint (r_crypto_key_encrypt (pk, fixture->prng, pms, sizeof (pms), encpms, &enclen),
      ==, R_CRYPTO_OK);
  r_assert_cmpint (r_tls_write_handshake (cke, sizeof (cke), &hs, R_TLS_VERSION_TLS_1_2,
        R_TLS_HANDSHAKE_TYPE_CLIENT_KEY_EXCHANGE, (ruint16)(2 + enclen)), ==, R_TLS_ERROR_OK);
  r_store_be16 (cke + hs, (ruint16)enclen);
  r_memcpy (cke + hs + 2, encpms, enclen);
  ckelen = hs + 2 + enclen;
  r_test_tls_hash_record (md, cke, ckelen);

  /* legacy master secret + key block (client MAC | server MAC | client key | ...) */
  shlen = r_msg_digest_size (md);
  r_assert (r_msg_digest_get_data (md, sh, shlen, NULL));
  r_assert_cmpint (r_tls_1_2_prf_sha256 (ms, sizeof (ms), pms, sizeof (pms),
        R_STR_WITH_SIZE_ARGS ("master secret"),
        crand, sizeof (crand), srand, sizeof (srand), NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_1_2_prf_sha256 (kb, sizeof (kb), ms, sizeof (ms),
        R_STR_WITH_SIZE_ARGS ("key expansion"),
        srand, sizeof (srand), crand, sizeof (crand), NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_1_2_prf_sha256 (vd, sizeof (vd), ms, sizeof (ms),
        R_STR_WITH_SIZE_ARGS ("client finished"), sh, shlen, NULL), ==, R_TLS_ERROR_OK);

  r_assert_cmpptr ((ccipher = r_cipher_aes_128_cbc_new (kb + 40)), !=, NULL);
  r_assert_cmpptr ((chmac = r_hmac_new (R_MSG_DIGEST_TYPE_SHA1, kb, 20)), !=, NULL);

  /* encrypted Finished (client write seqno 0) */
  r_assert_cmpint (r_tls_write_handshake (fin, sizeof (fin), &finhs, R_TLS_VERSION_TLS_1_2,
        R_TLS_HANDSHAKE_TYPE_FINISHED, sizeof (vd)), ==, R_TLS_ERROR_OK);
  r_memcpy (fin + finhs, vd, sizeof (vd));
  r_assert_cmpptr ((plain = r_buffer_new_wrapped (R_MEM_FLAG_NONE, fin,
          finhs + sizeof (vd), finhs + sizeof (vd), 0, NULL, NULL)), !=, NULL);
  r_prng_fill (fixture->prng, iv, sizeof (iv));
  r_assert_cmpptr ((enc = r_tls_encrypt_buffer (plain, 0, ccipher, iv, chmac, FALSE)), !=, NULL);
  r_buffer_unref (plain);

  /* ChangeCipherSpec + Finished */
  r_assert_cmpint (r_tls_write_change_cipher (ccs, sizeof (ccs), &ccslen,
        R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);
  r_test_tls_server_feed (fixture->server, cke, ckelen);
  r_test_tls_server_feed (fixture->server, ccs, ccslen);
  r_assert (r_buffer_map (enc, &info, R_MEM_MAP_READ));
  r_test_tls_server_feed (fixture->server, info.data, info.size);
  r_buffer_unmap (enc, &info);
  r_buffer_unref (enc);

  r_assert (fixture->hs_done);

  /* application_data record at client write seqno 1 — the regression dropped it */
  {
    ruint8 app[64];
    rsize applen;
    r_assert_cmpint (r_tls_write_application_data (app, sizeof (app), &applen,
          R_TLS_VERSION_TLS_1_2, appdata, sizeof (appdata)), ==, R_TLS_ERROR_OK);
    r_assert_cmpptr ((plain = r_buffer_new_wrapped (R_MEM_FLAG_NONE, app, applen, applen,
            0, NULL, NULL)), !=, NULL);
    r_prng_fill (fixture->prng, iv, sizeof (iv));
    r_assert_cmpptr ((enc = r_tls_encrypt_buffer (plain, 1, ccipher, iv, chmac, FALSE)), !=, NULL);
    r_buffer_unref (plain);
    r_assert (r_buffer_map (enc, &info, R_MEM_MAP_READ));
    r_test_tls_server_feed (fixture->server, info.data, info.size);
    r_buffer_unmap (enc, &info);
    r_buffer_unref (enc);
  }

  /* the appdata callback must have received the decrypted bytes */
  r_assert_cmpptr ((buf = r_queue_pop (&fixture->qapp)), !=, NULL);
  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));
  r_assert_cmpuint (info.size, ==, sizeof (appdata));
  r_assert_cmpint (r_memcmp (info.data, appdata, sizeof (appdata)), ==, 0);
  r_buffer_unmap (buf, &info);
  r_buffer_unref (buf);

  r_hmac_free (chmac);
  r_crypto_cipher_unref (ccipher);
  r_memclear_secure (pms, sizeof (pms));
  r_memclear_secure (ms, sizeof (ms));
  r_memclear_secure (kb, sizeof (kb));
  r_msg_digest_free (md);
  r_crypto_key_unref (pk);
}
RTEST_END;

/* A non-DTLS TLS handshake that offers the session_ticket extension must draw a
 * NewSessionTicket ahead of the server ChangeCipherSpec, and the server
 * Finished must verify over a transcript that includes it. Covers the TLS
 * (non-DTLS) ticket-emission path and its transcript fold. */
RTEST_F (rtlsserver, tls_session_ticket_issued, RTEST_FAST)
{
  RCryptoKey * pk;
  RMsgDigest * md;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHelloMsg hello;
  RBuffer * buf, * plain, * enc;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RCryptoCipher * ccipher, * scipher;
  RHmac * chmac, * shmac;
  RTLSHandshakeType hs;
  ruint32 l;
  ruint16 msgseq;
  ruint8 chbody[128], ch[256];
  ruint8 crand[R_TLS_HELLO_RANDOM_BYTES], srand[R_TLS_HELLO_RANDOM_BYTES];
  ruint8 pms[48], ms[48], kb[128], vd[12], iv[16], sh[64], expected_vd[12];
  ruint8 encpms[512], cke[512], fin[64], ccs[16];
  rsize chlen, chbodylen, hssz, enclen = sizeof (encpms), ckelen, finhs, ccslen, shlen;
  ruint8 * p = chbody;
  ruint8 * extlenp;

  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);
  r_assert_cmpptr ((md = r_msg_digest_new_sha256 ()), !=, NULL);

  /* TLS 1.2 ClientHello: RSA-AES128-CBC-SHA, null compression, empty
   * renegotiation_info and an empty session_ticket extension. */
  *p++ = 0x03; *p++ = 0x03;
  r_prng_fill (fixture->prng, p, R_TLS_HELLO_RANDOM_BYTES);
  r_memcpy (crand, p, R_TLS_HELLO_RANDOM_BYTES); p += R_TLS_HELLO_RANDOM_BYTES;
  *p++ = 0;                                  /* session id length */
  r_store_be16 (p, 2); p += 2;
  r_store_be16 (p, (ruint16)R_TLS_CS_RSA_WITH_AES_128_CBC_SHA); p += 2;
  *p++ = 1; *p++ = 0;                        /* compression: null */
  extlenp = p; p += 2;
  r_store_be16 (p, (ruint16)R_TLS_EXT_TYPE_RENEGOTIATION_INFO); p += 2;
  r_store_be16 (p, 1); p += 2; *p++ = 0;
  r_store_be16 (p, (ruint16)R_TLS_EXT_TYPE_SESSION_TICKET); p += 2;
  r_store_be16 (p, 0); p += 2;
  r_store_be16 (extlenp, (ruint16)(p - (extlenp + 2)));
  chbodylen = (rsize)(p - chbody);

  r_assert_cmpint (r_tls_write_handshake (ch, sizeof (ch), &hssz, R_TLS_VERSION_TLS_1_2,
        R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO, (ruint16)chbodylen), ==, R_TLS_ERROR_OK);
  r_memcpy (ch + hssz, chbody, chbodylen);
  chlen = hssz + chbodylen;

  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server,
        fixture->ticket_keys), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_test_tls_server_feed (fixture->server, ch, chlen);
  r_test_tls_hash_record (md, ch, chlen);

  /* server flight: ServerHello + Certificate + HelloDone */
  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_msg_digest_update (md, parser.fragment.data, parser.fragment.size);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &hello), ==, R_TLS_ERROR_OK);
  r_memcpy (srand, hello.random, sizeof (srand));
  while (r_tls_parser_init_next (&parser, NULL) == R_TLS_ERROR_OK)
    r_msg_digest_update (md, parser.fragment.data, parser.fragment.size);
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);

  /* ClientKeyExchange */
  pms[0] = 0x03; pms[1] = 0x03;
  r_prng_fill (fixture->prng, pms + 2, sizeof (pms) - 2);
  r_assert_cmpint (r_crypto_key_encrypt (pk, fixture->prng, pms, sizeof (pms), encpms, &enclen),
      ==, R_CRYPTO_OK);
  r_assert_cmpint (r_tls_write_handshake (cke, sizeof (cke), &hssz, R_TLS_VERSION_TLS_1_2,
        R_TLS_HANDSHAKE_TYPE_CLIENT_KEY_EXCHANGE, (ruint16)(2 + enclen)), ==, R_TLS_ERROR_OK);
  r_store_be16 (cke + hssz, (ruint16)enclen);
  r_memcpy (cke + hssz + 2, encpms, enclen);
  ckelen = hssz + 2 + enclen;
  r_test_tls_hash_record (md, cke, ckelen);

  /* legacy master secret + key block (client MAC | server MAC | client key | server key) */
  shlen = r_msg_digest_size (md);
  r_assert (r_msg_digest_get_data (md, sh, shlen, NULL));
  r_assert_cmpint (r_tls_1_2_prf_sha256 (ms, sizeof (ms), pms, sizeof (pms),
        R_STR_WITH_SIZE_ARGS ("master secret"),
        crand, sizeof (crand), srand, sizeof (srand), NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_1_2_prf_sha256 (kb, sizeof (kb), ms, sizeof (ms),
        R_STR_WITH_SIZE_ARGS ("key expansion"),
        srand, sizeof (srand), crand, sizeof (crand), NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_1_2_prf_sha256 (vd, sizeof (vd), ms, sizeof (ms),
        R_STR_WITH_SIZE_ARGS ("client finished"), sh, shlen, NULL), ==, R_TLS_ERROR_OK);

  r_assert_cmpptr ((ccipher = r_cipher_aes_128_cbc_new (kb + 40)), !=, NULL);
  r_assert_cmpptr ((chmac = r_hmac_new (R_MSG_DIGEST_TYPE_SHA1, kb, 20)), !=, NULL);
  r_assert_cmpptr ((scipher = r_cipher_aes_128_cbc_new (kb + 56)), !=, NULL);
  r_assert_cmpptr ((shmac = r_hmac_new (R_MSG_DIGEST_TYPE_SHA1, kb + 20, 20)), !=, NULL);

  /* encrypted client Finished (client write seqno 0), folded into the transcript */
  r_assert_cmpint (r_tls_write_handshake (fin, sizeof (fin), &finhs, R_TLS_VERSION_TLS_1_2,
        R_TLS_HANDSHAKE_TYPE_FINISHED, sizeof (vd)), ==, R_TLS_ERROR_OK);
  r_memcpy (fin + finhs, vd, sizeof (vd));
  r_test_tls_hash_record (md, fin, finhs + sizeof (vd));
  r_assert_cmpptr ((plain = r_buffer_new_wrapped (R_MEM_FLAG_NONE, fin,
          finhs + sizeof (vd), finhs + sizeof (vd), 0, NULL, NULL)), !=, NULL);
  r_prng_fill (fixture->prng, iv, sizeof (iv));
  r_assert_cmpptr ((enc = r_tls_encrypt_buffer (plain, 0, ccipher, iv, chmac, FALSE)), !=, NULL);
  r_buffer_unref (plain);

  r_assert_cmpint (r_tls_write_change_cipher (ccs, sizeof (ccs), &ccslen,
        R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);
  r_test_tls_server_feed (fixture->server, cke, ckelen);
  r_test_tls_server_feed (fixture->server, ccs, ccslen);
  r_assert (r_buffer_map (enc, &info, R_MEM_MAP_READ));
  r_test_tls_server_feed (fixture->server, info.data, info.size);
  r_buffer_unmap (enc, &info);
  r_buffer_unref (enc);
  r_assert (fixture->hs_done);

  /* server 2nd flight: NewSessionTicket (plaintext, pre-CCS), ChangeCipherSpec,
   * then the encrypted Finished. */
  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_msg_digest_update (md, parser.fragment.data, parser.fragment.size);
  r_assert_cmpint (r_tls_parser_parse_handshake_full (&parser, &hs, &l,
        &msgseq, NULL, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmphex (hs, ==, R_TLS_HANDSHAKE_TYPE_NEW_SESSION_TICKET);
  {
    ruint32 lifetime;
    const ruint8 * ticket;
    ruint16 ticketsize;

    r_assert_cmpint (r_tls_parser_parse_new_session_ticket (&parser, &lifetime,
          &ticket, &ticketsize), ==, R_TLS_ERROR_OK);
    r_assert_cmpuint (lifetime, ==, R_TLS_SESSION_TICKET_LIFETIME);
    r_assert_cmpuint (ticketsize, >, 0);
  }

  /* expected server verify_data over the transcript including the NST */
  {
    ruint8 hash[64];
    rsize hashsize = r_msg_digest_size (md);

    r_assert (r_msg_digest_get_data (md, hash, hashsize, NULL));
    r_assert_cmpint (r_tls_1_2_prf_sha256 (expected_vd, sizeof (expected_vd),
          ms, sizeof (ms), R_STR_WITH_SIZE_ARGS ("server finished"),
          hash, hashsize, NULL), ==, R_TLS_ERROR_OK);
  }

  r_assert_cmpint (r_tls_parser_init_next (&parser, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC);

  r_assert_cmpint (r_tls_parser_init_next (&parser, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpint (r_tls_parser_decrypt (&parser, scipher, shmac, FALSE, NULL), ==, R_TLS_ERROR_OK);
  {
    const ruint8 * verify_data;
    rsize verify_size;

    r_assert_cmpint (r_tls_parser_parse_finished (&parser, &verify_data, &verify_size),
        ==, R_TLS_ERROR_OK);
    r_assert_cmpuint (verify_size, ==, 12);
    r_assert_cmpint (r_memcmp (verify_data, expected_vd, verify_size), ==, 0);
  }

  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);

  r_hmac_free (chmac);
  r_hmac_free (shmac);
  r_crypto_cipher_unref (ccipher);
  r_crypto_cipher_unref (scipher);
  r_memclear_secure (pms, sizeof (pms));
  r_memclear_secure (ms, sizeof (ms));
  r_memclear_secure (kb, sizeof (kb));
  r_msg_digest_free (md);
  r_crypto_key_unref (pk);
}
RTEST_END;

/* Build a TLS 1.2 ClientHello offering @suite, empty renegotiation_info, and a
 * session_ticket extension carrying @ticket (empty when @ticketlen is 0). With a
 * ticket there is a session id, r_test_tls_session_id. The client random is
 * captured into @crand. Returns the record length. */
static const ruint8 r_test_tls_session_id[32] = { 0x5e, 0x55, 0x10, 0x4e };

static rsize
r_test_tls_build_client_hello (RPrng * prng, ruint8 * ch, rsize chcap,
    RTLSCipherSuite suite, const rchar * host, const ruint8 * ticket, rsize ticketlen, ruint8 * crand)
{
  /* status_request for ocsp, and signed_certificate_timestamp */
  static const ruint8 asks[] = { 0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x12, 0x00, 0x00 };
  ruint8 body[512];
  ruint8 * p = body;
  ruint8 * extlenp;
  rsize bodylen, hssz;

  *p++ = 0x03; *p++ = 0x03;
  r_prng_fill (prng, p, R_TLS_HELLO_RANDOM_BYTES);
  r_memcpy (crand, p, R_TLS_HELLO_RANDOM_BYTES); p += R_TLS_HELLO_RANDOM_BYTES;
  *p++ = ticketlen > 0 ? sizeof (r_test_tls_session_id) : 0;
  if (ticketlen > 0) {
    r_memcpy (p, r_test_tls_session_id, sizeof (r_test_tls_session_id));
    p += sizeof (r_test_tls_session_id);
  }
  r_store_be16 (p, 2); p += 2;               /* cipher-suites length */
  r_store_be16 (p, (ruint16) suite); p += 2;
  *p++ = 1; *p++ = 0;                        /* compression: null */
  extlenp = p; p += 2;
  r_store_be16 (p, (ruint16) R_TLS_EXT_TYPE_RENEGOTIATION_INFO); p += 2;
  r_store_be16 (p, 1); p += 2; *p++ = 0;
  r_store_be16 (p, (ruint16) R_TLS_EXT_TYPE_SESSION_TICKET); p += 2;
  r_store_be16 (p, (ruint16) ticketlen); p += 2;
  if (ticketlen > 0) { r_memcpy (p, ticket, ticketlen); p += ticketlen; }
  r_memcpy (p, asks, sizeof (asks)); p += sizeof (asks);
  if (host != NULL) {
    ruint16 len = (ruint16) r_strlen (host);
    r_store_be16 (p, (ruint16) R_TLS_EXT_TYPE_SERVER_NAME); p += 2;
    r_store_be16 (p, (ruint16) (len + 5)); p += 2;
    r_store_be16 (p, (ruint16) (len + 3)); p += 2;
    *p++ = 0;
    r_store_be16 (p, len); p += 2;
    r_memcpy (p, host, len); p += len;
  }
  r_store_be16 (extlenp, (ruint16) (p - (extlenp + 2)));
  bodylen = (rsize) (p - body);

  r_assert_cmpint (r_tls_write_handshake (ch, chcap, &hssz, R_TLS_VERSION_TLS_1_2,
        R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO, (ruint16) bodylen), ==, R_TLS_ERROR_OK);
  r_memcpy (ch + hssz, body, bodylen);
  return hssz + bodylen;
}

/* Create a server configured like the fixture's (same callbacks bound to @ctx,
 * same cert), for the second connection in a resumption test. */
static RTLSServer *
r_test_tls_server_new_cfg (rpointer ctx)
{
  static const RTLSCallbacks cbs = {
    NULL, r_tlsserver_test_hs_done, r_tlsserver_test_buffer_out,
    r_tlsserver_test_buffer_appdata, r_tlsserver_test_error, NULL, NULL, NULL,
  };
  RTLSServer * srv;
  RCryptoCert * cert;
  RCryptoKey * pk;

  r_assert_cmpptr ((srv = r_tls_server_new (&cbs, ctx, NULL)), !=, NULL);
  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);
  r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_server_set_cert (srv, cert, pk));
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
  return srv;
}

/* Drive a full TLS 1.2 RSA handshake against @server to completion, returning
 * the negotiated master secret in @ms and a malloc'd copy of the issued ticket
 * in @ticket_out / @ticketlen_out (caller frees). */
static void
r_test_tls_client_issue (RTLSServer * server, RPrng * prng, RQueue * qout,
    const rchar * host, ruint8 ms[48], ruint8 ** ticket_out, rsize * ticketlen_out)
{
  RCryptoKey * pk;
  RMsgDigest * md;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHelloMsg hello;
  RBuffer * buf, * plain, * enc;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RCryptoCipher * ccipher;
  RHmac * chmac;
  RTLSHandshakeType hs;
  ruint32 l;
  ruint16 msgseq;
  ruint8 ch[256];
  ruint8 crand[R_TLS_HELLO_RANDOM_BYTES], srand[R_TLS_HELLO_RANDOM_BYTES];
  ruint8 pms[48], kb[128], vd[12], iv[16], sh[64];
  ruint8 encpms[512], cke[512], fin[64], ccs[16];
  rsize chlen, hssz, enclen = sizeof (encpms), ckelen, finhs, ccslen, shlen;

  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);
  r_assert_cmpptr ((md = r_msg_digest_new_sha256 ()), !=, NULL);

  chlen = r_test_tls_build_client_hello (prng, ch, sizeof (ch),
      R_TLS_CS_RSA_WITH_AES_128_CBC_SHA, host, NULL, 0, crand);
  r_test_tls_server_feed (server, ch, chlen);
  r_test_tls_hash_record (md, ch, chlen);

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_msg_digest_update (md, parser.fragment.data, parser.fragment.size);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &hello), ==, R_TLS_ERROR_OK);
  r_memcpy (srand, hello.random, sizeof (srand));
  while (r_tls_parser_init_next (&parser, NULL) == R_TLS_ERROR_OK)
    r_msg_digest_update (md, parser.fragment.data, parser.fragment.size);
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);

  pms[0] = 0x03; pms[1] = 0x03;
  r_prng_fill (prng, pms + 2, sizeof (pms) - 2);
  r_assert_cmpint (r_crypto_key_encrypt (pk, prng, pms, sizeof (pms), encpms, &enclen),
      ==, R_CRYPTO_OK);
  r_assert_cmpint (r_tls_write_handshake (cke, sizeof (cke), &hssz, R_TLS_VERSION_TLS_1_2,
        R_TLS_HANDSHAKE_TYPE_CLIENT_KEY_EXCHANGE, (ruint16)(2 + enclen)), ==, R_TLS_ERROR_OK);
  r_store_be16 (cke + hssz, (ruint16)enclen);
  r_memcpy (cke + hssz + 2, encpms, enclen);
  ckelen = hssz + 2 + enclen;
  r_test_tls_hash_record (md, cke, ckelen);

  shlen = r_msg_digest_size (md);
  r_assert (r_msg_digest_get_data (md, sh, shlen, NULL));
  r_assert_cmpint (r_tls_1_2_prf_sha256 (ms, 48, pms, sizeof (pms),
        R_STR_WITH_SIZE_ARGS ("master secret"),
        crand, sizeof (crand), srand, sizeof (srand), NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_1_2_prf_sha256 (kb, sizeof (kb), ms, 48,
        R_STR_WITH_SIZE_ARGS ("key expansion"),
        srand, sizeof (srand), crand, sizeof (crand), NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_1_2_prf_sha256 (vd, sizeof (vd), ms, 48,
        R_STR_WITH_SIZE_ARGS ("client finished"), sh, shlen, NULL), ==, R_TLS_ERROR_OK);

  r_assert_cmpptr ((ccipher = r_cipher_aes_128_cbc_new (kb + 40)), !=, NULL);
  r_assert_cmpptr ((chmac = r_hmac_new (R_MSG_DIGEST_TYPE_SHA1, kb, 20)), !=, NULL);

  r_assert_cmpint (r_tls_write_handshake (fin, sizeof (fin), &finhs, R_TLS_VERSION_TLS_1_2,
        R_TLS_HANDSHAKE_TYPE_FINISHED, sizeof (vd)), ==, R_TLS_ERROR_OK);
  r_memcpy (fin + finhs, vd, sizeof (vd));
  r_assert_cmpptr ((plain = r_buffer_new_wrapped (R_MEM_FLAG_NONE, fin,
          finhs + sizeof (vd), finhs + sizeof (vd), 0, NULL, NULL)), !=, NULL);
  r_prng_fill (prng, iv, sizeof (iv));
  r_assert_cmpptr ((enc = r_tls_encrypt_buffer (plain, 0, ccipher, iv, chmac, FALSE)), !=, NULL);
  r_buffer_unref (plain);

  r_assert_cmpint (r_tls_write_change_cipher (ccs, sizeof (ccs), &ccslen,
        R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);
  r_test_tls_server_feed (server, cke, ckelen);
  r_test_tls_server_feed (server, ccs, ccslen);
  r_assert (r_buffer_map (enc, &info, R_MEM_MAP_READ));
  r_test_tls_server_feed (server, info.data, info.size);
  r_buffer_unmap (enc, &info);
  r_buffer_unref (enc);

  /* server 2nd flight: NewSessionTicket, CCS, Finished -- capture the ticket */
  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpint (r_tls_parser_parse_handshake_full (&parser, &hs, &l,
        &msgseq, NULL, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmphex (hs, ==, R_TLS_HANDSHAKE_TYPE_NEW_SESSION_TICKET);
  {
    ruint32 lifetime;
    const ruint8 * ticket;
    ruint16 ticketsize;

    r_assert_cmpint (r_tls_parser_parse_new_session_ticket (&parser, &lifetime,
          &ticket, &ticketsize), ==, R_TLS_ERROR_OK);
    r_assert_cmpuint (ticketsize, >, 0);
    *ticket_out = r_memdup (ticket, ticketsize);
    *ticketlen_out = ticketsize;
  }
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);

  r_hmac_free (chmac);
  r_crypto_cipher_unref (ccipher);
  r_memclear_secure (pms, sizeof (pms));
  r_memclear_secure (kb, sizeof (kb));
  r_msg_digest_free (md);
  r_crypto_key_unref (pk);
}

/* The context is preceded by its length, and an empty one isn't none (RFC 5705,
 * section 4). */
static void
r_test_tls_server_assert_exports (RTLSServer * server, const ruint8 ms[48],
    const ruint8 crand[R_TLS_HELLO_RANDOM_BYTES], const ruint8 srand[R_TLS_HELLO_RANDOM_BYTES])
{
  static const ruint8 ctx[] = { 0x00, 0x07, 'c', 'o', 'n', 't', 'e', 'x', 't' }, none[] = { 0, 0 };
  static const struct { const ruint8 * seed; rsize seedsize; const ruint8 * ctx; rsize size; } cases[] = {
    { NULL, 0, NULL, 0 },
    { none, sizeof (none), none, 0 },
    { ctx, sizeof (ctx), ctx + 2, sizeof (ctx) - 2 },
  };
  ruint8 expected[60], material[60];
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    r_assert_cmpint (r_tls_1_2_prf_sha256 (expected, sizeof (expected), ms, 48,
          R_STR_WITH_SIZE_ARGS ("EXPERIMENTAL-rlib"), crand, (rsize) R_TLS_HELLO_RANDOM_BYTES,
          srand, (rsize) R_TLS_HELLO_RANDOM_BYTES, cases[i].seed, cases[i].seedsize, NULL),
        ==, R_TLS_ERROR_OK);
    r_assert_cmpint (r_tls_server_export_keying_material (server, material, sizeof (material),
          R_STR_WITH_SIZE_ARGS ("EXPERIMENTAL-rlib"), cases[i].ctx, cases[i].size),
        ==, R_TLS_ERROR_OK);
    r_assert_cmpmem (material, ==, expected, sizeof (expected));
  }
}

/* Present @ticket to @server (which must share the issuing key store) and drive
 * the abbreviated handshake to completion: verify the server Finished over
 * H(CH||SH), then send the client Finished over H(CH||SH||serverFinished). */
static void
r_test_tls_client_resume (RTLSServer * server, RPrng * prng, RQueue * qout,
    const rchar * host, const ruint8 ms[48], const ruint8 * ticket, rsize ticketlen)
{
  RMsgDigest * md;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHelloMsg hello;
  RBuffer * buf, * plain, * enc;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RCryptoCipher * ccipher, * scipher;
  RHmac * chmac, * shmac;
  ruint8 ch[512];
  ruint8 crand[R_TLS_HELLO_RANDOM_BYTES], srand[R_TLS_HELLO_RANDOM_BYTES];
  ruint8 kb[128], vd[12], iv[16], hash[64], svd[12];
  ruint8 fin[64], ccs[16];
  rsize chlen, finhs, ccslen, hashsize;
  const ruint8 * verify_data;
  rsize verify_size;

  r_assert_cmpptr ((md = r_msg_digest_new_sha256 ()), !=, NULL);

  chlen = r_test_tls_build_client_hello (prng, ch, sizeof (ch),
      R_TLS_CS_RSA_WITH_AES_128_CBC_SHA, host, ticket, ticketlen, crand);
  r_test_tls_server_feed (server, ch, chlen);
  r_test_tls_hash_record (md, ch, chlen);

  /* resumed server flight: ServerHello, CCS, encrypted Finished (no Certificate) */
  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_msg_digest_update (md, parser.fragment.data, parser.fragment.size);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &hello), ==, R_TLS_ERROR_OK);
  /* our session id signals resumption (RFC 5077 3.4) */
  r_assert_cmpuint (hello.sidlen, ==, sizeof (r_test_tls_session_id));
  r_assert_cmpmem (hello.sid, ==, r_test_tls_session_id, sizeof (r_test_tls_session_id));
  r_memcpy (srand, hello.random, sizeof (srand));
  {
    /* A fresh ticket is reissued on resume, so the ServerHello advertises a
     * session_ticket extension (RFC 5077 3.4). */
    RTLSHelloExt ext;
    RTLSError e;
    rboolean seen_st = FALSE;
    for (e = r_tls_hello_msg_extension_first (&hello, &ext); e == R_TLS_ERROR_OK;
        e = r_tls_hello_msg_extension_next (&hello, &ext)) {
      /* These go with a Certificate. */
      r_assert_cmpuint (ext.type, !=, R_TLS_EXT_TYPE_STATUS_REQUEST);
      r_assert_cmpuint (ext.type, !=, R_TLS_EXT_TYPE_SIGNED_CERTIFICATE_TIMESTAMP);
      if (ext.type == R_TLS_EXT_TYPE_SESSION_TICKET)
        seen_st = TRUE;
    }
    r_assert (seen_st);
  }

  /* The reissued NewSessionTicket precedes the ChangeCipherSpec; fold it into
   * the transcript so the server Finished (and ours) cover it. */
  r_assert_cmpint (r_tls_parser_init_next (&parser, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  {
    RTLSHandshakeType hs;
    ruint32 l, lifetime;
    ruint16 mseq, nstlen;
    const ruint8 * nst;

    r_assert_cmpint (r_tls_parser_parse_handshake_full (&parser, &hs, &l, &mseq,
          NULL, NULL), ==, R_TLS_ERROR_OK);
    r_assert_cmphex (hs, ==, R_TLS_HANDSHAKE_TYPE_NEW_SESSION_TICKET);
    r_assert_cmpint (r_tls_parser_parse_new_session_ticket (&parser, &lifetime,
          &nst, &nstlen), ==, R_TLS_ERROR_OK);
    r_assert_cmpuint (nstlen, >, 0);          /* a real ticket was reissued */
  }
  r_msg_digest_update (md, parser.fragment.data, parser.fragment.size);

  /* key block from the resumed master secret and the fresh randoms */
  r_assert_cmpint (r_tls_1_2_prf_sha256 (kb, sizeof (kb), ms, 48,
        R_STR_WITH_SIZE_ARGS ("key expansion"),
        srand, sizeof (srand), crand, sizeof (crand), NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((ccipher = r_cipher_aes_128_cbc_new (kb + 40)), !=, NULL);
  r_assert_cmpptr ((chmac = r_hmac_new (R_MSG_DIGEST_TYPE_SHA1, kb, 20)), !=, NULL);
  r_assert_cmpptr ((scipher = r_cipher_aes_128_cbc_new (kb + 56)), !=, NULL);
  r_assert_cmpptr ((shmac = r_hmac_new (R_MSG_DIGEST_TYPE_SHA1, kb + 20, 20)), !=, NULL);

  /* server verify_data is over the transcript through the NewSessionTicket */
  hashsize = r_msg_digest_size (md);
  r_assert (r_msg_digest_get_data (md, hash, hashsize, NULL));
  r_assert_cmpint (r_tls_1_2_prf_sha256 (svd, sizeof (svd), ms, 48,
        R_STR_WITH_SIZE_ARGS ("server finished"), hash, hashsize, NULL), ==, R_TLS_ERROR_OK);

  r_assert_cmpint (r_tls_parser_init_next (&parser, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC);

  r_assert_cmpint (r_tls_parser_init_next (&parser, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpint (r_tls_parser_decrypt (&parser, scipher, shmac, FALSE, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_finished (&parser, &verify_data, &verify_size),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (verify_size, ==, 12);
  r_assert_cmpint (r_memcmp (verify_data, svd, verify_size), ==, 0);
  /* fold the server Finished so the client Finished covers it */
  r_msg_digest_update (md, parser.fragment.data, parser.fragment.size);
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);

  hashsize = r_msg_digest_size (md);
  r_assert (r_msg_digest_get_data (md, hash, hashsize, NULL));
  r_assert_cmpint (r_tls_1_2_prf_sha256 (vd, sizeof (vd), ms, 48,
        R_STR_WITH_SIZE_ARGS ("client finished"), hash, hashsize, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_write_handshake (fin, sizeof (fin), &finhs, R_TLS_VERSION_TLS_1_2,
        R_TLS_HANDSHAKE_TYPE_FINISHED, sizeof (vd)), ==, R_TLS_ERROR_OK);
  r_memcpy (fin + finhs, vd, sizeof (vd));
  r_assert_cmpptr ((plain = r_buffer_new_wrapped (R_MEM_FLAG_NONE, fin,
          finhs + sizeof (vd), finhs + sizeof (vd), 0, NULL, NULL)), !=, NULL);
  r_prng_fill (prng, iv, sizeof (iv));
  r_assert_cmpptr ((enc = r_tls_encrypt_buffer (plain, 0, ccipher, iv, chmac, FALSE)), !=, NULL);
  r_buffer_unref (plain);

  r_assert_cmpint (r_tls_write_change_cipher (ccs, sizeof (ccs), &ccslen,
        R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);
  r_test_tls_server_feed (server, ccs, ccslen);
  r_assert (r_buffer_map (enc, &info, R_MEM_MAP_READ));
  r_test_tls_server_feed (server, info.data, info.size);
  r_buffer_unmap (enc, &info);
  r_buffer_unref (enc);
  r_test_tls_server_assert_exports (server, ms, crand, srand);

  r_hmac_free (chmac);
  r_hmac_free (shmac);
  r_crypto_cipher_unref (ccipher);
  r_crypto_cipher_unref (scipher);
  r_memclear_secure (kb, sizeof (kb));
  r_msg_digest_free (md);
}

/* Feed a resume ClientHello (offering @suite + @ticket) and assert the server
 * runs a full handshake -- a Certificate follows the ServerHello rather than a
 * ChangeCipherSpec, and the session id isn't ours -- i.e. it declined to resume. */
static void
r_test_tls_client_resume_assert_full (RTLSServer * server, RPrng * prng,
    RQueue * qout, RTLSCipherSuite suite, const rchar * host,
    const ruint8 * ticket, rsize ticketlen)
{
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHelloMsg hello;
  RBuffer * buf;
  RTLSHandshakeType hs;
  ruint32 l;
  ruint16 msgseq;
  ruint8 ch[512], crand[R_TLS_HELLO_RANDOM_BYTES];
  rsize chlen;

  chlen = r_test_tls_build_client_hello (prng, ch, sizeof (ch),
      suite, host, ticket, ticketlen, crand);
  r_test_tls_server_feed (server, ch, chlen);

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &hello), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (hello.sidlen, ==, 0);
  r_assert_cmpint (r_tls_parser_init_next (&parser, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpint (r_tls_parser_parse_handshake_full (&parser, &hs, &l,
        &msgseq, NULL, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmphex (hs, ==, R_TLS_HANDSHAKE_TYPE_CERTIFICATE);
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);
}

/* End-to-end resumption: issue a ticket via a full handshake, then present it
 * to a second server sharing the same key store and complete the abbreviated
 * handshake, with the negotiated parameters preserved. */
RTEST_F (rtlsserver, tls_session_resume, RTEST_FAST)
{
  static const ruint8 staple[] = { 0x00, 0x03, 0x00, 0x01, 0x00 };
  RTLSServer * srv2;
  ruint8 ms[48], * ticket = NULL;
  rsize ticketlen = 0;
  const RTLSCipherSuiteInfo * csinfo;

  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server,
        fixture->ticket_keys), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_test_tls_client_issue (fixture->server, fixture->prng, &fixture->qout, NULL,
      ms, &ticket, &ticketlen);
  r_assert (fixture->hs_done);
  r_assert_cmpuint (ticketlen, >, 0);

  fixture->hs_done = FALSE;
  r_queue_clear (&fixture->qout, r_buffer_unref);
  r_assert_cmpptr ((srv2 = r_test_tls_server_new_cfg (fixture)), !=, NULL);
  r_assert_cmpint (r_tls_server_set_session_ticket_keys (srv2, fixture->ticket_keys),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_ocsp_response (srv2, staple, sizeof (staple)), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_sct_list (srv2, staple, sizeof (staple)), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (srv2, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  r_test_tls_client_resume (srv2, fixture->prng, &fixture->qout, NULL, ms, ticket, ticketlen);
  r_assert (fixture->hs_done);
  r_assert_cmphex (r_tls_server_get_version (srv2), ==, R_TLS_VERSION_TLS_1_2);
  r_assert_cmpptr ((csinfo = r_tls_server_get_cipher_suite (srv2)), !=, NULL);
  r_assert_cmpstr (csinfo->str, ==, "TLS-RSA-WITH-AES-128-CBC-SHA");

  r_free (ticket);
  r_tls_server_unref (srv2);
}
RTEST_END;

static const struct { const rchar * issued, * resumed; rboolean ok; } r_test_tls_ticket_hosts[] = {
  { "a.example", "a.example", TRUE },
  { "a.example", "b.example", FALSE },
  { "a.example", "a.example.org", FALSE },
  { "a.example", NULL, FALSE },
  { NULL, "a.example", FALSE },
};

/* A ticket is only good for the server name that it was issued under (RFC 6066, section 3). */
RTEST_LOOP_F (rtlsserver, tls_session_resume_server_name, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ticket_hosts))
{
  RTLSServer * srv2;
  ruint8 ms[48], * ticket = NULL;
  rsize ticketlen = 0;

  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server, fixture->ticket_keys), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_test_tls_client_issue (fixture->server, fixture->prng, &fixture->qout,
      r_test_tls_ticket_hosts[__i].issued, ms, &ticket, &ticketlen);
  r_assert (fixture->hs_done);

  fixture->hs_done = FALSE;
  r_queue_clear (&fixture->qout, r_buffer_unref);
  r_assert_cmpptr ((srv2 = r_test_tls_server_new_cfg (fixture)), !=, NULL);
  r_assert_cmpint (r_tls_server_set_session_ticket_keys (srv2, fixture->ticket_keys), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (srv2, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  if (r_test_tls_ticket_hosts[__i].ok)
    r_test_tls_client_resume (srv2, fixture->prng, &fixture->qout,
        r_test_tls_ticket_hosts[__i].resumed, ms, ticket, ticketlen);
  else
    r_test_tls_client_resume_assert_full (srv2, fixture->prng, &fixture->qout,
        R_TLS_CS_RSA_WITH_AES_128_CBC_SHA, r_test_tls_ticket_hosts[__i].resumed, ticket, ticketlen);
  r_assert_cmpint (fixture->hs_done, ==, r_test_tls_ticket_hosts[__i].ok);
  r_assert (!fixture->got_error);

  r_free (ticket);
  r_tls_server_unref (srv2);
}
RTEST_END;

/* A ticket doesn't tell who has authenticated, so a server that wants a client
 * certificate asks for it. */
RTEST_LOOP_F (rtlsserver, tls_session_resume_mtls, RTEST_FAST, 0, R_N_ELEMENTS (r_test_client_cert_modes))
{
  RTLSServer * srv2;
  ruint8 ms[48], * ticket = NULL;
  rsize ticketlen = 0;

  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server,
        fixture->ticket_keys), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_test_tls_client_issue (fixture->server, fixture->prng, &fixture->qout, NULL,
      ms, &ticket, &ticketlen);
  r_assert_cmpuint (ticketlen, >, 0);

  r_queue_clear (&fixture->qout, r_buffer_unref);
  r_assert_cmpptr ((srv2 = r_test_tls_server_new_cfg (fixture)), !=, NULL);
  r_assert_cmpint (r_tls_server_set_session_ticket_keys (srv2, fixture->ticket_keys),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_client_cert_mode (srv2, r_test_client_cert_modes[__i]),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (srv2, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_test_tls_client_resume_assert_full (srv2, fixture->prng, &fixture->qout,
      R_TLS_CS_RSA_WITH_AES_128_CBC_SHA, NULL, ticket, ticketlen);

  r_free (ticket);
  r_tls_server_unref (srv2);
}
RTEST_END;

/* Move the point where the server's generator fails, for good or just once,
 * through a resumption: each time it must stop and report it. */
RTEST_F (rtlsserver, tls_session_resume_failing_prng, RTEST_FAST)
{
  RTLSServer * srv2;
  RFailPrng fail;
  RPrng * prng;
  ruint8 ms[48], crand[R_TLS_HELLO_RANDOM_BYTES], * ticket = NULL, ch[512];
  rsize ticketlen = 0, chlen, draws;
  int once;

  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server,
        fixture->ticket_keys), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_test_tls_client_issue (fixture->server, fixture->prng, &fixture->qout, NULL,
      ms, &ticket, &ticketlen);
  r_assert_cmpuint (ticketlen, >, 0);
  chlen = r_test_tls_build_client_hello (fixture->prng, ch, sizeof (ch),
      R_TLS_CS_RSA_WITH_AES_128_CBC_SHA, NULL, ticket, ticketlen, crand);

  for (once = 0; once <= 1; once++) {
    for (draws = 0, fail.failed = 1; fail.failed > 0; draws++) {
      r_queue_clear (&fixture->qout, r_buffer_unref);
      fixture->got_error = FALSE;
      r_assert_cmpptr ((srv2 = r_test_tls_server_new_cfg (fixture)), !=, NULL);
      r_assert_cmpint (r_tls_server_set_session_ticket_keys (srv2, fixture->ticket_keys),
          ==, R_TLS_ERROR_OK);
      prng = r_fail_prng_new (&fail, draws, once);
      r_assert_cmpint (r_tls_server_start (srv2, fixture->evloop, prng), ==, R_TLS_ERROR_OK);
      r_prng_unref (prng);

      r_test_tls_server_feed (srv2, ch, chlen);
      r_assert_cmpint (fixture->got_error, ==, fail.failed > 0);
      r_tls_server_unref (srv2);
    }
    r_assert_cmpuint (draws, >, 1);
  }

  r_free (ticket);
}
RTEST_END;

/* A 1.3-capable server resuming a <= 1.2 session via ticket still stamps the
 * RFC 8446 4.1.3 downgrade sentinel into the ServerHello.random, so a
 * 1.3-capable client can detect a forced downgrade even on the abbreviated
 * path. A NewSessionTicket -- not a Certificate -- follows the ServerHello,
 * confirming the sentinel was written on the resumption path. */
RTEST_F (rtlsserver, tls_session_resume_downgrade_sentinel, RTEST_FAST)
{
  RTLSServer * srv2;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHelloMsg hello;
  RBuffer * buf;
  RTLSHandshakeType hs;
  ruint32 l;
  ruint16 msgseq;
  ruint8 ms[48], crand[R_TLS_HELLO_RANDOM_BYTES], * ticket = NULL, ch[512];
  rsize ticketlen = 0, chlen;

  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server,
        fixture->ticket_keys), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_test_tls_client_issue (fixture->server, fixture->prng, &fixture->qout, NULL,
      ms, &ticket, &ticketlen);
  r_assert_cmpuint (ticketlen, >, 0);

  r_queue_clear (&fixture->qout, r_buffer_unref);
  r_assert_cmpptr ((srv2 = r_test_tls_server_new_cfg (fixture)), !=, NULL);
  r_assert_cmpint (r_tls_server_set_session_ticket_keys (srv2, fixture->ticket_keys),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (srv2, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  chlen = r_test_tls_build_client_hello (fixture->prng, ch, sizeof (ch),
      R_TLS_CS_RSA_WITH_AES_128_CBC_SHA, NULL, ticket, ticketlen, crand);
  r_test_tls_server_feed (srv2, ch, chlen);

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &hello), ==, R_TLS_ERROR_OK);
  r_assert_cmphex (r_tls_server_get_version (srv2), ==, R_TLS_VERSION_TLS_1_2);
  r_assert (r_tls13_random_is_downgrade (hello.random));

  r_assert_cmpint (r_tls_parser_init_next (&parser, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpint (r_tls_parser_parse_handshake_full (&parser, &hs, &l, &msgseq,
        NULL, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmphex (hs, ==, R_TLS_HANDSHAKE_TYPE_NEW_SESSION_TICKET);

  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);
  r_free (ticket);
  r_tls_server_unref (srv2);
}
RTEST_END;

/* A ticket still opens after the key store rotates, as long as its sealing key
 * is still in the retained current+recent set (#348). */
RTEST_F (rtlsserver, tls_session_resume_after_rotation, RTEST_FAST)
{
  RTLSServer * srv2;
  ruint8 ms[48], * ticket = NULL;
  rsize ticketlen = 0;

  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server,
        fixture->ticket_keys), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_test_tls_client_issue (fixture->server, fixture->prng, &fixture->qout, NULL,
      ms, &ticket, &ticketlen);
  r_assert (fixture->hs_done);

  /* Two rotations leave the ticket's key as the oldest retained key (the store
   * keeps the active key plus two recent ones). */
  r_assert (r_tls_session_ticket_keys_rotate (fixture->ticket_keys));
  r_assert (r_tls_session_ticket_keys_rotate (fixture->ticket_keys));

  fixture->hs_done = FALSE;
  r_queue_clear (&fixture->qout, r_buffer_unref);
  r_assert_cmpptr ((srv2 = r_test_tls_server_new_cfg (fixture)), !=, NULL);
  r_assert_cmpint (r_tls_server_set_session_ticket_keys (srv2, fixture->ticket_keys),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (srv2, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  r_test_tls_client_resume (srv2, fixture->prng, &fixture->qout, NULL, ms, ticket, ticketlen);
  r_assert (fixture->hs_done);

  r_free (ticket);
  r_tls_server_unref (srv2);
}
RTEST_END;

/* Once the sealing key rotates out of the retained set, the ticket can no
 * longer be opened and the server falls back to a full handshake (#348). */
RTEST_F (rtlsserver, tls_session_resume_rotated_out, RTEST_FAST)
{
  RTLSServer * srv2;
  ruint8 ms[48], * ticket = NULL;
  rsize ticketlen = 0;
  ruint i;

  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server,
        fixture->ticket_keys), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_test_tls_client_issue (fixture->server, fixture->prng, &fixture->qout, NULL,
      ms, &ticket, &ticketlen);
  r_assert (fixture->hs_done);

  /* Three rotations push the ticket's key past the retained set. */
  for (i = 0; i < 3; i++)
    r_assert (r_tls_session_ticket_keys_rotate (fixture->ticket_keys));

  fixture->hs_done = FALSE;
  r_queue_clear (&fixture->qout, r_buffer_unref);
  r_assert_cmpptr ((srv2 = r_test_tls_server_new_cfg (fixture)), !=, NULL);
  r_assert_cmpint (r_tls_server_set_session_ticket_keys (srv2, fixture->ticket_keys),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (srv2, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  r_test_tls_client_resume_assert_full (srv2, fixture->prng, &fixture->qout,
      R_TLS_CS_RSA_WITH_AES_128_CBC_SHA, NULL, ticket, ticketlen);
  r_assert (!fixture->hs_done);

  r_free (ticket);
  r_tls_server_unref (srv2);
}
RTEST_END;

/* A ClientHello carrying an unopenable ticket falls back to a full handshake. */
RTEST_F (rtlsserver, tls_session_resume_bad_ticket, RTEST_FAST)
{
  ruint8 garbage[80];

  r_memset (garbage, 0xab, sizeof (garbage));
  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server,
        fixture->ticket_keys), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  r_test_tls_client_resume_assert_full (fixture->server, fixture->prng, &fixture->qout,
      R_TLS_CS_RSA_WITH_AES_128_CBC_SHA, NULL, garbage, sizeof (garbage));
  r_assert (!fixture->hs_done);
}
RTEST_END;

/* A ticket for a suite the resuming ClientHello no longer offers must not
 * resume (RFC 5077); the server falls back to a full handshake. */
RTEST_F (rtlsserver, tls_session_resume_suite_not_offered, RTEST_FAST)
{
  RTLSServer * srv2;
  ruint8 ms[48], * ticket = NULL;
  rsize ticketlen = 0;

  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server,
        fixture->ticket_keys), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_test_tls_client_issue (fixture->server, fixture->prng, &fixture->qout, NULL,
      ms, &ticket, &ticketlen);
  r_assert (fixture->hs_done);

  fixture->hs_done = FALSE;
  r_queue_clear (&fixture->qout, r_buffer_unref);
  r_assert_cmpptr ((srv2 = r_test_tls_server_new_cfg (fixture)), !=, NULL);
  r_assert_cmpint (r_tls_server_set_session_ticket_keys (srv2, fixture->ticket_keys),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (srv2, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  /* the ticket is for RSA-AES128-CBC-SHA; this ClientHello offers only SHA256 */
  r_test_tls_client_resume_assert_full (srv2, fixture->prng, &fixture->qout,
      R_TLS_CS_RSA_WITH_AES_128_CBC_SHA256, NULL, ticket, ticketlen);

  r_free (ticket);
  r_tls_server_unref (srv2);
}
RTEST_END;

/* A ticket older than its lifetime must not resume; the server falls back to a
 * full handshake. The fixture's synthetic loop clock drives the ticket's
 * issued-at and the expiry check, so advancing it past the lifetime forces the
 * rejection deterministically. */
RTEST_F (rtlsserver, tls_session_resume_expired, RTEST_FAST)
{
  RTLSServer * srv2;
  ruint8 ms[48], * ticket = NULL;
  rsize ticketlen = 0;

  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server,
        fixture->ticket_keys), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_test_tls_client_issue (fixture->server, fixture->prng, &fixture->qout, NULL,
      ms, &ticket, &ticketlen);   /* issued at clock time 0 */
  r_assert (fixture->hs_done);
  r_assert_cmpuint (ticketlen, >, 0);

  /* Advance the synthetic clock just past the ticket lifetime. */
  r_assert (r_test_clock_update_time (fixture->clock,
        (RClockTime) (R_TLS_SESSION_TICKET_LIFETIME + 1) * R_SECOND));

  fixture->hs_done = FALSE;
  r_queue_clear (&fixture->qout, r_buffer_unref);
  r_assert_cmpptr ((srv2 = r_test_tls_server_new_cfg (fixture)), !=, NULL);
  r_assert_cmpint (r_tls_server_set_session_ticket_keys (srv2, fixture->ticket_keys),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (srv2, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  r_test_tls_client_resume_assert_full (srv2, fixture->prng, &fixture->qout,
      R_TLS_CS_RSA_WITH_AES_128_CBC_SHA, NULL, ticket, ticketlen);
  r_assert (!fixture->hs_done);

  r_free (ticket);
  r_tls_server_unref (srv2);
}
RTEST_END;

/* Build a DTLS 1.2 ClientHello (message_seq 0) offering @suite, empty
 * renegotiation_info, extended_master_secret (the issuing session used it) and
 * a session_ticket extension carrying @ticket. Captures the client random. */
static rsize
r_test_tls_build_dtls_resume_hello (RPrng * prng, ruint8 * out, rsize outsz,
    RTLSCipherSuite suite, const ruint8 * ticket, rsize ticketlen, ruint8 * crand)
{
  ruint8 body[256];
  ruint8 * p = body;
  ruint8 * extlenp;
  rsize bodylen, hs;

  *p++ = 0xfe; *p++ = 0xfd;                  /* client_version DTLS 1.2 */
  r_prng_fill (prng, p, R_TLS_HELLO_RANDOM_BYTES);
  r_memcpy (crand, p, R_TLS_HELLO_RANDOM_BYTES); p += R_TLS_HELLO_RANDOM_BYTES;
  *p++ = 0;                                  /* session id length */
  *p++ = 0;                                  /* cookie length */
  r_store_be16 (p, 2); p += 2;               /* cipher-suites length */
  r_store_be16 (p, (ruint16) suite); p += 2;
  *p++ = 1; *p++ = 0;                        /* compression: null */
  extlenp = p; p += 2;
  r_store_be16 (p, (ruint16) R_TLS_EXT_TYPE_RENEGOTIATION_INFO); p += 2;
  r_store_be16 (p, 1); p += 2; *p++ = 0;
  r_store_be16 (p, (ruint16) R_TLS_EXT_TYPE_EXTENDED_MASTER_SECRET); p += 2;
  r_store_be16 (p, 0); p += 2;
  r_store_be16 (p, (ruint16) R_TLS_EXT_TYPE_SESSION_TICKET); p += 2;
  r_store_be16 (p, (ruint16) ticketlen); p += 2;
  if (ticketlen > 0) { r_memcpy (p, ticket, ticketlen); p += ticketlen; }
  r_store_be16 (extlenp, (ruint16) (p - (extlenp + 2)));
  bodylen = (rsize) (p - body);

  r_assert_cmpint (r_dtls_write_handshake (out, outsz, &hs,
        R_TLS_VERSION_DTLS_1_2, R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO,
        (ruint16) bodylen, 0, 0, 0, 0, (ruint32) bodylen), ==, R_TLS_ERROR_OK);
  r_memcpy (out + hs, body, bodylen);
  return hs + bodylen;
}

/* Present @ticket to a DTLS @server sharing the issuing key store and drive the
 * abbreviated handshake to completion: verify the server Finished (epoch 1)
 * over H(CH||SH), then send the client ChangeCipherSpec + Finished. If the flight
 * is @lost the client sends its hello again. */
static void
r_test_tls_dtls_client_resume (RTLSServer * server, RPrng * prng, RQueue * qout,
    const ruint8 ms[48], const ruint8 * ticket, rsize ticketlen, rboolean lost)
{
  RMsgDigest * md;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHelloMsg hello;
  RBuffer * buf, * plain, * encbuf;
  RCryptoCipher * ccipher, * scipher;
  RHmac * chmac, * shmac;
  ruint8 ch[256];
  ruint8 crand[R_TLS_HELLO_RANDOM_BYTES], srand[R_TLS_HELLO_RANDOM_BYTES];
  ruint8 kb[128], vd[12], iv[16], hash[64], svd[12];
  ruint8 finbuf[64], ccsbuf[32];
  rsize chlen, finhs, ccslen, hashsize;
  const ruint8 * verify_data;
  rsize verify_size;

  r_assert_cmpptr ((md = r_msg_digest_new_sha256 ()), !=, NULL);

  chlen = r_test_tls_build_dtls_resume_hello (prng, ch, sizeof (ch),
      R_TLS_CS_RSA_WITH_AES_128_CBC_SHA, ticket, ticketlen, crand);
  r_test_tls_server_feed (server, ch, chlen);
  r_test_tls_hash_record (md, ch, chlen);
  if (lost) {
    r_queue_clear (qout, r_buffer_unref);
    r_test_tls_server_feed (server, ch, chlen);
  }

  /* resumed server flight: ServerHello, CCS (epoch 0), encrypted Finished
   * (epoch 1); no Certificate. */
  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpuint (parser.epoch, ==, 0);
  r_msg_digest_update (md, parser.fragment.data, parser.fragment.size);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &hello), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (hello.sidlen, ==, 0);    /* as in the ClientHello (RFC 5077 3.4) */
  r_assert (r_tls13_random_is_downgrade (hello.random));
  r_memcpy (srand, hello.random, sizeof (srand));
  {
    /* A fresh ticket is reissued on resume, so the ServerHello advertises a
     * session_ticket extension (RFC 5077 3.4). */
    RTLSHelloExt ext;
    RTLSError e;
    rboolean seen_st = FALSE;
    for (e = r_tls_hello_msg_extension_first (&hello, &ext); e == R_TLS_ERROR_OK;
        e = r_tls_hello_msg_extension_next (&hello, &ext))
      if (ext.type == R_TLS_EXT_TYPE_SESSION_TICKET)
        seen_st = TRUE;
    r_assert (seen_st);
  }

  /* The reissued NewSessionTicket (epoch 0) precedes the ChangeCipherSpec; fold
   * it into the transcript so the server Finished (and ours) cover it. */
  r_assert_cmpint (r_tls_parser_init_next (&parser, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpuint (parser.epoch, ==, 0);
  {
    RTLSHandshakeType hs;
    ruint32 l, lifetime;
    ruint16 mseq, nstlen;
    const ruint8 * nst;

    r_assert_cmpint (r_tls_parser_parse_handshake_full (&parser, &hs, &l, &mseq,
          NULL, NULL), ==, R_TLS_ERROR_OK);
    r_assert_cmphex (hs, ==, R_TLS_HANDSHAKE_TYPE_NEW_SESSION_TICKET);
    r_assert_cmpint (r_tls_parser_parse_new_session_ticket (&parser, &lifetime,
          &nst, &nstlen), ==, R_TLS_ERROR_OK);
    r_assert_cmpuint (nstlen, >, 0);
  }
  r_msg_digest_update (md, parser.fragment.data, parser.fragment.size);

  r_assert_cmpint (r_tls_1_2_prf_sha256 (kb, sizeof (kb), ms, 48,
        R_STR_WITH_SIZE_ARGS ("key expansion"),
        srand, sizeof (srand), crand, sizeof (crand), NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((ccipher = r_cipher_aes_128_cbc_new (kb + 40)), !=, NULL);
  r_assert_cmpptr ((chmac = r_hmac_new (R_MSG_DIGEST_TYPE_SHA1, kb, 20)), !=, NULL);
  r_assert_cmpptr ((scipher = r_cipher_aes_128_cbc_new (kb + 56)), !=, NULL);
  r_assert_cmpptr ((shmac = r_hmac_new (R_MSG_DIGEST_TYPE_SHA1, kb + 20, 20)), !=, NULL);

  hashsize = r_msg_digest_size (md);
  r_assert (r_msg_digest_get_data (md, hash, hashsize, NULL));
  r_assert_cmpint (r_tls_1_2_prf_sha256 (svd, sizeof (svd), ms, 48,
        R_STR_WITH_SIZE_ARGS ("server finished"), hash, hashsize, NULL), ==, R_TLS_ERROR_OK);

  r_assert_cmpint (r_tls_parser_init_next (&parser, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC);
  r_assert_cmpuint (parser.epoch, ==, 0);
  r_assert_cmpuint (parser.seqno, ==, lost ? 5 : 2);

  r_assert_cmpint (r_tls_parser_init_next (&parser, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpuint (parser.epoch, ==, 1);
  r_assert_cmpuint (parser.seqno, ==, lost ? 1 : 0);
  r_assert_cmpint (r_tls_parser_decrypt (&parser, scipher, shmac, FALSE, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_finished (&parser, &verify_data, &verify_size),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (verify_size, ==, 12);
  r_assert_cmpint (r_memcmp (verify_data, svd, verify_size), ==, 0);
  /* fold the server Finished so the client Finished covers it */
  r_msg_digest_update (md, parser.fragment.data, parser.fragment.size);
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);

  hashsize = r_msg_digest_size (md);
  r_assert (r_msg_digest_get_data (md, hash, hashsize, NULL));
  r_assert_cmpint (r_tls_1_2_prf_sha256 (vd, sizeof (vd), ms, 48,
        R_STR_WITH_SIZE_ARGS ("client finished"), hash, hashsize, NULL), ==, R_TLS_ERROR_OK);

  /* client ChangeCipherSpec (epoch 0) + encrypted Finished (epoch 1, msg_seq 1) */
  r_assert_cmpint (r_dtls_write_change_cipher (ccsbuf, sizeof (ccsbuf), &ccslen,
        R_TLS_VERSION_DTLS_1_2, 0, 1), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_dtls_write_handshake (finbuf, sizeof (finbuf), &finhs,
        R_TLS_VERSION_DTLS_1_2, R_TLS_HANDSHAKE_TYPE_FINISHED, sizeof (vd),
        1, 0, 1, 0, sizeof (vd)), ==, R_TLS_ERROR_OK);
  r_memcpy (finbuf + finhs, vd, sizeof (vd));
  r_assert_cmpptr ((plain = r_buffer_new_wrapped (R_MEM_FLAG_NONE, finbuf,
          finhs + sizeof (vd), finhs + sizeof (vd), 0, NULL, NULL)), !=, NULL);
  r_prng_fill (prng, iv, sizeof (iv));
  r_assert_cmpptr ((encbuf = r_dtls_encrypt_buffer (plain, ccipher, iv, chmac, FALSE)), !=, NULL);
  r_buffer_unref (plain);

  r_test_tls_server_feed (server, ccsbuf, ccslen);
  r_assert (r_tls_server_incoming_data (server, encbuf));
  r_buffer_unref (encbuf);

  r_hmac_free (chmac);
  r_hmac_free (shmac);
  r_crypto_cipher_unref (ccipher);
  r_crypto_cipher_unref (scipher);
  r_memclear_secure (kb, sizeof (kb));
  r_msg_digest_free (md);
}

static const rboolean r_test_dtls_resume_lost[] = { FALSE, TRUE };

/* End-to-end DTLS resumption: a full DTLS handshake issues a ticket, then a
 * second server sharing the key store resumes from it through the abbreviated
 * handshake (exercises the DTLS record-header transcript fold). */
RTEST_LOOP_F (rtlsserver, dtls_session_resume, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_resume_lost))
{
  RTLSParser parser = R_TLS_PARSER_INIT;
  RCryptoCipher * cipher = NULL;
  RHmac * hmac = NULL;
  RMsgDigest * hs_md = NULL;
  RBuffer * buf;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RTLSServer * srv2;
  ruint8 ms[48], * ticket = NULL;
  rsize ticketlen = 0;
  RTLSHandshakeType hs;
  ruint32 l;
  ruint16 msgseq;

  /* phase 1: full DTLS handshake issues a ticket */
  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server,
        fixture->ticket_keys), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_test_tls_server_incoming_data (pkt_dtls_client_hallo);

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));
  r_test_tls_dtls_client_complete (fixture->server, fixture->prng,
      pkt_dtls_client_hallo, sizeof (pkt_dtls_client_hallo), info.data, info.size,
      TRUE, FALSE, &cipher, &hmac, &hs_md, ms, NULL, NULL);
  r_buffer_unmap (buf, &info);
  r_buffer_unref (buf);
  r_assert (fixture->hs_done);

  /* capture the issued ticket from the server's 2nd flight */
  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpint (r_tls_parser_parse_handshake_full (&parser, &hs, &l,
        &msgseq, NULL, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmphex (hs, ==, R_TLS_HANDSHAKE_TYPE_NEW_SESSION_TICKET);
  {
    ruint32 lifetime;
    const ruint8 * tk;
    ruint16 tksz;

    r_assert_cmpint (r_tls_parser_parse_new_session_ticket (&parser, &lifetime,
          &tk, &tksz), ==, R_TLS_ERROR_OK);
    r_assert_cmpuint (tksz, >, 0);
    ticket = r_memdup (tk, tksz);
    ticketlen = tksz;
  }
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);
  r_msg_digest_free (hs_md);
  r_hmac_free (hmac);
  r_crypto_cipher_unref (cipher);

  /* phase 2: resume on a second server sharing the key store */
  fixture->hs_done = FALSE;
  r_queue_clear (&fixture->qout, r_buffer_unref);
  r_assert_cmpptr ((srv2 = r_test_tls_server_new_cfg (fixture)), !=, NULL);
  r_assert_cmpint (r_tls_server_set_session_ticket_keys (srv2, fixture->ticket_keys),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (srv2, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  r_test_tls_dtls_client_resume (srv2, fixture->prng, &fixture->qout, ms, ticket, ticketlen, r_test_dtls_resume_lost[__i]);
  r_assert (fixture->hs_done);
  r_assert_cmphex (r_tls_server_get_version (srv2), ==, R_TLS_VERSION_DTLS_1_2);

  r_free (ticket);
  r_tls_server_unref (srv2);
}
RTEST_END;

/* How r_test_tls_drive_bad_finished should break the client Finished. */
typedef enum {
  R_TEST_FIN_BAD_VERIFY,   /* valid record, wrong verify_data -> decrypt_error */
  R_TEST_FIN_BAD_MAC,      /* tampered ciphertext -> bad_record_mac */
} RTestFinBreak;

/* Drive a TLS 1.2 RSA handshake against @server up to the client Finished, then
 * send a deliberately broken Finished so the server emits the corresponding
 * fatal alert (asserted by the caller via the fixture's error callback). */
static void
r_test_tls_drive_bad_finished (RTLSServer * server, RPrng * prng, RQueue * qout,
    RTestFinBreak how)
{
  RCryptoKey * pk;
  RMsgDigest * md;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHelloMsg hello;
  RBuffer * buf, * plain, * enc;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RCryptoCipher * ccipher;
  RHmac * chmac;
  ruint8 ch[256], rec[128];
  ruint8 crand[R_TLS_HELLO_RANDOM_BYTES], srand[R_TLS_HELLO_RANDOM_BYTES];
  ruint8 pms[48], ms[48], kb[128], vd[12], iv[16], sh[64];
  ruint8 encpms[512], cke[512], fin[64], ccs[16];
  rsize chlen, hssz, enclen = sizeof (encpms), ckelen, finhs, ccslen, shlen;

  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);
  r_assert_cmpptr ((md = r_msg_digest_new_sha256 ()), !=, NULL);

  chlen = r_test_tls_build_client_hello (prng, ch, sizeof (ch),
      R_TLS_CS_RSA_WITH_AES_128_CBC_SHA, NULL, NULL, 0, crand);
  r_test_tls_server_feed (server, ch, chlen);
  r_test_tls_hash_record (md, ch, chlen);

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_msg_digest_update (md, parser.fragment.data, parser.fragment.size);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &hello), ==, R_TLS_ERROR_OK);
  r_memcpy (srand, hello.random, sizeof (srand));
  while (r_tls_parser_init_next (&parser, NULL) == R_TLS_ERROR_OK)
    r_msg_digest_update (md, parser.fragment.data, parser.fragment.size);
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);

  pms[0] = 0x03; pms[1] = 0x03;
  r_prng_fill (prng, pms + 2, sizeof (pms) - 2);
  r_assert_cmpint (r_crypto_key_encrypt (pk, prng, pms, sizeof (pms), encpms, &enclen),
      ==, R_CRYPTO_OK);
  r_assert_cmpint (r_tls_write_handshake (cke, sizeof (cke), &hssz, R_TLS_VERSION_TLS_1_2,
        R_TLS_HANDSHAKE_TYPE_CLIENT_KEY_EXCHANGE, (ruint16)(2 + enclen)), ==, R_TLS_ERROR_OK);
  r_store_be16 (cke + hssz, (ruint16)enclen);
  r_memcpy (cke + hssz + 2, encpms, enclen);
  ckelen = hssz + 2 + enclen;
  r_test_tls_hash_record (md, cke, ckelen);

  shlen = r_msg_digest_size (md);
  r_assert (r_msg_digest_get_data (md, sh, shlen, NULL));
  r_assert_cmpint (r_tls_1_2_prf_sha256 (ms, 48, pms, sizeof (pms),
        R_STR_WITH_SIZE_ARGS ("master secret"),
        crand, sizeof (crand), srand, sizeof (srand), NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_1_2_prf_sha256 (kb, sizeof (kb), ms, 48,
        R_STR_WITH_SIZE_ARGS ("key expansion"),
        srand, sizeof (srand), crand, sizeof (crand), NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_1_2_prf_sha256 (vd, sizeof (vd), ms, 48,
        R_STR_WITH_SIZE_ARGS ("client finished"), sh, shlen, NULL), ==, R_TLS_ERROR_OK);

  /* A wrong verify_data still MACs and decrypts cleanly, so the server reaches
   * the Finished check and rejects it with decrypt_error. */
  if (how == R_TEST_FIN_BAD_VERIFY)
    vd[0] ^= 0xff;

  r_assert_cmpptr ((ccipher = r_cipher_aes_128_cbc_new (kb + 40)), !=, NULL);
  r_assert_cmpptr ((chmac = r_hmac_new (R_MSG_DIGEST_TYPE_SHA1, kb, 20)), !=, NULL);
  r_assert_cmpint (r_tls_write_handshake (fin, sizeof (fin), &finhs, R_TLS_VERSION_TLS_1_2,
        R_TLS_HANDSHAKE_TYPE_FINISHED, sizeof (vd)), ==, R_TLS_ERROR_OK);
  r_memcpy (fin + finhs, vd, sizeof (vd));
  r_assert_cmpptr ((plain = r_buffer_new_wrapped (R_MEM_FLAG_NONE, fin,
          finhs + sizeof (vd), finhs + sizeof (vd), 0, NULL, NULL)), !=, NULL);
  r_prng_fill (prng, iv, sizeof (iv));
  r_assert_cmpptr ((enc = r_tls_encrypt_buffer (plain, 0, ccipher, iv, chmac, FALSE)), !=, NULL);
  r_buffer_unref (plain);

  r_assert_cmpint (r_tls_write_change_cipher (ccs, sizeof (ccs), &ccslen,
        R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);
  r_test_tls_server_feed (server, cke, ckelen);
  r_test_tls_server_feed (server, ccs, ccslen);

  r_assert (r_buffer_map (enc, &info, R_MEM_MAP_READ));
  r_assert_cmpuint (info.size, <=, sizeof (rec));
  r_memcpy (rec, info.data, info.size);
  /* Flipping a ciphertext byte breaks the record MAC -> bad_record_mac. */
  if (how == R_TEST_FIN_BAD_MAC)
    rec[info.size - 1] ^= 0xff;
  r_test_tls_server_feed (server, rec, info.size);
  r_buffer_unmap (enc, &info);
  r_buffer_unref (enc);

  r_hmac_free (chmac);
  r_crypto_cipher_unref (ccipher);
  r_memclear_secure (pms, sizeof (pms));
  r_memclear_secure (ms, sizeof (ms));
  r_memclear_secure (kb, sizeof (kb));
  r_msg_digest_free (md);
  r_crypto_key_unref (pk);
}

/* A client Finished that decrypts cleanly but carries the wrong verify_data is
 * a failed handshake cryptographic check -> decrypt_error (RFC 5246 7.2.2). */
RTEST_F (rtlsserver, tls_alert_finished_decrypt_error, RTEST_FAST)
{
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  r_test_tls_drive_bad_finished (fixture->server, fixture->prng, &fixture->qout,
      R_TEST_FIN_BAD_VERIFY);

  r_assert (fixture->got_error);
  r_assert (!fixture->hs_done);
  r_assert_cmpuint (fixture->last_alert, ==, R_TLS_ALERT_TYPE_DECRYPT_ERROR);
}
RTEST_END;

/* A TLS record that fails decryption / MAC is fatal: bad_record_mac. */
RTEST_F (rtlsserver, tls_alert_bad_record_mac, RTEST_FAST)
{
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  r_test_tls_drive_bad_finished (fixture->server, fixture->prng, &fixture->qout,
      R_TEST_FIN_BAD_MAC);

  r_assert (fixture->got_error);
  r_assert (!fixture->hs_done);
  r_assert_cmpuint (fixture->last_alert, ==, R_TLS_ALERT_TYPE_BAD_RECORD_MAC);
}
RTEST_END;

/* Unlike TLS, a DTLS record that fails decryption / MAC is silently discarded
 * and the association survives (RFC 6347 4.1.2.7): no alert, no error. */
RTEST_F (rtlsserver, dtls_bad_record_silently_discarded, RTEST_FAST)
{
  RCryptoCipher * cipher = NULL;
  RHmac * hmac = NULL;
  RMsgDigest * hs_md = NULL;
  RBuffer * buf;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  ruint8 ms[48];
  /* DTLS application_data record, epoch 1, seqno 1, with a 32-byte body that
   * is not a valid ciphertext under the negotiated keys. */
  ruint8 rec[13 + 32];

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_test_tls_server_incoming_data (pkt_dtls_client_hallo);

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));
  r_test_tls_dtls_client_complete (fixture->server, fixture->prng,
      pkt_dtls_client_hallo, sizeof (pkt_dtls_client_hallo), info.data, info.size,
      TRUE, FALSE, &cipher, &hmac, &hs_md, ms, NULL, NULL);
  r_buffer_unmap (buf, &info);
  r_buffer_unref (buf);
  r_assert (fixture->hs_done);
  r_msg_digest_free (hs_md);
  r_hmac_free (hmac);
  r_crypto_cipher_unref (cipher);

  /* Drain the server's flight, then feed the bogus epoch-1 record. */
  r_queue_clear (&fixture->qout, r_buffer_unref);
  r_memset (rec, 0, sizeof (rec));
  rec[0] = R_TLS_CONTENT_TYPE_APPLICATION_DATA;
  rec[1] = 0xfe; rec[2] = 0xfd;              /* DTLS 1.2 */
  rec[3] = 0x00; rec[4] = 0x01;              /* epoch 1 */
  rec[10] = 0x01;                            /* sequence number 1 (48-bit) */
  rec[11] = 0x00; rec[12] = 0x20;            /* length 32 */
  r_memset (rec + 13, 0xab, 32);             /* garbage ciphertext */
  r_test_tls_server_feed (fixture->server, rec, sizeof (rec));

  r_assert (!fixture->got_error);
  r_assert_cmpptr (r_test_tls_server_queue_agg (&fixture->qout), ==, NULL);

  r_memclear_secure (ms, sizeof (ms));
}
RTEST_END;

/* A record whose fragment length exceeds 2^14 + 2048 is rejected at the record
 * layer with a fatal record_overflow (RFC 5246 6.2.3, 7.2.2). */
RTEST_F (rtlsserver, tls_alert_record_overflow, RTEST_FAST)
{
  /* TLS 1.2 handshake record header claiming a 0x4801-byte fragment. */
  static const ruint8 pkt[] = { 0x16, 0x03, 0x03, 0x48, 0x01 };
  RBuffer * buf;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSAlertLevel alevel;
  RTLSAlertType atype;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  /* A record-layer framing failure is fatal, so incoming_data reports it. */
  r_assert_cmpptr ((buf = r_buffer_new_wrapped (R_MEM_FLAG_NONE, (rpointer)pkt,
          sizeof (pkt), sizeof (pkt), 0, NULL, NULL)), !=, NULL);
  r_assert (!r_tls_server_incoming_data (fixture->server, buf));
  r_buffer_unref (buf);

  r_assert (fixture->got_error);
  r_assert_cmpuint (fixture->last_alert, ==, R_TLS_ALERT_TYPE_RECORD_OVERFLOW);

  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_ALERT);
  r_assert_cmpint (r_tls_parser_parse_alert (&parser, &alevel, &atype), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (alevel, ==, R_TLS_ALERT_LEVEL_FATAL);
  r_assert_cmpuint (atype, ==, R_TLS_ALERT_TYPE_RECORD_OVERFLOW);
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);
}
RTEST_END;

/* How the in-test mTLS client presents its certificate. */
typedef enum {
  R_TEST_MTLS_CERT,    /* send a real client Certificate + CertificateVerify */
  R_TEST_MTLS_EMPTY,   /* send an empty Certificate (no CertificateVerify) */
} RTestMtlsCert;

/* Drive a full TLS 1.2 RSA handshake presenting a client certificate, so the
 * server's mutual-TLS path runs. @certmode picks a real or empty client
 * Certificate; @tamper_cv flips a byte of the CertificateVerify signature. The
 * caller inspects the fixture (hs_done / got_error / last_alert). */
static void
r_test_tls_client_mtls (RTLSServer * server, RPrng * prng, RQueue * qout,
    RTestMtlsCert certmode, rboolean tamper_cv)
{
  RCryptoKey * pk;
  RCryptoCert * clientcert = NULL;
  RBuffer * certder = NULL;
  RMsgDigest * md;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHelloMsg hello;
  RBuffer * buf, * plain, * enc;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RCryptoCipher * ccipher;
  RHmac * chmac;
  ruint8 ch[256];
  ruint8 crand[R_TLS_HELLO_RANDOM_BYTES], srand[R_TLS_HELLO_RANDOM_BYTES];
  ruint8 pms[48], kb[128], vd[12], iv[16], sh[64], sig[512];
  ruint8 encpms[512], certmsg[2048], cke[512], cvmsg[600], fin[64], ccs[16];
  rsize chlen, hssz, enclen = sizeof (encpms), ckelen, finhs, ccslen, shlen;
  rsize sigsize = sizeof (sig);

  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);
  r_assert_cmpptr ((md = r_msg_digest_new_sha256 ()), !=, NULL);

  chlen = r_test_tls_build_client_hello (prng, ch, sizeof (ch),
      R_TLS_CS_RSA_WITH_AES_128_CBC_SHA, NULL, NULL, 0, crand);
  r_test_tls_server_feed (server, ch, chlen);
  r_test_tls_hash_record (md, ch, chlen);

  /* server flight: ServerHello + Certificate + CertificateRequest + HelloDone */
  r_assert_cmpptr ((buf = r_test_tls_server_queue_agg (qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_msg_digest_update (md, parser.fragment.data, parser.fragment.size);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &hello), ==, R_TLS_ERROR_OK);
  r_memcpy (srand, hello.random, sizeof (srand));
  while (r_tls_parser_init_next (&parser, NULL) == R_TLS_ERROR_OK)
    r_msg_digest_update (md, parser.fragment.data, parser.fragment.size);
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);

  /* Client Certificate (before ClientKeyExchange). */
  {
    const ruint8 * der = NULL;
    rsize dersize = 0, hs;
    ruint8 cbody[2048];
    rsize cbodylen = sizeof (cbody), certmsglen;

    if (certmode == R_TEST_MTLS_CERT) {
      r_assert_cmpptr ((clientcert = r_pem_parse_cert_from_data (testcertpem, -1)), !=, NULL);
      r_assert_cmpptr ((certder = r_crypto_cert_get_data_buffer (clientcert)), !=, NULL);
      r_assert (r_buffer_map (certder, &info, R_MEM_MAP_READ));
      der = info.data; dersize = info.size;
    }
    r_assert_cmpint (r_tls_write_hs_certificate (cbody, sizeof (cbody), &cbodylen,
          der, dersize), ==, R_TLS_ERROR_OK);
    if (certder != NULL) r_buffer_unmap (certder, &info);
    r_assert_cmpint (r_tls_write_handshake (certmsg, sizeof (certmsg), &hs,
          R_TLS_VERSION_TLS_1_2, R_TLS_HANDSHAKE_TYPE_CERTIFICATE, (ruint16)cbodylen),
        ==, R_TLS_ERROR_OK);
    r_memcpy (certmsg + hs, cbody, cbodylen);
    certmsglen = hs + cbodylen;
    r_test_tls_server_feed (server, certmsg, certmsglen);
    r_test_tls_hash_record (md, certmsg, certmsglen);
  }

  /* ClientKeyExchange */
  pms[0] = 0x03; pms[1] = 0x03;
  r_prng_fill (prng, pms + 2, sizeof (pms) - 2);
  r_assert_cmpint (r_crypto_key_encrypt (pk, prng, pms, sizeof (pms), encpms, &enclen),
      ==, R_CRYPTO_OK);
  r_assert_cmpint (r_tls_write_handshake (cke, sizeof (cke), &hssz, R_TLS_VERSION_TLS_1_2,
        R_TLS_HANDSHAKE_TYPE_CLIENT_KEY_EXCHANGE, (ruint16)(2 + enclen)), ==, R_TLS_ERROR_OK);
  r_store_be16 (cke + hssz, (ruint16)enclen);
  r_memcpy (cke + hssz + 2, encpms, enclen);
  ckelen = hssz + 2 + enclen;
  r_test_tls_server_feed (server, cke, ckelen);
  r_test_tls_hash_record (md, cke, ckelen);

  /* master secret + key block (legacy seed; the ClientHello offered no EMS).
   * The client Finished verify_data must cover CertificateVerify, so it is
   * computed at the end of this block, after that message is folded. */
  {
    ruint8 ms[48];
    r_assert_cmpint (r_tls_1_2_prf_sha256 (ms, sizeof (ms), pms, sizeof (pms),
          R_STR_WITH_SIZE_ARGS ("master secret"),
          crand, sizeof (crand), srand, sizeof (srand), NULL), ==, R_TLS_ERROR_OK);
    r_assert_cmpint (r_tls_1_2_prf_sha256 (kb, sizeof (kb), ms, sizeof (ms),
          R_STR_WITH_SIZE_ARGS ("key expansion"),
          srand, sizeof (srand), crand, sizeof (crand), NULL), ==, R_TLS_ERROR_OK);

    /* CertificateVerify (after CKE): sign the transcript through CKE. */
    if (certmode == R_TEST_MTLS_CERT) {
      ruint8 cvhash[64];
      rsize cvhashlen = r_msg_digest_size (md), hs, cvbodylen;
      ruint8 cvbody[600];

      r_assert (r_msg_digest_get_data (md, cvhash, cvhashlen, NULL));
      r_assert_cmpint (r_crypto_key_sign (pk, prng, R_MSG_DIGEST_TYPE_SHA256,
            cvhash, cvhashlen, sig, &sigsize), ==, R_CRYPTO_OK);
      if (tamper_cv)
        sig[0] ^= 0xff;
      cvbodylen = sizeof (cvbody);
      r_assert_cmpint (r_tls_write_hs_certificate_verify (cvbody, sizeof (cvbody),
            &cvbodylen, R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA256, sig, (ruint16)sigsize),
          ==, R_TLS_ERROR_OK);
      r_assert_cmpint (r_tls_write_handshake (cvmsg, sizeof (cvmsg), &hs,
            R_TLS_VERSION_TLS_1_2, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_VERIFY,
            (ruint16)cvbodylen), ==, R_TLS_ERROR_OK);
      r_memcpy (cvmsg + hs, cvbody, cvbodylen);
      r_test_tls_server_feed (server, cvmsg, hs + cvbodylen);
      r_test_tls_hash_record (md, cvmsg, hs + cvbodylen);
    }

    /* client Finished over the full transcript */
    shlen = r_msg_digest_size (md);
    r_assert (r_msg_digest_get_data (md, sh, shlen, NULL));
    r_assert_cmpint (r_tls_1_2_prf_sha256 (vd, sizeof (vd), ms, sizeof (ms),
          R_STR_WITH_SIZE_ARGS ("client finished"), sh, shlen, NULL), ==, R_TLS_ERROR_OK);
    r_memclear_secure (ms, sizeof (ms));
  }

  r_assert_cmpptr ((ccipher = r_cipher_aes_128_cbc_new (kb + 40)), !=, NULL);
  r_assert_cmpptr ((chmac = r_hmac_new (R_MSG_DIGEST_TYPE_SHA1, kb, 20)), !=, NULL);
  r_assert_cmpint (r_tls_write_handshake (fin, sizeof (fin), &finhs, R_TLS_VERSION_TLS_1_2,
        R_TLS_HANDSHAKE_TYPE_FINISHED, sizeof (vd)), ==, R_TLS_ERROR_OK);
  r_memcpy (fin + finhs, vd, sizeof (vd));
  r_assert_cmpptr ((plain = r_buffer_new_wrapped (R_MEM_FLAG_NONE, fin,
          finhs + sizeof (vd), finhs + sizeof (vd), 0, NULL, NULL)), !=, NULL);
  r_prng_fill (prng, iv, sizeof (iv));
  r_assert_cmpptr ((enc = r_tls_encrypt_buffer (plain, 0, ccipher, iv, chmac, FALSE)), !=, NULL);
  r_buffer_unref (plain);

  r_assert_cmpint (r_tls_write_change_cipher (ccs, sizeof (ccs), &ccslen,
        R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);
  r_test_tls_server_feed (server, ccs, ccslen);
  r_assert (r_buffer_map (enc, &info, R_MEM_MAP_READ));
  r_test_tls_server_feed (server, info.data, info.size);
  r_buffer_unmap (enc, &info);
  r_buffer_unref (enc);

  r_hmac_free (chmac);
  r_crypto_cipher_unref (ccipher);
  if (certder != NULL) r_buffer_unref (certder);
  if (clientcert != NULL) r_crypto_cert_unref (clientcert);
  r_memclear_secure (pms, sizeof (pms));
  r_memclear_secure (kb, sizeof (kb));
  r_msg_digest_free (md);
  r_crypto_key_unref (pk);
}

/* REQUIRE mode, client presents a valid cert: the handshake completes, the
 * verify_cert callback saw the chain, and get_peer_cert returns the leaf. */
RTEST_F (rtlsserver, tls_mtls_require_roundtrip, RTEST_FAST)
{
  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        R_TLS_CLIENT_CERT_MODE_REQUIRE), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  r_test_tls_client_mtls (fixture->server, fixture->prng, &fixture->qout,
      R_TEST_MTLS_CERT, FALSE);

  r_assert (fixture->hs_done);
  r_assert (!fixture->got_error);
  r_assert_cmpuint (fixture->peer_cert_seen, ==, 1);
  r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), !=, NULL);
}
RTEST_END;

/* REQUEST mode, client sends an empty Certificate: the handshake completes
 * unauthenticated and there is no peer cert. */
RTEST_F (rtlsserver, tls_mtls_request_no_cert, RTEST_FAST)
{
  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        R_TLS_CLIENT_CERT_MODE_REQUEST), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  r_test_tls_client_mtls (fixture->server, fixture->prng, &fixture->qout,
      R_TEST_MTLS_EMPTY, FALSE);

  r_assert (fixture->hs_done);
  r_assert (!fixture->got_error);
  r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), ==, NULL);
}
RTEST_END;

/* REQUIRE mode, client sends an empty Certificate: fatal handshake_failure. */
RTEST_F (rtlsserver, tls_mtls_require_no_cert, RTEST_FAST)
{
  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        R_TLS_CLIENT_CERT_MODE_REQUIRE), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  r_test_tls_client_mtls (fixture->server, fixture->prng, &fixture->qout,
      R_TEST_MTLS_EMPTY, FALSE);

  r_assert (!fixture->hs_done);
  r_assert (fixture->got_error);
  r_assert_cmpuint (fixture->last_alert, ==, R_TLS_ALERT_TYPE_HANDSHAKE_FAILURE);
}
RTEST_END;

/* A CertificateVerify whose signature does not check out is a failed handshake
 * cryptographic operation: decrypt_error. */
RTEST_F (rtlsserver, tls_mtls_bad_certificate_verify, RTEST_FAST)
{
  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        R_TLS_CLIENT_CERT_MODE_REQUIRE), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  r_test_tls_client_mtls (fixture->server, fixture->prng, &fixture->qout,
      R_TEST_MTLS_CERT, TRUE);

  r_assert (!fixture->hs_done);
  r_assert (fixture->got_error);
  r_assert_cmpuint (fixture->last_alert, ==, R_TLS_ALERT_TYPE_DECRYPT_ERROR);
}
RTEST_END;

/* When the verify_cert callback rejects the chain, the server aborts with
 * bad_certificate. */
RTEST_F (rtlsserver, tls_mtls_verify_cert_rejects, RTEST_FAST)
{
  fixture->reject_peer_cert = TRUE;
  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        R_TLS_CLIENT_CERT_MODE_REQUIRE), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  r_test_tls_client_mtls (fixture->server, fixture->prng, &fixture->qout,
      R_TEST_MTLS_CERT, FALSE);

  r_assert (!fixture->hs_done);
  r_assert (fixture->got_error);
  r_assert_cmpuint (fixture->peer_cert_seen, ==, 1);
  r_assert_cmpuint (fixture->last_alert, ==, R_TLS_ALERT_TYPE_BAD_CERTIFICATE);
}
RTEST_END;

/* Build a minimal TLS 1.2 ClientHello offering only the ECDHE_RSA suite and a
 * single supported_group, with uncompressed ec_point_formats. The 32-byte
 * client random is copied to @clirandom for later signature verification. */
static rsize
r_test_tls_build_ecdhe_client_hello (RPrng * prng, RTLSSupportedGroup group,
    ruint8 * clirandom, ruint8 * out, rsize outsz)
{
  ruint8 body[128];
  ruint8 * p = body;
  ruint8 * extlenp;
  rsize bodylen, hs;

  *p++ = 0x03; *p++ = 0x03;                  /* client_version TLS 1.2 */
  r_prng_fill (prng, p, R_TLS_HELLO_RANDOM_BYTES);
  r_memcpy (clirandom, p, R_TLS_HELLO_RANDOM_BYTES);
  p += R_TLS_HELLO_RANDOM_BYTES;
  *p++ = 0;                                  /* session id length */
  r_store_be16 (p, sizeof (ruint16)); p += 2;
  r_store_be16 (p, (ruint16)R_TLS_CS_ECDHE_RSA_WITH_AES_128_CBC_SHA256); p += 2;
  *p++ = 1; *p++ = 0;                        /* compression: null */
  extlenp = p; p += 2;                       /* extensions length placeholder */
  /* supported_groups: one named group */
  r_store_be16 (p, (ruint16)R_TLS_EXT_TYPE_SUPPORTED_GROUPS); p += 2;
  r_store_be16 (p, 2 + sizeof (ruint16)); p += 2;
  r_store_be16 (p, sizeof (ruint16)); p += 2;
  r_store_be16 (p, (ruint16)group); p += 2;
  /* ec_point_formats: uncompressed */
  r_store_be16 (p, (ruint16)R_TLS_EXT_TYPE_EC_POINT_FORMATS); p += 2;
  r_store_be16 (p, 2); p += 2;
  *p++ = 1; *p++ = R_TLS_EC_POINT_FORMAT_UNCOMPRESSED;
  r_store_be16 (extlenp, (ruint16)(p - (extlenp + 2)));
  bodylen = (rsize)(p - body);

  r_assert_cmpint (r_tls_write_handshake (out, outsz, &hs, R_TLS_VERSION_TLS_1_2,
        R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO, (ruint16)bodylen), ==, R_TLS_ERROR_OK);
  r_memcpy (out + hs, body, bodylen);
  return hs + bodylen;
}

/* Drive the server through the ECDHE flight with a hand-built ClientHello and
 * independently verify the ServerKeyExchange signature against the server's
 * own certificate -- this validates the server's SKE format and signing
 * without relying on the rlib client. Runs for the given named group/curve. */
static void
r_test_tls_server_ecdhe_ske (RTEST_FIXTURE_STRUCT (rtlsserver) * fixture,
    RTLSSupportedGroup group, rsize expected_pointlen)
{
  RTLSParser parser = R_TLS_PARSER_INIT;
  RBuffer * flight;
  ruint8 ch[256];
  ruint8 clirandom[R_TLS_HELLO_RANDOM_BYTES];
  ruint8 servrandom[R_TLS_HELLO_RANDOM_BYTES] = { 0 };
  ruint8 tbs[2 * R_TLS_HELLO_RANDOM_BYTES + 4 + 65];
  ruint8 hash[64];
  rsize chlen, tbslen = 0, hashsize;
  RCryptoCert * leaf;
  RCryptoKey * pub;
  RMsgDigest * md;
  RTLSEcCurveType curve_type;
  RTLSSupportedGroup named_curve;
  const ruint8 * point, * sig, * signed_params;
  ruint8 pointlen;
  RTLSSignatureScheme scheme;
  ruint16 sigsize;
  rsize signed_params_len;
  RTLSCertificate tlscert = R_TLS_CERTIFICATE_INIT;
  RTLSHandshakeType hs;
  ruint32 l;

  fixture->prefer_ecdhe = TRUE;
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  chlen = r_test_tls_build_ecdhe_client_hello (fixture->prng, group, clirandom,
      ch, sizeof (ch));
  r_test_tls_server_feed (fixture->server, ch, chlen);
  r_assert (!fixture->got_error);

  r_assert_cmpptr ((flight = r_test_tls_server_queue_agg (&fixture->qout)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, flight), ==, R_TLS_ERROR_OK);

  /* ServerHello -> server random + negotiated suite. */
  {
    RTLSHelloMsg msg;
    r_assert_cmpint (r_tls_parser_parse_hello (&parser, &msg), ==, R_TLS_ERROR_OK);
    r_assert_cmphex (r_tls_hello_msg_cipher_suite (&msg, 0), ==,
        R_TLS_CS_ECDHE_RSA_WITH_AES_128_CBC_SHA256);
    r_memcpy (servrandom, msg.random, R_TLS_HELLO_RANDOM_BYTES);
  }

  /* Certificate -> leaf public key for verification. */
  r_assert_cmpint (r_tls_parser_init_next (&parser, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_handshake_full (&parser, &hs, &l, NULL, NULL, NULL),
      ==, R_TLS_ERROR_OK);
  r_assert_cmphex (hs, ==, R_TLS_HANDSHAKE_TYPE_CERTIFICATE);
  r_assert_cmpint (r_tls_parser_parse_certificate_next (&parser, &tlscert), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((leaf = r_tls_certificate_get_cert (&tlscert)), !=, NULL);
  r_assert_cmpptr ((pub = r_crypto_cert_get_public_key (leaf)), !=, NULL);

  /* ServerKeyExchange -> parse + verify signature. */
  r_assert_cmpint (r_tls_parser_init_next (&parser, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_handshake_full (&parser, &hs, &l, NULL, NULL, NULL),
      ==, R_TLS_ERROR_OK);
  r_assert_cmphex (hs, ==, R_TLS_HANDSHAKE_TYPE_SERVER_KEY_EXCHANGE);
  r_assert_cmpint (r_tls_parser_parse_server_key_exchange_ecdhe (&parser, &curve_type,
        &named_curve, &point, &pointlen, &scheme, &sig, &sigsize,
        &signed_params, &signed_params_len), ==, R_TLS_ERROR_OK);
  r_assert_cmphex (curve_type, ==, R_TLS_EC_TYPE_NAMED_CURVE);
  r_assert_cmphex (named_curve, ==, group);
  r_assert_cmpuint (pointlen, ==, expected_pointlen);
  r_assert_cmphex (scheme, ==, R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA256);

  r_memcpy (tbs + tbslen, clirandom, R_TLS_HELLO_RANDOM_BYTES); tbslen += R_TLS_HELLO_RANDOM_BYTES;
  r_memcpy (tbs + tbslen, servrandom, R_TLS_HELLO_RANDOM_BYTES); tbslen += R_TLS_HELLO_RANDOM_BYTES;
  r_memcpy (tbs + tbslen, signed_params, signed_params_len); tbslen += signed_params_len;

  r_assert_cmpptr ((md = r_sha256_new ()), !=, NULL);
  r_msg_digest_update (md, tbs, tbslen);
  hashsize = r_msg_digest_size (md);
  r_assert (r_msg_digest_get_data (md, hash, hashsize, NULL));
  r_msg_digest_free (md);

  r_assert_cmpint (r_crypto_key_verify (pub, R_MSG_DIGEST_TYPE_SHA256, hash, hashsize,
        sig, sigsize), ==, R_CRYPTO_OK);

  /* A flipped signature byte must fail to verify. */
  {
    ruint8 * bad = r_alloca (sigsize);
    r_memcpy (bad, sig, sigsize);
    bad[0] ^= 0xff;
    r_assert_cmpint (r_crypto_key_verify (pub, R_MSG_DIGEST_TYPE_SHA256, hash, hashsize,
          bad, sigsize), !=, R_CRYPTO_OK);
  }

  /* ServerHelloDone closes the flight. */
  r_assert_cmpint (r_tls_parser_init_next (&parser, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_handshake_full (&parser, &hs, &l, NULL, NULL, NULL),
      ==, R_TLS_ERROR_OK);
  r_assert_cmphex (hs, ==, R_TLS_HANDSHAKE_TYPE_SERVER_HELLO_DONE);

  r_crypto_key_unref (pub);
  r_crypto_cert_unref (leaf);
  r_tls_parser_clear (&parser);
  r_buffer_unref (flight);
}

RTEST_F (rtlsserver, ecdhe_ske_secp256r1, RTEST_FAST)
{
  /* secp256r1 SEC 1 uncompressed point: 0x04 || X(32) || Y(32) = 65 bytes. */
  r_test_tls_server_ecdhe_ske (fixture, R_TLS_SUPPORTED_GROUP_SECP256R1, 65);
}
RTEST_END;

RTEST_F (rtlsserver, ecdhe_ske_x25519, RTEST_FAST)
{
  /* x25519 raw u-coordinate: 32 bytes. */
  r_test_tls_server_ecdhe_ske (fixture, R_TLS_SUPPORTED_GROUP_X25519, 32);
}
RTEST_END;
