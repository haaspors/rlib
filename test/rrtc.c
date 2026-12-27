#include <rlib/rrtc.h>
#include <rlib/rcrypto.h>
#include <rlib/rnet.h>
#include "failprng.h"
#include "needs.h"
#include "icehops.h"
#include "oomhook.h"

static const rchar pemcert[] =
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

static const rchar pempk[] =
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

typedef struct {
  RRtcSession * session;
  RRtcIceTransport * ice;
  RRtcCryptoTransport * crypto;
  RRtcRtpReceiver * recv;
  RRtcRtpSender * send;

  RQueue rtp;
  RQueue rtcp;
  RQueue send_rtcp; /* RTCP delivered to our sender side */

  ruint recv_ready, recv_closed;
  ruint send_ready, send_closed;
} TestRtcCtx;

RTEST_FIXTURE_STRUCT (rrtc)
{
  RPrng * prng;
  REvLoop * loop;

  TestRtcCtx alice;
  TestRtcCtx bob;
};

static void
test_rtc_recv_ready (rpointer data, rpointer ctx)
{
  TestRtcCtx * rtc;
  if (R_UNLIKELY ((rtc = data) == NULL)) return;

  r_assert_cmpptr (rtc->recv, ==, ctx);
  rtc->recv_ready++;
}

static void
test_rtc_recv_close (rpointer data, rpointer ctx)
{
  TestRtcCtx * rtc;
  if (R_UNLIKELY ((rtc = data) == NULL)) return;

  r_assert_cmpptr (rtc->recv, ==, ctx);
  rtc->recv_closed++;
}

static void
test_rtc_recv_rtp (rpointer data, RBuffer * buf, rpointer ctx)
{
  TestRtcCtx * rtc;
  if (R_UNLIKELY ((rtc = data) == NULL)) return;

  r_assert_cmpptr (rtc->recv, ==, ctx);
  r_queue_push (&rtc->rtp, r_buffer_ref (buf));
}

static void
test_rtc_recv_rtcp (rpointer data, RBuffer * buf, rpointer ctx)
{
  TestRtcCtx * rtc;
  if (R_UNLIKELY ((rtc = data) == NULL)) return;

  r_assert_cmpptr (rtc->recv, ==, ctx);
  r_queue_push (&rtc->rtcp, r_buffer_ref (buf));
}

static void
test_rtc_send_ready (rpointer data, rpointer ctx)
{
  TestRtcCtx * rtc;
  if (R_UNLIKELY ((rtc = data) == NULL)) return;

  r_assert_cmpptr (rtc->send, ==, ctx);
  rtc->send_ready++;
}

static void
test_rtc_send_close (rpointer data, rpointer ctx)
{
  TestRtcCtx * rtc;
  if (R_UNLIKELY ((rtc = data) == NULL)) return;

  r_assert_cmpptr (rtc->send, ==, ctx);
  rtc->send_closed++;
}

static void
test_rtc_send_rtcp (rpointer data, RBuffer * buf, rpointer ctx)
{
  TestRtcCtx * rtc;
  if (R_UNLIKELY ((rtc = data) == NULL)) return;

  r_assert_cmpptr (rtc->send, ==, ctx);
  r_queue_push (&rtc->send_rtcp, r_buffer_ref (buf));
}

static void
test_rtc_ctx_init (TestRtcCtx * ctx, RPrng * prng, RRtcIceTransport * ice)
{
  RRtcCryptoTransport * crypto;
  const RRtcRtpReceiverCallbacks recv_cbs = {
    test_rtc_recv_ready,
    test_rtc_recv_close,
    test_rtc_recv_rtp,
    test_rtc_recv_rtcp,
  };
  const RRtcRtpSenderCallbacks send_cbs = {
    test_rtc_send_ready,
    test_rtc_send_close,
    test_rtc_send_rtcp,
  };

  r_memset (ctx, 0, sizeof (*ctx));
  r_assert_cmpptr ((ctx->session = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((crypto = r_rtc_session_create_raw_transport (ctx->session, ice)), !=, NULL);
  r_assert_cmpptr ((ctx->send = r_rtc_session_create_rtp_sender (ctx->session,
          R_STR_WITH_SIZE_ARGS ("audio"), &send_cbs, ctx, NULL,
          crypto, crypto)), !=, NULL);
  r_assert_cmpptr ((ctx->recv = r_rtc_session_create_rtp_receiver (ctx->session,
          R_STR_WITH_SIZE_ARGS ("audio"), &recv_cbs, ctx, NULL,
          crypto, crypto)), !=, NULL);
  ctx->crypto = crypto; /* keep the ref for close()-driven teardown tests */
  ctx->ice = r_rtc_ice_transport_ref (ice);

  r_queue_init (&ctx->rtp);
  r_queue_init (&ctx->rtcp);
  r_queue_init (&ctx->send_rtcp);
}

static void
test_rtc_ctx_clear (TestRtcCtx * ctx)
{
  r_rtc_rtp_sender_unref (ctx->send);
  r_rtc_rtp_receiver_unref (ctx->recv);
  r_rtc_crypto_transport_unref (ctx->crypto);
  r_rtc_ice_transport_unref (ctx->ice);
  r_rtc_session_unref (ctx->session);

  r_queue_clear (&ctx->rtp, r_buffer_unref);
  r_queue_clear (&ctx->rtcp, r_buffer_unref);
  r_queue_clear (&ctx->send_rtcp, r_buffer_unref);
}

RTEST_FIXTURE_SETUP (rrtc)
{
  RRtcIceTransport * a, * b;

  r_assert_cmpptr ((fixture->prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((fixture->loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpint (r_rtc_ice_transport_create_fake_pair (&a, &b), ==, R_RTC_OK);
  test_rtc_ctx_init (&fixture->alice, fixture->prng, a);
  test_rtc_ctx_init (&fixture->bob, fixture->prng, b);
  r_rtc_ice_transport_unref (a);
  r_rtc_ice_transport_unref (b);
}

RTEST_FIXTURE_TEARDOWN (rrtc)
{
  test_rtc_ctx_clear (&fixture->alice);
  test_rtc_ctx_clear (&fixture->bob);
  r_prng_unref (fixture->prng);
  r_ev_loop_unref (fixture->loop);
}


RTEST (rrtc_session, new, RTEST_FAST)
{
  RRtcSession * session;
  RPrng * prng;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);

  r_assert_cmpptr (r_rtc_session_new (NULL), ==, NULL);
  r_assert_cmpptr ((session = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr (r_rtc_session_get_id (session), !=, NULL);
  r_rtc_session_unref (session);

  r_assert_cmpptr ((session = r_rtc_session_new_full ("test", -1, prng)), !=, NULL);
  r_assert_cmpstr (r_rtc_session_get_id (session), ==, "test");
  r_rtc_session_unref (session);

  r_prng_unref (prng);
}
RTEST_END;

RTEST (rrtc_session, failing_prng, RTEST_FAST)
{
  RPrng * prng;
  RFailPrng fail;
  RRtcSession * session;
  rsize draws;

  for (draws = 0, session = NULL; session == NULL; draws++) {
    r_assert_cmpptr ((prng = r_fail_prng_new (&fail, draws, TRUE)), !=, NULL);
    session = r_rtc_session_new (prng);
    r_assert_cmpint (session != NULL, ==, fail.failed == 0);
    r_prng_unref (prng);
  }
  r_assert_cmpuint (draws, >, 1);
  r_assert_cmpuint (r_strlen (r_rtc_session_get_id (session)), ==, 64);
  r_rtc_session_unref (session);

  /* A session that is given its id doesn't need one made, but an ICE transport
   * needs a tie-breaker. */
  r_assert_cmpptr ((prng = r_fail_prng_new (&fail, 0, FALSE)), !=, NULL);
  r_assert_cmpptr ((session = r_rtc_session_new_full ("test", -1, prng)), !=, NULL);
  r_assert_cmpptr (r_rtc_session_create_ice_transport (session,
        R_STR_WITH_SIZE_ARGS ("ufrag"), R_STR_WITH_SIZE_ARGS ("pwd")), ==, NULL);
  r_rtc_session_unref (session);
  r_prng_unref (prng);
}
RTEST_END;

RTEST (rrtc, create_ice_transport, RTEST_FAST)
{
  RPrng * prng;
  RRtcSession * session;
  RRtcIceTransport * ice;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((session = r_rtc_session_new (prng)), !=, NULL);

  r_assert_cmpptr (r_rtc_session_create_ice_transport (session,
        NULL, 0, NULL, 0), ==, NULL);
  r_assert_cmpptr (r_rtc_session_create_ice_transport (session,
        R_STR_WITH_SIZE_ARGS ("joe"), NULL, 0), ==, NULL);
  r_assert_cmpptr (r_rtc_session_create_ice_transport (session,
        NULL, 0, R_STR_WITH_SIZE_ARGS ("pwd")), ==, NULL);
  r_assert_cmpptr (r_rtc_session_create_ice_transport (session,
        R_STR_WITH_SIZE_ARGS ("joe"), "pwd", 0), ==, NULL);
  r_assert_cmpptr (r_rtc_session_create_ice_transport (session,
        "joe", 0, R_STR_WITH_SIZE_ARGS ("pwd")), ==, NULL);

  r_assert_cmpptr ((ice = r_rtc_session_create_ice_transport (session,
        R_STR_WITH_SIZE_ARGS ("joe"), R_STR_WITH_SIZE_ARGS ("pwd"))), !=, NULL);
  r_rtc_ice_transport_unref (ice);

  r_rtc_session_unref (session);
  r_prng_unref (prng);
}
RTEST_END;

typedef struct {
  RRtcSession * session;
  RRtcIceTransport * ice;
  RCryptoCert * cert;
  RCryptoKey * pk;
  RRtcCryptoTransport * crypto;
} TestRtcCreateCtx;

static rboolean
test_rtc_create_ice (TestRtcCreateCtx * ctx)
{
  RRtcIceTransport * ice = r_rtc_session_create_ice_transport (ctx->session,
      R_STR_WITH_SIZE_ARGS ("jane"), R_STR_WITH_SIZE_ARGS ("pwd"));
  if (ice != NULL)
    r_rtc_ice_transport_unref (ice);
  return ice != NULL;
}

static rboolean
test_rtc_create_crypto (RRtcCryptoTransport * crypto)
{
  if (crypto != NULL)
    r_rtc_crypto_transport_unref (crypto);
  return crypto != NULL;
}

static rboolean
test_rtc_create_dtls_server (TestRtcCreateCtx * ctx)
{
  return test_rtc_create_crypto (r_rtc_session_create_dtls_transport (ctx->session,
        ctx->ice, R_RTC_CRYPTO_ROLE_SERVER, ctx->cert, ctx->pk));
}

static rboolean
test_rtc_create_dtls_client (TestRtcCreateCtx * ctx)
{
  return test_rtc_create_crypto (r_rtc_session_create_dtls_transport (ctx->session,
        ctx->ice, R_RTC_CRYPTO_ROLE_CLIENT, ctx->cert, ctx->pk));
}

static rboolean
test_rtc_create_raw (TestRtcCreateCtx * ctx)
{
  return test_rtc_create_crypto (r_rtc_session_create_raw_transport (ctx->session, ctx->ice));
}

static rboolean
test_rtc_create_transceiver (TestRtcCreateCtx * ctx)
{
  static const RRtcRtpReceiverCallbacks rcbs = {
    test_rtc_recv_ready, test_rtc_recv_close, test_rtc_recv_rtp, test_rtc_recv_rtcp,
  };
  static const RRtcRtpSenderCallbacks scbs = {
    test_rtc_send_ready, test_rtc_send_close, test_rtc_send_rtcp,
  };
  RRtcRtpTransceiver * t = r_rtc_session_create_rtp_transceiver (ctx->session,
      R_STR_WITH_SIZE_ARGS ("audio"), &rcbs, &scbs, NULL, NULL, ctx->crypto, ctx->crypto);
  if (t != NULL)
    r_rtc_rtp_transceiver_unref (t);
  return t != NULL;
}

static rboolean (* const test_rtc_creates[]) (TestRtcCreateCtx *) = {
  test_rtc_create_ice, test_rtc_create_dtls_server, test_rtc_create_dtls_client,
  test_rtc_create_raw, test_rtc_create_transceiver
};

/* What there is no memory for isn't created, and leaves the session and the ICE transport
 * as they were, so that it can be created later. */
RTEST_LOOP (rrtc, create_out_of_memory, RTEST_FAST, 0, R_N_ELEMENTS (test_rtc_creates))
{
  TestRtcCreateCtx ctx;
  RPrng * prng;
  ruint n = 0, failed;
  rboolean created;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((ctx.cert = r_pem_parse_cert_from_data (R_STR_WITH_SIZE_ARGS (pemcert))), !=, NULL);
  r_assert_cmpptr ((ctx.pk = r_pem_parse_key_from_data (R_STR_WITH_SIZE_ARGS (pempk), NULL, 0)), !=, NULL);

  r_test_oom_install ();
  r_test_oom_max = 1;
  do {
    r_assert_cmpptr ((ctx.session = r_rtc_session_new (prng)), !=, NULL);
    r_assert_cmpptr ((ctx.ice = r_rtc_session_create_ice_transport (ctx.session,
            R_STR_WITH_SIZE_ARGS ("joe"), R_STR_WITH_SIZE_ARGS ("pwd"))), !=, NULL);
    ctx.crypto = NULL;
    if (test_rtc_creates[__i] == test_rtc_create_transceiver)
      r_assert_cmpptr ((ctx.crypto = r_rtc_session_create_raw_transport (ctx.session, ctx.ice)), !=, NULL);

    r_test_oom_arm (n++);
    created = test_rtc_creates[__i] (&ctx);
    failed = r_test_oom_disarm ();
    /* The log and the like can do without. */
    r_assert (created || failed > 0);
    if (!created) {
      r_assert_cmpint (r_rtc_ice_transport_get_state (ctx.ice), !=, R_RTC_ICE_STATE_CLOSED);
      r_assert (test_rtc_creates[__i] (&ctx));
    }

    if (ctx.crypto != NULL)
      r_rtc_crypto_transport_unref (ctx.crypto);
    r_rtc_ice_transport_unref (ctx.ice);
    r_rtc_session_unref (ctx.session);
  } while (failed > 0);
  r_test_oom_uninstall ();
  r_assert_cmpuint (n, >, 3);

  r_crypto_key_unref (ctx.pk);
  r_crypto_cert_unref (ctx.cert);
  r_prng_unref (prng);
}
RTEST_END;

RTEST (rrtc_session, new_out_of_memory, RTEST_FAST)
{
  RRtcSession * session;
  RPrng * prng;
  ruint n = 0, failed;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_test_oom_install ();
  r_test_oom_max = 1;
  do {
    r_test_oom_arm (n++);
    session = r_rtc_session_new_full ("test", -1, prng);
    failed = r_test_oom_disarm ();
    r_assert_cmpint (session == NULL, ==, failed > 0);
  } while (failed > 0);
  r_test_oom_uninstall ();

  r_assert_cmpstr (r_rtc_session_get_id (session), ==, "test");
  r_rtc_session_unref (session);
  r_prng_unref (prng);
}
RTEST_END;

RTEST (rrtc, create_dtls_transport_server, RTEST_FAST)
{
  RPrng * prng;
  RCryptoCert * cert;
  RCryptoKey * pk;
  RRtcSession * session;
  RRtcIceTransport * ice;

  RRtcCryptoTransport * crypto;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (R_STR_WITH_SIZE_ARGS (pemcert))), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (R_STR_WITH_SIZE_ARGS (pempk), NULL, 0)), !=, NULL);
  r_assert_cmpptr ((session = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((ice = r_rtc_session_create_ice_transport (session,
        R_STR_WITH_SIZE_ARGS ("joe"), R_STR_WITH_SIZE_ARGS ("pwd"))), !=, NULL);

  r_assert_cmpptr (r_rtc_session_create_dtls_transport (session,
        NULL, R_RTC_CRYPTO_ROLE_SERVER, NULL, NULL), ==, NULL);
  r_assert_cmpptr (r_rtc_session_create_dtls_transport (session,
        ice, R_RTC_CRYPTO_ROLE_SERVER, NULL, NULL), ==, NULL);
  r_assert_cmpptr (r_rtc_session_create_dtls_transport (session,
        ice, R_RTC_CRYPTO_ROLE_SERVER, cert, NULL), ==, NULL);
  r_assert_cmpptr (r_rtc_session_create_dtls_transport (session,
        ice, R_RTC_CRYPTO_ROLE_SERVER, NULL, pk), ==, NULL);
  r_assert_cmpptr ((crypto = r_rtc_session_create_dtls_transport (session,
        ice, R_RTC_CRYPTO_ROLE_SERVER, cert, pk)), !=, NULL);

  r_rtc_crypto_transport_unref (crypto);
  r_rtc_ice_transport_unref (ice);

  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
  r_prng_unref (prng);
  r_rtc_session_unref (session);
}
RTEST_END;

RTEST (rrtc, create_dtls_transport_client, RTEST_FAST)
{
  RPrng * prng;
  RCryptoCert * cert;
  RCryptoKey * pk;
  RRtcSession * session;
  RRtcIceTransport * ice;

  RRtcCryptoTransport * crypto;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (R_STR_WITH_SIZE_ARGS (pemcert))), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (R_STR_WITH_SIZE_ARGS (pempk), NULL, 0)), !=, NULL);
  r_assert_cmpptr ((session = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((ice = r_rtc_session_create_ice_transport (session,
        R_STR_WITH_SIZE_ARGS ("joe"), R_STR_WITH_SIZE_ARGS ("pwd"))), !=, NULL);

  /* An unresolved role must be rejected; the concrete side is picked from
   * the SDP a=setup attribute before the transport is created. */
  r_assert_cmpptr (r_rtc_session_create_dtls_transport (session,
        ice, R_RTC_CRYPTO_ROLE_AUTO, cert, pk), ==, NULL);
  r_assert_cmpptr (r_rtc_session_create_dtls_transport (session,
        ice, (RRtcCryptoRole) 0xff, cert, pk), ==, NULL);

  /* Same argument validation as the server role. */
  r_assert_cmpptr (r_rtc_session_create_dtls_transport (session,
        ice, R_RTC_CRYPTO_ROLE_CLIENT, NULL, pk), ==, NULL);
  r_assert_cmpptr (r_rtc_session_create_dtls_transport (session,
        ice, R_RTC_CRYPTO_ROLE_CLIENT, cert, NULL), ==, NULL);

  r_assert_cmpptr ((crypto = r_rtc_session_create_dtls_transport (session,
        ice, R_RTC_CRYPTO_ROLE_CLIENT, cert, pk)), !=, NULL);

  r_rtc_crypto_transport_unref (crypto);
  r_rtc_ice_transport_unref (ice);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
  r_prng_unref (prng);
  r_rtc_session_unref (session);
}
RTEST_END;

typedef struct {
  ruint ready, closed;
} TestDtlsPeer;

static void
test_dtls_peer_ready (rpointer data, rpointer ctx)
{
  TestDtlsPeer * peer = data;
  (void) ctx;
  peer->ready++;
}

static void
test_dtls_peer_closed (rpointer data, rpointer ctx)
{
  TestDtlsPeer * peer = data;
  (void) ctx;
  peer->closed++;
}

static void
test_dtls_peer_noop (rpointer data, rpointer ctx)
{
  (void) data; (void) ctx;
}

static void
test_dtls_peer_noop_buf (rpointer data, RBuffer * buf, rpointer ctx)
{
  (void) data; (void) buf; (void) ctx;
}

/* That of @cert, or one that is almost it. */
static void
test_dtls_add_fingerprint (RRtcCryptoTransport * dtls, const RCryptoCert * cert, RMsgDigestType md, rboolean match)
{
  rchar * str, * last;

  r_assert_cmpptr ((str = r_crypto_cert_fingerprint_str (cert, md, ":", 1)), !=, NULL);
  last = &str[r_strlen (str) - 1];
  if (!match)
    *last = *last == '0' ? '1' : '0';
  r_assert_cmpint (r_rtc_crypto_transport_add_remote_fingerprint (dtls, md, str, -1), ==, R_RTC_OK);
  r_free (str);
}

typedef struct {
  RPrng * prng;
  REvLoop * loop;
  RCryptoCert * cert;
  RCryptoKey * pk;
  RRtcIceTransport * a, * b;
  RRtcSession * srvses, * clises;
  RRtcCryptoTransport * srv, * cli;
  RRtcRtpReceiver * srvrecv, * clirecv;
  TestDtlsPeer srvpeer, clipeer;
} TestDtlsPair;

/* Drive a full DTLS-SRTP handshake between a server-role transport and a
 * client-role transport over a fake ICE pair.  Both sides derive keying
 * material and install an SRTP context, which fires the receiver ready
 * callback -- proving the client role completes the handshake and keys. */
static void
test_dtls_pair_setup (TestDtlsPair * pair)
{
  static const RRtcRtpReceiverCallbacks cbs = {
    test_dtls_peer_ready, test_dtls_peer_noop,
    test_dtls_peer_noop_buf, test_dtls_peer_noop_buf,
  };
  RRtcRtpParameters * p;

  r_memset (pair, 0, sizeof (*pair));
  r_assert_cmpptr ((pair->prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((pair->loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((pair->cert = r_pem_parse_cert_from_data (R_STR_WITH_SIZE_ARGS (pemcert))), !=, NULL);
  r_assert_cmpptr ((pair->pk = r_pem_parse_key_from_data (R_STR_WITH_SIZE_ARGS (pempk), NULL, 0)), !=, NULL);
  r_assert_cmpint (r_rtc_ice_transport_create_fake_pair (&pair->a, &pair->b), ==, R_RTC_OK);

  r_assert_cmpptr ((pair->srvses = r_rtc_session_new (pair->prng)), !=, NULL);
  r_assert_cmpptr ((pair->clises = r_rtc_session_new (pair->prng)), !=, NULL);
  r_assert_cmpptr ((pair->srv = r_rtc_session_create_dtls_transport (pair->srvses, pair->a,
          R_RTC_CRYPTO_ROLE_SERVER, pair->cert, pair->pk)), !=, NULL);
  r_assert_cmpptr ((pair->cli = r_rtc_session_create_dtls_transport (pair->clises, pair->b,
          R_RTC_CRYPTO_ROLE_CLIENT, pair->cert, pair->pk)), !=, NULL);
  test_dtls_add_fingerprint (pair->srv, pair->cert, R_MSG_DIGEST_TYPE_SHA256, TRUE);
  test_dtls_add_fingerprint (pair->cli, pair->cert, R_MSG_DIGEST_TYPE_SHA256, TRUE);

  r_assert_cmpptr ((pair->srvrecv = r_rtc_session_create_rtp_receiver (pair->srvses,
          R_STR_WITH_SIZE_ARGS ("audio"), &cbs, &pair->srvpeer, NULL,
          pair->srv, pair->srv)), !=, NULL);
  r_assert_cmpptr ((pair->clirecv = r_rtc_session_create_rtp_receiver (pair->clises,
          R_STR_WITH_SIZE_ARGS ("audio"), &cbs, &pair->clipeer, NULL,
          pair->cli, pair->cli)), !=, NULL);

  r_assert_cmpptr ((p = r_rtc_rtp_parameters_new (R_STR_WITH_SIZE_ARGS ("audio"))), !=, NULL);

  /* Start the passive (server) side first so it is ready to answer the
   * ClientHello the active side emits on start. */
  r_assert_cmpint (r_rtc_rtp_receiver_start (pair->srvrecv, p, pair->loop), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_receiver_start (pair->clirecv, p, pair->loop), ==, R_RTC_OK);
  r_rtc_rtp_parameters_unref (p);

  r_assert_cmpuint (pair->srvpeer.ready, ==, 1);
  r_assert_cmpuint (pair->clipeer.ready, ==, 1);
}

static void
test_dtls_pair_teardown (TestDtlsPair * pair)
{
  r_assert_cmpint (r_rtc_rtp_receiver_stop (pair->srvrecv), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_receiver_stop (pair->clirecv), ==, R_RTC_OK);

  r_rtc_rtp_receiver_unref (pair->srvrecv);
  r_rtc_rtp_receiver_unref (pair->clirecv);
  r_rtc_crypto_transport_unref (pair->srv);
  r_rtc_crypto_transport_unref (pair->cli);
  r_rtc_ice_transport_unref (pair->a);
  r_rtc_ice_transport_unref (pair->b);
  r_rtc_session_unref (pair->srvses);
  r_rtc_session_unref (pair->clises);
  r_crypto_key_unref (pair->pk);
  r_crypto_cert_unref (pair->cert);
  r_ev_loop_unref (pair->loop);
  r_prng_unref (pair->prng);
}

RTEST (rrtc, dtls_client_server_handshake, RTEST_FAST)
{
  TestDtlsPair pair;

  test_dtls_pair_setup (&pair);
  test_dtls_pair_teardown (&pair);
}
RTEST_END;

typedef struct {
  RLogFunc func;
  rpointer data;
  const rchar * secret;
  ruint count;
  ruint secrets;
  ruint dumps;
} TestLogObs;

static rboolean
test_log_is_dump (const rchar * msg)
{
  ruint bytes = 0;

  while (msg[0] != 0 && msg[1] != 0 && msg[2] != 0) {
    if (r_ascii_isxdigit (msg[0]) && r_ascii_isxdigit (msg[1]) && msg[2] == ' ') {
      if (++bytes == 8)
        return TRUE;
      msg += 3;
    } else {
      bytes = 0;
      msg++;
    }
  }

  return FALSE;
}

static void
test_log_observe (RLogCategory * cat, RLogLevel lvl, const rchar * file,
    ruint line, const rchar * func, const rchar * msg, rpointer data)
{
  TestLogObs * obs = data;

  if (cat == &_r_log_cat_assert) {
    obs->func (cat, lvl, file, line, func, msg, obs->data);
    return;
  }
  obs->count++;
  if (r_strstr (msg, obs->secret) != NULL)
    obs->secrets++;
  if (test_log_is_dump (msg))
    obs->dumps++;
}

/* Not even the most verbose log has the ICE password or the SRTP keys in it. */
RTEST (rrtc, secrets_are_not_logged, RTEST_FAST)
{
  TestLogObs obs = { NULL, NULL, "password01234567", 0, 0, 0 };
  TestDtlsPair pair;
  RPrng * prng;
  RRtcSession * session;
  RRtcIceTransport * ice;
  RLogCategory * cat;
  RLogLevel threshold;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((session = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((cat = r_log_category_find ("rtc")), !=, NULL);
  threshold = r_log_category_get_threshold (cat);

  obs.func = r_log_override_default_handler (test_log_observe, &obs, &obs.data);
  r_log_category_set_threshold (cat, R_LOG_LEVEL_TRACE);
  ice = r_rtc_session_create_ice_transport (session,
      R_STR_WITH_SIZE_ARGS ("ufrag"), obs.secret, r_strlen (obs.secret));
  test_dtls_pair_setup (&pair);
  r_log_category_set_threshold (cat, threshold);
  r_log_override_default_handler (obs.func, obs.data, NULL);

  r_assert_cmpptr (ice, !=, NULL);
  r_assert_cmpuint (obs.count, >, 0);
  r_assert_cmpuint (obs.secrets, ==, 0);
  r_assert_cmpuint (obs.dumps, ==, 0);

  test_dtls_pair_teardown (&pair);
  r_rtc_ice_transport_unref (ice);
  r_rtc_session_unref (session);
  r_prng_unref (prng);
}
RTEST_END;

/* A DTLS transport, and a DTLS session of our own at the other end of ICE. */
static const ruint8 test_rtc_rtp[] = {
  0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44, 0x00
};

typedef struct {
  RPrng * prng;
  RClock * clock;
  REvLoop * loop;
  RCryptoCert * cert;
  RCryptoKey * pk;
  RRtcIceTransport * a, * b;
  RRtcSession * session;
  RRtcCryptoTransport * dtls, * raw;
  RRtcRtpReceiver * recv, * video;      /* not always there */
  RRtcRtpSender * send;                 /* nor is this */
  RTLSClient * client;          /* one of these */
  RTLSServer * server;
  rboolean mutual;              /* the server wants a certificate */
  RQueue in;                    /* what has come for it */
  rboolean sync;                /* it doesn't wait to be pumped */
  ruint sent, last;             /* datagrams, and how many it took to be ready */
  ruint oomat, oom, oomed;      /* the one that memory runs out for, where, and how often */
  rboolean media;               /* RTP has come, which isn't in the queue */
  ruint late;                   /* what came after that */
  ruint ready, closed;
  RRtcCryptoState state;        /* when it was told last */
  rboolean done;
  ruint ended;                  /* times it was told that the transport is gone */
  RTLSAlertType alert;          /* what it failed with, or 0 */
} TestDtls13Peer;

static void
test_dtls13_peer_ready (rpointer data, rpointer ctx)
{
  TestDtls13Peer * peer = data;
  (void) ctx;
  peer->ready++;
  peer->last = peer->sent;
  peer->state = r_rtc_crypto_transport_get_state (peer->dtls);
}

static void
test_dtls13_peer_closed (rpointer data, rpointer ctx)
{
  TestDtls13Peer * peer = data;
  (void) ctx;
  peer->closed++;
  peer->state = r_rtc_crypto_transport_get_state (peer->dtls);
}

static const RRtcRtpReceiverCallbacks test_dtls13_peer_cbs = {
  test_dtls13_peer_ready, test_dtls13_peer_closed, test_dtls_peer_noop_buf, test_dtls_peer_noop_buf,
};

static void
test_dtls13_session_done (rpointer data, rpointer session)
{
  (void) session;
  ((TestDtls13Peer *) data)->done = TRUE;
}

static rboolean
test_dtls13_session_out (rpointer data, RBuffer * buf, rpointer session)
{
  TestDtls13Peer * peer = data;
  rboolean ret, oom = ++peer->sent == peer->oomat;
  (void) session;

  if (oom)
    r_test_oom_arm (peer->oom);
  ret = r_rtc_crypto_transport_send (peer->raw, buf) == R_RTC_OK;
  if (oom)
    peer->oomed = r_test_oom_disarm ();
  return ret;
}

static rboolean
test_dtls13_session_appdata (rpointer data, RBuffer * buf, rpointer session)
{
  (void) data; (void) buf; (void) session;
  return TRUE;
}

static void
test_dtls13_peer_pump (TestDtls13Peer * peer)
{
  RBuffer * buf;

  while ((buf = r_queue_pop (&peer->in)) != NULL) {
    r_assert (peer->client != NULL ? r_tls_client_incoming_data (peer->client, buf) :
        r_tls_server_incoming_data (peer->server, buf));
    r_buffer_unref (buf);
  }
}

static void
test_dtls13_session_packet (rpointer data, RBuffer * buf, rpointer ctx)
{
  TestDtls13Peer * peer = data;
  ruint8 first;
  (void) ctx;

  r_assert_cmpuint (r_buffer_extract (buf, 0, &first, 1), ==, 1);
  if (first == test_rtc_rtp[0]) {
    peer->media = TRUE;
    return;
  }
  if (peer->media)
    peer->late++;
  if (r_queue_push (&peer->in, r_buffer_ref (buf)) == NULL) {
    r_assert_cmpuint (peer->oomat, >, 0);     /* it's lost then */
    r_buffer_unref (buf);
  }
  if (peer->sync)
    test_dtls13_peer_pump (peer);
}

static RRtcRtpReceiver *
test_dtls13_peer_add_receiver (TestDtls13Peer * peer, const rchar * mid, const RRtcRtpReceiverCallbacks * cbs)
{
  RRtcRtpReceiver * recv;
  RRtcRtpParameters * params;

  r_assert_cmpptr ((recv = r_rtc_session_create_rtp_receiver (peer->session, mid, -1,
          cbs, peer, NULL, peer->dtls, peer->dtls)), !=, NULL);
  r_assert_cmpptr ((params = r_rtc_rtp_parameters_new (mid, -1)), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_receiver_start (recv, params, peer->loop), ==, R_RTC_OK);
  r_rtc_rtp_parameters_unref (params);
  return recv;
}

/* With what is to be done before it's started left out. This takes @cert. */
static void
test_dtls13_peer_init_with_cert (TestDtls13Peer * peer, RRtcCryptoRole role, RCryptoCert * cert)
{
  r_memset (peer, 0, sizeof (*peer));
  r_queue_init (&peer->in);
  r_assert_cmpptr ((peer->prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((peer->clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((peer->loop = r_ev_loop_new_full (peer->clock, NULL)), !=, NULL);
  r_assert_cmpptr ((peer->cert = cert), !=, NULL);
  r_assert_cmpptr ((peer->pk = r_pem_parse_key_from_data (R_STR_WITH_SIZE_ARGS (pempk), NULL, 0)), !=, NULL);
  r_assert_cmpint (r_rtc_ice_transport_create_fake_pair (&peer->a, &peer->b), ==, R_RTC_OK);
  r_assert_cmpptr ((peer->session = r_rtc_session_new (peer->prng)), !=, NULL);
  r_assert_cmpptr ((peer->raw = r_rtc_session_create_raw_transport (peer->session, peer->b)), !=, NULL);
  r_assert_cmpint (r_rtc_crypto_transport_set_on_packet (peer->raw,
        test_dtls13_session_packet, peer, NULL), ==, R_RTC_OK);

  r_assert_cmpptr ((peer->dtls = r_rtc_session_create_dtls_transport (peer->session, peer->a,
          role, peer->cert, peer->pk)), !=, NULL);
}

static void
test_dtls13_peer_init (TestDtls13Peer * peer, RRtcCryptoRole role)
{
  test_dtls13_peer_init_with_cert (peer, role, r_pem_parse_cert_from_data (R_STR_WITH_SIZE_ARGS (pemcert)));
}

static void
test_dtls13_peer_add_audio (TestDtls13Peer * peer, const RRtcRtpReceiverCallbacks * cbs)
{
  test_dtls_add_fingerprint (peer->dtls, peer->cert, R_MSG_DIGEST_TYPE_SHA256, TRUE);
  peer->recv = test_dtls13_peer_add_receiver (peer, "audio", cbs);
}

static void
test_dtls13_peer_setup (TestDtls13Peer * peer, RRtcCryptoRole role, const RRtcRtpReceiverCallbacks * cbs)
{
  test_dtls13_peer_init (peer, role);
  test_dtls13_peer_add_audio (peer, cbs);
}

static void
test_dtls13_session_closed (rpointer data, rpointer session)
{
  (void) session;
  ((TestDtls13Peer *) data)->ended++;
}

static void
test_dtls13_session_error (rpointer data, RTLSAlertType alert, rpointer session)
{
  (void) session;
  ((TestDtls13Peer *) data)->alert = alert;
}

static const RTLSCallbacks test_dtls13_session_cbs = {
  NULL, test_dtls13_session_done, test_dtls13_session_out,
  test_dtls13_session_appdata, test_dtls13_session_error, NULL, test_dtls13_session_closed, NULL,
};

static void
test_dtls13_peer_start_client (TestDtls13Peer * peer, RTLSVersion max, rboolean cert)
{
  r_assert_cmpptr ((peer->client = r_tls_client_new (&test_dtls13_session_cbs, peer, NULL)), !=, NULL);
  if (cert)
    r_assert_cmpint (r_tls_client_set_cert (peer->client, peer->cert, peer->pk), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (peer->client, peer->loop, peer->prng, max), ==, R_TLS_ERROR_OK);
}

static void
test_dtls13_peer_start_server (TestDtls13Peer * peer, RTLSVersion max)
{
  r_assert_cmpptr ((peer->server = r_tls_server_new (&test_dtls13_session_cbs, peer, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_server_set_version_range (peer->server, R_TLS_VERSION_DTLS_1_2, max), ==, R_TLS_ERROR_OK);
  if (peer->mutual)
    r_assert_cmpint (r_tls_server_set_client_cert_mode (peer->server, R_TLS_CLIENT_CERT_MODE_REQUIRE), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_cert (peer->server, peer->cert, peer->pk), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (peer->server, peer->loop, peer->prng), ==, R_TLS_ERROR_OK);
}

/* As the opposite of what the transport is. */
static void
test_dtls13_peer_start_session (TestDtls13Peer * peer, RRtcCryptoRole role, RTLSVersion max)
{
  if (role == R_RTC_CRYPTO_ROLE_SERVER)
    test_dtls13_peer_start_client (peer, max, TRUE);
  else
    test_dtls13_peer_start_server (peer, max);
}

static void
test_dtls13_peer_drop (TestDtls13Peer * peer)
{
  if (peer->recv != NULL) {
    r_rtc_rtp_receiver_stop (peer->recv);
    r_rtc_rtp_receiver_unref (peer->recv);
  }
  if (peer->video != NULL) {
    r_rtc_rtp_receiver_stop (peer->video);
    r_rtc_rtp_receiver_unref (peer->video);
  }
  if (peer->send != NULL) {
    r_rtc_rtp_sender_stop (peer->send);
    r_rtc_rtp_sender_unref (peer->send);
  }
  r_rtc_crypto_transport_unref (peer->dtls);
  r_rtc_session_unref (peer->session);
  r_rtc_ice_transport_unref (peer->a);
  peer->recv = peer->video = NULL;
  peer->send = NULL;
  peer->dtls = NULL;
}

static void
test_dtls13_peer_teardown (TestDtls13Peer * peer)
{
  if (peer->dtls != NULL)
    test_dtls13_peer_drop (peer);
  if (peer->client != NULL)
    r_tls_client_unref (peer->client);
  if (peer->server != NULL)
    r_tls_server_unref (peer->server);
  r_queue_clear (&peer->in, r_buffer_unref);
  r_rtc_crypto_transport_unref (peer->raw);
  r_rtc_ice_transport_unref (peer->b);
  r_crypto_key_unref (peer->pk);
  r_crypto_cert_unref (peer->cert);
  r_ev_loop_unref (peer->loop);
  r_clock_unref (peer->clock);
  r_prng_unref (peer->prng);
}

static void
test_dtls13_peer_ready_drop (rpointer data, rpointer ctx)
{
  test_dtls13_peer_ready (data, ctx);
  test_dtls13_peer_drop (data);
}

static void
test_dtls13_peer_ready_close (rpointer data, rpointer ctx)
{
  test_dtls13_peer_ready (data, ctx);
  r_assert_cmpint (r_rtc_crypto_transport_close (((TestDtls13Peer *) data)->dtls), ==, R_RTC_OK);
}

/* The records of DTLS 1.3 reach the server, and SRTP comes up. */
RTEST (rrtc, dtls13_client, RTEST_FAST)
{
  TestDtls13Peer peer;

  test_dtls13_peer_setup (&peer, R_RTC_CRYPTO_ROLE_SERVER, &test_dtls13_peer_cbs);
  test_dtls13_peer_start_client (&peer, R_TLS_VERSION_DTLS_1_3, TRUE);
  test_dtls13_peer_pump (&peer);

  r_assert (peer.done);
  r_assert_cmphex (r_tls_client_get_version (peer.client), ==, R_TLS_VERSION_DTLS_1_3);
  r_assert_cmphex (r_tls_client_get_dtls_srtp_profile (peer.client), ==,
      R_SRTP_CS_AES_128_CM_HMAC_SHA1_80);
  r_assert_cmpuint (peer.ready, ==, 1);
  test_dtls13_peer_teardown (&peer);
}
RTEST_END;

static const RRtcCryptoRole test_dtls_roles[] = { R_RTC_CRYPTO_ROLE_SERVER, R_RTC_CRYPTO_ROLE_CLIENT };
static const RTLSVersion test_dtls_versions[] = { R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_3 };

/* The client gets the latest version that the server has. */
RTEST_LOOP (rrtc, dtls_server_version, RTEST_FAST, 0, R_N_ELEMENTS (test_dtls_versions))
{
  TestDtls13Peer peer;

  test_dtls13_peer_setup (&peer, R_RTC_CRYPTO_ROLE_CLIENT, &test_dtls13_peer_cbs);
  test_dtls13_peer_start_server (&peer, test_dtls_versions[__i]);
  test_dtls13_peer_pump (&peer);

  r_assert (peer.done);
  r_assert_cmphex (r_tls_server_get_version (peer.server), ==, test_dtls_versions[__i]);
  r_assert_cmphex (r_tls_server_get_dtls_srtp_profile (peer.server), ==,
      R_SRTP_CS_AES_128_CM_HMAC_SHA1_80);
  r_assert_cmpuint (peer.ready, ==, 1);
  test_dtls13_peer_teardown (&peer);
}
RTEST_END;

/* The certificate of the other tests, with a signature of @size bytes. Nobody looks at that, as
 * it's the fingerprint that counts. */
static RCryptoCert *
test_dtls_new_large_cert (rsize size)
{
  static const ruint8 alg[] = { 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00 };
  RCryptoCert * small, * ret;
  ruint8 * der, * data;
  rsize dersize, tbs, all;

  r_assert_cmpptr ((small = r_pem_parse_cert_from_data (R_STR_WITH_SIZE_ARGS (pemcert))), !=, NULL);
  r_assert_cmpptr ((der = r_crypto_cert_dup_data (small, &dersize)), !=, NULL);
  r_crypto_cert_unref (small);
  r_assert_cmphex (r_load_be16 (der), ==, 0x3082);
  r_assert_cmphex (r_load_be16 (der + 4), ==, 0x3082);
  tbs = 4 + r_load_be16 (der + 6);
  r_assert_cmpuint (4 + tbs + sizeof (alg), <, dersize);
  r_assert_cmpmem (der + 4 + tbs, ==, alg, sizeof (alg));

  all = tbs + sizeof (alg) + 5 + size;
  r_assert_cmpptr ((data = r_malloc0 (4 + all)), !=, NULL);
  r_store_be16 (data, 0x3082);
  r_store_be16 (data + 2, (ruint16) all);
  r_memcpy (data + 4, der + 4, tbs + sizeof (alg));
  r_store_be16 (data + 4 + tbs + sizeof (alg), 0x0382);
  r_store_be16 (data + 4 + tbs + sizeof (alg) + 2, (ruint16) (1 + size));
  r_memset (data + 4 + all - size, 0x5a, size);
  r_assert_cmpptr ((ret = r_crypto_x509_cert_new (data, 4 + all)), !=, NULL);
  r_free (data);
  r_free (der);
  return ret;
}

/* A certificate can be larger than the path takes, and in a single datagram it would be lost
 * every time. */
RTEST_LOOP (rrtc, dtls_large_certificate, RTEST_FAST,
    0, R_N_ELEMENTS (test_dtls_roles) * R_N_ELEMENTS (test_dtls_versions))
{
  RRtcCryptoRole role = test_dtls_roles[__i % R_N_ELEMENTS (test_dtls_roles)];
  RTLSVersion version = test_dtls_versions[__i / R_N_ELEMENTS (test_dtls_roles)];
  TestDtls13Peer peer;
  RBuffer * buf;
  rsize size, all = 0;

  test_dtls13_peer_init_with_cert (&peer, role, test_dtls_new_large_cert (2000));
  test_dtls13_peer_add_audio (&peer, &test_dtls13_peer_cbs);
  peer.mutual = TRUE;
  test_dtls13_peer_start_session (&peer, role, version);
  while ((buf = r_queue_pop (&peer.in)) != NULL) {
    size = r_buffer_get_size (buf);
    r_assert_cmpuint (size, <=, 1173);
    all += size;
    r_assert (peer.client != NULL ? r_tls_client_incoming_data (peer.client, buf) :
        r_tls_server_incoming_data (peer.server, buf));
    r_buffer_unref (buf);
  }

  r_assert_cmpuint (all, >, 2000);
  r_assert (peer.done);
  r_assert_cmpuint (peer.ready, ==, 1);
  r_assert_cmphex (peer.client != NULL ? r_tls_client_get_version (peer.client) :
      r_tls_server_get_version (peer.server), ==, version);
  test_dtls13_peer_teardown (&peer);
}
RTEST_END;

/* A record of an earlier session with a connection ID, whose length isn't known, doesn't keep
 * the client from connecting. */
RTEST (rrtc, dtls13_record_before_client_hello, RTEST_FAST)
{
  static const ruint8 stray[] = {
    0x3e, 0xaa, 0xbb, 0x00, 0x01, 0x00, 0x14,
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
    0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14
  };
  TestDtls13Peer peer;
  RBuffer * buf;

  test_dtls13_peer_setup (&peer, R_RTC_CRYPTO_ROLE_SERVER, &test_dtls13_peer_cbs);
  r_assert_cmpptr ((buf = r_buffer_new_dup (stray, sizeof (stray))), !=, NULL);
  r_assert_cmpint (r_rtc_crypto_transport_send (peer.raw, buf), ==, R_RTC_OK);
  r_buffer_unref (buf);
  r_assert_cmpuint (r_queue_size (&peer.in), ==, 0);

  test_dtls13_peer_start_client (&peer, R_TLS_VERSION_DTLS_1_3, TRUE);
  test_dtls13_peer_pump (&peer);
  r_assert (peer.done);
  r_assert_cmpuint (peer.ready, ==, 1);
  test_dtls13_peer_teardown (&peer);
}
RTEST_END;

/* After the transport is closed nothing is left of a handshake that didn't get an answer. */
RTEST_LOOP (rrtc, dtls_close_during_handshake, RTEST_FAST, 0, R_N_ELEMENTS (test_dtls_roles))
{
  TestDtls13Peer peer;
  rsize count;

  test_dtls13_peer_setup (&peer, test_dtls_roles[__i], &test_dtls13_peer_cbs);
  if (test_dtls_roles[__i] == R_RTC_CRYPTO_ROLE_SERVER) {
    test_dtls13_peer_start_client (&peer, R_TLS_VERSION_DTLS_1_3, TRUE);
    r_tls_client_unref (peer.client);
    peer.client = NULL;
  }
  r_assert_cmpuint ((count = r_queue_size (&peer.in)), >, 0);

  r_assert_cmpint (r_rtc_crypto_transport_close (peer.dtls), ==, R_RTC_OK);
  r_assert_cmpuint (r_clock_timeout_count (peer.clock), ==, 0);
  r_assert (r_test_clock_update_time (peer.clock, 2 * R_SECOND));
  r_ev_loop_run (peer.loop, R_EV_LOOP_RUN_NOWAIT);
  r_assert_cmpuint (r_queue_size (&peer.in), ==, count);
  r_assert_cmpuint (peer.ready, ==, 0);

  /* Nor does what comes later start it again. */
  r_assert_cmpint (r_rtc_crypto_transport_send (peer.raw, r_queue_peek (&peer.in)), ==, R_RTC_WRONG_STATE);
  r_assert_cmpuint (r_queue_size (&peer.in), ==, count);
  test_dtls13_peer_teardown (&peer);
}
RTEST_END;

static void
test_dtls13_peer_closed_drop (rpointer data, rpointer ctx)
{
  test_dtls13_peer_closed (data, ctx);
  test_dtls13_peer_drop (data);
}

static void
test_dtls13_peer_closed_close (rpointer data, rpointer ctx)
{
  test_dtls13_peer_closed (data, ctx);
  r_assert_cmpint (r_rtc_crypto_transport_close (((TestDtls13Peer *) data)->dtls), ==, R_RTC_OK);
}

static const RRtcRtpReceiverCallbacks test_dtls13_closed_cbs[] = {
  { test_dtls13_peer_ready, test_dtls13_peer_closed, test_dtls_peer_noop_buf, test_dtls_peer_noop_buf },
  { test_dtls13_peer_ready, test_dtls13_peer_closed_drop, test_dtls_peer_noop_buf, test_dtls_peer_noop_buf },
  { test_dtls13_peer_ready, test_dtls13_peer_closed_close, test_dtls_peer_noop_buf, test_dtls_peer_noop_buf },
};

static const RRtcRtpReceiverCallbacks test_dtls13_ready_cbs[] = {
  { test_dtls13_peer_ready_drop, test_dtls_peer_noop, test_dtls_peer_noop_buf, test_dtls_peer_noop_buf },
  { test_dtls13_peer_ready_close, test_dtls_peer_noop, test_dtls_peer_noop_buf, test_dtls_peer_noop_buf },
};

/* An application may let go of all that it has when SRTP comes up, or close the transport. */
RTEST_LOOP (rrtc, dtls_drop_when_ready, RTEST_FAST,
    0, R_N_ELEMENTS (test_dtls13_ready_cbs) * R_N_ELEMENTS (test_dtls_roles))
{
  RRtcCryptoRole role = test_dtls_roles[__i % R_N_ELEMENTS (test_dtls_roles)];
  TestDtls13Peer peer;

  test_dtls13_peer_setup (&peer, role, &test_dtls13_ready_cbs[__i / R_N_ELEMENTS (test_dtls_roles)]);
  test_dtls13_peer_start_session (&peer, role, R_TLS_VERSION_DTLS_1_3);
  test_dtls13_peer_pump (&peer);
  r_assert_cmpuint (peer.ready, ==, 1);
  test_dtls13_peer_teardown (&peer);
}
RTEST_END;

/* That can be before the start returns. */
RTEST_LOOP (rrtc, dtls_drop_when_starting, RTEST_FAST, 0, 2 * R_N_ELEMENTS (test_dtls13_ready_cbs))
{
  const RRtcRtpReceiverCallbacks * cbs = &test_dtls13_ready_cbs[__i / 2];
  const RRtcRtpSenderCallbacks sendcbs = { cbs->ready, cbs->close, NULL };
  TestDtls13Peer peer;
  RRtcRtpParameters * params;

  test_dtls13_peer_init (&peer, R_RTC_CRYPTO_ROLE_CLIENT);
  test_dtls_add_fingerprint (peer.dtls, peer.cert, R_MSG_DIGEST_TYPE_SHA256, TRUE);
  test_dtls13_peer_start_server (&peer, R_TLS_VERSION_DTLS_1_3);
  peer.sync = TRUE;

  r_assert_cmpptr ((params = r_rtc_rtp_parameters_new ("audio", -1)), !=, NULL);
  if (__i % 2 == 0) {
    r_assert_cmpptr ((peer.recv = r_rtc_session_create_rtp_receiver (peer.session, "audio", -1,
            cbs, &peer, NULL, peer.dtls, peer.dtls)), !=, NULL);
    r_assert_cmpint (r_rtc_rtp_receiver_start (peer.recv, params, peer.loop), ==, R_RTC_OK);
  } else {
    r_assert_cmpptr ((peer.send = r_rtc_session_create_rtp_sender (peer.session, "audio", -1,
            &sendcbs, &peer, NULL, peer.dtls, peer.dtls)), !=, NULL);
    r_assert_cmpint (r_rtc_rtp_sender_start (peer.send, params, peer.loop), ==, R_RTC_OK);
  }
  r_rtc_rtp_parameters_unref (params);
  r_assert_cmpuint (peer.ready, ==, 1);
  test_dtls13_peer_teardown (&peer);
}
RTEST_END;

static void
test_dtls13_peer_ready_send (rpointer data, rpointer ctx)
{
  RBuffer * buf;

  test_dtls13_peer_ready (data, ctx);
  r_assert_cmpptr ((buf = r_buffer_new_dup (test_rtc_rtp, sizeof (test_rtc_rtp))), !=, NULL);
  r_assert_cmpint (r_rtc_crypto_transport_send (((TestDtls13Peer *) data)->dtls, buf), ==, R_RTC_OK);
  r_buffer_unref (buf);
}

/* What is sent as soon as it's ready comes after the end of the handshake, or the peer couldn't
 * decrypt it. */
RTEST_LOOP (rrtc, dtls_send_when_ready, RTEST_FAST,
    0, R_N_ELEMENTS (test_dtls_roles) * R_N_ELEMENTS (test_dtls_versions))
{
  static const RRtcRtpReceiverCallbacks cbs = {
    test_dtls13_peer_ready_send, test_dtls13_peer_closed, test_dtls_peer_noop_buf, test_dtls_peer_noop_buf,
  };
  RRtcCryptoRole role = test_dtls_roles[__i % R_N_ELEMENTS (test_dtls_roles)];
  TestDtls13Peer peer;

  test_dtls13_peer_setup (&peer, role, &cbs);
  test_dtls13_peer_start_session (&peer, role, test_dtls_versions[__i / R_N_ELEMENTS (test_dtls_roles)]);
  test_dtls13_peer_pump (&peer);
  r_assert_cmpuint (peer.ready, ==, 1);
  r_assert (peer.done);
  r_assert (peer.media);
  r_assert_cmpuint (peer.late, ==, 0);
  test_dtls13_peer_teardown (&peer);
}
RTEST_END;

#define TEST_DTLS_OOM_PARTS   4       /* as one test would take long */

/* Without memory for the keys of SRTP the session is up, but it's of no use. */
RTEST_LOOP (rrtc, dtls_done_out_of_memory, RTEST_FAST, 0, TEST_DTLS_OOM_PARTS * R_N_ELEMENTS (test_dtls_roles))
{
  RRtcCryptoRole role = test_dtls_roles[__i % R_N_ELEMENTS (test_dtls_roles)];
  TestDtls13Peer peer;
  RClockTime next;
  ruint n = (ruint) (__i / R_N_ELEMENTS (test_dtls_roles)), last, failed = 0, oomed;

  test_dtls13_peer_setup (&peer, role, &test_dtls13_peer_cbs);
  test_dtls13_peer_start_session (&peer, role, R_TLS_VERSION_DTLS_1_3);
  test_dtls13_peer_pump (&peer);
  r_assert_cmpuint ((last = peer.last), >, 0);
  test_dtls13_peer_teardown (&peer);

  r_test_oom_install ();
  r_test_oom_max = 1;
  do {
    test_dtls13_peer_setup (&peer, role, &test_dtls13_peer_cbs);
    peer.oomat = last;
    peer.oom = n;
    n += TEST_DTLS_OOM_PARTS;
    test_dtls13_peer_start_session (&peer, role, R_TLS_VERSION_DTLS_1_3);
    test_dtls13_peer_pump (&peer);
    while (peer.ready == 0 && peer.closed == 0 && (next = r_clock_first_timeout (peer.clock)) != R_CLOCK_TIME_INFINITE) {
      r_assert (r_test_clock_update_time (peer.clock, next));
      r_ev_loop_run (peer.loop, R_EV_LOOP_RUN_NOWAIT);
      test_dtls13_peer_pump (&peer);
    }
    r_assert_cmpuint (peer.ready + peer.closed, ==, 1);
    r_assert_cmpint (peer.state, ==, peer.ready > 0 ? R_RTC_CRYPTO_STATE_CONNECTED : R_RTC_CRYPTO_STATE_FAILED);
    failed += peer.closed;
    oomed = peer.oomed;
    test_dtls13_peer_teardown (&peer);
  } while (oomed > 0);
  r_test_oom_uninstall ();
  r_assert_cmpuint (failed, >, 0);
}
RTEST_END;

static const struct {
  RRtcCryptoRole role;
  rboolean close;
} test_dtls_ends[] = {
  { R_RTC_CRYPTO_ROLE_SERVER, TRUE },
  { R_RTC_CRYPTO_ROLE_SERVER, FALSE },
  { R_RTC_CRYPTO_ROLE_CLIENT, TRUE },
  { R_RTC_CRYPTO_ROLE_CLIENT, FALSE },
};

/* The peer is told when the transport is closed, or dropped without that. */
RTEST_LOOP (rrtc, dtls_close_tells_peer, RTEST_FAST, 0, R_N_ELEMENTS (test_dtls_ends))
{
  TestDtls13Peer peer;

  test_dtls13_peer_setup (&peer, test_dtls_ends[__i].role, &test_dtls13_peer_cbs);
  test_dtls13_peer_start_session (&peer, test_dtls_ends[__i].role, R_TLS_VERSION_DTLS_1_3);
  test_dtls13_peer_pump (&peer);
  r_assert_cmpuint (peer.ready, ==, 1);
  r_assert_cmpuint (peer.ended, ==, 0);

  if (test_dtls_ends[__i].close) {
    r_assert_cmpint (r_rtc_crypto_transport_close (peer.dtls), ==, R_RTC_OK);
    r_assert_cmpuint (peer.closed, ==, 1);
    r_assert_cmpint (r_rtc_crypto_transport_close (peer.dtls), ==, R_RTC_OK);
    r_assert_cmpuint (peer.closed, ==, 1);
  } else {
    test_dtls13_peer_drop (&peer);
  }
  test_dtls13_peer_pump (&peer);
  r_assert_cmpuint (peer.ended, ==, 1);
  test_dtls13_peer_teardown (&peer);
}
RTEST_END;

/* The transport is closed when the peer closes the session, whatever is done about it. */
RTEST_LOOP (rrtc, dtls_closed_by_peer, RTEST_FAST,
    0, R_N_ELEMENTS (test_dtls_roles) * R_N_ELEMENTS (test_dtls13_closed_cbs))
{
  RRtcCryptoRole role = test_dtls_roles[__i % R_N_ELEMENTS (test_dtls_roles)];
  TestDtls13Peer peer;
  RRtcIceTransport * ice;

  test_dtls13_peer_setup (&peer, role, &test_dtls13_closed_cbs[__i / R_N_ELEMENTS (test_dtls_roles)]);
  ice = r_rtc_ice_transport_ref (peer.a);
  test_dtls13_peer_start_session (&peer, role, R_TLS_VERSION_DTLS_1_3);
  test_dtls13_peer_pump (&peer);
  r_assert_cmpuint (peer.ready, ==, 1);
  r_assert_cmpuint (peer.closed, ==, 0);

  r_assert (peer.client != NULL ? r_tls_client_close (peer.client) : r_tls_server_close (peer.server));
  r_assert_cmpuint (peer.closed, ==, 1);
  r_assert_cmpint (peer.state, ==, R_RTC_CRYPTO_STATE_CLOSED);
  r_assert_cmpint (r_rtc_ice_transport_get_state (ice), ==, R_RTC_ICE_STATE_CLOSED);
  test_dtls13_peer_teardown (&peer);
  r_rtc_ice_transport_unref (ice);
}
RTEST_END;

/* And when it is ICE that is closed: the peer is told while there is still a path. */
RTEST_LOOP (rrtc, dtls_closed_with_ice, RTEST_FAST,
    0, R_N_ELEMENTS (test_dtls_roles) * R_N_ELEMENTS (test_dtls13_closed_cbs))
{
  RRtcCryptoRole role = test_dtls_roles[__i % R_N_ELEMENTS (test_dtls_roles)];
  TestDtls13Peer peer;

  test_dtls13_peer_setup (&peer, role, &test_dtls13_closed_cbs[__i / R_N_ELEMENTS (test_dtls_roles)]);
  test_dtls13_peer_start_session (&peer, role, R_TLS_VERSION_DTLS_1_3);
  test_dtls13_peer_pump (&peer);
  r_assert_cmpuint (peer.ready, ==, 1);

  r_assert_cmpint (r_rtc_ice_transport_close (peer.a), ==, R_RTC_OK);
  r_assert_cmpuint (peer.closed, ==, 1);
  r_assert_cmpint (peer.state, ==, R_RTC_CRYPTO_STATE_CLOSED);
  test_dtls13_peer_pump (&peer);
  r_assert_cmpuint (peer.ended, ==, 1);
  if (peer.dtls != NULL) {
    r_assert_cmpint (r_rtc_ice_transport_get_state (peer.a), ==, R_RTC_ICE_STATE_CLOSED);
    r_assert_cmpint (r_rtc_ice_transport_close (peer.a), ==, R_RTC_OK);
    r_assert_cmpuint (peer.closed, ==, 1);
  }
  test_dtls13_peer_teardown (&peer);
}
RTEST_END;

/* So it is when the handshake fails, which here is for want of an answer. */
RTEST_LOOP (rrtc, dtls_peer_never_answers, RTEST_FAST,
    0, R_N_ELEMENTS (test_dtls_roles) * R_N_ELEMENTS (test_dtls13_closed_cbs))
{
  RRtcCryptoRole role = test_dtls_roles[__i % R_N_ELEMENTS (test_dtls_roles)];
  TestDtls13Peer peer;
  RClockTime next;

  test_dtls13_peer_setup (&peer, role, &test_dtls13_closed_cbs[__i / R_N_ELEMENTS (test_dtls_roles)]);
  if (role == R_RTC_CRYPTO_ROLE_SERVER) {
    test_dtls13_peer_start_client (&peer, R_TLS_VERSION_DTLS_1_3, TRUE);
    r_tls_client_unref (peer.client);
    peer.client = NULL;
  }

  while ((next = r_clock_first_timeout (peer.clock)) != R_CLOCK_TIME_INFINITE) {
    r_assert_cmpuint (peer.closed, ==, 0);
    r_assert (r_test_clock_update_time (peer.clock, next));
    r_ev_loop_run (peer.loop, R_EV_LOOP_RUN_NOWAIT);
  }
  r_assert_cmpuint (peer.ready, ==, 0);
  r_assert_cmpuint (peer.closed, ==, 1);
  r_assert_cmpint (peer.state, ==, R_RTC_CRYPTO_STATE_FAILED);
  test_dtls13_peer_teardown (&peer);
}
RTEST_END;

/* What the transport was told to expect, and whether that is the certificate the peer has. Only
 * the strongest hash counts. */
static const struct {
  struct {
    RMsgDigestType md;
    rboolean match;
  } added[3];
  rsize count;
  rboolean ok;
} test_dtls_fingerprints[] = {
  { { { R_MSG_DIGEST_TYPE_SHA1, TRUE } }, 1, TRUE },
  { { { R_MSG_DIGEST_TYPE_SHA224, TRUE } }, 1, TRUE },
  { { { R_MSG_DIGEST_TYPE_SHA256, TRUE } }, 1, TRUE },
  { { { R_MSG_DIGEST_TYPE_SHA384, TRUE } }, 1, TRUE },
  { { { R_MSG_DIGEST_TYPE_SHA512, TRUE } }, 1, TRUE },
  { { { R_MSG_DIGEST_TYPE_SHA256, FALSE } }, 1, FALSE },
  { { { R_MSG_DIGEST_TYPE_SHA256, FALSE }, { R_MSG_DIGEST_TYPE_SHA256, FALSE }, { R_MSG_DIGEST_TYPE_SHA256, TRUE } }, 3, TRUE },
  { { { R_MSG_DIGEST_TYPE_SHA256, TRUE }, { R_MSG_DIGEST_TYPE_SHA256, FALSE } }, 2, TRUE },
  { { { R_MSG_DIGEST_TYPE_SHA1, TRUE }, { R_MSG_DIGEST_TYPE_SHA256, FALSE } }, 2, FALSE },
  { { { R_MSG_DIGEST_TYPE_SHA256, FALSE }, { R_MSG_DIGEST_TYPE_SHA1, TRUE } }, 2, FALSE },
  { { { R_MSG_DIGEST_TYPE_SHA1, FALSE }, { R_MSG_DIGEST_TYPE_SHA512, TRUE }, { R_MSG_DIGEST_TYPE_SHA256, FALSE } }, 3, TRUE },
};

RTEST_LOOP (rrtc, dtls_fingerprint, RTEST_FAST,
    0, R_N_ELEMENTS (test_dtls_fingerprints) * R_N_ELEMENTS (test_dtls_roles) * R_N_ELEMENTS (test_dtls_versions))
{
  rsize i, c = __i / (R_N_ELEMENTS (test_dtls_roles) * R_N_ELEMENTS (test_dtls_versions));
  RRtcCryptoRole role = test_dtls_roles[__i % R_N_ELEMENTS (test_dtls_roles)];
  RTLSVersion version = test_dtls_versions[__i / R_N_ELEMENTS (test_dtls_roles) % R_N_ELEMENTS (test_dtls_versions)];
  TestDtls13Peer peer;

  test_dtls13_peer_init (&peer, role);
  for (i = 0; i < test_dtls_fingerprints[c].count; i++)
    test_dtls_add_fingerprint (peer.dtls, peer.cert, test_dtls_fingerprints[c].added[i].md, test_dtls_fingerprints[c].added[i].match);
  peer.recv = test_dtls13_peer_add_receiver (&peer, "audio", &test_dtls13_peer_cbs);
  test_dtls13_peer_start_session (&peer, role, version);
  test_dtls13_peer_pump (&peer);

  if (test_dtls_fingerprints[c].ok) {
    r_assert_cmpuint (peer.ready, ==, 1);
    r_assert_cmpuint (peer.closed, ==, 0);
    r_assert_cmpuint (peer.alert, ==, 0);
    r_assert_cmpint (peer.state, ==, R_RTC_CRYPTO_STATE_CONNECTED);
  } else {
    r_assert_cmpint (peer.state, ==, R_RTC_CRYPTO_STATE_FAILED);
    r_assert_cmpuint (peer.ready, ==, 0);
    r_assert_cmpuint (peer.closed, ==, 1);
    r_assert_cmpuint (peer.alert, ==, R_TLS_ALERT_TYPE_BAD_CERTIFICATE);
  }
  test_dtls13_peer_teardown (&peer);
}
RTEST_END;

/* A client that doesn't say who it is can't be the right one. */
RTEST_LOOP (rrtc, dtls_client_without_certificate, RTEST_FAST, 0, R_N_ELEMENTS (test_dtls_versions))
{
  static const RTLSAlertType alerts[R_N_ELEMENTS (test_dtls_versions)] = {
    R_TLS_ALERT_TYPE_HANDSHAKE_FAILURE, R_TLS_ALERT_TYPE_CERTIFICATE_REQUIRED
  };
  TestDtls13Peer peer;

  test_dtls13_peer_setup (&peer, R_RTC_CRYPTO_ROLE_SERVER, &test_dtls13_peer_cbs);
  test_dtls13_peer_start_client (&peer, test_dtls_versions[__i], FALSE);
  test_dtls13_peer_pump (&peer);
  r_assert_cmpuint (peer.ready, ==, 0);
  r_assert_cmpuint (peer.closed, ==, 1);
  r_assert_cmpuint (peer.alert, ==, alerts[__i]);
  test_dtls13_peer_teardown (&peer);
}
RTEST_END;

/* Without a fingerprint anybody would do, so it doesn't start before it has one. */
RTEST_LOOP (rrtc, dtls_start_without_fingerprint, RTEST_FAST, 0, R_N_ELEMENTS (test_dtls_roles))
{
  TestDtls13Peer peer;
  RRtcRtpParameters * params;
  RRtcRtpSender * send;
  static const RRtcRtpSenderCallbacks cbs = { test_dtls_peer_noop, test_dtls_peer_noop, NULL };

  test_dtls13_peer_init (&peer, test_dtls_roles[__i]);
  r_assert_cmpptr ((params = r_rtc_rtp_parameters_new ("audio", -1)), !=, NULL);
  r_assert_cmpptr ((peer.recv = r_rtc_session_create_rtp_receiver (peer.session, "audio", -1,
          &test_dtls13_peer_cbs, &peer, NULL, peer.dtls, peer.dtls)), !=, NULL);
  r_assert_cmpptr ((send = r_rtc_session_create_rtp_sender (peer.session, "audio", -1,
          &cbs, &peer, NULL, peer.dtls, peer.dtls)), !=, NULL);

  r_assert_cmpint (r_rtc_crypto_transport_start (NULL, peer.loop), ==, R_RTC_INVAL);
  r_assert_cmpint (r_rtc_crypto_transport_start (peer.dtls, NULL), ==, R_RTC_INVAL);
  r_assert_cmpint (r_rtc_crypto_transport_start (peer.dtls, peer.loop), ==, R_RTC_INCOMPLETE);
  r_assert_cmpint (r_rtc_rtp_receiver_start (peer.recv, params, peer.loop), ==, R_RTC_INCOMPLETE);
  r_assert_cmpint (r_rtc_rtp_receiver_stop (peer.recv), ==, R_RTC_WRONG_STATE);
  r_assert_cmpint (r_rtc_rtp_sender_start (send, params, peer.loop), ==, R_RTC_INCOMPLETE);
  r_assert_cmpint (r_rtc_rtp_sender_stop (send), ==, R_RTC_WRONG_STATE);
  r_assert_cmpuint (r_queue_size (&peer.in), ==, 0);
  r_assert_cmpint (r_rtc_crypto_transport_get_state (peer.dtls), ==, R_RTC_CRYPTO_STATE_NEW);

  test_dtls_add_fingerprint (peer.dtls, peer.cert, R_MSG_DIGEST_TYPE_SHA256, TRUE);
  r_assert_cmpint (r_rtc_rtp_receiver_start (peer.recv, params, peer.loop), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_sender_start (send, params, peer.loop), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_crypto_transport_start (peer.dtls, peer.loop), ==, R_RTC_WRONG_STATE);
  r_assert_cmpint (r_rtc_crypto_transport_get_state (peer.dtls), ==, R_RTC_CRYPTO_STATE_CONNECTING);
  test_dtls13_peer_start_session (&peer, test_dtls_roles[__i], R_TLS_VERSION_DTLS_1_3);
  test_dtls13_peer_pump (&peer);
  r_assert_cmpuint (peer.ready, ==, 1);

  r_assert_cmpint (r_rtc_rtp_sender_stop (send), ==, R_RTC_OK);
  r_rtc_rtp_sender_unref (send);
  r_rtc_rtp_parameters_unref (params);
  test_dtls13_peer_teardown (&peer);
}
RTEST_END;

#define TEST_DTLS_SHA1    "00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:AA:BB:CC:DD"
#define TEST_DTLS_SHA256  TEST_DTLS_SHA1 ":00:01:02:03:04:05:06:07:08:09:0a:0b"

static const struct {
  RMsgDigestType md;
  const rchar * str;
  rssize size;
  RRtcError res;
} test_dtls_fingerprint_args[] = {
  { R_MSG_DIGEST_TYPE_SHA1, TEST_DTLS_SHA1, -1, R_RTC_OK },
  { R_MSG_DIGEST_TYPE_SHA256, TEST_DTLS_SHA256, -1, R_RTC_OK },
  { R_MSG_DIGEST_TYPE_SHA1, TEST_DTLS_SHA256, 59, R_RTC_OK },
  { R_MSG_DIGEST_TYPE_SHA1, TEST_DTLS_SHA256, 60, R_RTC_INVAL },
  { R_MSG_DIGEST_TYPE_SHA1, TEST_DTLS_SHA256, 58, R_RTC_INVAL },
  { R_MSG_DIGEST_TYPE_SHA1, TEST_DTLS_SHA1, 0, R_RTC_INVAL },
  { R_MSG_DIGEST_TYPE_SHA1, NULL, 0, R_RTC_INVAL },
  { R_MSG_DIGEST_TYPE_SHA256, TEST_DTLS_SHA1, -1, R_RTC_INVAL },
  { R_MSG_DIGEST_TYPE_SHA1, TEST_DTLS_SHA256, -1, R_RTC_INVAL },
  { R_MSG_DIGEST_TYPE_SHA1, "00 11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:AA:BB:CC:DD", -1, R_RTC_INVAL },
  { R_MSG_DIGEST_TYPE_SHA1, "00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:AA:BB:CC:DG", -1, R_RTC_INVAL },
  { R_MSG_DIGEST_TYPE_SHA1, "00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:AA:BB:CC:-1", -1, R_RTC_INVAL },
  { R_MSG_DIGEST_TYPE_MD5, "00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff", -1, R_RTC_INVAL },
  { R_MSG_DIGEST_TYPE_MD2, "00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff", -1, R_RTC_INVAL },
  { R_MSG_DIGEST_TYPE_SHAKE256, "", -1, R_RTC_INVAL },
  { R_MSG_DIGEST_TYPE_NONE, TEST_DTLS_SHA1, -1, R_RTC_INVAL },
  { R_MSG_DIGEST_TYPE_COUNT, TEST_DTLS_SHA1, -1, R_RTC_INVAL },
};

/* What isn't a fingerprint is no reason to start either. */
RTEST_LOOP (rrtc, dtls_fingerprint_args, RTEST_FAST, 0, R_N_ELEMENTS (test_dtls_fingerprint_args))
{
  TestDtls13Peer peer;
  RRtcError res = test_dtls_fingerprint_args[__i].res;

  test_dtls13_peer_init (&peer, R_RTC_CRYPTO_ROLE_SERVER);
  r_assert_cmpint (r_rtc_crypto_transport_add_remote_fingerprint (peer.dtls, test_dtls_fingerprint_args[__i].md,
        test_dtls_fingerprint_args[__i].str, test_dtls_fingerprint_args[__i].size), ==, res);
  r_assert_cmpint (r_rtc_crypto_transport_start (peer.dtls, peer.loop), ==,
      res == R_RTC_OK ? R_RTC_OK : R_RTC_INCOMPLETE);
  if (res == R_RTC_OK)
    r_assert_cmpint (r_rtc_crypto_transport_add_remote_fingerprint (peer.dtls,
          R_MSG_DIGEST_TYPE_SHA1, TEST_DTLS_SHA1, -1), ==, R_RTC_WRONG_STATE);

  r_assert_cmpint (r_rtc_crypto_transport_add_remote_fingerprint (peer.raw,
        R_MSG_DIGEST_TYPE_SHA1, TEST_DTLS_SHA1, -1), ==, R_RTC_INVALID_TYPE);
  r_assert_cmpint (r_rtc_crypto_transport_add_remote_fingerprint (NULL,
        R_MSG_DIGEST_TYPE_SHA1, TEST_DTLS_SHA1, -1), ==, R_RTC_INVAL);
  test_dtls13_peer_teardown (&peer);
}
RTEST_END;

/* A fingerprint that there is no memory for leaves those that were there. */
RTEST (rrtc, dtls_fingerprint_out_of_memory, RTEST_FAST)
{
  static const RMsgDigestType mds[] = { R_MSG_DIGEST_TYPE_SHA256, R_MSG_DIGEST_TYPE_SHA512 };
  static const rchar sha512[] = TEST_DTLS_SHA256 ":" TEST_DTLS_SHA256;
  TestDtls13Peer peer;
  RRtcError ret;
  rsize i;

  test_dtls13_peer_init (&peer, R_RTC_CRYPTO_ROLE_SERVER);
  test_dtls_add_fingerprint (peer.dtls, peer.cert, R_MSG_DIGEST_TYPE_SHA256, TRUE);
  r_test_oom_install ();
  r_test_oom_max = 1;
  for (i = 0; i < R_N_ELEMENTS (mds); i++) {
    r_test_oom_arm (0);
    ret = r_rtc_crypto_transport_add_remote_fingerprint (peer.dtls, mds[i], sha512,
        3 * (rssize) r_msg_digest_type_size (mds[i]) - 1);
    r_assert_cmpuint (r_test_oom_disarm (), ==, 1);
    r_assert_cmpint (ret, ==, R_RTC_OOM);
  }
  r_test_oom_uninstall ();

  peer.recv = test_dtls13_peer_add_receiver (&peer, "audio", &test_dtls13_peer_cbs);
  test_dtls13_peer_start_client (&peer, R_TLS_VERSION_DTLS_1_3, TRUE);
  test_dtls13_peer_pump (&peer);
  r_assert_cmpuint (peer.ready, ==, 1);
  test_dtls13_peer_teardown (&peer);
}
RTEST_END;

/* What the first receiver lets go of can be the second one, which isn't told anything then. */
RTEST (rrtc, drop_all_receivers_when_ready, RTEST_FAST)
{
  TestDtls13Peer peer;

  test_dtls13_peer_setup (&peer, R_RTC_CRYPTO_ROLE_SERVER, &test_dtls13_ready_cbs[0]);
  peer.video = test_dtls13_peer_add_receiver (&peer, "video", &test_dtls13_peer_cbs);
  test_dtls13_peer_start_client (&peer, R_TLS_VERSION_DTLS_1_3, TRUE);
  test_dtls13_peer_pump (&peer);
  r_assert_cmpuint (peer.ready, ==, 1);
  test_dtls13_peer_teardown (&peer);
}
RTEST_END;

/* When the first receiver closes the transport, the second one is told only that. */
RTEST (rrtc, close_when_first_is_ready, RTEST_FAST)
{
  TestDtls13Peer peer;

  test_dtls13_peer_setup (&peer, R_RTC_CRYPTO_ROLE_SERVER, &test_dtls13_ready_cbs[1]);
  peer.video = test_dtls13_peer_add_receiver (&peer, "video", &test_dtls13_peer_cbs);
  test_dtls13_peer_start_client (&peer, R_TLS_VERSION_DTLS_1_3, TRUE);
  test_dtls13_peer_pump (&peer);
  r_assert_cmpuint (peer.ready, ==, 1);
  r_assert_cmpuint (peer.closed, ==, 1);
  test_dtls13_peer_teardown (&peer);
}
RTEST_END;

/* Later than the transport is still in time to be told. */
RTEST (rrtc, start_when_connected, RTEST_FAST)
{
  static const RRtcRtpSenderCallbacks cbs = { test_dtls13_peer_ready, test_dtls13_peer_closed, NULL };
  TestDtls13Peer peer;
  RRtcRtpParameters * params;

  test_dtls13_peer_setup (&peer, R_RTC_CRYPTO_ROLE_SERVER, &test_dtls13_peer_cbs);
  test_dtls13_peer_start_client (&peer, R_TLS_VERSION_DTLS_1_3, TRUE);
  test_dtls13_peer_pump (&peer);
  r_assert_cmpuint (peer.ready, ==, 1);

  peer.video = test_dtls13_peer_add_receiver (&peer, "video", &test_dtls13_peer_cbs);
  r_assert_cmpuint (peer.ready, ==, 2);

  r_assert_cmpptr ((params = r_rtc_rtp_parameters_new ("audio", -1)), !=, NULL);
  r_assert_cmpptr ((peer.send = r_rtc_session_create_rtp_sender (peer.session, "audio", -1,
          &cbs, &peer, NULL, peer.dtls, peer.dtls)), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_sender_start (peer.send, params, peer.loop), ==, R_RTC_OK);
  r_assert_cmpuint (peer.ready, ==, 3);

  /* Each time that it is started. */
  r_assert_cmpint (r_rtc_rtp_sender_stop (peer.send), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_sender_start (peer.send, params, peer.loop), ==, R_RTC_OK);
  r_assert_cmpuint (peer.ready, ==, 4);
  r_rtc_rtp_parameters_unref (params);

  r_assert_cmpint (r_rtc_crypto_transport_close (peer.dtls), ==, R_RTC_OK);
  r_assert_cmpuint (peer.closed, ==, 3);
  test_dtls13_peer_teardown (&peer);
}
RTEST_END;

/* The transport for RTP goes on when the one for RTCP can't be started, and is used once that can. */
RTEST (rrtc, dtls_rtcp_without_fingerprint, RTEST_FAST)
{
  TestDtls13Peer peers[2];
  RRtcRtpParameters * params;
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (peers); i++)
    test_dtls13_peer_init (&peers[i], R_RTC_CRYPTO_ROLE_SERVER);
  test_dtls_add_fingerprint (peers[0].dtls, peers[0].cert, R_MSG_DIGEST_TYPE_SHA256, TRUE);
  r_assert_cmpptr ((params = r_rtc_rtp_parameters_new ("audio", -1)), !=, NULL);
  r_assert_cmpptr ((peers[0].recv = r_rtc_session_create_rtp_receiver (peers[0].session, "audio", -1,
          &test_dtls13_peer_cbs, &peers[0], NULL, peers[0].dtls, peers[1].dtls)), !=, NULL);

  r_assert_cmpint (r_rtc_rtp_receiver_start (peers[0].recv, params, peers[0].loop), ==, R_RTC_INCOMPLETE);
  r_assert_cmpint (r_rtc_rtp_receiver_stop (peers[0].recv), ==, R_RTC_WRONG_STATE);
  r_assert_cmpint (r_rtc_crypto_transport_get_state (peers[0].dtls), ==, R_RTC_CRYPTO_STATE_CONNECTING);
  r_assert_cmpint (r_rtc_crypto_transport_get_state (peers[1].dtls), ==, R_RTC_CRYPTO_STATE_NEW);
  test_dtls13_peer_start_client (&peers[0], R_TLS_VERSION_DTLS_1_3, TRUE);
  test_dtls13_peer_pump (&peers[0]);
  r_assert_cmpint (r_rtc_crypto_transport_get_state (peers[0].dtls), ==, R_RTC_CRYPTO_STATE_CONNECTED);

  test_dtls_add_fingerprint (peers[1].dtls, peers[1].cert, R_MSG_DIGEST_TYPE_SHA256, TRUE);
  r_assert_cmpint (r_rtc_rtp_receiver_start (peers[0].recv, params, peers[0].loop), ==, R_RTC_OK);
  r_assert_cmpuint (peers[0].ready, ==, 0);
  test_dtls13_peer_start_client (&peers[1], R_TLS_VERSION_DTLS_1_3, TRUE);
  test_dtls13_peer_pump (&peers[1]);
  r_assert_cmpuint (peers[0].ready, ==, 1);
  r_assert_cmpuint (peers[0].closed, ==, 0);

  r_rtc_rtp_parameters_unref (params);
  for (i = 0; i < R_N_ELEMENTS (peers); i++)
    test_dtls13_peer_teardown (&peers[i]);
}
RTEST_END;

static const struct {
  rsize first;                  /* the transport that is connected first */
  rsize closed;                 /* and the one that is closed first */
  rboolean early;               /* before the other one is connected */
} test_dtls_apart[] = {
  { 0, 0, FALSE },
  { 0, 1, FALSE },
  { 1, 0, FALSE },
  { 1, 1, FALSE },
  { 0, 0, TRUE },
  { 1, 1, TRUE },
};

/* Without rtcp-mux it takes both transports to be ready, and one of them to be closed. */
RTEST_LOOP (rrtc, dtls_rtcp_apart, RTEST_FAST, 0, R_N_ELEMENTS (test_dtls_apart))
{
  static const RRtcRtpSenderCallbacks sendcbs = { test_dtls13_peer_ready, test_dtls13_peer_closed, NULL };
  rsize i, first = test_dtls_apart[__i].first, closed = test_dtls_apart[__i].closed;
  ruint ready = test_dtls_apart[__i].early ? 0 : 2;
  TestDtls13Peer peers[2];      /* the first one has it all */
  RRtcRtpParameters * params;

  for (i = 0; i < R_N_ELEMENTS (peers); i++) {
    test_dtls13_peer_init (&peers[i], R_RTC_CRYPTO_ROLE_SERVER);
    test_dtls_add_fingerprint (peers[i].dtls, peers[i].cert, R_MSG_DIGEST_TYPE_SHA256, TRUE);
  }
  r_assert_cmpptr ((params = r_rtc_rtp_parameters_new ("audio", -1)), !=, NULL);
  r_assert_cmpptr ((peers[0].recv = r_rtc_session_create_rtp_receiver (peers[0].session, "audio", -1,
          &test_dtls13_peer_cbs, &peers[0], NULL, peers[0].dtls, peers[1].dtls)), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_receiver_start (peers[0].recv, params, peers[0].loop), ==, R_RTC_OK);
  r_assert_cmpptr ((peers[0].send = r_rtc_session_create_rtp_sender (peers[0].session, "audio", -1,
          &sendcbs, &peers[0], NULL, peers[0].dtls, peers[1].dtls)), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_sender_start (peers[0].send, params, peers[0].loop), ==, R_RTC_OK);
  r_rtc_rtp_parameters_unref (params);

  test_dtls13_peer_start_client (&peers[first], R_TLS_VERSION_DTLS_1_3, TRUE);
  test_dtls13_peer_pump (&peers[first]);
  r_assert_cmpint (r_rtc_crypto_transport_get_state (peers[first].dtls), ==, R_RTC_CRYPTO_STATE_CONNECTED);
  r_assert_cmpuint (peers[0].ready, ==, 0);

  if (test_dtls_apart[__i].early)
    r_assert_cmpint (r_rtc_crypto_transport_close (peers[closed].dtls), ==, R_RTC_OK);
  test_dtls13_peer_start_client (&peers[1 - first], R_TLS_VERSION_DTLS_1_3, TRUE);
  test_dtls13_peer_pump (&peers[1 - first]);
  r_assert_cmpint (r_rtc_crypto_transport_get_state (peers[1 - first].dtls), ==, R_RTC_CRYPTO_STATE_CONNECTED);
  r_assert_cmpuint (peers[0].ready, ==, ready);

  r_assert_cmpint (r_rtc_crypto_transport_close (peers[closed].dtls), ==, R_RTC_OK);
  r_assert_cmpuint (peers[0].closed, ==, 2);
  r_assert_cmpint (r_rtc_crypto_transport_close (peers[1 - closed].dtls), ==, R_RTC_OK);
  r_assert_cmpuint (peers[0].closed, ==, 2);
  r_assert_cmpuint (peers[0].ready, ==, ready);

  for (i = 0; i < R_N_ELEMENTS (peers); i++)
    test_dtls13_peer_teardown (&peers[i]);
}
RTEST_END;

static void
test_rtc_count_packet (rpointer data, RBuffer * buf, rpointer ctx)
{
  (void) buf;
  (void) ctx;
  (*(ruint *) data)++;
}

/* Without rtcp-mux each packet has to go to the transport for its kind. */
RTEST (rrtc, send_rtp_and_rtcp_apart, RTEST_FAST)
{
  static const RRtcRtpSenderCallbacks sendcbs = { test_dtls_peer_noop, test_dtls_peer_noop, NULL };
  static const struct { ruint8 data[16]; rboolean rtcp; } pkts[] = {
    { { 0x80, 0x60, 0x00, 0x01, 0, 0, 0, 0, 0x11, 0x22, 0x33, 0x44, 0xaa, 0xbb, 0xcc, 0xdd }, FALSE },
    /* The marker bit, and a sequence number that is a length which fits. */
    { { 0x80, 0xe0, 0x00, 0x02, 0, 0, 0, 0, 0x11, 0x22, 0x33, 0x44, 0xaa, 0xbb, 0xcc, 0xdd }, FALSE },
    { { 0x80, 0xc9, 0x00, 0x01, 0x11, 0x22, 0x33, 0x44, 0x80, 0xc9, 0x00, 0x01, 0x11, 0x22, 0x33, 0x44 }, TRUE },
  };
  RRtcIceTransport * a[2], * b[2];
  RRtcCryptoTransport * ours[2], * peers[2];
  RRtcRtpSender * send;
  RRtcRtpParameters * params;
  RRtcSession * session;
  RPrng * prng;
  REvLoop * loop;
  RBuffer * buf;
  ruint count[2] = { 0, 0 }, want[2] = { 0, 0 };
  rsize i;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((session = r_rtc_session_new (prng)), !=, NULL);
  for (i = 0; i < R_N_ELEMENTS (ours); i++) {
    r_assert_cmpint (r_rtc_ice_transport_create_fake_pair (&a[i], &b[i]), ==, R_RTC_OK);
    r_assert_cmpptr ((ours[i] = r_rtc_session_create_raw_transport (session, a[i])), !=, NULL);
    r_assert_cmpptr ((peers[i] = r_rtc_session_create_raw_transport (session, b[i])), !=, NULL);
    r_assert_cmpint (r_rtc_crypto_transport_set_on_packet (peers[i], test_rtc_count_packet, &count[i], NULL), ==, R_RTC_OK);
    r_assert_cmpint (r_rtc_crypto_transport_start (peers[i], loop), ==, R_RTC_OK);
  }

  r_assert_cmpptr ((params = r_rtc_rtp_parameters_new ("audio", -1)), !=, NULL);
  r_assert_cmpptr ((send = r_rtc_session_create_rtp_sender (session, "audio", -1,
          &sendcbs, NULL, NULL, ours[0], ours[1])), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_sender_start (send, params, loop), ==, R_RTC_OK);
  r_rtc_rtp_parameters_unref (params);

  for (i = 0; i < R_N_ELEMENTS (pkts); i++) {
    r_assert_cmpptr ((buf = r_buffer_new_dup (pkts[i].data, sizeof (pkts[i].data))), !=, NULL);
    r_assert_cmpint (r_rtc_rtp_sender_send (send, buf), ==, R_RTC_OK);
    r_buffer_unref (buf);
    want[pkts[i].rtcp ? 1 : 0]++;
    r_assert_cmpuint (count[0], ==, want[0]);
    r_assert_cmpuint (count[1], ==, want[1]);
  }

  r_assert_cmpint (r_rtc_rtp_sender_stop (send), ==, R_RTC_OK);
  r_rtc_rtp_sender_unref (send);
  for (i = 0; i < R_N_ELEMENTS (ours); i++) {
    r_rtc_crypto_transport_unref (ours[i]);
    r_rtc_crypto_transport_unref (peers[i]);
    r_rtc_ice_transport_unref (a[i]);
    r_rtc_ice_transport_unref (b[i]);
  }
  r_rtc_session_unref (session);
  r_ev_loop_unref (loop);
  r_prng_unref (prng);
}
RTEST_END;

RTEST (rrtc, drop_all_receivers_when_closed, RTEST_FAST)
{
  static const RRtcRtpReceiverCallbacks cbs = {
    test_dtls13_peer_ready, test_dtls13_peer_closed_drop, test_dtls_peer_noop_buf, test_dtls_peer_noop_buf,
  };
  TestDtls13Peer peer;

  test_dtls13_peer_setup (&peer, R_RTC_CRYPTO_ROLE_SERVER, &cbs);
  peer.video = test_dtls13_peer_add_receiver (&peer, "video", &test_dtls13_peer_cbs);
  r_assert_cmpint (r_rtc_crypto_transport_close (peer.dtls), ==, R_RTC_OK);
  r_assert_cmpuint (peer.closed, ==, 1);
  test_dtls13_peer_teardown (&peer);
}
RTEST_END;

static void
test_dtls13_peer_closed_stop (rpointer data, rpointer ctx)
{
  test_dtls13_peer_closed (data, ctx);
  r_assert_cmpint (r_rtc_rtp_receiver_stop (ctx), ==, R_RTC_OK);
}

/* Each receiver is told, though they take themselves off the list. */
RTEST (rrtc, stop_receivers_when_closed, RTEST_FAST)
{
  static const RRtcRtpReceiverCallbacks cbs = {
    test_dtls13_peer_ready, test_dtls13_peer_closed_stop, test_dtls_peer_noop_buf, test_dtls_peer_noop_buf,
  };
  TestDtls13Peer peer;

  test_dtls13_peer_setup (&peer, R_RTC_CRYPTO_ROLE_SERVER, &cbs);
  peer.video = test_dtls13_peer_add_receiver (&peer, "video", &cbs);
  r_assert_cmpint (r_rtc_crypto_transport_close (peer.dtls), ==, R_RTC_OK);
  r_assert_cmpuint (peer.closed, ==, 2);
  test_dtls13_peer_teardown (&peer);
}
RTEST_END;

/* Two ICE transports over loopback, and what is on top of them. */
typedef struct {
  RPrng * prng;
  REvLoop * loop;
  RCryptoCert * cert;
  RCryptoKey * pk;
  RRtcSession * session;
  RRtcIceTransport * ice[2];
  RRtcCryptoTransport * crypto[2];
  RRtcIceProtocol proto;
  RQueue in;                    /* what a raw transport got */
} TestIcePair;

static void
test_ice_pair_packet (rpointer data, RBuffer * buf, rpointer ctx)
{
  (void) ctx;
  r_assert_cmpptr (r_queue_push (&((TestIcePair *) data)->in, r_buffer_ref (buf)), !=, NULL);
}

/* Over TCP the first one dials. */
static RRtcIceCandidate *
test_ice_pair_candidate (const TestIcePair * pair, RSocketAddress * addr, rboolean active)
{
  RRtcIceCandidate * cand;

  r_assert_cmpptr ((cand = r_rtc_ice_candidate_new_full ("1", -1, 1, R_RTC_ICE_COMPONENT_RTP,
          pair->proto, addr, R_RTC_ICE_CANDIDATE_HOST)), !=, NULL);
  if (pair->proto == R_RTC_ICE_PROTO_TCP)
    r_assert_cmpint (r_rtc_ice_candidate_add_ext (cand, "tcptype", -1, active ? "active" : "passive", -1), ==, R_RTC_OK);
  return cand;
}

static const rchar * const test_ice_pair_ufrag[] = { "ufrag0", "ufrag1" };
static const rchar * const test_ice_pair_pwd[] = { "password01234567", "password76543210" };

static void
test_ice_pair_set_credentials (TestIcePair * pair, ruint i)
{
  r_assert_cmpint (r_rtc_ice_transport_set_remote_credentials (pair->ice[i],
        test_ice_pair_ufrag[1 - i], -1, test_ice_pair_pwd[1 - i], -1), ==, R_RTC_OK);
}

/* When it is @late the first one doesn't have the credentials of the second one yet, so it can't
 * send checks, but it responds to them. */
static void
test_ice_pair_setup_full (TestIcePair * pair, RRtcIceRole role, RRtcIceProtocol proto, rboolean late)
{
  RSocketAddress * addr;
  RRtcIceCandidate * cand;
  ruint i;

  r_memset (pair, 0, sizeof (*pair));
  pair->proto = proto;
  r_queue_init (&pair->in);
  r_assert_cmpptr ((pair->prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((pair->loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((pair->cert = r_pem_parse_cert_from_data (R_STR_WITH_SIZE_ARGS (pemcert))), !=, NULL);
  r_assert_cmpptr ((pair->pk = r_pem_parse_key_from_data (R_STR_WITH_SIZE_ARGS (pempk), NULL, 0)), !=, NULL);
  r_assert_cmpptr ((pair->session = r_rtc_session_new (pair->prng)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);

  for (i = 0; i < R_N_ELEMENTS (pair->ice); i++) {
    r_assert_cmpptr ((pair->ice[i] = r_rtc_session_create_ice_transport (pair->session,
            test_ice_pair_ufrag[i], -1, test_ice_pair_pwd[i], -1)), !=, NULL);
    if (i > 0 || !late)
      test_ice_pair_set_credentials (pair, i);
    cand = test_ice_pair_candidate (pair, addr, i == 0);
    r_assert_cmpint (r_rtc_ice_transport_add_local_host_candidate (pair->ice[i], cand), ==, R_RTC_OK);
    r_rtc_ice_candidate_unref (cand);
  }
  r_socket_address_unref (addr);

  r_assert_cmpint (r_rtc_ice_transport_set_role (pair->ice[0], role), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_set_role (pair->ice[1], role == R_RTC_ICE_ROLE_CONTROLLING ?
        R_RTC_ICE_ROLE_CONTROLLED : R_RTC_ICE_ROLE_CONTROLLING), ==, R_RTC_OK);
}

static void
test_ice_pair_setup (TestIcePair * pair, RRtcIceRole role)
{
  test_ice_pair_setup_full (pair, role, R_RTC_ICE_PROTO_UDP, FALSE);
}

static void
test_ice_pair_add_raw (TestIcePair * pair, ruint i)
{
  r_assert_cmpptr ((pair->crypto[i] = r_rtc_session_create_raw_transport (pair->session, pair->ice[i])), !=, NULL);
  r_assert_cmpint (r_rtc_crypto_transport_set_on_packet (pair->crypto[i],
        test_ice_pair_packet, pair, NULL), ==, R_RTC_OK);
}

static void
test_ice_pair_add_dtls (TestIcePair * pair, ruint i, RRtcCryptoRole role)
{
  r_assert_cmpptr ((pair->crypto[i] = r_rtc_session_create_dtls_transport (pair->session, pair->ice[i],
          role, pair->cert, pair->pk)), !=, NULL);
  test_dtls_add_fingerprint (pair->crypto[i], pair->cert, R_MSG_DIGEST_TYPE_SHA256, TRUE);
}

/* The transports have to be started, as only that gives them an address. */
static void
test_ice_pair_exchange_candidates (TestIcePair * pair)
{
  RSocketAddress * addr;
  RRtcIceCandidate * cand;
  ruint i;

  for (i = 0; i < R_N_ELEMENTS (pair->ice); i++) {
    /* The one that dials has none. */
    addr = r_rtc_ice_transport_get_local_address (pair->ice[i]);
    if (pair->proto == R_RTC_ICE_PROTO_TCP && i == 0) {
      r_assert_cmpptr (addr, ==, NULL);
      continue;
    }
    r_assert_cmpptr (addr, !=, NULL);
    cand = test_ice_pair_candidate (pair, addr, FALSE);
    r_assert_cmpint (r_rtc_ice_transport_add_remote_candidate (pair->ice[1 - i], cand), ==, R_RTC_OK);
    r_rtc_ice_candidate_unref (cand);
    r_socket_address_unref (addr);
  }
}

static void
test_ice_pair_connect (TestIcePair * pair)
{
  ruint i;

  test_ice_pair_exchange_candidates (pair);
  for (i = 0; i < 1000 && (r_rtc_ice_transport_get_state (pair->ice[0]) != R_RTC_ICE_STATE_CONNECTED ||
        r_rtc_ice_transport_get_state (pair->ice[1]) != R_RTC_ICE_STATE_CONNECTED); i++)
    r_ev_loop_run (pair->loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpint (r_rtc_ice_transport_get_state (pair->ice[0]), ==, R_RTC_ICE_STATE_CONNECTED);
  r_assert_cmpint (r_rtc_ice_transport_get_state (pair->ice[1]), ==, R_RTC_ICE_STATE_CONNECTED);
}

static void
test_ice_pair_teardown (TestIcePair * pair)
{
  ruint i;

  for (i = 0; i < R_N_ELEMENTS (pair->ice); i++) {
    if (pair->crypto[i] != NULL)
      r_rtc_crypto_transport_close (pair->crypto[i]);
    r_rtc_ice_transport_close (pair->ice[i]);
  }
  /* A connection stays until the other end is closed as well. */
  r_assert_cmpuint (r_ev_loop_run (pair->loop, R_EV_LOOP_RUN_LOOP), ==, 0);

  for (i = 0; i < R_N_ELEMENTS (pair->ice); i++) {
    if (pair->crypto[i] != NULL)
      r_rtc_crypto_transport_unref (pair->crypto[i]);
    r_rtc_ice_transport_unref (pair->ice[i]);
  }
  r_rtc_session_unref (pair->session);
  r_queue_clear (&pair->in, r_buffer_unref);
  r_crypto_key_unref (pair->pk);
  r_crypto_cert_unref (pair->cert);
  r_ev_loop_unref (pair->loop);
  r_prng_unref (pair->prng);
}

/* The record number tells the first ClientHello from one that was sent again. */
static void
test_ice_pair_expect_first_hello (TestIcePair * pair)
{
  static const ruint8 first[8] = { 0 };       /* epoch and sequence number */
  ruint8 hdr[3 + sizeof (first)];
  ruint i;

  for (i = 0; i < 1000 && r_queue_size (&pair->in) == 0; i++)
    r_ev_loop_run (pair->loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpuint (r_queue_size (&pair->in), >, 0);
  r_assert_cmpuint (r_buffer_extract (r_queue_peek (&pair->in), 0, hdr, sizeof (hdr)), ==, sizeof (hdr));
  r_assert_cmphex (hdr[0], ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpmem (&hdr[3], ==, first, sizeof (first));
}

static const RRtcIceRole test_ice_roles[] = { R_RTC_ICE_ROLE_CONTROLLING, R_RTC_ICE_ROLE_CONTROLLED };

/* The ClientHello isn't sent before ICE has somewhere to send it. */
SOCKETS_RTEST_LOOP (rrtc, dtls_client_waits_for_ice, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_ice_roles))
{
  TestIcePair pair;

  test_ice_pair_setup (&pair, test_ice_roles[__i]);
  test_ice_pair_add_dtls (&pair, 0, R_RTC_CRYPTO_ROLE_CLIENT);
  test_ice_pair_add_raw (&pair, 1);
  r_assert_cmpint (r_rtc_crypto_transport_start (pair.crypto[0], pair.loop), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_crypto_transport_start (pair.crypto[1], pair.loop), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_crypto_transport_get_state (pair.crypto[1]), ==, R_RTC_CRYPTO_STATE_CONNECTING);
  test_ice_pair_connect (&pair);
  r_assert_cmpint (r_rtc_crypto_transport_get_state (pair.crypto[1]), ==, R_RTC_CRYPTO_STATE_CONNECTED);
  test_ice_pair_expect_first_hello (&pair);
  test_ice_pair_teardown (&pair);
}
RTEST_END;

typedef struct {
  TestIcePair pair;
  TestDtls13Peer peer;          /* the client, on top of the raw transport */
  RRtcRtpReceiver * recv;
  ruint ready, closed;
} TestDtlsEarly;

static void
test_dtls_early_ready (rpointer data, rpointer ctx)
{
  (void) ctx;
  ((TestDtlsEarly *) data)->ready++;
}

static void
test_dtls_early_ready_close (rpointer data, rpointer ctx)
{
  TestDtlsEarly * early = data;

  test_dtls_early_ready (data, ctx);
  r_assert_cmpint (r_rtc_crypto_transport_close (early->pair.crypto[0]), ==, R_RTC_OK);
}

static void
test_dtls_early_drop (TestDtlsEarly * early)
{
  r_rtc_rtp_receiver_unref (early->recv);
  r_rtc_crypto_transport_unref (early->pair.crypto[0]);
  early->recv = NULL;
  early->pair.crypto[0] = NULL;
}

static void
test_dtls_early_ready_drop (rpointer data, rpointer ctx)
{
  test_dtls_early_ready (data, ctx);
  test_dtls_early_drop (data);
}

static void
test_dtls_early_closed (rpointer data, rpointer ctx)
{
  (void) ctx;
  ((TestDtlsEarly *) data)->closed++;
}

/* The client has a path to the server, which has none to the client, and has sent its first
 * flight. The server doesn't try to answer. */
static void
test_dtls_early_setup (TestDtlsEarly * early, RTLSVersion version, const RRtcRtpReceiverCallbacks * cbs)
{
  TestIcePair * pair = &early->pair;
  RRtcRtpParameters * params;
  ruint i;

  r_memset (early, 0, sizeof (*early));
  test_ice_pair_setup_full (pair, R_RTC_ICE_ROLE_CONTROLLED, R_RTC_ICE_PROTO_UDP, TRUE);
  test_ice_pair_add_dtls (pair, 0, R_RTC_CRYPTO_ROLE_SERVER);
  test_ice_pair_add_raw (pair, 1);
  r_assert_cmpptr ((early->recv = r_rtc_session_create_rtp_receiver (pair->session, "audio", -1,
          cbs, early, NULL, pair->crypto[0], pair->crypto[0])), !=, NULL);
  r_assert_cmpptr ((params = r_rtc_rtp_parameters_new ("audio", -1)), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_receiver_start (early->recv, params, pair->loop), ==, R_RTC_OK);
  r_rtc_rtp_parameters_unref (params);
  r_assert_cmpint (r_rtc_crypto_transport_start (pair->crypto[1], pair->loop), ==, R_RTC_OK);
  test_ice_pair_exchange_candidates (pair);
  for (i = 0; i < 1000 && r_rtc_crypto_transport_get_state (pair->crypto[1]) != R_RTC_CRYPTO_STATE_CONNECTED; i++)
    r_ev_loop_run (pair->loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpint (r_rtc_crypto_transport_get_state (pair->crypto[1]), ==, R_RTC_CRYPTO_STATE_CONNECTED);

  early->peer.raw = pair->crypto[1];
  early->peer.prng = pair->prng;
  early->peer.loop = pair->loop;
  early->peer.cert = pair->cert;
  early->peer.pk = pair->pk;
  r_queue_init (&early->peer.in);
  r_assert_cmpint (r_rtc_crypto_transport_set_on_packet (pair->crypto[1],
        test_dtls13_session_packet, &early->peer, NULL), ==, R_RTC_OK);
  test_dtls13_peer_start_client (&early->peer, version, TRUE);
  test_ice_run_hops (pair->loop, 4);
  r_assert_cmpuint (early->peer.sent, >, 0);
  r_assert_cmpuint (r_queue_size (&early->peer.in), ==, 0);
  r_assert_cmpint (r_rtc_ice_transport_get_state (pair->ice[0]), ==, R_RTC_ICE_STATE_CHECKING);
}

static void
test_dtls_early_teardown (TestDtlsEarly * early)
{
  if (early->recv != NULL)
    r_rtc_rtp_receiver_unref (early->recv);
  r_tls_client_unref (early->peer.client);
  r_queue_clear (&early->peer.in, r_buffer_unref);
  test_ice_pair_teardown (&early->pair);
}

static const RRtcRtpReceiverCallbacks test_dtls_early_cbs[] = {
  { test_dtls_early_ready, test_dtls_early_closed, test_dtls_peer_noop_buf, test_dtls_peer_noop_buf },
  { test_dtls_early_ready_close, test_dtls_early_closed, test_dtls_peer_noop_buf, test_dtls_peer_noop_buf },
  { test_dtls_early_ready_drop, test_dtls_early_closed, test_dtls_peer_noop_buf, test_dtls_peer_noop_buf },
};

/* What the server gets before it has a path is answered as soon as it has one, and not only when
 * it's sent again. */
SOCKETS_RTEST_LOOP (rrtc, dtls_server_waits_for_ice, RTEST_FAST | RTEST_SYSTEM,
    0, R_N_ELEMENTS (test_dtls_versions) * R_N_ELEMENTS (test_dtls_early_cbs))
{
  static const ruint8 first[8] = { 0 };       /* epoch and sequence number */
  TestDtlsEarly early;
  rsize how = __i / R_N_ELEMENTS (test_dtls_versions);
  ruint8 hdr[3 + sizeof (first)];
  ruint i;

  test_dtls_early_setup (&early, test_dtls_versions[__i % R_N_ELEMENTS (test_dtls_versions)], &test_dtls_early_cbs[how]);
  test_ice_pair_set_credentials (&early.pair, 0);
  for (i = 0; i < 1000 && r_queue_size (&early.peer.in) == 0; i++)
    r_ev_loop_run (early.pair.loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpuint (r_buffer_extract (r_queue_peek (&early.peer.in), 0, hdr, sizeof (hdr)), ==, sizeof (hdr));
  r_assert_cmphex (hdr[0], ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpmem (&hdr[3], ==, first, sizeof (first));

  for (i = 0; i < 1000 && early.ready == 0; i++) {
    test_dtls13_peer_pump (&early.peer);
    r_ev_loop_run (early.pair.loop, R_EV_LOOP_RUN_ONCE);
  }
  r_assert_cmpuint (early.ready, ==, 1);
  r_assert_cmpuint (early.closed, ==, how == 1 ? 1 : 0);
  test_dtls_early_teardown (&early);
}
RTEST_END;

static const rboolean test_dtls_early_drops[] = { FALSE, TRUE };

/* Nothing is left of it if there is never a path. */
SOCKETS_RTEST_LOOP (rrtc, dtls_server_early_close, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_dtls_early_drops))
{
  TestDtlsEarly early;

  test_dtls_early_setup (&early, R_TLS_VERSION_DTLS_1_3, &test_dtls_early_cbs[0]);
  if (test_dtls_early_drops[__i])
    test_dtls_early_drop (&early);
  else
    r_assert_cmpint (r_rtc_crypto_transport_close (early.pair.crypto[0]), ==, R_RTC_OK);
  r_assert_cmpuint (early.ready, ==, 0);
  test_dtls_early_teardown (&early);
}
RTEST_END;

/* ICE can be connected before there is anything on top of it that was started. What comes from
 * the peer until then is no answer to the client. */
SOCKETS_RTEST (rrtc, dtls_client_after_ice, RTEST_FAST | RTEST_SYSTEM)
{
  static const ruint8 stray[] = { 0x16, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff };
  TestIcePair pair;
  RBuffer * buf;

  test_ice_pair_setup (&pair, R_RTC_ICE_ROLE_CONTROLLING);
  test_ice_pair_add_dtls (&pair, 0, R_RTC_CRYPTO_ROLE_CLIENT);
  test_ice_pair_add_raw (&pair, 1);
  r_assert_cmpint (r_rtc_ice_transport_start (pair.ice[0], pair.loop), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_crypto_transport_start (pair.crypto[1], pair.loop), ==, R_RTC_OK);
  test_ice_pair_connect (&pair);

  r_assert_cmpptr ((buf = r_buffer_new_dup (stray, sizeof (stray))), !=, NULL);
  r_assert_cmpint (r_rtc_crypto_transport_send (pair.crypto[1], buf), ==, R_RTC_OK);
  r_buffer_unref (buf);
  test_ice_run_hops (pair.loop, 1);
  r_assert_cmpuint (r_queue_size (&pair.in), ==, 0);

  r_assert_cmpint (r_rtc_crypto_transport_start (pair.crypto[0], pair.loop), ==, R_RTC_OK);
  test_ice_pair_expect_first_hello (&pair);
  test_ice_pair_teardown (&pair);
}
RTEST_END;

/* A handshake that can't even begin isn't left at that, with nobody told. */
SOCKETS_RTEST (rrtc, dtls_client_cant_start, RTEST_FAST | RTEST_SYSTEM)
{
  static const RRtcRtpReceiverCallbacks cbs = {
    test_dtls_peer_ready, test_dtls_peer_closed, test_dtls_peer_noop_buf, test_dtls_peer_noop_buf,
  };
  TestIcePair pair;
  TestDtlsPeer peer = { 0, 0 };
  RRtcRtpReceiver * recv;
  RRtcRtpParameters * params;
  RFailPrng fail;
  RPrng * prng;
  RRtcSession * session;
  ruint i;

  test_ice_pair_setup (&pair, R_RTC_ICE_ROLE_CONTROLLING);
  r_assert_cmpptr ((prng = r_fail_prng_new (&fail, 0, FALSE)), !=, NULL);
  r_assert_cmpptr ((session = r_rtc_session_new_full ("fail", -1, prng)), !=, NULL);
  r_assert_cmpptr ((pair.crypto[0] = r_rtc_session_create_dtls_transport (session, pair.ice[0],
          R_RTC_CRYPTO_ROLE_CLIENT, pair.cert, pair.pk)), !=, NULL);
  test_dtls_add_fingerprint (pair.crypto[0], pair.cert, R_MSG_DIGEST_TYPE_SHA256, TRUE);
  test_ice_pair_add_raw (&pair, 1);
  r_assert_cmpptr ((recv = r_rtc_session_create_rtp_receiver (pair.session, "audio", -1,
          &cbs, &peer, NULL, pair.crypto[0], pair.crypto[0])), !=, NULL);
  r_assert_cmpptr ((params = r_rtc_rtp_parameters_new ("audio", -1)), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_receiver_start (recv, params, pair.loop), ==, R_RTC_OK);
  r_rtc_rtp_parameters_unref (params);
  r_assert_cmpint (r_rtc_crypto_transport_start (pair.crypto[1], pair.loop), ==, R_RTC_OK);

  test_ice_pair_exchange_candidates (&pair);
  for (i = 0; i < 1000 && peer.closed == 0; i++)
    r_ev_loop_run (pair.loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpuint (peer.closed, ==, 1);
  r_assert_cmpuint (peer.ready, ==, 0);
  r_assert_cmpint (r_rtc_ice_transport_get_state (pair.ice[0]), ==, R_RTC_ICE_STATE_CLOSED);
  r_assert_cmpuint (fail.failed, >, 0);

  r_assert_cmpint (r_rtc_rtp_receiver_stop (recv), ==, R_RTC_OK);
  r_rtc_rtp_receiver_unref (recv);
  test_ice_pair_teardown (&pair);
  r_rtc_session_unref (session);
  r_prng_unref (prng);
}
RTEST_END;

static const struct {
  RRtcIceRole role;
  RRtcIceProtocol proto;
  rsize closer;
} test_ice_ends[] = {
  { R_RTC_ICE_ROLE_CONTROLLING, R_RTC_ICE_PROTO_UDP, 0 },
  { R_RTC_ICE_ROLE_CONTROLLED, R_RTC_ICE_PROTO_UDP, 1 },
#if !(defined (R_OS_WIN32) && defined (R_EV_USE_RPOLL))
  /* That backend is slow to see what happens to a connection. */
  { R_RTC_ICE_ROLE_CONTROLLING, R_RTC_ICE_PROTO_TCP, 0 },
  { R_RTC_ICE_ROLE_CONTROLLED, R_RTC_ICE_PROTO_TCP, 1 },
#endif
};

/* All of it at once, between two DTLS transports, until one is closed. */
SOCKETS_RTEST_LOOP (rrtc, dtls_over_ice, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_ice_ends))
{
  static const RRtcCryptoRole roles[] = { R_RTC_CRYPTO_ROLE_CLIENT, R_RTC_CRYPTO_ROLE_SERVER };
  static const rchar * mids[] = { "audio0", "audio1" };
  static const RRtcRtpReceiverCallbacks cbs = {
    test_dtls_peer_ready, test_dtls_peer_closed, test_dtls_peer_noop_buf, test_dtls_peer_noop_buf,
  };
  TestIcePair pair;
  TestDtlsPeer peers[R_N_ELEMENTS (roles)];
  RRtcRtpReceiver * recv[R_N_ELEMENTS (roles)];
  RRtcRtpParameters * params;
  rsize i, closer = test_ice_ends[__i].closer, other = 1 - closer;

  r_memset (peers, 0, sizeof (peers));
  test_ice_pair_setup_full (&pair, test_ice_ends[__i].role, test_ice_ends[__i].proto, FALSE);
  r_assert_cmpptr ((params = r_rtc_rtp_parameters_new ("audio", -1)), !=, NULL);
  for (i = 0; i < R_N_ELEMENTS (roles); i++) {
    test_ice_pair_add_dtls (&pair, (ruint) i, roles[i]);
    r_assert_cmpptr ((recv[i] = r_rtc_session_create_rtp_receiver (pair.session, mids[i], -1,
            &cbs, &peers[i], NULL, pair.crypto[i], pair.crypto[i])), !=, NULL);
    r_assert_cmpint (r_rtc_rtp_receiver_start (recv[i], params, pair.loop), ==, R_RTC_OK);
  }
  r_rtc_rtp_parameters_unref (params);

  r_assert_cmpint (r_rtc_crypto_transport_get_state (pair.crypto[0]), ==, R_RTC_CRYPTO_STATE_CONNECTING);
  test_ice_pair_connect (&pair);
  for (i = 0; i < 1000 && (peers[0].ready == 0 || peers[1].ready == 0); i++)
    r_ev_loop_run (pair.loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpuint (peers[0].ready, ==, 1);
  r_assert_cmpuint (peers[1].ready, ==, 1);
  r_assert_cmpuint (peers[other].closed, ==, 0);

  r_assert_cmpint (r_rtc_crypto_transport_close (pair.crypto[closer]), ==, R_RTC_OK);
  for (i = 0; i < 1000 && peers[other].closed == 0; i++)
    r_ev_loop_run (pair.loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpuint (peers[closer].closed, ==, 1);
  r_assert_cmpuint (peers[other].closed, ==, 1);
  r_assert_cmpint (r_rtc_crypto_transport_get_state (pair.crypto[other]), ==, R_RTC_CRYPTO_STATE_CLOSED);
  r_assert_cmpint (r_rtc_ice_transport_get_state (pair.ice[other]), ==, R_RTC_ICE_STATE_CLOSED);

  for (i = 0; i < R_N_ELEMENTS (roles); i++) {
    r_assert_cmpint (r_rtc_rtp_receiver_stop (recv[i]), ==, R_RTC_OK);
    r_rtc_rtp_receiver_unref (recv[i]);
  }
  test_ice_pair_teardown (&pair);
}
RTEST_END;

static void
test_dtls_keep_packet (rpointer data, RBuffer * buf, rpointer ctx)
{
  RBuffer ** kept = data;
  (void) ctx;

  r_assert_cmpptr (*kept, ==, NULL);
  *kept = r_buffer_ref (buf);
}

static void
test_dtls_count_free (rpointer data)
{
  ruint * freed = data;
  (*freed)++;
}

/* Neither the packet nor its encrypted copy outlives the send. */
RTEST (rrtc, dtls_send_releases_packet, RTEST_FAST)
{
  static ruint8 rtp[] = {
    0x80, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44, 0x00
  };
  static ruint8 rtcp[] = { 0x80, 0xc9, 0x00, 0x01, 0x11, 0x22, 0x33, 0x44 };
  static ruint8 other[] = { 'n', 'o', 't', ' ', 'm', 'e', 'd', 'i', 'a' };
  static const struct {
    ruint8 * data;
    rsize size;
    RRtcError res;
  } packets[] = {
    { rtp, sizeof (rtp), R_RTC_OK },
    { rtcp, sizeof (rtcp), R_RTC_OK },
    { other, sizeof (other), R_RTC_INVALID_MEDIA },
  };
  TestDtlsPair pair;
  RRtcCryptoTransport * raw;
  RBuffer * buf, * sent = NULL;
  ruint freed;
  rsize i;

  /* What the client sends ends up here instead of with the server. */
  test_dtls_pair_setup (&pair);
  r_assert_cmpptr ((raw = r_rtc_session_create_raw_transport (pair.srvses, pair.a)), !=, NULL);
  r_assert_cmpint (r_rtc_crypto_transport_set_on_packet (raw,
        test_dtls_keep_packet, &sent, NULL), ==, R_RTC_OK);

  for (i = 0; i < R_N_ELEMENTS (packets); i++) {
    freed = 0;
    r_assert_cmpptr ((buf = r_buffer_new_wrapped (R_MEM_FLAG_READONLY, packets[i].data,
            packets[i].size, packets[i].size, 0, &freed, test_dtls_count_free)), !=, NULL);
    r_assert_cmpint (r_rtc_crypto_transport_send (pair.cli, buf), ==, packets[i].res);
    r_assert_cmpuint (r_ref_refcount (buf), ==, 1);
    r_buffer_unref (buf);

    if (packets[i].res == R_RTC_OK) {
      r_assert_cmpptr (sent, !=, NULL);
      r_assert_cmpuint (r_ref_refcount (sent), ==, 1);
      r_buffer_unref (sent);
      sent = NULL;
    }
    r_assert_cmpptr (sent, ==, NULL);
    r_assert_cmpuint (freed, ==, 1);
  }

  r_rtc_crypto_transport_unref (raw);
  test_dtls_pair_teardown (&pair);
}
RTEST_END;

RTEST (rrtc, create_rtp_sender, RTEST_FAST)
{
  RPrng * prng;
  RCryptoCert * cert;
  RCryptoKey * pk;
  RRtcSession * session;
  RRtcIceTransport * ice;
  RRtcCryptoTransport * crypto;
  RRtcRtpParameters * params;
  REvLoop * loop;

  RRtcRtpSender * sender;

  const RRtcRtpSenderCallbacks cbs_null = { NULL, NULL, NULL };
  const RRtcRtpSenderCallbacks cbs = {
    test_rtc_send_ready,
    test_rtc_send_close,
    NULL,
  };

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (R_STR_WITH_SIZE_ARGS (pemcert))), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (R_STR_WITH_SIZE_ARGS (pempk), NULL, 0)), !=, NULL);
  r_assert_cmpptr ((session = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((ice = r_rtc_session_create_ice_transport (session,
        R_STR_WITH_SIZE_ARGS ("joe"), R_STR_WITH_SIZE_ARGS ("pwd"))), !=, NULL);
  r_assert_cmpptr ((crypto = r_rtc_session_create_dtls_transport (session,
        ice, R_RTC_CRYPTO_ROLE_SERVER, cert, pk)), !=, NULL);

  r_assert_cmpptr (r_rtc_session_create_rtp_sender (session, NULL, 0,
        NULL, NULL, NULL, NULL, NULL), ==, NULL);
  r_assert_cmpptr (r_rtc_session_create_rtp_sender (session, NULL, 0,
        NULL, NULL, NULL, crypto, crypto), ==, NULL);
  r_assert_cmpptr (r_rtc_session_create_rtp_sender (session, NULL, 0,
        &cbs_null, NULL, NULL, crypto, crypto), ==, NULL);
  r_assert_cmpptr (r_rtc_session_create_rtp_sender (session, NULL, 0,
        &cbs, NULL, NULL, crypto, crypto), ==, NULL);
  r_assert_cmpptr (r_rtc_session_create_rtp_sender (session,
        R_STR_WITH_SIZE_ARGS ("audio"), &cbs_null, NULL, NULL,
        crypto, crypto), ==, NULL);

  r_assert_cmpptr ((sender = r_rtc_session_create_rtp_sender (session,
          R_STR_WITH_SIZE_ARGS ("audio"), &cbs, NULL, NULL,
          crypto, crypto)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((params = r_rtc_rtp_parameters_new (R_STR_WITH_SIZE_ARGS ("audio"))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_sender_start (NULL, params, loop), ==, R_RTC_INVAL);
  r_assert_cmpint (r_rtc_rtp_sender_start (sender, NULL, loop), ==, R_RTC_INVAL);
  r_assert_cmpint (r_rtc_rtp_sender_start (sender, params, NULL), ==, R_RTC_INVAL);
  r_rtc_rtp_parameters_unref (params);
  r_ev_loop_unref (loop);
  r_rtc_rtp_sender_unref (sender);

  r_rtc_crypto_transport_unref (crypto);
  r_rtc_ice_transport_unref (ice);
  r_rtc_session_unref (session);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
  r_prng_unref (prng);
}
RTEST_END;

RTEST (rrtc, create_rtp_receiver, RTEST_FAST)
{
  RPrng * prng;
  RCryptoCert * cert;
  RCryptoKey * pk;
  RRtcSession * session;
  RRtcIceTransport * ice;
  RRtcCryptoTransport * crypto;
  RRtcRtpParameters * params;
  REvLoop * loop;

  RRtcRtpReceiver * receiver;

  const RRtcRtpReceiverCallbacks cbs_null = { NULL, NULL, NULL, NULL };
  const RRtcRtpReceiverCallbacks cbs = {
    test_rtc_recv_ready,
    test_rtc_recv_close,
    test_rtc_recv_rtp,
    test_rtc_recv_rtcp,
  };

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (R_STR_WITH_SIZE_ARGS (pemcert))), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (R_STR_WITH_SIZE_ARGS (pempk), NULL, 0)), !=, NULL);
  r_assert_cmpptr ((session = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((ice = r_rtc_session_create_ice_transport (session,
        R_STR_WITH_SIZE_ARGS ("joe"), R_STR_WITH_SIZE_ARGS ("pwd"))), !=, NULL);
  r_assert_cmpptr ((crypto = r_rtc_session_create_dtls_transport (session,
        ice, R_RTC_CRYPTO_ROLE_SERVER, cert, pk)), !=, NULL);

  r_assert_cmpptr (r_rtc_session_create_rtp_receiver (session,
        NULL, 0, NULL, NULL, NULL, NULL, NULL), ==, NULL);
  r_assert_cmpptr (r_rtc_session_create_rtp_receiver (session,
        NULL, 0, NULL, NULL, NULL, crypto, crypto), ==, NULL);
  r_assert_cmpptr (r_rtc_session_create_rtp_receiver (session,
        R_STR_WITH_SIZE_ARGS ("audio"), NULL, NULL, NULL, NULL, NULL), ==, NULL);
  r_assert_cmpptr (r_rtc_session_create_rtp_receiver (session,
        R_STR_WITH_SIZE_ARGS ("audio"), NULL, NULL, NULL, crypto, crypto), ==, NULL);
  r_assert_cmpptr (r_rtc_session_create_rtp_receiver (session,
        R_STR_WITH_SIZE_ARGS ("audio"), &cbs_null, NULL, NULL,
        crypto, crypto), ==, NULL);
  r_assert_cmpptr (r_rtc_session_create_rtp_receiver (session,
        NULL, 0, &cbs_null, NULL, NULL,
        crypto, crypto), ==, NULL);

  r_assert_cmpptr ((receiver = r_rtc_session_create_rtp_receiver (session,
          R_STR_WITH_SIZE_ARGS ("audio"), &cbs, NULL, NULL,
          crypto, crypto)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((params = r_rtc_rtp_parameters_new (R_STR_WITH_SIZE_ARGS ("audio"))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_receiver_start (NULL, params, loop), ==, R_RTC_INVAL);
  r_assert_cmpint (r_rtc_rtp_receiver_start (receiver, NULL, loop), ==, R_RTC_INVAL);
  r_assert_cmpint (r_rtc_rtp_receiver_start (receiver, params, NULL), ==, R_RTC_INVAL);
  r_rtc_rtp_parameters_unref (params);
  r_ev_loop_unref (loop);
  r_rtc_rtp_receiver_unref (receiver);

  r_rtc_crypto_transport_unref (crypto);
  r_rtc_ice_transport_unref (ice);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
  r_prng_unref (prng);
  r_rtc_session_unref (session);
}
RTEST_END;

RTEST (rrtc, fake_ice_transport, RTEST_FAST)
{
  RRtcIceTransport * a = NULL, * b = NULL;

  r_assert_cmpint (r_rtc_ice_transport_create_fake_pair (&a, NULL), ==, R_RTC_INVAL);
  r_assert_cmpint (r_rtc_ice_transport_create_fake_pair (NULL, &b), ==, R_RTC_INVAL);
  r_assert_cmpint (r_rtc_ice_transport_create_fake_pair (&a, &b), ==, R_RTC_OK);

  r_assert_cmpptr (a, !=, NULL);
  r_assert_cmpptr (b, !=, NULL);

  r_rtc_ice_transport_unref (a);
  r_rtc_ice_transport_unref (b);
}
RTEST_END;

RTEST (rrtc, fake_ice_transport_alone, RTEST_FAST)
{
  RPrng * prng;
  RRtcSession * session;
  RRtcIceTransport * a, * b;
  RRtcCryptoTransport * raw;
  RBuffer * buf;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((session = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpint (r_rtc_ice_transport_create_fake_pair (&a, &b), ==, R_RTC_OK);
  r_assert_cmpptr ((raw = r_rtc_session_create_raw_transport (session, b)), !=, NULL);
  r_assert_cmpptr ((buf = r_buffer_new_dup ("ping", 4)), !=, NULL);

  r_rtc_ice_transport_unref (a);
  r_assert_cmpint (r_rtc_crypto_transport_send (raw, buf), ==, R_RTC_WRONG_STATE);

  r_buffer_unref (buf);
  r_rtc_crypto_transport_unref (raw);
  r_rtc_ice_transport_unref (b);
  r_rtc_session_unref (session);
  r_prng_unref (prng);
}
RTEST_END;

RTEST_F (rrtc, listener_dispatches_codec_pt_with_no_encoding, RTEST_FAST)
{
  /* update_receiver populated recv_ptmap by walking params->codecs but
   * indexed into params->encodings instead.  With only codecs present
   * the misindexed read returned NULL and crashed, and with mismatched
   * sizes it inserted garbage PTs.  Drive the codec-only path: start
   * a receiver with one codec (PT=PCMA) and no encodings, send an RTP
   * packet stamped with that PT, expect it in the receiver's queue. */
  static const ruint8 rtp_pt_pcma[] = {
    0x80, 0x08,              /* v=2 p=0 x=0 cc=0, m=0 pt=8 (PCMA) */
    0x00, 0x01,              /* seq */
    0x00, 0x00, 0x00, 0x00,  /* timestamp */
    0x11, 0x22, 0x33, 0x44,  /* SSRC (any -- there's no SSRC entry) */
    0x00                     /* one byte payload */
  };
  RBuffer * buf;
  RRtcRtpParameters * p;

  r_assert_cmpptr ((p = r_rtc_rtp_parameters_new (R_STR_WITH_SIZE_ARGS ("audio"))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_parameters_add_codec_simple (p,
        "PCMA", R_RTP_PT_PCMA, 8000, 1), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_sender_start (fixture->alice.send, p, fixture->loop), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_receiver_start (fixture->bob.recv, p, fixture->loop), ==, R_RTC_OK);
  r_rtc_rtp_parameters_unref (p);

  r_assert_cmpptr ((buf = r_buffer_new_dup (rtp_pt_pcma, sizeof (rtp_pt_pcma))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_sender_send (fixture->alice.send, buf), ==, R_RTC_OK);
  r_assert_cmpuint (r_queue_size (&fixture->bob.rtp), ==, 1);
  r_buffer_unref (buf);

  r_assert_cmpint (r_rtc_rtp_sender_stop (fixture->alice.send), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_receiver_stop (fixture->bob.recv), ==, R_RTC_OK);

  while ((buf = r_queue_pop (&fixture->bob.rtp)) != NULL)
    r_buffer_unref (buf);
}
RTEST_END;

static const ruint test_rtc_start_oommax[] = { 1, RUINT_MAX };

/* A receiver or a sender that there is no memory for doesn't start, and can be started later.
 * There are enough streams for the tables to grow. */
RTEST_LOOP_F (rrtc, start_out_of_memory, RTEST_FAST, 0, R_N_ELEMENTS (test_rtc_start_oommax))
{
  static const ruint8 rtp_last_ssrc[] = {
    0x80, 0x60, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xe7, 0x00
  };
  RBuffer * buf;
  RRtcRtpParameters * p;
  RRtcError ret;
  ruint32 i;
  ruint n = 0, failed, started = 0;

  r_assert_cmpptr ((p = r_rtc_rtp_parameters_new (R_STR_WITH_SIZE_ARGS ("audio"))), !=, NULL);
  for (i = 960; i <= 999; i++)
    r_assert_cmpint (r_rtc_rtp_parameters_add_encoding_simple (p, i, 96), ==, R_RTC_OK);
  r_assert_cmpptr ((buf = r_buffer_new_dup (rtp_last_ssrc, sizeof (rtp_last_ssrc))), !=, NULL);

  r_test_oom_install ();
  r_test_oom_max = test_rtc_start_oommax[__i];
  do {
    r_test_oom_arm (n++);
    ret = r_rtc_rtp_sender_start (fixture->alice.send, p, fixture->loop);
    failed = r_test_oom_disarm ();
    r_assert (ret == R_RTC_OK || (ret == R_RTC_OOM && failed > 0));
    r_assert_cmpint (r_rtc_rtp_sender_stop (fixture->alice.send), ==,
        ret == R_RTC_OK ? R_RTC_OK : R_RTC_WRONG_STATE);
  } while (failed > 0);
  r_assert_cmpint (r_rtc_rtp_sender_start (fixture->alice.send, p, fixture->loop), ==, R_RTC_OK);

  n = 0;
  do {
    r_test_oom_arm (n++);
    ret = r_rtc_rtp_receiver_start (fixture->bob.recv, p, fixture->loop);
    failed = r_test_oom_disarm ();
    r_assert (ret == R_RTC_OK || (ret == R_RTC_OOM && failed > 0));
    if (ret == R_RTC_OK)
      started++;
    r_assert_cmpint (r_rtc_rtp_sender_send (fixture->alice.send, buf), ==, R_RTC_OK);
    r_assert_cmpuint (r_queue_size (&fixture->bob.rtp), ==, started);
    r_assert_cmpint (r_rtc_rtp_receiver_stop (fixture->bob.recv), ==,
        ret == R_RTC_OK ? R_RTC_OK : R_RTC_WRONG_STATE);
  } while (failed > 0);
  r_test_oom_uninstall ();
  r_assert_cmpuint (n, >, 1);

  r_buffer_unref (buf);
  r_rtc_rtp_parameters_unref (p);
  r_assert_cmpint (r_rtc_rtp_sender_stop (fixture->alice.send), ==, R_RTC_OK);
}
RTEST_END;

RTEST_F (rrtc, receiver_stop_clears_ssrc_demux, RTEST_FAST)
{
  /* Starting a receiver with an explicit SSRC populates the listener's
   * recv_ssrcmap with that SSRC -> receiver mapping.  Stopping the
   * receiver used to leave the map populated (FIXME: Remove from recv_*
   * hash tables as well!), so a subsequent RTP packet with the same
   * SSRC would still dispatch to the dead receiver.  After stopping,
   * a packet matching that SSRC must NOT land in the receiver's queue. */
  static const ruint8 rtp_ssrc_deadbeef[] = {
    0x80, 0x00,              /* v=2 p=0 x=0 cc=0, m=0 pt=0 */
    0x00, 0x01,              /* seq = 1 */
    0x00, 0x00, 0x00, 0x00,  /* timestamp */
    0xde, 0xad, 0xbe, 0xef,  /* SSRC */
    0x00                     /* one byte payload */
  };
  RBuffer * buf;
  RRtcRtpParameters * p;

  r_assert_cmpptr ((p = r_rtc_rtp_parameters_new (R_STR_WITH_SIZE_ARGS ("audio"))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_parameters_add_encoding_simple (p, 0xdeadbeef,
        R_RTP_PT_PCMU), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_sender_start (fixture->alice.send, p, fixture->loop), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_receiver_start (fixture->bob.recv, p, fixture->loop), ==, R_RTC_OK);
  r_rtc_rtp_parameters_unref (p);

  /* Sanity: an RTP packet stamped with the registered SSRC reaches bob.rtp. */
  r_assert_cmpptr ((buf = r_buffer_new_dup (rtp_ssrc_deadbeef,
          sizeof (rtp_ssrc_deadbeef))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_sender_send (fixture->alice.send, buf), ==, R_RTC_OK);
  r_assert_cmpuint (r_queue_size (&fixture->bob.rtp), ==, 1);
  r_buffer_unref (buf);

  /* Stop bob's receiver.  This must purge the listener's ssrc map. */
  r_assert_cmpint (r_rtc_rtp_receiver_stop (fixture->bob.recv), ==, R_RTC_OK);

  /* Send another RTP packet with the same SSRC.  Without the fix the
   * stale ssrc->receiver mapping still dispatches to the (stopped but
   * test-held) receiver and bumps bob.rtp to 2. */
  r_assert_cmpptr ((buf = r_buffer_new_dup (rtp_ssrc_deadbeef,
          sizeof (rtp_ssrc_deadbeef))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_sender_send (fixture->alice.send, buf), ==, R_RTC_OK);
  r_assert_cmpuint (r_queue_size (&fixture->bob.rtp), ==, 1);
  r_buffer_unref (buf);

  r_assert_cmpint (r_rtc_rtp_sender_stop (fixture->alice.send), ==, R_RTC_OK);

  while ((buf = r_queue_pop (&fixture->bob.rtp)) != NULL)
    r_buffer_unref (buf);
}
RTEST_END;

RTEST_F (rrtc, listener_mid_demux_learns_ssrc, RTEST_FAST)
{
  /* A bundled stream announces its MID in an RFC 8285 one-byte header
   * extension before its SSRC is known.  The listener must route the
   * first packet on the MID, then cache the SSRC so the next packet
   * (which may carry no extension) takes the SSRC fast path. */
  static const ruint8 rtp_mid_audio[] = {
    0x90, 0x00,              /* v=2 p=0 x=1 cc=0, m=0 pt=0 */
    0x00, 0x01,              /* seq */
    0x00, 0x00, 0x00, 0x00,  /* timestamp */
    0xca, 0xfe, 0xba, 0xbe,  /* SSRC (not registered up front) */
    0xbe, 0xde, 0x00, 0x02,  /* ext: profile 0xBEDE, len 2 words */
    0x14, 'a', 'u', 'd', 'i', /* one-byte elem id=1 len=5, "audi" */
    'o',  0x00, 0x00,        /* "o" + 2 padding to a 4-byte boundary */
    0x00                     /* one byte payload */
  };
  static const ruint8 rtp_mid_video[] = {
    0x90, 0x00, 0x00, 0x02,
    0x00, 0x00, 0x00, 0x00,
    0x11, 0x11, 0x11, 0x11,  /* different SSRC */
    0xbe, 0xde, 0x00, 0x02,
    0x14, 'v', 'i', 'd', 'e',
    'o',  0x00, 0x00,        /* MID "video" -- no receiver has this mid */
    0x00
  };
  static const ruint8 rtp_id_zero[] = {
    0x90, 0x00, 0x00, 0x02,
    0x00, 0x00, 0x00, 0x00,
    0x22, 0x22, 0x22, 0x22,
    0xbe, 0xde, 0x00, 0x02,
    0x01, 0x14, 'a', 'u',    /* id=0 with a length ends the extension */
    'd', 'i', 'o', 0x00,
    0x00
  };
  static const ruint8 rtp_no_ext[] = {
    0x80, 0x00,              /* no extension bit */
    0x00, 0x03,
    0x00, 0x00, 0x00, 0x00,
    0xca, 0xfe, 0xba, 0xbe,  /* same SSRC as the MID packet above */
    0x00
  };
  RBuffer * buf;
  RRtcRtpParameters * p;

  r_assert_cmpptr ((p = r_rtc_rtp_parameters_new (R_STR_WITH_SIZE_ARGS ("audio"))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_parameters_add_hdrext_simple (p,
        "urn:ietf:params:rtp-hdrext:sdes:mid", 1), ==, R_RTC_OK);
  /* A codec whose PT (8) never matches the PT-0 packets below, so the
   * empty-map broadcast fallback is off and routing must go through the
   * MID / learned-SSRC paths. */
  r_assert_cmpint (r_rtc_rtp_parameters_add_codec_simple (p,
        "PCMA", R_RTP_PT_PCMA, 8000, 1), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_sender_start (fixture->alice.send, p, fixture->loop), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_receiver_start (fixture->bob.recv, p, fixture->loop), ==, R_RTC_OK);
  r_rtc_rtp_parameters_unref (p);

  /* First packet: routed by its MID extension. */
  r_assert_cmpptr ((buf = r_buffer_new_dup (rtp_mid_audio, sizeof (rtp_mid_audio))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_sender_send (fixture->alice.send, buf), ==, R_RTC_OK);
  r_assert_cmpuint (r_queue_size (&fixture->bob.rtp), ==, 1);
  r_buffer_unref (buf);

  /* A MID with no matching receiver is dropped, not broadcast (the fake
   * transport discards the handler's return, so the queue size is what
   * proves non-delivery). */
  r_assert_cmpptr ((buf = r_buffer_new_dup (rtp_mid_video, sizeof (rtp_mid_video))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_sender_send (fixture->alice.send, buf), ==, R_RTC_OK);
  r_assert_cmpuint (r_queue_size (&fixture->bob.rtp), ==, 1);
  r_buffer_unref (buf);

  r_assert_cmpptr ((buf = r_buffer_new_dup (rtp_id_zero, sizeof (rtp_id_zero))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_sender_send (fixture->alice.send, buf), ==, R_RTC_OK);
  r_assert_cmpuint (r_queue_size (&fixture->bob.rtp), ==, 1);
  r_buffer_unref (buf);

  /* Second packet: no extension, but the SSRC was learned from the first. */
  r_assert_cmpptr ((buf = r_buffer_new_dup (rtp_no_ext, sizeof (rtp_no_ext))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_sender_send (fixture->alice.send, buf), ==, R_RTC_OK);
  r_assert_cmpuint (r_queue_size (&fixture->bob.rtp), ==, 2);
  r_buffer_unref (buf);

  r_assert_cmpint (r_rtc_rtp_sender_stop (fixture->alice.send), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_receiver_stop (fixture->bob.recv), ==, R_RTC_OK);

  while ((buf = r_queue_pop (&fixture->bob.rtp)) != NULL)
    r_buffer_unref (buf);
}
RTEST_END;

RTEST_F (rrtc, listener_rid_demux_learns_ssrc, RTEST_FAST)
{
  /* A simulcast encoding (RFC 8852) announces its RID in an RFC 8285 header
   * extension, and its SSRC may be unsignalled.  The listener must route the
   * first packet on the RID, learn the SSRC so a later extension-less packet
   * takes the SSRC fast path, ignore a RID no encoding claims, and route an
   * RTX stream by its repaired-RID. */
  static const ruint8 rtp_rid_hi[] = {
    0x90, 0x00, 0x00, 0x01,  /* v=2 x=1, m=0 pt=0, seq */
    0x00, 0x00, 0x00, 0x00,  /* timestamp */
    0xca, 0xfe, 0xba, 0xbe,  /* SSRC (not registered up front) */
    0xbe, 0xde, 0x00, 0x01,  /* ext: profile 0xBEDE, 1 word */
    0x21, 'h', 'i', 0x00,    /* one-byte elem id=2 len=2, RID "hi" + pad */
    0x00                     /* payload */
  };
  static const ruint8 rtp_rid_unknown[] = {
    0x90, 0x00, 0x00, 0x02,
    0x00, 0x00, 0x00, 0x00,
    0x11, 0x11, 0x11, 0x11,  /* different SSRC */
    0xbe, 0xde, 0x00, 0x01,
    0x21, 'x', 'x', 0x00,    /* RID "xx" -- no encoding has this rid */
    0x00
  };
  static const ruint8 rtp_no_ext[] = {
    0x80, 0x00, 0x00, 0x03,  /* no extension bit */
    0x00, 0x00, 0x00, 0x00,
    0xca, 0xfe, 0xba, 0xbe,  /* same SSRC as the RID packet above */
    0x00
  };
  static const ruint8 rtp_rrid_hi[] = {
    0x90, 0x00, 0x00, 0x04,
    0x00, 0x00, 0x00, 0x00,
    0xdd, 0xdd, 0xdd, 0xdd,  /* RTX SSRC */
    0xbe, 0xde, 0x00, 0x01,
    0x31, 'h', 'i', 0x00,    /* elem id=3, repaired-RID "hi" */
    0x00
  };
  RBuffer * buf;
  RRtcRtpParameters * p;
  RRtcRtpEncodingParameters * enc;

  r_assert_cmpptr ((p = r_rtc_rtp_parameters_new (R_STR_WITH_SIZE_ARGS ("audio"))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_parameters_add_hdrext_simple (p,
        "urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id", 2), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_parameters_add_hdrext_simple (p,
        "urn:ietf:params:rtp-hdrext:sdes:repaired-rtp-stream-id", 3), ==, R_RTC_OK);
  /* A codec whose PT (8) never matches the PT-0 packets, so the empty-map
   * broadcast and the PT fallback are both off and routing must go through
   * the RID / learned-SSRC paths. */
  r_assert_cmpint (r_rtc_rtp_parameters_add_codec_simple (p,
        "PCMA", R_RTP_PT_PCMA, 8000, 1), ==, R_RTC_OK);
  /* One simulcast encoding "hi" with no signalled SSRC. */
  r_assert_cmpint (r_rtc_rtp_parameters_add_encoding_simple (p, 0,
        R_RTP_PT_PCMU), ==, R_RTC_OK);
  r_assert_cmpptr ((enc = r_rtc_rtp_parameters_get_encoding (p, 0)), !=, NULL);
  r_strcpy (enc->id, "hi");

  r_assert_cmpint (r_rtc_rtp_sender_start (fixture->alice.send, p, fixture->loop), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_receiver_start (fixture->bob.recv, p, fixture->loop), ==, R_RTC_OK);
  r_rtc_rtp_parameters_unref (p);

  /* First packet: routed by its RID extension. */
  r_assert_cmpptr ((buf = r_buffer_new_dup (rtp_rid_hi, sizeof (rtp_rid_hi))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_sender_send (fixture->alice.send, buf), ==, R_RTC_OK);
  r_assert_cmpuint (r_queue_size (&fixture->bob.rtp), ==, 1);
  r_buffer_unref (buf);

  /* A RID no encoding claims is dropped, not broadcast. */
  r_assert_cmpptr ((buf = r_buffer_new_dup (rtp_rid_unknown, sizeof (rtp_rid_unknown))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_sender_send (fixture->alice.send, buf), ==, R_RTC_OK);
  r_assert_cmpuint (r_queue_size (&fixture->bob.rtp), ==, 1);
  r_buffer_unref (buf);

  /* Extension-less packet: SSRC was learned from the first RID packet. */
  r_assert_cmpptr ((buf = r_buffer_new_dup (rtp_no_ext, sizeof (rtp_no_ext))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_sender_send (fixture->alice.send, buf), ==, R_RTC_OK);
  r_assert_cmpuint (r_queue_size (&fixture->bob.rtp), ==, 2);
  r_buffer_unref (buf);

  /* RTX stream routed by its repaired-RID. */
  r_assert_cmpptr ((buf = r_buffer_new_dup (rtp_rrid_hi, sizeof (rtp_rrid_hi))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_sender_send (fixture->alice.send, buf), ==, R_RTC_OK);
  r_assert_cmpuint (r_queue_size (&fixture->bob.rtp), ==, 3);
  r_buffer_unref (buf);

  r_assert_cmpint (r_rtc_rtp_sender_stop (fixture->alice.send), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_receiver_stop (fixture->bob.recv), ==, R_RTC_OK);

  while ((buf = r_queue_pop (&fixture->bob.rtp)) != NULL)
    r_buffer_unref (buf);
}
RTEST_END;

typedef struct { RRtcRtpReceiver * recv; ruint count; } TestRidRecv;

static void test_rid_ev (rpointer data, rpointer ctx) { (void) data; (void) ctx; }
static void test_rid_rtp (rpointer data, RBuffer * buf, rpointer ctx)
{
  (void) buf; (void) ctx;
  ((TestRidRecv *) data)->count++;
}

RTEST_F (rrtc, listener_rid_scoped_within_mid, RTEST_FAST)
{
  /* A RID is only unique within an m-line (RFC 8852): two receivers on the
   * same transport may share a RID string, disambiguated by MID.  A bundled
   * simulcast packet carries both -- MID must select the receiver, and the
   * RID only the encoding within it.  With a transport-wide RID match the
   * packet would land on whichever receiver registered the RID last. */
  static const ruint8 rtp_mid_audio_rid_hi[] = {
    0x90, 0x00, 0x00, 0x01,  /* v=2 x=1, m=0 pt=0, seq */
    0x00, 0x00, 0x00, 0x00,  /* timestamp */
    0xca, 0xfe, 0xba, 0xbe,  /* SSRC */
    0xbe, 0xde, 0x00, 0x03,  /* ext: profile 0xBEDE, 3 words */
    0x14, 'a', 'u', 'd', 'i', 'o',  /* elem id=1 len=5, MID "audio" */
    0x21, 'h', 'i',          /* elem id=2 len=2, RID "hi" */
    0x00, 0x00, 0x00,        /* padding to a 4-byte boundary */
    0x00                     /* payload */
  };
  const RRtcRtpReceiverCallbacks vid_cbs = {
    test_rid_ev, test_rid_ev, test_rid_rtp, test_rid_rtp
  };
  TestRidRecv vid = { NULL, 0 };
  RBuffer * buf;
  RRtcRtpParameters * pa, * pv;
  RRtcRtpEncodingParameters * enc;

  /* A second receiver on bob's transport, MID "video", same RID "hi". */
  r_assert_cmpptr ((vid.recv = r_rtc_session_create_rtp_receiver (fixture->bob.session,
          R_STR_WITH_SIZE_ARGS ("video"), &vid_cbs, &vid, NULL,
          fixture->bob.crypto, fixture->bob.crypto)), !=, NULL);

  r_assert_cmpptr ((pa = r_rtc_rtp_parameters_new (R_STR_WITH_SIZE_ARGS ("audio"))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_parameters_add_hdrext_simple (pa,
        "urn:ietf:params:rtp-hdrext:sdes:mid", 1), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_parameters_add_hdrext_simple (pa,
        "urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id", 2), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_parameters_add_codec_simple (pa,
        "PCMA", R_RTP_PT_PCMA, 8000, 1), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_parameters_add_encoding_simple (pa, 0, R_RTP_PT_PCMU), ==, R_RTC_OK);
  r_assert_cmpptr ((enc = r_rtc_rtp_parameters_get_encoding (pa, 0)), !=, NULL);
  r_strcpy (enc->id, "hi");

  r_assert_cmpptr ((pv = r_rtc_rtp_parameters_new (R_STR_WITH_SIZE_ARGS ("video"))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_parameters_add_hdrext_simple (pv,
        "urn:ietf:params:rtp-hdrext:sdes:mid", 1), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_parameters_add_hdrext_simple (pv,
        "urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id", 2), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_parameters_add_codec_simple (pv,
        "PCMA", R_RTP_PT_PCMA, 8000, 1), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_parameters_add_encoding_simple (pv, 0, R_RTP_PT_PCMU), ==, R_RTC_OK);
  r_strcpy (r_rtc_rtp_parameters_get_encoding (pv, 0)->id, "hi");

  r_assert_cmpint (r_rtc_rtp_sender_start (fixture->alice.send, pa, fixture->loop), ==, R_RTC_OK);
  /* bob.recv started last would win a transport-wide RID map; start it
   * first so "video" is the last RID registrant and MID must override. */
  r_assert_cmpint (r_rtc_rtp_receiver_start (fixture->bob.recv, pa, fixture->loop), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_receiver_start (vid.recv, pv, fixture->loop), ==, R_RTC_OK);

  /* MID "audio" selects bob.recv even though "video" registered RID "hi" last. */
  r_assert_cmpptr ((buf = r_buffer_new_dup (rtp_mid_audio_rid_hi,
          sizeof (rtp_mid_audio_rid_hi))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_sender_send (fixture->alice.send, buf), ==, R_RTC_OK);
  r_assert_cmpuint (r_queue_size (&fixture->bob.rtp), ==, 1);
  r_assert_cmpuint (vid.count, ==, 0);
  /* The RID scoped the encoding within bob.recv, so its SSRC was learned. */
  r_assert_cmphex (enc->ssrc, ==, 0xcafebabe);
  r_buffer_unref (buf);

  r_assert_cmpint (r_rtc_rtp_sender_stop (fixture->alice.send), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_receiver_stop (fixture->bob.recv), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_receiver_stop (vid.recv), ==, R_RTC_OK);
  r_rtc_rtp_receiver_unref (vid.recv);
  r_rtc_rtp_parameters_unref (pa);
  r_rtc_rtp_parameters_unref (pv);

  while ((buf = r_queue_pop (&fixture->bob.rtp)) != NULL)
    r_buffer_unref (buf);
}
RTEST_END;

RTEST_F (rrtc, sender_receives_rtcp, RTEST_FAST)
{
  /* Incoming RTCP feedback (RR / NACK / PLI) names the sending SSRC it
   * concerns in a report block.  The listener routes the compound to the
   * sender that owns that SSRC via send_ssrcmap -- and only that sender,
   * not every sender on the transport. */
  static const ruint8 rtcp_rr_deadbeef[] = {
    /* V=2 P=0 RC=1; PT=201 (RR); length=7 (32 bytes) */
    0x81, 0xc9, 0x00, 0x07,
    0xb0, 0xb0, 0xb0, 0xb0,  /* reporter SSRC (bob) */
    0xde, 0xad, 0xbe, 0xef,  /* report block source SSRC == alice's sender */
    0x00, 0x00, 0x00, 0x00,  /* fraction + cumulative lost */
    0x00, 0x00, 0x00, 0x00,  /* extended highest seq */
    0x00, 0x00, 0x00, 0x00,  /* interarrival jitter */
    0x00, 0x00, 0x00, 0x00,  /* last SR */
    0x00, 0x00, 0x00, 0x00   /* delay since last SR */
  };
  static const ruint8 rtcp_rr_other[] = {
    0x81, 0xc9, 0x00, 0x07,
    0xb0, 0xb0, 0xb0, 0xb0,
    0x11, 0x11, 0x11, 0x11,  /* report block for an SSRC alice does not send */
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00
  };
  RBuffer * buf, * pop;
  RRtcRtpParameters * p;

  r_assert_cmpptr ((p = r_rtc_rtp_parameters_new (R_STR_WITH_SIZE_ARGS ("audio"))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_parameters_add_encoding_simple (p, 0xdeadbeef,
        R_RTP_PT_PCMU), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_sender_start (fixture->alice.send, p, fixture->loop), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_receiver_start (fixture->bob.recv, p, fixture->loop), ==, R_RTC_OK);
  r_rtc_rtp_parameters_unref (p);

  /* A report block for a different SSRC must not reach alice's sender. */
  r_assert_cmpptr ((buf = r_buffer_new_dup (rtcp_rr_other, sizeof (rtcp_rr_other))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_sender_send (fixture->bob.send, buf), ==, R_RTC_OK);
  r_assert_cmpuint (r_queue_size (&fixture->alice.send_rtcp), ==, 0);
  r_buffer_unref (buf);

  /* A report block naming alice's sending SSRC is delivered to her sender. */
  r_assert_cmpptr ((buf = r_buffer_new_dup (rtcp_rr_deadbeef, sizeof (rtcp_rr_deadbeef))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_sender_send (fixture->bob.send, buf), ==, R_RTC_OK);
  r_assert_cmpuint (r_queue_size (&fixture->alice.send_rtcp), ==, 1);
  r_assert_cmpptr ((pop = r_queue_pop (&fixture->alice.send_rtcp)), !=, NULL);
  r_buffer_unref (pop);
  r_buffer_unref (buf);

  r_assert_cmpint (r_rtc_rtp_sender_stop (fixture->alice.send), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_receiver_stop (fixture->bob.recv), ==, R_RTC_OK);
}
RTEST_END;

/* A receiver or a sender whose callback lets go of all there is. */
typedef struct {
  RRtcSession * session;
  RRtcCryptoTransport * crypto;
  RRtcRtpReceiver * recv[2];
  RRtcRtpSender * send;
  rboolean stop;                /* them first */
  ruint calls;
} TestRtcDrop;

static void
test_rtc_drop_all (TestRtcDrop * drop)
{
  rsize i;

  if (drop->session == NULL)
    return;
  for (i = 0; i < R_N_ELEMENTS (drop->recv); i++) {
    if (drop->stop)
      r_rtc_rtp_receiver_stop (drop->recv[i]);
    r_rtc_rtp_receiver_unref (drop->recv[i]);
  }
  if (drop->stop)
    r_rtc_rtp_sender_stop (drop->send);
  r_rtc_rtp_sender_unref (drop->send);
  r_rtc_crypto_transport_unref (drop->crypto);
  r_rtc_session_unref (drop->session);
  drop->session = NULL;
}

static void
test_rtc_drop_packet (rpointer data, RBuffer * buf, rpointer ctx)
{
  (void) buf; (void) ctx;
  ((TestRtcDrop *) data)->calls++;
  test_rtc_drop_all (data);
}

/* A report for the sender, and a BYE for the receivers */
static const ruint8 test_rtc_drop_rtcp[] = {
  0x81, 0xc9, 0x00, 0x07, 0xb0, 0xb0, 0xb0, 0xb0, 0xde, 0xad, 0xbe, 0xef,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x81, 0xcb, 0x00, 0x01, 0xb0, 0xb0, 0xb0, 0xb0
};
static const struct {
  const ruint8 * data;
  rsize size;
} test_rtc_drop_packets[] = {
  { test_rtc_rtp, sizeof (test_rtc_rtp) },
  { test_rtc_drop_rtcp, sizeof (test_rtc_drop_rtcp) },
};

/* Whoever is told of a packet first may let go of the others, which aren't told then. */
RTEST_LOOP (rrtc, drop_all_with_packet, RTEST_FAST, 0, 4 * R_N_ELEMENTS (test_rtc_drop_packets))
{
  static const RRtcRtpReceiverCallbacks recv_cbs = {
    test_dtls_peer_noop, test_dtls_peer_noop, test_rtc_drop_packet, test_rtc_drop_packet
  };
  static const RRtcRtpSenderCallbacks send_cbs = {
    test_dtls_peer_noop, test_dtls_peer_noop, test_rtc_drop_packet
  };
  static const rchar * mids[] = { "a", "b" };
  rsize i, pkt = __i / 4;
  rboolean keep = __i % 2;              /* somebody else has the transport as well */
  TestRtcDrop drop;
  RPrng * prng;
  REvLoop * loop;
  RRtcIceTransport * a, * b;
  RRtcCryptoTransport * peer, * kept;
  RRtcRtpParameters * params, * none;
  RBuffer * buf;

  r_memset (&drop, 0, sizeof (drop));
  drop.stop = __i / 2 % 2;
  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpint (r_rtc_ice_transport_create_fake_pair (&a, &b), ==, R_RTC_OK);
  r_assert_cmpptr ((drop.session = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((peer = r_rtc_session_create_raw_transport (drop.session, b)), !=, NULL);
  r_assert_cmpptr ((drop.crypto = r_rtc_session_create_raw_transport (drop.session, a)), !=, NULL);
  kept = keep ? r_rtc_crypto_transport_ref (drop.crypto) : NULL;
  r_assert_cmpptr ((none = r_rtc_rtp_parameters_new ("a", -1)), !=, NULL);
  r_assert_cmpptr ((params = r_rtc_rtp_parameters_new ("a", -1)), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_parameters_add_encoding_simple (params, 0xdeadbeef, R_RTP_PT_PCMU), ==, R_RTC_OK);
  for (i = 0; i < R_N_ELEMENTS (drop.recv); i++) {
    r_assert_cmpptr ((drop.recv[i] = r_rtc_session_create_rtp_receiver (drop.session, mids[i], -1,
            &recv_cbs, &drop, NULL, drop.crypto, drop.crypto)), !=, NULL);
    r_assert_cmpint (r_rtc_rtp_receiver_start (drop.recv[i], none, loop), ==, R_RTC_OK);
  }
  r_assert_cmpptr ((drop.send = r_rtc_session_create_rtp_sender (drop.session, "a", -1,
          &send_cbs, &drop, NULL, drop.crypto, drop.crypto)), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_sender_start (drop.send, params, loop), ==, R_RTC_OK);
  r_rtc_rtp_parameters_unref (params);
  r_rtc_rtp_parameters_unref (none);

  r_assert_cmpptr ((buf = r_buffer_new_dup (test_rtc_drop_packets[pkt].data, test_rtc_drop_packets[pkt].size)), !=, NULL);
  r_assert_cmpint (r_rtc_crypto_transport_send (peer, buf), ==, R_RTC_OK);
  r_assert_cmpuint (drop.calls, ==, 1);
  r_assert_cmpint (r_rtc_crypto_transport_send (peer, buf), ==, keep ? R_RTC_OK : R_RTC_WRONG_STATE);
  r_assert_cmpuint (drop.calls, ==, 1);
  r_buffer_unref (buf);

  test_rtc_drop_all (&drop);
  if (kept != NULL)
    r_rtc_crypto_transport_unref (kept);
  r_rtc_crypto_transport_unref (peer);
  r_rtc_ice_transport_unref (a);
  r_rtc_ice_transport_unref (b);
  r_ev_loop_unref (loop);
  r_prng_unref (prng);
}
RTEST_END;

RTEST_F (rrtc, sender_receives_xr, RTEST_FAST)
{
  /* An Extended Report (RFC 3611) names a sending SSRC in its per-source
   * blocks -- here a DLRR sub-block.  The listener resolves it via
   * send_ssrcmap and routes the compound to the owning sender only.  The XR
   * rides in a compound behind an empty RR so the RTP/RTCP demux (which keys
   * on the first packet) delivers it as RTCP. */
  static const ruint8 xr_deadbeef[] = {
    /* V=2 P=0 RC=0; PT=201 (RR); length=1 (8 bytes) */
    0x80, 0xc9, 0x00, 0x01,
    0xb0, 0xb0, 0xb0, 0xb0,  /* reporter SSRC (bob) */
    /* V=2 P=0; PT=207 (XR); length=5 (24 bytes) */
    0x80, 0xcf, 0x00, 0x05,
    0xb0, 0xb0, 0xb0, 0xb0,  /* reporter SSRC (bob) */
    0x05, 0x00, 0x00, 0x03,  /* DLRR block, one sub-block */
    0xde, 0xad, 0xbe, 0xef,  /* sub-block SSRC == alice's sender */
    0x00, 0x00, 0x00, 0x00,  /* last RR */
    0x00, 0x00, 0x00, 0x00   /* delay since last RR */
  };
  static const ruint8 xr_other[] = {
    0x80, 0xc9, 0x00, 0x01,
    0xb0, 0xb0, 0xb0, 0xb0,
    0x80, 0xcf, 0x00, 0x05,
    0xb0, 0xb0, 0xb0, 0xb0,
    0x05, 0x00, 0x00, 0x03,
    0x11, 0x11, 0x11, 0x11,  /* DLRR sub-block for an SSRC alice does not send */
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00
  };
  RBuffer * buf, * pop;
  RRtcRtpParameters * p;

  r_assert_cmpptr ((p = r_rtc_rtp_parameters_new (R_STR_WITH_SIZE_ARGS ("audio"))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_parameters_add_encoding_simple (p, 0xdeadbeef,
        R_RTP_PT_PCMU), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_sender_start (fixture->alice.send, p, fixture->loop), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_receiver_start (fixture->bob.recv, p, fixture->loop), ==, R_RTC_OK);
  r_rtc_rtp_parameters_unref (p);

  /* An XR block for a different SSRC must not reach alice's sender. */
  r_assert_cmpptr ((buf = r_buffer_new_dup (xr_other, sizeof (xr_other))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_sender_send (fixture->bob.send, buf), ==, R_RTC_OK);
  r_assert_cmpuint (r_queue_size (&fixture->alice.send_rtcp), ==, 0);
  r_buffer_unref (buf);

  /* An XR block naming alice's sending SSRC is delivered to her sender. */
  r_assert_cmpptr ((buf = r_buffer_new_dup (xr_deadbeef, sizeof (xr_deadbeef))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_sender_send (fixture->bob.send, buf), ==, R_RTC_OK);
  r_assert_cmpuint (r_queue_size (&fixture->alice.send_rtcp), ==, 1);
  r_assert_cmpptr ((pop = r_queue_pop (&fixture->alice.send_rtcp)), !=, NULL);
  r_buffer_unref (pop);
  r_buffer_unref (buf);

  r_assert_cmpint (r_rtc_rtp_sender_stop (fixture->alice.send), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_receiver_stop (fixture->bob.recv), ==, R_RTC_OK);
}
RTEST_END;

RTEST_F (rrtc, sender_receives_bare_xr, RTEST_FAST)
{
  /* Reduced-size RTCP (RFC 5506): an XR not led by SR/RR still demuxes as RTCP
   * (RFC 5761 -- its first byte's payload type is in the RTCP range) and routes
   * to the sender its DLRR names.  Unlike a feedback packet, a bare XR's first
   * byte has no CSRC count set, so only the payload-type check distinguishes it
   * from RTP. */
  static const ruint8 xr_deadbeef[] = {
    /* V=2 P=0; PT=207 (XR); length=5 (24 bytes) */
    0x80, 0xcf, 0x00, 0x05,
    0xb0, 0xb0, 0xb0, 0xb0,  /* reporter SSRC (bob) */
    0x05, 0x00, 0x00, 0x03,  /* DLRR block, one sub-block */
    0xde, 0xad, 0xbe, 0xef,  /* sub-block SSRC == alice's sender */
    0x00, 0x00, 0x00, 0x00,  /* last RR */
    0x00, 0x00, 0x00, 0x00   /* delay since last RR */
  };
  static const ruint8 xr_other[] = {
    0x80, 0xcf, 0x00, 0x05,
    0xb0, 0xb0, 0xb0, 0xb0,
    0x05, 0x00, 0x00, 0x03,
    0x11, 0x11, 0x11, 0x11,  /* DLRR sub-block for an SSRC alice does not send */
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00
  };
  RBuffer * buf, * pop;
  RRtcRtpParameters * p;

  r_assert_cmpptr ((p = r_rtc_rtp_parameters_new (R_STR_WITH_SIZE_ARGS ("audio"))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_parameters_add_encoding_simple (p, 0xdeadbeef,
        R_RTP_PT_PCMU), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_sender_start (fixture->alice.send, p, fixture->loop), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_receiver_start (fixture->bob.recv, p, fixture->loop), ==, R_RTC_OK);
  r_rtc_rtp_parameters_unref (p);

  /* A bare XR for a different SSRC must not reach alice's sender. */
  r_assert_cmpptr ((buf = r_buffer_new_dup (xr_other, sizeof (xr_other))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_sender_send (fixture->bob.send, buf), ==, R_RTC_OK);
  r_assert_cmpuint (r_queue_size (&fixture->alice.send_rtcp), ==, 0);
  r_buffer_unref (buf);

  /* A bare XR naming alice's sending SSRC is delivered to her sender. */
  r_assert_cmpptr ((buf = r_buffer_new_dup (xr_deadbeef, sizeof (xr_deadbeef))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_sender_send (fixture->bob.send, buf), ==, R_RTC_OK);
  r_assert_cmpuint (r_queue_size (&fixture->alice.send_rtcp), ==, 1);
  r_assert_cmpptr ((pop = r_queue_pop (&fixture->alice.send_rtcp)), !=, NULL);
  r_buffer_unref (pop);
  r_buffer_unref (buf);

  r_assert_cmpint (r_rtc_rtp_sender_stop (fixture->alice.send), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_receiver_stop (fixture->bob.recv), ==, R_RTC_OK);
}
RTEST_END;

RTEST_F (rrtc, sender_receives_only_own_report_blocks, RTEST_FAST)
{
  /* The sender is handed a fresh RR containing only the report blocks that
   * name one of its SSRCs, not the whole compound: a two-block RR (one for
   * alice's SSRC, one for an SSRC she does not send) yields a single-block RR
   * carrying just alice's block, with the report sender's SSRC preserved. */
  static const ruint8 rr_two[] = {
    /* V=2 P=0 RC=2; PT=201 (RR); length=13 (56 bytes) */
    0x82, 0xc9, 0x00, 0x0d,
    0xb0, 0xb0, 0xb0, 0xb0,  /* reporter SSRC (bob) */
    /* report block 1: alice's sending SSRC */
    0xde, 0xad, 0xbe, 0xef,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    /* report block 2: an SSRC alice does not send */
    0x11, 0x11, 0x11, 0x11,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
  };
  RBuffer * buf, * pop;
  RRtcRtpParameters * p;
  RRTCPBuffer rtcp = R_RTCP_BUFFER_INIT;
  RRTCPPacket * pkt;
  RRTCPReportBlock rb;

  r_assert_cmpptr ((p = r_rtc_rtp_parameters_new (R_STR_WITH_SIZE_ARGS ("audio"))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_parameters_add_encoding_simple (p, 0xdeadbeef,
        R_RTP_PT_PCMU), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_sender_start (fixture->alice.send, p, fixture->loop), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_receiver_start (fixture->bob.recv, p, fixture->loop), ==, R_RTC_OK);
  r_rtc_rtp_parameters_unref (p);

  r_assert_cmpptr ((buf = r_buffer_new_dup (rr_two, sizeof (rr_two))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_sender_send (fixture->bob.send, buf), ==, R_RTC_OK);
  r_assert_cmpuint (r_queue_size (&fixture->alice.send_rtcp), ==, 1);
  r_assert_cmpptr ((pop = r_queue_pop (&fixture->alice.send_rtcp)), !=, NULL);
  r_buffer_unref (buf);

  /* alice receives one RR carrying only her block. */
  r_assert (r_rtcp_buffer_map (&rtcp, pop, R_MEM_MAP_READ));
  r_assert_cmpptr ((pkt = r_rtcp_buffer_get_next_packet (&rtcp, NULL)), !=, NULL);
  r_assert_cmpuint (r_rtcp_packet_get_type (pkt), ==, R_RTCP_PT_RR);
  r_assert_cmphex (r_rtcp_packet_rr_get_ssrc (pkt), ==, 0xb0b0b0b0);
  r_assert_cmpuint (r_rtcp_packet_rr_get_rb_count (pkt), ==, 1);
  r_assert (r_rtcp_packet_rr_get_report_block (pkt, 0, &rb));
  r_assert_cmphex (rb.ssrc, ==, 0xdeadbeef);
  r_assert_cmpptr (r_rtcp_buffer_get_next_packet (&rtcp, pkt), ==, NULL);
  r_assert (r_rtcp_buffer_unmap (&rtcp, pop));
  r_buffer_unref (pop);

  r_assert_cmpint (r_rtc_rtp_sender_stop (fixture->alice.send), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_receiver_stop (fixture->bob.recv), ==, R_RTC_OK);
}
RTEST_END;

RTEST_F (rrtc, receiver_receives_own_sender_report, RTEST_FAST)
{
  /* A Sender Report names the remote source it describes in its sender SSRC.
   * The listener routes the SR to the receiver that registered that source in
   * recv_ssrcmap -- and only that receiver -- instead of broadcasting it: an
   * SR for a source no receiver owns is dropped, and an SR for the receiver's
   * source arrives as a lone SR carrying that sender SSRC. */
  static const ruint8 sr_owned[] = {
    /* V=2 P=0 RC=0; PT=200 (SR); length=6 (28 bytes) */
    0x80, 0xc8, 0x00, 0x06,
    0xf0, 0x0d, 0xf0, 0x0d,  /* sender SSRC == alice's receiver source */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  /* NTP timestamp */
    0x00, 0x00, 0x00, 0x00,  /* RTP timestamp */
    0x00, 0x00, 0x00, 0x00,  /* sender's packet count */
    0x00, 0x00, 0x00, 0x00   /* sender's octet count */
  };
  static const ruint8 sr_other[] = {
    0x80, 0xc8, 0x00, 0x06,
    0x99, 0x99, 0x99, 0x99,  /* sender SSRC alice's receiver does not own */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00
  };
  RBuffer * buf, * pop;
  RRtcRtpParameters * p;
  RRTCPBuffer rtcp = R_RTCP_BUFFER_INIT;
  RRTCPPacket * pkt;

  r_assert_cmpptr ((p = r_rtc_rtp_parameters_new (R_STR_WITH_SIZE_ARGS ("audio"))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_parameters_add_encoding_simple (p, 0xf00df00d,
        R_RTP_PT_PCMU), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_receiver_start (fixture->alice.recv, p, fixture->loop), ==, R_RTC_OK);
  r_rtc_rtp_parameters_unref (p);

  /* An SR for a source alice's receiver does not own must not reach it. */
  r_assert_cmpptr ((buf = r_buffer_new_dup (sr_other, sizeof (sr_other))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_sender_send (fixture->bob.send, buf), ==, R_RTC_OK);
  r_assert_cmpuint (r_queue_size (&fixture->alice.rtcp), ==, 0);
  r_buffer_unref (buf);

  /* An SR naming alice's receiver source is delivered to that receiver. */
  r_assert_cmpptr ((buf = r_buffer_new_dup (sr_owned, sizeof (sr_owned))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_sender_send (fixture->bob.send, buf), ==, R_RTC_OK);
  r_assert_cmpuint (r_queue_size (&fixture->alice.rtcp), ==, 1);
  r_assert_cmpptr ((pop = r_queue_pop (&fixture->alice.rtcp)), !=, NULL);

  r_assert (r_rtcp_buffer_map (&rtcp, pop, R_MEM_MAP_READ));
  r_assert_cmpptr ((pkt = r_rtcp_buffer_get_next_packet (&rtcp, NULL)), !=, NULL);
  r_assert_cmpuint (r_rtcp_packet_get_type (pkt), ==, R_RTCP_PT_SR);
  r_assert_cmphex (r_rtcp_packet_get_ssrc (pkt), ==, 0xf00df00d);
  r_assert_cmpptr (r_rtcp_buffer_get_next_packet (&rtcp, pkt), ==, NULL);
  r_assert (r_rtcp_buffer_unmap (&rtcp, pop));
  r_buffer_unref (pop);
  r_buffer_unref (buf);

  r_assert_cmpint (r_rtc_rtp_receiver_stop (fixture->alice.recv), ==, R_RTC_OK);
}
RTEST_END;

RTEST_F (rrtc, send_recv, RTEST_FAST)
{
  RBuffer * buf, * pop;
  RRtcRtpParameters * p;

  r_assert_cmpuint (r_queue_size (&fixture->alice.rtp), ==, 0);
  r_assert_cmpuint (r_queue_size (&fixture->alice.rtcp), ==, 0);
  r_assert_cmpuint (r_queue_size (&fixture->bob.rtp), ==, 0);
  r_assert_cmpuint (r_queue_size (&fixture->bob.rtcp), ==, 0);

  r_assert_cmpptr ((p = r_rtc_rtp_parameters_new (R_STR_WITH_SIZE_ARGS ("audio"))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_sender_start (fixture->alice.send, p, fixture->loop), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_receiver_start (fixture->bob.recv, p, fixture->loop), ==, R_RTC_OK);
  r_rtc_rtp_parameters_unref (p);

  r_assert_cmpptr ((buf = r_buffer_new_rtp_buffer_alloc (0, 0, 0)), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_sender_send (fixture->alice.send, buf), ==, R_RTC_OK);

  r_assert_cmpint (r_rtc_rtp_sender_stop (fixture->alice.send), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_receiver_stop (fixture->bob.recv), ==, R_RTC_OK);

  r_assert_cmpuint (r_queue_size (&fixture->alice.rtp), ==, 0);
  r_assert_cmpuint (r_queue_size (&fixture->alice.rtcp), ==, 0);
  r_assert_cmpuint (r_queue_size (&fixture->bob.rtp), ==, 1);
  r_assert_cmpuint (r_queue_size (&fixture->bob.rtcp), ==, 0);

  r_assert_cmpptr ((pop = r_queue_pop (&fixture->bob.rtp)), ==, buf);
  r_buffer_unref (pop);

  r_buffer_unref (buf);
}
RTEST_END;

RTEST_F (rrtc, crypto_transport_close, RTEST_FAST)
{
  /* r_rtc_crypto_transport_close closes the underlying ICE transport and
   * notifies the RTP listener, so every started sender / receiver on that
   * transport gets its close callback.  (The symbol was previously declared
   * in the public header but compiled out, i.e. an undefined symbol.) */
  RRtcRtpParameters * p;

  r_assert_cmpint (r_rtc_crypto_transport_close (NULL), ==, R_RTC_INVAL);

  r_assert_cmpptr ((p = r_rtc_rtp_parameters_new (R_STR_WITH_SIZE_ARGS ("audio"))), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_sender_start (fixture->alice.send, p, fixture->loop), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_receiver_start (fixture->alice.recv, p, fixture->loop), ==, R_RTC_OK);
  r_rtc_rtp_parameters_unref (p);

  /* There is no handshake to wait for. */
  r_assert_cmpuint (fixture->alice.recv_ready, ==, 1);
  r_assert_cmpuint (fixture->alice.send_ready, ==, 1);
  r_assert_cmpuint (fixture->alice.recv_closed, ==, 0);
  r_assert_cmpuint (fixture->alice.send_closed, ==, 0);

  r_assert_cmpint (r_rtc_crypto_transport_close (fixture->alice.crypto), ==, R_RTC_OK);

  r_assert_cmpuint (fixture->alice.recv_closed, ==, 1);
  r_assert_cmpuint (fixture->alice.send_closed, ==, 1);

  /* bob shares no transport with alice, so its endpoints are untouched. */
  r_assert_cmpuint (fixture->bob.recv_closed, ==, 0);
  r_assert_cmpuint (fixture->bob.send_closed, ==, 0);
}
RTEST_END;

static const struct {
  rboolean started;
  rboolean ice;                 /* only the ICE transport is closed */
} test_rtc_closed[] = {
  { FALSE, FALSE },
  { FALSE, TRUE },
  { TRUE, FALSE },
};

/* What is closed doesn't start, neither for the first time nor again. */
RTEST_LOOP_F (rrtc, start_when_closed, RTEST_FAST, 0, R_N_ELEMENTS (test_rtc_closed))
{
  TestRtcCtx * alice = &fixture->alice;
  RRtcRtpParameters * p;

  r_assert_cmpptr ((p = r_rtc_rtp_parameters_new (R_STR_WITH_SIZE_ARGS ("audio"))), !=, NULL);
  if (test_rtc_closed[__i].started)
    r_assert_cmpint (r_rtc_crypto_transport_start (alice->crypto, fixture->loop), ==, R_RTC_OK);
  if (test_rtc_closed[__i].ice)
    r_assert_cmpint (r_rtc_ice_transport_close (alice->ice), ==, R_RTC_OK);
  else
    r_assert_cmpint (r_rtc_crypto_transport_close (alice->crypto), ==, R_RTC_OK);

  r_assert_cmpint (r_rtc_crypto_transport_start (alice->crypto, fixture->loop), ==, R_RTC_WRONG_STATE);
  r_assert_cmpint (r_rtc_rtp_sender_start (alice->send, p, fixture->loop), ==, R_RTC_WRONG_STATE);
  r_assert_cmpint (r_rtc_rtp_sender_stop (alice->send), ==, R_RTC_WRONG_STATE);
  r_assert_cmpint (r_rtc_rtp_receiver_start (alice->recv, p, fixture->loop), ==, R_RTC_WRONG_STATE);
  r_assert_cmpint (r_rtc_rtp_receiver_stop (alice->recv), ==, R_RTC_WRONG_STATE);
  r_assert_cmpuint (alice->recv_closed, ==, 0);
  r_rtc_rtp_parameters_unref (p);
}
RTEST_END;

