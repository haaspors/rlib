#include <rlib/rnet.h>
#include <rlib/rev.h>
#include <rlib/rcrypto.h>
#include "needs.h"

#include "rtlstestcerts.h"
#include "rsa1024cert.h"
#include "oomhook.h"

#ifdef R_OS_LINUX
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#endif

/* Servers here bind an ephemeral port (0) and read back the OS-assigned port
 * (see r_test_http_listen_ephemeral): a fixed port collides with a previous
 * run's socket still in TIME_WAIT -- notably under meson test --repeat, and on
 * Windows where rtest runs single-process. */
#define R_TEST_HTTP_CLIENT_BODY   "hello from rlib"

static const rchar testcertpem[] =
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

static const rchar testpkpem[] =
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
  RHttpResponse * res;
  RHttpClientResult result;
  rboolean done;
} RTestHttpSyncState;

static void
r_test_http_send_cb (rpointer data, RHttpResponse * res,
    RHttpClientResult result, RHttpClient * client)
{
  RTestHttpSyncState * st = data;
  (void) client;
  st->result = result;
  st->res = (res != NULL) ? r_http_response_ref (res) : NULL;
  st->done = TRUE;
}

/* Issue an async request and drive @loop until it completes. The in-process
 * tests put server and client on one shared loop, so a blocking
 * RHttpClientSync (which owns a private loop) can't drive the server here. */
static RHttpResponse *
r_test_http_send (REvLoop * loop, RHttpClient * client, RHttpRequest * req,
    const RSocketAddress * addr, RHttpClientResult * result)
{
  RTestHttpSyncState st = { NULL, R_HTTP_CLIENT_CONNECT_FAILED, FALSE };

  if (!r_http_client_request_to_addr (client, req, addr, r_test_http_send_cb, &st, NULL)) {
    if (result != NULL)
      *result = R_HTTP_CLIENT_CONNECT_FAILED;
    return NULL;
  }
  /* RUN_ONCE (not RUN_LOOP+stop): stopping is sticky, so the loop stays
   * reusable for a follow-up request on the same loop. */
  while (!st.done)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  if (result != NULL)
    *result = st.result;
  return st.res;
}

/* As r_test_http_send, but targets the host/port derived from req's URI. */
static RHttpResponse *
r_test_http_send_uri (REvLoop * loop, RHttpClient * client, RHttpRequest * req,
    RHttpClientResult * result)
{
  RTestHttpSyncState st = { NULL, R_HTTP_CLIENT_RESOLVE_FAILED, FALSE };

  if (!r_http_client_request (client, req, r_test_http_send_cb, &st, NULL)) {
    if (result != NULL)
      *result = R_HTTP_CLIENT_RESOLVE_FAILED;
    return NULL;
  }
  /* RUN_ONCE (not RUN_LOOP+stop): stopping is sticky, so the loop stays
   * reusable for a follow-up request on the same loop. */
  while (!st.done)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  if (result != NULL)
    *result = st.result;
  return st.res;
}

static RHttpResponse *
r_test_http_client_handler (rpointer data, RHttpRequest * req,
    RSocketAddress * addr, RHttpServer * server)
{
  RHttpResponse * res;

  (void) addr;
  (void) server;

  if ((res = r_http_response_new (req, (RHttpStatus) RPOINTER_TO_UINT (data),
          NULL, NULL, NULL)) != NULL) {
    RBuffer * buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (R_TEST_HTTP_CLIENT_BODY));
    if (buf != NULL) {
      r_http_response_set_body_buffer_full (res, buf, "text/plain", -1, TRUE);
      r_buffer_unref (buf);
    }
  }

  return res;
}

/* Listen on an ephemeral port (the OS picks it) and return the bound address
 * the caller must unref. A fixed port collides with the previous run's socket
 * still in TIME_WAIT -- notably under meson test --repeat and single-process
 * rtest -- so every server here binds 0 and reads back the real port. */
static RSocketAddress *
r_test_http_listen_ephemeral (RHttpServer * srv)
{
  RSocketAddress * addr, * bound = NULL;

  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)),
      !=, NULL);
  if (r_http_server_add_listen_addr (srv, addr))
    bound = r_http_server_get_local_address (srv);
  r_socket_address_unref (addr);

  return bound;
}

/* Build a listening server with a handler at @p path returning @p status
 * (with a body); the address to connect to is returned in *out. */
static RHttpServer *
r_test_http_client_server (REvLoop * loop, const rchar * path,
    RHttpStatus status, RSocketAddress ** out)
{
  RHttpServer * srv;

  if ((srv = r_http_server_new (loop)) == NULL)
    return NULL;

  r_assert (r_http_server_set_handler (srv, path, -1,
        r_test_http_client_handler, RUINT_TO_POINTER (status), NULL));

  *out = r_test_http_listen_ephemeral (srv);
  r_assert_cmpptr (*out, !=, NULL);
  return srv;
}

/* As r_test_http_client_server, but the listener terminates TLS with the
 * embedded test cert/key; the bound HTTPS address is returned in *out. */
static RHttpServer *
r_test_http_client_server_tls (REvLoop * loop, const rchar * path,
    RHttpStatus status, RSocketAddress ** out)
{
  RHttpServer * srv;
  RCryptoCert * cert;
  RCryptoKey * pk;
  RSocketAddress * addr;

  if ((srv = r_http_server_new (loop)) == NULL)
    return NULL;

  r_assert (r_http_server_set_handler (srv, path, -1,
        r_test_http_client_handler, RUINT_TO_POINTER (status), NULL));

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)),
      !=, NULL);
  r_assert (r_http_server_add_tls_listen_addr (srv, addr, cert, pk));
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
  r_socket_address_unref (addr);

  *out = r_http_server_get_local_address (srv);
  r_assert_cmpptr (*out, !=, NULL);
  return srv;
}

static void
r_test_http_add_vhost (RHttpServer * srv, const rchar * host)
{
  RCryptoCert * cert;
  RCryptoKey * pk;

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (rtest_leaf_root_pem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (rtest_leaf_root_key_pem, -1, NULL, 0)), !=, NULL);
  r_assert (r_http_server_add_vhost (srv, host, cert, pk));
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
}

static void
r_test_http_client_teardown (REvLoop * loop, RHttpClient * client,
    RHttpServer * srv)
{
  /* Stop the server and drain the loop so every socket close completes. */
  if (client != NULL)
    r_http_client_unref (client);
  if (srv != NULL)
    r_http_server_stop (srv, NULL, NULL, NULL);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  if (srv != NULL)
    r_http_server_unref (srv);
}

/* Without a loop of its own the client uses the default one, which outlives it. */
RTEST (rhttpclient, default_loop, RTEST_FAST)
{
  REvLoop * loop, * def;
  RHttpClient * client;

  /* Another test in the same process may have left one. */
  if (r_ev_loop_default () == NULL)
    r_assert_cmpptr (r_http_client_new (NULL), ==, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((def = r_ev_loop_default ()), !=, NULL);
  r_assert_cmpptr ((client = r_http_client_new (NULL)), !=, NULL);
  r_http_client_unref (client);
  r_assert_cmpptr (r_ev_loop_default (), ==, def);
  r_ev_loop_unref (loop);
}
RTEST_END;

RTEST (rhttpclient, request_get, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RHttpClient * client;
  RHttpRequest * req;
  RHttpResponse * res;
  RSocketAddress * addr;
  RHttpClientResult result;
  rchar * body;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((srv = r_test_http_client_server (loop, "/",
          R_HTTP_STATUS_OK, &addr)), !=, NULL);
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);

  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET,
          "http://127.0.0.1/", NULL, NULL)), !=, NULL);

  res = r_test_http_send (loop, client, req, addr, &result);
  r_http_request_unref (req);

  r_assert_cmpint (result, ==, R_HTTP_CLIENT_OK);
  r_assert_cmpptr (res, !=, NULL);
  r_assert_cmpint (r_http_response_get_status (res), ==, R_HTTP_STATUS_OK);
  r_assert_cmpstr ((body = r_http_response_get_body (res, NULL)), ==,
      R_TEST_HTTP_CLIENT_BODY);
  r_free (body);
  r_http_response_unref (res);

  r_socket_address_unref (addr);
  r_test_http_client_teardown (loop, client, srv);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* The target is derived from the request URI (host:port) and resolved on the
 * loop; 127.0.0.1 resolves numerically without touching DNS. */
THREADS_RTEST (rhttpclient, request_get_uri, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RHttpClient * client;
  RHttpRequest * req;
  RHttpResponse * res;
  RSocketAddress * addr;
  RHttpClientResult result;
  rchar * body, * uri;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((srv = r_test_http_client_server (loop, "/",
          R_HTTP_STATUS_OK, &addr)), !=, NULL);
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);

  uri = r_strprintf ("http://127.0.0.1:%u/",
      r_socket_address_ipv4_get_port (addr));
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET, uri, NULL,
          NULL)), !=, NULL);
  r_free (uri);

  res = r_test_http_send_uri (loop, client, req, &result);
  r_http_request_unref (req);

  r_assert_cmpint (result, ==, R_HTTP_CLIENT_OK);
  r_assert_cmpptr (res, !=, NULL);
  r_assert_cmpint (r_http_response_get_status (res), ==, R_HTTP_STATUS_OK);
  r_assert_cmpstr ((body = r_http_response_get_body (res, NULL)), ==,
      R_TEST_HTTP_CLIENT_BODY);
  r_free (body);
  r_http_response_unref (res);

  r_socket_address_unref (addr);
  r_test_http_client_teardown (loop, client, srv);
  r_ev_loop_unref (loop);
}
RTEST_END;

static const rchar * const r_test_http_no_target[] = {
  "ftp://127.0.0.1/",
  /* Not the default port, as there is one */
  "http://127.0.0.1:0/",
  "http://127.0.0.1:65536/",
  "https://127.0.0.1:443x/",
};

/* A scheme that is neither http nor https with no explicit port, or something that isn't
 * a port, has no usable target: the request is rejected before it starts (FALSE), so
 * notify is never called. */
RTEST_LOOP (rhttpclient, request_uri_unsupported, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_http_no_target))
{
  REvLoop * loop;
  RClock * clock;
  RHttpClient * client;
  RHttpRequest * req;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET,
          r_test_http_no_target[__i], NULL, NULL)), !=, NULL);

  r_assert (!r_http_client_request (client, req, r_test_http_send_cb, NULL, NULL));

  r_http_request_unref (req);
  r_http_client_unref (client);
  r_ev_loop_unref (loop);
}
RTEST_END;

RTEST (rhttpclient, request_not_found, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RHttpClient * client;
  RHttpRequest * req;
  RHttpResponse * res;
  RSocketAddress * addr;
  RHttpClientResult result;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  /* Handler is registered at "/specific"; request an unrelated path so no
   * handler (nor any parent with one) matches -> 404. */
  r_assert_cmpptr ((srv = r_test_http_client_server (loop, "/specific",
          R_HTTP_STATUS_OK, &addr)), !=, NULL);
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);

  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET,
          "http://127.0.0.1/other", NULL, NULL)), !=, NULL);

  res = r_test_http_send (loop, client, req, addr, &result);
  r_http_request_unref (req);

  r_assert_cmpint (result, ==, R_HTTP_CLIENT_OK);
  r_assert_cmpptr (res, !=, NULL);
  r_assert_cmpint (r_http_response_get_status (res), ==, R_HTTP_STATUS_NOT_FOUND);
  r_http_response_unref (res);

  r_socket_address_unref (addr);
  r_test_http_client_teardown (loop, client, srv);
  r_ev_loop_unref (loop);
}
RTEST_END;

RTEST (rhttpclient, connect_refused, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RHttpClient * client;
  RHttpRequest * req;
  RHttpResponse * res;
  RSocketAddress * addr;
  RHttpClientResult result;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);

  /* No listener on this port -> the connection is refused. */
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1,
          47656)), !=, NULL);
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET,
          "http://127.0.0.1/", NULL, NULL)), !=, NULL);

  res = r_test_http_send (loop, client, req, addr, &result);
  r_http_request_unref (req);

  r_assert_cmpint (result, ==, R_HTTP_CLIENT_CONNECT_FAILED);
  r_assert_cmpptr (res, ==, NULL);

  r_socket_address_unref (addr);
  r_test_http_client_teardown (loop, client, NULL);
  r_ev_loop_unref (loop);
}
RTEST_END;

#define R_TEST_HTTP_CLIENT_BIG    (300 * 1024)

static RHttpResponse *
r_test_http_client_big_handler (rpointer data, RHttpRequest * req,
    RSocketAddress * addr, RHttpServer * server)
{
  RHttpResponse * res;

  (void) data;
  (void) addr;
  (void) server;

  if ((res = r_http_response_new (req, R_HTTP_STATUS_OK, NULL, NULL, NULL)) != NULL) {
    ruint8 * mem = r_malloc (R_TEST_HTTP_CLIENT_BIG);
    RBuffer * buf;
    rsize i;
    for (i = 0; i < R_TEST_HTTP_CLIENT_BIG; i++)
      mem[i] = (ruint8) (i & 0xff);
    if ((buf = r_buffer_new_take (mem, R_TEST_HTTP_CLIENT_BIG)) != NULL) {
      r_http_response_set_body_buffer_full (res, buf,
          "application/octet-stream", -1, TRUE);
      r_buffer_unref (buf);
    }
  }

  return res;
}

/* A body larger than a single TCP segment forces the response across several
 * recv callbacks, exercising the incremental accumulate + Content-Length
 * (SIZED) "wait for more body" path. */
RTEST (rhttpclient, request_large_body, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RHttpClient * client;
  RHttpRequest * req;
  RHttpResponse * res;
  RSocketAddress * addr;
  RHttpClientResult result;
  rchar * body;
  rsize bsize, i;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((srv = r_http_server_new (loop)), !=, NULL);
  r_assert (r_http_server_set_handler (srv, "/", -1,
        r_test_http_client_big_handler, NULL, NULL));
  r_assert_cmpptr ((addr = r_test_http_listen_ephemeral (srv)), !=, NULL);

  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET,
          "http://127.0.0.1/", NULL, NULL)), !=, NULL);

  res = r_test_http_send (loop, client, req, addr, &result);
  r_http_request_unref (req);

  r_assert_cmpint (result, ==, R_HTTP_CLIENT_OK);
  r_assert_cmpptr (res, !=, NULL);
  r_assert_cmpint (r_http_response_get_status (res), ==, R_HTTP_STATUS_OK);
  r_assert_cmpptr ((body = r_http_response_get_body (res, &bsize)), !=, NULL);
  r_assert_cmpuint (bsize, ==, R_TEST_HTTP_CLIENT_BIG);
  for (i = 0; i < bsize; i++)
    r_assert_cmpuint ((ruint8) body[i], ==, (ruint8) (i & 0xff));
  r_free (body);
  r_http_response_unref (res);

  r_socket_address_unref (addr);
  r_test_http_client_teardown (loop, client, srv);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* A HEAD response has no body regardless of Content-Length; the client must
 * complete on the headers alone (SIZED with size 0). */
RTEST (rhttpclient, request_head, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RHttpClient * client;
  RHttpRequest * req;
  RHttpResponse * res;
  RSocketAddress * addr;
  RHttpClientResult result;
  rchar * body;
  rsize bsize;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((srv = r_test_http_client_server (loop, "/",
          R_HTTP_STATUS_OK, &addr)), !=, NULL);
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);

  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_HEAD,
          "http://127.0.0.1/", NULL, NULL)), !=, NULL);

  res = r_test_http_send (loop, client, req, addr, &result);
  r_http_request_unref (req);

  r_assert_cmpint (result, ==, R_HTTP_CLIENT_OK);
  r_assert_cmpptr (res, !=, NULL);
  r_assert_cmpint (r_http_response_get_status (res), ==, R_HTTP_STATUS_OK);
  body = r_http_response_get_body (res, &bsize);
  r_assert_cmpuint (bsize, ==, 0);
  r_free (body);
  r_http_response_unref (res);

  r_socket_address_unref (addr);
  r_test_http_client_teardown (loop, client, srv);
  r_ev_loop_unref (loop);
}
RTEST_END;

static RHttpResponse *
r_test_http_client_stop_handler (rpointer data, RHttpRequest * req,
    RSocketAddress * addr, RHttpServer * server)
{
  (void) data;
  (void) addr;

  /* Stop the server while this connection is still active: exercises the
   * close-with-in-flight-connection teardown path in r_http_server_stop. */
  r_http_server_stop (server, NULL, NULL, NULL);
  return r_http_response_new (req, R_HTTP_STATUS_OK, NULL, NULL, NULL);
}

RTEST (rhttpclient, server_stop_during_request, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RHttpClient * client;
  RHttpRequest * req;
  RHttpResponse * res;
  RSocketAddress * addr;
  RHttpClientResult result;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((srv = r_http_server_new (loop)), !=, NULL);
  r_assert (r_http_server_set_handler (srv, "/", -1,
        r_test_http_client_stop_handler, NULL, NULL));
  r_assert_cmpptr ((addr = r_test_http_listen_ephemeral (srv)), !=, NULL);

  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET,
          "http://127.0.0.1/", NULL, NULL)), !=, NULL);

  /* The point is that stopping mid-request neither hangs nor corrupts memory
   * (the latter caught under the sanitizer job); the exact outcome races the
   * force-close, so accept a delivered response or a transport error. */
  res = r_test_http_send (loop, client, req, addr, &result);
  r_http_request_unref (req);
  r_assert (result == R_HTTP_CLIENT_OK || result == R_HTTP_CLIENT_RECV_FAILED);
  if (res != NULL)
    r_http_response_unref (res);

  r_socket_address_unref (addr);
  r_http_client_unref (client);
  r_http_server_unref (srv);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* Neither the server nor the client holds a loop that has stopped, once they are gone. */
RTEST (rhttpclient, loop_stopped, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RHttpServer * srv;
  RHttpClient * client;
  RHttpRequest * req;
  RHttpResponse * res;
  RSocketAddress * addr;
  RHttpClientResult result;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((srv = r_test_http_client_server (loop, "/",
          R_HTTP_STATUS_OK, &addr)), !=, NULL);
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET,
          "http://127.0.0.1/", NULL, NULL)), !=, NULL);
  res = r_test_http_send (loop, client, req, addr, &result);
  r_http_request_unref (req);
  r_assert_cmpint (result, ==, R_HTTP_CLIENT_OK);
  r_http_response_unref (res);

  r_ev_loop_stop (loop);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);

  /* Drops the connection, which is kept for the next request. */
  r_http_client_set_keepalive (client, FALSE);
  r_http_client_unref (client);
  r_http_server_stop (srv, NULL, NULL, NULL);
  r_http_server_unref (srv);
  r_socket_address_unref (addr);
  r_assert_cmpuint (r_ref_refcount (loop), ==, 1);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* Answers with the URI it is asked for. */
static RHttpResponse *
r_test_http_uri_handler (rpointer data, RHttpRequest * req,
    RSocketAddress * addr, RHttpServer * server)
{
  RHttpResponse * res;
  RBuffer * buf;
  RUri * uri;
  rchar * str;

  (void) data;
  (void) addr;
  (void) server;

  r_assert_cmpptr ((uri = r_http_request_get_uri (req)), !=, NULL);
  r_assert_cmpptr ((str = r_uri_get_escaped (uri)), !=, NULL);
  r_uri_unref (uri);
  r_assert_cmpptr ((buf = r_buffer_new_take (str, r_strlen (str))), !=, NULL);
  r_assert_cmpptr ((res = r_http_response_new (req, R_HTTP_STATUS_OK, NULL, NULL, NULL)), !=, NULL);
  r_http_response_set_body_buffer_full (res, buf, "text/plain", -1, TRUE);
  r_buffer_unref (buf);
  return res;
}

static const struct {
  const rchar * scheme, * host;
} r_test_http_origins[] = {
  { "http", "127.0.0.1" },
  { "https", "127.0.0.1" },
  { "http", "[::1]" },
  { "https", "[::1]" },
};

/* A port at @host, or 0 if the system can't have one there, such as without IPv6. */
static ruint16
r_test_http_listen_at (RHttpServer * srv, const rchar * host, rboolean tls)
{
  rboolean ipv6 = *host == '[', listens;
  RSocketAddress * addr;
  ruint16 port = 0;

  r_assert_cmpptr ((addr = ipv6 ? r_socket_address_ipv6_new_from_string ("::1", 0) :
        r_socket_address_ipv4_new_from_string (host, 0)), !=, NULL);
  if (tls) {
    RCryptoCert * cert;
    RCryptoKey * pk;

    r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem, -1)), !=, NULL);
    r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);
    listens = r_http_server_add_tls_listen_addr (srv, addr, cert, pk);
    r_crypto_key_unref (pk);
    r_crypto_cert_unref (cert);
  } else {
    listens = r_http_server_add_listen_addr (srv, addr);
  }
  r_socket_address_unref (addr);

  if (listens) {
    r_assert_cmpptr ((addr = r_http_server_get_local_address (srv)), !=, NULL);
    port = ipv6 ? r_socket_address_ipv6_get_port (addr) : r_socket_address_ipv4_get_port (addr);
    r_socket_address_unref (addr);
  }
  return port;
}

/* The handler gets the URI that the client asked for. */
THREADS_RTEST_LOOP (rhttpclient, uri_of_handler, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_http_origins))
{
  const rchar * scheme = r_test_http_origins[__i].scheme, * host = r_test_http_origins[__i].host;
  REvLoop * loop;
  RHttpServer * srv;
  RHttpClient * client;
  RHttpRequest * req;
  RHttpResponse * res;
  RHttpClientResult result;
  rchar * uri, * body;
  ruint port;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((srv = r_http_server_new (loop)), !=, NULL);
  r_assert (r_http_server_set_handler (srv, "/", -1, r_test_http_uri_handler, NULL, NULL));
  if ((port = r_test_http_listen_at (srv, host, r_strcmp (scheme, "https") == 0)) == 0) {
    r_assert_cmpint (*host, ==, '[');
    r_http_server_unref (srv);
    r_ev_loop_unref (loop);
    return;
  }
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_insecure (client, TRUE);

  r_assert_cmpptr ((uri = r_strprintf ("%s://%s:%u/uri?q", scheme, host, port)), !=, NULL);
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET, uri, NULL, NULL)), !=, NULL);
  res = r_test_http_send_uri (loop, client, req, &result);
  r_http_request_unref (req);
  r_assert_cmpint (result, ==, R_HTTP_CLIENT_OK);
  r_assert_cmpint (r_http_response_get_status (res), ==, R_HTTP_STATUS_OK);
  r_assert_cmpstr ((body = r_http_response_get_body (res, NULL)), ==, uri);
  r_free (body);
  r_free (uri);
  r_http_response_unref (res);

  r_test_http_client_teardown (loop, client, srv);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* Stopping a server whose connection is idle but still open (the keepalive case)
 * must force-close it and report it -- distinct from stopping mid-request. */
RTEST (rhttpclient, server_stop_idle, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RHttpClient * client;
  RHttpRequest * req;
  RHttpResponse * res;
  RSocketAddress * addr;
  RHttpClientResult result;
  rsize closed;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((srv = r_test_http_client_server (loop, "/",
          R_HTTP_STATUS_OK, &addr)), !=, NULL);
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);

  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET,
          "http://127.0.0.1/", NULL, NULL)), !=, NULL);
  res = r_test_http_send (loop, client, req, addr, &result);
  r_http_request_unref (req);
  r_assert_cmpint (result, ==, R_HTTP_CLIENT_OK);   /* completed cleanly */
  r_assert_cmpptr (res, !=, NULL);
  r_http_response_unref (res);

  /* The connection is now idle but still open; stop must close it. */
  closed = r_http_server_stop (srv, NULL, NULL, NULL);
  r_assert_cmpuint (closed, ==, 1);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);

  r_socket_address_unref (addr);
  r_http_client_unref (client);
  r_http_server_unref (srv);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* Stop must force-close every open connection at once, not just one. */
RTEST (rhttpclient, server_stop_multi_connection, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RSocketAddress * addr;
  RHttpClient * clients[3];
  RHttpClientResult result;
  rsize closed;
  ruint i;
  const ruint n = 3;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((srv = r_test_http_client_server (loop, "/",
          R_HTTP_STATUS_OK, &addr)), !=, NULL);

  /* Each client opens its own connection and leaves it open (keepalive). */
  for (i = 0; i < n; i++) {
    RHttpRequest * req;
    RHttpResponse * res;
    r_assert_cmpptr ((clients[i] = r_http_client_new (loop)), !=, NULL);
    r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET,
            "http://127.0.0.1/", NULL, NULL)), !=, NULL);
    res = r_test_http_send (loop, clients[i], req, addr, &result);
    r_http_request_unref (req);
    r_assert_cmpint (result, ==, R_HTTP_CLIENT_OK);
    r_http_response_unref (res);
  }

  closed = r_http_server_stop (srv, NULL, NULL, NULL);
  r_assert_cmpuint (closed, ==, n);     /* all closed in one stop */
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);

  for (i = 0; i < n; i++)
    r_http_client_unref (clients[i]);
  r_socket_address_unref (addr);
  r_http_server_unref (srv);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* A minimal raw-TCP "server" that sends a fixed byte blob and closes, used to
 * feed the client responses RHttpServer cannot itself produce. */
typedef struct {
  REvLoop * loop;
  REvTCP * listen;
  REvTCP * conn;
  const rchar * blob;
  rsize blen;
  rboolean pieces;      /* a byte in each round of the loop */
  rboolean stay;        /* it leaves it to the client to close */
  rboolean left;        /* ... which it has done */
  ruint connections;
} RTestRawServer;

static void
r_test_raw_sent (rpointer data, RBuffer * buf, REvTCP * evtcp)
{
  (void) data;
  (void) buf;
  /* Close after the blob is written so a client still waiting sees EOS. */
  r_ev_tcp_close (evtcp, NULL, NULL, NULL);
}

static void
r_test_raw_send_piece (rpointer data, REvLoop * loop)
{
  RTestRawServer * s = data;

  if (--s->blen > 0) {
    r_ev_tcp_send_dup (s->conn, s->blob++, 1, NULL, NULL, NULL);
    r_ev_loop_add_callback (loop, FALSE, r_test_raw_send_piece, s, NULL);
  } else {
    r_ev_tcp_send_dup (s->conn, s->blob, 1, r_test_raw_sent, NULL, NULL);
  }
}

static void
r_test_raw_recv (rpointer data, RBuffer * buf, REvTCP * evtcp)
{
  RTestRawServer * s = data;
  (void) evtcp;
  if (buf == NULL)
    s->left = TRUE;
}

static void
r_test_raw_conn_ready (rpointer data, REvTCP * newtcp, REvTCP * listening)
{
  RTestRawServer * s = data;
  (void) listening;
  s->conn = r_ev_tcp_ref (newtcp);
  s->connections++;
  if (s->stay) {
    r_assert (r_ev_tcp_recv_start (newtcp, NULL, r_test_raw_recv, s, NULL));
    if (s->blen > 0)
      r_ev_tcp_send_dup (newtcp, s->blob, s->blen, NULL, NULL, NULL);
  } else if (s->pieces)
    r_ev_loop_add_callback (s->loop, FALSE, r_test_raw_send_piece, s, NULL);
  else
    r_ev_tcp_send_dup (newtcp, s->blob, s->blen, r_test_raw_sent, NULL, NULL);
}

static RTestRawServer *
r_test_raw_server_new (REvLoop * loop, const rchar * blob,
    rsize blen, RSocketAddress ** out)
{
  RTestRawServer * s = r_mem_new0 (RTestRawServer);
  RSocketAddress * bind;

  /* Ephemeral port (read back from the listener) -- see the comment on
   * r_test_http_listen_ephemeral. */
  r_assert_cmpptr ((bind = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)),
      !=, NULL);
  s->loop = loop;
  s->blob = blob;
  s->blen = blen;
  r_assert_cmpptr ((s->listen = r_ev_tcp_new_bind (bind, loop)), !=, NULL);
  r_socket_address_unref (bind);
  r_assert_cmpint (r_ev_tcp_listen (s->listen, R_SOCKET_DEFAULT_BACKLOG,
        r_test_raw_conn_ready, s, NULL), >=, R_SOCKET_OK);
  *out = r_ev_tcp_get_local_address (s->listen);
  r_assert_cmpptr (*out, !=, NULL);
  return s;
}

static void
r_test_raw_server_free (RTestRawServer * s)
{
  if (s->conn != NULL) {
    r_ev_tcp_abort (s->conn, NULL, NULL, NULL);
    r_ev_tcp_unref (s->conn);
  }
  r_ev_tcp_abort (s->listen, NULL, NULL, NULL);
  r_ev_tcp_unref (s->listen);
  r_free (s);
}

static RHttpClientResult
r_test_http_client_raw_full (const rchar * blob, rboolean pieces, RHttpStatus * status,
    const rchar * expect_body)
{
  REvLoop * loop;
  RClock * clock;
  RTestRawServer * raw;
  RHttpClient * client;
  RHttpRequest * req;
  RHttpResponse * res;
  RSocketAddress * addr;
  RHttpClientResult result;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  raw = r_test_raw_server_new (loop, blob, r_strlen (blob), &addr);
  raw->pieces = pieces;
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET,
          "http://127.0.0.1/", NULL, NULL)), !=, NULL);

  res = r_test_http_send (loop, client, req, addr, &result);
  if (expect_body != NULL && result == R_HTTP_CLIENT_OK) {
    rchar * body;
    r_assert_cmpptr (res, !=, NULL);
    r_assert_cmpstr ((body = r_http_response_get_body (res, NULL)), ==, expect_body);
    r_free (body);
  }
  r_http_request_unref (req);
  if (status != NULL)
    *status = res != NULL ? r_http_response_get_status (res) : (RHttpStatus) 0;
  if (res != NULL)
    r_http_response_unref (res);

  r_socket_address_unref (addr);
  r_http_client_unref (client);
  r_test_raw_server_free (raw);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_ev_loop_unref (loop);
  return result;
}

static RHttpClientResult
r_test_http_client_raw_body (const rchar * blob, const rchar * expect_body)
{
  return r_test_http_client_raw_full (blob, FALSE, NULL, expect_body);
}

static RHttpClientResult
r_test_http_client_raw (const rchar * blob)
{
  return r_test_http_client_raw_body (blob, NULL);
}

/* A response whose end isn't clear is an error, not a response without a body. */
RTEST (rhttpclient, response_bad_length, RTEST_FAST | RTEST_SYSTEM)
{
  r_assert_cmpint (r_test_http_client_raw (
        "HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\nabc"), ==, R_HTTP_CLIENT_PARSE_FAILED);
  r_assert_cmpint (r_test_http_client_raw (
        "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 0\r\n\r\nabc"),
      ==, R_HTTP_CLIENT_PARSE_FAILED);
}
RTEST_END;

static const struct {
  const rchar * blob;
  RHttpClientResult result;
  RHttpStatus status;     /* 0 without a response */
  const rchar * body;
} r_test_http_interim[] = {
  { "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
    R_HTTP_CLIENT_OK, R_HTTP_STATUS_OK, "hi" },
  { "HTTP/1.1 102 Processing\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\n"
    "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
    R_HTTP_CLIENT_OK, R_HTTP_STATUS_OK, "hi" },
  { "HTTP/1.1 100 Continue\r\n\r\n", R_HTTP_CLIENT_RECV_FAILED, 0, NULL },
  { "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 20", R_HTTP_CLIENT_RECV_FAILED, 0, NULL },
  { "HTTP/1.1 100 Continue\r\n\r\nnonsense\r\n\r\n", R_HTTP_CLIENT_PARSE_FAILED, 0, NULL },
  { "HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\nHTTP/1.1 200 OK\r\n\r\nhi",
    R_HTTP_CLIENT_OK, R_HTTP_STATUS_SWITCHING_PROTOCOLS, NULL },
};

/* An interim response isn't the answer to the request. */
RTEST_LOOP (rhttpclient, response_interim, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_http_interim))
{
  RHttpStatus status;

  r_assert_cmpint (r_test_http_client_raw_full (r_test_http_interim[__i].blob, FALSE, &status,
        r_test_http_interim[__i].body), ==, r_test_http_interim[__i].result);
  r_assert_cmpint (status, ==, r_test_http_interim[__i].status);
}
RTEST_END;

/* A chunked response is decoded back into the reassembled body. */
RTEST (rhttpclient, response_chunked, RTEST_FAST | RTEST_SYSTEM)
{
  r_assert_cmpint (r_test_http_client_raw_body (
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        "4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n", "Wikipedia"),
      ==, R_HTTP_CLIENT_OK);
}
RTEST_END;

static const rchar * const r_test_http_response_pieces[] = {
  "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
  "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;x=y\r\nh\r\n1\r\ni\r\n0\r\nX: y\r\n\r\n",
  "HTTP/1.1 200 OK\r\n\r\nhi",
  "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
};

/* It doesn't matter how the bytes are split up, those of the header fields neither. */
RTEST_LOOP (rhttpclient, response_in_pieces, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_http_response_pieces))
{
  RHttpStatus status;

  r_assert_cmpint (r_test_http_client_raw_full (r_test_http_response_pieces[__i], TRUE, &status, "hi"),
      ==, R_HTTP_CLIENT_OK);
  r_assert_cmpint (status, ==, R_HTTP_STATUS_OK);
}
RTEST_END;

/* It comes in many pieces, which end anywhere in a chunk or in the line with its size. */
RTEST (rhttpclient, response_chunked_large, RTEST_FAST | RTEST_SYSTEM)
{
  RString * blob, * body;
  rchar * blobstr, * bodystr;
  ruint size, i;

  r_assert_cmpptr ((blob = r_string_new ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")), !=, NULL);
  r_assert_cmpptr ((body = r_string_new_sized (256 * 1024)), !=, NULL);
  for (size = 1; size < 600; size++) {
    r_string_append_printf (blob, "%x\r\n", size);
    for (i = 0; i < size; i++) {
      r_string_append_c (blob, 'a' + (size + i) % 26);
      r_string_append_c (body, 'a' + (size + i) % 26);
    }
    r_string_append (blob, "\r\n");
  }
  r_string_append (blob, "0\r\n\r\n");

  r_assert_cmpptr ((blobstr = r_string_free_keep (blob)), !=, NULL);
  r_assert_cmpptr ((bodystr = r_string_free_keep (body)), !=, NULL);
  r_assert_cmpint (r_test_http_client_raw_body (blobstr, bodystr), ==, R_HTTP_CLIENT_OK);
  r_free (blobstr);
  r_free (bodystr);
}
RTEST_END;

/* A response that is not valid HTTP is a parse failure. */
RTEST (rhttpclient, response_malformed, RTEST_FAST | RTEST_SYSTEM)
{
  r_assert_cmpint (r_test_http_client_raw (
        "totally not a http response\r\n\r\n"), ==, R_HTTP_CLIENT_PARSE_FAILED);
}
RTEST_END;

/* A server that drops the connection mid-response -- promising more body than
 * it sends -- is a transport failure; the client must not report success on a
 * short read. */
RTEST (rhttpclient, response_truncated_body, RTEST_FAST | RTEST_SYSTEM)
{
  r_assert_cmpint (r_test_http_client_raw (
        "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort"),
      ==, R_HTTP_CLIENT_RECV_FAILED);
}
RTEST_END;

/* A blocking-socket HTTP responder run on its own thread so a blocking
 * RHttpClientSync (which drives its own private loop) has a peer to talk to:
 * accept one connection, read the request, send a fixed response, close. */
static rpointer
r_test_http_blocking_responder (rpointer data)
{
  RSocket * listen = data;
  RSocket * conn;
  static const rchar resp[] =
      "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";

  if ((conn = r_socket_accept (listen, NULL)) != NULL) {
    ruint8 buf[1024];
    rsize n = 0;
    r_socket_set_blocking (conn, TRUE);
    /* A small GET arrives in one segment; drain it before replying. */
    r_socket_receive (conn, buf, sizeof (buf), &n);
    r_socket_send (conn, (const ruint8 *) resp, sizeof (resp) - 1, &n);
    r_socket_close (conn);
    r_socket_unref (conn);
  }

  return NULL;
}

/* Nobody else gets to run the loop of a blocking client. */
RTEST (rhttpclientsync, private_loop, RTEST_FAST)
{
  RHttpClientSync * sync;
  REvLoop * def = r_ev_loop_default ();

  r_assert_cmpptr ((sync = r_http_client_sync_new ()), !=, NULL);
  r_assert_cmpptr (r_ev_loop_default (), ==, def);
  r_http_client_sync_unref (sync);
}
RTEST_END;

THREADS_RTEST (rhttpclientsync, request, RTEST_FAST | RTEST_SYSTEM)
{
  RSocket * listen;
  RSocketAddress * addr;
  RThread * thread;
  RHttpClientSync * sync;
  RHttpRequest * req;
  RHttpResponse * res;
  RHttpClientResult result;
  rchar * body;

  r_assert_cmpptr ((listen = r_socket_new (R_SOCKET_FAMILY_IPV4,
          R_SOCKET_TYPE_STREAM, R_SOCKET_PROTOCOL_TCP)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)),
      !=, NULL);
  r_assert_cmpint (r_socket_bind (listen, addr, TRUE), ==, R_SOCKET_OK);
  r_assert_cmpint (r_socket_listen (listen), ==, R_SOCKET_OK);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_socket_get_local_address (listen)), !=, NULL);
  /* Block in accept until the client connects (the thread starts first). */
  r_assert (r_socket_set_blocking (listen, TRUE));
  r_assert_cmpptr ((thread = r_thread_new (NULL,
          r_test_http_blocking_responder, listen)), !=, NULL);

  r_assert_cmpptr ((sync = r_http_client_sync_new ()), !=, NULL);
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET,
          "http://127.0.0.1/", NULL, NULL)), !=, NULL);

  res = r_http_client_sync_request_to_addr (sync, req, addr, &result);
  r_http_request_unref (req);

  r_assert_cmpint (result, ==, R_HTTP_CLIENT_OK);
  r_assert_cmpptr (res, !=, NULL);
  r_assert_cmpint (r_http_response_get_status (res), ==, R_HTTP_STATUS_OK);
  r_assert_cmpstr ((body = r_http_response_get_body (res, NULL)), ==, "hi");
  r_free (body);
  r_http_response_unref (res);

  r_thread_join (thread);
  r_thread_unref (thread);
  r_http_client_sync_unref (sync);
  r_socket_close (listen);
  r_socket_unref (listen);
  r_socket_address_unref (addr);
}
RTEST_END;

/* The blocking client derives and resolves the target from the request URI. */
THREADS_RTEST (rhttpclientsync, request_uri, RTEST_FAST | RTEST_SYSTEM)
{
  RSocket * listen;
  RSocketAddress * addr;
  RThread * thread;
  RHttpClientSync * sync;
  RHttpRequest * req;
  RHttpResponse * res;
  RHttpClientResult result;
  rchar * body, * uri;

  r_assert_cmpptr ((listen = r_socket_new (R_SOCKET_FAMILY_IPV4,
          R_SOCKET_TYPE_STREAM, R_SOCKET_PROTOCOL_TCP)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)),
      !=, NULL);
  r_assert_cmpint (r_socket_bind (listen, addr, TRUE), ==, R_SOCKET_OK);
  r_assert_cmpint (r_socket_listen (listen), ==, R_SOCKET_OK);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_socket_get_local_address (listen)), !=, NULL);
  r_assert (r_socket_set_blocking (listen, TRUE));
  r_assert_cmpptr ((thread = r_thread_new (NULL,
          r_test_http_blocking_responder, listen)), !=, NULL);

  r_assert_cmpptr ((sync = r_http_client_sync_new ()), !=, NULL);
  uri = r_strprintf ("http://127.0.0.1:%u/",
      r_socket_address_ipv4_get_port (addr));
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET, uri, NULL,
          NULL)), !=, NULL);
  r_free (uri);

  res = r_http_client_sync_request (sync, req, &result);
  r_http_request_unref (req);

  r_assert_cmpint (result, ==, R_HTTP_CLIENT_OK);
  r_assert_cmpptr (res, !=, NULL);
  r_assert_cmpint (r_http_response_get_status (res), ==, R_HTTP_STATUS_OK);
  r_assert_cmpstr ((body = r_http_response_get_body (res, NULL)), ==, "hi");
  r_free (body);
  r_http_response_unref (res);

  r_thread_join (thread);
  r_thread_unref (thread);
  r_http_client_sync_unref (sync);
  r_socket_close (listen);
  r_socket_unref (listen);
  r_socket_address_unref (addr);
}
RTEST_END;

RTEST (rhttpclientsync, connect_refused, RTEST_FAST | RTEST_SYSTEM)
{
  RHttpClientSync * sync;
  RHttpRequest * req;
  RHttpResponse * res;
  RSocketAddress * addr;
  RHttpClientResult result;

  r_assert_cmpptr ((sync = r_http_client_sync_new ()), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1,
          47663)), !=, NULL);
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET,
          "http://127.0.0.1/", NULL, NULL)), !=, NULL);

  res = r_http_client_sync_request_to_addr (sync, req, addr, &result);
  r_http_request_unref (req);

  r_assert_cmpint (result, ==, R_HTTP_CLIENT_CONNECT_FAILED);
  r_assert_cmpptr (res, ==, NULL);

  r_socket_address_unref (addr);
  r_http_client_sync_unref (sync);
}
RTEST_END;

/* A keep-alive-capable raw responder: accept connections and serve a fixed
 * response per request on each, until @max_requests have been served. Counts
 * accepted connections and served requests so a test can prove reuse (one
 * connection, many requests) or a reconnect (a new connection). With
 * @close_each it closes the connection after every response, so a pooled
 * connection the client tries to reuse is already dead. */
typedef struct {
  RSocket * listen;
  int max_requests;
  rboolean close_each;
  int connections;
  int requests;
  rboolean chunked;       /* reply chunked instead of Content-Length */
} RTestKaServer;

static rpointer
r_test_ka_responder (rpointer data)
{
  RTestKaServer * s = data;
  static const rchar resp[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
  static const rchar chunkedresp[] =
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n";
  const rchar * r = s->chunked ? chunkedresp : resp;
  rsize rlen = (s->chunked ? sizeof (chunkedresp) : sizeof (resp)) - 1;

  while (s->requests < s->max_requests) {
    RSocket * conn;
    if ((conn = r_socket_accept (s->listen, NULL)) == NULL)
      break;
    s->connections++;
    r_socket_set_blocking (conn, TRUE);
    for (;;) {
      ruint8 buf[2048];
      rsize n = 0;
      if (r_socket_receive (conn, buf, sizeof (buf), &n) != R_SOCKET_OK || n == 0)
        break;                              /* peer closed / error */
      r_socket_send (conn, (const ruint8 *) r, rlen, &n);
      s->requests++;
      if (s->close_each || s->requests >= s->max_requests)
        break;
    }
    r_socket_close (conn);
    r_socket_unref (conn);
  }

  return NULL;
}

static RSocket *
r_test_http_listen_blocking (RSocketAddress ** out)
{
  RSocketAddress * addr;
  RSocket * s;

  r_assert_cmpptr ((s = r_socket_new (R_SOCKET_FAMILY_IPV4,
          R_SOCKET_TYPE_STREAM, R_SOCKET_PROTOCOL_TCP)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)),
      !=, NULL);
  r_assert_cmpint (r_socket_bind (s, addr, TRUE), ==, R_SOCKET_OK);
  r_assert_cmpint (r_socket_listen (s), ==, R_SOCKET_OK);
  r_assert (r_socket_set_blocking (s, TRUE));
  r_socket_address_unref (addr);
  *out = r_socket_get_local_address (s);
  r_assert_cmpptr (*out, !=, NULL);
  return s;
}

static RThread *
r_test_ka_start (RTestKaServer * s, RSocketAddress ** out)
{
  s->listen = r_test_http_listen_blocking (out);
  return r_thread_new (NULL, r_test_ka_responder, s);
}

static void
r_test_ka_request (RHttpClientSync * sync, const RSocketAddress * addr)
{
  RHttpRequest * req;
  RHttpResponse * res;
  RHttpClientResult result;
  rchar * body;

  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET,
          "http://127.0.0.1/", NULL, NULL)), !=, NULL);
  res = r_http_client_sync_request_to_addr (sync, req, addr, &result);
  r_http_request_unref (req);
  r_assert_cmpint (result, ==, R_HTTP_CLIENT_OK);
  r_assert_cmpptr (res, !=, NULL);
  r_assert_cmpstr ((body = r_http_response_get_body (res, NULL)), ==, "hi");
  r_free (body);
  r_http_response_unref (res);
}

/* Two requests to one destination reuse a single pooled connection. */
THREADS_RTEST (rhttpclientsync, keepalive_reuse, RTEST_FAST | RTEST_SYSTEM)
{
  RTestKaServer s = { NULL, 2, FALSE, 0, 0, FALSE };
  RThread * thread;
  RSocketAddress * addr;
  RHttpClientSync * sync;

  thread = r_test_ka_start (&s, &addr);
  r_assert_cmpptr ((sync = r_http_client_sync_new ()), !=, NULL);

  r_test_ka_request (sync, addr);
  r_test_ka_request (sync, addr);

  r_thread_join (thread);
  r_thread_unref (thread);
  r_assert_cmpint (s.requests, ==, 2);
  r_assert_cmpint (s.connections, ==, 1);   /* both served on one connection */

  r_http_client_sync_unref (sync);
  r_socket_close (s.listen);
  r_socket_unref (s.listen);
  r_socket_address_unref (addr);
}
RTEST_END;

/* A chunked (Transfer-Encoding) response is self-delimited, so its connection
 * is pooled and reused like a Content-Length one. */
THREADS_RTEST (rhttpclientsync, keepalive_reuse_chunked, RTEST_FAST | RTEST_SYSTEM)
{
  RTestKaServer s = { NULL, 2, FALSE, 0, 0, TRUE };   /* chunked replies */
  RThread * thread;
  RSocketAddress * addr;
  RHttpClientSync * sync;

  thread = r_test_ka_start (&s, &addr);
  r_assert_cmpptr ((sync = r_http_client_sync_new ()), !=, NULL);

  r_test_ka_request (sync, addr);
  r_test_ka_request (sync, addr);

  r_thread_join (thread);
  r_thread_unref (thread);
  r_assert_cmpint (s.requests, ==, 2);
  r_assert_cmpint (s.connections, ==, 1);   /* chunked response reused */

  r_http_client_sync_unref (sync);
  r_socket_close (s.listen);
  r_socket_unref (s.listen);
  r_socket_address_unref (addr);
}
RTEST_END;

/* With keep-alive disabled each request opens (and closes) its own connection. */
THREADS_RTEST (rhttpclientsync, keepalive_disabled, RTEST_FAST | RTEST_SYSTEM)
{
  RTestKaServer s = { NULL, 2, FALSE, 0, 0, FALSE };
  RThread * thread;
  RSocketAddress * addr;
  RHttpClientSync * sync;

  thread = r_test_ka_start (&s, &addr);
  r_assert_cmpptr ((sync = r_http_client_sync_new ()), !=, NULL);
  r_assert (r_http_client_sync_get_keepalive (sync));   /* on by default */
  r_http_client_sync_set_keepalive (sync, FALSE);
  r_assert (!r_http_client_sync_get_keepalive (sync));

  r_test_ka_request (sync, addr);
  r_test_ka_request (sync, addr);

  r_thread_join (thread);
  r_thread_unref (thread);
  r_assert_cmpint (s.requests, ==, 2);
  r_assert_cmpint (s.connections, ==, 2);   /* not pooled: a connection each */

  r_http_client_sync_unref (sync);
  r_socket_close (s.listen);
  r_socket_unref (s.listen);
  r_socket_address_unref (addr);
}
RTEST_END;

/* That goes for a connection from before it was, too. */
THREADS_RTEST (rhttpclientsync, keepalive_disabled_later, RTEST_FAST | RTEST_SYSTEM)
{
  RTestKaServer s = { NULL, 2, FALSE, 0, 0, FALSE };
  RThread * thread;
  RSocketAddress * addr;
  RHttpClientSync * sync;

  thread = r_test_ka_start (&s, &addr);
  r_assert_cmpptr ((sync = r_http_client_sync_new ()), !=, NULL);
  r_test_ka_request (sync, addr);
  r_http_client_sync_set_keepalive (sync, FALSE);
  r_test_ka_request (sync, addr);

  r_thread_join (thread);
  r_thread_unref (thread);
  r_assert_cmpint (s.requests, ==, 2);
  r_assert_cmpint (s.connections, ==, 2);

  r_http_client_sync_unref (sync);
  r_socket_close (s.listen);
  r_socket_unref (s.listen);
  r_socket_address_unref (addr);
}
RTEST_END;

/* When a pooled connection has been closed by the peer, the next request
 * transparently reconnects and still succeeds. */
THREADS_RTEST (rhttpclientsync, keepalive_retry_stale, RTEST_FAST | RTEST_SYSTEM)
{
  RTestKaServer s = { NULL, 2, TRUE, 0, 0, FALSE };   /* close after each response */
  RThread * thread;
  RSocketAddress * addr;
  RHttpClientSync * sync;

  thread = r_test_ka_start (&s, &addr);
  r_assert_cmpptr ((sync = r_http_client_sync_new ()), !=, NULL);

  r_test_ka_request (sync, addr);   /* pools the connection */
  r_test_ka_request (sync, addr);   /* reuses it, finds it dead, retries */

  r_thread_join (thread);
  r_thread_unref (thread);
  r_assert_cmpint (s.requests, ==, 2);
  r_assert_cmpint (s.connections, ==, 2);   /* second request reconnected */

  r_http_client_sync_unref (sync);
  r_socket_close (s.listen);
  r_socket_unref (s.listen);
  r_socket_address_unref (addr);
}
RTEST_END;

/* What a server does with a request: respond, if there is a response, and close the
 * connection. */
typedef struct {
  const rchar * response;
  rboolean close;
} RTestHttpTurn;

/* A server that takes its turns with the requests, on whatever connection they come,
 * and is gone after the last one. */
typedef struct {
  RSocket * listen;
  RSocket * conn;           /* the last one */
  const RTestHttpTurn * turns;
  ruint count;
  ruint connections;
  rauint closed;            /* connections that it has closed */
} RTestHttpScript;

static void
r_test_http_script_drop_conn (RTestHttpScript * s)
{
  if (s->conn != NULL) {
    r_socket_close (s->conn);
    r_socket_unref (s->conn);
    s->conn = NULL;
    r_atomic_uint_fetch_add (&s->closed, 1);
  }
}

static rpointer
r_test_http_script_run (rpointer data)
{
  RTestHttpScript * s = data;
  ruint i = 0;

  while (i < s->count) {
    ruint8 buf[2048];
    rsize n = 0;

    if (s->conn == NULL) {
      if ((s->conn = r_socket_accept (s->listen, NULL)) == NULL)
        break;
      r_socket_set_blocking (s->conn, TRUE);
      s->connections++;
    }
    if (r_socket_receive (s->conn, buf, sizeof (buf), &n) != R_SOCKET_OK || n == 0) {
      r_test_http_script_drop_conn (s);
      continue;
    }
    if (s->turns[i].response != NULL)
      r_socket_send (s->conn, (const ruint8 *) s->turns[i].response, r_strlen (s->turns[i].response), &n);
    if (s->turns[i].close)
      r_test_http_script_drop_conn (s);
    i++;
  }
  r_socket_close (s->listen);
  return NULL;
}

#define R_TEST_HTTP_HI    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"
#define R_TEST_HTTP_HO    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nho"

/* A first request, and what then becomes of a second one. */
static const struct {
  RHttpMethod method;
  RTestHttpTurn turns[3];
  ruint count;
  const rchar * late;       /* what the server sends in between */
  RHttpClientResult result;
  const rchar * body;
  ruint connections;
} r_test_http_second[] = {
  { R_HTTP_METHOD_GET, { { R_TEST_HTTP_HI, FALSE }, { R_TEST_HTTP_HO, FALSE } }, 2, NULL, R_HTTP_CLIENT_OK, "ho", 1 },
  /* What follows a 101 isn't HTTP. */
  { R_HTTP_METHOD_GET, { { "HTTP/1.1 101 Switching Protocols\r\n\r\n", FALSE }, { R_TEST_HTTP_HO, FALSE } },
    2, NULL, R_HTTP_CLIENT_OK, "ho", 2 },
  /* Closed, or something said, while there was no request */
  { R_HTTP_METHOD_GET, { { R_TEST_HTTP_HI, TRUE }, { R_TEST_HTTP_HO, FALSE } }, 2, NULL, R_HTTP_CLIENT_OK, "ho", 2 },
  { R_HTTP_METHOD_POST, { { R_TEST_HTTP_HI, TRUE }, { R_TEST_HTTP_HO, FALSE } }, 2, NULL, R_HTTP_CLIENT_OK, "ho", 2 },
  { R_HTTP_METHOD_GET, { { R_TEST_HTTP_HI, FALSE }, { R_TEST_HTTP_HO, FALSE } }, 2,
    "HTTP/1.1 408 Request Timeout\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", R_HTTP_CLIENT_OK, "ho", 2 },
  { R_HTTP_METHOD_GET, { { R_TEST_HTTP_HI, FALSE }, { R_TEST_HTTP_HO, FALSE } }, 2, R_TEST_HTTP_HI,
    R_HTTP_CLIENT_OK, "ho", 2 },
  /* Closed without a response: only what can be done twice is sent again, */
  { R_HTTP_METHOD_GET, { { R_TEST_HTTP_HI, FALSE }, { NULL, TRUE }, { R_TEST_HTTP_HO, FALSE } }, 3, NULL,
    R_HTTP_CLIENT_OK, "ho", 2 },
  { R_HTTP_METHOD_PUT, { { R_TEST_HTTP_HI, FALSE }, { NULL, TRUE }, { R_TEST_HTTP_HO, FALSE } }, 3, NULL,
    R_HTTP_CLIENT_OK, "ho", 2 },
  { R_HTTP_METHOD_DELETE, { { R_TEST_HTTP_HI, FALSE }, { NULL, TRUE }, { R_TEST_HTTP_HO, FALSE } }, 3, NULL,
    R_HTTP_CLIENT_OK, "ho", 2 },
  { R_HTTP_METHOD_OPTIONS, { { R_TEST_HTTP_HI, FALSE }, { NULL, TRUE }, { R_TEST_HTTP_HO, FALSE } }, 3, NULL,
    R_HTTP_CLIENT_OK, "ho", 2 },
  { R_HTTP_METHOD_TRACE, { { R_TEST_HTTP_HI, FALSE }, { NULL, TRUE }, { R_TEST_HTTP_HO, FALSE } }, 3, NULL,
    R_HTTP_CLIENT_OK, "ho", 2 },
  { R_HTTP_METHOD_POST, { { R_TEST_HTTP_HI, FALSE }, { NULL, TRUE } }, 2, NULL,
    R_HTTP_CLIENT_RECV_FAILED, NULL, 1 },
  /* ... and only once, */
  { R_HTTP_METHOD_GET, { { R_TEST_HTTP_HI, FALSE }, { NULL, TRUE }, { NULL, TRUE } }, 3, NULL,
    R_HTTP_CLIENT_RECV_FAILED, NULL, 2 },
  /* ... and not with a part of the response. */
  { R_HTTP_METHOD_GET, { { R_TEST_HTTP_HI, FALSE }, { "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nh", TRUE } }, 2, NULL,
    R_HTTP_CLIENT_RECV_FAILED, NULL, 1 },
  { R_HTTP_METHOD_GET, { { R_TEST_HTTP_HI, FALSE }, { "HTTP/1.1 2", TRUE } }, 2, NULL,
    R_HTTP_CLIENT_RECV_FAILED, NULL, 1 },
  { R_HTTP_METHOD_GET, { { R_TEST_HTTP_HI, FALSE }, { "HTTP/1.1 100 Continue\r\n\r\n", TRUE } }, 2, NULL,
    R_HTTP_CLIENT_RECV_FAILED, NULL, 1 },
  /* The server gave up on the connection when the request was on its way. */
  { R_HTTP_METHOD_POST, { { R_TEST_HTTP_HI, FALSE },
      { "HTTP/1.1 408 Request Timeout\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", TRUE },
      { R_TEST_HTTP_HO, FALSE } }, 3, NULL, R_HTTP_CLIENT_OK, "ho", 2 },
};

static RHttpResponse *
r_test_http_sync_send (RHttpClientSync * sync, RHttpRequest * req, RSocketAddress * addr,
    RHttpClientResult * result)
{
  return addr != NULL ? r_http_client_sync_request_to_addr (sync, req, addr, result) :
    r_http_client_sync_request (sync, req, result);
}

/* With one's own loop, which isn't run between the requests, and with a blocking client,
 * to an address and to the one of the URI. */
THREADS_RTEST_LOOP (rhttpclient, second_request, RTEST_FAST | RTEST_SYSTEM, 0, 3 * R_N_ELEMENTS (r_test_http_second))
{
  rsize i = __i / 3, n;
  RTestHttpScript s = { NULL, NULL, r_test_http_second[i].turns, r_test_http_second[i].count, 0, 0 };
  RHttpClientSync * sync = NULL;
  RHttpClient * client = NULL;
  REvLoop * loop = NULL;
  RSocketAddress * addr;
  RThread * thread;
  RHttpRequest * req;
  RHttpResponse * res;
  RHttpClientResult result;
  rchar * uri, * body;

  s.listen = r_test_http_listen_blocking (&addr);
  r_assert_cmpptr ((thread = r_thread_new (NULL, r_test_http_script_run, &s)), !=, NULL);
  r_assert_cmpptr ((uri = r_strprintf ("http://127.0.0.1:%u/", (ruint) r_socket_address_ipv4_get_port (addr))), !=, NULL);
  if (__i % 3 == 0) {
    r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
    r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  } else {
    r_assert_cmpptr ((sync = r_http_client_sync_new ()), !=, NULL);
  }

  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET, uri, NULL, NULL)), !=, NULL);
  res = sync != NULL ? r_test_http_sync_send (sync, req, __i % 3 == 1 ? addr : NULL, &result) :
      r_test_http_send (loop, client, req, addr, &result);
  r_http_request_unref (req);
  r_assert_cmpint (result, ==, R_HTTP_CLIENT_OK);
  r_http_response_unref (res);

  if (r_test_http_second[i].late != NULL)
    r_assert_cmpint (r_socket_send (s.conn, (const ruint8 *) r_test_http_second[i].late,
          r_strlen (r_test_http_second[i].late), &n), ==, R_SOCKET_OK);
  while (r_test_http_second[i].turns[0].close && r_atomic_uint_load (&s.closed) == 0)
    r_thread_usleep (1000);
  if (r_test_http_second[i].late != NULL || r_test_http_second[i].turns[0].close)
    r_thread_usleep (50 * 1000);  /* loopback delivery is asynchronous on some platforms */

  r_assert_cmpptr ((req = r_http_request_new (r_test_http_second[i].method, uri, NULL, NULL)), !=, NULL);
  r_free (uri);
  res = sync != NULL ? r_test_http_sync_send (sync, req, __i % 3 == 1 ? addr : NULL, &result) :
      r_test_http_send (loop, client, req, addr, &result);
  r_http_request_unref (req);
  r_assert_cmpint (result, ==, r_test_http_second[i].result);
  if (result == R_HTTP_CLIENT_OK) {
    r_assert_cmpstr ((body = r_http_response_get_body (res, NULL)), ==, r_test_http_second[i].body);
    r_free (body);
    r_http_response_unref (res);
  }

  r_thread_join (thread);
  r_thread_unref (thread);
  r_assert_cmpuint (s.connections, ==, r_test_http_second[i].connections);
  r_test_http_script_drop_conn (&s);
  r_socket_unref (s.listen);
  r_socket_address_unref (addr);
  if (sync != NULL) {
    r_http_client_sync_unref (sync);
  } else {
    r_http_client_unref (client);
    r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
    r_ev_loop_unref (loop);
  }
}
RTEST_END;

/* The time that passes between two requests counts, although the loop doesn't run. */
THREADS_RTEST (rhttpclientsync, keepalive_idle_timeout, RTEST_FAST | RTEST_SYSTEM)
{
  RTestKaServer s = { NULL, 2, FALSE, 0, 0, FALSE };
  RThread * thread;
  RSocketAddress * addr;
  RHttpClientSync * sync;

  thread = r_test_ka_start (&s, &addr);
  r_assert_cmpptr ((sync = r_http_client_sync_new ()), !=, NULL);
  r_http_client_sync_set_idle_timeout (sync, 10 * R_MSECOND);
  r_assert_cmpint (r_http_client_sync_get_idle_timeout (sync), ==, 10 * R_MSECOND);

  r_test_ka_request (sync, addr);
  r_thread_usleep (50 * 1000);
  r_test_ka_request (sync, addr);

  r_thread_join (thread);
  r_thread_unref (thread);
  r_assert_cmpint (s.connections, ==, 2);

  r_http_client_sync_unref (sync);
  r_socket_close (s.listen);
  r_socket_unref (s.listen);
  r_socket_address_unref (addr);
}
RTEST_END;

/* An idle pooled connection is evicted once its timeout elapses, so a later
 * request opens a fresh connection. */
THREADS_RTEST (rhttpclient, keepalive_idle_timeout, RTEST_FAST | RTEST_SYSTEM)
{
  RTestKaServer s = { NULL, 2, FALSE, 0, 0, FALSE };
  RThread * thread;
  RSocketAddress * addr;
  REvLoop * loop;
  RClock * clock;
  RHttpClient * client;
  RHttpRequest * req;
  RHttpResponse * res;
  RHttpClientResult result;
  int i;

  thread = r_test_ka_start (&s, &addr);
  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_idle_timeout (client, 5 * R_SECOND);

  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET,
          "http://127.0.0.1/", NULL, NULL)), !=, NULL);
  res = r_test_http_send (loop, client, req, addr, &result);
  r_http_request_unref (req);
  r_assert_cmpint (result, ==, R_HTTP_CLIENT_OK);
  r_http_response_unref (res);

  /* Advance past the idle timeout and pump the loop so the timer fires, the
   * connection is evicted and the deferred close runs. */
  r_test_clock_update_time (clock, 100 * R_SECOND);
  for (i = 0; i < 8; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);

  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET,
          "http://127.0.0.1/", NULL, NULL)), !=, NULL);
  res = r_test_http_send (loop, client, req, addr, &result);
  r_http_request_unref (req);
  r_assert_cmpint (result, ==, R_HTTP_CLIENT_OK);
  r_http_response_unref (res);

  r_thread_join (thread);
  r_thread_unref (thread);
  r_socket_unref (s.listen);
  r_assert_cmpint (s.connections, ==, 2);   /* eviction forced a reconnect */

  r_clock_unref (clock);
  r_http_client_unref (client);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_ev_loop_unref (loop);
  r_socket_address_unref (addr);
}
RTEST_END;

typedef struct {
  RHttpClientResult result;
  ruint delivered;
  ruint notified;
} RTestHttpOutcome;

static void
r_test_http_outcome_cb (rpointer data, RHttpResponse * res, RHttpClientResult result, RHttpClient * client)
{
  RTestHttpOutcome * o = data;
  (void) client;

  r_assert_cmpuint (o->notified, ==, 0);
  r_assert_cmpint (res != NULL, ==, result == R_HTTP_CLIENT_OK);
  o->result = result;
  o->delivered++;
}

static void
r_test_http_outcome_notify (rpointer data)
{
  ((RTestHttpOutcome *) data)->notified++;
}

static const ruint r_test_http_oom_max[] = { 1, RUINT_MAX };

/* Request @uri with 10 seconds for it. It is under way for 9 of them. */
static void
r_test_http_client_start (REvLoop * loop, RClock * clock, RHttpClient * client,
    const rchar * uri, const RSocketAddress * addr, RTestHttpOutcome * o)
{
  RHttpRequest * req;
  ruint i;

  r_memclear (o, sizeof (*o));
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET, uri, NULL, NULL)), !=, NULL);
  r_assert (r_http_client_request_to_addr (client, req, addr,
        r_test_http_outcome_cb, o, r_test_http_outcome_notify));
  r_http_request_unref (req);
  for (i = 0; i < 20; i++) {
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
    r_thread_usleep (1000);
  }
  r_assert (r_test_clock_update_time (clock, r_clock_get_time (clock) + 9 * R_SECOND));
  for (i = 0; i < 3; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
}

static const struct {
  const rchar * uri;
  const rchar * answer;
} r_test_http_unfinished[] = {
  { "http://127.0.0.1/", "" },
  { "http://127.0.0.1/", "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nX: " },
  { "http://127.0.0.1/", "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n12345678" },
  { "http://127.0.0.1/", "HTTP/1.1 200 OK\r\n\r\nup to a close" },
  /* The handshake */
  { "https://127.0.0.1/", "" },
};

/* A request ends when its time is up, however far it has come, and takes the connection
 * with it. */
RTEST_LOOP (rhttpclient, request_timeout, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_http_unfinished))
{
  const rchar * answer = r_test_http_unfinished[__i].answer;
  REvLoop * loop;
  RClock * clock;
  RTestRawServer * raw;
  RHttpClient * client;
  RSocketAddress * addr;
  RTestHttpOutcome o;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  raw = r_test_raw_server_new (loop, answer, r_strlen (answer), &addr);
  raw->stay = TRUE;
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_insecure (client, TRUE);
  r_assert_cmpint (r_http_client_get_request_timeout (client), ==, 300 * R_SECOND);
  r_http_client_set_request_timeout (client, 10 * R_SECOND);
  r_assert_cmpint (r_http_client_get_request_timeout (client), ==, 10 * R_SECOND);

  r_test_http_client_start (loop, clock, client, r_test_http_unfinished[__i].uri, addr, &o);
  r_assert_cmpuint (o.delivered, ==, 0);
  r_assert (r_test_clock_update_time (clock, r_clock_get_time (clock) + 1 * R_SECOND));
  while (o.notified == 0 || !raw->left)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpuint (o.delivered, ==, 1);
  r_assert_cmpuint (o.notified, ==, 1);
  r_assert_cmpint (o.result, ==, R_HTTP_CLIENT_TIMEOUT);

  r_socket_address_unref (addr);
  r_http_client_unref (client);
  r_test_raw_server_free (raw);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_ev_loop_unref (loop);
  r_clock_unref (clock);
}
RTEST_END;

/* The connection is closed even if there is no memory left when the time is up. */
RTEST_LOOP (rhttpclient, request_timeout_out_of_memory, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_http_unfinished))
{
  const rchar * answer = r_test_http_unfinished[__i].answer;
  REvLoop * loop;
  RClock * clock;
  RTestRawServer * raw;
  RHttpClient * client;
  RSocketAddress * addr;
  RTestHttpOutcome o;

  r_test_oom_install ();
  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  raw = r_test_raw_server_new (loop, answer, r_strlen (answer), &addr);
  raw->stay = TRUE;
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_insecure (client, TRUE);
  r_http_client_set_request_timeout (client, 10 * R_SECOND);

  r_test_http_client_start (loop, clock, client, r_test_http_unfinished[__i].uri, addr, &o);
  r_assert_cmpuint (o.delivered, ==, 0);
  r_assert (r_test_clock_update_time (clock, r_clock_get_time (clock) + 1 * R_SECOND));
  r_test_oom_arm (0);
  while (o.notified == 0)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
  r_test_oom_disarm ();
  while (!raw->left)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpuint (o.delivered, ==, 1);
  r_assert_cmpint (o.result, ==, R_HTTP_CLIENT_TIMEOUT);
  r_assert_cmpuint (r_ref_refcount (client), ==, 1);

  r_socket_address_unref (addr);
  r_http_client_unref (client);
  r_test_raw_server_free (raw);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_ev_loop_unref (loop);
  r_clock_unref (clock);
  r_test_oom_uninstall ();
}
RTEST_END;

/* The time ends with the response. For the next request on the same connection it begins
 * again, and that isn't sent once more when it is up. */
RTEST (rhttpclient, request_timeout_reused, RTEST_FAST | RTEST_SYSTEM)
{
  static const rchar answer[] = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx";
  REvLoop * loop;
  RClock * clock;
  RTestRawServer * raw;
  RHttpClient * client;
  RSocketAddress * addr;
  RTestHttpOutcome o;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  raw = r_test_raw_server_new (loop, answer, sizeof (answer) - 1, &addr);
  raw->stay = TRUE;
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_request_timeout (client, 10 * R_SECOND);

  r_test_http_client_start (loop, clock, client, "http://127.0.0.1/", addr, &o);
  while (o.notified == 0)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpint (o.result, ==, R_HTTP_CLIENT_OK);

  r_test_http_client_start (loop, clock, client, "http://127.0.0.1/", addr, &o);
  r_assert_cmpuint (o.delivered, ==, 0);
  r_assert (!raw->left);
  r_assert (r_test_clock_update_time (clock, r_clock_get_time (clock) + 1 * R_SECOND));
  while (o.notified == 0 || !raw->left)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpint (o.result, ==, R_HTTP_CLIENT_TIMEOUT);
  r_assert_cmpuint (raw->connections, ==, 1);

  r_socket_address_unref (addr);
  r_http_client_unref (client);
  r_test_raw_server_free (raw);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_ev_loop_unref (loop);
  r_clock_unref (clock);
}
RTEST_END;

/* The resolver may be done long after that, and finds no request then. */
THREADS_RTEST (rhttpclient, request_timeout_resolving, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RHttpClient * client;
  RHttpRequest * req;
  RTestHttpOutcome o = { R_HTTP_CLIENT_OK, 0, 0 };

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_request_timeout (client, 10 * R_SECOND);

  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET, "http://localhost:1/", NULL, NULL)), !=, NULL);
  r_assert (r_http_client_request (client, req, r_test_http_outcome_cb, &o, r_test_http_outcome_notify));
  r_http_request_unref (req);
  r_http_client_unref (client);
  /* The loop looks at its timers first. */
  r_assert (r_test_clock_update_time (clock, r_clock_get_time (clock) + 10 * R_SECOND));
  r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
  r_assert_cmpuint (o.delivered, ==, 1);
  r_assert_cmpuint (o.notified, ==, 1);
  r_assert_cmpint (o.result, ==, R_HTTP_CLIENT_TIMEOUT);

  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (o.delivered, ==, 1);
  r_assert_cmpuint (r_ref_refcount (loop), ==, 1);
  r_ev_loop_unref (loop);
  r_clock_unref (clock);
}
RTEST_END;

typedef struct {
  REvLoop * loop;
  RHttpClient * client;
  RHttpRequest * req;
  RTaskQueue * tq;
  rauint go;
  RTestHttpOutcome o;
} RTestHttpResolving;

static void
r_test_http_resolver_busy (rpointer data, RTaskQueue * queue, RTask * task)
{
  (void) queue;
  (void) task;
  while (r_atomic_uint_load ((rauint *) data) == 0)
    r_thread_yield ();
}

/* A request whose name isn't resolved until r_test_http_resolving_end. */
static void
r_test_http_resolving_begin (RTestHttpResolving * r, RClock * clock)
{
  RTask * task;

  r_memclear (r, sizeof (*r));
  r_atomic_uint_store (&r->go, 0);
  r_assert_cmpptr ((r->tq = r_task_queue_new (1, 1)), !=, NULL);
  r_assert_cmpptr ((task = r_task_queue_add (r->tq, r_test_http_resolver_busy, (rpointer) &r->go, NULL)), !=, NULL);
  r_task_unref (task);
  r_assert_cmpptr ((r->loop = r_ev_loop_new_full (clock, r->tq)), !=, NULL);
  r_assert_cmpptr ((r->client = r_http_client_new (r->loop)), !=, NULL);
  r_http_client_set_request_timeout (r->client, 10 * R_SECOND);
  r_assert_cmpptr ((r->req = r_http_request_new (R_HTTP_METHOD_GET, "http://127.0.0.1:1/", NULL, NULL)), !=, NULL);
  r_assert (r_http_client_request (r->client, r->req, r_test_http_outcome_cb, &r->o, r_test_http_outcome_notify));
  r_ev_loop_run (r->loop, R_EV_LOOP_RUN_NOWAIT);
  r_assert_cmpuint (r->o.delivered, ==, 0);
}

/* The request has ended with @result, and nobody runs the loop any more. */
static void
r_test_http_resolving_end (RTestHttpResolving * r, RHttpClientResult result)
{
  ruint i;

  r_assert_cmpuint (r->o.delivered, ==, 1);
  r_assert_cmpuint (r->o.notified, ==, 1);
  r_assert_cmpint (r->o.result, ==, result);
  r_assert_cmpuint (r_ref_refcount (r->client), ==, 1);
  r_http_client_unref (r->client);
  r_ev_loop_unref (r->loop);

  /* The resolver lets go of the request last. */
  r_atomic_uint_store (&r->go, 1);
  for (i = 0; i < 2000 && r_ref_refcount (r->req) > 1; i++)
    r_thread_usleep (1000);
  r_assert_cmpuint (r_ref_refcount (r->req), ==, 1);
  r_assert_cmpuint (r->o.delivered, ==, 1);
  r_http_request_unref (r->req);
  r_task_queue_unref (r->tq);
}

/* The resolver keeps neither the client nor, once it is done, the loop. */
THREADS_RTEST (rhttpclient, request_timeout_loop_gone, RTEST_FAST | RTEST_SYSTEM)
{
  RTestHttpResolving r;
  RClock * clock;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_test_http_resolving_begin (&r, clock);
  r_assert (r_test_clock_update_time (clock, r_clock_get_time (clock) + 10 * R_SECOND));
  r_ev_loop_run (r.loop, R_EV_LOOP_RUN_NOWAIT);
  r_test_http_resolving_end (&r, R_HTTP_CLIENT_TIMEOUT);
  r_assert_cmpuint (r_ref_refcount (clock), ==, 1);
  r_clock_unref (clock);
}
RTEST_END;

static void
r_test_http_cancel_all (rpointer data, REvLoop * loop)
{
  (void) loop;
  r_assert (r_http_client_cancel (data, NULL));
}

/* Within the loop or outside of it */
static const rboolean r_test_http_cancel_in_loop[] = { TRUE, FALSE };

/* A request ends at once when it is cancelled, however far it has come, and takes the
 * connection with it. */
RTEST_LOOP (rhttpclient, cancel, RTEST_FAST | RTEST_SYSTEM, 0,
    R_N_ELEMENTS (r_test_http_unfinished) * R_N_ELEMENTS (r_test_http_cancel_in_loop))
{
  const rsize idx = __i / R_N_ELEMENTS (r_test_http_cancel_in_loop);
  const rchar * answer = r_test_http_unfinished[idx].answer;
  REvLoop * loop;
  RClock * clock;
  RTestRawServer * raw;
  RHttpClient * client;
  RSocketAddress * addr;
  RTestHttpOutcome o;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  raw = r_test_raw_server_new (loop, answer, r_strlen (answer), &addr);
  raw->stay = TRUE;
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_insecure (client, TRUE);
  r_assert (!r_http_client_cancel (NULL, NULL));
  r_assert (!r_http_client_cancel (client, NULL));

  r_test_http_client_start (loop, clock, client, r_test_http_unfinished[idx].uri, addr, &o);
  r_assert_cmpuint (o.delivered, ==, 0);
  if (r_test_http_cancel_in_loop[__i % R_N_ELEMENTS (r_test_http_cancel_in_loop)]) {
    r_assert (r_ev_loop_add_callback (loop, FALSE, r_test_http_cancel_all, client, NULL));
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
  } else {
    r_assert (r_http_client_cancel (client, NULL));
  }
  r_assert_cmpuint (o.delivered, ==, 1);
  r_assert_cmpuint (o.notified, ==, 1);
  r_assert_cmpint (o.result, ==, R_HTTP_CLIENT_CANCELED);
  r_assert (!r_http_client_cancel (client, NULL));
  r_assert_cmpuint (r_ref_refcount (client), ==, 1);
  while (!raw->left)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);

  r_socket_address_unref (addr);
  r_http_client_unref (client);
  r_test_raw_server_free (raw);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (o.delivered, ==, 1);
  r_ev_loop_unref (loop);
  r_clock_unref (clock);
}
RTEST_END;

typedef struct {
  RHttpRequest * req;
  RSocketAddress * addr;
  RTestHttpOutcome o, again;
} RTestHttpAgain;

static void
r_test_http_again_cb (rpointer data, RHttpResponse * res,
    RHttpClientResult result, RHttpClient * client)
{
  RTestHttpAgain * a = data;

  r_test_http_outcome_cb (&a->o, res, result, client);
  r_assert (!r_http_client_cancel (client, a->req));    /* it has ended already */
  r_assert (r_http_client_request_to_addr (client, a->req, a->addr,
        r_test_http_outcome_cb, &a->again, r_test_http_outcome_notify));
}

/* Only what was asked for is cancelled, and not the request that is made in its place. */
RTEST (rhttpclient, cancel_one, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RHttpClient * client;
  RHttpRequest * other;
  RSocket * listener;
  RTestHttpAgain a;
  RTestHttpOutcome o = { R_HTTP_CLIENT_OK, 0, 0 };

  r_memclear (&a, sizeof (a));
  listener = r_test_http_listen_blocking (&a.addr);
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_assert_cmpptr ((other = r_http_request_new (R_HTTP_METHOD_GET, "http://127.0.0.1/", NULL, NULL)), !=, NULL);
  r_assert_cmpptr ((a.req = r_http_request_new (R_HTTP_METHOD_GET, "http://127.0.0.1/", NULL, NULL)), !=, NULL);
  r_assert (r_http_client_request_to_addr (client, other, a.addr,
        r_test_http_outcome_cb, &o, r_test_http_outcome_notify));
  r_assert (r_http_client_request_to_addr (client, a.req, a.addr, r_test_http_again_cb, &a, NULL));

  r_assert (r_http_client_cancel (client, a.req));
  r_assert_cmpuint (a.o.delivered, ==, 1);
  r_assert_cmpint (a.o.result, ==, R_HTTP_CLIENT_CANCELED);
  r_assert_cmpuint (a.again.delivered, ==, 0);
  r_assert_cmpuint (o.delivered, ==, 0);

  r_assert (r_http_client_cancel (client, NULL));
  r_assert_cmpuint (a.again.delivered, ==, 1);
  r_assert_cmpint (a.again.result, ==, R_HTTP_CLIENT_CANCELED);
  r_assert_cmpuint (o.delivered, ==, 1);
  r_assert_cmpint (o.result, ==, R_HTTP_CLIENT_CANCELED);

  r_http_request_unref (a.req);
  r_http_request_unref (other);
  r_socket_address_unref (a.addr);
  r_http_client_unref (client);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (r_ref_refcount (loop), ==, 1);
  r_ev_loop_unref (loop);
  r_socket_unref (listener);
}
RTEST_END;

THREADS_RTEST (rhttpclient, cancel_resolving, RTEST_FAST | RTEST_SYSTEM)
{
  RTestHttpResolving r;

  r_test_http_resolving_begin (&r, NULL);
  r_assert (r_http_client_cancel (r.client, r.req));
  r_test_http_resolving_end (&r, R_HTTP_CLIENT_CANCELED);
}
RTEST_END;

/* A request ends with its loop, whatever it waits for, and lets go of it. */
RTEST_LOOP (rhttpclient, loop_stopped_during_request, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_http_unfinished))
{
  const rchar * answer = r_test_http_unfinished[__i].answer;
  REvLoop * loop;
  RClock * clock;
  RTestRawServer * raw;
  RHttpClient * client;
  RHttpRequest * req;
  RSocketAddress * addr;
  RTestHttpOutcome o;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  raw = r_test_raw_server_new (loop, answer, r_strlen (answer), &addr);
  raw->stay = TRUE;
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_insecure (client, TRUE);
  r_test_http_client_start (loop, clock, client, r_test_http_unfinished[__i].uri, addr, &o);
  r_assert_cmpuint (o.delivered, ==, 0);

  r_ev_loop_stop (loop);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_assert_cmpuint (o.delivered, ==, 1);
  r_assert_cmpuint (o.notified, ==, 1);
  r_assert_cmpint (o.result, ==, R_HTTP_CLIENT_CANCELED);
  r_assert_cmpuint (r_ref_refcount (client), ==, 1);

  /* None can be started now, also without a timeout for it. */
  r_http_client_set_request_timeout (client, 0);
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET, "http://127.0.0.1/", NULL, NULL)), !=, NULL);
  r_assert (!r_http_client_request_to_addr (client, req, addr,
        r_test_http_outcome_cb, &o, r_test_http_outcome_notify));
  r_assert (!r_http_client_request (client, req, r_test_http_outcome_cb, &o, r_test_http_outcome_notify));
  r_http_request_unref (req);
  r_assert_cmpuint (o.delivered, ==, 1);
  r_assert_cmpuint (o.notified, ==, 1);

  r_socket_address_unref (addr);
  r_http_client_unref (client);
  r_test_raw_server_free (raw);
  r_assert_cmpuint (r_ref_refcount (loop), ==, 1);
  r_ev_loop_unref (loop);
  r_clock_unref (clock);
}
RTEST_END;

THREADS_RTEST (rhttpclient, loop_stopped_while_resolving, RTEST_FAST | RTEST_SYSTEM)
{
  RTestHttpResolving r;

  r_test_http_resolving_begin (&r, NULL);
  r_ev_loop_stop (r.loop);
  r_ev_loop_run (r.loop, R_EV_LOOP_RUN_LOOP);
  r_test_http_resolving_end (&r, R_HTTP_CLIENT_CANCELED);
}
RTEST_END;

static void
r_test_http_stop (rpointer data, REvLoop * loop)
{
  (void) data;
  r_ev_loop_stop (loop);
}

static const rchar * const r_test_http_connecting[] = { "http://127.0.0.1/", "https://127.0.0.1/" };

/* The loop finishes the round in which it is stopped, and that may have the connection. */
RTEST_LOOP (rhttpclient, loop_stopped_while_connecting, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_http_connecting))
{
  REvLoop * loop;
  RHttpClient * client;
  RHttpRequest * req;
  RSocketAddress * addr;
  RSocket * listener;
  RTestHttpOutcome o = { R_HTTP_CLIENT_OK, 0, 0 };

  listener = r_test_http_listen_blocking (&addr);
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_insecure (client, TRUE);
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET, r_test_http_connecting[__i], NULL, NULL)), !=, NULL);
  r_assert (r_http_client_request_to_addr (client, req, addr,
        r_test_http_outcome_cb, &o, r_test_http_outcome_notify));
  r_http_request_unref (req);

  r_assert (r_ev_loop_add_callback (loop, TRUE, r_test_http_stop, NULL, NULL));
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_assert_cmpuint (o.delivered, ==, 1);
  r_assert_cmpuint (o.notified, ==, 1);
  r_assert_cmpint (o.result, ==, R_HTTP_CLIENT_CANCELED);

  r_http_client_unref (client);
  r_assert_cmpuint (r_ref_refcount (loop), ==, 1);
  r_ev_loop_unref (loop);
  r_socket_address_unref (addr);
  r_socket_unref (listener);
}
RTEST_END;

static rboolean
r_test_http_stop_prepare (rpointer data, REvLoop * loop)
{
  (void) data;
  r_ev_loop_stop (loop);
  return FALSE;
}

static void
r_test_http_resolver_idle (rpointer data, RTaskQueue * queue, RTask * task)
{
  (void) data;
  (void) queue;
  (void) task;
}

/* ... or the address. */
THREADS_RTEST (rhttpclient, loop_stopped_as_resolved, RTEST_FAST | RTEST_SYSTEM)
{
  RTestHttpResolving r;
  RTask * task;

  r_test_http_resolving_begin (&r, NULL);
  r_atomic_uint_store (&r.go, 1);
  r_assert_cmpptr ((task = r_task_queue_add (r.tq, r_test_http_resolver_idle, NULL, NULL)), !=, NULL);
  r_assert (r_task_wait (task));
  r_task_unref (task);

  r_assert (r_ev_loop_add_prepare (r.loop, r_test_http_stop_prepare, NULL, NULL));
  r_ev_loop_run (r.loop, R_EV_LOOP_RUN_LOOP);
  r_test_http_resolving_end (&r, R_HTTP_CLIENT_CANCELED);
}
RTEST_END;

typedef struct {
  RHttpClient * client;
  RHttpRequest * req;
  RSocketAddress * addr;
  RTestHttpOutcome o, late;
} RTestHttpSendStop;

static void
r_test_http_send_and_stop (rpointer data, REvLoop * loop)
{
  RTestHttpSendStop * s = data;

  r_assert (r_http_client_request_to_addr (s->client, s->req, s->addr,
        r_test_http_outcome_cb, &s->o, r_test_http_outcome_notify));
  r_ev_loop_stop (loop);
  r_assert (!r_http_client_request_to_addr (s->client, s->req, s->addr,
        r_test_http_outcome_cb, &s->late, r_test_http_outcome_notify));
}

/* One that isn't sent again, and one that is */
static const RHttpMethod r_test_http_send_method[] = { R_HTTP_METHOD_POST, R_HTTP_METHOD_PUT };

/* What the socket doesn't take at once isn't sent any more, also on a connection that was
 * there already. */
RTEST_LOOP (rhttpclient, loop_stopped_while_sending, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_http_send_method))
{
  static const rchar answer[] = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx";
  const rsize size = 16 * 1024 * 1024;
  RTestHttpSendStop s;
  REvLoop * loop;
  RClock * clock;
  RTestRawServer * raw;
  RTestHttpOutcome first;
  RBuffer * body;
  rpointer mem;

  r_memclear (&s, sizeof (s));
  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  raw = r_test_raw_server_new (loop, answer, sizeof (answer) - 1, &s.addr);
  raw->stay = TRUE;
  r_assert_cmpptr ((s.client = r_http_client_new (loop)), !=, NULL);
  r_test_http_client_start (loop, clock, s.client, "http://127.0.0.1/", s.addr, &first);
  while (first.notified == 0)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpint (first.result, ==, R_HTTP_CLIENT_OK);

  r_assert_cmpptr ((mem = r_malloc0 (size)), !=, NULL);
  r_assert_cmpptr ((body = r_buffer_new_take (mem, size)), !=, NULL);
  r_assert_cmpptr ((s.req = r_http_request_new (r_test_http_send_method[__i], "http://127.0.0.1/", NULL, NULL)), !=, NULL);
  r_assert_cmpint (r_http_request_set_body_buffer (s.req, body), ==, R_HTTP_OK);
  r_buffer_unref (body);
  r_assert (r_ev_loop_add_callback (loop, FALSE, r_test_http_send_and_stop, &s, NULL));
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_assert_cmpuint (s.o.delivered, ==, 1);
  r_assert_cmpuint (s.o.notified, ==, 1);
  r_assert_cmpint (s.o.result, ==, R_HTTP_CLIENT_CANCELED);
  r_assert_cmpuint (s.late.delivered, ==, 0);
  r_assert_cmpuint (s.late.notified, ==, 0);

  r_http_request_unref (s.req);
  r_socket_address_unref (s.addr);
  r_http_client_unref (s.client);
  r_test_raw_server_free (raw);
  r_assert_cmpuint (r_ref_refcount (loop), ==, 1);
  r_ev_loop_unref (loop);
  r_clock_unref (clock);
}
RTEST_END;

typedef struct {
  REvLoop * loop;
  RHttpClient * client, * second;
  RHttpRequest * req;
  RSocketAddress * addr;
  RTestHttpOutcome o;
} RTestHttpLast;

/* Everything goes while the loop ends: the clients that are still to be told, too. */
static void
r_test_http_last_cb (rpointer data, RHttpResponse * res,
    RHttpClientResult result, RHttpClient * client)
{
  RTestHttpLast * l = data;

  r_test_http_outcome_cb (&l->o, res, result, client);
  r_assert (!r_http_client_request_to_addr (client, l->req, l->addr, r_test_http_last_cb, l, NULL));
  r_assert_cmpptr (client, ==, l->client);
  r_http_client_unref (l->client);
  r_http_client_unref (l->second);
}

RTEST (rhttpclient, freed_as_loop_ends, RTEST_FAST | RTEST_SYSTEM)
{
  RTestHttpLast l;
  RSocket * listener;

  r_memclear (&l, sizeof (l));
  listener = r_test_http_listen_blocking (&l.addr);
  r_assert_cmpptr ((l.loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((l.client = r_http_client_new (l.loop)), !=, NULL);
  r_assert_cmpptr ((l.second = r_http_client_new (l.loop)), !=, NULL);
  r_assert_cmpptr ((l.req = r_http_request_new (R_HTTP_METHOD_GET, "http://127.0.0.1/", NULL, NULL)), !=, NULL);
  r_assert (r_http_client_request_to_addr (l.client, l.req, l.addr, r_test_http_last_cb, &l, NULL));

  r_ev_loop_stop (l.loop);
  r_ev_loop_run (l.loop, R_EV_LOOP_RUN_LOOP);
  r_assert_cmpuint (l.o.delivered, ==, 1);
  r_assert_cmpint (l.o.result, ==, R_HTTP_CLIENT_CANCELED);
  r_assert_cmpuint (r_ref_refcount (l.loop), ==, 1);

  r_ev_loop_unref (l.loop);
  r_http_request_unref (l.req);
  r_socket_address_unref (l.addr);
  r_socket_unref (listener);
}
RTEST_END;

/* Whether the request can't be started or fails at once, nothing keeps it. */
RTEST (rhttpclient, request_out_of_memory, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RHttpClient * client;
  RHttpRequest * req;
  ruint n = 0, failed, resolve_failed = 0;

  r_test_oom_install ();
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET, "http://127.0.0.1:1/", NULL, NULL)), !=, NULL);

  do {
    RTestHttpOutcome o = { R_HTTP_CLIENT_OK, 0, 0 };
    rboolean started;

    r_test_oom_arm (n++);
    started = r_http_client_request (client, req, r_test_http_outcome_cb, &o, r_test_http_outcome_notify);
    failed = r_test_oom_disarm ();

    if (started && o.delivered == 1 && o.result == R_HTTP_CLIENT_RESOLVE_FAILED)
      resolve_failed++;
    else if (started)
      r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
    r_assert_cmpuint (o.delivered, ==, started ? 1 : 0);
    r_assert_cmpuint (o.notified, ==, started ? 1 : 0);
    r_assert_cmpuint (r_ref_refcount (req), ==, 1);
    r_assert_cmpuint (r_ref_refcount (client), ==, 1);
  } while (failed > 0);
  r_assert_cmpuint (resolve_failed, >, 0);

  r_http_request_unref (req);
  r_http_client_unref (client);
  r_ev_loop_unref (loop);
  r_test_oom_uninstall ();
}
RTEST_END;

/* https never goes out in the clear, whatever there is no memory for. An answer in the
 * clear would be taken then. */
RTEST (rhttpclient, https_out_of_memory, RTEST_FAST | RTEST_SYSTEM)
{
  static const rchar answer[] = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx";
  REvLoop * loop;
  RHttpRequest * req;
  ruint n = 0, failed;

  r_test_oom_install ();
  r_test_oom_max = 1;
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET, "https://127.0.0.1/", NULL, NULL)), !=, NULL);

  do {
    RTestHttpOutcome o = { R_HTTP_CLIENT_TLS_FAILED, 0, 0 };
    RTestRawServer * raw;
    RHttpClient * client;
    RSocketAddress * addr;
    rboolean started;

    raw = r_test_raw_server_new (loop, answer, sizeof (answer) - 1, &addr);
    raw->stay = TRUE;
    r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
    r_http_client_set_insecure (client, TRUE);

    r_test_oom_arm (n++);
    started = r_http_client_request_to_addr (client, req, addr,
        r_test_http_outcome_cb, &o, r_test_http_outcome_notify);
    failed = r_test_oom_disarm ();
    while (started && o.notified == 0)
      r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
    r_assert_cmpint (o.result, !=, R_HTTP_CLIENT_OK);
    r_assert_cmpuint (o.delivered, ==, started ? 1 : 0);

    r_socket_address_unref (addr);
    r_http_client_unref (client);
    r_test_raw_server_free (raw);
    r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
    r_assert_cmpuint (r_ref_refcount (loop), ==, 1);
  } while (failed > 0);

  r_http_request_unref (req);
  r_ev_loop_unref (loop);
  r_test_oom_uninstall ();
}
RTEST_END;

RTEST (rhttpclient, new_out_of_memory, RTEST_FAST)
{
  REvLoop * loop;
  RHttpClient * client;
  ruint n = 0, failed;

  r_test_oom_install ();
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  do {
    r_test_oom_arm (n++);
    client = r_http_client_new (loop);
    failed = r_test_oom_disarm ();
    r_assert_cmpint (client == NULL, ==, failed > 0);
    if (client != NULL)
      r_http_client_unref (client);
    r_assert_cmpuint (r_ref_refcount (loop), ==, 1);
  } while (failed > 0);
  r_ev_loop_unref (loop);
  r_test_oom_uninstall ();
}
RTEST_END;

/* A request that takes longer than it may ends, whatever there was no memory for when it
 * started. */
RTEST_LOOP (rhttpclient, request_timer_out_of_memory, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_http_oom_max))
{
  REvLoop * loop;
  RClock * clock;
  RHttpRequest * req;
  ruint n = 0, failed;

  r_test_oom_install ();
  r_test_oom_max = r_test_http_oom_max[__i];
  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET, "http://127.0.0.1/", NULL, NULL)), !=, NULL);

  do {
    RTestHttpOutcome o = { R_HTTP_CLIENT_TIMEOUT, 0, 0 };
    RHttpClient * client;
    RSocketAddress * addr;
    RSocket * listener;
    rboolean started;

    listener = r_test_http_listen_blocking (&addr);
    r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
    r_http_client_set_request_timeout (client, 10 * R_SECOND);

    r_test_oom_arm (n++);
    started = r_http_client_request_to_addr (client, req, addr,
        r_test_http_outcome_cb, &o, r_test_http_outcome_notify);
    failed = r_test_oom_disarm ();
    r_assert (r_test_clock_update_time (clock, r_clock_get_time (clock) + 10 * R_SECOND));
    if (started)
      r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
    r_assert_cmpuint (o.delivered, ==, started ? 1 : 0);
    r_assert_cmpuint (o.notified, ==, started ? 1 : 0);
    r_assert_cmpint (o.result, !=, R_HTTP_CLIENT_OK);
    r_assert_cmpuint (r_ref_refcount (client), ==, 1);

    r_socket_address_unref (addr);
    r_http_client_unref (client);
    r_socket_unref (listener);
    r_assert_cmpuint (r_ref_refcount (loop), ==, 1);
  } while (failed > 0);

  r_http_request_unref (req);
  r_ev_loop_unref (loop);
  r_clock_unref (clock);
  r_test_oom_uninstall ();
}
RTEST_END;

/* A connection that has done its request is closed once it was idle for long enough, or
 * at once if there is no memory for waiting. */
RTEST_LOOP (rhttpclient, idle_out_of_memory, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_http_oom_max))
{
  static const rchar answer[] = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx";
  REvLoop * loop;
  RClock * clock;
  RHttpRequest * req;
  ruint n = 0, failed, delivered = 0;

  r_test_oom_install ();
  r_test_oom_max = r_test_http_oom_max[__i];
  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET, "http://127.0.0.1/", NULL, NULL)), !=, NULL);

  do {
    RTestHttpOutcome o = { R_HTTP_CLIENT_OK, 0, 0 };
    RHttpClient * client;
    RSocketAddress * addr;
    RSocket * listener, * peer;
    RSocketStatus res;
    ruint8 in[256];
    rsize len;
    ruint i;

    listener = r_test_http_listen_blocking (&addr);
    r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
    r_http_client_set_request_timeout (client, 10 * R_SECOND);
    r_http_client_set_idle_timeout (client, 5 * R_SECOND);
    r_assert (r_http_client_request_to_addr (client, req, addr,
          r_test_http_outcome_cb, &o, r_test_http_outcome_notify));
    r_assert_cmpptr ((peer = r_socket_accept (listener, NULL)), !=, NULL);
    r_assert (r_socket_set_blocking (peer, FALSE));
    do {
      r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
      res = r_socket_receive (peer, in, sizeof (in), &len);
    } while (res == R_SOCKET_WOULD_BLOCK);
    r_assert_cmpint (res, ==, R_SOCKET_OK);
    r_assert_cmpint (r_socket_send (peer, (const ruint8 *) answer, sizeof (answer) - 1, &len), ==, R_SOCKET_OK);

    r_test_oom_arm (n);
    for (i = 0; i < 50 && o.delivered == 0; i++) {
      if (i > 0)
        r_thread_usleep (1000);
      r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
    }
    failed = r_test_oom_disarm ();
    n += 1 + n / 16;
    if (o.delivered > 0)
      delivered++;

    r_assert (r_test_clock_update_time (clock, r_clock_get_time (clock) + 10 * R_SECOND));
    r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
    r_assert_cmpuint (o.delivered, ==, 1);
    r_assert_cmpuint (o.notified, ==, 1);
    for (i = 0; i < 1000 && (res = r_socket_receive (peer, in, sizeof (in), &len)) == R_SOCKET_WOULD_BLOCK; i++)
      r_thread_usleep (1000);
    r_assert_cmpint (res, !=, R_SOCKET_WOULD_BLOCK);
    r_assert_cmpuint (r_ref_refcount (client), ==, 1);

    r_socket_unref (peer);
    r_socket_unref (listener);
    r_socket_address_unref (addr);
    r_http_client_unref (client);
    r_assert_cmpuint (r_ref_refcount (loop), ==, 1);
  } while (failed > 0);
  r_assert_cmpuint (delivered, >, 0);

  r_http_request_unref (req);
  r_ev_loop_unref (loop);
  r_clock_unref (clock);
  r_test_oom_uninstall ();
}
RTEST_END;

/* The connection is there, as the system accepts it, but nobody answers. The client has
 * closed it when it returns. */
RTEST (rhttpclientsync, request_timeout, RTEST_FAST | RTEST_SYSTEM)
{
  RHttpClientSync * sync;
  RHttpRequest * req;
  RHttpClientResult result = R_HTTP_CLIENT_OK;
  RSocketAddress * addr;
  RSocket * s, * conn;
  ruint8 buf[512];
  rsize n;
  ruint i;

  s = r_test_http_listen_blocking (&addr);
  r_assert_cmpptr ((sync = r_http_client_sync_new ()), !=, NULL);
  r_assert_cmpint (r_http_client_sync_get_request_timeout (sync), ==, 300 * R_SECOND);
  r_http_client_sync_set_request_timeout (sync, 20 * R_MSECOND);
  r_assert_cmpint (r_http_client_sync_get_request_timeout (sync), ==, 20 * R_MSECOND);
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET, "http://127.0.0.1/", NULL, NULL)), !=, NULL);
  for (i = 0; i < 2; i++) {
    r_assert_cmpptr (r_http_client_sync_request_to_addr (sync, req, addr, &result), ==, NULL);
    r_assert_cmpint (result, ==, R_HTTP_CLIENT_TIMEOUT);
    r_assert_cmpptr ((conn = r_socket_accept (s, NULL)), !=, NULL);
    r_assert (r_socket_set_blocking (conn, TRUE));
    do {
      n = 0;
    } while (r_socket_receive (conn, buf, sizeof (buf), &n) == R_SOCKET_OK && n > 0);
    r_socket_close (conn);
    r_socket_unref (conn);
  }

  r_http_request_unref (req);
  r_http_client_sync_unref (sync);
  r_socket_close (s);
  r_socket_unref (s);
  r_socket_address_unref (addr);
}
RTEST_END;

/* The resolver has the request until it is done, and the client waits for that. */
THREADS_RTEST (rhttpclientsync, request_timeout_resolving, RTEST_FAST | RTEST_SYSTEM)
{
  RHttpClientSync * sync;
  RHttpRequest * req;
  RHttpClientResult result = R_HTTP_CLIENT_OK;

  r_assert_cmpptr ((sync = r_http_client_sync_new ()), !=, NULL);
  r_http_client_sync_set_request_timeout (sync, 1);
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET, "http://localhost:1/", NULL, NULL)), !=, NULL);
  r_assert_cmpptr (r_http_client_sync_request (sync, req, &result), ==, NULL);
  r_assert_cmpint (result, ==, R_HTTP_CLIENT_TIMEOUT);
  r_http_client_sync_unref (sync);
  r_assert_cmpuint (r_ref_refcount (req), ==, 1);
  r_http_request_unref (req);
}
RTEST_END;

/* End-to-end HTTPS: the client terminates TLS (https URI scheme) against an
 * RHttpServer TLS listener, both on one loop. */
RTEST (rhttpclient, https_get, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RHttpClient * client;
  RHttpRequest * req;
  RHttpResponse * res;
  RSocketAddress * addr;
  RHttpClientResult result;
  rchar * body;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((srv = r_test_http_client_server_tls (loop, "/",
          R_HTTP_STATUS_OK, &addr)), !=, NULL);
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_insecure (client, TRUE);   /* self-signed test cert */

  /* https scheme selects TLS; the explicit addr selects the loopback port. */
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET,
          "https://127.0.0.1/", NULL, NULL)), !=, NULL);

  res = r_test_http_send (loop, client, req, addr, &result);
  r_http_request_unref (req);

  r_assert_cmpint (result, ==, R_HTTP_CLIENT_OK);
  r_assert_cmpptr (res, !=, NULL);
  r_assert_cmpint (r_http_response_get_status (res), ==, R_HTTP_STATUS_OK);
  r_assert_cmpstr ((body = r_http_response_get_body (res, NULL)), ==,
      R_TEST_HTTP_CLIENT_BODY);
  r_free (body);
  r_http_response_unref (res);

  r_socket_address_unref (addr);
  r_test_http_client_teardown (loop, client, srv);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* A server that only does TLS 1.3 is reached: the vhost's one suite sees to it. */
RTEST (rhttpclient, https_tls13_only, RTEST_FAST | RTEST_SYSTEM)
{
  static const RTLSCipherSuite only[] = { R_TLS_CS_AES_128_GCM_SHA256 };
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RHttpClient * client;
  RHttpRequest * req;
  RHttpResponse * res;
  RSocketAddress * addr;
  RHttpClientResult result;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((srv = r_test_http_client_server_tls (loop, "/",
          R_HTTP_STATUS_OK, &addr)), !=, NULL);
  r_test_http_add_vhost (srv, "one.example.com");
  r_assert (r_http_server_set_vhost_cipher_suites (srv, "one.example.com", only, 1));

  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_insecure (client, TRUE);
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET,
          "https://one.example.com/", NULL, NULL)), !=, NULL);

  res = r_test_http_send (loop, client, req, addr, &result);
  r_http_request_unref (req);
  r_assert_cmpint (result, ==, R_HTTP_CLIENT_OK);
  r_assert_cmpptr (res, !=, NULL);
  r_assert_cmpint (r_http_response_get_status (res), ==, R_HTTP_STATUS_OK);
  r_http_response_unref (res);

  r_socket_address_unref (addr);
  r_test_http_client_teardown (loop, client, srv);
  r_ev_loop_unref (loop);
}
RTEST_END;

static RHttpResponse *
r_test_http_echo_handler (rpointer data, RHttpRequest * req,
    RSocketAddress * addr, RHttpServer * server)
{
  RHttpResponse * res;
  RBuffer * body;

  (void) data;
  (void) addr;
  (void) server;

  r_assert_cmpptr ((body = r_http_request_get_body_buffer (req)), !=, NULL);
  r_assert_cmpptr ((res = r_http_response_new (req, R_HTTP_STATUS_OK, NULL, NULL, NULL)), !=, NULL);
  r_http_response_set_body_buffer_full (res, body, "application/octet-stream", -1, TRUE);
  r_buffer_unref (body);
  return res;
}

#define R_TEST_HTTP_OOM_BODY    "0123456789"

/* Echoes the body, which has to be all there. */
static RHttpResponse *
r_test_http_oom_handler (rpointer data, RHttpRequest * req,
    RSocketAddress * addr, RHttpServer * server)
{
  RHttpResponse * res;
  RBuffer * body;

  (void) data;
  (void) addr;
  (void) server;

  r_assert_cmpptr ((body = r_http_request_get_body_buffer (req)), !=, NULL);
  r_assert_cmpbufsstr (body, 0, -1, ==, R_TEST_HTTP_OOM_BODY);
  if ((res = r_http_response_new (req, R_HTTP_STATUS_OK, NULL, NULL, NULL)) != NULL &&
      r_http_response_set_body_buffer_full (res, body, "text/plain", -1, TRUE) != R_HTTP_OK) {
    r_http_response_unref (res);
    res = NULL;
  }
  r_buffer_unref (body);
  return res;
}

typedef struct {
  RHttpClientResult result;
  RHttpStatus status;
  ruint delivered;
} RTestHttpOomOutcome;

static void
r_test_http_oom_cb (rpointer data, RHttpResponse * res, RHttpClientResult result, RHttpClient * client)
{
  RTestHttpOomOutcome * o = data;
  RBuffer * body;
  (void) client;

  o->result = result;
  o->delivered++;
  if (result != R_HTTP_CLIENT_OK)
    return;
  if ((o->status = r_http_response_get_status (res)) == R_HTTP_STATUS_OK) {
    r_assert_cmpptr ((body = r_http_response_get_body_buffer (res)), !=, NULL);
    r_assert_cmpbufsstr (body, 0, -1, ==, R_TEST_HTTP_OOM_BODY);
    r_buffer_unref (body);
  }
}

static void
r_test_http_oom_send (RHttpClient * client, const rchar * uri, RSocketAddress * addr, RTestHttpOomOutcome * o)
{
  RHttpRequest * req;
  RBuffer * body;

  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_POST, uri, NULL, NULL)), !=, NULL);
  r_assert (r_http_request_add_header (req, "Content-Length", -1, "10", -1));
  r_assert_cmpptr ((body = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (R_TEST_HTTP_OOM_BODY))), !=, NULL);
  r_assert_cmpint (r_http_request_set_body_buffer (req, body), ==, R_HTTP_OK);
  r_buffer_unref (body);
  r_assert (r_http_client_request_to_addr (client, req, addr, r_test_http_oom_cb, o, NULL));
  r_http_request_unref (req);
}

static const struct {
  const rchar * uri;
  rboolean tls, open; /* open: on a connection that is there already */
  ruint step;         /* a handshake has too many to try each */
} r_test_http_oom_exchanges[] = {
  { "http://127.0.0.1/", FALSE, FALSE, 64 },
  { "https://127.0.0.1/", TRUE, FALSE, 8 },
  { "https://127.0.0.1/", TRUE, TRUE, 64 },
};

/* Whatever there is no memory for, on either side, a request ends, and what is taken for
 * a response is one. The server doesn't say that the request is wrong. */
RTEST_LOOP (rhttpclient, exchange_out_of_memory, RTEST_FAST | RTEST_SYSTEM, 0,
    R_N_ELEMENTS (r_test_http_oom_max) * R_N_ELEMENTS (r_test_http_oom_exchanges))
{
  const rsize idx = __i / R_N_ELEMENTS (r_test_http_oom_max);
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RSocketAddress * addr;
  ruint n = 0, failed, i;

  r_test_oom_install ();
  r_test_oom_max = r_test_http_oom_max[__i % R_N_ELEMENTS (r_test_http_oom_max)];
  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_assert_cmpptr ((srv = (r_test_http_oom_exchanges[idx].tls ? r_test_http_client_server_tls :
            r_test_http_client_server) (loop, "/none", R_HTTP_STATUS_OK, &addr)), !=, NULL);
  r_assert (r_http_server_set_handler (srv, "/", -1, r_test_http_oom_handler, NULL, NULL));
  /* With one of these the server has to look at the host. */
  r_test_http_add_vhost (srv, "one.example.com");

  do {
    RTestHttpOomOutcome o = { R_HTTP_CLIENT_OK, R_HTTP_STATUS_OK, 0 };
    RHttpClient * client;

    r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
    r_http_client_set_request_timeout (client, 10 * R_SECOND);
    r_http_client_set_insecure (client, TRUE);
    if (r_test_http_oom_exchanges[idx].open) {
      r_test_http_oom_send (client, r_test_http_oom_exchanges[idx].uri, addr, &o);
      while (o.delivered == 0)
        r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
      r_assert_cmpint (o.result, ==, R_HTTP_CLIENT_OK);
      o.delivered = 0;
    }
    r_test_http_oom_send (client, r_test_http_oom_exchanges[idx].uri, addr, &o);

    r_test_oom_arm (n);
    /* Only what there was no memory for may never be answered. */
    for (i = 0; (i < 100 || r_test_oom_failed == 0) && o.delivered == 0; i++) {
      if (i >= 10)
        r_thread_usleep (1000);
      r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
    }
    failed = r_test_oom_disarm ();
    n += 1 + n / r_test_http_oom_exchanges[idx].step;
    while (o.delivered == 0) {
      r_assert (r_test_clock_update_time (clock, r_clock_get_time (clock) + 1 * R_SECOND));
      r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
    }
    r_assert_cmpuint (o.delivered, ==, 1);
    if (failed == 0)
      r_assert_cmpint (o.result, ==, R_HTTP_CLIENT_OK);
    if (failed == 0 || o.status != R_HTTP_STATUS_INTERNAL_SERVER_ERROR)
      r_assert_cmpint (o.status, ==, R_HTTP_STATUS_OK);
    r_assert_cmpuint (r_ref_refcount (client), ==, 1);
    r_http_client_unref (client);
    /* The server may be waiting to accept again. */
    r_assert (r_test_clock_update_time (clock, r_clock_get_time (clock) + 1 * R_SECOND));
    for (i = 0; i < 4; i++)
      r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
  } while (failed > 0);

  r_socket_address_unref (addr);
  r_http_server_stop (srv, NULL, NULL, NULL);
  while (r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT) > 0)
    r_assert (r_test_clock_update_time (clock, r_clock_get_time (clock) + 1 * R_SECOND));
  r_http_server_unref (srv);
  r_assert_cmpuint (r_ref_refcount (loop), ==, 1);
  r_ev_loop_unref (loop);
  r_clock_unref (clock);
  r_test_oom_uninstall ();
}
RTEST_END;

#ifdef R_OS_LINUX
/* The request doesn't wait for the server to acknowledge what was sent before it. */
RTEST_LOOP (rhttpclient, sends_at_once, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_http_oom_exchanges))
{
  RTestHttpSyncState st = { NULL, R_HTTP_CLIENT_CONNECT_FAILED, FALSE };
  REvLoop * loop;
  RHttpServer * srv;
  RHttpClient * client;
  RHttpRequest * req;
  RSocketAddress * addr;
  int fd, found = 0;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((srv = (__i == 0 ? r_test_http_client_server : r_test_http_client_server_tls) (loop,
          "/", R_HTTP_STATUS_OK, &addr)), !=, NULL);
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_insecure (client, TRUE);
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET,
          r_test_http_oom_exchanges[__i].uri, NULL, NULL)), !=, NULL);
  r_assert (r_http_client_request_to_addr (client, req, addr, r_test_http_send_cb, &st, NULL));
  while (!st.done)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpint (st.result, ==, R_HTTP_CLIENT_OK);

  for (fd = 0; fd < 1024; fd++) {
    struct sockaddr_in peer;
    socklen_t peersize = sizeof (peer), size = sizeof (int);
    int nodelay = 0;

    if (getpeername (fd, (struct sockaddr *) &peer, &peersize) == 0 && peer.sin_family == AF_INET &&
        ntohs (peer.sin_port) == r_socket_address_ipv4_get_port (addr)) {
      r_assert_cmpint (getsockopt (fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, &size), ==, 0);
      r_assert_cmpint (nodelay, !=, 0);
      found++;
    }
  }
  r_assert_cmpint (found, ==, 1);

  r_http_response_unref (st.res);
  r_http_request_unref (req);
  r_http_client_unref (client);
  r_http_server_stop (srv, NULL, NULL, NULL);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_http_server_unref (srv);
  r_socket_address_unref (addr);
  r_ev_loop_unref (loop);
}
RTEST_END;
#endif

static const struct {
  rsize size;
  const rchar * connection;
} r_test_https_large[] = {
  { R_TEST_HTTP_CLIENT_BIG, "keep-alive" },
  { 16 * R_TEST_HTTP_CLIENT_BIG, "close" },   /* more than the socket takes at once */
};

/* Bodies that take many TLS records, which TCP delivers in pieces of its own. */
RTEST_LOOP (rhttpclient, https_large_body, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_https_large))
{
  const rsize size = r_test_https_large[__i].size;
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RHttpClient * client;
  RHttpRequest * req;
  RHttpResponse * res;
  RSocketAddress * addr;
  RHttpClientResult result;
  RBuffer * body;
  rchar length[16];
  ruint8 * mem;
  rsize i;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((srv = r_test_http_client_server_tls (loop, "/",
          R_HTTP_STATUS_OK, &addr)), !=, NULL);
  r_assert (r_http_server_set_handler (srv, "/echo", -1, r_test_http_echo_handler, NULL, NULL));
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_insecure (client, TRUE);   /* self-signed test cert */

  r_assert_cmpptr ((mem = r_malloc (size)), !=, NULL);
  for (i = 0; i < size; i++)
    mem[i] = (ruint8) (i * 7 + i / 256);
  r_assert_cmpptr ((body = r_buffer_new_dup (mem, size)), !=, NULL);
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_POST,
          "https://127.0.0.1/echo", NULL, NULL)), !=, NULL);
  r_assert (r_http_request_add_header (req, "Connection", -1, r_test_https_large[__i].connection, -1));
  r_snprintf (length, sizeof (length), "%u", (ruint) size);
  r_assert (r_http_request_add_header (req, "Content-Length", -1, length, -1));
  r_assert_cmpint (r_http_request_set_body_buffer (req, body), ==, R_HTTP_OK);
  r_buffer_unref (body);

  res = r_test_http_send (loop, client, req, addr, &result);
  r_http_request_unref (req);

  r_assert_cmpint (result, ==, R_HTTP_CLIENT_OK);
  r_assert_cmpptr (res, !=, NULL);
  r_assert_cmpint (r_http_response_get_status (res), ==, R_HTTP_STATUS_OK);
  r_assert_cmpptr ((body = r_http_response_get_body_buffer (res)), !=, NULL);
  r_assert_cmpuint (r_buffer_get_size (body), ==, size);
  r_assert_cmpint (r_buffer_memcmp (body, 0, mem, size), ==, 0);
  r_buffer_unref (body);
  r_free (mem);
  r_http_response_unref (res);

  r_socket_address_unref (addr);
  r_test_http_client_teardown (loop, client, srv);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* A plaintext (http) request to a TLS listener is not valid TLS: the server
 * drops it and the request fails rather than completing. */
RTEST (rhttpclient, http_to_tls_port_fails, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RHttpClient * client;
  RHttpRequest * req;
  RHttpResponse * res;
  RSocketAddress * addr;
  RHttpClientResult result;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((srv = r_test_http_client_server_tls (loop, "/",
          R_HTTP_STATUS_OK, &addr)), !=, NULL);
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);

  /* http scheme -> plaintext bytes sent to the TLS listener. */
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET,
          "http://127.0.0.1/", NULL, NULL)), !=, NULL);

  res = r_test_http_send (loop, client, req, addr, &result);
  r_http_request_unref (req);

  r_assert_cmpint (result, !=, R_HTTP_CLIENT_OK);
  r_assert_cmpptr (res, ==, NULL);

  r_socket_address_unref (addr);
  r_test_http_client_teardown (loop, client, srv);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* Records the peer port of each request the handler serves; two requests on a
 * reused connection arrive on the same client socket, hence the same port. */
typedef struct {
  ruint16 ports[4];
  ruint n;
} RTestHttpPeerPorts;

static RHttpResponse *
r_test_http_peer_port_handler (rpointer data, RHttpRequest * req,
    RSocketAddress * addr, RHttpServer * server)
{
  RTestHttpPeerPorts * pp = data;
  RHttpResponse * res;

  (void) server;

  if (pp->n < R_N_ELEMENTS (pp->ports))
    pp->ports[pp->n] = r_socket_address_ipv4_get_port (addr);
  pp->n++;

  if ((res = r_http_response_new (req, R_HTTP_STATUS_OK, NULL, NULL, NULL)) != NULL) {
    RBuffer * buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (R_TEST_HTTP_CLIENT_BODY));
    if (buf != NULL) {
      r_http_response_set_body_buffer_full (res, buf, "text/plain", -1, TRUE);
      r_buffer_unref (buf);
    }
  }

  return res;
}

/* Two HTTPS requests to one destination reuse a single pooled TLS connection:
 * the second skips the handshake and lands on the same socket. Proven by the
 * server seeing both requests arrive from the same peer port. */
RTEST (rhttpclient, https_keepalive_reuse, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RHttpClient * client;
  RHttpRequest * req;
  RHttpResponse * res;
  RSocketAddress * addr;
  RCryptoCert * cert;
  RCryptoKey * pk;
  RHttpClientResult result;
  RTestHttpPeerPorts pp = { { 0, }, 0 };
  ruint i;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((srv = r_http_server_new (loop)), !=, NULL);
  r_assert (r_http_server_set_handler (srv, "/", -1,
        r_test_http_peer_port_handler, &pp, NULL));
  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)),
      !=, NULL);
  r_assert (r_http_server_add_tls_listen_addr (srv, addr, cert, pk));
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_http_server_get_local_address (srv)), !=, NULL);

  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_insecure (client, TRUE);   /* self-signed test cert */
  r_assert (r_http_client_get_keepalive (client));   /* on by default */

  /* Two requests to the same destination; the second should reuse the pooled
   * TLS connection rather than open (and re-handshake) a new one. */
  for (i = 0; i < 2; i++) {
    r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET,
            "https://127.0.0.1/", NULL, NULL)), !=, NULL);
    res = r_test_http_send (loop, client, req, addr, &result);
    r_http_request_unref (req);
    r_assert_cmpint (result, ==, R_HTTP_CLIENT_OK);
    r_assert_cmpptr (res, !=, NULL);
    r_assert_cmpint (r_http_response_get_status (res), ==, R_HTTP_STATUS_OK);
    r_http_response_unref (res);
  }

  r_assert_cmpuint (pp.n, ==, 2);
  r_assert_cmpuint (pp.ports[0], !=, 0);
  r_assert_cmpuint (pp.ports[0], ==, pp.ports[1]);   /* same socket -> reused */

  r_socket_address_unref (addr);
  r_test_http_client_teardown (loop, client, srv);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* A TLS server presenting the CA-issued leaf (SAN DNS:localhost, IP:127.0.0.1)
 * from the test PKI, so a client with the root anchored can authenticate it. */
static RHttpServer *
r_test_https_pki_server (REvLoop * loop, RSocketAddress ** out)
{
  RHttpServer * srv;
  RCryptoCert * cert;
  RCryptoKey * pk;
  RSocketAddress * addr;

  if ((srv = r_http_server_new (loop)) == NULL)
    return NULL;
  r_assert (r_http_server_set_handler (srv, "/", -1,
        r_test_http_client_handler, RUINT_TO_POINTER (R_HTTP_STATUS_OK), NULL));
  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (rtest_leaf_root_pem, -1)),
      !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (rtest_leaf_root_key_pem, -1,
          NULL, 0)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)),
      !=, NULL);
  r_assert (r_http_server_add_tls_listen_addr (srv, addr, cert, pk));
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
  r_socket_address_unref (addr);

  *out = r_http_server_get_local_address (srv);
  r_assert_cmpptr (*out, !=, NULL);
  return srv;
}

/* Drive one https GET (URI @uri, connecting to @addr) and return the outcome. */
static RHttpClientResult
r_test_https_get (REvLoop * loop, RHttpClient * client, const rchar * uri,
    const RSocketAddress * addr)
{
  RHttpRequest * req;
  RHttpResponse * res;
  RHttpClientResult result;

  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET, uri, NULL,
          NULL)), !=, NULL);
  res = r_test_http_send (loop, client, req, addr, &result);
  r_http_request_unref (req);
  if (res != NULL)
    r_http_response_unref (res);
  return result;
}

/* With the issuing CA anchored, the server certificate authenticates and the
 * request succeeds. */
RTEST (rhttpclient, https_verified_trusted, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RHttpClient * client;
  RTrustStore * store;
  RSocketAddress * addr;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((srv = r_test_https_pki_server (loop, &addr)), !=, NULL);
  r_assert_cmpptr ((store = r_trust_store_new_certs ()), !=, NULL);
  r_assert_cmpint (r_trust_store_add_pem (store, rtest_root_pem, -1), ==, 1);

  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_trust_store (client, store);
  r_trust_store_unref (store);

  r_assert_cmpint (r_test_https_get (loop, client, "https://127.0.0.1/", addr),
      ==, R_HTTP_CLIENT_OK);

  r_socket_address_unref (addr);
  r_test_http_client_teardown (loop, client, srv);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* The same server, but the root is not anchored -> the chain is untrusted. */
RTEST (rhttpclient, https_verified_untrusted, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RHttpClient * client;
  RTrustStore * store;
  RSocketAddress * addr;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((srv = r_test_https_pki_server (loop, &addr)), !=, NULL);
  r_assert_cmpptr ((store = r_trust_store_new_certs ()), !=, NULL);   /* empty */

  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_trust_store (client, store);
  r_trust_store_unref (store);

  r_assert_cmpint (r_test_https_get (loop, client, "https://127.0.0.1/", addr),
      ==, R_HTTP_CLIENT_TLS_FAILED);

  r_socket_address_unref (addr);
  r_test_http_client_teardown (loop, client, srv);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* Trusted chain, but the requested host is not in the certificate's SAN. */
RTEST (rhttpclient, https_verified_host_mismatch, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RHttpClient * client;
  RTrustStore * store;
  RSocketAddress * addr;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((srv = r_test_https_pki_server (loop, &addr)), !=, NULL);
  r_assert_cmpptr ((store = r_trust_store_new_certs ()), !=, NULL);
  r_assert_cmpint (r_trust_store_add_pem (store, rtest_root_pem, -1), ==, 1);

  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_trust_store (client, store);
  r_trust_store_unref (store);

  /* Connect to 127.0.0.1 but ask for a host the leaf does not certify. */
  r_assert_cmpint (r_test_https_get (loop, client,
        "https://wronghost.invalid/", addr), ==, R_HTTP_CLIENT_TLS_FAILED);

  r_socket_address_unref (addr);
  r_test_http_client_teardown (loop, client, srv);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* No trust store and not insecure -> HTTPS fails closed. */
RTEST (rhttpclient, https_fail_closed_without_store, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RHttpClient * client;
  RSocketAddress * addr;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((srv = r_test_https_pki_server (loop, &addr)), !=, NULL);
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);

  r_assert_cmpint (r_test_https_get (loop, client, "https://127.0.0.1/", addr),
      ==, R_HTTP_CLIENT_TLS_FAILED);

  r_socket_address_unref (addr);
  r_test_http_client_teardown (loop, client, srv);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* A pinned-SPKI trust store authenticates the server by its public key. */
RTEST (rhttpclient, https_verified_pinned, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RHttpClient * client;
  RTrustStore * store;
  RCryptoCert * leaf;
  RSocketAddress * addr;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((srv = r_test_https_pki_server (loop, &addr)), !=, NULL);
  r_assert_cmpptr ((store = r_trust_store_new_pinned_spki ()), !=, NULL);
  r_assert_cmpptr ((leaf = r_pem_parse_cert_from_data (rtest_leaf_root_pem, -1)),
      !=, NULL);
  r_assert (r_trust_store_pin_cert_spki (store, leaf));
  r_crypto_cert_unref (leaf);

  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_trust_store (client, store);
  r_trust_store_unref (store);

  r_assert_cmpint (r_test_https_get (loop, client, "https://127.0.0.1/", addr),
      ==, R_HTTP_CLIENT_OK);

  r_socket_address_unref (addr);
  r_test_http_client_teardown (loop, client, srv);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* A connection whose certificate was checked for one host serves that host only,
 * also when another one is at the same address. */
RTEST (rhttpclient, https_keepalive_host, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RHttpClient * client;
  RTrustStore * store;
  RSocketAddress * addr;
  RTestHttpPeerPorts pp = { { 0, }, 0 };

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((srv = r_test_https_pki_server (loop, &addr)), !=, NULL);
  r_assert (r_http_server_set_handler (srv, "/port", -1,
        r_test_http_peer_port_handler, &pp, NULL));
  r_assert_cmpptr ((store = r_trust_store_new_certs ()), !=, NULL);
  r_assert_cmpint (r_trust_store_add_pem (store, rtest_root_pem, -1), ==, 1);

  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_trust_store (client, store);
  r_trust_store_unref (store);

  r_assert_cmpint (r_test_https_get (loop, client, "https://localhost/port", addr),
      ==, R_HTTP_CLIENT_OK);
  r_assert_cmpint (r_test_https_get (loop, client, "https://wronghost.invalid/port",
        addr), ==, R_HTTP_CLIENT_TLS_FAILED);
  r_assert_cmpint (r_test_https_get (loop, client, "https://LocalHost/port", addr),
      ==, R_HTTP_CLIENT_OK);
  r_assert_cmpuint (pp.n, ==, 2);
  r_assert_cmpuint (pp.ports[0], ==, pp.ports[1]);

  r_socket_address_unref (addr);
  r_test_http_client_teardown (loop, client, srv);
  r_ev_loop_unref (loop);
}
RTEST_END;

static const struct { const rchar * vhost, * uri; RHttpClientResult result; } r_test_https_names[] = {
  { "localhost", "https://localhost/", R_HTTP_CLIENT_OK },
  { "localhost", "https://localhost./", R_HTTP_CLIENT_OK },
  { "127.0.0.1", "https://127.0.0.1/", R_HTTP_CLIENT_TLS_FAILED },
  { "elsewhere.invalid", "https://localhost/", R_HTTP_CLIENT_TLS_FAILED },
};

/* The server is told the host's name, by which it picks the certificate, but not an
 * address: one of the vhosts is named so, and would be the only one to pass. */
RTEST_LOOP (rhttpclient, https_server_name, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_https_names))
{
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RHttpClient * client;
  RTrustStore * store;
  RSocketAddress * addr;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((srv = r_test_http_client_server_tls (loop, "/",
          R_HTTP_STATUS_OK, &addr)), !=, NULL);
  r_test_http_add_vhost (srv, r_test_https_names[__i].vhost);

  r_assert_cmpptr ((store = r_trust_store_new_certs ()), !=, NULL);
  r_assert_cmpint (r_trust_store_add_pem (store, rtest_root_pem, -1), ==, 1);
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_trust_store (client, store);
  r_trust_store_unref (store);

  r_assert_cmpint (r_test_https_get (loop, client, r_test_https_names[__i].uri, addr), ==, r_test_https_names[__i].result);

  r_socket_address_unref (addr);
  r_test_http_client_teardown (loop, client, srv);
  r_ev_loop_unref (loop);
}
RTEST_END;

static const struct { rboolean insecure; const rchar * root; } r_test_https_policies[] = {
  { TRUE, NULL }, { FALSE, rtest_root_pem }
};

/* A connection from before the rules for certificates changed isn't used after it. */
RTEST_LOOP (rhttpclient, https_keepalive_policy, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_https_policies))
{
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RHttpClient * client;
  RTrustStore * store;
  RSocketAddress * addr;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((srv = r_test_https_pki_server (loop, &addr)), !=, NULL);
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_insecure (client, r_test_https_policies[__i].insecure);
  if (r_test_https_policies[__i].root != NULL) {
    r_assert_cmpptr ((store = r_trust_store_new_certs ()), !=, NULL);
    r_assert_cmpint (r_trust_store_add_pem (store, r_test_https_policies[__i].root, -1), ==, 1);
    r_http_client_set_trust_store (client, store);
    r_trust_store_unref (store);
  }
  r_assert_cmpint (r_test_https_get (loop, client, "https://localhost/", addr),
      ==, R_HTTP_CLIENT_OK);

  r_http_client_set_insecure (client, FALSE);
  r_http_client_set_trust_store (client, NULL);
  r_assert_cmpint (r_test_https_get (loop, client, "https://localhost/", addr),
      ==, R_HTTP_CLIENT_TLS_FAILED);

  r_socket_address_unref (addr);
  r_test_http_client_teardown (loop, client, srv);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* What is set before each request to a server with a 1024-bit key, 0 for nothing. */
static const struct { ruint bits, now; RHttpClientResult result; } r_test_https_min_rsa_bits[] = {
  { 0, R_TLS_MIN_RSA_BITS_DEFAULT, R_HTTP_CLIENT_TLS_FAILED },
  { R_TLS_MIN_RSA_BITS_LOWEST - 1, R_TLS_MIN_RSA_BITS_DEFAULT, R_HTTP_CLIENT_TLS_FAILED },
  { 1024, 1024, R_HTTP_CLIENT_OK },
  { 2048, 2048, R_HTTP_CLIENT_TLS_FAILED },     /* and not on the connection of the last one */
};

RTEST (rhttpclient, https_min_rsa_bits, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RHttpClient * client;
  RSocketAddress * addr;
  RCryptoCert * cert;
  RCryptoKey * pk;
  rsize i;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((srv = r_http_server_new (loop)), !=, NULL);
  r_assert (r_http_server_set_handler (srv, "/", -1,
        r_test_http_client_handler, RUINT_TO_POINTER (R_HTTP_STATUS_OK), NULL));
  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem_rsa1024, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem_rsa1024, -1, NULL, 0)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert (r_http_server_add_tls_listen_addr (srv, addr, cert, pk));
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_http_server_get_local_address (srv)), !=, NULL);

  r_assert (!r_http_client_set_min_rsa_bits (NULL, 2048));
  r_assert_cmpuint (r_http_client_get_min_rsa_bits (NULL), ==, 0);
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_insecure (client, TRUE);
  for (i = 0; i < R_N_ELEMENTS (r_test_https_min_rsa_bits); i++) {
    if (r_test_https_min_rsa_bits[i].bits != 0)
      r_assert_cmpint (r_http_client_set_min_rsa_bits (client, r_test_https_min_rsa_bits[i].bits),
          ==, r_test_https_min_rsa_bits[i].bits == r_test_https_min_rsa_bits[i].now);
    r_assert_cmpuint (r_http_client_get_min_rsa_bits (client), ==, r_test_https_min_rsa_bits[i].now);
    r_assert_cmpint (r_test_https_get (loop, client, "https://127.0.0.1/", addr),
        ==, r_test_https_min_rsa_bits[i].result);
  }

  r_socket_address_unref (addr);
  r_test_http_client_teardown (loop, client, srv);
  r_ev_loop_unref (loop);
}
RTEST_END;

typedef struct {
  RHttpServer * srv;
  RSocketAddress * addr;
  REvLoop * loop;
  rchar * subject;      /* of the client's certificate at the last request, or NULL */
  rauint done;
} RTestHttpMtlsServer;

static RHttpResponse *
r_test_http_mtls_handler (rpointer data, RHttpRequest * req, RSocketAddress * addr,
    RHttpServer * server)
{
  RTestHttpMtlsServer * s = data;
  RCryptoCert * peer = r_http_server_get_peer_cert (server, req);
  (void) addr;

  r_free (s->subject);
  s->subject = peer != NULL ? r_strdup (r_crypto_x509_cert_subject (peer)) : NULL;
  return r_http_response_new (req, R_HTTP_STATUS_OK, NULL, NULL, NULL);
}

static void
r_test_http_mtls_server_start (RTestHttpMtlsServer * s, REvLoop * loop, RTLSClientCertMode mode)
{
  RTrustStore * store;

  r_memclear (s, sizeof (*s));
  s->loop = loop;
  r_assert_cmpptr ((s->srv = r_test_https_pki_server (loop, &s->addr)), !=, NULL);
  r_assert (r_http_server_set_handler (s->srv, "/cert", -1, r_test_http_mtls_handler, s, NULL));
  r_assert_cmpptr ((store = r_trust_store_new_certs ()), !=, NULL);
  r_assert_cmpint (r_trust_store_add_pem (store, rtest_root_pem, -1), ==, 1);
  r_http_server_set_client_trust_store (s->srv, store);
  r_trust_store_unref (store);
  r_http_server_set_client_cert_mode (s->srv, mode);
}

typedef struct { const rchar * cert, * key; } RTestHttpCert;
#define R_TEST_HTTP_CERT_CLIENT   { rtest_leaf_clientauth_pem, rtest_leaf_clientauth_key_pem }
#define R_TEST_HTTP_CERT_SERVER   { rtest_leaf_root_pem, rtest_leaf_root_key_pem }
#define R_TEST_HTTP_CERT_NONE     { NULL, NULL }

static void
r_test_http_cert_load (const RTestHttpCert * c, RCryptoCert ** cert, RCryptoKey ** pk)
{
  *cert = NULL;
  *pk = NULL;
  if (c->cert != NULL) {
    r_assert_cmpptr ((*cert = r_pem_parse_cert_from_data (c->cert, -1)), !=, NULL);
    r_assert_cmpptr ((*pk = r_pem_parse_key_from_data (c->key, -1, NULL, 0)), !=, NULL);
  }
}

/* One request with the first certificate, and one with the second on the same client. */
static const struct {
  RTLSClientCertMode mode;
  struct {
    RTestHttpCert cert;
    RHttpClientResult result;
    const rchar * subject;
  } step[2];
} r_test_https_client_certs[] = {
  { R_TLS_CLIENT_CERT_MODE_NONE, {
      { R_TEST_HTTP_CERT_CLIENT, R_HTTP_CLIENT_OK, NULL },
      { R_TEST_HTTP_CERT_NONE, R_HTTP_CLIENT_OK, NULL } } },
  { R_TLS_CLIENT_CERT_MODE_REQUEST, {
      { R_TEST_HTTP_CERT_CLIENT, R_HTTP_CLIENT_OK, "CN=rlib Test Client" },
      { R_TEST_HTTP_CERT_NONE, R_HTTP_CLIENT_OK, NULL } } },
  { R_TLS_CLIENT_CERT_MODE_REQUEST, {
      { R_TEST_HTTP_CERT_NONE, R_HTTP_CLIENT_OK, NULL },
      { R_TEST_HTTP_CERT_CLIENT, R_HTTP_CLIENT_OK, "CN=rlib Test Client" } } },
  { R_TLS_CLIENT_CERT_MODE_REQUIRE, {
      { R_TEST_HTTP_CERT_CLIENT, R_HTTP_CLIENT_OK, "CN=rlib Test Client" },
      { R_TEST_HTTP_CERT_NONE, R_HTTP_CLIENT_TLS_FAILED, NULL } } },
  { R_TLS_CLIENT_CERT_MODE_REQUIRE, {
      { R_TEST_HTTP_CERT_SERVER, R_HTTP_CLIENT_TLS_FAILED, NULL },
      { R_TEST_HTTP_CERT_CLIENT, R_HTTP_CLIENT_OK, "CN=rlib Test Client" } } },
};

RTEST_LOOP (rhttpclient, https_client_cert, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_https_client_certs))
{
  RTestHttpMtlsServer s;
  REvLoop * loop;
  RClock * clock;
  RHttpClient * client;
  RCryptoCert * cert;
  RCryptoKey * pk;
  rsize i;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_test_http_mtls_server_start (&s, loop, r_test_https_client_certs[__i].mode);
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_insecure (client, TRUE);

  for (i = 0; i < R_N_ELEMENTS (r_test_https_client_certs[__i].step); i++) {
    r_test_http_cert_load (&r_test_https_client_certs[__i].step[i].cert, &cert, &pk);
    r_assert (r_http_client_set_cert (client, cert, pk));
    if (cert != NULL) {
      /* One without the other changes nothing. */
      r_assert (!r_http_client_set_cert (client, cert, NULL));
      r_assert (!r_http_client_set_cert (client, NULL, pk));
      r_crypto_cert_unref (cert);
      r_crypto_key_unref (pk);
    }

    r_free (s.subject);
    s.subject = NULL;
    r_assert_cmpint (r_test_https_get (loop, client, "https://127.0.0.1/cert", s.addr),
        ==, r_test_https_client_certs[__i].step[i].result);
    r_assert_cmpstr (s.subject, ==, r_test_https_client_certs[__i].step[i].subject);
  }

  r_free (s.subject);
  r_socket_address_unref (s.addr);
  r_test_http_client_teardown (loop, client, s.srv);
  r_ev_loop_unref (loop);
}
RTEST_END;

static rpointer
r_test_http_mtls_server_run (rpointer data)
{
  RTestHttpMtlsServer * s = data;

  while (!r_atomic_uint_load (&s->done)) {
    r_ev_loop_run (s->loop, R_EV_LOOP_RUN_NOWAIT);
    r_thread_usleep (500);
  }
  r_test_http_client_teardown (s->loop, NULL, s->srv);
  return NULL;
}

THREADS_RTEST (rhttpclientsync, https_client_cert, RTEST_FAST | RTEST_SYSTEM)
{
  static const RTestHttpCert client_cert = R_TEST_HTTP_CERT_CLIENT;
  RTestHttpMtlsServer s;
  REvLoop * loop;
  RThread * thread;
  RHttpClientSync * sync;
  RHttpClientResult result;
  RHttpRequest * req;
  RHttpResponse * res;
  RCryptoCert * cert;
  RCryptoKey * pk;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_test_http_mtls_server_start (&s, loop, R_TLS_CLIENT_CERT_MODE_REQUIRE);
  r_assert_cmpptr ((thread = r_thread_new (NULL, r_test_http_mtls_server_run, &s)), !=, NULL);

  r_assert_cmpptr ((sync = r_http_client_sync_new ()), !=, NULL);
  r_http_client_sync_set_insecure (sync, TRUE);
  r_test_http_cert_load (&client_cert, &cert, &pk);
  r_assert (!r_http_client_sync_set_cert (sync, cert, NULL));
  r_assert (r_http_client_sync_set_cert (sync, cert, pk));
  r_crypto_cert_unref (cert);
  r_crypto_key_unref (pk);

  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET, "https://127.0.0.1/cert", NULL, NULL)), !=, NULL);
  res = r_http_client_sync_request_to_addr (sync, req, s.addr, &result);
  r_assert_cmpint (result, ==, R_HTTP_CLIENT_OK);
  r_http_response_unref (res);
  r_http_request_unref (req);
  r_http_client_sync_unref (sync);

  r_atomic_uint_store (&s.done, TRUE);
  r_thread_join (thread);
  r_thread_unref (thread);
  r_assert_cmpstr (s.subject, ==, "CN=rlib Test Client");

  r_free (s.subject);
  r_socket_address_unref (s.addr);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* The server's key has 2048 bits. */
static const struct { ruint bits; RHttpClientResult result; } r_test_https_sync_min_rsa_bits[] = {
  { 2049, R_HTTP_CLIENT_TLS_FAILED }, { 2048, R_HTTP_CLIENT_OK }
};

THREADS_RTEST (rhttpclientsync, https_min_rsa_bits, RTEST_FAST | RTEST_SYSTEM)
{
  RTestHttpMtlsServer s;
  REvLoop * loop;
  RThread * thread;
  RHttpClientSync * sync;
  RHttpClientResult result;
  RHttpRequest * req;
  RHttpResponse * res;
  rsize i;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_test_http_mtls_server_start (&s, loop, R_TLS_CLIENT_CERT_MODE_NONE);
  r_assert_cmpptr ((thread = r_thread_new (NULL, r_test_http_mtls_server_run, &s)), !=, NULL);

  r_assert (!r_http_client_sync_set_min_rsa_bits (NULL, 2048));
  r_assert_cmpuint (r_http_client_sync_get_min_rsa_bits (NULL), ==, 0);
  r_assert (!r_http_client_sync_get_insecure (NULL));
  r_assert_cmpptr ((sync = r_http_client_sync_new ()), !=, NULL);
  r_assert (!r_http_client_sync_get_insecure (sync));   /* off by default */
  r_http_client_sync_set_insecure (sync, TRUE);
  r_assert (r_http_client_sync_get_insecure (sync));
  for (i = 0; i < R_N_ELEMENTS (r_test_https_sync_min_rsa_bits); i++) {
    r_assert (r_http_client_sync_set_min_rsa_bits (sync, r_test_https_sync_min_rsa_bits[i].bits));
    r_assert (!r_http_client_sync_set_min_rsa_bits (sync, R_TLS_MIN_RSA_BITS_LOWEST - 1));
    r_assert_cmpuint (r_http_client_sync_get_min_rsa_bits (sync), ==, r_test_https_sync_min_rsa_bits[i].bits);
    r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET, "https://127.0.0.1/", NULL, NULL)), !=, NULL);
    res = r_http_client_sync_request_to_addr (sync, req, s.addr, &result);
    r_assert_cmpint (result, ==, r_test_https_sync_min_rsa_bits[i].result);
    if (res != NULL)
      r_http_response_unref (res);
    r_http_request_unref (req);
  }
  r_http_client_sync_unref (sync);

  r_atomic_uint_store (&s.done, TRUE);
  r_thread_join (thread);
  r_thread_unref (thread);
  r_socket_address_unref (s.addr);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* A TLS server that answers every request with the same text and notes whether the
 * client ended the session or just went away. */
typedef struct {
  REvTCP * listen, * conn;
  RTLSServer * tls;
  RPrng * prng;
  const rchar * response;
  rboolean close;       /* in one go with the response */
  rboolean fin;         /* end the TCP stream after the response */
  rboolean twice;       /* one more response in one go with the first */
  rboolean stray;       /* and then the beginning of a record */
  rboolean answered;
  ruint connections;    /* only the first one is served */
  RBuffer * out;
  rboolean closed, eos;
  rboolean failed;
  RTLSAlertType alert;  /* that it failed with */
  REvLoop * loop;
} RTestHttpTLSServer;

static const ruint8 r_test_http_stray[] = { 0x17, 0x03, 0x03, 0x00, 0x40, 0x55 };

static rboolean
r_test_http_tls_server_out (rpointer data, RBuffer * buf, rpointer session)
{
  RTestHttpTLSServer * s = data;
  (void) session;

  if (!s->close && !s->twice && !s->stray)
    return r_ev_tcp_send_and_forget (s->conn, buf);
  if (s->out == NULL)
    r_assert_cmpptr ((s->out = r_buffer_new ()), !=, NULL);
  r_assert (r_buffer_append_mem_from_buffer (s->out, buf));
  return TRUE;
}

static rboolean
r_test_http_tls_server_appdata (rpointer data, RBuffer * buf, rpointer session)
{
  RTestHttpTLSServer * s = data;
  RBuffer * res;
  (void) buf;

  s->answered = TRUE;
  if (s->response == NULL)
    return TRUE;
  r_assert_cmpptr ((res = r_buffer_new_dup (s->response, r_strlen (s->response))), !=, NULL);
  r_assert (r_tls_server_send_appdata (session, res));
  if (s->twice)
    r_assert (r_tls_server_send_appdata (session, res));
  r_buffer_unref (res);
  if (s->stray) {
    r_assert_cmpptr ((res = r_buffer_new_dup (r_test_http_stray, sizeof (r_test_http_stray))), !=, NULL);
    r_assert (r_buffer_append_mem_from_buffer (s->out, res));
    r_buffer_unref (res);
  }
  if (s->close)
    r_assert (r_tls_server_close (session));
  return TRUE;
}

static void
r_test_http_tls_server_closed (rpointer data, rpointer session)
{
  RTestHttpTLSServer * s = data;
  (void) session;
  s->closed = TRUE;
}

static void
r_test_http_tls_server_error (rpointer data, RTLSAlertType alert, rpointer session)
{
  RTestHttpTLSServer * s = data;
  (void) session;
  s->failed = TRUE;
  s->alert = alert;
}

static void
r_test_http_tls_server_recv (rpointer data, RBuffer * buf, REvTCP * evtcp)
{
  RTestHttpTLSServer * s = data;
  (void) evtcp;

  if (buf != NULL)
    r_tls_server_incoming_data (s->tls, buf);
  else
    s->eos = TRUE;
  if (s->out != NULL) {
    r_ev_tcp_send_and_forget (s->conn, s->out);
    r_buffer_unref (s->out);
    s->out = NULL;
  }
  if (s->fin && s->answered)
    r_ev_tcp_close (s->conn, NULL, NULL, NULL);
}

static void
r_test_http_tls_server_ready (rpointer data, REvTCP * newtcp, REvTCP * listening)
{
  RTestHttpTLSServer * s = data;
  (void) listening;

  if (s->connections++ > 0) {
    r_ev_tcp_abort (newtcp, NULL, NULL, NULL);
    return;
  }
  s->conn = r_ev_tcp_ref (newtcp);
#ifdef R_OS_LINUX
  /* Or what it sends can wait for longer than a test does. */
  r_assert (r_socket_set_option (r_ev_tcp_get_socket (newtcp), IPPROTO_TCP, TCP_NODELAY, 1));
#endif
  r_assert (r_ev_tcp_recv_start (newtcp, NULL, r_test_http_tls_server_recv, s, NULL));
}

static RSocketAddress *
r_test_http_tls_server_start (RTestHttpTLSServer * s, REvLoop * loop,
    const rchar * response, rboolean close)
{
  static const RTLSCallbacks cbs = {
    NULL, NULL, r_test_http_tls_server_out, r_test_http_tls_server_appdata,
    r_test_http_tls_server_error, NULL, r_test_http_tls_server_closed, NULL
  };
  RSocketAddress * addr;
  RCryptoCert * cert;
  RCryptoKey * pk;

  r_memclear (s, sizeof (*s));
  s->loop = loop;
  s->response = response;
  s->close = close;
  r_assert_cmpptr ((s->prng = r_prng_new_crypto ()), !=, NULL);
  r_assert_cmpptr ((s->tls = r_tls_server_new (&cbs, s, NULL)), !=, NULL);
  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);
  r_assert_cmpint (r_tls_server_set_cert (s->tls, cert, pk), ==, R_TLS_ERROR_OK);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
  r_assert_cmpint (r_tls_server_start (s->tls, loop, s->prng), ==, R_TLS_ERROR_OK);

  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert_cmpptr ((s->listen = r_ev_tcp_new_bind (addr, loop)), !=, NULL);
  r_socket_address_unref (addr);
  r_assert_cmpint (r_ev_tcp_listen (s->listen, R_SOCKET_DEFAULT_BACKLOG,
        r_test_http_tls_server_ready, s, NULL), >=, R_SOCKET_OK);
  r_assert_cmpptr ((addr = r_ev_tcp_get_local_address (s->listen)), !=, NULL);
  return addr;
}

static void
r_test_http_tls_server_clear (RTestHttpTLSServer * s)
{
  r_ev_tcp_abort (s->conn, NULL, NULL, NULL);
  r_ev_tcp_unref (s->conn);
  r_ev_tcp_abort (s->listen, NULL, NULL, NULL);
  r_ev_tcp_unref (s->listen);
  r_tls_server_unref (s->tls);
  r_prng_unref (s->prng);
}

#define R_TEST_HTTP_RESPONSE(connection)                                      \
  "HTTP/1.1 200 OK\r\nConnection: " connection "\r\nContent-Length: 2\r\n\r\nok"

static const struct {
  const rchar * response;
  rboolean reset;       /* the server resets the connection */
  rboolean drop;        /* the client is let go of */
  RClockTime idle;
} r_test_https_endings[] = {
  { R_TEST_HTTP_RESPONSE ("close"), FALSE, FALSE, 0 },
  { R_TEST_HTTP_RESPONSE ("keep-alive"), FALSE, TRUE, 0 },
  { R_TEST_HTTP_RESPONSE ("keep-alive"), FALSE, FALSE, 61 * R_SECOND },
  { R_TEST_HTTP_RESPONSE ("keep-alive"), TRUE, TRUE, 0 },
};

/* The client says so when it ends a TLS session: with a response that ends the
 * connection, when it is dropped while one is idle, and when an idle one times out.
 * Last, the server has reset the idle one, so that there is nobody to tell. */
RTEST_LOOP (rhttpclient, https_close_notify, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_https_endings))
{
  RTestHttpTLSServer s;
  REvLoop * loop;
  RClock * clock;
  RHttpClient * client;
  RSocketAddress * addr;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);

  addr = r_test_http_tls_server_start (&s, loop, r_test_https_endings[__i].response, FALSE);
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_insecure (client, TRUE);
  r_assert_cmpint (r_test_https_get (loop, client, "https://127.0.0.1/", addr),
      ==, R_HTTP_CLIENT_OK);
  if (r_test_https_endings[__i].reset) {
    r_assert (r_socket_set_linger (r_ev_tcp_get_socket (s.conn), TRUE, 0));
    r_ev_tcp_abort (s.conn, NULL, NULL, NULL);
  }
  if (r_test_https_endings[__i].drop) {
    r_http_client_unref (client);
    client = NULL;
  }
  if (r_test_https_endings[__i].idle > 0) {
    r_assert (!s.closed);
    r_test_clock_update_time (clock, r_clock_get_time (clock) + r_test_https_endings[__i].idle);
  }
  while (!r_test_https_endings[__i].reset && !s.closed && !s.eos)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpint (s.closed, ==, !r_test_https_endings[__i].reset);

  r_socket_address_unref (addr);
  if (client != NULL)
    r_http_client_unref (client);
  r_test_http_tls_server_clear (&s);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_ev_loop_unref (loop);
  r_clock_unref (clock);
}
RTEST_END;

static const struct { ruint bits; ruint connections; } r_test_https_kept_bits[] = {
  { R_TLS_MIN_RSA_BITS_DEFAULT, 1 }, { R_TLS_MIN_RSA_BITS_DEFAULT - 1, 2 }
};

/* Only a change of the limit is a reason to give up an idle connection. */
RTEST_LOOP (rhttpclient, https_keepalive_min_rsa_bits, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_https_kept_bits))
{
  RTestHttpTLSServer s;
  REvLoop * loop;
  RHttpClient * client;
  RSocketAddress * addr;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  addr = r_test_http_tls_server_start (&s, loop, R_TEST_HTTP_RESPONSE ("keep-alive"), FALSE);
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_insecure (client, TRUE);
  r_assert_cmpint (r_test_https_get (loop, client, "https://127.0.0.1/", addr),
      ==, R_HTTP_CLIENT_OK);
  r_assert (r_http_client_set_min_rsa_bits (client, r_test_https_kept_bits[__i].bits));
  r_test_https_get (loop, client, "https://127.0.0.1/", addr);
  r_assert_cmpuint (s.connections, ==, r_test_https_kept_bits[__i].connections);

  r_socket_address_unref (addr);
  r_http_client_unref (client);
  r_test_http_tls_server_clear (&s);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* The highest version that the server has, and what the client asks of a certificate. */
static const struct {
  RTLSVersion version;
  rboolean insecure;
  ruint bits;
} r_test_https_refusals[] = {
  { R_TLS_VERSION_TLS_1_2, TRUE, 2049 }, { R_TLS_VERSION_TLS_1_2, FALSE, 2048 },
  { R_TLS_VERSION_TLS_1_3, TRUE, 2049 }, { R_TLS_VERSION_TLS_1_3, FALSE, 2048 },
};

/* A server gets to know why the client leaves when it is refused. */
RTEST_LOOP (rhttpclient, https_refused_alert, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_https_refusals))
{
  RTestHttpTLSServer s;
  REvLoop * loop;
  RHttpClient * client;
  RSocketAddress * addr;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  addr = r_test_http_tls_server_start (&s, loop, R_TEST_HTTP_RESPONSE ("close"), FALSE);
  r_assert_cmpint (r_tls_server_set_version_range (s.tls, R_TLS_VERSION_TLS_1_2,
        r_test_https_refusals[__i].version), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_insecure (client, r_test_https_refusals[__i].insecure);
  r_assert (r_http_client_set_min_rsa_bits (client, r_test_https_refusals[__i].bits));
  r_assert_cmpint (r_test_https_get (loop, client, "https://127.0.0.1/", addr),
      ==, R_HTTP_CLIENT_TLS_FAILED);
  while (!s.failed && !s.eos)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  r_assert (s.failed);
  r_assert_cmpint (s.alert, ==, R_TLS_ALERT_TYPE_BAD_CERTIFICATE);

  r_socket_address_unref (addr);
  r_http_client_unref (client);
  r_test_http_tls_server_clear (&s);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_ev_loop_unref (loop);
}
RTEST_END;

typedef struct {
  RTestHttpSyncState first, second;
  RHttpClient * client;
  RHttpRequest * req;
  RSocketAddress * addr;
} RTestHttpNext;

static void
r_test_http_next (rpointer data)
{
  RTestHttpNext * next = data;

  r_assert (r_http_client_request_to_addr (next->client, next->req, next->addr,
        r_test_http_send_cb, &next->second, NULL));
}

static const struct {
  rboolean twice, stray;
  rboolean later;       /* the stray bytes come when the connection is idle */
} r_test_https_leftovers[] = {
  { TRUE, FALSE, FALSE },
  { FALSE, TRUE, FALSE },
  { FALSE, FALSE, TRUE },
};

/* What the server sent after a response, or began to, isn't for the next request,
 * which can begin as soon as the first one is over. */
RTEST_LOOP (rhttpclient, https_leftover, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_https_leftovers))
{
  RTestHttpTLSServer s;
  RTestHttpNext next = { { NULL, R_HTTP_CLIENT_OK, FALSE }, { NULL, R_HTTP_CLIENT_OK, FALSE }, NULL, NULL, NULL };
  REvLoop * loop;
  ruint i;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  next.addr = r_test_http_tls_server_start (&s, loop, R_TEST_HTTP_RESPONSE ("keep-alive"), FALSE);
  s.twice = r_test_https_leftovers[__i].twice;
  s.stray = r_test_https_leftovers[__i].stray;
  r_assert_cmpptr ((next.client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_insecure (next.client, TRUE);
  /* This isn't repeated by itself. */
  r_assert_cmpptr ((next.req = r_http_request_new (R_HTTP_METHOD_POST, "https://127.0.0.1/", NULL, NULL)), !=, NULL);
  r_assert (r_http_client_request_to_addr (next.client, next.req, next.addr, r_test_http_send_cb, &next.first,
        r_test_https_leftovers[__i].later ? NULL : r_test_http_next));
  while (!next.first.done)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpint (next.first.result, ==, R_HTTP_CLIENT_OK);

  if (r_test_https_leftovers[__i].later) {
    r_assert (r_ev_tcp_send_dup (s.conn, r_test_http_stray, sizeof (r_test_http_stray), NULL, NULL, NULL));
    for (i = 0; i < 10; i++) {
      r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
      r_thread_usleep (5 * 1000);
    }
    r_test_http_next (&next);
  }
  while (!next.second.done)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpint (next.second.result, !=, R_HTTP_CLIENT_OK);
  r_assert_cmpuint (s.connections, ==, 2);

  r_http_response_unref (next.first.res);
  r_http_request_unref (next.req);
  r_socket_address_unref (next.addr);
  r_http_client_unref (next.client);
  r_test_http_tls_server_clear (&s);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* Nor does the client's loop have to run for that. */
RTEST (rhttpclient, https_close_notify_without_loop, RTEST_FAST | RTEST_SYSTEM)
{
  RTestHttpTLSServer s;
  RTestHttpSyncState st = { NULL, R_HTTP_CLIENT_CONNECT_FAILED, FALSE };
  REvLoop * loop, * srvloop;
  RHttpClient * client;
  RHttpRequest * req;
  RSocketAddress * addr;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((srvloop = r_ev_loop_new ()), !=, NULL);
  addr = r_test_http_tls_server_start (&s, srvloop, R_TEST_HTTP_RESPONSE ("keep-alive"), FALSE);
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_insecure (client, TRUE);
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET, "https://127.0.0.1/", NULL, NULL)), !=, NULL);
  r_assert (r_http_client_request_to_addr (client, req, addr, r_test_http_send_cb, &st, NULL));
  r_http_request_unref (req);
  r_socket_address_unref (addr);
  while (!st.done) {
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
    r_ev_loop_run (srvloop, R_EV_LOOP_RUN_NOWAIT);
  }
  r_assert_cmpint (st.result, ==, R_HTTP_CLIENT_OK);
  r_http_response_unref (st.res);

  r_http_client_unref (client);
  while (!s.closed && !s.eos)
    r_ev_loop_run (srvloop, R_EV_LOOP_RUN_ONCE);
  r_assert (s.closed);

  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_ev_loop_unref (loop);
  r_test_http_tls_server_clear (&s);
  r_ev_loop_run (srvloop, R_EV_LOOP_RUN_LOOP);
  r_ev_loop_unref (srvloop);
}
RTEST_END;

typedef enum {
  R_TEST_HTTP_END_IN_LOOP,
  R_TEST_HTTP_END_OUTSIDE,
  R_TEST_HTTP_END_STOPPED,
  R_TEST_HTTP_END_IN_LAST_ROUND,
  R_TEST_HTTP_END_UNSENT,     /* outside, before the loop has sent the request */
} RTestHttpEnd;

static const RTestHttpEnd r_test_https_cancel[] = {
  R_TEST_HTTP_END_IN_LOOP, R_TEST_HTTP_END_OUTSIDE, R_TEST_HTTP_END_STOPPED,
  R_TEST_HTTP_END_IN_LAST_ROUND, R_TEST_HTTP_END_UNSENT,
};

static void
r_test_http_cancel_all_and_stop (rpointer data, REvLoop * loop)
{
  r_test_http_cancel_all (data, loop);
  r_ev_loop_stop (loop);
}

/* A request that is cancelled ends the session, too. If it was still to be sent, there can't be
 * a close_notify after it, as the server would take that for a broken record. */
RTEST_LOOP (rhttpclient, https_close_notify_canceled, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_https_cancel))
{
  const RTestHttpEnd end = r_test_https_cancel[__i];
  RTestHttpTLSServer s;
  RTestHttpSyncState st = { NULL, R_HTTP_CLIENT_CONNECT_FAILED, FALSE };
  RTestHttpOutcome o = { R_HTTP_CLIENT_OK, 0, 0 };
  REvLoop * loop, * srvloop;
  RHttpClient * client;
  RHttpRequest * req;
  RSocketAddress * addr;
  ruint i;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((srvloop = r_ev_loop_new ()), !=, NULL);
  addr = r_test_http_tls_server_start (&s, srvloop, R_TEST_HTTP_RESPONSE ("keep-alive"), FALSE);
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_insecure (client, TRUE);
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET, "https://127.0.0.1/", NULL, NULL)), !=, NULL);
  r_assert (r_http_client_request_to_addr (client, req, addr, r_test_http_send_cb, &st, NULL));
  while (!st.done) {
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
    r_ev_loop_run (srvloop, R_EV_LOOP_RUN_NOWAIT);
  }
  r_assert_cmpint (st.result, ==, R_HTTP_CLIENT_OK);
  r_http_response_unref (st.res);

  /* The second one gets no answer. */
  s.response = NULL;
  s.answered = FALSE;
  r_assert (r_http_client_request_to_addr (client, req, addr, r_test_http_outcome_cb, &o, r_test_http_outcome_notify));
  while (end != R_TEST_HTTP_END_UNSENT && !s.answered) {
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
    r_ev_loop_run (srvloop, R_EV_LOOP_RUN_NOWAIT);
  }
  /* On Windows it is the loop that hears when something is sent. */
  for (i = 0; end != R_TEST_HTTP_END_UNSENT && i < 20; i++) {
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
    r_thread_usleep (1000);
  }
  if (end == R_TEST_HTTP_END_IN_LOOP) {
    r_assert (r_ev_loop_add_callback (loop, FALSE, r_test_http_cancel_all, client, NULL));
  } else if (end == R_TEST_HTTP_END_IN_LAST_ROUND) {
    r_assert (r_ev_loop_add_callback (loop, FALSE, r_test_http_cancel_all_and_stop, client, NULL));
  } else if (end == R_TEST_HTTP_END_STOPPED) {
    r_ev_loop_stop (loop);
  } else {
    r_assert (r_http_client_cancel (client, NULL));
    r_assert_cmpuint (o.notified, ==, 1);
  }
  while (!s.closed && !s.eos && !s.failed) {
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
    r_ev_loop_run (srvloop, R_EV_LOOP_RUN_NOWAIT);
  }
  r_assert_cmpint (o.result, ==, R_HTTP_CLIENT_CANCELED);
  r_assert_cmpuint (o.notified, ==, 1);
  r_assert (!s.failed);
  if (end != R_TEST_HTTP_END_UNSENT)
    r_assert (s.closed);
  r_assert_cmpuint (s.connections, ==, 1);

  r_http_request_unref (req);
  r_socket_address_unref (addr);
  r_http_client_unref (client);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_ev_loop_unref (loop);
  r_test_http_tls_server_clear (&s);
  r_ev_loop_run (srvloop, R_EV_LOOP_RUN_LOOP);
  r_ev_loop_unref (srvloop);
}
RTEST_END;

static rpointer
r_test_http_tls_server_run (rpointer data)
{
  RTestHttpTLSServer * s = data;

  while (!s->eos)
    r_ev_loop_run (s->loop, R_EV_LOOP_RUN_ONCE);
  r_test_http_tls_server_clear (s);
  r_ev_loop_run (s->loop, R_EV_LOOP_RUN_LOOP);

  return NULL;
}

static const struct {
  const rchar * response;
  rboolean keep;
} r_test_https_sync_endings[] = {
  { R_TEST_HTTP_RESPONSE ("keep-alive"), TRUE },
  { R_TEST_HTTP_RESPONSE ("close"), FALSE },
};

/* A blocking client has a loop of its own, that nobody else can run. It ends the session
 * before it returns, unless it keeps the connection, which goes when the client does. */
THREADS_RTEST_LOOP (rhttpclientsync, https_close_notify, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_https_sync_endings))
{
  RTestHttpTLSServer s;
  REvLoop * loop;
  RThread * thread;
  RHttpClientSync * sync;
  RHttpClientResult result;
  RHttpRequest * req;
  RHttpResponse * res;
  RSocketAddress * addr;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  addr = r_test_http_tls_server_start (&s, loop, r_test_https_sync_endings[__i].response, FALSE);
  r_assert_cmpptr ((thread = r_thread_new (NULL, r_test_http_tls_server_run, &s)), !=, NULL);

  r_assert_cmpptr ((sync = r_http_client_sync_new ()), !=, NULL);
  r_http_client_sync_set_insecure (sync, TRUE);
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET, "https://127.0.0.1/", NULL, NULL)), !=, NULL);
  res = r_http_client_sync_request_to_addr (sync, req, addr, &result);
  r_assert_cmpint (result, ==, R_HTTP_CLIENT_OK);
  r_http_response_unref (res);
  r_http_request_unref (req);
  r_socket_address_unref (addr);
  if (r_test_https_sync_endings[__i].keep)
    r_http_client_sync_unref (sync);

  r_thread_join (thread);
  r_thread_unref (thread);
  r_assert (s.closed);
  if (!r_test_https_sync_endings[__i].keep)
    r_http_client_sync_unref (sync);

  r_ev_loop_unref (loop);
}
RTEST_END;

static const struct { const rchar * uri, * name; } r_test_https_hosts[] = {
  { "https://localhost/", "localhost" }, { "https://localhost./", "localhost" },
  { "https://127.0.0.1/", NULL }, { "https://[::1]/", NULL }, { "https://[fe80::1%25lo]/", NULL },
};

/* Only a DNS name may be told to the server (RFC 6066 3). */
RTEST_LOOP (rhttpclient, https_server_name_address, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_https_hosts))
{
  RTestHttpTLSServer s;
  REvLoop * loop;
  RHttpClient * client;
  RSocketAddress * addr;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  addr = r_test_http_tls_server_start (&s, loop, R_TEST_HTTP_RESPONSE ("close"), FALSE);
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_insecure (client, TRUE);
  r_assert_cmpint (r_test_https_get (loop, client, r_test_https_hosts[__i].uri, addr), ==, R_HTTP_CLIENT_OK);
  r_assert_cmpstr (r_tls_server_get_server_name (s.tls), ==, r_test_https_hosts[__i].name);

  r_socket_address_unref (addr);
  r_http_client_unref (client);
  r_test_http_tls_server_clear (&s);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_ev_loop_unref (loop);
}
RTEST_END;

static const struct {
  const rchar * response;
  rboolean notify;
  RHttpClientResult result;
  const rchar * body;
} r_test_https_bodies[] = {
  /* Only the end of the session tells that this is all, */
  { "HTTP/1.1 200 OK\r\n\r\nok", TRUE, R_HTTP_CLIENT_OK, "ok" },
  { "HTTP/1.1 200 OK\r\n\r\nok", FALSE, R_HTTP_CLIENT_RECV_FAILED, NULL },
  { "HTTP/1.1 200 OK\r\n\r\n", FALSE, R_HTTP_CLIENT_RECV_FAILED, NULL },
  /* ... while these say so themselves. */
  { "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", FALSE, R_HTTP_CLIENT_OK, "ok" },
  { "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n", FALSE, R_HTTP_CLIENT_OK, "ok" },
  { "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nok", TRUE, R_HTTP_CLIENT_RECV_FAILED, NULL },
  { "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n", TRUE, R_HTTP_CLIENT_RECV_FAILED, NULL },
};

/* The server ends the connection after the response, with a close_notify or without. */
RTEST_LOOP (rhttpclient, https_cut_off, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_https_bodies))
{
  RTestHttpTLSServer s;
  REvLoop * loop;
  RHttpClient * client;
  RHttpClientResult result;
  RHttpRequest * req;
  RHttpResponse * res;
  RSocketAddress * addr;
  rchar * body;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  addr = r_test_http_tls_server_start (&s, loop, r_test_https_bodies[__i].response, r_test_https_bodies[__i].notify);
  s.fin = TRUE;
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_insecure (client, TRUE);

  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET, "https://127.0.0.1/", NULL, NULL)), !=, NULL);
  res = r_test_http_send (loop, client, req, addr, &result);
  r_http_request_unref (req);
  r_assert_cmpint (result, ==, r_test_https_bodies[__i].result);
  if (r_test_https_bodies[__i].body != NULL) {
    r_assert_cmpstr ((body = r_http_response_get_body (res, NULL)), ==, r_test_https_bodies[__i].body);
    r_free (body);
    r_http_response_unref (res);
  } else {
    r_assert_cmpptr (res, ==, NULL);
  }

  r_socket_address_unref (addr);
  r_http_client_unref (client);
  r_test_http_tls_server_clear (&s);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_ev_loop_unref (loop);
}
RTEST_END;

typedef struct {
  RHttpClient * client;
  rboolean done;
} RTestHttpClientDrop;

static void
r_test_http_client_drop (rpointer data, RHttpResponse * res, RHttpClientResult result,
    RHttpClient * client)
{
  RTestHttpClientDrop * drop = data;
  (void) client;

  r_assert_cmpint (result, ==, R_HTTP_CLIENT_OK);
  r_assert_cmpptr (res, !=, NULL);
  drop->done = TRUE;
  if (drop->client != NULL)
    r_http_client_unref (drop->client);
}

static const struct {
  const rchar * uri;
  rboolean tls;
  rboolean in_callback;         /* or as soon as the request is on its way */
} r_test_http_client_drops[] = {
  { "http://127.0.0.1/", FALSE, FALSE }, { "http://127.0.0.1/", FALSE, TRUE },
  { "https://127.0.0.1/", TRUE, FALSE }, { "https://127.0.0.1/", TRUE, TRUE },
};

/* The connection of the last request can stay longer than the client. */
RTEST_LOOP (rhttpclient, drop_client, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_http_client_drops))
{
  REvLoop * loop;
  RHttpServer * srv;
  RHttpClient * client;
  RHttpRequest * req;
  RSocketAddress * addr;
  RTestHttpClientDrop drop = { NULL, FALSE };

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((srv = r_test_http_client_drops[__i].tls ?
        r_test_http_client_server_tls (loop, "/", R_HTTP_STATUS_OK, &addr) :
        r_test_http_client_server (loop, "/", R_HTTP_STATUS_OK, &addr)), !=, NULL);
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_insecure (client, TRUE);
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET,
          r_test_http_client_drops[__i].uri, NULL, NULL)), !=, NULL);
  if (r_test_http_client_drops[__i].in_callback)
    drop.client = client;
  r_assert (r_http_client_request_to_addr (client, req, addr, r_test_http_client_drop, &drop, NULL));
  if (!r_test_http_client_drops[__i].in_callback)
    r_http_client_unref (client);
  r_http_request_unref (req);
  r_socket_address_unref (addr);

  while (!drop.done)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  r_test_http_client_teardown (loop, NULL, srv);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* The server ends the session with the response that drops the client. */
RTEST (rhttpclient, drop_client_before_close_notify, RTEST_FAST | RTEST_SYSTEM)
{
  RTestHttpTLSServer s;
  REvLoop * loop;
  RHttpClient * client;
  RHttpRequest * req;
  RSocketAddress * addr;
  RTestHttpClientDrop drop = { NULL, FALSE };

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  addr = r_test_http_tls_server_start (&s, loop, R_TEST_HTTP_RESPONSE ("keep-alive"), TRUE);
  r_assert_cmpptr ((client = r_http_client_new (loop)), !=, NULL);
  r_http_client_set_insecure (client, TRUE);
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET, "https://127.0.0.1/", NULL, NULL)), !=, NULL);
  drop.client = client;
  r_assert (r_http_client_request_to_addr (client, req, addr, r_test_http_client_drop, &drop, NULL));
  r_http_request_unref (req);
  r_socket_address_unref (addr);

  while (!drop.done || !s.eos)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);

  r_test_http_tls_server_clear (&s);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_ev_loop_unref (loop);
}
RTEST_END;
