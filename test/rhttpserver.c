#include <rlib/rnet.h>
#include <rlib/rev.h>
#include <rlib/rcrypto.h>
#include "needs.h"

#include "rtlstestcerts.h"
#include "rsa1024cert.h"
#include "oomhook.h"

#ifdef R_OS_LINUX
#include <sys/socket.h>
#endif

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

static void
r_test_http_server_stop (rpointer data, REvLoop * loop)
{
  (void) loop;
  r_http_server_stop (data, NULL, NULL, NULL);
}

RTEST (rhttpserver, listen, RTEST_FAST)
{
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RSocketAddress * addr;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((srv = r_http_server_new (loop)), !=, NULL);
  /* Ephemeral port: a fixed port collides with a previous run's socket still
   * in TIME_WAIT (notably under meson test --repeat). */
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);

  r_assert (r_http_server_add_listen_addr (srv, addr));
  r_socket_address_unref (addr);

  r_ev_loop_add_callback (loop, FALSE, r_test_http_server_stop,
      r_http_server_ref (srv), r_http_server_unref);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);

  r_http_server_unref (srv);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* Without a loop of its own the server uses the default one, which outlives it. */
RTEST (rhttpserver, default_loop, RTEST_FAST)
{
  REvLoop * loop, * def;
  RHttpServer * srv;

  /* Another test in the same process may have left one. */
  if (r_ev_loop_default () == NULL)
    r_assert_cmpptr (r_http_server_new (NULL), ==, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((def = r_ev_loop_default ()), !=, NULL);
  r_assert_cmpptr ((srv = r_http_server_new (NULL)), !=, NULL);
  r_http_server_unref (srv);
  r_assert_cmpptr (r_ev_loop_default (), ==, def);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* The server says so if it can't listen where it is asked to. */
RTEST (rhttpserver, listen_fails, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RHttpServer * srv;
  RSocketAddress * addr;
#ifndef R_OS_WIN32
  RSocket * holder;
#endif

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((srv = r_http_server_new (loop)), !=, NULL);
#ifdef R_OS_WIN32
  /* TEST-NET, so not an address of ours. SO_REUSEADDR would take over a port. */
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (203, 0, 113, 1, 0)), !=, NULL);
#else
  /* Unlike an address of others, which some hosts can bind, a port that is taken. */
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert_cmpptr ((holder = r_socket_new (R_SOCKET_FAMILY_IPV4,
          R_SOCKET_TYPE_STREAM, R_SOCKET_PROTOCOL_TCP)), !=, NULL);
  r_assert_cmpint (r_socket_bind (holder, addr, FALSE), ==, R_SOCKET_OK);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_socket_get_local_address (holder)), !=, NULL);
#endif
  r_assert (!r_http_server_add_listen_addr (srv, addr));
  r_assert_cmpptr (r_http_server_get_local_address (srv), ==, NULL);
  r_socket_address_unref (addr);
#ifndef R_OS_WIN32
  r_socket_unref (holder);
#endif

  r_http_server_unref (srv);
  r_ev_loop_unref (loop);
}
RTEST_END;

static void
r_test_http_response_ready (rpointer data, RHttpResponse * res, RHttpServer * server)
{
  RHttpResponse ** out = data;
  (void) server;
  *out = r_http_response_ref (res);
}

RTEST (rhttpserver, process, RTEST_FAST)
{
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RHttpRequest * req;
  RHttpResponse * res = NULL;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((srv = r_http_server_new (loop)), !=, NULL);

  r_assert (!r_http_server_process_request (srv, NULL, NULL, NULL, NULL, NULL));

  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET,
          "http://example.org", NULL, NULL)), !=, NULL);
  r_assert (r_http_server_process_request (srv, req, NULL,
        r_test_http_response_ready, &res, NULL));
  r_http_request_unref (req);

  r_assert_cmpptr (res, ==, NULL);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_assert_cmpptr (res, !=, NULL);

  /* No handlers means 404 Not Found */
  r_assert_cmpint (r_http_response_get_status (res), ==, R_HTTP_STATUS_NOT_FOUND);

  r_http_response_unref (res);
  r_http_server_unref (srv);
  r_ev_loop_unref (loop);
}
RTEST_END;

typedef struct {
  ruint ready;
  ruint notified;
} RTestHttpProcessed;

static void
r_test_http_processed_ready (rpointer data, RHttpResponse * res, RHttpServer * server)
{
  (void) server;
  r_assert_cmpptr (res, !=, NULL);
  ((RTestHttpProcessed *) data)->ready++;
}

static void
r_test_http_processed_notify (rpointer data)
{
  ((RTestHttpProcessed *) data)->notified++;
}

/* A request that won't get a response is refused, and leaves nothing behind. */
RTEST (rhttpserver, process_out_of_memory, RTEST_FAST)
{
  REvLoop * loop;
  RHttpServer * srv;
  RHttpRequest * req;
  ruint n = 0, failed, refused = 0;

  r_test_oom_install ();
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((srv = r_http_server_new (loop)), !=, NULL);
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET,
          "http://example.org", NULL, NULL)), !=, NULL);

  do {
    RTestHttpProcessed p = { 0, 0 };
    rboolean ok;

    r_test_oom_arm (n++);
    ok = r_http_server_process_request (srv, req, NULL,
        r_test_http_processed_ready, &p, r_test_http_processed_notify);
    failed = r_test_oom_disarm ();

    r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
    r_assert_cmpuint (p.ready, ==, ok ? 1 : 0);
    r_assert_cmpuint (p.notified, ==, ok ? 1 : 0);
    r_assert_cmpuint (r_ref_refcount (req), ==, 1);
    if (!ok)
      refused++;
  } while (failed > 0);
  r_assert_cmpuint (refused, >, 0);

  r_http_request_unref (req);
  r_http_server_unref (srv);
  r_ev_loop_unref (loop);
  r_test_oom_uninstall ();
}
RTEST_END;

static RHttpResponse *
r_test_http_simple_status_handler (rpointer data,
    RHttpRequest * req, RSocketAddress * addr, RHttpServer * server)
{
  RHttpResponse * ret;

  (void) server;

  if ((ret = r_http_response_new (req, (RHttpStatus)RPOINTER_TO_UINT (data),
          NULL, NULL, NULL)) != NULL) {
    rchar * str = r_socket_address_to_str (addr);
    RBuffer * buf;

    if ((buf = r_buffer_new_take (str, r_strlen (str))) != NULL) {
      r_http_response_set_body_buffer (ret, buf);
      r_buffer_unref (buf);
    }
  }

  return ret;
}

RTEST (rhttpserver, handle_GET, RTEST_FAST)
{
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RHttpRequest * req;
  RHttpResponse * res = NULL;
  RSocketAddress * addr;
  rchar * body, * addrstr;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((srv = r_http_server_new (loop)), !=, NULL);

  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (10, 0, 0, 1, 34567)), !=, NULL);

  r_assert (!r_http_server_set_handler (srv, NULL, 0, NULL, NULL, NULL));
  r_assert (!r_http_server_set_handler (srv, "/", -1, NULL, NULL, NULL));
  r_assert (r_http_server_set_handler (srv, "/", -1,
        r_test_http_simple_status_handler, RUINT_TO_POINTER (R_HTTP_STATUS_BAD_REQUEST), NULL));

  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET,
          "http://example.org", NULL, NULL)), !=, NULL);
  r_assert (r_http_server_process_request (srv, req, addr,
        r_test_http_response_ready, &res, NULL));
  r_http_request_unref (req);

  r_assert_cmpptr (res, ==, NULL);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_assert_cmpptr (res, !=, NULL);

  /* Handler should give 400 Bad Request */
  r_assert_cmpint (r_http_response_get_status (res), ==, R_HTTP_STATUS_BAD_REQUEST);
  r_assert_cmpstr ((body = r_http_response_get_body (res, NULL)), ==,
      (addrstr = r_socket_address_to_str (addr)));
  r_free (body); r_free (addrstr);

  r_http_request_unref (addr);
  r_http_response_unref (res);
  r_http_server_unref (srv);
  r_ev_loop_unref (loop);
}
RTEST_END;

static const struct {
  const rchar * first;
  const rchar * second;
  const rchar * path;
  RHttpStatus status;     /* 201 from the first handler, 202 from the second */
} r_test_http_routes[] = {
  { "/a", "/a/b", "/a", R_HTTP_STATUS_CREATED },
  { "/a", "/a/b", "/a/", R_HTTP_STATUS_CREATED },
  { "/a", "/a/b", "/a/b", R_HTTP_STATUS_ACCEPTED },
  { "/a/b", "/a", "/a/b", R_HTTP_STATUS_CREATED },
  { "/a", "/a/b", "/a/b/c", R_HTTP_STATUS_ACCEPTED },
  { "/a", "/a/b", "/a/c", R_HTTP_STATUS_CREATED },
  { "/a", "/a/b", "/a/bc", R_HTTP_STATUS_CREATED },
  { "/a", "/a/b", "/ab", R_HTTP_STATUS_NOT_FOUND },
  { "/a", "/a/b", "/", R_HTTP_STATUS_NOT_FOUND },
  { "/admin", "/api2", "/adm", R_HTTP_STATUS_NOT_FOUND },
  { "/api2", "/api", "/api", R_HTTP_STATUS_ACCEPTED },
  /* The one above a path without a handler of its own */
  { "/", "/a/b", "/a", R_HTTP_STATUS_CREATED },
  { "/", "/a/b", "/a/c", R_HTTP_STATUS_CREATED },
  { "/", "/a/b", "/c", R_HTTP_STATUS_CREATED },
  { "/a", "/a/b/c/d", "/a/b/c", R_HTTP_STATUS_CREATED },
};

RTEST_LOOP (rhttpserver, route, RTEST_FAST, 0, R_N_ELEMENTS (r_test_http_routes))
{
  REvLoop * loop;
  RHttpServer * srv;
  RHttpRequest * req;
  RHttpResponse * res = NULL;
  RSocketAddress * addr;
  rchar * uri;

  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (10, 0, 0, 1, 34567)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((srv = r_http_server_new (loop)), !=, NULL);
  r_assert (r_http_server_set_handler (srv, r_test_http_routes[__i].first, -1,
        r_test_http_simple_status_handler, RUINT_TO_POINTER (R_HTTP_STATUS_CREATED), NULL));
  r_assert (r_http_server_set_handler (srv, r_test_http_routes[__i].second, -1,
        r_test_http_simple_status_handler, RUINT_TO_POINTER (R_HTTP_STATUS_ACCEPTED), NULL));

  r_assert_cmpptr ((uri = r_strprintf ("http://x%s", r_test_http_routes[__i].path)), !=, NULL);
  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET, uri, NULL, NULL)), !=, NULL);
  r_free (uri);
  r_assert (r_http_server_process_request (srv, req, addr, r_test_http_response_ready, &res, NULL));
  r_http_request_unref (req);
  r_socket_address_unref (addr);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_assert_cmpptr (res, !=, NULL);
  r_assert_cmpint (r_http_response_get_status (res), ==, r_test_http_routes[__i].status);

  r_http_response_unref (res);
  r_http_server_unref (srv);
  r_ev_loop_unref (loop);
}
RTEST_END;


/* A raw client that sends @p two bare HTTP/1.1 requests (no Connection header)
 * on one socket, counting responses; the second only arrives if the server
 * kept the connection alive. */
typedef struct {
  RSocketAddress * addr;
  int responses;
  raboolean done;
} RTestPersistClient;

static rpointer
r_test_persist_client (rpointer data)
{
  RTestPersistClient * c = data;
  static const rchar req[] = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
  RSocket * s;

  if ((s = r_socket_new (R_SOCKET_FAMILY_IPV4, R_SOCKET_TYPE_STREAM,
          R_SOCKET_PROTOCOL_TCP)) != NULL) {
    r_socket_set_blocking (s, TRUE);
    if (r_socket_connect (s, c->addr) == R_SOCKET_OK) {
      int i;
      for (i = 0; i < 2; i++) {
        ruint8 buf[2048];
        rsize n = 0;
        if (r_socket_send (s, (const ruint8 *) req, sizeof (req) - 1, &n) != R_SOCKET_OK)
          break;
        if (r_socket_receive (s, buf, sizeof (buf), &n) != R_SOCKET_OK || n == 0)
          break;                  /* connection closed -> not persistent */
        c->responses++;
      }
    }
    r_socket_close (s);
    r_socket_unref (s);
  }
  r_atomic_bool_store (&c->done, TRUE);
  return NULL;
}

/* An HTTP/1.1 request without a Connection header is persistent by default, so
 * a second request is served on the same connection. */
THREADS_RTEST (rhttpserver, keepalive_default_http11, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RSocketAddress * addr;
  RThread * thread;
  RTestPersistClient c = { NULL, 0, FALSE };

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((srv = r_http_server_new (loop)), !=, NULL);
  r_assert (r_http_server_set_handler (srv, "/", -1,
        r_test_http_simple_status_handler,
        RUINT_TO_POINTER (R_HTTP_STATUS_OK), NULL));
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)),
      !=, NULL);
  r_assert (r_http_server_add_listen_addr (srv, addr));
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_http_server_get_local_address (srv)), !=, NULL);

  c.addr = addr;
  r_assert_cmpptr ((thread = r_thread_new (NULL, r_test_persist_client, &c)),
      !=, NULL);

  /* Drive the server until the raw client has finished both exchanges. */
  while (!r_atomic_bool_load (&c.done))
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);

  r_thread_join (thread);
  r_thread_unref (thread);
  r_assert_cmpint (c.responses, ==, 2);   /* connection persisted across requests */

  r_http_server_stop (srv, NULL, NULL, NULL);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_http_server_unref (srv);
  r_socket_address_unref (addr);
  r_ev_loop_unref (loop);
}
RTEST_END;


/* The status codes of the responses in @p, "200,400,". */
static const rchar *
r_test_http_statuses (const rchar * p, rchar * str, rsize size)
{
  rsize len = 0;
  rssize idx;

  str[0] = 0;
  while ((idx = r_str_idx_of_str (p, -1, "HTTP/1.1 ", -1)) >= 0) {
    p += idx + 9;
    r_assert_cmpuint (len + 5, <=, size);
    len += r_snprintf (str + len, size - len, "%.3s,", p);
  }
  return str;
}

/* A TLS client driven over a real loopback REvTCP, all on one event loop: it
 * connects, runs the handshake, sends one GET on handshake completion and
 * captures the decrypted HTTP response. */
typedef struct {
  REvLoop * loop;
  REvTCP * tcp;
  RTLSClient * tls;
  RPrng * prng;
  RBuffer * resp;            /* decrypted response bytes, accumulated */
  RTLSVersion version;
  const RTLSCipherSuiteInfo * cipher;
  rboolean got_response;
  rboolean eos;
  RTLSVersion start;         /* what it offers, 1.2 if not set */
  const rchar * req;         /* what it sends, a GET if not set */
} RTestTLSClient;

static const RTLSVersion r_test_https_versions[] = {
  R_TLS_VERSION_TLS_1_2, R_TLS_VERSION_TLS_1_3
};

static rboolean
r_test_tls_client_out (rpointer data, RBuffer * buf, rpointer session)
{
  RTestTLSClient * c = data;
  (void) session;
  /* Borrowed buffer: the send path queues its own reference. */
  r_ev_tcp_send_and_forget (c->tcp, buf);
  return TRUE;
}

static void
r_test_tls_client_hs_done (rpointer data, rpointer session)
{
  RTestTLSClient * c = data;
  const rchar * req = c->req != NULL ? c->req :
      "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
  RBuffer * buf;
  (void) session;

  c->version = r_tls_client_get_version (c->tls);
  c->cipher = r_tls_client_get_cipher_suite (c->tls);

  r_assert_cmpptr ((buf = r_buffer_new_dup (req, r_strlen (req))), !=, NULL);
  r_tls_client_send_appdata (c->tls, buf);
  r_buffer_unref (buf);
}

static rboolean
r_test_tls_client_appdata (rpointer data, RBuffer * buf, rpointer session)
{
  RTestTLSClient * c = data;
  (void) session;

  r_buffer_append_mem_from_buffer (c->resp, buf);
  if (r_buffer_get_size (c->resp) >= 12 &&
      r_buffer_memcmp (c->resp, 0, "HTTP/1.1 200", 12) == 0)
    c->got_response = TRUE;
  return TRUE;
}

static const RTLSCallbacks g_test_tls_client_cbs = {
  NULL, r_test_tls_client_hs_done, r_test_tls_client_out,
  r_test_tls_client_appdata, NULL, NULL, NULL, NULL,
};

static void
r_test_tls_client_recv (rpointer data, RBuffer * buf, REvTCP * evtcp)
{
  RTestTLSClient * c = data;
  (void) evtcp;

  if (buf == NULL) {
    c->eos = TRUE;
    return;
  }
  r_tls_client_incoming_data (c->tls, buf);
}

static void
r_test_tls_client_connected (rpointer data, REvTCP * evtcp, int status)
{
  RTestTLSClient * c = data;
  (void) evtcp;

  r_assert_cmpint (status, ==, R_SOCKET_OK);
  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_client_start (c->tls, c->loop, c->prng,
        c->start != R_TLS_VERSION_UNKNOWN ? c->start : R_TLS_VERSION_TLS_1_2));
  r_assert (r_ev_tcp_recv_start (c->tcp, NULL, r_test_tls_client_recv, c, NULL));
}

RTEST (rhttpserver, https_get, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RSocketAddress * addr;
  RCryptoCert * cert;
  RCryptoKey * pk;
  RTestTLSClient c = { NULL, NULL, NULL, NULL, NULL, R_TLS_VERSION_UNKNOWN, NULL,
      FALSE, FALSE, R_TLS_VERSION_UNKNOWN, NULL };

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((srv = r_http_server_new (loop)), !=, NULL);
  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);

  r_assert (r_http_server_set_handler (srv, "/", -1,
        r_test_http_simple_status_handler,
        RUINT_TO_POINTER (R_HTTP_STATUS_OK), NULL));
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert (r_http_server_add_tls_listen_addr (srv, addr, cert, pk));
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_http_server_get_local_address (srv)), !=, NULL);

  r_assert_cmpptr ((c.prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((c.resp = r_buffer_new ()), !=, NULL);
  r_assert_cmpptr ((c.tls = r_tls_client_new (&g_test_tls_client_cbs, &c, NULL)), !=, NULL);
  c.loop = loop;
  r_assert_cmpptr ((c.tcp = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_connect (c.tcp, addr,
        r_test_tls_client_connected, &c, NULL), >=, R_SOCKET_OK);

  while (!c.got_response && !c.eos)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);

  r_assert (c.got_response);
  r_assert_cmpint (c.version, ==, R_TLS_VERSION_TLS_1_2);
  r_assert_cmpptr (c.cipher, !=, NULL);

  r_ev_tcp_close (c.tcp, NULL, NULL, NULL);
  r_ev_tcp_unref (c.tcp);
  r_tls_client_unref (c.tls);
  r_buffer_unref (c.resp);
  r_prng_unref (c.prng);

  r_http_server_stop (srv, NULL, NULL, NULL);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_http_server_unref (srv);
  r_socket_address_unref (addr);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* Enough for the arrays that keep them to grow. */
#define R_TEST_HTTP_MANY  40

/* A host or a listener that there is no memory for isn't added, and can be added later. */
RTEST (rhttpserver, add_out_of_memory, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RHttpServer * srv;
  RSocketAddress * addr;
  RCryptoCert * cert;
  RCryptoKey * pk;
  rboolean ok;
  rchar host[16];
  ruint i, n, failed, most = 0;

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);

  r_test_oom_install ();
  r_test_oom_max = 1;
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((srv = r_http_server_new (loop)), !=, NULL);
  for (i = 0; i < R_TEST_HTTP_MANY; i++) {
    r_snprintf (host, sizeof (host), "host%u", i);
    n = 0;
    do {
      r_test_oom_arm (n++);
      ok = r_http_server_add_vhost (srv, host, cert, pk);
      failed = r_test_oom_disarm ();
      r_assert_cmpint (ok, ==, failed == 0);
    } while (failed > 0);
    r_assert (!r_http_server_add_vhost (srv, host, cert, pk));
    most = MAX (most, n);
  }
  r_assert_cmpuint (most, >, 3);

  for (i = 0; i < R_TEST_HTTP_MANY; i++) {
    n = 0;
    do {
      r_test_oom_arm (n++);
      ok = r_http_server_add_tls_listen_addr (srv, addr, cert, pk);
      failed = r_test_oom_disarm ();
      r_assert (ok || failed > 0);
    } while (!ok);
  }

  r_http_server_stop (srv, NULL, NULL, NULL);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_http_server_unref (srv);
  r_ev_loop_unref (loop);
  r_test_oom_uninstall ();
  r_socket_address_unref (addr);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
}
RTEST_END;

/* The server is there with all it needs, or not at all. To stop it takes no memory. */
RTEST (rhttpserver, new_out_of_memory, RTEST_FAST)
{
  REvLoop * loop;
  RHttpServer * srv;
  ruint n = 0, failed;

  r_test_oom_install ();
  r_test_oom_max = 1;
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  do {
    r_test_oom_arm (n++);
    srv = r_http_server_new (loop);
    failed = r_test_oom_disarm ();
    r_assert_cmpint (srv != NULL, ==, failed == 0);
    r_assert_cmpuint (r_ref_refcount (loop), ==, failed == 0 ? 2 : 1);
  } while (failed > 0);
  r_assert_cmpuint (n, >, 5);

  r_http_server_unref (srv);
  r_ev_loop_unref (loop);
  r_test_oom_uninstall ();
}
RTEST_END;

static void
r_test_http_server_stopped (rpointer data, RHttpServer * server)
{
  (void) server;
  ((ruint *) data)[0]++;
}

static void
r_test_http_server_stop_notify (rpointer data)
{
  ((ruint *) data)[1]++;
}

RTEST (rhttpserver, stop_out_of_memory, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RHttpServer * srv;
  RSocketAddress * addr, * local;
  ruint i, stopped[2] = { 0, 0 };

  r_test_oom_install ();
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((srv = r_http_server_new (loop)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);

  for (i = 1; i <= 3; i++) {
    r_assert (r_http_server_add_listen_addr (srv, addr));
    r_assert_cmpptr ((local = r_http_server_get_local_address (srv)), !=, NULL);
    r_socket_address_unref (local);

    r_test_oom_arm (0);
    r_assert_cmpuint (r_http_server_stop (srv, r_test_http_server_stopped, stopped,
          r_test_http_server_stop_notify), ==, 0);
    r_test_oom_disarm ();
    r_assert_cmpptr (r_http_server_get_local_address (srv), ==, NULL);
    r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
    r_assert_cmpuint (stopped[0], ==, i);
    r_assert_cmpuint (stopped[1], ==, i);
  }

  r_socket_address_unref (addr);
  r_http_server_unref (srv);
  r_ev_loop_unref (loop);
  r_test_oom_uninstall ();
}
RTEST_END;

/* What a client sends, in two parts, and how many responses that is to get. */
static const struct {
  const rchar * first, * rest;
  ruint responses;
} r_test_http_oom_reqs[] = {
  { "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", NULL, 1 },
  { "GET / HTTP/1.1\r\nHost: 127.", "0.0.1\r\nConnection: close\r\n\r\n", 1 },
  { "GET http://example.org/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    "\r\n\r\nGET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", 2 },
  { "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nTrailer: X\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nbo",
    "\r\n2\r\ndy\r\n0\r\nX: y\r\n\r\nGET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", 2 },
  { "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbo", "dy", 1 },
};
static const ruint r_test_http_oom_max[] = { 1, 8 };

/* The request is all there, and the response frames its body itself. */
static RHttpResponse *
r_test_http_oom_handler (rpointer data, RHttpRequest * req, RSocketAddress * addr, RHttpServer * server)
{
  RHttpResponse * res;
  RBuffer * body;
  rboolean ok;
  (void) data;
  (void) addr;
  (void) server;

  r_assert (!r_http_request_has_header (req, "Transfer-Encoding", -1));
  r_assert (!r_http_request_has_header (req, "Trailer", -1));
  if (r_http_request_get_method (req) == R_HTTP_METHOD_POST) {
    r_assert_cmpint (r_http_request_calc_body_size (req, NULL), ==, 4);
    r_assert_cmpptr ((body = r_http_request_get_body_buffer (req)), !=, NULL);
    r_assert_cmpint (r_buffer_memcmp (body, 0, "body", 4), ==, 0);
    r_buffer_unref (body);
  }

  if ((res = r_http_response_new (req, R_HTTP_STATUS_OK, NULL, NULL, NULL)) == NULL)
    return NULL;
  ok = r_http_response_add_header (res, "Transfer-Encoding", -1, "chunked", -1);
  if ((body = r_buffer_new_dup ("2\r\nok\r\n0\r\n\r\n", 12)) != NULL) {
    ok = r_http_response_set_body_buffer (res, body) == R_HTTP_OK && ok;
    r_buffer_unref (body);
  } else {
    ok = FALSE;
  }
  if (!ok) {
    r_http_response_unref (res);
    res = NULL;
  }
  return res;
}

/* A client gets a response, or loses its connection if there is no memory for that. It isn't
 * left to wait or told that its request is wrong, and the next one gets its response. */
RTEST_LOOP (rhttpserver, accept_out_of_memory, RTEST_FAST | RTEST_SYSTEM, 0,
    R_N_ELEMENTS (r_test_http_oom_max) * R_N_ELEMENTS (r_test_http_oom_reqs))
{
  const rsize idx = __i / R_N_ELEMENTS (r_test_http_oom_max);
  REvLoop * loop;
  RHttpServer * srv;
  RSocketAddress * addr;
  RSocket * client;
  RSocketStatus res;
  rchar buf[1024];
  const rchar * p, * end, * rest;
  rsize size, got;
  rssize off;
  ruint n = 0, i, failed = 1, responses, refused;

  r_test_oom_install ();
  r_test_oom_max = r_test_http_oom_max[__i % R_N_ELEMENTS (r_test_http_oom_max)];
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((srv = r_http_server_new (loop)), !=, NULL);
  r_assert (r_http_server_set_handler (srv, "/", -1, r_test_http_oom_handler, NULL, NULL));
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert (r_http_server_add_listen_addr (srv, addr));
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_http_server_get_local_address (srv)), !=, NULL);

  while (failed > 0) {
    for (i = 0; i < 2; i++) {
      r_assert_cmpptr ((client = r_socket_new (R_SOCKET_FAMILY_IPV4,
              R_SOCKET_TYPE_STREAM, R_SOCKET_PROTOCOL_TCP)), !=, NULL);
      r_assert (r_socket_set_blocking (client, TRUE));
      r_assert_cmpint (r_socket_connect (client, addr), ==, R_SOCKET_OK);
      r_assert_cmpint (r_socket_send (client, (const ruint8 *) r_test_http_oom_reqs[idx].first,
            r_strlen (r_test_http_oom_reqs[idx].first), &size), ==, R_SOCKET_OK);
      r_assert (r_socket_set_blocking (client, FALSE));
      rest = r_test_http_oom_reqs[idx].rest;

      /* The first one is for a client that can't be accepted. */
      if (idx > 0)
        r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
      if (i == 0)
        r_test_oom_arm (n++);
      got = 0;
      do {
        r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
        r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
        if (rest != NULL)
          r_socket_send (client, (const ruint8 *) rest, r_strlen (rest), &size);
        rest = NULL;
        size = 0;
        if ((res = r_socket_receive (client, (ruint8 *) buf + got, sizeof (buf) - got, &size)) == R_SOCKET_OK)
          got += size;
      } while (res == R_SOCKET_WOULD_BLOCK || size > 0);
      if (i == 0)
        failed = r_test_oom_disarm ();

      for (p = buf, responses = refused = 0; p < buf + got; p = end, responses++) {
        end = (off = r_str_idx_of_str (p + 1, (rssize) (buf + got - p - 1), "HTTP/1.1 ", 9)) >= 0 ?
          p + 1 + off : buf + got;
        r_assert_cmpptr (p + 12, <=, end);
        r_assert_cmpmem (p, ==, "HTTP/1.1 ", 9);
        if (r_strncmp (p + 9, "500", 3) == 0)
          refused++;
        else
          r_assert_cmpmem (p + 9, ==, "200", 3);
        r_assert (r_str_idx_of_str (p, (rssize) (end - p), "Transfer-Encoding", 17) < 0 ||
            r_str_idx_of_str (p, (rssize) (end - p), "Content-Length", 14) < 0);
      }
      if (i == 1 || failed == 0) {
        r_assert_cmpuint (refused, ==, 0);
        r_assert_cmpuint (responses, ==, r_test_http_oom_reqs[idx].responses);
      }
      r_socket_unref (client);
    }
  }
  r_assert_cmpuint (n, >, 10);

  r_http_server_stop (srv, NULL, NULL, NULL);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_http_server_unref (srv);
  r_ev_loop_unref (loop);
  r_socket_address_unref (addr);
  r_test_oom_uninstall ();
}
RTEST_END;

/* A client that says nothing is let go, whether or not there is memory for that. */
RTEST (rhttpserver, idle_out_of_memory, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RHttpServer * srv;
  RSocketAddress * addr;
  RSocket * client;
  RSocketStatus res;
  RClockTime end;
  ruint8 buf[16];
  rsize size;
  ruint n = 0, failed;

  r_test_oom_install ();
  r_test_oom_max = 1;
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((srv = r_http_server_new (loop)), !=, NULL);
  r_http_server_set_idle_timeout (srv, R_MSECOND);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert (r_http_server_add_listen_addr (srv, addr));
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_http_server_get_local_address (srv)), !=, NULL);

  do {
    r_assert_cmpptr ((client = r_socket_new (R_SOCKET_FAMILY_IPV4,
            R_SOCKET_TYPE_STREAM, R_SOCKET_PROTOCOL_TCP)), !=, NULL);
    r_assert (r_socket_set_blocking (client, TRUE));
    r_assert_cmpint (r_socket_connect (client, addr), ==, R_SOCKET_OK);
    r_assert (r_socket_set_blocking (client, FALSE));

    r_test_oom_arm (n++);
    end = r_time_get_ts_monotonic () + 2 * R_SECOND;
    do {
      r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
      size = 0;
      res = r_socket_receive (client, buf, sizeof (buf), &size);
    } while (res == R_SOCKET_WOULD_BLOCK && r_time_get_ts_monotonic () < end);
    failed = r_test_oom_disarm ();
    r_assert_cmpint (res, !=, R_SOCKET_WOULD_BLOCK);
    r_assert_cmpuint (size, ==, 0);
    r_socket_unref (client);
  } while (failed > 0);
  r_assert_cmpuint (n, >, 5);

  r_http_server_stop (srv, NULL, NULL, NULL);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_http_server_unref (srv);
  r_ev_loop_unref (loop);
  r_socket_address_unref (addr);
  r_test_oom_uninstall ();
}
RTEST_END;

#ifndef R_OS_WIN32
static RHttpResponse *
r_test_http_addr_handler (rpointer data,
    RHttpRequest * req, RSocketAddress * addr, RHttpServer * server)
{
  (void) server;

  r_assert_cmpptr (addr, !=, NULL);
  (*(ruint *) data)++;
  return r_http_response_new (req, R_HTTP_STATUS_OK, NULL, NULL, NULL);
}

/* Nothing says where the request of a client that has reset its connection came from, so
 * it isn't one for a handler. */
RTEST (rhttpserver, reset_after_request, RTEST_FAST | RTEST_SYSTEM)
{
  static const rchar req[] = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
  REvLoop * loop;
  RHttpServer * srv;
  RSocketAddress * addr;
  RSocket * client, * next;
  rsize size;
  ruint i, handled = 0;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((srv = r_http_server_new (loop)), !=, NULL);
  r_assert (r_http_server_set_handler (srv, "/", -1, r_test_http_addr_handler, &handled, NULL));
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert (r_http_server_add_listen_addr (srv, addr));
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_http_server_get_local_address (srv)), !=, NULL);

  r_assert_cmpptr ((client = r_socket_new (R_SOCKET_FAMILY_IPV4,
          R_SOCKET_TYPE_STREAM, R_SOCKET_PROTOCOL_TCP)), !=, NULL);
  r_assert (r_socket_set_blocking (client, TRUE));
  r_assert_cmpint (r_socket_connect (client, addr), ==, R_SOCKET_OK);
  r_assert_cmpint (r_socket_send (client, (const ruint8 *) req, sizeof (req) - 1, &size), ==, R_SOCKET_OK);
  r_assert (r_socket_set_linger (client, TRUE, 0));
  r_socket_unref (client);

  /* When there is another connection, all of that has arrived. */
  r_assert_cmpptr ((next = r_socket_new (R_SOCKET_FAMILY_IPV4,
          R_SOCKET_TYPE_STREAM, R_SOCKET_PROTOCOL_TCP)), !=, NULL);
  r_assert (r_socket_set_blocking (next, TRUE));
  r_assert_cmpint (r_socket_connect (next, addr), ==, R_SOCKET_OK);
  for (i = 0; i < 10; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
  r_assert_cmpuint (handled, ==, 0);
  r_socket_unref (next);

  r_http_server_stop (srv, NULL, NULL, NULL);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_http_server_unref (srv);
  r_ev_loop_unref (loop);
  r_socket_address_unref (addr);
}
RTEST_END;
#endif

/* A plaintext HTTP request against a TLS listener: the bytes are not a valid
 * TLS record, so the server aborts the connection rather than answering. */
typedef struct {
  REvTCP * tcp;
  RBuffer * resp;
  rboolean got_response;
  rboolean eos;
} RTestPlainClient;

static void
r_test_plain_client_recv (rpointer data, RBuffer * buf, REvTCP * evtcp)
{
  RTestPlainClient * c = data;
  (void) evtcp;

  if (buf == NULL) {
    c->eos = TRUE;
    return;
  }
  r_buffer_append_mem_from_buffer (c->resp, buf);
  if (r_buffer_get_size (c->resp) >= 12 &&
      r_buffer_memcmp (c->resp, 0, "HTTP/1.1 200", 12) == 0)
    c->got_response = TRUE;
}

static void
r_test_plain_client_connected (rpointer data, REvTCP * evtcp, int status)
{
  static const rchar req[] = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
  RTestPlainClient * c = data;
  RBuffer * buf;
  (void) evtcp;

  r_assert_cmpint (status, ==, R_SOCKET_OK);
  r_assert (r_ev_tcp_recv_start (c->tcp, NULL, r_test_plain_client_recv, c, NULL));
  r_assert_cmpptr ((buf = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer) req, sizeof (req) - 1, sizeof (req) - 1, 0, NULL, NULL)),
      !=, NULL);
  r_ev_tcp_send_and_forget (c->tcp, buf);
  r_buffer_unref (buf);
}

RTEST (rhttpserver, https_rejects_plaintext, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RSocketAddress * addr;
  RCryptoCert * cert;
  RCryptoKey * pk;
  RTestPlainClient c = { NULL, NULL, FALSE, FALSE };

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((srv = r_http_server_new (loop)), !=, NULL);
  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);

  r_assert (r_http_server_set_handler (srv, "/", -1,
        r_test_http_simple_status_handler,
        RUINT_TO_POINTER (R_HTTP_STATUS_OK), NULL));
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert (r_http_server_add_tls_listen_addr (srv, addr, cert, pk));
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_http_server_get_local_address (srv)), !=, NULL);

  r_assert_cmpptr ((c.resp = r_buffer_new ()), !=, NULL);
  r_assert_cmpptr ((c.tcp = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_connect (c.tcp, addr,
        r_test_plain_client_connected, &c, NULL), >=, R_SOCKET_OK);

  while (!c.eos)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);

  r_assert (c.eos);                 /* server dropped the connection */
  r_assert (!c.got_response);       /* never answered the plaintext request */

  r_ev_tcp_close (c.tcp, NULL, NULL, NULL);
  r_ev_tcp_unref (c.tcp);
  r_buffer_unref (c.resp);

  r_http_server_stop (srv, NULL, NULL, NULL);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_http_server_unref (srv);
  r_socket_address_unref (addr);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* --- mutual TLS (client certificate verification) ------------------------ */

typedef struct {
  rchar * peer_subject;   /* subject DN the handler saw, or NULL */
  ruint handled;
} RTestMtls;

static RHttpResponse *
r_test_mtls_handler (rpointer data, RHttpRequest * req, RSocketAddress * addr,
    RHttpServer * server)
{
  RTestMtls * m = data;
  RCryptoCert * peer = r_http_server_get_peer_cert (server, req);
  (void) addr;

  m->handled++;
  if (peer != NULL)
    m->peer_subject = r_strdup (r_crypto_x509_cert_subject (peer));
  return r_http_response_new (req, R_HTTP_STATUS_OK, NULL, NULL, NULL);
}

/* A GET from @host, or from an address if that is NULL. */
static const rchar *
r_test_http_get_from (rchar * req, rsize size, const rchar * host)
{
  r_snprintf (req, size, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n",
      host != NULL ? host : "127.0.0.1");
  return req;
}

/* Drive one mutual-TLS attempt on a loopback loop: a server presenting the PKI
 * leaf (chaining to the test root) in client-cert @p mode with @p trust as its
 * store (NULL = none, which exercises the fail-closed path) and @p min_rsa_bits
 * (0 = the default), and a client presenting @p cli_cert_pem / @p cli_key_pem
 * (NULL = no client certificate) and asking for the host @p sni (NULL = none).
 * @p vhost (NULL = none) is added as a virtual host with @p vhost_min_rsa_bits
 * (0 = inherit). Reports whether the GET was answered and the client subject the
 * handler observed. */
static void
r_test_mtls_run_full (RTLSVersion version, RTLSClientCertMode mode, RTrustStore * trust,
    ruint min_rsa_bits, const rchar * vhost, ruint vhost_min_rsa_bits, const rchar * sni,
    const rchar * cli_cert_pem, const rchar * cli_key_pem,
    rboolean * got_response, rchar ** peer_subject)
{
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RCryptoCert * cert;
  RCryptoKey * pk;
  RSocketAddress * addr;
  rchar req[128];
  RTestMtls m = { NULL, 0 };
  RTestTLSClient c = { NULL, NULL, NULL, NULL, NULL, R_TLS_VERSION_UNKNOWN, NULL,
      FALSE, FALSE, R_TLS_VERSION_UNKNOWN, NULL };

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((srv = r_http_server_new (loop)), !=, NULL);
  r_assert (r_http_server_set_handler (srv, "/", -1, r_test_mtls_handler, &m, NULL));

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (rtest_leaf_root_pem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (rtest_leaf_root_key_pem, -1, NULL, 0)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert (r_http_server_add_tls_listen_addr (srv, addr, cert, pk));
  if (vhost != NULL)
    r_assert (r_http_server_add_vhost (srv, vhost, cert, pk));
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
  r_socket_address_unref (addr);

  r_http_server_set_client_cert_mode (srv, mode);
  r_http_server_set_client_trust_store (srv, trust);
  if (min_rsa_bits != 0)
    r_assert (r_http_server_set_client_min_rsa_bits (srv, min_rsa_bits));
  if (vhost_min_rsa_bits != 0)
    r_assert (r_http_server_set_vhost_client_min_rsa_bits (srv, vhost, vhost_min_rsa_bits));

  r_assert_cmpptr ((addr = r_http_server_get_local_address (srv)), !=, NULL);

  r_assert_cmpptr ((c.prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((c.resp = r_buffer_new ()), !=, NULL);
  r_assert_cmpptr ((c.tls = r_tls_client_new (&g_test_tls_client_cbs, &c, NULL)), !=, NULL);
  if (cli_cert_pem != NULL) {
    RCryptoCert * cc = r_pem_parse_cert_from_data (cli_cert_pem, -1);
    RCryptoKey * ck = r_pem_parse_key_from_data (cli_key_pem, -1, NULL, 0);
    r_assert_cmpptr (cc, !=, NULL);
    r_assert_cmpptr (ck, !=, NULL);
    r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_client_set_cert (c.tls, cc, ck));
    r_crypto_key_unref (ck);
    r_crypto_cert_unref (cc);
  }
  if (sni != NULL)
    r_assert_cmpint (r_tls_client_set_server_name (c.tls, sni), ==, R_TLS_ERROR_OK);
  c.req = r_test_http_get_from (req, sizeof (req), sni);
  c.start = version;
  c.loop = loop;
  r_assert_cmpptr ((c.tcp = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_connect (c.tcp, addr,
        r_test_tls_client_connected, &c, NULL), >=, R_SOCKET_OK);

  while (!c.got_response && !c.eos)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);

  *got_response = c.got_response;
  *peer_subject = m.peer_subject;   /* ownership transferred to caller */

  r_ev_tcp_close (c.tcp, NULL, NULL, NULL);
  r_ev_tcp_unref (c.tcp);
  r_tls_client_unref (c.tls);
  r_buffer_unref (c.resp);
  r_prng_unref (c.prng);

  r_http_server_stop (srv, NULL, NULL, NULL);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_http_server_unref (srv);
  r_socket_address_unref (addr);
  r_ev_loop_unref (loop);
}

/* The same with a store that has @p trust_pem anchored (NULL = an empty one), or none
 * at all unless @p configure_store, and the default for the length of RSA keys. */
static void
r_test_mtls_run (RTLSVersion version, RTLSClientCertMode mode, rboolean configure_store,
    const rchar * trust_pem, const rchar * cli_cert_pem, const rchar * cli_key_pem,
    rboolean * got_response, rchar ** peer_subject)
{
  RTrustStore * trust = NULL;

  if (configure_store) {
    r_assert_cmpptr ((trust = r_trust_store_new_certs ()), !=, NULL);
    if (trust_pem != NULL)
      r_assert_cmpint (r_trust_store_add_pem (trust, trust_pem, -1), ==, 1);
  }
  r_test_mtls_run_full (version, mode, trust, 0, NULL, 0, NULL, cli_cert_pem, cli_key_pem,
      got_response, peer_subject);
  if (trust != NULL)
    r_trust_store_unref (trust);
}

/* A trusted client certificate (clientAuth, chains to the anchored root) is
 * accepted under REQUIRE, and the handler sees the verified subject. */
RTEST_LOOP (rhttpserver, mtls_trusted_client, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_https_versions))
{
  rboolean got = FALSE;
  rchar * subject = NULL;

  r_test_mtls_run (r_test_https_versions[__i], R_TLS_CLIENT_CERT_MODE_REQUIRE, TRUE, rtest_root_pem,
      rtest_leaf_clientauth_pem, rtest_leaf_clientauth_key_pem, &got, &subject);

  r_assert (got);
  r_assert_cmpptr (subject, !=, NULL);
  r_assert_cmpstr (subject, ==, "CN=rlib Test Client");
  r_free (subject);
}
RTEST_END;

/* REQUIRE with no client certificate aborts the handshake. */
RTEST_LOOP (rhttpserver, mtls_missing_client_cert, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_https_versions))
{
  rboolean got = FALSE;
  rchar * subject = NULL;

  r_test_mtls_run (r_test_https_versions[__i], R_TLS_CLIENT_CERT_MODE_REQUIRE, TRUE, rtest_root_pem,
      NULL, NULL, &got, &subject);

  r_assert (!got);
  r_assert_cmpptr (subject, ==, NULL);
}
RTEST_END;

/* A client certificate lacking the clientAuth EKU is rejected. */
RTEST_LOOP (rhttpserver, mtls_wrong_eku, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_https_versions))
{
  rboolean got = FALSE;
  rchar * subject = NULL;

  /* leaf_root carries serverAuth, not clientAuth. */
  r_test_mtls_run (r_test_https_versions[__i], R_TLS_CLIENT_CERT_MODE_REQUIRE, TRUE, rtest_root_pem,
      rtest_leaf_root_pem, rtest_leaf_root_key_pem, &got, &subject);

  r_assert (!got);
  r_assert_cmpptr (subject, ==, NULL);
}
RTEST_END;

/* A client certificate that does not chain to the configured anchor is
 * rejected (empty trust store). */
RTEST_LOOP (rhttpserver, mtls_untrusted_client, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_https_versions))
{
  rboolean got = FALSE;
  rchar * subject = NULL;

  r_test_mtls_run (r_test_https_versions[__i], R_TLS_CLIENT_CERT_MODE_REQUIRE, TRUE, NULL,
      rtest_leaf_clientauth_pem, rtest_leaf_clientauth_key_pem, &got, &subject);

  r_assert (!got);
  r_assert_cmpptr (subject, ==, NULL);
}
RTEST_END;

/* REQUEST mode serves a client that presents no certificate (unauthenticated);
 * the handler sees no peer certificate. */
RTEST_LOOP (rhttpserver, mtls_request_optional, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_https_versions))
{
  rboolean got = FALSE;
  rchar * subject = NULL;

  r_test_mtls_run (r_test_https_versions[__i], R_TLS_CLIENT_CERT_MODE_REQUEST, TRUE, rtest_root_pem,
      NULL, NULL, &got, &subject);

  r_assert (got);
  r_assert_cmpptr (subject, ==, NULL);
}
RTEST_END;

/* REQUEST mode with a trusted client certificate: the connection is served and
 * the handler sees the verified peer certificate. */
RTEST_LOOP (rhttpserver, mtls_request_with_cert, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_https_versions))
{
  rboolean got = FALSE;
  rchar * subject = NULL;

  r_test_mtls_run (r_test_https_versions[__i], R_TLS_CLIENT_CERT_MODE_REQUEST, TRUE, rtest_root_pem,
      rtest_leaf_clientauth_pem, rtest_leaf_clientauth_key_pem, &got, &subject);

  r_assert (got);
  r_assert_cmpptr (subject, !=, NULL);
  r_assert_cmpstr (subject, ==, "CN=rlib Test Client");
  r_free (subject);
}
RTEST_END;

/* REQUIRE with no trust store configured fails closed: a presented, otherwise
 * valid client certificate is rejected because nothing anchors it. */
RTEST_LOOP (rhttpserver, mtls_require_no_trust_store, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_https_versions))
{
  rboolean got = FALSE;
  rchar * subject = NULL;

  r_test_mtls_run (r_test_https_versions[__i], R_TLS_CLIENT_CERT_MODE_REQUIRE, FALSE, NULL,
      rtest_leaf_clientauth_pem, rtest_leaf_clientauth_key_pem, &got, &subject);

  r_assert (!got);
  r_assert_cmpptr (subject, ==, NULL);
}
RTEST_END;

/* A client with a 1024-bit key, whose certificate is pinned or not, at a server with
 * the virtual host "localhost". */
static const struct {
  RTLSVersion version;
  ruint bits, vhost_bits;
  const rchar * sni;
  rboolean pin, got;
} r_test_mtls_min_rsa_bits[] = {
  { R_TLS_VERSION_TLS_1_2, 0, 0, NULL, TRUE, FALSE },
  { R_TLS_VERSION_TLS_1_2, 0, 0, "localhost", TRUE, FALSE },
  { R_TLS_VERSION_TLS_1_2, 1024, 0, NULL, TRUE, TRUE },
  { R_TLS_VERSION_TLS_1_2, 1024, 0, "localhost", TRUE, TRUE },
  { R_TLS_VERSION_TLS_1_2, 1024, 0, NULL, FALSE, FALSE },
  { R_TLS_VERSION_TLS_1_2, 0, 1024, "localhost", TRUE, TRUE },
  { R_TLS_VERSION_TLS_1_2, 0, 1024, "localhost", FALSE, FALSE },
  { R_TLS_VERSION_TLS_1_2, 0, 1024, NULL, TRUE, FALSE },
  { R_TLS_VERSION_TLS_1_2, 0, 1024, "unknown.host", TRUE, FALSE },
  { R_TLS_VERSION_TLS_1_2, 1024, 2048, "localhost", TRUE, FALSE },
  { R_TLS_VERSION_TLS_1_2, 1024, 2048, NULL, TRUE, TRUE },
  { R_TLS_VERSION_TLS_1_3, 0, 0, NULL, TRUE, FALSE },
  { R_TLS_VERSION_TLS_1_3, 0, 0, "localhost", TRUE, FALSE },
  { R_TLS_VERSION_TLS_1_3, 1024, 0, NULL, TRUE, TRUE },
  { R_TLS_VERSION_TLS_1_3, 1024, 0, "localhost", TRUE, TRUE },
  { R_TLS_VERSION_TLS_1_3, 1024, 0, NULL, FALSE, FALSE },
  { R_TLS_VERSION_TLS_1_3, 0, 1024, "localhost", TRUE, TRUE },
  { R_TLS_VERSION_TLS_1_3, 0, 1024, "localhost", FALSE, FALSE },
  { R_TLS_VERSION_TLS_1_3, 0, 1024, NULL, TRUE, FALSE },
  { R_TLS_VERSION_TLS_1_3, 0, 1024, "unknown.host", TRUE, FALSE },
  { R_TLS_VERSION_TLS_1_3, 1024, 2048, "localhost", TRUE, FALSE },
  { R_TLS_VERSION_TLS_1_3, 1024, 2048, NULL, TRUE, TRUE },
};

RTEST_LOOP (rhttpserver, mtls_min_rsa_bits, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_mtls_min_rsa_bits))
{
  RTrustStore * trust;
  RCryptoCert * cert;
  rboolean got = FALSE;
  rchar * subject = NULL;

  r_assert_cmpptr ((trust = r_trust_store_new_pinned_spki ()), !=, NULL);
  if (r_test_mtls_min_rsa_bits[__i].pin) {
    r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem_rsa1024, -1)), !=, NULL);
    r_assert (r_trust_store_pin_cert_spki (trust, cert));
    r_crypto_cert_unref (cert);
  }

  r_test_mtls_run_full (r_test_mtls_min_rsa_bits[__i].version, R_TLS_CLIENT_CERT_MODE_REQUIRE,
      trust, r_test_mtls_min_rsa_bits[__i].bits, "localhost",
      r_test_mtls_min_rsa_bits[__i].vhost_bits, r_test_mtls_min_rsa_bits[__i].sni,
      testcertpem_rsa1024, testpkpem_rsa1024, &got, &subject);
  r_trust_store_unref (trust);

  r_assert_cmpint (got, ==, r_test_mtls_min_rsa_bits[__i].got);
  r_assert_cmpstr (subject, ==, got ? "CN=rlib weak rsa test" : NULL);
  r_free (subject);
}
RTEST_END;

RTEST (rhttpserver, min_rsa_bits_args, RTEST_FAST)
{
  REvLoop * loop;
  RHttpServer * srv;
  RCryptoCert * cert;
  RCryptoKey * pk;

  r_assert (!r_http_server_set_client_min_rsa_bits (NULL, 2048));
  r_assert_cmpuint (r_http_server_get_client_min_rsa_bits (NULL), ==, 0);
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((srv = r_http_server_new (loop)), !=, NULL);
  r_assert (!r_http_server_set_client_min_rsa_bits (srv, 0));
  r_assert (!r_http_server_set_client_min_rsa_bits (srv, R_TLS_MIN_RSA_BITS_LOWEST - 1));
  r_assert_cmpuint (r_http_server_get_client_min_rsa_bits (srv), ==, R_TLS_MIN_RSA_BITS_DEFAULT);
  r_assert (r_http_server_set_client_min_rsa_bits (srv, R_TLS_MIN_RSA_BITS_LOWEST));
  r_assert_cmpuint (r_http_server_get_client_min_rsa_bits (srv), ==, R_TLS_MIN_RSA_BITS_LOWEST);

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (rtest_leaf_root_pem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (rtest_leaf_root_key_pem, -1, NULL, 0)), !=, NULL);
  r_assert (r_http_server_add_vhost (srv, "localhost", cert, pk));
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
  r_assert (!r_http_server_set_vhost_client_min_rsa_bits (NULL, "localhost", 2048));
  r_assert (!r_http_server_set_vhost_client_min_rsa_bits (srv, NULL, 2048));
  r_assert (!r_http_server_set_vhost_client_min_rsa_bits (srv, "unknown.host", 2048));
  r_assert (!r_http_server_set_vhost_client_min_rsa_bits (srv, "localhost", 0));
  r_assert (!r_http_server_set_vhost_client_min_rsa_bits (srv, "localhost", R_TLS_MIN_RSA_BITS_LOWEST - 1));
  r_assert (r_http_server_set_vhost_client_min_rsa_bits (srv, "LOCALHOST", R_TLS_MIN_RSA_BITS_LOWEST));
  r_http_server_unref (srv);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* Send @req, which has to end the connection, to a server with SNI virtual hosts. The
 * default listener serves CN=rlib (client-cert NONE); the vhosts "localhost",
 * "open.example.com" and the wildcard "*.example.com" serve the CN=localhost PKI leaf, but
 * the wildcard additionally REQUIREs a client cert anchored at the test root. Reports the status codes
 * of the responses, the server cert the client saw, and the client subject the handler
 * observed. Returns how many requests that one got. */
static ruint
r_test_vhost_run_full (RTLSVersion version, RTLSClientCertMode server_mode, const rchar * sni,
    const rchar * req, const rchar * cli_cert_pem, const rchar * cli_key_pem,
    rchar * statuses, rsize size, rchar ** server_subject, rchar ** client_subject)
{
  rchar answer[1024];
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RTrustStore * trust;
  RCryptoCert * cert, * peer;
  RCryptoKey * pk;
  RSocketAddress * addr;
  RTestMtls m = { NULL, 0 };
  RTestTLSClient c = { NULL, NULL, NULL, NULL, NULL, R_TLS_VERSION_UNKNOWN, NULL,
      FALSE, FALSE, R_TLS_VERSION_UNKNOWN, NULL };

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((srv = r_http_server_new (loop)), !=, NULL);
  r_assert (r_http_server_set_handler (srv, "/", -1, r_test_mtls_handler, &m, NULL));

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert (r_http_server_add_tls_listen_addr (srv, addr, cert, pk));
  r_socket_address_unref (addr);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (rtest_leaf_root_pem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (rtest_leaf_root_key_pem, -1, NULL, 0)), !=, NULL);
  r_assert (r_http_server_add_vhost (srv, "localhost", cert, pk));
  r_assert (r_http_server_add_vhost (srv, "*.example.com", cert, pk));
  r_assert (r_http_server_add_vhost (srv, "open.example.com", cert, pk));
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);

  r_assert_cmpptr ((trust = r_trust_store_new_certs ()), !=, NULL);
  r_assert_cmpint (r_trust_store_add_pem (trust, rtest_root_pem, -1), ==, 1);
  /* whole-server policy: the "localhost" vhost (no per-vhost mTLS) inherits it */
  r_http_server_set_client_cert_mode (srv, server_mode);
  if (server_mode != R_TLS_CLIENT_CERT_MODE_NONE)
    r_http_server_set_client_trust_store (srv, trust);
  /* the wildcard vhost overrides with its own REQUIRE + trust */
  r_assert (r_http_server_set_vhost_client_cert_mode (srv, "*.example.com",
        R_TLS_CLIENT_CERT_MODE_REQUIRE));
  r_assert (r_http_server_set_vhost_client_trust_store (srv, "*.example.com", trust));
  r_trust_store_unref (trust);

  r_assert_cmpptr ((addr = r_http_server_get_local_address (srv)), !=, NULL);

  r_assert_cmpptr ((c.prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((c.resp = r_buffer_new ()), !=, NULL);
  r_assert_cmpptr ((c.tls = r_tls_client_new (&g_test_tls_client_cbs, &c, NULL)), !=, NULL);
  if (sni != NULL)
    r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_client_set_server_name (c.tls, sni));
  if (cli_cert_pem != NULL) {
    RCryptoCert * cc = r_pem_parse_cert_from_data (cli_cert_pem, -1);
    RCryptoKey * ck = r_pem_parse_key_from_data (cli_key_pem, -1, NULL, 0);
    r_assert_cmpptr (cc, !=, NULL);
    r_assert_cmpptr (ck, !=, NULL);
    r_assert_cmpint (R_TLS_ERROR_OK, ==, r_tls_client_set_cert (c.tls, cc, ck));
    r_crypto_key_unref (ck);
    r_crypto_cert_unref (cc);
  }
  c.req = req;
  c.start = version;
  c.loop = loop;
  r_assert_cmpptr ((c.tcp = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_connect (c.tcp, addr,
        r_test_tls_client_connected, &c, NULL), >=, R_SOCKET_OK);

  while (!c.eos)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);

  r_assert_cmpuint (r_buffer_get_size (c.resp), <, sizeof (answer));
  answer[r_buffer_extract (c.resp, 0, answer, sizeof (answer) - 1)] = 0;
  r_test_http_statuses (answer, statuses, size);
  *client_subject = m.peer_subject;   /* ownership transferred to caller */
  *server_subject = ((peer = r_tls_client_get_peer_cert (c.tls)) != NULL) ?
      r_strdup (r_crypto_x509_cert_subject (peer)) : NULL;

  r_ev_tcp_close (c.tcp, NULL, NULL, NULL);
  r_ev_tcp_unref (c.tcp);
  r_tls_client_unref (c.tls);
  r_buffer_unref (c.resp);
  r_prng_unref (c.prng);

  r_http_server_stop (srv, NULL, NULL, NULL);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_http_server_unref (srv);
  r_socket_address_unref (addr);
  r_ev_loop_unref (loop);

  return m.handled;
}

/* The same with a GET from the host of the SNI, and whether that was answered. */
static void
r_test_vhost_run (RTLSVersion version, RTLSClientCertMode server_mode, const rchar * sni,
    const rchar * cli_cert_pem, const rchar * cli_key_pem,
    rboolean * got_response, rchar ** server_subject, rchar ** client_subject)
{
  rchar req[128], statuses[16];

  r_test_vhost_run_full (version, server_mode, sni, r_test_http_get_from (req, sizeof (req), sni),
      cli_cert_pem, cli_key_pem, statuses, sizeof (statuses), server_subject, client_subject);
  *got_response = r_strcmp (statuses, "200,") == 0;
}

/* SNI matching an exact vhost selects that vhost's certificate. */
RTEST_LOOP (rhttpserver, vhost_sni_exact, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_https_versions))
{
  rboolean got = FALSE; rchar * srv = NULL, * cli = NULL;
  r_test_vhost_run (r_test_https_versions[__i], R_TLS_CLIENT_CERT_MODE_NONE, "localhost", NULL, NULL, &got, &srv, &cli);
  r_assert (got);
  r_assert_cmpstr (srv, ==, "CN=localhost");
  r_assert_cmpptr (cli, ==, NULL);   /* this vhost requests no client cert */
  r_free (srv); r_free (cli);
}
RTEST_END;

/* SNI matching no vhost falls back to the listener certificate. */
RTEST_LOOP (rhttpserver, vhost_sni_fallback, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_https_versions))
{
  rboolean got = FALSE; rchar * srv = NULL, * cli = NULL;
  r_test_vhost_run (r_test_https_versions[__i], R_TLS_CLIENT_CERT_MODE_NONE, "unknown.host", NULL, NULL, &got, &srv, &cli);
  r_assert (got);
  r_assert_cmpstr (srv, ==, "CN=rlib");
  r_free (srv); r_free (cli);
}
RTEST_END;

/* No SNI uses the listener certificate and the whole-server (NONE) policy. */
RTEST_LOOP (rhttpserver, vhost_no_sni_default, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_https_versions))
{
  rboolean got = FALSE; rchar * srv = NULL, * cli = NULL;
  r_test_vhost_run (r_test_https_versions[__i], R_TLS_CLIENT_CERT_MODE_NONE, NULL, NULL, NULL, &got, &srv, &cli);
  r_assert (got);
  r_assert_cmpstr (srv, ==, "CN=rlib");
  r_free (srv); r_free (cli);
}
RTEST_END;

/* A wildcard vhost is matched and enforces its own REQUIRE policy: a trusted
 * client certificate is accepted and reaches the handler. */
RTEST_LOOP (rhttpserver, vhost_wildcard_mtls_trusted, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_https_versions))
{
  rboolean got = FALSE; rchar * srv = NULL, * cli = NULL;
  r_test_vhost_run (r_test_https_versions[__i], R_TLS_CLIENT_CERT_MODE_NONE, "api.example.com", rtest_leaf_clientauth_pem,
      rtest_leaf_clientauth_key_pem, &got, &srv, &cli);
  r_assert (got);
  r_assert_cmpstr (srv, ==, "CN=localhost");
  r_assert_cmpstr (cli, ==, "CN=rlib Test Client");
  r_free (srv); r_free (cli);
}
RTEST_END;

/* The wildcard vhost REQUIREs a client cert, so a connection without one fails
 * even though the default listener policy is NONE. */
RTEST_LOOP (rhttpserver, vhost_wildcard_mtls_missing_cert, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_https_versions))
{
  rboolean got = FALSE; rchar * srv = NULL, * cli = NULL;
  r_test_vhost_run (r_test_https_versions[__i], R_TLS_CLIENT_CERT_MODE_NONE, "api.example.com", NULL, NULL, &got, &srv, &cli);
  r_assert (!got);
  r_assert_cmpptr (cli, ==, NULL);
  r_free (srv); r_free (cli);
}
RTEST_END;

/* A vhost with no per-vhost mTLS inherits the whole-server REQUIRE + trust:
 * a trusted client cert is required and reaches the handler. (The old
 * NONE-default would have requested no cert -> the handler would see none.) */
RTEST_LOOP (rhttpserver, vhost_inherits_whole_server_mtls, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_https_versions))
{
  rboolean got = FALSE; rchar * srv = NULL, * cli = NULL;
  r_test_vhost_run (r_test_https_versions[__i], R_TLS_CLIENT_CERT_MODE_REQUIRE, "localhost",
      rtest_leaf_clientauth_pem, rtest_leaf_clientauth_key_pem, &got, &srv, &cli);
  r_assert (got);
  r_assert_cmpstr (srv, ==, "CN=localhost");
  r_assert_cmpstr (cli, ==, "CN=rlib Test Client");
  r_free (srv); r_free (cli);
}
RTEST_END;

/* The inherited REQUIRE is enforced: a connection to that vhost without a client
 * certificate is rejected. */
RTEST_LOOP (rhttpserver, vhost_inherits_require_rejects_no_cert, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_https_versions))
{
  rboolean got = FALSE; rchar * srv = NULL, * cli = NULL;
  r_test_vhost_run (r_test_https_versions[__i], R_TLS_CLIENT_CERT_MODE_REQUIRE, "localhost", NULL, NULL,
      &got, &srv, &cli);
  r_assert (!got);
  r_assert_cmpptr (cli, ==, NULL);
  r_free (srv); r_free (cli);
}
RTEST_END;

/* Vhost host names are case-insensitive: a case-variant is a duplicate, and the
 * config setters find a vhost regardless of case. */
RTEST (rhttpserver, vhost_host_case_insensitive, RTEST_FAST)
{
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RCryptoCert * cert;
  RCryptoKey * pk;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);
  r_assert_cmpptr ((srv = r_http_server_new (loop)), !=, NULL);
  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (rtest_leaf_root_pem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (rtest_leaf_root_key_pem, -1, NULL, 0)), !=, NULL);

  r_assert (r_http_server_add_vhost (srv, "Example.com", cert, pk));
  r_assert (!r_http_server_add_vhost (srv, "example.COM", cert, pk)); /* dup */
  r_assert (r_http_server_set_vhost_client_cert_mode (srv, "EXAMPLE.com",
        R_TLS_CLIENT_CERT_MODE_REQUIRE));                             /* found */
  r_assert (!r_http_server_set_vhost_client_cert_mode (srv, "other.com",
        R_TLS_CLIENT_CERT_MODE_REQUIRE));                            /* absent */

  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
  r_http_server_unref (srv);
  r_ev_loop_unref (loop);
}
RTEST_END;

#define R_TEST_CLOSE "\r\nConnection: close\r\n\r\n"

/* What a client gets that has the SNI's vhost, and with that no client certificate or, for
 * api.example.com, a good one. */
static const struct { const rchar * sni, * req, * statuses; ruint handled; } r_test_vhost_hosts[] = {
  { "localhost", "GET / HTTP/1.1\r\nHost: LocalHost" R_TEST_CLOSE, "200,", 1 },
  { "localhost", "GET / HTTP/1.1\r\nHost: localhost:8443" R_TEST_CLOSE, "200,", 1 },
  { "localhost", "GET / HTTP/1.1\r\nHost: localhost.:8443" R_TEST_CLOSE, "200,", 1 },
  { "localhost", "GET https://localhost:8443/ HTTP/1.1\r\nHost: localhost:8443" R_TEST_CLOSE, "200,", 1 },
  { "localhost", "GET / HTTP/1.1\r\nHost: l%6Fcalhost" R_TEST_CLOSE, "200,", 1 },
  /* another vhost, in every place and spelling */
  { "localhost", "GET / HTTP/1.1\r\nHost: api.example.com" R_TEST_CLOSE, "421,", 0 },
  { "localhost", "GET / HTTP/1.1\r\nHost: API.Example.com.:443" R_TEST_CLOSE, "421,", 0 },
  { "localhost", "GET / HTTP/1.0\r\nHost: api.example.com" R_TEST_CLOSE, "421,", 0 },
  { "localhost", "GET https://api.example.com/ HTTP/1.1\r\nHost: localhost" R_TEST_CLOSE, "421,", 0 },
  { "localhost", "GET https://localhost/ HTTP/1.1\r\nHost: api.example.com" R_TEST_CLOSE, "421,", 0 },
  { "localhost", "OPTIONS * HTTP/1.1\r\nHost: api.example.com" R_TEST_CLOSE, "421,", 0 },
  { "localhost", "GET / HTTP/1.1\r\nHost: api%2Eexample.com" R_TEST_CLOSE, "421,", 0 },
  { "localhost", "GET https://api%2Eexample.com/ HTTP/1.1\r\nHost: localhost" R_TEST_CLOSE, "421,", 0 },
  /* the listener's own policy may be the stricter one, too */
  { "localhost", "GET / HTTP/1.1\r\nHost: unknown.host" R_TEST_CLOSE, "421,", 0 },
  { "localhost", "GET / HTTP/1.1\r\nHost: [::1]:443" R_TEST_CLOSE, "421,", 0 },
  { "localhost", "GET https://[::1]/ HTTP/1.1\r\nHost: localhost" R_TEST_CLOSE, "421,", 0 },
  { "localhost", "GET / HTTP/1.0" R_TEST_CLOSE, "421,", 0 },
  { "localhost", "GET https://localhost/ HTTP/1.0\r\nHost:" R_TEST_CLOSE, "421,", 0 },
  /* on a connection that was good so far, and before the body comes */
  { "localhost", "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
      "GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n", "200,421,", 1 },
  { "localhost", "POST / HTTP/1.1\r\nHost: api.example.com\r\nExpect: 100-continue\r\n"
      "Content-Length: 4\r\n\r\n", "421,", 0 },
  /* no vhost */
  { NULL, "GET / HTTP/1.1\r\nHost: [::1]:443" R_TEST_CLOSE, "200,", 1 },
  { NULL, "GET / HTTP/1.0" R_TEST_CLOSE, "200,", 1 },
  { NULL, "GET / HTTP/1.1\r\nHost: localhost" R_TEST_CLOSE, "421,", 0 },
  { "unknown.host", "GET / HTTP/1.1\r\nHost: other.host" R_TEST_CLOSE, "200,", 1 },
  { "unknown.host", "GET / HTTP/1.1\r\nHost: api.example.com" R_TEST_CLOSE, "421,", 0 },
  { "unknown.host", "GET / HTTP/1.1\r\nHost: api%2Eexample.com" R_TEST_CLOSE, "421,", 0 },
  { "unknown.host", "GET https://other.host/ HTTP/1.1\r\nHost: api%2Eexample.com" R_TEST_CLOSE, "421,", 0 },
  { "unknown.host", "GET / HTTP/1.1\r\nHost: api.example.com%3A443" R_TEST_CLOSE, "400,", 0 },
  /* one with a client certificate */
  { "api.example.com", "GET / HTTP/1.1\r\nHost: www.example.com" R_TEST_CLOSE, "200,", 1 },
  { "api.example.com", "GET / HTTP/1.1\r\nHost: localhost" R_TEST_CLOSE, "421,", 0 },
  { "api.example.com", "GET / HTTP/1.1\r\nHost: example.com" R_TEST_CLOSE, "421,", 0 },
  /* a name that the wildcard would do for */
  { "open.example.com", "GET / HTTP/1.1\r\nHost: open.example.com" R_TEST_CLOSE, "200,", 1 },
  { "open.example.com", "GET / HTTP/1.1\r\nHost: api.example.com" R_TEST_CLOSE, "421,", 0 },
  { "api.example.com", "GET / HTTP/1.1\r\nHost: open.example.com" R_TEST_CLOSE, "421,", 0 },
};

/* The client has only met the client-cert policy of the vhost that its SNI selected, so
 * that one is all it can ask for (RFC 9110 7.4). */
RTEST_LOOP (rhttpserver, vhost_host_of_request, RTEST_FAST | RTEST_SYSTEM, 0,
    R_N_ELEMENTS (r_test_https_versions) * R_N_ELEMENTS (r_test_vhost_hosts))
{
  const rsize idx = __i / R_N_ELEMENTS (r_test_https_versions);
  rchar statuses[16], * srv = NULL, * cli = NULL;
  rboolean mutual = r_strcmp (r_test_vhost_hosts[idx].sni, "api.example.com") == 0;
  ruint handled;

  handled = r_test_vhost_run_full (r_test_https_versions[__i % R_N_ELEMENTS (r_test_https_versions)],
      R_TLS_CLIENT_CERT_MODE_NONE, r_test_vhost_hosts[idx].sni, r_test_vhost_hosts[idx].req,
      mutual ? rtest_leaf_clientauth_pem : NULL, mutual ? rtest_leaf_clientauth_key_pem : NULL,
      statuses, sizeof (statuses), &srv, &cli);
  r_assert_cmpstr (statuses, ==, r_test_vhost_hosts[idx].statuses);
  r_assert_cmpuint (handled, ==, r_test_vhost_hosts[idx].handled);
  r_free (srv); r_free (cli);
}
RTEST_END;

/* A vhost can restrict its cipher suites: a client whose SNI selects it
 * negotiates from that list (a static-RSA suite here) rather than the ECDHE
 * default the listener would otherwise pick. */
RTEST (rhttpserver, vhost_cipher_suites, RTEST_FAST | RTEST_SYSTEM)
{
  static const RTLSCipherSuite only[] = { R_TLS_CS_RSA_WITH_AES_128_GCM_SHA256 };
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RSocketAddress * addr;
  RCryptoCert * cert;
  RCryptoKey * pk;
  RTestTLSClient c = { NULL, NULL, NULL, NULL, NULL, R_TLS_VERSION_UNKNOWN, NULL,
      FALSE, FALSE, R_TLS_VERSION_UNKNOWN, NULL };

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((srv = r_http_server_new (loop)), !=, NULL);
  r_assert (r_http_server_set_handler (srv, "/", -1,
        r_test_http_simple_status_handler, RUINT_TO_POINTER (R_HTTP_STATUS_OK), NULL));

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert (r_http_server_add_tls_listen_addr (srv, addr, cert, pk));
  r_socket_address_unref (addr);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (rtest_leaf_root_pem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (rtest_leaf_root_key_pem, -1, NULL, 0)), !=, NULL);
  r_assert (r_http_server_add_vhost (srv, "static.example.com", cert, pk));
  r_assert (r_http_server_set_vhost_cipher_suites (srv, "static.example.com",
        only, R_N_ELEMENTS (only)));
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);

  r_assert_cmpptr ((addr = r_http_server_get_local_address (srv)), !=, NULL);

  r_assert_cmpptr ((c.prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((c.resp = r_buffer_new ()), !=, NULL);
  r_assert_cmpptr ((c.tls = r_tls_client_new (&g_test_tls_client_cbs, &c, NULL)), !=, NULL);
  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_client_set_server_name (c.tls, "static.example.com"));
  c.req = "GET / HTTP/1.1\r\nHost: static.example.com\r\nConnection: close\r\n\r\n";
  c.loop = loop;
  r_assert_cmpptr ((c.tcp = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_connect (c.tcp, addr,
        r_test_tls_client_connected, &c, NULL), >=, R_SOCKET_OK);

  while (!c.got_response && !c.eos)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);

  r_assert (c.got_response);
  r_assert_cmpptr (c.cipher, !=, NULL);
  /* The default would be ECDHE-first; the vhost restricted it to static RSA. */
  r_assert_cmpint (c.cipher->key_exchange, ==, R_KEY_EXCHANGE_RSA);

  r_ev_tcp_close (c.tcp, NULL, NULL, NULL);
  r_ev_tcp_unref (c.tcp);
  r_tls_client_unref (c.tls);
  r_buffer_unref (c.resp);
  r_prng_unref (c.prng);
  r_http_server_stop (srv, NULL, NULL, NULL);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_http_server_unref (srv);
  r_socket_address_unref (addr);
  r_ev_loop_unref (loop);
}
RTEST_END;

typedef struct {
  RHttpRequest * other;     /* a request that is not the one being handled */
  rboolean null_for_req;    /* get_peer_cert (server, req) was NULL */
  rboolean null_for_other;  /* get_peer_cert (server, other) was NULL */
} RTestPeerCertNull;

static RHttpResponse *
r_test_peer_cert_null_handler (rpointer data, RHttpRequest * req,
    RSocketAddress * addr, RHttpServer * server)
{
  RTestPeerCertNull * p = data;
  (void) addr;

  /* An injected request never carries a peer certificate, and a request other
   * than the one in flight must not borrow this handler's (absent) cert. */
  p->null_for_req = r_http_server_get_peer_cert (server, req) == NULL;
  p->null_for_other = r_http_server_get_peer_cert (server, p->other) == NULL;
  return r_http_response_new (req, R_HTTP_STATUS_OK, NULL, NULL, NULL);
}

/* r_http_server_get_peer_cert returns NULL outside any handler, and inside a
 * handler for both an injected (certificate-less) request and a mismatched
 * request handle. */
RTEST (rhttpserver, get_peer_cert_null, RTEST_FAST)
{
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RHttpRequest * req, * other;
  RHttpResponse * res = NULL;
  RTestPeerCertNull p = { NULL, FALSE, FALSE };

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((srv = r_http_server_new (loop)), !=, NULL);

  /* Called outside any handler: no request is in flight. */
  r_assert_cmpptr ((other = r_http_request_new (R_HTTP_METHOD_GET,
          "http://example.org", NULL, NULL)), !=, NULL);
  r_assert_cmpptr (r_http_server_get_peer_cert (srv, other), ==, NULL);

  p.other = other;
  r_assert (r_http_server_set_handler (srv, "/", -1,
        r_test_peer_cert_null_handler, &p, NULL));

  r_assert_cmpptr ((req = r_http_request_new (R_HTTP_METHOD_GET,
          "http://example.org", NULL, NULL)), !=, NULL);
  r_assert (r_http_server_process_request (srv, req, NULL,
        r_test_http_response_ready, &res, NULL));
  r_http_request_unref (req);

  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_assert_cmpptr (res, !=, NULL);
  r_assert (p.null_for_req);
  r_assert (p.null_for_other);

  r_http_response_unref (res);
  r_http_request_unref (other);
  r_http_server_unref (srv);
  r_ev_loop_unref (loop);
}
RTEST_END;

static RHttpResponse *
r_test_http_counting_handler (rpointer data, RHttpRequest * req, RSocketAddress * addr,
    RHttpServer * server)
{
  (void) addr;
  (void) server;
  (*(ruint *) data)++;
  return r_http_response_new (req, R_HTTP_STATUS_OK, NULL, NULL, NULL);
}

static void
r_test_http_loop_freed (rpointer data, rpointer loop)
{
  (void) loop;
  *(rboolean *) data = TRUE;
}

/* A client that has left when its response is ready doesn't stay around. It would keep
 * the server, and that the loop. */
RTEST (rhttpserver, client_leaves_before_response, RTEST_FAST | RTEST_SYSTEM)
{
  static const rchar req[] = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
  REvLoop * loop;
  RHttpServer * srv;
  RSocketAddress * addr;
  RSocket * s;
  ruint handled = 0;
  rboolean freed = FALSE;
  rsize n;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr (r_ref_weak_ref (loop, r_test_http_loop_freed, &freed), !=, NULL);
  r_assert_cmpptr ((srv = r_http_server_new (loop)), !=, NULL);
  r_assert (r_http_server_set_handler (srv, "/", -1, r_test_http_counting_handler, &handled, NULL));
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert (r_http_server_add_listen_addr (srv, addr));
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_http_server_get_local_address (srv)), !=, NULL);

  r_assert_cmpptr ((s = r_socket_new (R_SOCKET_FAMILY_IPV4, R_SOCKET_TYPE_STREAM,
          R_SOCKET_PROTOCOL_TCP)), !=, NULL);
  r_socket_set_blocking (s, TRUE);
  r_assert_cmpint (r_socket_connect (s, addr), ==, R_SOCKET_OK);
  r_assert_cmpint (r_socket_send (s, (const ruint8 *) req, sizeof (req) - 1, &n), ==, R_SOCKET_OK);
  r_socket_close (s);
  r_socket_unref (s);
  r_socket_address_unref (addr);
  while (handled == 0)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);

  r_http_server_stop (srv, NULL, NULL, NULL);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_http_server_unref (srv);
  r_ev_loop_unref (loop);
  r_assert (freed);
}
RTEST_END;

/* As many MiB as @data says, or 4. */
static RHttpResponse *
r_test_http_large_handler (rpointer data, RHttpRequest * req, RSocketAddress * addr,
    RHttpServer * server)
{
  RHttpResponse * res;
  RBuffer * body;
  rsize size = (data != NULL ? RPOINTER_TO_SIZE (data) : 4) << 20;
  (void) addr;
  (void) server;

  if ((body = r_buffer_new_take (r_malloc0 (size), size)) == NULL)
    return NULL;
  if ((res = r_http_response_new (req, R_HTTP_STATUS_OK, NULL, NULL, NULL)) != NULL)
    r_http_response_set_body_buffer (res, body);
  r_buffer_unref (body);
  return res;
}

static const struct {
  const rchar * request;
  ruint count;
  rsize open;       /* connections that are certainly there at the end */
} r_test_http_stalled[] = {
  /* Several responses, as a system may take a single one whatever its size. */
  { "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", 8, 1 },
  /* The connection is being closed after what the client doesn't read. */
  { "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", 1, 0 },
};

/* A client that doesn't read its response can't hold up a stop. */
RTEST_LOOP (rhttpserver, stop_with_stalled_client, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_http_stalled))
{
  const rchar * req = r_test_http_stalled[__i].request;
  REvLoop * loop;
  RHttpServer * srv;
  RSocketAddress * addr;
  RSocket * s;
  ruint8 b;
  rsize n;
  ruint i;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((srv = r_http_server_new (loop)), !=, NULL);
  r_assert (r_http_server_set_handler (srv, "/", -1, r_test_http_large_handler, NULL, NULL));
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert (r_http_server_add_listen_addr (srv, addr));
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_http_server_get_local_address (srv)), !=, NULL);

  r_assert_cmpptr ((s = r_socket_new (R_SOCKET_FAMILY_IPV4, R_SOCKET_TYPE_STREAM,
          R_SOCKET_PROTOCOL_TCP)), !=, NULL);
  r_socket_set_blocking (s, TRUE);
  r_assert_cmpint (r_socket_connect (s, addr), ==, R_SOCKET_OK);
  for (i = 0; i < r_test_http_stalled[__i].count; i++)
    r_assert_cmpint (r_socket_send (s, (const ruint8 *) req, r_strlen (req), &n), ==, R_SOCKET_OK);
  r_socket_set_blocking (s, FALSE);
  do
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
  while (r_socket_receive (s, &b, 1, &n) == R_SOCKET_WOULD_BLOCK);
  for (i = 0; i < 20; i++) {
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
    r_thread_usleep (R_USEC_PER_SEC / 1000);
  }

  r_assert_cmpuint (r_http_server_stop (srv, NULL, NULL, NULL), >=, r_test_http_stalled[__i].open);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);

  r_socket_close (s);
  r_socket_unref (s);
  r_http_server_unref (srv);
  r_socket_address_unref (addr);
  r_ev_loop_unref (loop);
}
RTEST_END;

typedef struct {
  RTestTLSClient c;
  rsize received;
  rboolean closed, failed;
} RTestTLSStopped;

static rboolean
r_test_tls_stopped_appdata (rpointer data, RBuffer * buf, rpointer session)
{
  (void) session;
  ((RTestTLSStopped *) data)->received += r_buffer_get_size (buf);
  return TRUE;
}

static void
r_test_tls_stopped_error (rpointer data, RTLSAlertType alert, rpointer session)
{
  (void) alert;
  (void) session;
  ((RTestTLSStopped *) data)->failed = TRUE;
}

static void
r_test_tls_stopped_closed (rpointer data, rpointer session)
{
  (void) session;
  ((RTestTLSStopped *) data)->closed = TRUE;
}

static const struct {
  rboolean in_loop;     /* or else outside of it */
  rboolean loop_ended;
  rsize mib;            /* in a response that the client hasn't read, 0 if it has */
} r_test_https_stop[] = {
  { FALSE, FALSE, 0 },
  { TRUE, FALSE, 0 },
  { FALSE, TRUE, 0 },
  { FALSE, FALSE, 16 },
};

/* A server that stops ends the TLS sessions, but not one that has a part of a response: that
 * would look complete. */
RTEST_LOOP (rhttpserver, https_stop_close_notify, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_https_stop))
{
  static const RTLSCallbacks cbs = {
    NULL, r_test_tls_client_hs_done, r_test_tls_client_out, r_test_tls_stopped_appdata,
    r_test_tls_stopped_error, NULL, r_test_tls_stopped_closed, NULL,
  };
  const rsize mib = r_test_https_stop[__i].mib;
  REvLoop * loop;
  RHttpServer * srv;
  RSocketAddress * addr;
  RCryptoCert * cert;
  RCryptoKey * pk;
  RTestTLSStopped s;
  ruint i;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((srv = r_http_server_new (loop)), !=, NULL);
  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);
  if (mib > 0)
    r_assert (r_http_server_set_handler (srv, "/", -1, r_test_http_large_handler, RSIZE_TO_POINTER (mib), NULL));
  else
    r_assert (r_http_server_set_handler (srv, "/", -1,
          r_test_http_simple_status_handler, RUINT_TO_POINTER (R_HTTP_STATUS_OK), NULL));
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert (r_http_server_add_tls_listen_addr (srv, addr, cert, pk));
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_http_server_get_local_address (srv)), !=, NULL);

  r_memclear (&s, sizeof (s));
  s.c.req = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
  r_assert_cmpptr ((s.c.loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((s.c.prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((s.c.tls = r_tls_client_new (&cbs, &s, NULL)), !=, NULL);
  r_assert_cmpptr ((s.c.tcp = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, s.c.loop)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_connect (s.c.tcp, addr, r_test_tls_client_connected, &s, NULL), >=, R_SOCKET_OK);
  while (s.received == 0) {
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
    r_ev_loop_run (s.c.loop, R_EV_LOOP_RUN_NOWAIT);
  }
  for (i = 0; i < 20; i++) {
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
    r_thread_usleep (1000);
  }

  if (r_test_https_stop[__i].loop_ended) {
    r_ev_loop_stop (loop);
    r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  }
  if (r_test_https_stop[__i].in_loop)
    r_assert (r_ev_loop_add_callback (loop, FALSE, r_test_http_server_stop, srv, NULL));
  else
    r_assert_cmpuint (r_http_server_stop (srv, NULL, NULL, NULL), ==, 1);
  while (!s.c.eos && !s.closed && !s.failed) {
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
    r_ev_loop_run (s.c.loop, R_EV_LOOP_RUN_NOWAIT);
  }
  r_assert (!s.failed);
  /* Some systems take all of a response at once, and then it is complete. */
  if (mib == 0)
    r_assert (s.closed);
  else if (s.closed)
    r_assert_cmpuint (s.received, >, mib << 20);

  r_ev_tcp_close (s.c.tcp, NULL, NULL, NULL);
  r_ev_tcp_unref (s.c.tcp);
  r_tls_client_unref (s.c.tls);
  r_prng_unref (s.c.prng);
  r_ev_loop_run (s.c.loop, R_EV_LOOP_RUN_LOOP);
  r_ev_loop_unref (s.c.loop);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_http_server_unref (srv);
  r_socket_address_unref (addr);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* A server, and a client that sends it bytes as they are, on one loop. The clock
 * only moves when a test moves it. */
RTEST_FIXTURE_STRUCT (rhttpserverconn)
{
  REvLoop * loop;
  RClock * clock;
  RHttpServer * srv;
  RSocketAddress * addr;
  RSocket * s;

  rchar handled[256];   /* "<path>:<body>;" for each request that was handled */
  rchar answer[4096];   /* what the client received */
  rsize size;
  rboolean eos;
};

/* Notes the request, and answers with its path. */
static RHttpResponse *
r_test_http_conn_handler (rpointer data, RHttpRequest * req, RSocketAddress * addr,
    RHttpServer * server)
{
  RTEST_FIXTURE_STRUCT (rhttpserverconn) * f = data;
  RHttpResponse * res;
  RUri * uri;
  RBuffer * buf;
  rchar * path, * body;
  rsize len = r_strlen (f->handled);
  (void) addr;
  (void) server;

  r_assert_cmpptr ((uri = r_http_request_get_uri (req)), !=, NULL);
  r_assert_cmpptr ((path = r_uri_get_path (uri)), !=, NULL);
  r_uri_unref (uri);
  body = r_http_request_get_body (req, NULL);
  r_snprintf (f->handled + len, sizeof (f->handled) - len, "%s:%s;", path, body != NULL ? body : "");
  r_free (body);

  r_assert_cmpptr ((res = r_http_response_new (req, R_HTTP_STATUS_OK, NULL, NULL, NULL)), !=, NULL);
  r_assert_cmpptr ((buf = r_buffer_new_take (path, r_strlen (path))), !=, NULL);
  r_http_response_set_body_buffer (res, buf);
  r_buffer_unref (buf);
  return res;
}

static void
r_test_http_conn_connect (RTEST_FIXTURE_STRUCT (rhttpserverconn) * f, RSocketAddress * addr)
{
  r_assert_cmpptr ((f->s = r_socket_new (R_SOCKET_FAMILY_IPV4, R_SOCKET_TYPE_STREAM,
          R_SOCKET_PROTOCOL_TCP)), !=, NULL);
  r_socket_set_blocking (f->s, TRUE);
  r_assert_cmpint (r_socket_connect (f->s, addr), ==, R_SOCKET_OK);
  r_socket_set_blocking (f->s, FALSE);
}

RTEST_FIXTURE_SETUP (rhttpserverconn)
{
  RSocketAddress * addr;

  r_assert_cmpptr ((fixture->clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((fixture->loop = r_ev_loop_new_full (fixture->clock, NULL)), !=, NULL);
  r_assert_cmpptr ((fixture->srv = r_http_server_new (fixture->loop)), !=, NULL);
  r_assert (r_http_server_set_handler (fixture->srv, "/", -1, r_test_http_conn_handler, fixture, NULL));
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert (r_http_server_add_listen_addr (fixture->srv, addr));
  r_socket_address_unref (addr);
  r_assert_cmpptr ((fixture->addr = r_http_server_get_local_address (fixture->srv)), !=, NULL);

  r_test_http_conn_connect (fixture, fixture->addr);

  fixture->handled[0] = fixture->answer[0] = 0;
  fixture->size = 0;
  fixture->eos = FALSE;
}

RTEST_FIXTURE_TEARDOWN (rhttpserverconn)
{
  r_socket_close (fixture->s);
  r_socket_unref (fixture->s);
  r_http_server_stop (fixture->srv, NULL, NULL, NULL);
  r_assert_cmpuint (r_ev_loop_run (fixture->loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_http_server_unref (fixture->srv);
  r_socket_address_unref (fixture->addr);
  r_ev_loop_unref (fixture->loop);
  r_clock_unref (fixture->clock);
}

static void
r_test_http_conn_send (RTEST_FIXTURE_STRUCT (rhttpserverconn) * f, const rchar * str)
{
  rsize n = 0;

  r_assert_cmpint (r_socket_send (f->s, (const ruint8 *) str, r_strlen (str), &n), ==, R_SOCKET_OK);
  r_assert_cmpuint (n, ==, r_strlen (str));
}

/* Run the loop once, and take what the client got. */
static void
r_test_http_conn_step (RTEST_FIXTURE_STRUCT (rhttpserverconn) * f)
{
  RSocketStatus res;
  rsize n = 0;

  r_ev_loop_run (f->loop, R_EV_LOOP_RUN_NOWAIT);
  r_assert_cmpuint (f->size, <, sizeof (f->answer) - 1);
  res = r_socket_receive (f->s, (ruint8 *) f->answer + f->size, sizeof (f->answer) - 1 - f->size, &n);
  if (res == R_SOCKET_OK && n > 0) {
    f->size += n;
    f->answer[f->size] = 0;
  } else if (res != R_SOCKET_WOULD_BLOCK) {
    f->eos = TRUE;
  }
}

/* Loopback delivery is asynchronous on some platforms, and there is nothing to see
 * of a part of a request. */
static void
r_test_http_conn_settle (RTEST_FIXTURE_STRUCT (rhttpserverconn) * f)
{
  ruint i;

  r_thread_usleep (50 * 1000);
  for (i = 0; i < 10; i++)
    r_test_http_conn_step (f);
}

#define r_test_http_conn_assert(f, expect_handled, expect_statuses) R_STMT_START {      \
  rchar __statuses[64];                                                                 \
  r_assert_cmpstr ((f)->handled, ==, expect_handled);                                   \
  r_assert_cmpstr (r_test_http_statuses ((f)->answer, __statuses, sizeof (__statuses)), \
      ==, expect_statuses);                                                             \
} R_STMT_END

/* The vhosts are for TLS: a plaintext listener takes any host. */
RTEST_F (rhttpserverconn, plaintext_has_no_vhosts, RTEST_FAST | RTEST_SYSTEM)
{
  RCryptoCert * cert;
  RCryptoKey * pk;

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (rtest_leaf_root_pem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (rtest_leaf_root_key_pem, -1, NULL, 0)), !=, NULL);
  r_assert (r_http_server_add_vhost (fixture->srv, "localhost", cert, pk));
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);

  r_test_http_conn_send (fixture, "GET /a HTTP/1.1\r\nHost: localhost\r\n\r\n");
  r_test_http_conn_settle (fixture);
  r_test_http_conn_assert (fixture, "/a:;", "200,");
}
RTEST_END;

static const rchar * const r_test_http_bad_framing[] = {
  "Content-Length: abc\r\n",
  "Content-Length: -1\r\n",
  "Content-Length: 38, 0\r\n",
  "Content-Length: 0\r\nContent-Length: 38\r\n",
  "Content-Length: 18446744073709551654\r\n",
  "Transfer-Encoding: gzip\r\n",
  "Transfer-Encoding: chunked, identity\r\n",
  "Transfer-Encoding: chunked\r\nContent-Length: 0\r\n",
};

/* What comes after a request whose end isn't clear may be its body: it is not to
 * be handled as the next request. */
RTEST_LOOP_F (rhttpserverconn, bad_framing, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_http_bad_framing))
{
  rchar * req;

  r_assert_cmpptr ((req = r_strprintf ("POST /a HTTP/1.1\r\nHost: x\r\n%s\r\n"
          "GET /smuggled HTTP/1.1\r\nHost: x\r\n\r\n", r_test_http_bad_framing[__i])), !=, NULL);
  r_test_http_conn_send (fixture, req);
  r_free (req);
  r_assert_cmpint (r_socket_shutdown (fixture->s, FALSE, TRUE), ==, R_SOCKET_OK);
  while (!fixture->eos)
    r_test_http_conn_step (fixture);

  r_test_http_conn_assert (fixture, "", "400,");
}
RTEST_END;

static const rchar * const r_test_http_malformed[] = {
  "GET /a HTTP/1.1\r\nHost:\r\n\r\n",
  "GET /a HTTP/1.1\r\n\r\n",
  "GET /a\r\nHost: x\r\n\r\n",
  "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length : 38\r\n\r\n",
  "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length:\r\n 38\r\n\r\n",
  "POST /a HTTP/1.1\r\nHost: x\r\nX: y\nContent-Length: 38\r\n\r\n",
};

RTEST_LOOP_F (rhttpserverconn, malformed, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_http_malformed))
{
  rchar * req;

  r_assert_cmpptr ((req = r_strprintf ("%sGET /smuggled HTTP/1.1\r\nHost: x\r\n\r\n",
          r_test_http_malformed[__i])), !=, NULL);
  r_test_http_conn_send (fixture, req);
  r_free (req);
  while (!fixture->eos)
    r_test_http_conn_step (fixture);

  r_test_http_conn_assert (fixture, "", "400,");
}
RTEST_END;

static const struct {
  const rchar * request;
  const rchar * handled;
  const rchar * statuses;
} r_test_http_versions[] = {
  { "GET /a HTTP/2.0\r\nHost: x\r\n\r\n", "", "505," },
  { "GET /a HTTP/0.9\r\nHost: x\r\n\r\n", "", "505," },
  /* How a client of HTTP/2 begins (RFC 9113 3.4) */
  { "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "", "505," },
  { "GET /a HTTP/1.0\r\n\r\n", "/a:;", "200," },
  { "GET /a HTTP/1.2\r\nHost: x\r\n\r\n", "/a:;/b:;", "200,200," },
  { "POST /a HTTP/1.9\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n\r\n",
    "/a:x;/b:;", "200,200," },
};

RTEST_LOOP_F (rhttpserverconn, version, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_http_versions))
{
  r_test_http_conn_send (fixture, r_test_http_versions[__i].request);
  r_test_http_conn_send (fixture, "GET /b HTTP/1.1\r\nHost: x\r\n\r\n");
  r_assert_cmpint (r_socket_shutdown (fixture->s, FALSE, TRUE), ==, R_SOCKET_OK);
  while (!fixture->eos)
    r_test_http_conn_step (fixture);

  r_test_http_conn_assert (fixture, r_test_http_versions[__i].handled, r_test_http_versions[__i].statuses);
}
RTEST_END;

static const struct {
  const rchar * coding;
  const rchar * body;
  const rchar * handled;
  const rchar * statuses;
} r_test_http_chunked[] = {
  { "Chunked", "3\r\nabc\r\n0\r\n\r\n", "/a:abc;/b:;", "200,200," },
  { "chunked", "3;x=y\r\nabc\r\n0a \r\ndefghijklm\r\n00\r\nX: y\r\nY: z\r\n\r\n",
    "/a:abcdefghijklm;/b:;", "200,200," },
  { "chunked", "0\r\n\r\n", "/a:;/b:;", "200,200," },
  { "chunked", "3\r\nabcd\r\n0\r\n\r\n", "", "400," },
  { "chunked", "3;\nabc\r\n0\r\n\r\n", "", "400," },
  { "chunked", "-3\r\nabc\r\n0\r\n\r\n", "", "400," },
  { "chunked", "0\r\nX: y\n\n", "", "400," },
  /* What is in the chunks isn't the body itself */
  { "gzip, chunked", "3\r\nabc\r\n0\r\n\r\n", "", "501," },
  /* The next request isn't a trailer field */
  { "chunked", "3\r\nabc\r\n0\r\n", "", "400," },
};

RTEST_LOOP_F (rhttpserverconn, chunked_request, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_http_chunked))
{
  rchar * req;

  r_assert_cmpptr ((req = r_strprintf ("POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: %s\r\n\r\n%s"
          "GET /b HTTP/1.1\r\nHost: x\r\n\r\n",
          r_test_http_chunked[__i].coding, r_test_http_chunked[__i].body)), !=, NULL);
  r_test_http_conn_send (fixture, req);
  r_free (req);
  r_assert_cmpint (r_socket_shutdown (fixture->s, FALSE, TRUE), ==, R_SOCKET_OK);
  while (!fixture->eos)
    r_test_http_conn_step (fixture);

  r_test_http_conn_assert (fixture, r_test_http_chunked[__i].handled, r_test_http_chunked[__i].statuses);
}
RTEST_END;

static const struct {
  const rchar * request;
  const rchar * body;
  const rchar * first;      /* what the client gets before it sends the body */
  const rchar * handled;
  const rchar * statuses;
} r_test_http_expect[] = {
  { "POST /a HTTP/1.1\r\nHost: x\r\nExpect: 100-Continue\r\nContent-Length: 3\r\n\r\n", "xyz",
    "HTTP/1.1 100 Continue\r\n\r\n", "/a:xyz;", "100,200," },
  { "POST /a HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n",
    "3\r\nxyz\r\n0\r\n\r\n", "HTTP/1.1 100 Continue\r\n\r\n", "/a:xyz;", "100,200," },
  /* There is nothing to wait for */
  { "POST /a HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\nx", "yz",
    "", "/a:xyz;", "200," },
  { "GET /a HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\n\r\n", "",
    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n/a", "/a:;", "200," },
  /* For HTTP/1.0 it would be the response */
  { "POST /a HTTP/1.0\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\n", "xyz",
    "", "/a:xyz;", "200," },
  /* The client can spare itself the body */
  { "POST /a HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 99999999\r\n\r\n", "",
    "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", "", "413," },
  { "POST /a HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", "",
    "HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", "", "501," },
};

RTEST_LOOP_F (rhttpserverconn, expect_continue, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_http_expect))
{
  r_test_http_conn_send (fixture, r_test_http_expect[__i].request);
  while (fixture->size < r_strlen (r_test_http_expect[__i].first))
    r_test_http_conn_step (fixture);
  r_test_http_conn_settle (fixture);
  r_assert_cmpstr (fixture->answer, ==, r_test_http_expect[__i].first);
  if (r_test_http_expect[__i].body[0] != 0)
    r_test_http_conn_send (fixture, r_test_http_expect[__i].body);
  r_assert_cmpint (r_socket_shutdown (fixture->s, FALSE, TRUE), ==, R_SOCKET_OK);
  while (!fixture->eos)
    r_test_http_conn_step (fixture);

  r_test_http_conn_assert (fixture, r_test_http_expect[__i].handled, r_test_http_expect[__i].statuses);
}
RTEST_END;

/* Answers with the request as it is for a handler. */
static RHttpResponse *
r_test_http_echo_handler (rpointer data, RHttpRequest * req, RSocketAddress * addr,
    RHttpServer * server)
{
  RHttpResponse * res;
  RBuffer * buf;
  (void) data;
  (void) addr;
  (void) server;

  r_assert_cmpptr ((res = r_http_response_new (req, R_HTTP_STATUS_OK, NULL, NULL, NULL)), !=, NULL);
  r_assert_cmpptr ((buf = r_http_request_get_buffer (req)), !=, NULL);
  r_http_response_set_body_buffer (res, buf);
  r_buffer_unref (buf);
  return res;
}

/* A handler can pass the request on without another end than the one it had. */
RTEST_F (rhttpserverconn, chunked_request_fields, RTEST_FAST | RTEST_SYSTEM)
{
  r_assert (r_http_server_set_handler (fixture->srv, "/echo", -1, r_test_http_echo_handler, NULL, NULL));
  r_test_http_conn_send (fixture, "POST /echo HTTP/1.1\r\nTransfer-Encoding: chunked\r\nHost: x\r\n"
      "Trailer: X\r\n\r\n3\r\nabc\r\n0\r\nX: y\r\n\r\n");
  r_assert_cmpint (r_socket_shutdown (fixture->s, FALSE, TRUE), ==, R_SOCKET_OK);
  while (!fixture->eos)
    r_test_http_conn_step (fixture);

  r_assert_cmpstr (r_strstr (fixture->answer, "POST"), ==,
      "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc");
}
RTEST_END;

/* No one is left to read the rest of the response. */
RTEST_F (rhttpserverconn, reset_during_response, RTEST_FAST | RTEST_SYSTEM)
{
  r_assert (r_http_server_set_handler (fixture->srv, "/large", -1, r_test_http_large_handler, NULL, NULL));
  r_test_http_conn_send (fixture, "GET /large HTTP/1.1\r\nHost: x\r\n\r\n");
  while (fixture->size == 0) {
    r_ev_loop_run (fixture->loop, R_EV_LOOP_RUN_NOWAIT);
    if (r_socket_receive (fixture->s, (ruint8 *) fixture->answer, 1, &fixture->size) != R_SOCKET_OK)
      fixture->size = 0;
  }
  r_assert (r_socket_set_linger (fixture->s, TRUE, 0));
  r_socket_close (fixture->s);

  /* The connection has a reference to the server. */
  while (r_ref_refcount (fixture->srv) > 1)
    r_ev_loop_run (fixture->loop, R_EV_LOOP_RUN_NOWAIT);
}
RTEST_END;

static RHttpResponse *
r_test_http_closing_handler (rpointer data, RHttpRequest * req, RSocketAddress * addr,
    RHttpServer * server)
{
  RHttpResponse * res = r_test_http_conn_handler (data, req, addr, server);

  r_http_response_add_header (res, "Connection", -1, "close", -1);
  r_http_response_add_header (res, "Content-Length", -1, "8", -1);
  return res;
}

/* Answers with the status that the path begins with, and the rest of it as body. */
static RHttpResponse *
r_test_http_status_handler (rpointer data, RHttpRequest * req, RSocketAddress * addr,
    RHttpServer * server)
{
  RHttpResponse * res;
  RUri * uri;
  RBuffer * buf;
  rchar * path;
  (void) data;
  (void) addr;
  (void) server;

  r_assert_cmpptr ((uri = r_http_request_get_uri (req)), !=, NULL);
  r_assert_cmpptr ((path = r_uri_get_path (uri)), !=, NULL);
  r_uri_unref (uri);
  r_assert_cmpptr ((res = r_http_response_new (req,
          (RHttpStatus) r_str_to_int (path + 1, NULL, 10, NULL), "X", NULL, NULL)), !=, NULL);
  if (path[4] != 0) {
    r_assert_cmpptr ((buf = r_buffer_new_dup (path + 4, r_strlen (path + 4))), !=, NULL);
    r_http_response_set_body_buffer (res, buf);
    r_buffer_unref (buf);
  }
  r_free (path);
  return res;
}

static const struct {
  const rchar * request;
  const rchar * answer;
} r_test_http_bodies[] = {
  { "GET /200/a", "HTTP/1.1 200 X\r\nContent-Length: 2\r\n\r\n/a" },
  { "GET /200", "HTTP/1.1 200 X\r\nContent-Length: 0\r\n\r\n" },
  { "HEAD /200/a", "HTTP/1.1 200 X\r\nContent-Length: 2\r\n\r\n" },
  { "HEAD /200", "HTTP/1.1 200 X\r\n\r\n" },
  { "GET /204", "HTTP/1.1 204 X\r\n\r\n" },
  { "GET /204/a", "HTTP/1.1 204 X\r\n\r\n" },
  { "GET /304", "HTTP/1.1 304 X\r\n\r\n" },
  { "GET /304/a", "HTTP/1.1 304 X\r\n\r\n" },
  { "GET /103/a", "HTTP/1.1 103 X\r\n\r\n" },
};

/* A body that the client doesn't expect would be the beginning of the next response. */
RTEST_LOOP_F (rhttpserverconn, response_without_body, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_http_bodies))
{
  rchar * str;

  r_assert (r_http_server_set_handler (fixture->srv, "/", -1, r_test_http_status_handler, NULL, NULL));
  r_assert_cmpptr ((str = r_strprintf ("%s HTTP/1.1\r\nHost: x\r\n\r\nGET /201 HTTP/1.1\r\nHost: x\r\n\r\n",
          r_test_http_bodies[__i].request)), !=, NULL);
  r_test_http_conn_send (fixture, str);
  r_free (str);
  r_assert_cmpint (r_socket_shutdown (fixture->s, FALSE, TRUE), ==, R_SOCKET_OK);
  while (!fixture->eos)
    r_test_http_conn_step (fixture);

  r_assert_cmpptr ((str = r_strprintf ("%sHTTP/1.1 201 X\r\nContent-Length: 0\r\n\r\n",
          r_test_http_bodies[__i].answer)), !=, NULL);
  r_assert_cmpstr (fixture->answer, ==, str);
  r_free (str);
}
RTEST_END;

static const struct {
  const rchar * request;
  const rchar * answer;
} r_test_http_last_words[] = {
  { "GET /200/a HTTP/1.1\r\nHost: x\r\n\r\n", "HTTP/1.1 200 X\r\nContent-Length: 2\r\n\r\n/a" },
  { "GET /200/a HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    "HTTP/1.1 200 X\r\nConnection: close\r\n\r\n/a" },
  { "GET /204 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    "HTTP/1.1 204 X\r\nConnection: close\r\n\r\n" },
  { "HEAD /200/a HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    "HTTP/1.1 200 X\r\nConnection: close\r\n\r\n" },
  { "GET /200/a HTTP/1.0\r\n\r\n", "HTTP/1.1 200 X\r\nConnection: close\r\n\r\n/a" },
  { "GET /200/a HTTP/1.0\r\nConnection: keep-alive\r\n\r\n",
    "HTTP/1.1 200 X\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\n/a" },
  { "GET /closing HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 8\r\n\r\n/closing" },
};

/* A client can tell if the connection stays open. */
RTEST_LOOP_F (rhttpserverconn, connection_field, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_http_last_words))
{
  r_assert (r_http_server_set_handler (fixture->srv, "/", -1, r_test_http_status_handler, NULL, NULL));
  r_assert (r_http_server_set_handler (fixture->srv, "/closing", -1, r_test_http_closing_handler, fixture, NULL));
  r_test_http_conn_send (fixture, r_test_http_last_words[__i].request);
  r_assert_cmpint (r_socket_shutdown (fixture->s, FALSE, TRUE), ==, R_SOCKET_OK);
  while (!fixture->eos)
    r_test_http_conn_step (fixture);

  r_assert_cmpstr (fixture->answer, ==, r_test_http_last_words[__i].answer);
}
RTEST_END;

static RHttpResponse *
r_test_http_same_handler (rpointer data, RHttpRequest * req, RSocketAddress * addr,
    RHttpServer * server)
{
  (void) req;
  (void) addr;
  (void) server;
  return r_http_response_ref ((RHttpResponse *) data);
}

/* What the server says of one connection doesn't stay in the response. */
RTEST_F (rhttpserverconn, response_used_again, RTEST_FAST | RTEST_SYSTEM)
{
  RHttpResponse * res;

  r_assert_cmpptr ((res = r_http_response_new (NULL, R_HTTP_STATUS_NO_CONTENT, "X", NULL, NULL)), !=, NULL);
  r_assert (r_http_server_set_handler (fixture->srv, "/", -1, r_test_http_same_handler, res, NULL));
  r_test_http_conn_send (fixture, "GET /a HTTP/1.0\r\nConnection: keep-alive\r\n\r\n"
      "GET /a HTTP/1.1\r\nHost: x\r\n\r\n"
      "GET /a HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
  while (!fixture->eos)
    r_test_http_conn_step (fixture);

  r_assert_cmpstr (fixture->answer, ==, "HTTP/1.1 204 X\r\nConnection: keep-alive\r\n\r\n"
      "HTTP/1.1 204 X\r\n\r\nHTTP/1.1 204 X\r\nConnection: close\r\n\r\n");
  r_http_response_unref (res);
}
RTEST_END;

static const struct {
  const rchar * requests;
  const rchar * handled;
  const rchar * statuses;
  const rchar * bodies;     /* the answers without their headers */
} r_test_http_sequences[] = {
  { "GET /a HTTP/1.1\r\nHost: x\r\n\r\n", "/a:;", "200,", "/a" },
  /* In the order that they came in */
  { "GET /a HTTP/1.1\r\nHost: x\r\n\r\n"
    "POST /b HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nxyz"
    "GET /c HTTP/1.1\r\nHost: x\r\n\r\n",
    "/a:;/b:xyz;/c:;", "200,200,200,", "/a/b/c" },
  /* The last word of the client, and of the handler */
  { "GET /a HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    "GET /b HTTP/1.1\r\nHost: x\r\n\r\n",
    "/a:;", "200,", "/a" },
  { "GET /a HTTP/1.1\r\nHost: x\r\n\r\n"
    "GET /b HTTP/1.0\r\nHost: x\r\n\r\n"
    "GET /c HTTP/1.1\r\nHost: x\r\n\r\n",
    "/a:;/b:;", "200,200,", "/a/b" },
  { "GET /closing HTTP/1.1\r\nHost: x\r\n\r\n"
    "GET /b HTTP/1.1\r\nHost: x\r\n\r\n",
    "/closing:;", "200,", "/closing" },
  /* Wrong after what isn't */
  { "GET /a HTTP/1.1\r\nHost: x\r\n\r\n"
    "GET /b\r\n\r\n"
    "GET /c HTTP/1.1\r\nHost: x\r\n\r\n",
    "/a:;", "200,400,", "/a" },
  /* Cut off */
  { "GET /a HTTP/1.1\r\nHost: x\r\n\r\n"
    "POST /b HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nxyz",
    "/a:;", "200,", "/a" },
  { "POST /b HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\n", "", "", "" },
  { "POST /b HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nxyz\r\n", "", "", "" },
  { "GET /a HTTP/1.1\r\nHost: x\r\n", "", "", "" },
  /* What the target says is what counts */
  { "GET http://y/a HTTP/1.1\r\nHost: x\r\n\r\n"
    "GET http://y HTTP/1.1\r\nHost: x\r\n\r\n"
    "OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n"
    "GET /a HTTP/1.1\r\nHost: x/b?\r\n\r\n",
    "/a:;:;:;", "200,200,200,400,", "/a" },
  { "GET /a HTTP/1.0\r\n\r\n", "/a:;", "200,", "/a" },
  { "", "", "", "" },
};

/* The client closes its side after the requests, and still gets the answers. */
RTEST_LOOP_F (rhttpserverconn, sequence, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_http_sequences))
{
  rchar bodies[64];
  const rchar * p = fixture->answer;
  rssize idx;
  rsize len = 0;

  r_assert (r_http_server_set_handler (fixture->srv, "/closing", -1, r_test_http_closing_handler, fixture, NULL));
  if (r_test_http_sequences[__i].requests[0] != 0)
    r_test_http_conn_send (fixture, r_test_http_sequences[__i].requests);
  r_assert_cmpint (r_socket_shutdown (fixture->s, FALSE, TRUE), ==, R_SOCKET_OK);
  while (!fixture->eos)
    r_test_http_conn_step (fixture);

  r_test_http_conn_assert (fixture, r_test_http_sequences[__i].handled, r_test_http_sequences[__i].statuses);
  bodies[0] = 0;
  while ((idx = r_str_idx_of_str (p, -1, "\r\n\r\n", -1)) >= 0) {
    p += idx + 4;
    if ((idx = r_str_idx_of_str (p, -1, "HTTP/", -1)) < 0)
      idx = r_strlen (p);
    len += r_snprintf (bodies + len, sizeof (bodies) - len, "%.*s", (int) idx, p);
  }
  r_assert_cmpstr (bodies, ==, r_test_http_sequences[__i].bodies);
}
RTEST_END;

static const rchar * const r_test_http_pieces[] = {
  "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nxyz"
  "GET /b HTTP/1.1\r\nHost: x\r\n\r\n",
  "POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
  "2;a=b\r\nxy\r\n1\r\nz\r\n0\r\nX: y\r\n\r\n"
  "GET /b HTTP/1.1\r\nHost: x\r\n\r\n",
};

/* The connection stays, and it doesn't matter how the bytes are split up. */
RTEST_LOOP_F (rhttpserverconn, in_pieces, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_http_pieces))
{
  const rchar * p;
  rchar piece[2] = { 0, 0 };

  for (p = r_test_http_pieces[__i]; *p != 0; p++) {
    piece[0] = *p;
    r_test_http_conn_send (fixture, piece);
    r_test_http_conn_step (fixture);
  }
  while (r_strcmp (fixture->handled, "/a:xyz;/b:;") != 0 ||
      r_str_idx_of_str (fixture->answer, -1, "\r\n\r\n/b", -1) < 0)
    r_test_http_conn_step (fixture);

  r_test_http_conn_assert (fixture, "/a:xyz;/b:;", "200,200,");
  r_assert (!fixture->eos);
}
RTEST_END;

static const struct {
  const rchar * requests;
  const rchar * handled;
  const rchar * end;        /* of what comes back */
} r_test_https_sequences[] = {
  { "GET /a HTTP/1.1\r\nHost: x\r\n\r\n"
    "POST /b HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 3\r\n\r\nxyz"
    "GET /c HTTP/1.1\r\nHost: x\r\n\r\n",
    "/a:;/b:xyz;", "/b" },
  { "GET /a HTTP/1.1\r\nHost: x\r\n\r\n"
    "POST /b HTTP/1.1\r\nHost: x\r\nContent-Length: x\r\n\r\n"
    "GET /c HTTP/1.1\r\nHost: x\r\n\r\n",
    "/a:;", "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" },
};

static RHttpServer *
r_test_https_server_new (RTEST_FIXTURE_STRUCT (rhttpserverconn) * f, RSocketAddress ** addr)
{
  RHttpServer * ret;
  RCryptoCert * cert;
  RCryptoKey * pk;

  r_assert_cmpptr ((ret = r_http_server_new (f->loop)), !=, NULL);
  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);
  r_assert (r_http_server_set_handler (ret, "/", -1, r_test_http_conn_handler, f, NULL));
  r_assert_cmpptr ((*addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert (r_http_server_add_tls_listen_addr (ret, *addr, cert, pk));
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
  r_socket_address_unref (*addr);
  r_assert_cmpptr ((*addr = r_http_server_get_local_address (ret)), !=, NULL);
  return ret;
}

RTEST_LOOP_F (rhttpserverconn, https_sequence, RTEST_FAST | RTEST_SYSTEM, 0,
    R_N_ELEMENTS (r_test_https_sequences) * R_N_ELEMENTS (r_test_https_versions))
{
  rsize i = __i / R_N_ELEMENTS (r_test_https_versions);
  RHttpServer * srv;
  RSocketAddress * addr;
  RTestTLSClient c = { NULL, NULL, NULL, NULL, NULL, R_TLS_VERSION_UNKNOWN, NULL,
      FALSE, FALSE, r_test_https_versions[__i % R_N_ELEMENTS (r_test_https_versions)], NULL };
  rsize size, end = r_strlen (r_test_https_sequences[i].end);

  r_assert_cmpptr ((srv = r_test_https_server_new (fixture, &addr)), !=, NULL);

  c.loop = fixture->loop;
  c.req = r_test_https_sequences[i].requests;
  r_assert_cmpptr ((c.prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((c.resp = r_buffer_new ()), !=, NULL);
  r_assert_cmpptr ((c.tls = r_tls_client_new (&g_test_tls_client_cbs, &c, NULL)), !=, NULL);
  r_assert_cmpptr ((c.tcp = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, fixture->loop)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_connect (c.tcp, addr, r_test_tls_client_connected, &c, NULL), >=, R_SOCKET_OK);
  while (!c.eos)
    r_ev_loop_run (fixture->loop, R_EV_LOOP_RUN_NOWAIT);

  r_assert_cmpstr (fixture->handled, ==, r_test_https_sequences[i].handled);
  r_assert (c.got_response);
  r_assert_cmpuint ((size = r_buffer_get_size (c.resp)), >, end);
  r_assert_cmpint (r_buffer_memcmp (c.resp, size - end, r_test_https_sequences[i].end, end), ==, 0);

  r_ev_tcp_close (c.tcp, NULL, NULL, NULL);
  r_ev_tcp_unref (c.tcp);
  r_tls_client_unref (c.tls);
  r_buffer_unref (c.resp);
  r_prng_unref (c.prng);
  r_http_server_stop (srv, NULL, NULL, NULL);
  r_ev_loop_run (fixture->loop, R_EV_LOOP_RUN_NOWAIT);
  r_http_server_unref (srv);
  r_socket_address_unref (addr);
}
RTEST_END;

/* A client that closes its side of the session together with its requests. What it then
 * gets isn't decrypted, as it takes no more of it. */
typedef struct {
  RTestTLSClient c;
  RBuffer * out;            /* what it sends in one piece, if at all */
} RTestTLSClosingClient;

static rboolean
r_test_tls_closing_client_out (rpointer data, RBuffer * buf, rpointer session)
{
  RTestTLSClosingClient * cc = data;

  return cc->out != NULL ? r_buffer_append_mem_from_buffer (cc->out, buf) :
      r_test_tls_client_out (&cc->c, buf, session);
}

static void
r_test_tls_closing_client_hs_done (rpointer data, rpointer session)
{
  RTestTLSClosingClient * cc = data;

  r_test_tls_client_hs_done (&cc->c, session);
  r_assert (r_tls_client_close (cc->c.tls));
}

static const RTLSCallbacks g_test_tls_closing_client_cbs = {
  NULL, r_test_tls_closing_client_hs_done, r_test_tls_closing_client_out,
  NULL, NULL, NULL, NULL, NULL,
};

static void
r_test_tls_closing_client_flush (RTestTLSClosingClient * cc)
{
  if (cc->out != NULL && r_buffer_get_size (cc->out) > 0) {
    r_assert (r_ev_tcp_send_and_forget (cc->c.tcp, cc->out));
    r_buffer_unref (cc->out);
    r_assert_cmpptr ((cc->out = r_buffer_new ()), !=, NULL);
  }
}

static void
r_test_tls_closing_client_recv (rpointer data, RBuffer * buf, REvTCP * evtcp)
{
  RTestTLSClosingClient * cc = data;

  if (cc->c.version != R_TLS_VERSION_UNKNOWN && buf != NULL)
    r_buffer_append_mem_from_buffer (cc->c.resp, buf);
  else
    r_test_tls_client_recv (&cc->c, buf, evtcp);
  r_test_tls_closing_client_flush (cc);
}

static void
r_test_tls_closing_client_connected (rpointer data, REvTCP * evtcp, int status)
{
  RTestTLSClosingClient * cc = data;
  (void) evtcp;

  r_assert_cmpint (status, ==, R_SOCKET_OK);
  r_assert_cmpint (r_tls_client_start (cc->c.tls, cc->c.loop, cc->c.prng, cc->c.start), ==, R_TLS_ERROR_OK);
  r_assert (r_ev_tcp_recv_start (cc->c.tcp, NULL, r_test_tls_closing_client_recv, cc, NULL));
  r_test_tls_closing_client_flush (cc);
}

static const struct {
  const rchar * requests;
  const rchar * handled;
  ruint answers;
} r_test_https_closed_sides[] = {
  { "GET /a HTTP/1.1\r\nHost: x\r\n\r\n", "/a:;", 1 },
  { "GET /a HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", "/a:;", 1 },
  { "GET /a HTTP/1.1\r\nHost: x\r\n\r\n"
    "POST /b HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nxyz", "/a:;/b:xyz;", 2 },
  /* Refused */
  { "GET /a\r\n\r\n", "", 1 },
  /* Cut off */
  { "GET /a HTTP/1.1\r\nHost: x\r\n\r\n"
    "POST /b HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nxyz", "/a:;", 1 },
  { "POST /b HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nxyz", "", 0 },
};

/* It gets a record for each answer, and then the server's close_notify. */
RTEST_LOOP_F (rhttpserverconn, https_closed_side, RTEST_FAST | RTEST_SYSTEM, 0,
    R_N_ELEMENTS (r_test_https_closed_sides) * R_N_ELEMENTS (r_test_https_versions) * 2)
{
  rsize i = __i / 2 / R_N_ELEMENTS (r_test_https_versions);
  RTLSVersion version = r_test_https_versions[__i / 2 % R_N_ELEMENTS (r_test_https_versions)];
  RHttpServer * srv;
  RSocketAddress * addr;
  RTestTLSClosingClient cc = { { NULL, NULL, NULL, NULL, NULL, R_TLS_VERSION_UNKNOWN, NULL,
      FALSE, FALSE, version, r_test_https_closed_sides[i].requests }, NULL };
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSError err;
  ruint records = 0;

  r_assert_cmpptr ((srv = r_test_https_server_new (fixture, &addr)), !=, NULL);
  if (__i % 2 == 0)
    r_assert_cmpptr ((cc.out = r_buffer_new ()), !=, NULL);
  cc.c.loop = fixture->loop;
  r_assert_cmpptr ((cc.c.prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((cc.c.resp = r_buffer_new ()), !=, NULL);
  r_assert_cmpptr ((cc.c.tls = r_tls_client_new (&g_test_tls_closing_client_cbs, &cc, NULL)), !=, NULL);
  r_assert_cmpptr ((cc.c.tcp = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, fixture->loop)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_connect (cc.c.tcp, addr, r_test_tls_closing_client_connected, &cc, NULL),
      >=, R_SOCKET_OK);
  while (!cc.c.eos)
    r_ev_loop_run (fixture->loop, R_EV_LOOP_RUN_NOWAIT);

  r_assert_cmpstr (fixture->handled, ==, r_test_https_closed_sides[i].handled);
  for (err = r_tls_parser_init_buffer (&parser, cc.c.resp); err == R_TLS_ERROR_OK;
      err = r_tls_parser_init_next (&parser, NULL)) {
    /* The alert of 1.3 is only known by its size: it has a content type and a tag as well. */
    if (records++ < r_test_https_closed_sides[i].answers) {
      r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_APPLICATION_DATA);
      r_assert_cmpuint (parser.fragment.size, >, 32);
    } else if (version == R_TLS_VERSION_TLS_1_3) {
      r_assert_cmpuint (parser.fragment.size, ==, 2 + 1 + 16);
    } else {
      r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_ALERT);
    }
  }
  r_tls_parser_clear (&parser);
  r_assert_cmpuint (records, ==, r_test_https_closed_sides[i].answers + 1);

  r_ev_tcp_close (cc.c.tcp, NULL, NULL, NULL);
  /* The connection has a reference to the server. */
  while (r_ref_refcount (srv) > 1)
    r_ev_loop_run (fixture->loop, R_EV_LOOP_RUN_NOWAIT);

  r_ev_tcp_unref (cc.c.tcp);
  r_tls_client_unref (cc.c.tls);
  r_buffer_unref (cc.c.resp);
  if (cc.out != NULL)
    r_buffer_unref (cc.out);
  r_prng_unref (cc.c.prng);
  r_http_server_stop (srv, NULL, NULL, NULL);
  r_ev_loop_run (fixture->loop, R_EV_LOOP_RUN_NOWAIT);
  r_http_server_unref (srv);
  r_socket_address_unref (addr);
}
RTEST_END;

static const struct {
  rsize limit;
  const rchar * request;
  const rchar * handled;
  const rchar * statuses;
} r_test_http_body_limits[] = {
  { 3, "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nxyz", "/a:xyz;", "200," },
  { 3, "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nwxyz", "", "413," },
  /* The body isn't waited for. */
  { 3, "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\n", "", "413," },
  { 16 << 20, "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 16777217\r\n\r\n", "", "413," },
  { 0, "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nwxyz", "/a:wxyz;", "200," },
  /* All chunks together, and the size of a chunk is enough to know */
  { 3, "POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nxy\r\n1\r\nz\r\n0\r\n\r\n",
    "/a:xyz;", "200," },
  { 3, "POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nwx\r\n2\r\n", "", "413," },
  { 3, "POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\nffffffffffffffff\r\n",
    "", "413," },
  { 3, "POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nwxyz\r\n0\r\n\r\n", "", "413," },
  { 0, "POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nwxyz\r\n0\r\n\r\n",
    "/a:wxyz;", "200," },
};

RTEST_LOOP_F (rhttpserverconn, body_limit, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_http_body_limits))
{
  r_assert_cmpuint (r_http_server_get_max_body_size (fixture->srv), ==, 16 << 20);
  r_http_server_set_max_body_size (fixture->srv, r_test_http_body_limits[__i].limit);
  r_assert_cmpuint (r_http_server_get_max_body_size (fixture->srv), ==, r_test_http_body_limits[__i].limit);

  r_test_http_conn_send (fixture, r_test_http_body_limits[__i].request);
  while (fixture->size == 0)
    r_test_http_conn_step (fixture);
  r_socket_shutdown (fixture->s, FALSE, TRUE);
  while (!fixture->eos)
    r_test_http_conn_step (fixture);

  r_test_http_conn_assert (fixture, r_test_http_body_limits[__i].handled, r_test_http_body_limits[__i].statuses);
}
RTEST_END;

static const struct {
  RClockTimeDiff idle;
  RClockTimeDiff request;
  const rchar * first;      /* sent before the first wait ... */
  RClockTime wait1;
  const rchar * second;     /* ... and before the second one, after which it is closed */
  RClockTime wait2;
  const rchar * handled;
  const rchar * statuses;
} r_test_http_timeouts[] = {
  /* Nothing comes, or nothing more */
  { 10 * R_SECOND, 30 * R_SECOND, "", 9 * R_SECOND, "", 1 * R_SECOND, "", "" },
  { 10 * R_SECOND, 30 * R_SECOND, "", 9 * R_SECOND, "GET /a HTTP/1.1\r\nHost: x\r\n\r\n",
    10 * R_SECOND, "/a:;", "200," },
  { 10 * R_SECOND, 30 * R_SECOND, "GET /a HTTP/1.1\r\nHost: x\r\n\r\n",
    9 * R_SECOND, "GET /b HTTP/1.1\r\nHost: x\r\n\r\n", 10 * R_SECOND, "/a:;/b:;", "200,200," },
  /* An empty line isn't a part of a request. */
  { 10 * R_SECOND, 30 * R_SECOND, "GET /a HTTP/1.1\r\nHost: x\r\n\r\n\r\n",
    9 * R_SECOND, "\r\n\r\n", 1 * R_SECOND, "/a:;", "200," },
  { 10 * R_SECOND, 30 * R_SECOND, "\r\n\r\n", 9 * R_SECOND,
    "\r\nGET /a HTTP/1.1\r\nHost: x\r\n\r\n", 10 * R_SECOND, "/a:;", "200," },
  /* A part of a request, and more of it before the time is up */
  { 10 * R_SECOND, 30 * R_SECOND, "G", 29 * R_SECOND, "E", 1 * R_SECOND, "", "408," },
  { 10 * R_SECOND, 30 * R_SECOND, "GET /a HTTP/1.1\r\nHost: x\r\nX: ",
    29 * R_SECOND, "y", 1 * R_SECOND, "", "408," },
  { 10 * R_SECOND, 30 * R_SECOND, "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 9\r\n\r\n",
    29 * R_SECOND, "x", 1 * R_SECOND, "", "408," },
  { 10 * R_SECOND, 30 * R_SECOND, "GET /a HTTP/1.1\r\nHost: x\r\n\r\nGET",
    29 * R_SECOND, " ", 1 * R_SECOND, "/a:;", "200,408," },
  /* One of them turned off */
  { 0, 30 * R_SECOND, "", 1000 * R_SECOND, "GET", 30 * R_SECOND, "", "408," },
  { 10 * R_SECOND, 0, "GET /a HTTP/1.1\r\n", 1000 * R_SECOND, "Host: x\r\n\r\n",
    10 * R_SECOND, "/a:;", "200," },
};

static void
r_test_http_conn_wait (RTEST_FIXTURE_STRUCT (rhttpserverconn) * f, RClockTime time)
{
  r_test_http_conn_settle (f);
  r_assert (!f->eos);
  r_assert (r_test_clock_update_time (f->clock, r_clock_get_time (f->clock) + time));
}

RTEST_LOOP_F (rhttpserverconn, timeout, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_http_timeouts))
{
  r_assert_cmpint (r_http_server_get_idle_timeout (fixture->srv), ==, 75 * R_SECOND);
  r_assert_cmpint (r_http_server_get_request_timeout (fixture->srv), ==, 300 * R_SECOND);
  r_http_server_set_idle_timeout (fixture->srv, r_test_http_timeouts[__i].idle);
  r_http_server_set_request_timeout (fixture->srv, r_test_http_timeouts[__i].request);
  r_assert_cmpint (r_http_server_get_idle_timeout (fixture->srv), ==, r_test_http_timeouts[__i].idle);
  r_assert_cmpint (r_http_server_get_request_timeout (fixture->srv), ==, r_test_http_timeouts[__i].request);

  if (r_test_http_timeouts[__i].first[0] != 0)
    r_test_http_conn_send (fixture, r_test_http_timeouts[__i].first);
  r_test_http_conn_wait (fixture, r_test_http_timeouts[__i].wait1);
  if (r_test_http_timeouts[__i].second[0] != 0)
    r_test_http_conn_send (fixture, r_test_http_timeouts[__i].second);
  r_test_http_conn_wait (fixture, r_test_http_timeouts[__i].wait2);
  while (!fixture->eos)
    r_test_http_conn_step (fixture);

  r_test_http_conn_assert (fixture, r_test_http_timeouts[__i].handled, r_test_http_timeouts[__i].statuses);
}
RTEST_END;

/* A client that doesn't get through the handshake doesn't begin a request either. */
RTEST_F (rhttpserverconn, handshake_timeout, RTEST_FAST | RTEST_SYSTEM)
{
  RHttpServer * srv;
  RSocketAddress * addr;

  r_assert_cmpptr ((srv = r_test_https_server_new (fixture, &addr)), !=, NULL);
  r_http_server_set_idle_timeout (srv, 10 * R_SECOND);
  r_socket_close (fixture->s);
  r_socket_unref (fixture->s);
  r_test_http_conn_connect (fixture, addr);

  r_test_http_conn_wait (fixture, 9 * R_SECOND);
  r_test_http_conn_send (fixture, "\x16\x03\x01\x01");    /* of a ClientHello */
  r_test_http_conn_wait (fixture, 1 * R_SECOND);
  while (!fixture->eos)
    r_test_http_conn_step (fixture);

  r_http_server_stop (srv, NULL, NULL, NULL);
  r_http_server_unref (srv);
  r_socket_address_unref (addr);
}
RTEST_END;

/* Let @time pass, and the server go on with what there is to do until then. */
static void
r_test_http_conn_pass (RTEST_FIXTURE_STRUCT (rhttpserverconn) * f, RClockTime time)
{
  ruint i;

  for (i = 0; i < 10; i++) {
    r_ev_loop_run (f->loop, R_EV_LOOP_RUN_NOWAIT);
    r_thread_usleep (1000);
  }
  r_assert (r_test_clock_update_time (f->clock, r_clock_get_time (f->clock) + time));
  r_ev_loop_run (f->loop, R_EV_LOOP_RUN_NOWAIT);
}

static const struct {
  const rchar * request;
  ruint count;
  rboolean shutdown;        /* the client has closed its side */
} r_test_http_unread[] = {
  { "GET /large HTTP/1.1\r\nHost: x\r\n\r\n", 8, FALSE },
  { "GET /huge HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", 1, FALSE },
  { "GET /huge HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", 1, TRUE },
};

/* A client that takes nothing more of a response is let go of, and can tell that it
 * hasn't got all of it. */
RTEST_LOOP_F (rhttpserverconn, send_timeout, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_http_unread))
{
  ruint8 * data;
  rsize total = 0, n = 0;
  RSocketStatus res;
  ruint i;

  r_assert_cmpint (r_http_server_get_send_timeout (fixture->srv), ==, 60 * R_SECOND);
  r_http_server_set_send_timeout (fixture->srv, 20 * R_SECOND);
  r_assert_cmpint (r_http_server_get_send_timeout (fixture->srv), ==, 20 * R_SECOND);
  r_assert (r_http_server_set_handler (fixture->srv, "/large", -1, r_test_http_large_handler, NULL, NULL));
  r_assert (r_http_server_set_handler (fixture->srv, "/huge", -1, r_test_http_large_handler,
        RSIZE_TO_POINTER (32), NULL));
  for (i = 0; i < r_test_http_unread[__i].count; i++)
    r_test_http_conn_send (fixture, r_test_http_unread[__i].request);
  if (r_test_http_unread[__i].shutdown)
    r_assert_cmpint (r_socket_shutdown (fixture->s, FALSE, TRUE), ==, R_SOCKET_OK);

  /* The connection has a reference to the server. */
  while (r_ref_refcount (fixture->srv) == 1)
    r_ev_loop_run (fixture->loop, R_EV_LOOP_RUN_NOWAIT);
  for (i = 0; r_ref_refcount (fixture->srv) > 1; i++)
    r_test_http_conn_pass (fixture, 5 * R_SECOND);
  r_assert_cmpuint (i, >=, 4);

  r_assert_cmpptr ((data = r_malloc (64 * 1024)), !=, NULL);
  while ((res = r_socket_receive (fixture->s, data, 64 * 1024, &n)) == R_SOCKET_WOULD_BLOCK ||
      (res == R_SOCKET_OK && n > 0)) {
    if (res == R_SOCKET_OK)
      total += n;
  }
  r_free (data);
  r_assert_cmpint (res, !=, R_SOCKET_OK);
  r_assert_cmpuint (total, <, 32 << 20);
}
RTEST_END;

RTEST_F (rhttpserverconn, no_send_timeout, RTEST_FAST | RTEST_SYSTEM)
{
  ruint i;

  r_http_server_set_send_timeout (fixture->srv, 0);
  r_assert (r_http_server_set_handler (fixture->srv, "/huge", -1, r_test_http_large_handler,
        RSIZE_TO_POINTER (32), NULL));
  r_test_http_conn_send (fixture, r_test_http_unread[1].request);
  while (r_ref_refcount (fixture->srv) == 1)
    r_ev_loop_run (fixture->loop, R_EV_LOOP_RUN_NOWAIT);
  for (i = 0; i < 10; i++)
    r_test_http_conn_pass (fixture, 1000 * R_SECOND);
  r_assert_cmpuint (r_ref_refcount (fixture->srv), >, 1);
}
RTEST_END;

/* What a client reads in 45 seconds. For the server it goes on with less where the
 * system tells how much has arrived. */
#ifdef R_OS_LINUX
#define R_TEST_HTTP_SLOW_READ   (512 * 1024)
#else
#define R_TEST_HTTP_SLOW_READ   (2048 * 1024)
#endif

/* One that goes on with it can take its time. */
RTEST_F (rhttpserverconn, slow_client, RTEST_FAST | RTEST_SYSTEM)
{
  ruint8 * data;
  rsize total = 0, next = 0, n = 0;
  RSocketStatus res;
  ruint i;

  r_assert (r_http_server_set_handler (fixture->srv, "/huge", -1, r_test_http_large_handler,
        RSIZE_TO_POINTER (16), NULL));
  r_assert_cmpptr ((data = r_malloc (64 * 1024)), !=, NULL);
#ifdef R_OS_LINUX
  /* Out of a large buffer it can read this much without the server getting to know. */
  r_assert (r_socket_set_option (fixture->s, SOL_SOCKET, SO_RCVBUF, 128 * 1024));
#endif
  r_test_http_conn_send (fixture, r_test_http_unread[1].request);
  while ((res = r_socket_receive (fixture->s, data, 64 * 1024, &n)) != R_SOCKET_OK || n > 0) {
    if (res == R_SOCKET_OK)
      total += n;
    else
      r_assert_cmpint (res, ==, R_SOCKET_WOULD_BLOCK);
    r_ev_loop_run (fixture->loop, R_EV_LOOP_RUN_NOWAIT);
    if (total >= next) {
      next += R_TEST_HTTP_SLOW_READ;
      for (i = 0; i < 3; i++)
        r_test_http_conn_pass (fixture, 15 * R_SECOND);
    }
  }
  r_free (data);
  r_assert_cmpuint (total, >, 16 << 20);
}
RTEST_END;

#ifdef R_OS_LINUX
/* So does one that is still sending, after the server has nothing more for it. */
RTEST_F (rhttpserverconn, last_response_to_slow_client, RTEST_FAST | RTEST_SYSTEM)
{
  static ruint8 data[128 * 1024];
  rsize total = 0, n = 0;
  RSocketStatus res;
  ruint i;

  r_assert (r_http_server_set_handler (fixture->srv, "/one", -1, r_test_http_large_handler,
        RSIZE_TO_POINTER (1), NULL));
  r_assert (r_socket_set_option (fixture->s, SOL_SOCKET, SO_RCVBUF, 64 * 1024));
  r_test_http_conn_send (fixture, "GET /one HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
  for (i = 0; i < 20; i++)
    r_ev_loop_run (fixture->loop, R_EV_LOOP_RUN_NOWAIT);

  while ((res = r_socket_receive (fixture->s, data, sizeof (data), &n)) != R_SOCKET_OK || n > 0) {
    if (res == R_SOCKET_OK) {
      total += n;
      if (total < 512 * 1024)
        r_test_http_conn_send (fixture, "GET /b HTTP/1.1\r\nHost: x\r\n\r\n");
      r_test_http_conn_pass (fixture, 4 * R_SECOND);
    } else {
      r_assert_cmpint (res, ==, R_SOCKET_WOULD_BLOCK);
      r_ev_loop_run (fixture->loop, R_EV_LOOP_RUN_NOWAIT);
    }
  }
  r_assert_cmpuint (total, >, 1 << 20);
}
RTEST_END;
#endif

/* The time that a handler takes is its own. */
static RHttpResponse *
r_test_http_slow_handler (rpointer data, RHttpRequest * req, RSocketAddress * addr,
    RHttpServer * server)
{
  RTEST_FIXTURE_STRUCT (rhttpserverconn) * f = data;

  r_assert (r_test_clock_update_time (f->clock, r_clock_get_time (f->clock) + 1000 * R_SECOND));
  return r_test_http_conn_handler (data, req, addr, server);
}

RTEST_F (rhttpserverconn, slow_handler, RTEST_FAST | RTEST_SYSTEM)
{
  rchar str[64];

  r_assert (r_http_server_set_handler (fixture->srv, "/slow", -1, r_test_http_slow_handler, fixture, NULL));
  r_test_http_conn_send (fixture, "POST /slow HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\n\r\nx");
  while (!fixture->eos && fixture->size == 0)
    r_test_http_conn_step (fixture);
  r_test_http_conn_assert (fixture, "/slow:x;", "200,");
  r_test_http_conn_send (fixture, "GET /a HTTP/1.1\r\nHost: x\r\n\r\n");
  while (!fixture->eos && r_strlen (r_test_http_statuses (fixture->answer, str, sizeof (str))) < 8)
    r_test_http_conn_step (fixture);
  r_test_http_conn_assert (fixture, "/slow:x;/a:;", "200,200,");
}
RTEST_END;

#define R_TEST_HTTP_100_X \
  "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
#define R_TEST_HTTP_500_X \
  R_TEST_HTTP_100_X R_TEST_HTTP_100_X R_TEST_HTTP_100_X R_TEST_HTTP_100_X R_TEST_HTTP_100_X

static const struct {
  const rchar * request;
  const rchar * more;       /* sent again and again */
  const rchar * statuses;
  RClockTime wait;
  rboolean leave;
} r_test_http_refused[] = {
  { "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 99999999\r\n\r\n",
    "GET /b HTTP/1.1\r\nHost: x\r\n\r\n", "413,", 0, TRUE },
  { "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 99999999\r\n\r\n",
    "GET /b HTTP/1.1\r\nHost: x\r\n\r\n", "413,", 10 * R_SECOND, FALSE },
  /* A header without an end */
  { "GET /a HTTP/1.1\r\nHost: x\r\n",
    "X: " R_TEST_HTTP_500_X R_TEST_HTTP_500_X "\r\n", "431,", 0, TRUE },
};

/* A client that is still sending when it is refused can go on with that, and isn't
 * cut off before it has read the answer. That doesn't last forever. */
RTEST_LOOP_F (rhttpserverconn, refused_while_sending, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_http_refused))
{
  ruint i;

  r_test_http_conn_send (fixture, r_test_http_refused[__i].request);
  for (i = 0; i < 100; i++) {
    r_test_http_conn_send (fixture, r_test_http_refused[__i].more);
    r_test_http_conn_step (fixture);
  }
  while (!fixture->eos)
    r_test_http_conn_step (fixture);
  r_test_http_conn_assert (fixture, "", r_test_http_refused[__i].statuses);

  for (i = 0; i < 100; i++) {
    r_test_http_conn_send (fixture, r_test_http_refused[__i].more);
    r_ev_loop_run (fixture->loop, R_EV_LOOP_RUN_NOWAIT);
  }
  r_assert_cmpuint (r_ref_refcount (fixture->srv), >, 1);
  if (r_test_http_refused[__i].leave)
    r_socket_close (fixture->s);
  r_assert (r_test_clock_update_time (fixture->clock,
        r_clock_get_time (fixture->clock) + r_test_http_refused[__i].wait));
  /* The connection has a reference to the server. */
  while (r_ref_refcount (fixture->srv) > 1)
    r_ev_loop_run (fixture->loop, R_EV_LOOP_RUN_NOWAIT);
}
RTEST_END;

/* Nor is one that sends more after its last request, however long it takes to read
 * the response. While it waits for more of that the clock stands still, or the server
 * could give up on what is still on its way. */
RTEST_F (rhttpserverconn, last_response_is_complete, RTEST_FAST | RTEST_SYSTEM)
{
  ruint8 * data;
  rsize total = 0, n = 0;
  RSocketStatus res;
  ruint i;

  r_assert (r_http_server_set_handler (fixture->srv, "/large", -1, r_test_http_large_handler, NULL, NULL));
  r_assert_cmpptr ((data = r_malloc (64 * 1024)), !=, NULL);
  r_test_http_conn_send (fixture, "GET /large HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
      "GET /b HTTP/1.1\r\nHost: x\r\n\r\n");
  for (i = 0; i < 10; i++)
    r_ev_loop_run (fixture->loop, R_EV_LOOP_RUN_NOWAIT);
  r_test_http_conn_send (fixture, "GET /b HTTP/1.1\r\nHost: x\r\n\r\n");

  while ((res = r_socket_receive (fixture->s, data, 64 * 1024, &n)) != R_SOCKET_OK || n > 0) {
    if (res == R_SOCKET_OK) {
      total += n;
      r_assert (r_test_clock_update_time (fixture->clock, r_clock_get_time (fixture->clock) + R_SECOND));
    } else {
      r_assert_cmpint (res, ==, R_SOCKET_WOULD_BLOCK);
    }
    r_ev_loop_run (fixture->loop, R_EV_LOOP_RUN_NOWAIT);
  }
  r_free (data);
  r_assert_cmpuint (total, >, 4 << 20);
}
RTEST_END;

/* It reads no more once the response begins. */
static rboolean
r_test_tls_client_appdata_once (rpointer data, RBuffer * buf, rpointer session)
{
  RTestTLSClient * c = data;

  r_ev_tcp_recv_stop (c->tcp);
  return r_test_tls_client_appdata (data, buf, session);
}

static const RTLSCallbacks g_test_tls_client_once_cbs = {
  NULL, r_test_tls_client_hs_done, r_test_tls_client_out,
  r_test_tls_client_appdata_once, NULL, NULL, NULL, NULL,
};

/* With TLS the client gets no close_notify either. */
RTEST_LOOP_F (rhttpserverconn, https_send_timeout, RTEST_FAST | RTEST_SYSTEM, 0,
    R_N_ELEMENTS (r_test_https_versions))
{
  RHttpServer * srv;
  RSocketAddress * addr;
  RTestTLSClient c = { NULL, NULL, NULL, NULL, NULL, R_TLS_VERSION_UNKNOWN, NULL,
      FALSE, FALSE, r_test_https_versions[__i],
      "GET /large HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n" };
  ruint i;

  r_assert_cmpptr ((srv = r_test_https_server_new (fixture, &addr)), !=, NULL);
  r_assert (r_http_server_set_handler (srv, "/large", -1, r_test_http_large_handler,
        RSIZE_TO_POINTER (16), NULL));
  c.loop = fixture->loop;
  r_assert_cmpptr ((c.prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((c.resp = r_buffer_new ()), !=, NULL);
  r_assert_cmpptr ((c.tls = r_tls_client_new (&g_test_tls_client_once_cbs, &c, NULL)), !=, NULL);
  r_assert_cmpptr ((c.tcp = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, fixture->loop)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_connect (c.tcp, addr, r_test_tls_client_connected, &c, NULL), >=, R_SOCKET_OK);
  while (!c.got_response)
    r_ev_loop_run (fixture->loop, R_EV_LOOP_RUN_NOWAIT);

  /* The connection has a reference to the server. */
  for (i = 0; r_ref_refcount (srv) > 1; i++)
    r_test_http_conn_pass (fixture, 15 * R_SECOND);
  r_assert_cmpuint (i, >=, 4);
  r_assert (!c.eos);

  r_ev_tcp_abort (c.tcp, NULL, NULL, NULL);
  r_ev_tcp_unref (c.tcp);
  r_tls_client_unref (c.tls);
  r_buffer_unref (c.resp);
  r_prng_unref (c.prng);
  r_http_server_stop (srv, NULL, NULL, NULL);
  r_ev_loop_run (fixture->loop, R_EV_LOOP_RUN_NOWAIT);
  r_http_server_unref (srv);
  r_socket_address_unref (addr);
}
RTEST_END;

#ifdef R_OS_LINUX
/* That is for as long as something is sent. The end of the session is the last of it. */
RTEST_LOOP_F (rhttpserverconn, https_send_timeout_ends, RTEST_FAST | RTEST_SYSTEM, 0,
    R_N_ELEMENTS (r_test_https_versions))
{
  RHttpServer * srv;
  RSocketAddress * addr;
  RTestTLSClient c = { NULL, NULL, NULL, NULL, NULL, R_TLS_VERSION_UNKNOWN, NULL,
      FALSE, FALSE, r_test_https_versions[__i], "GET /one HTTP/1.1\r\nHost: x\r\n\r\n" };
  RClockTime start;
  ruint i;

  r_assert_cmpptr ((srv = r_test_https_server_new (fixture, &addr)), !=, NULL);
  r_http_server_set_send_timeout (srv, 4 * R_SECOND);
  r_assert (r_http_server_set_handler (srv, "/one", -1, r_test_http_large_handler,
        RSIZE_TO_POINTER (1), NULL));
  c.loop = fixture->loop;
  r_assert_cmpptr ((c.prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((c.resp = r_buffer_new ()), !=, NULL);
  r_assert_cmpptr ((c.tls = r_tls_client_new (&g_test_tls_client_once_cbs, &c, NULL)), !=, NULL);
  r_assert_cmpptr ((c.tcp = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, fixture->loop)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_connect (c.tcp, addr, r_test_tls_client_connected, &c, NULL), >=, R_SOCKET_OK);
  while (!c.got_response)
    r_ev_loop_run (fixture->loop, R_EV_LOOP_RUN_NOWAIT);
  r_tls_client_close (c.tls);
  for (i = 0; i < 20; i++) {
    r_ev_loop_run (fixture->loop, R_EV_LOOP_RUN_NOWAIT);
    r_thread_usleep (1000);
  }

  start = r_clock_get_time (fixture->clock);
  while (r_ref_refcount (srv) > 1)    /* the connection has one */
    r_test_http_conn_pass (fixture, R_SECOND);
  r_assert_cmpuint (r_clock_get_time (fixture->clock) - start, >=, 10 * R_SECOND);

  r_ev_tcp_abort (c.tcp, NULL, NULL, NULL);
  r_ev_tcp_unref (c.tcp);
  r_tls_client_unref (c.tls);
  r_buffer_unref (c.resp);
  r_prng_unref (c.prng);
  r_http_server_stop (srv, NULL, NULL, NULL);
  r_ev_loop_run (fixture->loop, R_EV_LOOP_RUN_NOWAIT);
  r_http_server_unref (srv);
  r_socket_address_unref (addr);
}
RTEST_END;
#endif

/* The same with TLS, where the end of the session, or what isn't a record at all,
 * says nothing about whether the client has read the answer. */
RTEST_LOOP_F (rhttpserverconn, https_refused, RTEST_FAST | RTEST_SYSTEM, 0,
    2 * R_N_ELEMENTS (r_test_https_versions))
{
  RHttpServer * srv;
  RSocketAddress * addr;
  RBuffer * buf;
  RTestTLSClient c = { NULL, NULL, NULL, NULL, NULL, R_TLS_VERSION_UNKNOWN, NULL,
      FALSE, FALSE, r_test_https_versions[__i % R_N_ELEMENTS (r_test_https_versions)],
      "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 99999999\r\n\r\n" };
  ruint i;

  r_assert_cmpptr ((srv = r_test_https_server_new (fixture, &addr)), !=, NULL);
  c.loop = fixture->loop;
  r_assert_cmpptr ((c.prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((c.resp = r_buffer_new ()), !=, NULL);
  r_assert_cmpptr ((c.tls = r_tls_client_new (&g_test_tls_client_cbs, &c, NULL)), !=, NULL);
  r_assert_cmpptr ((c.tcp = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, fixture->loop)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_connect (c.tcp, addr, r_test_tls_client_connected, &c, NULL), >=, R_SOCKET_OK);
  while (!c.eos)
    r_ev_loop_run (fixture->loop, R_EV_LOOP_RUN_NOWAIT);
  r_assert_cmpint (r_buffer_memcmp (c.resp, 0, "HTTP/1.1 413", 12), ==, 0);
  r_assert_cmpstr (fixture->handled, ==, "");

  if (__i < R_N_ELEMENTS (r_test_https_versions)) {
    r_tls_client_close (c.tls);
  } else {
    r_assert_cmpptr ((buf = r_buffer_new_dup ("not a record", 12)), !=, NULL);
    r_assert (r_ev_tcp_send_and_forget (c.tcp, buf));
    r_buffer_unref (buf);
  }
  for (i = 0; i < 10; i++) {
    r_ev_loop_run (fixture->loop, R_EV_LOOP_RUN_NOWAIT);
    r_thread_usleep (5 * 1000);
  }
  r_assert_cmpuint (r_ref_refcount (srv), >, 1);
  r_assert (r_test_clock_update_time (fixture->clock, r_clock_get_time (fixture->clock) + 10 * R_SECOND));
  /* The connection has a reference to the server. */
  while (r_ref_refcount (srv) > 1)
    r_ev_loop_run (fixture->loop, R_EV_LOOP_RUN_NOWAIT);

  r_ev_tcp_close (c.tcp, NULL, NULL, NULL);
  r_ev_tcp_unref (c.tcp);
  r_tls_client_unref (c.tls);
  r_buffer_unref (c.resp);
  r_prng_unref (c.prng);
  r_http_server_stop (srv, NULL, NULL, NULL);
  r_ev_loop_run (fixture->loop, R_EV_LOOP_RUN_NOWAIT);
  r_http_server_unref (srv);
  r_socket_address_unref (addr);
}
RTEST_END;
