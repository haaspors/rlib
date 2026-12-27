#include <rlib/rev.h>
#include "oomhook.h"
#ifdef R_OS_WIN32
#include <winsock2.h>
#else
#include <sys/socket.h>
#endif
#ifdef R_OS_UNIX
#include <sys/resource.h>
#include <unistd.h>
#endif

static void
new_connection_ready (rpointer data, REvTCP * newtcp, REvTCP * listening)
{
  (void) listening;
  *((REvTCP **)data) = r_ev_tcp_ref (newtcp);
}

static void
client_connected (rpointer data, REvTCP * evtcp, int status)
{
  (void) status;
  (void) evtcp;

  *((rboolean *)data) = TRUE;
}

static void
data_received (rpointer data, RBuffer * buf, REvTCP * evtcp)
{
  RBuffer ** b = data;

  (void) evtcp;

  if (buf == NULL)
    return;
  if (*b != NULL)
    r_buffer_unref (*b);
  *b = r_buffer_ref (buf);
}

static void
data_counted (rpointer data, RBuffer * buf, REvTCP * evtcp)
{
  (void) evtcp;
  if (buf != NULL)
    *((rsize *)data) += r_buffer_get_size (buf);
}

typedef struct {
  rsize bytes;
  rboolean eos;
} RTestRecvCount;

/* Count received bytes and note end-of-stream (recv NULL -- a clean FIN, or the
 * fallback delivered when a peer reset arrives with no error handler set). */
static void
data_count_eos (rpointer data, RBuffer * buf, REvTCP * evtcp)
{
  RTestRecvCount * c = data;
  (void) evtcp;
  if (buf == NULL) {
    c->eos = TRUE;
    return;
  }
  c->bytes += r_buffer_get_size (buf);
}

/* Accept then immediately close, to churn pollset add/remove. The accept path
 * drops its own ref after this returns; close holds its own until teardown. */
static void
accept_and_close (rpointer data, REvTCP * newtcp, REvTCP * listening)
{
  (void) data;
  (void) listening;
  r_ev_tcp_close (newtcp, NULL, NULL, NULL);
}

/* Helpers for the recv-error tests below, gated to the same backends -- see
 * the comment there for why only a Windows rpoll build is excluded. */
#if !(defined (R_OS_WIN32) && defined (R_EV_USE_RPOLL))
static void
error_received (rpointer data, REvTCP * evtcp, RSocketStatus error)
{
  (void) evtcp;
  *((RSocketStatus *)data) = error;
}

static void
eos_received (rpointer data, RBuffer * buf, REvTCP * evtcp)
{
  (void) evtcp;
  if (buf == NULL)
    *((rboolean *)data) = TRUE;
}
#endif

static void
error_noop (rpointer data, REvTCP * evtcp, RSocketStatus error)
{
  (void) data;
  (void) evtcp;
  (void) error;
}

static void
mark_true (rpointer data)
{
  *((rboolean *)data) = TRUE;
}

/* A server holding several recv-armed accepted connections tears the whole set
 * down -- listener and every client -- from inside one connection's recv
 * callback (what an HTTP request handler that stops the server does
 * mid-dispatch). Aborting the other, idle connections from within this dispatch
 * must remove each from the loop's pollset; a slot left behind points at a freed
 * watcher and makes the next poll fail. Holds a ref on each so the abort path
 * (not a final unref) drives teardown. */
typedef struct {
  REvTCP *  server;        /* the listener */
  REvTCP *  accepted[8];   /* server-side accepted connections, recv-armed */
  rsize     naccepted;
  rboolean  fired;
} RTestStopBurst;

static void stop_burst_recv (rpointer data, RBuffer * buf, REvTCP * evtcp);

/* Accept every incoming connection, hold a ref, and recv-arm it so each sits
 * idle in the loop's pollset until the burst tears the whole set down. */
static void
stop_burst_accept (rpointer data, REvTCP * newtcp, REvTCP * listening)
{
  RTestStopBurst * b = data;
  (void) listening;
  b->accepted[b->naccepted] = r_ev_tcp_ref (newtcp);
  r_ev_tcp_recv_start (b->accepted[b->naccepted], NULL, stop_burst_recv, b, NULL);
  b->naccepted++;
}

static void
stop_burst_recv (rpointer data, RBuffer * buf, REvTCP * evtcp)
{
  RTestStopBurst * b = data;
  rsize i;

  (void) buf;
  (void) evtcp;
  if (b->fired)
    return;
  b->fired = TRUE;

  /* Tear everything down from inside this dispatch, like r_http_server_stop:
   * the listener first, then every accepted connection (including this one). */
  r_ev_tcp_abort (b->server, NULL, NULL, NULL);
  for (i = 0; i < b->naccepted; i++)
    r_ev_tcp_abort (b->accepted[i], NULL, NULL, NULL);
}

RTEST (revtcp, server_stop_burst_during_recv, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RSocketAddress * addr;
  REvTCP * server;
  REvTCP * client[3] = { NULL, NULL, NULL };
  const rsize n = 3;
  RTestStopBurst burst = { NULL, { NULL }, 0, FALSE };
  rboolean conn[3] = { FALSE, FALSE, FALSE };
  rsize i;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((server = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_bind (server, addr, TRUE), ==, R_SOCKET_OK);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_ev_tcp_get_local_address (server)), !=, NULL);
  burst.server = server;
  r_assert_cmpint (r_ev_tcp_listen (server, 10, stop_burst_accept, &burst, NULL), ==, R_SOCKET_OK);

  /* Open n connections; the listener accepts and recv-arms each so all sit idle
   * in the pollset, then send on the last to trigger the burst from its
   * server-side recv callback. */
  for (i = 0; i < n; i++)
    r_assert_cmpptr ((client[i] = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  for (i = 0; i < n; i++)
    r_assert_cmpint (r_ev_tcp_connect (client[i], addr, client_connected, &conn[i], NULL), ==, R_SOCKET_WOULD_BLOCK);
  r_socket_address_unref (addr);

  while (burst.naccepted < n)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);

  /* Send on the last client: its server-side recv callback runs the burst. */
  r_assert (r_ev_tcp_send_dup (client[n - 1], "go", 2, NULL, NULL, NULL));

  /* The loop must drain to zero -- no orphaned dead fd left spinning select(). */
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);

  for (i = 0; i < burst.naccepted; i++)
    r_ev_tcp_unref (burst.accepted[i]);
  for (i = 0; i < n; i++) {
    r_ev_tcp_abort (client[i], NULL, NULL, NULL);
    r_ev_tcp_unref (client[i]);
  }
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_ev_tcp_unref (server);
  r_ev_loop_unref (loop);
}
RTEST_END;

RTEST (revtcp, listen_connect_accept_send_recv, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RSocketAddress * addr;
  REvTCP * server, * servcli = NULL, * client;
  rboolean conn = FALSE;
  RBuffer * buf = NULL;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((client = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((server = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_bind (server, addr, TRUE), ==, R_SOCKET_OK);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_ev_tcp_get_local_address (server)), !=, NULL);

  r_assert_cmpint (r_ev_tcp_listen (server, 10, new_connection_ready, &servcli, NULL), ==, R_SOCKET_OK);
  r_assert_cmpptr (servcli, ==, NULL);
  r_assert_cmpint (r_ev_tcp_connect (client, addr, client_connected, &conn, NULL), ==, R_SOCKET_WOULD_BLOCK);
  r_socket_address_unref (addr);

  while (servcli == NULL)
    r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE), >, 0);
  r_assert (conn);
  r_assert (r_ev_tcp_close (server, NULL, NULL, NULL));
  r_ev_tcp_unref (server);

  r_assert (r_ev_tcp_send_dup (client, "foobar", 6, NULL, NULL, NULL));
  r_assert (r_ev_tcp_recv_start (servcli, NULL, data_received, &buf, NULL));
  while (buf == NULL)
    r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE), >, 0);
  r_assert (r_ev_tcp_recv_stop (servcli));

  r_assert_cmpbufsstr (buf, 0, -1, ==, "foobar");
  r_buffer_unref (buf);

  r_assert (r_ev_tcp_close (client, NULL, NULL, NULL));
  r_assert (r_ev_tcp_close (servcli, NULL, NULL, NULL));
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);

  r_ev_tcp_unref (client);
  r_ev_tcp_unref (servcli);
  r_ev_loop_unref (loop);
}
RTEST_END;

typedef struct {
  RSocketAddress * peer;
  rboolean accepted;
} RTestAcceptFrom;

static void
connection_from (rpointer data, REvTCP * newtcp, REvTCP * listening)
{
  RTestAcceptFrom * from = data;
  RSocketAddress * addr = r_ev_tcp_get_remote_address (newtcp);

  (void) listening;
  if (addr != NULL) {
    if (r_socket_address_is_equal (addr, from->peer))
      from->accepted = TRUE;
    r_socket_address_unref (addr);
  }
}

/* One that is gone before it was accepted doesn't make the next one wait. The clock
 * stands still, so waiting would be for ever. */
RTEST (revtcp, accept_after_reset, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RSocketAddress * addr;
  REvTCP * server;
  RSocket * peers[2];
  RTestAcceptFrom from = { NULL, FALSE };
  ruint i;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert_cmpptr ((server = r_ev_tcp_new_bind (addr, loop)), !=, NULL);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_ev_tcp_get_local_address (server)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_listen (server, 10, connection_from, &from, NULL), ==, R_SOCKET_OK);

  for (i = 0; i < R_N_ELEMENTS (peers); i++) {
    r_assert_cmpptr ((peers[i] = r_socket_new (R_SOCKET_FAMILY_IPV4,
            R_SOCKET_TYPE_STREAM, R_SOCKET_PROTOCOL_TCP)), !=, NULL);
    r_assert (r_socket_set_blocking (peers[i], TRUE));
    r_assert_cmpint (r_socket_connect (peers[i], addr), ==, R_SOCKET_OK);
  }
  r_socket_address_unref (addr);
  r_assert_cmpptr ((from.peer = r_socket_get_local_address (peers[1])), !=, NULL);
  r_assert (r_socket_set_linger (peers[0], TRUE, 0));
  r_socket_close (peers[0]);

  for (i = 0; i < 2000 && !from.accepted; i++) {
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
    r_thread_usleep (1000);
  }
  r_assert (from.accepted);

  for (i = 0; i < R_N_ELEMENTS (peers); i++)
    r_socket_unref (peers[i]);
  r_socket_address_unref (from.peer);
  r_ev_tcp_abort (server, NULL, NULL, NULL);
  r_ev_tcp_unref (server);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* Queue several sends back-to-back and confirm every byte arrives, exercising
 * the ordered send queue (a completion backend posts one send at a time and
 * re-arms the next from each completion) and repeated receive completions. */
RTEST (revtcp, queued_send_recv, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RSocketAddress * addr;
  REvTCP * server, * servcli = NULL, * client;
  rboolean conn = FALSE;
  rsize received = 0;
  ruint8 chunk[1024];
  ruint i;
  const ruint nsends = 8;

  r_memset (chunk, 0x5a, sizeof (chunk));

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((client = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((server = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_bind (server, addr, TRUE), ==, R_SOCKET_OK);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_ev_tcp_get_local_address (server)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_listen (server, 10, new_connection_ready, &servcli, NULL), ==, R_SOCKET_OK);
  r_assert_cmpint (r_ev_tcp_connect (client, addr, client_connected, &conn, NULL), ==, R_SOCKET_WOULD_BLOCK);
  r_socket_address_unref (addr);

  while (servcli == NULL)
    r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE), >, 0);
  r_assert (conn);
  r_assert (r_ev_tcp_close (server, NULL, NULL, NULL));
  r_ev_tcp_unref (server);

  r_assert (r_ev_tcp_recv_start (servcli, NULL, data_counted, &received, NULL));
  for (i = 0; i < nsends; i++)
    r_assert (r_ev_tcp_send_dup (client, chunk, sizeof (chunk), NULL, NULL, NULL));

  while (received < (rsize)nsends * sizeof (chunk))
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
  r_assert_cmpuint (received, ==, (rsize)nsends * sizeof (chunk));
  r_assert (r_ev_tcp_recv_stop (servcli));

  r_assert (r_ev_tcp_close (client, NULL, NULL, NULL));
  r_assert (r_ev_tcp_close (servcli, NULL, NULL, NULL));
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);

  r_ev_tcp_unref (client);
  r_ev_tcp_unref (servcli);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* These two exercise an abortive close (peer RST) and assert the client
 * observes it promptly. Every backend manages this except a forced Windows
 * rpoll build: there, an abortive RST on a loopback socket is intermittently
 * not surfaced by the Windows stack (recv keeps returning WOULDBLOCK) until a
 * multi-second TCP abort timeout. Linux poll surfaces it via the recv error,
 * and the Windows IOCP default pre-posts overlapped reads, so gate the pair off
 * Windows rpoll only. */
#if !(defined (R_OS_WIN32) && defined (R_EV_USE_RPOLL))
RTEST (revtcp, recv_error_handler, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RSocketAddress * addr;
  REvTCP * server, * servcli = NULL, * client;
  rboolean conn = FALSE;
  RBuffer * buf = NULL;
  RSocketStatus err = R_SOCKET_OK;
  ruint i;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((client = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((server = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_bind (server, addr, TRUE), ==, R_SOCKET_OK);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_ev_tcp_get_local_address (server)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_listen (server, 10, new_connection_ready, &servcli, NULL), ==, R_SOCKET_OK);
  r_assert_cmpint (r_ev_tcp_connect (client, addr, client_connected, &conn, NULL), ==, R_SOCKET_WOULD_BLOCK);
  r_socket_address_unref (addr);

  while (servcli == NULL)
    r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE), >, 0);
  r_assert (conn);
  r_assert (r_ev_tcp_close (server, NULL, NULL, NULL));
  r_ev_tcp_unref (server);

  /* Client just receives + reports errors. It deliberately does not send:
   * a pending client send racing the peer's reset makes the client discover
   * the dead connection via its own retransmission timeout (~tens of seconds)
   * rather than via the incoming RST, which is what made this flaky. */
  r_ev_tcp_set_error_handler (client, error_received, &err, NULL);
  r_assert (r_ev_tcp_recv_start (client, NULL, data_received, &buf, NULL));

  /* Abort servcli so the idle client observes a connection-reset error rather
   * than EOF. SO_LINGER with a zero timeout makes the closing handle send a
   * TCP RST immediately and deterministically (abort adds no FIN that would
   * pre-empt it). */
  r_assert (r_socket_set_linger (r_ev_tcp_get_socket (servcli), TRUE, 0));
  r_assert (r_ev_tcp_abort (servcli, NULL, NULL, NULL));
  r_ev_tcp_unref (servcli);

  /* Process the deferred close (which sends the RST) and the reset the
   * client then observes; fall back to a blocking run if the reset has
   * not landed yet. */
  for (i = 0; i < 16 && err == R_SOCKET_OK; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
  while (err == R_SOCKET_OK)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);

  r_assert_cmpint (err, !=, R_SOCKET_OK);
  r_assert_cmpptr (buf, ==, NULL);          /* no data, only the error */

  r_assert (r_ev_tcp_close (client, NULL, NULL, NULL));
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_ev_tcp_unref (client);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* Same reset as above, but with no error handler installed: the receive
 * error must fall back to the end-of-stream notification (recv NULL)
 * rather than abort or stall. */
RTEST (revtcp, recv_error_no_handler, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RSocketAddress * addr;
  REvTCP * server, * servcli = NULL, * client;
  rboolean conn = FALSE, eos = FALSE;
  ruint i;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((client = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((server = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_bind (server, addr, TRUE), ==, R_SOCKET_OK);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_ev_tcp_get_local_address (server)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_listen (server, 10, new_connection_ready, &servcli, NULL), ==, R_SOCKET_OK);
  r_assert_cmpint (r_ev_tcp_connect (client, addr, client_connected, &conn, NULL), ==, R_SOCKET_WOULD_BLOCK);
  r_socket_address_unref (addr);

  while (servcli == NULL)
    r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE), >, 0);
  r_assert (conn);
  r_assert (r_ev_tcp_close (server, NULL, NULL, NULL));
  r_ev_tcp_unref (server);

  /* Idle client (no pending send, see recv_error_handler); force an immediate,
   * deterministic RST from the peer. */
  r_assert (r_ev_tcp_recv_start (client, NULL, eos_received, &eos, NULL));
  r_assert (r_socket_set_linger (r_ev_tcp_get_socket (servcli), TRUE, 0));
  r_assert (r_ev_tcp_abort (servcli, NULL, NULL, NULL));
  r_ev_tcp_unref (servcli);

  for (i = 0; i < 16 && !eos; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
  while (!eos)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  r_assert (eos);

  r_assert (r_ev_tcp_close (client, NULL, NULL, NULL));
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_ev_tcp_unref (client);
  r_ev_loop_unref (loop);
}
RTEST_END;
#endif /* !(R_OS_WIN32 && R_EV_USE_RPOLL) */

/* The error handler's data is released (via datanotify) both when it is
 * replaced and when the socket is freed. */
RTEST (revtcp, error_handler_data_freed, RTEST_FAST)
{
  REvLoop * loop;
  RClock * clock;
  REvTCP * evtcp;
  rboolean freed = FALSE;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((evtcp = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);

  r_ev_tcp_set_error_handler (evtcp, error_noop, &freed, mark_true);
  r_ev_tcp_set_error_handler (evtcp, NULL, NULL, NULL);   /* replace -> frees old */
  r_assert (freed);

  freed = FALSE;
  r_ev_tcp_set_error_handler (evtcp, error_noop, &freed, mark_true);
  r_ev_tcp_unref (evtcp);                                  /* free -> frees data */
  r_assert (freed);

  r_ev_loop_unref (loop);
}
RTEST_END;

/* A graceful close with data still queued must flush every queued byte before
 * the half-close: the peer receives all of it, then EOF. r_ev_tcp_send only
 * queues and defers the write, so closing in the same tick leaves the queue
 * non-empty and exercises the deferred-finalize path (close-with-pending-send),
 * which no other test reaches. */
RTEST (revtcp, close_flushes_pending_send, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RSocketAddress * addr;
  REvTCP * server, * servcli = NULL, * client;
  rboolean conn = FALSE;
  RTestRecvCount rc = { 0, FALSE };
  ruint8 chunk[4096];
  ruint i;
  const ruint nsends = 16;

  r_memset (chunk, 0x5a, sizeof (chunk));

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((client = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((server = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_bind (server, addr, TRUE), ==, R_SOCKET_OK);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_ev_tcp_get_local_address (server)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_listen (server, 10, new_connection_ready, &servcli, NULL), ==, R_SOCKET_OK);
  r_assert_cmpint (r_ev_tcp_connect (client, addr, client_connected, &conn, NULL), ==, R_SOCKET_WOULD_BLOCK);
  r_socket_address_unref (addr);

  while (servcli == NULL)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  r_assert (conn);
  r_assert (r_ev_tcp_close (server, NULL, NULL, NULL));
  r_ev_tcp_unref (server);

  r_assert (r_ev_tcp_recv_start (servcli, NULL, data_count_eos, &rc, NULL));

  /* Queue, then close in the same tick: the queue is non-empty, so close must
   * drain it before the half-close. */
  for (i = 0; i < nsends; i++)
    r_assert (r_ev_tcp_send_dup (client, chunk, sizeof (chunk), NULL, NULL, NULL));
  r_assert (r_ev_tcp_close (client, NULL, NULL, NULL));

  while (!rc.eos)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);

  r_assert_cmpuint (rc.bytes, ==, (rsize)nsends * sizeof (chunk));

  r_assert (r_ev_tcp_close (servcli, NULL, NULL, NULL));
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_ev_tcp_unref (client);
  r_ev_tcp_unref (servcli);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* abort() discards everything still queued, so the peer must NOT receive the
 * full payload. Many sends are queued; a completion backend posts only the
 * head, a readiness backend posts none -- either way the bulk is dropped. */
RTEST (revtcp, abort_drops_pending_send, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RSocketAddress * addr;
  REvTCP * server, * servcli = NULL, * client;
  rboolean conn = FALSE;
  RTestRecvCount rc = { 0, FALSE };
  ruint8 chunk[4096];
  ruint i;
  const ruint nsends = 32;

  r_memset (chunk, 0x5a, sizeof (chunk));

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((client = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((server = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_bind (server, addr, TRUE), ==, R_SOCKET_OK);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_ev_tcp_get_local_address (server)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_listen (server, 10, new_connection_ready, &servcli, NULL), ==, R_SOCKET_OK);
  r_assert_cmpint (r_ev_tcp_connect (client, addr, client_connected, &conn, NULL), ==, R_SOCKET_WOULD_BLOCK);
  r_socket_address_unref (addr);

  while (servcli == NULL)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  r_assert (conn);
  r_assert (r_ev_tcp_close (server, NULL, NULL, NULL));
  r_ev_tcp_unref (server);

  r_assert (r_ev_tcp_recv_start (servcli, NULL, data_count_eos, &rc, NULL));

  for (i = 0; i < nsends; i++)
    r_assert (r_ev_tcp_send_dup (client, chunk, sizeof (chunk), NULL, NULL, NULL));
  r_assert (r_ev_tcp_abort (client, NULL, NULL, NULL));
  /* Drop our ref now: a proactor backend defers the socket close until its
   * cancelled overlapped ops drain, so the peer only sees the end once the last
   * ref goes. A reactor backend already closed inside abort. */
  r_ev_tcp_unref (client);

  while (!rc.eos)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);

  r_assert_cmpuint (rc.bytes, <, (rsize)nsends * sizeof (chunk));

  r_assert (r_ev_tcp_close (servcli, NULL, NULL, NULL));
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_ev_tcp_unref (servcli);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* Long enough for loopback data to complete an already posted receive. */
#define RTEST_LOOPBACK_SETTLE_US    (50 * 1000)

static void
connection_counted (rpointer data, REvTCP * newtcp, REvTCP * listening)
{
  (void) newtcp;
  (void) listening;
  (*(ruint *)data)++;
}

static RSocket *
r_test_connect_socket (const RSocketAddress * addr)
{
  RSocket * ret;

  r_assert_cmpptr ((ret = r_socket_new (R_SOCKET_FAMILY_IPV4,
          R_SOCKET_TYPE_STREAM, R_SOCKET_PROTOCOL_TCP)), !=, NULL);
  r_assert (r_socket_set_blocking (ret, TRUE));
  r_assert_cmpint (r_socket_connect (ret, addr), ==, R_SOCKET_OK);
  return ret;
}

static RSocket *
r_test_listen_socket (RSocketAddress ** addr)
{
  RSocket * ret;

  r_assert_cmpptr ((ret = r_socket_new (R_SOCKET_FAMILY_IPV4,
          R_SOCKET_TYPE_STREAM, R_SOCKET_PROTOCOL_TCP)), !=, NULL);
  r_assert_cmpptr ((*addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert_cmpint (r_socket_bind (ret, *addr, TRUE), ==, R_SOCKET_OK);
  r_socket_address_unref (*addr);
  r_assert_cmpptr ((*addr = r_socket_get_local_address (ret)), !=, NULL);
  r_assert_cmpint (r_socket_listen (ret), ==, R_SOCKET_OK);
  r_assert (r_socket_set_blocking (ret, TRUE));
  return ret;
}

/* Connecting to @addr is refused, and nobody else gets the port while the socket has it.
 * One that is only bound won't do, as some systems just don't answer then. */
static RSocket *
r_test_refusing_socket (RSocketAddress ** addr)
{
  RSocket * listener = r_test_listen_socket (addr), * peer = r_test_connect_socket (*addr), * ret;

  r_assert_cmpptr ((ret = r_socket_accept (listener, NULL)), !=, NULL);
  r_socket_unref (peer);
  r_socket_unref (listener);
  return ret;
}

/* Data can arrive between the last loop iteration and recv_stop. It must not be
 * delivered after the stop, and must not be lost to a later recv_start. */
RTEST (revtcp, recv_stop_with_data_pending, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RSocketAddress * addr;
  REvTCP * server, * servcli = NULL;
  RSocket * peer;
  RTestRecvCount stopped = { 0, FALSE }, restarted = { 0, FALSE };
  rsize sent;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((server = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_bind (server, addr, TRUE), ==, R_SOCKET_OK);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_ev_tcp_get_local_address (server)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_listen (server, 1, new_connection_ready, &servcli, NULL), ==, R_SOCKET_OK);
  peer = r_test_connect_socket (addr);
  r_socket_address_unref (addr);
  while (servcli == NULL)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);

  r_assert (r_ev_tcp_recv_start (servcli, NULL, data_count_eos, &stopped, NULL));
  r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
  r_assert_cmpint (r_socket_send (peer, (const ruint8 *)"foo", 3, &sent), ==, R_SOCKET_OK);
  r_thread_usleep (RTEST_LOOPBACK_SETTLE_US);
  r_assert (r_ev_tcp_recv_stop (servcli));
  r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
  r_assert_cmpuint (stopped.bytes, ==, 0);

  r_assert (r_ev_tcp_recv_start (servcli, NULL, data_count_eos, &restarted, NULL));
  while (restarted.bytes < 3)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);

  /* Stop and start again without letting the loop run in between. */
  r_assert (r_ev_tcp_recv_stop (servcli));
  r_assert (r_ev_tcp_recv_start (servcli, NULL, data_count_eos, &restarted, NULL));
  r_assert_cmpint (r_socket_send (peer, (const ruint8 *)"quux", 4, &sent), ==, R_SOCKET_OK);
  while (restarted.bytes < 7)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpuint (restarted.bytes, ==, 7);
  r_assert_cmpuint (stopped.bytes, ==, 0);

  /* The same for an end of stream that arrives just before the close. */
  r_socket_close (peer);
  r_socket_unref (peer);
  r_thread_usleep (RTEST_LOOPBACK_SETTLE_US);
  r_ev_tcp_close (servcli, NULL, NULL, NULL);
  r_ev_tcp_close (server, NULL, NULL, NULL);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert (!restarted.eos);
  r_assert (!stopped.eos);

  r_ev_tcp_unref (servcli);
  r_ev_tcp_unref (server);
  r_ev_loop_unref (loop);
}
RTEST_END;

static RBuffer *
r_test_alloc_small (rpointer data, REvTCP * evtcp)
{
  (void) data;
  (void) evtcp;
  return r_buffer_new_alloc (NULL, 3, NULL);
}

static void
data_count_and_stop (rpointer data, RBuffer * buf, REvTCP * evtcp)
{
  data_count_eos (data, buf, evtcp);
  r_assert (r_ev_tcp_recv_stop (evtcp));
}

/* A receive callback that stops must not be called again, and starting again must
 * deliver the bytes left in the socket even though no more arrive. */
RTEST (revtcp, recv_stop_in_callback, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RSocketAddress * addr;
  REvTCP * server, * servcli = NULL;
  RSocket * peer;
  RTestRecvCount rc = { 0, FALSE };
  rsize sent, i;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((server = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_bind (server, addr, TRUE), ==, R_SOCKET_OK);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_ev_tcp_get_local_address (server)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_listen (server, 1, new_connection_ready, &servcli, NULL), ==, R_SOCKET_OK);
  peer = r_test_connect_socket (addr);
  r_socket_address_unref (addr);
  while (servcli == NULL)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);

  r_assert_cmpint (r_socket_send (peer, (const ruint8 *)"foobarbaz", 9, &sent), ==, R_SOCKET_OK);
  r_thread_usleep (RTEST_LOOPBACK_SETTLE_US);
  for (i = 1; i <= 3; i++) {
    r_assert (r_ev_tcp_recv_start (servcli, r_test_alloc_small, data_count_and_stop, &rc, NULL));
    while (rc.bytes < i * 3)
      r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
    r_assert_cmpuint (rc.bytes, ==, i * 3);
  }
  r_assert (!rc.eos);

  r_socket_close (peer);
  r_socket_unref (peer);
  r_ev_tcp_close (servcli, NULL, NULL, NULL);
  r_ev_tcp_close (server, NULL, NULL, NULL);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert (!rc.eos);

  r_ev_tcp_unref (servcli);
  r_ev_tcp_unref (server);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* An accepted connection whose peer is a plain blocking socket. */
typedef struct {
  REvLoop * loop;
  REvTCP * conn;
  RSocket * peer;
} RTestConn;

static void
r_test_conn_init_full (RTestConn * c, RClock * clock)
{
  RSocketAddress * addr;
  REvTCP * server;

  c->conn = NULL;
  r_assert_cmpptr ((c->loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert_cmpptr ((server = r_ev_tcp_new_bind (addr, c->loop)), !=, NULL);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_ev_tcp_get_local_address (server)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_listen (server, 1, new_connection_ready, &c->conn, NULL), ==, R_SOCKET_OK);
  c->peer = r_test_connect_socket (addr);
  r_socket_address_unref (addr);
  while (c->conn == NULL)
    r_ev_loop_run (c->loop, R_EV_LOOP_RUN_ONCE);
  r_ev_tcp_abort (server, NULL, NULL, NULL);
  r_ev_tcp_unref (server);
  r_ev_loop_run (c->loop, R_EV_LOOP_RUN_NOWAIT);
}

static void
r_test_conn_init (RTestConn * c)
{
  r_test_conn_init_full (c, NULL);
}

/* Let the system hold more than the peer has room for, so that it can't have everything before
 * it reads. Some systems enlarge a receive buffer well beyond the size that was set. */
static void
r_test_conn_limit_peer (RTestConn * c)
{
  r_assert (r_socket_set_option (c->peer, SOL_SOCKET, SO_RCVBUF, 64 * 1024));
  r_assert (r_socket_set_option (r_ev_tcp_get_socket (c->conn), SOL_SOCKET, SO_SNDBUF, 1024 * 1024));
}

static void
r_test_conn_clear (RTestConn * c)
{
  r_socket_close (c->peer);
  r_socket_unref (c->peer);
  r_ev_tcp_abort (c->conn, NULL, NULL, NULL);
  r_ev_tcp_unref (c->conn);
  r_assert_cmpuint (r_ev_loop_run (c->loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_ev_loop_unref (c->loop);
}

static void
r_test_conn_run (RTestConn * c, ruint n)
{
  while (n-- > 0)
    r_ev_loop_run (c->loop, R_EV_LOOP_RUN_NOWAIT);
}

#define RTEST_BLOCKING_SEND_SIZE    (2 * 1024 * 1024)

/* Queue more than the socket buffers of a loopback connection hold. */
static void
r_test_conn_block_send (RTestConn * c)
{
  ruint i;

  for (i = 0; i < 8; i++)
    r_assert (r_ev_tcp_send_take (c->conn, r_malloc0 (RTEST_BLOCKING_SEND_SIZE),
          RTEST_BLOCKING_SEND_SIZE, NULL, NULL, NULL));
  r_test_conn_run (c, 4);
}

static void
buffer_sent (rpointer data, RBuffer * buf, REvTCP * evtcp)
{
  (void) evtcp;
  *((RBuffer **)data) = buf;
}

/* A socket takes as much of a buffer as it has room for. The rest must follow
 * once the peer has read, for a buffer of several segments too. */
RTEST (revtcp, send_larger_than_socket_buffer, RTEST_FAST | RTEST_SYSTEM)
{
  RTestConn c;
  RBuffer * buf, * sent = NULL;
  RMem * mem;
  ruint8 * data, * in;
  rsize i, got, n;
  const rsize segsize = 1024 * 1024 + 7, total = segsize * 8;

  r_test_conn_init (&c);
  r_assert_cmpptr ((data = r_malloc (total)), !=, NULL);
  for (i = 0; i < total; i++)
    data[i] = (ruint8)(i * 31 + (i >> 12));
  r_assert_cmpptr ((buf = r_buffer_new ()), !=, NULL);
  for (i = 0; i < 8; i++) {
    r_assert_cmpptr ((mem = r_mem_new_wrapped (R_MEM_FLAG_READONLY,
            data + i * segsize, segsize, segsize, 0, NULL, NULL)), !=, NULL);
    r_assert (r_buffer_mem_append (buf, mem));
    r_mem_unref (mem);
  }

  r_assert (r_ev_tcp_send (c.conn, buf, buffer_sent, &sent, NULL));
  r_test_conn_run (&c, 4);
  r_assert (r_socket_set_blocking (c.peer, FALSE));
  r_assert_cmpptr ((in = r_malloc (total)), !=, NULL);
  for (got = 0; got < total; ) {
    RSocketStatus res = r_socket_receive (c.peer, in + got, total - got, &n);
    if (res == R_SOCKET_OK)
      got += n;
    else
      r_assert_cmpint (res, ==, R_SOCKET_WOULD_BLOCK);
    r_ev_loop_run (c.loop, R_EV_LOOP_RUN_NOWAIT);
  }
  r_assert_cmpmem (in, ==, data, total);
  while (sent == NULL)
    r_ev_loop_run (c.loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpptr (sent, ==, buf);

  r_assert_cmpuint (r_buffer_get_size (buf), ==, total);

  r_buffer_unref (buf);
  r_free (data);
  r_free (in);
  r_test_conn_clear (&c);
}
RTEST_END;

/* A peer which sends no more still gets all of a buffer it has begun to read. */
RTEST (revtcp, send_after_peer_shutdown, RTEST_FAST | RTEST_SYSTEM)
{
  RTestConn c;
  RTestRecvCount rc = { 0, FALSE };
  RSocketStatus res;
  ruint8 * in;
  rsize got, n;
  const rsize total = 8 * RTEST_BLOCKING_SEND_SIZE;

  r_test_conn_init (&c);
  r_assert_cmpptr ((in = r_malloc (total)), !=, NULL);
  r_assert (r_ev_tcp_recv_start (c.conn, NULL, data_count_eos, &rc, NULL));
  r_assert (r_ev_tcp_send_take (c.conn, r_malloc0 (total), total, NULL, NULL, NULL));
  r_test_conn_run (&c, 4);
  r_assert_cmpint (r_socket_shutdown (c.peer, FALSE, TRUE), ==, R_SOCKET_OK);
  while (!rc.eos)
    r_ev_loop_run (c.loop, R_EV_LOOP_RUN_ONCE);
  r_assert (r_ev_tcp_close (c.conn, NULL, NULL, NULL));

  r_assert (r_socket_set_blocking (c.peer, FALSE));
  for (got = 0; ; got += n) {
    while ((res = r_socket_receive (c.peer, in, total, &n)) == R_SOCKET_WOULD_BLOCK)
      r_ev_loop_run (c.loop, R_EV_LOOP_RUN_NOWAIT);
    r_assert_cmpint (res, ==, R_SOCKET_OK);
    if (n == 0)
      break;
  }
  r_assert_cmpuint (got, ==, total);

  r_free (in);
  r_test_conn_clear (&c);
}
RTEST_END;

typedef struct {
  RTestRecvCount rc;
  rsize before;         /* the bytes that came before the error */
  ruint errors;
} RTestSendError;

static void
send_error_counted (rpointer data, REvTCP * evtcp, RSocketStatus error)
{
  RTestSendError * se = data;
  (void) evtcp;
  (void) error;
  se->before = se->rc.bytes;
  se->errors++;
}

/* What the peer sent last can be why a send fails. */
RTEST (revtcp, send_error_after_data, RTEST_FAST | RTEST_SYSTEM)
{
  RTestConn c;
  RTestSendError se = { { 0, FALSE }, 0, 0 };
  rsize n;

  r_test_conn_init (&c);
  r_ev_tcp_set_error_handler (c.conn, send_error_counted, &se, NULL);
  r_assert (r_ev_tcp_recv_start (c.conn, NULL, data_count_eos, &se.rc, NULL));
  r_test_conn_run (&c, 4);
  r_assert_cmpint (r_socket_send (c.peer, (const ruint8 *) "abc", 3, &n), ==, R_SOCKET_OK);
  r_socket_close (c.peer);
  r_thread_usleep (RTEST_LOOPBACK_SETTLE_US);
  r_assert_cmpint (r_socket_shutdown (r_ev_tcp_get_socket (c.conn), FALSE, TRUE), ==, R_SOCKET_OK);
  r_assert (r_ev_tcp_send_dup (c.conn, "x", 1, NULL, NULL, NULL));
  while (se.errors == 0)
    r_ev_loop_run (c.loop, R_EV_LOOP_RUN_ONCE);

  r_assert_cmpuint (se.before, ==, 3);
  r_test_conn_clear (&c);
  r_assert_cmpuint (se.errors, ==, 1);
}
RTEST_END;

/* The one who closes may drop the last reference before the queue has gone out. */
RTEST (revtcp, close_and_unref_with_blocked_send, RTEST_FAST | RTEST_SYSTEM)
{
  RTestConn c;
  ruint8 * in;
  rsize got = 0, n = 0;
  rboolean closed = FALSE;

  r_test_conn_init (&c);
  r_test_conn_block_send (&c);
  r_assert (r_ev_tcp_close (c.conn, NULL, &closed, mark_true));
  r_ev_tcp_unref (c.conn);

  r_assert (r_socket_set_blocking (c.peer, FALSE));
  r_assert_cmpptr ((in = r_malloc (RTEST_BLOCKING_SEND_SIZE)), !=, NULL);
  while (got < 8 * RTEST_BLOCKING_SEND_SIZE) {
    RSocketStatus res = r_socket_receive (c.peer, in, RTEST_BLOCKING_SEND_SIZE, &n);
    if (res == R_SOCKET_OK) {
      r_assert_cmpuint (n, >, 0);
      got += n;
    } else {
      r_assert_cmpint (res, ==, R_SOCKET_WOULD_BLOCK);
    }
    r_ev_loop_run (c.loop, R_EV_LOOP_RUN_NOWAIT);
  }
  r_free (in);

  r_socket_unref (c.peer);
  r_assert_cmpuint (r_ev_loop_run (c.loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert (closed);
  r_ev_loop_unref (c.loop);
}
RTEST_END;

/* Nor does an abort have to wait for it. */
RTEST (revtcp, abort_while_closing, RTEST_FAST | RTEST_SYSTEM)
{
  RTestConn c;
  rboolean closed = FALSE, aborted = FALSE;

  r_test_conn_init (&c);
  r_test_conn_block_send (&c);
  r_assert (r_ev_tcp_close (c.conn, NULL, &closed, mark_true));
  r_test_conn_run (&c, 2);
  r_assert (!closed);
  r_assert (r_ev_tcp_abort (c.conn, NULL, &aborted, mark_true));
  r_assert (closed);
  r_test_conn_clear (&c);
  r_assert (aborted);
}
RTEST_END;

typedef struct {
  REvTCP * evtcp;
  ruint closed;
  ruint notified;
} RTestCloseAgain;

static void
closed_once (rpointer data, REvIO * evio)
{
  (void) evio;
  ((RTestCloseAgain *) data)->closed++;
}

static void
close_notified (rpointer data)
{
  ((RTestCloseAgain *) data)->notified++;
}

static void
send_and_close_again (rpointer data, REvLoop * loop)
{
  RTestCloseAgain * c = data;

  if (c->closed > 0)
    return;
  r_assert (!r_ev_tcp_send_dup (c->evtcp, "late", 4, NULL, NULL, NULL));
  r_assert (!r_ev_tcp_close (c->evtcp, NULL, NULL, NULL));
  r_assert (r_ev_loop_add_callback (loop, FALSE, send_and_close_again, c, NULL));
}

/* From the first close until it is done, there is no sending nor another close. */
RTEST (revtcp, close_again_until_closed, RTEST_FAST | RTEST_SYSTEM)
{
  RTestConn c;
  RTestCloseAgain again = { NULL, 0, 0 };
  RSocketStatus res;
  ruint8 in[32];
  rsize got = 0, n;

  r_test_conn_init (&c);
  again.evtcp = c.conn;
  r_assert (r_ev_loop_add_callback (c.loop, FALSE, send_and_close_again, &again, NULL));
  r_assert (r_ev_tcp_send_dup (c.conn, "last", 4, NULL, NULL, NULL));
  r_assert (r_ev_tcp_close (c.conn, closed_once, &again, close_notified));
  r_assert (r_socket_set_blocking (c.peer, FALSE));
  do {
    while ((res = r_socket_receive (c.peer, in + got, sizeof (in) - got, &n)) == R_SOCKET_WOULD_BLOCK)
      r_ev_loop_run (c.loop, R_EV_LOOP_RUN_NOWAIT);
    r_assert_cmpint (res, ==, R_SOCKET_OK);
    got += n;
  } while (n > 0);
  r_assert_cmpmemsize (in, got, ==, "last", 4);
  r_socket_close (c.peer);
  while (again.closed == 0)
    r_ev_loop_run (c.loop, R_EV_LOOP_RUN_ONCE);

  r_test_conn_clear (&c);
  r_assert_cmpuint (again.closed, ==, 1);
  r_assert_cmpuint (again.notified, ==, 1);
}
RTEST_END;

#define RTEST_UNREAD_SEND_SIZE      (1024 * 1024)

/* What the peer has sent, and nobody reads any more, must not reset the connection: what
 * it hasn't got by then would be lost. */
static const struct {
  rsize before;     /* sent by the peer before the close */
  rsize after;      /* and while it reads */
} r_test_tcp_unread[] = {
  { 0, 0 },
  { 10, 0 },
  { 100000, 0 },
  { 0, 10 },
  { 10, 10 },
};

RTEST_LOOP (revtcp, close_with_unread_input, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_tcp_unread))
{
  RTestConn c;
  RTestCloseAgain closes = { NULL, 0, 0 };
  RClock * clock;
  RSocketStatus res;
  ruint8 * in;
  rsize got = 0, n;

  /* A clock that stands still, so that only the peer ends the close. */
  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_test_conn_init_full (&c, clock);
  r_clock_unref (clock);
  r_test_conn_limit_peer (&c);
  r_assert_cmpptr ((in = r_malloc0 (RTEST_UNREAD_SEND_SIZE)), !=, NULL);
  if (r_test_tcp_unread[__i].before > 0) {
    r_assert_cmpint (r_socket_send (c.peer, in, r_test_tcp_unread[__i].before, &n), ==, R_SOCKET_OK);
    r_assert_cmpuint (n, ==, r_test_tcp_unread[__i].before);
    r_thread_usleep (RTEST_LOOPBACK_SETTLE_US);
  }
  r_assert (r_ev_tcp_send_dup (c.conn, in, RTEST_UNREAD_SEND_SIZE, NULL, NULL, NULL));
  r_assert (r_ev_tcp_close (c.conn, closed_once, &closes, close_notified));
  r_ev_tcp_unref (c.conn);

  r_assert (r_socket_set_blocking (c.peer, FALSE));
  r_test_conn_run (&c, 10);
  for (;;) {
    res = r_socket_receive (c.peer, in, 10000, &n);
    if (res == R_SOCKET_OK && n == 0)
      break;
    if (res == R_SOCKET_OK) {
      got += n;
      /* As long as there is more than it has room for. */
      if (r_test_tcp_unread[__i].after > 0 && got < RTEST_UNREAD_SEND_SIZE / 2)
        r_assert_cmpint (r_socket_send (c.peer, in, r_test_tcp_unread[__i].after, NULL), ==, R_SOCKET_OK);
    } else {
      r_assert_cmpint (res, ==, R_SOCKET_WOULD_BLOCK);
    }
    r_ev_loop_run (c.loop, R_EV_LOOP_RUN_NOWAIT);
  }
  r_assert_cmpuint (got, ==, RTEST_UNREAD_SEND_SIZE);

  r_socket_unref (c.peer);
  r_assert_cmpuint (r_ev_loop_run (c.loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (closes.closed, ==, 1);
  r_assert_cmpuint (closes.notified, ==, 1);
  r_ev_loop_unref (c.loop);
  r_free (in);
}
RTEST_END;

RTEST (revtcp, new_out_of_memory, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  REvTCP * evtcp;
  ruint n = 0, failed;

  r_test_oom_install ();
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  do {
    r_test_oom_arm (n++);
    evtcp = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop);
    failed = r_test_oom_disarm ();

    r_assert_cmpint (evtcp == NULL, ==, failed > 0);
    if (evtcp != NULL)
      r_ev_tcp_unref (evtcp);
    r_assert_cmpuint (r_ref_refcount (loop), ==, 1);
  } while (failed > 0);
  r_ev_loop_unref (loop);
  r_test_oom_uninstall ();
}
RTEST_END;

typedef struct {
  rboolean (*close) (REvTCP * evtcp, REvIOFunc close_cb, rpointer data, RDestroyNotify datanotify);
  rboolean blocked;   /* by a send */
  rboolean abort;
} RTestTcpClose;

static const RTestTcpClose r_test_tcp_closes[] = {
  { r_ev_tcp_abort, FALSE, TRUE },
  { r_ev_tcp_abort, TRUE, TRUE },
  { r_ev_tcp_close, FALSE, FALSE },
  { r_ev_tcp_close, TRUE, FALSE },
};

/* A connection that is closed when there is no memory left is closed nevertheless. */
RTEST_LOOP (revtcp, close_out_of_memory, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_tcp_closes))
{
  RTestConn c;
  RTestCloseAgain closes = { NULL, 0, 0 };
  ruint8 * in;
  rsize n;
  rboolean ret;

  r_test_oom_install ();
  r_test_conn_init (&c);
  r_assert_cmpptr ((in = r_malloc (RTEST_BLOCKING_SEND_SIZE)), !=, NULL);
  if (r_test_tcp_closes[__i].blocked)
    r_test_conn_block_send (&c);
  r_assert (r_socket_set_blocking (c.peer, FALSE));

  r_test_oom_arm (0);
  ret = r_test_tcp_closes[__i].close (c.conn, closed_once, &closes, close_notified);
  while (closes.notified == 0) {
    r_socket_receive (c.peer, in, RTEST_BLOCKING_SEND_SIZE, &n);
    r_ev_loop_run (c.loop, R_EV_LOOP_RUN_NOWAIT);
  }
  r_test_oom_disarm ();

  r_assert (ret);
  r_assert_cmpuint (closes.closed, ==, 1);
  r_assert_cmpuint (closes.notified, ==, 1);
  r_assert_cmpuint (r_ev_loop_run (c.loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (r_ref_refcount (c.conn), ==, 1);
  r_free (in);
  r_test_conn_clear (&c);
  r_test_oom_uninstall ();
}
RTEST_END;

#if !defined (R_OS_WIN32) || defined (R_EV_USE_RPOLL)
static void
r_test_tcp_timer_noop (rpointer data, REvLoop * loop)
{
  (void) data;
  (void) loop;
}

/* What is stopped when there is no memory left doesn't wake the loop any more. */
RTEST (revtcp, recv_stop_out_of_memory, RTEST_FAST | RTEST_SYSTEM)
{
  RTestConn c;
  RTestRecvCount rc = { 0, FALSE };
  RClockEntry * timer;
  rsize idle, n;

  r_test_oom_install ();
  r_test_conn_init (&c);
  r_assert (r_ev_loop_add_callback_later (c.loop, &timer, 60 * R_SECOND, r_test_tcp_timer_noop, NULL, NULL));
  r_assert (r_ev_tcp_recv_start (c.conn, NULL, data_count_eos, &rc, NULL));
  r_test_conn_run (&c, 4);

  r_test_oom_arm (0);
  r_assert (r_ev_tcp_recv_stop (c.conn));
  r_test_oom_disarm ();
  r_assert_cmpint (r_socket_send (c.peer, (const ruint8 *) "foobar", 6, &n), ==, R_SOCKET_OK);
  r_thread_usleep (RTEST_LOOPBACK_SETTLE_US);
  idle = r_ev_loop_get_idle_count (c.loop);
  r_ev_loop_run (c.loop, R_EV_LOOP_RUN_NOWAIT);
  r_assert_cmpuint (r_ev_loop_get_idle_count (c.loop), ==, idle + 1);
  r_assert_cmpuint (rc.bytes, ==, 0);

  r_assert (r_ev_loop_cancel_timer (c.loop, timer));
  r_test_conn_clear (&c);
  r_test_oom_uninstall ();
}
RTEST_END;
#endif

typedef struct {
  RTestRecvCount rc;
  ruint connected;
  ruint notified;
} RTestTcpEnd;

static void
r_test_tcp_end_notify (rpointer data)
{
  ((RTestTcpEnd *) data)->notified++;
}

/* What ends lets go of its data, and leaves no reference behind. */
RTEST (revtcp, recv_end_out_of_memory, RTEST_FAST | RTEST_SYSTEM)
{
  RTestConn c;
  RTestTcpEnd end = { { 0, FALSE }, 0, 0 };

  r_test_oom_install ();
  r_test_conn_init (&c);
  r_assert (r_ev_tcp_recv_start (c.conn, NULL, data_count_eos, &end, r_test_tcp_end_notify));
  r_test_conn_run (&c, 4);
  r_assert_cmpint (r_socket_shutdown (c.peer, FALSE, TRUE), ==, R_SOCKET_OK);

  r_test_oom_arm (0);
  while (!end.rc.eos)
    r_ev_loop_run (c.loop, R_EV_LOOP_RUN_NOWAIT);
  r_ev_loop_run (c.loop, R_EV_LOOP_RUN_NOWAIT);
  r_test_oom_disarm ();
  r_assert_cmpuint (r_ref_refcount (c.conn), ==, 1);

  r_test_conn_clear (&c);
  r_assert_cmpuint (end.notified, ==, 1);
  r_test_oom_uninstall ();
}
RTEST_END;

static void
r_test_tcp_end_connected (rpointer data, REvTCP * evtcp, int status)
{
  (void) evtcp;
  r_assert_cmpint (status, ==, R_SOCKET_OK);
  ((RTestTcpEnd *) data)->connected++;
}

RTEST (revtcp, connect_end_out_of_memory, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  REvTCP * evtcp;
  RSocket * listener;
  RSocketAddress * addr;
  RTestTcpEnd end = { { 0, FALSE }, 0, 0 };

  r_test_oom_install ();
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((listener = r_socket_new (R_SOCKET_FAMILY_IPV4,
          R_SOCKET_TYPE_STREAM, R_SOCKET_PROTOCOL_TCP)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert_cmpint (r_socket_bind (listener, addr, TRUE), ==, R_SOCKET_OK);
  r_socket_address_unref (addr);
  r_assert_cmpint (r_socket_listen (listener), ==, R_SOCKET_OK);
  r_assert_cmpptr ((addr = r_socket_get_local_address (listener)), !=, NULL);
  r_assert_cmpptr ((evtcp = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_connect (evtcp, addr, r_test_tcp_end_connected, &end,
        r_test_tcp_end_notify), ==, R_SOCKET_WOULD_BLOCK);

  r_test_oom_arm (0);
  while (end.connected == 0)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
  r_test_oom_disarm ();
  r_assert_cmpuint (end.notified, ==, 1);
  r_assert_cmpuint (r_ref_refcount (evtcp), ==, 1);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);

  r_ev_tcp_abort (evtcp, NULL, NULL, NULL);
  r_ev_tcp_unref (evtcp);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (end.connected, ==, 1);
  r_socket_address_unref (addr);
  r_socket_close (listener);
  r_socket_unref (listener);
  r_ev_loop_unref (loop);
  r_test_oom_uninstall ();
}
RTEST_END;

static void
r_test_tcp_accept_count (rpointer data, REvTCP * newtcp, REvTCP * listening)
{
  (void) listening;
  (*(ruint *) data)++;
  r_ev_tcp_abort (newtcp, NULL, NULL, NULL);
}

static void
r_test_tcp_run_for_seconds (REvLoop * loop, RClock * clock, ruint n)
{
  for (; n > 0; n--) {
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
    r_assert (r_test_clock_update_time (clock, r_clock_get_time (clock) + 1 * R_SECOND));
  }
}

/* When there was no memory for accepting a connection, those after it are accepted. */
RTEST (revtcp, listen_out_of_memory, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RSocketAddress * addr;
  REvTCP * server;
  RSocket * peers[2];
  RSocketStatus res;
  ruint n = 0, failed, count = 0;
  rsize i;

  r_test_oom_install ();
  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert_cmpptr ((server = r_ev_tcp_new_bind (addr, loop)), !=, NULL);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_ev_tcp_get_local_address (server)), !=, NULL);

  do {
    r_test_oom_arm (n++);
    res = r_ev_tcp_listen (server, 8, r_test_tcp_accept_count, &count, NULL);
    failed = r_test_oom_disarm ();
    /* With some of the accepts missing it listens all the same on Windows. */
    if (failed == 0)
      r_assert_cmpint (res, >=, R_SOCKET_OK);
    else if (res < R_SOCKET_OK)
      r_assert_cmpint (res, ==, R_SOCKET_OOM);
  } while (res < R_SOCKET_OK);
  r_assert_cmpint (r_ev_tcp_listen (server, 8, r_test_tcp_accept_count, &count, NULL), ==, R_SOCKET_INVALID_OP);

  peers[0] = r_test_connect_socket (addr);
  r_thread_usleep (RTEST_LOOPBACK_SETTLE_US);
  r_test_oom_arm (0);
  r_test_tcp_run_for_seconds (loop, clock, 4);
  r_test_oom_disarm ();
  r_assert_cmpuint (count, ==, 0);

  peers[1] = r_test_connect_socket (addr);
  r_thread_usleep (RTEST_LOOPBACK_SETTLE_US);
  r_test_tcp_run_for_seconds (loop, clock, 4);
  r_assert_cmpuint (count, >, 0);

  for (i = 0; i < R_N_ELEMENTS (peers); i++) {
    r_socket_close (peers[i]);
    r_socket_unref (peers[i]);
  }
  r_socket_address_unref (addr);
  r_assert (r_ev_tcp_close (server, NULL, NULL, NULL));
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (r_ref_refcount (server), ==, 1);
  r_ev_tcp_unref (server);
  r_ev_loop_unref (loop);
  r_clock_unref (clock);
  r_test_oom_uninstall ();
}
RTEST_END;

static void
r_test_tcp_error_count (rpointer data, REvTCP * evtcp, RSocketStatus error)
{
  (void) evtcp;
  (void) error;
  (*(ruint *) data)++;
}

/* A connection that is closed once all is sent is told of what it can't send, and is
 * closed nevertheless. */
RTEST (revtcp, send_out_of_memory, RTEST_FAST | RTEST_SYSTEM)
{
  ruint8 * in;
  ruint n = 0, failed;

  r_test_oom_install ();
  r_assert_cmpptr ((in = r_malloc (RTEST_BLOCKING_SEND_SIZE)), !=, NULL);
  do {
    RTestConn c;
    RTestCloseAgain closes = { NULL, 0, 0 };
    rboolean eos = FALSE;
    rsize got = 0, len;
    ruint errors = 0, i;

    r_test_conn_init (&c);
    r_assert (r_socket_set_blocking (c.peer, FALSE));
    r_ev_tcp_set_error_handler (c.conn, r_test_tcp_error_count, &errors, NULL);
    for (i = 0; i < 4; i++)
      r_assert (r_ev_tcp_send_take (c.conn, r_malloc0 (RTEST_BLOCKING_SEND_SIZE),
            RTEST_BLOCKING_SEND_SIZE, NULL, NULL, NULL));
    r_assert (r_ev_tcp_close (c.conn, closed_once, &closes, close_notified));

    r_test_oom_arm (n++);
    r_test_conn_run (&c, 4);
    failed = r_test_oom_disarm ();
    while (closes.notified == 0) {
      if (r_socket_receive (c.peer, in, RTEST_BLOCKING_SEND_SIZE, &len) == R_SOCKET_OK) {
        got += len;
        if (len == 0) {
          r_socket_close (c.peer);
          eos = TRUE;
        }
      }
      r_ev_loop_run (c.loop, R_EV_LOOP_RUN_NOWAIT);
    }
    /* What was sent may still be on its way */
    r_assert (eos || r_socket_set_blocking (c.peer, TRUE));
    while (!eos && r_socket_receive (c.peer, in, RTEST_BLOCKING_SEND_SIZE, &len) == R_SOCKET_OK && len > 0)
      got += len;

    if (failed == 0)
      r_assert_cmpuint (errors, ==, 0);
    if (errors == 0)
      r_assert_cmpuint (got, ==, 4 * RTEST_BLOCKING_SEND_SIZE);
    r_assert_cmpuint (closes.closed, ==, 1);
    r_assert_cmpuint (r_ref_refcount (c.conn), ==, 1);
    r_test_conn_clear (&c);
  } while (failed > 0);
  r_free (in);
  r_test_oom_uninstall ();
}
RTEST_END;

static void
send_next (rpointer data, RBuffer * buf, REvTCP * evtcp)
{
  const rchar ** next = data;

  (void) buf;
  if (**next != 0)
    r_assert (r_ev_tcp_send_dup (evtcp, (*next)++, 1, send_next, next, NULL));
}

/* Sending the next buffer when the last one is done must send each once. */
RTEST (revtcp, send_from_done_callback, RTEST_FAST | RTEST_SYSTEM)
{
  RTestConn c;
  const rchar * next = "abcdefgh";
  ruint8 in[32];
  rsize got = 0, n;

  r_test_conn_init (&c);
  send_next (&next, NULL, c.conn);
  while (*next != 0)
    r_ev_loop_run (c.loop, R_EV_LOOP_RUN_ONCE);
  r_test_conn_run (&c, 4);
  r_ev_tcp_close (c.conn, NULL, NULL, NULL);
  r_test_conn_run (&c, 4);
  while (r_socket_receive (c.peer, in + got, sizeof (in) - got, &n) == R_SOCKET_OK && n > 0)
    got += n;
  r_assert_cmpmemsize (in, got, ==, "abcdefgh", 8);

  r_test_conn_clear (&c);
}
RTEST_END;

typedef struct {
  RTestRecvCount rc;
  RSocketStatus err;
} RTestAllocOnce;

static RBuffer *
alloc_once (rpointer data, REvTCP * evtcp)
{
  RTestAllocOnce * a = data;
  (void) evtcp;
  return a->rc.bytes == 0 ? r_buffer_new_alloc (NULL, 3, NULL) : NULL;
}

static void
alloc_error (rpointer data, REvTCP * evtcp, RSocketStatus error)
{
  (void) evtcp;
  ((RTestAllocOnce *)data)->err = error;
}

/* Running out of buffers must be reported, not stop the stream in silence. */
RTEST (revtcp, recv_alloc_fails, RTEST_FAST | RTEST_SYSTEM)
{
  RTestConn c;
  RTestAllocOnce a = { { 0, FALSE }, R_SOCKET_OK };
  rsize sent;

  r_test_conn_init (&c);
  r_ev_tcp_set_error_handler (c.conn, alloc_error, &a, NULL);
  r_assert (r_ev_tcp_recv_start (c.conn, alloc_once, data_count_eos, &a, NULL));
  r_assert_cmpint (r_socket_send (c.peer, (const ruint8 *)"foobar", 6, &sent), ==, R_SOCKET_OK);
  while (a.err == R_SOCKET_OK)
    r_ev_loop_run (c.loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpint (a.err, ==, R_SOCKET_OOM);
  r_assert_cmpuint (a.rc.bytes, ==, 3);
  r_assert (!a.rc.eos);
  r_test_conn_clear (&c);
}
RTEST_END;

static void
timer_fired (rpointer data, REvLoop * loop)
{
  (void) loop;
  *((rboolean *)data) = TRUE;
}

/* Closing the socket behind the connection's back must not upset the loop. */
RTEST (revtcp, recv_stop_after_socket_close, RTEST_FAST | RTEST_SYSTEM)
{
  RTestConn c;
  RTestRecvCount rc = { 0, FALSE };
  rboolean fired = FALSE;

  r_test_conn_init (&c);
  r_assert (r_ev_tcp_recv_start (c.conn, NULL, data_count_eos, &rc, NULL));
  r_test_conn_run (&c, 1);
  r_socket_close (r_ev_tcp_get_socket (c.conn));
  r_ev_tcp_recv_stop (c.conn);
  r_assert (r_ev_loop_add_callback (c.loop, FALSE, timer_fired, &fired, NULL));
  r_test_conn_run (&c, 1);
  r_assert (fired);
  r_test_conn_clear (&c);
}
RTEST_END;

/* Once a blocked send has gone out, the loop must be able to sleep. */
RTEST (revtcp, idle_after_blocked_send, RTEST_FAST | RTEST_SYSTEM)
{
  RTestConn c;
  RBuffer * sent = NULL;
  ruint8 * in;
  rsize n;
  ruint i;
  rboolean fired = FALSE;

  r_test_conn_init (&c);
  r_test_conn_block_send (&c);
  r_assert (r_ev_tcp_send_dup (c.conn, "x", 1, buffer_sent, &sent, NULL));
  r_assert (r_socket_set_blocking (c.peer, FALSE));
  r_assert_cmpptr ((in = r_malloc (RTEST_BLOCKING_SEND_SIZE)), !=, NULL);
  while (sent == NULL) {
    while (r_socket_receive (c.peer, in, RTEST_BLOCKING_SEND_SIZE, &n) == R_SOCKET_OK);
    r_ev_loop_run (c.loop, R_EV_LOOP_RUN_NOWAIT);
  }
  r_free (in);

  r_assert (r_ev_tcp_recv_start (c.conn, NULL, data_counted, &n, NULL));
  r_assert (r_ev_loop_add_callback_later (c.loop, NULL, 50 * R_MSECOND,
        timer_fired, &fired, NULL));
  for (i = 0; !fired && i < 20; i++)
    r_ev_loop_run (c.loop, R_EV_LOOP_RUN_ONCE);
  r_assert (fired);

  r_test_conn_clear (&c);
}
RTEST_END;

/* So it must with a socket that receives before it is connected, which some systems
 * keep reporting as hung up. */
RTEST (revtcp, idle_without_connection, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  REvTCP * evtcp;
  rsize bytes = 0;
  ruint i;
  rboolean fired = FALSE;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((evtcp = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_ev_tcp_set_error_handler (evtcp, error_noop, NULL, NULL);
  r_assert (r_ev_tcp_recv_start (evtcp, NULL, data_counted, &bytes, NULL));
  r_assert (r_ev_loop_add_callback_later (loop, NULL, 50 * R_MSECOND, timer_fired, &fired, NULL));
  for (i = 0; !fired && i < 20; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  r_assert (fired);
  r_assert_cmpuint (bytes, ==, 0);

  r_assert (r_ev_tcp_abort (evtcp, NULL, NULL, NULL));
  r_ev_tcp_unref (evtcp);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_ev_loop_unref (loop);
}
RTEST_END;

typedef struct {
  rsize bytes;
  ruint allocs;
} RTestRecvAllocs;

static RBuffer *
r_test_alloc_counted (rpointer data, REvTCP * evtcp)
{
  RTestRecvAllocs * ra = data;
  (void) evtcp;
  ra->allocs++;
  return r_buffer_new_alloc (NULL, 64, NULL);
}

/* What arrives while a send is blocked is received once: a buffer for it, and one
 * to find that there is no more. */
RTEST (revtcp, recv_with_send_blocked, RTEST_FAST | RTEST_SYSTEM)
{
  RTestConn c;
  RTestRecvAllocs ra = { 0, 0 };
  rsize n;

  r_test_conn_init (&c);
  r_assert (r_ev_tcp_recv_start (c.conn, r_test_alloc_counted, data_counted, &ra, NULL));
  r_test_conn_block_send (&c);
  ra.allocs = 0;
  r_assert_cmpint (r_socket_send (c.peer, (const ruint8 *) "x", 1, &n), ==, R_SOCKET_OK);
  while (ra.bytes == 0)
    r_ev_loop_run (c.loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpuint (ra.bytes, ==, 1);
  r_assert_cmpuint (ra.allocs, <=, 2);

  r_test_conn_clear (&c);
}
RTEST_END;

static void
abort_on_recv (rpointer data, RBuffer * buf, REvTCP * evtcp)
{
  (void) buf;
  *((rboolean *)data) = TRUE;
  r_assert (r_ev_tcp_abort (evtcp, NULL, NULL, NULL));
}

/* Aborting removes the watcher waiting to send, which is next in line for the
 * event being handled. */
RTEST (revtcp, abort_in_recv_with_send_blocked, RTEST_FAST | RTEST_SYSTEM)
{
  RTestConn c;
  rboolean aborted = FALSE;
  rsize sent;

  r_test_conn_init (&c);
  r_assert (r_ev_tcp_recv_start (c.conn, NULL, abort_on_recv, &aborted, NULL));
  r_test_conn_block_send (&c);

  r_assert_cmpint (r_socket_send (c.peer, (const ruint8 *)"x", 1, &sent), ==, R_SOCKET_OK);
  while (!aborted)
    r_ev_loop_run (c.loop, R_EV_LOOP_RUN_ONCE);

  r_test_conn_clear (&c);
}
RTEST_END;

static void
count_released (rpointer data)
{
  (*(ruint *)data)++;
}

/* An abort releases the buffers waiting to be sent, but not the one which a
 * completion backend has handed to the system. */
RTEST (revtcp, abort_releases_blocked_sends, RTEST_FAST | RTEST_SYSTEM)
{
  RTestConn c;
  ruint i, released = 0;

  r_test_conn_init (&c);
  for (i = 0; i < 8; i++)
    r_assert (r_ev_tcp_send_take (c.conn, r_malloc0 (RTEST_BLOCKING_SEND_SIZE),
          RTEST_BLOCKING_SEND_SIZE, NULL, &released, count_released));
  r_test_conn_run (&c, 4);
  r_assert_cmpuint (released, <, 8);

  r_assert (r_ev_tcp_abort (c.conn, NULL, NULL, NULL));
#if defined (R_OS_WIN32) && !defined (R_EV_USE_RPOLL)
  r_assert_cmpuint (released, ==, 7);
#endif
  r_assert_cmpuint (r_ev_loop_run (c.loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (released, ==, 8);

  r_test_conn_clear (&c);
}
RTEST_END;

/* A Windows rpoll build may not see the abortive close, as above. */
#if !(defined (R_OS_WIN32) && defined (R_EV_USE_RPOLL))
/* So does a close when they can't be sent. They can hold the last references. */
RTEST (revtcp, close_releases_failed_sends, RTEST_FAST | RTEST_SYSTEM)
{
  RTestConn c;
  ruint i, released = 0;

  r_test_conn_init (&c);
  for (i = 0; i < 8; i++)
    r_assert (r_ev_tcp_send_take (c.conn, r_malloc0 (RTEST_BLOCKING_SEND_SIZE),
          RTEST_BLOCKING_SEND_SIZE, NULL, &released, count_released));
  r_test_conn_run (&c, 4);
  r_assert_cmpuint (released, <, 8);

  r_assert (r_ev_tcp_close (c.conn, NULL, NULL, NULL));
  r_socket_close (c.peer);
  r_assert_cmpuint (r_ev_loop_run (c.loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (released, ==, 8);

  r_test_conn_clear (&c);
}
RTEST_END;
#endif

static RMemVTable r_test_tcp_mem;
static ruint r_test_tcp_mallocs;   /* before one fails */

static rpointer
r_test_tcp_malloc (rsize size)
{
  if (r_test_tcp_mallocs == 0)
    return NULL;
  r_test_tcp_mallocs--;
  return r_test_tcp_mem.malloc (size);
}

/* What there is no memory to do leaves its data with the caller, and works later. */
RTEST (revtcp, out_of_memory, RTEST_FAST | RTEST_SYSTEM)
{
  RTestConn c;
  RMemVTable hook;
  RBuffer * buf;
  RTestRecvCount rc = { 0, FALSE };
  ruint8 in[8];
  rsize n;
  ruint released = 0, i;
  rboolean ok;

  r_test_conn_init (&c);
  r_assert_cmpptr ((buf = r_buffer_new_dup ("foo", 3)), !=, NULL);
  r_mem_get_vtable (&r_test_tcp_mem);
  hook = r_test_tcp_mem;
  hook.malloc = r_test_tcp_malloc;

  for (i = 0, ok = FALSE; !ok; i++) {
    r_test_tcp_mallocs = i;
    r_mem_set_vtable (&hook);
    ok = r_ev_tcp_send (c.conn, buf, NULL, &released, count_released);
    r_mem_set_vtable (&r_test_tcp_mem);
    r_assert_cmpuint (released, ==, 0);
  }
  r_assert_cmpuint (i, >, 1);
  for (i = 0, ok = FALSE; !ok; i++) {
    r_test_tcp_mallocs = i;
    r_mem_set_vtable (&hook);
    ok = r_ev_tcp_recv_start (c.conn, NULL, data_count_eos, &rc, NULL);
    r_mem_set_vtable (&r_test_tcp_mem);
    /* Windows needs the buffer at once, and tells in the callback. */
    r_test_conn_run (&c, 4);
    if (rc.eos)
      ok = rc.eos = FALSE;
  }

  r_assert_cmpint (r_socket_send (c.peer, (const ruint8 *) "foobar", 6, &n), ==, R_SOCKET_OK);
  while (rc.bytes < 6 || released == 0)
    r_ev_loop_run (c.loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpuint (released, ==, 1);
  r_assert_cmpint (r_socket_receive (c.peer, in, sizeof (in), &n), ==, R_SOCKET_OK);
  r_assert_cmpuint (n, ==, 3);

  r_buffer_unref (buf);
  r_test_conn_clear (&c);
}
RTEST_END;

RTEST (revtcp, recv_start_after_close, RTEST_FAST | RTEST_SYSTEM)
{
  RTestConn c;
  RTestRecvCount rc = { 0, FALSE };

  r_test_conn_init (&c);
  r_test_conn_block_send (&c);
  r_assert (r_ev_tcp_close (c.conn, NULL, NULL, NULL));
  r_assert (!r_ev_tcp_recv_start (c.conn, NULL, data_count_eos, &rc, NULL));
  r_assert (r_ev_tcp_abort (c.conn, NULL, NULL, NULL));
  r_assert (!r_ev_tcp_recv_start (c.conn, NULL, data_count_eos, &rc, NULL));
  r_test_conn_clear (&c);
  r_assert (!rc.eos);
}
RTEST_END;

#if !(defined (R_OS_WIN32) && defined (R_EV_USE_RPOLL))
static void
abort_on_error (rpointer data, REvTCP * evtcp, RSocketStatus error)
{
  (void) error;
  (*(ruint *)data)++;
  r_ev_tcp_abort (evtcp, NULL, NULL, NULL);
}

/* An error handler that aborts must not hear about the same error again. */
RTEST (revtcp, abort_in_error_handler, RTEST_FAST | RTEST_SYSTEM)
{
  RTestConn c;
  RTestRecvCount rc = { 0, FALSE };
  ruint errors = 0;

  r_test_conn_init (&c);
  r_ev_tcp_set_error_handler (c.conn, abort_on_error, &errors, NULL);
  r_assert (r_ev_tcp_recv_start (c.conn, NULL, data_count_eos, &rc, NULL));
  r_test_conn_run (&c, 1);
  r_assert (r_socket_set_linger (c.peer, TRUE, 0));
  r_socket_close (c.peer);
  while (errors == 0)
    r_ev_loop_run (c.loop, R_EV_LOOP_RUN_ONCE);
  r_test_conn_clear (&c);
  r_assert_cmpuint (errors, ==, 1);
  r_assert (!rc.eos);
}
RTEST_END;

/* A reset that arrives just before a stop must be reported by the next start. */
RTEST (revtcp, recv_reset_while_stopped, RTEST_FAST | RTEST_SYSTEM)
{
  RTestConn c;
  rboolean eos = FALSE;
  RSocketStatus err = R_SOCKET_OK;

  r_test_conn_init (&c);
  r_ev_tcp_set_error_handler (c.conn, error_received, &err, NULL);
  r_assert (r_ev_tcp_recv_start (c.conn, NULL, eos_received, &eos, NULL));
  r_test_conn_run (&c, 1);
  r_assert (r_socket_set_linger (c.peer, TRUE, 0));
  r_socket_close (c.peer);
  r_thread_usleep (RTEST_LOOPBACK_SETTLE_US);
  r_assert (r_ev_tcp_recv_stop (c.conn));
  r_test_conn_run (&c, 2);
  r_assert_cmpint (err, ==, R_SOCKET_OK);

  r_assert (r_ev_tcp_recv_start (c.conn, NULL, eos_received, &eos, NULL));
  while (err == R_SOCKET_OK && !eos)
    r_ev_loop_run (c.loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpint (err, ==, R_SOCKET_CONN_RESET);
  r_test_conn_clear (&c);
}
RTEST_END;

static void
count_up (rpointer data)
{
  (*(ruint *) data)++;
}

/* A failed send is reported to the error handler, and what it leaves in the queue
 * must not hold up a close. */
RTEST (revtcp, close_after_failed_send, RTEST_FAST | RTEST_SYSTEM)
{
  RTestConn c;
  RSocketStatus err = R_SOCKET_OK;
  rboolean closed = FALSE;
  ruint notified = 0, refused = 0;

  r_test_conn_init (&c);
  r_ev_tcp_set_error_handler (c.conn, error_received, &err, NULL);
  r_assert (r_socket_set_linger (c.peer, TRUE, 0));
  r_socket_close (c.peer);
  r_thread_usleep (RTEST_LOOPBACK_SETTLE_US);
  r_assert (r_ev_tcp_send_dup (c.conn, "x", 1, NULL, &notified, count_up));
  while (err == R_SOCKET_OK)
    r_ev_loop_run (c.loop, R_EV_LOOP_RUN_ONCE);

  r_assert (!r_ev_tcp_send_dup (c.conn, "y", 1, NULL, &refused, count_up));
  r_assert (r_ev_tcp_close (c.conn, NULL, &closed, mark_true));
  r_test_conn_run (&c, 2);
  r_assert (closed);
  r_assert_cmpuint (notified, ==, 1);
  r_assert_cmpuint (refused, ==, 0);
  r_test_conn_clear (&c);
}
RTEST_END;
#endif

static void
error_counted (rpointer data, REvTCP * evtcp, RSocketStatus error)
{
  (void) evtcp;
  r_assert_cmpint (error, !=, R_SOCKET_OK);
  (*(ruint *) data)++;
}

static void
send_last_and_close (rpointer data, RBuffer * buf, REvTCP * evtcp)
{
  (void) data;
  (void) buf;
  /* Makes the next one fail. */
  r_assert (r_socket_shutdown (r_ev_tcp_get_socket (evtcp), FALSE, TRUE) == R_SOCKET_OK);
  r_assert (r_ev_tcp_send_dup (evtcp, "y", 1, NULL, NULL, NULL));
  r_assert (r_ev_tcp_close (evtcp, NULL, NULL, NULL));
}

/* When the last one that is sent from a done callback fails, that is reported once and
 * not again after the connection is gone. */
RTEST (revtcp, send_fails_in_done_callback, RTEST_FAST | RTEST_SYSTEM)
{
  RTestConn c;
  ruint errors = 0;

  r_test_conn_init (&c);
  r_ev_tcp_set_error_handler (c.conn, error_counted, &errors, NULL);
  r_assert (r_ev_tcp_send_dup (c.conn, "x", 1, send_last_and_close, NULL, NULL));
  while (errors == 0)
    r_ev_loop_run (c.loop, R_EV_LOOP_RUN_ONCE);
  r_test_conn_run (&c, 4);
  r_assert_cmpuint (errors, ==, 1);
  r_test_conn_clear (&c);
}
RTEST_END;

typedef struct {
  REvTCP * evtcp;
  ruint count;
} RTestStopNotify;

static void
stop_in_notify (rpointer data)
{
  RTestStopNotify * n = data;

  n->count++;
  r_ev_tcp_recv_stop (n->evtcp);
}

/* The notify for the receive data may itself stop receiving. */
RTEST (revtcp, recv_stop_in_notify, RTEST_FAST | RTEST_SYSTEM)
{
  RTestConn c;
  RTestStopNotify n = { NULL, 0 };

  r_test_conn_init (&c);
  n.evtcp = c.conn;
  r_assert (r_ev_tcp_recv_start (c.conn, NULL, data_counted, &n, stop_in_notify));
  r_test_conn_run (&c, 1);
  r_assert (r_ev_tcp_recv_stop (c.conn));
  r_test_conn_run (&c, 2);

  r_assert (r_ev_tcp_recv_start (c.conn, NULL, data_counted, &n, stop_in_notify));
  r_test_conn_clear (&c);
  r_assert_cmpuint (n.count, ==, 2);
}
RTEST_END;

/* No socket is better than one that listens somewhere else. */
RTEST (revtcp, new_bind_fails, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RSocketAddress * addr;
#ifndef R_OS_WIN32
  REvTCP * server;
  ruint count = 0;
#endif

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr (r_ev_tcp_new_bind (NULL, loop), ==, NULL);

#ifdef R_OS_WIN32
  /* TEST-NET, so not an address of ours. SO_REUSEADDR would take over a port that is
   * listened on. */
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (203, 0, 113, 1, 0)), !=, NULL);
  r_assert_cmpptr (r_ev_tcp_new_bind (addr, loop), ==, NULL);
  r_socket_address_unref (addr);
#else
  /* Unlike an address of others, which some hosts can bind, a port that is taken. */
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert_cmpptr ((server = r_ev_tcp_new_bind (addr, loop)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_listen (server, 1, connection_counted, &count, NULL), ==, R_SOCKET_OK);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_ev_tcp_get_local_address (server)), !=, NULL);
  r_assert_cmpptr (r_ev_tcp_new_bind (addr, loop), ==, NULL);
  r_socket_address_unref (addr);
  r_assert (r_ev_tcp_close (server, NULL, NULL, NULL));
  r_ev_tcp_unref (server);
#endif

  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* A connection that arrives just before the listener closes must not reach the
 * callback, nor keep the loop alive. */
RTEST (revtcp, close_listener_with_connection_pending, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RSocketAddress * addr;
  REvTCP * server;
  RSocket * peer;
  ruint count = 0;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((server = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_bind (server, addr, TRUE), ==, R_SOCKET_OK);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_ev_tcp_get_local_address (server)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_listen (server, 1, connection_counted, &count, NULL), ==, R_SOCKET_OK);
  peer = r_test_connect_socket (addr);
  r_socket_address_unref (addr);
  r_thread_usleep (RTEST_LOOPBACK_SETTLE_US);

  r_ev_tcp_close (server, NULL, NULL, NULL);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (count, ==, 0);

  r_socket_close (peer);
  r_socket_unref (peer);
  r_ev_tcp_unref (server);
  r_ev_loop_unref (loop);
}
RTEST_END;

typedef struct {
  ruint count;
  rboolean notified;
} RTestListenOnce;

static void
connection_closes_listener (rpointer data, REvTCP * newtcp, REvTCP * listening)
{
  RTestListenOnce * l = data;

  (void) newtcp;
  r_assert (!l->notified);
  l->count++;
  r_assert (r_ev_tcp_close (listening, NULL, NULL, NULL));
}

static void
listen_notified (rpointer data)
{
  ((RTestListenOnce *) data)->notified = TRUE;
}

/* The one connection that the listener was for, when more are waiting. */
RTEST (revtcp, close_listener_in_callback, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RSocketAddress * addr;
  REvTCP * server;
  RSocket * peers[3];
  RTestListenOnce l = { 0, FALSE };
  rsize i;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert_cmpptr ((server = r_ev_tcp_new_bind (addr, loop)), !=, NULL);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_ev_tcp_get_local_address (server)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_listen (server, R_N_ELEMENTS (peers),
        connection_closes_listener, &l, listen_notified), ==, R_SOCKET_OK);
  for (i = 0; i < R_N_ELEMENTS (peers); i++)
    peers[i] = r_test_connect_socket (addr);
  r_socket_address_unref (addr);
  r_thread_usleep (RTEST_LOOPBACK_SETTLE_US);

  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (l.count, ==, 1);
  r_ev_tcp_unref (server);
  r_assert (l.notified);

  for (i = 0; i < R_N_ELEMENTS (peers); i++) {
    r_socket_close (peers[i]);
    r_socket_unref (peers[i]);
  }
  r_ev_loop_unref (loop);
}
RTEST_END;

#ifdef R_OS_UNIX
/* While the process is out of descriptors, connections wait. They have to be accepted
 * when it no longer is, without another one coming, and without busy waiting. Darwin
 * drops them instead, but the next one has to be accepted. */
RTEST (revtcp, listen_out_of_descriptors, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RSocketAddress * addr;
  REvTCP * server;
  RSocket * peers[2];
  struct rlimit old, lim;
  rboolean fired = FALSE;
  ruint count = 0;
  rsize i, iterations;
  int fd;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert_cmpptr ((server = r_ev_tcp_new_bind (addr, loop)), !=, NULL);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_ev_tcp_get_local_address (server)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_listen (server, R_N_ELEMENTS (peers),
        connection_counted, &count, NULL), ==, R_SOCKET_OK);
  for (i = 0; i < R_N_ELEMENTS (peers); i++)
    peers[i] = r_test_connect_socket (addr);

  /* A new descriptor gets the lowest free number, so none is left below this one. */
  r_assert_cmpint ((fd = dup (STDERR_FILENO)), >=, 0);
  close (fd);
  r_assert_cmpint (getrlimit (RLIMIT_NOFILE, &old), ==, 0);
  lim = old;
  lim.rlim_cur = (rlim_t) fd;
  r_assert_cmpint (setrlimit (RLIMIT_NOFILE, &lim), ==, 0);
  r_assert (r_ev_loop_add_callback_later (loop, NULL, 250 * R_MSECOND, timer_fired, &fired, NULL));
  iterations = r_ev_loop_get_iterations (loop);
  while (!fired)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  iterations = r_ev_loop_get_iterations (loop) - iterations;
  r_assert_cmpint (setrlimit (RLIMIT_NOFILE, &old), ==, 0);
  r_assert_cmpuint (count, ==, 0);
  r_assert_cmpuint (iterations, <, 50);

#ifdef R_OS_DARWIN
  r_socket_close (peers[0]);
  r_socket_unref (peers[0]);
  peers[0] = r_test_connect_socket (addr);
  while (count == 0)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
#else
  while (count < R_N_ELEMENTS (peers))
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
#endif
  r_socket_address_unref (addr);

  for (i = 0; i < R_N_ELEMENTS (peers); i++) {
    r_socket_close (peers[i]);
    r_socket_unref (peers[i]);
  }
  r_assert (r_ev_tcp_close (server, NULL, NULL, NULL));
  r_ev_tcp_unref (server);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* A loop that has stopped doesn't try to accept again, when another one runs its clock. */
RTEST (revtcp, listen_out_of_descriptors_stopped, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop, * other;
  RClock * clock;
  RSocketAddress * addr;
  REvTCP * server;
  RSocket * peer;
  struct rlimit old, lim;
  ruint count = 0, i;
  int fd;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_assert_cmpptr ((other = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert_cmpptr ((server = r_ev_tcp_new_bind (addr, loop)), !=, NULL);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_ev_tcp_get_local_address (server)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_listen (server, 1, connection_counted, &count, NULL), ==, R_SOCKET_OK);
  peer = r_test_connect_socket (addr);
  r_socket_address_unref (addr);

  r_assert_cmpint ((fd = dup (STDERR_FILENO)), >=, 0);
  close (fd);
  r_assert_cmpint (getrlimit (RLIMIT_NOFILE, &old), ==, 0);
  lim = old;
  lim.rlim_cur = (rlim_t) fd;
  r_assert_cmpint (setrlimit (RLIMIT_NOFILE, &lim), ==, 0);
  for (i = 0; i < 100 && r_ev_loop_run (other, R_EV_LOOP_RUN_NOWAIT) == 0; i++) {
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
    r_thread_usleep (1000);
  }
  r_assert_cmpint (setrlimit (RLIMIT_NOFILE, &old), ==, 0);
  r_assert_cmpuint (r_ev_loop_run (other, R_EV_LOOP_RUN_NOWAIT), ==, 1);

  r_ev_loop_stop (loop);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_assert (r_test_clock_update_time (clock, r_clock_get_time (clock) + R_SECOND));
  r_ev_loop_run (other, R_EV_LOOP_RUN_NOWAIT);
  r_assert_cmpuint (r_ev_loop_run (other, R_EV_LOOP_RUN_NOWAIT), ==, 0);
  r_assert_cmpuint (count, ==, 0);

  r_ev_tcp_abort (server, NULL, NULL, NULL);
  r_ev_tcp_unref (server);
  r_socket_unref (peer);
  r_ev_loop_unref (loop);
  r_ev_loop_unref (other);
  r_clock_unref (clock);
}
RTEST_END;
#endif

static void
connected_never (rpointer data, REvTCP * evtcp, int status)
{
  (void) data;
  (void) evtcp;
  (void) status;
  r_assert_not_reached ();
}

/* If connecting fails at once, there is no callback and the data is still the caller's. */
RTEST (revtcp, connect_fails_at_once, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RSocketAddress * addr;
  REvTCP * evtcp;
  ruint released = 0;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((evtcp = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 1)), !=, NULL);

#if !defined (R_OS_WIN32) || defined (R_EV_USE_RPOLL)
  /* A loop that has been stopped doesn't watch anything. */
  r_ev_loop_stop (loop);
  r_assert_cmpint (r_ev_tcp_connect (evtcp, addr, connected_never, &released, count_released),
      <, R_SOCKET_OK);
  r_assert_cmpuint (released, ==, 0);
#endif

  r_assert (r_socket_close (r_ev_tcp_get_socket (evtcp)) == R_SOCKET_OK);
  r_assert_cmpint (r_ev_tcp_connect (evtcp, addr, connected_never, &released, count_released),
      <, R_SOCKET_OK);
  r_assert_cmpuint (released, ==, 0);

  r_socket_address_unref (addr);
  r_ev_tcp_unref (evtcp);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_ev_loop_unref (loop);
}
RTEST_END;

typedef struct {
  REvTCP * evtcp;
  rboolean connected;
  rboolean notified;
} RTestConnectDrop;

static void
connected_drops (rpointer data, REvTCP * evtcp, int status)
{
  RTestConnectDrop * d = data;

  (void) status;
  r_assert_cmpptr (evtcp, ==, d->evtcp);
  r_assert (!d->notified);
  d->connected = TRUE;
  r_ev_tcp_unref (d->evtcp);
}

static void
connect_notified (rpointer data)
{
  ((RTestConnectDrop *) data)->notified = TRUE;
}

/* The connected callback may drop the last reference, as when it was refused. */
RTEST (revtcp, unref_in_connected_callback, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RSocketAddress * addr;
  REvTCP * server;
  RTestConnectDrop d = { NULL, FALSE, FALSE };
  ruint count = 0;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert_cmpptr ((server = r_ev_tcp_new_bind (addr, loop)), !=, NULL);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_ev_tcp_get_local_address (server)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_listen (server, 1, connection_counted, &count, NULL), ==, R_SOCKET_OK);

  r_assert_cmpptr ((d.evtcp = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_connect (d.evtcp, addr, connected_drops, &d, connect_notified),
      ==, R_SOCKET_WOULD_BLOCK);
  r_socket_address_unref (addr);
  while (!d.notified)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  r_assert (d.connected);

  r_ev_tcp_abort (server, NULL, NULL, NULL);
  r_ev_tcp_unref (server);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_ev_loop_unref (loop);
}
RTEST_END;

typedef struct {
  ruint connected;
  int status;
  ruint done;
  ruint notified;
  ruint errors;
} RTestConnectSend;

static void
connect_send_connected (rpointer data, REvTCP * evtcp, int status)
{
  RTestConnectSend * cs = data;

  (void) evtcp;
  r_assert_cmpuint (cs->done + cs->notified + cs->errors, ==, 0);
  cs->connected++;
  cs->status = status;
}

static void
connect_send_done (rpointer data, RBuffer * buf, REvTCP * evtcp)
{
  (void) buf;
  (void) evtcp;
  ((RTestConnectSend *) data)->done++;
}

static void
connect_send_notify (rpointer data)
{
  ((RTestConnectSend *) data)->notified++;
}

static void
connect_send_error (rpointer data, REvTCP * evtcp, RSocketStatus error)
{
  RTestConnectSend * cs = data;

  (void) evtcp;
  (void) error;
  r_assert_cmpuint (cs->connected, ==, 1);
  cs->errors++;
}

static REvTCP *
r_test_connect_send (REvLoop * loop, const RSocketAddress * addr, RTestConnectSend * cs)
{
  REvTCP * ret;

  r_memset (cs, 0, sizeof (RTestConnectSend));
  r_assert_cmpptr ((ret = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_ev_tcp_set_error_handler (ret, connect_send_error, cs, NULL);
  r_assert_cmpint (r_ev_tcp_connect (ret, addr, connect_send_connected, cs, NULL), ==,
      R_SOCKET_WOULD_BLOCK);
  r_assert (r_ev_tcp_send_dup (ret, "ab", 2, connect_send_done, cs, connect_send_notify));
  r_assert (r_ev_tcp_send_dup (ret, "cd", 2, connect_send_done, cs, connect_send_notify));
  return ret;
}

/* What is sent before the connection is there waits for it. */
RTEST (revtcp, send_while_connecting, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RSocketAddress * addr;
  RSocket * listener, * peer;
  REvTCP * evtcp;
  RTestConnectSend cs;
  ruint8 in[8];
  rsize got = 0, n;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  listener = r_test_listen_socket (&addr);
  evtcp = r_test_connect_send (loop, addr, &cs);
  while (cs.notified < 2)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpint (cs.status, ==, R_SOCKET_OK);
  r_assert_cmpuint (cs.done, ==, 2);
  r_assert_cmpuint (cs.errors, ==, 0);

  r_assert_cmpptr ((peer = r_socket_accept (listener, NULL)), !=, NULL);
  r_assert (r_socket_set_blocking (peer, TRUE));
  while (got < 4) {
    r_assert_cmpint (r_socket_receive (peer, in + got, sizeof (in) - got, &n), ==, R_SOCKET_OK);
    r_assert_cmpuint (n, >, 0);
    got += n;
  }
  r_assert_cmpmemsize (in, got, ==, "abcd", 4);

  r_ev_tcp_abort (evtcp, NULL, NULL, NULL);
  r_ev_tcp_unref (evtcp);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_socket_unref (peer);
  r_socket_unref (listener);
  r_socket_address_unref (addr);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* A send doesn't take the news of a refused connection away from the connected callback,
 * and is itself reported after that. */
RTEST (revtcp, send_while_refused, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RSocketAddress * addr;
  RSocket * refusing;
  REvTCP * evtcp;
  RTestConnectSend cs;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  refusing = r_test_refusing_socket (&addr);
  evtcp = r_test_connect_send (loop, addr, &cs);
  while (cs.errors == 0)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpuint (cs.connected, ==, 1);
  r_assert_cmpint (cs.status, ==, R_SOCKET_CONN_REFUSED);

  r_ev_tcp_abort (evtcp, NULL, NULL, NULL);
  r_ev_tcp_unref (evtcp);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (cs.done, ==, 0);
  r_assert_cmpuint (cs.notified, ==, 2);
  r_assert_cmpuint (cs.errors, ==, 1);
  r_socket_unref (refusing);
  r_socket_address_unref (addr);
  r_ev_loop_unref (loop);
}
RTEST_END;

static const struct {
  RSocket * (*socket) (RSocketAddress ** addr);
  RSocketStatus status;
  ruint done, errors;
} r_test_tcp_connects[] = {
  { r_test_listen_socket, R_SOCKET_OK, 2, 0 },
  { r_test_refusing_socket, R_SOCKET_CONN_REFUSED, 0, 1 },
};

/* A close waits for the connection too, as there is something to send. */
RTEST_LOOP (revtcp, close_while_connecting, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_tcp_connects))
{
  REvLoop * loop;
  RSocketAddress * addr;
  RSocket * listener, * peer;
  REvTCP * evtcp;
  RTestConnectSend cs;
  RTestCloseAgain closes = { NULL, 0, 0 };
  RSocketStatus res;
  ruint8 in[8];
  rsize got = 0, n;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  listener = r_test_tcp_connects[__i].socket (&addr);
  evtcp = r_test_connect_send (loop, addr, &cs);
  r_assert (r_ev_tcp_close (evtcp, closed_once, &closes, close_notified));
  r_ev_tcp_unref (evtcp);

  if (r_test_tcp_connects[__i].status == R_SOCKET_OK) {
    while (cs.done < r_test_tcp_connects[__i].done)
      r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
    r_assert_cmpptr ((peer = r_socket_accept (listener, NULL)), !=, NULL);
    do {
      while ((res = r_socket_receive (peer, in + got, sizeof (in) - got, &n)) == R_SOCKET_WOULD_BLOCK)
        r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
      r_assert_cmpint (res, ==, R_SOCKET_OK);
      got += n;
    } while (n > 0);
    r_assert_cmpmemsize (in, got, ==, "abcd", 4);
    r_socket_unref (peer);
  }
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (cs.connected, ==, 1);
  r_assert_cmpint (cs.status, ==, r_test_tcp_connects[__i].status);
  r_assert_cmpuint (cs.done, ==, r_test_tcp_connects[__i].done);
  r_assert_cmpuint (cs.errors, ==, r_test_tcp_connects[__i].errors);
  r_assert_cmpuint (cs.notified, ==, 2);
  r_assert_cmpuint (closes.closed, ==, 1);
  r_assert_cmpuint (closes.notified, ==, 1);

  r_socket_unref (listener);
  r_socket_address_unref (addr);
  r_ev_loop_unref (loop);
}
RTEST_END;

typedef struct RTestConnectOnce RTestConnectOnce;
struct RTestConnectOnce {
  RTestConnectOnce * next;      /* started by the callback */
  const RSocketAddress * addr;
  RSocketStatus started;
  int status;
  ruint connected;
  ruint notified;
};

static void
connect_once_notify (rpointer data)
{
  RTestConnectOnce * c = data;

  r_assert_cmpuint (c->connected, ==, 1);
  c->notified++;
}

static void
connect_once_connected (rpointer data, REvTCP * evtcp, int status)
{
  RTestConnectOnce * c = data, * next = c->next;
  ruint i;

  r_assert_cmpuint (c->notified, ==, 0);
  c->connected++;
  c->status = status;
  /* The first try may only tell once more that the last connection failed. */
  for (i = 0; next != NULL && i < 2 && next->started != R_SOCKET_WOULD_BLOCK; i++)
    next->started = r_ev_tcp_connect (evtcp, next->addr, connect_once_connected, next,
        connect_once_notify);
}

/* The callback of a connection that failed may start another one with the same socket, which
 * has data of its own. Not every system lets it. */
RTEST (revtcp, connect_again_when_refused, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RSocketAddress * addr[2];
  RSocket * refusing, * listener;
  REvTCP * evtcp;
  RTestConnectOnce c[2];

  r_memset (c, 0, sizeof (c));
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  refusing = r_test_refusing_socket (&addr[0]);
  listener = r_test_listen_socket (&addr[1]);
  c[0].next = &c[1];
  c[1].addr = addr[1];
  r_assert_cmpptr ((evtcp = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_connect (evtcp, addr[0], connect_once_connected, &c[0],
        connect_once_notify), ==, R_SOCKET_WOULD_BLOCK);
  while (c[0].notified == 0 || (c[1].started == R_SOCKET_WOULD_BLOCK && c[1].notified == 0))
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpint (c[0].status, ==, R_SOCKET_CONN_REFUSED);
#if defined (R_OS_LINUX) || defined (R_OS_WIN32)
  r_assert_cmpint (c[1].started, ==, R_SOCKET_WOULD_BLOCK);
  r_assert_cmpint (c[1].status, ==, R_SOCKET_OK);
#endif

  r_ev_tcp_abort (evtcp, NULL, NULL, NULL);
  r_ev_tcp_unref (evtcp);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (c[0].notified, ==, 1);
  r_assert_cmpuint (c[1].notified, ==, c[1].connected);
  r_socket_unref (refusing);
  r_socket_unref (listener);
  r_socket_address_unref (addr[0]);
  r_socket_address_unref (addr[1]);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* Another connect has to wait for the one that is under way, and leaves that alone. */
RTEST (revtcp, connect_while_connecting, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RSocketAddress * addr;
  RSocket * listener;
  REvTCP * evtcp;
  RTestConnectSend cs;
  ruint released = 0;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  listener = r_test_listen_socket (&addr);
  evtcp = r_test_connect_send (loop, addr, &cs);
  r_thread_usleep (RTEST_LOOPBACK_SETTLE_US);
  r_assert_cmpint (r_ev_tcp_connect (evtcp, addr, connected_never, &released, count_released),
      ==, R_SOCKET_INVALID_OP);
  while (cs.notified < 2)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpuint (cs.connected, ==, 1);
  r_assert_cmpint (cs.status, ==, R_SOCKET_OK);
  r_assert_cmpuint (cs.done, ==, 2);
  r_assert_cmpuint (released, ==, 0);

  r_ev_tcp_abort (evtcp, NULL, NULL, NULL);
  r_ev_tcp_unref (evtcp);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_socket_unref (listener);
  r_socket_address_unref (addr);
  r_ev_loop_unref (loop);
}
RTEST_END;

typedef struct {
  RTestConn c;
  RTestCloseAgain closes;
  RTestRecvCount rc;
  const RTestTcpClose * close;   /* in the callback that stops the loop */
} RTestTcpStop;

static void
r_test_tcp_stop_loop (rpointer data, REvLoop * loop)
{
  RTestTcpStop * t = data;

  r_ev_loop_stop (loop);
  if (t->close != NULL)
    r_assert (t->close->close (t->c.conn, closed_once, &t->closes, close_notified));
}

static void
r_test_tcp_send_close_stop (rpointer data, REvLoop * loop)
{
  RTestTcpStop * t = data;

  r_assert (r_ev_tcp_send_dup (t->c.conn, "bye", 3, NULL, NULL, NULL));
  r_assert (r_ev_tcp_close (t->c.conn, closed_once, &t->closes, close_notified));
  r_ev_loop_stop (loop);
}

/* What was sent just before that still goes out, and then the connection ends as usual. */
RTEST (revtcp, send_and_close_as_loop_stops, RTEST_FAST | RTEST_SYSTEM)
{
  RTestTcpStop t = { { NULL, NULL, NULL }, { NULL, 0, 0 }, { 0, FALSE }, NULL };
  ruint errors = 0;
  ruint8 in[8];
  rsize got = 0, n;

  r_test_conn_init (&t.c);
  r_ev_tcp_set_error_handler (t.c.conn, error_counted, &errors, NULL);
  r_assert (r_ev_loop_add_callback (t.c.loop, FALSE, r_test_tcp_send_close_stop, &t, NULL));
  r_ev_loop_run (t.c.loop, R_EV_LOOP_RUN_LOOP);
  r_assert_cmpuint (errors, ==, 0);
  r_assert_cmpuint (t.closes.closed, ==, 1);
  r_assert_cmpuint (t.closes.notified, ==, 1);
  r_ev_tcp_unref (t.c.conn);

  r_assert (r_socket_set_blocking (t.c.peer, TRUE));
  do {
    r_assert_cmpint (r_socket_receive (t.c.peer, in + got, sizeof (in) - got, &n), ==, R_SOCKET_OK);
    got += n;
  } while (n > 0);
  r_assert_cmpmemsize (in, got, ==, "bye", 3);
  r_socket_unref (t.c.peer);
  r_assert_cmpuint (r_ref_refcount (t.c.loop), ==, 1);
  r_ev_loop_unref (t.c.loop);
}
RTEST_END;

/* A loop that stops still finishes closing, though not sending. Then no socket holds it. */
RTEST_LOOP (revtcp, close_as_loop_stops, RTEST_FAST | RTEST_SYSTEM, 0, 2 * R_N_ELEMENTS (r_test_tcp_closes))
{
  const RTestTcpClose * close = &r_test_tcp_closes[__i / 2];
  RTestTcpStop t = { { NULL, NULL, NULL }, { NULL, 0, 0 }, { 0, FALSE }, NULL };

  r_test_conn_init (&t.c);
  r_assert (r_ev_tcp_recv_start (t.c.conn, NULL, data_count_eos, &t.rc, NULL));
  if (close->blocked)
    r_test_conn_block_send (&t.c);
  r_assert (r_ev_loop_add_callback (t.c.loop, FALSE, r_test_tcp_stop_loop, &t, NULL));
  if (__i % 2 == 0)
    t.close = close;
  else
    r_assert (close->close (t.c.conn, closed_once, &t.closes, close_notified));
  r_ev_loop_run (t.c.loop, R_EV_LOOP_RUN_LOOP);
  r_assert_cmpuint (t.closes.closed, ==, 1);
  r_assert_cmpuint (t.closes.notified, ==, 1);
  r_assert_cmpuint (t.rc.bytes, ==, 0);
  r_assert (!t.rc.eos);

  r_ev_tcp_unref (t.c.conn);
  r_socket_unref (t.c.peer);
  r_assert_cmpuint (r_ref_refcount (t.c.loop), ==, 1);
  r_ev_loop_unref (t.c.loop);
}
RTEST_END;

static void
recv_never (rpointer data, RBuffer * buf, REvTCP * evtcp)
{
  (void) data;
  (void) buf;
  (void) evtcp;
  r_assert_not_reached ();
}

static void
connection_never (rpointer data, REvTCP * newtcp, REvTCP * listening)
{
  (void) data;
  (void) newtcp;
  (void) listening;
  r_assert_not_reached ();
}

/* What the callbacks were given may hold the socket itself, until that is closed. */
RTEST_LOOP (revtcp, close_lets_go_of_data, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_tcp_closes))
{
  const RTestTcpClose * close = &r_test_tcp_closes[__i];
  RTestConn c;
  RSocketAddress * addr;
  REvTCP * server;

  r_test_conn_init (&c);
  r_assert (r_ev_tcp_recv_start (c.conn, NULL, recv_never, r_ev_tcp_ref (c.conn), r_ev_tcp_unref));
  if (close->blocked)
    r_test_conn_block_send (&c);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert_cmpptr ((server = r_ev_tcp_new_bind (addr, c.loop)), !=, NULL);
  r_socket_address_unref (addr);
  r_assert_cmpint (r_ev_tcp_listen (server, 1, connection_never, r_ev_tcp_ref (server),
        r_ev_tcp_unref), ==, R_SOCKET_OK);
  r_test_conn_run (&c, 1);

  r_assert (close->close (server, NULL, NULL, NULL));
  r_ev_tcp_unref (server);
  r_assert (close->close (c.conn, NULL, NULL, NULL));
  r_ev_tcp_unref (c.conn);
  r_socket_unref (c.peer);
  r_ev_loop_run (c.loop, R_EV_LOOP_RUN_LOOP);
  r_assert_cmpuint (r_ref_refcount (c.loop), ==, 1);
  r_ev_loop_unref (c.loop);
}
RTEST_END;

typedef struct {
  ruint allocs;
  ruint recvs;
  ruint notified;
} RTestStopInAlloc;

static RBuffer *
stop_in_alloc (rpointer data, REvTCP * evtcp)
{
  RTestStopInAlloc * s = data;

  r_assert_cmpuint (s->notified, ==, 0);
  if (++s->allocs == 1)
    return r_buffer_new_alloc (NULL, 16, NULL);
  r_assert (r_ev_tcp_recv_stop (evtcp));
  r_assert_cmpuint (s->notified, ==, 1);
  return NULL;
}

static void
stop_in_alloc_recv (rpointer data, RBuffer * buf, REvTCP * evtcp)
{
  RTestStopInAlloc * s = data;

  (void) evtcp;
  r_assert_cmpptr (buf, !=, NULL);
  s->recvs++;
}

static void
stop_in_alloc_notify (rpointer data)
{
  ((RTestStopInAlloc *) data)->notified++;
}

/* Stopping lets go of the data at once, and then there is nobody to tell of a lack of buffers. */
RTEST (revtcp, recv_stop_in_alloc, RTEST_FAST | RTEST_SYSTEM)
{
  RTestConn c;
  RTestStopInAlloc s = { 0, 0, 0 };

  r_test_conn_init (&c);
  r_assert (r_ev_tcp_recv_start (c.conn, stop_in_alloc, stop_in_alloc_recv, &s, stop_in_alloc_notify));
  r_assert_cmpint (r_socket_send (c.peer, (const ruint8 *) "x", 1, NULL), ==, R_SOCKET_OK);
  while (s.notified == 0)
    r_ev_loop_run (c.loop, R_EV_LOOP_RUN_ONCE);
  r_test_conn_run (&c, 2);
  r_assert_cmpuint (s.allocs, ==, 2);
  r_assert_cmpuint (s.recvs, ==, 1);
  r_assert_cmpuint (s.notified, ==, 1);
  r_test_conn_clear (&c);
}
RTEST_END;

/* Sockets that are open when the loop has stopped can only be closed, which is done at once. */
RTEST_LOOP (revtcp, close_after_loop_stopped, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_tcp_closes))
{
  const RTestTcpClose * close = &r_test_tcp_closes[__i];
  RTestTcpStop t = { { NULL, NULL, NULL }, { NULL, 0, 0 }, { 0, FALSE }, NULL };
  RSocketAddress * addr;
  REvTCP * evtcp[3];
  ruint count = 0, i;
  rboolean connected = FALSE;

  r_test_conn_init (&t.c);
  evtcp[0] = t.c.conn;
  r_assert (r_ev_tcp_recv_start (t.c.conn, NULL, data_count_eos, &t.rc, NULL));
  if (close->blocked)
    r_test_conn_block_send (&t.c);

  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert_cmpptr ((evtcp[1] = r_ev_tcp_new_bind (addr, t.c.loop)), !=, NULL);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_ev_tcp_get_local_address (evtcp[1])), !=, NULL);
  r_assert_cmpint (r_ev_tcp_listen (evtcp[1], 1, connection_counted, &count, NULL), ==, R_SOCKET_OK);
  r_assert_cmpptr ((evtcp[2] = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, t.c.loop)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_connect (evtcp[2], addr, client_connected, &connected, NULL), ==,
      R_SOCKET_WOULD_BLOCK);

  r_ev_loop_stop (t.c.loop);
  r_ev_loop_run (t.c.loop, R_EV_LOOP_RUN_LOOP);
  r_assert (!connected);
  r_assert_cmpuint (count, ==, 0);

  r_assert (!r_ev_tcp_send_dup (t.c.conn, "x", 1, NULL, NULL, NULL));
  for (i = 0; i < R_N_ELEMENTS (evtcp); i++) {
    r_assert (close->close (evtcp[i], closed_once, &t.closes, close_notified));
    r_assert_cmpuint (t.closes.notified, ==, i + 1);
    r_ev_tcp_unref (evtcp[i]);
  }
  r_assert_cmpuint (t.closes.closed, ==, 0);

  r_assert_cmpptr ((evtcp[0] = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, t.c.loop)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_connect (evtcp[0], addr, client_connected, &connected, NULL), ==,
      R_SOCKET_CANCELED);
  r_assert_cmpint (r_ev_tcp_listen (evtcp[0], 1, connection_counted, &count, NULL), ==,
      R_SOCKET_CANCELED);
  r_assert (!r_ev_tcp_recv_start (evtcp[0], NULL, data_count_eos, &t.rc, NULL));
  r_ev_tcp_unref (evtcp[0]);

  r_assert_cmpuint (t.rc.bytes, ==, 0);
  r_assert (!t.rc.eos);
  r_socket_address_unref (addr);
  r_socket_unref (t.c.peer);
  r_assert_cmpuint (r_ref_refcount (t.c.loop), ==, 1);
  r_ev_loop_unref (t.c.loop);
}
RTEST_END;

typedef enum {
  R_TEST_TCP_LINGER_TIMEOUT,
  R_TEST_TCP_LINGER_READ,
  R_TEST_TCP_LINGER_ABORT,
  R_TEST_TCP_LINGER_LOOP_STOP,
  R_TEST_TCP_LINGER_RESET,
} RTestTcpLingerEnd;

static const RTestTcpLingerEnd r_test_tcp_linger_ends[] = {
  R_TEST_TCP_LINGER_TIMEOUT,
  R_TEST_TCP_LINGER_READ,
  R_TEST_TCP_LINGER_ABORT,
  R_TEST_TCP_LINGER_LOOP_STOP,
#if !(defined (R_OS_WIN32) && defined (R_EV_USE_RPOLL))   /* it may not see that, as above */
  R_TEST_TCP_LINGER_RESET,
#endif
};

static void
error_never (rpointer data, REvTCP * evtcp, RSocketStatus error)
{
  (void) data;
  (void) evtcp;
  (void) error;
  r_assert_not_reached ();
}

/* A peer that hasn't got everything holds up the close, but not for good. */
RTEST_LOOP (revtcp, close_lingers, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_tcp_linger_ends))
{
  RTestConn c;
  RTestCloseAgain closes = { NULL, 0, 0 };
  RClock * clock;
  RClockTime start;
  RSocketStatus res;
  ruint8 * in;
  rsize n;
  ruint i, sent = 0;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_test_conn_init_full (&c, clock);
  r_test_conn_limit_peer (&c);
  r_ev_tcp_set_error_handler (c.conn, error_never, NULL, NULL);
  r_assert_cmpptr ((in = r_malloc (RTEST_UNREAD_SEND_SIZE)), !=, NULL);

  /* The peer reads only until the system has the rest. */
  for (i = 0; i < 8; i++)
    r_assert (r_ev_tcp_send_take (c.conn, r_malloc0 (RTEST_BLOCKING_SEND_SIZE),
          RTEST_BLOCKING_SEND_SIZE, NULL, &sent, count_released));
  r_test_conn_run (&c, 4);
  r_assert_cmpuint (sent, <, 8);
  r_assert (r_socket_set_blocking (c.peer, FALSE));
  while (sent < 8) {
    r_socket_receive (c.peer, in, 10000, &n);
    r_ev_loop_run (c.loop, R_EV_LOOP_RUN_NOWAIT);
  }

  r_assert (r_ev_tcp_close (c.conn, closed_once, &closes, close_notified));
  r_assert (!r_ev_tcp_recv_stop (c.conn));
  r_assert (!r_ev_tcp_recv_start (c.conn, NULL, recv_never, NULL, NULL));
  r_assert (!r_ev_tcp_send_dup (c.conn, "late", 4, NULL, NULL, NULL));
  r_assert (!r_ev_tcp_close (c.conn, NULL, NULL, NULL));
  r_assert_cmpint (r_socket_send (c.peer, (const ruint8 *) "x", 1, NULL), ==, R_SOCKET_OK);
  r_thread_usleep (RTEST_LOOPBACK_SETTLE_US);
  r_test_conn_run (&c, 10);
  r_assert_cmpuint (closes.closed, ==, 0);

  start = r_clock_get_time (clock);
  switch (r_test_tcp_linger_ends[__i]) {
    case R_TEST_TCP_LINGER_READ:
      do {
        while ((res = r_socket_receive (c.peer, in, RTEST_UNREAD_SEND_SIZE, &n)) == R_SOCKET_WOULD_BLOCK)
          r_ev_loop_run (c.loop, R_EV_LOOP_RUN_NOWAIT);
        r_assert_cmpint (res, ==, R_SOCKET_OK);
      } while (n > 0);
      r_thread_usleep (RTEST_LOOPBACK_SETTLE_US);
      /* fall through */
    case R_TEST_TCP_LINGER_TIMEOUT:
      while (closes.closed == 0) {
        r_assert_cmpuint (r_clock_timeout_count (clock), ==, 1);
        r_assert (r_test_clock_update_time (clock, r_clock_first_timeout (clock)));
        if (r_test_tcp_linger_ends[__i] == R_TEST_TCP_LINGER_READ)
          r_thread_usleep (10 * 1000);    /* for the last acknowledgement */
        r_test_conn_run (&c, 2);
      }
      if (r_test_tcp_linger_ends[__i] == R_TEST_TCP_LINGER_TIMEOUT)
        r_assert_cmpuint (r_clock_get_time (clock) - start, >=, 10 * R_SECOND);
#if defined (R_OS_LINUX) || defined (R_OS_DARWIN)
      else
        r_assert_cmpuint (r_clock_get_time (clock) - start, <=, R_SECOND);
#endif
      r_assert_cmpuint (r_clock_get_time (clock) - start, <=, 30 * R_SECOND);
      break;
    case R_TEST_TCP_LINGER_ABORT:
      r_assert (r_ev_tcp_abort (c.conn, NULL, NULL, NULL));
      r_assert_cmpuint (closes.closed, ==, 0);
      break;
    case R_TEST_TCP_LINGER_LOOP_STOP:
      r_ev_loop_stop (c.loop);
      r_ev_loop_run (c.loop, R_EV_LOOP_RUN_LOOP);
      r_assert_cmpuint (closes.closed, ==, 1);
      break;
    case R_TEST_TCP_LINGER_RESET:
      r_assert (r_socket_set_linger (c.peer, TRUE, 0));
      r_socket_close (c.peer);
      while (closes.closed == 0)
        r_ev_loop_run (c.loop, R_EV_LOOP_RUN_NOWAIT);
      break;
  }
  r_assert_cmpuint (closes.notified, ==, 1);
  r_assert_cmpuint (r_clock_timeout_count (clock), ==, 0);

  r_free (in);
  r_test_conn_clear (&c);
  r_clock_unref (clock);
}
RTEST_END;

static RBuffer *
alloc_closes (rpointer data, REvTCP * evtcp)
{
  r_assert (r_ev_tcp_close (evtcp, closed_once, data, close_notified));
  return NULL;
}

/* That there is no buffer for the connection doesn't matter to the close any longer. */
RTEST (revtcp, close_in_alloc, RTEST_FAST | RTEST_SYSTEM)
{
  RTestConn c;
  RTestCloseAgain closes = { NULL, 0, 0 };
  RClock * clock;
  RSocketStatus res;
  ruint8 * in;
  rsize got = 0, n;
  ruint sent = 0;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_test_conn_init_full (&c, clock);
  r_test_conn_limit_peer (&c);
  r_assert_cmpptr ((in = r_malloc (RTEST_BLOCKING_SEND_SIZE)), !=, NULL);
  r_assert (r_socket_set_blocking (c.peer, FALSE));
  r_assert (r_ev_tcp_send_take (c.conn, r_malloc0 (RTEST_BLOCKING_SEND_SIZE),
        RTEST_BLOCKING_SEND_SIZE, NULL, &sent, count_released));
  while (sent == 0) {     /* the system has the rest then */
    if (r_socket_receive (c.peer, in, 10000, &n) == R_SOCKET_OK)
      got += n;
    r_ev_loop_run (c.loop, R_EV_LOOP_RUN_NOWAIT);
  }

  r_assert (r_ev_tcp_recv_start (c.conn, alloc_closes, recv_never, &closes, NULL));
  r_assert_cmpint (r_socket_send (c.peer, (const ruint8 *) "x", 1, NULL), ==, R_SOCKET_OK);
  r_thread_usleep (RTEST_LOOPBACK_SETTLE_US);
  r_test_conn_run (&c, 4);
  r_assert_cmpuint (closes.closed, ==, 0);
  r_ev_tcp_unref (c.conn);

  r_assert_cmpint (r_socket_send (c.peer, (const ruint8 *) "x", 1, NULL), ==, R_SOCKET_OK);
  do {
    while ((res = r_socket_receive (c.peer, in, RTEST_BLOCKING_SEND_SIZE, &n)) == R_SOCKET_WOULD_BLOCK)
      r_ev_loop_run (c.loop, R_EV_LOOP_RUN_NOWAIT);
    r_assert_cmpint (res, ==, R_SOCKET_OK);
    got += n;
  } while (n > 0);
  r_assert_cmpuint (got, ==, RTEST_BLOCKING_SEND_SIZE);

  r_socket_unref (c.peer);
  r_assert_cmpuint (r_ev_loop_run (c.loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (closes.closed, ==, 1);
  r_assert_cmpuint (closes.notified, ==, 1);
  r_free (in);
  r_ev_loop_unref (c.loop);
  r_clock_unref (clock);
}
RTEST_END;

/* A peer that goes on sending has to wait for others to get their turn. */
RTEST (revtcp, close_lingers_with_flood, RTEST_FAST | RTEST_SYSTEM)
{
  RTestConn c;
  RTestCloseAgain closes = { NULL, 0, 0 };
  RClock * clock;
  ruint8 * out;
  rsize total = 0, stalled, n;
  ruint i;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_test_conn_init_full (&c, clock);
  r_test_conn_limit_peer (&c);
  r_assert_cmpptr ((out = r_malloc0 (RTEST_UNREAD_SEND_SIZE)), !=, NULL);
  r_test_conn_block_send (&c);
  r_assert (r_ev_tcp_close (c.conn, closed_once, &closes, close_notified));
  r_assert (r_socket_set_blocking (c.peer, FALSE));
  while (r_clock_timeout_count (clock) == 0) {    /* until it is all with the system */
    r_socket_receive (c.peer, out, 10000, &n);
    r_ev_loop_run (c.loop, R_EV_LOOP_RUN_NOWAIT);
  }

  for (i = 0; i < 20; ) {
    if (r_socket_send (c.peer, out, RTEST_UNREAD_SEND_SIZE, &n) == R_SOCKET_OK && n > 0) {
      r_assert_cmpuint ((total += n), <, 256 * 1024 * 1024);
      i = 0;
    } else {
      r_thread_usleep (1000);
      i++;
    }
    r_ev_loop_run (c.loop, R_EV_LOOP_RUN_NOWAIT);
  }
  stalled = total;
  r_assert_cmpuint (closes.closed, ==, 0);

  r_assert (r_test_clock_update_time (clock, r_clock_first_timeout (clock)));
  while (total == stalled) {
    r_ev_loop_run (c.loop, R_EV_LOOP_RUN_NOWAIT);
    if (r_socket_send (c.peer, out, RTEST_UNREAD_SEND_SIZE, &n) == R_SOCKET_OK)
      total += n;
  }

  r_assert (r_ev_tcp_abort (c.conn, NULL, NULL, NULL));
  r_assert_cmpuint (closes.notified, ==, 1);
  r_free (out);
  r_test_conn_clear (&c);
  r_clock_unref (clock);
}
RTEST_END;

typedef struct {
  REvTCP * evtcp;
  rboolean (*close) (REvTCP * evtcp, REvIOFunc close_cb, rpointer data, RDestroyNotify datanotify);
  RTestCloseAgain closes;
  rboolean ret;
} RTestCloseNested;

static void
close_nested (rpointer data)
{
  RTestCloseNested * n = data;

  if (n->close != NULL)
    n->ret = n->close (n->evtcp, closed_once, &n->closes, close_notified);
  r_ev_tcp_unref (n->evtcp);
}

/* To close stops receiving, and that lets go of data which closes as well, or drops the last
 * reference. Only one of the two closes it. */
RTEST_LOOP (revtcp, close_in_recv_datanotify, RTEST_FAST | RTEST_SYSTEM, 0,
    3 * R_N_ELEMENTS (r_test_tcp_closes))
{
  const RTestTcpClose * outer = &r_test_tcp_closes[__i / 3];
  RTestCloseNested nested = { NULL, NULL, { NULL, 0, 0 }, FALSE };
  RTestCloseAgain closes = { NULL, 0, 0 };
  RTestConn c;
  RClock * clock;
  static ruint8 in[RTEST_UNREAD_SEND_SIZE];
  RSocketStatus res;
  rboolean ret;
  ruint sent = 0;
  rsize n;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_test_conn_init_full (&c, clock);
  nested.evtcp = c.conn;    /* and its reference */
  nested.close = __i % 3 == 0 ? NULL : __i % 3 == 1 ? r_ev_tcp_abort : r_ev_tcp_close;
  if (outer->blocked) {
    r_test_conn_block_send (&c);
  } else {
    /* The end of the stream makes it unknown at first whether the peer has it all. */
    r_assert (r_ev_tcp_send_dup (c.conn, "x", 1, NULL, &sent, count_released));
    while (sent == 0)
      r_ev_loop_run (c.loop, R_EV_LOOP_RUN_NOWAIT);
  }
  r_assert (r_ev_tcp_recv_start (c.conn, NULL, recv_never, &nested, close_nested));

  ret = outer->close (c.conn, closed_once, &closes, close_notified);
  r_assert_cmpint (ret, ==, nested.close == NULL || outer->abort);
  r_assert_cmpint (nested.ret, ==, !ret);

  r_assert (r_socket_set_blocking (c.peer, FALSE));
  while ((res = r_socket_receive (c.peer, in, sizeof (in), &n)) == R_SOCKET_WOULD_BLOCK ||
      (res == R_SOCKET_OK && n > 0))
    r_ev_loop_run (c.loop, R_EV_LOOP_RUN_NOWAIT);
  r_socket_unref (c.peer);
  r_assert_cmpuint (r_ev_loop_run (c.loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (closes.notified, ==, 1);
  r_assert_cmpuint (closes.closed, ==, ret ? 1 : 0);
  r_assert_cmpuint (nested.closes.notified, ==, nested.close != NULL ? 1 : 0);
  r_assert_cmpuint (nested.closes.closed, ==, ret ? 0 : 1);
  r_assert_cmpuint (r_clock_timeout_count (clock), ==, 0);

  r_assert_cmpuint (r_ref_refcount (c.loop), ==, 1);
  r_ev_loop_unref (c.loop);
  r_clock_unref (clock);
}
RTEST_END;

/* A Windows rpoll build may not see the abortive close, as above. */
#if !(defined (R_OS_WIN32) && defined (R_EV_USE_RPOLL))
/* So can what is left in the queue when a send fails. */
RTEST (revtcp, abort_in_datanotify_of_failed_send, RTEST_FAST | RTEST_SYSTEM)
{
  RTestConn c;
  RTestCloseAgain closes = { NULL, 0, 0 };
  RTestCloseNested nested = { NULL, r_ev_tcp_abort, { NULL, 0, 0 }, FALSE };
  ruint i, released = 0;

  r_test_conn_init (&c);
  for (i = 0; i < 8; i++)
    r_assert (r_ev_tcp_send_take (c.conn, r_malloc0 (RTEST_BLOCKING_SEND_SIZE),
          RTEST_BLOCKING_SEND_SIZE, NULL, &released, count_released));
  nested.evtcp = r_ev_tcp_ref (c.conn);
  r_assert (r_ev_tcp_send_dup (c.conn, "x", 1, NULL, &nested, close_nested));
  r_test_conn_run (&c, 4);
  r_assert_cmpuint (released, <, 8);

  r_assert (r_ev_tcp_close (c.conn, closed_once, &closes, close_notified));
  r_socket_close (c.peer);
  r_assert_cmpuint (r_ev_loop_run (c.loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (released, ==, 8);
  r_assert (nested.ret);
  r_assert_cmpuint (nested.closes.closed, ==, 1);
  r_assert_cmpuint (nested.closes.notified, ==, 1);
  r_assert_cmpuint (closes.closed, ==, 0);
  r_assert_cmpuint (closes.notified, ==, 1);

  r_test_conn_clear (&c);
}
RTEST_END;
#endif

static void
abort_notified (rpointer data)
{
  r_ev_tcp_abort (data, NULL, NULL, NULL);
}

static void
recv_again (rpointer data)
{
  r_assert (r_ev_tcp_recv_start (data, NULL, recv_never, data, abort_notified));
}

/* If what the close lets go of starts to receive again, that ends as it begins to linger. */
RTEST (revtcp, abort_as_close_lingers, RTEST_FAST | RTEST_SYSTEM)
{
  RTestConn c;
  RTestCloseAgain closes = { NULL, 0, 0 };
  ruint8 * in;

  r_test_conn_init (&c);
  r_test_conn_limit_peer (&c);
  r_assert_cmpptr ((in = r_malloc (RTEST_UNREAD_SEND_SIZE)), !=, NULL);
  r_test_conn_block_send (&c);
  r_assert (r_ev_tcp_recv_start (c.conn, NULL, recv_never, c.conn, recv_again));
  r_assert (r_ev_tcp_close (c.conn, closed_once, &closes, close_notified));
  r_assert (r_socket_set_blocking (c.peer, FALSE));
  while (closes.notified == 0) {
    r_socket_receive (c.peer, in, 10000, NULL);
    r_ev_loop_run (c.loop, R_EV_LOOP_RUN_NOWAIT);
  }
  r_assert_cmpuint (r_ev_loop_run (c.loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (closes.closed, ==, 0);
  r_assert_cmpuint (closes.notified, ==, 1);
  r_assert_cmpuint (r_ref_refcount (c.conn), ==, 1);

  r_free (in);
  r_test_conn_clear (&c);
}
RTEST_END;

/* Connect, exchange, and tear down repeatedly on one loop. Each round releases
 * the client and accepted fds, which the OS recycles into the next round --
 * exercising synchronous pollset removal and the recycled-handle guard. */
RTEST (revtcp, reconnect_same_loop, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RSocketAddress * addr;
  REvTCP * server, * servcli = NULL;
  ruint round, j;
  const ruint rounds = 6;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((server = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_bind (server, addr, TRUE), ==, R_SOCKET_OK);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_ev_tcp_get_local_address (server)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_listen (server, 10, new_connection_ready, &servcli, NULL), ==, R_SOCKET_OK);

  for (round = 0; round < rounds; round++) {
    REvTCP * client;
    rboolean conn = FALSE;
    RBuffer * buf = NULL;

    servcli = NULL;
    r_assert_cmpptr ((client = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
    r_assert_cmpint (r_ev_tcp_connect (client, addr, client_connected, &conn, NULL), ==, R_SOCKET_WOULD_BLOCK);

    while (servcli == NULL)
      r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
    r_assert (conn);

    r_assert (r_ev_tcp_recv_start (servcli, NULL, data_received, &buf, NULL));
    r_assert (r_ev_tcp_send_dup (client, "x", 1, NULL, NULL, NULL));
    while (buf == NULL)
      r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
    r_assert_cmpbufsstr (buf, 0, -1, ==, "x");
    r_buffer_unref (buf);
    r_assert (r_ev_tcp_recv_stop (servcli));

    r_assert (r_ev_tcp_close (client, NULL, NULL, NULL));
    r_assert (r_ev_tcp_close (servcli, NULL, NULL, NULL));
    r_ev_tcp_unref (client);
    r_ev_tcp_unref (servcli);
    /* Process the deferred teardowns so both fds are released (and recyclable)
     * before the next round. The listener stays active, so a full RUN_LOOP
     * would never return -- a few non-blocking ticks suffice. */
    for (j = 0; j < 4; j++)
      r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
  }

  r_socket_address_unref (addr);
  r_assert (r_ev_tcp_close (server, NULL, NULL, NULL));
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_ev_tcp_unref (server);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* Hammer connect+teardown on one loop: half the clients are torn down while the
 * connect is still in flight (half-open teardown), alternating close and abort,
 * while the server accepts and immediately closes each. The loop must drain to
 * zero with no hang and no leak. */
RTEST (revtcp, open_close_churn, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RSocketAddress * addr;
  REvTCP * server;
  ruint i;
  const ruint n = 64;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((server = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_bind (server, addr, TRUE), ==, R_SOCKET_OK);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_ev_tcp_get_local_address (server)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_listen (server, R_SOCKET_DEFAULT_BACKLOG, accept_and_close, NULL, NULL), ==, R_SOCKET_OK);

  for (i = 0; i < n; i++) {
    REvTCP * client;
    rboolean conn = FALSE;

    r_assert_cmpptr ((client = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
    r_assert_cmpint (r_ev_tcp_connect (client, addr, client_connected, &conn, NULL), ==, R_SOCKET_WOULD_BLOCK);

    /* Even rounds tear down mid-connect; odd rounds let the handshake settle. */
    if (i & 1)
      r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
    if (i & 2)
      r_assert (r_ev_tcp_abort (client, NULL, NULL, NULL));
    else
      r_assert (r_ev_tcp_close (client, NULL, NULL, NULL));
    r_ev_tcp_unref (client);
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
  }

  r_socket_address_unref (addr);
  r_assert (r_ev_tcp_close (server, NULL, NULL, NULL));
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_ev_tcp_unref (server);
  r_ev_loop_unref (loop);
}
RTEST_END;

