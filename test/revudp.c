#include <rlib/rev.h>
#include "oomhook.h"
#ifdef R_OS_LINUX
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif

typedef struct {
  RList * buffers;
  RList * addrs;
  rauint recvd;       /* bumped per delivered datagram; lets a driver loop wait
                         on the receive count instead of the buffer list. */
} REvUDPTestRecvCtx;

static void
buffer_recv (rpointer user, RBuffer * buf, RSocketAddress * addr, REvUDP * evudp)
{
  REvUDPTestRecvCtx * ctx = user;
  (void) evudp;
  (void) addr;

  ctx->buffers = r_list_append (ctx->buffers, r_buffer_ref (buf));
  ctx->addrs = r_list_append (ctx->addrs, r_socket_address_ref (addr));
  r_atomic_uint_fetch_add (&ctx->recvd, 1);
}

static void
buffer_send_done (rpointer user, RBuffer * buf, RSocketAddress * addr, REvUDP * evudp)
{
  (void) evudp;
  (void) addr;

  *((RBuffer **)user) = r_buffer_ref (buf);
}
RTEST (revudp, bind_recv, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RSocketAddress * addr;
  REvUDP * evudp;
  REvUDPTestRecvCtx ctx;
  RSocket * sendsock;
  ruint8 sendbuf[512];
  rsize sent;

  r_memclear (&ctx, sizeof (REvUDPTestRecvCtx));
  r_memset (sendbuf, 0x42, 512);
  sent = 0;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((evudp = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert (r_ev_udp_bind (evudp, addr, TRUE));
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_ev_udp_get_local_address (evudp)), !=, NULL);

  r_assert (r_ev_udp_recv_start (evudp, NULL, buffer_recv, &ctx, NULL));

  r_assert_cmpptr ((sendsock = r_socket_new (R_SOCKET_FAMILY_IPV4, R_SOCKET_TYPE_DATAGRAM, R_SOCKET_PROTOCOL_UDP)), !=, NULL);
  r_assert_cmpint (r_socket_send_to (sendsock, addr, sendbuf, sizeof (sendbuf), &sent), ==, R_SOCKET_OK);
  r_assert_cmpuint (sent, ==, 512);
  r_socket_close (sendsock);
  r_socket_unref (sendsock);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE), ==, 1);

  r_assert (r_ev_udp_recv_stop (evudp));

  r_assert_cmpuint (r_list_len (ctx.buffers), ==, 1);
  r_assert_cmpuint (r_list_len (ctx.addrs), ==, 1);
  r_assert_cmpbufmem (ctx.buffers->data, 0, -1, ==, sendbuf, 512);

  r_list_destroy_full (ctx.buffers, r_buffer_unref);
  r_list_destroy_full (ctx.addrs, r_socket_address_unref);

  r_socket_address_unref (addr);
  r_ev_udp_unref (evudp);
  /* Drain the cancelled in-flight recv: a completion backend reaps its aborted
   * completion here, releasing the socket so it cannot linger bound to the port
   * into the next test. No-op on a readiness backend (nothing outstanding). */
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* A datagram that arrives just before recv_stop must not be delivered after it but
 * wait for the next start, and a restart right after a stop must keep receiving. */
RTEST (revudp, recv_stop_with_data_pending, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RSocketAddress * addr, * sender;
  REvUDP * evudp;
  REvUDPTestRecvCtx stopped, restarted;
  RSocket * sendsock;
  RList * it;
  rsize sent;

  r_memclear (&stopped, sizeof (REvUDPTestRecvCtx));
  r_memclear (&restarted, sizeof (REvUDPTestRecvCtx));

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((evudp = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert (r_ev_udp_bind (evudp, addr, TRUE));
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_ev_udp_get_local_address (evudp)), !=, NULL);
  r_assert_cmpptr ((sendsock = r_socket_new (R_SOCKET_FAMILY_IPV4,
          R_SOCKET_TYPE_DATAGRAM, R_SOCKET_PROTOCOL_UDP)), !=, NULL);

  r_assert_cmpptr ((sender = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert_cmpint (r_socket_bind (sendsock, sender, FALSE), ==, R_SOCKET_OK);
  r_socket_address_unref (sender);
  r_assert_cmpptr ((sender = r_socket_get_local_address (sendsock)), !=, NULL);

  r_assert (r_ev_udp_recv_start (evudp, NULL, buffer_recv, &stopped, NULL));
  r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
  r_assert_cmpint (r_socket_send_to (sendsock, addr, (const ruint8 *)"foo", 3, &sent), ==, R_SOCKET_OK);
  r_thread_usleep (50 * 1000);
  r_assert (r_ev_udp_recv_stop (evudp));
  r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
  r_assert_cmpptr (stopped.buffers, ==, NULL);

  r_assert (r_ev_udp_recv_start (evudp, NULL, buffer_recv, &restarted, NULL));
  r_assert (r_ev_udp_recv_stop (evudp));
  r_assert (r_ev_udp_recv_start (evudp, NULL, buffer_recv, &restarted, NULL));
  r_assert_cmpint (r_socket_send_to (sendsock, addr, (const ruint8 *)"quux", 4, &sent), ==, R_SOCKET_OK);
  while (r_list_len (restarted.buffers) < 2)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpptr (stopped.buffers, ==, NULL);
  r_assert_cmpbufmem (restarted.buffers->data, 0, -1, ==, "foo", 3);
  r_assert_cmpbufmem (restarted.buffers->next->data, 0, -1, ==, "quux", 4);
  for (it = restarted.addrs; it != NULL; it = it->next)
    r_assert (r_socket_address_is_equal (it->data, sender));
  r_socket_address_unref (sender);
  r_assert (r_ev_udp_recv_stop (evudp));

  r_list_destroy_full (restarted.buffers, r_buffer_unref);
  r_list_destroy_full (restarted.addrs, r_socket_address_unref);
  r_socket_close (sendsock);
  r_socket_unref (sendsock);
  r_socket_address_unref (addr);
  r_ev_udp_unref (evudp);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_ev_loop_unref (loop);
}
RTEST_END;

static void
buffer_recv_and_stop (rpointer user, RBuffer * buf, RSocketAddress * addr, REvUDP * evudp)
{
  buffer_recv (user, buf, addr, evudp);
  r_assert (r_ev_udp_recv_stop (evudp));
}

/* A receive callback that stops must not be called again, and starting again must
 * deliver the datagrams left in the socket even though no more arrive. */
RTEST (revudp, recv_stop_in_callback, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RSocketAddress * addr;
  REvUDP * evudp;
  REvUDPTestRecvCtx ctx;
  RSocket * sendsock;
  rsize sent, i;

  r_memclear (&ctx, sizeof (REvUDPTestRecvCtx));

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((evudp = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert (r_ev_udp_bind (evudp, addr, TRUE));
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_ev_udp_get_local_address (evudp)), !=, NULL);
  r_assert_cmpptr ((sendsock = r_socket_new (R_SOCKET_FAMILY_IPV4,
          R_SOCKET_TYPE_DATAGRAM, R_SOCKET_PROTOCOL_UDP)), !=, NULL);

  for (i = 0; i < 3; i++)
    r_assert_cmpint (r_socket_send_to (sendsock, addr, (const ruint8 *)"foo", 3, &sent), ==, R_SOCKET_OK);
  r_thread_usleep (50 * 1000);
  for (i = 1; i <= 3; i++) {
    r_assert (r_ev_udp_recv_start (evudp, NULL, buffer_recv_and_stop, &ctx, NULL));
    while (r_list_len (ctx.buffers) < i)
      r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
    r_assert_cmpuint (r_list_len (ctx.buffers), ==, i);
  }

  r_list_destroy_full (ctx.buffers, r_buffer_unref);
  r_list_destroy_full (ctx.addrs, r_socket_address_unref);
  r_socket_close (sendsock);
  r_socket_unref (sendsock);
  r_socket_address_unref (addr);
  r_ev_udp_unref (evudp);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* A socket that still receives doesn't hold a loop that was stopped. */
RTEST (revudp, recv_loop_stopped, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RSocketAddress * addr;
  REvUDP * evudp;
  REvUDPTestRecvCtx ctx;

  r_memclear (&ctx, sizeof (REvUDPTestRecvCtx));
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((evudp = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert (r_ev_udp_bind (evudp, addr, TRUE));
  r_assert (r_ev_udp_recv_start (evudp, NULL, buffer_recv, &ctx, NULL));
  r_ev_loop_stop (loop);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);

  r_assert (!r_ev_udp_send_take (evudp, r_malloc0 (4), 4, addr, NULL, NULL, NULL));
  r_ev_udp_recv_stop (evudp);
  r_assert (!r_ev_udp_recv_start (evudp, NULL, buffer_recv, &ctx, NULL));
  r_ev_udp_unref (evudp);
  r_socket_address_unref (addr);
  r_assert_cmpptr (ctx.buffers, ==, NULL);
  r_assert_cmpuint (r_ref_refcount (loop), ==, 1);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* What the callback was given may hold the socket itself, until it stops receiving. */
RTEST (revudp, recv_stop_lets_go_of_data, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RSocketAddress * addr;
  REvUDP * evudp;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((evudp = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert (r_ev_udp_bind (evudp, addr, TRUE));
  r_socket_address_unref (addr);
  r_assert (r_ev_udp_recv_start (evudp, NULL, buffer_recv, r_ev_udp_ref (evudp), r_ev_udp_unref));
  r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
  r_assert (r_ev_udp_recv_stop (evudp));
  r_ev_udp_unref (evudp);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (r_ref_refcount (loop), ==, 1);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* What waits behind another datagram when the loop stops may hold the socket too. */
RTEST (revudp, send_as_loop_stops, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RSocketAddress * addr;
  REvUDP * evudp;
  REvUDPTestRecvCtx ctx;
  ruint i;

  r_memclear (&ctx, sizeof (REvUDPTestRecvCtx));
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((evudp = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert (r_ev_udp_bind (evudp, addr, TRUE));
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_ev_udp_get_local_address (evudp)), !=, NULL);
  r_assert (r_ev_udp_recv_start (evudp, NULL, buffer_recv, &ctx, NULL));
  for (i = 0; i < 3; i++)
    r_assert (r_ev_udp_send_take (evudp, r_malloc0 (4), 4, addr, NULL,
          r_ev_udp_ref (evudp), r_ev_udp_unref));
  r_ev_loop_stop (loop);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);

  r_ev_udp_recv_stop (evudp);
  r_ev_udp_unref (evudp);
  r_socket_address_unref (addr);
  r_list_destroy_full (ctx.buffers, r_buffer_unref);
  r_list_destroy_full (ctx.addrs, r_socket_address_unref);
  r_assert_cmpuint (r_ref_refcount (loop), ==, 1);
  r_ev_loop_unref (loop);
}
RTEST_END;

RTEST (revudp, send_recv, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RSocketAddress * addr;
  REvUDP * udp1, * udp2;
  REvUDPTestRecvCtx ctx;
  ruint8 sendbuf[512];
  RBuffer * sentbuf;

  r_memclear (&ctx, sizeof (REvUDPTestRecvCtx));
  r_memset (sendbuf, 0x42, 512);
  sentbuf = NULL;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((udp1 = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert (r_ev_udp_bind (udp1, addr, TRUE));
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_ev_udp_get_local_address (udp1)), !=, NULL);

  r_assert (r_ev_udp_recv_start (udp1, NULL, buffer_recv, &ctx, NULL));

  r_assert_cmpptr ((udp2 = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert (r_ev_udp_send_take (udp2, r_memdup (sendbuf, 512), 512, addr, buffer_send_done, &sentbuf, NULL));

  /* Drive the loop until the datagram round-trips. A completion (proactor)
   * backend delivers the send and recv completions independently with no
   * ordering guarantee, so this may span more than one iteration. NOWAIT (don't
   * block): a blocking run-once after the datagram is delivered would wait
   * forever for a second one. */
  while (sentbuf == NULL || ctx.buffers == NULL)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);

  r_assert (r_ev_udp_recv_stop (udp1));

  r_assert_cmpptr (sentbuf, !=, NULL);
  r_assert_cmpbufmem (sentbuf, 0, -1, ==, sendbuf, 512);

  r_assert_cmpuint (r_list_len (ctx.buffers), ==, 1);
  r_assert_cmpuint (r_list_len (ctx.addrs), ==, 1);
  r_assert_cmpbufmem (ctx.buffers->data, 0, -1, ==, sendbuf, 512);

  r_list_destroy_full (ctx.buffers, r_buffer_unref);
  r_list_destroy_full (ctx.addrs, r_socket_address_unref);

  r_buffer_unref (sentbuf);
  r_socket_address_unref (addr);
  r_ev_udp_unref (udp1);
  r_ev_udp_unref (udp2);
  /* Drain the cancelled in-flight recv (see bind_recv). */
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_ev_loop_unref (loop);
}
RTEST_END;

typedef struct {
  RSocketAddress * addr;
  ruint8 next;
} REvUDPTestSendNext;

static void
send_next (rpointer user, RBuffer * buf, RSocketAddress * addr, REvUDP * evudp)
{
  REvUDPTestSendNext * ctx = user;
  RBuffer * out;

  (void) buf;
  (void) addr;
  if (ctx->next >= 8)
    return;
  r_assert_cmpptr ((out = r_buffer_new_dup (&ctx->next, 1)), !=, NULL);
  ctx->next++;
  r_assert (r_ev_udp_send (evudp, out, ctx->addr, send_next, ctx, NULL));
  r_buffer_unref (out);
}

static const rboolean r_test_udp_send_first[] = { FALSE, TRUE };

/* Sending the next datagram when the last one is done must send each once, also
 * when the first is still queued as receiving starts. */
RTEST_LOOP (revudp, send_from_done_callback, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_udp_send_first))
{
  REvLoop * loop;
  RSocketAddress * addr;
  REvUDP * evudp;
  REvUDPTestRecvCtx rctx;
  REvUDPTestSendNext sctx = { NULL, 0 };
  RList * it;
  ruint8 i, b;

  r_memclear (&rctx, sizeof (rctx));
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((evudp = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert (r_ev_udp_bind (evudp, addr, TRUE));
  r_socket_address_unref (addr);
  r_assert_cmpptr ((sctx.addr = r_ev_udp_get_local_address (evudp)), !=, NULL);

  if (r_test_udp_send_first[__i])
    send_next (&sctx, NULL, NULL, evudp);
  r_assert (r_ev_udp_recv_start (evudp, NULL, buffer_recv, &rctx, NULL));
  if (!r_test_udp_send_first[__i])
    send_next (&sctx, NULL, NULL, evudp);
  while (r_list_len (rctx.buffers) < 8)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  for (i = 0; i < 4; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);

  r_assert_cmpuint (r_list_len (rctx.buffers), ==, 8);
  for (it = rctx.buffers, i = 0; it != NULL; it = it->next, i++) {
    r_assert_cmpuint (r_buffer_extract (it->data, 0, &b, 1), ==, 1);
    r_assert_cmpuint (b, ==, i);
  }

  r_assert (r_ev_udp_recv_stop (evudp));
  r_list_destroy_full (rctx.buffers, r_buffer_unref);
  r_list_destroy_full (rctx.addrs, r_socket_address_unref);
  r_socket_address_unref (sctx.addr);
  r_ev_udp_unref (evudp);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_ev_loop_unref (loop);
}
RTEST_END;

/* Several datagrams in flight at once, exercising the re-armed receive (a
 * completion backend posts the next WSARecvFrom from each completion). */
RTEST (revudp, send_recv_multi, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RSocketAddress * addr;
  REvUDP * udp1, * udp2;
  REvUDPTestRecvCtx ctx;
  ruint8 sendbuf[512];
  ruint i;
  const ruint ndatagrams = 4;

  r_memclear (&ctx, sizeof (REvUDPTestRecvCtx));
  r_memset (sendbuf, 0x37, 512);

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((udp1 = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert (r_ev_udp_bind (udp1, addr, TRUE));
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_ev_udp_get_local_address (udp1)), !=, NULL);
  r_assert (r_ev_udp_recv_start (udp1, NULL, buffer_recv, &ctx, NULL));

  r_assert_cmpptr ((udp2 = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  for (i = 0; i < ndatagrams; i++)
    r_assert (r_ev_udp_send_take (udp2, r_memdup (sendbuf, 512), 512, addr, NULL, NULL, NULL));

  while (r_atomic_uint_load (&ctx.recvd) < ndatagrams)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);

  r_assert (r_ev_udp_recv_stop (udp1));
  r_assert_cmpuint (r_list_len (ctx.buffers), ==, ndatagrams);
  r_assert_cmpuint (r_list_len (ctx.addrs), ==, ndatagrams);
  r_assert_cmpbufmem (ctx.buffers->data, 0, -1, ==, sendbuf, 512);

  r_list_destroy_full (ctx.buffers, r_buffer_unref);
  r_list_destroy_full (ctx.addrs, r_socket_address_unref);
  r_socket_address_unref (addr);
  r_ev_udp_unref (udp1);
  r_ev_udp_unref (udp2);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_ev_loop_unref (loop);
}
RTEST_END;

static void
udp_error_received (rpointer data, REvUDP * evudp, RSocketStatus error)
{
  (void) evudp;
  *((RSocketStatus *)data) = error;
}

RTEST (revudp, send_error_handler, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RClock * clock;
  RSocketAddress * addr;
  REvUDP * evudp;
  RSocketStatus err = R_SOCKET_OK;
  ruint i;

  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_clock_unref (clock);

  r_assert_cmpptr ((evudp = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0x4243)), !=, NULL);
  r_ev_udp_set_error_handler (evudp, udp_error_received, &err, NULL);

  /* A datagram larger than the IPv4 UDP maximum (65507) cannot be sent;
   * the failed datagram is dropped and reported, the socket stays usable. */
  r_assert (r_ev_udp_send_take (evudp, r_malloc0 (70000), 70000, addr, NULL, NULL, NULL));

  for (i = 0; i < 8 && err == R_SOCKET_OK; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);

  r_assert_cmpint (err, ==, R_SOCKET_MSG_SIZE);

  r_socket_address_unref (addr);
  r_ev_udp_unref (evudp);
  r_ev_loop_unref (loop);
}
RTEST_END;

typedef struct {
  REvUDP * evudp;
  RSocketAddress * addr;
  RSocketStatus err;
} RTestUDPSendInNotify;

static void
send_in_notify (rpointer data)
{
  RTestUDPSendInNotify * n = data;
  RBuffer * out;

  r_assert_cmpptr ((out = r_buffer_new_dup ("foo", 3)), !=, NULL);
  r_assert (r_ev_udp_send (n->evudp, out, n->addr, NULL, NULL, NULL));
  r_buffer_unref (out);
}

/* A datagram that can't go out, here because broadcasts aren't enabled, is dropped.
 * Its notify sends another one. */
RTEST (revudp, send_from_notify_of_failed_send, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RSocketAddress * addr, * broadcast;
  REvUDPTestRecvCtx ctx;
  RTestUDPSendInNotify n = { NULL, NULL, R_SOCKET_OK };
  rsize i;

  r_memclear (&ctx, sizeof (ctx));
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((n.evudp = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert (r_ev_udp_bind (n.evudp, addr, TRUE));
  r_socket_address_unref (addr);
  r_assert_cmpptr ((n.addr = r_ev_udp_get_local_address (n.evudp)), !=, NULL);
  r_ev_udp_set_error_handler (n.evudp, udp_error_received, &n.err, NULL);
  r_assert (r_ev_udp_recv_start (n.evudp, NULL, buffer_recv, &ctx, NULL));

  r_assert_cmpptr ((broadcast = r_socket_address_ipv4_new_uint8 (255, 255, 255, 255, 9)), !=, NULL);
  r_assert (r_ev_udp_send_take (n.evudp, r_strdup ("bar"), 3, broadcast,
        NULL, &n, send_in_notify));
  r_socket_address_unref (broadcast);
  while (ctx.buffers == NULL)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  for (i = 0; i < 4; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
  r_assert_cmpint (n.err, !=, R_SOCKET_OK);
  r_assert_cmpuint (r_list_len (ctx.buffers), ==, 1);
  r_assert_cmpbufmem (ctx.buffers->data, 0, -1, ==, "foo", 3);

  r_assert (r_ev_udp_recv_stop (n.evudp));
  r_list_destroy_full (ctx.buffers, r_buffer_unref);
  r_list_destroy_full (ctx.addrs, r_socket_address_unref);
  r_socket_address_unref (n.addr);
  r_ev_udp_unref (n.evudp);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_ev_loop_unref (loop);
}
RTEST_END;

static void
bounce_received (rpointer data, REvUDP * evudp, RSocketStatus error)
{
  (void) evudp;
  (void) error;
  r_assert (*(rboolean *) data);
}

/* Windows tells about a datagram that nobody took in the next receive. The error
 * handler may hear of it, but not before the start has returned. */
RTEST (revudp, recv_start_after_bounce, RTEST_FAST | RTEST_SYSTEM)
{
  rboolean started = FALSE;
  REvLoop * loop;
  RSocketAddress * addr, * closed;
  REvUDP * evudp;
  REvUDPTestRecvCtx ctx;
  RSocket * sock;
  rsize sent;

  r_memclear (&ctx, sizeof (ctx));
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((evudp = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert (r_ev_udp_bind (evudp, addr, TRUE));

  r_assert_cmpptr ((sock = r_socket_new (R_SOCKET_FAMILY_IPV4,
          R_SOCKET_TYPE_DATAGRAM, R_SOCKET_PROTOCOL_UDP)), !=, NULL);
  r_assert_cmpint (r_socket_bind (sock, addr, FALSE), ==, R_SOCKET_OK);
  r_assert_cmpptr ((closed = r_socket_get_local_address (sock)), !=, NULL);
  r_socket_close (sock);
  r_socket_unref (sock);
  r_socket_address_unref (addr);

  r_assert (r_ev_udp_send_take (evudp, r_strdup ("foo"), 3, closed, NULL, NULL, NULL));
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_thread_usleep (50 * 1000);
  r_ev_udp_set_error_handler (evudp, bounce_received, &started, NULL);
  r_assert (r_ev_udp_recv_start (evudp, NULL, buffer_recv, &ctx, NULL));
  started = TRUE;

  r_assert_cmpptr ((addr = r_ev_udp_get_local_address (evudp)), !=, NULL);
  r_assert_cmpptr ((sock = r_socket_new (R_SOCKET_FAMILY_IPV4,
          R_SOCKET_TYPE_DATAGRAM, R_SOCKET_PROTOCOL_UDP)), !=, NULL);
  r_assert_cmpint (r_socket_send_to (sock, addr, (const ruint8 *)"quux", 4, &sent), ==, R_SOCKET_OK);
  while (ctx.buffers == NULL)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpbufmem (ctx.buffers->data, 0, -1, ==, "quux", 4);

  r_assert (r_ev_udp_recv_stop (evudp));
  r_list_destroy_full (ctx.buffers, r_buffer_unref);
  r_list_destroy_full (ctx.addrs, r_socket_address_unref);
  r_socket_close (sock);
  r_socket_unref (sock);
  r_socket_address_unref (closed);
  r_socket_address_unref (addr);
  r_ev_udp_unref (evudp);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_ev_loop_unref (loop);
}
RTEST_END;

typedef struct {
  rsize first, last;
  ruint count;
} RTestUDPSizes;

static void
r_test_udp_size_recv (rpointer data, RBuffer * buf, RSocketAddress * addr, REvUDP * evudp)
{
  RTestUDPSizes * s = data;
  (void) addr;
  (void) evudp;
  s->last = r_buffer_get_size (buf);
  if (s->count++ == 0)
    s->first = s->last;
}

static RBuffer *
r_test_udp_alloc_small (rpointer data, REvUDP * evudp)
{
  (void) data;
  (void) evudp;
  return r_buffer_new_alloc (NULL, 64, NULL);
}

/* Datagrams larger than the buffer, which are there before anybody receives them. They
 * arrive cut off or not at all depending on the platform, and don't end receiving. */
RTEST (revudp, recv_too_large, RTEST_FAST | RTEST_SYSTEM)
{
  static const rsize sizes[] = { 10, 3000, 3000, 20 };
  static const ruint8 data[3000];
  REvLoop * loop;
  RSocketAddress * addr;
  REvUDP * evudp;
  RTestUDPSizes got = { 0, 0, 0 };
  RSocket * sock;
  rsize sent, i;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((evudp = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert (r_ev_udp_bind (evudp, addr, FALSE));
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_ev_udp_get_local_address (evudp)), !=, NULL);
  r_assert_cmpptr ((sock = r_socket_new (R_SOCKET_FAMILY_IPV4,
          R_SOCKET_TYPE_DATAGRAM, R_SOCKET_PROTOCOL_UDP)), !=, NULL);
  for (i = 0; i < R_N_ELEMENTS (sizes); i++)
    r_assert_cmpint (r_socket_send_to (sock, addr, data, sizes[i], &sent), ==, R_SOCKET_OK);

  r_assert (r_ev_udp_recv_start (evudp, r_test_udp_alloc_small,
        r_test_udp_size_recv, &got, NULL));
  while (got.last != sizes[R_N_ELEMENTS (sizes) - 1])
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpuint (got.first, ==, sizes[0]);
  r_assert_cmpuint (got.count, <=, R_N_ELEMENTS (sizes));

  r_assert (r_ev_udp_recv_stop (evudp));
  r_socket_close (sock);
  r_socket_unref (sock);
  r_socket_address_unref (addr);
  r_ev_udp_unref (evudp);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_ev_loop_unref (loop);
}
RTEST_END;

static void
r_test_udp_released (rpointer data)
{
  (*(rsize *) data)++;
}

static RBuffer *
r_test_udp_alloc_fails (rpointer data, REvUDP * evudp)
{
  (void) data;
  (void) evudp;
  return NULL;
}

/* Without a buffer some platforms can't start. The data is still the caller's then. */
RTEST (revudp, recv_start_without_buffer, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  RSocketAddress * addr;
  REvUDP * evudp;
  rsize released = 0;
  rboolean started;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((evudp = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert (r_ev_udp_bind (evudp, addr, FALSE));
  r_socket_address_unref (addr);

  started = r_ev_udp_recv_start (evudp, r_test_udp_alloc_fails, buffer_recv,
      &released, r_test_udp_released);
  r_assert_cmpuint (released, ==, 0);
  r_ev_udp_recv_stop (evudp);
  r_ev_udp_unref (evudp);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_assert_cmpuint (released, ==, started ? 1 : 0);
  r_ev_loop_unref (loop);
}
RTEST_END;

static void
r_test_udp_error_count (rpointer data, REvUDP * evudp, RSocketStatus error)
{
  (void) evudp;
  r_assert_cmpint (error, ==, R_SOCKET_OOM);
  (*(rsize *) data)++;
}

static void
r_test_udp_recv_count (rpointer data, RBuffer * buf, RSocketAddress * addr, REvUDP * evudp)
{
  (void) evudp;
  r_assert_cmpbufsstr (buf, 0, -1, ==, "foo");
  r_assert_cmpptr (addr, !=, NULL);
  (*(rsize *) data)++;
}

/* A datagram that there is no memory for is told of, and those after it are received. */
RTEST (revudp, recv_out_of_memory, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  REvUDP * evudp;
  RSocketAddress * addr;
  RSocket * sendsock;
  rsize count = 0, errors = 0, sent;
  ruint n = 0, failed;

  r_assert_cmpptr ((sendsock = r_socket_new (R_SOCKET_FAMILY_IPV4,
          R_SOCKET_TYPE_DATAGRAM, R_SOCKET_PROTOCOL_UDP)), !=, NULL);
  r_test_oom_install ();
  r_test_oom_max = 1;
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((evudp = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert (r_ev_udp_bind (evudp, addr, FALSE));
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_ev_udp_get_local_address (evudp)), !=, NULL);
  r_ev_udp_set_error_handler (evudp, r_test_udp_error_count, &errors, NULL);
  r_assert (r_ev_udp_recv_start (evudp, NULL, r_test_udp_recv_count, &count, NULL));
  r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);

  do {
    count = errors = 0;
    r_assert_cmpint (r_socket_send_to (sendsock, addr, (const ruint8 *) "foo", 3, &sent), ==, R_SOCKET_OK);
    r_assert_cmpint (r_socket_send_to (sendsock, addr, (const ruint8 *) "foo", 3, &sent), ==, R_SOCKET_OK);
    r_test_oom_arm (n++);
    while (count + errors == 0)
      r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
    failed = r_test_oom_disarm ();
    r_assert_cmpint (errors > 0, ==, failed > 0);

    /* Nothing more comes that would tell of the one that is still in the socket. */
    while (count == 0)
      r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
    r_assert_cmpuint (errors, <=, 1);
  } while (failed > 0);
  r_assert_cmpuint (n, >, 2);

  r_assert (r_ev_udp_recv_stop (evudp));
  r_ev_udp_unref (evudp);
  r_assert_cmpuint (r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_ev_loop_unref (loop);
  r_test_oom_uninstall ();
  r_socket_address_unref (addr);
  r_socket_unref (sendsock);
}
RTEST_END;

#ifdef R_OS_LINUX
typedef struct {
  REvLoop * loop;
  REvUDP * evudp;
  RSocketAddress * addr;
  int peer;
} RTestUDPBlocked;

/* UDP on the loopback never fills up. A local datagram socket does until its peer
 * reads, so put one in the place of the socket's descriptor. */
static void
r_test_udp_blocked_init (RTestUDPBlocked * b)
{
  struct sockaddr_un un;
  socklen_t len = sizeof (un);
  int fd, local, type = 0, size = 1;

  r_assert_cmpptr ((b->loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpint ((b->peer = socket (AF_UNIX, SOCK_DGRAM, 0)), >=, 0);
  r_assert_cmpint ((local = socket (AF_UNIX, SOCK_DGRAM, 0)), >=, 0);
  r_assert_cmpint (fcntl (b->peer, F_SETFL, O_NONBLOCK), ==, 0);
  r_assert_cmpint (fcntl (local, F_SETFL, O_NONBLOCK), ==, 0);
  r_assert_cmpint (setsockopt (local, SOL_SOCKET, SO_SNDBUF, &size, sizeof (size)), ==, 0);
  /* Without a name the kernel picks an abstract one. */
  r_memclear (&un, sizeof (un));
  un.sun_family = AF_UNIX;
  r_assert_cmpint (bind (b->peer, (struct sockaddr *) &un, sizeof (sa_family_t)), ==, 0);
  r_assert_cmpint (getsockname (b->peer, (struct sockaddr *) &un, &len), ==, 0);
  r_assert_cmpptr ((b->addr = r_socket_address_new_from_native (&un, len)), !=, NULL);

  /* A new descriptor gets the lowest free number. */
  r_assert_cmpint ((fd = dup (STDERR_FILENO)), >=, 0);
  close (fd);
  r_assert_cmpptr ((b->evudp = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, b->loop)), !=, NULL);
  len = sizeof (type);
  r_assert_cmpint (getsockopt (fd, SOL_SOCKET, SO_TYPE, &type, &len), ==, 0);
  r_assert_cmpint (type, ==, SOCK_DGRAM);
  r_assert_cmpint (dup2 (local, fd), ==, fd);
  close (local);
}

static void
r_test_udp_blocked_clear (RTestUDPBlocked * b)
{
  if (b->evudp != NULL)
    r_ev_udp_unref (b->evudp);
  r_assert_cmpuint (r_ev_loop_run (b->loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_ev_loop_unref (b->loop);
  r_socket_address_unref (b->addr);
  close (b->peer);
}

static void
datagram_sent (rpointer user, RBuffer * buf, RSocketAddress * addr, REvUDP * evudp)
{
  (void) buf;
  (void) addr;
  (void) evudp;
  (*(rsize *) user)++;
}

/* Reads what has arrived, which has to be in the order of sending. */
static rsize
r_test_udp_blocked_read (RTestUDPBlocked * b, rsize from)
{
  ruint8 buf[1024];
  rssize res;

  while ((res = recv (b->peer, buf, sizeof (buf), 0)) >= 0) {
    r_assert_cmpint (res, ==, sizeof (buf));
    r_assert_cmpuint (buf[0], ==, from);
    from++;
  }
  r_assert_cmpint (errno, ==, EAGAIN);
  return from;
}

#define RTEST_UDP_DATAGRAMS     32
#define RTEST_UDP_RELEASED      1000

static void
datagram_released (rpointer user)
{
  (*(rsize *) user) += RTEST_UDP_RELEASED;
}

static const rboolean r_test_udp_blocked_unref[] = { FALSE, TRUE };

/* What doesn't fit has to go out once there is room, and then the loop has nothing
 * left to wait for. If the caller lets go of the socket, that is dropped. */
RTEST_LOOP (revudp, send_blocked, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_udp_blocked_unref))
{
  RTestUDPBlocked b;
  rsize count = 0, sent, got = 0, i;
  ruint8 * data;

  r_test_udp_blocked_init (&b);
  for (i = 0; i < RTEST_UDP_DATAGRAMS; i++) {
    r_assert_cmpptr ((data = r_malloc0 (1024)), !=, NULL);
    data[0] = (ruint8) i;
    r_assert (r_ev_udp_send_take (b.evudp, data, 1024, b.addr, datagram_sent, &count, datagram_released));
  }
  r_assert_cmpuint (r_ev_loop_run (b.loop, R_EV_LOOP_RUN_NOWAIT), >, 0);
  sent = count % RTEST_UDP_RELEASED;
  r_assert_cmpuint (sent, >, 0);
  r_assert_cmpuint (sent, <, RTEST_UDP_DATAGRAMS);
  r_assert_cmpuint (count / RTEST_UDP_RELEASED, ==, sent);
  if (r_test_udp_blocked_unref[__i]) {
    /* A loop that has been stopped doesn't run again to let go of anything. */
    r_ev_loop_stop (b.loop);
    r_ev_udp_unref (b.evudp);
    b.evudp = NULL;
    r_assert_cmpuint (count % RTEST_UDP_RELEASED, ==, sent);
  } else {
    while (got < RTEST_UDP_DATAGRAMS) {
      got = r_test_udp_blocked_read (&b, got);
      r_assert_cmpuint (got, ==, count % RTEST_UDP_RELEASED);
      r_ev_loop_run (b.loop, R_EV_LOOP_RUN_NOWAIT);
    }
    r_assert_cmpuint (count % RTEST_UDP_RELEASED, ==, RTEST_UDP_DATAGRAMS);
  }
  r_assert_cmpuint (count / RTEST_UDP_RELEASED, ==, RTEST_UDP_DATAGRAMS);
  r_test_udp_blocked_clear (&b);
}
RTEST_END;

static void
r_test_udp_error_status (rpointer data, REvUDP * evudp, RSocketStatus status)
{
  (void) evudp;
  *(RSocketStatus *) data = status;
}

static void
r_test_udp_stop_loop (rpointer data, REvLoop * loop)
{
  (void) data;
  r_ev_loop_stop (loop);
}

/* What still waits for the socket when the loop stops isn't sent, but not for lack of memory. */
RTEST (revudp, send_blocked_loop_stopped, RTEST_FAST | RTEST_SYSTEM)
{
  RTestUDPBlocked b;
  RSocketStatus status = R_SOCKET_OK;
  rsize count = 0, i;

  r_test_udp_blocked_init (&b);
  r_ev_udp_set_error_handler (b.evudp, r_test_udp_error_status, &status, NULL);
  r_assert (r_ev_loop_add_callback (b.loop, TRUE, r_test_udp_stop_loop, NULL, NULL));
  for (i = 0; i < RTEST_UDP_DATAGRAMS; i++)
    r_assert (r_ev_udp_send_take (b.evudp, r_malloc0 (1024), 1024, b.addr,
          datagram_sent, &count, datagram_released));
  r_ev_loop_run (b.loop, R_EV_LOOP_RUN_LOOP);
  r_assert_cmpint (status, ==, R_SOCKET_CANCELED);
  r_assert_cmpuint (count / RTEST_UDP_RELEASED, ==, RTEST_UDP_DATAGRAMS);
  r_test_udp_blocked_clear (&b);
}
RTEST_END;

/* Each datagram is either sent or told of. */
RTEST (revudp, send_blocked_out_of_memory, RTEST_FAST | RTEST_SYSTEM)
{
  ruint n = 0, failed;

  r_test_oom_install ();
  do {
    RTestUDPBlocked b;
    rsize count = 0, errors = 0, i;
    ruint8 buf[1024];

    r_test_udp_blocked_init (&b);
    r_ev_udp_set_error_handler (b.evudp, r_test_udp_error_count, &errors, NULL);
    for (i = 0; i < RTEST_UDP_DATAGRAMS; i++)
      r_assert (r_ev_udp_send_take (b.evudp, r_malloc0 (1024), 1024, b.addr,
            datagram_sent, &count, datagram_released));

    r_test_oom_arm (n++);
    r_ev_loop_run (b.loop, R_EV_LOOP_RUN_NOWAIT);
    failed = r_test_oom_disarm ();
    r_assert_cmpint (errors > 0, ==, failed > 0);
    while (count / RTEST_UDP_RELEASED < RTEST_UDP_DATAGRAMS) {
      while (recv (b.peer, buf, sizeof (buf), 0) >= 0);
      r_ev_loop_run (b.loop, R_EV_LOOP_RUN_NOWAIT);
    }
    r_assert_cmpuint (count % RTEST_UDP_RELEASED + errors, ==, RTEST_UDP_DATAGRAMS);
    r_assert_cmpuint (count / RTEST_UDP_RELEASED, ==, RTEST_UDP_DATAGRAMS);
    r_test_udp_blocked_clear (&b);
  } while (failed > 0);
  r_test_oom_uninstall ();
}
RTEST_END;

/* A loop that has no memory to poll a socket tries again until it has. */
RTEST (revudp, poll_out_of_memory, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  REvUDP * evudp[32];
  REvUDPTestRecvCtx ctx;
  RSocketAddress * addr;
  RSocket * sendsock;
  rsize sent, i;

  r_memclear (&ctx, sizeof (REvUDPTestRecvCtx));
  r_assert_cmpptr ((sendsock = r_socket_new (R_SOCKET_FAMILY_IPV4,
          R_SOCKET_TYPE_DATAGRAM, R_SOCKET_PROTOCOL_UDP)), !=, NULL);

  r_test_oom_install ();
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  for (i = 0; i < R_N_ELEMENTS (evudp); i++) {
    r_assert_cmpptr ((evudp[i] = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
    r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
    r_assert (r_ev_udp_bind (evudp[i], addr, FALSE));
    r_socket_address_unref (addr);
    r_assert (r_ev_udp_recv_start (evudp[i], NULL, buffer_recv, &ctx, NULL));
  }

  r_test_oom_arm (0);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
  r_test_oom_disarm ();
  r_test_oom_uninstall ();

  for (i = 0; i < R_N_ELEMENTS (evudp); i++) {
    r_assert_cmpptr ((addr = r_ev_udp_get_local_address (evudp[i])), !=, NULL);
    r_assert_cmpint (r_socket_send_to (sendsock, addr, (const ruint8 *) "foo", 3, &sent), ==, R_SOCKET_OK);
    r_socket_address_unref (addr);
  }
  while (r_atomic_uint_load (&ctx.recvd) < R_N_ELEMENTS (evudp))
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);

  for (i = 0; i < R_N_ELEMENTS (evudp); i++) {
    r_assert (r_ev_udp_recv_stop (evudp[i]));
    r_ev_udp_unref (evudp[i]);
  }
  r_list_destroy_full (ctx.buffers, r_buffer_unref);
  r_list_destroy_full (ctx.addrs, r_socket_address_unref);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_ev_loop_unref (loop);
  r_socket_close (sendsock);
  r_socket_unref (sendsock);
}
RTEST_END;
#endif

static RMemVTable r_test_udp_mem;
static ruint r_test_udp_mallocs;   /* before one fails */

static rpointer
r_test_udp_malloc (rsize size)
{
  if (r_test_udp_mallocs == 0)
    return NULL;
  r_test_udp_mallocs--;
  return r_test_udp_mem.malloc (size);
}

static void
r_test_udp_count_released (rpointer data)
{
  (*(ruint *)data)++;
}

/* A datagram that there is no memory to queue leaves its data with the caller. */
RTEST (revudp, send_out_of_memory, RTEST_FAST | RTEST_SYSTEM)
{
  REvLoop * loop;
  REvUDP * evudp;
  RSocketAddress * addr;
  RMemVTable hook;
  RBuffer * buf;
  ruint released = 0, i;
  rboolean ok;

  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((evudp = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 0)), !=, NULL);
  r_assert (r_ev_udp_bind (evudp, addr, FALSE));
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_ev_udp_get_local_address (evudp)), !=, NULL);
  r_assert_cmpptr ((buf = r_buffer_new_dup ("foo", 3)), !=, NULL);

  r_mem_get_vtable (&r_test_udp_mem);
  hook = r_test_udp_mem;
  hook.malloc = r_test_udp_malloc;
  for (i = 0, ok = FALSE; !ok; i++) {
    r_test_udp_mallocs = i;
    r_mem_set_vtable (&hook);
    ok = r_ev_udp_send (evudp, buf, addr, NULL, &released, r_test_udp_count_released);
    r_mem_set_vtable (&r_test_udp_mem);
    r_assert_cmpuint (released, ==, 0);
  }
  r_assert_cmpuint (i, >, 1);
  while (released == 0)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpuint (released, ==, 1);

  r_buffer_unref (buf);
  r_socket_address_unref (addr);
  r_ev_udp_unref (evudp);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_LOOP);
  r_ev_loop_unref (loop);
}
RTEST_END;
