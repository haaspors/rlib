/* RLIB test helper: waits for what is on its way over loopback, without
 * depending on how long that takes. */
#ifndef __R_TEST_ICE_HOPS_H__
#define __R_TEST_ICE_HOPS_H__

#include <rlib/rlib.h>
#include <rlib/rev.h>
#include "oomhook.h"

/* The test and the peer it plays always have memory. */
static rpointer
test_ice_oom_suspend (void)
{
  rpointer thread = r_tss_get (&r_test_oom_armed);

  r_tss_set (&r_test_oom_armed, NULL);
  return thread;
}

/* Runs the loop for as long as it takes @hops packets, each an answer to the one before,
 * to arrive. A datagram that is sent after them arrives after them, however long that is. */
static void
test_ice_run_hops (REvLoop * loop, ruint hops)
{
  rpointer thread = test_ice_oom_suspend ();
  RSocketAddress * addr;
  RSocket * s;
  RSocketStatus res;
  ruint8 mark = 0;
  rsize size;

  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);
  r_assert_cmpptr ((s = r_socket_new (R_SOCKET_FAMILY_IPV4,
          R_SOCKET_TYPE_DATAGRAM, R_SOCKET_PROTOCOL_UDP)), !=, NULL);
  r_assert_cmpint (r_socket_bind (s, addr, FALSE), ==, R_SOCKET_OK);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_socket_get_local_address (s)), !=, NULL);

  r_tss_set (&r_test_oom_armed, thread);
  for (; hops > 0; hops--) {
    /* What is to be sent waits for the loop, and would be behind. */
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
    r_assert_cmpint (r_socket_send_to (s, addr, &mark, sizeof (mark), &size), ==, R_SOCKET_OK);
    while ((res = r_socket_receive (s, &mark, sizeof (mark), &size)) == R_SOCKET_WOULD_BLOCK)
      r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
    r_assert_cmpint (res, ==, R_SOCKET_OK);
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
  }

  test_ice_oom_suspend ();
  r_socket_address_unref (addr);
  r_socket_unref (s);
  r_tss_set (&r_test_oom_armed, thread);
}

#endif /* __R_TEST_ICE_HOPS_H__ */
