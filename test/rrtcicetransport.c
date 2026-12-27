#include <rlib/rrtc.h>
#include <rlib/crypto/rmsgdigest.h>
#include <rlib/ev/revtcp.h>
#include <rlib/ev/revudp.h>
#include <rlib/net/proto/rstun.h>
#include "icehops.h"
#include "oomhook.h"

#ifdef R_OS_LINUX
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

/* Host candidate priority (RFC 8445 5.1.2.1): type pref 126, local pref
 * 65535, component 1. The exact value only affects pair ordering here. */
#define TEST_ICE_HOST_PRI  (((ruint64) 126 << 24) | ((ruint64) 65535 << 8) | 255)

static RRtcIceCandidate *
test_ice_host_candidate (const rchar * foundation, RSocketAddress * addr)
{
  return r_rtc_ice_candidate_new_full (foundation, -1, TEST_ICE_HOST_PRI,
      R_RTC_ICE_COMPONENT_RTP, R_RTC_ICE_PROTO_UDP, addr, R_RTC_ICE_CANDIDATE_HOST);
}

static RRtcIceCandidate *
test_ice_tcp_candidate (const rchar * foundation, RSocketAddress * addr,
    const rchar * tcptype)
{
  RRtcIceCandidate * c = r_rtc_ice_candidate_new_full (foundation, -1,
      TEST_ICE_HOST_PRI, R_RTC_ICE_COMPONENT_RTP, R_RTC_ICE_PROTO_TCP, addr,
      R_RTC_ICE_CANDIDATE_HOST);
  if (c != NULL)
    r_rtc_ice_candidate_add_ext (c, R_STR_WITH_SIZE_ARGS ("tcptype"),
        tcptype, -1);
  return c;
}

RTEST (rrtcicetransport, connectivity_check, RTEST_FAST | RTEST_SYSTEM)
{
  /* Two ICE transports over a real 127.0.0.1 UDP loopback run STUN
   * connectivity checks against each other; the controlling side
   * nominates a pair and both reach the connected state. */
  RPrng * prng;
  REvLoop * loop;
  RRtcSession * sa, * sb;
  RRtcIceTransport * a, * b;
  RRtcCryptoTransport * ra, * rb;
  RSocketAddress * lo, * addra, * addrb;
  RRtcIceCandidate * ca, * cb;
  ruint i;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((sa = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((sb = r_rtc_session_new (prng)), !=, NULL);

  r_assert_cmpptr ((a = r_rtc_session_create_ice_transport (sa,
          R_STR_WITH_SIZE_ARGS ("aufrag"), R_STR_WITH_SIZE_ARGS ("apassword01234567"))), !=, NULL);
  r_assert_cmpptr ((b = r_rtc_session_create_ice_transport (sb,
          R_STR_WITH_SIZE_ARGS ("bufrag"), R_STR_WITH_SIZE_ARGS ("bpassword01234567"))), !=, NULL);

  /* A raw transport wires the ready / packet callbacks the ICE transport
   * fires; without an upper layer there is nothing to notify. */
  r_assert_cmpptr ((ra = r_rtc_session_create_raw_transport (sa, a)), !=, NULL);
  r_assert_cmpptr ((rb = r_rtc_session_create_raw_transport (sb, b)), !=, NULL);

  r_assert_cmpint (r_rtc_ice_transport_set_role (a, R_RTC_ICE_ROLE_CONTROLLING), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_set_role (b, R_RTC_ICE_ROLE_CONTROLLED), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_set_remote_credentials (a,
          R_STR_WITH_SIZE_ARGS ("bufrag"), R_STR_WITH_SIZE_ARGS ("bpassword01234567")), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_set_remote_credentials (b,
          R_STR_WITH_SIZE_ARGS ("aufrag"), R_STR_WITH_SIZE_ARGS ("apassword01234567")), ==, R_RTC_OK);

  /* Bind each side to an OS-assigned loopback port. */
  r_assert_cmpptr ((lo = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);
  r_assert_cmpptr ((ca = test_ice_host_candidate ("1", lo)), !=, NULL);
  r_assert_cmpptr ((cb = test_ice_host_candidate ("1", lo)), !=, NULL);
  r_socket_address_unref (lo);
  r_assert_cmpint (r_rtc_ice_transport_add_local_host_candidate (a, ca), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_add_local_host_candidate (b, cb), ==, R_RTC_OK);
  r_rtc_ice_candidate_unref (ca);
  r_rtc_ice_candidate_unref (cb);

  r_assert_cmpint (r_rtc_ice_transport_start (a, loop), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_start (b, loop), ==, R_RTC_OK);

  /* Exchange the actual bound addresses as each other's remote candidate. */
  r_assert_cmpptr ((addra = r_rtc_ice_transport_get_local_address (a)), !=, NULL);
  r_assert_cmpptr ((addrb = r_rtc_ice_transport_get_local_address (b)), !=, NULL);
  r_assert_cmpptr ((cb = test_ice_host_candidate ("1", addrb)), !=, NULL);
  r_assert_cmpptr ((ca = test_ice_host_candidate ("1", addra)), !=, NULL);
  r_assert_cmpint (r_rtc_ice_transport_add_remote_candidate (a, cb), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_add_remote_candidate (b, ca), ==, R_RTC_OK);
  r_rtc_ice_candidate_unref (ca);
  r_rtc_ice_candidate_unref (cb);
  r_socket_address_unref (addra);
  r_socket_address_unref (addrb);

  /* Pump the loop until both sides nominate a pair (bounded so a failure
   * cannot hang the suite). */
  for (i = 0; i < 200; i++) {
    if (r_rtc_ice_transport_get_state (a) == R_RTC_ICE_STATE_CONNECTED &&
        r_rtc_ice_transport_get_state (b) == R_RTC_ICE_STATE_CONNECTED)
      break;
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  }

  r_assert_cmpint (r_rtc_ice_transport_get_state (a), ==, R_RTC_ICE_STATE_CONNECTED);
  r_assert_cmpint (r_rtc_ice_transport_get_state (b), ==, R_RTC_ICE_STATE_CONNECTED);

  r_rtc_ice_transport_close (a);
  r_rtc_ice_transport_close (b);
  /* Drain any in-flight socket operations before releasing the loop. */
  for (i = 0; i < 8; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);

  r_rtc_crypto_transport_unref (ra);
  r_rtc_crypto_transport_unref (rb);
  r_rtc_ice_transport_unref (a);
  r_rtc_ice_transport_unref (b);
  r_rtc_session_unref (sa);
  r_rtc_session_unref (sb);
  r_ev_loop_unref (loop);
  r_prng_unref (prng);
}
RTEST_END;

typedef struct {
  ruint count;
  ruint8 last[64];
  rsize lastlen;
} TestDatagramObs;

static void
test_datagram_recv (rpointer data, RBuffer * buf, rpointer ctx)
{
  TestDatagramObs * o = data;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  (void) ctx;

  if (r_buffer_map (buf, &info, R_MEM_MAP_READ)) {
    o->lastlen = MIN (info.size, sizeof (o->last));
    r_memcpy (o->last, info.data, o->lastlen);
    o->count++;
    r_buffer_unmap (buf, &info);
  }
}

RTEST (rrtcicetransport, raw_transport_datagram, RTEST_FAST | RTEST_SYSTEM)
{
  /* Two agents connect over loopback host candidates, then exchange an
   * arbitrary datagram each way through the public raw-transport API. */
  RPrng * prng;
  REvLoop * loop;
  RRtcSession * sa, * sb;
  RRtcIceTransport * a, * b;
  RRtcCryptoTransport * ra, * rb;
  RSocketAddress * lo, * addra, * addrb;
  RRtcIceCandidate * ca, * cb;
  TestDatagramObs oa = { 0, { 0 }, 0 }, ob = { 0, { 0 }, 0 };
  RBuffer * msg;
  ruint i;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((sa = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((sb = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((a = r_rtc_session_create_ice_transport (sa,
          R_STR_WITH_SIZE_ARGS ("aufrag"), R_STR_WITH_SIZE_ARGS ("apassword01234567"))), !=, NULL);
  r_assert_cmpptr ((b = r_rtc_session_create_ice_transport (sb,
          R_STR_WITH_SIZE_ARGS ("bufrag"), R_STR_WITH_SIZE_ARGS ("bpassword01234567"))), !=, NULL);
  r_assert_cmpptr ((ra = r_rtc_session_create_raw_transport (sa, a)), !=, NULL);
  r_assert_cmpptr ((rb = r_rtc_session_create_raw_transport (sb, b)), !=, NULL);
  r_assert_cmpint (r_rtc_crypto_transport_set_on_packet (ra, test_datagram_recv, &oa, NULL), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_crypto_transport_set_on_packet (rb, test_datagram_recv, &ob, NULL), ==, R_RTC_OK);

  r_assert_cmpint (r_rtc_ice_transport_set_role (a, R_RTC_ICE_ROLE_CONTROLLING), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_set_role (b, R_RTC_ICE_ROLE_CONTROLLED), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_set_remote_credentials (a,
          R_STR_WITH_SIZE_ARGS ("bufrag"), R_STR_WITH_SIZE_ARGS ("bpassword01234567")), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_set_remote_credentials (b,
          R_STR_WITH_SIZE_ARGS ("aufrag"), R_STR_WITH_SIZE_ARGS ("apassword01234567")), ==, R_RTC_OK);

  r_assert_cmpptr ((lo = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);
  r_assert_cmpptr ((ca = test_ice_host_candidate ("1", lo)), !=, NULL);
  r_assert_cmpptr ((cb = test_ice_host_candidate ("1", lo)), !=, NULL);
  r_socket_address_unref (lo);
  r_assert_cmpint (r_rtc_ice_transport_add_local_host_candidate (a, ca), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_add_local_host_candidate (b, cb), ==, R_RTC_OK);
  r_rtc_ice_candidate_unref (ca);
  r_rtc_ice_candidate_unref (cb);

  r_assert_cmpint (r_rtc_crypto_transport_start (ra, loop), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_crypto_transport_start (rb, loop), ==, R_RTC_OK);

  r_assert_cmpptr ((addra = r_rtc_ice_transport_get_local_address (a)), !=, NULL);
  r_assert_cmpptr ((addrb = r_rtc_ice_transport_get_local_address (b)), !=, NULL);
  r_assert_cmpptr ((cb = test_ice_host_candidate ("1", addrb)), !=, NULL);
  r_assert_cmpptr ((ca = test_ice_host_candidate ("1", addra)), !=, NULL);
  r_assert_cmpint (r_rtc_ice_transport_add_remote_candidate (a, cb), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_add_remote_candidate (b, ca), ==, R_RTC_OK);
  r_rtc_ice_candidate_unref (ca);
  r_rtc_ice_candidate_unref (cb);
  r_socket_address_unref (addra);
  r_socket_address_unref (addrb);

  for (i = 0; i < 200; i++) {
    if (r_rtc_ice_transport_get_state (a) == R_RTC_ICE_STATE_CONNECTED &&
        r_rtc_ice_transport_get_state (b) == R_RTC_ICE_STATE_CONNECTED)
      break;
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  }
  r_assert_cmpint (r_rtc_ice_transport_get_state (a), ==, R_RTC_ICE_STATE_CONNECTED);
  r_assert_cmpint (r_rtc_ice_transport_get_state (b), ==, R_RTC_ICE_STATE_CONNECTED);

  /* A -> B */
  r_assert_cmpptr ((msg = r_buffer_new_dup ("ping", 4)), !=, NULL);
  r_assert_cmpint (r_rtc_crypto_transport_send (ra, msg), ==, R_RTC_OK);
  r_buffer_unref (msg);
  /* B -> A */
  r_assert_cmpptr ((msg = r_buffer_new_dup ("pong", 4)), !=, NULL);
  r_assert_cmpint (r_rtc_crypto_transport_send (rb, msg), ==, R_RTC_OK);
  r_buffer_unref (msg);

  for (i = 0; i < 100 && (oa.count == 0 || ob.count == 0); i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);

  r_assert_cmpuint (ob.count, >=, 1);
  r_assert_cmpuint (ob.lastlen, ==, 4);
  r_assert_cmpmem (ob.last, ==, "ping", 4);
  r_assert_cmpuint (oa.count, >=, 1);
  r_assert_cmpuint (oa.lastlen, ==, 4);
  r_assert_cmpmem (oa.last, ==, "pong", 4);

  r_rtc_ice_transport_close (a);
  r_rtc_ice_transport_close (b);
  for (i = 0; i < 8; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);

  r_rtc_crypto_transport_unref (ra);
  r_rtc_crypto_transport_unref (rb);
  r_rtc_ice_transport_unref (a);
  r_rtc_ice_transport_unref (b);
  r_rtc_session_unref (sa);
  r_rtc_session_unref (sb);
  r_ev_loop_unref (loop);
  r_prng_unref (prng);
}
RTEST_END;

typedef struct {
  ruint responses;
} TestCheckObserver;

static void
test_check_recv (rpointer data, RBuffer * buf, RSocketAddress * addr, REvUDP * udp)
{
  TestCheckObserver * o = data;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  (void) addr; (void) udp;

  if (r_buffer_map (buf, &info, R_MEM_MAP_READ)) {
    if (r_stun_is_valid_msg (info.data, info.size) &&
        r_stun_msg_method_is_binding (info.data) &&
        r_stun_msg_is_success_resp (info.data))
      o->responses++;
    r_buffer_unmap (buf, &info);
  }
}

/* Build a Binding connectivity check with USERNAME @username, keyed with
 * short-term credential @pwd, which nominates the pair if @nominate. */
static rsize
test_build_check (ruint8 * dst, rsize dstsize, const ruint8 * tid,
    const rchar * username, const rchar * pwd, rboolean nominate)
{
  RStunMsgCtx ctx;
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
  ruint8 prio[4];
  ruint8 tb[8] = { 0, 0, 0, 0, 0, 0, 0, 1 };

  r_store_be32 (prio, 0x7e0000ffu);
  r_stun_msg_begin (&ctx, dst, dstsize, R_STUN_CLASS_REQUEST, R_STUN_METHOD_BINDING, tid);
  tlv.type = R_STUN_ATTR_TYPE_USERNAME;
  tlv.len = (ruint16) r_strlen (username);
  tlv.value = (const ruint8 *) username;
  r_stun_msg_add_attribute (&ctx, &tlv);
  tlv.type = R_STUN_ATTR_TYPE_PRIORITY; tlv.len = 4; tlv.value = prio;
  r_stun_msg_add_attribute (&ctx, &tlv);
  tlv.type = R_STUN_ATTR_TYPE_ICE_CONTROLLING; tlv.len = 8; tlv.value = tb;
  r_stun_msg_add_attribute (&ctx, &tlv);
  if (nominate) {
    tlv.type = R_STUN_ATTR_TYPE_USE_CANDIDATE; tlv.len = 0; tlv.value = NULL;
    r_stun_msg_add_attribute (&ctx, &tlv);
  }
  r_stun_msg_add_message_integrity_short_cred (&ctx, pwd, r_strlen (pwd));
  return r_stun_msg_end (&ctx, TRUE);
}

static void
test_send_check (REvUDP * from, RSocketAddress * to, const rchar * username,
    const rchar * pwd)
{
  RBuffer * out = r_buffer_new_alloc (NULL, 256, NULL);
  RMemMapInfo oi = R_MEM_MAP_INFO_INIT;

  if (out != NULL && r_buffer_map (out, &oi, R_MEM_MAP_WRITE)) {
    ruint8 tid[R_STUN_TRANSACTION_ID_SIZE] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    rsize sz = test_build_check (oi.data, oi.size, tid, username, pwd, FALSE);
    r_buffer_unmap (out, &oi);
    r_buffer_set_size (out, sz);
    r_ev_udp_send (from, out, to, NULL, NULL, NULL);
  }
  if (out != NULL)
    r_buffer_unref (out);
}

RTEST (rrtcicetransport, username_ufrag_rejected, RTEST_FAST | RTEST_SYSTEM)
{
  /* A Binding check whose USERNAME local fragment is not our ufrag is
   * rejected even though its MESSAGE-INTEGRITY is valid (RFC 8445 7.3): the
   * agent does not answer it, but answers the same check with the right
   * ufrag. */
  RPrng * prng;
  REvLoop * loop;
  RRtcSession * s;
  RRtcIceTransport * ice;
  RRtcCryptoTransport * raw;
  REvUDP * peer;
  RSocketAddress * lo, * addr, * peeraddr;
  RRtcIceCandidate * cand;
  TestCheckObserver obs = { 0 };
  ruint i;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((s = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((ice = r_rtc_session_create_ice_transport (s,
          R_STR_WITH_SIZE_ARGS ("auf"), R_STR_WITH_SIZE_ARGS ("apassword01234567"))), !=, NULL);
  r_assert_cmpptr ((raw = r_rtc_session_create_raw_transport (s, ice)), !=, NULL);
  r_assert_cmpint (r_rtc_ice_transport_set_role (ice, R_RTC_ICE_ROLE_CONTROLLED), ==, R_RTC_OK);

  r_assert_cmpptr ((lo = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);
  r_assert_cmpptr ((cand = test_ice_host_candidate ("1", lo)), !=, NULL);
  r_assert_cmpint (r_rtc_ice_transport_add_local_host_candidate (ice, cand), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_start (ice, loop), ==, R_RTC_OK);
  r_assert_cmpptr ((addr = r_rtc_ice_transport_get_local_address (ice)), !=, NULL);

  r_assert_cmpptr ((peer = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert (r_ev_udp_bind (peer, lo, TRUE));
  r_assert (r_ev_udp_recv_start (peer, NULL, test_check_recv, &obs, NULL));
  r_assert_cmpptr ((peeraddr = r_ev_udp_get_local_address (peer)), !=, NULL);

  /* Wrong local ufrag -> no answer. */
  test_send_check (peer, addr, "wrong:puf", "apassword01234567");
  test_ice_run_hops (loop, 2);
  r_assert_cmpuint (obs.responses, ==, 0);

  /* Correct local ufrag -> answered. */
  test_send_check (peer, addr, "auf:puf", "apassword01234567");
  for (i = 0; i < 40 && obs.responses == 0; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpuint (obs.responses, ==, 1);

  r_rtc_ice_transport_close (ice);
  r_ev_udp_recv_stop (peer);
  for (i = 0; i < 8; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);

  r_socket_address_unref (addr);
  r_socket_address_unref (peeraddr);
  r_socket_address_unref (lo);
  r_ev_udp_unref (peer);
  r_rtc_ice_candidate_unref (cand);
  r_rtc_crypto_transport_unref (raw);
  r_rtc_ice_transport_unref (ice);
  r_rtc_session_unref (s);
  r_ev_loop_unref (loop);
  r_prng_unref (prng);
}
RTEST_END;

RTEST (rrtcicetransport, mapped_host_candidate_binds_local, RTEST_FAST | RTEST_SYSTEM)
{
  /* A NAT-1:1 host candidate advertises one address but binds another:
   * advertise a non-routable TEST-NET address (RFC 5737) yet bind
   * loopback, and confirm the socket actually bound loopback. */
  RPrng * prng;
  REvLoop * loop;
  RRtcSession * s;
  RRtcIceTransport * ice;
  RSocketAddress * advertised, * bind_addr, * local;
  RRtcIceCandidate * cand;
  rchar * str;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((s = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((ice = r_rtc_session_create_ice_transport (s,
          R_STR_WITH_SIZE_ARGS ("uf"), R_STR_WITH_SIZE_ARGS ("password01234567"))), !=, NULL);

  r_assert_cmpptr ((advertised = r_socket_address_ipv4_new_from_string ("192.0.2.1", 9999)), !=, NULL);
  r_assert_cmpptr ((bind_addr = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);
  r_assert_cmpptr ((cand = test_ice_host_candidate ("1", advertised)), !=, NULL);

  r_assert_cmpint (r_rtc_ice_transport_add_local_host_candidate_mapped (ice, cand, NULL), ==, R_RTC_INVAL);
  r_assert_cmpint (r_rtc_ice_transport_add_local_host_candidate_mapped (ice, cand, bind_addr), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_start (ice, loop), ==, R_RTC_OK);

  /* The bound socket is on loopback, not the advertised 192.0.2.1. */
  r_assert_cmpptr ((local = r_rtc_ice_transport_get_local_address (ice)), !=, NULL);
  r_assert_cmpptr ((str = r_socket_address_ipv4_to_str (local, FALSE)), !=, NULL);
  r_assert_cmpstr (str, ==, "127.0.0.1");
  r_free (str);
  r_socket_address_unref (local);

  r_rtc_ice_transport_close (ice);
  r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);

  r_rtc_ice_candidate_unref (cand);
  r_socket_address_unref (advertised);
  r_socket_address_unref (bind_addr);
  r_rtc_ice_transport_unref (ice);
  r_rtc_session_unref (s);
  r_ev_loop_unref (loop);
  r_prng_unref (prng);
}
RTEST_END;

/* Deterministic gathering for the test: keep only the IPv4 loopback
 * address so the two agents pair over 127.0.0.1 regardless of the host's
 * real interfaces. */
static rboolean
test_ice_only_loopback (const RNetInterface * iface, const RSocketAddress * addr,
    rpointer user)
{
  (void) user;
  return (iface->flags & R_NET_IFACE_LOOPBACK) != 0 &&
      r_socket_address_get_family (addr) == R_SOCKET_FAMILY_IPV4;
}

RTEST (rrtcicetransport, gather_host_candidates, RTEST_FAST | RTEST_SYSTEM)
{
  /* gather_host_candidates enumerates the interfaces and binds a host
   * candidate per selected address; drive a full connectivity check over
   * the gathered loopback candidates. */
  RPrng * prng;
  REvLoop * loop;
  RRtcSession * sa, * sb;
  RRtcIceTransport * a, * b;
  RRtcCryptoTransport * ra, * rb;
  RSocketAddress * addra, * addrb;
  RRtcIceCandidate * ca, * cb;
  ruint i;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((sa = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((sb = r_rtc_session_new (prng)), !=, NULL);

  r_assert_cmpptr ((a = r_rtc_session_create_ice_transport (sa,
          R_STR_WITH_SIZE_ARGS ("aufrag"), R_STR_WITH_SIZE_ARGS ("apassword01234567"))), !=, NULL);
  r_assert_cmpptr ((b = r_rtc_session_create_ice_transport (sb,
          R_STR_WITH_SIZE_ARGS ("bufrag"), R_STR_WITH_SIZE_ARGS ("bpassword01234567"))), !=, NULL);
  r_assert_cmpptr ((ra = r_rtc_session_create_raw_transport (sa, a)), !=, NULL);
  r_assert_cmpptr ((rb = r_rtc_session_create_raw_transport (sb, b)), !=, NULL);

  r_assert_cmpint (r_rtc_ice_transport_set_role (a, R_RTC_ICE_ROLE_CONTROLLING), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_set_role (b, R_RTC_ICE_ROLE_CONTROLLED), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_set_remote_credentials (a,
          R_STR_WITH_SIZE_ARGS ("bufrag"), R_STR_WITH_SIZE_ARGS ("bpassword01234567")), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_set_remote_credentials (b,
          R_STR_WITH_SIZE_ARGS ("aufrag"), R_STR_WITH_SIZE_ARGS ("apassword01234567")), ==, R_RTC_OK);

  r_assert_cmpint (r_rtc_ice_transport_gather_host_candidates (a,
          test_ice_only_loopback, NULL), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_gather_host_candidates (b,
          test_ice_only_loopback, NULL), ==, R_RTC_OK);

  r_assert_cmpint (r_rtc_ice_transport_start (a, loop), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_start (b, loop), ==, R_RTC_OK);

  /* A loopback host candidate must have been gathered and bound. */
  r_assert_cmpptr ((addra = r_rtc_ice_transport_get_local_address (a)), !=, NULL);
  r_assert_cmpptr ((addrb = r_rtc_ice_transport_get_local_address (b)), !=, NULL);
  r_assert_cmpptr ((cb = test_ice_host_candidate ("1", addrb)), !=, NULL);
  r_assert_cmpptr ((ca = test_ice_host_candidate ("1", addra)), !=, NULL);
  r_assert_cmpint (r_rtc_ice_transport_add_remote_candidate (a, cb), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_add_remote_candidate (b, ca), ==, R_RTC_OK);
  r_rtc_ice_candidate_unref (ca);
  r_rtc_ice_candidate_unref (cb);
  r_socket_address_unref (addra);
  r_socket_address_unref (addrb);

  for (i = 0; i < 200; i++) {
    if (r_rtc_ice_transport_get_state (a) == R_RTC_ICE_STATE_CONNECTED &&
        r_rtc_ice_transport_get_state (b) == R_RTC_ICE_STATE_CONNECTED)
      break;
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  }

  r_assert_cmpint (r_rtc_ice_transport_get_state (a), ==, R_RTC_ICE_STATE_CONNECTED);
  r_assert_cmpint (r_rtc_ice_transport_get_state (b), ==, R_RTC_ICE_STATE_CONNECTED);

  r_rtc_ice_transport_close (a);
  r_rtc_ice_transport_close (b);
  for (i = 0; i < 8; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);

  r_rtc_crypto_transport_unref (ra);
  r_rtc_crypto_transport_unref (rb);
  r_rtc_ice_transport_unref (a);
  r_rtc_ice_transport_unref (b);
  r_rtc_session_unref (sa);
  r_rtc_session_unref (sb);
  r_ev_loop_unref (loop);
  r_prng_unref (prng);
}
RTEST_END;

/* A minimal STUN server: answer every Binding request with a success
 * response whose XOR-MAPPED-ADDRESS echoes the request's source address. */
static void
test_stun_responder (rpointer data, RBuffer * buf, RSocketAddress * addr,
    REvUDP * udp)
{
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  (void) data;

  if (!r_buffer_map (buf, &info, R_MEM_MAP_READ))
    return;
  if (r_stun_is_valid_msg (info.data, info.size) &&
      r_stun_msg_is_request (info.data) &&
      r_stun_msg_method_is_binding (info.data)) {
    RBuffer * out = r_buffer_new_alloc (NULL, 128, NULL);
    RMemMapInfo oi = R_MEM_MAP_INFO_INIT;

    if (out != NULL && r_buffer_map (out, &oi, R_MEM_MAP_WRITE)) {
      RStunMsgCtx ctx;
      rsize sz;

      r_stun_msg_begin (&ctx, oi.data, oi.size, R_STUN_CLASS_SUCCESS_RESPONSE,
          R_STUN_METHOD_BINDING, r_stun_msg_transaction_id (info.data));
      r_stun_msg_add_xor_address (&ctx, R_STUN_ATTR_TYPE_XOR_MAPPED_ADDRESS, addr);
      sz = r_stun_msg_end (&ctx, TRUE);
      r_buffer_unmap (out, &oi);
      r_buffer_set_size (out, sz);
      r_ev_udp_send (udp, out, addr, NULL, NULL, NULL);
    }
    if (out != NULL)
      r_buffer_unref (out);
  }
  r_buffer_unmap (buf, &info);
}

typedef struct {
  ruint count;
  RRtcIceCandidateType type;
  RSocketAddress * addr;
} TestSrflxObserver;

static void
test_srflx_on_candidate (rpointer data, RRtcIceTransport * ice,
    RRtcIceCandidate * candidate)
{
  TestSrflxObserver * obs = data;
  (void) ice;

  obs->count++;
  obs->type = r_rtc_ice_candidate_get_type (candidate);
  obs->addr = r_rtc_ice_candidate_get_addr (candidate);
}

RTEST (rrtcicetransport, gather_srflx_candidates, RTEST_FAST | RTEST_SYSTEM)
{
  /* Point srflx gathering at an in-process STUN server on loopback; the
   * reflexive address it reports (the host socket's own loopback address,
   * there being no NAT) is delivered as a server-reflexive candidate. */
  RPrng * prng;
  REvLoop * loop;
  RRtcSession * s;
  RRtcIceTransport * ice;
  RRtcCryptoTransport * raw;
  REvUDP * stun;
  RSocketAddress * lo, * stunaddr, * hostaddr;
  TestSrflxObserver obs = { 0, R_RTC_ICE_CANDIDATE_HOST, NULL };
  ruint i;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((s = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((ice = r_rtc_session_create_ice_transport (s,
          R_STR_WITH_SIZE_ARGS ("uf"), R_STR_WITH_SIZE_ARGS ("password01234567"))), !=, NULL);
  r_assert_cmpptr ((raw = r_rtc_session_create_raw_transport (s, ice)), !=, NULL);

  /* Bring up the fake STUN server. */
  r_assert_cmpptr ((lo = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);
  r_assert_cmpptr ((stun = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert (r_ev_udp_bind (stun, lo, TRUE));
  r_assert (r_ev_udp_recv_start (stun, NULL, test_stun_responder, NULL, NULL));
  r_assert_cmpptr ((stunaddr = r_ev_udp_get_local_address (stun)), !=, NULL);

  r_rtc_ice_transport_set_on_local_candidate (ice, test_srflx_on_candidate, &obs);
  r_assert_cmpint (r_rtc_ice_transport_gather_host_candidates (ice,
          test_ice_only_loopback, NULL), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_start (ice, loop), ==, R_RTC_OK);
  r_assert_cmpptr ((hostaddr = r_rtc_ice_transport_get_local_address (ice)), !=, NULL);

  r_assert_cmpint (r_rtc_ice_transport_gather_srflx_candidates (ice, stunaddr), ==, R_RTC_OK);

  for (i = 0; i < 200 && obs.count == 0; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);

  /* A single server-reflexive candidate, its address the host socket's own
   * (loopback, no NAT in the path). */
  r_assert_cmpuint (obs.count, ==, 1);
  r_assert_cmpint (obs.type, ==, R_RTC_ICE_CANDIDATE_SRFLX);
  r_assert_cmpptr (obs.addr, !=, NULL);
  r_assert (r_socket_address_is_equal (obs.addr, hostaddr));

  r_socket_address_unref (obs.addr);
  r_socket_address_unref (hostaddr);
  r_socket_address_unref (stunaddr);
  r_rtc_ice_transport_close (ice);
  r_ev_udp_recv_stop (stun);
  for (i = 0; i < 8; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);

  r_ev_udp_unref (stun);
  r_socket_address_unref (lo);
  r_rtc_crypto_transport_unref (raw);
  r_rtc_ice_transport_unref (ice);
  r_rtc_session_unref (s);
  r_ev_loop_unref (loop);
  r_prng_unref (prng);
}
RTEST_END;

/* The multi-round-trip framed TCP handshake needs a backend that observes
 * loopback socket readiness promptly; the Windows rpoll readiness backend
 * does not, so gate this off there as revtcp does. */
#if !(defined (R_OS_WIN32) && defined (R_EV_USE_RPOLL))
RTEST (rrtcicetransport, connectivity_check_tcp, RTEST_FAST | RTEST_SYSTEM)
{
  /* An active ICE-TCP agent dials a passive one over loopback; STUN
   * connectivity checks flow RFC 4571-framed over the connection and the
   * controlling side nominates a pair. */
  RPrng * prng;
  REvLoop * loop;
  RRtcSession * sa, * sb;
  RRtcIceTransport * a, * b;   /* a: active/controlling, b: passive/controlled */
  RRtcCryptoTransport * ra, * rb;
  RSocketAddress * active_addr, * lo, * blisten;
  RRtcIceCandidate * ca, * cb, * rem;
  RBuffer * msg;
  ruint i;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((sa = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((sb = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((a = r_rtc_session_create_ice_transport (sa,
          R_STR_WITH_SIZE_ARGS ("aufrag"), R_STR_WITH_SIZE_ARGS ("apassword01234567"))), !=, NULL);
  r_assert_cmpptr ((b = r_rtc_session_create_ice_transport (sb,
          R_STR_WITH_SIZE_ARGS ("bufrag"), R_STR_WITH_SIZE_ARGS ("bpassword01234567"))), !=, NULL);
  r_assert_cmpptr ((ra = r_rtc_session_create_raw_transport (sa, a)), !=, NULL);
  r_assert_cmpptr ((rb = r_rtc_session_create_raw_transport (sb, b)), !=, NULL);

  r_assert_cmpint (r_rtc_ice_transport_set_role (a, R_RTC_ICE_ROLE_CONTROLLING), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_set_role (b, R_RTC_ICE_ROLE_CONTROLLED), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_set_remote_credentials (a,
          R_STR_WITH_SIZE_ARGS ("bufrag"), R_STR_WITH_SIZE_ARGS ("bpassword01234567")), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_set_remote_credentials (b,
          R_STR_WITH_SIZE_ARGS ("aufrag"), R_STR_WITH_SIZE_ARGS ("apassword01234567")), ==, R_RTC_OK);

  /* b listens (passive) on an OS-assigned loopback port; a is active and
   * has no socket of its own until it dials. */
  r_assert_cmpptr ((lo = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);
  r_assert_cmpptr ((active_addr = r_socket_address_ipv4_new_from_string ("127.0.0.1", 9)), !=, NULL);
  r_assert_cmpptr ((cb = test_ice_tcp_candidate ("1", lo, "passive")), !=, NULL);
  r_assert_cmpptr ((ca = test_ice_tcp_candidate ("1", active_addr, "active")), !=, NULL);
  r_assert_cmpint (r_rtc_ice_transport_add_local_host_candidate (b, cb), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_add_local_host_candidate (a, ca), ==, R_RTC_OK);

  r_assert_cmpint (r_rtc_ice_transport_start (a, loop), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_start (b, loop), ==, R_RTC_OK);

  /* Give a the passive remote (b's real listen address) -> a dials it. */
  r_assert_cmpptr ((blisten = r_rtc_ice_transport_get_local_address (b)), !=, NULL);
  r_assert_cmpptr ((rem = test_ice_tcp_candidate ("1", blisten, "passive")), !=, NULL);
  r_assert_cmpint (r_rtc_ice_transport_add_remote_candidate (a, rem), ==, R_RTC_OK);
  r_rtc_ice_candidate_unref (rem);
  /* b learns a from the incoming connection (peer-reflexive). */
  r_assert_cmpptr ((rem = test_ice_tcp_candidate ("1", active_addr, "active")), !=, NULL);
  r_assert_cmpint (r_rtc_ice_transport_add_remote_candidate (b, rem), ==, R_RTC_OK);
  r_rtc_ice_candidate_unref (rem);

  for (i = 0; i < 300; i++) {
    if (r_rtc_ice_transport_get_state (a) == R_RTC_ICE_STATE_CONNECTED &&
        r_rtc_ice_transport_get_state (b) == R_RTC_ICE_STATE_CONNECTED)
      break;
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  }

  r_assert_cmpint (r_rtc_ice_transport_get_state (a), ==, R_RTC_ICE_STATE_CONNECTED);
  r_assert_cmpint (r_rtc_ice_transport_get_state (b), ==, R_RTC_ICE_STATE_CONNECTED);

  r_rtc_ice_transport_close (a);
  r_rtc_ice_transport_close (b);
  r_assert_cmpptr ((msg = r_buffer_new_dup ("media", 5)), !=, NULL);
  r_assert_cmpint (r_rtc_crypto_transport_send (ra, msg), ==, R_RTC_WRONG_STATE);
  r_assert_cmpint (r_rtc_crypto_transport_send (rb, msg), ==, R_RTC_WRONG_STATE);
  r_buffer_unref (msg);
  for (i = 0; i < 16; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);

  r_rtc_ice_candidate_unref (ca);
  r_rtc_ice_candidate_unref (cb);
  r_socket_address_unref (lo);
  r_socket_address_unref (active_addr);
  r_socket_address_unref (blisten);
  r_rtc_crypto_transport_unref (ra);
  r_rtc_crypto_transport_unref (rb);
  r_rtc_ice_transport_unref (a);
  r_rtc_ice_transport_unref (b);
  r_rtc_session_unref (sa);
  r_rtc_session_unref (sb);
  r_ev_loop_unref (loop);
  r_prng_unref (prng);
}
RTEST_END;
RTEST (rrtcicetransport, active_tcp_enters_checking, RTEST_FAST | RTEST_SYSTEM)
{
  /* An agent whose only local candidate is active TCP has no socket until it
   * dials. Adding a passive remote starts the dial and must move it out of
   * NEW into CHECKING, even though no connection has completed yet. */
  RPrng * prng;
  REvLoop * loop;
  RRtcSession * sa, * sb;
  RRtcIceTransport * a, * b;
  RRtcCryptoTransport * ra, * rb;
  RSocketAddress * active_addr, * lo, * blisten;
  RRtcIceCandidate * ca, * cb, * rem;
  ruint i;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((sa = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((sb = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((a = r_rtc_session_create_ice_transport (sa,
          R_STR_WITH_SIZE_ARGS ("aufrag"), R_STR_WITH_SIZE_ARGS ("apassword01234567"))), !=, NULL);
  r_assert_cmpptr ((b = r_rtc_session_create_ice_transport (sb,
          R_STR_WITH_SIZE_ARGS ("bufrag"), R_STR_WITH_SIZE_ARGS ("bpassword01234567"))), !=, NULL);
  r_assert_cmpptr ((ra = r_rtc_session_create_raw_transport (sa, a)), !=, NULL);
  r_assert_cmpptr ((rb = r_rtc_session_create_raw_transport (sb, b)), !=, NULL);

  r_assert_cmpint (r_rtc_ice_transport_set_role (a, R_RTC_ICE_ROLE_CONTROLLING), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_set_remote_credentials (a,
          R_STR_WITH_SIZE_ARGS ("bufrag"), R_STR_WITH_SIZE_ARGS ("bpassword01234567")), ==, R_RTC_OK);

  r_assert_cmpptr ((lo = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);
  r_assert_cmpptr ((active_addr = r_socket_address_ipv4_new_from_string ("127.0.0.1", 9)), !=, NULL);
  r_assert_cmpptr ((cb = test_ice_tcp_candidate ("1", lo, "passive")), !=, NULL);
  r_assert_cmpptr ((ca = test_ice_tcp_candidate ("1", active_addr, "active")), !=, NULL);
  r_assert_cmpint (r_rtc_ice_transport_add_local_host_candidate (b, cb), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_add_local_host_candidate (a, ca), ==, R_RTC_OK);

  r_assert_cmpint (r_rtc_ice_transport_start (a, loop), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_start (b, loop), ==, R_RTC_OK);

  /* Active-only agent, no remote to dial yet: still NEW. */
  r_assert_cmpint (r_rtc_ice_transport_get_state (a), ==, R_RTC_ICE_STATE_NEW);

  /* Adding the passive remote (b's live listener) starts the dial. */
  r_assert_cmpptr ((blisten = r_rtc_ice_transport_get_local_address (b)), !=, NULL);
  r_assert_cmpptr ((rem = test_ice_tcp_candidate ("1", blisten, "passive")), !=, NULL);
  r_assert_cmpint (r_rtc_ice_transport_add_remote_candidate (a, rem), ==, R_RTC_OK);
  r_rtc_ice_candidate_unref (rem);

  r_assert_cmpint (r_rtc_ice_transport_get_state (a), ==, R_RTC_ICE_STATE_CHECKING);

  r_rtc_ice_transport_close (a);
  r_rtc_ice_transport_close (b);
  for (i = 0; i < 16; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);

  r_rtc_ice_candidate_unref (ca);
  r_rtc_ice_candidate_unref (cb);
  r_socket_address_unref (lo);
  r_socket_address_unref (active_addr);
  r_socket_address_unref (blisten);
  r_rtc_crypto_transport_unref (ra);
  r_rtc_crypto_transport_unref (rb);
  r_rtc_ice_transport_unref (a);
  r_rtc_ice_transport_unref (b);
  r_rtc_session_unref (sa);
  r_rtc_session_unref (sb);
  r_ev_loop_unref (loop);
  r_prng_unref (prng);
}
RTEST_END;

RTEST (rrtcicetransport, tcp_peer_close_disconnects, RTEST_FAST | RTEST_SYSTEM)
{
  /* Once a TCP pair is nominated, the peer tearing the connection down must
   * transition the survivor to DISCONNECTED and invalidate the borrowed
   * connection pointers (no use-after-free), rather than dangle them. */
  RPrng * prng;
  REvLoop * loop;
  RRtcSession * sa, * sb;
  RRtcIceTransport * a, * b;
  RRtcCryptoTransport * ra, * rb;
  RSocketAddress * active_addr, * lo, * blisten;
  RRtcIceCandidate * ca, * cb, * rem;
  ruint i;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((sa = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((sb = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((a = r_rtc_session_create_ice_transport (sa,
          R_STR_WITH_SIZE_ARGS ("aufrag"), R_STR_WITH_SIZE_ARGS ("apassword01234567"))), !=, NULL);
  r_assert_cmpptr ((b = r_rtc_session_create_ice_transport (sb,
          R_STR_WITH_SIZE_ARGS ("bufrag"), R_STR_WITH_SIZE_ARGS ("bpassword01234567"))), !=, NULL);
  r_assert_cmpptr ((ra = r_rtc_session_create_raw_transport (sa, a)), !=, NULL);
  r_assert_cmpptr ((rb = r_rtc_session_create_raw_transport (sb, b)), !=, NULL);

  r_assert_cmpint (r_rtc_ice_transport_set_role (a, R_RTC_ICE_ROLE_CONTROLLING), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_set_role (b, R_RTC_ICE_ROLE_CONTROLLED), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_set_remote_credentials (a,
          R_STR_WITH_SIZE_ARGS ("bufrag"), R_STR_WITH_SIZE_ARGS ("bpassword01234567")), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_set_remote_credentials (b,
          R_STR_WITH_SIZE_ARGS ("aufrag"), R_STR_WITH_SIZE_ARGS ("apassword01234567")), ==, R_RTC_OK);

  r_assert_cmpptr ((lo = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);
  r_assert_cmpptr ((active_addr = r_socket_address_ipv4_new_from_string ("127.0.0.1", 9)), !=, NULL);
  r_assert_cmpptr ((cb = test_ice_tcp_candidate ("1", lo, "passive")), !=, NULL);
  r_assert_cmpptr ((ca = test_ice_tcp_candidate ("1", active_addr, "active")), !=, NULL);
  r_assert_cmpint (r_rtc_ice_transport_add_local_host_candidate (b, cb), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_add_local_host_candidate (a, ca), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_start (a, loop), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_start (b, loop), ==, R_RTC_OK);

  r_assert_cmpptr ((blisten = r_rtc_ice_transport_get_local_address (b)), !=, NULL);
  r_assert_cmpptr ((rem = test_ice_tcp_candidate ("1", blisten, "passive")), !=, NULL);
  r_assert_cmpint (r_rtc_ice_transport_add_remote_candidate (a, rem), ==, R_RTC_OK);
  r_rtc_ice_candidate_unref (rem);

  for (i = 0; i < 300; i++) {
    if (r_rtc_ice_transport_get_state (a) == R_RTC_ICE_STATE_CONNECTED)
      break;
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  }
  r_assert_cmpint (r_rtc_ice_transport_get_state (a), ==, R_RTC_ICE_STATE_CONNECTED);

  /* Tear b down entirely; its connection aborts, resetting a's stream. */
  r_rtc_crypto_transport_unref (rb);
  r_rtc_ice_transport_unref (b);
  r_rtc_session_unref (sb);
  while (r_rtc_ice_transport_get_state (a) == R_RTC_ICE_STATE_CONNECTED)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);

  /* a saw the reset, cleared its selected connection, and did not crash. */
  r_assert_cmpint (r_rtc_ice_transport_get_state (a), ==, R_RTC_ICE_STATE_DISCONNECTED);

  r_rtc_ice_transport_close (a);
  for (i = 0; i < 8; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);

  r_rtc_ice_candidate_unref (ca);
  r_rtc_ice_candidate_unref (cb);
  r_socket_address_unref (lo);
  r_socket_address_unref (active_addr);
  r_socket_address_unref (blisten);
  r_rtc_crypto_transport_unref (ra);
  r_rtc_ice_transport_unref (a);
  r_rtc_session_unref (sa);
  r_ev_loop_unref (loop);
  r_prng_unref (prng);
}
RTEST_END;
#endif /* not Windows rpoll */

/* A minimal TURN server: challenge the first Allocate with 401 + REALM +
 * NONCE, then answer the credentialed retry with a relayed address. */
static rboolean
test_turn_has_integrity (rconstpointer msg)
{
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;

  if (r_stun_attr_tlv_first (msg, &tlv)) {
    do {
      if (tlv.type == R_STUN_ATTR_TYPE_MESSAGE_INTEGRITY)
        return TRUE;
    } while (r_stun_attr_tlv_next (msg, &tlv));
  }
  return FALSE;
}

static void
test_turn_responder (rpointer data, RBuffer * buf, RSocketAddress * addr, REvUDP * udp)
{
  RSocketAddress * relayed = data;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;

  if (!r_buffer_map (buf, &info, R_MEM_MAP_READ))
    return;
  if (r_stun_is_valid_msg (info.data, info.size) &&
      r_stun_msg_is_request (info.data) &&
      r_stun_msg_method_is_allocate (info.data)) {
    RBuffer * out = r_buffer_new_alloc (NULL, 256, NULL);
    RMemMapInfo oi = R_MEM_MAP_INFO_INIT;
    rboolean authed = test_turn_has_integrity (info.data);

    if (out != NULL && r_buffer_map (out, &oi, R_MEM_MAP_WRITE)) {
      RStunMsgCtx ctx;
      RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
      rsize sz;

      if (authed) {
        /* Long-term key MD5("user:rlib:pass") to sign the success. */
        RMsgDigest * md = r_msg_digest_new_md5 ();
        ruint8 key[16];
        rsize klen = 0;

        r_msg_digest_update (md, R_STR_WITH_SIZE_ARGS ("user:rlib:pass"));
        r_msg_digest_get_data (md, key, sizeof (key), &klen);
        r_msg_digest_free (md);

        r_stun_msg_begin (&ctx, oi.data, oi.size, R_STUN_CLASS_SUCCESS_RESPONSE,
            R_STUN_METHOD_ALLOCATE, r_stun_msg_transaction_id (info.data));
        r_stun_msg_add_xor_address (&ctx, R_STUN_ATTR_TYPE_XOR_RELAYED_ADDRESS, relayed);
        r_stun_msg_add_message_integrity_short_cred (&ctx, key, sizeof (key));
      } else {
        ruint8 errcode[] = { 0, 0, 4, 1, 'U','n','a','u','t','h' };  /* 401 */
        r_stun_msg_begin (&ctx, oi.data, oi.size, R_STUN_CLASS_ERROR_RESPONSE,
            R_STUN_METHOD_ALLOCATE, r_stun_msg_transaction_id (info.data));
        tlv.type = R_STUN_ATTR_TYPE_ERROR_CODE;
        tlv.len = sizeof (errcode); tlv.value = errcode;
        r_stun_msg_add_attribute (&ctx, &tlv);
        tlv.type = R_STUN_ATTR_TYPE_REALM;
        tlv.len = 4; tlv.value = (const ruint8 *) "rlib";
        r_stun_msg_add_attribute (&ctx, &tlv);
        tlv.type = R_STUN_ATTR_TYPE_NONCE;
        tlv.len = 8; tlv.value = (const ruint8 *) "nonce123";
        r_stun_msg_add_attribute (&ctx, &tlv);
      }
      sz = r_stun_msg_end (&ctx, TRUE);
      r_buffer_unmap (out, &oi);
      r_buffer_set_size (out, sz);
      r_ev_udp_send (udp, out, addr, NULL, NULL, NULL);
    }
    if (out != NULL)
      r_buffer_unref (out);
  }
  r_buffer_unmap (buf, &info);
}

RTEST (rrtcicetransport, gather_relay_candidates, RTEST_FAST | RTEST_SYSTEM)
{
  /* Point relay gathering at an in-process TURN server on loopback; after
   * the 401 challenge and credentialed retry the allocated address is
   * delivered as a relay candidate. */
  RPrng * prng;
  REvLoop * loop;
  RRtcSession * s;
  RRtcIceTransport * ice;
  RRtcCryptoTransport * raw;
  REvUDP * turn;
  RSocketAddress * lo, * turnaddr, * relayed;
  TestSrflxObserver obs = { 0, R_RTC_ICE_CANDIDATE_HOST, NULL };
  ruint i;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((s = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((ice = r_rtc_session_create_ice_transport (s,
          R_STR_WITH_SIZE_ARGS ("uf"), R_STR_WITH_SIZE_ARGS ("password01234567"))), !=, NULL);
  r_assert_cmpptr ((raw = r_rtc_session_create_raw_transport (s, ice)), !=, NULL);

  r_assert_cmpptr ((relayed = r_socket_address_ipv4_new_from_string ("203.0.113.1", 50000)), !=, NULL);
  r_assert_cmpptr ((lo = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);
  r_assert_cmpptr ((turn = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert (r_ev_udp_bind (turn, lo, TRUE));
  r_assert (r_ev_udp_recv_start (turn, NULL, test_turn_responder, relayed, NULL));
  r_assert_cmpptr ((turnaddr = r_ev_udp_get_local_address (turn)), !=, NULL);

  r_rtc_ice_transport_set_on_local_candidate (ice, test_srflx_on_candidate, &obs);
  r_assert_cmpint (r_rtc_ice_transport_gather_host_candidates (ice,
          test_ice_only_loopback, NULL), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_start (ice, loop), ==, R_RTC_OK);

  r_assert_cmpint (r_rtc_ice_transport_gather_relay_candidates (ice, turnaddr,
          "user", "pass"), ==, R_RTC_OK);

  for (i = 0; i < 200 && obs.count == 0; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);

  r_assert_cmpuint (obs.count, ==, 1);
  r_assert_cmpint (obs.type, ==, R_RTC_ICE_CANDIDATE_RELAY);
  r_assert_cmpptr (obs.addr, !=, NULL);
  r_assert (r_socket_address_is_equal (obs.addr, relayed));

  r_socket_address_unref (obs.addr);
  r_socket_address_unref (turnaddr);
  r_rtc_ice_transport_close (ice);
  r_ev_udp_recv_stop (turn);
  for (i = 0; i < 8; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);

  r_ev_udp_unref (turn);
  r_socket_address_unref (lo);
  r_socket_address_unref (relayed);
  r_rtc_crypto_transport_unref (raw);
  r_rtc_ice_transport_unref (ice);
  r_rtc_session_unref (s);
  r_ev_loop_unref (loop);
  r_prng_unref (prng);
}
RTEST_END;

static void
test_ice_count_candidate (rpointer data, RRtcIceTransport * ice, RRtcIceCandidate * candidate)
{
  (void) ice;
  (void) candidate;

  (*(ruint *) data)++;
}

/* Each socket has an allocation of its own on the server. */
RTEST (rrtcicetransport, relay_candidate_per_socket, RTEST_FAST | RTEST_SYSTEM)
{
  RPrng * prng;
  REvLoop * loop;
  RRtcSession * s;
  RRtcIceTransport * ice;
  RRtcIceCandidate * cand;
  REvUDP * turn;
  RSocketAddress * lo, * turnaddr, * relayed;
  ruint i, count = 0;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((s = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((ice = r_rtc_session_create_ice_transport (s,
          R_STR_WITH_SIZE_ARGS ("uf"), R_STR_WITH_SIZE_ARGS ("password01234567"))), !=, NULL);

  r_assert_cmpptr ((relayed = r_socket_address_ipv4_new_from_string ("203.0.113.1", 50000)), !=, NULL);
  r_assert_cmpptr ((lo = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);
  r_assert_cmpptr ((turn = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert (r_ev_udp_bind (turn, lo, TRUE));
  r_assert (r_ev_udp_recv_start (turn, NULL, test_turn_responder, relayed, NULL));
  r_assert_cmpptr ((turnaddr = r_ev_udp_get_local_address (turn)), !=, NULL);

  for (i = 0; i < 2; i++) {
    r_assert_cmpptr ((cand = test_ice_host_candidate ("1", lo)), !=, NULL);
    r_assert_cmpint (r_rtc_ice_transport_add_local_host_candidate (ice, cand), ==, R_RTC_OK);
    r_rtc_ice_candidate_unref (cand);
  }
  r_rtc_ice_transport_set_on_local_candidate (ice, test_ice_count_candidate, &count);
  r_assert_cmpint (r_rtc_ice_transport_start (ice, loop), ==, R_RTC_OK);
  count = 0;
  r_assert_cmpint (r_rtc_ice_transport_gather_relay_candidates (ice, turnaddr,
          "user", "pass"), ==, R_RTC_OK);
  while (count < 2)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);

  r_rtc_ice_transport_close (ice);
  r_ev_udp_recv_stop (turn);
  for (i = 0; i < 8; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);

  r_ev_udp_unref (turn);
  r_socket_address_unref (turnaddr);
  r_socket_address_unref (lo);
  r_socket_address_unref (relayed);
  r_rtc_ice_transport_unref (ice);
  r_rtc_session_unref (s);
  r_ev_loop_unref (loop);
  r_prng_unref (prng);
}
RTEST_END;

/* The remote ICE password the relayed peer signs its Binding responses with;
 * the agent verifies them against this as its remote credential. */
#define TEST_RELAY_REMOTE_PWD "peerpwd012345678"

static void
test_turn_longterm_key (ruint8 key[16])
{
  /* MD5("user:rlib:pass") -- the long-term credential key. */
  RMsgDigest * md = r_msg_digest_new_md5 ();
  rsize klen = 0;

  r_msg_digest_update (md, R_STR_WITH_SIZE_ARGS ("user:rlib:pass"));
  r_msg_digest_get_data (md, key, 16, &klen);
  r_msg_digest_free (md);
}

typedef struct {
  RSocketAddress * relayed;   /* the address handed back as XOR-RELAYED-ADDRESS */
  ruint relayed_checks;       /* relayed Binding checks answered */
  ruint relayed_media;        /* relayed non-STUN datagrams seen */
} TestTurnRelayState;

/* A relaying in-process TURN server: allocate (with the 401 challenge),
 * install permissions, and -- the point of this test -- answer a relayed
 * Binding check by wrapping a Binding success in a Data indication, so the
 * agent's relay pair completes a connectivity check end to end. */
static void
test_turn_relay_responder (rpointer data, RBuffer * buf, RSocketAddress * addr,
    REvUDP * udp)
{
  TestTurnRelayState * st = data;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;

  if (!r_buffer_map (buf, &info, R_MEM_MAP_READ))
    return;
  if (!r_stun_is_valid_msg (info.data, info.size)) {
    r_buffer_unmap (buf, &info);
    return;
  }

  if (r_stun_msg_method_is_allocate (info.data) && r_stun_msg_is_request (info.data)) {
    RBuffer * out = r_buffer_new_alloc (NULL, 256, NULL);
    RMemMapInfo oi = R_MEM_MAP_INFO_INIT;

    if (out != NULL && r_buffer_map (out, &oi, R_MEM_MAP_WRITE)) {
      RStunMsgCtx ctx;
      RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
      rsize sz;

      if (test_turn_has_integrity (info.data)) {
        ruint8 key[16];
        test_turn_longterm_key (key);
        r_stun_msg_begin (&ctx, oi.data, oi.size, R_STUN_CLASS_SUCCESS_RESPONSE,
            R_STUN_METHOD_ALLOCATE, r_stun_msg_transaction_id (info.data));
        r_stun_msg_add_xor_address (&ctx, R_STUN_ATTR_TYPE_XOR_RELAYED_ADDRESS, st->relayed);
        r_stun_msg_add_message_integrity_short_cred (&ctx, key, sizeof (key));
      } else {
        ruint8 errcode[] = { 0, 0, 4, 1, 'U','n','a','u','t','h' };  /* 401 */
        r_stun_msg_begin (&ctx, oi.data, oi.size, R_STUN_CLASS_ERROR_RESPONSE,
            R_STUN_METHOD_ALLOCATE, r_stun_msg_transaction_id (info.data));
        tlv.type = R_STUN_ATTR_TYPE_ERROR_CODE;
        tlv.len = sizeof (errcode); tlv.value = errcode;
        r_stun_msg_add_attribute (&ctx, &tlv);
        tlv.type = R_STUN_ATTR_TYPE_REALM;
        tlv.len = 4; tlv.value = (const ruint8 *) "rlib";
        r_stun_msg_add_attribute (&ctx, &tlv);
        tlv.type = R_STUN_ATTR_TYPE_NONCE;
        tlv.len = 8; tlv.value = (const ruint8 *) "nonce123";
        r_stun_msg_add_attribute (&ctx, &tlv);
      }
      sz = r_stun_msg_end (&ctx, TRUE);
      r_buffer_unmap (out, &oi);
      r_buffer_set_size (out, sz);
      r_ev_udp_send (udp, out, addr, NULL, NULL, NULL);
    }
    if (out != NULL)
      r_buffer_unref (out);
  } else if (r_stun_msg_method_is_create_permission (info.data) &&
      r_stun_msg_is_request (info.data)) {
    RBuffer * out = r_buffer_new_alloc (NULL, 128, NULL);
    RMemMapInfo oi = R_MEM_MAP_INFO_INIT;

    if (out != NULL && r_buffer_map (out, &oi, R_MEM_MAP_WRITE)) {
      RStunMsgCtx ctx;
      ruint8 key[16];
      rsize sz;

      test_turn_longterm_key (key);
      r_stun_msg_begin (&ctx, oi.data, oi.size, R_STUN_CLASS_SUCCESS_RESPONSE,
          R_STUN_METHOD_CREATE_PERMISSION, r_stun_msg_transaction_id (info.data));
      r_stun_msg_add_message_integrity_short_cred (&ctx, key, sizeof (key));
      sz = r_stun_msg_end (&ctx, TRUE);
      r_buffer_unmap (out, &oi);
      r_buffer_set_size (out, sz);
      r_ev_udp_send (udp, out, addr, NULL, NULL, NULL);
    }
    if (out != NULL)
      r_buffer_unref (out);
  } else if (r_stun_msg_is_indication (info.data) &&
      (r_stun_msg_type (info.data) & R_STUN_TYPE_METHOD_MASK) == R_STUN_METHOD_SEND) {
    RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
    RSocketAddress * peer = NULL;
    const ruint8 * payload = NULL;
    rsize plen = 0;

    if (r_stun_attr_tlv_first (info.data, &tlv)) {
      do {
        if (tlv.type == R_STUN_ATTR_TYPE_XOR_PEER_ADDRESS)
          peer = r_stun_attr_tlv_parse_xor_address (info.data, &tlv);
        else if (tlv.type == R_STUN_ATTR_TYPE_DATA) {
          payload = tlv.value;
          plen = tlv.len;
        }
      } while (r_stun_attr_tlv_next (info.data, &tlv));
    }

    if (peer != NULL && payload != NULL &&
        r_stun_is_valid_msg (payload, plen) &&
        r_stun_msg_method_is_binding (payload) && r_stun_msg_is_request (payload)) {
      RBuffer * inner = r_buffer_new_alloc (NULL, 256, NULL);
      RBuffer * out = r_buffer_new_alloc (NULL, 512, NULL);
      RMemMapInfo ii = R_MEM_MAP_INFO_INIT, oi = R_MEM_MAP_INFO_INIT;

      if (inner != NULL && out != NULL &&
          r_buffer_map (inner, &ii, R_MEM_MAP_WRITE) &&
          r_buffer_map (out, &oi, R_MEM_MAP_WRITE)) {
        RStunMsgCtx ctx;
        RStunAttrTLV a = R_STUN_ATTR_TLV_INIT;
        ruint8 tid[R_STUN_TRANSACTION_ID_SIZE] = { 0 };
        rsize isz, osz;

        /* Inner: a Binding success echoing the check's transaction id, keyed
         * with the agent's remote password. */
        r_stun_msg_begin (&ctx, ii.data, ii.size, R_STUN_CLASS_SUCCESS_RESPONSE,
            R_STUN_METHOD_BINDING, r_stun_msg_transaction_id (payload));
        r_stun_msg_add_xor_address (&ctx, R_STUN_ATTR_TYPE_XOR_MAPPED_ADDRESS, peer);
        r_stun_msg_add_message_integrity_short_cred (&ctx,
            R_STR_WITH_SIZE_ARGS (TEST_RELAY_REMOTE_PWD));
        isz = r_stun_msg_end (&ctx, TRUE);

        /* Outer: a Data indication carrying the inner response as DATA. */
        r_stun_msg_begin (&ctx, oi.data, oi.size, R_STUN_CLASS_INDICATION,
            R_STUN_METHOD_DATA, tid);
        r_stun_msg_add_xor_address (&ctx, R_STUN_ATTR_TYPE_XOR_PEER_ADDRESS, peer);
        a.type = R_STUN_ATTR_TYPE_DATA;
        a.len = (ruint16) isz;
        a.value = ii.data;
        r_stun_msg_add_attribute (&ctx, &a);
        osz = r_stun_msg_end (&ctx, TRUE);

        r_buffer_unmap (out, &oi);
        r_buffer_unmap (inner, &ii);
        r_buffer_set_size (out, osz);
        r_ev_udp_send (udp, out, addr, NULL, NULL, NULL);
        st->relayed_checks++;
      }
      if (inner != NULL)
        r_buffer_unref (inner);
      if (out != NULL)
        r_buffer_unref (out);
    } else if (payload != NULL) {
      st->relayed_media++;
    }
    if (peer != NULL)
      r_socket_address_unref (peer);
  }

  r_buffer_unmap (buf, &info);
}

RTEST (rrtcicetransport, turn_relay_connectivity, RTEST_FAST | RTEST_SYSTEM)
{
  /* Gather a relay candidate from an in-process relaying TURN server, then
   * pair it with a peer at an unroutable address so that only the relay path
   * -- Send indications out, Data indications back -- can complete a check.
   * The agent reaching CONNECTED proves the relay data path works. */
  RPrng * prng;
  REvLoop * loop;
  RRtcSession * s;
  RRtcIceTransport * ice;
  RRtcCryptoTransport * raw;
  REvUDP * turn;
  RSocketAddress * lo, * turnaddr, * relayed, * peeraddr;
  RRtcIceCandidate * peercand;
  TestSrflxObserver obs = { 0, R_RTC_ICE_CANDIDATE_HOST, NULL };
  TestTurnRelayState st = { NULL, 0, 0 };
  ruint i;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((s = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((ice = r_rtc_session_create_ice_transport (s,
          R_STR_WITH_SIZE_ARGS ("uf"), R_STR_WITH_SIZE_ARGS ("password01234567"))), !=, NULL);
  r_assert_cmpptr ((raw = r_rtc_session_create_raw_transport (s, ice)), !=, NULL);

  r_assert_cmpptr ((relayed = r_socket_address_ipv4_new_from_string ("203.0.113.1", 50000)), !=, NULL);
  st.relayed = relayed;

  r_assert_cmpptr ((lo = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);
  r_assert_cmpptr ((turn = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert (r_ev_udp_bind (turn, lo, TRUE));
  r_assert (r_ev_udp_recv_start (turn, NULL, test_turn_relay_responder, &st, NULL));
  r_assert_cmpptr ((turnaddr = r_ev_udp_get_local_address (turn)), !=, NULL);

  r_rtc_ice_transport_set_on_local_candidate (ice, test_srflx_on_candidate, &obs);
  r_assert_cmpint (r_rtc_ice_transport_gather_host_candidates (ice,
          test_ice_only_loopback, NULL), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_set_role (ice, R_RTC_ICE_ROLE_CONTROLLING), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_set_remote_credentials (ice,
          R_STR_WITH_SIZE_ARGS ("peer"), R_STR_WITH_SIZE_ARGS (TEST_RELAY_REMOTE_PWD)), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_start (ice, loop), ==, R_RTC_OK);

  r_assert_cmpint (r_rtc_ice_transport_gather_relay_candidates (ice, turnaddr,
          "user", "pass"), ==, R_RTC_OK);

  for (i = 0; i < 200 && obs.count == 0; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpuint (obs.count, ==, 1);
  r_assert_cmpint (obs.type, ==, R_RTC_ICE_CANDIDATE_RELAY);

  /* An unroutable TEST-NET peer: the direct host pair to it can never answer,
   * so only the relayed pair can be nominated. */
  r_assert_cmpptr ((peeraddr = r_socket_address_ipv4_new_from_string ("198.51.100.7", 3478)), !=, NULL);
  r_assert_cmpptr ((peercand = test_ice_host_candidate ("2", peeraddr)), !=, NULL);
  r_assert_cmpint (r_rtc_ice_transport_add_remote_candidate (ice, peercand), ==, R_RTC_OK);

  for (i = 0; i < 400 &&
      r_rtc_ice_transport_get_state (ice) != R_RTC_ICE_STATE_CONNECTED; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);

  r_assert_cmpint (r_rtc_ice_transport_get_state (ice), ==, R_RTC_ICE_STATE_CONNECTED);
  r_assert_cmpuint (st.relayed_checks, >=, 1);

  r_socket_address_unref (obs.addr);
  r_rtc_ice_transport_close (ice);
  r_ev_udp_recv_stop (turn);
  for (i = 0; i < 8; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);

  r_rtc_ice_candidate_unref (peercand);
  r_socket_address_unref (peeraddr);
  r_ev_udp_unref (turn);
  r_socket_address_unref (lo);
  r_socket_address_unref (relayed);
  r_socket_address_unref (turnaddr);
  r_rtc_crypto_transport_unref (raw);
  r_rtc_ice_transport_unref (ice);
  r_rtc_session_unref (s);
  r_ev_loop_unref (loop);
  r_prng_unref (prng);
}
RTEST_END;

typedef struct {
  RSocketAddress * relayed;
  ruint32 lifetime;           /* advertised in Allocate / Refresh success */
  ruint refreshes;            /* Refresh requests seen */
  rboolean sent_stale;        /* answered a Refresh with 438 once */
  rboolean got_fresh_nonce;   /* a Refresh arrived carrying the post-438 nonce */
  rboolean released;          /* a Refresh with LIFETIME=0 arrived */
} TestTurnRefreshState;

/* A TURN server with a short allocation lifetime that also exercises the
 * keepalive path: it 438s the first Refresh (forcing a fresh-nonce replay)
 * and records the LIFETIME=0 release sent on close. */
static void
test_turn_refresh_responder (rpointer data, RBuffer * buf, RSocketAddress * addr,
    REvUDP * udp)
{
  TestTurnRefreshState * st = data;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RBuffer * out;
  RMemMapInfo oi = R_MEM_MAP_INFO_INIT;
  RStunMsgCtx ctx;
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
  ruint8 key[16];
  rsize sz;

  if (!r_buffer_map (buf, &info, R_MEM_MAP_READ))
    return;
  if (!r_stun_is_valid_msg (info.data, info.size) ||
      !r_stun_msg_is_request (info.data)) {
    r_buffer_unmap (buf, &info);
    return;
  }

  if ((out = r_buffer_new_alloc (NULL, 256, NULL)) == NULL ||
      !r_buffer_map (out, &oi, R_MEM_MAP_WRITE)) {
    if (out != NULL) r_buffer_unref (out);
    r_buffer_unmap (buf, &info);
    return;
  }

  if (r_stun_msg_method_is_allocate (info.data)) {
    if (test_turn_has_integrity (info.data)) {
      ruint8 lt[4];
      r_store_be32 (lt, st->lifetime);
      test_turn_longterm_key (key);
      r_stun_msg_begin (&ctx, oi.data, oi.size, R_STUN_CLASS_SUCCESS_RESPONSE,
          R_STUN_METHOD_ALLOCATE, r_stun_msg_transaction_id (info.data));
      r_stun_msg_add_xor_address (&ctx, R_STUN_ATTR_TYPE_XOR_RELAYED_ADDRESS, st->relayed);
      tlv.type = R_STUN_ATTR_TYPE_LIFETIME; tlv.len = sizeof (lt); tlv.value = lt;
      r_stun_msg_add_attribute (&ctx, &tlv);
      r_stun_msg_add_message_integrity_short_cred (&ctx, key, sizeof (key));
    } else {
      ruint8 errcode[] = { 0, 0, 4, 1, 'U','n','a','u','t','h' };  /* 401 */
      r_stun_msg_begin (&ctx, oi.data, oi.size, R_STUN_CLASS_ERROR_RESPONSE,
          R_STUN_METHOD_ALLOCATE, r_stun_msg_transaction_id (info.data));
      tlv.type = R_STUN_ATTR_TYPE_ERROR_CODE; tlv.len = sizeof (errcode); tlv.value = errcode;
      r_stun_msg_add_attribute (&ctx, &tlv);
      tlv.type = R_STUN_ATTR_TYPE_REALM; tlv.len = 4; tlv.value = (const ruint8 *) "rlib";
      r_stun_msg_add_attribute (&ctx, &tlv);
      tlv.type = R_STUN_ATTR_TYPE_NONCE; tlv.len = 8; tlv.value = (const ruint8 *) "nonce123";
      r_stun_msg_add_attribute (&ctx, &tlv);
    }
    sz = r_stun_msg_end (&ctx, TRUE);
    r_buffer_unmap (out, &oi); r_buffer_set_size (out, sz);
    r_ev_udp_send (udp, out, addr, NULL, NULL, NULL);
  } else if (r_stun_msg_method_is_refresh (info.data)) {
    RStunAttrTLV it = R_STUN_ATTR_TLV_INIT;
    ruint32 req_lifetime = 0;
    rchar * req_nonce = NULL;

    st->refreshes++;
    if (r_stun_attr_tlv_first (info.data, &it)) {
      do {
        if (it.type == R_STUN_ATTR_TYPE_LIFETIME && it.len >= 4)
          req_lifetime = r_load_be32 (it.value);
        else if (it.type == R_STUN_ATTR_TYPE_NONCE)
          req_nonce = r_strdup_size ((const rchar *) it.value, it.len);
      } while (r_stun_attr_tlv_next (info.data, &it));
    }

    if (req_lifetime == 0) {
      st->released = TRUE;
    } else if (!st->sent_stale) {
      st->sent_stale = TRUE;
    }
    if (req_nonce != NULL && r_str_equals (req_nonce, "nonce456"))
      st->got_fresh_nonce = TRUE;

    if (req_lifetime != 0 && st->sent_stale && !st->got_fresh_nonce &&
        (req_nonce == NULL || !r_str_equals (req_nonce, "nonce456"))) {
      /* Challenge the first (non-release) Refresh with a stale-nonce error. */
      ruint8 errcode[] = { 0, 0, 4, 38, 'S','t','a','l','e' };  /* 438 */
      r_stun_msg_begin (&ctx, oi.data, oi.size, R_STUN_CLASS_ERROR_RESPONSE,
          R_STUN_METHOD_REFRESH, r_stun_msg_transaction_id (info.data));
      tlv.type = R_STUN_ATTR_TYPE_ERROR_CODE; tlv.len = sizeof (errcode); tlv.value = errcode;
      r_stun_msg_add_attribute (&ctx, &tlv);
      tlv.type = R_STUN_ATTR_TYPE_REALM; tlv.len = 4; tlv.value = (const ruint8 *) "rlib";
      r_stun_msg_add_attribute (&ctx, &tlv);
      tlv.type = R_STUN_ATTR_TYPE_NONCE; tlv.len = 8; tlv.value = (const ruint8 *) "nonce456";
      r_stun_msg_add_attribute (&ctx, &tlv);
    } else {
      ruint8 lt[4];
      r_store_be32 (lt, req_lifetime);
      test_turn_longterm_key (key);
      r_stun_msg_begin (&ctx, oi.data, oi.size, R_STUN_CLASS_SUCCESS_RESPONSE,
          R_STUN_METHOD_REFRESH, r_stun_msg_transaction_id (info.data));
      tlv.type = R_STUN_ATTR_TYPE_LIFETIME; tlv.len = sizeof (lt); tlv.value = lt;
      r_stun_msg_add_attribute (&ctx, &tlv);
      r_stun_msg_add_message_integrity_short_cred (&ctx, key, sizeof (key));
    }
    sz = r_stun_msg_end (&ctx, TRUE);
    r_buffer_unmap (out, &oi); r_buffer_set_size (out, sz);
    r_ev_udp_send (udp, out, addr, NULL, NULL, NULL);
    r_free (req_nonce);
  } else {
    r_buffer_unmap (out, &oi);
  }

  r_buffer_unref (out);
  r_buffer_unmap (buf, &info);
}

RTEST (rrtcicetransport, turn_allocation_refresh, RTEST_FAST | RTEST_SYSTEM)
{
  /* With a short (2 s) allocation lifetime the agent refreshes at ~1 s. The
   * server 438s the first Refresh, and the agent must adopt the fresh nonce
   * and replay; on close it releases the allocation with LIFETIME=0. */
  RPrng * prng;
  REvLoop * loop;
  RRtcSession * s;
  RRtcIceTransport * ice;
  RRtcCryptoTransport * raw;
  REvUDP * turn;
  RSocketAddress * lo, * turnaddr, * relayed;
  TestSrflxObserver obs = { 0, R_RTC_ICE_CANDIDATE_HOST, NULL };
  TestTurnRefreshState st = { NULL, 2, 0, FALSE, FALSE, FALSE };
  ruint i;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((s = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((ice = r_rtc_session_create_ice_transport (s,
          R_STR_WITH_SIZE_ARGS ("uf"), R_STR_WITH_SIZE_ARGS ("password01234567"))), !=, NULL);
  r_assert_cmpptr ((raw = r_rtc_session_create_raw_transport (s, ice)), !=, NULL);

  r_assert_cmpptr ((relayed = r_socket_address_ipv4_new_from_string ("203.0.113.1", 50000)), !=, NULL);
  st.relayed = relayed;

  r_assert_cmpptr ((lo = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);
  r_assert_cmpptr ((turn = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert (r_ev_udp_bind (turn, lo, TRUE));
  r_assert (r_ev_udp_recv_start (turn, NULL, test_turn_refresh_responder, &st, NULL));
  r_assert_cmpptr ((turnaddr = r_ev_udp_get_local_address (turn)), !=, NULL);

  r_rtc_ice_transport_set_on_local_candidate (ice, test_srflx_on_candidate, &obs);
  r_assert_cmpint (r_rtc_ice_transport_gather_host_candidates (ice,
          test_ice_only_loopback, NULL), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_start (ice, loop), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_gather_relay_candidates (ice, turnaddr,
          "user", "pass"), ==, R_RTC_OK);

  for (i = 0; i < 200 && obs.count == 0; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpuint (obs.count, ==, 1);

  /* Run long enough for the refresh timer to fire and the 438 replay to land. */
  for (i = 0; i < 40 && !st.got_fresh_nonce; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);

  r_assert_cmpuint (st.refreshes, >=, 2);
  r_assert (st.got_fresh_nonce);

  r_socket_address_unref (obs.addr);
  r_rtc_ice_transport_close (ice);
  for (i = 0; i < 20 && !st.released; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  r_assert (st.released);

  r_ev_udp_recv_stop (turn);
  for (i = 0; i < 8; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);

  r_ev_udp_unref (turn);
  r_socket_address_unref (lo);
  r_socket_address_unref (relayed);
  r_socket_address_unref (turnaddr);
  r_rtc_crypto_transport_unref (raw);
  r_rtc_ice_transport_unref (ice);
  r_rtc_session_unref (s);
  r_ev_loop_unref (loop);
  r_prng_unref (prng);
}
RTEST_END;

typedef struct {
  RSocketAddress * relayed;
  ruint16 channel;            /* channel number the agent bound (0 = none) */
  RSocketAddress * chanpeer;  /* peer bound to `channel` */
  ruint channel_binds;        /* ChannelBind requests seen */
  ruint channel_data_rx;      /* ChannelData frames received from the agent */
} TestTurnChannelState;

/* Build a Binding success for @req_tid (XOR-MAPPED-ADDRESS @peer) keyed with
 * the agent's remote password, into @dst; returns its size. */
static rsize
test_build_binding_success (ruint8 * dst, rsize dstsize,
    const ruint8 * req_tid, RSocketAddress * peer)
{
  RStunMsgCtx ctx;

  r_stun_msg_begin (&ctx, dst, dstsize, R_STUN_CLASS_SUCCESS_RESPONSE,
      R_STUN_METHOD_BINDING, req_tid);
  r_stun_msg_add_xor_address (&ctx, R_STUN_ATTR_TYPE_XOR_MAPPED_ADDRESS, peer);
  r_stun_msg_add_message_integrity_short_cred (&ctx,
      R_STR_WITH_SIZE_ARGS (TEST_RELAY_REMOTE_PWD));
  return r_stun_msg_end (&ctx, TRUE);
}

static void
test_send_channel_data (REvUDP * udp, RSocketAddress * addr, ruint16 number,
    const ruint8 * payload, rsize plen)
{
  RBuffer * out = r_buffer_new_alloc (NULL, 4 + ((plen + 3) & ~(rsize) 3), NULL);
  RMemMapInfo oi = R_MEM_MAP_INFO_INIT;

  if (out != NULL && r_buffer_map (out, &oi, R_MEM_MAP_WRITE)) {
    rsize padded = (plen + 3) & ~(rsize) 3;
    r_store_be16 (oi.data, number);
    r_store_be16 ((ruint8 *) oi.data + 2, (ruint16) plen);
    r_memcpy ((ruint8 *) oi.data + 4, payload, plen);
    if (padded > plen)
      r_memset ((ruint8 *) oi.data + 4 + plen, 0, padded - plen);
    r_buffer_unmap (out, &oi);
    r_buffer_set_size (out, 4 + padded);
    r_ev_udp_send (udp, out, addr, NULL, NULL, NULL);
  }
  if (out != NULL)
    r_buffer_unref (out);
}

/* A relaying TURN server that promotes the peer to a channel: it answers
 * ChannelBind, and once bound replies to relayed Binding checks over
 * ChannelData, so both directions of the channel path are exercised. */
static void
test_turn_channel_responder (rpointer data, RBuffer * buf, RSocketAddress * addr,
    REvUDP * udp)
{
  TestTurnChannelState * st = data;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;

  if (!r_buffer_map (buf, &info, R_MEM_MAP_READ))
    return;

  if (r_stun_is_channel_data (info.data, info.size)) {
    ruint16 len = r_load_be16 ((const ruint8 *) info.data + 2);
    const ruint8 * payload = (const ruint8 *) info.data + 4;

    st->channel_data_rx++;
    if ((rsize) 4 + len <= info.size && r_stun_is_valid_msg (payload, len) &&
        r_stun_msg_method_is_binding (payload) && r_stun_msg_is_request (payload) &&
        st->chanpeer != NULL) {
      ruint8 ib[256];
      rsize isz = test_build_binding_success (ib, sizeof (ib),
          r_stun_msg_transaction_id (payload), st->chanpeer);
      test_send_channel_data (udp, addr, st->channel, ib, isz);
    }
    r_buffer_unmap (buf, &info);
    return;
  }

  if (!r_stun_is_valid_msg (info.data, info.size) ||
      !(r_stun_msg_is_request (info.data) || r_stun_msg_is_indication (info.data))) {
    r_buffer_unmap (buf, &info);
    return;
  }

  if (r_stun_msg_method_is_allocate (info.data) ||
      r_stun_msg_method_is_create_permission (info.data) ||
      r_stun_msg_method_is_channel_bind (info.data)) {
    RBuffer * out = r_buffer_new_alloc (NULL, 256, NULL);
    RMemMapInfo oi = R_MEM_MAP_INFO_INIT;

    if (out != NULL && r_buffer_map (out, &oi, R_MEM_MAP_WRITE)) {
      RStunMsgCtx ctx;
      RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
      ruint8 key[16];
      rsize sz;

      if (r_stun_msg_method_is_allocate (info.data) &&
          !test_turn_has_integrity (info.data)) {
        ruint8 errcode[] = { 0, 0, 4, 1, 'U','n','a','u','t','h' };  /* 401 */
        r_stun_msg_begin (&ctx, oi.data, oi.size, R_STUN_CLASS_ERROR_RESPONSE,
            R_STUN_METHOD_ALLOCATE, r_stun_msg_transaction_id (info.data));
        tlv.type = R_STUN_ATTR_TYPE_ERROR_CODE; tlv.len = sizeof (errcode); tlv.value = errcode;
        r_stun_msg_add_attribute (&ctx, &tlv);
        tlv.type = R_STUN_ATTR_TYPE_REALM; tlv.len = 4; tlv.value = (const ruint8 *) "rlib";
        r_stun_msg_add_attribute (&ctx, &tlv);
        tlv.type = R_STUN_ATTR_TYPE_NONCE; tlv.len = 8; tlv.value = (const ruint8 *) "nonce123";
        r_stun_msg_add_attribute (&ctx, &tlv);
      } else {
        RStunMethod method = r_stun_msg_type (info.data) & R_STUN_TYPE_METHOD_MASK;
        test_turn_longterm_key (key);
        r_stun_msg_begin (&ctx, oi.data, oi.size, R_STUN_CLASS_SUCCESS_RESPONSE,
            method, r_stun_msg_transaction_id (info.data));
        if (method == R_STUN_METHOD_ALLOCATE)
          r_stun_msg_add_xor_address (&ctx, R_STUN_ATTR_TYPE_XOR_RELAYED_ADDRESS, st->relayed);
        if (method == R_STUN_METHOD_CHANNEL_BIND) {
          RStunAttrTLV it = R_STUN_ATTR_TLV_INIT;
          st->channel_binds++;
          if (r_stun_attr_tlv_first (info.data, &it)) {
            do {
              if (it.type == R_STUN_ATTR_TYPE_CHANNEL_NUMBER && it.len >= 2)
                st->channel = r_load_be16 (it.value);
              else if (it.type == R_STUN_ATTR_TYPE_XOR_PEER_ADDRESS) {
                if (st->chanpeer != NULL)
                  r_socket_address_unref (st->chanpeer);
                st->chanpeer = r_stun_attr_tlv_parse_xor_address (info.data, &it);
              }
            } while (r_stun_attr_tlv_next (info.data, &it));
          }
        }
        r_stun_msg_add_message_integrity_short_cred (&ctx, key, sizeof (key));
      }
      sz = r_stun_msg_end (&ctx, TRUE);
      r_buffer_unmap (out, &oi);
      r_buffer_set_size (out, sz);
      r_ev_udp_send (udp, out, addr, NULL, NULL, NULL);
    }
    if (out != NULL)
      r_buffer_unref (out);
  } else if (r_stun_msg_is_indication (info.data) &&
      (r_stun_msg_type (info.data) & R_STUN_TYPE_METHOD_MASK) == R_STUN_METHOD_SEND) {
    RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
    RSocketAddress * peer = NULL;
    const ruint8 * payload = NULL;
    rsize plen = 0;

    if (r_stun_attr_tlv_first (info.data, &tlv)) {
      do {
        if (tlv.type == R_STUN_ATTR_TYPE_XOR_PEER_ADDRESS)
          peer = r_stun_attr_tlv_parse_xor_address (info.data, &tlv);
        else if (tlv.type == R_STUN_ATTR_TYPE_DATA) {
          payload = tlv.value;
          plen = tlv.len;
        }
      } while (r_stun_attr_tlv_next (info.data, &tlv));
    }

    if (peer != NULL && payload != NULL && r_stun_is_valid_msg (payload, plen) &&
        r_stun_msg_method_is_binding (payload) && r_stun_msg_is_request (payload)) {
      ruint8 ib[256];
      rsize isz = test_build_binding_success (ib, sizeof (ib),
          r_stun_msg_transaction_id (payload), peer);

      /* Once the channel is bound, answer over ChannelData; otherwise wrap the
       * success in a Data indication. */
      if (st->channel != 0 && st->chanpeer != NULL &&
          r_socket_address_is_equal (st->chanpeer, peer)) {
        test_send_channel_data (udp, addr, st->channel, ib, isz);
      } else {
        RBuffer * out = r_buffer_new_alloc (NULL, 512, NULL);
        RMemMapInfo oi = R_MEM_MAP_INFO_INIT;
        if (out != NULL && r_buffer_map (out, &oi, R_MEM_MAP_WRITE)) {
          RStunMsgCtx ctx;
          RStunAttrTLV a = R_STUN_ATTR_TLV_INIT;
          ruint8 tid[R_STUN_TRANSACTION_ID_SIZE] = { 0 };
          rsize osz;
          r_stun_msg_begin (&ctx, oi.data, oi.size, R_STUN_CLASS_INDICATION,
              R_STUN_METHOD_DATA, tid);
          r_stun_msg_add_xor_address (&ctx, R_STUN_ATTR_TYPE_XOR_PEER_ADDRESS, peer);
          a.type = R_STUN_ATTR_TYPE_DATA; a.len = (ruint16) isz; a.value = ib;
          r_stun_msg_add_attribute (&ctx, &a);
          osz = r_stun_msg_end (&ctx, TRUE);
          r_buffer_unmap (out, &oi);
          r_buffer_set_size (out, osz);
          r_ev_udp_send (udp, out, addr, NULL, NULL, NULL);
        }
        if (out != NULL)
          r_buffer_unref (out);
      }
    }
    if (peer != NULL)
      r_socket_address_unref (peer);
  }

  r_buffer_unmap (buf, &info);
}

RTEST (rrtcicetransport, turn_channel_data, RTEST_FAST | RTEST_SYSTEM)
{
  /* The relay path promotes the peer to a channel: the agent sends a
   * ChannelBind, and once bound carries checks over ChannelData. Reaching
   * CONNECTED requires decoding an inbound ChannelData reply, and the server
   * observing a ChannelData frame proves the outbound channel path. */
  RPrng * prng;
  REvLoop * loop;
  RRtcSession * s;
  RRtcIceTransport * ice;
  RRtcCryptoTransport * raw;
  REvUDP * turn;
  RSocketAddress * lo, * turnaddr, * relayed, * peeraddr;
  RRtcIceCandidate * peercand;
  TestSrflxObserver obs = { 0, R_RTC_ICE_CANDIDATE_HOST, NULL };
  TestTurnChannelState st = { NULL, 0, NULL, 0, 0 };
  ruint i;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((s = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((ice = r_rtc_session_create_ice_transport (s,
          R_STR_WITH_SIZE_ARGS ("uf"), R_STR_WITH_SIZE_ARGS ("password01234567"))), !=, NULL);
  r_assert_cmpptr ((raw = r_rtc_session_create_raw_transport (s, ice)), !=, NULL);

  r_assert_cmpptr ((relayed = r_socket_address_ipv4_new_from_string ("203.0.113.1", 50000)), !=, NULL);
  st.relayed = relayed;

  r_assert_cmpptr ((lo = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);
  r_assert_cmpptr ((turn = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert (r_ev_udp_bind (turn, lo, TRUE));
  r_assert (r_ev_udp_recv_start (turn, NULL, test_turn_channel_responder, &st, NULL));
  r_assert_cmpptr ((turnaddr = r_ev_udp_get_local_address (turn)), !=, NULL);

  r_rtc_ice_transport_set_on_local_candidate (ice, test_srflx_on_candidate, &obs);
  r_assert_cmpint (r_rtc_ice_transport_gather_host_candidates (ice,
          test_ice_only_loopback, NULL), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_set_role (ice, R_RTC_ICE_ROLE_CONTROLLING), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_set_remote_credentials (ice,
          R_STR_WITH_SIZE_ARGS ("peer"), R_STR_WITH_SIZE_ARGS (TEST_RELAY_REMOTE_PWD)), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_start (ice, loop), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_gather_relay_candidates (ice, turnaddr,
          "user", "pass"), ==, R_RTC_OK);

  for (i = 0; i < 200 && obs.count == 0; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  r_assert_cmpuint (obs.count, ==, 1);

  r_assert_cmpptr ((peeraddr = r_socket_address_ipv4_new_from_string ("198.51.100.7", 3478)), !=, NULL);
  r_assert_cmpptr ((peercand = test_ice_host_candidate ("2", peeraddr)), !=, NULL);
  r_assert_cmpint (r_rtc_ice_transport_add_remote_candidate (ice, peercand), ==, R_RTC_OK);

  for (i = 0; i < 400 &&
      r_rtc_ice_transport_get_state (ice) != R_RTC_ICE_STATE_CONNECTED; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);

  r_assert_cmpint (r_rtc_ice_transport_get_state (ice), ==, R_RTC_ICE_STATE_CONNECTED);
  r_assert_cmpuint (st.channel_binds, >=, 1);
  r_assert_cmpuint (st.channel_data_rx, >=, 1);

  r_socket_address_unref (obs.addr);
  r_rtc_ice_transport_close (ice);
  r_ev_udp_recv_stop (turn);
  for (i = 0; i < 8; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);

  if (st.chanpeer != NULL)
    r_socket_address_unref (st.chanpeer);
  r_rtc_ice_candidate_unref (peercand);
  r_socket_address_unref (peeraddr);
  r_ev_udp_unref (turn);
  r_socket_address_unref (lo);
  r_socket_address_unref (relayed);
  r_socket_address_unref (turnaddr);
  r_rtc_crypto_transport_unref (raw);
  r_rtc_ice_transport_unref (ice);
  r_rtc_session_unref (s);
  r_ev_loop_unref (loop);
  r_prng_unref (prng);
}
RTEST_END;

/* Loses the first ChannelBind. */
static void
test_turn_lossy_responder (rpointer data, RBuffer * buf, RSocketAddress * addr,
    REvUDP * udp)
{
  TestTurnChannelState * st = data;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  rboolean lost;

  if (!r_buffer_map (buf, &info, R_MEM_MAP_READ))
    return;
  if ((lost = r_stun_is_valid_msg (info.data, info.size) &&
      r_stun_msg_method_is_channel_bind (info.data) && st->channel_binds == 0))
    st->channel_binds++;
  r_buffer_unmap (buf, &info);

  if (!lost)
    test_turn_channel_responder (data, buf, addr, udp);
}

RTEST (rrtcicetransport, turn_channel_bind_lost, RTEST_FAST | RTEST_SYSTEM)
{
  /* Without its channel the relay path works with Send indications; the next
   * refresh of the allocation tries again to bind it. */
  RPrng * prng;
  RClock * clock;
  REvLoop * loop;
  RRtcSession * s;
  RRtcIceTransport * ice;
  RRtcCryptoTransport * raw;
  REvUDP * turn;
  RSocketAddress * lo, * turnaddr, * peeraddr;
  RRtcIceCandidate * peercand;
  TestSrflxObserver obs = { 0, R_RTC_ICE_CANDIDATE_HOST, NULL };
  TestTurnChannelState st = { NULL, 0, NULL, 0, 0 };
  RClockTime next;
  ruint i;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_assert_cmpptr ((s = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((ice = r_rtc_session_create_ice_transport (s,
          R_STR_WITH_SIZE_ARGS ("uf"), R_STR_WITH_SIZE_ARGS ("password01234567"))), !=, NULL);
  r_assert_cmpptr ((raw = r_rtc_session_create_raw_transport (s, ice)), !=, NULL);

  r_assert_cmpptr ((st.relayed = r_socket_address_ipv4_new_from_string ("203.0.113.1", 50000)), !=, NULL);
  r_assert_cmpptr ((lo = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);
  r_assert_cmpptr ((turn = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, loop)), !=, NULL);
  r_assert (r_ev_udp_bind (turn, lo, TRUE));
  r_assert (r_ev_udp_recv_start (turn, NULL, test_turn_lossy_responder, &st, NULL));
  r_assert_cmpptr ((turnaddr = r_ev_udp_get_local_address (turn)), !=, NULL);

  r_rtc_ice_transport_set_on_local_candidate (ice, test_srflx_on_candidate, &obs);
  r_assert_cmpint (r_rtc_ice_transport_gather_host_candidates (ice,
          test_ice_only_loopback, NULL), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_set_role (ice, R_RTC_ICE_ROLE_CONTROLLING), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_set_remote_credentials (ice,
          R_STR_WITH_SIZE_ARGS ("peer"), R_STR_WITH_SIZE_ARGS (TEST_RELAY_REMOTE_PWD)), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_start (ice, loop), ==, R_RTC_OK);
  r_assert_cmpptr ((peeraddr = r_socket_address_ipv4_new_from_string ("198.51.100.7", 3478)), !=, NULL);
  r_assert_cmpptr ((peercand = test_ice_host_candidate ("2", peeraddr)), !=, NULL);
  r_assert_cmpint (r_rtc_ice_transport_add_remote_candidate (ice, peercand), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_gather_relay_candidates (ice, turnaddr,
          "user", "pass"), ==, R_RTC_OK);

  /* Let what was sent arrive and be answered, then skip to the next timer. */
  for (i = 0; i < 100 && st.channel == 0; i++) {
    test_ice_run_hops (loop, 4);
    if (st.channel == 0 && (next = r_clock_first_timeout (clock)) != R_CLOCK_TIME_INFINITE)
      r_test_clock_update_time (clock, next);
  }
  r_assert_cmpint (r_rtc_ice_transport_get_state (ice), ==, R_RTC_ICE_STATE_CONNECTED);
  r_assert_cmpuint (st.channel_binds, >=, 2);
  r_assert_cmpuint (st.channel, ==, R_STUN_CHANNEL_NUMBER_MIN);

  r_socket_address_unref (obs.addr);
  r_rtc_ice_transport_close (ice);
  r_ev_udp_recv_stop (turn);
  for (i = 0; i < 8; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);

  r_socket_address_unref (st.chanpeer);
  r_rtc_ice_candidate_unref (peercand);
  r_socket_address_unref (peeraddr);
  r_ev_udp_unref (turn);
  r_socket_address_unref (lo);
  r_socket_address_unref (st.relayed);
  r_socket_address_unref (turnaddr);
  r_rtc_crypto_transport_unref (raw);
  r_rtc_ice_transport_unref (ice);
  r_rtc_session_unref (s);
  r_ev_loop_unref (loop);
  r_clock_unref (clock);
  r_prng_unref (prng);
}
RTEST_END;

RTEST (rrtcicetransport, role_conflict, RTEST_FAST | RTEST_SYSTEM)
{
  /* Both agents start controlling; the role conflict (RFC 8445 7.3.1.1)
   * is resolved via the tie-breaker (one switches / is sent a 487) and the
   * pair is still nominated. */
  RPrng * prng;
  REvLoop * loop;
  RRtcSession * sa, * sb;
  RRtcIceTransport * a, * b;
  RRtcCryptoTransport * ra, * rb;
  RSocketAddress * lo, * addra, * addrb;
  RRtcIceCandidate * ca, * cb;
  ruint i;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((sa = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((sb = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((a = r_rtc_session_create_ice_transport (sa,
          R_STR_WITH_SIZE_ARGS ("aufrag"), R_STR_WITH_SIZE_ARGS ("apassword01234567"))), !=, NULL);
  r_assert_cmpptr ((b = r_rtc_session_create_ice_transport (sb,
          R_STR_WITH_SIZE_ARGS ("bufrag"), R_STR_WITH_SIZE_ARGS ("bpassword01234567"))), !=, NULL);
  r_assert_cmpptr ((ra = r_rtc_session_create_raw_transport (sa, a)), !=, NULL);
  r_assert_cmpptr ((rb = r_rtc_session_create_raw_transport (sb, b)), !=, NULL);

  /* Both sides claim the controlling role. */
  r_assert_cmpint (r_rtc_ice_transport_set_role (a, R_RTC_ICE_ROLE_CONTROLLING), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_set_role (b, R_RTC_ICE_ROLE_CONTROLLING), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_set_remote_credentials (a,
          R_STR_WITH_SIZE_ARGS ("bufrag"), R_STR_WITH_SIZE_ARGS ("bpassword01234567")), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_set_remote_credentials (b,
          R_STR_WITH_SIZE_ARGS ("aufrag"), R_STR_WITH_SIZE_ARGS ("apassword01234567")), ==, R_RTC_OK);

  r_assert_cmpptr ((lo = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);
  r_assert_cmpptr ((ca = test_ice_host_candidate ("1", lo)), !=, NULL);
  r_assert_cmpptr ((cb = test_ice_host_candidate ("1", lo)), !=, NULL);
  r_socket_address_unref (lo);
  r_assert_cmpint (r_rtc_ice_transport_add_local_host_candidate (a, ca), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_add_local_host_candidate (b, cb), ==, R_RTC_OK);
  r_rtc_ice_candidate_unref (ca);
  r_rtc_ice_candidate_unref (cb);

  r_assert_cmpint (r_rtc_ice_transport_start (a, loop), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_start (b, loop), ==, R_RTC_OK);

  r_assert_cmpptr ((addra = r_rtc_ice_transport_get_local_address (a)), !=, NULL);
  r_assert_cmpptr ((addrb = r_rtc_ice_transport_get_local_address (b)), !=, NULL);
  r_assert_cmpptr ((cb = test_ice_host_candidate ("1", addrb)), !=, NULL);
  r_assert_cmpptr ((ca = test_ice_host_candidate ("1", addra)), !=, NULL);
  r_assert_cmpint (r_rtc_ice_transport_add_remote_candidate (a, cb), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_add_remote_candidate (b, ca), ==, R_RTC_OK);
  r_rtc_ice_candidate_unref (ca);
  r_rtc_ice_candidate_unref (cb);
  r_socket_address_unref (addra);
  r_socket_address_unref (addrb);

  for (i = 0; i < 300; i++) {
    if (r_rtc_ice_transport_get_state (a) == R_RTC_ICE_STATE_CONNECTED &&
        r_rtc_ice_transport_get_state (b) == R_RTC_ICE_STATE_CONNECTED)
      break;
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  }

  r_assert_cmpint (r_rtc_ice_transport_get_state (a), ==, R_RTC_ICE_STATE_CONNECTED);
  r_assert_cmpint (r_rtc_ice_transport_get_state (b), ==, R_RTC_ICE_STATE_CONNECTED);
  /* Exactly one side ended up controlled. */
  r_assert (r_rtc_ice_transport_get_role (a) != r_rtc_ice_transport_get_role (b));

  r_rtc_ice_transport_close (a);
  r_rtc_ice_transport_close (b);
  for (i = 0; i < 8; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);

  r_rtc_crypto_transport_unref (ra);
  r_rtc_crypto_transport_unref (rb);
  r_rtc_ice_transport_unref (a);
  r_rtc_ice_transport_unref (b);
  r_rtc_session_unref (sa);
  r_rtc_session_unref (sb);
  r_ev_loop_unref (loop);
  r_prng_unref (prng);
}
RTEST_END;

RTEST (rrtcicetransport, check_scheduler_orders_pairs, RTEST_FAST | RTEST_SYSTEM)
{
  /* Give the controlling side a bogus higher-priority remote alongside the
   * real one. The Ta-paced scheduler tries the higher-priority pair first,
   * but its failure must not stop the working pair from nominating. */
  RPrng * prng;
  REvLoop * loop;
  RRtcSession * sa, * sb;
  RRtcIceTransport * a, * b;
  RRtcCryptoTransport * ra, * rb;
  RSocketAddress * lo, * addra, * addrb, * bogus;
  RRtcIceCandidate * ca, * cb, * hi;
  ruint i;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((sa = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((sb = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((a = r_rtc_session_create_ice_transport (sa,
          R_STR_WITH_SIZE_ARGS ("aufrag"), R_STR_WITH_SIZE_ARGS ("apassword01234567"))), !=, NULL);
  r_assert_cmpptr ((b = r_rtc_session_create_ice_transport (sb,
          R_STR_WITH_SIZE_ARGS ("bufrag"), R_STR_WITH_SIZE_ARGS ("bpassword01234567"))), !=, NULL);
  r_assert_cmpptr ((ra = r_rtc_session_create_raw_transport (sa, a)), !=, NULL);
  r_assert_cmpptr ((rb = r_rtc_session_create_raw_transport (sb, b)), !=, NULL);

  r_assert_cmpint (r_rtc_ice_transport_set_role (a, R_RTC_ICE_ROLE_CONTROLLING), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_set_role (b, R_RTC_ICE_ROLE_CONTROLLED), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_set_remote_credentials (a,
          R_STR_WITH_SIZE_ARGS ("bufrag"), R_STR_WITH_SIZE_ARGS ("bpassword01234567")), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_set_remote_credentials (b,
          R_STR_WITH_SIZE_ARGS ("aufrag"), R_STR_WITH_SIZE_ARGS ("apassword01234567")), ==, R_RTC_OK);

  r_assert_cmpptr ((lo = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);
  r_assert_cmpptr ((ca = test_ice_host_candidate ("1", lo)), !=, NULL);
  r_assert_cmpptr ((cb = test_ice_host_candidate ("1", lo)), !=, NULL);
  r_socket_address_unref (lo);
  r_assert_cmpint (r_rtc_ice_transport_add_local_host_candidate (a, ca), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_add_local_host_candidate (b, cb), ==, R_RTC_OK);
  r_rtc_ice_candidate_unref (ca);
  r_rtc_ice_candidate_unref (cb);

  r_assert_cmpint (r_rtc_ice_transport_start (a, loop), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_start (b, loop), ==, R_RTC_OK);

  r_assert_cmpptr ((addra = r_rtc_ice_transport_get_local_address (a)), !=, NULL);
  r_assert_cmpptr ((addrb = r_rtc_ice_transport_get_local_address (b)), !=, NULL);

  /* A bogus, unreachable remote with a higher priority than the real one. */
  r_assert_cmpptr ((bogus = r_socket_address_ipv4_new_from_string ("127.0.0.1", 1)), !=, NULL);
  r_assert_cmpptr ((hi = r_rtc_ice_candidate_new_full ("9", -1, TEST_ICE_HOST_PRI + 1000,
          R_RTC_ICE_COMPONENT_RTP, R_RTC_ICE_PROTO_UDP, bogus, R_RTC_ICE_CANDIDATE_HOST)), !=, NULL);
  r_assert_cmpint (r_rtc_ice_transport_add_remote_candidate (a, hi), ==, R_RTC_OK);
  r_rtc_ice_candidate_unref (hi);

  r_assert_cmpptr ((cb = test_ice_host_candidate ("1", addrb)), !=, NULL);
  r_assert_cmpptr ((ca = test_ice_host_candidate ("1", addra)), !=, NULL);
  r_assert_cmpint (r_rtc_ice_transport_add_remote_candidate (a, cb), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_add_remote_candidate (b, ca), ==, R_RTC_OK);
  r_rtc_ice_candidate_unref (ca);
  r_rtc_ice_candidate_unref (cb);
  r_socket_address_unref (addra);
  r_socket_address_unref (addrb);
  r_socket_address_unref (bogus);

  for (i = 0; i < 400; i++) {
    if (r_rtc_ice_transport_get_state (a) == R_RTC_ICE_STATE_CONNECTED &&
        r_rtc_ice_transport_get_state (b) == R_RTC_ICE_STATE_CONNECTED)
      break;
    r_ev_loop_run (loop, R_EV_LOOP_RUN_ONCE);
  }

  r_assert_cmpint (r_rtc_ice_transport_get_state (a), ==, R_RTC_ICE_STATE_CONNECTED);
  r_assert_cmpint (r_rtc_ice_transport_get_state (b), ==, R_RTC_ICE_STATE_CONNECTED);

  r_rtc_ice_transport_close (a);
  r_rtc_ice_transport_close (b);
  for (i = 0; i < 8; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);

  r_rtc_crypto_transport_unref (ra);
  r_rtc_crypto_transport_unref (rb);
  r_rtc_ice_transport_unref (a);
  r_rtc_ice_transport_unref (b);
  r_rtc_session_unref (sa);
  r_rtc_session_unref (sb);
  r_ev_loop_unref (loop);
  r_prng_unref (prng);
}
RTEST_END;

/* A generator which numbers its values, so that a transaction id made from it
 * can be told from anything else. After the first good draws it fails each
 * every'th one, or none if every is 0. */
#define TEST_ID_MAGIC   0x5ca1ab1eu

typedef struct {
  rsize good;
  rsize every, phase;
  rsize draws, failed;
  ruint32 count;            /* values handed out */
  ruint32 crc[8192];        /* by number: the message using it as its id */
} TestIdPrng;

static rboolean
test_id_prng_draw (ruint64 * out, rpointer user)
{
  TestIdPrng * g = user;

  if (g->good > 0) {
    g->good--;
  } else if (g->every != 0 && g->draws++ % g->every == g->phase) {
    g->failed++;
    return FALSE;
  }
  *out = ((ruint64) TEST_ID_MAGIC << 32) | g->count++;
  return TRUE;
}

/* The id of @msg is one the generator made, and no other message has it. */
static void
test_id_check (TestIdPrng * g, const ruint8 * msg)
{
  ruint64 v[2];
  ruint32 crc = r_crc32_update (0, msg, R_STUN_HEADER_SIZE + r_stun_msg_len (msg));

  r_memcpy (&v[0], r_stun_msg_transaction_id (msg), sizeof (v[0]));
  r_assert_cmpuint (v[0] >> 32, ==, TEST_ID_MAGIC);
  r_assert_cmpuint ((ruint32) v[0], <, R_N_ELEMENTS (g->crc));
  v[1] = v[0] + 1;
  r_assert_cmpmem (r_stun_msg_transaction_id (msg), ==, v, R_STUN_TRANSACTION_ID_SIZE);

  if (g->crc[(ruint32) v[0]] != 0)
    r_assert_cmpuint (g->crc[(ruint32) v[0]], ==, crc);
  g->crc[(ruint32) v[0]] = crc;
}


static void
test_ice_send (REvUDP * udp, RSocketAddress * addr, const ruint8 * data, rsize size)
{
  RBuffer * out;

  r_assert_cmpptr ((out = r_buffer_new_dup (data, size)), !=, NULL);
  r_assert (r_ev_udp_send (udp, out, addr, NULL, NULL, NULL));
  r_buffer_unref (out);
}

typedef struct {
  TestIdPrng ids;
  RPrng * prng;
  RClock * clock;
  REvLoop * loop;
  RRtcSession * s;
  RRtcIceTransport * ice;
  RRtcCryptoTransport * raw;
  RSocketAddress * addr;    /* of the transport */
  REvUDP * udp;             /* the server or peer it talks to */
  RSocketAddress * udpaddr;
  TestSrflxObserver obs;
} TestIceIdCtx;

/* For the receiver of ctx->udp: FALSE if it is not from the transport. */
static rboolean
test_ice_id_accept (TestIceIdCtx * ctx, RSocketAddress * addr)
{
  return r_socket_address_is_equal (addr, ctx->addr);
}

/* Let what was sent arrive and be answered. The clock doesn't move by itself. */
static void
test_ice_id_run (TestIceIdCtx * ctx)
{
  test_ice_run_hops (ctx->loop, 4);
}

/* Skip to the next timer, and let what it sends arrive and be answered. */
static void
test_ice_id_step (TestIceIdCtx * ctx)
{
  RClockTime next;

  if ((next = r_clock_first_timeout (ctx->clock)) != R_CLOCK_TIME_INFINITE)
    r_test_clock_update_time (ctx->clock, next);
  test_ice_id_run (ctx);
}

static void
test_ice_id_set_credentials (TestIceIdCtx * ctx)
{
  r_assert_cmpint (r_rtc_ice_transport_set_remote_credentials (ctx->ice,
          R_STR_WITH_SIZE_ARGS ("peer"), R_STR_WITH_SIZE_ARGS (TEST_RELAY_REMOTE_PWD)), ==, R_RTC_OK);
}

/* The credentials of the peer are yet to come. */
static void
test_ice_id_setup_late (TestIceIdCtx * ctx, REvUDPBufferFunc recv, rpointer data,
    rboolean raw)
{
  RSocketAddress * lo;

  r_memset (ctx, 0, sizeof (*ctx));
  r_assert_cmpptr ((ctx->prng = r_prng_new_custom (test_id_prng_draw, &ctx->ids, NULL)), !=, NULL);
  r_assert_cmpptr ((ctx->clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((ctx->loop = r_ev_loop_new_full (ctx->clock, NULL)), !=, NULL);
  r_assert_cmpptr ((ctx->s = r_rtc_session_new_full ("test", -1, ctx->prng)), !=, NULL);
  r_assert_cmpptr ((ctx->ice = r_rtc_session_create_ice_transport (ctx->s,
          R_STR_WITH_SIZE_ARGS ("uf"), R_STR_WITH_SIZE_ARGS ("password01234567"))), !=, NULL);
  if (raw)
    r_assert_cmpptr ((ctx->raw = r_rtc_session_create_raw_transport (ctx->s, ctx->ice)), !=, NULL);

  r_assert_cmpptr ((lo = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);
  r_assert_cmpptr ((ctx->udp = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, ctx->loop)), !=, NULL);
  r_assert (r_ev_udp_bind (ctx->udp, lo, TRUE));
  r_assert (r_ev_udp_recv_start (ctx->udp, NULL, recv, data, NULL));
  r_assert_cmpptr ((ctx->udpaddr = r_ev_udp_get_local_address (ctx->udp)), !=, NULL);
  r_socket_address_unref (lo);

  r_rtc_ice_transport_set_on_local_candidate (ctx->ice, test_srflx_on_candidate, &ctx->obs);
  r_assert_cmpint (r_rtc_ice_transport_set_role (ctx->ice, R_RTC_ICE_ROLE_CONTROLLING), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_gather_host_candidates (ctx->ice,
          test_ice_only_loopback, NULL), ==, R_RTC_OK);
  r_assert_cmpint (raw ? r_rtc_crypto_transport_start (ctx->raw, ctx->loop) :
      r_rtc_ice_transport_start (ctx->ice, ctx->loop), ==, R_RTC_OK);
  r_assert_cmpptr ((ctx->addr = r_rtc_ice_transport_get_local_address (ctx->ice)), !=, NULL);
}

static void
test_ice_id_setup_full (TestIceIdCtx * ctx, REvUDPBufferFunc recv, rpointer data,
    rboolean raw)
{
  test_ice_id_setup_late (ctx, recv, data, raw);
  test_ice_id_set_credentials (ctx);
}

static void
test_ice_id_setup (TestIceIdCtx * ctx, REvUDPBufferFunc recv, rpointer data)
{
  test_ice_id_setup_full (ctx, recv, data, TRUE);
}

/* Lets go of the transport without closing it, as far as the raw one doesn't. */
static void
test_ice_id_drop (TestIceIdCtx * ctx)
{
  if (ctx->raw != NULL)
    r_rtc_crypto_transport_unref (ctx->raw);
  if (ctx->ice != NULL)
    r_rtc_ice_transport_unref (ctx->ice);
  if (ctx->s != NULL)
    r_rtc_session_unref (ctx->s);
  ctx->raw = NULL;
  ctx->ice = NULL;
  ctx->s = NULL;
}

static void
test_ice_id_add_remote (TestIceIdCtx * ctx, RSocketAddress * addr)
{
  RRtcIceCandidate * cand;

  r_assert_cmpptr ((cand = test_ice_host_candidate ("2", addr)), !=, NULL);
  r_assert_cmpint (r_rtc_ice_transport_add_remote_candidate (ctx->ice, cand), ==, R_RTC_OK);
  r_rtc_ice_candidate_unref (cand);
}

static void
test_ice_id_teardown (TestIceIdCtx * ctx)
{
  ruint i;

  if (ctx->ice != NULL)
    r_rtc_ice_transport_close (ctx->ice);
  r_ev_udp_recv_stop (ctx->udp);
  for (i = 0; i < 8; i++)
    r_ev_loop_run (ctx->loop, R_EV_LOOP_RUN_NOWAIT);

  if (ctx->obs.addr != NULL)
    r_socket_address_unref (ctx->obs.addr);
  r_socket_address_unref (ctx->addr);
  r_socket_address_unref (ctx->udpaddr);
  r_ev_udp_unref (ctx->udp);
  test_ice_id_drop (ctx);
  r_ev_loop_unref (ctx->loop);
  r_clock_unref (ctx->clock);
  r_prng_unref (ctx->prng);
}

typedef struct {
  TestIceIdCtx ctx;
  ruint requests;
} TestSrflxIdState;

static void
test_srflx_id_responder (rpointer data, RBuffer * buf, RSocketAddress * addr,
    REvUDP * udp)
{
  TestSrflxIdState * st = data;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;

  if (!test_ice_id_accept (&st->ctx, addr))
    return;
  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));
  r_assert (r_stun_is_valid_msg (info.data, info.size));
  st->requests++;
  test_id_check (&st->ctx.ids, info.data);
  r_buffer_unmap (buf, &info);

  test_stun_responder (NULL, buf, addr, udp);
}

RTEST (rrtcicetransport, srflx_failing_prng, RTEST_FAST | RTEST_SYSTEM)
{
  static const ruint8 noid[R_STUN_TRANSACTION_ID_SIZE] = { 0 };
  TestSrflxIdState st = { .requests = 0 };
  TestIceIdCtx * ctx = &st.ctx;
  ruint8 forged[128];
  RStunMsgCtx msg;
  RClockTime start;
  rsize size, timers;
  ruint i;

  test_ice_id_setup (ctx, test_srflx_id_responder, &st);
  timers = r_clock_timeout_count (ctx->clock);

  /* No request goes out, and there is none that a response could be for. */
  ctx->ids.every = 1;
  r_assert_cmpint (r_rtc_ice_transport_gather_srflx_candidates (ctx->ice,
        ctx->udpaddr), ==, R_RTC_OK);
  r_stun_msg_begin (&msg, forged, sizeof (forged), R_STUN_CLASS_SUCCESS_RESPONSE,
      R_STUN_METHOD_BINDING, noid);
  r_stun_msg_add_xor_address (&msg, R_STUN_ATTR_TYPE_XOR_MAPPED_ADDRESS, ctx->udpaddr);
  size = r_stun_msg_end (&msg, TRUE);
  test_ice_send (ctx->udp, ctx->addr, forged, size);
  test_ice_id_run (ctx);
  r_assert_cmpuint (ctx->ids.failed, >, 0);
  r_assert_cmpuint (st.requests, ==, 0);
  r_assert_cmpuint (ctx->obs.count, ==, 0);

  /* The next attempt is a normal one. */
  ctx->ids.every = 0;
  for (i = 0; i < 6 && ctx->obs.count == 0; i++)
    test_ice_id_step (ctx);
  r_assert_cmpuint (st.requests, >, 0);
  r_assert_cmpuint (ctx->obs.count, ==, 1);
  r_assert (r_socket_address_is_equal (ctx->obs.addr, ctx->addr));

  /* It gives up when it would have on a server that doesn't answer. */
  st.requests = 0;
  ctx->ids.every = 1;
  start = r_clock_get_time (ctx->clock);
  r_assert_cmpint (r_rtc_ice_transport_gather_srflx_candidates (ctx->ice,
        ctx->udpaddr), ==, R_RTC_OK);
  r_assert_cmpuint (r_clock_timeout_count (ctx->clock), >, timers);
  for (i = 0; i < 10 && r_clock_timeout_count (ctx->clock) > timers; i++)
    test_ice_id_step (ctx);
  r_assert_cmpuint (r_clock_timeout_count (ctx->clock), ==, timers);
  r_assert_cmpuint (r_clock_get_time (ctx->clock) - start, ==, 7 * 500 * R_MSECOND);
  r_assert_cmpuint (st.requests, ==, 0);
  r_assert_cmpuint (ctx->obs.count, ==, 1);

  test_ice_id_teardown (ctx);
}
RTEST_END;

typedef struct {
  TestIceIdCtx ctx;
  rsize fail_from;          /* the generator stops working on this request */
  ruint requests;
  ruint nominations;
} TestCheckIdState;

/* Answers each check twice, like a network that duplicates datagrams. */
static void
test_check_id_responder (rpointer data, RBuffer * buf, RSocketAddress * addr,
    REvUDP * udp)
{
  TestCheckIdState * st = data;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
  ruint8 resp[256];
  rsize size;

  if (!test_ice_id_accept (&st->ctx, addr))
    return;
  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));
  r_assert (r_stun_is_valid_msg (info.data, info.size));
  test_id_check (&st->ctx.ids, info.data);
  if (++st->requests == st->fail_from)
    st->ctx.ids.every = 1;
  r_assert (r_stun_attr_tlv_first (info.data, &tlv));
  do {
    if (tlv.type == R_STUN_ATTR_TYPE_USE_CANDIDATE)
      st->nominations++;
  } while (r_stun_attr_tlv_next (info.data, &tlv));

  size = test_build_binding_success (resp, sizeof (resp),
      r_stun_msg_transaction_id (info.data), addr);
  test_ice_send (udp, addr, resp, size);
  test_ice_send (udp, addr, resp, size);
  r_buffer_unmap (buf, &info);
}

/* The checks wait for the credentials, but for nothing else. */
RTEST (rrtcicetransport, credentials_after_candidate, RTEST_FAST | RTEST_SYSTEM)
{
  TestCheckIdState st = { .fail_from = 0 };
  TestIceIdCtx * ctx = &st.ctx;
  ruint i;

  test_ice_id_setup_late (ctx, test_check_id_responder, &st, TRUE);
  test_ice_id_add_remote (ctx, ctx->udpaddr);
  test_ice_id_step (ctx);
  r_assert_cmpuint (st.requests, ==, 0);

  test_ice_id_set_credentials (ctx);
  for (i = 0; i < 8 &&
      r_rtc_ice_transport_get_state (ctx->ice) != R_RTC_ICE_STATE_CONNECTED; i++)
    test_ice_id_step (ctx);
  r_assert_cmpint (r_rtc_ice_transport_get_state (ctx->ice), ==, R_RTC_ICE_STATE_CONNECTED);

  test_ice_id_teardown (ctx);
}
RTEST_END;

static const struct { ruint from; rboolean recovers; } test_check_failures[] = {
  { 0, TRUE }, { 1, TRUE }, { 0, FALSE }, { 1, FALSE }
};

/* The generator stops working before the first check or before the one that nominates
 * the pair, and works again later or doesn't. */
RTEST_LOOP (rrtcicetransport, check_failing_prng, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_check_failures))
{
  TestCheckIdState st = { .fail_from = test_check_failures[__i].from };
  TestIceIdCtx * ctx = &st.ctx;
  ruint i;

  test_ice_id_setup (ctx, test_check_id_responder, &st);
  if (st.fail_from == 0)
    ctx->ids.every = 1;
  test_ice_id_add_remote (ctx, ctx->udpaddr);

  for (i = 0; i < 8 && ctx->ids.failed == 0; i++)
    test_ice_id_step (ctx);
  test_ice_id_run (ctx);
  r_assert_cmpuint (ctx->ids.failed, >, 0);
  r_assert_cmpint (st.requests > 0, ==, st.fail_from > 0);

  /* The first check's response must not count as one to the second check. */
  r_assert_cmpint (r_rtc_ice_transport_get_state (ctx->ice), ==, R_RTC_ICE_STATE_CHECKING);
  r_assert_cmpuint (st.nominations, ==, 0);

  if (test_check_failures[__i].recovers) {
    ctx->ids.every = 0;
    for (i = 0; i < 12 &&
        r_rtc_ice_transport_get_state (ctx->ice) != R_RTC_ICE_STATE_CONNECTED; i++)
      test_ice_id_step (ctx);
    r_assert_cmpint (r_rtc_ice_transport_get_state (ctx->ice), ==, R_RTC_ICE_STATE_CONNECTED);
    r_assert_cmpuint (st.nominations, >, 0);
  } else {
    for (i = 0; i < 7; i++)
      test_ice_id_step (ctx);
    r_assert_cmpint (r_rtc_ice_transport_get_state (ctx->ice), ==, R_RTC_ICE_STATE_FAILED);
    r_assert_cmpuint (st.nominations, ==, 0);
  }

  test_ice_id_teardown (ctx);
}
RTEST_END;

typedef struct {
  RRtcIceState states[8];
  ruint count;
} TestIceStates;

static void
test_ice_state_changed (rpointer data, RRtcIceTransport * ice, RRtcIceState state)
{
  TestIceStates * told = data;

  r_assert_cmpint (r_rtc_ice_transport_get_state (ice), ==, state);
  r_assert_cmpuint (told->count, <, R_N_ELEMENTS (told->states));
  told->states[told->count++] = state;
}

typedef enum {
  TEST_CONSENT_GIVEN,
  TEST_CONSENT_LATE,        /* responds to each request when the next one comes */
  TEST_CONSENT_SILENT,
  TEST_CONSENT_REPLAYED,    /* the response to the first request is all that comes */
  TEST_CONSENT_STRANGER,    /* responds from another port */
  TEST_CONSENT_FORGED,      /* doesn't have the password */
} TestConsentPeer;

typedef struct {
  TestIceIdCtx ctx;
  TestConsentPeer peer;
  ruint error;              /* what it responds with, if not 0 */
  rboolean connected;       /* all requests are for its consent from now on */
  REvUDP * other;
  ruint requests;
  ruint responses;
  ruint media;
  rboolean controlling;     /* the transport said so in the last request */
  ruint64 tiebreaker;       /* and with this */
  RClockTime asked, shortest, longest;
  ruint8 tid[R_STUN_TRANSACTION_ID_SIZE];
  ruint8 first[256];
  rsize size;               /* of the first response */
} TestConsentState;

static rsize
test_consent_build (TestConsentState * st, ruint8 * dst, rsize size, const ruint8 * tid)
{
  RStunMsgCtx msg;

  r_stun_msg_begin (&msg, dst, size, st->error != 0 ? R_STUN_CLASS_ERROR_RESPONSE :
      R_STUN_CLASS_SUCCESS_RESPONSE, R_STUN_METHOD_BINDING, tid);
  if (st->error != 0)
    r_stun_msg_add_error_code (&msg, st->error, NULL);
  else
    r_stun_msg_add_xor_address (&msg, R_STUN_ATTR_TYPE_XOR_MAPPED_ADDRESS, st->ctx.addr);
  if (st->peer == TEST_CONSENT_FORGED)
    r_stun_msg_add_message_integrity_short_cred (&msg, R_STR_WITH_SIZE_ARGS ("wrong"));
  else
    r_stun_msg_add_message_integrity_short_cred (&msg, R_STR_WITH_SIZE_ARGS (TEST_RELAY_REMOTE_PWD));
  return r_stun_msg_end (&msg, TRUE);
}

static void
test_consent_respond (TestConsentState * st, const ruint8 * msg)
{
  const ruint8 * tid = r_stun_msg_transaction_id (msg);
  ruint8 resp[256];
  rsize size;

  if (st->peer == TEST_CONSENT_SILENT)
    return;
  if (st->peer == TEST_CONSENT_LATE) {
    if (st->requests == 1)
      return;
    tid = st->tid;
  }
  size = test_consent_build (st, resp, sizeof (resp), tid);
  if (st->requests == 1) {
    r_memcpy (st->first, resp, size);
    st->size = size;
  } else if (st->peer == TEST_CONSENT_REPLAYED) {
    test_ice_send (st->ctx.udp, st->ctx.addr, st->first, st->size);
    return;
  }
  test_ice_send (st->peer == TEST_CONSENT_STRANGER ? st->other : st->ctx.udp, st->ctx.addr, resp, size);
}

static void
test_consent_responder (rpointer data, RBuffer * buf, RSocketAddress * addr, REvUDP * udp)
{
  TestConsentState * st = data;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
  RClockTime now = r_clock_get_time (st->ctx.clock);
  ruint8 resp[256];

  if (!test_ice_id_accept (&st->ctx, addr))
    return;
  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));
  if (!r_stun_is_valid_msg (info.data, info.size)) {
    st->media++;
  } else if (!r_stun_msg_is_request (info.data)) {
    st->responses++;
  } else if (!st->connected) {
    test_ice_send (udp, addr, resp, test_build_binding_success (resp, sizeof (resp),
          r_stun_msg_transaction_id (info.data), addr));
  } else {
    test_id_check (&st->ctx.ids, info.data);
    r_assert_cmpmem (r_stun_msg_transaction_id (info.data), !=, st->tid, sizeof (st->tid));
    r_assert (r_stun_attr_tlv_first (info.data, &tlv));
    do {
      r_assert_cmpuint (tlv.type, !=, R_STUN_ATTR_TYPE_USE_CANDIDATE);
      if (tlv.type == R_STUN_ATTR_TYPE_ICE_CONTROLLING || tlv.type == R_STUN_ATTR_TYPE_ICE_CONTROLLED) {
        st->controlling = tlv.type == R_STUN_ATTR_TYPE_ICE_CONTROLLING;
        st->tiebreaker = r_load_be64 (tlv.value);
      }
    } while (r_stun_attr_tlv_next (info.data, &tlv));
    st->shortest = MIN (st->shortest, now - st->asked);
    st->longest = MAX (st->longest, now - st->asked);
    st->asked = now;
    st->requests++;
    test_consent_respond (st, info.data);
    r_memcpy (st->tid, r_stun_msg_transaction_id (info.data), sizeof (st->tid));
  }
  r_buffer_unmap (buf, &info);
}

static void
test_consent_connect_full (TestConsentState * st, REvUDPBufferFunc recv, rboolean raw)
{
  TestIceIdCtx * ctx = &st->ctx;
  RSocketAddress * lo;
  ruint i;

  test_ice_id_setup_full (ctx, recv, st, raw);
  r_assert_cmpptr ((lo = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);
  r_assert_cmpptr ((st->other = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, ctx->loop)), !=, NULL);
  r_assert (r_ev_udp_bind (st->other, lo, FALSE));
  r_socket_address_unref (lo);

  test_ice_id_add_remote (ctx, ctx->udpaddr);
  for (i = 0; i < 8 &&
      r_rtc_ice_transport_get_state (ctx->ice) != R_RTC_ICE_STATE_CONNECTED; i++)
    test_ice_id_step (ctx);
  r_assert_cmpint (r_rtc_ice_transport_get_state (ctx->ice), ==, R_RTC_ICE_STATE_CONNECTED);
  st->connected = TRUE;
  st->asked = r_clock_get_time (ctx->clock);
  st->shortest = R_CLOCK_TIME_INFINITE;
}

static void
test_consent_connect (TestConsentState * st, REvUDPBufferFunc recv)
{
  test_consent_connect_full (st, recv, TRUE);
}

static void
test_consent_step (TestConsentState * st)
{
  r_assert_cmpuint (r_clock_timeout_count (st->ctx.clock), >, 0);
  test_ice_id_step (&st->ctx);
}

static void
test_consent_send_media (TestConsentState * st, RRtcError res)
{
  RBuffer * buf;

  r_assert_cmpptr ((buf = r_buffer_new_dup ("media", 5)), !=, NULL);
  r_assert_cmpint (r_rtc_crypto_transport_send (st->ctx.raw, buf), ==, res);
  r_buffer_unref (buf);
}

static void
test_consent_teardown (TestConsentState * st)
{
  r_ev_udp_unref (st->other);
  test_ice_id_teardown (&st->ctx);
}

/* From what it is lost: when the pair was selected, or the first request. */
static const struct {
  TestConsentPeer peer;
  ruint error;
  rboolean lost, first;
  RClockTime after;
} test_consents[] = {
  { TEST_CONSENT_GIVEN,     0,    FALSE,  FALSE,  0 },
  { TEST_CONSENT_LATE,      0,    FALSE,  FALSE,  0 },
  { TEST_CONSENT_SILENT,    0,    TRUE,   FALSE,  30 * R_SECOND },
  { TEST_CONSENT_REPLAYED,  0,    TRUE,   TRUE,   30 * R_SECOND },
  { TEST_CONSENT_STRANGER,  0,    TRUE,   FALSE,  30 * R_SECOND },
  { TEST_CONSENT_FORGED,    0,    TRUE,   FALSE,  30 * R_SECOND },
  { TEST_CONSENT_GIVEN,     400,  TRUE,   FALSE,  30 * R_SECOND },
  { TEST_CONSENT_GIVEN,     403,  TRUE,   TRUE,   0 },
  { TEST_CONSENT_FORGED,    403,  TRUE,   FALSE,  30 * R_SECOND },
};

/* The peer has to respond at least every 30 seconds for the transport to go on sending to it
 * (RFC 7675 5.1), and can say that it has to stop (5.2). */
RTEST_LOOP (rrtcicetransport, consent, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_consents))
{
  TestConsentState st = { .peer = test_consents[__i].peer, .error = test_consents[__i].error };
  TestIceIdCtx * ctx = &st.ctx;
  TestIceStates told = { 0 };
  RClockTime start, first = 0;
  ruint8 msg[256];
  ruint requests, media;

  test_consent_connect (&st, test_consent_responder);
  r_assert_cmpint (r_rtc_ice_transport_set_on_state_change (ctx->ice, test_ice_state_changed, &told), ==, R_RTC_OK);
  start = r_clock_get_time (ctx->clock);
  while (r_rtc_ice_transport_get_state (ctx->ice) == R_RTC_ICE_STATE_CONNECTED &&
      r_clock_get_time (ctx->clock) - start < 300 * R_SECOND) {
    test_consent_send_media (&st, R_RTC_OK);
    test_consent_step (&st);
    if (st.requests == 1)
      first = st.asked;
  }
  r_assert_cmpuint (st.shortest, >=, 4 * R_SECOND);
  r_assert_cmpuint (st.longest, <=, 6 * R_SECOND);

  if (!test_consents[__i].lost) {
    r_assert_cmpint (r_rtc_ice_transport_get_state (ctx->ice), ==, R_RTC_ICE_STATE_CONNECTED);
    r_assert_cmpuint (st.shortest, <, st.longest);
    r_assert_cmpuint (told.count, ==, 0);
    r_assert_cmpuint (st.media, ==, st.requests);
  } else {
    r_assert_cmpuint (r_clock_get_time (ctx->clock) - (test_consents[__i].first ? first : start), ==,
        test_consents[__i].after);
    test_ice_id_run (ctx);
    r_assert_cmpuint (told.count, ==, 1);
    r_assert_cmpint (told.states[0], ==, R_RTC_ICE_STATE_FAILED);
    r_assert_cmpuint (r_clock_timeout_count (ctx->clock), ==, 0);
    test_consent_send_media (&st, R_RTC_WRONG_STATE);

    /* Neither a response that comes too late nor a check brings it back, but the latter has
     * its response. */
    requests = st.requests;
    media = st.media;
    st.peer = TEST_CONSENT_GIVEN;
    st.error = 0;
    test_ice_send (ctx->udp, ctx->addr, msg, test_consent_build (&st, msg, sizeof (msg), st.tid));
    test_send_check (ctx->udp, ctx->addr, "uf:peer", "password01234567");
    test_ice_id_run (ctx);
    r_assert_cmpuint (st.responses, ==, 1);
    r_assert_cmpuint (st.requests, ==, requests);
    r_assert_cmpuint (r_clock_timeout_count (ctx->clock), ==, 0);
    r_assert_cmpint (r_rtc_ice_transport_get_state (ctx->ice), ==, R_RTC_ICE_STATE_FAILED);
    test_consent_send_media (&st, R_RTC_WRONG_STATE);
    r_assert_cmpuint (st.media, ==, media);
  }

  test_consent_teardown (&st);
}
RTEST_END;

/* What is started when the peer is gone already would never be able to send. */
RTEST (rrtcicetransport, start_without_consent, RTEST_FAST | RTEST_SYSTEM)
{
  TestConsentState st = { .peer = TEST_CONSENT_SILENT };
  TestIceIdCtx * ctx = &st.ctx;

  test_consent_connect_full (&st, test_consent_responder, FALSE);
  while (r_rtc_ice_transport_get_state (ctx->ice) == R_RTC_ICE_STATE_CONNECTED)
    test_consent_step (&st);
  r_assert_cmpint (r_rtc_ice_transport_get_state (ctx->ice), ==, R_RTC_ICE_STATE_FAILED);

  r_assert_cmpptr ((ctx->raw = r_rtc_session_create_raw_transport (ctx->s, ctx->ice)), !=, NULL);
  r_assert_cmpint (r_rtc_crypto_transport_start (ctx->raw, ctx->loop), ==, R_RTC_WRONG_STATE);
  r_assert_cmpint (r_rtc_crypto_transport_get_state (ctx->raw), ==, R_RTC_CRYPTO_STATE_NEW);

  test_consent_teardown (&st);
}
RTEST_END;

static rboolean
test_ice_only_address (const RNetInterface * iface, const RSocketAddress * addr, rpointer user)
{
  (void) iface;
  return r_socket_address_is_equal (addr, user);
}

/* One with its scope that can be used, or NULL if there is none. */
static RSocketAddress *
test_ice_link_local_address (void)
{
  RPtrArray * ifaces;
  RSocketAddress * ret = NULL;
  RSocket * sock;
  ruint8 ip[16];
  rsize i, j;

  r_assert_cmpptr ((ifaces = r_net_query_interfaces ()), !=, NULL);
  for (i = 0; i < r_ptr_array_size (ifaces); i++) {
    RNetInterface * iface = r_ptr_array_get (ifaces, i);
    for (j = 0; j < r_ptr_array_size (iface->addrs) && ret == NULL; j++) {
      RNetInterfaceAddr * ia = r_ptr_array_get (iface->addrs, j);
      if ((iface->flags & R_NET_IFACE_UP) == 0 || !r_socket_address_ipv6_get_ip_bytes (ia->addr, ip) ||
          ip[0] != 0xfe || (ip[1] & 0xc0) != 0x80)
        continue;
      if ((sock = r_socket_new (R_SOCKET_FAMILY_IPV6, R_SOCKET_TYPE_DATAGRAM, R_SOCKET_PROTOCOL_UDP)) == NULL)
        continue;
      if (r_socket_bind (sock, ia->addr, TRUE) == R_SOCKET_OK)
        ret = r_socket_address_ref (ia->addr);
      r_socket_unref (sock);
    }
  }
  r_ptr_array_unref (ifaces);
  return ret;
}

static const rboolean test_ice_link_local[] = {
  FALSE,
#ifdef R_OS_LINUX   /* elsewhere it can't be sent to without its scope */
  TRUE,
#endif
};

/* Two transports give each other their consent, until one of them is gone. The scope of a
 * link-local address isn't signalled, but it is there when a packet comes from it. */
RTEST_LOOP (rrtcicetransport, consent_of_each_other, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_ice_link_local))
{
  static const rchar * const ufrag[] = { "ufa", "ufb" };
  static const rchar * const pwd[] = { "password0123456a", "password0123456b" };
  static const RRtcIceState states[] = {
    R_RTC_ICE_STATE_CHECKING, R_RTC_ICE_STATE_CONNECTED, R_RTC_ICE_STATE_FAILED
  };
  RPrng * prng;
  RClock * clock;
  REvLoop * loop;
  RRtcSession * s;
  RRtcIceTransport * ice[2];
  RRtcCryptoTransport * raw[2];
  TestDatagramObs obs[2] = { { 0 } };
  TestIceStates told[2] = { { .count = 0 } };
  RRtcIceCandidate * cand;
  RSocketAddress * local = NULL, * addr;
  RBuffer * buf;
  RClockTime start;
  ruint8 ip[16];
  rsize i;

  if (test_ice_link_local[__i] && (local = test_ice_link_local_address ()) == NULL)
    return;
  if (local == NULL)
    r_assert_cmpptr ((local = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);
  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_assert_cmpptr ((s = r_rtc_session_new (prng)), !=, NULL);
  for (i = 0; i < R_N_ELEMENTS (ice); i++) {
    r_assert_cmpptr ((ice[i] = r_rtc_session_create_ice_transport (s, ufrag[i], -1, pwd[i], -1)), !=, NULL);
    r_assert_cmpint (r_rtc_ice_transport_set_role (ice[i],
          i == 0 ? R_RTC_ICE_ROLE_CONTROLLING : R_RTC_ICE_ROLE_CONTROLLED), ==, R_RTC_OK);
    r_assert_cmpint (r_rtc_ice_transport_set_remote_credentials (ice[i], ufrag[1 - i], -1, pwd[1 - i], -1), ==, R_RTC_OK);
    r_assert_cmpint (r_rtc_ice_transport_gather_host_candidates (ice[i], test_ice_only_address, local), ==, R_RTC_OK);
    r_assert_cmpptr ((raw[i] = r_rtc_session_create_raw_transport (s, ice[i])), !=, NULL);
    r_assert_cmpint (r_rtc_crypto_transport_set_on_packet (raw[i], test_datagram_recv, &obs[i], NULL), ==, R_RTC_OK);
    r_assert_cmpint (r_rtc_ice_transport_set_on_state_change (ice[i], test_ice_state_changed, &told[i]), ==, R_RTC_OK);
    r_assert_cmpint (r_rtc_crypto_transport_start (raw[i], loop), ==, R_RTC_OK);
  }
  r_socket_address_unref (local);
  for (i = 0; i < R_N_ELEMENTS (ice); i++) {
    r_assert_cmpptr ((addr = r_rtc_ice_transport_get_local_address (ice[1 - i])), !=, NULL);
    if (r_socket_address_ipv6_get_ip_bytes (addr, ip)) {
      local = addr;
      r_assert_cmpptr ((addr = r_socket_address_ipv6_new_from_bytes (ip,
              r_socket_address_ipv6_get_port (local))), !=, NULL);
      r_assert (!r_socket_address_is_equal (addr, local));
      r_socket_address_unref (local);
    }
    r_assert_cmpptr ((cand = test_ice_host_candidate ("2", addr)), !=, NULL);
    r_assert_cmpint (r_rtc_ice_transport_add_remote_candidate (ice[i], cand), ==, R_RTC_OK);
    r_rtc_ice_candidate_unref (cand);
    r_socket_address_unref (addr);
  }

  while (r_clock_get_time (clock) < 300 * R_SECOND) {
    r_test_clock_update_time (clock, r_clock_first_timeout (clock));
    test_ice_run_hops (loop, 4);
  }
  r_assert_cmpptr ((buf = r_buffer_new_dup ("media", 5)), !=, NULL);
  for (i = 0; i < R_N_ELEMENTS (ice); i++) {
    r_assert_cmpint (r_rtc_ice_transport_get_state (ice[i]), ==, R_RTC_ICE_STATE_CONNECTED);
    r_assert_cmpint (r_rtc_crypto_transport_send (raw[i], buf), ==, R_RTC_OK);
  }
  r_buffer_unref (buf);
  test_ice_run_hops (loop, 4);
  for (i = 0; i < R_N_ELEMENTS (ice); i++)
    r_assert_cmpuint (obs[i].count, ==, 1);

  r_rtc_ice_transport_close (ice[0]);
  start = r_clock_get_time (clock);
  while (r_clock_timeout_count (clock) > 0) {
    r_test_clock_update_time (clock, r_clock_first_timeout (clock));
    test_ice_run_hops (loop, 4);
  }
  r_assert_cmpint (r_rtc_ice_transport_get_state (ice[1]), ==, R_RTC_ICE_STATE_FAILED);
  r_assert_cmpuint (r_clock_get_time (clock) - start, <=, 30 * R_SECOND);
  test_ice_run_hops (loop, 4);
  r_assert_cmpuint (told[0].count, ==, R_N_ELEMENTS (states) - 1);    /* that it's closed isn't told */
  r_assert_cmpuint (told[1].count, ==, R_N_ELEMENTS (states));
  for (i = 0; i < R_N_ELEMENTS (states); i++) {
    r_assert_cmpint (told[1].states[i], ==, states[i]);
    if (i < told[0].count)
      r_assert_cmpint (told[0].states[i], ==, states[i]);
  }

  r_rtc_ice_transport_close (ice[1]);
  test_ice_run_hops (loop, 4);
  for (i = 0; i < R_N_ELEMENTS (ice); i++) {
    r_rtc_crypto_transport_unref (raw[i]);
    r_rtc_ice_transport_unref (ice[i]);
  }
  r_rtc_session_unref (s);
  r_ev_loop_unref (loop);
  r_clock_unref (clock);
  r_prng_unref (prng);
}
RTEST_END;

static const struct {
  TestConsentPeer peer;
  ruint requests;           /* that have come when it has said so for the last time */
} test_consent_conflicts[] = {
  { TEST_CONSENT_GIVEN, 1 },
  { TEST_CONSENT_LATE, 3 },
};

/* A peer that has the same role by now says so, and gives its consent to the next request. It
 * can say so more than once for what was sent before we switched. */
RTEST_LOOP (rrtcicetransport, consent_role_conflict, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_consent_conflicts))
{
  TestConsentState st = { .peer = test_consent_conflicts[__i].peer, .error = 487 };
  TestIceIdCtx * ctx = &st.ctx;
  ruint64 tiebreaker;

  test_consent_connect (&st, test_consent_responder);
  while (st.requests == 0)
    test_consent_step (&st);
  r_assert (st.controlling);
  tiebreaker = st.tiebreaker;
  while (st.requests < test_consent_conflicts[__i].requests)
    test_consent_step (&st);
  st.error = 0;
  while (st.requests == test_consent_conflicts[__i].requests)
    test_consent_step (&st);
  r_assert (!st.controlling);
  r_assert_cmpuint (st.tiebreaker, !=, tiebreaker);
  r_assert_cmpint (r_rtc_ice_transport_get_state (ctx->ice), ==, R_RTC_ICE_STATE_CONNECTED);

  test_consent_teardown (&st);
}
RTEST_END;

/* Without an id there is no request, but the next one is on time. */
RTEST (rrtcicetransport, consent_failing_prng, RTEST_FAST | RTEST_SYSTEM)
{
  TestConsentState st = { .peer = TEST_CONSENT_GIVEN };
  TestIceIdCtx * ctx = &st.ctx;
  RClockTime start;

  test_consent_connect (&st, test_consent_responder);
  start = r_clock_get_time (ctx->clock);
  ctx->ids.every = 1;
  while (r_clock_get_time (ctx->clock) - start < 20 * R_SECOND)
    test_consent_step (&st);
  r_assert_cmpuint (ctx->ids.failed, >, 0);
  r_assert_cmpuint (st.requests, ==, 0);
  r_assert_cmpint (r_rtc_ice_transport_get_state (ctx->ice), ==, R_RTC_ICE_STATE_CONNECTED);

  ctx->ids.every = 0;
  test_consent_step (&st);
  r_assert_cmpuint (st.requests, ==, 1);
  while (r_clock_get_time (ctx->clock) - start < 40 * R_SECOND)
    test_consent_step (&st);
  r_assert_cmpint (r_rtc_ice_transport_get_state (ctx->ice), ==, R_RTC_ICE_STATE_CONNECTED);

  test_consent_teardown (&st);
}
RTEST_END;

#define TEST_STALE_PERMISSION   0x01
#define TEST_STALE_CHANNEL      0x02
#define TEST_STALE_REFRESH      0x04
#define TEST_STALE_ALL          0x07
/* The transport does so every 240 s, as the permissions last for this long. */
#define TEST_TURN_REFRESH       (300 * R_SECOND)

typedef struct {
  TestTurnChannelState chan;
  TestIceIdCtx ctx;
  ruint stale;              /* requests to answer with a 438, once each */
  rboolean unbound;         /* refuses to bind a channel */
  rboolean silent;          /* its peer doesn't respond to checks */
  rboolean twice;           /* adds a second, wrong attribute of each kind */
  ruint forged;             /* responses with another key to send before the real one */
  rboolean badkey;          /* signs the responses to Refresh and ChannelBind with another key */
  rboolean unasked;         /* what it sends doesn't respond to anything */
  ruint32 granted;          /* lifetime in the response to a Refresh */
  rboolean after;           /* and that comes after the integrity */
  RClockTime expires;       /* the allocation, if we are to know */
  ruint wrong;              /* requests using a wrong attribute */
  ruint nonces;
  ruint requests;
  ruint permissions;
  ruint indications;
  ruint media;
  ruint checks;
  ruint refreshes;
  rboolean released;
} TestTurnIdState;

/* A signed success response, or an error 4xx with a new nonce if @code is set. */
static void
test_turn_id_reply (TestTurnIdState * st, RSocketAddress * addr, const ruint8 * req,
    ruint8 code)
{
  RStunMsgCtx msg;
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
  RStunMethod method = r_stun_msg_type (req) & R_STUN_TYPE_METHOD_MASK;
  ruint8 out[256], key[16], errcode[] = { 0, 0, 4, code };
  rchar nonce[16];

  if (code != 0) {
    r_stun_msg_begin (&msg, out, sizeof (out), R_STUN_CLASS_ERROR_RESPONSE,
        method, r_stun_msg_transaction_id (req));
    tlv.type = R_STUN_ATTR_TYPE_ERROR_CODE; tlv.len = sizeof (errcode); tlv.value = errcode;
    r_stun_msg_add_attribute (&msg, &tlv);
    r_stun_msg_add_string (&msg, R_STUN_ATTR_TYPE_REALM, "rlib", -1);
    r_snprintf (nonce, sizeof (nonce), "nonce%u", ++st->nonces);
    if (!st->unasked)
      r_stun_msg_add_string (&msg, R_STUN_ATTR_TYPE_NONCE, nonce, -1);
    if (st->twice || st->unasked)
      r_stun_msg_add_string (&msg, R_STUN_ATTR_TYPE_NONCE, "wrong", -1);
  } else {
    test_turn_longterm_key (key);
    if (st->badkey)
      key[0] ^= 1;
    r_stun_msg_begin (&msg, out, sizeof (out), R_STUN_CLASS_SUCCESS_RESPONSE,
        method, r_stun_msg_transaction_id (req));
    if (st->granted != 0 && !st->after)
      r_stun_msg_add_lifetime (&msg, st->granted);
    r_stun_msg_add_message_integrity_short_cred (&msg, key, sizeof (key));
    if (st->granted != 0 && st->after)
      r_stun_msg_add_lifetime (&msg, st->granted);
  }
  test_ice_send (st->ctx.udp, addr, out, r_stun_msg_end (&msg, TRUE));
}

static void
test_turn_id_payload (TestTurnIdState * st, const ruint8 * data, rsize size)
{
  if (r_stun_is_valid_msg (data, size)) {
    test_id_check (&st->ctx.ids, data);
    st->checks++;
  } else {
    st->media++;
  }
}

/* The response to an Allocate request, with everything in it twice or not signed with the
 * key of the user. */
static void
test_turn_id_allocated (TestTurnIdState * st, RSocketAddress * addr, const ruint8 * req,
    rboolean forged)
{
  RStunMsgCtx msg;
  ruint8 out[256], key[16];
  RSocketAddress * wrong;

  r_assert_cmpptr ((wrong = r_socket_address_ipv4_new_from_string ("203.0.113.66", 6666)), !=, NULL);
  test_turn_longterm_key (key);
  if (forged)
    key[0] ^= 1;
  r_stun_msg_begin (&msg, out, sizeof (out), R_STUN_CLASS_SUCCESS_RESPONSE,
      R_STUN_METHOD_ALLOCATE, r_stun_msg_transaction_id (req));
  if (!forged)
    r_stun_msg_add_xor_address (&msg, R_STUN_ATTR_TYPE_XOR_RELAYED_ADDRESS, st->chan.relayed);
  r_stun_msg_add_xor_address (&msg, R_STUN_ATTR_TYPE_XOR_RELAYED_ADDRESS, wrong);
  r_stun_msg_add_message_integrity_short_cred (&msg, key, sizeof (key));
  test_ice_send (st->ctx.udp, addr, out, r_stun_msg_end (&msg, TRUE));
  r_socket_address_unref (wrong);
}

/* Checks the transaction id of everything it gets, also inside of what it is
 * to relay, and leaves most of the answering to test_turn_channel_responder. */
static void
test_turn_id_responder (rpointer data, RBuffer * buf, RSocketAddress * addr,
    REvUDP * udp)
{
  TestTurnIdState * st = data;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
  ruint stale = 0, lifetime = 0;
  rboolean relay = TRUE;

  if (!test_ice_id_accept (&st->ctx, addr))
    return;
  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));
  if (r_stun_is_channel_data (info.data, info.size)) {
    test_turn_id_payload (st, (const ruint8 *) info.data + 4,
        r_load_be16 ((const ruint8 *) info.data + 2));
  } else {
    r_assert (r_stun_is_valid_msg (info.data, info.size));
    test_id_check (&st->ctx.ids, info.data);
    r_assert (r_stun_attr_tlv_first (info.data, &tlv));
    do {
      if (tlv.type == R_STUN_ATTR_TYPE_DATA)
        test_turn_id_payload (st, tlv.value, tlv.len);
      else if (tlv.type == R_STUN_ATTR_TYPE_LIFETIME)
        lifetime = r_load_be32 (tlv.value);
      else if (tlv.type == R_STUN_ATTR_TYPE_NONCE && tlv.len == 5 &&
          r_memcmp (tlv.value, "wrong", 5) == 0)
        st->wrong++;
    } while (r_stun_attr_tlv_next (info.data, &tlv));

    if (r_stun_msg_is_indication (info.data)) {
      st->indications++;
    } else if (r_stun_msg_method_is_allocate (info.data) && st->twice) {
      st->requests++;
      if (test_turn_has_integrity (info.data))
        test_turn_id_allocated (st, addr, info.data, FALSE);
      else
        test_turn_id_reply (st, addr, info.data, 1);
      relay = FALSE;
    } else {
      st->requests++;
      if (r_stun_msg_method_is_create_permission (info.data)) {
        stale = TEST_STALE_PERMISSION;
        st->permissions++;
      } else if (r_stun_msg_method_is_channel_bind (info.data)) {
        stale = TEST_STALE_CHANNEL;
      } else if (r_stun_msg_method_is_refresh (info.data)) {
        stale = TEST_STALE_REFRESH;
        st->refreshes++;
        st->released = lifetime == 0;
        if (st->expires != 0)
          r_assert_cmpuint (r_clock_get_time (st->ctx.clock), <, st->expires);
        if (st->granted != 0 && !st->badkey && !st->after)
          st->expires = r_clock_get_time (st->ctx.clock) + st->granted * R_SECOND;
      }

      if (st->stale & stale) {
        st->stale &= ~stale;
        test_turn_id_reply (st, addr, info.data, 38);
        relay = FALSE;
      } else if (st->unbound && stale == TEST_STALE_CHANNEL) {
        test_turn_id_reply (st, addr, info.data, 3);
        relay = FALSE;
      } else if (stale == TEST_STALE_REFRESH || (stale == TEST_STALE_CHANNEL && st->badkey)) {
        test_turn_id_reply (st, addr, info.data, 0);
        relay = FALSE;
      }
    }
  }
  if (st->forged > 0 && r_stun_is_valid_msg (info.data, info.size) &&
      r_stun_msg_method_is_allocate (info.data) && test_turn_has_integrity (info.data)) {
    st->forged--;
    test_turn_id_allocated (st, addr, info.data, TRUE);
  }
  r_buffer_unmap (buf, &info);

  if (relay && !st->silent)
    test_turn_channel_responder (&st->chan, buf, addr, udp);
}

static void
test_turn_id_setup_full (TestTurnIdState * st, rboolean raw)
{
  test_ice_id_setup_full (&st->ctx, test_turn_id_responder, st, raw);
  r_assert_cmpptr ((st->chan.relayed =
        r_socket_address_ipv4_new_from_string ("203.0.113.1", 50000)), !=, NULL);
}

static void
test_turn_id_setup (TestTurnIdState * st)
{
  test_turn_id_setup_full (st, TRUE);
}

static void
test_turn_id_add_peer (TestTurnIdState * st)
{
  RSocketAddress * peer;

  /* TEST-NET, so only the relay path can work. */
  r_assert_cmpptr ((peer = r_socket_address_ipv4_new_from_string ("198.51.100.7", 3478)), !=, NULL);
  test_ice_id_add_remote (&st->ctx, peer);
  r_socket_address_unref (peer);
}

static void
test_turn_id_send_media (TestTurnIdState * st)
{
  RBuffer * buf;
  RRtcError res;
  rsize failed = st->ctx.ids.failed;

  r_assert_cmpptr ((buf = r_buffer_new_dup ("media", 5)), !=, NULL);
  /* An indication needs an id. */
  if ((res = r_rtc_crypto_transport_send (st->ctx.raw, buf)) != R_RTC_OK) {
    r_assert_cmpint (res, ==, R_RTC_IO_ERROR);
    r_assert_cmpuint (st->ctx.ids.failed, >, failed);
  }
  r_buffer_unref (buf);
}

/* Until the allocation has been refreshed. The peer is asked for its consent many times before
 * that. */
static void
test_turn_id_step (TestTurnIdState * st)
{
  RClockTime end = r_clock_get_time (st->ctx.clock) + TEST_TURN_REFRESH;

  while (r_clock_get_time (st->ctx.clock) < end)
    test_ice_id_step (&st->ctx);
}

static void
test_turn_id_teardown (TestTurnIdState * st)
{
  test_ice_id_teardown (&st->ctx);
  r_socket_address_unref (st->chan.relayed);
  if (st->chan.chanpeer != NULL)
    r_socket_address_unref (st->chan.chanpeer);
}

/* It takes up to 7 values to ask for the consent of the peer and send a packet. With as many
 * from one failure to the next it would always be the same one that fails. */
static const struct { ruint every, phase; } test_turn_failures[] = {
  { 11, 0 }, { 11, 1 }, { 11, 2 }, { 11, 3 }, { 11, 4 }, { 11, 5 }, { 11, 6 }, { 11, 7 },
  { 11, 8 }, { 11, 9 }, { 11, 10 }, { 13, 0 }, { 13, 1 }, { 13, 2 }, { 13, 3 }, { 13, 4 },
  { 13, 5 }, { 13, 6 }, { 13, 7 }, { 13, 8 }, { 13, 9 }, { 13, 10 }, { 13, 11 }, { 13, 12 },
};

/* Now and then an id can't be made, from the first request to the last refresh.
 * Between them, the iterations have that happen to every kind of message. */
RTEST_LOOP (rrtcicetransport, turn_failing_prng, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_turn_failures))
{
  TestTurnIdState st = { .requests = 0 };
  TestIceIdCtx * ctx = &st.ctx;
  ruint i, refreshes, binds, rx, media, checks;

  test_turn_id_setup (&st);

  ctx->ids.every = test_turn_failures[__i].every;
  ctx->ids.phase = test_turn_failures[__i].phase;
  r_assert_cmpint (r_rtc_ice_transport_gather_relay_candidates (ctx->ice,
        ctx->udpaddr, "user", "pass"), ==, R_RTC_OK);
  test_ice_id_run (ctx);
  for (i = 0; i < 12 && ctx->obs.count == 0; i++)
    test_ice_id_step (ctx);
  r_assert_cmpuint (ctx->obs.count, ==, 1);
  r_assert_cmpint (ctx->obs.type, ==, R_RTC_ICE_CANDIDATE_RELAY);

  st.stale = TEST_STALE_ALL;
  test_turn_id_add_peer (&st);
  for (i = 0; i < 20 &&
      r_rtc_ice_transport_get_state (ctx->ice) != R_RTC_ICE_STATE_CONNECTED; i++)
    test_ice_id_step (ctx);
  r_assert_cmpint (r_rtc_ice_transport_get_state (ctx->ice), ==, R_RTC_ICE_STATE_CONNECTED);

  for (i = 0; i < 6; i++) {
    st.stale = TEST_STALE_ALL;
    test_turn_id_send_media (&st);
    test_turn_id_step (&st);
  }
  r_assert_cmpuint (ctx->ids.failed, >, 10);

  /* With the generator working there is nothing left of the failures. */
  ctx->ids.every = 0;
  st.stale = 0;
  for (i = 0; i < 3; i++) {
    test_turn_id_send_media (&st);
    test_turn_id_step (&st);
  }
  refreshes = st.refreshes;
  binds = st.chan.channel_binds;
  rx = st.chan.channel_data_rx;
  media = st.media;
  checks = st.checks;
  test_turn_id_send_media (&st);
  for (i = 0; i < 5 && (st.refreshes == refreshes ||
        st.chan.channel_binds == binds || st.media == media); i++)
    test_turn_id_step (&st);
  r_assert_cmpuint (st.refreshes, >, refreshes);
  r_assert_cmpuint (st.chan.channel_binds, >, binds);
  r_assert_cmpuint (st.media, >, media);
  r_assert_cmpuint (st.chan.channel_data_rx - rx, ==, st.media - media + st.checks - checks);

  r_assert (!st.released);
  r_rtc_ice_transport_close (ctx->ice);
  for (i = 0; i < 5 && !st.released; i++)
    test_ice_id_run (ctx);
  r_assert (st.released);

  test_turn_id_teardown (&st);
}
RTEST_END;

RTEST (rrtcicetransport, turn_dead_prng, RTEST_FAST | RTEST_SYSTEM)
{
  static const ruint8 noid[R_STUN_TRANSACTION_ID_SIZE] = { 0 };
  TestTurnIdState st = { .requests = 0 };
  TestIceIdCtx * ctx = &st.ctx;
  ruint8 forged[R_STUN_HEADER_SIZE];
  RStunMsgCtx msg;
  RClockTime start;
  rsize timers;
  ruint i;

  test_turn_id_setup (&st);
  timers = r_clock_timeout_count (ctx->clock);

  /* Gives up when it would have on a server that doesn't answer. */
  ctx->ids.every = 1;
  start = r_clock_get_time (ctx->clock);
  r_assert_cmpint (r_rtc_ice_transport_gather_relay_candidates (ctx->ice,
        ctx->udpaddr, "user", "pass"), ==, R_RTC_OK);
  for (i = 0; i < 10 && r_clock_timeout_count (ctx->clock) > timers; i++)
    test_ice_id_step (ctx);
  r_assert_cmpuint (r_clock_timeout_count (ctx->clock), ==, timers);
  r_assert_cmpuint (r_clock_get_time (ctx->clock) - start, ==, 7 * 500 * R_MSECOND);

  /* A response that has no id either doesn't end the request. */
  r_assert_cmpint (r_rtc_ice_transport_gather_relay_candidates (ctx->ice,
        ctx->udpaddr, "user", "pass"), ==, R_RTC_OK);
  r_stun_msg_begin (&msg, forged, sizeof (forged), R_STUN_CLASS_REQUEST,
      R_STUN_METHOD_ALLOCATE, noid);
  r_stun_msg_end (&msg, FALSE);
  test_turn_id_reply (&st, ctx->addr, forged, 3);
  test_ice_id_run (ctx);
  r_assert_cmpuint (st.requests, ==, 0);
  ctx->ids.every = 0;
  for (i = 0; i < 12 && ctx->obs.count == 0; i++)
    test_ice_id_step (ctx);
  r_assert_cmpuint (ctx->obs.count, ==, 1);

  /* There are ids for the direct and the relayed check, but not for anything
   * that is needed to relay the latter. */
  st.requests = 0;
  ctx->ids.good = 4;
  ctx->ids.every = 1;
  test_turn_id_add_peer (&st);
  for (i = 0; i < 4; i++)
    test_ice_id_step (ctx);
  r_assert_cmpuint (ctx->ids.good, ==, 0);
  r_assert_cmpuint (st.requests, ==, 0);
  r_assert_cmpuint (st.indications, ==, 0);

  /* The permission and channel are asked for as if for the first time. */
  ctx->ids.every = 0;
  for (i = 0; i < 10 &&
      r_rtc_ice_transport_get_state (ctx->ice) != R_RTC_ICE_STATE_CONNECTED; i++)
    test_ice_id_step (ctx);
  r_assert_cmpint (r_rtc_ice_transport_get_state (ctx->ice), ==, R_RTC_ICE_STATE_CONNECTED);
  r_assert_cmpuint (st.permissions, ==, 1);
  r_assert_cmpuint (st.chan.channel_binds, ==, 1);
  r_assert_cmpuint (st.chan.channel, ==, R_STUN_CHANNEL_NUMBER_MIN);

  /* Not being able to release the allocation doesn't keep it from closing. */
  st.requests = 0;
  ctx->ids.every = 1;
  r_assert_cmpint (r_rtc_ice_transport_close (ctx->ice), ==, R_RTC_OK);
  test_ice_id_run (ctx);
  r_assert_cmpuint (st.requests, ==, 0);

  test_turn_id_teardown (&st);
}
RTEST_END;

/* Nothing is left running on a closed transport, and nothing can be started. */
static void
test_ice_id_assert_closed (TestIceIdCtx * ctx)
{
  RSocketAddress * lo;
  RRtcIceCandidate * cand;
  RBuffer * buf;

  r_assert_cmpint (r_rtc_ice_transport_get_state (ctx->ice), ==, R_RTC_ICE_STATE_CLOSED);
  r_assert_cmpptr (r_rtc_ice_transport_get_local_address (ctx->ice), ==, NULL);
  r_assert_cmpuint (r_clock_timeout_count (ctx->clock), ==, 0);

  r_assert_cmpptr ((lo = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);
  r_assert_cmpptr ((cand = test_ice_host_candidate ("3", lo)), !=, NULL);
  r_assert_cmpptr ((buf = r_buffer_new_dup ("media", 5)), !=, NULL);
  r_assert_cmpint (r_rtc_crypto_transport_send (ctx->raw, buf), ==, R_RTC_WRONG_STATE);
  r_assert_cmpint (r_rtc_ice_transport_add_remote_candidate (ctx->ice, cand), ==, R_RTC_WRONG_STATE);
  r_assert_cmpint (r_rtc_ice_transport_add_local_host_candidate (ctx->ice, cand), ==, R_RTC_WRONG_STATE);
  r_assert_cmpint (r_rtc_ice_transport_add_local_host_candidate_mapped (ctx->ice,
        cand, lo), ==, R_RTC_WRONG_STATE);
  r_assert_cmpint (r_rtc_ice_transport_gather_host_candidates (ctx->ice,
        test_ice_only_loopback, NULL), ==, R_RTC_WRONG_STATE);
  r_assert_cmpint (r_rtc_ice_transport_gather_srflx_candidates (ctx->ice,
        ctx->udpaddr), ==, R_RTC_WRONG_STATE);
  r_assert_cmpint (r_rtc_ice_transport_gather_relay_candidates (ctx->ice,
        ctx->udpaddr, "user", "pass"), ==, R_RTC_WRONG_STATE);
  r_assert_cmpint (r_rtc_ice_transport_start (ctx->ice, ctx->loop), ==, R_RTC_WRONG_STATE);
  r_buffer_unref (buf);
  r_rtc_ice_candidate_unref (cand);
  r_socket_address_unref (lo);

  r_assert_cmpptr (r_rtc_ice_transport_get_local_address (ctx->ice), ==, NULL);
  r_assert_cmpuint (r_clock_timeout_count (ctx->clock), ==, 0);
}

static void
test_ice_silent_recv (rpointer data, RBuffer * buf, RSocketAddress * addr, REvUDP * udp)
{
  TestSrflxIdState * st = data;
  (void) buf;
  (void) udp;

  if (test_ice_id_accept (&st->ctx, addr))
    st->requests++;
}

typedef enum {
  TEST_ICE_WAIT_NONE,
  TEST_ICE_WAIT_CHECK,
  TEST_ICE_WAIT_STUN,
  TEST_ICE_WAIT_TURN,
} TestIceWait;

static const TestIceWait test_ice_waits[] = {
  TEST_ICE_WAIT_NONE, TEST_ICE_WAIT_CHECK, TEST_ICE_WAIT_STUN, TEST_ICE_WAIT_TURN
};

/* Closed before a check is sent, or while it waits for a response to a check, or from
 * a STUN or a TURN server. */
RTEST_LOOP (rrtcicetransport, close_while_waiting, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_ice_waits))
{
  TestSrflxIdState st = { .requests = 0 };
  TestIceIdCtx * ctx = &st.ctx;
  ruint i;

  test_ice_id_setup (ctx, test_ice_silent_recv, &st);
  if (test_ice_waits[__i] == TEST_ICE_WAIT_STUN) {
    r_assert_cmpint (r_rtc_ice_transport_gather_srflx_candidates (ctx->ice,
          ctx->udpaddr), ==, R_RTC_OK);
  } else if (test_ice_waits[__i] == TEST_ICE_WAIT_TURN) {
    r_assert_cmpint (r_rtc_ice_transport_gather_relay_candidates (ctx->ice,
          ctx->udpaddr, "user", "pass"), ==, R_RTC_OK);
  } else {
    test_ice_id_add_remote (ctx, ctx->udpaddr);
    if (test_ice_waits[__i] == TEST_ICE_WAIT_CHECK)
      test_ice_id_step (ctx);
  }
  test_ice_id_run (ctx);
  r_assert_cmpuint (st.requests, ==, test_ice_waits[__i] != TEST_ICE_WAIT_NONE ? 1 : 0);
  r_assert_cmpuint (r_clock_timeout_count (ctx->clock), ==, 1);

  r_assert_cmpint (r_rtc_ice_transport_close (ctx->ice), ==, R_RTC_OK);
  test_ice_id_assert_closed (ctx);
  for (i = 0; i < 3; i++) {
    r_test_clock_update_time (ctx->clock, r_clock_get_time (ctx->clock) + R_SECOND);
    test_ice_id_run (ctx);
  }
  r_assert_cmpuint (st.requests, ==, test_ice_waits[__i] != TEST_ICE_WAIT_NONE ? 1 : 0);

  test_ice_id_teardown (ctx);
}
RTEST_END;

RTEST (rrtcicetransport, close_before_start, RTEST_FAST | RTEST_SYSTEM)
{
  RPrng * prng;
  REvLoop * loop;
  RRtcSession * s;
  RRtcIceTransport * ice;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((s = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((ice = r_rtc_session_create_ice_transport (s,
          R_STR_WITH_SIZE_ARGS ("uf"), R_STR_WITH_SIZE_ARGS ("password01234567"))), !=, NULL);
  r_assert_cmpint (r_rtc_ice_transport_gather_host_candidates (ice,
        test_ice_only_loopback, NULL), ==, R_RTC_OK);

  r_assert_cmpint (r_rtc_ice_transport_close (ice), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_start (ice, loop), ==, R_RTC_WRONG_STATE);
  r_assert_cmpint (r_rtc_ice_transport_get_state (ice), ==, R_RTC_ICE_STATE_CLOSED);
  r_assert_cmpptr (r_rtc_ice_transport_get_local_address (ice), ==, NULL);

  r_rtc_ice_transport_unref (ice);
  r_rtc_session_unref (s);
  r_ev_loop_unref (loop);
  r_prng_unref (prng);
}
RTEST_END;

static const struct {
  RRtcIceProtocol proto;
  RSocketType type;
  RSocketProtocol sockproto;
} test_ice_protos[] = {
  { R_RTC_ICE_PROTO_UDP, R_SOCKET_TYPE_DATAGRAM, R_SOCKET_PROTOCOL_UDP },
#if !(defined (R_OS_WIN32) && defined (R_EV_USE_RPOLL))
  { R_RTC_ICE_PROTO_TCP, R_SOCKET_TYPE_STREAM, R_SOCKET_PROTOCOL_TCP },
#endif
};

/* Dropped without a close, with a datagram or a connection that it hasn't seen. */
RTEST_LOOP (rrtcicetransport, unref_without_close, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_ice_protos))
{
  RPrng * prng;
  REvLoop * loop;
  RRtcSession * s;
  RRtcIceTransport * ice;
  RRtcIceCandidate * cand;
  RSocketAddress * lo, * addr;
  RSocket * peer;
  rsize sent;
  ruint i, outstanding;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((s = r_rtc_session_new (prng)), !=, NULL);
  r_assert_cmpptr ((ice = r_rtc_session_create_ice_transport (s,
          R_STR_WITH_SIZE_ARGS ("uf"), R_STR_WITH_SIZE_ARGS ("password01234567"))), !=, NULL);
  r_assert_cmpptr ((lo = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);
  r_assert_cmpptr ((cand = r_rtc_ice_candidate_new_full ("1", -1, TEST_ICE_HOST_PRI,
          R_RTC_ICE_COMPONENT_RTP, test_ice_protos[__i].proto, lo,
          R_RTC_ICE_CANDIDATE_HOST)), !=, NULL);
  if (test_ice_protos[__i].proto == R_RTC_ICE_PROTO_TCP)
    r_rtc_ice_candidate_add_ext (cand, R_STR_WITH_SIZE_ARGS ("tcptype"),
        R_STR_WITH_SIZE_ARGS ("passive"));
  r_assert_cmpint (r_rtc_ice_transport_add_local_host_candidate (ice, cand), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_start (ice, loop), ==, R_RTC_OK);
  r_assert_cmpptr ((addr = r_rtc_ice_transport_get_local_address (ice)), !=, NULL);
  for (i = 0; i < 4; i++)
    r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);

  r_assert_cmpptr ((peer = r_socket_new (R_SOCKET_FAMILY_IPV4,
          test_ice_protos[__i].type, test_ice_protos[__i].sockproto)), !=, NULL);
  r_assert (r_socket_set_blocking (peer, TRUE));
  if (test_ice_protos[__i].proto == R_RTC_ICE_PROTO_TCP)
    r_assert_cmpint (r_socket_connect (peer, addr), ==, R_SOCKET_OK);
  else
    r_assert_cmpint (r_socket_send_to (peer, addr, (const ruint8 *) "media", 5, &sent), ==, R_SOCKET_OK);

  r_rtc_ice_transport_unref (ice);
  r_rtc_session_unref (s);
  for (i = 0, outstanding = 1; i < 1000 && outstanding > 0; i++)
    outstanding = r_ev_loop_run (loop, R_EV_LOOP_RUN_NOWAIT);
  r_assert_cmpuint (outstanding, ==, 0);

  r_socket_close (peer);
  r_socket_unref (peer);
  r_socket_address_unref (addr);
  r_socket_address_unref (lo);
  r_rtc_ice_candidate_unref (cand);
  r_ev_loop_unref (loop);
  r_prng_unref (prng);
}
RTEST_END;

static void
test_ice_relay_connect (TestTurnIdState * st)
{
  TestIceIdCtx * ctx = &st->ctx;
  ruint i;

  r_assert_cmpint (r_rtc_ice_transport_gather_relay_candidates (ctx->ice,
        ctx->udpaddr, "user", "pass"), ==, R_RTC_OK);
  test_ice_id_run (ctx);
  test_turn_id_add_peer (st);
  for (i = 0; i < 10 &&
      r_rtc_ice_transport_get_state (ctx->ice) != R_RTC_ICE_STATE_CONNECTED; i++)
    test_ice_id_step (ctx);
  r_assert_cmpint (r_rtc_ice_transport_get_state (ctx->ice), ==, R_RTC_ICE_STATE_CONNECTED);
  r_assert_cmpuint (st->chan.channel_binds, ==, st->unbound || st->badkey ? 0 : 1);
}

/* The link-local ones are mapped, as not every machine has such an address. */
static const struct {
  const rchar * local, * bind, * remote;
  rboolean paired;
} test_ice_families[] = {
  { "127.0.0.1",  "127.0.0.1",  "127.0.0.1",    TRUE },
  { "127.0.0.1",  "127.0.0.1",  "::1",          FALSE },
  { "::1",        "::1",        "127.0.0.1",    FALSE },
  { "::1",        "::1",        "::1",          TRUE },
  { "::1",        "::1",        "fe80::1",      FALSE },
  { "fe80::2",    "::1",        "fe80::1",      TRUE },
  { "fe80::2",    "::1",        "::1",          FALSE },
  { "febf::2",    "::1",        "fe80::1",      TRUE },
  { "fec0::2",    "::1",        "fe80::1",      FALSE },
};

static RSocketAddress *
test_ice_address (const rchar * ip, ruint16 port)
{
  RSocketAddress * ret = r_strchr (ip, ':') != NULL ?
      r_socket_address_ipv6_new_from_string (ip, port) : r_socket_address_ipv4_new_from_string (ip, port);

  r_assert_cmpptr (ret, !=, NULL);
  return ret;
}

/* Checks are only sent to addresses that can be reached from the local one, and only these are
 * dialed, whichever of the two candidates comes first. */
RTEST_LOOP (rrtcicetransport, pairs_of_a_family, RTEST_FAST | RTEST_SYSTEM, 0, 4 * R_N_ELEMENTS (test_ice_families))
{
  const rsize idx = __i / 4;
  const rboolean remote_first = __i % 2, tcp = __i / 2 % 2;
  RPrng * prng;
  RClock * clock;
  REvLoop * loop;
  RRtcSession * s;
  RRtcIceTransport * ice;
  RRtcIceCandidate * cand;
  RSocketAddress * local, * bind, * remote;
  RSocket * sock;
  RSocketStatus res;

  local = test_ice_address (test_ice_families[idx].local, 0);
  bind = test_ice_address (test_ice_families[idx].bind, 0);
  remote = test_ice_address (test_ice_families[idx].remote, 9);
  /* Not every machine has IPv6. */
  if ((sock = r_socket_new (r_socket_address_get_family (bind), R_SOCKET_TYPE_DATAGRAM,
          R_SOCKET_PROTOCOL_UDP)) != NULL) {
    res = r_socket_bind (sock, bind, TRUE);
    r_socket_unref (sock);
  } else {
    res = R_SOCKET_NOT_SUPPORTED;
  }

  if (res == R_SOCKET_OK) {
    r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
    r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
    r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
    r_assert_cmpptr ((s = r_rtc_session_new (prng)), !=, NULL);
    r_assert_cmpptr ((ice = r_rtc_session_create_ice_transport (s,
            R_STR_WITH_SIZE_ARGS ("uf"), R_STR_WITH_SIZE_ARGS ("password01234567"))), !=, NULL);
    r_assert_cmpint (r_rtc_ice_transport_set_remote_credentials (ice,
            R_STR_WITH_SIZE_ARGS ("peer"), R_STR_WITH_SIZE_ARGS (TEST_RELAY_REMOTE_PWD)), ==, R_RTC_OK);
    cand = tcp ? test_ice_tcp_candidate ("1", local, "active") : test_ice_host_candidate ("1", local);
    r_assert_cmpptr (cand, !=, NULL);
    r_assert_cmpint (r_rtc_ice_transport_add_local_host_candidate_mapped (ice, cand, bind), ==, R_RTC_OK);
    r_rtc_ice_candidate_unref (cand);

    if (!remote_first)
      r_assert_cmpint (r_rtc_ice_transport_start (ice, loop), ==, R_RTC_OK);
    cand = tcp ? test_ice_tcp_candidate ("2", remote, "passive") : test_ice_host_candidate ("2", remote);
    r_assert_cmpptr (cand, !=, NULL);
    r_assert_cmpint (r_rtc_ice_transport_add_remote_candidate (ice, cand), ==, R_RTC_OK);
    r_rtc_ice_candidate_unref (cand);
    if (remote_first)
      r_assert_cmpint (r_rtc_ice_transport_start (ice, loop), ==, R_RTC_OK);

    /* Only a pair has something to wait for. A peer can refuse to be dialed at once. */
    if (tcp)
      r_assert_cmpint (r_rtc_ice_transport_get_state (ice) != R_RTC_ICE_STATE_NEW, ==, test_ice_families[idx].paired);
    else
      r_assert_cmpuint (r_clock_timeout_count (clock), ==, test_ice_families[idx].paired ? 1 : 0);

    r_rtc_ice_transport_close (ice);
    test_ice_run_hops (loop, 4);
    r_rtc_ice_transport_unref (ice);
    r_rtc_session_unref (s);
    r_ev_loop_unref (loop);
    r_clock_unref (clock);
    r_prng_unref (prng);
  }

  r_socket_address_unref (local);
  r_socket_address_unref (bind);
  r_socket_address_unref (remote);
}
RTEST_END;

/* A relay refuses to send to a peer of another address family than that of what it gave us
 * (RFC 8656 10.2). */
RTEST (rrtcicetransport, relay_of_another_family, RTEST_FAST | RTEST_SYSTEM)
{
  TestTurnIdState st = { .stale = 0 };
  TestIceIdCtx * ctx = &st.ctx;
  RSocketAddress * peer;

  test_turn_id_setup (&st);
  r_assert_cmpint (r_rtc_ice_transport_gather_relay_candidates (ctx->ice,
        ctx->udpaddr, "user", "pass"), ==, R_RTC_OK);
  test_ice_id_run (ctx);
  r_assert_cmpuint (ctx->obs.count, ==, 1);
  peer = test_ice_address ("2001:db8::7", 3478);
  test_ice_id_add_remote (ctx, peer);
  r_socket_address_unref (peer);
  test_turn_id_step (&st);
  r_assert_cmpuint (st.permissions, ==, 0);

  test_turn_id_teardown (&st);
}
RTEST_END;

static const rboolean test_ice_relay_unbound[] = { FALSE, TRUE };

/* What the relay is to pass on has 16 bits for its length, with a channel or without. */
RTEST_LOOP (rrtcicetransport, relayed_send_too_large, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_ice_relay_unbound))
{
  static ruint8 data[0xffff + 1];
  TestTurnIdState st = { .unbound = test_ice_relay_unbound[__i] };
  TestIceIdCtx * ctx = &st.ctx;
  RBuffer * buf;
  ruint indications;

  test_turn_id_setup (&st);
  test_ice_relay_connect (&st);
  indications = st.indications;

  r_assert_cmpptr ((buf = r_buffer_new_dup (data, sizeof (data))), !=, NULL);
  r_assert_cmpint (r_rtc_crypto_transport_send (ctx->raw, buf), ==, R_RTC_IO_ERROR);
  r_buffer_unref (buf);

  test_turn_id_send_media (&st);
  test_ice_id_run (ctx);
  r_assert_cmpuint (st.media, ==, 1);
  r_assert_cmpuint (st.indications - indications, ==, test_ice_relay_unbound[__i] ? 1 : 0);

  test_turn_id_teardown (&st);
}
RTEST_END;

/* The first attribute of a kind counts, and the others are ignored (RFC 8489 14). */
RTEST (rrtcicetransport, turn_attributes_twice, RTEST_FAST | RTEST_SYSTEM)
{
  TestTurnIdState st = { .twice = TRUE };
  TestIceIdCtx * ctx = &st.ctx;
  ruint i;

  test_turn_id_setup (&st);
  test_ice_relay_connect (&st);
  r_assert_cmpuint (ctx->obs.count, ==, 1);
  r_assert (r_socket_address_is_equal (ctx->obs.addr, st.chan.relayed));
  st.stale = TEST_STALE_ALL;
  for (i = 0; i < 12 && st.stale != 0; i++) {
    test_turn_id_send_media (&st);
    test_turn_id_step (&st);
  }
  r_assert_cmpuint (st.stale, ==, 0);
  test_turn_id_step (&st);
  r_assert_cmpuint (st.nonces, >, 3);
  r_assert_cmpuint (st.wrong, ==, 0);

  test_turn_id_teardown (&st);
}
RTEST_END;

/* The relay keeps responding, but the peer doesn't. */
RTEST (rrtcicetransport, relayed_consent, RTEST_FAST | RTEST_SYSTEM)
{
  TestTurnIdState st = { .requests = 0 };
  TestIceIdCtx * ctx = &st.ctx;
  RClockTime start;
  ruint checks;

  test_turn_id_setup (&st);
  test_ice_relay_connect (&st);
  test_turn_id_step (&st);
  r_assert_cmpint (r_rtc_ice_transport_get_state (ctx->ice), ==, R_RTC_ICE_STATE_CONNECTED);

  st.silent = TRUE;
  checks = st.checks;
  start = r_clock_get_time (ctx->clock);
  while (r_rtc_ice_transport_get_state (ctx->ice) == R_RTC_ICE_STATE_CONNECTED &&
      r_clock_get_time (ctx->clock) - start < 60 * R_SECOND)
    test_ice_id_step (ctx);
  r_assert_cmpint (r_rtc_ice_transport_get_state (ctx->ice), ==, R_RTC_ICE_STATE_FAILED);
  r_assert_cmpuint (r_clock_get_time (ctx->clock) - start, <=, 30 * R_SECOND);
  r_assert_cmpuint (r_clock_get_time (ctx->clock) - start, >, 20 * R_SECOND);
  r_assert_cmpuint (st.checks - checks, >=, 4);

  test_turn_id_teardown (&st);
}
RTEST_END;

/* A response that isn't signed by the server doesn't end the request (RFC 8489 9.2.5). */
RTEST (rrtcicetransport, turn_forged_response, RTEST_FAST | RTEST_SYSTEM)
{
  TestTurnIdState st = { .forged = 1 };

  test_turn_id_setup (&st);
  test_ice_relay_connect (&st);
  r_assert_cmpuint (st.forged, ==, 0);
  r_assert_cmpuint (st.ctx.obs.count, ==, 1);
  r_assert (r_socket_address_is_equal (st.ctx.obs.addr, st.chan.relayed));

  test_turn_id_teardown (&st);
}
RTEST_END;

static const struct {
  rboolean badkey;
  rboolean after;
} test_turn_grants[] = {
  { FALSE, FALSE },
  { TRUE, FALSE },
  { FALSE, TRUE },
};

/* Nor does it count for a Refresh or a ChannelBind. A short lifetime has us refresh more often. */
RTEST_LOOP (rrtcicetransport, turn_forged_control_response, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_turn_grants))
{
  TestTurnIdState st = { .badkey = test_turn_grants[__i].badkey, .after = test_turn_grants[__i].after, .granted = 20 };
  ruint i, indications;

  test_turn_id_setup (&st);
  test_ice_relay_connect (&st);
  for (i = 0; i < 3; i++)
    test_turn_id_step (&st);
  if (st.badkey || st.after)
    r_assert_cmpuint (st.refreshes, ==, 3);
  else
    r_assert_cmpuint (st.refreshes, >, 10);

  indications = st.indications;
  test_turn_id_send_media (&st);
  test_ice_id_run (&st.ctx);
  r_assert_cmpuint (st.media, ==, 1);
  r_assert_cmpuint (st.indications - indications, ==, st.badkey ? 1 : 0);

  test_turn_id_teardown (&st);
}
RTEST_END;

static const RStunMethod test_turn_controls[] = {
  R_STUN_METHOD_REFRESH, R_STUN_METHOD_CREATE_PERMISSION, R_STUN_METHOD_CHANNEL_BIND
};

/* Nor does one to a request that we haven't made. */
RTEST_LOOP (rrtcicetransport, turn_unasked_response, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_turn_controls))
{
  static const ruint8 tid[R_STUN_TRANSACTION_ID_SIZE] = { 0 };
  static const ruint8 codes[] = { 38, 0 };
  TestTurnIdState st = { .requests = 0 };
  TestIceIdCtx * ctx = &st.ctx;
  RStunMsgCtx msg;
  ruint8 req[64];
  ruint i, requests;

  test_turn_id_setup (&st);
  test_ice_relay_connect (&st);
  test_ice_id_run (ctx);
  requests = st.requests;

  r_stun_msg_begin (&msg, req, sizeof (req), R_STUN_CLASS_REQUEST, test_turn_controls[__i], tid);
  r_stun_msg_end (&msg, FALSE);
  st.unasked = TRUE;
  st.granted = 20;
  for (i = 0; i < R_N_ELEMENTS (codes); i++)
    test_turn_id_reply (&st, ctx->addr, req, codes[i]);
  test_ice_id_run (ctx);
  r_assert_cmpuint (st.requests, ==, requests);

  st.unasked = FALSE;
  st.granted = 0;
  for (i = 0; i < 3; i++)
    test_turn_id_step (&st);
  r_assert_cmpuint (st.refreshes, ==, 3);
  r_assert_cmpuint (st.wrong, ==, 0);

  test_turn_id_teardown (&st);
}
RTEST_END;

static void
test_turn_oom_responder (rpointer data, RBuffer * buf, RSocketAddress * addr, REvUDP * udp)
{
  rpointer thread = test_ice_oom_suspend ();

  test_turn_id_responder (data, buf, addr, udp);
  r_tss_set (&r_test_oom_armed, thread);
}

static void
test_srflx_oom_responder (rpointer data, RBuffer * buf, RSocketAddress * addr, REvUDP * udp)
{
  rpointer thread = test_ice_oom_suspend ();

  test_srflx_id_responder (data, buf, addr, udp);
  r_tss_set (&r_test_oom_armed, thread);
}

static void
test_ice_oom_gather_relay (TestIceIdCtx * ctx)
{
  RRtcError err;

  while ((err = r_rtc_ice_transport_gather_relay_candidates (ctx->ice,
          ctx->udpaddr, "user", "pass")) != R_RTC_OK)
    r_assert_cmpint (err, ==, R_RTC_OOM);
}

static void
test_ice_oom_add_peer (TestIceIdCtx * ctx, RRtcIceCandidate * cand)
{
  RRtcError err;

  while ((err = r_rtc_ice_transport_add_remote_candidate (ctx->ice, cand)) != R_RTC_OK)
    r_assert_cmpint (err, ==, R_RTC_OOM);
}

static const struct {
  rboolean peerfirst;     /* it is known before there is a relay candidate */
  ruint oommax;
} test_ice_relay_ooms[] = {
  { FALSE, 1 }, { FALSE, 8 }, { TRUE, 1 }, { TRUE, 8 }
};

/* Whatever there is no memory for on the way, the transport gets to its peer once there is. */
RTEST_LOOP (rrtcicetransport, relay_out_of_memory, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_ice_relay_ooms))
{
  RSocketAddress * peer;
  RRtcIceCandidate * cand;
  ruint i, n = 0, failed;

  r_assert_cmpptr ((peer = r_socket_address_ipv4_new_from_string ("198.51.100.7", 3478)), !=, NULL);
  r_assert_cmpptr ((cand = test_ice_host_candidate ("2", peer)), !=, NULL);

  r_test_oom_install ();
  r_test_oom_max = test_ice_relay_ooms[__i].oommax;
  do {
    TestTurnIdState st = { .requests = 0 };
    TestIceIdCtx * ctx = &st.ctx;

    test_ice_id_setup_full (ctx, test_turn_oom_responder, &st, TRUE);
    r_assert_cmpptr ((st.chan.relayed =
          r_socket_address_ipv4_new_from_string ("203.0.113.1", 50000)), !=, NULL);

    r_test_oom_arm (n++);
    if (test_ice_relay_ooms[__i].peerfirst)
      test_ice_oom_add_peer (ctx, cand);
    test_ice_oom_gather_relay (ctx);
    if (!test_ice_relay_ooms[__i].peerfirst)
      test_ice_oom_add_peer (ctx, cand);
    for (i = 0; i < 40 &&
        r_rtc_ice_transport_get_state (ctx->ice) != R_RTC_ICE_STATE_CONNECTED; i++)
      test_ice_id_step (ctx);
    failed = r_test_oom_disarm ();
    r_assert_cmpint (r_rtc_ice_transport_get_state (ctx->ice), ==, R_RTC_ICE_STATE_CONNECTED);
    r_assert_cmpuint (ctx->obs.count, ==, 1);
    r_assert (r_socket_address_is_equal (ctx->obs.addr, st.chan.relayed));

    test_turn_id_send_media (&st);
    test_ice_id_run (ctx);
    /* A socket that had no memory waits before it tries to receive again. If that isn't the one
     * the media goes to, it is closed while it waits. */
    while (st.media == 0)
      test_ice_id_step (ctx);
    r_assert_cmpuint (st.media, ==, 1);

    r_rtc_ice_transport_close (ctx->ice);
    test_ice_id_assert_closed (ctx);
    test_turn_id_teardown (&st);
  } while (failed > 0);
  r_test_oom_uninstall ();
  r_assert_cmpuint (n, >, 50);

  r_rtc_ice_candidate_unref (cand);
  r_socket_address_unref (peer);
}
RTEST_END;

/* A request that isn't sent seven times is given up. */
static const ruint test_ice_oommax[] = { 1, 6 };

RTEST_LOOP (rrtcicetransport, srflx_out_of_memory, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_ice_oommax))
{
  RRtcError err;
  rsize timers;
  ruint i, n = 0, failed;

  r_test_oom_install ();
  r_test_oom_max = test_ice_oommax[__i];
  do {
    TestSrflxIdState st = { .requests = 0 };
    TestIceIdCtx * ctx = &st.ctx;

    test_ice_id_setup (ctx, test_srflx_oom_responder, &st);
    timers = r_clock_timeout_count (ctx->clock);
    r_test_oom_arm (n++);
    while ((err = r_rtc_ice_transport_gather_srflx_candidates (ctx->ice, ctx->udpaddr)) != R_RTC_OK)
      r_assert_cmpint (err, ==, R_RTC_OOM);
    for (i = 0; i < 20 && ctx->obs.count == 0; i++)
      test_ice_id_step (ctx);
    failed = r_test_oom_disarm ();
    test_ice_id_step (ctx);
    r_assert_cmpuint (ctx->obs.count, ==, 1);
    r_assert_cmpint (ctx->obs.type, ==, R_RTC_ICE_CANDIDATE_SRFLX);
    r_assert (r_socket_address_is_equal (ctx->obs.addr, ctx->addr));
    r_assert_cmpuint (r_clock_timeout_count (ctx->clock), ==, timers);
    test_ice_id_teardown (ctx);
  } while (failed > 0);
  r_test_oom_uninstall ();
  r_assert_cmpuint (n, >, 10);
}
RTEST_END;

static void
test_consent_oom_responder (rpointer data, RBuffer * buf, RSocketAddress * addr, REvUDP * udp)
{
  rpointer thread = test_ice_oom_suspend ();

  test_consent_responder (data, buf, addr, udp);
  r_tss_set (&r_test_oom_armed, thread);
}

/* A request that there is no memory for is like one that is lost. */
RTEST (rrtcicetransport, consent_out_of_memory, RTEST_FAST | RTEST_SYSTEM)
{
  TestConsentState st = { .peer = TEST_CONSENT_GIVEN };
  TestIceIdCtx * ctx = &st.ctx;
  ruint requests, n = 0, failed;

  test_consent_connect (&st, test_consent_oom_responder);
  r_test_oom_install ();
  r_test_oom_max = 1;
  do {
    r_test_oom_arm (n++);
    test_consent_step (&st);
    failed = r_test_oom_disarm ();
    requests = st.requests;
    while (st.requests == requests)
      test_consent_step (&st);
    r_assert_cmpint (r_rtc_ice_transport_get_state (ctx->ice), ==, R_RTC_ICE_STATE_CONNECTED);
  } while (failed > 0);
  r_test_oom_uninstall ();
  r_assert_cmpuint (n, >, 3);

  test_consent_teardown (&st);
}
RTEST_END;

/* The old credentials are used until both of the new ones are there. */
RTEST (rrtcicetransport, credentials_out_of_memory, RTEST_FAST | RTEST_SYSTEM)
{
  TestTurnIdState st = { .requests = 0 };
  RRtcError err;
  ruint n = 0, failed;

  test_turn_id_setup (&st);
  r_test_oom_install ();
  r_test_oom_max = 1;
  do {
    r_test_oom_arm (n);
    err = r_rtc_ice_transport_set_remote_credentials (st.ctx.ice,
        R_STR_WITH_SIZE_ARGS ("other"), R_STR_WITH_SIZE_ARGS ("anotherpwd012345"));
    failed = r_test_oom_disarm ();
    r_assert_cmpint (err, ==, failed > 0 ? R_RTC_OOM : R_RTC_OK);
  } while (failed > 0 && ++n < 2);
  r_test_oom_uninstall ();
  r_assert_cmpuint (n, ==, 2);

  test_ice_relay_connect (&st);
  test_turn_id_teardown (&st);
}
RTEST_END;

typedef struct {
  RPrng * prng;
  REvLoop * loop;
  RRtcSession * s;
  RRtcIceTransport * ice;
  RSocketAddress * lo;
} TestIceHostCtx;

static void
test_ice_host_setup (TestIceHostCtx * ctx)
{
  r_assert_cmpptr ((ctx->prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((ctx->loop = r_ev_loop_new ()), !=, NULL);
  r_assert_cmpptr ((ctx->s = r_rtc_session_new (ctx->prng)), !=, NULL);
  r_assert_cmpptr ((ctx->ice = r_rtc_session_create_ice_transport (ctx->s,
          R_STR_WITH_SIZE_ARGS ("uf"), R_STR_WITH_SIZE_ARGS ("password01234567"))), !=, NULL);
  r_assert_cmpptr ((ctx->lo = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);
}

static void
test_ice_host_teardown (TestIceHostCtx * ctx)
{
  ruint i;

  r_rtc_ice_transport_close (ctx->ice);
  for (i = 0; i < 4; i++)
    r_ev_loop_run (ctx->loop, R_EV_LOOP_RUN_NOWAIT);
  r_socket_address_unref (ctx->lo);
  r_rtc_ice_transport_unref (ctx->ice);
  r_rtc_session_unref (ctx->s);
  r_ev_loop_unref (ctx->loop);
  r_prng_unref (ctx->prng);
}

#ifdef R_OS_LINUX
static ruint
test_ice_count_sockets (void)
{
  struct stat st;
  ruint ret = 0;
  int fd;

  for (fd = 0; fd < 256; fd++) {
    if (fstat (fd, &st) == 0 && S_ISSOCK (st.st_mode))
      ret++;
  }
  return ret;
}

/* Every one of the candidates gets a socket when the transport starts, and none of them has
 * it any longer when it is closed. */
RTEST_LOOP (rrtcicetransport, host_candidate_sockets, RTEST_FAST | RTEST_SYSTEM, 1, 25)
{
  TestIceHostCtx ctx;
  RRtcIceCandidate * cand;
  ruint before;
  rsize i;

  test_ice_host_setup (&ctx);
  before = test_ice_count_sockets ();
  for (i = 0; i < __i; i++) {
    r_assert_cmpptr ((cand = test_ice_host_candidate ("1", ctx.lo)), !=, NULL);
    r_assert_cmpint (r_rtc_ice_transport_add_local_host_candidate (ctx.ice, cand), ==, R_RTC_OK);
    r_rtc_ice_candidate_unref (cand);
  }
  r_assert_cmpint (r_rtc_ice_transport_start (ctx.ice, ctx.loop), ==, R_RTC_OK);
  r_assert_cmpuint (test_ice_count_sockets () - before, ==, __i);

  r_rtc_ice_transport_close (ctx.ice);
  for (i = 0; i < 4; i++)
    r_ev_loop_run (ctx.loop, R_EV_LOOP_RUN_NOWAIT);
  r_assert_cmpuint (test_ice_count_sockets (), ==, before);
  test_ice_host_teardown (&ctx);
}
RTEST_END;
#endif

static RRtcError
test_ice_host_add (TestIceHostCtx * ctx, RRtcIceCandidate * cand, rboolean mapped)
{
  return mapped ? r_rtc_ice_transport_add_local_host_candidate_mapped (ctx->ice, cand, ctx->lo) :
    r_rtc_ice_transport_add_local_host_candidate (ctx->ice, cand);
}

static const struct {
  rboolean started;
  rboolean mapped;
} test_ice_host_ooms[] = {
  { FALSE, FALSE }, { FALSE, TRUE }, { TRUE, FALSE }, { TRUE, TRUE }
};

/* A host candidate that there is no memory for isn't added, so that it can be later. */
RTEST_LOOP (rrtcicetransport, host_candidate_out_of_memory, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_ice_host_ooms))
{
  TestIceHostCtx ctx;
  RRtcIceCandidate * cand;
  RSocketAddress * advertised, * local;
  RRtcError err;
  ruint n = 0, failed, count;

  r_assert_cmpptr ((advertised = r_socket_address_ipv4_new_from_string ("192.0.2.1", 9999)), !=, NULL);
  r_test_oom_install ();
  r_test_oom_max = 1;
  do {
    count = 0;
    test_ice_host_setup (&ctx);
    r_rtc_ice_transport_set_on_local_candidate (ctx.ice, test_ice_count_candidate, &count);
    r_assert_cmpptr ((cand = test_ice_host_candidate ("1",
            test_ice_host_ooms[__i].mapped ? advertised : ctx.lo)), !=, NULL);
    if (test_ice_host_ooms[__i].started)
      r_assert_cmpint (r_rtc_ice_transport_start (ctx.ice, ctx.loop), ==, R_RTC_OK);

    r_test_oom_arm (n++);
    err = test_ice_host_add (&ctx, cand, test_ice_host_ooms[__i].mapped);
    failed = r_test_oom_disarm ();
    /* The log does without. */
    if (err != R_RTC_OK || failed == 0)
      r_assert_cmpint (err, ==, failed > 0 ? R_RTC_OOM : R_RTC_OK);
    if (err != R_RTC_OK)
      r_assert_cmpint (test_ice_host_add (&ctx, cand, test_ice_host_ooms[__i].mapped), ==, R_RTC_OK);

    if (!test_ice_host_ooms[__i].started)
      r_assert_cmpint (r_rtc_ice_transport_start (ctx.ice, ctx.loop), ==, R_RTC_OK);
    r_assert_cmpptr ((local = r_rtc_ice_transport_get_local_address (ctx.ice)), !=, NULL);
    r_socket_address_unref (local);
    r_rtc_ice_candidate_unref (cand);
    test_ice_host_teardown (&ctx);
  } while (failed > 0);
  r_test_oom_uninstall ();

  r_socket_address_unref (advertised);
}
RTEST_END;

RTEST (rrtcicetransport, close_relayed, RTEST_FAST | RTEST_SYSTEM)
{
  TestTurnIdState st = { .requests = 0 };
  TestIceIdCtx * ctx = &st.ctx;
  ruint requests;

  test_turn_id_setup (&st);
  test_ice_relay_connect (&st);

  /* What was sent before the close still gets there. */
  test_turn_id_send_media (&st);
  r_assert_cmpint (r_rtc_ice_transport_close (ctx->ice), ==, R_RTC_OK);
  test_ice_id_assert_closed (ctx);
  test_ice_id_run (ctx);
  r_assert_cmpuint (st.media, ==, 1);
  r_assert (st.released);

  /* The allocation is released only once. */
  requests = st.requests;
  r_assert_cmpint (r_rtc_ice_transport_close (ctx->ice), ==, R_RTC_OK);
  test_ice_id_run (ctx);
  r_assert_cmpuint (st.requests, ==, requests);

  test_turn_id_teardown (&st);
}
RTEST_END;

/* Nobody closes the transport, but the allocation isn't left on the server. */
RTEST (rrtcicetransport, unref_relayed_without_close, RTEST_FAST | RTEST_SYSTEM)
{
  TestTurnIdState st = { .requests = 0 };
  TestIceIdCtx * ctx = &st.ctx;

  test_turn_id_setup_full (&st, FALSE);
  test_ice_relay_connect (&st);
  test_ice_id_drop (ctx);
  test_ice_id_run (ctx);
  r_assert (st.released);

  test_turn_id_teardown (&st);
}
RTEST_END;

static void
test_ice_close_on_candidate (rpointer data, RRtcIceTransport * ice,
    RRtcIceCandidate * candidate)
{
  test_srflx_on_candidate (data, ice, candidate);
  r_assert_cmpint (r_rtc_ice_transport_close (ice), ==, R_RTC_OK);
}

RTEST (rrtcicetransport, close_on_srflx_candidate, RTEST_FAST | RTEST_SYSTEM)
{
  TestSrflxIdState st = { .requests = 0 };
  TestIceIdCtx * ctx = &st.ctx;

  test_ice_id_setup (ctx, test_srflx_id_responder, &st);
  r_rtc_ice_transport_set_on_local_candidate (ctx->ice, test_ice_close_on_candidate, &ctx->obs);
  r_assert_cmpint (r_rtc_ice_transport_gather_srflx_candidates (ctx->ice,
        ctx->udpaddr), ==, R_RTC_OK);
  test_ice_id_run (ctx);
  r_assert_cmpuint (ctx->obs.count, ==, 1);
  test_ice_id_assert_closed (ctx);

  test_ice_id_teardown (ctx);
}
RTEST_END;

RTEST (rrtcicetransport, close_on_relay_candidate, RTEST_FAST | RTEST_SYSTEM)
{
  TestTurnIdState st = { .requests = 0 };
  TestIceIdCtx * ctx = &st.ctx;

  test_turn_id_setup (&st);
  test_turn_id_add_peer (&st);
  r_rtc_ice_transport_set_on_local_candidate (ctx->ice, test_ice_close_on_candidate, &ctx->obs);
  r_assert_cmpint (r_rtc_ice_transport_gather_relay_candidates (ctx->ice,
        ctx->udpaddr, "user", "pass"), ==, R_RTC_OK);
  test_ice_id_run (ctx);
  r_assert_cmpuint (ctx->obs.count, ==, 1);
  test_ice_id_assert_closed (ctx);

  /* The allocation behind the candidate is not left on the server. */
  test_ice_id_run (ctx);
  r_assert (st.released);

  test_turn_id_teardown (&st);
}
RTEST_END;

typedef struct {
  RRtcIceTransport * ice;
  ruint count;
} TestIceCloser;

static void
test_ice_close_on_packet (rpointer data, RBuffer * buf, rpointer ctx)
{
  TestIceCloser * c = data;
  (void) buf;
  (void) ctx;

  c->count++;
  r_assert_cmpint (r_rtc_ice_transport_close (c->ice), ==, R_RTC_OK);
}

RTEST (rrtcicetransport, close_on_relayed_packet, RTEST_FAST | RTEST_SYSTEM)
{
  TestTurnIdState st = { .requests = 0 };
  TestIceIdCtx * ctx = &st.ctx;
  TestIceCloser closer = { NULL, 0 };
  ruint i;

  test_turn_id_setup (&st);
  test_ice_relay_connect (&st);

  closer.ice = ctx->ice;
  r_assert_cmpint (r_rtc_crypto_transport_set_on_packet (ctx->raw,
        test_ice_close_on_packet, &closer, NULL), ==, R_RTC_OK);
  for (i = 0; i < 2; i++)
    test_send_channel_data (ctx->udp, ctx->addr, st.chan.channel, (const ruint8 *) "media", 5);
  test_ice_id_run (ctx);
  r_assert_cmpuint (closer.count, ==, 1);
  test_ice_id_assert_closed (ctx);
  r_assert (st.released);

  test_turn_id_teardown (&st);
}
RTEST_END;

static void
test_ice_id_drop_on_candidate (rpointer data, RRtcIceTransport * ice,
    RRtcIceCandidate * candidate)
{
  TestIceIdCtx * ctx = data;

  test_srflx_on_candidate (&ctx->obs, ice, candidate);
  test_ice_id_drop (ctx);
}

static void
test_ice_id_drop_on_packet (rpointer data, RBuffer * buf, rpointer crypto)
{
  TestIceIdCtx * ctx = data;
  (void) buf;
  (void) crypto;

  r_assert_cmpptr (ctx->ice, !=, NULL);
  test_ice_id_drop (ctx);
}

/* A callback may also drop the last reference. */
RTEST (rrtcicetransport, unref_on_srflx_candidate, RTEST_FAST | RTEST_SYSTEM)
{
  TestSrflxIdState st = { .requests = 0 };
  TestIceIdCtx * ctx = &st.ctx;

  test_ice_id_setup (ctx, test_srflx_id_responder, &st);
  r_rtc_ice_transport_set_on_local_candidate (ctx->ice, test_ice_id_drop_on_candidate, ctx);
  r_assert_cmpint (r_rtc_ice_transport_gather_srflx_candidates (ctx->ice,
        ctx->udpaddr), ==, R_RTC_OK);
  test_ice_id_run (ctx);
  r_assert_cmpuint (ctx->obs.count, ==, 1);
  r_assert_cmpptr (ctx->ice, ==, NULL);

  test_ice_id_teardown (ctx);
}
RTEST_END;

RTEST (rrtcicetransport, unref_on_relay_candidate, RTEST_FAST | RTEST_SYSTEM)
{
  TestTurnIdState st = { .requests = 0 };
  TestIceIdCtx * ctx = &st.ctx;

  test_turn_id_setup (&st);
  r_rtc_ice_transport_set_on_local_candidate (ctx->ice, test_ice_id_drop_on_candidate, ctx);
  r_assert_cmpint (r_rtc_ice_transport_gather_relay_candidates (ctx->ice,
        ctx->udpaddr, "user", "pass"), ==, R_RTC_OK);
  test_ice_id_run (ctx);
  test_ice_id_run (ctx);
  r_assert_cmpuint (ctx->obs.count, ==, 1);
  r_assert_cmpptr (ctx->ice, ==, NULL);
  r_assert (st.released);

  test_turn_id_teardown (&st);
}
RTEST_END;

RTEST (rrtcicetransport, unref_on_relayed_packet, RTEST_FAST | RTEST_SYSTEM)
{
  TestTurnIdState st = { .requests = 0 };
  TestIceIdCtx * ctx = &st.ctx;
  ruint i;

  test_turn_id_setup (&st);
  test_ice_relay_connect (&st);
  r_assert_cmpint (r_rtc_crypto_transport_set_on_packet (ctx->raw,
        test_ice_id_drop_on_packet, ctx, NULL), ==, R_RTC_OK);
  for (i = 0; i < 2; i++)
    test_send_channel_data (ctx->udp, ctx->addr, st.chan.channel, (const ruint8 *) "media", 5);
  test_ice_id_run (ctx);
  r_assert_cmpptr (ctx->ice, ==, NULL);
  r_assert (st.released);

  test_turn_id_teardown (&st);
}
RTEST_END;

static const rboolean test_ice_relayed[] = { FALSE, TRUE };

/* Anyone can send a packet to a transport that has no crypto transport to take it. */
RTEST_LOOP (rrtcicetransport, packet_for_nobody, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_ice_relayed))
{
  TestTurnIdState st = { .requests = 0 };
  TestIceIdCtx * ctx = &st.ctx;

  test_turn_id_setup_full (&st, FALSE);
  if (test_ice_relayed[__i]) {
    test_ice_relay_connect (&st);
    test_send_channel_data (ctx->udp, ctx->addr, st.chan.channel, (const ruint8 *) "media", 5);
  } else {
    test_ice_send (ctx->udp, ctx->addr, (const ruint8 *) "media", 5);
  }
  test_ice_id_run (ctx);
  r_assert_cmpint (r_rtc_ice_transport_get_state (ctx->ice), ==,
      test_ice_relayed[__i] ? R_RTC_ICE_STATE_CONNECTED : R_RTC_ICE_STATE_CHECKING);

  test_turn_id_teardown (&st);
}
RTEST_END;

typedef struct {
  TestIceIdCtx ctx;
  REvUDP * other;           /* the peer has two sockets, and responds from one of them */
  REvUDP * from;
  ruint error, after;       /* codes ahead of the integrity and behind it, if not 0 */
  rboolean silent;          /* it doesn't respond by itself */
  ruint8 tid[R_STUN_TRANSACTION_ID_SIZE];   /* of the last request */
  ruint requests;
  ruint responses;
  ruint media;
} TestIcePeer;

static void
test_ice_peer_respond (TestIcePeer * peer, const ruint8 * tid)
{
  RStunMsgCtx msg;
  ruint8 resp[256];

  r_stun_msg_begin (&msg, resp, sizeof (resp), peer->error != 0 ? R_STUN_CLASS_ERROR_RESPONSE :
      R_STUN_CLASS_SUCCESS_RESPONSE, R_STUN_METHOD_BINDING, tid);
  if (peer->error != 0)
    r_stun_msg_add_error_code (&msg, peer->error, NULL);
  else
    r_stun_msg_add_xor_address (&msg, R_STUN_ATTR_TYPE_XOR_MAPPED_ADDRESS, peer->ctx.addr);
  r_stun_msg_add_message_integrity_short_cred (&msg, R_STR_WITH_SIZE_ARGS (TEST_RELAY_REMOTE_PWD));
  if (peer->after != 0)
    r_stun_msg_add_error_code (&msg, peer->after, NULL);
  test_ice_send (peer->from, peer->ctx.addr, resp, r_stun_msg_end (&msg, TRUE));
}

static void
test_ice_peer_recv (rpointer data, RBuffer * buf, RSocketAddress * addr, REvUDP * udp)
{
  TestIcePeer * peer = data;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  (void) udp;

  if (!test_ice_id_accept (&peer->ctx, addr))
    return;
  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));
  if (!r_stun_is_valid_msg (info.data, info.size)) {
    peer->media++;
  } else if (!r_stun_msg_is_request (info.data)) {
    peer->responses++;
  } else {
    peer->requests++;
    r_memcpy (peer->tid, r_stun_msg_transaction_id (info.data), sizeof (peer->tid));
    if (!peer->silent)
      test_ice_peer_respond (peer, peer->tid);
  }
  r_buffer_unmap (buf, &info);
}

/* The transport is controlled, as the peer sends checks of its own. */
static void
test_ice_peer_setup (TestIcePeer * peer)
{
  TestIceIdCtx * ctx = &peer->ctx;
  RSocketAddress * lo;

  r_memset (peer, 0, sizeof (*peer));
  test_ice_id_setup (ctx, test_ice_peer_recv, peer);
  r_assert_cmpint (r_rtc_ice_transport_set_role (ctx->ice, R_RTC_ICE_ROLE_CONTROLLED), ==, R_RTC_OK);
  r_assert_cmpptr ((lo = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);
  r_assert_cmpptr ((peer->other = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, ctx->loop)), !=, NULL);
  r_assert (r_ev_udp_bind (peer->other, lo, FALSE));
  r_assert (r_ev_udp_recv_start (peer->other, NULL, test_ice_peer_recv, peer, NULL));
  r_socket_address_unref (lo);
  peer->from = ctx->udp;
}

static void
test_ice_peer_teardown (TestIcePeer * peer)
{
  r_ev_udp_recv_stop (peer->other);
  test_ice_id_run (&peer->ctx);
  r_ev_udp_unref (peer->other);
  test_ice_id_teardown (&peer->ctx);
}

/* As the peer with a check, which can nominate the pair. */
static void
test_ice_peer_check (TestIcePeer * peer, REvUDP * from, rboolean nominate)
{
  static const ruint8 tid[R_STUN_TRANSACTION_ID_SIZE] = { 1 };
  ruint8 msg[256];

  test_ice_send (from, peer->ctx.addr, msg, test_build_check (msg, sizeof (msg), tid,
        "uf:peer", "password01234567", nominate));
}

static void
test_ice_peer_step_until (TestIcePeer * peer, RRtcIceState state)
{
  ruint i;

  for (i = 0; i < 16 && r_rtc_ice_transport_get_state (peer->ctx.ice) != state; i++)
    test_ice_id_step (&peer->ctx);
  r_assert_cmpint (r_rtc_ice_transport_get_state (peer->ctx.ice), ==, state);
}

/* A peer that responds from another address than the one it was asked at isn't connected to at
 * the latter. It is at the former, once it has sent a check from there. */
RTEST (rrtcicetransport, check_response_from_other_address, RTEST_FAST | RTEST_SYSTEM)
{
  TestIcePeer peer;
  RBuffer * buf;

  test_ice_peer_setup (&peer);
  peer.from = peer.other;
  test_ice_id_add_remote (&peer.ctx, peer.ctx.udpaddr);
  test_ice_peer_step_until (&peer, R_RTC_ICE_STATE_FAILED);
  r_assert_cmpuint (peer.requests, ==, 1);

  test_ice_peer_check (&peer, peer.other, TRUE);
  test_ice_peer_step_until (&peer, R_RTC_ICE_STATE_CONNECTED);
  r_assert_cmpptr ((buf = r_buffer_new_dup ("media", 5)), !=, NULL);
  r_ev_udp_recv_stop (peer.ctx.udp);
  r_assert_cmpint (r_rtc_crypto_transport_send (peer.ctx.raw, buf), ==, R_RTC_OK);
  test_ice_id_run (&peer.ctx);
  r_assert_cmpuint (peer.media, ==, 1);
  r_buffer_unref (buf);

  test_ice_peer_teardown (&peer);
}
RTEST_END;

/* Both are controlling. The peer has the higher tie-breaker, which its check says before its
 * response to ours does. */
RTEST (rrtcicetransport, role_conflict_twice, RTEST_FAST | RTEST_SYSTEM)
{
  static const ruint8 tid[R_STUN_TRANSACTION_ID_SIZE] = { 1 };
  TestIcePeer peer;
  TestIceIdCtx * ctx = &peer.ctx;
  RStunMsgCtx msg;
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
  ruint8 data[256], tiebreaker[8];

  test_ice_peer_setup (&peer);
  r_assert_cmpint (r_rtc_ice_transport_set_role (ctx->ice, R_RTC_ICE_ROLE_CONTROLLING), ==, R_RTC_OK);
  peer.silent = TRUE;
  test_ice_id_add_remote (ctx, ctx->udpaddr);
  test_ice_id_step (ctx);
  r_assert_cmpuint (peer.requests, ==, 1);

  r_memset (tiebreaker, 0xff, sizeof (tiebreaker));
  r_stun_msg_begin (&msg, data, sizeof (data), R_STUN_CLASS_REQUEST, R_STUN_METHOD_BINDING, tid);
  r_stun_msg_add_string (&msg, R_STUN_ATTR_TYPE_USERNAME, "uf:peer", -1);
  tlv.type = R_STUN_ATTR_TYPE_ICE_CONTROLLING;
  tlv.len = sizeof (tiebreaker);
  tlv.value = tiebreaker;
  r_stun_msg_add_attribute (&msg, &tlv);
  r_stun_msg_add_message_integrity_short_cred (&msg, R_STR_WITH_SIZE_ARGS ("password01234567"));
  test_ice_send (ctx->udp, ctx->addr, data, r_stun_msg_end (&msg, TRUE));
  test_ice_id_run (ctx);
  r_assert_cmpuint (peer.responses, ==, 1);
  r_assert_cmpint (r_rtc_ice_transport_get_role (ctx->ice), ==, R_RTC_ICE_ROLE_CONTROLLED);

  peer.error = 487;
  test_ice_peer_respond (&peer, peer.tid);
  peer.error = 0;
  peer.silent = FALSE;
  test_ice_id_run (ctx);
  r_assert_cmpint (r_rtc_ice_transport_get_role (ctx->ice), ==, R_RTC_ICE_ROLE_CONTROLLED);
  r_assert_cmpuint (peer.requests, ==, 2);
  test_ice_peer_check (&peer, ctx->udp, TRUE);
  test_ice_peer_step_until (&peer, R_RTC_ICE_STATE_CONNECTED);

  test_ice_peer_teardown (&peer);
}
RTEST_END;

/* A peer that sends checks from more and more ports is ignored at some point, but not where it
 * is known from. */
RTEST (rrtcicetransport, peer_with_many_ports, RTEST_FAST | RTEST_SYSTEM)
{
  TestIcePeer peer;
  TestIceIdCtx * ctx = &peer.ctx;
  RSocketAddress * lo;
  REvUDP * udp[110];        /* open until the end, so that each has a port of its own */
  rsize i;

  test_ice_peer_setup (&peer);
  test_ice_peer_check (&peer, ctx->udp, FALSE);
  r_assert_cmpptr ((lo = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);
  for (i = 0; i < R_N_ELEMENTS (udp); i++) {
    r_assert_cmpptr ((udp[i] = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, ctx->loop)), !=, NULL);
    r_assert (r_ev_udp_bind (udp[i], lo, FALSE));
    r_assert (r_ev_udp_recv_start (udp[i], NULL, test_ice_peer_recv, &peer, NULL));
    test_ice_peer_check (&peer, udp[i], FALSE);
    test_ice_id_run (ctx);
  }
  r_socket_address_unref (lo);
  r_assert_cmpuint (peer.responses, ==, 100);

  test_ice_peer_check (&peer, ctx->udp, TRUE);
  test_ice_peer_step_until (&peer, R_RTC_ICE_STATE_CONNECTED);
  r_assert_cmpuint (peer.responses, ==, 101);
  for (i = 0; i < R_N_ELEMENTS (udp); i++)
    r_ev_udp_recv_stop (udp[i]);
  test_ice_id_run (ctx);
  for (i = 0; i < R_N_ELEMENTS (udp); i++)
    r_ev_udp_unref (udp[i]);
  test_ice_peer_teardown (&peer);
}
RTEST_END;

/* Anyone can add something after the integrity, so that counts for nothing. */
RTEST (rrtcicetransport, attributes_after_integrity, RTEST_FAST | RTEST_SYSTEM)
{
  static const ruint8 tid[R_STUN_TRANSACTION_ID_SIZE] = { 1 };
  TestIcePeer peer;
  TestIceIdCtx * ctx = &peer.ctx;
  RStunMsgCtx msg;
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
  ruint8 data[256];

  /* That it nominates the pair */
  test_ice_peer_setup (&peer);
  r_stun_msg_begin (&msg, data, sizeof (data), R_STUN_CLASS_REQUEST, R_STUN_METHOD_BINDING, tid);
  r_stun_msg_add_string (&msg, R_STUN_ATTR_TYPE_USERNAME, "uf:peer", -1);
  r_stun_msg_add_message_integrity_short_cred (&msg, R_STR_WITH_SIZE_ARGS ("password01234567"));
  tlv.type = R_STUN_ATTR_TYPE_USE_CANDIDATE;
  r_stun_msg_add_attribute (&msg, &tlv);
  test_ice_send (ctx->udp, ctx->addr, data, r_stun_msg_end (&msg, TRUE));
  test_ice_id_run (ctx);
  test_ice_id_step (ctx);
  r_assert_cmpuint (peer.responses, ==, 1);
  r_assert_cmpuint (peer.requests, ==, 1);
  r_assert_cmpint (r_rtc_ice_transport_get_state (ctx->ice), ==, R_RTC_ICE_STATE_CHECKING);
  test_ice_peer_check (&peer, ctx->udp, TRUE);
  test_ice_peer_step_until (&peer, R_RTC_ICE_STATE_CONNECTED);
  test_ice_peer_teardown (&peer);

  /* That it has the same role, and wants another check */
  test_ice_peer_setup (&peer);
  peer.error = 400;
  peer.after = 487;
  test_ice_id_add_remote (ctx, ctx->udpaddr);
  test_ice_peer_step_until (&peer, R_RTC_ICE_STATE_FAILED);
  r_assert_cmpuint (peer.requests, ==, 1);
  r_assert_cmpint (r_rtc_ice_transport_get_role (ctx->ice), ==, R_RTC_ICE_ROLE_CONTROLLED);
  test_ice_peer_teardown (&peer);
}
RTEST_END;

/* Only what comes from the peer is passed on: from one of its candidates, or from where it has
 * sent a check. */
RTEST (rrtcicetransport, packet_from_stranger, RTEST_FAST | RTEST_SYSTEM)
{
  TestSrflxIdState st = { .requests = 0 };
  TestIceIdCtx * ctx = &st.ctx;
  TestDatagramObs obs = { 0 };
  RSocketAddress * lo, * addr;
  REvUDP * other;

  test_ice_id_setup (ctx, test_ice_silent_recv, &st);
  r_assert_cmpint (r_rtc_ice_transport_set_role (ctx->ice, R_RTC_ICE_ROLE_CONTROLLED), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_crypto_transport_set_on_packet (ctx->raw, test_datagram_recv, &obs, NULL), ==, R_RTC_OK);
  r_assert_cmpptr ((lo = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);
  r_assert_cmpptr ((other = r_ev_udp_new (R_SOCKET_FAMILY_IPV4, ctx->loop)), !=, NULL);
  r_assert (r_ev_udp_bind (other, lo, FALSE));
  r_socket_address_unref (lo);

  test_ice_send (ctx->udp, ctx->addr, (const ruint8 *) "media", 5);
  test_ice_id_run (ctx);
  r_assert_cmpuint (obs.count, ==, 0);
  test_send_check (ctx->udp, ctx->addr, "uf:peer", "password01234567");
  test_ice_send (ctx->udp, ctx->addr, (const ruint8 *) "media", 5);
  test_ice_id_run (ctx);
  r_assert_cmpuint (obs.count, ==, 1);

  test_send_check (other, ctx->addr, "uf:peer", "wrong");
  test_ice_send (other, ctx->addr, (const ruint8 *) "media", 5);
  test_ice_id_run (ctx);
  r_assert_cmpuint (obs.count, ==, 1);
  r_assert_cmpptr ((addr = r_ev_udp_get_local_address (other)), !=, NULL);
  test_ice_id_add_remote (ctx, addr);
  test_ice_send (other, ctx->addr, (const ruint8 *) "media", 5);
  test_ice_id_run (ctx);
  r_assert_cmpuint (obs.count, ==, 2);

  r_socket_address_unref (addr);
  r_ev_udp_unref (other);
  test_ice_id_teardown (ctx);
}
RTEST_END;

/* The relay passes on what comes from @peer. */
static void
test_turn_id_send_from (TestTurnIdState * st, const RSocketAddress * peer)
{
  static const ruint8 tid[R_STUN_TRANSACTION_ID_SIZE] = { 0 };
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
  RStunMsgCtx msg;
  ruint8 out[128];

  r_stun_msg_begin (&msg, out, sizeof (out), R_STUN_CLASS_INDICATION, R_STUN_METHOD_DATA, tid);
  r_stun_msg_add_xor_address (&msg, R_STUN_ATTR_TYPE_XOR_PEER_ADDRESS, peer);
  tlv.type = R_STUN_ATTR_TYPE_DATA;
  tlv.len = 5;
  tlv.value = (const ruint8 *) "media";
  r_stun_msg_add_attribute (&msg, &tlv);
  test_ice_send (st->ctx.udp, st->ctx.addr, out, r_stun_msg_end (&msg, TRUE));
}

/* The relay's permission is for all ports of an address. */
RTEST (rrtcicetransport, relayed_packet_from_stranger, RTEST_FAST | RTEST_SYSTEM)
{
  TestTurnIdState st = { .requests = 0 };
  TestIceIdCtx * ctx = &st.ctx;
  TestDatagramObs obs = { 0 };
  RSocketAddress * peer, * other;

  test_turn_id_setup (&st);
  r_assert_cmpint (r_rtc_crypto_transport_set_on_packet (ctx->raw, test_datagram_recv, &obs, NULL), ==, R_RTC_OK);
  test_ice_relay_connect (&st);
  r_assert_cmpptr ((peer = r_socket_address_ipv4_new_from_string ("198.51.100.7", 3478)), !=, NULL);
  r_assert_cmpptr ((other = r_socket_address_ipv4_new_from_string ("198.51.100.7", 3479)), !=, NULL);

  test_turn_id_send_from (&st, other);
  test_ice_id_run (ctx);
  r_assert_cmpuint (obs.count, ==, 0);
  test_turn_id_send_from (&st, peer);
  test_ice_id_run (ctx);
  r_assert_cmpuint (obs.count, ==, 1);

  r_socket_address_unref (peer);
  r_socket_address_unref (other);
  test_turn_id_teardown (&st);
}
RTEST_END;

#if !(defined (R_OS_WIN32) && defined (R_EV_USE_RPOLL))
/* A transport that uses TCP, and a peer that is driven by the test. */
typedef struct {
  RPrng * prng;
  RClock * clock;
  REvLoop * loop;
  RRtcSession * s;
  RRtcIceTransport * ice;
  RRtcCryptoTransport * raw;
  TestDatagramObs obs;      /* what the transport received */
  RSocketAddress * addr;    /* the one that is dialed */

  REvTCP * listener;        /* the peer's, if the transport is active */
  REvTCP * tcp;             /* the peer's connection */
  RSocketAddress * from;    /* the peer dials from or listens on this */
  RSocket * port;           /* keeps other processes from taking that, or NULL */
  rboolean closed;          /* by the transport */
  rboolean answer;          /* the peer responds to checks */
  ruint error;              /* with this code, if not 0 */
  ruint checks;
  ruint responses;
  ruint media;
  rsize rxlen;
  ruint8 rx[1024];
} TestIceTcpCtx;

/* A connected transport has one for the next request, and one for when the consent expires. */
#define TEST_ICE_CONSENT_TIMERS   2

/* Runs the loop until @cond. How many rounds that takes depends on the backend and how
 * long on the machine, so the only limit is the timeout of the test. */
#define test_ice_tcp_run_until(ctx, cond)                                     \
  R_STMT_START {                                                              \
    while (!(cond))                                                           \
      r_ev_loop_run ((ctx)->loop, R_EV_LOOP_RUN_NOWAIT);                      \
  } R_STMT_END

/* For the next check or attempt to connect. What limits these takes longer. */
static rboolean
test_ice_tcp_is_waiting (TestIceTcpCtx * ctx)
{
  return r_clock_timeout_count (ctx->clock) > 0 &&
    r_clock_first_timeout (ctx->clock) - r_clock_get_time (ctx->clock) < 5 * R_SECOND;
}

/* The clock stands still, except to skip to the next timer. */
static void
test_ice_tcp_skip (TestIceTcpCtx * ctx)
{
  r_assert_cmpuint (r_clock_timeout_count (ctx->clock), >, 0);
  r_test_clock_update_time (ctx->clock, r_clock_first_timeout (ctx->clock));
}

/* Adds a packet, with its length in front, to what is to be sent. */
static rsize
test_ice_tcp_frame (ruint8 * dst, const ruint8 * data, rsize size)
{
  r_store_be16 (dst, (ruint16) size);
  r_memcpy (dst + 2, data, size);
  return 2 + size;
}

static void
test_ice_tcp_send (REvTCP * tcp, const ruint8 * data, rsize size)
{
  ruint8 out[512];

  size = test_ice_tcp_frame (out, data, size);
  r_assert (r_ev_tcp_send_dup (tcp, out, size, NULL, NULL, NULL));
}

/* A check which nominates the pair. */
static void
test_ice_tcp_send_check (TestIceTcpCtx * ctx)
{
  static const ruint8 tid[R_STUN_TRANSACTION_ID_SIZE] = { 1 };
  ruint8 msg[256];

  test_ice_tcp_send (ctx->tcp, msg, test_build_check (msg, sizeof (msg), tid,
        "uf:peer", "password01234567", TRUE));
}

static void
test_ice_tcp_packet (TestIceTcpCtx * ctx, REvTCP * tcp, const ruint8 * data, rsize size)
{
  ruint8 msg[512], resp[256];
  RStunMsgCtx err;

  r_assert_cmpuint (size, <=, sizeof (msg));
  r_memcpy (msg, data, size);
  if (!r_stun_is_valid_msg (msg, size)) {
    ctx->media++;
  } else if (r_stun_msg_is_request (msg)) {
    ctx->checks++;
    if (ctx->error != 0) {
      r_stun_msg_begin (&err, resp, sizeof (resp), R_STUN_CLASS_ERROR_RESPONSE,
          R_STUN_METHOD_BINDING, r_stun_msg_transaction_id (msg));
      r_stun_msg_add_error_code (&err, ctx->error, NULL);
      r_stun_msg_add_message_integrity_short_cred (&err,
          R_STR_WITH_SIZE_ARGS (TEST_RELAY_REMOTE_PWD));
      test_ice_tcp_send (tcp, resp, r_stun_msg_end (&err, TRUE));
    } else if (ctx->answer) {
      test_ice_tcp_send (tcp, resp, test_build_binding_success (resp, sizeof (resp),
            r_stun_msg_transaction_id (msg), ctx->addr));
    }
  } else if (r_stun_msg_is_success_resp (msg)) {
    ctx->responses++;
  }
}

static void
test_ice_tcp_recv (rpointer data, RBuffer * buf, REvTCP * tcp)
{
  TestIceTcpCtx * ctx = data;
  rsize size;

  if (buf == NULL) {
    ctx->closed = TRUE;
    return;
  }
  size = r_buffer_get_size (buf);
  r_assert_cmpuint (ctx->rxlen + size, <=, sizeof (ctx->rx));
  r_assert_cmpuint (r_buffer_extract (buf, 0, ctx->rx + ctx->rxlen, (rssize) size), ==, size);
  ctx->rxlen += size;
  while (ctx->rxlen >= 2 && ctx->rxlen >= 2 + (size = r_load_be16 (ctx->rx))) {
    test_ice_tcp_packet (ctx, tcp, ctx->rx + 2, size);
    ctx->rxlen -= 2 + size;
    r_memmove (ctx->rx, ctx->rx + 2 + size, ctx->rxlen);
  }
}

static void
test_ice_tcp_use (TestIceTcpCtx * ctx, REvTCP * tcp)
{
  ctx->closed = FALSE;
  ctx->checks = ctx->responses = ctx->media = 0;
  ctx->rxlen = 0;
  ctx->tcp = tcp;
  r_assert (r_ev_tcp_recv_start (tcp, NULL, test_ice_tcp_recv, ctx, NULL));
}

static void
test_ice_tcp_connected (rpointer data, REvTCP * tcp, int status)
{
  r_assert_cmpint (status, ==, 0);
  test_ice_tcp_use (data, tcp);
}

static void
test_ice_tcp_accepted (rpointer data, REvTCP * tcp, REvTCP * listener)
{
  (void) listener;

  test_ice_tcp_use (data, r_ev_tcp_ref (tcp));
}

static void
test_ice_tcp_dial (TestIceTcpCtx * ctx)
{
  RSocketStatus res;
  REvTCP * tcp;

  r_assert_cmpptr ((tcp = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, ctx->loop)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_bind (tcp, ctx->from, TRUE), ==, R_SOCKET_OK);
  res = r_ev_tcp_connect (tcp, ctx->addr, test_ice_tcp_connected, ctx, NULL);
  r_assert (res == R_SOCKET_OK || res == R_SOCKET_WOULD_BLOCK);
  test_ice_tcp_run_until (ctx, ctx->tcp != NULL);
}

/* Gives whatever isn't supposed to happen the time to happen. */
static void
test_ice_tcp_settle (TestIceTcpCtx * ctx)
{
  RClockTime start = r_time_get_ts_monotonic ();
  ruint i;

  for (i = 0; i < 16 || r_time_get_ts_monotonic () - start < 10 * R_MSECOND; i++)
    r_ev_loop_run (ctx->loop, R_EV_LOOP_RUN_NOWAIT);
}

/* Skips from timer to timer until there is none but those for the consent of the peer. */
static void
test_ice_tcp_wait_checks (TestIceTcpCtx * ctx)
{
  while (r_clock_timeout_count (ctx->clock) > TEST_ICE_CONSENT_TIMERS) {
    test_ice_tcp_skip (ctx);
    test_ice_tcp_settle (ctx);
  }
}

/* Resets a connection, so that another one can be made between the same
 * addresses, and gives the transport time to see it. */
static void
test_ice_tcp_reset (TestIceTcpCtx * ctx, REvTCP * tcp)
{
  r_assert (r_socket_set_linger (r_ev_tcp_get_socket (tcp), TRUE, 0));
  r_ev_tcp_abort (tcp, NULL, NULL, NULL);
  r_ev_tcp_unref (tcp);
  test_ice_tcp_settle (ctx);
}

static void
test_ice_tcp_hangup (TestIceTcpCtx * ctx)
{
  REvTCP * tcp = ctx->tcp;

  ctx->tcp = NULL;
  test_ice_tcp_reset (ctx, tcp);
}

/* The peer keeps its connection, and dials the next one from another port. */
static REvTCP *
test_ice_tcp_keep (TestIceTcpCtx * ctx)
{
  REvTCP * tcp = ctx->tcp;

  ctx->tcp = NULL;
  r_socket_address_unref (ctx->from);
  r_assert_cmpptr ((ctx->from = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);
  return tcp;
}

static void
test_ice_tcp_listen (TestIceTcpCtx * ctx)
{
  r_assert_cmpptr ((ctx->listener = r_ev_tcp_new_bind (ctx->from, ctx->loop)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_listen (ctx->listener, 8, test_ice_tcp_accepted, ctx, NULL), ==, R_SOCKET_OK);
}

static void
test_ice_tcp_stop_listening (TestIceTcpCtx * ctx)
{
  r_ev_tcp_close (ctx->listener, NULL, NULL, NULL);
  r_ev_tcp_unref (ctx->listener);
  ctx->listener = NULL;
}

/* Any new candidate has an active transport dial the peers it has no
 * connection to. */
static void
test_ice_tcp_add_remote (TestIceTcpCtx * ctx, RRtcIceCandidate * cand)
{
  r_assert_cmpptr (cand, !=, NULL);
  r_assert_cmpint (r_rtc_ice_transport_add_remote_candidate (ctx->ice, cand), ==, R_RTC_OK);
  r_rtc_ice_candidate_unref (cand);
}

static rboolean
test_ice_tcp_is (TestIceTcpCtx * ctx, RRtcIceState state)
{
  return r_rtc_ice_transport_get_state (ctx->ice) == state;
}

/* The transport sends a packet, or has to refuse to. */
static void
test_ice_tcp_send_media (TestIceTcpCtx * ctx, RRtcError res)
{
  RBuffer * buf;

  r_assert_cmpptr ((buf = r_buffer_new_dup ("media", 5)), !=, NULL);
  r_assert_cmpint (r_rtc_crypto_transport_send (ctx->raw, buf), ==, res);
  r_buffer_unref (buf);
}

/* Packets go both ways. */
static void
test_ice_tcp_exchange (TestIceTcpCtx * ctx)
{
  r_assert (test_ice_tcp_is (ctx, R_RTC_ICE_STATE_CONNECTED));
  ctx->media = ctx->obs.count = 0;
  test_ice_tcp_send_media (ctx, R_RTC_OK);
  test_ice_tcp_send (ctx->tcp, (const ruint8 *) "media", 5);
  test_ice_tcp_run_until (ctx, ctx->media > 0 && ctx->obs.count > 0);
}

static void
test_ice_tcp_set_credentials (TestIceTcpCtx * ctx)
{
  r_assert_cmpint (r_rtc_ice_transport_set_remote_credentials (ctx->ice,
          R_STR_WITH_SIZE_ARGS ("peer"), R_STR_WITH_SIZE_ARGS (TEST_RELAY_REMOTE_PWD)), ==, R_RTC_OK);
}

/* Without @raw the transport can only do checks. With a @bind address, @ip is a mapping of that. */
static void
test_ice_tcp_setup_full (TestIceTcpCtx * ctx, const rchar * tcptype, const rchar * ip,
    const rchar * bind, rboolean raw, rboolean credentials)
{
  RSocketAddress * lo;
  RRtcIceCandidate * cand;

  r_memset (ctx, 0, sizeof (*ctx));
  r_assert_cmpptr ((ctx->prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((ctx->clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((ctx->loop = r_ev_loop_new_full (ctx->clock, NULL)), !=, NULL);
  r_assert_cmpptr ((ctx->s = r_rtc_session_new (ctx->prng)), !=, NULL);
  r_assert_cmpptr ((ctx->ice = r_rtc_session_create_ice_transport (ctx->s,
          R_STR_WITH_SIZE_ARGS ("uf"), R_STR_WITH_SIZE_ARGS ("password01234567"))), !=, NULL);
  if (raw) {
    r_assert_cmpptr ((ctx->raw = r_rtc_session_create_raw_transport (ctx->s, ctx->ice)), !=, NULL);
    r_assert_cmpint (r_rtc_crypto_transport_set_on_packet (ctx->raw,
          test_datagram_recv, &ctx->obs, NULL), ==, R_RTC_OK);
  }
  r_assert_cmpint (r_rtc_ice_transport_set_role (ctx->ice, R_RTC_ICE_ROLE_CONTROLLED), ==, R_RTC_OK);
  if (credentials)
    test_ice_tcp_set_credentials (ctx);

  r_assert_cmpptr ((lo = r_socket_address_ipv4_new_from_string (ip, 0)), !=, NULL);
  r_assert_cmpptr ((cand = test_ice_tcp_candidate ("1", lo, tcptype)), !=, NULL);
  r_socket_address_unref (lo);
  if (bind != NULL) {
    r_assert_cmpptr ((lo = r_socket_address_ipv4_new_from_string (bind, 0)), !=, NULL);
    r_assert_cmpint (r_rtc_ice_transport_add_local_host_candidate_mapped (ctx->ice, cand, lo), ==, R_RTC_OK);
    r_socket_address_unref (lo);
  } else {
    r_assert_cmpint (r_rtc_ice_transport_add_local_host_candidate (ctx->ice, cand), ==, R_RTC_OK);
  }
  r_rtc_ice_candidate_unref (cand);

  r_assert_cmpptr ((lo = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);
  r_assert_cmpptr ((ctx->port = r_socket_new (R_SOCKET_FAMILY_IPV4,
          R_SOCKET_TYPE_STREAM, R_SOCKET_PROTOCOL_TCP)), !=, NULL);
  r_assert_cmpint (r_socket_bind (ctx->port, lo, TRUE), ==, R_SOCKET_OK);
  r_assert_cmpptr ((ctx->from = r_socket_get_local_address (ctx->port)), !=, NULL);
#ifndef R_OS_LINUX
  /* Elsewhere the peer may not be able to share it. */
  r_socket_unref (ctx->port);
  ctx->port = NULL;
#endif
  r_socket_address_unref (lo);
  r_assert_cmpint (raw ? r_rtc_crypto_transport_start (ctx->raw, ctx->loop) :
      r_rtc_ice_transport_start (ctx->ice, ctx->loop), ==, R_RTC_OK);
  if ((ctx->addr = r_rtc_ice_transport_get_local_address (ctx->ice)) == NULL) {
    test_ice_tcp_listen (ctx);
    ctx->addr = r_socket_address_ref (ctx->from);
  }
}

static void
test_ice_tcp_setup (TestIceTcpCtx * ctx, const rchar * tcptype, const rchar * ip,
    rboolean raw)
{
  test_ice_tcp_setup_full (ctx, tcptype, ip, NULL, raw, TRUE);
}

/* The peer dials, and nominates the pair. */
static void
test_ice_tcp_connect (TestIceTcpCtx * ctx)
{
  test_ice_tcp_dial (ctx);
  ctx->answer = TRUE;
  test_ice_tcp_send_check (ctx);
  test_ice_tcp_run_until (ctx, test_ice_tcp_is (ctx, R_RTC_ICE_STATE_CONNECTED));
  test_ice_tcp_exchange (ctx);
}

/* The transport dials, and the peer nominates the pair. */
static void
test_ice_tcp_be_dialed (TestIceTcpCtx * ctx, rboolean raw)
{
  test_ice_tcp_run_until (ctx, ctx->tcp != NULL);
  test_ice_tcp_run_until (ctx, test_ice_tcp_is_waiting (ctx));
  test_ice_tcp_skip (ctx);
  ctx->answer = TRUE;
  test_ice_tcp_run_until (ctx, ctx->checks > 0);
  test_ice_tcp_send_check (ctx);
  test_ice_tcp_run_until (ctx, test_ice_tcp_is (ctx, R_RTC_ICE_STATE_CONNECTED));
  if (raw)
    test_ice_tcp_exchange (ctx);
}

static void
test_ice_tcp_connect_active (TestIceTcpCtx * ctx, rboolean raw)
{
  test_ice_tcp_setup (ctx, "active", "127.0.0.1", raw);
  test_ice_tcp_add_remote (ctx, test_ice_tcp_candidate ("2", ctx->addr, "passive"));
  test_ice_tcp_be_dialed (ctx, raw);
}

static void
test_ice_tcp_teardown (TestIceTcpCtx * ctx)
{
  if (ctx->ice != NULL) {
    r_rtc_ice_transport_close (ctx->ice);
    /* Until then the connection stays for what the peer hasn't got yet. */
    if (ctx->tcp != NULL)
      test_ice_tcp_hangup (ctx);
    test_ice_tcp_run_until (ctx, r_clock_timeout_count (ctx->clock) == 0);
    r_rtc_ice_transport_unref (ctx->ice);
  }
  if (ctx->tcp != NULL)
    test_ice_tcp_hangup (ctx);
  if (ctx->listener != NULL)
    test_ice_tcp_stop_listening (ctx);
  r_socket_address_unref (ctx->from);
  if (ctx->port != NULL)
    r_socket_unref (ctx->port);
  r_socket_address_unref (ctx->addr);
  if (ctx->raw != NULL)
    r_rtc_crypto_transport_unref (ctx->raw);
  if (ctx->s != NULL)
    r_rtc_session_unref (ctx->s);
  r_assert_cmpuint (r_clock_timeout_count (ctx->clock), ==, 0);
  /* A closed connection holds the loop until it has run. */
  r_assert_cmpuint (r_ev_loop_run (ctx->loop, R_EV_LOOP_RUN_LOOP), ==, 0);
  r_ev_loop_unref (ctx->loop);
  r_clock_unref (ctx->clock);
  r_prng_unref (ctx->prng);
}

RTEST (rrtcicetransport, close_on_tcp_packet, RTEST_FAST | RTEST_SYSTEM)
{
  static const ruint8 tid[R_STUN_TRANSACTION_ID_SIZE] = { 1 };
  TestIceTcpCtx ctx;
  TestIceCloser closer = { NULL, 0 };
  ruint8 check[256], out[512];
  rsize size;

  test_ice_tcp_setup (&ctx, "passive", "127.0.0.1", TRUE);
  closer.ice = ctx.ice;
  r_assert_cmpint (r_rtc_crypto_transport_set_on_packet (ctx.raw,
        test_ice_close_on_packet, &closer, NULL), ==, R_RTC_OK);
  test_ice_tcp_dial (&ctx);

  /* The connection has a check waiting, and a second packet right behind the
   * first. */
  size = test_build_check (check, sizeof (check), tid, "uf:peer", "password01234567", FALSE);
  size = test_ice_tcp_frame (out, check, size);
  size += test_ice_tcp_frame (out + size, (const ruint8 *) "first", 5);
  size += test_ice_tcp_frame (out + size, (const ruint8 *) "second", 6);
  r_assert (r_ev_tcp_send_dup (ctx.tcp, out, size, NULL, NULL, NULL));

  test_ice_tcp_run_until (&ctx, ctx.closed);
  r_assert_cmpuint (closer.count, ==, 1);
  r_assert_cmpint (r_rtc_ice_transport_get_state (ctx.ice), ==, R_RTC_ICE_STATE_CLOSED);

  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

static void
test_ice_tcp_drop_on_packet (rpointer data, RBuffer * buf, rpointer crypto)
{
  TestIceTcpCtx * ctx = data;
  (void) buf;
  (void) crypto;

  r_assert_cmpptr (ctx->ice, !=, NULL);
  r_rtc_crypto_transport_unref (ctx->raw);
  r_rtc_ice_transport_unref (ctx->ice);
  r_rtc_session_unref (ctx->s);
  ctx->raw = NULL;
  ctx->ice = NULL;
  ctx->s = NULL;
}

RTEST (rrtcicetransport, unref_on_tcp_packet, RTEST_FAST | RTEST_SYSTEM)
{
  TestIceTcpCtx ctx;
  ruint8 out[64];
  rsize size;

  test_ice_tcp_setup (&ctx, "passive", "127.0.0.1", TRUE);
  r_assert_cmpint (r_rtc_crypto_transport_set_on_packet (ctx.raw,
        test_ice_tcp_drop_on_packet, &ctx, NULL), ==, R_RTC_OK);
  test_ice_tcp_dial (&ctx);
  test_ice_tcp_send_check (&ctx);
  size = test_ice_tcp_frame (out, (const ruint8 *) "first", 5);
  size += test_ice_tcp_frame (out + size, (const ruint8 *) "second", 6);
  r_assert (r_ev_tcp_send_dup (ctx.tcp, out, size, NULL, NULL, NULL));

  test_ice_tcp_run_until (&ctx, ctx.closed);
  r_assert_cmpptr (ctx.ice, ==, NULL);
  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

/* Anyone can connect. */
RTEST (rrtcicetransport, tcp_packet_from_stranger, RTEST_FAST | RTEST_SYSTEM)
{
  TestIceTcpCtx ctx;

  test_ice_tcp_setup (&ctx, "passive", "127.0.0.1", TRUE);
  test_ice_tcp_dial (&ctx);
  test_ice_tcp_send (ctx.tcp, (const ruint8 *) "media", 5);
  test_ice_tcp_send_check (&ctx);
  test_ice_tcp_run_until (&ctx, ctx.responses > 0);
  r_assert_cmpuint (ctx.obs.count, ==, 0);
  test_ice_tcp_send (ctx.tcp, (const ruint8 *) "media", 5);
  test_ice_tcp_run_until (&ctx, ctx.obs.count > 0);
  r_assert_cmpuint (ctx.obs.count, ==, 1);
  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

static void
test_ice_tcp_drop_on_state (rpointer data, RRtcIceTransport * ice, RRtcIceState state)
{
  (void) ice;

  r_assert_cmpint (state, ==, R_RTC_ICE_STATE_DISCONNECTED);
  test_ice_tcp_drop_on_packet (data, NULL, NULL);
}

RTEST (rrtcicetransport, unref_on_state_change, RTEST_FAST | RTEST_SYSTEM)
{
  TestIceTcpCtx ctx;

  test_ice_tcp_setup (&ctx, "passive", "127.0.0.1", TRUE);
  test_ice_tcp_connect (&ctx);
  r_assert_cmpint (r_rtc_ice_transport_set_on_state_change (NULL, test_ice_tcp_drop_on_state, &ctx), ==, R_RTC_INVAL);
  r_assert_cmpint (r_rtc_ice_transport_set_on_state_change (ctx.ice, test_ice_tcp_drop_on_state, &ctx), ==, R_RTC_OK);
  test_ice_tcp_hangup (&ctx);
  test_ice_tcp_run_until (&ctx, ctx.ice == NULL);
  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

RTEST (rrtcicetransport, tcp_packet_for_nobody, RTEST_FAST | RTEST_SYSTEM)
{
  TestIceTcpCtx ctx;
  ruint8 out[64];
  rsize size;

  test_ice_tcp_setup (&ctx, "passive", "127.0.0.1", FALSE);
  test_ice_tcp_dial (&ctx);
  size = test_ice_tcp_frame (out, (const ruint8 *) "media", 5);
  r_assert (r_ev_tcp_send_dup (ctx.tcp, out, size, NULL, NULL, NULL));
  test_ice_tcp_send_check (&ctx);
  test_ice_tcp_run_until (&ctx, ctx.responses > 0);

  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

/* A candidate that can't be bound is refused, rather than listen elsewhere. */
RTEST_LOOP (rrtcicetransport, unbindable_candidate, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_ice_protos))
{
  TestSrflxIdState st = { .requests = 0 };
  TestIceIdCtx * ctx = &st.ctx;
  RSocketAddress * addr;
  RRtcIceCandidate * cand;
#ifndef R_OS_WIN32
  RSocket * holder;
#endif

  test_ice_id_setup (ctx, test_ice_silent_recv, &st);
#ifdef R_OS_WIN32
  /* TEST-NET, so not an address of ours. SO_REUSEADDR would take over a port. */
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_from_string ("203.0.113.1", 0)), !=, NULL);
#else
  /* Unlike an address of others, which some hosts can bind, a port that is taken. */
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);
  r_assert_cmpptr ((holder = r_socket_new (R_SOCKET_FAMILY_IPV4,
          test_ice_protos[__i].type, test_ice_protos[__i].sockproto)), !=, NULL);
  r_assert_cmpint (r_socket_bind (holder, addr, FALSE), ==, R_SOCKET_OK);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_socket_get_local_address (holder)), !=, NULL);
#endif
  r_assert_cmpptr ((cand = r_rtc_ice_candidate_new_full ("2", -1, TEST_ICE_HOST_PRI,
          R_RTC_ICE_COMPONENT_RTP, test_ice_protos[__i].proto, addr,
          R_RTC_ICE_CANDIDATE_HOST)), !=, NULL);
  if (test_ice_protos[__i].proto == R_RTC_ICE_PROTO_TCP)
    r_rtc_ice_candidate_add_ext (cand, R_STR_WITH_SIZE_ARGS ("tcptype"),
        R_STR_WITH_SIZE_ARGS ("passive"));
  r_assert_cmpint (r_rtc_ice_transport_add_local_host_candidate (ctx->ice, cand), ==, R_RTC_WRONG_STATE);
  r_rtc_ice_candidate_unref (cand);
  r_socket_address_unref (addr);
#ifndef R_OS_WIN32
  r_socket_unref (holder);
#endif

  test_ice_id_teardown (ctx);
}
RTEST_END;

/* The state when it does, and whether it keeps the old socket, so that the new one has
 * another port. */
static const struct { RRtcIceState state; rboolean keep; } test_ice_tcp_redials[] = {
  { R_RTC_ICE_STATE_CHECKING, FALSE },
  { R_RTC_ICE_STATE_DISCONNECTED, FALSE },
  { R_RTC_ICE_STATE_DISCONNECTED, TRUE },
  { R_RTC_ICE_STATE_CONNECTED, TRUE },
  { R_RTC_ICE_STATE_FAILED, FALSE },
};

/* A peer dials again after it lost its connection before it has responded to a check or
 * after the pair was selected, from another port, without the transport noticing the
 * loss, or so late that the transport has failed. */
RTEST_LOOP (rrtcicetransport, tcp_peer_dials_again, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_ice_tcp_redials))
{
  TestIceTcpCtx ctx;
  REvTCP * old = NULL;
  RRtcIceState state = test_ice_tcp_redials[__i].state;
  RClockTime start;

  test_ice_tcp_setup (&ctx, "passive", "127.0.0.1", TRUE);
  if (state == R_RTC_ICE_STATE_CHECKING) {
    test_ice_tcp_dial (&ctx);
    test_ice_tcp_send_check (&ctx);
    test_ice_tcp_run_until (&ctx, ctx.responses > 0 && ctx.checks > 0);
  } else {
    test_ice_tcp_connect (&ctx);
  }

  if (state != R_RTC_ICE_STATE_CONNECTED) {
    test_ice_tcp_hangup (&ctx);
    if (state == R_RTC_ICE_STATE_FAILED) {
      test_ice_tcp_run_until (&ctx, test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_DISCONNECTED));
      start = r_clock_get_time (ctx.clock);
      test_ice_tcp_skip (&ctx);
      r_assert_cmpuint (r_clock_get_time (ctx.clock) - start, ==, 30 * R_SECOND);
    }
    test_ice_tcp_run_until (&ctx, test_ice_tcp_is (&ctx, state));
    r_assert_cmpuint (r_clock_timeout_count (ctx.clock), ==, state == R_RTC_ICE_STATE_DISCONNECTED ? 1 : 0);
  }
  if (test_ice_tcp_redials[__i].keep)
    old = test_ice_tcp_keep (&ctx);

  /* Nothing is sent on the new connection until a check over it succeeded. */
  test_ice_tcp_dial (&ctx);
  ctx.answer = FALSE;
  test_ice_tcp_send_check (&ctx);
  test_ice_tcp_run_until (&ctx, ctx.responses > 0 && ctx.checks > 0);
  r_assert (test_ice_tcp_is (&ctx, state));
  if (state != R_RTC_ICE_STATE_CONNECTED)
    test_ice_tcp_send_media (&ctx, R_RTC_WRONG_STATE);

  /* The check is repeated. */
  ctx.answer = TRUE;
  test_ice_tcp_skip (&ctx);
  if (state == R_RTC_ICE_STATE_CONNECTED)
    test_ice_tcp_run_until (&ctx, ctx.closed);
  else
    test_ice_tcp_run_until (&ctx, test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_CONNECTED));
  test_ice_tcp_exchange (&ctx);

  if (old != NULL)
    test_ice_tcp_reset (&ctx, old);
  r_assert (test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_CONNECTED));
  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

static RMemVTable test_ice_mem;
static int test_ice_blocks;     /* allocated and not freed */

static rpointer
test_ice_malloc (rsize size)
{
  rpointer ret = test_ice_mem.malloc (size);
  test_ice_blocks += ret != NULL;
  return ret;
}

static rpointer
test_ice_calloc (rsize count, rsize size)
{
  rpointer ret = test_ice_mem.calloc (count, size);
  test_ice_blocks += ret != NULL;
  return ret;
}

static rpointer
test_ice_realloc (rpointer ptr, rsize size)
{
  rpointer ret = test_ice_mem.realloc (ptr, size);
  test_ice_blocks += ptr == NULL && ret != NULL;
  return ret;
}

static void
test_ice_free (rpointer ptr)
{
  test_ice_blocks -= ptr != NULL;
  test_ice_mem.free (ptr);
}

static const rboolean test_ice_tcp_checked[] = { FALSE, TRUE };

/* Whoever dials without ever sending a check doesn't keep the peer from connecting. What the peer
 * has sent a check on isn't given up for another one. */
RTEST_LOOP (rrtcicetransport, tcp_too_many_connections, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_ice_tcp_checked))
{
  TestIceTcpCtx ctx;
  REvTCP * tcp[64];
  rsize i;

  test_ice_tcp_setup (&ctx, "passive", "127.0.0.1", TRUE);
  for (i = 0; i < R_N_ELEMENTS (tcp); i++) {
    test_ice_tcp_dial (&ctx);
    if (test_ice_tcp_checked[__i]) {
      test_ice_tcp_send_check (&ctx);
      test_ice_tcp_run_until (&ctx, ctx.responses > 0 && ctx.checks > 0);
    }
    tcp[i] = test_ice_tcp_keep (&ctx);
  }
  test_ice_tcp_settle (&ctx);

  if (test_ice_tcp_checked[__i]) {
    test_ice_tcp_dial (&ctx);
    test_ice_tcp_run_until (&ctx, ctx.closed);
    r_assert (test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_CHECKING));
  } else {
    test_ice_tcp_connect (&ctx);
  }

  for (i = 0; i < R_N_ELEMENTS (tcp); i++) {
    r_ev_tcp_abort (tcp[i], NULL, NULL, NULL);
    r_ev_tcp_unref (tcp[i]);
  }
  test_ice_tcp_settle (&ctx);
  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

/* A peer that dials again and again, each time from another port, leaves nothing
 * of its old connections behind. */
RTEST (rrtcicetransport, tcp_peer_dials_many_times, RTEST_FAST | RTEST_SYSTEM)
{
  RMemVTable vtable = { test_ice_malloc, test_ice_calloc, test_ice_realloc, test_ice_free };
  TestIceTcpCtx ctx;
  int blocks = 0;
  ruint i;

  test_ice_tcp_setup (&ctx, "passive", "127.0.0.1", TRUE);
  r_socket_address_unref (ctx.from);
  r_assert_cmpptr ((ctx.from = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);

  r_mem_get_vtable (&test_ice_mem);
  r_mem_set_vtable (&vtable);
  test_ice_blocks = 0;
  for (i = 0; i < 8; i++) {
    test_ice_tcp_dial (&ctx);
    ctx.answer = TRUE;
    test_ice_tcp_send_check (&ctx);
    test_ice_tcp_run_until (&ctx, test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_CONNECTED));
    test_ice_tcp_exchange (&ctx);
    test_ice_tcp_hangup (&ctx);
    test_ice_tcp_run_until (&ctx, test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_DISCONNECTED));
    test_ice_tcp_settle (&ctx);
    if (i == 0)
      blocks = test_ice_blocks;
  }
  r_assert_cmpint (test_ice_blocks, ==, blocks);
  r_mem_set_vtable (&test_ice_mem);

  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

/* A connection the peer made before it nominated another one isn't used, not
 * even if a check over it is still waiting for a response. */
RTEST (rrtcicetransport, tcp_peer_dials_twice, RTEST_FAST | RTEST_SYSTEM)
{
  TestIceTcpCtx ctx;
  REvTCP * first;

  test_ice_tcp_setup (&ctx, "passive", "127.0.0.1", TRUE);
  test_ice_tcp_dial (&ctx);
  test_ice_tcp_send_check (&ctx);
  test_ice_tcp_run_until (&ctx, ctx.responses > 0 && ctx.checks > 0);
  first = test_ice_tcp_keep (&ctx);
  test_ice_tcp_connect (&ctx);

  test_ice_tcp_wait_checks (&ctx);
  r_assert (!ctx.closed);
  test_ice_tcp_exchange (&ctx);

  test_ice_tcp_reset (&ctx, first);
  test_ice_tcp_exchange (&ctx);
  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

/* Nor is a later one, unless it is between the selected candidates. */
RTEST (rrtcicetransport, tcp_peer_dials_other_candidate, RTEST_FAST | RTEST_SYSTEM)
{
  TestIceTcpCtx ctx;
  RRtcIceCandidate * cand;
  RSocketAddress * addr;
  REvTCP * first, * other;

  /* The candidate gets the port the peer would have dialed from. */
  test_ice_tcp_setup (&ctx, "passive", "127.0.0.1", TRUE);
  addr = ctx.from;
  r_assert_cmpptr ((ctx.from = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);
  test_ice_tcp_connect (&ctx);
  first = test_ice_tcp_keep (&ctx);

  r_assert_cmpptr ((cand = test_ice_tcp_candidate ("2", addr, "passive")), !=, NULL);
  r_assert_cmpint (r_rtc_ice_transport_add_local_host_candidate (ctx.ice, cand), ==, R_RTC_OK);
  r_rtc_ice_candidate_unref (cand);
  r_socket_address_unref (ctx.addr);
  ctx.addr = addr;

  test_ice_tcp_dial (&ctx);
  test_ice_tcp_send_check (&ctx);
  test_ice_tcp_run_until (&ctx, ctx.responses > 0 && ctx.checks > 0);
  test_ice_tcp_settle (&ctx);
  other = ctx.tcp;
  ctx.tcp = first;
  r_assert (!ctx.closed);
  test_ice_tcp_exchange (&ctx);

  test_ice_tcp_reset (&ctx, other);
  test_ice_tcp_exchange (&ctx);
  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

#ifdef R_OS_LINUX
/* From one port the peer has connections to two addresses of a transport that
 * listens on all of them, which makes for a single pair. */
RTEST (rrtcicetransport, tcp_peer_has_spare_connection, RTEST_FAST | RTEST_SYSTEM)
{
  TestIceTcpCtx ctx;
  REvTCP * first;
  ruint16 port;

  test_ice_tcp_setup (&ctx, "passive", "0.0.0.0", TRUE);
  port = r_socket_address_ipv4_get_port (ctx.addr);
  test_ice_tcp_connect (&ctx);
  first = ctx.tcp;
  ctx.tcp = NULL;

  r_socket_address_unref (ctx.addr);
  r_assert_cmpptr ((ctx.addr = r_socket_address_ipv4_new_from_string ("127.0.0.2", port)), !=, NULL);
  test_ice_tcp_dial (&ctx);
  test_ice_tcp_send_check (&ctx);
  test_ice_tcp_run_until (&ctx, ctx.responses > 0);

  test_ice_tcp_reset (&ctx, first);
  test_ice_tcp_run_until (&ctx, test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_DISCONNECTED));
  test_ice_tcp_send_check (&ctx);
  test_ice_tcp_run_until (&ctx, test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_CONNECTED));
  test_ice_tcp_exchange (&ctx);

  test_ice_tcp_teardown (&ctx);
}
RTEST_END;
#endif

/* The peer's candidates can be there before its credentials. */
RTEST (rrtcicetransport, tcp_credentials_come_last, RTEST_FAST | RTEST_SYSTEM)
{
  TestIceTcpCtx ctx;

  test_ice_tcp_setup_full (&ctx, "active", "127.0.0.1", NULL, TRUE, FALSE);
  test_ice_tcp_add_remote (&ctx, test_ice_tcp_candidate ("2", ctx.addr, "passive"));
  test_ice_tcp_settle (&ctx);
  r_assert (test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_NEW));
  test_ice_tcp_set_credentials (&ctx);
  test_ice_tcp_set_credentials (&ctx);    /* dials only once */
  test_ice_tcp_be_dialed (&ctx, TRUE);
  test_ice_tcp_set_credentials (&ctx);
  test_ice_tcp_exchange (&ctx);

  r_assert_cmpint (r_rtc_ice_transport_close (ctx.ice), ==, R_RTC_OK);
  test_ice_tcp_hangup (&ctx);
  test_ice_tcp_set_credentials (&ctx);
  r_assert_cmpuint (r_clock_timeout_count (ctx.clock), ==, 0);
  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

/* A mapped candidate listens on the address that it is mapped to. */
RTEST (rrtcicetransport, tcp_passive_mapped, RTEST_FAST | RTEST_SYSTEM)
{
  TestIceTcpCtx ctx;
  rchar * str;

  test_ice_tcp_setup_full (&ctx, "passive", "203.0.113.1", "127.0.0.1", TRUE, TRUE);
  r_assert_cmpptr ((str = r_socket_address_ipv4_to_str (ctx.addr, FALSE)), !=, NULL);
  r_assert_cmpstr (str, ==, "127.0.0.1");
  r_free (str);
  test_ice_tcp_connect (&ctx);
  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

#ifdef R_OS_LINUX
/* The addresses of an active candidate, and the one that the peer is dialed from. */
static const struct {
  const rchar * ip, * bind, * from;
} test_ice_tcp_froms[] = {
  { "127.0.0.2", NULL, "127.0.0.2" },
  { "203.0.113.1", "127.0.0.3", "127.0.0.3" },
  { "203.0.113.1", NULL, "127.0.0.1" },     /* not of this host, so any is as good */
};

RTEST_LOOP (rrtcicetransport, tcp_dials_from_candidate, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_ice_tcp_froms))
{
  TestIceTcpCtx ctx;
  RSocketAddress * addr;
  rchar * str;

  test_ice_tcp_setup_full (&ctx, "active", test_ice_tcp_froms[__i].ip, test_ice_tcp_froms[__i].bind, TRUE, TRUE);
  /* Not one of another family. */
  r_assert_cmpptr ((addr = r_socket_address_ipv6_new_from_string ("::1",
          r_socket_address_ipv4_get_port (ctx.addr))), !=, NULL);
  test_ice_tcp_add_remote (&ctx, test_ice_tcp_candidate ("3", addr, "passive"));
  r_socket_address_unref (addr);
  r_assert_cmpuint (r_clock_timeout_count (ctx.clock), ==, 0);
  r_assert (test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_NEW));

  test_ice_tcp_add_remote (&ctx, test_ice_tcp_candidate ("2", ctx.addr, "passive"));
  test_ice_tcp_be_dialed (&ctx, TRUE);
  r_assert_cmpptr ((addr = r_ev_tcp_get_remote_address (ctx.tcp)), !=, NULL);
  r_assert_cmpptr ((str = r_socket_address_ipv4_to_str (addr, FALSE)), !=, NULL);
  r_assert_cmpstr (str, ==, test_ice_tcp_froms[__i].from);
  r_free (str);
  r_socket_address_unref (addr);
  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

/* That the peer can't be reached at all is known at once, and told. */
RTEST (rrtcicetransport, tcp_peer_unreachable, RTEST_FAST | RTEST_SYSTEM)
{
  TestIceTcpCtx ctx;
  TestIceStates told = { 0 };
  RSocketAddress * addr;

  test_ice_tcp_setup (&ctx, "active", "127.0.0.1", TRUE);
  r_assert_cmpint (r_rtc_ice_transport_set_on_state_change (ctx.ice, test_ice_state_changed, &told), ==, R_RTC_OK);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_from_string ("255.255.255.255", 9)), !=, NULL);
  test_ice_tcp_add_remote (&ctx, test_ice_tcp_candidate ("2", addr, "passive"));
  r_socket_address_unref (addr);
  test_ice_tcp_run_until (&ctx, told.count > 0);
  r_assert_cmpint (told.states[0], ==, R_RTC_ICE_STATE_FAILED);
  r_assert_cmpuint (r_clock_timeout_count (ctx.clock), ==, 0);
  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

/* A listener with no room for another connection, so that one to it doesn't come up. */
static void
test_ice_tcp_listen_full (RSocketAddress * addr, RSocket ** full, RSocket ** first)
{
  RSocketAddress * bound;

  r_assert_cmpptr ((*full = r_socket_new (R_SOCKET_FAMILY_IPV4,
          R_SOCKET_TYPE_STREAM, R_SOCKET_PROTOCOL_TCP)), !=, NULL);
  r_assert_cmpint (r_socket_bind (*full, addr, TRUE), ==, R_SOCKET_OK);
  r_assert_cmpint (r_socket_listen_full (*full, 0), ==, R_SOCKET_OK);
  r_assert_cmpptr ((bound = r_socket_get_local_address (*full)), !=, NULL);
  r_assert_cmpptr ((*first = r_socket_new (R_SOCKET_FAMILY_IPV4,
          R_SOCKET_TYPE_STREAM, R_SOCKET_PROTOCOL_TCP)), !=, NULL);
  r_assert_cmpint (r_socket_connect (*first, bound), >=, R_SOCKET_OK);
  r_socket_address_unref (bound);
}

/* Skips until there is no timer left. */
static void
test_ice_tcp_wait_none (TestIceTcpCtx * ctx)
{
  while (r_clock_timeout_count (ctx->clock) > 0) {
    test_ice_tcp_skip (ctx);
    test_ice_tcp_settle (ctx);
  }
}

static const rboolean test_ice_tcp_was_up[] = { FALSE, TRUE };

/* A peer that is gone doesn't answer when it is dialed, for the first time or once more. It isn't
 * waited for as long as the system would. */
RTEST_LOOP (rrtcicetransport, tcp_peer_doesnt_answer, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_ice_tcp_was_up))
{
  const rboolean again = test_ice_tcp_was_up[__i];
  TestIceTcpCtx ctx;
  RSocket * full, * first;
  RClockTime start;

  if (again)
    test_ice_tcp_connect_active (&ctx, TRUE);
  else
    test_ice_tcp_setup (&ctx, "active", "127.0.0.1", TRUE);
  test_ice_tcp_stop_listening (&ctx);
  test_ice_tcp_settle (&ctx);
  test_ice_tcp_listen_full (ctx.addr, &full, &first);

  start = r_clock_get_time (ctx.clock);
  if (again)
    test_ice_tcp_hangup (&ctx);
  else
    test_ice_tcp_add_remote (&ctx, test_ice_tcp_candidate ("2", ctx.addr, "passive"));
  while (!test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_FAILED)) {
    r_assert (test_ice_tcp_is (&ctx, again ? R_RTC_ICE_STATE_DISCONNECTED : R_RTC_ICE_STATE_CHECKING));
    test_ice_tcp_skip (&ctx);
    test_ice_tcp_settle (&ctx);
  }
  r_assert_cmpuint (r_clock_get_time (ctx.clock) - start, ==, (again ? 30 : 10) * R_SECOND);
  test_ice_tcp_wait_none (&ctx);

  r_socket_unref (first);
  r_socket_unref (full);
  test_ice_tcp_teardown (&ctx);
}
RTEST_END;
#endif

#ifndef R_OS_WIN32    /* only when the loop has run */
/* The port that a transport has listened on can be used again at once. */
RTEST (rrtcicetransport, tcp_port_is_free_after_close, RTEST_FAST | RTEST_SYSTEM)
{
  TestIceTcpCtx ctx;
  REvTCP * tcp;

  test_ice_tcp_setup (&ctx, "passive", "127.0.0.1", TRUE);
  r_assert_cmpint (r_rtc_ice_transport_close (ctx.ice), ==, R_RTC_OK);
  r_assert_cmpptr ((tcp = r_ev_tcp_new_bind (ctx.addr, ctx.loop)), !=, NULL);
  r_assert_cmpint (r_ev_tcp_listen (tcp, 8, test_ice_tcp_accepted, &ctx, NULL), ==, R_SOCKET_OK);
  r_ev_tcp_abort (tcp, NULL, NULL, NULL);
  r_ev_tcp_unref (tcp);
  test_ice_tcp_teardown (&ctx);
}
RTEST_END;
#endif

/* The transport loses a connection it made before the pair is selected, and
 * makes another one when it gets a new candidate. */
RTEST (rrtcicetransport, tcp_dials_peer_again, RTEST_FAST | RTEST_SYSTEM)
{
  TestIceTcpCtx ctx;

  test_ice_tcp_setup (&ctx, "active", "127.0.0.1", TRUE);
  test_ice_tcp_add_remote (&ctx, test_ice_tcp_candidate ("2", ctx.addr, "passive"));
  test_ice_tcp_run_until (&ctx, ctx.tcp != NULL);
  test_ice_tcp_run_until (&ctx, test_ice_tcp_is_waiting (&ctx));
  test_ice_tcp_skip (&ctx);
  test_ice_tcp_run_until (&ctx, ctx.checks > 0);
  test_ice_tcp_hangup (&ctx);
  r_assert_cmpuint (r_clock_timeout_count (ctx.clock), ==, 0);

  test_ice_tcp_add_remote (&ctx, test_ice_host_candidate ("3", ctx.addr));
  test_ice_tcp_run_until (&ctx, ctx.tcp != NULL);
  test_ice_tcp_run_until (&ctx, test_ice_tcp_is_waiting (&ctx));
  test_ice_tcp_skip (&ctx);
  ctx.answer = TRUE;
  test_ice_tcp_run_until (&ctx, ctx.checks > 0);
  test_ice_tcp_send_check (&ctx);
  test_ice_tcp_run_until (&ctx, test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_CONNECTED));
  test_ice_tcp_exchange (&ctx);

  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

/* A candidate it gets after the pair is selected doesn't replace that. */
RTEST (rrtcicetransport, tcp_dials_other_candidate, RTEST_FAST | RTEST_SYSTEM)
{
  TestIceTcpCtx ctx;
  RSocketAddress * addr;
  REvTCP * first, * other, * listener;

  test_ice_tcp_connect_active (&ctx, TRUE);
  listener = ctx.listener;
  first = test_ice_tcp_keep (&ctx);
  test_ice_tcp_listen (&ctx);
  r_assert_cmpptr ((addr = r_ev_tcp_get_local_address (ctx.listener)), !=, NULL);
  test_ice_tcp_add_remote (&ctx, test_ice_tcp_candidate ("3", addr, "passive"));
  r_socket_address_unref (addr);
  test_ice_tcp_run_until (&ctx, ctx.tcp != NULL);
  test_ice_tcp_settle (&ctx);
  r_assert_cmpuint (ctx.checks, ==, 0);
  other = ctx.tcp;
  ctx.tcp = first;
  test_ice_tcp_exchange (&ctx);

  /* It dials only the selected one again when it loses both. */
  test_ice_tcp_hangup (&ctx);
  test_ice_tcp_reset (&ctx, other);
  r_assert_cmpuint (r_clock_timeout_count (ctx.clock), ==, 2);    /* the other is until it fails */
  test_ice_tcp_stop_listening (&ctx);
  ctx.listener = listener;
  test_ice_tcp_skip (&ctx);
  test_ice_tcp_run_until (&ctx, test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_CONNECTED));
  test_ice_tcp_exchange (&ctx);
  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

/* The peer gives its consent, which the transport has seen when the packet that follows has come. */
static void
test_ice_tcp_consent (TestIceTcpCtx * ctx)
{
  ctx->checks = 0;
  test_ice_tcp_skip (ctx);
  test_ice_tcp_run_until (ctx, ctx->checks > 0);
  test_ice_tcp_exchange (ctx);
}

/* The transport dials again by itself once the pair is selected, and moves on
 * from a connection over which nobody responds to its checks. */
RTEST (rrtcicetransport, tcp_redials_peer, RTEST_FAST | RTEST_SYSTEM)
{
  TestIceTcpCtx ctx;
  RClockTime start;
  ruint i;

  test_ice_tcp_connect_active (&ctx, TRUE);
  ctx.answer = FALSE;
  test_ice_tcp_hangup (&ctx);
  test_ice_tcp_run_until (&ctx, test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_DISCONNECTED));
  test_ice_tcp_send_media (&ctx, R_RTC_WRONG_STATE);

  start = r_clock_get_time (ctx.clock);
  test_ice_tcp_skip (&ctx);
  r_assert_cmpuint (r_clock_get_time (ctx.clock) - start, ==, 50 * R_MSECOND);
  test_ice_tcp_run_until (&ctx, ctx.tcp != NULL);
  for (i = 1; i <= 7; i++) {
    test_ice_tcp_run_until (&ctx, ctx.checks == i);
    test_ice_tcp_skip (&ctx);
  }
  test_ice_tcp_run_until (&ctx, ctx.closed);
  r_assert (test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_DISCONNECTED));
  test_ice_tcp_hangup (&ctx);

  ctx.answer = TRUE;
  test_ice_tcp_skip (&ctx);
  test_ice_tcp_run_until (&ctx, test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_CONNECTED));

  /* When that lasts it starts all over. */
  test_ice_tcp_consent (&ctx);
  test_ice_tcp_hangup (&ctx);
  start = r_clock_get_time (ctx.clock);
  test_ice_tcp_skip (&ctx);
  r_assert_cmpuint (r_clock_get_time (ctx.clock) - start, ==, 50 * R_MSECOND);
  test_ice_tcp_run_until (&ctx, test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_CONNECTED));

  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

/* The peer sends a check and resets the connection before the transport accepts it. */
RTEST (rrtcicetransport, tcp_peer_resets_before_accept, RTEST_FAST | RTEST_SYSTEM)
{
  static const ruint8 tid[R_STUN_TRANSACTION_ID_SIZE] = { 2 };
  TestIceTcpCtx ctx;
  RSocket * sock;
  ruint8 msg[256], frame[256 + 2];
  rsize size, sent;

  test_ice_tcp_setup (&ctx, "passive", "127.0.0.1", TRUE);
  size = test_ice_tcp_frame (frame, msg, test_build_check (msg, sizeof (msg), tid,
        "uf:peer", "password01234567", TRUE));
  r_assert_cmpptr ((sock = r_socket_new (R_SOCKET_FAMILY_IPV4,
          R_SOCKET_TYPE_STREAM, R_SOCKET_PROTOCOL_TCP)), !=, NULL);
  r_assert (r_socket_set_blocking (sock, TRUE));
  r_assert_cmpint (r_socket_connect (sock, ctx.addr), ==, R_SOCKET_OK);
  r_assert_cmpint (r_socket_send (sock, frame, size, &sent), ==, R_SOCKET_OK);
  r_assert_cmpuint (sent, ==, size);
  r_assert (r_socket_set_linger (sock, TRUE, 0));
  r_socket_unref (sock);

  test_ice_tcp_settle (&ctx);
  r_assert (test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_CHECKING));
  test_ice_tcp_connect (&ctx);
  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

/* A frame has 16 bits for its length (RFC 4571). */
RTEST (rrtcicetransport, tcp_send_too_large, RTEST_FAST | RTEST_SYSTEM)
{
  static ruint8 data[0xffff + 1];
  TestIceTcpCtx ctx;
  RBuffer * buf;

  test_ice_tcp_setup (&ctx, "passive", "127.0.0.1", TRUE);
  test_ice_tcp_connect (&ctx);

  r_assert_cmpptr ((buf = r_buffer_new_dup (data, sizeof (data))), !=, NULL);
  r_assert_cmpint (r_rtc_crypto_transport_send (ctx.raw, buf), ==, R_RTC_IO_ERROR);
  r_buffer_unref (buf);

  test_ice_tcp_exchange (&ctx);
  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

/* What was sent before the close still arrives. */
RTEST (rrtcicetransport, tcp_close_sends_queued, RTEST_FAST | RTEST_SYSTEM)
{
  TestIceTcpCtx ctx;

  test_ice_tcp_setup (&ctx, "passive", "127.0.0.1", TRUE);
  test_ice_tcp_connect (&ctx);
  ctx.media = 0;
  test_ice_tcp_send_media (&ctx, R_RTC_OK);
  test_ice_tcp_send_media (&ctx, R_RTC_OK);
  r_assert_cmpint (r_rtc_ice_transport_close (ctx.ice), ==, R_RTC_OK);
  test_ice_tcp_send_media (&ctx, R_RTC_WRONG_STATE);

  test_ice_tcp_run_until (&ctx, ctx.closed);
  r_assert_cmpuint (ctx.media, ==, 2);
  test_ice_tcp_hangup (&ctx);
  test_ice_tcp_run_until (&ctx, r_clock_timeout_count (ctx.clock) == 0);
  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

static void
test_ice_tcp_count (rpointer data, RBuffer * buf, REvTCP * tcp)
{
  TestIceTcpCtx * ctx = data;
  (void) tcp;

  if (buf != NULL)
    ctx->rxlen += r_buffer_get_size (buf);
  else
    ctx->closed = TRUE;
}

/* How much is sent: more than all of the systems buffer, or less than ours does. That still
 * goes to the peer after the connection is dropped. */
static const struct {
  rsize size;
  rboolean all;
} test_ice_tcp_unread[] = {
  { 32 * 1024 * 1024, FALSE },
#ifdef R_OS_LINUX
  { 1024 * 1024, TRUE },
#endif
};

/* But a peer that doesn't read doesn't keep the connection for longer than a second. */
RTEST_LOOP (rrtcicetransport, tcp_close_gives_up, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_ice_tcp_unread))
{
  static ruint8 data[60000];
  TestIceTcpCtx ctx;
  RClockTime start;
  RBuffer * buf;
  rsize sent;

  test_ice_tcp_setup (&ctx, "passive", "127.0.0.1", TRUE);
  test_ice_tcp_connect (&ctx);
  r_assert (r_ev_tcp_recv_stop (ctx.tcp));
#ifdef R_OS_LINUX
  r_assert (r_socket_set_option (r_ev_tcp_get_socket (ctx.tcp), SOL_SOCKET, SO_RCVBUF, 64 * 1024));
#endif
  r_assert_cmpptr ((buf = r_buffer_new_dup (data, sizeof (data))), !=, NULL);
  for (sent = 0; sent < test_ice_tcp_unread[__i].size; sent += sizeof (data) + 2)
    r_assert_cmpint (r_rtc_crypto_transport_send (ctx.raw, buf), ==, R_RTC_OK);
  r_buffer_unref (buf);
  test_ice_tcp_settle (&ctx);
  r_thread_usleep (50 * 1000);
  test_ice_tcp_settle (&ctx);

  r_assert_cmpint (r_rtc_ice_transport_close (ctx.ice), ==, R_RTC_OK);
  test_ice_tcp_settle (&ctx);
  r_assert_cmpuint (r_clock_timeout_count (ctx.clock), >, 0);
  start = r_clock_get_time (ctx.clock);
  while (r_clock_timeout_count (ctx.clock) > 0) {
    test_ice_tcp_skip (&ctx);
    test_ice_tcp_settle (&ctx);
  }
  /* Once more if the peer has told late what it took before. */
  r_assert_cmpuint (r_clock_get_time (ctx.clock) - start, <=, 2 * R_SECOND);

  ctx.rxlen = 0;
  r_assert (r_ev_tcp_recv_start (ctx.tcp, NULL, test_ice_tcp_count, &ctx, NULL));
  test_ice_tcp_run_until (&ctx, ctx.closed);
  if (test_ice_tcp_unread[__i].all)
    r_assert_cmpuint (ctx.rxlen, ==, sent);
  else
    r_assert_cmpuint (ctx.rxlen, <, sent);
  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

static rsize test_ice_tcp_count_max;

/* Reads that much, and then no more. */
static void
test_ice_tcp_count_some (rpointer data, RBuffer * buf, REvTCP * tcp)
{
  TestIceTcpCtx * ctx = data;

  test_ice_tcp_count (data, buf, tcp);
  if (!ctx->closed && ctx->rxlen >= test_ice_tcp_count_max)
    r_assert (r_ev_tcp_recv_stop (tcp));
}

/* The part of it all that the peer reads each second. */
static const struct {
  ruint part;
  rboolean all;
} test_ice_tcp_slow[] = {
  { 6, TRUE },
#ifdef R_OS_LINUX   /* the system of the peer mustn't have much of it */
  { 40, FALSE },
#endif
};

/* One that is slow, but goes on with it, gets everything, unless that takes too long. */
RTEST_LOOP (rrtcicetransport, tcp_close_to_slow_peer, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_ice_tcp_slow))
{
  const ruint part = test_ice_tcp_slow[__i].part;
  static ruint8 data[60000];
  TestIceTcpCtx ctx;
  RClockTime start;
  RBuffer * buf;
  rsize sent;

  test_ice_tcp_setup (&ctx, "passive", "127.0.0.1", TRUE);
  test_ice_tcp_connect (&ctx);
  r_assert (r_ev_tcp_recv_stop (ctx.tcp));
#ifdef R_OS_LINUX
  r_assert (r_socket_set_option (r_ev_tcp_get_socket (ctx.tcp), SOL_SOCKET, SO_RCVBUF, 64 * 1024));
#endif
  r_assert_cmpptr ((buf = r_buffer_new_dup (data, sizeof (data))), !=, NULL);
  for (sent = 0; sent < 32 * 1024 * 1024; sent += sizeof (data) + 2)
    r_assert_cmpint (r_rtc_crypto_transport_send (ctx.raw, buf), ==, R_RTC_OK);
  r_buffer_unref (buf);
  r_assert_cmpint (r_rtc_ice_transport_close (ctx.ice), ==, R_RTC_OK);
  test_ice_tcp_settle (&ctx);

  ctx.rxlen = 0;
  start = r_clock_get_time (ctx.clock);
  while (!ctx.closed) {
    /* Once it is dropped, what the systems have is all there is. */
    test_ice_tcp_count_max = r_clock_timeout_count (ctx.clock) > 0 ? ctx.rxlen + sent / part : RSIZE_MAX;
    r_assert (r_ev_tcp_recv_start (ctx.tcp, NULL, test_ice_tcp_count_some, &ctx, NULL));
    test_ice_tcp_run_until (&ctx, ctx.closed || ctx.rxlen >= test_ice_tcp_count_max);
    test_ice_tcp_settle (&ctx);
    if (!ctx.closed && r_clock_timeout_count (ctx.clock) > 0) {
      r_assert (r_test_clock_update_time (ctx.clock, r_clock_get_time (ctx.clock) + R_SECOND));
      test_ice_tcp_settle (&ctx);
    }
  }
  if (test_ice_tcp_slow[__i].all) {
    r_assert_cmpuint (ctx.rxlen, ==, sent);
  } else {
    r_assert_cmpuint (ctx.rxlen, <, sent);
    r_assert_cmpuint (r_clock_get_time (ctx.clock) - start, ==, 10 * R_SECOND);
  }
  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

/* Media that the peer doesn't take in time is dropped, unlike what has to arrive. */
RTEST (rrtcicetransport, tcp_media_is_dropped, RTEST_FAST | RTEST_SYSTEM)
{
  static ruint8 data[60000];
  TestIceTcpCtx ctx;
  RBuffer * media, * dtls;
  RRtcError err;
  rsize sent;

  test_ice_tcp_setup (&ctx, "passive", "127.0.0.1", TRUE);
  test_ice_tcp_connect (&ctx);
  r_assert (r_ev_tcp_recv_stop (ctx.tcp));
  data[0] = 0x80;
  r_assert_cmpptr ((media = r_buffer_new_dup (data, sizeof (data))), !=, NULL);
  data[0] = 0x16;
  r_assert_cmpptr ((dtls = r_buffer_new_dup (data, sizeof (data))), !=, NULL);

  /* It takes what the system buffers, and then not much more. */
  for (sent = 0; (err = r_rtc_crypto_transport_send (ctx.raw, media)) == R_RTC_OK; sent += sizeof (data)) {
    r_assert_cmpuint (sent, <, 64 * 1024 * 1024);
    r_ev_loop_run (ctx.loop, R_EV_LOOP_RUN_NOWAIT);
  }
  r_assert_cmpint (err, ==, R_RTC_IO_ERROR);
  r_assert_cmpint (r_rtc_crypto_transport_send (ctx.raw, dtls), ==, R_RTC_OK);
  r_assert (test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_CONNECTED));

  ctx.rxlen = 0;
  r_assert (r_ev_tcp_recv_start (ctx.tcp, NULL, test_ice_tcp_count, &ctx, NULL));
  test_ice_tcp_run_until (&ctx, r_rtc_crypto_transport_send (ctx.raw, media) == R_RTC_OK);
  r_buffer_unref (media);
  r_buffer_unref (dtls);
  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

static const ruint test_ice_tcp_linger_ooms[] = { 0, 1 };

/* Without memory for the second it takes, the connection is dropped at once. */
RTEST_LOOP (rrtcicetransport, tcp_close_out_of_memory, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_ice_tcp_linger_ooms))
{
  TestIceTcpCtx ctx;

  test_ice_tcp_setup (&ctx, "passive", "127.0.0.1", TRUE);
  test_ice_tcp_connect (&ctx);
  test_ice_tcp_send_media (&ctx, R_RTC_OK);

  r_test_oom_install ();
  r_test_oom_arm (test_ice_tcp_linger_ooms[__i]);
  r_assert_cmpint (r_rtc_ice_transport_close (ctx.ice), ==, R_RTC_OK);
  r_assert_cmpuint (r_test_oom_disarm (), >, 0);
  r_test_oom_uninstall ();
  r_assert_cmpuint (r_clock_timeout_count (ctx.clock), ==, 0);
  test_ice_tcp_run_until (&ctx, ctx.closed);
  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

#ifdef R_OS_LINUX
/* The transport's end of the connection. */
static int
test_ice_tcp_fd (TestIceTcpCtx * ctx)
{
  RSocketAddress * addr = r_ev_tcp_get_local_address (ctx->tcp);
  ruint16 port = r_socket_address_ipv4_get_port (addr);
  int fd, ret = -1, found = 0;

  for (fd = 0; fd < 1024; fd++) {
    struct sockaddr_in peer;
    socklen_t size = sizeof (peer);

    if (getpeername (fd, (struct sockaddr *) &peer, &size) == 0 &&
        peer.sin_family == AF_INET && ntohs (peer.sin_port) == port) {
      ret = fd;
      found++;
    }
  }
  r_assert_cmpint (found, ==, 1);
  r_socket_address_unref (addr);
  return ret;
}

/* Take the write side of the transport's connection away. */
static void
test_ice_tcp_shutdown_write (TestIceTcpCtx * ctx)
{
  r_assert_cmpint (shutdown (test_ice_tcp_fd (ctx), SHUT_WR), ==, 0);
}

static const rboolean test_ice_tcp_active[] = { FALSE, TRUE };

/* A connection over which the peer doesn't give its consent any longer is dropped. The peer can
 * give it over another one. */
RTEST_LOOP (rrtcicetransport, tcp_consent, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_ice_tcp_active))
{
  TestIceTcpCtx ctx;
  RClockTime start;
  ruint checks;

  if (test_ice_tcp_active[__i]) {
    test_ice_tcp_connect_active (&ctx, TRUE);
  } else {
    test_ice_tcp_setup (&ctx, "passive", "127.0.0.1", TRUE);
    test_ice_tcp_connect (&ctx);
  }

  test_ice_tcp_wait_checks (&ctx);
  start = r_clock_get_time (ctx.clock);
  while (r_clock_get_time (ctx.clock) - start < 60 * R_SECOND) {
    checks = ctx.checks;
    test_ice_tcp_skip (&ctx);
    test_ice_tcp_run_until (&ctx, ctx.checks > checks);
    /* The packet of the peer comes after its response. */
    test_ice_tcp_exchange (&ctx);
  }

  ctx.answer = FALSE;
  ctx.checks = 0;
  start = r_clock_get_time (ctx.clock);
  while (test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_CONNECTED)) {
    checks = ctx.checks;
    test_ice_tcp_skip (&ctx);
    test_ice_tcp_run_until (&ctx, ctx.checks > checks || !test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_CONNECTED));
  }
  r_assert (test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_DISCONNECTED));
  r_assert_cmpuint (r_clock_get_time (ctx.clock) - start, <=, 30 * R_SECOND);
  r_assert_cmpuint (r_clock_get_time (ctx.clock) - start, >, 20 * R_SECOND);
  r_assert_cmpuint (ctx.checks, >=, 4);
  test_ice_tcp_send_media (&ctx, R_RTC_WRONG_STATE);
  test_ice_tcp_run_until (&ctx, ctx.closed);

  test_ice_tcp_hangup (&ctx);
  if (test_ice_tcp_active[__i]) {
    ctx.answer = TRUE;
    test_ice_tcp_skip (&ctx);
    test_ice_tcp_run_until (&ctx, test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_CONNECTED));
    test_ice_tcp_exchange (&ctx);
  } else {
    r_assert_cmpuint (r_clock_timeout_count (ctx.clock), ==, 1);    /* until it fails */
    test_ice_tcp_connect (&ctx);
  }
  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

/* Whether the peer says so over a new connection, and the state it finds then. */
static const struct {
  rboolean active, again;
  RRtcIceState state;
} test_ice_tcp_revoked[] = {
  { FALSE, FALSE, R_RTC_ICE_STATE_CONNECTED },
  { TRUE,  FALSE, R_RTC_ICE_STATE_CONNECTED },
  { FALSE, TRUE,  R_RTC_ICE_STATE_CONNECTED },
  { FALSE, TRUE,  R_RTC_ICE_STATE_DISCONNECTED },
  { TRUE,  TRUE,  R_RTC_ICE_STATE_DISCONNECTED },
  { FALSE, TRUE,  R_RTC_ICE_STATE_FAILED },
};

/* A peer that says that it doesn't consent any longer isn't asked over another connection. It can
 * say so when it is asked for that, or when it is checked over a new connection. */
RTEST_LOOP (rrtcicetransport, tcp_consent_revoked, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_ice_tcp_revoked))
{
  const rboolean active = test_ice_tcp_revoked[__i].active;
  const RRtcIceState state = test_ice_tcp_revoked[__i].state;
  const ruint states = state == R_RTC_ICE_STATE_CONNECTED ? 1 : 2;
  static TestIceTcpCtx prev;
  TestIceTcpCtx ctx;
  TestIceStates told = { 0 };
  REvTCP * old = NULL;

  if (active) {
    test_ice_tcp_connect_active (&ctx, TRUE);
  } else {
    test_ice_tcp_setup (&ctx, "passive", "127.0.0.1", TRUE);
    test_ice_tcp_connect (&ctx);
  }
  test_ice_tcp_wait_checks (&ctx);
  r_assert_cmpint (r_rtc_ice_transport_set_on_state_change (ctx.ice, test_ice_state_changed, &told), ==, R_RTC_OK);

  ctx.error = 403;
  if (test_ice_tcp_revoked[__i].again) {
    if (state == R_RTC_ICE_STATE_CONNECTED) {
      r_memset (&prev, 0, sizeof (prev));
      old = test_ice_tcp_keep (&ctx);
      r_assert (r_ev_tcp_recv_stop (old));
      r_assert (r_ev_tcp_recv_start (old, NULL, test_ice_tcp_recv, &prev, NULL));
    } else {
      test_ice_tcp_hangup (&ctx);
      test_ice_tcp_run_until (&ctx, told.count == 1);
      r_assert_cmpint (told.states[0], ==, R_RTC_ICE_STATE_DISCONNECTED);
    }
    if (state == R_RTC_ICE_STATE_FAILED) {
      test_ice_tcp_skip (&ctx);
      test_ice_tcp_run_until (&ctx, told.count == 2);
    }
    if (active) {
      test_ice_tcp_skip (&ctx);
      test_ice_tcp_run_until (&ctx, ctx.tcp != NULL);
    } else {
      test_ice_tcp_dial (&ctx);
      test_ice_tcp_send_check (&ctx);
    }
  } else {
    test_ice_tcp_skip (&ctx);
  }
  test_ice_tcp_run_until (&ctx, ctx.closed);
  test_ice_tcp_settle (&ctx);
  r_assert_cmpuint (told.count, ==, states);
  r_assert_cmpint (told.states[states - 1], ==, R_RTC_ICE_STATE_FAILED);
  r_assert_cmpuint (r_clock_timeout_count (ctx.clock), ==, 0);
  test_ice_tcp_send_media (&ctx, R_RTC_WRONG_STATE);
  if (old != NULL) {
    test_ice_tcp_run_until (&ctx, prev.closed);
    test_ice_tcp_reset (&ctx, old);
  }

  ctx.error = 0;
  test_ice_tcp_hangup (&ctx);
  if (active) {
    test_ice_tcp_add_remote (&ctx, test_ice_tcp_candidate ("3", ctx.addr, "passive"));
  } else {
    /* A check has its response, as over UDP, but is not a reason to check the peer. */
    test_ice_tcp_dial (&ctx);
    test_ice_tcp_send_check (&ctx);
    test_ice_tcp_run_until (&ctx, ctx.responses > 0);
    test_ice_tcp_settle (&ctx);
    r_assert_cmpuint (ctx.checks, ==, 0);
  }
  r_assert_cmpuint (r_clock_timeout_count (ctx.clock), ==, 0);
  test_ice_tcp_send_media (&ctx, R_RTC_WRONG_STATE);
  r_assert_cmpuint (told.count, ==, states);
  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

/* A small packet doesn't wait for the one before it to be acknowledged. */
RTEST_LOOP (rrtcicetransport, tcp_sends_at_once, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_ice_tcp_active))
{
  TestIceTcpCtx ctx;
  int nodelay = 0;
  socklen_t size = sizeof (nodelay);

  if (test_ice_tcp_active[__i]) {
    test_ice_tcp_connect_active (&ctx, TRUE);
  } else {
    test_ice_tcp_setup (&ctx, "passive", "127.0.0.1", TRUE);
    test_ice_tcp_connect (&ctx);
  }
  r_assert_cmpint (getsockopt (test_ice_tcp_fd (&ctx), IPPROTO_TCP, TCP_NODELAY, &nodelay, &size), ==, 0);
  r_assert_cmpint (nodelay, !=, 0);

  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

/* The peer is still there and nothing arrives from it, so only the failure of a send
 * tells that the connection is of no use. */
RTEST_LOOP (rrtcicetransport, tcp_send_fails, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_ice_tcp_active))
{
  TestIceTcpCtx ctx;

  if (test_ice_tcp_active[__i]) {
    test_ice_tcp_connect_active (&ctx, TRUE);
  } else {
    test_ice_tcp_setup (&ctx, "passive", "127.0.0.1", TRUE);
    test_ice_tcp_connect (&ctx);
  }
  test_ice_tcp_shutdown_write (&ctx);
  test_ice_tcp_run_until (&ctx, ctx.closed);
  test_ice_tcp_settle (&ctx);
  r_assert (test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_CONNECTED));

  test_ice_tcp_send_media (&ctx, R_RTC_OK);
  test_ice_tcp_send_media (&ctx, R_RTC_OK);
  test_ice_tcp_run_until (&ctx, test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_DISCONNECTED));
  test_ice_tcp_send_media (&ctx, R_RTC_WRONG_STATE);

  /* It is replaced like any other that is lost. */
  test_ice_tcp_hangup (&ctx);
  ctx.closed = FALSE;
  if (test_ice_tcp_active[__i])
    test_ice_tcp_skip (&ctx);
  else
    test_ice_tcp_dial (&ctx);
  test_ice_tcp_run_until (&ctx, ctx.tcp != NULL);
  test_ice_tcp_send_check (&ctx);
  test_ice_tcp_run_until (&ctx, test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_CONNECTED));
  test_ice_tcp_exchange (&ctx);
  test_ice_tcp_teardown (&ctx);
}
RTEST_END;
#endif

/* The transport has dialed, and the peer doesn't respond to its check. */
static void
test_ice_tcp_start_check (TestIceTcpCtx * ctx)
{
  test_ice_tcp_setup (ctx, "active", "127.0.0.1", TRUE);
  test_ice_tcp_add_remote (ctx, test_ice_tcp_candidate ("2", ctx->addr, "passive"));
  test_ice_tcp_run_until (ctx, ctx->tcp != NULL);
  test_ice_tcp_run_until (ctx, test_ice_tcp_is_waiting (ctx));
}

/* Any new candidate gives a transport that has failed another chance. */
static void
test_ice_tcp_start_over (TestIceTcpCtx * ctx)
{
  test_ice_tcp_run_until (ctx, test_ice_tcp_is (ctx, R_RTC_ICE_STATE_FAILED));
  r_assert_cmpuint (r_clock_timeout_count (ctx->clock), ==, 0);
  if (ctx->tcp != NULL)
    test_ice_tcp_hangup (ctx);

  ctx->error = 0;
  ctx->answer = TRUE;
  test_ice_tcp_add_remote (ctx, test_ice_host_candidate ("3", ctx->addr));
  r_assert (test_ice_tcp_is (ctx, R_RTC_ICE_STATE_CHECKING));
  test_ice_tcp_run_until (ctx, ctx->tcp != NULL);
  test_ice_tcp_run_until (ctx, test_ice_tcp_is_waiting (ctx));
  test_ice_tcp_skip (ctx);
  test_ice_tcp_run_until (ctx, ctx->checks > 0);
  test_ice_tcp_send_check (ctx);
  test_ice_tcp_run_until (ctx, test_ice_tcp_is (ctx, R_RTC_ICE_STATE_CONNECTED));
  test_ice_tcp_exchange (ctx);
}

static const rboolean test_ice_tcp_check_sent[] = { FALSE, TRUE };

/* There is nothing else to try when the peer closes the only connection. */
RTEST_LOOP (rrtcicetransport, tcp_peer_closes_unchecked, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_ice_tcp_check_sent))
{
  TestIceTcpCtx ctx;

  test_ice_tcp_start_check (&ctx);
  if (test_ice_tcp_check_sent[__i]) {
    test_ice_tcp_skip (&ctx);
    test_ice_tcp_run_until (&ctx, ctx.checks > 0);
  }
  r_assert (test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_CHECKING));
  test_ice_tcp_hangup (&ctx);
  if (!test_ice_tcp_check_sent[__i])    /* the pacing of the checks goes on */
    test_ice_tcp_skip (&ctx);
  test_ice_tcp_start_over (&ctx);
  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

RTEST (rrtcicetransport, tcp_peer_refuses_check, RTEST_FAST | RTEST_SYSTEM)
{
  TestIceTcpCtx ctx;

  test_ice_tcp_start_check (&ctx);
  ctx.error = 400;
  test_ice_tcp_skip (&ctx);
  test_ice_tcp_run_until (&ctx, ctx.checks > 0);
  test_ice_tcp_start_over (&ctx);
  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

#ifndef R_OS_WIN32    /* takes seconds to find out that nobody listens */
RTEST (rrtcicetransport, tcp_peer_refuses_connection, RTEST_FAST | RTEST_SYSTEM)
{
  TestIceTcpCtx ctx;

  test_ice_tcp_setup (&ctx, "active", "127.0.0.1", TRUE);
  test_ice_tcp_stop_listening (&ctx);
  test_ice_tcp_settle (&ctx);
  test_ice_tcp_add_remote (&ctx, test_ice_tcp_candidate ("2", ctx.addr, "passive"));
  r_assert (test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_CHECKING));
  test_ice_tcp_run_until (&ctx, test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_FAILED));
  test_ice_tcp_listen (&ctx);
  test_ice_tcp_start_over (&ctx);
  test_ice_tcp_teardown (&ctx);
}
RTEST_END;
#endif

#ifdef R_OS_LINUX
RTEST (rrtcicetransport, tcp_check_send_fails, RTEST_FAST | RTEST_SYSTEM)
{
  TestIceTcpCtx ctx;

  test_ice_tcp_start_check (&ctx);
  test_ice_tcp_shutdown_write (&ctx);
  test_ice_tcp_skip (&ctx);
  test_ice_tcp_start_over (&ctx);
  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

/* A listener that has no room for more connections leaves the next one pending. */
RTEST (rrtcicetransport, tcp_connection_pending, RTEST_FAST | RTEST_SYSTEM)
{
  TestIceTcpCtx ctx;
  RSocket * full, * first;
  RSocketAddress * addr;

  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_from_string ("127.0.0.1", 0)), !=, NULL);
  r_assert_cmpptr ((full = r_socket_new (R_SOCKET_FAMILY_IPV4,
          R_SOCKET_TYPE_STREAM, R_SOCKET_PROTOCOL_TCP)), !=, NULL);
  r_assert_cmpint (r_socket_bind (full, addr, FALSE), ==, R_SOCKET_OK);
  r_assert_cmpint (r_socket_listen_full (full, 0), ==, R_SOCKET_OK);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_socket_get_local_address (full)), !=, NULL);
  r_assert_cmpptr ((first = r_socket_new (R_SOCKET_FAMILY_IPV4,
          R_SOCKET_TYPE_STREAM, R_SOCKET_PROTOCOL_TCP)), !=, NULL);
  r_assert_cmpint (r_socket_connect (first, addr), >=, R_SOCKET_OK);

  test_ice_tcp_start_check (&ctx);
  test_ice_tcp_add_remote (&ctx, test_ice_tcp_candidate ("4", addr, "passive"));
  test_ice_tcp_skip (&ctx);
  test_ice_tcp_run_until (&ctx, ctx.checks > 0);
  test_ice_tcp_hangup (&ctx);
  r_assert (test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_CHECKING));

  r_socket_unref (first);
  r_socket_unref (full);
  r_socket_address_unref (addr);
  test_ice_tcp_teardown (&ctx);
}
RTEST_END;
#endif

/* The peer turns the check down. */
RTEST (rrtcicetransport, tcp_redial_error, RTEST_FAST | RTEST_SYSTEM)
{
  TestIceTcpCtx ctx;

  test_ice_tcp_connect_active (&ctx, TRUE);
  ctx.error = 500;
  test_ice_tcp_hangup (&ctx);
  test_ice_tcp_skip (&ctx);
  test_ice_tcp_run_until (&ctx, ctx.tcp != NULL);
  test_ice_tcp_run_until (&ctx, ctx.closed);
  r_assert_cmpuint (ctx.checks, ==, 1);
  r_assert (test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_DISCONNECTED));
  test_ice_tcp_hangup (&ctx);

  ctx.error = 0;
  test_ice_tcp_skip (&ctx);
  test_ice_tcp_run_until (&ctx, test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_CONNECTED));
  test_ice_tcp_exchange (&ctx);

  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

/* Something else had the transport dial before it was time to. */
RTEST (rrtcicetransport, tcp_redial_once, RTEST_FAST | RTEST_SYSTEM)
{
  TestIceTcpCtx ctx;
  REvTCP * tcp;

  test_ice_tcp_connect_active (&ctx, TRUE);
  test_ice_tcp_hangup (&ctx);
  test_ice_tcp_add_remote (&ctx, test_ice_host_candidate ("3", ctx.addr));
  test_ice_tcp_run_until (&ctx, test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_CONNECTED));
  tcp = ctx.tcp;
  test_ice_tcp_wait_checks (&ctx);
  r_assert_cmpptr (ctx.tcp, ==, tcp);
  test_ice_tcp_exchange (&ctx);

  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

/* The peer closes its connection, and accepts the next one. */
static void
test_ice_tcp_redial (TestIceTcpCtx * ctx)
{
  test_ice_tcp_hangup (ctx);
  test_ice_tcp_run_until (ctx, test_ice_tcp_is (ctx, R_RTC_ICE_STATE_DISCONNECTED));
  test_ice_tcp_skip (ctx);
  test_ice_tcp_run_until (ctx, test_ice_tcp_is (ctx, R_RTC_ICE_STATE_CONNECTED));
}

/* A peer that hangs up each time soon after it is connected isn't dialed for ever, but it is
 * given another chance once it has stayed for a while. */
RTEST (rrtcicetransport, tcp_peer_keeps_hanging_up, RTEST_FAST | RTEST_SYSTEM)
{
  TestIceTcpCtx ctx;
  RClockTime start;
  ruint i;

  test_ice_tcp_connect_active (&ctx, TRUE);
  for (i = 0; i < 3; i++)
    test_ice_tcp_redial (&ctx);

  test_ice_tcp_consent (&ctx);
  start = r_clock_get_time (ctx.clock);
  for (i = 0; i < 7; i++)
    test_ice_tcp_redial (&ctx);
  test_ice_tcp_hangup (&ctx);
  test_ice_tcp_run_until (&ctx, test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_FAILED));
  r_assert_cmpuint (r_clock_timeout_count (ctx.clock), ==, 0);
  r_assert_cmpuint (r_clock_get_time (ctx.clock) - start, ==, 15550 * R_MSECOND);

  test_ice_tcp_teardown (&ctx);
}
RTEST_END;

#ifndef R_OS_WIN32    /* takes seconds to find out that nobody listens */
RTEST (rrtcicetransport, tcp_redial_gives_up, RTEST_FAST | RTEST_SYSTEM)
{
  static const RRtcIceState states[] = {
    R_RTC_ICE_STATE_DISCONNECTED, R_RTC_ICE_STATE_FAILED, R_RTC_ICE_STATE_CONNECTED
  };
  TestIceTcpCtx ctx;
  TestIceStates told = { 0 };
  RClockTime start;
  ruint i;

  test_ice_tcp_connect_active (&ctx, TRUE);
  r_assert_cmpint (r_rtc_ice_transport_set_on_state_change (ctx.ice, test_ice_state_changed, &told), ==, R_RTC_OK);
  test_ice_tcp_stop_listening (&ctx);
  test_ice_tcp_hangup (&ctx);
  start = r_clock_get_time (ctx.clock);
  for (i = 0; i < 7; i++) {
    r_assert (test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_DISCONNECTED));
    test_ice_tcp_skip (&ctx);
    r_ev_loop_run (ctx.loop, R_EV_LOOP_RUN_NOWAIT);
    test_ice_tcp_run_until (&ctx, test_ice_tcp_is_waiting (&ctx) ||
        test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_FAILED));
  }
  r_assert (test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_FAILED));
  r_assert_cmpuint (r_clock_timeout_count (ctx.clock), ==, 0);
  r_assert_cmpuint (r_clock_get_time (ctx.clock) - start, ==, 15550 * R_MSECOND);

  /* A new candidate gives it another chance. */
  test_ice_tcp_listen (&ctx);
  test_ice_tcp_add_remote (&ctx, test_ice_host_candidate ("3", ctx.addr));
  test_ice_tcp_run_until (&ctx, test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_CONNECTED));
  test_ice_tcp_exchange (&ctx);

  /* That it's closed isn't told. */
  test_ice_tcp_teardown (&ctx);
  r_assert_cmpuint (told.count, ==, R_N_ELEMENTS (states));
  for (i = 0; i < told.count; i++)
    r_assert_cmpint (told.states[i], ==, states[i]);
}
RTEST_END;
#endif

#ifdef R_OS_LINUX
static const struct {
  const rchar * tcptype;    /* of the transport */
  ruint oommax;
} test_ice_tcp_ooms[] = {
  { "active", 1 }, { "active", 8 }, { "passive", 1 }, { "passive", 8 }
};

static void
test_ice_tcp_oom_recv (rpointer data, RBuffer * buf, REvTCP * tcp)
{
  rpointer thread = test_ice_oom_suspend ();

  test_ice_tcp_recv (data, buf, tcp);
  r_tss_set (&r_test_oom_armed, thread);
}

static void
test_ice_tcp_oom_use (TestIceTcpCtx * ctx, REvTCP * tcp)
{
  rpointer thread = test_ice_oom_suspend ();

  if (ctx->tcp != NULL)
    r_ev_tcp_unref (ctx->tcp);
  ctx->tcp = tcp;
  ctx->closed = FALSE;
  ctx->rxlen = 0;
  /* Or what it sends could wait for longer than the hops. */
  r_assert (r_socket_set_option (r_ev_tcp_get_socket (tcp), IPPROTO_TCP, TCP_NODELAY, 1));
  r_assert (r_ev_tcp_recv_start (tcp, NULL, test_ice_tcp_oom_recv, ctx, NULL));
  r_tss_set (&r_test_oom_armed, thread);
}

static void
test_ice_tcp_oom_connected (rpointer data, REvTCP * tcp, int status)
{
  if (status == 0)
    test_ice_tcp_oom_use (data, r_ev_tcp_ref (tcp));
  else
    ((TestIceTcpCtx *) data)->closed = TRUE;
}

static void
test_ice_tcp_oom_accepted (rpointer data, REvTCP * tcp, REvTCP * listener)
{
  (void) listener;

  test_ice_tcp_oom_use (data, r_ev_tcp_ref (tcp));
}

static void
test_ice_tcp_oom_add_remote (TestIceTcpCtx * ctx, RRtcIceCandidate * cand)
{
  RRtcError err;

  while ((err = r_rtc_ice_transport_add_remote_candidate (ctx->ice, cand)) != R_RTC_OK)
    r_assert_cmpint (err, ==, R_RTC_OOM);
}

/* Whichever side dials gets a connection if there is none, and the peer nominates the pair. */
static void
test_ice_tcp_oom_step (TestIceTcpCtx * ctx, RRtcIceCandidate * cand)
{
  rpointer thread = test_ice_oom_suspend ();

  if (ctx->tcp != NULL && ctx->closed)
    test_ice_tcp_hangup (ctx);
  if (ctx->tcp != NULL) {
    test_ice_tcp_send_check (ctx);
  } else if (ctx->listener == NULL) {
    REvTCP * tcp;

    r_assert_cmpptr ((tcp = r_ev_tcp_new (R_SOCKET_FAMILY_IPV4, ctx->loop)), !=, NULL);
    ctx->tcp = tcp;
    ctx->closed = FALSE;
    r_ev_tcp_connect (tcp, ctx->addr, test_ice_tcp_oom_connected, ctx, NULL);
  }
  r_tss_set (&r_test_oom_armed, thread);

  test_ice_run_hops (ctx->loop, 4);
  if (r_clock_timeout_count (ctx->clock) > 0)
    test_ice_tcp_skip (ctx);
  test_ice_run_hops (ctx->loop, 4);
  if (ctx->listener != NULL && (ctx->tcp == NULL || ctx->closed))
    test_ice_tcp_oom_add_remote (ctx, cand);
}

RTEST_LOOP (rrtcicetransport, tcp_out_of_memory, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_ice_tcp_ooms))
{
  const rboolean active = r_strcmp (test_ice_tcp_ooms[__i].tcptype, "active") == 0;
  RRtcIceCandidate * cand;
  ruint i, n = 0, failed;

  r_test_oom_install ();
  r_test_oom_max = test_ice_tcp_ooms[__i].oommax;
  do {
    TestIceTcpCtx ctx;

    test_ice_tcp_setup (&ctx, test_ice_tcp_ooms[__i].tcptype, "127.0.0.1", TRUE);
    ctx.answer = TRUE;
    if (active) {
      test_ice_tcp_stop_listening (&ctx);
      r_ev_loop_run (ctx.loop, R_EV_LOOP_RUN_NOWAIT);
      r_assert_cmpptr ((ctx.listener = r_ev_tcp_new_bind (ctx.from, ctx.loop)), !=, NULL);
      r_assert_cmpint (r_ev_tcp_listen (ctx.listener, 8, test_ice_tcp_oom_accepted, &ctx, NULL), ==, R_SOCKET_OK);
    }
    r_assert_cmpptr ((cand = test_ice_tcp_candidate ("2", active ? ctx.addr : ctx.from,
            active ? "passive" : "active")), !=, NULL);

    r_test_oom_arm (n++);
    test_ice_tcp_oom_add_remote (&ctx, cand);
    for (i = 0; i < 40 && !test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_CONNECTED); i++)
      test_ice_tcp_oom_step (&ctx, cand);
    failed = r_test_oom_disarm ();
    r_assert_cmpint (r_rtc_ice_transport_get_state (ctx.ice), ==, R_RTC_ICE_STATE_CONNECTED);

    r_rtc_ice_candidate_unref (cand);
    test_ice_tcp_teardown (&ctx);
  } while (failed > 0);
  r_test_oom_uninstall ();
  r_assert_cmpuint (n, >, 20);
}
RTEST_END;

/* The transport can't even start to dial, as the process is out of sockets. */
RTEST (rrtcicetransport, tcp_redial_without_socket, RTEST_FAST | RTEST_SYSTEM)
{
  TestIceTcpCtx ctx;
  struct rlimit lim;
  rlim_t was;
  int fd;

  test_ice_tcp_connect_active (&ctx, TRUE);
  test_ice_tcp_hangup (&ctx);

  r_assert_cmpint (getrlimit (RLIMIT_NOFILE, &lim), ==, 0);
  r_assert_cmpint ((fd = open ("/dev/null", O_RDONLY)), >=, 0);
  close (fd);
  was = lim.rlim_cur;
  lim.rlim_cur = (rlim_t) fd;
  r_assert_cmpint (setrlimit (RLIMIT_NOFILE, &lim), ==, 0);
  test_ice_tcp_skip (&ctx);
  test_ice_tcp_settle (&ctx);
  lim.rlim_cur = was;
  r_assert_cmpint (setrlimit (RLIMIT_NOFILE, &lim), ==, 0);
  r_assert_cmpptr (ctx.tcp, ==, NULL);
  r_assert (test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_DISCONNECTED));

  test_ice_tcp_skip (&ctx);
  test_ice_tcp_run_until (&ctx, test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_CONNECTED));
  test_ice_tcp_exchange (&ctx);

  test_ice_tcp_teardown (&ctx);
}
RTEST_END;
#endif

static const rboolean test_ice_tcp_closes[] = { TRUE, FALSE };

/* The transport is closed, or freed without that. */
RTEST_LOOP (rrtcicetransport, close_before_tcp_redial, RTEST_FAST | RTEST_SYSTEM, 0, R_N_ELEMENTS (test_ice_tcp_closes))
{
  TestIceTcpCtx ctx;

  test_ice_tcp_connect_active (&ctx, test_ice_tcp_closes[__i]);
  test_ice_tcp_hangup (&ctx);
  r_assert (test_ice_tcp_is (&ctx, R_RTC_ICE_STATE_DISCONNECTED));
  r_assert_cmpuint (r_clock_timeout_count (ctx.clock), ==, 2);
  if (!test_ice_tcp_closes[__i]) {
    r_rtc_ice_transport_unref (ctx.ice);
    ctx.ice = NULL;
  }
  test_ice_tcp_teardown (&ctx);
}
RTEST_END;
#endif /* !(R_OS_WIN32 && R_EV_USE_RPOLL) */
