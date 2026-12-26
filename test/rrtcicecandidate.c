#include <rlib/rrtc.h>
#include "oomhook.h"

RTEST (rrtcicecandidate, new, RTEST_FAST)
{
  RRtcIceCandidate * cand;

  r_assert_cmpptr (r_rtc_ice_candidate_new (R_STR_WITH_SIZE_ARGS ("tmp"), 0,
        R_RTC_ICE_COMPONENT_RTP, R_RTC_ICE_PROTO_UDP, "10.0.0.1", 47523, 42), ==, NULL);
  r_assert_cmpptr (r_rtc_ice_candidate_new (R_STR_WITH_SIZE_ARGS ("tmp"), 0,
        R_RTC_ICE_COMPONENT_RTP, R_RTC_ICE_PROTO_UDP, NULL, 47523, R_RTC_ICE_CANDIDATE_HOST), ==, NULL);
  r_assert_cmpptr (r_rtc_ice_candidate_new (R_STR_WITH_SIZE_ARGS ("tmp"), 0,
        R_RTC_ICE_COMPONENT_RTP, R_RTC_ICE_PROTO_UDP, "foobar", 47523, R_RTC_ICE_CANDIDATE_HOST), ==, NULL);
  r_assert_cmpptr (r_rtc_ice_candidate_new (R_STR_WITH_SIZE_ARGS ("tmp"), 0,
        R_RTC_ICE_COMPONENT_RTP, 42, "10.0.0.1", 47523, R_RTC_ICE_CANDIDATE_HOST), ==, NULL);
  r_assert_cmpptr (r_rtc_ice_candidate_new (R_STR_WITH_SIZE_ARGS ("tmp"), 0,
        42, R_RTC_ICE_PROTO_UDP, "10.0.0.1", 47523, R_RTC_ICE_CANDIDATE_HOST), ==, NULL);
  r_assert_cmpptr (r_rtc_ice_candidate_new (NULL, 0, 0,
        R_RTC_ICE_COMPONENT_RTP, R_RTC_ICE_PROTO_UDP, "10.0.0.1", 47523, R_RTC_ICE_CANDIDATE_HOST), ==, NULL);

  r_assert_cmpptr ((cand = r_rtc_ice_candidate_new (R_STR_WITH_SIZE_ARGS ("tmp"), 0,
        R_RTC_ICE_COMPONENT_RTP, R_RTC_ICE_PROTO_UDP, "10.0.0.1", 47523,
        R_RTC_ICE_CANDIDATE_HOST)), !=, NULL);
  r_assert_cmpint (r_rtc_ice_candidate_get_type (cand), ==, R_RTC_ICE_CANDIDATE_HOST);
  r_assert_cmpint (r_rtc_ice_candidate_get_component (cand), ==, R_RTC_ICE_COMPONENT_RTP);
  r_assert_cmpint (r_rtc_ice_candidate_get_protocol (cand), ==, R_RTC_ICE_PROTO_UDP);
  r_assert_cmpuint (r_rtc_ice_candidate_get_pri (cand), ==, 0);
  r_assert_cmpuint (r_rtc_ice_candidate_ext_count (cand), ==, 0);
  r_rtc_ice_candidate_unref (cand);
}
RTEST_END;

RTEST (rrtcicecandidate, new_from_sdp, RTEST_FAST)
{
  RRtcIceCandidate * cand;
  RSocketAddress * addr;
  const RStrKV * kv;
  rchar * tmp;

  r_assert_cmpptr (r_rtc_ice_candidate_new_from_sdp_attrib_value (NULL, 0), ==, NULL);
  r_assert_cmpptr (r_rtc_ice_candidate_new_from_sdp_attrib_value ("foobar", -1), ==, NULL);

  r_assert_cmpptr ((cand = r_rtc_ice_candidate_new_from_sdp_attrib_value (
          R_STR_WITH_SIZE_ARGS ("1467250027 1 udp 2122260223 127.0.0.1 56148 typ host generation 0"))), !=, NULL);
  r_assert_cmpstr (r_rtc_ice_candidate_get_foundation (cand), ==, "1467250027");
  r_assert_cmpint (r_rtc_ice_candidate_get_component (cand), ==, R_RTC_ICE_COMPONENT_RTP);
  r_assert_cmpint (r_rtc_ice_candidate_get_protocol (cand), ==, R_RTC_ICE_PROTO_UDP);
  r_assert_cmpuint (r_rtc_ice_candidate_get_pri (cand), ==, RUINT64_CONSTANT (2122260223));
  r_assert_cmpptr ((addr = r_rtc_ice_candidate_get_addr (cand)), !=, NULL);
  r_assert_cmpstr ((tmp = r_socket_address_to_str (addr)), ==, "127.0.0.1:56148"); r_free (tmp);
  r_socket_address_unref (addr);
  r_assert_cmpint (r_rtc_ice_candidate_get_type (cand), ==, R_RTC_ICE_CANDIDATE_HOST);
  r_assert_cmpptr (r_rtc_ice_candidate_get_raddr (cand), ==, NULL);
  r_assert_cmpuint (r_rtc_ice_candidate_ext_count (cand), ==, 1);
  r_assert_cmpptr ((kv = r_rtc_ice_candidate_get_ext (cand, 0)), !=, NULL);
  r_assert_cmpstr ((tmp = r_str_kv_dup_key (kv)), ==, "generation"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_str_kv_dup_value (kv)), ==, "0"); r_free (tmp);
  r_rtc_ice_candidate_unref (cand);

  r_assert_cmpptr ((cand = r_rtc_ice_candidate_new_from_sdp_attrib_value (
          R_STR_WITH_SIZE_ARGS ("550891826 2 udp 15108212 137.10.230.30 39641 typ relay raddr 8.16.8.16 rport 65427 generation 0"))), !=, NULL);
  r_assert_cmpstr (r_rtc_ice_candidate_get_foundation (cand), ==, "550891826");
  r_assert_cmpint (r_rtc_ice_candidate_get_component (cand), ==, R_RTC_ICE_COMPONENT_RTCP);
  r_assert_cmpint (r_rtc_ice_candidate_get_protocol (cand), ==, R_RTC_ICE_PROTO_UDP);
  r_assert_cmpuint (r_rtc_ice_candidate_get_pri (cand), ==, RUINT64_CONSTANT (15108212));
  r_assert_cmpptr ((addr = r_rtc_ice_candidate_get_addr (cand)), !=, NULL);
  r_assert_cmpstr ((tmp = r_socket_address_to_str (addr)), ==, "137.10.230.30:39641"); r_free (tmp);
  r_socket_address_unref (addr);
  r_assert_cmpint (r_rtc_ice_candidate_get_type (cand), ==, R_RTC_ICE_CANDIDATE_RELAY);
  r_assert_cmpptr ((addr = r_rtc_ice_candidate_get_raddr (cand)), !=, NULL);
  r_assert_cmpstr ((tmp = r_socket_address_to_str (addr)), ==, "8.16.8.16:65427"); r_free (tmp);
  r_socket_address_unref (addr);
  r_assert_cmpuint (r_rtc_ice_candidate_ext_count (cand), ==, 1);
  r_assert_cmpptr ((kv = r_rtc_ice_candidate_get_ext (cand, 0)), !=, NULL);
  r_assert_cmpstr ((tmp = r_str_kv_dup_key (kv)), ==, "generation"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_str_kv_dup_value (kv)), ==, "0"); r_free (tmp);
  r_rtc_ice_candidate_unref (cand);

  r_assert_cmpptr ((cand = r_rtc_ice_candidate_new_from_sdp_attrib_value (
          R_STR_WITH_SIZE_ARGS ("foobar 1 udp 25148212 127.0.0.1 1337 typ host"))), !=, NULL);
  r_assert_cmpstr (r_rtc_ice_candidate_get_foundation (cand), ==, "foobar");
  r_assert_cmpint (r_rtc_ice_candidate_get_component (cand), ==, R_RTC_ICE_COMPONENT_RTP);
  r_assert_cmpint (r_rtc_ice_candidate_get_protocol (cand), ==, R_RTC_ICE_PROTO_UDP);
  r_assert_cmpuint (r_rtc_ice_candidate_get_pri (cand), ==, RUINT64_CONSTANT (25148212));
  r_assert_cmpptr ((addr = r_rtc_ice_candidate_get_addr (cand)), !=, NULL);
  r_assert_cmpstr ((tmp = r_socket_address_to_str (addr)), ==, "127.0.0.1:1337"); r_free (tmp);
  r_socket_address_unref (addr);
  r_assert_cmpint (r_rtc_ice_candidate_get_type (cand), ==, R_RTC_ICE_CANDIDATE_HOST);
  r_assert_cmpptr ((addr = r_rtc_ice_candidate_get_raddr (cand)), ==, NULL);
  r_assert_cmpuint (r_rtc_ice_candidate_ext_count (cand), ==, 0);
  r_rtc_ice_candidate_unref (cand);
}
RTEST_END;

RTEST (rrtcicecandidate, new_from_sdp_malformed, RTEST_FAST)
{
  /* Values that match the candidate grammar shape but are otherwise
   * invalid must return NULL, never crash.  In particular an address
   * that fails to parse used to leave the candidate NULL while the
   * raddr / extension parsing kept dereferencing it. */

  /* Unparseable address, with trailing extension tokens (regression:
   * dereferenced the NULL candidate while parsing "generation 0"). */
  r_assert_cmpptr (r_rtc_ice_candidate_new_from_sdp_attrib_value (
        R_STR_WITH_SIZE_ARGS ("foo 1 udp 100 999.999.999.999 1337 typ host generation 0")), ==, NULL);
  /* Unparseable address, with trailing raddr / rport tokens. */
  r_assert_cmpptr (r_rtc_ice_candidate_new_from_sdp_attrib_value (
        R_STR_WITH_SIZE_ARGS ("foo 2 udp 100 999.999.999.999 1337 typ relay raddr 8.8.8.8 rport 5 generation 0")), ==, NULL);
  /* Unparseable address, no trailing tokens. */
  r_assert_cmpptr (r_rtc_ice_candidate_new_from_sdp_attrib_value (
        R_STR_WITH_SIZE_ARGS ("foo 1 udp 100 not-an-ip 1337 typ host")), ==, NULL);
  /* Invalid component (not 1 or 2). */
  r_assert_cmpptr (r_rtc_ice_candidate_new_from_sdp_attrib_value (
        R_STR_WITH_SIZE_ARGS ("foo 3 udp 100 127.0.0.1 1337 typ host")), ==, NULL);
  /* Invalid transport protocol. */
  r_assert_cmpptr (r_rtc_ice_candidate_new_from_sdp_attrib_value (
        R_STR_WITH_SIZE_ARGS ("foo 1 sctp 100 127.0.0.1 1337 typ host")), ==, NULL);
  /* Invalid candidate type. */
  r_assert_cmpptr (r_rtc_ice_candidate_new_from_sdp_attrib_value (
        R_STR_WITH_SIZE_ARGS ("foo 1 udp 100 127.0.0.1 1337 typ bogus")), ==, NULL);
}
RTEST_END;

RTEST (rrtcicecandidate, add_ext, RTEST_FAST)
{
  RRtcIceCandidate * cand;
  const RStrKV * kv;
  rchar * tmp;

  r_assert_cmpptr ((cand = r_rtc_ice_candidate_new (R_STR_WITH_SIZE_ARGS ("tmp"), 0,
        R_RTC_ICE_COMPONENT_RTP, R_RTC_ICE_PROTO_UDP, "10.0.0.1", 47523,
        R_RTC_ICE_CANDIDATE_HOST)), !=, NULL);
  r_assert_cmpint (r_rtc_ice_candidate_get_type (cand), ==, R_RTC_ICE_CANDIDATE_HOST);
  r_assert_cmpint (r_rtc_ice_candidate_get_component (cand), ==, R_RTC_ICE_COMPONENT_RTP);
  r_assert_cmpint (r_rtc_ice_candidate_get_protocol (cand), ==, R_RTC_ICE_PROTO_UDP);
  r_assert_cmpuint (r_rtc_ice_candidate_get_pri (cand), ==, 0);
  r_assert_cmpuint (r_rtc_ice_candidate_ext_count (cand), ==, 0);

  r_assert_cmpint (r_rtc_ice_candidate_add_ext (cand, "generation", -1, "0", -1), ==, R_RTC_OK);
  r_assert_cmpuint (r_rtc_ice_candidate_ext_count (cand), ==, 1);
  r_assert_cmpptr ((kv = r_rtc_ice_candidate_get_ext (cand, 0)), !=, NULL);
  r_assert_cmpstr ((tmp = r_str_kv_dup_key (kv)), ==, "generation"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_str_kv_dup_value (kv)), ==, "0"); r_free (tmp);

  r_rtc_ice_candidate_unref (cand);
}
RTEST_END;

RTEST (rrtcicecandidate, to_string, RTEST_FAST)
{
  RRtcIceCandidate * cand;
  rchar * tmp;

  r_assert_cmpptr ((cand = r_rtc_ice_candidate_new (R_STR_WITH_SIZE_ARGS ("tmp"), 0,
          R_RTC_ICE_COMPONENT_RTP, R_RTC_ICE_PROTO_UDP, "10.0.0.1", 47523,
          R_RTC_ICE_CANDIDATE_HOST)), !=, NULL);
  r_assert_cmpint (r_rtc_ice_candidate_add_ext (cand, "generation", -1, "0", -1), ==, R_RTC_OK);
  r_assert_cmpstr ((tmp = r_rtc_ice_candidate_to_string (cand)), ==,
      "tmp 1 udp 0 10.0.0.1 47523 typ host generation 0"); r_free (tmp);
  r_rtc_ice_candidate_unref (cand);

  r_assert_cmpptr ((cand = r_rtc_ice_candidate_new (
          R_STR_WITH_SIZE_ARGS ("1467250027"), RUINT64_CONSTANT (2122260223),
        R_RTC_ICE_COMPONENT_RTP, R_RTC_ICE_PROTO_UDP, "127.0.0.1", 56148,
        R_RTC_ICE_CANDIDATE_HOST)), !=, NULL);
  r_assert_cmpint (r_rtc_ice_candidate_add_ext (cand, "generation", -1, "0", -1), ==, R_RTC_OK);
  r_assert_cmpstr ((tmp = r_rtc_ice_candidate_to_string (cand)), ==,
      "1467250027 1 udp 2122260223 127.0.0.1 56148 typ host generation 0"); r_free (tmp);
  r_rtc_ice_candidate_unref (cand);

  r_assert_cmpptr ((cand = r_rtc_ice_candidate_new (
          R_STR_WITH_SIZE_ARGS ("1467250027"), RUINT64_CONSTANT (2122260222),
        R_RTC_ICE_COMPONENT_RTCP, R_RTC_ICE_PROTO_UDP, "94.9.0.11", 56149,
        R_RTC_ICE_CANDIDATE_SRFLX)), !=, NULL);
  r_assert_cmpint (r_rtc_ice_candidate_add_ext (cand, "dummy", -1, "foobar", -1), ==, R_RTC_OK);
  r_assert_cmpstr ((tmp = r_rtc_ice_candidate_to_string (cand)), ==,
      "1467250027 2 udp 2122260222 94.9.0.11 56149 typ srflx dummy foobar"); r_free (tmp);
  r_rtc_ice_candidate_unref (cand);
}
RTEST_END;

RTEST (rrtcicecandidate, ipv6, RTEST_FAST)
{
  /* The SDP candidate grammar (RFC 8839) uses the same shape for IPv4
   * and IPv6 connection addresses -- IPv6 literals appear unbracketed
   * with port as a separate token.  Verify both directions handle v6. */
  RRtcIceCandidate * cand;
  RSocketAddress * addr;
  rchar * tmp;

  /* Construct directly. */
  r_assert_cmpptr ((cand = r_rtc_ice_candidate_new (R_STR_WITH_SIZE_ARGS ("tmp"), 0,
          R_RTC_ICE_COMPONENT_RTP, R_RTC_ICE_PROTO_UDP, "fe80::1", 47523,
          R_RTC_ICE_CANDIDATE_HOST)), !=, NULL);
  r_assert_cmpstr ((tmp = r_rtc_ice_candidate_to_string (cand)), ==,
      "tmp 1 udp 0 fe80::1 47523 typ host"); r_free (tmp);
  r_rtc_ice_candidate_unref (cand);

  /* Parse an IPv6 host candidate and round-trip via to_string. */
  r_assert_cmpptr ((cand = r_rtc_ice_candidate_new_from_sdp_attrib_value (
          R_STR_WITH_SIZE_ARGS ("1467250027 1 udp 2122260223 fe80::1 56148 typ host"))), !=, NULL);
  r_assert_cmpint (r_rtc_ice_candidate_get_component (cand), ==, R_RTC_ICE_COMPONENT_RTP);
  r_assert_cmpptr ((addr = r_rtc_ice_candidate_get_addr (cand)), !=, NULL);
  r_assert_cmpstr ((tmp = r_socket_address_to_str (addr)), ==, "[fe80::1]:56148"); r_free (tmp);
  r_socket_address_unref (addr);
  r_assert_cmpint (r_rtc_ice_candidate_get_type (cand), ==, R_RTC_ICE_CANDIDATE_HOST);
  r_assert_cmpstr ((tmp = r_rtc_ice_candidate_to_string (cand)), ==,
      "1467250027 1 udp 2122260223 fe80::1 56148 typ host"); r_free (tmp);
  r_rtc_ice_candidate_unref (cand);

  /* IPv6 relay candidate with v6 raddr/rport. */
  r_assert_cmpptr ((cand = r_rtc_ice_candidate_new_from_sdp_attrib_value (
          R_STR_WITH_SIZE_ARGS ("550891826 2 udp 15108212 2001:db8::1 39641 typ relay raddr 2001:db8::2 rport 65427"))), !=, NULL);
  r_assert_cmpptr ((addr = r_rtc_ice_candidate_get_addr (cand)), !=, NULL);
  r_assert_cmpstr ((tmp = r_socket_address_to_str (addr)), ==, "[2001:db8::1]:39641"); r_free (tmp);
  r_socket_address_unref (addr);
  r_assert_cmpptr ((addr = r_rtc_ice_candidate_get_raddr (cand)), !=, NULL);
  r_assert_cmpstr ((tmp = r_socket_address_to_str (addr)), ==, "[2001:db8::2]:65427"); r_free (tmp);
  r_socket_address_unref (addr);
  r_assert_cmpstr ((tmp = r_rtc_ice_candidate_to_string (cand)), ==,
      "550891826 2 udp 15108212 2001:db8::1 39641 typ relay raddr 2001:db8::2 rport 65427"); r_free (tmp);
  r_rtc_ice_candidate_unref (cand);
}
RTEST_END;

/* The related address, or what it says among the extensions, is written as it was read. */
static const struct {
  const rchar * value;
  const rchar * raddr;
  rsize exts;
} r_test_rtc_ice_related[] = {
  { "foo 1 udp 100 127.0.0.1 1337 typ srflx raddr 8.8.8.8 rport 9 generation 0",   "8.8.8.8:9", 1 },
  { "foo 1 udp 100 127.0.0.1 1337 typ srflx raddr x.example rport 9 generation 0", NULL,        3 },
  { "foo 1 udp 100 127.0.0.1 1337 typ srflx raddr x.example rport 9",              NULL,        2 },
  { "foo 1 udp 100 127.0.0.1 1337 typ srflx raddr 8.8.8.8 rport 65536",            NULL,        2 },
  { "foo 1 udp 100 127.0.0.1 1337 typ srflx raddr 8.8.8.8 generation 0",           NULL,        2 },
};

RTEST_LOOP (rrtcicecandidate, new_from_sdp_related, RTEST_FAST, 0, R_N_ELEMENTS (r_test_rtc_ice_related))
{
  RRtcIceCandidate * cand;
  RSocketAddress * addr;
  rchar * tmp;

  r_assert_cmpptr ((cand = r_rtc_ice_candidate_new_from_sdp_attrib_value (
          r_test_rtc_ice_related[__i].value, -1)), !=, NULL);
  addr = r_rtc_ice_candidate_get_raddr (cand);
  if (r_test_rtc_ice_related[__i].raddr != NULL) {
    r_assert_cmpptr (addr, !=, NULL);
    r_assert_cmpstr ((tmp = r_socket_address_to_str (addr)), ==, r_test_rtc_ice_related[__i].raddr);
    r_free (tmp);
    r_socket_address_unref (addr);
  } else {
    r_assert_cmpptr (addr, ==, NULL);
  }
  r_assert_cmpuint (r_rtc_ice_candidate_ext_count (cand), ==, r_test_rtc_ice_related[__i].exts);
  r_assert_cmpstr ((tmp = r_rtc_ice_candidate_to_string (cand)), ==, r_test_rtc_ice_related[__i].value);
  r_free (tmp);
  r_rtc_ice_candidate_unref (cand);
}
RTEST_END;

static const struct {
  const rchar * value;
  const rchar * expected;       /* NULL if it isn't a candidate */
} r_test_rtc_ice_numbers[] = {
  { "foo 1 udp 010000 127.0.0.1 01337 typ host", "foo 1 udp 10000 127.0.0.1 1337 typ host" },
  { "foo 1 udp 100 127.0.0.1 65535 typ host",    "foo 1 udp 100 127.0.0.1 65535 typ host" },
  { "foo 1 udp 100 127.0.0.1 65536 typ host",    NULL },
  { "foo 1 udp 100 127.0.0.1 -1 typ host",       NULL },
  { "foo 1 udp 100 127.0.0.1 0x10 typ host",     NULL },
  { "foo 1 udp 100 127.0.0.1 port typ host",     NULL },
  { "foo 1 udp 0x10 127.0.0.1 1337 typ host",    NULL },
  { "foo 1 udp pri 127.0.0.1 1337 typ host",     NULL },
  { "foo 1 udp 99999999999999999999 127.0.0.1 1337 typ host", NULL },
};

RTEST_LOOP (rrtcicecandidate, new_from_sdp_numbers, RTEST_FAST, 0, R_N_ELEMENTS (r_test_rtc_ice_numbers))
{
  RRtcIceCandidate * cand;
  rchar * tmp;

  cand = r_rtc_ice_candidate_new_from_sdp_attrib_value (r_test_rtc_ice_numbers[__i].value, -1);
  if (r_test_rtc_ice_numbers[__i].expected != NULL) {
    r_assert_cmpptr (cand, !=, NULL);
    r_assert_cmpstr ((tmp = r_rtc_ice_candidate_to_string (cand)), ==, r_test_rtc_ice_numbers[__i].expected);
    r_free (tmp);
    r_rtc_ice_candidate_unref (cand);
  } else {
    r_assert_cmpptr (cand, ==, NULL);
  }
}
RTEST_END;

RTEST (rrtcicecandidate, new_from_sdp_whitespace, RTEST_FAST)
{
  RRtcIceCandidate * cand;
  RSocketAddress * addr;
  rchar * tmp;

  /* The value ends where it is said to, whatever follows it in the buffer. */
  r_assert_cmpptr ((cand = r_rtc_ice_candidate_new_from_sdp_attrib_value (
          "foo 2 udp 100 127.0.0.1 1337 typ relay raddr 8.8.8.8 rport 65427", 62)), !=, NULL);
  r_assert_cmpptr ((addr = r_rtc_ice_candidate_get_raddr (cand)), !=, NULL);
  r_assert_cmpstr ((tmp = r_socket_address_to_str (addr)), ==, "8.8.8.8:654"); r_free (tmp);
  r_socket_address_unref (addr);
  r_rtc_ice_candidate_unref (cand);

  /* The extension is read however many spaces are ahead of it. */
  r_assert_cmpptr ((cand = r_rtc_ice_candidate_new_from_sdp_attrib_value (
          R_STR_WITH_SIZE_ARGS ("foo 1 udp 100 127.0.0.1 1337 typ host  generation 0"))), !=, NULL);
  r_assert_cmpuint (r_rtc_ice_candidate_ext_count (cand), ==, 1);
  r_assert_cmpstr ((tmp = r_str_kv_dup_key (r_rtc_ice_candidate_get_ext (cand, 0))), ==, "generation"); r_free (tmp);
  r_rtc_ice_candidate_unref (cand);
}
RTEST_END;

/* One with an extension or its address missing is none. */
RTEST (rrtcicecandidate, out_of_memory, RTEST_FAST)
{
  static const rchar value[] =
    "550891826 2 udp 15108212 137.10.230.30 39641 typ relay raddr 8.16.8.16 rport 65427 generation 0 network-cost 50";
  RRtcIceCandidate * cand;
  RRtcError ret;
  rchar * str;
  ruint n = 0, failed;

  r_test_oom_install ();
  r_test_oom_max = 1;
  do {
    r_test_oom_arm (n++);
    cand = r_rtc_ice_candidate_new_from_sdp_attrib_value (R_STR_WITH_SIZE_ARGS (value));
    failed = r_test_oom_disarm ();
    r_assert_cmpint (cand == NULL, ==, failed > 0);
  } while (failed > 0);

  n = 0;
  do {
    r_test_oom_arm (n++);
    ret = r_rtc_ice_candidate_add_ext (cand, "key", -1, "value", -1);
    failed = r_test_oom_disarm ();
    r_assert_cmpint (ret, ==, failed > 0 ? R_RTC_OOM : R_RTC_OK);
    r_assert_cmpuint (r_rtc_ice_candidate_ext_count (cand), ==, failed > 0 ? 2 : 3);
  } while (failed > 0);
  r_test_oom_uninstall ();

  r_assert_cmpptr ((str = r_rtc_ice_candidate_to_string (cand)), !=, NULL);
  r_assert_cmpptr (r_strstr (str, value), !=, NULL);
  r_assert_cmpptr (r_strstr (str, " key value"), !=, NULL);
  r_free (str);
  r_rtc_ice_candidate_unref (cand);
}
RTEST_END;
