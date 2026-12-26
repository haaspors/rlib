#include <rlib/rnet.h>
#include <rlib/rrtc.h>
#include "oomhook.h"

static const rchar sdp_rfc_4566[] =
  "v=0\r\n"
  "o=jdoe 2890844526 2890842807 IN IP4 10.47.16.5\r\n"
  "s=SDP Seminar\r\n"
  "i=A Seminar on the session description protocol\r\n"
  "u=http://www.example.com/seminars/sdp.pdf\r\n"
  "e=j.doe@example.com (Jane Doe)\r\n"
  "c=IN IP4 224.2.17.12/127\r\n"
  "t=2873397496 2873404696\r\n"
  "a=recvonly\r\n"
  "m=audio 49170 RTP/AVP 0\r\n"
  "m=video 51372 RTP/AVP 99\r\n"
  "a=rtpmap:99 h263-1998/90000\r\n";

static const rchar sdp_rfc_3264[] =
  "v=0\r\n"
  "o=alice 2890844526 2890844527 IN IP4 host.anywhere.com\r\n"
  "s=\r\n"
  "c=IN IP4 host.anywhere.com\r\n"
  "t=0 0\r\n"
  "m=audio 49170 RTP/AVP 0\r\n"
  "a=rtpmap:0 PCMU/8000\r\n"
  "m=video 0 RTP/AVP 31\r\n"
  "a=rtpmap:31 H261/90000\r\n"
  "m=video 53000 RTP/AVP 32\r\n"
  "a=rtpmap:32 MPV/90000\r\n"
  "m=audio 53122 RTP/AVP 110\r\n"
  "a=rtpmap:110 telephone-events/8000\r\n"
  "a=sendonly\r\n";



RTEST (rsdp, from_rfc_4566, RTEST_FAST)
{
  RBuffer * buf;
  RSdpBuf sdp;
  rchar * tmp;
  RStrChunk a = R_STR_CHUNK_INIT;

  r_assert_cmpint (r_sdp_buffer_map (NULL, NULL), ==, R_SDP_INVAL);
  r_assert_cmpint (r_sdp_buffer_map (&sdp, NULL), ==, R_SDP_INVAL);

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (sdp_rfc_4566))), !=, NULL);
  r_assert_cmpint (r_sdp_buffer_map (NULL, buf), ==, R_SDP_INVAL);
  r_assert_cmpint (r_sdp_buffer_map (&sdp, buf), ==, R_SDP_OK);

  r_assert_cmpstr ((tmp = r_sdp_buf_version (&sdp)), ==, "0"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_orig_username (&sdp)), ==, "jdoe"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_orig_session_id (&sdp)), ==, "2890844526"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_orig_session_version (&sdp)), ==, "2890842807"); r_free (tmp);
  r_assert_cmpuint (r_sdp_buf_orig_session_id_u64 (&sdp), ==, RUINT64_CONSTANT (2890844526));
  r_assert_cmpuint (r_sdp_buf_orig_session_version_u64 (&sdp), ==, RUINT64_CONSTANT (2890842807));
  r_assert_cmpstr ((tmp = r_sdp_buf_orig_nettype (&sdp)), ==, "IN"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_orig_addrtype (&sdp)), ==, "IP4"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_orig_addr (&sdp)), ==, "10.47.16.5"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_session_name (&sdp)), ==, "SDP Seminar"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_session_info (&sdp)), ==, "A Seminar on the session description protocol"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_uri_str (&sdp)), ==, "http://www.example.com/seminars/sdp.pdf"); r_free (tmp);
  r_assert_cmpuint (r_sdp_buf_email_count (&sdp), ==, 1);
  r_assert_cmpstr ((tmp = r_sdp_buf_email (&sdp, 0)), ==, "j.doe@example.com (Jane Doe)"); r_free (tmp);
  r_assert_cmpuint (r_sdp_buf_phone_count (&sdp), ==, 0);
  r_assert_cmpstr ((tmp = r_sdp_buf_conn_nettype (&sdp)), ==, "IN"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_conn_addrtype (&sdp)), ==, "IP4"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_conn_addr (&sdp)), ==, "224.2.17.12"); r_free (tmp);
  r_assert_cmpuint (r_sdp_buf_conn_ttl (&sdp), ==, 127);
  r_assert_cmpuint (r_sdp_buf_conn_addrcount (&sdp), ==, 1);
  r_assert_cmpuint (r_sdp_buf_bandwidth_count (&sdp), ==, 0);
  r_assert_cmpuint (r_sdp_buf_time_count (&sdp), ==, 1);
  r_assert_cmpstr ((tmp = r_sdp_buf_time_start (&sdp, 0)), ==, "2873397496"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_time_stop (&sdp, 0)), ==, "2873404696"); r_free (tmp);
  r_assert_cmpuint (r_sdp_buf_time_repeat_count (&sdp, 0), ==, 0);
  r_assert_cmpuint (r_sdp_buf_time_zone_count (&sdp), ==, 0);
  r_assert_cmpuint (r_sdp_buf_attrib_count (&sdp), ==, 1);
  r_assert (!r_sdp_buf_has_attrib (&sdp, "foobar", -1));
  r_assert ( r_sdp_buf_has_attrib (&sdp, "recvonly", -1));
  r_assert_cmpptr (r_sdp_buf_attrib_dup_value (&sdp, "foobar", -1, NULL), ==, NULL);
  r_assert_cmpptr (r_sdp_buf_attrib_dup_value (&sdp, "recvonly", -1, NULL), ==, NULL);
  r_assert_cmpuint (r_sdp_buf_media_count (&sdp), ==, 2);
  r_assert_cmpstr ((tmp = r_sdp_buf_media_type (&sdp, 0)), ==, "audio"); r_free (tmp);
  r_assert_cmpuint (r_sdp_buf_media_port (&sdp, 0), ==, 49170);
  r_assert_cmpuint (r_sdp_buf_media_portcount (&sdp, 0), ==, 1);
  r_assert_cmpstr ((tmp = r_sdp_buf_media_proto (&sdp, 0)), ==, "RTP/AVP"); r_free (tmp);
  r_assert_cmpuint (r_sdp_buf_media_fmt_count (&sdp, 0), ==, 1);
  r_assert_cmpstr ((tmp = r_sdp_buf_media_fmt (&sdp, 0, 0)), ==, "0"); r_free (tmp);
  r_assert_cmpuint (r_sdp_buf_media_fmt_uint (&sdp, 0, 0), ==, 0);
  r_assert_cmpuint (r_sdp_buf_media_conn_count (&sdp, 0), ==, 0);
  r_assert_cmpuint (r_sdp_buf_media_bandwidth_count (&sdp, 0), ==, 0);
  r_assert_cmpuint (r_sdp_buf_media_attrib_count (&sdp, 0), ==, 0);
  r_assert (!r_sdp_buf_media_has_attrib (&sdp, 0, "foobar", -1));
  r_assert (!r_sdp_buf_media_has_attrib (&sdp, 0, "rtpmap", -1));
  r_assert_cmpstr ((tmp = r_sdp_buf_media_type (&sdp, 1)), ==, "video"); r_free (tmp);
  r_assert_cmpuint (r_sdp_buf_media_port (&sdp, 1), ==, 51372);
  r_assert_cmpuint (r_sdp_buf_media_portcount (&sdp, 1), ==, 1);
  r_assert_cmpstr ((tmp = r_sdp_buf_media_proto (&sdp, 1)), ==, "RTP/AVP"); r_free (tmp);
  r_assert_cmpuint (r_sdp_buf_media_fmt_count (&sdp, 1), ==, 1);
  r_assert_cmpstr ((tmp = r_sdp_buf_media_fmt (&sdp, 1, 0)), ==, "99"); r_free (tmp);
  r_assert_cmpuint (r_sdp_buf_media_fmt_uint (&sdp, 1, 0), ==, 99);
  r_assert_cmpuint (r_sdp_buf_media_conn_count (&sdp, 1), ==, 0);
  r_assert_cmpuint (r_sdp_buf_media_bandwidth_count (&sdp, 1), ==, 0);
  r_assert_cmpuint (r_sdp_buf_media_attrib_count (&sdp, 1), ==, 1);
  r_assert (!r_sdp_buf_media_has_attrib (&sdp, 1, "foobar", -1));
  r_assert ( r_sdp_buf_media_has_attrib (&sdp, 1, "rtpmap", -1));
  r_assert_cmpstr ((tmp = r_sdp_buf_media_attrib_dup_value (&sdp, 1, "rtpmap", -1, NULL)), ==, "99 h263-1998/90000"); r_free (tmp);

  r_assert_cmpint (r_sdp_buf_media_rtpmap_for_fmt_idx (&sdp, 1, 0, &a), ==, R_SDP_OK);
  r_assert_cmpstr ((tmp = r_str_chunk_dup (&a)), ==, "h263-1998/90000"); r_free (tmp);

  r_assert_cmpint (r_sdp_buffer_unmap (NULL, NULL), ==, R_SDP_INVAL);
  r_assert_cmpint (r_sdp_buffer_unmap (&sdp, NULL), ==, R_SDP_INVAL);
  r_assert_cmpint (r_sdp_buffer_unmap (NULL, buf), ==, R_SDP_INVAL);
  r_assert_cmpint (r_sdp_buffer_unmap (&sdp, buf), ==, R_SDP_OK);
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rsdp, from_rfc_3264, RTEST_FAST)
{
  RBuffer * buf;
  RSdpBuf sdp;
  rchar * tmp;
  RStrChunk a = R_STR_CHUNK_INIT;

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (sdp_rfc_3264))), !=, NULL);
  r_assert_cmpint (r_sdp_buffer_map (&sdp, buf), ==, R_SDP_OK);

  r_assert_cmpstr ((tmp = r_sdp_buf_version (&sdp)), ==, "0"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_orig_username (&sdp)), ==, "alice"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_orig_session_id (&sdp)), ==, "2890844526"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_orig_session_version (&sdp)), ==, "2890844527"); r_free (tmp);
  r_assert_cmpuint (r_sdp_buf_orig_session_id_u64 (&sdp), ==, RUINT64_CONSTANT (2890844526));
  r_assert_cmpuint (r_sdp_buf_orig_session_version_u64 (&sdp), ==, RUINT64_CONSTANT (2890844527));
  r_assert_cmpstr ((tmp = r_sdp_buf_orig_nettype (&sdp)), ==, "IN"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_orig_addrtype (&sdp)), ==, "IP4"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_orig_addr (&sdp)), ==, "host.anywhere.com"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_session_name (&sdp)), ==, ""); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_session_info (&sdp)), ==, NULL);
  r_assert_cmpuint (r_sdp_buf_email_count (&sdp), ==, 0);
  r_assert_cmpuint (r_sdp_buf_phone_count (&sdp), ==, 0);
  r_assert_cmpuint (r_sdp_buf_bandwidth_count (&sdp), ==, 0);
  r_assert_cmpuint (r_sdp_buf_time_count (&sdp), ==, 1);
  r_assert_cmpstr ((tmp = r_sdp_buf_time_start (&sdp, 0)), ==, "0"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_time_stop (&sdp, 0)), ==, "0"); r_free (tmp);
  r_assert_cmpuint (r_sdp_buf_time_repeat_count (&sdp, 0), ==, 0);
  r_assert_cmpuint (r_sdp_buf_time_zone_count (&sdp), ==, 0);
  r_assert_cmpuint (r_sdp_buf_attrib_count (&sdp), ==, 0);
  r_assert_cmpuint (r_sdp_buf_media_count (&sdp), ==, 4);
  r_assert_cmpstr ((tmp = r_sdp_buf_media_type (&sdp, 0)), ==, "audio"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_media_type (&sdp, 1)), ==, "video"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_media_type (&sdp, 2)), ==, "video"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_media_type (&sdp, 3)), ==, "audio"); r_free (tmp);
  r_assert_cmpuint (r_sdp_buf_media_port (&sdp, 0), ==, 49170);
  r_assert_cmpuint (r_sdp_buf_media_port (&sdp, 1), ==, 0);
  r_assert_cmpuint (r_sdp_buf_media_port (&sdp, 2), ==, 53000);
  r_assert_cmpuint (r_sdp_buf_media_port (&sdp, 3), ==, 53122);
  r_assert_cmpuint (r_sdp_buf_media_portcount (&sdp, 0), ==, 1);
  r_assert_cmpuint (r_sdp_buf_media_portcount (&sdp, 1), ==, 1);
  r_assert_cmpuint (r_sdp_buf_media_portcount (&sdp, 2), ==, 1);
  r_assert_cmpuint (r_sdp_buf_media_portcount (&sdp, 3), ==, 1);
  r_assert_cmpstr ((tmp = r_sdp_buf_media_proto (&sdp, 0)), ==, "RTP/AVP"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_media_proto (&sdp, 1)), ==, "RTP/AVP"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_media_proto (&sdp, 2)), ==, "RTP/AVP"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_media_proto (&sdp, 3)), ==, "RTP/AVP"); r_free (tmp);
  r_assert_cmpuint (r_sdp_buf_media_fmt_count (&sdp, 0), ==, 1);
  r_assert_cmpuint (r_sdp_buf_media_fmt_count (&sdp, 1), ==, 1);
  r_assert_cmpuint (r_sdp_buf_media_fmt_count (&sdp, 2), ==, 1);
  r_assert_cmpuint (r_sdp_buf_media_fmt_count (&sdp, 3), ==, 1);
  r_assert_cmpuint (r_sdp_buf_media_fmt_uint (&sdp, 0, 0), ==, 0);
  r_assert_cmpuint (r_sdp_buf_media_fmt_uint (&sdp, 1, 0), ==, 31);
  r_assert_cmpuint (r_sdp_buf_media_fmt_uint (&sdp, 2, 0), ==, 32);
  r_assert_cmpuint (r_sdp_buf_media_fmt_uint (&sdp, 3, 0), ==, 110);
  r_assert (!r_sdp_buf_media_has_attrib (&sdp, 0, "recvonly", -1));
  r_assert (!r_sdp_buf_media_has_attrib (&sdp, 1, "recvonly", -1));
  r_assert (!r_sdp_buf_media_has_attrib (&sdp, 2, "recvonly", -1));
  r_assert (!r_sdp_buf_media_has_attrib (&sdp, 3, "recvonly", -1));
  r_assert (!r_sdp_buf_media_has_attrib (&sdp, 0, "sendonly", -1));
  r_assert (!r_sdp_buf_media_has_attrib (&sdp, 1, "sendonly", -1));
  r_assert (!r_sdp_buf_media_has_attrib (&sdp, 2, "sendonly", -1));
  r_assert ( r_sdp_buf_media_has_attrib (&sdp, 3, "sendonly", -1));
  r_assert_cmpint (r_sdp_buf_media_rtpmap_for_fmt_idx (&sdp, 0, 0, &a), ==, R_SDP_OK);
  r_assert_cmpstr ((tmp = r_str_chunk_dup (&a)), ==, "PCMU/8000"); r_free (tmp);
  r_assert_cmpint (r_sdp_buf_media_rtpmap_for_fmt_idx (&sdp, 1, 0, &a), ==, R_SDP_OK);
  r_assert_cmpstr ((tmp = r_str_chunk_dup (&a)), ==, "H261/90000"); r_free (tmp);
  r_assert_cmpint (r_sdp_buf_media_rtpmap_for_fmt_idx (&sdp, 2, 0, &a), ==, R_SDP_OK);
  r_assert_cmpstr ((tmp = r_str_chunk_dup (&a)), ==, "MPV/90000"); r_free (tmp);
  r_assert_cmpint (r_sdp_buf_media_rtpmap_for_fmt_idx (&sdp, 3, 0, &a), ==, R_SDP_OK);
  r_assert_cmpstr ((tmp = r_str_chunk_dup (&a)), ==, "telephone-events/8000"); r_free (tmp);

  r_assert_cmpint (r_sdp_buffer_unmap (&sdp, buf), ==, R_SDP_OK);
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rsdp, only_lf, RTEST_FAST)
{
  RBuffer * buf;
  RSdpBuf sdp;
  static const rchar sdp_only_LF[] =
    "v=0\n"
    "o=- 9223372039002259456 2 IN IP4 127.0.0.1\n"
    "s=-\n"
    "t=0 0\n"
    "a=recvonly\n";
  rchar * tmp;

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (sdp_only_LF))), !=, NULL);
  r_assert_cmpint (r_sdp_buffer_map (&sdp, buf), ==, R_SDP_OK);
  r_assert_cmpstr ((tmp = r_sdp_buf_version (&sdp)), ==, "0"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_orig_username (&sdp)), ==, "-"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_orig_session_id (&sdp)), ==, "9223372039002259456"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_orig_session_version (&sdp)), ==, "2"); r_free (tmp);
  r_assert_cmpuint (r_sdp_buf_orig_session_id_u64 (&sdp), ==, RUINT64_CONSTANT (9223372039002259456));
  r_assert_cmpuint (r_sdp_buf_orig_session_version_u64 (&sdp), ==, 2);
  r_assert_cmpstr ((tmp = r_sdp_buf_orig_nettype (&sdp)), ==, "IN"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_orig_addrtype (&sdp)), ==, "IP4"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_orig_addr (&sdp)), ==, "127.0.0.1"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_session_name (&sdp)), ==, "-"); r_free (tmp);
  r_assert (r_sdp_buf_has_attrib (&sdp, "recvonly", -1));
  r_assert_cmpint (r_sdp_buffer_unmap (&sdp, buf), ==, R_SDP_OK);

  r_buffer_unref (buf);
}
RTEST_END;

static const rchar sdp_missing_required[] =
  "v=0\r\n"
  /* Missing o= */
  "s=SDP Seminar\r\n"
  "m=audio 49170 RTP/AVP 0\r\n";

static const rchar sdp_wrong_order[] =
  "v=0\r\n"
  "o=jdoe 2890844526 2890842807 IN IP4 10.47.16.5\r\n"
  "s=SDP Seminar\r\n"
  "i=A Seminar on the session description protocol\r\n"
  "u=http://www.example.com/seminars/sdp.pdf\r\n"
  "a=recvonly\r\n"
  "c=IN IP4 224.2.17.12/127\r\n"
  "e=j.doe@example.com (Jane Doe)\r\n"
  "t=2873397496 2873404696\r\n"
  "m=audio 49170 RTP/AVP 0\r\n"
  "m=video 51372 RTP/AVP 99\r\n"
  "a=rtpmap:99 h263-1998/90000\r\n";


RTEST (rsdp, invalid, RTEST_FAST)
{
  RBuffer * buf;
  RSdpBuf sdp;

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (sdp_missing_required))), !=, NULL);
  r_assert_cmpint (r_sdp_buffer_map (&sdp, buf), ==, R_SDP_MISSING_REQUIRED_LINE);
  r_buffer_unref (buf);

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (sdp_wrong_order))), !=, NULL);
  r_assert_cmpint (r_sdp_buffer_map (&sdp, buf), ==, R_SDP_MORE_DATA);
  r_buffer_unref (buf);
}
RTEST_END;

static const rchar sdp_chrome_webrtc_offer[] =
  "v=0\r\n"
  "o=- 8610450130369641692 2 IN IP4 127.0.0.1\r\n"
  "s=-\r\n"
  "t=0 0\r\n"
  "a=group:BUNDLE audio\r\n"
  "a=msid-semantic:WMS tb3X62H7DwsD9WSJ9Shkiq0PjmXg7YdDXf3C\r\n"
  "m=audio 9 UDP/TLS/RTP/SAVPF 111 103 104 9 0 8 106 105 13 126\r\n"
  "c=IN IP4 0.0.0.0\r\n"
  "a=rtcp:9 IN IP4 0.0.0.0\r\n"
  "a=ice-ufrag:ALgn\r\n"
  "a=ice-pwd:FckU0ZVjV+e5dfAwXpFREIXq\r\n"
  "a=fingerprint:sha-256 DC:1A:C4:76:1E:FF:22:64:75:B8:66:87:F2:BC:D3:17:F5:04:6F:F8:D4:C6:01:36:F5:49:E6:4F:D5:BC:E9:49\r\n"
  "a=setup:actpass\r\n"
  "a=mid:audio\r\n"
  "a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level\r\n"
  "a=sendrecv\r\n"
  "a=rtcp-mux\r\n"
  "a=rtpmap:111 opus/48000/2\r\n"
  "a=rtcp-fb:111 transport-cc\r\n"
  "a=fmtp:111 minptime=10;useinbandfec=1\r\n"
  "a=rtpmap:103 ISAC/16000\r\n"
  "a=rtpmap:104 ISAC/32000\r\n"
  "a=rtpmap:9 G722/8000\r\n"
  "a=rtpmap:0 PCMU/8000\r\n"
  "a=rtpmap:8 PCMA/8000\r\n"
  "a=rtpmap:106 CN/32000\r\n"
  "a=rtpmap:105 CN/16000\r\n"
  "a=rtpmap:13 CN/8000\r\n"
  "a=rtpmap:126 telephone-event/8000\r\n"
  "a=ssrc:600258811 cname:1uk9tTrmGFQYxweh\r\n"
  "a=ssrc:600258811 msid:tb3X62H7DwsD9WSJ9Shkiq0PjmXg7YdDXf3C 5f825656-d361-4767-98cc-959e0fb1fd04\r\n"
  "a=ssrc:600258811 mslabel:tb3X62H7DwsD9WSJ9Shkiq0PjmXg7YdDXf3C\r\n"
  "a=ssrc:600258811 label:5f825656-d361-4767-98cc-959e0fb1fd04\r\n";

RTEST (rsdp, chrome_webrtc_offer, RTEST_FAST)
{
  RBuffer * buf;
  RSdpBuf sdp;
  rchar * tmp;
  rsize start;

  RStrChunk a = R_STR_CHUNK_INIT;

  r_assert_cmpint (r_sdp_buffer_map (NULL, NULL), ==, R_SDP_INVAL);
  r_assert_cmpint (r_sdp_buffer_map (&sdp, NULL), ==, R_SDP_INVAL);

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (sdp_chrome_webrtc_offer))), !=, NULL);
  r_assert_cmpint (r_sdp_buffer_map (NULL, buf), ==, R_SDP_INVAL);
  r_assert_cmpint (r_sdp_buffer_map (&sdp, buf), ==, R_SDP_OK);

  r_assert_cmpstr ((tmp = r_sdp_buf_version (&sdp)), ==, "0"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_orig_username (&sdp)), ==, "-"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_orig_session_id (&sdp)), ==, "8610450130369641692"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_orig_session_version (&sdp)), ==, "2"); r_free (tmp);
  r_assert_cmpuint (r_sdp_buf_orig_session_id_u64 (&sdp), ==, RUINT64_CONSTANT (8610450130369641692));
  r_assert_cmpuint (r_sdp_buf_orig_session_version_u64 (&sdp), ==, 2);
  r_assert_cmpstr ((tmp = r_sdp_buf_orig_nettype (&sdp)), ==, "IN"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_orig_addrtype (&sdp)), ==, "IP4"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_orig_addr (&sdp)), ==, "127.0.0.1"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_session_name (&sdp)), ==, "-"); r_free (tmp);
  r_assert_cmpuint (r_sdp_buf_email_count (&sdp), ==, 0);
  r_assert_cmpuint (r_sdp_buf_phone_count (&sdp), ==, 0);
  r_assert_cmpstr (r_sdp_buf_conn_nettype (&sdp), ==, NULL);
  r_assert_cmpstr (r_sdp_buf_conn_addrtype (&sdp), ==, NULL);
  r_assert_cmpstr (r_sdp_buf_conn_addr (&sdp), ==, NULL);
  r_assert_cmpuint (r_sdp_buf_bandwidth_count (&sdp), ==, 0);
  r_assert_cmpuint (r_sdp_buf_time_count (&sdp), ==, 1);
  r_assert_cmpstr ((tmp = r_sdp_buf_time_start (&sdp, 0)), ==, "0"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_sdp_buf_time_stop (&sdp, 0)), ==, "0"); r_free (tmp);
  r_assert_cmpuint (r_sdp_buf_time_repeat_count (&sdp, 0), ==, 0);
  r_assert_cmpuint (r_sdp_buf_time_zone_count (&sdp), ==, 0);
  r_assert_cmpuint (r_sdp_buf_attrib_count (&sdp), ==, 2);
  r_assert (r_sdp_buf_has_attrib (&sdp, "group", -1));
  r_assert (r_sdp_buf_has_attrib (&sdp, "msid-semantic", -1));

  r_assert_cmpuint (r_sdp_buf_media_count (&sdp), ==, 1);
  r_assert_cmpstr ((tmp = r_sdp_buf_media_type (&sdp, 0)), ==, "audio"); r_free (tmp);
  r_assert_cmpuint (r_sdp_buf_media_port (&sdp, 0), ==, 9);
  r_assert_cmpuint (r_sdp_buf_media_portcount (&sdp, 0), ==, 1);
  r_assert_cmpstr ((tmp = r_sdp_buf_media_proto (&sdp, 0)), ==, "UDP/TLS/RTP/SAVPF"); r_free (tmp);
  r_assert_cmpuint (r_sdp_buf_media_fmt_count (&sdp, 0), ==, 10);
  r_assert_cmpuint (r_sdp_buf_media_fmt_uint (&sdp, 0, 0), ==, 111);
  r_assert_cmpuint (r_sdp_buf_media_fmt_uint (&sdp, 0, 1), ==, 103);
  r_assert_cmpuint (r_sdp_buf_media_fmt_uint (&sdp, 0, 2), ==, 104);
  r_assert_cmpuint (r_sdp_buf_media_fmt_uint (&sdp, 0, 3), ==, 9);
  r_assert_cmpuint (r_sdp_buf_media_fmt_uint (&sdp, 0, 4), ==, 0);
  r_assert_cmpuint (r_sdp_buf_media_fmt_uint (&sdp, 0, 5), ==, 8);
  r_assert_cmpuint (r_sdp_buf_media_fmt_uint (&sdp, 0, 6), ==, 106);
  r_assert_cmpuint (r_sdp_buf_media_fmt_uint (&sdp, 0, 7), ==, 105);
  r_assert_cmpuint (r_sdp_buf_media_fmt_uint (&sdp, 0, 8), ==, 13);
  r_assert_cmpuint (r_sdp_buf_media_fmt_uint (&sdp, 0, 9), ==, 126);

  r_assert_cmpuint (r_sdp_buf_media_conn_count (&sdp, 0), ==, 1);
  r_assert_cmpuint (r_sdp_buf_media_bandwidth_count (&sdp, 0), ==, 0);
  r_assert_cmpuint (r_sdp_buf_media_attrib_count (&sdp, 0), ==, 25);
  r_assert (r_sdp_buf_media_has_attrib (&sdp, 0, "rtcp-mux", -1));

  r_assert_cmpint (r_sdp_buf_media_rtpmap_for_fmt_idx (&sdp, 0, 0, &a), ==, R_SDP_OK);
  r_assert_cmpstr ((tmp = r_str_chunk_dup (&a)), ==, "opus/48000/2"); r_free (tmp);
  r_assert_cmpint (r_sdp_buf_media_fmtp_for_fmt_idx (&sdp, 0, 0, &a), ==, R_SDP_OK);
  r_assert_cmpstr ((tmp = r_str_chunk_dup (&a)), ==, "minptime=10;useinbandfec=1"); r_free (tmp);
  start = 0;
  r_assert_cmpint (r_sdp_buf_media_rtcpfb_for_fmt_idx (&sdp, 0, 0, &a, &start), ==, R_SDP_OK);
  r_assert_cmpstr ((tmp = r_str_chunk_dup (&a)), ==, "transport-cc"); r_free (tmp);
  start++;
  r_assert_cmpint (r_sdp_buf_media_rtcpfb_for_fmt_idx (&sdp, 0, 0, &a, &start), ==, R_SDP_NOT_FOUND);

  r_assert_cmpint (r_sdp_buffer_unmap (&sdp, buf), ==, R_SDP_OK);
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rsdp, source_specific, RTEST_FAST)
{
  RBuffer * buf;
  RSdpBuf sdp;

  ruint32 * ssrcs;
  RStrKV * kv;
  rsize count;
  rchar * tmp;
  RStrChunk chunk = R_STR_CHUNK_INIT;

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (sdp_chrome_webrtc_offer))), !=, NULL);
  r_assert_cmpint (r_sdp_buffer_map (&sdp, buf), ==, R_SDP_OK);
  r_assert_cmpuint (r_sdp_buf_media_count (&sdp), ==, 1);

  r_assert_cmpptr ((ssrcs = r_sdp_media_buf_source_specific_sources (sdp.media, &count)), !=, NULL);
  r_assert_cmpuint (count, ==, 1);
  r_assert_cmpuint (ssrcs[0], ==, 600258811);
  r_free (ssrcs);

  r_assert_cmpint (r_sdp_media_buf_source_specific_media_attrib (sdp.media,
        600258811, R_STR_WITH_SIZE_ARGS ("cname"), &chunk), ==, R_SDP_OK);
  r_assert_cmpstr ((tmp = r_str_chunk_dup (&chunk)), ==, "1uk9tTrmGFQYxweh"); r_free (tmp);
  r_assert_cmpint (r_sdp_media_buf_source_specific_media_attrib (sdp.media,
        600258811, R_STR_WITH_SIZE_ARGS ("msid"), &chunk), ==, R_SDP_OK);
  r_assert_cmpstr ((tmp = r_str_chunk_dup (&chunk)), ==, "tb3X62H7DwsD9WSJ9Shkiq0PjmXg7YdDXf3C 5f825656-d361-4767-98cc-959e0fb1fd04"); r_free (tmp);

  r_assert_cmpptr ((kv = r_sdp_media_buf_source_specific_all_media_attribs (sdp.media,
          600258811, &count)), !=, NULL);
  r_assert_cmpuint (count, ==, 4);
  r_assert_cmpstr ((tmp = r_str_kv_dup_key (&kv[0])), ==, "cname"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_str_kv_dup_value (&kv[0])), ==, "1uk9tTrmGFQYxweh"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_str_kv_dup_key (&kv[1])), ==, "msid"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_str_kv_dup_value (&kv[1])), ==, "tb3X62H7DwsD9WSJ9Shkiq0PjmXg7YdDXf3C 5f825656-d361-4767-98cc-959e0fb1fd04"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_str_kv_dup_key (&kv[2])), ==, "mslabel"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_str_kv_dup_value (&kv[2])), ==, "tb3X62H7DwsD9WSJ9Shkiq0PjmXg7YdDXf3C"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_str_kv_dup_key (&kv[3])), ==, "label"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_str_kv_dup_value (&kv[3])), ==, "5f825656-d361-4767-98cc-959e0fb1fd04"); r_free (tmp);
  r_free (kv);

  r_assert_cmpint (r_sdp_buffer_unmap (&sdp, buf), ==, R_SDP_OK);
  r_buffer_unref (buf);
}
RTEST_END;

static const rchar sdp_timing_zone[] =
  "v=0\r\n"
  "o=- 1 1 IN IP4 127.0.0.1\r\n"
  "s=-\r\n"
  "t=2873397496 2873404696\r\n"
  "r=604800 3600 0 90000\r\n"
  "z=2882844526 -1h 2898848070 0\r\n"
  "m=audio 49170 RTP/AVP 0\r\n";

RTEST (rsdp, timing_repeat_and_zone, RTEST_FAST)
{
  RBuffer * buf;
  RSdpBuf sdp;
  rchar * tmp;

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (sdp_timing_zone))), !=, NULL);
  r_assert_cmpint (r_sdp_buffer_map (&sdp, buf), ==, R_SDP_OK);

  r_assert_cmpuint (r_sdp_buf_time_count (&sdp), ==, 1);
  /* The r= line must be collected as a repeat of the t= entry (the loop
   * used to match 't' and never picked it up). */
  r_assert_cmpuint (r_sdp_buf_time_repeat_count (&sdp, 0), ==, 1);
  r_assert_cmpstr ((tmp = r_sdp_buf_time_repeat (&sdp, 0, 0)), ==,
      "604800 3600 0 90000"); r_free (tmp);

  /* Parsing z= exercises the split that previously passed a chunk by
   * value where a pointer was expected (a wild write, caught by ASan). */
  r_assert_cmpuint (r_sdp_buf_time_zone_count (&sdp), >, 0);
  r_assert_cmpstr ((tmp = r_sdp_buf_zone_time_str (&sdp, 0)), ==, "2882844526");
  r_free (tmp);

  r_assert_cmpint (r_sdp_buffer_unmap (&sdp, buf), ==, R_SDP_OK);
  r_buffer_unref (buf);
}
RTEST_END;

/* Final line has no trailing CRLF, so the last sub-parser reads right up
 * to the buffer boundary -- the bounded whitespace skip must not read
 * past it (regression for the r_str_lwstrip over-read; caught by ASan). */
static const rchar sdp_no_trailing_newline[] =
  "v=0\r\n"
  "o=- 1 1 IN IP4 127.0.0.1\r\n"
  "s=-\r\n"
  "t=0 0\r\n"
  "m=audio 49170 RTP/AVP 0";

/* Final line is a c= whose trailing addrcount digit sits at the exact
 * buffer end (no CRLF); the bounded int parse must not scan past it. */
static const rchar sdp_conn_count_at_eob[] =
  "v=0\r\n"
  "o=- 1 1 IN IP4 127.0.0.1\r\n"
  "s=-\r\n"
  "t=0 0\r\n"
  "m=audio 49170 RTP/AVP 0\r\n"
  "c=IN IP4 224.2.1.1/127/3";

RTEST (rsdp, connection_count_at_eob, RTEST_FAST)
{
  RBuffer * buf;
  RSdpBuf sdp;

  r_assert_cmpptr ((buf = r_buffer_new_dup (
          R_STR_WITH_SIZE_ARGS (sdp_conn_count_at_eob))), !=, NULL);
  r_assert_cmpint (r_sdp_buffer_map (&sdp, buf), ==, R_SDP_OK);
  r_assert_cmpuint (r_sdp_buf_media_count (&sdp), ==, 1);
  r_assert_cmpint (r_sdp_buffer_unmap (&sdp, buf), ==, R_SDP_OK);
  r_buffer_unref (buf);
}
RTEST_END;

/* An IPv6 address has no TTL, so what comes after it is how many there are (RFC 8866 section 5.7). */
static const struct { const rchar * conn, * addr; ruint ttl, addrcount; } r_test_sdp_conns[] = {
  { "c=IN IP4 192.0.2.1\r\n",           "192.0.2.1",   0,   1 },
  { "c=IN IP4 233.252.0.1/127\r\n",     "233.252.0.1", 127, 1 },
  { "c=IN IP4 233.252.0.1/127/3\r\n",   "233.252.0.1", 127, 3 },
  { "c=IN IP4 233.252.0.1/0/3\r\n",     "233.252.0.1", 0,   3 },
  { "c=IN ip4 233.252.0.1/127/3\r\n",   "233.252.0.1", 127, 3 },
  { "c=IN IP6 2001:db8::1\r\n",         "2001:db8::1", 0,   1 },
  { "c=IN IP6 ff00::db8:0:101/3\r\n",   "ff00::db8:0:101", 0, 3 },
};

RTEST_LOOP (rsdp, connection_ttl_and_count, RTEST_FAST, 0, R_N_ELEMENTS (r_test_sdp_conns))
{
  const rchar * conn = r_test_sdp_conns[__i].conn;
  RBuffer * buf, * out;
  RSdpBuf sdp;
  RSdpMsg * msg;
  rchar * str, * addr;

  r_assert_cmpptr ((str = r_strprintf ("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\n%st=0 0\r\n"
          "m=audio 49170 RTP/AVP 0\r\n%s", conn, conn)), !=, NULL);
  r_assert_cmpptr ((buf = r_buffer_new_dup (str, r_strlen (str))), !=, NULL);

  r_assert_cmpint (r_sdp_buffer_map (&sdp, buf), ==, R_SDP_OK);
  r_assert_cmpstr ((addr = r_sdp_buf_conn_addr (&sdp)), ==, r_test_sdp_conns[__i].addr);
  r_free (addr);
  r_assert_cmpuint (r_sdp_buf_conn_ttl (&sdp), ==, r_test_sdp_conns[__i].ttl);
  r_assert_cmpuint (r_sdp_buf_conn_addrcount (&sdp), ==, r_test_sdp_conns[__i].addrcount);
  r_assert_cmpuint (r_sdp_buf_media_conn_count (&sdp, 0), ==, 1);
  r_assert_cmpuint (r_sdp_buf_media_conn_ttl (&sdp, 0, 0), ==, r_test_sdp_conns[__i].ttl);
  r_assert_cmpuint (r_sdp_buf_media_conn_addrcount (&sdp, 0, 0), ==, r_test_sdp_conns[__i].addrcount);

  r_assert_cmpptr ((msg = r_sdp_msg_new_from_sdp_buffer (&sdp)), !=, NULL);
  r_assert_cmpptr ((out = r_sdp_msg_to_buffer (msg)), !=, NULL);
  r_assert_cmpbufmem (out, 0, -1, ==, str, r_strlen (str));

  r_buffer_unref (out);
  r_sdp_msg_unref (msg);
  r_assert_cmpint (r_sdp_buffer_unmap (&sdp, buf), ==, R_SDP_OK);
  r_buffer_unref (buf);
  r_free (str);
}
RTEST_END;

static const struct { const rchar * conn; RSdpResult ret; ruint ttl, addrcount; } r_test_sdp_conn_numbers[] = {
  { "c=IN ip6 ff00::db8:0:101/3\r\n",     R_SDP_OK, 0, 3 },
  { "c=IN IP6 ff00::db8:0:101/127/3\r\n", R_SDP_OK, 0, 3 },
  { "c=IN IP4 233.252.0.1/0/3\r\n",       R_SDP_OK, 0, 3 },
  { "c=IN IP4 233.252.0.1/\r\n",          R_SDP_BAD_DATA, 0, 0 },
  { "c=IN IP4 233.252.0.1/x\r\n",         R_SDP_BAD_DATA, 0, 0 },
  { "c=IN IP4 233.252.0.1/-1\r\n",        R_SDP_BAD_DATA, 0, 0 },
  { "c=IN IP4 233.252.0.1/127/\r\n",      R_SDP_BAD_DATA, 0, 0 },
  { "c=IN IP4 233.252.0.1/127/x\r\n",     R_SDP_BAD_DATA, 0, 0 },
  { "c=IN IP4 233.252.0.1/127/-3\r\n",    R_SDP_BAD_DATA, 0, 0 },
  { "c=IN IP4 233.252.0.1/127/0\r\n",     R_SDP_BAD_DATA, 0, 0 },
  { "c=IN IP4 233.252.0.1/127/4294967296\r\n", R_SDP_BAD_DATA, 0, 0 },
  { "c=IN IP6 ff00::db8:0:101/\r\n",      R_SDP_BAD_DATA, 0, 0 },
  { "c=IN IP6 ff00::db8:0:101/x\r\n",     R_SDP_BAD_DATA, 0, 0 },
  { "c=IN IP6 ff00::db8:0:101/0\r\n",     R_SDP_BAD_DATA, 0, 0 },
};

RTEST_LOOP (rsdp, connection_numbers, RTEST_FAST, 0, R_N_ELEMENTS (r_test_sdp_conn_numbers))
{
  RBuffer * buf;
  RSdpBuf sdp;
  rchar * str;

  r_assert_cmpptr ((str = r_strprintf ("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\n%st=0 0\r\n",
          r_test_sdp_conn_numbers[__i].conn)), !=, NULL);
  r_assert_cmpptr ((buf = r_buffer_new_take (str, r_strlen (str))), !=, NULL);
  r_assert_cmpint (r_sdp_buffer_map (&sdp, buf), ==, r_test_sdp_conn_numbers[__i].ret);
  if (r_test_sdp_conn_numbers[__i].ret == R_SDP_OK) {
    r_assert_cmpuint (r_sdp_buf_conn_ttl (&sdp), ==, r_test_sdp_conn_numbers[__i].ttl);
    r_assert_cmpuint (r_sdp_buf_conn_addrcount (&sdp), ==, r_test_sdp_conn_numbers[__i].addrcount);
    r_assert_cmpint (r_sdp_buffer_unmap (&sdp, buf), ==, R_SDP_OK);
  }
  r_buffer_unref (buf);
}
RTEST_END;

/* Each of these is the last line, and nothing ends it. */
static const struct { const rchar * line; RSdpResult ret; ruint port, portcount; } r_test_sdp_media_ports[] = {
  { "m=audio 0 RTP/AVP 0",        R_SDP_OK, 0, 1 },
  { "m=audio 65535 RTP/AVP 0",    R_SDP_OK, 65535, 1 },
  { "m=audio 49170/2 RTP/AVP 0",  R_SDP_OK, 49170, 2 },
  { "m=audio 65536 RTP/AVP 0",    R_SDP_BAD_DATA, 0, 0 },
  { "m=audio -1 RTP/AVP 0",       R_SDP_BAD_DATA, 0, 0 },
  { "m=audio x RTP/AVP 0",        R_SDP_BAD_DATA, 0, 0 },
  { "m=audio 49170/0 RTP/AVP 0",  R_SDP_BAD_DATA, 0, 0 },
  { "m=audio 49170/-2 RTP/AVP 0", R_SDP_BAD_DATA, 0, 0 },
  { "m=audio 49170/ RTP/AVP 0",   R_SDP_BAD_DATA, 0, 0 },
  { "m=audio 49170/ 3 0",         R_SDP_BAD_DATA, 0, 0 },
  { "m=audio 5/ 3",               R_SDP_BAD_DATA, 0, 0 },
};

RTEST_LOOP (rsdp, media_ports, RTEST_FAST, 0, R_N_ELEMENTS (r_test_sdp_media_ports))
{
  static const rchar head[] = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n";
  const rchar * line = r_test_sdp_media_ports[__i].line;
  const rsize size = R_STR_SIZEOF (head) + r_strlen (line);
  RBuffer * buf;
  RSdpBuf sdp;
  rchar * str;

  /* No NUL either, so that what is read past the end isn't in the buffer */
  r_assert_cmpptr ((str = r_malloc (size)), !=, NULL);
  r_memcpy (str, head, R_STR_SIZEOF (head));
  r_memcpy (str + R_STR_SIZEOF (head), line, r_strlen (line));
  r_assert_cmpptr ((buf = r_buffer_new_take (str, size)), !=, NULL);
  r_assert_cmpint (r_sdp_buffer_map (&sdp, buf), ==, r_test_sdp_media_ports[__i].ret);
  if (r_test_sdp_media_ports[__i].ret == R_SDP_OK) {
    r_assert_cmpuint (r_sdp_buf_media_port (&sdp, 0), ==, r_test_sdp_media_ports[__i].port);
    r_assert_cmpuint (r_sdp_buf_media_portcount (&sdp, 0), ==, r_test_sdp_media_ports[__i].portcount);
    r_assert_cmpint (r_sdp_buffer_unmap (&sdp, buf), ==, R_SDP_OK);
  }
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rsdp, last_line_no_newline, RTEST_FAST)
{
  RBuffer * buf;
  RSdpBuf sdp;

  r_assert_cmpptr ((buf = r_buffer_new_dup (
          R_STR_WITH_SIZE_ARGS (sdp_no_trailing_newline))), !=, NULL);
  r_assert_cmpint (r_sdp_buffer_map (&sdp, buf), ==, R_SDP_OK);
  r_assert_cmpuint (r_sdp_buf_media_count (&sdp), ==, 1);
  r_assert_cmpint (r_sdp_buffer_unmap (&sdp, buf), ==, R_SDP_OK);
  r_buffer_unref (buf);
}
RTEST_END;

/* What follows a text in memory belongs to somebody else. */
static const struct {
  const rchar * text;
  const rchar * after;
  RSdpResult expected;
} sdp_followed[] = {
  { "v=0\r\n", "o=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\n", R_SDP_MISSING_REQUIRED_LINE },
  { "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\n", "s=secret\r\n", R_SDP_MISSING_REQUIRED_LINE },
  { "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nx=1\r\n", "s=secret\r\n", R_SDP_MISSING_REQUIRED_LINE },
  { "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-", "secret\r\n", R_SDP_OK },
};

RTEST_LOOP (rsdp, followed_by_other_data, RTEST_FAST, 0, R_N_ELEMENTS (sdp_followed))
{
  rsize size = r_strlen (sdp_followed[__i].text);
  RBuffer * buf;
  RSdpBuf sdp;
  rchar * data;

  r_assert_cmpptr ((data = r_strprintf ("%s%s", sdp_followed[__i].text, sdp_followed[__i].after)), !=, NULL);
  r_assert_cmpptr ((buf = r_buffer_new_wrapped (R_MEM_FLAG_NONE, data, r_strlen (data), size, 0, data, r_free)), !=, NULL);
  r_assert_cmpint (r_sdp_buffer_map (&sdp, buf), ==, sdp_followed[__i].expected);
  if (sdp_followed[__i].expected == R_SDP_OK) {
    r_assert_cmpuint (sdp.session_name.size, ==, 1);
    r_assert_cmpint (r_sdp_buffer_unmap (&sdp, buf), ==, R_SDP_OK);
  }
  r_buffer_unref (buf);
}
RTEST_END;

/* A number ends where its field does. */
RTEST (rsdp, number_at_end_of_field, RTEST_FAST)
{
  static const rchar text[] =
    "v=0\r\n"
    "o=- 1 1 IN IP4 127.0.0.1\r\n"
    "s=-\r\n"
    "b=X-YZ:\r\n"
    "t=1 2\r\n"
    "z=3 4\r\n"
    "m=audio 49170 RTP/AVP 0\r\n"
    "b=X-YZ:\r\n"
    "a=ssrc:5 cname:6\r\n"
    "a=ssrc:7";
  RBuffer * buf;
  RSdpBuf sdp;
  RSdpMsg * msg;
  RStrKV * kv;
  RStrChunk chunk;
  ruint32 * ssrcs;
  rsize count;
  rchar * data;

  r_assert_cmpptr ((data = r_strprintf ("%s89 msid:x\r\n", text)), !=, NULL);
  r_assert_cmpptr ((buf = r_buffer_new_wrapped (R_MEM_FLAG_NONE, data, r_strlen (data),
          sizeof (text) - 1, 0, data, r_free)), !=, NULL);
  r_assert_cmpint (r_sdp_buffer_map (&sdp, buf), ==, R_SDP_OK);
  r_assert_cmpuint (r_sdp_buf_bandwidth_raw (&sdp, 0), ==, 0);
  r_assert_cmpuint (r_sdp_buf_zone_time_uint (&sdp, 0), ==, 3);
  r_assert_cmpuint (r_sdp_buf_zone_offset_uint (&sdp, 0), ==, 4);
  r_assert_cmpuint (r_sdp_media_buf_bandwidth_raw (&sdp.media[0], 0), ==, 0);
  r_assert_cmpuint (r_sdp_media_buf_fmt_uint (&sdp.media[0], 0), ==, 0);
  r_assert_cmpuint (r_sdp_originator_buf_session_id_u64 (&sdp.orig), ==, 1);
  r_assert_cmpuint (r_sdp_originator_buf_session_version_u64 (&sdp.orig), ==, 1);

  r_assert_cmpptr ((ssrcs = r_sdp_media_buf_source_specific_sources (sdp.media, &count)), !=, NULL);
  r_assert_cmpuint (count, ==, 2);
  r_assert_cmpuint (ssrcs[0], ==, 5);
  r_assert_cmpuint (ssrcs[1], ==, 7);
  r_free (ssrcs);

  r_assert_cmpptr ((kv = r_sdp_media_buf_source_specific_all_media_attribs (sdp.media, 5, &count)), !=, NULL);
  r_assert_cmpuint (count, ==, 1);
  r_assert_cmpuint (kv[0].val.size, ==, 1);
  r_free (kv);
  r_assert_cmpint (r_sdp_media_buf_source_specific_media_attrib (sdp.media, 5,
        R_STR_WITH_SIZE_ARGS ("cname"), &chunk), ==, R_SDP_OK);
  r_assert_cmpuint (chunk.size, ==, 1);

  r_assert_cmpptr ((msg = r_sdp_msg_new_from_sdp_buffer (&sdp)), !=, NULL);
  r_sdp_msg_unref (msg);
  r_assert_cmpint (r_sdp_buffer_unmap (&sdp, buf), ==, R_SDP_OK);
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rsdp, extmap, RTEST_FAST)
{
  RBuffer * buf;
  RSdpBuf sdp;
  RStrChunk chunk = R_STR_CHUNK_INIT;
  rchar * tmp;
  ruint16 extmapid = 0;
  rsize start;

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (sdp_chrome_webrtc_offer))), !=, NULL);
  r_assert_cmpint (r_sdp_buffer_map (&sdp, buf), ==, R_SDP_OK);
  r_assert_cmpuint (r_sdp_buf_media_count (&sdp), ==, 1);

  start = 0;
  r_assert_cmpint (r_sdp_media_buf_extmap_attrib (sdp.media, &extmapid, &chunk, &start), ==, R_SDP_OK);
  r_assert_cmpuint (extmapid, ==, 1);
  r_assert_cmpstr ((tmp = r_str_chunk_dup (&chunk)), ==, "urn:ietf:params:rtp-hdrext:ssrc-audio-level"); r_free (tmp);
  start++;
  r_assert_cmpint (r_sdp_media_buf_extmap_attrib (sdp.media, &extmapid, &chunk, &start), ==, R_SDP_NOT_FOUND);

  r_assert_cmpint (r_sdp_buffer_unmap (&sdp, buf), ==, R_SDP_OK);
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rsdp, msg_replicate_rfc_4566, RTEST_FAST)
{
  RSdpMsg * msg;
  RBuffer * buf;
  RUri * uri;
  RSdpMedia * m;

  r_assert_cmpptr ((msg = r_sdp_msg_new ()), !=, NULL);

  r_assert_cmpint (r_sdp_msg_set_originator (msg,
        "jdoe", -1, "2890844526", -1, "2890842807", -1,
        "IN", 2, "IP4", 3, "10.47.16.5", -1), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_msg_set_session_name (msg, "SDP Seminar", -1), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_msg_set_session_info (msg, "A Seminar on the session description protocol", -1), ==, R_SDP_OK);
  r_assert_cmpptr ((uri = r_uri_new_escaped ("http://www.example.com/seminars/sdp.pdf", -1)), !=, NULL);
  r_assert_cmpint (r_sdp_msg_set_uri (msg, uri), ==, R_SDP_OK);
  r_uri_unref (uri);
  r_assert_cmpint (r_sdp_msg_add_email (msg, "j.doe@example.com (Jane Doe)", -1), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_msg_set_connection_full (msg, "IN", 2, "IP4", 3, "224.2.17.12", -1, 127, 1), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_msg_add_time (msg, RUINT64_CONSTANT (2873397496), RUINT64_CONSTANT (2873404696)), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_msg_add_attribute (msg, "recvonly", -1, NULL, 0), ==, R_SDP_OK);
  r_assert_cmpptr ((m = r_sdp_media_new_full ("audio", -1, 49170, 1, "RTP/AVP", -1)), !=, NULL);
  r_assert_cmpint (r_sdp_msg_add_media (msg, m), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_media_add_rtp_fmt_static (m, R_RTP_PT_PCMU), ==, R_SDP_OK);
  r_sdp_media_unref (m);
  r_assert_cmpptr ((m = r_sdp_media_new_full ("video", -1, 51372, 1, "RTP/AVP", -1)), !=, NULL);
  r_assert_cmpint (r_sdp_msg_add_media (msg, m), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_media_add_rtp_fmt (m, R_RTP_PT_DYNAMIC_FIRST + 3,
        R_STR_WITH_SIZE_ARGS ("h263-1998"), 90000, 0), ==, R_SDP_OK);
  r_sdp_media_unref (m);

  r_assert_cmpptr ((buf = r_sdp_msg_to_buffer (msg)), !=, NULL);
  r_sdp_msg_unref (msg);

  r_assert_cmpbufsstr (buf, 0, -1, ==, sdp_rfc_4566);
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rsdp, msg_from_sdp_buffer, RTEST_FAST)
{
  RBuffer * buf;
  RSdpBuf sdp;
  RSdpMsg * msg;

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (sdp_chrome_webrtc_offer))), !=, NULL);
  r_assert_cmpint (r_sdp_buffer_map (&sdp, buf), ==, R_SDP_OK);
  r_assert_cmpptr ((msg = r_sdp_msg_new_from_sdp_buffer (&sdp)), !=, NULL);
  r_assert_cmpint (r_sdp_buffer_unmap (&sdp, buf), ==, R_SDP_OK);
  r_buffer_unref (buf);

  r_assert_cmpptr ((buf = r_sdp_msg_to_buffer (msg)), !=, NULL);
  r_sdp_msg_unref (msg);

  r_assert_cmpbufsstr (buf, 0, -1, ==, sdp_chrome_webrtc_offer);
  r_buffer_unref (buf);
}
RTEST_END;

static const ruint64 jsep_sessid = RUINT64_CONSTANT (0x8000000080000000);
static const ruint jsep_sessver = 2;
static const rchar sdp_jsep_default[] =
  "v=0\r\n"
  "o=- 9223372039002259456 2 IN IP4 127.0.0.1\r\n"
  "s=-\r\n"
  "t=0 0\r\n";

static const rchar ice_ufrag[] = "NYta";
static const rchar ice_pwd[] = "SpxH0MIwI+r5qsNjKcSERVKd";
static const ruint32 audio_ssrc = 12345678;
static const ruint32 video_ssrc = 87654321;
static const rchar jsep_cname[] = "1hx9gGezTSDLkjru";
static const rchar jsep_msid_value[] = "go3K62U7QjfQ9JFW9Fuxvd0CwzKt7LqQKs3P";
static const rchar jsep_msid_audio[] = "ece80006-ec0d-46fc-9775-faa39ace53c5";
static const rchar jsep_msid_video[] = "90db69b6-00c0-4160-99c2-fe96251afedd";
static const rchar jsep_fingerprint[] = "DC:1A:C4:76:1E:FF:22:64:75:B8:66:87:F2:BC:D3:17:F5:04:6F:F8:D4:C6:01:36:F5:49:E6:4F:D5:BC:E9:49";
static const rchar sdp_jsep_with_av[] =
  "v=0\r\n"
  "o=- 9223372039002259456 2 IN IP4 127.0.0.1\r\n"
  "s=-\r\n"
  "t=0 0\r\n"
  "a=group:BUNDLE audio video\r\n"
  "m=audio 9 UDP/TLS/RTP/SAVPF 0 8\r\n"
  "c=IN IP4 0.0.0.0\r\n"
  "a=rtcp:9 IN IP4 0.0.0.0\r\n"
  "a=mid:audio\r\n"
  "a=rtcp-mux\r\n"
  "a=sendrecv\r\n"
  "a=ice-ufrag:NYta\r\n"
  "a=ice-pwd:SpxH0MIwI+r5qsNjKcSERVKd\r\n"
  "a=fingerprint:sha-256 DC:1A:C4:76:1E:FF:22:64:75:B8:66:87:F2:BC:D3:17:F5:04:6F:F8:D4:C6:01:36:F5:49:E6:4F:D5:BC:E9:49\r\n"
  "a=setup:actpass\r\n"
  "a=rtpmap:0 PCMU/8000\r\n"
  "a=rtpmap:8 PCMA/8000\r\n"
  "a=ssrc:12345678 cname:1hx9gGezTSDLkjru\r\n"
  "a=ssrc:12345678 msid:go3K62U7QjfQ9JFW9Fuxvd0CwzKt7LqQKs3P ece80006-ec0d-46fc-9775-faa39ace53c5\r\n"
  "a=ssrc:12345678 mslabel:go3K62U7QjfQ9JFW9Fuxvd0CwzKt7LqQKs3P\r\n"
  "a=ssrc:12345678 label:ece80006-ec0d-46fc-9775-faa39ace53c5\r\n"
  "m=video 9 UDP/TLS/RTP/SAVPF 100\r\n"
  "c=IN IP4 0.0.0.0\r\n"
  "a=rtcp:9 IN IP4 0.0.0.0\r\n"
  "a=mid:video\r\n"
  "a=rtcp-mux\r\n"
  "a=sendrecv\r\n"
  "a=ice-ufrag:NYta\r\n"
  "a=ice-pwd:SpxH0MIwI+r5qsNjKcSERVKd\r\n"
  "a=fingerprint:sha-256 DC:1A:C4:76:1E:FF:22:64:75:B8:66:87:F2:BC:D3:17:F5:04:6F:F8:D4:C6:01:36:F5:49:E6:4F:D5:BC:E9:49\r\n"
  "a=setup:actpass\r\n"
  "a=rtpmap:100 VP8/90000\r\n"
  "a=ssrc:87654321 cname:1hx9gGezTSDLkjru\r\n"
  "a=ssrc:87654321 msid:go3K62U7QjfQ9JFW9Fuxvd0CwzKt7LqQKs3P 90db69b6-00c0-4160-99c2-fe96251afedd\r\n"
  "a=ssrc:87654321 mslabel:go3K62U7QjfQ9JFW9Fuxvd0CwzKt7LqQKs3P\r\n"
  "a=ssrc:87654321 label:90db69b6-00c0-4160-99c2-fe96251afedd\r\n";

RTEST (rsdp, msg_new_jsep, RTEST_FAST)
{
  RSdpMsg * msg;
  RSdpMedia * m;
  RBuffer * buf;

  r_assert_cmpptr ((msg = r_sdp_msg_new_jsep (jsep_sessid, jsep_sessver)), !=, NULL);
  r_assert_cmpptr ((buf = r_sdp_msg_to_buffer (msg)), !=, NULL);
  r_sdp_msg_unref (msg);
  r_assert_cmpbufsstr (buf, 0, -1, ==, sdp_jsep_default);
  r_buffer_unref (buf);

  r_assert_cmpptr ((msg = r_sdp_msg_new_jsep (jsep_sessid, jsep_sessver)), !=, NULL);
  r_assert_cmpptr ((m = r_sdp_media_new_jsep_dtls ("audio", -1, "audio", -1, R_SDP_MD_SENDRECV)), !=, NULL);
  r_assert_cmpint (r_sdp_msg_add_media (msg, m), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_media_add_ice_credentials (m,
        R_STR_WITH_SIZE_ARGS (ice_ufrag), R_STR_WITH_SIZE_ARGS (ice_pwd)), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_media_add_dtls_setup (m, R_SDP_CONN_ROLE_ACTPASS,
        R_MSG_DIGEST_TYPE_SHA256, R_STR_WITH_SIZE_ARGS (jsep_fingerprint)), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_media_add_rtp_fmt (m, R_RTP_PT_PCMU,
        R_STR_WITH_SIZE_ARGS ("PCMU"), 8000, 0), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_media_add_rtp_fmt (m, R_RTP_PT_PCMA,
        R_STR_WITH_SIZE_ARGS ("PCMA"), 8000, 0), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_media_add_ssrc_cname (m, audio_ssrc, jsep_cname, -1), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_media_add_jsep_msid (m, audio_ssrc,
        R_STR_WITH_SIZE_ARGS (jsep_msid_value), R_STR_WITH_SIZE_ARGS (jsep_msid_audio)), ==, R_SDP_OK);
  r_sdp_media_unref (m);
  r_assert_cmpptr ((m = r_sdp_media_new_jsep_dtls ("video", -1, "video", -1, R_SDP_MD_SENDRECV)), !=, NULL);
  r_assert_cmpint (r_sdp_msg_add_media (msg, m), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_media_add_ice_credentials (m,
        R_STR_WITH_SIZE_ARGS (ice_ufrag), R_STR_WITH_SIZE_ARGS (ice_pwd)), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_media_add_dtls_setup (m, R_SDP_CONN_ROLE_ACTPASS,
        R_MSG_DIGEST_TYPE_SHA256, R_STR_WITH_SIZE_ARGS (jsep_fingerprint)), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_media_add_rtp_fmt (m, (RRTPPayloadType)100,
        R_STR_WITH_SIZE_ARGS ("VP8"), 90000, 0), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_media_add_ssrc_cname (m, video_ssrc, jsep_cname, -1), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_media_add_jsep_msid (m, video_ssrc,
        R_STR_WITH_SIZE_ARGS (jsep_msid_value), R_STR_WITH_SIZE_ARGS (jsep_msid_video)), ==, R_SDP_OK);
  r_sdp_media_unref (m);
  r_assert_cmpptr ((buf = r_sdp_msg_to_buffer (msg)), !=, NULL);
  r_sdp_msg_unref (msg);
  r_assert_cmpbufsstr (buf, 0, -1, ==, sdp_jsep_with_av);
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rsdp, create_webrtc_sdp, RTEST_FAST)
{
  RSdpMsg * msg;
  RSdpMedia * m;
  RSocketAddress * addr;
  RBuffer * buf;
  static const rchar expected[] =
    "v=0\r\n"
    "o=- 2489868560574230385 2 IN IP4 127.0.0.1\r\n"
    "s=-\r\n"
    "t=0 0\r\n"
    "a=group:BUNDLE audio\r\n"
    "m=audio 9 UDP/TLS/RTP/SAVPF 111 103 104 9 0 8 106 105 13 126\r\n"
    "c=IN IP4 0.0.0.0\r\n"
    "a=rtcp:9 IN IP4 0.0.0.0\r\n"
    "a=mid:audio\r\n"
    "a=rtcp-mux\r\n"
    "a=recvonly\r\n"
    "a=ice-ufrag:4f5Pqit80I/GWqjp\r\n"
    "a=ice-pwd:p+q6kISttan/TbFv8tauTFfA\r\n"
    "a=ice-lite\r\n"
    "a=candidate:1467250027 1 udp 2122260223 127.0.0.1 56144 typ host generation 0\r\n"
    "a=fingerprint:sha-256 74:AC:BD:23:74:28:88:33:67:89:4A:3E:05:12:24:55:C1:1C:71:C4:DE:00:C7:47:D3:5D:98:51:36:A8:0A:B8\r\n"
    "a=setup:passive\r\n"
    "a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level\r\n"
    "a=extmap:3 http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time\r\n"
    "a=rtpmap:111 opus/48000/2\r\n"
    "a=rtcp-fb:111 transport-cc\r\n"
    "a=fmtp:111 minptime=10;useinbandfec=1\r\n"
    "a=rtpmap:103 ISAC/16000\r\n"
    "a=rtpmap:104 ISAC/32000\r\n"
    "a=rtpmap:9 G722/8000\r\n"
    "a=rtpmap:0 PCMU/8000\r\n"
    "a=rtpmap:8 PCMA/8000\r\n"
    "a=rtpmap:106 CN/32000\r\n"
    "a=rtpmap:105 CN/16000\r\n"
    "a=rtpmap:13 CN/8000\r\n"
    "a=rtpmap:126 telephone-event/8000\r\n";

  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 56144)), !=, NULL);

  r_assert_cmpptr ((msg = r_sdp_msg_new_jsep (RUINT64_CONSTANT (2489868560574230385), 2)), !=, NULL);
  r_assert_cmpptr ((m = r_sdp_media_new_jsep_dtls ("audio", -1, "audio", -1, R_SDP_MD_RECVONLY)), !=, NULL);
  r_assert_cmpint (r_sdp_msg_add_media (msg, m), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_media_add_ice_credentials (m, R_STR_WITH_SIZE_ARGS ("4f5Pqit80I/GWqjp"),
        R_STR_WITH_SIZE_ARGS ("p+q6kISttan/TbFv8tauTFfA")), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_media_add_attribute (m, R_STR_WITH_SIZE_ARGS ("ice-lite"), NULL, 0), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_media_add_ice_candidate (m, R_STR_WITH_SIZE_ARGS ("1467250027"), 1,
        R_STR_WITH_SIZE_ARGS ("udp"), RUINT64_CONSTANT (2122260223), addr, R_SDP_ICE_TYPE_HOST,
        NULL, R_STR_WITH_SIZE_ARGS ("generation 0")), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_media_add_dtls_setup (m, R_SDP_CONN_ROLE_PASSIVE,
        R_MSG_DIGEST_TYPE_SHA256,
        R_STR_WITH_SIZE_ARGS ("74:ac:bd:23:74:28:88:33:67:89:4a:3e:05:12:24:55:c1:1c:71:c4:de:00:c7:47:d3:5d:98:51:36:a8:0a:b8")),
      ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_media_add_attribute (m, R_STR_WITH_SIZE_ARGS ("extmap"), R_STR_WITH_SIZE_ARGS ("1 urn:ietf:params:rtp-hdrext:ssrc-audio-level")), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_media_add_attribute (m, R_STR_WITH_SIZE_ARGS ("extmap"), R_STR_WITH_SIZE_ARGS ("3 http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time")), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_media_add_rtp_fmt (m, (RRTPPayloadType)111,
        R_STR_WITH_SIZE_ARGS ("opus"), 48000, 2), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_media_add_pt_specific_attribute (m, (RRTPPayloadType)111,
        R_STR_WITH_SIZE_ARGS ("rtcp-fb"), R_STR_WITH_SIZE_ARGS ("transport-cc")), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_media_add_pt_specific_attribute (m, (RRTPPayloadType)111,
        R_STR_WITH_SIZE_ARGS ("fmtp"), R_STR_WITH_SIZE_ARGS ("minptime=10;useinbandfec=1")), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_media_add_rtp_fmt (m, (RRTPPayloadType)103,
        R_STR_WITH_SIZE_ARGS ("ISAC"), 16000, 1), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_media_add_rtp_fmt (m, (RRTPPayloadType)104,
        R_STR_WITH_SIZE_ARGS ("ISAC"), 32000, 1), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_media_add_rtp_fmt (m, R_RTP_PT_G722,
        R_STR_WITH_SIZE_ARGS ("G722"), 8000, 1), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_media_add_rtp_fmt (m, R_RTP_PT_PCMU,
        R_STR_WITH_SIZE_ARGS ("PCMU"), 8000, 1), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_media_add_rtp_fmt (m, R_RTP_PT_PCMA,
        R_STR_WITH_SIZE_ARGS ("PCMA"), 8000, 1), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_media_add_rtp_fmt (m, (RRTPPayloadType)106,
        R_STR_WITH_SIZE_ARGS ("CN"), 32000, 1), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_media_add_rtp_fmt (m, (RRTPPayloadType)105,
        R_STR_WITH_SIZE_ARGS ("CN"), 16000, 1), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_media_add_rtp_fmt (m, R_RTP_PT_CN,
        R_STR_WITH_SIZE_ARGS ("CN"), 8000, 1), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_media_add_rtp_fmt (m, (RRTPPayloadType)126,
        R_STR_WITH_SIZE_ARGS ("telephone-event"), 8000, 1), ==, R_SDP_OK);

  r_socket_address_unref (addr);
  r_sdp_media_unref (m);
  r_assert_cmpptr ((buf = r_sdp_msg_to_buffer (msg)), !=, NULL);
  r_sdp_msg_unref (msg);
  r_assert_cmpbufsstr (buf, 0, -1, ==, expected);
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rsdp, find_grouping_BUNDLE, RTEST_FAST)
{
  RBuffer * buf;
  RSdpBuf sdp;
  RStrChunk group;

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (sdp_chrome_webrtc_offer))), !=, NULL);
  r_assert_cmpint (r_sdp_buffer_map (&sdp, buf), ==, R_SDP_OK);

  r_assert_cmpint (r_sdp_buf_find_grouping (&sdp, NULL,
        R_STR_WITH_SIZE_ARGS ("BUNDLE"), "foobar", -1), ==, R_SDP_INVAL);
  r_assert_cmpint (r_sdp_buf_find_grouping (&sdp, &group,
        R_STR_WITH_SIZE_ARGS ("BUNDLE"), NULL, -1), ==, R_SDP_INVAL);
  r_assert_cmpint (r_sdp_buf_find_grouping (&sdp, &group,
        R_STR_WITH_SIZE_ARGS ("BUNDLE"), "foobar", 0), ==, R_SDP_INVAL);

  r_assert_cmpint (r_sdp_buf_find_grouping (&sdp, &group,
        R_STR_WITH_SIZE_ARGS ("BUNDLE"), "foobar", -1), ==, R_SDP_NOT_FOUND);
  r_assert_cmpint (r_sdp_buf_find_grouping (&sdp, &group,
        R_STR_WITH_SIZE_ARGS ("BUNDLE"), "audio", -1), ==, R_SDP_OK);
  r_assert_cmpstrn ("audio", ==, group.str, group.size);
  r_assert_cmpint (r_sdp_buf_find_grouping (&sdp, &group,
        R_STR_WITH_SIZE_ARGS ("BUNDLE"), "audio", 3), ==, R_SDP_NOT_FOUND);
  r_assert_cmpstr (group.str, ==, NULL);

  r_assert_cmpint (r_sdp_buffer_unmap (&sdp, buf), ==, R_SDP_OK);
  r_buffer_unref (buf);

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (sdp_jsep_with_av))), !=, NULL);
  r_assert_cmpint (r_sdp_buffer_map (&sdp, buf), ==, R_SDP_OK);

  r_assert_cmpint (r_sdp_buf_find_grouping (&sdp, &group,
        R_STR_WITH_SIZE_ARGS ("BUNDLE"), "foobar", -1), ==, R_SDP_NOT_FOUND);
  r_assert_cmpint (r_sdp_buf_find_grouping (&sdp, &group,
        R_STR_WITH_SIZE_ARGS ("BUNDLE"), "audio", -1), ==, R_SDP_OK);
  r_assert_cmpstrn ("audio video", ==, group.str, group.size);
  r_assert_cmpint (r_sdp_buf_find_grouping (&sdp, &group,
        R_STR_WITH_SIZE_ARGS ("BUNDLE"), "audio", 3), ==, R_SDP_NOT_FOUND);
  r_assert_cmpstr (group.str, ==, NULL);
  r_assert_cmpint (r_sdp_buf_find_grouping (&sdp, &group,
        R_STR_WITH_SIZE_ARGS ("BUNDLE"), "video", -1), ==, R_SDP_OK);
  r_assert_cmpstrn ("audio video", ==, group.str, group.size);

  r_assert_cmpint (r_sdp_buffer_unmap (&sdp, buf), ==, R_SDP_OK);
  r_buffer_unref (buf);
}
RTEST_END;

/* A mid is found as a whole, wherever it is in the group. */
static const struct {
  const rchar * groups, * mid;
  const rchar * found;                  /* or NULL */
} r_test_sdp_groups[] = {
  { "a=group:BUNDLE 1 2 10\r\n", "0", NULL },
  { "a=group:BUNDLE 1 2 10\r\n", "1", "1 2 10" },
  { "a=group:BUNDLE 1 2 10\r\n", "10", "1 2 10" },
  { "a=group:BUNDLE 1 2 10\r\n", "1 2", NULL },
  { "a=group:BUNDLE 10 1\r\n", "1", "10 1" },
  { "a=group:BUNDLE 1\r\na=group:BUNDLE 21 2\r\n", "2", "21 2" },
  { "a=group:LS 2\r\na=group:BUNDLE 1\r\n", "2", NULL },
  { "a=group:BUNDLES 2\r\na=group:BUNDLE 1\r\n", "2", NULL },
  { "a=group:BUNDLE\r\n", "1", NULL },
  { "a=group\r\n", "1", NULL },
};

RTEST_LOOP (rsdp, find_grouping_whole_mid, RTEST_FAST, 0, R_N_ELEMENTS (r_test_sdp_groups))
{
  RBuffer * buf;
  RSdpBuf sdp;
  RStrChunk group;
  rchar * str;

  r_assert_cmpptr ((str = r_strprintf ("v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n%s"
          "m=audio 9 RTP/AVP 0\r\n", r_test_sdp_groups[__i].groups)), !=, NULL);
  r_assert_cmpptr ((buf = r_buffer_new_take (str, r_strlen (str))), !=, NULL);
  r_assert_cmpint (r_sdp_buffer_map (&sdp, buf), ==, R_SDP_OK);

  if (r_test_sdp_groups[__i].found != NULL) {
    r_assert_cmpint (r_sdp_buf_find_grouping (&sdp, &group, "BUNDLE", -1, r_test_sdp_groups[__i].mid, -1), ==, R_SDP_OK);
    r_assert_cmpint (r_str_chunk_cmp (&group, r_test_sdp_groups[__i].found, -1), ==, 0);
  } else {
    r_assert_cmpint (r_sdp_buf_find_grouping (&sdp, &group, "BUNDLE", -1, r_test_sdp_groups[__i].mid, -1), ==, R_SDP_NOT_FOUND);
    r_assert_cmpptr (group.str, ==, NULL);
  }

  r_assert_cmpint (r_sdp_buffer_unmap (&sdp, buf), ==, R_SDP_OK);
  r_buffer_unref (buf);
}
RTEST_END;

/* The attributes of format 96 aren't those of format 9. */
RTEST (rsdp, fmt_specific_attrib_whole_fmt, RTEST_FAST)
{
  static const rchar text[] =
    "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n"
    "m=audio 9 RTP/AVP 9 96\r\n"
    "a=rtpmap:96 opus/48000/2\r\n"
    "a=fmtp:96 useinbandfec=1\r\n"
    "a=rtcp-fb:96 nack\r\n"
    "a=rtcp-fb:9 ccm fir\r\n";
  RBuffer * buf;
  RSdpBuf sdp;
  RStrChunk a;
  rsize start = 0;

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (text))), !=, NULL);
  r_assert_cmpint (r_sdp_buffer_map (&sdp, buf), ==, R_SDP_OK);

  r_assert_cmpint (r_sdp_buf_media_rtpmap_for_fmt_idx (&sdp, 0, 0, &a), ==, R_SDP_NOT_FOUND);
  r_assert_cmpint (r_sdp_buf_media_fmtp_for_fmt_idx (&sdp, 0, 0, &a), ==, R_SDP_NOT_FOUND);
  r_assert_cmpint (r_sdp_buf_media_rtcpfb_for_fmt_idx (&sdp, 0, 0, &a, &start), ==, R_SDP_OK);
  r_assert_cmpstrn ("ccm fir", ==, a.str, a.size);
  r_assert_cmpint (r_sdp_buf_media_rtpmap_for_fmt_idx (&sdp, 0, 1, &a), ==, R_SDP_OK);
  r_assert_cmpstrn ("opus/48000/2", ==, a.str, a.size);

  r_assert_cmpint (r_sdp_buffer_unmap (&sdp, buf), ==, R_SDP_OK);
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rsdp, connection_to_socket_address, RTEST_FAST)
{
  RBuffer * buf;
  RSdpBuf sdp;
  RSocketAddress * addr;
  rchar * tmp;

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (sdp_chrome_webrtc_offer))), !=, NULL);
  r_assert_cmpint (r_sdp_buffer_map (&sdp, buf), ==, R_SDP_OK);

  r_assert_cmpptr ((addr = r_sdp_buf_media_conn_to_socket_address (&sdp, 0, 0)), !=, NULL);
  r_assert_cmpstr ((tmp = r_socket_address_to_str (addr)), ==, "0.0.0.0:9"); r_free (tmp);
  r_socket_address_unref (addr);

  r_assert_cmpint (r_sdp_buffer_unmap (&sdp, buf), ==, R_SDP_OK);
  r_buffer_unref (buf);
}
RTEST_END;

static const rchar sdp_rfc_5576[] =
  "v=0\r\n"
  "o=alice 2890844526 2890844527 IN IP4 host.anywhere.com\r\n"
  "s=\r\n"
  "c=IN IP4 host.anywhere.com\r\n"
  "t=0 0\r\n"
  "m=video 49174 RTP/AVPF 96 98\r\n"
  "a=rtpmap:96 H.264/90000\r\n"
  "a=rtpmap:98 rtx/90000\r\n"
  "a=fmtp:98 apt=96;rtx-time=3000\r\n"
  "a=ssrc-group:FID 11111 22222\r\n"
  "a=ssrc:11111 cname:user3@example.com\r\n"
  "a=ssrc:22222 cname:user3@example.com\r\n"
  "a=ssrc-group:FID 33333 44444\r\n"
  "a=ssrc:33333 cname:user3@example.com\r\n"
  "a=ssrc:44444 cname:user3@example.com\r\n";

RTEST (rsdp, ssrc_group_FID_semantics, RTEST_FAST)
{
  RBuffer * buf;
  RSdpBuf sdp;
  RStrChunk chunk = R_STR_CHUNK_INIT;
  rchar * tmp;
  rsize start;

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (sdp_rfc_5576))), !=, NULL);
  r_assert_cmpint (r_sdp_buffer_map (&sdp, buf), ==, R_SDP_OK);

  r_assert_cmpuint (r_sdp_buf_media_count (&sdp), ==, 1);
  r_assert_cmpint (r_sdp_media_buf_source_specific_media_attrib (sdp.media,
        11111, R_STR_WITH_SIZE_ARGS ("cname"), &chunk), ==, R_SDP_OK);
  r_assert_cmpstr ((tmp = r_str_chunk_dup (&chunk)), ==, "user3@example.com"); r_free (tmp);
  r_assert_cmpint (r_sdp_media_buf_source_specific_media_attrib (sdp.media,
        22222, R_STR_WITH_SIZE_ARGS ("cname"), &chunk), ==, R_SDP_OK);
  r_assert_cmpstr ((tmp = r_str_chunk_dup (&chunk)), ==, "user3@example.com"); r_free (tmp);
  r_assert_cmpint (r_sdp_media_buf_source_specific_media_attrib (sdp.media,
        33333, R_STR_WITH_SIZE_ARGS ("cname"), &chunk), ==, R_SDP_OK);
  r_assert_cmpstr ((tmp = r_str_chunk_dup (&chunk)), ==, "user3@example.com"); r_free (tmp);
  r_assert_cmpint (r_sdp_media_buf_source_specific_media_attrib (sdp.media,
        44444, R_STR_WITH_SIZE_ARGS ("cname"), &chunk), ==, R_SDP_OK);
  r_assert_cmpstr ((tmp = r_str_chunk_dup (&chunk)), ==, "user3@example.com"); r_free (tmp);

  start = 0;
  r_assert_cmpint (r_sdp_media_buf_ssrc_group_attrib (sdp.media,
        R_STR_WITH_SIZE_ARGS ("FID"), &chunk, &start), ==, R_SDP_OK);
  r_assert_cmpstr ((tmp = r_str_chunk_dup (&chunk)), ==, "11111 22222"); r_free (tmp);
  start++;
  r_assert_cmpint (r_sdp_media_buf_ssrc_group_attrib (sdp.media,
        R_STR_WITH_SIZE_ARGS ("FID"), &chunk, &start), ==, R_SDP_OK);
  r_assert_cmpstr ((tmp = r_str_chunk_dup (&chunk)), ==, "33333 44444"); r_free (tmp);
  start++;
  r_assert_cmpint (r_sdp_media_buf_ssrc_group_attrib (sdp.media,
        R_STR_WITH_SIZE_ARGS ("FID"), &chunk, &start), ==, R_SDP_NOT_FOUND);

  r_assert_cmpint (r_sdp_buffer_unmap (&sdp, buf), ==, R_SDP_OK);
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rsdp, add_ice_candidate_raw_null_extension, RTEST_FAST)
{
  RSdpMedia * m;
  rchar * value;
  static const rchar expected[] = "1 1 udp 1 127.0.0.1 56144 typ host";

  /* Baseline: NULL extension with esize == 0 produces no extension trailer. */
  r_assert_cmpptr ((m = r_sdp_media_new_full (R_STR_WITH_SIZE_ARGS ("audio"),
          9, 1, R_STR_WITH_SIZE_ARGS ("UDP"))), !=, NULL);
  r_assert_cmpint (r_sdp_media_add_ice_candidate_raw (m,
        R_STR_WITH_SIZE_ARGS ("1"), 1, R_STR_WITH_SIZE_ARGS ("udp"),
        RUINT64_CONSTANT (1), R_STR_WITH_SIZE_ARGS ("127.0.0.1"), 56144,
        R_STR_WITH_SIZE_ARGS ("host"),
        NULL, 0, 0,
        NULL, 0), ==, R_SDP_OK);
  r_assert_cmpstr ((value = r_sdp_media_get_attribute (m,
          R_STR_WITH_SIZE_ARGS ("candidate"))), ==, expected);
  r_free (value);
  r_sdp_media_unref (m);

  /* Regression: NULL extension paired with esize > 0 must be treated as
   * "no extension" rather than dereferencing the NULL pointer via %.*s. */
  r_assert_cmpptr ((m = r_sdp_media_new_full (R_STR_WITH_SIZE_ARGS ("audio"),
          9, 1, R_STR_WITH_SIZE_ARGS ("UDP"))), !=, NULL);
  r_assert_cmpint (r_sdp_media_add_ice_candidate_raw (m,
        R_STR_WITH_SIZE_ARGS ("1"), 1, R_STR_WITH_SIZE_ARGS ("udp"),
        RUINT64_CONSTANT (1), R_STR_WITH_SIZE_ARGS ("127.0.0.1"), 56144,
        R_STR_WITH_SIZE_ARGS ("host"),
        NULL, 0, 0,
        NULL, 5), ==, R_SDP_OK);
  r_assert_cmpstr ((value = r_sdp_media_get_attribute (m,
          R_STR_WITH_SIZE_ARGS ("candidate"))), ==, expected);
  r_free (value);
  r_sdp_media_unref (m);
}
RTEST_END;

/* The address and the port of a related address go together (RFC 8839 section 5.1). */
static const struct {
  const rchar * raddr;
  rssize rasize;
  ruint16 rport;
  const rchar * ext;
  const rchar * expected;
} r_test_sdp_related[] = {
  { "203.0.113.141", -1, 8998, NULL, "2 1 UDP 5 192.0.2.3 45664 typ srflx raddr 203.0.113.141 rport 8998" },
  { "203.0.113.141:80", 13, 8998, NULL, "2 1 UDP 5 192.0.2.3 45664 typ srflx raddr 203.0.113.141 rport 8998" },
  { "fe80::1", -1, 8998, "generation 0",
    "2 1 UDP 5 192.0.2.3 45664 typ srflx raddr fe80::1 rport 8998 generation 0" },
  { "0.0.0.0", -1, 0, NULL, "2 1 UDP 5 192.0.2.3 45664 typ srflx raddr 0.0.0.0 rport 0" },
  { NULL, 0, 8998, NULL, "2 1 UDP 5 192.0.2.3 45664 typ srflx" },
  { "", -1, 8998, NULL, "2 1 UDP 5 192.0.2.3 45664 typ srflx" },
};

RTEST_LOOP (rsdp, add_ice_candidate_raw_related, RTEST_FAST, 0, R_N_ELEMENTS (r_test_sdp_related))
{
  RSdpMedia * m;
  rchar * value;

  r_assert_cmpptr ((m = r_sdp_media_new_full ("audio", -1, 9, 1, "UDP", -1)), !=, NULL);
  r_assert_cmpint (r_sdp_media_add_ice_candidate_raw (m, "2", -1, 1, "UDP", -1, 5,
        "192.0.2.3", -1, 45664, "srflx", -1,
        r_test_sdp_related[__i].raddr, r_test_sdp_related[__i].rasize, r_test_sdp_related[__i].rport,
        r_test_sdp_related[__i].ext, -1), ==, R_SDP_OK);
  r_assert_cmpstr ((value = r_sdp_media_get_attribute (m, "candidate", -1)), ==,
      r_test_sdp_related[__i].expected);
  r_free (value);
  r_sdp_media_unref (m);
}
RTEST_END;

static void
r_test_sdp_msg_assert_has (const RSdpMsg * msg, const rchar * line)
{
  RBuffer * buf;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;

  r_assert_cmpptr ((buf = r_sdp_msg_to_buffer (msg)), !=, NULL);
  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));
  r_assert_cmpint (r_str_idx_of_str ((const rchar *) info.data, info.size, line, -1), >=, 0);
  r_buffer_unmap (buf, &info);
  r_buffer_unref (buf);
}

RTEST (rsdp, msg_connection_from_address, RTEST_FAST)
{
  RSdpMsg * msg;
  RSocketAddress * ip4, * ip6;

  r_assert_cmpptr ((msg = r_sdp_msg_new ()), !=, NULL);
  r_assert_cmpptr ((ip4 = r_socket_address_ipv4_new_from_string ("192.0.2.1", 4242)), !=, NULL);
  r_assert_cmpptr ((ip6 = r_socket_address_ipv6_new_from_string ("2001:db8::1", 4242)), !=, NULL);

  r_assert_cmpint (r_sdp_msg_set_connection_unicast (NULL, ip4), ==, R_SDP_INVAL);
  r_assert_cmpint (r_sdp_msg_set_connection_unicast (msg, NULL), ==, R_SDP_INVAL);

  r_assert_cmpint (r_sdp_msg_set_connection_unicast (msg, ip4), ==, R_SDP_OK);
  r_test_sdp_msg_assert_has (msg, "\r\nc=IN IP4 192.0.2.1\r\n");
  r_assert_cmpint (r_sdp_msg_set_connection_unicast (msg, ip6), ==, R_SDP_OK);
  r_test_sdp_msg_assert_has (msg, "\r\nc=IN IP6 2001:db8::1\r\n");
  r_socket_address_unref (ip4);
  r_socket_address_unref (ip6);

  r_assert_cmpptr ((ip4 = r_socket_address_ipv4_new_from_string ("233.252.0.1", 0)), !=, NULL);
  r_assert_cmpint (r_sdp_msg_set_connection_addr (msg, ip4, 127, 3), ==, R_SDP_OK);
  r_test_sdp_msg_assert_has (msg, "\r\nc=IN IP4 233.252.0.1/127/3\r\n");
  r_socket_address_unref (ip4);

  r_sdp_msg_unref (msg);
}
RTEST_END;

/* What a line can't be written without */
RTEST (rsdp, msg_missing_fields, RTEST_FAST)
{
  RSdpMsg * msg;
  RSdpMedia * m;

  r_assert_cmpptr ((msg = r_sdp_msg_new ()), !=, NULL);

  r_assert_cmpint (r_sdp_msg_set_originator (msg, "alice", -1, "0", -1, "0", -1,
        NULL, 0, "IP4", -1, "192.0.2.1", -1), ==, R_SDP_INVAL);
  r_assert_cmpint (r_sdp_msg_set_originator (msg, "alice", -1, "0", -1, "0", -1,
        "IN", -1, NULL, 0, "192.0.2.1", -1), ==, R_SDP_INVAL);
  r_assert_cmpint (r_sdp_msg_set_originator (msg, "alice", -1, "0", -1, "0", -1,
        NULL, 0, NULL, 0, NULL, 0), ==, R_SDP_OK);

  r_assert_cmpint (r_sdp_msg_set_connection_full (msg,
        NULL, 0, "IP4", -1, "192.0.2.1", -1, 0, 1), ==, R_SDP_INVAL);
  r_assert_cmpint (r_sdp_msg_set_connection_full (msg,
        "IN", -1, NULL, 0, "192.0.2.1", -1, 0, 1), ==, R_SDP_INVAL);
  r_assert_cmpint (r_sdp_msg_set_connection_full (msg,
        "IN", -1, "IP4", -1, NULL, 0, 0, 1), ==, R_SDP_INVAL);

  r_assert_cmpptr (r_sdp_media_new_full (NULL, 0, 9, 1, "RTP/AVP", -1), ==, NULL);
  r_assert_cmpptr (r_sdp_media_new_full ("audio", -1, 9, 1, NULL, 0), ==, NULL);

  r_assert_cmpptr ((m = r_sdp_media_new ()), !=, NULL);
  r_assert_cmpint (r_sdp_media_add_connection_full (m,
        NULL, 0, "IP4", -1, "192.0.2.1", -1, 0, 1), ==, R_SDP_INVAL);
  r_assert_cmpint (r_sdp_media_add_connection_full (m,
        "IN", -1, NULL, 0, "192.0.2.1", -1, 0, 1), ==, R_SDP_INVAL);
  r_assert_cmpint (r_sdp_media_add_connection_full (m,
        "IN", -1, "IP4", -1, NULL, 0, 0, 1), ==, R_SDP_INVAL);
  r_assert_cmpint (r_sdp_msg_add_media (msg, m), ==, R_SDP_INVAL);
  r_sdp_media_unref (m);

  r_sdp_msg_unref (msg);
}
RTEST_END;

RTEST (rsdp, msg_repeat_and_time_zone, RTEST_FAST)
{
  /* SDP from RFC 4566 section 5.10 (Time Zones) plus the corresponding
   * repeat lines.  Serialize and verify the r= and z= lines come out
   * with the expected values rather than the old "??" placeholders. */
  RSdpMsg * msg;
  RBuffer * buf;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;

  r_assert_cmpptr ((msg = r_sdp_msg_new ()), !=, NULL);

  r_assert_cmpint (r_sdp_msg_set_originator (msg,
        "alice", -1, "0", -1, "0", -1, "IN", 2, "IP4", 3, "1.2.3.4", -1),
      ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_msg_set_session_name (msg, "tz test", -1), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_msg_add_time (msg,
        RUINT64_CONSTANT (2873397496), RUINT64_CONSTANT (2873404696)),
      ==, R_SDP_OK);
  /* RFC 4566: r=604800 3600 0 90000 means weekly for an hour, twice each
   * week, starting at 0 and 25h offsets. */
  r_assert_cmpint (r_sdp_msg_add_time_repeat (msg, 0,
        "604800 3600 0 90000", -1), ==, R_SDP_OK);
  /* RFC 4566: two zone adjustments. */
  r_assert_cmpint (r_sdp_msg_add_time_zone (msg,
        RUINT64_CONSTANT (2882844526), -3600), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_msg_add_time_zone (msg,
        RUINT64_CONSTANT (2898848070), 0), ==, R_SDP_OK);

  /* Out-of-range timeidx must be rejected. */
  r_assert_cmpint (r_sdp_msg_add_time_repeat (msg, 99, "x", -1),
      ==, R_SDP_INVAL);

  r_assert_cmpptr ((buf = r_sdp_msg_to_buffer (msg)), !=, NULL);
  r_sdp_msg_unref (msg);
  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));

  /* Spot-check the emitted lines. */
  r_assert (r_str_idx_of_str ((const rchar *) info.data, info.size,
        R_STR_WITH_SIZE_ARGS ("r=604800 3600 0 90000\r\n")) >= 0);
  r_assert (r_str_idx_of_str ((const rchar *) info.data, info.size,
        R_STR_WITH_SIZE_ARGS ("z=2882844526 -3600\r\n")) >= 0);
  r_assert (r_str_idx_of_str ((const rchar *) info.data, info.size,
        R_STR_WITH_SIZE_ARGS ("z=2898848070 0\r\n")) >= 0);
  r_assert (r_str_idx_of_str ((const rchar *) info.data, info.size,
        R_STR_WITH_SIZE_ARGS ("??")) < 0);

  r_buffer_unmap (buf, &info);
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rsdp, ice_candidate_ipv6_roundtrip, RTEST_FAST)
{
  /* Build an SDP media description with an IPv6 ICE candidate via
   * r_sdp_media_add_ice_candidate (which formerly rejected IPv6), then
   * re-parse the serialised SDP and verify the candidate's address
   * resolves back to the same IPv6 RSocketAddress. */
  static const ruint8 ipbytes[16] = {
    0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe, 0xef,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
  };
  RSdpMsg * msg;
  RSdpMedia * media;
  RBuffer * buf;
  RSocketAddress * addr;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;

  r_assert_cmpptr ((msg = r_sdp_msg_new ()), !=, NULL);
  r_assert_cmpint (r_sdp_msg_set_originator (msg,
        "alice", -1, "0", -1, "0", -1, "IN", 2, "IP6", 3,
        "2001:db8::1", -1), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_msg_set_session_name (msg, "ipv6-cand", -1),
      ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_msg_set_connection_full (msg, "IN", 2, "IP6", 3,
        "2001:db8::1", -1, 0, 1), ==, R_SDP_OK);
  r_assert_cmpint (r_sdp_msg_add_time (msg, 0, 0), ==, R_SDP_OK);

  r_assert_cmpptr ((media = r_sdp_media_new_full ("audio", -1, 50000, 1,
          "UDP/TLS/RTP/SAVPF", -1)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv6_new_from_bytes (ipbytes,
          50000)), !=, NULL);
  r_assert_cmpint (r_sdp_media_add_ice_candidate (media,
        "1", -1, 1, "udp", -1, 2113667327, addr, R_SDP_ICE_TYPE_HOST,
        NULL, NULL, 0), ==, R_SDP_OK);
  r_socket_address_unref (addr);
  r_assert_cmpint (r_sdp_msg_add_media (msg, media), ==, R_SDP_OK);
  r_sdp_media_unref (media);

  r_assert_cmpptr ((buf = r_sdp_msg_to_buffer (msg)), !=, NULL);
  r_sdp_msg_unref (msg);

  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));
  r_assert (r_str_idx_of_str ((const rchar *) info.data, info.size,
        R_STR_WITH_SIZE_ARGS ("c=IN IP6 2001:db8::1\r\n")) >= 0);
  r_assert (r_str_idx_of_str ((const rchar *) info.data, info.size,
        R_STR_WITH_SIZE_ARGS ("typ host")) >= 0);
  r_assert (r_str_idx_of_str ((const rchar *) info.data, info.size,
        R_STR_WITH_SIZE_ARGS ("2001:db8:dead:beef::1")) >= 0);
  r_buffer_unmap (buf, &info);
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rsdp, bandwidth_modifier_parsing, RTEST_FAST)
{
  /* Verify the bandwidth modifier identifier is recognised for the
   * RFC 4566 / 3556 / 3890 set and that an "X-..." extension lands
   * in the dedicated X-prefixed bucket. */
  static const rchar sdp[] =
    "v=0\r\n"
    "o=- 0 0 IN IP4 1.2.3.4\r\n"
    "s=bw\r\n"
    "c=IN IP4 1.2.3.4\r\n"
    "b=CT:128\r\n"
    "b=AS:96\r\n"
    "b=TIAS:80000\r\n"
    "b=RR:2000\r\n"
    "b=RS:8000\r\n"
    "b=tias:1234\r\n"
    "b=X-vendor:42\r\n"
    "b=ZZ:1\r\n"
    "t=0 0\r\n";
  RBuffer * buf;
  RSdpBuf parsed;

  /* Direct helper checks (no SDP needed). */
  r_assert_cmpint (r_sdp_bandwidth_modifier_from_str ("CT",   -1), ==, R_SDP_BW_MODIFIER_CT);
  r_assert_cmpint (r_sdp_bandwidth_modifier_from_str ("AS",   -1), ==, R_SDP_BW_MODIFIER_AS);
  r_assert_cmpint (r_sdp_bandwidth_modifier_from_str ("TIAS", -1), ==, R_SDP_BW_MODIFIER_TIAS);
  r_assert_cmpint (r_sdp_bandwidth_modifier_from_str ("RR",   -1), ==, R_SDP_BW_MODIFIER_RR);
  r_assert_cmpint (r_sdp_bandwidth_modifier_from_str ("RS",   -1), ==, R_SDP_BW_MODIFIER_RS);
  r_assert_cmpint (r_sdp_bandwidth_modifier_from_str ("ct",   -1), ==, R_SDP_BW_MODIFIER_CT);
  r_assert_cmpint (r_sdp_bandwidth_modifier_from_str ("X-foo",-1), ==, R_SDP_BW_MODIFIER_X_PREFIXED);
  r_assert_cmpint (r_sdp_bandwidth_modifier_from_str ("x-foo",-1), ==, R_SDP_BW_MODIFIER_X_PREFIXED);
  r_assert_cmpint (r_sdp_bandwidth_modifier_from_str ("X-",   -1), ==, R_SDP_BW_MODIFIER_UNKNOWN);
  r_assert_cmpint (r_sdp_bandwidth_modifier_from_str ("ZZ",   -1), ==, R_SDP_BW_MODIFIER_UNKNOWN);
  r_assert_cmpint (r_sdp_bandwidth_modifier_from_str (NULL,    0), ==, R_SDP_BW_MODIFIER_UNKNOWN);
  r_assert_cmpint (r_sdp_bandwidth_modifier_from_str ("CT",    0), ==, R_SDP_BW_MODIFIER_UNKNOWN);

  /* Via the buf accessor on a parsed SDP. */
  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (sdp))), !=, NULL);
  r_assert_cmpint (r_sdp_buffer_map (&parsed, buf), ==, R_SDP_OK);
  r_assert_cmpuint (r_sdp_buf_bandwidth_count (&parsed), ==, 8);
  r_assert_cmpint (r_sdp_buf_bandwidth_modifier (&parsed, 0), ==, R_SDP_BW_MODIFIER_CT);
  r_assert_cmpint (r_sdp_buf_bandwidth_modifier (&parsed, 1), ==, R_SDP_BW_MODIFIER_AS);
  r_assert_cmpint (r_sdp_buf_bandwidth_modifier (&parsed, 2), ==, R_SDP_BW_MODIFIER_TIAS);
  r_assert_cmpint (r_sdp_buf_bandwidth_modifier (&parsed, 3), ==, R_SDP_BW_MODIFIER_RR);
  r_assert_cmpint (r_sdp_buf_bandwidth_modifier (&parsed, 4), ==, R_SDP_BW_MODIFIER_RS);
  r_assert_cmpint (r_sdp_buf_bandwidth_modifier (&parsed, 5), ==, R_SDP_BW_MODIFIER_TIAS);
  r_assert_cmpint (r_sdp_buf_bandwidth_modifier (&parsed, 6), ==, R_SDP_BW_MODIFIER_X_PREFIXED);
  r_assert_cmpint (r_sdp_buf_bandwidth_modifier (&parsed, 7), ==, R_SDP_BW_MODIFIER_UNKNOWN);

  /* Modifier-aware extraction: kbps modifiers scale by 1000, bps
   * modifiers pass through, and UNKNOWN reports zero since the raw
   * unit cannot be interpreted. */
  r_assert_cmpuint (r_sdp_bandwidth_to_bps (R_SDP_BW_MODIFIER_CT, 128),    ==, RUINT64_CONSTANT (128000));
  r_assert_cmpuint (r_sdp_bandwidth_to_bps (R_SDP_BW_MODIFIER_AS, 96),     ==, RUINT64_CONSTANT (96000));
  r_assert_cmpuint (r_sdp_bandwidth_to_bps (R_SDP_BW_MODIFIER_X_PREFIXED, 42), ==, RUINT64_CONSTANT (42000));
  r_assert_cmpuint (r_sdp_bandwidth_to_bps (R_SDP_BW_MODIFIER_TIAS, 80000), ==, RUINT64_CONSTANT (80000));
  r_assert_cmpuint (r_sdp_bandwidth_to_bps (R_SDP_BW_MODIFIER_RR, 2000),   ==, RUINT64_CONSTANT (2000));
  r_assert_cmpuint (r_sdp_bandwidth_to_bps (R_SDP_BW_MODIFIER_RS, 8000),   ==, RUINT64_CONSTANT (8000));
  r_assert_cmpuint (r_sdp_bandwidth_to_bps (R_SDP_BW_MODIFIER_UNKNOWN, 99), ==, RUINT64_CONSTANT (0));

  r_assert_cmpuint (r_sdp_buf_bandwidth_bps (&parsed, 0), ==, RUINT64_CONSTANT (128000)); /* CT 128 kbps */
  r_assert_cmpuint (r_sdp_buf_bandwidth_bps (&parsed, 1), ==, RUINT64_CONSTANT (96000));  /* AS 96 kbps */
  r_assert_cmpuint (r_sdp_buf_bandwidth_bps (&parsed, 2), ==, RUINT64_CONSTANT (80000));  /* TIAS 80000 bps */
  r_assert_cmpuint (r_sdp_buf_bandwidth_bps (&parsed, 3), ==, RUINT64_CONSTANT (2000));   /* RR 2000 bps */
  r_assert_cmpuint (r_sdp_buf_bandwidth_bps (&parsed, 4), ==, RUINT64_CONSTANT (8000));   /* RS 8000 bps */
  r_assert_cmpuint (r_sdp_buf_bandwidth_bps (&parsed, 5), ==, RUINT64_CONSTANT (1234));   /* lowercase tias */
  r_assert_cmpuint (r_sdp_buf_bandwidth_bps (&parsed, 6), ==, RUINT64_CONSTANT (42000));  /* X-vendor (kbps) */
  r_assert_cmpuint (r_sdp_buf_bandwidth_bps (&parsed, 7), ==, RUINT64_CONSTANT (0));      /* ZZ unknown */

  r_sdp_buffer_unmap (&parsed, buf);
  r_buffer_unref (buf);
}
RTEST_END;

/* All the kinds of lines, and two of those there may be more of. */
static const rchar sdp_every_line[] =
  "v=0\r\n"
  "o=jdoe 2890844526 2890842807 IN IP4 10.47.16.5\r\n"
  "s=SDP Seminar\r\n"
  "i=A Seminar on the session description protocol\r\n"
  "u=http://www.example.com/seminars/sdp.pdf\r\n"
  "e=j.doe@example.com (Jane Doe)\r\n"
  "e=doe@example.com\r\n"
  "p=+1 617 555-6011\r\n"
  "p=+1 617 555-6012\r\n"
  "c=IN IP4 192.0.2.1\r\n"
  "b=CT:1\r\n"
  "b=AS:2\r\n"
  "t=2873397496 2873404696\r\n"
  "r=604800 3600 0 90000\r\n"
  "r=604800 3600 0 3600\r\n"
  "t=2873404697 2873404698\r\n"
  "z=2882844526 -3600\r\n"
  "z=2898848070 0\r\n"
  "k=clear:secret\r\n"
  "a=recvonly\r\n"
  "a=tool:rlib\r\n"
  "m=audio 49170 RTP/AVP 0 8\r\n"
  "i=sound\r\n"
  "c=IN IP4 192.0.2.2\r\n"
  "c=IN IP4 192.0.2.3\r\n"
  "b=AS:3\r\n"
  "b=TIAS:4\r\n"
  "k=prompt\r\n"
  "a=rtpmap:0 PCMU/8000\r\n"
  "a=rtpmap:8 PCMA/8000\r\n"
  "m=video 51372 RTP/AVP 99\r\n";

RTEST (rsdp, map_out_of_memory, RTEST_FAST)
{
  RBuffer * buf;
  RSdpBuf sdp;
  RSdpMsg * msg;
  RSdpResult ret;
  ruint n = 0, failed;

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (sdp_every_line))), !=, NULL);

  r_test_oom_install ();
  do {
    r_test_oom_arm (n++);
    ret = r_sdp_buffer_map (&sdp, buf);
    failed = r_test_oom_disarm ();
    r_assert_cmpint (ret, ==, failed == 0 ? R_SDP_OK : R_SDP_OOM);
  } while (failed > 0);
  r_test_oom_uninstall ();

  r_assert_cmpptr ((msg = r_sdp_msg_new_from_sdp_buffer (&sdp)), !=, NULL);
  r_assert_cmpint (r_sdp_buffer_unmap (&sdp, buf), ==, R_SDP_OK);
  r_buffer_unref (buf);

  r_assert_cmpptr ((buf = r_sdp_msg_to_buffer (msg)), !=, NULL);
  r_sdp_msg_unref (msg);
  r_assert_cmpbufsstr (buf, 0, -1, ==, sdp_every_line);
  r_buffer_unref (buf);
}
RTEST_END;

/* How many fail before there is memory again. */
static const ruint r_test_sdp_oom_max[] = { 1, RUINT_MAX };

RTEST_LOOP (rsdp, msg_from_sdp_buffer_out_of_memory, RTEST_FAST, 0, R_N_ELEMENTS (r_test_sdp_oom_max))
{
  RBuffer * buf;
  RSdpBuf sdp;
  RSdpMsg * msg;
  ruint n = 0, failed;

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (sdp_every_line))), !=, NULL);
  r_assert_cmpint (r_sdp_buffer_map (&sdp, buf), ==, R_SDP_OK);

  r_test_oom_install ();
  r_test_oom_max = r_test_sdp_oom_max[__i];
  do {
    r_test_oom_arm (n++);
    msg = r_sdp_msg_new_from_sdp_buffer (&sdp);
    failed = r_test_oom_disarm ();
    r_assert_cmpint (msg == NULL, ==, failed > 0);
  } while (failed > 0);
  r_assert_cmpint (r_sdp_buffer_unmap (&sdp, buf), ==, R_SDP_OK);
  r_buffer_unref (buf);

  n = 0;
  do {
    r_test_oom_arm (n++);
    buf = r_sdp_msg_to_buffer (msg);
    failed = r_test_oom_disarm ();
    r_assert_cmpint (buf == NULL, ==, failed > 0);
  } while (failed > 0);
  r_test_oom_uninstall ();

  r_sdp_msg_unref (msg);
  r_assert_cmpbufsstr (buf, 0, -1, ==, sdp_every_line);
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rsdp, msg_from_sdp_buffer_bad_uri, RTEST_FAST)
{
  static const rchar text[] =
    "v=0\r\n"
    "o=jdoe 1 1 IN IP4 10.47.16.5\r\n"
    "s=-\r\n"
    "u=no-scheme\r\n"
    "t=0 0\r\n";
  RBuffer * buf;
  RSdpBuf sdp;
  RSdpMsg * msg;

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (text))), !=, NULL);
  r_assert_cmpint (r_sdp_buffer_map (&sdp, buf), ==, R_SDP_OK);
  r_assert_cmpptr ((msg = r_sdp_msg_new_from_sdp_buffer (&sdp)), !=, NULL);
  r_assert_cmpint (r_sdp_buffer_unmap (&sdp, buf), ==, R_SDP_OK);
  r_buffer_unref (buf);

  r_assert_cmpptr ((buf = r_sdp_msg_to_buffer (msg)), !=, NULL);
  r_sdp_msg_unref (msg);
  r_assert_cmpbufsstr (buf, 0, -1, ==,
      "v=0\r\n"
      "o=jdoe 1 1 IN IP4 10.47.16.5\r\n"
      "s=-\r\n"
      "t=0 0\r\n");
  r_buffer_unref (buf);
}
RTEST_END;

typedef struct {
  RSdpMsg * msg;
  RSdpMedia * media;
  RSocketAddress * addr;
} RTestSdpBuild;

static RSdpResult
r_test_sdp_set_version (RTestSdpBuild * b)
{
  return r_sdp_msg_set_version (b->msg, "1", -1);
}

static RSdpResult
r_test_sdp_set_originator (RTestSdpBuild * b)
{
  return r_sdp_msg_set_originator (b->msg, "jdoe", -1, "42", -1, "7", -1,
      "IN", -1, "IP4", -1, "10.47.16.5", -1);
}

static RSdpResult
r_test_sdp_set_session_name (RTestSdpBuild * b)
{
  return r_sdp_msg_set_session_name (b->msg, "name", -1);
}

static RSdpResult
r_test_sdp_set_session_info (RTestSdpBuild * b)
{
  return r_sdp_msg_set_session_info (b->msg, "info", -1);
}

static RSdpResult
r_test_sdp_add_email (RTestSdpBuild * b)
{
  return r_sdp_msg_add_email (b->msg, "doe@example.com", -1);
}

static RSdpResult
r_test_sdp_add_phone (RTestSdpBuild * b)
{
  return r_sdp_msg_add_phone (b->msg, "+1 617 555-6011", -1);
}

static RSdpResult
r_test_sdp_set_connection (RTestSdpBuild * b)
{
  return r_sdp_msg_set_connection_full (b->msg, "IN", -1, "IP4", -1, "192.0.2.1", -1, 0, 1);
}

static RSdpResult
r_test_sdp_set_connection_addr (RTestSdpBuild * b)
{
  return r_sdp_msg_set_connection_unicast (b->msg, b->addr);
}

static RSdpResult
r_test_sdp_add_bandwidth (RTestSdpBuild * b)
{
  return r_sdp_msg_add_bandwidth (b->msg, "CT", -1, 1);
}

static RSdpResult
r_test_sdp_add_time (RTestSdpBuild * b)
{
  return r_sdp_msg_add_time (b->msg, 1, 2);
}

static RSdpResult
r_test_sdp_add_time_repeat (RTestSdpBuild * b)
{
  return r_sdp_msg_add_time_repeat (b->msg, 1, "3 4 5", -1);
}

static RSdpResult
r_test_sdp_add_time_zone (RTestSdpBuild * b)
{
  return r_sdp_msg_add_time_zone (b->msg, 6, -7);
}

static RSdpResult
r_test_sdp_set_key (RTestSdpBuild * b)
{
  return r_sdp_msg_set_key (b->msg, "clear", -1, "secret", -1);
}

static RSdpResult
r_test_sdp_add_attribute (RTestSdpBuild * b)
{
  return r_sdp_msg_add_attribute (b->msg, "tool", -1, "rlib", -1);
}

static RSdpResult
r_test_sdp_add_media (RTestSdpBuild * b)
{
  return r_sdp_msg_add_media (b->msg, b->media);
}

static RSdpResult
r_test_sdp_media_add_fmt (RTestSdpBuild * b)
{
  return r_sdp_media_add_fmt (b->media, "webrtc-datachannel", -1);
}

static RSdpResult
r_test_sdp_media_add_rtp_fmt (RTestSdpBuild * b)
{
  return r_sdp_media_add_rtp_fmt (b->media, (RRTPPayloadType) 111, "opus", -1, 48000, 2);
}

static RSdpResult
r_test_sdp_media_add_connection (RTestSdpBuild * b)
{
  return r_sdp_media_add_connection_unicast (b->media, b->addr);
}

static RSdpResult
r_test_sdp_media_set_info (RTestSdpBuild * b)
{
  return r_sdp_media_set_media_info (b->media, "sound", -1);
}

static RSdpResult
r_test_sdp_media_add_bandwidth (RTestSdpBuild * b)
{
  return r_sdp_media_add_bandwidth (b->media, "AS", -1, 3);
}

static RSdpResult
r_test_sdp_media_set_key (RTestSdpBuild * b)
{
  return r_sdp_media_set_key (b->media, "prompt", -1, NULL, 0);
}

static RSdpResult
r_test_sdp_media_add_pt_specific (RTestSdpBuild * b)
{
  return r_sdp_media_add_pt_specific_attribute (b->media, (RRTPPayloadType) 111,
      "fmtp", -1, "useinbandfec=1", -1);
}

static RSdpResult
r_test_sdp_media_add_cname (RTestSdpBuild * b)
{
  return r_sdp_media_add_ssrc_cname (b->media, 9, "cname", -1);
}

static RSdpResult
r_test_sdp_media_add_msid (RTestSdpBuild * b)
{
  return r_sdp_media_add_jsep_msid (b->media, 9, "stream", -1, "track", -1);
}

static RSdpResult
r_test_sdp_media_add_ice_credentials (RTestSdpBuild * b)
{
  return r_sdp_media_add_ice_credentials (b->media, "ufrag", -1, "pwd", -1);
}

static RSdpResult
r_test_sdp_media_add_ice_candidate (RTestSdpBuild * b)
{
  return r_sdp_media_add_ice_candidate (b->media, "1", -1, 1, "udp", -1, 5,
      b->addr, R_SDP_ICE_TYPE_SRFLX, b->addr, "generation 0", -1);
}

static const struct {
  RSdpConnRole role;
  RMsgDigestType md;
  RSdpResult res;
} r_test_sdp_dtls_setups[] = {
  { R_SDP_CONN_ROLE_ACTIVE, R_MSG_DIGEST_TYPE_SHA1, R_SDP_OK },
  { R_SDP_CONN_ROLE_PASSIVE, R_MSG_DIGEST_TYPE_SHA224, R_SDP_OK },
  { R_SDP_CONN_ROLE_ACTPASS, R_MSG_DIGEST_TYPE_SHA512, R_SDP_OK },
  { R_SDP_CONN_ROLE_HOLDCONN, R_MSG_DIGEST_TYPE_SHA256, R_SDP_INVAL },
  { R_SDP_CONN_ROLE_ACTIVE, R_MSG_DIGEST_TYPE_NONE, R_SDP_INVAL },
  { R_SDP_CONN_ROLE_ACTIVE, R_MSG_DIGEST_TYPE_MD2, R_SDP_INVAL },
  { R_SDP_CONN_ROLE_ACTIVE, R_MSG_DIGEST_TYPE_MD4, R_SDP_INVAL },
  { R_SDP_CONN_ROLE_ACTIVE, R_MSG_DIGEST_TYPE_MD5, R_SDP_INVAL },
  { R_SDP_CONN_ROLE_ACTIVE, R_MSG_DIGEST_TYPE_SHAKE256, R_SDP_INVAL },
};

RTEST_LOOP (rsdp, add_dtls_setup, RTEST_FAST, 0, R_N_ELEMENTS (r_test_sdp_dtls_setups))
{
  RSdpMedia * media;
  rchar * value;

  r_assert_cmpptr ((media = r_sdp_media_new ()), !=, NULL);
  r_assert_cmpint (r_sdp_media_add_dtls_setup (media, r_test_sdp_dtls_setups[__i].role,
        r_test_sdp_dtls_setups[__i].md, "ab:cd", -1), ==, r_test_sdp_dtls_setups[__i].res);
  value = r_sdp_media_get_attribute (media, R_STR_WITH_SIZE_ARGS ("fingerprint"));
  r_assert_cmpint (value != NULL, ==, r_test_sdp_dtls_setups[__i].res == R_SDP_OK);
  r_free (value);
  value = r_sdp_media_get_attribute (media, R_STR_WITH_SIZE_ARGS ("setup"));
  r_assert_cmpint (value != NULL, ==, r_test_sdp_dtls_setups[__i].res == R_SDP_OK);
  r_free (value);
  r_sdp_media_unref (media);
}
RTEST_END;

static RSdpResult
r_test_sdp_media_add_dtls_setup (RTestSdpBuild * b)
{
  return r_sdp_media_add_dtls_setup (b->media, R_SDP_CONN_ROLE_ACTIVE,
      R_MSG_DIGEST_TYPE_SHA256, "AB:CD", -1);
}

/* What there is no memory for isn't added at all, so that it can be added again. */
RTEST_LOOP (rsdp, build_out_of_memory, RTEST_FAST, 0, R_N_ELEMENTS (r_test_sdp_oom_max))
{
  static const struct {
    RSdpResult (*add) (RTestSdpBuild * b);
    ruint count;                      /* enough for its list to grow */
  } steps[] = {
    { r_test_sdp_set_version, 2 },
    { r_test_sdp_set_originator, 2 },
    { r_test_sdp_set_session_name, 2 },
    { r_test_sdp_set_session_info, 2 },
    { r_test_sdp_add_email, 9 },
    { r_test_sdp_add_phone, 9 },
    { r_test_sdp_set_connection, 2 },
    { r_test_sdp_set_connection_addr, 2 },
    { r_test_sdp_add_bandwidth, 9 },
    { r_test_sdp_add_time, 9 },
    { r_test_sdp_add_time_repeat, 9 },
    { r_test_sdp_add_time_zone, 9 },
    { r_test_sdp_set_key, 2 },
    { r_test_sdp_add_media, 9 },
    { r_test_sdp_add_attribute, 9 },
    { r_test_sdp_media_add_fmt, 9 },
    { r_test_sdp_media_add_rtp_fmt, 9 },
    { r_test_sdp_media_add_connection, 9 },
    { r_test_sdp_media_set_info, 2 },
    { r_test_sdp_media_add_bandwidth, 9 },
    { r_test_sdp_media_set_key, 2 },
    { r_test_sdp_media_add_pt_specific, 9 },
    { r_test_sdp_media_add_cname, 9 },
    { r_test_sdp_media_add_msid, 9 },
    { r_test_sdp_media_add_ice_credentials, 9 },
    { r_test_sdp_media_add_ice_candidate, 9 },
    { r_test_sdp_media_add_dtls_setup, 9 },
  };
  RTestSdpBuild b;
  RBuffer * before, * after;
  RSdpResult ret;
  rboolean same;
  rsize i;
  ruint j, n, failed;

  r_assert_cmpptr ((b.addr = r_socket_address_ipv4_new_uint8 (192, 0, 2, 2, 4242)), !=, NULL);

  r_test_oom_install ();
  r_test_oom_max = r_test_sdp_oom_max[__i];

  n = 0;
  do {
    r_test_oom_arm (n++);
    b.msg = r_sdp_msg_new_jsep (1, 1);
    failed = r_test_oom_disarm ();
    r_assert_cmpint (b.msg == NULL, ==, failed > 0);
  } while (failed > 0);
  n = 0;
  do {
    r_test_oom_arm (n++);
    b.media = r_sdp_media_new_jsep_dtls ("audio", -1, "audio", -1, R_SDP_MD_SENDRECV);
    failed = r_test_oom_disarm ();
    r_assert_cmpint (b.media == NULL, ==, failed > 0);
  } while (failed > 0);

  r_assert_cmpptr ((before = r_sdp_msg_to_buffer (b.msg)), !=, NULL);
  for (i = 0; i < R_N_ELEMENTS (steps); i++) {
    for (j = 0; j < steps[i].count; j++) {
      n = 0;
      do {
        r_test_oom_arm (n++);
        ret = steps[i].add (&b);
        failed = r_test_oom_disarm ();
        r_assert_cmpint (ret, ==, failed == 0 ? R_SDP_OK : R_SDP_OOM);

        r_assert_cmpptr ((after = r_sdp_msg_to_buffer (b.msg)), !=, NULL);
        same = r_buffer_get_size (after) == r_buffer_get_size (before) &&
          r_buffer_cmp (after, 0, before, 0, r_buffer_get_size (before)) == 0;
        if (failed > 0 || j == 0)
          r_assert_cmpint (same, ==, failed > 0);
        r_buffer_unref (before);
        before = after;
      } while (failed > 0);
    }
  }
  r_buffer_unref (before);
  r_test_oom_uninstall ();

  r_sdp_media_unref (b.media);
  r_sdp_msg_unref (b.msg);
  r_socket_address_unref (b.addr);
}
RTEST_END;

RTEST (rsdp, source_specific_out_of_memory, RTEST_FAST)
{
  /* More of both than the arrays have room for at first. */
  static const rchar text[] =
    "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=audio 9 RTP/AVP 0\r\n"
    "a=ssrc:1 a\r\na=ssrc:1 b\r\na=ssrc:1 c\r\na=ssrc:1 d\r\na=ssrc:1 e\r\n"
    "a=ssrc:1 f\r\na=ssrc:1 g\r\na=ssrc:1 h\r\na=ssrc:1 i\r\n"
    "a=ssrc:2 a\r\na=ssrc:3 a\r\na=ssrc:4 a\r\na=ssrc:5 a\r\n"
    "a=ssrc:6 a\r\na=ssrc:7 a\r\na=ssrc:8 a\r\na=ssrc:9 a\r\n";
  RBuffer * buf;
  RSdpBuf sdp;
  ruint32 * ssrcs;
  RStrKV * kv;
  rsize count;
  ruint i, n, failed;

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (text))), !=, NULL);
  r_assert_cmpint (r_sdp_buffer_map (&sdp, buf), ==, R_SDP_OK);

  r_test_oom_install ();
  n = 0;
  do {
    r_test_oom_arm (n++);
    ssrcs = r_sdp_media_buf_source_specific_sources (sdp.media, &count);
    failed = r_test_oom_disarm ();

    r_assert_cmpint (ssrcs != NULL, ==, failed == 0);
    r_assert_cmpuint (count, ==, failed == 0 ? 9 : 0);
    for (i = 0; i < count; i++)
      r_assert_cmpuint (ssrcs[i], ==, i + 1);
    r_free (ssrcs);
  } while (failed > 0);
  r_assert_cmpuint (n, ==, 3);

  n = 0;
  do {
    r_test_oom_arm (n++);
    kv = r_sdp_media_buf_source_specific_all_media_attribs (sdp.media, 1, &count);
    failed = r_test_oom_disarm ();

    r_assert_cmpint (kv != NULL, ==, failed == 0);
    r_assert_cmpuint (count, ==, failed == 0 ? 9 : 0);
    for (i = 0; i < count; i++) {
      r_assert_cmpuint (kv[i].key.size, ==, 1);
      r_assert_cmpint (kv[i].key.str[0], ==, "abcdefghi"[i]);
    }
    r_free (kv);
  } while (failed > 0);
  r_assert_cmpuint (n, ==, 3);
  r_test_oom_uninstall ();

  r_assert_cmpint (r_sdp_buffer_unmap (&sdp, buf), ==, R_SDP_OK);
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rsdp, media_port_count, RTEST_FAST)
{
  static const struct {
    const rchar * sdp;
    RSdpResult res;
    ruint count;
  } cases[] = {
#define R_TEST_SDP_WITH_PORT(port) \
  "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=audio " port " RTP/AVP 0\r\n"
    { R_TEST_SDP_WITH_PORT ("49170"),     R_SDP_OK, 1 },
    { R_TEST_SDP_WITH_PORT ("49170/2"),   R_SDP_OK, 2 },
    { R_TEST_SDP_WITH_PORT ("49170/12"),  R_SDP_OK, 12 },
    { R_TEST_SDP_WITH_PORT ("49170/"),    R_SDP_BAD_DATA, 0 },
    { R_TEST_SDP_WITH_PORT ("49170/x"),   R_SDP_BAD_DATA, 0 },
#undef R_TEST_SDP_WITH_PORT
  };
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    RSdpBuf sdp;
    RBuffer * buf;

    r_assert_cmpptr ((buf = r_buffer_new_dup (cases[i].sdp, r_strlen (cases[i].sdp))), !=, NULL);
    r_assert_cmpint (r_sdp_buffer_map (&sdp, buf), ==, cases[i].res);
    if (cases[i].res == R_SDP_OK) {
      r_assert_cmpuint (r_sdp_buf_media_port (&sdp, 0), ==, 49170);
      r_assert_cmpuint (r_sdp_buf_media_portcount (&sdp, 0), ==, cases[i].count);
      r_assert_cmpint (r_sdp_buffer_unmap (&sdp, buf), ==, R_SDP_OK);
    }
    r_buffer_unref (buf);
  }
}
RTEST_END;
