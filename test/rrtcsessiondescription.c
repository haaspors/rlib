#include <rlib/rrtc.h>
#include "failprng.h"
#include "oomhook.h"

static const rchar sdp_chrome_webrtc_offer_audio_only[] =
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

RTEST (rrtcsessiondescription, new_from_sdp_webrtc_chrome_audio_only, RTEST_FAST)
{
  RRtcSessionDescription * sd;
  RBuffer * buf;
  RRtcError err;
  RRtcMediaLineInfo * mline;
  RRtcTransportInfo * trans;
  RRtcRtpCodecParameters * codec;
  RRtcRtpEncodingParameters * encoding;
  RRtcRtpHdrExtParameters * hdrext;

  r_assert_cmpptr (r_rtc_session_description_new_from_sdp (R_RTC_SIGNAL_OFFER, NULL, &err), ==, NULL);
  r_assert_cmpint (err, ==, R_RTC_INVAL);

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (sdp_chrome_webrtc_offer_audio_only))), !=, NULL);
  r_assert_cmpptr ((sd = r_rtc_session_description_new_from_sdp (R_RTC_SIGNAL_OFFER, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_RTC_OK);
  r_assert_cmpint (sd->dir, ==, R_RTC_DIR_SEND_RECV);
  r_assert_cmpstr (sd->username, ==, "-");
  r_assert_cmpstr (sd->session_name, ==, "-");
  r_assert_cmpstr (sd->session_id, ==, "8610450130369641692");
  r_assert_cmpuint (sd->session_ver, ==, 2);
  r_assert_cmpstr (sd->orig_nettype, ==, "IN");
  r_assert_cmpstr (sd->orig_addrtype, ==, "IP4");
  r_assert_cmpstr (sd->orig_addr, ==, "127.0.0.1");
  r_assert_cmpstr (sd->conn_nettype, ==, NULL);
  r_assert_cmpstr (sd->conn_addrtype, ==, NULL);
  r_assert_cmpstr (sd->conn_addr, ==, NULL);
  r_assert_cmpuint (sd->conn_ttl, ==, 0);
  r_assert_cmpuint (sd->conn_addrcount, ==, 0);

  r_assert_cmpuint (r_rtc_session_description_transport_count (sd), ==, 1);
  r_assert_cmpptr ((trans = r_rtc_session_description_get_transport (sd, "audio")), !=, NULL);
  r_assert_cmpstr (trans->id, ==, "audio");
  r_assert_cmpptr (trans->addr, !=, NULL);
  r_assert (trans->rtcpmux);
  r_assert_cmpstr (trans->rtp.ice.ufrag, ==, "ALgn");
  r_assert_cmpstr (trans->rtp.ice.pwd, ==, "FckU0ZVjV+e5dfAwXpFREIXq");
  r_assert (!trans->rtp.ice.lite);
  r_assert_cmpint (trans->rtp.dtls.role, ==, R_RTC_ROLE_AUTO);
  r_assert_cmpint (trans->rtp.dtls.md, ==, R_MSG_DIGEST_TYPE_SHA256);
  r_assert_cmpstr (trans->rtp.dtls.fingerprint, ==, "DC:1A:C4:76:1E:FF:22:64:75:B8:66:87:F2:BC:D3:17:F5:04:6F:F8:D4:C6:01:36:F5:49:E6:4F:D5:BC:E9:49");

  r_assert_cmpuint (r_rtc_session_description_media_line_count (sd), ==, 1);
  r_assert_cmpptr ((mline = r_rtc_session_description_get_media_line (sd,
          R_STR_WITH_SIZE_ARGS ("audio"))), !=, NULL);
  r_assert_cmpint (mline->type, ==, R_RTC_MEDIA_AUDIO);
  r_assert_cmpint (mline->dir, ==, R_RTC_DIR_SEND_RECV);
  r_assert_cmpstr (mline->mid, ==, "audio");
  r_assert_cmpint (mline->proto, ==, R_RTC_PROTO_RTP);
  r_assert_cmpint (mline->protoflags, ==, R_RTC_PROTO_FLAG_AV_PROFILE | R_RTC_PROTO_FLAG_SECURE | R_RTC_PROTO_FLAG_FEEDBACK);
  r_assert_cmpstr (mline->trans, ==, "audio");
  r_assert (mline->bundled);
  r_assert_cmpuint (r_ptr_array_size (&mline->candidates), ==, 0);
  r_assert (!mline->endofcandidates);
  r_assert_cmpptr (mline->params, !=, NULL);
  r_assert_cmpstr (r_rtc_rtp_parameters_mid (mline->params), ==, mline->mid);
  r_assert_cmpstr (r_rtc_rtp_parameters_rtcp_cname (mline->params), ==, "1uk9tTrmGFQYxweh");
  r_assert_cmpuint (r_rtc_rtp_parameters_rtcp_ssrc (mline->params), ==, 600258811);
  r_assert_cmpint (r_rtc_rtp_parameters_rtcp_flags (mline->params), ==, R_RTC_RTCP_MUX);

  /* codecs */
  r_assert_cmpuint (r_rtc_rtp_parameters_codec_count (mline->params), ==, 10);
  r_assert_cmpptr ((codec = r_rtc_rtp_parameters_get_codec (mline->params, 0)), !=, NULL);
  r_assert_cmpstr (codec->name, ==, "opus");
  r_assert_cmpuint (codec->pt, ==, 111);
  r_assert_cmpuint (codec->rate, ==, 48000);
  r_assert_cmpuint (codec->channels, ==, 2);
  r_assert_cmpuint (r_ptr_array_size (&codec->rtcpfb), ==, 1);
  r_assert_cmpstr (r_ptr_array_get (&codec->rtcpfb, 0), ==, "transport-cc");
  r_assert_cmpstr (codec->fmtp, ==, "minptime=10;useinbandfec=1");
  r_assert_cmpptr ((codec = r_rtc_rtp_parameters_get_codec (mline->params, 1)), !=, NULL);
  r_assert_cmpstr (codec->name, ==, "ISAC");
  r_assert_cmpuint (codec->pt, ==, 103);
  r_assert_cmpuint (codec->rate, ==, 16000);
  r_assert_cmpuint (codec->channels, ==, 1);
  r_assert_cmpstr (codec->fmtp, ==, NULL);
  r_assert_cmpptr ((codec = r_rtc_rtp_parameters_get_codec (mline->params, 2)), !=, NULL);
  r_assert_cmpstr (codec->name, ==, "ISAC");
  r_assert_cmpuint (codec->pt, ==, 104);
  r_assert_cmpuint (codec->rate, ==, 32000);
  r_assert_cmpuint (codec->channels, ==, 1);
  r_assert_cmpstr (codec->fmtp, ==, NULL);
  r_assert_cmpptr ((codec = r_rtc_rtp_parameters_get_codec (mline->params, 3)), !=, NULL);
  r_assert_cmpstr (codec->name, ==, "G722");
  r_assert_cmpuint (codec->pt, ==, R_RTP_PT_G722);
  r_assert_cmpuint (codec->rate, ==, 8000);
  r_assert_cmpuint (codec->channels, ==, 1);
  r_assert_cmpstr (codec->fmtp, ==, NULL);
  r_assert_cmpptr ((codec = r_rtc_rtp_parameters_get_codec (mline->params, 4)), !=, NULL);
  r_assert_cmpstr (codec->name, ==, "PCMU");
  r_assert_cmpuint (codec->pt, ==, R_RTP_PT_PCMU);
  r_assert_cmpuint (codec->rate, ==, 8000);
  r_assert_cmpuint (codec->channels, ==, 1);
  r_assert_cmpstr (codec->fmtp, ==, NULL);
  r_assert_cmpptr ((codec = r_rtc_rtp_parameters_get_codec (mline->params, 5)), !=, NULL);
  r_assert_cmpstr (codec->name, ==, "PCMA");
  r_assert_cmpuint (codec->pt, ==, R_RTP_PT_PCMA);
  r_assert_cmpuint (codec->rate, ==, 8000);
  r_assert_cmpuint (codec->channels, ==, 1);
  r_assert_cmpstr (codec->fmtp, ==, NULL);
  r_assert_cmpptr ((codec = r_rtc_rtp_parameters_get_codec (mline->params, 6)), !=, NULL);
  r_assert_cmpstr (codec->name, ==, "CN");
  r_assert_cmpuint (codec->pt, ==, 106);
  r_assert_cmpuint (codec->rate, ==, 32000);
  r_assert_cmpuint (codec->channels, ==, 1);
  r_assert_cmpstr (codec->fmtp, ==, NULL);
  r_assert_cmpptr ((codec = r_rtc_rtp_parameters_get_codec (mline->params, 7)), !=, NULL);
  r_assert_cmpstr (codec->name, ==, "CN");
  r_assert_cmpuint (codec->pt, ==, 105);
  r_assert_cmpuint (codec->rate, ==, 16000);
  r_assert_cmpuint (codec->channels, ==, 1);
  r_assert_cmpstr (codec->fmtp, ==, NULL);
  r_assert_cmpptr ((codec = r_rtc_rtp_parameters_get_codec (mline->params, 8)), !=, NULL);
  r_assert_cmpstr (codec->name, ==, "CN");
  r_assert_cmpuint (codec->pt, ==, R_RTP_PT_CN);
  r_assert_cmpuint (codec->rate, ==, 8000);
  r_assert_cmpuint (codec->channels, ==, 1);
  r_assert_cmpstr (codec->fmtp, ==, NULL);
  r_assert_cmpptr ((codec = r_rtc_rtp_parameters_get_codec (mline->params, 9)), !=, NULL);
  r_assert_cmpstr (codec->name, ==, "telephone-event");
  r_assert_cmpuint (codec->pt, ==, 126);
  r_assert_cmpuint (codec->rate, ==, 8000);
  r_assert_cmpuint (codec->channels, ==, 1);
  r_assert_cmpstr (codec->fmtp, ==, NULL);

  /* encodings */
  r_assert_cmpuint (r_rtc_rtp_parameters_encoding_count (mline->params), ==, 6);
  r_assert_cmpptr ((encoding = r_rtc_rtp_parameters_get_encoding (mline->params, 0)), !=, NULL);
  r_assert_cmpuint (encoding->ssrc, ==, 600258811);
  r_assert_cmpuint (encoding->pt, ==, 111);
  r_assert_cmpuint (encoding->rtx.ssrc, ==, 0);
  r_assert_cmpuint (encoding->fec.ssrc, ==, 0);
  r_assert_cmpptr ((encoding = r_rtc_rtp_parameters_get_encoding (mline->params, 1)), !=, NULL);
  r_assert_cmpuint (encoding->ssrc, ==, 600258811);
  r_assert_cmpuint (encoding->pt, ==, 103);
  r_assert_cmpuint (encoding->rtx.ssrc, ==, 0);
  r_assert_cmpuint (encoding->fec.ssrc, ==, 0);
  r_assert_cmpptr ((encoding = r_rtc_rtp_parameters_get_encoding (mline->params, 2)), !=, NULL);
  r_assert_cmpuint (encoding->ssrc, ==, 600258811);
  r_assert_cmpuint (encoding->pt, ==, 104);
  r_assert_cmpuint (encoding->rtx.ssrc, ==, 0);
  r_assert_cmpuint (encoding->fec.ssrc, ==, 0);
  r_assert_cmpptr ((encoding = r_rtc_rtp_parameters_get_encoding (mline->params, 3)), !=, NULL);
  r_assert_cmpuint (encoding->ssrc, ==, 600258811);
  r_assert_cmpuint (encoding->pt, ==, R_RTP_PT_G722);
  r_assert_cmpuint (encoding->rtx.ssrc, ==, 0);
  r_assert_cmpuint (encoding->fec.ssrc, ==, 0);
  r_assert_cmpptr ((encoding = r_rtc_rtp_parameters_get_encoding (mline->params, 4)), !=, NULL);
  r_assert_cmpuint (encoding->ssrc, ==, 600258811);
  r_assert_cmpuint (encoding->pt, ==, R_RTP_PT_PCMU);
  r_assert_cmpuint (encoding->rtx.ssrc, ==, 0);
  r_assert_cmpuint (encoding->fec.ssrc, ==, 0);
  r_assert_cmpptr ((encoding = r_rtc_rtp_parameters_get_encoding (mline->params, 5)), !=, NULL);
  r_assert_cmpuint (encoding->ssrc, ==, 600258811);
  r_assert_cmpuint (encoding->pt, ==, R_RTP_PT_PCMA);
  r_assert_cmpuint (encoding->rtx.ssrc, ==, 0);
  r_assert_cmpuint (encoding->fec.ssrc, ==, 0);

  /* header extensions */
  r_assert_cmpuint (r_rtc_rtp_parameters_hdrext_count (mline->params), ==, 1);
  r_assert_cmpptr ((hdrext = r_rtc_rtp_parameters_get_hdrext (mline->params, 0)), !=, NULL);
  r_assert_cmpuint (hdrext->id, ==, 1);
  r_assert_cmpstr (hdrext->uri, ==, "urn:ietf:params:rtp-hdrext:ssrc-audio-level");

  r_rtc_session_description_unref (sd);
  r_buffer_unref (buf);
}
RTEST_END;


static const rchar sdp_chrome_webrtc_offer_av[] =
  "v=0\r\n"
  "o=- 7090199216460686594 2 IN IP4 127.0.0.1\r\n"
  "s=-\r\n"
  "t=0 0\r\n"
  "a=group:BUNDLE audio video\r\n"
  "a=msid-semantic: WMS eypMqXxBuVvIM7OozGCOCHzotp9hzt9NoP7d\r\n"
  "m=audio 9 UDP/TLS/RTP/SAVPF 111 103 104 9 0 8 110 112 113 126\r\n"
  "c=IN IP4 0.0.0.0\r\n"
  "a=rtcp:9 IN IP4 0.0.0.0\r\n"
  "a=ice-ufrag:AKbc\r\n"
  "a=ice-pwd:QTIVSkIWXNWrOZtkwXVcmbbY\r\n"
  "a=fingerprint:sha-256 C4:37:9E:59:AD:C2:89:DD:3E:7A:E1:BD:C6:B5:C0:C0:77:D5:B6:66:6A:63:85:DC:90:A4:C3:AC:73:7E:13:F4\r\n"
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
  "a=rtpmap:110 telephone-event/48000\r\n"
  "a=rtpmap:112 telephone-event/32000\r\n"
  "a=rtpmap:113 telephone-event/16000\r\n"
  "a=rtpmap:126 telephone-event/8000\r\n"
  "a=ssrc:3189111920 cname:AyGJ3PEhxKQXrY0g\r\n"
  "a=ssrc:3189111920 msid:eypMqXxBuVvIM7OozGCOCHzotp9hzt9NoP7d ce68caff-83bf-4a56-ad89-136bfbf688b7\r\n"
  "a=ssrc:3189111920 mslabel:eypMqXxBuVvIM7OozGCOCHzotp9hzt9NoP7d\r\n"
  "a=ssrc:3189111920 label:ce68caff-83bf-4a56-ad89-136bfbf688b7\r\n"
  "m=video 9 UDP/TLS/RTP/SAVPF 98 96 100 102 127 97 99 101 125\r\n"
  "c=IN IP4 0.0.0.0\r\n"
  "a=rtcp:9 IN IP4 0.0.0.0\r\n"
  "a=ice-ufrag:AKbc\r\n"
  "a=ice-pwd:QTIVSkIWXNWrOZtkwXVcmbbY\r\n"
  "a=fingerprint:sha-256 C4:37:9E:59:AD:C2:89:DD:3E:7A:E1:BD:C6:B5:C0:C0:77:D5:B6:66:6A:63:85:DC:90:A4:C3:AC:73:7E:13:F4\r\n"
  "a=setup:actpass\r\n"
  "a=mid:video\r\n"
  "a=extmap:2 urn:ietf:params:rtp-hdrext:toffset\r\n"
  "a=extmap:3 http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time\r\n"
  "a=extmap:4 urn:3gpp:video-orientation\r\n"
  "a=extmap:5 http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01\r\n"
  "a=extmap:6 http://www.webrtc.org/experiments/rtp-hdrext/playout-delay\r\n"
  "a=sendrecv\r\n"
  "a=rtcp-mux\r\n"
  "a=rtcp-rsize\r\n"
  "a=rtpmap:96 VP8/90000\r\n"
  "a=rtcp-fb:96 ccm fir\r\n"
  "a=rtcp-fb:96 nack\r\n"
  "a=rtcp-fb:96 nack pli\r\n"
  "a=rtcp-fb:96 goog-remb\r\n"
  "a=rtcp-fb:96 transport-cc\r\n"
  "a=rtpmap:98 VP9/90000\r\n"
  "a=rtcp-fb:98 ccm fir\r\n"
  "a=rtcp-fb:98 nack\r\n"
  "a=rtcp-fb:98 nack pli\r\n"
  "a=rtcp-fb:98 goog-remb\r\n"
  "a=rtcp-fb:98 transport-cc\r\n"
  "a=rtpmap:100 H264/90000\r\n"
  "a=rtcp-fb:100 ccm fir\r\n"
  "a=rtcp-fb:100 nack\r\n"
  "a=rtcp-fb:100 nack pli\r\n"
  "a=rtcp-fb:100 goog-remb\r\n"
  "a=rtcp-fb:100 transport-cc\r\n"
  "a=fmtp:100 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f\r\n"
  "a=rtpmap:102 red/90000\r\n"
  "a=rtpmap:127 ulpfec/90000\r\n"
  "a=rtpmap:97 rtx/90000\r\n"
  "a=fmtp:97 apt=96\r\n"
  "a=rtpmap:99 rtx/90000\r\n"
  "a=fmtp:99 apt=98\r\n"
  "a=rtpmap:101 rtx/90000\r\n"
  "a=fmtp:101 apt=100\r\n"
  "a=rtpmap:125 rtx/90000\r\n"
  "a=fmtp:125 apt=102\r\n"
  "a=ssrc-group:FID 1721550844 2037870788\r\n"
  "a=ssrc:1721550844 cname:AyGJ3PEhxKQXrY0g\r\n"
  "a=ssrc:1721550844 msid:eypMqXxBuVvIM7OozGCOCHzotp9hzt9NoP7d b5fc80d1-eb1e-4110-9aec-6050d4655d71\r\n"
  "a=ssrc:1721550844 mslabel:eypMqXxBuVvIM7OozGCOCHzotp9hzt9NoP7d\r\n"
  "a=ssrc:1721550844 label:b5fc80d1-eb1e-4110-9aec-6050d4655d71\r\n"
  "a=ssrc:2037870788 cname:AyGJ3PEhxKQXrY0g\r\n"
  "a=ssrc:2037870788 msid:eypMqXxBuVvIM7OozGCOCHzotp9hzt9NoP7d b5fc80d1-eb1e-4110-9aec-6050d4655d71\r\n"
  "a=ssrc:2037870788 mslabel:eypMqXxBuVvIM7OozGCOCHzotp9hzt9NoP7d\r\n"
  "a=ssrc:2037870788 label:b5fc80d1-eb1e-4110-9aec-6050d4655d71\r\n";

RTEST (rrtcsessiondescription, new_from_sdp_webrtc_chrome_av, RTEST_FAST)
{
  RRtcSessionDescription * sd;
  RBuffer * buf;
  RRtcError err;
  RRtcTransportInfo * trans;
  RRtcMediaLineInfo * mline;
  RRtcRtpCodecParameters * codec;
  RRtcRtpEncodingParameters * encoding;
  RRtcRtpHdrExtParameters * hdrext;

  r_assert_cmpptr (r_rtc_session_description_new_from_sdp (R_RTC_SIGNAL_OFFER, NULL, &err), ==, NULL);
  r_assert_cmpint (err, ==, R_RTC_INVAL);

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (sdp_chrome_webrtc_offer_av))), !=, NULL);
  r_assert_cmpptr ((sd = r_rtc_session_description_new_from_sdp (R_RTC_SIGNAL_OFFER, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_RTC_OK);
  r_assert_cmpint (sd->dir, ==, R_RTC_DIR_SEND_RECV);
  r_assert_cmpstr (sd->username, ==, "-");
  r_assert_cmpstr (sd->session_name, ==, "-");
  r_assert_cmpstr (sd->session_id, ==, "7090199216460686594");
  r_assert_cmpuint (sd->session_ver, ==, 2);
  r_assert_cmpstr (sd->orig_nettype, ==, "IN");
  r_assert_cmpstr (sd->orig_addrtype, ==, "IP4");
  r_assert_cmpstr (sd->orig_addr, ==, "127.0.0.1");
  r_assert_cmpstr (sd->conn_nettype, ==, NULL);
  r_assert_cmpstr (sd->conn_addrtype, ==, NULL);
  r_assert_cmpstr (sd->conn_addr, ==, NULL);
  r_assert_cmpuint (sd->conn_ttl, ==, 0);
  r_assert_cmpuint (sd->conn_addrcount, ==, 0);

  r_assert_cmpuint (r_rtc_session_description_transport_count (sd), ==, 2);
  r_assert_cmpuint (r_rtc_session_description_media_line_count (sd), ==, 2);

  r_assert_cmpptr ((trans = r_rtc_session_description_get_transport (sd, "audio")), !=, NULL);
  r_assert_cmpstr (trans->id, ==, "audio");
  r_assert_cmpptr (trans->addr, !=, NULL);
  r_assert (trans->rtcpmux);
  r_assert_cmpstr (trans->rtp.ice.ufrag, ==, "AKbc");
  r_assert_cmpstr (trans->rtp.ice.pwd, ==, "QTIVSkIWXNWrOZtkwXVcmbbY");
  r_assert (!trans->rtp.ice.lite);
  r_assert_cmpint (trans->rtp.dtls.role, ==, R_RTC_ROLE_AUTO);
  r_assert_cmpint (trans->rtp.dtls.md, ==, R_MSG_DIGEST_TYPE_SHA256);
  r_assert_cmpstr (trans->rtp.dtls.fingerprint, ==, "C4:37:9E:59:AD:C2:89:DD:3E:7A:E1:BD:C6:B5:C0:C0:77:D5:B6:66:6A:63:85:DC:90:A4:C3:AC:73:7E:13:F4");

  r_assert_cmpptr ((mline = r_rtc_session_description_get_media_line (sd,
          R_STR_WITH_SIZE_ARGS ("audio"))), !=, NULL);
  r_assert_cmpint (mline->type, ==, R_RTC_MEDIA_AUDIO);
  r_assert_cmpint (mline->dir, ==, R_RTC_DIR_SEND_RECV);
  r_assert_cmpstr (mline->mid, ==, "audio");
  r_assert_cmpint (mline->proto, ==, R_RTC_PROTO_RTP);
  r_assert_cmpint (mline->protoflags, ==, R_RTC_PROTO_FLAG_AV_PROFILE | R_RTC_PROTO_FLAG_SECURE | R_RTC_PROTO_FLAG_FEEDBACK);
  r_assert_cmpstr (mline->trans, ==, "audio");
  r_assert (mline->bundled);
  r_assert_cmpuint (r_ptr_array_size (&mline->candidates), ==, 0);
  r_assert (!mline->endofcandidates);
  r_assert_cmpptr (mline->params, !=, NULL);
  r_assert_cmpstr (r_rtc_rtp_parameters_mid (mline->params), ==, mline->mid);
  r_assert_cmpstr (r_rtc_rtp_parameters_rtcp_cname (mline->params), ==, "AyGJ3PEhxKQXrY0g");
  r_assert_cmpuint (r_rtc_rtp_parameters_rtcp_ssrc (mline->params), ==, 3189111920);
  r_assert_cmpint (r_rtc_rtp_parameters_rtcp_flags (mline->params), ==, R_RTC_RTCP_MUX);

  /* codecs */
  r_assert_cmpuint (r_rtc_rtp_parameters_codec_count (mline->params), ==, 10);
  r_assert_cmpptr ((codec = r_rtc_rtp_parameters_get_codec (mline->params, 0)), !=, NULL);
  r_assert_cmpstr (codec->name, ==, "opus");
  r_assert_cmpuint (codec->pt, ==, 111);
  r_assert_cmpuint (codec->rate, ==, 48000);
  r_assert_cmpuint (codec->channels, ==, 2);
  r_assert_cmpuint (r_ptr_array_size (&codec->rtcpfb), ==, 1);
  r_assert_cmpstr (r_ptr_array_get (&codec->rtcpfb, 0), ==, "transport-cc");
  r_assert_cmpstr (codec->fmtp, ==, "minptime=10;useinbandfec=1");
  r_assert_cmpptr ((codec = r_rtc_rtp_parameters_get_codec (mline->params, 1)), !=, NULL);
  r_assert_cmpstr (codec->name, ==, "ISAC");
  r_assert_cmpuint (codec->pt, ==, 103);
  r_assert_cmpuint (codec->rate, ==, 16000);
  r_assert_cmpuint (codec->channels, ==, 1);
  r_assert_cmpstr (codec->fmtp, ==, NULL);
  r_assert_cmpptr ((codec = r_rtc_rtp_parameters_get_codec (mline->params, 2)), !=, NULL);
  r_assert_cmpstr (codec->name, ==, "ISAC");
  r_assert_cmpuint (codec->pt, ==, 104);
  r_assert_cmpuint (codec->rate, ==, 32000);
  r_assert_cmpuint (codec->channels, ==, 1);
  r_assert_cmpstr (codec->fmtp, ==, NULL);
  r_assert_cmpptr ((codec = r_rtc_rtp_parameters_get_codec (mline->params, 3)), !=, NULL);
  r_assert_cmpstr (codec->name, ==, "G722");
  r_assert_cmpuint (codec->pt, ==, R_RTP_PT_G722);
  r_assert_cmpuint (codec->rate, ==, 8000);
  r_assert_cmpuint (codec->channels, ==, 1);
  r_assert_cmpstr (codec->fmtp, ==, NULL);
  r_assert_cmpptr ((codec = r_rtc_rtp_parameters_get_codec (mline->params, 4)), !=, NULL);
  r_assert_cmpstr (codec->name, ==, "PCMU");
  r_assert_cmpuint (codec->pt, ==, R_RTP_PT_PCMU);
  r_assert_cmpuint (codec->rate, ==, 8000);
  r_assert_cmpuint (codec->channels, ==, 1);
  r_assert_cmpstr (codec->fmtp, ==, NULL);
  r_assert_cmpptr ((codec = r_rtc_rtp_parameters_get_codec (mline->params, 5)), !=, NULL);
  r_assert_cmpstr (codec->name, ==, "PCMA");
  r_assert_cmpuint (codec->pt, ==, R_RTP_PT_PCMA);
  r_assert_cmpuint (codec->rate, ==, 8000);
  r_assert_cmpuint (codec->channels, ==, 1);
  r_assert_cmpstr (codec->fmtp, ==, NULL);
  r_assert_cmpptr ((codec = r_rtc_rtp_parameters_get_codec (mline->params, 6)), !=, NULL);
  r_assert_cmpstr (codec->name, ==, "telephone-event");
  r_assert_cmpuint (codec->pt, ==, 110);
  r_assert_cmpuint (codec->rate, ==, 48000);
  r_assert_cmpuint (codec->channels, ==, 1);
  r_assert_cmpstr (codec->fmtp, ==, NULL);
  r_assert_cmpptr ((codec = r_rtc_rtp_parameters_get_codec (mline->params, 7)), !=, NULL);
  r_assert_cmpstr (codec->name, ==, "telephone-event");
  r_assert_cmpuint (codec->pt, ==, 112);
  r_assert_cmpuint (codec->rate, ==, 32000);
  r_assert_cmpuint (codec->channels, ==, 1);
  r_assert_cmpstr (codec->fmtp, ==, NULL);
  r_assert_cmpptr ((codec = r_rtc_rtp_parameters_get_codec (mline->params, 8)), !=, NULL);
  r_assert_cmpstr (codec->name, ==, "telephone-event");
  r_assert_cmpuint (codec->pt, ==, 113);
  r_assert_cmpuint (codec->rate, ==, 16000);
  r_assert_cmpuint (codec->channels, ==, 1);
  r_assert_cmpstr (codec->fmtp, ==, NULL);
  r_assert_cmpptr ((codec = r_rtc_rtp_parameters_get_codec (mline->params, 9)), !=, NULL);
  r_assert_cmpstr (codec->name, ==, "telephone-event");
  r_assert_cmpuint (codec->pt, ==, 126);
  r_assert_cmpuint (codec->rate, ==, 8000);
  r_assert_cmpuint (codec->channels, ==, 1);
  r_assert_cmpstr (codec->fmtp, ==, NULL);

  /* encodings */
  r_assert_cmpuint (r_rtc_rtp_parameters_encoding_count (mline->params), ==, 6);
  r_assert_cmpptr ((encoding = r_rtc_rtp_parameters_get_encoding (mline->params, 0)), !=, NULL);
  r_assert_cmpuint (encoding->ssrc, ==, 3189111920);
  r_assert_cmpuint (encoding->pt, ==, 111);
  r_assert_cmpuint (encoding->rtx.ssrc, ==, 0);
  r_assert_cmpuint (encoding->fec.ssrc, ==, 0);
  r_assert_cmpptr ((encoding = r_rtc_rtp_parameters_get_encoding (mline->params, 1)), !=, NULL);
  r_assert_cmpuint (encoding->ssrc, ==, 3189111920);
  r_assert_cmpuint (encoding->pt, ==, 103);
  r_assert_cmpuint (encoding->rtx.ssrc, ==, 0);
  r_assert_cmpuint (encoding->fec.ssrc, ==, 0);
  r_assert_cmpptr ((encoding = r_rtc_rtp_parameters_get_encoding (mline->params, 2)), !=, NULL);
  r_assert_cmpuint (encoding->ssrc, ==, 3189111920);
  r_assert_cmpuint (encoding->pt, ==, 104);
  r_assert_cmpuint (encoding->rtx.ssrc, ==, 0);
  r_assert_cmpuint (encoding->fec.ssrc, ==, 0);
  r_assert_cmpptr ((encoding = r_rtc_rtp_parameters_get_encoding (mline->params, 3)), !=, NULL);
  r_assert_cmpuint (encoding->ssrc, ==, 3189111920);
  r_assert_cmpuint (encoding->pt, ==, R_RTP_PT_G722);
  r_assert_cmpuint (encoding->rtx.ssrc, ==, 0);
  r_assert_cmpuint (encoding->fec.ssrc, ==, 0);
  r_assert_cmpptr ((encoding = r_rtc_rtp_parameters_get_encoding (mline->params, 4)), !=, NULL);
  r_assert_cmpuint (encoding->ssrc, ==, 3189111920);
  r_assert_cmpuint (encoding->pt, ==, R_RTP_PT_PCMU);
  r_assert_cmpuint (encoding->rtx.ssrc, ==, 0);
  r_assert_cmpuint (encoding->fec.ssrc, ==, 0);
  r_assert_cmpptr ((encoding = r_rtc_rtp_parameters_get_encoding (mline->params, 5)), !=, NULL);
  r_assert_cmpuint (encoding->ssrc, ==, 3189111920);
  r_assert_cmpuint (encoding->pt, ==, R_RTP_PT_PCMA);
  r_assert_cmpuint (encoding->rtx.ssrc, ==, 0);
  r_assert_cmpuint (encoding->fec.ssrc, ==, 0);

  /* header extensions */
  r_assert_cmpuint (r_rtc_rtp_parameters_hdrext_count (mline->params), ==, 1);
  r_assert_cmpptr ((hdrext = r_rtc_rtp_parameters_get_hdrext (mline->params, 0)), !=, NULL);
  r_assert_cmpuint (hdrext->id, ==, 1);
  r_assert_cmpstr (hdrext->uri, ==, "urn:ietf:params:rtp-hdrext:ssrc-audio-level");

  r_assert_cmpptr ((trans = r_rtc_session_description_get_transport (sd, "video")), !=, NULL);
  r_assert_cmpstr (trans->id, ==, "video");
  r_assert_cmpptr (trans->addr, !=, NULL);
  r_assert (trans->rtcpmux);
  r_assert_cmpstr (trans->rtp.ice.ufrag, ==, "AKbc");
  r_assert_cmpstr (trans->rtp.ice.pwd, ==, "QTIVSkIWXNWrOZtkwXVcmbbY");
  r_assert (!trans->rtp.ice.lite);
  r_assert_cmpint (trans->rtp.dtls.role, ==, R_RTC_ROLE_AUTO);
  r_assert_cmpint (trans->rtp.dtls.md, ==, R_MSG_DIGEST_TYPE_SHA256);
  r_assert_cmpstr (trans->rtp.dtls.fingerprint, ==, "C4:37:9E:59:AD:C2:89:DD:3E:7A:E1:BD:C6:B5:C0:C0:77:D5:B6:66:6A:63:85:DC:90:A4:C3:AC:73:7E:13:F4");

  r_assert_cmpptr ((mline = r_rtc_session_description_get_media_line (sd,
          R_STR_WITH_SIZE_ARGS ("video"))), !=, NULL);
  r_assert_cmpint (mline->type, ==, R_RTC_MEDIA_VIDEO);
  r_assert_cmpint (mline->dir, ==, R_RTC_DIR_SEND_RECV);
  r_assert_cmpstr (mline->mid, ==, "video");
  r_assert_cmpint (mline->proto, ==, R_RTC_PROTO_RTP);
  r_assert_cmpint (mline->protoflags, ==, R_RTC_PROTO_FLAG_AV_PROFILE | R_RTC_PROTO_FLAG_SECURE | R_RTC_PROTO_FLAG_FEEDBACK);
  r_assert_cmpstr (mline->trans, ==, "audio");
  r_assert (mline->bundled);
  r_assert_cmpuint (r_ptr_array_size (&mline->candidates), ==, 0);
  r_assert (!mline->endofcandidates);
  r_assert_cmpptr (mline->params, !=, NULL);
  r_assert_cmpstr (r_rtc_rtp_parameters_mid (mline->params), ==, mline->mid);
  r_assert_cmpstr (r_rtc_rtp_parameters_rtcp_cname (mline->params), ==, "AyGJ3PEhxKQXrY0g");
  r_assert_cmpuint (r_rtc_rtp_parameters_rtcp_ssrc (mline->params), ==, 1721550844);
  r_assert_cmpint (r_rtc_rtp_parameters_rtcp_flags (mline->params), ==, R_RTC_RTCP_MUX | R_RTC_RTCP_RSIZE);

  /* codecs */
  r_assert_cmpuint (r_rtc_rtp_parameters_codec_count (mline->params), ==, 9);
  r_assert_cmpptr ((codec = r_rtc_rtp_parameters_get_codec (mline->params, 0)), !=, NULL);
  r_assert_cmpstr (codec->name, ==, "VP9");
  r_assert_cmpuint (codec->media, ==, R_RTC_MEDIA_VIDEO);
  r_assert_cmpuint (codec->kind, ==, R_RTC_CODEC_KIND_MEDIA);
  r_assert_cmpuint (codec->type, ==, R_RTC_CODEC_VP9);
  r_assert_cmpuint (codec->pt, ==, 98);
  r_assert_cmpuint (codec->rate, ==, 90000);
  r_assert_cmpuint (codec->channels, ==, 1);
  r_assert_cmpstr (codec->fmtp, ==, NULL);
  r_assert_cmpuint (r_ptr_array_size (&codec->rtcpfb), ==, 5);
  r_assert_cmpstr (r_ptr_array_get (&codec->rtcpfb, 0), ==, "ccm fir");
  r_assert_cmpstr (r_ptr_array_get (&codec->rtcpfb, 1), ==, "nack");
  r_assert_cmpstr (r_ptr_array_get (&codec->rtcpfb, 2), ==, "nack pli");
  r_assert_cmpstr (r_ptr_array_get (&codec->rtcpfb, 3), ==, "goog-remb");
  r_assert_cmpstr (r_ptr_array_get (&codec->rtcpfb, 4), ==, "transport-cc");
  r_assert_cmpptr ((codec = r_rtc_rtp_parameters_get_codec (mline->params, 1)), !=, NULL);
  r_assert_cmpstr (codec->name, ==, "VP8");
  r_assert_cmpuint (codec->media, ==, R_RTC_MEDIA_VIDEO);
  r_assert_cmpuint (codec->kind, ==, R_RTC_CODEC_KIND_MEDIA);
  r_assert_cmpuint (codec->type, ==, R_RTC_CODEC_VP8);
  r_assert_cmpuint (codec->pt, ==, 96);
  r_assert_cmpuint (codec->rate, ==, 90000);
  r_assert_cmpuint (codec->channels, ==, 1);
  r_assert_cmpstr (codec->fmtp, ==, NULL);
  r_assert_cmpuint (r_ptr_array_size (&codec->rtcpfb), ==, 5);
  r_assert_cmpstr (r_ptr_array_get (&codec->rtcpfb, 0), ==, "ccm fir");
  r_assert_cmpstr (r_ptr_array_get (&codec->rtcpfb, 1), ==, "nack");
  r_assert_cmpstr (r_ptr_array_get (&codec->rtcpfb, 2), ==, "nack pli");
  r_assert_cmpstr (r_ptr_array_get (&codec->rtcpfb, 3), ==, "goog-remb");
  r_assert_cmpstr (r_ptr_array_get (&codec->rtcpfb, 4), ==, "transport-cc");
  r_assert_cmpptr ((codec = r_rtc_rtp_parameters_get_codec (mline->params, 2)), !=, NULL);
  r_assert_cmpstr (codec->name, ==, "H264");
  r_assert_cmpuint (codec->media, ==, R_RTC_MEDIA_VIDEO);
  r_assert_cmpuint (codec->kind, ==, R_RTC_CODEC_KIND_MEDIA);
  r_assert_cmpuint (codec->type, ==, R_RTC_CODEC_H264);
  r_assert_cmpuint (codec->pt, ==, 100);
  r_assert_cmpuint (codec->rate, ==, 90000);
  r_assert_cmpuint (codec->channels, ==, 1);
  r_assert_cmpstr (codec->fmtp, ==, "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f");
  r_assert_cmpuint (r_ptr_array_size (&codec->rtcpfb), ==, 5);
  r_assert_cmpstr (r_ptr_array_get (&codec->rtcpfb, 0), ==, "ccm fir");
  r_assert_cmpstr (r_ptr_array_get (&codec->rtcpfb, 1), ==, "nack");
  r_assert_cmpstr (r_ptr_array_get (&codec->rtcpfb, 2), ==, "nack pli");
  r_assert_cmpstr (r_ptr_array_get (&codec->rtcpfb, 3), ==, "goog-remb");
  r_assert_cmpstr (r_ptr_array_get (&codec->rtcpfb, 4), ==, "transport-cc");
  r_assert_cmpptr ((codec = r_rtc_rtp_parameters_get_codec (mline->params, 3)), !=, NULL);
  r_assert_cmpstr (codec->name, ==, "red");
  r_assert_cmpuint (codec->media, ==, R_RTC_MEDIA_UNKNOWN);
  r_assert_cmpuint (codec->kind, ==, R_RTC_CODEC_KIND_FEC);
  r_assert_cmpuint (codec->type, ==, R_RTC_CODEC_RED);
  r_assert_cmpuint (codec->pt, ==, 102);
  r_assert_cmpuint (codec->rate, ==, 90000);
  r_assert_cmpuint (codec->channels, ==, 1);
  r_assert_cmpstr (codec->fmtp, ==, NULL);
  r_assert_cmpuint (r_ptr_array_size (&codec->rtcpfb), ==, 0);
  r_assert_cmpptr ((codec = r_rtc_rtp_parameters_get_codec (mline->params, 4)), !=, NULL);
  r_assert_cmpstr (codec->name, ==, "ulpfec");
  r_assert_cmpuint (codec->media, ==, R_RTC_MEDIA_UNKNOWN);
  r_assert_cmpuint (codec->kind, ==, R_RTC_CODEC_KIND_FEC);
  r_assert_cmpuint (codec->type, ==, R_RTC_CODEC_ULP_FEC);
  r_assert_cmpuint (codec->pt, ==, 127);
  r_assert_cmpuint (codec->rate, ==, 90000);
  r_assert_cmpuint (codec->channels, ==, 1);
  r_assert_cmpstr (codec->fmtp, ==, NULL);
  r_assert_cmpuint (r_ptr_array_size (&codec->rtcpfb), ==, 0);
  r_assert_cmpptr ((codec = r_rtc_rtp_parameters_get_codec (mline->params, 5)), !=, NULL);
  r_assert_cmpstr (codec->name, ==, "rtx");
  r_assert_cmpuint (codec->media, ==, R_RTC_MEDIA_UNKNOWN);
  r_assert_cmpuint (codec->kind, ==, R_RTC_CODEC_KIND_RTX);
  r_assert_cmpuint (codec->type, ==, R_RTC_CODEC_RTX);
  r_assert_cmpuint (codec->pt, ==, 97);
  r_assert_cmpuint (codec->rate, ==, 90000);
  r_assert_cmpuint (codec->channels, ==, 1);
  r_assert_cmpstr (codec->fmtp, ==, "apt=96");
  r_assert_cmpuint (r_ptr_array_size (&codec->rtcpfb), ==, 0);
  r_assert_cmpptr ((codec = r_rtc_rtp_parameters_get_codec (mline->params, 6)), !=, NULL);
  r_assert_cmpstr (codec->name, ==, "rtx");
  r_assert_cmpuint (codec->media, ==, R_RTC_MEDIA_UNKNOWN);
  r_assert_cmpuint (codec->kind, ==, R_RTC_CODEC_KIND_RTX);
  r_assert_cmpuint (codec->type, ==, R_RTC_CODEC_RTX);
  r_assert_cmpuint (codec->pt, ==, 99);
  r_assert_cmpuint (codec->rate, ==, 90000);
  r_assert_cmpuint (codec->channels, ==, 1);
  r_assert_cmpstr (codec->fmtp, ==, "apt=98");
  r_assert_cmpuint (r_ptr_array_size (&codec->rtcpfb), ==, 0);
  r_assert_cmpptr ((codec = r_rtc_rtp_parameters_get_codec (mline->params, 7)), !=, NULL);
  r_assert_cmpstr (codec->name, ==, "rtx");
  r_assert_cmpuint (codec->media, ==, R_RTC_MEDIA_UNKNOWN);
  r_assert_cmpuint (codec->kind, ==, R_RTC_CODEC_KIND_RTX);
  r_assert_cmpuint (codec->type, ==, R_RTC_CODEC_RTX);
  r_assert_cmpuint (codec->pt, ==, 101);
  r_assert_cmpuint (codec->rate, ==, 90000);
  r_assert_cmpuint (codec->channels, ==, 1);
  r_assert_cmpstr (codec->fmtp, ==, "apt=100");
  r_assert_cmpuint (r_ptr_array_size (&codec->rtcpfb), ==, 0);
  r_assert_cmpptr ((codec = r_rtc_rtp_parameters_get_codec (mline->params, 8)), !=, NULL);
  r_assert_cmpstr (codec->name, ==, "rtx");
  r_assert_cmpuint (codec->media, ==, R_RTC_MEDIA_UNKNOWN);
  r_assert_cmpuint (codec->kind, ==, R_RTC_CODEC_KIND_RTX);
  r_assert_cmpuint (codec->type, ==, R_RTC_CODEC_RTX);
  r_assert_cmpuint (codec->pt, ==, 125);
  r_assert_cmpuint (codec->rate, ==, 90000);
  r_assert_cmpuint (codec->channels, ==, 1);
  r_assert_cmpstr (codec->fmtp, ==, "apt=102");
  r_assert_cmpuint (r_ptr_array_size (&codec->rtcpfb), ==, 0);

  /* encodings */
  r_assert_cmpuint (r_rtc_rtp_parameters_encoding_count (mline->params), ==, 3);
  r_assert_cmpptr ((encoding = r_rtc_rtp_parameters_get_encoding (mline->params, 0)), !=, NULL);
  r_assert_cmpuint (encoding->ssrc, ==, 1721550844);
  r_assert_cmpuint (encoding->pt, ==, 98);
  r_assert_cmpuint (encoding->rtx.ssrc, ==, 2037870788);
  r_assert_cmpuint (encoding->fec.ssrc, ==, 2037870788);
  r_assert_cmpstr (encoding->fec.mechanism, ==, "red+ulpfec");
  r_assert_cmpptr ((encoding = r_rtc_rtp_parameters_get_encoding (mline->params, 1)), !=, NULL);
  r_assert_cmpuint (encoding->ssrc, ==, 1721550844);
  r_assert_cmpuint (encoding->pt, ==, 96);
  r_assert_cmpuint (encoding->rtx.ssrc, ==, 2037870788);
  r_assert_cmpuint (encoding->fec.ssrc, ==, 2037870788);
  r_assert_cmpstr (encoding->fec.mechanism, ==, "red+ulpfec");
  r_assert_cmpptr ((encoding = r_rtc_rtp_parameters_get_encoding (mline->params, 2)), !=, NULL);
  r_assert_cmpuint (encoding->ssrc, ==, 1721550844);
  r_assert_cmpuint (encoding->pt, ==, 100);
  r_assert_cmpuint (encoding->rtx.ssrc, ==, 2037870788);
  r_assert_cmpuint (encoding->fec.ssrc, ==, 2037870788);
  r_assert_cmpstr (encoding->fec.mechanism, ==, "red+ulpfec");

  r_assert_cmpuint (r_rtc_rtp_parameters_hdrext_count (mline->params), ==, 5);
  r_assert_cmpptr ((hdrext = r_rtc_rtp_parameters_get_hdrext (mline->params, 0)), !=, NULL);
  r_assert_cmpuint (hdrext->id, ==, 2);
  r_assert_cmpstr (hdrext->uri, ==, "urn:ietf:params:rtp-hdrext:toffset");
  r_assert_cmpptr ((hdrext = r_rtc_rtp_parameters_get_hdrext (mline->params, 1)), !=, NULL);
  r_assert_cmpuint (hdrext->id, ==, 3);
  r_assert_cmpstr (hdrext->uri, ==, "http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time");
  r_assert_cmpptr ((hdrext = r_rtc_rtp_parameters_get_hdrext (mline->params, 2)), !=, NULL);
  r_assert_cmpuint (hdrext->id, ==, 4);
  r_assert_cmpstr (hdrext->uri, ==, "urn:3gpp:video-orientation");
  r_assert_cmpptr ((hdrext = r_rtc_rtp_parameters_get_hdrext (mline->params, 3)), !=, NULL);
  r_assert_cmpuint (hdrext->id, ==, 5);
  r_assert_cmpstr (hdrext->uri, ==, "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01");
  r_assert_cmpptr ((hdrext = r_rtc_rtp_parameters_get_hdrext (mline->params, 4)), !=, NULL);
  r_assert_cmpuint (hdrext->id, ==, 6);
  r_assert_cmpstr (hdrext->uri, ==, "http://www.webrtc.org/experiments/rtp-hdrext/playout-delay");

  r_rtc_session_description_unref (sd);
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rrtcsessiondescription, simple_to_sdp, RTEST_FAST)
{
  RRtcSessionDescription * sd;
  RRtcMediaLineInfo * mline;
  RRtcTransportInfo * trans;
  RSocketAddress * addr;
  RRtcError err;
  RBuffer * buf;

  r_assert_cmpptr ((sd = r_rtc_session_description_new (R_RTC_SIGNAL_OFFER)), !=, NULL);

  r_assert_cmpptr (r_rtc_session_description_to_sdp (sd, &err), ==, NULL);
  r_assert_cmpint (err, ==, R_RTC_INCOMPLETE);

  r_assert_cmpint (r_rtc_session_description_set_originator_full (sd,
        R_STR_WITH_SIZE_ARGS ("jdoe"), R_STR_WITH_SIZE_ARGS ("123456789"), 2,
        R_STR_WITH_SIZE_ARGS ("IN"), R_STR_WITH_SIZE_ARGS ("IP4"),
        R_STR_WITH_SIZE_ARGS ("127.0.0.1")), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_session_description_set_session_name (sd,
        R_STR_WITH_SIZE_ARGS ("-")), ==, R_RTC_OK);
  r_assert_cmpptr (r_rtc_session_description_to_sdp (sd, &err), ==, NULL);
  r_assert_cmpint (err, ==, R_RTC_INCOMPLETE);

  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (94, 9, 81, 234, 45342)), !=, NULL);
  r_assert_cmpptr ((trans = r_rtc_transport_info_new_full (R_STR_WITH_SIZE_ARGS ("audio"), addr, FALSE)), !=, NULL);
  r_socket_address_unref (addr);
  r_assert_cmpint (r_rtc_session_description_take_transport (sd, trans), ==, R_RTC_OK);
  r_assert_cmpptr ((mline = r_rtc_media_line_info_new (NULL, 0,
          R_RTC_DIR_NONE, R_RTC_MEDIA_AUDIO, R_RTC_PROTO_RTP,
          R_RTC_PROTO_FLAGS_AVPF)), !=, NULL);
  r_assert_cmpptr ((mline->trans = r_strdup (trans->id)), !=, NULL);
  r_assert_cmpptr ((mline->params = r_rtc_rtp_parameters_new (mline->mid, -1)), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_parameters_add_codec_simple (mline->params, "PCMU", 0, 8000, 1), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_parameters_add_codec_simple (mline->params, "PCMA", 8, 8000, 1), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_session_description_take_media_line (sd, mline), ==, R_RTC_OK);

  r_assert_cmpptr ((buf = r_rtc_session_description_to_sdp (sd, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_RTC_OK);
  r_assert_cmpbufsstr (buf, 0, -1, ==,
      "v=0\r\n"
      "o=jdoe 123456789 2 IN IP4 127.0.0.1\r\n"
      "s=-\r\n"
      "t=0 0\r\n"
      "m=audio 45342 RTP/AVPF 0 8\r\n"
      "c=IN IP4 94.9.81.234\r\n"
      "a=inactive\r\n"
      "a=rtpmap:0 PCMU/8000\r\n"
      "a=rtpmap:8 PCMA/8000\r\n");
  r_buffer_unref (buf);

  r_rtc_session_description_unref (sd);
}
RTEST_END;

RTEST (rrtcsessiondescription, application_mline_to_sdp, RTEST_FAST)
{
  /* An application (SCTP data channel) m-line serialises as an SCTP-over-DTLS
   * description (RFC 8841): the "webrtc-datachannel" format, a default
   * a=sctp-port:5000 and, when set, a=max-message-size. */
  RRtcSessionDescription * sd;
  RRtcMediaLineInfo * mline;
  RRtcTransportInfo * trans;
  RSocketAddress * addr;
  RRtcError err;
  RBuffer * buf;

  r_assert_cmpptr ((sd = r_rtc_session_description_new (R_RTC_SIGNAL_OFFER)), !=, NULL);
  r_assert_cmpint (r_rtc_session_description_set_originator_full (sd,
        R_STR_WITH_SIZE_ARGS ("jdoe"), R_STR_WITH_SIZE_ARGS ("123456789"), 2,
        R_STR_WITH_SIZE_ARGS ("IN"), R_STR_WITH_SIZE_ARGS ("IP4"),
        R_STR_WITH_SIZE_ARGS ("127.0.0.1")), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_session_description_set_session_name (sd,
        R_STR_WITH_SIZE_ARGS ("-")), ==, R_RTC_OK);

  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (94, 9, 81, 234, 45342)), !=, NULL);
  r_assert_cmpptr ((trans = r_rtc_transport_info_new_full (R_STR_WITH_SIZE_ARGS ("data"), addr, FALSE)), !=, NULL);
  r_socket_address_unref (addr);
  r_assert_cmpint (r_rtc_session_description_take_transport (sd, trans), ==, R_RTC_OK);

  r_assert_cmpptr ((mline = r_rtc_media_line_info_new (NULL, 0,
          R_RTC_DIR_NONE, R_RTC_MEDIA_APPLICATION, R_RTC_PROTO_SCTP,
          R_RTC_PROTO_FLAG_NONE)), !=, NULL);
  r_assert_cmpptr ((mline->trans = r_strdup (trans->id)), !=, NULL);
  /* RFC 8841 defaults from _new. */
  r_assert_cmpuint (mline->sctpport, ==, 5000);
  r_assert_cmpuint (mline->maxmessagesize, ==, 65536);
  r_assert_cmpint (r_rtc_session_description_take_media_line (sd, mline), ==, R_RTC_OK);

  r_assert_cmpptr ((buf = r_rtc_session_description_to_sdp (sd, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_RTC_OK);
  r_assert_cmpbufsstr (buf, 0, -1, ==,
      "v=0\r\n"
      "o=jdoe 123456789 2 IN IP4 127.0.0.1\r\n"
      "s=-\r\n"
      "t=0 0\r\n"
      "m=application 45342 UDP/DTLS/SCTP webrtc-datachannel\r\n"
      "c=IN IP4 94.9.81.234\r\n"
      "a=sctp-port:5000\r\n"
      "a=max-message-size:65536\r\n"
      "a=inactive\r\n");
  r_buffer_unref (buf);

  r_rtc_session_description_unref (sd);
}
RTEST_END;

RTEST (rrtcsessiondescription, datachannel_sdp_parse, RTEST_FAST)
{
  /* Parse a data-channel description back into the media line: a non-default
   * a=sctp-port and a=max-message-size must survive (RFC 8841). */
  static const rchar sdp[] =
    "v=0\r\n"
    "o=- 123 2 IN IP4 127.0.0.1\r\n"
    "s=-\r\n"
    "t=0 0\r\n"
    "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n"
    "c=IN IP4 0.0.0.0\r\n"
    "a=mid:data\r\n"
    "a=sctp-port:5678\r\n"
    "a=max-message-size:262144\r\n"
    "a=setup:actpass\r\n";
  RRtcSessionDescription * sd;
  RRtcMediaLineInfo * mline;
  RBuffer * buf;
  RRtcError err;

  r_assert_cmpptr ((buf = r_buffer_new_dup (sdp, sizeof (sdp) - 1)), !=, NULL);
  r_assert_cmpptr ((sd = r_rtc_session_description_new_from_sdp (
          R_RTC_SIGNAL_OFFER, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_RTC_OK);
  r_buffer_unref (buf);

  r_assert_cmpptr ((mline = r_rtc_session_description_get_media_line_by_idx (sd, 0)), !=, NULL);
  r_assert_cmpint (mline->type, ==, R_RTC_MEDIA_APPLICATION);
  r_assert_cmpint (mline->proto, ==, R_RTC_PROTO_SCTP);
  r_assert_cmpuint (mline->sctpport, ==, 5678);
  r_assert_cmpuint (mline->maxmessagesize, ==, 262144);

  r_rtc_session_description_unref (sd);
}
RTEST_END;

RTEST (rrtcsessiondescription, simulcast_mline_to_sdp, RTEST_FAST)
{
  /* Encodings carrying a RID serialise as a=rid restriction lines (RFC 8851)
   * plus a single a=simulcast layer list (RFC 8853); an inactive encoding is
   * flagged paused ("~"). */
  RRtcSessionDescription * sd;
  RRtcMediaLineInfo * mline;
  RRtcTransportInfo * trans;
  RRtcRtpEncodingParameters * enc;
  RSocketAddress * addr;
  RRtcError err;
  RBuffer * buf;

  r_assert_cmpptr ((sd = r_rtc_session_description_new (R_RTC_SIGNAL_OFFER)), !=, NULL);
  r_assert_cmpint (r_rtc_session_description_set_originator_full (sd,
        R_STR_WITH_SIZE_ARGS ("jdoe"), R_STR_WITH_SIZE_ARGS ("1"), 1,
        R_STR_WITH_SIZE_ARGS ("IN"), R_STR_WITH_SIZE_ARGS ("IP4"),
        R_STR_WITH_SIZE_ARGS ("127.0.0.1")), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_session_description_set_session_name (sd,
        R_STR_WITH_SIZE_ARGS ("-")), ==, R_RTC_OK);

  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 12345)), !=, NULL);
  r_assert_cmpptr ((trans = r_rtc_transport_info_new_full (
          R_STR_WITH_SIZE_ARGS ("video"), addr, FALSE)), !=, NULL);
  r_socket_address_unref (addr);
  r_assert_cmpint (r_rtc_session_description_take_transport (sd, trans), ==, R_RTC_OK);

  r_assert_cmpptr ((mline = r_rtc_media_line_info_new (NULL, 0,
          R_RTC_DIR_SEND_RECV, R_RTC_MEDIA_VIDEO, R_RTC_PROTO_RTP,
          R_RTC_PROTO_FLAGS_AVPF)), !=, NULL);
  r_assert_cmpptr ((mline->trans = r_strdup (trans->id)), !=, NULL);
  r_assert_cmpptr ((mline->params = r_rtc_rtp_parameters_new (mline->mid, -1)), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_parameters_add_codec_simple (mline->params,
        "VP8", 96, 90000, 1), ==, R_RTC_OK);

  r_assert_cmpptr ((enc = r_rtc_rtp_encoding_parameters_new (0, 96)), !=, NULL);
  r_strcpy (enc->id, "hi");
  enc->maxfr = 30;
  enc->maxbr = 200000;
  r_assert_cmpint (r_rtc_rtp_parameters_take_encoding (mline->params, enc), ==, R_RTC_OK);

  r_assert_cmpptr ((enc = r_rtc_rtp_encoding_parameters_new (0, 96)), !=, NULL);
  r_strcpy (enc->id, "lo");
  enc->active = FALSE;
  r_assert_cmpint (r_rtc_rtp_parameters_take_encoding (mline->params, enc), ==, R_RTC_OK);

  r_assert_cmpint (r_rtc_session_description_take_media_line (sd, mline), ==, R_RTC_OK);

  r_assert_cmpptr ((buf = r_rtc_session_description_to_sdp (sd, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_RTC_OK);
  r_assert_cmpbufsstr (buf, 0, -1, ==,
      "v=0\r\n"
      "o=jdoe 1 1 IN IP4 127.0.0.1\r\n"
      "s=-\r\n"
      "t=0 0\r\n"
      "m=video 12345 RTP/AVPF 96\r\n"
      "c=IN IP4 127.0.0.1\r\n"
      "a=sendrecv\r\n"
      "a=rtpmap:96 VP8/90000\r\n"
      "a=rid:hi send pt=96;max-fps=30;max-br=200000\r\n"
      "a=rid:lo send pt=96\r\n"
      "a=simulcast:send hi;~lo\r\n");
  r_buffer_unref (buf);

  r_rtc_session_description_unref (sd);
}
RTEST_END;

RTEST (rrtcsessiondescription, simulcast_sdp_parse, RTEST_FAST)
{
  /* a=rid lines become encodings with the RID and its restrictions (RFC 8851),
   * and a=simulcast's "~" prefix marks the paused layer inactive (RFC 8853). */
  static const rchar sdp[] =
    "v=0\r\n"
    "o=- 123 2 IN IP4 127.0.0.1\r\n"
    "s=-\r\n"
    "t=0 0\r\n"
    "m=video 9 RTP/AVPF 96\r\n"
    "c=IN IP4 0.0.0.0\r\n"
    "a=mid:v\r\n"
    "a=setup:actpass\r\n"
    "a=rtpmap:96 VP8/90000\r\n"
    "a=rid:hi send pt=96;max-fps=30;max-br=200000\r\n"
    "a=rid:lo send pt=96\r\n"
    "a=simulcast:send hi;~lo\r\n";
  RRtcSessionDescription * sd;
  RRtcMediaLineInfo * mline;
  RRtcRtpEncodingParameters * enc;
  RBuffer * buf;
  RRtcError err;

  r_assert_cmpptr ((buf = r_buffer_new_dup (sdp, sizeof (sdp) - 1)), !=, NULL);
  r_assert_cmpptr ((sd = r_rtc_session_description_new_from_sdp (
          R_RTC_SIGNAL_OFFER, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_RTC_OK);
  r_buffer_unref (buf);

  r_assert_cmpptr ((mline = r_rtc_session_description_get_media_line_by_idx (sd, 0)), !=, NULL);
  r_assert_cmpuint (r_rtc_rtp_parameters_encoding_count (mline->params), ==, 2);

  r_assert_cmpptr ((enc = r_rtc_rtp_parameters_get_encoding (mline->params, 0)), !=, NULL);
  r_assert_cmpstr (enc->id, ==, "hi");
  r_assert_cmpuint (enc->pt, ==, 96);
  r_assert_cmpuint (enc->maxfr, ==, 30);
  r_assert_cmpuint (enc->maxbr, ==, 200000);
  r_assert_cmpint (enc->active, ==, TRUE);

  r_assert_cmpptr ((enc = r_rtc_rtp_parameters_get_encoding (mline->params, 1)), !=, NULL);
  r_assert_cmpstr (enc->id, ==, "lo");
  r_assert_cmpuint (enc->pt, ==, 96);
  r_assert_cmpint (enc->active, ==, FALSE);

  r_rtc_session_description_unref (sd);
}
RTEST_END;

static const rchar sdp_rlib_webrtc[] =
  "v=0\r\n"
  "o=jdoe 123456789 2 IN IP4 127.0.0.1\r\n"
  "s=-\r\n"
  "t=0 0\r\n"
  "a=group:BUNDLE audio video\r\n"
  "m=audio 9 UDP/TLS/RTP/SAVPF 0 8\r\n"
  "c=IN IP4 0.0.0.0\r\n"
  "a=candidate:1467250027 1 udp 2122260223 127.0.0.1 46244 typ host\r\n"
  "a=candidate:1467250027 2 udp 2122260222 127.0.0.1 46245 typ host\r\n"
  "a=end-of-candidates\r\n"
  "a=ice-ufrag:ALgn\r\n"
  "a=ice-pwd:FckU0ZVjV+e5dfAwXpFREIXq\r\n"
  "a=fingerprint:sha-256 DC:1A:C4:76:1E:FF:22:64:75:B8:66:87:F2:BC:D3:17:F5:04:6F:F8:D4:C6:01:36:F5:49:E6:4F:D5:BC:E9:49\r\n"
  "a=setup:actpass\r\n"
  "a=mid:audio\r\n"
  "a=sendrecv\r\n"
  "a=rtcp-mux\r\n"
  "a=rtpmap:0 PCMU/8000\r\n"
  "a=rtpmap:8 PCMA/8000\r\n"
  "a=ssrc:3735928559 cname:1uk9tTrmGFQYxweh\r\n"
  "m=video 9 UDP/TLS/RTP/SAVPF 100\r\n"
  "c=IN IP4 0.0.0.0\r\n"
  "a=candidate:1467250027 1 udp 2122260223 127.0.0.1 46246 typ host\r\n"
  "a=candidate:1467250027 2 udp 2122260222 127.0.0.1 46247 typ host\r\n"
  "a=end-of-candidates\r\n"
  "a=ice-ufrag:ALgn\r\n"
  "a=ice-pwd:FckU0ZVjV+e5dfAwXpFREIXq\r\n"
  "a=fingerprint:sha-256 DC:1A:C4:76:1E:FF:22:64:75:B8:66:87:F2:BC:D3:17:F5:04:6F:F8:D4:C6:01:36:F5:49:E6:4F:D5:BC:E9:49\r\n"
  "a=setup:actpass\r\n"
  "a=mid:video\r\n"
  "a=sendrecv\r\n"
  "a=rtcp-mux\r\n"
  "a=rtcp-rsize\r\n"
  "a=rtpmap:100 VP8/90000\r\n"
  "a=ssrc:3405691582 cname:AyGJ3PEhxKQXrY0g\r\n";

RTEST (rrtcsessiondescription, webrtc_with_BUNDLE_to_sdp, RTEST_FAST)
{
  RRtcSessionDescription * sd;
  RRtcMediaLineInfo * mline;
  RRtcTransportInfo * trans;
  RSocketAddress * addr;
  RRtcError err;
  RBuffer * buf;

  r_assert_cmpptr ((sd = r_rtc_session_description_new (R_RTC_SIGNAL_OFFER)), !=, NULL);

  r_assert_cmpint (r_rtc_session_description_set_originator_full (sd,
        R_STR_WITH_SIZE_ARGS ("jdoe"), R_STR_WITH_SIZE_ARGS ("123456789"), 2,
        R_STR_WITH_SIZE_ARGS ("IN"), R_STR_WITH_SIZE_ARGS ("IP4"),
        R_STR_WITH_SIZE_ARGS ("127.0.0.1")), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_session_description_set_session_name (sd,
        R_STR_WITH_SIZE_ARGS ("-")), ==, R_RTC_OK);
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (0, 0, 0, 0, 9)), !=, NULL);
  r_assert_cmpptr ((trans = r_rtc_transport_info_new_full (R_STR_WITH_SIZE_ARGS ("audio"), addr, FALSE)), !=, NULL);
  r_socket_address_unref (addr);
  r_assert_cmpint (r_rtc_transport_set_ice_parameters (trans, "ALgn", -1, "FckU0ZVjV+e5dfAwXpFREIXq", -1, FALSE), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_transport_set_dtls_parameters (trans, R_RTC_ROLE_AUTO,
        R_MSG_DIGEST_TYPE_SHA256, "DC:1A:C4:76:1E:FF:22:64:75:B8:66:87:F2:BC:D3:17:F5:04:6F:F8:D4:C6:01:36:F5:49:E6:4F:D5:BC:E9:49", -1), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_session_description_take_transport (sd, trans), ==, R_RTC_OK);
  r_assert_cmpptr ((mline = r_rtc_media_line_info_new (R_STR_WITH_SIZE_ARGS ("audio"),
          R_RTC_DIR_SEND_RECV, R_RTC_MEDIA_AUDIO, R_RTC_PROTO_RTP,
          R_RTC_PROTO_FLAGS_SAVPF)), !=, NULL);
  mline->bundled = TRUE;
  r_assert_cmpptr ((mline->trans = r_strdup (trans->id)), !=, NULL);
  r_assert_cmpint (r_rtc_media_line_info_take_ice_candidate (mline,
        r_rtc_ice_candidate_new (R_STR_WITH_SIZE_ARGS ("1467250027"),
          RUINT64_CONSTANT (2122260223), R_RTC_ICE_COMPONENT_RTP,
          R_RTC_ICE_PROTO_UDP, "127.0.0.1", 46244,
          R_RTC_ICE_CANDIDATE_HOST)), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_media_line_info_take_ice_candidate (mline,
        r_rtc_ice_candidate_new (R_STR_WITH_SIZE_ARGS ("1467250027"),
          RUINT64_CONSTANT (2122260222), R_RTC_ICE_COMPONENT_RTCP,
          R_RTC_ICE_PROTO_UDP, "127.0.0.1", 46245,
          R_RTC_ICE_CANDIDATE_HOST)), ==, R_RTC_OK);
  mline->endofcandidates = TRUE;
  r_assert_cmpptr ((mline->params = r_rtc_rtp_parameters_new (mline->mid, -1)), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_parameters_set_rtcp (mline->params,
        R_STR_WITH_SIZE_ARGS ("1uk9tTrmGFQYxweh"), 0xdeadbeef,
        R_RTC_RTCP_MUX), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_parameters_add_codec_simple (mline->params, "PCMU", 0, 8000, 1), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_parameters_add_codec_simple (mline->params, "PCMA", 8, 8000, 1), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_session_description_take_media_line (sd, mline), ==, R_RTC_OK);
  r_assert_cmpptr ((mline = r_rtc_media_line_info_new (R_STR_WITH_SIZE_ARGS ("video"),
          R_RTC_DIR_SEND_RECV, R_RTC_MEDIA_VIDEO, R_RTC_PROTO_RTP,
          R_RTC_PROTO_FLAGS_SAVPF)), !=, NULL);
  mline->bundled = TRUE;
  r_assert_cmpptr ((mline->trans = r_strdup (trans->id)), !=, NULL);
  r_assert_cmpint (r_rtc_media_line_info_take_ice_candidate (mline,
        r_rtc_ice_candidate_new (R_STR_WITH_SIZE_ARGS ("1467250027"),
          RUINT64_CONSTANT (2122260223), R_RTC_ICE_COMPONENT_RTP,
          R_RTC_ICE_PROTO_UDP, "127.0.0.1", 46246,
          R_RTC_ICE_CANDIDATE_HOST)), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_media_line_info_take_ice_candidate (mline,
        r_rtc_ice_candidate_new (R_STR_WITH_SIZE_ARGS ("1467250027"),
          RUINT64_CONSTANT (2122260222), R_RTC_ICE_COMPONENT_RTCP,
          R_RTC_ICE_PROTO_UDP, "127.0.0.1", 46247,
          R_RTC_ICE_CANDIDATE_HOST)), ==, R_RTC_OK);
  mline->endofcandidates = TRUE;
  r_assert_cmpptr ((mline->params = r_rtc_rtp_parameters_new (mline->mid, -1)), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_parameters_set_rtcp (mline->params,
        R_STR_WITH_SIZE_ARGS ("AyGJ3PEhxKQXrY0g"), 0xcafebabe,
        R_RTC_RTCP_MUX | R_RTC_RTCP_RSIZE), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_parameters_add_codec_simple (mline->params, "VP8", 100, 90000, 1), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_session_description_take_media_line (sd, mline), ==, R_RTC_OK);

  r_assert_cmpptr ((buf = r_rtc_session_description_to_sdp (sd, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_RTC_OK);
  r_assert_cmpbufsstr (buf, 0, -1, ==, sdp_rlib_webrtc);
  r_buffer_unref (buf);

  r_rtc_session_description_unref (sd);
}
RTEST_END;

RTEST (rrtcsessiondescription, simple_to_sdp_with_hdrext, RTEST_FAST)
{
  /* Header extensions on the RtpParameters should serialise to
   * a=extmap:<id> <uri> lines on the media section.  Previously the
   * writer skipped them (FIXME: Header extensions). */
  RRtcSessionDescription * sd;
  RRtcMediaLineInfo * mline;
  RRtcTransportInfo * trans;
  RSocketAddress * addr;
  RRtcError err;
  RBuffer * buf;

  r_assert_cmpptr ((sd = r_rtc_session_description_new (R_RTC_SIGNAL_OFFER)), !=, NULL);
  r_assert_cmpint (r_rtc_session_description_set_originator_full (sd,
        R_STR_WITH_SIZE_ARGS ("jdoe"), R_STR_WITH_SIZE_ARGS ("1"), 1,
        R_STR_WITH_SIZE_ARGS ("IN"), R_STR_WITH_SIZE_ARGS ("IP4"),
        R_STR_WITH_SIZE_ARGS ("127.0.0.1")), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_session_description_set_session_name (sd,
        R_STR_WITH_SIZE_ARGS ("-")), ==, R_RTC_OK);

  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_uint8 (127, 0, 0, 1, 12345)), !=, NULL);
  r_assert_cmpptr ((trans = r_rtc_transport_info_new_full (
          R_STR_WITH_SIZE_ARGS ("audio"), addr, FALSE)), !=, NULL);
  r_socket_address_unref (addr);
  r_assert_cmpint (r_rtc_session_description_take_transport (sd, trans), ==, R_RTC_OK);

  r_assert_cmpptr ((mline = r_rtc_media_line_info_new (NULL, 0,
          R_RTC_DIR_NONE, R_RTC_MEDIA_AUDIO, R_RTC_PROTO_RTP,
          R_RTC_PROTO_FLAGS_AVPF)), !=, NULL);
  r_assert_cmpptr ((mline->trans = r_strdup (trans->id)), !=, NULL);
  r_assert_cmpptr ((mline->params = r_rtc_rtp_parameters_new (mline->mid, -1)), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_parameters_add_codec_simple (mline->params,
        "PCMU", 0, 8000, 1), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_parameters_add_hdrext_simple (mline->params,
        "urn:ietf:params:rtp-hdrext:sdes:mid", 1), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_rtp_parameters_add_hdrext_simple (mline->params,
        "urn:ietf:params:rtp-hdrext:ssrc-audio-level", 2), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_session_description_take_media_line (sd, mline), ==, R_RTC_OK);

  r_assert_cmpptr ((buf = r_rtc_session_description_to_sdp (sd, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_RTC_OK);
  r_assert_cmpbufsstr (buf, 0, -1, ==,
      "v=0\r\n"
      "o=jdoe 1 1 IN IP4 127.0.0.1\r\n"
      "s=-\r\n"
      "t=0 0\r\n"
      "m=audio 12345 RTP/AVPF 0\r\n"
      "c=IN IP4 127.0.0.1\r\n"
      "a=extmap:1 urn:ietf:params:rtp-hdrext:sdes:mid\r\n"
      "a=extmap:2 urn:ietf:params:rtp-hdrext:ssrc-audio-level\r\n"
      "a=inactive\r\n"
      "a=rtpmap:0 PCMU/8000\r\n");
  r_buffer_unref (buf);

  r_rtc_session_description_unref (sd);
}
RTEST_END;

RTEST (rrtcsessiondescription, simple_to_sdp_ipv6, RTEST_FAST)
{
  /* Driving to_sdp with an IPv6 transport address must emit a v6
   * c= connection line carrying the [literal]'s port via the v6
   * port getter rather than the v4-cast lookup that used to be
   * hard-coded here. */
  RRtcSessionDescription * sd;
  RRtcMediaLineInfo * mline;
  RRtcTransportInfo * trans;
  RSocketAddress * addr;
  RRtcError err;
  RBuffer * buf;
  ruint8 ip6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };

  r_assert_cmpptr ((sd = r_rtc_session_description_new (R_RTC_SIGNAL_OFFER)), !=, NULL);
  r_assert_cmpptr ((addr = r_socket_address_ipv6_new_from_bytes (ip6, 45342)), !=, NULL);
  r_assert_cmpint (r_rtc_session_description_set_originator_addr (sd,
        R_STR_WITH_SIZE_ARGS ("jdoe"), R_STR_WITH_SIZE_ARGS ("123456789"), 2,
        addr), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_session_description_set_session_name (sd,
        R_STR_WITH_SIZE_ARGS ("-")), ==, R_RTC_OK);
  r_assert_cmpptr ((trans = r_rtc_transport_info_new_full (R_STR_WITH_SIZE_ARGS ("audio"), addr, FALSE)), !=, NULL);
  r_socket_address_unref (addr);
  r_assert_cmpint (r_rtc_session_description_take_transport (sd, trans), ==, R_RTC_OK);
  r_assert_cmpptr ((mline = r_rtc_media_line_info_new (NULL, 0,
          R_RTC_DIR_NONE, R_RTC_MEDIA_AUDIO, R_RTC_PROTO_RTP,
          R_RTC_PROTO_FLAGS_AVPF)), !=, NULL);
  r_assert_cmpptr ((mline->trans = r_strdup (trans->id)), !=, NULL);
  r_assert_cmpptr ((mline->params = r_rtc_rtp_parameters_new (mline->mid, -1)), !=, NULL);
  r_assert_cmpint (r_rtc_rtp_parameters_add_codec_simple (mline->params, "PCMU", 0, 8000, 1), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_session_description_take_media_line (sd, mline), ==, R_RTC_OK);

  r_assert_cmpptr ((buf = r_rtc_session_description_to_sdp (sd, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_RTC_OK);
  r_assert_cmpbufsstr (buf, 0, -1, ==,
      "v=0\r\n"
      "o=jdoe 123456789 2 IN IP6 2001:db8::1\r\n"
      "s=-\r\n"
      "t=0 0\r\n"
      "m=audio 45342 RTP/AVPF 0\r\n"
      "c=IN IP6 2001:db8::1\r\n"
      "a=inactive\r\n"
      "a=rtpmap:0 PCMU/8000\r\n");
  r_buffer_unref (buf);

  r_rtc_session_description_unref (sd);
}
RTEST_END;

RTEST (rrtcsessiondescription, set_originator_and_connection_ipv6, RTEST_FAST)
{
  /* IPv6 RSocketAddresses must be accepted by the originator and
   * connection setters and rendered as "IN IP6 <literal>" in the
   * o= / c= lines.  Previously the v6 case was commented out as
   * FIXME and the setters returned R_RTC_INVAL for v6. */
  RRtcSessionDescription * sd;
  RSocketAddress * addr;
  ruint8 ip6[16] = { 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };

  r_assert_cmpptr ((sd = r_rtc_session_description_new (R_RTC_SIGNAL_OFFER)), !=, NULL);

  r_assert_cmpptr ((addr = r_socket_address_ipv6_new_from_bytes (ip6, 0)), !=, NULL);
  r_assert_cmpint (r_rtc_session_description_set_originator_addr (sd,
        R_STR_WITH_SIZE_ARGS ("jdoe"), R_STR_WITH_SIZE_ARGS ("123"), 1, addr),
      ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_session_description_set_connection_addr (sd, addr),
      ==, R_RTC_OK);
  r_socket_address_unref (addr);

  r_assert_cmpstr (sd->orig_addrtype, ==, "IP6");
  r_assert_cmpstr (sd->orig_addr, ==, "fe80::1");
  r_assert_cmpstr (sd->conn_addrtype, ==, "IP6");
  r_assert_cmpstr (sd->conn_addr, ==, "fe80::1");

  r_rtc_session_description_unref (sd);
}
RTEST_END;

#define R_TEST_RTC_SDP_HEAD   "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\n%st=0 0\r\n"
#define R_TEST_RTC_SDP_MEDIA  "m=audio 9 UDP/TLS/RTP/SAVPF 0\r\nc=IN IP4 0.0.0.0\r\na=mid:audio\r\na=rtcp-mux\r\n"

static RRtcSessionDescription *
r_test_rtc_session_description_new_with_connection (const rchar * conn)
{
  RRtcSessionDescription * sd;
  RRtcError err;
  RBuffer * buf;
  rchar * str;

  r_assert_cmpptr ((str = r_strprintf (R_TEST_RTC_SDP_HEAD R_TEST_RTC_SDP_MEDIA, conn)), !=, NULL);
  r_assert_cmpptr ((buf = r_buffer_new_take (str, r_strlen (str))), !=, NULL);
  r_assert_cmpptr ((sd = r_rtc_session_description_new_from_sdp (R_RTC_SIGNAL_OFFER, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_RTC_OK);
  r_buffer_unref (buf);
  return sd;
}

static void
r_test_rtc_session_description_assert_connection (RRtcSessionDescription * sd, const rchar * conn)
{
  RRtcError err;
  RBuffer * out;
  rchar * head;

  r_assert_cmpptr ((head = r_strprintf (R_TEST_RTC_SDP_HEAD, conn)), !=, NULL);
  r_assert_cmpptr ((out = r_rtc_session_description_to_sdp (sd, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_RTC_OK);
  r_assert_cmpbufmem (out, 0, r_strlen (head), ==, head, r_strlen (head));
  r_buffer_unref (out);
  r_free (head);
}

static const rchar * const r_test_rtc_connections[] = {
  "",
  "c=IN IP4 192.0.2.1\r\n",
  "c=IN IP4 host.example.com\r\n",
  "c=IN IP4 233.252.0.1/127\r\n",
  "c=IN IP4 233.252.0.1/127/3\r\n",
  "c=IN IP6 2001:db8::1\r\n",
  "c=IN IP6 ff00::db8:0:101/3\r\n",
};

RTEST_LOOP (rrtcsessiondescription, connection_from_sdp_to_sdp, RTEST_FAST, 0, R_N_ELEMENTS (r_test_rtc_connections))
{
  RRtcSessionDescription * sd;

  sd = r_test_rtc_session_description_new_with_connection (r_test_rtc_connections[__i]);
  r_test_rtc_session_description_assert_connection (sd, r_test_rtc_connections[__i]);
  r_rtc_session_description_unref (sd);
}
RTEST_END;

/* The connection of the session is for the media that have none of their own. */
static const struct {
  const rchar * session, * media;
  ruint16 port;
  const rchar * addr;
  rboolean sessionconn;
  const rchar * written;                /* for the media */
} r_test_rtc_media_connections[] = {
  { "", "", 4242, NULL, FALSE, "c=IN IP4 0.0.0.0\r\n" },
  { "c=IN IP4 192.0.2.1\r\n", "", 4242, NULL, TRUE, "" },
  { "c=IN IP4 192.0.2.1\r\n", "", 0, NULL, TRUE, "" },
  { "c=IN IP4 host.example.com\r\n", "", 4242, NULL, TRUE, "" },
  { "c=IN IP4 233.252.0.1/127\r\n", "", 4242, NULL, TRUE, "" },
  { "c=IN IP6 ff00::db8:0:101/3\r\n", "", 4242, NULL, TRUE, "" },
  { "", "c=IN IP4 192.0.2.2\r\n", 4242, "192.0.2.2:4242", FALSE, "c=IN IP4 192.0.2.2\r\n" },
  { "c=IN IP4 192.0.2.1\r\n", "c=IN IP4 192.0.2.2\r\n", 4242, "192.0.2.2:4242", FALSE, "c=IN IP4 192.0.2.2\r\n" },
  { "c=IN IP4 192.0.2.1\r\n", "c=IN IP4 host.example.com\r\n", 4242, NULL, FALSE, "c=IN IP4 0.0.0.0\r\n" },
  { "c=IN IP4 192.0.2.1\r\n", "c=IN IP4 192.0.2.2\r\nc=IN IP4 192.0.2.3\r\n", 4242, NULL, FALSE, "c=IN IP4 0.0.0.0\r\n" },
};

#define R_TEST_RTC_SDP_MLINE  "m=audio %u UDP/TLS/RTP/SAVPF 0\r\n%s"

static void
r_test_rtc_session_description_assert_media (RRtcSessionDescription * sd,
    const rchar * session, ruint16 port, const rchar * media)
{
  RRtcError err;
  RBuffer * out;
  rchar * str;

  r_assert_cmpptr ((str = r_strprintf (R_TEST_RTC_SDP_HEAD R_TEST_RTC_SDP_MLINE "a=", session, port, media)), !=, NULL);
  r_assert_cmpptr ((out = r_rtc_session_description_to_sdp (sd, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_RTC_OK);
  r_assert_cmpbufmem (out, 0, r_strlen (str), ==, str, r_strlen (str));
  r_buffer_unref (out);
  r_free (str);
}

static RRtcSessionDescription *
r_test_rtc_session_description_new_with_media (const rchar * session, ruint16 port, const rchar * media)
{
  RRtcSessionDescription * sd;
  RRtcError err;
  RBuffer * buf;
  rchar * str;

  r_assert_cmpptr ((str = r_strprintf (R_TEST_RTC_SDP_HEAD R_TEST_RTC_SDP_MLINE "a=mid:audio\r\na=rtcp-mux\r\n",
          session, port, media)), !=, NULL);
  r_assert_cmpptr ((buf = r_buffer_new_take (str, r_strlen (str))), !=, NULL);
  r_assert_cmpptr ((sd = r_rtc_session_description_new_from_sdp (R_RTC_SIGNAL_OFFER, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_RTC_OK);
  r_buffer_unref (buf);
  return sd;
}

RTEST_LOOP (rrtcsessiondescription, media_connection, RTEST_FAST, 0, R_N_ELEMENTS (r_test_rtc_media_connections))
{
  const rchar * session = r_test_rtc_media_connections[__i].session;
  const ruint16 port = r_test_rtc_media_connections[__i].port;
  RRtcSessionDescription * sd;
  RRtcTransportInfo * trans;
  rchar * str;

  sd = r_test_rtc_session_description_new_with_media (session, port, r_test_rtc_media_connections[__i].media);
  r_assert_cmpptr ((trans = r_rtc_session_description_get_transport (sd, "audio")), !=, NULL);
  r_assert_cmpint (trans->sessionconn, ==, r_test_rtc_media_connections[__i].sessionconn);
  r_assert_cmpuint (trans->port, ==, port);
  str = trans->addr != NULL ? r_socket_address_to_str (trans->addr) : NULL;
  r_assert_cmpstr (str, ==, r_test_rtc_media_connections[__i].addr);
  r_free (str);

  r_test_rtc_session_description_assert_media (sd, session, port, r_test_rtc_media_connections[__i].written);
  r_rtc_session_description_unref (sd);
}
RTEST_END;

RTEST (rrtcsessiondescription, media_connection_of_session_changes, RTEST_FAST)
{
  RRtcSessionDescription * sd;
  RRtcTransportInfo * trans;

  sd = r_test_rtc_session_description_new_with_media ("c=IN IP4 192.0.2.1\r\n", 4242, "");
  r_assert_cmpint (r_rtc_session_description_set_connection_full (sd,
        "IN", -1, "IP4", -1, "192.0.2.77", -1), ==, R_RTC_OK);
  r_test_rtc_session_description_assert_media (sd, "c=IN IP4 192.0.2.77\r\n", 4242, "");

  /* Without one the media needs its own */
  r_assert_cmpint (r_rtc_session_description_set_connection_full (sd, NULL, 0, NULL, 0, NULL, 0), ==, R_RTC_OK);
  r_test_rtc_session_description_assert_media (sd, "", 4242, "c=IN IP4 0.0.0.0\r\n");

  r_assert_cmpptr ((trans = r_rtc_session_description_get_transport (sd, "audio")), !=, NULL);
  r_assert_cmpptr ((trans->addr = r_socket_address_ipv4_new_from_string ("192.0.2.9", 5000)), !=, NULL);
  r_test_rtc_session_description_assert_media (sd, "", 5000, "c=IN IP4 192.0.2.9\r\n");
  r_rtc_session_description_unref (sd);
}
RTEST_END;

RTEST (rrtcsessiondescription, set_connection, RTEST_FAST)
{
  RRtcSessionDescription * sd;
  RSocketAddress * addr;
  RRtcError err;

  /* What was there before is replaced, also the TTL and the count */
  sd = r_test_rtc_session_description_new_with_connection ("c=IN IP4 233.252.0.1/127/3\r\n");
  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_from_string ("192.0.2.77", 4242)), !=, NULL);
  r_assert_cmpint (r_rtc_session_description_set_connection_addr (sd, addr), ==, R_RTC_OK);
  r_socket_address_unref (addr);
  r_test_rtc_session_description_assert_connection (sd, "c=IN IP4 192.0.2.77\r\n");

  r_assert_cmpint (r_rtc_session_description_set_connection_full (sd,
        "IN", -1, "IP4", -1, "233.252.0.9", -1), ==, R_RTC_OK);
  sd->conn_ttl = 63;
  sd->conn_addrcount = 2;
  r_test_rtc_session_description_assert_connection (sd, "c=IN IP4 233.252.0.9/63/2\r\n");

  /* An address of no known type */
  r_assert_cmpint (r_rtc_session_description_set_connection_full (sd,
        "IN", -1, NULL, 0, "192.0.2.77", -1), ==, R_RTC_OK);
  r_assert_cmpptr (r_rtc_session_description_to_sdp (sd, &err), ==, NULL);
  r_assert_cmpint (err, ==, R_RTC_INCOMPLETE);
  r_assert_cmpint (r_rtc_session_description_set_connection_full (sd,
        NULL, 0, "IP4", -1, "192.0.2.77", -1), ==, R_RTC_OK);
  r_assert_cmpptr (r_rtc_session_description_to_sdp (sd, &err), ==, NULL);
  r_assert_cmpint (err, ==, R_RTC_INCOMPLETE);

  /* And one of which there are none */
  r_assert_cmpint (r_rtc_session_description_set_connection_full (sd,
        "IN", -1, "IP4", -1, "192.0.2.77", -1), ==, R_RTC_OK);
  sd->conn_addrcount = 0;
  r_assert_cmpptr (r_rtc_session_description_to_sdp (sd, &err), ==, NULL);
  r_assert_cmpint (err, ==, R_RTC_INCOMPLETE);

  r_assert_cmpint (r_rtc_session_description_set_connection_full (sd, NULL, 0, NULL, 0, NULL, 0), ==, R_RTC_OK);
  r_assert_cmpuint (sd->conn_addrcount, ==, 0);
  r_test_rtc_session_description_assert_connection (sd, "");
  r_rtc_session_description_unref (sd);
}
RTEST_END;

/* The direction of the media is its own, or that of the session, or both ways. */
static const struct {
  const rchar * session, * media;
  RRtcDirection sdir, mdir;
  const rchar * written;
} r_test_rtc_directions[] = {
  { "", "",                             R_RTC_DIR_SEND_RECV, R_RTC_DIR_SEND_RECV, "a=sendrecv\r\n" },
  { "", "a=sendrecv\r\n",               R_RTC_DIR_SEND_RECV, R_RTC_DIR_SEND_RECV, "a=sendrecv\r\n" },
  { "", "a=sendonly\r\n",               R_RTC_DIR_SEND_RECV, R_RTC_DIR_SEND_ONLY, "a=sendonly\r\n" },
  { "", "a=recvonly\r\n",               R_RTC_DIR_SEND_RECV, R_RTC_DIR_RECV_ONLY, "a=recvonly\r\n" },
  { "", "a=inactive\r\n",               R_RTC_DIR_SEND_RECV, R_RTC_DIR_NONE,      "a=inactive\r\n" },
  { "a=sendrecv\r\n", "",               R_RTC_DIR_SEND_RECV, R_RTC_DIR_SEND_RECV, "a=sendrecv\r\n" },
  { "a=sendonly\r\n", "",               R_RTC_DIR_SEND_ONLY, R_RTC_DIR_SEND_ONLY, "a=sendonly\r\n" },
  { "a=recvonly\r\n", "",               R_RTC_DIR_RECV_ONLY, R_RTC_DIR_RECV_ONLY, "a=recvonly\r\n" },
  { "a=inactive\r\n", "",               R_RTC_DIR_NONE,      R_RTC_DIR_NONE,      "a=inactive\r\n" },
  { "a=inactive\r\n", "a=sendrecv\r\n", R_RTC_DIR_NONE,      R_RTC_DIR_SEND_RECV, "a=sendrecv\r\n" },
  { "a=sendonly\r\n", "a=inactive\r\n", R_RTC_DIR_SEND_ONLY, R_RTC_DIR_NONE,      "a=inactive\r\n" },
};

RTEST_LOOP (rrtcsessiondescription, direction, RTEST_FAST, 0, R_N_ELEMENTS (r_test_rtc_directions))
{
  RRtcSessionDescription * sd;
  RRtcMediaLineInfo * mline;
  RRtcError err;
  RBuffer * buf;
  rchar * str;

  r_assert_cmpptr ((str = r_strprintf (R_TEST_RTC_SDP_HEAD "%s"
          "m=audio 9 RTP/AVP 0\r\na=mid:a\r\n%s"
          "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=mid:d\r\n%s", "",
          r_test_rtc_directions[__i].session, r_test_rtc_directions[__i].media,
          r_test_rtc_directions[__i].media)), !=, NULL);
  r_assert_cmpptr ((buf = r_buffer_new_take (str, r_strlen (str))), !=, NULL);
  r_assert_cmpptr ((sd = r_rtc_session_description_new_from_sdp (R_RTC_SIGNAL_OFFER, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_RTC_OK);
  r_buffer_unref (buf);

  r_assert_cmpint (sd->dir, ==, r_test_rtc_directions[__i].sdir);
  r_assert_cmpptr ((mline = r_rtc_session_description_get_media_line (sd, "a", -1)), !=, NULL);
  r_assert_cmpint (mline->dir, ==, r_test_rtc_directions[__i].mdir);
  r_assert_cmpptr ((mline = r_rtc_session_description_get_media_line (sd, "d", -1)), !=, NULL);
  r_assert_cmpint (mline->dir, ==, r_test_rtc_directions[__i].mdir);

  r_assert_cmpptr ((str = r_strprintf (R_TEST_RTC_SDP_HEAD
          "m=audio 9 RTP/AVP 0\r\nc=IN IP4 0.0.0.0\r\na=mid:a\r\n%s"
          "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\na=mid:d\r\n"
          "a=sctp-port:5000\r\na=max-message-size:65536\r\n%s", "",
          r_test_rtc_directions[__i].written, r_test_rtc_directions[__i].written)), !=, NULL);
  r_assert_cmpptr ((buf = r_rtc_session_description_to_sdp (sd, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_RTC_OK);
  r_assert_cmpbufmem (buf, 0, -1, ==, str, r_strlen (str));
  r_buffer_unref (buf);
  r_free (str);
  r_rtc_session_description_unref (sd);
}
RTEST_END;

#define R_TEST_RTC_FINGERPRINT  "sha-256 DC:1A:C4:76:1E:FF:22:64:75:B8:66:87:F2:BC:D3:17:F5:04:6F:F8:D4:C6:01:36:F5:49:E6:4F:D5:BC:E9:49"

static const struct {
  const rchar * session, * media;
  RMsgDigestType md;
  const rchar * fingerprint, * more;
} r_test_rtc_fingerprints[] = {
  { "a=fingerprint:sha-1 01\r\na=fingerprint:sha-256 02\r\n", "", R_MSG_DIGEST_TYPE_SHA256, "02", NULL },
  { "a=fingerprint:sha-256 01\r\na=fingerprint:sha-1 02\r\n", "", R_MSG_DIGEST_TYPE_SHA256, "01", NULL },
  { "a=fingerprint:sha-1 01\r\na=fingerprint:SHA-512 02\r\na=fingerprint:sha-384 03\r\n", "", R_MSG_DIGEST_TYPE_SHA512, "02", NULL },
  { "a=fingerprint:sha-256 01\r\na=fingerprint:sha-256 02\r\n", "", R_MSG_DIGEST_TYPE_SHA256, "01", "02" },
  { "a=fingerprint:sha-256 01\r\na=fingerprint:sha-512 02\r\na=fingerprint:sha-256 03\r\n"
    "a=fingerprint:sha-512 04\r\na=fingerprint:md5 05\r\na=fingerprint:sha-512 06\r\n", "", R_MSG_DIGEST_TYPE_SHA512, "02", "04 06" },
  /* One of the media is instead of what the session has */
  { "a=fingerprint:sha-512 01\r\n", "a=fingerprint:sha-1 02\r\na=fingerprint:sha-256 03\r\n", R_MSG_DIGEST_TYPE_SHA256, "03", NULL },
  { "a=fingerprint:sha-512 01\r\n", "a=fingerprint:md5 02\r\n", R_MSG_DIGEST_TYPE_NONE, NULL, NULL },
  { "a=fingerprint:md5 01\r\na=fingerprint:sha-1 02\r\na=fingerprint:md2 03\r\n", "", R_MSG_DIGEST_TYPE_SHA1, "02", NULL },
  { "a=fingerprint:foobar 01\r\na=fingerprint:sha-1 02\r\na=fingerprint:sha-512\r\n", "", R_MSG_DIGEST_TYPE_SHA1, "02", NULL },
  { "a=fingerprint:foobar 01\r\na=fingerprint:shake256 02\r\n", "", R_MSG_DIGEST_TYPE_NONE, NULL, NULL },
  { "", "", R_MSG_DIGEST_TYPE_NONE, NULL, NULL },
};

RTEST_LOOP (rrtcsessiondescription, from_sdp_fingerprints, RTEST_FAST, 0, R_N_ELEMENTS (r_test_rtc_fingerprints))
{
  RRtcSessionDescription * sd;
  RRtcTransportInfo * trans;
  RRtcError err;
  RBuffer * buf;
  rchar * str, * joined, ** more[2];
  rsize i;

  r_assert_cmpptr ((str = r_strprintf ("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n%s"
          "m=audio 9 UDP/TLS/RTP/SAVP 0\r\na=mid:a\r\na=setup:active\r\n%s",
          r_test_rtc_fingerprints[__i].session, r_test_rtc_fingerprints[__i].media)), !=, NULL);
  r_assert_cmpptr ((buf = r_buffer_new_dup (str, r_strlen (str))), !=, NULL);
  r_assert_cmpptr ((sd = r_rtc_session_description_new_from_sdp (R_RTC_SIGNAL_ANSWER, buf, &err)), !=, NULL);
  r_assert_cmpptr ((trans = r_rtc_session_description_get_transport (sd, "a")), !=, NULL);
  more[0] = trans->rtp.dtls.more;
  more[1] = trans->rtcp.dtls.more;
  r_assert_cmpint (trans->rtp.dtls.role, ==, R_RTC_ROLE_CLIENT);
  r_assert_cmpint (trans->rtp.dtls.md, ==, r_test_rtc_fingerprints[__i].md);
  r_assert_cmpstr (trans->rtp.dtls.fingerprint, ==, r_test_rtc_fingerprints[__i].fingerprint);
  r_assert_cmpint (trans->rtcp.dtls.md, ==, r_test_rtc_fingerprints[__i].md);
  r_assert_cmpstr (trans->rtcp.dtls.fingerprint, ==, r_test_rtc_fingerprints[__i].fingerprint);
  for (i = 0; i < R_N_ELEMENTS (more); i++) {
    joined = more[i] != NULL ? r_strv_join (more[i], " ") : NULL;
    r_assert_cmpstr (joined, ==, r_test_rtc_fingerprints[__i].more);
    r_free (joined);
  }
  r_rtc_session_description_unref (sd);
  r_buffer_unref (buf);
  r_free (str);
}
RTEST_END;

/* RFC 8122 section 5: in upper case, whatever they were given in. */
RTEST (rrtcsessiondescription, to_sdp_fingerprints, RTEST_FAST)
{
  static const rchar sdp[] = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n"
    "m=audio 9 UDP/TLS/RTP/SAVP 0\r\na=mid:a\r\na=setup:active\r\n"
    "a=fingerprint:sha-256 ab:01\r\na=fingerprint:sha-256 cd:02\r\na=fingerprint:sha-256 EF:03\r\n";
  static const rchar * const written[] = {
    "a=fingerprint:sha-256 AB:01\r\n", "a=fingerprint:sha-256 CD:02\r\n", "a=fingerprint:sha-256 EF:03\r\n"
  };
  RRtcSessionDescription * sd;
  RRtcError err;
  RBuffer * buf;
  rchar * str;
  rsize i, size;

  r_assert_cmpptr ((buf = r_buffer_new_dup (sdp, r_strlen (sdp))), !=, NULL);
  r_assert_cmpptr ((sd = r_rtc_session_description_new_from_sdp (R_RTC_SIGNAL_ANSWER, buf, &err)), !=, NULL);
  r_buffer_unref (buf);
  r_assert_cmpptr ((buf = r_rtc_session_description_to_sdp (sd, &err)), !=, NULL);
  r_assert_cmpptr ((str = r_buffer_extract_dup_all (buf, &size)), !=, NULL);
  for (i = 0; i < R_N_ELEMENTS (written); i++)
    r_assert_cmpptr (r_str_ptr_of_str (str, size, written[i], -1), !=, NULL);
  r_free (str);
  r_buffer_unref (buf);
  r_rtc_session_description_unref (sd);
}
RTEST_END;

#define R_TEST_RTC_TLS_ID       "abc3de65cddef001be82"

static const struct {
  const rchar * id;
  rssize size;
  RRtcError err;
} r_test_rtc_tls_ids[] = {
  { R_TEST_RTC_TLS_ID, -1, R_RTC_OK },
  { R_TEST_RTC_TLS_ID " and more", 20, R_RTC_OK },
  { "+/-_AZaz0123456789+/-_", -1, R_RTC_OK },
  { NULL, 0, R_RTC_OK },
  { R_TEST_RTC_TLS_ID, 19, R_RTC_INVAL },
  { "", -1, R_RTC_INVAL },
  { "abc3de65cddef001be8=", -1, R_RTC_INVAL },
  { "abc3de65cddef001be8 ", -1, R_RTC_INVAL },
  { "abc3de65cddef001be8\xe5", -1, R_RTC_INVAL },
};

/* What isn't one leaves it as it was. */
RTEST_LOOP (rrtcsessiondescription, set_tls_id, RTEST_FAST, 0, R_N_ELEMENTS (r_test_rtc_tls_ids))
{
  static const rchar before[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  RRtcTransportInfo * trans;
  rchar * want;

  r_assert_cmpptr ((trans = r_rtc_transport_info_new_full ("audio", -1, NULL, FALSE)), !=, NULL);
  r_assert_cmpint (r_rtc_transport_set_tls_id (trans, before, -1), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_transport_set_tls_id (trans, r_test_rtc_tls_ids[__i].id,
        r_test_rtc_tls_ids[__i].size), ==, r_test_rtc_tls_ids[__i].err);
  want = r_test_rtc_tls_ids[__i].err != R_RTC_OK ? r_strdup (before) :
    r_strdup_size (r_test_rtc_tls_ids[__i].id, r_test_rtc_tls_ids[__i].size);
  r_assert_cmpstr (trans->rtp.dtls.tlsid, ==, want);
  r_assert_cmpstr (trans->rtcp.dtls.tlsid, ==, want);
  r_free (want);
  r_rtc_transport_info_unref (trans);
}
RTEST_END;

RTEST (rrtcsessiondescription, set_tls_id_size, RTEST_FAST)
{
  RRtcTransportInfo * trans;
  rchar id[256];

  r_memset (id, 'x', sizeof (id));
  r_assert_cmpptr ((trans = r_rtc_transport_info_new ("audio", -1)), !=, NULL);
  r_assert_cmpint (r_rtc_transport_set_tls_id (trans, id, 255), ==, R_RTC_OK);
  r_assert_cmpuint (r_strlen (trans->rtp.dtls.tlsid), ==, 255);
  r_assert_cmpint (r_rtc_transport_set_tls_id (trans, id, 256), ==, R_RTC_INVAL);
  r_rtc_transport_info_unref (trans);
}
RTEST_END;

static rboolean
r_test_rtc_no_random (ruint64 * out, rpointer user)
{
  (void) out;
  (void) user;
  return FALSE;
}

RTEST (rrtcsessiondescription, set_tls_id_random, RTEST_FAST)
{
  RRtcTransportInfo * trans;
  RPrng * prng, * dead;
  rchar * first;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((dead = r_prng_new_custom (r_test_rtc_no_random, NULL, NULL)), !=, NULL);
  r_assert_cmpptr ((trans = r_rtc_transport_info_new ("audio", -1)), !=, NULL);
  r_assert_cmpint (r_rtc_transport_set_tls_id_random (trans, prng), ==, R_RTC_OK);
  r_assert_cmpptr ((first = r_strdup (trans->rtp.dtls.tlsid)), !=, NULL);
  r_assert_cmpuint (r_strlen (first), ==, 24);

  r_assert_cmpint (r_rtc_transport_set_tls_id_random (trans, NULL), ==, R_RTC_INVAL);
  r_assert_cmpint (r_rtc_transport_set_tls_id_random (trans, dead), ==, R_RTC_INCOMPLETE);
  r_assert_cmpstr (trans->rtp.dtls.tlsid, ==, first);
  r_assert_cmpint (r_rtc_transport_set_tls_id_random (trans, prng), ==, R_RTC_OK);
  r_assert_cmpstr (trans->rtp.dtls.tlsid, !=, first);

  r_free (first);
  r_rtc_transport_info_unref (trans);
  r_prng_unref (dead);
  r_prng_unref (prng);
}
RTEST_END;

static const struct {
  const rchar * group, * mux;
} r_test_rtc_tls_id_lines[] = {
  { "", "" }, { "", "a=rtcp-mux\r\n" }, { "a=group:BUNDLE a b\r\n", "a=rtcp-mux\r\n" },
};

/* It is for RTCP as well if that has a transport of its own, and for all of a bundle. */
RTEST_LOOP (rrtcsessiondescription, from_sdp_tls_id, RTEST_FAST, 0, R_N_ELEMENTS (r_test_rtc_tls_id_lines))
{
  RRtcSessionDescription * sd;
  RRtcTransportInfo * trans;
  RRtcMediaLineInfo * mline;
  RRtcError err;
  RBuffer * buf;
  rchar * str;
  const rboolean bundled = *r_test_rtc_tls_id_lines[__i].group != 0;

  r_assert_cmpptr ((str = r_strprintf ("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n%s"
          "m=audio 9 UDP/TLS/RTP/SAVP 0\r\na=mid:a\r\n%sa=setup:active\r\na=fingerprint:" R_TEST_RTC_FINGERPRINT "\r\n"
          "a=tls-id:" R_TEST_RTC_TLS_ID "\r\n"
          "m=audio 9 UDP/TLS/RTP/SAVP 0\r\na=mid:b\r\n%sa=setup:active\r\na=fingerprint:" R_TEST_RTC_FINGERPRINT "\r\n",
          r_test_rtc_tls_id_lines[__i].group, r_test_rtc_tls_id_lines[__i].mux, r_test_rtc_tls_id_lines[__i].mux)), !=, NULL);
  r_assert_cmpptr ((buf = r_buffer_new_take (str, r_strlen (str))), !=, NULL);
  r_assert_cmpptr ((sd = r_rtc_session_description_new_from_sdp (R_RTC_SIGNAL_ANSWER, buf, &err)), !=, NULL);

  r_assert_cmpptr ((mline = r_rtc_session_description_get_media_line (sd, "a", -1)), !=, NULL);
  r_assert_cmpptr ((trans = r_rtc_session_description_get_transport (sd, mline->trans)), !=, NULL);
  r_assert_cmpstr (trans->rtp.dtls.tlsid, ==, R_TEST_RTC_TLS_ID);
  r_assert_cmpstr (trans->rtcp.dtls.tlsid, ==, *r_test_rtc_tls_id_lines[__i].mux != 0 ? NULL : R_TEST_RTC_TLS_ID);
  r_assert_cmpptr ((mline = r_rtc_session_description_get_media_line (sd, "b", -1)), !=, NULL);
  r_assert_cmpptr ((trans = r_rtc_session_description_get_transport (sd, mline->trans)), !=, NULL);
  r_assert_cmpstr (trans->rtp.dtls.tlsid, ==, bundled ? R_TEST_RTC_TLS_ID : NULL);

  r_rtc_session_description_unref (sd);
  r_buffer_unref (buf);
}
RTEST_END;

/* What becomes of a description that is read and written, after its s= line. */
static const struct {
  const rchar * sdp, * written;
} r_test_rtc_rewritten[] = {
  { "t=0 0\r\na=fingerprint:" R_TEST_RTC_FINGERPRINT "\r\na=setup:active\r\n"
    "m=audio 9 UDP/TLS/RTP/SAVP 0\r\na=mid:a\r\n"
    "m=audio 9 UDP/TLS/RTP/SAVP 0\r\na=mid:b\r\n",
    "t=0 0\r\n"
    "m=audio 9 UDP/TLS/RTP/SAVP 0\r\nc=IN IP4 0.0.0.0\r\na=fingerprint:" R_TEST_RTC_FINGERPRINT "\r\na=setup:active\r\na=mid:a\r\na=sendrecv\r\n"
    "m=audio 9 UDP/TLS/RTP/SAVP 0\r\nc=IN IP4 0.0.0.0\r\na=fingerprint:" R_TEST_RTC_FINGERPRINT "\r\na=setup:active\r\na=mid:b\r\na=sendrecv\r\n" },
  /* The session can't have a=tls-id, nor can media without DTLS */
  { "t=0 0\r\na=tls-id:" R_TEST_RTC_TLS_ID "\r\n"
    "m=audio 9 UDP/TLS/RTP/SAVP 0\r\na=mid:a\r\na=tls-id:" R_TEST_RTC_TLS_ID "\r\na=setup:active\r\na=fingerprint:" R_TEST_RTC_FINGERPRINT "\r\n"
    "m=audio 9 UDP/TLS/RTP/SAVP 0\r\na=mid:b\r\na=tls-id:short\r\na=setup:active\r\na=fingerprint:" R_TEST_RTC_FINGERPRINT "\r\n"
    "m=audio 9 UDP/TLS/RTP/SAVP 0\r\na=mid:c\r\na=setup:active\r\na=fingerprint:" R_TEST_RTC_FINGERPRINT "\r\n"
    "m=audio 9 RTP/AVP 0\r\na=mid:d\r\na=tls-id:" R_TEST_RTC_TLS_ID "\r\n",
    "t=0 0\r\n"
    "m=audio 9 UDP/TLS/RTP/SAVP 0\r\nc=IN IP4 0.0.0.0\r\na=fingerprint:" R_TEST_RTC_FINGERPRINT "\r\na=setup:active\r\na=tls-id:" R_TEST_RTC_TLS_ID "\r\na=mid:a\r\na=sendrecv\r\n"
    "m=audio 9 UDP/TLS/RTP/SAVP 0\r\nc=IN IP4 0.0.0.0\r\na=fingerprint:" R_TEST_RTC_FINGERPRINT "\r\na=setup:active\r\na=mid:b\r\na=sendrecv\r\n"
    "m=audio 9 UDP/TLS/RTP/SAVP 0\r\nc=IN IP4 0.0.0.0\r\na=fingerprint:" R_TEST_RTC_FINGERPRINT "\r\na=setup:active\r\na=mid:c\r\na=sendrecv\r\n"
    "m=audio 9 RTP/AVP 0\r\nc=IN IP4 0.0.0.0\r\na=mid:d\r\na=sendrecv\r\n" },
  /* Nor can what has no fingerprint that could be used */
  { "t=0 0\r\nm=audio 9 UDP/TLS/RTP/SAVP 0\r\na=mid:a\r\na=tls-id:" R_TEST_RTC_TLS_ID "\r\na=setup:active\r\na=fingerprint:md5 01\r\n",
    "t=0 0\r\nm=audio 9 UDP/TLS/RTP/SAVP 0\r\nc=IN IP4 0.0.0.0\r\na=mid:a\r\na=sendrecv\r\n" },
  { "t=0 0\r\nm=audio 9 RTP/AVP 0\r\na=mid:a\r\na=rtcp-mux\r\na=rtcp-mux-only\r\na=rtcp-rsize\r\n",
    "t=0 0\r\nm=audio 9 RTP/AVP 0\r\nc=IN IP4 0.0.0.0\r\na=mid:a\r\na=sendrecv\r\n"
    "a=rtcp-mux\r\na=rtcp-mux-only\r\na=rtcp-rsize\r\n" },
  { "t=0 0\r\na=ice-lite\r\nm=audio 9 RTP/AVP 0\r\na=mid:a\r\nm=audio 9 RTP/AVP 8\r\na=mid:b\r\n",
    "t=0 0\r\na=ice-lite\r\nm=audio 9 RTP/AVP 0\r\nc=IN IP4 0.0.0.0\r\na=mid:a\r\na=sendrecv\r\n"
    "m=audio 9 RTP/AVP 8\r\nc=IN IP4 0.0.0.0\r\na=mid:b\r\na=sendrecv\r\n" },
  { "t=0 0\r\nm=audio 9 RTP/AVP 0\r\na=mid:a\r\nm=audio 9 RTP/AVP 8\r\na=mid:b\r\na=ice-lite\r\n",
    "t=0 0\r\na=ice-lite\r\nm=audio 9 RTP/AVP 0\r\nc=IN IP4 0.0.0.0\r\na=mid:a\r\na=sendrecv\r\n"
    "m=audio 9 RTP/AVP 8\r\nc=IN IP4 0.0.0.0\r\na=mid:b\r\na=sendrecv\r\n" },
  { "t=3034423619 3042462419\r\nm=audio 9 RTP/AVP 0\r\na=mid:a\r\n",
    "t=3034423619 3042462419\r\nm=audio 9 RTP/AVP 0\r\nc=IN IP4 0.0.0.0\r\na=mid:a\r\na=sendrecv\r\n" },
  /* Without a=mid, and twice the same but for the connection */
  { "t=0 0\r\nm=audio 4242 RTP/AVP 0\r\nc=IN IP4 192.0.2.1\r\nm=audio 4242 RTP/AVP 0\r\nc=IN IP4 192.0.2.2\r\n",
    "t=0 0\r\nm=audio 4242 RTP/AVP 0\r\nc=IN IP4 192.0.2.1\r\na=sendrecv\r\n"
    "m=audio 4242 RTP/AVP 0\r\nc=IN IP4 192.0.2.2\r\na=sendrecv\r\n" },
  /* Media only within a bundle has no transport attributes and is not the first of the group */
  { "t=0 0\r\na=group:BUNDLE b a\r\n"
    "m=audio 0 RTP/AVP 0\r\na=mid:a\r\na=bundle-only\r\n"
    "m=audio 4242 RTP/AVP 8\r\na=mid:b\r\na=ice-ufrag:u\r\na=ice-pwd:p\r\n",
    "t=0 0\r\na=group:BUNDLE b a\r\n"
    "m=audio 0 RTP/AVP 0\r\nc=IN IP4 0.0.0.0\r\na=mid:a\r\na=bundle-only\r\na=sendrecv\r\n"
    "m=audio 4242 RTP/AVP 8\r\nc=IN IP4 0.0.0.0\r\na=ice-ufrag:u\r\na=ice-pwd:p\r\na=mid:b\r\na=sendrecv\r\n" },
  /* The first of the group is disabled */
  { "t=0 0\r\na=group:BUNDLE a b c\r\n"
    "m=audio 0 RTP/AVP 0\r\na=mid:a\r\n"
    "m=audio 4242 RTP/AVP 8\r\na=mid:b\r\n"
    "m=audio 4242 RTP/AVP 9\r\na=mid:c\r\n",
    "t=0 0\r\na=group:BUNDLE b c\r\n"
    "m=audio 0 RTP/AVP 0\r\nc=IN IP4 0.0.0.0\r\na=mid:a\r\na=sendrecv\r\n"
    "m=audio 4242 RTP/AVP 8\r\nc=IN IP4 0.0.0.0\r\na=mid:b\r\na=sendrecv\r\n"
    "m=audio 4242 RTP/AVP 9\r\nc=IN IP4 0.0.0.0\r\na=mid:c\r\na=sendrecv\r\n" },
  /* And all of it, or none has a port */
  { "t=0 0\r\na=group:BUNDLE a b\r\n"
    "m=audio 0 RTP/AVP 0\r\na=mid:a\r\n"
    "m=audio 0 RTP/AVP 8\r\na=mid:b\r\na=bundle-only\r\n",
    "t=0 0\r\n"
    "m=audio 0 RTP/AVP 0\r\nc=IN IP4 0.0.0.0\r\na=mid:a\r\na=sendrecv\r\n"
    "m=audio 0 RTP/AVP 8\r\nc=IN IP4 0.0.0.0\r\na=mid:b\r\na=sendrecv\r\n" },
  /* The first of the group isn't the first in the description, or there is none such */
  { "t=0 0\r\na=group:BUNDLE b a\r\n"
    "m=audio 4242 RTP/AVP 0\r\na=mid:a\r\nm=audio 4242 RTP/AVP 8\r\na=mid:b\r\n",
    "t=0 0\r\na=group:BUNDLE b a\r\n"
    "m=audio 4242 RTP/AVP 0\r\nc=IN IP4 0.0.0.0\r\na=mid:a\r\na=sendrecv\r\n"
    "m=audio 4242 RTP/AVP 8\r\nc=IN IP4 0.0.0.0\r\na=mid:b\r\na=sendrecv\r\n" },
  { "t=0 0\r\na=group:BUNDLE x a\r\nm=audio 4242 RTP/AVP 0\r\na=mid:a\r\n",
    "t=0 0\r\na=group:BUNDLE a\r\nm=audio 4242 RTP/AVP 0\r\nc=IN IP4 0.0.0.0\r\na=mid:a\r\na=sendrecv\r\n" },
};

RTEST_LOOP (rrtcsessiondescription, rewritten, RTEST_FAST, 0, R_N_ELEMENTS (r_test_rtc_rewritten))
{
  static const rchar head[] = "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\n";
  RRtcSessionDescription * sd;
  RRtcError err;
  RBuffer * buf;
  rchar * str;

  r_assert_cmpptr ((str = r_strprintf ("%s%s", head, r_test_rtc_rewritten[__i].sdp)), !=, NULL);
  r_assert_cmpptr ((buf = r_buffer_new_take (str, r_strlen (str))), !=, NULL);
  r_assert_cmpptr ((sd = r_rtc_session_description_new_from_sdp (R_RTC_SIGNAL_OFFER, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_RTC_OK);
  r_buffer_unref (buf);

  r_assert_cmpptr ((str = r_strprintf ("%s%s", head, r_test_rtc_rewritten[__i].written)), !=, NULL);
  r_assert_cmpptr ((buf = r_rtc_session_description_to_sdp (sd, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_RTC_OK);
  r_assert_cmpbufmem (buf, 0, -1, ==, str, r_strlen (str));
  r_buffer_unref (buf);
  r_free (str);
  r_rtc_session_description_unref (sd);
}
RTEST_END;

/* What isn't known of a media line is kept as the text it was. */
static const struct {
  const rchar * media;
  RRtcMediaType type;
  RRtcProtocol proto;
  const rchar * typestr, * protostr, * fmt[3];
} r_test_rtc_unknown_media[] = {
  { "m=image 4242 udptl t38\r\nc=IN IP4 192.0.2.2\r\na=mid:a\r\na=sendrecv\r\n",
    R_RTC_MEDIA_UNKNOWN, R_RTC_PROTO_NONE, "image", "udptl", { "t38", NULL } },
  { "m=image 0 udptl t38\r\nc=IN IP4 192.0.2.2\r\na=mid:a\r\na=inactive\r\n",
    R_RTC_MEDIA_UNKNOWN, R_RTC_PROTO_NONE, "image", "udptl", { "t38", NULL } },
  { "m=image 0 udptl t38\r\nc=IN IP4 0.0.0.0\r\na=mid:a\r\na=inactive\r\n",
    R_RTC_MEDIA_UNKNOWN, R_RTC_PROTO_NONE, "image", "udptl", { "t38", NULL } },
  { "m=audio 4242 udp L16 mpeg\r\nc=IN IP4 192.0.2.2\r\na=mid:a\r\na=recvonly\r\n",
    R_RTC_MEDIA_AUDIO, R_RTC_PROTO_NONE, "audio", "udp", { "L16", "mpeg", NULL } },
  { "m=message 2855 TCP/MSRP *\r\nc=IN IP6 2001:db8::1\r\na=mid:a\r\na=sendrecv\r\n",
    R_RTC_MEDIA_UNKNOWN, R_RTC_PROTO_NONE, "message", "TCP/MSRP", { "*", NULL } },
  { "m=image 4242 UDP/TLS/RTP/SAVPF 0 8\r\nc=IN IP4 192.0.2.2\r\na=mid:a\r\na=sendonly\r\n",
    R_RTC_MEDIA_UNKNOWN, R_RTC_PROTO_RTP, "image", "UDP/TLS/RTP/SAVPF", { "0", "8", NULL } },
  { "m=audio 4242 RTP/AVP 200\r\nc=IN IP4 192.0.2.2\r\na=mid:a\r\na=sendrecv\r\n",
    R_RTC_MEDIA_AUDIO, R_RTC_PROTO_RTP, "audio", "RTP/AVP", { "200", NULL } },
  { "m=application 4242 UDP/DTLS/SCTP bfcp\r\nc=IN IP4 192.0.2.2\r\na=mid:a\r\n"
    "a=sctp-port:5000\r\na=max-message-size:65536\r\na=sendrecv\r\n",
    R_RTC_MEDIA_APPLICATION, R_RTC_PROTO_SCTP, "application", "UDP/DTLS/SCTP", { "bfcp", NULL } },
};

RTEST_LOOP (rrtcsessiondescription, unknown_media, RTEST_FAST, 0, R_N_ELEMENTS (r_test_rtc_unknown_media))
{
  RRtcSessionDescription * sd;
  RRtcMediaLineInfo * mline;
  RRtcError err;
  RBuffer * buf;
  rchar * str;
  rsize i;

  r_assert_cmpptr ((str = r_strprintf (R_TEST_RTC_SDP_HEAD "%s", "",
          r_test_rtc_unknown_media[__i].media)), !=, NULL);
  r_assert_cmpptr ((buf = r_buffer_new_dup (str, r_strlen (str))), !=, NULL);
  r_assert_cmpptr ((sd = r_rtc_session_description_new_from_sdp (R_RTC_SIGNAL_OFFER, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_RTC_OK);
  r_buffer_unref (buf);

  r_assert_cmpptr ((mline = r_rtc_session_description_get_media_line (sd, "a", -1)), !=, NULL);
  r_assert_cmpint (mline->type, ==, r_test_rtc_unknown_media[__i].type);
  r_assert_cmpint (mline->proto, ==, r_test_rtc_unknown_media[__i].proto);
  r_assert_cmpstr (mline->typestr, ==, r_test_rtc_unknown_media[__i].typestr);
  r_assert_cmpstr (mline->protostr, ==, r_test_rtc_unknown_media[__i].protostr);
  for (i = 0; r_test_rtc_unknown_media[__i].fmt[i] != NULL; i++)
    r_assert_cmpstr (r_ptr_array_get (&mline->fmt, i), ==, r_test_rtc_unknown_media[__i].fmt[i]);
  r_assert_cmpuint (r_ptr_array_size (&mline->fmt), ==, i);

  r_assert_cmpptr ((buf = r_rtc_session_description_to_sdp (sd, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_RTC_OK);
  r_assert_cmpbufmem (buf, 0, -1, ==, str, r_strlen (str));
  r_buffer_unref (buf);
  r_free (str);
  r_rtc_session_description_unref (sd);
}
RTEST_END;

/* The protocol is written as it was given. */
static const struct {
  const rchar * media, * proto, * fmt;
  const rchar * plain;                  /* without what was given */
} r_test_rtc_protocols[] = {
  { "audio", "RTP/AVP", "0",            "RTP/AVP" },
  { "audio", "RTP/AVPF", "0",           "RTP/AVPF" },
  { "audio", "RTP/SAVP", "0",           "UDP/TLS/RTP/SAVP" },
  { "audio", "RTP/SAVPF", "0",          "UDP/TLS/RTP/SAVPF" },
  { "audio", "TCP/DTLS/RTP/SAVP", "0",  "UDP/TLS/RTP/SAVP" },
  { "audio", "TCP/DTLS/RTP/SAVPF", "0", "UDP/TLS/RTP/SAVPF" },
  { "audio", "UDP/TLS/RTP/SAVPF", "0",  "UDP/TLS/RTP/SAVPF" },
  { "application", "UDP/DTLS/SCTP", "webrtc-datachannel", "UDP/DTLS/SCTP" },
  { "application", "TCP/DTLS/SCTP", "webrtc-datachannel", "UDP/DTLS/SCTP" },
  { "application", "DTLS/SCTP", "webrtc-datachannel",     "UDP/DTLS/SCTP" },
  { "application", "DTLS/SCTP", "5000",                   "UDP/DTLS/SCTP" },
};

static void
r_test_rtc_session_description_assert_mline (RRtcSessionDescription * sd,
    const rchar * media, const rchar * proto, const rchar * fmt)
{
  RRtcError err;
  RBuffer * out;
  rchar * str;

  r_assert_cmpptr ((str = r_strprintf (R_TEST_RTC_SDP_HEAD "m=%s 9 %s %s\r\n", "", media, proto, fmt)), !=, NULL);
  r_assert_cmpptr ((out = r_rtc_session_description_to_sdp (sd, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_RTC_OK);
  r_assert_cmpbufmem (out, 0, r_strlen (str), ==, str, r_strlen (str));
  r_buffer_unref (out);
  r_free (str);
}

RTEST_LOOP (rrtcsessiondescription, protocol_as_given, RTEST_FAST, 0, R_N_ELEMENTS (r_test_rtc_protocols))
{
  const rchar * media = r_test_rtc_protocols[__i].media;
  const rchar * fmt = r_test_rtc_protocols[__i].fmt;
  RRtcSessionDescription * sd;
  RRtcMediaLineInfo * mline;
  RRtcError err;
  RBuffer * buf;
  rchar * str;

  r_assert_cmpptr ((str = r_strprintf (R_TEST_RTC_SDP_HEAD "m=%s 9 %s %s\r\na=mid:a\r\n", "",
          media, r_test_rtc_protocols[__i].proto, fmt)), !=, NULL);
  r_assert_cmpptr ((buf = r_buffer_new_take (str, r_strlen (str))), !=, NULL);
  r_assert_cmpptr ((sd = r_rtc_session_description_new_from_sdp (R_RTC_SIGNAL_OFFER, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_RTC_OK);
  r_buffer_unref (buf);
  r_test_rtc_session_description_assert_mline (sd, media, r_test_rtc_protocols[__i].proto, fmt);

  r_assert_cmpptr ((mline = r_rtc_session_description_get_media_line (sd, "a", -1)), !=, NULL);
  r_free (mline->protostr);
  mline->protostr = NULL;
  r_test_rtc_session_description_assert_mline (sd, media, r_test_rtc_protocols[__i].plain, fmt);
  r_rtc_session_description_unref (sd);
}
RTEST_END;

RTEST (rrtcsessiondescription, protocol_changed, RTEST_FAST)
{
  RRtcSessionDescription * sd;
  RRtcMediaLineInfo * mline;

  sd = r_test_rtc_session_description_new_with_connection ("");
  r_assert_cmpptr ((mline = r_rtc_session_description_get_media_line (sd, "audio", -1)), !=, NULL);
  r_test_rtc_session_description_assert_mline (sd, "audio", "UDP/TLS/RTP/SAVPF", "0");
  mline->protoflags = R_RTC_PROTO_FLAGS_AVPF;
  r_test_rtc_session_description_assert_mline (sd, "audio", "RTP/AVPF", "0");
  mline->proto = R_RTC_PROTO_SCTP;
  mline->protoflags = R_RTC_PROTO_FLAG_NONE;
  r_ptr_array_clear (&mline->fmt);
  r_test_rtc_session_description_assert_mline (sd, "audio", "UDP/DTLS/SCTP", "webrtc-datachannel");
  r_rtc_session_description_unref (sd);
}
RTEST_END;

/* An answer has a media line for each one of the offer, with port 0 where it isn't wanted. */
RTEST (rrtcsessiondescription, refuse_media, RTEST_FAST)
{
  static const rchar offer[] =
    "v=0\r\no=- 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n"
    "m=audio 4242 RTP/AVP 0 8\r\na=mid:a\r\n"
    "m=image 4244 udptl t38\r\na=mid:i\r\na=T38FaxVersion:0\r\n"
    "m=application 4246 UDP/DTLS/SCTP webrtc-datachannel\r\na=mid:d\r\n";
  RRtcSessionDescription * sd, * answer;
  RRtcMediaLineInfo * mline, * refused;
  RRtcTransportInfo * trans;
  RRtcError err;
  RBuffer * buf;
  rsize i;

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (offer))), !=, NULL);
  r_assert_cmpptr ((sd = r_rtc_session_description_new_from_sdp (R_RTC_SIGNAL_OFFER, buf, &err)), !=, NULL);
  r_buffer_unref (buf);

  r_assert_cmpptr ((answer = r_rtc_session_description_new (R_RTC_SIGNAL_ANSWER)), !=, NULL);
  r_assert_cmpint (r_rtc_session_description_set_originator_full (answer,
        "-", -1, "7", -1, 1, "IN", -1, "IP4", -1, "192.0.2.9", -1), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_session_description_set_session_name (answer, "-", -1), ==, R_RTC_OK);

  for (i = 0; i < r_rtc_session_description_media_line_count (sd); i++) {
    mline = r_rtc_session_description_get_media_line_by_idx (sd, i);
    r_assert_cmpptr ((trans = r_rtc_transport_info_new (mline->mid, -1)), !=, NULL);
    trans->port = 0;
    r_assert_cmpint (r_rtc_session_description_take_transport (answer, trans), ==, R_RTC_OK);

    r_assert_cmpptr ((refused = r_rtc_media_line_info_new_from_str (mline->mid, -1,
            R_RTC_DIR_NONE, mline->typestr, -1, mline->protostr, -1)), !=, NULL);
    r_assert_cmpptr ((refused->trans = r_strdup (mline->mid)), !=, NULL);
    r_assert_cmpint (r_rtc_session_description_take_media_line (answer, refused), ==, R_RTC_OK);

    /* RFC 3264 section 6: there has to be a format, also if it is ignored */
    if (mline->proto != R_RTC_PROTO_SCTP) {
      r_assert_cmpptr (r_rtc_session_description_to_sdp (answer, &err), ==, NULL);
      r_assert_cmpint (err, ==, R_RTC_INCOMPLETE);
    }
    r_assert_cmpint (r_rtc_media_line_info_add_fmt (refused, NULL, 0), ==, R_RTC_INVAL);
    r_assert_cmpint (r_rtc_media_line_info_add_fmt (refused, "", -1), ==, R_RTC_INVAL);
    r_assert_cmpint (r_rtc_media_line_info_add_fmt (refused, "0", 0), ==, R_RTC_INVAL);
    r_assert_cmpint (r_rtc_media_line_info_add_fmt (NULL, "0", 1), ==, R_RTC_INVAL);
    r_assert_cmpint (r_rtc_media_line_info_add_fmt (refused, r_ptr_array_get (&mline->fmt, 0), -1), ==, R_RTC_OK);
  }
  r_rtc_session_description_unref (sd);

  r_assert_cmpptr ((buf = r_rtc_session_description_to_sdp (answer, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_RTC_OK);
  r_assert_cmpbufsstr (buf, 0, -1, ==,
      "v=0\r\no=- 7 1 IN IP4 192.0.2.9\r\ns=-\r\nt=0 0\r\n"
      "m=audio 0 RTP/AVP 0\r\nc=IN IP4 0.0.0.0\r\na=mid:a\r\na=inactive\r\n"
      "m=image 0 udptl t38\r\nc=IN IP4 0.0.0.0\r\na=mid:i\r\na=inactive\r\n"
      "m=application 0 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\na=mid:d\r\n"
      "a=sctp-port:5000\r\na=max-message-size:65536\r\na=inactive\r\n");
  r_buffer_unref (buf);
  r_rtc_session_description_unref (answer);
}
RTEST_END;

/* Without the string there is nothing to write for what isn't known. */
RTEST (rrtcsessiondescription, unknown_media_without_string, RTEST_FAST)
{
  RRtcSessionDescription * sd;
  RRtcMediaLineInfo * mline;
  RRtcError err;

  sd = r_test_rtc_session_description_new_with_connection ("");
  r_assert_cmpptr ((mline = r_rtc_session_description_get_media_line (sd, "audio", -1)), !=, NULL);

  mline->type = R_RTC_MEDIA_UNKNOWN;
  r_free (mline->typestr);
  mline->typestr = NULL;
  r_assert_cmpptr (r_rtc_session_description_to_sdp (sd, &err), ==, NULL);
  r_assert_cmpint (err, ==, R_RTC_INVALID_MEDIA);
  mline->type = R_RTC_MEDIA_AUDIO;

  mline->proto = R_RTC_PROTO_NONE;
  mline->protoflags = R_RTC_PROTO_FLAG_NONE;
  mline->protostr[0] = 0;
  r_assert_cmpptr (r_rtc_session_description_to_sdp (sd, &err), ==, NULL);
  r_assert_cmpint (err, ==, R_RTC_INVALID_MEDIA);
  r_rtc_session_description_unref (sd);
}
RTEST_END;

RTEST (rrtcsessiondescription, media_without_transport, RTEST_FAST)
{
  RRtcSessionDescription * sd;
  RRtcMediaLineInfo * mline;
  RRtcError err;

  sd = r_test_rtc_session_description_new_with_connection ("");
  r_assert_cmpptr ((mline = r_rtc_session_description_get_media_line (sd, "audio", -1)), !=, NULL);
  r_free (mline->trans);
  r_assert_cmpptr ((mline->trans = r_strdup ("x")), !=, NULL);
  r_assert_cmpptr (r_rtc_session_description_to_sdp (sd, &err), ==, NULL);
  r_assert_cmpint (err, ==, R_RTC_INCOMPLETE);
  r_rtc_session_description_unref (sd);
}
RTEST_END;

/* A bundle that is refused as a whole is none. */
RTEST (rrtcsessiondescription, bundle_refused, RTEST_FAST)
{
  static const rchar sdp[] =
    "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE a b\r\n"
    "m=audio 9 RTP/AVP 0\r\na=mid:a\r\nm=audio 9 RTP/AVP 8\r\na=mid:b\r\n";
  RRtcSessionDescription * sd;
  RRtcTransportInfo * trans;
  RRtcError err;
  RBuffer * buf;

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (sdp))), !=, NULL);
  r_assert_cmpptr ((sd = r_rtc_session_description_new_from_sdp (R_RTC_SIGNAL_OFFER, buf, &err)), !=, NULL);
  r_buffer_unref (buf);
  r_assert_cmpptr ((trans = r_rtc_session_description_get_transport (sd, "a")), !=, NULL);
  trans->port = 0;
  r_assert_cmpptr ((buf = r_rtc_session_description_to_sdp (sd, &err)), !=, NULL);
  r_assert_cmpbufsstr (buf, 0, -1, ==,
      "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n"
      "m=audio 0 RTP/AVP 0\r\nc=IN IP4 0.0.0.0\r\na=mid:a\r\na=sendrecv\r\n"
      "m=audio 0 RTP/AVP 8\r\nc=IN IP4 0.0.0.0\r\na=mid:b\r\na=sendrecv\r\n");
  r_buffer_unref (buf);
  r_rtc_session_description_unref (sd);
}
RTEST_END;

/* The formats are written once, also when they are there as codecs too. */
RTEST (rrtcsessiondescription, unknown_protocol_made_rtp, RTEST_FAST)
{
  static const rchar sdp[] =
    "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=audio 4242 udp 0 8\r\na=mid:a\r\n";
  RRtcSessionDescription * sd;
  RRtcMediaLineInfo * mline;
  RRtcError err;
  RBuffer * buf;

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (sdp))), !=, NULL);
  r_assert_cmpptr ((sd = r_rtc_session_description_new_from_sdp (R_RTC_SIGNAL_OFFER, buf, &err)), !=, NULL);
  r_buffer_unref (buf);

  r_assert_cmpptr ((mline = r_rtc_session_description_get_media_line (sd, "a", -1)), !=, NULL);
  mline->proto = R_RTC_PROTO_RTP;
  mline->protoflags = R_RTC_PROTO_FLAG_AV_PROFILE;
  r_assert_cmpptr ((buf = r_rtc_session_description_to_sdp (sd, &err)), !=, NULL);
  r_assert_cmpbufsstr (buf, 0, -1, ==,
      "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n"
      "m=audio 4242 RTP/AVP 0 8\r\nc=IN IP4 0.0.0.0\r\na=mid:a\r\na=sendrecv\r\n");
  r_buffer_unref (buf);
  r_rtc_session_description_unref (sd);
}
RTEST_END;

/* A media line that can't be written is not left out in silence. */
static const struct {
  const rchar * media;
  RRtcError err;
} r_test_rtc_unwritable_media[] = {
  { "m= 4242 udptl t38\r\na=mid:a\r\n",                 R_RTC_INVALID_MEDIA },
};

RTEST_LOOP (rrtcsessiondescription, media_not_written, RTEST_FAST, 0, R_N_ELEMENTS (r_test_rtc_unwritable_media))
{
  RRtcSessionDescription * sd;
  RRtcError err;
  RBuffer * buf;
  rchar * str;

  r_assert_cmpptr ((str = r_strprintf (R_TEST_RTC_SDP_HEAD "%s", "",
          r_test_rtc_unwritable_media[__i].media)), !=, NULL);
  r_assert_cmpptr ((buf = r_buffer_new_take (str, r_strlen (str))), !=, NULL);
  r_assert_cmpptr ((sd = r_rtc_session_description_new_from_sdp (R_RTC_SIGNAL_OFFER, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_RTC_OK);
  r_buffer_unref (buf);

  r_assert_cmpptr (r_rtc_session_description_to_sdp (sd, &err), ==, NULL);
  r_assert_cmpint (err, ==, r_test_rtc_unwritable_media[__i].err);
  r_rtc_session_description_unref (sd);
}
RTEST_END;

RTEST (rrtcsessiondescription, new_from_sdp_to_sdp_symetric, RTEST_FAST)
{
  RRtcSessionDescription * sd;
  RRtcError err;
  RBuffer * buf, * out;

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (sdp_rlib_webrtc))), !=, NULL);
  r_assert_cmpptr ((sd = r_rtc_session_description_new_from_sdp (R_RTC_SIGNAL_OFFER, buf, &err)), !=, NULL);
  r_assert_cmpptr ((out = r_rtc_session_description_to_sdp (sd, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_RTC_OK);
  r_rtc_session_description_unref (sd);
  r_assert_cmpbufsstr (out, 0, -1, ==, sdp_rlib_webrtc);
  //r_assert_cmpbuf (buf, 0, ==, out, 0, -1);
  r_buffer_unref (buf);
  r_buffer_unref (out);

#if 0
  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (sdp_chrome_webrtc_offer_av))), !=, NULL);
  r_assert_cmpptr ((sd = r_rtc_session_description_new_from_sdp (R_RTC_SIGNAL_OFFER, buf, &err)), !=, NULL);
  r_assert_cmpptr ((out = r_rtc_session_description_to_sdp (sd, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_RTC_OK);
  r_rtc_session_description_unref (sd);
  r_assert_cmpbuf (buf, 0, ==, out, 0, -1);
  r_buffer_unref (buf);
  r_buffer_unref (out);
#endif
}
RTEST_END;

/* What sdp_rlib_webrtc has none of: a related address, header extensions, feedback,
 * format parameters, layers, a data channel and media that aren't known. */
static const rchar sdp_other_lines[] =
  "v=0\r\n"
  "o=jdoe 123456789 2 IN IP4 127.0.0.1\r\n"
  "s=-\r\n"
  "t=0 0\r\n"
  "a=ice-lite\r\n"
  "m=video 9 UDP/TLS/RTP/SAVPF 100\r\n"
  "c=IN IP6 ::\r\n"
  "a=candidate:1 1 udp 5 192.0.2.2 46246 typ srflx raddr 192.0.2.3 rport 46247 generation 0\r\n"
  "a=ice-ufrag:ALgn\r\n"
  "a=ice-pwd:FckU0ZVjV+e5dfAwXpFREIXq\r\n"
  "a=fingerprint:sha-256 DC:1A:C4:76:1E:FF:22:64:75:B8:66:87:F2:BC:D3:17:F5:04:6F:F8:D4:C6:01:36:F5:49:E6:4F:D5:BC:E9:49\r\n"
  "a=setup:active\r\n"
  "a=mid:video\r\n"
  "a=extmap:3 http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time\r\n"
  "a=sendonly\r\n"
  "a=rtcp-mux\r\n"
  "a=rtcp-mux-only\r\n"
  "a=rtpmap:100 VP8/90000\r\n"
  "a=rtcp-fb:100 nack pli\r\n"
  "a=fmtp:100 max-fr=30\r\n"
  "a=rid:hi send pt=100;max-fps=30;max-br=200000\r\n"
  "a=rid:lo send pt=100\r\n"
  "a=simulcast:send hi;~lo\r\n"
  "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"
  "c=IN IP4 0.0.0.0\r\n"
  "a=ice-ufrag:ALgn\r\n"
  "a=ice-pwd:FckU0ZVjV+e5dfAwXpFREIXq\r\n"
  "a=fingerprint:sha-256 DC:1A:C4:76:1E:FF:22:64:75:B8:66:87:F2:BC:D3:17:F5:04:6F:F8:D4:C6:01:36:F5:49:E6:4F:D5:BC:E9:49\r\n"
  "a=setup:passive\r\n"
  "a=mid:audio\r\n"
  "a=recvonly\r\n"
  "a=rtcp-mux\r\n"
  "a=rtpmap:111 opus/48000/2\r\n"
  "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n"
  "c=IN IP4 0.0.0.0\r\n"
  "a=ice-ufrag:ALgn\r\n"
  "a=ice-pwd:FckU0ZVjV+e5dfAwXpFREIXq\r\n"
  "a=mid:data\r\n"
  "a=sctp-port:5000\r\n"
  "a=max-message-size:65536\r\n"
  "a=inactive\r\n"
  "m=image 4242 udptl t38\r\n"
  "c=IN IP4 192.0.2.2\r\n"
  "a=mid:fax\r\n"
  "a=sendrecv\r\n";

static const rchar sdp_fingerprints[] =
  "v=0\r\n"
  "o=- 1 1 IN IP4 127.0.0.1\r\n"
  "s=-\r\n"
  "t=0 0\r\n"
  "m=audio 9 UDP/TLS/RTP/SAVP 0\r\n"
  "c=IN IP4 0.0.0.0\r\n"
  "a=fingerprint:sha-256 01\r\n"
  "a=setup:active\r\n"
  "a=fingerprint:sha-256 02\r\n"
  "a=fingerprint:sha-256 03\r\n"
  "a=tls-id:" R_TEST_RTC_TLS_ID "\r\n"
  "a=mid:a\r\n"
  "a=sendrecv\r\n";

static const struct {
  const rchar * sdp;
  rsize size;
  ruint oommax;                       /* how many fail before there is memory again */
} r_test_rtc_to_sdp_oom[] = {
  { R_STR_WITH_SIZE_ARGS (sdp_fingerprints), 1 },
  { R_STR_WITH_SIZE_ARGS (sdp_fingerprints), RUINT_MAX },
  { R_STR_WITH_SIZE_ARGS (sdp_rlib_webrtc), 1 },
  { R_STR_WITH_SIZE_ARGS (sdp_rlib_webrtc), RUINT_MAX },
  { R_STR_WITH_SIZE_ARGS (sdp_other_lines), 1 },
  { R_STR_WITH_SIZE_ARGS (sdp_other_lines), RUINT_MAX },
};

RTEST_LOOP (rrtcsessiondescription, to_sdp_out_of_memory, RTEST_FAST, 0, R_N_ELEMENTS (r_test_rtc_to_sdp_oom))
{
  RRtcSessionDescription * sd;
  RRtcError err;
  RBuffer * buf;
  ruint n = 0, failed;

  r_assert_cmpptr ((buf = r_buffer_new_dup (r_test_rtc_to_sdp_oom[__i].sdp,
          r_test_rtc_to_sdp_oom[__i].size)), !=, NULL);
  r_assert_cmpptr ((sd = r_rtc_session_description_new_from_sdp (R_RTC_SIGNAL_OFFER,
          buf, &err)), !=, NULL);
  r_buffer_unref (buf);

  r_test_oom_install ();
  r_test_oom_max = r_test_rtc_to_sdp_oom[__i].oommax;
  do {
    r_test_oom_arm (n++);
    buf = r_rtc_session_description_to_sdp (sd, &err);
    failed = r_test_oom_disarm ();
    r_assert_cmpint (buf == NULL, ==, failed > 0);
    r_assert_cmpint (err, ==, failed == 0 ? R_RTC_OK : R_RTC_OOM);
  } while (failed > 0);
  r_test_oom_uninstall ();

  r_assert_cmpbufmem (buf, 0, -1, ==, r_test_rtc_to_sdp_oom[__i].sdp, r_test_rtc_to_sdp_oom[__i].size);
  r_buffer_unref (buf);
  r_rtc_session_description_unref (sd);
}
RTEST_END;

RTEST (rrtcsessiondescription, media_type_string, RTEST_FAST)
{
  /* from_string and to_string round-trip all four kinds; only UNKNOWN
   * has no SDP token and maps to NULL. */
  r_assert_cmpint (r_rtc_media_type_from_string (R_STR_WITH_SIZE_ARGS ("audio")), ==, R_RTC_MEDIA_AUDIO);
  r_assert_cmpint (r_rtc_media_type_from_string (R_STR_WITH_SIZE_ARGS ("video")), ==, R_RTC_MEDIA_VIDEO);
  r_assert_cmpint (r_rtc_media_type_from_string (R_STR_WITH_SIZE_ARGS ("text")), ==, R_RTC_MEDIA_TEXT);
  r_assert_cmpint (r_rtc_media_type_from_string (R_STR_WITH_SIZE_ARGS ("application")), ==, R_RTC_MEDIA_APPLICATION);
  r_assert_cmpint (r_rtc_media_type_from_string (R_STR_WITH_SIZE_ARGS ("AUDIO")), ==, R_RTC_MEDIA_AUDIO);
  r_assert_cmpint (r_rtc_media_type_from_string ("audiofoo", 5), ==, R_RTC_MEDIA_AUDIO);
  r_assert_cmpint (r_rtc_media_type_from_string (R_STR_WITH_SIZE_ARGS ("bogus")), ==, R_RTC_MEDIA_UNKNOWN);
  r_assert_cmpint (r_rtc_media_type_from_string ("audio", -1), ==, R_RTC_MEDIA_AUDIO);

  r_assert_cmpstr (r_rtc_media_type_to_string (R_RTC_MEDIA_AUDIO), ==, "audio");
  r_assert_cmpstr (r_rtc_media_type_to_string (R_RTC_MEDIA_VIDEO), ==, "video");
  r_assert_cmpstr (r_rtc_media_type_to_string (R_RTC_MEDIA_TEXT), ==, "text");
  r_assert_cmpstr (r_rtc_media_type_to_string (R_RTC_MEDIA_APPLICATION), ==, "application");
  r_assert_cmpstr (r_rtc_media_type_to_string (R_RTC_MEDIA_UNKNOWN), ==, NULL);
}
RTEST_END;

RTEST (rrtcsessiondescription, protocol_string, RTEST_FAST)
{
  RRtcProtocolFlags flags;

  /* RTP profiles, plain and DTLS-wrapped, over UDP and TCP. */
  r_assert_cmpint (r_rtc_protocol_from_string (R_STR_WITH_SIZE_ARGS ("RTP/AVP"), &flags), ==, R_RTC_PROTO_RTP);
  r_assert_cmpuint (flags, ==, R_RTC_PROTO_FLAG_AV_PROFILE);
  r_assert_cmpint (r_rtc_protocol_from_string (R_STR_WITH_SIZE_ARGS ("RTP/AVPF"), &flags), ==, R_RTC_PROTO_RTP);
  r_assert_cmpuint (flags, ==, R_RTC_PROTO_FLAGS_AVPF);
  r_assert_cmpint (r_rtc_protocol_from_string (R_STR_WITH_SIZE_ARGS ("RTP/SAVP"), &flags), ==, R_RTC_PROTO_RTP);
  r_assert_cmpuint (flags, ==, R_RTC_PROTO_FLAGS_SAVP);
  r_assert_cmpint (r_rtc_protocol_from_string (R_STR_WITH_SIZE_ARGS ("UDP/TLS/RTP/SAVPF"), &flags), ==, R_RTC_PROTO_RTP);
  r_assert_cmpuint (flags, ==, R_RTC_PROTO_FLAGS_SAVPF);
  r_assert_cmpint (r_rtc_protocol_from_string (R_STR_WITH_SIZE_ARGS ("TCP/TLS/RTP/SAVPF"), &flags), ==, R_RTC_PROTO_RTP);
  r_assert_cmpuint (flags, ==, R_RTC_PROTO_FLAGS_SAVPF);
  r_assert_cmpint (r_rtc_protocol_from_string (R_STR_WITH_SIZE_ARGS ("TCP/DTLS/RTP/SAVP"), &flags), ==, R_RTC_PROTO_RTP);
  r_assert_cmpuint (flags, ==, R_RTC_PROTO_FLAGS_SAVP);
  r_assert_cmpint (r_rtc_protocol_from_string (R_STR_WITH_SIZE_ARGS ("TCP/DTLS/RTP/SAVPF"), &flags), ==, R_RTC_PROTO_RTP);
  r_assert_cmpuint (flags, ==, R_RTC_PROTO_FLAGS_SAVPF);

  /* SCTP / data channel. */
  r_assert_cmpint (r_rtc_protocol_from_string (R_STR_WITH_SIZE_ARGS ("UDP/DTLS/SCTP"), &flags), ==, R_RTC_PROTO_SCTP);
  r_assert_cmpint (r_rtc_protocol_from_string (R_STR_WITH_SIZE_ARGS ("DTLS/SCTP"), &flags), ==, R_RTC_PROTO_SCTP);

  /* Malformed / unsupported. */
  r_assert_cmpint (r_rtc_protocol_from_string (R_STR_WITH_SIZE_ARGS (""), &flags), ==, R_RTC_PROTO_NONE);
  r_assert_cmpint (r_rtc_protocol_from_string (R_STR_WITH_SIZE_ARGS ("RTP"), &flags), ==, R_RTC_PROTO_NONE);
  r_assert_cmpint (r_rtc_protocol_from_string (R_STR_WITH_SIZE_ARGS ("RTP/XYZ"), &flags), ==, R_RTC_PROTO_NONE);
  r_assert_cmpint (r_rtc_protocol_from_string (R_STR_WITH_SIZE_ARGS ("UDP/TLS/FOO/SAVPF"), &flags), ==, R_RTC_PROTO_NONE);
  r_assert_cmpint (r_rtc_protocol_from_string (R_STR_WITH_SIZE_ARGS ("DTLS/RTP"), &flags), ==, R_RTC_PROTO_NONE);
  r_assert_cmpint (r_rtc_protocol_from_string (R_STR_WITH_SIZE_ARGS ("TCP/DTLS/RTP"), &flags), ==, R_RTC_PROTO_NONE);
  r_assert_cmpint (r_rtc_protocol_from_string (R_STR_WITH_SIZE_ARGS ("TCP/DTLS/RTP/XYZ"), &flags), ==, R_RTC_PROTO_NONE);

  /* to_string round-trips the supported profiles. */
  r_assert_cmpstr (r_rtc_protocol_to_string (R_RTC_PROTO_RTP, R_RTC_PROTO_FLAGS_SAVPF), ==, "UDP/TLS/RTP/SAVPF");
  r_assert_cmpstr (r_rtc_protocol_to_string (R_RTC_PROTO_RTP, R_RTC_PROTO_FLAGS_SAVP), ==, "UDP/TLS/RTP/SAVP");
  r_assert_cmpstr (r_rtc_protocol_to_string (R_RTC_PROTO_RTP, R_RTC_PROTO_FLAGS_AVPF), ==, "RTP/AVPF");
  r_assert_cmpstr (r_rtc_protocol_to_string (R_RTC_PROTO_RTP, R_RTC_PROTO_FLAG_AV_PROFILE), ==, "RTP/AVP");
  r_assert_cmpstr (r_rtc_protocol_to_string (R_RTC_PROTO_SCTP, R_RTC_PROTO_FLAG_NONE), ==, "UDP/DTLS/SCTP");
  r_assert_cmpstr (r_rtc_protocol_to_string (R_RTC_PROTO_NONE, R_RTC_PROTO_FLAG_NONE), ==, NULL);
}
RTEST_END;

RTEST (rrtcsessiondescription, random_ice_parameters, RTEST_FAST)
{
  RPrng * prng;
  RFailPrng fail;
  RRtcTransportInfo * trans;
  RRtcError err;
  rsize draws;

  r_assert_cmpptr ((trans = r_rtc_transport_info_new (R_STR_WITH_SIZE_ARGS ("audio"))), !=, NULL);
  r_assert_cmpint (r_rtc_transport_set_ice_parameters (trans, "joe", -1, "pwd", -1, FALSE), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_transport_set_ice_parameters_random (trans, NULL, TRUE), ==, R_RTC_INVAL);

  for (draws = 0, err = R_RTC_INCOMPLETE; err != R_RTC_OK; draws++) {
    /* The old ones stay until there are new ones. */
    r_assert_cmpstr (trans->rtp.ice.ufrag, ==, "joe");
    r_assert_cmpstr (trans->rtp.ice.pwd, ==, "pwd");
    r_assert_cmpstr (trans->rtcp.ice.ufrag, ==, "joe");
    r_assert_cmpstr (trans->rtcp.ice.pwd, ==, "pwd");
    r_assert (!trans->rtp.ice.lite);

    r_assert_cmpptr ((prng = r_fail_prng_new (&fail, draws, TRUE)), !=, NULL);
    err = r_rtc_transport_set_ice_parameters_random (trans, prng, TRUE);
    r_assert_cmpint (err, ==, fail.failed == 0 ? R_RTC_OK : R_RTC_INCOMPLETE);
    r_prng_unref (prng);
  }
  r_assert_cmpuint (draws, >, 2);

  r_assert_cmpuint (r_strlen (trans->rtp.ice.ufrag), ==, 4);
  r_assert_cmpuint (r_strlen (trans->rtp.ice.pwd), ==, 24);
  r_assert_cmpstr (trans->rtcp.ice.ufrag, ==, trans->rtp.ice.ufrag);
  r_assert_cmpstr (trans->rtcp.ice.pwd, ==, trans->rtp.ice.pwd);
  r_assert (trans->rtp.ice.lite && trans->rtcp.ice.lite);

  r_rtc_transport_info_unref (trans);
}
RTEST_END;

RTEST (rrtcsessiondescription, sdp_parse_without_mid, RTEST_FAST)
{
  static const rchar head[] = "v=0\r\no=- 123 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n";
  static const rchar * const sections[] = {
    "m=audio 9 RTP/AVP 0\r\n",
    "m=audio 9 RTP/AVP 0\r\na=sendrecv\r\n",
    "m=audio 9 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n",
    "m=audio 9 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=recvonly\r\n",
    "m=video 9 RTP/AVP 96\r\n",
  };
  RRtcSessionDescription * sd;
  RRtcMediaLineInfo * mline;
  RBuffer * buf;
  RRtcError err;
  rchar * sdp;
  rsize i, j;

  for (i = 0; i < R_N_ELEMENTS (sections); i++) {
    r_assert_cmpptr ((sdp = r_strprintf ("%s%sm=video 9 RTP/AVP 96\r\n", head, sections[i])), !=, NULL);
    r_assert_cmpptr ((buf = r_buffer_new_take (sdp, r_strlen (sdp))), !=, NULL);
    r_assert_cmpptr ((sd = r_rtc_session_description_new_from_sdp (
            R_RTC_SIGNAL_OFFER, buf, &err)), !=, NULL);
    r_assert_cmpint (err, ==, R_RTC_OK);
    r_buffer_unref (buf);

    /* Each section gets a name of its own, which finds it again. */
    for (j = 0; j < 2; j++) {
      r_assert_cmpptr ((mline = r_rtc_session_description_get_media_line_by_idx (sd, j)), !=, NULL);
      r_assert_cmpuint (r_strlen (mline->mid), >, 0);
      r_assert_cmpptr (r_rtc_session_description_get_media_line (sd, mline->mid, -1), ==, mline);
      /* The start of one isn't the name. */
      r_assert_cmpptr (r_rtc_session_description_get_media_line (sd, mline->mid,
              (rssize) r_strlen (mline->mid) - 1), ==, NULL);
      r_assert_cmpstr (mline->trans, ==, mline->mid);
      r_assert (mline->midmade);
    }

    r_rtc_session_description_unref (sd);
  }
}
RTEST_END;

static const struct {
  const rchar * sdp;
  rsize size;
  ruint oommax;
} r_test_rtc_from_sdp_oom[] = {
  { R_STR_WITH_SIZE_ARGS (sdp_fingerprints), 1 },
  { R_STR_WITH_SIZE_ARGS (sdp_fingerprints), RUINT_MAX },
  { R_STR_WITH_SIZE_ARGS (sdp_rlib_webrtc), 1 },
  { R_STR_WITH_SIZE_ARGS (sdp_rlib_webrtc), RUINT_MAX },
  { R_STR_WITH_SIZE_ARGS (sdp_other_lines), 1 },
  { R_STR_WITH_SIZE_ARGS (sdp_other_lines), RUINT_MAX },
  { R_STR_WITH_SIZE_ARGS (sdp_chrome_webrtc_offer_audio_only), 1 },
  { R_STR_WITH_SIZE_ARGS (sdp_chrome_webrtc_offer_av), 1 },
};

/* A description that there isn't memory for is none, rather than one with parts
 * missing. */
RTEST_LOOP (rrtcsessiondescription, from_sdp_out_of_memory, RTEST_FAST, 0, R_N_ELEMENTS (r_test_rtc_from_sdp_oom))
{
  RRtcSessionDescription * sd;
  RRtcError err;
  RBuffer * buf, * expected, * out;
  ruint n = 0, failed;

  r_assert_cmpptr ((buf = r_buffer_new_dup (r_test_rtc_from_sdp_oom[__i].sdp,
          r_test_rtc_from_sdp_oom[__i].size)), !=, NULL);
  r_assert_cmpptr ((sd = r_rtc_session_description_new_from_sdp (R_RTC_SIGNAL_OFFER, buf, &err)), !=, NULL);
  r_assert_cmpptr ((expected = r_rtc_session_description_to_sdp (sd, &err)), !=, NULL);
  r_rtc_session_description_unref (sd);

  r_test_oom_install ();
  r_test_oom_max = r_test_rtc_from_sdp_oom[__i].oommax;
  do {
    r_test_oom_arm (n++);
    sd = r_rtc_session_description_new_from_sdp (R_RTC_SIGNAL_OFFER, buf, &err);
    failed = r_test_oom_disarm ();
    r_assert_cmpint (err, ==, sd != NULL ? R_RTC_OK : R_RTC_OOM);
    if (sd != NULL) {
      r_assert_cmpptr ((out = r_rtc_session_description_to_sdp (sd, &err)), !=, NULL);
      r_assert_cmpint (r_buffer_cmp (out, 0, expected, 0, r_buffer_get_size (expected)), ==, 0);
      r_buffer_unref (out);
      r_rtc_session_description_unref (sd);
    }
  } while (failed > 0);
  r_test_oom_uninstall ();
  r_assert_cmpptr (sd, !=, NULL);

  r_buffer_unref (expected);
  r_buffer_unref (buf);
}
RTEST_END;

static RRtcError
r_test_rtc_set_originator (RRtcSessionDescription * sd, RRtcTransportInfo * trans, RSocketAddress * addr)
{
  (void) trans;
  return r_rtc_session_description_set_originator_addr (sd, "joe", -1, "42", -1, 7, addr);
}

static RRtcError
r_test_rtc_set_connection (RRtcSessionDescription * sd, RRtcTransportInfo * trans, RSocketAddress * addr)
{
  (void) trans;
  return r_rtc_session_description_set_connection_addr (sd, addr);
}

static RRtcError
r_test_rtc_set_session_name (RRtcSessionDescription * sd, RRtcTransportInfo * trans, RSocketAddress * addr)
{
  (void) trans;
  (void) addr;
  return r_rtc_session_description_set_session_name (sd, "another name", -1);
}

static RRtcError
r_test_rtc_set_ice (RRtcSessionDescription * sd, RRtcTransportInfo * trans, RSocketAddress * addr)
{
  (void) sd;
  (void) addr;
  return r_rtc_transport_set_ice_parameters (trans, "ufrag", -1, "another password of ice", -1, FALSE);
}

static RRtcError
r_test_rtc_set_dtls (RRtcSessionDescription * sd, RRtcTransportInfo * trans, RSocketAddress * addr)
{
  (void) sd;
  (void) addr;
  return r_rtc_transport_set_dtls_parameters (trans, R_RTC_ROLE_SERVER, R_MSG_DIGEST_TYPE_SHA1, "AA:BB", -1);
}

static RRtcError
r_test_rtc_set_tls_id (RRtcSessionDescription * sd, RRtcTransportInfo * trans, RSocketAddress * addr)
{
  (void) sd;
  (void) addr;
  return r_rtc_transport_set_tls_id (trans, R_TEST_RTC_TLS_ID, -1);
}

/* Without rtcp-mux they are for the transport of RTCP as well. */
RTEST (rrtcsessiondescription, set_parameters_without_rtcp_mux, RTEST_FAST)
{
  RRtcTransportInfo * trans;

  r_assert_cmpptr ((trans = r_rtc_transport_info_new_full ("audio", -1, NULL, FALSE)), !=, NULL);
  r_assert_cmpint (r_rtc_transport_set_ice_parameters (trans, "ufrag", -1, "password01234567", -1, FALSE), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_transport_set_dtls_parameters (trans, R_RTC_ROLE_SERVER,
        R_MSG_DIGEST_TYPE_SHA1, "AA:BB", -1), ==, R_RTC_OK);

  r_assert_cmpstr (trans->rtcp.ice.ufrag, ==, "ufrag");
  r_assert_cmpstr (trans->rtcp.ice.pwd, ==, "password01234567");
  r_assert_cmpint (trans->rtcp.dtls.role, ==, R_RTC_ROLE_SERVER);
  r_assert_cmpint (trans->rtcp.dtls.md, ==, R_MSG_DIGEST_TYPE_SHA1);
  r_assert_cmpstr (trans->rtcp.dtls.fingerprint, ==, "AA:BB");
  r_rtc_transport_info_unref (trans);
}
RTEST_END;

static const struct {
  RMsgDigestType md;
  const rchar * fingerprint;
  RRtcError err;
} r_test_rtc_dtls_parameters[] = {
  { R_MSG_DIGEST_TYPE_SHA1,     "AA:BB", R_RTC_OK },
  { R_MSG_DIGEST_TYPE_SHA512,   "AA:BB", R_RTC_OK },
  { R_MSG_DIGEST_TYPE_NONE,     NULL,    R_RTC_OK },
  { R_MSG_DIGEST_TYPE_NONE,     "AA:BB", R_RTC_INVAL },
  { R_MSG_DIGEST_TYPE_MD5,      "AA:BB", R_RTC_INVAL },
  { R_MSG_DIGEST_TYPE_SHAKE256, "AA:BB", R_RTC_INVAL },
};

/* One that a description can't have is refused, rather than left out of it. */
RTEST_LOOP (rrtcsessiondescription, set_dtls_parameters, RTEST_FAST, 0, R_N_ELEMENTS (r_test_rtc_dtls_parameters))
{
  RRtcTransportInfo * trans;
  rboolean ok = r_test_rtc_dtls_parameters[__i].err == R_RTC_OK;

  r_assert_cmpptr ((trans = r_rtc_transport_info_new_full ("audio", -1, NULL, TRUE)), !=, NULL);
  r_assert_cmpint (r_rtc_transport_set_dtls_parameters (trans, R_RTC_ROLE_CLIENT,
        R_MSG_DIGEST_TYPE_SHA256, "CC:DD", -1), ==, R_RTC_OK);
  r_assert_cmpint (r_rtc_transport_set_dtls_parameters (trans, R_RTC_ROLE_SERVER,
        r_test_rtc_dtls_parameters[__i].md, r_test_rtc_dtls_parameters[__i].fingerprint, -1),
      ==, r_test_rtc_dtls_parameters[__i].err);
  r_assert_cmpint (trans->rtp.dtls.role, ==, ok ? R_RTC_ROLE_SERVER : R_RTC_ROLE_CLIENT);
  r_assert_cmpint (trans->rtp.dtls.md, ==, ok ? r_test_rtc_dtls_parameters[__i].md : R_MSG_DIGEST_TYPE_SHA256);
  r_assert_cmpstr (trans->rtp.dtls.fingerprint, ==, ok ? r_test_rtc_dtls_parameters[__i].fingerprint : "CC:DD");
  r_rtc_transport_info_unref (trans);
}
RTEST_END;

static RRtcError (* const r_test_rtc_setters[]) (RRtcSessionDescription *, RRtcTransportInfo *, RSocketAddress *) = {
  r_test_rtc_set_originator, r_test_rtc_set_connection, r_test_rtc_set_session_name,
  r_test_rtc_set_ice, r_test_rtc_set_dtls, r_test_rtc_set_tls_id
};

/* What can't be replaced as a whole stays as it was. */
RTEST_LOOP (rrtcsessiondescription, set_out_of_memory, RTEST_FAST, 0, R_N_ELEMENTS (r_test_rtc_setters))
{
  RRtcSessionDescription * sd;
  RRtcTransportInfo * trans;
  RSocketAddress * addr;
  RRtcError err, ret;
  RBuffer * buf, * before, * after;
  const rchar * conn;
  ruint n = 0, failed;

  r_assert_cmpptr ((addr = r_socket_address_ipv4_new_from_string ("192.0.2.77", 0)), !=, NULL);
  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (sdp_other_lines))), !=, NULL);
  r_assert_cmpptr ((sd = r_rtc_session_description_new_from_sdp (R_RTC_SIGNAL_OFFER, buf, &err)), !=, NULL);
  r_assert_cmpptr ((trans = r_rtc_session_description_get_transport (sd, "video")), !=, NULL);
  r_assert_cmpint (r_rtc_session_description_set_connection_full (sd,
        "IN", -1, "IP4", -1, "233.252.0.1", -1), ==, R_RTC_OK);
  sd->conn_ttl = 127;
  sd->conn_addrcount = 3;
  r_assert_cmpptr ((before = r_rtc_session_description_to_sdp (sd, &err)), !=, NULL);
  conn = sd->conn_addr;

  r_test_oom_install ();
  r_test_oom_max = 1;
  do {
    r_test_oom_arm (n++);
    ret = r_test_rtc_setters[__i] (sd, trans, addr);
    failed = r_test_oom_disarm ();
    r_assert_cmpint (ret, ==, failed > 0 ? R_RTC_OOM : R_RTC_OK);
    if (failed > 0) {
      r_assert_cmpptr (sd->conn_addr, ==, conn);
      r_assert_cmpptr ((after = r_rtc_session_description_to_sdp (sd, &err)), !=, NULL);
      r_assert_cmpuint (r_buffer_get_size (after), ==, r_buffer_get_size (before));
      r_assert_cmpint (r_buffer_cmp (after, 0, before, 0, r_buffer_get_size (before)), ==, 0);
      r_buffer_unref (after);
    }
  } while (failed > 0);
  r_test_oom_uninstall ();
  r_assert_cmpuint (n, >, 1);

  r_buffer_unref (before);
  r_buffer_unref (buf);
  r_socket_address_unref (addr);
  r_rtc_session_description_unref (sd);
}
RTEST_END;

/* The transport of the second one is let go of, as the first has the name. */
RTEST (rrtcsessiondescription, sdp_parse_same_mid_twice, RTEST_FAST)
{
  static const rchar sdp[] =
    "v=0\r\n"
    "o=- 1 2 IN IP4 127.0.0.1\r\n"
    "s=-\r\n"
    "t=0 0\r\n"
    "m=audio 9 UDP/TLS/RTP/SAVPF 0\r\n"
    "c=IN IP4 0.0.0.0\r\n"
    "a=mid:same\r\n"
    "a=ice-ufrag:one\r\n"
    "a=ice-pwd:FckU0ZVjV+e5dfAwXpFREIXq\r\n"
    "m=audio 9 UDP/TLS/RTP/SAVPF 0\r\n"
    "c=IN IP4 0.0.0.0\r\n"
    "a=mid:same\r\n"
    "a=ice-ufrag:two\r\n"
    "a=ice-pwd:FckU0ZVjV+e5dfAwXpFREIXq\r\n";
  RRtcSessionDescription * sd;
  RRtcTransportInfo * trans;
  RRtcError err;
  RBuffer * buf;

  r_assert_cmpptr ((buf = r_buffer_new_dup (R_STR_WITH_SIZE_ARGS (sdp))), !=, NULL);
  r_assert_cmpptr ((sd = r_rtc_session_description_new_from_sdp (R_RTC_SIGNAL_OFFER, buf, &err)), !=, NULL);
  r_assert_cmpint (err, ==, R_RTC_OK);
  r_assert_cmpuint (r_rtc_session_description_transport_count (sd), ==, 1);
  r_assert_cmpptr ((trans = r_rtc_session_description_get_transport (sd, "same")), !=, NULL);
  r_assert_cmpstr (trans->rtp.ice.ufrag, ==, "one");
  r_rtc_session_description_unref (sd);
  r_buffer_unref (buf);
}
RTEST_END;

/* The numbers of the last line end with the text, not with what follows it. */
RTEST (rrtcsessiondescription, sdp_parse_numbers, RTEST_FAST)
{
  static const rchar sdp[] =
    "v=0\r\n"
    "o=- 1 2 IN IP4 127.0.0.1\r\n"
    "s=-\r\n"
    "t=0 0\r\n"
    "m=video 9 UDP/TLS/RTP/SAVPF 96 97\r\n"
    "c=IN IP4 0.0.0.0\r\n"
    "a=mid:0\r\n"
    "a=ice-ufrag:one\r\n"
    "a=ice-pwd:FckU0ZVjV+e5dfAwXpFREIXq\r\n"
    "a=rtpmap:96 VP8/90000\r\n"
    "a=rtpmap:97 rtx/90000\r\n"
    "a=fmtp:97 apt=96\r\n"
    "a=ssrc:3000000001 cname:x\r\n"
    "a=ssrc:4000000002 cname:x\r\n"
    "a=ssrc-group:FID 3000000001 4000000002";
  static const rchar after[] = "9 5\r\n";
  RRtcSessionDescription * sd;
  RRtcMediaLineInfo * mline;
  RRtcRtpEncodingParameters * encoding;
  RRtcError err;
  RBuffer * buf;
  rchar * data;

  r_assert_cmpptr ((data = r_strprintf ("%s%s", sdp, after)), !=, NULL);
  r_assert_cmpptr ((buf = r_buffer_new_wrapped (R_MEM_FLAG_NONE, data, r_strlen (data),
          sizeof (sdp) - 1, 0, data, r_free)), !=, NULL);
  r_assert_cmpptr ((sd = r_rtc_session_description_new_from_sdp (R_RTC_SIGNAL_OFFER, buf, &err)), !=, NULL);
  r_assert_cmpptr ((mline = r_rtc_session_description_get_media_line (sd, "0", -1)), !=, NULL);
  r_assert_cmpuint (r_rtc_rtp_parameters_encoding_count (mline->params), ==, 1);
  r_assert_cmpptr ((encoding = r_rtc_rtp_parameters_get_encoding (mline->params, 0)), !=, NULL);
  r_assert_cmpuint (encoding->ssrc, ==, 3000000001u);
  r_assert_cmpuint (encoding->rtx.ssrc, ==, 4000000002u);
  r_rtc_session_description_unref (sd);
  r_buffer_unref (buf);
}
RTEST_END;

