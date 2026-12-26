/* RLIB - Convenience library for useful things
 * Copyright (C) 2017  Haakon Sporsheim <haakon.sporsheim@gmail.com>
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 3.0 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library.
 * See the COPYING file at the root of the source repository.
 */

#include "config.h"
#include "rrtc-private.h"
#include "../net/proto/rsdp-private.h"
#include "../rstr-private.h"

#include <rlib/rtc/rrtcsessiondescription.h>

#include <rlib/charset/rascii.h>
#include <rlib/rassert.h>
#include <rlib/rbase64.h>
#include <rlib/rmem.h>
#include <rlib/rstr.h>

#include <rlib/data/rstring.h>

RRtcMediaType
r_rtc_media_type_from_string (const rchar * type, rssize size)
{
  if (size < 0) size = r_strlen (type);
  if (r_strcasecmp_size (type, (rsize)size, R_STR_WITH_SIZE_ARGS ("audio")) == 0)
    return R_RTC_MEDIA_AUDIO;
  else if (r_strcasecmp_size (type, (rsize)size, R_STR_WITH_SIZE_ARGS ("video")) == 0)
    return R_RTC_MEDIA_VIDEO;
  else if (r_strcasecmp_size (type, (rsize)size, R_STR_WITH_SIZE_ARGS ("application")) == 0)
    return R_RTC_MEDIA_APPLICATION;
  else if (r_strcasecmp_size (type, (rsize)size, R_STR_WITH_SIZE_ARGS ("text")) == 0)
    return R_RTC_MEDIA_TEXT;

  return R_RTC_MEDIA_UNKNOWN;
}

const rchar *
r_rtc_media_type_to_string (RRtcMediaType type)
{
  switch (type) {
    case R_RTC_MEDIA_AUDIO:
      return "audio";
    case R_RTC_MEDIA_VIDEO:
      return "video";
    case R_RTC_MEDIA_APPLICATION:
      return "application";
    case R_RTC_MEDIA_TEXT:
      return "text";
    default:
      return NULL;
  }
}

static RRtcProtocolFlags
r_rtc_protocol_parse_rtp_profile (const RStrChunk * profile)
{
  if (r_str_chunk_casecmp (profile, R_STR_WITH_SIZE_ARGS ("AVP")) == 0)
    return R_RTC_PROTO_FLAG_AV_PROFILE;
  else if (r_str_chunk_casecmp (profile, R_STR_WITH_SIZE_ARGS ("SAVP")) == 0)
    return R_RTC_PROTO_FLAG_AV_PROFILE | R_RTC_PROTO_FLAG_SECURE;
  else if (r_str_chunk_casecmp (profile, R_STR_WITH_SIZE_ARGS ("AVPF")) == 0)
    return R_RTC_PROTO_FLAG_AV_PROFILE | R_RTC_PROTO_FLAG_FEEDBACK;
  else if (r_str_chunk_casecmp (profile, R_STR_WITH_SIZE_ARGS ("SAVPF")) == 0)
    return R_RTC_PROTO_FLAG_AV_PROFILE | R_RTC_PROTO_FLAG_SECURE | R_RTC_PROTO_FLAG_FEEDBACK;

  return R_RTC_PROTO_FLAG_NONE;
}

R_API RRtcProtocol
r_rtc_protocol_from_string (const rchar * proto, rssize size, RRtcProtocolFlags * flags)
{
  RStrChunk in = { (rchar *)proto, (size < 0) ? r_strlen (proto) : (rsize)size }, f[5];
  ruint c = r_str_chunk_split (&in, "/", &f[0], &f[1], &f[2], &f[3], &f[4], NULL);

  *flags = R_RTC_PROTO_FLAG_NONE;

  if (c < 2) return R_RTC_PROTO_NONE;

  if (r_str_chunk_casecmp (&f[0], R_STR_WITH_SIZE_ARGS ("RTP")) == 0) {
    if ((*flags = r_rtc_protocol_parse_rtp_profile (&f[1])) == R_RTC_PROTO_FLAG_NONE)
      return R_RTC_PROTO_NONE;
    return R_RTC_PROTO_RTP;
  }

  if (r_str_chunk_casecmp (&f[0], R_STR_WITH_SIZE_ARGS ("DTLS")) == 0) {
    return (r_str_chunk_casecmp (&f[1], R_STR_WITH_SIZE_ARGS ("SCTP")) == 0) ?
      R_RTC_PROTO_SCTP : R_RTC_PROTO_NONE;
  }

  if (c < 3) return R_RTC_PROTO_NONE;

  if (r_str_chunk_casecmp (&f[0], R_STR_WITH_SIZE_ARGS ("UDP")) != 0 &&
      r_str_chunk_casecmp (&f[0], R_STR_WITH_SIZE_ARGS ("TCP")) != 0) {
    return R_RTC_PROTO_NONE;
  }

  if (r_str_chunk_casecmp (&f[1], R_STR_WITH_SIZE_ARGS ("DTLS")) == 0 &&
      r_str_chunk_casecmp (&f[2], R_STR_WITH_SIZE_ARGS ("SCTP")) == 0) {
    return R_RTC_PROTO_SCTP;
  } else if (r_str_chunk_casecmp (&f[1], R_STR_WITH_SIZE_ARGS ("RTP")) == 0) {
    if ((*flags = r_rtc_protocol_parse_rtp_profile (&f[2])) == R_RTC_PROTO_FLAG_NONE)
      return R_RTC_PROTO_NONE;
    return R_RTC_PROTO_RTP;
  }

  if (c != 4) return R_RTC_PROTO_NONE;

  if (r_str_chunk_casecmp (&f[2], R_STR_WITH_SIZE_ARGS ("RTP")) == 0) {
    if ((*flags = r_rtc_protocol_parse_rtp_profile (&f[3])) == R_RTC_PROTO_FLAG_NONE)
      return R_RTC_PROTO_NONE;
    return R_RTC_PROTO_RTP;
  }

  return R_RTC_PROTO_NONE;
}

const rchar *
r_rtc_protocol_to_string (RRtcProtocol proto, RRtcProtocolFlags flags)
{
  switch (proto) {
    case R_RTC_PROTO_RTP:
      switch (flags) {
        case R_RTC_PROTO_FLAGS_SAVPF:
          return "UDP/TLS/RTP/SAVPF";
        case R_RTC_PROTO_FLAGS_SAVP:
          return "UDP/TLS/RTP/SAVP";
        case R_RTC_PROTO_FLAGS_AVPF:
          return "RTP/AVPF";
        case R_RTC_PROTO_FLAG_AV_PROFILE:
          return "RTP/AVP";
        default:
          return NULL;
      }
    case R_RTC_PROTO_SCTP:
      return "UDP/DTLS/SCTP";
    default:
      return NULL;
  }
}



static void
r_rtc_transport_info_free (RRtcTransportInfo * trans)
{
  r_free (trans->id);
  if (trans->addr != NULL)
    r_socket_address_unref (trans->addr);

  r_free (trans->rtcp.ice.ufrag);
  r_free (trans->rtcp.ice.pwd);
  r_free (trans->rtcp.dtls.fingerprint);
  r_strv_free (trans->rtcp.dtls.more);
  r_free (trans->rtcp.dtls.tlsid);

  r_free (trans->rtp.ice.ufrag);
  r_free (trans->rtp.ice.pwd);
  r_free (trans->rtp.dtls.fingerprint);
  r_strv_free (trans->rtp.dtls.more);
  r_free (trans->rtp.dtls.tlsid);

  r_free (trans);
}

RRtcTransportInfo *
r_rtc_transport_info_new_full (const rchar * id, rssize size,
    RSocketAddress * addr, rboolean rtcpmux)
{
  RRtcTransportInfo * ret;

  if (R_UNLIKELY (id == NULL || size == 0 || *id == 0)) return NULL;

  if ((ret = r_mem_new0 (RRtcTransportInfo)) != NULL) {
    r_ref_init (ret, r_rtc_transport_info_free);
    if (R_UNLIKELY ((ret->id = r_strdup_size (id, size)) == NULL)) {
      r_free (ret);
      return NULL;
    }
    if ((ret->addr = addr) != NULL)
      r_socket_address_ref (addr);
    ret->rtcpmux = rtcpmux;
    ret->port = 9;
  }

  return ret;
}

RRtcError
r_rtc_transport_set_ice_parameters (RRtcTransportInfo * trans,
  const rchar * ufrag, rssize usize, const rchar * pwd, rssize psize,
  rboolean lite)
{
  const RStrReplace strs[] = {
    { &trans->rtp.ice.ufrag,  ufrag,  usize },
    { &trans->rtp.ice.pwd,    pwd,    psize },
    { &trans->rtcp.ice.ufrag, ufrag,  usize },
    { &trans->rtcp.ice.pwd,   pwd,    psize },
  };

  if (R_UNLIKELY (!r_str_replace_all (strs, R_N_ELEMENTS (strs)))) return R_RTC_OOM;
  trans->rtp.ice.lite = lite;
  trans->rtcp.ice.lite = lite;

  return R_RTC_OK;
}

RRtcError
r_rtc_transport_set_ice_parameters_random (RRtcTransportInfo * trans,
    RPrng * prng, rboolean lite)
{
  rchar ufrag[4], pwd[24];

  if (R_UNLIKELY (prng == NULL)) return R_RTC_INVAL;
  if (!r_prng_fill_base64 (prng, ufrag, sizeof (ufrag)) ||
      !r_prng_fill_base64 (prng, pwd, sizeof (pwd)))
    return R_RTC_INCOMPLETE;

  return r_rtc_transport_set_ice_parameters (trans,
      ufrag, sizeof (ufrag), pwd, sizeof (pwd), lite);
}

RRtcError
r_rtc_transport_set_dtls_parameters (RRtcTransportInfo * trans,
  RRtcRole role, RMsgDigestType md, const rchar * fingerprint, rssize size)
{
  const RStrReplace strs[] = {
    { &trans->rtp.dtls.fingerprint,   fingerprint, size },
    { &trans->rtcp.dtls.fingerprint,  fingerprint, size },
  };

  if (R_UNLIKELY (fingerprint != NULL && !r_rtc_dtls_is_fingerprint_md (md))) return R_RTC_INVAL;
  if (R_UNLIKELY (!r_str_replace_all (strs, R_N_ELEMENTS (strs)))) return R_RTC_OOM;
  trans->rtp.dtls.role = trans->rtcp.dtls.role = role;
  trans->rtp.dtls.md = trans->rtcp.dtls.md = md;
  r_strv_free (trans->rtp.dtls.more);
  r_strv_free (trans->rtcp.dtls.more);
  trans->rtp.dtls.more = trans->rtcp.dtls.more = NULL;

  return R_RTC_OK;
}

/* RFC 8842 section 4 */
static rboolean
r_rtc_is_tls_id (const rchar * id, rsize size)
{
  rsize i;

  if (size < 20 || size > 255)
    return FALSE;
  for (i = 0; i < size; i++) {
    if (!r_ascii_isalnum (id[i]) && id[i] != '+' && id[i] != '/' && id[i] != '-' && id[i] != '_')
      return FALSE;
  }
  return TRUE;
}

RRtcError
r_rtc_transport_set_tls_id (RRtcTransportInfo * trans, const rchar * id, rssize size)
{
  const RStrReplace strs[] = {
    { &trans->rtp.dtls.tlsid,   id, size },
    { &trans->rtcp.dtls.tlsid,  id, size },
  };

  if (R_UNLIKELY (id != NULL && !r_rtc_is_tls_id (id, size < 0 ? r_strlen (id) : (rsize) size)))
    return R_RTC_INVAL;

  return r_str_replace_all (strs, R_N_ELEMENTS (strs)) ? R_RTC_OK : R_RTC_OOM;
}

RRtcError
r_rtc_transport_set_tls_id_random (RRtcTransportInfo * trans, RPrng * prng)
{
  rchar id[24];   /* 6 bits each, and it has to have 120 */

  if (R_UNLIKELY (prng == NULL)) return R_RTC_INVAL;
  if (!r_prng_fill_base64 (prng, id, sizeof (id)))
    return R_RTC_INCOMPLETE;

  return r_rtc_transport_set_tls_id (trans, id, sizeof (id));
}


static void
r_rtc_media_line_info_free (RRtcMediaLineInfo * mline)
{
  r_ptr_array_clear (&mline->candidates);
  r_ptr_array_clear (&mline->fmt);
  r_free (mline->mid);
  r_free (mline->trans);
  r_free (mline->typestr);
  r_free (mline->protostr);
  if (mline->params != NULL)
    r_rtc_rtp_parameters_unref (mline->params);
  r_free (mline);
}

RRtcMediaLineInfo *
r_rtc_media_line_info_new (const rchar * mid, rssize size, RRtcDirection dir,
    RRtcMediaType type, RRtcProtocol proto, RRtcProtocolFlags protoflags)
{
  RRtcMediaLineInfo * ret;

  if ((ret = r_mem_new (RRtcMediaLineInfo)) != NULL) {
    r_ref_init (ret, r_rtc_media_line_info_free);
    ret->type = type;
    ret->dir = dir;
    ret->proto = proto;
    ret->protoflags = protoflags;
    if (R_UNLIKELY ((ret->mid = r_strdup_size (mid, size)) == NULL && mid != NULL)) {
      r_free (ret);
      return NULL;
    }
    ret->trans = NULL;
    ret->bundled = FALSE;

    r_ptr_array_init (&ret->candidates);
    ret->endofcandidates = FALSE;

    ret->params = NULL;
    /* RFC 8841: a data channel defaults to SCTP port 5000 and a maximum
     * message size of 65536 bytes (the value assumed when a=max-message-size
     * is absent). A max message size of 0 means "no limit". */
    ret->sctpport = (proto == R_RTC_PROTO_SCTP) ? 5000 : 0;
    ret->maxmessagesize = (proto == R_RTC_PROTO_SCTP) ? 65536 : 0;

    ret->typestr = NULL;
    ret->protostr = NULL;
    r_ptr_array_init (&ret->fmt);
    ret->midmade = FALSE;
    ret->bundleonly = FALSE;
  }

  return ret;
}

RRtcMediaLineInfo *
r_rtc_media_line_info_new_from_str (const rchar * mid, rssize size, RRtcDirection dir,
    const rchar * type, rssize tsize, const rchar * proto, rssize psize)
{
  RRtcMediaLineInfo * ret;
  RRtcProtocolFlags pf;
  RRtcProtocol p = r_rtc_protocol_from_string (proto, psize, &pf);

  if ((ret = r_rtc_media_line_info_new (mid, size, dir,
          r_rtc_media_type_from_string (type, tsize), p, pf)) != NULL) {
    const RStrReplace strs[] = {
      { &ret->typestr,  type,   tsize },
      { &ret->protostr, proto,  psize },
    };

    if (R_UNLIKELY (!r_str_replace_all (strs, R_N_ELEMENTS (strs)))) {
      r_rtc_media_line_info_unref (ret);
      ret = NULL;
    }
  }

  return ret;
}

RRtcError
r_rtc_media_line_info_add_fmt (RRtcMediaLineInfo * mline,
    const rchar * fmt, rssize size)
{
  rchar * dup;

  if (R_UNLIKELY (mline == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (fmt == NULL || size == 0 || *fmt == 0)) return R_RTC_INVAL;

  if (R_UNLIKELY ((dup = r_strdup_size (fmt, size)) == NULL))
    return R_RTC_OOM;

  return r_rtc_array_take (&mline->fmt, dup, r_free);
}

RRtcError
r_rtc_media_line_info_take_ice_candidate (RRtcMediaLineInfo * mline,
    RRtcIceCandidate * candidate)
{
  if (R_UNLIKELY (candidate == NULL)) return R_RTC_INVAL;

  return r_rtc_array_take (&mline->candidates, candidate, r_rtc_ice_candidate_unref);
}


static void
r_rtc_session_description_free (RRtcSessionDescription * sd)
{
  r_free (sd->conn_addr);
  r_free (sd->conn_addrtype);
  r_free (sd->conn_nettype);
  r_free (sd->orig_addr);
  r_free (sd->orig_addrtype);
  r_free (sd->orig_nettype);
  r_free (sd->session_id);
  r_free (sd->session_name);
  r_free (sd->username);

  r_hash_table_unref (sd->transport);
  r_ptr_array_clear (&sd->mline);

  if (sd->notify != NULL)
    sd->notify (sd->data);
  r_free (sd);
}

RRtcSessionDescription *
r_rtc_session_description_new (RRtcSignalType type)
{
  RRtcSessionDescription * ret;

  if ((ret = r_mem_new0 (RRtcSessionDescription)) != NULL) {
    r_ref_init (ret, r_rtc_session_description_free);
    ret->type = type;
    ret->dir = R_RTC_DIR_SEND_RECV;

    if (R_UNLIKELY ((ret->transport = r_hash_table_new_full (r_str_hash, r_str_equal,
              NULL, r_rtc_transport_info_unref)) == NULL)) {
      r_free (ret);
      return NULL;
    }
    r_ptr_array_init (&ret->mline);
  }

  return ret;
}

/* A copy of @chunk, or NULL when it has no string. */
static rchar *
r_rtc_str_chunk_dup (const RStrChunk * chunk, rboolean * oom)
{
  rchar * ret;

  if (R_UNLIKELY ((ret = r_str_chunk_dup (chunk)) == NULL && chunk->str != NULL))
    *oom = TRUE;
  return ret;
}

/* The value of the attribute of @media, or else that of @sdp. */
static rchar *
r_rtc_sdp_attrib_dup_value (RSdpMediaBuf * media, RSdpBuf * sdp,
    const rchar * field, rboolean * oom)
{
  const RStrChunk * val;

  if (((val = r_sdp_media_buf_attrib_find (media, field, -1, NULL)) != NULL && val->str != NULL) ||
      (val = r_sdp_buf_attrib_find (sdp, field, -1, NULL)) != NULL)
    return r_rtc_str_chunk_dup (val, oom);
  return NULL;
}

/* The direction among the attributes, or @def if there is none (RFC 8866 section 6.7). */
static RRtcDirection
r_rtc_sdp_attrib_direction (const RStrKV * attrib, rsize acount, RRtcDirection def)
{
  if (r_sdp_attrib_check (attrib, acount, R_STR_WITH_SIZE_ARGS ("sendrecv")) == R_SDP_OK)
    return R_RTC_DIR_SEND_RECV;
  if (r_sdp_attrib_check (attrib, acount, R_STR_WITH_SIZE_ARGS ("sendonly")) == R_SDP_OK)
    return R_RTC_DIR_SEND_ONLY;
  if (r_sdp_attrib_check (attrib, acount, R_STR_WITH_SIZE_ARGS ("recvonly")) == R_SDP_OK)
    return R_RTC_DIR_RECV_ONLY;
  if (r_sdp_attrib_check (attrib, acount, R_STR_WITH_SIZE_ARGS ("inactive")) == R_SDP_OK)
    return R_RTC_DIR_NONE;

  return def;
}

/* Apply the restrictions of an "a=rid" line (the text after "<id> <dir>",
 * RFC 8851) onto @enc. Only restrictions with a matching encoding field are
 * kept; "max-width"/"max-height" and unknown params are ignored. */
static void
r_rtc_session_description_apply_rid_restrictions (
    RRtcRtpEncodingParameters * enc, RStrChunk * rest)
{
  while (rest->size > 0) {
    RStrChunk tok = R_STR_CHUNK_INIT;
    RStrChunk key = R_STR_CHUNK_INIT, val = R_STR_CHUNK_INIT;

    r_str_chunk_split (rest, ";", &tok, NULL);
    if (r_str_chunk_split (&tok, "=", &key, &val, NULL) < 2)
      continue;

    if (r_str_chunk_cmp (&key, R_STR_WITH_SIZE_ARGS ("pt")) == 0)
      enc->pt = (RRTPPayloadType)r_str_to_uint8_size (val.str, (rssize)val.size, NULL, 10, NULL);
    else if (r_str_chunk_cmp (&key, R_STR_WITH_SIZE_ARGS ("max-fps")) == 0)
      enc->maxfr = r_str_to_uint_size (val.str, (rssize)val.size, NULL, 10, NULL);
    else if (r_str_chunk_cmp (&key, R_STR_WITH_SIZE_ARGS ("max-br")) == 0)
      enc->maxbr = r_str_to_uint64_size (val.str, (rssize)val.size, NULL, 10, NULL);
  }
}

static RRtcRtpEncodingParameters *
r_rtc_session_description_encoding_by_rid (RRtcRtpParameters * params,
    const RStrChunk * rid)
{
  rsize i;

  for (i = 0; i < r_rtc_rtp_parameters_encoding_count (params); i++) {
    RRtcRtpEncodingParameters * enc =
        r_rtc_rtp_parameters_get_encoding (params, i);
    if (r_str_chunk_cmp (rid, enc->id, -1) == 0)
      return enc;
  }

  return NULL;
}

/* Walk an "a=simulcast" value (RFC 8853) and mark every layer flagged with a
 * leading '~' (initially paused) as inactive. Streams are ';'-separated,
 * alternatives ','-separated, and the "send"/"recv" keywords are skipped. */
static void
r_rtc_session_description_apply_simulcast (RRtcRtpParameters * params,
    const RStrChunk * scval)
{
  RStrChunk rest = *scval;

  while (rest.size > 0) {
    RStrChunk grp = R_STR_CHUNK_INIT;

    r_str_chunk_split (&rest, " ", &grp, NULL);
    if (grp.size == 0 ||
        r_str_chunk_cmp (&grp, R_STR_WITH_SIZE_ARGS ("send")) == 0 ||
        r_str_chunk_cmp (&grp, R_STR_WITH_SIZE_ARGS ("recv")) == 0)
      continue;

    while (grp.size > 0) {
      RStrChunk alts = R_STR_CHUNK_INIT;

      r_str_chunk_split (&grp, ";", &alts, NULL);
      while (alts.size > 0) {
        RStrChunk id = R_STR_CHUNK_INIT;

        r_str_chunk_split (&alts, ",", &id, NULL);
        if (id.size > 0 && id.str[0] == '~') {
          RRtcRtpEncodingParameters * enc;

          id.str++;
          id.size--;
          if ((enc = r_rtc_session_description_encoding_by_rid (params,
                  &id)) != NULL)
            enc->active = FALSE;
        }
      }
    }
  }
}

static RRtcRtpParameters *
r_rtc_session_description_create_sdp_rtp_params (const rchar * mid,
    RSdpMediaBuf * media, RSdpBuf * sdp, rboolean * oom)
{
  RRtcRtpParameters * ret;

  if ((ret = r_rtc_rtp_parameters_new (mid, -1)) != NULL) {
    ruint32 * ssrcs;
    ruint16 extmapid;
    rsize start, i, j, ssrccount;
    RRtcRtcpFlags rtcpflags = R_RTC_RTCP_NONE;
    RRtcRtpCodecParameters * codec;
    RRtcRtpEncodingParameters * encoding;
    const RStrChunk * cur;
    RStrChunk chunk;

    for (i = 0; i < r_sdp_media_buf_fmt_count (media); i++) {
      RStrChunk rtpmap = R_STR_CHUNK_INIT, name = R_STR_CHUNK_INIT;
      RRTPPayloadType pt;
      ruint rate = 0, ch = 1;

      pt = (RRTPPayloadType)r_sdp_media_buf_fmt_uint (media, i);
      if (r_sdp_media_buf_rtpmap_for_fmt (media,
          media->fmt[i].str, media->fmt[i].size, &rtpmap) == R_SDP_OK) {
        RStrChunk r[2] = { R_STR_CHUNK_INIT, R_STR_CHUNK_INIT };
        rsize len = r_str_chunk_split (&rtpmap, "/", &name, &r[0], &r[1], NULL);

        if (len > 1)
          rate = r_str_to_uint_size (r[0].str, (rssize)r[0].size, NULL, 10, NULL);
        if (len > 2)
          ch = r_str_to_uint_size (r[1].str, (rssize)r[1].size, NULL, 10, NULL);
      }

      if ((codec = r_rtc_rtp_codec_parameters_new (name.str, name.size,
              pt, rate, ch)) != NULL) {
        if (r_sdp_media_buf_fmtp_for_fmt (media,
            media->fmt[i].str, media->fmt[i].size, &chunk) == R_SDP_OK) {
          codec->fmtp = r_rtc_str_chunk_dup (&chunk, oom);
        }

        start = 0;
        while (r_sdp_media_buf_rtcpfb_for_fmt (media,
            media->fmt[i].str, media->fmt[i].size, &chunk, &start) == R_SDP_OK) {
          *oom |= r_rtc_array_take (&codec->rtcpfb,
              r_rtc_str_chunk_dup (&chunk, oom), r_free) != R_RTC_OK;
          start++;
        }

        *oom |= r_rtc_rtp_parameters_take_codec (ret, codec) != R_RTC_OK;
      } else {
        *oom = TRUE;
      }
    }

    /* RTCP ssrc and cname */
    if (r_sdp_media_buf_has_attrib (media, "rtcp-mux", -1) ||
        r_sdp_buf_has_attrib (sdp, "rtcp-mux", -1)) /* remove session-level check?*/
      rtcpflags |= R_RTC_RTCP_MUX;
    if (r_sdp_media_buf_has_attrib (media, "rtcp-mux-only", -1))
      rtcpflags |= R_RTC_RTCP_MUX | R_RTC_RTCP_MUX_ONLY;
    if (r_sdp_media_buf_has_attrib (media, "rtcp-rsize", -1))
      rtcpflags |= R_RTC_RTCP_RSIZE;

    if ((ssrcs = r_sdp_media_buf_source_specific_sources_full (media,
            &ssrccount, oom)) != NULL) {
      RStrChunk cname = R_STR_CHUNK_INIT;
      RHashTable * fidmap = r_hash_table_new (NULL, NULL);
      RHashTable * revmap = r_hash_table_new (NULL, NULL);
      rchar * fecmechanism = NULL;

      if (R_UNLIKELY (fidmap == NULL || revmap == NULL)) {
        *oom = TRUE;
        goto ssrcs_done;
      }

      /* Prepare FID SSRCs map encodings */
      start = 0;
      while (r_sdp_media_buf_ssrc_group_attrib (media,
            R_STR_WITH_SIZE_ARGS ("FID"), &chunk, &start) == R_SDP_OK) {
        const rchar * cend = chunk.str + chunk.size, * end;
        ruint32 ssrc[2];

        if ((ssrc[0] = r_str_to_uint32_size (chunk.str, (rssize)chunk.size, &end, 10, NULL)) > 0) {
          while (end < cend &&
              (ssrc[1] = r_str_to_uint32_size (end + 1, (rssize)(cend - end - 1), &end, 10, NULL)) > 0) {
            *oom |= r_hash_table_insert (fidmap, RUINT_TO_POINTER (ssrc[1]),
                RUINT_TO_POINTER (ssrc[0])) != R_HASH_TABLE_OK;
            *oom |= r_hash_table_insert (revmap, RUINT_TO_POINTER (ssrc[0]),
                RUINT_TO_POINTER (ssrc[1])) != R_HASH_TABLE_OK;
          }
        }

        start++;
      }

      /* RTCP */
      r_sdp_media_buf_source_specific_media_attrib (media, ssrcs[0],
          R_STR_WITH_SIZE_ARGS ("cname"), &cname);
      *oom |= r_rtc_rtp_parameters_set_rtcp (ret, cname.str, cname.size,
          ssrcs[0], rtcpflags) == R_RTC_OOM;

      /* encodings */
      for (j = 0; j < r_rtc_rtp_parameters_codec_count (ret); j++) {
        codec = r_rtc_rtp_parameters_get_codec (ret, j);

        if (codec->kind == R_RTC_CODEC_KIND_FEC) {
          if (fecmechanism == NULL) {
            fecmechanism = r_strdup (codec->name);
          } else {
            rchar * newfecm = r_strprintf ("%s+%s", fecmechanism, codec->name);
            r_free (fecmechanism);
            fecmechanism = newfecm;
          }
          *oom |= fecmechanism == NULL;
          continue;
        }

        if (codec->kind == R_RTC_CODEC_KIND_RTX ||
            codec->kind == R_RTC_CODEC_KIND_SUPPLEMENTAL)
          continue;

        for (i = 0; i < ssrccount; i++) {
          if (r_hash_table_contains (fidmap, RUINT_TO_POINTER (ssrcs[i])) == R_HASH_TABLE_OK)
            continue;

          *oom |= r_rtc_rtp_parameters_add_encoding_simple (ret, ssrcs[i], codec->pt) != R_RTC_OK;
        }
      }

      /* FEC for encodings */
      if (fecmechanism != NULL) {
        for (i = 0; i < r_rtc_rtp_parameters_encoding_count (ret); i++) {
          encoding = r_rtc_rtp_parameters_get_encoding (ret, i);

          encoding->fec.ssrc = (ruint32)RPOINTER_TO_SIZE (
              r_hash_table_lookup (revmap, RUINT_TO_POINTER (encoding->ssrc)));
          encoding->fec.mechanism = r_strdup (fecmechanism);
          *oom |= encoding->fec.mechanism == NULL;
        }
      }

      /* RTX for encodings */
      for (j = 0; j < r_rtc_rtp_parameters_codec_count (ret); j++) {
        codec = r_rtc_rtp_parameters_get_codec (ret, j);

        if (codec->kind == R_RTC_CODEC_KIND_RTX) {
          rchar * apt;
          RRTPPayloadType pt;

          /* Find associated pt */
          if ((apt = r_str_ptr_of_str_case (codec->fmtp, -1, R_STR_WITH_SIZE_ARGS ("apt="))) == NULL)
            continue;
          if ((pt = r_str_to_uint8 (apt + 4, NULL, 10, NULL)) == 0)
            continue;

          for (i = 0; i < r_rtc_rtp_parameters_encoding_count (ret); i++) {
            encoding = r_rtc_rtp_parameters_get_encoding (ret, i);

            if (encoding->pt == pt)
              encoding->rtx.ssrc = (ruint32)RPOINTER_TO_SIZE (
                  r_hash_table_lookup (revmap, RUINT_TO_POINTER (encoding->ssrc)));
          }
        }
      }

ssrcs_done:
      r_free (fecmechanism);
      if (fidmap != NULL)
        r_hash_table_unref (fidmap);
      if (revmap != NULL)
        r_hash_table_unref (revmap);
      r_free (ssrcs);
    } else {
      r_rtc_rtp_parameters_set_rtcp (ret, NULL, 0, 0, rtcpflags);
    }

    /* header extensions */
    start = 0;
    while (r_sdp_media_buf_extmap_attrib (media, &extmapid, &chunk, &start) == R_SDP_OK) {
      *oom |= r_rtc_rtp_parameters_take_hdrext (ret,
          r_rtc_rtp_hdrext_parameters_new (chunk.str, chunk.size, extmapid)) != R_RTC_OK;
      start++;
    }

    /* RID / simulcast layers (RFC 8851 / RFC 8853). A simulcast offer does
     * not signal per-layer SSRCs; each layer is named by its RID and demuxed
     * from the rtp-stream-id header extension at runtime. Create one encoding
     * per declared RID so the listener can bind an SSRC to it. */
    start = 0;
    while ((cur = r_sdp_media_buf_attrib_find (media, "rid", -1, &start)) != NULL) {
      RStrChunk val = *cur;
      RStrChunk id = R_STR_CHUNK_INIT, dir = R_STR_CHUNK_INIT;
      RStrChunk rest = R_STR_CHUNK_INIT;

      r_str_chunk_split (&val, " ", &id, &dir, &rest, NULL);
      if (id.size > 0 && id.size <= R_RTC_RID_MAX) {
        if ((encoding = r_rtc_rtp_encoding_parameters_new (0, (RRTPPayloadType)0)) != NULL) {
          r_memcpy (encoding->id, id.str, id.size);
          encoding->id[id.size] = 0;
          r_rtc_session_description_apply_rid_restrictions (encoding, &rest);
          *oom |= r_rtc_rtp_parameters_take_encoding (ret, encoding) != R_RTC_OK;
        } else {
          *oom = TRUE;
        }
      }
      start++;
    }

    if ((cur = r_sdp_media_buf_attrib_find (media, "simulcast", -1, NULL)) != NULL)
      r_rtc_session_description_apply_simulcast (ret, cur);
  } else {
    *oom = TRUE;
  }

  return ret;
}

static RMsgDigestType
r_rtc_sdp_split_fingerprint (const RStrChunk * val, RStrChunk * fingerprint)
{
  RStrChunk rest = *val, md;
  RMsgDigestType type = R_MSG_DIGEST_TYPE_NONE;

  if (r_str_chunk_split (&rest, " ", &md, fingerprint, NULL) == 2)
    type = r_msg_digest_type_from_str (md.str, md.size);
  return r_rtc_dtls_is_fingerprint_md (type) ? type : R_MSG_DIGEST_TYPE_NONE;
}

/* RFC 8122 section 5.1: there can be several, and those with the best hash are what counts. */
static void
r_rtc_session_description_parse_sdp_fingerprint (RRtcDtlsTransportParameters * dtls,
    const RStrKV * attrib, rsize acount, rboolean * oom)
{
  const RStrChunk * cur;
  RStrChunk f;
  RMsgDigestType type;
  rsize start, i, count = 0;

  dtls->md = R_MSG_DIGEST_TYPE_NONE;
  for (start = 0; (cur = r_sdp_attrib_find (attrib, acount,
          R_STR_WITH_SIZE_ARGS ("fingerprint"), &start)) != NULL; start++) {
    if ((type = r_rtc_sdp_split_fingerprint (cur, &f)) > dtls->md) {
      dtls->md = type;
      count = 0;
    }
    if (type == dtls->md)
      count++;
  }

  if (dtls->md == R_MSG_DIGEST_TYPE_NONE)
    return;
  if (count > 1 && R_UNLIKELY ((dtls->more = r_mem_new0_n (rchar *, count)) == NULL)) {
    *oom = TRUE;
    return;
  }

  for (start = i = 0; i < count && !*oom && (cur = r_sdp_attrib_find (attrib, acount,
          R_STR_WITH_SIZE_ARGS ("fingerprint"), &start)) != NULL; start++) {
    if (r_rtc_sdp_split_fingerprint (cur, &f) != dtls->md)
      continue;
    *(i == 0 ? &dtls->fingerprint : &dtls->more[i - 1]) = r_rtc_str_chunk_dup (&f, oom);
    i++;
  }
}

static void
r_rtc_session_description_parse_sdp_transport (RRtcTransportInfo * trans,
    RSdpMediaBuf * media, RSdpBuf * sdp, rboolean * oom)
{
  const RStrChunk * cur;

  /* FIXME: Support multiple c= lines */
  if (r_sdp_media_buf_conn_count (media) == 1 && r_sdp_media_buf_conn_addrcount (media, 0) == 1)
    trans->addr = r_sdp_connection_buf_to_socket_address_full (&media->conn[0], media->port, oom);
  /* RFC 8866 section 5.7 */
  trans->sessionconn = r_sdp_media_buf_conn_count (media) == 0 && r_sdp_buf_conn_addrcount (sdp) > 0;
  trans->port = (ruint16) media->port;

  /* ICE */
  trans->rtp.ice.ufrag = r_rtc_sdp_attrib_dup_value (media, sdp, "ice-ufrag", oom);
  trans->rtp.ice.pwd = r_rtc_sdp_attrib_dup_value (media, sdp, "ice-pwd", oom);
  trans->rtp.ice.lite = r_sdp_media_buf_has_attrib (media, "ice-lite", -1) ||
    r_sdp_buf_has_attrib (sdp, "ice-lite", -1);

  /* DTLS */
  if ((cur = r_sdp_media_buf_attrib_find (media, "setup", -1, NULL)) != NULL ||
      (cur = r_sdp_buf_attrib_find (sdp, "setup", -1, NULL)) != NULL) {
    if (r_str_chunk_casecmp (cur, R_STR_WITH_SIZE_ARGS ("passive")) == 0)
      trans->rtp.dtls.role = R_RTC_ROLE_SERVER;
    else if (r_str_chunk_casecmp (cur, R_STR_WITH_SIZE_ARGS ("active")) == 0)
      trans->rtp.dtls.role = R_RTC_ROLE_CLIENT;
    else
      trans->rtp.dtls.role = R_RTC_ROLE_AUTO;

    if (r_sdp_media_buf_has_attrib (media, "fingerprint", -1))
      r_rtc_session_description_parse_sdp_fingerprint (&trans->rtp.dtls, media->attrib, media->acount, oom);
    else
      r_rtc_session_description_parse_sdp_fingerprint (&trans->rtp.dtls, sdp->attrib, sdp->acount, oom);

    /* This one is for media only. */
    if ((cur = r_sdp_media_buf_attrib_find (media, "tls-id", -1, NULL)) != NULL &&
        r_rtc_is_tls_id (cur->str, cur->size))
      trans->rtp.dtls.tlsid = r_rtc_str_chunk_dup (cur, oom);
  }

  if (!trans->rtcpmux) {
    const RStrReplace strs[] = {
      { &trans->rtcp.ice.ufrag,         trans->rtp.ice.ufrag,         -1 },
      { &trans->rtcp.ice.pwd,           trans->rtp.ice.pwd,           -1 },
      { &trans->rtcp.dtls.fingerprint,  trans->rtp.dtls.fingerprint,  -1 },
      { &trans->rtcp.dtls.tlsid,        trans->rtp.dtls.tlsid,        -1 },
    };

    *oom |= !r_str_replace_all (strs, R_N_ELEMENTS (strs));
    trans->rtcp.ice.lite  = trans->rtp.ice.lite;

    trans->rtcp.dtls.role = trans->rtp.dtls.role;
    trans->rtcp.dtls.md   = trans->rtp.dtls.md;
    *oom |= trans->rtp.dtls.more != NULL &&
      (trans->rtcp.dtls.more = r_strv_copy (trans->rtp.dtls.more)) == NULL;
  }
}


/* The index of the media line whose transport is that of @group, the first one with a port
 * (RFC 9143 section 7.3.1), or the number of media lines if none has. */
static rsize
r_rtc_sdp_find_tagged (const RSdpBuf * sdp, RStrChunk group)
{
  const RStrChunk * mid;
  RStrChunk cur;
  rsize i;

  while (r_str_chunk_split (&group, " ", &cur, NULL) > 0) {
    if (cur.size == 0) continue;

    for (i = 0; i < sdp->mcount; i++) {
      if (sdp->media[i].port != 0 &&
          (mid = r_sdp_media_buf_attrib_find (&sdp->media[i], "mid", -1, NULL)) != NULL &&
          r_str_chunk_cmp (mid, cur.str, (rssize)cur.size) == 0)
        return i;
    }
  }

  return sdp->mcount;
}

/* The mid of the media line whose transport @media has as it is in a bundle, or NULL.
 * @tags has what was found for each group, as looking for it takes a while. */
static const RStrChunk *
r_rtc_sdp_find_bundle_tag (const RSdpBuf * sdp, const RSdpMediaBuf * media,
    const RStrChunk * mid, RHashTable * tags, rboolean * oom)
{
  RStrChunk group = R_STR_CHUNK_INIT;
  rsize idx;

  /* RFC 9143 section 7.3: this one is disabled */
  if (media->port == 0 && !r_sdp_media_buf_has_attrib (media, "bundle-only", -1))
    return NULL;
  if (r_sdp_buf_find_grouping (sdp, &group, R_STR_WITH_SIZE_ARGS ("BUNDLE"),
        mid->str, (rssize)mid->size) != R_SDP_OK)
    return NULL;

  if ((idx = RPOINTER_TO_SIZE (r_hash_table_lookup (tags, group.str))) == 0) {
    idx = r_rtc_sdp_find_tagged (sdp, group) + 1;
    *oom |= r_hash_table_insert (tags, group.str, RSIZE_TO_POINTER (idx)) != R_HASH_TABLE_OK;
  }

  return idx <= sdp->mcount ?
    r_sdp_media_buf_attrib_find (&sdp->media[idx - 1], "mid", -1, NULL) : NULL;
}

static void
r_rtc_session_description_parse_sdp_mline (RRtcSessionDescription * sd,
    rsize mlineidx, RSdpBuf * sdp, RHashTable * tags, rboolean * oom)
{
  RSdpMediaBuf * media = &sdp->media[mlineidx];
  const RStrChunk * mid;
  RStrChunk trans = R_STR_CHUNK_INIT;
  RStrChunk midchunk = R_STR_CHUNK_INIT;
  RRtcTransportInfo * tinfo;
  RRtcMediaLineInfo * mline;
  rboolean rtcpmux, bundled;
  RRtcDirection dir;

  if ((mid = r_sdp_media_buf_attrib_find (media, "mid", 3, NULL)) != NULL) {
    const RStrChunk * tag = r_rtc_sdp_find_bundle_tag (sdp, media, mid, tags, oom);

    bundled = tag != NULL;
    trans = bundled ? *tag : *mid;
  } else {
    /* FIXME: Better way of generating some form of random??? */
    const RStrChunk * last = &media->fmt[media->fmtcount - 1];

    if (media->acount > 0) {
      const RStrKV * attrib = &media->attrib[media->acount - 1];
      last = attrib->val.str != NULL ? &attrib->val : &attrib->key;
    }
    midchunk.str = r_strprintf ("%"RSIZE_MODIFIER"x-%"RSIZE_FMT, r_str_hash_sized (media->type.str,
          last->str + last->size - media->type.str), mlineidx);
    if (R_UNLIKELY (midchunk.str == NULL)) {
      *oom = TRUE;
      return;
    }
    midchunk.size = r_strlen (midchunk.str);
    mid = &midchunk;
    r_memcpy (&trans, mid, sizeof (RStrChunk));
    bundled = FALSE;
  }

  rtcpmux = r_sdp_media_buf_has_attrib (media, "rtcp-mux", -1) ||
    r_sdp_buf_has_attrib (sdp, "rtcp-mux", -1);

  dir = r_rtc_sdp_attrib_direction (media->attrib, media->acount, sd->dir);

  /* TRANSPORT */
  if ((tinfo = r_rtc_transport_info_new_full (mid->str, mid->size, NULL, rtcpmux)) != NULL) {
    RRtcError res;

    r_rtc_session_description_parse_sdp_transport (tinfo, media, sdp, oom);
    if (R_UNLIKELY ((res = r_rtc_session_description_take_transport (sd, tinfo)) == R_RTC_OOM))
      *oom = TRUE;
    else if (R_UNLIKELY (res != R_RTC_OK))
      r_rtc_transport_info_unref (tinfo);
  } else if (mid->size > 0 && mid->str[0] != 0) {
    *oom = TRUE;
  }

  /* MEDIA LINE */
  if ((mline = r_rtc_media_line_info_new_from_str (mid->str, mid->size, dir,
          media->type.str, media->type.size, media->proto.str, media->proto.size)) != NULL) {
    RRtcIceCandidate * cand;
    const RStrChunk * cur;
    rsize i;

    mline->params = r_rtc_session_description_create_sdp_rtp_params (mline->mid, media, sdp, oom);
    mline->trans = r_rtc_str_chunk_dup (&trans, oom);
    mline->bundled = bundled;
    mline->midmade = midchunk.str != NULL;
    mline->bundleonly = bundled && media->port == 0;

    if (mline->proto == R_RTC_PROTO_SCTP) {
      /* RFC 8841 data-channel attributes; each keeps its default from _new
       * (sctp-port 5000, max-message-size 65536) when absent. */
      const RStrChunk * cur;
      rsize idx = 0;

      if ((cur = r_sdp_media_buf_attrib_find (media, "sctp-port", -1, &idx)) != NULL)
        mline->sctpport = r_str_to_uint16_size (cur->str, cur->size, NULL, 10, NULL);
      idx = 0;
      if ((cur = r_sdp_media_buf_attrib_find (media, "max-message-size", -1, &idx)) != NULL)
        mline->maxmessagesize = r_str_to_uint32_size (cur->str, cur->size, NULL, 10, NULL);
    }

    for (i = 0; i < r_sdp_media_buf_fmt_count (media); i++) {
      *oom |= r_rtc_media_line_info_add_fmt (mline,
          media->fmt[i].str, (rssize)media->fmt[i].size) == R_RTC_OOM;
    }

    for (i = 0; (cur = r_sdp_media_buf_attrib_find (media, "candidate", -1, &i)) != NULL; i++) {
      if ((cand = r_rtc_ice_candidate_new_from_sdp_attrib_value_full (cur->str, cur->size, oom)) != NULL)
        *oom |= r_rtc_media_line_info_take_ice_candidate (mline, cand) != R_RTC_OK;
    }
    mline->endofcandidates = r_sdp_media_buf_has_attrib (media, "end-of-candidates", -1);

    *oom |= r_rtc_session_description_take_media_line (sd, mline) != R_RTC_OK;
  } else {
    *oom = TRUE;
  }

  r_free (midchunk.str);
}

static void
r_rtc_session_description_parse_sdp (RRtcSessionDescription * sd, RSdpBuf * sdp,
    rboolean * oom)
{
  RHashTable * tags;
  rsize i;

  sd->username = r_rtc_str_chunk_dup (&sdp->orig.username, oom);
  sd->session_id = r_rtc_str_chunk_dup (&sdp->orig.sess_id, oom);
  sd->session_ver = r_sdp_buf_orig_session_version_u64 (sdp);
  sd->orig_nettype = r_rtc_str_chunk_dup (&sdp->orig.nettype, oom);
  sd->orig_addrtype = r_rtc_str_chunk_dup (&sdp->orig.addrtype, oom);
  sd->orig_addr = r_rtc_str_chunk_dup (&sdp->orig.addr, oom);
  sd->session_name = r_rtc_str_chunk_dup (&sdp->session_name, oom);
  sd->conn_nettype = r_rtc_str_chunk_dup (&sdp->conn.nettype, oom);
  sd->conn_addrtype = r_rtc_str_chunk_dup (&sdp->conn.addrtype, oom);
  sd->conn_addr = r_rtc_str_chunk_dup (&sdp->conn.addr, oom);
  sd->conn_ttl = sdp->conn.ttl;
  sd->conn_addrcount = sdp->conn.addrcount;
  if (sdp->tcount > 0) {
    sd->tstart = r_str_to_uint64_size (sdp->time[0].start.str, (rssize)sdp->time[0].start.size, NULL, 10, NULL);
    sd->tstop = r_str_to_uint64_size (sdp->time[0].stop.str, (rssize)sdp->time[0].stop.size, NULL, 10, NULL);
  }
  sd->dir = r_rtc_sdp_attrib_direction (sdp->attrib, sdp->acount, sd->dir);

  if (R_UNLIKELY ((tags = r_hash_table_new (NULL, NULL)) == NULL)) {
    *oom = TRUE;
    return;
  }

  for (i = 0; i < r_sdp_buf_media_count (sdp) && !*oom; i++)
    r_rtc_session_description_parse_sdp_mline (sd, i, sdp, tags, oom);
  r_hash_table_unref (tags);
}

RRtcSessionDescription *
r_rtc_session_description_new_from_sdp (RRtcSignalType type,
    RBuffer * buf, RRtcError * error)
{
  RRtcSessionDescription * ret;
  RRtcError err = R_RTC_OK;
  RSdpBuf sdp;

  if (R_UNLIKELY (buf == NULL)) {
    if (error != NULL) *error = R_RTC_INVAL;
    return NULL;
  }

  if ((ret = r_rtc_session_description_new (type)) != NULL) {
    RSdpResult res;

    if ((res = r_sdp_buffer_map (&sdp, buf)) == R_SDP_OK) {
      rboolean oom = FALSE;

      ret->data = r_buffer_ref (buf);
      ret->notify = r_buffer_unref;
      r_rtc_session_description_parse_sdp (ret, &sdp, &oom);
      if (R_UNLIKELY (oom))
        err = R_RTC_OOM;
      r_sdp_buffer_unmap (&sdp, buf);
    } else {
      err = res == R_SDP_OOM ? R_RTC_OOM : R_RTC_MAP_ERROR;
    }

    if (R_UNLIKELY (err != R_RTC_OK)) {
      r_rtc_session_description_unref (ret);
      ret = NULL;
    }
  } else {
    err = R_RTC_OOM;
  }

  if (error != NULL) *error = err;
  return ret;
}

RRtcMediaLineInfo *
r_rtc_session_description_get_media_line (RRtcSessionDescription * sd,
    const rchar * mid, rssize size)
{
  rsize i;

  for (i = 0; i < r_rtc_session_description_media_line_count (sd); i++) {
    RRtcMediaLineInfo * mline;

    mline = r_rtc_session_description_get_media_line_by_idx (sd, i);
    if (r_strcasecmp_size (mline->mid, -1, mid, size) == 0)
      return mline;
  }

  return NULL;
}

RRtcError
r_rtc_session_description_set_originator_full (RRtcSessionDescription * sd,
    const rchar * username, rssize usize, const rchar * sid, rssize sidsize,
    ruint64 sver, const rchar * nettype, rssize ntsize,
    const rchar * addrtype, rssize atsize, const rchar * addr, rssize asize)
{
  const RStrReplace strs[] = {
    { &sd->username,      username, usize   },
    { &sd->session_id,    sid,      sidsize },
    { &sd->orig_nettype,  nettype,  ntsize  },
    { &sd->orig_addrtype, addrtype, atsize  },
    { &sd->orig_addr,     addr,     asize   },
  };

  if (R_UNLIKELY (!r_str_replace_all (strs, R_N_ELEMENTS (strs)))) return R_RTC_OOM;
  sd->session_ver = sver;
  return R_RTC_OK;
}

/* Map a socket address to its SDP address type ("IP4"/"IP6") and an
 * allocated address string.  Returns FALSE for unsupported families. */
static rboolean
r_rtc_sdp_addr_parts (RSocketAddress * addr,
    const rchar ** addrtype, rchar ** addrstr)
{
  switch (r_socket_address_get_family (addr)) {
    case R_SOCKET_FAMILY_IPV4:
      *addrtype = "IP4";
      *addrstr = r_socket_address_ipv4_to_str (addr, FALSE);
      return TRUE;
    case R_SOCKET_FAMILY_IPV6:
      *addrtype = "IP6";
      *addrstr = r_socket_address_ipv6_to_str (addr, FALSE);
      return TRUE;
    default:
      return FALSE;
  }
}

RRtcError
r_rtc_session_description_set_originator_addr (RRtcSessionDescription * sd,
    const rchar * username, rssize usize, const rchar * sid, rssize sidsize,
    ruint64 sver, RSocketAddress * addr)
{
  RRtcError ret;
  const rchar * addrtype;
  rchar * addrstr;

  if (R_UNLIKELY (addr == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (!r_rtc_sdp_addr_parts (addr, &addrtype, &addrstr)))
    return R_RTC_INVAL;

  if (R_UNLIKELY (addrstr == NULL)) return R_RTC_OOM;

  ret = r_rtc_session_description_set_originator_full (sd,
      username, usize, sid, sidsize, sver, R_STR_WITH_SIZE_ARGS ("IN"),
      addrtype, -1, addrstr, -1);

  r_free (addrstr);
  return ret;
}

RRtcError
r_rtc_session_description_set_session_name (RRtcSessionDescription * sd,
    const rchar * name, rssize size)
{
  const RStrReplace str = { &sd->session_name, name, size };
  return r_str_replace_all (&str, 1) ? R_RTC_OK : R_RTC_OOM;
}

RRtcError
r_rtc_session_description_set_connection_full (RRtcSessionDescription * sd,
    const rchar * nettype, rssize ntsize,
    const rchar * addrtype, rssize atsize, const rchar * addr, rssize asize)
{
  const RStrReplace strs[] = {
    { &sd->conn_nettype,  nettype,  ntsize },
    { &sd->conn_addrtype, addrtype, atsize },
    { &sd->conn_addr,     addr,     asize  },
  };

  if (R_UNLIKELY (!r_str_replace_all (strs, R_N_ELEMENTS (strs))))
    return R_RTC_OOM;

  sd->conn_ttl = 0;
  sd->conn_addrcount = addr != NULL ? 1 : 0;
  return R_RTC_OK;
}

RRtcError
r_rtc_session_description_set_connection_addr (RRtcSessionDescription * sd,
    RSocketAddress * addr)
{
  RRtcError ret;
  const rchar * addrtype;
  rchar * addrstr;

  if (R_UNLIKELY (addr == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (!r_rtc_sdp_addr_parts (addr, &addrtype, &addrstr)))
    return R_RTC_INVAL;

  if (R_UNLIKELY (addrstr == NULL)) return R_RTC_OOM;

  ret = r_rtc_session_description_set_connection_full (sd,
      R_STR_WITH_SIZE_ARGS ("IN"), addrtype, -1, addrstr, -1);

  r_free (addrstr);
  return ret;
}


RRtcError
r_rtc_session_description_take_transport (RRtcSessionDescription * sd,
    RRtcTransportInfo * transport)
{
  if (R_UNLIKELY (transport == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (transport->id == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (r_hash_table_contains (sd->transport, transport->id) == R_HASH_TABLE_OK))
    return R_RTC_ALREADY_FOUND;

  if (R_UNLIKELY (r_hash_table_insert (sd->transport, transport->id, transport) != R_HASH_TABLE_OK)) {
    r_rtc_transport_info_unref (transport);
    return R_RTC_OOM;
  }

  return R_RTC_OK;
}

RRtcError
r_rtc_session_description_take_media_line (RRtcSessionDescription * sd,
    RRtcMediaLineInfo * mline)
{
  if (R_UNLIKELY (mline == NULL)) return R_RTC_INVAL;

  return r_rtc_array_take (&sd->mline, mline, r_rtc_media_line_info_unref);
}

/* The token of the type to write, or NULL if there is none. */
static const rchar *
r_rtc_media_line_info_type_token (const RRtcMediaLineInfo * mline)
{
  if (mline->type != R_RTC_MEDIA_UNKNOWN)
    return r_rtc_media_type_to_string (mline->type);
  return mline->typestr != NULL && *mline->typestr != 0 ? mline->typestr : NULL;
}

/* The token of the protocol to write, or NULL if there is none. The given one goes first,
 * as an answer needs the very protocol of the offer (RFC 9429 section 5.1.2), unless the
 * protocol was changed since. */
static const rchar *
r_rtc_media_line_info_proto_token (const RRtcMediaLineInfo * mline)
{
  RRtcProtocolFlags flags;

  if (mline->protostr != NULL && *mline->protostr != 0 &&
      r_rtc_protocol_from_string (mline->protostr, -1, &flags) == mline->proto &&
      flags == mline->protoflags)
    return mline->protostr;

  return r_rtc_protocol_to_string (mline->proto, mline->protoflags);
}

/* Whether the formats to write are the codecs, rather than those that are there as text. */
static rboolean
r_rtc_media_line_info_has_codecs (const RRtcMediaLineInfo * mline)
{
  rsize i;

  if (mline->proto != R_RTC_PROTO_RTP || mline->params == NULL)
    return FALSE;

  for (i = 0; i < r_rtc_rtp_parameters_codec_count (mline->params); i++) {
    if (r_rtc_rtp_parameters_get_codec (mline->params, i)->pt <= R_RTP_PT_DYNAMIC_LAST)
      return TRUE;
  }

  return FALSE;
}

static RRtcError
r_rtc_session_description_check_media_line (const RRtcSessionDescription * sd,
    const RRtcMediaLineInfo * mline)
{
  if (R_UNLIKELY (r_rtc_media_line_info_type_token (mline) == NULL ||
        r_rtc_media_line_info_proto_token (mline) == NULL))
    return R_RTC_INVALID_MEDIA;
  if (R_UNLIKELY (r_rtc_session_description_get_media_line_transport (sd, mline) == NULL ||
        (mline->proto != R_RTC_PROTO_SCTP && r_ptr_array_size (&mline->fmt) == 0 &&
         !r_rtc_media_line_info_has_codecs (mline))))
    return R_RTC_INCOMPLETE;

  return R_RTC_OK;
}

static RSdpResult
r_rtc_sdp_media_add_direction (RSdpMedia * media, RRtcDirection dir)
{
  switch (dir) {
    case R_RTC_DIR_SEND_RECV:
      return r_sdp_media_add_attribute (media, R_STR_WITH_SIZE_ARGS ("sendrecv"), NULL, 0);
    case R_RTC_DIR_SEND_ONLY:
      return r_sdp_media_add_attribute (media, R_STR_WITH_SIZE_ARGS ("sendonly"), NULL, 0);
    case R_RTC_DIR_RECV_ONLY:
      return r_sdp_media_add_attribute (media, R_STR_WITH_SIZE_ARGS ("recvonly"), NULL, 0);
    default:
      return r_sdp_media_add_attribute (media, R_STR_WITH_SIZE_ARGS ("inactive"), NULL, 0);
  }
}

static void
r_rtc_sdp_media_add_transport (RSdpMedia * media, const RRtcTransportInfo * trans,
    RRtcMediaLineInfo * mline, rboolean * oom)
{
  RSdpResult res = R_SDP_INVAL;
  rsize i;

  /* ICE candidates */
  for (i = 0; i < r_ptr_array_size (&mline->candidates); i++) {
    RRtcIceCandidate * cand = r_ptr_array_get (&mline->candidates, i);
    rchar * val;

    if (R_LIKELY ((val = r_rtc_ice_candidate_to_string (cand)) != NULL)) {
      *oom |= r_sdp_media_add_attribute (media, R_STR_WITH_SIZE_ARGS ("candidate"), val, -1) == R_SDP_OOM;
      r_free (val);
    } else {
      *oom = TRUE;
    }
  }
  if (mline->endofcandidates) {
    *oom |= r_sdp_media_add_attribute (media,
        R_STR_WITH_SIZE_ARGS ("end-of-candidates"), NULL, 0) == R_SDP_OOM;
  }
  /* ICE params */
  if (trans->rtp.ice.ufrag != NULL) {
    *oom |= r_sdp_media_add_ice_credentials (media, trans->rtp.ice.ufrag, -1,
        trans->rtp.ice.pwd, -1) == R_SDP_OOM;
  }
  /* DTLS params */
  switch (trans->rtp.dtls.role) {
    case R_RTC_ROLE_AUTO:
      res = r_sdp_media_add_dtls_setup (media, R_SDP_CONN_ROLE_ACTPASS,
          trans->rtp.dtls.md, trans->rtp.dtls.fingerprint, -1);
      break;
    case R_RTC_ROLE_SERVER:
      res = r_sdp_media_add_dtls_setup (media, R_SDP_CONN_ROLE_PASSIVE,
          trans->rtp.dtls.md, trans->rtp.dtls.fingerprint, -1);
      break;
    case R_RTC_ROLE_CLIENT:
      res = r_sdp_media_add_dtls_setup (media, R_SDP_CONN_ROLE_ACTIVE,
          trans->rtp.dtls.md, trans->rtp.dtls.fingerprint, -1);
      break;
    default:
      break;
  }
  *oom |= res == R_SDP_OOM;
  for (i = 0; res == R_SDP_OK && trans->rtp.dtls.more != NULL && trans->rtp.dtls.more[i] != NULL; i++) {
    const rchar * md = r_msg_digest_type_string (trans->rtp.dtls.md);
    rchar * val;

    if (R_LIKELY ((val = r_strprintf ("%s %s", md, trans->rtp.dtls.more[i])) != NULL)) {
      r_ascii_make_upper (val + r_strlen (md) + 1, -1);
      *oom |= r_sdp_media_add_attribute (media, R_STR_WITH_SIZE_ARGS ("fingerprint"), val, -1) == R_SDP_OOM;
      r_free (val);
    } else {
      *oom = TRUE;
    }
  }
  if (res == R_SDP_OK && trans->rtp.dtls.tlsid != NULL) {
    *oom |= r_sdp_media_add_attribute (media,
        R_STR_WITH_SIZE_ARGS ("tls-id"), trans->rtp.dtls.tlsid, -1) == R_SDP_OOM;
  }
}

static ruint
r_rtc_transport_info_get_port (const RRtcTransportInfo * trans)
{
  if (trans->addr == NULL)
    return trans->port;
  if (r_socket_address_get_family (trans->addr) == R_SOCKET_FAMILY_IPV6)
    return r_socket_address_ipv6_get_port (trans->addr);
  return r_socket_address_ipv4_get_port (trans->addr);
}

/* For a media line that r_rtc_session_description_check_media_line () is fine with. */
static RSdpMedia *
r_rtc_session_description_mline_to_sdp_media (const RRtcSessionDescription * sd,
    RRtcMediaLineInfo * mline, rboolean * oom)
{
  RRtcTransportInfo * trans = r_rtc_session_description_get_media_line_transport (sd, mline);
  const rboolean bundleonly = mline->bundled && mline->bundleonly;
  RSdpMedia * media;
  ruint port, portcount;

  /* FIXME: non-unicast? */
  portcount = 1;
  port = bundleonly ? 0 : r_rtc_transport_info_get_port (trans);

  if ((media = r_sdp_media_new_full (r_rtc_media_line_info_type_token (mline), -1,
          port, portcount, r_rtc_media_line_info_proto_token (mline), -1)) != NULL) {
    rsize i;

    if (trans->addr != NULL)
      *oom |= r_sdp_media_add_connection_unicast (media, trans->addr) == R_SDP_OOM;
    else if (!trans->sessionconn || sd->conn_addr == NULL)
      *oom |= r_sdp_media_add_connection_full (media, R_STR_WITH_SIZE_ARGS ("IN"),
          R_STR_WITH_SIZE_ARGS ("IP4"), R_STR_WITH_SIZE_ARGS ("0.0.0.0"), 0, 1) == R_SDP_OOM;

    if (!r_rtc_media_line_info_has_codecs (mline)) {
      for (i = 0; i < r_ptr_array_size (&mline->fmt); i++)
        *oom |= r_sdp_media_add_fmt (media, r_ptr_array_get (&mline->fmt, i), -1) == R_SDP_OOM;
      if (mline->proto == R_RTC_PROTO_SCTP && i == 0)
        *oom |= r_sdp_media_add_fmt (media, R_STR_WITH_SIZE_ARGS ("webrtc-datachannel")) == R_SDP_OOM;
    }

    if (!bundleonly)
      r_rtc_sdp_media_add_transport (media, trans, mline, oom);

    if (mline->mid != NULL && !mline->midmade) {
      *oom |= r_sdp_media_add_attribute (media, R_STR_WITH_SIZE_ARGS ("mid"),
          mline->mid, -1) == R_SDP_OOM;
    }
    if (bundleonly) {
      *oom |= r_sdp_media_add_attribute (media,
          R_STR_WITH_SIZE_ARGS ("bundle-only"), NULL, 0) == R_SDP_OOM;
    }

    if (mline->proto == R_RTC_PROTO_SCTP) {
      /* RFC 8841: a data channel has the SCTP port and the maximum
       * message size as media attributes. Always advertise the max
       * message size so that "0" (no limit) round-trips rather than being
       * mistaken for the absent-attribute default. */
      rchar * v;

      if ((v = r_strprintf ("%"RUINT16_FMT, mline->sctpport)) != NULL) {
        *oom |= r_sdp_media_add_attribute (media,
            R_STR_WITH_SIZE_ARGS ("sctp-port"), v, -1) == R_SDP_OOM;
        r_free (v);
      } else {
        *oom = TRUE;
      }
      if ((v = r_strprintf ("%"RUINT32_FMT, mline->maxmessagesize)) != NULL) {
        *oom |= r_sdp_media_add_attribute (media,
            R_STR_WITH_SIZE_ARGS ("max-message-size"), v, -1) == R_SDP_OOM;
        r_free (v);
      } else {
        *oom = TRUE;
      }
    }

    if (mline->proto == R_RTC_PROTO_RTP && mline->params != NULL) {
      const RRtcRtcpFlags flags = bundleonly ? R_RTC_RTCP_NONE : mline->params->flags;
      rsize i, j;

      for (i = 0; i < r_rtc_rtp_parameters_hdrext_count (mline->params); i++) {
        RRtcRtpHdrExtParameters * hdrext;
        rchar * v;

        hdrext = r_rtc_rtp_parameters_get_hdrext (mline->params, i);
        if (hdrext == NULL || hdrext->uri == NULL) continue;
        v = r_strprintf ("%"RUINT16_FMT" %s", hdrext->id, hdrext->uri);
        if (v != NULL) {
          *oom |= r_sdp_media_add_attribute (media,
              R_STR_WITH_SIZE_ARGS ("extmap"), v, -1) == R_SDP_OOM;
          r_free (v);
        } else {
          *oom = TRUE;
        }
      }

      *oom |= r_rtc_sdp_media_add_direction (media, mline->dir) == R_SDP_OOM;

      if (flags & (R_RTC_RTCP_MUX | R_RTC_RTCP_MUX_ONLY))
        *oom |= r_sdp_media_add_attribute (media, R_STR_WITH_SIZE_ARGS ("rtcp-mux"), NULL, 0) == R_SDP_OOM;
      if (flags & R_RTC_RTCP_MUX_ONLY)
        *oom |= r_sdp_media_add_attribute (media, R_STR_WITH_SIZE_ARGS ("rtcp-mux-only"), NULL, 0) == R_SDP_OOM;
      if (flags & R_RTC_RTCP_RSIZE)
        *oom |= r_sdp_media_add_attribute (media, R_STR_WITH_SIZE_ARGS ("rtcp-rsize"), NULL, 0) == R_SDP_OOM;

      for (i = 0; i < r_rtc_rtp_parameters_codec_count (mline->params); i++) {
        RRtcRtpCodecParameters * codec;

        codec = r_rtc_rtp_parameters_get_codec (mline->params, i);
        *oom |= r_sdp_media_add_rtp_fmt (media, codec->pt, codec->name, -1,
            codec->rate, codec->channels) == R_SDP_OOM;
        for (j = 0; j < r_ptr_array_size (&codec->rtcpfb); j++) {
          *oom |= r_sdp_media_add_pt_specific_attribute (media, codec->pt,
              R_STR_WITH_SIZE_ARGS ("rtcp-fb"), r_ptr_array_get (&codec->rtcpfb, j), -1) == R_SDP_OOM;
        }
        if (codec->fmtp != NULL) {
          *oom |= r_sdp_media_add_pt_specific_attribute (media, codec->pt,
              R_STR_WITH_SIZE_ARGS ("fmtp"), codec->fmtp, -1) == R_SDP_OOM;
        }
      }

      if (mline->params->cname != NULL && mline->params->ssrc > 0) {
        *oom |= r_sdp_media_add_ssrc_cname (media, mline->params->ssrc,
            mline->params->cname, -1) == R_SDP_OOM;
      }

      /* RID / simulcast layers (RFC 8851 / RFC 8853): advertise each encoding
       * that carries a RID as an "a=rid" restriction line, then list them in a
       * single "a=simulcast" line. The RID direction follows the m-line
       * direction. */
      {
        const rchar * dirstr =
            (mline->dir == R_RTC_DIR_RECV_ONLY) ? "recv" : "send";
        const rchar * scsep = " ";
        RString * sc = NULL;

        for (i = 0; i < r_rtc_rtp_parameters_encoding_count (mline->params); i++) {
          RRtcRtpEncodingParameters * enc;
          RString * rid;
          const rchar * sep = " ";
          rchar * v;

          enc = r_rtc_rtp_parameters_get_encoding (mline->params, i);
          if (enc->id[0] == 0) continue;

          if (R_UNLIKELY ((rid = r_string_new_sized (32)) == NULL ||
                (sc == NULL && (sc = r_string_new (dirstr)) == NULL))) {
            if (rid != NULL)
              r_string_free (rid);
            *oom = TRUE;
            break;
          }

          *oom |= r_string_append_printf (rid, "%s %s", enc->id, dirstr) == 0;
          if (enc->pt != 0) {
            *oom |= r_string_append_printf (rid, "%spt=%u", sep, (ruint)enc->pt) == 0;
            sep = ";";
          }
          if (enc->maxfr != 0) {
            *oom |= r_string_append_printf (rid, "%smax-fps=%u", sep, (ruint)enc->maxfr) == 0;
            sep = ";";
          }
          if (enc->maxbr != 0) {
            *oom |= r_string_append_printf (rid, "%smax-br=%"RUINT64_FMT, sep, enc->maxbr) == 0;
            sep = ";";
          }
          v = r_string_free_keep (rid);
          *oom |= r_sdp_media_add_attribute (media, R_STR_WITH_SIZE_ARGS ("rid"), v, -1) == R_SDP_OOM;
          r_free (v);

          *oom |= r_string_append_printf (sc, "%s%s%s", scsep, enc->active ? "" : "~", enc->id) == 0;
          scsep = ";";
        }

        if (sc != NULL) {
          rchar * v = r_string_free_keep (sc);
          *oom |= r_sdp_media_add_attribute (media,
              R_STR_WITH_SIZE_ARGS ("simulcast"), v, -1) == R_SDP_OOM;
          r_free (v);
        }
      }
    } else {
      *oom |= r_rtc_sdp_media_add_direction (media, mline->dir) == R_SDP_OOM;
    }

    /* FIXME: extra attributes? */
  } else {
    *oom = TRUE;
  }

  return media;
}

typedef struct {
  RRtcSessionDescription * sd;
  RSdpMsg * msg;
  rboolean oom;
} RSd2SdpCtx;

static rboolean
r_rtc_media_line_info_is_in_bundle (const RRtcMediaLineInfo * mline, const rchar * id)
{
  return mline->bundled && mline->mid != NULL && !mline->midmade &&
    r_strcmp (mline->trans, id) == 0;
}

/* The media line to go first in the bundle of transport @id, or NULL if there is none:
 * not one that is only within the bundle (RFC 9143 section 7.2.1). */
static const RRtcMediaLineInfo *
r_rtc_session_description_get_tagged (RRtcSessionDescription * sd, const rchar * id)
{
  const RRtcMediaLineInfo * ret = NULL;
  rsize i;

  for (i = 0; i < r_rtc_session_description_media_line_count (sd); i++) {
    const RRtcMediaLineInfo * mline = r_rtc_session_description_get_media_line_by_idx (sd, i);

    if (!r_rtc_media_line_info_is_in_bundle (mline, id) || mline->bundleonly)
      continue;
    if (r_strcmp (mline->mid, id) == 0)
      return mline;
    if (ret == NULL)
      ret = mline;
  }

  return ret;
}

static void
_gather_bundle_to_sdp (rpointer key, rpointer value, rpointer data)
{
  RSd2SdpCtx * ctx = data;
  const RRtcMediaLineInfo * tagged;
  RString * str;
  rchar * val;
  rsize i;

  /* Refused media is in no group (RFC 9143 section 7.3.3) */
  if (r_rtc_transport_info_get_port (value) == 0 ||
      (tagged = r_rtc_session_description_get_tagged (ctx->sd, key)) == NULL)
    return;

  if (R_UNLIKELY ((str = r_string_new ("BUNDLE")) == NULL)) {
    ctx->oom = TRUE;
    return;
  }

  ctx->oom |= r_string_append_printf (str, " %s", tagged->mid) == 0;
  for (i = 0; i < r_rtc_session_description_media_line_count (ctx->sd); i++) {
    const RRtcMediaLineInfo * mline = r_rtc_session_description_get_media_line_by_idx (ctx->sd, i);

    if (mline != tagged && r_rtc_media_line_info_is_in_bundle (mline, key))
      ctx->oom |= r_string_append_printf (str, " %s", mline->mid) == 0;
  }

  val = r_string_free_keep (str);
  ctx->oom |= r_sdp_msg_add_attribute (ctx->msg,
      R_STR_WITH_SIZE_ARGS ("group"), val, -1) == R_SDP_OOM;
  r_free (val);
}

RBuffer *
r_rtc_session_description_to_sdp (RRtcSessionDescription * sd, RRtcError * err)
{
  RBuffer * ret = NULL;
  RRtcError reterr = R_RTC_OK;
  RSd2SdpCtx ctx = { sd, NULL, FALSE };
  rboolean lite = FALSE;
  rchar * tmp;
  rsize i;

  if (R_UNLIKELY (sd->username == NULL || sd->session_id == NULL ||
        sd->session_name == NULL || sd->orig_nettype == NULL ||
        sd->orig_addrtype == NULL || sd->orig_addr == NULL ||
        (sd->conn_addr != NULL && (sd->conn_nettype == NULL || sd->conn_addrtype == NULL ||
            sd->conn_addrcount == 0)) ||
        r_rtc_session_description_media_line_count (sd) == 0 ||
        r_rtc_session_description_transport_count (sd) == 0)) {
    reterr = R_RTC_INCOMPLETE;
    goto beach;
  }

  tmp = r_strprintf ("%"RUINT64_FMT, sd->session_ver);
  if (tmp == NULL || (ctx.msg = r_sdp_msg_new ()) == NULL ||
      r_sdp_msg_set_originator (ctx.msg, sd->username, -1, sd->session_id, -1, tmp, -1,
        sd->orig_nettype, -1, sd->orig_addrtype, -1, sd->orig_addr, -1) != R_SDP_OK ||
      r_sdp_msg_set_session_name (ctx.msg, sd->session_name, -1) != R_SDP_OK ||
      r_sdp_msg_add_time (ctx.msg, sd->tstart, sd->tstop) != R_SDP_OK) {
    r_free (tmp);
    reterr = R_RTC_OOM;
    goto beach;
  }
  r_free (tmp);

  if (sd->conn_addr != NULL) {
    if (r_sdp_msg_set_connection_full (ctx.msg, sd->conn_nettype, -1,
          sd->conn_addrtype, -1, sd->conn_addr, -1,
          sd->conn_ttl, sd->conn_addrcount) != R_SDP_OK) {
      reterr = R_RTC_OOM;
      goto beach;
    }
  }

  for (i = 0; i < r_rtc_session_description_media_line_count (sd); i++) {
    RRtcMediaLineInfo * mline;
    RSdpMedia * media;
    mline = r_rtc_session_description_get_media_line_by_idx (sd, i);
    if (R_UNLIKELY ((reterr = r_rtc_session_description_check_media_line (sd, mline)) != R_RTC_OK))
      goto beach;
    if ((media = r_rtc_session_description_mline_to_sdp_media (sd, mline, &ctx.oom)) != NULL) {
      ctx.oom |= r_sdp_msg_add_media (ctx.msg, media) == R_SDP_OOM;
      r_sdp_media_unref (media);
    }
    lite |= r_rtc_session_description_get_media_line_transport (sd, mline)->rtp.ice.lite;
  }

  /* Of the session only, as it is the whole agent that is lite (RFC 8839 section 5.3) */
  if (lite) {
    ctx.oom |= r_sdp_msg_add_attribute (ctx.msg,
        R_STR_WITH_SIZE_ARGS ("ice-lite"), NULL, 0) == R_SDP_OOM;
  }

  r_hash_table_foreach (sd->transport, _gather_bundle_to_sdp, &ctx);

  if (R_UNLIKELY (ctx.oom || (ret = r_sdp_msg_to_buffer (ctx.msg)) == NULL))
    reterr = R_RTC_OOM;
beach:
  if (ctx.msg != NULL)
    r_sdp_msg_unref (ctx.msg);

  if (err != NULL) *err = reterr;
  return ret;
}

