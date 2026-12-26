/* RLIB - Convenience library for useful things
 * Copyright (C) 2017 Haakon Sporsheim <haakon.sporsheim@gmail.com>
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
#include "../net/rnet-private.h"
#include <rlib/rtc/rrtcicecandidate.h>

#include <rlib/data/rstring.h>

#include <rlib/rmem.h>

static void
r_rtc_ice_candidate_free (RRtcIceCandidate * candidate)
{
  r_ptr_array_clear (&candidate->extensions);
  r_socket_address_unref (candidate->addr);
  if (candidate->raddr != NULL)
    r_socket_address_unref (candidate->raddr);
  r_free (candidate->foundation);
  r_free (candidate);
}

/* Pack a key/value pair into a single allocation: the RStrKV header
 * followed by the NUL-terminated key and value bytes. */
static RStrKV *
r_rtc_ice_ext_new (const rchar * key, rsize ksize, const rchar * val, rsize vsize)
{
  rchar * alloc;
  RStrKV * ret;

  if ((alloc = r_malloc (sizeof (RStrKV) + ksize + vsize + 2)) == NULL)
    return NULL;

  ret = (RStrKV *)alloc;
  ret->key.str = alloc + sizeof (RStrKV);
  ret->key.size = ksize;
  ret->val.str = ret->key.str + ksize + 1;
  ret->val.size = vsize;
  r_memcpy (ret->key.str, key, ksize);
  ret->key.str[ksize] = 0;
  r_memcpy (ret->val.str, val, vsize);
  ret->val.str[vsize] = 0;

  return ret;
}

static RRtcError
r_rtc_ice_candidate_take_ext (RRtcIceCandidate * candidate, RStrKV * extkv)
{
  if (R_UNLIKELY (extkv == NULL)) return R_RTC_OOM;
  return r_rtc_array_take (&candidate->extensions, extkv, r_free);
}

RRtcIceCandidate *
r_rtc_ice_candidate_new_full (const rchar * foundation, rssize fsize,
    ruint64 pri, RRtcIceComponent component,
    RRtcIceProtocol proto, RSocketAddress * addr, RRtcIceCandidateType type)
{
  RRtcIceCandidate * ret;

  if (R_UNLIKELY (foundation == NULL)) return NULL;
  if (R_UNLIKELY (type > R_RTC_ICE_CANDIDATE_LAST)) return NULL;
  if (R_UNLIKELY (component > R_RTC_ICE_COMPONENT_LAST)) return NULL;
  if (R_UNLIKELY (proto > R_RTC_ICE_PROTO_LAST)) return NULL;
  if (R_UNLIKELY (addr == NULL)) return NULL;

  if ((ret = r_mem_new (RRtcIceCandidate)) != NULL) {
    r_ref_init (ret, r_rtc_ice_candidate_free);

    if (R_UNLIKELY ((ret->foundation = r_strdup_size (foundation, fsize)) == NULL)) {
      r_free (ret);
      return NULL;
    }
    ret->component = component;
    ret->proto = proto;
    ret->pri = pri;
    ret->addr = r_socket_address_ref (addr);
    ret->type = type;
    ret->raddr = NULL;
    r_ptr_array_init (&ret->extensions);
  }

  return ret;
}

RRtcIceCandidate *
r_rtc_ice_candidate_new (const rchar * foundation, rssize fsize,
    ruint64 pri, RRtcIceComponent component,
    RRtcIceProtocol proto, const rchar * ip, ruint16 port,
    RRtcIceCandidateType type)
{
  RRtcIceCandidate * ret;
  RSocketAddress * addr;

  if ((addr = r_socket_address_ipv4_new_from_string (ip, port)) == NULL)
    addr = r_socket_address_ipv6_new_from_string (ip, port);

  if (addr != NULL) {
    ret = r_rtc_ice_candidate_new_full (foundation, fsize,
        pri, component, proto, addr, type);
    r_socket_address_unref (addr);
  } else {
    ret = NULL;
  }

  return ret;
}

/* A number is all of its token, and is in decimal also with a 0 ahead of it. */
static rboolean
r_rtc_ice_chunk_to_uint64 (const RStrChunk * chunk, ruint64 max, ruint64 * val)
{
  const rchar * end;
  RStrParse res;

  *val = r_str_to_uint64_size (chunk->str, (rssize)chunk->size, &end, 10, &res);
  return res == R_STR_PARSE_OK && end == r_str_chunk_end (chunk) && *val <= max;
}

RRtcIceCandidate *
r_rtc_ice_candidate_new_from_sdp_attrib_value (const rchar * value, rssize size)
{
  rboolean oom;
  return r_rtc_ice_candidate_new_from_sdp_attrib_value_full (value, size, &oom);
}

RRtcIceCandidate *
r_rtc_ice_candidate_new_from_sdp_attrib_value_full (const rchar * value, rssize size,
    rboolean * oom)
{
  RRtcIceCandidate * ret = NULL;
  RStrMatchResult * res;
  RStrMatchResultType match;

  if ((match = r_str_match_pattern (value, size, "* ? * * * * typ * *", &res)) == R_STR_MATCH_RESULT_NO_MATCH)
    match = r_str_match_pattern (value, size, "* ? * * * * typ *", &res);

  if (R_UNLIKELY (match == R_STR_MATCH_RESULT_OOM)) {
    *oom = TRUE;
  } else if (match == R_STR_MATCH_RESULT_OK) {
    RSocketAddress * addr;
    RRtcIceComponent comp;
    RRtcIceProtocol proto;
    RRtcIceCandidateType type;
    ruint64 pri, port;

    switch (res->token[2].chunk.str[0]) {
      case '1':
        comp = R_RTC_ICE_COMPONENT_RTP;
        break;
      case '2':
        comp = R_RTC_ICE_COMPONENT_RTCP;
        break;
      default:
        goto parse_error;
    }

    if (r_str_chunk_casecmp (&res->token[4].chunk, R_STR_WITH_SIZE_ARGS ("udp")) == 0)
      proto = R_RTC_ICE_PROTO_UDP;
    else if (r_str_chunk_casecmp (&res->token[4].chunk, R_STR_WITH_SIZE_ARGS ("tcp")) == 0)
      proto = R_RTC_ICE_PROTO_TCP;
    else
      goto parse_error;

    if (!r_rtc_ice_chunk_to_uint64 (&res->token[6].chunk, RUINT64_MAX, &pri) ||
        !r_rtc_ice_chunk_to_uint64 (&res->token[10].chunk, RUINT16_MAX, &port))
      goto parse_error;

    if (r_str_chunk_casecmp (&res->token[12].chunk, R_STR_WITH_SIZE_ARGS ("host")) == 0)
      type = R_RTC_ICE_CANDIDATE_HOST;
    else if (r_str_chunk_casecmp (&res->token[12].chunk, R_STR_WITH_SIZE_ARGS ("srflx")) == 0)
      type = R_RTC_ICE_CANDIDATE_SRFLX;
    else if (r_str_chunk_casecmp (&res->token[12].chunk, R_STR_WITH_SIZE_ARGS ("prflx")) == 0)
      type = R_RTC_ICE_CANDIDATE_PRFLX;
    else if (r_str_chunk_casecmp (&res->token[12].chunk, R_STR_WITH_SIZE_ARGS ("relay")) == 0)
      type = R_RTC_ICE_CANDIDATE_RELAY;
    else
      goto parse_error;

    if ((addr = r_socket_address_new_from_str_chunk (&res->token[8].chunk,
            R_SOCKET_FAMILY_NONE, (ruint16)port, oom)) == NULL)
      goto parse_error;
    ret = r_rtc_ice_candidate_new_full (res->token[0].chunk.str, res->token[0].chunk.size,
        pri, comp, proto, addr, type);
    r_socket_address_unref (addr);
    if (R_UNLIKELY (ret == NULL))
      goto oom;

    if (res->tokens > 14) {
      const rchar * next, * end, * rnext;
      RStrKV kv = R_STR_KV_INIT;

      /* Parse raddr/rport */
      next = rnext = res->token[14].chunk.str;
      end = res->token[14].chunk.str + res->token[14].chunk.size;
      if (r_str_kv_parse_multiple (&kv, rnext, RPOINTER_TO_SIZE (end - rnext),
            R_STR_WITH_SIZE_ARGS (" "), R_STR_WITH_SIZE_ARGS (" "), &rnext) == R_STR_PARSE_OK &&
          r_str_chunk_casecmp (&kv.key, R_STR_WITH_SIZE_ARGS ("raddr")) == 0) {
        RStrChunk ip = kv.val;
        if (r_str_kv_parse_multiple (&kv, rnext, RPOINTER_TO_SIZE (end - rnext),
            R_STR_WITH_SIZE_ARGS (" "), R_STR_WITH_SIZE_ARGS (" "), &rnext) == R_STR_PARSE_OK &&
            r_str_chunk_casecmp (&kv.key, R_STR_WITH_SIZE_ARGS ("rport")) == 0) {
          rboolean raddroom = FALSE;
          ruint64 rport;

          /* What isn't an IP address and a port stays with the extensions */
          if (r_rtc_ice_chunk_to_uint64 (&kv.val, RUINT16_MAX, &rport) &&
              (ret->raddr = r_socket_address_new_from_str_chunk (&ip,
                  R_SOCKET_FAMILY_NONE, (ruint16)rport, &raddroom)) != NULL)
            next = rnext;
          if (R_UNLIKELY (raddroom))
            goto oom;
        }
      }

      /* Parse extensions */
      while (next < end) {
        if (*next == ' ') {
          next++;
          continue;
        }
        if (r_str_kv_parse_multiple (&kv, next, RPOINTER_TO_SIZE (end - next),
              R_STR_WITH_SIZE_ARGS (" "), R_STR_WITH_SIZE_ARGS (" "), &next) != R_STR_PARSE_OK)
          break;
        if (R_UNLIKELY (r_rtc_ice_candidate_take_ext (ret, r_rtc_ice_ext_new (
                  kv.key.str, kv.key.size, kv.val.str, kv.val.size)) != R_RTC_OK))
          goto oom;
      }
    }

parse_error:
    r_free (res);
  }

  return ret;

oom:
  *oom = TRUE;
  if (ret != NULL)
    r_rtc_ice_candidate_unref (ret);
  r_free (res);
  return NULL;
}

const rchar *
r_rtc_ice_candidate_get_foundation (const RRtcIceCandidate * candidate)
{
  return candidate->foundation;
}

RSocketAddress *
r_rtc_ice_candidate_get_addr (RRtcIceCandidate * candidate)
{
  return r_socket_address_ref (candidate->addr);
}

RRtcIceProtocol
r_rtc_ice_candidate_get_protocol (const RRtcIceCandidate * candidate)
{
  return candidate->proto;
}

RRtcIceComponent
r_rtc_ice_candidate_get_component (const RRtcIceCandidate * candidate)
{
  return candidate->component;
}

RRtcIceCandidateType
r_rtc_ice_candidate_get_type (const RRtcIceCandidate * candidate)
{
  return candidate->type;
}

ruint64
r_rtc_ice_candidate_get_pri (const RRtcIceCandidate * candidate)
{
  return candidate->pri;
}

RSocketAddress *
r_rtc_ice_candidate_get_raddr (RRtcIceCandidate * candidate)
{
  return (candidate->raddr != NULL) ? r_socket_address_ref (candidate->raddr) : NULL;
}

rsize
r_rtc_ice_candidate_ext_count (const RRtcIceCandidate * candidate)
{
  return r_ptr_array_size (&candidate->extensions);
}

const RStrKV *
r_rtc_ice_candidate_get_ext (RRtcIceCandidate * candidate, rsize idx)
{
  return r_ptr_array_get (&candidate->extensions, idx);
}

RRtcError
r_rtc_ice_candidate_add_ext (RRtcIceCandidate * candidate,
    const rchar * key, rssize ksize, const rchar * val, rssize vsize)
{
  if (R_UNLIKELY (key == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (val == NULL)) return R_RTC_INVAL;
  if (ksize < 0) ksize = r_strlen (key);
  if (vsize < 0) vsize = r_strlen (val);
  if (R_UNLIKELY (ksize == 0)) return R_RTC_INVAL;
  if (R_UNLIKELY (vsize == 0)) return R_RTC_INVAL;

  return r_rtc_ice_candidate_take_ext (candidate,
      r_rtc_ice_ext_new (key, ksize, val, vsize));
}


static const rchar * _r_rtc_ice_proto_tbl[] = {
  "udp",
  "tcp",
};

static const rchar * _r_rtc_ice_type_tbl[] = {
  "host",
  "srflx",
  "prflx",
  "relay",
};

/* Return the unbracketed address string of @addr (SDP candidate form: a
 * bare IPv6 literal with the port carried separately) and write the port
 * through @port.  Returns NULL for unsupported families. */
static rchar *
r_rtc_ice_addr_to_str (const RSocketAddress * addr, ruint16 * port)
{
  switch (r_socket_address_get_family (addr)) {
    case R_SOCKET_FAMILY_IPV4:
      *port = r_socket_address_ipv4_get_port (addr);
      return r_socket_address_ipv4_to_str (addr, FALSE);
    case R_SOCKET_FAMILY_IPV6:
      *port = r_socket_address_ipv6_get_port (addr);
      return r_socket_address_ipv6_to_str (addr, FALSE);
    default:
      return NULL;
  }
}

rchar *
r_rtc_ice_candidate_to_string (const RRtcIceCandidate * candidate)
{
  RString * str;
  rchar * addr;
  ruint16 port;
  rboolean oom;
  rsize i;

  if (R_UNLIKELY ((str = r_string_new_sized (128)) == NULL)) return NULL;

  if ((addr = r_rtc_ice_addr_to_str (candidate->addr, &port)) == NULL) {
    r_string_free (str);
    return NULL;
  }

  oom = r_string_append_printf (str,
      "%s %u %s %"RUINT64_FMT" %s %"RUINT16_FMT" typ %s",
      candidate->foundation, candidate->component,
      _r_rtc_ice_proto_tbl[candidate->proto], candidate->pri,
      addr, port, _r_rtc_ice_type_tbl[candidate->type]) == 0;
  r_free (addr);

  if (candidate->raddr != NULL) {
    if ((addr = r_rtc_ice_addr_to_str (candidate->raddr, &port)) != NULL) {
      oom |= r_string_append_printf (str, " raddr %s rport %"RUINT16_FMT, addr, port) == 0;
      r_free (addr);
    } else {
      oom = TRUE;
    }
  }

  /* Add extensions/properties... */
  for (i = 0; i < r_ptr_array_size (&candidate->extensions); i++) {
    const RStrKV * kv = r_ptr_array_get ((rpointer)&candidate->extensions, i);
    oom |= r_string_append_printf (str, " %.*s %.*s",
        (int)kv->key.size, kv->key.str, (int)kv->val.size, kv->val.str) == 0;
  }

  if (R_UNLIKELY (oom)) {
    r_string_free (str);
    return NULL;
  }

  return r_string_free_keep (str);
}

