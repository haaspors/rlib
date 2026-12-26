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
#include <rlib/rtc/rrtcrtplistener.h>

#include <rlib/data/rhashfuncs.h>
#include <rlib/rmem.h>
#include <rlib/rstr.h>

/* RFC 8843 signals a bundled stream's MID in an RFC 8285 header
 * extension carrying this URI. */
#define R_RTC_RTP_HDREXT_MID  "urn:ietf:params:rtp-hdrext:sdes:mid"
/* RFC 8852 carries a simulcast encoding's RID, and the RID its RTX stream
 * repairs, in these RFC 8285 header extensions. */
#define R_RTC_RTP_HDREXT_RID  "urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id"
#define R_RTC_RTP_HDREXT_RRID "urn:ietf:params:rtp-hdrext:sdes:repaired-rtp-stream-id"

static void
r_rtc_rtp_listener_free (RRtcRtpListener * l)
{
  if (l->send_ssrcmap != NULL) r_hash_table_unref (l->send_ssrcmap);
  if (l->recv_ptmap != NULL)   r_hash_table_unref (l->recv_ptmap);
  if (l->recv_ridmap != NULL)  r_hash_table_unref (l->recv_ridmap);
  if (l->recv_extmap != NULL)  r_hash_table_unref (l->recv_extmap);
  if (l->recv_ssrcmap != NULL) r_hash_table_unref (l->recv_ssrcmap);
  if (l->send != NULL)         r_ptr_array_unref (l->send);
  if (l->recv != NULL)         r_ptr_array_unref (l->recv);
  r_free (l);
}

RRtcRtpListener *
r_rtc_rtp_listener_new (void)
{
  RRtcRtpListener * ret;

  if ((ret = r_mem_new0 (RRtcRtpListener)) != NULL) {
    r_ref_init (ret, r_rtc_rtp_listener_free);

    ret->recv = r_ptr_array_new ();
    ret->send = r_ptr_array_new ();
    ret->recv_ssrcmap = r_hash_table_new (NULL, NULL);
    ret->recv_extmap = r_hash_table_new (r_str_hash, r_str_equal);
    ret->recv_ridmap = r_hash_table_new (r_str_hash, r_str_equal);
    ret->recv_ptmap = r_hash_table_new (NULL, NULL);
    ret->send_ssrcmap = r_hash_table_new (NULL, NULL);
    if (R_UNLIKELY (ret->recv == NULL || ret->send == NULL ||
          ret->recv_ssrcmap == NULL || ret->recv_extmap == NULL ||
          ret->recv_ridmap == NULL || ret->recv_ptmap == NULL ||
          ret->send_ssrcmap == NULL)) {
      r_rtc_rtp_listener_unref (ret);
      return NULL;
    }
  }

  return ret;
}

/* Locate the RFC 8285 header-extension element with id @id and return
 * its value pointer / length. Handles both the one-byte (0xBEDE) and
 * two-byte (0x100n) profiles. */
static rboolean
r_rtc_rtp_ext_element (const RRTPBuffer * rtp, ruint16 id,
    const ruint8 ** out, rsize * outsize)
{
  ruint16 profile, size;
  const ruint8 * data;
  rsize p = 0;

  if (id == 0 || !r_rtp_buffer_get_extension (rtp, &profile, &data, &size))
    return FALSE;

  if (profile == 0xBEDE) {
    while (p < size) {
      ruint8 eid = data[p] >> 4;
      ruint8 elen = (data[p] & 0x0F) + 1;
      p++;
      if (eid == 0)             /* padding */
        continue;
      if (eid == 15)            /* reserved: stop parsing (RFC 8285 4.2) */
        break;
      if (p + elen > size)
        break;
      if (eid == id) {
        *out = data + p;
        *outsize = elen;
        return TRUE;
      }
      p += elen;
    }
  } else if ((profile & 0xFFF0) == 0x1000) {
    while (p < size) {
      ruint8 eid = data[p++];
      ruint8 elen;
      if (eid == 0)             /* padding */
        continue;
      if (p >= size)            /* truncated: missing length octet */
        break;
      elen = data[p++];
      if (p + elen > size)
        break;
      if (eid == id) {
        *out = data + p;
        *outsize = elen;
        return TRUE;
      }
      p += elen;
    }
  }

  return FALSE;
}

/* Read the RID carried in header extension @extid into @rid (>= R_RTC_RID_MAX
 * + 1 bytes). Returns FALSE if absent or too long to name an encoding. */
static rboolean
r_rtc_rtp_listener_read_rid (const RRTPBuffer * rtp, ruint16 extid, rchar * rid)
{
  const ruint8 * val;
  rsize len;

  if (extid == 0 || !r_rtc_rtp_ext_element (rtp, extid, &val, &len) ||
      len > R_RTC_RID_MAX)
    return FALSE;

  r_memcpy (rid, val, len);
  rid[len] = 0;
  return TRUE;
}

/* Find receiver @r's encoding whose RID matches @rid. */
static RRtcRtpEncodingParameters *
r_rtc_rtp_listener_encoding_by_rid (RRtcRtpReceiver * r, const rchar * rid)
{
  rsize i, c;

  if (r->params == NULL)
    return NULL;
  for (i = 0, c = r_ptr_array_size (&r->params->encodings); i < c; i++) {
    RRtcRtpEncodingParameters * encp = r_ptr_array_get (&r->params->encodings, i);
    if (r_str_equals (encp->id, rid))
      return encp;
  }

  return NULL;
}

/* If the packet carries a RID (media) or repaired-RID (RTX) header extension,
 * learn @ssrc into receiver @r's matching encoding. The RID is scoped within
 * the already-selected receiver (RFC 8852), so simulcast layers sharing a RID
 * string across m-lines don't collide. */
static void
r_rtc_rtp_listener_learn_rid_ssrc (RRtcRtpListener * l, const RRTPBuffer * rtp,
    RRtcRtpReceiver * r, ruint32 ssrc)
{
  rchar rid[R_RTC_RID_MAX + 1];
  RRtcRtpEncodingParameters * encp;
  rboolean repaired;

  if (r_rtc_rtp_listener_read_rid (rtp, l->recv_rid_ext_id, rid))
    repaired = FALSE;
  else if (r_rtc_rtp_listener_read_rid (rtp, l->recv_rrid_ext_id, rid))
    repaired = TRUE;
  else
    return;

  if ((encp = r_rtc_rtp_listener_encoding_by_rid (r, rid)) != NULL) {
    if (repaired)
      encp->rtx.ssrc = ssrc;
    else
      encp->ssrc = ssrc;
  }
}

/* FALSE for one that is held here, but was removed or let go of by everyone else. */
static rboolean
r_rtc_rtp_listener_is_there (RPtrArray * array, rpointer item)
{
  return r_ref_refcount (item) > 1 &&
      r_ptr_array_find (array, item) != R_PTR_ARRAY_INVALID_IDX;
}

/* A callback may remove any of them, or let go of them all. */
static void
r_rtc_rtp_listener_notify (RPtrArray * array, RFunc func, rpointer user)
{
  rsize i, c = r_ptr_array_size (array);
  rpointer * items = r_alloca (c * sizeof (rpointer));

  for (i = 0; i < c; i++)
    items[i] = r_ref_ref (r_ptr_array_get (array, i));
  for (i = 0; i < c; i++) {
    if (r_rtc_rtp_listener_is_there (array, items[i]))
      func (items[i], user);
    r_ref_unref (items[i]);
  }
}

static void
r_rtc_rtp_listener_receiver_rtp (rpointer data, rpointer user)
{
  RRtcRtpReceiver * r = data;
  r->cbs.rtp (r->data, user, r);
}

RRtcError
r_rtc_rtp_listener_handle_rtp (RRtcRtpListener * l,
    RBuffer * buf, RRtcCryptoTransport * t)
{
  RRTPBuffer rtp = R_RTP_BUFFER_INIT;
  RRtcRtpReceiver * r;

  (void) t;

  /* FIXME: Only enable this if flag set?  */
  if (r_hash_table_size (l->recv_ssrcmap) == 0 &&
      r_hash_table_size (l->recv_extmap) == 0 &&
      r_hash_table_size (l->recv_ridmap) == 0 &&
      r_hash_table_size (l->recv_ptmap) == 0) {
    if (r_ptr_array_size (l->recv) > 0) {
      r_rtc_rtp_listener_notify (l->recv, r_rtc_rtp_listener_receiver_rtp, buf);
      return R_RTC_OK;
    }
  }

  if (r_rtp_buffer_map (&rtp, buf, R_MEM_MAP_READ)) {
    ruint32 ssrc = r_rtp_buffer_get_ssrc (&rtp);

    if ((r = r_hash_table_lookup (l->recv_ssrcmap,
            RSIZE_TO_POINTER (ssrc))) != NULL) {
      r_rtp_buffer_unmap (&rtp, buf);
      r->cbs.rtp (r->data, buf, r);
      return R_RTC_OK;
    }

    /* Until an SSRC is observed, a packet is routed by its header
     * extensions: MID (RFC 8843) selects the receiver, and a simulcast RID
     * (RFC 8852) selects one of its encodings. Resolve the receiver by MID
     * when present, else fall back to a transport-wide RID match; then learn
     * the SSRC -- and, when a RID rides along, the per-encoding binding -- so
     * subsequent packets take the fast path above. */
    r = NULL;
    if (l->recv_mid_ext_id != 0 && r_hash_table_size (l->recv_extmap) > 0) {
      const ruint8 * mid;
      rsize midsize;

      if (r_rtc_rtp_ext_element (&rtp, l->recv_mid_ext_id, &mid, &midsize) &&
          midsize < 256) {
        rchar key[256];

        r_memcpy (key, mid, midsize);
        key[midsize] = 0;
        r = r_hash_table_lookup (l->recv_extmap, key);
      }
    }
    if (r == NULL && (l->recv_rid_ext_id != 0 || l->recv_rrid_ext_id != 0) &&
        r_hash_table_size (l->recv_ridmap) > 0) {
      rchar rid[R_RTC_RID_MAX + 1];

      if (r_rtc_rtp_listener_read_rid (&rtp, l->recv_rid_ext_id, rid) ||
          r_rtc_rtp_listener_read_rid (&rtp, l->recv_rrid_ext_id, rid))
        r = r_hash_table_lookup (l->recv_ridmap, rid);
    }
    if (r != NULL) {
      r_rtc_rtp_listener_learn_rid_ssrc (l, &rtp, r, ssrc);
      r_hash_table_insert (l->recv_ssrcmap, RSIZE_TO_POINTER (ssrc), r);
      r_rtp_buffer_unmap (&rtp, buf);
      r->cbs.rtp (r->data, buf, r);
      return R_RTC_OK;
    }

    if ((r = r_hash_table_lookup (l->recv_ptmap,
            RSIZE_TO_POINTER (r_rtp_buffer_get_pt (&rtp)))) != NULL) {
      r_rtp_buffer_unmap (&rtp, buf);
      r->cbs.rtp (r->data, buf, r);
      return R_RTC_OK;
    }

    r_rtp_buffer_unmap (&rtp, buf);
  } else {
    return R_RTC_MAP_ERROR;
  }

  return R_RTC_NO_HANDLER;
}

/* Keeps @target, as the callback of the one before it may let go of it. */
static rboolean
r_rtc_rtp_listener_hold_target (RPtrArray * targets, rpointer target)
{
  if (R_LIKELY (r_ptr_array_add (targets, r_ref_ref (target), r_ref_unref) != R_PTR_ARRAY_INVALID_IDX))
    return TRUE;

  r_ref_unref (target);
  return FALSE;
}

/* A report block (SR/RR) or feedback packet (RTPFB/PSFB) names the sending
 * SSRC it concerns; resolve its owning sender and remember it so we dispatch
 * the compound to that sender once, even when several sub-packets name it. */
static void
r_rtc_rtp_listener_collect_sender (RRtcRtpListener * l, ruint32 ssrc,
    RPtrArray * targets)
{
  RRtcRtpSender * s;

  if (ssrc == 0)
    return;
  if ((s = r_hash_table_lookup (l->send_ssrcmap, RSIZE_TO_POINTER (ssrc))) == NULL)
    return;
  if (s->cbs.rtcp == NULL)
    return;
  if (r_ptr_array_find (targets, s) != R_PTR_ARRAY_INVALID_IDX)
    return;
  r_rtc_rtp_listener_hold_target (targets, s);
}

/* TRUE if @ssrc is a non-zero SSRC owned by sender @s. */
static rboolean
r_rtc_rtp_listener_sender_owns (RRtcRtpListener * l, ruint32 ssrc,
    const RRtcRtpSender * s)
{
  return ssrc != 0 &&
      r_hash_table_lookup (l->send_ssrcmap, RSIZE_TO_POINTER (ssrc)) == s;
}

/* TRUE if @ssrc is a non-zero remote source SSRC owned by receiver @r. */
static rboolean
r_rtc_rtp_listener_receiver_owns (RRtcRtpListener * l, ruint32 ssrc,
    const RRtcRtpReceiver * r)
{
  return ssrc != 0 &&
      r_hash_table_lookup (l->recv_ssrcmap, RSIZE_TO_POINTER (ssrc)) == r;
}

/* Reassemble the RTCP addressed to receiver @r from the mapped compound @rtcp.
 * A Sender Report names the remote source it describes in its sender SSRC, so
 * it is routed to the receiver owning that source rather than broadcast; every
 * other packet type (SDES, BYE and the reception feedback about our own
 * outbound streams) is still copied to each receiver as before. Returns NULL
 * if nothing targets @r. */
static RBuffer *
r_rtc_rtp_listener_build_receiver_rtcp (RRtcRtpListener * l, RRtcRtpReceiver * r,
    RRTCPBuffer * rtcp)
{
  RBuffer * ret;
  RRTCPPacket * packet;

  if (R_UNLIKELY ((ret = r_buffer_new ()) == NULL))
    return NULL;

  for (packet = r_rtcp_buffer_get_first_packet (rtcp); packet != NULL;
      packet = r_rtcp_buffer_get_next_packet (rtcp, packet)) {
    if (r_rtcp_packet_get_type (packet) == R_RTCP_PT_SR) {
      if (r_rtc_rtp_listener_receiver_owns (l,
              r_rtcp_packet_get_ssrc (packet), r))
        r_rtcp_buffer_add_packet (ret, packet);
    } else {
      r_rtcp_buffer_add_packet (ret, packet);
    }
  }

  if (r_buffer_get_size (ret) == 0) {
    r_buffer_unref (ret);
    return NULL;
  }

  return ret;
}

/* Reassemble the RTCP addressed to sender @s from the mapped compound @rtcp:
 * the SR/RR reception report blocks naming one of its SSRCs (re-emitted as an
 * RR that keeps the report sender's SSRC), plus the RTPFB/PSFB and XR packets
 * that concern it. A single feedback packet names one media SSRC, so it is
 * copied only for its owner; an XR aggregates per-source blocks, so it is
 * copied whole to any sender it names. Returns NULL if nothing targets @s. */
static RBuffer *
r_rtc_rtp_listener_build_sender_rtcp (RRtcRtpListener * l, RRtcRtpSender * s,
    RRTCPBuffer * rtcp)
{
  RBuffer * ret;
  RRTCPPacket * packet;

  if (R_UNLIKELY ((ret = r_buffer_new ()) == NULL))
    return NULL;

  for (packet = r_rtcp_buffer_get_first_packet (rtcp); packet != NULL;
      packet = r_rtcp_buffer_get_next_packet (rtcp, packet)) {
    switch (r_rtcp_packet_get_type (packet)) {
      case R_RTCP_PT_SR:
      case R_RTCP_PT_RR: {
        RRTCPReportBlock rb[31];  /* RC is 5-bit, so at most 31 blocks */
        ruint8 j, k = 0, n = r_rtcp_packet_get_count (packet);
        for (j = 0; j < n; j++) {
          if (r_rtcp_packet_sr_get_report_block (packet, j, &rb[k]) &&
              r_rtc_rtp_listener_sender_owns (l, rb[k].ssrc, s))
            k++;
        }
        if (k > 0)
          r_rtcp_buffer_add_rr (ret, r_rtcp_packet_get_ssrc (packet), rb, k);
        break;
      }
      case R_RTCP_PT_RTPFB:
      case R_RTCP_PT_PSFB:
        if (r_rtc_rtp_listener_sender_owns (l,
                r_rtcp_packet_fb_get_media_ssrc (packet), s))
          r_rtcp_buffer_add_packet (ret, packet);
        break;
      case R_RTCP_PT_XR: {
        RRTCPXRBlock * block;
        rboolean named = FALSE;
        for (block = r_rtcp_packet_xr_get_first_block (packet);
            block != NULL && !named;
            block = r_rtcp_packet_xr_get_next_block (packet, block)) {
          ruint b, m = r_rtcp_packet_xr_block_get_ssrc_count (packet, block);
          for (b = 0; b < m; b++) {
            if (r_rtc_rtp_listener_sender_owns (l,
                    r_rtcp_packet_xr_block_get_ssrc (packet, block, b), s)) {
              named = TRUE;
              break;
            }
          }
        }
        if (named)
          r_rtcp_buffer_add_packet (ret, packet);
        break;
      }
      default:
        break;
    }
  }

  if (r_buffer_get_size (ret) == 0) {
    r_buffer_unref (ret);
    return NULL;
  }

  return ret;
}

/* Takes @buf, also when there is no memory to keep it. The buffer of a target has the
 * same index as the target itself, which is in @targets already when that is NULL. */
static rboolean
r_rtc_rtp_listener_add_target (RPtrArray * targets, RPtrArray * bufs,
    rpointer target, RBuffer * buf)
{
  if ((targets == NULL || r_rtc_rtp_listener_hold_target (targets, target)) &&
      r_ptr_array_add (bufs, buf, NULL) != R_PTR_ARRAY_INVALID_IDX)
    return TRUE;

  if (buf != NULL)
    r_buffer_unref (buf);
  return FALSE;
}

RRtcError
r_rtc_rtp_listener_handle_rtcp (RRtcRtpListener * l,
    RBuffer * buf, RRtcCryptoTransport * t)
{
  RRTCPBuffer rtcp = R_RTCP_BUFFER_INIT;
  rsize i, c;
  rboolean have_recv = r_ptr_array_size (l->recv) > 0;
  rboolean have_send = r_ptr_array_size (l->send) > 0 &&
      r_hash_table_size (l->send_ssrcmap) > 0;

  (void) t;

  /* Both paths need the compound mapped to route by SSRC. Map once, build a
   * fresh per-target compound for every receiver and sender while still
   * mapped, then unmap and dispatch: a callback is free to map the buffer it
   * is handed. */
  if (!(have_recv || have_send) ||
      !r_rtcp_buffer_map (&rtcp, buf, R_MEM_MAP_READ))
    return R_RTC_OK;

  {
    RPtrArray * rtargets = have_recv ? r_ptr_array_new () : NULL;
    RPtrArray * rbufs = have_recv ? r_ptr_array_new () : NULL;
    RPtrArray * targets = have_send ? r_ptr_array_new () : NULL;
    RPtrArray * sbufs = have_send ? r_ptr_array_new () : NULL;

    have_recv = rtargets != NULL && rbufs != NULL;
    have_send = targets != NULL && sbufs != NULL;

    /* A Sender Report names the remote source it describes in its sender SSRC,
     * which the owning receiver already registered in recv_ssrcmap, so route
     * each SR to that receiver instead of broadcasting it. SDES, BYE and the
     * rest still fan out to every receiver. Snapshot the receivers so a
     * dispatched callback that mutates l->recv cannot misalign the buffers.
     * One that is removed by then isn't called. */
    for (i = 0, c = have_recv ? r_ptr_array_size (l->recv) : 0; i < c; i++) {
      RRtcRtpReceiver * r = r_ptr_array_get (l->recv, i);
      if (R_UNLIKELY (!r_rtc_rtp_listener_add_target (rtargets, rbufs, r,
              r_rtc_rtp_listener_build_receiver_rtcp (l, r, &rtcp))))
        break;
    }

    /* Feedback about our outbound streams (SR/RR report blocks, RTPFB/PSFB,
     * XR) targets a sending SSRC. Resolve each target via send_ssrcmap and
     * deliver to the owning sender only its own report blocks and feedback,
     * reassembled into a fresh compound, rather than broadcasting the shared
     * compound and making each sender sift out its own. */
    if (have_send) {
      RRTCPPacket * packet;

      for (packet = r_rtcp_buffer_get_first_packet (&rtcp); packet != NULL;
          packet = r_rtcp_buffer_get_next_packet (&rtcp, packet)) {
        switch (r_rtcp_packet_get_type (packet)) {
          case R_RTCP_PT_SR:
          case R_RTCP_PT_RR: {
            RRTCPReportBlock rb;
            ruint8 j, n = r_rtcp_packet_get_count (packet);
            for (j = 0; j < n; j++) {
              if (r_rtcp_packet_sr_get_report_block (packet, j, &rb))
                r_rtc_rtp_listener_collect_sender (l, rb.ssrc, targets);
            }
            break;
          }
          case R_RTCP_PT_RTPFB:
          case R_RTCP_PT_PSFB:
            r_rtc_rtp_listener_collect_sender (l,
                r_rtcp_packet_fb_get_media_ssrc (packet), targets);
            break;
          case R_RTCP_PT_XR: {
            /* Each XR block reports on one or more source SSRCs (e.g. DLRR
             * carries a sub-block per SSRC); route to each owning sender. */
            RRTCPXRBlock * block;
            for (block = r_rtcp_packet_xr_get_first_block (packet);
                block != NULL;
                block = r_rtcp_packet_xr_get_next_block (packet, block)) {
              ruint k, m = r_rtcp_packet_xr_block_get_ssrc_count (packet, block);
              for (k = 0; k < m; k++)
                r_rtc_rtp_listener_collect_sender (l,
                    r_rtcp_packet_xr_block_get_ssrc (packet, block, k), targets);
            }
            break;
          }
          default:
            break;
        }
      }

      for (i = 0, c = r_ptr_array_size (targets); i < c; i++) {
        RRtcRtpSender * s = r_ptr_array_get (targets, i);
        if (R_UNLIKELY (!r_rtc_rtp_listener_add_target (NULL, sbufs, s,
                r_rtc_rtp_listener_build_sender_rtcp (l, s, &rtcp))))
          break;
      }
    }

    r_rtcp_buffer_unmap (&rtcp, buf);

    for (i = 0, c = have_recv ? r_ptr_array_size (rbufs) : 0; i < c; i++) {
      RRtcRtpReceiver * r = r_ptr_array_get (rtargets, i);
      RBuffer * rbuf = r_ptr_array_get (rbufs, i);
      if (rbuf != NULL) {
        if (r_rtc_rtp_listener_is_there (l->recv, r))
          r->cbs.rtcp (r->data, rbuf, r);
        r_buffer_unref (rbuf);
      }
    }
    for (i = 0, c = have_send ? r_ptr_array_size (sbufs) : 0; i < c; i++) {
      RRtcRtpSender * s = r_ptr_array_get (targets, i);
      RBuffer * sbuf = r_ptr_array_get (sbufs, i);
      if (sbuf != NULL) {
        if (r_rtc_rtp_listener_is_there (l->send, s))
          s->cbs.rtcp (s->data, sbuf, s);
        r_buffer_unref (sbuf);
      }
    }

    if (rtargets != NULL) r_ptr_array_unref (rtargets);
    if (rbufs != NULL) r_ptr_array_unref (rbufs);
    if (targets != NULL) r_ptr_array_unref (targets);
    if (sbufs != NULL) r_ptr_array_unref (sbufs);
  }

  return R_RTC_OK;
}

static void
r_rtc_rtp_listener_receiver_ready (rpointer data, rpointer user)
{
  RRtcRtpReceiver * r = data;
  (void) user;
  r->cbs.ready (r->data, r);
}

static void
r_rtc_rtp_listener_receiver_close (rpointer data, rpointer user)
{
  RRtcRtpReceiver * r = data;
  (void) user;
  r->cbs.close (r->data, r);
}

static void
r_rtc_rtp_listener_sender_ready (rpointer data, rpointer user)
{
  RRtcRtpSender * s = data;
  (void) user;
  s->cbs.ready (s->data, s);
}

static void
r_rtc_rtp_listener_sender_close (rpointer data, rpointer user)
{
  RRtcRtpSender * s = data;
  (void) user;
  s->cbs.close (s->data, s);
}

RRtcError
r_rtc_rtp_listener_notify_ready (RRtcRtpListener * l, RRtcCryptoTransport * t)
{
  (void) t;

  r_rtc_rtp_listener_notify (l->recv, r_rtc_rtp_listener_receiver_ready, NULL);
  r_rtc_rtp_listener_notify (l->send, r_rtc_rtp_listener_sender_ready, NULL);
  return R_RTC_OK;
}

RRtcError
r_rtc_rtp_listener_notify_close (RRtcRtpListener * l, RRtcCryptoTransport * t)
{
  (void) t;

  r_rtc_rtp_listener_notify (l->recv, r_rtc_rtp_listener_receiver_close, NULL);
  r_rtc_rtp_listener_notify (l->send, r_rtc_rtp_listener_sender_close, NULL);
  return R_RTC_OK;
}

RRtcError
r_rtc_rtp_listener_add_receiver (RRtcRtpListener * l, RRtcRtpReceiver * r)
{
  if (R_UNLIKELY (r_ptr_array_find (l->recv, r) != R_PTR_ARRAY_INVALID_IDX))
    return R_RTC_ALREADY_FOUND;

  return r_ptr_array_add (l->recv, r, NULL) != R_PTR_ARRAY_INVALID_IDX ? R_RTC_OK : R_RTC_OOM;
}

RRtcError
r_rtc_rtp_listener_add_sender (RRtcRtpListener * l, RRtcRtpSender * s)
{
  if (R_UNLIKELY (r_ptr_array_find (l->send, s) != R_PTR_ARRAY_INVALID_IDX))
    return R_RTC_ALREADY_FOUND;

  return r_ptr_array_add (l->send, s, NULL) != R_PTR_ARRAY_INVALID_IDX ? R_RTC_OK : R_RTC_OOM;
}

static void
r_rtc_rtp_listener_unmap_receiver (RRtcRtpListener * l, RRtcRtpReceiver * r)
{
  r_hash_table_remove_all_values (l->recv_ssrcmap, r);
  r_hash_table_remove_all_values (l->recv_extmap, r);
  r_hash_table_remove_all_values (l->recv_ridmap, r);
  r_hash_table_remove_all_values (l->recv_ptmap, r);
}

RRtcError
r_rtc_rtp_listener_remove_receiver (RRtcRtpListener * l, RRtcRtpReceiver * r)
{
  /* Drop any ssrc/pt/extension demux mappings that pointed at this
   * receiver before forgetting it -- otherwise the next packet matching
   * one of those keys would dispatch to a now-stale pointer. */
  r_rtc_rtp_listener_unmap_receiver (l, r);
  r_ptr_array_remove_first_fast (l->recv, r);
  return R_RTC_OK;
}

RRtcError
r_rtc_rtp_listener_remove_sender (RRtcRtpListener * l, RRtcRtpSender * s)
{
  r_hash_table_remove_all_values (l->send_ssrcmap, s);
  r_ptr_array_remove_first_fast (l->send, s);
  return R_RTC_OK;
}

RRtcError
r_rtc_rtp_listener_update_receiver (RRtcRtpListener * l,
    RRtcRtpReceiver * r, RRtcRtpParameters * params)
{
  rsize i, c;
  rboolean ok = TRUE;

  if (R_UNLIKELY (r == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (params == NULL)) return R_RTC_INVAL;

  r_rtc_rtp_listener_unmap_receiver (l, r);

  for (i = 0, c = r_ptr_array_size (&params->encodings); i < c; i++) {
    RRtcRtpEncodingParameters * encp = r_ptr_array_get (&params->encodings, i);
    if (encp->ssrc != 0)
      ok &= r_hash_table_insert (l->recv_ssrcmap, RSIZE_TO_POINTER (encp->ssrc), r) == R_HASH_TABLE_OK;
    if (encp->rtx.ssrc != 0)
      ok &= r_hash_table_insert (l->recv_ssrcmap, RSIZE_TO_POINTER (encp->rtx.ssrc), r) == R_HASH_TABLE_OK;
    if (encp->fec.ssrc != 0)
      ok &= r_hash_table_insert (l->recv_ssrcmap, RSIZE_TO_POINTER (encp->fec.ssrc), r) == R_HASH_TABLE_OK;
    /* A simulcast encoding is keyed by its RID until its SSRC is learned
     * (see handle_rtp). The id[] buffer lives in params, which the receiver
     * holds for its lifetime, so it is a stable hash key. */
    if (encp->id[0] != 0)
      ok &= r_hash_table_insert (l->recv_ridmap, encp->id, r) == R_HASH_TABLE_OK;
  }
  /* A negotiated MID header extension lets us demux this receiver's
   * bundled stream before its SSRC is learned (see handle_rtp). The id
   * is consistent across a BUNDLE group (RFC 8843), so the last one
   * wins for the listener. The RID / repaired-RID extension ids are
   * likewise transport-wide. */
  for (i = 0, c = r_ptr_array_size (&params->extensions); i < c; i++) {
    RRtcRtpHdrExtParameters * extp = r_ptr_array_get (&params->extensions, i);
    if (extp->uri == NULL)
      continue;
    if (r_str_equals (extp->uri, R_RTC_RTP_HDREXT_MID)) {
      l->recv_mid_ext_id = extp->id;
      if (r->mid != NULL)
        ok &= r_hash_table_insert (l->recv_extmap, r->mid, r) == R_HASH_TABLE_OK;
    } else if (r_str_equals (extp->uri, R_RTC_RTP_HDREXT_RID)) {
      l->recv_rid_ext_id = extp->id;
    } else if (r_str_equals (extp->uri, R_RTC_RTP_HDREXT_RRID)) {
      l->recv_rrid_ext_id = extp->id;
    }
  }

  for (i = 0, c = r_ptr_array_size (&params->codecs); i < c; i++) {
    RRtcRtpCodecParameters * codecp = r_ptr_array_get (&params->codecs, i);
    ok &= r_hash_table_insert (l->recv_ptmap, RSIZE_TO_POINTER (codecp->pt), r) == R_HASH_TABLE_OK;
  }

  if (R_UNLIKELY (!ok)) {
    r_rtc_rtp_listener_unmap_receiver (l, r);
    return R_RTC_OOM;
  }

  return R_RTC_OK;
}

RRtcError
r_rtc_rtp_listener_update_sender (RRtcRtpListener * l,
    RRtcRtpSender * s, RRtcRtpParameters * params)
{
  rsize i, c;
  rboolean ok = TRUE;

  if (R_UNLIKELY (s == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (params == NULL)) return R_RTC_INVAL;

  r_hash_table_remove_all_values (l->send_ssrcmap, s);

  /* Map this sender's outbound SSRCs (media + RTX + FEC) so incoming RTCP
   * feedback naming one of them routes back to it (see handle_rtcp). */
  for (i = 0, c = r_ptr_array_size (&params->encodings); i < c; i++) {
    RRtcRtpEncodingParameters * encp = r_ptr_array_get (&params->encodings, i);
    if (encp->ssrc != 0)
      ok &= r_hash_table_insert (l->send_ssrcmap, RSIZE_TO_POINTER (encp->ssrc), s) == R_HASH_TABLE_OK;
    if (encp->rtx.ssrc != 0)
      ok &= r_hash_table_insert (l->send_ssrcmap, RSIZE_TO_POINTER (encp->rtx.ssrc), s) == R_HASH_TABLE_OK;
    if (encp->fec.ssrc != 0)
      ok &= r_hash_table_insert (l->send_ssrcmap, RSIZE_TO_POINTER (encp->fec.ssrc), s) == R_HASH_TABLE_OK;
  }

  if (R_UNLIKELY (!ok)) {
    r_hash_table_remove_all_values (l->send_ssrcmap, s);
    return R_RTC_OOM;
  }

  return R_RTC_OK;
}

