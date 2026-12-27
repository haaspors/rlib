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
#include <rlib/rtc/rrtcrtpsender.h>

#include <rlib/rmem.h>
#include <rlib/rstr.h>

#include <rlib/net/proto/rrtp.h>

static void
r_rtc_rtp_sender_free (RRtcRtpSender * s)
{
  /* The transports can outlast it, and have it without a reference. */
  if (s->params != NULL)
    r_rtc_rtp_sender_stop (s);
  r_rtc_crypto_transport_unref (s->rtp);
  r_rtc_crypto_transport_unref (s->rtcp);

  if (s->notify != NULL)
    s->notify (s->data);

  r_free (s->mid);
  r_free (s);
}

RRtcRtpSender *
r_rtc_rtp_sender_new (RPrng * prng, const rchar * mid, rssize size,
    const RRtcRtpSenderCallbacks * cbs, rpointer data, RDestroyNotify notify,
    RRtcCryptoTransport * rtp, RRtcCryptoTransport * rtcp)
{
  RRtcRtpSender * ret;

  if (R_UNLIKELY (prng == NULL)) return NULL;
  if (R_UNLIKELY (cbs == NULL)) return NULL;
  if (R_UNLIKELY (cbs->ready == NULL || cbs->close == NULL)) return NULL;
  if (R_UNLIKELY (rtp == NULL)) return NULL;
  if (R_UNLIKELY (rtcp == NULL)) rtcp = rtp;

  if ((ret = r_mem_new0 (RRtcRtpSender)) != NULL) {
    if (!r_prng_fill_base64 (prng, ret->id, 24)) {
      r_free (ret);
      return NULL;
    }
    ret->id[24] = 0;

    r_ref_init (ret, r_rtc_rtp_sender_free);

    if (R_UNLIKELY ((ret->mid = r_strdup_size (mid, size)) == NULL && mid != NULL)) {
      r_free (ret);
      return NULL;
    }
    r_memcpy (&ret->cbs, cbs, sizeof (RRtcRtpSenderCallbacks));
    ret->data = data;
    ret->notify = notify;
    ret->rtp = r_rtc_crypto_transport_ref (rtp);
    ret->rtcp = r_rtc_crypto_transport_ref (rtcp);
  }

  return ret;
}

const rchar *
r_rtc_rtp_sender_get_id (RRtcRtpSender * s)
{
  return s->id;
}

const rchar *
r_rtc_rtp_sender_get_mid (RRtcRtpSender * s)
{
  return s->mid;
}

void
r_rtc_rtp_sender_notify_ready (RRtcRtpSender * s)
{
  if (s->told_ready || s->rtp->state != R_RTC_CRYPTO_STATE_CONNECTED ||
      s->rtcp->state != R_RTC_CRYPTO_STATE_CONNECTED)
    return;

  s->told_ready = TRUE;
  s->cbs.ready (s->data, s);
}

void
r_rtc_rtp_sender_notify_close (RRtcRtpSender * s)
{
  if (s->told_close)
    return;

  s->told_close = TRUE;
  s->cbs.close (s->data, s);
}

static RRtcError
r_rtc_rtp_sender_listen (RRtcRtpSender * s, RRtcCryptoTransport * crypto)
{
  if (R_UNLIKELY (r_rtc_crypto_transport_add_sender (crypto, s) == R_RTC_OOM))
    return R_RTC_OOM;
  return r_rtc_crypto_transport_update_sender (crypto, s, s->params);
}

RRtcError
r_rtc_rtp_sender_start (RRtcRtpSender * s,
    RRtcRtpParameters * params, REvLoop * loop)
{
  RRtcError ret;

  if (R_UNLIKELY (s == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (params == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (loop == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (s->params != NULL)) return R_RTC_WRONG_STATE;

  r_rtc_rtp_sender_ref (s);    /* a callback may drop the last one */
  s->params = r_rtc_rtp_parameters_ref (params);
  s->told_ready = s->told_close = FALSE;

  if (R_UNLIKELY ((ret = r_rtc_rtp_sender_listen (s, s->rtp)) != R_RTC_OK ||
        (s->rtp != s->rtcp &&
         (ret = r_rtc_rtp_sender_listen (s, s->rtcp)) != R_RTC_OK) ||
        (ret = r_rtc_crypto_transports_ensure_started (s->rtp, s->rtcp, loop)) != R_RTC_OK))
    r_rtc_rtp_sender_stop (s);
  else if (s->params != NULL)
    r_rtc_rtp_sender_notify_ready (s);
  r_rtc_rtp_sender_unref (s);

  return ret;
}

RRtcError
r_rtc_rtp_sender_stop (RRtcRtpSender * s)
{
  if (R_UNLIKELY (s->params == NULL)) return R_RTC_WRONG_STATE;

  r_rtc_rtp_parameters_unref (s->params);
  s->params = NULL;

  if (s->rtp != s->rtcp)
    r_rtc_crypto_transport_remove_sender (s->rtcp, s);
  return r_rtc_crypto_transport_remove_sender (s->rtp, s);
}

RRtcError
r_rtc_rtp_sender_send (RRtcRtpSender * s, RBuffer * packet)
{
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RRtcCryptoTransport * tx;

  if (R_UNLIKELY (packet == NULL)) return R_RTC_INVAL;

  /* Route RTCP packets through s->rtcp instead of s->rtp.  With
   * rtcp-mux the two point at the same transport so this is a no-op;
   * without rtcp-mux they're separate (own UDP socket, own DTLS) and
   * pushing RTCP through the RTP transport would send it to the wrong
   * peer endpoint.  RTP with the marker bit can look like RTCP of a
   * type that isn't in use, so it's only that if it can't be RTP. */
  tx = s->rtp;
  if (r_buffer_map (packet, &info, R_MEM_MAP_READ)) {
    if (!r_rtp_is_valid_hdr (info.data, info.size) &&
        r_rtcp_is_valid_hdr (info.data, info.size))
      tx = s->rtcp;
    r_buffer_unmap (packet, &info);
  }

  return r_rtc_crypto_transport_send (tx, packet);
}

