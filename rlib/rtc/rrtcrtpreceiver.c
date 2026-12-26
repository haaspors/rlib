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
#include <rlib/rtc/rrtcrtpreceiver.h>

#include <rlib/rmem.h>
#include <rlib/rstr.h>

static void
r_rtc_rtp_receiver_free (RRtcRtpReceiver * r)
{
  /* The transports can outlast it, and have it without a reference. */
  if (r->params != NULL)
    r_rtc_rtp_receiver_stop (r);
  r_rtc_crypto_transport_unref (r->rtp);
  r_rtc_crypto_transport_unref (r->rtcp);

  if (r->notify != NULL)
    r->notify (r->data);

  r_free (r->mid);
  r_free (r);
}


RRtcRtpReceiver *
r_rtc_rtp_receiver_new (RPrng * prng, const rchar * mid, rssize size,
    const RRtcRtpReceiverCallbacks * cbs, rpointer data, RDestroyNotify notify,
    RRtcCryptoTransport * rtp, RRtcCryptoTransport * rtcp)
{
  RRtcRtpReceiver * ret;

  if (R_UNLIKELY (prng == NULL)) return NULL;
  if (R_UNLIKELY (cbs == NULL)) return NULL;
  if (R_UNLIKELY (cbs->ready == NULL || cbs->close == NULL)) return NULL;
  if (R_UNLIKELY (cbs->rtp == NULL || cbs->rtcp == NULL)) return NULL;
  if (R_UNLIKELY (rtp == NULL)) return NULL;
  if (R_UNLIKELY (rtcp == NULL)) rtcp = rtp;

  if ((ret = r_mem_new0 (RRtcRtpReceiver)) != NULL) {
    if (!r_prng_fill_base64 (prng, ret->id, 24)) {
      r_free (ret);
      return NULL;
    }
    ret->id[24] = 0;

    r_ref_init (ret, r_rtc_rtp_receiver_free);

    if (R_UNLIKELY ((ret->mid = r_strdup_size (mid, size)) == NULL && mid != NULL)) {
      r_free (ret);
      return NULL;
    }
    r_memcpy (&ret->cbs, cbs, sizeof (RRtcRtpReceiverCallbacks));
    ret->data = data;
    ret->notify = notify;
    ret->rtp = r_rtc_crypto_transport_ref (rtp);
    ret->rtcp = r_rtc_crypto_transport_ref (rtcp);
  }

  return ret;
}

const rchar *
r_rtc_rtp_receiver_get_id (RRtcRtpReceiver * r)
{
  return r->id;
}

const rchar *
r_rtc_rtp_receiver_get_mid (RRtcRtpReceiver * r)
{
  return r->mid;
}

void
r_rtc_rtp_receiver_notify_ready (RRtcRtpReceiver * r)
{
  if (r->told_ready || r->rtp->state != R_RTC_CRYPTO_STATE_CONNECTED ||
      r->rtcp->state != R_RTC_CRYPTO_STATE_CONNECTED)
    return;

  r->told_ready = TRUE;
  r->cbs.ready (r->data, r);
}

void
r_rtc_rtp_receiver_notify_close (RRtcRtpReceiver * r)
{
  if (r->told_close)
    return;

  r->told_close = TRUE;
  r->cbs.close (r->data, r);
}

static RRtcError
r_rtc_rtp_receiver_listen (RRtcRtpReceiver * r, RRtcCryptoTransport * crypto)
{
  if (R_UNLIKELY (r_rtc_crypto_transport_add_receiver (crypto, r) == R_RTC_OOM))
    return R_RTC_OOM;
  return r_rtc_crypto_transport_update_receiver (crypto, r, r->params);
}

RRtcError
r_rtc_rtp_receiver_start (RRtcRtpReceiver * r,
    RRtcRtpParameters * params, REvLoop * loop)
{
  RRtcError ret;

  if (R_UNLIKELY (r == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (params == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (loop == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (r->params != NULL)) return R_RTC_WRONG_STATE;

  r_rtc_rtp_receiver_ref (r);    /* a callback may drop the last one */
  r->params = r_rtc_rtp_parameters_ref (params);
  r->told_ready = r->told_close = FALSE;

  if (R_UNLIKELY ((ret = r_rtc_rtp_receiver_listen (r, r->rtp)) != R_RTC_OK ||
        (r->rtp != r->rtcp &&
         (ret = r_rtc_rtp_receiver_listen (r, r->rtcp)) != R_RTC_OK) ||
        (ret = r_rtc_crypto_transports_ensure_started (r->rtp, r->rtcp, loop)) != R_RTC_OK))
    r_rtc_rtp_receiver_stop (r);
  else if (r->params != NULL)
    r_rtc_rtp_receiver_notify_ready (r);
  r_rtc_rtp_receiver_unref (r);

  return ret;
}

RRtcError
r_rtc_rtp_receiver_stop (RRtcRtpReceiver * r)
{
  if (R_UNLIKELY (r->params == NULL)) return R_RTC_WRONG_STATE;

  r_rtc_rtp_parameters_unref (r->params);
  r->params = NULL;

  if (r->rtp != r->rtcp)
    r_rtc_crypto_transport_remove_receiver (r->rtcp, r);
  return r_rtc_crypto_transport_remove_receiver (r->rtp, r);
}

