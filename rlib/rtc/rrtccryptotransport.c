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
#include <rlib/rtc/rrtccryptotransport.h>

#include <rlib/rassert.h>
#include <rlib/rstr.h>

static void
r_rtc_crypto_transport_ice_ready (rpointer data, rpointer ctx)
{
  RRtcCryptoTransport * crypto = data;
  RRtcIceTransport * ice = ctx;

  r_assert_cmpptr (ice, ==, crypto->ice);

  R_LOG_TRACE ("RtcCryptoTransport %p ice ready %p", crypto, ice);
  if (crypto->loop == NULL)
    return;
  if (crypto->connected != NULL)
    crypto->connected (crypto, NULL);
  else
    r_rtc_crypto_transport_ready (crypto);
}

static void
r_rtc_crypto_transport_ice_close (rpointer data, rpointer ctx)
{
  RRtcCryptoTransport * crypto = data;
  RRtcIceTransport * ice = ctx;

  r_assert_cmpptr (ice, ==, crypto->ice);

  r_rtc_crypto_transport_end (crypto, R_RTC_CRYPTO_STATE_CLOSED);
}

rboolean
r_rtc_crypto_transport_init (rpointer rtc, RRtcIceTransport * ice,
    RRtcStart start, RRtcBufferCb recv, RRtcBufferSend send)
{
  RRtcCryptoTransport * crypto = rtc;

  R_LOG_TRACE ("Init RtcCryptoTransport %p", crypto);
  if (R_UNLIKELY ((crypto->listener = r_rtc_rtp_listener_new ()) == NULL))
    return FALSE;
  crypto->loop = NULL;
  crypto->ice = r_rtc_ice_transport_ref (ice);
  crypto->send = send;
  crypto->start = start;

  r_rtc_ice_transport_set_cb (crypto->ice,
      r_rtc_crypto_transport_ice_ready, r_rtc_crypto_transport_ice_close,
      recv, crypto, NULL);
  return TRUE;
}

void
r_rtc_crypto_transport_clear (RRtcCryptoTransport * crypto)
{
  if (crypto->ice != NULL) {
    r_rtc_ice_transport_clear_cb (crypto->ice);
    r_rtc_ice_transport_close (crypto->ice);
    r_rtc_ice_transport_unref (crypto->ice);
  }

  if (crypto->listener != NULL)
    r_rtc_rtp_listener_unref (crypto->listener);

  if (crypto->packet_notify != NULL)
    crypto->packet_notify (crypto->packet_data);

  if (crypto->loop != NULL)
    r_ev_loop_unref (crypto->loop);
}

RRtcError
r_rtc_crypto_transport_send (RRtcCryptoTransport * crypto, RBuffer * buf)
{
  if (R_UNLIKELY (crypto == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (buf == NULL)) return R_RTC_INVAL;
  return crypto->send (crypto, buf);
}

RRtcError
r_rtc_crypto_transport_set_on_packet (RRtcCryptoTransport * crypto,
    RRtcBufferCb cb, rpointer data, RDestroyNotify notify)
{
  if (R_UNLIKELY (crypto == NULL)) return R_RTC_INVAL;

  if (crypto->packet_notify != NULL)
    crypto->packet_notify (crypto->packet_data);
  crypto->packet = cb;
  crypto->packet_data = data;
  crypto->packet_notify = notify;
  return R_RTC_OK;
}

RRtcError
r_rtc_crypto_transport_start (RRtcCryptoTransport * crypto, REvLoop * loop)
{
  RRtcError ret;

  if (R_UNLIKELY (crypto == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (loop == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (crypto->state != R_RTC_CRYPTO_STATE_NEW)) return R_RTC_WRONG_STATE;
  if (R_UNLIKELY (crypto->ice->state == R_RTC_ICE_STATE_CLOSED)) return R_RTC_WRONG_STATE;
  if (R_UNLIKELY (r_rtc_ice_transport_is_lost (crypto->ice))) return R_RTC_WRONG_STATE;

  r_rtc_crypto_transport_ref (crypto);    /* a callback may drop the last one */
  crypto->loop = r_ev_loop_ref (loop);
  crypto->state = R_RTC_CRYPTO_STATE_CONNECTING;
  if ((ret = crypto->start (crypto, loop)) == R_RTC_OK) {
    r_rtc_ice_transport_start (crypto->ice, loop);
  } else {
    r_ev_loop_unref (crypto->loop);
    crypto->loop = NULL;
    if (!r_rtc_crypto_transport_has_ended (crypto))
      crypto->state = R_RTC_CRYPTO_STATE_NEW;
  }

  R_LOG_TRACE ("RtcCryptoTransport %p start %d", crypto, (int)ret);
  r_rtc_crypto_transport_unref (crypto);

  return ret;
}

static RRtcError
r_rtc_crypto_transport_ensure_started (RRtcCryptoTransport * crypto, REvLoop * loop)
{
  if (crypto->state == R_RTC_CRYPTO_STATE_NEW)
    return r_rtc_crypto_transport_start (crypto, loop);
  return r_rtc_crypto_transport_has_ended (crypto) ? R_RTC_WRONG_STATE : R_RTC_OK;
}

RRtcError
r_rtc_crypto_transports_ensure_started (RRtcCryptoTransport * rtp,
    RRtcCryptoTransport * rtcp, REvLoop * loop)
{
  RRtcError ret = r_rtc_crypto_transport_ensure_started (rtp, loop);

  /* When it's the same one, a callback may have closed it by now. */
  if (ret == R_RTC_OK && rtcp != rtp)
    ret = r_rtc_crypto_transport_ensure_started (rtcp, loop);
  return ret;
}

void
r_rtc_crypto_transport_ready (RRtcCryptoTransport * crypto)
{
  crypto->state = R_RTC_CRYPTO_STATE_CONNECTED;

  r_rtc_crypto_transport_ref (crypto);    /* a callback may drop the last one */
  r_rtc_rtp_listener_notify_ready (crypto->listener);
  r_rtc_crypto_transport_unref (crypto);
}

void
r_rtc_crypto_transport_end (RRtcCryptoTransport * crypto, RRtcCryptoState state)
{
  rboolean ended = r_rtc_crypto_transport_has_ended (crypto);

  R_LOG_TRACE ("RtcCryptoTransport %p end %d", crypto, (int)state);

  if (!ended)
    crypto->state = state;

  r_rtc_crypto_transport_ref (crypto);    /* a callback may drop the last one */
  if (crypto->stop != NULL)
    crypto->stop (crypto, NULL);
  r_rtc_ice_transport_clear_cb (crypto->ice);
  r_rtc_ice_transport_close (crypto->ice);
  /* Only once, as what is told may well close the transport. */
  if (!ended)
    r_rtc_rtp_listener_notify_close (crypto->listener);
  r_rtc_crypto_transport_unref (crypto);
}

RRtcError
r_rtc_crypto_transport_close (RRtcCryptoTransport * crypto)
{
  if (R_UNLIKELY (crypto == NULL)) return R_RTC_INVAL;

  r_rtc_crypto_transport_end (crypto, R_RTC_CRYPTO_STATE_CLOSED);
  return R_RTC_OK;
}

RRtcCryptoState
r_rtc_crypto_transport_get_state (const RRtcCryptoTransport * crypto)
{
  return crypto->state;
}
