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

#include <rlib/charset/rascii.h>
#include <rlib/rassert.h>
#include <rlib/rmem.h>
#include <rlib/rstr.h>

/* A ClientHello can take more than one datagram, and be sent again. */
#define R_RTC_DTLS_MAX_EARLY    8

/* What is left of the smallest IPv6 MTU for a datagram that is relayed is 1280 - 40 (IPv6) - 8 (UDP)
 * - 59 (TURN, with an IPv6 address, padding and FINGERPRINT) = 1173 bytes, and the headers and the
 * encryption of a handshake message take up to 34 of them. */
#define R_RTC_DTLS_FRAGMENT     1100

/* Let go of the session, along with the timer for what it would send again. The peer is told if
 * there is a session, so ICE has to be there still. */
static void
r_rtc_dtls_transport_stop (rpointer rtc, rpointer user)
{
  RRtcDtlsTransport * dtls = rtc;
  (void) user;

  dtls->started = FALSE;
  r_queue_clear (&dtls->early, r_buffer_unref);
  if (dtls->role == R_RTC_CRYPTO_ROLE_CLIENT) {
    RTLSClient * cli = dtls->dtls.cli;
    dtls->dtls.cli = NULL;
    if (cli != NULL) {
      r_tls_client_close (cli);
      r_tls_client_unref (cli);
    }
  } else {
    RTLSServer * srv = dtls->dtls.srv;
    dtls->dtls.srv = NULL;
    if (srv != NULL) {
      r_tls_server_close (srv);
      r_tls_server_unref (srv);
    }
  }
}

static void
r_rtc_dtls_transport_free (RRtcDtlsTransport * dtls)
{
  /* An answer to what this sends would come too late. */
  if (dtls->crypto.ice != NULL)
    r_rtc_ice_transport_clear_cb (dtls->crypto.ice);
  r_rtc_dtls_transport_stop (dtls, NULL);
  r_rtc_crypto_transport_clear ((RRtcCryptoTransport *)dtls);

  if (dtls->srtp != NULL)
    r_srtp_ctx_unref (dtls->srtp);

  if (dtls->prng != NULL)
    r_prng_unref (dtls->prng);

  r_free (dtls->fingerprints);
  r_free (dtls);
}

/* RFC 5764 5.2: the exported material is client-write-key ||
 * server-write-key || client-salt || server-salt. Each direction uses its
 * own key (RFC 5764 4.2): we decrypt with the key the remote peer encrypts
 * with and encrypt with our own. So a server keys receive from the client
 * key and send from the server key; a client is the mirror. */
static void
r_rtc_dtls_install_srtp (RRtcDtlsTransport * dtls, RSRTPCipherSuite cs,
    const RSRTPCipherSuiteInfo * csinfo, const ruint8 * material, rsize msize,
    rboolean server_role)
{
  rsize kb = csinfo->cipher->keybits / 8;
  rsize sb = csinfo->saltbits / 8;
  ruint8 * clikey = r_alloca (msize / 2);
  ruint8 * srvkey = r_alloca (msize / 2);
  const ruint8 * ptr = material;
  const ruint8 * recvkey, * sendkey;
  RSRTPError srtperr;

  r_memcpy (clikey, ptr, kb); ptr += kb;
  r_memcpy (srvkey, ptr, kb); ptr += kb;
  r_memcpy (clikey + kb, ptr, sb); ptr += sb;
  r_memcpy (srvkey + kb, ptr, sb); ptr += sb;

  recvkey = server_role ? clikey : srvkey;
  sendkey = server_role ? srvkey : clikey;
  if ((srtperr = r_srtp_add_crypto_context_with_filter_dual (dtls->srtp,
          R_SRTP_FILTER_ANY, cs, recvkey, sendkey)) == R_SRTP_ERROR_OK) {
    R_LOG_INFO ("Added crypto context %s for DTLS-SRTP", csinfo->str);
    dtls->result = R_RTC_CRYPTO_STATE_CONNECTED;
  } else {
    R_LOG_WARNING ("Couldn't add crypto context for SRTP err %d",
        (ruint)srtperr);
  }
}

/* When it's known that the handshake is done, the last flight is yet to be sent, and the peer can't
 * decrypt what comes ahead of it. */
static void
r_rtc_dtls_finish_handshake (RRtcDtlsTransport * dtls)
{
  if (dtls->result == R_RTC_CRYPTO_STATE_NEW || dtls->crypto.state != R_RTC_CRYPTO_STATE_CONNECTING)
    return;

  if (dtls->result == R_RTC_CRYPTO_STATE_CONNECTED)
    r_rtc_crypto_transport_ready (&dtls->crypto);
  else
    r_rtc_crypto_transport_end (&dtls->crypto, dtls->result);
}

static void
r_rtc_dtls_srv_hs_done (rpointer data, rpointer session)
{
  RRtcDtlsTransport * dtls = data;
  RTLSServer * srv = session;
  RSRTPCipherSuite cs;
  const RSRTPCipherSuiteInfo * csinfo;
  ruint8 * material;
  rsize msize;
  RTLSError tlserr;

  dtls->result = R_RTC_CRYPTO_STATE_FAILED;   /* unless there are keys for SRTP */
  cs = r_tls_server_get_dtls_srtp_profile (srv);
  if ((csinfo = r_srtp_cipher_suite_get_info (cs)) == NULL) {
    R_LOG_WARNING ("0x%.04x DTLS-SRTP profile not supported", (ruint)cs);
    return;
  }

  msize = 2 * ((csinfo->cipher->keybits + csinfo->saltbits) / 8);
  material = r_alloca (msize);
  if ((tlserr = r_tls_server_export_keying_material (srv, material, msize,
      R_STR_WITH_SIZE_ARGS ("EXTRACTOR-dtls_srtp"), NULL, 0)) == R_TLS_ERROR_OK)
    r_rtc_dtls_install_srtp (dtls, cs, csinfo, material, msize, TRUE);
  else
    R_LOG_WARNING ("Couldn't export keying material for SRTP from DTLS err %d",
        (ruint)tlserr);
}

static void
r_rtc_dtls_cli_hs_done (rpointer data, rpointer session)
{
  RRtcDtlsTransport * dtls = data;
  RTLSClient * cli = session;
  RSRTPCipherSuite cs;
  const RSRTPCipherSuiteInfo * csinfo;
  ruint8 * material;
  rsize msize;
  RTLSError tlserr;

  dtls->result = R_RTC_CRYPTO_STATE_FAILED;   /* unless there are keys for SRTP */
  cs = r_tls_client_get_dtls_srtp_profile (cli);
  if ((csinfo = r_srtp_cipher_suite_get_info (cs)) == NULL) {
    R_LOG_WARNING ("0x%.04x DTLS-SRTP profile not supported", (ruint)cs);
    return;
  }

  msize = 2 * ((csinfo->cipher->keybits + csinfo->saltbits) / 8);
  material = r_alloca (msize);
  if ((tlserr = r_tls_client_export_keying_material (cli, material, msize,
      R_STR_WITH_SIZE_ARGS ("EXTRACTOR-dtls_srtp"), NULL, 0)) == R_TLS_ERROR_OK)
    r_rtc_dtls_install_srtp (dtls, cs, csinfo, material, msize, FALSE);
  else
    R_LOG_WARNING ("Couldn't export keying material for SRTP from DTLS err %d",
        (ruint)tlserr);
}

/* RFC 5763 section 5: whoever has another certificate isn't the one that was signalled. */
static rboolean
r_rtc_dtls_verify_cert (rpointer data, RCryptoCert * const * chain, ruint count)
{
  RRtcDtlsTransport * dtls = data;
  rsize i, size = r_msg_digest_type_size (dtls->md);
  ruint8 * digest = r_alloca (size);

  if (count > 0 && r_crypto_cert_fingerprint (chain[0], digest, size, dtls->md, &size) == R_CRYPTO_OK) {
    for (i = 0; i < dtls->fpcount; i++) {
      if (r_memcmp (dtls->fingerprints + i * size, digest, size) == 0)
        return TRUE;
    }
  }

  R_LOG_WARNING ("RtcCryptoTransport %p certificate doesn't match the fingerprint", dtls);
  return FALSE;
}

static void
r_rtc_dtls_error (rpointer data, RTLSAlertType alert, rpointer session)
{
  RRtcCryptoTransport * crypto = data;
  (void) session;

  R_LOG_WARNING ("RtcCryptoTransport %p DTLS failed with alert %u", crypto, (ruint) alert);
  r_rtc_crypto_transport_end (crypto, R_RTC_CRYPTO_STATE_FAILED);
}

static void
r_rtc_dtls_closed (rpointer data, rpointer session)
{
  RRtcCryptoTransport * crypto = data;
  (void) session;

  R_LOG_INFO ("RtcCryptoTransport %p DTLS closed by the peer", crypto);
  r_rtc_crypto_transport_close (crypto);
}

static rboolean
r_rtc_dtls_buffer_out (rpointer data, RBuffer * buf, rpointer session)
{
  RRtcCryptoTransport * crypto = data;
  (void) session;

  R_LOG_TRACE ("RtcCryptoTransport %p %p %"RSIZE_FMT,
      crypto, buf, r_buffer_get_size (buf));
  r_rtc_ice_transport_send (crypto->ice, buf);
  return TRUE;
}

static rboolean
r_rtc_dtls_buffer_appdata (rpointer data, RBuffer * buf, rpointer session)
{
  RRtcCryptoTransport * crypto = data;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  (void) crypto;
  (void) session;

  if (r_buffer_map (buf, &info, R_MEM_MAP_READ)) {
    R_LOG_MEM_DUMP (R_LOG_LEVEL_TRACE, info.data, info.size);
    r_buffer_unmap (buf, &info);
  }

  return TRUE;
}

static void
r_rtc_dtls_transport_incoming (RRtcDtlsTransport * dtls, RBuffer * buf)
{
  if (!dtls->started) {
    R_LOG_TRACE ("RtcCryptoTransport %p DTLS isn't running (dropped)", dtls);
  } else if (dtls->role == R_RTC_CRYPTO_ROLE_CLIENT) {
    if (!r_tls_client_incoming_data (dtls->dtls.cli, buf))
      R_LOG_WARNING ("r_tls_client_incoming_data failed!");
  } else {
    if (!r_tls_server_incoming_data (dtls->dtls.srv, buf))
      R_LOG_WARNING ("r_tls_server_incoming_data failed!");
  }
  r_rtc_dtls_finish_handshake (dtls);
}

/* The peer can have a path before we do. What the server would answer until then is lost, and
 * only sent again after a second. */
static void
r_rtc_dtls_transport_keep_early (RRtcDtlsTransport * dtls, RBuffer * buf)
{
  if (r_queue_size (&dtls->early) < R_RTC_DTLS_MAX_EARLY &&
      r_queue_push (&dtls->early, r_buffer_ref (buf)) == NULL)
    r_buffer_unref (buf);
}

static void
r_rtc_dtls_transport_ice_packet (rpointer data, RBuffer * buf, rpointer ctx)
{
  RRtcDtlsTransport * dtls = data;
  RRtcIceTransport * ice = ctx;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RSRTPError err;
  RBuffer * decrypt;

  r_assert_cmpptr (ice, ==, dtls->crypto.ice);

  r_ref_ref (dtls);     /* the listener may drop the transport */
  if (r_buffer_map (buf, &info, R_MEM_MAP_READ)) {
    if (r_rtp_is_valid_hdr (info.data, info.size)) {
      r_buffer_unmap (buf, &info);
      if ((decrypt = r_srtp_decrypt_rtp (dtls->srtp, buf, &err)) != NULL) {
        R_LOG_TRACE ("RtcCryptoTransport %p RTP packet", dtls);
        r_rtc_rtp_listener_handle_rtp (dtls->crypto.listener, decrypt,
            (RRtcCryptoTransport *)dtls);
        r_buffer_unref (decrypt);
      } else {
        R_LOG_WARNING ("Unable to decrypt SRTP buffer %p (err: %d)", buf, (int)err);
      }
    } else if (r_rtcp_is_valid_hdr (info.data, info.size)) {
      r_buffer_unmap (buf, &info);
      if ((decrypt = r_srtp_decrypt_rtcp (dtls->srtp, buf, &err)) != NULL) {
        R_LOG_TRACE ("RtcCryptoTransport %p RTCP packet", dtls);
        r_rtc_rtp_listener_handle_rtcp (dtls->crypto.listener, decrypt,
            (RRtcCryptoTransport *)dtls);
        r_buffer_unref (decrypt);
      } else {
        R_LOG_WARNING ("Unable to decrypt SRTCP buffer %p (err: %d)", buf, (int)err);
      }
    } else if (r_tls_version_is_dtls (r_tls_parse_data_shallow (info.data, info.size)) ||
        (info.size > 0 && r_dtls13_is_unified_hdr (info.data[0]))) {
      R_LOG_TRACE ("RtcCryptoTransport %p DTLS packet %"RSIZE_FMT, dtls, info.size);
      r_buffer_unmap (buf, &info);
      if (dtls->started && !r_rtc_ice_transport_is_connected (ice))
        r_rtc_dtls_transport_keep_early (dtls, buf);
      else
        r_rtc_dtls_transport_incoming (dtls, buf);
    } else {
      R_LOG_WARNING ("Unknown packet received");
      r_buffer_unmap (buf, &info);
    }
  } else {
    R_LOG_WARNING ("Unable to map buffer %p", buf);
  }
  r_ref_unref (dtls);
}

static RRtcError
r_rtc_dtls_transport_start_client (RRtcDtlsTransport * dtls)
{
  if (dtls->dtls.cli == NULL)
    return R_RTC_OK;

  dtls->started = TRUE;
  if (r_tls_client_start (dtls->dtls.cli, dtls->crypto.loop, dtls->prng, R_TLS_VERSION_DTLS_1_3) == R_TLS_ERROR_OK)
    return R_RTC_OK;
  dtls->started = FALSE;
  return R_RTC_WRONG_STATE;
}

static void
r_rtc_dtls_transport_connected (rpointer rtc, rpointer user)
{
  RRtcDtlsTransport * dtls = rtc;
  RBuffer * buf;
  (void) user;

  if (dtls->role != R_RTC_CRYPTO_ROLE_CLIENT) {
    r_ref_ref (dtls);     /* a callback may drop the last one, or close it */
    while ((buf = r_queue_pop (&dtls->early)) != NULL) {
      r_rtc_dtls_transport_incoming (dtls, buf);
      r_buffer_unref (buf);
    }
    r_ref_unref (dtls);
    return;
  }

  if (dtls->started)
    return;
  if (R_UNLIKELY (r_rtc_dtls_transport_start_client (dtls) != R_RTC_OK)) {
    R_LOG_WARNING ("RtcCryptoTransport %p couldn't start DTLS", dtls);
    r_rtc_crypto_transport_end (&dtls->crypto, R_RTC_CRYPTO_STATE_FAILED);
  }
}

static RRtcError
r_rtc_dtls_transport_start (rpointer rtc, REvLoop * loop)
{
  RRtcDtlsTransport * dtls = rtc;

  if (R_UNLIKELY (dtls->fpcount == 0))
    return R_RTC_INCOMPLETE;

  if (dtls->role == R_RTC_CRYPTO_ROLE_CLIENT) {
    /* Without a path the ClientHello would be lost, and only be sent again after a second. */
    if (!r_rtc_ice_transport_is_connected (dtls->crypto.ice))
      return R_RTC_OK;
    return r_rtc_dtls_transport_start_client (dtls);
  }

  if (dtls->dtls.srv == NULL)
    return R_RTC_OK;
  dtls->started = TRUE;
  if (r_tls_server_start (dtls->dtls.srv, loop, dtls->prng) == R_TLS_ERROR_OK)
    return R_RTC_OK;
  dtls->started = FALSE;
  return R_RTC_WRONG_STATE;
}

static RRtcError
r_rtc_dtls_transport_send (rpointer rtc, RBuffer * buf)
{
  RRtcError ret;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RRtcDtlsTransport * dtls = rtc;
  RBuffer * encrypt;

  if (r_buffer_map (buf, &info, R_MEM_MAP_READ)) {
    RSRTPError srtperr;

    if (r_rtp_is_valid_hdr (info.data, info.size)) {
      r_buffer_unmap (buf, &info);
      if ((encrypt = r_srtp_encrypt_rtp (dtls->srtp, buf, &srtperr)) != NULL) {
        ret = r_rtc_ice_transport_send (dtls->crypto.ice, encrypt);
        r_buffer_unref (encrypt);
      } else {
        ret = R_RTC_ENCRYPT_ERROR;
      }
    } else if (r_rtcp_is_valid_hdr (info.data, info.size)) {
      r_buffer_unmap (buf, &info);
      if ((encrypt = r_srtp_encrypt_rtcp (dtls->srtp, buf, &srtperr)) != NULL) {
        ret = r_rtc_ice_transport_send (dtls->crypto.ice, encrypt);
        r_buffer_unref (encrypt);
      } else {
        ret = R_RTC_ENCRYPT_ERROR;
      }
    } else {
      r_buffer_unmap (buf, &info);
      ret = R_RTC_INVALID_MEDIA;
    }
  } else {
    ret = R_RTC_MAP_ERROR;
  }

  return ret;
}

/* RFC 8122 section 5 has it in upper case only, but the case says nothing. */
static rboolean
r_rtc_dtls_parse_fingerprint (const rchar * str, rsize size, ruint8 * digest, rsize dsize)
{
  rsize i;

  if (size != 3 * dsize - 1)
    return FALSE;

  for (i = 0; i < dsize; i++, str += 3) {
    if (!r_ascii_isxdigit (str[0]) || !r_ascii_isxdigit (str[1]) || (i + 1 < dsize && str[2] != ':'))
      return FALSE;
    digest[i] = (ruint8) (r_ascii_xdigit_value (str[0]) << 4 | r_ascii_xdigit_value (str[1]));
  }

  return TRUE;
}

RRtcError
r_rtc_crypto_transport_add_remote_fingerprint (RRtcCryptoTransport * crypto,
    RMsgDigestType md, const rchar * fingerprint, rssize size)
{
  RRtcDtlsTransport * dtls = (RRtcDtlsTransport *) crypto;
  ruint8 * digest, * all;
  rsize dsize, count;

  if (R_UNLIKELY (crypto == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (fingerprint == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (crypto->start != r_rtc_dtls_transport_start)) return R_RTC_INVALID_TYPE;
  if (R_UNLIKELY (crypto->state != R_RTC_CRYPTO_STATE_NEW)) return R_RTC_WRONG_STATE;
  if (R_UNLIKELY (!r_rtc_dtls_is_fingerprint_md (md))) return R_RTC_INVAL;

  dsize = r_msg_digest_type_size (md);
  digest = r_alloca (dsize);
  if (!r_rtc_dtls_parse_fingerprint (fingerprint, size < 0 ? r_strlen (fingerprint) : (rsize) size, digest, dsize))
    return R_RTC_INVAL;

  if (dtls->fpcount > 0 && md < dtls->md)
    return R_RTC_OK;

  count = md == dtls->md ? dtls->fpcount : 0;
  if (R_UNLIKELY ((all = r_realloc (dtls->fingerprints, (count + 1) * dsize)) == NULL))
    return R_RTC_OOM;
  r_memcpy (all + count * dsize, digest, dsize);
  dtls->fingerprints = all;
  dtls->fpcount = count + 1;
  dtls->md = md;

  return R_RTC_OK;
}

RRtcCryptoTransport *
r_rtc_crypto_transport_new_dtls (RRtcIceTransport * ice, RPrng * prng,
    RRtcCryptoRole role, RCryptoCert * cert, RCryptoKey * privkey)
{
  RRtcDtlsTransport * ret;
  static RTLSCallbacks srv_cbs = {
    NULL,
    r_rtc_dtls_srv_hs_done,
    r_rtc_dtls_buffer_out,
    r_rtc_dtls_buffer_appdata,
    r_rtc_dtls_error,
    r_rtc_dtls_verify_cert,
    r_rtc_dtls_closed,
    NULL,
  };
  static RTLSCallbacks cli_cbs = {
    NULL,
    r_rtc_dtls_cli_hs_done,
    r_rtc_dtls_buffer_out,
    r_rtc_dtls_buffer_appdata,
    r_rtc_dtls_error,
    r_rtc_dtls_verify_cert,
    r_rtc_dtls_closed,
    NULL,
  };

  if (R_UNLIKELY (ice == NULL)) return NULL;
  if (R_UNLIKELY (prng == NULL)) return NULL;
  if (R_UNLIKELY (cert == NULL)) return NULL;
  if (R_UNLIKELY (privkey == NULL)) return NULL;

  /* The role must already be resolved to a concrete side; AUTO is
   * negotiated from the SDP a=setup attribute before we get here. */
  if (R_UNLIKELY (role != R_RTC_CRYPTO_ROLE_SERVER &&
        role != R_RTC_CRYPTO_ROLE_CLIENT))
    return NULL;

  if ((ret = r_mem_new0 (RRtcDtlsTransport)) != NULL) {
    rboolean ok;

    r_ref_init (ret, r_rtc_dtls_transport_free);
    ret->srtp = r_srtp_ctx_new ();
    ret->role = role;
    if (role == R_RTC_CRYPTO_ROLE_CLIENT) {
      ok = (ret->dtls.cli = r_tls_client_new (&cli_cbs, ret, NULL)) != NULL &&
        r_tls_client_set_dtls_handshake_fragment (ret->dtls.cli, R_RTC_DTLS_FRAGMENT) == R_TLS_ERROR_OK &&
        r_tls_client_set_cert (ret->dtls.cli, cert, privkey) != R_TLS_ERROR_OOM;
    } else {
      /* The versions tell it that it has datagrams, also before the first ClientHello. */
      ok = (ret->dtls.srv = r_tls_server_new (&srv_cbs, ret, NULL)) != NULL &&
        r_tls_server_set_version_range (ret->dtls.srv,
            R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_3) == R_TLS_ERROR_OK &&
        r_tls_server_set_client_cert_mode (ret->dtls.srv, R_TLS_CLIENT_CERT_MODE_REQUIRE) == R_TLS_ERROR_OK &&
        r_tls_server_set_dtls_handshake_fragment (ret->dtls.srv, R_RTC_DTLS_FRAGMENT) == R_TLS_ERROR_OK &&
        r_tls_server_set_cert (ret->dtls.srv, cert, privkey) != R_TLS_ERROR_OOM;
    }
    ret->prng = r_prng_ref (prng);
    ret->crypto.connected = r_rtc_dtls_transport_connected;
    ret->crypto.stop = r_rtc_dtls_transport_stop;

    /* Last, as letting go of the ICE transport also closes it. */
    if (R_UNLIKELY (!ok || ret->srtp == NULL ||
          !r_rtc_crypto_transport_init (ret, ice, r_rtc_dtls_transport_start,
            r_rtc_dtls_transport_ice_packet, r_rtc_dtls_transport_send))) {
      r_rtc_crypto_transport_unref (ret);
      return NULL;
    }
  }

  return (RRtcCryptoTransport *) ret;
}

