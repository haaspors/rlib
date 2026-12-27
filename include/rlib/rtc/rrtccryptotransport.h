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
#ifndef __R_RTC_CRYPTO_TRANSPORT_H__
#define __R_RTC_CRYPTO_TRANSPORT_H__

#if !defined(__RLIB_H_INCLUDE_GUARD__) && !defined(RLIB_COMPILATION)
#error "#include <rlib.h> only please."
#endif

/**
 * @file rlib/rtc/rrtccryptotransport.h
 * @brief DTLS / crypto transport that secures media over an established
 * ICE transport.
 */

#include <rlib/rtypes.h>
#include <rlib/rtc/rrtctypes.h>
#include <rlib/rref.h>

#include <rlib/crypto/rmsgdigest.h>
#include <rlib/ev/revloop.h>

/**
 * @defgroup r_rtc_cryptotransport WebRTC DTLS/crypto transport
 * @ingroup r_rtc
 *
 * @brief The DTLS handshake and SRTP keying layer that runs on top of an
 * @ref r_rtc_icetransport, securing the media and data carried over it.
 *
 * The transport is reference-counted
 * (@ref r_rtc_crypto_transport_ref / @ref r_rtc_crypto_transport_unref) and
 * driven by an @c REvLoop via @ref r_rtc_crypto_transport_start /
 * @ref r_rtc_crypto_transport_close. Its DTLS role is selected by
 * @ref RRtcCryptoRole.
 *
 * The certificates of DTLS-SRTP are self-signed, so it is the fingerprint in the
 * description of the peer that says who it is (RFC 5763 section 5). A DTLS
 * transport must have it before it starts, see
 * @ref r_rtc_crypto_transport_add_remote_fingerprint.
 *
 * @{
 */

R_BEGIN_DECLS

/** @brief DTLS role for the crypto transport. */
typedef enum {
  R_RTC_CRYPTO_ROLE_AUTO,     /**< Negotiate the role. */
  R_RTC_CRYPTO_ROLE_SERVER,   /**< DTLS server (passive). */
  R_RTC_CRYPTO_ROLE_CLIENT,   /**< DTLS client (active). */
} RRtcCryptoRole;

/** @brief How far a crypto transport has come. */
typedef enum {
  R_RTC_CRYPTO_STATE_NEW,         /**< Not started. */
  R_RTC_CRYPTO_STATE_CONNECTING,  /**< Started: ICE or the DTLS handshake isn't done. */
  R_RTC_CRYPTO_STATE_CONNECTED,   /**< Media can be sent and received. */
  R_RTC_CRYPTO_STATE_CLOSED,      /**< Closed, by either side. */
  R_RTC_CRYPTO_STATE_FAILED,      /**< Closed because DTLS failed: the peer isn't the one its fingerprint says, didn't answer, gave up, or has no SRTP. */
} RRtcCryptoState;

/** @brief Opaque, reference-counted DTLS / crypto transport. */
typedef struct RRtcCryptoTransport RRtcCryptoTransport;

/** @brief Take a reference (alias for @ref r_ref_ref). */
#define r_rtc_crypto_transport_ref    r_ref_ref
/** @brief Drop a reference (alias for @ref r_ref_unref). */
#define r_rtc_crypto_transport_unref  r_ref_unref

/**
 * @brief Add a fingerprint that the certificate of the DTLS peer can have.
 *
 * It is what the peer has as @c a=fingerprint in its description, see
 * @c RRtcDtlsTransportParameters. The handshake fails with a @c bad_certificate
 * alert unless the certificate matches one of those added. One with an RSA key of
 * less than 2048 bits is refused in any case.
 *
 * With different hashes only the fingerprints with the strongest one count
 * (RFC 8122 section 5.1). The others are ignored, without an error.
 *
 * @param crypto      A DTLS transport that is new, so neither started nor closed.
 * @param md          The hash, from SHA-1 to SHA-512. RFC 8122 section 5 forbids
 *                    MD2 and MD5.
 * @param fingerprint Each byte of the digest as two hex digits, with a colon in
 *                    between.
 * @param size        Size of @p fingerprint, or -1 if it is zero-terminated.
 * @return @ref R_RTC_OK, @ref R_RTC_INVAL for another hash or a malformed
 *         fingerprint, @ref R_RTC_INVALID_TYPE for a raw transport,
 *         @ref R_RTC_WRONG_STATE if it isn't new, or @ref R_RTC_OOM.
 */
R_API RRtcError r_rtc_crypto_transport_add_remote_fingerprint (RRtcCryptoTransport * crypto,
    RMsgDigestType md, const rchar * fingerprint, rssize size);

/**
 * @brief Start the crypto transport on @p loop, along with its ICE transport if
 * that isn't started.
 *
 * A DTLS client begins the handshake once ICE is connected, and a server doesn't
 * answer before that.
 *
 * A DTLS transport needs a fingerprint of the peer first, see
 * @ref r_rtc_crypto_transport_add_remote_fingerprint. Whoever makes the offer has
 * none before the answer, but may need the address of its ICE transport for the
 * offer. Start that by itself then (@c r_rtc_ice_transport_start), and the crypto
 * transport with the answer.
 *
 * @return @ref R_RTC_OK, or an error with nothing started:
 *         @ref R_RTC_INCOMPLETE for a DTLS transport without a fingerprint, which
 *         can be started once it has one, @ref R_RTC_INVAL if an argument is
 *         missing, or @ref R_RTC_WRONG_STATE if it is started already, if it or its
 *         ICE transport is closed, if ICE has failed after it was connected, or if
 *         DTLS can't begin.
 */
R_API RRtcError r_rtc_crypto_transport_start (RRtcCryptoTransport * crypto, REvLoop * loop);
/**
 * @brief Close the crypto transport, along with its ICE transport.
 *
 * A DTLS peer is told with a close_notify once the handshake is done, also when
 * the last reference is dropped without closing it first.
 *
 * A DTLS transport is closed without this call when the peer closes the session,
 * and when DTLS fails. The @c close callback of its receivers and senders is
 * called in each case, but only once.
 */
R_API RRtcError r_rtc_crypto_transport_close (RRtcCryptoTransport * crypto);

/**
 * @brief The state of the transport (@ref RRtcCryptoState).
 *
 * It is up to date when a @c ready or @c close callback is called, so the latter
 * can use it to tell a failure from a close.
 *
 * ICE that finds no path isn't seen here, as a new candidate can still bring one:
 * the transport is connecting then. Nor is it when ICE loses the path or the peer
 * is gone: the transport is still connected then, but can't send. See
 * @c r_rtc_ice_transport_set_on_state_change.
 */
R_API RRtcCryptoState r_rtc_crypto_transport_get_state (const RRtcCryptoTransport * crypto);

/**
 * @brief Send @p buf over the transport once the underlying ICE path is
 * connected.
 *
 * For a raw transport (@ref r_rtc_session_create_raw_transport) @p buf is a
 * plaintext datagram carried over ICE. Returns @c R_RTC_WRONG_STATE before a
 * candidate pair has been selected, while ICE is disconnected or after it has
 * failed, and when the transport is closed.
 *
 * Over a TCP connection it returns @c R_RTC_IO_ERROR, and drops @p buf, when that is
 * RTP or RTCP and the peer is so slow that 1 MiB waits to be sent already.
 */
R_API RRtcError r_rtc_crypto_transport_send (RRtcCryptoTransport * crypto, RBuffer * buf);

/**
 * @brief Set the callback delivering inbound datagrams on a raw transport.
 *
 * When a callback is set, every packet from the peer that a raw transport
 * receives is handed to @p cb (as @c cb(@p data, buf, crypto)) rather than being
 * demultiplexed as RTP/RTCP — the way to carry arbitrary application datagrams
 * over ICE. @p notify frees @p data when the transport is torn down or the
 * callback replaced.
 *
 * Only what comes from a remote candidate, or from an address that has sent a
 * valid check, is from the peer. Anything else is dropped.
 */
R_API RRtcError r_rtc_crypto_transport_set_on_packet (RRtcCryptoTransport * crypto,
    RRtcBufferCb cb, rpointer data, RDestroyNotify notify);

R_END_DECLS

/** @} */

#endif /* __R_RTC_CRYPTO_TRANSPORT_H__ */


