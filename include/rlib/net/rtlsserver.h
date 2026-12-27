/* RLIB - Convenience library for useful things
 * Copyright (C) 2016 Haakon Sporsheim <haakon.sporsheim@gmail.com>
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
#ifndef __R_NET_TLS_SERVER_H__
#define __R_NET_TLS_SERVER_H__

#if !defined(__RLIB_H_INCLUDE_GUARD__) && !defined(RLIB_COMPILATION)
#error "#include <rlib.h> only please."
#endif

/**
 * @file rlib/net/rtlsserver.h
 * @brief Server-side TLS / DTLS session: handshake, record I/O, key
 * export and DTLS-SRTP negotiation.
 */

#include <rlib/rtypes.h>

#include <rlib/crypto/rtlsciphersuite.h>
#include <rlib/crypto/rkey.h>
#include <rlib/ev/revloop.h>
#include <rlib/net/proto/rtls.h>
#include <rlib/net/rtlssessiontickets.h>

#include <rlib/rbuffer.h>
#include <rlib/rref.h>

/**
 * @defgroup r_tls_server TLS / DTLS server
 * @ingroup r_net
 *
 * @brief Server-side TLS / DTLS endpoint driving a handshake and
 * encrypting / decrypting record traffic via callbacks.
 *
 * The transport is callback-based rather than owning a socket: feed
 * received bytes in with @ref r_tls_server_incoming_data, and the
 * @ref RTLSCallbacks deliver outgoing records (@c out) and decrypted
 * application data (@c appdata). Configure a certificate / key with
 * @ref r_tls_server_set_cert, then @ref r_tls_server_start.
 *
 * Also exposes DTLS-SRTP negotiation (@ref r_tls_server_get_dtls_srtp_profile)
 * for @ref r_srtp keying, and RFC 5705 keying-material export.
 *
 * @{
 */

R_BEGIN_DECLS

/** @brief Opaque, refcounted TLS / DTLS server session. */
typedef struct RTLSServer RTLSServer;

/**
 * @brief Callback delivering a buffer (outgoing record or app data).
 *
 * @p session is the @ref RTLSServer or @ref RTLSClient the callback bundle
 * is attached to (the bundle is shared between both); cast to the type the
 * caller registered it with.
 *
 * @return Only for an outgoing record: @c FALSE if it can't be sent. That ends a TLS
 *         session, as nothing that follows could be read. The function that sent it says
 *         so, or @ref RTLSErrorCb where that was to receive. DTLS takes it for lost.
 */
typedef rboolean (*RTLSBufferCb) (rpointer ctx, RBuffer * buf, rpointer session);
/** @brief Callback fired when the handshake completes (@p session as above). */
typedef void (*RTLSHandshakeDoneCb) (rpointer ctx, rpointer session);
/**
 * @brief Callback selecting the preferred cipher suites for a TLS version.
 *
 * Suites that @ref r_tls_cipher_suite_is_supported refuses are left out.
 * Return @c FALSE for the defaults. The suites of TLS 1.3 are not those of the
 * versions before it: a list that names none of them leaves 1.3 at its defaults, and
 * 1.2 leaves them out.
 */
typedef rboolean (*RTLSPreferredCipherSuitesCb) (rpointer ctx, RTLSVersion ver, RTLSCipherSuite * cs, rsize * count);
/**
 * @brief Callback fired when the session aborts with a fatal alert.
 *
 * @p alert is the alert description sent to the peer or received from it, or
 * @c R_TLS_ALERT_TYPE_INTERNAL_ERROR when a DTLS peer has stopped answering, which
 * @ref r_tls_client_get_timed_out and @ref r_tls_server_get_timed_out tell from a
 * fault. The session has moved to its error state, and the callback isn't called for
 * it again. May be @c NULL. @p session is the @ref RTLSServer or @ref RTLSClient the
 * bundle is attached to.
 */
typedef void (*RTLSErrorCb) (rpointer ctx, RTLSAlertType alert, rpointer session);
/**
 * @brief Callback verifying the peer's certificate chain (leaf first).
 *
 * Invoked during the handshake with the parsed certificate @p chain
 * (@p count entries, the peer's end-entity certificate first). Return
 * @c FALSE to reject and abort the handshake with a @c bad_certificate
 * alert. May be @c NULL, which accepts any chain — appropriate for tests
 * and for verifying out of band (e.g. SDP fingerprint) after the
 * handshake. The certificates are borrowed; do not unref them.
 *
 * Used by @ref RTLSClient to validate the server certificate, and by the
 * server to validate a client certificate under mutual TLS (see
 * @ref r_tls_server_set_client_cert_mode). This callback is the trust
 * decision: the library only checks proof-of-possession (the
 * CertificateVerify signature), so a @c NULL callback authenticates any
 * well-formed certificate. These are refused without asking, with the same alert:
 *
 * - One with a short RSA key, see @ref r_tls_client_set_min_rsa_bits and
 *   @ref r_tls_server_set_min_rsa_bits.
 * - One that isn't for what the handshake does with its key. A @c keyUsage has to have
 *   @c digitalSignature, or @c keyEncipherment for a server's in a suite with static RSA
 *   (RFC 5246, sections 7.4.2 and 7.4.6, RFC 8446, section 4.4.2.2, and RFC 5280, section
 *   4.2.1.3). Without that extension a certificate is good for both.
 * - One of a server in 1.2 whose key is of another type than the suite is for.
 */
typedef rboolean (*RTLSCertVerifyCb) (rpointer ctx, RCryptoCert * const * chain, ruint count);
/**
 * @brief Callback fired when the peer cleanly closes the session.
 *
 * Invoked once when an inbound @c close_notify is received. The session has
 * sent its own @c close_notify in reply and moved to its closed state, in
 * which it accepts no further application data, unless each direction closes on
 * its own, see @ref r_tls_server_set_half_close and
 * @ref r_tls_client_set_half_close. Distinct from
 * @ref RTLSErrorCb, which signals an aborted (fatal) session. May be @c NULL.
 * @p session is the @ref RTLSServer or @ref RTLSClient the bundle is attached
 * to.
 */
typedef void (*RTLSClosedCb) (rpointer ctx, rpointer session);
/**
 * @brief Callback selecting the certificate / policy for the requested SNI host
 * (server only).
 *
 * Fired during the handshake once the ClientHello has been parsed, with the
 * @c server_name (SNI) host the client requested (@c NULL if it sent none).
 * @p session is the @ref RTLSServer; the callback may call
 * @ref r_tls_server_set_cert, @ref r_tls_server_set_client_cert_mode,
 * @ref r_tls_server_set_min_rsa_bits and @ref r_tls_server_set_key_limits on it to configure this connection for the
 * named host. Return @ref R_TLS_ERROR_OK to
 * proceed, or an error to abort the handshake. May be @c NULL.
 *
 * Runs before cipher negotiation, so the selected certificate (its key type and its
 * @c keyUsage) and any per-connection cipher preference drive suite selection. It runs
 * in every handshake, and one that wants a client certificate is never a resumption.
 */
typedef RTLSError (*RTLSServerNameCb) (rpointer ctx, const rchar * name, rpointer session);

/**
 * @brief Callback fired when a post-handshake client authentication exchange
 * completes (server only; RFC 8446, 4.6.2).
 *
 * Invoked once a @ref r_tls_server_request_post_handshake_auth flight completes
 * cleanly: @p ok is @c TRUE when the client authenticated with a verified
 * certificate (the leaf is then available via @ref r_tls_server_get_peer_cert)
 * and @c FALSE when it declined with an empty certificate (permitted only under
 * @ref R_TLS_CLIENT_CERT_MODE_REQUEST). A malformed or unverifiable flight, or
 * an empty certificate under @ref R_TLS_CLIENT_CERT_MODE_REQUIRE, aborts the
 * session with a fatal alert (@ref RTLSErrorCb) instead of firing this callback.
 * May be @c NULL. @p session is the @ref RTLSServer.
 */
typedef void (*RTLSPostHandshakeAuthCb) (rpointer ctx, rboolean ok, rpointer session);

/**
 * @brief Callback bundle wiring a session to its transport and policy.
 *
 * A callback may drop the last reference to the session. The session is then freed,
 * and its userdata's notify called, once the function that led to the callback is
 * done. Until then there can be more callbacks, so the userdata must last until notify.
 */
typedef struct {
  RTLSPreferredCipherSuitesCb   preferred_cipher_suites; /**< Choose cipher suites; may be @c NULL for defaults. */
  RTLSHandshakeDoneCb           handshake_done;          /**< Fired once the handshake finishes. */
  RTLSBufferCb                  out;                     /**< Sink for outgoing encrypted records. */
  RTLSBufferCb                  appdata;                 /**< Sink for decrypted application data. */
  RTLSErrorCb                   error;                   /**< Fired on a fatal alert; may be @c NULL. */
  RTLSCertVerifyCb              verify_cert;             /**< Verify the peer certificate chain; may be @c NULL. */
  RTLSClosedCb                  closed;                  /**< Fired on a peer close_notify; may be @c NULL. */
  RTLSPostHandshakeAuthCb       post_handshake_auth;     /**< Post-handshake auth result (server); may be @c NULL. */
} RTLSCallbacks;

/** @brief Create a TLS server with the given callbacks and user context. */
R_API RTLSServer * r_tls_server_new (const RTLSCallbacks * cb,
    rpointer userdata, RDestroyNotify notify) R_ATTR_MALLOC;
/** @brief Take a reference (alias for @ref r_ref_ref). */
#define r_tls_server_ref    r_ref_ref
/** @brief Drop a reference (alias for @ref r_ref_unref). */
#define r_tls_server_unref  r_ref_unref

/**
 * @brief Client-certificate (mutual-TLS) policy.
 *
 * Selects whether the server asks the client for a certificate and whether one
 * is mandatory. When a certificate is presented it is delivered to the
 * @ref RTLSCertVerifyCb for validation and its CertificateVerify signature is
 * checked; the verified leaf is then available via
 * @ref r_tls_server_get_peer_cert.
 *
 * A server that wants a certificate asks for it in every handshake: it takes no
 * session ticket or 0-RTT data, and issues no tickets.
 */
typedef enum {
  R_TLS_CLIENT_CERT_MODE_NONE = 0,   /**< Do not request a client certificate (default). */
  R_TLS_CLIENT_CERT_MODE_REQUEST,    /**< Request one; an empty/absent certificate is accepted. */
  R_TLS_CLIENT_CERT_MODE_REQUIRE,    /**< Require one; an empty/absent certificate aborts the handshake. */
} RTLSClientCertMode;

/**
 * @brief Set the server certificate and its private key.
 *
 * The certificate decides which suites the server takes in 1.2. One for an RSA key does
 * for the ECDHE_RSA suites and for those with static RSA, but if it says that it is for
 * RSASSA-PSS alone, only for ECDHE_RSA, as the key is for signing (RFC 4055, 1.2). A
 * @c keyUsage narrows it down too: ECDHE takes @c digitalSignature, and static RSA takes
 * @c keyEncipherment (RFC 5246, section 7.4.2).
 *
 * In 1.3 it is always @c digitalSignature that it takes (RFC 8446, section 4.4.2.2).
 * With a @c keyUsage that lacks it, the handshake fails for each client that can do 1.3,
 * unless @ref r_tls_server_set_version_range keeps the server at 1.2.
 */
R_API RTLSError r_tls_server_set_cert (RTLSServer * server,
    RCryptoCert * cert, RCryptoKey * privkey);
/**
 * @brief Constrain the TLS and DTLS versions the server will negotiate.
 *
 * Both bounds lie in the configurable window @c R_TLS_VERSION_TLS_1_2 ..
 * @c R_TLS_VERSION_TLS_1_3 (the default range), or @c R_TLS_VERSION_DTLS_1_2 ..
 * @c R_TLS_VERSION_DTLS_1_3 which is the same range; @p min must not be a later
 * version than @p max. A ClientHello that can only reach below @p min is rejected
 * with a @c protocol_version alert. Capping @p max at @c R_TLS_VERSION_TLS_1_2 makes
 * the server a genuine 1.2-only peer: it ignores a client's 1.3 offer and,
 * being no longer 1.3-capable, does not stamp the RFC 8446 4.1.3 downgrade
 * sentinel, so a 1.3-capable client falls back to 1.2 without treating it as an
 * attack. Must be set before the handshake starts.
 *
 * Give a server that gets datagrams a range of DTLS versions, so that it knows what it has
 * even before the first record, see @ref r_tls_server_incoming_data.
 */
R_API RTLSError r_tls_server_set_version_range (RTLSServer * server,
    RTLSVersion min, RTLSVersion max);
/**
 * @brief Set the client-certificate (mutual-TLS) policy; defaults to
 * @ref R_TLS_CLIENT_CERT_MODE_NONE.
 *
 * It must be set before the handshake starts, or in an @ref RTLSServerNameCb. After
 * a 1.3 handshake it can be set again, for
 * @ref r_tls_server_request_post_handshake_auth. At any other time this returns
 * @ref R_TLS_ERROR_WRONG_STATE.
 *
 * A client certificate with a short RSA key, or one that isn't for signing, is refused
 * before @c verify_cert is called, see @ref RTLSCertVerifyCb.
 */
R_API RTLSError r_tls_server_set_client_cert_mode (RTLSServer * server,
    RTLSClientCertMode mode);
/**
 * @brief Set how long the RSA key in a client's certificate must be.
 *
 * A certificate with a shorter one is refused with a @c bad_certificate alert, before
 * @c verify_cert is called. The default is @ref R_TLS_MIN_RSA_BITS_DEFAULT, what RFC 9325,
 * section 4.5 requires of a server's certificate. The keys of the issuers are up to
 * @c verify_cert, see @ref r_trust_store_set_min_rsa_bits, and other types of keys aren't
 * affected. Neither is the server's own key.
 *
 * @warning Set less only for old devices that can't get a longer key. Whoever breaks
 * the key can pose as that client.
 *
 * @param server The server. It must be called before the handshake starts, or in an
 *               @ref RTLSServerNameCb, and also goes for
 *               @ref r_tls_server_request_post_handshake_auth.
 * @param bits   Bits in the modulus, at least @ref R_TLS_MIN_RSA_BITS_LOWEST.
 * @return @c R_TLS_ERROR_OK, @c R_TLS_ERROR_INVAL, or @c R_TLS_ERROR_WRONG_STATE.
 */
R_API RTLSError r_tls_server_set_min_rsa_bits (RTLSServer * server,
    ruint bits);
/**
 * @brief Whether a @c close_notify ends one direction only.
 *
 * | @p half_close     | When the client's @c close_notify comes | After @ref r_tls_server_close |
 * | ----------------- | --------------------------------------- | ----------------------------- |
 * | @c FALSE, default | The session answers with its own and is closed: @ref r_tls_server_send_appdata refuses. | What the client still sends is dropped. |
 * | @c TRUE           | Only what the client sends is over. Once done sending, call @ref r_tls_server_close. | It is still received, until the client's @c close_notify. |
 *
 * @ref RTLSClosedCb is called when the client's comes, unless the session is closed by
 * then. With TLS 1.3 the two directions close independently (RFC 8446, section 6.1).
 * TLS 1.2 wants an answer at once, without what isn't sent yet (RFC 5246, section 7.2.1).
 * There @c TRUE departs from that, for clients that close their side and still read.
 *
 * It can be set at any time until the first @c close_notify. DTLS, and a session that
 * isn't established yet, always do as with @c FALSE.
 *
 * @return @ref R_TLS_ERROR_OK, or @ref R_TLS_ERROR_INVAL without a @p server.
 */
R_API RTLSError r_tls_server_set_half_close (RTLSServer * server,
    rboolean half_close);
/**
 * @brief Set a callback that selects the certificate / policy by SNI host name.
 *
 * Invoked during the handshake once the ClientHello is parsed (see
 * @ref RTLSServerNameCb), letting the server pick the certificate and
 * client-certificate policy for the requested name. Must be set before the
 * handshake starts; @c NULL clears it.
 */
R_API RTLSError r_tls_server_set_server_name_cb (RTLSServer * server,
    RTLSServerNameCb cb);
/**
 * @brief Request post-handshake client authentication (RFC 8446, 4.6.2).
 *
 * Sends a @c CertificateRequest after the handshake, prompting the client to
 * present a certificate flight; the result is delivered to the
 * @ref RTLSPostHandshakeAuthCb and the verified leaf via
 * @ref r_tls_server_get_peer_cert. Requires a completed TLS 1.3 handshake in
 * which the client offered the @c post_handshake_auth extension (see
 * @ref r_tls_client_set_post_handshake_auth) and no prior request still
 * outstanding; returns @ref R_TLS_ERROR_WRONG_STATE otherwise, and once the client
 * has sent its @c close_notify. Trust and the
 * empty-certificate policy follow @ref r_tls_server_set_client_cert_mode as in
 * the handshake; @ref R_TLS_CLIENT_CERT_MODE_NONE permits an empty certificate too.
 * To ask only after the handshake, and require a certificate then, set the mode
 * once the handshake is done.
 */
R_API RTLSError r_tls_server_request_post_handshake_auth (RTLSServer * server);
/**
 * @brief The peer (client) leaf certificate presented during a mutual-TLS
 * handshake, or @c NULL if none was presented. The reference is borrowed
 * (owned by the session); ref it to outlive the session.
 */
R_API RCryptoCert * r_tls_server_get_peer_cert (const RTLSServer * server);
/**
 * @brief The host requested in the ClientHello @c server_name (SNI) extension,
 * or @c NULL if the client sent none.
 *
 * Borrowed (owned by the session). Valid once the ClientHello has been
 * processed -- e.g. inside an @ref RTLSServerNameCb, or after the handshake.
 */
R_API const rchar * r_tls_server_get_server_name (const RTLSServer * server);
/**
 * @brief Attach the shared key store used to seal and open session tickets.
 *
 * The server takes a reference to @p keys, so one store can back many servers.
 * With no store configured the server neither offers nor issues session
 * tickets. A server that wants a client certificate
 * (@ref r_tls_server_set_client_cert_mode) doesn't use them either.
 * See @ref r_tls_session_tickets.
 */
R_API RTLSError r_tls_server_set_session_ticket_keys (RTLSServer * server,
    RTLSSessionTicketKeys * keys);
/**
 * @brief Enable TLS 1.3 0-RTT early data, accepting up to @p size bytes.
 *
 * Opt in to 0-RTT (RFC 8446 2.3): the NewSessionTicket then advertises an
 * @c early_data extension with @p size as @c max_early_data_size, and a later
 * resumption that offers @c early_data is accepted -- the server decrypts the
 * client's 0-RTT records under the client early-traffic key and delivers them
 * through the @c appdata callback before the handshake completes. Requires a
 * session-ticket key store (@ref r_tls_server_set_session_ticket_keys); with
 * @p size 0 (the default) the server neither advertises nor accepts early data.
 * Applies to both TLS 1.3 and DTLS 1.3 (RFC 9147 5.6, where the epoch 1 -> 2
 * change -- not an EndOfEarlyData -- ends the early-data flow).
 *
 * A ClientHello that was seen before gets its early data refused, as does one
 * whose ticket age is off by more than ten seconds (RFC 8446 8.2 and 8.3), or that
 * gets another application protocol than its session had (RFC 8446 4.2.10). The
 * @ref RTLSSessionTicketKeys remember what was taken for as long as its age fits,
 * mostly ten seconds and at most twenty. They have room for 256, and refuse the
 * early data of others until some are forgotten. A client whose early data is
 * refused still resumes its session.
 *
 * @warning 0-RTT data carries no forward secrecy, and it can still arrive more than
 * once: processes that were forked with the same keys each remember only what they
 * took themselves, and a client may send refused early data again after the
 * handshake. Enable this only when what it triggers may happen more than once
 * (RFC 8446 8, appendix E.5). The data that follows the handshake is unaffected.
 */
R_API RTLSError r_tls_server_set_max_early_data_size (RTLSServer * server,
    ruint32 size);
/**
 * @brief Whether the current handshake accepted TLS 1.3 0-RTT early data.
 *
 * @c TRUE once a resumption offered early data and the server accepted it (see
 * @ref r_tls_server_set_max_early_data_size); the early-data bytes are delivered
 * via the @c appdata callback during the handshake.
 */
R_API rboolean r_tls_server_get_early_data_accepted (const RTLSServer * server);
/**
 * @brief Require a specific (EC)DHE group of TLS 1.3 clients (RFC 8446).
 *
 * When set, a TLS 1.3 ClientHello that does not carry a @c key_share for
 * @p group is answered with a HelloRetryRequest asking for it (provided the
 * client lists @p group in @c supported_groups); the client then retries with a
 * matching share. With @p group 0 (the default) the server accepts the client's
 * first key_share for a group it supports, and sends a HelloRetryRequest only if
 * there is none, for the first such group in @c supported_groups. Must be set
 * before the handshake starts.
 */
R_API RTLSError r_tls_server_set_key_share_group (RTLSServer * server,
    RTLSSupportedGroup group);
/**
 * @brief Offer a DTLS 1.3 Connection ID (RFC 9146).
 *
 * Opts in to the @c connection_id extension: when a DTLS 1.3 client also offers
 * one, the server negotiates CIDs and asks the client to tag the records it sends
 * with @p cid. A zero-length CID still opts in. Applies to DTLS 1.3 only; must be
 * called before the handshake completes.
 *
 * @param server The server.
 * @param cid    The connection id (may be @c NULL when @p len is 0).
 * @param len    CID length in bytes, at most @ref R_DTLS13_CID_MAX.
 * @return @c R_TLS_ERROR_OK, @c R_TLS_ERROR_INVAL, or @c R_TLS_ERROR_WRONG_STATE.
 */
R_API RTLSError r_tls_server_set_connection_id (RTLSServer * server,
    const ruint8 * cid, ruint8 len);
/**
 * @brief Cap the DTLS handshake fragment size (RFC 6347 4.2.3, RFC 9147 5.5).
 *
 * Splits handshake messages whose body exceeds @p size into DTLS fragments so a
 * large flight (e.g. the Certificate) fits the path MTU; the peer reassembles
 * them. Each goes out in a datagram of its own, along with the headers of the
 * record and of the fragment, and what the encryption adds. With @p size 0 (the
 * default) only what is too large for a record is split, until the flight has gone
 * unanswered a few times: then it can be the size, and the rest of the handshake
 * goes out in fragments that fit the smallest IPv6 MTU. TLS ignores it.
 *
 * DTLS 1.3 sends 10 fragments at once. The rest goes out as the peer acknowledges
 * those, or after a while if it doesn't (RFC 9147 5.8.3), so with a @p size that
 * is smaller than it has to be the handshake takes longer.
 *
 * @param server The server.
 * @param size   Maximum handshake fragment body in bytes, or 0 to disable.
 * @return @c R_TLS_ERROR_OK or @c R_TLS_ERROR_WRONG_STATE.
 */
R_API RTLSError r_tls_server_set_dtls_handshake_fragment (RTLSServer * server,
    ruint16 size);
/**
 * @brief Ask a DTLS client for a cookie before the handshake (RFC 6347 4.2.1,
 * RFC 9147 5.1).
 *
 * Anyone can send a ClientHello with the address of someone else. Without a cookie
 * the server answers with its whole flight, to that address, and keeps the state of
 * a handshake that nobody is part of. With one, the first answer is small: a
 * HelloVerifyRequest, or a HelloRetryRequest in DTLS 1.3. The handshake begins with the
 * ClientHello that brings the cookie back, as only a client that gets what is sent to
 * its address can do that. It costs a round trip.
 *
 * It is off by default, as the server doesn't know the address, nor whether that has been
 * verified by other means, which is so with ICE. Turn it on for a server that
 * anyone can reach.
 *
 * Until the cookie is there the server keeps nothing of the client, and
 * @ref r_tls_server_get_dtls_cookie_verified is @c FALSE:
 *
 * - All that it needs is in the cookie, with a MAC made with @p keys. So the ClientHello that
 *   brings it can go to another server, set up in the same way, with the same
 *   @p keys and @p addr. Just a ClientHello in several datagrams needs one and the
 *   same server for all of them.
 * - @ref RTLSServerNameCb isn't called, so in DTLS 1.3 the @ref RTLSPreferredCipherSuitesCb
 *   is called before it, and again after. The handshake fails if the suites
 *   that it prefers by then lead to another one.
 * - A ClientHello that is in error gets an alert, but the session goes on waiting for
 *   another, without a call of @ref RTLSErrorCb.
 *
 * A cookie is good for 4 minutes, or until its key is gone from @p keys, see
 * @ref r_tls_session_ticket_keys_rotate. One that isn't good gets the client another in
 * DTLS 1.2, and ends its handshake in DTLS 1.3. The client is asked even if it resumes a
 * session, and there is no early data after that. What asks for the cookie has less than
 * 200 bytes and is not split, whatever @ref r_tls_server_set_dtls_handshake_fragment says.
 *
 * It makes the server one for DTLS alone, whatever its version range is: records of TLS
 * are dropped.
 *
 * @param server   The server.
 * @param keys     What the cookies are made with. The server takes a reference. It can
 *                 be the store of the session tickets, or one of its own. With @c NULL
 *                 the server doesn't ask.
 * @param addr     What the client's address is, such as its IP address and port. The bytes
 *                 can be anything, as long as they are the same for the same
 *                 address and for no other. They are copied, and can be @c NULL only without
 *                 @p keys.
 * @param addrsize Size of @p addr in bytes, not 0 with @p keys.
 * @return @c R_TLS_ERROR_OK, @c R_TLS_ERROR_INVAL, @c R_TLS_ERROR_OOM, or
 *         @c R_TLS_ERROR_WRONG_STATE once the handshake has begun, from the cookie or a
 *         HelloRetryRequest on.
 */
R_API RTLSError r_tls_server_set_dtls_cookie (RTLSServer * server,
    RTLSSessionTicketKeys * keys, const ruint8 * addr, rsize addrsize);
/**
 * @brief Whether the client has brought back a cookie that this server, or another with
 * the same keys, has asked for.
 *
 * While it is @c FALSE the server can be dropped, and a new one made for the next datagram
 * from that address. See @ref r_tls_server_set_dtls_cookie, without which it is always
 * @c FALSE.
 */
R_API rboolean r_tls_server_get_dtls_cookie_verified (const RTLSServer * server);
/**
 * @brief Configure the application protocols the server supports for ALPN
 * (RFC 7301), in descending order of preference.
 *
 * Each @p protocols entry is a NUL-terminated protocol name (e.g. @c "h2",
 * @c "http/1.1"); names are copied. When a client offers ALPN the server picks
 * the first configured protocol the client also lists (server preference) and
 * echoes it in the ServerHello; if none match the handshake aborts with a fatal
 * @c no_application_protocol alert. With no protocols configured (the default)
 * the server does not negotiate ALPN. Must be set before the handshake starts.
 * Returns @c R_TLS_ERROR_INVAL if any name is empty or longer than 255 bytes.
 * Call with @p count 0 to clear a previously configured list.
 */
R_API RTLSError r_tls_server_set_alpn_protocols (RTLSServer * server,
    const rchar * const * protocols, rsize count);
/**
 * @brief Advertise a @c record_size_limit (RFC 8449).
 *
 * @p limit is the largest protected-record plaintext -- counting the inner
 * content-type byte of TLS 1.3 -- the server is willing to @e receive, in the range
 * 64 .. @ref R_TLS_MAX_PLAINTEXT (16384); an inbound record whose plaintext
 * exceeds it aborts the session with a @c record_overflow alert. The value is
 * offered in the server's EncryptedExtensions, or its ServerHello in 1.2, only when the client also offered
 * the extension, and independently constrains what the peer sends this way.
 * A peer's advertised limit is likewise honoured, capping the plaintext of each
 * record the server emits. With @p limit 0 (the default) the server neither
 * advertises the extension nor enforces an inbound cap. What the client sends
 * within the handshake is taken at any size. A TLS 1.2 client that offers
 * @c max_fragment_length too gets this limit in place of it. Must be set before
 * the handshake starts. Returns @c R_TLS_ERROR_INVAL for a non-zero @p limit
 * below 64 or above @ref R_TLS_MAX_PLAINTEXT.
 */
R_API RTLSError r_tls_server_set_record_size_limit (RTLSServer * server,
    ruint16 limit);
/**
 * @brief Staple a DER-encoded OCSP response to the certificate (RFC 6066, 8 /
 * RFC 8446 4.4.2.1).
 *
 * When a client offers the @c status_request extension, the server sends @p der
 * (a complete @c OCSPResponse, @p len bytes, copied) as a @c CertificateStatus:
 * in the extensions of the leaf @c CertificateEntry with TLS 1.3, and after the
 * @c Certificate with TLS 1.2. That saves the client a separate OCSP round-trip.
 * With none configured (the default), or when the client did not ask, no status
 * is stapled. Must be set before the handshake starts; pass @c NULL / @p len 0
 * to clear.
 */
R_API RTLSError r_tls_server_set_ocsp_response (RTLSServer * server,
    const ruint8 * der, rsize len);
/**
 * @brief Attach Signed Certificate Timestamps to the certificate (RFC 6962).
 *
 * When a client offers the @c signed_certificate_timestamp extension, the server
 * sends @p der -- a serialized @c SignedCertificateTimestampList, @p len bytes,
 * copied -- verbatim, evidencing certificate-transparency log inclusion: in the
 * extensions of the leaf @c CertificateEntry with TLS 1.3, and in those of the
 * @c ServerHello with TLS 1.2. With none configured (the default), or when the
 * client did not ask, no SCTs are sent. Must be set before the handshake starts;
 * pass @c NULL / @p len 0 to clear.
 */
R_API RTLSError r_tls_server_set_sct_list (RTLSServer * server,
    const ruint8 * der, rsize len);
/**
 * @brief Set how much a key of TLS 1.3 or DTLS 1.3 is used at most.
 *
 * What a cipher promises holds only for so many records (RFC 8446, section 5.5, and
 * RFC 9147, section 4.5.3). Halfway to either limit the session gets new keys on its own,
 * as with @ref r_tls_server_key_update. The limits themselves only matter if the peer
 * doesn't go along with that, and the defaults are the highest there are.
 *
 * | Limit       | Default                       | Halfway                        | At the limit |
 * | ----------- | ----------------------------- | ------------------------------ | ------------ |
 * | @p records  | @ref R_TLS13_KEY_RECORDS_MAX  | We send a @c KeyUpdate.        | @ref r_tls_server_send_appdata refuses, until the peer has acknowledged the @c KeyUpdate. Only for DTLS, as TLS has the new key at once. |
 * | @p failures | @ref R_TLS13_KEY_FAILURES_MAX | We also ask the peer for one.  | One more ends the session with a @c bad_record_mac alert. Only for DTLS, as TLS ends it with the first. |
 *
 * Anyone who can send to a DTLS session can make records fail to authenticate, so with few
 * @p failures they can also end it. With few @p records there are many KeyUpdates, and some
 * peers end a session that has more than a few in a second. Before 1.3 there is no way to get
 * new keys, and neither limit applies.
 *
 * In DTLS one call of @ref r_tls_server_send_appdata uses the same key for all of its data, so
 * what takes as many records as the limit is always refused: the @c KeyUpdate is one too.
 *
 * @param server   The server. Must be called before the handshake starts, or in an
 *                 @ref RTLSServerNameCb.
 * @param records  Records that we protect with a key, from @ref R_TLS13_KEY_LIMIT_LOWEST
 *                 to @ref R_TLS13_KEY_RECORDS_MAX.
 * @param failures Records from the peer that fail to authenticate with a key, from
 *                 @ref R_TLS13_KEY_LIMIT_LOWEST to @ref R_TLS13_KEY_FAILURES_MAX.
 * @return @c R_TLS_ERROR_OK, @c R_TLS_ERROR_INVAL, or @c R_TLS_ERROR_WRONG_STATE.
 */
R_API RTLSError r_tls_server_set_key_limits (RTLSServer * server,
    ruint64 records, ruint64 failures);
/** @brief Override the server-random (testing / determinism). */
R_API RTLSError r_tls_server_set_random (RTLSServer * server,
    const ruint8 servrandom[R_TLS_HELLO_RANDOM_BYTES]);
/** @brief Start the session on @p loop, drawing randomness from @p prng. */
R_API RTLSError r_tls_server_start (RTLSServer * server, REvLoop * loop,
    RPrng * prng) R_ATTR_WARN_UNUSED_RESULT;

/**
 * @brief Feed received ciphertext bytes into the session.
 *
 * For TLS @p buffer is what comes next in the stream, and a record can start and
 * end anywhere in it.
 *
 * For DTLS @p buffer is a datagram. A record that can't be read or authenticated is
 * dropped and doesn't affect the session, whereas TLS ends the session with a
 * fatal alert. So does a server that hasn't got a DTLS record yet, as it can't
 * tell which of the two it is, unless @ref r_tls_server_set_version_range was given
 * versions of DTLS, or @ref r_tls_server_set_dtls_cookie has it ask for a cookie. The
 * first messages of the handshake aren't protected, so nothing tells one that the client
 * didn't send from its own, and one that makes no sense ends the session. Until there is a
 * ClientHello, what isn't a handshake message is dropped.
 *
 * @return @c FALSE if there was something in @p buffer that can't be a record.
 */
R_API rboolean r_tls_server_incoming_data (RTLSServer * server, RBuffer * buffer);
/**
 * @brief Encrypt and send application data through the session.
 *
 * The data goes out in as many records as it takes, so there is no limit to the
 * size of @p buffer. For DTLS each of them is a datagram.
 *
 * @return @c FALSE if the session isn't established or is closed, or the data couldn't be
 *  encrypted. DTLS 1.3 also refuses data once the key has been used as much as it can be,
 *  see @ref r_tls_server_set_key_limits.
 */
R_API rboolean r_tls_server_send_appdata (RTLSServer * server, RBuffer * buffer);
/**
 * @brief Rekey an established TLS 1.3 session (RFC 8446, section 4.6.3).
 *
 * Sends a post-handshake @c KeyUpdate and advances our sending key to its next
 * generation. When @p request_peer_update is @c TRUE the peer must reply with
 * its own @c KeyUpdate, advancing our receiving key too; the reply is processed
 * on the next @ref r_tls_server_incoming_data.
 *
 * Over DTLS the @c KeyUpdate is sent again, up to eight times, until the peer has
 * acknowledged it, and only then is the new key used. There can be only one at a time
 * (RFC 9147, section 8). One that has been given up on goes out again with the next call,
 * which returns @c FALSE all the same, or once the peer is heard from.
 *
 * The session also does this on its own before a key has been used too much, see
 * @ref r_tls_server_set_key_limits.
 *
 * @param server              An established TLS 1.3 server.
 * @param request_peer_update Ask the peer to rekey its sending direction.
 * @return @c TRUE if the @c KeyUpdate was emitted; @c FALSE if the session is
 *  not an established TLS 1.3 session (@c <=1.2 or not yet in its
 *  application-data state), an earlier @c KeyUpdate over DTLS isn't acknowledged
 *  yet, or the record could not be produced.
 */
R_API rboolean r_tls_server_key_update (RTLSServer * server,
    rboolean request_peer_update);
/**
 * @brief Cleanly close an established session.
 *
 * Emits a warning @c close_notify alert to the peer and moves the session to
 * its closed state; @ref r_tls_server_send_appdata refuses thereafter. What the
 * client sends is dropped too, see @ref r_tls_server_set_half_close. Returns
 * @c TRUE if the alert was emitted, @c FALSE if the session was not in its
 * application-data state (so a second call is a no-op). This does not free the
 * session — drop the reference with @ref r_tls_server_unref.
 */
R_API rboolean r_tls_server_close (RTLSServer * server);

/**
 * @brief Export keying material for an application label / context (RFC 5705, and
 * RFC 8446, section 7.5 for 1.3).
 *
 * The peer gets the same bytes for the same label, context and size. It can be
 * called from @ref RTLSHandshakeDoneCb on.
 *
 * @param server   The session.
 * @param material Destination for the keying material.
 * @param size     Length of @p material. 1.3 has at most 255 times the output size of
 *                 the hash in the cipher suite.
 * @param label    The label, without a terminating NUL.
 * @param len      Length of @p label, at most 249 bytes in 1.3.
 * @param ctx      The context, or @c NULL for none.
 * @param ctxsize  Length of @p ctx, less than 2^16 before 1.3. An empty context
 *                 counts as none in 1.3 only.
 * @return @c R_TLS_ERROR_OK, @c R_TLS_ERROR_INVAL on invalid arguments, or
 *         @c R_TLS_ERROR_WRONG_STATE if the handshake isn't done or the session failed.
 */
R_API RTLSError r_tls_server_export_keying_material (const RTLSServer * server,
    ruint8 * material, rsize size, const rchar * label, rsize len,
    const ruint8 * ctx, rsize ctxsize);


/**
 * @brief Whether a DTLS session has failed because the client stopped answering.
 *
 * There is no alert for that, so @ref RTLSErrorCb gets
 * @c R_TLS_ALERT_TYPE_INTERNAL_ERROR, as it does for a fault of our own. The answer
 * is there from within that callback on. Always @c FALSE for TLS, where it is
 * up to the transport to tell that the client is gone.
 */
R_API rboolean r_tls_server_get_timed_out (const RTLSServer * server);
/** @brief Negotiated TLS / DTLS version. */
R_API RTLSVersion r_tls_server_get_version (const RTLSServer * server);
/** @brief Negotiated cipher suite, or @c NULL before the handshake completes. */
R_API const RTLSCipherSuiteInfo * r_tls_server_get_cipher_suite (const RTLSServer * server);
/** @brief Negotiated DTLS-SRTP protection profile (for @ref r_srtp), or @c R_SRTP_CS_NONE. */
R_API RSRTPCipherSuite r_tls_server_get_dtls_srtp_profile (const RTLSServer * server);
/** @brief Negotiated DTLS-SRTP MKI; @p size receives its byte length. */
R_API const ruint8 * r_tls_server_get_dtls_srtp_mki (const RTLSServer * server, ruint8 * size);
/**
 * @brief Negotiated ALPN protocol, or @c NULL if none was negotiated.
 *
 * Returns the protocol selected during the handshake (NUL-terminated); @p len,
 * when non-@c NULL, receives its length. See @ref r_tls_server_set_alpn_protocols.
 */
R_API const rchar * r_tls_server_get_alpn_selected (const RTLSServer * server, rsize * len);

R_END_DECLS

/** @} */

#endif /* __R_NET_TLS_SERVER_H__ */

