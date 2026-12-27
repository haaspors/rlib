/* RLIB - Convenience library for useful things
 * Copyright (C) 2026 Haakon Sporsheim <haakon.sporsheim@gmail.com>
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
#ifndef __R_NET_TLS_CLIENT_H__
#define __R_NET_TLS_CLIENT_H__

#if !defined(__RLIB_H_INCLUDE_GUARD__) && !defined(RLIB_COMPILATION)
#error "#include <rlib.h> only please."
#endif

/**
 * @file rlib/net/rtlsclient.h
 * @brief Client-side TLS / DTLS session: drives the handshake, verifies the
 * server certificate, and encrypts / decrypts record traffic via callbacks.
 */

#include <rlib/rtypes.h>

#include <rlib/crypto/rcert.h>
#include <rlib/crypto/rtlsciphersuite.h>
#include <rlib/ev/revloop.h>
#include <rlib/net/proto/rtls.h>
#include <rlib/net/rtlsserver.h>   /* RTLSCallbacks (shared with the server) */

#include <rlib/rbuffer.h>
#include <rlib/rref.h>

/**
 * @defgroup r_tls_client TLS / DTLS client
 * @ingroup r_net
 *
 * @brief Client-side TLS / DTLS endpoint that initiates a handshake and
 * encrypts / decrypts record traffic via callbacks.
 *
 * Like @ref r_tls_server it is transport-agnostic: @ref r_tls_client_start
 * builds and emits the ClientHello through the @c out callback, received
 * bytes are fed in with @ref r_tls_client_incoming_data, and the
 * @ref RTLSCallbacks deliver outgoing records (@c out) and decrypted
 * application data (@c appdata). The server certificate is checked with the
 * @c verify_cert callback (or inspected afterwards via
 * @ref r_tls_client_get_peer_cert). A server certificate with a short RSA key, or one
 * that isn't for what the handshake does with its key, is refused before
 * @c verify_cert is called, see @ref RTLSCertVerifyCb.
 *
 * Mirrors @ref r_tls_server with the roles reversed, for TLS and DTLS 1.2 and 1.3.
 *
 * @{
 */

R_BEGIN_DECLS

/** @brief Opaque, refcounted TLS / DTLS client session. */
typedef struct RTLSClient RTLSClient;

/**
 * @brief Opaque, refcounted TLS 1.3 resumption session (RFC 8446).
 *
 * Carries a NewSessionTicket the server issued and the pre-shared key derived
 * from it, so a later @ref RTLSClient can resume without a full handshake.
 * Obtain one with @ref r_tls_client_get_session after a 1.3 handshake, and
 * feed it to a new client with @ref r_tls_client_set_session before starting.
 */
typedef struct RTLSClientSession RTLSClientSession;
/** @brief Take a reference on a resumption session (alias for @ref r_ref_ref). */
#define r_tls_client_session_ref    r_ref_ref
/** @brief Drop a reference; scrubs the PSK at zero (alias for @ref r_ref_unref). */
#define r_tls_client_session_unref  r_ref_unref

/** @brief Create a TLS client with the given callbacks and user context. */
R_API RTLSClient * r_tls_client_new (const RTLSCallbacks * cb,
    rpointer userdata, RDestroyNotify notify) R_ATTR_MALLOC;
/** @brief Take a reference (alias for @ref r_ref_ref). */
#define r_tls_client_ref    r_ref_ref
/** @brief Drop a reference (alias for @ref r_ref_unref). */
#define r_tls_client_unref  r_ref_unref

/**
 * @brief Set the client certificate and private key for mutual TLS.
 *
 * When the server sends a CertificateRequest the client presents @p cert and
 * proves possession of it with @p privkey; without this the client answers a
 * CertificateRequest with an empty certificate.
 *
 * The key is an RSA key or one for P-256, P-384, P-521, Ed25519 or Ed448. If the
 * server doesn't list a signature scheme for it, the certificate is left empty. Of an
 * RSA key in 1.3 those are rsa_pss_rsae_*, or rsa_pss_pss_* if the certificate says it
 * is for RSASSA-PSS alone. It is left empty too if it has a @c keyUsage without
 * @c digitalSignature, as it isn't for signing then (RFC 5246, section 7.4.6).
 *
 * The handshake of a 1.3 client is done before the server has seen the certificate.
 * If the server refuses it, or requires one that it didn't get, that comes after
 * @ref RTLSHandshakeDoneCb as a fatal alert (@ref RTLSErrorCb).
 */
R_API RTLSError r_tls_client_set_cert (RTLSClient * client,
    RCryptoCert * cert, RCryptoKey * privkey);
/**
 * @brief Offer post-handshake client authentication (RFC 8446, 4.6.2; TLS 1.3).
 *
 * When @p enable is @c TRUE the client advertises the @c post_handshake_auth
 * extension in its ClientHello, permitting the server to send a
 * @c CertificateRequest after the handshake. The client answers with the
 * certificate configured via @ref r_tls_client_set_cert (or an empty
 * Certificate when none is set). Off by default; must be set before
 * @ref r_tls_client_start and has no effect on TLS 1.2 / DTLS 1.2. The server can
 * ask for the certificate during the handshake without it.
 */
R_API RTLSError r_tls_client_set_post_handshake_auth (RTLSClient * client,
    rboolean enable);
/**
 * @brief Whether a @c close_notify ends one direction only.
 *
 * | @p half_close     | After @ref r_tls_client_close | When the server's @c close_notify comes |
 * | ----------------- | ----------------------------- | --------------------------------------- |
 * | @c FALSE, default | What the server still sends is dropped. | The session answers with its own and is closed: @ref r_tls_client_send_appdata refuses. |
 * | @c TRUE           | It is still received, until the server's @c close_notify. | Only what the server sends is over. Once done sending, call @ref r_tls_client_close. |
 *
 * It lets a client say that it has sent all, and then read the answer. Not every server
 * goes on after that: with TLS 1.3 the two directions close independently (RFC 8446,
 * section 6.1), but a TLS 1.2 server is to close at once (RFC 5246, section 7.2.1).
 * @ref RTLSClosedCb is called when the server's comes, unless the session is closed by
 * then.
 *
 * It can be set at any time until the first @c close_notify. DTLS, and a session that
 * isn't established yet, always do as with @c FALSE.
 *
 * @return @ref R_TLS_ERROR_OK, or @ref R_TLS_ERROR_INVAL without a @p client.
 */
R_API RTLSError r_tls_client_set_half_close (RTLSClient * client,
    rboolean half_close);
/**
 * @brief Offer @p host in the ClientHello @c server_name (SNI) extension.
 *
 * Lets the server select a certificate (and policy) for the requested name --
 * see @ref r_tls_server_get_server_name. Pass @c NULL to clear. Must be called
 * before @ref r_tls_client_start. @p host is copied.
 */
R_API RTLSError r_tls_client_set_server_name (RTLSClient * client,
    const rchar * host);
/**
 * @brief Configure the application protocols the client offers for ALPN
 * (RFC 7301), in descending order of preference.
 *
 * Each @p protocols entry is a NUL-terminated protocol name (e.g. @c "h2",
 * @c "http/1.1"); names are copied and offered in a ClientHello @c ALPN
 * extension. The server's selection is then available via
 * @ref r_tls_client_get_alpn_selected. With no protocols configured (the
 * default) the client does not offer ALPN. Must be called before
 * @ref r_tls_client_start. Returns @c R_TLS_ERROR_INVAL if any name is empty or
 * longer than 255 bytes, or if all of them, with a length byte for each, take more
 * than 4096. Call with @p count 0 to clear a previously configured list.
 */
R_API RTLSError r_tls_client_set_alpn_protocols (RTLSClient * client,
    const rchar * const * protocols, rsize count);
/**
 * @brief Advertise a @c record_size_limit (RFC 8449).
 *
 * @p limit is the largest protected-record plaintext -- counting the inner
 * content-type byte of TLS 1.3 -- the client is willing to @e receive, in the range
 * 64 .. @ref R_TLS_MAX_PLAINTEXT (16384); an inbound record whose plaintext
 * exceeds it aborts the session with a @c record_overflow alert. The value is
 * offered in the ClientHello, and the server's echoed limit is honoured,
 * capping the plaintext of each record the client emits. With @p limit 0 (the
 * default) the client neither offers the extension nor enforces an inbound cap.
 * What the server sends within the handshake is taken at any size. Must be
 * called before @ref r_tls_client_start. Returns @c R_TLS_ERROR_INVAL for a
 * non-zero @p limit below 64 or above @ref R_TLS_MAX_PLAINTEXT.
 */
R_API RTLSError r_tls_client_set_record_size_limit (RTLSClient * client,
    ruint16 limit);
/**
 * @brief Offer a DTLS 1.3 Connection ID (RFC 9146).
 *
 * Advertises the @c connection_id extension so a DTLS 1.3 server tags the records
 * it sends us with @p cid, letting the connection survive a local address change.
 * A zero-length CID still opts in. Applies to DTLS 1.3 only and only takes effect
 * if the server agrees; must be called before @ref r_tls_client_start. If the client
 * offers 1.2 as well, the handshake fails with a server that agrees and doesn't have
 * 1.3.
 *
 * @param client The client.
 * @param cid    The connection id (may be @c NULL when @p len is 0).
 * @param len    CID length in bytes, at most @ref R_DTLS13_CID_MAX.
 * @return @c R_TLS_ERROR_OK, @c R_TLS_ERROR_INVAL, or @c R_TLS_ERROR_WRONG_STATE.
 */
R_API RTLSError r_tls_client_set_connection_id (RTLSClient * client,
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
 * goes out in fragments that fit the smallest IPv6 MTU. TLS ignores it. Must be
 * called before @ref r_tls_client_start.
 *
 * That goes for the ClientHello as well. A server that keeps no state until it
 * gets its cookie back can't put one together, so leave room for all of it.
 *
 * DTLS 1.3 sends 10 fragments at once. The rest goes out as the peer acknowledges
 * those, or after a while if it doesn't (RFC 9147 5.8.3), so with a @p size that
 * is smaller than it has to be the handshake takes longer.
 *
 * @param client The client.
 * @param size   Maximum handshake fragment body in bytes, or 0 to disable.
 * @return @c R_TLS_ERROR_OK or @c R_TLS_ERROR_WRONG_STATE.
 */
R_API RTLSError r_tls_client_set_dtls_handshake_fragment (RTLSClient * client,
    ruint16 size);
/**
 * @brief Offer the @c status_request extension to request a stapled OCSP
 * response (RFC 6066, 8 / RFC 8446 4.4.2.1).
 *
 * With @p request @c TRUE the ClientHello asks the server to staple an OCSP
 * response for its certificate; if the server does, it is available after the
 * handshake via @ref r_tls_client_get_ocsp_response. The staple is delivered
 * as-is -- the library does not validate it. Off by default; must be called
 * before @ref r_tls_client_start.
 */
R_API RTLSError r_tls_client_request_ocsp (RTLSClient * client, rboolean request);
/**
 * @brief The OCSP response the server stapled to its certificate, or @c NULL.
 *
 * Valid once the handshake has completed when @ref r_tls_client_request_ocsp was
 * set and the server stapled one (RFC 6066). The bytes are the DER
 * @c OCSPResponse, borrowed (owned by the session); @p len, when non-@c NULL,
 * receives the length. The library does not validate the response.
 */
R_API const ruint8 * r_tls_client_get_ocsp_response (const RTLSClient * client,
    rsize * len);
/**
 * @brief Offer the @c signed_certificate_timestamp extension to request SCTs
 * (RFC 6962).
 *
 * With @p request @c TRUE the ClientHello asks the server for Signed Certificate
 * Timestamps evidencing certificate-transparency log inclusion; if the server
 * carries them, the serialized @c SignedCertificateTimestampList is available
 * after the handshake via @ref r_tls_client_get_sct_list. The list is delivered
 * as-is -- the library does not validate it. Off by default; must be called
 * before @ref r_tls_client_start.
 */
R_API RTLSError r_tls_client_request_sct (RTLSClient * client, rboolean request);
/**
 * @brief The Signed Certificate Timestamps the server sent, or @c NULL.
 *
 * Valid once the handshake has completed when @ref r_tls_client_request_sct was
 * set and the server carried them (RFC 6962). The bytes are the serialized
 * @c SignedCertificateTimestampList, borrowed (owned by the session); @p len,
 * when non-@c NULL, receives the length. The library does not validate them.
 */
R_API const ruint8 * r_tls_client_get_sct_list (const RTLSClient * client,
    rsize * len);
/**
 * @brief Constrain the TLS or DTLS versions the client offers.
 *
 * Both bounds lie in the window @c R_TLS_VERSION_TLS_1_2 ..
 * @c R_TLS_VERSION_TLS_1_3, or @c R_TLS_VERSION_DTLS_1_2 ..
 * @c R_TLS_VERSION_DTLS_1_3 which is the same range; @p min must not be a later
 * version than @p max. The ClientHello offers every version in the range (a
 * @c [1.2, 1.3] range sends a hybrid ClientHello that a server may answer with
 * either), and a ServerHello outside the range is refused. Without this call the
 * range defaults to @c [1.2, @p version] from @ref r_tls_client_start, so starting
 * at 1.3 offers both 1.3 and 1.2 (the common modern default) and starting at 1.2
 * offers 1.2 only; setting @c [1.3, 1.3] pins the client to 1.3 with no downgrade.
 * When set, the version passed to @ref r_tls_client_start only selects TLS versus
 * DTLS. Must be called before @ref r_tls_client_start.
 */
R_API RTLSError r_tls_client_set_version_range (RTLSClient * client,
    RTLSVersion min, RTLSVersion max);
/**
 * @brief Set how long the RSA key in the server's certificate must be.
 *
 * A certificate with a shorter one is refused with a @c bad_certificate alert, before
 * @c verify_cert is called. The default is @ref R_TLS_MIN_RSA_BITS_DEFAULT, as RFC 9325,
 * section 4.5 requires. The keys of the issuers are up to @c verify_cert, see
 * @ref r_trust_store_set_min_rsa_bits, and other types of keys aren't affected. Nor is a
 * session from @ref r_tls_client_set_session that the server resumes, since it sends no
 * certificate then: drop those from before when raising this.
 *
 * @warning Set less only for old devices that can't get a longer key, and only on the
 * sessions with them. Whoever breaks the key can pose as the server, and without ECDHE
 * also read what was recorded before.
 *
 * @param client The client. Must be called before @ref r_tls_client_start.
 * @param bits   Bits in the modulus, at least @ref R_TLS_MIN_RSA_BITS_LOWEST.
 * @return @c R_TLS_ERROR_OK, @c R_TLS_ERROR_INVAL, or @c R_TLS_ERROR_WRONG_STATE.
 */
R_API RTLSError r_tls_client_set_min_rsa_bits (RTLSClient * client,
    ruint bits);
/**
 * @brief Set how much a key of TLS 1.3 or DTLS 1.3 is used at most.
 *
 * What a cipher promises holds only for so many records (RFC 8446, section 5.5, and
 * RFC 9147, section 4.5.3). Halfway to either limit the session gets new keys on its own,
 * as with @ref r_tls_client_key_update. The limits themselves only matter if the peer
 * doesn't go along with that, and the defaults are the highest there are.
 *
 * | Limit       | Default                       | Halfway                        | At the limit |
 * | ----------- | ----------------------------- | ------------------------------ | ------------ |
 * | @p records  | @ref R_TLS13_KEY_RECORDS_MAX  | We send a @c KeyUpdate.        | @ref r_tls_client_send_appdata refuses, until the peer has acknowledged the @c KeyUpdate. Only for DTLS, as TLS has the new key at once. |
 * | @p failures | @ref R_TLS13_KEY_FAILURES_MAX | We also ask the peer for one.  | One more ends the session with a @c bad_record_mac alert. Only for DTLS, as TLS ends it with the first. |
 *
 * Anyone who can send to a DTLS session can make records fail to authenticate, so with few
 * @p failures they can also end it. With few @p records there are many KeyUpdates, and some
 * peers end a session that has more than a few in a second. Before 1.3 there is no way to get
 * new keys, and neither limit applies.
 *
 * In DTLS one call of @ref r_tls_client_send_appdata uses the same key for all of its data, so
 * what takes as many records as the limit is always refused: the @c KeyUpdate is one too.
 *
 * @param client   The client. Must be called before @ref r_tls_client_start.
 * @param records  Records that we protect with a key, from @ref R_TLS13_KEY_LIMIT_LOWEST
 *                 to @ref R_TLS13_KEY_RECORDS_MAX.
 * @param failures Records from the peer that fail to authenticate with a key, from
 *                 @ref R_TLS13_KEY_LIMIT_LOWEST to @ref R_TLS13_KEY_FAILURES_MAX.
 * @return @c R_TLS_ERROR_OK, @c R_TLS_ERROR_INVAL, or @c R_TLS_ERROR_WRONG_STATE.
 */
R_API RTLSError r_tls_client_set_key_limits (RTLSClient * client,
    ruint64 records, ruint64 failures);
/** @brief Override the client-random (testing / determinism). */
R_API RTLSError r_tls_client_set_random (RTLSClient * client,
    const ruint8 clirandom[R_TLS_HELLO_RANDOM_BYTES]);
/**
 * @brief Offer @p session for TLS 1.3 resumption in the next handshake.
 *
 * The ClientHello will carry the session's ticket in a @c pre_shared_key
 * extension (with @c psk_dhe_ke); if the server accepts, the handshake is
 * abbreviated and no server certificate is exchanged, so @c verify_cert isn't
 * called and @ref r_tls_client_set_min_rsa_bits doesn't count. Offer it only to the host whose certificate was checked when
 * @p session came about: the client can't tell. Must be called before
 * @ref r_tls_client_start and only applies when that offers the protocol which
 * @p session came from: @c R_TLS_VERSION_TLS_1_3 or @c R_TLS_VERSION_DTLS_1_3.
 * A pre-shared key is not the same for both, so @p session is dropped if not, and it
 * is dropped once its ticket has expired. The
 * client takes its own reference; pass @c NULL to clear. A server that declines
 * simply runs a full handshake.
 */
R_API RTLSError r_tls_client_set_session (RTLSClient * client,
    RTLSClientSession * session);
/**
 * @brief The resumption session from the server's NewSessionTicket, or @c NULL.
 *
 * Available once a 1.3 handshake has completed and the server has issued a
 * ticket of no more than 8192 bytes. It lasts as long as the server says, but no more
 * than seven days (RFC 8446 4.6.1). The caller owns the returned reference
 * (release with @ref r_tls_client_session_unref) and may feed it to a future
 * client via @ref r_tls_client_set_session.
 */
R_API RTLSClientSession * r_tls_client_get_session (const RTLSClient * client);
/**
 * @brief Queue @p buffer as TLS 1.3 0-RTT early data for the next handshake.
 *
 * When the offered @ref RTLSClient session (@ref r_tls_client_set_session)
 * permits early data, the client sends @p buffer encrypted under the client
 * early-traffic key immediately after the ClientHello, before the handshake
 * completes (RFC 8446 2.3). If the server accepts, the peer receives it through
 * its @c appdata callback during the handshake; if the server rejects 0-RTT (or
 * the session does not permit it, or @p buffer exceeds the ticket's
 * @c max_early_data_size), the client transparently resends @p buffer as
 * ordinary application data once the handshake completes, so the payload is
 * delivered either way, unless @ref r_tls_client_set_key_limits is so low for DTLS that it
 * can't take @p buffer at all. Must be called before @ref r_tls_client_start; the
 * client takes a reference on @p buffer. Pass @c NULL to clear.
 *
 * @warning 0-RTT data is not forward secret and may be replayed; only use it for
 * idempotent requests (see @ref r_tls_server_set_max_early_data_size).
 */
R_API RTLSError r_tls_client_set_early_data (RTLSClient * client,
    RBuffer * buffer);
/**
 * @brief Whether the server accepted the 0-RTT early data offered this handshake.
 *
 * @c TRUE once the server has echoed the @c early_data extension, i.e. the data
 * set with @ref r_tls_client_set_early_data was delivered as 0-RTT. When @c FALSE
 * after the handshake the data was (or will be) resent as ordinary application
 * data. Meaningful once the handshake has progressed past EncryptedExtensions.
 */
R_API rboolean r_tls_client_get_early_data_accepted (const RTLSClient * client);
/**
 * @brief Start the session on @p loop, drawing randomness from @p prng, and
 * emit the ClientHello offering @p version (TLS or DTLS, 1.2 or 1.3).
 *
 * If that is 1.3 it offers 1.2 as well, unless @ref r_tls_client_set_version_range says
 * otherwise; @ref r_tls_client_get_version tells what the server chose. A server of DTLS
 * 1.2 can ask for a cookie first.
 *
 * It offers only the key exchange groups and cipher suites that the crypto
 * backend can do; see @ref r_tls_cipher_suite_is_supported. Fails with
 * @c R_TLS_ERROR_HANDSHAKE_FAILURE if that leaves nothing to offer.
 *
 * For 1.3 the ClientHello has a @c key_share for secp256r1, which every server
 * supports, or for the first group offered if the backend can't do that one. A
 * server which wants another of the offered groups has to ask for it with a
 * HelloRetryRequest.
 */
R_API RTLSError r_tls_client_start (RTLSClient * client, REvLoop * loop,
    RPrng * prng, RTLSVersion version) R_ATTR_WARN_UNUSED_RESULT;

/**
 * @brief Feed received ciphertext bytes into the session.
 *
 * For TLS @p buffer is what comes next in the stream, and a record can start and
 * end anywhere in it.
 *
 * For DTLS @p buffer is a datagram. A record that can't be read or authenticated is
 * dropped and doesn't affect the session, whereas TLS ends the session with a
 * fatal alert. The first messages of the handshake aren't protected, so nothing tells
 * one that the server didn't send from its own, and one that makes no sense ends the
 * session.
 *
 * @return @c FALSE if there was something in @p buffer that can't be a record.
 */
R_API rboolean r_tls_client_incoming_data (RTLSClient * client, RBuffer * buffer);
/**
 * @brief Encrypt and send application data through the session.
 *
 * The data goes out in as many records as it takes, so there is no limit to the
 * size of @p buffer. For DTLS each of them is a datagram.
 *
 * @return @c FALSE if the session isn't established or is closed, or the data couldn't be
 *  encrypted. DTLS 1.3 also refuses data once the key has been used as much as it can be,
 *  see @ref r_tls_client_set_key_limits.
 */
R_API rboolean r_tls_client_send_appdata (RTLSClient * client, RBuffer * buffer);
/**
 * @brief Rekey an established TLS 1.3 session (RFC 8446, section 4.6.3).
 *
 * Sends a post-handshake @c KeyUpdate and advances our sending key to its next
 * generation. When @p request_peer_update is @c TRUE the peer must reply with
 * its own @c KeyUpdate, advancing our receiving key too; the reply is processed
 * on the next @ref r_tls_client_incoming_data.
 *
 * Over DTLS the @c KeyUpdate is sent again, up to eight times, until the peer has
 * acknowledged it, and only then is the new key used. There can be only one at a time
 * (RFC 9147, section 8). One that has been given up on goes out again with the next call,
 * which returns @c FALSE all the same, or once the peer is heard from.
 *
 * The session also does this on its own before a key has been used too much, see
 * @ref r_tls_client_set_key_limits.
 *
 * @param client              An established TLS 1.3 client.
 * @param request_peer_update Ask the peer to rekey its sending direction.
 * @return @c TRUE if the @c KeyUpdate was emitted; @c FALSE if the session is
 *  not an established TLS 1.3 session (@c <=1.2 or not yet in its
 *  application-data state), an earlier @c KeyUpdate over DTLS isn't acknowledged
 *  yet, or the record could not be produced.
 */
R_API rboolean r_tls_client_key_update (RTLSClient * client,
    rboolean request_peer_update);
/**
 * @brief Cleanly close an established session.
 *
 * Emits a warning @c close_notify alert to the peer and moves the session to
 * its closed state; @ref r_tls_client_send_appdata refuses thereafter. What the
 * server sends is dropped too, see @ref r_tls_client_set_half_close. Returns
 * @c TRUE if the alert was emitted, @c FALSE if the session was not in its
 * application-data state (so a second call is a no-op). This does not free the
 * session — drop the reference with @ref r_tls_client_unref.
 */
R_API rboolean r_tls_client_close (RTLSClient * client);

/**
 * @brief Export keying material for an application label / context (RFC 5705, and
 * RFC 8446, section 7.5 for 1.3).
 *
 * The peer gets the same bytes for the same label, context and size. It can be
 * called from @ref RTLSHandshakeDoneCb on.
 *
 * @param client   The session.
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
R_API RTLSError r_tls_client_export_keying_material (const RTLSClient * client,
    ruint8 * material, rsize size, const rchar * label, rsize len,
    const ruint8 * ctx, rsize ctxsize);

/**
 * @brief Whether a DTLS session has failed because the server stopped answering.
 *
 * There is no alert for that, so @ref RTLSErrorCb gets
 * @c R_TLS_ALERT_TYPE_INTERNAL_ERROR, as it does for a fault of our own. The answer
 * is there from within that callback on. Always @c FALSE for TLS, where it is
 * up to the transport to tell that the server is gone.
 */
R_API rboolean r_tls_client_get_timed_out (const RTLSClient * client);
/** @brief Negotiated TLS / DTLS version. */
R_API RTLSVersion r_tls_client_get_version (const RTLSClient * client);
/** @brief Negotiated cipher suite, or @c NULL before the ServerHello. */
R_API const RTLSCipherSuiteInfo * r_tls_client_get_cipher_suite (const RTLSClient * client);
/** @brief The server's end-entity certificate (borrowed), or @c NULL. */
R_API RCryptoCert * r_tls_client_get_peer_cert (const RTLSClient * client);
/** @brief Negotiated DTLS-SRTP protection profile (for @ref r_srtp), or @c R_SRTP_CS_NONE. */
R_API RSRTPCipherSuite r_tls_client_get_dtls_srtp_profile (const RTLSClient * client);
/**
 * @brief Negotiated ALPN protocol, or @c NULL if none was negotiated.
 *
 * Returns the protocol the server selected from the offered list
 * (NUL-terminated); @p len, when non-@c NULL, receives its length. See
 * @ref r_tls_client_set_alpn_protocols.
 */
R_API const rchar * r_tls_client_get_alpn_selected (const RTLSClient * client, rsize * len);

R_END_DECLS

/** @} */

#endif /* __R_NET_TLS_CLIENT_H__ */
