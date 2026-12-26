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
#ifndef __R_NET_HTTP_CLIENT_H__
#define __R_NET_HTTP_CLIENT_H__

#if !defined(__RLIB_H_INCLUDE_GUARD__) && !defined(RLIB_COMPILATION)
#error "#include <rlib.h> only please."
#endif

/**
 * @file rlib/net/rhttpclient.h
 * @brief Event-loop-driven HTTP client: connect, send a request and
 * deliver the parsed response.
 */

#include <rlib/rtypes.h>
#include <rlib/rref.h>

#include <rlib/net/proto/rhttp.h>
#include <rlib/ev/revloop.h>

#include <rlib/net/rsocketaddress.h>
#include <rlib/crypto/rcert.h>
#include <rlib/crypto/rkey.h>
#include <rlib/crypto/rtruststore.h>

/**
 * @defgroup r_http_client HTTP client
 * @ingroup r_net
 *
 * @brief Refcounted HTTP client that runs on an @c REvLoop: it connects
 * to a peer, sends an @ref RHttpRequest and delivers the parsed
 * @ref RHttpResponse.
 *
 * @ref r_http_client_request_to_addr is asynchronous: the result arrives via a
 * callback on the loop thread. For blocking use without managing a loop,
 * see @ref RHttpClientSync, which owns a private loop and an @ref RHttpClient.
 * Once the loop is stopped (@ref r_ev_loop_stop) no request can be started. Those that are
 * under way then, and don't finish in the last round of the loop, end with
 * @ref R_HTTP_CLIENT_CANCELED before @ref r_ev_loop_run returns.
 *
 * Scope is HTTP/1.1 over plaintext (@c http) or TLS (@c https), either to an
 * explicit @ref RSocketAddress or to the host/port derived from the request URI
 * (@ref r_http_client_request), with response bodies framed by @c Content-Length,
 * chunked transfer-encoding or connection close. Persistent connections are
 * reused via a small per-client pool (@ref r_http_client_set_keepalive), over
 * TLS only for the same host. Built on the @ref r_http_proto wire codec and
 * @ref r_evtcp.
 *
 * A response over TLS that is framed by connection close is only complete with a
 * @c close_notify from the server. If the connection ends without one, the response
 * may have been cut off, and the request fails with @ref R_HTTP_CLIENT_RECV_FAILED
 * (RFC 9112 9.8).
 *
 * Interim responses (1xx) are passed over, only the final one is delivered. A 101
 * (Switching Protocols) is final, but there is no way to take the connection over:
 * it is closed.
 *
 * An HTTPS server is told which host is asked for (RFC 6066, server_name), unless
 * that is an address, so that it can present the certificate of that host.
 *
 * HTTPS connections authenticate the server: set a trust store with
 * @ref r_http_client_set_trust_store (a CA-anchor or pinning
 * @ref RTrustStore) and the leaf is checked against the request's host
 * (@ref r_crypto_x509_cert_verify_host). With no trust store configured an
 * HTTPS request fails closed; @ref r_http_client_set_insecure deliberately
 * disables verification (encrypted but unauthenticated) for testing or
 * self-signed peers. For a server that authenticates its clients too, set a
 * certificate with @ref r_http_client_set_cert.
 *
 * @{
 */

R_BEGIN_DECLS

/** @brief Opaque, refcounted HTTP client. */
typedef struct RHttpClient RHttpClient;

/** @brief Outcome of an HTTP request attempt. */
typedef enum {
  R_HTTP_CLIENT_OK = 0,         /**< Response received and parsed. */
  R_HTTP_CLIENT_RESOLVE_FAILED, /**< Could not resolve the request URI's host. */
  R_HTTP_CLIENT_CONNECT_FAILED, /**< Could not connect to the peer. */
  R_HTTP_CLIENT_SEND_FAILED,    /**< Could not send the request. */
  R_HTTP_CLIENT_RECV_FAILED,    /**< Transport error, or closed before the body completed. */
  R_HTTP_CLIENT_PARSE_FAILED,   /**< Malformed response, one of another major version than HTTP/1, or one that begins a tunnel. */
  R_HTTP_CLIENT_TLS_FAILED,     /**< TLS handshake failed or the session was aborted by an alert. */
  R_HTTP_CLIENT_TIMEOUT,        /**< Not complete within @ref r_http_client_set_request_timeout. */
  R_HTTP_CLIENT_CANCELED,       /**< Ended by @ref r_http_client_cancel, or the loop was stopped. */
} RHttpClientResult;

/**
 * @brief Deliver the outcome of @ref r_http_client_request_to_addr.
 * @param data   User pointer passed to @ref r_http_client_request_to_addr.
 * @param res    The parsed response, non-@c NULL only when @p result is
 *               @ref R_HTTP_CLIENT_OK. Borrowed; @ref r_http_response_ref to keep it.
 * @param result The request outcome.
 * @param client The client that issued the request.
 */
typedef void (*RHttpClientResponseFunc) (rpointer data,
    RHttpResponse * res, RHttpClientResult result, RHttpClient * client);

/** @brief Create an HTTP client on event loop @p loop (@c NULL for the default loop). */
R_API RHttpClient * r_http_client_new (REvLoop * loop);
/** @brief Take a reference (alias for @ref r_ref_ref). */
#define r_http_client_ref   r_ref_ref
/** @brief Drop a reference (alias for @ref r_ref_unref). */
#define r_http_client_unref r_ref_unref

/**
 * @brief Enable or disable HTTP/1.1 keep-alive connection reuse (default on).
 *
 * When enabled, a connection left open by a self-delimited, persistent response
 * is parked in a per-client pool and reused by the next request to the same
 * destination. A caller can still force a single request to close by setting a
 * @c Connection: close header on it.
 *
 * The server may close such a connection just when the next request is sent. The
 * request is then sent once more on a new connection, but only if that does no
 * harm in case the server had it already (RFC 9110 9.2.2): not for @c POST and
 * @c CONNECT, and not if a part of the response had arrived. Those fail with
 * @ref R_HTTP_CLIENT_RECV_FAILED. A 408 (Request Timeout) on such a connection says
 * that the server didn't get the request, so then any is sent once more.
 */
R_API void r_http_client_set_keepalive (RHttpClient * client, rboolean enabled);
/** @brief Whether keep-alive connection reuse is enabled (see @ref r_http_client_set_keepalive). */
R_API rboolean r_http_client_get_keepalive (RHttpClient * client);
/**
 * @brief Set how long an idle pooled connection is kept before eviction.
 * @param client  The client.
 * @param timeout Idle lifetime (e.g. @c 30 * @c R_SECOND); @c 0 disables the
 *                timer so connections live until the peer closes them or the
 *                client is destroyed. Default is 60 seconds.
 */
R_API void r_http_client_set_idle_timeout (RHttpClient * client, RClockTimeDiff timeout);
/** @brief The idle-connection timeout (see @ref r_http_client_set_idle_timeout). */
R_API RClockTimeDiff r_http_client_get_idle_timeout (RHttpClient * client);
/**
 * @brief Set how long a request may take, from when it is made until all of its
 * response has arrived.
 *
 * That includes to resolve the name, to connect, the TLS handshake, and sending it once
 * more. A request that isn't complete by then fails with @ref R_HTTP_CLIENT_TIMEOUT,
 * even if a part of the response is there, and its connection is closed. The server may
 * have handled it.
 *
 * Looking up a name can't be stopped. After a request that timed out during that, the
 * resolver keeps the loop until it is done, but not the client.
 *
 * @param client  The client. The new value goes for requests made after this.
 * @param timeout Time to wait, 0 for no limit. The default is 300 seconds. Allow for the
 *                largest response on the slowest link.
 */
R_API void r_http_client_set_request_timeout (RHttpClient * client, RClockTimeDiff timeout);
/** @brief The request timeout (see @ref r_http_client_set_request_timeout). */
R_API RClockTimeDiff r_http_client_get_request_timeout (RHttpClient * client);

/**
 * @brief Set the trust store used to authenticate HTTPS server certificates
 * (referenced); pass @c NULL to clear it. With no trust store an HTTPS request
 * fails unless @ref r_http_client_set_insecure is set. Requests made after a change
 * do not reuse a connection from before it.
 */
R_API void r_http_client_set_trust_store (RHttpClient * client, RTrustStore * store);
/**
 * @brief Disable (or re-enable) HTTPS certificate verification.
 *
 * When enabled the server certificate and host name are not checked: the
 * connection is encrypted but unauthenticated. Intended for tests and
 * self-signed peers, not untrusted networks. Requests made after a change do not
 * reuse a connection from before it. An RSA key still has to be long enough, see
 * @ref r_http_client_set_min_rsa_bits, and a certificate with a @c keyUsage has to be for
 * what the handshake does with its key, see @ref RTLSCertVerifyCb.
 */
R_API void r_http_client_set_insecure (RHttpClient * client, rboolean insecure);
/** @brief Whether certificate verification is disabled (see @ref r_http_client_set_insecure). */
R_API rboolean r_http_client_get_insecure (RHttpClient * client);
/**
 * @brief Set how long the RSA key in the certificate of an HTTPS server must be.
 *
 * A request to a server with a shorter one fails with @ref R_HTTP_CLIENT_TLS_FAILED,
 * also with @ref r_http_client_set_insecure. The default is
 * @ref R_TLS_MIN_RSA_BITS_DEFAULT. A change goes for connections opened after it, also
 * for requests that were made before. Requests made after it do not reuse a connection
 * from before. The keys of the issuers are up to the trust store, see
 * @ref r_trust_store_set_min_rsa_bits.
 *
 * @warning It goes for every server that the client talks to. Set less only for old
 * devices that can't get a longer key, on a client that is used for nothing else. See
 * @ref r_tls_client_set_min_rsa_bits.
 *
 * @param client The client.
 * @param bits   Bits in the modulus, at least @ref R_TLS_MIN_RSA_BITS_LOWEST.
 * @return @c FALSE, with nothing changed, if @p bits is too low.
 */
R_API rboolean r_http_client_set_min_rsa_bits (RHttpClient * client, ruint bits);
/** @brief How long the RSA key of a server must be (see @ref r_http_client_set_min_rsa_bits). */
R_API ruint r_http_client_get_min_rsa_bits (RHttpClient * client);
/**
 * @brief Set the certificate and private key that identify the client to HTTPS
 * servers (mutual TLS).
 *
 * They are only used with a server that asks for a certificate, but with any one
 * that does. Without a certificate such a server is told that there is none, and
 * decides itself whether it goes on. If it refuses, the request fails with
 * @ref R_HTTP_CLIENT_TLS_FAILED. Requests made after a change do not reuse a
 * connection from before it.
 *
 * @param client  The client.
 * @param cert    The certificate (referenced), or @c NULL for none. It is sent
 *                without those of its issuers.
 * @param privkey The private key of @p cert (referenced), or @c NULL if @p cert is.
 *                See @ref r_tls_client_set_cert for the types that can be used.
 * @return @c FALSE, with nothing changed, if only one of the two is @c NULL.
 */
R_API rboolean r_http_client_set_cert (RHttpClient * client,
    RCryptoCert * cert, RCryptoKey * privkey);

/**
 * @brief Asynchronously send @p req to @p addr and deliver the response.
 *
 * The connection target is @p addr, but TLS is selected by @p req's URI scheme:
 * an @c https request is terminated with TLS (see @ref r_http_client_set_trust_store
 * for certificate verification), an @c http request is plaintext. @p addr
 * chooses where to connect; the scheme chooses whether to encrypt.
 *
 * @param client The client.
 * @param req    The request to send; its URI scheme selects plaintext vs TLS.
 * @param addr   Peer address to connect to.
 * @param cb     Invoked with the outcome on the loop thread.
 * @param data   User pointer passed to @p cb.
 * @param notify Destroy notify for @p data.
 * @return @c TRUE if the request was started, in which case @p cb delivers the
 *         outcome and @p notify is called once the request finishes. On
 *         @c FALSE the request could not be started and the caller retains
 *         ownership of @p data (@p notify is not called).
 */
R_API rboolean r_http_client_request_to_addr (RHttpClient * client, RHttpRequest * req,
    const RSocketAddress * addr,
    RHttpClientResponseFunc cb, rpointer data, RDestroyNotify notify);

/**
 * @brief Asynchronously resolve @p req's URI, send it and deliver the response.
 *
 * Derives the host and port from the request URI (@ref r_http_request_get_uri),
 * resolves them on the loop via the asynchronous resolver (never blocking the
 * loop thread), then connects to the first resolved address. An @c https scheme
 * terminates the connection with TLS (see @ref r_http_client_set_trust_store
 * for certificate verification). When the URI omits the port it defaults to 80 for @c http and
 * 443 for @c https; a missing host, a port that isn't from 1 to 65535, or a URI with no port
 * and a scheme that is neither @c http nor @c https, is rejected.
 *
 * @param client The client.
 * @param req    The request to send; its URI selects the target.
 * @param cb     Invoked with the outcome on the loop thread.
 * @param data   User pointer passed to @p cb.
 * @param notify Destroy notify for @p data.
 * @return @c TRUE if the request was started, in which case @p cb delivers the
 *         outcome (including @ref R_HTTP_CLIENT_RESOLVE_FAILED) and @p notify is
 *         called once the request finishes. On @c FALSE the request could not
 *         be started -- the URI lacked a usable host/port, the loop is stopped,
 *         or there is no memory for it -- and the caller retains ownership of
 *         @p data (@p notify is not called).
 */
R_API rboolean r_http_client_request (RHttpClient * client, RHttpRequest * req,
    RHttpClientResponseFunc cb, rpointer data, RDestroyNotify notify);

/**
 * @brief End requests that are under way.
 *
 * Their callbacks are called before this returns, with @ref R_HTTP_CLIENT_CANCELED, and
 * the connections that they had are closed. The server may have handled them. A request
 * that a callback makes meanwhile isn't cancelled.
 *
 * Call it on the thread of the loop. It is fine to do so from a callback. Outside of one, the
 * connections keep the loop until it has run again.
 *
 * @param client The client.
 * @param req    The request, as given to @ref r_http_client_request or
 *               @ref r_http_client_request_to_addr, or @c NULL for all of them.
 * @return @c TRUE if there was one to cancel.
 */
R_API rboolean r_http_client_cancel (RHttpClient * client, RHttpRequest * req);


/**
 * @brief Opaque, refcounted blocking HTTP client.
 *
 * A self-contained synchronous client: it owns a private @ref REvLoop and an
 * @ref RHttpClient, and @ref r_http_client_sync_request_to_addr runs that loop until
 * the response is in, or @ref r_http_client_sync_set_request_timeout has passed.
 * Callers never deal with an event loop. For overlapping
 * or non-blocking requests, use @ref RHttpClient directly on your own loop.
 */
typedef struct RHttpClientSync RHttpClientSync;

/** @brief Create a blocking HTTP client (owns a private event loop). */
R_API RHttpClientSync * r_http_client_sync_new (void);
/** @brief Take a reference (alias for @ref r_ref_ref). */
#define r_http_client_sync_ref   r_ref_ref
/** @brief Drop a reference (alias for @ref r_ref_unref). The last one waits for the
 *  resolver, if a request timed out while its name was being resolved. */
#define r_http_client_sync_unref r_ref_unref

/** @brief @ref r_http_client_set_keepalive on the underlying client. */
R_API void r_http_client_sync_set_keepalive (RHttpClientSync * client, rboolean enabled);
/** @brief @ref r_http_client_get_keepalive on the underlying client. */
R_API rboolean r_http_client_sync_get_keepalive (RHttpClientSync * client);
/** @brief @ref r_http_client_set_idle_timeout on the underlying client. */
R_API void r_http_client_sync_set_idle_timeout (RHttpClientSync * client, RClockTimeDiff timeout);
/** @brief @ref r_http_client_get_idle_timeout on the underlying client. */
R_API RClockTimeDiff r_http_client_sync_get_idle_timeout (RHttpClientSync * client);
/** @brief @ref r_http_client_set_request_timeout on the underlying client. */
R_API void r_http_client_sync_set_request_timeout (RHttpClientSync * client, RClockTimeDiff timeout);
/** @brief @ref r_http_client_get_request_timeout on the underlying client. */
R_API RClockTimeDiff r_http_client_sync_get_request_timeout (RHttpClientSync * client);
/** @brief @ref r_http_client_set_trust_store on the underlying client. */
R_API void r_http_client_sync_set_trust_store (RHttpClientSync * client, RTrustStore * store);
/** @brief @ref r_http_client_set_insecure on the underlying client. */
R_API void r_http_client_sync_set_insecure (RHttpClientSync * client, rboolean insecure);
/** @brief @ref r_http_client_get_insecure on the underlying client. */
R_API rboolean r_http_client_sync_get_insecure (RHttpClientSync * client);
/** @brief @ref r_http_client_set_min_rsa_bits on the underlying client. */
R_API rboolean r_http_client_sync_set_min_rsa_bits (RHttpClientSync * client, ruint bits);
/** @brief @ref r_http_client_get_min_rsa_bits on the underlying client. */
R_API ruint r_http_client_sync_get_min_rsa_bits (RHttpClientSync * client);
/** @brief @ref r_http_client_set_cert on the underlying client. */
R_API rboolean r_http_client_sync_set_cert (RHttpClientSync * client,
    RCryptoCert * cert, RCryptoKey * privkey);

/**
 * @brief Send @p req to @p addr and block until the response arrives.
 *
 * As with @ref r_http_client_request_to_addr, @p addr is the connection target
 * while @p req's URI scheme selects plaintext (@c http) vs TLS (@c https).
 *
 * @param client The blocking client.
 * @param req    The request to send; its URI scheme selects plaintext vs TLS.
 * @param addr   Peer address to connect to.
 * @param result If non-@c NULL, receives the request outcome.
 * @return The response (caller @ref r_http_response_unref's it) on success,
 *         or @c NULL on failure.
 */
R_API RHttpResponse * r_http_client_sync_request_to_addr (RHttpClientSync * client,
    RHttpRequest * req, const RSocketAddress * addr, RHttpClientResult * result);

/**
 * @brief Resolve @p req's URI, send it and block until the response arrives.
 *
 * The blocking counterpart of @ref r_http_client_request -- the destination
 * is derived from the request URI, so the caller passes no address.
 *
 * @param client The blocking client.
 * @param req    The request to send; its URI selects the target.
 * @param result If non-@c NULL, receives the request outcome.
 * @return The response (caller @ref r_http_response_unref's it) on success,
 *         or @c NULL on failure.
 */
R_API RHttpResponse * r_http_client_sync_request (RHttpClientSync * client,
    RHttpRequest * req, RHttpClientResult * result);

R_END_DECLS

/** @} */

#endif /* __R_NET_HTTP_CLIENT_H__ */
