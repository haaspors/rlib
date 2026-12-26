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
#ifndef __R_NET_HTTP_SERVER_H__
#define __R_NET_HTTP_SERVER_H__

#if !defined(__RLIB_H_INCLUDE_GUARD__) && !defined(RLIB_COMPILATION)
#error "#include <rlib.h> only please."
#endif

/**
 * @file rlib/net/rhttpserver.h
 * @brief Event-loop-driven HTTP server with pattern-routed request
 * handlers.
 */

#include <rlib/rtypes.h>
#include <rlib/rref.h>

#include <rlib/net/proto/rhttp.h>
#include <rlib/ev/revloop.h>

#include <rlib/net/rsocketaddress.h>
#include <rlib/net/rtlsserver.h>
#include <rlib/crypto/rcert.h>
#include <rlib/crypto/rkey.h>
#include <rlib/crypto/rtruststore.h>

/**
 * @defgroup r_http_server HTTP server
 * @ingroup r_net
 *
 * @brief Refcounted HTTP server that runs on an @c REvLoop and
 * dispatches requests to pattern-matched handlers.
 *
 * Register one or more handlers with @ref r_http_server_set_handler
 * (each bound to a path pattern), then @ref r_http_server_add_listen_addr on a
 * socket address. Each request invokes the matching
 * @ref RHttpRequestHandler, which returns the @ref RHttpResponse to
 * send. Requests can also be injected directly via
 * @ref r_http_server_process_request, bypassing the listener.
 *
 * HTTPS listeners (@ref r_http_server_add_tls_listen_addr) can additionally
 * require a client certificate (mutual TLS) via
 * @ref r_http_server_set_client_cert_mode.
 *
 * A connection handles one request at a time: the next one is taken up when the
 * response is sent, so that responses keep the order of the requests. After a
 * request or a response with @c Connection: @c close nothing more is handled. The
 * server adds that field to the last response if the handler didn't, unless it is the
 * client that ends the connection. A client may close its side once it has sent its
 * requests, and still gets the responses. With HTTPS that goes for the TLS session
 * too, whatever its version (see @ref r_tls_server_set_half_close).
 *
 * A handler sees only complete requests. The server answers these itself, and
 * closes the connection as for most it can't tell where the next request begins:
 *
 * | Status | Request |
 * | ------ | ------- |
 * | 400    | Malformed, or without a clear end (RFC 9112 6.3) |
 * | 408    | Not complete within @ref r_http_server_set_request_timeout |
 * | 413    | Body larger than @ref r_http_server_set_max_body_size |
 * | 421    | For another virtual host than the connection, see @ref r_http_server_add_vhost |
 * | 431    | Header fields of more than 64 KiB |
 * | 500    | One that there is no memory for |
 * | 501    | A @c Transfer-Encoding with more than @c chunked |
 * | 505    | Of another major version than HTTP/1 |
 *
 * A chunked body (RFC 9112 7.1) is complete and decoded when the handler gets the
 * request, which then has a @c Content-Length and no @c Transfer-Encoding. What
 * follows its last chunk (trailer fields) is dropped.
 *
 * A client that asks before it sends a body, with @c Expect: @c 100-continue
 * (RFC 9110 10.1.1), is told to go on unless the server refuses the request.
 *
 * Built on the @ref r_http_proto wire codec.
 *
 * @{
 */

R_BEGIN_DECLS

/** @brief Opaque, refcounted HTTP server. */
typedef struct RHttpServer RHttpServer;
/**
 * @brief Request handler; returns the response to send.
 * @param data   User pointer registered with the handler.
 * @param req    The incoming request. Its URI (@ref r_http_request_get_uri) has the scheme
 *               @c https if it came in on a connection with TLS, unless the client sent
 *               a whole URI with another one (RFC 9112 3.3).
 * @param addr   Peer address.
 * @param server The server dispatching the request.
 */
typedef RHttpResponse * (*RHttpRequestHandler) (rpointer data,
    RHttpRequest * req, RSocketAddress * addr, RHttpServer * server);
/** @brief Callback invoked when an injected request's response is ready. */
typedef void (*RHttpResponseReady) (rpointer data,
    RHttpResponse * res, RHttpServer * server);
/** @brief Callback invoked once the server has fully stopped. */
typedef void (*RHttpServerStop) (rpointer data, RHttpServer * server);

/** @brief Create an HTTP server bound to event loop @p loop. */
R_API RHttpServer * r_http_server_new (REvLoop * loop);
/** @brief Take a reference (alias for @ref r_ref_ref). */
#define r_http_server_ref    r_ref_ref
/**
 * @brief Drop a reference (alias for @ref r_ref_unref).
 *
 * Each connection holds a reference too. So a server with connections goes on, and
 * accepts new ones, until the last of them has ended. Use @ref r_http_server_stop first
 * to end them all, also when the loop has been stopped: nothing else ends them then.
 */
#define r_http_server_unref  r_ref_unref

/**
 * @brief Route requests for @p pattern, and for what is below it, to @p handler.
 *
 * Whole parts of a path are matched: with a handler for @c /a and one for
 * @c /a/b, the second gets requests for @c /a/b and @c /a/b/c, and the first those
 * for @c /a, @c /a/c and @c /a/bc. Without a handler for @c / any other path is a
 * 404 (Not Found).
 *
 * @param server  Target server.
 * @param pattern Path to match, there are no wildcards.
 * @param size    Length of @p pattern, or @c -1 for @c strlen.
 * @param handler Handler invoked for matching requests.
 * @param data    User pointer passed to @p handler.
 * @param notify  Destructor for @p data; may be @c NULL.
 */
R_API rboolean r_http_server_set_handler (RHttpServer * server,
  const rchar * pattern, rssize size, RHttpRequestHandler handler,
  rpointer data, RDestroyNotify notify);

/**
 * @brief Set the largest request body that is accepted.
 *
 * The server keeps the body in memory until all of it has arrived. A request with a
 * larger one is answered with 413 (Content Too Large) as soon as that is known: from
 * its @c Content-Length, or the size of the chunk that is too much.
 *
 * @param server The server.
 * @param size   Largest body in bytes, 0 for no limit. The default is 16 MiB.
 */
R_API void r_http_server_set_max_body_size (RHttpServer * server, rsize size);
/** @brief The largest request body that is accepted, 0 for no limit (see
 *  @ref r_http_server_set_max_body_size). */
R_API rsize r_http_server_get_max_body_size (RHttpServer * server);

/**
 * @brief Set how long a connection may wait without a request.
 *
 * Counts from when the connection is accepted, or the last response is sent,
 * until the first byte of a request. The connection is closed then, without a
 * response. With TLS the handshake has to complete within this time, too.
 *
 * A client that keeps connections for reuse should have the shorter timeout, or
 * its request can meet a connection that is just being closed.
 *
 * @param server  The server. The new value goes for connections that begin to
 *                wait after this.
 * @param timeout Time to wait, 0 for no limit. The default is 75 seconds.
 */
R_API void r_http_server_set_idle_timeout (RHttpServer * server, RClockTimeDiff timeout);
/** @brief The idle timeout (see @ref r_http_server_set_idle_timeout). */
R_API RClockTimeDiff r_http_server_get_idle_timeout (RHttpServer * server);
/**
 * @brief Set how long a request may take to arrive, from its first byte to the
 * last one of its body.
 *
 * A request that isn't complete by then is answered with 408 (Request Timeout).
 * The time for its handler and for the response doesn't count.
 *
 * @param server  The server. The new value goes for requests that begin after
 *                this.
 * @param timeout Time to wait, 0 for no limit. The default is 300 seconds. Allow
 *                for the largest body on the slowest link.
 */
R_API void r_http_server_set_request_timeout (RHttpServer * server, RClockTimeDiff timeout);
/** @brief The request timeout (see @ref r_http_server_set_request_timeout). */
R_API RClockTimeDiff r_http_server_get_request_timeout (RHttpServer * server);
/**
 * @brief Set how long a client may go without taking anything of a response that is
 * being sent.
 *
 * The connection is reset then, and what is left of the response is dropped. This is no
 * limit for how long a response takes: a client on a slow link has the whole time again
 * with everything that arrives.
 *
 * What counts is what the system of the client has taken. If its program reads slowly,
 * the system may only take more when there is room for some hundred KiB, so allow for
 * the time it takes to read that much. Where the system of the server doesn't tell how
 * much has arrived (Windows), a client counts as going on for each 256 KiB. It can take
 * up to a quarter longer than @p timeout until such a client is noticed.
 *
 * @param server  The server. The new value goes for what is sent after this.
 * @param timeout Time to wait, 0 for no limit. The default is 60 seconds.
 */
R_API void r_http_server_set_send_timeout (RHttpServer * server, RClockTimeDiff timeout);
/** @brief The send timeout (see @ref r_http_server_set_send_timeout). */
R_API RClockTimeDiff r_http_server_get_send_timeout (RHttpServer * server);

/** @brief Add a plaintext (HTTP) listening address; may be called repeatedly. */
R_API rboolean r_http_server_add_listen_addr (RHttpServer * server,
    RSocketAddress * addr);
/**
 * @brief Add a TLS (HTTPS) listening address terminated with @p cert / @p privkey.
 *
 * Each accepted connection runs a per-connection TLS handshake before any HTTP
 * is parsed. @p cert and @p privkey are referenced and apply to this listener
 * only, so distinct addresses may serve distinct certificates. May be combined
 * freely with @ref r_http_server_add_listen_addr on one server (e.g. HTTP on
 * port 80 and HTTPS on port 443).
 */
R_API rboolean r_http_server_add_tls_listen_addr (RHttpServer * server,
    RSocketAddress * addr, RCryptoCert * cert, RCryptoKey * privkey);

/**
 * @brief Enable mutual TLS: request (or require) a client certificate on HTTPS
 * connections.
 *
 * Default @ref R_TLS_CLIENT_CERT_MODE_NONE. With @c REQUEST or @c REQUIRE,
 * configure a client trust store via @ref r_http_server_set_client_trust_store;
 * a presented certificate is validated against it (for TLS client use) and an
 * untrusted one aborts the handshake. With no trust store set, every presented
 * certificate is rejected, so @c REQUIRE admits no client until one is
 * configured.
 */
R_API void r_http_server_set_client_cert_mode (RHttpServer * server,
    RTLSClientCertMode mode);
/** @brief The configured client-certificate mode (see
 *  @ref r_http_server_set_client_cert_mode). */
R_API RTLSClientCertMode r_http_server_get_client_cert_mode (RHttpServer * server);
/**
 * @brief Set the trust store used to validate client certificates under mutual
 * TLS (referenced); pass @c NULL to clear it. See
 * @ref r_http_server_set_client_cert_mode.
 */
R_API void r_http_server_set_client_trust_store (RHttpServer * server,
    RTrustStore * store);
/**
 * @brief Set how long the RSA key in a client's certificate must be under mutual TLS.
 *
 * A certificate with a shorter one aborts the handshake, whatever the trust store says.
 * The default is @ref R_TLS_MIN_RSA_BITS_DEFAULT. It goes for connections made after
 * this, to every listener, and to every virtual host that isn't given its own with
 * @ref r_http_server_set_vhost_client_min_rsa_bits. The keys of the issuers are up to the
 * trust store, see @ref r_trust_store_set_min_rsa_bits.
 *
 * @warning Set less only for old devices that can't get a longer key, see
 * @ref r_tls_server_set_min_rsa_bits.
 *
 * @param server The server.
 * @param bits   Bits in the modulus, at least @ref R_TLS_MIN_RSA_BITS_LOWEST.
 * @return @c FALSE, with nothing changed, if @p bits is too low.
 */
R_API rboolean r_http_server_set_client_min_rsa_bits (RHttpServer * server, ruint bits);
/** @brief How long the RSA key of a client must be (see
 *  @ref r_http_server_set_client_min_rsa_bits). */
R_API ruint r_http_server_get_client_min_rsa_bits (RHttpServer * server);

/**
 * @brief Add an SNI virtual host: serve @p cert / @p privkey to clients that
 * request @p host in the TLS @c server_name extension.
 *
 * @p host is matched against the SNI name with the same exact / leftmost-label
 * @c * wildcard semantics as @ref r_crypto_x509_host_match_dns (so
 * @c *.example.com serves any single sub-label). Exact hosts win over wildcards;
 * a connection whose SNI matches no vhost (or that sends none) falls back to the
 * listener certificate and the whole-server client-cert policy. A vhost
 * **inherits** the whole-server client-cert mode, trust store and shortest RSA key
 * until overridden with @ref r_http_server_set_vhost_client_cert_mode /
 * @ref r_http_server_set_vhost_client_trust_store /
 * @ref r_http_server_set_vhost_client_min_rsa_bits, so adding a vhost never
 * silently weakens a server-wide requirement. @p cert and @p privkey are
 * referenced. Host matching is case-insensitive.
 *
 * A connection is for the vhost that its SNI name selected, or for none, and so is every
 * request on it. One with a host that selects something else is answered with 421
 * (Misdirected Request, RFC 9110 7.4), be it the host in the target or the one in the
 * @c Host field. One without a host is for no vhost. So a client that a handler gets a
 * request from has met the client-cert policy of the vhost that the request is for, as
 * that was at the handshake.
 *
 * That goes for HTTPS alone: a plaintext listener has no vhosts, and asks for no
 * certificate. If the server has one of those too, a handler can't tell from the host
 * that there was a certificate, see @ref r_http_server_get_peer_cert.
 *
 * @note A client that sends no SNI name can't reach a vhost, whatever the @c Host of its
 * requests. Behind a gateway that sends a name of its own, only the vhost of that name
 * can be reached.
 *
 * @return @c FALSE on bad arguments, if @p host is already registered, or on
 *         allocation failure.
 */
R_API rboolean r_http_server_add_vhost (RHttpServer * server,
    const rchar * host, RCryptoCert * cert, RCryptoKey * privkey);
/**
 * @brief Set the client-certificate (mutual-TLS) policy for the vhost @p host
 * (added via @ref r_http_server_add_vhost); the per-host counterpart of
 * @ref r_http_server_set_client_cert_mode. Overrides the inherited whole-server
 * mode for this host. @return @c FALSE if @p host is unknown.
 */
R_API rboolean r_http_server_set_vhost_client_cert_mode (RHttpServer * server,
    const rchar * host, RTLSClientCertMode mode);
/**
 * @brief Set the trust store validating client certificates for the vhost
 * @p host (referenced; @c NULL clears it); the per-host counterpart of
 * @ref r_http_server_set_client_trust_store. Overrides the inherited whole-server
 * trust store for this host. @return @c FALSE if @p host is unknown.
 */
R_API rboolean r_http_server_set_vhost_client_trust_store (RHttpServer * server,
    const rchar * host, RTrustStore * store);
/**
 * @brief Set how long the RSA key in a client's certificate must be for the vhost
 * @p host; the per-host counterpart of @ref r_http_server_set_client_min_rsa_bits.
 *
 * Overrides the inherited whole-server limit for this host, be it with a lower or a
 * higher one. That way old devices can have a host of their own, while the limit
 * stays as it is for all others.
 *
 * @param server The server.
 * @param host   The host, as given to @ref r_http_server_add_vhost.
 * @param bits   Bits in the modulus, at least @ref R_TLS_MIN_RSA_BITS_LOWEST.
 * @return @c FALSE, with nothing changed, if @p host is unknown or @p bits is too low.
 */
R_API rboolean r_http_server_set_vhost_client_min_rsa_bits (RHttpServer * server,
    const rchar * host, ruint bits);
/**
 * @brief Set the cipher-suite preference (server order) for the vhost @p host,
 * applied when a connection's SNI selects it.
 *
 * @p suites is copied (@p count entries). The negotiated suite is the server's
 * first preference the client also offers and that the vhost's certificate supports
 * (its key and its @c keyUsage); an empty intersection fails the handshake. A list that
 * names no TLS 1.3 suite leaves the choice in 1.3 at its defaults. Pass @c NULL / @c 0
 * to clear it and fall back to the library defaults. @return @c FALSE if @p host is
 * unknown (or on allocation failure).
 */
R_API rboolean r_http_server_set_vhost_cipher_suites (RHttpServer * server,
    const rchar * host, const RTLSCipherSuite * suites, rsize count);

/**
 * @brief The verified client certificate for the request currently being
 * handled, or @c NULL.
 *
 * Only meaningful when called from within an @ref RHttpRequestHandler for a
 * request that arrived over a mutual-TLS connection; returns @c NULL otherwise
 * (plaintext, no client certificate, or called outside a handler). The returned
 * reference is borrowed; @ref r_crypto_cert_ref it to outlive the request.
 */
R_API RCryptoCert * r_http_server_get_peer_cert (RHttpServer * server,
    RHttpRequest * req);

/**
 * @brief Local address of the server's first listener.
 *
 * Useful after listening on an ephemeral port (port 0) to learn the port the
 * OS actually assigned.
 *
 * @return A new @ref RSocketAddress the caller must unref, or @c NULL if the
 *         server is not listening.
 */
R_API RSocketAddress * r_http_server_get_local_address (RHttpServer * server);
/**
 * @brief Stop the server; @p func fires once shutdown completes.
 *
 * Connections are closed at once, also one with a response that is still on its way. With
 * HTTPS the client can tell, as it gets a @c close_notify only if that isn't so.
 *
 * It can be stopped without memory, except for a second time before the first shutdown
 * completes: that does nothing then, and only @p notify is called.
 *
 * @return Number of client connections being closed. The listeners aren't counted.
 */
R_API rsize r_http_server_stop (RHttpServer * server, RHttpServerStop func,
    rpointer data, RDestroyNotify notify);

/**
 * @brief Inject a request directly, bypassing the listening socket.
 *
 * Useful for testing or for serving requests received out-of-band;
 * @p ready fires with the produced response.
 *
 * @return @c FALSE if there won't be a response, for lack of memory or as
 *         @p req can't be processed. @p data then stays with the caller.
 */
R_API rboolean r_http_server_process_request (RHttpServer * server,
    RHttpRequest * req, RSocketAddress * addr,
    RHttpResponseReady ready, rpointer data, RDestroyNotify notify);

R_END_DECLS

/** @} */

#endif /* __R_NET_HTTP_SERVER_H__ */

