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
#ifndef __R_NET_PROTO_HTTP_H__
#define __R_NET_PROTO_HTTP_H__

#if !defined(__RLIB_H_INCLUDE_GUARD__) && !defined(RLIB_COMPILATION)
#error "#include <rlib.h> only please."
#endif

/**
 * @file rlib/net/proto/rhttp.h
 * @brief HTTP/1.x message model: requests, responses, headers and
 * bodies, with buffer encode / decode.
 */

#include <rlib/rtypes.h>

#include <rlib/rbuffer.h>
#include <rlib/rref.h>
#include <rlib/ruri.h>

/**
 * @defgroup r_http_proto HTTP protocol
 * @ingroup r_net
 *
 * @brief HTTP/1.x wire model — parse and build requests and
 * responses, manipulate headers, and read / set message bodies.
 *
 * @ref RHttpMsg is the shared base for @ref RHttpRequest and
 * @ref RHttpResponse; the @c r_http_request_* / @c r_http_response_*
 * header and body accessors are convenience macros that forward to
 * the @c r_http_msg_* base operations. Construct messages from
 * components or decode them from an @ref RBuffer (the @c _from_buffer
 * constructors return any unconsumed bytes via a @c remainder
 * out-parameter for streaming).
 *
 * This is the wire codec; the event-loop-driven server lives in
 * @ref r_http_server.
 *
 * @{
 */

R_BEGIN_DECLS

/** @brief Result code from the HTTP encode / decode and accessor APIs. */
typedef enum {
  R_HTTP_OK = 0,          /**< Success. */
  R_HTTP_INVAL,           /**< Invalid argument. */
  R_HTTP_OOM,             /**< Out of memory. */
  R_HTTP_BUF_TOO_SMALL,   /**< The message goes on after what there is. */
  R_HTTP_INVALID_URI,     /**< The URI, or the target of a request, isn't a valid one. */
  R_HTTP_DECODE_ERROR,    /**< Not a valid message. */
  R_HTTP_ENCODE_ERROR,    /**< Not used. */
  R_HTTP_MISSING_HOST,    /**< A request without a host, unless it is of HTTP/1.0. */
  R_HTTP_BAD_DATA,        /**< Not used. */
  R_HTTP_NOT_SUPPORTED,   /**< The message is of another major version than HTTP/1. */
  R_HTTP_COMPLETE,        /**< Not used. */
} RHttpError;

/** @brief How a message body's length is determined when parsing. */
typedef enum {
  R_HTTP_BODY_PARSE_CHUNKED, /**< Chunked transfer-encoding. */
  R_HTTP_BODY_PARSE_SIZED,   /**< Fixed length from @c Content-Length. */
  R_HTTP_BODY_PARSE_CLOSE,   /**< Body runs until the connection closes. */
  R_HTTP_BODY_PARSE_TUNNEL,  /**< Tunnelled (e.g. after @c CONNECT). */
  R_HTTP_BODY_PARSE_INVALID, /**< The header fields contradict each other or
                                  make no sense, so there is no telling where
                                  the message ends. */
} RHttpBodyParseType;

/** @brief HTTP request method. */
typedef enum {
  R_HTTP_METHOD_UNKNOWN = -1,
  R_HTTP_METHOD_GET = 0,
  R_HTTP_METHOD_HEAD,
  R_HTTP_METHOD_POST,
  R_HTTP_METHOD_PUT,
  R_HTTP_METHOD_DELETE,
  R_HTTP_METHOD_CONNECT,
  R_HTTP_METHOD_OPTIONS,
  R_HTTP_METHOD_TRACE,
} RHttpMethod;

/** @brief HTTP status code (standard RFC values; names are self-describing). */
typedef enum {
  R_HTTP_STATUS_CONTINUE                              = 100,
  R_HTTP_STATUS_SWITCHING_PROTOCOLS                   = 101,
  R_HTTP_STATUS_PROCESSING                            = 102,

  R_HTTP_STATUS_OK                                    = 200,
  R_HTTP_STATUS_CREATED                               = 201,
  R_HTTP_STATUS_ACCEPTED                              = 202,
  R_HTTP_STATUS_NON_AUTHORITATIVE_INFORMATION         = 203,
  R_HTTP_STATUS_NO_CONTENT                            = 204,
  R_HTTP_STATUS_RESET_CONTENT                         = 205,
  R_HTTP_STATUS_PARTIAL_CONTENT                       = 206,
  R_HTTP_STATUS_MULTI_STATUS                          = 207,
  R_HTTP_STATUS_ALREADY_REPORTED                      = 208,
  R_HTTP_STATUS_IM_USED                               = 226,

  R_HTTP_STATUS_MULTIPLE_CHOICES                      = 300,
  R_HTTP_STATUS_MOVED_PERMANENTLY                     = 301,
  R_HTTP_STATUS_FOUND                                 = 302,
  R_HTTP_STATUS_SEE_OTHER                             = 303,
  R_HTTP_STATUS_NOT_MODIFIED                          = 304,
  R_HTTP_STATUS_USE_PROXY                             = 305,
  R_HTTP_STATUS_TEMPORARY_REDIRECT                    = 307,
  R_HTTP_STATUS_PERMANENT_REDIRECT                    = 308,

  R_HTTP_STATUS_BAD_REQUEST                           = 400,
  R_HTTP_STATUS_UNAUTHORIZED                          = 401,
  R_HTTP_STATUS_PAYMENT_REQUIRED                      = 402,
  R_HTTP_STATUS_FORBIDDEN                             = 403,
  R_HTTP_STATUS_NOT_FOUND                             = 404,
  R_HTTP_STATUS_METHOD_NOT_ALLOWED                    = 405,
  R_HTTP_STATUS_NOT_ACCEPTABLE                        = 406,
  R_HTTP_STATUS_PROXY_AUTHENTICATION_REQUIRED         = 407,
  R_HTTP_STATUS_REQUEST_TIMEOUT                       = 408,
  R_HTTP_STATUS_CONFLICT                              = 409,
  R_HTTP_STATUS_GONE                                  = 410,
  R_HTTP_STATUS_LENGTH_REQUIRED                       = 411,
  R_HTTP_STATUS_PRECONDITION_FAILED                   = 412,
  R_HTTP_STATUS_PAYLOAD_TOO_LARGE                     = 413,
  R_HTTP_STATUS_URI_TOO_LONG                          = 414,
  R_HTTP_STATUS_UNSUPPORTED_MEDIA_TYPE                = 415,
  R_HTTP_STATUS_RANGE_NOT_SATISFIABLE                 = 416,
  R_HTTP_STATUS_EXPECTATION_FAILED                    = 417,
  R_HTTP_STATUS_TEAPOT                                = 418,
  R_HTTP_STATUS_MISDIRECTED_REQUEST                   = 421,
  R_HTTP_STATUS_UNPROCESSABLE_ENTITY                  = 422,
  R_HTTP_STATUS_LOCKED                                = 423,
  R_HTTP_STATUS_FAILED_DEPENDENCY                     = 424,
  R_HTTP_STATUS_UPGRADE_REQUIRED                      = 426,
  R_HTTP_STATUS_PRECONDITION_REQUIRED                 = 428,
  R_HTTP_STATUS_TOO_MANY_REQUESTS                     = 429,
  R_HTTP_STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE       = 431,
  R_HTTP_STATUS_UNAVAILABLE_FOR_LEGAL_REASONS         = 451,

  R_HTTP_STATUS_INTERNAL_SERVER_ERROR                 = 500,
  R_HTTP_STATUS_NOT_IMPLEMENTED                       = 501,
  R_HTTP_STATUS_BAD_GATEWAY                           = 502,
  R_HTTP_STATUS_SERVICE_UNAVAILABLE                   = 503,
  R_HTTP_STATUS_GATEWAY_TIMEOUT                       = 504,
  R_HTTP_STATUS_VERSION_NOT_SUPPORTED                 = 505,
  R_HTTP_STATUS_VARIANT_ALSO_NEGOTIATES               = 506,
  R_HTTP_STATUS_INSUFFICIENT_STORAGE                  = 507,
  R_HTTP_STATUS_LOOP_DETECTED                         = 508,
  R_HTTP_STATUS_NOT_EXTENDED                          = 510,
  R_HTTP_STATUS_NETWORK_AUTHENTICATION_REQUIRED       = 511,

  R_HTTP_STATUS_MIN                                   = R_HTTP_STATUS_CONTINUE,
  R_HTTP_STATUS_MAX                                   = 999,
} RHttpStatus;

/** @brief Opaque base message shared by @ref RHttpRequest and @ref RHttpResponse. */
typedef struct RHttpMsg RHttpMsg;
/** @brief Serialise the full message (start line + headers + body) to a buffer. */
R_API RBuffer * r_http_msg_get_buffer (RHttpMsg * msg) R_ATTR_WARN_UNUSED_RESULT;
/** @brief Copy the message body into a freshly-allocated buffer; @p size receives its length. */
R_API rchar * r_http_msg_get_body (RHttpMsg * msg, rsize * size) R_ATTR_MALLOC;
/** @brief Return the message body as an @ref RBuffer. */
R_API RBuffer * r_http_msg_get_body_buffer (RHttpMsg * msg) R_ATTR_WARN_UNUSED_RESULT;
/** @brief Set the message body from an @ref RBuffer. */
R_API RHttpError r_http_msg_set_body_buffer (RHttpMsg * msg, RBuffer * buf);
/**
 * @brief Decode a chunked (Transfer-Encoding: chunked) body from @p buf.
 * @param buf The accumulated chunked bytes (the body, starting at the first
 *            chunk-size line).
 * @param out On @c R_HTTP_OK receives a copy of the decoded body (caller
 *            @ref r_buffer_unref's it). @c NULL otherwise.
 * @param consumed If non-@c NULL, on @c R_HTTP_OK receives the number of bytes
 *            consumed from @p buf (through the terminating chunk and trailers);
 *            any remainder belongs to the next message.
 * @return @c R_HTTP_OK when the terminating zero-size chunk has arrived,
 *         @c R_HTTP_BUF_TOO_SMALL when more bytes are needed, or a decode
 *         error for a malformed stream.
 */
R_API RHttpError r_http_chunked_decode (RBuffer * buf, RBuffer ** out,
    rsize * consumed) R_ATTR_WARN_UNUSED_RESULT;
/** @brief @c TRUE if a header named @p field is present (@p size or @c -1). */
R_API rboolean r_http_msg_has_header (RHttpMsg * msg, const rchar * field, rssize size);
/** @brief @c TRUE if header @p key is present with value @p val. */
R_API rboolean r_http_msg_has_header_of_value (RHttpMsg * msg,
    const rchar * key, rssize ksize, const rchar * val, rssize vsize);
/** @brief Return the value of header @p field (newly allocated), or @c NULL. */
R_API rchar * r_http_msg_get_header (RHttpMsg * msg, const rchar * field, rssize size);
/**
 * @brief @c TRUE if this message permits HTTP/1.1 keep-alive.
 *
 * From the message's own @c Connection header and HTTP version: explicit
 * @c close is @c FALSE, explicit @c keep-alive is @c TRUE, otherwise persistence
 * is the HTTP/1.1 default. Connection reuse needs both the response and its
 * originating request to agree, and ignores body framing (a @ref
 * R_HTTP_BODY_PARSE_CLOSE body still requires the connection to close) -- the
 * caller combines those. The exception is a message with a
 * @c Transfer-Encoding that also has a @c Content-Length, or that is of
 * HTTP/1.0: this is @c FALSE for it, whatever it asks for (RFC 9112 6.1).
 */
R_API rboolean r_http_msg_is_keepalive (RHttpMsg * msg);
/**
 * @brief Per-header callback for @ref r_http_msg_foreach_header.
 * @param data  User pointer passed to @ref r_http_msg_foreach_header.
 * @param name  Header name, @p nsize bytes — points into the message, not NUL-terminated.
 * @param nsize Length of @p name.
 * @param value Header value, @p vsize bytes — points into the message, not NUL-terminated.
 * @param vsize Length of @p value.
 * @return @c TRUE to continue iterating, @c FALSE to stop.
 */
typedef rboolean (*RHttpHeaderFunc) (rpointer data,
    const rchar * name, rsize nsize, const rchar * value, rsize vsize);
/**
 * @brief Invoke @p func for each header in order (zero-copy: @p name / @p value
 * point into the message). Handles repeated headers (e.g. @c Set-Cookie).
 */
R_API void r_http_msg_foreach_header (RHttpMsg * msg, RHttpHeaderFunc func, rpointer data);
/** @brief Append a header @p field : @p value to the message. */
R_API rboolean r_http_msg_add_header (RHttpMsg * msg,
    const rchar * field, rssize fsize, const rchar * value, rssize vsize);
/**
 * @brief Set header @p field to @p value, replacing any existing instances
 * (the header is appended if it was not present).
 */
R_API rboolean r_http_msg_set_header (RHttpMsg * msg,
    const rchar * field, rssize fsize, const rchar * value, rssize vsize);
/** @brief Remove every instance of header @p field; @c TRUE if any was removed. */
R_API rboolean r_http_msg_remove_header (RHttpMsg * msg,
    const rchar * field, rssize fsize);

/** @brief Opaque, refcounted HTTP request (an @ref RHttpMsg). */
typedef struct RHttpRequest RHttpRequest;
/** @brief Take a reference (alias for @ref r_ref_ref). */
#define r_http_request_ref    r_ref_ref
/** @brief Drop a reference (alias for @ref r_ref_unref). */
#define r_http_request_unref  r_ref_unref

/**
 * @brief Build a request from a method, target URI string and version.
 *
 * The request line gets the path and the query of the URI, with @c / for one that has no
 * path. Its fragment isn't sent. There are two other forms (RFC 9112 3.2):
 * - @c OPTIONS for a URI with neither a path nor a query asks about the whole server,
 *   with @c * for a target.
 * - @c CONNECT gets the host and port, and that is @ref R_HTTP_INVALID_URI without a host,
 *   without a port if the scheme isn't @c http or @c https, or with one that isn't from 1
 *   to 65535.
 *
 * The host and port go in the @c Host field, but not the zone of an IPv6 address.
 *
 * @param method The method.
 * @param uri    The whole URI, as for @ref r_uri_new.
 * @param ver    Version of HTTP, or @c NULL for 1.1.
 * @param err    Optional out-pointer for the reason of a failure.
 */
R_API RHttpRequest * r_http_request_new (RHttpMethod method,
    const rchar * uri, const rchar * ver, RHttpError * err) R_ATTR_MALLOC;
/** @brief Build a request from a method, parsed @ref RUri and version, see
 *  @ref r_http_request_new. */
R_API RHttpRequest * r_http_request_new_with_uri (RHttpMethod method,
    RUri * uri, const rchar * ver, RHttpError * err) R_ATTR_MALLOC;
/**
 * @brief Decode a request from @p buf: the request line and the header fields.
 * The body is left in @p remainder, see @ref r_http_request_calc_body_size.
 *
 * What others may read in another way is a @ref R_HTTP_DECODE_ERROR, namely a request
 * line that isn't a method, a target and a version (RFC 9112 3), a line without
 * the name of a field, whitespace before its colon, a field that continues on the
 * next line, a @c CR, @c LF or @c NUL in a value. Other characters that a target
 * or a value shouldn't have are left to the caller. One empty line in front of the
 * request is skipped, and the request line may end in only @c LF.
 *
 * The URI of the request has its host from the @c Host field, of which there can be
 * only one, and its path and query from the target. If the target is a URI itself,
 * that is the one, whatever the @c Host. Otherwise its scheme is @c http, as a buffer
 * doesn't tell if there was TLS (RFC 9112 3.3); an @ref RHttpServer knows. The path is
 * empty for @c * and for @c CONNECT, and the host for a request of HTTP/1.0 that has
 * none (RFC 9112 3.2).
 * A host is a name or an address, and is that still when it is decoded: there is no
 * request from one with a @c %2F or a @c %3A in it.
 *
 * @param buf       Input bytes to parse.
 * @param err       Optional out-pointer for the reason of a failure:
 *                  @ref R_HTTP_BUF_TOO_SMALL when more bytes are needed,
 *                  @ref R_HTTP_MISSING_HOST without a @c Host or with an empty
 *                  one, @ref R_HTTP_INVALID_URI for a target that isn't one,
 *                  @ref R_HTTP_NOT_SUPPORTED for another major version than
 *                  HTTP/1 (RFC 9110 2.5).
 * @param remainder Out-pointer receiving any bytes past the header fields, or
 *                  another reference to @p buf with @ref R_HTTP_BUF_TOO_SMALL.
 */
R_API RHttpRequest * r_http_request_new_from_buffer (RBuffer * buf,
    RHttpError * err, RBuffer ** remainder) R_ATTR_MALLOC;
/** @brief Serialise the request to a buffer (forwards to @ref r_http_msg_get_buffer). */
#define r_http_request_get_buffer(req) r_http_msg_get_buffer ((RHttpMsg *)req)
/** @brief Return the request method. */
R_API RHttpMethod r_http_request_get_method (const RHttpRequest * req);
/** @brief Return the request target as a parsed @ref RUri (caller owns
 *  the reference; @ref r_uri_unref when done). */
R_API RUri * r_http_request_get_uri (RHttpRequest * req);
/** @brief @ref r_http_msg_has_header on a request. */
#define r_http_request_has_header(req, field, size) r_http_msg_has_header ((RHttpMsg *)req, field, size)
/** @brief @ref r_http_msg_has_header_of_value on a request. */
#define r_http_request_has_header_of_value(req, key, ksize, val, vsize)       \
  r_http_msg_has_header_of_value ((RHttpMsg *)req, key, ksize, val, vsize)
/** @brief @ref r_http_msg_get_header on a request. */
#define r_http_request_get_header(req, field, size) r_http_msg_get_header ((RHttpMsg *)req, field, size)
/** @brief @ref r_http_msg_is_keepalive on a request. */
#define r_http_request_is_keepalive(req) r_http_msg_is_keepalive ((RHttpMsg *)req)
/** @brief @ref r_http_msg_foreach_header on a request. */
#define r_http_request_foreach_header(req, func, data) r_http_msg_foreach_header ((RHttpMsg *)req, func, data)
/** @brief @ref r_http_msg_add_header on a request. */
#define r_http_request_add_header(req, field, fsize, value, vsize) r_http_msg_add_header ((RHttpMsg *)req, field, fsize, value, vsize)
/** @brief @ref r_http_msg_set_header on a request. */
#define r_http_request_set_header(req, field, fsize, value, vsize) r_http_msg_set_header ((RHttpMsg *)req, field, fsize, value, vsize)
/** @brief @ref r_http_msg_remove_header on a request. */
#define r_http_request_remove_header(req, field, fsize) r_http_msg_remove_header ((RHttpMsg *)req, field, fsize)
/** @brief @ref r_http_msg_get_body on a request. */
#define r_http_request_get_body(req, size) r_http_msg_get_body ((RHttpMsg *)req, size)
/** @brief @ref r_http_msg_get_body_buffer on a request. */
#define r_http_request_get_body_buffer(req) r_http_msg_get_body_buffer ((RHttpMsg *)req)
/** @brief @ref r_http_msg_set_body_buffer on a request. */
#define r_http_request_set_body_buffer(req, buf) r_http_msg_set_body_buffer ((RHttpMsg *)req, buf)
/**
 * @brief How the request body length is determined (chunked / sized / invalid),
 * see @ref r_http_request_calc_body_size.
 */
R_API RHttpBodyParseType r_http_request_get_body_parse_type (RHttpRequest * req);
/**
 * @brief Compute the request body size by the rules of RFC 9112 6.3.
 *
 * The request is @ref R_HTTP_BODY_PARSE_INVALID if its @c Content-Length isn't
 * a number, is too large for an @c rssize or is repeated with another value,
 * if @c chunked isn't the last coding of its @c Transfer-Encoding, or if it has
 * a @c Transfer-Encoding together with a @c Content-Length or in HTTP/1.0.
 * Such a request can't be told from what follows it:
 * answer 400 (Bad Request) and close the connection.
 *
 * @param req  The request.
 * @param type Optional out-pointer for the parse type.
 * @return The size of the body, 0 if the request has none, or -1 if the size
 *         isn't known (@ref R_HTTP_BODY_PARSE_CHUNKED,
 *         @ref R_HTTP_BODY_PARSE_INVALID).
 */
R_API rssize r_http_request_calc_body_size (RHttpRequest * req, RHttpBodyParseType * type);


/** @brief Opaque, refcounted HTTP response (an @ref RHttpMsg). */
typedef struct RHttpResponse RHttpResponse;
/** @brief Take a reference (alias for @ref r_ref_ref). */
#define r_http_response_ref   r_ref_ref
/** @brief Drop a reference (alias for @ref r_ref_unref). */
#define r_http_response_unref r_ref_unref

/**
 * @brief Build a response to @p req with the given status, reason
 * phrase and version. @p phrase may be @c NULL for the default text.
 */
R_API RHttpResponse * r_http_response_new (RHttpRequest * req,
    RHttpStatus status, const rchar * phrase, const rchar * ver,
    RHttpError * err) R_ATTR_MALLOC;
/**
 * @brief Decode a response from @p buf; @p remainder receives trailing bytes.
 *
 * With @p err it says why it fails: @ref R_HTTP_BUF_TOO_SMALL when more bytes are
 * needed, @ref R_HTTP_NOT_SUPPORTED for another major version than HTTP/1, or
 * @ref R_HTTP_DECODE_ERROR.
 */
R_API RHttpResponse * r_http_response_new_from_buffer (RHttpRequest * req,
    RBuffer * buf, RHttpError * err, RBuffer ** remainder) R_ATTR_MALLOC;
/** @brief Return the response status code. */
R_API RHttpStatus r_http_response_get_status (const RHttpResponse * res);
/** @brief Serialise the response to a buffer (forwards to @ref r_http_msg_get_buffer). */
#define r_http_response_get_buffer(res) r_http_msg_get_buffer ((RHttpMsg *)res)
/** @brief Return the response reason phrase (newly allocated). */
R_API rchar * r_http_response_get_phrase (const RHttpResponse * res) R_ATTR_MALLOC;
/** @brief Return the request this response was built for (caller owns the
 *  reference; @ref r_http_request_unref when done), or @c NULL if none. */
R_API RHttpRequest * r_http_response_get_request (RHttpResponse * res);
/** @brief @ref r_http_msg_is_keepalive on a response. */
#define r_http_response_is_keepalive(res) r_http_msg_is_keepalive ((RHttpMsg *)res)
/** @brief @ref r_http_msg_has_header on a response. */
#define r_http_response_has_header(res, field, size) r_http_msg_has_header ((RHttpMsg *)res, field, size)
/** @brief @ref r_http_msg_has_header_of_value on a response. */
#define r_http_response_has_header_of_value(res, key, ksize, val, vsize)       \
  r_http_msg_has_header_of_value ((RHttpMsg *)res, key, ksize, val, vsize)
/** @brief @ref r_http_msg_get_header on a response. */
#define r_http_response_get_header(res, field, size) r_http_msg_get_header ((RHttpMsg *)res, field, size)
/** @brief @ref r_http_msg_foreach_header on a response. */
#define r_http_response_foreach_header(res, func, data) r_http_msg_foreach_header ((RHttpMsg *)res, func, data)
/** @brief @ref r_http_msg_add_header on a response. */
#define r_http_response_add_header(res, field, fsize, value, vsize) r_http_msg_add_header ((RHttpMsg *)res, field, fsize, value, vsize)
/** @brief @ref r_http_msg_set_header on a response. */
#define r_http_response_set_header(res, field, fsize, value, vsize) r_http_msg_set_header ((RHttpMsg *)res, field, fsize, value, vsize)
/** @brief @ref r_http_msg_remove_header on a response. */
#define r_http_response_remove_header(res, field, fsize) r_http_msg_remove_header ((RHttpMsg *)res, field, fsize)
/** @brief @ref r_http_msg_get_body on a response. */
#define r_http_response_get_body(res, size) r_http_msg_get_body ((RHttpMsg *)res, size)
/** @brief @ref r_http_msg_get_body_buffer on a response. */
#define r_http_response_get_body_buffer(res) r_http_msg_get_body_buffer ((RHttpMsg *)res)
/** @brief @ref r_http_msg_set_body_buffer on a response. */
#define r_http_response_set_body_buffer(res, buf) r_http_msg_set_body_buffer ((RHttpMsg *)res, buf)
/**
 * @brief Set the response body and its @c Content-Type in one call.
 * @param res         Target response.
 * @param buf         Body bytes.
 * @param contenttype @c Content-Type value to set.
 * @param size        Length of @p contenttype, or @c -1 for @c strlen.
 * @param contentlen  @c TRUE to emit a @c Content-Length header.
 */
R_API RHttpError r_http_response_set_body_buffer_full (RHttpResponse * res,
    RBuffer * buf, const rchar * contenttype, rssize size, rboolean contentlen);
/**
 * @brief How the response body length is determined (chunked / sized / ...),
 * see @ref r_http_response_calc_body_size.
 */
R_API RHttpBodyParseType r_http_response_get_body_parse_type (RHttpResponse * res);
/**
 * @brief Compute the response body size by the rules of RFC 9112 6.3.
 *
 * The response is @ref R_HTTP_BODY_PARSE_INVALID if its @c Content-Length isn't
 * a number, is too large for an @c rssize or is repeated with another value:
 * drop it and close the connection. A @c Transfer-Encoding goes before a
 * @c Content-Length.
 *
 * @param res  The response. The request it was made for says if it has a body
 *             at all (@c HEAD, @c CONNECT).
 * @param type Optional out-pointer for the parse type.
 * @return The size of the body, 0 if the response has none, or -1 if the size
 *         isn't known (every type but @ref R_HTTP_BODY_PARSE_SIZED).
 */
R_API rssize r_http_response_calc_body_size (RHttpResponse * res, RHttpBodyParseType * type);

R_END_DECLS

/** @} */

#endif /* __R_NET_PROTO_HTTP_H__ */

