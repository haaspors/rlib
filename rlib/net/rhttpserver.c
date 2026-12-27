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
#include "../rlib-private.h"
#include "../rclock-private.h"
#include "../ev/rev-private.h"
#include "proto/rhttp-private.h"
#include <rlib/net/rhttpserver.h>

#include <rlib/ev/revtcp.h>
#include <rlib/net/rtlsserver.h>
#include <rlib/crypto/rtruststore.h>
#include <rlib/crypto/rx509.h>

#include <rlib/data/rdirtree.h>
#include <rlib/data/rptrarray.h>

#include <rlib/rrand.h>
#include <rlib/rmem.h>
#include <rlib/rstr.h>
#include <rlib/rtime.h>

/* Default maximum size of a request body. */
#define R_HTTP_SERVER_MAX_BODY_SIZE   (16 * 1024 * 1024)
/* Default time to wait for a request to begin, and for all of it once it has. The
 * first is more than what the client of rlib keeps a connection for, so that it is
 * the client that closes, and not the server while the next request comes in. */
#define R_HTTP_SERVER_IDLE_TIMEOUT    (75 * R_SECOND)
#define R_HTTP_SERVER_REQUEST_TIMEOUT (300 * R_SECOND)
/* Default time that a client may go without taking any of a response, and how often to
 * look in that time. */
#define R_HTTP_SERVER_SEND_TIMEOUT    (60 * R_SECOND)
#define R_HTTP_SERVER_SEND_CHECKS     4
/* Time for a client to notice that its request is refused. */
#define R_HTTP_SERVER_LINGER_TIMEOUT  (10 * R_SECOND)

typedef struct RHttpServerHandlerCtx RHttpServerHandlerCtx;
typedef struct RHttpVhost RHttpVhost;

typedef struct {
  RRef ref;
  RHttpServer * server;
  RHttpServerStop func;
  rpointer data;
  RDestroyNotify notify;
} RHttpServerStopCtx;

struct RHttpServer {
  RRef ref;

  REvLoop * loop;
  RDirTree * dt;

  RPtrArray * clients;
  RPtrArray * listen;
  RHttpServerStopCtx * stop;  /* for the next stop, so that it doesn't take memory */

  rsize max_body_size;      /* 0: no limit */
  RClockTimeDiff idle_timeout;
  RClockTimeDiff request_timeout;
  RClockTimeDiff send_timeout;

  /* Per-listener TLS config (cert/key) for HTTPS listeners, plus the shared
   * PRNG every per-connection RTLSServer draws from. */
  RPtrArray * tls_listeners;
  RPrng * prng;

  /* Mutual TLS: request and verify a client certificate against client_trust. */
  RTrustStore * client_trust;
  RTLSClientCertMode client_cert_mode;
  ruint client_min_rsa_bits;
  /* SNI virtual hosts (RHttpVhost*), matched against the ClientHello server_name
   * to pick a per-host cert + client-cert policy; NULL until the first is added.
   * A connection with no SNI or no match uses the listener cert + the
   * whole-server client_trust/client_cert_mode above. */
  RPtrArray * vhosts;
  /* The handler context being dispatched, so r_http_server_get_peer_cert
   * can reach the connection's verified client certificate. */
  RHttpServerHandlerCtx * cur;
};

/* One request at a time: what comes after it is parsed, and read from the socket,
 * when its response is sent. That keeps the responses in the order of the requests,
 * and what a connection holds small. */
typedef enum {
  R_HTTP_CLIENT_CTX_RECEIVING,  /* a request, or the rest of it, has to come */
  R_HTTP_CLIENT_CTX_HANDLING,   /* the request is with its handler */
  R_HTTP_CLIENT_CTX_SENDING,    /* the response is on its way */
  R_HTTP_CLIENT_CTX_LINGERING,  /* the last response is on its way; what still comes is dropped */
  R_HTTP_CLIENT_CTX_CLOSING,    /* nothing that still comes is for a handler */
} RHttpClientCtxState;

typedef struct RHttpClientCtx RHttpClientCtx;
typedef void (*RHttpClientCtxFunc) (RHttpClientCtx * ctx);

struct RHttpClientCtx {
  RRef ref;
  RHttpServer * server;
  REvTCP * evtcp;

  RTLSServer * tls;     /* per-connection TLS engine; NULL for plaintext */
  RHttpVhost * vhost;   /* SNI-selected vhost for this connection, or NULL */
  rboolean tls_eos;     /* the client has closed its side of the session */
  rboolean dropped;     /* ends without the loop */

  RHttpClientCtxState state;
  RHttpRequest * req;   /* waits for its body */
  RHttpBodyParseType bodytype;
  rssize bodysize;
  RHttpChunkDecoder chunks;
  RBuffer * inbuf;
  ruint unsent;         /* buffers on their way to the socket */
  RClockEntry * timer;  /* there from the start, for a client to be let go without memory too */
  RHttpClientCtxFunc timeout; /* what @timer is set for, or NULL */
  rboolean begun;       /* there is a part of a request; as of when @timer was set */
  RClockTimeDiff interval;  /* between two looks at how much of a response it has taken */
  ruint64 taken;        /* as of the last one ... */
  ruint checks;         /* ... and how many before that said the same */

  rboolean head;        /* asks for the headers only */
  rboolean expect;      /* the client waits for a word before it sends the body */
  rboolean keepalive;
  rboolean http_1_1;    /* or else the client expects a close */
};

#define R_LOG_CAT_DEFAULT &httpsrvcat
R_LOG_CATEGORY_DEFINE_STATIC (httpsrvcat, "httpserver", "RLib HTTP server",
    R_CLR_FG_WHITE | R_CLR_BG_BLUE | R_CLR_FMT_BOLD);

void
r_http_server_init (void)
{
  r_log_category_register (&httpsrvcat);
}


static rboolean r_http_server_process_request_full (RHttpServer * server,
    RHttpRequest * req, RSocketAddress * addr, RCryptoCert * peer_cert,
    RHttpResponseReady ready, rpointer data, RDestroyNotify notify);

static void r_http_client_ctx_error (rpointer data, REvTCP * evtcp, RSocketStatus error);

static void
r_http_client_ctx_stop_timer (RHttpClientCtx * ctx)
{
  if (ctx->timeout != NULL)
    r_ev_loop_cancel_timer (ctx->server->loop, ctx->timer);
  ctx->timeout = NULL;
}

static void
r_http_client_ctx_start_timer (RHttpClientCtx * ctx, RClockTimeDiff delay, RHttpClientCtxFunc timeout)
{
  r_http_client_ctx_stop_timer (ctx);
  ctx->timeout = timeout;
  r_ev_loop_add_entry_later (ctx->server->loop, ctx->timer, delay);
}

static void
r_http_client_ctx_timer_cb (rpointer data, rpointer user)
{
  RHttpClientCtx * ctx = data;
  RHttpClientCtxFunc timeout = ctx->timeout;
  (void) user;

  ctx->timeout = NULL;
  timeout (ctx);
}

static void
r_http_client_ctx_free (RHttpClientCtx * ctx)
{
  r_http_client_ctx_stop_timer (ctx);
  r_clock_entry_unref (ctx->timer);
  if (ctx->inbuf != NULL)
    r_buffer_unref (ctx->inbuf);
  r_http_chunk_decoder_clear (&ctx->chunks);
  if (ctx->req != NULL)
    r_http_request_unref (ctx->req);
  if (ctx->tls != NULL)
    r_tls_server_unref (ctx->tls);

  r_ev_tcp_set_error_handler (ctx->evtcp, NULL, NULL, NULL);
  r_ev_tcp_unref (ctx->evtcp);
  r_http_server_unref (ctx->server);
  r_free (ctx);
}

static RHttpClientCtx *
r_http_client_ctx_new (RHttpServer * server, REvTCP * evtcp)
{
  RHttpClientCtx * ret;

  if (R_UNLIKELY (server == NULL)) return NULL;
  if (R_UNLIKELY (evtcp == NULL)) return NULL;

  if ((ret = r_mem_new0 (RHttpClientCtx)) != NULL) {
    if (R_UNLIKELY ((ret->timer = r_clock_entry_new (r_http_client_ctx_timer_cb, ret, NULL)) == NULL)) {
      r_free (ret);
      return NULL;
    }
    r_ref_init (ret, r_http_client_ctx_free);

    ret->server = r_http_server_ref (server);
    ret->evtcp = r_ev_tcp_ref (evtcp);
    r_ev_tcp_set_error_handler (evtcp, r_http_client_ctx_error, ret, NULL);
  }

  return ret;
}

static void
r_http_client_ctx_closed (rpointer data, REvIO * evio)
{
  RHttpClientCtx * ctx = data;
  (void) evio;

  r_http_client_ctx_stop_timer (ctx);
  r_ptr_array_remove_first_fast (ctx->server->clients, ctx);
}

static void
r_http_client_ctx_abort (RHttpClientCtx * ctx)
{
  ctx->state = R_HTTP_CLIENT_CTX_CLOSING;
  r_ev_tcp_abort (ctx->evtcp, r_http_client_ctx_closed, r_ref_ref (ctx), r_ref_unref);
}

/* A client may take as long as it likes for a response, but has to go on with it. The
 * reset tells it that this isn't the end of the response. */
static void
r_http_client_ctx_check_sending (RHttpClientCtx * ctx)
{
  ruint64 taken = r_ev_tcp_get_taken (ctx->evtcp);

  if (taken != ctx->taken) {
    ctx->taken = taken;
    ctx->checks = 0;
  } else if (++ctx->checks == R_HTTP_SERVER_SEND_CHECKS) {
    R_LOG_DEBUG ("%p: "R_EV_IO_FORMAT" doesn't take the response",
        ctx->server, R_EV_IO_ARGS (ctx->evtcp));
    r_socket_set_linger (r_ev_tcp_get_socket (ctx->evtcp), TRUE, 0);
    r_http_client_ctx_abort (ctx);
    return;
  }
  r_http_client_ctx_start_timer (ctx, ctx->interval, r_http_client_ctx_check_sending);
}

/* Something is on its way to the client. */
static void
r_http_client_ctx_sending (RHttpClientCtx * ctx)
{
  r_http_client_ctx_stop_timer (ctx);
  if (ctx->unsent > 0 && ctx->server->send_timeout > 0) {
    ctx->interval = MAX (ctx->server->send_timeout / R_HTTP_SERVER_SEND_CHECKS, 1);
    ctx->taken = r_ev_tcp_get_taken (ctx->evtcp);
    ctx->checks = 0;
    r_http_client_ctx_start_timer (ctx, ctx->interval, r_http_client_ctx_check_sending);
  }
}

/* The client stays in the array until all is sent, for a stop to end it if it no longer reads. */
static void
r_http_client_ctx_close (RHttpClientCtx * ctx)
{
  if (ctx->state == R_HTTP_CLIENT_CTX_CLOSING)
    return;
  ctx->state = R_HTTP_CLIENT_CTX_CLOSING;

  R_LOG_INFO ("%p: "R_EV_IO_FORMAT, ctx->server, R_EV_IO_ARGS (ctx->evtcp));

  if (ctx->tls != NULL)
    r_tls_server_close (ctx->tls);
  r_http_client_ctx_sending (ctx);
  r_ev_tcp_close (ctx->evtcp, r_http_client_ctx_closed, r_ref_ref (ctx), r_ref_unref);
}

/* What is queued doesn't go out after a send that failed, so the client would wait
 * for an answer as long as the connection is open. */
static void
r_http_client_ctx_error (rpointer data, REvTCP * evtcp, RSocketStatus error)
{
  RHttpClientCtx * ctx = data;
  (void) evtcp;

  R_LOG_DEBUG ("%p: "R_EV_IO_FORMAT" socket error (%d)",
      ctx->server, R_EV_IO_ARGS (ctx->evtcp), (int) error);
  r_http_client_ctx_close (ctx);
}

static void r_http_client_ctx_next (RHttpClientCtx * ctx);
static void r_http_client_ctx_timeout (RHttpClientCtx * ctx);
static rboolean r_http_client_ctx_recv_start (RHttpClientCtx * ctx);

static void
r_http_client_ctx_sent (rpointer data, RBuffer * buf, REvTCP * evtcp)
{
  RHttpClientCtx * ctx = data;
  (void) buf;

  if (--ctx->unsent > 0)
    return;
  if (ctx->state == R_HTTP_CLIENT_CTX_SENDING) {
    r_http_client_ctx_stop_timer (ctx);
    r_http_client_ctx_next (ctx);
  } else if (ctx->state == R_HTTP_CLIENT_CTX_LINGERING) {
    r_ev_tcp_send_end (evtcp);
    r_http_client_ctx_start_timer (ctx, R_HTTP_SERVER_LINGER_TIMEOUT, r_http_client_ctx_timeout);
  } else if (ctx->state == R_HTTP_CLIENT_CTX_CLOSING) {
    r_http_client_ctx_stop_timer (ctx);   /* the close has a limit of its own */
  }
}

static rboolean
r_http_client_ctx_send (RHttpClientCtx * ctx, RBuffer * buf)
{
  if (!r_ev_tcp_send (ctx->evtcp, buf, r_http_client_ctx_sent, r_ref_ref (ctx), r_ref_unref)) {
    r_ref_unref (ctx);
    return FALSE;
  }

  ctx->unsent++;
  return TRUE;
}

/* As it goes on the wire. */
static rboolean
r_http_client_ctx_send_buffer (RHttpClientCtx * ctx, RBuffer * buf)
{
  /* With TLS the records go out through r_http_client_ctx_tls_out. */
  if (ctx->tls != NULL)
    return r_tls_server_send_appdata (ctx->tls, buf) && ctx->unsent > 0;
  return r_http_client_ctx_send (ctx, buf);
}

/* Put @field at the end of the header fields, in front of the body of @bodysize. The
 * response itself stays as it is: a handler may have use for it again. */
static RBuffer *
r_http_client_ctx_add_field_take (RBuffer * buf, rsize bodysize, const rchar * field)
{
  RBuffer * ret = NULL, * line;

  if ((line = r_buffer_new_dup (field, r_strlen (field))) != NULL) {
    ret = r_buffer_replace_byte_range (buf, r_buffer_get_size (buf) - bodysize - 2, 0, line);
    r_buffer_unref (line);
  }
  r_buffer_unref (buf);
  return ret;
}

/* The response as it goes on the wire, framed for a connection that stays open. */
static RBuffer *
r_http_client_ctx_create_response_buffer (RHttpClientCtx * ctx, RHttpResponse * res)
{
  RHttpStatus status = r_http_response_get_status (res);
  RBuffer * body = r_http_response_get_body_buffer (res), * buf, * ret;
  rsize size = body != NULL ? r_buffer_get_size (body) : 0;
  /* These end after the headers, whatever those say (RFC 9112 6.3). */
  rboolean nobody = (status >= 100 && status < 200) ||
    status == R_HTTP_STATUS_NO_CONTENT || status == R_HTTP_STATUS_NOT_MODIFIED;

  if (body != NULL)
    r_buffer_unref (body);

  /* A response on a kept-alive connection must be self-delimiting or the client
   * cannot tell where it ends (it would wait for a close that never comes).
   * Frame any response that is neither chunked nor already length-delimited --
   * notably the bodyless 404 and 500 of the server itself. For a HEAD it is the
   * length that a GET would have, and only a handler that set a body knows it. */
  if (ctx->keepalive && !nobody && (!ctx->head || size > 0) &&
      !r_http_response_has_header (res, "Content-Length", -1) &&
      !r_http_response_has_header (res, "Transfer-Encoding", -1)) {
    rchar len[24];

    r_sprintf (len, "%"RSIZE_FMT, size);
    if (!r_http_response_set_header (res, "Content-Length", -1, len, -1))
      return NULL;
  }

  if ((buf = r_http_response_get_buffer (res)) == NULL)
    return NULL;
  /* Tell what the client wouldn't expect (RFC 9112 9.3, 9.6). */
  if (!ctx->keepalive && !r_http_response_has_header_of_value (res, "Connection", -1, "close", -1))
    buf = r_http_client_ctx_add_field_take (buf, size, "Connection: close\r\n");
  else if (ctx->keepalive && !ctx->http_1_1 &&
      !r_http_response_has_header_of_value (res, "Connection", -1, "keep-alive", -1))
    buf = r_http_client_ctx_add_field_take (buf, size, "Connection: keep-alive\r\n");
  if (buf == NULL || size == 0 || !(nobody || ctx->head))
    return buf;

  /* The client would take the body for the next response. */
  ret = r_buffer_view (buf, 0, (rssize) (r_buffer_get_size (buf) - size));
  r_buffer_unref (buf);
  return ret;
}

static rboolean
r_http_client_ctx_send_response (RHttpClientCtx * ctx, RHttpResponse * res)
{
  RBuffer * buf;
  rboolean ret;

  if (res == NULL || (buf = r_http_client_ctx_create_response_buffer (ctx, res)) == NULL) {
    R_LOG_WARNING ("%p: "R_EV_IO_FORMAT" unable to respond",
        ctx->server, R_EV_IO_ARGS (ctx->evtcp));
    return FALSE;
  }

  R_LOG_TRACE ("%p: Buffer %p on "R_EV_IO_FORMAT" [%s]",
      ctx->server, buf, R_EV_IO_ARGS (ctx->evtcp), ctx->keepalive ? "keepalive" : "close");
  R_LOG_BUF_DUMP (R_LOG_LEVEL_TRACE, buf);

  ret = r_http_client_ctx_send_buffer (ctx, buf);
  r_buffer_unref (buf);

  return ret;
}

/* The last response is on its way. The client may still be sending, though. To close
 * with that unread resets the connection, which can take the response away from the
 * client before it is read (RFC 9112 9.6). So take what comes and drop it, until the
 * client closes or for a while. */
static void
r_http_client_ctx_linger (RHttpClientCtx * ctx)
{
  ctx->state = R_HTTP_CLIENT_CTX_LINGERING;
  if (ctx->inbuf != NULL) {
    r_buffer_unref (ctx->inbuf);
    ctx->inbuf = NULL;
  }
  r_http_chunk_decoder_clear (&ctx->chunks);
  if (ctx->tls != NULL)
    r_tls_server_close (ctx->tls);
  r_http_client_ctx_sending (ctx);
  r_http_client_ctx_recv_start (ctx);   /* if it isn't on already */
}

static void
r_http_client_ctx_response_ready (rpointer data, RHttpResponse * res,
    RHttpServer * server)
{
  RHttpClientCtx * ctx = data;
  (void) server;

  if (ctx->state == R_HTTP_CLIENT_CTX_CLOSING)
    return;

  if (res != NULL && r_http_response_has_header_of_value (res, "Connection", -1, "close", -1))
    ctx->keepalive = FALSE;

  if (!r_http_client_ctx_send_response (ctx, res)) {
    r_http_client_ctx_close (ctx);
  } else if (ctx->keepalive) {
    ctx->state = R_HTTP_CLIENT_CTX_SENDING;
    r_http_client_ctx_sending (ctx);
  } else {
    r_http_client_ctx_linger (ctx);
  }
}

/* Answer with an error of the server itself, and close: what the connection
 * carries from here on can't be trusted, or isn't wanted. */
static void
r_http_client_ctx_refuse (RHttpClientCtx * ctx, RHttpStatus status)
{
  RHttpResponse * res;
  rboolean sent;

  R_LOG_DEBUG ("%p: "R_EV_IO_FORMAT" refused with %d",
      ctx->server, R_EV_IO_ARGS (ctx->evtcp), (int) status);

  ctx->keepalive = FALSE;
  if ((res = r_http_response_new (ctx->req, status, NULL, NULL, NULL)) != NULL)
    r_http_response_add_header (res, "Content-Length", -1, "0", -1);
  sent = r_http_client_ctx_send_response (ctx, res);
  if (res != NULL)
    r_http_response_unref (res);
  if (sent)
    r_http_client_ctx_linger (ctx);
  else
    r_http_client_ctx_close (ctx);
}

static void
r_http_client_ctx_timeout (RHttpClientCtx * ctx)
{
  if (ctx->state == R_HTTP_CLIENT_CTX_RECEIVING && ctx->begun)
    r_http_client_ctx_refuse (ctx, R_HTTP_STATUS_REQUEST_TIMEOUT);
  else if (ctx->state == R_HTTP_CLIENT_CTX_LINGERING && !r_ev_tcp_has_rest (ctx->evtcp))
    r_http_client_ctx_abort (ctx);    /* a close could wait once more */
  else
    r_http_client_ctx_close (ctx);
}

/* Wait for a request to begin, or for the rest of it. The time for that starts with
 * its first byte, and not again with each one that a client takes its time for. */
static void
r_http_client_ctx_wait (RHttpClientCtx * ctx)
{
  rboolean begun = ctx->req != NULL || ctx->inbuf != NULL;
  RClockTimeDiff timeout = begun ? ctx->server->request_timeout : ctx->server->idle_timeout;

  if (ctx->timeout != NULL && ctx->begun == begun)
    return;

  r_http_client_ctx_stop_timer (ctx);
  ctx->begun = begun;
  if (timeout > 0)
    r_http_client_ctx_start_timer (ctx, timeout, r_http_client_ctx_timeout);
}

/* Hand the request to its handler. */
static void
r_http_client_ctx_process (RHttpClientCtx * ctx)
{
  RSocketAddress * addr = r_ev_tcp_get_remote_address (ctx->evtcp);
  RCryptoCert * peer = ctx->tls != NULL ? r_tls_server_get_peer_cert (ctx->tls) : NULL;

  ctx->state = R_HTTP_CLIENT_CTX_HANDLING;
  r_http_client_ctx_stop_timer (ctx);
  r_ev_tcp_recv_stop (ctx->evtcp);

  /* Without an address the client is gone, or there is no memory for it. */
  if (addr == NULL) {
    r_http_client_ctx_refuse (ctx, R_HTTP_STATUS_INTERNAL_SERVER_ERROR);
  } else if (!r_http_server_process_request_full (ctx->server, ctx->req, addr,
      peer, r_http_client_ctx_response_ready, r_ref_ref (ctx), r_ref_unref)) {
    r_ref_unref (ctx);
    r_http_client_ctx_refuse (ctx, R_HTTP_STATUS_INTERNAL_SERVER_ERROR);
  }
  r_http_request_unref (ctx->req);
  ctx->req = NULL;

  if (addr != NULL)
    r_socket_address_unref (addr);
}

/* Empty lines in front of a request are to be ignored (RFC 9112 2.2), so they don't
 * begin one either. FALSE if there is no memory for that. */
static rboolean
r_http_client_ctx_skip_empty_lines (RHttpClientCtx * ctx)
{
  RBuffer * rest = NULL;
  rsize off = 0, size = r_buffer_get_size (ctx->inbuf);

  while (off + 2 <= size && r_buffer_memcmp (ctx->inbuf, off, "\r\n", 2) == 0)
    off += 2;
  if (off > 0) {
    if (off < size && (rest = r_buffer_view (ctx->inbuf, off, -1)) == NULL)
      return FALSE;
    r_buffer_unref (ctx->inbuf);
    ctx->inbuf = rest;
  }
  return TRUE;
}

/* The request is one to go on with, and the rest of it has to come (RFC 9110 10.1.1). */
static void
r_http_client_ctx_continue (RHttpClientCtx * ctx)
{
  static const rchar interim[] = "HTTP/1.1 100 Continue\r\n\r\n";
  RBuffer * buf;

  if (ctx->expect && (buf = r_buffer_new_dup (interim, sizeof (interim) - 1)) != NULL) {
    r_http_client_ctx_send_buffer (ctx, buf);
    r_buffer_unref (buf);
  }
  ctx->expect = FALSE;
}

/* Take what there is of a chunked body off what was received. FALSE if the request is
 * to wait for more, or refused. */
static rboolean
r_http_client_ctx_parse_chunks (RHttpClientCtx * ctx)
{
  RHttpChunkDecoder * dec = &ctx->chunks;
  rsize max = ctx->server->max_body_size;
  RHttpError err = r_http_chunk_decoder_feed (dec, &ctx->inbuf);
  RBuffer * body;
  rchar len[24];

  if (max > 0 && (dec->size > max || dec->left > max - dec->size)) {
    r_http_client_ctx_refuse (ctx, R_HTTP_STATUS_PAYLOAD_TOO_LARGE);
    return FALSE;
  }
  if (err == R_HTTP_BUF_TOO_SMALL) {
    r_http_client_ctx_continue (ctx);
    return FALSE;
  }
  if (err != R_HTTP_OK || (body = r_http_chunk_decoder_finish (dec)) == NULL) {
    r_http_client_ctx_refuse (ctx, err == R_HTTP_DECODE_ERROR ?
        R_HTTP_STATUS_BAD_REQUEST : R_HTTP_STATUS_INTERNAL_SERVER_ERROR);
    return FALSE;
  }

  /* For the handler the body has a length like any other (RFC 9112 7.1.3). A field that is
   * still there couldn't be removed for lack of memory. */
  r_sprintf (len, "%"RSIZE_FMT, r_buffer_get_size (body));
  r_http_request_remove_header (ctx->req, "Transfer-Encoding", -1);
  r_http_request_remove_header (ctx->req, "Trailer", -1);
  if (r_http_request_has_header (ctx->req, "Transfer-Encoding", -1) ||
      r_http_request_has_header (ctx->req, "Trailer", -1) ||
      !r_http_request_set_header (ctx->req, "Content-Length", -1, len, -1)) {
    r_buffer_unref (body);
    r_http_client_ctx_refuse (ctx, R_HTTP_STATUS_INTERNAL_SERVER_ERROR);
    return FALSE;
  }
  r_http_request_set_body_buffer (ctx->req, body);
  r_buffer_unref (body);
  return TRUE;
}

static RHttpStatus r_http_client_ctx_check_host (RHttpClientCtx * ctx);

/* Take a request off what was received, and hand it over if all of it is there. */
static void
r_http_client_ctx_parse (RHttpClientCtx * ctx)
{
  if (ctx->req == NULL) {
    RBuffer * rest = NULL;
    RHttpError err;
    RHttpStatus status;

    if (!r_http_client_ctx_skip_empty_lines (ctx)) {
      r_http_client_ctx_refuse (ctx, R_HTTP_STATUS_INTERNAL_SERVER_ERROR);
      return;
    }
    if (ctx->inbuf == NULL)
      return;

    if ((ctx->req = r_http_request_new_from_connection (ctx->inbuf, ctx->tls != NULL,
            &err, &rest)) == NULL) {
      if (rest != NULL)         /* another reference to inbuf */
        r_buffer_unref (rest);

      if (err != R_HTTP_BUF_TOO_SMALL) {
        R_LOG_TRACE ("%p: "R_EV_IO_FORMAT" request not parsed. err: %d",
            ctx->server, R_EV_IO_ARGS (ctx->evtcp), (int)err);
        r_http_client_ctx_refuse (ctx, err == R_HTTP_NOT_SUPPORTED ?
            R_HTTP_STATUS_VERSION_NOT_SUPPORTED : err == R_HTTP_OOM ?
            R_HTTP_STATUS_INTERNAL_SERVER_ERROR : R_HTTP_STATUS_BAD_REQUEST);
      } else if (r_buffer_get_size (ctx->inbuf) > (64 * 1024)) {
        /* Cap the unparsed request-header bytes so a client that never
         * sends the terminating CRLFCRLF can't grow inbuf without bound. */
        r_http_client_ctx_refuse (ctx, R_HTTP_STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE);
      }
      return;
    }

    r_buffer_unref (ctx->inbuf);
    ctx->inbuf = rest;
    ctx->bodysize = r_http_request_calc_body_size (ctx->req, &ctx->bodytype);
    /* Persistent unless the request says otherwise: explicit close closes,
     * explicit keep-alive persists, and HTTP/1.1 persists by default. */
    ctx->keepalive = r_http_request_is_keepalive (ctx->req);
    ctx->http_1_1 = r_http_msg_is_http_1_1 ((RHttpMsg *) ctx->req);
    ctx->head = r_http_request_get_method (ctx->req) == R_HTTP_METHOD_HEAD;
    /* It doesn't wait if some of the body is here already. */
    ctx->expect = (ctx->inbuf == NULL || r_buffer_get_size (ctx->inbuf) == 0) &&
        ctx->http_1_1 &&
        r_http_request_has_header_of_value (ctx->req, "Expect", -1, "100-continue", -1);

    R_LOG_TRACE ("%p: "R_EV_IO_FORMAT" request created %p [%s] waiting for body size %"RSSIZE_FMT,
        ctx->server, R_EV_IO_ARGS (ctx->evtcp), ctx->req, ctx->keepalive ? "keepalive" : "close", ctx->bodysize);

    if ((status = r_http_client_ctx_check_host (ctx)) != R_HTTP_STATUS_OK) {
      r_http_client_ctx_refuse (ctx, status);
      return;
    }
  }

  if (ctx->bodytype == R_HTTP_BODY_PARSE_CHUNKED) {
    if (!r_http_msg_is_only_chunked ((RHttpMsg *) ctx->req)) {
      r_http_client_ctx_refuse (ctx, R_HTTP_STATUS_NOT_IMPLEMENTED);
      return;
    }
    if (!r_http_client_ctx_parse_chunks (ctx))
      return;
  } else if (ctx->bodysize < 0) {
    /* Without knowing its size, the body would be taken for the next request. */
    r_http_client_ctx_refuse (ctx, R_HTTP_STATUS_BAD_REQUEST);
    return;
  } else if (ctx->server->max_body_size > 0 && (rsize) ctx->bodysize > ctx->server->max_body_size) {
    r_http_client_ctx_refuse (ctx, R_HTTP_STATUS_PAYLOAD_TOO_LARGE);
    return;
  } else if (ctx->bodysize > 0) {
    rsize cur = ctx->inbuf != NULL ? r_buffer_get_size (ctx->inbuf) : 0;
    RBuffer * body, * rest;

    if (cur < (rsize) ctx->bodysize) {
      r_http_client_ctx_continue (ctx);
      return;
    }
    if (cur == (rsize) ctx->bodysize) {
      body = ctx->inbuf;
      rest = NULL;
    } else {
      body = r_buffer_view (ctx->inbuf, 0, ctx->bodysize);
      rest = r_buffer_view (ctx->inbuf, (rsize) ctx->bodysize, -1);
      if (R_UNLIKELY (body == NULL || rest == NULL)) {
        if (body != NULL)
          r_buffer_unref (body);
        if (rest != NULL)
          r_buffer_unref (rest);
        r_http_client_ctx_refuse (ctx, R_HTTP_STATUS_INTERNAL_SERVER_ERROR);
        return;
      }
      r_buffer_unref (ctx->inbuf);
    }
    ctx->inbuf = rest;
    r_http_request_set_body_buffer (ctx->req, body);
    r_buffer_unref (body);
  }

  r_http_client_ctx_process (ctx);
}

static void
r_http_client_ctx_tcp_recv (rpointer data, RBuffer * buf, REvTCP * evtcp)
{
  RHttpClientCtx * ctx = data;

  if (ctx->state == R_HTTP_CLIENT_CTX_CLOSING)
    return;

  if (buf == NULL) {
    /* What there is of a request isn't one: a handler can't tell that the body
     * was cut off. */
    R_LOG_INFO ("%p: "R_EV_IO_FORMAT" closed by the client%s", ctx->server,
        R_EV_IO_ARGS (evtcp), ctx->req != NULL || ctx->inbuf != NULL ? " within a request" : "");
    r_http_client_ctx_close (ctx);
    return;
  }

  if (ctx->state == R_HTTP_CLIENT_CTX_LINGERING)
    return;

  R_LOG_TRACE ("%p: Buffer %p on "R_EV_IO_FORMAT" (%"RSIZE_FMT")",
      ctx->server, buf, R_EV_IO_ARGS (evtcp), r_buffer_get_size (buf));
  R_LOG_BUF_DUMP (R_LOG_LEVEL_TRACE, buf);

  if (ctx->inbuf == NULL) {
    ctx->inbuf = r_buffer_ref (buf);
  } else if (!r_buffer_append_mem_from_buffer (ctx->inbuf, buf)) {
    r_http_client_ctx_close (ctx);
    return;
  }

  /* One buffer from the socket can hold several TLS records. */
  if (ctx->state == R_HTTP_CLIENT_CTX_RECEIVING)
    r_http_client_ctx_parse (ctx);
  if (ctx->state == R_HTTP_CLIENT_CTX_RECEIVING)
    r_http_client_ctx_wait (ctx);
}

static void r_http_client_ctx_tls_recv (rpointer data, RBuffer * buf, REvTCP * evtcp);

static rboolean
r_http_client_ctx_recv_start (RHttpClientCtx * ctx)
{
  return r_ev_tcp_recv_start (ctx->evtcp, NULL, ctx->tls != NULL ?
      r_http_client_ctx_tls_recv : r_http_client_ctx_tcp_recv, ctx, NULL);
}

/* The response is sent: go on with what the client sent in the meantime, or wait for
 * more. That may be the end of the stream, as a client can close its side when it
 * has nothing more to send, and still wait for the response. The end of a TLS session
 * can have come together with the request. */
static void
r_http_client_ctx_next (RHttpClientCtx * ctx)
{
  ctx->state = R_HTTP_CLIENT_CTX_RECEIVING;
  if (ctx->inbuf != NULL)
    r_http_client_ctx_parse (ctx);

  if (ctx->state == R_HTTP_CLIENT_CTX_RECEIVING) {
    if (!ctx->tls_eos && r_http_client_ctx_recv_start (ctx))
      r_http_client_ctx_wait (ctx);
    else
      r_http_client_ctx_close (ctx);
  }
}


static void
r_http_server_free (RHttpServer * server)
{
  if (server->dt != NULL)
    r_dir_tree_unref (server->dt);
  r_ev_loop_unref (server->loop);
  if (server->clients != NULL)
    r_ptr_array_unref (server->clients);
  if (server->listen != NULL)
    r_ptr_array_unref (server->listen);
  if (server->tls_listeners != NULL)
    r_ptr_array_unref (server->tls_listeners);
  if (server->prng != NULL)
    r_prng_unref (server->prng);
  if (server->client_trust != NULL)
    r_trust_store_unref (server->client_trust);
  if (server->vhosts != NULL)
    r_ptr_array_unref (server->vhosts);
  r_free (server->stop);
  r_free (server);
}

RHttpServer *
r_http_server_new (REvLoop * loop)
{
  RHttpServer * ret;

  if (loop == NULL)
    loop = r_ev_loop_default ();
  if (R_UNLIKELY (loop == NULL)) return NULL;

  if ((ret = r_mem_new0 (RHttpServer)) != NULL) {
    r_ref_init (ret, r_http_server_free);

    ret->loop = r_ev_loop_ref (loop);
    ret->max_body_size = R_HTTP_SERVER_MAX_BODY_SIZE;
    ret->idle_timeout = R_HTTP_SERVER_IDLE_TIMEOUT;
    ret->request_timeout = R_HTTP_SERVER_REQUEST_TIMEOUT;
    ret->send_timeout = R_HTTP_SERVER_SEND_TIMEOUT;
    ret->client_cert_mode = R_TLS_CLIENT_CERT_MODE_NONE;
    ret->client_min_rsa_bits = R_TLS_MIN_RSA_BITS_DEFAULT;

    if (R_UNLIKELY ((ret->dt = r_dir_tree_new ()) == NULL ||
          (ret->clients = r_ptr_array_new_sized (1024)) == NULL ||
          (ret->listen = r_ptr_array_new ()) == NULL ||
          (ret->tls_listeners = r_ptr_array_new ()) == NULL ||
          (ret->stop = r_mem_new (RHttpServerStopCtx)) == NULL)) {
      r_http_server_unref (ret);
      return NULL;
    }

    R_LOG_INFO ("New HTTP server %p", ret);
  }

  return ret;
}

typedef struct {
  RHttpRequestHandler handler;
  rpointer data;
  RDestroyNotify notify;
} RHttpServerHandlerEntry;

static void
r_http_server_handler_entry_free (rpointer p)
{
  RHttpServerHandlerEntry * e = p;
  if (e->notify != NULL)
    e->notify (e->data);
  r_free (e);
}

rboolean
r_http_server_set_handler (RHttpServer * server,
  const rchar * pattern, rssize size, RHttpRequestHandler handler,
  rpointer data, RDestroyNotify notify)
{
  RHttpServerHandlerEntry * entry;

  if (R_UNLIKELY (handler == NULL)) return FALSE;

  if (size < 0) {
    R_LOG_INFO ("%p: Handler %p for %s", server, handler, pattern);
  } else {
    R_LOG_INFO ("%p: Handler %p for %.*s", server, handler, (int)size, pattern);
  }

  if ((entry = r_mem_new (RHttpServerHandlerEntry)) == NULL)
    return FALSE;
  entry->handler = handler;
  entry->data = data;
  entry->notify = notify;

  if (r_dir_tree_set (server->dt, pattern, size,
        entry, r_http_server_handler_entry_free) == NULL) {
    r_http_server_handler_entry_free (entry);
    return FALSE;
  }

  return TRUE;
}

void
r_http_server_set_max_body_size (RHttpServer * server, rsize size)
{
  if (R_UNLIKELY (server == NULL)) return;
  server->max_body_size = size;
}

rsize
r_http_server_get_max_body_size (RHttpServer * server)
{
  return server != NULL ? server->max_body_size : 0;
}

void
r_http_server_set_idle_timeout (RHttpServer * server, RClockTimeDiff timeout)
{
  if (R_UNLIKELY (server == NULL)) return;
  server->idle_timeout = timeout;
}

RClockTimeDiff
r_http_server_get_idle_timeout (RHttpServer * server)
{
  return server != NULL ? server->idle_timeout : 0;
}

void
r_http_server_set_request_timeout (RHttpServer * server, RClockTimeDiff timeout)
{
  if (R_UNLIKELY (server == NULL)) return;
  server->request_timeout = timeout;
}

RClockTimeDiff
r_http_server_get_request_timeout (RHttpServer * server)
{
  return server != NULL ? server->request_timeout : 0;
}

void
r_http_server_set_send_timeout (RHttpServer * server, RClockTimeDiff timeout)
{
  if (R_UNLIKELY (server == NULL)) return;
  server->send_timeout = timeout;
}

RClockTimeDiff
r_http_server_get_send_timeout (RHttpServer * server)
{
  return server != NULL ? server->send_timeout : 0;
}

struct RHttpServerHandlerCtx {
  RHttpRequestHandler handler;
  RHttpServer * server;
  RHttpRequest * req;
  RSocketAddress * addr;
  RCryptoCert * peer_cert;   /* verified client cert (mTLS), or NULL */
  rpointer handlerdata;

  RHttpResponseReady ready;
  rpointer data;
  RDestroyNotify notify;
};

static void
r_http_server_handler_ctx_free (rpointer data)
{
  RHttpServerHandlerCtx * ctx = data;

  /* DONT touch ctx->server */
  if (ctx->req != NULL)
    r_http_request_unref (ctx->req);
  if (ctx->addr != NULL)
    r_socket_address_unref (ctx->addr);
  if (ctx->peer_cert != NULL)
    r_crypto_cert_unref (ctx->peer_cert);
  if (ctx->notify != NULL)
    ctx->notify (ctx->data);

  r_free (data);
}

static void
r_http_server_request_handler (rpointer data, REvLoop * loop)
{
  RHttpServerHandlerCtx * ctx = data;
  RHttpResponse * res;

  (void) loop;

  if (ctx->handler != NULL) {
    /* Publish this context so the handler can reach the connection's verified
     * client certificate via r_http_server_get_peer_cert. Save/restore in
     * case a handler injects a nested request synchronously. */
    RHttpServerHandlerCtx * prev = ctx->server->cur;
    ctx->server->cur = ctx;
    res = ctx->handler (ctx->handlerdata, ctx->req, ctx->addr, ctx->server);
    ctx->server->cur = prev;
    if (res == NULL) {
      R_LOG_FIXME ("%p: Request %p handled with %p, but no response",
          ctx->server, ctx->req, ctx->handler);
      res = r_http_response_new (ctx->req, R_HTTP_STATUS_INTERNAL_SERVER_ERROR,
          NULL, NULL, NULL);
    }
  } else {
    res = r_http_response_new (ctx->req, R_HTTP_STATUS_NOT_FOUND,
        NULL, NULL, NULL);
  }

  ctx->ready (ctx->data, res, ctx->server);
  if (res != NULL)
    r_http_response_unref (res);
}

static rboolean
r_http_server_process_request_full (RHttpServer * server,
    RHttpRequest * req, RSocketAddress * addr, RCryptoCert * peer_cert,
    RHttpResponseReady ready, rpointer data, RDestroyNotify notify)
{
  RUri * uri;

  if (req != NULL && ready != NULL &&
      (uri = r_http_request_get_uri (req)) != NULL) {
    rboolean ret;
    const rchar * path;
    rsize size = 0;
    RHttpServerHandlerEntry * entry = NULL;
    RHttpServerHandlerCtx * ctx = r_mem_new0 (RHttpServerHandlerCtx);

    if (R_UNLIKELY (ctx == NULL)) {
      r_uri_unref (uri);
      return FALSE;
    }

    ctx->server = server;
    ctx->req = r_http_request_ref (req);
    ctx->addr = addr != NULL ? r_socket_address_ref (addr) : NULL;
    ctx->peer_cert = peer_cert != NULL ? r_crypto_cert_ref (peer_cert) : NULL;
    ctx->ready = ready;
    ctx->data = data;
    ctx->notify = notify;

    if ((path = r_uri_get_path_ptr (uri, &size)) != NULL) {
      RDirTreeNode * node = r_dir_tree_get_or_any_parent (server->dt, path, (rssize)size);

      /* A path that only leads to one with a handler has none itself. */
      while (node != NULL && (entry = r_dir_tree_node_get (node)) == NULL)
        node = r_dir_tree_node_parent (node);
    }
    if (entry != NULL) {
      R_LOG_TRACE ("%p: Request %p for '%.*s'", server, req, (int)size, path);
      ctx->handler = entry->handler;
      ctx->handlerdata = entry->data;
    } else {
      R_LOG_DEBUG ("%p: Request %p for '%.*s' no handler -> not found",
          server, req, (int)size, path);
    }

    if (R_UNLIKELY (!(ret = r_ev_loop_add_callback (server->loop, FALSE,
              r_http_server_request_handler, ctx, r_http_server_handler_ctx_free)))) {
      ctx->notify = NULL;   /* data stays with the caller */
      r_http_server_handler_ctx_free (ctx);
    }
    r_uri_unref (uri);
    return ret;
  }

  R_LOG_WARNING ("%p: Request %p not processed", server, req);
  return FALSE;
}

rboolean
r_http_server_process_request (RHttpServer * server,
    RHttpRequest * req, RSocketAddress * addr,
    RHttpResponseReady ready, rpointer data, RDestroyNotify notify)
{
  return r_http_server_process_request_full (server, req, addr, NULL,
      ready, data, notify);
}

RCryptoCert *
r_http_server_get_peer_cert (RHttpServer * server, RHttpRequest * req)
{
  if (R_UNLIKELY (server == NULL) || server->cur == NULL)
    return NULL;
  return (server->cur->req == req) ? server->cur->peer_cert : NULL;
}

/* --- TLS termination (HTTPS) ---------------------------------------------
 * A per-connection RTLSServer sits between the socket and the HTTP parser:
 *   socket recv -> r_tls_server_incoming_data -> appdata -> the HTTP parser;
 *   HTTP response -> r_tls_server_send_appdata -> out -> socket send.
 * The bundle's userdata is the RHttpClientCtx (a back-pointer; the ctx owns the
 * RTLSServer, hence a NULL destroy-notify on r_tls_server_new). */

/* Cert/key for one HTTPS listener; the server owns these in tls_listeners and
 * passes one (borrowed) as the accept callback's data. */
typedef struct {
  RHttpServer * server;
  RCryptoCert * cert;
  RCryptoKey * privkey;
} RHttpTLSListener;

static void
r_http_tls_listener_free (rpointer data)
{
  RHttpTLSListener * l = data;
  r_crypto_cert_unref (l->cert);
  r_crypto_key_unref (l->privkey);
  r_free (l);
}

/* One SNI virtual host: a cert/key plus an optional per-host client-cert policy.
 * @host is the match pattern (exact name or a leftmost-label "*" wildcard). */
struct RHttpVhost {
  rchar * host;
  RCryptoCert * cert;
  RCryptoKey * privkey;
  /* Per-host mTLS policy. Each field is used only when its has_* flag is set;
   * otherwise the connection inherits the whole-server policy, so adding a vhost
   * never silently weakens a server-wide requirement. */
  rboolean has_client_cert_mode;
  RTLSClientCertMode client_cert_mode;
  rboolean has_client_trust;
  RTrustStore * client_trust;
  ruint client_min_rsa_bits;    /* 0 = inherit */
  /* Per-host cipher-suite preference (owned copy); NULL = library defaults. */
  RTLSCipherSuite * ciphers;
  rsize cipher_count;
};

static void
r_http_vhost_free (rpointer data)
{
  RHttpVhost * v = data;
  r_free (v->host);
  r_crypto_cert_unref (v->cert);
  r_crypto_key_unref (v->privkey);
  if (v->client_trust != NULL)
    r_trust_store_unref (v->client_trust);
  r_free (v->ciphers);
  r_free (v);
}

/* Look up the vhost for an SNI @name: exact matches win over wildcard patterns. */
static RHttpVhost *
r_http_server_vhost_lookup (RHttpServer * server, const rchar * name)
{
  rsize i, n;

  if (server->vhosts == NULL || name == NULL)
    return NULL;
  n = r_ptr_array_size (server->vhosts);
  for (i = 0; i < n; i++) {
    RHttpVhost * v = r_ptr_array_get (server->vhosts, i);
    if (r_strcasecmp (v->host, name) == 0)
      return v;
  }
  for (i = 0; i < n; i++) {
    RHttpVhost * v = r_ptr_array_get (server->vhosts, i);
    if (v->host[0] == '*' && r_crypto_x509_host_match_dns (name, v->host))
      return v;
  }
  return NULL;
}

/* Find a vhost by configured host (for dup-detection and the config setters).
 * Case-insensitive to match r_http_server_vhost_lookup, since host names are. */
static RHttpVhost *
r_http_server_vhost_find (RHttpServer * server, const rchar * host)
{
  rsize i, n;

  if (server->vhosts == NULL || host == NULL)
    return NULL;
  n = r_ptr_array_size (server->vhosts);
  for (i = 0; i < n; i++) {
    RHttpVhost * v = r_ptr_array_get (server->vhosts, i);
    if (r_strcasecmp (v->host, host) == 0)
      return v;
  }
  return NULL;
}

static rboolean
r_http_client_ctx_tls_out (rpointer data, RBuffer * buf, rpointer session)
{
  RHttpClientCtx * ctx = data;
  (void) session;

  if (ctx->dropped) {
    r_ev_tcp_send_now (ctx->evtcp, buf);
    return TRUE;
  }

  /* Borrowed buffer: the send path queues its own reference. */
  return r_http_client_ctx_send (ctx, buf);
}

static rboolean
r_http_client_ctx_tls_appdata (rpointer data, RBuffer * buf, rpointer session)
{
  RHttpClientCtx * ctx = data;
  (void) session;

  /* Decrypted bytes flow into the same parser the plaintext path uses. */
  r_http_client_ctx_tcp_recv (ctx, buf, ctx->evtcp);
  return TRUE;
}

static void
r_http_client_ctx_tls_error (rpointer data, RTLSAlertType alert, rpointer session)
{
  RHttpClientCtx * ctx = data;
  (void) alert;
  (void) session;

  if (ctx->state != R_HTTP_CLIENT_CTX_LINGERING)
    r_http_client_ctx_close (ctx);
}

static void
r_http_client_ctx_tls_closed (rpointer data, rpointer session)
{
  RHttpClientCtx * ctx = data;
  (void) session;

  /* What is complete still gets its response, see r_http_client_ctx_next. */
  ctx->tls_eos = TRUE;
  if (ctx->state == R_HTTP_CLIENT_CTX_RECEIVING)
    r_http_client_ctx_close (ctx);
}

/* Mutual TLS: only fires when the client presents a certificate. Validate the
 * chain against the server's client trust store for TLS client use. With no
 * trust store configured this fails closed (so REQUIRE rejects every client
 * until one is set). Client identity (the subject) is the application's concern
 * -- see r_http_server_get_peer_cert -- so no hostname check here. */
static rboolean
r_http_client_ctx_tls_verify_peer (rpointer data,
    RCryptoCert * const * chain, ruint count)
{
  RHttpClientCtx * ctx = data;
  /* Verify against the SNI-selected vhost's trust store when it set one,
   * otherwise the whole-server store (inherit / no vhost matched). */
  RTrustStore * trust = (ctx->vhost != NULL && ctx->vhost->has_client_trust) ?
      ctx->vhost->client_trust : ctx->server->client_trust;

  if (trust == NULL)
    return FALSE;
  return r_trust_store_verify (trust, chain, count, r_time_get_unix_time (),
      R_X509_EXT_KEY_USAGE_CLIENT_AUTH) == R_TRUST_OK;
}

/* SNI selection: when the requested host matches a configured vhost, install its
 * cert + client-cert policy for this connection (verify_peer then uses the
 * vhost's trust). No SNI or no match keeps the listener cert + whole-server
 * policy already set in r_http_server_tcp_connection_ready_tls. */
static RTLSError
r_http_client_ctx_tls_sni (rpointer data, const rchar * name, rpointer session)
{
  RHttpClientCtx * ctx = data;
  RHttpVhost * v;
  RTLSClientCertMode mode;
  RTLSError err;

  if ((v = r_http_server_vhost_lookup (ctx->server, name)) == NULL)
    return R_TLS_ERROR_OK;

  /* The vhost's own mode if set, otherwise the whole-server one (inherit). */
  mode = v->has_client_cert_mode ? v->client_cert_mode : ctx->server->client_cert_mode;

  if ((err = r_tls_server_set_cert ((RTLSServer *) session, v->cert,
          v->privkey)) != R_TLS_ERROR_OK)
    return err;
  if ((err = r_tls_server_set_client_cert_mode ((RTLSServer *) session,
          mode)) != R_TLS_ERROR_OK)
    return err;
  if (v->client_min_rsa_bits != 0 &&
      (err = r_tls_server_set_min_rsa_bits ((RTLSServer *) session,
          v->client_min_rsa_bits)) != R_TLS_ERROR_OK)
    return err;
  ctx->vhost = v;
  return R_TLS_ERROR_OK;
}

/* Whether @host, which it cuts the port off, selects the vhost that the SNI did. */
static rboolean
r_http_client_ctx_is_for_host (const RHttpClientCtx * ctx, rchar * host)
{
  rsize len = r_strcspn (host, ":");

  /* A dot at the end only says that the name is complete (RFC 3986 3.2.2). */
  if (len > 1 && host[len - 1] == '.')
    len--;
  host[len] = 0;
  return r_http_server_vhost_lookup (ctx->server, host) == ctx->vhost;
}

/* What to refuse the request with for the host it asks for, OK if nothing. The client has
 * met the client-cert policy of the vhost that the SNI selected, and not that of another
 * one (RFC 9110 7.4). That goes for a request without a host too, which selects none. A
 * Host field doesn't count if the target has a host itself, but a handler may still go
 * by it. */
static RHttpStatus
r_http_client_ctx_check_host (RHttpClientCtx * ctx)
{
  RHttpStatus ret = R_HTTP_STATUS_OK;
  rchar * target, * field, * escaped;
  RUri * uri;

  if (ctx->tls == NULL || ctx->server->vhosts == NULL)
    return R_HTTP_STATUS_OK;

  uri = r_http_request_get_uri (ctx->req);
  target = r_uri_get_hostname (uri);
  escaped = r_http_request_get_header (ctx->req, "Host", 4);
  field = r_uri_unescape_str (escaped, -1, NULL);
  if (target == NULL || (field == NULL && r_http_request_has_header (ctx->req, "Host", 4)))
    ret = R_HTTP_STATUS_INTERNAL_SERVER_ERROR;
  else if (!r_http_client_ctx_is_for_host (ctx, target) ||
      (field != NULL && !r_http_client_ctx_is_for_host (ctx, field)))
    ret = R_HTTP_STATUS_MISDIRECTED_REQUEST;
  r_free (field);
  r_free (escaped);
  r_free (target);
  r_uri_unref (uri);

  return ret;
}

/* Offer the SNI-selected vhost's cipher preference, if it set one. The SNI
 * callback runs before cipher negotiation, so ctx->vhost is already resolved
 * here; with no per-vhost list (or no vhost) we fall back to the defaults. */
static rboolean
r_http_client_ctx_tls_prefer_ciphers (rpointer data, RTLSVersion ver,
    RTLSCipherSuite * cs, rsize * count)
{
  RHttpClientCtx * ctx = data;
  (void) ver;

  if (ctx->vhost == NULL || ctx->vhost->ciphers == NULL)
    return FALSE;
  *count = MIN (*count, ctx->vhost->cipher_count);
  r_memcpy (cs, ctx->vhost->ciphers, *count * sizeof (RTLSCipherSuite));
  return TRUE;
}

static const RTLSCallbacks g__r_http_tls_callbacks = {
  r_http_client_ctx_tls_prefer_ciphers, /* preferred_cipher_suites (per-vhost) */
  NULL,                              /* handshake_done (appdata drives parsing) */
  r_http_client_ctx_tls_out,         /* out */
  r_http_client_ctx_tls_appdata,     /* appdata */
  r_http_client_ctx_tls_error,       /* error */
  r_http_client_ctx_tls_verify_peer, /* verify_cert (mutual TLS) */
  r_http_client_ctx_tls_closed,      /* closed */
  NULL,                              /* post_handshake_auth */
};

static void
r_http_client_ctx_tls_recv (rpointer data, RBuffer * buf, REvTCP * evtcp)
{
  RHttpClientCtx * ctx = data;
  (void) evtcp;

  if (buf == NULL) {
    r_http_client_ctx_close (ctx);
    return;
  }

  if (ctx->state == R_HTTP_CLIENT_CTX_LINGERING)
    return;

  /* incoming_data synchronously fires out (handshake records) and appdata
   * (decrypted bytes -> parser), and may tear the connection down via the
   * error/closed callbacks; hold a reference so the ctx survives the chain. */
  r_ref_ref (ctx);
  r_tls_server_incoming_data (ctx->tls, buf);
  r_ref_unref (ctx);
}

/* The clients array has the reference to @ctx; the recv callback borrows it. Keeping a
 * second one would leak the ctx (and thus never close the accepted socket) once it
 * leaves the array. */
static void
r_http_client_ctx_begin (RHttpClientCtx * ctx)
{
  if (r_http_client_ctx_recv_start (ctx))
    r_http_client_ctx_wait (ctx);
  else
    r_ptr_array_remove_first_fast (ctx->server->clients, ctx);
}

static void
r_http_server_tcp_connection_ready_tls (rpointer data,
    REvTCP * newtcp, REvTCP * listening)
{
  RHttpTLSListener * l = data;
  RHttpServer * server = l->server;
  RHttpClientCtx * ctx;

  if ((ctx = r_http_client_ctx_new (server, newtcp)) != NULL &&
      (ctx->tls = r_tls_server_new (&g__r_http_tls_callbacks, ctx, NULL)) != NULL &&
      r_tls_server_set_cert (ctx->tls, l->cert, l->privkey) == R_TLS_ERROR_OK &&
      r_tls_server_set_client_cert_mode (ctx->tls, server->client_cert_mode) == R_TLS_ERROR_OK &&
      r_tls_server_set_min_rsa_bits (ctx->tls, server->client_min_rsa_bits) == R_TLS_ERROR_OK &&
      r_tls_server_set_half_close (ctx->tls, TRUE) == R_TLS_ERROR_OK &&
      (server->vhosts == NULL ||
          r_tls_server_set_server_name_cb (ctx->tls, r_http_client_ctx_tls_sni) == R_TLS_ERROR_OK) &&
      r_tls_server_start (ctx->tls, server->loop, server->prng) == R_TLS_ERROR_OK &&
      r_ptr_array_add (server->clients, ctx, r_ref_unref) != R_PTR_ARRAY_INVALID_IDX) {
    R_LOG_TRACE ("%p: New TLS connection "R_EV_IO_FORMAT" on "R_EV_IO_FORMAT,
        server, R_EV_IO_ARGS (newtcp), R_EV_IO_ARGS (listening));
    r_http_client_ctx_begin (ctx);
  } else if (ctx != NULL) {
    R_LOG_WARNING ("%p: New TLS connection "R_EV_IO_FORMAT" setup failed",
        server, R_EV_IO_ARGS (newtcp));
    r_ref_unref (ctx);
  } else {
    R_LOG_WARNING ("%p: New TLS connection "R_EV_IO_FORMAT" OOM", server,
        R_EV_IO_ARGS (newtcp));
  }
}

static void
r_http_server_tcp_connection_ready (rpointer data,
    REvTCP * newtcp, REvTCP * listening)
{
  RHttpServer * server = data;
  RHttpClientCtx * ctx;

  if ((ctx = r_http_client_ctx_new (server, newtcp)) != NULL) {
    R_LOG_TRACE ("%p: New connection "R_EV_IO_FORMAT" on "R_EV_IO_FORMAT,
        server, R_EV_IO_ARGS (newtcp), R_EV_IO_ARGS (listening));

    if (r_ptr_array_add (server->clients, ctx, r_ref_unref) != R_PTR_ARRAY_INVALID_IDX)
      r_http_client_ctx_begin (ctx);
    else
      r_ref_unref (ctx);
  } else {
    R_LOG_WARNING ("%p: New connection "R_EV_IO_FORMAT" on "R_EV_IO_FORMAT
        " failed to create context! OOM?",
        server, R_EV_IO_ARGS (newtcp), R_EV_IO_ARGS (listening));
  }
}

/* @accept_data is borrowed by the accept callback; the caller keeps it alive
 * for as long as the listener (the server owns plaintext data implicitly and
 * TLS listener configs via tls_listeners). */
static rboolean
r_http_server_do_listen (RHttpServer * server, RSocketAddress * addr,
    REvTCPConnectionReadyFunc accept_cb, rpointer accept_data)
{
  REvTCP * tcp;
  rchar * addrstr;

  addrstr = r_socket_address_to_str (addr);

  if ((tcp = r_ev_tcp_new_bind (addr, server->loop)) != NULL) {
    if (r_ev_tcp_listen (tcp, R_SOCKET_DEFAULT_BACKLOG,
          accept_cb, accept_data, NULL) >= R_SOCKET_OK) {
      if (r_ptr_array_add (server->listen, tcp, r_ev_tcp_unref) != R_PTR_ARRAY_INVALID_IDX) {
        R_LOG_INFO ("%p: TCP listen %s", server, addrstr);
        r_free (addrstr);
        return TRUE;
      }
    }

    r_ev_tcp_unref (tcp);
  }

  R_LOG_ERROR ("%p: Failed for %s", server, addrstr);
  r_free (addrstr);
  return FALSE;
}

rboolean
r_http_server_add_listen_addr (RHttpServer * server, RSocketAddress * addr)
{
  return r_http_server_do_listen (server, addr,
      r_http_server_tcp_connection_ready, server);
}

rboolean
r_http_server_add_tls_listen_addr (RHttpServer * server, RSocketAddress * addr,
    RCryptoCert * cert, RCryptoKey * privkey)
{
  RHttpTLSListener * l;

  if (R_UNLIKELY (server == NULL)) return FALSE;
  if (R_UNLIKELY (cert == NULL || privkey == NULL)) {
    R_LOG_ERROR ("%p: add_tls_listen_addr needs a cert and key", server);
    return FALSE;
  }

  if (server->prng == NULL && (server->prng = r_prng_new_crypto ()) == NULL)
    return FALSE;

  if ((l = r_mem_new (RHttpTLSListener)) == NULL)
    return FALSE;
  l->server = server;
  l->cert = r_crypto_cert_ref (cert);
  l->privkey = r_crypto_key_ref (privkey);

  if (R_UNLIKELY (r_ptr_array_add (server->tls_listeners, l,
          r_http_tls_listener_free) == R_PTR_ARRAY_INVALID_IDX)) {
    r_http_tls_listener_free (l);
    return FALSE;
  }
  if (!r_http_server_do_listen (server, addr,
        r_http_server_tcp_connection_ready_tls, l)) {
    r_ptr_array_remove_first_fast (server->tls_listeners, l);
    return FALSE;
  }

  return TRUE;
}

void
r_http_server_set_client_cert_mode (RHttpServer * server, RTLSClientCertMode mode)
{
  if (R_UNLIKELY (server == NULL)) return;
  server->client_cert_mode = mode;
}

RTLSClientCertMode
r_http_server_get_client_cert_mode (RHttpServer * server)
{
  return server != NULL ? server->client_cert_mode : R_TLS_CLIENT_CERT_MODE_NONE;
}

void
r_http_server_set_client_trust_store (RHttpServer * server, RTrustStore * store)
{
  if (R_UNLIKELY (server == NULL)) return;
  if (store != NULL)
    r_trust_store_ref (store);
  if (server->client_trust != NULL)
    r_trust_store_unref (server->client_trust);
  server->client_trust = store;
}

rboolean
r_http_server_set_client_min_rsa_bits (RHttpServer * server, ruint bits)
{
  if (R_UNLIKELY (server == NULL)) return FALSE;
  if (R_UNLIKELY (bits < R_TLS_MIN_RSA_BITS_LOWEST)) return FALSE;

  server->client_min_rsa_bits = bits;
  return TRUE;
}

ruint
r_http_server_get_client_min_rsa_bits (RHttpServer * server)
{
  return server != NULL ? server->client_min_rsa_bits : 0;
}

rboolean
r_http_server_add_vhost (RHttpServer * server, const rchar * host,
    RCryptoCert * cert, RCryptoKey * privkey)
{
  RHttpVhost * v;

  if (R_UNLIKELY (server == NULL || host == NULL || *host == '\0')) return FALSE;
  if (R_UNLIKELY (cert == NULL || privkey == NULL)) {
    R_LOG_ERROR ("%p: add_vhost needs a cert and key", server);
    return FALSE;
  }
  if (R_UNLIKELY (r_http_server_vhost_find (server, host) != NULL)) {
    R_LOG_ERROR ("%p: vhost '%s' already added", server, host);
    return FALSE;
  }

  if (server->vhosts == NULL && (server->vhosts = r_ptr_array_new ()) == NULL)
    return FALSE;
  if ((v = r_mem_new0 (RHttpVhost)) == NULL)
    return FALSE;
  if ((v->host = r_strdup (host)) == NULL) {
    r_free (v);
    return FALSE;
  }
  v->cert = r_crypto_cert_ref (cert);
  v->privkey = r_crypto_key_ref (privkey);
  /* has_* flags default FALSE (r_mem_new0): the vhost inherits the whole-server
   * client-cert policy until a per-vhost setter overrides it. */

  if (R_UNLIKELY (r_ptr_array_add (server->vhosts, v, r_http_vhost_free) == R_PTR_ARRAY_INVALID_IDX)) {
    r_http_vhost_free (v);
    return FALSE;
  }
  return TRUE;
}

rboolean
r_http_server_set_vhost_client_cert_mode (RHttpServer * server,
    const rchar * host, RTLSClientCertMode mode)
{
  RHttpVhost * v;

  if (R_UNLIKELY (server == NULL)) return FALSE;
  if ((v = r_http_server_vhost_find (server, host)) == NULL)
    return FALSE;
  v->client_cert_mode = mode;
  v->has_client_cert_mode = TRUE;
  return TRUE;
}

rboolean
r_http_server_set_vhost_client_trust_store (RHttpServer * server,
    const rchar * host, RTrustStore * store)
{
  RHttpVhost * v;

  if (R_UNLIKELY (server == NULL)) return FALSE;
  if ((v = r_http_server_vhost_find (server, host)) == NULL)
    return FALSE;
  if (store != NULL)
    r_trust_store_ref (store);
  if (v->client_trust != NULL)
    r_trust_store_unref (v->client_trust);
  v->client_trust = store;
  v->has_client_trust = TRUE;
  return TRUE;
}

rboolean
r_http_server_set_vhost_client_min_rsa_bits (RHttpServer * server,
    const rchar * host, ruint bits)
{
  RHttpVhost * v;

  if (R_UNLIKELY (server == NULL)) return FALSE;
  if (R_UNLIKELY (bits < R_TLS_MIN_RSA_BITS_LOWEST)) return FALSE;
  if ((v = r_http_server_vhost_find (server, host)) == NULL)
    return FALSE;
  v->client_min_rsa_bits = bits;
  return TRUE;
}

rboolean
r_http_server_set_vhost_cipher_suites (RHttpServer * server, const rchar * host,
    const RTLSCipherSuite * suites, rsize count)
{
  RHttpVhost * v;
  RTLSCipherSuite * copy = NULL;

  if (R_UNLIKELY (server == NULL)) return FALSE;
  if ((v = r_http_server_vhost_find (server, host)) == NULL)
    return FALSE;
  if (suites != NULL && count > 0 &&
      (copy = r_memdup (suites, count * sizeof (RTLSCipherSuite))) == NULL)
    return FALSE;

  r_free (v->ciphers);
  v->ciphers = copy;
  v->cipher_count = (copy != NULL) ? count : 0;
  return TRUE;
}

RSocketAddress *
r_http_server_get_local_address (RHttpServer * server)
{
  if (R_UNLIKELY (server == NULL) || r_ptr_array_size (server->listen) == 0)
    return NULL;

  return r_ev_tcp_get_local_address (r_ptr_array_get (server->listen, 0));
}

static void
r_http_server_stop_ctx_free (RHttpServerStopCtx * ctx)
{
  RHttpServer * server = ctx->server;
  RHttpServerStop func = ctx->func;
  RDestroyNotify notify = ctx->notify;
  rpointer data = ctx->data;

  if (server->stop == NULL)
    server->stop = ctx;
  else
    r_free (ctx);

  if (func != NULL)
    func (data, server);
  if (notify != NULL)
    notify (data);
  r_http_server_unref (server);
}

static void
r_http_server_tcp_close (rpointer data, rpointer user)
{
  REvTCP * tcp = data;
  RHttpServerStopCtx * ctx = user;

  R_LOG_DEBUG ("%p: Close TCP socket "R_EV_IO_FORMAT,
      ctx->server, R_EV_IO_ARGS (tcp));

  /* This looks wierd, and yes, no close callback,
   * but rather use ref counting of the ctx object */
  r_ev_tcp_abort (tcp, NULL, r_ref_ref (ctx), r_ref_unref);
}

static void
r_http_server_close_client_ctx (rpointer data, rpointer user)
{
  RHttpClientCtx * cli = data;
  RHttpServerStopCtx * ctx = user;
  R_LOG_DEBUG ("%p: Force close client socket "R_EV_IO_FORMAT,
      ctx->server, R_EV_IO_ARGS (cli->evtcp));
  cli->state = R_HTTP_CLIENT_CTX_CLOSING;
  r_http_client_ctx_stop_timer (cli);
  /* Close only; the array removal (and the context's last unref) is done by
   * the r_ptr_array_remove_all_full walk that invoked this. Calling
   * r_http_client_ctx_close here would remove the entry mid-walk and drop the
   * reference twice. A forced stop aborts -- it must not block on a slow or
   * stalled peer the way a graceful flush could. */
  cli->dropped = TRUE;
  r_tls_server_close (cli->tls);
  r_ev_tcp_abort (cli->evtcp, NULL, r_ref_ref (ctx), r_ref_unref);
}

rsize
r_http_server_stop (RHttpServer * server, RHttpServerStop func,
    rpointer data, RDestroyNotify notify)
{
  RHttpServerStopCtx * ctx;
  rsize ret;

  if ((ctx = server->stop) != NULL) {
    server->stop = NULL;
  } else if ((ctx = r_mem_new (RHttpServerStopCtx)) == NULL) {
    if (notify != NULL)
      notify (data);
    return 0;
  }

  r_ref_init (ctx, r_http_server_stop_ctx_free);
  ctx->server = r_http_server_ref (server);
  ctx->func = func;
  ctx->data = data;
  ctx->notify = notify;

  r_ptr_array_remove_all_full (server->listen, r_http_server_tcp_close, ctx);
  ret = r_ptr_array_remove_all_full (server->clients, r_http_server_close_client_ctx, ctx);
  r_ref_unref (ctx);

  R_LOG_INFO ("%p: Close %"RSIZE_FMT" client connections", server, ret);
  return ret;
}

