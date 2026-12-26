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
#include "rsocket-private.h"
#include "../rlib-private.h"
#include "../ev/rev-private.h"
#include "proto/rhttp-private.h"
#include "rnet-private.h"
#include <rlib/net/rhttpclient.h>

#include <rlib/ev/revtcp.h>
#include <rlib/ev/revresolve.h>

#include <rlib/net/rsocket.h>
#include <rlib/net/rtlsclient.h>
#include <rlib/crypto/rtruststore.h>
#include <rlib/crypto/rx509.h>
#include <rlib/concurrency/rthreads.h>
#include <rlib/data/rptrarray.h>

#include <rlib/rrand.h>
#include <rlib/ruri.h>
#include <rlib/rmem.h>
#include <rlib/rstr.h>
#include <rlib/rtime.h>

/* Cap unparsed response-header bytes so a peer that never sends the
 * terminating CRLFCRLF can't grow the input buffer without bound. */
#define R_HTTP_CLIENT_MAX_HEADER  (64 * 1024)

/* Default idle-connection timeout before a pooled connection is evicted. */
#define R_HTTP_CLIENT_IDLE_TIMEOUT  (60 * R_SECOND)
/* Default time for a request, until all of its response is there. */
#define R_HTTP_CLIENT_REQUEST_TIMEOUT (300 * R_SECOND)

typedef struct RHttpClientConn RHttpClientConn;
typedef struct RHttpClientReqCtx RHttpClientReqCtx;

struct RHttpClient {
  RRef ref;

  REvLoop * loop;
  REvLoopEnd loop_end;  /* known to the loop while there are requests */
  RPtrArray * reqs;     /* in-flight request contexts */
  RPtrArray * idle;     /* idle RHttpClientConn, scanned by destination addr */
  rboolean keepalive;
  RClockTimeDiff idle_timeout;
  RClockTimeDiff request_timeout;
  RPrng * prng;         /* lazily created on the first HTTPS request */
  RTrustStore * trust;  /* anchors/pins for HTTPS server verification */
  rboolean insecure;    /* skip certificate verification (opt-in) */
  ruint min_rsa_bits;   /* shortest RSA key taken in a server certificate */
  RCryptoCert * cert;   /* for servers that ask for one, or NULL */
  RCryptoKey * privkey;
  ruint policy;         /* counts the changes of the five above */
};

struct RHttpClientReqCtx {
  RRef ref;
  RHttpClient * client;     /* NULL once it is finished and the caller knows */
  RHttpClientConn * conn;   /* serving connection; holds a ref while in use */

  RHttpRequest * req;
  RBuffer * inbuf;

  RHttpResponse * res;
  rssize bodysize;
  RHttpChunkDecoder chunks;
  RHttpBodyParseType bodytype;

  RHttpClientResponseFunc cb;
  rpointer data;
  RDestroyNotify notify;

  RClockEntry * timer;    /* set until it is finished, if there is a limit */
  RSocketAddress * dest;  /* connect target; keys reuse and drives the retry */
  rchar * host;           /* of the request's URI, or NULL; keys reuse with TLS */
  rboolean tls;           /* HTTPS: terminate the connection with TLS */
  rboolean reused;        /* running on a pooled connection */
  rboolean retried;       /* a stale-connection retry has already happened */
  rboolean sent;          /* the server may have the request */
  rboolean answered;      /* the server has sent something for it */
  rboolean canceled;      /* to be finished by r_http_client_cancel */
  rboolean finished;
};

/* A client connection. It owns the socket and keeps its recv watch armed for
 * its whole life, so reuse needs no re-arming. While serving a request conn->req
 * is set; when idle it is NULL and the connection sits in client->idle awaiting
 * reuse, watched only so a peer close evicts it. */
struct RHttpClientConn {
  RRef ref;
  RHttpClient * client;       /* borrowed; NULL if it went while we were idle */
  REvLoop * loop;
  REvTCP * evtcp;
  RTLSClient * tls;           /* per-connection TLS engine; NULL for plaintext */
  RSocketAddress * addr;      /* destination key */
  rchar * host;               /* whose certificate it checked, or NULL */
  ruint policy;               /* that of the client when it was made */
  RHttpClientReqCtx * req;    /* current request, or NULL when idle */
  RClockEntry * timer;        /* idle-eviction timer, set only when idle */
  RCBList * close_link;       /* so that a deferred close can't fail */
  rboolean recving;           /* recv watch armed */
  rboolean closing;
  rboolean dropped;           /* being freed while open */
};

#define r_http_client_conn_ref   r_ref_ref
#define r_http_client_conn_unref r_ref_unref

#define R_LOG_CAT_DEFAULT &httpclicat
R_LOG_CATEGORY_DEFINE_STATIC (httpclicat, "httpclient", "RLib HTTP client",
    R_CLR_FG_WHITE | R_CLR_BG_BLUE | R_CLR_FMT_BOLD);

void
r_http_client_init (void)
{
  r_log_category_register (&httpclicat);
}


/* Forward declarations (the request and connection flows are mutually
 * recursive: connect -> send -> recv -> complete, with reuse and retry). */
static void r_http_client_req_complete (RHttpClientReqCtx * ctx,
    RHttpClientResult result, rboolean defer);
static void r_http_client_req_fail (RHttpClientReqCtx * ctx,
    RHttpClientResult result, rboolean defer);
static void r_http_client_req_connect (RHttpClientReqCtx * ctx, rboolean defer);
static void r_http_client_req_send (RHttpClientReqCtx * ctx, rboolean defer);
static void r_http_client_conn_evict (RHttpClientConn * conn);
static void r_http_client_loop_ended (rpointer data);


static void
r_http_client_req_ctx_free (RHttpClientReqCtx * ctx)
{
  if (ctx->notify != NULL)
    ctx->notify (ctx->data);
  if (ctx->res != NULL)
    r_http_response_unref (ctx->res);
  if (ctx->inbuf != NULL)
    r_buffer_unref (ctx->inbuf);
  r_http_chunk_decoder_clear (&ctx->chunks);
  if (ctx->req != NULL)
    r_http_request_unref (ctx->req);
  /* Normally cleared at completion; only set here on an abnormal teardown
   * (e.g. the loop torn down mid-connect). Detach and drop our connection ref
   * (conn_free closes the socket). */
  if (ctx->conn != NULL) {
    ctx->conn->req = NULL;
    r_http_client_conn_unref (ctx->conn);
  }
  if (ctx->dest != NULL)
    r_socket_address_unref (ctx->dest);
  r_free (ctx->host);

  if (ctx->client != NULL)
    r_http_client_unref (ctx->client);
  r_free (ctx);
}

/* --- connection lifecycle ------------------------------------------------- */

static void
r_http_client_conn_free (RHttpClientConn * conn)
{
  if (conn->timer != NULL)
    r_ev_loop_cancel_timer (conn->loop, conn->timer);
  if (conn->evtcp != NULL) {
    /* When closed via conn_close the close is already done/scheduled
     * (closing == TRUE); otherwise (pool torn down with the client) close it
     * here, synchronously -- we are not inside an io callback. */
    if (!conn->closing) {
      conn->dropped = TRUE;
      r_tls_client_close (conn->tls);
      r_ev_tcp_abort (conn->evtcp, NULL, NULL, NULL);
    }
    r_ev_tcp_unref (conn->evtcp);
  }
  if (conn->tls != NULL)
    r_tls_client_unref (conn->tls);
  if (conn->addr != NULL)
    r_socket_address_unref (conn->addr);
  if (conn->close_link != NULL)
    r_cblist_free1 (conn->close_link);
  r_free (conn->host);
  r_ev_loop_unref (conn->loop);
  r_free (conn);
}

static void
r_http_client_conn_do_abort (rpointer data, REvLoop * loop)
{
  RHttpClientConn * conn = data;
  (void) loop;

  r_ev_tcp_abort (conn->evtcp, NULL, NULL, NULL);
}

/* The loop sends what is queued before it gets to the callback added here, and does
 * not wait for a server that no longer reads. */
static void
r_http_client_conn_do_close (rpointer data, REvLoop * loop)
{
  RHttpClientConn * conn = data;

  /* A session that failed can't be closed, but its alert is still to be sent. */
  r_tls_client_close (conn->tls);
  if (conn->tls != NULL) {
    if (r_ev_loop_add_callback (loop, FALSE, r_http_client_conn_do_abort,
          r_http_client_conn_ref (conn), r_http_client_conn_unref))
      return;
    r_http_client_conn_unref (conn);
  }
  r_http_client_conn_do_abort (conn, loop);
}

/* Close conn's socket. Idempotent. @defer is TRUE when called from inside one
 * of the socket's own callbacks, where closing synchronously would free the
 * io-watch the loop is still iterating. Does not touch refs or pool membership. */
static void
r_http_client_conn_close (RHttpClientConn * conn, rboolean defer)
{
  if (conn->closing)
    return;
  conn->closing = TRUE;

  if (conn->timer != NULL) {
    r_ev_loop_cancel_timer (conn->loop, conn->timer);
    conn->timer = NULL;
  }
  if (conn->evtcp != NULL) {
    if (defer && !r_ev_loop_has_ended (conn->loop))
      r_ev_loop_add_link_after (conn->loop, &conn->close_link,
          (RFunc)r_http_client_conn_do_close, r_http_client_conn_ref (conn),
          r_http_client_conn_unref, conn->loop, NULL);
    else
      r_ev_tcp_abort (conn->evtcp, NULL, NULL, NULL);
  }
}

/* Drop an idle connection from the pool and close it (deferred -- this runs
 * from the idle recv/error/timer callbacks). Idempotent. */
static void
r_http_client_conn_evict (RHttpClientConn * conn)
{
  if (conn->closing)
    return;

  /* Hold a ref across the pool removal, which drops the array's ref. */
  r_http_client_conn_ref (conn);
  r_http_client_conn_close (conn, TRUE);
  if (conn->client != NULL)
    r_ptr_array_remove_first_fast (conn->client->idle, conn);
  r_http_client_conn_unref (conn);
}

static void
r_http_client_conn_idle_timeout (rpointer data, REvLoop * loop)
{
  RHttpClientConn * conn = data;
  (void) loop;

  conn->timer = NULL;   /* the entry fired; evict must not cancel it */
  R_LOG_TRACE ("%p: idle connection %p timed out", conn->client, conn);
  r_http_client_conn_evict (conn);
}

/* Receive on a connection. Routed to the current request, or -- when the
 * connection is idle in the pool -- treated as a peer close that evicts it. */
static void r_http_client_req_recv_data (RHttpClientReqCtx * ctx, RBuffer * buf);

/* Route one plaintext/decrypted chunk (or EOS, @buf == NULL) to the current
 * request, or -- on a parked connection the peer is done with -- evict it. */
static void
r_http_client_conn_deliver (RHttpClientConn * conn, RBuffer * buf)
{
  if (conn->req == NULL || conn->req->finished) {
    r_http_client_conn_evict (conn);
    return;
  }
  r_http_client_req_recv_data (conn->req, buf);
}

static void
r_http_client_conn_recv (rpointer data, RBuffer * buf, REvTCP * evtcp)
{
  RHttpClientConn * conn = data;
  (void) evtcp;

  /* Nobody waits for it, and the client may be gone. */
  if (conn->closing)
    return;

  if (conn->tls != NULL) {
    if (buf == NULL) {
      /* Anybody on the way can end the TCP stream. Only a close_notify is the end of
       * what the server sent, and a body that runs up to there may have been cut off
       * without it (RFC 9112 9.8). */
      if (conn->req != NULL)
        r_http_client_req_fail (conn->req, R_HTTP_CLIENT_RECV_FAILED, TRUE);
      else
        r_http_client_conn_evict (conn);
      return;
    }
    /* Ciphertext: incoming_data synchronously fires appdata (-> parser) and may
     * tear the connection down via the error/closed callbacks; hold a reference
     * so the conn survives the chain. */
    r_http_client_conn_ref (conn);
    r_tls_client_incoming_data (conn->tls, buf);
    r_http_client_conn_unref (conn);
  } else {
    r_http_client_conn_deliver (conn, buf);
  }
}

static void
r_http_client_conn_error (rpointer data, REvTCP * evtcp, RSocketStatus error)
{
  RHttpClientConn * conn = data;
  (void) evtcp;

  R_LOG_DEBUG ("%p: connection %p socket error (%d)", conn->client, conn,
      (int) error);
  if (conn->req == NULL)
    r_http_client_conn_evict (conn);
  else
    r_http_client_req_fail (conn->req, R_HTTP_CLIENT_RECV_FAILED, TRUE);
}

static void
r_http_client_conn_connected (rpointer data, REvTCP * evtcp, int status)
{
  RHttpClientConn * conn = data;
  (void) evtcp;

  if (conn->req == NULL)        /* request gone (e.g. torn down); drop conn */
    return;
  if (status != 0) {
    R_LOG_DEBUG ("%p: request %p connect failed (%d)", conn->client, conn->req,
        status);
    r_http_client_req_fail (conn->req, R_HTTP_CLIENT_CONNECT_FAILED, TRUE);
    return;
  }

  if (conn->tls != NULL) {
    /* Arm recv before the handshake so the server's records are received, then
     * drive the ClientHello; the request is sent once handshake_done fires. */
    if (!conn->recving) {
      if (!r_ev_tcp_recv_start (conn->evtcp, NULL, r_http_client_conn_recv,
              conn, NULL)) {
        r_http_client_req_fail (conn->req, R_HTTP_CLIENT_RECV_FAILED, TRUE);
        return;
      }
      conn->recving = TRUE;
    }
    if (r_tls_client_start (conn->tls, conn->client->loop, conn->client->prng,
            R_TLS_VERSION_TLS_1_3) != R_TLS_ERROR_OK) {
      r_http_client_req_fail (conn->req, R_HTTP_CLIENT_TLS_FAILED, TRUE);
      return;
    }
    return;
  }

  r_http_client_req_send (conn->req, TRUE);
}

/* --- TLS termination (HTTPS) ---------------------------------------------
 * A per-connection RTLSClient filters the socket: ciphertext recv ->
 * incoming_data -> appdata (decrypted) -> the existing response parser; the
 * serialized request -> send_appdata -> out -> socket send. The callback
 * userdata is the RHttpClientConn (a back-pointer; the conn owns the
 * RTLSClient, hence the NULL destroy-notify on r_tls_client_new). */

static rboolean
r_http_client_tls_out (rpointer data, RBuffer * buf, rpointer session)
{
  RHttpClientConn * conn = data;
  (void) session;

  if (conn->dropped) {
    /* The loop may never run again. What a full socket doesn't take is lost. */
    RMemMapInfo info = R_MEM_MAP_INFO_INIT;
    rsize sent;

    if (r_buffer_map (buf, &info, R_MEM_MAP_READ)) {
      r_socket_send (r_ev_tcp_get_socket (conn->evtcp), info.data, info.size, &sent);
      r_buffer_unmap (buf, &info);
    }
    return TRUE;
  }

  /* Borrowed buffer: the send path queues its own reference. */
  return r_ev_tcp_send_and_forget (conn->evtcp, buf);
}

static void
r_http_client_tls_handshake_done (rpointer data, rpointer session)
{
  RHttpClientConn * conn = data;
  (void) session;

  if (conn->req != NULL)
    r_http_client_req_send (conn->req, TRUE);
}

static rboolean
r_http_client_tls_appdata (rpointer data, RBuffer * buf, rpointer session)
{
  RHttpClientConn * conn = data;
  (void) session;

  r_http_client_conn_deliver (conn, buf);
  return TRUE;
}

static void
r_http_client_tls_error (rpointer data, RTLSAlertType alert, rpointer session)
{
  RHttpClientConn * conn = data;
  (void) alert;
  (void) session;

  if (conn->req != NULL)
    r_http_client_req_fail (conn->req, R_HTTP_CLIENT_TLS_FAILED, TRUE);
  else
    r_http_client_conn_evict (conn);
}

static void
r_http_client_tls_closed (rpointer data, rpointer session)
{
  RHttpClientConn * conn = data;
  (void) session;

  r_http_client_conn_deliver (conn, NULL);   /* close_notify == end-of-stream */
}

/* Authenticate the server certificate: the configured trust store must accept
 * the chain for TLS server use, and the leaf must match the request's host.
 * With no trust store the connection fails closed unless the client was put in
 * insecure mode. */
static rboolean
r_http_client_tls_verify (rpointer data, RCryptoCert * const * chain, ruint count)
{
  RHttpClientConn * conn = data;
  RHttpClient * client = conn->client;

  if (client->insecure)
    return TRUE;
  if (client->trust == NULL)
    return FALSE;

  if (r_trust_store_verify (client->trust, chain, count, r_time_get_unix_time (),
        R_X509_EXT_KEY_USAGE_SERVER_AUTH) != R_TRUST_OK)
    return FALSE;

  return conn->host != NULL && r_crypto_x509_cert_verify_host (chain[0], conn->host);
}

static const RTLSCallbacks g__r_http_client_tls_callbacks = {
  NULL,                                  /* preferred_cipher_suites (defaults) */
  r_http_client_tls_handshake_done,      /* handshake_done */
  r_http_client_tls_out,                 /* out */
  r_http_client_tls_appdata,             /* appdata */
  r_http_client_tls_error,               /* error */
  r_http_client_tls_verify,              /* verify_cert */
  r_http_client_tls_closed,              /* closed */
  NULL,                                  /* post_handshake_auth */
};

/* The name the server chooses its certificate by: a DNS name without the dot that
 * may end it, and never an address (RFC 6066 3). */
static void
r_http_client_conn_set_server_name (RHttpClientConn * conn)
{
  RSocketAddress * addr;
  rchar * name;
  rsize len;

  if ((len = r_strlen (conn->host)) == 0 || r_strchr (conn->host, ':') != NULL)
    return;
  if ((addr = r_socket_address_ipv4_new_from_string (conn->host, 0)) != NULL) {
    r_socket_address_unref (addr);
    return;
  }
  if (conn->host[len - 1] == '.')
    len--;
  if ((name = r_strndup (conn->host, len)) != NULL) {
    r_tls_client_set_server_name (conn->tls, name);
    r_free (name);
  }
}

static RHttpClientConn *
r_http_client_conn_new (RHttpClient * client, RSocketAddress * addr,
    const rchar * host, rboolean tls)
{
  RHttpClientConn * conn;

  if ((conn = r_mem_new0 (RHttpClientConn)) == NULL)
    return NULL;
  r_ref_init (conn, r_http_client_conn_free);
  conn->client = client;
  conn->loop = r_ev_loop_ref (client->loop);
  conn->policy = client->policy;
  conn->addr = r_socket_address_ref (addr);
  if ((conn->close_link = r_cblist_alloc (NULL, NULL, NULL)) == NULL ||
      (host != NULL && (conn->host = r_strdup (host)) == NULL)) {
    r_http_client_conn_unref (conn);
    return NULL;
  }
  if ((conn->evtcp = r_ev_tcp_new (r_socket_address_get_family (addr),
          client->loop)) == NULL) {
    r_http_client_conn_unref (conn);
    return NULL;
  }
  /* The request would wait for the server to acknowledge the end of the handshake. */
  r_socket_set_option (r_ev_tcp_get_socket (conn->evtcp), IPPROTO_TCP, TCP_NODELAY, 1);
  if (tls) {
    if ((conn->tls = r_tls_client_new (&g__r_http_client_tls_callbacks,
            conn, NULL)) == NULL) {
      r_http_client_conn_unref (conn);
      return NULL;
    }
    r_tls_client_set_min_rsa_bits (conn->tls, client->min_rsa_bits);
    if (client->cert != NULL)
      r_tls_client_set_cert (conn->tls, client->cert, client->privkey);
    r_http_client_conn_set_server_name (conn);
  }
  r_ev_tcp_set_error_handler (conn->evtcp, r_http_client_conn_error, conn, NULL);
  return conn;
}

/* Take a live pooled connection to @addr out of the pool for reuse, or NULL. With
 * TLS it has to be one for @host: that is whose certificate was checked. The
 * returned connection carries the reference the pool held. */
static RHttpClientConn *
r_http_client_pool_acquire (RHttpClient * client, const RSocketAddress * addr,
    const rchar * host, rboolean tls)
{
  rsize i = 0;

  while (i < r_ptr_array_size (client->idle)) {
    RHttpClientConn * conn = r_ptr_array_get (client->idle, i);

    if (conn->closing || (conn->tls != NULL) != tls ||
        (tls && r_strcasecmp (conn->host, host) != 0) ||
        !r_socket_address_is_equal (conn->addr, addr)) {
      i++;
      continue;
    }
    /* What the server sent meanwhile, such as a 408 for the silence, would be
     * taken for the response to the next request (RFC 9112 9.2). */
    if ((tls && (conn->policy != client->policy || r_tls_client_has_input (conn->tls))) ||
        !r_socket_is_alive (r_ev_tcp_get_socket (conn->evtcp)) ||
        r_ev_tcp_has_input (conn->evtcp)) {
      r_http_client_conn_evict (conn);   /* dead or checked by other rules; re-check this slot */
      continue;
    }

    r_http_client_conn_ref (conn);       /* keep across the pool removal */
    if (conn->timer != NULL) {
      r_ev_loop_cancel_timer (client->loop, conn->timer);
      conn->timer = NULL;
    }
    r_ptr_array_remove_first_fast (client->idle, conn);
    return conn;                         /* ref transfers to the caller */
  }

  return NULL;
}

/* --- request flow --------------------------------------------------------- */

/* TRUE if conn may be parked for reuse after this exchange. */
static rboolean
r_http_client_req_reusable (RHttpClientReqCtx * ctx, RHttpClientConn * conn)
{
  rsize leftover;

  if (!ctx->client->keepalive || conn->closing || conn->evtcp == NULL)
    return FALSE;
  if (ctx->res == NULL ||
      r_http_response_get_status (ctx->res) == R_HTTP_STATUS_SWITCHING_PROTOCOLS)
    return FALSE;
  /* Only self-delimited bodies are poolable (a read-until-close body needs the
   * connection to close). */
  if (ctx->bodytype != R_HTTP_BODY_PARSE_SIZED &&
      ctx->bodytype != R_HTTP_BODY_PARSE_CHUNKED)
    return FALSE;
  /* Both sides must agree to persist. */
  if (!r_http_response_is_keepalive (ctx->res) ||
      !r_http_request_is_keepalive (ctx->req))
    return FALSE;
  /* Unconsumed bytes past the body would corrupt the next response. The body is
   * the leading bodysize bytes of inbuf (SIZED), or already taken off it (CHUNKED). */
  leftover = (ctx->inbuf != NULL ? r_buffer_get_size (ctx->inbuf) : 0) -
      (ctx->bodysize > 0 ? (rsize) ctx->bodysize : 0);
  return leftover == 0;
}

/* Put conn in the pool, which takes the caller's reference. FALSE if there is no memory
 * for that: without its timer it would stay for good. */
static rboolean
r_http_client_conn_park (RHttpClientConn * conn)
{
  RHttpClient * client = conn->client;

  if (client->idle_timeout > 0 &&
      !r_ev_loop_add_callback_later (client->loop, &conn->timer, client->idle_timeout,
        r_http_client_conn_idle_timeout, conn, NULL))
    return FALSE;

  R_LOG_TRACE ("%p: parking idle connection %p", client, conn);
  return r_ptr_array_add (client->idle, conn, r_http_client_conn_unref) != R_PTR_ARRAY_INVALID_IDX;
}

/* Deliver the outcome once, then either park the connection for reuse (on a
 * successful, reusable exchange) or close it, and tear the request down. */
static void
r_http_client_req_complete (RHttpClientReqCtx * ctx, RHttpClientResult result,
    rboolean defer)
{
  RHttpClientConn * conn;

  if (ctx->finished)
    return;
  ctx->finished = TRUE;
  /* What the loop refuses in its last round looks like a connection that failed. */
  if ((result == R_HTTP_CLIENT_CONNECT_FAILED || result == R_HTTP_CLIENT_SEND_FAILED ||
        result == R_HTTP_CLIENT_RECV_FAILED) && r_ev_loop_is_stopping (ctx->client->loop))
    result = R_HTTP_CLIENT_CANCELED;
  if (ctx->timer != NULL) {
    r_ev_loop_cancel_timer (ctx->client->loop, ctx->timer);
    ctx->timer = NULL;
  }

  /* Keep ctx alive across the callback and the array removal below. */
  r_ref_ref (ctx);

  R_LOG_TRACE ("%p: request %p finished (%d)", ctx->client, ctx, (int) result);
  if (ctx->cb != NULL)
    ctx->cb (ctx->data, result == R_HTTP_CLIENT_OK ? ctx->res : NULL,
        result, ctx->client);

  /* Detach the connection (a safe pointer flip -- the recv watch stays armed)
   * and decide its fate. conn is NULL if the request failed before connecting. */
  conn = ctx->conn;
  ctx->conn = NULL;
  if (conn != NULL) {
    conn->req = NULL;
    if (result != R_HTTP_CLIENT_OK || !r_http_client_req_reusable (ctx, conn) ||
        !r_http_client_conn_park (conn)) {
      r_http_client_conn_close (conn, defer);
      r_http_client_conn_unref (conn);
    }
  }

  r_ptr_array_remove_first_fast (ctx->client->reqs, ctx);
  if (r_ptr_array_size (ctx->client->reqs) == 0)
    r_ev_loop_remove_end (ctx->client->loop, &ctx->client->loop_end);
  if (ctx->notify != NULL)
    ctx->notify (ctx->data);
  ctx->notify = NULL;
  /* A name that is still being resolved keeps ctx a while longer. It would keep the loop
   * too with the client, and nobody may run that again to hear of the name. */
  r_http_client_unref (ctx->client);
  ctx->client = NULL;
  r_ref_unref (ctx);
}

/* Whatever it is that the request waits for. Not one to send again: the time is up for
 * that, too. */
static void
r_http_client_req_timeout (rpointer data, REvLoop * loop)
{
  RHttpClientReqCtx * ctx = data;
  (void) loop;

  ctx->timer = NULL;
  R_LOG_DEBUG ("%p: request %p timed out", ctx->client, ctx);
  r_http_client_req_complete (ctx, R_HTTP_CLIENT_TIMEOUT, TRUE);
}

/* Let go of a request that isn't started, and leave its data with the caller. */
static void
r_http_client_req_drop (RHttpClientReqCtx * ctx)
{
  ctx->cb = NULL;
  ctx->notify = NULL;
  r_ref_unref (ctx);
}

/* From here on the array owns ctx, and every outcome is delivered via its cb. FALSE if
 * there is no memory for that or the loop is stopped, and then ctx is gone. */
static rboolean
r_http_client_req_begin (RHttpClientReqCtx * ctx)
{
  RHttpClient * client = ctx->client;

  if (r_ev_loop_is_stopping (client->loop)) {
    r_http_client_req_drop (ctx);
    return FALSE;
  }
  if (client->request_timeout > 0 &&
      !r_ev_loop_add_callback_later (client->loop, &ctx->timer, client->request_timeout,
        r_http_client_req_timeout, ctx, NULL)) {
    r_http_client_req_drop (ctx);
    return FALSE;
  }
  if (r_ptr_array_add (client->reqs, ctx, r_ref_unref) == R_PTR_ARRAY_INVALID_IDX) {
    if (ctx->timer != NULL)
      r_ev_loop_cancel_timer (client->loop, ctx->timer);
    r_http_client_req_drop (ctx);
    return FALSE;
  }
  if (r_ptr_array_size (client->reqs) == 1)
    r_ev_loop_add_end (client->loop, &client->loop_end, r_http_client_loop_ended, client);

  return TRUE;
}

/* Send the request again on a fresh connection, once, if it was on a pooled one. */
static rboolean
r_http_client_req_retry (RHttpClientReqCtx * ctx, rboolean defer)
{
  RHttpClientConn * conn = ctx->conn;

  if (!ctx->reused || ctx->retried)
    return FALSE;

  ctx->retried = TRUE;
  ctx->reused = ctx->sent = ctx->answered = FALSE;
  ctx->conn = NULL;
  if (conn != NULL) {
    conn->req = NULL;
    r_http_client_conn_close (conn, defer);
    r_http_client_conn_unref (conn);
  }
  if (ctx->inbuf != NULL) {
    r_buffer_unref (ctx->inbuf);
    ctx->inbuf = NULL;
  }
  if (ctx->res != NULL) {
    r_http_response_unref (ctx->res);
    ctx->res = NULL;
  }
  R_LOG_DEBUG ("%p: request %p retrying on a fresh connection", ctx->client, ctx);
  r_http_client_req_connect (ctx, defer);
  return TRUE;
}

/* TRUE if it makes no difference to the server that it gets the request twice
 * (RFC 9110 9.2.2). */
static rboolean
r_http_client_req_is_idempotent (RHttpClientReqCtx * ctx)
{
  switch (r_http_request_get_method (ctx->req)) {
    case R_HTTP_METHOD_GET:
    case R_HTTP_METHOD_HEAD:
    case R_HTTP_METHOD_PUT:
    case R_HTTP_METHOD_DELETE:
    case R_HTTP_METHOD_OPTIONS:
    case R_HTTP_METHOD_TRACE:
      return TRUE;
    default:
      return FALSE;
  }
}

/* Deliver a failure. A pooled connection that the server has closed in the meantime
 * is one that the caller doesn't need to know of, but it can't be told from a server
 * that failed while it handled the request. */
static void
r_http_client_req_fail (RHttpClientReqCtx * ctx, RHttpClientResult result,
    rboolean defer)
{
  if (ctx->finished)
    return;

  if (!ctx->answered && (!ctx->sent || r_http_client_req_is_idempotent (ctx)) &&
      r_http_client_req_retry (ctx, defer))
    return;

  r_http_client_req_complete (ctx, result, defer);
}

static void
r_http_client_req_recv_data (RHttpClientReqCtx * ctx, RBuffer * buf)
{
  if (buf == NULL) {
    /* End-of-stream: a CLOSE-framed body ends here; anything else mid-body is a
     * truncated response (and, on a reused connection with nothing received
     * yet, a candidate for the stale-connection retry). */
    if (ctx->res != NULL && ctx->bodytype == R_HTTP_BODY_PARSE_CLOSE) {
      if (ctx->inbuf != NULL)
        r_http_response_set_body_buffer (ctx->res, ctx->inbuf);
      r_http_client_req_complete (ctx, R_HTTP_CLIENT_OK, TRUE);
    } else {
      r_http_client_req_fail (ctx, R_HTTP_CLIENT_RECV_FAILED, TRUE);
    }
    return;
  }

  ctx->answered = TRUE;
  if (ctx->inbuf == NULL) {
    ctx->inbuf = r_buffer_ref (buf);
  } else if (!r_buffer_append_mem_from_buffer (ctx->inbuf, buf)) {
    r_http_client_req_complete (ctx, R_HTTP_CLIENT_RECV_FAILED, TRUE);
    return;
  }

  /* Parse the status line + headers once enough bytes have arrived. */
  while (ctx->res == NULL) {
    RHttpError err;
    RHttpStatus status;
    RBuffer * remainder = NULL;

    ctx->res = r_http_response_new_from_buffer (ctx->req, ctx->inbuf, &err, &remainder);
    if (ctx->res == NULL) {
      /* On R_HTTP_BUF_TOO_SMALL wait for more header bytes. */
      if (err != R_HTTP_BUF_TOO_SMALL || r_buffer_get_size (ctx->inbuf) > R_HTTP_CLIENT_MAX_HEADER)
        r_http_client_req_complete (ctx, R_HTTP_CLIENT_PARSE_FAILED, TRUE);
      return;
    }

    r_buffer_unref (ctx->inbuf);
    ctx->inbuf = remainder;

    /* An interim response comes before the one that the request gets, any number of
     * times (RFC 9110 15.2). After a 101 it isn't HTTP any more. */
    status = r_http_response_get_status (ctx->res);
    if (status < R_HTTP_STATUS_OK && status != R_HTTP_STATUS_SWITCHING_PROTOCOLS) {
      R_LOG_TRACE ("%p: request %p interim response %d", ctx->client, ctx, (int) status);
      r_http_response_unref (ctx->res);
      ctx->res = NULL;
      if (ctx->inbuf == NULL)
        return;
      continue;
    }

    /* The server gave up on the idle connection before the request got there, so
     * any request can be repeated (RFC 9110 15.5.9). */
    if (status == R_HTTP_STATUS_REQUEST_TIMEOUT && r_http_client_req_retry (ctx, TRUE))
      return;

    ctx->bodysize = r_http_response_calc_body_size (ctx->res, &ctx->bodytype);
  }

  /* Headers parsed; collect the body per its framing. */
  switch (ctx->bodytype) {
    case R_HTTP_BODY_PARSE_SIZED:
      if (ctx->bodysize <= 0) {
        r_http_client_req_complete (ctx, R_HTTP_CLIENT_OK, TRUE);
      } else if (ctx->inbuf != NULL &&
          r_buffer_get_size (ctx->inbuf) >= (rsize) ctx->bodysize) {
        RBuffer * body = r_buffer_view (ctx->inbuf, 0, (rsize) ctx->bodysize);
        if (R_UNLIKELY (body == NULL)) {
          r_http_client_req_complete (ctx, R_HTTP_CLIENT_RECV_FAILED, TRUE);
          return;
        }
        r_http_response_set_body_buffer (ctx->res, body);
        r_buffer_unref (body);
        r_http_client_req_complete (ctx, R_HTTP_CLIENT_OK, TRUE);
      }
      /* else wait for more body bytes */
      break;
    case R_HTTP_BODY_PARSE_CLOSE:
      /* Body runs until the connection closes; handled on end-of-stream. */
      break;
    case R_HTTP_BODY_PARSE_CHUNKED: {
      RBuffer * body = NULL;
      RHttpError err = r_http_chunk_decoder_feed (&ctx->chunks, &ctx->inbuf);
      if (err == R_HTTP_OK && (body = r_http_chunk_decoder_finish (&ctx->chunks)) == NULL)
        err = R_HTTP_OOM;
      if (err == R_HTTP_OK) {
        r_http_response_set_body_buffer (ctx->res, body);
        r_buffer_unref (body);
        r_http_client_req_complete (ctx, R_HTTP_CLIENT_OK, TRUE);
      } else if (err != R_HTTP_BUF_TOO_SMALL) {
        r_http_client_req_complete (ctx, R_HTTP_CLIENT_PARSE_FAILED, TRUE);
      }
      /* else wait for more chunk bytes */
      break;
    }
    default:
      /* Tunnel framing (after CONNECT) isn't implemented, and with an invalid
       * one there is no telling what is the body. */
      R_LOG_DEBUG ("%p: request %p unsupported body framing %d",
          ctx->client, ctx, (int) ctx->bodytype);
      r_http_client_req_complete (ctx, R_HTTP_CLIENT_PARSE_FAILED, TRUE);
      break;
  }
}

/* Serialize and send the request on ctx's connection, arming its recv watch
 * once. Used by both a fresh connect and a reused pooled connection. */
static void
r_http_client_req_send (RHttpClientReqCtx * ctx, rboolean defer)
{
  RHttpClientConn * conn = ctx->conn;
  RBuffer * buf;

  /* Advertise keep-alive so the peer persists the connection (our server, and
   * RFC 7230 strictly, treat 1.1 as persistent, but an explicit header is the
   * interoperable signal). Idempotent across a retry's re-send. */
  if (ctx->client->keepalive &&
      !r_http_request_has_header (ctx->req, "Connection", -1))
    r_http_request_add_header (ctx->req, "Connection", -1, "keep-alive", -1);

  if ((buf = r_http_msg_get_buffer ((RHttpMsg *) ctx->req)) == NULL) {
    r_http_client_req_fail (ctx, R_HTTP_CLIENT_SEND_FAILED, defer);
    return;
  }
  if (conn->tls != NULL)
    ctx->sent = r_tls_client_send_appdata (conn->tls, buf);   /* encrypt -> out -> socket */
  else
    ctx->sent = r_ev_tcp_send_and_forget (conn->evtcp, buf);
  r_buffer_unref (buf);
  if (!ctx->sent) {
    r_http_client_req_fail (ctx, R_HTTP_CLIENT_SEND_FAILED, defer);
    return;
  }

  /* The recv watch is bound to the connection for its whole life; a reused
   * connection already has it armed. */
  if (!conn->recving) {
    if (!r_ev_tcp_recv_start (conn->evtcp, NULL, r_http_client_conn_recv,
            conn, NULL)) {
      r_http_client_req_fail (ctx, R_HTTP_CLIENT_RECV_FAILED, defer);
      return;
    }
    conn->recving = TRUE;
  }
}

/* Open a fresh connection to ctx->dest and send once connected. */
static void
r_http_client_req_connect (RHttpClientReqCtx * ctx, rboolean defer)
{
  RHttpClientConn * conn;

  ctx->reused = FALSE;
  /* The TLS handshake draws randomness from a lazily created, client-owned PRNG. */
  if (ctx->tls && ctx->client->prng == NULL &&
      (ctx->client->prng = r_prng_new_crypto ()) == NULL) {
    r_http_client_req_complete (ctx, R_HTTP_CLIENT_TLS_FAILED, defer);
    return;
  }
  if ((conn = r_http_client_conn_new (ctx->client, ctx->dest, ctx->host,
          ctx->tls)) == NULL) {
    r_http_client_req_complete (ctx, R_HTTP_CLIENT_CONNECT_FAILED, defer);
    return;
  }
  ctx->conn = conn;     /* ctx owns the new connection's reference */
  conn->req = ctx;
  if (r_ev_tcp_connect (conn->evtcp, ctx->dest,
        r_http_client_conn_connected, conn, NULL) < R_SOCKET_OK)
    r_http_client_req_complete (ctx, R_HTTP_CLIENT_CONNECT_FAILED, defer);
}

/* Reuse a pooled connection to ctx->dest if one is idle, else connect fresh. */
static void
r_http_client_req_dispatch (RHttpClientReqCtx * ctx, rboolean defer)
{
  RHttpClientConn * conn = r_http_client_pool_acquire (ctx->client, ctx->dest,
      ctx->host, ctx->tls);

  if (conn != NULL) {
    ctx->conn = conn;   /* acquire transferred the pool's reference to us */
    ctx->reused = TRUE;
    conn->req = ctx;
    R_LOG_TRACE ("%p: request %p reusing pooled connection %p", ctx->client,
        ctx, conn);
    r_http_client_req_send (ctx, defer);
    return;
  }

  r_http_client_req_connect (ctx, defer);
}

static RHttpClientReqCtx *
r_http_client_req_ctx_new (RHttpClient * client, RHttpRequest * req,
    RHttpClientResponseFunc cb, rpointer data, RDestroyNotify notify)
{
  RHttpClientReqCtx * ctx;
  RUri * uri;
  rsize size;

  if ((ctx = r_mem_new0 (RHttpClientReqCtx)) == NULL)
    return NULL;
  r_ref_init (ctx, r_http_client_req_ctx_free);
  ctx->client = r_http_client_ref (client);
  ctx->req = r_http_request_ref (req);
  if ((uri = r_http_request_get_uri (req)) != NULL) {
    /* It is what the certificate is checked for, and what is pooled under. */
    if ((ctx->host = r_uri_get_hostname (uri)) == NULL && r_uri_get_hostname_ptr (uri, &size) != NULL) {
      r_uri_unref (uri);
      r_ref_unref (ctx);
      return NULL;
    }
    r_uri_unref (uri);
  }
  ctx->bodytype = R_HTTP_BODY_PARSE_SIZED;
  ctx->cb = cb;
  ctx->data = data;
  ctx->notify = notify;
  return ctx;
}

/* TRUE if the request URI's scheme is https (selects TLS termination). */
static rboolean
r_http_request_uri_is_https (RHttpRequest * req)
{
  RUri * uri;
  rboolean tls = FALSE;

  if ((uri = r_http_request_get_uri (req)) != NULL) {
    tls = r_http_uri_has_scheme (uri, "https");
    r_uri_unref (uri);
  }
  return tls;
}

rboolean
r_http_client_request_to_addr (RHttpClient * client, RHttpRequest * req,
    const RSocketAddress * addr,
    RHttpClientResponseFunc cb, rpointer data, RDestroyNotify notify)
{
  RHttpClientReqCtx * ctx;

  if (R_UNLIKELY (client == NULL || req == NULL || addr == NULL || cb == NULL))
    return FALSE;

  if ((ctx = r_http_client_req_ctx_new (client, req, cb, data, notify)) == NULL)
    return FALSE;
  ctx->tls = r_http_request_uri_is_https (req);
  if ((ctx->dest = r_socket_address_copy (addr)) == NULL) {
    r_http_client_req_drop (ctx);
    return FALSE;
  }
  if (!r_http_client_req_begin (ctx))
    return FALSE;
  R_LOG_TRACE ("%p: request %p started", client, ctx);
  r_http_client_req_dispatch (ctx, FALSE);

  return TRUE;
}

/* DNS resolution completed: reuse a pooled connection for, or connect to, the
 * first resolved address, unless the request has timed out in the meantime. */
static void
r_http_client_req_resolved (rpointer data, RResolvedAddr * addr,
    RResolveResult res)
{
  RHttpClientReqCtx * ctx = data;

  if (ctx->finished)
    return;

  if (res != R_RESOLVE_OK || addr == NULL || addr->addr == NULL) {
    R_LOG_DEBUG ("%p: request %p resolve failed (%d)", ctx->client, ctx, (int) res);
    r_http_client_req_complete (ctx, R_HTTP_CLIENT_RESOLVE_FAILED, TRUE);
    return;
  }

  if ((ctx->dest = r_socket_address_copy (addr->addr)) == NULL) {
    r_http_client_req_complete (ctx, R_HTTP_CLIENT_RESOLVE_FAILED, TRUE);
    return;
  }
  r_http_client_req_dispatch (ctx, TRUE);
}

rboolean
r_http_client_request (RHttpClient * client, RHttpRequest * req,
    RHttpClientResponseFunc cb, rpointer data, RDestroyNotify notify)
{
  RHttpClientReqCtx * ctx;
  RUri * uri;
  rchar * host;
  ruint16 port;
  rboolean tls;
  rchar service[8];
  RResolveHints hints = { R_SOCKET_FAMILY_NONE, R_SOCKET_TYPE_STREAM,
      R_SOCKET_PROTOCOL_DEFAULT };
  REvResolve * resolve;

  if (R_UNLIKELY (client == NULL || req == NULL || cb == NULL))
    return FALSE;
  if (R_UNLIKELY ((uri = r_http_request_get_uri (req)) == NULL))
    return FALSE;

  host = r_uri_get_hostname (uri);
  port = r_http_uri_get_port (uri);
  tls = r_http_uri_has_scheme (uri, "https");
  r_uri_unref (uri);
  if (R_UNLIKELY (host == NULL || port == 0)) {
    r_free (host);
    return FALSE;
  }
  r_snprintf (service, sizeof (service), "%u", (ruint) port);

  if ((ctx = r_http_client_req_ctx_new (client, req, cb, data, notify)) == NULL) {
    r_free (host);
    return FALSE;
  }
  ctx->tls = tls;
  if (!r_http_client_req_begin (ctx)) {
    r_free (host);
    return FALSE;
  }

  R_LOG_TRACE ("%p: request %p resolving %s:%s", client, ctx, host, service);
  resolve = r_ev_resolve_addr_new (host, service, 0, &hints, client->loop,
      r_http_client_req_resolved, r_ref_ref (ctx), r_ref_unref);
  r_free (host);
  if (R_UNLIKELY (resolve == NULL)) {
    r_http_client_req_complete (ctx, R_HTTP_CLIENT_RESOLVE_FAILED, FALSE);
    r_ref_unref (ctx);  /* the resolver's */
    return TRUE;
  }
  /* The queued task keeps the resolve alive until the callback fires; we
   * don't retain the handle (a resolve can't be stopped). */
  r_ev_resolve_unref (resolve);

  return TRUE;
}



rboolean
r_http_client_cancel (RHttpClient * client, RHttpRequest * req)
{
  RHttpClientReqCtx * ctx;
  rboolean defer, ret = FALSE;
  rsize i;

  if (R_UNLIKELY (client == NULL)) return FALSE;

  /* A callback may make new requests, which aren't meant, and cancel others itself. */
  for (i = 0; i < r_ptr_array_size (client->reqs); i++) {
    ctx = r_ptr_array_get (client->reqs, i);
    if (!ctx->finished && (req == NULL || ctx->req == req))
      ctx->canceled = ret = TRUE;
  }

  /* Outside of the loop there is no callback of the socket to wait for, and the loop
   * may never run again. */
  defer = r_ev_loop_current () == client->loop;
  r_http_client_ref (client);
  for (i = 0; i < r_ptr_array_size (client->reqs); ) {
    ctx = r_ptr_array_get (client->reqs, i);
    if (ctx->canceled && !ctx->finished) {
      r_http_client_req_complete (ctx, R_HTTP_CLIENT_CANCELED, defer);
      i = 0;
    } else {
      i++;
    }
  }
  r_http_client_unref (client);

  return ret;
}

static void
r_http_client_loop_ended (rpointer data)
{
  r_http_client_cancel (data, NULL);
}

static void
r_http_client_free (RHttpClient * client)
{
  rsize i;

  /* A request context holds a reference on the client, so the client can only
   * be freed once every request has finished and left client->reqs. Pooled
   * connections are owned by client->idle; unref'ing it closes each one
   * (conn_free, synchronous close). One that is receiving goes after that. */
  for (i = 0; i < r_ptr_array_size (client->idle); i++)
    ((RHttpClientConn *) r_ptr_array_get (client->idle, i))->client = NULL;
  r_ptr_array_unref (client->idle);
  r_ptr_array_unref (client->reqs);
  if (client->prng != NULL)
    r_prng_unref (client->prng);
  if (client->trust != NULL)
    r_trust_store_unref (client->trust);
  if (client->cert != NULL) {
    r_crypto_cert_unref (client->cert);
    r_crypto_key_unref (client->privkey);
  }
  r_ev_loop_unref (client->loop);
  r_free (client);
}

RHttpClient *
r_http_client_new (REvLoop * loop)
{
  RHttpClient * ret;

  if (loop == NULL)
    loop = r_ev_loop_default ();
  if (R_UNLIKELY (loop == NULL)) return NULL;

  if ((ret = r_mem_new (RHttpClient)) != NULL) {
    ret->reqs = r_ptr_array_new ();
    ret->idle = r_ptr_array_new ();
    if (R_UNLIKELY (ret->reqs == NULL || ret->idle == NULL)) {
      if (ret->reqs != NULL)
        r_ptr_array_unref (ret->reqs);
      if (ret->idle != NULL)
        r_ptr_array_unref (ret->idle);
      r_free (ret);
      return NULL;
    }

    r_ref_init (ret, r_http_client_free);
    ret->loop = r_ev_loop_ref (loop);
    ret->keepalive = TRUE;
    ret->idle_timeout = R_HTTP_CLIENT_IDLE_TIMEOUT;
    ret->request_timeout = R_HTTP_CLIENT_REQUEST_TIMEOUT;
    ret->prng = NULL;
    ret->trust = NULL;
    ret->insecure = FALSE;
    ret->min_rsa_bits = R_TLS_MIN_RSA_BITS_DEFAULT;
    ret->cert = NULL;
    ret->privkey = NULL;
    ret->policy = 0;

    R_LOG_INFO ("New HTTP client %p", ret);
  }

  return ret;
}

void
r_http_client_set_keepalive (RHttpClient * client, rboolean enabled)
{
  if (R_UNLIKELY (client == NULL)) return;
  client->keepalive = enabled;
  while (!enabled && r_ptr_array_size (client->idle) > 0)
    r_http_client_conn_evict (r_ptr_array_get (client->idle, 0));
}

rboolean
r_http_client_get_keepalive (RHttpClient * client)
{
  return client != NULL ? client->keepalive : FALSE;
}

void
r_http_client_set_idle_timeout (RHttpClient * client, RClockTimeDiff timeout)
{
  if (R_UNLIKELY (client == NULL)) return;
  client->idle_timeout = timeout;
}

RClockTimeDiff
r_http_client_get_idle_timeout (RHttpClient * client)
{
  return client != NULL ? client->idle_timeout : 0;
}

void
r_http_client_set_request_timeout (RHttpClient * client, RClockTimeDiff timeout)
{
  if (R_UNLIKELY (client == NULL)) return;
  client->request_timeout = timeout;
}

RClockTimeDiff
r_http_client_get_request_timeout (RHttpClient * client)
{
  return client != NULL ? client->request_timeout : 0;
}

void
r_http_client_set_trust_store (RHttpClient * client, RTrustStore * store)
{
  if (R_UNLIKELY (client == NULL)) return;
  if (client->trust != store)
    client->policy++;
  if (store != NULL)
    r_trust_store_ref (store);
  if (client->trust != NULL)
    r_trust_store_unref (client->trust);
  client->trust = store;
}

void
r_http_client_set_insecure (RHttpClient * client, rboolean insecure)
{
  if (R_UNLIKELY (client == NULL)) return;
  if (client->insecure != insecure)
    client->policy++;
  client->insecure = insecure;
}

rboolean
r_http_client_get_insecure (RHttpClient * client)
{
  return client != NULL ? client->insecure : FALSE;
}

rboolean
r_http_client_set_min_rsa_bits (RHttpClient * client, ruint bits)
{
  if (R_UNLIKELY (client == NULL)) return FALSE;
  if (R_UNLIKELY (bits < R_TLS_MIN_RSA_BITS_LOWEST)) return FALSE;

  if (client->min_rsa_bits != bits)
    client->policy++;
  client->min_rsa_bits = bits;
  return TRUE;
}

ruint
r_http_client_get_min_rsa_bits (RHttpClient * client)
{
  return client != NULL ? client->min_rsa_bits : 0;
}

rboolean
r_http_client_set_cert (RHttpClient * client, RCryptoCert * cert, RCryptoKey * privkey)
{
  if (R_UNLIKELY (client == NULL)) return FALSE;
  if (R_UNLIKELY ((cert == NULL) != (privkey == NULL))) return FALSE;

  if (client->cert != cert || client->privkey != privkey)
    client->policy++;
  if (cert != NULL) {
    r_crypto_cert_ref (cert);
    r_crypto_key_ref (privkey);
  }
  if (client->cert != NULL) {
    r_crypto_cert_unref (client->cert);
    r_crypto_key_unref (client->privkey);
  }
  client->cert = cert;
  client->privkey = privkey;
  return TRUE;
}


struct RHttpClientSync {
  RRef ref;
  REvLoop * loop;
  RHttpClient * client;
};

typedef struct {
  RHttpResponse * res;
  RHttpClientResult result;
  rboolean done;
} RHttpClientSyncState;

static void
r_http_client_sync_free (RHttpClientSync * sync)
{
  ruint i;

  if (sync->client != NULL)
    r_http_client_unref (sync->client);
  /* There is no way to stop a resolver, and nothing is left behind of the client. */
  while (r_ev_loop_task_count (sync->loop) > 0)
    r_ev_loop_run (sync->loop, R_EV_LOOP_RUN_ONCE);
  /* Closed connections hold the loop until it has run, and some systems take a
   * moment to cancel a receive. */
  for (i = 0; i < 100 && r_ev_loop_run (sync->loop, R_EV_LOOP_RUN_NOWAIT) != 0; i++) {
    if (i >= 4)
      r_thread_usleep (1000);
  }
  r_ev_loop_unref (sync->loop);
  r_free (sync);
}

RHttpClientSync *
r_http_client_sync_new (void)
{
  RHttpClientSync * ret;
  REvLoop * loop;

  /* A private loop (real system clock) the blocking request drives itself, so
   * the caller never manages an event loop. */
  if ((loop = r_ev_loop_new_private (NULL, NULL)) == NULL)
    return NULL;

  if ((ret = r_mem_new0 (RHttpClientSync)) != NULL) {
    r_ref_init (ret, r_http_client_sync_free);
    ret->loop = loop;
    if (R_UNLIKELY ((ret->client = r_http_client_new (loop)) == NULL)) {
      r_ref_unref (ret);
      return NULL;
    }
    R_LOG_INFO ("New blocking HTTP client %p", ret);
  } else {
    r_ev_loop_unref (loop);
  }

  return ret;
}

void
r_http_client_sync_set_keepalive (RHttpClientSync * sync, rboolean enabled)
{
  if (R_UNLIKELY (sync == NULL)) return;
  r_http_client_set_keepalive (sync->client, enabled);
}

rboolean
r_http_client_sync_get_keepalive (RHttpClientSync * sync)
{
  return sync != NULL ? r_http_client_get_keepalive (sync->client) : FALSE;
}

void
r_http_client_sync_set_idle_timeout (RHttpClientSync * sync, RClockTimeDiff timeout)
{
  if (R_UNLIKELY (sync == NULL)) return;
  r_http_client_set_idle_timeout (sync->client, timeout);
}

RClockTimeDiff
r_http_client_sync_get_idle_timeout (RHttpClientSync * sync)
{
  return sync != NULL ? r_http_client_get_idle_timeout (sync->client) : 0;
}

void
r_http_client_sync_set_request_timeout (RHttpClientSync * sync, RClockTimeDiff timeout)
{
  if (R_UNLIKELY (sync == NULL)) return;
  r_http_client_set_request_timeout (sync->client, timeout);
}

RClockTimeDiff
r_http_client_sync_get_request_timeout (RHttpClientSync * sync)
{
  return sync != NULL ? r_http_client_get_request_timeout (sync->client) : 0;
}

void
r_http_client_sync_set_trust_store (RHttpClientSync * sync, RTrustStore * store)
{
  if (R_UNLIKELY (sync == NULL)) return;
  r_http_client_set_trust_store (sync->client, store);
}

void
r_http_client_sync_set_insecure (RHttpClientSync * sync, rboolean insecure)
{
  if (R_UNLIKELY (sync == NULL)) return;
  r_http_client_set_insecure (sync->client, insecure);
}

rboolean
r_http_client_sync_get_insecure (RHttpClientSync * sync)
{
  return sync != NULL ? r_http_client_get_insecure (sync->client) : FALSE;
}

rboolean
r_http_client_sync_set_min_rsa_bits (RHttpClientSync * sync, ruint bits)
{
  return sync != NULL ? r_http_client_set_min_rsa_bits (sync->client, bits) : FALSE;
}

ruint
r_http_client_sync_get_min_rsa_bits (RHttpClientSync * sync)
{
  return sync != NULL ? r_http_client_get_min_rsa_bits (sync->client) : 0;
}

rboolean
r_http_client_sync_set_cert (RHttpClientSync * sync, RCryptoCert * cert, RCryptoKey * privkey)
{
  return sync != NULL ? r_http_client_set_cert (sync->client, cert, privkey) : FALSE;
}

static void
r_http_client_sync_cb (rpointer data, RHttpResponse * res,
    RHttpClientResult result, RHttpClient * client)
{
  RHttpClientSyncState * state = data;
  (void) client;

  state->result = result;
  state->res = (res != NULL) ? r_http_response_ref (res) : NULL;
  state->done = TRUE;
}

/* The loop only runs during a request. Catch up with what became of the idle
 * connections since the last one: their timeouts, and what their servers sent. */
static void
r_http_client_sync_catch_up (RHttpClientSync * sync)
{
  if (sync != NULL && r_ptr_array_size (sync->client->idle) > 0)
    r_ev_loop_run (sync->loop, R_EV_LOOP_RUN_NOWAIT);
}

/* Drive the private loop a round at a time until the exchange completes; the loop is
 * not "stopped" (that is sticky), so it stays reusable for the next request. */
static RHttpResponse *
r_http_client_sync_finish (RHttpClientSync * sync, RHttpClientSyncState * state,
    RHttpClientResult * result)
{
  while (!state->done)
    r_ev_loop_run (sync->loop, R_EV_LOOP_RUN_ONCE);

  /* A connection that isn't kept is closed by the loop, which may not run again for
   * long: a TLS session is ended in one round and its connection closed in the next. */
  r_ev_loop_run (sync->loop, R_EV_LOOP_RUN_NOWAIT);
  r_ev_loop_run (sync->loop, R_EV_LOOP_RUN_NOWAIT);

  if (result != NULL)
    *result = state->result;
  return state->res;
}

RHttpResponse *
r_http_client_sync_request_to_addr (RHttpClientSync * sync, RHttpRequest * req,
    const RSocketAddress * addr, RHttpClientResult * result)
{
  RHttpClientSyncState state = { NULL, R_HTTP_CLIENT_CONNECT_FAILED, FALSE };

  r_http_client_sync_catch_up (sync);
  if (R_UNLIKELY (sync == NULL) ||
      !r_http_client_request_to_addr (sync->client, req, addr,
          r_http_client_sync_cb, &state, NULL)) {
    if (result != NULL)
      *result = R_HTTP_CLIENT_CONNECT_FAILED;
    return NULL;
  }

  return r_http_client_sync_finish (sync, &state, result);
}

RHttpResponse *
r_http_client_sync_request (RHttpClientSync * sync, RHttpRequest * req,
    RHttpClientResult * result)
{
  RHttpClientSyncState state = { NULL, R_HTTP_CLIENT_RESOLVE_FAILED, FALSE };

  r_http_client_sync_catch_up (sync);
  if (R_UNLIKELY (sync == NULL) ||
      !r_http_client_request (sync->client, req,
          r_http_client_sync_cb, &state, NULL)) {
    if (result != NULL)
      *result = R_HTTP_CLIENT_RESOLVE_FAILED;
    return NULL;
  }

  return r_http_client_sync_finish (sync, &state, result);
}
