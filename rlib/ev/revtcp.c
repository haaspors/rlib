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
/* Before rsocket-private.h / rev-private.h: orders <winsock2.h> first. */
#include "rev-iocp-private.h"
#include "../rclock-private.h"
#include "rev-private.h"
#include "../net/rsocket-private.h"
#include "../net/rnet-private.h"
#include <rlib/ev/revtcp.h>

#include <rlib/rmem.h>
#include <rlib/rpoll.h>

#ifdef HAVE_SYS_IOCTL_H
#include <sys/ioctl.h>
#endif

#define R_LOG_CAT_DEFAULT &revlogcat

typedef struct {
  RBuffer * buf;
  rsize sent;   /* bytes of buf already written */
  REvTCPBufferFunc done;
  rpointer data;
  RDestroyNotify datanotify;
} REvTCPSendCtx;

#define r_ev_tcp_send_ctx_clear(send)                                         \
  R_STMT_START {                                                              \
    r_buffer_unref ((send)->buf);                                             \
    if ((send)->datanotify != NULL)                                           \
      (send)->datanotify ((send)->data);                                      \
  } R_STMT_END

static void
r_ev_tcp_send_ctx_free (rpointer data)
{
  REvTCPSendCtx * ctx = data;
  r_ev_tcp_send_ctx_clear (ctx);
  r_free (ctx);
}

/* How much of a buffer of @size to send next. Windows may take one of any size in one go,
 * or say nothing about it until all of it is sent, and then a peer that takes none of it
 * can't be told from one that does. */
static inline rsize
r_ev_tcp_send_ctx_next (const REvTCPSendCtx * ctx, rsize size)
{
#ifdef R_OS_WIN32
  return MIN (size - ctx->sent, 256 * 1024);
#else
  return size - ctx->sent;
#endif
}

#if defined (R_OS_WIN32) && !defined (R_EV_USE_RPOLL)
/* One pre-posted AcceptEx slot: its overlapped op, the socket the incoming
 * connection is accepted into, and the address output buffer AcceptEx fills
 * (room for the local + remote address, each sockaddr_storage + 16 bytes as
 * AcceptEx requires). */
typedef struct {
  REvIOCPOp op;
  RSocket * sock;
  ruint8 addr[2 * (sizeof (struct sockaddr_storage) + 16)];
} REvTCPAccept;
#endif

struct REvTCP {
  REvIO evio;

  RSocket * socket;

  REvTCPConnectionReadyFunc connection;
  REvTCPConnectedFunc connected;

  REvTCPBufferAllocFunc alloc;
  REvTCPBufferFunc recv;
  rpointer recv_data;
  REvTCPErrorFunc error;
  rpointer error_data;
  RDestroyNotify error_datanotify;
  rpointer listen_iocb_ctx;
  rpointer connect_iocb_ctx;
  rboolean connecting;         /* what is sent waits for that */
  rpointer recv_iocb_ctx;
  rpointer send_iocb_ctx;

  rpointer accept_data;        /* user data for the connection callback */
  RDestroyNotify accept_datanotify;
  RClockEntry * accept_retry;  /* set when listening, so that trying again can't fail */
  rboolean accept_waiting;     /* to try again */

  RQueue qsend;
  rboolean send_failed;        /* what is queued can never go out */
  rboolean send_ended;         /* the write side is shut down */
  ruint64 written;             /* bytes the system took ... */
  ruint64 accepted;            /* ... of these */

  /* Graceful close (r_ev_tcp_close): closing is set while the send queue is
   * draining. Once qsend empties (or a send fails) the write side is shut
   * down, and lingering is set as well while the peer gets the rest. Then
   * these fire the deferred close; finishing is set until that is done. */
  rboolean closing;
  rboolean lingering;
  rboolean finishing;
  RClockEntry * linger_timer;
  ruint64 linger_taken;        /* by the peer, as of the last check */
  RClockTime linger_deadline;  /* unless it takes more */
  rsize linger_dropped;        /* since the last check */
  REvIOFunc close_cb;
  rpointer close_data;
  RDestroyNotify close_datanotify;
  RCBList * finish_link;       /* so that finishing can't fail */

#if defined (R_OS_WIN32) && !defined (R_EV_USE_RPOLL)
  /* Completion (proactor) backend: an op is posted, its completion delivers
   * the result. Each in-flight op holds one ref on this REvTCP. */
  REvIOCPOp iocp_recv;
  RBuffer * iocp_recv_buf;     /* buffer backing the in-flight WSARecv */
  RMemMapInfo iocp_recv_map;
  rboolean iocp_recv_active;   /* receiving (recv_start, not yet stopped) */
  RBuffer * iocp_recv_held;    /* data that arrived while stopping, for the next start */
  RSocketStatus iocp_recv_held_err;   /* likewise for an error */

  REvIOCPOp iocp_send;
  RMemMapInfo iocp_send_map;
  REvTCPSendCtx * iocp_send_ctx; /* in flight: the queue head, or its own if aborted */
  RCBList * iocp_fail_link;    /* so that telling of a failed send can't fail */

  REvIOCPOp iocp_connect;
  rpointer connect_data;       /* user data for the connected callback */
  RDestroyNotify connect_datanotify;
  RDestroyNotify recv_datanotify;

  REvTCPAccept * iocp_accept;  /* array of pre-posted AcceptEx slots */
  ruint iocp_naccept;
#endif
};

/* Don't try to accept again. */
static void
r_ev_tcp_accept_stop (REvTCP * ltcp)
{
  if (ltcp->accept_waiting)
    r_ev_loop_cancel_timer (ltcp->evio.loop, ltcp->accept_retry);
  ltcp->accept_waiting = FALSE;
}

static void
r_ev_tcp_free (REvTCP * evtcp)
{
  r_queue_clear (&evtcp->qsend, r_ev_tcp_send_ctx_free);

  /* The loop can end before a graceful close does. */
  if (evtcp->close_datanotify != NULL)
    evtcp->close_datanotify (evtcp->close_data);
#if defined (R_OS_WIN32) && !defined (R_EV_USE_RPOLL)
  /* No ops can be in flight here: each holds a ref, so the last unref (which
   * brought us here) cannot run while one is outstanding. Release whatever
   * the completion paths did not get to free. */
  if (evtcp->iocp_recv_buf != NULL)
    r_buffer_unref (evtcp->iocp_recv_buf);
  if (evtcp->iocp_recv_held != NULL)
    r_buffer_unref (evtcp->iocp_recv_held);
  if (evtcp->iocp_accept != NULL) {
    ruint i;
    for (i = 0; i < evtcp->iocp_naccept; i++) {
      if (evtcp->iocp_accept[i].sock != NULL)
        r_socket_unref (evtcp->iocp_accept[i].sock);
    }
    r_free (evtcp->iocp_accept);
  }
  if (evtcp->iocp_fail_link != NULL)
    r_cblist_free1 (evtcp->iocp_fail_link);
  if (evtcp->recv_datanotify != NULL)
    evtcp->recv_datanotify (evtcp->recv_data);
#endif
  if (evtcp->accept_datanotify != NULL)
    evtcp->accept_datanotify (evtcp->accept_data);
  if (evtcp->error_datanotify != NULL)
    evtcp->error_datanotify (evtcp->error_data);
  if (evtcp->finish_link != NULL)
    r_cblist_free1 (evtcp->finish_link);
  r_ev_tcp_accept_stop (evtcp);
  if (evtcp->accept_retry != NULL)
    r_clock_entry_unref (evtcp->accept_retry);
  if (evtcp->linger_timer != NULL)
    r_clock_entry_unref (evtcp->linger_timer);
  r_socket_unref (evtcp->socket);
  r_ev_io_clear (&evtcp->evio);
  r_free (evtcp);
}

/* Forget the watcher before stopping it, as its datanotify may call back in. */
static rboolean
r_ev_tcp_stop_iocb (REvTCP * evtcp, rpointer * iocb_ctx)
{
  rpointer ctx = *iocb_ctx;

  *iocb_ctx = NULL;
  return r_ev_io_stop (&evtcp->evio, ctx);
}

/* When accepting fails, most likely as the process is out of descriptors, nothing
 * tells when it would work again. */
#define R_EV_TCP_ACCEPT_RETRY       (100 * R_MSECOND)

static void r_ev_tcp_accept_retry (rpointer data, REvLoop * loop);

static void
r_ev_tcp_accept_later (REvTCP * ltcp)
{
  if (!ltcp->accept_waiting)
    r_ev_loop_add_entry_later (ltcp->evio.loop, ltcp->accept_retry, R_EV_TCP_ACCEPT_RETRY);
  ltcp->accept_waiting = TRUE;
}

/* Finish a graceful close once its send queue has drained (defined with the
 * close API below; called from the send-completion paths above it). */
static void r_ev_tcp_finalize_close (REvTCP * evtcp);
static void r_ev_tcp_finish_close (REvTCP * evtcp);

static rboolean r_ev_tcp_recv_begin (REvTCP * evtcp, REvTCPBufferAllocFunc alloc,
    REvTCPBufferFunc recv, rpointer data, RDestroyNotify datanotify);
static rboolean r_ev_tcp_recv_end (REvTCP * evtcp);

/* What is still to be sent never will be. */
static void
r_ev_tcp_loop_ended (REvIO * evio)
{
  REvTCP * evtcp = (REvTCP *) evio;

#if defined (R_OS_WIN32) && !defined (R_EV_USE_RPOLL)
  evtcp->iocp_recv_active = FALSE;
  CancelIoEx ((HANDLE) evtcp->socket->handle, NULL);
#endif
  if (evtcp->lingering)
    r_ev_tcp_finish_close (evtcp);
  else
    r_ev_tcp_finalize_close (evtcp);
}

static REvTCP *
r_ev_tcp_new_with_socket (RSocket * socket, REvLoop * loop)
{
  REvTCP * ret;
  rboolean ok;

  if ((ret = r_mem_new0 (REvTCP)) != NULL) {
    r_ev_io_init (&ret->evio, loop, (RIOHandle)socket->handle,
        (RDestroyNotify)r_ev_tcp_free);
    ret->evio.loop_ended = r_ev_tcp_loop_ended;
    ret->socket = socket;
    r_queue_init (&ret->qsend);
    ok = (ret->evio.close_link = r_cblist_alloc (NULL, NULL, NULL)) != NULL &&
      (ret->finish_link = r_cblist_alloc (NULL, NULL, NULL)) != NULL;
#if defined (R_OS_WIN32) && !defined (R_EV_USE_RPOLL)
    /* Bind the socket to the loop's completion port so its overlapped ops
     * complete on this loop. */
    ok = ok && (ret->iocp_fail_link = r_cblist_alloc (NULL, NULL, NULL)) != NULL &&
      r_ev_loop_iocp_associate (loop, (RIOHandle) socket->handle);
#endif
    if (R_UNLIKELY (!ok)) {
#if defined (R_OS_WIN32) && !defined (R_EV_USE_RPOLL)
      if (ret->iocp_fail_link != NULL)
        r_cblist_free1 (ret->iocp_fail_link);
#endif
      if (ret->finish_link != NULL)
        r_cblist_free1 (ret->finish_link);
      r_ev_io_clear (&ret->evio);
      r_free (ret);
      ret = NULL;
    }
  }

  return ret;
}

REvTCP *
r_ev_tcp_new (RSocketFamily family, REvLoop * loop)
{
  REvTCP * ret;
  RSocket * socket;

  if ((socket = r_socket_new (family, R_SOCKET_TYPE_STREAM, R_SOCKET_PROTOCOL_TCP)) != NULL) {
    if ((ret = r_ev_tcp_new_with_socket (socket, loop)) == NULL)
      r_socket_unref (socket);
  } else {
    ret = NULL;
  }

  return ret;
}

REvTCP *
r_ev_tcp_new_bind (const RSocketAddress * addr, REvLoop * loop)
{
  REvTCP * ret;

  if (R_UNLIKELY (addr == NULL)) return NULL;

  if ((ret = r_ev_tcp_new (r_socket_address_get_family (addr), loop)) != NULL &&
      r_socket_bind (ret->socket, addr, TRUE) != R_SOCKET_OK) {
    R_LOG_WARNING ("loop %p evio "R_EV_IO_FORMAT" bind failed", loop, R_EV_IO_ARGS (ret));
    r_ev_tcp_unref (ret);
    ret = NULL;
  }

  return ret;
}

#if defined (R_OS_WIN32) && !defined (R_EV_USE_RPOLL)
/* ---- IOCP (completion / proactor) TCP path -------------------------------
 * Each posted overlapped op holds one ref on its REvTCP and one in-flight
 * count on the loop; its completion (success, EOS, error, or aborted close)
 * drops both. Re-arming ops (recv / accept) post afresh before dropping the
 * completing op's ref, so a continuously busy socket holds exactly one. */

#define R_EV_TCP_IOCP_SOCKET(evtcp)                                           \
  R_IO_HANDLE_TO_SOCKET_HANDLE ((evtcp)->socket->handle)
#define R_EV_TCP_IOCP_NACCEPT       4
#define R_EV_TCP_IOCP_ADDRLEN       ((DWORD) (sizeof (struct sockaddr_storage) + 16))

static LPFN_CONNECTEX r__ev_tcp_connectex = NULL;
static LPFN_ACCEPTEX  r__ev_tcp_acceptex  = NULL;

static rpointer
r_ev_tcp_iocp_load_ext (RSocket * socket, GUID guid)
{
  rpointer fn = NULL;
  DWORD bytes = 0;

  if (WSAIoctl (R_IO_HANDLE_TO_SOCKET_HANDLE (socket->handle),
        SIO_GET_EXTENSION_FUNCTION_POINTER, &guid, (DWORD) sizeof (guid),
        &fn, (DWORD) sizeof (fn), &bytes, NULL, NULL) != 0)
    return NULL;
  return fn;
}

static LPFN_CONNECTEX
r_ev_tcp_iocp_connectex (RSocket * socket)
{
  if (r__ev_tcp_connectex == NULL) {
    GUID guid = WSAID_CONNECTEX;
    r__ev_tcp_connectex = (LPFN_CONNECTEX) r_ev_tcp_iocp_load_ext (socket, guid);
  }
  return r__ev_tcp_connectex;
}

static LPFN_ACCEPTEX
r_ev_tcp_iocp_acceptex (RSocket * socket)
{
  if (r__ev_tcp_acceptex == NULL) {
    GUID guid = WSAID_ACCEPTEX;
    r__ev_tcp_acceptex = (LPFN_ACCEPTEX) r_ev_tcp_iocp_load_ext (socket, guid);
  }
  return r__ev_tcp_acceptex;
}

static RSocketStatus
r_ev_tcp_iocp_status (DWORD err)
{
  switch (err) {
    case 0:                       return R_SOCKET_OK;
    case ERROR_OPERATION_ABORTED: return R_SOCKET_CANCELED;
    case WSAECONNRESET:           return R_SOCKET_CONN_RESET;
    case WSAECONNABORTED:         return R_SOCKET_CONN_ABORTED;
    case WSAECONNREFUSED:         return R_SOCKET_CONN_REFUSED;
    case WSAENOTCONN:             return R_SOCKET_NOT_CONNECTED;
    default:                      return R_SOCKET_ERROR;
  }
}

/* Authoritative result of a completed op: 0 on success (with @bytes set), else
 * the WSA error. */
static DWORD
r_ev_tcp_iocp_result (REvTCP * evtcp, REvIOCPOp * op, rsize * bytes)
{
  DWORD transferred = 0, flags = 0;

  if (WSAGetOverlappedResult (R_EV_TCP_IOCP_SOCKET (evtcp), &op->overlapped,
        &transferred, FALSE, &flags)) {
    if (bytes != NULL)
      *bytes = (rsize) transferred;
    return 0;
  }
  if (bytes != NULL)
    *bytes = 0;
  return (DWORD) WSAGetLastError ();
}

static RSocketStatus r_ev_tcp_iocp_post_recv (REvTCP * evtcp);
static RSocketStatus r_ev_tcp_iocp_post_send (REvTCP * evtcp);
static rboolean r_ev_tcp_iocp_post_accept (REvTCP * ltcp, REvTCPAccept * a);

static void
r_ev_tcp_iocp_recv_release (REvTCP * evtcp)
{
  RDestroyNotify datanotify = evtcp->recv_datanotify;

  evtcp->recv_datanotify = NULL;
  if (datanotify != NULL)
    datanotify (evtcp->recv_data);
}

static void
r_ev_tcp_iocp_recv_teardown (REvTCP * evtcp, RSocketStatus res)
{
  evtcp->iocp_recv_active = FALSE;
  if (res != R_SOCKET_OK && evtcp->error != NULL && !evtcp->lingering)
    evtcp->error (evtcp->error_data, evtcp, res);
  else
    evtcp->recv (evtcp->recv_data, NULL, evtcp);
  if (!evtcp->iocp_recv_active)
    r_ev_tcp_iocp_recv_release (evtcp);
}

/* Nothing else would tell that receiving has stopped. */
static void
r_ev_tcp_iocp_recv_next (REvTCP * evtcp)
{
  RSocketStatus res;

  if (R_LIKELY (!r_ev_loop_has_ended (evtcp->evio.loop)) &&
      (res = r_ev_tcp_iocp_post_recv (evtcp)) != R_SOCKET_OK)
    r_ev_tcp_iocp_recv_teardown (evtcp, res);
}

static void
r_ev_tcp_iocp_recv_deliver (REvTCP * evtcp, RBuffer * buf)
{
  evtcp->recv (evtcp->recv_data, buf, evtcp);
  r_buffer_unref (buf);
  /* The callback may have stopped, or stopped and already restarted. */
  if (evtcp->iocp_recv_active && evtcp->iocp_recv_buf == NULL)
    r_ev_tcp_iocp_recv_next (evtcp);
}

static void
r_ev_tcp_iocp_recv_resume (rpointer data, REvLoop * loop)
{
  REvTCP * evtcp = data;
  RBuffer * buf;
  RSocketStatus err;
  (void) loop;

  if (!evtcp->iocp_recv_active)
    return;
  if ((buf = evtcp->iocp_recv_held) != NULL) {
    evtcp->iocp_recv_held = NULL;
    r_ev_tcp_iocp_recv_deliver (evtcp, buf);
  } else if ((err = evtcp->iocp_recv_held_err) != R_SOCKET_OK) {
    evtcp->iocp_recv_held_err = R_SOCKET_OK;
    r_ev_tcp_iocp_recv_teardown (evtcp, err);
  }
}

static void
r_ev_tcp_iocp_recv_complete (REvIOCPOp * op, REvLoop * loop, rsize bytes)
{
  REvTCP * evtcp = op->data;
  RBuffer * buf = evtcp->iocp_recv_buf;
  rsize got = 0;
  DWORD err;
  (void) loop;
  (void) bytes;

  err = r_ev_tcp_iocp_result (evtcp, op, &got);
  r_buffer_unmap (buf, &evtcp->iocp_recv_map);
  evtcp->iocp_recv_buf = NULL;

  if (!evtcp->iocp_recv_active) {
    /* Stopped, but the op completed before the cancel took effect. The user data
     * may be gone, so don't call back. Keep any bytes or error for a later start;
     * an end of stream is reported again by the next receive. */
    if (err == 0 && got > 0) {
      r_buffer_set_size (buf, got);
      evtcp->iocp_recv_held = buf;
    } else {
      if (err != 0 && err != ERROR_OPERATION_ABORTED)
        evtcp->iocp_recv_held_err = r_ev_tcp_iocp_status (err);
      r_buffer_unref (buf);
    }
  } else if (err == ERROR_OPERATION_ABORTED) {
    /* Restarted before the cancelled op completed. */
    r_buffer_unref (buf);
    r_ev_tcp_iocp_recv_next (evtcp);
  } else if (err != 0) {
    R_LOG_DEBUG ("loop %p evio "R_EV_IO_FORMAT" recv err %lu",
        evtcp->evio.loop, R_EV_IO_ARGS (evtcp), (unsigned long) err);
    r_buffer_unref (buf);
    r_ev_tcp_iocp_recv_teardown (evtcp, r_ev_tcp_iocp_status (err));
  } else if (got == 0) {
    R_LOG_DEBUG ("loop %p evio "R_EV_IO_FORMAT" EOS",
        evtcp->evio.loop, R_EV_IO_ARGS (evtcp));
    r_buffer_unref (buf);
    r_ev_tcp_iocp_recv_teardown (evtcp, R_SOCKET_OK);
  } else {
    r_buffer_set_size (buf, got);
    r_ev_tcp_iocp_recv_deliver (evtcp, buf);
  }

  r_ev_tcp_unref (evtcp);
}

static RSocketStatus
r_ev_tcp_iocp_post_recv (REvTCP * evtcp)
{
  RBuffer * buf;
  DWORD flags = 0, err;

  if (R_UNLIKELY (r_ev_loop_has_ended (evtcp->evio.loop)))
    return R_SOCKET_CANCELED;
  buf = evtcp->alloc (evtcp->recv_data, evtcp);
  /* The callback may have stopped, or stopped and already restarted. */
  if (!evtcp->iocp_recv_active || evtcp->iocp_recv_buf != NULL) {
    if (buf != NULL)
      r_buffer_unref (buf);
    return R_SOCKET_OK;
  }
  if (buf == NULL)
    return R_SOCKET_OOM;
  if (!r_buffer_map (buf, &evtcp->iocp_recv_map, R_MEM_MAP_WRITE)) {
    r_buffer_unref (buf);
    return R_SOCKET_OOM;
  }
  evtcp->iocp_recv_buf = buf;

  r_ev_iocp_op_init (&evtcp->iocp_recv, r_ev_tcp_iocp_recv_complete, evtcp);
  evtcp->iocp_recv.wbuf.buf = (CHAR *) evtcp->iocp_recv_map.data;
  evtcp->iocp_recv.wbuf.len = r_ev_iocp_wsabuf_len (evtcp->iocp_recv_map.size);
  r_ev_tcp_ref (evtcp);
  r_ev_loop_iocp_submit (&evtcp->evio);
  if (WSARecv (R_EV_TCP_IOCP_SOCKET (evtcp), &evtcp->iocp_recv.wbuf, 1, NULL, &flags,
        &evtcp->iocp_recv.overlapped, NULL) == 0 ||
      (err = (DWORD) WSAGetLastError ()) == WSA_IO_PENDING)
    return R_SOCKET_OK;

  R_LOG_ERROR ("loop %p evio "R_EV_IO_FORMAT" WSARecv failed %lu",
      evtcp->evio.loop, R_EV_IO_ARGS (evtcp), (unsigned long) err);
  r_ev_loop_iocp_unsubmit (&evtcp->evio);
  r_buffer_unmap (buf, &evtcp->iocp_recv_map);
  r_buffer_unref (buf);
  evtcp->iocp_recv_buf = NULL;
  r_ev_tcp_unref (evtcp);
  return r_ev_tcp_iocp_status (err);
}

/* Post the rest of the buffer, or the next one; if it cannot be posted, report
 * rather than silently stalling the queue. */
static void
r_ev_tcp_iocp_send_error (rpointer data, rpointer user)
{
  REvTCP * evtcp = data;

  if (evtcp->error != NULL && !(evtcp->evio.flags & R_EV_IO_CLOSED))
    evtcp->error (evtcp->error_data, evtcp, (RSocketStatus) RPOINTER_TO_INT (user));
}

/* What the peer sent before the connection broke can be the reason. A receive of that
 * is complete by now, so the error waits until the loop has gone through those. */
static void
r_ev_tcp_iocp_send_fail (REvTCP * evtcp, RSocketStatus res)
{
  evtcp->send_failed = TRUE;
  r_ev_loop_add_link_after (evtcp->evio.loop, &evtcp->iocp_fail_link, r_ev_tcp_iocp_send_error,
      r_ev_tcp_ref (evtcp), r_ev_tcp_unref, RINT_TO_POINTER (res), NULL);
}

static void
r_ev_tcp_iocp_send_next (REvTCP * evtcp)
{
  RSocketStatus res = r_ev_tcp_iocp_post_send (evtcp);

  evtcp->send_failed = FALSE;
  if (res != R_SOCKET_OK)
    r_ev_tcp_iocp_send_fail (evtcp, res);
}

/* A send that failed at once, unless a completion has dealt with it since. */
static void
r_ev_tcp_iocp_send_retry (rpointer data, REvLoop * loop)
{
  REvTCP * evtcp = data;

  if ((evtcp->evio.flags & R_EV_IO_CLOSED) || evtcp->send_failed || r_ev_loop_has_ended (loop))
    return;
  r_ev_tcp_iocp_send_next (evtcp);
  if (evtcp->closing && evtcp->send_failed)
    r_ev_tcp_finalize_close (evtcp);
}

static void
r_ev_tcp_iocp_send_complete (REvIOCPOp * op, REvLoop * loop, rsize bytes)
{
  REvTCP * evtcp = op->data;
  REvTCPSendCtx * ctx = evtcp->iocp_send_ctx;
  rsize size = evtcp->iocp_send_map.size, sent = 0;
  DWORD err;
  (void) bytes;

  evtcp->iocp_send_ctx = NULL;
  err = r_ev_tcp_iocp_result (evtcp, op, &sent);
  r_buffer_unmap (ctx->buf, &evtcp->iocp_send_map);
  ctx->sent += sent;
  evtcp->written += sent;
  if (err == 0 && sent == 0 && ctx->sent < size)
    err = WSAECONNABORTED;

  if (r_queue_peek (&evtcp->qsend) != ctx) {
    r_ev_tcp_send_ctx_free (ctx);
  } else if (err == 0) {
    if (ctx->sent == size) {
      r_queue_pop (&evtcp->qsend);
      if (ctx->done != NULL)
        ctx->done (ctx->data, ctx->buf, evtcp);
      r_ev_tcp_send_ctx_clear (ctx);
      r_free (ctx);
    }
    if (!(evtcp->evio.flags & R_EV_IO_CLOSED) && !r_ev_loop_has_ended (loop))
      r_ev_tcp_iocp_send_next (evtcp);
  } else if (err != 0 && err != ERROR_OPERATION_ABORTED) {
    R_LOG_ERROR ("loop %p evio "R_EV_IO_FORMAT" send err %lu",
        evtcp->evio.loop, R_EV_IO_ARGS (evtcp), (unsigned long) err);
    r_ev_tcp_iocp_send_fail (evtcp, r_ev_tcp_iocp_status (err));
  }

  /* Graceful close waiting on this queue (r_ev_tcp_close): finish once it has
   * drained, or once a send failed and the tail can never go out. An aborted
   * op belongs to a teardown already in progress, so it is left alone. */
  if (evtcp->closing && (r_queue_peek (&evtcp->qsend) == NULL || evtcp->send_failed))
    r_ev_tcp_finalize_close (evtcp);

  r_ev_tcp_unref (evtcp);
}

static RSocketStatus
r_ev_tcp_iocp_post_send (REvTCP * evtcp)
{
  REvTCPSendCtx * ctx;
  DWORD err;

  /* A send from the done callback has already posted the head. */
  if (evtcp->iocp_send_ctx != NULL || evtcp->connecting)
    return R_SOCKET_OK;
  if ((ctx = r_queue_peek (&evtcp->qsend)) == NULL)
    return R_SOCKET_OK;
  if (R_UNLIKELY (r_ev_loop_has_ended (evtcp->evio.loop)))
    return R_SOCKET_CANCELED;
  if (!r_buffer_map (ctx->buf, &evtcp->iocp_send_map, R_MEM_MAP_READ))
    return R_SOCKET_OOM;

  r_ev_iocp_op_init (&evtcp->iocp_send, r_ev_tcp_iocp_send_complete, evtcp);
  evtcp->iocp_send.wbuf.buf = (CHAR *) evtcp->iocp_send_map.data + ctx->sent;
  evtcp->iocp_send.wbuf.len = (ULONG) r_ev_tcp_send_ctx_next (ctx, evtcp->iocp_send_map.size);
  evtcp->iocp_send_ctx = ctx;
  r_ev_tcp_ref (evtcp);
  r_ev_loop_iocp_submit (&evtcp->evio);
  if (WSASend (R_EV_TCP_IOCP_SOCKET (evtcp), &evtcp->iocp_send.wbuf, 1, NULL, 0,
        &evtcp->iocp_send.overlapped, NULL) == 0 ||
      (err = (DWORD) WSAGetLastError ()) == WSA_IO_PENDING)
    return R_SOCKET_OK;

  R_LOG_ERROR ("loop %p evio "R_EV_IO_FORMAT" WSASend failed %lu",
      evtcp->evio.loop, R_EV_IO_ARGS (evtcp), (unsigned long) err);
  r_ev_loop_iocp_unsubmit (&evtcp->evio);
  r_buffer_unmap (ctx->buf, &evtcp->iocp_send_map);
  evtcp->iocp_send_ctx = NULL;
  r_ev_tcp_unref (evtcp);
  return r_ev_tcp_iocp_status (err);
}

/* Post every slot that isn't in flight. Returns whether any is. */
static rboolean
r_ev_tcp_iocp_accept_arm (REvTCP * ltcp)
{
  rboolean ret = FALSE;
  ruint i;

  for (i = 0; i < ltcp->iocp_naccept; i++) {
    REvTCPAccept * a = &ltcp->iocp_accept[i];
    ret |= a->sock != NULL || r_ev_tcp_iocp_post_accept (ltcp, a);
  }

  return ret;
}

/* Without a slot in flight no completion would come to post the others. */
static void
r_ev_tcp_iocp_accept_next (REvTCP * ltcp)
{
  if (!r_ev_tcp_iocp_accept_arm (ltcp))
    r_ev_tcp_accept_later (ltcp);
}

static void
r_ev_tcp_accept_retry (rpointer data, REvLoop * loop)
{
  REvTCP * ltcp = data;

  ltcp->accept_waiting = FALSE;
  if (!r_ev_loop_has_ended (loop))
    r_ev_tcp_iocp_accept_next (ltcp);
}

static void
r_ev_tcp_iocp_accept_complete (REvIOCPOp * op, REvLoop * loop, rsize bytes)
{
  REvTCP * ltcp = op->data;
  REvTCPAccept * a = CONTAINING_RECORD (op, REvTCPAccept, op);
  RSocket * s = a->sock;
  rboolean stopped = (ltcp->evio.flags & R_EV_IO_CLOSED) || r_ev_loop_has_ended (loop);
  DWORD err;
  (void) bytes;

  a->sock = NULL;
  err = r_ev_tcp_iocp_result (ltcp, op, NULL);

  if (stopped) {
    r_socket_unref (s);
  } else if (err == 0) {
    REvTCP * newtcp;
    SOCKET ls = R_EV_TCP_IOCP_SOCKET (ltcp);

    /* Inherit the listening socket's properties on the accepted socket. */
    setsockopt (R_IO_HANDLE_TO_SOCKET_HANDLE (s->handle), SOL_SOCKET,
        SO_UPDATE_ACCEPT_CONTEXT, (const char *) &ls, (int) sizeof (ls));

    if ((newtcp = r_ev_tcp_new_with_socket (s, ltcp->evio.loop)) != NULL) {
      R_LOG_DEBUG ("loop %p evio "R_EV_IO_FORMAT" accept "R_EV_IO_FORMAT,
          ltcp->evio.loop, R_EV_IO_ARGS (ltcp), R_EV_IO_ARGS (newtcp));
      ltcp->connection (ltcp->accept_data, newtcp, ltcp);
      r_ev_tcp_unref (newtcp);
    } else {
      r_socket_unref (s);
    }
  } else {
    r_socket_unref (s);
  }
  if (!stopped && !(ltcp->evio.flags & R_EV_IO_CLOSED) && err != ERROR_OPERATION_ABORTED)
    r_ev_tcp_iocp_accept_next (ltcp);

  r_ev_tcp_unref (ltcp);
}

static rboolean
r_ev_tcp_iocp_post_accept (REvTCP * ltcp, REvTCPAccept * a)
{
  RSocket * s;
  DWORD recvd = 0;

  if ((s = r_socket_new (r_socket_get_family (ltcp->socket),
          R_SOCKET_TYPE_STREAM, R_SOCKET_PROTOCOL_TCP)) == NULL)
    return FALSE;
  a->sock = s;

  r_ev_iocp_op_init (&a->op, r_ev_tcp_iocp_accept_complete, ltcp);
  r_ev_tcp_ref (ltcp);
  r_ev_loop_iocp_submit (&ltcp->evio);
  if (r__ev_tcp_acceptex (R_EV_TCP_IOCP_SOCKET (ltcp),
        R_IO_HANDLE_TO_SOCKET_HANDLE (s->handle), a->addr, 0,
        R_EV_TCP_IOCP_ADDRLEN, R_EV_TCP_IOCP_ADDRLEN, &recvd, &a->op.overlapped)
      || WSAGetLastError () == WSA_IO_PENDING)
    return TRUE;

  R_LOG_ERROR ("loop %p evio "R_EV_IO_FORMAT" AcceptEx failed %d",
      ltcp->evio.loop, R_EV_IO_ARGS (ltcp), WSAGetLastError ());
  r_ev_loop_iocp_unsubmit (&ltcp->evio);
  r_socket_unref (s);
  a->sock = NULL;
  r_ev_tcp_unref (ltcp);
  return FALSE;
}

/* ConnectEx requires a bound socket; bind to the wildcard address (best
 * effort: an already-bound socket simply keeps its binding). */
static void
r_ev_tcp_iocp_bind_any (REvTCP * evtcp)
{
  RSocketAddress * any;

  if (r_socket_get_family (evtcp->socket) == R_SOCKET_FAMILY_IPV6) {
    ruint8 zero[16] = { 0 };
    any = r_socket_address_ipv6_new_from_bytes (zero, 0);
  } else {
    any = r_socket_address_ipv4_new_uint32 (0, 0);
  }
  if (any != NULL) {
    r_socket_bind (evtcp->socket, any, FALSE);
    r_socket_address_unref (any);
  }
}

static void
r_ev_tcp_iocp_connect_complete (REvIOCPOp * op, REvLoop * loop, rsize bytes)
{
  REvTCP * evtcp = op->data;
  /* The callback may connect again, with data of its own. */
  rpointer data = evtcp->connect_data;
  RDestroyNotify datanotify = evtcp->connect_datanotify;
  DWORD err;
  (void) bytes;

  evtcp->connecting = FALSE;
  evtcp->connect_datanotify = NULL;
  err = r_ev_tcp_iocp_result (evtcp, op, NULL);
  if (err == 0) {
    setsockopt (R_EV_TCP_IOCP_SOCKET (evtcp), SOL_SOCKET,
        SO_UPDATE_CONNECT_CONTEXT, NULL, 0);
  }
  R_LOG_DEBUG ("loop %p evio "R_EV_IO_FORMAT" connect err %lu",
      evtcp->evio.loop, R_EV_IO_ARGS (evtcp), (unsigned long) err);
  if (!(evtcp->evio.flags & R_EV_IO_CLOSED) && !r_ev_loop_has_ended (loop))
    evtcp->connected (data, evtcp, err == 0 ? R_SOCKET_OK : r_ev_tcp_iocp_status (err));

  if (datanotify != NULL)
    datanotify (data);
  r_ev_tcp_iocp_send_retry (evtcp, loop);
  r_ev_tcp_unref (evtcp);
}
#endif /* R_OS_WIN32 && !R_EV_USE_RPOLL */

/* How many bytes the system holds that the peer hasn't acknowledged. FALSE if it doesn't tell. */
static rboolean
r_ev_tcp_get_held (const REvTCP * evtcp, int * held)
{
#if defined (SO_NWRITE)
  socklen_t len = sizeof (*held);
  return getsockopt (evtcp->evio.handle, SOL_SOCKET, SO_NWRITE, held, &len) == 0;
#elif defined (HAVE_SYS_IOCTL_H) && defined (TIOCOUTQ)
  if (ioctl (evtcp->evio.handle, TIOCOUTQ, held) != 0)
    return FALSE;
  if (evtcp->send_ended && *held > 0)
    (*held)--;      /* that counts as one, and is the last to be acknowledged */
  return TRUE;
#else
  (void) evtcp;
  (void) held;
  return FALSE;
#endif
}

/* Whether the peer has acknowledged everything. @unknown if the system doesn't tell. */
static rboolean
r_ev_tcp_has_acked (const REvTCP * evtcp, rboolean unknown)
{
  int held;

  if (evtcp->written == 0)
    return TRUE;
  return r_ev_tcp_get_held (evtcp, &held) ? held <= 0 : unknown;
}

#define r_ev_tcp_has_all(evtcp)     r_ev_tcp_has_acked (evtcp, FALSE)

void
r_ev_tcp_send_end (REvTCP * evtcp)
{
  r_io_socket_shutdown (evtcp->evio.handle, FALSE, TRUE);
  evtcp->send_ended = TRUE;
}

rboolean
r_ev_tcp_has_rest (const REvTCP * evtcp)
{
  return !r_ev_tcp_has_acked (evtcp, TRUE);
}

/* Tear down all I/O watches, mark the handle closed, and schedule @close_cb.
 * The underlying socket is released when the last reference drops in
 * r_ev_tcp_free. Shared by the immediate abort and the graceful-close
 * finalizer; idempotent with respect to the individual watches. */
static rboolean
r_ev_tcp_teardown (REvTCP * evtcp, REvIOFunc close_cb, rpointer data,
    RDestroyNotify datanotify)
{
  rboolean ret;
  RDestroyNotify acceptnotify;

  r_ev_tcp_ref (evtcp);
  /* First, as what lets go of its data here may close or abort as well. */
  evtcp->evio.flags |= R_EV_IO_CLOSED;
  r_ev_tcp_accept_stop (evtcp);
#if defined (R_OS_WIN32) && !defined (R_EV_USE_RPOLL)
  /* Cancel every in-flight overlapped op on the socket; each completes with
   * ERROR_OPERATION_ABORTED, drops its ref, and the socket is finally closed
   * when the last ref is released in r_ev_tcp_free -> r_socket_unref. */
  evtcp->iocp_recv_active = FALSE;
  CancelIoEx ((HANDLE) evtcp->socket->handle, NULL);
  r_ev_tcp_iocp_recv_release (evtcp);
#else
  r_ev_tcp_recv_end (evtcp);

  r_ev_tcp_stop_iocb (evtcp, &evtcp->send_iocb_ctx);
  r_ev_tcp_stop_iocb (evtcp, &evtcp->connect_iocb_ctx);
  r_ev_tcp_stop_iocb (evtcp, &evtcp->listen_iocb_ctx);
#endif
  if ((acceptnotify = evtcp->accept_datanotify) != NULL) {
    evtcp->accept_datanotify = NULL;
    acceptnotify (evtcp->accept_data);
  }

  ret = r_ev_io_close ((REvIO *)evtcp, close_cb, data, datanotify);
  r_ev_tcp_unref (evtcp);
  return ret;
}

/* Deferred half of the graceful close: runs as a loop callback so the watch
 * teardown never happens inside the send path's own dispatch. */
static void
r_ev_tcp_finalize_teardown (rpointer data, REvLoop * loop)
{
  REvTCP * evtcp = data;
  REvIOFunc close_cb;
  rpointer cdata;
  RDestroyNotify cnotify;
  (void) loop;

  /* What a send that failed has left can hold the last references to us. */
  r_queue_clear (&evtcp->qsend, r_ev_tcp_send_ctx_free);

  /* Aborted meanwhile, or by what that let go of. */
  if (evtcp->evio.flags & R_EV_IO_CLOSED)
    return;

  close_cb = evtcp->close_cb;
  cdata = evtcp->close_data;
  cnotify = evtcp->close_datanotify;
  evtcp->close_cb = NULL;
  evtcp->close_data = NULL;
  evtcp->close_datanotify = NULL;
  r_ev_tcp_teardown (evtcp, close_cb, cdata, cnotify);
}

/* How long to linger while the peer takes nothing, and how often to look. */
#define R_EV_TCP_LINGER_TIMEOUT     (10 * R_SECOND)
#define R_EV_TCP_LINGER_INTERVAL    (100 * R_MSECOND)
/* How much to drop at a time. A peer that sends faster than that waits for the next look, so
 * that it can't keep the loop from everything else. */
#define R_EV_TCP_LINGER_MAX_DROP    (16 * 1024 * 1024)

static void
r_ev_tcp_linger_stop (REvTCP * evtcp)
{
  if (evtcp->lingering) {
    evtcp->lingering = FALSE;
    r_ev_loop_cancel_timer (evtcp->evio.loop, evtcp->linger_timer);
    r_ev_tcp_recv_end (evtcp);
  }
}

/* Defer the watch teardown: we may be called from within the send path, where
 * stopping the send watcher synchronously would corrupt loop iteration. This
 * passes on the reference held since r_ev_tcp_close. */
static void
r_ev_tcp_finish_close (REvTCP * evtcp)
{
  r_ev_tcp_linger_stop (evtcp);
  evtcp->closing = FALSE;
  evtcp->finishing = TRUE;
  r_ev_io_release (&evtcp->evio);

  r_ev_loop_add_link_after (evtcp->evio.loop, &evtcp->finish_link,
      (RFunc)r_ev_tcp_finalize_teardown, evtcp, r_ev_tcp_unref, evtcp->evio.loop, NULL);
}

/* What is unread as the socket is closed, or comes after that, makes the system
 * reset the connection and drop what the peer hasn't got yet. So when the write
 * side is shut down, look if there is any of that before closing the socket. */
static rboolean
r_ev_tcp_must_linger (REvTCP * evtcp)
{
#if !defined (R_OS_WIN32) || defined (R_EV_USE_RPOLL)
  ruint8 buf[4096];
  RSocketStatus res;
  rsize size, dropped = 0;

  do {
    if ((res = r_socket_receive (evtcp->socket, buf, sizeof (buf), &size)) == R_SOCKET_WOULD_BLOCK)
      break;
    if (res != R_SOCKET_OK || size == 0)
      return FALSE;
  } while ((dropped += size) < R_EV_TCP_LINGER_MAX_DROP);
#endif

  return !evtcp->send_failed && !r_ev_loop_has_ended (evtcp->evio.loop) &&
    !r_ev_tcp_has_all (evtcp);
}

static void
r_ev_tcp_linger_recv (rpointer data, RBuffer * buf, REvTCP * evtcp)
{
  (void) data;

  if (buf == NULL)
    r_ev_tcp_finish_close (evtcp);
  else if ((evtcp->linger_dropped += r_buffer_get_size (buf)) >= R_EV_TCP_LINGER_MAX_DROP)
    r_ev_tcp_recv_end (evtcp);
}

static void
r_ev_tcp_linger_check (rpointer data, REvLoop * loop)
{
  REvTCP * evtcp = data;
  RClockTime now = r_clock_get_time (r_ev_loop_get_clock (loop));
  ruint64 taken = r_ev_tcp_get_taken (evtcp);
  rboolean full = evtcp->linger_dropped >= R_EV_TCP_LINGER_MAX_DROP;

  if (taken != evtcp->linger_taken) {
    evtcp->linger_taken = taken;
    evtcp->linger_deadline = now + R_EV_TCP_LINGER_TIMEOUT;
  }
  evtcp->linger_dropped = 0;
  r_ev_loop_add_entry_later (loop, evtcp->linger_timer, R_EV_TCP_LINGER_INTERVAL);
  if (r_ev_tcp_has_all (evtcp) || now >= evtcp->linger_deadline ||
      (full && !r_ev_tcp_recv_begin (evtcp, NULL, r_ev_tcp_linger_recv, NULL, NULL)))
    r_ev_tcp_finish_close (evtcp);
}

/* Read and drop what comes until the peer closes as well, or has got everything. */
static void
r_ev_tcp_linger (REvTCP * evtcp)
{
  REvLoop * loop = evtcp->evio.loop;

  r_ev_tcp_recv_end (evtcp);
  if (R_UNLIKELY (!evtcp->closing))   /* that let go of data which aborted it */
    return;
  if ((evtcp->linger_timer = r_clock_entry_new (
          (RFunc)r_ev_tcp_linger_check, evtcp, loop)) != NULL &&
      r_ev_tcp_recv_begin (evtcp, NULL, r_ev_tcp_linger_recv, NULL, NULL)) {
    evtcp->lingering = TRUE;
    evtcp->linger_taken = r_ev_tcp_get_taken (evtcp);
    evtcp->linger_deadline = r_clock_get_time (r_ev_loop_get_clock (loop)) + R_EV_TCP_LINGER_TIMEOUT;
    r_ev_loop_add_entry_later (loop, evtcp->linger_timer, R_EV_TCP_LINGER_INTERVAL);
  } else {
    r_ev_tcp_finish_close (evtcp);
  }
}

/* The send queue has drained (or a send failed) during a graceful close:
 * half-close the write side so the peer reads end-of-stream, then finish the
 * teardown once nothing can be lost by it. Idempotent -- only the first call,
 * while still closing, acts. */
static void
r_ev_tcp_finalize_close (REvTCP * evtcp)
{
  if (!evtcp->closing || evtcp->lingering)
    return;

  r_ev_tcp_send_end (evtcp);
  if (r_ev_tcp_must_linger (evtcp))
    r_ev_tcp_linger (evtcp);
  else
    r_ev_tcp_finish_close (evtcp);
}

static inline rboolean
r_ev_tcp_is_closing (const REvTCP * evtcp)
{
  return (evtcp->evio.flags & R_EV_IO_CLOSED) || evtcp->closing || evtcp->finishing;
}

static void
r_ev_tcp_discard_sends (REvTCP * evtcp)
{
#if defined (R_OS_WIN32) && !defined (R_EV_USE_RPOLL)
  /* The system reads the buffer in flight until its completion, which frees it. */
  if (evtcp->iocp_send_ctx != NULL)
    r_queue_pop (&evtcp->qsend);
#endif
  r_queue_clear (&evtcp->qsend, r_ev_tcp_send_ctx_free);
}

rboolean
r_ev_tcp_close (REvTCP * evtcp, REvIOFunc close_cb, rpointer data, RDestroyNotify datanotify)
{
  rboolean flushed;

  if (R_UNLIKELY (evtcp == NULL)) return FALSE;

  R_LOG_DEBUG ("loop %p evio "R_EV_IO_FORMAT,
      evtcp->evio.loop, R_EV_IO_ARGS (evtcp));

  r_ev_tcp_ref (evtcp);
  if (!r_ev_tcp_is_closing (evtcp)) {
    /* Receiving stops immediately; only the write side is drained. */
    r_ev_tcp_recv_end (evtcp);
    if (evtcp->send_failed || r_ev_loop_has_ended (evtcp->evio.loop))
      r_ev_tcp_discard_sends (evtcp);
  }

  /* Already closed, or a graceful close is under way: nothing to add. What was
   * let go of just now may have done that, or dropped the last reference. */
  if (r_ev_tcp_is_closing (evtcp)) {
    r_ev_tcp_unref (evtcp);
    if (datanotify != NULL)
      datanotify (data);
    return FALSE;
  }

  /* With nothing queued there is nothing to flush: half-close, and finish now
   * if the peer has got everything. Otherwise hand off to the send path, which
   * finalizes once the queue drains (or a send fails and the tail becomes
   * undeliverable). */
  if ((flushed = r_queue_peek (&evtcp->qsend) == NULL)) {
    r_ev_tcp_send_end (evtcp);
    if (!r_ev_tcp_must_linger (evtcp)) {
      rboolean ret = r_ev_tcp_teardown (evtcp, close_cb, data, datanotify);
      r_ev_tcp_unref (evtcp);
      return ret;
    }
  }

  /* The reference stays until it is torn down. */
  r_ev_io_hold (&evtcp->evio);
  evtcp->closing = TRUE;
  evtcp->close_cb = close_cb;
  evtcp->close_data = data;
  evtcp->close_datanotify = datanotify;
  if (flushed)
    r_ev_tcp_linger (evtcp);
  return TRUE;
}

rboolean
r_ev_tcp_abort (REvTCP * evtcp, REvIOFunc close_cb, rpointer data, RDestroyNotify datanotify)
{
  rboolean ret, closing;

  if (R_UNLIKELY (evtcp == NULL)) return FALSE;

  R_LOG_DEBUG ("loop %p evio "R_EV_IO_FORMAT,
      evtcp->evio.loop, R_EV_IO_ARGS (evtcp));

  if (evtcp->evio.flags & R_EV_IO_CLOSED) {
    if (datanotify != NULL)
      datanotify (data);
    return FALSE;
  }

  r_ev_tcp_ref (evtcp);
  evtcp->evio.flags |= R_EV_IO_CLOSED;

  /* A graceful close may have been mid-drain: drop its deferred state and the
   * data it was holding before tearing the socket down underneath it. */
  r_ev_tcp_linger_stop (evtcp);
  if ((closing = evtcp->closing))
    r_ev_io_release (&evtcp->evio);
  evtcp->closing = FALSE;
  if (evtcp->close_datanotify != NULL)
    evtcp->close_datanotify (evtcp->close_data);
  evtcp->close_cb = NULL;
  evtcp->close_data = NULL;
  evtcp->close_datanotify = NULL;

  /* Abort does not wait to deliver what is still queued. */
  r_ev_tcp_discard_sends (evtcp);

#if !defined (R_OS_WIN32) || defined (R_EV_USE_RPOLL)
  /* Reactor (readiness) backends: close the socket now, not at the last unref.
   * The close is what tells the peer the connection ended -- a FIN, or a RST if
   * the caller set SO_LINGER to 0 (closesocket honours the linger setting).
   * Leaving it to free made peer notification depend on the refcount dropping
   * promptly, which it does not always do; a peer waiting on the close would
   * then hang. A proactor (completion) backend must NOT do this: its in-flight
   * overlapped ops hold refs and reference the socket, so the handle can only
   * be released once they have drained -- hence the deferred close there. */
  r_socket_close (evtcp->socket);
#endif

  ret = r_ev_tcp_teardown (evtcp, close_cb, data, datanotify);
  if (closing)
    r_ev_tcp_unref (evtcp);
  r_ev_tcp_unref (evtcp);
  return ret;
}

RSocket *
r_ev_tcp_get_socket (const REvTCP * evtcp)
{
  return evtcp != NULL ? evtcp->socket : NULL;
}

RSocketAddress *
r_ev_tcp_get_local_address (const REvTCP * evtcp)
{
  return evtcp != NULL ? r_socket_get_local_address (evtcp->socket) : NULL;
}

RSocketAddress *
r_ev_tcp_get_remote_address (const REvTCP * evtcp)
{
  return evtcp != NULL ? r_socket_get_remote_address (evtcp->socket) : NULL;
}

RSocketStatus
r_ev_tcp_bind (REvTCP * evtcp, const RSocketAddress * address, rboolean reuse)
{
  if (R_UNLIKELY (evtcp == NULL)) return R_SOCKET_INVAL;
  return r_socket_bind (evtcp->socket, address, reuse);
}

REvTCP *
r_ev_tcp_accept (REvTCP * evtcp, RSocketStatus * res)
{
  REvTCP * ret;
  RSocket * socket;

  if (R_UNLIKELY (evtcp == NULL)) {
    if (res != NULL)
      *res = R_SOCKET_INVAL;
    return NULL;
  }

  if ((socket = r_socket_accept (evtcp->socket, res)) != NULL) {
    if ((ret = r_ev_tcp_new_with_socket (socket, evtcp->evio.loop)) == NULL) {
      if (res != NULL)
        *res = R_SOCKET_OOM;
      r_socket_unref (socket);
    }
  } else {
    ret = NULL;
  }

  return ret;
}

/* Readiness (reactor) backends only; the completion backend connects via
 * ConnectEx and never installs this watcher. */
#if !defined (R_OS_WIN32) || defined (R_EV_USE_RPOLL)
static void r_ev_tcp_send_iocb_ev (rpointer data, REvLoop * loop);

static void
r_ev_tcp_connected_cb (rpointer data, REvIOEvents events, REvIO * evio)
{
  REvTCP * evtcp = (REvTCP *)evio;

  if (events & (R_EV_IO_WRITABLE | R_EV_IO_ERROR)) {
    rpointer ctx = evtcp->connect_iocb_ctx;

    evtcp->connect_iocb_ctx = NULL;
    evtcp->connecting = FALSE;
    R_LOG_DEBUG ("loop %p evio "R_EV_IO_FORMAT, evio->loop, R_EV_IO_ARGS (evio));
    evtcp->connected (data, evtcp, r_socket_get_error (evtcp->socket));
    /* Not before that, as it lets go of the data. */
    r_ev_io_stop (evio, ctx);
    r_ev_tcp_send_iocb_ev (evtcp, evio->loop);
  }
}
#endif

RSocketStatus
r_ev_tcp_connect (REvTCP * evtcp, const RSocketAddress * address,
    REvTCPConnectedFunc connected, rpointer data, RDestroyNotify datanotify)
{
  RSocketStatus ret;

  if (R_UNLIKELY (evtcp == NULL)) return R_SOCKET_INVAL;
  if (R_UNLIKELY (connected == NULL)) return R_SOCKET_INVAL;
  if (R_UNLIKELY (evtcp->connecting)) return R_SOCKET_INVALID_OP;
  if (R_UNLIKELY (r_ev_loop_has_ended (evtcp->evio.loop))) return R_SOCKET_CANCELED;

#if defined (R_OS_WIN32) && !defined (R_EV_USE_RPOLL)
  {
    LPFN_CONNECTEX connectex;

    if (R_UNLIKELY (address == NULL)) return R_SOCKET_INVAL;
    if ((connectex = r_ev_tcp_iocp_connectex (evtcp->socket)) == NULL)
      return R_SOCKET_NOT_SUPPORTED;

    r_ev_tcp_iocp_bind_any (evtcp);

    evtcp->connected = connected;
    evtcp->connect_data = data;
    evtcp->connect_datanotify = datanotify;
    r_ev_iocp_op_init (&evtcp->iocp_connect, r_ev_tcp_iocp_connect_complete, evtcp);
    r_ev_tcp_ref (evtcp);
    r_ev_loop_iocp_submit (&evtcp->evio);
    R_LOG_DEBUG ("loop %p evio "R_EV_IO_FORMAT, evtcp->evio.loop, R_EV_IO_ARGS (evtcp));
    if (connectex (R_EV_TCP_IOCP_SOCKET (evtcp),
          (const struct sockaddr *) &address->addr, address->addrlen,
          NULL, 0, NULL, &evtcp->iocp_connect.overlapped) ||
        WSAGetLastError () == WSA_IO_PENDING) {
      /* Connection is in progress; completes asynchronously via @connected,
       * matching the readiness backend's non-blocking connect contract. */
      evtcp->connecting = TRUE;
      return R_SOCKET_WOULD_BLOCK;
    }

    /* Capture the error before logging: a log call can clobber the thread
     * last-error, and the status below must reflect ConnectEx, not the log. */
    {
      DWORD err = (DWORD) WSAGetLastError ();
      R_LOG_ERROR ("loop %p evio "R_EV_IO_FORMAT" ConnectEx failed %lu",
          evtcp->evio.loop, R_EV_IO_ARGS (evtcp), (unsigned long) err);
      ret = r_ev_tcp_iocp_status (err);
    }
    r_ev_loop_iocp_unsubmit (&evtcp->evio);
    evtcp->connected = NULL;
    evtcp->connect_datanotify = NULL;
    r_ev_tcp_unref (evtcp);
    return ret;
  }
#else
  if ((ret = r_socket_connect (evtcp->socket, address)) >= R_SOCKET_OK) {
    evtcp->connected = connected;
    R_LOG_DEBUG ("loop %p evio "R_EV_IO_FORMAT, evtcp->evio.loop, R_EV_IO_ARGS (evtcp));
    if ((evtcp->connect_iocb_ctx = r_ev_io_start (&evtcp->evio, R_EV_IO_WRITABLE,
        r_ev_tcp_connected_cb, data, datanotify)) != NULL) {
      /* connect() may complete immediately (loopback often does, returning
       * R_SOCKET_OK) or be in progress (R_SOCKET_WOULD_BLOCK); either way the
       * result is delivered through @connected once the socket is writable -- an
       * already-connected socket is writable on the next iteration. Report
       * WOULD_BLOCK uniformly, matching the IOCP backend, so callers always
       * await the callback rather than special-casing a synchronous connect. */
      evtcp->connecting = TRUE;
      ret = R_SOCKET_WOULD_BLOCK;
    } else {
      /* Could not watch the connecting socket; report failure to the
       * caller (connected will not fire) rather than crash. */
      R_LOG_ERROR ("loop %p evio "R_EV_IO_FORMAT,
          evtcp->evio.loop, R_EV_IO_ARGS (evtcp));
      evtcp->connected = NULL;
      ret = r_ev_io_start_error (&evtcp->evio);
    }
  }

  return ret;
#endif
}

/* Readiness backends only; the completion backend accepts via AcceptEx. */
#if !defined (R_OS_WIN32) || defined (R_EV_USE_RPOLL)
static void
r_ev_tcp_listen_cb (rpointer data, REvIOEvents events, REvIO * evio)
{
  REvTCP * newtcp, * ltcp = (REvTCP *)evio;
  RSocketStatus res;

  (void) data;
  (void) events;

  /* No listen_iocb_ctx means closed by the callback. */
  while (ltcp->listen_iocb_ctx != NULL) {
    if ((newtcp = r_ev_tcp_accept (ltcp, &res)) != NULL) {
      R_LOG_DEBUG ("loop %p evio "R_EV_IO_FORMAT" accept "R_EV_IO_FORMAT,
          evio->loop, R_EV_IO_ARGS (evio), R_EV_IO_ARGS (newtcp));
      ltcp->connection (ltcp->accept_data, newtcp, ltcp);
      r_ev_tcp_unref (newtcp);
    } else if (res == R_SOCKET_WOULD_BLOCK) {
      break;
    } else if (res != R_SOCKET_CONN_ABORTED && res != R_SOCKET_CONN_RESET) {
      /* The connection still waits, so the watcher would either go off at once or
       * not before there is another one. */
      R_LOG_ERROR ("loop %p evio "R_EV_IO_FORMAT" accept res %d",
          evio->loop, R_EV_IO_ARGS (evio), res);
      r_ev_tcp_stop_iocb (ltcp, &ltcp->listen_iocb_ctx);
      r_ev_tcp_accept_later (ltcp);
    }
  }
}

static rboolean
r_ev_tcp_accept_start (REvTCP * ltcp)
{
  ltcp->listen_iocb_ctx = r_ev_io_start (&ltcp->evio, R_EV_IO_READABLE,
      r_ev_tcp_listen_cb, NULL, NULL);
  return ltcp->listen_iocb_ctx != NULL;
}

static void
r_ev_tcp_accept_retry (rpointer data, REvLoop * loop)
{
  REvTCP * ltcp = data;

  ltcp->accept_waiting = FALSE;
  if (!r_ev_loop_has_ended (loop) && !r_ev_tcp_accept_start (ltcp))
    r_ev_tcp_accept_later (ltcp);
}
#endif

RSocketStatus
r_ev_tcp_listen (REvTCP * evtcp, ruint8 backlog,
    REvTCPConnectionReadyFunc connection, rpointer data, RDestroyNotify datanotify)
{
  RSocketStatus ret;

  if (R_UNLIKELY (evtcp == NULL)) return R_SOCKET_INVAL;
  if (R_UNLIKELY (connection == NULL)) return R_SOCKET_INVAL;
  if (R_UNLIKELY (evtcp->recv_iocb_ctx != NULL)) return R_SOCKET_INVALID_OP;
  if (R_UNLIKELY (evtcp->send_iocb_ctx != NULL)) return R_SOCKET_INVALID_OP;
  if (R_UNLIKELY (evtcp->connect_iocb_ctx != NULL)) return R_SOCKET_INVALID_OP;
  if (R_UNLIKELY (evtcp->accept_retry != NULL)) return R_SOCKET_INVALID_OP;
  if (R_UNLIKELY (r_ev_loop_has_ended (evtcp->evio.loop))) return R_SOCKET_CANCELED;
#if defined (R_OS_WIN32) && !defined (R_EV_USE_RPOLL)
  if (r_ev_tcp_iocp_acceptex (evtcp->socket) == NULL) return R_SOCKET_NOT_SUPPORTED;
#endif

  if (R_UNLIKELY ((evtcp->accept_retry = r_clock_entry_new (
            (RFunc)r_ev_tcp_accept_retry, evtcp, evtcp->evio.loop)) == NULL))
    return R_SOCKET_OOM;

#if defined (R_OS_WIN32) && !defined (R_EV_USE_RPOLL)
  if ((ret = r_socket_listen_full (evtcp->socket, backlog)) >= R_SOCKET_OK) {
    if (R_LIKELY ((evtcp->iocp_accept = r_mem_new0_n (REvTCPAccept,
              R_EV_TCP_IOCP_NACCEPT)) != NULL)) {
      evtcp->connection = connection;
      evtcp->accept_data = data;
      evtcp->accept_datanotify = datanotify;
      evtcp->iocp_naccept = R_EV_TCP_IOCP_NACCEPT;
      R_LOG_DEBUG ("loop %p evio "R_EV_IO_FORMAT,
          evtcp->evio.loop, R_EV_IO_ARGS (evtcp));
      r_ev_tcp_iocp_accept_next (evtcp);
    } else {
      ret = R_SOCKET_OOM;
    }
  }
#else
  if ((ret = r_socket_listen_full (evtcp->socket, backlog)) >= R_SOCKET_OK) {
    evtcp->connection = connection;
    R_LOG_DEBUG ("loop %p evio "R_EV_IO_FORMAT,
        evtcp->evio.loop, R_EV_IO_ARGS (evtcp));
    if (r_ev_tcp_accept_start (evtcp)) {
      evtcp->accept_data = data;
      evtcp->accept_datanotify = datanotify;
    } else {
      /* Could not watch the listening socket; report failure to the
       * caller rather than crash. */
      R_LOG_ERROR ("loop %p evio "R_EV_IO_FORMAT,
          evtcp->evio.loop, R_EV_IO_ARGS (evtcp));
      evtcp->connection = NULL;
      ret = r_ev_io_start_error (&evtcp->evio);
    }
  }
#endif

  if (ret < R_SOCKET_OK) {
    r_clock_entry_unref (evtcp->accept_retry);
    evtcp->accept_retry = NULL;
  }
  return ret;
}

#define R_EV_TCP_BUFFER_SIZE        4096

static RBuffer *
r_ev_tcp_buffer_alloc_default (rpointer data, REvTCP * evtcp)
{
  (void) data;
  (void) evtcp;

  return r_buffer_new_alloc (NULL, R_EV_TCP_BUFFER_SIZE, NULL);
}

#if !defined (R_OS_WIN32) || defined (R_EV_USE_RPOLL)
/* Stop receiving and notify the application that the stream is done.
 * @res is R_SOCKET_OK for a clean close (end-of-stream) and a failing
 * status for a socket error. With an error handler installed an error
 * is reported through it; otherwise (and always on a clean close) the
 * recv callback is invoked with a NULL buffer. The notified callback
 * may close and even unref evtcp. */
static void
r_ev_tcp_recv_teardown (REvTCP * evtcp, RSocketStatus res)
{
  rpointer ctx = evtcp->recv_iocb_ctx;

  r_ev_tcp_ref (evtcp);
  evtcp->recv_iocb_ctx = NULL;
  if (res != R_SOCKET_OK && evtcp->error != NULL && !evtcp->lingering)
    evtcp->error (evtcp->error_data, evtcp, res);
  else
    evtcp->recv (evtcp->recv_data, NULL, evtcp);
  /* Not before that, as it lets go of the data. */
  r_ev_io_stop (&evtcp->evio, ctx);
  r_ev_tcp_unref (evtcp);
}

static void
r_ev_tcp_recv_iocb (REvTCP * evtcp)
{
  rpointer ctx;
  RBuffer * buf;
  RSocketStatus res = R_SOCKET_WOULD_BLOCK;
  rsize size;

  /* No recv_iocb_ctx means stopped or closed, possibly by a callback. */
  while ((ctx = evtcp->recv_iocb_ctx) != NULL) {
    buf = evtcp->alloc (evtcp->recv_data, evtcp);
    if (evtcp->recv_iocb_ctx != ctx) {    /* there may be a new one, as after a close */
      if (buf != NULL)
        r_buffer_unref (buf);
      continue;
    }
    if (buf == NULL) {
      res = R_SOCKET_OOM;
      break;
    }

    res = r_socket_receive_message (evtcp->socket, NULL, buf, &size);
    switch (res) {
      case R_SOCKET_OK:
        if (size > 0) {
          R_LOG_TRACE ("loop %p evio "R_EV_IO_FORMAT,
              evtcp->evio.loop, R_EV_IO_ARGS (evtcp));
          evtcp->recv (evtcp->recv_data, buf, evtcp);
        } else {
          R_LOG_DEBUG ("loop %p evio "R_EV_IO_FORMAT" EOS",
              evtcp->evio.loop, R_EV_IO_ARGS (evtcp));
          r_buffer_unref (buf);
          r_ev_tcp_recv_teardown (evtcp, R_SOCKET_OK);
          return;
        }
        break;
      case R_SOCKET_WOULD_BLOCK:
        break;
      default:
        if (!evtcp->lingering)
          R_LOG_ERROR ("loop %p evio "R_EV_IO_FORMAT" res %d",
              evtcp->evio.loop, R_EV_IO_ARGS (evtcp), res);
        break;
    }
    r_buffer_unref (buf);
    if (res != R_SOCKET_OK)
      break;
  }

  /* A socket error (anything but a would-block drain) tears the stream
   * down and reports, instead of silently stalling. */
  if (res != R_SOCKET_OK && res != R_SOCKET_WOULD_BLOCK && evtcp->recv_iocb_ctx != NULL)
    r_ev_tcp_recv_teardown (evtcp, res);
}
#endif

/* A send failed: hand over what the peer sent before the connection broke, as it can
 * be the reason. That the stream ends there isn't a clean close, and is left out. */
static void
r_ev_tcp_recv_rest (REvTCP * evtcp)
{
  RBuffer * buf;
  RSocketStatus res = R_SOCKET_OK;
  rsize size;

  while (res == R_SOCKET_OK && evtcp->recv_iocb_ctx != NULL &&
      (buf = evtcp->alloc (evtcp->recv_data, evtcp)) != NULL) {
    if (evtcp->recv_iocb_ctx != NULL &&
        (res = r_socket_receive_message (evtcp->socket, NULL, buf, &size)) == R_SOCKET_OK) {
      if (size > 0)
        evtcp->recv (evtcp->recv_data, buf, evtcp);
      else
        res = R_SOCKET_WOULD_BLOCK;
    }
    r_buffer_unref (buf);
  }
}

static void r_ev_tcp_send_ready (rpointer data, REvIOEvents events, REvIO * evio);

static RSocketStatus
r_ev_tcp_send_rest (REvTCP * evtcp, REvTCPSendCtx * ctx)
{
  RSocketStatus ret;
  RBuffer * rest;
  rsize size = r_buffer_get_size (ctx->buf), sent = 0;
  rsize next = r_ev_tcp_send_ctx_next (ctx, size);

  if (next == size)
    rest = r_buffer_ref (ctx->buf);
  else if ((rest = r_buffer_view (ctx->buf, ctx->sent, (rssize) next)) == NULL)
    return R_SOCKET_OOM;

  ret = r_socket_send_message (evtcp->socket, NULL, rest, &sent);
  r_buffer_unref (rest);
  if (ret == R_SOCKET_OK) {
    if (R_UNLIKELY (sent == 0 && ctx->sent < size))
      return R_SOCKET_ERROR;
    ctx->sent += sent;
    evtcp->written += sent;
  }
  return ret;
}

static void
r_ev_tcp_send_iocb (REvTCP * evtcp)
{
  REvTCPSendCtx * ctx;
  RSocketStatus res = R_SOCKET_OK;

  while ((ctx = r_queue_peek (&evtcp->qsend)) != NULL) {
    res = r_ev_tcp_send_rest (evtcp, ctx);
    /* Without a watcher nothing would ever send the rest. */
    if (res == R_SOCKET_WOULD_BLOCK && evtcp->send_iocb_ctx == NULL &&
        (evtcp->send_iocb_ctx = r_ev_io_start (&evtcp->evio, R_EV_IO_WRITABLE,
          r_ev_tcp_send_ready, NULL, NULL)) == NULL)
      res = r_ev_io_start_error (&evtcp->evio);
    R_LOG_TRACE ("loop %p evio "R_EV_IO_FORMAT" res %d sent %"RSIZE_FMT,
        evtcp->evio.loop, R_EV_IO_ARGS (evtcp), res, ctx->sent);
    if (res == R_SOCKET_OK) {
      if (ctx->sent < r_buffer_get_size (ctx->buf))
        continue;
      r_queue_pop (&evtcp->qsend);
      if (ctx->done != NULL)
        ctx->done (ctx->data, ctx->buf, evtcp);
      r_ev_tcp_send_ctx_clear (ctx);
      r_free (ctx);
    } else if (res == R_SOCKET_WOULD_BLOCK) {
      break;
    } else {
      /* The connection is broken: stop the writable watcher so it does
       * not spin, report the error, and leave the unsendable queue to be
       * released when the socket is closed / freed. */
      R_LOG_ERROR ("loop %p evio "R_EV_IO_FORMAT" res %d",
          evtcp->evio.loop, R_EV_IO_ARGS (evtcp), res);
      r_ev_tcp_stop_iocb (evtcp, &evtcp->send_iocb_ctx);
      evtcp->send_failed = TRUE;
      r_ev_tcp_recv_rest (evtcp);
      if (evtcp->error != NULL && !(evtcp->evio.flags & R_EV_IO_CLOSED))
        evtcp->error (evtcp->error_data, evtcp, res);
      break;
    }
  }

  /* Nothing left to wait for; a socket which stays writable would wake a
   * level-triggered loop over and over. */
  if (ctx == NULL)
    r_ev_tcp_stop_iocb (evtcp, &evtcp->send_iocb_ctx);

  /* Graceful close waiting on this queue (r_ev_tcp_close): once it has fully
   * drained -- or a send failed and the tail can never go out -- half-close
   * and finish. A WOULD_BLOCK leaves the writable watcher armed to resume. */
  if (evtcp->closing && res != R_SOCKET_WOULD_BLOCK)
    r_ev_tcp_finalize_close (evtcp);
}

static void
r_ev_tcp_error_iocb (REvTCP * evtcp)
{
  RSocketStatus err;

  /* Aborted by a callback for this same event, or nothing left to fail. */
  if ((evtcp->evio.flags & R_EV_IO_CLOSED) || evtcp->lingering || evtcp->finishing)
    return;

  err = r_socket_get_error (evtcp->socket);
  R_LOG_ERROR ("loop %p evio "R_EV_IO_FORMAT" err: %d",
      evtcp->evio.loop, R_EV_IO_ARGS (evtcp), err);
  /* The error may already have been consumed (and reported) by the
   * recv / send path in this same dispatch; only notify on a still-set
   * error so the handler isn't called with a stale R_SOCKET_OK. */
  if (err != R_SOCKET_OK && evtcp->error != NULL)
    evtcp->error (evtcp->error_data, evtcp, err);
}

#if !defined (R_OS_WIN32) || defined (R_EV_USE_RPOLL)
static void
r_ev_tcp_send_iocb_ev (rpointer data, REvLoop * loop)
{
  REvTCP * evtcp = data;
  (void) loop;

  /* The send that this is for may have been taken care of since. */
  if (!(evtcp->evio.flags & R_EV_IO_CLOSED) && !evtcp->send_failed && !evtcp->connecting)
    r_ev_tcp_send_iocb (evtcp);
}
#endif

#if !defined (R_OS_WIN32) || defined (R_EV_USE_RPOLL)
static void
r_ev_tcp_recv_ready (rpointer data, REvIOEvents events, REvIO * evio)
{
  (void) data;

  if (events & R_EV_IO_READABLE) r_ev_tcp_recv_iocb ((REvTCP *)evio);
  if (events & R_EV_IO_ERROR) r_ev_tcp_error_iocb ((REvTCP *)evio);
}
#endif

static void
r_ev_tcp_send_ready (rpointer data, REvIOEvents events, REvIO * evio)
{
  (void) data;

  if (events & R_EV_IO_WRITABLE) r_ev_tcp_send_iocb ((REvTCP *)evio);
  if (events & R_EV_IO_ERROR) r_ev_tcp_error_iocb ((REvTCP *)evio);
}

rboolean
r_ev_tcp_recv_start (REvTCP * evtcp,
    REvTCPBufferAllocFunc alloc, REvTCPBufferFunc recv,
    rpointer data, RDestroyNotify datanotify)
{
  if (R_UNLIKELY (r_ev_tcp_is_closing (evtcp))) return FALSE;
  return r_ev_tcp_recv_begin (evtcp, alloc, recv, data, datanotify);
}

static rboolean
r_ev_tcp_recv_begin (REvTCP * evtcp,
    REvTCPBufferAllocFunc alloc, REvTCPBufferFunc recv,
    rpointer data, RDestroyNotify datanotify)
{
  if (R_UNLIKELY (recv == NULL)) return FALSE;
  if (R_UNLIKELY (evtcp->evio.flags & R_EV_IO_CLOSED)) return FALSE;
  if (R_UNLIKELY (evtcp->recv_iocb_ctx != NULL)) return FALSE;

#if defined (R_OS_WIN32) && !defined (R_EV_USE_RPOLL)
  if (R_UNLIKELY (evtcp->iocp_recv_active)) return FALSE;
  if (alloc == NULL)
    alloc = r_ev_tcp_buffer_alloc_default;
  if (evtcp->recv_datanotify != NULL)
    evtcp->recv_datanotify (evtcp->recv_data);
  evtcp->alloc = alloc;
  evtcp->recv = recv;
  evtcp->recv_data = data;
  evtcp->recv_datanotify = datanotify;
  evtcp->iocp_recv_active = TRUE;
  /* A cancelled receive is still in flight: its completion carries on for us. */
  if (evtcp->iocp_recv_buf != NULL)
    return TRUE;
  if (evtcp->iocp_recv_held == NULL && evtcp->iocp_recv_held_err == R_SOCKET_OK)
    evtcp->iocp_recv_held_err = r_ev_tcp_iocp_post_recv (evtcp);
  if (evtcp->iocp_recv_held == NULL && evtcp->iocp_recv_held_err == R_SOCKET_OK)
    return TRUE;
  if (r_ev_loop_add_callback (evtcp->evio.loop, FALSE,
      r_ev_tcp_iocp_recv_resume, r_ev_tcp_ref (evtcp), r_ev_tcp_unref))
    return TRUE;
  evtcp->iocp_recv_active = FALSE;
  evtcp->recv = NULL;
  evtcp->recv_datanotify = NULL;
  r_ev_tcp_unref (evtcp);
  return FALSE;
#else
  if ((evtcp->recv_iocb_ctx = r_ev_io_start (&evtcp->evio, R_EV_IO_READABLE,
      r_ev_tcp_recv_ready, data, datanotify))) {
    if (alloc == NULL)
      alloc = r_ev_tcp_buffer_alloc_default;

    evtcp->alloc = alloc;
    evtcp->recv = recv;
    evtcp->recv_data = data;
    return TRUE;
  }

  return FALSE;
#endif
}

rboolean
r_ev_tcp_recv_stop (REvTCP * evtcp)
{
  /* What it receives then is for the close, which goes on. */
  if (R_UNLIKELY (evtcp->lingering)) return FALSE;
  return r_ev_tcp_recv_end (evtcp);
}

static rboolean
r_ev_tcp_recv_end (REvTCP * evtcp)
{
#if defined (R_OS_WIN32) && !defined (R_EV_USE_RPOLL)
  /* Stop re-arming and cancel any in-flight WSARecv. It may already have
   * completed; the completion checks iocp_recv_active before calling back. */
  evtcp->iocp_recv_active = FALSE;
  if (evtcp->iocp_recv_buf != NULL)
    CancelIoEx ((HANDLE) evtcp->socket->handle, &evtcp->iocp_recv.overlapped);
  /* Last: it may start again, or drop the last reference. */
  r_ev_tcp_iocp_recv_release (evtcp);
  return TRUE;
#else
  return r_ev_tcp_stop_iocb (evtcp, &evtcp->recv_iocb_ctx);
#endif
}

rboolean
r_ev_tcp_has_input (REvTCP * evtcp)
{
  RPoll p;

#if defined (R_OS_WIN32) && !defined (R_EV_USE_RPOLL)
  if (evtcp->iocp_recv_held != NULL || evtcp->iocp_recv_held_err != R_SOCKET_OK)
    return TRUE;
  /* The receive in flight takes what comes, so that the socket has nothing to read. */
  if (evtcp->iocp_recv_buf != NULL)
    return r_ev_loop_iocp_is_done (evtcp->evio.loop, &evtcp->iocp_recv);
#endif

  p.handle = evtcp->evio.handle;
  p.events = R_IO_IN;
  p.revents = 0;
  return r_poll (&p, 1, 0) != 0;
}

ruint64
r_ev_tcp_get_queued (const REvTCP * evtcp)
{
  return evtcp->accepted - evtcp->written;
}

ruint64
r_ev_tcp_get_taken (REvTCP * evtcp)
{
  int held;

  return evtcp->written - (ruint64) (r_ev_tcp_get_held (evtcp, &held) ? held : 0);
}

void
r_ev_tcp_send_now (REvTCP * evtcp, RBuffer * buf)
{
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  rsize queued = r_queue_size (&evtcp->qsend), sent;

#if defined (R_OS_WIN32) && !defined (R_EV_USE_RPOLL)
  /* The loop may not have got to the completion of one that is sent. */
  if (queued == 1 && evtcp->iocp_send_ctx != NULL &&
      r_ev_loop_iocp_is_done (evtcp->evio.loop, &evtcp->iocp_send) &&
      r_ev_tcp_iocp_result (evtcp, &evtcp->iocp_send, &sent) == 0 &&
      evtcp->iocp_send_ctx->sent + sent == evtcp->iocp_send_map.size)
    queued = 0;
#endif
  if (queued == 0 && r_buffer_map (buf, &info, R_MEM_MAP_READ)) {
    r_socket_send (evtcp->socket, info.data, info.size, &sent);
    r_buffer_unmap (buf, &info);
  }
}

void
r_ev_tcp_set_error_handler (REvTCP * evtcp, REvTCPErrorFunc error,
    rpointer data, RDestroyNotify datanotify)
{
  if (R_UNLIKELY (evtcp == NULL)) return;

  if (evtcp->error_datanotify != NULL)
    evtcp->error_datanotify (evtcp->error_data);
  evtcp->error = error;
  evtcp->error_data = data;
  evtcp->error_datanotify = datanotify;
}

rboolean
r_ev_tcp_send (REvTCP * evtcp, RBuffer * buf,
    REvTCPBufferFunc done, rpointer data, RDestroyNotify datanotify)
{
  REvTCPSendCtx * ctx;
  rboolean ret;

  /* The write side is gone once a close has been requested: a graceful close
   * is draining toward its half-close and an abort has already shut down, so a
   * late send (e.g. a response produced after the connection was torn down)
   * has nowhere to go -- and writing the half-closed/reset socket would raise
   * EPIPE. Drop it rather than queue something that can never be sent, as it
   * also would be behind one that failed. */
  if ((evtcp->evio.flags & R_EV_IO_CLOSED) || evtcp->closing || evtcp->finishing ||
      evtcp->send_failed || r_ev_loop_has_ended (evtcp->evio.loop))
    return FALSE;

  if ((ret = (ctx = r_mem_new (REvTCPSendCtx)) != NULL)) {
    ctx->buf = r_buffer_ref (buf);
    ctx->sent = 0;
    ctx->done = done;
    ctx->data = data;
    ctx->datanotify = datanotify;
    ret = r_queue_push (&evtcp->qsend, ctx) != NULL;

    R_LOG_TRACE ("loop %p evio "R_EV_IO_FORMAT" buf %p",
        evtcp->evio.loop, R_EV_IO_ARGS (evtcp), buf);
    if (ret && r_queue_size (&evtcp->qsend) == 1) {
#if defined (R_OS_WIN32) && !defined (R_EV_USE_RPOLL)
      /* Post the head; subsequent sends drain in order as each completes. The
       * error handler hears of a failure from the loop, as on other platforms. */
      if (r_ev_tcp_iocp_post_send (evtcp) != R_SOCKET_OK)
        ret = r_ev_loop_add_callback (evtcp->evio.loop, TRUE,
            r_ev_tcp_iocp_send_retry, r_ev_tcp_ref (evtcp), r_ev_tcp_unref);
#else
      ret = r_ev_loop_add_callback (evtcp->evio.loop, TRUE,
          r_ev_tcp_send_iocb_ev, r_ev_tcp_ref (evtcp), r_ev_tcp_unref);
#endif
      if (R_UNLIKELY (!ret)) {
        r_queue_pop (&evtcp->qsend);
        r_ev_tcp_unref (evtcp);
      }
    }
    if (R_LIKELY (ret)) {
      evtcp->accepted += r_buffer_get_size (buf);
    } else {
      ctx->datanotify = NULL;   /* the data stays with the caller */
      r_ev_tcp_send_ctx_free (ctx);
    }
  }

  return ret;
}

rboolean
r_ev_tcp_send_take (REvTCP * evtcp, rpointer buffer, rsize size,
    REvTCPBufferFunc done, rpointer data, RDestroyNotify datanotify)
{
  RBuffer * buf;
  rboolean ret;

  if ((buf = r_buffer_new_take (buffer, size)) != NULL) {
    ret = r_ev_tcp_send (evtcp, buf, done, data, datanotify);
    r_buffer_unref (buf);
  } else {
    ret = FALSE;
  }

  return ret;
}

rboolean
r_ev_tcp_send_dup (REvTCP * evtcp, rconstpointer buffer, rsize size,
    REvTCPBufferFunc done, rpointer data, RDestroyNotify datanotify)
{
  RBuffer * buf;
  rboolean ret;

  if ((buf = r_buffer_new_dup (buffer, size)) != NULL) {
    ret = r_ev_tcp_send (evtcp, buf, done, data, datanotify);
    r_buffer_unref (buf);
  } else {
    ret = FALSE;
  }

  return ret;
}

