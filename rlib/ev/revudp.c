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

#include "config.h"
/* Before rsocket-private.h / rev-private.h: orders <winsock2.h> first. */
#include "rev-iocp-private.h"
#include "rev-private.h"
#include "../net/rsocket-private.h"
#include "../net/rnet-private.h"
#include "../rclock-private.h"
#include <rlib/ev/revudp.h>

#include <rlib/rmem.h>

#define R_LOG_CAT_DEFAULT &revlogcat

typedef struct {
  RBuffer * buf;
  RSocketAddress * addr;
  REvUDPBufferFunc done;
  rpointer data;
  RDestroyNotify datanotify;
} REvUDPSendCtx;

#define r_ev_udp_send_ctx_clear(send)                                         \
  R_STMT_START {                                                              \
    r_socket_address_unref ((send)->addr);                                    \
    r_buffer_unref ((send)->buf);                                             \
    if ((send)->datanotify != NULL)                                           \
      (send)->datanotify ((send)->data);                                      \
  } R_STMT_END

static void
r_ev_udp_send_ctx_free (rpointer data)
{
  REvUDPSendCtx * ctx = data;
  r_ev_udp_send_ctx_clear (ctx);
  r_free (ctx);
}


struct REvUDP {
  REvIO evio;

  RSocketFamily family;
  RSocket * socket;

  REvUDPBufferAllocFunc alloc;
  REvUDPBufferFunc recv;
  rpointer recv_data;
  REvUDPErrorFunc error;
  rpointer error_data;
  RDestroyNotify error_datanotify;
  rpointer recv_iocb_ctx;
  rpointer send_iocb_ctx;
  RClockEntry * recv_retry;    /* set when receiving, so that trying again can't fail */
  rboolean recv_waiting;       /* to try again */

  RQueue qsend;

#if defined (R_OS_WIN32) && !defined (R_EV_USE_RPOLL)
  /* Completion (proactor) backend: overlapped WSARecvFrom per datagram (the
   * socket is associated with the port lazily, on recv_start). See revtcp.c for
   * the ref/lifetime model. */
  REvIOCPOp iocp_recv;
  RBuffer * iocp_recv_buf;     /* buffer backing the in-flight WSARecvFrom */
  RMemMapInfo iocp_recv_map;
  struct sockaddr_storage iocp_recv_addr;  /* sender address WSARecvFrom fills */
  INT iocp_recv_addrlen;
  DWORD iocp_recv_flags;
  rboolean iocp_recv_active;
  RBuffer * iocp_recv_held;    /* datagram that arrived while stopping, for the next start */
  RSocketAddress * iocp_recv_held_addr;
  RSocketStatus iocp_recv_bounced;     /* likewise for the news of an earlier one that bounced */
  RDestroyNotify recv_datanotify;

  REvIOCPOp iocp_send;
  RMemMapInfo iocp_send_map;
  rboolean iocp_send_active;
  rboolean iocp_associated;    /* bound to the completion port */
#endif
};

/* When there is no memory to receive with, nothing tells when there would be again. Nor
 * does an edge-triggered event tell of a datagram that was left in the socket. */
#define R_EV_UDP_RECV_RETRY         (100 * R_MSECOND)

static void
r_ev_udp_recv_wait (REvUDP * evudp)
{
  if (!evudp->recv_waiting)
    r_ev_loop_add_entry_later (evudp->evio.loop, evudp->recv_retry, R_EV_UDP_RECV_RETRY);
  evudp->recv_waiting = TRUE;
}

static void
r_ev_udp_recv_wait_stop (REvUDP * evudp)
{
  if (evudp->recv_waiting)
    r_ev_loop_cancel_timer (evudp->evio.loop, evudp->recv_retry);
  evudp->recv_waiting = FALSE;
}

#if !defined (R_OS_WIN32) || defined (R_EV_USE_RPOLL)
static void r_ev_udp_send_wait_done (REvUDP * evudp);
#endif
static void r_ev_udp_send_iocb (REvUDP * evudp);

static void
r_ev_udp_free (REvUDP * evudp)
{
#if !defined (R_OS_WIN32) || defined (R_EV_USE_RPOLL)
  r_ev_udp_send_wait_done (evudp);
#endif
  r_queue_clear (&evudp->qsend, r_ev_udp_send_ctx_free);
  r_ev_udp_recv_wait_stop (evudp);
  if (evudp->recv_retry != NULL)
    r_clock_entry_unref (evudp->recv_retry);
#if defined (R_OS_WIN32) && !defined (R_EV_USE_RPOLL)
  /* No op can be in flight (each holds a ref); release leftovers. */
  if (evudp->iocp_recv_buf != NULL)
    r_buffer_unref (evudp->iocp_recv_buf);
  if (evudp->iocp_recv_held != NULL) {
    r_buffer_unref (evudp->iocp_recv_held);
    if (evudp->iocp_recv_held_addr != NULL)
      r_socket_address_unref (evudp->iocp_recv_held_addr);
  }
  if (evudp->recv_datanotify != NULL)
    evudp->recv_datanotify (evudp->recv_data);
#endif
  if (evudp->error_datanotify != NULL)
    evudp->error_datanotify (evudp->error_data);
  r_socket_unref (evudp->socket);
  r_ev_io_clear (&evudp->evio);
  r_free (evudp);
}

static void
r_ev_udp_loop_ended (REvIO * evio)
{
  REvUDP * evudp = (REvUDP *) evio;

#if defined (R_OS_WIN32) && !defined (R_EV_USE_RPOLL)
  evudp->iocp_recv_active = FALSE;
  CancelIoEx ((HANDLE) evudp->socket->handle, NULL);
#else
  /* What still can't be sent is dropped, as there is no waiting any more. */
  r_ev_udp_ref (evudp);
  r_ev_udp_send_wait_done (evudp);
  r_ev_udp_send_iocb (evudp);
  r_ev_udp_unref (evudp);
#endif
}

REvUDP *
r_ev_udp_new (RSocketFamily family, REvLoop * loop)
{
  REvUDP * ret;
  RSocket * socket;

  if ((socket = r_socket_new (family, R_SOCKET_TYPE_DATAGRAM, R_SOCKET_PROTOCOL_UDP)) != NULL) {
    if ((ret = r_mem_new0 (REvUDP)) != NULL) {
      r_ev_io_init (&ret->evio, loop, (RIOHandle)socket->handle,
          (RDestroyNotify)r_ev_udp_free);
      ret->evio.loop_ended = r_ev_udp_loop_ended;
      ret->family = family;
      ret->socket = socket;
      r_queue_init (&ret->qsend);
      /* The socket is associated with the completion port lazily, on
       * recv_start or when a send would block: a send-only socket stays
       * unassociated so it can send synchronously (an overlapped send from a
       * port-associated socket does not deliver a loopback datagram to a peer
       * on the same port). */
    } else {
      r_socket_unref (socket);
    }
  } else {
    ret = NULL;
  }

  return ret;
}

rboolean
r_ev_udp_bind (REvUDP * evudp, const RSocketAddress * address, rboolean reuse)
{
  return evudp != NULL && evudp->family == r_socket_address_get_family (address) &&
    r_socket_bind (evudp->socket, address, reuse) == R_SOCKET_OK;
}

RSocketAddress *
r_ev_udp_get_local_address (const REvUDP * evudp)
{
  return evudp != NULL ? r_socket_get_local_address (evudp->socket) : NULL;
}

#define R_EV_UDP_BUFFER_SIZE        4096

static RBuffer *
r_ev_udp_buffer_alloc_default (rpointer data, REvUDP * evudp)
{
  (void) data;
  (void) evudp;

  return r_buffer_new_alloc (NULL, R_EV_UDP_BUFFER_SIZE, NULL);
}

#if !defined (R_OS_WIN32) || defined (R_EV_USE_RPOLL)
static void
r_ev_udp_recv_iocb (REvUDP * evudp)
{
  RBuffer * buf;
  RSocketStatus res = R_SOCKET_WOULD_BLOCK;
  RSocketAddress addr, * copy;
  rsize size;

  r_memclear (&addr, sizeof (RSocketAddress));

  r_ev_udp_recv_wait_stop (evudp);
  /* No recv_iocb_ctx means stopped, possibly by a callback. */
  while (evudp->recv_iocb_ctx != NULL) {
    if ((buf = evudp->alloc (evudp->recv_data, evudp)) == NULL) {
      res = R_SOCKET_OOM;
      break;
    }
    if (evudp->recv_iocb_ctx == NULL) {
      r_buffer_unref (buf);
      break;
    }

    addr.addrlen = sizeof (addr.addr);
    res = r_socket_receive_message (evudp->socket, &addr, buf, &size);
    switch (res) {
      case R_SOCKET_OK:
        /* Without its sender the datagram is lost. */
        if ((copy = r_socket_address_copy (&addr)) != NULL) {
          evudp->recv (evudp->recv_data, buf, copy, evudp);
          r_socket_address_unref (copy);
        } else {
          res = R_SOCKET_OOM;
        }
        break;
      case R_SOCKET_WOULD_BLOCK:
        break;
      default:
        R_LOG_ERROR ("loop %p evio "R_EV_IO_FORMAT" recv res %d",
            evudp->evio.loop, R_EV_IO_ARGS (evudp), res);
        break;
    }
    r_buffer_unref (buf);
    if (res != R_SOCKET_OK)
      break;
  }

  if (res == R_SOCKET_OOM && evudp->recv_iocb_ctx != NULL)
    r_ev_udp_recv_wait (evudp);
  /* A datagram socket stays usable on error: stop draining until the
   * next event and report. */
  if (res != R_SOCKET_OK && res != R_SOCKET_WOULD_BLOCK && evudp->error != NULL)
    evudp->error (evudp->error_data, evudp, res);
}

static void
r_ev_udp_recv_retry (rpointer data, REvLoop * loop)
{
  REvUDP * evudp = r_ev_udp_ref (data);
  (void) loop;

  evudp->recv_waiting = FALSE;
  r_ev_udp_recv_iocb (evudp);
  r_ev_udp_unref (evudp);
}
#endif

#if !defined (R_OS_WIN32) || defined (R_EV_USE_RPOLL)
static void r_ev_udp_send_ready (rpointer data, REvIOEvents events, REvIO * evio);

static rboolean
r_ev_udp_send_wait (REvUDP * evudp)
{
  if (evudp->send_iocb_ctx == NULL &&
      (evudp->send_iocb_ctx = r_ev_io_start (&evudp->evio, R_EV_IO_WRITABLE,
        r_ev_udp_send_ready, NULL, NULL)) != NULL)
    r_ev_io_hold (&evudp->evio);
  return evudp->send_iocb_ctx != NULL;
}

static void
r_ev_udp_send_wait_done (REvUDP * evudp)
{
  rpointer ctx = evudp->send_iocb_ctx;

  if (ctx == NULL)
    return;
  r_ev_io_release (&evudp->evio);
  evudp->send_iocb_ctx = NULL;
  r_ev_io_stop (&evudp->evio, ctx);
}
#endif

#if defined (R_OS_WIN32) && !defined (R_EV_USE_RPOLL)
static rboolean r_ev_udp_iocp_associate (REvUDP * evudp);
static void r_ev_udp_iocp_post_send (REvUDP * evudp);
#endif

static void
r_ev_udp_send_iocb (REvUDP * evudp)
{
  REvUDPSendCtx * ctx;
  RSocketStatus res;
  rsize sent;

  while ((ctx = r_queue_peek (&evudp->qsend)) != NULL) {
#if defined (R_OS_WIN32) && !defined (R_EV_USE_RPOLL)
    /* It has started to receive since, so a callback may have posted the head. */
    if (evudp->iocp_associated) {
      r_ev_udp_iocp_post_send (evudp);
      return;
    }
#endif
    res = r_socket_send_message (evudp->socket, ctx->addr, ctx->buf, &sent);
#if !defined (R_OS_WIN32) || defined (R_EV_USE_RPOLL)
    /* Without a watcher nothing would ever send it. */
    if (res == R_SOCKET_WOULD_BLOCK && !r_ev_udp_send_wait (evudp))
      res = r_ev_io_start_error (&evudp->evio);
#endif
    if (res == R_SOCKET_OK) {
      r_queue_pop (&evudp->qsend);
      if (ctx->done != NULL)
        ctx->done (ctx->data, ctx->buf, ctx->addr, evudp);
      r_ev_udp_send_ctx_clear (ctx);
      r_free (ctx);
    } else if (res == R_SOCKET_WOULD_BLOCK) {
#if defined (R_OS_WIN32) && !defined (R_EV_USE_RPOLL)
      /* Leave the waiting to the system. */
      if (r_ev_udp_iocp_associate (evudp))
        r_ev_udp_iocp_post_send (evudp);
#endif
      return;
    } else {
      /* This datagram cannot be sent: drop it, report, and keep
       * draining the rest -- the socket stays usable. */
      R_LOG_ERROR ("loop %p evio "R_EV_IO_FORMAT" send res %d",
          evudp->evio.loop, R_EV_IO_ARGS (evudp), res);
      r_queue_pop (&evudp->qsend);
      if (evudp->error != NULL)
        evudp->error (evudp->error_data, evudp, res);
      r_ev_udp_send_ctx_clear (ctx);
      r_free (ctx);
    }
  }

#if !defined (R_OS_WIN32) || defined (R_EV_USE_RPOLL)
  r_ev_udp_send_wait_done (evudp);
#endif
}

#if !defined (R_OS_WIN32) || defined (R_EV_USE_RPOLL)
static void
r_ev_udp_error_iocb (REvUDP * evudp)
{
  RSocketStatus err = r_socket_get_error (evudp->socket);
  R_LOG_ERROR ("loop %p evio "R_EV_IO_FORMAT" err: %d",
      evudp->evio.loop, R_EV_IO_ARGS (evudp), err);
  /* Only notify on a still-set error (the recv / send path may already
   * have consumed and reported it in this same dispatch). */
  if (err != R_SOCKET_OK && evudp->error != NULL)
    evudp->error (evudp->error_data, evudp, err);
}
#endif

static void
r_ev_udp_send_iocb_ev (rpointer data, REvLoop * loop)
{
  (void) loop;
  r_ev_udp_send_iocb (data);
}

/* Readiness backends only; the completion backend drives recv/send via
 * overlapped completions, not this readiness dispatch. */
#if !defined (R_OS_WIN32) || defined (R_EV_USE_RPOLL)
static void
r_ev_udp_recv_ready (rpointer data, REvIOEvents events, REvIO * evio)
{
  (void) data;

  if (events & R_EV_IO_READABLE) r_ev_udp_recv_iocb ((REvUDP *)evio);
  if (events & R_EV_IO_ERROR) r_ev_udp_error_iocb ((REvUDP *)evio);
}

static void
r_ev_udp_send_ready (rpointer data, REvIOEvents events, REvIO * evio)
{
  (void) data;

  if (events & R_EV_IO_WRITABLE) r_ev_udp_send_iocb ((REvUDP *)evio);
  if (events & R_EV_IO_ERROR) r_ev_udp_error_iocb ((REvUDP *)evio);
}
#endif

#if defined (R_OS_WIN32) && !defined (R_EV_USE_RPOLL)
/* ---- IOCP (completion / proactor) UDP path -------------------------------
 * Overlapped WSARecvFrom per datagram (re-armed on completion) and WSASendTo
 * for the ordered send queue; the ref / lifetime model is the same as
 * revtcp.c. */
#define R_EV_UDP_IOCP_SOCKET(evudp)  R_IO_HANDLE_TO_SOCKET_HANDLE ((evudp)->socket->handle)

static RSocketStatus r_ev_udp_iocp_post_recv (REvUDP * evudp);

static rboolean
r_ev_udp_iocp_associate (REvUDP * evudp)
{
  if (!evudp->iocp_associated)
    evudp->iocp_associated = r_ev_loop_iocp_associate (evudp->evio.loop,
        (RIOHandle) evudp->socket->handle);
  return evudp->iocp_associated;
}

static RSocketStatus
r_ev_udp_iocp_status (DWORD err)
{
  switch (err) {
    case 0:                       return R_SOCKET_OK;
    case ERROR_OPERATION_ABORTED: return R_SOCKET_CANCELED;
    case WSAENETRESET:            /* its time to live ran out */
    case WSAECONNRESET:           return R_SOCKET_CONN_RESET;
    case WSAECONNREFUSED:         return R_SOCKET_CONN_REFUSED;
    case WSAEMSGSIZE:             return R_SOCKET_MSG_SIZE;
    default:                      return R_SOCKET_ERROR;
  }
}

static DWORD
r_ev_udp_iocp_result (REvUDP * evudp, REvIOCPOp * op, rsize * bytes)
{
  DWORD transferred = 0, flags = 0;

  if (WSAGetOverlappedResult (R_EV_UDP_IOCP_SOCKET (evudp), &op->overlapped,
        &transferred, FALSE, &flags)) {
    if (bytes != NULL)
      *bytes = (rsize) transferred;
    return 0;
  }
  if (bytes != NULL)
    *bytes = 0;
  return (DWORD) WSAGetLastError ();
}

/* A receive also fails to tell that an earlier datagram bounced. */
static rboolean
r_ev_udp_iocp_is_bounce (RSocketStatus res)
{
  return res == R_SOCKET_CONN_RESET || res == R_SOCKET_CONN_REFUSED;
}

/* A failure ends receiving, which nothing else would tell, unless it is a bounce. */
static void
r_ev_udp_iocp_recv_next (REvUDP * evudp)
{
  RSocketStatus res;

  while (evudp->iocp_recv_active && evudp->iocp_recv_buf == NULL && !evudp->recv_waiting &&
      !r_ev_loop_has_ended (evudp->evio.loop) &&
      (res = r_ev_udp_iocp_post_recv (evudp)) != R_SOCKET_OK) {
    if (res != R_SOCKET_OOM) {
      evudp->iocp_recv_active = r_ev_udp_iocp_is_bounce (res);
    } else if (evudp->iocp_recv_active && evudp->iocp_recv_buf == NULL) {
      r_ev_udp_recv_wait (evudp);
    }
    if (evudp->error != NULL)
      evudp->error (evudp->error_data, evudp, res);
  }
}

static void
r_ev_udp_recv_retry (rpointer data, REvLoop * loop)
{
  REvUDP * evudp = r_ev_udp_ref (data);
  (void) loop;

  evudp->recv_waiting = FALSE;
  r_ev_udp_iocp_recv_next (evudp);
  r_ev_udp_unref (evudp);
}

static void
r_ev_udp_iocp_recv_deliver (REvUDP * evudp, RBuffer * buf, RSocketAddress * addr)
{
  /* Without its sender the datagram is lost. */
  if (R_LIKELY (addr != NULL)) {
    evudp->recv (evudp->recv_data, buf, addr, evudp);
    r_socket_address_unref (addr);
  } else if (evudp->error != NULL) {
    evudp->error (evudp->error_data, evudp, R_SOCKET_OOM);
  }
  r_buffer_unref (buf);
  r_ev_udp_iocp_recv_next (evudp);
}

static void
r_ev_udp_iocp_recv_resume (rpointer data, REvLoop * loop)
{
  REvUDP * evudp = data;
  RBuffer * buf;
  RSocketStatus res;
  (void) loop;

  if (!evudp->iocp_recv_active)
    return;
  if ((buf = evudp->iocp_recv_held) != NULL) {
    evudp->iocp_recv_held = NULL;
    r_ev_udp_iocp_recv_deliver (evudp, buf, evudp->iocp_recv_held_addr);
  } else if ((res = evudp->iocp_recv_bounced) != R_SOCKET_OK) {
    evudp->iocp_recv_bounced = R_SOCKET_OK;
    if (evudp->error != NULL)
      evudp->error (evudp->error_data, evudp, res);
    r_ev_udp_iocp_recv_next (evudp);
  }
}

static void
r_ev_udp_iocp_recv_complete (REvIOCPOp * op, REvLoop * loop, rsize bytes)
{
  REvUDP * evudp = op->data;
  RBuffer * buf = evudp->iocp_recv_buf;
  rsize got = 0;
  DWORD err;
  (void) loop;
  (void) bytes;

  err = r_ev_udp_iocp_result (evudp, op, &got);
  r_buffer_unmap (buf, &evudp->iocp_recv_map);
  evudp->iocp_recv_buf = NULL;

  if (err == 0) {
    /* A zero-length datagram is valid: deliver an empty buffer, not EOS. */
    RSocketAddress * addr = r_socket_address_new_from_native (
        &evudp->iocp_recv_addr, (rsize) evudp->iocp_recv_addrlen);
    r_buffer_set_size (buf, got);
    if (evudp->iocp_recv_active) {
      r_ev_udp_iocp_recv_deliver (evudp, buf, addr);
    } else {
      /* Stopped, but the op completed before the cancel took effect. The user data
       * may be gone, so don't call back. */
      evudp->iocp_recv_held = buf;
      evudp->iocp_recv_held_addr = addr;
    }
  } else if (!evudp->iocp_recv_active) {
    r_buffer_unref (buf);
  } else if (err == ERROR_OPERATION_ABORTED) {
    /* Restarted before the cancelled op completed. */
    r_buffer_unref (buf);
    r_ev_udp_iocp_recv_next (evudp);
  } else {
    r_buffer_unref (buf);
    R_LOG_ERROR ("loop %p evio "R_EV_IO_FORMAT" recv err %lu",
        evudp->evio.loop, R_EV_IO_ARGS (evudp), (unsigned long) err);
    if (evudp->error != NULL)
      evudp->error (evudp->error_data, evudp, r_ev_udp_iocp_status (err));
    /* The socket stays usable on a datagram error; keep receiving. */
    r_ev_udp_iocp_recv_next (evudp);
  }

  r_ev_udp_unref (evudp);
}

static RSocketStatus
r_ev_udp_iocp_post_recv (REvUDP * evudp)
{
  RBuffer * buf;
  DWORD err;

  if (R_UNLIKELY (r_ev_loop_has_ended (evudp->evio.loop)))
    return R_SOCKET_CANCELED;
  if (!r_ev_udp_iocp_associate (evudp))
    return R_SOCKET_ERROR;
  if ((buf = evudp->alloc (evudp->recv_data, evudp)) == NULL)
    return R_SOCKET_OOM;
  /* The callback may have stopped, or stopped and already restarted. */
  if (!evudp->iocp_recv_active || evudp->iocp_recv_buf != NULL) {
    r_buffer_unref (buf);
    return R_SOCKET_OK;
  }
  if (!r_buffer_map (buf, &evudp->iocp_recv_map, R_MEM_MAP_WRITE)) {
    r_buffer_unref (buf);
    return R_SOCKET_OOM;
  }
  evudp->iocp_recv_buf = buf;
  evudp->iocp_recv_flags = 0;
  evudp->iocp_recv_addrlen = (INT) sizeof (evudp->iocp_recv_addr);

  r_ev_iocp_op_init (&evudp->iocp_recv, r_ev_udp_iocp_recv_complete, evudp);
  evudp->iocp_recv.wbuf.buf = (CHAR *) evudp->iocp_recv_map.data;
  evudp->iocp_recv.wbuf.len = r_ev_iocp_wsabuf_len (evudp->iocp_recv_map.size);
  r_ev_udp_ref (evudp);
  r_ev_loop_iocp_submit (&evudp->evio);
  if (WSARecvFrom (R_EV_UDP_IOCP_SOCKET (evudp), &evudp->iocp_recv.wbuf, 1, NULL,
        &evudp->iocp_recv_flags, (struct sockaddr *) &evudp->iocp_recv_addr,
        &evudp->iocp_recv_addrlen, &evudp->iocp_recv.overlapped, NULL) == 0 ||
      r_ev_iocp_op_completes (&evudp->iocp_recv, err = (DWORD) WSAGetLastError ()))
    return R_SOCKET_OK;

  R_LOG_ERROR ("loop %p evio "R_EV_IO_FORMAT" WSARecvFrom failed %lu",
      evudp->evio.loop, R_EV_IO_ARGS (evudp), (unsigned long) err);
  r_ev_loop_iocp_unsubmit (&evudp->evio);
  r_buffer_unmap (buf, &evudp->iocp_recv_map);
  r_buffer_unref (buf);
  evudp->iocp_recv_buf = NULL;
  r_ev_udp_unref (evudp);
  return r_ev_udp_iocp_status (err);
}

static void
r_ev_udp_iocp_send_complete (REvIOCPOp * op, REvLoop * loop, rsize bytes)
{
  REvUDP * evudp = op->data;
  REvUDPSendCtx * ctx = r_queue_peek (&evudp->qsend);
  DWORD err;
  (void) loop;
  (void) bytes;

  evudp->iocp_send_active = FALSE;
  err = r_ev_udp_iocp_result (evudp, op, NULL);
  if (ctx != NULL) {
    r_buffer_unmap (ctx->buf, &evudp->iocp_send_map);
    r_queue_pop (&evudp->qsend);
    if (err == 0) {
      if (ctx->done != NULL)
        ctx->done (ctx->data, ctx->buf, ctx->addr, evudp);
    } else if (err != ERROR_OPERATION_ABORTED) {
      R_LOG_ERROR ("loop %p evio "R_EV_IO_FORMAT" send err %lu",
          evudp->evio.loop, R_EV_IO_ARGS (evudp), (unsigned long) err);
      if (evudp->error != NULL)
        evudp->error (evudp->error_data, evudp, r_ev_udp_iocp_status (err));
    }
    r_ev_udp_send_ctx_clear (ctx);
    r_free (ctx);
    if (!r_socket_is_closed (evudp->socket))
      r_ev_udp_iocp_post_send (evudp);
  }

  r_ev_udp_unref (evudp);
}

/* A datagram that can't be sent doesn't hold up the others. */
static void
r_ev_udp_iocp_send_failed (REvUDP * evudp, RSocketStatus res)
{
  REvUDPSendCtx * ctx = r_queue_pop (&evudp->qsend);

  if (evudp->error != NULL)
    evudp->error (evudp->error_data, evudp, res);
  r_ev_udp_send_ctx_free (ctx);
}

static void
r_ev_udp_iocp_post_send (REvUDP * evudp)
{
  REvUDPSendCtx * ctx;
  DWORD err;

  r_ev_udp_ref (evudp);
  /* A callback which sends has already posted the head. */
  while (!evudp->iocp_send_active && (ctx = r_queue_peek (&evudp->qsend)) != NULL) {
    if (R_UNLIKELY (r_ev_loop_has_ended (evudp->evio.loop))) {
      r_ev_udp_iocp_send_failed (evudp, R_SOCKET_CANCELED);
      continue;
    }
    if (!r_buffer_map (ctx->buf, &evudp->iocp_send_map, R_MEM_MAP_READ)) {
      r_ev_udp_iocp_send_failed (evudp, R_SOCKET_OOM);
      continue;
    }
    if (evudp->iocp_send_map.size > (rsize) 0xFFFFFFFFu) {
      r_buffer_unmap (ctx->buf, &evudp->iocp_send_map);
      r_ev_udp_iocp_send_failed (evudp, R_SOCKET_MSG_SIZE);
      continue;
    }

    r_ev_iocp_op_init (&evudp->iocp_send, r_ev_udp_iocp_send_complete, evudp);
    evudp->iocp_send.wbuf.buf = (CHAR *) evudp->iocp_send_map.data;
    evudp->iocp_send.wbuf.len = (ULONG) evudp->iocp_send_map.size;
    evudp->iocp_send_active = TRUE;
    r_ev_udp_ref (evudp);
    r_ev_loop_iocp_submit (&evudp->evio);
    if (WSASendTo (R_EV_UDP_IOCP_SOCKET (evudp), &evudp->iocp_send.wbuf, 1, NULL, 0,
          (const struct sockaddr *) &ctx->addr->addr, (int) ctx->addr->addrlen,
          &evudp->iocp_send.overlapped, NULL) == 0 ||
        r_ev_iocp_op_completes (&evudp->iocp_send, err = (DWORD) WSAGetLastError ()))
      break;

    R_LOG_ERROR ("loop %p evio "R_EV_IO_FORMAT" WSASendTo failed %lu",
        evudp->evio.loop, R_EV_IO_ARGS (evudp), (unsigned long) err);
    r_ev_loop_iocp_unsubmit (&evudp->evio);
    r_buffer_unmap (ctx->buf, &evudp->iocp_send_map);
    evudp->iocp_send_active = FALSE;
    r_ev_udp_unref (evudp);
    r_ev_udp_iocp_send_failed (evudp, r_ev_udp_iocp_status (err));
  }
  r_ev_udp_unref (evudp);
}

#endif /* R_OS_WIN32 && !R_EV_USE_RPOLL */

rboolean
r_ev_udp_recv_start (REvUDP * evudp,
    REvUDPBufferAllocFunc alloc, REvUDPBufferFunc recv,
    rpointer data, RDestroyNotify datanotify)
{
  if (R_UNLIKELY (recv == NULL)) return FALSE;
  if (R_UNLIKELY (evudp->recv_iocb_ctx != NULL)) return FALSE;
  if (R_UNLIKELY (evudp->recv_retry == NULL &&
        (evudp->recv_retry = r_clock_entry_new ((RFunc)r_ev_udp_recv_retry,
          evudp, evudp->evio.loop)) == NULL)) return FALSE;

#if defined (R_OS_WIN32) && !defined (R_EV_USE_RPOLL)
  if (R_UNLIKELY (evudp->iocp_recv_active)) return FALSE;
  if (alloc == NULL)
    alloc = r_ev_udp_buffer_alloc_default;
  if (evudp->recv_datanotify != NULL)
    evudp->recv_datanotify (evudp->recv_data);
  evudp->alloc = alloc;
  evudp->recv = recv;
  evudp->recv_data = data;
  evudp->recv_datanotify = datanotify;
  evudp->iocp_recv_active = TRUE;
  /* A cancelled receive is still in flight: its completion carries on for us. */
  if (evudp->iocp_recv_buf != NULL)
    return TRUE;
  if (evudp->iocp_recv_held == NULL) {
    RSocketStatus res;

    if ((res = r_ev_udp_iocp_post_recv (evudp)) == R_SOCKET_OK)
      return TRUE;
    if (!r_ev_udp_iocp_is_bounce (res)) {
      evudp->iocp_recv_active = FALSE;
      evudp->recv = NULL;
      evudp->recv_datanotify = NULL;
      return FALSE;
    }
    evudp->iocp_recv_bounced = res;
  }
  if (r_ev_loop_add_callback (evudp->evio.loop, FALSE,
      r_ev_udp_iocp_recv_resume, r_ev_udp_ref (evudp), r_ev_udp_unref))
    return TRUE;
  evudp->iocp_recv_active = FALSE;
  evudp->recv = NULL;
  evudp->recv_datanotify = NULL;
  r_ev_udp_unref (evudp);
  return FALSE;
#else
  if ((evudp->recv_iocb_ctx = r_ev_io_start (&evudp->evio, R_EV_IO_READABLE,
      r_ev_udp_recv_ready, data, datanotify))) {
    if (alloc == NULL)
      alloc = r_ev_udp_buffer_alloc_default;

    evudp->alloc = alloc;
    evudp->recv = recv;
    evudp->recv_data = data;
    return TRUE;
  }

  return FALSE;
#endif
}

rboolean
r_ev_udp_recv_stop (REvUDP * evudp)
{
#if defined (R_OS_WIN32) && !defined (R_EV_USE_RPOLL)
  /* Stop re-arming and cancel any in-flight WSARecvFrom. It may already have
   * completed; the completion checks iocp_recv_active before calling back. */
  RDestroyNotify datanotify = evudp->recv_datanotify;

  evudp->iocp_recv_active = FALSE;
  evudp->recv_datanotify = NULL;
  r_ev_udp_recv_wait_stop (evudp);
  if (evudp->iocp_recv_buf != NULL)
    CancelIoEx ((HANDLE) evudp->socket->handle, &evudp->iocp_recv.overlapped);
  /* Last: it may start again, or drop the last reference. */
  if (datanotify != NULL)
    datanotify (evudp->recv_data);
  return TRUE;
#else
  /* Forget the watcher first, as its datanotify may call back in. */
  rpointer ctx = evudp->recv_iocb_ctx;

  evudp->recv_iocb_ctx = NULL;
  r_ev_udp_recv_wait_stop (evudp);
  return r_ev_io_stop (&evudp->evio, ctx);
#endif
}

void
r_ev_udp_set_error_handler (REvUDP * evudp, REvUDPErrorFunc error,
    rpointer data, RDestroyNotify datanotify)
{
  if (R_UNLIKELY (evudp == NULL)) return;

  if (evudp->error_datanotify != NULL)
    evudp->error_datanotify (evudp->error_data);
  evudp->error = error;
  evudp->error_data = data;
  evudp->error_datanotify = datanotify;
}

rboolean
r_ev_udp_send (REvUDP * evudp, RBuffer * buf,
    RSocketAddress * address, REvUDPBufferFunc done,
    rpointer data, RDestroyNotify datanotify)
{
  REvUDPSendCtx * ctx;
  rboolean ret;

  if (R_UNLIKELY (r_ev_loop_has_ended (evudp->evio.loop))) return FALSE;

  if ((ret = (ctx = r_mem_new (REvUDPSendCtx)) != NULL)) {
    ctx->buf = r_buffer_ref (buf);
    ctx->addr = r_socket_address_ref (address);
    ctx->done = done;
    ctx->data = data;
    ctx->datanotify = datanotify;
    ret = r_queue_push (&evudp->qsend, ctx) != NULL;

    if (ret && r_queue_size (&evudp->qsend) == 1) {
#if defined (R_OS_WIN32) && !defined (R_EV_USE_RPOLL)
      /* An unassociated (send-only) socket sends synchronously -- it delivers a
       * loopback datagram like a plain socket. A receiving socket is associated
       * with the port, where a synchronous send is not usable, so it sends with
       * an overlapped op. */
      if (evudp->iocp_associated)
        r_ev_udp_iocp_post_send (evudp);
      else
        ret = r_ev_loop_add_callback (evudp->evio.loop, TRUE,
            r_ev_udp_send_iocb_ev, r_ev_udp_ref (evudp), r_ev_udp_unref);
#else
      ret = r_ev_loop_add_callback (evudp->evio.loop, TRUE,
          r_ev_udp_send_iocb_ev, r_ev_udp_ref (evudp), r_ev_udp_unref);
#endif
      if (R_UNLIKELY (!ret)) {
        r_queue_pop (&evudp->qsend);
        r_ev_udp_unref (evudp);
      }
    }
    if (R_UNLIKELY (!ret)) {
      ctx->datanotify = NULL;   /* the data stays with the caller */
      r_ev_udp_send_ctx_clear (ctx);
      r_free (ctx);
    }
  }

  return ret;
}

rboolean
r_ev_udp_send_take (REvUDP * evudp, rpointer buffer, rsize size,
    RSocketAddress * address, REvUDPBufferFunc done,
    rpointer data, RDestroyNotify datanotify)
{
  RBuffer * buf;
  rboolean ret;

  if ((buf = r_buffer_new_take (buffer, size)) != NULL) {
    ret = r_ev_udp_send (evudp, buf, address, done, data, datanotify);
    r_buffer_unref (buf);
  } else {
    ret = FALSE;
  }

  return ret;
}

