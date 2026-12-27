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
#ifndef __R_EV_TCP_H__
#define __R_EV_TCP_H__

#if !defined(__RLIB_H_INCLUDE_GUARD__) && !defined(RLIB_COMPILATION)
#error "#include <rlib.h> only please."
#endif

/**
 * @file rlib/ev/revtcp.h
 * @brief Event-loop TCP source: connect, listen / accept, and
 * buffered async send / receive.
 */

#include <rlib/rtypes.h>

#include <rlib/ev/revio.h>
#include <rlib/ev/revloop.h>
#include <rlib/rbuffer.h>
#include <rlib/net/rsocketaddress.h>
#include <rlib/net/rsocket.h>
#include <rlib/rref.h>

/**
 * @defgroup r_evtcp Event-loop TCP
 * @ingroup r_ev
 *
 * @brief Asynchronous TCP sockets driven by an @ref REvLoop —
 * connect, listen / accept, and callback-based send / receive.
 *
 * Receiving uses a caller-supplied allocator callback (to provide the
 * @ref RBuffer each read fills) plus a receive callback. Callbacks fire on
 * the loop thread.
 *
 * @{
 */

R_BEGIN_DECLS

/** @brief Opaque, refcounted event-loop TCP socket. */
typedef struct REvTCP REvTCP;
/** @brief Allocate the buffer the next receive will fill. */
typedef RBuffer * (*REvTCPBufferAllocFunc) (rpointer data, REvTCP * evtcp);
/**
 * @brief Deliver a received / sent buffer. On the receive path a
 * @c NULL @p buf signals end-of-stream (a clean close, or — when no
 * error handler is installed — a receive error).
 */
typedef void (*REvTCPBufferFunc) (rpointer data, RBuffer * buf, REvTCP * evtcp);
/** @brief Connection-attempt result; @p status is 0 on success. */
typedef void (*REvTCPConnectedFunc) (rpointer data, REvTCP * evtcp, int status);
/** @brief Fired on a listening socket when a new connection @p newtcp is ready. */
typedef void (*REvTCPConnectionReadyFunc) (rpointer data, REvTCP * newtcp, REvTCP * listening);
/** @brief Fired on an asynchronous socket error; @p error is the failing @ref RSocketStatus. */
typedef void (*REvTCPErrorFunc) (rpointer data, REvTCP * evtcp, RSocketStatus error);

/** @brief Create an unconnected TCP socket of @p family on @p loop. */
R_API REvTCP * r_ev_tcp_new (RSocketFamily family, REvLoop * loop);
/**
 * @brief Create a TCP socket already bound to @p addr.
 *
 * @return The socket, or @c NULL if it can't be created or can't be bound,
 *         e.g. because the port is taken.
 */
R_API REvTCP * r_ev_tcp_new_bind (const RSocketAddress * addr, REvLoop * loop);
/**
 * @brief Close the connection gracefully: flush, half-close, then finish.
 *
 * Any data already queued with @ref r_ev_tcp_send is flushed to the peer
 * first; once the send queue is empty the write side is shut down (a TCP
 * @c FIN, so the peer reads end-of-stream) and the socket is closed.
 * Because the flush may take several loop iterations, the close is
 * asynchronous: @p close_cb fires on the loop thread once the socket is
 * fully closed (the queue drained and the handle released), never before.
 *
 * After the @c FIN it waits until the peer closes its side as well, or has
 * acknowledged everything. Closing the socket before that would reset the
 * connection if the peer still sends, and lose what it hasn't got yet. The wait
 * ends when the peer has taken nothing for 10 seconds. Some systems, e.g.
 * Windows, don't tell what it has taken. There it is at most 10 seconds, and
 * all of them for a peer that keeps its side open.
 *
 * Receiving is stopped immediately -- no further receive callbacks fire and
 * any unread inbound bytes are discarded; only the *write* side is drained.
 * A connection that breaks during the wait isn't reported to the error handler.
 * If the peer is not reading, a full kernel send buffer can hold the flush
 * (and therefore @p close_cb) off indefinitely; use @ref r_ev_tcp_abort when
 * a bounded, immediate teardown matters more than delivering queued bytes.
 *
 * Idempotent and safe to call from within the socket's own callbacks. Use
 * this for an orderly shutdown where the queued bytes must reach the peer
 * (e.g. a final response before closing a connection). The connection stays
 * until then, so the caller can drop its last reference right away.
 *
 * @param evtcp       the connection to close; @c NULL is a no-op.
 * @param close_cb    fired once, after the socket is fully closed; may be
 *                    @c NULL.
 * @param data        user data passed to @p close_cb.
 * @param datanotify  invoked on @p data when the close completes (or is
 *                    superseded); may be @c NULL.
 * @return @c TRUE if the close was initiated.
 *
 * @sa r_ev_tcp_abort
 */
R_API rboolean r_ev_tcp_close (REvTCP * evtcp, REvIOFunc close_cb,
    rpointer data, RDestroyNotify datanotify);
/**
 * @brief Close the connection immediately, discarding queued sends.
 *
 * The counterpart to @ref r_ev_tcp_close. Any bytes still queued with
 * @ref r_ev_tcp_send are dropped unsent, both directions are torn down at
 * once, and the socket is closed without waiting for a flush. The peer may
 * observe this as a connection reset rather than an orderly @c FIN.
 *
 * Receiving and sending stop immediately. @p close_cb still fires on the
 * loop thread once the handle is released, but -- unlike the graceful close
 * -- it is not gated on delivering queued data, so it completes promptly and
 * cannot stall on a stuck peer.
 *
 * Idempotent and safe to call from within the socket's own callbacks. Use
 * this for connection eviction / error teardown, or wherever pending output
 * is not worth waiting for.
 *
 * @param evtcp       the connection to abort; @c NULL is a no-op.
 * @param close_cb    fired once, after the socket is closed; may be @c NULL.
 * @param data        user data passed to @p close_cb.
 * @param datanotify  invoked on @p data when the close completes; may be
 *                    @c NULL.
 * @return @c TRUE if the abort was initiated.
 *
 * @sa r_ev_tcp_close
 */
R_API rboolean r_ev_tcp_abort (REvTCP * evtcp, REvIOFunc close_cb,
    rpointer data, RDestroyNotify datanotify);
/** @brief Take a reference (alias for @ref r_ref_ref). */
#define r_ev_tcp_ref r_ref_ref
/** @brief Drop a reference (alias for @ref r_ref_unref). */
#define r_ev_tcp_unref r_ref_unref

/** @brief The underlying socket (borrowed) for advanced socket configuration. */
R_API RSocket * r_ev_tcp_get_socket (const REvTCP * evtcp);
/** @brief Local address the socket is bound to. */
R_API RSocketAddress * r_ev_tcp_get_local_address (const REvTCP * evtcp);
/** @brief Remote (peer) address of a connected socket. */
R_API RSocketAddress * r_ev_tcp_get_remote_address (const REvTCP * evtcp);

/** @brief Bind to @p address; @p reuse sets @c SO_REUSEADDR. */
R_API RSocketStatus r_ev_tcp_bind (REvTCP * evtcp,
    const RSocketAddress * address, rboolean reuse);
/** @brief Synchronously accept one pending connection on a listening socket. */
R_API REvTCP * r_ev_tcp_accept (REvTCP * evtcp, RSocketStatus * res);
/**
 * @brief Begin connecting to @p address; @p connected fires with the result.
 *
 * One connection can be under way at a time. If it fails, @p connected may start
 * another one, though not every system lets the same socket try again.
 *
 * @param evtcp       the socket to connect.
 * @param address     where to connect it to.
 * @param connected   called with the result.
 * @param data        user data passed to @p connected.
 * @param datanotify  invoked on @p data after @p connected; may be @c NULL.
 * @return @ref R_SOCKET_WOULD_BLOCK if it is under way. Otherwise a failure, and
 *         neither @p connected nor @p datanotify is called.
 */
R_API RSocketStatus r_ev_tcp_connect (REvTCP * evtcp, const RSocketAddress * address,
    REvTCPConnectedFunc connected, rpointer data, RDestroyNotify datanotify);
/**
 * @brief Listen with @p backlog; @p connection fires per incoming connection.
 *
 * If a connection can't be accepted, e.g. because the process is out of
 * descriptors, it is tried again a little later. On macOS that connection is
 * lost, and the ones after it are accepted.
 *
 * @param evtcp       the socket to listen on.
 * @param backlog     how many connections can wait to be accepted.
 * @param connection  called with each connection.
 * @param data        user data passed to @p connection.
 * @param datanotify  invoked on @p data once it is no longer used; may be
 *                    @c NULL.
 * @return A negative status on failure. @p datanotify isn't called then.
 */
R_API RSocketStatus r_ev_tcp_listen (REvTCP * evtcp, ruint8 backlog,
    REvTCPConnectionReadyFunc connection, rpointer data, RDestroyNotify datanotify);

/**
 * @brief Start receiving; @p alloc provides each buffer, @p recv
 * delivers the bytes read.
 *
 * Connect the socket first. A connection that was lost since may be found out
 * here or later depending on the platform; in the latter case the callbacks
 * report it, so handle both.
 *
 * @param evtcp       the connection to receive from.
 * @param alloc       provides the buffers; @c NULL for a default.
 * @param recv        called with the data, see @ref REvTCPBufferFunc.
 * @param data        user data passed to @p alloc and @p recv.
 * @param datanotify  invoked on @p data once it is no longer used; may be
 *                    @c NULL.
 * @return @c FALSE if nothing was started, because @p recv is @c NULL, the
 *         connection is closed, it is receiving already, or it can't be
 *         watched. @p datanotify isn't called then.
 */
R_API rboolean r_ev_tcp_recv_start (REvTCP * evtcp,
    REvTCPBufferAllocFunc alloc, REvTCPBufferFunc recv,
    rpointer data, RDestroyNotify datanotify);
/**
 * @brief Stop receiving. The callbacks aren't called again, and data which has
 * arrived in the meantime is kept for the next @ref r_ev_tcp_recv_start.
 *
 * The @c datanotify given at the start runs here.
 */
R_API rboolean r_ev_tcp_recv_stop (REvTCP * evtcp);
/**
 * @brief Install a handler for asynchronous socket errors (a failed
 * receive or send, or an error event reported by the loop).
 *
 * On a receive error the handler is invoked in place of the @c recv
 * end-of-stream notification (a @c NULL buffer), so it can tell a
 * peer/socket failure apart from a clean close; with no handler
 * installed, a receive error falls back to that end-of-stream
 * notification.
 *
 * The handler may fire more than once for a connection (for example a
 * receive-path error followed by a separate error event), so it should
 * be idempotent — e.g. close the socket only once. Replaces any
 * previously installed handler (invoking the previous @p datanotify on
 * its data); pass @c NULL @p error to clear it.
 */
R_API void r_ev_tcp_set_error_handler (REvTCP * evtcp,
    REvTCPErrorFunc error, rpointer data, RDestroyNotify datanotify);
/** @brief Send @p buf without a completion callback. */
#define r_ev_tcp_send_and_forget(evtcp, buf) r_ev_tcp_send (evtcp, buf, NULL, NULL, NULL)
/**
 * @brief Send @p buf, after what is queued already.
 *
 * It can be called right after @ref r_ev_tcp_connect as well. What is sent before
 * the connection is there goes out after @c connected was called.
 *
 * @param evtcp       the connection to send on.
 * @param buf         the data; a reference is kept until it is sent.
 * @param done        fires when all of @p buf is written; may be @c NULL.
 * @param data        user data passed to @p done.
 * @param datanotify  invoked on @p data after @p done, or when the buffer is
 *                    dropped because it can't be sent; may be @c NULL.
 * @return @c TRUE if @p buf was queued. A send that fails after that is
 *         reported to the handler set with @ref r_ev_tcp_set_error_handler.
 *         @c FALSE if the connection is closed, being closed or has failed to
 *         send before, or without memory for it. Neither @p done nor
 *         @p datanotify is called then.
 */
R_API rboolean r_ev_tcp_send (REvTCP * evtcp, RBuffer * buf,
    REvTCPBufferFunc done, rpointer data, RDestroyNotify datanotify);
/** @brief Send @p size bytes from @p buffer, taking ownership of it. */
R_API rboolean r_ev_tcp_send_take (REvTCP * evtcp, rpointer buffer, rsize size,
    REvTCPBufferFunc done, rpointer data, RDestroyNotify datanotify);
/** @brief Send a copy of @p size bytes from @p buffer. */
R_API rboolean r_ev_tcp_send_dup (REvTCP * evtcp, rconstpointer buffer, rsize size,
    REvTCPBufferFunc done, rpointer data, RDestroyNotify datanotify);

R_END_DECLS

/** @} */

#endif /* __R_EV_TCP_H__ */

