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
#include "../net/rsocket-private.h"
#include "rrtc-private.h"
#include "../rclock-private.h"
#include "../rstr-private.h"
#include "../ev/rev-private.h"
#include <rlib/rtc/rrtcicetransport.h>

#include <rlib/rassert.h>
#include <rlib/rmem.h>
#include <rlib/rrand.h>
#include <rlib/rstr.h>

#include <rlib/ev/revtcp.h>
#include <rlib/net/proto/rstun.h>
#include <rlib/types/rendianness.h>

/* Connectivity-check retransmission: RFC 8445 uses an RTO with backoff;
 * we keep a fixed interval and a bounded retry count, enough to ride out
 * loss without a full timer state machine. */
#define R_RTC_ICE_CHECK_RTO       (500 * R_MSECOND)
#define R_RTC_ICE_CHECK_MAX_SENDS 7

/* Ta: minimum spacing between ordinary connectivity checks (RFC 8445 14.2),
 * so a large check list is paced instead of blasted at once. */
#define R_RTC_ICE_TA              (50 * R_MSECOND)

/* How long a TCP connection has to come up, in which a system tries about four times. */
#define R_RTC_ICE_TCP_CONNECT     (10 * R_SECOND)

/* After the close, what was sent on the selected TCP connection has this long to get out. It has
 * the same again each time that the peer took some of it, but only so many times. */
#define R_RTC_ICE_TCP_LINGER      R_SECOND
#define R_RTC_ICE_TCP_LINGER_MAX  10

/* No more media is queued than that when the peer doesn't take it as fast as it is sent. */
#define R_RTC_ICE_TCP_TX_MAX      (1024 * 1024)

/* RFC 7675 section 5.1: the consent to send that the peer gives with a response expires, so it
 * is asked for again at random intervals, which are 5 s on average. */
#define R_RTC_ICE_CONSENT_EXPIRY  (30 * R_SECOND)
#define R_RTC_ICE_CONSENT_MIN     (4 * R_SECOND)
#define R_RTC_ICE_CONSENT_SPREAD  (2 * R_SECOND)

/* A STUN message / media packet over TCP is framed with a 2-byte
 * big-endian length prefix (RFC 4571, as ICE-TCP mandates in RFC 6544). */
#define R_RTC_ICE_TCP_FRAME_HDR   2
/* Bound the passive side against accept floods and reassembly-buffer growth
 * from an unauthenticated peer. */
#define R_RTC_ICE_TCP_MAX_CONNS   64
#define R_RTC_ICE_MAX_PRFLX       100
#define R_RTC_ICE_TCP_RX_MAX      (4 * (R_RTC_ICE_TCP_FRAME_HDR + 0xffff))

static rboolean
r_rtc_ice_timer_init (RRtcIceTimer * timer, REvFunc cb, rpointer data)
{
  timer->armed = FALSE;
  return (timer->entry = r_clock_entry_new ((RFunc) cb, data, NULL)) != NULL;
}

static void
r_rtc_ice_timer_cancel (RRtcIceTimer * timer, REvLoop * loop)
{
  if (timer->armed)
    r_ev_loop_cancel_timer (loop, timer->entry);
  timer->armed = FALSE;
}

static void
r_rtc_ice_timer_arm (RRtcIceTimer * timer, REvLoop * loop, RClockTimeDiff delay)
{
  r_rtc_ice_timer_cancel (timer, loop);
  r_ev_loop_add_entry_later (loop, timer->entry, delay);
  timer->armed = TRUE;
}

static void
r_rtc_ice_timer_clear (RRtcIceTimer * timer, REvLoop * loop)
{
  r_rtc_ice_timer_cancel (timer, loop);
  if (timer->entry != NULL)
    r_clock_entry_unref (timer->entry);
  timer->entry = NULL;
}

/* From the loop, as the state changes in the middle of what a callback may put an end to. */
static void
r_rtc_ice_tell_state (rpointer data, REvLoop * loop)
{
  RRtcIceTransport * ice = data;
  (void) loop;

  ice->state_timer.armed = FALSE;
  if (ice->on_state != NULL && ice->told_state != ice->state) {
    ice->told_state = ice->state;
    ice->on_state (ice->on_state_data, ice, ice->state);
  }
}

static void
r_rtc_ice_set_state (RRtcIceTransport * ice, RRtcIceState state)
{
  ice->state = state;
  if (ice->on_state != NULL && !ice->state_timer.armed)
    r_rtc_ice_timer_arm (&ice->state_timer, ice->loop, 0);
}

typedef struct RRtcIceTcpConn RRtcIceTcpConn;
typedef struct RRtcIceTurnAlloc RRtcIceTurnAlloc;

typedef enum {
  R_RTC_ICE_CHECK_FROZEN = 0,
  R_RTC_ICE_CHECK_WAITING,
  R_RTC_ICE_CHECK_IN_PROGRESS,
  R_RTC_ICE_CHECK_SUCCEEDED,
  R_RTC_ICE_CHECK_FAILED,
} RRtcIceCheckState;

typedef struct {
  RRtcIceCandidate * local;   /* owned; keys the socket in candidateSockets */
  RRtcIceCandidate * remote;  /* owned */
  REvUDP * udp;               /* borrowed: the local UDP socket (NULL for TCP) */
  RRtcIceTcpConn * conn;      /* borrowed: the TCP connection (NULL for UDP) */
  RRtcIceTurnAlloc * alloc;   /* borrowed: TURN allocation (NULL unless relay local) */
  ruint64 priority;           /* pair priority (RFC 8445 6.1.2.3) */

  RRtcIceCheckState state;
  rboolean nominating;        /* our in-flight check carries USE-CANDIDATE */
  rboolean peer_use_candidate;/* controlled: peer nominated this pair */
  ruint8 tid[R_STUN_TRANSACTION_ID_SIZE];
  rboolean has_tid;           /* FALSE until the PRNG delivers an id */
  RRtcIceRole role;           /* the one that our in-flight check claims */
  ruint nsent;

  RRtcIceTransport * ice;     /* borrowed back-pointer for the timer cb */
  RRtcIceTimer timer;         /* retransmission */
} RRtcIceCheckPair;

/* tcptype (RFC 6544): an active candidate dials out, a passive one listens. */
typedef enum {
  R_RTC_ICE_TCP_NONE = 0,
  R_RTC_ICE_TCP_ACTIVE,
  R_RTC_ICE_TCP_PASSIVE,
} RRtcIceTcpType;

/* An established (accepted or connected) ICE-TCP byte stream, carrying
 * length-prefixed STUN / media frames to one peer. */
struct RRtcIceTcpConn {
  RRtcIceTransport * ice;     /* borrowed */
  REvTCP * tcp;               /* owned */
  RRtcIceCandidate * local;   /* owned: local TCP candidate (base) */
  RRtcIceCandidate * remotecand; /* owned: remote candidate (active dials it); NULL passive */
  RSocketAddress * remote;    /* owned: peer address */
  rboolean up;                /* connected / accepted and receiving */
  rboolean late;              /* made after a pair was selected */
  RRtcIceTimer timer;         /* until it is up, when we dial */

  ruint8 * rx;                /* reassembly accumulator */
  rsize rxlen;
  rsize rxalloc;
};

/* Where an inbound STUN message came from, so a reply / triggered check
 * goes back the same way (a UDP socket + peer address, or a TCP conn). */
typedef struct {
  REvUDP * udp;
  RRtcIceTcpConn * conn;
  RRtcIceCandidate * local;
  RSocketAddress * addr;
  RRtcIceTurnAlloc * alloc;   /* set when the frame arrived via a TURN relay */
} RRtcIceSrc;

/* candidateSockets keeps a NULL value for candidates that are added but
 * not yet bound, and close() resets bound sockets back to NULL -- so the
 * value destructor has to tolerate NULL. */
static void
r_rtc_ice_udp_destroy (rpointer udp)
{
  if (udp != NULL)
    r_ev_udp_unref (udp);
}

static void
r_rtc_ice_check_pair_free (rpointer data)
{
  RRtcIceCheckPair * pair = data;

  r_rtc_ice_timer_clear (&pair->timer, pair->ice->loop);
  r_rtc_ice_candidate_unref (pair->local);
  r_rtc_ice_candidate_unref (pair->remote);
  r_free (pair);
}

/* A STUN Binding request outstanding to a STUN server, discovering the
 * server-reflexive address of its base host socket. */
typedef struct {
  RRtcIceTransport * ice;     /* borrowed */
  RRtcIceCandidate * base;    /* owned: the host candidate reflected */
  REvUDP * udp;               /* borrowed: base's socket */
  RSocketAddress * server;    /* owned: the STUN server */
  ruint8 tid[R_STUN_TRANSACTION_ID_SIZE];
  rboolean has_tid;           /* FALSE until the PRNG delivers an id */
  ruint nsent;
  RRtcIceTimer timer;
} RRtcIceSrflxReq;

static void
r_rtc_ice_srflx_req_free (rpointer data)
{
  RRtcIceSrflxReq * req = data;

  r_rtc_ice_timer_clear (&req->timer, req->ice->loop);
  r_rtc_ice_candidate_unref (req->base);
  r_socket_address_unref (req->server);
  r_free (req);
}

static void
r_rtc_ice_tcp_conn_free (rpointer data)
{
  RRtcIceTcpConn * conn = data;

  r_rtc_ice_timer_clear (&conn->timer, conn->ice->loop);
  if (conn->tcp != NULL) {
    r_ev_tcp_set_error_handler (conn->tcp, NULL, NULL, NULL);
    r_ev_tcp_recv_stop (conn->tcp);
    r_ev_tcp_abort (conn->tcp, NULL, NULL, NULL);
    r_ev_tcp_unref (conn->tcp);
  }
  r_rtc_ice_candidate_unref (conn->local);
  if (conn->remotecand != NULL)
    r_rtc_ice_candidate_unref (conn->remotecand);
  if (conn->remote != NULL)
    r_socket_address_unref (conn->remote);
  r_free (conn->rx);
  r_free (conn);
}

typedef struct {
  REvTCP * tcp;               /* borrowed: it frees this when it's closed */
  REvLoop * loop;             /* likewise */
  RRtcIceTimer timer;
  ruint64 taken;              /* by the peer, as of when it was armed */
  ruint count;
} RRtcIceTcpLinger;

static void
r_rtc_ice_tcp_linger_free (rpointer data)
{
  RRtcIceTcpLinger * linger = data;

  r_rtc_ice_timer_clear (&linger->timer, linger->loop);
  r_free (linger);
}

static void
r_rtc_ice_tcp_linger_end (rpointer data, REvLoop * loop)
{
  RRtcIceTcpLinger * linger = data;
  ruint64 taken = r_ev_tcp_get_taken (linger->tcp);
  (void) loop;

  linger->timer.armed = FALSE;
  if (taken != linger->taken && ++linger->count < R_RTC_ICE_TCP_LINGER_MAX) {
    linger->taken = taken;
    r_rtc_ice_timer_arm (&linger->timer, linger->loop, R_RTC_ICE_TCP_LINGER);
  } else {
    r_ev_tcp_abort (linger->tcp, NULL, NULL, NULL);
  }
}

/* The last that is sent tells the peer that it's over, which is still queued. A peer that
 * doesn't read can't keep the connection for long. */
static void
r_rtc_ice_tcp_conn_linger (RRtcIceTcpConn * conn)
{
  RRtcIceTcpLinger * linger;

  if (R_UNLIKELY ((linger = r_mem_new0 (RRtcIceTcpLinger)) == NULL))
    return;
  linger->tcp = conn->tcp;
  linger->loop = conn->ice->loop;
  if (R_UNLIKELY (!r_rtc_ice_timer_init (&linger->timer, r_rtc_ice_tcp_linger_end, linger))) {
    r_free (linger);
    return;
  }

  r_ev_tcp_set_error_handler (conn->tcp, NULL, NULL, NULL);
  linger->taken = r_ev_tcp_get_taken (conn->tcp);
  r_ev_tcp_close (conn->tcp, NULL, linger, r_rtc_ice_tcp_linger_free);
  if (!R_EV_IO_IS_CLOSED (((REvIO *) conn->tcp)))
    r_rtc_ice_timer_arm (&linger->timer, linger->loop, R_RTC_ICE_TCP_LINGER);
  r_ev_tcp_unref (conn->tcp);
  conn->tcp = NULL;
}

static void
r_rtc_ice_consent_stop (RRtcIceTransport * ice)
{
  r_rtc_ice_timer_cancel (&ice->consent_timer, ice->loop);
  r_rtc_ice_timer_cancel (&ice->expiry_timer, ice->loop);
  ice->consent_open = 0;
}

static RRtcIceTcpType r_rtc_ice_candidate_tcptype (RRtcIceCandidate * cand);
static void r_rtc_ice_schedule_redial (RRtcIceTransport * ice);
static rboolean r_rtc_ice_nominate_next (RRtcIceTransport * ice);
static void r_rtc_ice_maybe_failed (RRtcIceTransport * ice);

/* Tear down a live TCP connection, invalidating the borrowed references to
 * it that the selected path and any check pairs hold, before freeing it.
 * (Not used at transport teardown, where ice->checks is already gone.) */
static void
r_rtc_ice_drop_conn (RRtcIceTransport * ice, RRtcIceTcpConn * conn)
{
  rboolean nominating = FALSE, failed = FALSE;
  rsize i;

  if (ice->selected_conn == conn) {
    ice->selected_conn = NULL;
    ice->send = NULL;
    r_rtc_ice_consent_stop (ice);
    if (ice->state == R_RTC_ICE_STATE_CONNECTED) {
      r_rtc_ice_set_state (ice, R_RTC_ICE_STATE_DISCONNECTED);
      /* A peer that is gone doesn't dial again, nor does it answer when we do. */
      r_rtc_ice_timer_arm (&ice->expiry_timer, ice->loop, R_RTC_ICE_CONSENT_EXPIRY);
    }
  }
  for (i = r_ptr_array_size (ice->checks); i > 0; i--) {
    RRtcIceCheckPair * pair = r_ptr_array_get (ice->checks, i - 1);
    if (pair->conn != conn)
      continue;
    nominating |= pair->nominating;
    if (conn->remotecand == NULL) {
      /* The peer most likely dials from another port next time. In any case that
       * makes a new pair. */
      r_ptr_array_remove_first_fast (ice->remote, pair->remote);
      r_ptr_array_remove_idx_fast (ice->checks, i - 1);
      continue;
    }
    r_rtc_ice_timer_cancel (&pair->timer, ice->loop);
    pair->conn = NULL;
    pair->state = R_RTC_ICE_CHECK_FAILED;
    failed = TRUE;
  }
  r_ptr_array_remove_first (ice->tcpconns, conn);
  r_rtc_ice_schedule_redial (ice);
  if (!(nominating && r_rtc_ice_nominate_next (ice)) && failed)
    r_rtc_ice_maybe_failed (ice);
}

static void
r_rtc_ice_transport_free (RRtcIceTransport * ice)
{
  /* A socket can outlive its last reference here, and would call back with a
   * freed transport if it were still receiving. */
  if (ice->state != R_RTC_ICE_STATE_CLOSED)
    r_rtc_ice_transport_close (ice);
  if (ice->related != NULL)
    ice->related->related = NULL;

  r_rtc_ice_timer_clear (&ice->ta_timer, ice->loop);
  r_rtc_ice_timer_clear (&ice->redial_timer, ice->loop);
  r_rtc_ice_timer_clear (&ice->state_timer, ice->loop);
  r_rtc_ice_timer_clear (&ice->consent_timer, ice->loop);
  r_rtc_ice_timer_clear (&ice->expiry_timer, ice->loop);
  if (ice->checks != NULL)    r_ptr_array_unref (ice->checks);
  if (ice->srflx != NULL)     r_ptr_array_unref (ice->srflx);
  if (ice->turn != NULL)      r_ptr_array_unref (ice->turn);
  if (ice->allocs != NULL)    r_ptr_array_unref (ice->allocs);
  if (ice->tcpconns != NULL)  r_ptr_array_unref (ice->tcpconns);
  if (ice->remote != NULL)    r_ptr_array_unref (ice->remote);

  if (ice->selected.local != NULL)
    r_rtc_ice_candidate_unref (ice->selected.local);
  if (ice->selected.remote != NULL)
    r_rtc_ice_candidate_unref (ice->selected.remote);
  if (ice->candidateSockets != NULL)
    r_hash_table_unref (ice->candidateSockets);
  if (ice->bindAddrs != NULL)
    r_hash_table_unref (ice->bindAddrs);

  r_free (ice->rpwd);
  r_free (ice->rufrag);
  r_free (ice->pwd);
  r_free (ice->ufrag);

  if (ice->loop != NULL)
    r_ev_loop_unref (ice->loop);

  if (ice->notify != NULL)
    ice->notify (ice->data);

  r_prng_unref (ice->prng);
  r_free (ice);
}

static void r_rtc_ice_ta_tick (rpointer data, REvLoop * loop);
static void r_rtc_ice_redial (rpointer data, REvLoop * loop);
static void r_rtc_ice_consent_ask (rpointer data, REvLoop * loop);
static void r_rtc_ice_consent_expired (rpointer data, REvLoop * loop);

RRtcIceTransport *
r_rtc_ice_transport_new (RPrng * prng,
    const rchar * ufrag, rssize usize, const rchar * pwd, rssize psize)
{
  RRtcIceTransport * ret;

  if ((ret = r_mem_new0 (RRtcIceTransport)) != NULL) {
    r_ref_init (ret, r_rtc_ice_transport_free);

    ret->prng = r_prng_ref (prng);
    ret->ufrag = r_strdup_size (ufrag, usize);
    ret->pwd = r_strdup_size (pwd, psize);
    ret->candidateSockets = r_hash_table_new_full (NULL, NULL,
        r_rtc_ice_candidate_unref, r_rtc_ice_udp_destroy);
    ret->bindAddrs = r_hash_table_new_full (NULL, NULL,
        r_rtc_ice_candidate_unref, r_ref_unref);
    ret->remote = r_ptr_array_new ();
    ret->checks = r_ptr_array_new ();
    ret->srflx = r_ptr_array_new ();
    ret->turn = r_ptr_array_new ();
    ret->allocs = r_ptr_array_new ();
    ret->tcpconns = r_ptr_array_new ();
    if (R_UNLIKELY (!r_rtc_ice_timer_init (&ret->ta_timer, r_rtc_ice_ta_tick, ret) ||
          !r_rtc_ice_timer_init (&ret->redial_timer, r_rtc_ice_redial, ret) ||
          !r_rtc_ice_timer_init (&ret->state_timer, r_rtc_ice_tell_state, ret) ||
          !r_rtc_ice_timer_init (&ret->consent_timer, r_rtc_ice_consent_ask, ret) ||
          !r_rtc_ice_timer_init (&ret->expiry_timer, r_rtc_ice_consent_expired, ret) ||
          (ufrag != NULL && ret->ufrag == NULL) || (pwd != NULL && ret->pwd == NULL) ||
          ret->candidateSockets == NULL || ret->bindAddrs == NULL ||
          ret->remote == NULL || ret->checks == NULL || ret->srflx == NULL ||
          ret->turn == NULL || ret->allocs == NULL || ret->tcpconns == NULL)) {
      ret->state = R_RTC_ICE_STATE_CLOSED;    /* there is nothing to close */
      r_rtc_ice_transport_unref (ret);
      return NULL;
    }
    if (!r_prng_fill (prng, (ruint8 *) &ret->tiebreaker, sizeof (ret->tiebreaker))) {
      r_rtc_ice_transport_unref (ret);
      return NULL;
    }
    R_LOG_TRACE ("RtcIceTransport %p new %s", ret, ret->ufrag);
  }

  return ret;
}

/* Make a transaction id for a new request. If the PRNG fails, @tid is left
 * as it was and nothing may be sent with it: an id that is not random lets
 * someone who can't see the request forge a response to it. */
static rboolean
r_rtc_ice_new_tid (RRtcIceTransport * ice, ruint8 * tid)
{
  ruint8 tmp[R_STUN_TRANSACTION_ID_SIZE];

  if (!r_prng_fill (ice->prng, tmp, sizeof (tmp))) {
    R_LOG_WARNING ("RtcIceTransport %p no transaction id, PRNG failed", ice);
    return FALSE;
  }

  r_memcpy (tid, tmp, sizeof (tmp));
  return TRUE;
}

/* Prefix @buf with a 2-byte big-endian length (RFC 4571 framing). */
static RBuffer *
r_rtc_ice_tcp_frame (RBuffer * buf)
{
  RBuffer * ret = NULL;
  RMemMapInfo in = R_MEM_MAP_INFO_INIT;

  if (!r_buffer_map (buf, &in, R_MEM_MAP_READ))
    return NULL;

  if (in.size <= 0xffff &&
      (ret = r_buffer_new_alloc (NULL, in.size + R_RTC_ICE_TCP_FRAME_HDR, NULL)) != NULL) {
    RMemMapInfo out = R_MEM_MAP_INFO_INIT;

    if (r_buffer_map (ret, &out, R_MEM_MAP_WRITE)) {
      r_store_be16 (out.data, (ruint16) in.size);
      r_memcpy (out.data + R_RTC_ICE_TCP_FRAME_HDR, in.data, in.size);
      r_buffer_unmap (ret, &out);
      r_buffer_set_size (ret, in.size + R_RTC_ICE_TCP_FRAME_HDR);
    } else {
      r_buffer_unref (ret);
      ret = NULL;
    }
  }

  r_buffer_unmap (buf, &in);
  return ret;
}

/* RTP or RTCP, by the first byte (RFC 7983). Unlike the rest, it is of no use when it is late. */
static rboolean
r_rtc_ice_is_media (RBuffer * buf)
{
  ruint8 b;

  return r_buffer_extract (buf, 0, &b, 1) == 1 && b >= 128 && b <= 191;
}

static rboolean
r_rtc_ice_tcp_send (RRtcIceTcpConn * conn, RBuffer * buf)
{
  RBuffer * framed;
  rboolean ret = FALSE;

  if (conn->tcp != NULL && r_ev_tcp_get_queued (conn->tcp) > R_RTC_ICE_TCP_TX_MAX &&
      r_rtc_ice_is_media (buf))
    return FALSE;
  if (conn->tcp != NULL && (framed = r_rtc_ice_tcp_frame (buf)) != NULL) {
    ret = r_ev_tcp_send_and_forget (conn->tcp, framed);
    r_buffer_unref (framed);
  }

  return ret;
}

static RRtcIceTcpType
r_rtc_ice_candidate_tcptype (RRtcIceCandidate * cand)
{
  rsize i, c;

  for (i = 0, c = r_rtc_ice_candidate_ext_count (cand); i < c; i++) {
    const RStrKV * kv = r_rtc_ice_candidate_get_ext (cand, i);
    if (kv == NULL ||
        r_str_chunk_casecmp (&kv->key, R_STR_WITH_SIZE_ARGS ("tcptype")) != 0)
      continue;
    if (r_str_chunk_casecmp (&kv->val, R_STR_WITH_SIZE_ARGS ("active")) == 0)
      return R_RTC_ICE_TCP_ACTIVE;
    if (r_str_chunk_casecmp (&kv->val, R_STR_WITH_SIZE_ARGS ("passive")) == 0)
      return R_RTC_ICE_TCP_PASSIVE;
  }
  return R_RTC_ICE_TCP_NONE;
}

/* Send @buf to @peer through the TURN allocation @alloc (Send indication or,
 * once bound, ChannelData). */
static rboolean r_rtc_ice_relay_send (RRtcIceTurnAlloc * alloc,
    RSocketAddress * peer, RBuffer * buf);

RRtcError
r_rtc_ice_transport_send_udp (rpointer rtc, RBuffer * buf)
{
  RRtcIceTransport * ice = rtc;
  REvUDP * udp;

  R_LOG_TRACE ("RtcIceTransport %p: %p:%"RSIZE_FMT, ice, buf, r_buffer_get_size (buf));

  /* The selected pair may be a TCP connection. */
  if (ice->selected_conn != NULL)
    return r_rtc_ice_tcp_send (ice->selected_conn, buf) ? R_RTC_OK : R_RTC_IO_ERROR;

  /* ...or a TURN relay allocation. */
  if (ice->selected_alloc != NULL)
    return r_rtc_ice_relay_send (ice->selected_alloc, ice->selected.remote->addr, buf) ?
        R_RTC_OK : R_RTC_IO_ERROR;

  if ((udp = r_hash_table_lookup (ice->candidateSockets, ice->selected.local)) != NULL) {
    if (!r_ev_udp_send (udp, buf, ice->selected.remote->addr, NULL, NULL, NULL))
      return R_RTC_IO_ERROR;
    return R_RTC_OK;
  }

  return R_RTC_WRONG_STATE;
}

RRtcError
r_rtc_ice_transport_send (RRtcIceTransport * ice, RBuffer * buf)
{
  if (R_UNLIKELY (ice == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (buf == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (ice->send == NULL)) return R_RTC_WRONG_STATE;
  return ice->send (ice, buf);
}

/* Send @buf back to the peer the message came from. */
static void
r_rtc_ice_reply (const RRtcIceSrc * src, RBuffer * buf)
{
  if (src->conn != NULL)
    r_rtc_ice_tcp_send (src->conn, buf);
  else if (src->alloc != NULL)
    r_rtc_ice_relay_send (src->alloc, src->addr, buf);
  else
    r_ev_udp_send (src->udp, buf, src->addr, NULL, NULL, NULL);
}

/* Ends the message in @buf. One that couldn't be signed is freed instead: it would be refused
 * for good, while one that isn't sent is retransmitted. */
static RBuffer *
r_rtc_ice_end_signed (RBuffer * buf, RMemMapInfo * info, RStunMsgCtx * ctx, rboolean is_signed)
{
  rsize size = r_stun_msg_end (ctx, TRUE);

  r_buffer_unmap (buf, info);
  if (R_UNLIKELY (!is_signed)) {
    r_buffer_unref (buf);
    return NULL;
  }
  r_buffer_set_size (buf, size);
  return buf;
}

static RBuffer *
r_rtc_ice_transport_create_stun_response_binding (RRtcIceTransport * ice,
    RSocketAddress * addr, const ruint8 transaction_id[R_STUN_TRANSACTION_ID_SIZE])
{
  RBuffer * ret;

  if ((ret = r_buffer_new_alloc (NULL, 1024, NULL)) != NULL) {
    RMemMapInfo info = R_MEM_MAP_INFO_INIT;

    if (r_buffer_map (ret, &info, R_MEM_MAP_WRITE)) {
      RStunMsgCtx ctx;

      r_stun_msg_begin (&ctx, info.data, info.size,
            R_STUN_CLASS_SUCCESS_RESPONSE, R_STUN_METHOD_BINDING, transaction_id);
      r_stun_msg_add_xor_address (&ctx, R_STUN_ATTR_TYPE_XOR_MAPPED_ADDRESS, addr);
      ret = r_rtc_ice_end_signed (ret, &info, &ctx,
          r_stun_msg_add_message_integrity_short_cred (&ctx, ice->pwd, r_strlen (ice->pwd)));
    } else {
      r_buffer_unref (ret);
      ret = NULL;
    }
  }

  return ret;
}

/* Build a Binding error response carrying ERROR-CODE @code (e.g. 487 Role
 * Conflict), keyed with our own password. */
static RBuffer *
r_rtc_ice_transport_create_error_response (RRtcIceTransport * ice,
    const ruint8 transaction_id[R_STUN_TRANSACTION_ID_SIZE], ruint code)
{
  RBuffer * ret;

  if ((ret = r_buffer_new_alloc (NULL, 128, NULL)) != NULL) {
    RMemMapInfo info = R_MEM_MAP_INFO_INIT;

    if (r_buffer_map (ret, &info, R_MEM_MAP_WRITE)) {
      RStunMsgCtx ctx;

      r_stun_msg_begin (&ctx, info.data, info.size,
          R_STUN_CLASS_ERROR_RESPONSE, R_STUN_METHOD_BINDING, transaction_id);
      r_stun_msg_add_error_code (&ctx, code, NULL);
      ret = r_rtc_ice_end_signed (ret, &info, &ctx,
          r_stun_msg_add_message_integrity_short_cred (&ctx, ice->pwd, r_strlen (ice->pwd)));
    } else {
      r_buffer_unref (ret);
      ret = NULL;
    }
  }

  return ret;
}

/* Pair priority, RFC 8445 6.1.2.3: G is the controlling agent's candidate
 * priority, D the controlled agent's. */
static ruint64
r_rtc_ice_pair_priority (RRtcIceRole role, ruint64 local, ruint64 remote)
{
  ruint64 g = (role == R_RTC_ICE_ROLE_CONTROLLING) ? local : remote;
  ruint64 d = (role == R_RTC_ICE_ROLE_CONTROLLING) ? remote : local;
  ruint64 lo = g < d ? g : d;
  ruint64 hi = g < d ? d : g;

  return (lo << 32) + (hi << 1) + (g > d ? 1 : 0);
}

/* After a role switch the G/D roles flip, so every pair's priority (and thus
 * the check-list order) must be recomputed (RFC 8445 7.3.1.1). */
static void
r_rtc_ice_recompute_priorities (RRtcIceTransport * ice)
{
  rsize i, c;

  for (i = 0, c = r_ptr_array_size (ice->checks); i < c; i++) {
    RRtcIceCheckPair * pair = r_ptr_array_get (ice->checks, i);
    pair->priority = r_rtc_ice_pair_priority (ice->role,
        pair->local->pri, pair->remote->pri);
  }
}

typedef struct {
  rpointer sock;
  RRtcIceCandidate * local;
} RRtcIceLocalLookup;

static void
r_rtc_ice_local_for_sock_cb (rpointer key, rpointer value, rpointer user)
{
  RRtcIceLocalLookup * lookup = user;

  if (value == lookup->sock)
    lookup->local = key;
}

/* Reverse the candidate -> socket table to find the local candidate a
 * socket (UDP socket or TCP listener) was bound for. */
static RRtcIceCandidate *
r_rtc_ice_local_for_sock (RRtcIceTransport * ice, rpointer sock)
{
  RRtcIceLocalLookup lookup = { sock, NULL };

  r_hash_table_foreach (ice->candidateSockets, r_rtc_ice_local_for_sock_cb, &lookup);
  return lookup.local;
}

static rboolean r_rtc_ice_addr_same_ip (const RSocketAddress * a,
    const RSocketAddress * b);

/* A link-local address has a scope when something comes from it, but not when it was
 * signalled. It doesn't tell two of them apart, as each local candidate has just one link. */
static rboolean
r_rtc_ice_addr_is_equal (const RSocketAddress * a, const RSocketAddress * b)
{
  if (r_socket_address_get_family (a) != R_SOCKET_FAMILY_IPV6)
    return r_socket_address_is_equal (a, b);
  return r_rtc_ice_addr_same_ip (a, b) &&
      r_socket_address_ipv6_get_port (a) == r_socket_address_ipv6_get_port (b);
}

static rboolean
r_rtc_ice_addr_is_link_local (const RSocketAddress * addr)
{
  ruint8 ip[16];

  return r_socket_address_ipv6_get_ip_bytes (addr, ip) && ip[0] == 0xfe && (ip[1] & 0xc0) == 0x80;
}

/* Only of the same address family, and link-local ones only with each other (RFC 8445 6.1.2.2). */
static rboolean
r_rtc_ice_can_pair (const RRtcIceCandidate * local, const RRtcIceCandidate * remote)
{
  return r_socket_address_get_family (local->addr) == r_socket_address_get_family (remote->addr) &&
      r_rtc_ice_addr_is_link_local (local->addr) == r_rtc_ice_addr_is_link_local (remote->addr);
}

static RRtcIceCheckPair *
r_rtc_ice_find_pair (RRtcIceTransport * ice, RRtcIceCandidate * local,
    RSocketAddress * remote_addr)
{
  rsize i, c;

  for (i = 0, c = r_ptr_array_size (ice->checks); i < c; i++) {
    RRtcIceCheckPair * pair = r_ptr_array_get (ice->checks, i);
    if (pair->local == local &&
        r_rtc_ice_addr_is_equal (pair->remote->addr, remote_addr))
      return pair;
  }
  return NULL;
}

static void r_rtc_ice_check_timeout (rpointer data, REvLoop * loop);

static RRtcIceCheckPair *
r_rtc_ice_add_pair (RRtcIceTransport * ice, RRtcIceCandidate * local,
    REvUDP * udp, RRtcIceTcpConn * conn, RRtcIceCandidate * remote)
{
  RRtcIceCheckPair * pair;

  if ((pair = r_mem_new0 (RRtcIceCheckPair)) == NULL)
    return NULL;

  pair->local = r_rtc_ice_candidate_ref (local);
  pair->remote = r_rtc_ice_candidate_ref (remote);
  pair->udp = udp;
  pair->conn = conn;
  pair->priority = r_rtc_ice_pair_priority (ice->role, local->pri, remote->pri);
  pair->state = R_RTC_ICE_CHECK_WAITING;
  pair->ice = ice;
  if (R_UNLIKELY (!r_rtc_ice_timer_init (&pair->timer, r_rtc_ice_check_timeout, pair))) {
    r_rtc_ice_check_pair_free (pair);
    return NULL;
  }

  return r_rtc_array_take (ice->checks, pair, r_rtc_ice_check_pair_free) == R_RTC_OK ?
      pair : NULL;
}

static RBuffer *
r_rtc_ice_build_check (RRtcIceTransport * ice, const RRtcIceCandidate * local,
    const ruint8 * tid, RRtcIceRole role, rboolean nominate)
{
  RBuffer * ret;
  rchar * user;

  if (R_UNLIKELY ((user = r_strprintf ("%s:%s", ice->rufrag, ice->ufrag)) == NULL))
    return NULL;

  if ((ret = r_buffer_new_alloc (NULL, 512, NULL)) != NULL) {
    RMemMapInfo info = R_MEM_MAP_INFO_INIT;

    if (r_buffer_map (ret, &info, R_MEM_MAP_WRITE)) {
      RStunMsgCtx ctx;
      RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
      ruint8 prio[4], tb[8];

      r_store_be32 (prio, (ruint32) local->pri);
      r_store_be64 (tb, ice->tiebreaker);

      r_stun_msg_begin (&ctx, info.data, info.size,
          R_STUN_CLASS_REQUEST, R_STUN_METHOD_BINDING, tid);

      tlv.type = R_STUN_ATTR_TYPE_USERNAME;
      tlv.len = (ruint16) r_strlen (user);
      tlv.value = (const ruint8 *) user;
      r_stun_msg_add_attribute (&ctx, &tlv);

      tlv.type = R_STUN_ATTR_TYPE_PRIORITY;
      tlv.len = sizeof (prio);
      tlv.value = prio;
      r_stun_msg_add_attribute (&ctx, &tlv);

      tlv.type = role == R_RTC_ICE_ROLE_CONTROLLING ?
          R_STUN_ATTR_TYPE_ICE_CONTROLLING : R_STUN_ATTR_TYPE_ICE_CONTROLLED;
      tlv.len = sizeof (tb);
      tlv.value = tb;
      r_stun_msg_add_attribute (&ctx, &tlv);

      if (nominate) {
        tlv.type = R_STUN_ATTR_TYPE_USE_CANDIDATE;
        tlv.len = 0;
        tlv.value = NULL;
        r_stun_msg_add_attribute (&ctx, &tlv);
      }

      ret = r_rtc_ice_end_signed (ret, &info, &ctx,
          r_stun_msg_add_message_integrity_short_cred (&ctx, ice->rpwd, r_strlen (ice->rpwd)));
    } else {
      r_buffer_unref (ret);
      ret = NULL;
    }
  }

  r_free (user);
  return ret;
}

/* The highest-priority pair whose check has succeeded, or NULL. */
static RRtcIceCheckPair *
r_rtc_ice_best_succeeded (RRtcIceTransport * ice)
{
  RRtcIceCheckPair * best = NULL;
  rsize i, c;

  for (i = 0, c = r_ptr_array_size (ice->checks); i < c; i++) {
    RRtcIceCheckPair * pair = r_ptr_array_get (ice->checks, i);
    if (pair->state == R_RTC_ICE_CHECK_SUCCEEDED &&
        (best == NULL || pair->priority > best->priority))
      best = pair;
  }
  return best;
}

/* Move to FAILED once nothing can still make a pair usable: no pair is
 * waiting / in progress / succeeded, no gathering is outstanding, and no
 * connection is on its way. */
static void
r_rtc_ice_maybe_failed (RRtcIceTransport * ice)
{
  rsize i, c;

  if (ice->nominated || ice->state == R_RTC_ICE_STATE_FAILED)
    return;
  if (ice->ta_timer.armed ||
      r_ptr_array_size (ice->srflx) > 0 || r_ptr_array_size (ice->turn) > 0)
    return;

  for (i = 0, c = r_ptr_array_size (ice->checks); i < c; i++) {
    RRtcIceCheckPair * pair = r_ptr_array_get (ice->checks, i);
    if (pair->state != R_RTC_ICE_CHECK_FAILED)
      return;
  }
  for (i = 0, c = r_ptr_array_size (ice->tcpconns); i < c; i++) {
    RRtcIceTcpConn * conn = r_ptr_array_get (ice->tcpconns, i);
    if (!conn->up)
      return;
  }

  R_LOG_INFO ("RtcIceTransport %p all checks failed", ice);
  r_rtc_ice_set_state (ice, R_RTC_ICE_STATE_FAILED);
}

/* Something new to try may still make a pair usable. */
static void
r_rtc_ice_checking (RRtcIceTransport * ice)
{
  if (ice->state == R_RTC_ICE_STATE_NEW ||
      (ice->state == R_RTC_ICE_STATE_FAILED && !ice->nominated))
    r_rtc_ice_set_state (ice, R_RTC_ICE_STATE_CHECKING);
}

/* TRUE if @pair has a new connection between the selected candidates. One of
 * the agents dialed again, so it has lost the one it had, even if we haven't
 * noticed. A peer that dials us does so from a new port. */
static rboolean
r_rtc_ice_is_reconnect (const RRtcIceTransport * ice, const RRtcIceCheckPair * pair)
{
  if (pair->conn == NULL || !pair->conn->late || pair->local != ice->selected.local || ice->revoked)
    return FALSE;
  return pair->conn->remotecand != NULL ?
      r_rtc_ice_addr_is_equal (pair->remote->addr, ice->selected.remote->addr) :
      r_rtc_ice_addr_same_ip (pair->remote->addr, ice->selected.remote->addr);
}

/* (Re)transmit the check for @pair. When @fresh a new transaction is
 * started; otherwise the previous transaction id is retransmitted. An attempt
 * that can't be sent counts as one that got lost, so it is retried and given
 * up on just the same. */
static void
r_rtc_ice_transmit_check (RRtcIceTransport * ice, RRtcIceCheckPair * pair,
    rboolean fresh)
{
  RBuffer * buf;

  if (fresh) {
    pair->has_tid = FALSE;
    pair->role = ice->role;
    pair->nsent = 0;
  }
  if (!pair->has_tid)
    pair->has_tid = r_rtc_ice_new_tid (ice, pair->tid);

  if (pair->has_tid &&
      (buf = r_rtc_ice_build_check (ice, pair->local, pair->tid, pair->role, pair->nominating)) != NULL) {
    if (pair->conn != NULL)
      r_rtc_ice_tcp_send (pair->conn, buf);
    else if (pair->alloc != NULL)
      r_rtc_ice_relay_send (pair->alloc, pair->remote->addr, buf);
    else
      r_ev_udp_send (pair->udp, buf, pair->remote->addr, NULL, NULL, NULL);
    r_buffer_unref (buf);
  }
  pair->state = R_RTC_ICE_CHECK_IN_PROGRESS;
  pair->nsent++;

  /* Grow the retransmit interval with each attempt (RFC 8445 14.3), capped so
   * a lost pair still fails in bounded time. */
  {
    ruint shift = pair->nsent - 1;
    if (shift > 3)
      shift = 3;
    r_rtc_ice_timer_arm (&pair->timer, ice->loop, R_RTC_ICE_CHECK_RTO << shift);
  }
}

/* A failed nominating check must not strand a valid pair: nominate the
 * next-best succeeded one instead of giving up (RFC 8445 8.1.1). */
static rboolean
r_rtc_ice_nominate_next (RRtcIceTransport * ice)
{
  RRtcIceCheckPair * next;

  if (ice->nominated || ice->role != R_RTC_ICE_ROLE_CONTROLLING ||
      (next = r_rtc_ice_best_succeeded (ice)) == NULL)
    return FALSE;

  next->nominating = TRUE;
  r_rtc_ice_transmit_check (ice, next, TRUE);
  return TRUE;
}

static void
r_rtc_ice_check_failed (RRtcIceTransport * ice, RRtcIceCheckPair * pair)
{
  pair->state = R_RTC_ICE_CHECK_FAILED;
  if (r_rtc_ice_is_reconnect (ice, pair))
    r_rtc_ice_drop_conn (ice, pair->conn);
  else if (!(pair->nominating && r_rtc_ice_nominate_next (ice)))
    r_rtc_ice_maybe_failed (ice);
}

static void
r_rtc_ice_check_timeout (rpointer data, REvLoop * loop)
{
  RRtcIceCheckPair * pair = data;
  (void) loop;

  pair->timer.armed = FALSE;
  if (pair->state != R_RTC_ICE_CHECK_IN_PROGRESS ||
      (pair->ice->nominated && !r_rtc_ice_is_reconnect (pair->ice, pair)))
    return;

  if (pair->nsent >= R_RTC_ICE_CHECK_MAX_SENDS) {
    R_LOG_INFO ("RtcIceTransport %p check pair timed out", pair->ice);
    r_rtc_ice_check_failed (pair->ice, pair);
  } else {
    r_rtc_ice_transmit_check (pair->ice, pair, FALSE);
  }
}

/* The highest-priority pair still waiting for its first check, or NULL. */
static RRtcIceCheckPair *
r_rtc_ice_next_waiting (RRtcIceTransport * ice)
{
  RRtcIceCheckPair * best = NULL;
  rsize i, c;

  for (i = 0, c = r_ptr_array_size (ice->checks); i < c; i++) {
    RRtcIceCheckPair * pair = r_ptr_array_get (ice->checks, i);
    if (pair->state == R_RTC_ICE_CHECK_WAITING &&
        (best == NULL || pair->priority > best->priority))
      best = pair;
  }
  return best;
}

/* Pace ordinary connectivity checks at Ta: arm the scheduler if there is a
 * waiting pair and we can send (credentials known). */
static void
r_rtc_ice_schedule_checks (RRtcIceTransport * ice)
{
  if (ice->ta_timer.armed || ice->nominated)
    return;
  if (ice->loop == NULL || ice->rpwd == NULL || ice->rufrag == NULL)
    return;
  if (r_rtc_ice_next_waiting (ice) == NULL)
    return;

  r_rtc_ice_checking (ice);
  r_rtc_ice_timer_arm (&ice->ta_timer, ice->loop, R_RTC_ICE_TA);
}

static void
r_rtc_ice_ta_tick (rpointer data, REvLoop * loop)
{
  RRtcIceTransport * ice = data;
  RRtcIceCheckPair * pair;
  (void) loop;

  ice->ta_timer.armed = FALSE;
  if (ice->nominated)
    return;

  if ((pair = r_rtc_ice_next_waiting (ice)) != NULL)
    r_rtc_ice_transmit_check (ice, pair, TRUE);
  else
    r_rtc_ice_maybe_failed (ice);

  r_rtc_ice_schedule_checks (ice);   /* more waiting -> keep pacing */
}

/* Server-reflexive candidate priority, RFC 8445 5.1.2.1: type preference
 * 100, local preference 65535, component in the low octet. */
static ruint64
r_rtc_ice_srflx_priority (RRtcIceComponent component)
{
  ruint comp = component != R_RTC_ICE_COMPONENT_UNKNOWN ? component : 1;

  return ((ruint64) 100 << 24) | ((ruint64) 65535 << 8) | (256 - comp);
}

/* A plain STUN Binding request (no ICE attributes) for a STUN server. */
static RBuffer *
r_rtc_ice_build_stun_binding (const ruint8 * tid)
{
  RBuffer * ret;

  if ((ret = r_buffer_new_alloc (NULL, 128, NULL)) != NULL) {
    RMemMapInfo info = R_MEM_MAP_INFO_INIT;

    if (r_buffer_map (ret, &info, R_MEM_MAP_WRITE)) {
      RStunMsgCtx ctx;
      rsize size;

      r_stun_msg_begin (&ctx, info.data, info.size,
          R_STUN_CLASS_REQUEST, R_STUN_METHOD_BINDING, tid);
      size = r_stun_msg_end (&ctx, TRUE);
      r_buffer_unmap (ret, &info);
      r_buffer_set_size (ret, size);
    } else {
      r_buffer_unref (ret);
      ret = NULL;
    }
  }

  return ret;
}

static void
r_rtc_ice_srflx_transmit (RRtcIceSrflxReq * req, rboolean fresh)
{
  RBuffer * buf;

  if (fresh) {
    req->has_tid = FALSE;
    req->nsent = 0;
  }
  if (!req->has_tid)
    req->has_tid = r_rtc_ice_new_tid (req->ice, req->tid);

  if (req->has_tid && (buf = r_rtc_ice_build_stun_binding (req->tid)) != NULL) {
    r_ev_udp_send (req->udp, buf, req->server, NULL, NULL, NULL);
    r_buffer_unref (buf);
  }
  req->nsent++;

  r_rtc_ice_timer_arm (&req->timer, req->ice->loop, R_RTC_ICE_CHECK_RTO);
}

static void
r_rtc_ice_srflx_timeout (rpointer data, REvLoop * loop)
{
  RRtcIceSrflxReq * req = data;
  (void) loop;

  req->timer.armed = FALSE;
  if (req->nsent >= R_RTC_ICE_CHECK_MAX_SENDS) {
    R_LOG_INFO ("RtcIceTransport %p srflx gathering timed out", req->ice);
    r_ptr_array_remove_first_fast (req->ice->srflx, req);
    return;
  }

  r_rtc_ice_srflx_transmit (req, FALSE);
}

/* Match a Binding response against an outstanding srflx request; on a hit,
 * turn its XOR-MAPPED-ADDRESS into a server-reflexive candidate and hand it
 * to the application. Returns TRUE when the response was a srflx reply. */
static rboolean
r_rtc_ice_srflx_response (RRtcIceTransport * ice, rconstpointer msg,
    const RSocketAddress * from)
{
  const ruint8 * tid = r_stun_msg_transaction_id (msg);
  rsize i, c;

  for (i = 0, c = r_ptr_array_size (ice->srflx); i < c; i++) {
    RRtcIceSrflxReq * req = r_ptr_array_get (ice->srflx, i);
    RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
    RSocketAddress * mapped = NULL;
    RRtcIceCandidate * cand = NULL;
    rboolean found = FALSE;

    if (!req->has_tid ||
        r_memcmp_ct (req->tid, tid, R_STUN_TRANSACTION_ID_SIZE) != 0)
      continue;

    /* srflx replies carry no integrity; require the source to be the queried
     * server so a response from an unexpected source is not accepted. */
    if (from != NULL && !r_socket_address_is_equal (req->server, from)) {
      R_LOG_WARNING ("RtcIceTransport %p srflx response from unexpected source", ice);
      return TRUE;
    }

    if (r_stun_attr_tlv_first (msg, &tlv)) {
      do {
        if (tlv.type == R_STUN_ATTR_TYPE_XOR_MAPPED_ADDRESS) {
          found = TRUE;
          mapped = r_stun_attr_tlv_parse_xor_address (msg, &tlv);
          break;
        }
      } while (r_stun_attr_tlv_next (msg, &tlv));
    }

    if (mapped != NULL) {
      cand = r_rtc_ice_candidate_new_full ("srflx", -1,
          r_rtc_ice_srflx_priority (ice->component), ice->component,
          R_RTC_ICE_PROTO_UDP, mapped, R_RTC_ICE_CANDIDATE_SRFLX);
      r_socket_address_unref (mapped);
    }

    /* Out of memory, most likely: the server answers a retransmission too. */
    if (found && cand == NULL)
      return TRUE;

    if (cand != NULL) {
      cand->raddr = r_socket_address_ref (req->base->addr);
      R_LOG_INFO ("RtcIceTransport %p gathered srflx candidate", ice);
      if (ice->on_candidate != NULL)
        ice->on_candidate (ice->on_candidate_data, ice, cand);
      r_rtc_ice_candidate_unref (cand);
    }

    r_ptr_array_remove_first_fast (ice->srflx, req);
    return TRUE;
  }

  return FALSE;
}

/* Relay candidate priority, RFC 8445 5.1.2.1: type preference 0. */
static ruint64
r_rtc_ice_relay_priority (RRtcIceComponent component)
{
  ruint comp = component != R_RTC_ICE_COMPONENT_UNKNOWN ? component : 1;

  return ((ruint64) 65535 << 8) | (256 - comp);
}

/* A TURN Allocate outstanding to a TURN server, discovering the relayed
 * transport address for its base host socket. */
typedef struct {
  RRtcIceTransport * ice;
  RRtcIceCandidate * base;
  REvUDP * udp;
  RSocketAddress * server;
  rchar * username;
  rchar * password;
  rchar * realm;              /* learned from the 401 challenge */
  rchar * nonce;
  ruint8 tid[R_STUN_TRANSACTION_ID_SIZE];
  rboolean has_tid;           /* FALSE until the PRNG delivers an id */
  ruint nsent;
  rboolean authed;            /* the credentialed retry has been sent */
  RRtcIceTurnAlloc * alloc;   /* set if there wasn't memory for all of its pairs */
  RRtcIceTimer timer;
} RRtcIceTurnReq;

static void
r_rtc_ice_turn_req_free (rpointer data)
{
  RRtcIceTurnReq * req = data;

  r_rtc_ice_timer_clear (&req->timer, req->ice->loop);
  r_rtc_ice_candidate_unref (req->base);
  r_socket_address_unref (req->server);
  r_free (req->username);
  r_free (req->password);
  r_free (req->realm);
  r_free (req->nonce);
  r_free (req);
}

static RBuffer *
r_rtc_ice_build_allocate (RRtcIceTurnReq * req)
{
  RBuffer * ret;

  if ((ret = r_buffer_new_alloc (NULL, 512, NULL)) != NULL) {
    RMemMapInfo info = R_MEM_MAP_INFO_INIT;

    if (r_buffer_map (ret, &info, R_MEM_MAP_WRITE)) {
      RStunMsgCtx ctx;
      RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
      ruint8 rt[4] = { 17, 0, 0, 0 };   /* REQUESTED-TRANSPORT: UDP (17) */
      rboolean ok = TRUE;

      r_stun_msg_begin (&ctx, info.data, info.size,
          R_STUN_CLASS_REQUEST, R_STUN_METHOD_ALLOCATE, req->tid);

      tlv.type = R_STUN_ATTR_TYPE_REQUESTED_TRANSPORT;
      tlv.len = sizeof (rt);
      tlv.value = rt;
      r_stun_msg_add_attribute (&ctx, &tlv);

      if (req->authed) {
        ruint8 key[16];

        r_stun_msg_add_string (&ctx, R_STUN_ATTR_TYPE_USERNAME, req->username, -1);
        r_stun_msg_add_string (&ctx, R_STUN_ATTR_TYPE_REALM, req->realm, -1);
        r_stun_msg_add_string (&ctx, R_STUN_ATTR_TYPE_NONCE, req->nonce, -1);

        ok = r_stun_turn_long_term_key (req->username, req->realm, req->password, key) &&
          r_stun_msg_add_message_integrity_short_cred (&ctx, key, sizeof (key));
      }

      ret = r_rtc_ice_end_signed (ret, &info, &ctx, ok);
    } else {
      r_buffer_unref (ret);
      ret = NULL;
    }
  }

  return ret;
}

static void
r_rtc_ice_turn_transmit (RRtcIceTurnReq * req, rboolean fresh)
{
  RBuffer * buf;

  if (fresh) {
    req->has_tid = FALSE;
    req->nsent = 0;
  }
  if (!req->has_tid)
    req->has_tid = r_rtc_ice_new_tid (req->ice, req->tid);

  if (req->has_tid && (buf = r_rtc_ice_build_allocate (req)) != NULL) {
    r_ev_udp_send (req->udp, buf, req->server, NULL, NULL, NULL);
    r_buffer_unref (buf);
  }
  req->nsent++;

  r_rtc_ice_timer_arm (&req->timer, req->ice->loop, R_RTC_ICE_CHECK_RTO);
}

static void
r_rtc_ice_turn_timeout (rpointer data, REvLoop * loop)
{
  RRtcIceTurnReq * req = data;
  (void) loop;

  req->timer.armed = FALSE;
  if (req->nsent >= R_RTC_ICE_CHECK_MAX_SENDS) {
    R_LOG_INFO ("RtcIceTransport %p TURN allocate timed out", req->ice);
    r_ptr_array_remove_first_fast (req->ice->turn, req);
    return;
  }

  r_rtc_ice_turn_transmit (req, FALSE);
}

/* For the attributes of a message whose integrity is verified. It doesn't cover what comes after
 * it, which anyone could have added (RFC 8489 section 9). */
static rboolean
r_rtc_ice_next_signed_attr (rconstpointer msg, RStunAttrTLV * tlv)
{
  return tlv->type != R_STUN_ATTR_TYPE_MESSAGE_INTEGRITY && r_stun_attr_tlv_next (msg, tlv);
}

/* Verify a TURN response's MESSAGE-INTEGRITY against the long-term key. */
static rboolean
r_rtc_ice_turn_check_integrity (rconstpointer msg, const rchar * username,
    const rchar * realm, const rchar * password)
{
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
  ruint8 key[16];

  if (realm == NULL ||
      !r_stun_turn_long_term_key (username, realm, password, key) ||
      !r_stun_attr_tlv_first (msg, &tlv))
    return FALSE;
  do {
    if (tlv.type == R_STUN_ATTR_TYPE_MESSAGE_INTEGRITY)
      return r_stun_msg_check_integrity_short_cred (msg, &tlv, key, sizeof (key));
  } while (r_stun_attr_tlv_next (msg, &tlv));
  return FALSE;
}

/* A permission installed on an allocation, authorizing traffic to and from
 * one peer. Keyed by peer IP only -- port is not significant (RFC 8656 9). */
typedef struct {
  RSocketAddress * peer;      /* owned */
  ruint8 tid[R_STUN_TRANSACTION_ID_SIZE];
} RRtcIceTurnPerm;

/* A live TURN allocation: the relayed transport address plus the permission
 * state that lets its relay candidate carry traffic to peers. Outlives the
 * RRtcIceTurnReq that discovered it. */
struct RRtcIceTurnAlloc {
  RRtcIceTransport * ice;     /* borrowed */
  RRtcIceCandidate * base;    /* owned: the reflected host candidate */
  REvUDP * udp;               /* borrowed: base socket, shared with the host cand */
  RSocketAddress * server;    /* owned: the TURN server */
  RRtcIceCandidate * cand;    /* owned: the local relay candidate */
  rchar * username;
  rchar * password;
  rchar * realm;
  rchar * nonce;
  ruint32 lifetime;           /* allocation lifetime in seconds (server-set) */
  RRtcIceTimer refresh;       /* allocation / permission refresh timer */
  ruint8 refresh_tid[R_STUN_TRANSACTION_ID_SIZE];   /* of the last Refresh */
  rboolean has_refresh_tid;
  RPtrArray * perms;          /* installed permissions (RRtcIceTurnPerm *) */
  RPtrArray * channels;       /* bound channels (RRtcIceTurnChan *) */
  ruint16 next_channel;       /* next channel number to assign (0x4000..0x7fff) */
};

/* A channel bound to a peer transport address (RFC 8656 12): once bound, data
 * to/from that peer uses the 4-byte ChannelData header instead of the heavier
 * Send / Data indications. */
typedef struct {
  RSocketAddress * peer;      /* owned: the bound peer (address and port) */
  ruint16 number;             /* channel number 0x4000..0x7fff */
  rboolean bound;             /* ChannelBind has succeeded */
  ruint8 tid[R_STUN_TRANSACTION_ID_SIZE];
} RRtcIceTurnChan;

static void
r_rtc_ice_turn_chan_free (rpointer data)
{
  RRtcIceTurnChan * chan = data;

  r_socket_address_unref (chan->peer);
  r_free (chan);
}

static void
r_rtc_ice_turn_perm_free (rpointer data)
{
  RRtcIceTurnPerm * perm = data;

  r_socket_address_unref (perm->peer);
  r_free (perm);
}

static void
r_rtc_ice_turn_alloc_free (rpointer data)
{
  RRtcIceTurnAlloc * alloc = data;

  r_rtc_ice_timer_clear (&alloc->refresh, alloc->ice->loop);
  if (alloc->perms != NULL)
    r_ptr_array_unref (alloc->perms);
  if (alloc->channels != NULL)
    r_ptr_array_unref (alloc->channels);
  r_rtc_ice_candidate_unref (alloc->base);
  r_rtc_ice_candidate_unref (alloc->cand);
  r_socket_address_unref (alloc->server);
  r_free (alloc->username);
  r_free (alloc->password);
  r_free (alloc->realm);
  r_free (alloc->nonce);
  r_free (alloc);
}

/* Compare two addresses by IP only (TURN permissions are port-independent). */
static rboolean
r_rtc_ice_addr_same_ip (const RSocketAddress * a, const RSocketAddress * b)
{
  RSocketFamily fa = r_socket_address_get_family (a);

  if (fa != r_socket_address_get_family (b))
    return FALSE;
  if (fa == R_SOCKET_FAMILY_IPV4)
    return r_socket_address_ipv4_get_ip (a) == r_socket_address_ipv4_get_ip (b);
  if (fa == R_SOCKET_FAMILY_IPV6) {
    ruint8 ba[16], bb[16];
    return r_socket_address_ipv6_get_ip_bytes (a, ba) &&
        r_socket_address_ipv6_get_ip_bytes (b, bb) &&
        r_memcmp (ba, bb, sizeof (ba)) == 0;
  }
  return FALSE;
}

/* Wrap @payload in a TURN Send indication carrying XOR-PEER-ADDRESS @peer. */
static RBuffer *
r_rtc_ice_build_send_indication (RRtcIceTransport * ice, RSocketAddress * peer,
    RBuffer * payload)
{
  RBuffer * ret;
  RMemMapInfo pi = R_MEM_MAP_INFO_INIT;
  ruint8 tid[R_STUN_TRANSACTION_ID_SIZE];
  rsize size = 0;

  if (!r_rtc_ice_new_tid (ice, tid))
    return NULL;
  if (!r_buffer_map (payload, &pi, R_MEM_MAP_READ))
    return NULL;

  if ((ret = r_buffer_new_alloc (NULL, pi.size + 128, NULL)) != NULL) {
    RMemMapInfo info = R_MEM_MAP_INFO_INIT;

    if (r_buffer_map (ret, &info, R_MEM_MAP_WRITE)) {
      RStunMsgCtx ctx;

      r_stun_msg_begin (&ctx, info.data, info.size,
          R_STUN_CLASS_INDICATION, R_STUN_METHOD_SEND, tid);
      r_stun_msg_add_xor_address (&ctx, R_STUN_ATTR_TYPE_XOR_PEER_ADDRESS, peer);
      if (r_stun_msg_add_data (&ctx, pi.data, pi.size))
        size = r_stun_msg_end (&ctx, TRUE);
      r_buffer_unmap (ret, &info);
    }
    if (size > 0) {
      r_buffer_set_size (ret, size);
    } else {
      r_buffer_unref (ret);
      ret = NULL;
    }
  }

  r_buffer_unmap (payload, &pi);
  return ret;
}

/* Append the long-term-credential authentication attributes (USERNAME,
 * REALM, NONCE and the covering MESSAGE-INTEGRITY) that every authenticated
 * TURN request carries; MESSAGE-INTEGRITY must come last. */
static rboolean
r_rtc_ice_turn_add_auth (RStunMsgCtx * ctx, RRtcIceTurnAlloc * alloc)
{
  ruint8 key[16];

  r_stun_msg_add_string (ctx, R_STUN_ATTR_TYPE_USERNAME, alloc->username, -1);
  r_stun_msg_add_string (ctx, R_STUN_ATTR_TYPE_REALM, alloc->realm, -1);
  r_stun_msg_add_string (ctx, R_STUN_ATTR_TYPE_NONCE, alloc->nonce, -1);

  return r_stun_turn_long_term_key (alloc->username, alloc->realm, alloc->password, key) &&
    r_stun_msg_add_message_integrity_short_cred (ctx, key, sizeof (key));
}

/* Build a TURN CreatePermission request for @perm, keyed with the long-term
 * credential. */
static RBuffer *
r_rtc_ice_build_create_permission (RRtcIceTurnAlloc * alloc, RRtcIceTurnPerm * perm)
{
  RBuffer * ret;

  if ((ret = r_buffer_new_alloc (NULL, 256, NULL)) != NULL) {
    RMemMapInfo info = R_MEM_MAP_INFO_INIT;

    if (r_buffer_map (ret, &info, R_MEM_MAP_WRITE)) {
      RStunMsgCtx ctx;

      r_stun_msg_begin (&ctx, info.data, info.size,
          R_STUN_CLASS_REQUEST, R_STUN_METHOD_CREATE_PERMISSION, perm->tid);
      r_stun_msg_add_xor_address (&ctx, R_STUN_ATTR_TYPE_XOR_PEER_ADDRESS, perm->peer);
      ret = r_rtc_ice_end_signed (ret, &info, &ctx, r_rtc_ice_turn_add_auth (&ctx, alloc));
    } else {
      r_buffer_unref (ret);
      ret = NULL;
    }
  }

  return ret;
}

/* Build a TURN Refresh request setting the allocation lifetime to @lifetime
 * seconds (0 releases the allocation). */
static RBuffer *
r_rtc_ice_build_refresh (RRtcIceTurnAlloc * alloc, ruint32 lifetime,
    const ruint8 * tid)
{
  RBuffer * ret;

  if ((ret = r_buffer_new_alloc (NULL, 256, NULL)) != NULL) {
    RMemMapInfo info = R_MEM_MAP_INFO_INIT;

    if (r_buffer_map (ret, &info, R_MEM_MAP_WRITE)) {
      RStunMsgCtx ctx;

      r_stun_msg_begin (&ctx, info.data, info.size,
          R_STUN_CLASS_REQUEST, R_STUN_METHOD_REFRESH, tid);
      r_stun_msg_add_lifetime (&ctx, lifetime);
      ret = r_rtc_ice_end_signed (ret, &info, &ctx, r_rtc_ice_turn_add_auth (&ctx, alloc));
    } else {
      r_buffer_unref (ret);
      ret = NULL;
    }
  }

  return ret;
}

static void
r_rtc_ice_turn_send_refresh (RRtcIceTurnAlloc * alloc, ruint32 lifetime)
{
  RBuffer * buf;

  alloc->has_refresh_tid = r_rtc_ice_new_tid (alloc->ice, alloc->refresh_tid);
  if (alloc->has_refresh_tid &&
      (buf = r_rtc_ice_build_refresh (alloc, lifetime, alloc->refresh_tid)) != NULL) {
    r_ev_udp_send (alloc->udp, buf, alloc->server, NULL, NULL, NULL);
    r_buffer_unref (buf);
  }
}

/* Install a permission for @peer's IP if there is not one already; the
 * request is sent without awaiting the response (a dropped first datagram is
 * recovered by connectivity-check retransmission). If it can't be sent
 * no permission is recorded, so the next datagram to @peer tries again. */
static void
r_rtc_ice_turn_ensure_permission (RRtcIceTurnAlloc * alloc, RSocketAddress * peer)
{
  RRtcIceTurnPerm * perm;
  RBuffer * buf;
  rsize i, c;

  for (i = 0, c = r_ptr_array_size (alloc->perms); i < c; i++) {
    perm = r_ptr_array_get (alloc->perms, i);
    if (r_rtc_ice_addr_same_ip (perm->peer, peer))
      return;
  }

  if ((perm = r_mem_new0 (RRtcIceTurnPerm)) == NULL)
    return;
  perm->peer = r_socket_address_ref (peer);
  if (!r_rtc_ice_new_tid (alloc->ice, perm->tid) ||
      (buf = r_rtc_ice_build_create_permission (alloc, perm)) == NULL) {
    r_rtc_ice_turn_perm_free (perm);
    return;
  }

  if (r_ev_udp_send (alloc->udp, buf, alloc->server, NULL, NULL, NULL))
    r_rtc_array_take (alloc->perms, perm, r_rtc_ice_turn_perm_free);
  else
    r_rtc_ice_turn_perm_free (perm);
  r_buffer_unref (buf);
}

/* Build a TURN ChannelBind request binding @chan->number to @chan->peer. */
static RBuffer *
r_rtc_ice_build_channel_bind (RRtcIceTurnAlloc * alloc, RRtcIceTurnChan * chan)
{
  RBuffer * ret;

  if ((ret = r_buffer_new_alloc (NULL, 256, NULL)) != NULL) {
    RMemMapInfo info = R_MEM_MAP_INFO_INIT;

    if (r_buffer_map (ret, &info, R_MEM_MAP_WRITE)) {
      RStunMsgCtx ctx;

      r_stun_msg_begin (&ctx, info.data, info.size,
          R_STUN_CLASS_REQUEST, R_STUN_METHOD_CHANNEL_BIND, chan->tid);
      r_stun_msg_add_channel_number (&ctx, chan->number);
      r_stun_msg_add_xor_address (&ctx, R_STUN_ATTR_TYPE_XOR_PEER_ADDRESS, chan->peer);
      ret = r_rtc_ice_end_signed (ret, &info, &ctx, r_rtc_ice_turn_add_auth (&ctx, alloc));
    } else {
      r_buffer_unref (ret);
      ret = NULL;
    }
  }

  return ret;
}

/* The channel bound (or being bound) to @peer's transport address, creating
 * one and kicking off its ChannelBind if none exists yet. Channels bind a
 * specific IP and port, so they are matched on the full address. NULL once the
 * 0x4000..0x7fff range is exhausted, or if the ChannelBind can't be sent; the
 * next datagram to @peer then tries again. */
static RRtcIceTurnChan *
r_rtc_ice_turn_ensure_channel (RRtcIceTurnAlloc * alloc, RSocketAddress * peer)
{
  RRtcIceTurnChan * chan;
  RBuffer * buf;
  rboolean sent = FALSE;
  rsize i, c;

  for (i = 0, c = r_ptr_array_size (alloc->channels); i < c; i++) {
    chan = r_ptr_array_get (alloc->channels, i);
    if (r_socket_address_is_equal (chan->peer, peer))
      return chan;
  }

  if (alloc->next_channel > R_STUN_CHANNEL_NUMBER_MAX)
    return NULL;
  if ((chan = r_mem_new0 (RRtcIceTurnChan)) == NULL)
    return NULL;
  chan->peer = r_socket_address_ref (peer);
  if (!r_rtc_ice_new_tid (alloc->ice, chan->tid)) {
    r_rtc_ice_turn_chan_free (chan);
    return NULL;
  }
  chan->number = alloc->next_channel;
  if (R_UNLIKELY (r_rtc_array_take (alloc->channels, chan, r_rtc_ice_turn_chan_free) != R_RTC_OK))
    return NULL;

  if ((buf = r_rtc_ice_build_channel_bind (alloc, chan)) != NULL) {
    sent = r_ev_udp_send (alloc->udp, buf, alloc->server, NULL, NULL, NULL);
    r_buffer_unref (buf);
  }
  if (R_UNLIKELY (!sent)) {
    r_ptr_array_remove_first_fast (alloc->channels, chan);
    return NULL;
  }

  alloc->next_channel++;
  return chan;
}

/* Frame @payload as a ChannelData message on channel @number. */
static RBuffer *
r_rtc_ice_build_channel_data (ruint16 number, RBuffer * payload)
{
  RBuffer * ret;
  RMemMapInfo pi = R_MEM_MAP_INFO_INIT;

  if (!r_buffer_map (payload, &pi, R_MEM_MAP_READ))
    return NULL;

  if ((ret = r_buffer_new_alloc (NULL,
          R_STUN_CHANNEL_DATA_HEADER_SIZE + ((pi.size + 3) & ~(rsize) 3), NULL)) != NULL) {
    RMemMapInfo info = R_MEM_MAP_INFO_INIT;
    rsize framed = 0;

    if (r_buffer_map (ret, &info, R_MEM_MAP_WRITE)) {
      framed = r_stun_channel_data_encode (info.data, info.size, number, pi.data, pi.size);
      r_buffer_unmap (ret, &info);
    }
    if (framed > 0) {
      r_buffer_set_size (ret, framed);
    } else {
      r_buffer_unref (ret);
      ret = NULL;
    }
  }

  r_buffer_unmap (payload, &pi);
  return ret;
}

static rboolean
r_rtc_ice_relay_send (RRtcIceTurnAlloc * alloc, RSocketAddress * peer, RBuffer * buf)
{
  RRtcIceTurnChan * chan = r_rtc_ice_turn_ensure_channel (alloc, peer);
  RBuffer * wrapped;
  rboolean ret;

  /* Once the channel is bound, use the compact ChannelData path; until then
   * (or if channels are exhausted) bootstrap over a Send indication, which
   * needs an explicit permission. */
  if (chan != NULL && chan->bound) {
    wrapped = r_rtc_ice_build_channel_data (chan->number, buf);
  } else {
    r_rtc_ice_turn_ensure_permission (alloc, peer);
    wrapped = r_rtc_ice_build_send_indication (alloc->ice, peer, buf);
  }
  if (wrapped == NULL)
    return FALSE;

  ret = r_ev_udp_send (alloc->udp, wrapped, alloc->server, NULL, NULL, NULL);
  r_buffer_unref (wrapped);
  return ret;
}

/* Mark the channel whose in-flight ChannelBind was @tid as bound. */
static void
r_rtc_ice_turn_channel_bound (RRtcIceTurnAlloc * alloc, const ruint8 * tid)
{
  rsize i, c;

  for (i = 0, c = r_ptr_array_size (alloc->channels); i < c; i++) {
    RRtcIceTurnChan * chan = r_ptr_array_get (alloc->channels, i);
    if (r_memcmp_ct (chan->tid, tid, R_STUN_TRANSACTION_ID_SIZE) == 0) {
      chan->bound = TRUE;
      return;
    }
  }
}

/* Replay the ChannelBind whose transaction was @tid (after a 438 Stale
 * Nonce), now carrying the fresh nonce. */
static void
r_rtc_ice_turn_replay_channel (RRtcIceTurnAlloc * alloc, const ruint8 * tid)
{
  rsize i, c;

  for (i = 0, c = r_ptr_array_size (alloc->channels); i < c; i++) {
    RRtcIceTurnChan * chan = r_ptr_array_get (alloc->channels, i);
    RBuffer * buf;

    if (r_memcmp_ct (chan->tid, tid, R_STUN_TRANSACTION_ID_SIZE) != 0)
      continue;
    if (r_rtc_ice_new_tid (alloc->ice, chan->tid) &&
        (buf = r_rtc_ice_build_channel_bind (alloc, chan)) != NULL) {
      r_ev_udp_send (alloc->udp, buf, alloc->server, NULL, NULL, NULL);
      r_buffer_unref (buf);
    }
    return;
  }
}

/* Re-send ChannelBind for every channel, keeping it alive (channel lifetime
 * is 600 s, RFC 8656 12), or binding it if that has not worked yet. */
static void
r_rtc_ice_turn_refresh_channels (RRtcIceTurnAlloc * alloc)
{
  rsize i, c;

  for (i = 0, c = r_ptr_array_size (alloc->channels); i < c; i++) {
    RRtcIceTurnChan * chan = r_ptr_array_get (alloc->channels, i);
    RBuffer * buf;

    if (r_rtc_ice_new_tid (alloc->ice, chan->tid) &&
        (buf = r_rtc_ice_build_channel_bind (alloc, chan)) != NULL) {
      r_ev_udp_send (alloc->udp, buf, alloc->server, NULL, NULL, NULL);
      r_buffer_unref (buf);
    }
  }
}

/* Re-send CreatePermission for every installed permission, keeping them
 * alive (permission lifetime is 300 s, RFC 8656 9). */
static void
r_rtc_ice_turn_refresh_permissions (RRtcIceTurnAlloc * alloc)
{
  rsize i, c;

  for (i = 0, c = r_ptr_array_size (alloc->perms); i < c; i++) {
    RRtcIceTurnPerm * perm = r_ptr_array_get (alloc->perms, i);
    RBuffer * buf;

    if (r_rtc_ice_new_tid (alloc->ice, perm->tid) &&
        (buf = r_rtc_ice_build_create_permission (alloc, perm)) != NULL) {
      r_ev_udp_send (alloc->udp, buf, alloc->server, NULL, NULL, NULL);
      r_buffer_unref (buf);
    }
  }
}

/* Replay the CreatePermission whose in-flight transaction was @tid (after a
 * 438 Stale Nonce), now carrying the fresh nonce. */
static void
r_rtc_ice_turn_replay_permission (RRtcIceTurnAlloc * alloc, const ruint8 * tid)
{
  rsize i, c;

  for (i = 0, c = r_ptr_array_size (alloc->perms); i < c; i++) {
    RRtcIceTurnPerm * perm = r_ptr_array_get (alloc->perms, i);
    RBuffer * buf;

    if (r_memcmp_ct (perm->tid, tid, R_STUN_TRANSACTION_ID_SIZE) != 0)
      continue;
    if (r_rtc_ice_new_tid (alloc->ice, perm->tid) &&
        (buf = r_rtc_ice_build_create_permission (alloc, perm)) != NULL) {
      r_ev_udp_send (alloc->udp, buf, alloc->server, NULL, NULL, NULL);
      r_buffer_unref (buf);
    }
    return;
  }
}

static void r_rtc_ice_turn_refresh_timeout (rpointer data, REvLoop * loop);

/* Arm the refresh timer at half the allocation lifetime, capped so the
 * 300 s permissions are renewed on the same tick (RFC 8656 8). */
static void
r_rtc_ice_turn_schedule_refresh (RRtcIceTurnAlloc * alloc)
{
  ruint32 secs = alloc->lifetime / 2;

  if (secs < 1)
    secs = 1;
  if (secs > 240)
    secs = 240;

  r_rtc_ice_timer_arm (&alloc->refresh, alloc->ice->loop, secs * R_SECOND);
}

static void
r_rtc_ice_turn_refresh_timeout (rpointer data, REvLoop * loop)
{
  RRtcIceTurnAlloc * alloc = data;
  (void) loop;

  alloc->refresh.armed = FALSE;
  r_rtc_ice_turn_send_refresh (alloc, alloc->lifetime);
  r_rtc_ice_turn_refresh_permissions (alloc);
  r_rtc_ice_turn_refresh_channels (alloc);
  r_rtc_ice_turn_schedule_refresh (alloc);
}

static rboolean
r_rtc_ice_turn_has_request (const RRtcIceTurnAlloc * alloc, const ruint8 * tid)
{
  rsize i, c;

  if (alloc->has_refresh_tid && r_memcmp_ct (alloc->refresh_tid, tid, R_STUN_TRANSACTION_ID_SIZE) == 0)
    return TRUE;
  for (i = 0, c = r_ptr_array_size (alloc->perms); i < c; i++) {
    const RRtcIceTurnPerm * perm = r_ptr_array_get (alloc->perms, i);
    if (r_memcmp_ct (perm->tid, tid, R_STUN_TRANSACTION_ID_SIZE) == 0)
      return TRUE;
  }
  for (i = 0, c = r_ptr_array_size (alloc->channels); i < c; i++) {
    const RRtcIceTurnChan * chan = r_ptr_array_get (alloc->channels, i);
    if (r_memcmp_ct (chan->tid, tid, R_STUN_TRANSACTION_ID_SIZE) == 0)
      return TRUE;
  }
  return FALSE;
}

/* Handle a Refresh / CreatePermission response: adopt a fresh nonce and
 * replay on 438 Stale Nonce (RFC 8656 8), or track the granted lifetime.
 * Only a success has to be signed, as a server doesn't sign a 438. */
static void
r_rtc_ice_turn_control_response (RRtcIceTurnAlloc * alloc, rconstpointer msg)
{
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
  rboolean err = r_stun_msg_is_err_resp (msg);
  ruint32 lifetime = 0;
  ruint code = 0;
  rchar * nonce = NULL;

  if (!r_rtc_ice_turn_has_request (alloc, r_stun_msg_transaction_id (msg)) ||
      (!err && !r_rtc_ice_turn_check_integrity (msg, alloc->username, alloc->realm, alloc->password))) {
    R_LOG_WARNING ("RtcIceTransport %p TURN response ignored", alloc->ice);
    return;
  }

  if (r_stun_attr_tlv_first (msg, &tlv)) {
    do {
      switch (tlv.type) {
        case R_STUN_ATTR_TYPE_LIFETIME:
          if (tlv.len >= 4)
            lifetime = r_load_be32 (tlv.value);
          break;
        case R_STUN_ATTR_TYPE_ERROR_CODE:
          code = r_stun_attr_tlv_parse_error_code (msg, &tlv);
          break;
        case R_STUN_ATTR_TYPE_NONCE:
          if (nonce == NULL)
            nonce = r_strdup_size ((const rchar *) tlv.value, tlv.len);
          break;
        default:
          break;
      }
    } while (r_rtc_ice_next_signed_attr (msg, &tlv));
  }

  if (err && code == 438 && nonce != NULL) {
    r_free (alloc->nonce);
    alloc->nonce = nonce;
    nonce = NULL;
    if (r_stun_msg_method_is_refresh (msg))
      r_rtc_ice_turn_send_refresh (alloc, alloc->lifetime);
    else if (r_stun_msg_method_is_create_permission (msg))
      r_rtc_ice_turn_replay_permission (alloc, r_stun_msg_transaction_id (msg));
    else if (r_stun_msg_method_is_channel_bind (msg))
      r_rtc_ice_turn_replay_channel (alloc, r_stun_msg_transaction_id (msg));
  } else if (!err && r_stun_msg_method_is_refresh (msg) && lifetime > 0) {
    alloc->lifetime = lifetime;
    r_rtc_ice_turn_schedule_refresh (alloc);
  } else if (!err && r_stun_msg_method_is_channel_bind (msg)) {
    r_rtc_ice_turn_channel_bound (alloc, r_stun_msg_transaction_id (msg));
  }

  r_free (nonce);
}

/* Spawn a persistent allocation from the Allocate transaction @req that just
 * succeeded, adopting its credentials and relay candidate @cand. */
static RRtcIceTurnAlloc *
r_rtc_ice_turn_alloc_new (RRtcIceTurnReq * req, RRtcIceCandidate * cand)
{
  RRtcIceTurnAlloc * alloc;

  if ((alloc = r_mem_new0 (RRtcIceTurnAlloc)) == NULL)
    return NULL;
  alloc->ice = req->ice;
  alloc->base = r_rtc_ice_candidate_ref (req->base);
  alloc->udp = req->udp;
  alloc->server = r_socket_address_ref (req->server);
  alloc->cand = r_rtc_ice_candidate_ref (cand);
  alloc->username = r_strdup (req->username);
  alloc->password = r_strdup (req->password);
  alloc->realm = r_strdup (req->realm);
  alloc->nonce = r_strdup (req->nonce);
  alloc->perms = r_ptr_array_new ();
  alloc->channels = r_ptr_array_new ();
  alloc->next_channel = R_STUN_CHANNEL_NUMBER_MIN;
  if (R_UNLIKELY (!r_rtc_ice_timer_init (&alloc->refresh, r_rtc_ice_turn_refresh_timeout, alloc) ||
        alloc->username == NULL || alloc->password == NULL ||
        alloc->realm == NULL || alloc->nonce == NULL ||
        alloc->perms == NULL || alloc->channels == NULL)) {
    r_rtc_ice_turn_alloc_free (alloc);
    return NULL;
  }
  return alloc;
}

/* Pair @alloc's relay candidate with UDP remote @remote, so the relay path
 * takes part in connectivity checks. FALSE when there is no memory for that. */
static rboolean
r_rtc_ice_alloc_add_pair (RRtcIceTurnAlloc * alloc, RRtcIceCandidate * remote)
{
  RRtcIceTransport * ice = alloc->ice;
  RRtcIceCheckPair * pair;

  if (remote->proto != R_RTC_ICE_PROTO_UDP || !r_rtc_ice_can_pair (alloc->cand, remote))
    return TRUE;
  if (r_rtc_ice_find_pair (ice, alloc->cand, remote->addr) != NULL)
    return TRUE;
  if ((pair = r_rtc_ice_add_pair (ice, alloc->cand, NULL, NULL, remote)) == NULL)
    return FALSE;
  pair->alloc = alloc;
  r_rtc_ice_schedule_checks (ice);
  return TRUE;
}

static rboolean
r_rtc_ice_alloc_pair_with_remotes (RRtcIceTurnAlloc * alloc)
{
  RRtcIceTransport * ice = alloc->ice;
  rboolean ret = TRUE;
  rsize i, c;

  for (i = 0, c = r_ptr_array_size (ice->remote); i < c; i++)
    ret &= r_rtc_ice_alloc_add_pair (alloc, r_ptr_array_get (ice->remote, i));
  return ret;
}

/* Handle a TURN Allocate response: answer a 401 challenge with long-term
 * credentials, or turn the (integrity-verified) XOR-RELAYED-ADDRESS into a
 * relay candidate. The request stays when there is no memory for that, as the
 * server answers a retransmission in the same way, and when the response can't be
 * verified, as it may be forged (RFC 8489 9.2.5). */
static void
r_rtc_ice_turn_response (RRtcIceTransport * ice, rconstpointer msg,
    const RSocketAddress * from)
{
  const ruint8 * tid = r_stun_msg_transaction_id (msg);
  rboolean err = r_stun_msg_is_err_resp (msg);
  rsize i, c;

  for (i = 0, c = r_ptr_array_size (ice->turn); i < c; i++) {
    RRtcIceTurnReq * req = r_ptr_array_get (ice->turn, i);
    RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
    RSocketAddress * relayed = NULL;
    rchar * realm = NULL, * nonce = NULL;
    ruint32 lifetime = 0;
    ruint code = 0;
    rboolean oom = FALSE;

    if (!req->has_tid ||
        r_memcmp_ct (req->tid, tid, R_STUN_TRANSACTION_ID_SIZE) != 0)
      continue;

    /* Only accept the Allocate reply from the TURN server it was sent to. */
    if (from != NULL && !r_socket_address_is_equal (req->server, from)) {
      R_LOG_WARNING ("RtcIceTransport %p TURN response from unexpected source", ice);
      return;
    }

    if (r_stun_attr_tlv_first (msg, &tlv)) {
      do {
        switch (tlv.type) {
          case R_STUN_ATTR_TYPE_XOR_RELAYED_ADDRESS:
            if (relayed == NULL)
              oom |= (relayed = r_stun_attr_tlv_parse_xor_address (msg, &tlv)) == NULL;
            break;
          case R_STUN_ATTR_TYPE_LIFETIME:
            if (tlv.len >= 4)
              lifetime = r_load_be32 (tlv.value);
            break;
          case R_STUN_ATTR_TYPE_ERROR_CODE:
            code = r_stun_attr_tlv_parse_error_code (msg, &tlv);
            break;
          case R_STUN_ATTR_TYPE_REALM:
            if (realm == NULL)
              oom |= (realm = r_strdup_size ((const rchar *) tlv.value, tlv.len)) == NULL;
            break;
          case R_STUN_ATTR_TYPE_NONCE:
            if (nonce == NULL)
              oom |= (nonce = r_strdup_size ((const rchar *) tlv.value, tlv.len)) == NULL;
            break;
          default:
            break;
        }
      } while (r_rtc_ice_next_signed_attr (msg, &tlv));
    }

    if (err && code == 401 && !req->authed && realm != NULL && nonce != NULL) {
      r_free (req->realm); req->realm = realm; realm = NULL;
      r_free (req->nonce); req->nonce = nonce; nonce = NULL;
      req->authed = TRUE;
      r_rtc_ice_turn_transmit (req, TRUE);
    } else if (!err && relayed != NULL && req->alloc != NULL) {
      if (r_rtc_ice_alloc_pair_with_remotes (req->alloc))
        r_ptr_array_remove_first_fast (ice->turn, req);
    } else if (!err && relayed != NULL &&
        r_rtc_ice_turn_check_integrity (msg, req->username, req->realm, req->password)) {
      RRtcIceCandidate * cand;
      RRtcIceTurnAlloc * alloc = NULL;

      if ((cand = r_rtc_ice_candidate_new_full ("relay", -1,
              r_rtc_ice_relay_priority (ice->component), ice->component,
              R_RTC_ICE_PROTO_UDP, relayed, R_RTC_ICE_CANDIDATE_RELAY)) != NULL &&
          (alloc = r_rtc_ice_turn_alloc_new (req, cand)) != NULL &&
          r_rtc_array_take (ice->allocs, alloc, r_rtc_ice_turn_alloc_free) == R_RTC_OK) {
        cand->raddr = r_socket_address_ref (req->base->addr);
        R_LOG_INFO ("RtcIceTransport %p gathered relay candidate", ice);
        alloc->lifetime = lifetime > 0 ? lifetime : 600;   /* RFC 8656 default */
        r_rtc_ice_turn_schedule_refresh (alloc);
        if (R_LIKELY (r_rtc_ice_alloc_pair_with_remotes (alloc)))
          r_ptr_array_remove_first_fast (ice->turn, req);
        else
          req->alloc = alloc;
        /* Last: the callback may close the transport, which releases @alloc. */
        if (ice->on_candidate != NULL)
          ice->on_candidate (ice->on_candidate_data, ice, cand);
      }
      if (cand != NULL)
        r_rtc_ice_candidate_unref (cand);
    } else if (oom || (!err && relayed != NULL)) {
      R_LOG_WARNING ("RtcIceTransport %p TURN response ignored", ice);
    } else {
      R_LOG_WARNING ("RtcIceTransport %p TURN allocate failed (code %u)", ice, code);
      r_ptr_array_remove_first_fast (ice->turn, req);
    }

    if (relayed != NULL)
      r_socket_address_unref (relayed);
    r_free (realm);
    r_free (nonce);
    return;
  }
}

static void
r_rtc_ice_consent_schedule (RRtcIceTransport * ice)
{
  ruint64 rnd;

  if (R_UNLIKELY (!r_prng_fill (ice->prng, (ruint8 *) &rnd, sizeof (rnd))))
    rnd = R_RTC_ICE_CONSENT_SPREAD / 2;
  r_rtc_ice_timer_arm (&ice->consent_timer, ice->loop,
      (RClockTimeDiff) (R_RTC_ICE_CONSENT_MIN + rnd % (R_RTC_ICE_CONSENT_SPREAD + 1)));
}

/* Each request is sent only once, with an id of its own. */
static void
r_rtc_ice_consent_ask (rpointer data, REvLoop * loop)
{
  RRtcIceTransport * ice = data;
  const ruint i = ice->consent_next;
  RBuffer * buf;
  (void) loop;

  ice->consent_timer.armed = FALSE;
  r_rtc_ice_consent_schedule (ice);

  ice->consent_open &= ~(1u << i);
  if (R_UNLIKELY (!r_rtc_ice_new_tid (ice, ice->consent_tids[i])))
    return;
  ice->consent_roles[i] = ice->role;
  if ((buf = r_rtc_ice_build_check (ice, ice->selected.local, ice->consent_tids[i], ice->role, FALSE)) != NULL) {
    ice->consent_open |= 1u << i;
    ice->consent_next = (i + 1) % R_RTC_ICE_CONSENT_REQUESTS;
    r_rtc_ice_transport_send (ice, buf);
    r_buffer_unref (buf);
  }
}

static void
r_rtc_ice_consent_end (RRtcIceTransport * ice)
{
  r_rtc_ice_consent_stop (ice);
  r_rtc_ice_timer_cancel (&ice->redial_timer, ice->loop);
  ice->send = NULL;
  r_rtc_ice_set_state (ice, R_RTC_ICE_STATE_FAILED);
}

/* The selected pair can't be used again, so it is over unless that is a connection: another one
 * can get the consent of the peer. */
static void
r_rtc_ice_consent_lost (RRtcIceTransport * ice)
{
  R_LOG_INFO ("RtcIceTransport %p has no consent to send any longer", ice);

  if (ice->selected_conn != NULL)
    r_rtc_ice_drop_conn (ice, ice->selected_conn);
  else
    r_rtc_ice_consent_end (ice);
}

/* The peer has said so over @conn, or over UDP if that is NULL. It isn't to be asked again over
 * another connection (RFC 7675 5.2). */
static void
r_rtc_ice_consent_revoked (RRtcIceTransport * ice, RRtcIceTcpConn * conn)
{
  R_LOG_INFO ("RtcIceTransport %p peer has revoked its consent", ice);

  ice->revoked = TRUE;
  r_rtc_ice_consent_end (ice);
  if (ice->selected_conn != NULL && ice->selected_conn != conn)
    r_rtc_ice_drop_conn (ice, ice->selected_conn);
  if (conn != NULL)
    r_rtc_ice_drop_conn (ice, conn);
}

static void
r_rtc_ice_consent_expired (rpointer data, REvLoop * loop)
{
  RRtcIceTransport * ice = data;
  (void) loop;

  ice->expiry_timer.armed = FALSE;
  r_rtc_ice_consent_lost (ice);
}

static void
r_rtc_ice_consent_start (RRtcIceTransport * ice)
{
  ice->consent_open = 0;
  r_rtc_ice_timer_arm (&ice->expiry_timer, ice->loop, R_RTC_ICE_CONSENT_EXPIRY);
  r_rtc_ice_consent_schedule (ice);
}

static void
r_rtc_ice_use_pair (RRtcIceTransport * ice, RRtcIceCheckPair * pair)
{
  r_rtc_ice_set_state (ice, R_RTC_ICE_STATE_CONNECTED);
  if (ice->selected.local != NULL)
    r_rtc_ice_candidate_unref (ice->selected.local);
  if (ice->selected.remote != NULL)
    r_rtc_ice_candidate_unref (ice->selected.remote);
  ice->selected.local = r_rtc_ice_candidate_ref (pair->local);
  ice->selected.remote = r_rtc_ice_candidate_ref (pair->remote);
  ice->selected_conn = pair->conn;   /* NULL for a UDP pair */
  ice->selected_alloc = pair->alloc; /* non-NULL for a relay pair */
  ice->send = r_rtc_ice_transport_send_udp;
  r_rtc_ice_consent_start (ice);

  R_LOG_INFO ("RtcIceTransport %p connected (%s)", ice,
      pair->conn != NULL ? "TCP" : pair->alloc != NULL ? "relay" : "UDP");
}

static void
r_rtc_ice_select_pair (RRtcIceTransport * ice, RRtcIceCheckPair * pair)
{
  if (ice->nominated)
    return;

  ice->nominated = TRUE;
  r_rtc_ice_use_pair (ice, pair);
  if (ice->ready != NULL)
    ice->ready (ice->data, ice);
}

/* Verify a message's short-term-credential MESSAGE-INTEGRITY against @pwd
 * (our local password for inbound requests, the remote password for the
 * responses to our checks). */
static rboolean
r_rtc_ice_check_integrity (rconstpointer msg, const rchar * pwd)
{
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;

  if (pwd == NULL || !r_stun_attr_tlv_first (msg, &tlv))
    return FALSE;
  do {
    if (tlv.type == R_STUN_ATTR_TYPE_MESSAGE_INTEGRITY)
      return r_stun_msg_check_integrity_short_cred (msg, &tlv, pwd, r_strlen (pwd));
  } while (r_stun_attr_tlv_next (msg, &tlv));

  return FALSE;
}

/* Controlled agents nominate once the peer's request carried USE-CANDIDATE
 * and our own check on the pair has succeeded (RFC 8445 7.3.1.5). */
static void
r_rtc_ice_maybe_select_controlled (RRtcIceTransport * ice, RRtcIceCheckPair * pair)
{
  if (ice->role == R_RTC_ICE_ROLE_CONTROLLING)
    return;
  if (pair->peer_use_candidate && pair->state == R_RTC_ICE_CHECK_SUCCEEDED)
    r_rtc_ice_select_pair (ice, pair);
}

/* Each one stays, and has us send checks to an address of the peer's choice (RFC 8445 19.5.1). */
static rboolean
r_rtc_ice_has_max_prflx (const RRtcIceTransport * ice)
{
  rsize i, c, count = 0;

  for (i = 0, c = r_ptr_array_size (ice->remote); i < c; i++)
    count += ((const RRtcIceCandidate *) r_ptr_array_get (ice->remote, i))->type == R_RTC_ICE_CANDIDATE_PRFLX;
  return count >= R_RTC_ICE_MAX_PRFLX;
}

static void
r_rtc_ice_handle_binding_request (RRtcIceTransport * ice, rconstpointer msg,
    const RRtcIceSrc * src)
{
  RRtcIceCandidate * remote;
  RRtcIceCheckPair * pair = NULL;
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
  rboolean use_candidate = FALSE;
  RStunAttrType peer_role = 0;
  ruint64 peer_tiebreaker = 0;
  ruint64 peer_priority = 0;
  const rchar * uname = NULL;
  rsize uname_len = 0;
  RRtcIceProtocol proto = src->conn != NULL ? R_RTC_ICE_PROTO_TCP : R_RTC_ICE_PROTO_UDP;
  RBuffer * outbuf;

  /* The peer keys its requests with our local password. */
  if (!r_rtc_ice_check_integrity (msg, ice->pwd)) {
    R_LOG_WARNING ("RtcIceTransport %p check request failed integrity", ice);
    return;
  }

  if (r_stun_attr_tlv_first (msg, &tlv)) {
    do {
      if (tlv.type == R_STUN_ATTR_TYPE_USE_CANDIDATE) {
        use_candidate = TRUE;
      } else if (tlv.type == R_STUN_ATTR_TYPE_ICE_CONTROLLING ||
          tlv.type == R_STUN_ATTR_TYPE_ICE_CONTROLLED) {
        peer_role = tlv.type;
        if (tlv.len == 8)
          peer_tiebreaker = r_load_be64 (tlv.value);
      } else if (tlv.type == R_STUN_ATTR_TYPE_PRIORITY && tlv.len == 4) {
        peer_priority = r_stun_attr_tlv_parse_priority (msg, &tlv);
      } else if (tlv.type == R_STUN_ATTR_TYPE_USERNAME) {
        uname = (const rchar *) tlv.value;
        uname_len = tlv.len;
      }
    } while (r_rtc_ice_next_signed_attr (msg, &tlv));
  }

  /* The peer's USERNAME is "<our-ufrag>:<their-ufrag>"; reject the check when
   * the local fragment is not ours, rejecting stale or misrouted checks that
   * still carry a valid integrity (RFC 8445 7.3). */
  if (ice->ufrag != NULL) {
    rsize uflen = r_strlen (ice->ufrag);
    if (uname == NULL || uname_len < uflen + 1 || uname[uflen] != ':' ||
        r_memcmp (uname, ice->ufrag, uflen) != 0) {
      R_LOG_WARNING ("RtcIceTransport %p check request USERNAME ufrag mismatch", ice);
      return;
    }
  }

  /* Role conflict (RFC 8445 7.3.1.1): the peer claims the same role we
   * hold. The higher tie-breaker keeps controlling; the loser either
   * switches or is told to with a 487. */
  if (ice->role == R_RTC_ICE_ROLE_CONTROLLING &&
      peer_role == R_STUN_ATTR_TYPE_ICE_CONTROLLING) {
    if (ice->tiebreaker >= peer_tiebreaker) {
      if ((outbuf = r_rtc_ice_transport_create_error_response (ice,
              r_stun_msg_transaction_id (msg), 487)) != NULL) {
        r_rtc_ice_reply (src, outbuf);
        r_buffer_unref (outbuf);
      }
      return;
    }
    R_LOG_INFO ("RtcIceTransport %p role conflict, switching to controlled", ice);
    ice->role = R_RTC_ICE_ROLE_CONTROLLED;
    r_rtc_ice_recompute_priorities (ice);
  } else if (ice->role == R_RTC_ICE_ROLE_CONTROLLED &&
      peer_role == R_STUN_ATTR_TYPE_ICE_CONTROLLED) {
    if (ice->tiebreaker >= peer_tiebreaker) {
      R_LOG_INFO ("RtcIceTransport %p role conflict, switching to controlling", ice);
      ice->role = R_RTC_ICE_ROLE_CONTROLLING;
      r_rtc_ice_recompute_priorities (ice);
    } else {
      if ((outbuf = r_rtc_ice_transport_create_error_response (ice,
              r_stun_msg_transaction_id (msg), 487)) != NULL) {
        r_rtc_ice_reply (src, outbuf);
        r_buffer_unref (outbuf);
      }
      return;
    }
  }

  /* Learn a peer-reflexive remote candidate when the source is unknown. Without
   * memory for one there is no response either, so that the peer tries again. */
  if (src->local != NULL &&
      (pair = r_rtc_ice_find_pair (ice, src->local, src->addr)) == NULL) {
    if (R_UNLIKELY (r_rtc_ice_has_max_prflx (ice))) {
      R_LOG_WARNING ("RtcIceTransport %p too many peer-reflexive candidates", ice);
      return;
    }
    remote = r_rtc_ice_candidate_new_full (R_STR_WITH_SIZE_ARGS ("prflx"),
        peer_priority, ice->component, proto, src->addr, R_RTC_ICE_CANDIDATE_PRFLX);
    if (remote == NULL ||
        r_rtc_array_take (ice->remote, remote, r_rtc_ice_candidate_unref) != R_RTC_OK)
      return;
    if ((pair = r_rtc_ice_add_pair (ice, src->local, src->udp, src->conn, remote)) == NULL) {
      r_ptr_array_remove_first_fast (ice->remote, remote);
      return;
    }
    pair->alloc = src->alloc;   /* a relay-arrived request yields a relay pair */
  }

  /* Respond, keyed with our own (local) password. */
  if ((outbuf = r_rtc_ice_transport_create_stun_response_binding (ice,
          src->addr, r_stun_msg_transaction_id (msg))) != NULL) {
    r_rtc_ice_reply (src, outbuf);
    r_buffer_unref (outbuf);
  }

  if (pair == NULL)
    return;

  /* A request is also a triggered check (RFC 8445 7.3.1.4): (re)probe the
   * pair unless a check is already in flight or the pair is already valid, so
   * a frozen or previously failed pair is revived when the peer probes it. */
  if (ice->rpwd != NULL && !ice->revoked && pair->state != R_RTC_ICE_CHECK_IN_PROGRESS &&
      pair->state != R_RTC_ICE_CHECK_SUCCEEDED) {
    r_rtc_ice_checking (ice);
    r_rtc_ice_transmit_check (ice, pair, TRUE);
  }

  if (use_candidate) {
    pair->peer_use_candidate = TRUE;
    r_rtc_ice_maybe_select_controlled (ice, pair);
  }
}

/* TRUE if @src is where the checks of @pair go, and what they come from. */
static rboolean
r_rtc_ice_pair_has_src (const RRtcIceCheckPair * pair, const RRtcIceSrc * src)
{
  return pair->conn == src->conn && pair->alloc == src->alloc &&
      (pair->udp == src->udp || pair->alloc != NULL) &&
      r_rtc_ice_addr_is_equal (pair->remote->addr, src->addr);
}

static ruint
r_rtc_ice_get_error_code (rconstpointer msg)
{
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
  ruint code = 0;

  if (r_stun_attr_tlv_first (msg, &tlv)) {
    do {
      if (tlv.type == R_STUN_ATTR_TYPE_ERROR_CODE)
        code = r_stun_attr_tlv_parse_error_code (msg, &tlv);
    } while (r_rtc_ice_next_signed_attr (msg, &tlv));
  }
  return code;
}

/* A 487 Role Conflict: the peer keeps the role that our request claimed (RFC 8445 7.2.5.1). We
 * can have switched since then, for another response or for a check of the peer. */
static void
r_rtc_ice_role_conflict (RRtcIceTransport * ice, RRtcIceRole claimed)
{
  ruint64 tiebreaker;

  if (ice->role != claimed)
    return;

  ice->role = claimed == R_RTC_ICE_ROLE_CONTROLLING ?
      R_RTC_ICE_ROLE_CONTROLLED : R_RTC_ICE_ROLE_CONTROLLING;
  if (R_LIKELY (r_prng_fill (ice->prng, (ruint8 *) &tiebreaker, sizeof (tiebreaker))))
    ice->tiebreaker = tiebreaker;
  R_LOG_INFO ("RtcIceTransport %p got 487, switched role", ice);
  r_rtc_ice_recompute_priorities (ice);
}

/* TRUE if @src is where what we send goes. */
static rboolean
r_rtc_ice_is_selected (RRtcIceTransport * ice, const RRtcIceSrc * src)
{
  return src->conn == ice->selected_conn && src->alloc == ice->selected_alloc &&
      (src->conn != NULL || src->alloc != NULL ||
       src->udp == r_hash_table_lookup (ice->candidateSockets, ice->selected.local)) &&
      r_rtc_ice_addr_is_equal (src->addr, ice->selected.remote->addr);
}

/* TRUE if @msg, which is from the peer, is for one of our requests for its consent. */
static rboolean
r_rtc_ice_consent_response (RRtcIceTransport * ice, rconstpointer msg, const RRtcIceSrc * src)
{
  ruint i, code;

  for (i = 0; i < R_RTC_ICE_CONSENT_REQUESTS; i++) {
    if ((ice->consent_open & (1u << i)) != 0 && r_memcmp_ct (ice->consent_tids[i],
          r_stun_msg_transaction_id (msg), R_STUN_TRANSACTION_ID_SIZE) == 0)
      break;
  }
  if (i == R_RTC_ICE_CONSENT_REQUESTS)
    return FALSE;
  if (!r_rtc_ice_is_selected (ice, src))
    return TRUE;

  /* Only once, or whoever has seen it could send it again when the peer is gone. */
  ice->consent_open &= ~(1u << i);
  if (!r_stun_msg_is_err_resp (msg)) {
    ice->redials = 0;
    r_rtc_ice_timer_arm (&ice->expiry_timer, ice->loop, R_RTC_ICE_CONSENT_EXPIRY);
  } else if ((code = r_rtc_ice_get_error_code (msg)) == 403) {
    r_rtc_ice_consent_revoked (ice, ice->selected_conn);
  } else if (code == 487) {
    r_rtc_ice_role_conflict (ice, ice->consent_roles[i]);
  }
  return TRUE;
}

static void
r_rtc_ice_handle_binding_response (RRtcIceTransport * ice, rconstpointer msg,
    const RRtcIceSrc * src)
{
  const ruint8 * tid = r_stun_msg_transaction_id (msg);
  rsize i, c;

  rboolean err = r_stun_msg_is_err_resp (msg);

  /* A reply from a STUN server (no ICE credentials) is handled first. */
  if (r_rtc_ice_srflx_response (ice, msg, src->addr))
    return;

  /* The response is keyed with the peer's password (our remote pwd). */
  if (!r_rtc_ice_check_integrity (msg, ice->rpwd)) {
    R_LOG_WARNING ("RtcIceTransport %p check response failed integrity", ice);
    return;
  }
  if (r_rtc_ice_consent_response (ice, msg, src))
    return;

  for (i = 0, c = r_ptr_array_size (ice->checks); i < c; i++) {
    RRtcIceCheckPair * pair = r_ptr_array_get (ice->checks, i);

    if (pair->state != R_RTC_ICE_CHECK_IN_PROGRESS || !pair->has_tid ||
        r_memcmp_ct (pair->tid, tid, R_STUN_TRANSACTION_ID_SIZE) != 0)
      continue;

    r_rtc_ice_timer_cancel (&pair->timer, ice->loop);

    /* The peer can't be reached at that address then (RFC 8445 7.2.5.2.1). */
    if (!r_rtc_ice_pair_has_src (pair, src)) {
      R_LOG_INFO ("RtcIceTransport %p check response from another address", ice);
      r_rtc_ice_check_failed (ice, pair);
      return;
    }

    if (err) {
      const ruint code = r_rtc_ice_get_error_code (msg);

      if (code == 487) {
        r_rtc_ice_role_conflict (ice, pair->role);
        pair->nominating = FALSE;
        r_rtc_ice_transmit_check (ice, pair, TRUE);
      } else if (code == 403 && r_rtc_ice_is_reconnect (ice, pair)) {
        r_rtc_ice_consent_revoked (ice, pair->conn);
      } else {
        r_rtc_ice_check_failed (ice, pair);
      }
      return;
    }

    pair->state = R_RTC_ICE_CHECK_SUCCEEDED;
    R_LOG_TRACE ("RtcIceTransport %p check succeeded", ice);

    if (r_rtc_ice_is_reconnect (ice, pair)) {
      RRtcIceTcpConn * old = ice->selected_conn;

      r_rtc_ice_use_pair (ice, pair);
      if (old != NULL)
        r_rtc_ice_drop_conn (ice, old);
    } else if (ice->role == R_RTC_ICE_ROLE_CONTROLLING) {
      if (pair->nominating) {
        r_rtc_ice_select_pair (ice, pair);
      } else if (!ice->nominated) {
        /* Regular nomination: re-check this valid pair with USE-CANDIDATE. */
        pair->nominating = TRUE;
        r_rtc_ice_transmit_check (ice, pair, TRUE);
      }
    } else {
      r_rtc_ice_maybe_select_controlled (ice, pair);
    }
    return;
  }
}

/* Dispatch one demapped STUN message from @src. */
static void
r_rtc_ice_handle_stun (RRtcIceTransport * ice, rconstpointer msg,
    const RRtcIceSrc * src)
{
  if (r_stun_msg_method_is_allocate (msg)) {
    if (r_stun_msg_is_success_resp (msg) || r_stun_msg_is_err_resp (msg))
      r_rtc_ice_turn_response (ice, msg, src->addr);
  } else if (!r_stun_msg_method_is_binding (msg)) {
    R_LOG_WARNING ("RtcIceTransport %p unknown STUN method", ice);
  } else if (r_stun_msg_is_request (msg)) {
    r_rtc_ice_handle_binding_request (ice, msg, src);
  } else if (r_stun_msg_is_success_resp (msg) || r_stun_msg_is_err_resp (msg)) {
    r_rtc_ice_handle_binding_response (ice, msg, src);
  } else {
    R_LOG_TRACE ("RtcIceTransport %p binding indication", ice);
  }
}

/* The allocation that @udp has on the TURN server at @addr, or NULL. Traffic from a server
 * we hold an allocation on is the relay's control / data path, not a peer's. */
static RRtcIceTurnAlloc *
r_rtc_ice_alloc_for_server (RRtcIceTransport * ice, const REvUDP * udp,
    const RSocketAddress * addr)
{
  rsize i, c;

  for (i = 0, c = r_ptr_array_size (ice->allocs); i < c; i++) {
    RRtcIceTurnAlloc * alloc = r_ptr_array_get (ice->allocs, i);
    if (alloc->udp == udp && r_socket_address_is_equal (alloc->server, addr))
      return alloc;
  }
  return NULL;
}

/* Without a crypto transport on top there is nobody to take it. */
static void
r_rtc_ice_deliver (RRtcIceTransport * ice, RBuffer * buf)
{
  if (ice->packet != NULL)
    ice->packet (ice->data, buf, ice);
}

/* It has a pair if it was signalled, or once it has sent a check, which only the peer can. */
static rboolean
r_rtc_ice_is_peer (const RRtcIceTransport * ice, const RRtcIceSrc * src)
{
  rsize i, c;

  for (i = 0, c = r_ptr_array_size (ice->checks); i < c; i++) {
    if (r_rtc_ice_pair_has_src (r_ptr_array_get (ice->checks, i), src))
      return TRUE;
  }
  return FALSE;
}

/* What isn't STUN is for the layer above, but anyone can send to us. */
static void
r_rtc_ice_deliver_from (RRtcIceTransport * ice, RBuffer * buf, const RRtcIceSrc * src)
{
  if (r_rtc_ice_is_peer (ice, src))
    r_rtc_ice_deliver (ice, buf);
  else
    R_LOG_DEBUG ("RtcIceTransport %p packet isn't from the peer (dropped)", ice);
}

/* Dispatch a relayed payload (@plen bytes, apparently from @peer) as if it
 * had arrived directly from the peer over the relay: a STUN message goes
 * through the STUN path, anything else to the application. */
static void
r_rtc_ice_turn_dispatch_payload (RRtcIceTransport * ice, RRtcIceTurnAlloc * alloc,
    RSocketAddress * peer, const ruint8 * payload, rsize plen)
{
  RBuffer * inner;

  if (peer == NULL || payload == NULL)
    return;

  /* The payload sits at an odd offset in its frame; copy it into an aligned
   * buffer before the STUN parser reads 32-bit fields. */
  if ((inner = r_buffer_new_dup (payload, plen)) != NULL) {
    RMemMapInfo info = R_MEM_MAP_INFO_INIT;

    if (r_buffer_map (inner, &info, R_MEM_MAP_READ)) {
      RRtcIceSrc src = { alloc->udp, NULL, alloc->cand, peer, alloc };

      if (r_stun_is_valid_msg (info.data, info.size)) {
        r_rtc_ice_handle_stun (ice, info.data, &src);
        r_buffer_unmap (inner, &info);
      } else {
        r_buffer_unmap (inner, &info);
        r_rtc_ice_deliver_from (ice, inner, &src);
      }
    }
    r_buffer_unref (inner);
  }
}

/* Unwrap a TURN Data indication: dispatch its DATA payload as if it had
 * arrived directly from the XOR-PEER-ADDRESS peer over the relay. */
static void
r_rtc_ice_turn_data_indication (RRtcIceTransport * ice, RRtcIceTurnAlloc * alloc,
    rconstpointer msg)
{
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
  RSocketAddress * peer = NULL;
  const ruint8 * payload = NULL;
  rsize plen = 0;

  if (r_stun_attr_tlv_first (msg, &tlv)) {
    do {
      if (tlv.type == R_STUN_ATTR_TYPE_XOR_PEER_ADDRESS) {
        if (peer == NULL)
          peer = r_stun_attr_tlv_parse_xor_address (msg, &tlv);
      } else if (tlv.type == R_STUN_ATTR_TYPE_DATA) {
        payload = tlv.value;
        plen = tlv.len;
      }
    } while (r_stun_attr_tlv_next (msg, &tlv));
  }

  r_rtc_ice_turn_dispatch_payload (ice, alloc, peer, payload, plen);

  if (peer != NULL)
    r_socket_address_unref (peer);
}

/* Unwrap a ChannelData frame: dispatch its payload as from the peer bound to
 * the channel number in its header. */
static void
r_rtc_ice_turn_channel_data (RRtcIceTransport * ice, RRtcIceTurnAlloc * alloc,
    const ruint8 * data, rsize size)
{
  ruint16 number = r_load_be16 (data);
  ruint16 len = r_load_be16 (data + 2);
  rsize i, c;

  if ((rsize) R_STUN_CHANNEL_DATA_HEADER_SIZE + len > size)
    return;
  for (i = 0, c = r_ptr_array_size (alloc->channels); i < c; i++) {
    RRtcIceTurnChan * chan = r_ptr_array_get (alloc->channels, i);
    if (chan->number == number) {
      r_rtc_ice_turn_dispatch_payload (ice, alloc, chan->peer,
          data + R_STUN_CHANNEL_DATA_HEADER_SIZE, len);
      return;
    }
  }
}

/* Handle a datagram from a TURN server on the base socket: relayed peer data
 * (a ChannelData frame or a Data indication), or a response to one of our own
 * TURN transactions. */
static void
r_rtc_ice_turn_handle (RRtcIceTransport * ice, RRtcIceTurnAlloc * alloc,
    rconstpointer data, rsize size)
{
  if (r_stun_is_channel_data (data, size)) {
    r_rtc_ice_turn_channel_data (ice, alloc, data, size);
    return;
  }
  if (!r_stun_is_valid_msg (data, size))
    return;
  if (r_stun_msg_is_indication (data) && r_stun_msg_method_is_data (data))
    r_rtc_ice_turn_data_indication (ice, alloc, data);
  else if (r_stun_msg_method_is_allocate (data))
    r_rtc_ice_turn_response (ice, data, alloc->server);
  else
    r_rtc_ice_turn_control_response (alloc, data);
}

static void
r_rtc_ice_transport_udp_packet_cb (rpointer data,
    RBuffer * buf, RSocketAddress * addr, REvUDP * evudp)
{
  RRtcIceTransport * ice = data;
  RRtcIceTurnAlloc * alloc;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;

  R_LOG_TRACE ("RtcIceTransport %p packet", ice);

  if (R_UNLIKELY (!r_buffer_map (buf, &info, R_MEM_MAP_READ)))
    return;
  r_rtc_ice_transport_ref (ice);    /* a callback may drop the last one */
  /* A datagram from a TURN server is relay traffic, not a peer's. (Before an
   * allocation exists, the Allocate responses fall through to the STUN path.) */
  if ((alloc = r_rtc_ice_alloc_for_server (ice, evudp, addr)) != NULL) {
    r_rtc_ice_turn_handle (ice, alloc, info.data, info.size);
    r_buffer_unmap (buf, &info);
  } else if (r_stun_is_valid_msg (info.data, info.size)) {
    RRtcIceSrc src = { evudp, NULL, r_rtc_ice_local_for_sock (ice, evudp), addr, NULL };
    r_rtc_ice_handle_stun (ice, info.data, &src);
    r_buffer_unmap (buf, &info);
  } else {
    RRtcIceSrc src = { evudp, NULL, NULL, addr, NULL };
    r_buffer_unmap (buf, &info);
    r_rtc_ice_deliver_from (ice, buf, &src);
  }
  r_rtc_ice_transport_unref (ice);
}

/* Feed a reassembled RFC 4571 frame from a TCP connection through the same
 * paths as a UDP datagram. */
static void
r_rtc_ice_tcp_dispatch (RRtcIceTcpConn * conn, const ruint8 * data, rsize size)
{
  RRtcIceTransport * ice = conn->ice;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RBuffer * buf;

  /* The frame sits at an odd offset in the reassembly accumulator; copy it
   * into an (aligned) buffer before the STUN parser reads 32-bit fields. */
  if ((buf = r_buffer_new_dup (data, size)) == NULL)
    return;

  if (r_buffer_map (buf, &info, R_MEM_MAP_READ)) {
    RRtcIceSrc src = { NULL, conn, conn->local, conn->remote, NULL };

    if (r_stun_is_valid_msg (info.data, info.size)) {
      r_rtc_ice_handle_stun (ice, info.data, &src);
      r_buffer_unmap (buf, &info);
    } else {
      r_buffer_unmap (buf, &info);
      r_rtc_ice_deliver_from (ice, buf, &src);
    }
  }
  r_buffer_unref (buf);
}

/* Accumulate received bytes and dispatch each complete length-prefixed
 * frame; a NULL @buf is end-of-stream. */
static void
r_rtc_ice_tcp_recv_cb (rpointer data, RBuffer * buf, REvTCP * evtcp)
{
  RRtcIceTcpConn * conn = data;
  RRtcIceTransport * ice = conn->ice;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  rsize off;
  (void) evtcp;

  if (buf == NULL) {   /* peer closed: drop the connection */
    r_rtc_ice_drop_conn (ice, conn);
    return;
  }

  if (!r_buffer_map (buf, &info, R_MEM_MAP_READ))
    return;

  if (conn->rxlen + info.size > conn->rxalloc) {
    rsize need = conn->rxlen + info.size;
    ruint8 * nrx;

    /* Cap the accumulator and survive OOM without dereferencing NULL or
     * leaking the old buffer (an unauthenticated peer drives this size). */
    if (need > R_RTC_ICE_TCP_RX_MAX || (nrx = r_realloc (conn->rx, need)) == NULL) {
      r_buffer_unmap (buf, &info);
      r_rtc_ice_drop_conn (ice, conn);
      return;
    }
    conn->rx = nrx;
    conn->rxalloc = need;
  }
  r_memcpy (conn->rx + conn->rxlen, info.data, info.size);
  conn->rxlen += info.size;
  r_buffer_unmap (buf, &info);

  r_rtc_ice_transport_ref (ice);    /* a callback may drop the last one */
  off = 0;
  while (conn->rxlen - off >= R_RTC_ICE_TCP_FRAME_HDR) {
    rsize framelen = r_load_be16 (conn->rx + off);
    if (conn->rxlen - off < R_RTC_ICE_TCP_FRAME_HDR + framelen)
      break;
    r_rtc_ice_tcp_dispatch (conn, conn->rx + off + R_RTC_ICE_TCP_FRAME_HDR, framelen);
    off += R_RTC_ICE_TCP_FRAME_HDR + framelen;
    /* Dispatch reaches the app callback, which may have dropped this conn. */
    if (r_ptr_array_find (ice->tcpconns, conn) == R_PTR_ARRAY_INVALID_IDX)
      goto done;
  }

  /* Slide any partial frame down to the front. */
  if (off > 0) {
    conn->rxlen -= off;
    if (conn->rxlen > 0)
      r_memmove (conn->rx, conn->rx + off, conn->rxlen);
  }

done:
  r_rtc_ice_transport_unref (ice);
}

static void
r_rtc_ice_tcp_error (rpointer data, REvTCP * evtcp, RSocketStatus error)
{
  RRtcIceTcpConn * conn = data;
  (void) evtcp;

  R_LOG_INFO ("RtcIceTransport %p TCP connection failed (%d)", conn->ice, error);
  r_rtc_ice_drop_conn (conn->ice, conn);
}

/* Drops @conn when it can't receive. */
static rboolean
r_rtc_ice_tcp_conn_start (RRtcIceTcpConn * conn)
{
  conn->up = TRUE;
  r_ev_tcp_set_error_handler (conn->tcp, r_rtc_ice_tcp_error, conn, NULL);
  if (R_LIKELY (r_ev_tcp_recv_start (conn->tcp, NULL, r_rtc_ice_tcp_recv_cb, conn, NULL)))
    return TRUE;

  r_rtc_ice_drop_conn (conn->ice, conn);
  return FALSE;
}

/* Sets the socket of @candidate, which has to be in the table when @sock isn't NULL,
 * so that only adding a candidate needs memory. Takes @sock. */
static rboolean
r_rtc_ice_set_socket (RRtcIceTransport * ice, RRtcIceCandidate * candidate, rpointer sock)
{
  if (r_hash_table_insert (ice->candidateSockets,
        r_rtc_ice_candidate_ref (candidate), sock) == R_HASH_TABLE_OK)
    return TRUE;

  r_rtc_ice_candidate_unref (candidate);
  return FALSE;
}

/* Pair each remote candidate with @local (its socket @udp) and, once the
 * transport is running with credentials, launch a check. */
static void
r_rtc_ice_pair_local_with_remotes (RRtcIceTransport * ice,
    RRtcIceCandidate * local, REvUDP * udp)
{
  rsize i, c;

  for (i = 0, c = r_ptr_array_size (ice->remote); i < c; i++) {
    RRtcIceCandidate * remote = r_ptr_array_get (ice->remote, i);
    RRtcIceCheckPair * pair;

    if (remote->proto != R_RTC_ICE_PROTO_UDP || !r_rtc_ice_can_pair (local, remote))
      continue;
    if (r_rtc_ice_find_pair (ice, local, remote->addr) != NULL)
      continue;
    if ((pair = r_rtc_ice_add_pair (ice, local, udp, NULL, remote)) == NULL)
      continue;
    r_rtc_ice_schedule_checks (ice);
  }
}

/* Bind @bind_addr (the advertised @candidate address when NULL) and key
 * the socket by @candidate, so a NAT-1:1 candidate can advertise a public
 * address while binding a local one. */
static RRtcError
r_rtc_ice_transport_setup_udp (RRtcIceTransport * ice, RRtcIceCandidate * candidate,
    RSocketAddress * bind_addr)
{
  REvUDP * udp;

  if (bind_addr == NULL)
    bind_addr = candidate->addr;

  if ((udp = r_ev_udp_new (r_socket_address_get_family (bind_addr), ice->loop)) != NULL) {
    rchar * tmp = r_socket_address_to_str (bind_addr);
    R_LOG_TRACE ("RtcIceTransport %p setup UDP: %s", ice, tmp);
    r_free (tmp);

    if (r_ev_udp_bind (udp, bind_addr, TRUE)) {
      if (R_UNLIKELY (!r_ev_udp_recv_start (udp, NULL,
              r_rtc_ice_transport_udp_packet_cb, ice, NULL))) {
        r_ev_udp_unref (udp);
        return R_RTC_OOM;
      }
      r_rtc_ice_set_socket (ice, candidate, udp);
      if (ice->state == R_RTC_ICE_STATE_NEW)
        r_rtc_ice_set_state (ice, R_RTC_ICE_STATE_CHECKING);
      r_rtc_ice_pair_local_with_remotes (ice, candidate, udp);
    } else {
      r_ev_udp_unref (udp);
      return R_RTC_WRONG_STATE;
    }
  } else {
    return R_RTC_OOM;
  }

  return R_RTC_OK;
}

/* @tcp and @remote ownership transfer to the new connection, also when there is
 * no memory for one. */
static RRtcIceTcpConn *
r_rtc_ice_tcp_conn_new (RRtcIceTransport * ice, REvTCP * tcp,
    RRtcIceCandidate * local, RRtcIceCandidate * remotecand, RSocketAddress * remote)
{
  RRtcIceTcpConn * conn;

  if (R_UNLIKELY ((conn = r_mem_new0 (RRtcIceTcpConn)) == NULL)) {
    r_ev_tcp_unref (tcp);
    r_socket_address_unref (remote);
    return NULL;
  }

  conn->ice = ice;
  conn->tcp = tcp;
  conn->local = r_rtc_ice_candidate_ref (local);
  conn->remotecand = remotecand != NULL ? r_rtc_ice_candidate_ref (remotecand) : NULL;
  conn->remote = remote;
  conn->late = ice->nominated;
  /* A small packet would wait for the peer to acknowledge the one before it. */
  r_socket_set_option (r_ev_tcp_get_socket (tcp), IPPROTO_TCP, TCP_NODELAY, 1);
  return r_rtc_array_take (ice->tcpconns, conn, r_rtc_ice_tcp_conn_free) == R_RTC_OK ?
      conn : NULL;
}

/* Anyone can dial, but only the peer gets a pair for that. When there are too many connections,
 * the oldest one that has none goes. */
static rboolean
r_rtc_ice_tcp_make_room (RRtcIceTransport * ice)
{
  rsize i, j, c, n = r_ptr_array_size (ice->checks);

  if ((c = r_ptr_array_size (ice->tcpconns)) < R_RTC_ICE_TCP_MAX_CONNS)
    return TRUE;

  for (i = 0; i < c; i++) {
    RRtcIceTcpConn * conn = r_ptr_array_get (ice->tcpconns, i);

    if (conn->remotecand != NULL)   /* we dialed */
      continue;
    for (j = 0; j < n; j++) {
      if (((RRtcIceCheckPair *) r_ptr_array_get (ice->checks, j))->conn == conn)
        break;
    }
    if (j == n) {
      R_LOG_INFO ("RtcIceTransport %p dropped an unused TCP connection", ice);
      r_ptr_array_remove_idx (ice->tcpconns, i);
      return TRUE;
    }
  }
  return FALSE;
}

/* Passive side: a peer dialed our listening socket. */
static void
r_rtc_ice_tcp_on_accept (rpointer data, REvTCP * newtcp, REvTCP * listening)
{
  RRtcIceTransport * ice = data;
  RRtcIceCandidate * local = r_rtc_ice_local_for_sock (ice, listening);
  RSocketAddress * remote;
  RRtcIceTcpConn * conn;

  /* Refuse the accept if it is unknown or we are already at the connection
   * cap (an unauthenticated peer must not be able to open unbounded ones). A
   * peer that has reset the connection by now has no address. */
  if (local == NULL || !r_rtc_ice_tcp_make_room (ice) ||
      (remote = r_ev_tcp_get_remote_address (newtcp)) == NULL) {
    r_ev_tcp_abort (newtcp, NULL, NULL, NULL);
    return;
  }

  if ((conn = r_rtc_ice_tcp_conn_new (ice, r_ev_tcp_ref (newtcp), local, NULL,
          remote)) == NULL)
    return;
  if (r_rtc_ice_tcp_conn_start (conn))
    R_LOG_TRACE ("RtcIceTransport %p accepted TCP connection", ice);
}

/* Bind @bind_addr as for UDP. */
static RRtcError
r_rtc_ice_transport_setup_tcp_passive (RRtcIceTransport * ice,
    RRtcIceCandidate * candidate, RSocketAddress * bind_addr)
{
  REvTCP * tcp;

  if (bind_addr == NULL)
    bind_addr = candidate->addr;

  if ((tcp = r_ev_tcp_new_bind (bind_addr, ice->loop)) == NULL)
    return R_RTC_WRONG_STATE;

  if (r_ev_tcp_listen (tcp, 8, r_rtc_ice_tcp_on_accept, ice, NULL) != R_SOCKET_OK) {
    r_ev_tcp_unref (tcp);
    return R_RTC_WRONG_STATE;
  }

  r_rtc_ice_set_socket (ice, candidate, tcp);
  if (ice->state == R_RTC_ICE_STATE_NEW)
    r_rtc_ice_set_state (ice, R_RTC_ICE_STATE_CHECKING);
  return R_RTC_OK;
}

/* The connection that we dialed won't come up. */
static void
r_rtc_ice_tcp_connect_failed (RRtcIceTcpConn * conn)
{
  RRtcIceTransport * ice = conn->ice;

  r_ptr_array_remove_first (ice->tcpconns, conn);
  r_rtc_ice_schedule_redial (ice);
  r_rtc_ice_maybe_failed (ice);
}

static void
r_rtc_ice_tcp_connect_timeout (rpointer data, REvLoop * loop)
{
  RRtcIceTcpConn * conn = data;
  (void) loop;

  conn->timer.armed = FALSE;
  R_LOG_INFO ("RtcIceTransport %p TCP connect timed out", conn->ice);
  r_rtc_ice_tcp_connect_failed (conn);
}

/* Active side: the TCP connection to a passive remote completed. */
static void
r_rtc_ice_tcp_connected (rpointer data, REvTCP * evtcp, int status)
{
  RRtcIceTcpConn * conn = data;
  RRtcIceTransport * ice = conn->ice;
  RRtcIceCheckPair * pair;
  (void) evtcp;

  r_rtc_ice_timer_cancel (&conn->timer, ice->loop);
  if (status != 0) {
    R_LOG_INFO ("RtcIceTransport %p TCP connect failed (%d)", ice, status);
    r_rtc_ice_tcp_connect_failed (conn);
    return;
  }

  if (R_UNLIKELY (!r_rtc_ice_tcp_conn_start (conn))) {
    r_rtc_ice_maybe_failed (ice);
    return;
  }
  R_LOG_TRACE ("RtcIceTransport %p TCP connected", ice);

  if ((pair = r_rtc_ice_find_pair (ice, conn->local, conn->remote)) == NULL) {
    pair = r_rtc_ice_add_pair (ice, conn->local, NULL, conn, conn->remotecand);
    if (R_UNLIKELY (pair == NULL)) {
      r_rtc_ice_drop_conn (ice, conn);
      r_rtc_ice_maybe_failed (ice);
      return;
    }
  } else {
    /* Its earlier connection was dropped: check it again over this one. */
    pair->conn = conn;
    pair->state = R_RTC_ICE_CHECK_WAITING;
  }
  if (r_rtc_ice_is_reconnect (ice, pair))
    r_rtc_ice_transmit_check (ice, pair, TRUE);
  else
    r_rtc_ice_schedule_checks (ice);
}

/* The address that @local sends from, which its own one can be a mapping of. */
static RSocketAddress *
r_rtc_ice_base_addr (RRtcIceTransport * ice, RRtcIceCandidate * local)
{
  RSocketAddress * addr = r_hash_table_lookup (ice->bindAddrs, local);

  return addr != NULL ? addr : local->addr;
}

/* A connection has to be opened from the interface of the candidate (RFC 6544 7.1). An address
 * that isn't of this host has none, and then it is up to the system. */
static rboolean
r_rtc_ice_tcp_bind_active (RRtcIceTransport * ice, RRtcIceCandidate * local, REvTCP * tcp)
{
  RSocketAddress * addr;

  if (R_UNLIKELY ((addr = r_socket_address_copy (r_rtc_ice_base_addr (ice, local))) == NULL))
    return FALSE;
  r_socket_address_clear_port (addr);
  if (r_ev_tcp_bind (tcp, addr, FALSE) != R_SOCKET_OK)
    R_LOG_INFO ("RtcIceTransport %p can't dial from the address of a candidate", ice);
  r_socket_address_unref (addr);
  return TRUE;
}

/* Dial a passive remote from an active local candidate. FALSE when there is no
 * memory or socket for that; whether the peer answers shows later. */
static rboolean
r_rtc_ice_tcp_connect (RRtcIceTransport * ice, RRtcIceCandidate * local,
    RRtcIceCandidate * remote)
{
  REvTCP * tcp;
  RRtcIceTcpConn * conn;
  RSocketStatus st;

  if ((tcp = r_ev_tcp_new (r_socket_address_get_family (remote->addr), ice->loop)) == NULL)
    return FALSE;

  if ((conn = r_rtc_ice_tcp_conn_new (ice, tcp, local, remote,
          r_socket_address_ref (remote->addr))) == NULL)
    return FALSE;
  if (R_UNLIKELY (!r_rtc_ice_timer_init (&conn->timer, r_rtc_ice_tcp_connect_timeout, conn) ||
        !r_rtc_ice_tcp_bind_active (ice, local, tcp))) {
    r_ptr_array_remove_first (ice->tcpconns, conn);
    return FALSE;
  }
  /* An async connect reports WOULD_BLOCK; the result arrives via the cb. */
  st = r_ev_tcp_connect (tcp, remote->addr, r_rtc_ice_tcp_connected, conn, NULL);
  if (st != R_SOCKET_OK && st != R_SOCKET_WOULD_BLOCK) {
    r_ptr_array_remove_first (ice->tcpconns, conn);
    if (st == R_SOCKET_OOM)
      return FALSE;
    r_rtc_ice_maybe_failed (ice);
    return TRUE;
  }
  r_rtc_ice_timer_arm (&conn->timer, ice->loop, R_RTC_ICE_TCP_CONNECT);
  /* Dialing has begun: an active-only agent must leave NEW even though no
   * connection has completed yet. */
  r_rtc_ice_checking (ice);
  return TRUE;
}

static rboolean
r_rtc_ice_tcp_conn_exists (RRtcIceTransport * ice, RRtcIceCandidate * local,
    RSocketAddress * remote_addr)
{
  rsize i, c;

  for (i = 0, c = r_ptr_array_size (ice->tcpconns); i < c; i++) {
    RRtcIceTcpConn * conn = r_ptr_array_get (ice->tcpconns, i);
    if (conn->local == local && conn->remote != NULL &&
        r_rtc_ice_addr_is_equal (conn->remote, remote_addr))
      return TRUE;
  }
  return FALSE;
}

static void
r_rtc_ice_redial (rpointer data, REvLoop * loop)
{
  RRtcIceTransport * ice = data;
  (void) loop;

  ice->redial_timer.armed = FALSE;
  if (!r_rtc_ice_tcp_conn_exists (ice, ice->selected.local, ice->selected.remote->addr)) {
    r_rtc_ice_tcp_connect (ice, ice->selected.local, ice->selected.remote);
    r_rtc_ice_schedule_redial (ice);    /* if it failed right away */
  }
}

/* An active candidate dials again when the selected pair lost its connection,
 * or when an attempt to get it back failed; a passive one waits for the peer to
 * do that (RFC 6544 11.1). */
static void
r_rtc_ice_schedule_redial (RRtcIceTransport * ice)
{
  if (ice->state != R_RTC_ICE_STATE_DISCONNECTED || ice->redial_timer.armed ||
      r_rtc_ice_candidate_tcptype (ice->selected.local) != R_RTC_ICE_TCP_ACTIVE ||
      r_rtc_ice_tcp_conn_exists (ice, ice->selected.local, ice->selected.remote->addr))
    return;

  if (ice->redials == R_RTC_ICE_CHECK_MAX_SENDS) {
    R_LOG_INFO ("RtcIceTransport %p can't get its TCP connection back", ice);
    r_rtc_ice_timer_cancel (&ice->expiry_timer, ice->loop);
    r_rtc_ice_set_state (ice, R_RTC_ICE_STATE_FAILED);
    return;
  }

  /* Almost at once, and then backing off like the checks do. */
  r_rtc_ice_timer_arm (&ice->redial_timer, ice->loop,
      ice->redials == 0 ? R_RTC_ICE_TA : R_RTC_ICE_CHECK_RTO << MIN (ice->redials - 1, 3));
  ice->redials++;
}

/* An active local TCP candidate dials each passive remote TCP candidate that it
 * can be paired with; a passive local candidate waits to be dialed (see
 * on_accept). */
static rboolean
r_rtc_ice_tcp_start_candidate (RRtcIceTransport * ice, RRtcIceCandidate * local)
{
  rboolean ret = TRUE;
  rsize i, c;

  if (r_rtc_ice_candidate_tcptype (local) != R_RTC_ICE_TCP_ACTIVE)
    return TRUE;
  if (ice->loop == NULL || ice->rpwd == NULL || ice->rufrag == NULL || ice->revoked)
    return TRUE;

  for (i = 0, c = r_ptr_array_size (ice->remote); i < c; i++) {
    RRtcIceCandidate * remote = r_ptr_array_get (ice->remote, i);
    if (remote->proto == R_RTC_ICE_PROTO_TCP &&
        r_rtc_ice_candidate_tcptype (remote) == R_RTC_ICE_TCP_PASSIVE &&
        r_rtc_ice_can_pair (local, remote) &&
        !r_rtc_ice_tcp_conn_exists (ice, local, remote->addr))
      ret &= r_rtc_ice_tcp_connect (ice, local, remote);
  }

  return ret;
}

/* Gives @candidate, which is in the table, its socket. */
static RRtcError
r_rtc_ice_start_candidate (RRtcIceTransport * ice, RRtcIceCandidate * candidate)
{
  RSocketAddress * bind_addr = r_hash_table_lookup (ice->bindAddrs, candidate);

  if (candidate->proto == R_RTC_ICE_PROTO_UDP)
    return r_rtc_ice_transport_setup_udp (ice, candidate, bind_addr);

  /* A passive candidate listens; an active one only dials out, so it has
   * no socket of its own until it pairs with a passive remote. */
  if (r_rtc_ice_candidate_tcptype (candidate) == R_RTC_ICE_TCP_PASSIVE)
    return r_rtc_ice_transport_setup_tcp_passive (ice, candidate, bind_addr);
  return r_rtc_ice_tcp_start_candidate (ice, candidate) ? R_RTC_OK : R_RTC_OOM;
}

static void
_candidate_socket_start (rpointer key, rpointer value, rpointer user)
{
  RRtcIceTransport * ice = user;
  RRtcError ret;

  if (value == NULL && (ret = r_rtc_ice_start_candidate (ice, key)) != R_RTC_OK)
    R_LOG_WARNING ("RtcIceTransport %p can't use a local candidate (%d)", ice, ret);
}

RRtcError
r_rtc_ice_transport_start (RRtcIceTransport * ice, REvLoop * loop)
{
  if (R_UNLIKELY (loop == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (ice->loop != NULL)) return R_RTC_WRONG_STATE;
  if (R_UNLIKELY (ice->state == R_RTC_ICE_STATE_CLOSED)) return R_RTC_WRONG_STATE;

  ice->loop = r_ev_loop_ref (loop);

  /* FIXME: Start gathering! */
  R_LOG_TRACE ("RtcIceTransport %p start", ice);
  r_hash_table_foreach (ice->candidateSockets, _candidate_socket_start, ice);
  return R_RTC_OK;
}

static void
_candidate_socket_close (rpointer key, rpointer value, rpointer user)
{
  RRtcIceCandidate * candidate = key;
  RRtcIceTransport * ice = user;

  if (value == NULL)
    return;

  if (candidate->proto == R_RTC_ICE_PROTO_UDP)
    r_ev_udp_recv_stop (value);
  else
    r_ev_tcp_abort (value, NULL, NULL, NULL);   /* a listener: its port is free at once */
  r_rtc_ice_set_socket (ice, candidate, NULL);
}

RRtcError
r_rtc_ice_transport_close (RRtcIceTransport * ice)
{
  RRtcEventCb closing = ice->close;
  rsize i, c;

  /* Whoever is on top may have something left to send, and closes the transport then. */
  if (closing != NULL) {
    ice->close = NULL;
    r_rtc_ice_transport_ref (ice);
    closing (ice->data, ice);
    r_rtc_ice_transport_unref (ice);
    return R_RTC_OK;
  }

  /* Release the allocations (Refresh LIFETIME=0) while their base sockets and
   * credentials are still live, before the sockets are torn down. */
  for (i = 0, c = r_ptr_array_size (ice->allocs); i < c; i++)
    r_rtc_ice_turn_send_refresh (r_ptr_array_get (ice->allocs, i), 0);

  /* Drop everything that borrows a socket before the sockets go: a timer left
   * running, or a packet sent later, would use a freed one. */
  r_rtc_ice_timer_cancel (&ice->ta_timer, ice->loop);
  r_rtc_ice_timer_cancel (&ice->redial_timer, ice->loop);
  r_rtc_ice_timer_cancel (&ice->state_timer, ice->loop);
  r_rtc_ice_consent_stop (ice);
  r_ptr_array_clear (ice->checks);
  r_ptr_array_clear (ice->srflx);
  r_ptr_array_clear (ice->turn);
  r_ptr_array_clear (ice->allocs);
  if (ice->selected_conn != NULL)
    r_rtc_ice_tcp_conn_linger (ice->selected_conn);
  r_ptr_array_clear (ice->tcpconns);
  ice->selected_conn = NULL;
  ice->selected_alloc = NULL;

  r_hash_table_foreach (ice->candidateSockets, _candidate_socket_close, ice);
  ice->send = NULL;
  ice->state = R_RTC_ICE_STATE_CLOSED;

  return R_RTC_OK;
}

RRtcError
r_rtc_ice_transport_send_fake (rpointer rtc, RBuffer * buf)
{
  RRtcIceTransport * ice = rtc;

  if (ice->related != NULL && ice->related->state != R_RTC_ICE_STATE_CLOSED) {
    r_rtc_ice_deliver (ice->related, buf);
    return R_RTC_OK;
  }
  return R_RTC_WRONG_STATE;
}

static RRtcError
r_rtc_ice_set_bind_address (RRtcIceTransport * ice, RRtcIceCandidate * candidate,
    const RSocketAddress * bind_addr)
{
  RSocketAddress * addr;

  if (R_UNLIKELY ((addr = r_socket_address_copy (bind_addr)) == NULL))
    return R_RTC_OOM;
  if (R_UNLIKELY (r_hash_table_insert (ice->bindAddrs,
          r_rtc_ice_candidate_ref (candidate), addr) != R_HASH_TABLE_OK)) {
    r_rtc_ice_candidate_unref (candidate);
    r_socket_address_unref (addr);
    return R_RTC_OOM;
  }

  return R_RTC_OK;
}

static RRtcError
r_rtc_ice_add_host_candidate (RRtcIceTransport * ice,
    RRtcIceCandidate * candidate, RSocketAddress * bind_addr)
{
  RRtcError ret = R_RTC_OK;

  if (R_UNLIKELY (ice->send == r_rtc_ice_transport_send_fake)) return R_RTC_WRONG_STATE;
  if (R_UNLIKELY (ice->state == R_RTC_ICE_STATE_CLOSED)) return R_RTC_WRONG_STATE;
  if (R_UNLIKELY (candidate == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (candidate->type != R_RTC_ICE_CANDIDATE_HOST))
    return R_RTC_INVALID_TYPE;
  if (R_UNLIKELY (candidate->proto != R_RTC_ICE_PROTO_UDP &&
        candidate->proto != R_RTC_ICE_PROTO_TCP))
    return R_RTC_INVALID_TYPE;
  if (R_UNLIKELY (r_hash_table_contains (ice->candidateSockets, candidate) == R_HASH_TABLE_OK))
    return R_RTC_ALREADY_FOUND;

  if (R_UNLIKELY (!r_rtc_ice_set_socket (ice, candidate, NULL)))
    return R_RTC_OOM;
  if (bind_addr != NULL)
    ret = r_rtc_ice_set_bind_address (ice, candidate, bind_addr);
  if (ret == R_RTC_OK && ice->loop != NULL)
    ret = r_rtc_ice_start_candidate (ice, candidate);

  if (R_UNLIKELY (ret != R_RTC_OK)) {
    r_hash_table_remove (ice->bindAddrs, candidate);
    r_hash_table_remove (ice->candidateSockets, candidate);
  }
  return ret;
}

RRtcError
r_rtc_ice_transport_add_local_host_candidate (RRtcIceTransport * ice,
    RRtcIceCandidate * candidate)
{
  return r_rtc_ice_add_host_candidate (ice, candidate, NULL);
}

RRtcError
r_rtc_ice_transport_add_local_host_candidate_mapped (RRtcIceTransport * ice,
    RRtcIceCandidate * candidate, RSocketAddress * bind_addr)
{
  if (R_UNLIKELY (bind_addr == NULL)) return R_RTC_INVAL;
  return r_rtc_ice_add_host_candidate (ice, candidate, bind_addr);
}

/* Host candidate priority, RFC 8445 5.1.2.1: type preference 126, local
 * preference 65535, and the component in the low octet. */
static ruint64
r_rtc_ice_host_priority (RRtcIceComponent component)
{
  ruint comp = component != R_RTC_ICE_COMPONENT_UNKNOWN ? component : 1;

  return ((ruint64) 126 << 24) | ((ruint64) 65535 << 8) | (256 - comp);
}

RRtcError
r_rtc_ice_transport_gather_host_candidates (RRtcIceTransport * ice,
    RRtcIceInterfaceFilter filter, rpointer user)
{
  RPtrArray * ifaces;
  RRtcError ret = R_RTC_OK;
  rsize i, c;

  if (R_UNLIKELY (ice == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (ice->send == r_rtc_ice_transport_send_fake)) return R_RTC_WRONG_STATE;
  if (R_UNLIKELY (ice->state == R_RTC_ICE_STATE_CLOSED)) return R_RTC_WRONG_STATE;

  if (R_UNLIKELY ((ifaces = r_net_query_interfaces ()) == NULL))
    return R_RTC_OOM;
  for (i = 0, c = r_ptr_array_size (ifaces); i < c; i++) {
    RNetInterface * iface = r_ptr_array_get (ifaces, i);
    rsize j, n;

    for (j = 0, n = r_ptr_array_size (iface->addrs); j < n; j++) {
      RNetInterfaceAddr * ia = r_ptr_array_get (iface->addrs, j);
      RRtcIceCandidate * cand = NULL;
      rchar * foundation;

      if (filter != NULL) {
        if (!filter (iface, ia->addr, user))
          continue;
      } else if (!(iface->flags & R_NET_IFACE_UP) ||
          (iface->flags & R_NET_IFACE_LOOPBACK)) {
        continue;
      }

      if ((foundation = r_strprintf ("%"RSIZE_FMT"-%"RSIZE_FMT, i, j)) != NULL) {
        cand = r_rtc_ice_candidate_new_full (foundation, -1,
            r_rtc_ice_host_priority (ice->component), ice->component,
            R_RTC_ICE_PROTO_UDP, ia->addr, R_RTC_ICE_CANDIDATE_HOST);
        r_free (foundation);
      }
      if (cand != NULL) {
        r_rtc_ice_transport_add_local_host_candidate (ice, cand);
        r_rtc_ice_candidate_unref (cand);
      } else {
        ret = R_RTC_OOM;
      }
    }
  }
  r_ptr_array_unref (ifaces);

  return ret;
}

RRtcError
r_rtc_ice_transport_set_on_local_candidate (RRtcIceTransport * ice,
    RRtcIceCandidateCb cb, rpointer data)
{
  if (R_UNLIKELY (ice == NULL)) return R_RTC_INVAL;

  ice->on_candidate = cb;
  ice->on_candidate_data = data;
  return R_RTC_OK;
}

typedef struct {
  RRtcIceTransport * ice;
  RSocketAddress * server;
  RRtcError ret;
} RRtcIceSrflxGather;

static void
r_rtc_ice_gather_srflx_cb (rpointer key, rpointer value, rpointer user)
{
  RRtcIceCandidate * base = key;
  REvUDP * udp = value;
  RRtcIceSrflxGather * ctx = user;
  RRtcIceSrflxReq * req;

  /* srflx over UDP only; a TCP entry's socket is a listener. */
  if (udp == NULL || base->proto != R_RTC_ICE_PROTO_UDP)
    return;

  if (R_UNLIKELY ((req = r_mem_new0 (RRtcIceSrflxReq)) == NULL)) {
    ctx->ret = R_RTC_OOM;
    return;
  }
  req->ice = ctx->ice;
  req->base = r_rtc_ice_candidate_ref (base);
  req->udp = udp;
  req->server = r_socket_address_ref (ctx->server);
  if (R_UNLIKELY (!r_rtc_ice_timer_init (&req->timer, r_rtc_ice_srflx_timeout, req))) {
    r_rtc_ice_srflx_req_free (req);
    ctx->ret = R_RTC_OOM;
  } else if (r_rtc_array_take (ctx->ice->srflx, req, r_rtc_ice_srflx_req_free) != R_RTC_OK) {
    ctx->ret = R_RTC_OOM;
  } else {
    r_rtc_ice_srflx_transmit (req, TRUE);
  }
}

RRtcError
r_rtc_ice_transport_gather_srflx_candidates (RRtcIceTransport * ice,
    RSocketAddress * stun_server)
{
  RRtcIceSrflxGather ctx;

  if (R_UNLIKELY (ice == NULL || stun_server == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (ice->send == r_rtc_ice_transport_send_fake)) return R_RTC_WRONG_STATE;
  if (R_UNLIKELY (ice->state == R_RTC_ICE_STATE_CLOSED)) return R_RTC_WRONG_STATE;
  if (R_UNLIKELY (ice->loop == NULL)) return R_RTC_WRONG_STATE;

  ctx.ice = ice;
  ctx.server = stun_server;
  ctx.ret = R_RTC_OK;
  r_hash_table_foreach (ice->candidateSockets, r_rtc_ice_gather_srflx_cb, &ctx);
  return ctx.ret;
}

typedef struct {
  RRtcIceTransport * ice;
  RSocketAddress * server;
  const rchar * username;
  const rchar * password;
  RRtcError ret;
} RRtcIceRelayGather;

static void
r_rtc_ice_gather_relay_cb (rpointer key, rpointer value, rpointer user)
{
  RRtcIceCandidate * base = key;
  REvUDP * udp = value;
  RRtcIceRelayGather * ctx = user;
  RRtcIceTurnReq * req;

  if (udp == NULL || base->proto != R_RTC_ICE_PROTO_UDP)
    return;

  if (R_UNLIKELY ((req = r_mem_new0 (RRtcIceTurnReq)) == NULL)) {
    ctx->ret = R_RTC_OOM;
    return;
  }
  req->ice = ctx->ice;
  req->base = r_rtc_ice_candidate_ref (base);
  req->udp = udp;
  req->server = r_socket_address_ref (ctx->server);
  req->username = r_strdup (ctx->username);
  req->password = r_strdup (ctx->password);
  if (R_UNLIKELY (!r_rtc_ice_timer_init (&req->timer, r_rtc_ice_turn_timeout, req) ||
        req->username == NULL || req->password == NULL)) {
    r_rtc_ice_turn_req_free (req);
    ctx->ret = R_RTC_OOM;
  } else if (r_rtc_array_take (ctx->ice->turn, req, r_rtc_ice_turn_req_free) != R_RTC_OK) {
    ctx->ret = R_RTC_OOM;
  } else {
    r_rtc_ice_turn_transmit (req, TRUE);
  }
}

RRtcError
r_rtc_ice_transport_gather_relay_candidates (RRtcIceTransport * ice,
    RSocketAddress * turn_server, const rchar * username, const rchar * password)
{
  RRtcIceRelayGather ctx;

  if (R_UNLIKELY (ice == NULL || turn_server == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (username == NULL || password == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (ice->send == r_rtc_ice_transport_send_fake)) return R_RTC_WRONG_STATE;
  if (R_UNLIKELY (ice->state == R_RTC_ICE_STATE_CLOSED)) return R_RTC_WRONG_STATE;
  if (R_UNLIKELY (ice->loop == NULL)) return R_RTC_WRONG_STATE;

  ctx.ice = ice;
  ctx.server = turn_server;
  ctx.username = username;
  ctx.password = password;
  ctx.ret = R_RTC_OK;
  r_hash_table_foreach (ice->candidateSockets, r_rtc_ice_gather_relay_cb, &ctx);
  return ctx.ret;
}

RRtcIceState
r_rtc_ice_transport_get_state (const RRtcIceTransport * ice)
{
  return ice->state;
}

RRtcError
r_rtc_ice_transport_set_on_state_change (RRtcIceTransport * ice,
    RRtcIceStateCb cb, rpointer data)
{
  if (R_UNLIKELY (ice == NULL)) return R_RTC_INVAL;

  ice->on_state = cb;
  ice->on_state_data = data;
  ice->told_state = ice->state;
  return R_RTC_OK;
}

static void
r_rtc_ice_first_socket_cb (rpointer key, rpointer value, rpointer user)
{
  RRtcIceCandidate ** out = user;

  if (out[0] == NULL && value != NULL)
    out[0] = key;
}

RSocketAddress *
r_rtc_ice_transport_get_local_address (const RRtcIceTransport * ice)
{
  RRtcIceCandidate * cand = NULL;
  RSocketAddress * addr;
  rpointer sock;

  if (R_UNLIKELY (ice == NULL)) return NULL;

  r_hash_table_foreach (ice->candidateSockets, r_rtc_ice_first_socket_cb, &cand);
  if (cand == NULL || (sock = r_hash_table_lookup (ice->candidateSockets, cand)) == NULL)
    return NULL;

  /* Both accessors return a newly-owned address (getsockname); hand it
   * straight back rather than copying and leaking the original. */
  addr = cand->proto == R_RTC_ICE_PROTO_TCP ?
      r_ev_tcp_get_local_address (sock) : r_ev_udp_get_local_address (sock);
  return addr;
}

RRtcError
r_rtc_ice_transport_set_role (RRtcIceTransport * ice, RRtcIceRole role)
{
  if (R_UNLIKELY (ice == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (ice->send == r_rtc_ice_transport_send_fake)) return R_RTC_WRONG_STATE;

  ice->role = role;
  return R_RTC_OK;
}

RRtcIceRole
r_rtc_ice_transport_get_role (const RRtcIceTransport * ice)
{
  return ice->role;
}

typedef struct {
  RRtcIceTransport * ice;
  RRtcIceCandidate * remote;
  RRtcError ret;
} RRtcIcePairRemote;

static void
r_rtc_ice_start_active_cb (rpointer key, rpointer value, rpointer user)
{
  RRtcIceCandidate * local = key;
  RRtcIcePairRemote * ctx = user;
  (void) value;

  if (local->proto == R_RTC_ICE_PROTO_TCP &&
      R_UNLIKELY (!r_rtc_ice_tcp_start_candidate (ctx->ice, local)))
    ctx->ret = R_RTC_OOM;
}

RRtcError
r_rtc_ice_transport_set_remote_credentials (RRtcIceTransport * ice,
    const rchar * ufrag, rssize usize, const rchar * pwd, rssize psize)
{
  RRtcIcePairRemote ctx = { ice, NULL, R_RTC_OK };
  RStrReplace strs[2];

  if (R_UNLIKELY (ice == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (ufrag == NULL || pwd == NULL)) return R_RTC_INVAL;

  strs[0].dst = &ice->rufrag; strs[0].src = ufrag; strs[0].size = usize;
  strs[1].dst = &ice->rpwd;   strs[1].src = pwd;   strs[1].size = psize;
  if (R_UNLIKELY (!r_str_replace_all (strs, R_N_ELEMENTS (strs))))
    return R_RTC_OOM;

  /* For the candidates that came first. */
  r_rtc_ice_schedule_checks (ice);
  if (ice->state != R_RTC_ICE_STATE_CLOSED)
    r_hash_table_foreach (ice->candidateSockets, r_rtc_ice_start_active_cb, &ctx);
  return ctx.ret;
}

static void
r_rtc_ice_pair_new_remote_cb (rpointer key, rpointer value, rpointer user)
{
  RRtcIceCandidate * local = key;
  REvUDP * udp = value;
  RRtcIcePairRemote * ctx = user;

  /* Active TCP locals dial passive remotes; handled separately. */
  if (local->proto == R_RTC_ICE_PROTO_TCP) {
    if (R_UNLIKELY (!r_rtc_ice_tcp_start_candidate (ctx->ice, local)))
      ctx->ret = R_RTC_OOM;
    return;
  }
  if (udp == NULL || ctx->remote->proto != R_RTC_ICE_PROTO_UDP ||
      !r_rtc_ice_can_pair (local, ctx->remote))
    return;
  if (r_rtc_ice_find_pair (ctx->ice, local, ctx->remote->addr) != NULL)
    return;
  if (r_rtc_ice_add_pair (ctx->ice, local, udp, NULL, ctx->remote) != NULL)
    r_rtc_ice_schedule_checks (ctx->ice);
  else
    ctx->ret = R_RTC_OOM;
}

RRtcError
r_rtc_ice_transport_add_remote_candidate (RRtcIceTransport * ice,
    RRtcIceCandidate * candidate)
{
  RRtcIcePairRemote ctx;

  if (R_UNLIKELY (ice == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (candidate == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (ice->send == r_rtc_ice_transport_send_fake)) return R_RTC_WRONG_STATE;
  if (R_UNLIKELY (ice->state == R_RTC_ICE_STATE_CLOSED)) return R_RTC_WRONG_STATE;
  if (R_UNLIKELY (candidate->proto != R_RTC_ICE_PROTO_UDP &&
        candidate->proto != R_RTC_ICE_PROTO_TCP))
    return R_RTC_INVALID_TYPE;

  /* It is there already when the pairs that there was no memory for are tried again. */
  if (r_ptr_array_find (ice->remote, candidate) == R_PTR_ARRAY_INVALID_IDX &&
      r_rtc_array_take (ice->remote, r_rtc_ice_candidate_ref (candidate),
          r_rtc_ice_candidate_unref) != R_RTC_OK)
    return R_RTC_OOM;

  /* Pair the new remote with every local candidate: UDP locals form a
   * pair per socket; active TCP locals dial a passive TCP remote. */
  ctx.ice = ice;
  ctx.remote = candidate;
  ctx.ret = R_RTC_OK;
  r_hash_table_foreach (ice->candidateSockets, r_rtc_ice_pair_new_remote_cb, &ctx);

  /* ...and with every relay allocation's local candidate. */
  {
    rsize i, c;
    for (i = 0, c = r_ptr_array_size (ice->allocs); i < c; i++) {
      if (R_UNLIKELY (!r_rtc_ice_alloc_add_pair (r_ptr_array_get (ice->allocs, i), candidate)))
        ctx.ret = R_RTC_OOM;
    }
  }

  return ctx.ret;
}

RRtcError
r_rtc_ice_transport_create_fake_pair (RRtcIceTransport ** a, RRtcIceTransport ** b)
{
  RPrng * prng;

  if (R_UNLIKELY (a == NULL)) return R_RTC_INVAL;
  if (R_UNLIKELY (b == NULL)) return R_RTC_INVAL;

  if ((prng = r_prng_new_crypto ()) == NULL)
    return R_RTC_OOM;
  *a = r_rtc_ice_transport_new (prng, NULL, 0, NULL, 0);
  *b = r_rtc_ice_transport_new (prng, NULL, 0, NULL, 0);
  r_prng_unref (prng);
  if (R_UNLIKELY (*a == NULL || *b == NULL)) {
    if (*a != NULL)
      r_rtc_ice_transport_unref (*a);
    if (*b != NULL)
      r_rtc_ice_transport_unref (*b);
    *a = *b = NULL;
    return R_RTC_OOM;
  }
  (*a)->related = *b;
  (*b)->related = *a;
  (*a)->send = r_rtc_ice_transport_send_fake;
  (*b)->send = r_rtc_ice_transport_send_fake;

  return R_RTC_OK;
}

