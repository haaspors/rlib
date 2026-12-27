/* RLIB - Convenience library for useful things
 * Copyright (C) 2017  Haakon Sporsheim <haakon.sporsheim@gmail.com>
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
#ifndef __R_RTC_PRIV_H__
#define __R_RTC_PRIV_H__

#if !defined(RLIB_COMPILATION)
#error "rrtc-private.h should only be used internally in rlib!"
#endif

#include <rlib/rtc/rrtctypes.h>
#include <rlib/rtc/rrtcicecandidate.h>
#include <rlib/rtc/rrtcicetransport.h>
#include <rlib/rtc/rrtccryptotransport.h>
#include <rlib/rtc/rrtcrtplistener.h>
#include <rlib/rtc/rrtcrtpreceiver.h>
#include <rlib/rtc/rrtcrtpsender.h>
#include <rlib/rtc/rrtcrtptransceiver.h>
#include <rlib/rtc/rrtcsession.h>

#include <rlib/ev/revudp.h>
#include <rlib/net/rtlsserver.h>
#include <rlib/net/rtlsclient.h>
#include <rlib/net/rsrtp.h>
#include <rlib/net/proto/rstun.h>

#include <rlib/data/rhashtable.h>
#include <rlib/data/rptrarray.h>
#include <rlib/data/rqueue.h>

#include <rlib/rlog.h>

R_BEGIN_DECLS


R_LOG_CATEGORY_DEFINE_EXTERN (rtccat);
#define R_LOG_CAT_DEFAULT &rtccat


/* Takes the data, also when there is no memory to keep it. */
static inline RRtcError
r_rtc_array_take (RPtrArray * array, rpointer data, RDestroyNotify notify)
{
  if (R_UNLIKELY (r_ptr_array_add (array, data, notify) == R_PTR_ARRAY_INVALID_IDX)) {
    notify (data);
    return R_RTC_OOM;
  }

  return R_RTC_OK;
}

typedef RRtcError (*RRtcBufferSend) (rpointer rtc, RBuffer * buf);
typedef RRtcError (*RRtcStart) (rpointer rtc, REvLoop * loop);

struct RRtcSession {
  RRef ref;
  rchar * id;

  rpointer data;
  RDestroyNotify notify;

  RPrng * prng;

  RPtrArray * transceivers;
  /* FIXME: Move to TransportController */
  RPtrArray * crypto;
  RPtrArray * ice;
};


struct RRtcRtpTransceiver {
  RRef ref;

  RRtcRtpReceiver * recv;
  RRtcRtpSender * send;

  rchar id[24 + 1];
};

R_API_HIDDEN RRtcRtpTransceiver * r_rtc_rtp_transceiver_new (RPrng * prng) R_ATTR_MALLOC;


struct RRtcRtpReceiver {
  RRef ref;
  rchar * mid;

  RRtcRtpReceiverCallbacks cbs;
  rpointer data;
  RDestroyNotify notify;
  rboolean told_ready, told_close;

  RRtcRtpParameters * params;
  RRtcCryptoTransport * rtp;
  RRtcCryptoTransport * rtcp;

  /*REvLoop * loop;*/
  rchar id[24 + 1];
};

R_API_HIDDEN RRtcRtpReceiver * r_rtc_rtp_receiver_new (RPrng * prng,
    const rchar * mid, rssize size,
    const RRtcRtpReceiverCallbacks * cbs, rpointer data, RDestroyNotify notify,
    RRtcCryptoTransport * rtp, RRtcCryptoTransport * rtcp) R_ATTR_MALLOC;
/* For either transport: only the last one that connects counts, and the first that closes. */
R_API_HIDDEN void r_rtc_rtp_receiver_notify_ready (RRtcRtpReceiver * r);
R_API_HIDDEN void r_rtc_rtp_receiver_notify_close (RRtcRtpReceiver * r);


struct RRtcRtpSender {
  RRef ref;
  rchar * mid;

  RRtcRtpSenderCallbacks cbs;
  rpointer data;
  RDestroyNotify notify;
  rboolean told_ready, told_close;

  RRtcRtpParameters * params;
  RRtcCryptoTransport * rtp;
  RRtcCryptoTransport * rtcp;

  /*REvLoop * loop;*/
  rchar id[24 + 1];
};

R_API_HIDDEN RRtcRtpSender * r_rtc_rtp_sender_new (RPrng * prng,
    const rchar * mid, rssize size,
    const RRtcRtpSenderCallbacks * cbs, rpointer data, RDestroyNotify notify,
    RRtcCryptoTransport * rtp, RRtcCryptoTransport * rtcp) R_ATTR_MALLOC;
R_API_HIDDEN void r_rtc_rtp_sender_notify_ready (RRtcRtpSender * s);
R_API_HIDDEN void r_rtc_rtp_sender_notify_close (RRtcRtpSender * s);

struct RRtcRtpListener {
  RRef ref;

  RPtrArray * recv;
  RPtrArray * send;

  RHashTable * recv_ssrcmap;
  RHashTable * recv_extmap;   /* MID string -> receiver (bundled demux) */
  RHashTable * recv_ridmap;   /* RID string -> receiver (simulcast demux) */
  RHashTable * recv_ptmap;
  RHashTable * send_ssrcmap;

  ruint16 recv_mid_ext_id;    /* negotiated RFC 8285 id of the MID ext */
  ruint16 recv_rid_ext_id;    /* ... of the rtp-stream-id (RID) ext */
  ruint16 recv_rrid_ext_id;   /* ... of the repaired-rtp-stream-id ext */
};

R_API_HIDDEN RRtcRtpListener * r_rtc_rtp_listener_new (void) R_ATTR_MALLOC;
R_API_HIDDEN RRtcError r_rtc_rtp_listener_handle_rtp (RRtcRtpListener * l,
    RBuffer * buf, RRtcCryptoTransport * t);
R_API_HIDDEN RRtcError r_rtc_rtp_listener_handle_rtcp (RRtcRtpListener * l,
    RBuffer * buf, RRtcCryptoTransport * t);
R_API_HIDDEN void r_rtc_rtp_listener_notify_ready (RRtcRtpListener * l);
R_API_HIDDEN void r_rtc_rtp_listener_notify_close (RRtcRtpListener * l);


/* RFC 8122 section 5: MD2 and MD5 must not be used. What is left goes from the weakest up. */
#define r_rtc_dtls_is_fingerprint_md(md)                                      \
  ((md) >= R_MSG_DIGEST_TYPE_SHA1 && (md) <= R_MSG_DIGEST_TYPE_SHA512)

struct RRtcCryptoTransport {
  RRef ref;

  RRtcRtpListener * listener;
  REvLoop * loop;
  RRtcIceTransport * ice;
  RRtcBufferSend send;
  RRtcStart start;
  RFunc connected;              /* do what had to wait for ICE to have a path, or NULL */
  RFunc stop;                   /* end what it takes to protect it, or NULL */
  RRtcCryptoState state;

  RRtcBufferCb packet;          /* raw datagram delivery, or NULL for RTP demux */
  rpointer packet_data;
  RDestroyNotify packet_notify;
};

typedef struct  {
  RRtcCryptoTransport crypto;

  RSRTPCtx * srtp;
  RRtcCryptoRole role;
  union {
    RTLSServer * srv;
    RTLSClient * cli;
  } dtls;
  rboolean started;
  RQueue early;                 /* what came for the server before it could answer */
  RRtcCryptoState result;       /* what the handshake came to, or NEW until it's done */
  RPrng * prng;

  RMsgDigestType md;
  ruint8 * fingerprints;        /* one after the other, of what the peer's certificate can be */
  rsize fpcount;
} RRtcDtlsTransport;

/* FALSE when out of memory, and then @ice isn't touched. */
R_API_HIDDEN rboolean r_rtc_crypto_transport_init (rpointer rtc, RRtcIceTransport * ice,
    RRtcStart start, RRtcBufferCb recv, RRtcBufferSend send);
R_API_HIDDEN void r_rtc_crypto_transport_clear (RRtcCryptoTransport * crypto);
/* It is connected from now on. */
R_API_HIDDEN void r_rtc_crypto_transport_ready (RRtcCryptoTransport * crypto);
/* Closes it, and has @state say why. */
R_API_HIDDEN void r_rtc_crypto_transport_end (RRtcCryptoTransport * crypto, RRtcCryptoState state);
#define r_rtc_crypto_transport_has_ended(t) ((t)->state >= R_RTC_CRYPTO_STATE_CLOSED)
/* Not an error if they are started, as there can be several to use them. They can be the same. */
R_API_HIDDEN RRtcError r_rtc_crypto_transports_ensure_started (RRtcCryptoTransport * rtp,
    RRtcCryptoTransport * rtcp, REvLoop * loop);
R_API_HIDDEN RRtcCryptoTransport * r_rtc_crypto_transport_new_raw (
    RRtcIceTransport * ice);
R_API_HIDDEN RRtcCryptoTransport * r_rtc_crypto_transport_new_dtls (
    RRtcIceTransport * ice, RPrng * prng,
    RRtcCryptoRole role, RCryptoCert * cert, RCryptoKey * privkey) R_ATTR_MALLOC;
#define r_rtc_crypto_transport_add_receiver(t, r) \
  r_rtc_rtp_listener_add_receiver ((t)->listener, r)
#define r_rtc_crypto_transport_add_sender(t, s) \
  r_rtc_rtp_listener_add_sender ((t)->listener, s)
#define r_rtc_crypto_transport_remove_receiver(t, r) \
  r_rtc_rtp_listener_remove_receiver ((t)->listener, r)
#define r_rtc_crypto_transport_remove_sender(t, s) \
  r_rtc_rtp_listener_remove_sender ((t)->listener, s)
#define r_rtc_crypto_transport_update_receiver(t, r, p) \
  r_rtc_rtp_listener_update_receiver ((t)->listener, r, p)
#define r_rtc_crypto_transport_update_sender(t, s, p) \
  r_rtc_rtp_listener_update_sender ((t)->listener, s, p)


struct RRtcIceCandidate {
  RRef ref;

  rchar * foundation;

  RRtcIceComponent component;
  RRtcIceProtocol proto;
  ruint64 pri;
  RSocketAddress * addr;
  RRtcIceCandidateType type;

  RSocketAddress * raddr;

  RPtrArray extensions;
};

/* Sets @oom when that is why there is no candidate, and leaves it as it was when @value isn't
 * a valid one. */
R_API_HIDDEN RRtcIceCandidate * r_rtc_ice_candidate_new_from_sdp_attrib_value_full (
    const rchar * value, rssize size, rboolean * oom) R_ATTR_MALLOC;

/* Has its entry from the start, so that arming it needs no memory. */
typedef struct {
  RClockEntry * entry;
  rboolean armed;
} RRtcIceTimer;

/* As many as are sent in the time that it takes for the consent to expire. */
#define R_RTC_ICE_CONSENT_REQUESTS  8

struct RRtcIceTransport {
  RRef ref;

  RRtcEventCb     ready;
  RRtcEventCb     close;  /* instead of the transport, which it has to close */
  RRtcBufferCb    packet;
  RRtcBufferSend  send;

  rpointer data;
  RDestroyNotify notify;

  REvLoop * loop;
  RPrng * prng;           /* transaction ids and the tiebreaker */

  rchar * ufrag;
  rchar * pwd;
  rchar * rufrag;         /* remote ICE ufrag (from the peer's SDP) */
  rchar * rpwd;           /* remote ICE pwd, keys outbound check integrity */
  ruint64 tiebreaker;     /* ICE-CONTROLLING / ICE-CONTROLLED tiebreaker */

  RRtcIceComponent component;
  RRtcIceRole role;
  RRtcIceState state;
  RRtcIceCandidatePair selected;
  RHashTable * candidateSockets;
  RHashTable * bindAddrs; /* candidate -> local bind address (NAT 1:1) */
  RPtrArray * remote;     /* remote RRtcIceCandidate * */
  RPtrArray * checks;     /* candidate-pair checks (RRtcIceCheckPair *) */
  RPtrArray * srflx;      /* pending srflx STUN requests (RRtcIceSrflxReq *) */
  RPtrArray * turn;       /* pending TURN Allocate requests (RRtcIceTurnReq *) */
  RPtrArray * allocs;     /* live TURN allocations (RRtcIceTurnAlloc *) */
  RPtrArray * tcpconns;   /* TCP connections (RRtcIceTcpConn *), the oldest first */
  rpointer selected_conn; /* selected pair's TCP connection, or NULL */
  rpointer selected_alloc;/* selected pair's TURN allocation, or NULL */
  RRtcIceTimer ta_timer;  /* Ta-paced connectivity-check scheduler */
  RRtcIceTimer redial_timer; /* next attempt to get selected_conn back */
  ruint redials;          /* attempts since the peer has given its consent last */
  RRtcIceTimer consent_timer; /* next request for the consent of the peer */
  RRtcIceTimer expiry_timer; /* until the consent that we have expires */
  ruint8 consent_tids[R_RTC_ICE_CONSENT_REQUESTS][R_STUN_TRANSACTION_ID_SIZE];
  RRtcIceRole consent_roles[R_RTC_ICE_CONSENT_REQUESTS]; /* what each of them claimed */
  ruint consent_next;     /* the index in there for the next one */
  ruint consent_open;     /* a bit for each that hasn't had its response */
  rboolean nominated;     /* a pair has been selected + ready fired */
  rboolean revoked;       /* the peer has taken back its consent to be sent to */

  RRtcIceCandidateCb on_candidate; /* fired for each gathered srflx candidate */
  rpointer on_candidate_data;
  RRtcIceStateCb on_state;
  rpointer on_state_data;
  RRtcIceState told_state;
  RRtcIceTimer state_timer; /* armed when on_state is to be called */
  RRtcIceTransport * related; /* the other one of a fake pair, until that is freed */
};

R_API_HIDDEN RRtcIceTransport * r_rtc_ice_transport_new (RPrng * prng,
    const rchar * ufrag, rssize usize, const rchar * pwd, rssize psize) R_ATTR_MALLOC;

R_API_HIDDEN RRtcError r_rtc_ice_transport_send (RRtcIceTransport * ice, RBuffer * buf);
/* So that the ready callback has been, if there was one. A fake pair never calls it. */
#define r_rtc_ice_transport_is_connected(ice) ((ice)->nominated || (ice)->send != NULL)
/* It was connected, and doesn't try to be again. */
#define r_rtc_ice_transport_is_lost(ice) ((ice)->nominated && (ice)->state == R_RTC_ICE_STATE_FAILED)
#define r_rtc_ice_transport_clear_cb(ice) r_rtc_ice_transport_set_cb (ice, NULL, NULL, NULL, NULL, NULL)
static inline void
r_rtc_ice_transport_set_cb (RRtcIceTransport * ice,
    RRtcEventCb ready, RRtcEventCb close, RRtcBufferCb packet,
    rpointer data, RDestroyNotify notify)
{
  if (ice->notify != NULL)
    ice->notify (ice->data);
  ice->ready = ready;
  ice->close = close;
  ice->packet = packet;
  ice->data = data;
  ice->notify = notify;
}

R_END_DECLS

#endif /* __R_PRNG_PRIV_H__ */


