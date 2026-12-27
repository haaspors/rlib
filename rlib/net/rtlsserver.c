/* RLIB - Convenience library for useful things
 * Copyright (C) 2016-2017 Haakon Sporsheim <haakon.sporsheim@gmail.com>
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
#include "../crypto/rcrypto-private.h"
#include <rlib/net/rtlsserver.h>
#include "rtlssessiontickets-private.h"
#include "proto/rtls-private.h"
#include <rlib/net/proto/rtls13.h>

#include <rlib/crypto/rx509.h>
#include <rlib/crypto/rrsa.h>

#include <rlib/data/rqueue.h>

#include <rlib/rmem.h>
#include <rlib/rstr.h>
#include <rlib/rtime.h>

typedef enum {
  R_TLS_SERVER_INITIAL = 0,
  R_TLS_SERVER_HELLO,
  R_TLS_SERVER_CERTIFICATE,
  R_TLS_SERVER_KEY_EXCHANGE,
  R_TLS_SERVER_CERTIFICATE_VERIFY,
  R_TLS_SERVER_CHANGE_CIPHER,
  R_TLS_SERVER_FINISHED,
  R_TLS_SERVER_APPDATA,
  R_TLS_SERVER_CLOSED,
  R_TLS_SERVER_ERROR,
} RTLSServerState;

typedef enum {
  R_TLS_SERVER_AUTH13_NONE = 0,
  R_TLS_SERVER_AUTH13_CERTIFICATE,
  R_TLS_SERVER_AUTH13_CERTIFICATE_VERIFY,
} RTLSServerAuth13;

typedef RTLSError (*RTLSServerStateFunc) (RTLSServer * server, const RTLSParser * parser);
typedef RBuffer * (*RTLSServerEncryptFunc) (RTLSServer * server, RBuffer * buf);
typedef RTLSError (*RTLSServerDecryptFunc) (RTLSParser * parser,
    const RCryptoCipher * cipher, RHmac * mac, rboolean etm, const ruint8 * salt);

typedef struct {
  RHmac * hmac;
  RCryptoCipher * cipher;
  ruint8 * fixediv;

  ruint16 epoch;
  ruint64 seqno;
  ruint64 seqno0;                       /* DTLS, for epoch 0 once that is over */
  ruint16 msgseq;
  ruint64 replay_max, replay_bitmap;    /* DTLS, what has been received of the epoch */
} RTLSConnectionState;

/* What a DTLS cookie holds besides when it was made: for 1.3 also the suite and the group (0 if
 * there is a share to use) of the HelloRetryRequest, and the hash of the ClientHello before it. */
#define R_TLS_SERVER_COOKIE_TIME_SIZE (sizeof (ruint64))
#define R_TLS_SERVER_COOKIE_HRR_SIZE  (R_TLS_SERVER_COOKIE_TIME_SIZE + 2 * sizeof (ruint16))
#define R_TLS_SERVER_COOKIE_MAX       (R_TLS_SERVER_COOKIE_HRR_SIZE + R_TLS13_SECRET_MAX)
/* And a MAC of that. The two make 32 bytes for 1.2, and there are clients that take no more, as
 * that was the limit of DTLS 1.0 (RFC 6347 4.2.1). */
#define R_TLS_SERVER_COOKIE_MAC_SIZE  24
#define R_TLS_SERVER_COOKIE_CTX_SIZE  32
/* A client goes on with the same ClientHello for about as long. */
#define R_TLS_SERVER_COOKIE_LIFETIME  (240 * R_SECOND)

struct RTLSServer {
  RRef ref;
  RTLSServerState state;

  RTLSServerEncryptFunc encrypt;
  RTLSServerDecryptFunc decrypt;
  RTLSPrfFunc prf;

  RTLSHelloMsg hello;
  RBuffer * hellobuf;

  RMsgDigest * hshash;
  RTLSHsMessages hsmsgs;                /* 1.2 with a client certificate: what CertificateVerify signs */
  ruint8 mastersecret[48];
  ruint8 servrandom[R_TLS_HELLO_RANDOM_BYTES];
  rboolean servrandompinned;
  rboolean resumed;             /* abbreviated (RFC 5077) handshake in progress */
  ruint8 session_id[32];        /* session id sent in the ServerHello on resume */
  ruint8 session_id_len;

  RTLSVersion version;
  RTLSVersion recordver;        /* version of the last record seen, for pre-nego alerts */
  RTLSVersion min_version;      /* lowest version the server will negotiate, that of TLS for DTLS too */
  RTLSVersion max_version;      /* highest; < 1.3 means the server is not 1.3-capable */
  rboolean dtls_range;          /* it was given as one of DTLS, so there is no TLS to expect */
  RTLSCompressionMethod comp;
  const RTLSCipherSuiteInfo * csinfo;
  rboolean support_renego;
  rboolean support_new_session_ticket;
  rboolean support_ext_master_secret;
  rboolean encrypt_then_mac;
  RSRTPCipherSuite dtls_srtp_profile;
  ruint8 srtp_mki_size;
  const ruint8 * srtp_mki;
  rchar ** alpn_protocols;              /* configured supported protocols (owned) */
  rsize alpn_count;
  const rchar * alpn_selected;          /* negotiated protocol, points into alpn_protocols */
  rsize alpn_selected_len;
  rchar * sni;                          /* SNI host_name from the ClientHello (owned), or NULL */
  RTLSServerNameCb server_name_cb;      /* picks cert/policy for the SNI host; may be NULL */
  ruint8 max_fragment;                  /* negotiated max_fragment_length (RFC 6066): 0 none, else 1..4 */
  ruint16 record_size_limit;            /* our advertised record_size_limit (RFC 8449), 0 = off */
  ruint16 peer_record_size_limit;       /* client's offered limit, caps our send; 0 = none */
  ruint8 * ocsp_response;               /* DER OCSPResponse to staple (RFC 6066), owned; NULL = none */
  rsize ocsp_len;
  rboolean status_request_offered;      /* client sent status_request in its ClientHello */
  ruint8 * sct_list;                    /* SignedCertificateTimestampList (RFC 6962), owned; NULL = none */
  rsize sct_len;
  rboolean sct_offered;                 /* client sent signed_certificate_timestamp */
  ruint8 * ticket;
  ruint16 ticketsize;
  RTLSSessionTicketKeys * ticket_keys;  /* shared STEK store; NULL disables tickets */

  /* DTLS, for a client to show that it is where it says before we keep anything for it. */
  RTLSSessionTicketKeys * cookie_keys;  /* signs the cookies; NULL if we don't ask */
  ruint8 * cookie_addr;                 /* where the client is, for the application to say (owned) */
  rsize cookie_addrsize;
  rboolean cookie_verified;             /* it has shown that */

  RTLSConnectionState client;
  RTLSConnectionState server;

  RTLSCallbacks cb;
  rpointer userdata;
  RDestroyNotify notify;

  REvLoop * loop;
  RPrng * prng;
  RCryptoCert * cert;
  RCryptoKey * privkey;

  rboolean half_close;                  /* a close_notify is for one direction only */
  rboolean peer_closed;                 /* and that has come, but ours is yet to be sent */
  rboolean self_closed;                 /* and ours is sent, but that is yet to come */

  RTLSClientCertMode client_cert_mode;  /* mTLS policy; default NONE */
  ruint min_rsa_bits;                   /* shortest RSA key taken in a client certificate */
  rboolean client_cert_received;        /* a non-empty client cert was parsed */
  RCryptoCert * peer_cert;              /* client leaf cert, ref'd; NULL if none */
  RCryptoKey * peer_pubkey;             /* client leaf public key, for CertificateVerify */

  rboolean ecdhe;                       /* an ECDHE suite + curve were negotiated */
  REcurveID ecdhe_curve;                /* the negotiated named group */
  RCryptoKey * ecdhe_key;               /* server ephemeral ECDH private key */

  /* TLS 1.3 state (separate from the <=1.2 fields above; see proto/rtls13). */
  rboolean tls13;                       /* TLS 1.3 was negotiated */
  rboolean dtls13;                      /* the negotiated 1.3 is DTLS 1.3 (RFC 9147) */

  /* DTLS 1.3 connection id (RFC 9146): cid_rx is ours (advertised; the peer puts
   * it in records to us, and we parse incoming records with its length); cid_tx
   * is the peer's (we put it in records we send). */
  ruint8 cid_rx[R_DTLS13_CID_MAX];
  ruint8 cid_rxlen;
  rboolean cid_offered;                 /* we advertise a connection_id extension */
  ruint8 cid_tx[R_DTLS13_CID_MAX];
  ruint8 cid_txlen;
  rboolean cid_negotiated;              /* CIDs are in use for this connection */

  ruint16 dtls_hs_frag;                 /* max handshake fragment body per record; 0 = whole */

  /* DTLS flight retransmission (RFC 6347 4.2.4, RFC 9147 5.8) + ACKs (RFC 9147 7). */
  RDtlsRtx rtx;                         /* flight retransmission state */
  rboolean timed_out;                   /* the client has stopped answering */
  RDtls13AckList rx_acks;               /* received handshake records to ACK */

  RTLS13Schedule sched13;               /* 1-RTT key schedule */
  RTLS13RecordKeys rk_write, rk_read;   /* installed 1.3 record keys */
  RTLS13RecordKeys rk_read_prev;        /* previous read epoch (DTLS 1.3 demux) */
  RTLS13RecordKeys rk_read_hs;          /* that of the handshake, once it isn't the previous one */
  RTLS13RecordKeys rk_write_prev;       /* previous write epoch, to send a flight again */
  rboolean ku_pending;                  /* DTLS, our KeyUpdate isn't acknowledged yet */
  rboolean ku_due;                      /* the peer has asked for one in the meantime */
  rboolean ku_asked;                    /* the peer has been asked for new keys in place of rk_read */
  ruint64 key_records, key_failures;    /* how much a key is used at most */
  const RCryptoCipherInfo * cs13_cipher;/* AEAD for the 1.3 suite */
  RTLSCipherSuite cs13_suite;           /* 0x1301 / 0x1302 / 0x1303 */
  RMsgDigestType cs13_hash;             /* SHA-256 / SHA-384 */
  RTLSSupportedGroup ks_group;          /* selected key_share group */
  RTLSSupportedGroup ks_pref_group;     /* group to require via HRR, or 0 */
  RCryptoKey * ks_peer_pub;             /* client key_share public key */
  RTLSSignatureScheme cv_scheme;        /* CertificateVerify signature scheme */
  rboolean hrr_sent;                    /* a HelloRetryRequest was sent */
  ruint8 cookie[R_TLS_SERVER_COOKIE_MAX + R_TLS_SERVER_COOKIE_MAC_SIZE]; /* cookie issued last */
  ruint8 cookielen;
  rboolean resumed13;                   /* 1.3 PSK resumption accepted */
  rboolean psk_dhe_ke13;                /* client offered psk_dhe_ke mode */
  ruint16 selected_identity13;          /* pre_shared_key identity echoed in SH */
  ruint8 psk13[R_TLS13_SECRET_MAX];     /* ticket-derived PSK for the schedule */
  rsize psk13_len;
  ruint32 nst13_count;                  /* NewSessionTicket nonce counter */
  ruint32 max_early_data13;             /* configured 0-RTT max_early_data_size; 0 disables */
  rboolean early13_accepted;            /* 0-RTT accepted this handshake */
  rboolean early13_draining;            /* reading early data under the early key, awaiting EndOfEarlyData */
  rboolean early13_skip;                /* early data offered but rejected: discard the client's 0-RTT records */
  rsize early13_skipped;                /* bytes of rejected early data discarded so far, padding included */
  rsize early13_received;               /* bytes of accepted early data delivered so far */

  /* 1.3 client authentication, in the handshake (RFC 8446 4.3.2) and after it (4.6.2). */
  RTLSServerAuth13 auth13;              /* what the client owes us before its Finished */
  ruint8 auth13_ctx[32];                /* certificate_request_context we sent */
  ruint8 auth13_ctxlen;                 /* 0 in the handshake */
  rboolean peer_post_handshake_auth;    /* client offered post_handshake_auth */
  rboolean ph_auth_pending;             /* a post-handshake CertificateRequest is outstanding */
  RMsgDigest * ph_hshash;               /* the transcript of the handshake, which each of those starts from */
  ruint8 cap13_prev[R_TLS13_SECRET_MAX]; /* DTLS: the client's secret before its KeyUpdate */

  RBuffer * inbuf;
  RTLSHsReassembler hsreasm;            /* a TLS handshake message in several records */
  RDtlsReassembler * reasm;             /* DTLS handshake messages in fragments or out of order */
  rboolean ccs_held;                    /* DTLS 1.2, a ChangeCipherSpec came ahead of its turn */
  RQueue qsend;
  RQueue deferred;                      /* DTLS records that came ahead of their turn */
};

R_LOG_CATEGORY_DEFINE_STATIC (tlsservcat, "tlsserver", "RLib TLS Server",
    R_CLR_FG_WHITE | R_CLR_BG_MAGENTA | R_CLR_FMT_BOLD);
#define R_LOG_CAT_DEFAULT &tlsservcat

static inline void
_r_write_u24 (ruint8 * ptr, ruint32 u24)
{
  *ptr++ = (ruint8)(u24 >> 16) & 0xff;
  *ptr++ = (ruint8)(u24 >>  8) & 0xff;
  *ptr++ = (ruint8)(u24      ) & 0xff;
}

void
r_tls_server_init (void)
{
  r_log_category_register (&tlsservcat);
}

static void
r_tls_server_free (RTLSServer * server)
{
  r_dtls_rtx_clear (&server->rtx, server->loop);
  if (server->hellobuf != NULL)
    r_buffer_unref (server->hellobuf);
  if (server->loop != NULL)
    r_ev_loop_unref (server->loop);
  if (server->notify != NULL)
    server->notify (server->userdata);
  if (server->prng != NULL)
    r_prng_unref (server->prng);
  if (server->cert != NULL)
    r_crypto_cert_unref (server->cert);
  if (server->privkey != NULL)
    r_crypto_key_unref (server->privkey);
  if (server->peer_cert != NULL)
    r_crypto_cert_unref (server->peer_cert);
  if (server->peer_pubkey != NULL)
    r_crypto_key_unref (server->peer_pubkey);
  if (server->ecdhe_key != NULL)
    r_crypto_key_unref (server->ecdhe_key);
  if (server->ks_peer_pub != NULL)
    r_crypto_key_unref (server->ks_peer_pub);
  if (server->rk_write.cipher != NULL)
    r_crypto_cipher_unref (server->rk_write.cipher);
  if (server->rk_read.cipher != NULL)
    r_crypto_cipher_unref (server->rk_read.cipher);
  if (server->rk_read_prev.cipher != NULL)
    r_crypto_cipher_unref (server->rk_read_prev.cipher);
  if (server->rk_read_hs.cipher != NULL)
    r_crypto_cipher_unref (server->rk_read_hs.cipher);
  if (server->rk_write_prev.cipher != NULL)
    r_crypto_cipher_unref (server->rk_write_prev.cipher);
  if (server->alpn_protocols != NULL) {
    rsize i;
    for (i = 0; i < server->alpn_count; i++)
      r_free (server->alpn_protocols[i]);
    r_free (server->alpn_protocols);
  }
  r_free (server->sni);
  if (server->client.hmac != NULL)
    r_hmac_free (server->client.hmac);
  if (server->client.cipher != NULL)
    r_crypto_cipher_unref (server->client.cipher);
  r_free (server->client.fixediv);
  if (server->server.hmac != NULL)
    r_hmac_free (server->server.hmac);
  if (server->server.cipher != NULL)
    r_crypto_cipher_unref (server->server.cipher);
  r_free (server->server.fixediv);
  r_msg_digest_free (server->hshash);
  r_msg_digest_free (server->ph_hshash);
  r_tls_hs_messages_clear (&server->hsmsgs);
  r_tls_hs_reassembler_clear (&server->hsreasm);
  r_dtls_reassembler_free (server->reasm);

  if (server->inbuf != NULL)
    r_buffer_unref (server->inbuf);
  r_free (server->ticket);
  r_free (server->ocsp_response);
  r_free (server->sct_list);
  if (server->ticket_keys != NULL)
    r_tls_session_ticket_keys_unref (server->ticket_keys);
  if (server->cookie_keys != NULL)
    r_tls_session_ticket_keys_unref (server->cookie_keys);
  r_free (server->cookie_addr);
  r_queue_clear (&server->qsend, r_buffer_unref);
  r_queue_clear (&server->deferred, r_buffer_unref);
  /* Scrub key material before releasing the struct. */
  r_memclear_secure (server->mastersecret, sizeof (server->mastersecret));
  r_memclear_secure (&server->sched13, sizeof (server->sched13));
  r_memclear_secure (server->cap13_prev, sizeof (server->cap13_prev));
  r_free (server);
}

static RTLSError
r_tls_server_null_decrypt (RTLSParser * parser, const RCryptoCipher * cipher,
    RHmac * mac, rboolean etm, const ruint8 * salt)
{
  (void) parser;
  (void) cipher;
  (void) mac;
  (void) etm;
  (void) salt;

  return R_TLS_ERROR_OK;
}

static RBuffer *
r_tls_server_null_encrypt (RTLSServer * server, RBuffer * buf)
{
  (void) server;
  return r_buffer_ref (buf);
}

RTLSServer *
r_tls_server_new (const RTLSCallbacks * cb, rpointer userdata, RDestroyNotify notify)
{
  RTLSServer * ret;

  if ((ret = r_mem_new0 (RTLSServer)) != NULL) {
    r_ref_init (ret, r_tls_server_free);

    r_memcpy (&ret->cb, cb, sizeof (RTLSCallbacks));
    ret->userdata = userdata;
    ret->notify = notify;
    r_queue_init (&ret->qsend);
    r_queue_init (&ret->deferred);
    r_dtls_rtx_init (&ret->rtx);
    ret->decrypt = r_tls_server_null_decrypt;
    ret->encrypt = r_tls_server_null_encrypt;
    ret->min_version = R_TLS_VERSION_TLS_1_2;
    ret->max_version = R_TLS_VERSION_TLS_1_3;
    ret->min_rsa_bits = R_TLS_MIN_RSA_BITS_DEFAULT;
    ret->key_records = R_TLS13_KEY_RECORDS_MAX;
    ret->key_failures = R_TLS13_KEY_FAILURES_MAX;
    ret->dtls_srtp_profile = R_SRTP_CS_NONE;
  }

  return ret;
}

static void
r_tls_server_drop_peer_cert (RTLSServer * server)
{
  server->client_cert_received = FALSE;
  if (server->peer_cert != NULL) {
    r_crypto_cert_unref (server->peer_cert);
    server->peer_cert = NULL;
  }
  if (server->peer_pubkey != NULL) {
    r_crypto_key_unref (server->peer_pubkey);
    server->peer_pubkey = NULL;
  }
}

static RTLSError
r_tls_server_change_state (RTLSServer * server, RTLSServerState state)
{
  if (state > server->state) {
    R_LOG_DEBUG ("%p - state change %u -> %u", server, server->state, state);
    /* The client hasn't proven that the certificate is its own. */
    if (state >= R_TLS_SERVER_CLOSED && server->state < R_TLS_SERVER_APPDATA)
      r_tls_server_drop_peer_cert (server);
    server->state = state;
    if (state >= R_TLS_SERVER_CLOSED) {
      r_dtls_rtx_cancel (&server->rtx, server->loop);
      server->ku_pending = FALSE;     /* nothing follows it */
    }
    return R_TLS_ERROR_OK;
  }

  return R_TLS_ERROR_WRONG_STATE;
}

RTLSError
r_tls_server_set_cert (RTLSServer * server,
    RCryptoCert * cert, RCryptoKey * privkey)
{
  if (R_UNLIKELY (server == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (cert == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (privkey == NULL)) return R_TLS_ERROR_INVAL;

  if (server->cert != NULL)
    r_crypto_cert_unref (server->cert);
  if (server->privkey != NULL)
    r_crypto_key_unref (server->privkey);

  server->cert = r_crypto_cert_ref (cert);
  server->privkey = r_crypto_key_ref (privkey);

  return R_TLS_ERROR_OK;
}

RTLSError
r_tls_server_set_version_range (RTLSServer * server,
    RTLSVersion min, RTLSVersion max)
{
  RTLSError err;
  rboolean dtls = r_tls_version_is_dtls (min);

  if (R_UNLIKELY (server == NULL)) return R_TLS_ERROR_INVAL;
  /* The range gates version negotiation in the ServerHello; fix it first. */
  if (R_UNLIKELY (server->state > R_TLS_SERVER_HELLO)) return R_TLS_ERROR_WRONG_STATE;
  if (R_UNLIKELY ((err = r_tls_version_range_check (&min, &max)) != R_TLS_ERROR_OK))
    return err;

  server->min_version = min;
  server->max_version = max;
  server->dtls_range = dtls;
  return R_TLS_ERROR_OK;
}

RTLSError
r_tls_server_set_client_cert_mode (RTLSServer * server, RTLSClientCertMode mode)
{
  if (R_UNLIKELY (server == NULL)) return R_TLS_ERROR_INVAL;
  /* It decides whether our flight has a CertificateRequest, so it can't change during the
   * handshake. After one of 1.3 it is for post-handshake authentication. */
  if (R_UNLIKELY (server->state > R_TLS_SERVER_HELLO &&
        !(server->tls13 && server->state == R_TLS_SERVER_APPDATA)))
    return R_TLS_ERROR_WRONG_STATE;

  server->client_cert_mode = mode;
  return R_TLS_ERROR_OK;
}

RTLSError
r_tls_server_set_min_rsa_bits (RTLSServer * server, ruint bits)
{
  if (R_UNLIKELY (server == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (server->state > R_TLS_SERVER_HELLO)) return R_TLS_ERROR_WRONG_STATE;
  if (R_UNLIKELY (bits < R_TLS_MIN_RSA_BITS_LOWEST)) return R_TLS_ERROR_INVAL;

  server->min_rsa_bits = bits;
  return R_TLS_ERROR_OK;
}

RTLSError
r_tls_server_set_key_limits (RTLSServer * server, ruint64 records, ruint64 failures)
{
  if (R_UNLIKELY (server == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (server->state > R_TLS_SERVER_HELLO)) return R_TLS_ERROR_WRONG_STATE;
  if (R_UNLIKELY (records < R_TLS13_KEY_LIMIT_LOWEST || records > R_TLS13_KEY_RECORDS_MAX ||
        failures < R_TLS13_KEY_LIMIT_LOWEST || failures > R_TLS13_KEY_FAILURES_MAX))
    return R_TLS_ERROR_INVAL;

  server->key_records = records;
  server->key_failures = failures;
  return R_TLS_ERROR_OK;
}

RTLSError
r_tls_server_set_half_close (RTLSServer * server, rboolean half_close)
{
  if (R_UNLIKELY (server == NULL)) return R_TLS_ERROR_INVAL;

  server->half_close = half_close;
  return R_TLS_ERROR_OK;
}

RTLSError
r_tls_server_set_server_name_cb (RTLSServer * server, RTLSServerNameCb cb)
{
  if (R_UNLIKELY (server == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (server->state > R_TLS_SERVER_HELLO)) return R_TLS_ERROR_WRONG_STATE;

  server->server_name_cb = cb;
  return R_TLS_ERROR_OK;
}

RCryptoCert *
r_tls_server_get_peer_cert (const RTLSServer * server)
{
  if (R_UNLIKELY (server == NULL)) return NULL;
  return server->peer_cert;
}

const rchar *
r_tls_server_get_server_name (const RTLSServer * server)
{
  if (R_UNLIKELY (server == NULL)) return NULL;
  return server->sni;
}

RTLSError
r_tls_server_set_session_ticket_keys (RTLSServer * server,
    RTLSSessionTicketKeys * keys)
{
  if (R_UNLIKELY (server == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (keys == NULL)) return R_TLS_ERROR_INVAL;

  if (server->ticket_keys != NULL)
    r_tls_session_ticket_keys_unref (server->ticket_keys);
  server->ticket_keys = r_tls_session_ticket_keys_ref (keys);

  return R_TLS_ERROR_OK;
}

RTLSError
r_tls_server_set_max_early_data_size (RTLSServer * server, ruint32 size)
{
  if (R_UNLIKELY (server == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (server->state > R_TLS_SERVER_HELLO)) return R_TLS_ERROR_WRONG_STATE;

  server->max_early_data13 = size;
  return R_TLS_ERROR_OK;
}

rboolean
r_tls_server_get_early_data_accepted (const RTLSServer * server)
{
  return server != NULL && server->early13_accepted;
}

RTLSError
r_tls_server_set_key_share_group (RTLSServer * server, RTLSSupportedGroup group)
{
  if (R_UNLIKELY (server == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (server->state > R_TLS_SERVER_HELLO)) return R_TLS_ERROR_WRONG_STATE;

  /* A configured group is required of TLS 1.3 clients: if a ClientHello does
   * not carry a key_share for it the server answers with a HelloRetryRequest.
   * group 0 (the default) accepts any key_share that we support. */
  server->ks_pref_group = group;
  return R_TLS_ERROR_OK;
}

RTLSError
r_tls_server_set_connection_id (RTLSServer * server, const ruint8 * cid, ruint8 len)
{
  if (R_UNLIKELY (server == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (server->state > R_TLS_SERVER_HELLO)) return R_TLS_ERROR_WRONG_STATE;
  if (R_UNLIKELY (len > R_DTLS13_CID_MAX || (len > 0 && cid == NULL)))
    return R_TLS_ERROR_INVAL;

  /* Opt in to Connection IDs and request that a DTLS 1.3 client tag records it
   * sends us with @cid (RFC 9146). Only then does the server echo the extension
   * and negotiate CIDs. */
  if (len > 0)
    r_memcpy (server->cid_rx, cid, len);
  server->cid_rxlen = len;
  server->cid_offered = TRUE;
  return R_TLS_ERROR_OK;
}

RTLSError
r_tls_server_set_dtls_handshake_fragment (RTLSServer * server, ruint16 size)
{
  if (R_UNLIKELY (server == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (server->state > R_TLS_SERVER_HELLO)) return R_TLS_ERROR_WRONG_STATE;

  server->dtls_hs_frag = size;
  return R_TLS_ERROR_OK;
}

RTLSError
r_tls_server_set_dtls_cookie (RTLSServer * server, RTLSSessionTicketKeys * keys,
    const ruint8 * addr, rsize addrsize)
{
  ruint8 * dup = NULL;

  if (R_UNLIKELY (server == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (keys != NULL && (addr == NULL || addrsize == 0))) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (server->state > R_TLS_SERVER_HELLO || server->hellobuf != NULL || server->hrr_sent || server->cookie_verified))
    return R_TLS_ERROR_WRONG_STATE;

  if (keys != NULL) {
    if ((dup = r_memdup (addr, addrsize)) == NULL)
      return R_TLS_ERROR_OOM;
    r_tls_session_ticket_keys_ref (keys);
  }
  if (server->cookie_keys != NULL)
    r_tls_session_ticket_keys_unref (server->cookie_keys);
  r_free (server->cookie_addr);
  server->cookie_keys = keys;
  server->cookie_addr = dup;
  server->cookie_addrsize = keys != NULL ? addrsize : 0;

  return R_TLS_ERROR_OK;
}

rboolean
r_tls_server_get_dtls_cookie_verified (const RTLSServer * server)
{
  return server != NULL && server->cookie_verified;
}

RTLSError
r_tls_server_set_alpn_protocols (RTLSServer * server,
    const rchar * const * protocols, rsize count)
{
  rchar ** copy;
  rsize i;

  if (R_UNLIKELY (server == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (protocols == NULL && count > 0)) return R_TLS_ERROR_INVAL;
  /* ALPN protocol names are opaque<1..255> (RFC 7301). */
  for (i = 0; i < count; i++) {
    rsize len = (protocols[i] != NULL) ? r_strlen (protocols[i]) : 0;
    if (len == 0 || len > 255)
      return R_TLS_ERROR_INVAL;
  }

  /* Replace any previously configured list. */
  if (server->alpn_protocols != NULL) {
    for (i = 0; i < server->alpn_count; i++)
      r_free (server->alpn_protocols[i]);
    r_free (server->alpn_protocols);
    server->alpn_protocols = NULL;
    server->alpn_count = 0;
  }
  if (count == 0)
    return R_TLS_ERROR_OK;

  if ((copy = r_mem_new_n (rchar *, count)) == NULL)
    return R_TLS_ERROR_OOM;
  for (i = 0; i < count; i++) {
    if ((copy[i] = r_strdup (protocols[i])) == NULL) {
      while (i > 0)
        r_free (copy[--i]);
      r_free (copy);
      return R_TLS_ERROR_OOM;
    }
  }
  server->alpn_protocols = copy;
  server->alpn_count = count;

  return R_TLS_ERROR_OK;
}

RTLSError
r_tls_server_set_record_size_limit (RTLSServer * server, ruint16 limit)
{
  if (R_UNLIKELY (server == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (server->state > R_TLS_SERVER_HELLO)) return R_TLS_ERROR_WRONG_STATE;
  if (R_UNLIKELY (limit != 0 && (limit < 64 || limit > R_TLS_MAX_PLAINTEXT)))
    return R_TLS_ERROR_INVAL;

  server->record_size_limit = limit;
  return R_TLS_ERROR_OK;
}

RTLSError
r_tls_server_set_ocsp_response (RTLSServer * server, const ruint8 * der, rsize len)
{
  ruint8 * copy = NULL;

  if (R_UNLIKELY (server == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (server->state > R_TLS_SERVER_HELLO)) return R_TLS_ERROR_WRONG_STATE;
  if (R_UNLIKELY ((der == NULL) != (len == 0))) return R_TLS_ERROR_INVAL;
  /* The status_request entry (type + len + CertificateStatus) rides the leaf's
   * 16-bit CertificateEntry extensions list: 8 + len must fit a uint16. */
  if (R_UNLIKELY (len > 0xffffu - 8)) return R_TLS_ERROR_INVAL;

  if (len > 0 && (copy = r_memdup (der, len)) == NULL)
    return R_TLS_ERROR_OOM;

  r_free (server->ocsp_response);
  server->ocsp_response = copy;
  server->ocsp_len = len;
  return R_TLS_ERROR_OK;
}

RTLSError
r_tls_server_set_sct_list (RTLSServer * server, const ruint8 * der, rsize len)
{
  ruint8 * copy = NULL;

  if (R_UNLIKELY (server == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (server->state > R_TLS_SERVER_HELLO)) return R_TLS_ERROR_WRONG_STATE;
  if (R_UNLIKELY ((der == NULL) != (len == 0))) return R_TLS_ERROR_INVAL;
  /* The SCT entry (type + len + list) rides the leaf's 16-bit CertificateEntry
   * extensions list: 4 + len must fit a uint16. */
  if (R_UNLIKELY (len > 0xffffu - 4)) return R_TLS_ERROR_INVAL;

  if (len > 0 && (copy = r_memdup (der, len)) == NULL)
    return R_TLS_ERROR_OOM;

  r_free (server->sct_list);
  server->sct_list = copy;
  server->sct_len = len;
  return R_TLS_ERROR_OK;
}

RTLSError
r_tls_server_set_random (RTLSServer * server,
    const ruint8 servrandom[R_TLS_HELLO_RANDOM_BYTES])
{
  if (R_UNLIKELY (server == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (servrandom == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (server->state > R_TLS_SERVER_HELLO))
    return R_TLS_ERROR_WRONG_STATE;

  r_memcpy (server->servrandom, servrandom, R_TLS_HELLO_RANDOM_BYTES);
  server->servrandompinned = TRUE;

  return R_TLS_ERROR_OK;
}

RTLSError
r_tls_server_start (RTLSServer * server, REvLoop * loop, RPrng * prng)
{
  if (R_UNLIKELY (server == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (loop == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (server->loop != NULL)) return R_TLS_ERROR_WRONG_STATE;

  R_LOG_DEBUG ("%p - start", server);

  if (server->prng != NULL)
    r_prng_unref (server->prng);
  if (prng != NULL)     r_prng_ref (prng);

  server->loop = r_ev_loop_ref (loop);
  server->prng = prng;

  return r_tls_server_change_state (server, R_TLS_SERVER_HELLO);
}

static RBuffer *
r_tls_server_cipher_encrypt (RTLSServer * server, RBuffer * buf)
{
  RBuffer * ret;

  R_LOG_TRACE ("Encrypting buffer %p", buf);
  if (r_crypto_cipher_is_aead (server->server.cipher)) {
    if (r_tls_version_is_dtls (server->version))
      ret = r_dtls_encrypt_buffer_aead (buf, server->server.cipher, server->server.fixediv);
    else
      ret = r_tls_encrypt_buffer_aead (buf, server->server.seqno,
          server->server.cipher, server->server.fixediv);
  } else {
    ruint8 * iv = r_alloca (server->server.cipher->info->ivsize);
    if (!r_prng_fill (server->prng, iv, server->server.cipher->info->ivsize))
      return NULL;
    if (r_tls_version_is_dtls (server->version)) {
      ret = r_dtls_encrypt_buffer (buf,
          server->server.cipher, iv, server->server.hmac, server->encrypt_then_mac);
    } else {
      ret = r_tls_encrypt_buffer (buf, server->server.seqno,
          server->server.cipher, iv, server->server.hmac, server->encrypt_then_mac);
    }
  }

  return ret;
}

static RTLSError
r_tls_server_send_record_one (RTLSServer * server, RBuffer * buf)
{
  RTLSError ret;
  RBuffer * encbuf;

  if (r_dtls_rtx_capture_record (&server->rtx, buf))
    return R_TLS_ERROR_OK;
  if ((encbuf = server->encrypt (server, buf)) != NULL) {
    if (r_queue_push (&server->qsend, encbuf) != NULL) {
      server->server.seqno++;
      ret = R_TLS_ERROR_OK;
    } else {
      r_buffer_unref (encbuf);
      ret = R_TLS_ERROR_QUEUE_FULL;
    }
  } else {
    ret = R_TLS_ERROR_ENCRYPTION_FAILED;
  }

  return ret;
}

/* What a protected record can hold for the peer. In 1.3 a byte for the content type
 * counts against its record_size_limit (RFC 8449). */
static rsize
r_tls_server_record_max (const RTLSServer * server)
{
  if (server->peer_record_size_limit == 0)
    return R_TLS_MAX_PLAINTEXT;
  return MIN ((rsize) server->peer_record_size_limit - (server->tls13 ? 1 : 0), R_TLS_MAX_PLAINTEXT);
}

/* Send a complete plaintext record. A payload larger than a record can be, or
 * than a negotiated max_fragment_length (RFC 6066), is split into several records
 * before encryption, each with its own write sequence number. In 1.2 so is one over
 * the client's record_size_limit: that isn't for unprotected records, but there are
 * clients that hold them to it. A DTLS handshake message is split for the path too. */
static RTLSError
r_tls_server_send_record (RTLSServer * server, RBuffer * buf)
{
  rsize cap = server->max_fragment ? ((rsize) 1u << (8 + server->max_fragment)) :
      server->tls13 ? R_TLS_MAX_PLAINTEXT : r_tls_server_record_max (server);
  rboolean dtls = r_tls_version_is_dtls (server->version);
  RTLSError ret;
  RBuffer * rec;
  rsize off = 0;

  while ((ret = r_tls_record_split (buf, dtls, cap, server->dtls_hs_frag,
          server->server.seqno, &off, &rec)) == R_TLS_ERROR_OK && rec != NULL) {
    ret = r_tls_server_send_record_one (server, rec);
    r_buffer_unref (rec);
    if (ret != R_TLS_ERROR_OK)
      break;
  }
  return ret;
}

static RBuffer *
r_tls_server_alloc_buffer (RTLSServer * server)
{
  (void) server;
  return r_buffer_new_alloc (NULL, 4096, NULL);
}

static rboolean
r_tls_server_staples_ocsp (const RTLSServer * server)
{
  return server->status_request_offered && server->ocsp_response != NULL;
}

static rboolean
r_tls_server_sends_scts (const RTLSServer * server)
{
  return server->sct_offered && server->sct_list != NULL;
}

static ruint16
r_tls_server_write_hs_ext_renegotiation (const RTLSServer * server, ruint8 * ptr)
{
  if (!server->support_renego)
    return 0;

  r_store_be16 (&ptr[0], (ruint16)R_TLS_EXT_TYPE_RENEGOTIATION_INFO);
  r_store_be16 (&ptr[2], 1);
  ptr[4] = 0;
  return 5;
}

static ruint16
r_tls_server_write_hs_ext_extended_ms (const RTLSServer * server, ruint8 * ptr)
{
  if (!server->support_ext_master_secret)
    return 0;

  r_store_be16 (&ptr[0], (ruint16)R_TLS_EXT_TYPE_EXTENDED_MASTER_SECRET);
  r_store_be16 (&ptr[2], 0);
  return 4;
}

static ruint16
r_tls_server_write_hs_ext_encrypt_then_mac (const RTLSServer * server, ruint8 * ptr)
{
  if (!server->encrypt_then_mac)
    return 0;

  r_store_be16 (&ptr[0], (ruint16)R_TLS_EXT_TYPE_ENCRYPT_THEN_MAC);
  r_store_be16 (&ptr[2], 0);
  return 4;
}

/* Whether to take and issue session tickets. A ticket doesn't tell who has
 * authenticated, so not if we want a client certificate. */
static rboolean
r_tls_server_uses_tickets (const RTLSServer * server)
{
  return server->ticket_keys != NULL &&
      server->client_cert_mode == R_TLS_CLIENT_CERT_MODE_NONE;
}

static ruint16
r_tls_server_write_hs_ext_session_ticket (const RTLSServer * server, ruint8 * ptr)
{
  /* Signals that a NewSessionTicket will follow (the ticket itself is minted in
   * the flight, since it binds the master secret). Without a key store the
   * server can neither seal nor open a ticket, so it makes no promise. On a
   * resumed handshake a fresh ticket IS now issued (RFC 5077 3.4), so the
   * extension is echoed there too. */
  if (!server->support_new_session_ticket || !r_tls_server_uses_tickets (server))
    return 0;

  /* NewSessionTicket will come! */
  r_store_be16 (&ptr[0], (ruint16)R_TLS_EXT_TYPE_SESSION_TICKET);
  r_store_be16 (&ptr[2], 0);

  return 4;
}

static ruint16
r_tls_server_write_hs_ext_ec_point_formats (const RTLSServer * server, ruint8 * ptr)
{
  /* Echo a one-entry ec_point_formats (uncompressed) for an ECDHE suite so
   * the client knows the SKE/CKE points are in SEC 1 uncompressed form. */
  if (!server->ecdhe)
    return 0;

  r_store_be16 (&ptr[0], (ruint16)R_TLS_EXT_TYPE_EC_POINT_FORMATS);
  r_store_be16 (&ptr[2], 2);
  ptr[4] = 1;                                       /* list length */
  ptr[5] = R_TLS_EC_POINT_FORMAT_UNCOMPRESSED;

  return 6;
}

/* AES_128_CM_HMAC_SHA1_80 if the client offers it, else its 32-bit variant. */
static void
r_tls_server_select_srtp_profile (RTLSServer * server, const RTLSHelloExt * ext)
{
  ruint16 i, count = r_tls_hello_ext_use_srtp_profile_count (ext);

  /* FIXME: Use SRTP cipher suite API */
  for (i = 0; i < count; i++) {
    if (r_tls_hello_ext_use_srtp_profile (ext, i) == R_SRTP_CS_AES_128_CM_HMAC_SHA1_80) {
      server->dtls_srtp_profile = R_SRTP_CS_AES_128_CM_HMAC_SHA1_80;
      break;
    } else if (r_tls_hello_ext_use_srtp_profile (ext, i) == R_SRTP_CS_AES_128_CM_HMAC_SHA1_32) {
      server->dtls_srtp_profile = R_SRTP_CS_AES_128_CM_HMAC_SHA1_32;
    }
  }
}

static ruint16
r_tls_server_write_hs_ext_use_srtp (const RTLSServer * server, ruint8 * ptr)
{
  if (server->dtls_srtp_profile == R_SRTP_CS_NONE)
    return 0;

  r_store_be16 (&ptr[0], (ruint16)R_TLS_EXT_TYPE_USE_SRTP);
  r_store_be16 (&ptr[2], 5 + server->srtp_mki_size);
  r_store_be16 (&ptr[4], 1 * sizeof (ruint16));
  r_store_be16 (&ptr[6], (ruint16)server->dtls_srtp_profile);
  if ((ptr[8] = server->srtp_mki_size) > 0)
    r_memcpy (&ptr[9], server->srtp_mki, server->srtp_mki_size);

  return 9 + server->srtp_mki_size;
}

static ruint16
r_tls_server_write_hs_ext_alpn (const RTLSServer * server, ruint8 * ptr)
{
  ruint8 len;

  if (server->alpn_selected == NULL)
    return 0;

  len = (ruint8) server->alpn_selected_len;
  r_store_be16 (&ptr[0], (ruint16)R_TLS_EXT_TYPE_APPLICATION_LAYER_PROTOCOL_NEGOTIATION);
  r_store_be16 (&ptr[2], (ruint16)(3 + len));  /* ProtocolNameList: list_len(2) + name_len(1) + name */
  r_store_be16 (&ptr[4], (ruint16)(1 + len));  /* list_len: one name_len(1) + name */
  ptr[6] = len;
  r_memcpy (&ptr[7], server->alpn_selected, len);

  return 7 + len;
}

static ruint16
r_tls_server_write_hs_ext_max_fragment_length (const RTLSServer * server, ruint8 * ptr)
{
  if (server->max_fragment == 0)
    return 0;

  r_store_be16 (&ptr[0], (ruint16)R_TLS_EXT_TYPE_MAX_FRAGMENT_LENGTH);
  r_store_be16 (&ptr[2], 1);            /* extension_data is a single byte */
  ptr[4] = server->max_fragment;        /* echo the negotiated value (1..4) */

  return 5;
}

/* record_size_limit (RFC 8449) for ServerHello or EncryptedExtensions: advertise our own
 * receive limit, but only in answer to a client that offered the extension. */
static ruint16
r_tls_server_write_hs_ext_record_size_limit (const RTLSServer * server, ruint8 * ptr)
{
  if (server->record_size_limit == 0 || server->peer_record_size_limit == 0)
    return 0;

  r_store_be16 (&ptr[0], (ruint16)R_TLS_EXT_TYPE_RECORD_SIZE_LIMIT);
  r_store_be16 (&ptr[2], sizeof (ruint16));
  r_store_be16 (&ptr[4], server->record_size_limit);

  return 6;
}

/* status_request (RFC 6066) for a 1.2 ServerHello: a CertificateStatus follows the
 * Certificate, which an abbreviated handshake doesn't have. */
static ruint16
r_tls_server_write_hs_ext_status_request (const RTLSServer * server, ruint8 * ptr)
{
  if (server->resumed || !r_tls_server_staples_ocsp (server))
    return 0;

  r_store_be16 (&ptr[0], (ruint16)R_TLS_EXT_TYPE_STATUS_REQUEST);
  r_store_be16 (&ptr[2], 0);

  return 4;
}

/* signed_certificate_timestamp (RFC 6962) for a 1.2 ServerHello. Left out if there
 * isn't @size bytes for it. */
static ruint16
r_tls_server_write_hs_ext_sct (const RTLSServer * server, ruint8 * ptr, rsize size)
{
  if (server->resumed || !r_tls_server_sends_scts (server) || size < 4 + server->sct_len)
    return 0;

  r_store_be16 (&ptr[0], (ruint16)R_TLS_EXT_TYPE_SIGNED_CERTIFICATE_TIMESTAMP);
  r_store_be16 (&ptr[2], (ruint16)server->sct_len);
  r_memcpy (&ptr[4], server->sct_list, server->sct_len);

  return (ruint16)(4 + server->sct_len);
}

/* Fold a handshake message -- in its on-the-wire form -- into the
 * transcript. DTLS 1.3 excludes the handshake header's message_seq /
 * fragment_offset / fragment_length fields (RFC 9147 5.2), so for DTLS only the
 * TLS-shaped header (the first four bytes) and body are hashed; TLS folds the
 * message as-is. Used for both sent and received messages. */
static void
r_tls_server_hs_fold (RTLSServer * server, const ruint8 * msg, rsize len)
{
  r_dtls13_hs_fold (server->hshash, server->dtls13, msg, len);
  r_tls_hs_messages_add (&server->hsmsgs, msg, len);
}

static RTLSError
r_tls_server_write_hello (RTLSServer * server)
{
  RBuffer * buf;
  RTLSError ret;
  RMemMapInfo info;
  ruint8 hdrsize;

  R_LOG_DEBUG ("%p - server hello", server);

  if (!server->servrandompinned) {
    if ((ret = r_tls_generate_hello_random (server->servrandom, server->prng)) != R_TLS_ERROR_OK)
      return ret;
    /* This path only writes a <= 1.2 ServerHello. Stamp the downgrade
     * sentinel (RFC 8446 4.1.3, RFC 9147 5.3) only when the server is actually
     * 1.3-capable; a range-capped 1.2 server is a genuine 1.2 peer and must not. */
    if (server->max_version >= R_TLS_VERSION_TLS_1_3)
      r_tls13_downgrade_random (server->servrandom, server->version);
    server->servrandompinned = TRUE;
  }

  if ((buf = r_buffer_new_alloc (NULL, 4096 + server->sct_len, NULL)) == NULL)
    return R_TLS_ERROR_OOM;

  if (r_buffer_map (buf, &info, R_MEM_MAP_WRITE)) {
    ruint8 * ptr;
    rsize hssize, size;
    ruint16 extsize;

    if (r_tls_version_is_dtls (server->version)) {
      ret = r_dtls_write_handshake (info.data, info.size, &hssize,
          server->version, R_TLS_HANDSHAKE_TYPE_SERVER_HELLO, 0,
          server->server.epoch, server->server.seqno, server->server.msgseq,
          0, 0);
      ptr = info.data + hssize;
      ret = r_dtls_write_hs_server_hello (ptr, info.size - hssize, &size,
          server->version, server->servrandom,
          server->session_id, server->session_id_len,
          server->csinfo->suite, server->comp);
      ptr += size;
      hdrsize = R_DTLS_RECORD_HDR_SIZE;
    } else {
      ret = r_tls_write_handshake (info.data, info.size, &hssize,
          server->version, R_TLS_HANDSHAKE_TYPE_SERVER_HELLO, 0);
      ptr = info.data + hssize;
      ret = r_tls_write_hs_server_hello (ptr, info.size - hssize, &size,
          server->version, server->servrandom,
          server->session_id, server->session_id_len,
          server->csinfo->suite, server->comp);
      ptr += size;
      hdrsize = R_TLS_RECORD_HDR_SIZE;
    }
    extsize = 0;
    extsize += r_tls_server_write_hs_ext_renegotiation (server, ptr + 2 + extsize);
    extsize += r_tls_server_write_hs_ext_extended_ms (server, ptr + 2 + extsize);
    extsize += r_tls_server_write_hs_ext_encrypt_then_mac (server, ptr + 2 + extsize);
    extsize += r_tls_server_write_hs_ext_session_ticket (server, ptr + 2 + extsize);
    extsize += r_tls_server_write_hs_ext_ec_point_formats (server, ptr + 2 + extsize);
    extsize += r_tls_server_write_hs_ext_use_srtp (server, ptr + 2 + extsize);
    extsize += r_tls_server_write_hs_ext_alpn (server, ptr + 2 + extsize);
    extsize += r_tls_server_write_hs_ext_max_fragment_length (server, ptr + 2 + extsize);
    extsize += r_tls_server_write_hs_ext_record_size_limit (server, ptr + 2 + extsize);
    extsize += r_tls_server_write_hs_ext_status_request (server, ptr + 2 + extsize);
    extsize += r_tls_server_write_hs_ext_sct (server, ptr + 2 + extsize,
        RUINT16_MAX - (size + 2 + extsize));

    if (extsize > 0) {
      r_store_be16 (ptr, extsize);
      ptr += extsize + 2;
    }

    size = RPOINTER_TO_SIZE (ptr) - RPOINTER_TO_SIZE (info.data);
    if (ret == R_TLS_ERROR_OK) {
      if (r_tls_version_is_dtls (server->version)) {
        ret = r_dtls_update_handshake_len (info.data, info.size, (ruint16)(size - hssize),
            0, (ruint32)(size - hssize));
      } else {
        ret = r_tls_update_handshake_len (info.data, info.size, (ruint16)(size - hssize));
      }

      if (ret == R_TLS_ERROR_OK) {
        R_LOG_TRACE ("Updating HS hash with ServerHello %u bytes",
            (ruint)(size - hdrsize));
        r_tls_server_hs_fold (server, info.data + hdrsize, size - hdrsize);
      }
    }
    r_buffer_unmap (buf, &info);
    r_buffer_set_size (buf, size);

    if (ret == R_TLS_ERROR_OK)
      ret = r_tls_server_send_record (server, buf);
  } else {
    ret = R_TLS_ERROR_OOM;
  }

  r_buffer_unref (buf);
  return ret;
}

static RTLSError
r_tls_server_write_hello_done (RTLSServer * server)
{
  RBuffer * buf;
  RTLSError ret;
  rsize size;
  RMemMapInfo info;

  R_LOG_DEBUG ("%p - server hello done", server);

  if ((buf = r_tls_server_alloc_buffer (server)) == NULL)
    return R_TLS_ERROR_OOM;

  if (r_buffer_map (buf, &info, R_MEM_MAP_WRITE)) {
    rsize hdrsize;
    if (r_tls_version_is_dtls (server->version)) {
      ret = r_dtls_write_handshake (info.data, info.size, &size,
          server->version, R_TLS_HANDSHAKE_TYPE_SERVER_HELLO_DONE, 0,
          server->server.epoch, server->server.seqno, server->server.msgseq,
          0, 0);
      hdrsize = R_DTLS_RECORD_HDR_SIZE;
    } else {
      ret = r_tls_write_handshake (info.data, info.size, &size,
          server->version, R_TLS_HANDSHAKE_TYPE_SERVER_HELLO_DONE, 0);
      hdrsize = R_TLS_RECORD_HDR_SIZE;
    }
    if (ret == R_TLS_ERROR_OK) {
      R_LOG_TRACE ("Updating HS hash with ServerHelloDone %u bytes",
          (ruint)(size - hdrsize));
      r_tls_server_hs_fold (server, info.data + hdrsize, size - hdrsize);
    }
    r_buffer_unmap (buf, &info);
    r_buffer_set_size (buf, size);

    if (ret == R_TLS_ERROR_OK)
      ret = r_tls_server_send_record (server, buf);
  } else {
    ret = R_TLS_ERROR_OOM;
  }

  r_buffer_unref (buf);
  return ret;
}

static RTLSError
r_tls_server_write_certificate (RTLSServer * server)
{
  RBuffer * buf, * certbuf;
  RTLSError ret;
  rsize size;
  RMemMapInfo info;

  R_LOG_DEBUG ("%p - server certificate", server);

  if ((certbuf = r_crypto_cert_get_data_buffer (server->cert)) == NULL)
    return R_TLS_ERROR_NO_CERTIFICATE;

  if ((buf = r_tls_server_alloc_buffer (server)) == NULL) {
    r_buffer_unref (certbuf);
    return R_TLS_ERROR_OOM;
  }

  if (r_buffer_map (buf, &info, R_MEM_MAP_WRITE)) {
    rsize certsize = r_buffer_get_size (certbuf);
    rsize hssize = 2 * (24 / 8) + certsize;
    rsize hdrsize;

    if (r_tls_version_is_dtls (server->version)) {
      ret = r_dtls_write_handshake (info.data, info.size, &size,
          server->version, R_TLS_HANDSHAKE_TYPE_CERTIFICATE, (ruint16)hssize,
          server->server.epoch, server->server.seqno, server->server.msgseq,
          0, (ruint32)hssize);
      hdrsize = R_DTLS_RECORD_HDR_SIZE;
    } else {
      ret = r_tls_write_handshake (info.data, info.size, &size,
          server->version, R_TLS_HANDSHAKE_TYPE_CERTIFICATE, (ruint16)hssize);
      hdrsize = R_TLS_RECORD_HDR_SIZE;
    }

    if (ret == R_TLS_ERROR_OK) {
      _r_write_u24 (&info.data[size], (ruint32)(24 / 8 + certsize)); size += 24 / 8;
      _r_write_u24 (&info.data[size],          (ruint32)certsize); size += 24 / 8;

      r_tls_server_hs_fold (server, info.data + hdrsize, size - hdrsize);

      r_buffer_unmap (buf, &info);
      r_buffer_set_size (buf, size);
      r_buffer_append_mem_from_buffer (buf, certbuf);

      r_buffer_map (certbuf, &info, R_MEM_MAP_READ);
      R_LOG_TRACE ("Updating HS hash with ServerCertificate %u bytes",
          (ruint)(size - hdrsize + info.size));
      r_tls_server_hs_fold (server, info.data, info.size);
      r_buffer_unmap (certbuf, &info);

      ret = r_tls_server_send_record (server, buf);
    } else {
      r_buffer_unmap (buf, &info);
    }
  } else {
    ret = R_TLS_ERROR_OOM;
  }

  r_buffer_unref (buf);
  r_buffer_unref (certbuf);
  return ret;
}

/* CertificateStatus (RFC 6066, 8): status_type(1), which is ocsp(1), and
 * OCSPResponse<1..2^24-1>. */
static RTLSError
r_tls_server_write_certificate_status (RTLSServer * server)
{
  RBuffer * buf;
  RTLSError ret;
  RMemMapInfo info;
  rboolean dtls = r_tls_version_is_dtls (server->version);
  rsize hdrsize = dtls ? R_DTLS_RECORD_HDR_SIZE : R_TLS_RECORD_HDR_SIZE;
  rsize bodylen = 4 + server->ocsp_len, size;

  if (!r_tls_server_staples_ocsp (server))
    return R_TLS_ERROR_NOT_NEEDED;

  R_LOG_DEBUG ("%p - server certificate status", server);

  if ((buf = r_buffer_new_alloc (NULL, hdrsize + R_DTLS_HS_HDR_SIZE + bodylen, NULL)) == NULL)
    return R_TLS_ERROR_OOM;

  if (r_buffer_map (buf, &info, R_MEM_MAP_WRITE)) {
    if (dtls)
      ret = r_dtls_write_handshake (info.data, info.size, &size,
          server->version, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_STATUS, (ruint16)bodylen,
          server->server.epoch, server->server.seqno, server->server.msgseq,
          0, (ruint32)bodylen);
    else
      ret = r_tls_write_handshake (info.data, info.size, &size,
          server->version, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_STATUS, (ruint16)bodylen);

    if (ret == R_TLS_ERROR_OK) {
      info.data[size] = 1;
      _r_write_u24 (&info.data[size + 1], (ruint32)server->ocsp_len);
      r_memcpy (&info.data[size + 4], server->ocsp_response, server->ocsp_len);
      size += bodylen;
      r_tls_server_hs_fold (server, info.data + hdrsize, size - hdrsize);
    }
    r_buffer_unmap (buf, &info);
    if (ret == R_TLS_ERROR_OK) {
      r_buffer_set_size (buf, size);
      ret = r_tls_server_send_record (server, buf);
    }
  } else {
    ret = R_TLS_ERROR_OOM;
  }

  r_buffer_unref (buf);
  return ret;
}

static RTLSError
r_tls_server_write_key_exchange (RTLSServer * server)
{
  RBuffer * buf;
  RTLSError ret;
  RMemMapInfo info;
  ruint8 point[R_TLS_ECDHE_POINT_MAX];  /* SEC 1 uncompressed, up to P-521 */
  ruint8 tbs[2 * R_TLS_HELLO_RANDOM_BYTES + 4 + sizeof (point)];
  ruint8 sig[512];
  rsize tbslen = 0, sigsize = sizeof (sig);
  ruint8 pointlen;
  RTLSSupportedGroup named_curve;

  /* Only ephemeral (ECDHE) suites send a ServerKeyExchange; static RSA does
   * not, and the orchestrator only bumps the message sequence when we do. */
  if (!server->ecdhe)
    return R_TLS_ERROR_NOT_NEEDED;
  if (server->privkey == NULL)
    return R_TLS_ERROR_NO_CERTIFICATE;

  named_curve = (RTLSSupportedGroup)server->ecdhe_curve;

  if ((server->ecdhe_key = r_tls_ecdhe_keygen (server->ecdhe_curve, server->prng)) == NULL)
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  if (!r_tls_ecdhe_point_write (server->ecdhe_key, server->ecdhe_curve,
        point, sizeof (point), &pointlen))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;

  /* The signature covers client_random || server_random || ECParameters ||
   * ECPoint -- not the handshake transcript. */
  r_memcpy (tbs + tbslen, server->hello.random, R_TLS_HELLO_RANDOM_BYTES);
  tbslen += R_TLS_HELLO_RANDOM_BYTES;
  r_memcpy (tbs + tbslen, server->servrandom, R_TLS_HELLO_RANDOM_BYTES);
  tbslen += R_TLS_HELLO_RANDOM_BYTES;
  tbs[tbslen++] = R_TLS_EC_TYPE_NAMED_CURVE;
  r_store_be16 (tbs + tbslen, (ruint16)named_curve); tbslen += sizeof (ruint16);
  tbs[tbslen++] = pointlen;
  r_memcpy (tbs + tbslen, point, pointlen); tbslen += pointlen;

  if ((ret = r_tls_sign (server->privkey, server->prng, server->cv_scheme,
          tbs, tbslen, sig, &sigsize)) != R_TLS_ERROR_OK)
    return ret;

  R_LOG_DEBUG ("%p - server key exchange (ECDHE)", server);

  if ((buf = r_tls_server_alloc_buffer (server)) == NULL)
    return R_TLS_ERROR_OOM;

  if (r_buffer_map (buf, &info, R_MEM_MAP_WRITE)) {
    rsize hssize, bodylen;
    ruint8 hdrsize = r_tls_version_is_dtls (server->version) ?
        R_DTLS_RECORD_HDR_SIZE : R_TLS_RECORD_HDR_SIZE;

    /* curve_type(1)+named_curve(2)+plen(1)+point + scheme(2)+siglen(2)+sig */
    bodylen = 1 + 2 + 1 + (rsize)pointlen + 2 + 2 + sigsize;
    if (r_tls_version_is_dtls (server->version)) {
      ret = r_dtls_write_handshake (info.data, info.size, &hssize,
          server->version, R_TLS_HANDSHAKE_TYPE_SERVER_KEY_EXCHANGE, (ruint16)bodylen,
          server->server.epoch, server->server.seqno, server->server.msgseq,
          0, (ruint32)bodylen);
    } else {
      ret = r_tls_write_handshake (info.data, info.size, &hssize,
          server->version, R_TLS_HANDSHAKE_TYPE_SERVER_KEY_EXCHANGE, (ruint16)bodylen);
    }

    if (ret == R_TLS_ERROR_OK &&
        (ret = r_tls_write_hs_server_key_exchange_ecdhe (info.data + hssize,
            info.size - hssize, &bodylen, R_TLS_EC_TYPE_NAMED_CURVE, named_curve,
            point, pointlen, server->cv_scheme,
            sig, (ruint16)sigsize)) == R_TLS_ERROR_OK) {
      r_tls_server_hs_fold (server, info.data + hdrsize,
          (hssize + bodylen) - hdrsize);
      r_buffer_unmap (buf, &info);
      r_buffer_set_size (buf, hssize + bodylen);
      ret = r_tls_server_send_record (server, buf);
    } else {
      r_buffer_unmap (buf, &info);
    }
  } else {
    ret = R_TLS_ERROR_OOM;
  }

  r_buffer_unref (buf);
  return ret;
}

static RTLSError
r_tls_server_write_cert_req (RTLSServer * server)
{
  static const ruint8 certtypes[] = {
    R_TLS_CLIENT_CERT_TYPE_ECDSA_SIGN, R_TLS_CLIENT_CERT_TYPE_RSA_SIGN };
  RTLSSignatureScheme schemes[R_TLS_SIGN_SCHEMES_MAX];
  ruint16 nschemes = r_tls_sign_schemes (FALSE, schemes);
  RBuffer * buf;
  RTLSError ret;
  RMemMapInfo info;

  /* Only request a client certificate when mutual TLS is configured. */
  if (server->client_cert_mode == R_TLS_CLIENT_CERT_MODE_NONE)
    return R_TLS_ERROR_NOT_NEEDED;

  R_LOG_DEBUG ("%p - server certificate request", server);

  if ((buf = r_tls_server_alloc_buffer (server)) == NULL)
    return R_TLS_ERROR_OOM;

  if (r_buffer_map (buf, &info, R_MEM_MAP_WRITE)) {
    rsize hssize, bodylen;
    ruint8 hdrsize = r_tls_version_is_dtls (server->version) ?
        R_DTLS_RECORD_HDR_SIZE : R_TLS_RECORD_HDR_SIZE;

    /* cert-type count(1) + types + sig-scheme len(2) + schemes + CA len(2) */
    bodylen = 1 + R_N_ELEMENTS (certtypes) +
        2 + nschemes * sizeof (ruint16) + 2;
    if (r_tls_version_is_dtls (server->version)) {
      ret = r_dtls_write_handshake (info.data, info.size, &hssize,
          server->version, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST, (ruint16)bodylen,
          server->server.epoch, server->server.seqno, server->server.msgseq,
          0, (ruint32)bodylen);
    } else {
      ret = r_tls_write_handshake (info.data, info.size, &hssize,
          server->version, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST, (ruint16)bodylen);
    }

    if (ret == R_TLS_ERROR_OK &&
        (ret = r_tls_write_hs_certificate_request (info.data + hssize,
            info.size - hssize, &bodylen, certtypes, R_N_ELEMENTS (certtypes),
            schemes, nschemes, NULL, 0)) == R_TLS_ERROR_OK) {
      r_tls_server_hs_fold (server, info.data + hdrsize,
          (hssize + bodylen) - hdrsize);
      r_buffer_unmap (buf, &info);
      r_buffer_set_size (buf, hssize + bodylen);
      ret = r_tls_server_send_record (server, buf);
    } else {
      r_buffer_unmap (buf, &info);
    }
  } else {
    ret = R_TLS_ERROR_OOM;
  }

  r_buffer_unref (buf);
  return ret;
}

static RTLSError
r_tls_server_write_change_cipher (RTLSServer * server)
{
  RBuffer * buf;
  RTLSError ret;
  rsize size;
  RMemMapInfo info;

  R_LOG_DEBUG ("%p - server change cipher", server);

  if ((buf = r_tls_server_alloc_buffer (server)) == NULL)
    return R_TLS_ERROR_OOM;

  if (r_buffer_map (buf, &info, R_MEM_MAP_WRITE)) {
    if (r_tls_version_is_dtls (server->version)) {
      ret = r_dtls_write_change_cipher (info.data, info.size, &size,
          server->version, server->server.epoch, server->server.seqno);
    } else {
      ret = r_tls_write_change_cipher (info.data, info.size, &size,
          server->version);
    }
    r_buffer_unmap (buf, &info);
    r_buffer_set_size (buf, size);

    if (ret == R_TLS_ERROR_OK) {
      if ((ret = r_tls_server_send_record (server, buf)) == R_TLS_ERROR_OK) {
        server->server.epoch++;
        server->server.seqno0 = server->server.seqno;
        server->server.seqno = 0;
      }
    }
  } else {
    ret = R_TLS_ERROR_OOM;
  }

  r_buffer_unref (buf);
  return ret;
}

/* Serialized session state sealed inside a ticket (format version 3):
 *   version(1) | protocol(2) | cipher_suite(2) | ems(1) | issued_at(8) | ms(48) |
 *   server_name(32)
 * issued_at is a wall-clock nanosecond stamp so the open side can enforce
 * expiry. r_tls_server_open_session_ticket parses the same layout. */
#define R_TLS_TICKET_STATE_VERSION    3
#define R_TLS_TICKET_NAME_SIZE        32
#define R_TLS_TICKET_STATE_SIZE       (1 + 2 + 2 + 1 + 8 + 48 + R_TLS_TICKET_NAME_SIZE)

/* Wall-clock 'now' for ticket issued-at / expiry. A synthetic loop clock drives
 * it deterministically (tests advance it); a real loop clock is monotonic and
 * unsuitable for cross-process ticket expiry, so production uses wall-clock. */
static RClockTime
r_tls_server_now (const RTLSServer * server)
{
  RClock * clock;

  if (server->loop != NULL &&
      (clock = r_ev_loop_get_clock (server->loop)) != NULL &&
      r_clock_is_synthetic (clock))
    return r_clock_get_time (clock);

  return r_time_get_ts_wallclock ();
}

/* What a ticket has of a name, which can be of any length, and NULL for none: its
 * SHA-256. */
static rboolean
r_tls_server_ticket_name (const rchar * name, rsize size, ruint8 * out)
{
  RMsgDigest * md;
  rboolean ret;

  if ((md = r_msg_digest_new_sha256 ()) == NULL)
    return FALSE;
  ret = (size == 0 || r_msg_digest_update (md, name, size)) &&
      r_msg_digest_get_data (md, out, R_TLS_TICKET_NAME_SIZE, NULL);
  r_msg_digest_free (md);
  return ret;
}

static rboolean
r_tls_server_ticket_name_matches (const ruint8 * ticket, const rchar * name, rsize size)
{
  ruint8 expect[R_TLS_TICKET_NAME_SIZE];

  return r_tls_server_ticket_name (name, size, expect) &&
      r_memcmp (ticket, expect, sizeof (expect)) == 0;
}

/* Mint the opaque session ticket: serialize the session state needed to resume
 * and seal it under the shared key store. The ticket stays opaque to the
 * client; only a server sharing the same RTLSSessionTicketKeys can open it. */
static RTLSError
r_tls_server_create_session_ticket (RTLSServer * server)
{
  ruint8 plain[R_TLS_TICKET_STATE_SIZE];
  ruint8 * ticket;
  rsize ticketsize;

  plain[0] = R_TLS_TICKET_STATE_VERSION;
  r_store_be16 (&plain[1], (ruint16)server->version);
  r_store_be16 (&plain[3], (ruint16)server->csinfo->suite);
  plain[5] = server->support_ext_master_secret ? 1 : 0;
  r_store_be64 (&plain[6], (ruint64)r_tls_server_now (server));
  r_memcpy (&plain[14], server->mastersecret, sizeof (server->mastersecret));

  if (!r_tls_server_ticket_name (server->sni, r_strlen (server->sni),
        &plain[14 + sizeof (server->mastersecret)]) ||
      !r_tls_session_ticket_keys_seal (server->ticket_keys, plain,
        sizeof (plain), &ticket, &ticketsize)) {
    r_memclear_secure (plain, sizeof (plain));
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  }
  r_memclear_secure (plain, sizeof (plain));

  /* The NewSessionTicket carries the ticket length as a 16-bit field. */
  if (ticketsize > RUINT16_MAX) {
    r_free (ticket);
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  }

  r_free (server->ticket);
  server->ticket = ticket;
  server->ticketsize = (ruint16)ticketsize;
  return R_TLS_ERROR_OK;
}

static RTLSError
r_tls_server_write_new_session_ticket (RTLSServer * server)
{
  RBuffer * buf;
  RTLSError ret;
  RMemMapInfo info;

  if (!server->support_new_session_ticket || !r_tls_server_uses_tickets (server))
    return R_TLS_ERROR_NOT_NEEDED;

  if (server->ticketsize == 0 &&
      (ret = r_tls_server_create_session_ticket (server)) != R_TLS_ERROR_OK)
    return ret;

  R_LOG_DEBUG ("%p - server new session ticket", server);

  if ((buf = r_tls_server_alloc_buffer (server)) == NULL)
    return R_TLS_ERROR_OOM;

  if (r_buffer_map (buf, &info, R_MEM_MAP_WRITE)) {
    rsize hssize, ntsize;
    ruint8 hdrsize = r_tls_version_is_dtls (server->version) ?
        R_DTLS_RECORD_HDR_SIZE : R_TLS_RECORD_HDR_SIZE;

    ntsize = sizeof (ruint32) + sizeof (ruint16) + server->ticketsize;
    if (r_tls_version_is_dtls (server->version)) {
      ret = r_dtls_write_handshake (info.data, info.size, &hssize,
          server->version, R_TLS_HANDSHAKE_TYPE_NEW_SESSION_TICKET, (ruint16)ntsize,
          server->server.epoch, server->server.seqno, server->server.msgseq,
          0, (ruint32)ntsize);
    } else {
      ret = r_tls_write_handshake (info.data, info.size, &hssize,
          server->version, R_TLS_HANDSHAKE_TYPE_NEW_SESSION_TICKET, (ruint16)ntsize);
    }

    if (ret == R_TLS_ERROR_OK) {
      if ((ret = r_tls_write_hs_new_session_ticket (info.data + hssize,
            info.size - hssize, &ntsize, R_TLS_SESSION_TICKET_LIFETIME,
            server->ticket, server->ticketsize)) == R_TLS_ERROR_OK) {
        /* The NewSessionTicket precedes the server Finished, so it is part of
         * that Finished's transcript hash. */
        r_tls_server_hs_fold (server, info.data + hdrsize,
            hssize + ntsize - hdrsize);
        r_buffer_unmap (buf, &info);
        r_buffer_set_size (buf, hssize + ntsize);

        ret = r_tls_server_send_record (server, buf);
      } else {
        r_buffer_unmap (buf, &info);
      }
    } else {
      r_buffer_unmap (buf, &info);
    }
  } else {
    ret = R_TLS_ERROR_OOM;
  }

  r_buffer_unref (buf);
  return ret;
}

static RTLSError
r_tls_server_write_finished (RTLSServer * server)
{
  RBuffer * buf;
  RTLSError ret;
  rsize size;
  RMemMapInfo info;
  ruint8 hdrsize = r_tls_version_is_dtls (server->version) ?
      R_DTLS_RECORD_HDR_SIZE : R_TLS_RECORD_HDR_SIZE;

  R_LOG_DEBUG ("%p - server finished", server);

  if ((buf = r_tls_server_alloc_buffer (server)) == NULL)
    return R_TLS_ERROR_OOM;

  if (r_buffer_map (buf, &info, R_MEM_MAP_WRITE)) {
    rsize verifysize = 12, hashsize = r_msg_digest_size (server->hshash);
    ruint8 * hash = r_alloca (hashsize);
    rboolean haveh;

    /* On a resumed handshake the server Finished is sent before the client's,
     * so its verify_data covers the transcript so far and the digest must stay
     * open to absorb the server Finished (below) for the client-Finished check.
     * read it without finalizing. The full handshake sends its Finished last,
     * so it may finalize the digest here. */
    haveh = server->resumed ?
        r_msg_digest_get_data (server->hshash, hash, hashsize, NULL) :
        (r_msg_digest_finish (server->hshash) &&
         r_msg_digest_get_data (server->hshash, hash, hashsize, NULL));

    if (haveh) {
      if (r_tls_version_is_dtls (server->version)) {
        ret = r_dtls_write_handshake (info.data, info.size, &size,
            server->version, R_TLS_HANDSHAKE_TYPE_FINISHED, (ruint16)verifysize,
            server->server.epoch, server->server.seqno, server->server.msgseq,
            0, (ruint32)verifysize);
      } else {
        ret = r_tls_write_handshake (info.data, info.size, &size,
            server->version, R_TLS_HANDSHAKE_TYPE_FINISHED, (ruint16)verifysize);
      }
      if (ret == R_TLS_ERROR_OK &&
          (ret = server->prf (info.data + size, verifysize,
                              server->mastersecret, sizeof (server->mastersecret),
                              R_STR_WITH_SIZE_ARGS ("server finished"),
                              hash, hashsize, NULL)) == R_TLS_ERROR_OK) {
        /* Fold the server Finished into the transcript the client Finished
         * will be verified against (resume path only; the full path has
         * already finalized the digest). */
        if (server->resumed)
          r_tls_server_hs_fold (server, info.data + hdrsize,
              (size + verifysize) - hdrsize);
        r_buffer_unmap (buf, &info);
        size += verifysize;
        r_buffer_set_size (buf, size);

        ret = r_tls_server_send_record (server, buf);
      } else {
        r_buffer_unmap (buf, &info);
      }
    } else {
      r_buffer_unmap (buf, &info);
      ret = R_TLS_ERROR_HANDSHAKE_FAILURE;;
    }
  } else {
    ret = R_TLS_ERROR_OOM;
  }

  r_buffer_unref (buf);
  return ret;
}

static rboolean
r_tls_server_default_cipher_suites (rpointer ctx, RTLSVersion ver,
    RTLSCipherSuite * cs, rsize * count)
{
  const RTLSCipherSuite preferred[] = { R_TLS_DEFAULT_CIPHER_SUITES };

  (void)ctx;
  (void)ver;

  *count = MIN (*count, R_N_ELEMENTS (preferred));
  r_memcpy (cs, preferred, *count * sizeof (RTLSCipherSuite));

  return TRUE;
}

/* Pick a named curve for ECDHE from the ClientHello's supported_groups, gated
 * by the curves we can do. A Weierstrass curve additionally needs the peer
 * to accept uncompressed points (ec_point_formats); per RFC 4492 5.1 an absent
 * extension implies uncompressed is acceptable. Point formats do not apply to
 * the Montgomery curves (RFC 8422 5.1.2). Returns the first usable group in
 * client order, or FALSE if none. */
static rboolean
r_tls_server_nego_ecdhe_curve (RTLSServer * server, REcurveID * out)
{
  RTLSHelloExt ext = R_TLS_HELLO_EXT_INIT;
  RTLSError r;
  rboolean have_uncompressed = TRUE;
  ruint16 n, i;

  for (r = r_tls_hello_msg_extension_first (&server->hello, &ext);
      r == R_TLS_ERROR_OK;
      r = r_tls_hello_msg_extension_next (&server->hello, &ext)) {
    if (ext.type == R_TLS_EXT_TYPE_EC_POINT_FORMATS) {
      have_uncompressed = FALSE;
      n = r_tls_hello_ext_ec_point_format_count (&ext);
      for (i = 0; i < n; i++) {
        if (r_tls_hello_ext_ec_point_format (&ext, i) ==
            R_TLS_EC_POINT_FORMAT_UNCOMPRESSED) {
          have_uncompressed = TRUE;
          break;
        }
      }
      break;
    }
  }

  for (r = r_tls_hello_msg_extension_first (&server->hello, &ext);
      r == R_TLS_ERROR_OK;
      r = r_tls_hello_msg_extension_next (&server->hello, &ext)) {
    if (ext.type == R_TLS_EXT_TYPE_SUPPORTED_GROUPS) {
      n = r_tls_hello_ext_supported_groups_count (&ext);
      for (i = 0; i < n; i++) {
        RTLSSupportedGroup group = r_tls_hello_ext_supported_group (&ext, i);
        REcurveID c;
        if (r_tls_ecdhe_group_to_curve (group, &c) &&
            (r_tls_ecdhe_curve_is_montgomery (c) || have_uncompressed) &&
            r_tls_ke_group_supported (group)) {
          *out = c;
          return TRUE;
        }
      }
      break;
    }
  }

  return FALSE;
}

/* Pull the SNI host_name out of the ClientHello into server->sni, before
 * negotiation, so a server_name callback can select the cert (and per-host
 * cipher preference) it drives. RFC 6066: ServerNameList<1..> of
 * { NameType(1), HostName<1..> }; keep the first host_name entry. SNI is
 * advisory, so a malformed list is ignored rather than fatal (bounds checked). */
static void
r_tls_server_parse_sni (RTLSServer * server)
{
  RTLSHelloExt hsext = R_TLS_HELLO_EXT_INIT;
  RTLSError r;

  r_free (server->sni);
  server->sni = NULL;
  for (r = r_tls_hello_msg_extension_first (&server->hello, &hsext);
      r == R_TLS_ERROR_OK;
      r = r_tls_hello_msg_extension_next (&server->hello, &hsext)) {
    ruint16 listlen, namelen;

    if (hsext.type != R_TLS_EXT_TYPE_SERVER_NAME)
      continue;
    if (hsext.len < 2)
      break;
    listlen = r_load_be16 (hsext.data);
    if ((rsize) listlen + 2 <= hsext.len && listlen >= 3 &&
        hsext.data[2] == 0 /* host_name */) {
      namelen = r_load_be16 (hsext.data + 3);
      if ((rsize) namelen + 3 <= (rsize) listlen)
        server->sni = r_strndup ((const rchar *) (hsext.data + 5), namelen);
    }
    break;
  }
}

/* ---- TLS 1.3 (RFC 8446) 1-RTT handshake ------------------------------- */

static rboolean
r_tls_server_find_ext (const RTLSServer * server, RTLSExtensionType type,
    RTLSHelloExt * out)
{
  RTLSHelloExt e = R_TLS_HELLO_EXT_INIT;
  RTLSError r;

  for (r = r_tls_hello_msg_extension_first (&server->hello, &e);
      r == R_TLS_ERROR_OK;
      r = r_tls_hello_msg_extension_next (&server->hello, &e)) {
    if (e.type == (ruint16) type) {
      *out = e;
      return TRUE;
    }
  }
  return FALSE;
}

/* The client's record_size_limit (RFC 8449) caps the plaintext we send. */
static RTLSError
r_tls_server_nego_record_size_limit (RTLSServer * server)
{
  RTLSHelloExt ext = R_TLS_HELLO_EXT_INIT;

  server->peer_record_size_limit = 0;
  if (!r_tls_server_find_ext (server, R_TLS_EXT_TYPE_RECORD_SIZE_LIMIT, &ext))
    return R_TLS_ERROR_OK;
  if (ext.len != sizeof (ruint16))
    return R_TLS_ERROR_CORRUPT_RECORD;
  if (r_load_be16 (ext.data) < 64)
    return R_TLS_ERROR_ILLEGAL_PARAMETER;

  server->peer_record_size_limit = r_load_be16 (ext.data);
  return R_TLS_ERROR_OK;
}

/* Whether the client asks for an OCSP response (RFC 6066, 8) and for SCTs
 * (RFC 6962, 3.3.1) with the certificate. */
static void
r_tls_server_nego_cert_exts (RTLSServer * server)
{
  RTLSHelloExt ext = R_TLS_HELLO_EXT_INIT;

  server->status_request_offered =
      r_tls_server_find_ext (server, R_TLS_EXT_TYPE_STATUS_REQUEST, &ext) &&
      ext.len > 0 && ext.data[0] == 1 /* ocsp */;
  server->sct_offered =
      r_tls_server_find_ext (server, R_TLS_EXT_TYPE_SIGNED_CERTIFICATE_TIMESTAMP, &ext);
}

/* Whether the ClientHello's supported_groups lists @group. */
static rboolean
r_tls_server_client_offers_group (const RTLSServer * server,
    RTLSSupportedGroup group)
{
  RTLSHelloExt sg = R_TLS_HELLO_EXT_INIT;
  ruint16 n, i;

  if (!r_tls_server_find_ext (server, R_TLS_EXT_TYPE_SUPPORTED_GROUPS, &sg))
    return FALSE;
  n = r_tls_hello_ext_supported_groups_count (&sg);
  for (i = 0; i < n; i++)
    if (r_tls_hello_ext_supported_group (&sg, i) == group)
      return TRUE;
  return FALSE;
}

/* The first group in the ClientHello's supported_groups that we can do, or 0. */
static RTLSSupportedGroup
r_tls_server_first_common_group (const RTLSServer * server)
{
  RTLSHelloExt sg = R_TLS_HELLO_EXT_INIT;
  ruint16 n, i;

  if (!r_tls_server_find_ext (server, R_TLS_EXT_TYPE_SUPPORTED_GROUPS, &sg))
    return 0;
  n = r_tls_hello_ext_supported_groups_count (&sg);
  for (i = 0; i < n; i++) {
    RTLSSupportedGroup group = r_tls_hello_ext_supported_group (&sg, i);
    if (r_tls_ke_group_supported (group))
      return group;
  }
  return 0;
}

/* Read the client's key_share for @group into a public key, or NULL when the
 * client offered no share for that group. */
static RCryptoKey *
r_tls_server_read_key_share (const RTLSServer * server, RTLSSupportedGroup group)
{
  RTLSHelloExt ks = R_TLS_HELLO_EXT_INIT;
  RTLSKeyShareEntry entry = R_TLS_KEY_SHARE_ENTRY_INIT;
  RTLSError r;

  if (!r_tls_server_find_ext (server, R_TLS_EXT_TYPE_KEY_SHARE, &ks))
    return NULL;
  for (r = r_tls_hello_ext_key_share_first (&ks, &entry); r == R_TLS_ERROR_OK;
      r = r_tls_hello_ext_key_share_next (&ks, &entry)) {
    if (entry.group == group)
      return r_tls_ke_pub_read (group, entry.key, entry.len);
  }
  return NULL;
}

/* Session state sealed inside a TLS 1.3 resumption ticket (format version 6):
 *   version(1) | protocol(2) | cipher_suite(2) | issued_at(8) | age_add(4) |
 *   alpn(32) | nonce_len(1) | nonce | resumption_master_secret(HashLen)
 * The nonce and res_master together yield the PSK, which is not the same for TLS
 * and DTLS; issued_at bounds expiry and cipher_suite fixes the hash (so HashLen).
 * Distinct from the 1.2 layout. */
#define R_TLS_TICKET13_STATE_VERSION  6
#define R_TLS_TICKET13_NONCE_SIZE     4
#define R_TLS_TICKET13_STATE_HDR_SIZE (1 + 2 + 2 + 8 + 4 + R_TLS_TICKET_NAME_SIZE + 1)
#define R_TLS_TICKET13_STATE_MAX      (R_TLS_TICKET13_STATE_HDR_SIZE + \
    R_TLS_TICKET13_NONCE_SIZE + R_TLS13_SECRET_MAX)

/* 0-RTT anti-replay window (RFC 8446 8.2): a resumption whose reported ticket
 * age differs from the elapsed time since issue by more than this is refused
 * early data, which also bounds how long the strike register must remember an
 * accepted ClientHello. */
#define R_TLS13_EARLY_DATA_WINDOW     (10 * R_SECOND)

/* How much rejected 0-RTT data we discard, unless the server is set up to take more,
 * before we fail the record (bounds a peer that streams undecryptable data). */
#define R_TLS13_EARLY_DATA_SKIP_MAX   16384

/* Seal the resumption state (res_master + @nonce, keyed to the negotiated
 * suite) into an opaque ticket under the shared key store. */
static RTLSError
r_tls_server_create_session_ticket13 (RTLSServer * server,
    const ruint8 * nonce, ruint8 noncelen, ruint32 age_add)
{
  ruint8 plain[R_TLS_TICKET13_STATE_MAX];
  ruint8 * ticket;
  rsize ticketsize, n = 0, hlen = r_msg_digest_type_size (server->cs13_hash);

  plain[n++] = R_TLS_TICKET13_STATE_VERSION;
  r_store_be16 (&plain[n], (ruint16) server->version); n += 2;
  r_store_be16 (&plain[n], (ruint16) server->cs13_suite); n += 2;
  r_store_be64 (&plain[n], (ruint64) r_tls_server_now (server)); n += 8;
  /* The age_add lets us recover the client's real ticket age for the 0-RTT
   * freshness check on resume (RFC 8446 8.2). */
  r_store_be32 (&plain[n], age_add); n += 4;
  /* And this is for that data as well (RFC 8446 4.2.10). */
  if (!r_tls_server_ticket_name (server->alpn_selected, server->alpn_selected_len, &plain[n]))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  n += R_TLS_TICKET_NAME_SIZE;
  plain[n++] = noncelen;
  r_memcpy (&plain[n], nonce, noncelen); n += noncelen;
  r_memcpy (&plain[n], server->sched13.res_master, hlen); n += hlen;

  if (!r_tls_session_ticket_keys_seal (server->ticket_keys, plain, n,
        &ticket, &ticketsize)) {
    r_memclear_secure (plain, sizeof (plain));
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  }
  r_memclear_secure (plain, sizeof (plain));
  if (ticketsize > RUINT16_MAX) {
    r_free (ticket);
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  }

  r_free (server->ticket);
  server->ticket = ticket;
  server->ticketsize = (ruint16) ticketsize;
  return R_TLS_ERROR_OK;
}

/* Compute the pre_shared_key binder over the truncated ClientHello (RFC 8446
 * 4.2.11.2): the transcript up to the binders-list length field, which starts
 * with this message unless a HelloRetryRequest came before it, with the given
 * PSK's binder key. */
static rboolean
r_tls_server_psk_binder (RTLSServer * server, const RTLSHelloExt * psk,
    const ruint8 * chstart, ruint8 * out)
{
  RTLS13Schedule sched;
  ruint8 bhash[R_TLS13_SECRET_MAX], bk[R_TLS13_SECRET_MAX], finkey[R_TLS13_SECRET_MAX];
  const ruint8 * binders = r_tls_hello_ext_psk_binders_start (psk);
  rboolean ok;

  if (binders == NULL || chstart == NULL || binders < chstart)
    return FALSE;

  if (!r_dtls13_binder_hash (server->cs13_hash,
        r_tls_version_is_dtls (server->version),
        server->hrr_sent ? server->hshash : NULL, chstart, binders, bhash))
    return FALSE;

  ok = r_tls13_schedule_init_full (&sched, server->cs13_hash, server->version,
          server->psk13, server->psk13_len) &&
       r_tls13_binder_key (&sched, bk) &&
       r_tls13_finished_key_full (server->cs13_hash, server->version, bk, finkey) &&
       r_tls13_verify_data (server->cs13_hash, finkey, bhash, out);
  r_memclear_secure (&sched, sizeof (sched));
  return ok;
}

/* Whether a resumption's reported ticket age is fresh enough to accept 0-RTT
 * (RFC 8446 8.2). The client sends obfuscated_ticket_age = real_age_ms + age_add
 * (mod 2^32); recovering the real age and comparing it to the time elapsed since
 * we issued the ticket rejects a replayed ClientHello, whose age is fixed while
 * the elapsed time grows past the window. That is from @until, which is later
 * than a window from now when the client's clock is ahead. */
static rboolean
r_tls_server_early_data_fresh (ruint32 obfuscated_age, ruint32 age_add,
    RClockTime issued, RClockTime now, RClockTime * until)
{
  ruint32 reported_ms = obfuscated_age - age_add;   /* mod 2^32 wraps naturally */
  ruint64 elapsed_ms = (now - issued) / R_MSECOND;
  ruint64 window_ms = R_TLS13_EARLY_DATA_WINDOW / R_MSECOND;
  ruint64 diff = (elapsed_ms > reported_ms) ?
      elapsed_ms - reported_ms : (ruint64) reported_ms - elapsed_ms;

  *until = issued + (reported_ms + window_ms + 1) * R_MSECOND;
  return diff <= window_ms;
}

/* Accept a 1.3 PSK resumption offer. Requires psk_key_exchange_modes offering
 * psk_dhe_ke and a pre_shared_key whose first identity opens under our key
 * store; the ticket's suite must match and it must be unexpired, and the binder
 * must verify. Sets server->resumed13 / psk13 / selected_identity13 on success.
 * Returns NOT_NEEDED to decline (fall back to a full handshake), OK to resume,
 * or a fatal error if a valid identity carries a bad binder. */
static RTLSError
r_tls_server_try_resume13 (RTLSServer * server)
{
  RTLSHelloExt modes = R_TLS_HELLO_EXT_INIT, psk = R_TLS_HELLO_EXT_INIT;
  RTLSPskIdentity ident = R_TLS_PSK_IDENTITY_INIT;
  ruint8 plain[R_TLS_TICKET13_STATE_MAX], expect[R_TLS13_SECRET_MAX];
  const ruint8 * nonce, * binder;
  ruint8 noncelen, binderlen;
  rsize plainlen, hlen = r_msg_digest_type_size (server->cs13_hash);
  RTLSCipherSuite suite;
  RClockTime issued, now;
  ruint32 age_add;
  rboolean same_alpn;

  server->resumed13 = FALSE;

  if (!r_tls_server_uses_tickets (server) ||
      !r_tls_server_find_ext (server, R_TLS_EXT_TYPE_PSK_KEY_EXCHANGE_MODES, &modes) ||
      !r_tls_hello_ext_psk_ke_modes_contains (&modes, R_TLS_PSK_KE_MODE_PSK_DHE_KE) ||
      !r_tls_server_find_ext (server, R_TLS_EXT_TYPE_PRE_SHARED_KEY, &psk))
    return R_TLS_ERROR_NOT_NEEDED;

  /* Try the first offered identity (this cut offers a single ticket). */
  if (r_tls_hello_ext_psk_identity_first (&psk, &ident) != R_TLS_ERROR_OK ||
      !r_tls_session_ticket_keys_open (server->ticket_keys, ident.identity,
          ident.len, plain, sizeof (plain), &plainlen))
    return R_TLS_ERROR_NOT_NEEDED;   /* unknown / stale key: full handshake */

  /* version | protocol | suite | issued_at | age_add | alpn | nonce_len | nonce |
   * res_master(hlen). */
  if (plainlen < R_TLS_TICKET13_STATE_HDR_SIZE ||
      plain[0] != R_TLS_TICKET13_STATE_VERSION ||
      r_load_be16 (&plain[1]) != (ruint16) server->version)
    goto decline;
  suite = (RTLSCipherSuite) r_load_be16 (&plain[3]);
  issued = (RClockTime) r_load_be64 (&plain[5]);
  age_add = r_load_be32 (&plain[13]);
  same_alpn = r_tls_server_ticket_name_matches (&plain[17],
      server->alpn_selected, server->alpn_selected_len);
  noncelen = plain[17 + R_TLS_TICKET_NAME_SIZE];
  if ((rsize) R_TLS_TICKET13_STATE_HDR_SIZE + noncelen + hlen != plainlen ||
      suite != server->cs13_suite)
    goto decline;
  nonce = &plain[R_TLS_TICKET13_STATE_HDR_SIZE];

  now = r_tls_server_now (server);
  if (now < issued ||
      now - issued > (RClockTime) R_TLS_SESSION_TICKET_LIFETIME * R_SECOND)
    goto decline;

  /* PSK = HKDF-Expand-Label(res_master, "resumption", nonce). */
  if (!r_tls13_resumption_psk_full (server->cs13_hash, server->version,
        nonce + noncelen, nonce, noncelen, server->psk13))
    goto decline;
  server->psk13_len = hlen;
  r_memclear_secure (plain, sizeof (plain));

  /* The binder proves the client holds the PSK: a valid ticket with a bad
   * binder is an attack, so fail fatally rather than falling back. The handshake
   * message starts one header + legacy_version (2) before the random; the header
   * is 12 bytes for DTLS, 4 for TLS. */
  if (r_tls_hello_ext_psk_binder (&psk, 0, &binder, &binderlen) != R_TLS_ERROR_OK ||
      !r_tls_server_psk_binder (server, &psk, server->hello.random -
          (r_tls_version_is_dtls (server->version) ? R_DTLS_HS_HDR_SIZE + 2
                                                    : R_TLS_HS_HDR_SIZE + 2), expect))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  if (binderlen != hlen || r_memcmp_ct (binder, expect, hlen) != 0)
    return R_TLS_ERROR_HS_VERIFICATION_FAILED;

  server->resumed13 = TRUE;
  server->selected_identity13 = 0;

  /* 0-RTT is accepted only for the first identity (this cut offers one), only
   * when configured (max_early_data13) and offered (early_data extension), not
   * after a HelloRetryRequest, only under the application protocol of the session
   * (RFC 8446 4.2.10), only when the reported ticket age is fresh, and
   * only when this exact ClientHello has not already been accepted -- the strike
   * register on the shared ticket store rejects a replayed 0-RTT flight
   * (RFC 8446 8). */
  {
    RTLSHelloExt ed = R_TLS_HELLO_EXT_INIT;
    RClockTime until;
    if (server->max_early_data13 > 0 && !server->hrr_sent && same_alpn &&
        r_tls_server_find_ext (server, R_TLS_EXT_TYPE_EARLY_DATA, &ed) &&
        r_tls_server_early_data_fresh (ident.age, age_add, issued, now, &until) &&
        r_tls_session_ticket_keys_strike (server->ticket_keys, binder, binderlen,
            now, until))
      server->early13_accepted = TRUE;
  }
  return R_TLS_ERROR_OK;

decline:
  r_memclear_secure (plain, sizeof (plain));
  return R_TLS_ERROR_NOT_NEEDED;
}

/* The suite for 1.3, or R_TLS_CS_NONE: by our order if the application prefers any
 * of them, otherwise the first the client offered that we support. */
static RTLSCipherSuite
r_tls_server_choose_cipher_suite13 (RTLSServer * server)
{
  RTLSCipherSuite want[128];
  rsize n = R_N_ELEMENTS (want), i;
  ruint16 ncs, c;
  rboolean named = FALSE;

  if (server->cb.preferred_cipher_suites == NULL ||
      !server->cb.preferred_cipher_suites (server->userdata, server->version, want, &n))
    n = 0;
  for (i = 0; i < n; i++) {
    if (!r_tls13_cipher_suite_is_known (want[i]))
      continue;
    named = TRUE;
    if (r_tls13_cipher_suite_is_supported (want[i]) &&
        r_tls_hello_msg_has_cipher_suite (&server->hello, want[i]))
      return want[i];
  }
  if (named)
    return R_TLS_CS_NONE;

  ncs = (ruint16) (server->hello.cslen / sizeof (ruint16));
  for (c = 0; c < ncs; c++) {
    RTLSCipherSuite cs =
        (RTLSCipherSuite) r_load_be16 (server->hello.cs + c * sizeof (ruint16));
    if (r_tls13_cipher_suite_is_supported (cs))
      return cs;
  }
  return R_TLS_CS_NONE;
}

/* What a ClientHello for 1.3 has to have (RFC 8446, 9.2), and to have nothing else in
 * (RFC 8446 4.1.2, RFC 9147 5.3). */
static RTLSError
r_tls_server_check_hello13 (const RTLSServer * server)
{
  RTLSHelloExt ext = R_TLS_HELLO_EXT_INIT;
  rboolean groups = r_tls_server_find_ext (server, R_TLS_EXT_TYPE_SUPPORTED_GROUPS, &ext);
  rboolean complete, psk = FALSE;
  RTLSError r;

  if (server->hello.complen != 1 || server->hello.compression[0] != R_TLS_COMPRESSION_NULL ||
      server->hello.cookielen > 0)
    return R_TLS_ERROR_ILLEGAL_PARAMETER;
  /* The binders of pre_shared_key are for all that is ahead of it, so it is the last. */
  for (r = r_tls_hello_msg_extension_first (&server->hello, &ext); r == R_TLS_ERROR_OK;
      r = r_tls_hello_msg_extension_next (&server->hello, &ext)) {
    if (psk)
      return R_TLS_ERROR_ILLEGAL_PARAMETER;
    psk = ext.type == R_TLS_EXT_TYPE_PRE_SHARED_KEY;
  }

  if (r_tls_server_find_ext (server, R_TLS_EXT_TYPE_KEY_SHARE, &ext) != groups)
    return R_TLS_ERROR_MISSING_EXTENSION;
  if (psk)
    complete = r_tls_server_find_ext (server, R_TLS_EXT_TYPE_PSK_KEY_EXCHANGE_MODES, &ext);
  else
    complete = groups && r_tls_server_find_ext (server, R_TLS_EXT_TYPE_SIGNATURE_ALGORITHMS, &ext);
  return complete ? R_TLS_ERROR_OK : R_TLS_ERROR_MISSING_EXTENSION;
}

/* Whether the certificate can be used for a client that doesn't resume. */
static RTLSError
r_tls_server_check_cv_scheme13 (const RTLSServer * server)
{
  RTLSHelloExt ext = R_TLS_HELLO_EXT_INIT;

  if (!r_tls_server_find_ext (server, R_TLS_EXT_TYPE_SIGNATURE_ALGORITHMS, &ext))
    return R_TLS_ERROR_MISSING_EXTENSION;
  if (server->cv_scheme == R_TLS_SIGN_SCHEME_NONE) {
    R_LOG_WARNING ("%p - our certificate %s", server, r_tls_cert_can_sign (server->cert) ?
        "has a key that the client takes no signature of" : "isn't for signing");
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  }
  return R_TLS_ERROR_OK;
}

/* key_share / group selection. A configured preferred group is required of
 * the client: use the client's share for it, or leave ks_peer_pub NULL to
 * signal a HelloRetryRequest if the client lists the group (supported_groups)
 * without a share. With no preference, pick the first offered share for a
 * group we support, or signal a HelloRetryRequest for the first such group
 * that the client lists if there is no share for any (RFC 8446 4.1.1). */
static RTLSError
r_tls_server_choose_group13 (RTLSServer * server)
{
  RTLSHelloExt ks = R_TLS_HELLO_EXT_INIT;
  RTLSKeyShareEntry entry = R_TLS_KEY_SHARE_ENTRY_INIT;
  RTLSError r;

  if (server->ks_pref_group != 0) {
    if (!r_tls_ke_group_supported (server->ks_pref_group))
      return R_TLS_ERROR_HANDSHAKE_FAILURE;
    server->ks_group = server->ks_pref_group;
    server->ks_peer_pub = r_tls_server_read_key_share (server, server->ks_group);
    if (server->ks_peer_pub == NULL &&
        !r_tls_server_client_offers_group (server, server->ks_group))
      return R_TLS_ERROR_HANDSHAKE_FAILURE;   /* client cannot do the group */
  } else {
    if (!r_tls_server_find_ext (server, R_TLS_EXT_TYPE_KEY_SHARE, &ks))
      return R_TLS_ERROR_HANDSHAKE_FAILURE;
    server->ks_group = 0;
    for (r = r_tls_hello_ext_key_share_first (&ks, &entry); r == R_TLS_ERROR_OK;
        r = r_tls_hello_ext_key_share_next (&ks, &entry)) {
      if (r_tls_ke_group_supported (entry.group)) {
        server->ks_group = entry.group;
        server->ks_peer_pub = r_tls_ke_pub_read (entry.group, entry.key, entry.len);
        if (server->ks_peer_pub == NULL)
          return R_TLS_ERROR_HANDSHAKE_FAILURE;
        break;
      }
    }
    if (server->ks_group == 0 &&
        (server->ks_group = r_tls_server_first_common_group (server)) == 0)
      return R_TLS_ERROR_HANDSHAKE_FAILURE;
  }
  return R_TLS_ERROR_OK;
}

/* Detect and negotiate TLS 1.3 from the parsed ClientHello. Returns
 * R_TLS_ERROR_NOT_NEEDED when 1.3 is not selected, so the caller falls through
 * to the <=1.2 negotiation; otherwise it commits to 1.3 (or fails). */
static RTLSError
r_tls_server_nego_hello13 (RTLSServer * server)
{
  RTLSHelloExt sv = R_TLS_HELLO_EXT_INIT, sa = R_TLS_HELLO_EXT_INIT;
  RTLSSupportedGroup asked = server->ks_group;
  RTLSCipherSuite cs13;
  RTLSError r;

  if (!r_tls_server_find_ext (server, R_TLS_EXT_TYPE_SUPPORTED_VERSIONS, &sv) ||
      !r_tls_hello_ext_supported_versions_contains (&sv,
        r_tls_version_is_dtls (server->version) ? R_TLS_VERSION_DTLS_1_3
                                                : R_TLS_VERSION_TLS_1_3))
    return R_TLS_ERROR_NOT_NEEDED;

  /* Committed to 1.3: this cut needs a server certificate (no PSK). */
  if (R_UNLIKELY (server->privkey == NULL || server->cert == NULL))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;

  if ((r = r_tls_server_check_hello13 (server)) != R_TLS_ERROR_OK)
    return r;

  cs13 = r_tls_server_choose_cipher_suite13 (server);
  /* The 1.3 suites carry a table entry (key_exchange NULL, the AEAD cipher and
   * the HKDF/transcript hash); record it as the negotiated suite so the public
   * accessors report it, and take the cipher and hash from it. */
  if ((server->csinfo = r_tls_cipher_suite_get_info (cs13)) == NULL ||
      server->csinfo->cipher == NULL)
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  if (server->hrr_sent && cs13 != server->cs13_suite) {
    R_LOG_WARNING ("%p - the cipher suite is another than when we asked for a cookie", server);
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  }
  server->cs13_suite = cs13;
  server->cs13_cipher = server->csinfo->cipher;
  server->cs13_hash = server->csinfo->prf;

  if ((r = r_tls_server_choose_group13 (server)) != R_TLS_ERROR_OK)
    return r;
  if (server->hrr_sent && (server->ks_peer_pub == NULL || (asked != 0 && asked != server->ks_group)))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;   /* still no usable share: no second HRR */
  if (!r_tls_ecdhe_group_to_curve (server->ks_group, &server->ecdhe_curve))
    server->ecdhe_curve = R_ECURVE_ID_NONE;   /* ffdhe: no curve */

  /* The certificate has to be for signing, and one that the client can check
   * (RFC 8446 4.4.2.2). */
  server->cv_scheme = r_tls_server_find_ext (server, R_TLS_EXT_TYPE_SIGNATURE_ALGORITHMS, &sa) ?
      r_tls_sign_scheme_choose (server->cert, TRUE,
          sa.data + sizeof (ruint16), r_tls_hello_ext_sign_scheme_count (&sa)) :
      R_TLS_SIGN_SCHEME_NONE;

  /* Echo the client's legacy_session_id in the ServerHello, but not in DTLS (RFC 9147 5). */
  server->session_id_len = r_tls_version_is_dtls (server->version) ? 0 :
      MIN (server->hello.sidlen, (ruint8) sizeof (server->session_id));
  if (server->session_id_len > 0)
    r_memcpy (server->session_id, server->hello.sid, server->session_id_len);

  /* It has begun already if the client brings a cookie. */
  if (server->hshash == NULL && (server->hshash = r_msg_digest_new (server->cs13_hash)) == NULL)
    return R_TLS_ERROR_HANDSHAKE_FAILURE;

  /* Whether the client supports (EC)DHE resumption, so we know to issue a
   * ticket after the handshake. */
  {
    RTLSHelloExt m = R_TLS_HELLO_EXT_INIT;
    server->psk_dhe_ke13 =
        r_tls_server_find_ext (server, R_TLS_EXT_TYPE_PSK_KEY_EXCHANGE_MODES, &m) &&
        r_tls_hello_ext_psk_ke_modes_contains (&m, R_TLS_PSK_KE_MODE_PSK_DHE_KE);
  }

  /* ALPN: pick the first configured protocol the client also offered (server
   * preference), echoed later in EncryptedExtensions. The <=1.2 negotiation
   * runs the same selection in nego_hello, but the 1.3 cut returns before it.
   * An offer with no overlap aborts the handshake (RFC 7301 3.2). */
  {
    RTLSHelloExt a = R_TLS_HELLO_EXT_INIT;
    if (r_tls_server_find_ext (server,
          R_TLS_EXT_TYPE_APPLICATION_LAYER_PROTOCOL_NEGOTIATION, &a)) {
      rsize k;
      for (k = 0; k < server->alpn_count && server->alpn_selected == NULL; k++) {
        rsize plen = r_strlen (server->alpn_protocols[k]);
        if (r_tls_hello_ext_alpn_contains (&a,
              (const ruint8 *) server->alpn_protocols[k], (ruint8) plen)) {
          server->alpn_selected = server->alpn_protocols[k];
          server->alpn_selected_len = plen;
        }
      }
      if (server->alpn_count > 0 && server->alpn_selected == NULL)
        return R_TLS_ERROR_NO_APPLICATION_PROTOCOL;
    }
  }

  /* Session resumption via pre_shared_key (psk_dhe_ke): accept the ticket and
   * validate the binder, or decline (NOT_NEEDED) for a full handshake. A fatal
   * error (bad binder on a valid ticket) aborts. If a HelloRetryRequest follows
   * it is up to the ClientHello that answers it. */
  if (server->ks_peer_pub != NULL) {
    RTLSError rr = r_tls_server_try_resume13 (server);
    if (rr != R_TLS_ERROR_OK && rr != R_TLS_ERROR_NOT_NEEDED)
      return rr;
  }
  if (!server->resumed13 && server->ks_peer_pub != NULL &&
      (r = r_tls_server_check_cv_scheme13 (server)) != R_TLS_ERROR_OK)
    return r;

  /* A client that offered early_data we did not accept has already put its
   * 0-RTT records on the wire; they must be discarded rather than fed to the
   * handshake-key AEAD (RFC 8446 4.2.10). */
  {
    RTLSHelloExt ed = R_TLS_HELLO_EXT_INIT;
    if (!server->early13_accepted &&
        r_tls_server_find_ext (server, R_TLS_EXT_TYPE_EARLY_DATA, &ed))
      server->early13_skip = TRUE;
  }

  /* use_srtp (RFC 5764) is answered in EncryptedExtensions. */
  server->dtls_srtp_profile = R_SRTP_CS_NONE;
  if (r_tls_version_is_dtls (server->version)) {
    RTLSHelloExt srtp = R_TLS_HELLO_EXT_INIT;
    if (r_tls_server_find_ext (server, R_TLS_EXT_TYPE_USE_SRTP, &srtp))
      r_tls_server_select_srtp_profile (server, &srtp);
  }

  if ((r = r_tls_server_nego_record_size_limit (server)) != R_TLS_ERROR_OK)
    return r;

  r_tls_server_nego_cert_exts (server);

  /* post_handshake_auth (RFC 8446 4.6.2): note the client's willingness so
   * r_tls_server_request_post_handshake_auth may later prompt for a cert. */
  {
    RTLSHelloExt pha = R_TLS_HELLO_EXT_INIT;
    server->peer_post_handshake_auth =
        r_tls_server_find_ext (server, R_TLS_EXT_TYPE_POST_HANDSHAKE_AUTH, &pha);
  }

  server->comp = R_TLS_COMPRESSION_NULL;
  /* server->version is already TLS 1.3 or DTLS 1.3 from nego_hello. */
  server->dtls13 = r_tls_version_is_dtls (server->version);
  server->tls13 = TRUE;

  /* Connection IDs (RFC 9146): if we opted in and the DTLS 1.3 client offered a
   * connection_id, agree -- record the CID the client wants us to tag records
   * with, and echo our own in the ServerHello. */
  if (server->dtls13 && server->cid_offered) {
    RTLSHelloExt cidext = R_TLS_HELLO_EXT_INIT;
    if (r_tls_server_find_ext (server, R_TLS_EXT_TYPE_CONNECTION_ID, &cidext)) {
      ruint8 clen = 0;
      const ruint8 * c = r_tls_hello_ext_connection_id (&cidext, &clen);
      if (c == NULL)
        return R_TLS_ERROR_CORRUPT_RECORD;
      if (clen > R_DTLS13_CID_MAX)
        return R_TLS_ERROR_ILLEGAL_PARAMETER;
      if (clen > 0)
        r_memcpy (server->cid_tx, c, clen);
      server->cid_txlen = clen;
      server->cid_negotiated = TRUE;
    }
  }
  return R_TLS_ERROR_OK;
}

/* ServerHello supported_versions: selects 0x0304. */
static ruint16
r_tls_server_write_ext13_supported_versions (RTLSServer * server, ruint8 * p)
{
  r_store_be16 (p, R_TLS_EXT_TYPE_SUPPORTED_VERSIONS);
  r_store_be16 (p + 2, sizeof (ruint16));
  r_store_be16 (p + 4, (ruint16) server->version);
  return 6;
}

/* ServerHello connection_id: the CID the client should tag records to us with
 * (RFC 9146 3). */
static ruint16
r_tls_server_write_ext13_connection_id (RTLSServer * server, ruint8 * p)
{
  r_store_be16 (p, (ruint16) R_TLS_EXT_TYPE_CONNECTION_ID);
  r_store_be16 (p + 2, (ruint16) (1 + server->cid_rxlen));
  p[4] = server->cid_rxlen;
  r_memcpy (p + 5, server->cid_rx, server->cid_rxlen);
  return (ruint16) (5 + server->cid_rxlen);
}

/* ServerHello key_share: the single server KeyShareEntry (an EC point or, for
 * an ffdhe group, the DH public value). */
static ruint16
r_tls_server_write_ext13_key_share (RTLSServer * server, ruint8 * p)
{
  ruint8 value[R_TLS_KE_VALUE_MAX];
  rsize plen = 0;

  if (!r_tls_ke_pub_write (server->ecdhe_key, server->ks_group,
        value, sizeof (value), &plen))
    return 0;
  r_store_be16 (p, R_TLS_EXT_TYPE_KEY_SHARE);
  r_store_be16 (p + 2, (ruint16) (2 * sizeof (ruint16) + plen));
  r_store_be16 (p + 4, (ruint16) server->ks_group);
  r_store_be16 (p + 6, (ruint16) plen);
  r_memcpy (p + 8, value, plen);
  return (ruint16) (8 + plen);
}

/* HelloRetryRequest key_share: the selected group only, no key_exchange. It is there only
 * if the client has no share for that yet (RFC 8446 4.2.8). */
static ruint16
r_tls_server_write_ext13_key_share_hrr (RTLSServer * server, ruint8 * p)
{
  if (server->ks_group == 0)
    return 0;
  r_store_be16 (p, R_TLS_EXT_TYPE_KEY_SHARE);
  r_store_be16 (p + 2, sizeof (ruint16));
  r_store_be16 (p + 4, (ruint16) server->ks_group);
  return 6;
}

/* ServerHello pre_shared_key: the selected_identity (RFC 8446 4.2.11). */
static ruint16
r_tls_server_write_ext13_pre_shared_key (RTLSServer * server, ruint8 * p)
{
  r_store_be16 (p, R_TLS_EXT_TYPE_PRE_SHARED_KEY);
  r_store_be16 (p + 2, sizeof (ruint16));
  r_store_be16 (p + 4, server->selected_identity13);
  return 6;
}

/* cookie extension carrying the server-issued cookie (RFC 8446 4.2.2). */
static ruint16
r_tls_server_write_ext13_cookie (RTLSServer * server, ruint8 * p)
{
  r_store_be16 (p, R_TLS_EXT_TYPE_COOKIE);
  r_store_be16 (p + 2, (ruint16) (sizeof (ruint16) + server->cookielen));
  r_store_be16 (p + 4, server->cookielen);
  r_memcpy (p + 6, server->cookie, server->cookielen);
  return (ruint16) (6 + server->cookielen);
}

/* A HelloRetryRequest in its record: a ServerHello with the HRR-sentinel random asking
 * the client to retry with a key_share for server->ks_group, plus a cookie. */
static RBuffer *
r_tls_server_build_hrr (RTLSServer * server)
{
  RBuffer * buf;
  RTLSError ret = R_TLS_ERROR_OOM;
  RMemMapInfo info;

  if ((buf = r_tls_server_alloc_buffer (server)) == NULL)
    return NULL;

  if (r_buffer_map (buf, &info, R_MEM_MAP_WRITE)) {
    ruint8 * ptr;
    rsize hssize, size = 0;
    ruint16 extsize = 0;
    ruint8 hrr_random[R_TLS_HELLO_RANDOM_BYTES];
    rboolean dtls = r_tls_version_is_dtls (server->version);
    RTLSVersion wire = dtls ? R_TLS_VERSION_DTLS_1_2 : R_TLS_VERSION_TLS_1_2;

    r_tls13_hello_retry_random (hrr_random);
    if (dtls)
      ret = r_dtls_write_handshake (info.data, info.size, &hssize,
          wire, R_TLS_HANDSHAKE_TYPE_SERVER_HELLO, 0,
          server->server.epoch, server->server.seqno, server->server.msgseq, 0, 0);
    else
      ret = r_tls_write_handshake (info.data, info.size, &hssize,
          wire, R_TLS_HANDSHAKE_TYPE_SERVER_HELLO, 0);
    ptr = info.data + hssize;
    if (ret == R_TLS_ERROR_OK)
      ret = r_tls_write_hs_server_hello (ptr, info.size - hssize, &size,
          wire, hrr_random,
          server->session_id, server->session_id_len,
          server->cs13_suite, server->comp);
    ptr += size;

    extsize += r_tls_server_write_ext13_supported_versions (server, ptr + 2 + extsize);
    extsize += r_tls_server_write_ext13_key_share_hrr (server, ptr + 2 + extsize);
    extsize += r_tls_server_write_ext13_cookie (server, ptr + 2 + extsize);
    r_store_be16 (ptr, extsize);
    ptr += extsize + 2;

    size = RPOINTER_TO_SIZE (ptr) - RPOINTER_TO_SIZE (info.data);
    if (ret == R_TLS_ERROR_OK) {
      if (dtls)
        ret = r_dtls_update_handshake_len (info.data, info.size,
            (ruint16) (size - hssize), 0, (ruint32) (size - hssize));
      else
        ret = r_tls_update_handshake_len (info.data, info.size,
            (ruint16) (size - hssize));
    }
    r_buffer_unmap (buf, &info);
    r_buffer_set_size (buf, size);
  }

  if (ret != R_TLS_ERROR_OK) {
    r_buffer_unref (buf);
    return NULL;
  }
  return buf;
}

/* The hash of a ClientHello as the transcript has it: DTLS 1.3 drops the fields that only
 * its handshake header has (RFC 9147 5.2). */
static rboolean
r_tls_server_hash_hello13 (const RTLSServer * server, RMsgDigestType type,
    const RTLSParser * parser, ruint8 * out)
{
  RMsgDigest * md;
  rboolean ret;

  if ((md = r_msg_digest_new (type)) == NULL)
    return FALSE;
  r_dtls13_hs_fold (md, r_tls_version_is_dtls (server->version),
      parser->fragment.data, parser->fragment.size);
  ret = r_msg_digest_get_data (md, out, R_TLS13_SECRET_MAX, NULL);
  r_msg_digest_free (md);
  return ret;
}

/* Begin the transcript with a HelloRetryRequest, @hrr, and what stands for the ClientHello
 * that it answers, of which @hash is the hash (RFC 8446 4.4.1). */
static rboolean
r_tls_server_fold_hrr (RTLSServer * server, const ruint8 * hash, RBuffer * hrr)
{
  ruint8 hdr[R_TLS_HS_HDR_SIZE] = { R_TLS_HANDSHAKE_TYPE_MESSAGE_HASH, 0, 0, 0 };
  rboolean dtls = r_tls_version_is_dtls (server->version);
  rsize hdrsize = dtls ? R_DTLS_RECORD_HDR_SIZE : R_TLS_RECORD_HDR_SIZE;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;

  hdr[3] = (ruint8) r_msg_digest_type_size (server->cs13_hash);
  if (!r_msg_digest_update (server->hshash, hdr, sizeof (hdr)) ||
      !r_msg_digest_update (server->hshash, hash, hdr[3]) ||
      !r_buffer_map (hrr, &info, R_MEM_MAP_READ))
    return FALSE;
  r_dtls13_hs_fold (server->hshash, dtls, info.data + hdrsize, info.size - hdrsize);
  r_buffer_unmap (hrr, &info);
  return TRUE;
}

/* The client did not offer a key_share for the required group: answer the ClientHello in
 * @parser with a HelloRetryRequest, and a cookie that the retry must echo. */
static RTLSError
r_tls_server_write_hrr (RTLSServer * server, const RTLSParser * parser)
{
  ruint8 hash[R_TLS13_SECRET_MAX];
  RBuffer * buf;
  RTLSError ret;

  server->cookielen = 32;
  if (!r_prng_fill (server->prng, server->cookie, server->cookielen) ||
      !r_tls_server_hash_hello13 (server, server->cs13_hash, parser, hash))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  if ((buf = r_tls_server_build_hrr (server)) == NULL)
    return R_TLS_ERROR_OOM;
  if (r_tls_server_fold_hrr (server, hash, buf)) {
    if (server->dtls13)
      server->server.msgseq++;
    if ((ret = r_tls_server_send_record (server, buf)) == R_TLS_ERROR_OK)
      server->hrr_sent = TRUE;
  } else {
    ret = R_TLS_ERROR_HANDSHAKE_FAILURE;
  }
  r_buffer_unref (buf);
  return ret;
}

/* HelloVerifyRequest. Its version says nothing of the one that will be negotiated
 * (RFC 6347 4.2.1). */
static RBuffer *
r_tls_server_build_hello_verify (RTLSServer * server)
{
  RBuffer * buf;
  RTLSError ret = R_TLS_ERROR_OOM;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  ruint16 len = (ruint16) (sizeof (ruint16) + 1 + server->cookielen);
  rsize hdrsize;

  if ((buf = r_buffer_new_alloc (NULL, R_DTLS_RECORD_HDR_SIZE + R_DTLS_HS_HDR_SIZE + (rsize) len, NULL)) == NULL)
    return NULL;
  if (r_buffer_map (buf, &info, R_MEM_MAP_WRITE)) {
    if ((ret = r_dtls_write_handshake (info.data, info.size, &hdrsize, R_TLS_VERSION_DTLS_1_0,
            R_TLS_HANDSHAKE_TYPE_HELLO_VERIFY_REQUEST, len, server->server.epoch,
            server->server.seqno, server->server.msgseq, 0, len)) == R_TLS_ERROR_OK) {
      ruint8 * ptr = info.data + hdrsize;
      r_store_be16 (ptr, R_TLS_VERSION_DTLS_1_0);
      ptr[2] = server->cookielen;
      r_memcpy (ptr + 3, server->cookie, server->cookielen);
    }
    r_buffer_unmap (buf, &info);
  }

  if (ret != R_TLS_ERROR_OK) {
    r_buffer_unref (buf);
    return NULL;
  }
  return buf;
}

/* What a cookie is for: the address of the client, and what stays the same in the
 * ClientHello that it brings the cookie in (RFC 6347 4.2.1). */
static rboolean
r_tls_server_cookie_ctx (const RTLSServer * server, ruint8 * out)
{
  const RTLSHelloMsg * hello = &server->hello;
  RMsgDigest * md;
  ruint8 hdr[4 * sizeof (ruint16) + sizeof (ruint64)];
  rboolean ret;

  if ((md = r_msg_digest_new_sha256 ()) == NULL)
    return FALSE;
  r_store_be16 (&hdr[0], (ruint16) server->version);
  r_store_be16 (&hdr[2], (ruint16) hello->version);
  r_store_be16 (&hdr[4], hello->cslen);
  hdr[6] = hello->sidlen;
  hdr[7] = hello->complen;
  r_store_be64 (&hdr[8], server->cookie_addrsize);
  ret = r_msg_digest_update (md, hdr, sizeof (hdr)) &&
      r_msg_digest_update (md, server->cookie_addr, server->cookie_addrsize) &&
      r_msg_digest_update (md, hello->random, R_TLS_HELLO_RANDOM_BYTES) &&
      (hello->sidlen == 0 || r_msg_digest_update (md, hello->sid, hello->sidlen)) &&
      (hello->cslen == 0 || r_msg_digest_update (md, hello->cs, hello->cslen)) &&
      (hello->complen == 0 || r_msg_digest_update (md, hello->compression, hello->complen)) &&
      r_msg_digest_get_data (md, out, R_TLS_SERVER_COOKIE_CTX_SIZE, NULL);
  r_msg_digest_free (md);
  return ret;
}

/* Answer the ClientHello in @parser with one that asks for a cookie. All that we need to go
 * on from there is in the cookie. */
static RTLSError
r_tls_server_ask_cookie (RTLSServer * server, const RTLSParser * parser, const ruint8 * ctx)
{
  rsize size = R_TLS_SERVER_COOKIE_TIME_SIZE;
  rboolean dtls13 = server->version == R_TLS_VERSION_DTLS_1_3;
  RBuffer * buf;
  RTLSError ret;

  r_store_be64 (server->cookie, (ruint64) r_tls_server_now (server));
  if (dtls13) {
    const RTLSCipherSuiteInfo * info;

    server->cs13_suite = r_tls_server_choose_cipher_suite13 (server);
    if ((info = r_tls_cipher_suite_get_info (server->cs13_suite)) == NULL || info->cipher == NULL)
      return R_TLS_ERROR_HANDSHAKE_FAILURE;
    if ((ret = r_tls_server_choose_group13 (server)) != R_TLS_ERROR_OK)
      return ret;
    if (server->ks_peer_pub != NULL) {
      r_crypto_key_unref (server->ks_peer_pub);
      server->ks_peer_pub = NULL;
      server->ks_group = 0;
    }
    r_store_be16 (&server->cookie[size], (ruint16) server->cs13_suite);
    r_store_be16 (&server->cookie[size + sizeof (ruint16)], (ruint16) server->ks_group);
    size = R_TLS_SERVER_COOKIE_HRR_SIZE;
    if (!r_tls_server_hash_hello13 (server, info->prf, parser, &server->cookie[size]))
      return R_TLS_ERROR_HANDSHAKE_FAILURE;
    size += r_msg_digest_type_size (info->prf);
  }

  if (!r_tls_session_ticket_keys_sign (server->cookie_keys, ctx, R_TLS_SERVER_COOKIE_CTX_SIZE,
        server->cookie, size, &server->cookie[size], R_TLS_SERVER_COOKIE_MAC_SIZE))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  server->cookielen = (ruint8) (size + R_TLS_SERVER_COOKIE_MAC_SIZE);

  if ((buf = dtls13 ? r_tls_server_build_hrr (server) : r_tls_server_build_hello_verify (server)) == NULL)
    return R_TLS_ERROR_OOM;
  /* Not in fragments: the cookie is another each time, so the client can't put it together from
   * those of two requests. The next that it sends also has the number after this record, and so
   * does our answer to that. */
  ret = r_tls_server_send_record_one (server, buf);
  r_buffer_unref (buf);
  return ret == R_TLS_ERROR_OK ? R_TLS_ERROR_NOT_NEEDED : ret;
}

/* Go on from a HelloRetryRequest that is known just by its cookie. */
static RTLSError
r_tls_server_adopt_hrr (RTLSServer * server, const ruint8 * cookie, rsize size)
{
  const RTLSCipherSuiteInfo * info;
  RBuffer * buf;
  rboolean ok;

  if (size < R_TLS_SERVER_COOKIE_HRR_SIZE)
    return R_TLS_ERROR_ILLEGAL_PARAMETER;
  server->cs13_suite = (RTLSCipherSuite) r_load_be16 (&cookie[R_TLS_SERVER_COOKIE_TIME_SIZE]);
  server->ks_group = (RTLSSupportedGroup) r_load_be16 (&cookie[R_TLS_SERVER_COOKIE_TIME_SIZE + sizeof (ruint16)]);
  if ((info = r_tls_cipher_suite_get_info (server->cs13_suite)) == NULL ||
      size != R_TLS_SERVER_COOKIE_HRR_SIZE + r_msg_digest_type_size (info->prf))
    return R_TLS_ERROR_ILLEGAL_PARAMETER;
  server->cs13_hash = info->prf;
  server->cookielen = (ruint8) (size + R_TLS_SERVER_COOKIE_MAC_SIZE);
  r_memcpy (server->cookie, cookie, server->cookielen);

  if ((server->hshash = r_msg_digest_new (server->cs13_hash)) == NULL ||
      (buf = r_tls_server_build_hrr (server)) == NULL)
    return R_TLS_ERROR_OOM;
  ok = r_tls_server_fold_hrr (server, &cookie[R_TLS_SERVER_COOKIE_HRR_SIZE], buf);
  r_buffer_unref (buf);
  server->hrr_sent = ok;
  return ok ? R_TLS_ERROR_OK : R_TLS_ERROR_HANDSHAKE_FAILURE;
}

/* Whether the client is where it says, by the cookie in its ClientHello. NOT_NEEDED if it was
 * asked for one, and there is no more to do with this ClientHello. */
static RTLSError
r_tls_server_check_cookie (RTLSServer * server, const RTLSParser * parser)
{
  ruint8 ctx[R_TLS_SERVER_COOKIE_CTX_SIZE];
  const ruint8 * cookie = server->hello.cookie;
  rsize cookiesize = server->hello.cookielen, size = 0;
  rboolean dtls13 = server->version == R_TLS_VERSION_DTLS_1_3;
  RTLSError r;

  if (dtls13) {
    RTLSHelloExt ext = R_TLS_HELLO_EXT_INIT;

    if ((r = r_tls_server_check_hello13 (server)) != R_TLS_ERROR_OK)
      return r;
    if (r_tls_server_find_ext (server, R_TLS_EXT_TYPE_COOKIE, &ext)) {
      ruint16 len;
      cookie = r_tls_hello_ext_cookie (&ext, &len);
      if ((cookiesize = len) == 0)
        return R_TLS_ERROR_CORRUPT_RECORD;
    }
  }
  if (!r_tls_server_cookie_ctx (server, ctx))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;

  if (cookiesize > R_TLS_SERVER_COOKIE_MAC_SIZE)
    size = cookiesize - R_TLS_SERVER_COOKIE_MAC_SIZE;
  if (size >= R_TLS_SERVER_COOKIE_TIME_SIZE &&
      r_tls_session_ticket_keys_verify (server->cookie_keys, ctx, sizeof (ctx), cookie, size,
        &cookie[size], R_TLS_SERVER_COOKIE_MAC_SIZE)) {
    RClockTime now = r_tls_server_now (server), issued = (RClockTime) r_load_be64 (cookie);

    if (now >= issued && now - issued <= R_TLS_SERVER_COOKIE_LIFETIME) {
      server->cookie_verified = TRUE;
      return dtls13 ? r_tls_server_adopt_hrr (server, cookie, size) : R_TLS_ERROR_OK;
    }
  }

  /* In 1.2 it is as good as none, but there can only be one HelloRetryRequest
   * (RFC 6347 4.2.1, RFC 9147 5.1). */
  if (dtls13 && cookiesize > 0)
    return R_TLS_ERROR_ILLEGAL_PARAMETER;
  return r_tls_server_ask_cookie (server, parser, ctx);
}

/* Validate the second ClientHello after a HelloRetryRequest: it must echo our
 * cookie and now carry a key_share for the group we asked for. It may offer a
 * ticket, with a new binder. */
static RTLSError
r_tls_server_nego_hello13_retry (RTLSServer * server)
{
  RTLSHelloExt sv = R_TLS_HELLO_EXT_INIT, ck = R_TLS_HELLO_EXT_INIT;
  RTLSError r;

  if (!r_tls_server_find_ext (server, R_TLS_EXT_TYPE_SUPPORTED_VERSIONS, &sv))
    return R_TLS_ERROR_MISSING_EXTENSION;
  if (!r_tls_hello_ext_supported_versions_contains (&sv, server->version))
    return R_TLS_ERROR_ILLEGAL_PARAMETER;
  if ((r = r_tls_server_check_hello13 (server)) != R_TLS_ERROR_OK)
    return r;

  if (server->cookielen > 0) {
    const ruint8 * cookie;
    ruint16 cookielen;
    if (!r_tls_server_find_ext (server, R_TLS_EXT_TYPE_COOKIE, &ck))
      return R_TLS_ERROR_MISSING_EXTENSION;
    cookie = r_tls_hello_ext_cookie (&ck, &cookielen);
    if (cookie == NULL || cookielen != server->cookielen ||
        r_memcmp (cookie, server->cookie, cookielen) != 0)
      return R_TLS_ERROR_ILLEGAL_PARAMETER;
  }

  server->ks_peer_pub = r_tls_server_read_key_share (server, server->ks_group);
  if (server->ks_peer_pub == NULL)
    return R_TLS_ERROR_HANDSHAKE_FAILURE;   /* still no usable share: no second HRR */

  if ((r = r_tls_server_try_resume13 (server)) != R_TLS_ERROR_NOT_NEEDED)
    return r;
  return r_tls_server_check_cv_scheme13 (server);
}

static RTLSError
r_tls_server_write_hello13 (RTLSServer * server)
{
  RBuffer * buf;
  RTLSError ret;
  RMemMapInfo info;

  if (!server->servrandompinned) {
    if ((ret = r_tls_generate_hello_random (server->servrandom, server->prng)) != R_TLS_ERROR_OK)
      return ret;
    server->servrandompinned = TRUE;
  }

  if ((buf = r_tls_server_alloc_buffer (server)) == NULL)
    return R_TLS_ERROR_OOM;

  if (r_buffer_map (buf, &info, R_MEM_MAP_WRITE)) {
    ruint8 * ptr;
    rsize hssize, size = 0;
    ruint16 extsize = 0;

    /* legacy_record_version / legacy_version stay at the 1.2 value; the real
     * version is carried by the supported_versions extension below. DTLS 1.3
     * frames the ServerHello as an epoch-0 DTLSPlaintext handshake record. */
    rboolean dtls = server->dtls13;
    RTLSVersion wire = dtls ? R_TLS_VERSION_DTLS_1_2 : R_TLS_VERSION_TLS_1_2;
    rsize hdrsize = dtls ? R_DTLS_RECORD_HDR_SIZE : R_TLS_RECORD_HDR_SIZE;

    if (dtls)
      ret = r_dtls_write_handshake (info.data, info.size, &hssize,
          wire, R_TLS_HANDSHAKE_TYPE_SERVER_HELLO, 0,
          server->server.epoch, server->server.seqno, server->server.msgseq, 0, 0);
    else
      ret = r_tls_write_handshake (info.data, info.size, &hssize,
          wire, R_TLS_HANDSHAKE_TYPE_SERVER_HELLO, 0);
    ptr = info.data + hssize;
    if (ret == R_TLS_ERROR_OK)
      ret = r_tls_write_hs_server_hello (ptr, info.size - hssize, &size,
          wire, server->servrandom,
          server->session_id, server->session_id_len,
          server->cs13_suite, server->comp);
    ptr += size;

    extsize += r_tls_server_write_ext13_supported_versions (server, ptr + 2 + extsize);
    extsize += r_tls_server_write_ext13_key_share (server, ptr + 2 + extsize);
    if (server->cid_negotiated)
      extsize += r_tls_server_write_ext13_connection_id (server, ptr + 2 + extsize);
    if (server->resumed13)
      extsize += r_tls_server_write_ext13_pre_shared_key (server, ptr + 2 + extsize);
    r_store_be16 (ptr, extsize);
    ptr += extsize + 2;

    size = RPOINTER_TO_SIZE (ptr) - RPOINTER_TO_SIZE (info.data);
    if (ret == R_TLS_ERROR_OK) {
      if (dtls)
        ret = r_dtls_update_handshake_len (info.data, info.size,
            (ruint16) (size - hssize), 0, (ruint32) (size - hssize));
      else
        ret = r_tls_update_handshake_len (info.data, info.size,
            (ruint16) (size - hssize));
    }
    if (ret == R_TLS_ERROR_OK) {
      r_tls_server_hs_fold (server, info.data + hdrsize, size - hdrsize);
      if (dtls)
        server->server.msgseq++;
    }
    r_buffer_unmap (buf, &info);
    r_buffer_set_size (buf, size);

    if (ret == R_TLS_ERROR_OK)
      ret = r_tls_server_send_record (server, buf);
  } else {
    ret = R_TLS_ERROR_OOM;
  }

  r_buffer_unref (buf);
  return ret;
}

/* AEAD-protect @plain[@plainlen] (real content type @ct) under @keys and queue
 * one application_data record. */
static RTLSError
r_tls_server_protect_record13_with (RTLSServer * server, RTLS13RecordKeys * keys,
    RTLSContentType ct, const ruint8 * plain, rsize plainlen)
{
  RBuffer * rec;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  /* Header cap covers the unified header plus an optional connection id. */
  rsize cap = R_TLS_RECORD_HDR_SIZE +
      (server->cid_negotiated ? server->cid_txlen : 0) +
      plainlen + 1 + R_TLS13_AEAD_TAG_SIZE;
  rsize reclen = 0;
  rboolean ok = FALSE;
  RTLSError ret = R_TLS_ERROR_OOM;

  if ((rec = r_buffer_new_alloc (NULL, cap, NULL)) == NULL)
    return R_TLS_ERROR_OOM;
  if (r_buffer_map (rec, &info, R_MEM_MAP_WRITE)) {
    ruint8 * p = info.data;
    if (server->dtls13) {
      /* DTLS 1.3: unified header + AEAD record + masked sequence number. */
      ok = (r_dtls_write_protected_record13 (p, info.size, &reclen,
              keys,
              server->cid_negotiated ? server->cid_tx : NULL,
              server->cid_negotiated ? server->cid_txlen : 0,
              ct, plain, plainlen) == R_TLS_ERROR_OK);
    } else {
      rsize enclen = 0;
      if (r_tls13_record_protect (keys->cipher, keys->iv, keys->ivlen, keys->seq,
              ct, plain, plainlen,
              p + R_TLS_RECORD_HDR_SIZE, info.size - R_TLS_RECORD_HDR_SIZE, &enclen)) {
        p[0] = (ruint8) R_TLS_CONTENT_TYPE_APPLICATION_DATA;
        r_store_be16 (p + 1, R_TLS_VERSION_TLS_1_2);
        r_store_be16 (p + 3, (ruint16) enclen);
        reclen = R_TLS_RECORD_HDR_SIZE + enclen;
        ok = TRUE;
      }
    }
    r_buffer_unmap (rec, &info);
    if (ok) {
      r_buffer_set_size (rec, reclen);
      if (r_queue_push (&server->qsend, rec) != NULL) {
        keys->seq++;
        rec = NULL;   /* queue owns it now */
        ret = R_TLS_ERROR_OK;
      } else {
        ret = R_TLS_ERROR_QUEUE_FULL;
      }
    } else {
      ret = R_TLS_ERROR_ENCRYPTION_FAILED;
    }
  }

  if (rec != NULL)
    r_buffer_unref (rec);
  return ret;
}

static RTLSError
r_tls_server_protect_record13_one (RTLSServer * server, RTLSContentType ct,
    const ruint8 * plain, rsize plainlen)
{
  RTLSError ret;
  RBuffer * buf;
  rboolean keep = server->dtls13 && ct == R_TLS_CONTENT_TYPE_HANDSHAKE && server->rtx.capturing;
  rboolean later = FALSE;

  /* Keep handshake records (not ACKs) for as long as the peer can miss them. One that can't be
   * kept isn't sent either, as the peer waits for good for a message that is lost. */
  if (keep) {
    if ((buf = r_buffer_new_dup (plain, plainlen)) == NULL)
      return R_TLS_ERROR_OOM;
    keep = r_dtls_rtx_capture (&server->rtx, buf, server->rk_write.epoch, server->rk_write.seq, &later);
    r_buffer_unref (buf);
    if (!keep)
      return R_TLS_ERROR_OOM;
    if (later)
      return R_TLS_ERROR_OK;
  }
  if ((ret = r_tls_server_protect_record13_with (server, &server->rk_write, ct, plain, plainlen)) != R_TLS_ERROR_OK && keep)
    r_dtls_rtx_uncapture (&server->rtx);

  return ret;
}

/* Protect @plain[@plainlen] in as many records as it takes. */
static RTLSError
r_tls_server_protect_record13 (RTLSServer * server, RTLSContentType ct,
    const ruint8 * plain, rsize plainlen)
{
  rsize max = r_tls_server_record_max (server);
  rsize off = 0;

  do {
    rsize chunk = plainlen - off;
    RTLSError ret;
    if (chunk > max)
      chunk = max;
    if ((ret = r_tls_server_protect_record13_one (server, ct,
            plain + off, chunk)) != R_TLS_ERROR_OK)
      return ret;
    off += chunk;
  } while (off < plainlen);

  return R_TLS_ERROR_OK;
}

/* Frame @body[@bodylen] as a handshake message, fold it into the transcript if it is
 * of the handshake, and send it protected with the current write key. For DTLS the wire
 * message carries the DTLS handshake header (RFC 9147 5.2). */
static RTLSError
r_tls_server_send_hs13_full (RTLSServer * server, RTLSHandshakeType type,
    const ruint8 * body, rsize bodylen, rboolean fold)
{
  rsize hdrlen = server->dtls13 ? R_DTLS_HS_HDR_SIZE : R_TLS_HS_HDR_SIZE;
  rsize msglen = hdrlen + bodylen, cap = r_tls_server_record_max (server) - hdrlen;
  ruint16 mseq = server->server.msgseq;
  ruint8 * msg;
  RTLSError ret;

  if ((msg = r_malloc (msglen)) == NULL)
    return R_TLS_ERROR_OOM;
  if (server->dtls13) {
    /* Single unfragmented fragment (may be re-split below). */
    r_dtls13_write_hs_hdr (msg, (ruint8) type, (ruint32) bodylen, mseq, 0,
        (ruint32) bodylen);
    server->server.msgseq++;
  } else {
    msg[0] = (ruint8) type;
    msg[1] = (ruint8) ((bodylen >> 16) & 0xff);
    msg[2] = (ruint8) ((bodylen >>  8) & 0xff);
    msg[3] = (ruint8) ((bodylen      ) & 0xff);
  }
  r_memcpy (msg + hdrlen, body, bodylen);

  /* Transcript folds the whole message once, regardless of fragmentation. */
  if (fold)
    r_tls_server_hs_fold (server, msg, msglen);

  if (server->dtls_hs_frag > 0)
    cap = MIN (cap, server->dtls_hs_frag);
  if (server->dtls13 && bodylen > cap) {
    /* Split into fragments of at most cap body bytes, each a DTLS
     * handshake fragment (same message_seq, own fragment_offset / length). */
    rsize foff;
    ruint8 * frag;

    if ((frag = r_malloc (R_DTLS_HS_HDR_SIZE + cap)) == NULL) {
      r_free (msg);
      return R_TLS_ERROR_OOM;
    }
    ret = R_TLS_ERROR_OK;
    for (foff = 0; foff < bodylen && ret == R_TLS_ERROR_OK; foff += cap) {
      rsize flen = MIN (cap, bodylen - foff);
      r_dtls13_write_hs_hdr (frag, (ruint8) type, (ruint32) bodylen, mseq,
          (ruint32) foff, (ruint32) flen);
      r_memcpy (frag + R_DTLS_HS_HDR_SIZE, body + foff, flen);
      ret = r_tls_server_protect_record13 (server, R_TLS_CONTENT_TYPE_HANDSHAKE,
          frag, R_DTLS_HS_HDR_SIZE + flen);
    }
    r_free (frag);
  } else {
    ret = r_tls_server_protect_record13 (server, R_TLS_CONTENT_TYPE_HANDSHAKE,
        msg, msglen);
  }

  r_free (msg);
  return ret;
}

static RTLSError
r_tls_server_send_hs13 (RTLSServer * server, RTLSHandshakeType type,
    const ruint8 * body, rsize bodylen)
{
  return r_tls_server_send_hs13_full (server, type, body, bodylen, TRUE);
}

/* Install a fresh traffic key, releasing any previously installed cipher. */
static rboolean
r_tls_server_install_keys13 (RTLSServer * server, RTLS13RecordKeys * rk,
    const ruint8 * secret, ruint64 epoch)
{
  /* Retain the outgoing key so records still in flight under the previous epoch keep
   * decrypting after the epoch advances (RFC 9147 6.1), and ours can be sent again. */
  if (server->dtls13 && rk->cipher != NULL) {
    RTLS13RecordKeys * prev = rk == &server->rk_read ? &server->rk_read_prev : &server->rk_write_prev;
    /* If the ACK for its Finished is lost the client sends it again, and there has to be
     * another (RFC 9147 5.8.1), even if a KeyUpdate has come after it. */
    if (rk == &server->rk_read) {
      if (server->rk_read_hs.cipher != NULL)
        r_crypto_cipher_unref (server->rk_read_hs.cipher);
      server->rk_read_hs.cipher = NULL;
      if (prev->cipher != NULL && prev->epoch == R_DTLS13_EPOCH_HANDSHAKE) {
        server->rk_read_hs = *prev;
        prev->cipher = NULL;
      }
    }
    if (prev->cipher != NULL)
      r_crypto_cipher_unref (prev->cipher);
    *prev = *rk;                        /* transfers the cipher reference */
    rk->cipher = NULL;
  }
  if (rk->cipher != NULL) {
    r_crypto_cipher_unref (rk->cipher);
    rk->cipher = NULL;
  }
  if (rk == &server->rk_read)
    server->ku_asked = FALSE;
  /* DTLS 1.3 keys additionally carry the epoch and a sequence-number key. */
  if (server->dtls13)
    return r_dtls13_traffic_keys (server->cs13_hash, secret, server->cs13_cipher,
        epoch, rk);
  return r_tls13_traffic_keys (server->cs13_hash, secret, server->cs13_cipher, rk);
}

/* Sign the CertificateVerify content with the negotiated scheme. */
static RTLSError
r_tls_server_sign_certificate_verify13 (RTLSServer * server,
    const ruint8 * th, rsize hlen, ruint8 * sig, rsize * siglen)
{
  ruint8 tbs[R_TLS13_CERT_VERIFY_TBS_MAX];
  rsize tbslen = 0;

  if (!r_tls13_cert_verify_tbs (TRUE, th, hlen, tbs, sizeof (tbs), &tbslen))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;

  return r_tls_sign (server->privkey, server->prng, server->cv_scheme, tbs, tbslen, sig, siglen);
}

/* Build the leaf CertificateEntry Extension list (RFC 8446 4.4.2.1): an OCSP
 * staple (status_request, RFC 6066) and/or Signed Certificate Timestamps
 * (signed_certificate_timestamp, RFC 6962), each included when the client asked
 * and one is configured. Returns a newly allocated blob (caller frees) and its
 * length via @out, or @c NULL / 0 for an empty list. */
static ruint8 *
r_tls_server_build_leaf_cert_exts (RTLSServer * server, ruint16 * out)
{
  rboolean staple = r_tls_server_staples_ocsp (server);
  rboolean sct = r_tls_server_sends_scts (server);
  ruint8 * exts, * p;
  rsize need = 0;

  *out = 0;
  if (staple)
    need += 2 + 2 + 1 + 3 + server->ocsp_len;   /* status_request entry */
  if (sct)
    need += 2 + 2 + server->sct_len;            /* signed_certificate_timestamp entry */
  /* The whole list rides a 16-bit CertificateEntry extensions length. */
  if (need == 0 || need > 0xffff)
    return NULL;
  if ((exts = r_malloc (need)) == NULL)
    return NULL;

  p = exts;
  if (staple) {
    /* status_request = CertificateStatus{ status_type=ocsp(1); OCSPResponse }. */
    rsize dlen = 1 + 3 + server->ocsp_len;
    r_store_be16 (p, (ruint16) R_TLS_EXT_TYPE_STATUS_REQUEST); p += 2;
    r_store_be16 (p, (ruint16) dlen); p += 2;
    *p++ = 1;                                   /* status_type = ocsp */
    *p++ = (ruint8)((server->ocsp_len >> 16) & 0xff);
    *p++ = (ruint8)((server->ocsp_len >>  8) & 0xff);
    *p++ = (ruint8)((server->ocsp_len      ) & 0xff);
    r_memcpy (p, server->ocsp_response, server->ocsp_len); p += server->ocsp_len;
  }
  if (sct) {
    /* extension_data is the SignedCertificateTimestampList, carried verbatim. */
    r_store_be16 (p, (ruint16) R_TLS_EXT_TYPE_SIGNED_CERTIFICATE_TIMESTAMP); p += 2;
    r_store_be16 (p, (ruint16) server->sct_len); p += 2;
    r_memcpy (p, server->sct_list, server->sct_len); p += server->sct_len;
  }

  *out = (ruint16) need;
  return exts;
}

static RTLSError r_tls_server_send_certificate_request13 (RTLSServer * server,
    ruint8 ctxlen);

/* Send the encrypted server flight (EncryptedExtensions, CertificateRequest,
 * Certificate, CertificateVerify, Finished) and derive the application secrets. The
 * ServerHello goes out in the clear first. */
static RTLSError
r_tls_server_write_flight13 (RTLSServer * server)
{
  ruint8 ecdhe[R_TLS_KE_SECRET_MAX], th[R_TLS13_SECRET_MAX];
  ruint8 sig[512], finkey[R_TLS13_SECRET_MAX], vd[R_TLS13_SECRET_MAX];
  ruint8 body[4096];
  rsize ecdhelen = 0, siglen = sizeof (sig), bodylen = 0;
  rsize hlen = r_msg_digest_type_size (server->cs13_hash);
  RBuffer * certbuf;
  RMemMapInfo certinfo = R_MEM_MAP_INFO_INIT;
  RTLSError ret;

  /* 0. Accepted 0-RTT: the client early-traffic secret is bound to the
   * ClientHello alone, so derive it and install the early read key now, before
   * the ServerHello is folded. The client's 0-RTT records then decrypt under it
   * until the EndOfEarlyData switches the read key to the handshake secret. */
  if (server->early13_accepted) {
    if (!r_msg_digest_get_data (server->hshash, th, hlen, NULL))
      return R_TLS_ERROR_HANDSHAKE_FAILURE;
    if (!r_tls13_schedule_init_full (&server->sched13, server->cs13_hash,
            server->version, server->psk13, server->psk13_len) ||
        !r_tls13_schedule_early (&server->sched13, th) ||
        !r_tls_server_install_keys13 (server, &server->rk_read, server->sched13.cet,
          R_DTLS13_EPOCH_EARLY))
      return R_TLS_ERROR_HANDSHAKE_FAILURE;
    server->early13_draining = TRUE;
  }

  /* 1. ServerHello (plaintext); generate the server ephemeral first. */
  if ((server->ecdhe_key = r_tls_ke_keygen (server->ks_group, server->prng)) == NULL)
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  if ((ret = r_tls_server_write_hello13 (server)) != R_TLS_ERROR_OK)
    return ret;

  /* 2. Handshake secrets, bound to Transcript-Hash(ClientHello..ServerHello). */
  if (!r_msg_digest_get_data (server->hshash, th, hlen, NULL))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  if (!r_tls_ke_compute (server->ecdhe_key, server->ks_peer_pub,
        ecdhe, sizeof (ecdhe), &ecdhelen))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  /* Resumption is psk_dhe_ke: the Early Secret comes from the ticket PSK
   * instead of zero, then the Handshake Secret still mixes in the ECDHE. */
  if (!(server->resumed13 ?
          r_tls13_schedule_init_full (&server->sched13, server->cs13_hash,
              server->version, server->psk13, server->psk13_len) :
          r_tls13_schedule_init_full (&server->sched13, server->cs13_hash,
              server->version, NULL, 0)) ||
      !r_tls13_schedule_handshake (&server->sched13, ecdhe, ecdhelen, th)) {
    r_memclear_secure (ecdhe, sizeof (ecdhe));
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  }
  r_memclear_secure (ecdhe, sizeof (ecdhe));

  /* 3. Install handshake-traffic keys (server writes shs, reads chs). For TLS,
   * while draining 0-RTT the read key stays the early-traffic key until the
   * EndOfEarlyData. DTLS has no EndOfEarlyData: install the handshake read key
   * now, which demotes the early key to the previous-epoch slot, so epoch-1
   * early data and the epoch-2 client Finished both decrypt via the epoch demux
   * (RFC 9147 5.6 / 6.1). */
  if (!r_tls_server_install_keys13 (server, &server->rk_write, server->sched13.shs,
        R_DTLS13_EPOCH_HANDSHAKE))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  if ((!server->early13_draining || server->dtls13) &&
      !r_tls_server_install_keys13 (server, &server->rk_read, server->sched13.chs,
        R_DTLS13_EPOCH_HANDSHAKE))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;

  /* 4. EncryptedExtensions: echo the server's decisions -- early-data
   * acceptance (empty extension) and the negotiated ALPN protocol -- otherwise
   * an empty list. */
  {
    /* early_data(4) + ALPN(7 + name<=255>) + record_size_limit(6) + use_srtp(9 + mki<=255>) */
    ruint8 ee[4 + 7 + 255 + 6 + 9 + 255];
    ruint16 eelen = 0;
    if (server->early13_accepted) {
      r_store_be16 (ee, (ruint16)R_TLS_EXT_TYPE_EARLY_DATA);
      r_store_be16 (ee + 2, 0);
      eelen = 4;
    }
    eelen += r_tls_server_write_hs_ext_alpn (server, ee + eelen);
    eelen += r_tls_server_write_hs_ext_record_size_limit (server, ee + eelen);
    eelen += r_tls_server_write_hs_ext_use_srtp (server, ee + eelen);
    if ((ret = r_tls_write_hs_encrypted_extensions (body, sizeof (body),
            &bodylen, eelen ? ee : NULL, eelen)) != R_TLS_ERROR_OK)
      return ret;
  }
  if ((ret = r_tls_server_send_hs13 (server,
          R_TLS_HANDSHAKE_TYPE_ENCRYPTED_EXTENSIONS, body, bodylen)) != R_TLS_ERROR_OK)
    return ret;

  /* 5. + 6. CertificateRequest, Certificate and CertificateVerify: authenticated by the
   * PSK on a resumed handshake, so all are skipped (RFC 8446 2.2). */
  if (!server->resumed13) {
    /* Certificate (single leaf), possibly carrying a stapled OCSP response in
     * the leaf entry's extensions. The message can outgrow the stack scratch
     * buffer, so build it on the heap sized to the certificate plus staple. */
    ruint8 * leafexts, * certbody;
    ruint16 leafextslen;
    rsize certbodylen = 0;

    if (server->client_cert_mode != R_TLS_CLIENT_CERT_MODE_NONE &&
        (ret = r_tls_server_send_certificate_request13 (server, 0)) != R_TLS_ERROR_OK)
      return ret;

    if ((certbuf = r_crypto_cert_get_data_buffer (server->cert)) == NULL)
      return R_TLS_ERROR_NO_CERTIFICATE;
    if (!r_buffer_map (certbuf, &certinfo, R_MEM_MAP_READ)) {
      r_buffer_unref (certbuf);
      return R_TLS_ERROR_OOM;
    }
    leafexts = r_tls_server_build_leaf_cert_exts (server, &leafextslen);
    /* context<1> | certificate_list<3> | cert_data<3> | cert | extensions<2>. */
    if ((certbody = r_malloc (1 + 3 + 3 + certinfo.size + 2 + leafextslen)) == NULL) {
      ret = R_TLS_ERROR_OOM;
    } else {
      ret = r_tls_write_hs_certificate13 (certbody,
          1 + 3 + 3 + certinfo.size + 2 + leafextslen, &certbodylen,
          NULL, 0, certinfo.data, certinfo.size, leafexts, leafextslen);
    }
    r_buffer_unmap (certbuf, &certinfo);
    r_buffer_unref (certbuf);
    r_free (leafexts);
    if (ret == R_TLS_ERROR_OK)
      ret = r_tls_server_send_hs13 (server,
          R_TLS_HANDSHAKE_TYPE_CERTIFICATE, certbody, certbodylen);
    r_free (certbody);
    if (ret != R_TLS_ERROR_OK)
      return ret;

    /* CertificateVerify over Transcript-Hash(ClientHello..Certificate). */
    if (!r_msg_digest_get_data (server->hshash, th, hlen, NULL))
      return R_TLS_ERROR_HANDSHAKE_FAILURE;
    if ((ret = r_tls_server_sign_certificate_verify13 (server, th, hlen,
            sig, &siglen)) != R_TLS_ERROR_OK)
      return ret;
    if ((ret = r_tls_write_hs_certificate_verify (body, sizeof (body), &bodylen,
            server->cv_scheme, sig, (ruint16) siglen)) != R_TLS_ERROR_OK)
      return ret;
    if ((ret = r_tls_server_send_hs13 (server,
            R_TLS_HANDSHAKE_TYPE_CERTIFICATE_VERIFY, body, bodylen)) != R_TLS_ERROR_OK)
      return ret;
  }

  /* 7. server Finished over Transcript-Hash(ClientHello..CertificateVerify). */
  if (!r_msg_digest_get_data (server->hshash, th, hlen, NULL))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  if (!r_tls13_finished_key_full (server->cs13_hash, server->version,
        server->sched13.shs, finkey) ||
      !r_tls13_verify_data (server->cs13_hash, finkey, th, vd))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  if ((ret = r_tls_write_hs_finished (body, sizeof (body), &bodylen,
          vd, hlen)) != R_TLS_ERROR_OK)
    return ret;
  if ((ret = r_tls_server_send_hs13 (server,
          R_TLS_HANDSHAKE_TYPE_FINISHED, body, bodylen)) != R_TLS_ERROR_OK)
    return ret;

  /* 8. Application secrets, bound to Transcript-Hash(..server Finished). What we send
   * from here on has their keys (RFC 8446 A.2), or the client can't read an alert. The
   * client Finished still arrives under the client handshake-traffic key, so the read
   * key is not switched yet. */
  if (!r_msg_digest_get_data (server->hshash, th, hlen, NULL))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  if (!r_tls13_schedule_master (&server->sched13, th) ||
      !r_tls_server_install_keys13 (server, &server->rk_write, server->sched13.sap,
        R_DTLS13_EPOCH_APPLICATION))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;

  return R_TLS_ERROR_OK;
}

/* Verify the client Finished and switch to its application-traffic key. */
static RTLSError
r_tls_server_finished13 (RTLSServer * server, const RTLSParser * parser)
{
  const ruint8 * vd;
  rsize vdsize;
  ruint8 th[R_TLS13_SECRET_MAX], finkey[R_TLS13_SECRET_MAX], expect[R_TLS13_SECRET_MAX];
  rsize hlen = r_msg_digest_type_size (server->cs13_hash);
  RTLSHandshakeType type;
  RTLSError err;

  if ((err = r_tls_parser_parse_handshake_peek_type (parser, &type)) != R_TLS_ERROR_OK)
    return err;
  if (type != R_TLS_HANDSHAKE_TYPE_FINISHED)
    return R_TLS_ERROR_WRONG_TYPE;
  if ((err = r_tls_parser_parse_finished (parser, &vd, &vdsize)) != R_TLS_ERROR_OK)
    return err;

  /* The client Finished verify_data covers the transcript through the server
   * Finished, and the client's Certificate and CertificateVerify if we asked. */
  if (!r_msg_digest_get_data (server->hshash, th, hlen, NULL) ||
      !r_tls13_finished_key_full (server->cs13_hash, server->version,
        server->sched13.chs, finkey) ||
      !r_tls13_verify_data (server->cs13_hash, finkey, th, expect))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  if (vdsize != hlen || r_memcmp_ct (vd, expect, hlen) != 0)
    return R_TLS_ERROR_HS_VERIFICATION_FAILED;

  /* Read with the client's application-traffic key too. */
  if (!r_tls_server_install_keys13 (server, &server->rk_read, server->sched13.cap,
        R_DTLS13_EPOCH_APPLICATION))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;

  /* Fold the client Finished and derive the resumption master secret over
   * Transcript-Hash(ClientHello..client Finished) for any tickets we issue. */
  r_tls_server_hs_fold (server, parser->fragment.data, parser->fragment.size);
  if (!r_msg_digest_get_data (server->hshash, th, hlen, NULL) ||
      !r_tls13_schedule_resumption (&server->sched13, th))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;

  return R_TLS_ERROR_OK;
}

/* Issue a post-handshake NewSessionTicket (RFC 8446 4.6.1): mint an opaque
 * ticket around a per-ticket nonce and send it protected under the application
 * write key. Only when a key store is configured and the client offered
 * psk_dhe_ke, and not if we would refuse it for want of a certificate. Not folded
 * into any transcript (the handshake is complete). */
static RTLSError
r_tls_server_write_new_session_ticket13 (RTLSServer * server)
{
  ruint8 body[512], nonce[R_TLS_TICKET13_NONCE_SIZE];
  ruint32 age_add;
  rsize bodylen = 0;
  RTLSError ret;

  if (!r_tls_server_uses_tickets (server) || !server->psk_dhe_ke13)
    return R_TLS_ERROR_NOT_NEEDED;

  /* A per-connection counter nonce keeps each ticket's PSK distinct. */
  r_store_be32 (nonce, server->nst13_count++);
  if (!r_prng_fill (server->prng, (ruint8 *) &age_add, sizeof (age_add)))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  if ((ret = r_tls_server_create_session_ticket13 (server,
          nonce, sizeof (nonce), age_add)) != R_TLS_ERROR_OK)
    return ret;

  if ((ret = r_tls_write_hs_new_session_ticket13 (body, sizeof (body), &bodylen,
          R_TLS_SESSION_TICKET_LIFETIME, age_add, nonce, sizeof (nonce),
          server->ticket, server->ticketsize,
          server->max_early_data13)) != R_TLS_ERROR_OK)
    return ret;

  /* message_seq goes on after the handshake, so the peer takes it in order. */
  return r_tls_server_send_hs13_full (server, R_TLS_HANDSHAKE_TYPE_NEW_SESSION_TICKET,
      body, bodylen, FALSE);
}

/* ----------------------------------------------------------------------- */

static RTLSError
r_tls_server_nego_hello (RTLSServer * server, const RTLSParser * parser)
{
  RTLSVersion verlo = parser->version, verhi = server->hello.version;
  RTLSHelloExt hsext = R_TLS_HELLO_EXT_INIT;
  RTLSError r;
  ruint16 count, i;
  rboolean alpn_offered = FALSE;
  RTLSCipherSuite preferred[] = {
    R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE,
    R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE,
    R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE,
    R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE,
    R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE,
    R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE,
    R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE,
    R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE,
    R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE,
    R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE,
    R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE,
    R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE,
    R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE,
    R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE,
    R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE,
    R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE, R_TLS_CS_NONE
  };
  RTLSCipherSuite * incoming;
  RTLSCipherSuite cs;
  rsize psize;

  /* Version check! */
  /* FIXME: Support something else than DTLS/TLS 1.2 */
  if (r_tls_version_is_dtls (verlo)) {
    if (!r_tls_version_is_dtls (verhi)) return R_TLS_ERROR_VERSION;
    if (verlo < R_TLS_VERSION_DTLS_1_2 || verhi > R_TLS_VERSION_DTLS_1_2)
      return R_TLS_ERROR_VERSION;
    server->version = R_TLS_VERSION_DTLS_1_2;
  } else {
    if (r_tls_version_is_dtls (verhi)) return R_TLS_ERROR_VERSION;
    if (verlo > R_TLS_VERSION_TLS_1_2 || verhi < R_TLS_VERSION_TLS_1_2)
      return R_TLS_ERROR_VERSION;
    server->version = R_TLS_VERSION_TLS_1_2;
  }

  R_LOG_DEBUG ("%p - ver %.4x", server, server->version);

  /* Detect a TLS 1.3 offer (supported_versions) before resolving SNI, so the
   * server_name callback sees the version that will actually be negotiated. The
   * full 1.3 negotiation runs after SNI (it needs the selected certificate). With the
   * extension the version of the ClientHello itself is no offer (RFC 8446 4.2.1). */
  {
    RTLSHelloExt sv = R_TLS_HELLO_EXT_INIT;
    if (r_tls_server_find_ext (server, R_TLS_EXT_TYPE_SUPPORTED_VERSIONS, &sv)) {
      /* A DTLS ClientHello offers DTLS 1.3 (0xfefc); a stream one TLS 1.3. */
      RTLSVersion v13 = r_tls_version_is_dtls (server->version) ?
          R_TLS_VERSION_DTLS_1_3 : R_TLS_VERSION_TLS_1_3;

      if (sv.len < 1 + sizeof (ruint16) || sv.data[0] != sv.len - 1 || (sv.data[0] & 1))
        return R_TLS_ERROR_CORRUPT_RECORD;
      if (server->max_version >= R_TLS_VERSION_TLS_1_3 &&
          r_tls_hello_ext_supported_versions_contains (&sv, v13))
        server->version = v13;
      else if (!r_tls_hello_ext_supported_versions_contains (&sv, server->version))
        return R_TLS_ERROR_VERSION;
    }
  }

  r_tls_server_parse_sni (server);
  if (server->cookie_keys != NULL &&
      (r = r_tls_server_check_cookie (server, parser)) != R_TLS_ERROR_OK)
    return r;

  /* Let the application select the certificate / policy for the
   * requested host now -- before cipher negotiation below -- so the chosen cert
   * key and any per-host cipher preference (the preferred_cipher_suites callback,
   * which sees the SNI from here on) drive suite selection. state is still
   * R_TLS_SERVER_HELLO, so the callback may call r_tls_server_set_cert /
   * _set_client_cert_mode / _set_min_rsa_bits / _set_key_limits. A callback error aborts the handshake. */
  if (server->server_name_cb != NULL) {
    RTLSError snierr = server->server_name_cb (server->userdata, server->sni, server);
    if (snierr != R_TLS_ERROR_OK)
      return snierr;
  }

  /* A ClientHello selecting TLS 1.3 (supported_versions) takes the 1.3 path;
   * NOT_NEEDED means it did not, so fall through to the <=1.2 negotiation. The
   * range cap suppresses 1.3 entirely, making the server a genuine 1.2 peer. */
  if (server->version == R_TLS_VERSION_TLS_1_3 ||
      server->version == R_TLS_VERSION_DTLS_1_3) {
    RTLSError r13 = r_tls_server_nego_hello13 (server);
    if (r13 != R_TLS_ERROR_NOT_NEEDED)
      return r13;
  }

  /* Falling through here means <=1.2 was negotiated; reject it if a higher
   * minimum was required. */
  if (r_tls_stream_version (server->version) < server->min_version)
    return R_TLS_ERROR_VERSION;

  /* RFC 7507: TLS_FALLBACK_SCSV marks a ClientHello as a deliberate downgrade
   * of the client's own retry. Having landed below the highest version we
   * support, that fallback was forced by a meddler -- refuse it. Pairs with the
   * RFC 8446 4.1.3 ServerHello.random sentinel, which guards the reverse path. */
  if (server->max_version > R_TLS_VERSION_TLS_1_2 &&
      r_tls_hello_msg_has_cipher_suite (&server->hello, R_TLS_CS_FALLBACK_SCSV))
    return R_TLS_ERROR_INAPPROPRIATE_FALLBACK;

  if (R_UNLIKELY (server->hello.cslen == 0 || (server->hello.cslen & 1)))
    return R_TLS_ERROR_CORRUPT_RECORD;
  count = server->hello.cslen / sizeof (ruint16);
  incoming = r_mem_newa_n (RTLSCipherSuite, count);
  for (i = 0; i < count; i++)
    incoming[i] = (RTLSCipherSuite) r_load_be16 (server->hello.cs + i * sizeof (ruint16));

  /* Compression: we only support null, but the client MUST offer it
   * (RFC 5246 7.4.1.4). An empty list is malformed; a non-empty list without
   * null is a well-formed-but-illegal parameter. */
  {
    ruint16 ncomp = r_tls_hello_msg_compression_count (&server->hello), c;

    if (ncomp == 0)
      return R_TLS_ERROR_CORRUPT_RECORD;
    for (c = 0; c < ncomp; c++) {
      if (r_tls_hello_msg_compression_method (&server->hello, c) == R_TLS_COMPRESSION_NULL)
        break;
    }
    if (c == ncomp)
      return R_TLS_ERROR_ILLEGAL_PARAMETER;
  }
  server->comp = R_TLS_COMPRESSION_NULL;

  /* Cipher suite */
  psize = R_N_ELEMENTS (preferred);
  if (server->cb.preferred_cipher_suites == NULL ||
      !server->cb.preferred_cipher_suites (server->userdata, server->version,
        preferred, &psize)) {
    psize = R_N_ELEMENTS (preferred);
    r_tls_server_default_cipher_suites (server->userdata, server->version,
        preferred, &psize);
  }

  /* What we sign is the ServerKeyExchange of an ECDHE suite. An absent extension
   * means no constraint. */
  server->cv_scheme = R_TLS_SIGN_SCHEME_NONE;
  if (server->cert != NULL) {
    server->cv_scheme = r_tls_server_find_ext (server, R_TLS_EXT_TYPE_SIGNATURE_ALGORITHMS, &hsext) ?
        r_tls_sign_scheme_choose (server->cert, FALSE,
            hsext.data + sizeof (ruint16), r_tls_hello_ext_sign_scheme_count (&hsext)) :
        r_tls_sign_scheme_choose (server->cert, FALSE, NULL, 0);
  }

  /* Drop ECDHE suites from the preference list when the client offered no
   * curve we can do an ephemeral exchange on, or no signature that we can make,
   * so the filter falls back to a static-RSA suite rather than selecting an
   * unusable ECDHE one. */
  {
    rboolean can_ecdhe = r_tls_server_nego_ecdhe_curve (server, &server->ecdhe_curve) &&
        server->cv_scheme != R_TLS_SIGN_SCHEME_NONE;
    rsize w = 0, k;

    for (k = 0; k < psize; k++) {
      const RTLSCipherSuiteInfo * pi = r_tls_cipher_suite_get_info (preferred[k]);
      RKeyExchangeType kx;

      if (pi == NULL)
        continue;
      kx = pi->key_exchange;

      if (!r_tls_cert_fits_key_exchange (server->cert, kx))
        continue;
      if ((kx == R_KEY_EXCHANGE_ECDHE_RSA || kx == R_KEY_EXCHANGE_ECDHE_ECDSA) &&
          !can_ecdhe)
        continue;

      preferred[w++] = preferred[k];
    }
    psize = w;
  }

  if ((cs = r_tls_cipher_suite_filter (incoming, count, preferred, (ruint)psize)) == R_TLS_CS_NONE ||
      (server->csinfo = r_tls_cipher_suite_get_info (cs)) == NULL) {
    R_LOG_WARNING ("No common cipher suites (in: %u, preferred: %u)",
        (ruint)count, (ruint)R_N_ELEMENTS (preferred));
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  }

  server->ecdhe = (server->csinfo->key_exchange == R_KEY_EXCHANGE_ECDHE_RSA ||
      server->csinfo->key_exchange == R_KEY_EXCHANGE_ECDHE_ECDSA);

  R_LOG_DEBUG ("%p - cipher site %s", server, server->csinfo->str);

  switch (server->version) {
    case R_TLS_VERSION_DTLS_1_2:
    case R_TLS_VERSION_TLS_1_2:
      /* The PRF and transcript hash follow the negotiated suite (SHA-256 for
       * every suite except the AES-256-GCM ones, which are SHA-384). */
      if (!r_tls_prf_and_hash_for (server->csinfo->prf, &server->prf, &server->hshash))
        return R_TLS_ERROR_HANDSHAKE_FAILURE;
      server->hsmsgs.keep = server->client_cert_mode != R_TLS_CLIENT_CERT_MODE_NONE;
      break;
    default:
      return R_TLS_ERROR_VERSION;
  }

  server->support_renego = FALSE;
  server->support_new_session_ticket = FALSE;
  server->support_ext_master_secret = FALSE;
  server->encrypt_then_mac = FALSE;
  server->dtls_srtp_profile = R_SRTP_CS_NONE;
  server->alpn_selected = NULL;
  server->max_fragment = 0;
  if ((r = r_tls_server_nego_record_size_limit (server)) != R_TLS_ERROR_OK)
    return r;
  r_tls_server_nego_cert_exts (server);

  for (r = r_tls_hello_msg_extension_first (&server->hello, &hsext);
      r == R_TLS_ERROR_OK;
      r = r_tls_hello_msg_extension_next (&server->hello, &hsext)) {
    switch (hsext.type) {
      case R_TLS_EXT_TYPE_RENEGOTIATION_INFO:
        server->support_renego = TRUE;
        /* RFC 5746: extension_data is renegotiated_connection<0..255> (a
         * 1-byte length prefix). It must be empty on the initial handshake;
         * rlib does not renegotiate, so a non-empty value is rejected. */
        if (hsext.len < 1 || hsext.data[0] != hsext.len - 1)
          return R_TLS_ERROR_CORRUPT_RECORD;
        if (hsext.data[0] != 0)
          return R_TLS_ERROR_HANDSHAKE_FAILURE;
        break;
      case R_TLS_EXT_TYPE_SESSION_TICKET:
        server->support_new_session_ticket = TRUE;
        break;
      case R_TLS_EXT_TYPE_USE_SRTP:
        r_tls_server_select_srtp_profile (server, &hsext);
        break;
      case R_TLS_EXT_TYPE_ENCRYPT_THEN_MAC:
        /* RFC 7366: only applies to block (CBC) cipher suites; AEAD and
         * stream/NULL suites ignore it. */
        if (server->csinfo->cipher->mode == R_CRYPTO_CIPHER_MODE_CBC)
          server->encrypt_then_mac = TRUE;
        break;
      case R_TLS_EXT_TYPE_EXTENDED_MASTER_SECRET:
        server->support_ext_master_secret = TRUE;
        break;
      case R_TLS_EXT_TYPE_APPLICATION_LAYER_PROTOCOL_NEGOTIATION:
        /* Select the first of our configured protocols the client also offered
         * (server preference). With nothing configured we do not participate. */
        alpn_offered = TRUE;
        for (i = 0; i < server->alpn_count && server->alpn_selected == NULL; i++) {
          rsize plen = r_strlen (server->alpn_protocols[i]);
          if (r_tls_hello_ext_alpn_contains (&hsext,
                (const ruint8 *) server->alpn_protocols[i], (ruint8) plen)) {
            server->alpn_selected = server->alpn_protocols[i];
            server->alpn_selected_len = plen;
          }
        }
        break;
      case R_TLS_EXT_TYPE_MAX_FRAGMENT_LENGTH:
        /* RFC 6066: a single byte, 1..4 -> 2^9..2^12. Any other value (or a
         * malformed length) is illegal. The cap is echoed in the ServerHello
         * and enforced on both directions. */
        if (server->record_size_limit != 0 && server->peer_record_size_limit != 0)
          break;                  /* RFC 8449, 5 */
        if (hsext.len != 1 || hsext.data[0] < 1 || hsext.data[0] > 4)
          return R_TLS_ERROR_ILLEGAL_PARAMETER;
        server->max_fragment = hsext.data[0];
        break;
      /* server_name (SNI) is parsed earlier, in r_tls_server_parse_sni. */
      default:
        break;
    }
  }

  /* The client offered ALPN and we have protocols configured but none matched:
   * abort (RFC 7301 3.2). With no protocols configured we simply ignore it. */
  if (alpn_offered && server->alpn_count > 0 && server->alpn_selected == NULL)
    return R_TLS_ERROR_NO_APPLICATION_PROTOCOL;

  /* RFC 5746 3.6: the SCSV signals secure-renegotiation support just like
   * an empty renegotiation_info extension. */
  if (r_tls_hello_msg_has_cipher_suite (&server->hello,
        R_TLS_CS_EMPTY_RENEGOTIATION_INFO_SCSV))
    server->support_renego = TRUE;

  return R_TLS_ERROR_OK;
}

static RTLSError
r_tls_server_parse_client_certificate (RTLSServer * server,
    const RTLSParser * parser)
{
  RCryptoCert * chain[R_TLS_MAX_CHAIN];
  RTLSCertificate leaf = R_TLS_CERTIFICATE_INIT;
  ruint n, i;
  RTLSError err;

  if ((err = r_tls_parser_parse_certificate_chain (parser, FALSE, &leaf, chain, &n)) != R_TLS_ERROR_OK)
    return err;

  if (n == 0) {
    /* TLS 1.2: a client with no suitable certificate sends an empty list rather
     * than the SSLv3 no_certificate alert. */
    if (server->client_cert_mode == R_TLS_CLIENT_CERT_MODE_REQUIRE)
      return R_TLS_ERROR_NO_CERTIFICATE;          /* -> handshake_failure */
    server->client_cert_received = FALSE;          /* REQUEST: proceed unauthenticated */
    return R_TLS_ERROR_OK;
  }

  /* Trust/chain validation is delegated to the caller's verify_cert callback
   * (as on the client side); keep the leaf for the CertificateVerify check. */
  if (r_tls_cert_has_weak_key (chain[0], server->min_rsa_bits) || !r_tls_cert_can_sign (chain[0]) ||
      (server->cb.verify_cert != NULL && !server->cb.verify_cert (server->userdata, chain, n))) {
    err = R_TLS_ERROR_CORRUPT_CERTIFICATE;         /* -> bad_certificate */
  } else if ((server->peer_pubkey = r_crypto_cert_get_public_key (chain[0])) == NULL) {
    err = R_TLS_ERROR_CORRUPT_CERTIFICATE;
  } else {
    server->peer_cert = r_crypto_cert_ref (chain[0]);
    server->client_cert_received = TRUE;
  }

  for (i = 0; i < n; i++)
    r_crypto_cert_unref (chain[i]);

  return err;
}

/* Verify the client's CertificateVerify: its signature covers the handshake
 * messages through ClientKeyExchange (this one isn't folded in yet). */
static RTLSError
r_tls_server_parse_certificate_verify (RTLSServer * server, const RTLSParser * parser)
{
  RTLSSignatureScheme scheme;
  const ruint8 * sig;
  ruint16 sigsize;
  RTLSError err;

  if (R_UNLIKELY (server->peer_pubkey == NULL))   /* CertVerify with no cert */
    return R_TLS_ERROR_WRONG_STATE;

  if ((err = r_tls_parser_parse_certificate_verify (parser, &scheme, &sig, &sigsize))
        != R_TLS_ERROR_OK)
    return err;
  if (server->hsmsgs.data == NULL)
    return R_TLS_ERROR_OOM;

  err = r_tls_verify (server->peer_pubkey, FALSE, scheme,
      server->hsmsgs.data, server->hsmsgs.size, sig, sigsize);
  r_tls_hs_messages_clear (&server->hsmsgs);
  return err;
}

static RTLSError
r_tls_server_parse_client_key_exchange (RTLSServer * server,
    const RTLSParser * parser, ruint8 pms[R_TLS_ECDHE_SECRET_MAX], rsize * pmslen)
{
  const ruint8 * encpms;
  rsize size;
  RTLSError ret;

  if (server->ecdhe) {
    const ruint8 * point;
    ruint8 pointlen;
    RCryptoKey * peer;
    rboolean ok;

    if ((ret = r_tls_parser_parse_client_key_exchange_ecdhe (parser, &point, &pointlen))
          != R_TLS_ERROR_OK)
      return ret;
    if (server->ecdhe_key == NULL)
      return R_TLS_ERROR_WRONG_STATE;
    /* point_read decodes/checks the peer point, compute rejects identity and
     * zero secrets; the shared secret is the variable-length premaster. */
    if ((peer = r_tls_ecdhe_point_read (server->ecdhe_curve, point, pointlen)) == NULL)
      return R_TLS_ERROR_HANDSHAKE_FAILURE;
    ok = r_tls_ecdhe_compute (server->ecdhe_key, peer, pms, R_TLS_ECDHE_SECRET_MAX, pmslen);
    r_crypto_key_unref (peer);
    return ok ? R_TLS_ERROR_OK : R_TLS_ERROR_HANDSHAKE_FAILURE;
  }

  *pmslen = 48;
  if ((ret = r_tls_parser_parse_client_key_exchange_rsa (parser, &encpms, &size)) == R_TLS_ERROR_OK) {
    ruint8 * out;

    /* size is the peer's encrypted-PMS length; cap it before the
     * stack allocation (a real RSA block is at most a few hundred
     * bytes even for very large keys). */
    if (R_UNLIKELY (size > 2048))
      return R_TLS_ERROR_CORRUPT_RECORD;
    out = r_alloca (size);

    /* Stands in for the decrypted secret if that turns out bad, so it must
     * be unpredictable. */
    if (!r_prng_fill (server->prng, pms, 48))
      return R_TLS_ERROR_HANDSHAKE_FAILURE;
    if (r_crypto_key_decrypt (server->privkey, server->prng, encpms, size, out, &size) == R_CRYPTO_OK) {
      if (size == 48) {
        r_memcpy (pms, out, size);
        /* FIXME: Should we just skip this version treatment, and rather
         *        check for correct version?*/
        if (R_LIKELY (server->version >= R_TLS_VERSION_SSL_3_0)) {
          pms[0] = (((ruint16)server->version) >> 8) & 0xff;
          pms[1] = (((ruint16)server->version)     ) & 0xff;
        }
      } else {
        pms[0] = (((ruint16)server->version) >> 8) & 0xff;
        pms[1] = (((ruint16)server->version)     ) & 0xff;
      }
    }
  }

  return ret;
}

/* RFC 7627: when extended master secret is negotiated the seed is the
 * handshake-transcript hash through ClientKeyExchange (the session hash)
 * rather than the client/server randoms. The caller must therefore have
 * absorbed the ClientKeyExchange into hshash before calling this. */
static RTLSError
r_tls_server_derive_master_secret (RTLSServer * server,
    const ruint8 * pms, rsize pmslen)
{
  RTLSError ret;

  if (server->support_ext_master_secret) {
    rsize hashsize = r_msg_digest_size (server->hshash);
    ruint8 * sessionhash = r_alloca (hashsize);

    if (!r_msg_digest_get_data (server->hshash, sessionhash, hashsize, NULL))
      return R_TLS_ERROR_HANDSHAKE_FAILURE;

    ret = server->prf (server->mastersecret, sizeof (server->mastersecret),
        pms, pmslen, R_STR_WITH_SIZE_ARGS ("extended master secret"),
        sessionhash, hashsize, NULL);
  } else {
    ret = server->prf (server->mastersecret, sizeof (server->mastersecret),
        pms, pmslen, R_STR_WITH_SIZE_ARGS ("master secret"),
        server->hello.random, (rsize)R_TLS_HELLO_RANDOM_BYTES,
        server->servrandom, (rsize)R_TLS_HELLO_RANDOM_BYTES,
        NULL);
  }

  return ret;
}

static RTLSError
r_tls_server_expand_master_secret (RTLSServer * server)
{
  ruint8 keyblock[256];
  RTLSError ret;

  /* Idempotent: release any keys a prior call installed so a re-expansion
   * (e.g. a full handshake after a failed resume) never leaks them. */
  if (server->client.hmac != NULL) { r_hmac_free (server->client.hmac); server->client.hmac = NULL; }
  if (server->server.hmac != NULL) { r_hmac_free (server->server.hmac); server->server.hmac = NULL; }
  if (server->client.cipher != NULL) { r_crypto_cipher_unref (server->client.cipher); server->client.cipher = NULL; }
  if (server->server.cipher != NULL) { r_crypto_cipher_unref (server->server.cipher); server->server.cipher = NULL; }
  r_free (server->client.fixediv); server->client.fixediv = NULL;
  r_free (server->server.fixediv); server->server.fixediv = NULL;

  if (server->prf (keyblock, sizeof (keyblock),
        server->mastersecret, sizeof (server->mastersecret),
        R_STR_WITH_SIZE_ARGS ("key expansion"),
        server->servrandom, (rsize)R_TLS_HELLO_RANDOM_BYTES,
        server->hello.random, (rsize)R_TLS_HELLO_RANDOM_BYTES,
        NULL) != R_TLS_ERROR_OK) {
    r_memclear_secure (keyblock, sizeof (keyblock));
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  }

  {
    ruint8 * ptr = keyblock;
    rsize size;

    ret = R_TLS_ERROR_OK;

    /* MAC */
    if ((size = r_msg_digest_type_size (server->csinfo->mac)) > 0) {
      R_LOG_DEBUG ("HMAC (%d) from keyblock of size %u", server->csinfo->mac, (ruint)size);
      server->client.hmac = r_hmac_new (server->csinfo->mac, ptr, size); ptr += size;
      server->server.hmac = r_hmac_new (server->csinfo->mac, ptr, size); ptr += size;
      if (server->client.hmac == NULL || server->server.hmac == NULL)
        ret = R_TLS_ERROR_OOM;
    }

    /* Key */
    if (ret == R_TLS_ERROR_OK && (size = server->csinfo->cipher->keybits / 8) > 0) {
      R_LOG_DEBUG ("Key from keyblock of size %u", (ruint)size);
      server->client.cipher = r_crypto_cipher_new (server->csinfo->cipher, ptr); ptr += size;
      server->server.cipher = r_crypto_cipher_new (server->csinfo->cipher, ptr); ptr += size;
      if (server->client.cipher == NULL || server->server.cipher == NULL)
        ret = R_TLS_ERROR_OOM;
    }

    /* IV — for GCM this is the 4-byte fixed salt (ivsize-8); ChaCha20-Poly1305
     * (RFC 7905) and CBC keep the full ivsize (CBC's explicit IV is per-record). */
    if (ret == R_TLS_ERROR_OK) {
      const RCryptoCipherInfo * ci = server->csinfo->cipher;
      size = (ci->mode == R_CRYPTO_CIPHER_MODE_GCM) ?
          ci->ivsize - R_TLS_AEAD_EXPLICIT_NONCE_SIZE : ci->ivsize;
      if (size > 0) {
        R_LOG_DEBUG ("IV from keyblock of size %u", (ruint)size);
        server->client.fixediv = r_memdup (ptr, size); ptr += size;
        server->server.fixediv = r_memdup (ptr, size); ptr += size;
        if (server->client.fixediv == NULL || server->server.fixediv == NULL)
          ret = R_TLS_ERROR_OOM;
      }
    }
  }

  /* Any partial allocations are released by r_tls_server_free. */
  r_memclear_secure (keyblock, sizeof (keyblock));
  return ret;
}

static RTLSError
r_tls_server_parse_finished (RTLSServer * server, const RTLSParser * parser)
{
  RTLSError ret;
  const ruint8 * verify_data;
  rsize size;

  if ((ret = r_tls_parser_parse_finished (parser, &verify_data, &size)) == R_TLS_ERROR_OK) {
    /* verify-data is 12 bytes for TLS 1.x; bound it so a peer can't drive
     * the stack allocations below with a huge length. */
    if (size >= 12 && size <= 64) {
      ruint8 * verify_calc = r_alloca (size);
      rsize hashsize = r_msg_digest_size (server->hshash);
      ruint8 * hash = r_alloca (hashsize);
      r_msg_digest_get_data (server->hshash, hash, hashsize, NULL);

      if ((ret = server->prf (verify_calc, size,
            server->mastersecret, sizeof (server->mastersecret),
            R_STR_WITH_SIZE_ARGS ("client finished"),
            hash, hashsize, NULL)) == R_TLS_ERROR_OK) {
        if (r_memcmp_ct (verify_calc, verify_data, size) != 0) {
          R_LOG_WARNING ("Handshake NOT verified");
          R_LOG_MEM_DUMP (R_LOG_LEVEL_DEBUG, verify_data, size);
          R_LOG_DEBUG ("expected:");
          R_LOG_MEM_DUMP (R_LOG_LEVEL_DEBUG, verify_calc, size);
          ret = R_TLS_ERROR_HS_VERIFICATION_FAILED;
        }
      }
    } else {
      ret = R_TLS_ERROR_CORRUPT_RECORD;
    }
  }

  return ret;
}


static rboolean r_tls_server_send_out (RTLSServer * server);
static void r_tls_server_resend_lost (RTLSServer * server);
static void r_tls_server_revive_flight (RTLSServer * server);
static void r_tls_server_send_ack13 (RTLSServer * server);

/* Build an alert record and queue it for sending; the caller flushes. */
static RTLSError
r_tls_server_emit_alert (RTLSServer * server, RTLSAlertLevel level,
    RTLSAlertType alert)
{
  RBuffer * buf;
  RTLSError ret = R_TLS_ERROR_OOM;
  /* Use the negotiated version once known, else the version of the
   * record being processed (the handshake may have failed before
   * negotiation). */
  RTLSVersion ver = (server->version != 0) ? server->version : server->recordver;

  if (server->self_closed)     /* a close_notify is the last that we send */
    return R_TLS_ERROR_WRONG_STATE;

  /* Once 1.3 write keys are installed, alerts are AEAD-protected as
   * application_data (RFC 8446 5); only the pre-key handshake alerts are
   * plaintext. */
  if (server->tls13 && server->rk_write.cipher != NULL) {
    ruint8 body[2] = { (ruint8) level, (ruint8) alert };
    return r_tls_server_protect_record13 (server, R_TLS_CONTENT_TYPE_ALERT,
        body, sizeof (body));
  }

  if ((buf = r_tls_server_alloc_buffer (server)) != NULL) {
    RMemMapInfo info = R_MEM_MAP_INFO_INIT;

    if (r_buffer_map (buf, &info, R_MEM_MAP_WRITE)) {
      rsize sz = 0;

      if (r_tls_version_is_dtls (ver))
        ret = r_dtls_write_alert (info.data, info.size, &sz, r_tls_record_version (ver),
            server->server.epoch, server->server.seqno, level, alert);
      else
        ret = r_tls_write_alert (info.data, info.size, &sz, r_tls_record_version (ver), level, alert);
      r_buffer_unmap (buf, &info);

      if (ret == R_TLS_ERROR_OK) {
        r_buffer_set_size (buf, sz);
        ret = r_tls_server_send_record (server, buf);
      }
    }
    r_buffer_unref (buf);
  }

  return ret;
}

static void
r_tls_server_send_alert (RTLSServer * server, RTLSAlertType alert)
{
  RTLSError ret;

  /* A fatal alert or a close_notify ends the session, so what we can't read after it
   * doesn't get another. */
  if (server->state >= R_TLS_SERVER_CLOSED)
    return;

  R_LOG_WARNING ("Sending alert: 0x%.2x in state (%d)", alert, server->state);

  /* Emit a fatal alert record to the peer. Best-effort: even if it
   * cannot be built/sent we still report and move to the error state. */
  if ((ret = r_tls_server_emit_alert (server, R_TLS_ALERT_LEVEL_FATAL, alert))
      != R_TLS_ERROR_OK)
    R_LOG_WARNING ("Failed to emit alert 0x%.2x: %d", alert, ret);
  /* The peer can answer from within out, and the session is over by then. */
  r_tls_server_change_state (server, R_TLS_SERVER_ERROR);
  /* Flush now: the caller returns an error, skipping the normal
   * send_out in r_tls_server_incoming_data. */
  if (ret == R_TLS_ERROR_OK)
    r_tls_server_send_out (server);

  if (server->cb.error != NULL)
    server->cb.error (server->userdata, alert, server);
}

static RTLSError
r_tls_server_state_error (RTLSServer * server, const RTLSParser * parser)
{
  (void) server;
  (void) parser;

  return R_TLS_ERROR_OK;
}

/* Once closed (close_notify exchanged) any further record is dropped. */
static RTLSError
r_tls_server_state_closed (RTLSServer * server, const RTLSParser * parser)
{
  (void) server;
  (void) parser;

  return R_TLS_ERROR_OK;
}

/* Attempt an abbreviated (RFC 5077) handshake from a ticket offered in the
 * ClientHello. On success the master secret and negotiated parameters have been
 * recovered from the ticket, the write keys are installed, and the server is
 * ready to emit the resumed flight; returns TRUE. Any failure -- no / unopenable
 * / expired ticket, or a suite no longer offered -- returns FALSE and leaves the
 * caller to run a full handshake (which issues a fresh ticket). */
/* Attempt to resume from a session ticket. Returns R_TLS_ERROR_NOT_NEEDED when
 * the ClientHello is not resumable (no ticket, or a bad / expired / unusable
 * one) and no server state was touched -- the caller runs a full handshake.
 * R_TLS_ERROR_OK means the session was adopted. Any other (negative) result
 * means a commit step failed after state was mutated: the caller must abort the
 * handshake rather than fall back (a fallback would re-derive over half-adopted
 * state). */
static RTLSError
r_tls_server_try_resume (RTLSServer * server)
{
  RTLSHelloExt hsext = R_TLS_HELLO_EXT_INIT;
  RTLSError r;
  ruint8 plain[R_TLS_TICKET_STATE_SIZE];
  rsize plainlen;
  const ruint8 * ticket = NULL;
  rsize ticketlen = 0;
  RTLSVersion ver;
  RTLSCipherSuite cs;
  const RTLSCipherSuiteInfo * csinfo;
  RClockTime issued_at, now;
  rboolean ems;

  if (!r_tls_server_uses_tickets (server))
    return R_TLS_ERROR_NOT_NEEDED;

  for (r = r_tls_hello_msg_extension_first (&server->hello, &hsext);
      r == R_TLS_ERROR_OK;
      r = r_tls_hello_msg_extension_next (&server->hello, &hsext)) {
    if (hsext.type == R_TLS_EXT_TYPE_SESSION_TICKET) {
      ticket = hsext.data;
      ticketlen = hsext.len;
      break;
    }
  }
  if (ticket == NULL || ticketlen == 0)
    return R_TLS_ERROR_NOT_NEEDED;

  if (!r_tls_session_ticket_keys_open (server->ticket_keys, ticket, ticketlen,
        plain, sizeof (plain), &plainlen))
    return R_TLS_ERROR_NOT_NEEDED;
  if (plainlen != sizeof (plain) || plain[0] != R_TLS_TICKET_STATE_VERSION) {
    r_memclear_secure (plain, sizeof (plain));
    return R_TLS_ERROR_NOT_NEEDED;
  }

  ver = (RTLSVersion) r_load_be16 (&plain[1]);
  cs = (RTLSCipherSuite) r_load_be16 (&plain[3]);
  ems = (plain[5] != 0);
  issued_at = (RClockTime) r_load_be64 (&plain[6]);

  /* Validate before adopting the recovered session: same version, not expired,
   * the recovered suite must still be offered (RFC 5077), and the extended
   * master secret state must match this ClientHello -- nego_hello has already
   * set support_ext_master_secret from the offered extension, so resuming an
   * EMS session without the extension (or vice versa) is refused as a downgrade
   * (RFC 7627 5.3). So is another server name (RFC 6066 3). All these reject as
   * "not resumable": no state mutated yet. */
  now = r_tls_server_now (server);
  if (ver != server->version ||
      now < issued_at ||
      now - issued_at > (RClockTime) R_TLS_SESSION_TICKET_LIFETIME * R_SECOND ||
      ems != server->support_ext_master_secret ||
      !r_tls_hello_msg_has_cipher_suite (&server->hello, cs) ||
      !r_tls_server_ticket_name_matches (&plain[14 + sizeof (server->mastersecret)],
        server->sni, r_strlen (server->sni)) ||
      (csinfo = r_tls_cipher_suite_get_info (cs)) == NULL) {
    r_memclear_secure (plain, sizeof (plain));
    return R_TLS_ERROR_NOT_NEEDED;
  }

  /* --- Commit: server state is mutated past here. A failure now aborts the
   * handshake (returned to the caller), it does not fall back. --- */

  /* Adopt the resumed session: the suite comes from the ticket, not this
   * ClientHello's preference-ordered negotiation (RFC 7627 5.1). */
  server->csinfo = csinfo;
  r_memcpy (server->mastersecret, &plain[14], sizeof (server->mastersecret));
  r_memclear_secure (plain, sizeof (plain));

  /* Re-select the PRF and transcript hash for the recovered suite: nego_hello
   * derived them from the negotiated suite, which the ticket suite may differ
   * from. The ClientHello is fed to hshash only after this returns (state_hello),
   * so swapping the hash here is transcript-safe; free the old one first. */
  if (server->hshash != NULL)
    r_msg_digest_free (server->hshash);
  server->hshash = NULL;
  if (!r_tls_prf_and_hash_for (csinfo->prf, &server->prf, &server->hshash))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;

  /* The client's own session id tells it that the ticket was accepted (RFC 5077 3.4). */
  server->session_id_len = MIN (server->hello.sidlen, (ruint8) sizeof (server->session_id));
  if (server->session_id_len > 0)
    r_memcpy (server->session_id, server->hello.sid, server->session_id_len);
  /* Pin the server random now: key expansion below and the ServerHello both consume
   * it, and they must agree. */
  if (!server->servrandompinned) {
    if ((r = r_tls_generate_hello_random (server->servrandom, server->prng)) != R_TLS_ERROR_OK)
      return r;
    /* Resuming a <= 1.2 session still warrants the downgrade sentinel when the
     * server is 1.3-capable (RFC 8446 4.1.3), matching r_tls_server_write_hello. */
    if (server->max_version >= R_TLS_VERSION_TLS_1_3)
      r_tls13_downgrade_random (server->servrandom, server->version);
    server->servrandompinned = TRUE;
  }

  /* The master secret comes from the ticket, so expand the key block directly
   * (no derivation from a pre-master secret). */
  if ((r = r_tls_server_expand_master_secret (server)) != R_TLS_ERROR_OK)
    return r;

  server->resumed = TRUE;
  return R_TLS_ERROR_OK;
}

/* Write the next message of a flight, unless an earlier one failed. One
 * that isn't needed for this handshake is left out. */
static RTLSError
r_tls_server_write_next (RTLSServer * server, RTLSError err,
    RTLSError (*write) (RTLSServer * server))
{
  if (err != R_TLS_ERROR_OK)
    return err;
  if ((err = write (server)) == R_TLS_ERROR_OK)
    server->server.msgseq++;
  return err != R_TLS_ERROR_NOT_NEEDED ? err : R_TLS_ERROR_OK;
}

/* End a flight with ChangeCipherSpec and, encrypted, Finished. */
static RTLSError
r_tls_server_write_flight_end (RTLSServer * server)
{
  RTLSError err;

  /* The session works without a ticket. */
  if (r_tls_server_write_new_session_ticket (server) == R_TLS_ERROR_OK)
    server->server.msgseq++;
  if ((err = r_tls_server_write_change_cipher (server)) == R_TLS_ERROR_OK)
    server->encrypt = r_tls_server_cipher_encrypt;
  return r_tls_server_write_next (server, err, r_tls_server_write_finished);
}

/* Be done with a ClientHello from a client that hasn't shown where it is, as if it never
 * came: that can be anyone, so it doesn't end the handshake of the one that is there. */
static RTLSError
r_tls_server_forget_hello (RTLSServer * server, RTLSError err)
{
  RTLSError ret;

  if (err != R_TLS_ERROR_NOT_NEEDED &&
      (ret = r_tls_server_emit_alert (server, R_TLS_ALERT_LEVEL_FATAL, r_tls_alert_for_error (err))) != R_TLS_ERROR_OK)
    R_LOG_WARNING ("Failed to emit alert for %d: %d", err, ret);

  if (server->hellobuf != NULL) {
    r_buffer_unref (server->hellobuf);
    server->hellobuf = NULL;
  }
  r_memclear (&server->hello, sizeof (server->hello));
  r_free (server->sni);
  server->sni = NULL;
  server->version = 0;
  return R_TLS_ERROR_OK;
}

static RTLSError
r_tls_server_state_hello (RTLSServer * server, const RTLSParser * parser)
{
  RTLSError err;
  RTLSHandshakeType type;

  /* The parser takes a ServerHello as well. */
  if ((err = r_tls_parser_parse_handshake_peek_type (parser, &type)) == R_TLS_ERROR_OK &&
      type != R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO)
    err = R_TLS_ERROR_WRONG_TYPE;
  if (err == R_TLS_ERROR_OK && (err = r_tls_parser_parse_hello (parser, &server->hello)) == R_TLS_ERROR_OK &&
      server->hrr_sent) {
    /* Second ClientHello after our HelloRetryRequest. The transcript already
     * holds message_hash(CH1) || HelloRetryRequest, so validate the retry, fold
     * CH2 and run the 1.3 flight. */
    if ((err = r_tls_server_nego_hello13_retry (server)) == R_TLS_ERROR_OK) {
      r_tls_server_hs_fold (server, parser->fragment.data, parser->fragment.size);
      if ((err = r_tls_server_write_flight13 (server)) == R_TLS_ERROR_OK)
        err = r_tls_server_change_state (server, R_TLS_SERVER_FINISHED);
    }
    if (err != R_TLS_ERROR_OK)
      r_tls_server_send_alert (server, r_tls_alert_for_error (err));
    return err;
  }

  if (err == R_TLS_ERROR_OK) {
    R_LOG_DEBUG ("%p - client hello parsed record ver %.4x, hello ver %.4x",
        server, parser->version, server->hello.version);
    server->hellobuf = r_buffer_ref (parser->buf);
    /* Something in front of us can have answered the first ClientHello with a
     * HelloVerifyRequest, and our messages are numbered after that (RFC 6347 4.2.2). */
    if (r_tls_parser_is_dtls (parser))
      server->server.msgseq = r_load_be16 (parser->fragment.data + R_TLS_HS_HDR_SIZE);

    /* nego_hello resolves SNI and fires the server_name callback (cert / policy
     * / per-host cipher selection) before choosing the cipher suite. */
    if ((err = r_tls_server_nego_hello (server, parser)) == R_TLS_ERROR_OK) {
      if (server->tls13) {
        /* The 1.3 flight is written below, after the ClientHello is folded into
         * the transcript; state advances there. A pre_shared_key offer is
         * accepted (or declined to a full handshake) as part of writing it. */
      } else {
        RTLSError rr = r_tls_server_try_resume (server);
        if (rr == R_TLS_ERROR_OK)
          err = r_tls_server_change_state (server, R_TLS_SERVER_CHANGE_CIPHER);
        else if (rr == R_TLS_ERROR_NOT_NEEDED)
          err = r_tls_server_change_state (server, R_TLS_SERVER_CERTIFICATE);
        else
          err = rr;   /* resume committed then failed: abort, do not fall back */
      }
    }
  }
  if (err != R_TLS_ERROR_OK && server->cookie_keys != NULL && !server->cookie_verified)
    return r_tls_server_forget_hello (server, err);

  switch (err) {
    case R_TLS_ERROR_OK:
      /* DTLS retransmits its handshake flights until they are answered or acknowledged. */
      server->rtx.paced = server->dtls13;
      if ((server->rtx.capturing = r_tls_version_is_dtls (server->version)))
        r_dtls_rtx_begin (&server->rtx, server->loop, server->reasm);

      if (server->tls13 && server->ks_peer_pub == NULL) {
        if ((err = r_tls_server_write_hrr (server, parser)) != R_TLS_ERROR_OK)
          r_tls_server_send_alert (server, r_tls_alert_for_error (err));
        break;
      }

      R_LOG_TRACE ("Updating HS hash with ClientHello %u bytes",
          (ruint)parser->fragment.size);
      r_tls_server_hs_fold (server, parser->fragment.data, parser->fragment.size);

      if (server->tls13) {
        /* Send ServerHello..Finished, then await the client Finished. */
        if ((err = r_tls_server_write_flight13 (server)) == R_TLS_ERROR_OK)
          err = r_tls_server_change_state (server, R_TLS_SERVER_FINISHED);
        if (err != R_TLS_ERROR_OK)
          r_tls_server_send_alert (server, r_tls_alert_for_error (err));
        break;
      }

      if (server->resumed) {
        /* Abbreviated flight: the server Finished is sent now, ahead of the
         * client's. A fresh NewSessionTicket is reissued to refresh the
         * lifetime (RFC 5077), before the ChangeCipherSpec so it is plaintext
         * and folded into the server Finished's transcript. The client answers
         * with its ChangeCipherSpec + Finished. */
        err = r_tls_server_write_next (server, err, r_tls_server_write_hello);
        if (err == R_TLS_ERROR_OK)
          err = r_tls_server_write_flight_end (server);
      } else {
        err = r_tls_server_write_next (server, err, r_tls_server_write_hello);
        err = r_tls_server_write_next (server, err, r_tls_server_write_certificate);
        err = r_tls_server_write_next (server, err, r_tls_server_write_certificate_status);
        err = r_tls_server_write_next (server, err, r_tls_server_write_key_exchange);
        err = r_tls_server_write_next (server, err, r_tls_server_write_cert_req);
        err = r_tls_server_write_next (server, err, r_tls_server_write_hello_done);
      }
      if (err != R_TLS_ERROR_OK)
        r_tls_server_send_alert (server, r_tls_alert_for_error (err));
      break;
    default:
      r_tls_server_send_alert (server, r_tls_alert_for_error (err));
      break;
  }

  return err;
}

static RTLSError
r_tls_server_state_certificate (RTLSServer * server, const RTLSParser * parser)
{
  RTLSError err;

  RTLSHandshakeType type;
  if ((err = r_tls_parser_parse_handshake_peek_type (parser, &type)) == R_TLS_ERROR_OK) {
    if (type == R_TLS_HANDSHAKE_TYPE_CERTIFICATE &&
        server->client_cert_mode != R_TLS_CLIENT_CERT_MODE_NONE) {
      if ((err = r_tls_server_parse_client_certificate (server, parser)) == R_TLS_ERROR_OK)
        err = r_tls_server_change_state (server, R_TLS_SERVER_KEY_EXCHANGE);
    } else if (type == R_TLS_HANDSHAKE_TYPE_CLIENT_KEY_EXCHANGE) {
      /* Client sent no Certificate at all; fatal when one is required. */
      if (server->client_cert_mode == R_TLS_CLIENT_CERT_MODE_REQUIRE)
        err = R_TLS_ERROR_NO_CERTIFICATE;
      else if ((err = r_tls_server_change_state (server, R_TLS_SERVER_KEY_EXCHANGE)) == R_TLS_ERROR_OK)
        err = R_TLS_ERROR_NOT_NEEDED;
    } else {
      err = R_TLS_ERROR_WRONG_TYPE;
    }
  }

  switch (err) {
    case R_TLS_ERROR_OK:
      R_LOG_TRACE ("Updating HS hash with ClientCertificate %u bytes",
          (ruint)parser->fragment.size);
      r_tls_server_hs_fold (server, parser->fragment.data, parser->fragment.size);
      break;
    case R_TLS_ERROR_NOT_NEEDED:
      break;
    default:
      r_tls_server_send_alert (server, r_tls_alert_for_error (err));
      break;
  }

  return err;
}

static RTLSError
r_tls_server_state_key_exchange (RTLSServer * server, const RTLSParser * parser)
{
  RTLSError err;
  ruint8 pms[R_TLS_ECDHE_SECRET_MAX];
  rsize pmslen = sizeof (pms);

  if ((err = r_tls_server_parse_client_key_exchange (server, parser, pms, &pmslen)) == R_TLS_ERROR_OK)
    err = r_tls_server_change_state (server, server->client_cert_received ?
        R_TLS_SERVER_CERTIFICATE_VERIFY : R_TLS_SERVER_CHANGE_CIPHER);

  switch (err) {
    case R_TLS_ERROR_OK:
      R_LOG_TRACE ("Updating HS hash with ClientKeyExchange %u bytes",
          (ruint)parser->fragment.size);
      /* hash CKE first: the extended-master-secret session hash covers it */
      r_tls_server_hs_fold (server, parser->fragment.data, parser->fragment.size);
      if ((err = r_tls_server_derive_master_secret (server, pms, pmslen)) != R_TLS_ERROR_OK ||
          (err = r_tls_server_expand_master_secret (server)) != R_TLS_ERROR_OK)
        r_tls_server_send_alert (server, R_TLS_ALERT_TYPE_INTERNAL_ERROR);
      break;
    default:
      r_tls_server_send_alert (server, r_tls_alert_for_error (err));
      break;
  }

  r_memclear_secure (pms, sizeof (pms));
  return err;
}

static RTLSError
r_tls_server_state_certificate_verify (RTLSServer * server, const RTLSParser * parser)
{
  RTLSError err;
  RTLSHandshakeType type;

  if ((err = r_tls_parser_parse_handshake_peek_type (parser, &type)) == R_TLS_ERROR_OK) {
    if (type == R_TLS_HANDSHAKE_TYPE_CERTIFICATE_VERIFY) {
      if ((err = r_tls_server_parse_certificate_verify (server, parser)) == R_TLS_ERROR_OK)
        err = r_tls_server_change_state (server, R_TLS_SERVER_CHANGE_CIPHER);
    } else {
      err = R_TLS_ERROR_WRONG_TYPE;
    }
  }

  switch (err) {
    case R_TLS_ERROR_OK:
      R_LOG_TRACE ("Updating HS hash with CertificateVerify %u bytes",
          (ruint)parser->fragment.size);
      /* Fold only after verifying its own signature, so the client Finished
       * (which covers CertificateVerify) still checks out. */
      r_tls_server_hs_fold (server, parser->fragment.data, parser->fragment.size);
      break;
    default:
      r_tls_server_send_alert (server, r_tls_alert_for_error (err));
      break;
  }

  return err;
}

static RTLSError
r_tls_server_state_change_cipher (RTLSServer * server, const RTLSParser * parser)
{
  RTLSError err;

  if (parser->content == R_TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC)
    err = r_tls_server_change_state (server, R_TLS_SERVER_FINISHED);
  else
    err = R_TLS_ERROR_WRONG_TYPE;

  switch (err) {
    case R_TLS_ERROR_OK:
      /* enable cipher */
      R_LOG_DEBUG ("cipher enabled (%s)", server->csinfo->str);
      server->decrypt = r_tls_parser_decrypt;
      server->client.epoch++;
      server->client.seqno = 0;
      break;
    default:
      r_tls_server_send_alert (server, r_tls_alert_for_error (err));
      break;
  }

  return err;
}
static RTLSError r_tls_server_recv_client_auth13 (RTLSServer * server,
    const RTLSParser * parser);
static void r_tls_server_fail_client_auth13 (RTLSServer * server, RTLSError err);

static RTLSError
r_tls_server_state_finished (RTLSServer * server, const RTLSParser * parser)
{
  RTLSError err;

  if (server->tls13) {
    /* While draining accepted 0-RTT (before the EndOfEarlyData), the client's
     * records arrive under the early-traffic key: application_data is delivered
     * as early data, and EndOfEarlyData ends the flow and switches the read key
     * to the client handshake-traffic secret for the client Finished. */
    if (server->early13_draining) {
      if (parser->content == R_TLS_CONTENT_TYPE_APPLICATION_DATA) {
        RBuffer * buf;
        /* Reject a client that streams more 0-RTT than the max_early_data_size
         * we advertised in the ticket (RFC 8446 4.2.10). */
        if ((server->early13_received += parser->fragment.size) >
            server->max_early_data13) {
          r_tls_server_send_alert (server, R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE);
          return R_TLS_ERROR_WRONG_TYPE;
        }
        if (parser->fragment.size == 0)
          return R_TLS_ERROR_OK;
        if ((buf = r_buffer_view (parser->buf, parser->offset, parser->fragment.size)) == NULL)
          return R_TLS_ERROR_OOM;
        server->cb.appdata (server->userdata, buf, server);
        r_buffer_unref (buf);
        return R_TLS_ERROR_OK;
      }
      if (server->dtls13) {
        /* DTLS 1.3 has no EndOfEarlyData: the client's first handshake-epoch
         * record ends early data (RFC 9147 5.6). The handshake read key was
         * installed up front, so leave draining and handle this record (the
         * client Finished) through the normal path below. */
        server->early13_draining = FALSE;
      } else if (parser->content == R_TLS_CONTENT_TYPE_HANDSHAKE) {
        RTLSHandshakeType type;
        if ((err = r_tls_parser_parse_handshake_peek_type (parser, &type)) != R_TLS_ERROR_OK ||
            type != R_TLS_HANDSHAKE_TYPE_END_OF_EARLY_DATA) {
          r_tls_server_send_alert (server, R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE);
          return R_TLS_ERROR_WRONG_TYPE;
        }
        r_tls_server_hs_fold (server, parser->fragment.data, parser->fragment.size);
        server->early13_draining = FALSE;
        if (!r_tls_server_install_keys13 (server, &server->rk_read, server->sched13.chs,
              R_DTLS13_EPOCH_HANDSHAKE)) {
          r_tls_server_send_alert (server, R_TLS_ALERT_TYPE_INTERNAL_ERROR);
          return R_TLS_ERROR_HANDSHAKE_FAILURE;
        }
        return R_TLS_ERROR_OK;
      } else {
        r_tls_server_send_alert (server, R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE);
        return R_TLS_ERROR_WRONG_TYPE;
      }
    }

    if ((err = r_tls_server_recv_client_auth13 (server, parser)) == R_TLS_ERROR_OK)
      return R_TLS_ERROR_OK;
    if (err == R_TLS_ERROR_NOT_NEEDED &&
        (err = r_tls_server_finished13 (server, parser)) == R_TLS_ERROR_OK)
      err = r_tls_server_change_state (server, R_TLS_SERVER_APPDATA);
    if (err == R_TLS_ERROR_OK) {
      /* Post-handshake authentication goes on from the transcript (RFC 8446 4.4).
       * Otherwise release it now that the handshake is done. */
      if (server->peer_post_handshake_auth)
        server->ph_hshash = server->hshash;
      else
        r_msg_digest_free (server->hshash);
      server->hshash = NULL;
      /* Offer a resumption ticket now that the handshake (and the resumption
       * master secret) is complete. A failure here does not fail the session. */
      r_tls_server_write_new_session_ticket13 (server);
      if (server->cb.handshake_done != NULL)
        server->cb.handshake_done (server->userdata, server);
    } else {
      r_tls_server_fail_client_auth13 (server, err);
    }
    return err;
  }

  if ((err = r_tls_server_parse_finished (server, parser)) == R_TLS_ERROR_OK)
    err = r_tls_server_change_state (server, R_TLS_SERVER_APPDATA);

  switch (err) {
    case R_TLS_ERROR_OK:
      R_LOG_TRACE ("Updating HS hash with ClientFinished %u bytes",
          (ruint)parser->fragment.size);
      r_tls_server_hs_fold (server, parser->fragment.data, parser->fragment.size);

      /* On a resumed handshake the server already sent its flight (Finished
       * first) from state_hello; here it only verifies the client Finished. */
      if (server->resumed) {
        r_dtls_rtx_cancel (&server->rtx, server->loop);
      } else {
        if (server->rtx.capturing)
          r_dtls_rtx_begin (&server->rtx, server->loop, server->reasm);
        if ((err = r_tls_server_write_flight_end (server)) != R_TLS_ERROR_OK) {
          r_tls_server_send_alert (server, r_tls_alert_for_error (err));
          break;
        }
      }
      /* Nothing answers the last flight. It is there for a client that asks for it. */
      server->rtx.capturing = FALSE;

      r_msg_digest_free (server->hshash);
      server->hshash = NULL;
      r_tls_hs_messages_clear (&server->hsmsgs);
      if (server->cb.handshake_done != NULL)
        server->cb.handshake_done (server->userdata, server);
      break;
    default:
      r_tls_server_send_alert (server, r_tls_alert_for_error (err));
      break;
  }

  return err;
}

/* We can't go on without the keys that the peer expects from here on. */
static RTLSError
r_tls_server_rotate_write_keys13 (RTLSServer * server)
{
  if (!r_tls13_traffic_update_full (server->cs13_hash, server->version,
          server->sched13.sap, server->sched13.sap) ||
      !r_tls_server_install_keys13 (server, &server->rk_write, server->sched13.sap,
        server->rk_write.epoch + 1)) {
    r_tls_server_send_alert (server, R_TLS_ALERT_TYPE_INTERNAL_ERROR);
    return R_TLS_ERROR_ENCRYPTION_FAILED;
  }
  return R_TLS_ERROR_OK;
}

/* Send a post-handshake KeyUpdate (RFC 8446 4.6.3) and rotate our sending key.
 * Unlike handshake-phase messages it is framed but not folded into the
 * transcript. It goes out under the current write key; every record after it
 * uses the advanced key, so the rotation follows the queued record. In DTLS that is
 * once the peer has acknowledged it, and there can't be another one until then
 * (RFC 9147 8). */
static RTLSError
r_tls_server_send_key_update13 (RTLSServer * server, rboolean request_peer_update)
{
  ruint8 msg[R_DTLS_HS_HDR_SIZE + 1];
  rsize hdrlen;
  RTLSError ret;

  if (server->ku_pending)
    r_tls_server_revive_flight (server);
  if (server->ku_pending || server->rk_write.epoch >= R_DTLS13_EPOCH_MAX || server->self_closed)
    return R_TLS_ERROR_NOT_NEEDED;

  /* DTLS carries the 12-byte handshake header (message_seq continues past the
   * handshake so the peer reassembles it in order); TLS uses the 4-byte one. */
  if (server->dtls13) {
    r_dtls13_write_hs_hdr (msg, (ruint8) R_TLS_HANDSHAKE_TYPE_KEY_UPDATE, 1,
        server->server.msgseq, 0, 1);
    hdrlen = R_DTLS_HS_HDR_SIZE;
  } else {
    msg[0] = (ruint8) R_TLS_HANDSHAKE_TYPE_KEY_UPDATE;
    msg[1] = 0x00;
    msg[2] = 0x00;
    msg[3] = 0x01;
    hdrlen = R_TLS_HS_HDR_SIZE;
  }
  msg[hdrlen] = (ruint8) (request_peer_update ? R_TLS_KEY_UPDATE_REQUESTED
                                              : R_TLS_KEY_UPDATE_NOT_REQUESTED);

  if ((ret = r_tls_server_protect_record13 (server, R_TLS_CONTENT_TYPE_HANDSHAKE,
          msg, hdrlen + 1)) != R_TLS_ERROR_OK)
    return ret;

  if (server->dtls13) {
    server->server.msgseq++;
    server->ku_pending = TRUE;
    return R_TLS_ERROR_OK;
  }
  return r_tls_server_rotate_write_keys13 (server);
}

/* Go over to our next keys once the peer has all of the flight that our KeyUpdate is in.
 * If something ahead of it is lost, the peer acknowledges a KeyUpdate that it can't act on
 * yet, and what is lost has to be sent again under the old keys. */
static void
r_tls_server_finish_key_update13 (RTLSServer * server)
{
  if (server->ku_pending && r_ptr_array_size (&server->rtx.flight) == 0) {
    server->ku_pending = FALSE;
    if (r_tls_server_rotate_write_keys13 (server) == R_TLS_ERROR_OK && server->ku_due) {
      server->ku_due = FALSE;
      r_tls_server_send_key_update13 (server, FALSE);
    }
  }
}

/* Get new keys in place of those that have been used half as much as they can be, with @n
 * records about to go out (RFC 8446 5.5, RFC 9147 4.5.3). FALSE if our own can't take them:
 * in DTLS the new ones aren't there until the peer has acknowledged the KeyUpdate. */
static rboolean
r_tls_server_renew_keys13 (RTLSServer * server, rsize n)
{
  rboolean ask = !server->ku_asked && server->rk_read.failed >= server->key_failures / 2;

  if ((ask || server->rk_write.seq + n > server->key_records / 2) &&
      r_tls_server_send_key_update13 (server, ask) == R_TLS_ERROR_OK && ask)
    server->ku_asked = TRUE;
  return server->state == R_TLS_SERVER_APPDATA && server->rk_write.seq + n <= server->key_records;
}

/* Count a record that isn't from the peer, or was changed on the way. Every one is an
 * attempt to forge one, so there is an end to those with the same key (RFC 9147 4.5.3). */
static void
r_tls_server_count_failure13 (RTLSServer * server, RTLS13RecordKeys * rk)
{
  rk->missed++;
  if (++rk->failed <= server->key_failures)
    return;
  if (rk == &server->rk_read) {
    r_tls_server_send_alert (server, R_TLS_ALERT_TYPE_BAD_RECORD_MAC);
  } else {
    r_crypto_cipher_unref (rk->cipher);
    rk->cipher = NULL;
  }
}

/* Drop what the peer has got from the flight, and send again what it lacks. */
static void
r_tls_server_recv_ack13 (RTLSServer * server, const RTLSParser * parser)
{
  if (r_dtls_rtx_ack (&server->rtx, server->loop, r_dtls13_record_epoch (&server->rk_read, parser),
        parser->fragment.data, parser->fragment.size))
    r_tls_server_resend_lost (server);
  r_tls_server_finish_key_update13 (server);
}

/* Handle a peer KeyUpdate (RFC 8446 4.6.3): advance our receiving key to the
 * peer's next generation and, when asked, answer with our own KeyUpdate --
 * never itself update_requested, so the exchange cannot loop. The queued reply
 * is flushed by the incoming_data send_out once dispatch returns. */
static RTLSError
r_tls_server_recv_key_update13 (RTLSServer * server, const RTLSParser * parser)
{
  ruint8 request;
  RTLSError err;

  if ((err = r_tls_parser_parse_key_update (parser, &request)) == R_TLS_ERROR_OK &&
      request > R_TLS_KEY_UPDATE_REQUESTED)
    err = R_TLS_ERROR_ILLEGAL_PARAMETER;
  if (err != R_TLS_ERROR_OK) {
    r_tls_server_send_alert (server, r_tls_alert_for_error (err));
    return err;
  }

  r_memcpy (server->cap13_prev, server->sched13.cap, sizeof (server->cap13_prev));
  if (!r_tls13_traffic_update_full (server->cs13_hash, server->version,
          server->sched13.cap, server->sched13.cap) ||
      !r_tls_server_install_keys13 (server, &server->rk_read, server->sched13.cap,
        server->rk_read.epoch + 1)) {
    r_tls_server_send_alert (server, R_TLS_ALERT_TYPE_INTERNAL_ERROR);
    return R_TLS_ERROR_ENCRYPTION_FAILED;
  }

  if (request == R_TLS_KEY_UPDATE_REQUESTED) {
    server->ku_due = server->ku_pending;
    if ((err = r_tls_server_send_key_update13 (server, FALSE)) != R_TLS_ERROR_NOT_NEEDED)
      return err;
  }
  return R_TLS_ERROR_OK;
}

/* Send a CertificateRequest (RFC 8446 4.3.2). A post-handshake one (4.6.2) has a fresh
 * certificate_request_context of @ctxlen bytes, which binds the client's answer to it.
 * In the handshake that is empty. */
static RTLSError
r_tls_server_send_certificate_request13 (RTLSServer * server, ruint8 ctxlen)
{
  ruint8 body[1 + sizeof (server->auth13_ctx) + 64];
  RTLSSignatureScheme schemes[R_TLS_SIGN_SCHEMES_MAX];
  ruint16 nschemes = r_tls_sign_schemes (TRUE, schemes);
  rsize bodylen = 0;
  RTLSError ret;

  if (ctxlen > 0 && !r_prng_fill (server->prng, server->auth13_ctx, ctxlen))
    return R_TLS_ERROR_ENCRYPTION_FAILED;
  server->auth13_ctxlen = ctxlen;

  if ((ret = r_tls_write_hs_certificate_request13 (body, sizeof (body), &bodylen,
          server->auth13_ctx, ctxlen, schemes, nschemes)) != R_TLS_ERROR_OK ||
      (ret = r_tls_server_send_hs13 (server,
          R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST, body, bodylen)) != R_TLS_ERROR_OK)
    return ret;

  server->auth13 = R_TLS_SERVER_AUTH13_CERTIFICATE;
  return R_TLS_ERROR_OK;
}

RTLSError
r_tls_server_request_post_handshake_auth (RTLSServer * server)
{
  RTLSError ret;

  if (R_UNLIKELY (server == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (!server->tls13 || server->state != R_TLS_SERVER_APPDATA ||
        !server->peer_post_handshake_auth || server->ph_auth_pending || server->peer_closed || server->self_closed ||
        server->ph_hshash == NULL))
    return R_TLS_ERROR_WRONG_STATE;

  if ((server->hshash = r_msg_digest_dup (server->ph_hshash)) == NULL)
    return R_TLS_ERROR_OOM;
  if ((ret = r_tls_server_send_certificate_request13 (server,
          (ruint8) sizeof (server->auth13_ctx))) != R_TLS_ERROR_OK) {
    r_msg_digest_free (server->hshash);
    server->hshash = NULL;
    return ret;
  }

  /* Await the client's Certificate / CertificateVerify / Finished flight; a
   * stale leaf from a prior authentication is dropped so get_peer_cert reflects
   * only the outcome of this exchange. */
  server->ph_auth_pending = TRUE;
  r_tls_server_drop_peer_cert (server);

  return r_tls_server_send_out (server) ? R_TLS_ERROR_OK : R_TLS_ERROR_QUEUE_FULL;
}

/* Parse the client's Certificate (RFC 8446 4.4.2): the echoed context must match our
 * request, then the leaf is trust-checked via the verify_cert callback and kept for
 * the CertificateVerify. */
static RTLSError
r_tls_server_parse_client_certificate13 (RTLSServer * server, const RTLSParser * parser)
{
  RCryptoCert * chain[R_TLS_MAX_CHAIN];
  RTLSCertificate leaf = R_TLS_CERTIFICATE_INIT, entry = R_TLS_CERTIFICATE_INIT;
  const ruint8 * ctx = NULL;
  ruint8 ctxlen = 0;
  ruint n, i;
  RTLSError err;

  if ((err = r_tls_parser_parse_certificate13_context (parser, &ctx, &ctxlen)) != R_TLS_ERROR_OK)
    return err;
  if (ctxlen != server->auth13_ctxlen ||
      (ctxlen > 0 && r_memcmp (ctx, server->auth13_ctx, ctxlen) != 0))
    return R_TLS_ERROR_ILLEGAL_PARAMETER;

  /* We ask for nothing that a certificate could have an extension for. */
  while ((err = r_tls_parser_parse_certificate13_next (parser, &entry)) == R_TLS_ERROR_OK) {
    if (entry.extlen > 0)
      return R_TLS_ERROR_UNSUPPORTED_EXTENSION;
  }
  if (err != R_TLS_ERROR_EOB ||
      (err = r_tls_parser_parse_certificate_chain (parser, TRUE, &leaf, chain, &n)) != R_TLS_ERROR_OK)
    return err;

  if (n == 0) {
    if (server->client_cert_mode == R_TLS_CLIENT_CERT_MODE_REQUIRE)
      return R_TLS_ERROR_NO_CERTIFICATE;
    server->client_cert_received = FALSE;
    return R_TLS_ERROR_OK;
  }

  if (r_tls_cert_has_weak_key (chain[0], server->min_rsa_bits) || !r_tls_cert_can_sign (chain[0]) ||
      (server->cb.verify_cert != NULL && !server->cb.verify_cert (server->userdata, chain, n))) {
    err = R_TLS_ERROR_CORRUPT_CERTIFICATE;
  } else if ((server->peer_pubkey = r_crypto_cert_get_public_key (chain[0])) == NULL) {
    err = R_TLS_ERROR_CORRUPT_CERTIFICATE;
  } else {
    server->peer_cert = r_crypto_cert_ref (chain[0]);
    server->client_cert_received = TRUE;
  }

  for (i = 0; i < n; i++)
    r_crypto_cert_unref (chain[i]);

  return err;
}

/* Verify the client's CertificateVerify: its signature covers the content over
 * Transcript-Hash(..Certificate) with the client context string. The scheme has to be
 * one for the key (RFC 8446 4.4.3), and we listed all of those. */
static RTLSError
r_tls_server_verify_certificate_verify13 (RTLSServer * server, const RTLSParser * parser)
{
  RTLSSignatureScheme scheme;
  const ruint8 * sig;
  ruint16 sigsize;
  ruint8 th[R_TLS13_SECRET_MAX], tbs[R_TLS13_CERT_VERIFY_TBS_MAX];
  rsize hlen = r_msg_digest_type_size (server->cs13_hash), tbslen = 0;
  RTLSError err;

  if (R_UNLIKELY (server->peer_pubkey == NULL))
    return R_TLS_ERROR_WRONG_STATE;
  if ((err = r_tls_parser_parse_certificate_verify (parser, &scheme, &sig, &sigsize))
        != R_TLS_ERROR_OK)
    return err;

  if (!r_msg_digest_get_data (server->hshash, th, hlen, NULL) ||
      !r_tls13_cert_verify_tbs (FALSE, th, hlen, tbs, sizeof (tbs), &tbslen))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;

  return r_tls_verify (server->peer_pubkey, TRUE, scheme, tbs, tbslen, sig, sigsize);
}

/* Take the Certificate or CertificateVerify that answers our CertificateRequest, and
 * fold it into the transcript. NOT_NEEDED if the client's Finished is due instead. */
static RTLSError
r_tls_server_recv_client_auth13 (RTLSServer * server, const RTLSParser * parser)
{
  RTLSHandshakeType type;
  RTLSError err;

  if (server->auth13 == R_TLS_SERVER_AUTH13_NONE)
    return R_TLS_ERROR_NOT_NEEDED;
  if ((err = r_tls_parser_parse_handshake_peek_type (parser, &type)) != R_TLS_ERROR_OK)
    return err;

  if (server->auth13 == R_TLS_SERVER_AUTH13_CERTIFICATE) {
    if (type != R_TLS_HANDSHAKE_TYPE_CERTIFICATE)
      return R_TLS_ERROR_WRONG_TYPE;
    if ((err = r_tls_server_parse_client_certificate13 (server, parser)) != R_TLS_ERROR_OK)
      return err;
    r_dtls_rtx_answered (&server->rtx, server->loop, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST);
    r_tls_server_finish_key_update13 (server);
    /* An empty Certificate (no leaf) carries no CertificateVerify. */
    server->auth13 = server->client_cert_received ?
        R_TLS_SERVER_AUTH13_CERTIFICATE_VERIFY : R_TLS_SERVER_AUTH13_NONE;
  } else {
    if (type != R_TLS_HANDSHAKE_TYPE_CERTIFICATE_VERIFY)
      return R_TLS_ERROR_WRONG_TYPE;
    if ((err = r_tls_server_verify_certificate_verify13 (server, parser)) != R_TLS_ERROR_OK)
      return err;
    server->auth13 = R_TLS_SERVER_AUTH13_NONE;
  }

  r_tls_server_hs_fold (server, parser->fragment.data, parser->fragment.size);
  return R_TLS_ERROR_OK;
}

/* End the session over the client's flight. A certificate that it had no proof for, or
 * no valid Finished, isn't left for r_tls_server_get_peer_cert. */
static void
r_tls_server_fail_client_auth13 (RTLSServer * server, RTLSError err)
{
  r_tls_server_drop_peer_cert (server);
  r_tls_server_send_alert (server, err == R_TLS_ERROR_NO_CERTIFICATE ?
      R_TLS_ALERT_TYPE_CERTIFICATE_REQUIRED : r_tls_alert_for_error (err));
}

static rboolean
r_tls_server_ph_verify_data13 (const RTLSServer * server, const ruint8 * secret,
    const ruint8 * th, const ruint8 * vd)
{
  ruint8 finkey[R_TLS13_SECRET_MAX], expect[R_TLS13_SECRET_MAX];
  rboolean ret;

  ret = r_tls13_finished_key_full (server->cs13_hash, server->version, secret, finkey) &&
      r_tls13_verify_data (server->cs13_hash, finkey, th, expect) &&
      r_memcmp_ct (vd, expect, r_msg_digest_type_size (server->cs13_hash)) == 0;
  r_memclear_secure (finkey, sizeof (finkey));
  return ret;
}

/* Verify the client's post-handshake Finished: verify_data keyed from the client
 * application-traffic secret over Transcript-Hash(..CertificateVerify). A DTLS client
 * goes on with the old secret until its KeyUpdate is acknowledged (RFC 9147, section 8). */
static RTLSError
r_tls_server_ph_finished13 (RTLSServer * server, const RTLSParser * parser)
{
  const ruint8 * vd;
  rsize vdsize;
  ruint8 th[R_TLS13_SECRET_MAX];
  rsize hlen = r_msg_digest_type_size (server->cs13_hash);
  RTLSError err;

  if ((err = r_tls_parser_parse_finished (parser, &vd, &vdsize)) != R_TLS_ERROR_OK)
    return err;
  if (!r_msg_digest_get_data (server->hshash, th, hlen, NULL))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  if (vdsize == hlen &&
      (r_tls_server_ph_verify_data13 (server, server->sched13.cap, th, vd) ||
       (server->dtls13 && server->rk_read.epoch > 3 &&
        r_tls_server_ph_verify_data13 (server, server->cap13_prev, th, vd))))
    return R_TLS_ERROR_OK;
  return R_TLS_ERROR_HS_VERIFICATION_FAILED;
}

/* Drive the client's post-handshake authentication flight (RFC 8446 4.6.2):
 * Certificate, an optional CertificateVerify, then Finished. Each message is
 * folded into the transcript of this exchange; a failure alerts and ends it. */
static RTLSError
r_tls_server_recv_post_handshake_auth13 (RTLSServer * server,
    const RTLSParser * parser, RTLSHandshakeType hstype)
{
  RTLSError err;

  if ((err = r_tls_server_recv_client_auth13 (server, parser)) == R_TLS_ERROR_OK)
    return R_TLS_ERROR_OK;

  if (err == R_TLS_ERROR_NOT_NEEDED) {
    if (hstype != R_TLS_HANDSHAKE_TYPE_FINISHED) {
      err = R_TLS_ERROR_WRONG_TYPE;
    } else if ((err = r_tls_server_ph_finished13 (server, parser)) == R_TLS_ERROR_OK) {
      r_msg_digest_free (server->hshash);
      server->hshash = NULL;
      /* Clean completion: report whether a certificate was authenticated (an
       * empty answer under REQUEST authenticates no one). Verification and
       * policy failures instead abort below via the error path. */
      server->ph_auth_pending = FALSE;
      if (server->cb.post_handshake_auth != NULL)
        server->cb.post_handshake_auth (server->userdata,
            server->client_cert_received, server);
    }
  }

  if (err != R_TLS_ERROR_OK) {
    server->ph_auth_pending = FALSE;
    r_tls_server_fail_client_auth13 (server, err);
  }
  return err;
}

static RTLSError
r_tls_server_state_appdata (RTLSServer * server, const RTLSParser * parser)
{
  RBuffer * buf;

  if (parser->content == R_TLS_CONTENT_TYPE_APPLICATION_DATA) {
    if (parser->fragment.size == 0) {
      /* Sent to hide when there is any data (RFC 8446 5.4). */
    } else if ((buf = r_buffer_view (parser->buf, parser->offset, parser->fragment.size)) != NULL) {
      server->cb.appdata (server->userdata, buf, server);
      r_buffer_unref (buf);
    } else if (!r_tls_version_is_dtls (server->version)) {
      /* The rest would look like all there is. */
      r_tls_server_send_alert (server, R_TLS_ALERT_TYPE_INTERNAL_ERROR);
      return R_TLS_ERROR_OOM;
    }
  } else if (parser->content == R_TLS_CONTENT_TYPE_HANDSHAKE) {
    RTLSHandshakeType hstype;

    if (r_tls_parser_parse_handshake_peek_type (parser, &hstype) != R_TLS_ERROR_OK)
      R_LOG_WARNING ("Received non-app-data record");
    else if (server->tls13 && hstype == R_TLS_HANDSHAKE_TYPE_KEY_UPDATE)
      return r_tls_server_recv_key_update13 (server, parser);
    else if (server->cid_negotiated && (hstype == R_TLS_HANDSHAKE_TYPE_REQUEST_CONNECTION_ID ||
          hstype == R_TLS_HANDSHAKE_TYPE_NEW_CONNECTION_ID))
      R_LOG_TRACE ("Another connection ID is offered or asked for (ignored)");
    else if (server->tls13 && server->ph_auth_pending)
      return r_tls_server_recv_post_handshake_auth13 (server, parser, hstype);
    else if (server->tls13) {
      r_tls_server_send_alert (server, R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE);
      return R_TLS_ERROR_WRONG_TYPE;
    } else if (hstype == R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO)
      /* A post-handshake ClientHello is a renegotiation attempt. We do not
       * renegotiate; decline with a warning and keep the session running
       * (RFC 5246 7.2.1). The caller flushes via send_out after dispatch. */
      r_tls_server_emit_alert (server, R_TLS_ALERT_LEVEL_WARNING,
          R_TLS_ALERT_TYPE_NO_RENEGOTIATION);
    else
      R_LOG_WARNING ("Received non-app-data record");
  } else if (!r_tls_version_is_dtls (server->version)) {
    r_tls_server_send_alert (server, R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE);
    return R_TLS_ERROR_WRONG_TYPE;
  }

  return R_TLS_ERROR_OK;
}

/* Send a record of our flight again, under the keys that it had. */
static RTLSError
r_tls_server_resend_record (RTLSServer * server, RDtlsFlightRec * fr)
{
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RTLS13RecordKeys * keys;
  RBuffer * buf, * encbuf;
  RTLSError ret;

  if (fr->epoch == 0 || !server->dtls13) {
    rboolean current = fr->epoch == server->server.epoch;
    ruint64 * seqno = current ? &server->server.seqno : &server->server.seqno0;

    if ((buf = r_dtls_record_renumber (fr->rec, *seqno)) == NULL)
      return R_TLS_ERROR_OOM;
    if (current) {
      encbuf = server->encrypt (server, buf);
      r_buffer_unref (buf);
      if (encbuf == NULL)
        return R_TLS_ERROR_ENCRYPTION_FAILED;
      buf = encbuf;
    }
    if (r_queue_push (&server->qsend, buf) == NULL) {
      r_buffer_unref (buf);
      return R_TLS_ERROR_QUEUE_FULL;
    }
    r_dtls_rtx_sent (fr, (*seqno)++);
    return R_TLS_ERROR_OK;
  }

  keys = fr->epoch == server->rk_write.epoch ? &server->rk_write : &server->rk_write_prev;
  if (R_UNLIKELY (keys->cipher == NULL || keys->epoch != fr->epoch))
    return R_TLS_ERROR_WRONG_STATE;
  if (!r_buffer_map (fr->rec, &info, R_MEM_MAP_READ))
    return R_TLS_ERROR_OOM;
  r_dtls_rtx_sent (fr, keys->seq);
  ret = r_tls_server_protect_record13_with (server, keys, R_TLS_CONTENT_TYPE_HANDSHAKE,
      info.data, info.size);
  r_buffer_unmap (fr->rec, &info);
  return ret;
}

static void
r_tls_server_resend_lost (RTLSServer * server)
{
  RDtlsFlightRec * fr;
  rsize i = 0;

  /* One that can't be sent is as good as lost on the way. */
  while ((fr = r_dtls_rtx_next_lost (&server->rtx, &i)) != NULL)
    r_tls_server_resend_record (server, fr);
}

/* A session goes on without what is given up on after the handshake, but it can't get new keys.
 * So send that again when the client is heard from after all, or when it is in the way. */
static void
r_tls_server_revive_flight (RTLSServer * server)
{
  if (r_dtls_rtx_revive (&server->rtx))
    r_tls_server_resend_lost (server);
}

/* Send the flight again and wait twice as long for the answer (RFC 6347 4.2.4.1, RFC 9147
 * 5.8.2). Give up after R_DTLS_RTX_TRIES times. */
static void
r_tls_server_retransmit (RTLSServer * server)
{
  if (r_dtls_rtx_more (&server->rtx)) {
    r_tls_server_resend_lost (server);
    r_tls_server_send_out (server);
    return;
  }

  if (!r_dtls_rtx_retry (&server->rtx)) {
    /* The session works without what comes after the handshake. */
    if (server->state == R_TLS_SERVER_APPDATA)
      return;
    server->timed_out = TRUE;
    r_tls_server_change_state (server, R_TLS_SERVER_ERROR);
    if (server->cb.error != NULL)
      server->cb.error (server->userdata, R_TLS_ALERT_TYPE_INTERNAL_ERROR, server);
    return;
  }

  r_dtls_rtx_back_off (&server->rtx, server->dtls13, &server->dtls_hs_frag);
  r_tls_server_resend_lost (server);
  /* The client has stopped halfway, so say what has come of its flight. */
  if (r_ptr_array_size (&server->rtx.flight) == 0 && server->rk_write.epoch > 1)
    r_tls_server_send_ack13 (server);
  r_tls_server_send_out (server);
}

static void
r_tls_server_rtx_fire (rpointer data, REvLoop * loop)
{
  RTLSServer * server = data;
  (void) loop;

  server->rtx.timer = NULL;                 /* one-shot: it has fired */
  r_tls_server_ref (server);     /* a callback may drop the last one */
  r_tls_server_retransmit (server);
  r_tls_server_unref (server);
}

/* DTLS recovers from a record that is lost, but in TLS nothing that follows it can be read. So
 * the session is over if one is refused: FALSE when the caller has to say that. */
static rboolean
r_tls_server_send_out (RTLSServer * server)
{
  RBuffer * buf;
  rboolean ret = TRUE;

  r_tls_server_ref (server);     /* a callback may drop the last one */
  while ((buf = r_queue_pop (&server->qsend)) != NULL) {
    rboolean sent = server->cb.out (server->userdata, buf, server);
    r_buffer_unref (buf);
    if (R_UNLIKELY (!sent) && !r_tls_version_is_dtls (server->version != 0 ? server->version : server->recordver)) {
      r_queue_clear (&server->qsend, r_buffer_unref);
      if (server->state < R_TLS_SERVER_CLOSED) {
        r_tls_server_change_state (server, R_TLS_SERVER_ERROR);
        ret = FALSE;
      }
    }
  }
  r_dtls_rtx_arm (&server->rtx, server->loop, server->dtls13 && server->state < R_TLS_SERVER_APPDATA,
      r_tls_server_rtx_fire, server);
  r_tls_server_unref (server);
  return ret;
}

/* ACK the received handshake records so the peer sends only the rest of its flight again,
 * or stops with its final one (RFC 9147 7). Sent protected under the current write key and
 * not itself retransmitted. */
static void
r_tls_server_send_ack13 (RTLSServer * server)
{
  ruint8 body[sizeof (ruint16) + R_DTLS13_ACK_MAX * 16];
  RDtls13AckList * acks = &server->rx_acks;
  rsize bodylen = 0, i, n, max = r_dtls13_ack_list_fit (acks, r_tls_server_record_max (server), server->dtls_hs_frag);

  for (i = 0; i < acks->count; i += n) {
    n = MIN (acks->count - i, max);
    if (r_dtls13_write_ack (body, sizeof (body), &bodylen, acks->nums + i, n) == R_TLS_ERROR_OK)
      r_tls_server_protect_record13 (server, R_TLS_CONTENT_TYPE_ACK, body, bodylen);
  }
  /* What comes after the handshake is no flight, and acknowledged once (RFC 9147 7). */
  if (server->state < R_TLS_SERVER_APPDATA)
    r_dtls13_ack_list_sent (acks);
  else
    acks->count = 0;
}

/* Once we read with 1.3 keys a record that isn't protected can come from anyone. Only a
 * client that can't use our ServerHello has to send its alert in the clear
 * (RFC 8446 A.1), so take one until a record arrives under the handshake keys. */
static rboolean
r_tls_server_takes_plaintext13 (const RTLSServer * server, const RTLSParser * parser)
{
  if (server->rk_read.cipher == NULL)
    return TRUE;
  return parser->content == R_TLS_CONTENT_TYPE_ALERT && server->state < R_TLS_SERVER_APPDATA &&
      (server->early13_draining || server->rk_read.seq == 0);
}

/* Hand each handshake message that a TLS record ends to the state that takes it. */
static RTLSError
r_tls_server_recv_handshake (RTLSServer * server, const RTLSParser * parser,
    const RTLSServerStateFunc * statefuncs)
{
  RTLSParser msg;
  rsize off = 0;
  RTLSError err;

  do {
    if ((err = r_tls_hs_reassembler_next (&server->hsreasm, parser, &off, &msg)) != R_TLS_ERROR_OK) {
      if (err == R_TLS_ERROR_BUF_TOO_SMALL)     /* the rest is still to come */
        return R_TLS_ERROR_OK;
      r_tls_server_send_alert (server, err == R_TLS_ERROR_OOM ?
          R_TLS_ALERT_TYPE_INTERNAL_ERROR : R_TLS_ALERT_TYPE_DECODE_ERROR);
      return err;
    }
    do {
      err = statefuncs[server->state] (server, &msg);
    } while (err == R_TLS_ERROR_NOT_NEEDED);
    if (err != R_TLS_ERROR_OK || off == parser->fragment.size)
      return err;
    /* The message changed the keys that we read with, so nothing can follow it in the
     * record (RFC 8446 5.1): what does came without the protection of the new ones. */
  } while (!server->tls13 || server->rk_read.cipher == NULL || server->rk_read.seq > 0);

  r_tls_server_send_alert (server, R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE);
  return R_TLS_ERROR_WRONG_TYPE;
}

/* It has no message_seq to go by, so if it comes ahead of the client's flight it is held
 * until all of that is there. */
static RTLSError
r_tls_server_recv_dtls12_change_cipher (RTLSServer * server, const RTLSParser * parser)
{
  RTLSError err;

  if (server->state != R_TLS_SERVER_CHANGE_CIPHER) {
    server->ccs_held = server->state > R_TLS_SERVER_HELLO;
    return R_TLS_ERROR_OK;
  }
  if ((err = r_tls_server_state_change_cipher (server, parser)) == R_TLS_ERROR_OK)
    r_dtls_reassembler_reset (server->reasm);
  return err;
}

/* Whether a message of @type in the clear can come next. */
static rboolean
r_tls_server_takes_message (const RTLSServer * server, RTLSHandshakeType type)
{
  switch (server->state) {
    case R_TLS_SERVER_HELLO:
      return type == R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO;
    case R_TLS_SERVER_CERTIFICATE:
      return type == R_TLS_HANDSHAKE_TYPE_CLIENT_KEY_EXCHANGE ||
          (type == R_TLS_HANDSHAKE_TYPE_CERTIFICATE && server->client_cert_mode != R_TLS_CLIENT_CERT_MODE_NONE);
    case R_TLS_SERVER_KEY_EXCHANGE:
      return type == R_TLS_HANDSHAKE_TYPE_CLIENT_KEY_EXCHANGE;
    case R_TLS_SERVER_CERTIFICATE_VERIFY:
      return type == R_TLS_HANDSHAKE_TYPE_CERTIFICATE_VERIFY;
    default:
      return TRUE;
  }
}

/* Anyone can send a message in the clear. One that can't come next isn't the client's, so
 * it leaves its place to the one that is instead of ending the handshake. */
static void
r_tls_server_drop_forged (RTLSServer * server, const RTLSParser * parser)
{
  RTLSHandshakeType type;

  if (parser->epoch == 0 && r_dtls_reassembler_peek (server->reasm, &type) &&
      !r_tls_server_takes_message (server, type))
    r_dtls_reassembler_drop (server->reasm);
}

/* Hand the messages of a DTLS handshake record to the state that takes them, in
 * message_seq order and once all of each is there. */
static RTLSError
r_tls_server_recv_dtls_handshake (RTLSServer * server, const RTLSParser * parser,
    const RTLSServerStateFunc * statefuncs)
{
  RTLSParser msg;
  RTLSHandshakeType type;
  ruint16 msgseq;
  ruint32 prefix;
  ruint64 epoch;
  rboolean progressed;
  RTLSError err;

  if (!server->dtls13 && server->reasm != NULL &&
      r_dtls_rtx_repeat (&server->rtx, server->loop, server->reasm, parser)) {
    r_dtls_rtx_back_off (&server->rtx, server->dtls13, &server->dtls_hs_frag);
    r_tls_server_resend_lost (server);
    return R_TLS_ERROR_OK;
  }
  /* A client that starts over in 1.2 does so from message_seq 0. */
  if (!server->dtls13 && server->state >= R_TLS_SERVER_APPDATA)
    return statefuncs[server->state] (server, parser);

  if (server->reasm == NULL && (server->reasm = r_dtls_reassembler_new ()) == NULL)
    return R_TLS_ERROR_OOM;

  if (server->state == R_TLS_SERVER_HELLO) {
    if ((err = r_tls_parser_parse_handshake_full (parser, &type, NULL, &msgseq, NULL, NULL)) != R_TLS_ERROR_OK)
      return err;
    /* Nothing else can come next, so don't keep a part of it either. */
    if (type != R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO)
      return R_TLS_ERROR_OK;
    /* The first ClientHello that we see can be the second one that the client sent, for want
     * of a cookie. */
    if (!server->hrr_sent) {
      r_dtls_reassembler_goto (server->reasm, msgseq);
      /* What asked for the cookie numbered its records that way too, and the client can drop a
       * number that it has seen (RFC 6347 4.2.1). Anyone can send one that leaves no room for
       * those that follow. */
      if (parser->seqno <= RUINT32_MAX)
        server->server.seqno = parser->seqno;
    }
  }

  prefix = r_dtls_reassembler_prefix (server->reasm);
  if ((err = r_dtls_reassembler_add (server->reasm, parser)) != R_TLS_ERROR_OK)
    return err;
  r_tls_server_drop_forged (server, parser);
  progressed = r_dtls_reassembler_prefix (server->reasm) > prefix;
  epoch = r_dtls13_record_epoch (&server->rk_read, parser);
  /* It takes all of our flight to send any of what answers it (RFC 9147 7.2). */
  if (server->dtls13 && server->state < R_TLS_SERVER_APPDATA &&
      (r_ptr_array_size (&server->rtx.flight) > 0 ? epoch >= R_DTLS13_EPOCH_HANDSHAKE : progressed))
    r_dtls_rtx_progress (&server->rtx, server->loop);
  /* Remember the record number for the ACK we may send once processing settles. */
  if (server->rk_read.cipher != NULL)
    r_dtls13_ack_list_add (&server->rx_acks, epoch, parser->seqno);

  /* What comes after a ChangeCipherSpec has to come under the keys, so it isn't here yet. */
  while (server->state != R_TLS_SERVER_CHANGE_CIPHER &&
      (err = r_dtls_reassembler_next (server->reasm, parser->version, &msg)) == R_TLS_ERROR_OK) {
    rboolean plain = server->rk_read.cipher == NULL;

    /* Progress: a new message was reassembled, so our flight was received. 1.2 has no
     * ACKs, so there it is what tells the client that some of the answer is missing. */
    if (server->dtls13 && server->state < R_TLS_SERVER_APPDATA)
      r_dtls_rtx_progress (&server->rtx, server->loop);
    progressed = TRUE;
    do {
      err = statefuncs[server->state] (server, &msg);
    } while (err == R_TLS_ERROR_NOT_NEEDED);
    r_tls_parser_clear (&msg);
    if (err < R_TLS_ERROR_OK)
      return err;
    if (plain && server->rk_read.cipher != NULL)
      r_dtls_reassembler_reset (server->reasm);
    r_tls_server_drop_forged (server, parser);

    if (server->ccs_held && server->state == R_TLS_SERVER_CHANGE_CIPHER) {
      RTLSParser ccs = R_TLS_PARSER_INIT;
      ccs.content = R_TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC;
      if ((err = r_tls_server_recv_dtls12_change_cipher (server, &ccs)) != R_TLS_ERROR_OK)
        return err;
    }
  }
  if (err != R_TLS_ERROR_OK && err != R_TLS_ERROR_BUF_TOO_SMALL)
    return err;

  /* Nothing that we send answers the client's final flight, or what comes after the
   * handshake, so the client goes on with it until there is an ACK. Before that it is told
   * of a gap, for it to send again just what is missing (RFC 9147 7.1), and when so much has
   * come that it sends no more before it has an ACK (5.8.3). */
  if (server->dtls13 && (server->state == R_TLS_SERVER_APPDATA ||
        (server->state < R_TLS_SERVER_APPDATA && server->rk_write.epoch > 1 &&
         (!progressed || r_dtls13_ack_list_is_due (&server->rx_acks)))))
    r_tls_server_send_ack13 (server);
  return R_TLS_ERROR_OK;
}

static rboolean r_tls_server_recv (RTLSServer * server, RBuffer * buffer);

/* Replay records that were buffered before their keys existed, now that the read
 * epoch may have advanced (RFC 9147 4.2.1). Records still ahead of the installed
 * epoch are left queued for a later advance. In 1.2 that is once we read with keys,
 * and once we are done if it is application data. */
static void
r_tls_server_replay_deferred (RTLSServer * server, RTLSServerState oldstate)
{
  RQueue ready = R_QUEUE_INIT;
  RBuffer * rec;

  if (server->rk_read.cipher != NULL) {
    r_dtls13_take_deferred (&server->deferred, server->rk_read.epoch, &ready);
  } else if (server->state != oldstate &&
      (server->state == R_TLS_SERVER_FINISHED || server->state == R_TLS_SERVER_APPDATA)) {
    while ((rec = r_queue_pop (&server->deferred)) != NULL) {
      if (r_queue_push (&ready, rec) == NULL)
        r_buffer_unref (rec);
    }
  }
  while ((rec = r_queue_pop (&ready)) != NULL) {
    r_tls_server_recv (server, rec);
    r_buffer_unref (rec);
  }
}

/* Whether to discard a record as rejected 0-RTT, which the client can send as much of as
 * we said we would take (RFC 8446 4.2.10). That is without its protection, and at least
 * one byte so that a peer can't go on forever. */
static rboolean
r_tls_server_skip_early13 (RTLSServer * server, const RTLSParser * parser)
{
  rsize overhead = 1 + R_TLS13_AEAD_TAG_SIZE;

  if (!server->early13_skip)
    return FALSE;

  server->early13_skipped += MAX (parser->fragment.size, overhead + 1) - overhead;
  return server->early13_skipped <= MAX (R_TLS13_EARLY_DATA_SKIP_MAX, server->max_early_data13);
}

/* Whether we have been told that we get datagrams. TLS has no use for a cookie, so without this
 * a record of TLS would be the way around it. */
static rboolean
r_tls_server_is_for_dtls (const RTLSServer * server)
{
  return server->dtls_range || server->cookie_keys != NULL;
}

static rboolean
r_tls_server_recv (RTLSServer * server, RBuffer * buffer)
{
  static RTLSServerStateFunc statefuncs[] = {
    r_tls_server_state_error,
    r_tls_server_state_hello,
    r_tls_server_state_certificate,
    r_tls_server_state_key_exchange,
    r_tls_server_state_certificate_verify,
    r_tls_server_state_change_cipher,
    r_tls_server_state_finished,
    r_tls_server_state_appdata,
    r_tls_server_state_closed,

    r_tls_server_state_error,
  };
  /* Zero-init: a record that fails init_buffer never sets parser.buf, and the
   * post-loop r_tls_parser_clear must not free an uninitialised pointer. */
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSServerState oldstate;
  RTLSError err;
  rboolean dtls, held, heard = FALSE;

  /* What comes after a close_notify is ignored (RFC 8446 6.1). */
  if (server->peer_closed)
    return TRUE;

  oldstate = server->state;

  /* It takes a ClientHello to know the transport. If it is a datagram, what is held
   * was all there is of another one. */
  if (server->inbuf != NULL && server->version == 0) {
    ruint8 hdr[R_TLS_RECORD_HDR_SIZE + 1];
    if (r_buffer_extract (buffer, 0, hdr, sizeof (hdr)) == sizeof (hdr) &&
        r_tls_version_is_dtls (r_tls_parse_data_shallow (hdr, sizeof (hdr)))) {
      r_buffer_unref (server->inbuf);
      server->inbuf = NULL;
    }
  }

  held = server->inbuf != NULL;
  if (R_UNLIKELY (!r_tls_inbuf_add (&server->inbuf, buffer))) {
    r_tls_server_send_alert (server, R_TLS_ALERT_TYPE_INTERNAL_ERROR);
    return FALSE;
  }

  /* Once Connection IDs are negotiated, incoming protected records carry our CID,
   * so the parser needs its length to locate the sequence number and payload. */
  if (server->cid_negotiated)
    parser.cidlen = server->cid_rxlen;

  for (err = r_tls_parser_init_buffer (&parser, server->inbuf);
      err == R_TLS_ERROR_OK;
      err = r_tls_parser_init_next (&parser, &server->inbuf)) {
    rsize size = parser.fragment.size, inner = 0;

    r_buffer_unref (server->inbuf);
    server->inbuf = NULL;

    /* Early data that overtook its ClientHello or came ahead of the answer to a
     * HelloRetryRequest, or a record for a session that has no 1.3 keys at all. */
    if (r_dtls13_is_unified_hdr ((ruint8) parser.content) && server->rk_read.cipher == NULL &&
        (server->version == 0 || r_tls_version_is_dtls (server->version)))
      continue;
    if (server->version == 0 && r_tls_server_is_for_dtls (server) && !r_tls_parser_is_dtls (&parser))
      continue;

    /* Remember the record-layer version so a fatal alert can be framed
     * correctly even before the version is negotiated. */
    server->recordver = parser.version;
    dtls = r_tls_version_is_dtls (server->version != 0 ? server->version : parser.version);

    /* Nobody has encrypted this. */
    if (dtls && parser.epoch == 0 && parser.content == R_TLS_CONTENT_TYPE_APPLICATION_DATA)
      continue;

    /* Without a ClientHello there is no session that it can be for. */
    if (dtls && server->version == 0 && (parser.content != R_TLS_CONTENT_TYPE_HANDSHAKE || parser.epoch > 0))
      continue;

    if (server->tls13 && parser.fragment.size > R_TLS13_MAX_CIPHERTEXT) {
      if (!dtls)
        r_tls_server_send_alert (server, R_TLS_ALERT_TYPE_RECORD_OVERFLOW);
      continue;
    }

    if (server->dtls13) {
      /* DTLS 1.3: protected records use the unified header (001 fixed bits in
       * the first byte); the epoch-0 ClientHello before read keys exist is a
       * plaintext DTLSPlaintext that passes through to the state handler. */
      if (r_dtls13_is_unified_hdr ((ruint8) parser.content)) {
        /* Select the read key by the header's epoch bits: the current epoch, or
         * the one just superseded so records still in flight under it keep
         * decrypting after a KeyUpdate (RFC 9147 6.1). A record for the epoch we
         * are about to install is buffered for replay (4.2.1); anything else we
         * cannot key. */
        RTLS13RecordKeys * rk;
        if (parser.epoch == (server->rk_read.epoch & 0x03)) {
          rk = &server->rk_read;
        } else if (server->rk_read_prev.cipher != NULL &&
            parser.epoch == (server->rk_read_prev.epoch & 0x03)) {
          rk = &server->rk_read_prev;
        } else if (server->rk_read_hs.cipher != NULL && parser.epoch == R_DTLS13_EPOCH_HANDSHAKE) {
          rk = &server->rk_read_hs;
        } else {
          if (parser.epoch == ((server->rk_read.epoch + 1) & 0x03))
            r_dtls_defer_record (&server->deferred, &parser);
          continue;
        }
        if ((err = r_dtls_parser_unprotect13 (&parser, rk)) != R_TLS_ERROR_OK) {
          /* DTLS silently discards records that fail to deprotect (RFC 9147 4.5.2);
           * a corrupted or injected datagram must not affect the connection. */
          R_LOG_TRACE ("DTLS 1.3 record unprotect returned: %d (dropped)", err);
          if (err == R_TLS_ERROR_INVALID_MAC)
            r_tls_server_count_failure13 (server, rk);
          err = R_TLS_ERROR_OK;
          continue;
        }
        inner = size - R_TLS13_AEAD_TAG_SIZE;
        /* Drop replays / too-old records once authenticated (RFC 9147 4.5.1). */
        if (!r_dtls13_replay_check (rk, parser.seqno))
          continue;
        if (rk == &server->rk_read)
          server->early13_skip = FALSE;
        rk->seq = MAX (rk->seq, parser.seqno + 1);     /* RFC 9147 4.2.2 */
        rk->missed = 0;
        heard = TRUE;
      } else if (!r_tls_server_takes_plaintext13 (server, &parser) || parser.epoch != 0 ||
          parser.content == R_TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC) {
        R_LOG_TRACE ("Unprotected DTLS 1.3 record, type %u (dropped)", (ruint) parser.content);
        continue;
      }
    } else if (server->tls13) {
      /* TLS 1.3: until the Finished a middlebox-compat ChangeCipherSpec is ignored
       * entirely (RFC 8446 5). Once read keys are installed, the peer's records are
       * AEAD-protected application_data; the ClientHello before that is
       * plaintext and passes through to the state handler. */
      if (server->state < R_TLS_SERVER_APPDATA && r_tls13_is_compat_change_cipher (&parser))
        continue;
      if (server->rk_read.cipher != NULL &&
          parser.content == R_TLS_CONTENT_TYPE_APPLICATION_DATA) {
        if ((err = r_tls_parser_unprotect13 (&parser, server->rk_read.cipher,
                server->rk_read.iv, server->rk_read.ivlen,
                server->rk_read.seq)) != R_TLS_ERROR_OK) {
          /* Rejected 0-RTT: the client's early-data records fail under the
           * handshake key. Discard them (no alert) up to a bound, until the
           * client Finished decrypts (RFC 8446 4.2.10). */
          if (err != R_TLS_ERROR_WRONG_TYPE && r_tls_server_skip_early13 (server, &parser))
            continue;
          R_LOG_WARNING ("1.3 record unprotect returned: %d", err);
          r_tls_server_send_alert (server, err == R_TLS_ERROR_WRONG_TYPE ?
              R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE : R_TLS_ALERT_TYPE_BAD_RECORD_MAC);
          continue;
        }
        server->early13_skip = FALSE;   /* a record decrypted: early data is over */
        server->rk_read.seq++;
        inner = size - R_TLS13_AEAD_TAG_SIZE;
      } else if (server->early13_skip &&
          parser.content == R_TLS_CONTENT_TYPE_APPLICATION_DATA) {
        /* Rejected 0-RTT with no read key yet installed (e.g. after a
         * HelloRetryRequest): the early-data records are undecryptable, so
         * discard them up to the same bound. */
        if (r_tls_server_skip_early13 (server, &parser))
          continue;
        r_tls_server_send_alert (server, R_TLS_ALERT_TYPE_BAD_RECORD_MAC);
        continue;
      } else if (!r_tls_server_takes_plaintext13 (server, &parser)) {
        r_tls_server_send_alert (server, R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE);
        continue;
      }
    } else {
      /* What isn't under the keys that we read with can come from anyone. TLS ends the
       * session (RFC 5246 7.2.2); DTLS discards the record and keeps the association
       * (RFC 6347 4.1.2.7). */
      if (r_tls_parser_is_dtls (&parser) != dtls) {
        if (!dtls)
          r_tls_server_send_alert (server, R_TLS_ALERT_TYPE_PROTOCOL_VERSION);
        continue;
      }
      if (dtls && parser.epoch != server->client.epoch) {
        if (parser.epoch == 1)
          r_dtls_defer_record (&server->deferred, &parser);
        continue;
      }
      /* It can overtake the Finished, but has to wait for it (RFC 6347 4.2.4). */
      if (dtls && parser.content == R_TLS_CONTENT_TYPE_APPLICATION_DATA &&
          server->state == R_TLS_SERVER_FINISHED) {
        r_dtls_defer_record (&server->deferred, &parser);
        continue;
      }

      /* TLS carries no explicit record sequence number; feed the running read
       * counter to the MAC. (DTLS reads epoch/seqno from the record header.) */
      if (!dtls)
        parser.seqno = server->client.seqno;

      if ((err = server->decrypt (&parser, server->client.cipher, server->client.hmac,
              server->encrypt_then_mac, server->client.fixediv)) != R_TLS_ERROR_OK) {
        R_LOG_WARNING ("Decryption returned: %d", err);
        if (!dtls)
          r_tls_server_send_alert (server, R_TLS_ALERT_TYPE_BAD_RECORD_MAC);
        continue;
      }
      /* Nothing vouches for the sequence number before the epoch that has keys. */
      if (dtls && parser.epoch > 0 && !r_dtls_replay_check (&server->client.replay_max,
            &server->client.replay_bitmap, parser.seqno))
        continue;
    }

    if (inner > R_TLS_MAX_PLAINTEXT + 1 || parser.fragment.size > R_TLS_MAX_PLAINTEXT) {
      if (!dtls)
        r_tls_server_send_alert (server, R_TLS_ALERT_TYPE_RECORD_OVERFLOW);
      continue;
    }

    /* Only application data can be empty (RFC 5246 6.2.1, RFC 8446 5.4). */
    if (parser.fragment.size == 0 && parser.content != R_TLS_CONTENT_TYPE_APPLICATION_DATA) {
      if (!dtls)
        r_tls_server_send_alert (server, R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE);
      continue;
    }

    /* Honour a negotiated max_fragment_length: a plaintext fragment larger than
     * the cap is a fatal record_overflow (RFC 6066). In DTLS one in the clear can come
     * from anyone, or be the ClientHello once more, which was sent before the cap. */
    if (server->max_fragment != 0 && (!dtls || parser.epoch > 0) &&
        parser.fragment.size > ((rsize) 1u << (8 + server->max_fragment))) {
      r_tls_server_send_alert (server, R_TLS_ALERT_TYPE_RECORD_OVERFLOW);
      err = R_TLS_ERROR_RECORD_OVERFLOW;
      break;
    }

    /* Honour a negotiated record_size_limit (RFC 8449): a post-handshake record
     * whose plaintext -- in 1.3 with the content-type byte and padding -- exceeds the
     * limit we advertised is a fatal record_overflow. The handshake flight is exempt (see
     * r_tls_server_protect_record13), and can also come later in DTLS. */
    if (server->state == R_TLS_SERVER_APPDATA &&
        (!server->dtls13 || r_dtls13_record_epoch (&server->rk_read, &parser) >= R_DTLS13_EPOCH_APPLICATION) &&
        server->record_size_limit != 0 && server->peer_record_size_limit != 0 &&
        MAX (inner, parser.fragment.size) > (rsize) server->record_size_limit) {
      r_tls_server_send_alert (server, R_TLS_ALERT_TYPE_RECORD_OVERFLOW);
      err = R_TLS_ERROR_RECORD_OVERFLOW;
      break;
    }

    /* Count the accepted record. A ChangeCipherSpec resets the read counter
     * to 0 for the new read state in its handler below, so increment first. */
    server->client.seqno++;

    if (parser.content == R_TLS_CONTENT_TYPE_ALERT) {
      RTLSAlertLevel alevel;
      RTLSAlertType atype;

      if ((err = r_tls_parser_parse_alert (&parser, &alevel, &atype)) == R_TLS_ERROR_OK) {
        R_LOG_WARNING ("Received Alert, %.2x %.2x", alevel, atype);

        if (r_tls_alert_is_error (server->tls13, alevel, atype)) {
          if (server->state < R_TLS_SERVER_CLOSED) {
            r_tls_server_change_state (server, R_TLS_SERVER_ERROR);
            if (server->cb.error != NULL)
              server->cb.error (server->userdata, atype, server);
          }
        } else if (atype == R_TLS_ALERT_TYPE_CLOSE_NOTIFY &&
            server->state < R_TLS_SERVER_CLOSED) {
          if (server->half_close && !dtls && server->state == R_TLS_SERVER_APPDATA &&
              !server->self_closed) {
            server->peer_closed = TRUE;
          } else {
            /* Respond with our own close_notify (RFC 5246 7.2.1). */
            r_tls_server_emit_alert (server, R_TLS_ALERT_LEVEL_WARNING,
                R_TLS_ALERT_TYPE_CLOSE_NOTIFY);
            r_tls_server_change_state (server, R_TLS_SERVER_CLOSED);
            r_tls_server_send_out (server);
          }
          /* Surface the orderly close to the application. */
          if (server->cb.closed != NULL)
            server->cb.closed (server->userdata, server);
          if (server->peer_closed)
            break;
        }
      } else {
        R_LOG_WARNING ("Received Alert, unable to parse! %d", err);
        if (!dtls)
          r_tls_server_send_alert (server, R_TLS_ALERT_TYPE_DECODE_ERROR);
      }
      continue;
    }

    /* A DTLS 1.3 ACK acknowledges individual records of our flight: drop the
     * acknowledged ones and stop retransmitting once the flight is empty
     * (RFC 9147 7.2). */
    if (server->version == R_TLS_VERSION_DTLS_1_3 &&
        parser.content == R_TLS_CONTENT_TYPE_ACK) {
      r_tls_server_recv_ack13 (server, &parser);
      continue;
    }

    if (parser.content == R_TLS_CONTENT_TYPE_HANDSHAKE) {
      err = dtls ? r_tls_server_recv_dtls_handshake (server, &parser, statefuncs) :
          r_tls_server_recv_handshake (server, &parser, statefuncs);
    } else if (dtls && !server->dtls13 && server->state <= R_TLS_SERVER_CHANGE_CIPHER &&
        parser.content == R_TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC) {
      err = r_tls_server_recv_dtls12_change_cipher (server, &parser);
    } else if (dtls && server->version != 0 && server->state < R_TLS_SERVER_APPDATA &&
        !(server->early13_draining && parser.content == R_TLS_CONTENT_TYPE_APPLICATION_DATA)) {
      /* Nothing else has a place in the handshake, and it can come from anyone. */
      R_LOG_TRACE ("DTLS record of type %u in the handshake (dropped)", (ruint) parser.content);
    } else if (server->hsreasm.size > 0) {
      /* Nothing can come between the records of a message (RFC 8446 5.1). */
      r_tls_server_send_alert (server, R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE);
      err = R_TLS_ERROR_WRONG_TYPE;
    } else {
      do {
        err = statefuncs[server->state] (server, &parser);
      } while (err == R_TLS_ERROR_NOT_NEEDED);
    }

    /* Nothing comes of the handshake now, so don't leave the peer waiting. */
    if (R_UNLIKELY (err < R_TLS_ERROR_OK) && !dtls && server->state < R_TLS_SERVER_APPDATA)
      r_tls_server_send_alert (server, r_tls_alert_for_error (err));
  }

  /* DTLS preserves the association: what can't be read is dropped along with the rest of
   * its datagram, as no record goes on in the next (RFC 6347 4.1.1, 4.1.2.7). */
  dtls = r_tls_version_is_dtls (server->version != 0 ? server->version :
      parser.version != 0 ? parser.version : server->recordver) ||
      (server->version == 0 && r_tls_server_is_for_dtls (server));
  r_tls_parser_clear (&parser);

  if (err == R_TLS_ERROR_BUF_TOO_SMALL && !dtls) {
    /* The rest of the record is still to come. */
    if (!held && !r_tls_inbuf_hold (&server->inbuf))
      r_tls_server_send_alert (server, R_TLS_ALERT_TYPE_INTERNAL_ERROR);
  } else {
    if (err < R_TLS_ERROR_OK && !dtls) {
      /* The record layer failed. That record never reached the in-loop recordver
       * update; take the version the parser read so the alert is framed correctly. */
      if (parser.version != 0)
        server->recordver = parser.version;
      r_tls_server_send_alert (server, r_tls_alert_for_error (err));
    }
    if (server->inbuf != NULL) {
      r_buffer_unref (server->inbuf);
      server->inbuf = NULL;
    }
  }
  if (server->tls13 && server->state == R_TLS_SERVER_APPDATA) {
    if (heard)
      r_tls_server_revive_flight (server);
    r_tls_server_renew_keys13 (server, 1);
  }
  if (!r_tls_server_send_out (server)) {
    if (server->cb.error != NULL)
      server->cb.error (server->userdata, R_TLS_ALERT_TYPE_INTERNAL_ERROR, server);
    return FALSE;
  }
  r_tls_server_replay_deferred (server, oldstate);

  return err >= R_TLS_ERROR_OK || err == R_TLS_ERROR_BUF_TOO_SMALL;
}

rboolean
r_tls_server_incoming_data (RTLSServer * server, RBuffer * buffer)
{
  rboolean ret;

  if (R_UNLIKELY (server == NULL)) return FALSE;
  if (R_UNLIKELY (buffer == NULL)) return FALSE;

  /* A callback may drop the last reference. */
  r_tls_server_ref (server);
  ret = r_tls_server_recv (server, buffer);
  r_tls_server_unref (server);

  return ret;
}

static RTLSError
r_tls_server_send_appdata_one (RTLSServer * server, const ruint8 * data, rsize size)
{
  RBuffer * rec;
  RMemMapInfo out = R_MEM_MAP_INFO_INIT;
  RTLSError ret = R_TLS_ERROR_OOM;
  rboolean dtls = r_tls_version_is_dtls (server->version);
  rsize recsize = (dtls ? R_DTLS_RECORD_HDR_SIZE : R_TLS_RECORD_HDR_SIZE) + size;

  if ((rec = r_buffer_new_alloc (NULL, recsize, NULL)) != NULL) {
    if (r_buffer_map (rec, &out, R_MEM_MAP_WRITE)) {
      if (dtls)
        ret = r_dtls_write_application_data (out.data, out.size, NULL,
            server->version, server->server.epoch, server->server.seqno, data, size);
      else
        ret = r_tls_write_application_data (out.data, out.size, NULL,
            server->version, data, size);
      r_buffer_unmap (rec, &out);
    }
    if (ret == R_TLS_ERROR_OK) {
      r_buffer_set_size (rec, recsize);
      ret = r_tls_server_send_record (server, rec);
    }
    r_buffer_unref (rec);
  }

  return ret;
}

rboolean
r_tls_server_send_appdata (RTLSServer * server, RBuffer * buffer)
{
  RMemMapInfo in = R_MEM_MAP_INFO_INIT;
  RTLSError ret;
  rsize max, off = 0;

  if (R_UNLIKELY (server == NULL || buffer == NULL)) return FALSE;
  /* Application data may only flow once the handshake has finished. */
  if (R_UNLIKELY (server->state != R_TLS_SERVER_APPDATA || server->self_closed)) return FALSE;
  if (R_UNLIKELY (!r_buffer_map (buffer, &in, R_MEM_MAP_READ))) return FALSE;

  r_tls_server_ref (server);     /* a callback may drop the last one */
  max = r_tls_server_record_max (server);
  do {
    rsize chunk = MIN (in.size - off, max);

    if (!server->tls13)
      ret = r_tls_server_send_appdata_one (server, in.data + off, chunk);
    /* DTLS gets no new keys on the way, so these have to do for all that is left. */
    else if (r_tls_server_renew_keys13 (server, server->dtls13 ? (in.size - off - chunk + max - 1) / max + 1 : 1))
      ret = r_tls_server_protect_record13_one (server, R_TLS_CONTENT_TYPE_APPLICATION_DATA,
          in.data + off, chunk);
    else
      ret = R_TLS_ERROR_WRONG_STATE;
    off += chunk;
  } while (ret == R_TLS_ERROR_OK && off < in.size);
  r_buffer_unmap (buffer, &in);

  /* There can be a KeyUpdate to send even if the data has to wait for it. */
  if (!r_tls_server_send_out (server))
    ret = R_TLS_ERROR_QUEUE_FULL;
  r_tls_server_unref (server);
  return ret == R_TLS_ERROR_OK;
}

rboolean
r_tls_server_key_update (RTLSServer * server, rboolean request_peer_update)
{
  rboolean ret;

  if (R_UNLIKELY (server == NULL)) return FALSE;
  /* KeyUpdate is a TLS 1.3 post-handshake message; the record keys must be
   * installed, i.e. the session established. */
  if (R_UNLIKELY (!server->tls13 || server->state != R_TLS_SERVER_APPDATA))
    return FALSE;

  r_tls_server_ref (server);     /* a callback may drop the last one */
  ret = r_tls_server_send_key_update13 (server, request_peer_update) == R_TLS_ERROR_OK;
  /* An earlier one can go out once more instead. */
  if (!r_tls_server_send_out (server))
    ret = FALSE;
  r_tls_server_unref (server);
  return ret;
}

rboolean
r_tls_server_close (RTLSServer * server)
{
  if (R_UNLIKELY (server == NULL)) return FALSE;
  /* Only an established session can be cleanly closed; a second call is a
   * no-op. */
  if (server->state != R_TLS_SERVER_APPDATA || server->self_closed) return FALSE;

  if (r_tls_server_emit_alert (server, R_TLS_ALERT_LEVEL_WARNING,
        R_TLS_ALERT_TYPE_CLOSE_NOTIFY) != R_TLS_ERROR_OK)
    return FALSE;

  if (server->half_close && !server->peer_closed && !r_tls_version_is_dtls (server->version))
    server->self_closed = TRUE;
  else
    r_tls_server_change_state (server, R_TLS_SERVER_CLOSED);
  return r_tls_server_send_out (server);
}

RTLSError
r_tls_server_export_keying_material (const RTLSServer * server,
    ruint8 * material, rsize size, const rchar * label, rsize len,
    const ruint8 * ctx, rsize ctxsize)
{
  ruint8 ctxlen[sizeof (ruint16)];

  if (R_UNLIKELY (server == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (material == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (size == 0)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (label == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (len == 0)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (ctx == NULL && ctxsize != 0)) return R_TLS_ERROR_INVAL;
  /* Until then there is no secret, or in 1.3 no word from the client that it has it. */
  if (R_UNLIKELY (server->state < (server->tls13 ? R_TLS_SERVER_APPDATA : R_TLS_SERVER_CHANGE_CIPHER) ||
        server->state == R_TLS_SERVER_ERROR))
    return R_TLS_ERROR_WRONG_STATE;

  if (server->tls13)
    return r_tls13_schedule_export (&server->sched13, label, len, ctx, ctxsize,
        material, size) ? R_TLS_ERROR_OK : R_TLS_ERROR_INVAL;

  if (ctxsize > RUINT16_MAX)
    return R_TLS_ERROR_INVAL;
  r_store_be16 (ctxlen, (ruint16) ctxsize);
  return server->prf (material, size,
      server->mastersecret, sizeof (server->mastersecret), label, len,
      server->hello.random, (rsize)R_TLS_HELLO_RANDOM_BYTES,
      server->servrandom, (rsize)R_TLS_HELLO_RANDOM_BYTES,
      ctx != NULL ? ctxlen : NULL, sizeof (ctxlen), ctx, ctxsize, NULL);
}

rboolean
r_tls_server_get_timed_out (const RTLSServer * server)
{
  return server != NULL && server->timed_out;
}

RTLSVersion
r_tls_server_get_version (const RTLSServer * server)
{
  return server->version;
}

const RTLSCipherSuiteInfo *
r_tls_server_get_cipher_suite (const RTLSServer * server)
{
  return server->csinfo;
}

RSRTPCipherSuite
r_tls_server_get_dtls_srtp_profile (const RTLSServer * server)
{
  return server->dtls_srtp_profile;
}

const ruint8 *
r_tls_server_get_dtls_srtp_mki (const RTLSServer * server, ruint8 * size)
{
  if (size != NULL)
    *size = server->srtp_mki_size;

  return server->srtp_mki;
}

const rchar *
r_tls_server_get_alpn_selected (const RTLSServer * server, rsize * len)
{
  if (len != NULL)
    *len = (server != NULL) ? server->alpn_selected_len : 0;

  return (server != NULL) ? server->alpn_selected : NULL;
}

