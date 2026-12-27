/* RLIB - Convenience library for useful things
 * Copyright (C) 2026 Haakon Sporsheim <haakon.sporsheim@gmail.com>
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
#include "rnet-private.h"
#include <rlib/net/rtlsclient.h>
#include "proto/rtls-private.h"
#include <rlib/net/proto/rtls13.h>

#include <rlib/crypto/rx509.h>
#include <rlib/crypto/rrsa.h>

#include <rlib/data/rqueue.h>

#include <rlib/rmem.h>
#include <rlib/rstr.h>

#define R_TLS_CLIENT_MAX_GROUPS 10
/* How many answers to a post-handshake CertificateRequest the server can leave
 * unacknowledged before we take no more of its messages (DTLS 1.3). */
#define R_TLS_CLIENT_ANSWERS_MAX        4
/* How many HelloVerifyRequests we answer until the timer fires. */
#define R_TLS_CLIENT_HELLO_REQUESTS_MAX 8

/* The parts of a ClientHello. ALPN and the ticket, which the server chooses the
 * length of, are not in the first; all of them together fit in one record. */
#define R_TLS_CLIENT_HELLO_BASE_MAX     4096
#define R_TLS_CLIENT_HELLO_ALPN_MAX     4096
#define R_TLS_CLIENT_HELLO_TICKET_MAX   8192

typedef enum {
  R_TLS_CLIENT_INITIAL = 0,
  R_TLS_CLIENT_SERVER_HELLO,        /* await ServerHello */
  R_TLS_CLIENT_CERTIFICATE,         /* await Certificate */
  R_TLS_CLIENT_SERVER_HELLO_DONE,   /* await ServerHelloDone (then send flight) */
  R_TLS_CLIENT_CHANGE_CIPHER,       /* await server ChangeCipherSpec */
  R_TLS_CLIENT_FINISHED,            /* await server Finished */
  R_TLS_CLIENT_APPDATA,
  R_TLS_CLIENT_CLOSED,
  R_TLS_CLIENT_ERROR,
} RTLSClientState;

typedef RTLSError (*RTLSClientStateFunc) (RTLSClient * client, const RTLSParser * parser);
typedef RBuffer * (*RTLSClientEncryptFunc) (RTLSClient * client, RBuffer * buf);
typedef RTLSError (*RTLSClientDecryptFunc) (RTLSParser * parser,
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

struct RTLSClient {
  RRef ref;
  RTLSClientState state;

  RTLSClientEncryptFunc encrypt;
  RTLSClientDecryptFunc decrypt;
  RTLSPrfFunc prf;

  RMsgDigest * hshash;          /* created once the suite (hence its hash) is known */
  RTLSHsMessages hsmsgs;        /* 1.2 with a certificate: what CertificateVerify signs */
  ruint8 * clienthello;         /* buffered ClientHello body, folded into hshash on ServerHello */
  rsize clienthellolen;
  ruint8 mastersecret[48];
  ruint8 clirandom[R_TLS_HELLO_RANDOM_BYTES];
  ruint8 servrandom[R_TLS_HELLO_RANDOM_BYTES];
  rboolean clirandompinned;

  RTLSVersion version;
  RTLSVersion recordver;
  RTLSVersion min_version;      /* lowest version the client offers, that of TLS for DTLS too */
  RTLSVersion max_version;      /* and the highest */
  rboolean version_range_set;   /* an explicit range was configured before start */
  RTLSCompressionMethod comp;
  const RTLSCipherSuiteInfo * csinfo;
  rboolean support_ext_master_secret;
  rboolean encrypt_then_mac;
  RSRTPCipherSuite dtls_srtp_profile;

  /* write direction = client, read direction = server (reversed from the
   * server, where the local side writes with the 'server' connection state). */
  RTLSConnectionState client;
  RTLSConnectionState server;

  RTLSCallbacks cb;
  rpointer userdata;
  RDestroyNotify notify;

  REvLoop * loop;
  RPrng * prng;

  rboolean half_close;         /* a close_notify is for one direction only */
  rboolean peer_closed;        /* and that has come, but ours is yet to be sent */
  rboolean self_closed;        /* and ours is sent, but that is yet to come */

  RCryptoCert * peer_cert;
  ruint min_rsa_bits;          /* shortest RSA key taken in it */

  RCryptoCert * cert;          /* own certificate for mTLS, or NULL */
  RCryptoKey * privkey;        /* own private key for mTLS, or NULL */
  rboolean cert_requested;     /* server sent a CertificateRequest */
  RTLSSignatureScheme cert_scheme;  /* what we answer that with; none for an empty Certificate */
  rboolean post_handshake_auth; /* offer post_handshake_auth (RFC 8446 4.6.2, TLS 1.3) */

  rchar * server_name;         /* SNI host to offer in the ClientHello, or NULL */

  rchar ** alpn_protocols;     /* ALPN protocols to offer (owned), or NULL */
  rsize alpn_count;
  rsize alpn_size;             /* of the list in the ClientHello */
  const rchar * alpn_selected; /* negotiated protocol, points into alpn_protocols */
  rsize alpn_selected_len;

  ruint16 record_size_limit;      /* our advertised record_size_limit (RFC 8449), 0 = off */
  ruint16 peer_record_size_limit; /* server's echoed limit, caps our send; 0 = none */

  rboolean request_ocsp;          /* offer status_request in the ClientHello (RFC 6066) */
  rboolean ocsp_expected;         /* a 1.2 server may send a CertificateStatus next */
  ruint8 * ocsp_response;         /* stapled OCSPResponse the server sent (owned), or NULL */
  rsize ocsp_len;

  rboolean request_sct;           /* offer signed_certificate_timestamp (RFC 6962) */
  ruint8 * sct_list;              /* SignedCertificateTimestampList the server sent (owned), or NULL */
  rsize sct_len;

  rboolean ecdhe;                  /* an ECDHE suite was negotiated */
  REcurveID ecdhe_curve;           /* the server-selected named group */
  RCryptoKey * ecdhe_key;          /* client ephemeral ECDH private key */
  RCryptoKey * ecdhe_server_pub;   /* server's ephemeral public point */

  /* TLS 1.3 state (see proto/rtls13). */
  rboolean tls13;                       /* TLS 1.3 was negotiated */
  rboolean dtls13;                      /* it is DTLS 1.3 (RFC 9147), or can still be */

  /* DTLS 1.3 connection id (RFC 9146): cid_rx is ours (advertised; the peer puts
   * it in records to us, and we parse incoming records with its length); cid_tx
   * is the peer's (we put it in records we send). */
  ruint8 cid_rx[R_DTLS13_CID_MAX];
  ruint8 cid_rxlen;
  rboolean cid_offered;                 /* we advertised a connection_id extension */
  ruint8 cid_tx[R_DTLS13_CID_MAX];
  ruint8 cid_txlen;
  rboolean cid_negotiated;              /* the peer agreed; CIDs are in use */

  ruint16 dtls_hs_frag;                 /* max handshake fragment body per record; 0 = whole */

  /* DTLS flight retransmission (RFC 6347 4.2.4, RFC 9147 5.8) + ACKs (RFC 9147 7). */
  RDtlsRtx rtx;                         /* flight retransmission state */
  rboolean timed_out;                   /* the server has stopped answering */
  RDtls13AckList rx_acks;               /* received handshake records to ACK */

  RTLS13Schedule sched13;               /* 1-RTT key schedule */
  RTLS13RecordKeys rk_write, rk_read;   /* installed 1.3 record keys */
  RTLS13RecordKeys rk_read_prev;        /* previous read epoch (DTLS 1.3 demux) */
  RTLS13RecordKeys rk_write_prev;       /* previous write epoch, to send a flight again */
  rboolean ku_pending;                  /* DTLS, our KeyUpdate isn't acknowledged yet */
  rboolean ku_due;                      /* the peer has asked for one in the meantime */
  rboolean ku_asked;                    /* the peer has been asked for new keys in place of rk_read */
  ruint64 key_records, key_failures;    /* how much a key is used at most */
  ruint answers;                        /* to CertificateRequests, since the flight had none */
  const RCryptoCipherInfo * cs13_cipher;/* AEAD for the 1.3 suite */
  RTLSCipherSuite cs13_suite;           /* 0x1301 / 0x1302 */
  RMsgDigestType cs13_hash;             /* SHA-256 / SHA-384 */
  RTLSCipherSuite offered_cs[24];       /* cipher suites in the ClientHello */
  rsize offered_ncs;
  RTLSSupportedGroup offered_groups[R_TLS_CLIENT_MAX_GROUPS]; /* and supported_groups */
  rsize offered_ngroups;
  RTLSSignatureScheme offered_schemes[R_TLS_SIGN_SCHEMES_MAX]; /* and signature_algorithms */
  ruint16 offered_nschemes;
  ruint16 offered_exts[24];             /* and the types of its extensions */
  rsize offered_nexts;
  RTLSSupportedGroup ks_group;          /* offered key_share group */
  ruint8 flight13_step;                 /* sub-step within the encrypted flight */
  rboolean cert_requested13;            /* and it had a CertificateRequest */
  rboolean hrr_received;                /* a HelloRetryRequest was processed */
  rboolean hrr_just_sent;              /* the retry ClientHello was just sent */
  ruint8 cookie[256];                   /* cookie echoed in the retry ClientHello */
  ruint16 cookielen;
  rboolean hello_verified;              /* it is that of a HelloVerifyRequest (DTLS 1.2) */
  ruint64 hello_seqno;                  /* first record of the ClientHello with that cookie */
  ruint64 hello_request;                /* record number of the HelloVerifyRequest */
  ruint hello_requests;                 /* how many of those we answered since the timer fired */
  ruint hello_rounds;                   /* how often it fired after that */
  rboolean served;                      /* the server has more than ACKs for us, so it has our Finished (DTLS 1.3) */
  RTLSClientSession * resume;           /* session to offer for resumption, or NULL */
  rboolean psk13_offered;               /* the last ClientHello had a pre_shared_key for it */
  RTLSClientSession * new_session;      /* session from a received NewSessionTicket */
  rboolean resumed13;                   /* server accepted our pre_shared_key */
  RBuffer * early_data;                 /* 0-RTT payload to offer, or NULL */
  rboolean early13_sent;                /* early_data offered and records emitted */
  rboolean early13_accepted;            /* server echoed early_data in EncryptedExtensions */

  RBuffer * inbuf;
  rboolean more;            /* there is input after the record that is processed */
  RTLSHsReassembler hsreasm;            /* a TLS handshake message in several records */
  RDtlsReassembler * reasm;             /* DTLS handshake messages in fragments or out of order */
  RQueue qsend;
  RQueue deferred;                      /* DTLS records that came ahead of their turn */
};

/* A stored TLS 1.3 resumption session: the server's ticket, the PSK derived
 * from it, and the parameters needed to offer it again (RFC 8446 4.6.1). */
#define R_TLS13_TICKET_LIFETIME_MAX     (7 * 24 * 3600u)  /* seconds */

struct RTLSClientSession {
  RRef ref;
  ruint8 * ticket;              /* opaque NewSessionTicket identity */
  rsize ticketlen;
  ruint8 psk[R_TLS13_SECRET_MAX];
  rsize psklen;
  RTLSVersion version;          /* the PSK is only good for the same protocol */
  RTLSCipherSuite suite;
  RMsgDigestType hash;
  ruint32 age_add;
  ruint32 max_early_data;       /* early_data max_early_data_size, 0 if no 0-RTT */
  RClockTime obtained;          /* when the ticket arrived, for obfuscated age */
  RClockTime expires;
};

static void
r_tls_client_session_free (RTLSClientSession * s)
{
  r_free (s->ticket);
  r_memclear_secure (s->psk, sizeof (s->psk));
  r_free (s);
}

/* Wall-clock 'now' for ticket age bookkeeping; a synthetic loop clock drives it
 * deterministically in tests (mirrors r_tls_server_now). */
static RClockTime
r_tls_client_now (const RTLSClient * client)
{
  RClock * clock;

  if (client->loop != NULL &&
      (clock = r_ev_loop_get_clock (client->loop)) != NULL &&
      r_clock_is_synthetic (clock))
    return r_clock_get_time (clock);

  return r_time_get_ts_wallclock ();
}

R_LOG_CATEGORY_DEFINE_STATIC (tlsclicat, "tlsclient", "RLib TLS Client",
    R_CLR_FG_WHITE | R_CLR_BG_BLUE | R_CLR_FMT_BOLD);
#define R_LOG_CAT_DEFAULT &tlsclicat

void
r_tls_client_init (void)
{
  r_log_category_register (&tlsclicat);
}

static void
r_tls_client_free (RTLSClient * client)
{
  r_dtls_rtx_clear (&client->rtx, client->loop);
  if (client->loop != NULL)
    r_ev_loop_unref (client->loop);
  if (client->notify != NULL)
    client->notify (client->userdata);
  if (client->prng != NULL)
    r_prng_unref (client->prng);
  if (client->peer_cert != NULL)
    r_crypto_cert_unref (client->peer_cert);
  if (client->cert != NULL)
    r_crypto_cert_unref (client->cert);
  if (client->privkey != NULL)
    r_crypto_key_unref (client->privkey);
  r_free (client->server_name);
  r_free (client->ocsp_response);
  r_free (client->sct_list);
  if (client->alpn_protocols != NULL) {
    rsize i;
    for (i = 0; i < client->alpn_count; i++)
      r_free (client->alpn_protocols[i]);
    r_free (client->alpn_protocols);
  }
  if (client->ecdhe_key != NULL)
    r_crypto_key_unref (client->ecdhe_key);
  if (client->ecdhe_server_pub != NULL)
    r_crypto_key_unref (client->ecdhe_server_pub);
  if (client->rk_write.cipher != NULL)
    r_crypto_cipher_unref (client->rk_write.cipher);
  if (client->rk_read.cipher != NULL)
    r_crypto_cipher_unref (client->rk_read.cipher);
  if (client->rk_read_prev.cipher != NULL)
    r_crypto_cipher_unref (client->rk_read_prev.cipher);
  if (client->rk_write_prev.cipher != NULL)
    r_crypto_cipher_unref (client->rk_write_prev.cipher);
  if (client->client.hmac != NULL)
    r_hmac_free (client->client.hmac);
  if (client->client.cipher != NULL)
    r_crypto_cipher_unref (client->client.cipher);
  r_free (client->client.fixediv);
  if (client->server.hmac != NULL)
    r_hmac_free (client->server.hmac);
  if (client->server.cipher != NULL)
    r_crypto_cipher_unref (client->server.cipher);
  r_free (client->server.fixediv);
  r_msg_digest_free (client->hshash);
  r_tls_hs_messages_clear (&client->hsmsgs);
  r_tls_hs_reassembler_clear (&client->hsreasm);
  r_dtls_reassembler_free (client->reasm);
  r_free (client->clienthello);
  if (client->resume != NULL)
    r_tls_client_session_unref (client->resume);
  if (client->new_session != NULL)
    r_tls_client_session_unref (client->new_session);
  if (client->early_data != NULL)
    r_buffer_unref (client->early_data);

  if (client->inbuf != NULL)
    r_buffer_unref (client->inbuf);
  r_queue_clear (&client->qsend, r_buffer_unref);
  r_queue_clear (&client->deferred, r_buffer_unref);
  r_memclear_secure (client->mastersecret, sizeof (client->mastersecret));
  r_memclear_secure (&client->sched13, sizeof (client->sched13));
  r_free (client);
}

RTLSError
r_tls_client_set_session (RTLSClient * client, RTLSClientSession * session)
{
  if (R_UNLIKELY (client == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (client->loop != NULL)) return R_TLS_ERROR_WRONG_STATE;

  if (client->resume != NULL)
    r_tls_client_session_unref (client->resume);
  client->resume = (session != NULL) ? r_tls_client_session_ref (session) : NULL;
  return R_TLS_ERROR_OK;
}

RTLSClientSession *
r_tls_client_get_session (const RTLSClient * client)
{
  if (R_UNLIKELY (client == NULL) || client->new_session == NULL)
    return NULL;
  return r_tls_client_session_ref (client->new_session);
}

RTLSError
r_tls_client_set_early_data (RTLSClient * client, RBuffer * buffer)
{
  if (R_UNLIKELY (client == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (client->loop != NULL)) return R_TLS_ERROR_WRONG_STATE;

  if (client->early_data != NULL)
    r_buffer_unref (client->early_data);
  client->early_data = (buffer != NULL) ? r_buffer_ref (buffer) : NULL;
  return R_TLS_ERROR_OK;
}

rboolean
r_tls_client_get_early_data_accepted (const RTLSClient * client)
{
  return client != NULL && client->early13_accepted;
}

static RTLSError
r_tls_client_null_decrypt (RTLSParser * parser, const RCryptoCipher * cipher,
    RHmac * mac, rboolean etm, const ruint8 * salt)
{
  (void) parser; (void) cipher; (void) mac; (void) etm; (void) salt;
  return R_TLS_ERROR_OK;
}

static RBuffer *
r_tls_client_null_encrypt (RTLSClient * client, RBuffer * buf)
{
  (void) client;
  return r_buffer_ref (buf);
}

RTLSClient *
r_tls_client_new (const RTLSCallbacks * cb, rpointer userdata, RDestroyNotify notify)
{
  RTLSClient * ret;

  if ((ret = r_mem_new0 (RTLSClient)) != NULL) {
    r_ref_init (ret, r_tls_client_free);

    r_memcpy (&ret->cb, cb, sizeof (RTLSCallbacks));
    ret->userdata = userdata;
    ret->notify = notify;
    r_queue_init (&ret->qsend);
    r_queue_init (&ret->deferred);
    r_dtls_rtx_init (&ret->rtx);
    ret->decrypt = r_tls_client_null_decrypt;
    ret->encrypt = r_tls_client_null_encrypt;
    ret->min_version = R_TLS_VERSION_TLS_1_2;
    ret->max_version = R_TLS_VERSION_TLS_1_3;
    ret->min_rsa_bits = R_TLS_MIN_RSA_BITS_DEFAULT;
    ret->key_records = R_TLS13_KEY_RECORDS_MAX;
    ret->key_failures = R_TLS13_KEY_FAILURES_MAX;
    ret->dtls_srtp_profile = R_SRTP_CS_NONE;
  }

  return ret;
}

static RTLSError
r_tls_client_change_state (RTLSClient * client, RTLSClientState state)
{
  if (state > client->state) {
    R_LOG_DEBUG ("%p - state change %u -> %u", client, client->state, state);
    client->state = state;
    if (state >= R_TLS_CLIENT_CLOSED) {
      r_dtls_rtx_cancel (&client->rtx, client->loop);
      client->ku_pending = FALSE;     /* nothing follows it */
    }
    return R_TLS_ERROR_OK;
  }

  return R_TLS_ERROR_WRONG_STATE;
}

RTLSError
r_tls_client_set_cert (RTLSClient * client, RCryptoCert * cert, RCryptoKey * privkey)
{
  if (R_UNLIKELY (client == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (cert == NULL || privkey == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (client->state != R_TLS_CLIENT_INITIAL)) return R_TLS_ERROR_WRONG_STATE;

  if (client->cert != NULL)
    r_crypto_cert_unref (client->cert);
  if (client->privkey != NULL)
    r_crypto_key_unref (client->privkey);
  client->cert = r_crypto_cert_ref (cert);
  client->privkey = r_crypto_key_ref (privkey);

  return R_TLS_ERROR_OK;
}

RTLSError
r_tls_client_set_server_name (RTLSClient * client, const rchar * host)
{
  if (R_UNLIKELY (client == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (client->state != R_TLS_CLIENT_INITIAL)) return R_TLS_ERROR_WRONG_STATE;
  /* The name is copied verbatim into one ClientHello record; a DNS host name is
   * at most 255 bytes (RFC 1035). Reject anything longer rather than risk the
   * record buffer / overflow the 16-bit extension length fields. */
  if (R_UNLIKELY (host != NULL && r_strlen (host) > 255)) return R_TLS_ERROR_INVAL;

  r_free (client->server_name);
  client->server_name = (host != NULL) ? r_strdup (host) : NULL;

  return R_TLS_ERROR_OK;
}

RTLSError
r_tls_client_set_alpn_protocols (RTLSClient * client,
    const rchar * const * protocols, rsize count)
{
  rchar ** copy;
  rsize i, size = 0;

  if (R_UNLIKELY (client == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (client->state != R_TLS_CLIENT_INITIAL)) return R_TLS_ERROR_WRONG_STATE;
  if (R_UNLIKELY (protocols == NULL && count > 0)) return R_TLS_ERROR_INVAL;
  /* ALPN protocol names are opaque<1..255> (RFC 7301). */
  for (i = 0; i < count; i++) {
    rsize len = (protocols[i] != NULL) ? r_strlen (protocols[i]) : 0;
    if (len == 0 || len > 255 || (size += 1 + len) > R_TLS_CLIENT_HELLO_ALPN_MAX)
      return R_TLS_ERROR_INVAL;
  }

  /* Replace any previously configured list. */
  if (client->alpn_protocols != NULL) {
    for (i = 0; i < client->alpn_count; i++)
      r_free (client->alpn_protocols[i]);
    r_free (client->alpn_protocols);
    client->alpn_protocols = NULL;
    client->alpn_count = 0;
    client->alpn_size = 0;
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
  client->alpn_protocols = copy;
  client->alpn_count = count;
  client->alpn_size = size;

  return R_TLS_ERROR_OK;
}

RTLSError
r_tls_client_set_version_range (RTLSClient * client,
    RTLSVersion min, RTLSVersion max)
{
  RTLSError err;

  if (R_UNLIKELY (client == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (client->state != R_TLS_CLIENT_INITIAL)) return R_TLS_ERROR_WRONG_STATE;
  if (R_UNLIKELY ((err = r_tls_version_range_check (&min, &max)) != R_TLS_ERROR_OK))
    return err;

  client->min_version = min;
  client->max_version = max;
  client->version_range_set = TRUE;
  return R_TLS_ERROR_OK;
}

RTLSError
r_tls_client_set_min_rsa_bits (RTLSClient * client, ruint bits)
{
  if (R_UNLIKELY (client == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (client->state != R_TLS_CLIENT_INITIAL)) return R_TLS_ERROR_WRONG_STATE;
  if (R_UNLIKELY (bits < R_TLS_MIN_RSA_BITS_LOWEST)) return R_TLS_ERROR_INVAL;

  client->min_rsa_bits = bits;
  return R_TLS_ERROR_OK;
}

RTLSError
r_tls_client_set_key_limits (RTLSClient * client, ruint64 records, ruint64 failures)
{
  if (R_UNLIKELY (client == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (client->state != R_TLS_CLIENT_INITIAL)) return R_TLS_ERROR_WRONG_STATE;
  if (R_UNLIKELY (records < R_TLS13_KEY_LIMIT_LOWEST || records > R_TLS13_KEY_RECORDS_MAX ||
        failures < R_TLS13_KEY_LIMIT_LOWEST || failures > R_TLS13_KEY_FAILURES_MAX))
    return R_TLS_ERROR_INVAL;

  client->key_records = records;
  client->key_failures = failures;
  return R_TLS_ERROR_OK;
}

RTLSError
r_tls_client_set_record_size_limit (RTLSClient * client, ruint16 limit)
{
  if (R_UNLIKELY (client == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (client->state != R_TLS_CLIENT_INITIAL)) return R_TLS_ERROR_WRONG_STATE;
  if (R_UNLIKELY (limit != 0 && (limit < 64 || limit > R_TLS_MAX_PLAINTEXT)))
    return R_TLS_ERROR_INVAL;

  client->record_size_limit = limit;
  return R_TLS_ERROR_OK;
}

RTLSError
r_tls_client_set_connection_id (RTLSClient * client, const ruint8 * cid, ruint8 len)
{
  if (R_UNLIKELY (client == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (client->state != R_TLS_CLIENT_INITIAL)) return R_TLS_ERROR_WRONG_STATE;
  if (R_UNLIKELY (len > R_DTLS13_CID_MAX || (len > 0 && cid == NULL)))
    return R_TLS_ERROR_INVAL;

  /* Request that the server tag records it sends us with @cid (RFC 9146). This
   * also opts the connection in to Connection IDs (a zero-length CID still
   * advertises the extension). */
  if (len > 0)
    r_memcpy (client->cid_rx, cid, len);
  client->cid_rxlen = len;
  client->cid_offered = TRUE;
  return R_TLS_ERROR_OK;
}

RTLSError
r_tls_client_set_dtls_handshake_fragment (RTLSClient * client, ruint16 size)
{
  if (R_UNLIKELY (client == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (client->state != R_TLS_CLIENT_INITIAL)) return R_TLS_ERROR_WRONG_STATE;

  client->dtls_hs_frag = size;
  return R_TLS_ERROR_OK;
}

RTLSError
r_tls_client_request_ocsp (RTLSClient * client, rboolean request)
{
  if (R_UNLIKELY (client == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (client->state != R_TLS_CLIENT_INITIAL)) return R_TLS_ERROR_WRONG_STATE;

  client->request_ocsp = request;
  return R_TLS_ERROR_OK;
}

RTLSError
r_tls_client_set_post_handshake_auth (RTLSClient * client, rboolean enable)
{
  if (R_UNLIKELY (client == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (client->state != R_TLS_CLIENT_INITIAL)) return R_TLS_ERROR_WRONG_STATE;

  client->post_handshake_auth = enable;
  return R_TLS_ERROR_OK;
}

RTLSError
r_tls_client_set_half_close (RTLSClient * client, rboolean half_close)
{
  if (R_UNLIKELY (client == NULL)) return R_TLS_ERROR_INVAL;

  client->half_close = half_close;
  return R_TLS_ERROR_OK;
}

const ruint8 *
r_tls_client_get_ocsp_response (const RTLSClient * client, rsize * len)
{
  if (R_UNLIKELY (client == NULL)) {
    if (len != NULL) *len = 0;
    return NULL;
  }
  if (len != NULL)
    *len = client->ocsp_len;
  return client->ocsp_response;
}

RTLSError
r_tls_client_request_sct (RTLSClient * client, rboolean request)
{
  if (R_UNLIKELY (client == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (client->state != R_TLS_CLIENT_INITIAL)) return R_TLS_ERROR_WRONG_STATE;

  client->request_sct = request;
  return R_TLS_ERROR_OK;
}

const ruint8 *
r_tls_client_get_sct_list (const RTLSClient * client, rsize * len)
{
  if (R_UNLIKELY (client == NULL)) {
    if (len != NULL) *len = 0;
    return NULL;
  }
  if (len != NULL)
    *len = client->sct_len;
  return client->sct_list;
}

RTLSError
r_tls_client_set_random (RTLSClient * client,
    const ruint8 clirandom[R_TLS_HELLO_RANDOM_BYTES])
{
  if (R_UNLIKELY (client == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (clirandom == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (client->state != R_TLS_CLIENT_INITIAL))
    return R_TLS_ERROR_WRONG_STATE;

  r_memcpy (client->clirandom, clirandom, R_TLS_HELLO_RANDOM_BYTES);
  client->clirandompinned = TRUE;

  return R_TLS_ERROR_OK;
}

static RBuffer *
r_tls_client_alloc_buffer (RTLSClient * client)
{
  (void) client;
  return r_buffer_new_alloc (NULL, 4096, NULL);
}

static RBuffer *
r_tls_client_alloc_hello (RTLSClient * client)
{
  return r_buffer_new_alloc (NULL, R_TLS_CLIENT_HELLO_BASE_MAX + client->alpn_size +
      (client->resume != NULL ? client->resume->ticketlen : 0) + client->cookielen, NULL);
}

static RBuffer *
r_tls_client_cipher_encrypt (RTLSClient * client, RBuffer * buf)
{
  RBuffer * ret;

  if (r_crypto_cipher_is_aead (client->client.cipher)) {
    if (r_tls_version_is_dtls (client->version))
      ret = r_dtls_encrypt_buffer_aead (buf, client->client.cipher, client->client.fixediv);
    else
      ret = r_tls_encrypt_buffer_aead (buf, client->client.seqno,
          client->client.cipher, client->client.fixediv);
  } else {
    ruint8 * iv = r_alloca (client->client.cipher->info->ivsize);
    if (!r_prng_fill (client->prng, iv, client->client.cipher->info->ivsize))
      return NULL;
    if (r_tls_version_is_dtls (client->version)) {
      ret = r_dtls_encrypt_buffer (buf,
          client->client.cipher, iv, client->client.hmac, client->encrypt_then_mac);
    } else {
      ret = r_tls_encrypt_buffer (buf, client->client.seqno,
          client->client.cipher, iv, client->client.hmac, client->encrypt_then_mac);
    }
  }

  return ret;
}

static RTLSError
r_tls_client_send_record_one (RTLSClient * client, RBuffer * buf)
{
  RTLSError ret;
  RBuffer * encbuf;

  if (r_dtls_rtx_capture_record (&client->rtx, buf))
    return R_TLS_ERROR_OK;
  if ((encbuf = client->encrypt (client, buf)) != NULL) {
    if (r_queue_push (&client->qsend, encbuf) != NULL) {
      client->client.seqno++;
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
r_tls_client_record_max (const RTLSClient * client)
{
  if (client->peer_record_size_limit == 0)
    return R_TLS_MAX_PLAINTEXT;
  return MIN ((rsize) client->peer_record_size_limit - (client->tls13 ? 1 : 0), R_TLS_MAX_PLAINTEXT);
}

/* Send a complete plaintext record. In 1.2 one over the server's record_size_limit is
 * split: that isn't for unprotected records, but there are servers that hold them to
 * it. A DTLS handshake message is split for the path too. */
static RTLSError
r_tls_client_send_record (RTLSClient * client, RBuffer * buf)
{
  rsize cap = client->tls13 ? R_TLS_MAX_PLAINTEXT : r_tls_client_record_max (client);
  rboolean dtls = r_tls_version_is_dtls (client->version);
  RTLSError ret;
  RBuffer * rec;
  rsize off = 0;

  while ((ret = r_tls_record_split (buf, dtls, cap, client->dtls_hs_frag,
          client->client.seqno, &off, &rec)) == R_TLS_ERROR_OK && rec != NULL) {
    ret = r_tls_client_send_record_one (client, rec);
    r_buffer_unref (rec);
    if (ret != R_TLS_ERROR_OK)
      break;
  }
  return ret;
}

static RTLSError r_tls_client_protect_record13_with (RTLSClient * client,
    RTLS13RecordKeys * keys, RTLSContentType ct, const ruint8 * plain, rsize plainlen);
static rboolean r_tls_client_send_out (RTLSClient * client);
static void r_tls_client_send_ack13 (RTLSClient * client);

/* Send a record of our flight again, under the keys that it had. */
static RTLSError
r_tls_client_resend_record (RTLSClient * client, RDtlsFlightRec * fr)
{
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RTLS13RecordKeys * keys;
  RBuffer * buf, * encbuf;
  RTLSError ret;

  if (fr->epoch == 0 || !client->dtls13) {
    rboolean current = fr->epoch == client->client.epoch;
    ruint64 * seqno = current ? &client->client.seqno : &client->client.seqno0;

    if ((buf = r_dtls_record_renumber (fr->rec, *seqno)) == NULL)
      return R_TLS_ERROR_OOM;
    if (current) {
      encbuf = client->encrypt (client, buf);
      r_buffer_unref (buf);
      if (encbuf == NULL)
        return R_TLS_ERROR_ENCRYPTION_FAILED;
      buf = encbuf;
    }
    if (r_queue_push (&client->qsend, buf) == NULL) {
      r_buffer_unref (buf);
      return R_TLS_ERROR_QUEUE_FULL;
    }
    r_dtls_rtx_sent (fr, (*seqno)++);
    return R_TLS_ERROR_OK;
  }

  keys = fr->epoch == client->rk_write.epoch ? &client->rk_write : &client->rk_write_prev;
  if (R_UNLIKELY (keys->cipher == NULL || keys->epoch != fr->epoch))
    return R_TLS_ERROR_WRONG_STATE;
  if (!r_buffer_map (fr->rec, &info, R_MEM_MAP_READ))
    return R_TLS_ERROR_OOM;
  r_dtls_rtx_sent (fr, keys->seq);
  ret = r_tls_client_protect_record13_with (client, keys, R_TLS_CONTENT_TYPE_HANDSHAKE,
      info.data, info.size);
  r_buffer_unmap (fr->rec, &info);
  return ret;
}

static void
r_tls_client_resend_lost (RTLSClient * client)
{
  RDtlsFlightRec * fr;
  rsize i = 0;

  /* One that can't be sent is as good as lost on the way. */
  while ((fr = r_dtls_rtx_next_lost (&client->rtx, &i)) != NULL)
    r_tls_client_resend_record (client, fr);
}

/* A session goes on without what is given up on after the handshake, but it can't get new keys.
 * So send that again when the server is heard from after all, or when it is in the way. */
static void
r_tls_client_revive_flight (RTLSClient * client)
{
  if (r_dtls_rtx_revive (&client->rtx))
    r_tls_client_resend_lost (client);
}

/* Send the flight again and wait twice as long for the answer (RFC 6347 4.2.4.1, RFC 9147
 * 5.8.2). Give up after R_DTLS_RTX_TRIES times. */
static void
r_tls_client_retransmit (RTLSClient * client)
{
  if (r_dtls_rtx_more (&client->rtx)) {
    r_tls_client_resend_lost (client);
    r_tls_client_send_out (client);
    return;
  }

  if (!r_dtls_rtx_retry (&client->rtx)) {
    if (client->state == R_TLS_CLIENT_APPDATA &&
        (client->served || !r_dtls_rtx_has_before (&client->rtx, R_DTLS13_EPOCH_APPLICATION)))
      return;
    client->timed_out = TRUE;
    r_tls_client_change_state (client, R_TLS_CLIENT_ERROR);
    if (client->cb.error != NULL)
      client->cb.error (client->userdata, R_TLS_ALERT_TYPE_INTERNAL_ERROR, client);
    return;
  }

  /* None of the requests for a cookie may have been from the server, which can still ask for
   * its own. That has an end, as each of them starts the wait for the server over. */
  if (client->hello_requests > 0 && client->hello_rounds++ < R_DTLS_RTX_TRIES)
    client->hello_requests = 0;

  r_dtls_rtx_back_off (&client->rtx, client->dtls13, &client->dtls_hs_frag);
  r_tls_client_resend_lost (client);
  /* The server has stopped halfway, so say what has come of its flight. */
  if (r_ptr_array_size (&client->rtx.flight) == 0 && client->rk_write.epoch > 1)
    r_tls_client_send_ack13 (client);
  r_tls_client_send_out (client);
}

static void
r_tls_client_rtx_fire (rpointer data, REvLoop * loop)
{
  RTLSClient * client = data;
  (void) loop;

  client->rtx.timer = NULL;                 /* one-shot: it has fired */
  r_tls_client_ref (client);     /* a callback may drop the last one */
  r_tls_client_retransmit (client);
  r_tls_client_unref (client);
}

/* DTLS recovers from a record that is lost, but in TLS nothing that follows it can be read. So
 * the session is over if one is refused: FALSE when the caller has to say that. */
static rboolean
r_tls_client_send_out (RTLSClient * client)
{
  RBuffer * buf;
  rboolean ret = TRUE;

  r_tls_client_ref (client);     /* a callback may drop the last one */
  while ((buf = r_queue_pop (&client->qsend)) != NULL) {
    rboolean sent = client->cb.out (client->userdata, buf, client);
    r_buffer_unref (buf);
    if (R_UNLIKELY (!sent) && !r_tls_version_is_dtls (client->version)) {
      r_queue_clear (&client->qsend, r_buffer_unref);
      if (client->state < R_TLS_CLIENT_CLOSED) {
        r_tls_client_change_state (client, R_TLS_CLIENT_ERROR);
        ret = FALSE;
      }
    }
  }
  r_dtls_rtx_arm (&client->rtx, client->loop, client->dtls13 && client->state < R_TLS_CLIENT_APPDATA,
      r_tls_client_rtx_fire, client);
  r_tls_client_unref (client);
  return ret;
}

static RTLSError r_tls_client_protect_record13 (RTLSClient * client,
    RTLSContentType ct, const ruint8 * plain, rsize plainlen);
static rboolean r_tls_client_install_keys13 (RTLSClient * client,
    RTLS13RecordKeys * rk, const ruint8 * secret, ruint64 epoch);
static void r_tls_client_hs_fold (RTLSClient * client,
    const ruint8 * msg, rsize len);
static rboolean r_tls_client_setup_early_keys13 (RTLSClient * client);
static RTLSError r_tls_client_send_early_data13 (RTLSClient * client);

/* Build an alert record and queue it for sending; the caller flushes. */
static RTLSError
r_tls_client_emit_alert (RTLSClient * client, RTLSAlertLevel level,
    RTLSAlertType alert)
{
  RBuffer * buf;
  RTLSError ret = R_TLS_ERROR_OOM;
  RTLSVersion ver = (client->version != 0) ? client->version : client->recordver;

  if (client->self_closed)     /* a close_notify is the last that we send */
    return R_TLS_ERROR_WRONG_STATE;

  /* Once 1.3 write keys are installed, alerts are AEAD-protected as
   * application_data (RFC 8446 5); only the pre-key handshake alerts are
   * plaintext. */
  if (client->tls13 && client->rk_write.cipher != NULL) {
    ruint8 body[2] = { (ruint8) level, (ruint8) alert };
    return r_tls_client_protect_record13 (client, R_TLS_CONTENT_TYPE_ALERT,
        body, sizeof (body));
  }

  if ((buf = r_tls_client_alloc_buffer (client)) != NULL) {
    RMemMapInfo info = R_MEM_MAP_INFO_INIT;

    if (r_buffer_map (buf, &info, R_MEM_MAP_WRITE)) {
      rsize sz = 0;

      if (r_tls_version_is_dtls (ver))
        ret = r_dtls_write_alert (info.data, info.size, &sz, r_tls_record_version (ver),
            client->client.epoch, client->client.seqno, level, alert);
      else
        ret = r_tls_write_alert (info.data, info.size, &sz, r_tls_record_version (ver), level, alert);
      r_buffer_unmap (buf, &info);

      if (ret == R_TLS_ERROR_OK) {
        r_buffer_set_size (buf, sz);
        ret = r_tls_client_send_record (client, buf);
      }
    }
    r_buffer_unref (buf);
  }

  return ret;
}

static void
r_tls_client_send_alert (RTLSClient * client, RTLSAlertType alert)
{
  RTLSError err;

  /* A fatal alert or a close_notify ends the session, so what we can't read after it
   * doesn't get another. */
  if (client->state >= R_TLS_CLIENT_CLOSED)
    return;

  R_LOG_WARNING ("Sending alert: 0x%.2x in state (%d)", alert, client->state);

  err = r_tls_client_emit_alert (client, R_TLS_ALERT_LEVEL_FATAL, alert);
  /* The peer can answer from within out, and the session is over by then. */
  r_tls_client_change_state (client, R_TLS_CLIENT_ERROR);
  if (err == R_TLS_ERROR_OK)
    r_tls_client_send_out (client);

  if (client->cb.error != NULL)
    client->cb.error (client->userdata, alert, client);
}

/* ClientHello offers these extensions unconditionally (the server echoes the
 * ones it honours); use_srtp is offered for DTLS only. */
static ruint16
r_tls_client_write_hs_ext_renegotiation (ruint8 * ptr)
{
  r_store_be16 (&ptr[0], (ruint16)R_TLS_EXT_TYPE_RENEGOTIATION_INFO);
  r_store_be16 (&ptr[2], 1);
  ptr[4] = 0;
  return 5;
}

static ruint16
r_tls_client_write_hs_ext_extended_ms (ruint8 * ptr)
{
  r_store_be16 (&ptr[0], (ruint16)R_TLS_EXT_TYPE_EXTENDED_MASTER_SECRET);
  r_store_be16 (&ptr[2], 0);
  return 4;
}

static ruint16
r_tls_client_write_hs_ext_encrypt_then_mac (ruint8 * ptr)
{
  r_store_be16 (&ptr[0], (ruint16)R_TLS_EXT_TYPE_ENCRYPT_THEN_MAC);
  r_store_be16 (&ptr[2], 0);
  return 4;
}

/* Offered in this order, less those that the crypto backend can't do. The first
 * also gets the key_share of a 1.3 ClientHello, so it is the one that every 1.3
 * server has (RFC 8446 9.1). */
static const RTLSSupportedGroup r_tls_client_groups[R_TLS_CLIENT_MAX_GROUPS] = {
  R_TLS_SUPPORTED_GROUP_SECP256R1, R_TLS_SUPPORTED_GROUP_X25519,
  R_TLS_SUPPORTED_GROUP_SECP384R1, R_TLS_SUPPORTED_GROUP_SECP521R1,
  R_TLS_SUPPORTED_GROUP_X448,
  /* The finite-field groups rank below the EC groups (a 1.3-only preference:
   * only a peer selecting ffdhe drives the finite-field key_share path). */
  R_TLS_SUPPORTED_GROUP_FFDHE2048, R_TLS_SUPPORTED_GROUP_FFDHE3072,
  R_TLS_SUPPORTED_GROUP_FFDHE4096, R_TLS_SUPPORTED_GROUP_FFDHE6144,
  R_TLS_SUPPORTED_GROUP_FFDHE8192,
};

static ruint16
r_tls_client_write_hs_ext_supported_groups (const RTLSClient * client, ruint8 * ptr)
{
  ruint16 listlen = (ruint16) (client->offered_ngroups * sizeof (ruint16));
  rsize i;

  if (client->offered_ngroups == 0)
    return 0;
  r_store_be16 (&ptr[0], (ruint16)R_TLS_EXT_TYPE_SUPPORTED_GROUPS);
  r_store_be16 (&ptr[2], (ruint16)(sizeof (ruint16) + listlen));  /* list length + groups */
  r_store_be16 (&ptr[4], listlen);                                /* named-group list length */
  for (i = 0; i < client->offered_ngroups; i++)
    r_store_be16 (&ptr[6 + i * sizeof (ruint16)], (ruint16) client->offered_groups[i]);
  return (ruint16) (6 + listlen);
}

static ruint16
r_tls_client_write_hs_ext_ec_point_formats (ruint8 * ptr)
{
  r_store_be16 (&ptr[0], (ruint16)R_TLS_EXT_TYPE_EC_POINT_FORMATS);
  r_store_be16 (&ptr[2], 2);
  ptr[4] = 1;                                         /* format list length */
  ptr[5] = R_TLS_EC_POINT_FORMAT_UNCOMPRESSED;
  return 6;
}

static ruint16
r_tls_client_write_hs_ext_signature_algorithms (const RTLSClient * client, ruint8 * ptr)
{
  ruint16 listlen = (ruint16) (client->offered_nschemes * sizeof (ruint16));
  rsize i;

  r_store_be16 (&ptr[0], (ruint16)R_TLS_EXT_TYPE_SIGNATURE_ALGORITHMS);
  r_store_be16 (&ptr[2], (ruint16)(sizeof (ruint16) + listlen));
  r_store_be16 (&ptr[4], listlen);
  for (i = 0; i < client->offered_nschemes; i++)
    r_store_be16 (&ptr[6 + i * sizeof (ruint16)], (ruint16) client->offered_schemes[i]);
  return (ruint16) (6 + listlen);
}

/* server_name (SNI, RFC 6066): a ServerNameList with one host_name entry.
 * Offered only when a name was set via r_tls_client_set_server_name. */
static ruint16
r_tls_client_write_hs_ext_server_name (ruint8 * ptr, const rchar * name)
{
  rsize namelen = r_strlen (name);
  r_store_be16 (&ptr[0], (ruint16)R_TLS_EXT_TYPE_SERVER_NAME);
  r_store_be16 (&ptr[2], (ruint16)(5 + namelen));    /* extension_data length */
  r_store_be16 (&ptr[4], (ruint16)(3 + namelen));    /* ServerNameList length */
  ptr[6] = 0;                                         /* NameType: host_name */
  r_store_be16 (&ptr[7], (ruint16)namelen);          /* HostName length */
  r_memcpy (&ptr[9], name, namelen);
  return (ruint16)(9 + namelen);
}

/* application_layer_protocol_negotiation (ALPN, RFC 7301): a ProtocolNameList
 * of the offered protocols. Offered only when configured via
 * r_tls_client_set_alpn_protocols. */
static ruint16
r_tls_client_write_hs_ext_alpn (const RTLSClient * client, ruint8 * ptr)
{
  ruint16 listlen = 0;
  rsize off, i;

  /* ProtocolNameList: { uint8 name_len, name }* */
  for (i = 0; i < client->alpn_count; i++)
    listlen += (ruint16) (1 + r_strlen (client->alpn_protocols[i]));

  r_store_be16 (&ptr[0], (ruint16)R_TLS_EXT_TYPE_APPLICATION_LAYER_PROTOCOL_NEGOTIATION);
  r_store_be16 (&ptr[2], (ruint16)(sizeof (ruint16) + listlen)); /* extension_data length */
  r_store_be16 (&ptr[4], listlen);                              /* ProtocolNameList length */
  off = 6;
  for (i = 0; i < client->alpn_count; i++) {
    ruint8 nlen = (ruint8) r_strlen (client->alpn_protocols[i]);
    ptr[off++] = nlen;
    r_memcpy (&ptr[off], client->alpn_protocols[i], nlen);
    off += nlen;
  }
  return (ruint16) off;
}

/* Match the server's ALPN response, a ProtocolNameList with just the selected
 * protocol, against our offered list. The pointer is kept inside our owned list
 * so the getter stays valid. */
static RTLSError
r_tls_client_apply_alpn (RTLSClient * client, const RTLSHelloExt * ext)
{
  const ruint8 * name;
  ruint8 nlen;
  rsize i;

  if (ext->len < sizeof (ruint16) + 2 || r_load_be16 (ext->data) != ext->len - sizeof (ruint16) ||
      (nlen = ext->data[sizeof (ruint16)]) == 0 || nlen != ext->len - sizeof (ruint16) - 1)
    return R_TLS_ERROR_CORRUPT_RECORD;
  name = ext->data + sizeof (ruint16) + 1;

  for (i = 0; i < client->alpn_count; i++) {
    if (r_strlen (client->alpn_protocols[i]) == nlen &&
        r_memcmp (client->alpn_protocols[i], name, nlen) == 0) {
      client->alpn_selected = client->alpn_protocols[i];
      client->alpn_selected_len = nlen;
      return R_TLS_ERROR_OK;
    }
  }

  return R_TLS_ERROR_ILLEGAL_PARAMETER;
}

static ruint16
r_tls_client_write_hs_ext_use_srtp (ruint8 * ptr)
{
  r_store_be16 (&ptr[0], (ruint16)R_TLS_EXT_TYPE_USE_SRTP);
  r_store_be16 (&ptr[2], 5);
  r_store_be16 (&ptr[4], 1 * sizeof (ruint16));
  r_store_be16 (&ptr[6], (ruint16)R_SRTP_CS_AES_128_CM_HMAC_SHA1_80);
  ptr[8] = 0;                  /* empty MKI */
  return 9;
}

static rboolean
r_tls_client_default_cipher_suites (rpointer ctx, RTLSVersion ver,
    RTLSCipherSuite * cs, rsize * count)
{
  const RTLSCipherSuite preferred[] = { R_TLS_DEFAULT_CIPHER_SUITES };

  (void) ctx; (void) ver;

  *count = MIN (*count, R_N_ELEMENTS (preferred));
  r_memcpy (cs, preferred, *count * sizeof (RTLSCipherSuite));

  return TRUE;
}

/* ClientHello supported_versions offering 1.3 first, then 1.2 when it is
 * within the configured range, so a 1.3-capable server picks 1.3 while a
 * 1.2-only server can still match the hybrid offer. */
static ruint16
r_tls_client_write_hs_ext_supported_versions13 (ruint8 * ptr, rboolean dtls,
    rboolean include12)
{
  ruint8 n = include12 ? 2 : 1;
  r_store_be16 (&ptr[0], (ruint16)R_TLS_EXT_TYPE_SUPPORTED_VERSIONS);
  r_store_be16 (&ptr[2], sizeof (ruint8) + n * sizeof (ruint16));
  ptr[4] = n * sizeof (ruint16);                      /* ProtocolVersion list length */
  r_store_be16 (&ptr[5], (ruint16)(dtls ? R_TLS_VERSION_DTLS_1_3 : R_TLS_VERSION_TLS_1_3));
  if (include12)
    r_store_be16 (&ptr[7], (ruint16)(dtls ? R_TLS_VERSION_DTLS_1_2 : R_TLS_VERSION_TLS_1_2));
  return 5 + n * sizeof (ruint16);
}

/* ClientHello connection_id: the CID the server should tag records to us with
 * (RFC 9146 3); an empty CID still opts the connection in. */
static ruint16
r_tls_client_write_hs_ext_connection_id (RTLSClient * client, ruint8 * ptr)
{
  r_store_be16 (&ptr[0], (ruint16)R_TLS_EXT_TYPE_CONNECTION_ID);
  r_store_be16 (&ptr[2], (ruint16) (1 + client->cid_rxlen));
  ptr[4] = client->cid_rxlen;
  r_memcpy (&ptr[5], client->cid_rx, client->cid_rxlen);
  return (ruint16) (5 + client->cid_rxlen);
}

/* ClientHello key_share with a single KeyShareEntry for the offered group.
 * The value is an EC point or, for an ffdhe group, the (larger) DH public
 * value. */
static ruint16
r_tls_client_write_hs_ext_key_share13 (RTLSClient * client, ruint8 * ptr)
{
  ruint8 value[R_TLS_KE_VALUE_MAX];
  rsize plen = 0;
  ruint16 entrylen;

  if (!r_tls_ke_pub_write (client->ecdhe_key, client->ks_group,
        value, sizeof (value), &plen))
    return 0;
  entrylen = (ruint16) (2 * sizeof (ruint16) + plen);     /* group + klen + key */
  r_store_be16 (&ptr[0], (ruint16)R_TLS_EXT_TYPE_KEY_SHARE);
  r_store_be16 (&ptr[2], (ruint16) (sizeof (ruint16) + entrylen));
  r_store_be16 (&ptr[4], entrylen);                       /* client_shares length */
  r_store_be16 (&ptr[6], (ruint16)client->ks_group);
  r_store_be16 (&ptr[8], (ruint16) plen);
  r_memcpy (&ptr[10], value, plen);
  return (ruint16) (10 + plen);
}

/* ClientHello cookie echo: returns the HelloRetryRequest's cookie verbatim. */
static ruint16
r_tls_client_write_hs_ext_cookie (RTLSClient * client, ruint8 * ptr)
{
  r_store_be16 (&ptr[0], (ruint16)R_TLS_EXT_TYPE_COOKIE);
  r_store_be16 (&ptr[2], (ruint16) (sizeof (ruint16) + client->cookielen));
  r_store_be16 (&ptr[4], client->cookielen);
  r_memcpy (&ptr[6], client->cookie, client->cookielen);
  return (ruint16) (6 + client->cookielen);
}

/* psk_key_exchange_modes offering psk_dhe_ke (RFC 8446 4.2.9). */
static ruint16
r_tls_client_write_hs_ext_psk_key_exchange_modes (ruint8 * ptr)
{
  r_store_be16 (&ptr[0], (ruint16)R_TLS_EXT_TYPE_PSK_KEY_EXCHANGE_MODES);
  r_store_be16 (&ptr[2], 2);
  ptr[4] = 1;                                     /* ke_modes<1..255> length */
  ptr[5] = (ruint8) R_TLS_PSK_KE_MODE_PSK_DHE_KE;
  return 6;
}

/* Empty early_data extension: signals a 0-RTT offer in the ClientHello
 * (RFC 8446 4.2.10). */
static ruint16
r_tls_client_write_hs_ext_early_data (ruint8 * ptr)
{
  r_store_be16 (&ptr[0], (ruint16)R_TLS_EXT_TYPE_EARLY_DATA);
  r_store_be16 (&ptr[2], 0);
  return 4;
}

/* record_size_limit: the max plaintext we will receive, to which 1.3 counts the
 * content type (RFC 8449). */
static ruint16
r_tls_client_write_hs_ext_record_size_limit (ruint8 * ptr, ruint16 limit)
{
  r_store_be16 (&ptr[0], (ruint16)R_TLS_EXT_TYPE_RECORD_SIZE_LIMIT);
  r_store_be16 (&ptr[2], sizeof (ruint16));
  r_store_be16 (&ptr[4], limit);
  return 6;
}

/* status_request: request an OCSP staple (RFC 6066). CertificateStatusRequest
 * with status_type=ocsp and empty responder_id_list / request_extensions. */
static ruint16
r_tls_client_write_hs_ext_status_request (ruint8 * ptr)
{
  r_store_be16 (&ptr[0], (ruint16)R_TLS_EXT_TYPE_STATUS_REQUEST);
  r_store_be16 (&ptr[2], 5);       /* status_type(1) + 2 empty <0..2^16-1> lists */
  ptr[4] = 1;                      /* status_type = ocsp */
  r_store_be16 (&ptr[5], 0);       /* responder_id_list<0>: empty */
  r_store_be16 (&ptr[7], 0);       /* request_extensions<0>: empty */
  return 9;
}

/* signed_certificate_timestamp: request SCTs (RFC 6962). Empty in a
 * ClientHello. */
static ruint16
r_tls_client_write_hs_ext_sct (ruint8 * ptr)
{
  r_store_be16 (&ptr[0], (ruint16)R_TLS_EXT_TYPE_SIGNED_CERTIFICATE_TIMESTAMP);
  r_store_be16 (&ptr[2], 0);
  return 4;
}

/* post_handshake_auth: offer to answer a post-handshake CertificateRequest
 * (RFC 8446 4.6.2). Empty; TLS 1.3 only. */
static ruint16
r_tls_client_write_hs_ext_post_handshake_auth (ruint8 * ptr)
{
  r_store_be16 (&ptr[0], (ruint16)R_TLS_EXT_TYPE_POST_HANDSHAKE_AUTH);
  r_store_be16 (&ptr[2], 0);
  return 4;
}

/* The extensions of the 1.3 messages that answer a ClientHello (RFC 8446 4.2). */
static const ruint16 r_tls_client_hrr_exts[] = {
  R_TLS_EXT_TYPE_SUPPORTED_VERSIONS, R_TLS_EXT_TYPE_KEY_SHARE, R_TLS_EXT_TYPE_COOKIE
};
static const ruint16 r_tls_client_server_hello13_exts[] = {
  R_TLS_EXT_TYPE_SUPPORTED_VERSIONS, R_TLS_EXT_TYPE_KEY_SHARE, R_TLS_EXT_TYPE_PRE_SHARED_KEY,
  R_TLS_EXT_TYPE_CONNECTION_ID
};
static const ruint16 r_tls_client_ee_exts[] = {
  R_TLS_EXT_TYPE_SERVER_NAME, R_TLS_EXT_TYPE_SUPPORTED_GROUPS, R_TLS_EXT_TYPE_USE_SRTP,
  R_TLS_EXT_TYPE_APPLICATION_LAYER_PROTOCOL_NEGOTIATION, R_TLS_EXT_TYPE_RECORD_SIZE_LIMIT,
  R_TLS_EXT_TYPE_EARLY_DATA
};
static const ruint16 r_tls_client_cert13_exts[] = {
  R_TLS_EXT_TYPE_STATUS_REQUEST, R_TLS_EXT_TYPE_SIGNED_CERTIFICATE_TIMESTAMP
};

static rboolean
r_tls_client_has_ext (const ruint16 * types, rsize count, ruint16 type)
{
  rsize i;

  for (i = 0; i < count && types[i] != type; i++);
  return i < count;
}

/* The server can only answer extensions that the ClientHello has, except for a cookie. In
 * 1.3, which has the @count of @types, each has its place too. */
static RTLSError
r_tls_client_check_exts (const RTLSClient * client, const RTLSHelloMsg * msg,
    const ruint16 * types, rsize count)
{
  RTLSHelloExt ext;
  RTLSError r;

  for (r = r_tls_hello_msg_extension_first (msg, &ext); r == R_TLS_ERROR_OK;
      r = r_tls_hello_msg_extension_next (msg, &ext)) {
    rboolean fits = types == NULL || r_tls_client_has_ext (types, count, ext.type);

    if (!r_tls_client_has_ext (client->offered_exts, client->offered_nexts, ext.type) &&
        (ext.type != R_TLS_EXT_TYPE_COOKIE || !fits))
      return R_TLS_ERROR_UNSUPPORTED_EXTENSION;
    if (!fits)
      return R_TLS_ERROR_ILLEGAL_PARAMETER;
  }

  return R_TLS_ERROR_OK;
}

/* A supported_versions in a hello of the server can only be for 1.3 (RFC 8446 4.2.1). */
static RTLSError
r_tls_client_check_version13 (const RTLSClient * client, const RTLSHelloExt * sv)
{
  if (sv->len != sizeof (ruint16))
    return R_TLS_ERROR_CORRUPT_RECORD;
  return r_tls_hello_ext_selected_version (sv) == (r_tls_version_is_dtls (client->version) ?
      R_TLS_VERSION_DTLS_1_3 : R_TLS_VERSION_TLS_1_3) ? R_TLS_ERROR_OK : R_TLS_ERROR_ILLEGAL_PARAMETER;
}

/* Our legacy_session_id is empty and the only compression is none, so that is what a 1.3
 * server has to answer (RFC 8446 4.1.3). */
static RTLSError
r_tls_client_check_fields13 (const RTLSHelloMsg * hello)
{
  return hello->sidlen == 0 && hello->compression[0] == R_TLS_COMPRESSION_NULL ?
      R_TLS_ERROR_OK : R_TLS_ERROR_ILLEGAL_PARAMETER;
}

/* Each certificate in the message can have an answer. */
static RTLSError
r_tls_client_check_certificate13_exts (const RTLSClient * client, const RTLSParser * parser)
{
  RTLSCertificate entry = R_TLS_CERTIFICATE_INIT;
  RTLSHelloMsg msg;
  RTLSError err;

  while ((err = r_tls_parser_parse_certificate13_next (parser, &entry)) == R_TLS_ERROR_OK) {
    msg.ext = entry.ext;
    msg.extlen = entry.extlen;
    if ((err = r_tls_client_check_exts (client, &msg, r_tls_client_cert13_exts,
            R_N_ELEMENTS (r_tls_client_cert13_exts))) != R_TLS_ERROR_OK)
      return err;
  }
  return err == R_TLS_ERROR_EOB ? R_TLS_ERROR_OK : err;
}

/* The server's answer to use_srtp has to be the one profile that is offered,
 * and without an MKI as none is offered (RFC 5764 4.1.1 and 4.1.3). */
static RTLSError
r_tls_client_apply_use_srtp (RTLSClient * client, const RTLSHelloExt * ext)
{
  if (ext->len != 5 || r_load_be16 (ext->data) != sizeof (ruint16) ||
      r_tls_hello_ext_use_srtp_profile (ext, 0) != R_SRTP_CS_AES_128_CM_HMAC_SHA1_80 ||
      r_tls_hello_ext_use_srtp_mki_size (ext) != 0)
    return R_TLS_ERROR_ILLEGAL_PARAMETER;
  client->dtls_srtp_profile = R_SRTP_CS_AES_128_CM_HMAC_SHA1_80;
  return R_TLS_ERROR_OK;
}

/* The server's limit caps the plaintext that is sent (RFC 8449). */
static RTLSError
r_tls_client_apply_record_size_limit (RTLSClient * client, const RTLSHelloExt * ext)
{
  if (R_UNLIKELY (ext->len != sizeof (ruint16)))
    return R_TLS_ERROR_CORRUPT_RECORD;
  if (R_UNLIKELY (r_load_be16 (ext->data) < 64))
    return R_TLS_ERROR_ILLEGAL_PARAMETER;

  client->peer_record_size_limit = r_load_be16 (ext->data);
  return R_TLS_ERROR_OK;
}

static void
r_tls_client_take_ocsp_response (RTLSClient * client, const ruint8 * data, rsize size)
{
  r_free (client->ocsp_response);
  client->ocsp_response = r_memdup (data, size);
  client->ocsp_len = (client->ocsp_response != NULL) ? size : 0;
}

static RTLSError
r_tls_client_apply_sct (RTLSClient * client, const RTLSHelloExt * ext)
{
  if (ext->len <= sizeof (ruint16) || r_load_be16 (ext->data) != ext->len - sizeof (ruint16))
    return R_TLS_ERROR_CORRUPT_RECORD;

  r_free (client->sct_list);
  client->sct_list = r_memdup (ext->data, ext->len);
  client->sct_len = (client->sct_list != NULL) ? ext->len : 0;
  return R_TLS_ERROR_OK;
}

/* Extract the per-entry extensions carried in a leaf CertificateEntry
 * (RFC 8446 4.4.2.1): a stapled OCSP response (status_request,
 * CertificateStatus{ status_type=ocsp(1); OCSPResponse }) and/or Signed
 * Certificate Timestamps (signed_certificate_timestamp, RFC 6962). */
static RTLSError
r_tls_client_apply_cert_exts (RTLSClient * client, const RTLSCertificate * leaf)
{
  RTLSHelloMsg msg;
  RTLSHelloExt ext;
  RTLSError r;

  msg.ext = leaf->ext;
  msg.extlen = leaf->extlen;
  for (r = r_tls_hello_msg_extension_first (&msg, &ext); r == R_TLS_ERROR_OK;
      r = r_tls_hello_msg_extension_next (&msg, &ext)) {
    if (ext.type == R_TLS_EXT_TYPE_STATUS_REQUEST) {
      rsize rlen;

      if (ext.len <= 4 || ext.data[0] != 1 /* ocsp */)
        return R_TLS_ERROR_CORRUPT_RECORD;
      rlen = ((rsize) ext.data[1] << 16) | ((rsize) ext.data[2] << 8) | ext.data[3];
      if (rlen != (rsize) ext.len - 4)
        return R_TLS_ERROR_CORRUPT_RECORD;
      r_tls_client_take_ocsp_response (client, ext.data + 4, rlen);
    } else if (ext.type == R_TLS_EXT_TYPE_SIGNED_CERTIFICATE_TIMESTAMP) {
      if ((r = r_tls_client_apply_sct (client, &ext)) != R_TLS_ERROR_OK)
        return r;
    }
  }

  return R_TLS_ERROR_OK;
}

/* pre_shared_key offer with a single identity and a zeroed binder placeholder
 * (RFC 8446 4.2.11). Returns bytes written and, via @binder_off, the offset of
 * the binder value within @ptr so the caller can patch it after computing it
 * over the truncated ClientHello. */
static ruint16
r_tls_client_write_hs_ext_pre_shared_key (RTLSClient * client, ruint8 * ptr,
    ruint8 binderlen, rsize * binder_off)
{
  RTLSClientSession * s = client->resume;
  ruint16 idlen = (ruint16) s->ticketlen;
  ruint16 idslen = (ruint16) (sizeof (ruint16) + idlen + sizeof (ruint32));
  ruint16 bslen = (ruint16) (1 + binderlen);
  ruint32 age;
  rsize n = 0;

  /* obfuscated_ticket_age = elapsed_ms + ticket_age_add (RFC 8446 4.2.11.1). */
  age = (ruint32) ((r_tls_client_now (client) - s->obtained) / R_MSECOND) + s->age_add;

  r_store_be16 (&ptr[n], (ruint16)R_TLS_EXT_TYPE_PRE_SHARED_KEY); n += 2;
  r_store_be16 (&ptr[n], (ruint16) (sizeof (ruint16) + idslen +
        sizeof (ruint16) + bslen)); n += 2;
  r_store_be16 (&ptr[n], idslen); n += 2;         /* identities<7..> length */
  r_store_be16 (&ptr[n], idlen); n += 2;
  r_memcpy (&ptr[n], s->ticket, idlen); n += idlen;
  r_store_be32 (&ptr[n], age); n += 4;
  r_store_be16 (&ptr[n], bslen); n += 2;          /* binders<33..> length */
  ptr[n++] = binderlen;
  *binder_off = n;
  r_memset (&ptr[n], 0, binderlen); n += binderlen;
  return (ruint16) n;
}

/* Compute the pre_shared_key binder over the truncated ClientHello
 * [@chstart, @binders) with the resumption PSK's binder key (RFC 8446
 * 4.2.11.2), after the transcript so far if this is a retry. */
static rboolean
r_tls_client_psk_binder (RTLSClient * client, const ruint8 * chstart,
    const ruint8 * binders, ruint8 * out)
{
  RTLSClientSession * s = client->resume;
  RTLS13Schedule sched;
  ruint8 bhash[R_TLS13_SECRET_MAX], bk[R_TLS13_SECRET_MAX], finkey[R_TLS13_SECRET_MAX];
  rboolean ok;

  if (!r_dtls13_binder_hash (s->hash, r_tls_version_is_dtls (client->version),
        client->hrr_received ? client->hshash : NULL, chstart, binders, bhash))
    return FALSE;

  ok = r_tls13_schedule_init_full (&sched, s->hash, client->version,
          s->psk, s->psklen) &&
       r_tls13_binder_key (&sched, bk) &&
       r_tls13_finished_key_full (s->hash, client->version, bk, finkey) &&
       r_tls13_verify_data (s->hash, finkey, bhash, out);
  r_memclear_secure (&sched, sizeof (sched));
  return ok;
}

/* Choose the groups, signatures and cipher suites for the ClientHello, from those that
 * the crypto backend can do. One that answers a HelloRetryRequest or a HelloVerifyRequest
 * offers the same ones (RFC 8446 4.1.2, RFC 6347 4.2.1). */
static RTLSError
r_tls_client_choose_offer (RTLSClient * client, rboolean v13)
{
  RTLSCipherSuite want[R_N_ELEMENTS (client->offered_cs)];
  rsize n, i;

  client->offered_ngroups = client->offered_ncs = 0;
  for (i = 0; i < R_N_ELEMENTS (r_tls_client_groups); i++) {
    if (r_tls_ke_group_supported (r_tls_client_groups[i]))
      client->offered_groups[client->offered_ngroups++] = r_tls_client_groups[i];
  }
  client->offered_nschemes = r_tls_sign_schemes (FALSE, client->offered_schemes);

  if (v13) {
    /* The 1.3 AEAD suites, honouring an application preference that names any. */
    static const RTLSCipherSuite preferred[] = {
      R_TLS_CS_AES_128_GCM_SHA256, R_TLS_CS_AES_256_GCM_SHA384,
      R_TLS_CS_CHACHA20_POLY1305_SHA256
    };
    rboolean named = FALSE;

    n = R_N_ELEMENTS (want);
    if (client->cb.preferred_cipher_suites == NULL ||
        !client->cb.preferred_cipher_suites (client->userdata, client->version, want, &n))
      n = 0;
    for (i = 0; i < n && !named; i++)
      named = r_tls13_cipher_suite_is_known (want[i]);
    if (!named) {
      n = R_N_ELEMENTS (preferred);
      r_memcpy (want, preferred, sizeof (preferred));
    }
    for (i = 0; i < n; i++) {
      if (r_tls13_cipher_suite_is_supported (want[i]))
        client->offered_cs[client->offered_ncs++] = want[i];
    }
    if (client->offered_ncs == 0 || client->offered_ngroups == 0)
      return R_TLS_ERROR_HANDSHAKE_FAILURE;
  }

  /* When 1.2 is within range, a 1.3 ClientHello also offers the 1.2 suites so a
   * server may negotiate 1.2 from it (RFC 8446 hybrid); a 1.3 server ignores
   * them. */
  if (!v13 || client->min_version <= R_TLS_VERSION_TLS_1_2) {
    RTLSVersion version = r_tls_record_version (client->version);
    rsize max = R_N_ELEMENTS (client->offered_cs) - client->offered_ncs;

    n = max;
    if (client->cb.preferred_cipher_suites == NULL ||
        !client->cb.preferred_cipher_suites (client->userdata, version, want, &n)) {
      n = max;
      r_tls_client_default_cipher_suites (client->userdata, version, want, &n);
    }
    for (i = 0; i < n; i++) {
      /* The signalling values are no suites, but stay. */
      if ((r_tls_cipher_suite_is_supported (want[i]) &&
           !r_tls13_cipher_suite_is_known (want[i])) ||
          want[i] == R_TLS_CS_EMPTY_RENEGOTIATION_INFO_SCSV ||
          want[i] == R_TLS_CS_FALLBACK_SCSV)
        client->offered_cs[client->offered_ncs++] = want[i];
    }
  }

  return client->offered_ncs > 0 ? R_TLS_ERROR_OK : R_TLS_ERROR_HANDSHAKE_FAILURE;
}

/* What a server picks must be what the ClientHello offered. */
static rboolean
r_tls_client_offers_cipher_suite (const RTLSClient * client, RTLSCipherSuite cs)
{
  rsize i;

  for (i = 0; i < client->offered_ncs; i++) {
    if (client->offered_cs[i] == cs)
      return TRUE;
  }
  return FALSE;
}

static rboolean
r_tls_client_offers_group (const RTLSClient * client, RTLSSupportedGroup group)
{
  rsize i;

  for (i = 0; i < client->offered_ngroups; i++) {
    if (client->offered_groups[i] == group)
      return TRUE;
  }
  return FALSE;
}

/* Make a fresh (EC)DHE / ffdhe key_share for @group. */
static RTLSError
r_tls_client_choose_key_share (RTLSClient * client, RTLSSupportedGroup group)
{
  client->ks_group = group;
  if (!r_tls_ecdhe_group_to_curve (group, &client->ecdhe_curve))
    client->ecdhe_curve = R_ECURVE_ID_NONE;   /* ffdhe: no curve */
  if (client->ecdhe_key != NULL)
    r_crypto_key_unref (client->ecdhe_key);
  return (client->ecdhe_key = r_tls_ke_keygen (group, client->prng)) != NULL ?
      R_TLS_ERROR_OK : R_TLS_ERROR_HANDSHAKE_FAILURE;
}

static RTLSError
r_tls_client_send_hello (RTLSClient * client, rboolean retry)
{
  RBuffer * buf;
  RTLSError ret;
  RMemMapInfo info;
  rboolean dtls = r_tls_version_is_dtls (client->version);
  /* A 1.3-capable offer: TLS 1.3 over a stream or DTLS 1.3 over datagrams. */
  rboolean v13 = (client->version == R_TLS_VERSION_TLS_1_3 ||
      client->version == R_TLS_VERSION_DTLS_1_3);
  /* Offer 0-RTT when a resumption session that permits early data is set and
   * the application queued a payload that fits the ticket's max_early_data_size
   * (never on a retry); an oversized payload is sent as 1-RTT instead. */
  rboolean offer_early = v13 && !retry && client->resume != NULL &&
      client->resume->max_early_data > 0 && client->early_data != NULL &&
      r_buffer_get_size (client->early_data) <= client->resume->max_early_data;
  /* 1.3 keeps the legacy_version fields at the 1.2 value; the real version is
   * carried in the supported_versions extension (0x0303 for TLS, 0xfefd DTLS). */
  RTLSVersion wire = r_tls_record_version (client->version);

  R_LOG_DEBUG ("%p - client hello", client);

  if (!client->clirandompinned) {
    if ((ret = r_tls_generate_hello_random (client->clirandom, client->prng)) != R_TLS_ERROR_OK)
      return ret;
    client->clirandompinned = TRUE;
  }

  /* On a retry the group and its ephemeral were selected for the
   * HelloRetryRequest; keep them. */
  if (!retry && !client->hello_verified) {
    if ((ret = r_tls_client_choose_offer (client, v13)) != R_TLS_ERROR_OK)
      return ret;
    if (v13 && (ret = r_tls_client_choose_key_share (client,
            client->offered_groups[0])) != R_TLS_ERROR_OK)
      return ret;
  }

  if ((buf = r_tls_client_alloc_hello (client)) == NULL)
    return R_TLS_ERROR_OOM;

  if (r_buffer_map (buf, &info, R_MEM_MAP_WRITE)) {
    ruint8 * ptr, * psk_binder_ptr = NULL;
    rsize hssize, size = 0;
    ruint16 extsize, off;
    ruint8 hdrsize, psk_binderlen = 0;

    if (dtls) {
      ret = r_dtls_write_handshake (info.data, info.size, &hssize,
          wire, R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO, 0,
          client->client.epoch, client->client.seqno, client->client.msgseq, 0, 0);
      hdrsize = R_DTLS_RECORD_HDR_SIZE;
    } else {
      ret = r_tls_write_handshake (info.data, info.size, &hssize,
          wire, R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO, 0);
      hdrsize = R_TLS_RECORD_HDR_SIZE;
    }
    ptr = info.data + hssize;
    if (ret == R_TLS_ERROR_OK)
      ret = r_tls_write_hs_client_hello (ptr, info.size - hssize, &size,
          wire, client->clirandom, NULL, 0,
          client->cookie, client->hello_verified ? (ruint8) client->cookielen : 0,
          client->offered_cs, (ruint16)client->offered_ncs, client->comp);
    ptr += size;

    extsize = 0;
    if (v13) {
      rboolean include12 = client->min_version <= R_TLS_VERSION_TLS_1_2;
      /* When 1.2 is within range, the 1.2-compatible extensions go first so the
       * same ClientHello completes a 1.2 handshake if the server negotiates it
       * (the 1.3 signature_algorithms is a superset, so it serves both). */
      if (include12) {
        extsize += r_tls_client_write_hs_ext_renegotiation (ptr + 2 + extsize);
        extsize += r_tls_client_write_hs_ext_extended_ms (ptr + 2 + extsize);
        extsize += r_tls_client_write_hs_ext_encrypt_then_mac (ptr + 2 + extsize);
      }
      extsize += r_tls_client_write_hs_ext_supported_groups (client, ptr + 2 + extsize);
      if (include12)
        extsize += r_tls_client_write_hs_ext_ec_point_formats (ptr + 2 + extsize);
      extsize += r_tls_client_write_hs_ext_signature_algorithms (client, ptr + 2 + extsize);
      extsize += r_tls_client_write_hs_ext_supported_versions13 (ptr + 2 + extsize, dtls, include12);
      if (dtls && client->cid_offered)
        extsize += r_tls_client_write_hs_ext_connection_id (client, ptr + 2 + extsize);
      if (dtls)
        extsize += r_tls_client_write_hs_ext_use_srtp (ptr + 2 + extsize);
      extsize += r_tls_client_write_hs_ext_key_share13 (client, ptr + 2 + extsize);
      if (retry && client->cookielen > 0)
        extsize += r_tls_client_write_hs_ext_cookie (client, ptr + 2 + extsize);
      if (client->server_name != NULL)
        extsize += r_tls_client_write_hs_ext_server_name (ptr + 2 + extsize, client->server_name);
      if (client->alpn_count > 0)
        extsize += r_tls_client_write_hs_ext_alpn (client, ptr + 2 + extsize);
      if (client->record_size_limit != 0)
        extsize += r_tls_client_write_hs_ext_record_size_limit (
            ptr + 2 + extsize, client->record_size_limit);
      if (client->request_ocsp)
        extsize += r_tls_client_write_hs_ext_status_request (ptr + 2 + extsize);
      if (client->request_sct)
        extsize += r_tls_client_write_hs_ext_sct (ptr + 2 + extsize);
      if (client->post_handshake_auth)
        extsize += r_tls_client_write_hs_ext_post_handshake_auth (ptr + 2 + extsize);
      /* Advertise (EC)DHE resumption support so the server issues tickets. */
      extsize += r_tls_client_write_hs_ext_psk_key_exchange_modes (ptr + 2 + extsize);
      /* early_data (0-RTT) sits before pre_shared_key, which stays last. */
      if (offer_early)
        extsize += r_tls_client_write_hs_ext_early_data (ptr + 2 + extsize);
      /* pre_shared_key MUST be the last extension. A retry leaves it out if its
       * hash is not that of the suite which the server chose. */
      client->psk13_offered = client->resume != NULL &&
          (!retry || client->resume->hash == client->cs13_hash);
      if (client->psk13_offered) {
        ruint8 * pskptr = ptr + 2 + extsize;
        rsize boff;
        psk_binderlen = (ruint8) r_msg_digest_type_size (client->resume->hash);
        extsize += r_tls_client_write_hs_ext_pre_shared_key (client, pskptr,
            psk_binderlen, &boff);
        psk_binder_ptr = pskptr + boff;
      }
    } else {
      extsize += r_tls_client_write_hs_ext_renegotiation (ptr + 2 + extsize);
      extsize += r_tls_client_write_hs_ext_extended_ms (ptr + 2 + extsize);
      extsize += r_tls_client_write_hs_ext_encrypt_then_mac (ptr + 2 + extsize);
      extsize += r_tls_client_write_hs_ext_supported_groups (client, ptr + 2 + extsize);
      extsize += r_tls_client_write_hs_ext_ec_point_formats (ptr + 2 + extsize);
      extsize += r_tls_client_write_hs_ext_signature_algorithms (client, ptr + 2 + extsize);
      if (client->server_name != NULL)
        extsize += r_tls_client_write_hs_ext_server_name (ptr + 2 + extsize, client->server_name);
      if (client->alpn_count > 0)
        extsize += r_tls_client_write_hs_ext_alpn (client, ptr + 2 + extsize);
      if (client->record_size_limit != 0)
        extsize += r_tls_client_write_hs_ext_record_size_limit (
            ptr + 2 + extsize, client->record_size_limit);
      if (client->request_ocsp)
        extsize += r_tls_client_write_hs_ext_status_request (ptr + 2 + extsize);
      if (client->request_sct)
        extsize += r_tls_client_write_hs_ext_sct (ptr + 2 + extsize);
      if (dtls)
        extsize += r_tls_client_write_hs_ext_use_srtp (ptr + 2 + extsize);
    }
    client->offered_nexts = 0;
    for (off = 0; off < extsize && client->offered_nexts < R_N_ELEMENTS (client->offered_exts);
        off += (ruint16) (R_TLS_HELLO_EXT_HDR_SIZE + r_load_be16 (ptr + 2 + off + 2)))
      client->offered_exts[client->offered_nexts++] = r_load_be16 (ptr + 2 + off);
    r_store_be16 (ptr, extsize);
    ptr += extsize + 2;

    size = RPOINTER_TO_SIZE (ptr) - RPOINTER_TO_SIZE (info.data);
    if (ret == R_TLS_ERROR_OK) {
      if (dtls)
        ret = r_dtls_update_handshake_len (info.data, info.size,
            (ruint16)(size - hssize), 0, (ruint32)(size - hssize));
      else
        ret = r_tls_update_handshake_len (info.data, info.size, (ruint16)(size - hssize));

      /* Now that the header length covers the full ClientHello, compute the
       * binder over the message truncated before the binders list and patch it
       * in, so the folded transcript carries the real binder. */
      if (ret == R_TLS_ERROR_OK && psk_binder_ptr != NULL) {
        ruint8 binder[R_TLS13_SECRET_MAX];
        if (!r_tls_client_psk_binder (client, info.data + hdrsize,
              psk_binder_ptr - 3, binder))
          ret = R_TLS_ERROR_HANDSHAKE_FAILURE;
        else
          r_memcpy (psk_binder_ptr, binder, psk_binderlen);
      }

      if (ret == R_TLS_ERROR_OK) {
        if (retry) {
          /* The retry ClientHello is folded straight into the live transcript
           * (which already holds message_hash(CH1) || HelloRetryRequest). */
          r_tls_client_hs_fold (client, info.data + hdrsize, size - hdrsize);
        } else {
          /* Buffer the first ClientHello; it is folded once the ServerHello
           * picks the suite (hence the hash). */
          client->clienthellolen = size - hdrsize;
          if ((client->clienthello = r_memdup (info.data + hdrsize, client->clienthellolen)) == NULL)
            ret = R_TLS_ERROR_OOM;
        }
      }

      /* Install the client early-traffic key (bound to the ClientHello just
       * buffered) so the 0-RTT records can go out right behind the hello. */
      if (ret == R_TLS_ERROR_OK && offer_early) {
        if (r_tls_client_setup_early_keys13 (client))
          client->early13_sent = TRUE;
        else
          ret = R_TLS_ERROR_HANDSHAKE_FAILURE;
      }
    }
    r_buffer_unmap (buf, &info);
    r_buffer_set_size (buf, size);

    if (ret == R_TLS_ERROR_OK)
      ret = r_tls_client_send_record (client, buf);
    /* 0-RTT data follows the ClientHello, encrypted under the early key. */
    if (ret == R_TLS_ERROR_OK && client->early13_sent)
      ret = r_tls_client_send_early_data13 (client);
  } else {
    ret = R_TLS_ERROR_OOM;
  }

  r_buffer_unref (buf);
  return ret;
}

RTLSError
r_tls_client_start (RTLSClient * client, REvLoop * loop, RPrng * prng,
    RTLSVersion version)
{
  if (R_UNLIKELY (client == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (loop == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (client->loop != NULL)) return R_TLS_ERROR_WRONG_STATE;
  if (R_UNLIKELY (version != R_TLS_VERSION_TLS_1_2 &&
        version != R_TLS_VERSION_TLS_1_3 &&
        version != R_TLS_VERSION_DTLS_1_2 &&
        version != R_TLS_VERSION_DTLS_1_3))
    return R_TLS_ERROR_VERSION;

  R_LOG_DEBUG ("%p - start (ver %.4x)", client, version);

  if (prng != NULL) r_prng_ref (prng);
  client->loop = r_ev_loop_ref (loop);
  client->prng = prng;
  client->comp = R_TLS_COMPRESSION_NULL;

  /* Resolve the offered version range. It is the one configured with
   * r_tls_client_set_version_range, or [1.2, version] by default so start(1.3)
   * offers both versions and start(1.2) offers 1.2. */
  if (!client->version_range_set) {
    client->min_version = R_TLS_VERSION_TLS_1_2;
    client->max_version = r_tls_stream_version (version);
  }
  /* version carries the highest offered version now and the negotiated one once
   * the ServerHello lands (a 1.2 fallback pins it down). So does dtls13, as 0-RTT
   * records and the resumption binder ride the first flight. */
  if (!r_tls_version_is_dtls (version))
    client->version = client->max_version;
  else
    client->version = client->max_version == R_TLS_VERSION_TLS_1_3 ? R_TLS_VERSION_DTLS_1_3 : R_TLS_VERSION_DTLS_1_2;
  client->dtls13 = client->rtx.paced = (client->version == R_TLS_VERSION_DTLS_1_3);

  if (client->resume != NULL && (client->resume->version != client->version ||
        r_tls_client_now (client) >= client->resume->expires)) {
    r_tls_client_session_unref (client->resume);
    client->resume = NULL;
  }

  /* The PRF and transcript hash depend on the suite the server selects, which
   * is not known until its ServerHello. The ClientHello is buffered and the
   * transcript started in nego_server_hello. */

  r_tls_client_change_state (client, R_TLS_CLIENT_SERVER_HELLO);

  /* DTLS retransmits its handshake flights until they are answered or acknowledged. */
  client->rtx.capturing = r_tls_version_is_dtls (version);

  if (r_tls_client_send_hello (client, FALSE) != R_TLS_ERROR_OK)
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  client->client.msgseq++;

  return r_tls_client_send_out (client) ? R_TLS_ERROR_OK : R_TLS_ERROR_QUEUE_FULL;
}

/* ---- TLS 1.3 (RFC 8446) 1-RTT handshake ------------------------------- */

static rboolean
r_tls_client_install_keys13 (RTLSClient * client, RTLS13RecordKeys * rk,
    const ruint8 * secret, ruint64 epoch)
{
  /* Retain the outgoing key so records still in flight under the previous epoch keep
   * decrypting after the epoch advances (RFC 9147 6.1), and ours can be sent again. */
  if (client->dtls13 && rk->cipher != NULL) {
    RTLS13RecordKeys * prev = rk == &client->rk_read ? &client->rk_read_prev : &client->rk_write_prev;
    if (prev->cipher != NULL)
      r_crypto_cipher_unref (prev->cipher);
    *prev = *rk;                        /* transfers the cipher reference */
    rk->cipher = NULL;
  }
  if (rk->cipher != NULL) {
    r_crypto_cipher_unref (rk->cipher);
    rk->cipher = NULL;
  }
  if (rk == &client->rk_read)
    client->ku_asked = FALSE;
  /* DTLS 1.3 keys additionally carry the epoch and a sequence-number key. */
  if (client->dtls13)
    return r_dtls13_traffic_keys (client->cs13_hash, secret, client->cs13_cipher,
        epoch, rk);
  return r_tls13_traffic_keys (client->cs13_hash, secret, client->cs13_cipher, rk);
}

/* AEAD-protect @plain[@plainlen] (real content type @ct) under @keys and queue
 * one application_data record. */
static RTLSError
r_tls_client_protect_record13_with (RTLSClient * client, RTLS13RecordKeys * keys,
    RTLSContentType ct, const ruint8 * plain, rsize plainlen)
{
  RBuffer * rec;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  /* Header cap covers the unified header plus an optional connection id. */
  rsize cap = R_TLS_RECORD_HDR_SIZE +
      (client->cid_negotiated ? client->cid_txlen : 0) +
      plainlen + 1 + R_TLS13_AEAD_TAG_SIZE;
  rsize reclen = 0;
  rboolean ok = FALSE;
  RTLSError ret = R_TLS_ERROR_OOM;

  if ((rec = r_buffer_new_alloc (NULL, cap, NULL)) == NULL)
    return R_TLS_ERROR_OOM;
  if (r_buffer_map (rec, &info, R_MEM_MAP_WRITE)) {
    ruint8 * p = info.data;
    if (client->dtls13) {
      /* DTLS 1.3: unified header + AEAD record + masked sequence number. */
      ok = (r_dtls_write_protected_record13 (p, info.size, &reclen,
              keys,
              client->cid_negotiated ? client->cid_tx : NULL,
              client->cid_negotiated ? client->cid_txlen : 0,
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
      if (r_queue_push (&client->qsend, rec) != NULL) {
        keys->seq++;
        rec = NULL;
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
r_tls_client_protect_record13_one (RTLSClient * client, RTLSContentType ct,
    const ruint8 * plain, rsize plainlen)
{
  RTLSError ret;
  RBuffer * buf;
  rboolean keep = client->dtls13 && ct == R_TLS_CONTENT_TYPE_HANDSHAKE && client->rtx.capturing;
  rboolean later = FALSE;

  /* Keep handshake records (not ACKs) for as long as the peer can miss them. One that can't be
   * kept isn't sent either, as the peer waits for good for a message that is lost. */
  if (keep) {
    if ((buf = r_buffer_new_dup (plain, plainlen)) == NULL)
      return R_TLS_ERROR_OOM;
    keep = r_dtls_rtx_capture (&client->rtx, buf, client->rk_write.epoch, client->rk_write.seq, &later);
    r_buffer_unref (buf);
    if (!keep)
      return R_TLS_ERROR_OOM;
    if (later)
      return R_TLS_ERROR_OK;
  }
  if ((ret = r_tls_client_protect_record13_with (client, &client->rk_write, ct, plain, plainlen)) != R_TLS_ERROR_OK && keep)
    r_dtls_rtx_uncapture (&client->rtx);

  return ret;
}

/* Protect @plain[@plainlen] in as many records as it takes. */
static RTLSError
r_tls_client_protect_record13 (RTLSClient * client, RTLSContentType ct,
    const ruint8 * plain, rsize plainlen)
{
  rsize max = r_tls_client_record_max (client);
  rsize off = 0;

  do {
    rsize chunk = plainlen - off;
    RTLSError ret;
    if (chunk > max)
      chunk = max;
    if ((ret = r_tls_client_protect_record13_one (client, ct,
            plain + off, chunk)) != R_TLS_ERROR_OK)
      return ret;
    off += chunk;
  } while (off < plainlen);

  return R_TLS_ERROR_OK;
}

/* Derive the client early-traffic secret (bound to the just-built ClientHello)
 * from the resumption PSK and install it as the write key, so 0-RTT data and
 * the later EndOfEarlyData go out under it. The suite is the ticket's -- 0-RTT
 * commits to it before the ServerHello confirms it. */
static rboolean
r_tls_client_setup_early_keys13 (RTLSClient * client)
{
  RTLSClientSession * s = client->resume;
  const RTLSCipherSuiteInfo * info = r_tls_cipher_suite_get_info (s->suite);
  ruint8 th[R_TLS13_SECRET_MAX];
  rsize hlen = r_msg_digest_type_size (s->hash);
  RMsgDigest * md;
  rboolean ok;

  if (info == NULL || info->cipher == NULL)
    return FALSE;
  if ((md = r_msg_digest_new (s->hash)) == NULL)
    return FALSE;
  /* The early secret is bound to Transcript-Hash(ClientHello); DTLS excludes the
   * handshake header's message_seq / fragment fields (RFC 9147 5.2), matching how
   * the server folds it, so both derive the same early-traffic key. */
  r_dtls13_hs_fold (md, client->dtls13, client->clienthello, client->clienthellolen);
  ok = r_msg_digest_get_data (md, th, hlen, NULL);
  r_msg_digest_free (md);
  if (!ok)
    return FALSE;

  client->cs13_hash = s->hash;
  client->cs13_cipher = info->cipher;
  return r_tls13_schedule_init_full (&client->sched13, s->hash, client->version,
          s->psk, s->psklen) &&
      r_tls13_schedule_early (&client->sched13, th) &&
      r_tls_client_install_keys13 (client, &client->rk_write, client->sched13.cet,
          R_DTLS13_EPOCH_EARLY);
}

/* Encrypt and queue the queued 0-RTT payload under the early write key. */
static RTLSError
r_tls_client_send_early_data13 (RTLSClient * client)
{
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RTLSError ret = R_TLS_ERROR_OK;

  if (client->early_data == NULL)
    return R_TLS_ERROR_OK;
  if (!r_buffer_map (client->early_data, &info, R_MEM_MAP_READ))
    return R_TLS_ERROR_OOM;
  if (info.size > 0)
    ret = r_tls_client_protect_record13 (client,
        R_TLS_CONTENT_TYPE_APPLICATION_DATA, info.data, info.size);
  r_buffer_unmap (client->early_data, &info);
  return ret;
}

/* Fold a handshake message -- in its on-the-wire form -- into the
 * transcript. DTLS 1.3 excludes the handshake header's message_seq /
 * fragment_offset / fragment_length fields (RFC 9147 5.2), so for DTLS only the
 * TLS-shaped header (type + 24-bit length, the first four bytes, common to both
 * layouts) and the body are hashed; for TLS the message is folded as-is. This is
 * used for both sent and received messages so the two transcripts match. */
static void
r_tls_client_hs_fold (RTLSClient * client, const ruint8 * msg, rsize len)
{
  r_dtls13_hs_fold (client->hshash, client->dtls13, msg, len);
  r_tls_hs_messages_add (&client->hsmsgs, msg, len);
}

/* Frame, transcript-fold and send a handshake message under the write key. For
 * DTLS the wire message carries the DTLS handshake header (RFC 9147 5.2); the
 * transcript fold drops its DTLS-specific fields. */
static RTLSError
r_tls_client_send_hs13 (RTLSClient * client, RTLSHandshakeType type,
    const ruint8 * body, rsize bodylen)
{
  rsize hdrlen = client->dtls13 ? R_DTLS_HS_HDR_SIZE : R_TLS_HS_HDR_SIZE;
  rsize msglen = hdrlen + bodylen, cap = r_tls_client_record_max (client) - hdrlen;
  ruint16 mseq = client->client.msgseq;
  ruint8 * msg;
  RTLSError ret;

  if ((msg = r_malloc (msglen)) == NULL)
    return R_TLS_ERROR_OOM;
  if (client->dtls13) {
    /* Single unfragmented fragment (may be re-split below). */
    r_dtls13_write_hs_hdr (msg, (ruint8) type, (ruint32) bodylen, mseq, 0,
        (ruint32) bodylen);
    client->client.msgseq++;
  } else {
    msg[0] = (ruint8) type;
    msg[1] = (ruint8) ((bodylen >> 16) & 0xff);
    msg[2] = (ruint8) ((bodylen >>  8) & 0xff);
    msg[3] = (ruint8) ((bodylen      ) & 0xff);
  }
  if (bodylen > 0)
    r_memcpy (msg + hdrlen, body, bodylen);

  /* Transcript folds the whole message once, regardless of fragmentation. */
  r_tls_client_hs_fold (client, msg, msglen);

  if (client->dtls_hs_frag > 0)
    cap = MIN (cap, client->dtls_hs_frag);
  if (client->dtls13 && bodylen > cap) {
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
      ret = r_tls_client_protect_record13 (client, R_TLS_CONTENT_TYPE_HANDSHAKE,
          frag, R_DTLS_HS_HDR_SIZE + flen);
    }
    r_free (frag);
  } else {
    ret = r_tls_client_protect_record13 (client, R_TLS_CONTENT_TYPE_HANDSHAKE,
        msg, msglen);
  }

  r_free (msg);
  return ret;
}

/* Detect and validate a TLS 1.3 ServerHello. Returns R_TLS_ERROR_NOT_NEEDED
 * when the ServerHello does not select 1.3 (the caller then runs the <=1.2
 * path). On success it starts the transcript and stores the negotiated suite,
 * group and server key_share; the handshake secrets are derived once the
 * ServerHello has been folded (see r_tls_client_setup_keys13). */
static RTLSError
r_tls_client_nego_server_hello13 (RTLSClient * client, const RTLSHelloMsg * hello)
{
  RTLSHelloExt ext, sv = R_TLS_HELLO_EXT_INIT, ks = R_TLS_HELLO_EXT_INIT;
  RTLSHelloExt psk = R_TLS_HELLO_EXT_INIT, cid = R_TLS_HELLO_EXT_INIT;
  RTLSKeyShareEntry entry = R_TLS_KEY_SHARE_ENTRY_INIT;
  rboolean have_sv = FALSE, have_ks = FALSE, have_psk = FALSE, have_cid = FALSE;
  RTLSCipherSuite cs;
  RTLSError r;

  for (r = r_tls_hello_msg_extension_first (hello, &ext); r == R_TLS_ERROR_OK;
      r = r_tls_hello_msg_extension_next (hello, &ext)) {
    if (ext.type == R_TLS_EXT_TYPE_SUPPORTED_VERSIONS) { sv = ext; have_sv = TRUE; }
    else if (ext.type == R_TLS_EXT_TYPE_KEY_SHARE) { ks = ext; have_ks = TRUE; }
    else if (ext.type == R_TLS_EXT_TYPE_PRE_SHARED_KEY) { psk = ext; have_psk = TRUE; }
    else if (ext.type == R_TLS_EXT_TYPE_CONNECTION_ID) { cid = ext; have_cid = TRUE; }
  }
  /* The server confirms 1.3 in supported_versions: TLS 1.3 over a stream, or
   * DTLS 1.3 (0xfefc) when we offered DTLS. */
  if (!have_sv)
    return R_TLS_ERROR_NOT_NEEDED;
  if ((r = r_tls_client_check_version13 (client, &sv)) != R_TLS_ERROR_OK)
    return r;
  if ((r = r_tls_client_check_fields13 (hello)) != R_TLS_ERROR_OK ||
      (r = r_tls_client_check_exts (client, hello, r_tls_client_server_hello13_exts,
          R_N_ELEMENTS (r_tls_client_server_hello13_exts))) != R_TLS_ERROR_OK)
    return r;

  if (have_cid) {
    /* The server agreed to Connection IDs and told us the CID to tag records
     * to it with (RFC 9146). */
    ruint8 clen = 0;
    const ruint8 * c = r_tls_hello_ext_connection_id (&cid, &clen);
    if (c == NULL)
      return R_TLS_ERROR_CORRUPT_RECORD;
    if (clen > R_DTLS13_CID_MAX)
      return R_TLS_ERROR_ILLEGAL_PARAMETER;
    if (clen > 0)
      r_memcpy (client->cid_tx, c, clen);
    client->cid_txlen = clen;
    client->cid_negotiated = TRUE;
  }

  /* The server accepts resumption by echoing pre_shared_key with the identity
   * it selected; it must be one we offered (we offer a single identity, 0). */
  if (have_psk) {
    if (psk.len != sizeof (ruint16))
      return R_TLS_ERROR_CORRUPT_RECORD;
    if (r_load_be16 (psk.data) != 0)
      return R_TLS_ERROR_ILLEGAL_PARAMETER;
    client->resumed13 = TRUE;
  }

  /* Committed to 1.3. */
  if (hello->cslen != sizeof (ruint16))
    return R_TLS_ERROR_CORRUPT_RECORD;
  cs = (RTLSCipherSuite) r_load_be16 (hello->cs);
  /* After a HelloRetryRequest the ServerHello must keep the suite the HRR
   * committed to (RFC 8446 4.1.4); a changed suite is illegal_parameter. */
  if (client->hrr_received && cs != client->cs13_suite)
    return R_TLS_ERROR_ILLEGAL_PARAMETER;
  if (!r_tls13_cipher_suite_is_known (cs) || !r_tls_client_offers_cipher_suite (client, cs))
    return R_TLS_ERROR_ILLEGAL_PARAMETER;
  /* The 1.3 suites carry a table entry (key_exchange NULL, the AEAD cipher and
   * the HKDF/transcript hash); record it as the negotiated suite so the public
   * accessors report it, and take the cipher and hash from it. */
  if ((client->csinfo = r_tls_cipher_suite_get_info (cs)) == NULL ||
      client->csinfo->cipher == NULL)
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  client->cs13_suite = cs;
  client->cs13_cipher = client->csinfo->cipher;
  client->cs13_hash = client->csinfo->prf;
  /* The ticket is for suites with its hash, and always with (EC)DHE (RFC 8446 4.2.11). */
  if (client->resumed13 && (client->cs13_hash != client->resume->hash || !have_ks))
    return R_TLS_ERROR_ILLEGAL_PARAMETER;

  /* The server key_share must be on the group we offered. */
  if (!have_ks)
    return R_TLS_ERROR_MISSING_EXTENSION;
  if (r_tls_hello_ext_key_share_server (&ks, &entry) != R_TLS_ERROR_OK ||
      entry.len != ks.len - 2 * sizeof (ruint16))
    return R_TLS_ERROR_CORRUPT_RECORD;
  if (entry.group != client->ks_group)
    return R_TLS_ERROR_ILLEGAL_PARAMETER;
  if ((client->ecdhe_server_pub =
          r_tls_ke_pub_read (entry.group, entry.key, entry.len)) == NULL)
    return R_TLS_ERROR_HANDSHAKE_FAILURE;

  r_memcpy (client->servrandom, hello->random, R_TLS_HELLO_RANDOM_BYTES);

  /* Start the transcript on the suite hash and fold the buffered ClientHello;
   * the caller folds the ServerHello right after this returns. After a
   * HelloRetryRequest the transcript (message_hash(CH1) || HRR || CH2) is
   * already established, so leave it. */
  if (!client->hrr_received) {
    if (R_UNLIKELY (client->hshash != NULL || client->clienthello == NULL))
      return R_TLS_ERROR_WRONG_STATE;
    if ((client->hshash = r_msg_digest_new (client->cs13_hash)) == NULL)
      return R_TLS_ERROR_HANDSHAKE_FAILURE;
    r_tls_client_hs_fold (client, client->clienthello, client->clienthellolen);
    r_free (client->clienthello);
    client->clienthello = NULL;
    client->clienthellolen = 0;
  }

  client->flight13_step = 0;
  client->tls13 = TRUE;
  r_dtls_rtx_progress (&client->rtx, client->loop);
  return R_TLS_ERROR_OK;
}

/* After the ServerHello is folded into the transcript, derive the handshake
 * secrets and install the handshake-traffic keys. */
static RTLSError
r_tls_client_setup_keys13 (RTLSClient * client)
{
  ruint8 ecdhe[R_TLS_KE_SECRET_MAX], th[R_TLS13_SECRET_MAX];
  rsize ecdhelen = 0, hlen = r_msg_digest_type_size (client->cs13_hash);

  if (!r_msg_digest_get_data (client->hshash, th, hlen, NULL))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  if (!r_tls_ke_compute (client->ecdhe_key, client->ecdhe_server_pub,
        ecdhe, sizeof (ecdhe), &ecdhelen))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  /* On an accepted resumption the Early Secret comes from the ticket PSK
   * (psk_dhe_ke); otherwise it is the PSK-less zero value. */
  if (!(client->resumed13 ?
          r_tls13_schedule_init_full (&client->sched13, client->cs13_hash,
              client->version, client->resume->psk, client->resume->psklen) :
          r_tls13_schedule_init_full (&client->sched13, client->cs13_hash,
              client->version, NULL, 0)) ||
      !r_tls13_schedule_handshake (&client->sched13, ecdhe, ecdhelen, th)) {
    r_memclear_secure (ecdhe, sizeof (ecdhe));
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  }
  r_memclear_secure (ecdhe, sizeof (ecdhe));

  /* Client reads the server (shs) and writes as the client (chs). While 0-RTT
   * is in flight the write key stays the early-traffic key -- it switches to
   * chs only once we know the server's decision (EncryptedExtensions), so the
   * EndOfEarlyData (on accept) is still protected under the early key. */
  if (!r_tls_client_install_keys13 (client, &client->rk_read, client->sched13.shs,
        R_DTLS13_EPOCH_HANDSHAKE))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  if (!client->early13_sent &&
      !r_tls_client_install_keys13 (client, &client->rk_write, client->sched13.chs,
        R_DTLS13_EPOCH_HANDSHAKE))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  return R_TLS_ERROR_OK;
}

/* Handle a HelloRetryRequest (a ServerHello carrying the HRR-sentinel random):
 * rewrite the transcript to message_hash(CH1) || HRR, regenerate the key_share
 * if the server selected another group for it, and send the second ClientHello. */
static RTLSError
r_tls_client_handle_hrr (RTLSClient * client, const RTLSHelloMsg * hello,
    const RTLSParser * parser)
{
  RTLSHelloExt ext, sv = R_TLS_HELLO_EXT_INIT, ks = R_TLS_HELLO_EXT_INIT,
      ck = R_TLS_HELLO_EXT_INIT;
  rboolean have_sv = FALSE, have_ks = FALSE, have_ck = FALSE;
  RTLSSupportedGroup selected = 0;
  RTLSCipherSuite cs;
  ruint8 mh[4 + R_TLS13_SECRET_MAX];
  rsize mhlen = 0;
  RTLSError r;

  /* Only one HelloRetryRequest is permitted (RFC 8446 4.1.4). */
  if (client->hrr_received)
    return R_TLS_ERROR_WRONG_TYPE;

  for (r = r_tls_hello_msg_extension_first (hello, &ext); r == R_TLS_ERROR_OK;
      r = r_tls_hello_msg_extension_next (hello, &ext)) {
    if (ext.type == R_TLS_EXT_TYPE_SUPPORTED_VERSIONS) { sv = ext; have_sv = TRUE; }
    else if (ext.type == R_TLS_EXT_TYPE_KEY_SHARE) { ks = ext; have_ks = TRUE; }
    else if (ext.type == R_TLS_EXT_TYPE_COOKIE) { ck = ext; have_ck = TRUE; }
  }
  if (!have_sv)
    return R_TLS_ERROR_MISSING_EXTENSION;
  if ((r = r_tls_client_check_version13 (client, &sv)) != R_TLS_ERROR_OK)
    return r;
  if ((r = r_tls_client_check_fields13 (hello)) != R_TLS_ERROR_OK ||
      (r = r_tls_client_check_exts (client, hello, r_tls_client_hrr_exts,
          R_N_ELEMENTS (r_tls_client_hrr_exts))) != R_TLS_ERROR_OK)
    return r;
  /* Without either, the second ClientHello would be the same (RFC 8446 4.1.4). */
  if (!have_ks && !have_ck)
    return R_TLS_ERROR_ILLEGAL_PARAMETER;

  /* The selected group must be one we offered and must differ from the one we
   * already sent a share for, otherwise the server should not have retried
   * (RFC 8446 4.2.8). */
  if (have_ks) {
    if (ks.len != sizeof (ruint16))
      return R_TLS_ERROR_CORRUPT_RECORD;
    selected = r_tls_hello_ext_key_share_group (&ks);
    if (!r_tls_client_offers_group (client, selected) || selected == client->ks_group)
      return R_TLS_ERROR_ILLEGAL_PARAMETER;
  }

  /* Cipher suite from the HelloRetryRequest. */
  if (hello->cslen != sizeof (ruint16))
    return R_TLS_ERROR_CORRUPT_RECORD;
  cs = (RTLSCipherSuite) r_load_be16 (hello->cs);
  if (!r_tls13_cipher_suite_is_known (cs) || !r_tls_client_offers_cipher_suite (client, cs))
    return R_TLS_ERROR_ILLEGAL_PARAMETER;
  if ((client->csinfo = r_tls_cipher_suite_get_info (cs)) == NULL ||
      client->csinfo->cipher == NULL)
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  client->cs13_suite = cs;
  client->cs13_cipher = client->csinfo->cipher;
  client->cs13_hash = client->csinfo->prf;

  /* Stash the cookie to echo in the retry. */
  if (have_ck) {
    ruint16 clen;
    const ruint8 * c = r_tls_hello_ext_cookie (&ck, &clen);
    if (c == NULL || clen == 0 || clen != ck.len - sizeof (ruint16) || clen != r_load_be16 (ck.data))
      return R_TLS_ERROR_CORRUPT_RECORD;
    if (clen > sizeof (client->cookie))
      return R_TLS_ERROR_HANDSHAKE_FAILURE;
    r_memcpy (client->cookie, c, clen);
    client->cookielen = clen;
  }

  /* A server that only wants to see its cookie takes the key_share it has got. */
  if (have_ks && (r = r_tls_client_choose_key_share (client, selected)) != R_TLS_ERROR_OK)
    return r;

  /* Transcript rewrite (RFC 8446 4.4.1): the first ClientHello is replaced by
   * message_hash(CH1), then the HelloRetryRequest is folded. */
  if (R_UNLIKELY (client->hshash != NULL || client->clienthello == NULL))
    return R_TLS_ERROR_WRONG_STATE;
  if ((client->hshash = r_msg_digest_new (client->cs13_hash)) == NULL)
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  /* message_hash(CH1) is over the transcript form of ClientHello1; for DTLS 1.3
   * that is the TLS-shaped message, without the DTLS handshake header fields. */
  {
    const ruint8 * ch1 = client->clienthello;
    rsize ch1len = client->clienthellolen;
    ruint8 * stripped = NULL;
    rboolean ok;

    if (client->dtls13 && ch1len >= R_DTLS_HS_HDR_SIZE) {
      ch1len = R_TLS_HS_HDR_SIZE + (client->clienthellolen - R_DTLS_HS_HDR_SIZE);
      if ((stripped = r_malloc (ch1len)) == NULL)
        return R_TLS_ERROR_OOM;
      r_memcpy (stripped, client->clienthello, R_TLS_HS_HDR_SIZE);
      r_memcpy (stripped + R_TLS_HS_HDR_SIZE,
          client->clienthello + R_DTLS_HS_HDR_SIZE,
          client->clienthellolen - R_DTLS_HS_HDR_SIZE);
      ch1 = stripped;
    }
    ok = r_tls13_message_hash (client->cs13_hash, ch1, ch1len,
        mh, sizeof (mh), &mhlen);
    r_free (stripped);
    if (!ok)
      return R_TLS_ERROR_HANDSHAKE_FAILURE;
  }
  r_msg_digest_update (client->hshash, mh, mhlen);
  r_free (client->clienthello);
  client->clienthello = NULL;
  client->clienthellolen = 0;
  r_tls_client_hs_fold (client, parser->fragment.data, parser->fragment.size);

  /* The early data that was sent is not accepted, and none may follow the second
   * ClientHello (RFC 8446 4.2.10). */
  if (client->early13_sent) {
    client->early13_sent = FALSE;
    r_crypto_cipher_unref (client->rk_write.cipher);
    r_memclear_secure (&client->rk_write, sizeof (client->rk_write));
  }

  client->tls13 = TRUE;
  client->hrr_received = TRUE;
  r_dtls_rtx_progress (&client->rtx, client->loop);

  /* Send the second ClientHello; it folds itself into the live transcript. */
  if ((r = r_tls_client_send_hello (client, TRUE)) != R_TLS_ERROR_OK)
    return r;
  client->client.msgseq++;
  client->hrr_just_sent = TRUE;
  return R_TLS_ERROR_OK;
}

/* Verify the server's CertificateVerify against the peer certificate. */
static RTLSError
r_tls_client_verify_certificate_verify13 (RTLSClient * client,
    RTLSSignatureScheme scheme, const ruint8 * sig, ruint16 sigsize)
{
  ruint8 th[R_TLS13_SECRET_MAX], tbs[R_TLS13_CERT_VERIFY_TBS_MAX];
  rsize hlen = r_msg_digest_type_size (client->cs13_hash), tbslen = 0;
  RCryptoKey * pub;
  RTLSError err;

  /* The signature covers the content over Transcript-Hash(..Certificate). */
  if (!r_msg_digest_get_data (client->hshash, th, hlen, NULL) ||
      !r_tls13_cert_verify_tbs (TRUE, th, hlen, tbs, sizeof (tbs), &tbslen))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;

  if ((pub = r_crypto_cert_get_public_key (client->peer_cert)) == NULL)
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  err = r_tls_verify (pub, TRUE, scheme, tbs, tbslen, sig, sigsize);
  r_crypto_key_unref (pub);

  return err;
}

/* The scheme to sign a CertificateVerify with, or none if we have no certificate, or none
 * that is for signing (RFC 5246 7.4.6), or the server didn't list a scheme for its key
 * (RFC 8446 4.4.2.3). */
static RTLSSignatureScheme
r_tls_client_choose_cert_scheme (const RTLSClient * client, rboolean tls13,
    const ruint8 * list, rsize count)
{
  RTLSSignatureScheme scheme;

  if (client->cert == NULL)
    return R_TLS_SIGN_SCHEME_NONE;
  if ((scheme = r_tls_sign_scheme_choose (client->cert, tls13, list, count)) == R_TLS_SIGN_SCHEME_NONE)
    R_LOG_WARNING ("%p - our certificate %s", client, r_tls_cert_can_sign (client->cert) ?
        "has a key that the server takes no signature of" : "isn't for signing");
  return scheme;
}

/* Sign the CertificateVerify transcript hash @th with the client certificate key
 * (RFC 8446 4.4.3). */
static RTLSError
r_tls_client_sign_certificate_verify13 (RTLSClient * client, RTLSSignatureScheme scheme,
    const ruint8 * th, rsize hlen, ruint8 * sig, rsize * siglen)
{
  ruint8 tbs[R_TLS13_CERT_VERIFY_TBS_MAX];
  rsize tbslen = 0;

  if (!r_tls13_cert_verify_tbs (FALSE, th, hlen, tbs, sizeof (tbs), &tbslen))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;

  return r_tls_sign (client->privkey, client->prng, scheme, tbs, tbslen, sig, siglen);
}

/* Answer a CertificateRequest: a Certificate that echoes its context, and a
 * CertificateVerify signed with @scheme. Without one the Certificate is empty, and has no
 * CertificateVerify after it. */
static RTLSError
r_tls_client_send_certificate13 (RTLSClient * client, RTLSSignatureScheme scheme,
    const ruint8 * ctx, ruint8 ctxlen)
{
  ruint8 th[R_TLS13_SECRET_MAX], sig[512], cvbody[4 + sizeof (sig)];
  rsize hlen = r_msg_digest_type_size (client->cs13_hash);
  rsize bodylen = 1 + (rsize) ctxlen + 3, sigsize = sizeof (sig);
  RBuffer * certder = NULL;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  ruint8 * body;
  RTLSError err;

  if (scheme != 0) {
    if ((certder = r_crypto_cert_get_data_buffer (client->cert)) == NULL)
      return R_TLS_ERROR_INVAL;
    if (!r_buffer_map (certder, &info, R_MEM_MAP_READ)) {
      r_buffer_unref (certder);
      return R_TLS_ERROR_OOM;
    }
    bodylen += 3 + info.size + 2;
  }

  /* Certificate: context<1> | list<3> | entry{ cert<3> | der | ext<2> }. */
  if ((body = r_malloc (bodylen)) == NULL)
    err = R_TLS_ERROR_OOM;
  else if ((err = r_tls_write_hs_certificate13 (body, bodylen, &bodylen,
          ctx, ctxlen, info.data, info.size, NULL, 0)) == R_TLS_ERROR_OK)
    err = r_tls_client_send_hs13 (client, R_TLS_HANDSHAKE_TYPE_CERTIFICATE, body, bodylen);
  r_free (body);
  if (certder != NULL) {
    r_buffer_unmap (certder, &info);
    r_buffer_unref (certder);
  }
  if (err != R_TLS_ERROR_OK || scheme == 0)
    return err;

  /* CertificateVerify over Transcript-Hash(..Certificate). */
  if (!r_msg_digest_get_data (client->hshash, th, hlen, NULL))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  if ((err = r_tls_client_sign_certificate_verify13 (client, scheme, th, hlen,
          sig, &sigsize)) != R_TLS_ERROR_OK ||
      (err = r_tls_write_hs_certificate_verify (cvbody, sizeof (cvbody), &bodylen,
          scheme, sig, (ruint16) sigsize)) != R_TLS_ERROR_OK)
    return err;
  return r_tls_client_send_hs13 (client,
      R_TLS_HANDSHAKE_TYPE_CERTIFICATE_VERIFY, cvbody, bodylen);
}

/* Process one message of the encrypted server flight (EncryptedExtensions,
 * CertificateRequest, Certificate, CertificateVerify, Finished). On the Finished it
 * sends the client's certificate if requested and its Finished, and switches to the
 * application keys; flight13_step reaches 4 to signal completion to the caller. */
static RTLSError
r_tls_client_flight13 (RTLSClient * client, const RTLSParser * parser)
{
  RTLSHandshakeType type;
  rsize hlen = r_msg_digest_type_size (client->cs13_hash);
  ruint8 th[R_TLS13_SECRET_MAX];
  RTLSError err;

  if ((err = r_tls_parser_parse_handshake_peek_type (parser, &type)) != R_TLS_ERROR_OK)
    return err;

  switch (client->flight13_step) {
    case 0: {
      RTLSHelloMsg ee;
      RTLSHelloExt ext;

      if (type != R_TLS_HANDSHAKE_TYPE_ENCRYPTED_EXTENSIONS)
        return R_TLS_ERROR_WRONG_TYPE;
      if ((err = r_tls_parser_parse_encrypted_extensions (parser, &ee)) != R_TLS_ERROR_OK ||
          (err = r_tls_client_check_exts (client, &ee, r_tls_client_ee_exts,
              R_N_ELEMENTS (r_tls_client_ee_exts))) != R_TLS_ERROR_OK)
        return err;
      for (err = r_tls_hello_msg_extension_first (&ee, &ext); err == R_TLS_ERROR_OK;
          err = r_tls_hello_msg_extension_next (&ee, &ext)) {
        switch (ext.type) {
          case R_TLS_EXT_TYPE_SERVER_NAME:
            if (ext.len != 0)
              return R_TLS_ERROR_CORRUPT_RECORD;
            break;
          case R_TLS_EXT_TYPE_EARLY_DATA:
            if (ext.len != 0)
              return R_TLS_ERROR_CORRUPT_RECORD;
            if (!client->resumed13)       /* its keys are from the ticket (RFC 8446 4.2.10) */
              return R_TLS_ERROR_ILLEGAL_PARAMETER;
            client->early13_accepted = TRUE;
            break;
          case R_TLS_EXT_TYPE_APPLICATION_LAYER_PROTOCOL_NEGOTIATION:
            if ((err = r_tls_client_apply_alpn (client, &ext)) != R_TLS_ERROR_OK)
              return err;
            break;
          case R_TLS_EXT_TYPE_RECORD_SIZE_LIMIT:
            if ((err = r_tls_client_apply_record_size_limit (client, &ext)) != R_TLS_ERROR_OK)
              return err;
            break;
          case R_TLS_EXT_TYPE_USE_SRTP:
            if ((err = r_tls_client_apply_use_srtp (client, &ext)) != R_TLS_ERROR_OK)
              return err;
            break;
          default:
            break;
        }
      }
      r_tls_client_hs_fold (client, parser->fragment.data, parser->fragment.size);

      /* If the server accepts the early data, the write key stays the early-traffic key
       * until the EndOfEarlyData. If not, the queued early data is sent again as 1-RTT
       * once the handshake completes. */
      if (client->early13_sent && !client->early13_accepted) {
        client->early13_sent = FALSE;
        if (!r_tls_client_install_keys13 (client, &client->rk_write,
              client->sched13.chs, R_DTLS13_EPOCH_HANDSHAKE))
          return R_TLS_ERROR_HANDSHAKE_FAILURE;
      }
      /* A resumed handshake authenticates via the PSK, so no Certificate /
       * CertificateVerify follow: jump straight to the server Finished. */
      client->flight13_step = client->resumed13 ? 3 : 1;
      return R_TLS_ERROR_OK;
    }

    case 1: {
      RTLSCertificate leaf = R_TLS_CERTIFICATE_INIT;
      RCryptoCert * chain[R_TLS_MAX_CHAIN];
      ruint n = 0, i;

      if (type == R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST && !client->cert_requested13) {
        RTLSCertReq13 req = { 0, NULL, 0, NULL };

        if ((err = r_tls_parser_parse_certificate_request13 (parser, &req)) != R_TLS_ERROR_OK)
          return err;
        if (req.signscheme == NULL)     /* mandatory, RFC 8446 4.3.2 */
          return R_TLS_ERROR_MISSING_EXTENSION;
        /* Only a post-handshake one has a context. */
        if (req.contextlen != 0)
          return R_TLS_ERROR_ILLEGAL_PARAMETER;
        client->cert_requested13 = TRUE;
        client->cert_scheme = r_tls_client_choose_cert_scheme (client, TRUE,
            req.signscheme, req.signschemecount);
        r_tls_client_hs_fold (client, parser->fragment.data, parser->fragment.size);
        return R_TLS_ERROR_OK;
      }
      if (type != R_TLS_HANDSHAKE_TYPE_CERTIFICATE)
        return R_TLS_ERROR_WRONG_TYPE;
      if ((err = r_tls_client_check_certificate13_exts (client, parser)) != R_TLS_ERROR_OK ||
          (err = r_tls_parser_parse_certificate_chain (parser, TRUE, &leaf, chain, &n)) != R_TLS_ERROR_OK)
        return err;
      if (n == 0)                         /* RFC 8446 4.4.2.4 */
        return R_TLS_ERROR_CORRUPT_RECORD;
      if (r_tls_cert_has_weak_key (chain[0], client->min_rsa_bits) || !r_tls_cert_can_sign (chain[0]) ||
          (client->cb.verify_cert != NULL && !client->cb.verify_cert (client->userdata, chain, n)))
        err = R_TLS_ERROR_CORRUPT_CERTIFICATE;
      else {
        client->peer_cert = r_crypto_cert_ref (chain[0]);
        err = r_tls_client_apply_cert_exts (client, &leaf);
      }
      for (i = 0; i < n; i++)
        r_crypto_cert_unref (chain[i]);
      if (err != R_TLS_ERROR_OK)
        return err;
      r_tls_client_hs_fold (client, parser->fragment.data, parser->fragment.size);
      client->flight13_step = 2;
      return R_TLS_ERROR_OK;
    }

    case 2: {
      RTLSSignatureScheme scheme;
      const ruint8 * sig;
      ruint16 sigsize;

      if (type != R_TLS_HANDSHAKE_TYPE_CERTIFICATE_VERIFY)
        return R_TLS_ERROR_WRONG_TYPE;
      if ((err = r_tls_parser_parse_certificate_verify (parser, &scheme,
              &sig, &sigsize)) != R_TLS_ERROR_OK)
        return err;
      if ((err = r_tls_client_verify_certificate_verify13 (client, scheme,
              sig, sigsize)) != R_TLS_ERROR_OK)
        return err;
      r_tls_client_hs_fold (client, parser->fragment.data, parser->fragment.size);
      client->flight13_step = 3;
      return R_TLS_ERROR_OK;
    }

    case 3: {
      const ruint8 * vd;
      rsize vdsize;
      ruint8 finkey[R_TLS13_SECRET_MAX], expect[R_TLS13_SECRET_MAX], cvd[R_TLS13_SECRET_MAX];
      ruint8 body[64];
      rsize bodylen = 0;

      if (type != R_TLS_HANDSHAKE_TYPE_FINISHED)
        return R_TLS_ERROR_WRONG_TYPE;
      if ((err = r_tls_parser_parse_finished (parser, &vd, &vdsize)) != R_TLS_ERROR_OK)
        return err;

      /* Verify the server Finished over Transcript-Hash(..CertificateVerify). */
      if (!r_msg_digest_get_data (client->hshash, th, hlen, NULL) ||
          !r_tls13_finished_key_full (client->cs13_hash, client->version,
              client->sched13.shs, finkey) ||
          !r_tls13_verify_data (client->cs13_hash, finkey, th, expect))
        return R_TLS_ERROR_HANDSHAKE_FAILURE;
      if (vdsize != hlen || r_memcmp_ct (vd, expect, hlen) != 0)
        return R_TLS_ERROR_HS_VERIFICATION_FAILED;

      /* Fold the server Finished, then derive the application secrets over
       * Transcript-Hash(..server Finished). */
      r_tls_client_hs_fold (client, parser->fragment.data, parser->fragment.size);
      if (!r_msg_digest_get_data (client->hshash, th, hlen, NULL) ||
          !r_tls13_schedule_master (&client->sched13, th))
        return R_TLS_ERROR_HANDSHAKE_FAILURE;

      /* On accepted 0-RTT, close the early-data flow and switch the write key to
       * the client handshake-traffic secret. TLS 1.3 sends an EndOfEarlyData
       * (still under the early write key) and folds it, so the client Finished
       * covers the transcript through it; DTLS 1.3 sends no such message -- the
       * epoch 1 -> 2 change ends early data (RFC 9147 5.6) -- so the transcript
       * runs straight from the server Finished to the client Finished. */
      if (client->early13_accepted) {
        client->early13_sent = FALSE;
        if (!client->dtls13) {
          if ((err = r_tls_client_send_hs13 (client,
                  R_TLS_HANDSHAKE_TYPE_END_OF_EARLY_DATA, NULL, 0)) != R_TLS_ERROR_OK)
            return err;
          if (!r_msg_digest_get_data (client->hshash, th, hlen, NULL))
            return R_TLS_ERROR_HANDSHAKE_FAILURE;
        }
        if (!r_tls_client_install_keys13 (client, &client->rk_write, client->sched13.chs,
              R_DTLS13_EPOCH_HANDSHAKE))
          return R_TLS_ERROR_HANDSHAKE_FAILURE;
      }

      if (client->rtx.capturing)
        r_dtls_rtx_begin (&client->rtx, client->loop, client->reasm);
      if (client->cert_requested13) {
        if ((err = r_tls_client_send_certificate13 (client, client->cert_scheme,
                NULL, 0)) != R_TLS_ERROR_OK)
          return err;
        if (!r_msg_digest_get_data (client->hshash, th, hlen, NULL))
          return R_TLS_ERROR_HANDSHAKE_FAILURE;
      }

      /* Client Finished under the client handshake-traffic key. */
      if (!r_tls13_finished_key_full (client->cs13_hash, client->version,
              client->sched13.chs, finkey) ||
          !r_tls13_verify_data (client->cs13_hash, finkey, th, cvd))
        return R_TLS_ERROR_HANDSHAKE_FAILURE;
      if ((err = r_tls_write_hs_finished (body, sizeof (body), &bodylen,
              cvd, hlen)) != R_TLS_ERROR_OK)
        return err;
      if ((err = r_tls_client_send_hs13 (client,
              R_TLS_HANDSHAKE_TYPE_FINISHED, body, bodylen)) != R_TLS_ERROR_OK)
        return err;

      /* Derive the resumption master secret over the transcript through the
       * client Finished (send_hs13 just folded it), for tickets received later. */
      if (!r_msg_digest_get_data (client->hshash, th, hlen, NULL) ||
          !r_tls13_schedule_resumption (&client->sched13, th))
        return R_TLS_ERROR_HANDSHAKE_FAILURE;

      /* Switch to application keys: client writes cap, reads sap. */
      if (!r_tls_client_install_keys13 (client, &client->rk_write, client->sched13.cap,
            R_DTLS13_EPOCH_APPLICATION) ||
          !r_tls_client_install_keys13 (client, &client->rk_read, client->sched13.sap,
            R_DTLS13_EPOCH_APPLICATION))
        return R_TLS_ERROR_HANDSHAKE_FAILURE;

      client->flight13_step = 4;   /* flight complete */
      return R_TLS_ERROR_OK;
    }

    default:
      return R_TLS_ERROR_WRONG_STATE;
  }
}

/* ----------------------------------------------------------------------- */

/* The server has 1.2 at most. Pin the negotiated version (it frames records and the RSA
 * premaster), and drop the 1.3 key_share ephemeral so the 1.2 ECDHE exchange keys itself
 * from the server-selected curve. */
static RTLSError
r_tls_client_fall_back (RTLSClient * client)
{
  /* A HelloRetryRequest was for 1.3, and so was early data (RFC 8446 4.1.4, D.3). */
  if (client->hrr_received)
    return R_TLS_ERROR_ILLEGAL_PARAMETER;
  if (client->early13_sent || client->min_version > R_TLS_VERSION_TLS_1_2)
    return R_TLS_ERROR_VERSION;
  client->version = r_tls_record_version (client->version);
  client->dtls13 = client->rtx.paced = FALSE;
  if (client->ecdhe_key != NULL) {
    r_crypto_key_unref (client->ecdhe_key);
    client->ecdhe_key = NULL;
  }
  return R_TLS_ERROR_OK;
}

static RTLSError
r_tls_client_nego_server_hello (RTLSClient * client, const RTLSParser * parser)
{
  RTLSHelloMsg hello;
  RTLSHelloExt ext;
  RTLSCipherSuite cs;
  RTLSError r;
  rboolean v13 = (client->version == R_TLS_VERSION_TLS_1_3 ||
      client->version == R_TLS_VERSION_DTLS_1_3);

  if ((r = r_tls_parser_parse_hello (parser, &hello)) != R_TLS_ERROR_OK)
    return r;

  /* A ServerHello carrying the HelloRetryRequest sentinel random is a retry
   * request: rewrite the transcript and send a second ClientHello. */
  if (v13 && r_tls13_random_is_hrr (hello.random))
    return r_tls_client_handle_hrr (client, &hello, parser);

  /* A 1.3-capable client checks supported_versions before the legacy version,
   * which a 1.3 ServerHello pins to the 1.2 value. */
  if (v13) {
    RTLSError r13 = r_tls_client_nego_server_hello13 (client, &hello);
    if (r13 != R_TLS_ERROR_NOT_NEEDED)
      return r13;
  }

  /* We can do 1.3 but the server selected a lower version: a downgrade sentinel in the
   * random is a forced downgrade and must abort (RFC 8446 4.1.3). A HelloVerifyRequest
   * can have forced it as well. */
  if (client->max_version >= R_TLS_VERSION_TLS_1_3 && r_tls13_random_is_downgrade (hello.random))
    return R_TLS_ERROR_ILLEGAL_PARAMETER;
  /* No sentinel: the server negotiated a lower version. Accept it only if it is within
   * our offered range (a hybrid ClientHello also offers 1.2). */
  if (v13 && (r = r_tls_client_fall_back (client)) != R_TLS_ERROR_OK)
    return r;

  if (hello.version != client->version)
    return R_TLS_ERROR_VERSION;
  if (hello.cslen != sizeof (ruint16))
    return R_TLS_ERROR_CORRUPT_RECORD;
  if (hello.compression[0] != R_TLS_COMPRESSION_NULL)
    return R_TLS_ERROR_ILLEGAL_PARAMETER;
  if ((r = r_tls_client_check_exts (client, &hello, NULL, 0)) != R_TLS_ERROR_OK)
    return r;

  /* A 1.3 suite may have been offered too, but not for this version. */
  cs = (RTLSCipherSuite) r_load_be16 (hello.cs);
  if (r_tls13_cipher_suite_is_known (cs) || !r_tls_client_offers_cipher_suite (client, cs))
    return R_TLS_ERROR_ILLEGAL_PARAMETER;
  if ((client->csinfo = r_tls_cipher_suite_get_info (cs)) == NULL)
    return R_TLS_ERROR_HANDSHAKE_FAILURE;

  /* The suite (hence its PRF / transcript hash) is now known: start the
   * transcript and fold in the buffered ClientHello. The ServerHello is folded
   * by the caller right after this returns. */
  if (R_UNLIKELY (client->hshash != NULL || client->clienthello == NULL))
    return R_TLS_ERROR_WRONG_STATE;
  if (!r_tls_prf_and_hash_for (client->csinfo->prf, &client->prf, &client->hshash))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  client->hsmsgs.keep = client->cert != NULL;
  r_tls_client_hs_fold (client, client->clienthello, client->clienthellolen);
  r_free (client->clienthello);     /* folded; no longer needed */
  client->clienthello = NULL;
  client->clienthellolen = 0;

  /* The key-exchange type is only known once the server picks the suite; the
   * ServerKeyExchange and ClientKeyExchange handling branch on this. */
  client->ecdhe = (client->csinfo->key_exchange == R_KEY_EXCHANGE_ECDHE_RSA ||
      client->csinfo->key_exchange == R_KEY_EXCHANGE_ECDHE_ECDSA);

  r_memcpy (client->servrandom, hello.random, R_TLS_HELLO_RANDOM_BYTES);

  for (r = r_tls_hello_msg_extension_first (&hello, &ext); r == R_TLS_ERROR_OK;
      r = r_tls_hello_msg_extension_next (&hello, &ext)) {
    switch (ext.type) {
      case R_TLS_EXT_TYPE_RENEGOTIATION_INFO:
        /* Empty for the first handshake of a connection (RFC 5746 3.4). */
        if (ext.len < 1 || ext.data[0] != ext.len - 1)
          return R_TLS_ERROR_CORRUPT_RECORD;
        if (ext.data[0] != 0)
          return R_TLS_ERROR_HANDSHAKE_FAILURE;
        break;
      case R_TLS_EXT_TYPE_SERVER_NAME:
        if (ext.len != 0)
          return R_TLS_ERROR_CORRUPT_RECORD;
        break;
      case R_TLS_EXT_TYPE_EXTENDED_MASTER_SECRET:
        if (ext.len != 0)
          return R_TLS_ERROR_CORRUPT_RECORD;
        client->support_ext_master_secret = TRUE;
        break;
      case R_TLS_EXT_TYPE_ENCRYPT_THEN_MAC:
        if (ext.len != 0)
          return R_TLS_ERROR_CORRUPT_RECORD;
        if (client->csinfo->cipher->mode == R_CRYPTO_CIPHER_MODE_CBC)
          client->encrypt_then_mac = TRUE;
        break;
      case R_TLS_EXT_TYPE_USE_SRTP:
        if ((r = r_tls_client_apply_use_srtp (client, &ext)) != R_TLS_ERROR_OK)
          return r;
        break;
      case R_TLS_EXT_TYPE_APPLICATION_LAYER_PROTOCOL_NEGOTIATION:
        if ((r = r_tls_client_apply_alpn (client, &ext)) != R_TLS_ERROR_OK)
          return r;
        break;
      case R_TLS_EXT_TYPE_STATUS_REQUEST:
        if (ext.len != 0)
          return R_TLS_ERROR_CORRUPT_RECORD;
        client->ocsp_expected = TRUE;
        break;
      case R_TLS_EXT_TYPE_SIGNED_CERTIFICATE_TIMESTAMP:
        if ((r = r_tls_client_apply_sct (client, &ext)) != R_TLS_ERROR_OK)
          return r;
        break;
      case R_TLS_EXT_TYPE_RECORD_SIZE_LIMIT:
        if ((r = r_tls_client_apply_record_size_limit (client, &ext)) != R_TLS_ERROR_OK)
          return r;
        break;
      case R_TLS_EXT_TYPE_CONNECTION_ID:
        /* It was for 1.3: the records of 1.2 with one are something else (RFC 9146 4). */
        return R_TLS_ERROR_HANDSHAKE_FAILURE;
      default:
        break;
    }
  }

  return R_TLS_ERROR_OK;
}

/* RFC 7627: with extended master secret the seed is the handshake-transcript
 * hash through ClientKeyExchange; otherwise the client + server randoms. The
 * caller must have absorbed the ClientKeyExchange into hshash first. */
static RTLSError
r_tls_client_derive_master_secret (RTLSClient * client,
    const ruint8 * pms, rsize pmslen)
{
  if (client->support_ext_master_secret) {
    rsize hashsize = r_msg_digest_size (client->hshash);
    ruint8 * sessionhash = r_alloca (hashsize);

    if (!r_msg_digest_get_data (client->hshash, sessionhash, hashsize, NULL))
      return R_TLS_ERROR_HANDSHAKE_FAILURE;

    return client->prf (client->mastersecret, sizeof (client->mastersecret),
        pms, pmslen, R_STR_WITH_SIZE_ARGS ("extended master secret"),
        sessionhash, hashsize, NULL);
  }

  return client->prf (client->mastersecret, sizeof (client->mastersecret),
      pms, pmslen, R_STR_WITH_SIZE_ARGS ("master secret"),
      client->clirandom, (rsize)R_TLS_HELLO_RANDOM_BYTES,
      client->servrandom, (rsize)R_TLS_HELLO_RANDOM_BYTES,
      NULL);
}

static RTLSError
r_tls_client_expand_master_secret (RTLSClient * client)
{
  ruint8 keyblock[256];
  RTLSError ret;

  if (client->prf (keyblock, sizeof (keyblock),
        client->mastersecret, sizeof (client->mastersecret),
        R_STR_WITH_SIZE_ARGS ("key expansion"),
        client->servrandom, (rsize)R_TLS_HELLO_RANDOM_BYTES,
        client->clirandom, (rsize)R_TLS_HELLO_RANDOM_BYTES,
        NULL) != R_TLS_ERROR_OK) {
    r_memclear_secure (keyblock, sizeof (keyblock));
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  }

  {
    ruint8 * ptr = keyblock;
    rsize size;

    ret = R_TLS_ERROR_OK;

    /* keyblock: client MAC | server MAC | client key | server key |
     * client IV | server IV. The client writes with its own state and reads
     * with the server state. */
    if ((size = r_msg_digest_type_size (client->csinfo->mac)) > 0) {
      client->client.hmac = r_hmac_new (client->csinfo->mac, ptr, size); ptr += size;
      client->server.hmac = r_hmac_new (client->csinfo->mac, ptr, size); ptr += size;
      if (client->client.hmac == NULL || client->server.hmac == NULL)
        ret = R_TLS_ERROR_OOM;
    }
    if (ret == R_TLS_ERROR_OK && (size = client->csinfo->cipher->keybits / 8) > 0) {
      client->client.cipher = r_crypto_cipher_new (client->csinfo->cipher, ptr); ptr += size;
      client->server.cipher = r_crypto_cipher_new (client->csinfo->cipher, ptr); ptr += size;
      if (client->client.cipher == NULL || client->server.cipher == NULL)
        ret = R_TLS_ERROR_OOM;
    }
    /* IV — GCM takes the 4-byte fixed salt (ivsize-8); ChaCha20-Poly1305
     * (RFC 7905) and CBC keep the full ivsize. */
    if (ret == R_TLS_ERROR_OK) {
      const RCryptoCipherInfo * ci = client->csinfo->cipher;
      size = (ci->mode == R_CRYPTO_CIPHER_MODE_GCM) ?
          ci->ivsize - R_TLS_AEAD_EXPLICIT_NONCE_SIZE : ci->ivsize;
      if (size > 0) {
        client->client.fixediv = r_memdup (ptr, size); ptr += size;
        client->server.fixediv = r_memdup (ptr, size); ptr += size;
        if (client->client.fixediv == NULL || client->server.fixediv == NULL)
          ret = R_TLS_ERROR_OOM;
      }
    }
  }

  r_memclear_secure (keyblock, sizeof (keyblock));
  return ret;
}

static RTLSError
r_tls_client_send_certificate (RTLSClient * client)
{
  RBuffer * buf, * certder = NULL;
  RTLSError ret;
  RMemMapInfo info, dinfo = R_MEM_MAP_INFO_INIT;
  const ruint8 * der = NULL;
  rsize dersize = 0, totalbody, hdrsize, hssize;

  if (client->cert_scheme != R_TLS_SIGN_SCHEME_NONE) {
    if ((certder = r_crypto_cert_get_data_buffer (client->cert)) == NULL)
      return R_TLS_ERROR_NO_CERTIFICATE;
    if (!r_buffer_map (certder, &dinfo, R_MEM_MAP_READ)) {
      r_buffer_unref (certder);
      return R_TLS_ERROR_OOM;
    }
    der = dinfo.data;
    dersize = dinfo.size;
  }

  if (r_tls_version_is_dtls (client->version)) {
    hdrsize = R_DTLS_RECORD_HDR_SIZE;
    hssize = R_DTLS_HS_HDR_SIZE;
  } else {
    hdrsize = R_TLS_RECORD_HDR_SIZE;
    hssize = R_TLS_HS_HDR_SIZE;
  }
  totalbody = 3 + ((der != NULL && dersize > 0) ? (3 + dersize) : 0);

  /* What doesn't fit in one record is an error below. */
  if ((buf = r_buffer_new_alloc (NULL,
          hdrsize + MIN (hssize + totalbody, R_TLS_MAX_PLAINTEXT), NULL)) == NULL) {
    if (certder != NULL) { r_buffer_unmap (certder, &dinfo); r_buffer_unref (certder); }
    return R_TLS_ERROR_OOM;
  }

  if (r_buffer_map (buf, &info, R_MEM_MAP_WRITE)) {
    rsize bodylen;

    if (r_tls_version_is_dtls (client->version)) {
      ret = r_dtls_write_handshake (info.data, info.size, &hssize,
          client->version, R_TLS_HANDSHAKE_TYPE_CERTIFICATE, (ruint16)totalbody,
          client->client.epoch, client->client.seqno, client->client.msgseq,
          0, (ruint32)totalbody);
    } else {
      ret = r_tls_write_handshake (info.data, info.size, &hssize,
          client->version, R_TLS_HANDSHAKE_TYPE_CERTIFICATE, (ruint16)totalbody);
    }

    if (ret == R_TLS_ERROR_OK &&
        (ret = r_tls_write_hs_certificate (info.data + hssize, info.size - hssize,
            &bodylen, der, dersize)) == R_TLS_ERROR_OK) {
      r_tls_client_hs_fold (client, info.data + hdrsize,
          (hssize + bodylen) - hdrsize);
      r_buffer_unmap (buf, &info);
      r_buffer_set_size (buf, hssize + bodylen);
      ret = r_tls_client_send_record (client, buf);
    } else {
      r_buffer_unmap (buf, &info);
    }
  } else {
    ret = R_TLS_ERROR_OOM;
  }

  r_buffer_unref (buf);
  if (certder != NULL) { r_buffer_unmap (certder, &dinfo); r_buffer_unref (certder); }
  return ret;
}

static RTLSError
r_tls_client_send_certificate_verify (RTLSClient * client)
{
  RBuffer * buf;
  RTLSError ret;
  RMemMapInfo info;
  ruint8 sig[512];
  rsize sigsize = sizeof (sig);

  /* What is signed is all the messages through ClientKeyExchange. */
  if (client->hsmsgs.data == NULL)
    return R_TLS_ERROR_OOM;
  ret = r_tls_sign (client->privkey, client->prng, client->cert_scheme,
      client->hsmsgs.data, client->hsmsgs.size, sig, &sigsize);
  r_tls_hs_messages_clear (&client->hsmsgs);
  if (ret != R_TLS_ERROR_OK)
    return ret;

  if ((buf = r_tls_client_alloc_buffer (client)) == NULL)
    return R_TLS_ERROR_OOM;

  if (r_buffer_map (buf, &info, R_MEM_MAP_WRITE)) {
    rsize hssize, bodylen;
    ruint8 hdrsize;
    rsize totalbody = sizeof (ruint16) + sizeof (ruint16) + sigsize;

    if (r_tls_version_is_dtls (client->version)) {
      ret = r_dtls_write_handshake (info.data, info.size, &hssize,
          client->version, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_VERIFY, (ruint16)totalbody,
          client->client.epoch, client->client.seqno, client->client.msgseq,
          0, (ruint32)totalbody);
      hdrsize = R_DTLS_RECORD_HDR_SIZE;
    } else {
      ret = r_tls_write_handshake (info.data, info.size, &hssize,
          client->version, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_VERIFY, (ruint16)totalbody);
      hdrsize = R_TLS_RECORD_HDR_SIZE;
    }

    if (ret == R_TLS_ERROR_OK &&
        (ret = r_tls_write_hs_certificate_verify (info.data + hssize, info.size - hssize,
            &bodylen, client->cert_scheme, sig, (ruint16)sigsize)) == R_TLS_ERROR_OK) {
      r_tls_client_hs_fold (client, info.data + hdrsize,
          (hssize + bodylen) - hdrsize);
      r_buffer_unmap (buf, &info);
      r_buffer_set_size (buf, hssize + bodylen);
      ret = r_tls_client_send_record (client, buf);
    } else {
      r_buffer_unmap (buf, &info);
    }
  } else {
    ret = R_TLS_ERROR_OOM;
  }

  r_buffer_unref (buf);
  return ret;
}

/* ECDHE ClientKeyExchange: send our ephemeral public point and compute the
 * premaster from the ECDH shared secret. */
static RTLSError
r_tls_client_send_key_exchange_ecdhe (RTLSClient * client,
    ruint8 pms[R_TLS_ECDHE_SECRET_MAX], rsize * pmslen)
{
  RBuffer * buf;
  RTLSError ret;
  RMemMapInfo info;
  ruint8 point[R_TLS_ECDHE_POINT_MAX];
  ruint8 pointlen;

  if (client->ecdhe_key == NULL || client->ecdhe_server_pub == NULL)
    return R_TLS_ERROR_WRONG_STATE;
  if (!r_tls_ecdhe_point_write (client->ecdhe_key, client->ecdhe_curve,
        point, sizeof (point), &pointlen))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  if (!r_tls_ecdhe_compute (client->ecdhe_key, client->ecdhe_server_pub,
        pms, R_TLS_ECDHE_SECRET_MAX, pmslen))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;

  if ((buf = r_tls_client_alloc_buffer (client)) == NULL)
    return R_TLS_ERROR_OOM;

  if (r_buffer_map (buf, &info, R_MEM_MAP_WRITE)) {
    rsize hssize;
    ruint8 hdrsize;
    ruint16 bodysize = (ruint16)(sizeof (ruint8) + pointlen);

    if (r_tls_version_is_dtls (client->version)) {
      ret = r_dtls_write_handshake (info.data, info.size, &hssize,
          client->version, R_TLS_HANDSHAKE_TYPE_CLIENT_KEY_EXCHANGE, bodysize,
          client->client.epoch, client->client.seqno, client->client.msgseq,
          0, bodysize);
      hdrsize = R_DTLS_RECORD_HDR_SIZE;
    } else {
      ret = r_tls_write_handshake (info.data, info.size, &hssize,
          client->version, R_TLS_HANDSHAKE_TYPE_CLIENT_KEY_EXCHANGE, bodysize);
      hdrsize = R_TLS_RECORD_HDR_SIZE;
    }

    if (ret == R_TLS_ERROR_OK) {
      info.data[hssize] = pointlen;
      r_memcpy (info.data + hssize + sizeof (ruint8), point, pointlen);
      r_tls_client_hs_fold (client, info.data + hdrsize,
          hssize - hdrsize + bodysize);
      r_buffer_unmap (buf, &info);
      r_buffer_set_size (buf, hssize + bodysize);

      ret = r_tls_client_send_record (client, buf);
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
r_tls_client_send_key_exchange (RTLSClient * client,
    ruint8 pms[R_TLS_ECDHE_SECRET_MAX], rsize * pmslen)
{
  RBuffer * buf;
  RTLSError ret;
  RMemMapInfo info;
  RCryptoKey * pub;
  ruint8 enc[512];
  rsize enclen = sizeof (enc);

  if (client->ecdhe)
    return r_tls_client_send_key_exchange_ecdhe (client, pms, pmslen);

  *pmslen = 48;
  if ((pub = r_crypto_cert_get_public_key (client->peer_cert)) == NULL)
    return R_TLS_ERROR_NO_CERTIFICATE;

  pms[0] = (((ruint16)client->version) >> 8) & 0xff;
  pms[1] = (((ruint16)client->version)     ) & 0xff;

  if (!r_prng_fill (client->prng, pms + 2, 48 - 2) ||
      r_crypto_key_encrypt (pub, client->prng, pms, 48, enc, &enclen) != R_CRYPTO_OK) {
    r_crypto_key_unref (pub);
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  }
  r_crypto_key_unref (pub);

  if ((buf = r_tls_client_alloc_buffer (client)) == NULL)
    return R_TLS_ERROR_OOM;

  if (r_buffer_map (buf, &info, R_MEM_MAP_WRITE)) {
    rsize hssize;
    ruint8 hdrsize;
    ruint16 bodysize = (ruint16)(sizeof (ruint16) + enclen);

    if (r_tls_version_is_dtls (client->version)) {
      ret = r_dtls_write_handshake (info.data, info.size, &hssize,
          client->version, R_TLS_HANDSHAKE_TYPE_CLIENT_KEY_EXCHANGE, bodysize,
          client->client.epoch, client->client.seqno, client->client.msgseq,
          0, bodysize);
      hdrsize = R_DTLS_RECORD_HDR_SIZE;
    } else {
      ret = r_tls_write_handshake (info.data, info.size, &hssize,
          client->version, R_TLS_HANDSHAKE_TYPE_CLIENT_KEY_EXCHANGE, bodysize);
      hdrsize = R_TLS_RECORD_HDR_SIZE;
    }

    if (ret == R_TLS_ERROR_OK) {
      r_store_be16 (info.data + hssize, (ruint16)enclen);
      r_memcpy (info.data + hssize + sizeof (ruint16), enc, enclen);
      r_tls_client_hs_fold (client, info.data + hdrsize,
          hssize - hdrsize + bodysize);
      r_buffer_unmap (buf, &info);
      r_buffer_set_size (buf, hssize + bodysize);

      ret = r_tls_client_send_record (client, buf);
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
r_tls_client_send_change_cipher (RTLSClient * client)
{
  RBuffer * buf;
  RTLSError ret;
  rsize size;
  RMemMapInfo info;

  if ((buf = r_tls_client_alloc_buffer (client)) == NULL)
    return R_TLS_ERROR_OOM;

  if (r_buffer_map (buf, &info, R_MEM_MAP_WRITE)) {
    if (r_tls_version_is_dtls (client->version))
      ret = r_dtls_write_change_cipher (info.data, info.size, &size,
          client->version, client->client.epoch, client->client.seqno);
    else
      ret = r_tls_write_change_cipher (info.data, info.size, &size, client->version);
    r_buffer_unmap (buf, &info);
    r_buffer_set_size (buf, size);

    if (ret == R_TLS_ERROR_OK) {
      if ((ret = r_tls_client_send_record (client, buf)) == R_TLS_ERROR_OK) {
        client->client.epoch++;
        client->client.seqno0 = client->client.seqno;
        client->client.seqno = 0;
      }
    }
  } else {
    ret = R_TLS_ERROR_OOM;
  }

  r_buffer_unref (buf);
  return ret;
}

static RTLSError
r_tls_client_send_finished (RTLSClient * client)
{
  RBuffer * buf;
  RTLSError ret;
  rsize size;
  RMemMapInfo info;

  if ((buf = r_tls_client_alloc_buffer (client)) == NULL)
    return R_TLS_ERROR_OOM;

  if (r_buffer_map (buf, &info, R_MEM_MAP_WRITE)) {
    rsize verifysize = 12, hashsize = r_msg_digest_size (client->hshash);
    ruint8 * hash = r_alloca (hashsize);
    ruint8 hdrsize;

    if (!r_msg_digest_get_data (client->hshash, hash, hashsize, NULL)) {
      r_buffer_unmap (buf, &info);
      r_buffer_unref (buf);
      return R_TLS_ERROR_HANDSHAKE_FAILURE;
    }

    if (r_tls_version_is_dtls (client->version)) {
      ret = r_dtls_write_handshake (info.data, info.size, &size,
          client->version, R_TLS_HANDSHAKE_TYPE_FINISHED, (ruint16)verifysize,
          client->client.epoch, client->client.seqno, client->client.msgseq,
          0, (ruint32)verifysize);
      hdrsize = R_DTLS_RECORD_HDR_SIZE;
    } else {
      ret = r_tls_write_handshake (info.data, info.size, &size,
          client->version, R_TLS_HANDSHAKE_TYPE_FINISHED, (ruint16)verifysize);
      hdrsize = R_TLS_RECORD_HDR_SIZE;
    }

    if (ret == R_TLS_ERROR_OK &&
        (ret = client->prf (info.data + size, verifysize,
            client->mastersecret, sizeof (client->mastersecret),
            R_STR_WITH_SIZE_ARGS ("client finished"),
            hash, hashsize, NULL)) == R_TLS_ERROR_OK) {
      /* hash our own Finished into the transcript for the server-Finished
       * verification that follows. */
      r_tls_client_hs_fold (client, info.data + hdrsize,
          size - hdrsize + verifysize);
      r_buffer_unmap (buf, &info);
      size += verifysize;
      r_buffer_set_size (buf, size);

      ret = r_tls_client_send_record (client, buf);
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
r_tls_client_parse_finished (RTLSClient * client, const RTLSParser * parser)
{
  RTLSError ret;
  const ruint8 * verify_data;
  rsize size;

  if ((ret = r_tls_parser_parse_finished (parser, &verify_data, &size)) == R_TLS_ERROR_OK) {
    if (size >= 12 && size <= 64) {
      ruint8 * verify_calc = r_alloca (size);
      rsize hashsize = r_msg_digest_size (client->hshash);
      ruint8 * hash = r_alloca (hashsize);
      r_msg_digest_get_data (client->hshash, hash, hashsize, NULL);

      if ((ret = client->prf (verify_calc, size,
            client->mastersecret, sizeof (client->mastersecret),
            R_STR_WITH_SIZE_ARGS ("server finished"),
            hash, hashsize, NULL)) == R_TLS_ERROR_OK) {
        if (r_memcmp_ct (verify_calc, verify_data, size) != 0) {
          R_LOG_WARNING ("Server Finished NOT verified");
          ret = R_TLS_ERROR_HS_VERIFICATION_FAILED;
        }
      }
    } else {
      ret = R_TLS_ERROR_CORRUPT_RECORD;
    }
  }

  return ret;
}

/* Build and send ClientKeyExchange, derive + install keys, send
 * ChangeCipherSpec and the (now encrypted) client Finished. */
static RTLSError
r_tls_client_send_flight (RTLSClient * client)
{
  RTLSError ret = R_TLS_ERROR_OK;
  ruint8 pms[R_TLS_ECDHE_SECRET_MAX];
  rsize pmslen = sizeof (pms);

  if (client->cert_scheme == R_TLS_SIGN_SCHEME_NONE)
    r_tls_hs_messages_clear (&client->hsmsgs);
  if (client->rtx.capturing)
    r_dtls_rtx_begin (&client->rtx, client->loop, client->reasm);

  /* mTLS: a Certificate (the configured one, or empty) precedes the
   * ClientKeyExchange when the server requested one. */
  if (client->cert_requested) {
    if ((ret = r_tls_client_send_certificate (client)) == R_TLS_ERROR_OK)
      client->client.msgseq++;
  }

  if (ret == R_TLS_ERROR_OK &&
      (ret = r_tls_client_send_key_exchange (client, pms, &pmslen)) == R_TLS_ERROR_OK)
    client->client.msgseq++;

  if (ret == R_TLS_ERROR_OK)
    ret = r_tls_client_derive_master_secret (client, pms, pmslen);
  r_memclear_secure (pms, sizeof (pms));
  if (ret == R_TLS_ERROR_OK)
    ret = r_tls_client_expand_master_secret (client);

  /* mTLS: prove possession of the certificate's private key, but only when a
   * real certificate was sent. */
  if (ret == R_TLS_ERROR_OK && client->cert_requested &&
      client->cert_scheme != R_TLS_SIGN_SCHEME_NONE) {
    if ((ret = r_tls_client_send_certificate_verify (client)) == R_TLS_ERROR_OK)
      client->client.msgseq++;
  }

  if (ret == R_TLS_ERROR_OK)
    ret = r_tls_client_send_change_cipher (client);
  if (ret == R_TLS_ERROR_OK) {
    client->encrypt = r_tls_client_cipher_encrypt;
    if ((ret = r_tls_client_send_finished (client)) == R_TLS_ERROR_OK)
      client->client.msgseq++;
  }

  return ret;
}

static RTLSError
r_tls_client_state_error (RTLSClient * client, const RTLSParser * parser)
{
  (void) client; (void) parser;
  return R_TLS_ERROR_OK;
}

/* Once closed (close_notify exchanged) any further record is dropped. */
static RTLSError
r_tls_client_state_closed (RTLSClient * client, const RTLSParser * parser)
{
  (void) client; (void) parser;
  return R_TLS_ERROR_OK;
}

/* A server of DTLS 1.2 can ask for a cookie, and we don't know yet that this isn't one. */
static rboolean
r_tls_client_takes_hello_verify (const RTLSClient * client)
{
  return r_tls_version_is_dtls (client->version) && !client->tls13 &&
      client->min_version <= R_TLS_VERSION_TLS_1_2;
}

/* The server wants to know that what it sends reaches us before it answers. Send the same
 * ClientHello with the cookie, and start over: neither the first one nor the request is
 * part of the transcript (RFC 6347 4.2.1). There is no 1.3 in it, as that has no place for
 * this cookie (RFC 9147 5.3). */
static RTLSError
r_tls_client_recv_hello_verify_request (RTLSClient * client, ruint64 seqno,
    const ruint8 * cookie, ruint8 cookielen)
{
  RTLSError err;

  /* Another copy of the one that we answered. It can ask for another cookie, though. */
  if (client->hello_verified && cookielen == client->cookielen &&
      r_memcmp (cookie, client->cookie, cookielen) == 0)
    return R_TLS_ERROR_OK;
  /* It has the record number of the ClientHello that it is for (RFC 6347 4.2.1). If that is
   * an earlier one, the server can have taken the last one already, and another would not be
   * in its transcript. A server that gives all of them the same number has refused one that
   * stays unanswered. */
  if (client->hello_verified && seqno < client->hello_seqno &&
      (seqno != client->hello_request || !client->rtx.resent || !r_dtls_reassembler_is_empty (client->reasm)))
    return R_TLS_ERROR_OK;
  /* Each starts the wait for the server over, so with ever new cookies there is no end. */
  if (client->hello_requests >= R_TLS_CLIENT_HELLO_REQUESTS_MAX)
    return R_TLS_ERROR_OK;
  if (client->dtls13 && (err = r_tls_client_fall_back (client)) != R_TLS_ERROR_OK)
    return err;

  r_memcpy (client->cookie, cookie, cookielen);
  client->cookielen = cookielen;
  client->hello_verified = TRUE;
  client->hello_requests++;
  client->hello_request = seqno;
  client->hello_seqno = client->client.seqno;
  r_free (client->clienthello);
  client->clienthello = NULL;
  r_dtls_rtx_cancel (&client->rtx, client->loop);

  if ((err = r_tls_client_send_hello (client, FALSE)) == R_TLS_ERROR_OK)
    client->client.msgseq++;
  return err;
}

static RTLSError
r_tls_client_state_server_hello (RTLSClient * client, const RTLSParser * parser)
{
  RTLSError err;
  RTLSHandshakeType type;

  if ((err = r_tls_parser_parse_handshake_peek_type (parser, &type)) == R_TLS_ERROR_OK) {
    if (type != R_TLS_HANDSHAKE_TYPE_SERVER_HELLO)
      err = R_TLS_ERROR_WRONG_TYPE;
    else if ((err = r_tls_client_nego_server_hello (client, parser)) == R_TLS_ERROR_OK &&
             !client->hrr_just_sent)
      err = r_tls_client_change_state (client, R_TLS_CLIENT_CERTIFICATE);
  }

  switch (err) {
    case R_TLS_ERROR_OK:
      if (client->hrr_just_sent) {
        /* A HelloRetryRequest was processed and the second ClientHello sent;
         * the transcript was rewritten there. Stay in this state to await the
         * real ServerHello. */
        client->hrr_just_sent = FALSE;
        break;
      }
      r_tls_client_hs_fold (client, parser->fragment.data, parser->fragment.size);
      /* With the ServerHello folded, the 1.3 handshake secrets can be derived
       * and the handshake-traffic keys installed. */
      if (client->tls13 &&
          (err = r_tls_client_setup_keys13 (client)) != R_TLS_ERROR_OK)
        r_tls_client_send_alert (client, r_tls_alert_for_error (err));
      break;
    default:
      r_tls_client_send_alert (client, r_tls_alert_for_error (err));
      break;
  }

  return err;
}

static RTLSError r_tls_client_queue_appdata (RTLSClient * client, RBuffer * buffer);

/* Send the 0-RTT payload as ordinary application data if the server hasn't taken it: it
 * declined, the session never permitted it, or this is 1.2. That is ahead of all that
 * handshake_done sends, but doesn't go out yet, as the answer can come from within out. */
static void
r_tls_client_finish_early_data (RTLSClient * client)
{
  if (client->early_data != NULL) {
    if (!client->early13_accepted)
      r_tls_client_queue_appdata (client, client->early_data);
    r_buffer_unref (client->early_data);
    client->early_data = NULL;
  }
}

static RTLSError
r_tls_client_state_certificate (RTLSClient * client, const RTLSParser * parser)
{
  RTLSError err;
  RTLSHandshakeType type;
  RCryptoCert * chain[R_TLS_MAX_CHAIN];
  ruint n = 0, i;

  /* In TLS 1.3 this state drives the whole encrypted flight (EncryptedExtensions
   * .. Finished); each protected record decrypts to one handshake message. */
  if (client->tls13) {
    err = r_tls_client_flight13 (client, parser);
    if (err == R_TLS_ERROR_OK && client->flight13_step >= 4) {
      err = r_tls_client_change_state (client, R_TLS_CLIENT_APPDATA);
      /* Post-handshake authentication goes on from the transcript (RFC 8446 4.4).
       * Otherwise drop it now that the handshake is done. */
      if (!client->post_handshake_auth) {
        r_msg_digest_free (client->hshash);
        client->hshash = NULL;
      }
      r_tls_client_finish_early_data (client);
      if (client->cb.handshake_done != NULL)
        client->cb.handshake_done (client->userdata, client);
    } else if (err != R_TLS_ERROR_OK) {
      r_tls_client_send_alert (client, r_tls_alert_for_error (err));
    }
    return err;
  }

  if ((err = r_tls_parser_parse_handshake_peek_type (parser, &type)) == R_TLS_ERROR_OK) {
    if (type != R_TLS_HANDSHAKE_TYPE_CERTIFICATE) {
      err = R_TLS_ERROR_WRONG_TYPE;
    } else {
      RTLSCertificate leaf = R_TLS_CERTIFICATE_INIT;

      err = r_tls_parser_parse_certificate_chain (parser, FALSE, &leaf, chain, &n);
      if (err == R_TLS_ERROR_OK && n == 0)
        err = R_TLS_ERROR_CORRUPT_RECORD;
      if (err == R_TLS_ERROR_OK) {
        if (r_tls_cert_has_weak_key (chain[0], client->min_rsa_bits) ||
            !r_tls_cert_fits_key_exchange (chain[0], client->csinfo->key_exchange) ||
            (client->cb.verify_cert != NULL && !client->cb.verify_cert (client->userdata, chain, n))) {
          err = R_TLS_ERROR_CORRUPT_CERTIFICATE;
        } else {
          client->peer_cert = r_crypto_cert_ref (chain[0]);
          err = r_tls_client_change_state (client, R_TLS_CLIENT_SERVER_HELLO_DONE);
        }
      }

      for (i = 0; i < n; i++)
        r_crypto_cert_unref (chain[i]);
    }
  }

  switch (err) {
    case R_TLS_ERROR_OK:
      r_tls_client_hs_fold (client, parser->fragment.data, parser->fragment.size);
      break;
    default:
      r_tls_client_send_alert (client, r_tls_alert_for_error (err));
      break;
  }

  return err;
}

/* Parse and verify an ECDHE ServerKeyExchange: check the signature over
 * client_random || server_random || ECParameters || ECPoint against the server
 * certificate, then stash the server's point and generate our ephemeral key.
 * The message is folded into the transcript by the caller, only on success. */
static RTLSError
r_tls_client_parse_server_key_exchange (RTLSClient * client, const RTLSParser * parser)
{
  RTLSEcCurveType curve_type;
  RTLSSupportedGroup named_curve;
  const ruint8 * point, * sig, * signed_params;
  ruint8 pointlen;
  RTLSSignatureScheme scheme;
  ruint16 sigsize;
  rsize signed_params_len, tbslen = 0;
  REcurveID curve;
  RCryptoKey * pub;
  ruint8 tbs[2 * R_TLS_HELLO_RANDOM_BYTES + 4 + R_TLS_ECDHE_POINT_MAX];
  RTLSError err;

  if (!client->ecdhe || client->peer_cert == NULL)
    return R_TLS_ERROR_WRONG_STATE;
  /* exactly one ServerKeyExchange per handshake; a duplicate would otherwise
   * overwrite (and leak) the ephemeral keys */
  if (client->ecdhe_key != NULL || client->ecdhe_server_pub != NULL)
    return R_TLS_ERROR_WRONG_STATE;

  if ((err = r_tls_parser_parse_server_key_exchange_ecdhe (parser, &curve_type,
          &named_curve, &point, &pointlen, &scheme, &sig, &sigsize,
          &signed_params, &signed_params_len)) != R_TLS_ERROR_OK)
    return err;

  if (curve_type != R_TLS_EC_TYPE_NAMED_CURVE ||
      !r_tls_client_offers_group (client, named_curve))
    return R_TLS_ERROR_ILLEGAL_PARAMETER;
  if (!r_tls_ecdhe_group_to_curve (named_curve, &curve))
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  if (signed_params_len > sizeof (tbs) - 2 * R_TLS_HELLO_RANDOM_BYTES)
    return R_TLS_ERROR_HANDSHAKE_FAILURE;

  r_memcpy (tbs + tbslen, client->clirandom, R_TLS_HELLO_RANDOM_BYTES);
  tbslen += R_TLS_HELLO_RANDOM_BYTES;
  r_memcpy (tbs + tbslen, client->servrandom, R_TLS_HELLO_RANDOM_BYTES);
  tbslen += R_TLS_HELLO_RANDOM_BYTES;
  r_memcpy (tbs + tbslen, signed_params, signed_params_len);
  tbslen += signed_params_len;

  if ((pub = r_crypto_cert_get_public_key (client->peer_cert)) == NULL)
    return R_TLS_ERROR_HANDSHAKE_FAILURE;

  err = r_tls_verify (pub, FALSE, scheme, tbs, tbslen, sig, sigsize);
  r_crypto_key_unref (pub);
  if (err != R_TLS_ERROR_OK)
    return err;

  /* point_read decodes/checks the server's point; identity and zero secrets
   * are rejected when the shared secret is computed. */
  client->ecdhe_curve = curve;
  if ((client->ecdhe_server_pub = r_tls_ecdhe_point_read (curve, point, pointlen)) == NULL)
    return R_TLS_ERROR_HANDSHAKE_FAILURE;
  if ((client->ecdhe_key = r_tls_ecdhe_keygen (curve, client->prng)) == NULL)
    return R_TLS_ERROR_HANDSHAKE_FAILURE;

  return R_TLS_ERROR_OK;
}

static RTLSError
r_tls_client_state_server_hello_done (RTLSClient * client, const RTLSParser * parser)
{
  RTLSError err;
  RTLSHandshakeType type;
  rboolean ocsp_expected = client->ocsp_expected;

  client->ocsp_expected = FALSE;    /* only right after the Certificate */
  if ((err = r_tls_parser_parse_handshake_peek_type (parser, &type)) == R_TLS_ERROR_OK) {
    if (type == R_TLS_HANDSHAKE_TYPE_SERVER_HELLO_DONE) {
      err = R_TLS_ERROR_OK;
    } else if (type == R_TLS_HANDSHAKE_TYPE_CERTIFICATE_STATUS && ocsp_expected) {
      const ruint8 * response;
      rsize size;

      if ((err = r_tls_parser_parse_certificate_status (parser, &response, &size)) != R_TLS_ERROR_OK) {
        r_tls_client_send_alert (client, r_tls_alert_for_error (err));
        return err;
      }
      r_tls_client_take_ocsp_response (client, response, size);
      r_tls_client_hs_fold (client, parser->fragment.data, parser->fragment.size);
      return R_TLS_ERROR_OK;
    } else if (type == R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST && !client->cert_requested) {
      RTLSCertReq req;

      if ((err = r_tls_parser_parse_certificate_request (parser, &req)) != R_TLS_ERROR_OK) {
        r_tls_client_send_alert (client, r_tls_alert_for_error (err));
        return err;
      }
      /* Remember to present a (configured or empty) certificate in our flight;
       * fold into the transcript and keep waiting for ServerHelloDone. */
      client->cert_requested = TRUE;
      client->cert_scheme = r_tls_client_choose_cert_scheme (client, FALSE,
          req.signscheme, req.signschemecount);
      r_tls_client_hs_fold (client, parser->fragment.data, parser->fragment.size);
      return R_TLS_ERROR_OK;
    } else if (type == R_TLS_HANDSHAKE_TYPE_SERVER_KEY_EXCHANGE) {
      /* ECDHE: verify the signed EC params before folding into the transcript.
       * The static-RSA path never sends this, so it is unexpected there. */
      if ((err = r_tls_client_parse_server_key_exchange (client, parser)) != R_TLS_ERROR_OK) {
        r_tls_client_send_alert (client, r_tls_alert_for_error (err));
        return err;
      }
      r_tls_client_hs_fold (client, parser->fragment.data, parser->fragment.size);
      return R_TLS_ERROR_OK;
    } else {
      err = R_TLS_ERROR_WRONG_TYPE;
    }
  }

  switch (err) {
    case R_TLS_ERROR_OK:
      r_tls_client_hs_fold (client, parser->fragment.data, parser->fragment.size);
      if ((err = r_tls_client_send_flight (client)) == R_TLS_ERROR_OK)
        err = r_tls_client_change_state (client, R_TLS_CLIENT_CHANGE_CIPHER);
      if (err != R_TLS_ERROR_OK)
        r_tls_client_send_alert (client, R_TLS_ALERT_TYPE_INTERNAL_ERROR);
      break;
    default:
      r_tls_client_send_alert (client, r_tls_alert_for_error (err));
      break;
  }

  return err;
}

static RTLSError
r_tls_client_state_change_cipher (RTLSClient * client, const RTLSParser * parser)
{
  RTLSError err;

  if (parser->content == R_TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC)
    err = r_tls_client_change_state (client, R_TLS_CLIENT_FINISHED);
  else
    err = R_TLS_ERROR_WRONG_TYPE;

  switch (err) {
    case R_TLS_ERROR_OK:
      client->decrypt = r_tls_parser_decrypt;
      client->server.epoch++;
      client->server.seqno = 0;
      break;
    default:
      r_tls_client_send_alert (client, r_tls_alert_for_error (err));
      break;
  }

  return err;
}

static RTLSError
r_tls_client_state_finished (RTLSClient * client, const RTLSParser * parser)
{
  RTLSError err;

  if ((err = r_tls_client_parse_finished (client, parser)) == R_TLS_ERROR_OK)
    err = r_tls_client_change_state (client, R_TLS_CLIENT_APPDATA);

  switch (err) {
    case R_TLS_ERROR_OK:
      r_dtls_rtx_cancel (&client->rtx, client->loop);
      client->rtx.capturing = FALSE;
      r_msg_digest_free (client->hshash);
      client->hshash = NULL;
      r_tls_client_finish_early_data (client);
      if (client->cb.handshake_done != NULL)
        client->cb.handshake_done (client->userdata, client);
      break;
    default:
      r_tls_client_send_alert (client, r_tls_alert_for_error (err));
      break;
  }

  return err;
}

/* Store a post-handshake NewSessionTicket (RFC 8446 4.6.1) as a resumption
 * session: keep the ticket and derive its PSK from our resumption master
 * secret and the ticket nonce. One that we can't keep is ignored (resumption is
 * best-effort). */
static RTLSError
r_tls_client_store_ticket13 (RTLSClient * client, const RTLSParser * parser)
{
  ruint32 lifetime, age_add, max_early_data;
  const ruint8 * nonce, * ticket;
  ruint8 noncelen;
  ruint16 ticketsize;
  RTLSClientSession * s;
  RTLSError err;

  if ((err = r_tls_parser_parse_new_session_ticket13 (parser, &lifetime, &age_add,
        &nonce, &noncelen, &ticket, &ticketsize, &max_early_data)) != R_TLS_ERROR_OK) {
    r_tls_client_send_alert (client, r_tls_alert_for_error (err));
    return err;
  }
  if (lifetime == 0 || ticketsize > R_TLS_CLIENT_HELLO_TICKET_MAX)
    return R_TLS_ERROR_OK;
  if ((s = r_mem_new0 (RTLSClientSession)) == NULL)
    return R_TLS_ERROR_OK;
  if ((s->ticket = r_memdup (ticket, ticketsize)) == NULL) {
    r_free (s);
    return R_TLS_ERROR_OK;
  }
  s->ticketlen = ticketsize;
  s->version = client->version;
  s->suite = client->cs13_suite;
  s->hash = client->cs13_hash;
  s->age_add = age_add;
  s->max_early_data = max_early_data;
  s->obtained = r_tls_client_now (client);
  s->expires = s->obtained + MIN (lifetime, R_TLS13_TICKET_LIFETIME_MAX) * R_SECOND;
  if (!r_tls13_resumption_psk_full (client->cs13_hash, client->version,
        client->sched13.res_master, nonce, noncelen, s->psk)) {
    r_memclear_secure (s->psk, sizeof (s->psk));
    r_free (s->ticket);
    r_free (s);
    return R_TLS_ERROR_OK;
  }
  s->psklen = r_msg_digest_type_size (client->cs13_hash);
  r_ref_init (s, r_tls_client_session_free);

  if (client->new_session != NULL)
    r_tls_client_session_unref (client->new_session);
  client->new_session = s;
  return R_TLS_ERROR_OK;
}

/* We can't go on without the keys that the peer expects from here on. */
static RTLSError
r_tls_client_rotate_write_keys13 (RTLSClient * client)
{
  if (!r_tls13_traffic_update_full (client->cs13_hash, client->version,
          client->sched13.cap, client->sched13.cap) ||
      !r_tls_client_install_keys13 (client, &client->rk_write, client->sched13.cap,
        client->rk_write.epoch + 1)) {
    r_tls_client_send_alert (client, R_TLS_ALERT_TYPE_INTERNAL_ERROR);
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
r_tls_client_send_key_update13 (RTLSClient * client, rboolean request_peer_update)
{
  ruint8 msg[R_DTLS_HS_HDR_SIZE + 1];
  rsize hdrlen;
  RTLSError ret;

  if (client->ku_pending)
    r_tls_client_revive_flight (client);
  if (client->ku_pending || client->rk_write.epoch >= R_DTLS13_EPOCH_MAX || client->self_closed)
    return R_TLS_ERROR_NOT_NEEDED;

  /* DTLS carries the 12-byte handshake header (message_seq continues past the
   * handshake so the peer reassembles it in order); TLS uses the 4-byte one. */
  if (client->dtls13) {
    r_dtls13_write_hs_hdr (msg, (ruint8) R_TLS_HANDSHAKE_TYPE_KEY_UPDATE, 1,
        client->client.msgseq, 0, 1);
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

  if ((ret = r_tls_client_protect_record13 (client, R_TLS_CONTENT_TYPE_HANDSHAKE,
          msg, hdrlen + 1)) != R_TLS_ERROR_OK)
    return ret;

  if (client->dtls13) {
    client->client.msgseq++;
    client->ku_pending = TRUE;
    return R_TLS_ERROR_OK;
  }
  return r_tls_client_rotate_write_keys13 (client);
}

/* Go over to our next keys once the peer has all of the flight that our KeyUpdate is in.
 * If something ahead of it is lost, the peer acknowledges a KeyUpdate that it can't act on
 * yet, and what is lost has to be sent again under the old keys. */
static void
r_tls_client_finish_key_update13 (RTLSClient * client)
{
  if (client->ku_pending && r_ptr_array_size (&client->rtx.flight) == 0) {
    client->ku_pending = FALSE;
    if (r_tls_client_rotate_write_keys13 (client) == R_TLS_ERROR_OK && client->ku_due) {
      client->ku_due = FALSE;
      r_tls_client_send_key_update13 (client, FALSE);
    }
  }
}

/* Get new keys in place of those that have been used half as much as they can be, with @n
 * records about to go out (RFC 8446 5.5, RFC 9147 4.5.3). FALSE if our own can't take them:
 * in DTLS the new ones aren't there until the peer has acknowledged the KeyUpdate. */
static rboolean
r_tls_client_renew_keys13 (RTLSClient * client, rsize n)
{
  rboolean ask = !client->ku_asked && client->rk_read.failed >= client->key_failures / 2;

  if ((ask || client->rk_write.seq + n > client->key_records / 2) &&
      r_tls_client_send_key_update13 (client, ask) == R_TLS_ERROR_OK && ask)
    client->ku_asked = TRUE;
  return client->state == R_TLS_CLIENT_APPDATA && client->rk_write.seq + n <= client->key_records;
}

/* Count a record that isn't from the peer, or was changed on the way. Every one is an
 * attempt to forge one, so there is an end to those with the same key (RFC 9147 4.5.3). */
static void
r_tls_client_count_failure13 (RTLSClient * client, RTLS13RecordKeys * rk)
{
  rk->missed++;
  if (++rk->failed <= client->key_failures)
    return;
  if (rk == &client->rk_read) {
    r_tls_client_send_alert (client, R_TLS_ALERT_TYPE_BAD_RECORD_MAC);
  } else {
    r_crypto_cipher_unref (rk->cipher);
    rk->cipher = NULL;
  }
}

/* Drop what the peer has got from the flight, and send again what it lacks. */
static void
r_tls_client_recv_ack13 (RTLSClient * client, const RTLSParser * parser)
{
  if (r_dtls_rtx_ack (&client->rtx, client->loop, r_dtls13_record_epoch (&client->rk_read, parser),
        parser->fragment.data, parser->fragment.size))
    r_tls_client_resend_lost (client);
  if (!r_dtls_rtx_has (&client->rtx, R_TLS_HANDSHAKE_TYPE_CERTIFICATE) &&
      !r_dtls_rtx_has (&client->rtx, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_VERIFY) &&
      !r_dtls_rtx_has (&client->rtx, R_TLS_HANDSHAKE_TYPE_FINISHED))
    client->answers = 0;
  r_tls_client_finish_key_update13 (client);
}

/* Handle a peer KeyUpdate (RFC 8446 4.6.3): advance our receiving key to the
 * peer's next generation and, when asked, answer with our own KeyUpdate --
 * never itself update_requested, so the exchange cannot loop. The queued reply
 * is flushed by the incoming_data send_out once dispatch returns. */
static RTLSError
r_tls_client_recv_key_update13 (RTLSClient * client, const RTLSParser * parser)
{
  ruint8 request;
  RTLSError err;

  if ((err = r_tls_parser_parse_key_update (parser, &request)) == R_TLS_ERROR_OK &&
      request > R_TLS_KEY_UPDATE_REQUESTED)
    err = R_TLS_ERROR_ILLEGAL_PARAMETER;
  if (err != R_TLS_ERROR_OK) {
    r_tls_client_send_alert (client, r_tls_alert_for_error (err));
    return err;
  }

  if (!r_tls13_traffic_update_full (client->cs13_hash, client->version,
          client->sched13.sap, client->sched13.sap) ||
      !r_tls_client_install_keys13 (client, &client->rk_read, client->sched13.sap,
        client->rk_read.epoch + 1)) {
    r_tls_client_send_alert (client, R_TLS_ALERT_TYPE_INTERNAL_ERROR);
    return R_TLS_ERROR_ENCRYPTION_FAILED;
  }

  if (request == R_TLS_KEY_UPDATE_REQUESTED) {
    client->ku_due = client->ku_pending;
    if ((err = r_tls_client_send_key_update13 (client, FALSE)) != R_TLS_ERROR_NOT_NEEDED)
      return err;
  }
  return R_TLS_ERROR_OK;
}

/* Answer a post-handshake CertificateRequest (RFC 8446 4.6.2): send Certificate
 * echoing the request context, a CertificateVerify when we hold a certificate,
 * and a Finished keyed from the client application-traffic secret. Each request and
 * its answer have the transcript of the handshake before them, and no other request
 * (RFC 8446 4.4). */
static RTLSError
r_tls_client_recv_certificate_request13 (RTLSClient * client, const RTLSParser * parser)
{
  RTLSCertReq13 req = { 0, NULL, 0, NULL };
  RTLSError err;
  ruint8 th[R_TLS13_SECRET_MAX], finkey[R_TLS13_SECRET_MAX], cvd[R_TLS13_SECRET_MAX];
  rsize hlen = r_msg_digest_type_size (client->cs13_hash);
  RMsgDigest * handshake = client->hshash;

  if (R_UNLIKELY (handshake == NULL))
    return R_TLS_ERROR_WRONG_STATE;
  if ((err = r_tls_parser_parse_certificate_request13 (parser, &req)) == R_TLS_ERROR_OK) {
    /* The post-handshake context is server-chosen and non-empty (RFC 8446 4.6.2). */
    if (req.contextlen == 0)
      err = R_TLS_ERROR_ILLEGAL_PARAMETER;
    else if (req.signscheme == NULL)
      err = R_TLS_ERROR_MISSING_EXTENSION;
  }
  if (err != R_TLS_ERROR_OK) {
    r_tls_client_send_alert (client, r_tls_alert_for_error (err));
    return err;
  }

  if ((client->hshash = r_msg_digest_dup (handshake)) == NULL) {
    err = R_TLS_ERROR_OOM;
    goto beach;
  }

  /* Fold the CertificateRequest; our answering flight signs over it. */
  r_tls_client_hs_fold (client, parser->fragment.data, parser->fragment.size);

  if ((err = r_tls_client_send_certificate13 (client,
          r_tls_client_choose_cert_scheme (client, TRUE, req.signscheme, req.signschemecount),
          req.context, req.contextlen)) != R_TLS_ERROR_OK)
    goto beach;

  /* Finished over Transcript-Hash(..CertificateVerify), keyed from the client
   * application-traffic secret (RFC 8446 4.4.4 / 4.6.2). */
  {
    ruint8 finbody[4 + R_TLS13_SECRET_MAX];
    rsize finlen = 0;

    if (!r_msg_digest_get_data (client->hshash, th, hlen, NULL) ||
        !r_tls13_finished_key_full (client->cs13_hash, client->version,
          client->sched13.cap, finkey) ||
        !r_tls13_verify_data (client->cs13_hash, finkey, th, cvd)) {
      err = R_TLS_ERROR_HANDSHAKE_FAILURE;
      goto beach;
    }
    if ((err = r_tls_write_hs_finished (finbody, sizeof (finbody), &finlen,
            cvd, hlen)) == R_TLS_ERROR_OK)
      err = r_tls_client_send_hs13 (client, R_TLS_HANDSHAKE_TYPE_FINISHED, finbody, finlen);
  }
  client->rx_acks.count = 0;    /* this acknowledges the request (RFC 9147 7.1) */
  client->answers++;

beach:
  r_msg_digest_free (client->hshash);
  client->hshash = handshake;
  if (err != R_TLS_ERROR_OK)
    r_tls_client_send_alert (client, R_TLS_ALERT_TYPE_INTERNAL_ERROR);
  return err;
}

static RTLSError
r_tls_client_state_appdata (RTLSClient * client, const RTLSParser * parser)
{
  RBuffer * buf;

  if (parser->content == R_TLS_CONTENT_TYPE_APPLICATION_DATA) {
    if (parser->fragment.size == 0) {
      /* Sent to hide when there is any data (RFC 8446 5.4). */
    } else if ((buf = r_buffer_view (parser->buf, parser->offset, parser->fragment.size)) != NULL) {
      client->cb.appdata (client->userdata, buf, client);
      r_buffer_unref (buf);
    } else if (!r_tls_version_is_dtls (client->version)) {
      /* The rest would look like all there is. */
      r_tls_client_send_alert (client, R_TLS_ALERT_TYPE_INTERNAL_ERROR);
      return R_TLS_ERROR_OOM;
    }
  } else if (parser->content == R_TLS_CONTENT_TYPE_HANDSHAKE) {
    /* Post-handshake messages (1.3): store a NewSessionTicket for resumption,
     * rekey on a KeyUpdate, answer a CertificateRequest (RFC 8446 4.6.2) when we
     * offered post_handshake_auth. We ignore those that offer or ask for another
     * connection ID (RFC 9147 9). */
    RTLSHandshakeType type;
    if (client->tls13 &&
        r_tls_parser_parse_handshake_peek_type (parser, &type) == R_TLS_ERROR_OK) {
      if (type == R_TLS_HANDSHAKE_TYPE_NEW_SESSION_TICKET)
        return r_tls_client_store_ticket13 (client, parser);
      else if (type == R_TLS_HANDSHAKE_TYPE_KEY_UPDATE)
        return r_tls_client_recv_key_update13 (client, parser);
      else if (type == R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST &&
          client->post_handshake_auth)
        return client->self_closed ? R_TLS_ERROR_OK :
            r_tls_client_recv_certificate_request13 (client, parser);
      else if (!client->cid_negotiated || (type != R_TLS_HANDSHAKE_TYPE_REQUEST_CONNECTION_ID &&
            type != R_TLS_HANDSHAKE_TYPE_NEW_CONNECTION_ID)) {
        r_tls_client_send_alert (client, R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE);
        return R_TLS_ERROR_WRONG_TYPE;
      }
    }
  } else if (!r_tls_version_is_dtls (client->version)) {
    r_tls_client_send_alert (client, R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE);
    return R_TLS_ERROR_WRONG_TYPE;
  }

  return R_TLS_ERROR_OK;
}

/* ACK the received handshake records so the peer sends only the rest of its flight again,
 * or stops with one we send no response to (RFC 9147 7); sent protected under the current
 * key. */
static void
r_tls_client_send_ack13 (RTLSClient * client)
{
  ruint8 body[sizeof (ruint16) + R_DTLS13_ACK_MAX * 16];
  RDtls13AckList * acks = &client->rx_acks;
  rsize bodylen = 0, i, n, max = r_dtls13_ack_list_fit (acks, r_tls_client_record_max (client), client->dtls_hs_frag);

  for (i = 0; i < acks->count; i += n) {
    n = MIN (acks->count - i, max);
    if (r_dtls13_write_ack (body, sizeof (body), &bodylen, acks->nums + i, n) == R_TLS_ERROR_OK)
      r_tls_client_protect_record13 (client, R_TLS_CONTENT_TYPE_ACK, body, bodylen);
  }
  /* What comes after the handshake is no flight, and acknowledged once (RFC 9147 7). */
  if (client->state < R_TLS_CLIENT_APPDATA)
    r_dtls13_ack_list_sent (acks);
  else
    acks->count = 0;
}

/* Hand each handshake message that a TLS record ends to the state that takes it. */
static RTLSError
r_tls_client_recv_handshake (RTLSClient * client, const RTLSParser * parser,
    const RTLSClientStateFunc * statefuncs)
{
  RTLSParser msg;
  rsize off = 0;
  RTLSError err;

  do {
    if ((err = r_tls_hs_reassembler_next (&client->hsreasm, parser, &off, &msg)) != R_TLS_ERROR_OK) {
      if (err == R_TLS_ERROR_BUF_TOO_SMALL)     /* the rest is still to come */
        return R_TLS_ERROR_OK;
      r_tls_client_send_alert (client, err == R_TLS_ERROR_OOM ?
          R_TLS_ALERT_TYPE_INTERNAL_ERROR : R_TLS_ALERT_TYPE_DECODE_ERROR);
      return err;
    }
    do {
      err = statefuncs[client->state] (client, &msg);
    } while (err == R_TLS_ERROR_NOT_NEEDED);
    if (err != R_TLS_ERROR_OK || off == parser->fragment.size)
      return err;
    /* The message changed the keys that we read with, so nothing can follow it in the
     * record (RFC 8446 5.1): what does came without the protection of the new ones. */
  } while (!client->tls13 || client->rk_read.cipher == NULL || client->rk_read.seq > 0);

  r_tls_client_send_alert (client, R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE);
  return R_TLS_ERROR_WRONG_TYPE;
}

/* It has no message_seq to go by, but nothing else than our own flight comes before it. */
static RTLSError
r_tls_client_recv_dtls12_change_cipher (RTLSClient * client, const RTLSParser * parser)
{
  RTLSError err;

  if (client->state != R_TLS_CLIENT_CHANGE_CIPHER)
    return R_TLS_ERROR_OK;
  if ((err = r_tls_client_state_change_cipher (client, parser)) == R_TLS_ERROR_OK)
    r_dtls_reassembler_reset (client->reasm);
  return err;
}

/* Whether a message of @type in the clear can come next. */
static rboolean
r_tls_client_takes_message (const RTLSClient * client, RTLSHandshakeType type)
{
  switch (client->state) {
    case R_TLS_CLIENT_SERVER_HELLO:
      return type == R_TLS_HANDSHAKE_TYPE_SERVER_HELLO;
    case R_TLS_CLIENT_CERTIFICATE:
      return type == R_TLS_HANDSHAKE_TYPE_CERTIFICATE;
    case R_TLS_CLIENT_SERVER_HELLO_DONE:
      if (type == R_TLS_HANDSHAKE_TYPE_CERTIFICATE_STATUS)
        return client->ocsp_expected;
      if (type == R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST)
        return !client->cert_requested;
      if (client->ecdhe && client->ecdhe_key == NULL)
        return type == R_TLS_HANDSHAKE_TYPE_SERVER_KEY_EXCHANGE;
      return type == R_TLS_HANDSHAKE_TYPE_SERVER_HELLO_DONE;
    default:
      return TRUE;
  }
}

/* Anyone can send a message in the clear. One that can't come next isn't the server's, so
 * it leaves its place to the one that is instead of ending the handshake. */
static void
r_tls_client_drop_forged (RTLSClient * client, const RTLSParser * parser)
{
  RTLSHandshakeType type;

  if (parser->epoch == 0 && r_dtls_reassembler_peek (client->reasm, &type) &&
      !r_tls_client_takes_message (client, type))
    r_dtls_reassembler_drop (client->reasm);
}

/* Hand the messages of a DTLS handshake record to the state that takes them, in
 * message_seq order and once all of each is there. */
static RTLSError
r_tls_client_recv_dtls_handshake (RTLSClient * client, const RTLSParser * parser,
    const RTLSClientStateFunc * statefuncs)
{
  RTLSParser msg;
  RTLSHandshakeType type;
  ruint16 msgseq;
  rboolean progressed, done = client->state >= R_TLS_CLIENT_APPDATA;
  ruint32 prefix, len, foff, flen;
  rsize queued = r_queue_size (&client->qsend);
  RTLSError err;

  /* All that can come in 1.2 is a HelloRequest, and we don't renegotiate. */
  if (!client->dtls13 && done)
    return R_TLS_ERROR_OK;

  if (client->reasm == NULL && (client->reasm = r_dtls_reassembler_new ()) == NULL)
    return R_TLS_ERROR_OOM;

  if (client->state == R_TLS_CLIENT_SERVER_HELLO && r_tls_client_takes_hello_verify (client)) {
    if ((err = r_tls_parser_parse_handshake_full (parser, &type, &len, &msgseq, &foff, &flen)) != R_TLS_ERROR_OK)
      return err;
    /* A server that keeps nothing of us numbers each request for a cookie 0, and can
     * go on from our message_seq rather than its own. One in fragments can't be put
     * together, as the cookie can be another each time. Anyone can send that or one that
     * is malformed, so neither ends the handshake. */
    if (type == R_TLS_HANDSHAKE_TYPE_HELLO_VERIFY_REQUEST) {
      const ruint8 * cookie;
      ruint8 cookielen;

      if (foff > 0 || flen < len ||
          r_tls_parser_parse_hello_verify_request (parser, &cookie, &cookielen) != R_TLS_ERROR_OK)
        return R_TLS_ERROR_OK;
      if ((err = r_tls_client_recv_hello_verify_request (client, parser->seqno, cookie, cookielen)) == R_TLS_ERROR_OK)
        r_dtls_reassembler_goto (client->reasm, (ruint16) (msgseq + 1));
      else
        r_tls_client_send_alert (client, r_tls_alert_for_error (err));
      return err;
    }
    if (type == R_TLS_HANDSHAKE_TYPE_SERVER_HELLO && client->hello_verified)
      r_dtls_reassembler_goto (client->reasm, msgseq);
  }

  if (r_dtls_rtx_repeat (&client->rtx, client->loop, client->reasm, parser)) {
    r_dtls_rtx_back_off (&client->rtx, client->dtls13, &client->dtls_hs_frag);
    r_tls_client_resend_lost (client);
    return R_TLS_ERROR_OK;
  }

  /* Every answer stays in the flight until it is acknowledged, so a server that only goes
   * on asking would make it grow. Without an ACK for this, it comes again. */
  if (client->answers >= R_TLS_CLIENT_ANSWERS_MAX)
    return R_TLS_ERROR_OK;

  prefix = r_dtls_reassembler_prefix (client->reasm);
  if ((err = r_dtls_reassembler_add (client->reasm, parser)) != R_TLS_ERROR_OK)
    return err;
  r_tls_client_drop_forged (client, parser);
  progressed = r_dtls_reassembler_prefix (client->reasm) > prefix;
  if (progressed && client->dtls13 && !done && r_ptr_array_size (&client->rtx.flight) == 0)
    r_dtls_rtx_progress (&client->rtx, client->loop);
  /* Remember the record number for the ACK we may send once processing settles.
   * The epoch is the one it actually decrypted under -- the current read epoch,
   * or the superseded one if it arrived under the previous-epoch key. A ServerHello
   * is in the clear, and can be in more than one record. Anyone can send those, and
   * would fill the list with what is not acknowledged unless it is used (RFC 9147 7). */
  if (client->rk_read.cipher != NULL || progressed)
    r_dtls13_ack_list_add (&client->rx_acks,
        r_dtls13_record_epoch (&client->rk_read, parser), parser->seqno);

  /* What comes after a ChangeCipherSpec has to come under the keys, so it isn't here yet. */
  while (client->state != R_TLS_CLIENT_CHANGE_CIPHER &&
      (err = r_dtls_reassembler_next (client->reasm, parser->version, &msg)) == R_TLS_ERROR_OK) {
    rboolean plain = client->rk_read.cipher == NULL;

    /* Progress: a new message was reassembled, so our flight was received. 1.2 has no
     * ACKs, so there it is what tells the peer that some of the answer is missing. A
     * ServerHello has yet to tell which one it is. */
    if (client->tls13 && !done)
      r_dtls_rtx_progress (&client->rtx, client->loop);
    progressed = TRUE;
    do {
      err = statefuncs[client->state] (client, &msg);
    } while (err == R_TLS_ERROR_NOT_NEEDED);
    r_tls_parser_clear (&msg);
    if (err < R_TLS_ERROR_OK)
      return err;
    if (plain && client->rk_read.cipher != NULL)
      r_dtls_reassembler_reset (client->reasm);
    r_tls_client_drop_forged (client, parser);
  }
  if (err != R_TLS_ERROR_OK && err != R_TLS_ERROR_BUF_TOO_SMALL)
    return err;

  /* A response flight acknowledges the received records implicitly. Otherwise we
   * ACK only when the record could not be processed in order -- a gap in the
   * flight (this record isn't the next piece of it) or a post-handshake message -- so the
   * peer retransmits just the missing pieces (RFC 9147 7.1) rather than being
   * prompted after every in-order record. And when so much has come that it sends no more
   * of the flight before it has one (RFC 9147 5.8.3). The ACK needs a write key, so it is
   * held until one is installed (the pre-key ClientHello / HRR exchange is
   * covered by the peer's own retransmit timer). Nor can it go out under the keys for
   * early data, as they are older than those of what it is for (RFC 9147 7). */
  if (!done && r_queue_size (&client->qsend) > queued)
    client->rx_acks.count = 0;
  else if (client->rk_write.epoch > 1 && (!progressed || done || r_dtls13_ack_list_is_due (&client->rx_acks)) &&
      client->state < R_TLS_CLIENT_CLOSED)
    r_tls_client_send_ack13 (client);
  return R_TLS_ERROR_OK;
}

static rboolean r_tls_client_recv (RTLSClient * client, RBuffer * buffer);

/* Replay records that were buffered before their keys existed, now that the read
 * epoch may have advanced (RFC 9147 4.2.1). Records still ahead of the installed
 * epoch are left queued for a later advance. In 1.2 that is once we read with keys,
 * and once we are done if it is application data. */
static void
r_tls_client_replay_deferred (RTLSClient * client, RTLSClientState oldstate)
{
  RQueue ready = R_QUEUE_INIT;
  RBuffer * rec;

  if (client->rk_read.cipher != NULL) {
    r_dtls13_take_deferred (&client->deferred, client->rk_read.epoch, &ready);
  } else if (client->state != oldstate &&
      (client->state == R_TLS_CLIENT_FINISHED || client->state == R_TLS_CLIENT_APPDATA)) {
    while ((rec = r_queue_pop (&client->deferred)) != NULL) {
      if (r_queue_push (&ready, rec) == NULL)
        r_buffer_unref (rec);
    }
  }
  while ((rec = r_queue_pop (&ready)) != NULL) {
    r_tls_client_recv (client, rec);
    r_buffer_unref (rec);
  }
}

static rboolean
r_tls_client_recv (RTLSClient * client, RBuffer * buffer)
{
  static RTLSClientStateFunc statefuncs[] = {
    r_tls_client_state_error,
    r_tls_client_state_server_hello,
    r_tls_client_state_certificate,
    r_tls_client_state_server_hello_done,
    r_tls_client_state_change_cipher,
    r_tls_client_state_finished,
    r_tls_client_state_appdata,
    r_tls_client_state_closed,
    r_tls_client_state_error,
  };
  /* Zero-init: a record that fails init_buffer never sets parser.buf, and the
   * post-loop r_tls_parser_clear must not free an uninitialised pointer. */
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSClientState oldstate;
  RTLSError err;
  rboolean dtls, held, heard = FALSE;

  /* What comes after a close_notify is ignored (RFC 8446 6.1). */
  if (client->peer_closed)
    return TRUE;

  oldstate = client->state;

  dtls = r_tls_version_is_dtls (client->version);

  held = client->inbuf != NULL;
  if (R_UNLIKELY (!r_tls_inbuf_add (&client->inbuf, buffer))) {
    r_tls_client_send_alert (client, R_TLS_ALERT_TYPE_INTERNAL_ERROR);
    return FALSE;
  }

  /* Once Connection IDs are negotiated, incoming protected records carry our CID,
   * so the parser needs its length to locate the sequence number and payload. That can
   * be for what comes along with the ServerHello, or ahead of it. */
  if (client->cid_negotiated || client->state == R_TLS_CLIENT_SERVER_HELLO)
    parser.cidlen = client->cid_rxlen;

  for (err = r_tls_parser_init_buffer (&parser, client->inbuf);
      err == R_TLS_ERROR_OK;
      err = r_tls_parser_init_next (&parser, &client->inbuf)) {
    rsize size = parser.fragment.size, inner = 0;

    r_buffer_unref (client->inbuf);
    client->inbuf = NULL;
    client->more = r_buffer_get_size (parser.buf) > parser.recsize;

    /* A record that overtook the ServerHello waits for it (RFC 9147 4.2.1). A session
     * without 1.3 has no use for one. */
    if (dtls && r_dtls13_is_unified_hdr ((ruint8) parser.content) && client->rk_read.cipher == NULL) {
      if (client->dtls13 && client->state == R_TLS_CLIENT_SERVER_HELLO)
        r_dtls_defer_record (&client->deferred, &parser);
      continue;
    }

    client->recordver = parser.version;

    /* Nobody has encrypted this. */
    if (dtls && parser.epoch == 0 && parser.content == R_TLS_CONTENT_TYPE_APPLICATION_DATA)
      continue;

    if (client->tls13 && parser.fragment.size > R_TLS13_MAX_CIPHERTEXT) {
      if (!dtls)
        r_tls_client_send_alert (client, R_TLS_ALERT_TYPE_RECORD_OVERFLOW);
      continue;
    }

    if (client->dtls13) {
      /* DTLS 1.3: protected records use the unified header (its first byte has
       * the 001 fixed bits); deprotect them once read keys are installed. */
      if (client->rk_read.cipher != NULL &&
          r_dtls13_is_unified_hdr ((ruint8) parser.content)) {
        /* Select the read key by the header's epoch bits: the current epoch, or
         * the one just superseded so records still in flight under it keep
         * decrypting after a KeyUpdate (RFC 9147 6.1). A record for the epoch we
         * are about to install is buffered for replay (4.2.1); anything else we
         * cannot key. */
        RTLS13RecordKeys * rk;
        if (parser.epoch == (client->rk_read.epoch & 0x03)) {
          rk = &client->rk_read;
        } else if (client->rk_read_prev.cipher != NULL &&
            parser.epoch == (client->rk_read_prev.epoch & 0x03)) {
          rk = &client->rk_read_prev;
        } else {
          if (parser.epoch == ((client->rk_read.epoch + 1) & 0x03))
            r_dtls_defer_record (&client->deferred, &parser);
          continue;
        }
        if ((err = r_dtls_parser_unprotect13 (&parser, rk)) != R_TLS_ERROR_OK) {
          /* DTLS silently discards records that fail to deprotect (RFC 9147 4.5.2). */
          R_LOG_TRACE ("DTLS 1.3 record unprotect returned: %d (dropped)", err);
          if (err == R_TLS_ERROR_INVALID_MAC)
            r_tls_client_count_failure13 (client, rk);
          err = R_TLS_ERROR_OK;
          continue;
        }
        inner = size - R_TLS13_AEAD_TAG_SIZE;
        /* Drop replays / too-old records once authenticated (RFC 9147 4.5.1). */
        if (!r_dtls13_replay_check (rk, parser.seqno))
          continue;
        rk->seq = MAX (rk->seq, parser.seqno + 1);     /* RFC 9147 4.2.2 */
        rk->missed = 0;
        heard = TRUE;
        if (rk->epoch >= R_DTLS13_EPOCH_APPLICATION &&
            (parser.content == R_TLS_CONTENT_TYPE_APPLICATION_DATA || parser.content == R_TLS_CONTENT_TYPE_HANDSHAKE))
          client->served = TRUE;
      } else if (client->rk_read.cipher != NULL || parser.epoch != 0 ||
          parser.content == R_TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC) {
        /* All that follows the ServerHello is protected, so this can come from anyone. */
        R_LOG_TRACE ("Unprotected DTLS 1.3 record, type %u (dropped)", (ruint) parser.content);
        continue;
      }
    } else if (!dtls && client->version == R_TLS_VERSION_TLS_1_3 &&
        client->state < R_TLS_CLIENT_APPDATA && r_tls13_is_compat_change_cipher (&parser)) {
      continue;
    } else if (client->tls13) {
      if (client->rk_read.cipher != NULL &&
          parser.content == R_TLS_CONTENT_TYPE_APPLICATION_DATA) {
        if ((err = r_tls_parser_unprotect13 (&parser, client->rk_read.cipher,
                client->rk_read.iv, client->rk_read.ivlen,
                client->rk_read.seq)) != R_TLS_ERROR_OK) {
          R_LOG_WARNING ("1.3 record unprotect returned: %d", err);
          r_tls_client_send_alert (client, err == R_TLS_ERROR_WRONG_TYPE ?
              R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE : R_TLS_ALERT_TYPE_BAD_RECORD_MAC);
          continue;
        }
        client->rk_read.seq++;
        inner = size - R_TLS13_AEAD_TAG_SIZE;
      } else if (client->rk_read.cipher != NULL) {
        /* All that follows the ServerHello is protected, so this can come from anyone. */
        r_tls_client_send_alert (client, R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE);
        continue;
      }
    } else {
      /* What isn't under the keys that we read with can come from anyone. TLS ends the
       * session (RFC 5246 7.2.2); DTLS discards the record and keeps the association
       * (RFC 6347 4.1.2.7). */
      if (r_tls_parser_is_dtls (&parser) != dtls) {
        if (!dtls)
          r_tls_client_send_alert (client, R_TLS_ALERT_TYPE_PROTOCOL_VERSION);
        continue;
      }
      if (dtls && parser.epoch != client->server.epoch) {
        if (parser.epoch == 1)
          r_dtls_defer_record (&client->deferred, &parser);
        continue;
      }
      /* It can overtake the Finished, but has to wait for it (RFC 6347 4.2.4). */
      if (dtls && parser.content == R_TLS_CONTENT_TYPE_APPLICATION_DATA &&
          client->state == R_TLS_CLIENT_FINISHED) {
        r_dtls_defer_record (&client->deferred, &parser);
        continue;
      }

      /* TLS carries no explicit record sequence number; feed the running read
       * counter to the MAC. (DTLS reads epoch/seqno from the record header.) */
      if (!dtls)
        parser.seqno = client->server.seqno;

      if ((err = client->decrypt (&parser, client->server.cipher, client->server.hmac,
              client->encrypt_then_mac, client->server.fixediv)) != R_TLS_ERROR_OK) {
        R_LOG_WARNING ("Decryption returned: %d", err);
        if (!dtls)
          r_tls_client_send_alert (client, R_TLS_ALERT_TYPE_BAD_RECORD_MAC);
        continue;
      }
      /* Nothing vouches for the sequence number before the epoch that has keys. */
      if (dtls && parser.epoch > 0 && !r_dtls_replay_check (&client->server.replay_max,
            &client->server.replay_bitmap, parser.seqno))
        continue;
    }

    client->server.seqno++;

    if (inner > R_TLS_MAX_PLAINTEXT + 1 || parser.fragment.size > R_TLS_MAX_PLAINTEXT) {
      if (!dtls)
        r_tls_client_send_alert (client, R_TLS_ALERT_TYPE_RECORD_OVERFLOW);
      continue;
    }

    /* Only application data can be empty (RFC 5246 6.2.1, RFC 8446 5.4). */
    if (parser.fragment.size == 0 && parser.content != R_TLS_CONTENT_TYPE_APPLICATION_DATA) {
      if (!dtls)
        r_tls_client_send_alert (client, R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE);
      continue;
    }

    /* Honour a negotiated record_size_limit (RFC 8449): a post-handshake record
     * whose plaintext -- in 1.3 with the content-type byte and padding -- exceeds the
     * limit we advertised is a fatal record_overflow. The handshake flight is exempt (see
     * r_tls_client_protect_record13), and can also come later in DTLS. */
    if (client->state == R_TLS_CLIENT_APPDATA &&
        (!client->dtls13 || r_dtls13_record_epoch (&client->rk_read, &parser) >= R_DTLS13_EPOCH_APPLICATION) &&
        client->record_size_limit != 0 && client->peer_record_size_limit != 0 &&
        MAX (inner, parser.fragment.size) > (rsize) client->record_size_limit) {
      r_tls_client_send_alert (client, R_TLS_ALERT_TYPE_RECORD_OVERFLOW);
      err = R_TLS_ERROR_RECORD_OVERFLOW;
      break;
    }

    if (parser.content == R_TLS_CONTENT_TYPE_ALERT) {
      RTLSAlertLevel alevel;
      RTLSAlertType atype;

      if (r_tls_parser_parse_alert (&parser, &alevel, &atype) == R_TLS_ERROR_OK) {
        R_LOG_WARNING ("Received Alert, %.2x %.2x", alevel, atype);
        if (r_tls_alert_is_error (client->tls13 || client->min_version == R_TLS_VERSION_TLS_1_3,
              alevel, atype)) {
          if (client->state < R_TLS_CLIENT_CLOSED) {
            r_tls_client_change_state (client, R_TLS_CLIENT_ERROR);
            if (client->cb.error != NULL)
              client->cb.error (client->userdata, atype, client);
          }
        } else if (atype == R_TLS_ALERT_TYPE_CLOSE_NOTIFY &&
            client->state < R_TLS_CLIENT_CLOSED) {
          if (client->half_close && !dtls && client->state == R_TLS_CLIENT_APPDATA &&
              !client->self_closed) {
            client->peer_closed = TRUE;
          } else {
            /* Respond with our own close_notify (RFC 5246 7.2.1). */
            r_tls_client_emit_alert (client, R_TLS_ALERT_LEVEL_WARNING,
                R_TLS_ALERT_TYPE_CLOSE_NOTIFY);
            r_tls_client_change_state (client, R_TLS_CLIENT_CLOSED);
            r_tls_client_send_out (client);
          }
          /* Surface the orderly close to the application. */
          if (client->cb.closed != NULL)
            client->cb.closed (client->userdata, client);
          if (client->peer_closed)
            break;
        }
      } else if (!dtls) {
        r_tls_client_send_alert (client, R_TLS_ALERT_TYPE_DECODE_ERROR);
      }
      continue;
    }

    /* A DTLS 1.3 ACK acknowledges individual records of our flight: drop the
     * acknowledged ones and stop retransmitting once the flight is empty
     * (RFC 9147 7.2). */
    if (client->version == R_TLS_VERSION_DTLS_1_3 &&
        parser.content == R_TLS_CONTENT_TYPE_ACK) {
      r_tls_client_recv_ack13 (client, &parser);
      continue;
    }

    if (parser.content == R_TLS_CONTENT_TYPE_HANDSHAKE) {
      err = dtls ? r_tls_client_recv_dtls_handshake (client, &parser, statefuncs) :
          r_tls_client_recv_handshake (client, &parser, statefuncs);
    } else if (dtls && !client->dtls13 && client->state <= R_TLS_CLIENT_CHANGE_CIPHER &&
        parser.content == R_TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC) {
      err = r_tls_client_recv_dtls12_change_cipher (client, &parser);
    } else if (dtls && client->state < R_TLS_CLIENT_APPDATA) {
      /* Nothing else has a place in the handshake, and it can come from anyone. */
      R_LOG_TRACE ("DTLS record of type %u in the handshake (dropped)", (ruint) parser.content);
    } else if (client->hsreasm.size > 0) {
      /* Nothing can come between the records of a message (RFC 8446 5.1). */
      r_tls_client_send_alert (client, R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE);
      err = R_TLS_ERROR_WRONG_TYPE;
    } else {
      do {
        err = statefuncs[client->state] (client, &parser);
      } while (err == R_TLS_ERROR_NOT_NEEDED);
    }

    /* Nothing comes of the handshake now, so don't leave the peer waiting. */
    if (R_UNLIKELY (err < R_TLS_ERROR_OK) && !dtls && client->state < R_TLS_CLIENT_APPDATA)
      r_tls_client_send_alert (client, r_tls_alert_for_error (err));
  }

  r_tls_parser_clear (&parser);

  /* DTLS preserves the association: what can't be read is dropped along with the rest of
   * its datagram, as no record goes on in the next (RFC 6347 4.1.1, 4.1.2.7). */
  if (err == R_TLS_ERROR_BUF_TOO_SMALL && !dtls) {
    /* The rest of the record is still to come. */
    if (!held && !r_tls_inbuf_hold (&client->inbuf))
      r_tls_client_send_alert (client, R_TLS_ALERT_TYPE_INTERNAL_ERROR);
  } else {
    if (err < R_TLS_ERROR_OK && !dtls)      /* the record layer failed */
      r_tls_client_send_alert (client, r_tls_alert_for_error (err));
    if (client->inbuf != NULL) {
      r_buffer_unref (client->inbuf);
      client->inbuf = NULL;
    }
  }
  client->more = client->inbuf != NULL;
  if (client->tls13 && client->state == R_TLS_CLIENT_APPDATA) {
    if (heard)
      r_tls_client_revive_flight (client);
    r_tls_client_renew_keys13 (client, 1);
  }
  if (!r_tls_client_send_out (client)) {
    if (client->cb.error != NULL)
      client->cb.error (client->userdata, R_TLS_ALERT_TYPE_INTERNAL_ERROR, client);
    return FALSE;
  }
  r_tls_client_replay_deferred (client, oldstate);

  return err >= R_TLS_ERROR_OK || err == R_TLS_ERROR_BUF_TOO_SMALL;
}

rboolean
r_tls_client_incoming_data (RTLSClient * client, RBuffer * buffer)
{
  rboolean ret;

  if (R_UNLIKELY (client == NULL)) return FALSE;
  if (R_UNLIKELY (buffer == NULL)) return FALSE;

  /* A callback may drop the last reference. */
  r_tls_client_ref (client);
  ret = r_tls_client_recv (client, buffer);
  r_tls_client_unref (client);

  return ret;
}

rboolean
r_tls_client_has_input (const RTLSClient * client)
{
  return client->more;
}

static RTLSError
r_tls_client_send_appdata_one (RTLSClient * client, const ruint8 * data, rsize size)
{
  RBuffer * rec;
  RMemMapInfo out = R_MEM_MAP_INFO_INIT;
  RTLSError ret = R_TLS_ERROR_OOM;
  rboolean dtls = r_tls_version_is_dtls (client->version);
  rsize recsize = (dtls ? R_DTLS_RECORD_HDR_SIZE : R_TLS_RECORD_HDR_SIZE) + size;

  if ((rec = r_buffer_new_alloc (NULL, recsize, NULL)) != NULL) {
    if (r_buffer_map (rec, &out, R_MEM_MAP_WRITE)) {
      if (dtls)
        ret = r_dtls_write_application_data (out.data, out.size, NULL,
            client->version, client->client.epoch, client->client.seqno, data, size);
      else
        ret = r_tls_write_application_data (out.data, out.size, NULL,
            client->version, data, size);
      r_buffer_unmap (rec, &out);
    }
    if (ret == R_TLS_ERROR_OK) {
      r_buffer_set_size (rec, recsize);
      ret = r_tls_client_send_record (client, rec);
    }
    r_buffer_unref (rec);
  }

  return ret;
}

static RTLSError
r_tls_client_queue_appdata (RTLSClient * client, RBuffer * buffer)
{
  RMemMapInfo in = R_MEM_MAP_INFO_INIT;
  RTLSError ret;
  rsize max, off = 0;

  if (R_UNLIKELY (!r_buffer_map (buffer, &in, R_MEM_MAP_READ)))
    return R_TLS_ERROR_OOM;

  max = r_tls_client_record_max (client);
  do {
    rsize chunk = MIN (in.size - off, max);

    if (!client->tls13)
      ret = r_tls_client_send_appdata_one (client, in.data + off, chunk);
    /* DTLS gets no new keys on the way, so these have to do for all that is left. */
    else if (r_tls_client_renew_keys13 (client, client->dtls13 ? (in.size - off - chunk + max - 1) / max + 1 : 1))
      ret = r_tls_client_protect_record13_one (client, R_TLS_CONTENT_TYPE_APPLICATION_DATA,
          in.data + off, chunk);
    else
      ret = R_TLS_ERROR_WRONG_STATE;
    off += chunk;
  } while (ret == R_TLS_ERROR_OK && off < in.size);
  r_buffer_unmap (buffer, &in);
  return ret;
}

rboolean
r_tls_client_send_appdata (RTLSClient * client, RBuffer * buffer)
{
  RTLSError ret;

  if (R_UNLIKELY (client == NULL || buffer == NULL)) return FALSE;
  if (R_UNLIKELY (client->state != R_TLS_CLIENT_APPDATA || client->self_closed)) return FALSE;

  r_tls_client_ref (client);     /* a callback may drop the last one */
  ret = r_tls_client_queue_appdata (client, buffer);
  /* There can be a KeyUpdate to send even if the data has to wait for it. */
  if (!r_tls_client_send_out (client))
    ret = R_TLS_ERROR_QUEUE_FULL;
  r_tls_client_unref (client);
  return ret == R_TLS_ERROR_OK;
}

rboolean
r_tls_client_key_update (RTLSClient * client, rboolean request_peer_update)
{
  rboolean ret;

  if (R_UNLIKELY (client == NULL)) return FALSE;
  /* KeyUpdate is a TLS 1.3 post-handshake message; the record keys must be
   * installed, i.e. the session established. */
  if (R_UNLIKELY (!client->tls13 || client->state != R_TLS_CLIENT_APPDATA))
    return FALSE;

  r_tls_client_ref (client);     /* a callback may drop the last one */
  ret = r_tls_client_send_key_update13 (client, request_peer_update) == R_TLS_ERROR_OK;
  /* An earlier one can go out once more instead. */
  if (!r_tls_client_send_out (client))
    ret = FALSE;
  r_tls_client_unref (client);
  return ret;
}

rboolean
r_tls_client_close (RTLSClient * client)
{
  if (R_UNLIKELY (client == NULL)) return FALSE;
  /* Only an established session can be cleanly closed; a second call is a
   * no-op. */
  if (client->state != R_TLS_CLIENT_APPDATA || client->self_closed) return FALSE;

  if (r_tls_client_emit_alert (client, R_TLS_ALERT_LEVEL_WARNING,
        R_TLS_ALERT_TYPE_CLOSE_NOTIFY) != R_TLS_ERROR_OK)
    return FALSE;

  if (client->half_close && !client->peer_closed && !r_tls_version_is_dtls (client->version))
    client->self_closed = TRUE;
  else
    r_tls_client_change_state (client, R_TLS_CLIENT_CLOSED);
  return r_tls_client_send_out (client);
}

RTLSError
r_tls_client_export_keying_material (const RTLSClient * client,
    ruint8 * material, rsize size, const rchar * label, rsize len,
    const ruint8 * ctx, rsize ctxsize)
{
  ruint8 ctxlen[sizeof (ruint16)];

  if (R_UNLIKELY (client == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (material == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (size == 0)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (label == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (len == 0)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (ctx == NULL && ctxsize != 0)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (client->state < (client->tls13 ? R_TLS_CLIENT_APPDATA : R_TLS_CLIENT_CHANGE_CIPHER) ||
        client->state == R_TLS_CLIENT_ERROR))
    return R_TLS_ERROR_WRONG_STATE;

  if (client->tls13)
    return r_tls13_schedule_export (&client->sched13, label, len, ctx, ctxsize,
        material, size) ? R_TLS_ERROR_OK : R_TLS_ERROR_INVAL;

  if (ctxsize > RUINT16_MAX)
    return R_TLS_ERROR_INVAL;
  r_store_be16 (ctxlen, (ruint16) ctxsize);
  return client->prf (material, size,
      client->mastersecret, sizeof (client->mastersecret), label, len,
      client->clirandom, (rsize)R_TLS_HELLO_RANDOM_BYTES,
      client->servrandom, (rsize)R_TLS_HELLO_RANDOM_BYTES,
      ctx != NULL ? ctxlen : NULL, sizeof (ctxlen), ctx, ctxsize, NULL);
}

rboolean
r_tls_client_get_timed_out (const RTLSClient * client)
{
  return client != NULL && client->timed_out;
}

RTLSVersion
r_tls_client_get_version (const RTLSClient * client)
{
  return client->version;
}

const RTLSCipherSuiteInfo *
r_tls_client_get_cipher_suite (const RTLSClient * client)
{
  return client->csinfo;
}

RCryptoCert *
r_tls_client_get_peer_cert (const RTLSClient * client)
{
  return client->peer_cert;
}

RSRTPCipherSuite
r_tls_client_get_dtls_srtp_profile (const RTLSClient * client)
{
  return client->dtls_srtp_profile;
}

const rchar *
r_tls_client_get_alpn_selected (const RTLSClient * client, rsize * len)
{
  if (len != NULL)
    *len = (client != NULL) ? client->alpn_selected_len : 0;
  return (client != NULL) ? client->alpn_selected : NULL;
}
