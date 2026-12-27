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
#ifndef __R_NET_PROTO_TLS_PRIV_H__
#define __R_NET_PROTO_TLS_PRIV_H__

#if !defined(RLIB_COMPILATION)
#error "rtls-private.h should only be used internally in rlib!"
#endif

#include <rlib/net/proto/rtls.h>
#include <rlib/net/proto/rtls12.h>
#include <rlib/net/proto/rtls13.h>
#include <rlib/crypto/recurve.h>
#include <rlib/crypto/rdh.h>
#include <rlib/crypto/rkey.h>
#include <rlib/crypto/rmsgdigest.h>
#include <rlib/rrand.h>
#include <rlib/rtime.h>
#include <rlib/rtypes.h>
#include <rlib/rclock.h>
#include <rlib/rbuffer.h>
#include <rlib/ev/revloop.h>
#include <rlib/data/rptrarray.h>
#include <rlib/data/rqueue.h>

R_BEGIN_DECLS

/* --- DTLS flight retransmission (RFC 6347 4.2.4, RFC 9147 5.8) + ACKs (RFC 9147 7) ---
 * The handshake retransmits its last flight on a timer with exponential backoff
 * until the peer's response (or an ACK) confirms delivery. */
#define R_DTLS_RTX_INITIAL      (R_SECOND)        /* initial retransmit timeout, and the least */
#define R_DTLS_RTX_MAX          (60 * R_SECOND)   /* backoff ceiling */
#define R_DTLS_RTX_TRIES        8                 /* give up after this many */
#define R_DTLS_RTX_WHOLE        3                 /* back off to smaller records after this many */
#define R_DTLS_RTX_FRAGMENT     1100              /* of a message then, which fits the smallest IPv6 MTU */
#define R_DTLS13_ACK_MAX          64                /* record numbers tracked for ACKs */
#define R_DTLS13_WINDOW           10                /* records in a single transmission (RFC 9147 5.8.3) */

/* One captured flight record. It goes out in the same epoch each time, but as a record
 * of its own (RFC 6347 4.2.2, RFC 9147 4.2.1, 5.2): the peer drops a number that it has
 * seen. An ACK with any of the numbers is for this. */
typedef struct {
  RBuffer * rec;                          /* plaintext, without a header if protected in 1.3 */
  ruint64 epoch;
  ruint64 seq[R_DTLS_RTX_TRIES + 1];
  ruint nseq;
  rboolean lost;                          /* to be sent, again or for the first time */
} RDtlsFlightRec;

/* Per-endpoint retransmission state. The outstanding flight is captured as it is
 * emitted; a timer re-sends the un-ACKed records with exponential backoff until
 * the peer confirms delivery. */
typedef struct {
  RPtrArray flight;                       /* RDtlsFlightRec* of the outstanding flight */
  RClockEntry * timer;
  RClockTime sent;                        /* when the flight first went out, or none */
  RClockTimeDiff timeout;                 /* kept until a flight gets through at once */
  RClockTimeDiff wait;                    /* instead of that, once an ACK was for part of it */
  rboolean resent;                        /* the flight has not got through at once */
  ruint tries;                            /* over R_DTLS_RTX_TRIES once given up on */
  rboolean capturing;                     /* accumulate emitted records into the flight */
  rboolean paced;                         /* 1.3, so a large flight goes out bit by bit */
  rsize window;                           /* how many records of it can be under way then */
  rboolean fresh;                         /* the flight has got more since the timer was armed */
  rint32 answers;                           /* message_seq that ends what the flight answers, or -1 */
  ruint8 answers_type;
  ruint32 answers_len;
  ruint repeats;                          /* how often that has come again without protection */
} RDtlsRtx;

R_API_HIDDEN void r_dtls_rtx_init (RDtlsRtx * rtx);
/* Cancel any timer and release the flight (teardown). */
R_API_HIDDEN void r_dtls_rtx_clear (RDtlsRtx * rtx, REvLoop * loop);
/* Add @rec, sent as record @epoch/@seq, to the flight when capturing is enabled. FALSE if it
 * isn't there after that. If there is no room for it now, @later is TRUE: it isn't to be sent
 * then, but is one of those that are lost. */
R_API_HIDDEN rboolean r_dtls_rtx_capture (RDtlsRtx * rtx, RBuffer * rec,
    ruint64 epoch, ruint64 seq, rboolean * later);
/* The last one that was added didn't go out after all. */
R_API_HIDDEN void r_dtls_rtx_uncapture (RDtlsRtx * rtx);
/* Add the DTLSPlaintext @rec if it is one that belongs to a flight. TRUE if it is to be sent
 * later, as above. */
R_API_HIDDEN rboolean r_dtls_rtx_capture_record (RDtlsRtx * rtx, RBuffer * rec);
/* The next record to be sent, again or for the first time, that is at @i or after it. NULL if
 * there is none, or no room for it now. It is no longer lost after that. */
R_API_HIDDEN RDtlsFlightRec * r_dtls_rtx_next_lost (RDtlsRtx * rtx, rsize * i);
/* The timer fired. TRUE if that was for the rest of a flight which is too large to be sent at
 * once: the peer hasn't acknowledged any of it, but doesn't have to, so go on with it. */
R_API_HIDDEN rboolean r_dtls_rtx_more (RDtlsRtx * rtx);
/* @rec went out once more, as record @seq. */
R_API_HIDDEN void r_dtls_rtx_sent (RDtlsFlightRec * rec, ruint64 seq);
/* Arm the retransmit timer for the captured flight, if not already armed. What is new in
 * the flight gives all of it as many tries as at first. If the handshake goes on with more
 * from the peer (@more), there is one without a flight too: it can stop halfway, and what has
 * come of its flight has confirmed ours. That one is short the first time, for an ACK of what
 * has come (RFC 9147 7.1). */
R_API_HIDDEN void r_dtls_rtx_arm (RDtlsRtx * rtx, REvLoop * loop, rboolean more,
    REvFunc fire, rpointer ep);
/* The peer confirmed the flight: cancel the timer and drop the flight. If it was sent only
 * once, the time that it took is what the next one is given (RFC 9147 5.8.2). */
R_API_HIDDEN void r_dtls_rtx_cancel (RDtlsRtx * rtx, REvLoop * loop);
/* More has come of the peer's flight, which confirms ours. The wait for the rest goes on
 * from the first of it, unless it has been over once. */
R_API_HIDDEN void r_dtls_rtx_progress (RDtlsRtx * rtx, REvLoop * loop);
/* Drop from the flight the records acknowledged by the ACK message body @ack
 * (@acklen bytes: a uint16 length then 16-byte record numbers, RFC 9147 7), which came in
 * a record of @epoch, and cancel if that is all of them. Scans the body directly, so it
 * handles an ACK of any length. TRUE if it shows that others are lost, which are to be sent
 * again now (RFC 9147 7.2). The rest may be under way, and is given as long as the ACK
 * took: stops the timer, for r_dtls_rtx_arm to start it with that. */
R_API_HIDDEN rboolean r_dtls_rtx_ack (RDtlsRtx * rtx, REvLoop * loop, ruint64 epoch,
    const ruint8 * ack, rsize acklen);
/* Whether a message of @type that went out under 1.3 keys is still to be acknowledged. */
R_API_HIDDEN rboolean r_dtls_rtx_has (RDtlsRtx * rtx, RTLSHandshakeType type);
/* Whether anything from before @epoch is still to be acknowledged. */
R_API_HIDDEN rboolean r_dtls_rtx_has_before (RDtlsRtx * rtx, ruint64 epoch);
/* Drop the messages of @type, sent under 1.3 keys, as the peer has answered them. */
R_API_HIDDEN void r_dtls_rtx_answered (RDtlsRtx * rtx, REvLoop * loop, RTLSHandshakeType type);
/* The timer fired: double the backoff (capped) for when the flight is out again. FALSE
 * if that has been tried often enough, which leaves the flight to a late ACK or
 * r_dtls_rtx_revive. */
R_API_HIDDEN rboolean r_dtls_rtx_retry (RDtlsRtx * rtx);
/* What is too large for the path is lost every time, and that isn't known unless the size is
 * set (RFC 6347 4.1.1.1, RFC 9147 4.4). So if @frag is 0, go over to fragments once the flight
 * has gone out often enough, whether that was for the timer or for the peer. */
R_API_HIDDEN void r_dtls_rtx_back_off (RDtlsRtx * rtx, rboolean dtls13, ruint16 * frag);
/* There is reason to try once more. TRUE if the flight had been given up on, and is to be sent
 * again now. */
R_API_HIDDEN rboolean r_dtls_rtx_revive (RDtlsRtx * rtx);
/* The DTLSPlaintext @rec with another sequence number. */
R_API_HIDDEN RBuffer * r_dtls_record_renumber (RBuffer * rec, ruint64 seq);

/* The epoch of a record that was read with @cur, or with keys from before that. */
R_API_HIDDEN ruint64 r_dtls13_record_epoch (const RTLS13RecordKeys * cur,
    const RTLSParser * parser);

/* What has come of the peer's flight. An ACK is for all of it, so that one that is lost
 * makes no difference (RFC 9147 7.1). */
typedef struct {
  RDtls13RecordNumber nums[R_DTLS13_ACK_MAX];   /* in increasing order */
  rboolean sent[R_DTLS13_ACK_MAX];              /* has been in an ACK */
  ruint count;
} RDtls13AckList;

/* If there is no room for it, one that has been in an ACK makes way. */
R_API_HIDDEN void r_dtls13_ack_list_add (RDtls13AckList * acks, ruint64 epoch, ruint64 seq);
/* How many numbers an ACK can have, in a record of up to @recmax that isn't larger than one
 * with a handshake fragment of @frag, if that is set. When that isn't all of them, those that
 * have been in an ACK are left out. */
R_API_HIDDEN rsize r_dtls13_ack_list_fit (RDtls13AckList * acks, rsize recmax, rsize frag);
/* All of them have been in an ACK. */
R_API_HIDDEN void r_dtls13_ack_list_sent (RDtls13AckList * acks);
/* Whether there are so many without one that the peer can be waiting for it to go on. */
R_API_HIDDEN rboolean r_dtls13_ack_list_is_due (const RDtls13AckList * acks);

/* --- DTLS handshake reassembly (RFC 6347 4.2.3, RFC 9147 5.5) -----------------
 * Buffers fragmented / out-of-order handshake messages keyed by message_seq and
 * hands them to the state machine as complete messages in message_seq order. */
#define R_DTLS_REASM_SLOTS      8       /* concurrent pending messages */
#define R_DTLS_REASM_RANGES     16      /* fragment intervals per message */
#define R_DTLS_MAX_HANDSHAKE    0x10000 /* cap a reassembled message (64 KiB) */

typedef struct {
  rboolean active;
  rboolean complete;
  ruint16 msgseq;
  ruint16 epoch;                          /* low epoch bits the fragments arrived under */
  ruint8 type;
  ruint32 len;                            /* total message body length */
  ruint8 * msg;                           /* R_DTLS_HS_HDR_SIZE + len; header + body */
  ruint32 nranges;                        /* covered body intervals (merged) */
  ruint32 rstart[R_DTLS_REASM_RANGES];
  ruint32 rend[R_DTLS_REASM_RANGES];
} RDtlsReasmSlot;

typedef struct {
  ruint16 next;                           /* next message_seq to deliver */
  ruint8 last_type;                       /* and what was delivered before that */
  ruint32 last_len;
  RDtlsReasmSlot slots[R_DTLS_REASM_SLOTS];
} RDtlsReassembler;

R_API_HIDDEN RDtlsReassembler * r_dtls_reassembler_new (void);
R_API_HIDDEN void r_dtls_reassembler_free (RDtlsReassembler * r);
/* Add the messages in the handshake record of @parser, or the fragments that it has of
 * them. Duplicates, already-delivered messages, and fragments whose epoch disagrees with
 * the message in progress are ignored: a message is sent again in the epoch that it was
 * sent in first (RFC 9147 4.2.1). In the clear, one whose type or length disagrees with
 * it takes its place. */
R_API_HIDDEN RTLSError r_dtls_reassembler_add (RDtlsReassembler * r,
    const RTLSParser * parser);
/* How much of the next message there is before the first gap in it. */
R_API_HIDDEN ruint32 r_dtls_reassembler_prefix (const RDtlsReassembler * r);
/* Whether nothing is there of messages that are still to come. */
R_API_HIDDEN rboolean r_dtls_reassembler_is_empty (const RDtlsReassembler * r);
/* Set up @msg over the next message in order once all of it is there, in a record of
 * @version. BUF_TOO_SMALL if it isn't. r_tls_parser_clear releases it. */
R_API_HIDDEN RTLSError r_dtls_reassembler_next (RDtlsReassembler * r,
    RTLSVersion version, RTLSParser * msg);
/* Whether all of the next message is there, which is of @type then. */
R_API_HIDDEN rboolean r_dtls_reassembler_peek (const RDtlsReassembler * r, RTLSHandshakeType * type);
/* Forget what is there of the next message, which is still to come after that. */
R_API_HIDDEN void r_dtls_reassembler_drop (RDtlsReassembler * r);
/* Forget what is there of messages that are still to come. It arrived before the keys
 * that they have to come under. */
R_API_HIDDEN void r_dtls_reassembler_reset (RDtlsReassembler * r);
/* Go on with message @msgseq, whatever was to come next. */
R_API_HIDDEN void r_dtls_reassembler_goto (RDtlsReassembler * r, ruint16 msgseq);

/* What is sent from here on answers the peer's flight that ends with the last message out
 * of @r, which confirms the one that we had out until now. */
R_API_HIDDEN void r_dtls_rtx_begin (RDtlsRtx * rtx, REvLoop * loop, const RDtlsReassembler * r);
/* Whether the peer goes on sending what our flight answers, so that it has to be sent
 * again now rather than when the timer fires (RFC 6347 4.2.4, RFC 9147 5.8.1). Not once an
 * ACK was for part of it. Stops the timer. */
R_API_HIDDEN rboolean r_dtls_rtx_repeat (RDtlsRtx * rtx, REvLoop * loop,
    const RDtlsReassembler * r, const RTLSParser * parser);

/* Whether an alert ends the session with an error. Before 1.3 that is up to the sender;
 * there it is any but the two that announce a closure (RFC 8446 6). */
R_API_HIDDEN rboolean r_tls_alert_is_error (rboolean tls13, RTLSAlertLevel level, RTLSAlertType type);
/* The alert that tells the peer of a handshake error (RFC 5246 7.2.2). One that isn't of
 * its making, as for lack of memory, is an internal_error. */
R_API_HIDDEN RTLSAlertType r_tls_alert_for_error (RTLSError err);

/* The version that is in the header of a record, which for 1.3 is that of 1.2 (RFC 8446 5.1,
 * RFC 9147 4). */
static inline RTLSVersion
r_tls_record_version (RTLSVersion version)
{
  if (version == R_TLS_VERSION_TLS_1_3)
    return R_TLS_VERSION_TLS_1_2;
  return version == R_TLS_VERSION_DTLS_1_3 ? R_TLS_VERSION_DTLS_1_2 : version;
}

/* The TLS version with the number of a DTLS one, as those of DTLS go down. */
static inline RTLSVersion
r_tls_stream_version (RTLSVersion version)
{
  switch (version) {
    case R_TLS_VERSION_DTLS_1_2:
      return R_TLS_VERSION_TLS_1_2;
    case R_TLS_VERSION_DTLS_1_3:
      return R_TLS_VERSION_TLS_1_3;
    default:
      return version;
  }
}

/* Check a range of versions, and turn one for DTLS into that for TLS, which is how they
 * are kept: a server doesn't know the transport until it has a ClientHello. */
R_API_HIDDEN RTLSError r_tls_version_range_check (RTLSVersion * min, RTLSVersion * max);

/* The ChangeCipherSpec that is sent for the sake of middleboxes, and has no meaning in 1.3. */
static inline rboolean
r_tls13_is_compat_change_cipher (const RTLSParser * parser)
{
  return parser->content == R_TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC &&
      parser->fragment.size == 1 && parser->fragment.data[0] == 1;
}

/* A block of extensions is good if the last one ends where it does, and has none of the
 * types up to 63 twice: CORRUPT_RECORD or ILLEGAL_PARAMETER if it isn't. */
R_API_HIDDEN RTLSError r_tls_ext_block_check (const ruint8 * ext, rsize size);
/* Point @ee at the extensions in an EncryptedExtensions message, which has nothing else. */
R_API_HIDDEN RTLSError r_tls_parser_parse_encrypted_extensions (const RTLSParser * parser,
    RTLSHelloMsg * ee);

/* --- Records that are received in pieces ------------------------------------
 * TLS runs over a stream, so a record can end in what is received later. What there is
 * of it is copied, not to keep a whole receive buffer for the sake of a few bytes. */
/* Add what is received to what is held, or start with @buffer itself if that is nothing. */
R_API_HIDDEN rboolean r_tls_inbuf_add (RBuffer ** inbuf, RBuffer * buffer);
/* Hold what is left of the buffer that r_tls_inbuf_add started with. */
R_API_HIDDEN rboolean r_tls_inbuf_hold (RBuffer ** inbuf);

/* --- DTLS record buffering (RFC 6347 4.1, RFC 9147 4.2.1) --------------------
 * A record can arrive before the keys of its epoch are derived (reordering).
 * Rather than drop it, buffer the raw record and replay it once the read epoch
 * advances. Bounded so a peer cannot force unbounded growth with unauthenticated
 * future-epoch records. */
#define R_DTLS_DEFER_MAX        8       /* future-epoch records buffered at once */
/* Buffer a copy of @parser's current raw record, dropping the oldest past the
 * cap. */
R_API_HIDDEN void r_dtls_defer_record (RQueue * q, const RTLSParser * parser);
/* Move the records in @deferred whose low epoch bits match @epoch into @ready
 * (the caller re-feeds them); records still for a future epoch stay in
 * @deferred. */
R_API_HIDDEN void r_dtls13_take_deferred (RQueue * deferred, ruint64 epoch,
    RQueue * ready);
/* Low 2 epoch bits of a buffered unified-header record, or 0xff if @rec is not
 * a unified-header record. */
R_API_HIDDEN ruint8 r_dtls13_record_epoch_bits (RBuffer * rec);

/* Hash the truncated ClientHello [@chstart, @binders) for a PSK binder into
 * @bhash. @chstart is the handshake-message start; for DTLS the handshake
 * header's message_seq / fragment fields are excluded (RFC 9147 5.2). @prior is
 * NULL, or for a ClientHello after a HelloRetryRequest the transcript up to it
 * (RFC 8446 4.2.11.2). */
R_API_HIDDEN rboolean r_dtls13_binder_hash (RMsgDigestType hash, rboolean dtls,
    const RMsgDigest * prior, const ruint8 * chstart, const ruint8 * binders,
    ruint8 * bhash);

/* Write the 12-byte DTLS handshake header (type | length | message_seq |
 * fragment_offset | fragment_length) into @p. */
R_API_HIDDEN void r_dtls13_write_hs_hdr (ruint8 * p, ruint8 type, ruint32 len,
    ruint16 msgseq, ruint32 foff, ruint32 flen);

/* Default cipher-suite preference shared by the client and server, most
 * preferred first: ECDHE (forward secrecy) over static RSA, as RFC 8827 6.5
 * requires, then AEAD (AES-GCM then ChaCha20-Poly1305) over CBC, ECDSA over RSA
 * authentication within a tier, AES-128 over AES-256, SHA-256 MAC over SHA-1.
 * The server keeps only the suites its certificate can authenticate; the client
 * offers all and lets the server choose. */
#define R_TLS_DEFAULT_CIPHER_SUITES                                            \
    R_TLS_CS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,                              \
    R_TLS_CS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,                             \
    R_TLS_CS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,                                \
    R_TLS_CS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,                                \
    R_TLS_CS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,                        \
    R_TLS_CS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,                          \
    R_TLS_CS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,                             \
    R_TLS_CS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,                               \
    R_TLS_CS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,                                \
    R_TLS_CS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,                                \
    R_TLS_CS_ECDHE_RSA_WITH_AES_128_CBC_SHA,                                   \
    R_TLS_CS_ECDHE_RSA_WITH_AES_256_CBC_SHA,                                   \
    R_TLS_CS_RSA_WITH_AES_128_GCM_SHA256,                                      \
    R_TLS_CS_RSA_WITH_AES_256_GCM_SHA384,                                      \
    R_TLS_CS_RSA_WITH_AES_128_CBC_SHA256,                                      \
    R_TLS_CS_RSA_WITH_AES_256_CBC_SHA256,                                      \
    R_TLS_CS_RSA_WITH_AES_128_CBC_SHA,                                         \
    R_TLS_CS_RSA_WITH_AES_256_CBC_SHA

/* The TLS 1.3 cipher suites (RFC 8446) this implementation has: the two AES-GCM
 * suites plus ChaCha20-Poly1305. Each carries a table entry whose AEAD cipher
 * and hash drive the record layer and HKDF key schedule. */
static inline rboolean
r_tls13_cipher_suite_is_known (RTLSCipherSuite cs)
{
  return cs == R_TLS_CS_AES_128_GCM_SHA256 ||
         cs == R_TLS_CS_AES_256_GCM_SHA384 ||
         cs == R_TLS_CS_CHACHA20_POLY1305_SHA256;
}

/* The ones it offers and accepts: those that the crypto backend can do. */
static inline rboolean
r_tls13_cipher_suite_is_supported (RTLSCipherSuite cs)
{
  return r_tls13_cipher_suite_is_known (cs) && r_tls_cipher_suite_is_supported (cs);
}

/* Point @msg at the handshake message @off bytes into the record of @parser, which can
 * hold several (RFC 8446 5.1), and move @off past it. A message that isn't all there
 * takes the rest of the record. @msg borrows from @parser, so it isn't to be cleared. */
R_API_HIDDEN void r_tls_parser_handshake_at (const RTLSParser * parser, rsize * off,
    RTLSParser * msg);

/* Whether the window that ends with record @max has not seen @seq, which it then has.
 * It moves, so @seq has to be authentic (RFC 6347 4.1.2.6, RFC 9147 4.5.1). */
R_API_HIDDEN rboolean r_dtls_replay_check (ruint64 * max, ruint64 * bitmap, ruint64 seq);

/* What a DTLS 1.2 server asks for with a HelloVerifyRequest (RFC 6347 4.2.1), which is in
 * the memory of @parser. */
R_API_HIDDEN RTLSError r_tls_parser_parse_hello_verify_request (const RTLSParser * parser,
    const ruint8 ** cookie, ruint8 * cookielen);

/* --- Handshake messages in several records (RFC 5246 6.2.1, RFC 8446 5.1) -----
 * For TLS, where the pieces come in order. */
#define R_TLS_MAX_HANDSHAKE       0x20000 /* cap a message (128 KiB) */

typedef struct {
  ruint8 hdr[R_TLS_HS_HDR_SIZE];
  ruint8 * data;                          /* the message, allocated once hdr is there */
  rsize size;                             /* how much there is of it, 0 between messages */
  RTLSParser msg;                         /* over the last one that was put together */
} RTLSHsReassembler;

/* Point @msg at the handshake message @off bytes into the record of @parser, or that
 * goes on there, and move @off past it. BUF_TOO_SMALL if the rest is still to come. @msg
 * isn't to be cleared, and is good until the next call. */
R_API_HIDDEN RTLSError r_tls_hs_reassembler_next (RTLSHsReassembler * r,
    const RTLSParser * parser, rsize * off, RTLSParser * msg);
R_API_HIDDEN void r_tls_hs_reassembler_clear (RTLSHsReassembler * r);

/* --- Signatures --------------------------------------------------------------
 * A key signs with several schemes. Until TLS 1.3 those of ECDSA are for any curve,
 * and RSA has PKCS#1 v1.5 too (RFC 8446 4.2.3). */
#define R_TLS_SIGN_SCHEME_NONE    ((RTLSSignatureScheme) 0)

/* The schemes we can check, most preferred first, without those of EdDSA that the crypto
 * backend hasn't got. Returns how many there are. PKCS#1 v1.5 is only for certificates in
 * TLS 1.3, but for the handshake too in 1.2: @tls13 leaves it out. */
#define R_TLS_SIGN_SCHEMES_MAX    14
R_API_HIDDEN ruint16 r_tls_sign_schemes (rboolean tls13,
    RTLSSignatureScheme schemes[R_TLS_SIGN_SCHEMES_MAX]);

/* Load the certificates of a Certificate message, up to R_TLS_MAX_CHAIN of them. One that
 * doesn't load is left out, but if it is the first that is an error: the next would be taken
 * for the peer's own. @leaf is the entry of the first, unless the list is empty. Nothing is
 * in @chain after an error. */
#define R_TLS_MAX_CHAIN           16
R_API_HIDDEN RTLSError r_tls_parser_parse_certificate_chain (const RTLSParser * parser,
    rboolean tls13, RTLSCertificate * leaf, RCryptoCert ** chain, ruint * n);

/* The scheme to sign with, of the @count that the peer has at @list: the usual one for the
 * key in @cert, or else the peer's first that fits it. R_TLS_SIGN_SCHEME_NONE if there is
 * none, or if the certificate isn't for signing. Any will do if @list is NULL. */
R_API_HIDDEN RTLSSignatureScheme r_tls_sign_scheme_choose (const RCryptoCert * cert,
    rboolean tls13, const ruint8 * list, rsize count);

/* Whether the keyUsage of @cert lets its key sign a handshake (RFC 5246 7.4.2 and 7.4.6,
 * RFC 8446 4.4.2.2, and RFC 5280 4.2.1.3 for a client's in 1.3). */
R_API_HIDDEN rboolean r_tls_cert_can_sign (const RCryptoCert * cert);

/* Whether a server with this certificate, or with none, can do the key exchange in 1.2: its
 * key has to be of the right kind, and its keyUsage has to allow for it (RFC 5246 7.4.2). */
R_API_HIDDEN rboolean r_tls_cert_fits_key_exchange (const RCryptoCert * cert, RKeyExchangeType kx);

/* Sign @data, not its hash: that is up to the scheme. */
R_API_HIDDEN RTLSError r_tls_sign (const RCryptoKey * key, RPrng * prng,
    RTLSSignatureScheme scheme, const ruint8 * data, rsize size,
    ruint8 * sig, rsize * sigsize);
/* Check a signature of @data. ILLEGAL_PARAMETER if @scheme isn't for @key, and
 * HS_VERIFICATION_FAILED if the signature is wrong. */
R_API_HIDDEN RTLSError r_tls_verify (const RCryptoKey * key, rboolean tls13,
    RTLSSignatureScheme scheme, const ruint8 * data, rsize size,
    const ruint8 * sig, rsize sigsize);

/* The handshake messages that a TLS 1.2 CertificateVerify signs: which hash that takes,
 * if any, is not known before it is time to sign (RFC 5246 7.4.8). */
typedef struct {
  rboolean keep;                          /* whether to keep any at all */
  ruint8 * data;
  rsize size, alloc;
} RTLSHsMessages;

/* Without the memory for it nothing is kept from there on, and @data is NULL. */
R_API_HIDDEN void r_tls_hs_messages_add (RTLSHsMessages * msgs, const ruint8 * msg, rsize size);
R_API_HIDDEN void r_tls_hs_messages_clear (RTLSHsMessages * msgs);

/* The next of the plaintext records, with no more than @cap bytes after the record
 * header, that the one in @buf is split into. Its length field can be too small for what
 * there is. A DTLS handshake message gets a header for each fragment, with up to @frag
 * bytes of its body if that isn't 0. @off is for this function alone, and 0 at first. @rec is
 * NULL when there are no more of them. */
R_API_HIDDEN RTLSError r_tls_record_split (RBuffer * buf, rboolean dtls, rsize cap,
    rsize frag, ruint64 seqno, rsize * off, RBuffer ** rec);

/* Select the TLS 1.2 PRF and a fresh handshake-transcript digest for a cipher
 * suite's hash (@ref RTLSCipherSuiteInfo.prf): SHA-256 or SHA-384. Writes the
 * PRF function to @prf and an owned digest (caller frees) to @hshash. Returns
 * FALSE on an unsupported hash or allocation failure. */
R_API_HIDDEN rboolean r_tls_prf_and_hash_for (RMsgDigestType hash,
    RTLSPrfFunc * prf, RMsgDigest ** hshash);

/* ECDHE curve abstraction shared by the TLS/DTLS client and server. The two
 * supported curves take different code paths: secp256r1 is short-Weierstrass
 * (SEC 1 uncompressed point 0x04||X||Y, the recc/ECDH primitives) and x25519
 * is Montgomery (raw little-endian u-coordinate, the rxdh primitives). These
 * helpers hide that split so both endpoints share one code path. */

/* Largest (EC)DHE shared secret and uncompressed ECPoint across the supported
 * groups: P-521 has 66-byte coordinates, so a 66-byte shared secret and a
 * 133-byte uncompressed point (0x04 || X || Y). Buffers on the key-exchange
 * paths are sized to these so any supported group fits (RFC 8446 7.4.2 / SEC 1). */
#define R_TLS_ECDHE_SECRET_MAX    66
#define R_TLS_ECDHE_POINT_MAX     133

/* Map a TLS supported_group to an REcurveID we can do ECDHE on, gating to the
 * curves this cut supports (secp256r1, secp384r1, secp521r1, x25519, x448).
 * Returns FALSE otherwise. */
R_API_HIDDEN rboolean r_tls_ecdhe_group_to_curve (RTLSSupportedGroup group,
    REcurveID * curve);

/* TRUE for Montgomery curves (x25519/x448) whose wire ECPoint is the raw
 * little-endian u-coordinate; FALSE for short-Weierstrass curves whose
 * ECPoint is the SEC 1 uncompressed encoding. */
R_API_HIDDEN rboolean r_tls_ecdhe_curve_is_montgomery (REcurveID curve);

/* Generate an ephemeral ECDH private key on @curve. NULL on failure. */
R_API_HIDDEN RCryptoKey * r_tls_ecdhe_keygen (REcurveID curve, RPrng * prng);

/* Serialize @key's public point into @out (capacity @cap) in TLS ECPoint wire
 * form for @curve, writing the byte length to @len. FALSE on bad key / small
 * buffer. */
R_API_HIDDEN rboolean r_tls_ecdhe_point_write (const RCryptoKey * key,
    REcurveID curve, ruint8 * out, rsize cap, ruint8 * len);

/* Parse a peer's TLS ECPoint (@point/@len) on @curve into a public key.
 * Weierstrass points are decoded and on-curve checked; Montgomery
 * u-coordinates are length checked (any 32 bytes form a valid input). NULL on
 * a malformed point. Identity / small-subgroup inputs are rejected later, by
 * r_tls_ecdhe_compute. */
R_API_HIDDEN RCryptoKey * r_tls_ecdhe_point_read (REcurveID curve,
    const ruint8 * point, rsize len);

/* Compute the ECDH shared secret between local private @priv and peer public
 * @peer into @out (capacity @cap), writing its length to @len. The TLS
 * pre-master secret is this raw, fixed-width coordinate. FALSE on failure or a
 * rejected (e.g. all-zero) secret. */
R_API_HIDDEN rboolean r_tls_ecdhe_compute (const RCryptoKey * priv,
    const RCryptoKey * peer, ruint8 * out, rsize cap, rsize * len);

/* TLS 1.3 key_share generalised over EC and finite-field (ffdhe) groups. The
 * ffdhe values dwarf the EC ones -- the ffdhe8192 public value / shared secret
 * are both 1024 bytes -- so key_share buffers on the 1.3 path use these. */
#define R_TLS_KE_VALUE_MAX    1024
#define R_TLS_KE_SECRET_MAX   1024

/* Map a TLS supported_group to an RFC 7919 FFDHE named group; FALSE if @group
 * is not one of the ffdhe* groups. */
R_API_HIDDEN rboolean r_tls_group_to_dh (RTLSSupportedGroup group,
    RDhNamedGroup * dh);

/* TRUE if @group is a key-exchange group we support (an EC curve via
 * r_tls_ecdhe_group_to_curve, or an ffdhe finite-field group), and that the
 * crypto backend can do. */
R_API_HIDDEN rboolean r_tls_ke_group_supported (RTLSSupportedGroup group);

/* Generate an ephemeral key-exchange private key for @group (EC or FFDHE).
 * NULL on an unsupported group or failure. */
R_API_HIDDEN RCryptoKey * r_tls_ke_keygen (RTLSSupportedGroup group, RPrng * prng);

/* Serialize @key's public value into @out (capacity @cap) as @group's TLS
 * KeyShareEntry.key_exchange, writing the length (up to R_TLS_KE_VALUE_MAX) to
 * @len. FALSE on a bad key / small buffer. */
R_API_HIDDEN rboolean r_tls_ke_pub_write (const RCryptoKey * key,
    RTLSSupportedGroup group, ruint8 * out, rsize cap, rsize * len);

/* Parse a peer's key_share value (@data/@len) for @group into a public key.
 * NULL on a malformed value. */
R_API_HIDDEN RCryptoKey * r_tls_ke_pub_read (RTLSSupportedGroup group,
    const ruint8 * data, rsize len);

/* Compute the key-exchange shared secret between @priv and @peer into @out
 * (capacity @cap), writing its length to @len. Dispatches on the key type. */
R_API_HIDDEN rboolean r_tls_ke_compute (const RCryptoKey * priv,
    const RCryptoKey * peer, ruint8 * out, rsize cap, rsize * len);

/* Whether @cert holds an RSA key shorter than @min_rsa_bits. */
R_API_HIDDEN rboolean r_tls_cert_has_weak_key (const RCryptoCert * cert, ruint min_rsa_bits);

R_END_DECLS

#endif /* __R_NET_PROTO_TLS_PRIV_H__ */
