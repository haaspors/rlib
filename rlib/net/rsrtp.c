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
#include <rlib/net/rsrtp.h>

#include <rlib/crypto/raes.h>
#include <rlib/crypto/rcipher.h>
#include <rlib/crypto/rhmac.h>

#include <rlib/data/rbitset.h>
#include <rlib/data/rhashtable.h>
#include <rlib/data/rlist.h>

#include <rlib/rmem.h>
#include <rlib/rtime.h>

#define R_SRTP_MAX_SALT_SIZE      16
#define R_SRTP_WINDOW_SIZE        1024
#define R_SRTCP_E_BIT             0x80000000
#define R_SRTCP_INDEX_SPACE       0x80000000  /* what the index in a packet counts up to */
#define R_SRTCP_HDR_SIZE          (2 * sizeof (ruint32))  /* up to and including the sender SSRC */

/* The padding is encrypted along with the payload, and what is last in a protected packet is no
 * count of it (RFC 3711 3.1). */
#define R_SRTP_RTP_MAP            ((RMemMapFlags) ((int) R_MEM_MAP_READ | (int) R_RTP_BUFFER_MAP_FLAG_SKIP_PADDING))

/* EKT (RFC 8870). The FullEKTField is EKTCiphertext || SPI(2) || Epoch(2) ||
 * Length(2) || MessageType(1); the ShortEKTField is a single 0x00 byte. */
#define R_SRTP_EKT_TYPE_SHORT     0x00
#define R_SRTP_EKT_TYPE_RESERVED  0x01
#define R_SRTP_EKT_TYPE_FULL      0x02
#define R_SRTP_EKT_EXT_TRAILER    3       /* Length + MessageType */
#define R_SRTP_EKT_FULL_TRAILER   7       /* SPI + Epoch + Length + MessageType */
#define R_SRTP_EKT_FULL_BURST     3       /* Full fields sent for a new/rekeyed key */
/* Max wraps under one EKTKey: the AES Key Wrap cap T = 2^48 (RFC 8870 4.4.1). */
#define R_SRTP_EKT_MAX_USES       RUINT64_CONSTANT (0x1000000000000)
#define R_SRTP_EKT_MAX_MASTERKEY  32      /* bounds the EKTPlaintext scratch */
/* How long packets may still come under the key before, once there are some under the new one. */
#define R_SRTP_EKT_OLD_KEY_TIME   R_SECOND

#define R_SRTP_ERRRET(errval, lbl)            \
  R_STMT_START {                              \
    err = errval;                             \
    goto lbl;                                 \
  } R_STMT_END

typedef enum {
  R_SRTP_KDPRF_LABEL_RTP_ENCRYPTION           = 0x00,
  R_SRTP_KDPRF_LABEL_RTP_MSG_AUTH             = 0x01,
  R_SRTP_KDPRF_LABEL_RTP_SALT                 = 0x02,
  R_SRTP_KDPRF_LABEL_RTCP_ENCRYPTION          = 0x03,
  R_SRTP_KDPRF_LABEL_RTCP_MSG_AUTH            = 0x04,
  R_SRTP_KDPRF_LABEL_RTCP_SALT                = 0x05,
  R_SRTP_KDPRF_LABEL_RTP_HEADER_ENCRYPTION    = 0x06,
  R_SRTP_KDPRF_LABEL_RTP_HEADER_SALT          = 0x07
} RSRTPKeyDerivationPRFLabel;

typedef enum {
  R_SRTP_DIRECTION_INBOUND      = 0,
  R_SRTP_DIRECTION_OUTBOUND,
  R_SRTP_DIRECTIONS
} RSRTPDirection;

/* A master key within a crypto context: an MKI tag (RFC 3711 3.1) followed by
 * the [recv || send] key+salt blobs (see r_srtp_crypto_ctx_new). A context can
 * hold several, one per MKI, so keys can roll without tearing it down. */
typedef struct _RSRTPMasterKey RSRTPMasterKey;
struct _RSRTPMasterKey {
  RSRTPMasterKey * next;
  ruint8 data[0];                   /* [mkisize][blob recv][blob send] */
};

typedef struct {
  const RSRTPCipherSuiteInfo * csinfo;
  ruint32 ssrc;
  ruint32 filter;
  ruint8 mkisize;                   /* MKI length in bytes; 0 when unused */
  RSRTPMasterKey * keys;            /* head of the master-key list */
  RSRTPMasterKey * sendkey;         /* active key for outbound packets */
} RSRTPCryptoCtx;

typedef struct {
  ruint64 index;
  rboolean roconly;                 /* index is the ROC of a key from EKT, nothing came yet */
  RBitset * window;
  RCryptoCipher * cipher;
  RHmac * mac;
  ruint8 salt[R_SRTP_MAX_SALT_SIZE];
  rsize saltsize;
} RSRTPState;

/* The index of the first SRTCP packet of a stream under a master key. The one in the packets
 * wraps, and mustn't get there again under the same key (RFC 3711 9.2). */
typedef struct _RSRTPKeyStart RSRTPKeyStart;
struct _RSRTPKeyStart {
  RSRTPKeyStart * next;
  const RSRTPMasterKey * mkey;
  ruint64 index;
};

/* An EKTKey (RFC 8870 5.2.2): the AES Key Wrap cipher and key that wrap the
 * transported SRTP master key, plus the SRTP suite and master salt those keys
 * are used with. Identified by its SPI within an EKT field. */
typedef struct _RSRTPEktKey RSRTPEktKey;
struct _RSRTPEktKey {
  RSRTPEktKey * next;
  ruint16 spi;
  ruint32 order;                          /* counts up with each that is added, from 1 */
  RCryptoCipher * kek;                    /* AES-ECB cipher for AES Key Wrap */
  const RSRTPCipherSuiteInfo * csinfo;    /* suite for keys carried under this SPI */
  ruint8 salt[R_SRTP_MAX_SALT_SIZE];
  rsize saltsize;
  /* Usage limits (RFC 8870 4.3.2 / 4.4): once the key has expired or hit the
   * cipher's wrap cap, the sender stops emitting Full fields under it. */
  RClockTime expires;                     /* monotonic time; 0 = never */
  ruint64 uses;                           /* Full fields wrapped under this key */
};

/* What the EKT field of a packet tells. */
typedef struct {
  rsize size;                             /* of the field itself */
  rboolean hasroc;                        /* it's for the key that the stream has */
  ruint32 roc;                            /* of the packet, as the sender counts */
} RSRTPEktField;

typedef struct {
  RSRTPEktKey * keys;                     /* configured EKTKeys, by SPI */
  RSRTPEktKey * sendkey;                  /* EKTKey for outbound Full fields, or NULL */
  ruint32 order;                          /* of the EKTKey added last */
  RClockTime full_interval;               /* periodic Full-field interval, 0 = burst only */
} RSRTPEkt;

typedef struct _RSRTPStream RSRTPStream;
struct _RSRTPStream {
  ruint32 ssrc;
  const RSRTPCryptoCtx * cctx;
  RSRTPCryptoCtx * ekt_cctx;        /* cctx if the key came with EKT, as no one else has it */
  rboolean app_keyed;               /* there was one from RSRTPCtx before that */
  RSRTPDirection dir;
  rboolean kept;                    /* in RSRTPCtx.streams */

  /* Master key the session state below was derived from, NULL until first
   * keyed. On an MKI context this tracks the selected key so a rollover
   * re-derives only when the key actually changes. */
  const RSRTPMasterKey * mkey;
  rboolean wanthdrext;              /* derive the RFC 6904 keystream when keying */

  RSRTPState rtp;
  RSRTPState rtcp;                  /* its index counts on where the one in the packets wraps */
  RSRTPKeyStart * starts;           /* one for each key that there was an SRTCP packet under */

  /* RFC 6904 header-extension keystream: derived only when the session
   * encrypts one or more header extensions, NULL otherwise. */
  RCryptoCipher * hdrcipher;
  ruint8 hdrsalt[R_SRTP_MAX_SALT_SIZE];
  rsize hdrsaltsize;

  /* EKT (RFC 8870) receiver state: the newest field, and the EKTKey it came under. An older one
   * is a replay, though maybe of a field that never reached us (4.1). */
  ruint32 ekt_rx_order;             /* 0 if no field told of the key */
  ruint16 ekt_rx_epoch;
  /* A sender goes on with its old key for a while after it has told of the new one, so that all
   * have the new one in time (4.3.1). */
  RSRTPStream * prev;               /* the stream with the old key */
  RClockTime used;                  /* time of the first packet under the key, 0 if none came */

  /* EKT sender state. */
  const RSRTPMasterKey * ekt_tx_key; /* send key last announced, NULL until first */
  ruint32 ekt_tx_order;             /* of the EKTKey that it was announced under */
  RClockTime ekt_tx_last_full;      /* monotonic time the last Full field was sent */
  ruint16 ekt_tx_epoch;             /* epoch, bumped when the send key rolls */
  ruint8 ekt_tx_burst;              /* Full fields left in the current burst */
};

struct RSRTPCtx {
  RRef ref;

  RList * crypto_filter;
  RHashTable * crypto_ssrc;

  /* By SSRC. Each direction has its own, as both sides can use the same SSRC (RFC 3711 3.2.3). */
  RHashTable * streams[R_SRTP_DIRECTIONS];

  /* RFC 6904: bit set per RTP header-extension ID that is encrypted, indexed
   * by the ID (1..255). NULL until the first ID is registered. */
  RBitset * hdrext_ids;

  /* EKT (RFC 8870): NULL until the first EKTKey is configured, at which point
   * EKT framing is active for the context. */
  RSRTPEkt * ekt;

  /* TRUE once an MKI crypto context is installed. EKT and MKI are mutually
   * exclusive on one context: an EKT-ingested key installs an MKI-less context,
   * which would then misparse an MKI trailer, so the two cannot coexist. */
  rboolean has_mki;
};

#define R_LOG_CAT_DEFAULT &srtpcat
R_LOG_CATEGORY_DEFINE_STATIC (srtpcat, "srtp", "RLib SRTP",
    R_CLR_FG_MAGENTA | R_CLR_BG_YELLOW | R_CLR_FMT_BOLD);

void
r_srtp_init (void)
{
  r_log_category_register (&srtpcat);
}

static RCryptoCipherResult
r_srtp_kdprf_generate (ruint8 * buf, rsize bufsize,
    const RCryptoCipher * cipher, RSRTPKeyDerivationPRFLabel lbl,
    ruint64 index, ruint kdr, const ruint8 * salt, rsize saltsize)
{
  ruint8 * iv = r_alloca (cipher->info->ivsize);

  r_memcpy (iv, salt, saltsize);
  iv[saltsize - 7] ^= (ruint8)lbl;

  /* r = index DIV kdr selects the session-key generation. kdr == 0 (the
   * default, RFC 3711 4.3.1) means a single derivation with r always 0, so the
   * packet index must not enter the KDF -- otherwise re-deriving on a master
   * key rollover would yield a different key depending on how far the stream
   * index had advanced, and the two peers (at different indices) would disagree. */
  if (kdr > 0) index %= kdr;
  else         index = 0;
  if (index != 0) {
    iv[saltsize - 6] ^= ((index >> 40) & 0xff);
    iv[saltsize - 5] ^= ((index >> 32) & 0xff);
    iv[saltsize - 4] ^= ((index >> 24) & 0xff);
    iv[saltsize - 3] ^= ((index >> 16) & 0xff);
    iv[saltsize - 2] ^= ((index >>  8) & 0xff);
    iv[saltsize - 1] ^= ((index      ) & 0xff);
  }

  r_memclear (iv + saltsize, cipher->info->ivsize - saltsize);
  r_memclear (buf, bufsize);
  return r_crypto_cipher_encrypt (cipher, buf, bufsize, buf,
      iv, cipher->info->ivsize);
}

static RCryptoCipherResult
r_srtp_state_init (RSRTPState * state, ruint lbloffset,
    const RCryptoCipher * kdprf, ruint kdr, const RSRTPCipherSuiteInfo * csinfo,
    const ruint8 * salt, rsize saltsize)
{
  RCryptoCipherResult ret;
  ruint8 scratch[64];

  if (state->cipher != NULL) {
    r_crypto_cipher_unref (state->cipher);
    state->cipher = NULL;
  }
  if (state->mac != NULL) {
    r_hmac_free (state->mac);
    state->mac = NULL;
  }

  /* Session salt */
  if (R_LIKELY ((state->saltsize = saltsize) > 0)) {
    if ((ret = r_srtp_kdprf_generate (state->salt, saltsize, kdprf,
            lbloffset + R_SRTP_KDPRF_LABEL_RTP_SALT, state->index, kdr,
            salt, saltsize)) != R_CRYPTO_CIPHER_OK)
      return ret;
  }

  /* Session encryption key and session auth key */
  if ((ret = r_srtp_kdprf_generate (scratch, csinfo->cipher->keybits / 8, kdprf,
      lbloffset + R_SRTP_KDPRF_LABEL_RTP_ENCRYPTION, state->index, kdr,
      salt, saltsize)) == R_CRYPTO_CIPHER_OK) {
    rsize authsize = r_msg_digest_type_size (csinfo->auth);
    if ((state->cipher = r_crypto_cipher_new (csinfo->cipher, scratch)) == NULL) {
      ret = R_CRYPTO_CIPHER_OOM;
    } else if ((ret = r_srtp_kdprf_generate (scratch, authsize, kdprf,
            lbloffset + R_SRTP_KDPRF_LABEL_RTP_MSG_AUTH, state->index, kdr,
            salt, saltsize)) == R_CRYPTO_CIPHER_OK) {
      if ((state->mac = r_hmac_new (csinfo->auth, scratch, authsize)) == NULL)
        ret = R_CRYPTO_CIPHER_OOM;
    } else {
      r_crypto_cipher_unref (state->cipher);
      state->cipher = NULL;
    }
  }

  /* Be nice and clear secrets on stack */
  r_memclear (scratch, sizeof (scratch));
  return ret;
}

/* Derive the RFC 6904 header-extension encryption key (label 0x06) and salt
 * (label 0x07) into @p stream. Unlike a full session state there is no auth
 * key: the header extension is covered by the packet's SRTP auth tag. */
static RCryptoCipherResult
r_srtp_stream_init_hdrext (RSRTPStream * stream, const RCryptoCipher * kdprf,
    const RSRTPCipherSuiteInfo * csinfo, const ruint8 * salt, rsize saltsize)
{
  RCryptoCipherResult ret;
  ruint8 scratch[64];

  if (R_LIKELY ((stream->hdrsaltsize = saltsize) > 0)) {
    if ((ret = r_srtp_kdprf_generate (stream->hdrsalt, saltsize, kdprf,
            R_SRTP_KDPRF_LABEL_RTP_HEADER_SALT, stream->rtp.index, 0,
            salt, saltsize)) != R_CRYPTO_CIPHER_OK)
      return ret;
  }

  if ((ret = r_srtp_kdprf_generate (scratch, csinfo->cipher->keybits / 8, kdprf,
          R_SRTP_KDPRF_LABEL_RTP_HEADER_ENCRYPTION, stream->rtp.index, 0,
          salt, saltsize)) == R_CRYPTO_CIPHER_OK) {
    if ((stream->hdrcipher = r_crypto_cipher_new (csinfo->cipher, scratch)) == NULL)
      ret = R_CRYPTO_CIPHER_OOM;
  }

  r_memclear (scratch, sizeof (scratch));
  return ret;
}

static void
r_srtp_state_clear (RSRTPState * state)
{
  if (state->cipher)
    r_crypto_cipher_unref (state->cipher);
  r_hmac_free (state->mac);
  r_free (state->window);
  /* The session salt is key-derived material; don't leave it in freed heap. */
  r_memclear (state->salt, sizeof (state->salt));
}

static void
r_srtp_crypto_ctx_free (RSRTPCryptoCtx * cctx)
{
  rsize blob = (cctx->csinfo->cipher->keybits + cctx->csinfo->saltbits) / 8;
  RSRTPMasterKey * mk = cctx->keys;

  while (mk != NULL) {
    RSRTPMasterKey * next = mk->next;
    /* Master keys are the most sensitive material here; don't leave them
     * behind in freed heap. */
    r_memclear (mk, sizeof (RSRTPMasterKey) + cctx->mkisize + 2 * blob);
    r_free (mk);
    mk = next;
  }

  r_free (cctx);
}

/* Lets go of all but @p keep, which may be NULL. */
static void
r_srtp_stream_clear_starts (RSRTPStream * stream, RSRTPKeyStart * keep)
{
  RSRTPKeyStart * it = stream->starts, * next;

  for (; it != NULL; it = next) {
    next = it->next;
    if (it != keep)
      r_free (it);
  }
  if ((stream->starts = keep) != NULL)
    keep->next = NULL;
}

static void
r_srtp_stream_free (RSRTPStream * stream)
{
  r_srtp_stream_clear_starts (stream, NULL);
  if (stream->hdrcipher != NULL)
    r_crypto_cipher_unref (stream->hdrcipher);
  r_memclear (stream->hdrsalt, sizeof (stream->hdrsalt));
  r_srtp_state_clear (&stream->rtcp);
  r_srtp_state_clear (&stream->rtp);
  if (stream->ekt_cctx != NULL)
    r_srtp_crypto_ctx_free (stream->ekt_cctx);
  if (stream->prev != NULL)
    r_srtp_stream_free (stream->prev);
  r_free (stream);
}

static void
r_srtp_stream_set_prev (RSRTPStream * stream, RSRTPStream * prev)
{
  if (stream->prev != NULL)
    r_srtp_stream_free (stream->prev);
  stream->prev = prev;
}

/* The stream with the key before that of @p stream, if packets may still come under it. */
static RSRTPStream *
r_srtp_stream_get_prev (RSRTPStream * stream)
{
  if (stream->prev != NULL && stream->used > 0 &&
      r_time_get_ts_monotonic () - stream->used >= R_SRTP_EKT_OLD_KEY_TIME)
    r_srtp_stream_set_prev (stream, NULL);

  return stream->prev;
}

/* The MKI tag of a master key. */
static inline const ruint8 *
r_srtp_master_key_mki (const RSRTPMasterKey * mk)
{
  return mk->data;
}

/* The recv or send key+salt blob of @p mk for @p dir (see r_srtp_crypto_ctx_new). */
static inline const ruint8 *
r_srtp_master_key_blob (const RSRTPCryptoCtx * cctx, const RSRTPMasterKey * mk,
    RSRTPDirection dir)
{
  rsize blob = (cctx->csinfo->cipher->keybits + cctx->csinfo->saltbits) / 8;
  const ruint8 * key = mk->data + cctx->mkisize;
  return dir == R_SRTP_DIRECTION_OUTBOUND ? key + blob : key;
}

/* TRUE if key @p a of @p actx for @p adir is the same as key @p b of @p bctx for @p bdir. */
static rboolean
r_srtp_master_key_equal (const RSRTPCryptoCtx * actx, const RSRTPMasterKey * a, RSRTPDirection adir,
    const RSRTPCryptoCtx * bctx, const RSRTPMasterKey * b, RSRTPDirection bdir)
{
  rsize blob = (actx->csinfo->cipher->keybits + actx->csinfo->saltbits) / 8;

  return blob == (bctx->csinfo->cipher->keybits + bctx->csinfo->saltbits) / 8 &&
      r_memcmp (r_srtp_master_key_blob (actx, a, adir), r_srtp_master_key_blob (bctx, b, bdir), blob) == 0;
}

static RSRTPMasterKey *
r_srtp_master_key_new (const RSRTPCipherSuiteInfo * info, ruint8 mkisize,
    const ruint8 * recvkey, const ruint8 * sendkey, const ruint8 * mki)
{
  RSRTPMasterKey * mk;
  rsize blob = (info->cipher->keybits + info->saltbits) / 8;

  if ((mk = r_malloc (sizeof (RSRTPMasterKey) + mkisize + 2 * blob)) != NULL) {
    mk->next = NULL;
    if (mkisize > 0)
      r_memcpy (mk->data, mki, mkisize);
    r_memcpy (mk->data + mkisize, recvkey, blob);
    r_memcpy (mk->data + mkisize + blob, sendkey, blob);
  }

  return mk;
}

/* The master key tagged with @p mki, or NULL. The MKI is not secret and not
 * authenticated, so a plain compare is fine; a mismatch just fails auth. */
static const RSRTPMasterKey *
r_srtp_find_master_key (const RSRTPCryptoCtx * cctx, const ruint8 * mki)
{
  const RSRTPMasterKey * mk;

  for (mk = cctx->keys; mk != NULL; mk = mk->next) {
    if (r_memcmp (r_srtp_master_key_mki (mk), mki, cctx->mkisize) == 0)
      return mk;
  }

  return NULL;
}

/* (Re-)derive the RTP/RTCP (and, when wanted, RFC 6904) session state of
 * @p stream from master key @p mk for its direction. r_srtp_state_init
 * keeps the replay window and packet index, so a rollover to a new master key
 * continues the same crypto context (RFC 3711 8.1) rather than resetting it. */
static RCryptoCipherResult
r_srtp_stream_key (RSRTPStream * stream, const RSRTPMasterKey * mk)
{
  const RSRTPCryptoCtx * cctx = stream->cctx;
  RCryptoCipher * kdcipher;
  const ruint8 * key = r_srtp_master_key_blob (cctx, mk, stream->dir);
  rsize keysize = cctx->csinfo->cipher->keybits / 8;
  rsize saltsize = cctx->csinfo->saltbits / 8;
  RCryptoCipherResult res;

  /* If this breaks off, the state is of no key at all. */
  stream->mkey = NULL;
  if (R_UNLIKELY ((kdcipher = r_crypto_cipher_new (cctx->csinfo->kdprf,
            key)) == NULL)) {
    R_LOG_WARNING ("Unable to create key derivation PRF cipher");
    return R_CRYPTO_CIPHER_OOM;
  }

  if ((res = r_srtp_state_init (&stream->rtp, R_SRTP_KDPRF_LABEL_RTP_ENCRYPTION,
          kdcipher, 0, cctx->csinfo, key + keysize, saltsize)) == R_CRYPTO_CIPHER_OK &&
      (res = r_srtp_state_init (&stream->rtcp, R_SRTP_KDPRF_LABEL_RTCP_ENCRYPTION,
          kdcipher, 0, cctx->csinfo, key + keysize, saltsize)) == R_CRYPTO_CIPHER_OK &&
      stream->wanthdrext) {
    if (stream->hdrcipher != NULL) {
      r_crypto_cipher_unref (stream->hdrcipher);
      stream->hdrcipher = NULL;
    }
    res = r_srtp_stream_init_hdrext (stream, kdcipher, cctx->csinfo,
        key + keysize, saltsize);
  }

  if (R_LIKELY (res == R_CRYPTO_CIPHER_OK))
    stream->mkey = mk;

  r_crypto_cipher_unref (kdcipher);
  return res;
}

static const RSRTPCryptoCtx *
r_srtp_lookup_crypto_ctx (RSRTPCtx * ctx, ruint32 ssrc)
{
  const RSRTPCryptoCtx * ret;
  RList * it;

  if ((ret = r_hash_table_lookup (ctx->crypto_ssrc, RUINT_TO_POINTER (ssrc))) != NULL)
    return ret;

  for (it = ctx->crypto_filter; it != NULL; it = it->next) {
    RSRTPCryptoCtx * cctx = it->data;
    if ((cctx->filter & ssrc) == ssrc) {
      ret = cctx;
      break;
    }
  }

  return ret;
}

/* TRUE if @p mk is a key that the other direction of the same SSRC has, or may have had. Both
 * would have the same keystream then, and what we send could be sent back to us. */
static rboolean
r_srtp_stream_key_is_taken (RSRTPCtx * ctx, const RSRTPStream * stream, const RSRTPMasterKey * mk)
{
  const RSRTPDirection dir = stream->dir == R_SRTP_DIRECTION_INBOUND ?
      R_SRTP_DIRECTION_OUTBOUND : R_SRTP_DIRECTION_INBOUND;
  const RSRTPStream * other;
  const RSRTPCryptoCtx * cctx[2];
  const RSRTPMasterKey * it;
  ruint i;

  if ((other = r_hash_table_lookup (ctx->streams[dir], RUINT_TO_POINTER (stream->ssrc))) == NULL)
    return FALSE;

  cctx[0] = other->mkey != NULL ? other->cctx : NULL;
  cctx[1] = other->app_keyed ? r_srtp_lookup_crypto_ctx (ctx, stream->ssrc) : NULL;
  for (i = 0; i < R_N_ELEMENTS (cctx); i++) {
    if (cctx[i] == NULL)
      continue;
    for (it = cctx[i]->keys; it != NULL; it = it->next) {
      if (r_srtp_master_key_equal (cctx[i], it, dir, stream->cctx, mk, stream->dir))
        return TRUE;
    }
  }

  return FALSE;
}

/* Ensure @p stream's session state is derived from master key @p mk, keying it
 * on first use and re-keying only when the selected key actually changes. */
static RSRTPError
r_srtp_stream_ensure_key (RSRTPCtx * ctx, RSRTPStream * stream, const RSRTPMasterKey * mk)
{
  if (R_LIKELY (stream->mkey == mk))
    return R_SRTP_ERROR_OK;
  if (R_UNLIKELY (r_srtp_stream_key_is_taken (ctx, stream, mk))) {
    R_LOG_INFO ("ssrc (0x%.8x) has the same key in both directions", stream->ssrc);
    return R_SRTP_ERROR_WRONG_DIRECTION;
  }

  switch (r_srtp_stream_key (stream, mk)) {
    case R_CRYPTO_CIPHER_OK:
      return R_SRTP_ERROR_OK;
    case R_CRYPTO_CIPHER_OOM:
      return R_SRTP_ERROR_OOM;
    default:
      R_LOG_WARNING ("stream: 0x%.8x - crypto init failed", stream->ssrc);
      return R_SRTP_ERROR_INTERNAL;
  }
}

/* The session keys are derived lazily (r_srtp_stream_ensure_key), once the
 * selected master key of an MKI context is known, so all this needs is the
 * replay windows. */
static RSRTPStream *
r_srtp_stream_new (ruint32 ssrc, const RSRTPCryptoCtx * cctx, RSRTPDirection dir,
    rboolean hdrext)
{
  RSRTPStream * ret;

  if ((ret = r_mem_new0 (RSRTPStream)) != NULL) {
    ret->ssrc = ssrc;
    ret->cctx = cctx;
    ret->dir = dir;
    ret->wanthdrext = hdrext;
    ret->mkey = NULL;
    if (R_UNLIKELY (!r_bitset_init_heap (ret->rtp.window, R_SRTP_WINDOW_SIZE) ||
          !r_bitset_init_heap (ret->rtcp.window, R_SRTP_WINDOW_SIZE))) {
      /* Without the replay window, r_srtp_stream_replay_check would later
       * dereference a NULL bitset. */
      R_LOG_WARNING ("stream: 0x%.8x - replay window alloc failed", ssrc);
      r_srtp_stream_free (ret);
      ret = NULL;
    } else {
      R_LOG_DEBUG ("stream: 0x%.8x - %p", ssrc, ret);
    }
  }

  return ret;
}

static void
r_srtp_ekt_key_free (RSRTPEktKey * k)
{
  if (k->kek != NULL)
    r_crypto_cipher_unref (k->kek);
  /* The master salt is key-derived material paired with the KEK. */
  r_memclear (k->salt, sizeof (k->salt));
  r_free (k);
}

static void
r_srtp_ekt_free (RSRTPEkt * ekt)
{
  RSRTPEktKey * k = ekt->keys;

  while (k != NULL) {
    RSRTPEktKey * next = k->next;
    r_srtp_ekt_key_free (k);
    k = next;
  }

  r_free (ekt);
}

static void
r_srtp_ctx_free (RSRTPCtx * ctx)
{
  ruint i;

  r_list_destroy_full (ctx->crypto_filter, (RDestroyNotify) r_srtp_crypto_ctx_free);
  if (ctx->crypto_ssrc != NULL)
    r_hash_table_unref (ctx->crypto_ssrc);
  for (i = 0; i < R_N_ELEMENTS (ctx->streams); i++) {
    if (ctx->streams[i] != NULL)
      r_hash_table_unref (ctx->streams[i]);
  }
  r_free (ctx->hdrext_ids);
  if (ctx->ekt != NULL)
    r_srtp_ekt_free (ctx->ekt);
  r_free (ctx);
}

RSRTPCtx *
r_srtp_ctx_new (void)
{
  RSRTPCtx * ret;
  rboolean ok;
  ruint i;

  if ((ret = r_mem_new (RSRTPCtx)) != NULL) {
    r_ref_init (ret, r_srtp_ctx_free);

    ret->crypto_filter = NULL;
    ret->crypto_ssrc = r_hash_table_new_full (NULL, NULL, NULL,
        (RDestroyNotify) r_srtp_crypto_ctx_free);
    ok = ret->crypto_ssrc != NULL;
    for (i = 0; i < R_N_ELEMENTS (ret->streams); i++) {
      ret->streams[i] = r_hash_table_new_full (NULL, NULL,
          NULL, (RDestroyNotify) r_srtp_stream_free);
      ok = ok && ret->streams[i] != NULL;
    }
    ret->hdrext_ids = NULL;
    ret->ekt = NULL;
    ret->has_mki = FALSE;
    if (R_UNLIKELY (!ok)) {
      r_srtp_ctx_free (ret);
      return NULL;
    }
  }

  R_LOG_DEBUG ("ctx %p", ret);
  return ret;
}

/* A crypto context holds a list of master keys, each two key+salt blobs
 * [recv || send] so a single DTLS-SRTP filter can key both directions
 * (RFC 5764 4.2); a single-key context duplicates the one key into both slots.
 * With MKI (mkisize > 0) more than one key can be staged for rollover, each
 * tagged with its @p mki (RFC 3711 8.1); without it there is exactly one key
 * and @p mki is ignored. The first key is the initial send key. */
static RSRTPCryptoCtx *
r_srtp_crypto_ctx_new (const RSRTPCipherSuiteInfo * info, ruint32 ssrc,
    ruint32 filter, ruint8 mkisize,
    const ruint8 * recvkey, const ruint8 * sendkey, const ruint8 * mki)
{
  RSRTPCryptoCtx * cctx;

  if ((cctx = r_mem_new (RSRTPCryptoCtx)) != NULL) {
    cctx->csinfo = info;
    cctx->ssrc = ssrc;
    cctx->filter = filter;
    cctx->mkisize = mkisize;
    if ((cctx->keys = r_srtp_master_key_new (info, mkisize,
            recvkey, sendkey, mki)) == NULL) {
      r_free (cctx);
      return NULL;
    }
    cctx->sendkey = cctx->keys;
  }

  return cctx;
}

/* Takes the context, also when there is no memory to keep it. */
static RSRTPError
r_srtp_take_crypto_ctx (RSRTPCtx * ctx, RSRTPCryptoCtx * cctx)
{
  if (R_UNLIKELY (cctx == NULL)) return R_SRTP_ERROR_OOM;

  if (cctx->filter != 0) {
    RList * lst = r_list_prepend (ctx->crypto_filter, cctx);
    if (R_LIKELY (lst != ctx->crypto_filter)) {
      ctx->crypto_filter = lst;
      return R_SRTP_ERROR_OK;
    }
  } else if (R_LIKELY (r_hash_table_insert (ctx->crypto_ssrc,
          RUINT_TO_POINTER (cctx->ssrc), cctx) == R_HASH_TABLE_OK)) {
    return R_SRTP_ERROR_OK;
  }

  r_srtp_crypto_ctx_free (cctx);
  return R_SRTP_ERROR_OOM;
}

/* Find the context created for @p id: an ssrc (per-SSRC context) or an exact
 * filter value. Used by the MKI key-management entry points. */
static RSRTPCryptoCtx *
r_srtp_find_crypto_ctx (RSRTPCtx * ctx, ruint32 id)
{
  RSRTPCryptoCtx * cctx;
  RList * it;

  if ((cctx = r_hash_table_lookup (ctx->crypto_ssrc,
          RUINT_TO_POINTER (id))) != NULL)
    return cctx;

  for (it = ctx->crypto_filter; it != NULL; it = it->next) {
    cctx = it->data;
    if (cctx->filter == id)
      return cctx;
  }

  return NULL;
}

RSRTPError
r_srtp_add_crypto_context_for_ssrc (RSRTPCtx * ctx,
    ruint32 ssrc, RSRTPCipherSuite cs, const ruint8 * key)
{
  const RSRTPCipherSuiteInfo * info;
  RSRTPError ret;

  if (R_UNLIKELY (ctx == NULL)) return R_SRTP_ERROR_INVAL;
  if (R_UNLIKELY (key == NULL)) return R_SRTP_ERROR_INVAL;
  if (R_UNLIKELY ((info = r_srtp_cipher_suite_get_info (cs)) == NULL))
    return R_SRTP_ERROR_INVAL;
  if (R_UNLIKELY (r_hash_table_contains (ctx->crypto_ssrc,
          RUINT_TO_POINTER (ssrc)) == R_HASH_TABLE_OK))
    return R_SRTP_ERROR_CRYPTO_CTX_EXISTS;

  if ((ret = r_srtp_take_crypto_ctx (ctx, r_srtp_crypto_ctx_new (info,
            ssrc, 0, 0, key, key, NULL))) == R_SRTP_ERROR_OK)
    R_LOG_TRACE ("ctx: %p ssrc: 0x%.8x crypto: %s", ctx, ssrc, info->str);

  return ret;
}

RSRTPError
r_srtp_update_crypto_context_for_ssrc (RSRTPCtx * ctx,
    ruint32 ssrc, RSRTPCipherSuite cs, const ruint8 * key)
{
  const RSRTPCipherSuiteInfo * info;
  RSRTPCryptoCtx * cctx;
  RSRTPError ret;
  RSRTPStream * stream;
  RSRTPKeyStart * starts[R_N_ELEMENTS (ctx->streams)] = { NULL };
  ruint i;

  if (R_UNLIKELY (ctx == NULL || key == NULL)) return R_SRTP_ERROR_INVAL;
  if (R_UNLIKELY ((info = r_srtp_cipher_suite_get_info (cs)) == NULL))
    return R_SRTP_ERROR_INVAL;
  if (R_UNLIKELY ((cctx = r_srtp_crypto_ctx_new (info, ssrc, 0, 0, key, key, NULL)) == NULL))
    return R_SRTP_ERROR_OOM;
  /* If it's a key that a stream has already, its indexes are not free again. */
  for (i = 0; i < R_N_ELEMENTS (ctx->streams); i++) {
    if ((stream = r_hash_table_lookup (ctx->streams[i], RUINT_TO_POINTER (ssrc))) == NULL ||
        stream->ekt_cctx != NULL)
      continue;
    for (starts[i] = stream->starts; starts[i] != NULL; starts[i] = starts[i]->next) {
      if (r_srtp_master_key_equal (stream->cctx, starts[i]->mkey, stream->dir, cctx, cctx->keys, stream->dir))
        break;
    }
  }
  /* This frees the old context, if any, which live streams still point at. */
  if (R_UNLIKELY ((ret = r_srtp_take_crypto_ctx (ctx, cctx)) != R_SRTP_ERROR_OK))
    return ret;

  /* Re-point those streams at the new context in place, as dropping them would
   * lose the SRTP index and the EKT sender epoch. */
  for (i = 0; i < R_N_ELEMENTS (ctx->streams); i++) {
    if ((stream = r_hash_table_lookup (ctx->streams[i], RUINT_TO_POINTER (ssrc))) == NULL)
      continue;
    if (stream->ekt_cctx != NULL) {
      if (stream->prev != NULL && stream->prev->ekt_cctx == NULL)
        r_srtp_stream_set_prev (stream, NULL);
      stream->app_keyed = FALSE;            /* not with this one */
      continue;
    }
    if (starts[i] != NULL)
      starts[i]->mkey = cctx->keys;
    r_srtp_stream_clear_starts (stream, starts[i]);
    stream->cctx = cctx;
    stream->mkey = NULL;                    /* re-derive from the new key */
    stream->used = 0;
    /* If EKT was already announcing this stream, this is a rollover: bump the
     * epoch and restart the Full burst so receivers learn the new key. */
    if (stream->ekt_tx_key != NULL) {
      stream->ekt_tx_epoch++;
      stream->ekt_tx_burst = R_SRTP_EKT_FULL_BURST;
      stream->ekt_tx_key = cctx->sendkey;
    }
  }

  R_LOG_TRACE ("ctx: %p ssrc: 0x%.8x rekeyed crypto: %s", ctx, ssrc, info->str);
  return R_SRTP_ERROR_OK;
}

RSRTPError
r_srtp_add_crypto_context_with_filter (RSRTPCtx * ctx,
    ruint32 filter, RSRTPCipherSuite cs, const ruint8 * key)
{
  return r_srtp_add_crypto_context_with_filter_dual (ctx, filter, cs, key, key);
}

RSRTPError
r_srtp_add_crypto_context_with_filter_dual (RSRTPCtx * ctx,
    ruint32 filter, RSRTPCipherSuite cs,
    const ruint8 * recvkey, const ruint8 * sendkey)
{
  const RSRTPCipherSuiteInfo * info;
  RSRTPError ret;

  if (R_UNLIKELY (ctx == NULL)) return R_SRTP_ERROR_INVAL;
  if (R_UNLIKELY (filter == 0)) return R_SRTP_ERROR_INVAL;
  if (R_UNLIKELY (recvkey == NULL || sendkey == NULL)) return R_SRTP_ERROR_INVAL;
  if (R_UNLIKELY ((info = r_srtp_cipher_suite_get_info (cs)) == NULL))
    return R_SRTP_ERROR_INVAL;

  if ((ret = r_srtp_take_crypto_ctx (ctx, r_srtp_crypto_ctx_new (info,
            0, filter, 0, recvkey, sendkey, NULL))) == R_SRTP_ERROR_OK)
    R_LOG_TRACE ("ctx: %p filter: 0x%.8x crypto: %s", ctx, filter, info->str);

  return ret;
}

RSRTPError
r_srtp_add_crypto_context_for_ssrc_with_mki (RSRTPCtx * ctx,
    ruint32 ssrc, RSRTPCipherSuite cs, ruint8 mkisize,
    const ruint8 * recvkey, const ruint8 * sendkey, const ruint8 * mki)
{
  const RSRTPCipherSuiteInfo * info;
  RSRTPError ret;

  if (R_UNLIKELY (ctx == NULL)) return R_SRTP_ERROR_INVAL;
  if (R_UNLIKELY (recvkey == NULL || sendkey == NULL || mki == NULL))
    return R_SRTP_ERROR_INVAL;
  if (R_UNLIKELY (mkisize == 0 || mkisize > R_SRTP_MAX_MKI_SIZE))
    return R_SRTP_ERROR_INVAL;
  /* EKT and MKI cannot share a context (see RSRTPCtx.has_mki). */
  if (R_UNLIKELY (ctx->ekt != NULL)) return R_SRTP_ERROR_INVAL;
  if (R_UNLIKELY ((info = r_srtp_cipher_suite_get_info (cs)) == NULL))
    return R_SRTP_ERROR_INVAL;
  if (R_UNLIKELY (r_hash_table_contains (ctx->crypto_ssrc,
          RUINT_TO_POINTER (ssrc)) == R_HASH_TABLE_OK))
    return R_SRTP_ERROR_CRYPTO_CTX_EXISTS;

  if ((ret = r_srtp_take_crypto_ctx (ctx, r_srtp_crypto_ctx_new (info,
            ssrc, 0, mkisize, recvkey, sendkey, mki))) == R_SRTP_ERROR_OK) {
    ctx->has_mki = TRUE;
    R_LOG_TRACE ("ctx: %p ssrc: 0x%.8x crypto: %s mki: %u bytes",
        ctx, ssrc, info->str, mkisize);
  }

  return ret;
}

RSRTPError
r_srtp_add_crypto_context_with_filter_with_mki (RSRTPCtx * ctx,
    ruint32 filter, RSRTPCipherSuite cs, ruint8 mkisize,
    const ruint8 * recvkey, const ruint8 * sendkey, const ruint8 * mki)
{
  const RSRTPCipherSuiteInfo * info;
  RSRTPError ret;

  if (R_UNLIKELY (ctx == NULL)) return R_SRTP_ERROR_INVAL;
  if (R_UNLIKELY (filter == 0)) return R_SRTP_ERROR_INVAL;
  if (R_UNLIKELY (recvkey == NULL || sendkey == NULL || mki == NULL))
    return R_SRTP_ERROR_INVAL;
  if (R_UNLIKELY (mkisize == 0 || mkisize > R_SRTP_MAX_MKI_SIZE))
    return R_SRTP_ERROR_INVAL;
  /* EKT and MKI cannot share a context (see RSRTPCtx.has_mki). */
  if (R_UNLIKELY (ctx->ekt != NULL)) return R_SRTP_ERROR_INVAL;
  if (R_UNLIKELY ((info = r_srtp_cipher_suite_get_info (cs)) == NULL))
    return R_SRTP_ERROR_INVAL;

  if ((ret = r_srtp_take_crypto_ctx (ctx, r_srtp_crypto_ctx_new (info,
            0, filter, mkisize, recvkey, sendkey, mki))) == R_SRTP_ERROR_OK) {
    ctx->has_mki = TRUE;
    R_LOG_TRACE ("ctx: %p filter: 0x%.8x crypto: %s mki: %u bytes",
        ctx, filter, info->str, mkisize);
  }

  return ret;
}

RSRTPError
r_srtp_add_master_key (RSRTPCtx * ctx, ruint32 id,
    const ruint8 * recvkey, const ruint8 * sendkey, const ruint8 * mki)
{
  RSRTPCryptoCtx * cctx;
  RSRTPMasterKey * mk;

  if (R_UNLIKELY (ctx == NULL)) return R_SRTP_ERROR_INVAL;
  if (R_UNLIKELY (recvkey == NULL || sendkey == NULL || mki == NULL))
    return R_SRTP_ERROR_INVAL;
  if (R_UNLIKELY ((cctx = r_srtp_find_crypto_ctx (ctx, id)) == NULL))
    return R_SRTP_ERROR_NO_CRYPTO_CTX;
  if (R_UNLIKELY (cctx->mkisize == 0))
    return R_SRTP_ERROR_NO_CRYPTO_CTX;
  if (R_UNLIKELY (r_srtp_find_master_key (cctx, mki) != NULL))
    return R_SRTP_ERROR_CRYPTO_CTX_EXISTS;

  if ((mk = r_srtp_master_key_new (cctx->csinfo, cctx->mkisize,
          recvkey, sendkey, mki)) == NULL)
    return R_SRTP_ERROR_OOM;

  mk->next = cctx->keys;
  cctx->keys = mk;
  R_LOG_TRACE ("ctx: %p id: 0x%.8x added master key", ctx, id);
  return R_SRTP_ERROR_OK;
}

RSRTPError
r_srtp_set_send_master_key (RSRTPCtx * ctx, ruint32 id, const ruint8 * mki)
{
  RSRTPCryptoCtx * cctx;
  const RSRTPMasterKey * mk;

  if (R_UNLIKELY (ctx == NULL || mki == NULL)) return R_SRTP_ERROR_INVAL;
  if (R_UNLIKELY ((cctx = r_srtp_find_crypto_ctx (ctx, id)) == NULL))
    return R_SRTP_ERROR_NO_CRYPTO_CTX;
  if (R_UNLIKELY (cctx->mkisize == 0))
    return R_SRTP_ERROR_NO_CRYPTO_CTX;
  if (R_UNLIKELY ((mk = r_srtp_find_master_key (cctx, mki)) == NULL))
    return R_SRTP_ERROR_NO_CRYPTO_CTX;

  cctx->sendkey = (RSRTPMasterKey *) mk;
  R_LOG_TRACE ("ctx: %p id: 0x%.8x selected send master key", ctx, id);
  return R_SRTP_ERROR_OK;
}

static RSRTPEktKey *
r_srtp_ekt_find_key (const RSRTPEkt * ekt, ruint16 spi)
{
  RSRTPEktKey * k;

  for (k = ekt->keys; k != NULL; k = k->next) {
    if (k->spi == spi)
      return k;
  }

  return NULL;
}

RSRTPError
r_srtp_add_ekt_key (RSRTPCtx * ctx, ruint16 spi, RSRTPEktCipher cipher,
    const ruint8 * key, RSRTPCipherSuite cs, const ruint8 * salt, rsize saltsize)
{
  const RSRTPCipherSuiteInfo * info;
  RSRTPEktKey * k;
  RCryptoCipher * kek;

  if (R_UNLIKELY (ctx == NULL || key == NULL)) return R_SRTP_ERROR_INVAL;
  if (R_UNLIKELY (salt == NULL && saltsize > 0)) return R_SRTP_ERROR_INVAL;
  if (R_UNLIKELY (saltsize > R_SRTP_MAX_SALT_SIZE)) return R_SRTP_ERROR_INVAL;
  /* EKT and MKI cannot share a context (see RSRTPCtx.has_mki). */
  if (R_UNLIKELY (ctx->has_mki)) return R_SRTP_ERROR_INVAL;
  if (R_UNLIKELY ((info = r_srtp_cipher_suite_get_info (cs)) == NULL))
    return R_SRTP_ERROR_INVAL;
  /* The transported salt must match the suite it keys, so a recovered master
   * key + this salt form a complete key+salt blob for that suite. */
  if (R_UNLIKELY (saltsize != info->saltbits / 8))
    return R_SRTP_ERROR_INVAL;

  switch (cipher) {
    case R_SRTP_EKT_CIPHER_AESKW_128:
      kek = r_cipher_aes_128_ecb_new (key);
      break;
    case R_SRTP_EKT_CIPHER_AESKW_256:
      kek = r_cipher_aes_256_ecb_new (key);
      break;
    default:
      return R_SRTP_ERROR_INVAL;
  }
  if (R_UNLIKELY (kek == NULL))
    return R_SRTP_ERROR_OOM;

  if (ctx->ekt == NULL) {
    if (R_UNLIKELY ((ctx->ekt = r_mem_new0 (RSRTPEkt)) == NULL)) {
      r_crypto_cipher_unref (kek);
      return R_SRTP_ERROR_OOM;
    }
  }
  if (R_UNLIKELY (r_srtp_ekt_find_key (ctx->ekt, spi) != NULL)) {
    r_crypto_cipher_unref (kek);
    return R_SRTP_ERROR_CRYPTO_CTX_EXISTS;
  }
  if (R_UNLIKELY ((k = r_mem_new0 (RSRTPEktKey)) == NULL)) {
    r_crypto_cipher_unref (kek);
    return R_SRTP_ERROR_OOM;
  }

  k->spi = spi;
  k->order = ++ctx->ekt->order;
  k->kek = kek;
  k->csinfo = info;
  k->saltsize = saltsize;
  if (saltsize > 0)
    r_memcpy (k->salt, salt, saltsize);
  k->next = ctx->ekt->keys;
  ctx->ekt->keys = k;
  R_LOG_TRACE ("ctx: %p ekt spi: 0x%.4x crypto: %s", ctx, spi, info->str);
  return R_SRTP_ERROR_OK;
}

RSRTPError
r_srtp_remove_ekt_key (RSRTPCtx * ctx, ruint16 spi)
{
  RSRTPEktKey ** it, * k;

  if (R_UNLIKELY (ctx == NULL)) return R_SRTP_ERROR_INVAL;
  if (R_UNLIKELY (ctx->ekt == NULL)) return R_SRTP_ERROR_NO_CRYPTO_CTX;

  for (it = &ctx->ekt->keys; (k = *it) != NULL; it = &k->next) {
    if (k->spi == spi) {
      if (ctx->ekt->sendkey == k)
        ctx->ekt->sendkey = NULL;
      *it = k->next;
      r_srtp_ekt_key_free (k);
      R_LOG_TRACE ("ctx: %p removed ekt spi: 0x%.4x", ctx, spi);
      return R_SRTP_ERROR_OK;
    }
  }

  return R_SRTP_ERROR_NO_CRYPTO_CTX;
}

RSRTPError
r_srtp_set_ekt_send_key (RSRTPCtx * ctx, ruint16 spi)
{
  RSRTPEktKey * k;

  if (R_UNLIKELY (ctx == NULL)) return R_SRTP_ERROR_INVAL;
  if (R_UNLIKELY (ctx->ekt == NULL)) return R_SRTP_ERROR_NO_CRYPTO_CTX;
  if (R_UNLIKELY ((k = r_srtp_ekt_find_key (ctx->ekt, spi)) == NULL))
    return R_SRTP_ERROR_NO_CRYPTO_CTX;

  ctx->ekt->sendkey = k;
  R_LOG_TRACE ("ctx: %p ekt send spi: 0x%.4x", ctx, spi);
  return R_SRTP_ERROR_OK;
}

RSRTPError
r_srtp_set_ekt_full_interval (RSRTPCtx * ctx, RClockTime interval)
{
  if (R_UNLIKELY (ctx == NULL)) return R_SRTP_ERROR_INVAL;
  if (R_UNLIKELY (ctx->ekt == NULL)) return R_SRTP_ERROR_NO_CRYPTO_CTX;

  ctx->ekt->full_interval = interval;
  return R_SRTP_ERROR_OK;
}

RSRTPError
r_srtp_set_ekt_key_ttl (RSRTPCtx * ctx, ruint16 spi, RClockTime ttl)
{
  RSRTPEktKey * k;
  RClockTime now;

  if (R_UNLIKELY (ctx == NULL)) return R_SRTP_ERROR_INVAL;
  if (R_UNLIKELY (ctx->ekt == NULL)) return R_SRTP_ERROR_NO_CRYPTO_CTX;
  if (R_UNLIKELY ((k = r_srtp_ekt_find_key (ctx->ekt, spi)) == NULL))
    return R_SRTP_ERROR_NO_CRYPTO_CTX;

  now = r_time_get_ts_monotonic ();
  k->expires = ttl > 0 && ttl <= R_CLOCK_TIME_NONE - now ? now + ttl : 0;
  return R_SRTP_ERROR_OK;
}

RSRTPError
r_srtp_set_encrypted_header_extension (RSRTPCtx * ctx, ruint8 id,
    rboolean encrypted)
{
  if (R_UNLIKELY (ctx == NULL)) return R_SRTP_ERROR_INVAL;
  /* 0 is padding, never an element ID (RFC 8285); reject it so a stray 0
   * can never mark the padding run as encrypted. */
  if (R_UNLIKELY (id == 0)) return R_SRTP_ERROR_INVAL;

  if (ctx->hdrext_ids == NULL) {
    if (!encrypted)
      return R_SRTP_ERROR_OK;
    /* One bit per one/two-byte header ID (RFC 8285: 1..14 / 1..255). */
    if (R_UNLIKELY (!r_bitset_init_heap (ctx->hdrext_ids, 256)))
      return R_SRTP_ERROR_OOM;
  }

  r_bitset_set_bit (ctx->hdrext_ids, id, encrypted);
  R_LOG_TRACE ("ctx: %p hdr-ext id: %u encrypted: %d", ctx, id, encrypted);
  return R_SRTP_ERROR_OK;
}

/* Replaces the stream of the same SSRC and direction, if any. */
static RSRTPError
r_srtp_keep_stream (RSRTPCtx * ctx, RSRTPStream * stream)
{
  if (!stream->kept) {
    if (R_UNLIKELY (r_hash_table_insert (ctx->streams[stream->dir],
            RUINT_TO_POINTER (stream->ssrc), stream) != R_HASH_TABLE_OK))
      return R_SRTP_ERROR_OOM;
    stream->kept = TRUE;
  }

  return R_SRTP_ERROR_OK;
}

/* A new stream is up to the caller to keep, or to let go of with r_srtp_release_stream. Anyone
 * can send a packet with an SSRC of their choice, so what it takes for an inbound one to be kept
 * is that it's authentic. */
static RSRTPStream *
r_srtp_get_stream (RSRTPCtx * ctx, ruint32 ssrc, RSRTPDirection dir, RSRTPError * err)
{
  RSRTPStream * ret;
  const RSRTPCryptoCtx * cctx;

  if ((ret = r_hash_table_lookup (ctx->streams[dir], RUINT_TO_POINTER (ssrc))) != NULL)
    return ret;

  if ((cctx = r_srtp_lookup_crypto_ctx (ctx, ssrc)) == NULL)
    *err = R_SRTP_ERROR_NO_CRYPTO_CTX;
  else if (R_UNLIKELY ((ret = r_srtp_stream_new (ssrc, cctx, dir, ctx->hdrext_ids != NULL)) == NULL))
    *err = R_SRTP_ERROR_OOM;

  return ret;
}

static void
r_srtp_release_stream (RSRTPStream * stream)
{
  if (stream != NULL && !stream->kept)
    r_srtp_stream_free (stream);
}

static RSRTPError
r_srtp_stream_replay_check (RSRTPState * s, ruint64 idx, ruint32 ssrc)
{
  R_LOG_TRACE ("stream: 0x%.8x: cur 0x%"R_RTP_SEQIDX_FMT" est 0x%"R_RTP_SEQIDX_FMT,
      ssrc, s->index, idx);

  if (idx <= s->index) {
    if (idx + s->window->bits <= s->index) {
      R_LOG_INFO ("stream: 0x%.8x: est 0x%"R_RTP_SEQIDX_FMT" is too old"
          " (cur 0x%"R_RTP_SEQIDX_FMT")",
          ssrc, idx, s->index);
      return R_SRTP_ERROR_REPLAY_TOO_OLD;
    } else if (r_bitset_is_bit_set (s->window, s->index - idx)) {
      R_LOG_INFO ("stream: 0x%.8x: est 0x%"R_RTP_SEQIDX_FMT" already received",
          ssrc, idx);
      return R_SRTP_ERROR_REPLAYED;
    }
  }

  return R_SRTP_ERROR_OK;
}

static RSRTPError
r_srtp_stream_rtp_replay_add (RSRTPState * s, ruint64 idx)
{
  s->roconly = FALSE;
  if (idx > s->index) {
    r_bitset_shl (s->window, (ruint) MIN (idx - s->index, s->window->bits));
    r_bitset_set_bit (s->window, 0, TRUE);
    s->index = idx;
  } else {
    r_bitset_set_bit (s->window, s->index - idx, TRUE);
  }

  return R_SRTP_ERROR_OK;
}

static inline void
r_srtp_state_create_iv (ruint8 * iv, rsize ivsize, const ruint8 * salt,
    rsize saltsize, ruint32 ssrc, ruint64 idx)
{
  r_memcpy (iv + ivsize - (sizeof (ruint16) + saltsize), salt, saltsize);
  iv[ivsize - (sizeof (ruint16) + 10)] ^= ((ssrc >> 24) & 0xff);
  iv[ivsize - (sizeof (ruint16) +  9)] ^= ((ssrc >> 16) & 0xff);
  iv[ivsize - (sizeof (ruint16) +  8)] ^= ((ssrc >>  8) & 0xff);
  iv[ivsize - (sizeof (ruint16) +  7)] ^= ((ssrc      ) & 0xff);
  iv[ivsize - (sizeof (ruint16) +  6)] ^= ((idx >> 40) & 0xff);
  iv[ivsize - (sizeof (ruint16) +  5)] ^= ((idx >> 32) & 0xff);
  iv[ivsize - (sizeof (ruint16) +  4)] ^= ((idx >> 24) & 0xff);
  iv[ivsize - (sizeof (ruint16) +  3)] ^= ((idx >> 16) & 0xff);
  iv[ivsize - (sizeof (ruint16) +  2)] ^= ((idx >>  8) & 0xff);
  iv[ivsize - (sizeof (ruint16) +  1)] ^= ((idx      ) & 0xff);
}

static inline rboolean
r_srtp_hdrext_id_encrypted (const RSRTPCtx * ctx, ruint8 id)
{
  return ctx->hdrext_ids != NULL && r_bitset_is_bit_set (ctx->hdrext_ids, id);
}

/* TRUE if @p ext (the 4-byte extension header) uses an RFC 8285 profile that
 * RFC 6904 can encrypt: 0xBEDE (one-byte) or 0x100x (two-byte). */
static inline rboolean
r_srtp_hdrext_profile_supported (const ruint8 * ext, ruint16 * profile)
{
  ruint16 p = r_load_be16 (ext);
  *profile = p;
  return p == 0xbede || (p & 0xfff0) == 0x1000;
}

/* RFC 6904: XOR the header-extension keystream over the bodies of the
 * elements whose IDs are configured for encryption, in place over @p ext (the
 * whole extension including its 4-byte header). Element headers, padding, the
 * 4-byte header and the bodies of non-encrypted elements are left untouched.
 * CTR keystream is symmetric, so the same routine encrypts and decrypts. */
static RSRTPError
r_srtp_crypt_hdrext (const RSRTPCtx * ctx, RSRTPStream * stream,
    ruint16 profile, ruint8 * ext, rsize extsize, ruint32 ssrc, ruint64 idx)
{
  rboolean twobyte = (profile & 0xfff0) == 0x1000;
  ruint8 * data, * ks, * iv;
  rsize datalen, ivsize, i;

  if (extsize <= sizeof (ruint32))
    return R_SRTP_ERROR_OK;                   /* header only, no elements */
  data = ext + sizeof (ruint32);
  datalen = extsize - sizeof (ruint32);

  if (R_UNLIKELY ((ks = r_malloc (datalen)) == NULL))
    return R_SRTP_ERROR_OOM;
  r_memclear (ks, datalen);
  ivsize = stream->hdrcipher->info->ivsize;
  iv = r_alloca0 (ivsize);
  r_srtp_state_create_iv (iv, ivsize, stream->hdrsalt, stream->hdrsaltsize,
      ssrc, idx);
  if (R_UNLIKELY (r_crypto_cipher_encrypt (stream->hdrcipher, ks, datalen, ks,
          iv, ivsize) != R_CRYPTO_CIPHER_OK)) {
    r_memclear (ks, datalen);
    r_free (ks);
    return R_SRTP_ERROR_INTERNAL;
  }

  for (i = 0; i < datalen; ) {
    ruint8 eid;
    rsize hdrlen, bodylen;

    if (data[i] == 0x00) {                    /* inter-element padding */
      i++;
      continue;
    }

    if (twobyte) {
      if (i + 2 > datalen) break;
      eid = data[i];
      bodylen = data[i + 1];
      hdrlen = 2;
    } else {
      eid = data[i] >> 4;
      if (eid == 0 || eid == 15) break;       /* RFC 8285 4.1.2, 4.2: stop */
      bodylen = (data[i] & 0x0f) + 1;
      hdrlen = 1;
    }
    if (i + hdrlen + bodylen > datalen) break; /* truncated element */

    if (r_srtp_hdrext_id_encrypted (ctx, eid)) {
      rsize j;
      for (j = i + hdrlen; j < i + hdrlen + bodylen; j++)
        data[j] ^= ks[j];
    }
    i += hdrlen + bodylen;
  }

  r_memclear (ks, datalen);
  r_free (ks);
  return R_SRTP_ERROR_OK;
}

/* --- EKT (RFC 8870) ------------------------------------------------------ */

/* Length of a FullEKTField wrapping a @p keysize-octet master key under @p k. */
static inline rsize
r_srtp_ekt_full_size (const RSRTPEktKey * k)
{
  rsize keysize = k->csinfo->cipher->keybits / 8;
  return R_AES_KEY_WRAP_PAD_SIZE (1 + keysize + 8) + R_SRTP_EKT_FULL_TRAILER;
}

/* TRUE if @p k is for the suite and the master salt that we send with. The field doesn't tell of
 * them, so for a receiver it's those of the EKTKey that go with the key (RFC 8870 4.3.2). */
static rboolean
r_srtp_ekt_key_fits (const RSRTPEktKey * k, const RSRTPCryptoCtx * cctx)
{
  return k->csinfo == cctx->csinfo &&
      r_memcmp (r_srtp_master_key_blob (cctx, cctx->sendkey, R_SRTP_DIRECTION_OUTBOUND) +
          cctx->csinfo->cipher->keybits / 8, k->salt, k->saltsize) == 0;
}

/* TRUE once the lifetime of @p k is over. It MUST NOT be used to encrypt nor to decrypt from then
 * on (RFC 8870 5.2.2). */
static rboolean
r_srtp_ekt_key_expired (const RSRTPEktKey * k)
{
  return k->expires > 0 && r_time_get_ts_monotonic () >= k->expires;
}

/* TRUE while @p k may still wrap a key: a sender must stop using an EKTKey past
 * its TTL or the cipher's wrap cap (RFC 8870 4.3.2). */
static rboolean
r_srtp_ekt_key_usable (const RSRTPEktKey * k)
{
  return R_LIKELY (k->uses < R_SRTP_EKT_MAX_USES) && !r_srtp_ekt_key_expired (k);
}

/* Decide whether an outbound packet carries a Full EKT field, and advance the
 * sender policy state (RFC 8870 4.6): a burst of Full fields when the send key
 * first appears or rolls (bumping the epoch) and when it's to go under another
 * EKTKey (for which epochs start over, 4.1), then periodically thereafter.
 * An expired/over-used EKTKey stops emitting Full fields (degrades to Short) so
 * it never wraps a key beyond its limits; the app is expected to have rolled to
 * a fresh EKTKey by then. This only decides -- the wrap is counted when the
 * Full field is actually emitted (r_srtp_ekt_tx_sent_full), so a protect that
 * fails after sizing doesn't burn usage. */
static rboolean
r_srtp_ekt_tx_prepare (const RSRTPEkt * ekt, RSRTPStream * stream)
{
  rboolean full;

  if (stream->ekt_tx_key != stream->cctx->sendkey || stream->ekt_tx_order != ekt->sendkey->order) {
    if (stream->ekt_tx_order != ekt->sendkey->order)
      stream->ekt_tx_epoch = 0;
    else
      stream->ekt_tx_epoch++;               /* the app rolled the send key */
    stream->ekt_tx_order = ekt->sendkey->order;
    stream->ekt_tx_key = stream->cctx->sendkey;
    stream->ekt_tx_burst = R_SRTP_EKT_FULL_BURST;
  }

  full = stream->ekt_tx_burst > 0 ||
      (ekt->full_interval > 0 &&
       r_time_get_ts_monotonic () - stream->ekt_tx_last_full >= ekt->full_interval);

  return full && r_srtp_ekt_key_usable (ekt->sendkey);
}

/* Record an emitted Full field: retire a burst slot, restart the periodic
 * timer, and count the wrap under the send EKTKey. */
static void
r_srtp_ekt_tx_sent_full (RSRTPEkt * ekt, RSRTPStream * stream)
{
  if (stream->ekt_tx_burst > 0)
    stream->ekt_tx_burst--;
  stream->ekt_tx_last_full = r_time_get_ts_monotonic ();
  ekt->sendkey->uses++;
}

/* Build a FullEKTField into @p out: AES-KW(EKTPlaintext) followed by
 * SPI || Epoch || Length || 0x02 (RFC 8870 4.1). EKTPlaintext is
 * SRTPMasterKeyLength || SRTPMasterKey || SSRC || ROC. */
static rboolean
r_srtp_ekt_build_full (const RSRTPEktKey * k, const ruint8 * mk, rsize keysize,
    ruint32 ssrc, ruint32 roc, ruint16 epoch, ruint8 * out)
{
  ruint8 pt[1 + R_SRTP_EKT_MAX_MASTERKEY + 8];
  rsize ptlen = 1 + keysize + 8;
  rsize wlen = R_AES_KEY_WRAP_PAD_SIZE (ptlen);
  rsize total = wlen + R_SRTP_EKT_FULL_TRAILER;
  ruint8 * p;

  pt[0] = (ruint8) keysize;
  r_memcpy (pt + 1, mk, keysize);
  p = pt + 1 + keysize;
  p[0] = (ruint8)(ssrc >> 24); p[1] = (ruint8)(ssrc >> 16);
  p[2] = (ruint8)(ssrc >>  8); p[3] = (ruint8)(ssrc      );
  p[4] = (ruint8)(roc  >> 24); p[5] = (ruint8)(roc  >> 16);
  p[6] = (ruint8)(roc  >>  8); p[7] = (ruint8)(roc       );

  if (R_UNLIKELY (!r_cipher_aes_key_wrap_pad (k->kek, out, pt, ptlen))) {
    r_memclear (pt, sizeof (pt));
    return FALSE;
  }
  r_memclear (pt, sizeof (pt));

  p = out + wlen;
  p[0] = (ruint8)(k->spi >> 8); p[1] = (ruint8)(k->spi);
  p[2] = (ruint8)(epoch  >> 8); p[3] = (ruint8)(epoch );
  p[4] = (ruint8)(total  >> 8); p[5] = (ruint8)(total );
  p[6] = R_SRTP_EKT_TYPE_FULL;
  return TRUE;
}

/* The context for master key @p mk, which came for @p ssrc under @p k. */
static RSRTPCryptoCtx *
r_srtp_ekt_crypto_ctx_new (const RSRTPEktKey * k, ruint32 ssrc, const ruint8 * mk)
{
  rsize keysize = k->csinfo->cipher->keybits / 8;
  ruint8 blob[R_SRTP_EKT_MAX_MASTERKEY + R_SRTP_MAX_SALT_SIZE];
  RSRTPCryptoCtx * ret;

  r_memcpy (blob, mk, keysize);
  r_memcpy (blob + keysize, k->salt, k->saltsize);
  ret = r_srtp_crypto_ctx_new (k->csinfo, ssrc, 0, 0, blob, blob, NULL);
  r_memclear (blob, sizeof (blob));
  return ret;
}

/* Install a master key recovered from a FullEKTField for what we receive from
 * @p ssrc, and seed the ROC (RFC 8870 4.3.2). The stream so far is kept with
 * its key for the packets that are still under way. */
static RSRTPError
r_srtp_ekt_install (RSRTPCtx * ctx, const RSRTPEktKey * k, ruint32 ssrc,
    const ruint8 * mk, rsize mklen, ruint16 epoch, ruint32 roc)
{
  RSRTPCryptoCtx * cctx;
  RSRTPStream * stream, * old;
  RSRTPStream tmp;
  RSRTPError err;

  if (R_UNLIKELY (mklen != k->csinfo->cipher->keybits / 8))
    return R_SRTP_ERROR_INTERNAL;
  if (R_UNLIKELY ((cctx = r_srtp_ekt_crypto_ctx_new (k, ssrc, mk)) == NULL))
    return R_SRTP_ERROR_OOM;
  if (R_UNLIKELY ((stream = r_srtp_stream_new (ssrc, cctx, R_SRTP_DIRECTION_INBOUND,
            ctx->hdrext_ids != NULL)) == NULL)) {
    r_srtp_crypto_ctx_free (cctx);
    return R_SRTP_ERROR_OOM;
  }
  old = r_hash_table_lookup (ctx->streams[R_SRTP_DIRECTION_INBOUND], RUINT_TO_POINTER (ssrc));
  stream->ekt_cctx = cctx;
  stream->app_keyed = old != NULL && (old->ekt_cctx == NULL || old->app_keyed);
  stream->ekt_rx_order = k->order;
  stream->ekt_rx_epoch = epoch;
  stream->rtp.index = ((ruint64) roc) << 16;
  stream->rtp.roconly = TRUE;
  if (old == NULL) {
    if (R_UNLIKELY ((err = r_srtp_keep_stream (ctx, stream)) != R_SRTP_ERROR_OK)) {
      r_srtp_release_stream (stream);
      return err;
    }
  } else {
    /* The table has the new one where the old one was, so that there is nothing to fail. */
    tmp = *old;
    *old = *stream;
    *stream = tmp;
    r_memclear_secure (&tmp, sizeof (tmp));
    old->kept = TRUE;
    if (stream->used > 0) {
      r_srtp_stream_set_prev (stream, NULL);
      old->prev = stream;
    } else {
      /* Nothing came under that key, so it's the one before it that is in use. */
      old->prev = stream->prev;
      stream->prev = NULL;
      r_srtp_stream_free (stream);
    }
  }

  R_LOG_TRACE ("ctx: %p ekt installed key for ssrc 0x%.8x roc %u", ctx, ssrc, roc);
  return R_SRTP_ERROR_OK;
}

/* TRUE if @p mk under @p k is the key that @p stream has already. */
static rboolean
r_srtp_ekt_is_same_key (const RSRTPStream * stream, const RSRTPEktKey * k, const ruint8 * mk, rsize mklen)
{
  const ruint8 * blob = r_srtp_master_key_blob (stream->cctx, stream->cctx->keys, R_SRTP_DIRECTION_INBOUND);

  return stream->cctx->csinfo == k->csinfo && mklen == k->csinfo->cipher->keybits / 8 &&
      r_memcmp (blob, mk, mklen) == 0 && r_memcmp (blob + mklen, k->salt, k->saltsize) == 0;
}

/* The app has given the key that is in a field now, and may replace it. As this one is for its
 * sender to replace, the stream gets it from here on (r_srtp_update_crypto_context_for_ssrc). */
static RSRTPError
r_srtp_ekt_adopt (RSRTPStream * stream, const RSRTPEktKey * k, const ruint8 * mk)
{
  RSRTPCryptoCtx * cctx;

  if (R_UNLIKELY ((cctx = r_srtp_ekt_crypto_ctx_new (k, stream->ssrc, mk)) == NULL))
    return R_SRTP_ERROR_OOM;
  if (stream->mkey != NULL)
    stream->mkey = cctx->keys;
  if (stream->starts != NULL)               /* there is no more than one without an MKI */
    stream->starts->mkey = cctx->keys;
  stream->cctx = stream->ekt_cctx = cctx;
  stream->app_keyed = TRUE;
  return R_SRTP_ERROR_OK;
}

/* Process the EKT field trailing an inbound @p size-octet packet for @p ssrc,
 * returning what it tells in @p info. A ShortEKTField is a no-op, and
 * so is one of an unknown type (RFC 8870 4.1); a FullEKTField installs the
 * recovered key unless it's no newer than the one that is there.
 * Returns an error (drop the packet) on a malformed field, unknown SPI, failed
 * unwrap or SSRC mismatch. */
static RSRTPError
r_srtp_ekt_ingest (RSRTPCtx * ctx, ruint32 ssrc, const ruint8 * data,
    rsize size, RSRTPEktField * info)
{
  const ruint8 * field;
  const RSRTPEktKey * k;
  RSRTPStream * stream;
  ruint8 pt[64];
  rsize flen, ctlen, ptlen, mklen;
  ruint16 spi, epoch;
  ruint32 inner_ssrc, roc;
  rboolean repeated, same;
  RSRTPError err = R_SRTP_ERROR_OK;

  if (R_UNLIKELY (size < 1))
    return R_SRTP_ERROR_BAD_RTP_HDR;
  if (data[size - 1] == R_SRTP_EKT_TYPE_SHORT) {
    info->size = 1;
    return R_SRTP_ERROR_OK;
  }
  if (R_UNLIKELY (data[size - 1] == R_SRTP_EKT_TYPE_RESERVED || size < R_SRTP_EKT_EXT_TRAILER))
    return R_SRTP_ERROR_INVAL;

  flen = ((rsize) data[size - 3] << 8) | data[size - 2];
  if (data[size - 1] != R_SRTP_EKT_TYPE_FULL) {
    if (R_UNLIKELY (flen > size || flen <= R_SRTP_EKT_EXT_TRAILER))
      return R_SRTP_ERROR_INVAL;
    info->size = flen;
    return R_SRTP_ERROR_OK;
  }
  /* The ciphertext must be a whole number of 64-bit blocks, at least 16, and
   * small enough that its plaintext fits the scratch (our suites need far less). */
  if (R_UNLIKELY (flen > size || flen < R_SRTP_EKT_FULL_TRAILER + 16))
    return R_SRTP_ERROR_INVAL;
  field = data + size - flen;
  ctlen = flen - R_SRTP_EKT_FULL_TRAILER;
  if (R_UNLIKELY ((ctlen & 7) != 0 || ctlen > sizeof (pt) + 8))
    return R_SRTP_ERROR_INVAL;

  spi   = ((ruint16) field[ctlen] << 8) | field[ctlen + 1];
  epoch = ((ruint16) field[ctlen + 2] << 8) | field[ctlen + 3];
  if (R_UNLIKELY ((((rsize) field[ctlen + 4] << 8) | field[ctlen + 5]) != flen))
    return R_SRTP_ERROR_INVAL;
  if (R_UNLIKELY ((k = r_srtp_ekt_find_key (ctx->ekt, spi)) == NULL))
    return R_SRTP_ERROR_NO_CRYPTO_CTX;

  stream = r_hash_table_lookup (ctx->streams[R_SRTP_DIRECTION_INBOUND], RUINT_TO_POINTER (ssrc));

  /* Go on with the key that is there if the field is no newer: the startup burst repeats an
   * epoch, and a replay repeats or lowers it. Epochs count from 0 for each EKTKey, so a field
   * under one from before the current is old whatever its epoch. The epoch is taken as strictly
   * increasing; more than 2^16 rekeys under one EKTKey would stall rather than accept a replay. */
  if (stream != NULL && (stream->ekt_rx_order > k->order ||
        (stream->ekt_rx_order == k->order && stream->ekt_rx_epoch > epoch))) {
    info->size = flen;
    return R_SRTP_ERROR_OK;
  }
  repeated = stream != NULL && stream->ekt_rx_order == k->order && stream->ekt_rx_epoch == epoch;

  if (R_UNLIKELY (r_srtp_ekt_key_expired (k))) {
    if (!repeated)
      return R_SRTP_ERROR_NO_CRYPTO_CTX;
    info->size = flen;
    return R_SRTP_ERROR_OK;
  }

  /* All have the same EKTKey, so one of ours is good too if it's sent back to us. What we sent
   * would then be taken for what another sends. */
  if (R_UNLIKELY (!repeated && r_hash_table_contains (ctx->streams[R_SRTP_DIRECTION_OUTBOUND],
          RUINT_TO_POINTER (ssrc)) == R_HASH_TABLE_OK))
    return R_SRTP_ERROR_WRONG_DIRECTION;

  if (R_UNLIKELY (!r_cipher_aes_key_unwrap_pad (k->kek, pt, &ptlen, field, ctlen)))
    return R_SRTP_ERROR_AUTH;

  mklen = pt[0];
  if (R_UNLIKELY (ptlen != 1 + mklen + 8)) {
    r_memclear (pt, sizeof (pt));
    return R_SRTP_ERROR_INVAL;
  }
  inner_ssrc = ((ruint32) pt[1 + mklen] << 24) | ((ruint32) pt[1 + mklen + 1] << 16) |
      ((ruint32) pt[1 + mklen + 2] << 8) | (ruint32) pt[1 + mklen + 3];
  roc = ((ruint32) pt[1 + mklen + 4] << 24) | ((ruint32) pt[1 + mklen + 5] << 16) |
      ((ruint32) pt[1 + mklen + 6] << 8) | (ruint32) pt[1 + mklen + 7];
  if (R_UNLIKELY (inner_ssrc != ssrc)) {
    /* RFC 8870 4.3.2: the EKTPlaintext SSRC must match the packet. */
    r_memclear (pt, sizeof (pt));
    return R_SRTP_ERROR_AUTH;
  }

  /* A new EKTKey should come with a new master key (RFC 8870 4.5). If it doesn't, starting over
   * would let all packets so far be replayed. */
  same = stream != NULL && r_srtp_ekt_is_same_key (stream, k, pt + 1, mklen);
  if (same && stream->ekt_cctx == NULL)
    err = r_srtp_ekt_adopt (stream, k, pt + 1);
  if (same && err == R_SRTP_ERROR_OK) {
    stream->ekt_rx_order = k->order;
    stream->ekt_rx_epoch = epoch;
  } else if (!same && !repeated) {
    err = r_srtp_ekt_install (ctx, k, ssrc, pt + 1, mklen, epoch, roc);
  }
  r_memclear (pt, sizeof (pt));
  if (R_UNLIKELY (err != R_SRTP_ERROR_OK))
    return err;

  info->size = flen;
  info->hasroc = same || !repeated;
  info->roc = roc;
  return R_SRTP_ERROR_OK;
}

RBuffer *
r_srtp_encrypt_rtp (RSRTPCtx * ctx, RBuffer * packet, RSRTPError * errout)
{
  RSRTPError err;
  RBuffer * ret = NULL;
  RRTPBuffer rtp = R_RTP_BUFFER_INIT;

  if (R_UNLIKELY (ctx == NULL)) R_SRTP_ERRRET (R_SRTP_ERROR_INVAL, beach);
  if (R_UNLIKELY (packet == NULL)) R_SRTP_ERRRET (R_SRTP_ERROR_INVAL, beach);

  if (r_rtp_buffer_map (&rtp, packet, R_SRTP_RTP_MAP)) {
    RMemMapInfo info = R_MEM_MAP_INFO_INIT;
    RBuffer * payload = NULL;
    RSRTPStream * stream;

    if ((stream = r_srtp_get_stream (ctx, r_rtp_buffer_get_ssrc (&rtp),
            R_SRTP_DIRECTION_OUTBOUND, &err)) != NULL) {
      ruint64 idx;

      /* Key (or roll to) the active send key before touching the ciphers. */
      if ((err = r_srtp_stream_ensure_key (ctx, stream, stream->cctx->sendkey)) != R_SRTP_ERROR_OK ||
          (err = r_srtp_keep_stream (ctx, stream)) != R_SRTP_ERROR_OK)
        goto beach_map;

      idx = r_rtp_buffer_estimate_seq_idx (&rtp, stream->rtp.index);
      if ((err = r_srtp_stream_replay_check (&stream->rtp, idx, stream->ssrc)) == R_SRTP_ERROR_OK) {
        rsize tagsize = stream->cctx->csinfo->srtp_tagbits / 8;
        ruint16 profile = 0;
        /* RFC 6904: when an encrypted extension is present it is carried at
         * the front of the new buffer so its ciphertext feeds the auth tag;
         * extlead is its size, 0 when there is nothing to encrypt. */
        rboolean do_hdrext = stream->hdrcipher != NULL && rtp.ext.data != NULL &&
            r_srtp_hdrext_profile_supported (rtp.ext.data, &profile);
        rsize extlead = do_hdrext ? rtp.ext.size : 0;
        /* EKT (RFC 8870): a Full field in the startup burst, else a Short field;
         * it trails the auth tag, so srtplen bounds the SRTP-authenticated part. */
        const RSRTPEktKey * ektkey = ctx->ekt != NULL ? ctx->ekt->sendkey : NULL;
        rboolean ekt_full = FALSE;
        rsize ektlen = 0;
        rsize srtplen = extlead + rtp.pay.size + tagsize + stream->cctx->mkisize;
        rsize payloadsize;

        if (ctx->ekt != NULL) {
          if (R_UNLIKELY (ektkey != NULL && !r_srtp_ekt_key_fits (ektkey, stream->cctx))) {
            R_LOG_WARNING ("stream: 0x%.8x - EKTKey 0x%.4x is for another suite or salt",
                stream->ssrc, ektkey->spi);
            err = R_SRTP_ERROR_INVAL;
            goto beach_map;
          }
          if (ektkey != NULL)
            ekt_full = r_srtp_ekt_tx_prepare (ctx->ekt, stream);
          ektlen = ekt_full ? r_srtp_ekt_full_size (ektkey) : 1;
        }
        payloadsize = srtplen + ektlen;

        r_srtp_stream_rtp_replay_add (&stream->rtp, idx);

        if (stream->cctx->csinfo->authprefixlen > 0) {
          /* FIXME: Handle keystream prefix */
          R_LOG_ERROR ("SRTP Auth prefix not implmented yet...");
          err = R_SRTP_ERROR_INTERNAL;
          goto beach_map;
        }

        if ((payload = r_buffer_new_alloc (NULL, payloadsize, NULL)) != NULL) {
          if (r_buffer_map (payload, &info, R_MEM_MAP_WRITE)) {
            rsize ivsize = stream->rtp.cipher->info->ivsize;
            ruint8 * iv = r_alloca0 (ivsize);

            if (do_hdrext) {
              r_memcpy (info.data, rtp.ext.data, rtp.ext.size);
              if (R_UNLIKELY ((err = r_srtp_crypt_hdrext (ctx, stream, profile,
                      info.data, rtp.ext.size, stream->ssrc, idx)) != R_SRTP_ERROR_OK))
                goto beach_map;
            }

            r_srtp_state_create_iv (iv, ivsize, stream->rtp.salt,
                stream->rtp.saltsize, stream->ssrc, idx);

            R_LOG_TRACE ("Encrypting %u bytes", (ruint)rtp.pay.size);
            /* Fail closed: never emit an unencrypted payload if the cipher
             * rejects the request (e.g. an AEAD suite used on this path). */
            if (R_UNLIKELY (rtp.pay.size > 0 && r_crypto_cipher_encrypt (stream->rtp.cipher,
                    info.data + extlead, rtp.pay.size, rtp.pay.data, iv, ivsize)
                    != R_CRYPTO_CIPHER_OK)) {
              err = R_SRTP_ERROR_INTERNAL;
              goto beach_map;
            }

            /* MKI (RFC 3711 3.1): between the encrypted payload and the auth
             * tag, identifying the send key. Not covered by the auth tag. */
            if (stream->cctx->mkisize > 0)
              r_memcpy (info.data + extlead + rtp.pay.size,
                  r_srtp_master_key_mki (stream->cctx->sendkey),
                  stream->cctx->mkisize);

            /* add auth tag */
            if (tagsize > 0) {
              ruint32 roc = RUINT32_TO_BE ((ruint32)(idx >> 16));
              ruint8 calctag[32];

              r_hmac_reset (stream->rtp.mac);
              if (r_hmac_update (stream->rtp.mac, rtp.hdr.data, rtp.hdr.size) &&
                  (do_hdrext ?
                   r_hmac_update (stream->rtp.mac, info.data, extlead) :
                   (rtp.ext.data == NULL ||
                    r_hmac_update (stream->rtp.mac, rtp.ext.data, rtp.ext.size))) &&
                  r_hmac_update (stream->rtp.mac, info.data + extlead, rtp.pay.size) &&
                  r_hmac_update (stream->rtp.mac, &roc, sizeof (ruint32)) &&
                  r_hmac_get_data (stream->rtp.mac, calctag, sizeof (calctag), NULL)) {
                r_memcpy (info.data + srtplen - tagsize, calctag, tagsize);
              } else {
                R_LOG_ERROR ("HMAC for SRTP auth failed");
                err = R_SRTP_ERROR_INTERNAL;
                goto beach_map;
              }
            }

            /* EKT field (RFC 8870), appended after the auth tag; the SRTP auth
             * does not cover it (the Full field carries its own AES-KW check). */
            if (ekt_full) {
              rsize keysize = stream->cctx->csinfo->cipher->keybits / 8;
              const ruint8 * mk = r_srtp_master_key_blob (stream->cctx,
                  stream->cctx->sendkey, R_SRTP_DIRECTION_OUTBOUND);
              if (R_UNLIKELY (!r_srtp_ekt_build_full (ektkey, mk, keysize,
                      stream->ssrc, (ruint32)(idx >> 16), stream->ekt_tx_epoch,
                      info.data + srtplen))) {
                err = R_SRTP_ERROR_INTERNAL;
                goto beach_map;
              }
              r_srtp_ekt_tx_sent_full (ctx->ekt, stream);
            } else if (ektlen == 1) {
              info.data[srtplen] = R_SRTP_EKT_TYPE_SHORT;
            }

            r_buffer_unmap (payload, &info);

            if (R_UNLIKELY ((ret = r_buffer_replace_byte_range (packet,
                rtp.hdr.size + rtp.ext.size - extlead, -1, payload)) == NULL)) {
              err = R_SRTP_ERROR_INTERNAL;
            }
          } else {
            err = R_SRTP_ERROR_INTERNAL;
          }
        } else {
          err = R_SRTP_ERROR_OOM;
        }
      }
    }

beach_map:
    r_srtp_release_stream (stream);
    if (payload != NULL) {
      r_buffer_unmap (payload, &info);
      r_buffer_unref (payload);
    }
    r_rtp_buffer_unmap (&rtp, packet);
  } else {
    err = R_SRTP_ERROR_BAD_RTP_HDR;
  }

beach:
  if (errout != NULL)
    *errout = err;
  return ret;
}

/* A packet has come under the key of @p stream. */
static void
r_srtp_stream_mark_used (RSRTPStream * stream)
{
  if (stream->used == 0)
    stream->used = r_time_get_ts_monotonic ();
  else
    r_srtp_stream_get_prev (stream);
}

/* A packet that isn't authentic has come, and tells nothing of who has the key. Without one that
 * is, we can still be the ones to send with it (r_srtp_stream_key_is_taken). */
static void
r_srtp_stream_mark_forged (RSRTPStream * stream)
{
  if (stream->used == 0)
    stream->mkey = NULL;
}

/* Check that @p rtp is authentic as the packet of index @p idx, which keys @p stream for it.
 * The size of what is encrypted goes to @p paysize. */
static RSRTPError
r_srtp_stream_verify_rtp (RSRTPCtx * ctx, RSRTPStream * stream, const RRTPBuffer * rtp,
    ruint64 idx, rsize * paysize)
{
  const RSRTPCryptoCtx * cctx = stream->cctx;
  const RSRTPMasterKey * mk = cctx->keys;
  rsize tagsize = cctx->csinfo->srtp_tagbits / 8;
  RSRTPError err;

  if ((err = r_srtp_stream_replay_check (&stream->rtp, idx, stream->ssrc)) != R_SRTP_ERROR_OK)
    return err;
  if (R_UNLIKELY (rtp->pay.size < tagsize + cctx->mkisize))
    return R_SRTP_ERROR_INVAL;
  *paysize = rtp->pay.size - tagsize - cctx->mkisize;

  /* Select the master key: by the packet's MKI when the context uses one, else
   * the sole key. A wrong pick just fails auth below, so reading the MKI ahead
   * of verification is not an oracle. */
  if (cctx->mkisize > 0 &&
      R_UNLIKELY ((mk = r_srtp_find_master_key (cctx, rtp->pay.data + *paysize)) == NULL)) {
    R_LOG_INFO ("stream: 0x%.8x - no master key matches packet MKI", stream->ssrc);
    return R_SRTP_ERROR_NO_CRYPTO_CTX;
  }
  if ((err = r_srtp_stream_ensure_key (ctx, stream, mk)) != R_SRTP_ERROR_OK)
    return err;

  if (cctx->csinfo->authprefixlen > 0) {
    /* FIXME: Handle keystream prefix */
    R_LOG_ERROR ("SRTP Auth prefix not implmented yet...");
    return R_SRTP_ERROR_INTERNAL;
  }

  if (tagsize > 0) {
    ruint32 roc = RUINT32_TO_BE ((ruint32)(idx >> 16));

    r_hmac_reset (stream->rtp.mac);
    if (R_UNLIKELY (!r_hmac_update (stream->rtp.mac, rtp->hdr.data, rtp->hdr.size) ||
          (rtp->ext.data != NULL &&
           !r_hmac_update (stream->rtp.mac, rtp->ext.data, rtp->ext.size)) ||
          !r_hmac_update (stream->rtp.mac, rtp->pay.data, *paysize) ||
          !r_hmac_update (stream->rtp.mac, &roc, sizeof (ruint32)))) {
      R_LOG_ERROR ("HMAC for SRTP auth failed");
      return R_SRTP_ERROR_INTERNAL;
    }
    if (R_UNLIKELY (!r_hmac_verify (stream->rtp.mac, rtp->pay.data + rtp->pay.size - tagsize, tagsize))) {
      R_LOG_INFO ("stream: 0x%.8x - SRTP auth failed for idx 0x%"R_RTP_SEQIDX_FMT,
          stream->ssrc, idx);
      return R_SRTP_ERROR_AUTH;
    }
  }

  return R_SRTP_ERROR_OK;
}

/* Verify @p rtp under the key of @p stream, with the index @p idx found for it. */
static RSRTPError
r_srtp_stream_open_rtp (RSRTPCtx * ctx, RSRTPStream * stream, RRTPBuffer * rtp,
    const RSRTPEktField * field, ruint64 * idx, rsize * paysize)
{
  const rboolean first = stream->rtp.roconly;
  ruint16 seq = r_rtp_buffer_get_seq (rtp);
  RSRTPError err;

  *idx = first ? stream->rtp.index | seq :
      r_rtp_buffer_estimate_seq_idx (rtp, stream->rtp.index);
  err = r_srtp_stream_verify_rtp (ctx, stream, rtp, *idx, paysize);

  /* After more than half of the sequence numbers went by unseen, only the field can tell how
   * often they have wrapped around. */
  if (err != R_SRTP_ERROR_OK && field->hasroc && field->roc != (ruint32)(*idx >> 16)) {
    *idx = ((ruint64) field->roc << 16) | seq;
    if (r_srtp_stream_verify_rtp (ctx, stream, rtp, *idx, paysize) == R_SRTP_ERROR_OK)
      err = R_SRTP_ERROR_OK;
  }

  /* They may also have done so between the field with the key and the first packet under it. */
  if (err != R_SRTP_ERROR_OK && first) {
    *idx = (stream->rtp.index + (1 << 16)) | seq;
    if (r_srtp_stream_verify_rtp (ctx, stream, rtp, *idx, paysize) == R_SRTP_ERROR_OK)
      err = R_SRTP_ERROR_OK;
  }

  return err;
}

RBuffer *
r_srtp_decrypt_rtp (RSRTPCtx * ctx, RBuffer * packet, RSRTPError * errout)
{
  RSRTPError err;
  RBuffer * ret = NULL;
  RBuffer * srtp;
  RBuffer * ektview = NULL;
  RSRTPEktField ektfield = { 0, FALSE, 0 };
  RRTPBuffer rtp = R_RTP_BUFFER_INIT;

  if (R_UNLIKELY (ctx == NULL)) R_SRTP_ERRRET (R_SRTP_ERROR_INVAL, beach);
  if (R_UNLIKELY (packet == NULL)) R_SRTP_ERRRET (R_SRTP_ERROR_INVAL, beach);
  srtp = packet;

  /* EKT (RFC 8870): the EKT field trails the SRTP packet. Ingest it (a Full
   * field installs the sender's key before we decrypt this same packet with
   * it) and decode the SRTP packet from a view with the field stripped. */
  if (ctx->ekt != NULL) {
    RMemMapInfo info = R_MEM_MAP_INFO_INIT;
    ruint32 ssrc;

    if (R_UNLIKELY (!r_buffer_map (packet, &info, R_MEM_MAP_READ)))
      R_SRTP_ERRRET (R_SRTP_ERROR_BAD_RTP_HDR, beach);
    if (R_UNLIKELY (info.size < 12)) {
      r_buffer_unmap (packet, &info);
      R_SRTP_ERRRET (R_SRTP_ERROR_BAD_RTP_HDR, beach);
    }
    ssrc = ((ruint32) info.data[8] << 24) | ((ruint32) info.data[9] << 16) |
        ((ruint32) info.data[10] << 8) | (ruint32) info.data[11];
    err = r_srtp_ekt_ingest (ctx, ssrc, info.data, info.size, &ektfield);
    r_buffer_unmap (packet, &info);
    if (R_UNLIKELY (err != R_SRTP_ERROR_OK))
      goto beach;
    if (R_UNLIKELY (ektfield.size >= r_buffer_get_size (packet)))
      R_SRTP_ERRRET (R_SRTP_ERROR_INVAL, beach);
    if (R_UNLIKELY ((ektview = r_buffer_view (packet, 0,
            r_buffer_get_size (packet) - ektfield.size)) == NULL))
      R_SRTP_ERRRET (R_SRTP_ERROR_OOM, beach);
    srtp = ektview;
  }

  if (r_rtp_buffer_map (&rtp, srtp, R_SRTP_RTP_MAP)) {
    RMemMapInfo info = R_MEM_MAP_INFO_INIT;
    RBuffer * payload = NULL;
    RSRTPStream * stream, * prev;

    if ((stream = r_srtp_get_stream (ctx, r_rtp_buffer_get_ssrc (&rtp),
            R_SRTP_DIRECTION_INBOUND, &err)) != NULL) {
      ruint64 idx;
      rsize payloadsize = 0;

      if ((err = r_srtp_stream_open_rtp (ctx, stream, &rtp, &ektfield, &idx, &payloadsize)) == R_SRTP_ERROR_OK) {
        r_srtp_stream_mark_used (stream);
        err = r_srtp_keep_stream (ctx, stream);
      } else {
        r_srtp_stream_mark_forged (stream);
        if ((prev = r_srtp_stream_get_prev (stream)) != NULL &&
            r_srtp_stream_open_rtp (ctx, prev, &rtp, &ektfield, &idx, &payloadsize) == R_SRTP_ERROR_OK) {
          stream = prev;
          err = R_SRTP_ERROR_OK;
        }
      }

      if (err == R_SRTP_ERROR_OK) {
        ruint16 profile = 0;
        /* RFC 6904: an encrypted extension is decrypted into the front of the
         * output buffer (extlead bytes) only after the auth tag verifies. */
        rboolean do_hdrext = stream->hdrcipher != NULL && rtp.ext.data != NULL &&
            r_srtp_hdrext_profile_supported (rtp.ext.data, &profile);
        rsize extlead = do_hdrext ? rtp.ext.size : 0;

        if (extlead + payloadsize == 0) {
          if (R_UNLIKELY ((ret = r_buffer_view (srtp, 0, rtp.hdr.size + rtp.ext.size)) == NULL))
            err = R_SRTP_ERROR_OOM;
        } else if ((payload = r_buffer_new_alloc (NULL, extlead + payloadsize, NULL)) != NULL) {
          if (r_buffer_map (payload, &info, R_MEM_MAP_WRITE)) {
            rsize ivsize = stream->rtp.cipher->info->ivsize;
            ruint8 * iv = r_alloca0 (ivsize);

            if (do_hdrext) {
              r_memcpy (info.data, rtp.ext.data, rtp.ext.size);
              if (R_UNLIKELY ((err = r_srtp_crypt_hdrext (ctx, stream, profile,
                      info.data, rtp.ext.size, stream->ssrc, idx)) != R_SRTP_ERROR_OK))
                goto beach_map;
            }

            r_srtp_state_create_iv (iv, ivsize, stream->rtp.salt,
                stream->rtp.saltsize, stream->ssrc, idx);

            R_LOG_TRACE ("Decrypting %u bytes", (ruint)payloadsize);
            if (R_UNLIKELY (payloadsize > 0 && r_crypto_cipher_decrypt (stream->rtp.cipher,
                    info.data + extlead, payloadsize, rtp.pay.data, iv, ivsize)
                    != R_CRYPTO_CIPHER_OK)) {
              err = R_SRTP_ERROR_INTERNAL;
              goto beach_map;
            }
            r_buffer_unmap (payload, &info);

            if (R_UNLIKELY ((ret = r_buffer_replace_byte_range (srtp,
                rtp.hdr.size + rtp.ext.size - extlead, -1, payload)) == NULL)) {
              err = R_SRTP_ERROR_INTERNAL;
            }
          } else {
            err = R_SRTP_ERROR_INTERNAL;
          }
        } else {
          err = R_SRTP_ERROR_OOM;
        }

        r_srtp_stream_rtp_replay_add (&stream->rtp, idx);
      }
    }

beach_map:
    r_srtp_release_stream (stream);
    if (payload != NULL) {
      r_buffer_unmap (payload, &info);
      r_buffer_unref (payload);
    }
    r_rtp_buffer_unmap (&rtp, srtp);
  } else {
    err = R_SRTP_ERROR_BAD_RTP_HDR;
  }

beach:
  if (ektview != NULL)
    r_buffer_unref (ektview);
  if (errout != NULL)
    *errout = err;
  return ret;
}

static RSRTPKeyStart *
r_srtp_stream_find_start (const RSRTPStream * stream, const RSRTPMasterKey * mk)
{
  RSRTPKeyStart * ret;

  for (ret = stream->starts; ret != NULL && ret->mkey != mk; ret = ret->next);
  return ret;
}

/* Where the use of the key that @p stream has now began, if not with the packet at @p index. */
static RSRTPKeyStart *
r_srtp_stream_start_key (RSRTPStream * stream, ruint64 index)
{
  RSRTPKeyStart * ret;

  if ((ret = r_srtp_stream_find_start (stream, stream->mkey)) != NULL) {
    ret->index = MIN (ret->index, index);
  } else if ((ret = r_mem_new (RSRTPKeyStart)) != NULL) {
    ret->mkey = stream->mkey;
    ret->index = index;
    ret->next = stream->starts;
    stream->starts = ret;
  }

  return ret;
}

/* The index that @p idx in a packet under @p mk stands for. */
static ruint64
r_srtp_stream_rtcp_index (const RSRTPStream * stream, const RSRTPMasterKey * mk, ruint32 idx)
{
  const RSRTPKeyStart * start;
  ruint64 cur = stream->rtcp.index, ret;

  if (cur == 0)     /* The first of all, with room for those before it that come late. */
    return (ruint64) idx + R_SRTCP_INDEX_SPACE;

  /* Under one key there are no more than the ones from its start up to where the space ends, or a
   * replay from before a wrap could pass for a packet that was lost after it. Without that to go
   * by, it's the closest. */
  start = r_srtp_stream_find_start (stream, mk);
  ret = cur - ((cur - idx) & (R_SRTCP_INDEX_SPACE - 1));
  if (start != NULL && ret >= start->index + R_SRTCP_INDEX_SPACE)
    ret -= R_SRTCP_INDEX_SPACE;
  else if ((start == NULL || ret < start->index) && cur - ret > R_SRTCP_INDEX_SPACE / 2)
    ret += R_SRTCP_INDEX_SPACE;

  return ret;
}

RBuffer *
r_srtp_encrypt_rtcp (RSRTPCtx * ctx, RBuffer * packet, RSRTPError * errout)
{
  RSRTPError err;
  RBuffer * ret = NULL;
  RRTCPBuffer rtcp = R_RTCP_BUFFER_INIT;

  if (R_UNLIKELY (ctx == NULL)) R_SRTP_ERRRET (R_SRTP_ERROR_INVAL, beach);
  if (R_UNLIKELY (packet == NULL)) R_SRTP_ERRRET (R_SRTP_ERROR_INVAL, beach);

  if (r_rtcp_buffer_map (&rtcp, packet, R_MEM_MAP_READ)) {
    RMemMapInfo info = R_MEM_MAP_INFO_INIT;
    RRTCPPacket * rtcppacket;
    RSRTPStream * stream = NULL;

    if (R_UNLIKELY ((rtcppacket = r_rtcp_buffer_get_first_packet (&rtcp)) == NULL ||
          r_rtcp_packet_get_length (rtcppacket) < R_SRTCP_HDR_SIZE)) {
      err = R_SRTP_ERROR_BAD_RTCP_HDR;
      goto beach_map;
    }

    if ((stream = r_srtp_get_stream (ctx, r_rtcp_packet_get_ssrc (rtcppacket),
            R_SRTP_DIRECTION_OUTBOUND, &err)) != NULL) {
      rsize tagsize, newsize;
      const RSRTPKeyStart * start;
      ruint32 idx;

      /* Key (or roll to) the active send key before touching the ciphers. */
      if ((err = r_srtp_stream_ensure_key (ctx, stream, stream->cctx->sendkey)) != R_SRTP_ERROR_OK ||
          (err = r_srtp_keep_stream (ctx, stream)) != R_SRTP_ERROR_OK)
        goto beach_map;

      if (R_UNLIKELY ((start = r_srtp_stream_start_key (stream, stream->rtcp.index + 1)) == NULL)) {
        err = R_SRTP_ERROR_OOM;
        goto beach_map;
      }
      if (R_UNLIKELY (stream->rtcp.index + 1 - start->index >= R_SRTCP_INDEX_SPACE)) {
        R_LOG_INFO ("ssrc (0x%.8x) needs a new key to send more SRTCP", stream->ssrc);
        err = R_SRTP_ERROR_KEY_EXPIRED;
        goto beach_map;
      }
      idx = (ruint32) (++stream->rtcp.index & (R_SRTCP_INDEX_SPACE - 1));

      if (stream->cctx->csinfo->authprefixlen > 0) {
        /* FIXME: Handle keystream prefix */
        R_LOG_ERROR ("SRTP Auth prefix not implmented yet...");
        err = R_SRTP_ERROR_INTERNAL;
        goto beach_map;
      }

      tagsize = stream->cctx->csinfo->srtcp_tagbits / 8;
      newsize = rtcp.info.size + sizeof (ruint32) + tagsize + stream->cctx->mkisize;
      if ((ret = r_buffer_new_alloc (NULL, newsize, NULL)) != NULL) {
        if (r_buffer_map (ret, &info, R_MEM_MAP_WRITE)) {
          rsize ivsize = stream->rtcp.cipher->info->ivsize;
          ruint8 * iv = r_alloca0 (ivsize);
          ruint8 * ptr = info.data;

          r_memcpy (ptr, rtcp.info.data, R_SRTCP_HDR_SIZE);
          ptr += R_SRTCP_HDR_SIZE;

          r_srtp_state_create_iv (iv, ivsize, stream->rtcp.salt,
              stream->rtcp.saltsize, stream->ssrc, idx);

          R_LOG_TRACE ("Encrypting %u bytes", (ruint)(rtcp.info.size - R_SRTCP_HDR_SIZE));
          if (R_UNLIKELY (r_crypto_cipher_encrypt (stream->rtcp.cipher, ptr,
                  rtcp.info.size - R_SRTCP_HDR_SIZE,
                  rtcp.info.data + R_SRTCP_HDR_SIZE, iv, ivsize) != R_CRYPTO_CIPHER_OK)) {
            err = R_SRTP_ERROR_INTERNAL;
            goto beach_map;
          }
          ptr += rtcp.info.size - R_SRTCP_HDR_SIZE;

          r_store_be32 (ptr, idx | R_SRTCP_E_BIT);
          ptr += sizeof (ruint32);

          /* MKI (RFC 3711 3.4): after the SRTCP index, before the auth tag,
           * identifying the send key. Not covered by the auth tag. */
          if (stream->cctx->mkisize > 0) {
            r_memcpy (ptr, r_srtp_master_key_mki (stream->cctx->sendkey),
                stream->cctx->mkisize);
            ptr += stream->cctx->mkisize;
          }

          /* add auth tag */
          if (tagsize > 0) {
            ruint8 calctag[32];

            r_hmac_reset (stream->rtcp.mac);
            if (r_hmac_update (stream->rtcp.mac, info.data,
                  newsize - stream->cctx->mkisize - tagsize) &&
                r_hmac_get_data (stream->rtcp.mac, calctag, sizeof (calctag), NULL)) {
              r_memcpy (info.data + newsize - tagsize, calctag, tagsize);
            } else {
              R_LOG_ERROR ("HMAC for SRTP auth failed");
              err = R_SRTP_ERROR_INTERNAL;
              goto beach_map;
            }
          }

          err = R_SRTP_ERROR_OK;
          r_buffer_unmap (ret, &info);
        } else {
          err = R_SRTP_ERROR_INTERNAL;
        }
      } else {
        err = R_SRTP_ERROR_OOM;
      }
    }

beach_map:
    r_srtp_release_stream (stream);
    if (err != R_SRTP_ERROR_OK && ret != NULL) {
      r_buffer_unmap (ret, &info);
      r_buffer_unref (ret);
      ret = NULL;
    }
    r_rtcp_buffer_unmap (&rtcp, packet);
  } else {
    err = R_SRTP_ERROR_BAD_RTCP_HDR;
  }

beach:
  if (errout != NULL)
    *errout = err;
  return ret;
}

/* Check that the SRTCP packet in @p pkt is authentic, which keys @p stream for it. Its index goes
 * to @p index, and the size of what comes before that to @p size. */
static RSRTPError
r_srtp_stream_verify_rtcp (RSRTPCtx * ctx, RSRTPStream * stream, const RMemMapInfo * pkt,
    ruint64 * index, rsize * size)
{
  const RSRTPCryptoCtx * cctx = stream->cctx;
  const RSRTPMasterKey * mk = cctx->keys;
  rsize tagsize = cctx->csinfo->srtcp_tagbits / 8;
  const ruint8 * authtag, * srtpidx;
  ruint32 idx;
  RSRTPError err;

  if (R_UNLIKELY (pkt->size < R_SRTCP_HDR_SIZE + sizeof (ruint32) + cctx->mkisize + tagsize))
    return R_SRTP_ERROR_INVAL;
  authtag = pkt->data + pkt->size - tagsize;
  srtpidx = authtag - cctx->mkisize - sizeof (ruint32);
  *size = srtpidx - pkt->data;
  idx = r_load_be32 (srtpidx);

  /* Select the master key by the packet's MKI, which sits between the
   * SRTCP index and the auth tag (RFC 3711 3.4). A wrong pick just fails
   * auth below, so this is not a decryption oracle. */
  if (cctx->mkisize > 0 &&
      R_UNLIKELY ((mk = r_srtp_find_master_key (cctx, srtpidx + sizeof (ruint32))) == NULL)) {
    R_LOG_INFO ("stream: 0x%.8x - no master key matches packet MKI", stream->ssrc);
    return R_SRTP_ERROR_NO_CRYPTO_CTX;
  }

  /* Drop replays before deriving any keys: on an MKI context this keeps an
   * attacker from forcing repeated key derivation by replaying packets that
   * alternate between configured MKIs (the RTP path filters first too). */
  *index = r_srtp_stream_rtcp_index (stream, mk, idx & (R_SRTCP_INDEX_SPACE - 1));
  if ((err = r_srtp_stream_replay_check (&stream->rtcp, *index, stream->ssrc)) != R_SRTP_ERROR_OK)
    return err;
  if ((err = r_srtp_stream_ensure_key (ctx, stream, mk)) != R_SRTP_ERROR_OK)
    return err;

  /* All of the suites encrypt SRTCP. */
  if (R_UNLIKELY ((idx & R_SRTCP_E_BIT) == 0)) {
    R_LOG_INFO ("ssrc (0x%.8x) idx (0x%.8x) SRTCP e-bit mismatch", stream->ssrc, idx);
    return R_SRTP_ERROR_E_BIT_MISMATCH;
  }

  if (cctx->csinfo->authprefixlen > 0) {
    /* FIXME: Handle keystream prefix */
    R_LOG_ERROR ("SRTP Auth prefix not implmented yet...");
    return R_SRTP_ERROR_INTERNAL;
  }

  if (tagsize > 0) {
    r_hmac_reset (stream->rtcp.mac);
    if (R_UNLIKELY (!r_hmac_update (stream->rtcp.mac, pkt->data, *size + sizeof (ruint32)))) {
      R_LOG_ERROR ("HMAC for SRTP auth failed");
      return R_SRTP_ERROR_INTERNAL;
    }
    if (R_UNLIKELY (!r_hmac_verify (stream->rtcp.mac, authtag, tagsize))) {
      R_LOG_INFO ("stream: 0x%.8x - SRTP auth failed for idx 0x%"R_RTP_SEQIDX_FMT,
          stream->ssrc, *index);
      return R_SRTP_ERROR_AUTH;
    }
  }

  return R_LIKELY (r_srtp_stream_start_key (stream, *index) != NULL) ? R_SRTP_ERROR_OK : R_SRTP_ERROR_OOM;
}

RBuffer *
r_srtp_decrypt_rtcp (RSRTPCtx * ctx, RBuffer * packet, RSRTPError * errout)
{
  RSRTPError err;
  RBuffer * ret = NULL;
  RRTCPBuffer rtcp = R_RTCP_BUFFER_INIT;

  if (R_UNLIKELY (ctx == NULL)) R_SRTP_ERRRET (R_SRTP_ERROR_INVAL, beach);
  if (R_UNLIKELY (packet == NULL)) R_SRTP_ERRRET (R_SRTP_ERROR_INVAL, beach);

  if (r_rtcp_buffer_map (&rtcp, packet, R_MEM_MAP_READ)) {
    RMemMapInfo info = R_MEM_MAP_INFO_INIT;
    RRTCPPacket * rtcppacket;
    RSRTPStream * stream = NULL, * prev;

    if (R_UNLIKELY ((rtcppacket = r_rtcp_buffer_get_first_packet (&rtcp)) == NULL ||
          r_rtcp_packet_get_length (rtcppacket) < R_SRTCP_HDR_SIZE)) {
      err = R_SRTP_ERROR_BAD_RTCP_HDR;
      goto beach_map;
    }

    if ((stream = r_srtp_get_stream (ctx, r_rtcp_packet_get_ssrc (rtcppacket),
            R_SRTP_DIRECTION_INBOUND, &err)) != NULL) {
      ruint64 idx = 0;
      rsize newsize = 0;

      if ((err = r_srtp_stream_verify_rtcp (ctx, stream, &rtcp.info, &idx, &newsize)) == R_SRTP_ERROR_OK) {
        r_srtp_stream_mark_used (stream);
        err = r_srtp_keep_stream (ctx, stream);
      } else {
        r_srtp_stream_mark_forged (stream);
        if ((prev = r_srtp_stream_get_prev (stream)) != NULL &&
            r_srtp_stream_verify_rtcp (ctx, prev, &rtcp.info, &idx, &newsize) == R_SRTP_ERROR_OK) {
          stream = prev;
          err = R_SRTP_ERROR_OK;
        }
      }

      if (err == R_SRTP_ERROR_OK) {
        if ((ret = r_buffer_new_alloc (NULL, newsize, NULL)) != NULL) {
          if (r_buffer_map (ret, &info, R_MEM_MAP_WRITE)) {
            rsize ivsize = stream->rtcp.cipher->info->ivsize;
            ruint8 * iv = r_alloca0 (ivsize);

            r_srtp_state_create_iv (iv, ivsize, stream->rtcp.salt,
                stream->rtcp.saltsize, stream->ssrc, idx & (R_SRTCP_INDEX_SPACE - 1));

            /* Copy header and ssrc */
            r_memcpy (info.data, rtcp.info.data, R_SRTCP_HDR_SIZE);

            R_LOG_TRACE ("Decrypting %u bytes", (ruint)info.size);
            if (R_UNLIKELY (r_crypto_cipher_decrypt (stream->rtcp.cipher,
                    info.data + R_SRTCP_HDR_SIZE, info.size - R_SRTCP_HDR_SIZE,
                    rtcp.info.data + R_SRTCP_HDR_SIZE, iv, ivsize) != R_CRYPTO_CIPHER_OK)) {
              err = R_SRTP_ERROR_INTERNAL;
              goto beach_map;
            }
            r_buffer_unmap (ret, &info);
          } else {
            err = R_SRTP_ERROR_INTERNAL;
          }
        } else {
          err = R_SRTP_ERROR_OOM;
        }

        r_srtp_stream_rtp_replay_add (&stream->rtcp, idx);
      }
    }

beach_map:
    r_srtp_release_stream (stream);
    if (err != R_SRTP_ERROR_OK && ret != NULL) {
      r_buffer_unmap (ret, &info);
      r_buffer_unref (ret);
      ret = NULL;
    }
    r_rtcp_buffer_unmap (&rtcp, packet);
  } else {
    err = R_SRTP_ERROR_BAD_RTCP_HDR;
  }

beach:
  if (errout != NULL)
    *errout = err;
  return ret;
}

