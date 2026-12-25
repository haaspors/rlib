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
#include <rlib/net/proto/rtls13.h>

#include <rlib/crypto/raes.h>
#include <rlib/crypto/rchacha20.h>
#include <rlib/crypto/rkdf.h>
#include <rlib/crypto/rhmac.h>
#include <rlib/rmem.h>
#include <rlib/rstr.h>

/* TLSCiphertext record header used as the AEAD additional_data (RFC 8446 5.2):
 * opaque_type=application_data | legacy_record_version=0x0303 | length. */
#define R_TLS13_RECORD_AAD_SIZE   5

/* Without a space for DTLS (RFC 9147 5.9), so both are the same length. */
#define R_TLS13_LABEL_PREFIX      "tls13 "
#define R_DTLS13_LABEL_PREFIX     "dtls13"
#define R_TLS13_LABEL_PREFIX_LEN  6

rboolean
r_tls13_expand_label_full (RMsgDigestType hash, RTLSVersion version,
    const ruint8 * secret, const rchar * label, rsize labellen,
    const ruint8 * context, rsize ctxlen, ruint8 * out, rsize outlen)
{
  /* HkdfLabel: uint16 length | opaque label<7..255> | opaque context<0..255>.
   * Max = 2 + 1 + (6 + 249) + 1 + 255. */
  ruint8 info[2 + 1 + (R_TLS13_LABEL_PREFIX_LEN + 249) + 1 + 255];
  rsize n = 0, hlen = r_msg_digest_type_size (hash);

  if (R_UNLIKELY (secret == NULL || label == NULL || out == NULL ||
        hlen == 0 || outlen == 0 || outlen > 0xffff ||
        labellen == 0 || labellen > 255 - R_TLS13_LABEL_PREFIX_LEN ||
        ctxlen > 255 || (context == NULL && ctxlen != 0)))
    return FALSE;

  info[n++] = (ruint8) (outlen >> 8);
  info[n++] = (ruint8) outlen;
  info[n++] = (ruint8) (R_TLS13_LABEL_PREFIX_LEN + labellen);
  r_memcpy (info + n, r_tls_version_is_dtls (version) ?
      R_DTLS13_LABEL_PREFIX : R_TLS13_LABEL_PREFIX, R_TLS13_LABEL_PREFIX_LEN);
  n += R_TLS13_LABEL_PREFIX_LEN;
  r_memcpy (info + n, label, labellen);
  n += labellen;
  info[n++] = (ruint8) ctxlen;
  if (ctxlen != 0) {
    r_memcpy (info + n, context, ctxlen);
    n += ctxlen;
  }

  return r_hkdf_expand (hash, secret, hlen, info, n, out, outlen);
}

rboolean
r_tls13_expand_label (RMsgDigestType hash, const ruint8 * secret,
    const rchar * label, rsize labellen, const ruint8 * context, rsize ctxlen,
    ruint8 * out, rsize outlen)
{
  return r_tls13_expand_label_full (hash, R_TLS_VERSION_TLS_1_3, secret,
      label, labellen, context, ctxlen, out, outlen);
}

rboolean
r_tls13_derive_secret_full (RMsgDigestType hash, RTLSVersion version,
    const ruint8 * secret, const rchar * label, rsize labellen,
    const ruint8 * transcript_hash, ruint8 * out)
{
  rsize hlen = r_msg_digest_type_size (hash);

  if (R_UNLIKELY (transcript_hash == NULL || hlen == 0))
    return FALSE;

  /* Derive-Secret(Secret, Label, Messages) =
   *   HKDF-Expand-Label(Secret, Label, Transcript-Hash(Messages), HashLen). */
  return r_tls13_expand_label_full (hash, version, secret, label, labellen,
      transcript_hash, hlen, out, hlen);
}

rboolean
r_tls13_derive_secret (RMsgDigestType hash, const ruint8 * secret,
    const rchar * label, rsize labellen, const ruint8 * transcript_hash,
    ruint8 * out)
{
  return r_tls13_derive_secret_full (hash, R_TLS_VERSION_TLS_1_3, secret,
      label, labellen, transcript_hash, out);
}

rboolean
r_tls13_aead_nonce (const ruint8 * iv, rsize ivlen, ruint64 seq, ruint8 * nonce)
{
  rsize i;

  if (R_UNLIKELY (iv == NULL || nonce == NULL ||
        ivlen == 0 || ivlen > R_TLS13_AEAD_NONCE_MAX))
    return FALSE;

  /* nonce = iv XOR left-zero-padded big-endian seq, over the low 8 octets. */
  r_memcpy (nonce, iv, ivlen);
  for (i = 0; i < sizeof (ruint64) && i < ivlen; i++)
    nonce[ivlen - 1 - i] ^= (ruint8) (seq >> (8 * i));

  return TRUE;
}

/* Fill the 5-byte TLSCiphertext header / AEAD additional_data for an
 * encrypted_record of @reclen bytes. */
static void
r_tls13_record_aad (ruint8 * aad, rsize reclen)
{
  aad[0] = (ruint8) R_TLS_CONTENT_TYPE_APPLICATION_DATA;
  aad[1] = 0x03;  /* legacy_record_version = 0x0303 (TLS 1.2) */
  aad[2] = 0x03;
  aad[3] = (ruint8) (reclen >> 8);
  aad[4] = (ruint8) reclen;
}

/* AEAD-seal a 1.3 record: TLSInnerPlaintext (content || type) under the nonce
 * from @iv / @seq with @aad as additional_data. Shared by the TLS and DTLS 1.3
 * record layers, which differ only in @aad (and, for DTLS, the seq encoding). */
static rboolean
r_tls13_seal (const RCryptoCipher * cipher, const ruint8 * iv, rsize ivlen,
    ruint64 seq, const ruint8 * aad, rsize aadlen, RTLSContentType type,
    const ruint8 * content, rsize contentlen, ruint8 * out, rsize outsize,
    rsize * outlen)
{
  ruint8 nonce[R_TLS13_AEAD_NONCE_MAX];
  rsize innerlen = contentlen + 1;        /* content || inner content type */
  rsize reclen = innerlen + R_TLS13_AEAD_TAG_SIZE;

  if (R_UNLIKELY (cipher == NULL || out == NULL || outlen == NULL ||
        (content == NULL && contentlen != 0) || outsize < reclen))
    return FALSE;
  if (R_UNLIKELY (!r_tls13_aead_nonce (iv, ivlen, seq, nonce)))
    return FALSE;

  /* Assemble in place (the AEAD may encrypt in place). */
  if (contentlen != 0)
    r_memmove (out, content, contentlen);
  out[contentlen] = (ruint8) type;

  if (R_UNLIKELY (r_crypto_cipher_encrypt_aead (cipher, out, innerlen, out,
          aad, aadlen, nonce, ivlen,
          out + innerlen, R_TLS13_AEAD_TAG_SIZE) != R_CRYPTO_CIPHER_OK))
    return FALSE;

  *outlen = reclen;
  return TRUE;
}

/* AEAD-open a 1.3 record sealed by r_tls13_seal, recovering the plaintext and
 * its inner content type. Shared by the TLS and DTLS 1.3 record layers. */
static rboolean
r_tls13_open (const RCryptoCipher * cipher, const ruint8 * iv, rsize ivlen,
    ruint64 seq, const ruint8 * aad, rsize aadlen, const ruint8 * record,
    rsize reclen, ruint8 * out, rsize outsize, rsize * outlen,
    RTLSContentType * type)
{
  ruint8 nonce[R_TLS13_AEAD_NONCE_MAX];
  ruint8 tag[R_TLS13_AEAD_TAG_SIZE];
  rsize innerlen;
  rssize i;

  if (R_UNLIKELY (cipher == NULL || record == NULL || out == NULL ||
        outlen == NULL || type == NULL || reclen <= R_TLS13_AEAD_TAG_SIZE))
    return FALSE;
  innerlen = reclen - R_TLS13_AEAD_TAG_SIZE;
  if (R_UNLIKELY (outsize < innerlen))
    return FALSE;
  if (R_UNLIKELY (!r_tls13_aead_nonce (iv, ivlen, seq, nonce)))
    return FALSE;

  r_memcpy (tag, record + innerlen, R_TLS13_AEAD_TAG_SIZE);
  if (R_UNLIKELY (r_crypto_cipher_decrypt_aead (cipher, out, innerlen, record,
          aad, aadlen, nonce, ivlen,
          tag, R_TLS13_AEAD_TAG_SIZE) != R_CRYPTO_CIPHER_OK))
    return FALSE;

  /* Strip the optional trailing zero padding; the last non-zero octet is the
   * real content type (RFC 8446 5.4). An all-zero plaintext has none. */
  for (i = (rssize) innerlen - 1; i >= 0 && out[i] == 0; i--)
    ;
  if (R_UNLIKELY (i < 0)) {
    *type = (RTLSContentType) 0;
    return FALSE;
  }

  *type = (RTLSContentType) out[i];
  *outlen = (rsize) i;
  return TRUE;
}

rboolean
r_tls13_record_protect (const RCryptoCipher * cipher,
    const ruint8 * iv, rsize ivlen, ruint64 seq,
    RTLSContentType type, const ruint8 * content, rsize contentlen,
    ruint8 * out, rsize outsize, rsize * outlen)
{
  ruint8 aad[R_TLS13_RECORD_AAD_SIZE];

  r_tls13_record_aad (aad, contentlen + 1 + R_TLS13_AEAD_TAG_SIZE);
  return r_tls13_seal (cipher, iv, ivlen, seq, aad, sizeof (aad),
      type, content, contentlen, out, outsize, outlen);
}

rboolean
r_tls13_record_unprotect (const RCryptoCipher * cipher,
    const ruint8 * iv, rsize ivlen, ruint64 seq,
    const ruint8 * record, rsize reclen,
    ruint8 * out, rsize outsize, rsize * outlen, RTLSContentType * type)
{
  ruint8 aad[R_TLS13_RECORD_AAD_SIZE];

  r_tls13_record_aad (aad, reclen);
  return r_tls13_open (cipher, iv, ivlen, seq, aad, sizeof (aad),
      record, reclen, out, outsize, outlen, type);
}

rboolean
r_dtls13_record_protect (const RCryptoCipher * cipher,
    const ruint8 * iv, rsize ivlen, ruint64 seq,
    const ruint8 * aad, rsize aadlen,
    RTLSContentType type, const ruint8 * content, rsize contentlen,
    ruint8 * out, rsize outsize, rsize * outlen)
{
  if (R_UNLIKELY (aad == NULL || aadlen == 0))
    return FALSE;
  return r_tls13_seal (cipher, iv, ivlen, seq, aad, aadlen,
      type, content, contentlen, out, outsize, outlen);
}

rboolean
r_dtls13_record_unprotect (const RCryptoCipher * cipher,
    const ruint8 * iv, rsize ivlen, ruint64 seq,
    const ruint8 * aad, rsize aadlen,
    const ruint8 * record, rsize reclen,
    ruint8 * out, rsize outsize, rsize * outlen, RTLSContentType * type)
{
  if (R_UNLIKELY (aad == NULL || aadlen == 0))
    return FALSE;
  return r_tls13_open (cipher, iv, ivlen, seq, aad, aadlen,
      record, reclen, out, outsize, outlen, type);
}

rboolean
r_dtls13_sn_key (RMsgDigestType hash, const ruint8 * secret,
    rsize keylen, ruint8 * sn_key)
{
  return r_tls13_expand_label_full (hash, R_TLS_VERSION_DTLS_1_3, secret,
      R_STR_WITH_SIZE_ARGS ("sn"), NULL, 0, sn_key, keylen);
}

rboolean
r_dtls13_sn_mask (RCryptoCipherAlgorithm aead, const ruint8 * sn_key,
    rsize sn_keylen, const ruint8 * ciphertext, rsize ctlen,
    ruint8 * mask, rsize masklen)
{
  if (R_UNLIKELY (sn_key == NULL || ciphertext == NULL || mask == NULL ||
        masklen == 0 || masklen > R_DTLS13_SN_MAX || ctlen < R_AES_BLOCK_BYTES))
    return FALSE;

  switch (aead) {
    case R_CRYPTO_CIPHER_ALGO_AES: {
      RCryptoCipher * cipher;
      ruint8 block[R_AES_BLOCK_BYTES];
      rboolean ok;

      if (R_UNLIKELY (sn_keylen != 16 && sn_keylen != 24 && sn_keylen != 32))
        return FALSE;
      if ((cipher = r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_ECB,
              (ruint) (sn_keylen * 8), sn_key)) == NULL)
        return FALSE;
      ok = r_cipher_aes_ecb_encrypt_block (cipher, block, ciphertext);
      r_crypto_cipher_unref (cipher);
      if (R_UNLIKELY (!ok))
        return FALSE;
      r_memcpy (mask, block, masklen);
      r_memclear (block, sizeof (block));
      return TRUE;
    }
    case R_CRYPTO_CIPHER_ALGO_CHACHA20: {
      RCryptoCipher * cipher;
      ruint8 iv[R_CHACHA20_CIPHER_IV_SIZE];
      RCryptoCipherResult res;

      /* Ciphertext[0..3] is the (little-endian) block counter and
       * Ciphertext[4..15] the nonce (RFC 9147 4.2.3); the mask is the
       * keystream, so encrypt zeros. */
      if (R_UNLIKELY (sn_keylen != R_CHACHA20_KEY_SIZE))
        return FALSE;
      if ((cipher = r_cipher_chacha20_new (sn_key)) == NULL)
        return FALSE;
      r_memcpy (iv, ciphertext, sizeof (iv));
      r_memclear (mask, masklen);
      res = r_crypto_cipher_encrypt (cipher, mask, masklen, mask, iv, sizeof (iv));
      r_crypto_cipher_unref (cipher);
      return res == R_CRYPTO_CIPHER_OK;
    }
    default:
      return FALSE;
  }
}

static rboolean
r_tls13_hash (RMsgDigestType hash, const ruint8 * data, rsize size,
    ruint8 * out, rsize hlen)
{
  RMsgDigest * md;
  rboolean ok;

  if ((md = r_msg_digest_new (hash)) == NULL)
    return FALSE;
  ok = (size == 0 || r_msg_digest_update (md, data, size)) &&
      r_msg_digest_get_data (md, out, hlen, NULL);
  r_msg_digest_free (md);
  return ok;
}

/* Transcript-Hash("") = Hash of the empty message, the context Derive-Secret
 * binds the "derived" step to. */
static rboolean
r_tls13_empty_transcript (RMsgDigestType hash, ruint8 * out, rsize hlen)
{
  return r_tls13_hash (hash, NULL, 0, out, hlen);
}

rboolean
r_tls13_schedule_init_full (RTLS13Schedule * sched, RMsgDigestType hash,
    RTLSVersion version, const ruint8 * psk, rsize psklen)
{
  static const ruint8 zero[R_TLS13_SECRET_MAX] = { 0 };
  rsize hlen = r_msg_digest_type_size (hash);

  if (R_UNLIKELY (sched == NULL || (psk == NULL) != (psklen == 0) ||
        hlen == 0 || hlen > R_TLS13_SECRET_MAX))
    return FALSE;

  sched->hash = hash;
  sched->version = version;
  sched->hlen = hlen;

  /* Early Secret = HKDF-Extract(0, PSK), or HKDF-Extract(0, 0^HashLen). */
  return r_hkdf_extract (hash, NULL, 0, psk != NULL ? psk : zero,
      psk != NULL ? psklen : hlen, sched->early);
}

rboolean
r_tls13_schedule_init (RTLS13Schedule * sched, RMsgDigestType hash)
{
  return r_tls13_schedule_init_full (sched, hash, R_TLS_VERSION_TLS_1_3, NULL, 0);
}

rboolean
r_tls13_schedule_init_psk (RTLS13Schedule * sched, RMsgDigestType hash,
    const ruint8 * psk, rsize psklen)
{
  return psk != NULL &&
      r_tls13_schedule_init_full (sched, hash, R_TLS_VERSION_TLS_1_3, psk, psklen);
}

rboolean
r_tls13_binder_key (const RTLS13Schedule * sched, ruint8 * out)
{
  ruint8 emptyhash[R_TLS13_SECRET_MAX];

  if (R_UNLIKELY (sched == NULL || out == NULL))
    return FALSE;

  /* binder_key = Derive-Secret(Early, "res binder", ""). */
  return r_tls13_empty_transcript (sched->hash, emptyhash, sched->hlen) &&
      r_tls13_derive_secret_full (sched->hash, sched->version, sched->early,
          R_STR_WITH_SIZE_ARGS ("res binder"), emptyhash, out);
}

rboolean
r_tls13_schedule_early (RTLS13Schedule * sched, const ruint8 * transcript_hash)
{
  if (R_UNLIKELY (sched == NULL || transcript_hash == NULL))
    return FALSE;

  /* client_early_traffic_secret = Derive-Secret(Early, "c e traffic",
   *   Transcript-Hash(ClientHello)). */
  return r_tls13_derive_secret_full (sched->hash, sched->version, sched->early,
      R_STR_WITH_SIZE_ARGS ("c e traffic"), transcript_hash, sched->cet);
}

rboolean
r_tls13_schedule_handshake (RTLS13Schedule * sched, const ruint8 * ecdhe,
    rsize ecdhelen, const ruint8 * transcript_hash)
{
  ruint8 emptyhash[R_TLS13_SECRET_MAX], derived[R_TLS13_SECRET_MAX];

  if (R_UNLIKELY (sched == NULL || ecdhe == NULL || ecdhelen == 0 ||
        transcript_hash == NULL))
    return FALSE;

  /* derived = Derive-Secret(Early, "derived", ""). */
  if (!r_tls13_empty_transcript (sched->hash, emptyhash, sched->hlen) ||
      !r_tls13_derive_secret_full (sched->hash, sched->version, sched->early,
          R_STR_WITH_SIZE_ARGS ("derived"), emptyhash, derived))
    return FALSE;

  /* Handshake Secret = HKDF-Extract(derived, ECDHE). */
  if (!r_hkdf_extract (sched->hash, derived, sched->hlen, ecdhe, ecdhelen,
        sched->handshake))
    return FALSE;

  return r_tls13_derive_secret_full (sched->hash, sched->version, sched->handshake,
            R_STR_WITH_SIZE_ARGS ("c hs traffic"), transcript_hash, sched->chs) &&
         r_tls13_derive_secret_full (sched->hash, sched->version, sched->handshake,
            R_STR_WITH_SIZE_ARGS ("s hs traffic"), transcript_hash, sched->shs);
}

rboolean
r_tls13_schedule_master (RTLS13Schedule * sched, const ruint8 * transcript_hash)
{
  ruint8 emptyhash[R_TLS13_SECRET_MAX], derived[R_TLS13_SECRET_MAX];
  ruint8 zero[R_TLS13_SECRET_MAX];

  if (R_UNLIKELY (sched == NULL || transcript_hash == NULL))
    return FALSE;

  /* Master Secret = HKDF-Extract(Derive-Secret(Handshake, "derived", ""), 0). */
  if (!r_tls13_empty_transcript (sched->hash, emptyhash, sched->hlen) ||
      !r_tls13_derive_secret_full (sched->hash, sched->version, sched->handshake,
          R_STR_WITH_SIZE_ARGS ("derived"), emptyhash, derived))
    return FALSE;

  r_memset (zero, 0, sched->hlen);
  if (!r_hkdf_extract (sched->hash, derived, sched->hlen, zero, sched->hlen,
        sched->master))
    return FALSE;

  return r_tls13_derive_secret_full (sched->hash, sched->version, sched->master,
            R_STR_WITH_SIZE_ARGS ("c ap traffic"), transcript_hash, sched->cap) &&
         r_tls13_derive_secret_full (sched->hash, sched->version, sched->master,
            R_STR_WITH_SIZE_ARGS ("s ap traffic"), transcript_hash, sched->sap) &&
         r_tls13_derive_secret_full (sched->hash, sched->version, sched->master,
            R_STR_WITH_SIZE_ARGS ("exp master"), transcript_hash, sched->exp_master);
}

rboolean
r_tls13_schedule_export (const RTLS13Schedule * sched, const rchar * label,
    rsize labellen, const ruint8 * context, rsize ctxlen, ruint8 * out, rsize outlen)
{
  ruint8 emptyhash[R_TLS13_SECRET_MAX], ctxhash[R_TLS13_SECRET_MAX];
  ruint8 secret[R_TLS13_SECRET_MAX];
  rboolean ret;

  if (R_UNLIKELY (sched == NULL || (context == NULL && ctxlen != 0)))
    return FALSE;

  ret = r_tls13_empty_transcript (sched->hash, emptyhash, sched->hlen) &&
      r_tls13_hash (sched->hash, context, ctxlen, ctxhash, sched->hlen) &&
      r_tls13_derive_secret_full (sched->hash, sched->version, sched->exp_master,
          label, labellen, emptyhash, secret) &&
      r_tls13_expand_label_full (sched->hash, sched->version, secret,
          R_STR_WITH_SIZE_ARGS ("exporter"), ctxhash, sched->hlen, out, outlen);
  r_memclear_secure (secret, sizeof (secret));
  return ret;
}

rboolean
r_tls13_schedule_resumption (RTLS13Schedule * sched,
    const ruint8 * transcript_hash)
{
  if (R_UNLIKELY (sched == NULL || transcript_hash == NULL))
    return FALSE;

  /* resumption_master_secret = Derive-Secret(Master, "res master",
   *   Transcript-Hash(ClientHello..client Finished)). */
  return r_tls13_derive_secret_full (sched->hash, sched->version, sched->master,
      R_STR_WITH_SIZE_ARGS ("res master"), transcript_hash, sched->res_master);
}

rboolean
r_tls13_resumption_psk_full (RMsgDigestType hash, RTLSVersion version,
    const ruint8 * res_master, const ruint8 * nonce, rsize noncelen, ruint8 * out)
{
  rsize hlen = r_msg_digest_type_size (hash);

  if (R_UNLIKELY (res_master == NULL || out == NULL || hlen == 0))
    return FALSE;

  /* PSK = HKDF-Expand-Label(resumption_master_secret, "resumption",
   *   ticket_nonce, HashLen). */
  return r_tls13_expand_label_full (hash, version, res_master,
      R_STR_WITH_SIZE_ARGS ("resumption"), nonce, noncelen, out, hlen);
}

rboolean
r_tls13_resumption_psk (RMsgDigestType hash, const ruint8 * res_master,
    const ruint8 * nonce, rsize noncelen, ruint8 * out)
{
  return r_tls13_resumption_psk_full (hash, R_TLS_VERSION_TLS_1_3, res_master,
      nonce, noncelen, out);
}

static rboolean
r_tls13_key_and_iv (RMsgDigestType hash, RTLSVersion version,
    const ruint8 * secret, const RCryptoCipherInfo * info, RTLS13RecordKeys * out)
{
  ruint8 key[32];
  rsize keylen;

  if (R_UNLIKELY (secret == NULL || info == NULL || out == NULL))
    return FALSE;
  keylen = info->keybits / 8;
  if (R_UNLIKELY (keylen == 0 || keylen > sizeof (key) ||
        info->ivsize == 0 || info->ivsize > R_TLS13_AEAD_NONCE_MAX))
    return FALSE;

  if (!r_tls13_expand_label_full (hash, version, secret,
          R_STR_WITH_SIZE_ARGS ("key"), NULL, 0, key, keylen) ||
      !r_tls13_expand_label_full (hash, version, secret,
          R_STR_WITH_SIZE_ARGS ("iv"), NULL, 0, out->iv, info->ivsize)) {
    r_memclear (key, sizeof (key));
    return FALSE;
  }

  out->cipher = r_crypto_cipher_new (info, key);
  r_memclear (key, sizeof (key));
  if (R_UNLIKELY (out->cipher == NULL))
    return FALSE;
  out->ivlen = info->ivsize;
  out->seq = 0;
  return TRUE;
}

rboolean
r_tls13_traffic_keys (RMsgDigestType hash, const ruint8 * secret,
    const RCryptoCipherInfo * info, RTLS13RecordKeys * out)
{
  return r_tls13_key_and_iv (hash, R_TLS_VERSION_TLS_1_3, secret, info, out);
}

void
r_dtls13_hs_fold (RMsgDigest * hshash, rboolean dtls, const ruint8 * msg, rsize len)
{
  /* DTLS 1.3 excludes the handshake header's message_seq / fragment_offset /
   * fragment_length from the transcript (RFC 9147 5.2): only the TLS-shaped
   * header (the first four bytes) and the body are hashed; TLS folds as-is. */
  if (dtls && len >= R_DTLS_HS_HDR_SIZE) {
    r_msg_digest_update (hshash, msg, R_TLS_HS_HDR_SIZE);
    r_msg_digest_update (hshash, msg + R_DTLS_HS_HDR_SIZE, len - R_DTLS_HS_HDR_SIZE);
  } else {
    r_msg_digest_update (hshash, msg, len);
  }
}

rboolean
r_dtls_replay_check (ruint64 * max, ruint64 * bitmap, ruint64 seq)
{
  if (seq > *max) {
    /* Advance the window to the new high-water mark. */
    ruint64 diff = seq - *max;
    *bitmap = (diff < R_DTLS13_REPLAY_WINDOW) ? (*bitmap << diff) : 0;
    *bitmap |= 1;                             /* bit 0 marks max itself */
    *max = seq;
    return TRUE;
  } else {
    ruint64 diff = *max - seq;
    if (diff >= R_DTLS13_REPLAY_WINDOW)       /* older than the window */
      return FALSE;
    if ((*bitmap & (RUINT64_CONSTANT (1) << diff)) != 0)
      return FALSE;                           /* already seen */
    *bitmap |= (RUINT64_CONSTANT (1) << diff);
    return TRUE;
  }
}

rboolean
r_dtls13_replay_check (RTLS13RecordKeys * keys, ruint64 seq)
{
  return keys != NULL && r_dtls_replay_check (&keys->replay_max, &keys->replay_bitmap, seq);
}

rboolean
r_dtls13_traffic_keys (RMsgDigestType hash, const ruint8 * secret,
    const RCryptoCipherInfo * info, ruint64 epoch, RTLS13RecordKeys * out)
{
  if (!r_tls13_key_and_iv (hash, R_TLS_VERSION_DTLS_1_3, secret, info, out))
    return FALSE;

  out->epoch = epoch;
  /* Each epoch has its own record-sequence space, so the anti-replay window
   * restarts with the keys (RFC 9147 4.5.1). */
  out->replay_max = 0;
  out->replay_bitmap = 0;
  out->failed = 0;
  out->missed = 0;
  if (R_UNLIKELY (!r_dtls13_sn_key (hash, secret, info->keybits / 8,
          out->sn_key))) {
    r_crypto_cipher_unref (out->cipher);
    out->cipher = NULL;
    return FALSE;
  }
  out->sn_keylen = info->keybits / 8;
  return TRUE;
}

rboolean
r_tls13_traffic_update_full (RMsgDigestType hash, RTLSVersion version,
    const ruint8 * secret, ruint8 * out)
{
  ruint8 next[R_TLS13_SECRET_MAX];
  rsize hlen = r_msg_digest_type_size (hash);

  if (R_UNLIKELY (secret == NULL || out == NULL ||
        hlen == 0 || hlen > R_TLS13_SECRET_MAX))
    return FALSE;

  /* application_traffic_secret_N+1 = HKDF-Expand-Label(
   *   application_traffic_secret_N, "traffic upd", "", Hash.length). A temporary
   * keeps this correct when @out aliases @secret for an in-place advance. */
  if (!r_tls13_expand_label_full (hash, version, secret,
        R_STR_WITH_SIZE_ARGS ("traffic upd"), NULL, 0, next, hlen))
    return FALSE;
  r_memcpy (out, next, hlen);
  r_memclear (next, sizeof (next));
  return TRUE;
}

rboolean
r_tls13_traffic_update (RMsgDigestType hash, const ruint8 * secret, ruint8 * out)
{
  return r_tls13_traffic_update_full (hash, R_TLS_VERSION_TLS_1_3, secret, out);
}

rboolean
r_tls13_finished_key_full (RMsgDigestType hash, RTLSVersion version,
    const ruint8 * secret, ruint8 * out)
{
  rsize hlen = r_msg_digest_type_size (hash);

  if (R_UNLIKELY (secret == NULL || out == NULL || hlen == 0))
    return FALSE;

  return r_tls13_expand_label_full (hash, version, secret,
      R_STR_WITH_SIZE_ARGS ("finished"), NULL, 0, out, hlen);
}

rboolean
r_tls13_finished_key (RMsgDigestType hash, const ruint8 * secret, ruint8 * out)
{
  return r_tls13_finished_key_full (hash, R_TLS_VERSION_TLS_1_3, secret, out);
}

rboolean
r_tls13_verify_data (RMsgDigestType hash, const ruint8 * finished_key,
    const ruint8 * transcript_hash, ruint8 * out)
{
  RHmac * hmac;
  rsize hlen = r_msg_digest_type_size (hash);
  rboolean ok;

  if (R_UNLIKELY (finished_key == NULL || transcript_hash == NULL ||
        out == NULL || hlen == 0))
    return FALSE;

  if ((hmac = r_hmac_new (hash, finished_key, hlen)) == NULL)
    return FALSE;
  ok = r_hmac_update (hmac, transcript_hash, hlen) &&
       r_hmac_get_data (hmac, out, hlen, NULL);
  r_hmac_free (hmac);
  return ok;
}

rboolean
r_tls13_cert_verify_tbs (rboolean server, const ruint8 * transcript_hash,
    rsize thlen, ruint8 * out, rsize outsize, rsize * outlen)
{
  /* RFC 8446 4.4.3: 64 octets of 0x20, the context string, a single 0x00, and
   * the transcript hash. The two context strings are both 33 bytes. */
  static const rchar ctx_server[] = "TLS 1.3, server CertificateVerify";
  static const rchar ctx_client[] = "TLS 1.3, client CertificateVerify";
  const rchar * ctx = server ? ctx_server : ctx_client;
  rsize ctxlen = 33;  /* sizeof - 1, both strings */
  rsize n = 64 + ctxlen + 1 + thlen;

  if (R_UNLIKELY (transcript_hash == NULL || out == NULL || outlen == NULL ||
        thlen == 0 || outsize < n))
    return FALSE;

  r_memset (out, 0x20, 64);
  r_memcpy (out + 64, ctx, ctxlen);
  out[64 + ctxlen] = 0x00;
  r_memcpy (out + 64 + ctxlen + 1, transcript_hash, thlen);
  *outlen = n;
  return TRUE;
}

/* SHA-256("HelloRetryRequest"), the ServerHello.random of a HelloRetryRequest. */
static const ruint8 r_tls13_hrr_random[32] = {
  0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02,
  0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
  0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c
};

void
r_tls13_hello_retry_random (ruint8 * out)
{
  if (R_LIKELY (out != NULL))
    r_memcpy (out, r_tls13_hrr_random, sizeof (r_tls13_hrr_random));
}

rboolean
r_tls13_random_is_hrr (const ruint8 * random)
{
  return random != NULL &&
      r_memcmp (random, r_tls13_hrr_random, sizeof (r_tls13_hrr_random)) == 0;
}

/* RFC 8446 4.1.3 downgrade-protection sentinels, stamped into the last 8 bytes
 * of ServerHello.random by a 1.3-capable server that negotiates a lower
 * version: "DOWNGRD\x01" for TLS 1.2, "DOWNGRD\x00" for TLS 1.1 or below. */
static const ruint8 r_tls13_downgrade_tls12[8] = {
  0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01
};
static const ruint8 r_tls13_downgrade_tls11[8] = {
  0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x00
};

void
r_tls13_downgrade_random (ruint8 * random, RTLSVersion negotiated)
{
  if (R_UNLIKELY (random == NULL))
    return;
  if (negotiated == R_TLS_VERSION_TLS_1_2 || negotiated == R_TLS_VERSION_DTLS_1_2)
    r_memcpy (random + R_TLS_HELLO_RANDOM_BYTES - 8, r_tls13_downgrade_tls12, 8);
  else if (negotiated == R_TLS_VERSION_TLS_1_0 || negotiated == R_TLS_VERSION_TLS_1_1 ||
      negotiated == R_TLS_VERSION_DTLS_1_0)
    r_memcpy (random + R_TLS_HELLO_RANDOM_BYTES - 8, r_tls13_downgrade_tls11, 8);
}

rboolean
r_tls13_random_is_downgrade (const ruint8 * random)
{
  if (R_UNLIKELY (random == NULL))
    return FALSE;
  return r_memcmp (random + R_TLS_HELLO_RANDOM_BYTES - 8,
          r_tls13_downgrade_tls12, 8) == 0 ||
      r_memcmp (random + R_TLS_HELLO_RANDOM_BYTES - 8,
          r_tls13_downgrade_tls11, 8) == 0;
}

rboolean
r_tls13_message_hash (RMsgDigestType hash, const ruint8 * msg, rsize msglen,
    ruint8 * out, rsize outsize, rsize * outlen)
{
  RMsgDigest * md;
  rsize hlen = r_msg_digest_type_size (hash);
  rboolean ok;

  if (R_UNLIKELY (msg == NULL || out == NULL || outlen == NULL ||
        hlen == 0 || outsize < 4 + hlen))
    return FALSE;

  /* Handshake header: message_hash type, then a 3-byte length of HashLen. */
  out[0] = (ruint8) R_TLS_HANDSHAKE_TYPE_MESSAGE_HASH;
  out[1] = 0x00;
  out[2] = 0x00;
  out[3] = (ruint8) hlen;

  if ((md = r_msg_digest_new (hash)) == NULL)
    return FALSE;
  ok = r_msg_digest_update (md, msg, msglen) &&
       r_msg_digest_get_data (md, out + 4, hlen, NULL);
  r_msg_digest_free (md);
  if (!ok)
    return FALSE;

  *outlen = 4 + hlen;
  return TRUE;
}
