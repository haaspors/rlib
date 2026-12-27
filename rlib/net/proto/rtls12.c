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
#include <rlib/net/proto/rtls12.h>
#include "rtls-private.h"

#include <rlib/crypto/rhmac.h>
#include <rlib/crypto/rmsgdigest.h>
#include <rlib/rmem.h>

#include <stdarg.h>

void
r_tls_hs_messages_add (RTLSHsMessages * msgs, const ruint8 * msg, rsize size)
{
  if (!msgs->keep)
    return;

  if (size > msgs->alloc - msgs->size) {
    rsize alloc = MAX (2 * msgs->alloc, msgs->size + size);
    ruint8 * data;

    if ((data = r_realloc (msgs->data, alloc)) == NULL) {
      r_tls_hs_messages_clear (msgs);
      return;
    }
    msgs->data = data;
    msgs->alloc = alloc;
  }
  r_memcpy (msgs->data + msgs->size, msg, size);
  msgs->size += size;
}

void
r_tls_hs_messages_clear (RTLSHsMessages * msgs)
{
  r_free (msgs->data);
  r_memset (msgs, 0, sizeof (RTLSHsMessages));
}

static void
r_tls_write_u24 (ruint8 * ptr, ruint32 u24)
{
  *ptr = (ruint8) (u24 >> 16);
  r_store_be16 (ptr + 1, (ruint16) u24);
}

static void
r_tls_write_u48 (ruint8 * ptr, ruint64 u48)
{
  r_store_be16 (ptr, (ruint16) (u48 >> 32));
  r_store_be32 (ptr + 2, (ruint32) u48);
}

RTLSError
r_tls_record_split (RBuffer * buf, rboolean dtls, rsize cap, rsize frag, ruint64 seqno,
    rsize * off, RBuffer ** rec)
{
  RMemMapInfo in = R_MEM_MAP_INFO_INIT, out = R_MEM_MAP_INFO_INIT;
  rsize rechdr = dtls ? R_DTLS_RECORD_HDR_SIZE : R_TLS_RECORD_HDR_SIZE, hdr = rechdr, size;
  RTLSError ret = R_TLS_ERROR_OOM;

  *rec = NULL;
  if (*off == RSIZE_MAX)
    return R_TLS_ERROR_OK;
  if (!r_buffer_map (buf, &in, R_MEM_MAP_READ))
    return R_TLS_ERROR_OOM;

  if (dtls && in.data[0] == R_TLS_CONTENT_TYPE_HANDSHAKE) {
    hdr += R_DTLS_HS_HDR_SIZE;
    if (frag > 0)
      cap = MIN (cap, R_DTLS_HS_HDR_SIZE + frag);
  }
  if (*off == 0 && in.size <= rechdr + cap) {
    r_buffer_unmap (buf, &in);
    *off = RSIZE_MAX;
    *rec = r_buffer_ref (buf);
    return R_TLS_ERROR_OK;
  }

  size = MIN (rechdr + cap - hdr, in.size - hdr - *off);
  if ((*rec = r_buffer_new_alloc (NULL, hdr + size, NULL)) != NULL &&
      r_buffer_map (*rec, &out, R_MEM_MAP_WRITE)) {
    r_memcpy (out.data, in.data, hdr);
    r_store_be16 (out.data + rechdr - sizeof (ruint16), (ruint16) (hdr - rechdr + size));
    if (dtls)
      r_tls_write_u48 (out.data + 5, seqno);
    if (hdr > rechdr) {
      r_tls_write_u24 (out.data + rechdr + 6, (ruint32) *off);
      r_tls_write_u24 (out.data + rechdr + 9, (ruint32) size);
    }
    r_memcpy (out.data + hdr, in.data + hdr + *off, size);
    r_buffer_unmap (*rec, &out);
    *off = *off + size < in.size - hdr ? *off + size : RSIZE_MAX;
    ret = R_TLS_ERROR_OK;
  } else if (*rec != NULL) {
    r_buffer_unref (*rec);
    *rec = NULL;
  }
  r_buffer_unmap (buf, &in);
  return ret;
}

rboolean
r_tls_prf_and_hash_for (RMsgDigestType hash, RTLSPrfFunc * prf, RMsgDigest ** hshash)
{
  switch (hash) {
    case R_MSG_DIGEST_TYPE_SHA256:
      *prf = r_tls_1_2_prf_sha256;
      *hshash = r_sha256_new ();
      break;
    case R_MSG_DIGEST_TYPE_SHA384:
      *prf = r_tls_1_2_prf_sha384;
      *hshash = r_sha384_new ();
      break;
    default:
      return FALSE;
  }

  return *hshash != NULL;
}

static RTLSError
r_tls_1_2_prf (RMsgDigestType type, ruint8 * dst, rsize dsize,
    const ruint8 * secret, rsize secsize, va_list args)
{
  ruint8 * seed;
  rsize seedsize;
  RHmac * hmac;
  RTLSError ret;

  if (R_UNLIKELY (dst == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (secret == NULL)) return R_TLS_ERROR_INVAL;
  if (R_UNLIKELY (secsize == 0)) return R_TLS_ERROR_INVAL;

  if (R_UNLIKELY ((seed = r_memdup_aggv (&seedsize, args)) == NULL))
    return R_TLS_ERROR_OOM;

  if ((hmac = r_hmac_new (type, secret, secsize)) != NULL) {
    const rsize mdsize = r_msg_digest_type_size (type);
    ruint8 * scratch = r_alloca (mdsize);
    rsize size;

    r_hmac_update (hmac, seed, seedsize);
    r_hmac_get_data (hmac, scratch, mdsize, &size); /* = A(1) */

    while (dsize > mdsize) {
      r_hmac_reset (hmac);
      r_hmac_update (hmac, scratch, mdsize); /* A(i - 1) */
      r_hmac_update (hmac, seed, seedsize);
      r_hmac_get_data (hmac, dst, mdsize, &size);
      dst += size;
      dsize -= size;

      r_hmac_reset (hmac);
      r_hmac_update (hmac, scratch, mdsize); /* A(i - 1) */
      r_hmac_get_data (hmac, scratch, mdsize, &size); /* = A(i) */
    }

    if (dsize > 0) {
      r_hmac_reset (hmac);
      r_hmac_update (hmac, scratch, mdsize); /* A(i - 1) */
      r_hmac_update (hmac, seed, seedsize);
      r_hmac_get_data (hmac, scratch, mdsize, &size);
      r_memcpy (dst, scratch, dsize);
    }

    ret = R_TLS_ERROR_OK;

    r_memclear (scratch, mdsize);
    r_hmac_free (hmac);
  } else {
    ret = R_TLS_ERROR_OOM;
  }

  r_free (seed);
  return ret;
}

RTLSError
r_tls_1_2_prf_sha224 (ruint8 * dst, rsize dsize,
    const ruint8 * secret, rsize secsize, ...)
{
  va_list args;
  RTLSError ret;

  va_start (args, secsize);
  ret = r_tls_1_2_prf (R_MSG_DIGEST_TYPE_SHA224, dst, dsize, secret, secsize, args);
  va_end (args);

  return ret;
}

RTLSError
r_tls_1_2_prf_sha256 (ruint8 * dst, rsize dsize,
    const ruint8 * secret, rsize secsize, ...)
{
  va_list args;
  RTLSError ret;

  va_start (args, secsize);
  ret = r_tls_1_2_prf (R_MSG_DIGEST_TYPE_SHA256, dst, dsize, secret, secsize, args);
  va_end (args);

  return ret;
}

RTLSError
r_tls_1_2_prf_sha384 (ruint8 * dst, rsize dsize,
    const ruint8 * secret, rsize secsize, ...)
{
  va_list args;
  RTLSError ret;

  va_start (args, secsize);
  ret = r_tls_1_2_prf (R_MSG_DIGEST_TYPE_SHA384, dst, dsize, secret, secsize, args);
  va_end (args);

  return ret;
}

RTLSError
r_tls_1_2_prf_sha512 (ruint8 * dst, rsize dsize,
    const ruint8 * secret, rsize secsize, ...)
{
  va_list args;
  RTLSError ret;

  va_start (args, secsize);
  ret = r_tls_1_2_prf (R_MSG_DIGEST_TYPE_SHA512, dst, dsize, secret, secsize, args);
  va_end (args);

  return ret;
}
