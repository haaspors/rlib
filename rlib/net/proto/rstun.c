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
#include <rlib/net/proto/rstun.h>

#include <rlib/rcrc.h>
#include <rlib/crypto/rhmac.h>
#include <rlib/crypto/rmsgdigest.h>
#include <rlib/rmem.h>
#include <rlib/rstr.h>

rboolean
r_stun_is_valid_msg (rconstpointer buf, rsize size)
{
  const ruint8 * ptr;

  if (R_UNLIKELY (buf == NULL)) return FALSE;
  if (R_UNLIKELY (size < R_STUN_HEADER_SIZE)) return FALSE;

  ptr = buf;
  if (R_UNLIKELY ((*ptr & 0xc0) != 0)) return FALSE;
  if (R_UNLIKELY (size < (rsize)r_stun_msg_len (buf) + R_STUN_HEADER_SIZE)) return FALSE;

  return r_stun_msg_magic_cookie (buf) == RUINT32_FROM_BE (R_STUN_MAGIC_COOKIE);
}

rboolean
r_stun_msg_begin (RStunMsgCtx * ctx, rpointer buf, rsize size,
    RStunClass cls, RStunMethod method,
    const ruint8 transaction_id[R_STUN_TRANSACTION_ID_SIZE])
{
  ruint16 type;

  if (R_UNLIKELY (buf == NULL || size < R_STUN_HEADER_SIZE)) return FALSE;
  if (R_UNLIKELY (((ruint16)cls & ~R_STUN_TYPE_CLASS_MASK) != 0)) return FALSE;
  if (R_UNLIKELY (((ruint16)method & ~R_STUN_TYPE_METHOD_MASK) != 0)) return FALSE;

  ctx->buf = buf;
  ctx->alloc_size = size;
  ctx->used_size = R_STUN_HEADER_SIZE;

  type = ((ruint16)cls & R_STUN_TYPE_CLASS_MASK) | ((ruint16)method & R_STUN_TYPE_METHOD_MASK);
  *(ruint16 *)ctx->buf = RUINT16_TO_BE (type);
  *(ruint16 *)&ctx->buf[R_STUN_MSGLEN_OFFSET] = 0;
  *(ruint32 *)&ctx->buf[R_STUN_MAGIC_COOKIE_OFFSET] = RUINT32_TO_BE (R_STUN_MAGIC_COOKIE);
  r_memcpy (&ctx->buf[R_STUN_TRANSACTION_ID_OFFSET], transaction_id, R_STUN_TRANSACTION_ID_SIZE);

  return TRUE;
}

rboolean
r_stun_msg_add_attribute (RStunMsgCtx * ctx, const RStunAttrTLV * tlv)
{
  rsize size = ((rsize) tlv->len + R_STUN_ATTR_TLV_HEADER_SIZE + 0x3) & ~(rsize) 0x3;

  if (size <= MIN (ctx->alloc_size, (rsize) RUINT16_MAX) - ctx->used_size) {
    ruint8 * ptr = ctx->buf + ctx->used_size;
    ctx->used_size += (ruint16) size;

    *(ruint16 *)&ptr[0] = RUINT16_TO_BE (tlv->type);
    *(ruint16 *)&ptr[2] = RUINT16_TO_BE (tlv->len);
    r_memcpy (&ptr[R_STUN_ATTR_TLV_HEADER_SIZE], tlv->value, tlv->len);

    ptr += R_STUN_ATTR_TLV_HEADER_SIZE + tlv->len;
    r_memset (ptr, 0, ctx->buf + ctx->used_size - ptr); /* padding */

    return TRUE;
  }

  return FALSE;
}

rboolean
r_stun_msg_add_xor_address (RStunMsgCtx * ctx, RStunAttrType type,
    const RSocketAddress * addr)
{
  RStunAttrTLV tlv;
  ruint8 val[4 + 16];

  tlv.start = NULL;
  tlv.type = type;
  tlv.len = 0;
  tlv.value = val;

  val[0] = 0;
  switch (r_socket_address_get_family (addr)) {
    case R_SOCKET_FAMILY_IPV4:
      val[1] = 1;
      {
        ruint16 port = RUINT16_TO_BE (r_socket_address_ipv4_get_port (addr)) ^ *(ruint16 *)&ctx->buf[R_STUN_MAGIC_COOKIE_OFFSET];
        ruint32 ip = RUINT32_TO_BE (r_socket_address_ipv4_get_ip (addr))   ^ *(ruint32 *)&ctx->buf[R_STUN_MAGIC_COOKIE_OFFSET];
        r_memcpy (val + 2, &port, sizeof (ruint16));
        r_memcpy (val + 4, &ip, sizeof (ruint32));
      }
      tlv.len += 4 + sizeof (ruint32);
      break;
    case R_SOCKET_FAMILY_IPV6:
      val[1] = 2;
      {
        ruint16 port_be = RUINT16_TO_BE (r_socket_address_ipv6_get_port (addr));
        ruint8 ip[16];
        rsize i;
        const ruint8 * cookie = (const ruint8 *) &ctx->buf[R_STUN_MAGIC_COOKIE_OFFSET];

        /* X-Port = port XOR most-significant 16 bits of the magic cookie. */
        port_be ^= *(const ruint16 *) cookie;
        r_memcpy (val + 2, &port_be, sizeof (ruint16));

        /* X-Address = address XOR (magic cookie || transaction id). */
        if (!r_socket_address_ipv6_get_ip_bytes (addr, ip))
          return FALSE;
        for (i = 0; i < 16; i++)
          val[4 + i] = ip[i] ^ cookie[i];
      }
      tlv.len += 4 + (128 / 8);
      break;
    default:
      return FALSE;
  }

  return r_stun_msg_add_attribute (ctx, &tlv);
}

rboolean
r_stun_msg_add_message_integrity_short_cred (RStunMsgCtx * ctx,
    rconstpointer key, rsize keysize)
{
  RStunAttrTLV tlv;
  ruint8 val[R_STUN_MSG_INTEGRITY_SIZE];
  RHmac * hmac;
  rboolean ret = FALSE;

  tlv.start = NULL;
  tlv.type = R_STUN_ATTR_TYPE_MESSAGE_INTEGRITY;
  tlv.len = sizeof (val);
  tlv.value = val;

  if (ctx->alloc_size - ctx->used_size >= R_STUN_ATTR_TLV_HEADER_SIZE + R_STUN_MSG_INTEGRITY_SIZE) {
    /* Update message len including the MESSAGE-INTEGRITY attribute */
    ruint16 l = ctx->used_size + R_STUN_ATTR_TLV_HEADER_SIZE + tlv.len - R_STUN_HEADER_SIZE;
    *(ruint16 *)&ctx->buf[R_STUN_MSGLEN_OFFSET] = RUINT16_TO_BE (l);

    if ((hmac = r_hmac_new (R_MSG_DIGEST_TYPE_SHA1, key, keysize)) != NULL) {
      rsize datasize;
      if (r_hmac_update (hmac, ctx->buf, ctx->used_size) &&
          r_hmac_get_data (hmac, val, sizeof (val), &datasize))
        ret = r_stun_msg_add_attribute (ctx, &tlv);
      r_hmac_free (hmac);
    }
  }
  return ret;
}

rboolean
r_stun_msg_add_error_code (RStunMsgCtx * ctx, ruint code, const rchar * reason)
{
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
  ruint8 val[4 + 128];
  rsize rlen = reason != NULL ? r_strlen (reason) : 0;

  if (rlen > sizeof (val) - 4)
    rlen = sizeof (val) - 4;

  val[0] = 0;
  val[1] = 0;
  val[2] = (ruint8) (code / 100);
  val[3] = (ruint8) (code % 100);
  if (rlen > 0)
    r_memcpy (val + 4, reason, rlen);

  tlv.type = R_STUN_ATTR_TYPE_ERROR_CODE;
  tlv.len = (ruint16) (4 + rlen);
  tlv.value = val;
  return r_stun_msg_add_attribute (ctx, &tlv);
}

rboolean
r_stun_msg_add_lifetime (RStunMsgCtx * ctx, ruint32 seconds)
{
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
  ruint8 val[4];

  *(ruint32 *) val = RUINT32_TO_BE (seconds);
  tlv.type = R_STUN_ATTR_TYPE_LIFETIME;
  tlv.len = sizeof (val);
  tlv.value = val;
  return r_stun_msg_add_attribute (ctx, &tlv);
}

rboolean
r_stun_msg_add_channel_number (RStunMsgCtx * ctx, ruint16 channel)
{
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
  ruint8 val[4];

  *(ruint16 *) val = RUINT16_TO_BE (channel);
  val[2] = val[3] = 0;   /* RFFU */
  tlv.type = R_STUN_ATTR_TYPE_CHANNEL_NUMBER;
  tlv.len = sizeof (val);
  tlv.value = val;
  return r_stun_msg_add_attribute (ctx, &tlv);
}

rboolean
r_stun_msg_add_data (RStunMsgCtx * ctx, rconstpointer data, rsize len)
{
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;

  if (R_UNLIKELY (len > 0xffff)) return FALSE;
  tlv.type = R_STUN_ATTR_TYPE_DATA;
  tlv.len = (ruint16) len;
  tlv.value = data;
  return r_stun_msg_add_attribute (ctx, &tlv);
}

rboolean
r_stun_msg_add_string (RStunMsgCtx * ctx, RStunAttrType type,
    const rchar * str, rssize len)
{
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
  rsize slen = len < 0 ? r_strlen (str) : (rsize) len;

  if (R_UNLIKELY (slen > 0xffff)) return FALSE;
  tlv.type = type;
  tlv.len = (ruint16) slen;
  tlv.value = (const ruint8 *) str;
  return r_stun_msg_add_attribute (ctx, &tlv);
}

ruint16
r_stun_msg_end (RStunMsgCtx * ctx, rboolean fingerprint)
{
  ruint16 ret;

  if (fingerprint) {
    ruint32 crc;
    RStunAttrTLV tlv = { ctx->buf + ctx->used_size, R_STUN_ATTR_TYPE_FINGERPRINT, sizeof (ruint32), (const ruint8 *)&crc };
    ruint16 l = ctx->used_size + R_STUN_ATTR_TLV_HEADER_SIZE + tlv.len - R_STUN_HEADER_SIZE;
    /* Update message len including the FINGERPRINT attribute */
    *(ruint16 *)&ctx->buf[R_STUN_MSGLEN_OFFSET] = RUINT16_TO_BE (l);
    crc = RUINT32_TO_BE (r_stun_msg_calc_fingerprint (ctx->buf, &tlv));
    if (!r_stun_msg_add_attribute (ctx, &tlv)) {
      r_memclear (ctx, sizeof (RStunMsgCtx));
      return 0;
    }
  }

  ret = ctx->used_size;
  *(ruint16 *)&ctx->buf[R_STUN_MSGLEN_OFFSET] = RUINT16_TO_BE (ctx->used_size - R_STUN_HEADER_SIZE);
  r_memclear (ctx, sizeof (RStunMsgCtx));

  return ret;
}

rsize
r_stun_channel_data_encode (rpointer buf, rsize size, ruint16 channel,
    rconstpointer data, rsize dlen)
{
  ruint8 * ptr = buf;
  rsize padded = (dlen + 0x3) & ~(rsize) 0x3;

  if (R_UNLIKELY (buf == NULL || dlen > 0xffff)) return 0;
  if (R_UNLIKELY (size < R_STUN_CHANNEL_DATA_HEADER_SIZE + padded)) return 0;

  *(ruint16 *) &ptr[0] = RUINT16_TO_BE (channel);
  *(ruint16 *) &ptr[2] = RUINT16_TO_BE ((ruint16) dlen);
  r_memcpy (&ptr[R_STUN_CHANNEL_DATA_HEADER_SIZE], data, dlen);
  if (padded > dlen)
    r_memset (&ptr[R_STUN_CHANNEL_DATA_HEADER_SIZE + dlen], 0, padded - dlen);

  return R_STUN_CHANNEL_DATA_HEADER_SIZE + padded;
}

rboolean
r_stun_channel_data_parse (rconstpointer buf, rsize size, ruint16 * channel,
    rconstpointer * data, rsize * dlen)
{
  const ruint8 * ptr = buf;
  ruint16 len;

  if (R_UNLIKELY (!r_stun_is_channel_data (buf, size))) return FALSE;
  len = RUINT16_FROM_BE (*(const ruint16 *) &ptr[2]);
  if (R_UNLIKELY ((rsize) R_STUN_CHANNEL_DATA_HEADER_SIZE + len > size)) return FALSE;

  if (channel != NULL)
    *channel = RUINT16_FROM_BE (*(const ruint16 *) ptr);
  if (data != NULL)
    *data = &ptr[R_STUN_CHANNEL_DATA_HEADER_SIZE];
  if (dlen != NULL)
    *dlen = len;

  return TRUE;
}

rboolean
r_stun_turn_long_term_key (const rchar * username, const rchar * realm,
    const rchar * password, ruint8 key[16])
{
  RMsgDigest * md;
  rsize outlen = 0;
  rboolean ret = FALSE;

  if (R_UNLIKELY (username == NULL || realm == NULL || password == NULL))
    return FALSE;

  if ((md = r_msg_digest_new_md5 ()) != NULL) {
    r_msg_digest_update (md, username, r_strlen (username));
    r_msg_digest_update (md, ":", 1);
    r_msg_digest_update (md, realm, r_strlen (realm));
    r_msg_digest_update (md, ":", 1);
    r_msg_digest_update (md, password, r_strlen (password));
    ret = r_msg_digest_get_data (md, key, 16, &outlen) && outlen == 16;
    r_msg_digest_free (md);
  }

  return ret;
}

ruint
r_stun_msg_attribute_count (rconstpointer buf)
{
  RStunAttrTLV tlv = R_STUN_ATTR_TLV_INIT;
  ruint ret = 0;

  if (r_stun_attr_tlv_first (buf, &tlv)) {
    do {
      ret++;
    } while (r_stun_attr_tlv_next (buf, &tlv));
  }

  return ret;
}

rboolean
r_stun_attr_tlv_first (rconstpointer buf, RStunAttrTLV * tlv)
{
  rsize msglen = r_stun_msg_len (buf);
  if (msglen < R_STUN_ATTR_TLV_HEADER_SIZE) return FALSE;

  tlv->start  = &((const ruint8 *)buf)[R_STUN_HEADER_SIZE];
  tlv->type   = RUINT16_FROM_BE (*(ruint16 *)tlv->start);
  tlv->len    = RUINT16_FROM_BE (*((ruint16 *)(tlv->start + 2)));
  tlv->value  = tlv->start + R_STUN_ATTR_TLV_HEADER_SIZE;
  /* The value (tlv->len bytes) must fit within the message, not just the
   * header - the parse_* helpers below read up to tlv->len. */
  if ((rsize)R_STUN_ATTR_TLV_HEADER_SIZE + tlv->len > msglen) return FALSE;
  return TRUE;
}

rboolean
r_stun_attr_tlv_next (rconstpointer buf, RStunAttrTLV * tlv)
{
  const ruint8 * ptr = &((const ruint8 *)buf)[R_STUN_HEADER_SIZE];
  const ruint8 * start;
  rboolean ret;

  start = tlv->value + tlv->len;
  if (tlv->len & 0x3) start += (R_STUN_ATTR_TLV_HEADER_SIZE - (tlv->len & 0x3));

  if ((ret = ((rsize)r_stun_msg_len (buf) >= RPOINTER_TO_SIZE (start) - RPOINTER_TO_SIZE (ptr) + R_STUN_ATTR_TLV_HEADER_SIZE))) {
    tlv->start  = start;
    tlv->type   = RUINT16_FROM_BE (*(ruint16 *)tlv->start);
    tlv->len    = RUINT16_FROM_BE (*((ruint16 *)(tlv->start + 2)));
    tlv->value  = tlv->start + R_STUN_ATTR_TLV_HEADER_SIZE;
    /* As in _first: the value must also fit within the message. */
    if (RPOINTER_TO_SIZE (tlv->value) - RPOINTER_TO_SIZE (ptr) + tlv->len >
        (rsize)r_stun_msg_len (buf))
      ret = FALSE;
  }

  return ret;
}

RSocketAddress *
r_stun_attr_tlv_parse_xor_address (rconstpointer buf, const RStunAttrTLV * tlv)
{
  RSocketAddress * ret;

  if (R_UNLIKELY (tlv->len <= 4)) return NULL;

  switch (tlv->value[1]) {
    case 1: /* IPv4 */
      {
        ruint32 magic, ip;
        ruint16 port;
        if (tlv->len < 4 + 4) return NULL;
        magic = r_stun_msg_magic_cookie (buf);
        port = RUINT16_FROM_BE (*(ruint16 *)(&tlv->value[2]) ^
            *(const ruint16 *)((const ruint8 *)buf + R_STUN_MAGIC_COOKIE_OFFSET));
        ip   = RUINT32_FROM_BE (*(ruint32 *)(&tlv->value[4]) ^ magic);
        ret = r_socket_address_ipv4_new_uint32 (ip, port);
      }
      break;
    case 2: /* IPv6 */
      {
        const ruint8 * cookie = (const ruint8 *) buf + R_STUN_MAGIC_COOKIE_OFFSET;
        ruint16 port_be;
        ruint8 ip[16];
        rsize i;

        if (tlv->len < 4 + 16) return NULL;
        port_be = *(const ruint16 *) &tlv->value[2] ^ *(const ruint16 *) cookie;
        for (i = 0; i < 16; i++)
          ip[i] = tlv->value[4 + i] ^ cookie[i];
        ret = r_socket_address_ipv6_new_from_bytes (ip, RUINT16_FROM_BE (port_be));
      }
      break;
    default:
      ret = NULL;
  }

  return ret;
}

RSocketAddress *
r_stun_attr_tlv_parse_address (rconstpointer buf, const RStunAttrTLV * tlv)
{
  RSocketAddress * ret;

  (void) buf;

  if (R_UNLIKELY (tlv->len <= 4)) return NULL;

  switch (tlv->value[1]) {
    case 1: /* IPv4 */
      {
        ruint16 port;
        ruint32 ip;
        if (tlv->len < 4 + 4) return NULL;
        port = RUINT16_FROM_BE (*(ruint16 *)(&tlv->value[2]));
        ip   = RUINT32_FROM_BE (*(ruint32 *)(&tlv->value[4]));
        ret = r_socket_address_ipv4_new_uint32 (ip, port);
      }
      break;
    case 2: /* IPv6 */
      {
        ruint16 port;
        if (tlv->len < 4 + 16) return NULL;
        port = RUINT16_FROM_BE (*(ruint16 *) &tlv->value[2]);
        ret = r_socket_address_ipv6_new_from_bytes (&tlv->value[4], port);
      }
      break;
    default:
      ret = NULL;
  }

  return ret;
}

ruint8
r_stun_attr_tlv_parse_requested_transport_protocol (rconstpointer buf, const RStunAttrTLV * tlv)
{
  (void) buf;

  if (R_UNLIKELY (tlv->len < 1)) return 0;
  return *tlv->value;
}

ruint
r_stun_attr_tlv_parse_error_code (rconstpointer buf, const RStunAttrTLV * tlv)
{
  (void) buf;

  if (R_UNLIKELY (tlv->len < 4)) return 0;
  return (tlv->value[2] & 0x7) * 100 + MIN (tlv->value[3], 99);
}

static ruint32
r_stun_attr_tlv_parse_u32 (const RStunAttrTLV * tlv)
{
  if (R_UNLIKELY (tlv->len != sizeof (ruint32))) return 0;
  return r_load_be32 (tlv->value);
}

ruint32
r_stun_attr_tlv_parse_lifetime (rconstpointer buf, const RStunAttrTLV * tlv)
{
  (void) buf;

  return r_stun_attr_tlv_parse_u32 (tlv);
}

ruint32
r_stun_attr_tlv_parse_priority (rconstpointer buf, const RStunAttrTLV * tlv)
{
  (void) buf;

  return r_stun_attr_tlv_parse_u32 (tlv);
}

rboolean
r_stun_msg_check_integrity_short_cred (rconstpointer buf,
    const RStunAttrTLV * tlv, rconstpointer key, rsize keysize)
{
  RHmac * hmac;
  rboolean ret;
  rsize len;

  if (R_UNLIKELY (tlv->type != R_STUN_ATTR_TYPE_MESSAGE_INTEGRITY)) return FALSE;
  if (R_UNLIKELY (tlv->len != R_STUN_MSG_INTEGRITY_SIZE)) return FALSE;

  len = (ruint16)(tlv->start - (const ruint8 *)buf);
  if (R_UNLIKELY (len < R_STUN_HEADER_SIZE)) return FALSE;

  if ((hmac = r_hmac_new (R_MSG_DIGEST_TYPE_SHA1, key, keysize)) != NULL) {
    ruint16 be = RUINT16_TO_BE ((ruint16)len +
        R_STUN_ATTR_TLV_HEADER_SIZE + tlv->len - R_STUN_HEADER_SIZE);

    ret = r_hmac_update (hmac, buf, R_STUN_MSGLEN_OFFSET) &&
          r_hmac_update (hmac, &be, sizeof (ruint16)) &&
          r_hmac_update (hmac, ((const ruint8 *)buf) + R_STUN_MAGIC_COOKIE_OFFSET,
            len - (R_STUN_MSGLEN_OFFSET + sizeof (ruint16))) &&
          r_hmac_verify (hmac, tlv->value, tlv->len);
    r_hmac_free (hmac);
  } else {
    ret = FALSE;
  }

  return ret;
}

ruint32
r_stun_msg_calc_fingerprint (rconstpointer buf, const RStunAttrTLV * tlv)
{
  ruint32 crc;

  if (R_UNLIKELY (tlv->type != R_STUN_ATTR_TYPE_FINGERPRINT)) return FALSE;
  if (R_UNLIKELY (tlv->len != sizeof (ruint32))) return FALSE;

  crc = r_crc32 (buf, RPOINTER_TO_SIZE (tlv->start) - RPOINTER_TO_SIZE (buf));
  return crc ^ R_STUN_FINGERPRINT_XOR;
}

rboolean
r_stun_msg_check_fingerprint (rconstpointer buf, const RStunAttrTLV * tlv)
{
  if (R_UNLIKELY (tlv->type != R_STUN_ATTR_TYPE_FINGERPRINT)) return FALSE;
  if (R_UNLIKELY (tlv->len != sizeof (ruint32))) return FALSE;

  return r_stun_msg_calc_fingerprint (buf, tlv) == r_load_be32 (tlv->value);
}

