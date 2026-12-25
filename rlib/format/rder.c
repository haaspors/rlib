/* RLIB - Convenience library for useful things
 * Copyright (C) 2016  Haakon Sporsheim <haakon.sporsheim@gmail.com>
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
#include "rasn1-private.h"

#include <rlib/rmem.h>

static RAsn1DecoderStatus
r_asn1_der_parse_length (const ruint8 * ptr, rsize * lensize, rsize * ret)
{
  if (*lensize > 0) {
    if (*ptr == R_ASN1_BIN_LENGTH_INDEFINITE) {
      return R_ASN1_DECODER_INDEFINITE;
    } else if (*ptr & R_ASN1_BIN_LENGTH_INDEFINITE) {
      /* Long form. DER requires the minimum number of octets (X.690
       * §10.1), so reject lengths that would fit in short form or
       * carry a redundant leading zero, and reject length-of-length
       * counts that can't fit in rsize. */
      rsize nlen, i;

      nlen = *ptr & 0x7f;
      if (nlen == 0 || nlen > sizeof (rsize) || nlen >= *lensize)
        return R_ASN1_DECODER_OVERFLOW;
      ptr++;
      if (ptr[0] == 0 || (nlen == 1 && ptr[0] < 0x80))
        return R_ASN1_DECODER_OVERFLOW;

      for (*ret = i = 0; i < nlen; i++)
        *ret = (*ret << 8) | *ptr++;
      *lensize = nlen + 1;
    } else {
      /* definite short form */
      *lensize = 1;
      *ret = (rsize)*ptr;
    }

    return R_ASN1_DECODER_OK;
  }

  return R_ASN1_DECODER_OVERFLOW;
}

static RAsn1DecoderStatus
r_asn1_der_tlv_init (RAsn1BinTLV * tlv, const ruint8 * start, rsize size)
{
  rsize lensize, len;
  RAsn1DecoderStatus ret;

  if (size < 2)
    return R_ASN1_DECODER_OVERFLOW;

  lensize = size - 1;
  if ((ret = r_asn1_der_parse_length (start + 1, &lensize, &len)) ==
      R_ASN1_DECODER_OK) {
    /* The declared content length must fit in the surrounding buffer.
     * Compare via subtraction so pointer/size arithmetic can't overflow
     * on adversarial lengths (e.g. 2^64 - 1 from a fabricated long-form
     * length octet). */
    if (1 + lensize > size || len > size - 1 - lensize)
      return R_ASN1_DECODER_OVERFLOW;
    tlv->start = start;
    tlv->len = len;
    tlv->value = start + 1 + lensize;
  }
  return ret;
}

RAsn1DecoderStatus
r_asn1_der_decoder_next (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv)
{
  RAsn1DecoderStatus ret;
  RSList * lst;

  if (R_UNLIKELY (dec == NULL || tlv == NULL))
    return R_ASN1_DECODER_INVALID_ARG;

  lst = dec->stack;
  if (tlv->value == NULL && lst != NULL) {
    ret = R_ASN1_DECODER_EOC;
  } else if (tlv->value == NULL) {
    ret = r_asn1_der_tlv_init (tlv, dec->data, dec->size);
  } else if (R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_EOC)) {
    if (lst != NULL) {
      ret = R_ASN1_DECODER_EOC;
    } else if (R_ASN1_BIN_TLV_NEXT (tlv) > dec->data + dec->size) {
      ret = R_ASN1_DECODER_OVERFLOW;
    } else if (R_ASN1_BIN_TLV_NEXT (tlv) == dec->data + dec->size) {
      r_memset (tlv, 0, sizeof (RAsn1BinTLV));
      ret = R_ASN1_DECODER_EOS;
    } else {
      ret = r_asn1_der_tlv_init (tlv, R_ASN1_BIN_TLV_NEXT (tlv),
          dec->data + dec->size - R_ASN1_BIN_TLV_NEXT (tlv));
    }
  } else if (lst != NULL &&
      R_ASN1_BIN_TLV_NEXT (tlv) >= R_ASN1_BIN_TLV_NEXT ((RAsn1BinTLV *)lst->data)) {
    if (R_ASN1_BIN_TLV_NEXT (tlv) == R_ASN1_BIN_TLV_NEXT ((RAsn1BinTLV *)lst->data)) {
      r_memset (tlv, 0, sizeof (RAsn1BinTLV));
      ret = R_ASN1_DECODER_EOC;
    } else {
      ret = R_ASN1_DECODER_OVERFLOW;
    }
  } else {
    if (R_ASN1_BIN_TLV_NEXT (tlv) > dec->data + dec->size) {
      ret = R_ASN1_DECODER_OVERFLOW;
    } else if (R_ASN1_BIN_TLV_NEXT (tlv) == dec->data + dec->size) {
      r_memset (tlv, 0, sizeof (RAsn1BinTLV));
      ret = R_ASN1_DECODER_EOS;
    } else {
      ret = r_asn1_der_tlv_init (tlv, R_ASN1_BIN_TLV_NEXT (tlv),
          dec->data + dec->size - R_ASN1_BIN_TLV_NEXT (tlv));
    }
  }

  if (ret == R_ASN1_DECODER_OK) {
    if (R_ASN1_BIN_TLV_NEXT (tlv) > dec->data + dec->size)
      ret = R_ASN1_DECODER_OVERFLOW;
  } else if (ret == R_ASN1_DECODER_EOS) {
    if (dec->stack != NULL)
      ret = R_ASN1_DECODER_OVERFLOW;
  }

  return ret;
}

RAsn1DecoderStatus
r_asn1_der_decoder_into (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv)
{
  const ruint8 * ptr;
  rsize size;
  RAsn1BinTLV inner;
  RAsn1DecoderStatus ret;

  if (R_UNLIKELY (dec == NULL || tlv == NULL || tlv->value == NULL))
    return R_ASN1_DECODER_INVALID_ARG;

  size = tlv->len;
  if (*tlv->start & R_ASN1_ID_CONSTRUCTED) {
    ptr = tlv->value;
  } else if (R_ASN1_BIN_TLV_ID_IS_TAG (tlv, R_ASN1_ID_OCTET_STRING)) {
    ptr = tlv->value;
  } else if (R_ASN1_BIN_TLV_ID_IS_TAG (tlv, R_ASN1_ID_BIT_STRING)) {
    /* Skip the octet describing unused bits. */
    if (size < 1)
      return R_ASN1_DECODER_OVERFLOW;
    if (tlv->value[0] > 0)
      return R_ASN1_DECODER_NOT_CONSTRUCTED;
    ptr = tlv->value + 1;
    size -= 1;
  } else {
    return R_ASN1_DECODER_NOT_CONSTRUCTED;
  }

  if (size == 0)
    return R_ASN1_DECODER_EOC;
  if ((ret = r_asn1_der_tlv_init (&inner, ptr, size)) != R_ASN1_DECODER_OK)
    return ret;

  dec->stack = r_slist_prepend (dec->stack,
      r_memdup (tlv, sizeof (RAsn1BinTLV)));
  *tlv = inner;
  return R_ASN1_DECODER_OK;
}

RAsn1DecoderStatus
r_asn1_der_decoder_out (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv)
{
  RSList * lst;
  RAsn1BinTLV * up;
  RAsn1DecoderStatus ret;

  if (R_UNLIKELY (dec == NULL || tlv == NULL))
    return R_ASN1_DECODER_INVALID_ARG;
  if (R_UNLIKELY ((lst = dec->stack) == NULL))
    return R_ASN1_DECODER_INVALID_ARG;

  up = lst->data;
  dec->stack = dec->stack->next;
  if (R_ASN1_BIN_TLV_NEXT (up) < dec->data + dec->size) {
    if (dec->stack == NULL || R_ASN1_BIN_TLV_NEXT (up) <
        R_ASN1_BIN_TLV_NEXT ((RAsn1BinTLV *)dec->stack->data)) {
      ret = r_asn1_der_tlv_init (tlv, R_ASN1_BIN_TLV_NEXT (up),
              dec->data + dec->size - R_ASN1_BIN_TLV_NEXT (up));
    } else {
      r_memset (tlv, 0, sizeof (RAsn1BinTLV));
      ret = R_ASN1_DECODER_EOC;
    }
  } else {
    r_memset (tlv, 0, sizeof (RAsn1BinTLV));
    ret = R_ASN1_DECODER_EOS;
  }
  r_slist_free1_full (lst, r_free);
  return ret;
}

