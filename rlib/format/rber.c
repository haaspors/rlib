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

/* BER stores tlv->len = 0 for both an indefinite-length encoding and
 * a definite zero-length encoding. They differ by the actual last
 * byte of the length-encoding: 0x80 for indefinite, anything else
 * (typically 0x00) for definite zero. */
#define R_ASN1_BER_TLV_IS_INDEFINITE(tlv) \
    ((tlv)->value[-1] == R_ASN1_BIN_LENGTH_INDEFINITE)

static RAsn1DecoderStatus
r_asn1_ber_parse_length (const ruint8 * ptr, rsize * lensize, rsize * ret)
{
  if (*lensize > 0) {
    if (*ptr == R_ASN1_BIN_LENGTH_INDEFINITE) {
      *lensize = 1;
      *ret = 0;
    } else if (*ptr & R_ASN1_BIN_LENGTH_INDEFINITE) {
      /* definite long form */
      rsize i;

      /* Bound the length-of-length: it must fit in the remaining bytes
       * and in an rsize, else the accumulation below overflows. */
      if ((*ptr & 0x7f) >= *lensize || (*ptr & 0x7f) > sizeof (rsize))
        return R_ASN1_DECODER_OVERFLOW;

      *lensize = *ptr++ & 0x7f;
      for (*ret = i = 0; i < *lensize; i++)
        *ret = (*ret << 8) | *ptr++;
      (*lensize)++;
    } else {
      /* definite short form */
      *lensize = 1;
      *ret = (rsize)*ptr;
    }

    return R_ASN1_DECODER_OK;
  }

  return R_ASN1_DECODER_OVERFLOW;
}

/* @eoc says if an end-of-contents can be here, as it ends an element of indefinite length. */
static RAsn1DecoderStatus
r_asn1_ber_tlv_init (RAsn1BinTLV * tlv, const ruint8 * start, rsize size, rboolean eoc)
{
  rsize lensize, len;
  RAsn1DecoderStatus ret;

  if (size < 2)
    return R_ASN1_DECODER_OVERFLOW;

  lensize = size - 1;
  if ((ret = r_asn1_ber_parse_length (start + 1, &lensize, &len)) ==
      R_ASN1_DECODER_OK) {
    /* The declared content length must fit in the surrounding buffer.
     * Compare via subtraction so the pointer/size math can't overflow
     * on a fabricated long-form length. An indefinite or definite-zero
     * encoding has len == 0 and passes trivially. */
    if (1 + lensize > size || len > size - 1 - lensize)
      return R_ASN1_DECODER_OVERFLOW;
    /* X.690 8.1.3.2: only a constructed element ends with an EOC */
    if (start[1] == R_ASN1_BIN_LENGTH_INDEFINITE && !(*start & R_ASN1_ID_CONSTRUCTED))
      return R_ASN1_DECODER_PARSE_ERROR;
    /* X.690 8.1.5: an EOC is two zero octets, and nothing else has its tag */
    if ((*start & ~R_ASN1_ID_CONSTRUCTED) == R_ASN1_ID_EOC &&
        (!eoc || *start != R_ASN1_ID_EOC || start[1] != 0))
      return R_ASN1_DECODER_PARSE_ERROR;
    tlv->start = start;
    tlv->len = len;
    tlv->value = start + 1 + lensize;
  }
  return ret;
}

/* Find the end of an element. One of indefinite length ends with the EOC that belongs to
 * it. The input decides how deep these are nested, so they are counted, not recursed into. */
static RAsn1DecoderStatus
r_asn1_ber_tlv_end (const RAsn1BinTLV * tlv, const ruint8 * limit, const ruint8 ** end)
{
  RAsn1DecoderStatus ret;
  RAsn1BinTLV cur = *tlv;
  rsize depth = 0;

  do {
    if (R_ASN1_BIN_TLV_IS_ID (&cur, R_ASN1_ID_EOC)) {
      if (depth > 0)
        depth--;
    } else if (cur.len == 0 && R_ASN1_BER_TLV_IS_INDEFINITE (&cur)) {
      depth++;
    }

    *end = R_ASN1_BIN_TLV_NEXT (&cur);
  } while (depth > 0 && (ret = r_asn1_ber_tlv_init (&cur, *end,
          (rsize)(limit - *end), TRUE)) == R_ASN1_DECODER_OK);

  return depth > 0 ? ret : R_ASN1_DECODER_OK;
}

/* Where the elements on the stack end at the latest. Only one of definite length says so. */
static const ruint8 *
r_asn1_ber_decoder_limit (const RAsn1BinDecoder * dec)
{
  const RSList * it;

  for (it = dec->stack; it != NULL; it = it->next) {
    const RAsn1BinTLV * up = it->data;
    if (up->len > 0)
      return R_ASN1_BIN_TLV_NEXT (up);
  }

  return dec->data + dec->size;
}

RAsn1DecoderStatus
r_asn1_ber_decoder_next (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv)
{
  RAsn1DecoderStatus ret;
  RSList * lst;
  const ruint8 * end, * limit;

  if (R_UNLIKELY (dec == NULL || tlv == NULL))
    return R_ASN1_DECODER_INVALID_ARG;

  lst = dec->stack;
  limit = r_asn1_ber_decoder_limit (dec);
  if (tlv->value == NULL && lst != NULL) {
    /* One of indefinite length has to have an end-of-contents. */
    ret = ((RAsn1BinTLV *)lst->data)->len > 0 ? R_ASN1_DECODER_EOC : R_ASN1_DECODER_OVERFLOW;
  } else if (tlv->value == NULL) {
    ret = r_asn1_ber_tlv_init (tlv, dec->data, dec->size, FALSE);
  } else if (lst != NULL && R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_EOC)) {
    ret = R_ASN1_DECODER_EOC;
  } else if ((ret = r_asn1_ber_tlv_end (tlv, limit, &end)) != R_ASN1_DECODER_OK) {
    return ret;
  } else if (end > limit) {
    ret = R_ASN1_DECODER_OVERFLOW;
  } else if (end < limit) {
    ret = r_asn1_ber_tlv_init (tlv, end, (rsize)(limit - end),
        lst != NULL && ((RAsn1BinTLV *)lst->data)->len == 0);
  } else if (lst != NULL && ((RAsn1BinTLV *)lst->data)->len == 0) {
    ret = R_ASN1_DECODER_OVERFLOW;      /* without its end-of-contents */
  } else {
    r_memset (tlv, 0, sizeof (RAsn1BinTLV));
    ret = lst != NULL ? R_ASN1_DECODER_EOC : R_ASN1_DECODER_EOS;
  }

  return ret;
}

RAsn1DecoderStatus
r_asn1_ber_decoder_into (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv)
{
  const ruint8 * ptr;
  rsize size;
  RAsn1BinTLV inner;
  RAsn1DecoderStatus ret;

  if (R_UNLIKELY (dec == NULL || tlv == NULL || tlv->value == NULL))
    return R_ASN1_DECODER_INVALID_ARG;

  if ((size = tlv->len) == 0 && R_ASN1_BER_TLV_IS_INDEFINITE (tlv))
    size = (rsize)(r_asn1_ber_decoder_limit (dec) - tlv->value);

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

  if (size == 0 && !R_ASN1_BER_TLV_IS_INDEFINITE (tlv))
    return R_ASN1_DECODER_EOC;
  if ((ret = r_asn1_ber_tlv_init (&inner, ptr, size, tlv->len == 0)) != R_ASN1_DECODER_OK)
    return ret;

  dec->stack = r_slist_prepend (dec->stack,
      r_memdup (tlv, sizeof (RAsn1BinTLV)));
  *tlv = inner;
  return R_ASN1_DECODER_OK;
}

RAsn1DecoderStatus
r_asn1_ber_decoder_out (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv)
{
  RSList * lst;
  RAsn1BinTLV * up;
  RAsn1DecoderStatus ret;
  const ruint8 * end, * limit;

  if (R_UNLIKELY (dec == NULL || tlv == NULL))
    return R_ASN1_DECODER_INVALID_ARG;
  if (R_UNLIKELY ((lst = dec->stack) == NULL))
    return R_ASN1_DECODER_INVALID_ARG;

  up = lst->data;
  if (up->len > 0) {
    end = R_ASN1_BIN_TLV_NEXT (up);
  } else {
    do {
      ret = r_asn1_ber_decoder_next (dec, tlv);
    } while (ret == R_ASN1_DECODER_OK);

    if (ret != R_ASN1_DECODER_EOC)
      return ret;
    end = R_ASN1_BIN_TLV_NEXT (tlv);
  }

  dec->stack = dec->stack->next;
  r_slist_free1_full (lst, r_free);

  limit = r_asn1_ber_decoder_limit (dec);
  if (end >= dec->data + dec->size) {
    r_memset (tlv, 0, sizeof (RAsn1BinTLV));
    ret = R_ASN1_DECODER_EOS;
  } else if (end >= limit) {
    r_memset (tlv, 0, sizeof (RAsn1BinTLV));
    ret = R_ASN1_DECODER_EOC;
  } else {
    ret = r_asn1_ber_tlv_init (tlv, end, (rsize)(limit - end),
        dec->stack != NULL && ((RAsn1BinTLV *)dec->stack->data)->len == 0);
  }

  return ret;
}

