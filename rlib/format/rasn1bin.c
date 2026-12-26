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
#include "rasn1-private.h"

#include <rlib/format/roid.h>
#include <rlib/charset/rascii.h>
#include <rlib/charset/runicode.h>
#include <rlib/rmem.h>
#include <rlib/rstr.h>
#include <rlib/data/rstring.h>
#include <rlib/rtime.h>

/* What a constructed element has in it is other elements, not a value. The class is left to the
 * caller, who knows if there is an implicit tag. */
#define R_ASN1_BIN_TLV_IS_PRIMITIVE(tlv, tag)                                 \
  ((tlv)->start != NULL &&                                                    \
   (*(tlv)->start & (R_ASN1_ID_PC_MASK | R_ASN1_ID_TAG_MASK)) == (tag))

RAsn1DecoderStatus
r_asn1_bin_tlv_parse_boolean (const RAsn1BinTLV * tlv, rboolean * value)
{
  if (R_UNLIKELY (tlv == NULL || value == NULL))
    return R_ASN1_DECODER_INVALID_ARG;

  if (R_ASN1_BIN_TLV_IS_PRIMITIVE (tlv, R_ASN1_ID_BOOLEAN)) {
    if (tlv->len == 1) {
      *value = *tlv->value != 0;
      return R_ASN1_DECODER_OK;
    } else {
      return R_ASN1_DECODER_OVERFLOW;
    }
  } else {
    return R_ASN1_DECODER_WRONG_TYPE;
  }
}

RAsn1DecoderStatus
r_asn1_bin_tlv_parse_integer_bits (const RAsn1BinTLV * tlv,
    ruint * bits, rboolean * unsign)
{
  if (R_UNLIKELY (tlv == NULL))
    return R_ASN1_DECODER_INVALID_ARG;
  if (R_UNLIKELY (!R_ASN1_BIN_TLV_IS_PRIMITIVE (tlv, R_ASN1_ID_INTEGER)))
    return R_ASN1_DECODER_WRONG_TYPE;
  if (R_UNLIKELY (tlv->len == 0))
    return R_ASN1_DECODER_PARSE_ERROR;

  if (unsign != NULL)
    *unsign = (tlv->value[0] & 0x80) == 0;

  if (bits != NULL) {
    *bits = (ruint)(tlv->len * 8);
    if (tlv->value[0] == 0)
      *bits -= 8;
  }

  return R_ASN1_DECODER_OK;
}

RAsn1DecoderStatus
r_asn1_bin_tlv_parse_integer_i32 (const RAsn1BinTLV * tlv, rint32 * value)
{
  if (R_UNLIKELY (tlv == NULL || value == NULL))
    return R_ASN1_DECODER_INVALID_ARG;
  if (R_ASN1_BIN_TLV_IS_PRIMITIVE (tlv, R_ASN1_ID_INTEGER) ||
      R_ASN1_BIN_TLV_IS_PRIMITIVE (tlv, R_ASN1_ID_ENUMERATED)) {
    ruint32 u = 0;
    const ruint8 * ptr = tlv->value;
    const ruint8 * end = tlv->value + tlv->len;
    rsize bits = tlv->len * 8;

    if (R_UNLIKELY (tlv->len == 0))
      return R_ASN1_DECODER_PARSE_ERROR;
    if (tlv->value[0] == 0) {
      bits -= 8;
      ptr++;
    }

    if (R_UNLIKELY (bits > sizeof (u) * 8))
      return R_ASN1_DECODER_OVERFLOW;

    if ((tlv->value[0] & 0x80) == 0) {
      /* For a positive value the high bit of the first non-zero byte
       * must be clear, otherwise the magnitude exceeds rint32 range. */
      if (bits == sizeof (u) * 8 && *ptr & 0x80)
        return R_ASN1_DECODER_OVERFLOW;
      while (ptr < end)
        u = (u << 8) | *ptr++;
      *value = u;
    } else {
      /* Two's-complement negative: accumulate ~bytes, then ~u gives
       * back the bit pattern, and the cast preserves it as a signed
       * value (avoiding the UB of negating INT32_MIN). */
      while (ptr < end)
        u = (u << 8) | (*ptr++ ^ 0xFF);
      *value = (rint32)~u;
    }
    return R_ASN1_DECODER_OK;
  } else {
    return R_ASN1_DECODER_WRONG_TYPE;
  }
}

RAsn1DecoderStatus
r_asn1_bin_tlv_parse_integer_u32 (const RAsn1BinTLV * tlv, ruint32 * value)
{
  if (R_UNLIKELY (tlv == NULL || value == NULL))
    return R_ASN1_DECODER_INVALID_ARG;
  if (R_ASN1_BIN_TLV_IS_PRIMITIVE (tlv, R_ASN1_ID_INTEGER) ||
      R_ASN1_BIN_TLV_IS_PRIMITIVE (tlv, R_ASN1_ID_ENUMERATED)) {
    ruint32 u = 0;
    const ruint8 * ptr = tlv->value;
    const ruint8 * end = tlv->value + tlv->len;
    rsize bits = tlv->len * 8;

    if (R_UNLIKELY (tlv->len == 0))
      return R_ASN1_DECODER_PARSE_ERROR;
    if (tlv->value[0] == 0) {
      bits -= 8;
      ptr++;
    } else if (tlv->value[0] & 0x80) {
      return R_ASN1_DECODER_OVERFLOW;
    }

    if (R_UNLIKELY (bits > sizeof (u) * 8))
      return R_ASN1_DECODER_OVERFLOW;

    while (ptr < end)
      u = (u << 8) | *ptr++;
    *value = u;
    return R_ASN1_DECODER_OK;
  } else {
    return R_ASN1_DECODER_WRONG_TYPE;
  }
}

RAsn1DecoderStatus
r_asn1_bin_tlv_parse_integer_i64 (const RAsn1BinTLV * tlv, rint64 * value)
{
  if (R_UNLIKELY (tlv == NULL || value == NULL))
    return R_ASN1_DECODER_INVALID_ARG;
  if (R_ASN1_BIN_TLV_IS_PRIMITIVE (tlv, R_ASN1_ID_INTEGER)) {
    ruint64 u = 0;
    const ruint8 * ptr = tlv->value;
    const ruint8 * end = tlv->value + tlv->len;
    rsize bits = tlv->len * 8;

    if (R_UNLIKELY (tlv->len == 0))
      return R_ASN1_DECODER_PARSE_ERROR;
    if (tlv->value[0] == 0) {
      bits -= 8;
      ptr++;
    }

    if (R_UNLIKELY (bits > sizeof (u) * 8))
      return R_ASN1_DECODER_OVERFLOW;

    if ((tlv->value[0] & 0x80) == 0) {
      /* For a positive value the high bit of the first non-zero byte
       * must be clear, otherwise the magnitude exceeds rint64 range. */
      if (bits == sizeof (u) * 8 && *ptr & 0x80)
        return R_ASN1_DECODER_OVERFLOW;
      while (ptr < end)
        u = (u << 8) | *ptr++;
      *value = u;
    } else {
      /* Two's-complement negative: accumulate ~bytes, then ~u gives
       * back the bit pattern, and the cast preserves it as a signed
       * value (avoiding the UB of negating INT64_MIN). */
      while (ptr < end)
        u = (u << 8) | (*ptr++ ^ 0xFF);
      *value = (rint64)~u;
    }
    return R_ASN1_DECODER_OK;
  } else {
    return R_ASN1_DECODER_WRONG_TYPE;
  }
}

RAsn1DecoderStatus
r_asn1_bin_tlv_parse_integer_u64 (const RAsn1BinTLV * tlv, ruint64 * value)
{
  if (R_UNLIKELY (tlv == NULL || value == NULL))
    return R_ASN1_DECODER_INVALID_ARG;
  if (R_ASN1_BIN_TLV_IS_PRIMITIVE (tlv, R_ASN1_ID_INTEGER)) {
    ruint64 u = 0;
    const ruint8 * ptr = tlv->value;
    const ruint8 * end = tlv->value + tlv->len;
    rsize bits = tlv->len * 8;

    if (R_UNLIKELY (tlv->len == 0))
      return R_ASN1_DECODER_PARSE_ERROR;
    if (tlv->value[0] == 0) {
      bits -= 8;
      ptr++;
    } else if (tlv->value[0] & 0x80) {
      return R_ASN1_DECODER_OVERFLOW;
    }

    if (R_UNLIKELY (bits > sizeof (u) * 8))
      return R_ASN1_DECODER_OVERFLOW;

    while (ptr < end)
      u = (u << 8) | *ptr++;
    *value = u;
    return R_ASN1_DECODER_OK;
  } else {
    return R_ASN1_DECODER_WRONG_TYPE;
  }
}

RAsn1DecoderStatus
r_asn1_bin_tlv_parse_integer_mpint (const RAsn1BinTLV * tlv, rmpint * value)
{
  if (R_UNLIKELY (tlv == NULL || value == NULL))
    return R_ASN1_DECODER_INVALID_ARG;
  if (R_ASN1_BIN_TLV_IS_PRIMITIVE (tlv, R_ASN1_ID_INTEGER)) {
    if (R_UNLIKELY (tlv->len == 0))
      return R_ASN1_DECODER_PARSE_ERROR;
    /* One digit of headroom, for the 2^(8 * len) below. */
    if (R_UNLIKELY (tlv->len > (RMPINT_MAX_DIGITS - 1) * sizeof (rmpint_digit)))
      return R_ASN1_DECODER_OVERFLOW;
    r_mpint_set_binary (value, tlv->value, tlv->len);
    if (*tlv->value & 0x80) {
      /* Two's complement negative: actual value = U - 2^(8 * len). */
      rmpint pow2;
      r_mpint_init (&pow2);
      r_mpint_set_u32 (&pow2, 1);
      r_mpint_shl (&pow2, &pow2, (ruint32) (8 * tlv->len));
      if (r_mpint_sub (value, &pow2, value))
        value->sign = 1;
      r_mpint_clear (&pow2);
    }
    return !r_mpint_isoom (value) ? R_ASN1_DECODER_OK : R_ASN1_DECODER_OOM;
  } else {
    return R_ASN1_DECODER_WRONG_TYPE;
  }
}

RAsn1DecoderStatus
r_asn1_bin_tlv_parse_oid (const RAsn1BinTLV * tlv, ruint32 * varray, rsize * len)
{
  if (R_UNLIKELY (tlv == NULL || varray == NULL || len == NULL || *len < 2))
    return R_ASN1_DECODER_INVALID_ARG;

  if (R_ASN1_BIN_TLV_IS_PRIMITIVE (tlv, R_ASN1_ID_OBJECT_IDENTIFIER)) {
    rsize idx = 0;
    ruint64 cur;
    const ruint8 * ptr, * end = tlv->value + tlv->len;

    if (R_UNLIKELY (tlv->len == 0))
      return R_ASN1_DECODER_PARSE_ERROR;

    /* The last octet of an OID encoding must terminate a subidentifier,
     * so its continuation bit must be clear. */
    if (R_UNLIKELY (tlv->value[tlv->len - 1] & 0x80))
      return R_ASN1_DECODER_PARSE_ERROR;

    for (ptr = tlv->value, cur = 0, idx = 0; ptr < end; ptr++) {
      /* A subidentifier has no padding (X.690 8.19.2), so an OID has one encoding. */
      if (R_UNLIKELY (cur == 0 && *ptr == 0x80))
        return R_ASN1_DECODER_PARSE_ERROR;
      cur = (cur << 7) | (*ptr & 0x7F);

      if (cur > RUINT32_MAX)
        return R_ASN1_DECODER_OVERFLOW;

      if (!(*ptr & 0x80)) {
        if (idx == 0) {
          ruint32 v;
          varray[idx++] = v = (ruint32)MIN (cur / 40, 2);
          varray[idx++] = (ruint32)(cur - (v * 40));
        } else {
          if (idx >= *len)
            return R_ASN1_DECODER_OVERFLOW;
          varray[idx++] = (ruint32)cur;
        }
        cur = 0;
      }
    }

    *len = idx;
    return R_ASN1_DECODER_OK;
  } else {
    return R_ASN1_DECODER_WRONG_TYPE;
  }
}

/* PrintableString (X.680 41.4): letters, digits, space and a fixed set
 * of punctuation. */
static rboolean
r_asn1_is_printable_char (ruint8 c)
{
  return r_ascii_isalnum (c) || c == ' ' ||
      c == '\'' || c == '(' || c == ')' || c == '+' || c == ',' ||
      c == '-' || c == '.' || c == '/' || c == ':' || c == '=' || c == '?';
}

/* NumericString (X.680 41.2): digits and space. */
static rboolean
r_asn1_is_numeric_char (ruint8 c)
{
  return r_ascii_isdigit (c) || c == ' ';
}

/* IA5String: International Alphabet No. 5, i.e. 7-bit (ASCII) codes. */
static rboolean
r_asn1_is_ia5_char (ruint8 c)
{
  return c <= 0x7f;
}

static rboolean
r_asn1_string_chars_valid (const ruint8 * p, rsize len, rboolean (* ok) (ruint8))
{
  rsize i;
  for (i = 0; i < len; i++) {
    if (!ok (p[i]))
      return FALSE;
  }
  return TRUE;
}

static rboolean
r_asn1_string_has_nul (const ruint8 * p, rsize len, rsize width)
{
  static const ruint8 nul[4] = { 0, 0, 0, 0 };
  rsize i;

  for (i = 0; i + width <= len; i += width) {
    if (r_memcmp (p + i, nul, width) == 0)
      return TRUE;
  }

  return FALSE;
}

RAsn1DecoderStatus
r_asn1_bin_tlv_parse_string (const RAsn1BinTLV * tlv, rchar ** str)
{
  RUnicodeResult res = R_UNICODE_OOM;
  rboolean valid = TRUE;
  rsize width = 1;

  if (R_UNLIKELY (tlv == NULL || str == NULL))
    return R_ASN1_DECODER_INVALID_ARG;
  /* What is in it is other elements, not text. */
  if (R_UNLIKELY (R_ASN1_BIN_TLV_ID_PC (tlv) == R_ASN1_ID_CONSTRUCTED))
    return R_ASN1_DECODER_WRONG_TYPE;

  switch (R_ASN1_BIN_TLV_ID_TAG (tlv)) {
    /* X.680 requires the encoded value to be valid UTF-8. */
    case R_ASN1_ID_UTF8_STRING:
      valid = r_utf8_validate ((const rchar *)tlv->value, (rssize)tlv->len, NULL) == R_UNICODE_OK;
      break;
    /* Restricted byte-encoded types: enforce their character sets. */
    case R_ASN1_ID_NUMERIC_STRING:
      valid = r_asn1_string_chars_valid (tlv->value, tlv->len, r_asn1_is_numeric_char);
      break;
    case R_ASN1_ID_PRINTABLE_STRING:
      valid = r_asn1_string_chars_valid (tlv->value, tlv->len, r_asn1_is_printable_char);
      break;
    case R_ASN1_ID_IA5_STRING:
      valid = r_asn1_string_chars_valid (tlv->value, tlv->len, r_asn1_is_ia5_char);
      break;
    /* Looser / deprecated byte-encoded types pass through verbatim. */
    case R_ASN1_ID_T61_STRING:
    case R_ASN1_ID_VIDEOTEX_STRING:
    case R_ASN1_ID_GRAPHIC_STRING:
    case R_ASN1_ID_VISIBLE_STRING:
    case R_ASN1_ID_GENERAL_STRING:
      break;
    case R_ASN1_ID_BMP_STRING:
      width = 2;
      break;
    case R_ASN1_ID_UNIVERSAL_STRING:
      width = 4;
      break;
    default:
      return R_ASN1_DECODER_WRONG_TYPE;
  }

  /* Up to a NUL it would be another string, such as the name of someone else. */
  if (R_UNLIKELY (!valid || r_asn1_string_has_nul (tlv->value, tlv->len, width)))
    return R_ASN1_DECODER_PARSE_ERROR;

  /* BMPString is UTF-16BE, and UniversalString UTF-32BE. */
  if (width == 1 || tlv->len == 0)
    *str = r_strdup_size ((const rchar *) tlv->value, (rssize) tlv->len);
  else if (tlv->len % width != 0)
    return R_ASN1_DECODER_PARSE_ERROR;
  else if (width == 2)
    *str = r_utf16be_to_utf8_dup (tlv->value, tlv->len, &res, NULL, NULL);
  else
    *str = r_utf32be_to_utf8_dup (tlv->value, tlv->len, &res, NULL, NULL);

  if (R_UNLIKELY (*str == NULL))
    return res == R_UNICODE_OOM ? R_ASN1_DECODER_OOM : R_ASN1_DECODER_PARSE_ERROR;
  return R_ASN1_DECODER_OK;
}

/* Write the number that has the @size octets at @ptr, and return how long that is. The @first of an
 * OID stands for two numbers (X.690 8.19.4). */
static rsize
r_asn1_oid_number_to_str (rchar * str, const ruint8 * ptr, rsize size, rboolean first)
{
  static const ruint32 base = 1000000000;
  ruint32 digits[R_ASN1_OID_MAX_OCTETS / 4] = { 0 };    /* nine in each, the last ones first */
  rsize i, j, n = 1, len = 0;

  for (i = 0; i < size; i++) {
    ruint64 carry = ptr[i] & 0x7f;

    for (j = 0; j < n; j++) {
      carry += (ruint64)digits[j] << 7;
      digits[j] = (ruint32)(carry % base);
      carry /= base;
    }
    if (carry > 0)
      digits[n++] = (ruint32)carry;
  }

  if (first) {
    const ruint32 v = n > 1 ? 2 : MIN (digits[0] / 40, 2);
    ruint32 sub = v * 40;

    for (j = 0; sub > 0; j++) {
      const rboolean borrow = digits[j] < sub;

      digits[j] += borrow ? base - sub : 0 - sub;
      sub = borrow ? 1 : 0;
    }
    if (n > 1 && digits[n - 1] == 0)
      n--;
    len = r_sprintf (str, "%u.", v);
  }

  for (len += r_sprintf (str + len, "%u", digits[--n]); n > 0; )
    len += r_sprintf (str + len, "%09u", digits[--n]);
  return len;
}

RAsn1DecoderStatus
r_asn1_bin_tlv_parse_oid_to_dot (const RAsn1BinTLV * tlv, rchar ** dot)
{
  RAsn1DecoderStatus ret = R_ASN1_DECODER_OK;
  const ruint8 * ptr, * end;
  rchar * str;
  rsize size, len = 0;

  if (R_UNLIKELY (tlv == NULL || dot == NULL))
    return R_ASN1_DECODER_INVALID_ARG;
  if (R_UNLIKELY (!R_ASN1_BIN_TLV_IS_PRIMITIVE (tlv, R_ASN1_ID_OBJECT_IDENTIFIER)))
    return R_ASN1_DECODER_WRONG_TYPE;
  if (R_UNLIKELY (tlv->len == 0))
    return R_ASN1_DECODER_PARSE_ERROR;

  /* An octet gives four characters at most, such as ".127" */
  if ((str = r_calloc (tlv->len + 1, 4)) == NULL)
    return R_ASN1_DECODER_OOM;

  for (ptr = tlv->value, end = ptr + tlv->len; ptr < end && ret == R_ASN1_DECODER_OK; ptr += size) {
    for (size = 1; (ptr[size - 1] & 0x80) != 0 && ptr + size < end; size++);

    /* No padding (X.690 8.19.2), so an OID has one encoding, and an end. */
    if (*ptr == 0x80 || (ptr[size - 1] & 0x80) != 0) {
      ret = R_ASN1_DECODER_PARSE_ERROR;
    } else if (size > R_ASN1_OID_MAX_OCTETS) {
      ret = R_ASN1_DECODER_OVERFLOW;
    } else {
      if (len > 0)
        str[len++] = '.';
      len += r_asn1_oid_number_to_str (str + len, ptr, size, ptr == tlv->value);
    }
  }

  if (ret == R_ASN1_DECODER_OK)
    *dot = str;
  else
    r_free (str);
  return ret;
}

RAsn1DecoderStatus
r_asn1_bin_tlv_parse_oid_to_msg_digest_type (const RAsn1BinTLV * tlv, RMsgDigestType * mdtype)
{
  if (R_UNLIKELY (tlv == NULL || mdtype == NULL))
    return R_ASN1_DECODER_INVALID_ARG;
  if (R_UNLIKELY (!R_ASN1_BIN_TLV_IS_PRIMITIVE (tlv, R_ASN1_ID_OBJECT_IDENTIFIER)))
    return R_ASN1_DECODER_WRONG_TYPE;

  if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_RSA_OID_MD5_WITH_RSA))
    *mdtype = R_MSG_DIGEST_TYPE_MD5;
  else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_RSA_OID_MD5))
    *mdtype = R_MSG_DIGEST_TYPE_MD5;
  else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_RSA_OID_SHA1_WITH_RSA))
    *mdtype = R_MSG_DIGEST_TYPE_SHA1;
  else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_OID_DIGEST_ALG_SHA256))
    *mdtype = R_MSG_DIGEST_TYPE_SHA256;
  else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_OID_DIGEST_ALG_SHA384))
    *mdtype = R_MSG_DIGEST_TYPE_SHA384;
  else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_OID_DIGEST_ALG_SHA512))
    *mdtype = R_MSG_DIGEST_TYPE_SHA512;
  else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_OID_DIGEST_ALG_SHA224))
    *mdtype = R_MSG_DIGEST_TYPE_SHA224;
  else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_RSA_OID_SHA256_WITH_RSA))
    *mdtype = R_MSG_DIGEST_TYPE_SHA256;
  else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_RSA_OID_SHA384_WITH_RSA))
    *mdtype = R_MSG_DIGEST_TYPE_SHA384;
  else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_RSA_OID_SHA512_WITH_RSA))
    *mdtype = R_MSG_DIGEST_TYPE_SHA512;
  else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_RSA_OID_SHA224_WITH_RSA))
    *mdtype = R_MSG_DIGEST_TYPE_SHA224;
  else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_X9CM_OID_DSA_WITH_SHA1))
    *mdtype = R_MSG_DIGEST_TYPE_SHA1;
  else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_OIW_SECSIG_OID_SHA1_FIPS))
    *mdtype = R_MSG_DIGEST_TYPE_SHA1;
  else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_OIW_SECSIG_OID_SHA1_RSA))
    *mdtype = R_MSG_DIGEST_TYPE_SHA1;
  else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_OIW_SECSIG_OID_SHA1_DSA))
    *mdtype = R_MSG_DIGEST_TYPE_SHA1;
  else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_OIW_SECSIG_OID_MD5_RSA))
    *mdtype = R_MSG_DIGEST_TYPE_MD5;
  else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_OIW_SECSIG_OID_MD5_RSA_SIG))
    *mdtype = R_MSG_DIGEST_TYPE_MD5;
  else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_ECDSA_OID_SHA1))
    *mdtype = R_MSG_DIGEST_TYPE_SHA1;
  else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_ECDSA_OID_SHA224))
    *mdtype = R_MSG_DIGEST_TYPE_SHA224;
  else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_ECDSA_OID_SHA256))
    *mdtype = R_MSG_DIGEST_TYPE_SHA256;
  else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_ECDSA_OID_SHA384))
    *mdtype = R_MSG_DIGEST_TYPE_SHA384;
  else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_ECDSA_OID_SHA512))
    *mdtype = R_MSG_DIGEST_TYPE_SHA512;
  else
    *mdtype = R_MSG_DIGEST_TYPE_NONE;

  return R_ASN1_DECODER_OK;
}

/* Reads two digits, if that is what there is at @ptr. */
static rboolean
r_asn1_time_field (const ruint8 ** ptr, const ruint8 * end, ruint8 * value)
{
  const ruint8 * p = *ptr;

  if (end - p < 2 || !r_ascii_isdigit (p[0]) || !r_ascii_isdigit (p[1]))
    return FALSE;

  *value = (ruint8)((p[0] - '0') * 10 + (p[1] - '0'));
  *ptr += 2;
  return TRUE;
}

RAsn1DecoderStatus
r_asn1_bin_tlv_parse_time (const RAsn1BinTLV * tlv, ruint64 * time)
{
  const ruint8 * ptr, * end;
  ruint8 cc, yy, m, d, hh, mm = 0, ss = 0;
  ruint16 y;

  if (R_UNLIKELY (tlv == NULL || time == NULL))
    return R_ASN1_DECODER_INVALID_ARG;

  ptr = tlv->value;
  end = ptr + tlv->len;
  if (R_ASN1_BIN_TLV_IS_PRIMITIVE (tlv, R_ASN1_ID_UTC_TIME)) {
    /* YYMMDDhhmm[ss] */
    if (!r_asn1_time_field (&ptr, end, &yy) || !r_asn1_time_field (&ptr, end, &m) ||
        !r_asn1_time_field (&ptr, end, &d) || !r_asn1_time_field (&ptr, end, &hh) ||
        !r_asn1_time_field (&ptr, end, &mm))
      return R_ASN1_DECODER_OVERFLOW;
    r_asn1_time_field (&ptr, end, &ss);
    y = (ruint16)yy + ((yy < 50) ? 2000 : 1900);  /* RFC 5280 section 4.1.2.5.1 */
  } else if (R_ASN1_BIN_TLV_IS_PRIMITIVE (tlv, R_ASN1_ID_GENERALIZED_TIME)) {
    /* YYYYMMDDhh[mm[ss[.f...]]] */
    if (!r_asn1_time_field (&ptr, end, &cc) || !r_asn1_time_field (&ptr, end, &yy) ||
        !r_asn1_time_field (&ptr, end, &m) || !r_asn1_time_field (&ptr, end, &d) ||
        !r_asn1_time_field (&ptr, end, &hh))
      return R_ASN1_DECODER_OVERFLOW;
    if (r_asn1_time_field (&ptr, end, &mm) && r_asn1_time_field (&ptr, end, &ss) &&
        end - ptr > 1 && ptr[0] == '.' && r_ascii_isdigit (ptr[1])) {
      for (ptr++; ptr < end && r_ascii_isdigit (*ptr);)
        ptr++;
    }
    y = (ruint16)(cc * 100 + yy);

    /* Bare local time (no Z and no +hhmm/-hhmm offset) names no zone,
     * so it can't be resolved to an instant; reject it rather than
     * silently treat it as UTC. DER (X.509) mandates Z anyway. */
    if (ptr == end)
      return R_ASN1_DECODER_PARSE_ERROR;
  } else {
    return R_ASN1_DECODER_WRONG_TYPE;
  }
  if (end - ptr == 1 && *ptr == 'Z')
    ptr++;

  /* The calendar repeats after 400 years, and is only known from 1753. */
  if (R_UNLIKELY (d < 1 || d > r_time_days_in_month ((ruint16)(2000 + y % 400), m)))
    return R_ASN1_DECODER_PARSE_ERROR;
  if (R_UNLIKELY (hh >= 24 || mm >= 60 || ss >= 60))
    return R_ASN1_DECODER_PARSE_ERROR;

  if (end - ptr == 5) {
    const ruint8 sign = *ptr++;
    ruint64 offset;
    ruint8 hd, md;

    if (!r_asn1_time_field (&ptr, end, &hd) || !r_asn1_time_field (&ptr, end, &md))
      return R_ASN1_DECODER_OVERFLOW;
    if (R_UNLIKELY (hd >= 24 || md >= 60))
      return R_ASN1_DECODER_PARSE_ERROR;
    if (R_UNLIKELY (sign != '+' && sign != '-'))
      return R_ASN1_DECODER_WRONG_TYPE;

    offset = hd * 3600 + md * 60;
    *time = r_time_create_unix_time (y, m, d, hh, mm, ss);
    if (sign == '-')
      *time += offset;
    else
      *time -= MIN (*time, offset);
  } else if (ptr == end) {
    *time = r_time_create_unix_time (y, m, d, hh, mm, ss);
  } else {
    return R_ASN1_DECODER_OVERFLOW;
  }

  return R_ASN1_DECODER_OK;
}

RAsn1DecoderStatus
r_asn1_bin_tlv_parse_bit_string (const RAsn1BinTLV * tlv, RBitset ** bitset)
{
  if (R_UNLIKELY (tlv == NULL || bitset == NULL))
    return R_ASN1_DECODER_INVALID_ARG;
  if (R_UNLIKELY (!R_ASN1_BIN_TLV_IS_PRIMITIVE (tlv, R_ASN1_ID_BIT_STRING)))
    return R_ASN1_DECODER_WRONG_TYPE;
  if (R_UNLIKELY (tlv->len == 0))
    return R_ASN1_DECODER_PARSE_ERROR;
  if (R_UNLIKELY (tlv->value[0] > 7))
    return R_ASN1_DECODER_PARSE_ERROR;
  if (R_UNLIKELY (tlv->len == 1 && tlv->value[0] != 0))
    return R_ASN1_DECODER_PARSE_ERROR;

  if ((*bitset = r_bitset_new_from_binary (&tlv->value[1], tlv->len - sizeof (ruint8))) == NULL)
    return R_ASN1_DECODER_OOM;

  r_bitset_shr (*bitset, tlv->value[0]);
  (*bitset)->bits -= tlv->value[0];

  return R_ASN1_DECODER_OK;
}

RAsn1DecoderStatus
r_asn1_bin_tlv_parse_bit_string_bits (const RAsn1BinTLV * tlv, rsize * bits)
{
  if (R_UNLIKELY (tlv == NULL || bits == NULL))
    return R_ASN1_DECODER_INVALID_ARG;
  if (R_UNLIKELY (!R_ASN1_BIN_TLV_IS_PRIMITIVE (tlv, R_ASN1_ID_BIT_STRING)))
    return R_ASN1_DECODER_WRONG_TYPE;
  if (R_UNLIKELY (tlv->len == 0))
    return R_ASN1_DECODER_PARSE_ERROR;
  if (R_UNLIKELY (tlv->value[0] > 7))
    return R_ASN1_DECODER_PARSE_ERROR;
  if (R_UNLIKELY (tlv->len == 1 && tlv->value[0] != 0))
    return R_ASN1_DECODER_PARSE_ERROR;

  *bits = (tlv->len - sizeof (ruint8)) * 8 - tlv->value[0];
  return R_ASN1_DECODER_OK;
}

/* If the decoder got to another element with @ret. In BER the last one can be an
 * end-of-contents. */
#define R_ASN1_BIN_IS_ELEMENT(ret, tlv)                                       \
  ((ret) == R_ASN1_DECODER_OK && !R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_EOC))

/* Descend into a constructed element that has to be there, with something in it. */
static RAsn1DecoderStatus
r_asn1_bin_decoder_into_tag (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv, ruint8 tag)
{
  RAsn1DecoderStatus ret;

  if (!R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_UNIVERSAL_ID (R_ASN1_ID_CONSTRUCTED, tag)))
    return R_ASN1_DECODER_WRONG_TYPE;

  ret = r_asn1_bin_decoder_into (dec, tlv);
  return R_ASN1_BIN_IS_ELEMENT (ret, tlv) || R_ASN1_DECODER_STATUS_ERROR (ret) ?
      ret : R_ASN1_DECODER_PARSE_ERROR;
}

static rboolean
r_asn1_bin_tlv_is_text (const RAsn1BinTLV * tlv)
{
  return (R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_PRINTABLE_STRING) ||
      R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_VISIBLE_STRING) ||
      R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_IA5_STRING) ||
      R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_UTF8_STRING)) &&
      (tlv->len == 0 || (r_mem_scan_byte (tlv->value, tlv->len, 0) == NULL &&
          r_utf8_validate ((const rchar *)tlv->value, (rssize)tlv->len, NULL) == R_UNICODE_OK));
}

/* Escape what would be taken for something else than the value (RFC 4514 section 2.4). */
static rboolean
r_asn1_string_append_escaped (RString * str, const rchar * value, rsize size)
{
  rsize i, done = 0;

  for (i = 0; i < size; i++) {
    if (((value[i] == ' ' || value[i] == '#') && i == 0) ||
        (value[i] == ' ' && i == size - 1) || r_strchr ("\"+,;<>\\", value[i]) != NULL) {
      if (r_string_append_len (str, value + done, i - done) != i - done ||
          r_string_append_c (str, '\\') == 0)
        return FALSE;
      done = i;
    }
  }

  return r_string_append_len (str, value + done, size - done) == size - done;
}

/* Append the AttributeTypeAndValue that the decoder is in to @rdn. */
static RAsn1DecoderStatus
r_asn1_bin_tlv_parse_attribute_type_and_value (RAsn1BinDecoder * dec,
    RAsn1BinTLV * tlv, RString * rdn)
{
  RAsn1DecoderStatus ret;
  RAsn1BinTLV value;
  const rchar * t;
  rchar * dot = NULL, * hex = NULL;
  rboolean added;

  /* AttributeType */
  if (!R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_OBJECT_IDENTIFIER))
    return R_ASN1_DECODER_WRONG_TYPE;
  if ((t = r_asn1_x500_name_from_oid (tlv->value, tlv->len)) == NULL &&
      (ret = r_asn1_bin_tlv_parse_oid_to_dot (tlv, &dot)) != R_ASN1_DECODER_OK)
    return ret;

  /* AttributeValue, and nothing after it */
  ret = r_asn1_bin_decoder_next (dec, tlv);
  if (R_ASN1_BIN_IS_ELEMENT (ret, tlv)) {
    value = *tlv;
    ret = r_asn1_bin_decoder_next (dec, tlv);
    if (R_ASN1_BIN_IS_ELEMENT (ret, tlv))
      ret = R_ASN1_DECODER_PARSE_ERROR;
  } else if (R_ASN1_DECODER_STATUS_SUCCESS (ret)) {
    ret = R_ASN1_DECODER_PARSE_ERROR;
  }
  if (R_ASN1_DECODER_STATUS_ERROR (ret)) {
    r_free (dot);
    return ret;
  }

  added = (r_string_length (rdn) == 0 || r_string_append_c (rdn, '+') > 0) &&
      r_string_append (rdn, t != NULL ? t : dot) > 0 && r_string_append_c (rdn, '=') > 0;
  if (added && t != NULL && r_asn1_bin_tlv_is_text (&value)) {
    added = r_asn1_string_append_escaped (rdn, (const rchar *)value.value, value.len);
  } else if (added) {
    /* The form for a type without a name, or a value that isn't text. One of indefinite length
     * ends where the decoder is, or with what it is in. */
    const ruint8 * end = tlv->start != NULL ? tlv->start :
        R_ASN1_BIN_TLV_NEXT ((const RAsn1BinTLV *)dec->stack->data);

    added = (hex = r_str_mem_hex (value.start, RPOINTER_TO_SIZE (end - value.start))) != NULL &&
        r_string_append_c (rdn, '#') > 0 && r_string_append (rdn, hex) > 0;
  }

  r_free (hex);
  r_free (dot);
  return added ? R_ASN1_DECODER_OK : R_ASN1_DECODER_OOM;
}

/* Put the RelativeDistinguishedName at @tlv in front of @name, and go to the next one. */
static RAsn1DecoderStatus
r_asn1_bin_tlv_parse_relative_distinguished_name (RAsn1BinDecoder * dec,
    RAsn1BinTLV * tlv, RString * name)
{
  RAsn1DecoderStatus ret;
  RString * rdn;
  rchar * str;

  if ((rdn = r_string_new_sized (64)) == NULL)
    return R_ASN1_DECODER_OOM;

  ret = r_asn1_bin_decoder_into_tag (dec, tlv, R_ASN1_ID_SET);
  while (R_ASN1_BIN_IS_ELEMENT (ret, tlv)) {
    if ((ret = r_asn1_bin_decoder_into_tag (dec, tlv, R_ASN1_ID_SEQUENCE)) == R_ASN1_DECODER_OK &&
        (ret = r_asn1_bin_tlv_parse_attribute_type_and_value (dec, tlv, rdn)) == R_ASN1_DECODER_OK)
      ret = r_asn1_bin_decoder_out (dec, tlv);
  }
  if (R_ASN1_DECODER_STATUS_SUCCESS (ret) && r_string_length (name) > 0 &&
      r_string_append_c (rdn, ',') == 0)
    ret = R_ASN1_DECODER_OOM;

  str = r_string_free_keep (rdn);
  if (R_ASN1_DECODER_STATUS_SUCCESS (ret))
    ret = r_string_prepend (name, str) > 0 ? r_asn1_bin_decoder_out (dec, tlv) : R_ASN1_DECODER_OOM;
  r_free (str);

  return ret;
}

RAsn1DecoderStatus
r_asn1_bin_tlv_parse_distinguished_name (RAsn1BinDecoder * dec,
    RAsn1BinTLV * tlv, rchar ** name)
{
  RAsn1DecoderStatus ret;
  RString * str;

  if (R_UNLIKELY (tlv == NULL || name == NULL))
    return R_ASN1_DECODER_INVALID_ARG;

  *name = NULL;
  if (!R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_UNIVERSAL_ID (R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE)))
    return R_ASN1_DECODER_WRONG_TYPE;
  if ((ret = r_asn1_bin_decoder_into (dec, tlv)) == R_ASN1_DECODER_EOC) {
    ret = r_asn1_bin_decoder_next (dec, tlv);
    if (R_ASN1_DECODER_STATUS_SUCCESS (ret) && (*name = r_strdup ("")) == NULL)
      ret = R_ASN1_DECODER_OOM;
    return ret;
  }
  if (ret != R_ASN1_DECODER_OK)
    return ret;
  if ((str = r_string_new_sized (256)) == NULL)
    return R_ASN1_DECODER_OOM;

  while (R_ASN1_BIN_IS_ELEMENT (ret, tlv))
    ret = r_asn1_bin_tlv_parse_relative_distinguished_name (dec, tlv, str);

  if (R_ASN1_DECODER_STATUS_SUCCESS (ret))
    ret = r_asn1_bin_decoder_out (dec, tlv);
  if (R_ASN1_DECODER_STATUS_SUCCESS (ret))
    *name = r_string_free_keep (str);
  else
    r_string_free (str);

  return ret;
}

static void
r_asn1_bin_decoder_free (RAsn1BinDecoder * dec)
{
  r_slist_destroy_full (dec->stack, r_free);
  /* It can be a private key. */
  if (dec->free != NULL)
    r_memclear_secure (dec->free, dec->size);
  r_free (dec->free);
  if (dec->file != NULL)
    r_mem_file_unref (dec->file);
  r_free (dec);
}

RAsn1BinDecoder *
r_asn1_bin_decoder_new (RAsn1EncodingRules enc, const ruint8 * data, rsize size)
{
  RAsn1BinDecoder * ret;

  if (data != NULL && size > 0 && enc < R_ASN1_ENCODING_RULES_COUNT) {
    if ((ret = r_mem_new (RAsn1BinDecoder)) != NULL) {
      r_ref_init (ret, r_asn1_bin_decoder_free);
      ret->file = NULL;
      ret->free = NULL;
      ret->data = data;
      ret->size = size;
      ret->stack = NULL;

      switch (enc) {
        case R_ASN1_BER:
          ret->next = r_asn1_ber_decoder_next;
          ret->into = r_asn1_ber_decoder_into;
          ret->out = r_asn1_ber_decoder_out;
          break;
        case R_ASN1_DER:
          ret->next = r_asn1_der_decoder_next;
          ret->into = r_asn1_der_decoder_into;
          ret->out = r_asn1_der_decoder_out;
          break;
        default:
          break;
      }
    }
  } else {
    ret = NULL;
  }

  return ret;
}

RAsn1BinDecoder *
r_asn1_bin_decoder_new_with_data (RAsn1EncodingRules enc, ruint8 * data, rsize size)
{
  RAsn1BinDecoder * ret;

  if ((ret = r_asn1_bin_decoder_new (enc, data, size)) != NULL)
    ret->free = data;

  return ret;
}

RAsn1BinDecoder *
r_asn1_bin_decoder_new_file (RAsn1EncodingRules enc, const rchar * file)
{
  RMemFile * memfile;
  RAsn1BinDecoder * ret;

  if ((memfile = r_mem_file_new (file, R_MEM_PROT_READ, FALSE)) != NULL) {
    ret = r_asn1_bin_decoder_new (enc, r_mem_file_get_mem (memfile),
        r_mem_file_get_size (memfile));
    if (ret != NULL)
      ret->file = memfile;
    else
      r_mem_file_unref (memfile);
  } else {
    ret = NULL;
  }

  return ret;
}

RAsn1DecoderStatus
r_asn1_bin_decoder_push (RAsn1BinDecoder * dec, const RAsn1BinTLV * tlv)
{
  RAsn1BinTLV * up;
  RSList * lst;

  if (R_UNLIKELY ((up = r_memdup (tlv, sizeof (RAsn1BinTLV))) == NULL))
    return R_ASN1_DECODER_OOM;
  if (R_UNLIKELY ((lst = r_slist_prepend (dec->stack, up)) == dec->stack)) {
    r_free (up);
    return R_ASN1_DECODER_OOM;
  }

  dec->stack = lst;
  return R_ASN1_DECODER_OK;
}

RAsn1DecoderStatus
r_asn1_bin_decoder_next (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv)
{
  if (R_UNLIKELY (dec == NULL || tlv == NULL)) return R_ASN1_DECODER_INVALID_ARG;
  return dec->next (dec, tlv);
}

RAsn1DecoderStatus
r_asn1_bin_decoder_into (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv)
{
  if (R_UNLIKELY (dec == NULL || tlv == NULL)) return R_ASN1_DECODER_INVALID_ARG;
  return dec->into (dec, tlv);
}

RAsn1DecoderStatus
r_asn1_bin_decoder_out (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv)
{
  if (R_UNLIKELY (dec == NULL || tlv == NULL)) return R_ASN1_DECODER_INVALID_ARG;
  return dec->out (dec, tlv);
}

