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
#include "../rlib-private.h"
#include "rasn1-private.h"

#include <rlib/charset/rascii.h>
#include <rlib/charset/runicode.h>
#include <rlib/format/roid.h>
#include <rlib/rmem.h>
#include <rlib/rstr.h>
#include <rlib/rtime.h>

/* What is encoded may be a private key */
static const RMemAllocationParams g__r_asn1_bin_encoder_params = { R_MEM_FLAG_SECURE, 0, 0, 0 };

static void
r_asn1_bin_encoder_free (RAsn1BinEncoder * enc)
{
  r_slist_destroy_full (enc->stack, r_buffer_unref);
  if (enc->buf != NULL)
    r_buffer_unref (enc->buf);
  r_free (enc);
}

RAsn1BinEncoder *
r_asn1_bin_encoder_new (RAsn1EncodingRules enc)
{
  RAsn1BinEncoder * ret;

  if (R_UNLIKELY (enc >= R_ASN1_ENCODING_RULES_COUNT)) return NULL;

  if ((ret = r_mem_new (RAsn1BinEncoder)) != NULL) {
    r_ref_init (ret, r_asn1_bin_encoder_free);
    ret->enc = enc;
    ret->stack = NULL;
    ret->offset = 0;
    ret->oom = FALSE;
    if (R_UNLIKELY ((ret->buf = r_buffer_new ()) == NULL)) {
      r_asn1_bin_encoder_unref (ret);
      return NULL;
    }
  }

  return ret;
}

ruint8 *
r_asn1_bin_encoder_get_data (RAsn1BinEncoder * enc, rsize * size)
{
  RBuffer * buf = NULL;
  ruint8 * ret = NULL;

  if (r_asn1_bin_encoder_get_buffer (enc, &buf) == R_ASN1_ENCODER_OK) {
    ret = r_buffer_extract_dup_all (buf, size);
    r_buffer_unref (buf);
  }

  return ret;
}

RAsn1EncoderStatus
r_asn1_bin_encoder_get_buffer (RAsn1BinEncoder * enc, RBuffer ** buf)
{
  if (R_UNLIKELY (enc == NULL)) return R_ASN1_ENCODER_INVALID_ARG;
  if (R_UNLIKELY (buf == NULL)) return R_ASN1_ENCODER_INVALID_ARG;

  if (R_UNLIKELY (enc->oom)) return R_ASN1_ENCODER_OOM;
  if (R_UNLIKELY (enc->stack != NULL)) return R_ASN1_ENCODER_INDEFINITE;
  if (R_UNLIKELY ((*buf = r_buffer_new ()) == NULL)) return R_ASN1_ENCODER_OOM;

  if (r_buffer_append_view (*buf, enc->buf, (rsize)0, enc->offset))
    return R_ASN1_ENCODER_OK;

  r_buffer_unref (*buf);
  *buf = NULL;
  return R_ASN1_ENCODER_OOM;
}

static rsize
r_asn1_bin_write_definite_len (ruint8 * ptr, rsize len)
{
  rsize n, i;

  /* short form */
  if (len < 0x80) {
    ptr[0] = (ruint8)len;
    return 1;
  }

  /* Long form, minimal encoding: emit exactly as many value bytes
   * as needed to represent len. (BER allows non-minimal encodings,
   * but DER requires the shortest form, so always emit minimal.) */
  for (n = 1; n < sizeof (rsize); n++) {
    if ((len >> (n * 8)) == 0)
      break;
  }

  ptr[0] = 0x80 | (ruint8)n;
  for (i = 0; i < n; i++)
    ptr[1 + i] = (ruint8)(len >> ((n - 1 - i) * 8));

  return 1 + n;
}

/* What couldn't be added is missing from the encoding, so nobody may have it. */
static RAsn1EncoderStatus
r_asn1_bin_encoder_set_oom (RAsn1BinEncoder * enc)
{
  enc->oom = TRUE;
  return R_ASN1_ENCODER_OOM;
}

static ruint8 *
r_asn1_bin_encoder_map (RAsn1BinEncoder * enc, rsize size)
{
  ruint8 * ret = NULL;

  if (enc->offset + size > r_buffer_get_size (enc->buf)) {
    RMem * mem;

    /* What is left of the last chunk would have to be merged with the new one,
     * and that copies all of the encoding. */
    r_buffer_set_size (enc->buf, enc->offset);
    mem = r_mem_allocator_alloc_full (NULL, MAX (size, 4096), &g__r_asn1_bin_encoder_params);
    if (mem != NULL) {
      if (r_buffer_mem_append (enc->buf, mem)) {
        if (r_buffer_map_byte_range (enc->buf, enc->offset, (rssize)size, &enc->info, R_MEM_MAP_WRITE))
          ret = enc->info.data;
      }
      r_mem_unref (mem);
    }
  } else {
    if (r_buffer_map_byte_range (enc->buf, enc->offset, (rssize)size, &enc->info, R_MEM_MAP_WRITE))
      ret = enc->info.data;
  }

  if (R_UNLIKELY (ret == NULL))
    r_asn1_bin_encoder_set_oom (enc);
  return ret;
}

static inline rboolean
r_asn1_bin_encoder_unmap (RAsn1BinEncoder * enc, rsize used)
{
  enc->offset += used;
  return r_buffer_unmap (enc->buf, &enc->info);
}

RAsn1EncoderStatus
r_asn1_bin_encoder_begin_constructed (RAsn1BinEncoder * enc, ruint8 id, rsize sizehint)
{
  ruint8 * ptr;
  RSList * lst;

  if (R_UNLIKELY (enc == NULL)) return R_ASN1_ENCODER_INVALID_ARG;

  if (enc->enc == R_ASN1_BER) {
    if ((ptr = r_asn1_bin_encoder_map (enc, 2)) == NULL)
      return R_ASN1_ENCODER_OOM;

    ptr[0] = id;
    ptr[1] = R_ASN1_BIN_LENGTH_INDEFINITE;
    r_asn1_bin_encoder_unmap (enc, 2);
    if ((lst = r_slist_prepend (enc->stack, enc->buf)) == enc->stack)
      return r_asn1_bin_encoder_set_oom (enc);
    r_buffer_ref (enc->buf);
    enc->stack = lst;
  } else /*if (enc->enc == R_ASN1_DER)*/ {
    RBuffer * buf;

    /* Allocate the child buffer first - if this fails we don't want
     * to have already advanced enc->offset past a placeholder we
     * can no longer finalize. */
    if ((buf = r_buffer_new ()) == NULL)
      return r_asn1_bin_encoder_set_oom (enc);
    if (sizehint > 0) {
      RMem * mem = r_mem_allocator_alloc_full (NULL, sizehint, &g__r_asn1_bin_encoder_params);
      if (mem != NULL) {
        r_buffer_mem_append (buf, mem);
        r_mem_unref (mem);
      }
    }

    if ((ptr = r_asn1_bin_encoder_map (enc, 2 + sizeof (rsize))) == NULL) {
      r_buffer_unref (buf);
      return R_ASN1_ENCODER_OOM;
    }

    ptr[0] = id;
    r_memclear (&ptr[1], 1 + sizeof (rsize));
    r_asn1_bin_encoder_unmap (enc, 2 + sizeof (rsize));

    r_buffer_set_size (enc->buf, enc->offset);
    if ((lst = r_slist_prepend (enc->stack, enc->buf)) == enc->stack) {
      r_buffer_unref (buf);
      return r_asn1_bin_encoder_set_oom (enc);
    }
    enc->stack = lst;
    enc->buf = buf;
    enc->offset = 0;
  }

  return R_ASN1_ENCODER_OK;
}

RAsn1EncoderStatus
r_asn1_bin_encoder_begin_bit_string (RAsn1BinEncoder * enc, rsize sizehint)
{
  RAsn1EncoderStatus ret;
  ruint8 id;

  id = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_PRIMITIVE, R_ASN1_ID_BIT_STRING);
  if ((ret = r_asn1_bin_encoder_begin_constructed (enc, id, sizehint)) == R_ASN1_ENCODER_OK) {
    ruint8 * ptr;

    if ((ptr = r_asn1_bin_encoder_map (enc, 1)) != NULL) {
      ptr[0] = 0;
      r_asn1_bin_encoder_unmap (enc, 1);
    } else {
      ret = R_ASN1_ENCODER_OOM;
      r_asn1_bin_encoder_end_constructed (enc);
    }
  }

  return ret;
}

RAsn1EncoderStatus
r_asn1_bin_encoder_end_constructed (RAsn1BinEncoder * enc)
{
  ruint8 * ptr;
  RSList * lst;

  if (R_UNLIKELY (enc == NULL)) return R_ASN1_ENCODER_INVALID_ARG;
  if (R_UNLIKELY ((lst = enc->stack) == NULL))
    return R_ASN1_ENCODER_INVALID_ARG;

  enc->stack = enc->stack->next;
  if (enc->enc == R_ASN1_BER) {
    r_slist_free1_full (lst, r_buffer_unref);

    if ((ptr = r_asn1_bin_encoder_map (enc, 2)) == NULL)
      return R_ASN1_ENCODER_OOM;

    ptr[0] = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_PRIMITIVE, R_ASN1_ID_EOC);
    ptr[1] = 0;
    r_asn1_bin_encoder_unmap (enc, 2);
  } else /*if (enc->enc == R_ASN1_DER)*/ {
    RBuffer * buf;
    RMemMapInfo info;
    rsize size;
    rboolean added;

    r_buffer_set_size (enc->buf, enc->offset);
    buf = enc->buf;
    enc->buf = lst->data;
    r_slist_free1 (lst);

    size = r_buffer_get_size (enc->buf) - (1 + sizeof (rsize));
    if (r_buffer_map_byte_range (enc->buf, size, 1 + sizeof (rsize),
        &info, R_MEM_MAP_WRITE)) {
      size += r_asn1_bin_write_definite_len (info.data, enc->offset);
      r_buffer_unmap (enc->buf, &info);

      r_buffer_set_size (enc->buf, size);

      added = r_buffer_append_mem_from_buffer (enc->buf, buf);
      enc->offset += size;
      r_buffer_unref (buf);
      if (R_UNLIKELY (!added))
        return r_asn1_bin_encoder_set_oom (enc);
    } else {
      r_buffer_unref (buf);
      return r_asn1_bin_encoder_set_oom (enc);
    }
  }

  return R_ASN1_ENCODER_OK;
}

RAsn1EncoderStatus
r_asn1_bin_encoder_add_raw (RAsn1BinEncoder * enc, ruint8 id,
    rconstpointer data, rsize size)
{
  ruint8 * ptr;

  if (R_UNLIKELY (enc == NULL)) return R_ASN1_ENCODER_INVALID_ARG;
  if (R_UNLIKELY (data == NULL && size > 0)) return R_ASN1_ENCODER_INVALID_ARG;

  if ((ptr = r_asn1_bin_encoder_map (enc, 2 + sizeof (rsize) + size)) != NULL) {
    rsize off = 1;

    ptr[0] = id;
    off += r_asn1_bin_write_definite_len (&ptr[off], size);
    if (size > 0)
      r_memcpy (&ptr[off], data, size);
    r_asn1_bin_encoder_unmap (enc, off + size);
    return R_ASN1_ENCODER_OK;
  }

  return R_ASN1_ENCODER_OOM;
}

RAsn1EncoderStatus
r_asn1_bin_encoder_add_null (RAsn1BinEncoder * enc)
{
  ruint8 * ptr;

  if (R_UNLIKELY (enc == NULL)) return R_ASN1_ENCODER_INVALID_ARG;

  if ((ptr = r_asn1_bin_encoder_map (enc, 2)) != NULL) {
    ptr[0] = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_PRIMITIVE, R_ASN1_ID_NULL);
    ptr[1] = 0;
    r_asn1_bin_encoder_unmap (enc, 2);
    return R_ASN1_ENCODER_OK;
  }

  return R_ASN1_ENCODER_OOM;
}

RAsn1EncoderStatus
r_asn1_bin_encoder_add_boolean (RAsn1BinEncoder * enc, rboolean value)
{
  ruint8 * ptr;

  if (R_UNLIKELY (enc == NULL)) return R_ASN1_ENCODER_INVALID_ARG;

  if ((ptr = r_asn1_bin_encoder_map (enc, 3)) != NULL) {
    ptr[0] = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_PRIMITIVE, R_ASN1_ID_BOOLEAN);
    ptr[1] = 1;
    ptr[2] = value ? 0xff : 0x00;
    r_asn1_bin_encoder_unmap (enc, 3);
    return R_ASN1_ENCODER_OK;
  }

  return R_ASN1_ENCODER_OOM;
}

RAsn1EncoderStatus
r_asn1_bin_encoder_add_integer_i32 (RAsn1BinEncoder * enc, rint32 value)
{
  ruint8 * ptr;

  if (value >= 0)
    return r_asn1_bin_encoder_add_integer_u32 (enc, (ruint32) value);

  if (R_UNLIKELY (enc == NULL)) return R_ASN1_ENCODER_INVALID_ARG;

  if ((ptr = r_asn1_bin_encoder_map (enc, 2 + sizeof (ruint32))) != NULL) {
    ruint32 u = (ruint32) -(value + 1);

    ptr[0] = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_PRIMITIVE, R_ASN1_ID_INTEGER);

    if (u < 0x80) {
      u ^= RUINT32_MAX;
      ptr[1] = 1;
      ptr[2] = (ruint8)((u      ) & 0xff);
    } else if (u < 0x8000) {
      u ^= RUINT32_MAX;
      ptr[1] = 2;
      ptr[2] = (ruint8)((u >>  8) & 0xff);
      ptr[3] = (ruint8)((u      ) & 0xff);
    } else if (u < 0x800000) {
      u ^= RUINT32_MAX;
      ptr[1] = 3;
      ptr[2] = (ruint8)((u >> 16) & 0xff);
      ptr[3] = (ruint8)((u >>  8) & 0xff);
      ptr[4] = (ruint8)((u      ) & 0xff);
    } else {
      u ^= RUINT32_MAX;
      ptr[1] = 4;
      ptr[2] = (ruint8)((u >> 24) & 0xff);
      ptr[3] = (ruint8)((u >> 16) & 0xff);
      ptr[4] = (ruint8)((u >>  8) & 0xff);
      ptr[5] = (ruint8)((u      ) & 0xff);
    }

    r_asn1_bin_encoder_unmap (enc, 2 + ptr[1]);
    return R_ASN1_ENCODER_OK;
  }

  return R_ASN1_ENCODER_OOM;
}

RAsn1EncoderStatus
r_asn1_bin_encoder_add_integer_u32 (RAsn1BinEncoder * enc, ruint32 value)
{
  ruint8 * ptr;

  if (R_UNLIKELY (enc == NULL)) return R_ASN1_ENCODER_INVALID_ARG;

  if ((ptr = r_asn1_bin_encoder_map (enc, 3 + sizeof (ruint32))) != NULL) {
    ptr[0] = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_PRIMITIVE, R_ASN1_ID_INTEGER);

    /* ASN.1 INTEGER is signed in encoding, so when the high bit of
     * the most significant byte would be set the value must be
     * widened by a leading 0x00 to keep it positive. */
    if (value < 0x80) {
      ptr[1] = 1;
      ptr[2] = (ruint8)value;
    } else if (value < 0x8000) {
      ptr[1] = 2;
      ptr[2] = (ruint8)(value >>  8);
      ptr[3] = (ruint8)value;
    } else if (value < 0x800000) {
      ptr[1] = 3;
      ptr[2] = (ruint8)(value >> 16);
      ptr[3] = (ruint8)(value >>  8);
      ptr[4] = (ruint8)value;
    } else if (value < 0x80000000) {
      ptr[1] = 4;
      ptr[2] = (ruint8)(value >> 24);
      ptr[3] = (ruint8)(value >> 16);
      ptr[4] = (ruint8)(value >>  8);
      ptr[5] = (ruint8)value;
    } else {
      ptr[1] = 5;
      ptr[2] = 0x00;
      ptr[3] = (ruint8)(value >> 24);
      ptr[4] = (ruint8)(value >> 16);
      ptr[5] = (ruint8)(value >>  8);
      ptr[6] = (ruint8)value;
    }

    r_asn1_bin_encoder_unmap (enc, 2 + ptr[1]);
    return R_ASN1_ENCODER_OK;
  }

  return R_ASN1_ENCODER_OOM;
}

RAsn1EncoderStatus
r_asn1_bin_encoder_add_integer_i64 (RAsn1BinEncoder * enc, rint64 value)
{
  ruint8 * ptr;

  if (value >= 0)
    return r_asn1_bin_encoder_add_integer_u64 (enc, (ruint64) value);

  if (R_UNLIKELY (enc == NULL)) return R_ASN1_ENCODER_INVALID_ARG;

  if ((ptr = r_asn1_bin_encoder_map (enc, 2 + sizeof (ruint64))) != NULL) {
    ruint64 u = (ruint64) -(value + 1);

    ptr[0] = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_PRIMITIVE, R_ASN1_ID_INTEGER);

    if (u < RUINT64_CONSTANT (0x80)) {
      u ^= RUINT64_MAX;
      ptr[1] = 1;
      ptr[2] = (ruint8)((u      ) & 0xff);
    } else if (u < RUINT64_CONSTANT (0x8000)) {
      u ^= RUINT64_MAX;
      ptr[1] = 2;
      ptr[2] = (ruint8)((u >>  8) & 0xff);
      ptr[3] = (ruint8)((u      ) & 0xff);
    } else if (u < RUINT64_CONSTANT (0x800000)) {
      u ^= RUINT64_MAX;
      ptr[1] = 3;
      ptr[2] = (ruint8)((u >> 16) & 0xff);
      ptr[3] = (ruint8)((u >>  8) & 0xff);
      ptr[4] = (ruint8)((u      ) & 0xff);
    } else if (u < RUINT64_CONSTANT (0x80000000)) {
      u ^= RUINT64_MAX;
      ptr[1] = 4;
      ptr[2] = (ruint8)((u >> 24) & 0xff);
      ptr[3] = (ruint8)((u >> 16) & 0xff);
      ptr[4] = (ruint8)((u >>  8) & 0xff);
      ptr[5] = (ruint8)((u      ) & 0xff);
    } else if (u < RUINT64_CONSTANT (0x8000000000)) {
      u ^= RUINT64_MAX;
      ptr[1] = 5;
      ptr[2] = (ruint8)((u >> 32) & 0xff);
      ptr[3] = (ruint8)((u >> 24) & 0xff);
      ptr[4] = (ruint8)((u >> 16) & 0xff);
      ptr[5] = (ruint8)((u >>  8) & 0xff);
      ptr[6] = (ruint8)((u      ) & 0xff);
    } else if (u < RUINT64_CONSTANT (0x800000000000)) {
      u ^= RUINT64_MAX;
      ptr[1] = 6;
      ptr[2] = (ruint8)((u >> 40) & 0xff);
      ptr[3] = (ruint8)((u >> 32) & 0xff);
      ptr[4] = (ruint8)((u >> 24) & 0xff);
      ptr[5] = (ruint8)((u >> 16) & 0xff);
      ptr[6] = (ruint8)((u >>  8) & 0xff);
      ptr[7] = (ruint8)((u      ) & 0xff);
    } else if (u < RUINT64_CONSTANT (0x80000000000000)) {
      u ^= RUINT64_MAX;
      ptr[1] = 7;
      ptr[2] = (ruint8)((u >> 48) & 0xff);
      ptr[3] = (ruint8)((u >> 40) & 0xff);
      ptr[4] = (ruint8)((u >> 32) & 0xff);
      ptr[5] = (ruint8)((u >> 24) & 0xff);
      ptr[6] = (ruint8)((u >> 16) & 0xff);
      ptr[7] = (ruint8)((u >>  8) & 0xff);
      ptr[8] = (ruint8)((u      ) & 0xff);
    } else {
      u ^= RUINT64_MAX;
      ptr[1] = 8;
      ptr[2] = (ruint8)((u >> 56) & 0xff);
      ptr[3] = (ruint8)((u >> 48) & 0xff);
      ptr[4] = (ruint8)((u >> 40) & 0xff);
      ptr[5] = (ruint8)((u >> 32) & 0xff);
      ptr[6] = (ruint8)((u >> 24) & 0xff);
      ptr[7] = (ruint8)((u >> 16) & 0xff);
      ptr[8] = (ruint8)((u >>  8) & 0xff);
      ptr[9] = (ruint8)((u      ) & 0xff);
    }

    r_asn1_bin_encoder_unmap (enc, 2 + ptr[1]);
    return R_ASN1_ENCODER_OK;
  }

  return R_ASN1_ENCODER_OOM;
}

RAsn1EncoderStatus
r_asn1_bin_encoder_add_integer_u64 (RAsn1BinEncoder * enc, ruint64 value)
{
  ruint8 * ptr;

  if (R_UNLIKELY (enc == NULL)) return R_ASN1_ENCODER_INVALID_ARG;

  if ((ptr = r_asn1_bin_encoder_map (enc, 3 + sizeof (ruint64))) != NULL) {
    ptr[0] = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_PRIMITIVE, R_ASN1_ID_INTEGER);

    /* ASN.1 INTEGER is signed in encoding, so when the high bit of
     * the most significant byte would be set the value must be
     * widened by a leading 0x00 to keep it positive. */
    if (value < RUINT64_CONSTANT (0x80)) {
      ptr[1] = 1;
      ptr[2] = (ruint8)value;
    } else if (value < RUINT64_CONSTANT (0x8000)) {
      ptr[1] = 2;
      ptr[2] = (ruint8)(value >>  8);
      ptr[3] = (ruint8)value;
    } else if (value < RUINT64_CONSTANT (0x800000)) {
      ptr[1] = 3;
      ptr[2] = (ruint8)(value >> 16);
      ptr[3] = (ruint8)(value >>  8);
      ptr[4] = (ruint8)value;
    } else if (value < RUINT64_CONSTANT (0x80000000)) {
      ptr[1] = 4;
      ptr[2] = (ruint8)(value >> 24);
      ptr[3] = (ruint8)(value >> 16);
      ptr[4] = (ruint8)(value >>  8);
      ptr[5] = (ruint8)value;
    } else if (value < RUINT64_CONSTANT (0x8000000000)) {
      ptr[1] = 5;
      ptr[2] = (ruint8)(value >> 32);
      ptr[3] = (ruint8)(value >> 24);
      ptr[4] = (ruint8)(value >> 16);
      ptr[5] = (ruint8)(value >>  8);
      ptr[6] = (ruint8)value;
    } else if (value < RUINT64_CONSTANT (0x800000000000)) {
      ptr[1] = 6;
      ptr[2] = (ruint8)(value >> 40);
      ptr[3] = (ruint8)(value >> 32);
      ptr[4] = (ruint8)(value >> 24);
      ptr[5] = (ruint8)(value >> 16);
      ptr[6] = (ruint8)(value >>  8);
      ptr[7] = (ruint8)value;
    } else if (value < RUINT64_CONSTANT (0x80000000000000)) {
      ptr[1] = 7;
      ptr[2] = (ruint8)(value >> 48);
      ptr[3] = (ruint8)(value >> 40);
      ptr[4] = (ruint8)(value >> 32);
      ptr[5] = (ruint8)(value >> 24);
      ptr[6] = (ruint8)(value >> 16);
      ptr[7] = (ruint8)(value >>  8);
      ptr[8] = (ruint8)value;
    } else if (value < RUINT64_CONSTANT (0x8000000000000000)) {
      ptr[1] = 8;
      ptr[2] = (ruint8)(value >> 56);
      ptr[3] = (ruint8)(value >> 48);
      ptr[4] = (ruint8)(value >> 40);
      ptr[5] = (ruint8)(value >> 32);
      ptr[6] = (ruint8)(value >> 24);
      ptr[7] = (ruint8)(value >> 16);
      ptr[8] = (ruint8)(value >>  8);
      ptr[9] = (ruint8)value;
    } else {
      ptr[1] = 9;
      ptr[2] = 0x00;
      ptr[3] = (ruint8)(value >> 56);
      ptr[4] = (ruint8)(value >> 48);
      ptr[5] = (ruint8)(value >> 40);
      ptr[6] = (ruint8)(value >> 32);
      ptr[7] = (ruint8)(value >> 24);
      ptr[8] = (ruint8)(value >> 16);
      ptr[9] = (ruint8)(value >>  8);
      ptr[10] = (ruint8)value;
    }

    r_asn1_bin_encoder_unmap (enc, 2 + ptr[1]);
    return R_ASN1_ENCODER_OK;
  }

  return R_ASN1_ENCODER_OOM;
}

RAsn1EncoderStatus
r_asn1_bin_encoder_add_integer_mpint (RAsn1BinEncoder * enc, const rmpint * value)
{
  ruint8 * ptr;
  rsize len;

  if (R_UNLIKELY (enc == NULL)) return R_ASN1_ENCODER_INVALID_ARG;
  if (R_UNLIKELY (value == NULL)) return R_ASN1_ENCODER_INVALID_ARG;
  if (R_UNLIKELY (r_mpint_isoom (value))) return r_asn1_bin_encoder_set_oom (enc);

  len = r_mpint_bytes_used (value);

  if (r_mpint_isneg (value)) {
    /* Two's complement of -|value| over (len + 1) bytes is always wide
     * enough to keep the sign bit set, then strip the redundant leading
     * 0xFF (if any) to land on the minimal DER encoding. */
    rsize n = (len > 0) ? len + 1 : 1;
    ruint8 * tmpbuf;
    rmpint absval, pow2, encoded;
    RAsn1EncoderStatus status;

    r_mpint_init_copy (&absval, value);
    absval.sign = 0;
    r_mpint_init (&pow2);
    r_mpint_init (&encoded);
    r_mpint_set_u32 (&pow2, 1);
    r_mpint_shl (&pow2, &pow2, (ruint32) (8 * n));
    r_mpint_sub (&encoded, &pow2, &absval);

    tmpbuf = r_alloca (n);
    if (r_mpint_to_binary_with_size (&encoded, tmpbuf, n)) {
      rsize emit = n;
      ruint8 * payload = tmpbuf;

      if (emit >= 2 && payload[0] == 0xff && (payload[1] & 0x80) != 0) {
        emit--;
        payload++;
      }

      if ((ptr = r_asn1_bin_encoder_map (enc, 2 + sizeof (rsize) + emit)) != NULL) {
        rsize act = 1;
        ptr[0] = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_PRIMITIVE, R_ASN1_ID_INTEGER);
        act += r_asn1_bin_write_definite_len (&ptr[act], emit);
        r_memcpy (&ptr[act], payload, emit);
        r_asn1_bin_encoder_unmap (enc, act + emit);
        status = R_ASN1_ENCODER_OK;
      } else {
        status = R_ASN1_ENCODER_OOM;
      }
    } else {
      status = r_asn1_bin_encoder_set_oom (enc);
    }

    r_mpint_clear (&absval);
    r_mpint_clear (&pow2);
    r_mpint_clear (&encoded);
    return status;
  }

  if ((ptr = r_asn1_bin_encoder_map (enc, 2 + sizeof (rsize) + 1 + len)) != NULL) {
    rsize act = 1;
    ptr[0] = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_PRIMITIVE, R_ASN1_ID_INTEGER);
    if (r_mpint_bits_used (value) % 8 == 0) {
      act += r_asn1_bin_write_definite_len (&ptr[act], 1 + len);
      ptr[act++] = 0;
    } else {
      act += r_asn1_bin_write_definite_len (&ptr[act], len);
    }
    r_mpint_to_binary (value, &ptr[act], &len);
    r_asn1_bin_encoder_unmap (enc, act + len);
    return R_ASN1_ENCODER_OK;
  }

  return R_ASN1_ENCODER_OOM;
}

RAsn1EncoderStatus
r_asn1_bin_encoder_add_oid_rawsz (RAsn1BinEncoder * enc, const rchar * rawsz)
{
  ruint8 * ptr;
  rsize len;

  if (R_UNLIKELY (enc == NULL)) return R_ASN1_ENCODER_INVALID_ARG;
  if (R_UNLIKELY ((len = r_strlen (rawsz)) == 0)) return R_ASN1_ENCODER_INVALID_ARG;

  if ((ptr = r_asn1_bin_encoder_map (enc, 2 + sizeof (rsize) + len)) != NULL) {
    rsize off = 1;
    ptr[0] = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_PRIMITIVE, R_ASN1_ID_OBJECT_IDENTIFIER);
    off += r_asn1_bin_write_definite_len (&ptr[off], len);
    r_memcpy (&ptr[off], rawsz, len);
    r_asn1_bin_encoder_unmap (enc, off + len);
    return R_ASN1_ENCODER_OK;
  }

  return R_ASN1_ENCODER_OOM;
}

RAsn1EncoderStatus
r_asn1_bin_encoder_add_bit_string_raw (RAsn1BinEncoder * enc, const ruint8 * bits, rsize size)
{
  ruint8 * ptr;

  if (R_UNLIKELY (enc == NULL)) return R_ASN1_ENCODER_INVALID_ARG;
  if (R_UNLIKELY (bits == NULL)) return R_ASN1_ENCODER_INVALID_ARG;

  if ((ptr = r_asn1_bin_encoder_map (enc, 2 + sizeof (rsize) + 1 + size)) != NULL) {
    rsize off = 1;

    ptr[0] = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_PRIMITIVE, R_ASN1_ID_BIT_STRING);
    off += r_asn1_bin_write_definite_len (&ptr[off], size + 1);
    ptr[off++] = 0;
    r_memcpy (&ptr[off], bits, size);
    r_asn1_bin_encoder_unmap (enc, off + size);
    return R_ASN1_ENCODER_OK;
  }

  return R_ASN1_ENCODER_OOM;
}

RAsn1EncoderStatus
r_asn1_bin_encoder_add_utc_time (RAsn1BinEncoder * enc, ruint64 time)
{
  ruint8 * ptr;
  ruint16 yy;
  ruint8 y, m, d, hh, mm, ss;

  if (R_UNLIKELY (enc == NULL)) return R_ASN1_ENCODER_INVALID_ARG;
  /* From 2050 it is read as another century (RFC 5280 section 4.1.2.5.1) */
  if (time >= RUINT64_CONSTANT (2524608000) ||
      !r_time_parse_unix_time (time, &yy, &m, &d, &hh, &mm, &ss))
    return R_ASN1_ENCODER_INVALID_ARG;
  y = yy % 100;

  if ((ptr = r_asn1_bin_encoder_map (enc, 2 + 13 + 1)) != NULL) {
    ptr[0] = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_PRIMITIVE, R_ASN1_ID_UTC_TIME);
    ptr[1] = r_sprintf ((rchar *)&ptr[2], "%02hhu%02hhu%02hhu%02hhu%02hhu%02hhuZ",
        y, m, d, hh, mm, ss);

    r_asn1_bin_encoder_unmap (enc, 2 + ptr[1]);
    return R_ASN1_ENCODER_OK;
  }

  return R_ASN1_ENCODER_OOM;
}

static inline RAsn1EncoderStatus
r_asn1_bin_encoder_add_string (RAsn1BinEncoder * enc, ruint8 type, const rchar * str, rssize size)
{
  ruint8 * ptr;

  if (R_UNLIKELY (enc == NULL)) return R_ASN1_ENCODER_INVALID_ARG;
  if (R_UNLIKELY (str == NULL)) return R_ASN1_ENCODER_INVALID_ARG;

  if (size < 0)
    size = r_strlen (str);

  if ((ptr = r_asn1_bin_encoder_map (enc, 2 + sizeof (rsize) + size)) != NULL) {
    rsize off = 1;

    ptr[0] = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_PRIMITIVE, type);
    off += r_asn1_bin_write_definite_len (&ptr[off], size);
    r_memcpy (&ptr[off], str, size);
    r_asn1_bin_encoder_unmap (enc, off + size);
    return R_ASN1_ENCODER_OK;
  }

  return R_ASN1_ENCODER_OOM;
}

RAsn1EncoderStatus
r_asn1_bin_encoder_add_ia5_string (RAsn1BinEncoder * enc, const rchar * str, rssize size)
{
  return r_asn1_bin_encoder_add_string (enc, R_ASN1_ID_IA5_STRING, str, size);
}

RAsn1EncoderStatus
r_asn1_bin_encoder_add_utf8_string (RAsn1BinEncoder * enc, const rchar * str, rssize size)
{
  return r_asn1_bin_encoder_add_string (enc, R_ASN1_ID_UTF8_STRING, str, size);
}

RAsn1EncoderStatus
r_asn1_bin_encoder_add_printable_string (RAsn1BinEncoder * enc, const rchar * str, rssize size)
{
  return r_asn1_bin_encoder_add_string (enc, R_ASN1_ID_PRINTABLE_STRING, str, size);
}

/* Encode the number that has the @size digits at @str, plus @add. Returns how many octets that is, or
 * 0 if they are too many. */
static rsize
r_asn1_oid_number_from_str (ruint8 * dst, const rchar * str, rsize size, ruint32 add)
{
  ruint32 words[R_ASN1_OID_MAX_OCTETS / 4] = { 0 };     /* four octets in each, the last ones first */
  rsize i, j, n = 1, len = 0;

  for (i = 0; i <= size; i++) {
    ruint64 carry = i < size ? (ruint32)(str[i] - '0') : add;

    for (j = 0; j < n; j++) {
      carry += (ruint64)words[j] * (i < size ? 10 : 1);
      words[j] = (ruint32)(carry & 0xfffffff);
      carry >>= 28;
    }
    if (carry > 0) {
      if (n == R_N_ELEMENTS (words))
        return 0;
      words[n++] = (ruint32)carry;
    }
  }

  for (i = n * 4; i-- > 0; ) {
    const ruint8 octet = (ruint8)((words[i / 4] >> (7 * (i % 4))) & 0x7f);

    if (len > 0 || octet != 0 || i == 0)
      dst[len++] = (ruint8)(octet | (i > 0 ? 0x80 : 0));
  }
  return len;
}

RAsn1EncoderStatus
r_asn1_bin_encoder_add_oid_dot (RAsn1BinEncoder * enc, const rchar * dot, rssize size)
{
  RAsn1EncoderStatus ret = R_ASN1_ENCODER_INVALID_ARG;
  const rsize len = size < 0 ? r_strlen (dot) : (rsize)size;
  const rchar * ptr, * end;
  ruint32 first;
  ruint8 * buf;
  rsize n, used = 0, digits;

  if (dot == NULL || len < 3 || dot[0] < '0' || dot[0] > '2' || dot[1] != '.')
    return R_ASN1_ENCODER_INVALID_ARG;
  end = dot + len;
  first = (ruint32)(dot[0] - '0');

  /* A number has as many digits as octets or more */
  if ((buf = r_malloc (len)) == NULL)
    return r_asn1_bin_encoder_set_oom (enc);

  for (ptr = dot + 2; ; ptr += digits + 1) {
    for (digits = 0; ptr + digits < end && r_ascii_isdigit (ptr[digits]); digits++);

    /* No spaces or signs, and no zeros in front (RFC 4512 section 1.4) */
    if (digits == 0 || (digits > 1 && *ptr == '0') || (ptr + digits < end && ptr[digits] != '.'))
      break;
    /* The first two are encoded as one, and the second is under 40 unless the first is 2 (X.690 8.19.4) */
    if ((n = r_asn1_oid_number_from_str (buf + used, ptr, digits, used == 0 ? first * 40 : 0)) == 0 ||
        (used == 0 && first < 2 && (n > 1 || buf[0] >= (first + 1) * 40)))
      break;
    used += n;
    if (ptr + digits == end) {
      ret = r_asn1_bin_encoder_add_raw (enc, R_ASN1_ID_OBJECT_IDENTIFIER, buf, used);
      break;
    }
  }

  r_free (buf);
  return ret;
}

static rboolean
r_asn1_read_hexpair (const rchar ** str, const rchar * end, ruint8 * byte)
{
  const rchar * ptr = *str;

  if (end - ptr < 2 || !r_ascii_isxdigit (ptr[0]) || !r_ascii_isxdigit (ptr[1]))
    return FALSE;

  *byte = (ruint8)((r_ascii_xdigit_value (ptr[0]) << 4) | r_ascii_xdigit_value (ptr[1]));
  *str += 2;
  return TRUE;
}

/* A value that is written as text. @str ends up at the '+' after it, or at @end. */
static RAsn1EncoderStatus
r_asn1_bin_encoder_add_name_string (RAsn1BinEncoder * enc, const rchar ** str, const rchar * end)
{
  RAsn1EncoderStatus ret = R_ASN1_ENCODER_OK;
  const rchar * ptr = *str;
  rboolean space = FALSE;
  ruint8 * value;
  rsize size = 0;

  if ((value = r_malloc (RPOINTER_TO_SIZE (end - ptr) + 1)) == NULL)
    return R_ASN1_ENCODER_OOM;

  while (ptr < end && *ptr != '+' && ret == R_ASN1_ENCODER_OK) {
    space = FALSE;
    if (*ptr == '\\') {
      ptr++;
      if (r_asn1_read_hexpair (&ptr, end, &value[size]))
        size++;
      else if (ptr < end && r_strchr (" \"#+,;<=>\\", *ptr) != NULL)
        value[size++] = (ruint8)*ptr++;
      else
        ret = R_ASN1_ENCODER_INVALID_ARG;
    } else if (r_strchr ("\",;<>", *ptr) == NULL && (*ptr != ' ' || size > 0)) {
      space = *ptr == ' ';
      value[size++] = (ruint8)*ptr++;
    } else {
      ret = R_ASN1_ENCODER_INVALID_ARG;
    }
  }
  /* A space at the end is escaped, too. */
  if (space || r_utf8_validate ((const rchar *)value, (rssize)size, NULL) != R_UNICODE_OK)
    ret = R_ASN1_ENCODER_INVALID_ARG;
  if (ret == R_ASN1_ENCODER_OK)
    ret = r_asn1_bin_encoder_add_utf8_string (enc, (const rchar *)value, (rssize)size);

  r_free (value);
  *str = ptr;
  return ret;
}

/* A value that is written as the hex of its encoding. */
static RAsn1EncoderStatus
r_asn1_bin_encoder_add_name_hexstring (RAsn1BinEncoder * enc, const rchar ** str, const rchar * end)
{
  RAsn1EncoderStatus ret = R_ASN1_ENCODER_INVALID_ARG;
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  const rchar * ptr = *str;
  ruint8 * der;
  rsize size = 0;

  if ((der = r_malloc (RPOINTER_TO_SIZE (end - ptr) / 2 + 1)) == NULL)
    return R_ASN1_ENCODER_OOM;

  while (r_asn1_read_hexpair (&ptr, end, &der[size]))
    size++;
  if ((ptr == end || *ptr == '+') && size > 0) {
    if ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, der, size)) != NULL) {
      if (r_asn1_bin_decoder_next (dec, &tlv) == R_ASN1_DECODER_OK &&
          R_ASN1_BIN_TLV_NEXT (&tlv) == der + size)
        ret = r_asn1_bin_encoder_add_raw (enc, *tlv.start, tlv.value, tlv.len);
      r_asn1_bin_decoder_unref (dec);
    } else {
      ret = R_ASN1_ENCODER_OOM;
    }
  }

  r_free (der);
  *str = ptr;
  return ret;
}

static RAsn1EncoderStatus
r_asn1_bin_encoder_add_type_and_value (RAsn1BinEncoder * enc, const rchar ** str, const rchar * end)
{
  RAsn1EncoderStatus ret, st;
  const rchar * t = *str, * v, * oid;

  if ((v = r_mem_scan_byte (t, RPOINTER_TO_SIZE (end - t), '=')) == NULL)
    return R_ASN1_ENCODER_INVALID_ARG;

  if ((ret = r_asn1_bin_encoder_begin_constructed (enc,
          R_ASN1_UNIVERSAL_ID (R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE), 0)) != R_ASN1_ENCODER_OK)
    return ret;

  if ((oid = r_asn1_x500_name_to_oid (t, RPOINTER_TO_SIZE (v - t))) != NULL)
    ret = r_asn1_bin_encoder_add_oid_rawsz (enc, oid);
  else
    ret = r_asn1_bin_encoder_add_oid_dot (enc, t, (rssize)RPOINTER_TO_SIZE (v - t));

  if (ret == R_ASN1_ENCODER_OK) {
    *str = v + 1;
    if (*str < end && **str == '#') {
      (*str)++;
      ret = r_asn1_bin_encoder_add_name_hexstring (enc, str, end);
    } else {
      ret = r_asn1_bin_encoder_add_name_string (enc, str, end);
    }
  }

  st = r_asn1_bin_encoder_end_constructed (enc);
  return ret != R_ASN1_ENCODER_OK ? ret : st;
}

static RAsn1EncoderStatus
r_asn1_bin_encoder_add_relative_distinguished_name (RAsn1BinEncoder * enc,
    const rchar * str, const rchar * end)
{
  RAsn1EncoderStatus ret, st;
  RAsn1BinEncoder * attrs;
  RAsn1BinDecoder * dec = NULL;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT, * set = NULL;
  ruint8 * der = NULL;
  rsize i, j, size, n = 0;

  if ((attrs = r_asn1_bin_encoder_new (R_ASN1_DER)) == NULL)
    return R_ASN1_ENCODER_OOM;
  do {
    if (n++ > 0)
      str++;                    /* the '+' */
    ret = r_asn1_bin_encoder_add_type_and_value (attrs, &str, end);
  } while (ret == R_ASN1_ENCODER_OK && str < end);
  if (ret != R_ASN1_ENCODER_OK)
    goto beach;

  if ((der = r_asn1_bin_encoder_get_data (attrs, &size)) == NULL ||
      (dec = r_asn1_bin_decoder_new (R_ASN1_DER, der, size)) == NULL ||
      (set = r_mem_new_n (RAsn1BinTLV, n)) == NULL) {
    ret = R_ASN1_ENCODER_OOM;
    goto beach;
  }

  /* DER has the elements of a SET OF in the order of their encodings (X.690 11.6). These have
   * the same tag, so the length comes first. */
  for (i = 0; i < n && r_asn1_bin_decoder_next (dec, &tlv) == R_ASN1_DECODER_OK; i++) {
    for (j = i; j > 0 && (tlv.len < set[j - 1].len || (tlv.len == set[j - 1].len &&
            r_memcmp (tlv.value, set[j - 1].value, tlv.len) < 0)); j--)
      set[j] = set[j - 1];
    set[j] = tlv;
  }

  if ((ret = r_asn1_bin_encoder_begin_constructed (enc,
          R_ASN1_UNIVERSAL_ID (R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SET), 0)) == R_ASN1_ENCODER_OK) {
    for (j = 0; j < i && ret == R_ASN1_ENCODER_OK; j++)
      ret = r_asn1_bin_encoder_add_raw (enc, *set[j].start, set[j].value, set[j].len);
    st = r_asn1_bin_encoder_end_constructed (enc);
    if (ret == R_ASN1_ENCODER_OK)
      ret = st;
  }

beach:
  r_free (set);
  if (dec != NULL)
    r_asn1_bin_decoder_unref (dec);
  r_free (der);
  r_asn1_bin_encoder_unref (attrs);
  return ret;
}

/* Where the relative distinguished name that ends at @end starts. A ',' after an odd number of
 * backslashes is part of a value. */
static const rchar *
r_asn1_name_last_rdn (const rchar * dn, const rchar * end)
{
  const rchar * ptr, * esc;

  for (ptr = end; ptr > dn; ptr--) {
    if (ptr[-1] == ',') {
      for (esc = ptr - 1; esc > dn && esc[-1] == '\\'; esc--);
      if (RPOINTER_TO_SIZE (ptr - 1 - esc) % 2 == 0)
        break;
    }
  }

  return ptr;
}

RAsn1EncoderStatus
r_asn1_bin_encoder_add_distinguished_name (RAsn1BinEncoder * enc, const rchar * dn)
{
  const ruint8 id = R_ASN1_UNIVERSAL_ID (R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE);
  RAsn1EncoderStatus ret;
  RAsn1BinEncoder * name;
  const rchar * rdn, * end;
  ruint8 * der;
  rsize size;

  if (R_UNLIKELY (enc == NULL)) return R_ASN1_ENCODER_INVALID_ARG;
  if (R_UNLIKELY (dn == NULL)) return R_ASN1_ENCODER_INVALID_ARG;

  if (*dn == 0)
    return r_asn1_bin_encoder_add_raw (enc, id, dn, 0);

  /* Only a name that is right to its end is added. */
  if ((name = r_asn1_bin_encoder_new (R_ASN1_DER)) == NULL)
    return r_asn1_bin_encoder_set_oom (enc);

  end = dn + r_strlen (dn);
  while ((ret = r_asn1_bin_encoder_add_relative_distinguished_name (name,
            (rdn = r_asn1_name_last_rdn (dn, end)), end)) == R_ASN1_ENCODER_OK && rdn > dn)
    end = rdn - 1;

  if (ret == R_ASN1_ENCODER_OK) {
    if ((der = r_asn1_bin_encoder_get_data (name, &size)) != NULL) {
      ret = r_asn1_bin_encoder_add_raw (enc, id, der, size);
      r_free (der);
    } else {
      ret = R_ASN1_ENCODER_OOM;
    }
  }

  r_asn1_bin_encoder_unref (name);
  return ret != R_ASN1_ENCODER_OOM ? ret : r_asn1_bin_encoder_set_oom (enc);
}
