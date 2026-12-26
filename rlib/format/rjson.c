/* RLIB - Convenience library for useful things
 * Copyright (C) 2018 Haakon Sporsheim <haakon.sporsheim@gmail.com>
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
#include "rjson-private.h"
#include <rlib/format/rjsonparser.h>

#include <rlib/rmath.h>
#include <rlib/rmem.h>
#include <rlib/data/rstring.h>
#include <rlib/charset/rascii.h>
#include <rlib/charset/runicode.h>

#include <math.h>

/* The four hex digits of a \uXXXX. */
static rboolean
r_json_str_unescape_unit (const rchar * src, const rchar * end, runichar2 * unit)
{
  int i;

  if (end - src < 4)
    return FALSE;

  for (*unit = 0, i = 0; i < 4; i++) {
    if (!r_ascii_isxdigit (src[i]))
      return FALSE;
    *unit = (runichar2)((*unit << 4) | r_ascii_xdigit_value (src[i]));
  }

  return TRUE;
}

static RJsonResult
r_json_str_unescape (rchar * dst, const rchar * src, rssize size, rsize * dstsize)
{
  const rchar * end, * ptr, * last, * next;
  rchar * dstptr;

  if (size < 0)
    size = r_strlen (src);

  end = src + size;
  for (ptr = last = src, dstptr = dst; ptr < end; ptr = next) {
    runichar2 uc2[2];
    runichar4 uc;
    rsize units, s;
    rchar c;

    if ((next = r_str_ptr_of_c (ptr, RPOINTER_TO_SIZE (end - ptr), '\\')) == NULL)
      break;
    if (RPOINTER_TO_SIZE (end - next) < 2)
      return R_JSON_FAILED_TO_UNESCAPE_STRING;

    switch (next[1]) {
      case '\"':
      case '\\':
      case '/':
        c = next[1];
        break;
      case 'b':
        c = '\b';
        break;
      case 'f':
        c = '\f';
        break;
      case 'n':
        c = '\n';
        break;
      case 'r':
        c = '\r';
        break;
      case 't':
        c = '\t';
        break;
      case 'u':
        r_memcpy (dstptr, last, next - last);
        dstptr += next - last;
        next += 2;

        if (!r_json_str_unescape_unit (next, end, &uc2[0]))
          return R_JSON_FAILED_TO_UNESCAPE_STRING;
        next += 4;
        units = 1;
        if (uc2[0] >= 0xd800 && uc2[0] < 0xdc00 && end - next >= 2 &&
            next[0] == '\\' && next[1] == 'u' &&
            r_json_str_unescape_unit (next + 2, end, &uc2[1])) {
          next += 6;
          units = 2;
        }

        if (r_utf16_decode_codepoint (uc2, units, &uc, NULL) != R_UNICODE_OK ||
            r_utf8_encode_codepoint (uc, dstptr, 4, &s) != R_UNICODE_OK)
          return R_JSON_FAILED_TO_UNESCAPE_STRING;

        dstptr += s;
        last = next;
        continue;
      default:
        return R_JSON_FAILED_TO_UNESCAPE_STRING;
    }

    r_memcpy (dstptr, last, next - last);
    dstptr += next - last;
    *dstptr++ = c;
    next += 2;
    last = next;
  }

  r_memcpy (dstptr, last, end - last);
  dstptr += end - last;
  *dstptr = 0;

  *dstsize = dstptr - dst;
  return R_JSON_OK;
}

static RJsonResult
r_json_str_escape (RString * dst, const rchar * src, rssize size)
{
  rboolean oom = FALSE;
  rssize i;

  if (size < 0)
    size = r_strlen (src);

  for (i = 0; i < size; i++) {
    switch (src[i]) {
      case '\"': oom |= r_string_append (dst, "\\\"") == 0;   break;
      case '\\': oom |= r_string_append (dst, "\\\\") == 0;   break;
      case '\b': oom |= r_string_append (dst, "\\b") == 0;    break;
      case '\f': oom |= r_string_append (dst, "\\f") == 0;    break;
      case '\n': oom |= r_string_append (dst, "\\n") == 0;    break;
      case '\r': oom |= r_string_append (dst, "\\r") == 0;    break;
      case '\t': oom |= r_string_append (dst, "\\t") == 0;    break;
      default:
        if ((ruint8)src[i] < 0x80) {
          /* JSON requires every control char below 0x20 to be escaped;
           * the common ones are handled above, the rest go as \u00xx. */
          if ((ruint8)src[i] < 0x20)
            oom |= r_string_append_printf (dst, "\\u%.4x", (ruint8)src[i]) == 0;
          else
            oom |= r_string_append_c (dst, src[i]) == 0;
        } else {
          runichar4 uc;
          runichar2 uc2[2];
          rsize consumed, units, k;

          if (r_utf8_decode_codepoint (&src[i], (rsize)(size - i), &uc, &consumed) != R_UNICODE_OK ||
              r_utf16_encode_codepoint (uc, uc2, R_N_ELEMENTS (uc2), &units) != R_UNICODE_OK)
            return R_JSON_FAILED_TO_UNESCAPE_STRING;

          for (k = 0; k < units; k++)
            oom |= r_string_append_printf (dst, "\\u%.4x", uc2[k]) == 0;
          i += (rssize)consumed - 1;
        }
        break;
    }
  }

  return R_LIKELY (!oom) ? R_JSON_OK : R_JSON_OOM;
}

RJsonValue *
r_json_parse (rconstpointer data, rsize len, RJsonResult * res)
{
  RJsonValue * ret;
  RJsonParser * parser;

  if (R_UNLIKELY (data == NULL || len == 0)) {
    if (res != NULL)
      *res = R_JSON_INVAL;
    return NULL;
  }

  if ((parser = r_json_parser_new (data, len)) != NULL) {
    ret = r_json_parser_parse_all (parser, res);
    r_json_parser_unref (parser);
  } else {
    ret = NULL;
    if (res != NULL)
      *res = R_JSON_OOM;
  }

  return ret;
}

RJsonValue *
r_json_parse_buffer (RBuffer * buf, RJsonResult * res)
{
  RJsonValue * ret;
  RJsonParser * parser;

  if (R_UNLIKELY (buf == NULL || r_buffer_get_size (buf) == 0)) {
    if (res != NULL)
      *res = R_JSON_INVAL;
    return NULL;
  }

  if ((parser = r_json_parser_new_buffer (buf)) != NULL) {
    ret = r_json_parser_parse_all (parser, res);
    r_json_parser_unref (parser);
  } else {
    ret = NULL;
    if (res != NULL)
      *res = R_JSON_OOM;
  }

  return ret;
}


typedef struct {
  RJsonFlags flags;
  RString * str;

  int indent;
  rboolean oom;
  RJsonResult res;
} RJsonAppendCtx;
#define R_JSON_APPEND_CTX_INIT(flags)   { flags, NULL, 0, FALSE, R_JSON_OK }

typedef void (*RJsonValueAppendFunc) (RJsonAppendCtx * ctx, const RJsonValue * value);
static void r_json_append_ctx_value (RJsonAppendCtx * ctx, const RJsonValue * value);

static void
r_json_append_ctx_newline (RJsonAppendCtx * ctx)
{
  if ((ctx->flags & R_JSON_COMPACT) != R_JSON_COMPACT) {
    if (ctx->indent == 0) {
      ctx->oom |= r_string_append_c (ctx->str, '\n') == 0;
    } else if ((ctx->flags & R_JSON_USE_TABS) == R_JSON_USE_TABS) {
      int i;
      /* "%*c" pads with spaces, so it can't emit a run of tabs - write
       * one tab per indent level explicitly. */
      ctx->oom |= r_string_append_c (ctx->str, '\n') == 0;
      for (i = 0; i < ctx->indent; i++)
        ctx->oom |= r_string_append_c (ctx->str, '\t') == 0;
    } else {
      ctx->oom |= r_string_append_printf (ctx->str, "\n%*c", ctx->indent * 2, ' ') == 0;
    }
  }
}

static void
r_json_append_ctx_object (RJsonAppendCtx * ctx, const RJsonValue * value)
{
  const RJsonObject * o = (const RJsonObject *) value;
  const RJsonValue * k, * v;
  rsize i;

  if (R_UNLIKELY (ctx->indent >= R_JSON_MAX_DEPTH)) {
    ctx->res = R_JSON_OUT_OF_RANGE;
    return;
  }

  ctx->oom |= r_string_append_c (ctx->str, '{') == 0;
  ctx->indent++;

  for (i = 0; i < o->array.nsize; i++) {
    if (i > 0)
      ctx->oom |= r_string_append_c (ctx->str, ',') == 0;
    r_json_append_ctx_newline (ctx);

    v = r_kv_ptr_array_get_const (&o->array, i, (rconstpointer *)&k);
    r_json_append_ctx_value (ctx, k);
    ctx->oom |= r_string_append_c (ctx->str, ':') == 0;
    if ((ctx->flags & R_JSON_COMPACT) != R_JSON_COMPACT)
      ctx->oom |= r_string_append_c (ctx->str, ' ') == 0;
    r_json_append_ctx_value (ctx, v);
  }

  ctx->indent--;
  if (o->array.nsize > 0)
    r_json_append_ctx_newline (ctx);
  ctx->oom |= r_string_append_c (ctx->str, '}') == 0;
}

static void
r_json_append_ctx_array (RJsonAppendCtx * ctx, const RJsonValue * value)
{
  const RJsonArray * a = (const RJsonArray *) value;
  rsize i;

  if (R_UNLIKELY (ctx->indent >= R_JSON_MAX_DEPTH)) {
    ctx->res = R_JSON_OUT_OF_RANGE;
    return;
  }

  ctx->oom |= r_string_append_c (ctx->str, '[') == 0;
  ctx->indent++;

  for (i = 0; i < a->array.nsize; i++) {
    if (i > 0)
      ctx->oom |= r_string_append_c (ctx->str, ',') == 0;
    r_json_append_ctx_newline (ctx);
    r_json_append_ctx_value (ctx, r_ptr_array_get_const (&a->array, i));
  }

  ctx->indent--;
  if (a->array.nsize > 0)
    r_json_append_ctx_newline (ctx);
  ctx->oom |= r_string_append_c (ctx->str, ']') == 0;
}

/* 15 to 17 digits, as few of them as are read back as the same number. */
static void
r_json_append_ctx_double (RJsonAppendCtx * ctx, rdouble v)
{
  rchar buf[32];
  rsize i, j;
  int prec = 15;

  do {
    r_snprintf (buf, sizeof (buf), "%.*g", prec, v);
    /* The decimal point of the locale may be anything, and more than a byte. */
    for (i = j = 0; buf[i] != 0; i++) {
      if (r_ascii_isalnum (buf[i]) || buf[i] == '-' || buf[i] == '+')
        buf[j++] = buf[i];
      else if (j == 0 || buf[j - 1] != '.')
        buf[j++] = '.';
    }
    buf[j] = 0;
  } while (++prec <= 17 && r_str_to_double_size (buf, (rssize)j, NULL, NULL) != v);

  ctx->oom |= r_string_append (ctx->str, buf) == 0;
}

static void
r_json_append_ctx_number (RJsonAppendCtx * ctx, const RJsonValue * value)
{
  const RJsonNumber * num = (const RJsonNumber *)value;
  rdouble intpart;

  if (R_UNLIKELY (!r_double_isfinite (num->v)))
    ctx->res = R_JSON_OUT_OF_RANGE;
  else if (modf (num->v, &intpart) == 0.0 && (num->v != 0.0 || !r_double_signbit (num->v)) &&
      num->v >= (rdouble)RINT64_MIN && num->v < -(rdouble)RINT64_MIN)
    ctx->oom |= r_string_append_printf (ctx->str, "%"RINT64_FMT, (rint64)num->v) == 0;
  else
    r_json_append_ctx_double (ctx, num->v);
}

static void
r_json_append_ctx_string (RJsonAppendCtx * ctx, const RJsonValue * value)
{
  const RJsonString * string = (const RJsonString *)value;
  RJsonResult res;

  ctx->oom |= r_string_append_c (ctx->str, '"') == 0;
  if ((res = r_json_str_escape (ctx->str, string->v, string->len)) != R_JSON_OK)
    ctx->res = res;
  ctx->oom |= r_string_append_c (ctx->str, '"') == 0;
}

static void
r_json_append_ctx_true (RJsonAppendCtx * ctx, const RJsonValue * value)
{
  (void) value;
  ctx->oom |= r_string_append (ctx->str, "true") == 0;
}

static void
r_json_append_ctx_false (RJsonAppendCtx * ctx, const RJsonValue * value)
{
  (void) value;
  ctx->oom |= r_string_append (ctx->str, "false") == 0;
}

static void
r_json_append_ctx_null (RJsonAppendCtx * ctx, const RJsonValue * value)
{
  (void) value;
  ctx->oom |= r_string_append (ctx->str, "null") == 0;
}


static void
r_json_append_ctx_value (RJsonAppendCtx * ctx, const RJsonValue * value)
{
  RJsonValueAppendFunc funcs[] = {
    r_json_append_ctx_object,
    r_json_append_ctx_array,
    r_json_append_ctx_number,
    r_json_append_ctx_string,
    r_json_append_ctx_true,
    r_json_append_ctx_false,
    r_json_append_ctx_null,
  };

  funcs[value->type] (ctx, value);
}

static RJsonResult
r_json_value_append_output (const RJsonValue * value, RJsonAppendCtx * ctx)
{
  r_json_append_ctx_value (ctx, value);
  return R_LIKELY (!ctx->oom) ? ctx->res : R_JSON_OOM;
}

RBuffer *
r_json_value_to_buffer (const RJsonValue * value,
    RJsonFlags flags, RJsonResult * res)
{
  RBuffer * ret;
  RJsonResult r = R_JSON_OOM;

  if (R_UNLIKELY (value == NULL)) {
    ret = NULL;
    r = R_JSON_INVAL;
  } else if ((ret = r_buffer_new ()) != NULL) {
    RJsonAppendCtx ctx = R_JSON_APPEND_CTX_INIT (flags);

    if ((ctx.str = r_string_new_sized (4096)) != NULL &&
        (r = r_json_value_append_output (value, &ctx)) == R_JSON_OK) {
      rsize alloc_size = r_string_alloc_size (ctx.str);
      rsize len = r_string_length (ctx.str);
      rchar * data = r_string_free_keep (ctx.str);
      RMem * mem = r_mem_new_take (R_MEM_FLAG_NONE, data, alloc_size, len, 0);

      if (R_UNLIKELY (mem == NULL)) {
        r_buffer_unref (ret);
        ret = NULL;
        r = R_JSON_OOM;
      } else if (r_buffer_mem_append (ret, mem)) {
        r_mem_unref (mem);
      } else {
        r_mem_unref (mem);
        r_buffer_unref (ret);
        ret = NULL;
        r = R_JSON_MAP_FAILED;
      }
    } else {
      if (ctx.str != NULL)
        r_string_free (ctx.str);
      r_buffer_unref (ret);
      ret = NULL;
    }
  }

  if (res != NULL)
    *res = r;
  return ret;
}

static rboolean
r_json_value_equal (rconstpointer a, rconstpointer b)
{
  const RJsonValue * va = a, * vb = b;

  if (va->type != vb->type)
    return FALSE;
  if (va == vb)
    return TRUE;

  switch (va->type) {
    case R_JSON_TYPE_OBJECT: {
      const RJsonObject * oa = (const RJsonObject *) va;
      const RJsonObject * ob = (const RJsonObject *) vb;
      rsize i, j;

      if (oa->array.nsize != ob->array.nsize)
        return FALSE;

      /* JSON objects are unordered: for each (key, value) in oa, find a
       * (key, value) in ob with matching key + value.  No duplicates so
       * O(n^2) is fine for typical sizes. */
      for (i = 0; i < oa->array.nsize; i++) {
        const RJsonValue * ka, * v_ai;
        rboolean matched = FALSE;

        v_ai = r_kv_ptr_array_get_const (&oa->array, i,
            (rconstpointer *) &ka);

        for (j = 0; j < ob->array.nsize; j++) {
          const RJsonValue * kb, * v_bj;

          v_bj = r_kv_ptr_array_get_const (&ob->array, j,
              (rconstpointer *) &kb);
          if (r_json_value_equal (ka, kb) &&
              r_json_value_equal (v_ai, v_bj)) {
            matched = TRUE;
            break;
          }
        }
        if (!matched)
          return FALSE;
      }
      return TRUE;
    }
    case R_JSON_TYPE_ARRAY: {
      const RJsonArray * aa = (const RJsonArray *) va;
      const RJsonArray * ab = (const RJsonArray *) vb;
      rsize i;

      if (aa->array.nsize != ab->array.nsize)
        return FALSE;
      for (i = 0; i < aa->array.nsize; i++) {
        if (!r_json_value_equal (r_ptr_array_get_const (&aa->array, i),
                                 r_ptr_array_get_const (&ab->array, i)))
          return FALSE;
      }
      return TRUE;
    }
    case R_JSON_TYPE_NUMBER:
      return ((const RJsonNumber *)va)->v == ((const RJsonNumber *)vb)->v;
    case R_JSON_TYPE_STRING:
      return ((const RJsonString *)va)->len == ((const RJsonString *)vb)->len &&
        r_memcmp (((const RJsonString *)va)->v, ((const RJsonString *)vb)->v,
            ((const RJsonString *)va)->len) == 0;
    case R_JSON_TYPE_TRUE:
    case R_JSON_TYPE_FALSE:
    case R_JSON_TYPE_NULL:
      return TRUE;
    default:
      break;
  }

  return FALSE;
}

static void
r_json_object_free (RJsonObject * object)
{
  r_kv_ptr_array_clear (&object->array);
  r_free (object);
}

RJsonValue *
r_json_object_new (void)
{
  RJsonObject * ret;

  if ((ret = r_mem_new0 (RJsonObject)) != NULL) {
    r_ref_init (ret, r_json_object_free);
    ret->value.type = R_JSON_TYPE_OBJECT;
    r_kv_ptr_array_init (&ret->array, r_json_value_equal);
  }

  return (RJsonValue *)ret;
}

static void
r_json_array_free (RJsonArray * array)
{
  r_ptr_array_clear (&array->array);
  r_free (array);
}

RJsonValue *
r_json_array_new (void)
{
  RJsonArray * ret;

  if ((ret = r_mem_new0 (RJsonArray)) != NULL) {
    r_ref_init (ret, r_json_array_free);
    ret->value.type = R_JSON_TYPE_ARRAY;
    r_ptr_array_init (&ret->array);
  }

  return (RJsonValue *)ret;
}

RJsonValue *
r_json_number_new_double (rdouble value)
{
  RJsonNumber * ret;

  if ((ret = r_mem_new (RJsonNumber)) != NULL) {
    r_ref_init (ret, r_free);
    ret->value.type = R_JSON_TYPE_NUMBER;
    ret->v = value;
  }

  return (RJsonValue *)ret;
}

RJsonValue *
r_json_string_new (const rchar * value, rssize size, RJsonResult * res)
{
  RJsonString * ret;
  RJsonResult r;

  if (size < 0)
    size = r_strlen (value);
  if (res == NULL)
    res = &r;

  if ((ret = r_malloc (sizeof (RJsonString) + size + 1)) != NULL) {
    rchar * data = (rchar *) (ret + 1);
    r_ref_init (ret, r_free);
    if ((*res = r_json_str_unescape (data, value, size, &ret->len)) == R_JSON_OK) {
      ret->value.type = R_JSON_TYPE_STRING;
      ret->v = data;
      data[size] = 0;
    } else {
      r_free (ret);
      ret = NULL;
    }
  } else {
    *res = R_JSON_OOM;
  }

  return (RJsonValue *)ret;
}

RJsonValue *
r_json_string_new_unescaped (const rchar * value, rssize size)
{
  RJsonString * ret;

  if (size < 0)
    size = r_strlen (value);

  if ((ret = r_malloc (sizeof (RJsonString) + size + 1)) != NULL) {
    rchar * data = (rchar *) (ret + 1);
    r_ref_init (ret, r_free);
    ret->value.type = R_JSON_TYPE_STRING;
    r_memcpy (data, value, size);
    data[size] = 0;
    ret->v = data;
    ret->len = size;
  }

  return (RJsonValue *)ret;
}

RJsonValue *
r_json_string_new_static_unescaped (const rchar * value)
{
  RJsonString * ret;

  if ((ret = r_mem_new (RJsonString)) != NULL) {
    r_ref_init (ret, r_free);
    ret->value.type = R_JSON_TYPE_STRING;
    ret->v = value;
    ret->len = r_strlen (value);
  }

  return (RJsonValue *)ret;
}

RJsonValue *
r_json_value_new (RJsonType type)
{
  RJsonValue * ret;

  if (R_UNLIKELY (type != R_JSON_TYPE_TRUE && type != R_JSON_TYPE_FALSE && type != R_JSON_TYPE_NULL))
    return NULL;

  if ((ret = r_mem_new (RJsonValue)) != NULL) {
    r_ref_init (ret, r_free);
    ret->type = type;
  }

  return ret;
}


RJsonResult
r_json_object_add_field (RJsonValue * obj, RJsonValue * key, RJsonValue * value)
{
  RJsonObject * o = (RJsonObject *)obj;

  if (R_UNLIKELY (obj == NULL || key == NULL || value == NULL))
    return R_JSON_INVAL;
  if (R_UNLIKELY (obj->type != R_JSON_TYPE_OBJECT || key->type != R_JSON_TYPE_STRING))
    return R_JSON_WRONG_TYPE;

  if (R_UNLIKELY (r_kv_ptr_array_add (&o->array, key, r_json_value_unref,
          value, r_json_value_unref) == R_KV_PTR_ARRAY_INVALID_IDX))
    return R_JSON_OOM;
  r_json_value_ref (key);
  r_json_value_ref (value);
  return R_JSON_OK;
}

RJsonResult
r_json_array_add_value (RJsonValue * array, RJsonValue * value)
{
  RJsonArray * a = (RJsonArray *)array;

  if (R_UNLIKELY (array == NULL || value == NULL))
    return R_JSON_INVAL;
  if (R_UNLIKELY (array->type != R_JSON_TYPE_ARRAY))
    return R_JSON_WRONG_TYPE;

  if (R_UNLIKELY (r_ptr_array_add (&a->array, value, r_json_value_unref) == R_PTR_ARRAY_INVALID_IDX))
    return R_JSON_OOM;
  r_json_value_ref (value);
  return R_JSON_OK;
}


rsize
r_json_value_get_object_field_count (const RJsonValue * value)
{
  if (value != NULL && value->type == R_JSON_TYPE_OBJECT) {
    const RJsonObject * object = (const RJsonObject *) value;
    return r_kv_ptr_array_size (&object->array);
  }

  return 0;
}

const rchar *
r_json_value_get_object_field_name (RJsonValue * value, rsize idx)
{
  if (value != NULL && value->type == R_JSON_TYPE_OBJECT) {
    RJsonObject * object = (RJsonObject *) value;
    const RJsonValue * key = r_kv_ptr_array_get_key (&object->array, idx);

    return r_json_value_get_string (key);
  }

  return NULL;
}

RJsonValue *
r_json_value_get_object_field_value (RJsonValue * value, rsize idx)
{
  RJsonValue * ret;

  if (value != NULL && value->type == R_JSON_TYPE_OBJECT) {
    RJsonObject * object = (RJsonObject *) value;

    if ((ret = r_kv_ptr_array_get_val (&object->array, idx)) != NULL)
      r_json_value_ref (ret);
  } else {
    ret = NULL;
  }

  return ret;
}

RJsonValue *
r_json_value_get_object_field (RJsonValue * value, const rchar * key)
{
  RJsonValue * ret = NULL;

  if (value != NULL && value->type == R_JSON_TYPE_OBJECT) {
    RJsonObject * object = (RJsonObject *) value;
    RJsonValue * cmp = r_json_string_new_static_unescaped (key);

    if (R_UNLIKELY (cmp == NULL))
      return NULL;
    if ((ret = r_kv_ptr_array_get_val (&object->array,
            r_kv_ptr_array_find (&object->array, cmp))) != NULL) {
      r_json_value_ref (ret);
    }
    r_json_value_unref (cmp);
  }

  return ret;
}

void
r_json_value_foreach_object_field (RJsonValue * value, RKeyValueFunc func, rpointer user)
{
  if (value != NULL && value->type == R_JSON_TYPE_OBJECT) {
    RJsonObject * object = (RJsonObject *) value;

    r_kv_ptr_array_foreach (&object->array, func, user);
  }
}

rsize
r_json_value_get_array_size (const RJsonValue * value)
{
  if (value != NULL && value->type == R_JSON_TYPE_ARRAY) {
    const RJsonArray * array = (const RJsonArray *) value;
    return r_ptr_array_size (&array->array);
  }

  return 0;
}

RJsonValue *
r_json_value_get_array_value (RJsonValue * value, rsize idx)
{
  RJsonValue * ret;

  if (value != NULL && value->type == R_JSON_TYPE_ARRAY) {
    RJsonArray * array = (RJsonArray *) value;

    if ((ret = r_ptr_array_get (&array->array, idx)) != NULL)
      r_json_value_ref (ret);
  } else {
    ret = NULL;
  }

  return ret;
}

void
r_json_value_foreach_array_value (RJsonValue * value, RFunc func, rpointer user)
{
  if (value != NULL && value->type == R_JSON_TYPE_ARRAY) {
    RJsonArray * array = (RJsonArray *) value;

    r_ptr_array_foreach (&array->array, func, user);
  }
}

int
r_json_value_get_number_int (const RJsonValue * value)
{
  if (value != NULL && value->type == R_JSON_TYPE_NUMBER) {
    const RJsonNumber * number = (const RJsonNumber *)value;

    if (number->v >= (rdouble)RINT_MAX)
      return RINT_MAX;
    if (number->v <= (rdouble)RINT_MIN)
      return RINT_MIN;
    if (!r_double_isnan (number->v))
      return (int)number->v;
  }

  return 0;
}

rdouble
r_json_value_get_number_double (const RJsonValue * value)
{
  if (value != NULL && value->type == R_JSON_TYPE_NUMBER) {
    const RJsonNumber * number = (const RJsonNumber *)value;
    return number->v;
  }

  return RDOUBLE_NAN;
}

const rchar *
r_json_value_get_string (const RJsonValue * value)
{
  if (value != NULL && value->type == R_JSON_TYPE_STRING) {
    const RJsonString * string = (const RJsonString *)value;
    return string->v;
  }

  return NULL;
}

rsize
r_json_value_get_string_size (const RJsonValue * value)
{
  if (value != NULL && value->type == R_JSON_TYPE_STRING) {
    const RJsonString * string = (const RJsonString *)value;
    return string->len;
  }

  return 0;
}

rchar *
r_json_value_get_string_quoted (const RJsonValue * value)
{
  if (value != NULL && value->type == R_JSON_TYPE_STRING) {
    const RJsonString * string = (const RJsonString *)value;
    RString * str;

    if ((str = r_string_new_sized ((string->len * 2) + 4)) != NULL) {
      rboolean failed = r_string_append_c (str, '"') == 0;

      failed |= r_json_str_escape (str, string->v, string->len) != R_JSON_OK;
      failed |= r_string_append_c (str, '"') == 0;
      if (R_UNLIKELY (failed)) {
        r_string_free (str);
        return NULL;
      }

      return r_string_free_keep (str);
    }
  }

  return NULL;
}

rboolean
r_json_value_is_true (const RJsonValue * value)
{
  return value != NULL && value->type == R_JSON_TYPE_TRUE;
}

rboolean
r_json_value_is_false (const RJsonValue * value)
{
  return value != NULL && value->type == R_JSON_TYPE_FALSE;
}

rboolean
r_json_value_is_null (const RJsonValue * value)
{
  return value != NULL && value->type == R_JSON_TYPE_NULL;
}

