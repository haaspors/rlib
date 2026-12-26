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
#include "rhttp-private.h"
#include "../rnet-private.h"
#include "../../ruri-private.h"

#include <rlib/charset/rascii.h>

#include <rlib/rmem.h>
#include <rlib/rstr.h>

/* No line within a chunked body is near this long. */
#define R_HTTP_CHUNK_LINE_MAX   (64 * 1024)

static const rchar * r_http_method_supported[] = {
  "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE",
};

static const rchar * r_http_status_phrase[][100] = {
  { "" },
  { /* 1xx */
    "Continue",
    "Switching Protocols",
    "Processing",
  },
  { /* 2xx */
    "OK",
    "Created",
    "Accepted",
    "Non-Authoritative Information",
    "No Content",
    "Reset Content",
    "Partial Content",
    "Multi Status",
    "Already Reported",
    NULL,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    "IM Used", /* 226 */
  },
  { /* 3xx */
    "Multiple Choices",
    "Moved Permanently",
    "Found",
    "See Other",
    "Not Modified",
    "Use Proxy",
    NULL,
    "Temporary Redirect",
    "Permanent Redirect",
  },
  { /* 4xx */
    "Bad Request",
    "Unauthorized",
    "Payment Required",
    "Forbidden",
    "Not Found",
    "Method Not Allowed",
    "Not Acceptable",
    "Proxy Authentication Required",
    "Request Timeout",
    "Conflict",
    "Gone",
    "Length Required",
    "Precondition Failed",
    "Payload Too Large",
    "URI Too Long",
    "Unsupported Media Type",
    "Range Not Satisfiable",
    "Expectation Failed",
    "Teapot",
    NULL, NULL,
    "Misdirected Request", /* 421 */
    "Unprocessable Entity",
    "Locked",
    "Failed Dependency",
    NULL,
    "Upgrade Required", /* 426 */
    NULL,
    "Precondition Required",
    "Too Many Requests",
    NULL,
    "Request Header Fields Too Large",
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    NULL, NULL, NULL,
    "Unavailable For Legal Reasons",
  },
  { /* 5xx */
    "Internal Server Error",
    "Not Implemented",
    "Bad Gateway",
    "Service Unavailable",
    "Gateway Timeout",
    "HTTP Version Not Supported",
    "Variant Also Negotiates",
    "Insufficient Storage",
    "Loop Detected",
    NULL,
    "Not Extended",
    "Network Authentication Required",
  },
};

struct RHttpMsg {
  RRef ref;

  RBuffer * start;
  RBuffer * hdr;
  RBuffer * body;
};


struct RHttpRequest {
  RHttpMsg msg;

  RHttpMethod method;
  RUri * uri;
};

struct RHttpResponse {
  RHttpMsg msg;

  RHttpStatus status;
  RHttpRequest * request;
};


static inline RBuffer *
r_http_create_empty_header_buffer (void)
{
  return r_buffer_new_wrapped (R_MEM_FLAG_NONE, "\r\n", 3, 2, 0, NULL, NULL);
}

/* The start line of a message, without what ends it. Returns the offset of what
 * comes after it, or 0 if there is no end of a line in [data, data + size). */
static rsize
r_http_start_line (const rchar * data, rsize size, const rchar ** line, rsize * len)
{
  const rchar * p = data, * end = data + size;
  rssize idx;

  *line = data;
  *len = 0;

  /* Old HTTP/1.0 implementations may inject CRLF */
  if (size > 2 && p[0] == '\r' && p[1] == '\n')
    p += 2;

  /* Support start line with either CRLF or only LF */
  if (p == end || (idx = r_str_idx_of_c (p, (rssize) (end - p), '\n')) < 0)
    return 0;

  *line = p;
  *len = (rsize) idx;
  if (idx > 0 && p[idx - 1] == '\r')
    (*len)--;

  return (rsize) (p + idx + 1 - data);
}

/* "HTTP/" DIGIT "." DIGIT (RFC 9112 2.3). What another major version means isn't known
 * here (RFC 9110 2.5). */
static RHttpError
r_http_version_check (const rchar * p, rsize size)
{
  if (size != 8 || r_strncmp (p, "HTTP/", 5) != 0 ||
      !r_ascii_isdigit (p[5]) || p[6] != '.' || !r_ascii_isdigit (p[7]))
    return R_HTTP_DECODE_ERROR;

  return p[5] == '1' ? R_HTTP_OK : R_HTTP_NOT_SUPPORTED;
}

/* The start line and the header fields are each kept in one piece. To read them takes no
 * memory then, so a field that is there can't be taken for one that isn't. */
static RBuffer *
r_http_buffer_flat_take (RBuffer * buf)
{
  RBuffer * ret = NULL;
  rpointer data;
  rsize size;

  if (buf == NULL || r_buffer_mem_count (buf) <= 1)
    return buf;

  size = r_buffer_get_size (buf);
  if ((data = r_malloc (size)) != NULL) {
    r_buffer_extract (buf, 0, data, (rssize) size);
    ret = r_buffer_new_take (data, size);
  }
  r_buffer_unref (buf);
  return ret;
}

/* Only what is in several pieces takes memory to read. */
static RHttpError
r_http_buffer_map_error (const RBuffer * buf)
{
  return buf != NULL && r_buffer_mem_count (buf) > 1 ? R_HTTP_OOM : R_HTTP_INVAL;
}

static void
r_http_msg_init (RHttpMsg * msg, RDestroyNotify notify,
    RBuffer * start, RBuffer * hdr, RBuffer * body)
{
  r_ref_init (msg, notify);
  msg->start = start;
  msg->hdr = hdr;
  msg->body = body;
}

static void
r_http_msg_clear (RHttpMsg * msg)
{
  if (msg->start != NULL)
    r_buffer_unref (msg->start);
  if (msg->hdr != NULL)
    r_buffer_unref (msg->hdr);
  if (msg->body != NULL)
    r_buffer_unref (msg->body);
}

/* Take a message off buf, which has its header fields in the hdrsize bytes at hdroff.
 * FALSE if there is no memory for a part of it. Either way msg can be cleared. */
static rboolean
r_http_msg_init_from_buffer (RHttpMsg * msg, RDestroyNotify notify,
    RBuffer * buf, rsize hdroff, rsize hdrsize, RBuffer ** remainder)
{
  rsize size = hdroff + hdrsize;

  r_http_msg_init (msg, notify,
      r_http_buffer_flat_take (r_buffer_view (buf, 0, hdroff)),
      r_http_buffer_flat_take (r_buffer_view (buf, hdroff, hdrsize)), NULL);
  if (R_UNLIKELY (msg->start == NULL || msg->hdr == NULL))
    return FALSE;

  return remainder == NULL ||
    (*remainder = r_buffer_view (buf, size, -1)) != NULL || size == r_buffer_get_size (buf);
}

RBuffer *
r_http_msg_get_buffer (RHttpMsg * msg)
{
  RBuffer * ret;

  if ((ret = r_buffer_new ()) != NULL &&
      (!r_buffer_append_mem_from_buffer (ret, msg->start) ||
       !r_buffer_append_mem_from_buffer (ret, msg->hdr) ||
       (msg->body != NULL && !r_buffer_append_mem_from_buffer (ret, msg->body)))) {
    r_buffer_unref (ret);
    ret = NULL;
  }

  return ret;
}

rchar *
r_http_msg_get_body (RHttpMsg * msg, rsize * size)
{
  rsize real;
  rchar * ret;

  if (msg->body != NULL && (real = r_buffer_get_size (msg->body)) > 0) {
    if ((ret = r_malloc (real + 1)) != NULL) {
      r_buffer_extract (msg->body, 0, ret, real);
      ret[real] = 0;
    }
  } else {
    real = 0;
    ret = NULL;
  }

  if (size != NULL) *size = real;
  return ret;
}

RBuffer *
r_http_msg_get_body_buffer (RHttpMsg * msg)
{
  return msg->body != NULL ? r_buffer_ref (msg->body) : NULL;
}

RHttpError
r_http_msg_set_body_buffer (RHttpMsg * msg, RBuffer * buf)
{
  if (R_UNLIKELY (msg == NULL)) return R_HTTP_INVAL;

  if (msg->body != NULL)
    r_buffer_unref (msg->body);
  if (buf != NULL)
    r_buffer_ref (buf);
  msg->body = buf;

  return R_HTTP_OK;
}

/* Zero-copy header scanner: advance *pp to the next "Name: value" line in the
 * raw header block [*pp, end) and return its name/value as slices into the
 * buffer (OWS trimmed). Returns FALSE at the terminating empty line or end.
 * Malformed lines (no colon) are skipped. This is the single line-anchored
 * primitive all the header accessors build on -- no allocation, no copy. */
static rboolean
r_http_header_next (const rchar ** pp, const rchar * end,
    const rchar ** name, rsize * nsize, const rchar ** value, rsize * vsize)
{
  while (*pp < end) {
    const rchar * p = *pp, * eol, * v, * ve;
    rssize idx;

    idx = r_str_idx_of_str (p, (rsize) (end - p), "\r\n", 2);
    eol = (idx < 0) ? end : p + idx;
    *pp = (idx < 0) ? end : eol + 2;

    if (eol == p)               /* empty line: end of the header block */
      return FALSE;

    if ((idx = r_str_idx_of_str (p, (rsize) (eol - p), ":", 1)) < 0)
      continue;                 /* no colon: skip a malformed line */

    *name = p;
    *nsize = (rsize) idx;
    while (*nsize > 0 && r_ascii_isspace (p[*nsize - 1]))
      (*nsize)--;               /* trim trailing OWS before the colon */

    v = p + idx + 1;
    while (v < eol && (*v == ' ' || *v == '\t')) v++;
    ve = eol;
    while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
    *value = v;
    *vsize = (rsize) (ve - v);
    return TRUE;
  }

  return FALSE;
}

/* TRUE if the message is HTTP/1.1, or a later HTTP/1.x, which is to be taken for that
 * (RFC 9110 6.2). The version is what the status line of a response begins with
 * ("HTTP/1.1 200 OK"), and what the line of a request ends with ("GET / HTTP/1.1"). */
rboolean
r_http_msg_is_http_1_1 (RHttpMsg * msg)
{
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  rboolean ret = FALSE;

  if (r_buffer_map (msg->start, &info, R_MEM_MAP_READ)) {
    const rchar * line;
    rsize len;

    if (r_http_start_line ((const rchar *) info.data, info.size, &line, &len) > 0 && len >= 8) {
      if (r_strncmp (line, "HTTP/", 5) != 0)
        line += len - 8;
      ret = r_http_version_check (line, 8) == R_HTTP_OK && line[7] != '0';
    }

    r_buffer_unmap (msg->start, &info);
  }

  return ret;
}

/* Take the next element off the comma list [*pp, end), OWS trimmed. An empty
 * list is one empty element. */
static rboolean
r_http_list_next (const rchar ** pp, const rchar * end,
    const rchar ** elem, rsize * size)
{
  const rchar * p = *pp, * e;

  if (p == NULL)
    return FALSE;

  for (e = p; e < end && *e != ','; e++);
  *pp = e < end ? e + 1 : NULL;

  while (p < e && (*p == ' ' || *p == '\t')) p++;
  while (e > p && (e[-1] == ' ' || e[-1] == '\t')) e--;
  *elem = p;
  *size = (rsize) (e - p);
  return TRUE;
}

/* Digits only: the integer parsers of rlib also take whitespace, a sign and a
 * prefix, which another recipient of the same message may not. */
static rboolean
r_http_parse_digits (const rchar * str, rsize size, ruint base, ruint64 * val)
{
  ruint64 v = 0;
  rsize i;

  for (i = 0; i < size; i++) {
    ruint c;

    if (r_ascii_isdigit (str[i]))       c = str[i] - '0';
    else if (r_ascii_islower (str[i]))  c = 10 + str[i] - 'a';
    else if (r_ascii_isupper (str[i]))  c = 10 + str[i] - 'A';
    else return FALSE;

    if (c >= base || v > (RUINT64_MAX - c) / base)
      return FALSE;
    v = v * base + c;
  }

  *val = v;
  return size > 0;
}

/* What the header fields say about where the body ends (RFC 9112 6.3). */
typedef struct {
  rboolean te;        /* there is a Transfer-Encoding ... */
  rboolean chunked;   /* ... and chunked is its last coding, and only that */
  rboolean coded;     /* ... and there are other ones */
  rboolean cl;        /* there is a Content-Length ... */
  rssize size;        /* ... with this value, or -1 if it isn't a valid one */
} RHttpFraming;

static rboolean
r_http_msg_get_framing (RHttpMsg * msg, RHttpFraming * framing)
{
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  const rchar * p, * end, * name, * value, * elem;
  rsize nsize, vsize, esize;
  rboolean tebad = FALSE;

  framing->te = framing->chunked = framing->coded = framing->cl = FALSE;
  framing->size = -1;

  if (!r_buffer_map (msg->hdr, &info, R_MEM_MAP_READ))
    return FALSE;

  /* Repeated fields are one list. */
  p = (const rchar *) info.data;
  end = p + info.size;
  while (r_http_header_next (&p, end, &name, &nsize, &value, &vsize)) {
    const rchar * vend = value + vsize;

    if (nsize == 17 && r_strncasecmp (name, "Transfer-Encoding", 17) == 0) {
      framing->te = TRUE;
      while (r_http_list_next (&value, vend, &elem, &esize)) {
        if (esize == 0)
          continue;
        if (framing->chunked)
          tebad = TRUE;
        framing->chunked = esize == 7 && r_strncasecmp (elem, "chunked", 7) == 0;
        if (!framing->chunked)
          framing->coded = TRUE;
      }
    } else if (nsize == 14 && r_strncasecmp (name, "Content-Length", 14) == 0) {
      while (r_http_list_next (&value, vend, &elem, &esize)) {
        ruint64 v;

        if (!r_http_parse_digits (elem, esize, 10, &v) || v > (ruint64) RSSIZE_MAX ||
            (framing->cl && framing->size != (rssize) v))
          framing->size = -1;
        else if (!framing->cl)
          framing->size = (rssize) v;
        framing->cl = TRUE;
      }
    }
  }
  if (tebad)
    framing->chunked = FALSE;

  r_buffer_unmap (msg->hdr, &info);
  return TRUE;
}

rboolean
r_http_msg_is_only_chunked (RHttpMsg * msg)
{
  RHttpFraming framing;

  return r_http_msg_get_framing (msg, &framing) && framing.chunked && !framing.coded;
}

rboolean
r_http_msg_has_header (RHttpMsg * msg, const rchar * field, rssize size)
{
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  rboolean ret = FALSE;

  if (R_UNLIKELY (msg == NULL)) return FALSE;
  if (R_UNLIKELY (field == NULL)) return FALSE;
  if (size < 0) size = r_strlen (field);
  if (R_UNLIKELY (size == 0)) return FALSE;

  if (r_buffer_map (msg->hdr, &info, R_MEM_MAP_READ)) {
    const rchar * p = (const rchar *) info.data, * end = (const rchar *) info.data + info.size;
    const rchar * name, * value;
    rsize nsize, vsize;
    while (r_http_header_next (&p, end, &name, &nsize, &value, &vsize)) {
      if (nsize == (rsize) size && r_strncasecmp (name, field, nsize) == 0) {
        ret = TRUE;
        break;
      }
    }
    r_buffer_unmap (msg->hdr, &info);
  }

  return ret;
}

rboolean
r_http_msg_has_header_of_value (RHttpMsg * msg,
    const rchar * key, rssize ksize, const rchar * val, rssize vsize)
{
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  rboolean ret = FALSE;

  if (R_UNLIKELY (msg == NULL)) return FALSE;
  if (R_UNLIKELY (key == NULL)) return FALSE;
  if (ksize < 0) ksize = r_strlen (key);
  if (R_UNLIKELY (ksize == 0)) return FALSE;
  if (R_UNLIKELY (val == NULL)) return FALSE;
  if (vsize < 0) vsize = r_strlen (val);
  if (R_UNLIKELY (vsize == 0)) return FALSE;

  if (r_buffer_map (msg->hdr, &info, R_MEM_MAP_READ)) {
    const rchar * p = (const rchar *) info.data, * end = (const rchar *) info.data + info.size;
    const rchar * name, * value;
    rsize nsize, vsz;
    /* Match the value anywhere within a same-named header's value, so a
     * comma list like "Connection: keep-alive, Upgrade" matches "keep-alive". */
    while (r_http_header_next (&p, end, &name, &nsize, &value, &vsz)) {
      if (nsize == (rsize) ksize && r_strncasecmp (name, key, nsize) == 0 &&
          r_str_idx_of_str_case (value, vsz, val, vsize) >= 0) {
        ret = TRUE;
        break;
      }
    }
    r_buffer_unmap (msg->hdr, &info);
  }

  return ret;
}

static const rchar *
r_http_get_header (rconstpointer data, rsize size, const rchar * field, rssize fsize,
    rsize * out)
{
  const rchar * p = data, * end = (const rchar *) data + size;
  const rchar * name, * value;
  rsize nsize, vsize;

  if (fsize < 0) fsize = r_strlen (field);
  while (r_http_header_next (&p, end, &name, &nsize, &value, &vsize)) {
    if (nsize == (rsize) fsize && r_strncasecmp (name, field, nsize) == 0) {
      if (out != NULL)
        *out = vsize;
      return value;
    }
  }

  return NULL;
}

rchar *
r_http_msg_get_header (RHttpMsg * msg, const rchar * field, rssize fsize)
{
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  rchar * ret = NULL;

  if (R_UNLIKELY (msg == NULL)) return NULL;
  if (R_UNLIKELY (field == NULL)) return NULL;
  if (R_UNLIKELY (fsize == 0)) return NULL;

  if (r_buffer_map (msg->hdr, &info, R_MEM_MAP_READ)) {
    const rchar * val;
    rsize valsize = 0;
    if ((val = r_http_get_header (info.data, info.size, field, fsize, &valsize)) != NULL)
      ret = r_strndup (val, valsize);
    r_buffer_unmap (msg->hdr, &info);
  }

  return ret;
}

void
r_http_msg_foreach_header (RHttpMsg * msg, RHttpHeaderFunc func, rpointer data)
{
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;

  if (R_UNLIKELY (msg == NULL)) return;
  if (R_UNLIKELY (func == NULL)) return;

  if (r_buffer_map (msg->hdr, &info, R_MEM_MAP_READ)) {
    const rchar * p = (const rchar *) info.data, * end = (const rchar *) info.data + info.size;
    const rchar * name, * value;
    rsize nsize, vsize;
    while (r_http_header_next (&p, end, &name, &nsize, &value, &vsize)) {
      if (!func (data, name, nsize, value, vsize))
        break;
    }
    r_buffer_unmap (msg->hdr, &info);
  }
}

rboolean
r_http_msg_add_header (RHttpMsg * msg, const rchar * field, rssize fsize,
    const rchar * value, rssize vsize)
{
  rchar * line;
  RBuffer * hdr;

  if (R_UNLIKELY (field == NULL)) return FALSE;
  if (R_UNLIKELY (value == NULL)) return FALSE;
  if (fsize < 0) fsize = r_strlen (field);
  if (vsize < 0) vsize = r_strlen (value);
  if (R_UNLIKELY (fsize == 0)) return FALSE;
  if (R_UNLIKELY (vsize == 0)) return FALSE;

  if ((line = r_strprintf ("%.*s: %.*s\r\n\r\n", (int)fsize, field, (int)vsize, value)) == NULL ||
      (hdr = r_buffer_new_take (line, fsize + 2 + vsize + 4)) == NULL)
    return FALSE;   /* line is NULL, or r_buffer_new_take owns it even on failure */

  if (msg->hdr != NULL) {
    RBuffer * buf;
    rsize off = r_buffer_get_size (msg->hdr);
    off = off > 2 ? off - 2 : 0;

    buf = r_http_buffer_flat_take (r_buffer_replace_byte_range (msg->hdr, off, -1, hdr));
    r_buffer_unref (hdr);

    if (R_UNLIKELY (buf == NULL))
      return FALSE;

    r_buffer_unref (msg->hdr);
    hdr = buf;
  }

  msg->hdr = hdr;
  return TRUE;
}

/* FALSE if there may still be one left, for lack of memory. */
static rboolean
r_http_msg_remove_all (RHttpMsg * msg, const rchar * field, rssize fsize, rboolean * removed)
{
  RBuffer * empty;
  rboolean ret = FALSE;

  *removed = FALSE;
  if ((empty = r_buffer_new ()) == NULL) return FALSE;

  /* Splice out each matching line so the other headers keep their exact
   * bytes; re-scan after each removal since offsets shift. */
  for (;;) {
    RMemMapInfo info = R_MEM_MAP_INFO_INIT;
    const rchar * data, * end, * p, * name, * value;
    rsize off = 0, len = 0, nsize, vsize;
    rboolean found = FALSE;
    RBuffer * next;

    if (!r_buffer_map (msg->hdr, &info, R_MEM_MAP_READ))
      break;
    p = data = (const rchar *) info.data;
    end = data + info.size;
    while (r_http_header_next (&p, end, &name, &nsize, &value, &vsize)) {
      if (nsize == (rsize) fsize && r_strncasecmp (name, field, nsize) == 0) {
        off = (rsize) (name - data);
        len = (rsize) (p - name);     /* the line, including its CRLF */
        found = TRUE;
        break;
      }
    }
    r_buffer_unmap (msg->hdr, &info);

    if ((ret = !found))
      break;
    if ((next = r_http_buffer_flat_take (r_buffer_replace_byte_range (msg->hdr,
              off, (rssize) len, empty))) == NULL)
      break;
    r_buffer_unref (msg->hdr);
    msg->hdr = next;
    *removed = TRUE;
  }

  r_buffer_unref (empty);
  return ret;
}

rboolean
r_http_msg_remove_header (RHttpMsg * msg, const rchar * field, rssize fsize)
{
  rboolean removed;

  if (R_UNLIKELY (msg == NULL)) return FALSE;
  if (R_UNLIKELY (field == NULL)) return FALSE;
  if (fsize < 0) fsize = r_strlen (field);
  if (R_UNLIKELY (fsize == 0)) return FALSE;
  if (R_UNLIKELY (msg->hdr == NULL)) return FALSE;

  r_http_msg_remove_all (msg, field, fsize, &removed);
  return removed;
}

rboolean
r_http_msg_set_header (RHttpMsg * msg, const rchar * field, rssize fsize,
    const rchar * value, rssize vsize)
{
  rboolean removed;

  if (R_UNLIKELY (msg == NULL)) return FALSE;
  if (R_UNLIKELY (field == NULL)) return FALSE;
  if (R_UNLIKELY (value == NULL)) return FALSE;
  if (fsize < 0) fsize = r_strlen (field);
  if (R_UNLIKELY (fsize == 0)) return FALSE;

  /* Replace any existing instances, then append once. */
  return (msg->hdr == NULL || r_http_msg_remove_all (msg, field, fsize, &removed)) &&
    r_http_msg_add_header (msg, field, fsize, value, vsize);
}

/* A character of a token (RFC 9110 5.6.2): a method, or a field name. */
static rboolean
r_http_is_token_char (rchar c)
{
  return r_ascii_isalnum (c) ||
    (c != 0 && r_str_idx_of_c (R_STR_WITH_SIZE_ARGS ("!#$%&'*+-.^_`|~"), c) >= 0);
}

/* A line ends with CRLF, but for some with either of them alone. */
static rboolean
r_http_is_one_line (const rchar * line, const rchar * eol)
{
  for (; line < eol; line++) {
    if (*line == '\r' || *line == '\n' || *line == 0)
      return FALSE;
  }

  return TRUE;
}

/* What isn't quite a field line (RFC 9112 5) is an error: skipped here, somebody
 * else may take it for a Content-Length. That goes for whitespace before the
 * colon, a line that continues the one before it, and one that is two for others. */
static rboolean
r_http_is_field_line (const rchar * line, const rchar * eol)
{
  const rchar * p = line;

  while (p < eol && r_http_is_token_char (*p)) p++;
  return p > line && p < eol && *p == ':' && r_http_is_one_line (p, eol);
}

static rboolean
r_http_chunk_decoder_append (RHttpChunkDecoder * dec, const rchar * data, rsize size)
{
  if (dec->alloc - dec->size < size) {
    rsize alloc = MAX (dec->size + size, dec->alloc * 2);
    ruint8 * body;

    if ((body = r_realloc (dec->body, alloc)) == NULL)
      return FALSE;
    dec->body = body;
    dec->alloc = alloc;
  }

  r_memcpy (dec->body + dec->size, data, size);
  dec->size += size;
  return TRUE;
}

/* The size of a chunk: hex digits, and maybe an extension that begins with ';'.
 * Some servers fill up with spaces. */
static rboolean
r_http_chunk_size_parse (const rchar * line, rsize len, ruint64 * size)
{
  rsize digits;

  for (digits = 0; digits < len && r_ascii_isxdigit (line[digits]); digits++);
  return r_http_parse_digits (line, digits, 16, size) &&
    (digits == len || line[digits] == ';' || line[digits] == ' ' || line[digits] == '\t') &&
    r_http_is_one_line (line + digits, line + len);
}

static RHttpError
r_http_chunk_decoder_decode (RHttpChunkDecoder * dec, const rchar * data, rsize size, rsize * used)
{
  const rchar * p = data, * end = data + size;

  *used = 0;
  while (p < end) {
    if (dec->state == R_HTTP_CHUNK_DATA) {
      rsize n = (rsize) MIN (dec->left, (ruint64) (end - p));

      if (!r_http_chunk_decoder_append (dec, p, n))
        return R_HTTP_OOM;
      p += n;
      if ((dec->left -= n) == 0)
        dec->state = R_HTTP_CHUNK_DATA_END;
    } else if (dec->state == R_HTTP_CHUNK_DATA_END) {
      if (end - p < 2)
        break;
      if (p[0] != '\r' || p[1] != '\n')
        return R_HTTP_DECODE_ERROR;
      p += 2;
      dec->state = R_HTTP_CHUNK_SIZE;
    } else {
      const rchar * line = p;
      rsize len;
      rssize idx;

      if ((idx = r_str_idx_of_str (p, (rsize) (end - p), "\r\n", 2)) < 0) {
        if (end - p > R_HTTP_CHUNK_LINE_MAX)
          return R_HTTP_DECODE_ERROR;
        break;
      }
      len = (rsize) idx;
      p += len + 2;

      if (dec->state == R_HTTP_CHUNK_SIZE) {
        if (!r_http_chunk_size_parse (line, len, &dec->left))
          return R_HTTP_DECODE_ERROR;
        dec->state = dec->left > 0 ? R_HTTP_CHUNK_DATA : R_HTTP_CHUNK_TRAILER;
      } else if (len == 0) {
        *used = (rsize) (p - data);
        return R_HTTP_OK;
      } else if (!r_http_is_field_line (line, line + len)) {
        return R_HTTP_DECODE_ERROR;
      }
    }
    *used = (rsize) (p - data);
  }

  return R_HTTP_BUF_TOO_SMALL;
}

void
r_http_chunk_decoder_clear (RHttpChunkDecoder * dec)
{
  r_free (dec->body);
  r_memset (dec, 0, sizeof (RHttpChunkDecoder));
}

RHttpError
r_http_chunk_decoder_feed (RHttpChunkDecoder * dec, RBuffer ** buf)
{
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RBuffer * rest = NULL;
  RHttpError ret;
  rsize used, size;

  if (*buf == NULL)
    return R_HTTP_BUF_TOO_SMALL;
  if (!r_buffer_map (*buf, &info, R_MEM_MAP_READ))
    return r_http_buffer_map_error (*buf);
  size = info.size;
  ret = r_http_chunk_decoder_decode (dec, (const rchar *) info.data, size, &used);
  r_buffer_unmap (*buf, &info);

  if (used == 0)
    return ret;
  if (used < size && (rest = r_buffer_view (*buf, used, -1)) == NULL)
    return R_HTTP_OOM;
  r_buffer_unref (*buf);
  *buf = rest;
  return ret;
}

RBuffer *
r_http_chunk_decoder_finish (RHttpChunkDecoder * dec)
{
  RBuffer * ret;

  if (dec->size == 0) {
    ret = r_buffer_new ();
  } else {
    ruint8 * body;

    if ((body = r_realloc (dec->body, dec->size)) != NULL)
      dec->body = body;
    ret = r_buffer_new_take (dec->body, dec->size);     /* also takes it if that fails */
    dec->body = NULL;
  }

  r_http_chunk_decoder_clear (dec);
  return ret;
}

RHttpError
r_http_chunked_decode (RBuffer * buf, RBuffer ** out, rsize * consumed)
{
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RHttpChunkDecoder dec = { R_HTTP_CHUNK_SIZE, 0, NULL, 0, 0 };
  RHttpError ret;
  rsize used;

  if (R_UNLIKELY (out == NULL)) return R_HTTP_INVAL;
  *out = NULL;
  if (R_UNLIKELY (buf == NULL)) return R_HTTP_INVAL;
  if (!r_buffer_map (buf, &info, R_MEM_MAP_READ)) return r_http_buffer_map_error (buf);

  if ((ret = r_http_chunk_decoder_decode (&dec, (const rchar *) info.data, info.size, &used)) == R_HTTP_OK) {
    if ((*out = r_http_chunk_decoder_finish (&dec)) == NULL)
      ret = R_HTTP_OOM;
    else if (consumed != NULL)
      *consumed = used;
  }
  r_http_chunk_decoder_clear (&dec);
  r_buffer_unmap (buf, &info);

  return ret;
}



/* Without a copy, as failing to make one would look like another scheme, and then https
 * would go out in the clear. */
rboolean
r_http_uri_has_scheme (const RUri * uri, const rchar * scheme)
{
  rsize size;
  const rchar * ptr = r_uri_get_scheme_ptr (uri, &size);

  return size == r_strlen (scheme) && r_strncasecmp (ptr, scheme, size) == 0;
}

ruint16
r_http_uri_get_port (const RUri * uri)
{
  rsize size;

  r_uri_get_port_ptr (uri, &size);
  if (size > 0)
    return r_uri_get_port (uri);
  if (r_http_uri_has_scheme (uri, "https"))
    return 443;
  return r_http_uri_has_scheme (uri, "http") ? 80 : 0;
}

/* The forms of a target are in RFC 9112 3.2. @host is what goes in the Host field. */
static RBuffer *
r_http_create_request_line (RHttpMethod method, const RUri * uri,
    const rchar * host, const rchar * ver)
{
  rchar * line;
  const rchar * path, * query;
  rsize pathsize, querysize, hostsize;

  path = r_uri_get_path_ptr (uri, &pathsize);
  query = r_uri_get_query_ptr (uri, &querysize);

  switch (method) {
    case R_HTTP_METHOD_CONNECT:
      /* It always has a port, which @host may not. */
      r_uri_get_port_ptr (uri, &hostsize);
      hostsize = r_strlen (host) - hostsize;
      if (hostsize > 0 && host[hostsize - 1] == ':')
        hostsize--;
      line = r_strprintf ("%s %.*s:%u HTTP/%s\r\n", r_http_method_supported[method],
          (int)hostsize, host, (ruint) r_http_uri_get_port (uri), ver);
      break;
    case R_HTTP_METHOD_OPTIONS:
      if (path == query + querysize) {
        line = r_strprintf ("%s * HTTP/%s\r\n", r_http_method_supported[method], ver);
        break;
      }
      R_ATTR_FALLTHROUGH;
    case R_HTTP_METHOD_GET:
    case R_HTTP_METHOD_HEAD:
    case R_HTTP_METHOD_POST:
    case R_HTTP_METHOD_PUT:
    case R_HTTP_METHOD_DELETE:
    case R_HTTP_METHOD_TRACE:
      /* There is always a path, and never a fragment. */
      line = r_strprintf ("%s %s%.*s HTTP/%s\r\n", r_http_method_supported[method],
          pathsize == 0 ? "/" : "", (int)(query + querysize - path), path, ver);
      break;
    default:
      return NULL;
  }

  return line != NULL ? r_buffer_new_take (line, r_strlen (line)) : NULL;
}



static void
r_http_request_free (RHttpRequest * r)
{
  r_http_msg_clear ((RHttpMsg *)r);

  r_uri_unref (r->uri);
  r_free (r);
}

RHttpRequest *
r_http_request_new (RHttpMethod method,
    const rchar * uri, const rchar * ver, RHttpError * err)
{
  RUri * u;
  RHttpRequest * ret;

  if ((u = r_uri_new (uri, -1)) != NULL) {
    ret = r_http_request_new_with_uri (method, u, ver, err);
    r_uri_unref (u);
  } else {
    if (err != NULL) *err = R_HTTP_INVALID_URI;
    ret = NULL;
  }

  return ret;
}

/* The host and port to tell the server. The zone of an IPv6 address only means something
 * to this end (RFC 6874 4). */
static rchar *
r_http_uri_get_host (const RUri * uri)
{
  rsize size;
  const rchar * host = r_uri_get_hostname_port_ptr (uri, &size), * end = host + size;
  const rchar * zone, * bracket;

  if (size > 0 && *host == '[' && (zone = r_str_ptr_of_c (host, size, '%')) != NULL &&
      (bracket = r_str_ptr_of_c (zone, end - zone, ']')) != NULL)
    return r_strprintf ("%.*s%.*s", (int)(zone - host), host, (int)(end - bracket), bracket);

  return r_strndup (host, size);
}

RHttpRequest *
r_http_request_new_with_uri (RHttpMethod method,
    RUri * uri, const rchar * ver, RHttpError * err)
{
  RHttpRequest * ret;
  rsize hostsize;

  if (R_UNLIKELY (uri == NULL || method < 0 ||
        (rsize) method >= R_N_ELEMENTS (r_http_method_supported))) {
    if (err != NULL) *err = R_HTTP_INVAL;
    return NULL;
  }
  if (method == R_HTTP_METHOD_CONNECT &&
      (r_uri_get_hostname_ptr (uri, &hostsize) == NULL || hostsize == 0 || r_http_uri_get_port (uri) == 0)) {
    if (err != NULL) *err = R_HTTP_INVALID_URI;
    return NULL;
  }

  if (ver == NULL)
    ver = "1.1";

  if ((ret = r_mem_new (RHttpRequest)) != NULL) {
    rchar * host = r_http_uri_get_host (uri);

    r_http_msg_init ((RHttpMsg *)ret, (RDestroyNotify)r_http_request_free,
        host != NULL ? r_http_create_request_line (method, uri, host, ver) : NULL, NULL, NULL);
    ret->method = method;
    ret->uri = r_uri_ref (uri);
    if (host != NULL && *host != 0)
      r_http_msg_add_header ((RHttpMsg *)ret, "Host", 4, host, -1);
    else if (host != NULL)
      ret->msg.hdr = r_http_create_empty_header_buffer ();
    r_free (host);
    if (R_UNLIKELY (ret->msg.start == NULL || ret->msg.hdr == NULL)) {
      if (err != NULL) *err = R_HTTP_OOM;
      r_http_request_unref (ret);
      ret = NULL;
    }
  } else {
    if (err != NULL) *err = R_HTTP_OOM;
  }

  return ret;
}

static RHttpMethod
r_http_method_parse (const rchar * data, rsize size)
{
  rsize i;
  for (i = 0; i < R_N_ELEMENTS (r_http_method_supported); i++) {
    if (r_strlen (r_http_method_supported[i]) == size &&
        r_strncmp (r_http_method_supported[i], data, size) == 0)
      return (RHttpMethod)i;
  }

  return R_HTTP_METHOD_UNKNOWN;
}

/* "method SP request-target SP HTTP-version" (RFC 9112 3), and nothing else. */
static RHttpError
r_http_request_line_parse (const rchar * p, const rchar * eol,
    RHttpMethod * method, RStrChunk * target)
{
  const rchar * start = p;

  while (p < eol && r_http_is_token_char (*p)) p++;
  if (p == start || p == eol || *p != ' ')
    return R_HTTP_DECODE_ERROR;
  *method = r_http_method_parse (start, (rsize) (p - start));

  target->str = (rchar *) ++p;
  while (p < eol && *p != ' ' && !r_ascii_iscntrl (*p)) p++;
  if ((target->size = (rsize) (p - target->str)) == 0 || p == eol || *p != ' ')
    return R_HTTP_DECODE_ERROR;

  p++;
  return r_http_version_check (p, (rsize) (eol - p));
}

/* Field lines up to and with the empty line at @end. */
static RHttpError
r_http_request_fields_check (const rchar * p, const rchar * end)
{
  for (;;) {
    rssize idx;

    if ((idx = r_str_idx_of_str (p, (rsize) (end - p), "\r\n", 2)) < 0)
      return R_HTTP_DECODE_ERROR;
    if (idx == 0)
      return p + 2 == end ? R_HTTP_OK : R_HTTP_DECODE_ERROR;
    if (!r_http_is_field_line (p, p + idx))
      return R_HTTP_DECODE_ERROR;
    p += idx + 2;
  }
}

/* The size of the name at @p, or 0 (RFC 3986 3.2.2). What is percent-encoded in it has to
 * be of a name too, as the URI gives its host decoded. */
static rsize
r_http_host_name_size (const rchar * p, const rchar * end)
{
  const rchar * host = p;

  for (; p < end && *p != ':'; p++) {
    rchar c = *p;

    if (c == '%') {
      rint8 hi, lo;

      if (end - p < 3 || (hi = r_ascii_xdigit_value (p[1])) < 0 || (lo = r_ascii_xdigit_value (p[2])) < 0)
        return 0;
      p += 2;
      if (hi >= 8)
        continue;   /* of a character in UTF-8 */
      c = (rchar) ((hi << 4) | lo);
    }
    if (!r_ascii_isalnum (c) && (c == 0 || r_str_idx_of_c (R_STR_WITH_SIZE_ARGS ("-._~!$&'()*+,;="), c) < 0))
      return 0;
  }

  return (rsize) (p - host);
}

/* The size of the address at @p with its brackets, or 0. */
static rsize
r_http_host_ipv6_size (const rchar * p, const rchar * end)
{
  rchar str[sizeof ("ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255")];
  ruint8 addr[16];
  rsize size = 0;

  while (++p < end && (r_ascii_isxdigit (*p) || *p == ':' || *p == '.') && size < sizeof (str) - 1)
    str[size++] = *p;
  str[size] = 0;

  return p < end && *p == ']' && r_socket_address_parse_ipv6 (str, addr) ? size + 2 : 0;
}

/* A host, and maybe a port (RFC 9110 7.2). Anything else in it would become a part of
 * the user, the path or the query of the URI. */
static rboolean
r_http_is_host (const rchar * p, const rchar * end)
{
  rsize size = p < end && *p == '[' ? r_http_host_ipv6_size (p, end) : r_http_host_name_size (p, end);

  if (size == 0)
    return FALSE;
  p += size;

  if (p < end && *p == ':')
    while (++p < end && r_ascii_isdigit (*p));
  return p == end;
}

static RHttpError
r_http_uri_new_take (rchar * escaped, RUri ** uri)
{
  rboolean oom = escaped == NULL;

  *uri = !oom ? r_uri_new_escaped_full (escaped, -1, &oom) : NULL;
  r_free (escaped);
  return *uri != NULL ? R_HTTP_OK : oom ? R_HTTP_OOM : R_HTTP_INVALID_URI;
}

/* The URI that is asked for, from the form of the target (RFC 9112 3.2 and 3.3). */
static RHttpError
r_http_request_create_uri (RHttpMethod method, const RStrChunk * target, rboolean secure,
    const rchar * host, rsize hostsize, RUri ** uri)
{
  const rchar * path = target->str, * end = path + target->size;
  rchar * str, * escaped;

  if (method == R_HTTP_METHOD_CONNECT) {
    host = path;
    hostsize = target->size;
    path = end;
    if (!r_http_is_host (host, end))
      return R_HTTP_INVALID_URI;
  } else if (method == R_HTTP_METHOD_OPTIONS && target->size == 1 && *path == '*') {
    path = end;
  } else if (*path != '/') {
    /* The host in it is the one that counts. */
    if (target->size > 7 && r_strncasecmp (path, "http://", 7) == 0)
      host = path + 7;
    else if (target->size > 8 && r_strncasecmp (path, "https://", 8) == 0)
      host = path + 8;
    else
      return R_HTTP_INVALID_URI;
    for (path = host; path < end && *path != '/' && *path != '?' && *path != '#'; path++);
    if (!r_http_is_host (host, path))
      return R_HTTP_INVALID_URI;
    escaped = r_uri_escape_str (target->str, (rssize) target->size, NULL);
    return r_http_uri_new_take (escaped, uri);
  }

  if ((str = r_strprintf ("%s://%.*s%.*s", secure ? "https" : "http",
          (int) hostsize, host, (int) (end - path), path)) == NULL)
    return R_HTTP_OOM;
  escaped = r_uri_escape_str (str, -1, NULL);
  r_free (str);
  return r_http_uri_new_take (escaped, uri);
}

/* The value of the only Host field. Without one it is empty, which goes for a
 * request of HTTP/1.0. */
static RHttpError
r_http_request_get_host (const rchar * p, rsize size, rboolean required,
    const rchar ** host, rsize * hostsize)
{
  const rchar * end = p + size, * name, * value;
  rsize nsize, vsize;
  rboolean found = FALSE;

  *host = "";
  *hostsize = 0;
  while (r_http_header_next (&p, end, &name, &nsize, &value, &vsize)) {
    if (nsize != 4 || r_strncasecmp (name, "Host", 4) != 0)
      continue;
    if (found || (vsize > 0 && !r_http_is_host (value, value + vsize)))
      return R_HTTP_DECODE_ERROR;
    found = TRUE;
    *host = value;
    *hostsize = vsize;
  }

  return required && *hostsize == 0 ? R_HTTP_MISSING_HOST : R_HTTP_OK;
}

static RHttpError
r_http_request_parse (rconstpointer data, rsize size,
    RHttpMethod * method, RStrChunk * target, const rchar ** host, rsize * hostsize,
    rsize * hdroff, rsize * hdrsize)
{
  const rchar * p = data, * line;
  rsize len;
  rssize idx;
  RHttpError ret;

  if ((idx = r_str_idx_of_str (p, size, "\r\n\r\n", 4)) < 0)
    return R_HTTP_BUF_TOO_SMALL;
  size = (rsize) idx + 4;

  *hdroff = r_http_start_line (p, size, &line, &len);
  *hdrsize = size - *hdroff;
  if ((ret = r_http_request_line_parse (line, line + len, method, target)) == R_HTTP_OK &&
      (ret = r_http_request_fields_check (p + *hdroff, p + size)) == R_HTTP_OK)
    ret = r_http_request_get_host (p + *hdroff, *hdrsize,
        r_strncmp (line + len - 3, "1.0", 3) != 0, host, hostsize);

  return ret;
}

RHttpRequest *
r_http_request_new_from_buffer (RBuffer * buf, RHttpError * err,
    RBuffer ** remainder)
{
  return r_http_request_new_from_connection (buf, FALSE, err, remainder);
}

RHttpRequest *
r_http_request_new_from_connection (RBuffer * buf, rboolean secure,
    RHttpError * err, RBuffer ** remainder)
{
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RHttpRequest * ret = NULL;
  RHttpError res;

  if (remainder != NULL)
    *remainder = NULL;

  if (r_buffer_map (buf, &info, R_MEM_MAP_READ)) {
    RHttpMethod method;
    RStrChunk target;
    rsize hdroff, hdrsize, hostsize;
    const rchar * host;
    RUri * uri;

    if ((res = r_http_request_parse (info.data, info.size,
          &method, &target, &host, &hostsize, &hdroff, &hdrsize)) == R_HTTP_OK) {
      if ((res = r_http_request_create_uri (method, &target, secure, host, hostsize, &uri)) != R_HTTP_OK) {
        /* there is no request without it */
      } else if ((ret = r_mem_new (RHttpRequest)) != NULL) {
        ret->method = method;
        ret->uri = uri;
        if (!r_http_msg_init_from_buffer ((RHttpMsg *)ret, (RDestroyNotify)r_http_request_free,
              buf, hdroff, hdrsize, remainder)) {
          r_http_request_unref (ret);
          ret = NULL;
          res = R_HTTP_OOM;
        }
      } else {
        r_uri_unref (uri);
        res = R_HTTP_OOM;
      }
    } else if (res == R_HTTP_BUF_TOO_SMALL) {
      if (remainder != NULL)
        *remainder = r_buffer_ref (buf);
    }

    r_buffer_unmap (buf, &info);
  } else {
    res = r_http_buffer_map_error (buf);
  }

  if (err != NULL)
    *err = res;
  return ret;
}

RHttpMethod
r_http_request_get_method (const RHttpRequest * req)
{
  return req->method;
}

RUri *
r_http_request_get_uri (RHttpRequest * req)
{
  return r_uri_ref (req->uri);
}

RHttpBodyParseType
r_http_request_get_body_parse_type (RHttpRequest * req)
{
  RHttpBodyParseType ret;
  r_http_request_calc_body_size (req, &ret);
  return ret;
}

rssize
r_http_request_calc_body_size (RHttpRequest * req, RHttpBodyParseType * type)
{
  RHttpFraming framing;
  RHttpBodyParseType pt = R_HTTP_BODY_PARSE_INVALID;
  rssize ret = -1;

  if (r_http_msg_get_framing (&req->msg, &framing)) {
    if (framing.te) {
      if (framing.chunked && !framing.cl && r_http_msg_is_http_1_1 (&req->msg))
        pt = R_HTTP_BODY_PARSE_CHUNKED;
    } else if (!framing.cl) {
      pt = R_HTTP_BODY_PARSE_SIZED;
      ret = 0;
    } else if (framing.size >= 0) {
      pt = R_HTTP_BODY_PARSE_SIZED;
      ret = framing.size;
    }
  }

  if (type != NULL)
    *type = pt;

  return ret;
}


static const rchar *
r_http_status_get_phrase (RHttpStatus status)
{
  ruint i = (ruint)status / 100;
  ruint j = (ruint)status % 100;

  if (R_UNLIKELY (i >= R_N_ELEMENTS (r_http_status_phrase) ||
        r_http_status_phrase[i][j] == NULL))
    i = j = 0;

  return r_http_status_phrase[i][j];
}

static RBuffer *
r_http_create_status_line (RHttpStatus status, const rchar * phrase,
    const rchar * ver)
{
  rchar * line;

  line = r_strprintf ("HTTP/%s %.3d %s\r\n",
      ver != NULL ? ver : "1.1",
      (int)status,
      phrase != NULL ? phrase : r_http_status_get_phrase (status));

  return line != NULL ? r_buffer_new_take (line, r_strlen (line)) : NULL;
}

static void
r_http_response_free (RHttpResponse * r)
{
  r_http_msg_clear ((RHttpMsg *)r);

  if (r->request != NULL)
    r_http_request_unref (r->request);
  r_free (r);
}

RHttpResponse *
r_http_response_new (RHttpRequest * req,
    RHttpStatus status, const rchar * phrase, const rchar * ver,
    RHttpError * err)
{
  RHttpResponse * ret;

  if ((ret = r_mem_new (RHttpResponse)) != NULL) {
    r_http_msg_init ((RHttpMsg *)ret, (RDestroyNotify)r_http_response_free,
        r_http_create_status_line (status, phrase, ver),
        r_http_create_empty_header_buffer (),
        NULL);
    ret->status = status;
    ret->request = req != NULL ? r_http_request_ref (req) : NULL;
    if (R_UNLIKELY (ret->msg.start == NULL || ret->msg.hdr == NULL)) {
      if (err != NULL) *err = R_HTTP_OOM;
      r_http_response_unref (ret);
      ret = NULL;
    }
  } else {
    if (err != NULL) *err = R_HTTP_OOM;
  }

  return ret;
}

/* "HTTP-version SP status-code SP reason-phrase" (RFC 9112 4). Some leave out the
 * last space together with the phrase. */
static RHttpError
r_http_status_line_parse (const rchar * line, rsize len,
    RHttpStatus * status, RStrChunk * phrase)
{
  RHttpError ret;
  rssize idx;
  ruint64 code;

  if ((idx = r_str_idx_of_c (line, (rssize) len, ' ')) < 0)
    return R_HTTP_DECODE_ERROR;
  if ((ret = r_http_version_check (line, (rsize) idx)) != R_HTTP_OK)
    return ret;
  line += idx + 1;
  len -= (rsize) idx + 1;

  if (len < 3 || !r_http_parse_digits (line, 3, 10, &code) ||
      (len > 3 && line[3] != ' '))
    return R_HTTP_DECODE_ERROR;

  *status = (RHttpStatus) code;
  phrase->str = (rchar *) line + MIN (len, 4);
  phrase->size = len - MIN (len, 4);
  return R_HTTP_OK;
}

static RHttpError
r_http_response_parse (rconstpointer data, rsize size,
    RHttpStatus * status, rsize * hdroff, rsize * hdrsize)
{
  const rchar * p = data, * line;
  rsize len;
  rssize idx;
  RStrChunk phrase;
  RHttpError ret;

  if ((idx = r_str_idx_of_str (p, size, "\r\n\r\n", 4)) < 0)
    return R_HTTP_BUF_TOO_SMALL;
  size = (rsize) idx + 4;

  *hdroff = r_http_start_line (p, size, &line, &len);
  *hdrsize = size - *hdroff;

  /* The empty line comes first after a status line that ends in only LF, so the
   * fields that were found aren't. */
  if (*hdrsize > 2 && p[*hdroff] == '\r' && p[*hdroff + 1] == '\n')
    return R_HTTP_DECODE_ERROR;

  if ((ret = r_http_status_line_parse (line, len, status, &phrase)) == R_HTTP_OK &&
      *status < R_HTTP_STATUS_MIN)
    ret = R_HTTP_DECODE_ERROR;
  return ret;
}

RHttpResponse *
r_http_response_new_from_buffer (RHttpRequest * req,
    RBuffer * buf, RHttpError * err, RBuffer ** remainder)
{
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RHttpResponse * ret = NULL;
  RHttpError res;

  if (remainder != NULL)
    *remainder = NULL;

  if (r_buffer_map (buf, &info, R_MEM_MAP_READ)) {
    rsize hdroff, hdrsize;
    RHttpStatus status;

    if ((res = r_http_response_parse (info.data, info.size,
            &status, &hdroff, &hdrsize)) == R_HTTP_OK) {
      if ((ret = r_mem_new (RHttpResponse)) != NULL) {
        ret->status = status;
        ret->request = req != NULL ? r_http_request_ref (req) : NULL;
        if (!r_http_msg_init_from_buffer ((RHttpMsg *)ret, (RDestroyNotify)r_http_response_free,
              buf, hdroff, hdrsize, remainder)) {
          r_http_response_unref (ret);
          ret = NULL;
          res = R_HTTP_OOM;
        }
      } else {
        res = R_HTTP_OOM;
      }
    }

    r_buffer_unmap (buf, &info);
  } else {
    res = r_http_buffer_map_error (buf);
  }

  if (err != NULL)
    *err = res;
  return ret;
}

RHttpStatus
r_http_response_get_status (const RHttpResponse * res)
{
  return res->status;
}

rchar *
r_http_response_get_phrase (const RHttpResponse * res)
{
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  rchar * ret = NULL;

  if (r_buffer_map (res->msg.start, &info, R_MEM_MAP_READ)) {
    const rchar * line;
    rsize len;
    RHttpStatus status;
    RStrChunk phrase;

    if (r_http_start_line ((const rchar *) info.data, info.size, &line, &len) > 0 &&
        r_http_status_line_parse (line, len, &status, &phrase) == R_HTTP_OK)
      ret = r_strndup (phrase.str, phrase.size);

    r_buffer_unmap (res->msg.start, &info);
  }

  return ret;
}

RHttpRequest *
r_http_response_get_request (RHttpResponse * res)
{
  if (res->request != NULL)
    return r_http_request_ref (res->request);

  return NULL;
}

rboolean
r_http_msg_is_keepalive (RHttpMsg * msg)
{
  RHttpFraming framing;

  if (R_UNLIKELY (msg == NULL)) return FALSE;

  /* Somebody on the way may have found another end of such a message. */
  if (!r_http_msg_get_framing (msg, &framing) ||
      (framing.te && (framing.cl || !r_http_msg_is_http_1_1 (msg))))
    return FALSE;

  /* An explicit directive wins; absent that, only HTTP/1.1 persists by default.
   * Connection reuse needs both sides to agree (a response and its originating
   * request), which the caller checks. */
  if (r_http_msg_has_header_of_value (msg, "Connection", -1, "close", -1))
    return FALSE;
  if (r_http_msg_has_header_of_value (msg, "Connection", -1, "keep-alive", -1))
    return TRUE;

  return r_http_msg_is_http_1_1 (msg);
}

RHttpError
r_http_response_set_body_buffer_full (RHttpResponse * res, RBuffer * buf,
    const rchar * contenttype, rssize size, rboolean contentlen)
{
  RHttpError ret;

  if ((ret = r_http_response_set_body_buffer (res, buf)) == R_HTTP_OK) {
    if (size < 0)
      size = r_strlen (contenttype);
    if (contenttype != NULL && size > 0 &&
        !r_http_response_set_header (res, "Content-Type", -1, contenttype, size))
      ret = R_HTTP_OOM;
    if (contentlen) {
      rchar len[24];
      r_sprintf (len, "%"RSIZE_FMT, r_buffer_get_size (buf));
      if (!r_http_response_set_header (res, "Content-Length", -1, len, -1))
        ret = R_HTTP_OOM;
    }
  }

  return ret;
}

RHttpBodyParseType
r_http_response_get_body_parse_type (RHttpResponse * res)
{
  RHttpBodyParseType ret;
  r_http_response_calc_body_size (res, &ret);
  return ret;
}

rssize
r_http_response_calc_body_size (RHttpResponse * res, RHttpBodyParseType * type)
{
  RHttpFraming framing;
  RHttpBodyParseType pt = R_HTTP_BODY_PARSE_INVALID;
  rssize ret = -1;
  RHttpMethod reqmethod = (res->request != NULL) ?
    r_http_request_get_method (res->request) : R_HTTP_METHOD_UNKNOWN;
  RHttpStatus resstatus = r_http_response_get_status (res);

  if (reqmethod == R_HTTP_METHOD_HEAD || (resstatus >= 100 && resstatus < 200) ||
      resstatus == R_HTTP_STATUS_NO_CONTENT || resstatus == R_HTTP_STATUS_NOT_MODIFIED) {
    pt = R_HTTP_BODY_PARSE_SIZED;
    ret = 0;
  } else if (reqmethod == R_HTTP_METHOD_CONNECT && resstatus >= 200 && resstatus < 300) {
    pt = R_HTTP_BODY_PARSE_TUNNEL;
  } else if (r_http_msg_get_framing (&res->msg, &framing)) {
    if (framing.te) {
      pt = framing.chunked ? R_HTTP_BODY_PARSE_CHUNKED : R_HTTP_BODY_PARSE_CLOSE;
    } else if (!framing.cl) {
      pt = R_HTTP_BODY_PARSE_CLOSE;
    } else if (framing.size >= 0) {
      pt = R_HTTP_BODY_PARSE_SIZED;
      ret = framing.size;
    }
  }

  if (type != NULL)
    *type = pt;

  return ret;
}
