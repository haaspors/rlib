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
#include <rlib/format/roid.h>

#include <rlib/charset/rascii.h>

#include <rlib/rmem.h>
#include <rlib/rstr.h>

rchar *
r_asn1_oid_to_dot (const ruint32 * oid, rsize oidlen)
{
  rchar * ret;

  if (R_UNLIKELY (oid == NULL || oidlen == 0))
    return NULL;

  /* Each ruint32 component renders to at most 10 decimal digits; allow a
   * '.' separator between components and the NUL terminator. */
  if ((ret = r_malloc (oidlen * 11 + 1)) != NULL) {
    rchar * ptr;
    rsize i;

    ptr = ret + r_sprintf (ret, "%u", oid[0]);
    for (i = 1; i < oidlen; i++)
      ptr += r_sprintf (ptr, ".%u", oid[i]);
  } else {
    ret = NULL;
  }

  return ret;
}

ruint32 *
r_asn1_oid_from_dot (const rchar * oid, rssize oidsize, rsize * outlen)
{
  const rchar * ptr, * end;
  rchar * buf;
  ruint32 * ret = NULL;
  rsize len = 0;

  if (R_UNLIKELY (oid == NULL || (oidsize >= 0 && oidsize <= 2)))
    return NULL;

  if (oidsize < 0)
    oidsize = r_strlen (oid);

  /* Parse on a NUL-terminated copy: r_str_to_uint32 scans digits
   * until it hits a non-digit or NUL and would otherwise read past
   * oidsize when the caller passes a non-NUL-terminated buffer. */
  if (R_UNLIKELY ((buf = r_strndup (oid, oidsize)) == NULL))
    return NULL;

  if ((ret = r_mem_new_n (ruint32, (oidsize + 1) / 2)) != NULL) {
    for (ptr = buf; ptr < buf+oidsize && *ptr; ptr = end+1) {
      RStrParse res;
      ret[len++] = r_str_to_uint32 (ptr, &end, 10, &res);

      if (res == R_STR_PARSE_OK && end <= buf+oidsize) {
        while (end < buf+oidsize && r_ascii_isspace (*end))
          end++;
        if (end == buf+oidsize)
          break;
        if (*end == '.' && end+1 < buf+oidsize)
          continue;
      }

      r_free (ret);
      ret = NULL;
      break;
    }

    if (ret != NULL) {
      if (R_UNLIKELY (len < 2)) {
        r_free (ret);
        ret = NULL;
      } else if (outlen != NULL) {
        *outlen = len;
      }
    }
  }

  r_free (buf);
  return ret;
}

rboolean
r_asn1_oid_is_dot (const ruint32 * oid, rsize oidlen,
    const rchar * dot, rssize dotsize)
{
  rboolean ret;
  rchar * oiddot;

  if (dotsize < 0)
    dotsize = r_strlen (dot);
  if (R_UNLIKELY (dot == NULL || dotsize == 0))
    return FALSE;

  if ((oiddot = r_asn1_oid_to_dot (oid, oidlen)) != NULL) {
    ret = r_strlen (oiddot) == (rsize)dotsize && r_strncmp (oiddot, dot, dotsize) == 0;
    r_free (oiddot);
  } else {
    ret = FALSE;
  }

  return ret;
}

rboolean
r_asn1_oid_has_dot_prefix (const ruint32 * oid, rsize oidlen,
    const rchar * dot, rssize dotsize)
{
  rboolean ret;
  rchar * oiddot;

  if (dotsize < 0)
    dotsize = r_strlen (dot);
  if (R_UNLIKELY (dot == NULL || dotsize == 0))
    return FALSE;

  if ((oiddot = r_asn1_oid_to_dot (oid, oidlen)) != NULL) {
    const rsize len = r_strlen (oiddot);

    /* 1.2.84 isn't a prefix of 1.2.840 */
    ret = len >= (rsize)dotsize && r_strncmp (oiddot, dot, dotsize) == 0 &&
        (len == (rsize)dotsize || oiddot[dotsize] == '.');
    r_free (oiddot);
  } else {
    ret = FALSE;
  }

  return ret;
}

