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

rsize
r_asn1_oid_dot_digits (const rchar * ptr, const rchar * end)
{
  rsize digits;

  for (digits = 0; ptr + digits < end && r_ascii_isdigit (ptr[digits]); digits++);

  /* No spaces or signs, and no zeros in front (RFC 4512 section 1.4) */
  if ((digits > 1 && *ptr == '0') || (ptr + digits < end && ptr[digits] != '.'))
    return 0;
  return digits;
}

ruint32 *
r_asn1_oid_from_dot (const rchar * oid, rssize oidsize, rsize * outlen)
{
  const rchar * ptr, * end;
  ruint32 * ret;
  rsize digits, len = 0;

  if (R_UNLIKELY (oid == NULL))
    return NULL;
  if (oidsize < 0)
    oidsize = r_strlen (oid);

  if ((ret = r_mem_new_n (ruint32, oidsize / 2 + 1)) == NULL)
    return NULL;

  end = oid + oidsize;
  for (ptr = oid; (digits = r_asn1_oid_dot_digits (ptr, end)) > 0; ptr += digits + 1) {
    RStrParse res;

    ret[len++] = r_str_to_uint32_size (ptr, (rssize)digits, NULL, 10, &res);
    /* The first is 0 to 2, and the second is under 40 unless the first is 2 (X.690 8.19.4) */
    if (res != R_STR_PARSE_OK || ret[0] > 2 || (len == 2 && ret[0] < 2 && ret[1] >= 40))
      break;

    if (ptr + digits == end) {
      if (len < 2)
        break;
      if (outlen != NULL)
        *outlen = len;
      return ret;
    }
  }

  r_free (ret);
  return NULL;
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

