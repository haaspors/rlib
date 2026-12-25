/* RLIB - Convenience library for useful things
 * Copyright (C) 2015-2016  Haakon Sporsheim <haakon.sporsheim@gmail.com>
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
#include "rlib-private.h"
#include <rlib/rmem.h>
#include <rlib/concurrency/rthreads.h>
#include <string.h>
#if defined (HAVE_WINDOWS_H)
#include <windows.h>
#endif

static const RMemVTable r_memsysvtable  = { malloc, calloc, realloc, free };
static RMemVTable r_memvtable           = { malloc, calloc, realloc, free };
static RTss r_memfailures               = R_TSS_INIT (NULL);

ruint
r_mem_failures (void)
{
  return RPOINTER_TO_UINT (r_tss_get (&r_memfailures));
}

void
r_mem_failed (void)
{
  r_tss_set (&r_memfailures, RUINT_TO_POINTER (r_mem_failures () + 1));
}

static inline rpointer
r_mem_check (rpointer ptr, rsize size)
{
  if (R_UNLIKELY (ptr == NULL && size > 0))
    r_mem_failed ();
  return ptr;
}

void
r_free (rpointer ptr)
{
  r_memvtable.free (ptr);
}

rpointer
r_malloc (rsize size)
{
  return r_mem_check (r_memvtable.malloc (size), size);
}

rpointer
r_malloc0 (rsize size)
{
  return r_mem_check (r_memvtable.calloc (1, size), size);
}

rpointer
r_calloc (rsize count, rsize size)
{
  return r_mem_check (r_memvtable.calloc (count, size), count > 0 ? size : 0);
}

rpointer
r_realloc (rpointer ptr, rsize size)
{
  return r_mem_check (r_memvtable.realloc (ptr, size), size);
}

void
r_mem_get_vtable (RMemVTable * out)
{
  if (R_UNLIKELY (out == NULL)) return;
  *out = r_memvtable;
}

void
r_mem_set_vtable (RMemVTable * vtable)
{
  /* Reject vtables that would set any callback to NULL: every allocation
   * helper in rlib invokes through r_memvtable, so a missing slot would
   * crash on the next allocation rather than at the (recoverable) install
   * call.  A NULL vtable argument leaves the current vtable untouched. */
  if (R_UNLIKELY (vtable == NULL)) return;
  if (R_UNLIKELY (vtable->malloc == NULL || vtable->calloc == NULL ||
        vtable->realloc == NULL || vtable->free == NULL))
    return;
  r_memvtable = *vtable;
}

rboolean
r_mem_using_system_default (void)
{
  return memcmp (&r_memvtable, &r_memsysvtable, sizeof (RMemVTable)) == 0;
}

int
r_memcmp_ct (rconstpointer a, rconstpointer b, rsize size)
{
  const volatile ruint8 * pa = a;
  const volatile ruint8 * pb = b;
  ruint8 diff = 0;
  rsize i;

  /* NULL handling is a separate, public-input check; the timing
   * doesn't depend on a or b's contents. */
  if (R_UNLIKELY (pa == NULL)) return pa != pb;
  if (R_UNLIKELY (pb == NULL)) return pa != pb;

  /* OR every byte XOR into diff; volatile keeps the compiler from
   * spotting that a partial diff already settles the answer and
   * inserting a short-circuit branch. */
  for (i = 0; i < size; i++)
    diff |= pa[i] ^ pb[i];

  return diff;
}

void
r_memclear_secure (rpointer ptr, rsize size)
{
  /* Compiler-resistant zero: a regular memset before a free is
   * provably unobservable from the caller and gets elided by the
   * optimiser. Each platform has a documented escape hatch:
   *
   *   Win32          - SecureZeroMemory (RtlSecureZeroMemory), guaranteed
   *                    not to be optimised away.
   *   glibc 2.25+,   - explicit_bzero. Same contract.
   *   *BSD, musl,
   *   bionic, newer
   *   macOS toolchains
   *
   * On platforms without either we fall back to a volatile pointer
   * loop, which is portable and equally bulletproof - just byte-
   * at-a-time. C11 Annex K's memset_s would be another option but
   * requires __STDC_WANT_LIB_EXT1__ wrangling at TU level and isn't
   * widely shipped on Linux. */
  if (R_UNLIKELY (ptr == NULL || size == 0))
    return;
#if defined (R_OS_WIN32)
  SecureZeroMemory (ptr, size);
#elif defined (HAVE_EXPLICIT_BZERO)
  explicit_bzero (ptr, size);
#else
  {
    /* Word-at-a-time through a volatile pointer, with byte-at-a-time
     * fixups for any leading or trailing fragment that doesn't fall
     * on a word boundary. volatile on the wider type keeps the
     * compiler-barrier guarantee. */
    volatile ruint8 * pb = (volatile ruint8 *) ptr;
    volatile ruintptr * pw;
    rsize i;
    while (size > 0 && (((ruintptr) pb) & (sizeof (ruintptr) - 1)) != 0) {
      *pb++ = 0;
      size--;
    }
    pw = (volatile ruintptr *) pb;
    for (i = size / sizeof (ruintptr); i > 0; i--)
      *pw++ = 0;
    pb = (volatile ruint8 *) pw;
    for (size %= sizeof (ruintptr); size > 0; size--)
      *pb++ = 0;
  }
#endif
}

rpointer
r_memdup (rconstpointer src, rsize size)
{
  rpointer ret;
  if (src != NULL && size > 0) {
    if ((ret = r_malloc (size)) != NULL)
      memcpy (ret, src, size);
  } else {
    ret = NULL;
  }

  return ret;
}

rsize
r_memagg (rpointer dst, rsize size, rsize * out, ...)
{
  rsize ret;
  va_list args;

  va_start (args, out);
  ret = r_memaggv (dst, size, out, args);
  va_end (args);

  return ret;
}

rsize
r_memaggv (rpointer dst, rsize size, rsize * out, va_list args)
{
  rsize ret = 0;
  rconstpointer p;
  ruint8 * ptr = dst;
  rsize c, s = 0;

  while ((p = va_arg (args, rconstpointer)) != NULL &&
      (c = va_arg (args, rsize)) <= size) {
    r_memcpy (&ptr[s], p, c);
    s += c;
    ret++;
  }

  if (out != NULL)
    *out = s;

  return ret;
}

rpointer
r_memdup_agg (rsize * out, ...)
{
  rpointer ret;
  va_list args;

  va_start (args, out);
  ret = r_memdup_aggv (out, args);
  va_end (args);

  return ret;
}

rpointer
r_memdup_aggv (rsize * out, va_list args)
{
  va_list ac;
  rsize size = 0, count = 0;
  rpointer ret;

  va_copy (ac, args);
  while (va_arg (ac, rconstpointer) != NULL) {
    count++;
    size += va_arg (ac, rsize);
  }
  va_end (ac);

  if (R_UNLIKELY (size == 0)) {
    ret = NULL;
  } else if ((ret = r_malloc (size)) != NULL) {
    if (R_UNLIKELY (r_memaggv (ret, size, out, args) != count)) {
      r_free (ret);
      ret = NULL;
    }
  }

  return ret;
}

rpointer
r_mem_scan_byte (rconstpointer mem, rsize size, ruint8 byte)
{
  if (R_LIKELY (mem != NULL)) {
    const ruint8 * ptr = mem, * end;
    for (end = ptr + size; ptr < end; ptr++) {
      if (*ptr == byte)
        return (rpointer)ptr;
    }
  }

  return NULL;
}

rpointer
r_mem_scan_byte_any (rconstpointer mem, rsize size,
    const ruint8 * byte, rsize bytes)
{
  if (R_LIKELY (mem != NULL && byte != NULL && bytes > 0)) {
    const ruint8 * ptr = mem, * end;
    for (end = ptr + size; ptr < end; ptr++) {
      if (r_mem_scan_byte (byte, bytes, *ptr) != NULL)
        return (rpointer)ptr;
    }
  }

  return NULL;
}

rpointer
r_mem_scan_data (rconstpointer mem, rsize size,
    rconstpointer data, rsize datasize)
{
  if (R_LIKELY (mem != NULL && data != NULL && datasize > 0 && datasize <= size)) {
    const ruint8 * ptr = mem, * end = ptr + (size - datasize) + 1;
    ruint8 byte = *(const ruint8 *)data;

    while ((ptr = r_mem_scan_byte (ptr, end - ptr, byte)) != NULL) {
      if (r_memcmp (ptr, data, datasize) == 0)
        return (rpointer)ptr;
      ptr++;
    }
  }

  return NULL;
}

