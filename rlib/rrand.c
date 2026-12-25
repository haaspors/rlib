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
#include "rprng-private.h"

#include <rlib/rbase64.h>
#include <rlib/rmem.h>
#include <rlib/rtime.h>

#include <stdlib.h>

#if defined (HAVE_GETRANDOM) || defined (HAVE_GETENTROPY)
#include <sys/random.h>
#include <errno.h>
#elif defined (HAVE_WINDOWS_H)
#include <windows.h>
#include <wincrypt.h>
#elif defined (R_OS_UNIX)
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#endif

/* Read exactly @size bytes from the OS entropy source into @buf.
 * Returns TRUE only on a full read; makes no fallback - callers that
 * need a guaranteed value (the statistical seed helpers) layer their
 * own fallback on top.
 *
 * Prefers the kernel syscalls (getrandom / getentropy) over opening
 * /dev/urandom: they need no file descriptor and, unlike /dev/urandom,
 * block until the entropy pool is first seeded rather than returning
 * possibly-unseeded bytes early in boot. */
static rboolean
r_rand_entropy_read (ruint8 * buf, rsize size)
{
#if defined (HAVE_GETRANDOM)
  rsize total = 0;

  while (total < size) {
    rssize res = getrandom (buf + total, size - total, 0);
    if (res < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (res == 0) break;
    total += (rsize)res;
  }

  return total == size;
#elif defined (HAVE_GETENTROPY)
  rsize total = 0;

  /* getentropy caps each call at 256 bytes and is all-or-nothing. */
  while (total < size) {
    rsize chunk = size - total < 256 ? size - total : 256;
    if (getentropy (buf + total, chunk) != 0) {
      if (errno == EINTR) continue;
      return FALSE;
    }
    total += chunk;
  }

  return TRUE;
#elif defined (R_OS_WIN32)
  HCRYPTPROV hCryptProv = (HCRYPTPROV)NULL;

  /* CRYPT_VERIFYCONTEXT: we only need CryptGenRandom, not a key
   * container - without it acquisition fails for accounts that have no
   * default keyset (e.g. service accounts with no user profile). */
  if (CryptAcquireContext (&hCryptProv, NULL, NULL, PROV_RSA_FULL,
        CRYPT_VERIFYCONTEXT)) {
    rsize total = 0;
    BOOL res = TRUE;

    /* Chunk so a >4 GiB request can't be truncated by the DWORD count. */
    while (res && total < size) {
      DWORD chunk = size - total > MAXDWORD ? MAXDWORD : (DWORD)(size - total);
      res = CryptGenRandom (hCryptProv, chunk, (BYTE *)buf + total);
      total += chunk;
    }
    CryptReleaseContext (hCryptProv, 0);
    return (res && total == size) ? TRUE : FALSE;
  }
#elif defined (R_OS_UNIX)
  int fd;

  /* Not with an RFile: there would be no entropy when there is no memory for one. */
  if ((fd = open ("/dev/urandom", O_RDONLY | O_CLOEXEC)) >= 0) {
    rsize total = 0;

    while (total < size) {
      rssize res = read (fd, buf + total, size - total);
      if (res < 0 && errno == EINTR) continue;
      if (res <= 0) break;
      total += (rsize)res;
    }
    close (fd);

    return total == size;
  }
#else
  (void) buf;
  (void) size;
#endif

  return FALSE;
}

rboolean
r_rand_entropy_fill (ruint8 * buf, rsize size)
{
  if (R_UNLIKELY (buf == NULL)) return FALSE;
  if (R_UNLIKELY (size == 0)) return FALSE;

  return r_rand_entropy_read (buf, size);
}

ruint64
r_rand_entropy_u64 (void)
{
  ruint64 ret;

  if (r_rand_entropy_read ((ruint8 *)&ret, sizeof (ret)))
    return ret;

  return r_time_get_ts_monotonic ();
}

ruint32
r_rand_entropy_u32 (void)
{
  ruint32 ret;

  if (r_rand_entropy_read ((ruint8 *)&ret, sizeof (ret)))
    return ret;

  return (ruint32)(r_time_get_ts_monotonic () & RUINT32_MAX);
}

RPrng *
r_prng_new (RPrngGetFunc func, rsize size)
{
  RPrng * ret;

  if ((ret = r_malloc (sizeof (RPrng) + size)) != NULL) {
    r_ref_init (ret, r_free);
    ret->get = func;
  }

  return ret;
}

typedef struct {
  RPrngFunc func;
  rpointer user;
  RDestroyNotify notify;
} RPrngCustomState;

static rboolean
r_prng_custom_get (RPrng * prng, ruint64 * out)
{
  RPrngCustomState * st = (RPrngCustomState *) prng->data;

  return st->func (out, st->user);
}

static void
r_prng_custom_free (rpointer data)
{
  RPrng * prng = data;
  RPrngCustomState * st = (RPrngCustomState *) prng->data;

  if (st->notify != NULL)
    st->notify (st->user);
  r_free (prng);
}

RPrng *
r_prng_new_custom (RPrngFunc func, rpointer user, RDestroyNotify notify)
{
  RPrng * ret;

  if (R_UNLIKELY (func == NULL)) return NULL;

  if ((ret = r_prng_new (r_prng_custom_get, sizeof (RPrngCustomState))) != NULL) {
    RPrngCustomState * st = (RPrngCustomState *) ret->data;

    st->func = func;
    st->user = user;
    st->notify = notify;
    r_ref_init (ret, r_prng_custom_free);
  }

  return ret;
}

ruint64
r_prng_get_u64 (RPrng * prng)
{
  ruint64 ret;

  /* Any value returned here would pass for a random one. */
  if (R_UNLIKELY (!prng->get (prng, &ret)))
    abort ();

  return ret;
}

rboolean
r_prng_fill (RPrng * prng, ruint8 * buf, rsize size)
{
  static const rsize inc = sizeof (ruint64);
  ruint64 v;

  if (R_UNLIKELY (prng == NULL)) return FALSE;
  if (R_UNLIKELY (buf == NULL)) return FALSE;
  if (R_UNLIKELY (size == 0)) return FALSE;

  for (; size >= inc; buf += inc, size -= inc) {
    if (R_UNLIKELY (!prng->get (prng, &v)))
      return FALSE;
    r_memcpy (buf, &v, sizeof (v));
  }
  if (size > 0) {
    if (R_UNLIKELY (!prng->get (prng, &v)))
      return FALSE;
    r_memcpy (buf, &v, size);
  }

  return TRUE;
}

rboolean
r_prng_fill_nonzero (RPrng * prng, ruint8 * buf, rsize size)
{
  rsize i;

  if (!r_prng_fill (prng, buf, size))
    return FALSE;

  for (i = 0; i < size; i++) {
    while (R_UNLIKELY (buf[i] == 0)) {
      ruint64 v;
      if (R_UNLIKELY (!prng->get (prng, &v)))
        return FALSE;
      buf[i] = (ruint8)v;
    }
  }

  return TRUE;
}

rboolean
r_prng_fill_base64 (RPrng * prng, rchar * buf, rsize size)
{
  ruint64 scratch[3];

  if (R_UNLIKELY (prng == NULL)) return FALSE;
  if (R_UNLIKELY (buf == NULL)) return FALSE;
  if (R_UNLIKELY (size == 0)) return FALSE;

  while (size >= sizeof (ruint64) * 4) {
    if (R_UNLIKELY (!r_prng_fill (prng, (ruint8 *)scratch, sizeof (scratch))))
      return FALSE;

    if (r_base64_encode (buf, size, scratch, sizeof (scratch)) != sizeof (ruint64) * 4)
      return FALSE;

    buf += sizeof (ruint64) * 4;
    size -= sizeof (ruint64) * 4;
  }

  if (size > 0) {
    rchar tmp[sizeof (ruint64) * 4];

    if (R_UNLIKELY (!r_prng_fill (prng, (ruint8 *)scratch, sizeof (scratch))))
      return FALSE;

    if (r_base64_encode (tmp, sizeof (tmp), scratch, sizeof (scratch)) != sizeof (tmp))
      return FALSE;
    r_memcpy (buf, tmp, size);
  }

  return TRUE;
}
