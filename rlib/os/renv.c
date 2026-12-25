/* RLIB - Convenience library for useful things
 * Copyright (C) 2015  Haakon Sporsheim <haakon.sporsheim@gmail.com>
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
#include <rlib/os/renv.h>

#include <rlib/rmem.h>
#include <stdlib.h>

#if defined (R_OS_WIN32)
#include <rlib/charset/runicode.h>
#include <rlib/concurrency/rthreads.h>
#include <rlib/data/rhashfuncs.h>
#include <rlib/data/rhashtable.h>
#include <rlib/rstr.h>
#endif
#if defined (HAVE_WINDOWS_H)
#include <windows.h>
#endif

#if defined (R_OS_WIN32)
/* r_getenv must hand back a pointer with getenv lifetime: owned by the
 * environment, stable for the process, and -- crucially -- not invalidated by
 * a lookup of a *different* variable, because callers cache it (r_fs_get_tmp_dir
 * stashes r_getenv ("TEMP") for the process lifetime). The Win32 value is UTF-16
 * and must be converted to UTF-8, so cache the conversion process-globally keyed
 * by name: a name maps to its latest UTF-8 value, and that pointer stays valid
 * until the variable's value actually changes (mirroring getenv, which is only
 * allowed to overwrite on a re-query of the same name). */
typedef struct {
  RMutex mutex;
  RHashTable * values;
} RGetenvCache;

static raptr g__r_getenv_cache;

static void
r_getenv_cache_free (RGetenvCache * cache)
{
  if (cache->values != NULL)
    r_hash_table_unref (cache->values);
  r_mutex_clear (&cache->mutex);
  r_free (cache);
}

/* Not once for all, as there may be memory for it the next time. */
static RGetenvCache *
r_getenv_get_cache (void)
{
  RGetenvCache * cache;
  rpointer old = NULL;

  if ((cache = r_atomic_ptr_load (&g__r_getenv_cache)) != NULL)
    return cache;
  if ((cache = r_mem_new0 (RGetenvCache)) == NULL)
    return NULL;
  if (R_UNLIKELY (!r_mutex_init (&cache->mutex) ||
        (cache->values = r_hash_table_new_full (r_str_hash, r_str_equal, r_free, r_free)) == NULL)) {
    r_getenv_cache_free (cache);
    return NULL;
  }
  if (!r_atomic_ptr_cmp_xchg_strong (&g__r_getenv_cache, &old, cache)) {
    r_getenv_cache_free (cache);
    cache = old;
  }

  return cache;
}
#endif

const rchar *
r_getenv (const rchar * key)
{
  if (R_UNLIKELY (key == NULL)) return NULL;

#if defined (R_OS_WIN32)
  {
    RGetenvCache * cache;
    runichar2 * wkey, * wval;
    rchar * val;
    const rchar * ret;
    DWORD need, got;

    if ((wkey = r_utf8_to_utf16_dup (key, -1, NULL, NULL, NULL)) == NULL)
      return NULL;

    /* Size the value (code units incl. NUL); 0 means unset. */
    if ((need = GetEnvironmentVariableW (wkey, NULL, 0)) == 0) {
      r_free (wkey);
      return NULL;
    }

    if (R_UNLIKELY ((wval = r_mem_new_n (runichar2, need)) == NULL)) {
      r_free (wkey);
      return NULL;
    }
    got = GetEnvironmentVariableW (wkey, wval, need);
    r_free (wkey);
    /* got == 0: removed under us; got >= need: grew under us. */
    if (got == 0 || got >= need) {
      r_free (wval);
      return NULL;
    }

    val = r_utf16_to_utf8_dup (wval, got, NULL, NULL, NULL);
    r_free (wval);
    if (R_UNLIKELY (val == NULL))
      return NULL;

    if (R_UNLIKELY ((cache = r_getenv_get_cache ()) == NULL)) {
      r_free (val);
      return NULL;
    }
    r_mutex_lock (&cache->mutex);
    ret = r_hash_table_lookup (cache->values, key);
    if (ret != NULL && r_str_equals (ret, val)) {
      r_free (val);          /* unchanged: keep the already-cached pointer */
    } else {
      rchar * name;

      if ((name = r_strdup (key)) != NULL &&
          r_hash_table_insert (cache->values, name, val) == R_HASH_TABLE_OK) {
        ret = val;
      } else {
        r_free (name);
        r_free (val);
        ret = NULL;
      }
    }
    r_mutex_unlock (&cache->mutex);
    return ret;
  }
#else
  return getenv (key);
#endif
}

rboolean
r_setenv (const rchar * key, const rchar * val, rboolean always)
{
  if (R_UNLIKELY (key == NULL || val == NULL)) return FALSE;

#if defined (R_OS_WIN32)
  {
    runichar2 * wkey, * wval;
    rboolean ret;

    if ((wkey = r_utf8_to_utf16_dup (key, -1, NULL, NULL, NULL)) == NULL)
      return FALSE;

    /* always == FALSE: keep an existing value but still report success. */
    if (!always && GetEnvironmentVariableW (wkey, NULL, 0) != 0) {
      r_free (wkey);
      return TRUE;
    }

    if ((wval = r_utf8_to_utf16_dup (val, -1, NULL, NULL, NULL)) == NULL) {
      r_free (wkey);
      return FALSE;
    }

    ret = SetEnvironmentVariableW (wkey, wval) != 0;
    r_free (wval);
    r_free (wkey);
    return ret;
  }
#else
  return setenv (key, val, always) == 0;
#endif
}

rboolean
r_unsetenv (const rchar * key)
{
  if (R_UNLIKELY (key == NULL)) return FALSE;

#if defined (R_OS_WIN32)
  {
    runichar2 * wkey;
    rboolean ret;

    if ((wkey = r_utf8_to_utf16_dup (key, -1, NULL, NULL, NULL)) == NULL)
      return FALSE;

    ret = SetEnvironmentVariableW (wkey, NULL) != 0;
    r_free (wkey);
    return ret;
  }
#else
  return unsetenv (key) == 0;
#endif
}
