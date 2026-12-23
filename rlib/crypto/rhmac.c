/* RLIB - Convenience library for useful things
 * Copyright (C) 2015-2017 Haakon Sporsheim <haakon.sporsheim@gmail.com>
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
#include <rlib/crypto/rhmac.h>

#include "rcrypto-backend-private.h"
#include "rcrypto-private.h"

#include <rlib/rmem.h>
#include <rlib/rstr.h>

/* The backend state follows the header, 16-byte aligned. A finished MAC
 * is kept so it can be read more than once. */
struct RHmac {
  const RHmacOps * ops;
  rsize size;
  rsize allocsize;
  rboolean failed;
  rboolean final;
  ruint8 mac[R_HMAC_MAX_SIZE];
};

#define R_HMAC_HDR_SIZE   ((sizeof (RHmac) + 15) & ~(rsize) 15)
#define R_HMAC_STATE(h)   ((rpointer) ((ruint8 *) (h) + R_HMAC_HDR_SIZE))

static const RHmacOps *
r_hmac_ops (void)
{
#ifdef R_CRYPTO_BACKEND_OPENSSL
  return r_hmac_openssl_ops ();
#else
  return r_hmac_builtin_ops ();
#endif
}

RHmac *
r_hmac_new (RMsgDigestType type, rconstpointer key, rsize keysize)
{
  const RHmacOps * ops = r_hmac_ops ();
  RHmac * hmac;
  rsize size, allocsize;

  if (R_UNLIKELY (key == NULL && keysize > 0))
    return NULL;
  if ((size = r_msg_digest_type_size (type)) == 0 || size > R_HMAC_MAX_SIZE)
    return NULL;

  allocsize = R_HMAC_HDR_SIZE + ops->statesize;
  if ((hmac = r_malloc0 (allocsize)) != NULL) {
    hmac->ops = ops;
    hmac->size = size;
    hmac->allocsize = allocsize;
    if (!ops->setup (R_HMAC_STATE (hmac), type, key, keysize) ||
        !ops->init (R_HMAC_STATE (hmac))) {
      r_hmac_free (hmac);
      return NULL;
    }
  }

  return hmac;
}

void
r_hmac_free (RHmac * hmac)
{
  if (hmac != NULL) {
    hmac->ops->clear (R_HMAC_STATE (hmac));
    r_memclear_secure (hmac, hmac->allocsize);
    r_free (hmac);
  }
}

rsize
r_hmac_size (const RHmac * hmac)
{
  if (R_UNLIKELY (hmac == NULL)) return 0;
  return hmac->size;
}

void
r_hmac_reset (RHmac * hmac)
{
  if (R_UNLIKELY (hmac == NULL)) return;
  r_memclear_secure (hmac->mac, sizeof (hmac->mac));
  hmac->final = FALSE;
  hmac->failed = !hmac->ops->init (R_HMAC_STATE (hmac));
}

rboolean
r_hmac_update (RHmac * hmac, rconstpointer data, rsize size)
{
  if (R_UNLIKELY (hmac == NULL || hmac->failed || hmac->final))
    return FALSE;
  if (R_UNLIKELY (data == NULL && size > 0))
    return FALSE;
  if (size == 0)
    return TRUE;
  return hmac->ops->update (R_HMAC_STATE (hmac), data, size);
}

rboolean
r_hmac_get_data (RHmac * hmac, ruint8 * data, rsize size, rsize * out)
{
  if (R_UNLIKELY (hmac == NULL || data == NULL || hmac->failed))
    return FALSE;
  if (R_UNLIKELY (size < hmac->size))
    return FALSE;

  if (!hmac->final) {
    if (!hmac->ops->final (R_HMAC_STATE (hmac), hmac->mac, hmac->size)) {
      hmac->failed = TRUE;
      return FALSE;
    }
    hmac->final = TRUE;
  }

  r_memcpy (data, hmac->mac, hmac->size);
  if (out != NULL)
    *out = hmac->size;
  return TRUE;
}

rchar *
r_hmac_get_hex (RHmac * hmac)
{
  ruint8 * data;
  rsize size;

  if (hmac != NULL && (size = hmac->size) > 0 &&
      (data = r_alloca (size)) != NULL && r_hmac_get_data (hmac, data, size, NULL))
    return r_str_mem_hex (data, size);

  return NULL;
}

rboolean
r_hmac_verify (RHmac * hmac, rconstpointer expected_tag, rsize tag_size)
{
  ruint8 * computed;
  rsize hmac_size, got_size;
  rboolean ok;

  if (R_UNLIKELY (hmac == NULL || expected_tag == NULL)) return FALSE;
  if (R_UNLIKELY ((hmac_size = hmac->size) == 0)) return FALSE;
  /* Refuse over-long tags: tag_size > hmac_size would compare past
   * the HMAC output. tag_size == 0 is degenerate-true but cheap to
   * allow - r_memcmp_ct returns 0 there. */
  if (R_UNLIKELY (tag_size > hmac_size)) return FALSE;

  computed = r_alloca (hmac_size);
  if (R_UNLIKELY (!r_hmac_get_data (hmac, computed, hmac_size, &got_size) ||
        got_size < tag_size)) {
    r_memclear_secure (computed, hmac_size);
    return FALSE;
  }

  ok = r_memcmp_ct (computed, expected_tag, tag_size) == 0;
  /* computed is a finalised MAC tag; wipe before the stack frame
   * is popped so the bytes don't linger. */
  r_memclear_secure (computed, hmac_size);
  return ok;
}

rboolean
r_hmac_tls_cbc (RHmac * hmac, const ruint8 * header, const ruint8 * data,
    rsize size, rsize total, ruint8 * out)
{
  if (R_UNLIKELY (total <= hmac->size))
    return FALSE;
  return hmac->ops->tls_cbc (R_HMAC_STATE (hmac), header, data, size, total,
      out, hmac->size);
}
