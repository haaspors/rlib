/* RLIB - Convenience library for useful things
 * Copyright (C) 2026 Haakon Sporsheim <haakon.sporsheim@gmail.com>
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
#include "../rcrypto-backend-private.h"

#include <rlib/rmem.h>

/* The largest digest block, SHAKE256's 136 byte rate. */
#define R_HMAC_BUILTIN_MAX_BLOCK  136

typedef struct {
  RMsgDigest * inner;
  RMsgDigest * outer;
  rsize blocksize;
  ruint8 keyblock[R_HMAC_BUILTIN_MAX_BLOCK];
} RHmacBuiltin;

static rboolean
r_hmac_builtin_setup (rpointer state, RMsgDigestType type, rconstpointer key,
    rsize keysize)
{
  RHmacBuiltin * s = state;

  if ((s->inner = r_msg_digest_new (type)) == NULL ||
      (s->outer = r_msg_digest_new (type)) == NULL)
    return FALSE;
  s->blocksize = r_msg_digest_blocksize (s->inner);
  if (s->blocksize == 0 || s->blocksize > sizeof (s->keyblock))
    return FALSE;

  /* A key longer than the block is hashed; a shorter one zero-padded. */
  if (keysize > s->blocksize) {
    return r_msg_digest_update (s->inner, key, keysize) &&
      r_msg_digest_get_data (s->inner, s->keyblock, s->blocksize, NULL);
  }
  if (keysize > 0)
    r_memcpy (s->keyblock, key, keysize);
  return TRUE;
}

static rboolean
r_hmac_builtin_init (rpointer state)
{
  RHmacBuiltin * s = state;
  ruint8 block[R_HMAC_BUILTIN_MAX_BLOCK];
  rboolean ok;
  rsize i;

  r_msg_digest_reset (s->inner);
  r_msg_digest_reset (s->outer);

  for (i = 0; i < s->blocksize; i++)
    block[i] = s->keyblock[i] ^ 0x36;
  ok = r_msg_digest_update (s->inner, block, s->blocksize);
  for (i = 0; i < s->blocksize; i++)
    block[i] = s->keyblock[i] ^ 0x5c;
  ok = ok && r_msg_digest_update (s->outer, block, s->blocksize);

  r_memclear_secure (block, sizeof (block));
  return ok;
}

static rboolean
r_hmac_builtin_update (rpointer state, rconstpointer data, rsize size)
{
  return r_msg_digest_update (((RHmacBuiltin *) state)->inner, data, size);
}

static rboolean
r_hmac_builtin_final (rpointer state, ruint8 * out, rsize size)
{
  RHmacBuiltin * s = state;
  rsize n;

  return r_msg_digest_get_data (s->inner, out, size, &n) &&
    r_msg_digest_update (s->outer, out, n) &&
    r_msg_digest_get_data (s->outer, out, size, NULL);
}

static void
r_hmac_builtin_clear (rpointer state)
{
  RHmacBuiltin * s = state;

  r_msg_digest_free (s->inner);
  r_msg_digest_free (s->outer);
}

static const RHmacOps r_hmac_builtin = {
  sizeof (RHmacBuiltin),
  r_hmac_builtin_setup,
  r_hmac_builtin_init,
  r_hmac_builtin_update,
  r_hmac_builtin_final,
  r_hmac_builtin_clear,
};

const RHmacOps *
r_hmac_builtin_ops (void)
{
  return &r_hmac_builtin;
}
