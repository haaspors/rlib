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
#include "../rcrypto-private.h"

#include <rlib/rmem.h>

/* The largest digest block, SHAKE256's 136 byte rate. */
#define R_HMAC_BUILTIN_MAX_BLOCK  136

typedef struct {
  RMsgDigest * inner;
  RMsgDigest * outer;
  RMsgDigestType type;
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
  s->type = type;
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

/* Where the digest's message ends is a secret, so every block it can end in
 * is made and hashed as if it did, and the state after the right one is
 * picked with a mask. */
static rboolean
r_hmac_builtin_tls_cbc (rconstpointer state, const ruint8 * header,
    const ruint8 * data, rsize size, rsize total, ruint8 * out, rsize outsize)
{
  const RHmacBuiltin * s = state;
  const RMsgDigestOps * ops = r_msg_digest_builtin_ops (s->type);
  const rsize blocksize = s->blocksize;
  ruint8 block[128], inner[R_HMAC_MAX_SIZE] = { 0 }, digest[R_HMAC_MAX_SIZE];
  rsize min, max, lensize, i, j, blocks;
  ruint32 end, last, bits;
  ruint shift;
  rpointer md;
  rboolean ok;

  switch (s->type) {
    case R_MSG_DIGEST_TYPE_SHA1:
    case R_MSG_DIGEST_TYPE_SHA224:
    case R_MSG_DIGEST_TYPE_SHA256:
      shift = 6;
      break;
    case R_MSG_DIGEST_TYPE_SHA384:
    case R_MSG_DIGEST_TYPE_SHA512:
      shift = 7;
      break;
    default:
      return FALSE;
  }
  lensize = blocksize / 8;

  /* The most and least there can be of header and data, given 1 to 256 bytes
   * of padding. The whole blocks in the least are hashed as usual. */
  max = R_HMAC_TLS_HDR_SIZE + total - outsize - 1;
  min = R_HMAC_TLS_HDR_SIZE;
  if (max > min + 255)
    min = max - 255;
  min = (min >> shift) << shift;

  md = r_alloca (ops->statesize);
  for (i = 0; i < blocksize; i++)
    block[i] = s->keyblock[i] ^ 0x36;
  ok = ops->init (md) && ops->update (md, block, blocksize);
  if (min > 0) {
    ok = ok && ops->update (md, header, R_HMAC_TLS_HDR_SIZE) &&
      ops->update (md, data, min - R_HMAC_TLS_HDR_SIZE);
  }

  end = (ruint32) (R_HMAC_TLS_HDR_SIZE + size - min);
  last = (end + (ruint32) lensize) >> shift;
  bits = (ruint32) (blocksize + R_HMAC_TLS_HDR_SIZE + size) * 8;
  blocks = ((max - min + lensize) >> shift) + 1;
  for (i = 0; i < blocks; i++) {
    ruint32 is_last = r_ct_u32_eq ((ruint32) i, last);

    for (j = 0; j < blocksize; j++) {
      rsize pos = (i << shift) + j, idx = min + pos;
      ruint32 v = 0;

      if (idx < max)
        v = (idx < R_HMAC_TLS_HDR_SIZE) ? header[idx] : data[idx - R_HMAC_TLS_HDR_SIZE];
      v = (v & r_ct_u32_lt ((ruint32) pos, end)) |
        (0x80 & r_ct_u32_eq ((ruint32) pos, end));
      if (j >= blocksize - sizeof (ruint32))
        v |= (bits >> (8 * (blocksize - 1 - j))) & is_last;
      block[j] = (ruint8) v;
    }
    ok = ok && ops->update (md, block, blocksize) &&
      ops->get (md, digest, sizeof (digest), NULL);
    for (j = 0; j < outsize; j++)
      inner[j] |= (ruint8) (digest[j] & is_last);
  }

  for (i = 0; i < blocksize; i++)
    block[i] = s->keyblock[i] ^ 0x5c;
  ok = ok && ops->init (md) && ops->update (md, block, blocksize) &&
    ops->update (md, inner, outsize) && ops->final (md) &&
    ops->get (md, out, outsize, NULL);

  r_memclear_secure (md, ops->statesize);
  r_memclear_secure (block, sizeof (block));
  r_memclear_secure (inner, sizeof (inner));
  r_memclear_secure (digest, sizeof (digest));
  return ok;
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
  r_hmac_builtin_tls_cbc,
  r_hmac_builtin_clear,
};

const RHmacOps *
r_hmac_builtin_ops (void)
{
  return &r_hmac_builtin;
}
