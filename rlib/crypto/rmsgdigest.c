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
#include "rcrypto-backend-private.h"

#include <rlib/rmem.h>
#include <rlib/rstr.h>

typedef struct {
  const rchar * str;
  rsize size;
  rsize blocksize;
} RMsgDigestTypeInfo;

/* Indexed by RMsgDigestType. SHAKE256 is an XOF: the caller picks the output
 * length per squeeze, so it has no fixed size; its block size is the sponge
 * rate (FIPS 202 §6.2). */
static const RMsgDigestTypeInfo g__r_msg_digest_types[R_MSG_DIGEST_TYPE_COUNT] = {
  { "md2",      128 / 8,  16 },
  { "md4",      128 / 8,  512 / 8 },
  { "md5",      128 / 8,  512 / 8 },
  { "sha-1",    160 / 8,  512 / 8 },
  { "sha-224",  224 / 8,  512 / 8 },
  { "sha-256",  256 / 8,  512 / 8 },
  { "sha-384",  384 / 8,  1024 / 8 },
  { "sha-512",  512 / 8,  1024 / 8 },
  { "shake256", 0,        1088 / 8 },
};

#define R_MSG_DIGEST_TYPE_VALID(type) \
  ((type) > R_MSG_DIGEST_TYPE_NONE && (type) < R_MSG_DIGEST_TYPE_COUNT)

struct RMsgDigest {
  RMsgDigestType type;
  rboolean is_final;
  rboolean failed;
  rsize mdsize;
  const RMsgDigestOps * ops;
};

/* Backend state follows the header at an 8-byte boundary, so 64-bit state
 * stays aligned on 32-bit targets whatever the header holds. */
#define R_MSG_DIGEST_HDR_SIZE (((sizeof (RMsgDigest)) + 7) & ~((rsize) 7))
#define R_MSG_DIGEST_STATE(md) ((rpointer)((ruint8 *)(md) + R_MSG_DIGEST_HDR_SIZE))

static const RMsgDigestOps *
r_msg_digest_ops (RMsgDigestType type)
{
#ifdef R_CRYPTO_BACKEND_OPENSSL
  return r_msg_digest_openssl_ops (type);
#else
  return r_msg_digest_builtin_ops (type);
#endif
}

RMsgDigest *
r_msg_digest_new (RMsgDigestType type)
{
  RMsgDigest * ret;
  const RMsgDigestOps * ops;
  rsize mdsize;

  if (!R_MSG_DIGEST_TYPE_VALID (type) || (ops = r_msg_digest_ops (type)) == NULL)
    return NULL;

  mdsize = R_MSG_DIGEST_HDR_SIZE + ops->statesize;
  if ((ret = r_malloc0 (mdsize)) != NULL) {
    ret->type = type;
    ret->is_final = FALSE;
    ret->failed = FALSE;
    ret->mdsize = mdsize;
    ret->ops = ops;

    if ((ops->setup != NULL && !ops->setup (R_MSG_DIGEST_STATE (ret), ops)) ||
        !ops->init (R_MSG_DIGEST_STATE (ret))) {
      r_msg_digest_free (ret);
      ret = NULL;
    }
  }

  return ret;
}

rboolean
r_msg_digest_type_is_available (RMsgDigestType type)
{
  RMsgDigest * md;

  if ((md = r_msg_digest_new (type)) == NULL)
    return FALSE;
  r_msg_digest_free (md);
  return TRUE;
}

RMsgDigest * r_msg_digest_new_md2 (void)      { return r_msg_digest_new (R_MSG_DIGEST_TYPE_MD2); }
RMsgDigest * r_msg_digest_new_md4 (void)      { return r_msg_digest_new (R_MSG_DIGEST_TYPE_MD4); }
RMsgDigest * r_msg_digest_new_md5 (void)      { return r_msg_digest_new (R_MSG_DIGEST_TYPE_MD5); }
RMsgDigest * r_msg_digest_new_sha1 (void)     { return r_msg_digest_new (R_MSG_DIGEST_TYPE_SHA1); }
RMsgDigest * r_msg_digest_new_sha224 (void)   { return r_msg_digest_new (R_MSG_DIGEST_TYPE_SHA224); }
RMsgDigest * r_msg_digest_new_sha256 (void)   { return r_msg_digest_new (R_MSG_DIGEST_TYPE_SHA256); }
RMsgDigest * r_msg_digest_new_sha384 (void)   { return r_msg_digest_new (R_MSG_DIGEST_TYPE_SHA384); }
RMsgDigest * r_msg_digest_new_sha512 (void)   { return r_msg_digest_new (R_MSG_DIGEST_TYPE_SHA512); }
RMsgDigest * r_msg_digest_new_shake256 (void) { return r_msg_digest_new (R_MSG_DIGEST_TYPE_SHAKE256); }

void
r_msg_digest_free (RMsgDigest * md)
{
  if (md != NULL) {
    if (md->ops->clear != NULL)
      md->ops->clear (R_MSG_DIGEST_STATE (md));
    /* For HMAC and the legacy-PEM KDF the state mid-stream is
     * key-dependent, so wipe unconditionally rather than tracking which
     * callers fed secret data. */
    r_memclear_secure (md, md->mdsize);
    r_free (md);
  }
}

rsize
r_msg_digest_type_size (RMsgDigestType type)
{
  return R_MSG_DIGEST_TYPE_VALID (type) ? g__r_msg_digest_types[type].size : 0;
}

rsize
r_msg_digest_type_blocksize (RMsgDigestType type)
{
  return R_MSG_DIGEST_TYPE_VALID (type) ? g__r_msg_digest_types[type].blocksize : 0;
}

const rchar *
r_msg_digest_type_string (RMsgDigestType type)
{
  return R_MSG_DIGEST_TYPE_VALID (type) ? g__r_msg_digest_types[type].str : NULL;
}

RMsgDigestType
r_msg_digest_type_from_str (const rchar * str, rssize size)
{
  RMsgDigestType i;
  if (size < 0) size = r_strlen (str);
  for (i = 0; i < R_MSG_DIGEST_TYPE_COUNT; i++) {
    if (r_strncasecmp (g__r_msg_digest_types[i].str, str, size) == 0)
      return i;
  }

  return R_MSG_DIGEST_TYPE_NONE;
}

rsize
r_msg_digest_size (const RMsgDigest * md)
{
  return r_msg_digest_type_size (md->type);
}

rsize
r_msg_digest_blocksize (const RMsgDigest * md)
{
  return r_msg_digest_type_blocksize (md->type);
}

void
r_msg_digest_reset (RMsgDigest * md)
{
  md->is_final = FALSE;
  /* A backend can fail to restart; refuse further use rather than run
   * on half-initialised state. */
  md->failed = !md->ops->init (R_MSG_DIGEST_STATE (md));
}

rboolean
r_msg_digest_update (RMsgDigest * md, rconstpointer data, rsize size)
{
  if (R_UNLIKELY (data == NULL || md->failed || md->is_final))
    return FALSE;

  return md->ops->update (R_MSG_DIGEST_STATE (md), data, size);
}

rboolean
r_msg_digest_finish (RMsgDigest * md)
{
  if (md->failed)
    return FALSE;

  if (!md->is_final)
    md->is_final = md->ops->final (R_MSG_DIGEST_STATE (md));

  return md->is_final;
}

rboolean
r_msg_digest_squeeze (RMsgDigest * md, ruint8 * data, rsize size)
{
  if (md == NULL || data == NULL || md->ops->squeeze == NULL)
    return FALSE;
  /* First squeeze ratchets through finalise - subsequent squeezes
   * just keep pulling from the sponge. Unlike the fixed-output get
   * path there is no clone, so the caller cannot keep updating
   * (FIPS 202). */
  if (!r_msg_digest_finish (md))
    return FALSE;
  return md->ops->squeeze (R_MSG_DIGEST_STATE (md), data, size);
}

/* dst is mdsize bytes, zeroed. */
static rboolean
r_msg_digest_copy (RMsgDigest * dst, const RMsgDigest * md)
{
  r_memcpy (dst, md, R_MSG_DIGEST_HDR_SIZE);
  if (md->ops->copy != NULL)
    return md->ops->copy (R_MSG_DIGEST_STATE (dst), R_MSG_DIGEST_STATE (md));
  r_memcpy (R_MSG_DIGEST_STATE (dst), R_MSG_DIGEST_STATE (md), md->ops->statesize);
  return TRUE;
}

RMsgDigest *
r_msg_digest_dup (const RMsgDigest * md)
{
  RMsgDigest * ret;

  if ((ret = r_malloc0 (md->mdsize)) != NULL && !r_msg_digest_copy (ret, md)) {
    r_msg_digest_free (ret);
    ret = NULL;
  }
  return ret;
}

rboolean
r_msg_digest_get_data (const RMsgDigest * md, ruint8 * data, rsize size, rsize * out)
{
  /* XOF: no fixed output to read - caller must use the squeeze
   * entry point instead. */
  if (md->ops->get == NULL || md->failed)
    return FALSE;

  if (!md->is_final) {
    RMsgDigest * h = (RMsgDigest *) r_alloca0 (md->mdsize);
    rboolean ret;

    /* Finalise a duplicate so the caller can keep updating md. */
    ret = r_msg_digest_copy (h, md) && r_msg_digest_finish (h) &&
      md->ops->get (R_MSG_DIGEST_STATE (h), data, size, out);

    if (md->ops->clear != NULL)
      md->ops->clear (R_MSG_DIGEST_STATE (h));
    r_memclear_secure (h, md->mdsize);
    return ret;
  }

  return md->ops->get (R_MSG_DIGEST_STATE (md), data, size, out);
}

rchar *
r_msg_digest_get_hex (const RMsgDigest * md)
{
  ruint8 data[128];
  rsize size;

  if (md != NULL && r_msg_digest_get_data (md, data, sizeof (data), &size))
    return r_str_mem_hex (data, size);

  return NULL;
}

rchar *
r_msg_digest_get_hex_full (const RMsgDigest * md,
    const rchar * divider, rsize interval)
{
  ruint8 data[128];
  rsize size;

  if (md != NULL && r_msg_digest_get_data (md, data, sizeof (data), &size))
    return r_str_mem_hex_full (data, size, divider, interval);

  return NULL;
}
