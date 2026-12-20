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
#include "rossl-private.h"

#include <rlib/rmem.h>

#include <openssl/err.h>
#include <openssl/evp.h>

typedef struct {
  EVP_MD * md;
  EVP_MD_CTX * ctx;
  unsigned int outsize;
  ruint8 out[EVP_MAX_MD_SIZE];
} ROsslMsgDigest;

static rboolean
r_ossl_md_setup (rpointer state, const RMsgDigestOps * ops)
{
  ROsslMsgDigest * s = state;
  rboolean ok;

  ERR_set_mark ();
  ok = (s->md = EVP_MD_fetch (NULL, (const rchar *) ops->priv, NULL)) != NULL &&
    (s->ctx = EVP_MD_CTX_new ()) != NULL;
  r_ossl_err_discard ();
  return ok;
}

static rboolean
r_ossl_md_init (rpointer state)
{
  ROsslMsgDigest * s = state;

  s->outsize = 0;
  return EVP_DigestInit_ex2 (s->ctx, s->md, NULL) == 1;
}

static rboolean
r_ossl_md_update (rpointer state, rconstpointer data, rsize size)
{
  ROsslMsgDigest * s = state;

  return EVP_DigestUpdate (s->ctx, data, size) == 1;
}

static rboolean
r_ossl_md_final (rpointer state)
{
  ROsslMsgDigest * s = state;

  return EVP_DigestFinal_ex (s->ctx, s->out, &s->outsize) == 1;
}

static rboolean
r_ossl_md_get (rconstpointer state, ruint8 * data, rsize size, rsize * out)
{
  const ROsslMsgDigest * s = state;

  if (R_UNLIKELY (data == NULL || size < s->outsize))
    return FALSE;

  r_memcpy (data, s->out, s->outsize);
  if (out != NULL)
    *out = s->outsize;

  return TRUE;
}

/* EVP_DigestSqueeze finalises on its first call, so the XOF final is a no-op. */
static rboolean
r_ossl_md_xof_final (rpointer state)
{
  (void) state;
  return TRUE;
}

static rboolean
r_ossl_md_squeeze (rpointer state, ruint8 * data, rsize size)
{
  ROsslMsgDigest * s = state;

  return EVP_DigestSqueeze (s->ctx, data, size) == 1;
}

static rboolean
r_ossl_md_copy (rpointer dst, rconstpointer src)
{
  ROsslMsgDigest * d = dst;
  const ROsslMsgDigest * s = src;

  if (EVP_MD_up_ref (s->md) != 1)
    return FALSE;
  d->md = s->md;

  if ((d->ctx = EVP_MD_CTX_new ()) == NULL ||
      EVP_MD_CTX_copy_ex (d->ctx, s->ctx) != 1)
    return FALSE;

  d->outsize = s->outsize;
  r_memcpy (d->out, s->out, sizeof (d->out));
  return TRUE;
}

static void
r_ossl_md_clear (rpointer state)
{
  ROsslMsgDigest * s = state;

  EVP_MD_CTX_free (s->ctx);
  EVP_MD_free (s->md);
  s->ctx = NULL;
  s->md = NULL;
}

#define R_OSSL_MD_OPS(var, name) \
  static const RMsgDigestOps var = { sizeof (ROsslMsgDigest), name, \
    r_ossl_md_setup, r_ossl_md_init, r_ossl_md_update, r_ossl_md_final, \
    r_ossl_md_get, NULL, r_ossl_md_copy, r_ossl_md_clear }
#define R_OSSL_XOF_OPS(var, name) \
  static const RMsgDigestOps var = { sizeof (ROsslMsgDigest), name, \
    r_ossl_md_setup, r_ossl_md_init, r_ossl_md_update, r_ossl_md_xof_final, \
    NULL, r_ossl_md_squeeze, r_ossl_md_copy, r_ossl_md_clear }

R_OSSL_MD_OPS (r_ossl_md5_ops, "MD5");
R_OSSL_MD_OPS (r_ossl_sha1_ops, "SHA1");
R_OSSL_MD_OPS (r_ossl_sha224_ops, "SHA224");
R_OSSL_MD_OPS (r_ossl_sha256_ops, "SHA256");
R_OSSL_MD_OPS (r_ossl_sha384_ops, "SHA384");
R_OSSL_MD_OPS (r_ossl_sha512_ops, "SHA512");
R_OSSL_XOF_OPS (r_ossl_shake256_ops, "SHAKE256");

const RMsgDigestOps *
r_msg_digest_openssl_ops (RMsgDigestType type)
{
  switch (type) {
    case R_MSG_DIGEST_TYPE_MD5:       return &r_ossl_md5_ops;
    case R_MSG_DIGEST_TYPE_SHA1:      return &r_ossl_sha1_ops;
    case R_MSG_DIGEST_TYPE_SHA224:    return &r_ossl_sha224_ops;
    case R_MSG_DIGEST_TYPE_SHA256:    return &r_ossl_sha256_ops;
    case R_MSG_DIGEST_TYPE_SHA384:    return &r_ossl_sha384_ops;
    case R_MSG_DIGEST_TYPE_SHA512:    return &r_ossl_sha512_ops;
    case R_MSG_DIGEST_TYPE_SHAKE256:  return &r_ossl_shake256_ops;
    default:                          return NULL;
  }
}
