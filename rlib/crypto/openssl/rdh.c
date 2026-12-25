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

#include <openssl/core_names.h>
#include <openssl/dh.h>
#include <openssl/evp.h>

typedef struct {
  const rmpint * p;
  const rmpint * g;
  EVP_PKEY * pkey;
} ROsslDh;

static rboolean
r_ossl_dh_available (void)
{
  return r_ossl_keyexch_available ("DH", "DH");
}

/* Generation and derivation fail for any other p. */
static rboolean
r_ossl_dh_takes_modulus (const rmpint * p)
{
  ruint bits = r_mpint_bits_used (p);

  return bits >= 512 && bits <= OPENSSL_DH_MAX_MODULUS_BITS && r_mpint_isodd (p);
}

/* Either y or x may be NULL. */
static EVP_PKEY *
r_ossl_dh_pkey (const rmpint * p, const rmpint * g, const rmpint * y,
    const rmpint * x)
{
  const rchar * names[4] = { OSSL_PKEY_PARAM_FFC_P, OSSL_PKEY_PARAM_FFC_G };
  const rmpint * values[4] = { p, g };
  rsize count = 2, secret_from;

  if (y != NULL) {
    names[count] = OSSL_PKEY_PARAM_PUB_KEY;
    values[count++] = y;
  }
  secret_from = count;
  if (x != NULL) {
    names[count] = OSSL_PKEY_PARAM_PRIV_KEY;
    values[count++] = x;
  }

  return r_ossl_pkey_from_mpints ("DH",
      x != NULL ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY,
      names, values, count, secret_from);
}

static rboolean
r_ossl_dh_setup (rpointer state, const RDhKeyParams * params)
{
  ROsslDh * s = state;

  if (!r_ossl_dh_takes_modulus (params->p))
    return FALSE;
  s->p = params->p;
  s->g = params->g;
  return (s->pkey = r_ossl_dh_pkey (params->p, params->g, params->y, params->x)) != NULL;
}

static void
r_ossl_dh_clear (rpointer state)
{
  ROsslDh * s = state;

  EVP_PKEY_free (s->pkey);
}

static RCryptoResult
r_ossl_dh_derive (rconstpointer state, const rmpint * peer_y, ruint8 * out,
    rsize size)
{
  const ROsslDh * s = state;
  EVP_PKEY_CTX * ctx = NULL;
  EVP_PKEY * peer;
  rsize len = size;
  RCryptoResult ret;

  if ((peer = r_ossl_dh_pkey (s->p, s->g, peer_y, NULL)) == NULL)
    return R_CRYPTO_ERROR;

  ERR_set_mark ();
  if ((ctx = EVP_PKEY_CTX_new_from_pkey (NULL, s->pkey, NULL)) == NULL) {
    ret = R_CRYPTO_ERROR;
  } else if (EVP_PKEY_derive_init (ctx) != 1 ||
      EVP_PKEY_CTX_set_dh_pad (ctx, 1) != 1) {
    ret = R_CRYPTO_NOT_AVAILABLE;
  } else if (EVP_PKEY_derive_set_peer (ctx, peer) == 1 &&
      EVP_PKEY_derive (ctx, out, &len) == 1 && len == size) {
    ret = R_CRYPTO_OK;
  } else {
    /* The peer value or the shared secret is degenerate. */
    ret = R_CRYPTO_INVAL;
  }

  ret = r_ossl_err_result (ret);
  EVP_PKEY_CTX_free (ctx);
  EVP_PKEY_free (peer);
  return ret;
}

/* A provider has no operation for this, but y = g^x mod p is also what x
 * derives with a peer whose public value is g. */
static rboolean
r_ossl_dh_public_from_private (const rmpint * p, const rmpint * g,
    const rmpint * x, rmpint * y)
{
  ROsslDh s = { p, g, NULL };
  rsize size = (r_mpint_bits_used (p) + 7) / 8;
  ruint8 * buf;
  rboolean ok;

  if (!r_ossl_dh_takes_modulus (p))
    return FALSE;

  buf = r_alloca (size);
  if ((ok = (s.pkey = r_ossl_dh_pkey (p, g, NULL, x)) != NULL &&
        r_ossl_dh_derive (&s, g, buf, size) == R_CRYPTO_OK)) {
    r_mpint_set_binary (y, buf, size);
    ok = !r_mpint_isoom (y);
  }
  EVP_PKEY_free (s.pkey);
  return ok;
}

/* OpenSSL recognises a named group from (p, g) and then draws a short x
 * below 2^(twice the group's security strength), which is no shorter than
 * the ebits rlib asks for, and refuses a shorter length. A full-width x
 * has to be asked for. */
static rboolean
r_ossl_dh_keygen (const rmpint * p, const rmpint * g, rboolean full,
    rmpint * x, rmpint * y)
{
  static const rchar * const names[] = { OSSL_PKEY_PARAM_FFC_P, OSSL_PKEY_PARAM_FFC_G };
  const rmpint * values[] = { p, g };
  EVP_PKEY * params, * pkey = NULL;
  EVP_PKEY_CTX * ctx = NULL;
  OSSL_PARAM len[2];
  int privlen = (int) r_mpint_bits_used (p) - 1;
  rboolean ok;

  len[0] = OSSL_PARAM_construct_int (OSSL_PKEY_PARAM_DH_PRIV_LEN, &privlen);
  len[1] = OSSL_PARAM_construct_end ();

  if ((params = r_ossl_pkey_from_mpints ("DH", EVP_PKEY_KEY_PARAMETERS,
          names, values, 2, 2)) == NULL)
    return FALSE;

  ok = (ctx = EVP_PKEY_CTX_new_from_pkey (NULL, params, NULL)) != NULL &&
    EVP_PKEY_keygen_init (ctx) == 1 &&
    (!full || EVP_PKEY_CTX_set_params (ctx, len) == 1) &&
    EVP_PKEY_generate (ctx, &pkey) == 1 &&
    r_ossl_pkey_get_mpint (pkey, OSSL_PKEY_PARAM_PRIV_KEY, x) &&
    r_ossl_pkey_get_mpint (pkey, OSSL_PKEY_PARAM_PUB_KEY, y);

  EVP_PKEY_free (pkey);
  EVP_PKEY_CTX_free (ctx);
  EVP_PKEY_free (params);
  return ok;
}

/* Draws its randomness from OpenSSL, not prng. */
static rboolean
r_ossl_dh_generate (const rmpint * p, const rmpint * g, ruint ebits,
    RPrng * prng, rmpint * x, rmpint * y)
{
  rboolean ok;

  (void) prng;
  if (!r_ossl_dh_takes_modulus (p))
    return FALSE;
  ERR_set_mark ();
  ok = r_ossl_dh_keygen (p, g, ebits == 0, x, y);
  r_ossl_err_discard ();
  return ok;
}

static const RDhOps r_ossl_dh = {
  { sizeof (ROsslDh), r_ossl_dh_clear },
  r_ossl_dh_available,
  r_ossl_dh_generate,
  r_ossl_dh_public_from_private,
  r_ossl_dh_setup,
  r_ossl_dh_derive,
};

const RDhOps *
r_dh_openssl_ops (void)
{
  return &r_ossl_dh;
}
