/* RLIB - Convenience library for useful things
 * Copyright (C) 2016-2017 Haakon Sporsheim <haakon.sporsheim@gmail.com>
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

#include <rlib/crypto/rmsgdigest.h>
#include <rlib/rmem.h>
#include <rlib/rrand.h>

/* n, e, d and the CRT values point into the front-end key, which outlives
 * this state. */
typedef struct {
  const rmpint * n;
  const rmpint * e;
  const rmpint * d;
  /* The CRT values, set when crt is. The larger prime is always p, so that
   * q < 2p: the key's own p and q trade places if they come the other way. */
  const rmpint * p;
  const rmpint * q;
  const rmpint * dp;
  const rmpint * dq;
  rboolean crt;

  /* Per-modulus Montgomery setup consumed by the FE_Big windowed
   * exponentiation in r_rsa_modexp_private, so each private op pays
   * one r_mpint_fe_big_expmod_ct call instead of a per-call setup
   * chain. The p and q ones are only valid when crt is set. */
  RMpintFE_BigMontCtx ctx_n;
  RMpintFE_Big        r2_n;
  RMpintFE_BigMontCtx ctx_p;
  RMpintFE_Big        r2_p;
  RMpintFE_BigMontCtx ctx_q;
  RMpintFE_Big        r2_q;
  /* q^-1 mod p in Montgomery form, for the CRT recombination. */
  RMpintFE_Big        qInv_M_p;
} RRsaBuiltin;

/* q^-1 mod p as q^(p-2), in constant time. */
static rboolean
r_rsa_builtin_invert_q (RRsaBuiltin * pk)
{
  RMpintFE_Big q_M, p_2;
  rmpint e;

  r_mpint_init_secure (&e);
  if (!r_mpint_sub_i32 (&e, pk->p, 2)) {
    r_mpint_clear (&e);
    return FALSE;
  }
  r_mpint_fe_big_from_mpint (&p_2, &e, pk->ctx_p.n_digits);
  r_mpint_clear (&e);

  r_mpint_fe_big_from_mpint (&q_M, pk->q, pk->ctx_p.n_digits);
  r_mpint_fe_big_mont_in (&q_M, &q_M, &pk->r2_p, &pk->ctx_p);
  r_mpint_fe_big_invmod_mont (&pk->qInv_M_p, &q_M, &p_2,
      r_mpint_bits_used (pk->p), &pk->r2_p, &pk->ctx_p);

  r_memclear_secure (&q_M, sizeof (q_M));
  r_memclear_secure (&p_2, sizeof (p_2));
  return TRUE;
}

/* Populate the per-modulus FE_Big context cache (ctx_n / r2_n, plus the
 * p / q pair for a key with CRT values). Called once the key's fields are
 * final. Returns FALSE on the degenerate cases - empty n, even modulus, or
 * modulus wider than R_MPINT_FE_BIG_MAX_DIGITS - none of which occurs for
 * a real RSA key but guarded so the cache populate chain doesn't silently
 * rot. */
static rboolean
r_rsa_priv_key_precompute_cache (RRsaBuiltin * pk, const RRsaKeyParams * params)
{
  if (r_mpint_iszero (pk->n))
    return FALSE;
  if (!r_mpint_fe_big_mont_ctx_init (&pk->ctx_n, pk->n))
    return FALSE;
  if (!r_mpint_fe_big_compute_r_squared (&pk->r2_n, pk->n,
        pk->ctx_n.n_digits))
    return FALSE;

  /* The recombination needs room for h * q, which valid primes of a modulus
   * close to the maximum, or any made-up ones, may exceed. */
  pk->crt = !r_mpint_iszero (params->p) && !r_mpint_iszero (params->q) &&
    !r_mpint_iszero (params->dp) && !r_mpint_iszero (params->dq) &&
    !r_mpint_iszero (params->qp) &&
    (ruint)r_mpint_digits_used (params->p) + r_mpint_digits_used (params->q) <=
        R_MPINT_FE_BIG_MAX_DIGITS;
  if (pk->crt) {
    rboolean swap = r_mpint_bits_used (params->p) < r_mpint_bits_used (params->q);

    pk->p = swap ? params->q : params->p;
    pk->q = swap ? params->p : params->q;
    pk->dp = swap ? params->dq : params->dp;
    pk->dq = swap ? params->dp : params->dq;

    if (!r_mpint_fe_big_mont_ctx_init (&pk->ctx_p, pk->p))
      return FALSE;
    if (!r_mpint_fe_big_compute_r_squared (&pk->r2_p, pk->p,
          pk->ctx_p.n_digits))
      return FALSE;
    if (!r_mpint_fe_big_mont_ctx_init (&pk->ctx_q, pk->q))
      return FALSE;
    if (!r_mpint_fe_big_compute_r_squared (&pk->r2_q, pk->q,
          pk->ctx_q.n_digits))
      return FALSE;

    if (swap) {
      if (!r_rsa_builtin_invert_q (pk))
        return FALSE;
    } else {
      RMpintFE_Big qInv_fe;
      r_mpint_fe_big_from_mpint (&qInv_fe, params->qp, pk->ctx_p.n_digits);
      r_mpint_fe_big_mont_in (&pk->qInv_M_p, &qInv_fe, &pk->r2_p, &pk->ctx_p);
      r_memclear_secure (&qInv_fe, sizeof (qInv_fe));
    }
  }
  return TRUE;
}

static rboolean
r_rsa_builtin_setup (rpointer state, const RRsaKeyParams * params)
{
  RRsaBuiltin * pk = state;

  pk->n = params->n;
  pk->e = params->e;
  pk->d = params->d;
  return pk->d == NULL || r_rsa_priv_key_precompute_cache (pk, params);
}

static RCryptoResult
r_rsa_builtin_public_op (rconstpointer state, const ruint8 * data,
    ruint8 * out, rsize size)
{
  const RRsaBuiltin * pk = state;
  rmpint c, m;
  rboolean ok;

  r_mpint_init_binary (&m, data, size);
  r_mpint_init_size (&c, r_mpint_digits_used (pk->n));

  ok = r_mpint_expmod (&c, &m, pk->e, pk->n) &&
    r_mpint_to_binary_with_size (&c, out, size);

  r_mpint_clear (&m);
  r_mpint_clear (&c);
  return ok ? R_CRYPTO_OK : R_CRYPTO_ENCRYPT_FAILED;
}

/* The actual c^d mod n step. Caller is responsible for blinding c before
 * the call and unblinding m after — keeping that logic separate keeps the
 * CRT/non-CRT dispatch readable.
 *
 * The exponentiations use r_mpint_fe_big_expmod_ct so the private
 * exponent (d, or the CRT exponents dP / dQ) doesn't leak via array-
 * indexed dispatch or variable-time per-iteration reduce. FE_Big
 * stores intermediates at a fixed width and runs each Mont mul over
 * exactly ctx->n_digits iterations, so the dig_used residual that
 * the old r_mpint_expmod_ct_with_mp path carried is gone. exp_bits
 * caps are bit_count of the respective moduli - dP < p, dQ < q,
 * d < n - so the loop counts are bounded by public constants.
 *
 * The recombination doesn't branch on m1 or m2 either. What still shows is
 * how many digits the blinded result has. */
static rboolean
r_rsa_modexp_private (const RRsaBuiltin * pk, const rmpint * c, rmpint * m, rboolean crt)
{
  /* CRT path: ~4x faster than computing c^d mod n directly.
   *   m1 = c^dp mod p
   *   m2 = c^dq mod q
   *   h  = (m1 - m2) * qInv mod p
   *   m  = m2 + h * q
   * m2 < q < 2p, so mod_ct reduces it mod p with one conditional
   * subtract. */
  RMpintFE_Big m1_fe, m2_fe, m2_p_fe, h_fe, q_fe, m_wide;
  ruint16 n_p = pk->ctx_p.n_digits;
  ruint16 n_q = pk->ctx_q.n_digits;
  rmpint m1, m2;
  rboolean ok;

  if (!crt)
    return r_mpint_fe_big_expmod_ct (m, c, pk->d, pk->n,
        &pk->ctx_n, &pk->r2_n, r_mpint_bits_used (pk->n));

  r_mpint_init_secure (&m1);
  r_mpint_init_secure (&m2);

  ok = r_mpint_fe_big_expmod_ct (&m1, c, pk->dp, pk->p,
          &pk->ctx_p, &pk->r2_p, r_mpint_bits_used (pk->p))
    && r_mpint_fe_big_expmod_ct (&m2, c, pk->dq, pk->q,
          &pk->ctx_q, &pk->r2_q, r_mpint_bits_used (pk->q));
  if (ok) {
    r_mpint_fe_big_from_mpint (&m1_fe, &m1, n_p);
    r_mpint_fe_big_from_mpint (&m2_fe, &m2, n_p);
    r_mpint_fe_big_mod_ct (&m2_p_fe, &m2_fe, &pk->ctx_p);

    r_mpint_fe_big_sub (&h_fe, &m1_fe, &m2_p_fe, &pk->ctx_p);
    r_mpint_fe_big_mont_in (&h_fe, &h_fe, &pk->r2_p, &pk->ctx_p);
    r_mpint_fe_big_mul_mont (&h_fe, &h_fe, &pk->qInv_M_p, &pk->ctx_p);
    r_mpint_fe_big_mont_out (&h_fe, &h_fe, &pk->ctx_p);

    r_mpint_fe_big_from_mpint (&q_fe, pk->q, n_q);
    r_mpint_fe_big_mul_ct (&m_wide, &h_fe, n_p, &q_fe, n_q);
    r_mpint_fe_big_from_mpint (&m2_fe, &m2, n_q);
    r_mpint_fe_big_add_ct (&m_wide, &m_wide,
        (ruint16)(n_p + n_q), &m2_fe, n_q);

    ok = r_mpint_fe_big_to_mpint (m, &m_wide, (ruint16)(n_p + n_q));
  }

  r_memclear_secure (&m1_fe, sizeof (m1_fe));
  r_memclear_secure (&m2_fe, sizeof (m2_fe));
  r_memclear_secure (&m2_p_fe, sizeof (m2_p_fe));
  r_memclear_secure (&h_fe, sizeof (h_fe));
  r_memclear_secure (&q_fe, sizeof (q_fe));
  r_memclear_secure (&m_wide, sizeof (m_wide));
  r_mpint_clear (&m1);
  r_mpint_clear (&m2);
  return ok;
}

/* The CRT values may not belong to n, with a third prime for instance, and a wrong result
 * gives a factor of n away. So it only gets out if it is right, and without CRT otherwise. */
static rboolean
r_rsa_modexp_private_checked (const RRsaBuiltin * pk, const rmpint * c, rmpint * m)
{
  rmpint check;
  rboolean ok, crt = pk->crt;

  r_mpint_init_secure (&check);
  for (;;) {
    ok = r_rsa_modexp_private (pk, c, m, crt) &&
      r_mpint_expmod (&check, m, pk->e, pk->n) && r_mpint_cmp (&check, c) == 0;
    if (ok || !crt)
      break;
    crt = FALSE;
  }
  r_mpint_clear (&check);
  return ok;
}

static RCryptoResult
r_rsa_builtin_private_op (rconstpointer state, RPrng * prng,
    const ruint8 * data, ruint8 * out, rsize size)
{
  const RRsaBuiltin * pk = state;
  RCryptoResult ret;
  rmpint c, m, r, r_inv, r_e;
  ruint8 * rbuf;
  rboolean own_prng = FALSE;
  rboolean ok;

  r_mpint_init_binary (&c, data, size);

  if (prng == NULL) {
    if ((prng = r_prng_new_crypto ()) == NULL) {
      r_mpint_clear (&c);
      return R_CRYPTO_ERROR;
    }
    own_prng = TRUE;
  }

  /* m ends up holding the plaintext; r / r_inv / r_e are the blinding
   * factor and its variants. None of those should linger in freed
   * heap after this function returns. */
  r_mpint_init_size (&m, r_mpint_digits_used (pk->n));
  r_mpint_set_secure_clear (&m);
  r_mpint_init_secure (&r);
  r_mpint_init_secure (&r_inv);
  r_mpint_init_secure (&r_e);
  rbuf = r_alloca (size);

  /* RSA blinding: instead of computing m = c^d mod n directly — whose
   * timing would correlate with d — sample a random r in (0, n) with
   * gcd(r, n) = 1, compute c' = c * r^e mod n, run the private-key op
   * on c', then unblind via m = m' * r^-1 mod n. For random 2048-bit r
   * and n = p*q the gcd is essentially always 1, but we still iterate
   * until there is an inverse rather than silently failing. */
  do {
    if (!r_prng_fill (prng, rbuf, size)) {
      ok = FALSE;
      goto done;
    }
    r_mpint_set_binary (&r, rbuf, size);
    if (!r_mpint_mod (&r, &r, pk->n) || !r_mpint_invmod (&r_inv, &r, pk->n)) {
      ok = FALSE;
      goto done;
    }
  } while (r_mpint_iszero (&r_inv));

  ok = r_mpint_expmod (&r_e, &r, pk->e, pk->n)
    && r_mpint_mulmod (&c, &c, &r_e, pk->n)
    && r_rsa_modexp_private_checked (pk, &c, &m)
    && r_mpint_mulmod (&m, &m, &r_inv, pk->n)
    && r_mpint_to_binary_with_size (&m, out, size);

done:
  ret = ok ? R_CRYPTO_OK : R_CRYPTO_DECRYPT_FAILED;

  /* rbuf held raw PRNG output used to seed the blinding factor; the
   * blinding mpint itself is wiped via secure-clear above. */
  r_memclear_secure (rbuf, size);
  r_mpint_clear (&c);
  r_mpint_clear (&m);
  r_mpint_clear (&r);
  r_mpint_clear (&r_inv);
  r_mpint_clear (&r_e);
  if (own_prng)
    r_prng_unref (prng);

  return ret;
}

#define R_RSA_EMSA_PKCS1        0x01
#define R_RSA_EME_PKCS1         0x02

/* An encoded message that is no representative of n can't be fed to the
 * primitive; only a modulus narrower than the front-end's width does that. */
static RCryptoResult
r_rsa_builtin_check_em (const RRsaBuiltin * pk, const ruint8 * em, rsize size)
{
  RCryptoResult ret = R_CRYPTO_OK;
  rmpint x;

  r_mpint_init_binary (&x, em, size);
  if (r_mpint_isoom (&x))
    ret = R_CRYPTO_ERROR;
  else if (r_mpint_iszero (&x) || r_mpint_cmp (&x, pk->n) >= 0)
    ret = R_CRYPTO_INVAL;
  r_mpint_clear (&x);
  return ret;
}

static RCryptoResult
r_rsa_builtin_pkcs1_encrypt (rconstpointer state, RPrng * prng,
    const ruint8 * m, rsize msize, ruint8 * out, rsize size)
{
  RCryptoResult ret = R_CRYPTO_ENCRYPT_FAILED;

  /* The message goes in first: it may alias out. */
  r_memmove (out + size - msize, m, msize);
  out[0] = 0x00;
  out[1] = R_RSA_EME_PKCS1;
  out[size - msize - 1] = 0x00;

  if (r_prng_fill_nonzero (prng, out + 2, size - msize - 3) &&
      (ret = r_rsa_builtin_check_em (state, out, size)) == R_CRYPTO_OK)
    ret = r_rsa_builtin_public_op (state, out, out, size);
  if (ret != R_CRYPTO_OK)
    r_memclear_secure (out, size);
  return ret;
}

static RCryptoResult
r_rsa_builtin_pkcs1_decrypt (rconstpointer state, const ruint8 * in,
    rsize size, ruint8 * out, rsize * outsize)
{
  RCryptoResult ret;
  ruint8 * buffer;
  rboolean scratch;

  /* A too small out gets the padded plaintext in a scratch buffer, which
   * holds a full RSA plaintext and so is wiped before returning. */
  scratch = (*outsize < size);
  buffer = scratch ? r_alloca (size) : out;

  if ((ret = r_rsa_builtin_private_op (state, NULL, in, buffer, size)) == R_CRYPTO_OK) {
    ruint8 * ptr;

    if (size < 11 || buffer[0] != 0x00 || buffer[1] != R_RSA_EME_PKCS1) {
      ret = R_CRYPTO_INVALID_PADDING;
      goto out_wipe;
    }

    ptr = buffer + 2;
    while (ptr < buffer + size && *ptr != 0) ptr++;

    if (ptr - buffer < 10 || ptr >= buffer + size) {
      ret = R_CRYPTO_INVALID_PADDING;
      goto out_wipe;
    }
    ptr++;

    if (*outsize < size - (ptr - buffer)) {
      ret = R_CRYPTO_BUFFER_TOO_SMALL;
      goto out_wipe;
    }

    *outsize = size - (ptr - buffer);
    r_memmove (out, ptr, *outsize);
    if (!scratch)
      r_memclear_secure (out + *outsize, size - *outsize);
  }

out_wipe:
  if (scratch || ret != R_CRYPTO_OK)
    r_memclear_secure (buffer, size);
  return ret;
}

static RCryptoResult
r_rsa_builtin_pkcs1_sign (rconstpointer state, RPrng * prng,
    const ruint8 * t, rsize tsize, ruint8 * sig, rsize size)
{
  RCryptoResult ret;

  /* t goes in first: it may alias sig. */
  r_memmove (sig + size - tsize, t, tsize);
  sig[0] = 0x00;
  sig[1] = R_RSA_EMSA_PKCS1;
  r_memset (sig + 2, 0xff, size - 3 - tsize);
  sig[size - tsize - 1] = 0x00;

  if ((ret = r_rsa_builtin_check_em (state, sig, size)) != R_CRYPTO_OK)
    return ret;
  return r_rsa_builtin_private_op (state, prng, sig, sig, size);
}

static RCryptoResult
r_rsa_builtin_pkcs1_recover (rconstpointer state, const ruint8 * sig,
    rsize size, ruint8 * t, rsize * tsize)
{
  RCryptoResult ret;
  ruint8 * ptr = t;

  if ((ret = r_rsa_builtin_public_op (state, sig, t, size)) != R_CRYPTO_OK)
    return ret;

  if (size < 11 || *ptr++ != 0x00 || *ptr++ != R_RSA_EMSA_PKCS1)
    return R_CRYPTO_VERIFY_FAILED;

  while (ptr < t + size && *ptr == 0xff) ptr++;
  if (ptr - t < 10 || ptr >= t + size || *ptr++ != 0x00)
    return R_CRYPTO_VERIFY_FAILED;

  *tsize = size - (ptr - t);
  r_memmove (t, ptr, *tsize);
  return R_CRYPTO_OK;
}

/* MGF1 (RFC 8017, B.2.1): mask = T_0 || T_1 || ... where
 * T_i = Hash(seed || I2OSP(i, 4)), truncated to @masklen octets. */
static rboolean
r_rsa_mgf1 (RMsgDigestType mdtype, const ruint8 * seed, rsize seedlen,
    ruint8 * mask, rsize masklen)
{
  RMsgDigest * md;
  rsize hlen = r_msg_digest_type_size (mdtype);
  rsize done = 0;
  ruint32 counter;
  ruint8 * digest;
  rboolean ok = TRUE;

  if (R_UNLIKELY (hlen == 0))
    return FALSE;

  digest = r_alloca (hlen);
  for (counter = 0; ok && done < masklen; counter++) {
    ruint8 cbuf[4];
    rsize n;

    cbuf[0] = (ruint8) (counter >> 24);
    cbuf[1] = (ruint8) (counter >> 16);
    cbuf[2] = (ruint8) (counter >> 8);
    cbuf[3] = (ruint8) counter;

    if ((md = r_msg_digest_new (mdtype)) == NULL) {
      ok = FALSE;
      break;
    }
    ok = r_msg_digest_update (md, seed, seedlen) &&
         r_msg_digest_update (md, cbuf, sizeof (cbuf)) &&
         r_msg_digest_get_data (md, digest, hlen, NULL);
    r_msg_digest_free (md);
    if (ok) {
      n = MIN (hlen, masklen - done);
      r_memcpy (mask + done, digest, n);
      done += n;
    }
  }

  r_memclear_secure (digest, hlen);
  return ok;
}

/* EMSA-PSS-ENCODE (RFC 8017, 9.1.1).
 * @mhash is the message digest; @em receives @emlen octets (the encoded
 * message for an @embits-bit representative). */
static RCryptoResult
r_rsa_emsa_pss_encode (RPrng * prng, const RRsaPssParams * pss,
    const ruint8 * mhash, rsize hlen, rsize embits, ruint8 * em, rsize emlen)
{
  static const ruint8 zeros8[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };
  rsize slen = pss->saltlen, dblen, nbits;
  ruint8 * salt, * db, * dbmask, * h;
  RMsgDigest * md;
  rboolean ok;
  rsize i;

  /* emLen must hold maskedDB(dblen) || H(hlen) || 0xbc, and DB must hold
   * PS || 0x01 || salt. */
  if (R_UNLIKELY (emlen < hlen + slen + 2))
    return R_CRYPTO_BUFFER_TOO_SMALL;
  dblen = emlen - hlen - 1;

  salt = r_alloca (slen);
  if (R_UNLIKELY (slen > 0 && !r_prng_fill (prng, salt, slen)))
    return R_CRYPTO_ERROR;

  /* H = Hash(0x00^8 || mHash || salt), written in place at em + dblen. */
  h = em + dblen;
  if ((md = r_msg_digest_new (pss->mdtype)) == NULL)
    return R_CRYPTO_NOT_AVAILABLE;
  ok = r_msg_digest_update (md, zeros8, sizeof (zeros8)) &&
       r_msg_digest_update (md, mhash, hlen) &&
       r_msg_digest_update (md, salt, slen) &&
       r_msg_digest_get_data (md, h, hlen, NULL);
  r_msg_digest_free (md);
  if (R_UNLIKELY (!ok))
    return R_CRYPTO_SIGN_FAILED;

  /* DB = 0x00^(dblen-slen-1) || 0x01 || salt. */
  db = r_alloca (dblen);
  r_memset (db, 0, dblen - slen - 1);
  db[dblen - slen - 1] = 0x01;
  r_memcpy (db + dblen - slen, salt, slen);

  /* maskedDB = DB xor MGF1(H, dblen), written to em[0..dblen). */
  dbmask = r_alloca (dblen);
  if (R_UNLIKELY (!r_rsa_mgf1 (pss->mgf1, h, hlen, dbmask, dblen)))
    return R_CRYPTO_SIGN_FAILED;
  for (i = 0; i < dblen; i++)
    em[i] = db[i] ^ dbmask[i];

  /* Clear the leftmost 8*emLen - emBits bits of the leftmost octet. */
  nbits = 8 * emlen - embits;
  if (nbits > 0)
    em[0] &= (ruint8) (0xff >> nbits);

  em[emlen - 1] = 0xbc;
  return R_CRYPTO_OK;
}

/* EMSA-PSS-VERIFY (RFC 8017, 9.1.2), counterpart of the encode above. */
static RCryptoResult
r_rsa_emsa_pss_verify (const RRsaPssParams * pss, const ruint8 * mhash, rsize hlen,
    rsize embits, const ruint8 * em, rsize emlen)
{
  static const ruint8 zeros8[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };
  rsize slen = pss->saltlen, dblen, nbits;
  const ruint8 * maskeddb, * h, * salt;
  ruint8 * db, * dbmask, * hprime;
  RMsgDigest * md;
  rboolean ok;
  rsize i;

  if (R_UNLIKELY (emlen < hlen + slen + 2))
    return R_CRYPTO_VERIFY_FAILED;
  if (em[emlen - 1] != 0xbc)
    return R_CRYPTO_VERIFY_FAILED;

  dblen = emlen - hlen - 1;
  maskeddb = em;
  h = em + dblen;

  /* The leftmost 8*emLen - emBits bits of maskedDB must be zero. */
  nbits = 8 * emlen - embits;
  if (nbits > 0 && (maskeddb[0] & (ruint8) (0xff << (8 - nbits))) != 0)
    return R_CRYPTO_VERIFY_FAILED;

  /* DB = maskedDB xor MGF1(H, dblen), then clear the same leftmost bits. */
  dbmask = r_alloca (dblen);
  if (R_UNLIKELY (!r_rsa_mgf1 (pss->mgf1, h, hlen, dbmask, dblen)))
    return R_CRYPTO_VERIFY_FAILED;
  db = r_alloca (dblen);
  for (i = 0; i < dblen; i++)
    db[i] = maskeddb[i] ^ dbmask[i];
  if (nbits > 0)
    db[0] &= (ruint8) (0xff >> nbits);

  /* DB must be 0x00^(dblen-slen-1) || 0x01 || salt. */
  for (i = 0; i < dblen - slen - 1; i++)
    if (db[i] != 0)
      return R_CRYPTO_VERIFY_FAILED;
  if (db[dblen - slen - 1] != 0x01)
    return R_CRYPTO_VERIFY_FAILED;
  salt = db + dblen - slen;

  /* H' = Hash(0x00^8 || mHash || salt) must equal H. */
  hprime = r_alloca (hlen);
  if ((md = r_msg_digest_new (pss->mdtype)) == NULL)
    return R_CRYPTO_NOT_AVAILABLE;
  ok = r_msg_digest_update (md, zeros8, sizeof (zeros8)) &&
       r_msg_digest_update (md, mhash, hlen) &&
       r_msg_digest_update (md, salt, slen) &&
       r_msg_digest_get_data (md, hprime, hlen, NULL);
  r_msg_digest_free (md);
  if (R_UNLIKELY (!ok))
    return R_CRYPTO_VERIFY_FAILED;

  return (r_memcmp (hprime, h, hlen) == 0) ? R_CRYPTO_OK : R_CRYPTO_VERIFY_FAILED;
}

static RCryptoResult
r_rsa_builtin_pss_sign (rconstpointer state, RPrng * prng,
    const RRsaPssParams * pss, const ruint8 * hash, rsize hlen,
    ruint8 * sig, rsize size)
{
  const RRsaBuiltin * pk = state;
  rsize embits = r_mpint_bits_used (pk->n) - 1;
  rsize emlen = (embits + 7) / 8;
  RCryptoResult ret;
  ruint8 * em;

  if (R_UNLIKELY (emlen > size))
    return R_CRYPTO_BUFFER_TOO_SMALL;

  em = r_alloca (size);
  r_memset (em, 0, size - emlen);
  if ((ret = r_rsa_emsa_pss_encode (prng, pss, hash, hlen, embits,
          em + (size - emlen), emlen)) != R_CRYPTO_OK)
    return ret;
  if ((ret = r_rsa_builtin_check_em (pk, em, size)) != R_CRYPTO_OK)
    return ret;
  return r_rsa_builtin_private_op (state, prng, em, sig, size);
}

static RCryptoResult
r_rsa_builtin_pss_verify (rconstpointer state, const RRsaPssParams * pss,
    const ruint8 * hash, rsize hlen, const ruint8 * sig, rsize size)
{
  const RRsaBuiltin * pk = state;
  rsize embits = r_mpint_bits_used (pk->n) - 1;
  rsize emlen = (embits + 7) / 8;
  RCryptoResult ret;
  ruint8 * em;

  if (R_UNLIKELY (emlen > size))
    return R_CRYPTO_VERIFY_FAILED;

  em = r_alloca (size);
  if ((ret = r_rsa_builtin_public_op (state, sig, em, size)) != R_CRYPTO_OK)
    return ret;
  /* A modulus of 8j + 1 bits leaves an octet above the encoded message. */
  if (size > emlen && em[0] != 0)
    return R_CRYPTO_VERIFY_FAILED;
  return r_rsa_emsa_pss_verify (pss, hash, hlen, embits, em + (size - emlen), emlen);
}

/* data ^= MGF1 (seed) */
static rboolean
r_rsa_mgf1_xor (RMsgDigestType mdtype, const ruint8 * seed, rsize seedlen,
    ruint8 * data, rsize size)
{
  ruint8 * mask = r_alloca (size);
  rboolean ok;
  rsize i;

  if ((ok = r_rsa_mgf1 (mdtype, seed, seedlen, mask, size))) {
    for (i = 0; i < size; i++)
      data[i] ^= mask[i];
  }

  r_memclear_secure (mask, size);
  return ok;
}

static rboolean
r_rsa_oaep_label_hash (const RRsaOaepParams * oaep, ruint8 * hash, rsize hlen)
{
  RMsgDigest * md;
  rboolean ok;

  if ((md = r_msg_digest_new (oaep->mdtype)) == NULL)
    return FALSE;
  ok = (oaep->labelsize == 0 ||
      r_msg_digest_update (md, oaep->label, oaep->labelsize)) &&
    r_msg_digest_get_data (md, hash, hlen, NULL);
  r_msg_digest_free (md);
  return ok;
}

/* RFC 8017, 7.1.1: EM = 0x00 || maskedSeed || maskedDB, where
 * DB = lHash || PS || 0x01 || M. */
static RCryptoResult
r_rsa_builtin_oaep_encrypt (rconstpointer state, RPrng * prng,
    const RRsaOaepParams * oaep, const ruint8 * m, rsize msize,
    ruint8 * out, rsize size)
{
  rsize hlen = r_msg_digest_type_size (oaep->mdtype);
  rsize dblen = size - hlen - 1;
  ruint8 * seed = out + 1, * db = seed + hlen;
  ruint8 * lhash = r_alloca (hlen);
  RCryptoResult ret = R_CRYPTO_ENCRYPT_FAILED;

  /* The label and the message may alias out, so nothing is written there
   * until both have been read. */
  if (!r_rsa_oaep_label_hash (oaep, lhash, hlen))
    return R_CRYPTO_HASH_FAILED;
  if (msize > 0)
    r_memmove (db + dblen - msize, m, msize);
  out[0] = 0x00;
  r_memcpy (db, lhash, hlen);
  r_memset (db + hlen, 0, dblen - hlen - msize - 1);
  db[dblen - msize - 1] = 0x01;

  if (r_prng_fill (prng, seed, hlen)) {
    if (!r_rsa_mgf1_xor (oaep->mgf1, seed, hlen, db, dblen) ||
        !r_rsa_mgf1_xor (oaep->mgf1, db, dblen, seed, hlen))
      ret = R_CRYPTO_HASH_FAILED;
    else if ((ret = r_rsa_builtin_check_em (state, out, size)) == R_CRYPTO_OK)
      ret = r_rsa_builtin_public_op (state, out, out, size);
  }
  if (ret != R_CRYPTO_OK)
    r_memclear_secure (out, size);
  return ret;
}

/* RFC 8017, 7.1.2. Telling a non-zero first octet from any other bad encoding
 * is enough to recover the plaintext of any ciphertext, so the whole block is
 * always decoded and checked, and there is one branch on the outcome. */
static RCryptoResult
r_rsa_builtin_oaep_decrypt (rconstpointer state, const RRsaOaepParams * oaep,
    const ruint8 * in, rsize size, ruint8 * out, rsize * outsize)
{
  rsize hlen = r_msg_digest_type_size (oaep->mdtype);
  rsize dblen = size - hlen - 1, msize, i;
  ruint8 * em = r_alloca (size), * lhash = r_alloca (hlen);
  ruint8 * seed = em + 1, * db = seed + hlen;
  ruint32 valid, found = 0, pos = 0;
  RCryptoResult ret;

  if (!r_rsa_oaep_label_hash (oaep, lhash, hlen))
    return R_CRYPTO_HASH_FAILED;

  if ((ret = r_rsa_builtin_private_op (state, NULL, in, em, size)) != R_CRYPTO_OK)
    goto done;
  if (!r_rsa_mgf1_xor (oaep->mgf1, db, dblen, seed, hlen) ||
      !r_rsa_mgf1_xor (oaep->mgf1, seed, hlen, db, dblen)) {
    ret = R_CRYPTO_HASH_FAILED;
    goto done;
  }

  valid = r_ct_byte_eq (em[0], 0x00);
  for (i = 0; i < hlen; i++)
    valid &= r_ct_byte_eq (db[i], lhash[i]);
  for (i = hlen; i < dblen; i++) {
    ruint32 is_one = r_ct_byte_eq (db[i], 0x01);

    pos = r_ct_u32_select (is_one & ~found, (ruint32) i, pos);
    found |= is_one;
    valid &= found | r_ct_byte_eq (db[i], 0x00);
  }
  valid &= found;

  if (valid == 0) {
    ret = R_CRYPTO_INVALID_PADDING;
  } else if ((msize = dblen - pos - 1) > *outsize) {
    ret = R_CRYPTO_BUFFER_TOO_SMALL;
  } else {
    r_memcpy (out, db + pos + 1, msize);
    *outsize = msize;
  }

done:
  r_memclear_secure (em, size);
  return ret;
}

/* Find primes p and q with n = pq of exactly bits and
 * GCD (e, (p - 1) * (q - 1)) == 1, then derive d and the CRT values. */
static rboolean
r_rsa_builtin_generate (rsize bits, const rmpint * e, RPrng * prng,
    const RRsaKeyGen * k)
{
  rmpint g, p_1, q_1, p_1mulq_1;
  rboolean pq_gcd = FALSE;

  /* Derived from p and q, so secret too. */
  r_mpint_init_secure (&g);
  r_mpint_init_secure (&p_1);
  r_mpint_init_secure (&q_1);
  r_mpint_init_secure (&p_1mulq_1);

  do {
    if (!r_mpint_gen_prime (k->p, bits / 2, prng))
      break;
    if (!r_mpint_gen_prime (k->q, bits / 2 + bits % 2, prng))
      break;

    if (r_mpint_cmp (k->p, k->q) == 0)
      continue;
    if (!r_mpint_mul (k->n, k->p, k->q))
      break;
    if (r_mpint_bits_used (k->n) != bits)
      continue;

    if (!r_mpint_sub_i32 (&p_1, k->p, 1) ||
        !r_mpint_sub_i32 (&q_1, k->q, 1) ||
        !r_mpint_mul (&p_1mulq_1, &p_1, &q_1) ||
        !r_mpint_gcd (&g, e, &p_1mulq_1))
      break;
  } while (!(pq_gcd = (r_mpint_cmp_i32 (&g, 1) == 0)));

  if (pq_gcd) {
    pq_gcd = r_mpint_invmod (k->qp, k->q, k->p) &&     /* qp = q^-1 mod p */
      r_mpint_invmod (k->d, e, &p_1mulq_1) &&          /* d  = e^-1 mod ((p - 1) * (q - 1)) */
      r_mpint_mod (k->dp, k->d, &p_1) &&               /* dp = d mod (p - 1) */
      r_mpint_mod (k->dq, k->d, &q_1);                 /* dq = d mod (q - 1) */
  }

  r_mpint_clear (&p_1mulq_1);
  r_mpint_clear (&q_1);
  r_mpint_clear (&p_1);
  r_mpint_clear (&g);
  return pq_gcd;
}

/* SP 800-56B appendix C.1. e * d - 1 is 2^t * r, and a multiple of the order of g. So squaring
 * g^r ends at 1, and what came before is a square root of 1. If it isn't n - 1 it is 1 modulo one
 * of the primes. */
static RCryptoResult
r_rsa_builtin_find_primes (const rmpint * n, const rmpint * e, const rmpint * d,
    const RRsaKeyGen * k)
{
  const ruint bits = r_mpint_bits_used (n) + r_mpint_bits_used (e);
  const rsize size = (r_mpint_bits_used (n) + 7) / 8;
  rmpint m, r, g, x, y, n_1, p_1, q_1;
  RPrng * prng;
  ruint8 * buf;
  rboolean ok, found = FALSE;
  ruint32 j, t = 0;
  rsize i;

  if ((prng = r_prng_new_crypto ()) == NULL)
    return R_CRYPTO_ERROR;
  buf = r_alloca (size);
  r_mpint_init_secure (&m);
  r_mpint_init_secure (&r);
  r_mpint_init_secure (&g);
  r_mpint_init_secure (&x);
  r_mpint_init_secure (&y);
  r_mpint_init_secure (&n_1);
  r_mpint_init_secure (&p_1);
  r_mpint_init_secure (&q_1);

  if ((ok = r_mpint_mul (&m, e, d) && r_mpint_sub_i32 (&m, &m, 1) && r_mpint_sub_i32 (&n_1, n, 1))) {
    t = r_mpint_ctz (&m);
    ok = r_mpint_shr (&r, &m, t);
  }

  for (i = 0; ok && !found && i < R_RSA_FIND_PRIMES_TRIES; i++) {
    ok = r_prng_fill (prng, buf, size);
    r_mpint_set_binary (&g, buf, size);
    ok = ok && r_mpint_mod (&g, &g, n) && r_mpint_expmod_ct (&y, &g, &r, n, bits);
    for (j = 0; ok && j < t && r_mpint_cmp_i32 (&y, 1) != 0 && r_mpint_cmp (&y, &n_1) != 0; j++) {
      r_mpint_set (&x, &y);
      ok = r_mpint_mulmod (&y, &y, &y, n);
    }
    if (r_mpint_cmp_i32 (&y, 1) == 0)
      found = j > 0;
    else if (r_mpint_cmp (&y, &n_1) != 0) /* d is wrong, or n and the base share a factor. */
      ok = ok && r_mpint_gcd (&g, &g, n) && r_mpint_cmp_i32 (&g, 1) != 0;
  }

  ok = ok && found && r_mpint_sub_i32 (&x, &x, 1) &&
    r_mpint_gcd (&x, &x, n) && r_mpint_div (&y, NULL, n, &x);
  if (ok) {
    r_mpint_set (k->p, r_mpint_cmp (&x, &y) > 0 ? &x : &y);
    r_mpint_set (k->q, r_mpint_cmp (&x, &y) > 0 ? &y : &x);
  }

  /* RFC 8017 section 3.2: e * dp is 1 modulo p - 1, and so for q. Not if there are more primes. */
  ok = ok && r_mpint_sub_i32 (&p_1, k->p, 1) && r_mpint_sub_i32 (&q_1, k->q, 1) &&
    r_mpint_mod (&g, &m, &p_1) && r_mpint_iszero (&g) &&
    r_mpint_mod (&g, &m, &q_1) && r_mpint_iszero (&g) &&
    r_mpint_mod (k->dp, d, &p_1) && r_mpint_mod (k->dq, d, &q_1) &&
    r_mpint_invmod (k->qp, k->q, k->p);

  r_mpint_clear (&m);
  r_mpint_clear (&r);
  r_mpint_clear (&g);
  r_mpint_clear (&x);
  r_mpint_clear (&y);
  r_mpint_clear (&n_1);
  r_mpint_clear (&p_1);
  r_mpint_clear (&q_1);
  r_prng_unref (prng);
  return ok ? R_CRYPTO_OK : R_CRYPTO_NOT_AVAILABLE;
}

static const RRsaOps g__r_rsa_builtin_ops = {
  { sizeof (RRsaBuiltin), NULL },
  r_rsa_builtin_generate,
  r_rsa_builtin_find_primes,
  r_rsa_builtin_setup,
  r_rsa_builtin_public_op,
  r_rsa_builtin_private_op,
  r_rsa_builtin_pkcs1_encrypt,
  r_rsa_builtin_pkcs1_decrypt,
  r_rsa_builtin_pkcs1_sign,
  r_rsa_builtin_pkcs1_recover,
  r_rsa_builtin_pss_sign,
  r_rsa_builtin_pss_verify,
  r_rsa_builtin_oaep_encrypt,
  r_rsa_builtin_oaep_decrypt,
};

const RRsaOps *
r_rsa_builtin_ops (void)
{
  return &g__r_rsa_builtin_ops;
}
