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

#include <rlib/rmem.h>
#include <rlib/rrand.h>

/* n, e, d and the CRT values point into the front-end key, which outlives
 * this state. */
typedef struct {
  const rmpint * n;
  const rmpint * e;
  const rmpint * d;
  const rmpint * p;
  const rmpint * q;
  const rmpint * dp;
  const rmpint * dq;
  const rmpint * qp;

  /* Per-modulus Montgomery setup consumed by the FE_Big windowed
   * exponentiation in r_rsa_modexp_private, so each private op pays
   * one r_mpint_fe_big_expmod_ct call instead of a per-call setup
   * chain. ctx_p / r2_p / ctx_q / r2_q are only valid when p and q
   * are present (CRT path); have_pq tracks that. */
  RMpintFE_BigMontCtx ctx_n;
  RMpintFE_Big        r2_n;
  RMpintFE_BigMontCtx ctx_p;
  RMpintFE_Big        r2_p;
  RMpintFE_BigMontCtx ctx_q;
  RMpintFE_Big        r2_q;
  /* Montgomery form of qInv in ctx_p, for the CT CRT recombination. */
  RMpintFE_Big        qInv_M_p;
  rboolean have_pq;
} RRsaBuiltin;

/* Populate the per-modulus FE_Big context cache (ctx_n / r2_n, plus
 * the p / q pair when the CRT primes are present) from n / p / q.
 * Called once the key's fields are final. Returns FALSE on the
 * degenerate cases - empty n, even modulus, or modulus wider than
 * R_MPINT_FE_BIG_MAX_DIGITS - none of which occurs for a real RSA key
 * but guarded so the cache populate chain doesn't silently rot. */
static rboolean
r_rsa_priv_key_precompute_cache (RRsaBuiltin * pk)
{
  if (r_mpint_iszero (pk->n))
    return FALSE;
  if (!r_mpint_fe_big_mont_ctx_init (&pk->ctx_n, pk->n))
    return FALSE;
  if (!r_mpint_fe_big_compute_r_squared (&pk->r2_n, pk->n,
        pk->ctx_n.n_digits))
    return FALSE;

  pk->have_pq = !r_mpint_iszero (pk->p) && !r_mpint_iszero (pk->q);
  if (pk->have_pq) {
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

    /* qInv lifts cleanly into ctx_p only if qInv < p (always true:
     * it's defined as q^-1 mod p, so it's in [0, p)). The lift is one
     * FE mul_mont per key build, paying off every private op. */
    if (!r_mpint_iszero (pk->qp)) {
      RMpintFE_Big qInv_fe;
      r_mpint_fe_big_from_mpint (&qInv_fe, pk->qp, pk->ctx_p.n_digits);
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
  pk->p = params->p;
  pk->q = params->q;
  pk->dp = params->dp;
  pk->dq = params->dq;
  pk->qp = params->qp;
  return pk->d == NULL || r_rsa_priv_key_precompute_cache (pk);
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
 * Residual leak: the CRT post-processing (m2 reduce, subtract, mul
 * by qInv, etc.) still uses variable-time mpint primitives on values
 * that depend on the secret intermediates m1 / m2. Closing that
 * needs CT variants of mpint sub/mul/mod on top of FE_Big - a
 * separate change; the dig_used residual on the expmod itself
 * dominated this codepath's leakage surface. */
static rboolean
r_rsa_modexp_private (const RRsaBuiltin * pk, const rmpint * c, rmpint * m)
{
  if (!r_mpint_iszero (pk->p) && !r_mpint_iszero (pk->q) &&
      !r_mpint_iszero (pk->dp) && !r_mpint_iszero (pk->dq) &&
      !r_mpint_iszero (pk->qp)) {
    /* CRT path: ~4x faster than computing c^d mod n directly.
     *   m1 = c^dp mod p
     *   m2 = c^dq mod q
     *   h  = (m1 - m2) * qInv mod p
     *   m  = m2 + h * q
     * The CT branch below assumes bits(p) >= bits(q), which is what
     * keeps q < 2p and lets mod_ct reduce m2 with a single
     * conditional subtract. */
    if (r_mpint_bits_used (pk->p) >= r_mpint_bits_used (pk->q)) {
      RMpintFE_Big m1_fe, m2_fe, m2_p_fe, h_fe, q_fe, m_wide;
      ruint16 n_p = pk->ctx_p.n_digits;
      ruint16 n_q = pk->ctx_q.n_digits;
      rmpint m1, m2;
      rboolean ok;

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
    } else {
      /* bits(p) < bits(q): single conditional subtract isn't enough
       * to reduce m2 mod p in CT, so use the original variable-time
       * recombination. r_mpint_mod here leaks bits of m2 / qInv via
       * its long-division timing - acceptable as a fallback for the
       * uncommon odd-bit-length keygen path. */
      rmpint m1, m2, m2_p, h;
      rboolean ok;

      r_mpint_init (&m1);
      r_mpint_init (&m2);
      r_mpint_init (&m2_p);
      r_mpint_init (&h);

      ok = r_mpint_fe_big_expmod_ct (&m1, c, pk->dp, pk->p,
              &pk->ctx_p, &pk->r2_p, r_mpint_bits_used (pk->p))
        && r_mpint_fe_big_expmod_ct (&m2, c, pk->dq, pk->q,
              &pk->ctx_q, &pk->r2_q, r_mpint_bits_used (pk->q))
        && r_mpint_mod (&m2_p, &m2, pk->p)
        && r_mpint_sub (&h, &m1, &m2_p);
      if (ok && r_mpint_isneg (&h))
        ok = r_mpint_add (&h, &h, pk->p);
      ok = ok
        && r_mpint_mul (&h, &h, pk->qp)
        && r_mpint_mod (&h, &h, pk->p)
        && r_mpint_mul (m, &h, pk->q)
        && r_mpint_add (m, m, &m2);

      r_mpint_clear (&m1);
      r_mpint_clear (&m2);
      r_mpint_clear (&m2_p);
      r_mpint_clear (&h);
      return ok;
    }
  } else {
    return r_mpint_fe_big_expmod_ct (m, c, pk->d, pk->n,
        &pk->ctx_n, &pk->r2_n, r_mpint_bits_used (pk->n));
  }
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
    if ((prng = r_rand_prng_new ()) == NULL) {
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
   * until invmod succeeds rather than silently failing. */
  do {
    if (!r_prng_fill (prng, rbuf, size)) {
      ok = FALSE;
      goto done;
    }
    r_mpint_set_binary (&r, rbuf, size);
    r_mpint_mod (&r, &r, pk->n);
  } while (r_mpint_iszero (&r) || !r_mpint_invmod (&r_inv, &r, pk->n));

  ok = r_mpint_expmod (&r_e, &r, pk->e, pk->n)
    && r_mpint_mulmod (&c, &c, &r_e, pk->n)
    && r_rsa_modexp_private (pk, &c, &m)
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

static const RRsaOps g__r_rsa_builtin_ops = {
  { sizeof (RRsaBuiltin), NULL },
  r_rsa_builtin_generate,
  r_rsa_builtin_setup,
  r_rsa_builtin_public_op,
  r_rsa_builtin_private_op,
};

const RRsaOps *
r_rsa_builtin_ops (void)
{
  return &g__r_rsa_builtin_ops;
}
