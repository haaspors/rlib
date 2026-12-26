/* RLIB - Convenience library for useful things
 * Copyright (C) 2016  Haakon Sporsheim <haakon.sporsheim@gmail.com>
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

#include "rdsa-private.h"

#include <rlib/format/rasn1.h>
#include <rlib/rmem.h>
#include <rlib/rrand.h>

#define R_DSA_SIGN_TRIES        16

/* The domain parameters, y and x point into the front-end key, which
 * outlives this state. The mod-q Montgomery cache lets repeated signs
 * by the same key skip the per-call setup work. */
typedef struct {
  const rmpint * p;
  const rmpint * q;
  const rmpint * g;
  const rmpint * y;
  const rmpint * x;

  RMpintFEMontCtx ctx_q;
  RMpintFE mont_r_sq_q;
  RMpintFE q_minus_2_fe;
  RMpintFE x_M;
  ruint q_minus_2_bits;
  ruint q_bits;
} RDsaBuiltin;

/* Populate the per-key Montgomery cache (ctx_q, mont_r_sq_q,
 * q_minus_2_fe, q_bits, q_minus_2_bits, x_M) from q + x. Returns FALSE
 * if q is even (Mont setup requires gcd(q, 2)=1) or doesn't fit in the
 * FE storage; for any real DSA key both hold. */
static rboolean
r_dsa_priv_key_precompute_cache (RDsaBuiltin * pk)
{
  rmpint q_minus_2;
  RMpintFE x_fe;
  rboolean ok = FALSE;

  if (!r_mpint_fe_mont_ctx_init (&pk->ctx_q, pk->q))
    return FALSE;
  if (!r_mpint_fe_compute_r_squared (&pk->mont_r_sq_q, pk->q,
        pk->ctx_q.n_digits))
    return FALSE;

  r_mpint_init (&q_minus_2);
  if (r_mpint_sub_i32 (&q_minus_2, pk->q, 2)) {
    r_mpint_fe_from_mpint (&pk->q_minus_2_fe, &q_minus_2, pk->ctx_q.n_digits);
    pk->q_minus_2_bits = r_mpint_bits_used (&q_minus_2);
    pk->q_bits = r_mpint_bits_used (pk->q);

    r_mpint_fe_from_mpint (&x_fe, pk->x, pk->ctx_q.n_digits);
    r_mpint_fe_mont_in (&pk->x_M, &x_fe, &pk->mont_r_sq_q, &pk->ctx_q);
    r_memclear_secure (&x_fe, sizeof (x_fe));
    ok = TRUE;
  }
  r_mpint_clear (&q_minus_2);
  return ok;
}

static rboolean
r_dsa_builtin_setup (rpointer state, const RDsaKeyParams * params)
{
  RDsaBuiltin * pk = state;

  pk->p = params->p;
  pk->q = params->q;
  pk->g = params->g;
  pk->y = params->y;
  pk->x = params->x;
  return pk->x == NULL || r_dsa_priv_key_precompute_cache (pk);
}

static RCryptoResult
r_dsa_builtin_sign (rconstpointer state, RPrng * prng,
    const ruint8 * hash, rsize hashsize, ruint8 * sig, rsize * sigsize)
{
  const RDsaBuiltin * pk = state;
  rmpint k, r, s, z;
  RMpintFE k_fe, k_M, kinv_M, z_fe, z_M, r_fe, r_M;
  RMpintFE xr_M, zr_M, s_M, s_fe;
  ruint8 id = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE);
  RAsn1BinEncoder * enc = NULL;
  ruint8 * sigbuf = NULL;
  rsize qbytes, kbytes, sigbufsize;
  ruint8 * kbuf;
  ruint tries;
  rboolean ok = FALSE;
  RCryptoResult ret;

  if (prng == NULL) {
    if ((prng = r_prng_new_crypto ()) == NULL)
      return R_CRYPTO_ERROR;
  } else {
    r_prng_ref (prng);
  }

  /* Sample 64 extra bits beyond q before reducing — FIPS 186-4
   * Appendix B.2.1's "Extra Random Bits" technique. Reducing N+64
   * uniform bits modulo q drops the resulting bias on k from
   * (2^N - q)/2^N down to ~2^-64, which is cryptographically
   * negligible. The naive "sample N bits then reduce" approach skews
   * the low end of [1, q-1] in a way that leaks a fraction of a bit
   * per signature and stacks across many signatures. */
  qbytes = (r_mpint_bits_used (pk->q) + 7) / 8;
  kbytes = qbytes + 8;
  kbuf = r_alloca (kbytes);

  /* k is the per-signature secret nonce; everything derived from it
   * (kinv_M, s_M, the FE temporaries) is equally sensitive. The
   * rmpints want secure-clear so they don't linger in freed heap;
   * the inline-storage FEs get memclear_secure'd at function exit.
   * The mod-q Montgomery context and x_M are precomputed in the key
   * state so this function doesn't pay the setup cost per signature. */
  r_mpint_init_secure (&k);
  r_mpint_init (&r);
  r_mpint_init (&s);
  r_dsa_hash_to_mpint (&z, pk->q, hash, hashsize);
  if (r_mpint_isoom (&z))
    goto cleanup;

  /* z is loop-invariant - it depends only on the hash input, not on
   * k - so the FE / Mont lift happens once outside the retry. */
  r_mpint_fe_from_mpint (&z_fe, &z, pk->ctx_q.n_digits);
  r_mpint_fe_mont_in (&z_M, &z_fe, &pk->mont_r_sq_q, &pk->ctx_q);

  for (tries = 0; ; tries++) {
    /* A q of real size gives a zero about never, but made-up parameters may always do. */
    if (tries == R_DSA_SIGN_TRIES)
      goto cleanup;
    if (!r_prng_fill (prng, kbuf, kbytes))
      goto cleanup;
    r_mpint_set_binary (&k, kbuf, kbytes);
    if (!r_mpint_mod (&k, &k, pk->q))
      goto cleanup;
    if (r_mpint_iszero (&k))
      continue;

    /* r = (g^k mod p) mod q. The CT expmod processes exactly
     * bit_count(q) bits of k regardless of k's actual value, so the
     * iteration count doesn't leak k's bit length. */
    if (!r_mpint_expmod_ct (&r, pk->g, &k, pk->p, pk->q_bits) ||
        !r_mpint_mod (&r, &r, pk->q))
      goto cleanup;
    if (r_mpint_iszero (&r))
      continue;

    /* CT s = k^-1 * (z + x*r) mod q. All arithmetic runs through the
     * fixed-width FE primitives; k^-1 uses Fermat instead of the
     * extended-Euclidean ladder so the inversion itself no longer
     * leaks k. The multiplicative blinding the old path used as
     * defence-in-depth is dropped - the CT inverter is the actual
     * fix. */
    r_mpint_fe_from_mpint (&k_fe, &k, pk->ctx_q.n_digits);
    r_mpint_fe_from_mpint (&r_fe, &r, pk->ctx_q.n_digits);
    r_mpint_fe_mont_in (&k_M, &k_fe, &pk->mont_r_sq_q, &pk->ctx_q);
    r_mpint_fe_mont_in (&r_M, &r_fe, &pk->mont_r_sq_q, &pk->ctx_q);
    r_mpint_fe_invmod_mont (&kinv_M, &k_M, &pk->q_minus_2_fe,
        pk->q_minus_2_bits, &pk->mont_r_sq_q, &pk->ctx_q);
    r_mpint_fe_mul_mont (&xr_M, &pk->x_M, &r_M, &pk->ctx_q);
    r_mpint_fe_add (&zr_M, &z_M, &xr_M, &pk->ctx_q);
    r_mpint_fe_mul_mont (&s_M, &kinv_M, &zr_M, &pk->ctx_q);
    r_mpint_fe_mont_out (&s_fe, &s_M, &pk->ctx_q);
    if (!r_mpint_fe_to_mpint (&s, &s_fe, pk->ctx_q.n_digits))
      goto cleanup;
    if (!r_mpint_iszero (&s))
      break;
  }

  /* Dss-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER } */
  if ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)) == NULL)
    goto cleanup;
  if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) != R_ASN1_ENCODER_OK)
    goto cleanup;
  if (r_asn1_bin_encoder_add_integer_mpint (enc, &r) != R_ASN1_ENCODER_OK ||
      r_asn1_bin_encoder_add_integer_mpint (enc, &s) != R_ASN1_ENCODER_OK) {
    r_asn1_bin_encoder_end_constructed (enc);
    goto cleanup;
  }
  r_asn1_bin_encoder_end_constructed (enc);

  if ((sigbuf = r_asn1_bin_encoder_get_data (enc, &sigbufsize)) == NULL)
    goto cleanup;

  if (*sigsize < sigbufsize) {
    ret = R_CRYPTO_BUFFER_TOO_SMALL;
    goto cleanup_with_ret;
  }
  r_memcpy (sig, sigbuf, sigbufsize);
  *sigsize = sigbufsize;
  ok = TRUE;

cleanup:
  ret = ok ? R_CRYPTO_OK : R_CRYPTO_SIGN_FAILED;
cleanup_with_ret:
  r_free (sigbuf);
  if (enc != NULL) r_asn1_bin_encoder_unref (enc);
  r_mpint_clear (&k);
  r_mpint_clear (&r);
  r_mpint_clear (&s);
  r_mpint_clear (&z);
  /* Inline-storage FE temporaries derived from k live on the stack
   * and would survive the function frame until overwritten; wipe
   * them explicitly so they don't leak into a later allocation. The
   * cached fields are wiped with the key state. */
  r_memclear_secure (kbuf, kbytes);
  r_memclear_secure (&k_fe, sizeof (k_fe));
  r_memclear_secure (&k_M, sizeof (k_M));
  r_memclear_secure (&kinv_M, sizeof (kinv_M));
  r_memclear_secure (&z_fe, sizeof (z_fe));
  r_memclear_secure (&z_M, sizeof (z_M));
  r_memclear_secure (&r_fe, sizeof (r_fe));
  r_memclear_secure (&r_M, sizeof (r_M));
  r_memclear_secure (&xr_M, sizeof (xr_M));
  r_memclear_secure (&zr_M, sizeof (zr_M));
  r_memclear_secure (&s_M, sizeof (s_M));
  r_memclear_secure (&s_fe, sizeof (s_fe));
  r_prng_unref (prng);
  return ret;
}

static RCryptoResult
r_dsa_builtin_verify (rconstpointer state, const ruint8 * hash, rsize hashsize,
    rconstpointer sig, rsize sigsize, const rmpint * r, const rmpint * s)
{
  const RDsaBuiltin * pk = state;
  rmpint z, w, u1, u2, gu1, yu2, v;
  RCryptoResult ret = R_CRYPTO_VERIFY_FAILED;

  (void) sig;
  (void) sigsize;

  r_dsa_hash_to_mpint (&z, pk->q, hash, hashsize);
  r_mpint_init (&w);
  r_mpint_init (&u1);
  r_mpint_init (&u2);
  r_mpint_init (&gu1);
  r_mpint_init (&yu2);
  r_mpint_init (&v);

  /* v = ((g^u1 * y^u2) mod p) mod q  where u1 = z*w, u2 = r*w, w = s^-1 mod q */
  if (r_mpint_invmod (&w, s, pk->q) && !r_mpint_iszero (&w) &&
      r_mpint_mul (&u1, &z, &w) && r_mpint_mod (&u1, &u1, pk->q) &&
      r_mpint_mul (&u2, r, &w) && r_mpint_mod (&u2, &u2, pk->q) &&
      r_mpint_expmod (&gu1, pk->g, &u1, pk->p) &&
      r_mpint_expmod (&yu2, pk->y, &u2, pk->p) &&
      r_mpint_mul (&v, &gu1, &yu2) &&
      r_mpint_mod (&v, &v, pk->p) &&
      r_mpint_mod (&v, &v, pk->q) &&
      r_mpint_cmp (&v, r) == 0) {
    ret = R_CRYPTO_OK;
  }

  r_mpint_clear (&z);
  r_mpint_clear (&w);
  r_mpint_clear (&u1);
  r_mpint_clear (&u2);
  r_mpint_clear (&gu1);
  r_mpint_clear (&yu2);
  r_mpint_clear (&v);

  return ret;
}

/* Search for an L-bit prime p such that q divides (p-1).
 * Picks a random even (L-N)-bit multiplier m, sets p = m*q + 1, and
 * keeps retrying until both length and primality match. With ~1/L
 * prime density the expected iteration count is O(L), each iteration
 * dominated by the Miller-Rabin probability tests on the candidate. */
/* Two-stage primality: first the small-witness sieve via the public
 * isprime_t (cheap rejection of most composites), then random-witness
 * Miller-Rabin against the prng. r_mpint_gen_prime's non-safe path
 * uses only the small-witness stage, which can let crafted pseudo-
 * primes through; for DSA we need p with p-1 divisible by q to give
 * a group of exact order q, so a single non-prime slipping through
 * breaks the math (g^q !≡ 1 mod p). */
static RMpintPrimeTest
r_dsa_strong_isprime (const rmpint * p, RPrng * prng)
{
  RMpintPrimeTest ret = r_mpint_isprime_t (p, 8);

  return ret > R_MPINT_NON_PRIME ? r_mpint_prime_miller_rabin_full (p, prng) : ret;
}

static rboolean
r_dsa_gen_prime_p (rmpint * p, const rmpint * q, rsize L, RPrng * prng)
{
  rmpint m;
  rsize N = r_mpint_bits_used (q);
  rsize mbytes;
  ruint8 * mbuf;
  RMpintPrimeTest test;

  if (L <= N)
    return FALSE;

  mbytes = (L - N + 7) / 8;
  mbuf = r_alloca (mbytes);
  r_mpint_init (&m);

  for (;;) {
    if (!r_prng_fill (prng, mbuf, mbytes))
      break;
    /* Force m even so m * q is even and p = m * q + 1 is odd. */
    mbuf[mbytes - 1] &= 0xfe;
    r_mpint_set_binary (&m, mbuf, mbytes);
    if (!r_mpint_mul (p, &m, q) || !r_mpint_add_i32 (p, p, 1))
      break;
    /* Reject candidates that fall short of L bits (m * q happened
     * to land below 2^(L-1)). Statistically ~50% of samples make
     * the cut and we move on to the expensive primality test. */
    if (r_mpint_bits_used (p) != L)
      continue;
    if ((test = r_dsa_strong_isprime (p, prng)) > R_MPINT_NON_PRIME) {
      r_mpint_clear (&m);
      return TRUE;
    }
    if (test < R_MPINT_NON_PRIME)
      break;
  }

  r_mpint_clear (&m);
  return FALSE;
}

/* FIPS 186-4 §A.2.1 — pick g of order q in (Z/pZ)*: sample h in
 * [2, p-2], compute g = h^((p-1)/q) mod p, retry while g == 1. */
static rboolean
r_dsa_gen_generator (rmpint * g, const rmpint * p, const rmpint * q,
    RPrng * prng)
{
  rmpint e, h, pm1;
  rsize pbytes = (r_mpint_bits_used (p) + 7) / 8;
  ruint8 * hbuf;
  rboolean ok = FALSE;

  r_mpint_init (&e);
  r_mpint_init (&h);
  r_mpint_init (&pm1);
  hbuf = r_alloca (pbytes);

  /* Two-step compute to dodge aliasing: r_mpint_div doesn't take its
   * numerator and quotient as the same mpint. */
  if (!r_mpint_sub_i32 (&pm1, p, 1) || !r_mpint_div (&e, NULL, &pm1, q))
    goto out;

  for (;;) {
    if (!r_prng_fill (prng, hbuf, pbytes))
      break;
    r_mpint_set_binary (&h, hbuf, pbytes);
    if (!r_mpint_mod (&h, &h, p))
      break;
    if (r_mpint_cmp_i32 (&h, 2) < 0)
      continue;
    if (!r_mpint_expmod (g, &h, &e, p))
      break;
    if (r_mpint_cmp_i32 (g, 1) != 0) {
      ok = TRUE;
      break;
    }
  }

out:
  r_mpint_clear (&e);
  r_mpint_clear (&h);
  r_mpint_clear (&pm1);
  return ok;
}

/* The iteration count depends on q only, not on x's bit length. */
static rboolean
r_dsa_builtin_public_from_private (const rmpint * p, const rmpint * q,
    const rmpint * g, const rmpint * x, rmpint * y)
{
  return r_mpint_expmod_ct (y, g, x, p, r_mpint_bits_used (q));
}

static rboolean
r_dsa_builtin_generate (rsize L, rsize N, RPrng * prng, const RDsaKeyGen * k)
{
  rsize xbytes;
  ruint8 * xbuf;
  rboolean ok;
  RMpintPrimeTest test;

  /* gen_prime uses the lenient small-witness sieve only; re-test with
   * random witnesses to catch the rare crafted-or-unlucky composite. */
  for (;;) {
    if (!r_mpint_gen_prime (k->q, N, prng))
      return FALSE;
    if ((test = r_dsa_strong_isprime (k->q, prng)) > R_MPINT_NON_PRIME)
      break;
    if (test < R_MPINT_NON_PRIME)
      return FALSE;
  }
  if (!r_dsa_gen_prime_p (k->p, k->q, L, prng))
    return FALSE;
  if (!r_dsa_gen_generator (k->g, k->p, k->q, prng))
    return FALSE;

  /* Defensive: assert g actually has order q. If p was prime and the
   * arithmetic was correct, g^q ≡ 1 mod p by Fermat — failure here
   * means either a composite slipped through both primality tests or
   * mpint arithmetic went sideways, and shipping such a key would
   * produce signatures that can't be verified. */
  {
    rmpint t;
    r_mpint_init (&t);
    ok = r_mpint_expmod (&t, k->g, k->q, k->p) &&
        r_mpint_cmp_i32 (&t, 1) == 0;
    r_mpint_clear (&t);
    if (!ok)
      return FALSE;
  }

  /* Sample x with "Extra Random Bits" (FIPS 186-4 §B.1.1): N+64 random
   * bits reduced mod q, reject 0. */
  xbytes = (N + 7) / 8 + 8;
  xbuf = r_alloca (xbytes);
  while ((ok = r_prng_fill (prng, xbuf, xbytes))) {
    r_mpint_set_binary (k->x, xbuf, xbytes);
    if (!(ok = r_mpint_mod (k->x, k->x, k->q)) || !r_mpint_iszero (k->x))
      break;
  }
  r_memclear_secure (xbuf, xbytes);
  return ok && r_dsa_builtin_public_from_private (k->p, k->q, k->g, k->x, k->y);
}

static const RDsaOps g__r_dsa_builtin_ops = {
  { sizeof (RDsaBuiltin), NULL },
  r_dsa_builtin_generate,
  r_dsa_builtin_public_from_private,
  r_dsa_builtin_setup,
  r_dsa_builtin_sign,
  r_dsa_builtin_verify,
};

const RDsaOps *
r_dsa_builtin_ops (void)
{
  return &g__r_dsa_builtin_ops;
}
