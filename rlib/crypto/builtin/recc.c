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

/* The curve, Q and d point into the front-end key, which outlives this
 * state. */
typedef struct {
  const REcurve * curve;
  const REcurveAffinePoint * Q;
  const rmpint * d;

  /* Mod-n Montgomery context cached for signing: precomputing the
   * ctx + R^2 + (n-2) Fermat exponent + d in Mont form means each
   * signature pays one fixed-iteration scalar-mul plus one CT
   * invmod_mont, with no per-call Mont setup. */
  RMpintFEMontCtx ctx_n;
  RMpintFE mont_r_sq_n;
  RMpintFE n_minus_2_fe;
  RMpintFE d_M;
  ruint n_minus_2_bits;
  rboolean has_ecdsa_cache;
} REccBuiltin;

/* Returns FALSE if the order n is even or oversized for the FE storage;
 * the key can then still verify and derive, it just can't sign. */
static rboolean
r_ecdsa_priv_key_precompute_cache (REccBuiltin * pk)
{
  rmpint n_minus_2;
  RMpintFE d_fe;
  rboolean ok = FALSE;

  if (!r_mpint_fe_mont_ctx_init (&pk->ctx_n, &pk->curve->n))
    return FALSE;
  if (!r_mpint_fe_compute_r_squared (&pk->mont_r_sq_n, &pk->curve->n,
        pk->ctx_n.n_digits))
    return FALSE;

  r_mpint_init (&n_minus_2);
  if (r_mpint_sub_i32 (&n_minus_2, &pk->curve->n, 2)) {
    r_mpint_fe_from_mpint (&pk->n_minus_2_fe, &n_minus_2, pk->ctx_n.n_digits);
    pk->n_minus_2_bits = r_mpint_bits_used (&n_minus_2);

    /* The front-end range-checked d to [1, n-1], so the FE conversion
     * + Mont lift below is well-defined. */
    r_mpint_fe_from_mpint (&d_fe, pk->d, pk->ctx_n.n_digits);
    r_mpint_fe_mont_in (&pk->d_M, &d_fe, &pk->mont_r_sq_n, &pk->ctx_n);
    r_memclear_secure (&d_fe, sizeof (d_fe));
    ok = TRUE;
  }
  r_mpint_clear (&n_minus_2);
  return ok;
}

static rboolean
r_ecc_builtin_setup (rpointer state, RCryptoAlgorithm algo, REcurveID id,
    const REcurve * curve, const REcurveAffinePoint * q, const rmpint * d)
{
  REccBuiltin * pk = state;

  (void) id;
  pk->curve = curve;
  pk->Q = q;
  pk->d = d;
  if (algo == R_CRYPTO_ALGO_ECDSA && d != NULL)
    pk->has_ecdsa_cache = r_ecdsa_priv_key_precompute_cache (pk);
  return TRUE;
}

static RCryptoResult
r_ecc_builtin_sign (rconstpointer state, RPrng * prng,
    const ruint8 * hash, rsize hashsize, ruint8 * sig, rsize * sigsize)
{
  const REccBuiltin * pk = state;
  REcurveAffinePoint kG;
  rmpint k, r, s, e;
  RMpintFE k_fe, k_M, kinv_M, e_fe, e_M, r_fe, r_M;
  RMpintFE dr_M, er_M, s_M, s_fe;
  ruint8 id = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE);
  RAsn1BinEncoder * enc = NULL;
  ruint8 * sigbuf = NULL;
  rsize nbytes, kbytes, sigbufsize;
  ruint8 * kbuf;
  rboolean ok = FALSE;
  RCryptoResult ret;

  if (R_UNLIKELY (!pk->has_ecdsa_cache))
    return R_CRYPTO_NOT_AVAILABLE;

  if (prng == NULL) {
    if ((prng = r_prng_new_crypto ()) == NULL)
      return R_CRYPTO_ERROR;
  } else {
    r_prng_ref (prng);
  }

  /* FIPS 186-4 Appendix B.5.1 "Extra Random Bits": sample N+64 uniform
   * bits and reduce mod n to drive the residual bias on k below 2^-64.
   * The naive "sample N bits then reduce" path skews the low end of
   * [1, n-1] and stacks across signatures - same fix DSA uses. */
  nbytes = (r_mpint_bits_used (&pk->curve->n) + 7) / 8;
  kbytes = nbytes + 8;
  kbuf = r_alloca (kbytes);

  r_mpint_init_secure (&k);
  r_mpint_init (&r);
  r_mpint_init (&s);
  r_dsa_hash_to_mpint (&e, &pk->curve->n, hash, hashsize);
  r_ecurve_point_init (&kG);
  if (r_mpint_isoom (&e))
    goto cleanup;

  /* e is loop-invariant (no dependency on k) so the FE / Mont lift is
   * a once-off above the retry. */
  r_mpint_fe_from_mpint (&e_fe, &e, pk->ctx_n.n_digits);
  r_mpint_fe_mont_in (&e_M, &e_fe, &pk->mont_r_sq_n, &pk->ctx_n);

  for (;;) {
    do {
      if (!r_prng_fill (prng, kbuf, kbytes))
        goto cleanup;
      r_mpint_set_binary (&k, kbuf, kbytes);
      if (!r_mpint_mod (&k, &k, &pk->curve->n))
        goto cleanup;
    } while (r_mpint_iszero (&k));

    /* r = x-coordinate of k*G mod n. The CT scalar-mul iterates a
     * fixed bit count (curve order's bit length + 1) regardless of
     * k's actual value, so the timing doesn't leak k's bit length. */
    if (!r_ecurve_point_scalar_mul (&kG, &k, &pk->curve->G, pk->curve))
      goto cleanup;
    if (kG.is_infinity)
      continue;
    if (!r_mpint_mod (&r, &kG.x, &pk->curve->n))
      goto cleanup;
    if (r_mpint_iszero (&r))
      continue;

    /* CT s = k^-1 * (e + d*r) mod n. Fermat inversion via the FE
     * primitives so k^-1 doesn't leak; same shape as the DSA s
     * computation (with d / n / e replacing x / q / z). */
    r_mpint_fe_from_mpint (&k_fe, &k, pk->ctx_n.n_digits);
    r_mpint_fe_from_mpint (&r_fe, &r, pk->ctx_n.n_digits);
    r_mpint_fe_mont_in (&k_M, &k_fe, &pk->mont_r_sq_n, &pk->ctx_n);
    r_mpint_fe_mont_in (&r_M, &r_fe, &pk->mont_r_sq_n, &pk->ctx_n);
    r_mpint_fe_invmod_mont (&kinv_M, &k_M, &pk->n_minus_2_fe,
        pk->n_minus_2_bits, &pk->mont_r_sq_n, &pk->ctx_n);
    r_mpint_fe_mul_mont (&dr_M, &pk->d_M, &r_M, &pk->ctx_n);
    r_mpint_fe_add (&er_M, &e_M, &dr_M, &pk->ctx_n);
    r_mpint_fe_mul_mont (&s_M, &kinv_M, &er_M, &pk->ctx_n);
    r_mpint_fe_mont_out (&s_fe, &s_M, &pk->ctx_n);
    if (!r_mpint_fe_to_mpint (&s, &s_fe, pk->ctx_n.n_digits))
      goto cleanup;
    if (!r_mpint_iszero (&s))
      break;
  }

  /* Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER } */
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
  r_mpint_clear (&e);
  r_ecurve_point_clear (&kG);
  /* Inline-storage FE temporaries derived from k live on the stack
   * and would survive the function frame until overwritten; wipe
   * them explicitly. The cached fields are wiped with the key state. */
  r_memclear_secure (kbuf, kbytes);
  r_memclear_secure (&k_fe, sizeof (k_fe));
  r_memclear_secure (&k_M, sizeof (k_M));
  r_memclear_secure (&kinv_M, sizeof (kinv_M));
  r_memclear_secure (&e_fe, sizeof (e_fe));
  r_memclear_secure (&e_M, sizeof (e_M));
  r_memclear_secure (&r_fe, sizeof (r_fe));
  r_memclear_secure (&r_M, sizeof (r_M));
  r_memclear_secure (&dr_M, sizeof (dr_M));
  r_memclear_secure (&er_M, sizeof (er_M));
  r_memclear_secure (&s_M, sizeof (s_M));
  r_memclear_secure (&s_fe, sizeof (s_fe));
  r_prng_unref (prng);
  return ret;
}

static RCryptoResult
r_ecc_builtin_verify (rconstpointer state, const ruint8 * hash, rsize hashsize,
    rconstpointer sig, rsize sigsize, const rmpint * r, const rmpint * s)
{
  const REccBuiltin * pk = state;
  rmpint e, w, u1, u2, x_mod_n;
  REcurveAffinePoint u1G, u2Q, P;
  RCryptoResult ret = R_CRYPTO_VERIFY_FAILED;

  (void) sig;
  (void) sigsize;

  r_dsa_hash_to_mpint (&e, &pk->curve->n, hash, hashsize);
  r_mpint_init (&w);
  r_mpint_init (&u1);
  r_mpint_init (&u2);
  r_mpint_init (&x_mod_n);
  r_ecurve_point_init (&u1G);
  r_ecurve_point_init (&u2Q);
  r_ecurve_point_init (&P);

  /* P = u1*G + u2*Q where u1 = e*w, u2 = r*w, w = s^-1 mod n. Valid
   * iff P is finite and P.x mod n == r. Variable-time throughout -
   * all inputs are public so no CT requirement. */
  if (r_mpint_invmod (&w, s, &pk->curve->n) &&
      r_mpint_mul (&u1, &e, &w) && r_mpint_mod (&u1, &u1, &pk->curve->n) &&
      r_mpint_mul (&u2, r, &w) && r_mpint_mod (&u2, &u2, &pk->curve->n) &&
      r_ecurve_point_scalar_mul (&u1G, &u1, &pk->curve->G, pk->curve) &&
      r_ecurve_point_scalar_mul (&u2Q, &u2, pk->Q, pk->curve) &&
      r_ecurve_point_add (&P, &u1G, &u2Q, pk->curve) &&
      !P.is_infinity &&
      r_mpint_mod (&x_mod_n, &P.x, &pk->curve->n) &&
      r_mpint_cmp (&x_mod_n, r) == 0) {
    ret = R_CRYPTO_OK;
  }

  r_mpint_clear (&e);
  r_mpint_clear (&w);
  r_mpint_clear (&u1);
  r_mpint_clear (&u2);
  r_mpint_clear (&x_mod_n);
  r_ecurve_point_clear (&u1G);
  r_ecurve_point_clear (&u2Q);
  r_ecurve_point_clear (&P);

  return ret;
}

static RCryptoResult
r_ecc_builtin_derive (rconstpointer state, const REcurveAffinePoint * peer,
    ruint8 * out)
{
  const REccBuiltin * pk = state;
  REcurveAffinePoint shared;
  RCryptoResult ret = R_CRYPTO_ERROR;

  r_ecurve_point_init (&shared);
  r_mpint_set_secure_clear (&shared.x);
  r_mpint_set_secure_clear (&shared.y);
  if (!r_ecurve_point_scalar_mul (&shared, pk->d, peer, pk->curve))
    goto cleanup;
  /* d * Q == infinity means peer chose a point of order dividing d -
   * shouldn't happen with a real Q in the prime-order subgroup, but
   * refuse rather than emit an all-zero secret. */
  if (shared.is_infinity) {
    ret = R_CRYPTO_INVAL;
    goto cleanup;
  }
  if (r_mpint_to_binary_with_size (&shared.x, out, pk->curve->coord_bytes))
    ret = R_CRYPTO_OK;

cleanup:
  r_ecurve_point_clear (&shared);
  return ret;
}

static rboolean
r_ecc_builtin_public_from_private (REcurveID id, const REcurve * curve,
    const rmpint * d, REcurveAffinePoint * q)
{
  (void) id;
  return r_ecurve_point_scalar_mul (q, d, &curve->G, curve) && !q->is_infinity;
}

/* Sample d in [1, n-1] by drawing an integer of the same byte length as
 * n and rejecting samples outside the range. For real curves with n close
 * to a power of two this converges immediately. */
static rboolean
r_ecc_builtin_generate (REcurveID id, const REcurve * curve, RPrng * prng,
    rmpint * d, REcurveAffinePoint * q)
{
  rsize dbytes = (r_mpint_bits_used (&curve->n) + 7) / 8;
  ruint8 * dbuf = r_alloca (dbytes);
  rboolean ok;

  while ((ok = r_prng_fill (prng, dbuf, dbytes))) {
    r_mpint_set_binary (d, dbuf, dbytes);
    if (!(ok = !r_mpint_isoom (d)))
      break;
    if (r_mpint_cmp_i32 (d, 1) >= 0 && r_mpint_cmp (d, &curve->n) < 0)
      break;
  }
  r_memclear_secure (dbuf, dbytes);
  return ok && r_ecc_builtin_public_from_private (id, curve, d, q);
}

static const REccOps g__r_ecc_builtin_ops = {
  { sizeof (REccBuiltin), NULL },
  NULL,
  r_ecc_builtin_generate,
  r_ecc_builtin_public_from_private,
  r_ecc_builtin_setup,
  r_ecc_builtin_sign,
  r_ecc_builtin_verify,
  r_ecc_builtin_derive,
};

const REccOps *
r_ecc_builtin_ops (void)
{
  return &g__r_ecc_builtin_ops;
}
