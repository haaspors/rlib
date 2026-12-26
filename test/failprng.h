/* RLIB test helper: a generator that works for a given number of draws and
 * then fails, for good or just once, to test what its users do about it.
 * Failing once shows a failure that is ignored, which failing for good may
 * hide behind the next one. */
#ifndef __R_TEST_FAIL_PRNG_H__
#define __R_TEST_FAIL_PRNG_H__

#include <rlib/rlib.h>

typedef struct {
  RPrng * src;
  rsize left;       /* draws that will still succeed */
  rsize failed;     /* draws that did not */
  rboolean once;
} RFailPrng;

static rboolean
r_fail_prng_draw (ruint64 * out, rpointer user)
{
  RFailPrng * f = user;

  if (f->left == 0 && !(f->once && f->failed > 0)) {
    f->failed++;
    return FALSE;
  }
  if (f->left > 0)
    f->left--;
  *out = r_prng_get_u64 (f->src);
  return TRUE;
}

static void
r_fail_prng_free (rpointer user)
{
  RFailPrng * f = user;

  r_prng_unref (f->src);
  f->src = NULL;
}

/* f must outlive the returned generator. */
static RPrng *
r_fail_prng_new (RFailPrng * f, rsize draws, rboolean once)
{
  RPrng * ret;

  f->left = draws;
  f->failed = 0;
  f->once = once;
  /* A seed that finds the primes of a key in few tries. */
  r_assert_cmpptr ((f->src = r_prng_new_mt_with_seed (24)), !=, NULL);
  r_assert_cmpptr ((ret = r_prng_new_custom (r_fail_prng_draw, f, r_fail_prng_free)), !=, NULL);
  return ret;
}

#endif /* __R_TEST_FAIL_PRNG_H__ */
