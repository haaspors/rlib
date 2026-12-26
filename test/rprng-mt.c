#include <rlib/rlib.h>

RTEST_STRESS (rprng_mt, get_slow, RTEST_SLOW)
{
  static const ruint64 seed[] = {
    RUINT64_CONSTANT (0x12345),
    RUINT64_CONSTANT (0x23456),
    RUINT64_CONSTANT (0x34567),
    RUINT64_CONSTANT (0x45678)
  };
  RPrng * prng = r_prng_new_mt_with_seed_array (seed, R_N_ELEMENTS (seed));
  ruint64 i, count = 1000, v;

  for (i = 0; i < count; i++)
    v = r_prng_get_u64 (prng);

  r_assert_cmpuint (v, ==, RUINT64_CONSTANT (994412663058993407));

  r_prng_unref (prng);
}
RTEST_END;

RTEST (rprng_mt, seed_array_reference, RTEST_FAST)
{
  static const ruint64 seed[] = {
    RUINT64_CONSTANT (0x12345),
    RUINT64_CONSTANT (0x23456),
    RUINT64_CONSTANT (0x34567),
    RUINT64_CONSTANT (0x45678)
  };
  /* The first and the last of the 312 words of the state, in three rounds. */
  static const struct {
    rsize idx;
    ruint64 v;
  } expected[] = {
    {   0, RUINT64_CONSTANT (7266447313870364031) },
    {   1, RUINT64_CONSTANT (4946485549665804864) },
    { 311, RUINT64_CONSTANT (15531278677382192198) },
    { 312, RUINT64_CONSTANT (3874303698666230242) },
    { 623, RUINT64_CONSTANT (2429517644459056881) },
    { 624, RUINT64_CONSTANT (14361215588101587430) },
  };
  RPrng * prng;
  rsize i, n = 0;
  ruint64 v = 0;

  r_assert_cmpptr ((prng = r_prng_new_mt_with_seed_array (seed, R_N_ELEMENTS (seed))), !=, NULL);
  for (i = 0; i < R_N_ELEMENTS (expected); i++) {
    for (; n <= expected[i].idx; n++)
      v = r_prng_get_u64 (prng);
    r_assert_cmpuint (v, ==, expected[i].v);
  }
  r_prng_unref (prng);
}
RTEST_END;

/* More words than the state has, all 64 bits of which matter. */
RTEST (rprng_mt, seed_long_array_reference, RTEST_FAST)
{
  ruint64 seed[700], v;
  RPrng * prng;
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (seed); i++)
    seed[i] = RUINT64_CONSTANT (0x9E3779B97F4A7C15) * (i + 1);

  r_assert_cmpptr ((prng = r_prng_new_mt_with_seed_array (seed, R_N_ELEMENTS (seed))), !=, NULL);
  v = r_prng_get_u64 (prng);
  r_assert_cmpuint (v, ==, RUINT64_CONSTANT (5162296389323343148));
  for (i = 1; i < 1000; i++)
    v = r_prng_get_u64 (prng);
  r_assert_cmpuint (v, ==, RUINT64_CONSTANT (17609779197816708969));
  r_prng_unref (prng);
}
RTEST_END;

RTEST (rprng_mt, seed_array_empty, RTEST_FAST)
{
  static const ruint64 seed[] = { 1 };

  r_assert_cmpptr (r_prng_new_mt_with_seed_array (NULL, 0), ==, NULL);
  r_assert_cmpptr (r_prng_new_mt_with_seed_array (NULL, 1), ==, NULL);
  r_assert_cmpptr (r_prng_new_mt_with_seed_array (seed, 0), ==, NULL);
}
RTEST_END;

RTEST (rprng_mt, seed_reference, RTEST_FAST)
{
  RPrng * prng;
  ruint64 v;
  int i;

  r_assert_cmpptr ((prng = r_prng_new_mt_with_seed (5489)), !=, NULL);
  v = r_prng_get_u64 (prng);
  r_assert_cmpuint (v, ==, RUINT64_CONSTANT (14514284786278117030));
  for (i = 1; i < 10000; i++)
    v = r_prng_get_u64 (prng);
  r_assert_cmpuint (v, ==, RUINT64_CONSTANT (9981545732273789042));
  r_prng_unref (prng);

  r_assert_cmpptr ((prng = r_prng_new_mt_with_seed (RUINT64_CONSTANT (0x9E3779B97F4A7C15))), !=, NULL);
  v = r_prng_get_u64 (prng);
  r_assert_cmpuint (v, ==, RUINT64_CONSTANT (18166583390611423225));
  r_prng_unref (prng);
}
RTEST_END;
