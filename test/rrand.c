#include <rlib/rlib.h>

#include "failprng.h"
#include "oomhook.h"

#if !defined (R_OS_WIN32)
#include <sys/wait.h>
#include <unistd.h>
#if defined (__linux__)
#include <sys/syscall.h>
#endif
#endif

RTEST (rrand, prng, RTEST_FAST)
{
  RPrng * prng;
  ruint64 s0, s1;

  /* This is a stupid test that just checks that two prng samples are different */
  /* This might be invalid for some prng implementations?!? */
  r_assert_cmpptr ((prng = r_rand_prng_new ()), !=, NULL);
  r_assert_cmpuint ((s0 = r_prng_get_u64 (prng)), !=, (s1 = r_prng_get_u64 (prng)));
  r_prng_unref (prng);
}
RTEST_END;

RTEST (rrand, entropy_fill, RTEST_FAST)
{
  ruint8 buffer[64];

  r_assert (!r_rand_entropy_fill (NULL, sizeof (buffer)));
  r_assert (!r_rand_entropy_fill (buffer, 0));
  r_assert (r_rand_entropy_fill (buffer, sizeof (buffer)));
}
RTEST_END;

/* The crypto PRNG can't go on without entropy, so a lack of memory must not look like that. */
RTEST (rrand, entropy_out_of_memory, RTEST_FAST)
{
  ruint8 buffer[64];
  rboolean ret;

  r_test_oom_install ();
  r_test_oom_arm (0);
  ret = r_rand_entropy_fill (buffer, sizeof (buffer));
  r_test_oom_disarm ();
  r_test_oom_uninstall ();
  r_assert (ret);
}
RTEST_END;

/* Count the set bits across a buffer and assert the ratio is close to
 * 1/2 -- a crude smoke test that the output is not obviously skewed. */
static void
r_test_assert_monobit (const ruint8 * buf, rsize size)
{
  rsize i, ones = 0, bits = size * 8;

  for (i = 0; i < size; i++)
    ones += RUINT8_POPCOUNT (buf[i]);

  /* Expect ones ~= bits/2; allow a wide 5% band so the test is not
   * flaky while still catching a stuck or constant generator. */
  r_assert_cmpuint (ones, >, bits / 2 - bits / 20);
  r_assert_cmpuint (ones, <, bits / 2 + bits / 20);
}

RTEST (rrand, prng_crypto, RTEST_FAST)
{
  RPrng * prng;
  ruint8 buffer[8192];

  r_assert_cmpptr ((prng = r_prng_new_crypto ()), !=, NULL);
  r_assert_cmpuint (r_prng_get_u64 (prng), !=, r_prng_get_u64 (prng));

  r_assert (r_prng_fill (prng, buffer, sizeof (buffer)));
  r_test_assert_monobit (buffer, sizeof (buffer));

  r_prng_unref (prng);
}
RTEST_END;

RTEST (rrand, prng_crypto_reseed, RTEST_FAST)
{
  RPrng * prng;
  ruint8 buffer[4096];
  rsize i;

  /* Draw past the reseed threshold (1 MiB) to exercise the
   * reseed-from-OS path inside the DRBG. */
  r_assert_cmpptr ((prng = r_prng_new_crypto ()), !=, NULL);
  for (i = 0; i < 320; i++)
    r_assert (r_prng_fill (prng, buffer, sizeof (buffer)));
  r_test_assert_monobit (buffer, sizeof (buffer));

  r_prng_unref (prng);
}
RTEST_END;

RTEST (rrand, prng_system, RTEST_FAST)
{
  RPrng * prng;
  ruint8 buffer[8192];

  r_assert_cmpptr ((prng = r_prng_new_system ()), !=, NULL);
  r_assert_cmpuint (r_prng_get_u64 (prng), !=, r_prng_get_u64 (prng));

  r_assert (r_prng_fill (prng, buffer, sizeof (buffer)));
  r_test_assert_monobit (buffer, sizeof (buffer));

  r_prng_unref (prng);
}
RTEST_END;

RTEST (rrand, fill_nonzero, RTEST_FAST)
{
  RPrng * prng;
  ruint8 buffer[4096];
  rsize i;

  r_assert (!r_prng_fill_nonzero (NULL, NULL, 0));
  r_assert (!r_prng_fill_nonzero (NULL, buffer, 0));

  r_assert_cmpptr ((prng = r_rand_prng_new ()), !=, NULL);
  r_assert (!r_prng_fill_nonzero (prng, NULL, 0));
  r_assert (!r_prng_fill_nonzero (prng, buffer, 0));
  r_assert (r_prng_fill_nonzero (prng, buffer, sizeof (buffer)));
  for (i = 0; i < sizeof (buffer); i++)
    r_assert_cmpuint (buffer[i], !=, 0);

  r_prng_unref (prng);
}
RTEST_END;

RTEST (rrand, fill_base64, RTEST_FAST)
{
  RPrng * prng;
  rchar buffer[4096];
  rsize i;

  r_assert (!r_prng_fill_base64 (NULL, NULL, 0));
  r_assert (!r_prng_fill_base64 (NULL, buffer, 0));

  r_assert_cmpptr ((prng = r_rand_prng_new ()), !=, NULL);
  r_assert (!r_prng_fill_base64 (prng, NULL, 0));
  r_assert (!r_prng_fill_base64 (prng, buffer, 0));
  r_assert (r_prng_fill_base64 (prng, buffer, sizeof (buffer)));
  for (i = 0; i < sizeof (buffer); i++)
    r_assert (r_base64_is_valid_char (buffer[i]));

  for (i = 1; i < 12; i++)
    r_assert (r_prng_fill_base64 (prng, buffer, i));
  r_prng_unref (prng);
}
RTEST_END;

#if !defined (R_OS_WIN32)
static pid_t
fork_plain (void)
{
  return fork ();
}

/* A fork that runs no atfork handlers. */
#if defined (__linux__) && defined (SYS_fork)
static pid_t
fork_raw (void)
{
  return (pid_t)syscall (SYS_fork);
}
#endif

RTEST (rrand, prng_crypto_fork, RTEST_FAST)
{
  static pid_t (* const forks[]) (void) = {
    fork_plain,
#if defined (__linux__) && defined (SYS_fork)
    fork_raw,
#endif
  };
  ruint i;

  for (i = 0; i < R_N_ELEMENTS (forks); i++) {
    RPrng * prng;
    ruint64 parent, child = 0;
    int fds[2], status;
    pid_t pid;

    r_assert_cmpptr ((prng = r_prng_new_crypto ()), !=, NULL);
    r_prng_get_u64 (prng);
    r_assert_cmpint (pipe (fds), ==, 0);
    r_assert_cmpint ((pid = forks[i] ()), >=, 0);
    if (pid == 0) {
      child = r_prng_get_u64 (prng);
      _exit (write (fds[1], &child, sizeof (child)) == sizeof (child) ? 0 : 1);
    }

    close (fds[1]);
    parent = r_prng_get_u64 (prng);
    r_assert_cmpint (read (fds[0], &child, sizeof (child)), ==, sizeof (child));
    r_assert_cmpint (waitpid (pid, &status, 0), ==, pid);
    r_assert_cmpuint (parent, !=, child);
    close (fds[0]);
    r_prng_unref (prng);
  }
}
RTEST_END;
#endif

typedef struct {
  ruint64 next;
  rsize freed;
} CountingPrng;

static rboolean
counting_prng_draw (ruint64 * out, rpointer user)
{
  *out = ((CountingPrng *) user)->next++;
  return TRUE;
}

static void
counting_prng_freed (rpointer user)
{
  ((CountingPrng *) user)->freed++;
}

RTEST (rrand, prng_custom, RTEST_FAST)
{
  CountingPrng c = { RUINT64_CONSTANT (0x0706050403020100), 0 };
  ruint64 expected[3], got[3] = { 0, };
  RPrng * prng;

  r_assert_cmpptr (r_prng_new_custom (NULL, &c, counting_prng_freed), ==, NULL);
  r_assert_cmpuint (c.freed, ==, 0);

  r_assert_cmpptr ((prng = r_prng_new_custom (counting_prng_draw, &c, counting_prng_freed)), !=, NULL);
  r_assert_cmpuint (r_prng_get_u64 (prng), ==, RUINT64_CONSTANT (0x0706050403020100));

  /* A partial draw at the end takes a whole one from the source. */
  expected[0] = c.next;
  expected[1] = c.next + 1;
  expected[2] = c.next + 2;
  r_assert (r_prng_fill (prng, (ruint8 *) got, 17));
  r_assert_cmpmem (got, ==, expected, 17);
  r_assert_cmpuint (c.next, ==, expected[2] + 1);

  r_prng_ref (prng);
  r_prng_unref (prng);
  r_assert_cmpuint (c.freed, ==, 0);
  r_prng_unref (prng);
  r_assert_cmpuint (c.freed, ==, 1);

  /* notify is optional. */
  r_assert_cmpptr ((prng = r_prng_new_custom (counting_prng_draw, &c, NULL)), !=, NULL);
  r_prng_unref (prng);
  r_assert_cmpuint (c.freed, ==, 1);
}
RTEST_END;

RTEST (rrand, prng_fill_reports_failure, RTEST_FAST)
{
  static const struct {
    rsize size;
    rsize draws;
    rsize draws64;
  } cases[] = {
    {  1, 1, 3 }, {  8, 1, 3 }, {  9, 2, 3 }, { 24, 3, 3 },
    { 32, 4, 3 }, { 33, 5, 6 }, { 64, 8, 6 },
  };
  RFailPrng f;
  RPrng * prng;
  ruint8 buf[64];
  rchar str[64];
  rboolean ok;
  rsize i, j;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    for (j = 0; j <= cases[i].draws; j++) {
      r_assert_cmpptr ((prng = r_fail_prng_new (&f, j, FALSE)), !=, NULL);
      r_assert_cmpint (r_prng_fill (prng, buf, cases[i].size), ==, j == cases[i].draws);
      r_assert_cmpuint (f.failed, ==, j == cases[i].draws ? 0 : 1);
      r_prng_unref (prng);

      /* Zero bytes may take more draws, never fewer. */
      r_assert_cmpptr ((prng = r_fail_prng_new (&f, j, FALSE)), !=, NULL);
      ok = r_prng_fill_nonzero (prng, buf, cases[i].size);
      r_assert_cmpint (ok, ==, f.failed == 0);
      r_assert (j == cases[i].draws || f.failed == 1);
      r_prng_unref (prng);
    }
    for (j = 0; j <= cases[i].draws64; j++) {
      r_assert_cmpptr ((prng = r_fail_prng_new (&f, j, FALSE)), !=, NULL);
      r_assert_cmpint (r_prng_fill_base64 (prng, str, cases[i].size), ==, j == cases[i].draws64);
      r_prng_unref (prng);
    }
  }
}
RTEST_END;

static rboolean
zeros_then_fail_draw (ruint64 * out, rpointer user)
{
  rsize * left = user;

  *out = 0;
  return (*left)-- > 0;
}

RTEST (rrand, prng_fill_nonzero_reports_late_failure, RTEST_FAST)
{
  ruint8 buf[8];
  rsize left = 4;
  RPrng * prng;

  /* The fill itself works; replacing the zero bytes runs dry. */
  r_assert_cmpptr ((prng = r_prng_new_custom (zeros_then_fail_draw, &left, NULL)), !=, NULL);
  r_assert (!r_prng_fill_nonzero (prng, buf, sizeof (buf)));
  r_prng_unref (prng);
}
RTEST_END;
