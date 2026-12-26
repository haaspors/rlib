/* RLIB - Convenience library for useful things
 * Copyright (C) 2015-2016  Haakon Sporsheim <haakon.sporsheim@gmail.com>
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
#include "rmpint-private.h"

#include <rlib/charset/rascii.h>

#include <rlib/rmem.h>
#include <rlib/rstr.h>

#include <stdarg.h>

/* Digits above dig_used are zero, for code that widens dig_used in place. */
static inline void
r_mpint_clear_tail (rmpint * mpi)
{
  r_memset (&mpi->data[mpi->dig_used], 0,
      (mpi->dig_alloc - mpi->dig_used) * sizeof (rmpint_digit));
}

rboolean
r_mpint_ensure_digits (rmpint * mpi, rsize digits)
{
  rmpint_digit * data;

  if (R_UNLIKELY (digits > RMPINT_MAX_DIGITS))
    return FALSE;

  digits = MAX (digits, 1) + RMPINT_DEF_DIGITS - 1;
  digits &= ~(rsize)(RMPINT_DEF_DIGITS - 1);
  if (digits > mpi->dig_alloc) {
    if (mpi->data != NULL && (mpi->flags & R_MPINT_FLAG_SECURE_CLEAR) != 0) {
      /* The old buffer might already hold a secret. r_realloc would
       * release it without wiping, leaving the secret behind in freed
       * heap memory. Manually copy + wipe + free instead. */
      if ((data = r_malloc (digits * sizeof (rmpint_digit))) != NULL) {
        r_memcpy (data, mpi->data, mpi->dig_alloc * sizeof (rmpint_digit));
        r_memclear_secure (mpi->data, mpi->dig_alloc * sizeof (rmpint_digit));
        r_free (mpi->data);
      }
    } else {
      data = r_realloc (mpi->data, digits * sizeof (rmpint_digit));
    }
    if (R_UNLIKELY (data == NULL))
      return r_mpint_set_oom (mpi);

    mpi->data = data;
    mpi->dig_alloc = (ruint16)digits;
    r_memset (&data[mpi->dig_used], 0,
        (digits - mpi->dig_used) * sizeof (rmpint_digit));
  }

  mpi->flags &= ~R_MPINT_FLAG_OOM;
  return TRUE;
}

rboolean
r_mpint_set_oom (rmpint * mpi)
{
  r_mpint_zero (mpi);
  mpi->flags |= R_MPINT_FLAG_OOM;
  return FALSE;
}

void
r_mpint_init_size (rmpint * mpi, ruint16 digits)
{
  r_memset (mpi, 0, sizeof (rmpint));
  r_mpint_ensure_digits (mpi, CLAMP (digits, RMPINT_DEF_DIGITS, RMPINT_MAX_DIGITS));
}

void
r_mpint_init_secure (rmpint * mpi)
{
  r_mpint_init (mpi);
  mpi->flags |= R_MPINT_FLAG_SECURE_CLEAR;
}

void
r_mpint_init_binary_secure (rmpint * mpi, rconstpointer data, rsize size)
{
  r_mpint_init_secure (mpi);
  r_mpint_set_binary (mpi, data, size);
}

void
r_mpint_init_copy_secure (rmpint * mpi, const rmpint * b)
{
  r_mpint_init_secure (mpi);
  r_mpint_set (mpi, b);
}

void
r_mpint_set_secure_clear (rmpint * mpi)
{
  if (mpi != NULL)
    mpi->flags |= R_MPINT_FLAG_SECURE_CLEAR;
}

/* Walk a NULL-terminated va_list of mpint sources, ORing in the
 * secure-clear flag on the first match. Caller passes the first
 * source separately so the standard va_start contract holds. */
static void
__r_mpint_propagate_secure (rmpint * dst, const rmpint * src1, va_list args)
{
  const rmpint * src = src1;
  while (src != NULL) {
    if ((src->flags & R_MPINT_FLAG_SECURE_CLEAR) != 0) {
      dst->flags |= R_MPINT_FLAG_SECURE_CLEAR;
      return;
    }
    src = va_arg (args, const rmpint *);
  }
}

void
r_mpint_init_from (rmpint * dst, const rmpint * src1, ...)
{
  va_list args;

  r_mpint_init (dst);

  va_start (args, src1);
  __r_mpint_propagate_secure (dst, src1, args);
  va_end (args);
}

void
r_mpint_init_size_from (rmpint * dst, ruint16 digits, const rmpint * src1, ...)
{
  va_list args;

  r_mpint_init_size (dst, digits);

  va_start (args, src1);
  __r_mpint_propagate_secure (dst, src1, args);
  va_end (args);
}

void
r_mpint_init_binary (rmpint * mpi, rconstpointer data, rsize size)
{
  r_memset (mpi, 0, sizeof (rmpint));
  r_mpint_set_binary (mpi, data, size);
}

void
r_mpint_init_str (rmpint * mpi, const rchar * str, const rchar ** endptr,
    ruint base)
{
  const rchar * ptr;
  ruint32 sign;

  r_mpint_init (mpi);

  if (endptr != NULL)
    *endptr = str;

  ptr = r_str_lwstrip (str);
  if (R_UNLIKELY (*ptr == 0))
    goto beach;

  if ((sign = (*ptr == '-')) || *ptr == '+')
    ptr++;

  if (*ptr == '0') {
    ptr++;
    if ((base == 0 || base == 16) && (*ptr == 'X' || *ptr == 'x')) {
      if (!r_ascii_isxdigit (ptr[1]))
        goto beach;
      base = 16;
      ptr++;
    } else if (base == 0) {
      if (*ptr < '0' || *ptr > '7')
        goto beach;
      base = 8;
    }
  } else if (base == 0) {
    base = 10;
  }

  while (*ptr != 0) {
    rchar c;

    if (r_ascii_isdigit (*ptr))       c = *ptr - '0';
    else if (r_ascii_islower (*ptr))  c = 10 + *ptr - 'a';
    else if (r_ascii_isupper (*ptr))  c = 10 + *ptr - 'A';
    else break;

    if ((ruint)c >= base)
      break;

    if (!r_mpint_mul_u32 (mpi, mpi, base) ||
        !r_mpint_add_u32 (mpi, mpi, (ruint)c))
      break;
    ptr++;
  }
  if (!r_mpint_iszero (mpi))
    mpi->sign = sign;

beach:
  if (endptr != NULL)
    *endptr = ptr;
}

void
r_mpint_init_copy (rmpint * dst, const rmpint * src)
{
  r_memcpy (dst, src, sizeof (rmpint));
  dst->data = NULL;
  if (src->dig_alloc > 0 && R_UNLIKELY ((dst->data = r_memdup (src->data,
            src->dig_alloc * sizeof (rmpint_digit))) == NULL)) {
    dst->dig_alloc = 0;
    r_mpint_set_oom (dst);
  }
}

void
r_mpint_clear (rmpint * mpi)
{
  if ((mpi->flags & R_MPINT_FLAG_SECURE_CLEAR) != 0 && mpi->data != NULL)
    r_memclear_secure (mpi->data, mpi->dig_alloc * sizeof (rmpint_digit));
  r_free (mpi->data);
  r_memset (mpi, 0, sizeof (rmpint));
}


static void
r_mpint_to_binary_copy (ruint8 * dst, const rmpint * mpi, rsize size)
{
  while (size-- > 0)
    *dst++ = (ruint8)(mpi->data[size / sizeof (rmpint_digit)] >>
        (size % sizeof (rmpint_digit) * 8));
}

ruint8 *
r_mpint_to_binary_new (const rmpint * mpi, rsize * size)
{
  ruint8 * ret;

  if (R_LIKELY (mpi != NULL && !r_mpint_isoom (mpi) && size != NULL)) {
    *size = r_mpint_digits_used (mpi) * sizeof (rmpint_digit);
    if ((ret = r_malloc (*size)) != NULL) {
      if (!r_mpint_to_binary (mpi, ret, size)) {
        r_free (ret);
        ret = NULL;
      }
    }
  } else {
    ret = NULL;
  }

  return ret;
}

rboolean
r_mpint_to_binary (const rmpint * mpi, ruint8 * bin, rsize * size)
{
  if (R_LIKELY (mpi != NULL && !r_mpint_isoom (mpi) && bin != NULL && size != NULL)) {
    *size = r_mpint_bytes_used (mpi);
    r_mpint_to_binary_copy (bin, mpi, *size);
    return TRUE;
  }

  return FALSE;
}

rboolean
r_mpint_to_binary_with_size (const rmpint * mpi, ruint8 * bin, rsize size)
{
  if (R_LIKELY (mpi != NULL && !r_mpint_isoom (mpi) && bin != NULL)) {
    rsize used = r_mpint_bytes_used (mpi);
    if (size >= used) {
      rsize prefix = size - used;

      r_memset (bin, 0, prefix);
      r_mpint_to_binary_copy (bin + prefix, mpi, used);
      return TRUE;
    }
  }

  return FALSE;
}

rchar *
r_mpint_to_str (const rmpint * mpi)
{
  rchar * ret;
  const int base = 16;
  const int bc = 4;
  const rchar prefix[] = "0x";

  /* This only supports base with power of two */
  if (mpi != NULL && !r_mpint_isoom (mpi)) {
    if ((ret = r_mem_new_n (rchar, 4 + mpi->dig_used * sizeof (rmpint_digit) * 2)) != NULL) {
      rchar * ptr = ret;
      if (R_LIKELY (mpi->dig_used > 0)) {
        rsize j, i = mpi->dig_used;

        ptr = r_stpcpy (ptr, prefix);
        while (i-- > 0) {
          rmpint_digit digit = r_mpint_get_digit (mpi, i);
          for (j = sizeof (rmpint_digit) * 8; j > 0; j -= bc) {
            ruint8 bits = (digit >> (j - bc)) & (base - 1);

            if (bits <= 9)
              *ptr++ = '0' + bits;
            else
              *ptr++ = 'a' - 10 + bits;
          }
        }
      }
      *ptr++ = 0;
    }
  } else {
    ret = NULL;
  }

  return ret;
}

const rmpint_digit r_mpint_primes[RMPINT_N_PRIMES] = {
  0x0002, 0x0003, 0x0005, 0x0007, 0x000b, 0x000d, 0x0011, 0x0013,
  0x0017, 0x001d, 0x001f, 0x0025, 0x0029, 0x002b, 0x002f, 0x0035,
  0x003b, 0x003d, 0x0043, 0x0047, 0x0049, 0x004f, 0x0053, 0x0059,
  0x0061, 0x0065, 0x0067, 0x006b, 0x006d, 0x0071, 0x007f, 0x0083,
  0x0089, 0x008b, 0x0095, 0x0097, 0x009d, 0x00a3, 0x00a7, 0x00ad,
  0x00b3, 0x00b5, 0x00bf, 0x00c1, 0x00c5, 0x00c7, 0x00d3, 0x00df,
  0x00e3, 0x00e5, 0x00e9, 0x00ef, 0x00f1, 0x00fb, 0x0101, 0x0107,
  0x010d, 0x010f, 0x0115, 0x0119, 0x011b, 0x0125, 0x0133, 0x0137,
  0x0139, 0x013d, 0x014b, 0x0151, 0x015b, 0x015d, 0x0161, 0x0167,
  0x016f, 0x0175, 0x017b, 0x017f, 0x0185, 0x018d, 0x0191, 0x0199,
  0x01a3, 0x01a5, 0x01af, 0x01b1, 0x01b7, 0x01bb, 0x01c1, 0x01c9,
  0x01cd, 0x01cf, 0x01d3, 0x01df, 0x01e7, 0x01eb, 0x01f3, 0x01f7,
  0x01fd, 0x0209, 0x020b, 0x021d, 0x0223, 0x022d, 0x0233, 0x0239,
  0x023b, 0x0241, 0x024b, 0x0251, 0x0257, 0x0259, 0x025f, 0x0265,
  0x0269, 0x026b, 0x0277, 0x0281, 0x0283, 0x0287, 0x028d, 0x0293,
  0x0295, 0x02a1, 0x02a5, 0x02ab, 0x02b3, 0x02bd, 0x02c5, 0x02cf,
  0x02d7, 0x02dd, 0x02e3, 0x02e7, 0x02ef, 0x02f5, 0x02f9, 0x0301,
  0x0305, 0x0313, 0x031d, 0x0329, 0x032b, 0x0335, 0x0337, 0x033b,
  0x033d, 0x0347, 0x0355, 0x0359, 0x035b, 0x035f, 0x036d, 0x0371,
  0x0373, 0x0377, 0x038b, 0x038f, 0x0397, 0x03a1, 0x03a9, 0x03ad,
  0x03b3, 0x03b9, 0x03c7, 0x03cb, 0x03d1, 0x03d7, 0x03df, 0x03e5,
  0x03f1, 0x03f5, 0x03fb, 0x03fd, 0x0407, 0x0409, 0x040f, 0x0419,
  0x041b, 0x0425, 0x0427, 0x042d, 0x043f, 0x0443, 0x0445, 0x0449,
  0x044f, 0x0455, 0x045d, 0x0463, 0x0469, 0x047f, 0x0481, 0x048b,
  0x0493, 0x049d, 0x04a3, 0x04a9, 0x04b1, 0x04bd, 0x04c1, 0x04c7,
  0x04cd, 0x04cf, 0x04d5, 0x04e1, 0x04eb, 0x04fd, 0x04ff, 0x0503,
  0x0509, 0x050b, 0x0511, 0x0515, 0x0517, 0x051b, 0x0527, 0x0529,
  0x052f, 0x0551, 0x0557, 0x055d, 0x0565, 0x0577, 0x0581, 0x058f,
  0x0593, 0x0595, 0x0599, 0x059f, 0x05a7, 0x05ab, 0x05ad, 0x05b3,
  0x05bf, 0x05c9, 0x05cb, 0x05cf, 0x05d1, 0x05d5, 0x05db, 0x05e7,
  0x05f3, 0x05fb, 0x0607, 0x060d, 0x0611, 0x0617, 0x061f, 0x0623,
  0x062b, 0x062f, 0x063d, 0x0641, 0x0647, 0x0649, 0x064d, 0x0653
};

RMpintPrimeTest
r_mpint_prime_miller_rabin (const rmpint * n, const rmpint * a)
{
  rmpint n1, r, y;
  ruint32 s, j;
  RMpintPrimeTest ret;

  r_mpint_init_copy (&n1, n);
  if (!r_mpint_sub_u32 (&n1, &n1, 1)) {
    r_mpint_clear (&n1);
    return R_MPINT_ERROR;
  }

  r_mpint_init (&y);
  r_mpint_init_copy (&r, &n1);

  /* n - 1 = 2**s * r ===> r = (n - 1) / 2**s */
  s = r_mpint_ctz (&n1);
  if (!r_mpint_shr (&r, &r, s))
    goto error;

  if (!r_mpint_expmod (&y, a, &r, n))
    goto error;

  if (r_mpint_cmp (&y, &n1) != 0 && r_mpint_ucmp_u32 (&y, 1) != 0) {
    for (j = 1; j < s && r_mpint_cmp (&y, &n1) != 0; j++) {
      if (!r_mpint_mulmod (&y, &y, &y, n))
        goto error;

      if (r_mpint_ucmp_u32 (&y, 1) == 0) {
        ret = R_MPINT_NON_PRIME;
        goto cleanup;
      }
    }

    if (r_mpint_cmp (&y, &n1) != 0)
      ret = R_MPINT_NON_PRIME;
    else
      ret = R_MPINT_POSSIBLE_PRIME;
  } else {
    ret = R_MPINT_CERTAIN_PRIME;
  }

cleanup:
  r_mpint_clear (&n1);
  r_mpint_clear (&r);
  r_mpint_clear (&y);
  return ret;
error:
  ret = R_MPINT_ERROR;
  goto cleanup;
}

RMpintPrimeTest
r_mpint_prime_miller_rabin_full (const rmpint * n, RPrng * prng)
{
  ruint rounds, i, bits;
  rmpint a, n1, r;
  ruint32 s, j;
  rsize size;
  ruint8 * tmp;
  RMpintPrimeTest ret;

  r_mpint_init_copy (&n1, n);
  if (!r_mpint_sub_u32 (&n1, &n1, 1)) {
    r_mpint_clear (&n1);
    return R_MPINT_ERROR;
  }

  r_mpint_init (&a);
  r_mpint_init_copy (&r, &n1);

  /* n - 1 = 2**s * r ===> r = (n - 1) / 2**s */
  s = r_mpint_ctz (&n1);
  if (!r_mpint_shr (&r, &r, s))
    goto error;

  bits = r_mpint_bits_used (n);
  size = (bits >> 3) + ((bits & 7) ? 1 : 0);
  tmp = r_alloca (size);

  if (bits >= 1300)     rounds =  2;
  else if (bits >= 850) rounds =  3;
  else if (bits >= 650) rounds =  4;
  else if (bits >= 350) rounds =  8;
  else if (bits >= 250) rounds = 12;
  else if (bits >= 150) rounds = 18;
  else                  rounds = 27;

  bits = r_mpint_bits_used (&n1);
  ret = R_MPINT_POSSIBLE_PRIME;
  for (i = 0; i < rounds; i++) {
    ruint abits;
    if (!r_prng_fill (prng, tmp, size))
      goto error;

    r_mpint_set_binary (&a, tmp, size);
    if (R_UNLIKELY (r_mpint_isoom (&a)))
      goto error;
    if ((abits = r_mpint_bits_used (&a)) > bits) {
      if (!r_mpint_shr (&a, &a, abits - bits))
        goto error;
    }
    /* r_mpint_set_binary clamps trailing zero digits, so an all-zero
     * tmp leaves dig_used == 0. The OR below sets data[0] but does
     * not restore dig_used, so without this nudge subsequent
     * dig_used-driven ops would still treat the witness as zero. */
    if (a.dig_used == 0)
      a.dig_used = 1;
    a.data[0] |= 3;
    if (r_mpint_cmp (&a, &n1) >= 0) {
      if (!r_mpint_shr (&a, &a, 1))
        goto error;
    }

    if (!r_mpint_expmod (&a, &a, &r, n))
      goto error;

    if (r_mpint_cmp (&a, &n1) == 0 || r_mpint_ucmp_u32 (&a, 1) == 0)
      continue;

    for (j = 1; j < s && r_mpint_cmp (&a, &n1) != 0; j++) {
      if (!r_mpint_mulmod (&a, &a, &a, n))
        goto error;

      if (r_mpint_ucmp_u32 (&a, 1) == 0) {
        ret = R_MPINT_NON_PRIME;
        goto cleanup;
      }
    }

    if (r_mpint_cmp (&a, &n1) != 0) {
      ret = R_MPINT_NON_PRIME;
      goto cleanup;
    }
  }

cleanup:
  r_mpint_clear (&n1);
  r_mpint_clear (&r);
  r_mpint_clear (&a);
  return ret;
error:
  ret = R_MPINT_ERROR;
  goto cleanup;
}

rboolean
r_mpint_gen_prime_full (rmpint * mpi, rsize bits, rboolean safe, RPrng * prng)
{
  rboolean ret = FALSE;
  if (R_LIKELY (mpi != NULL && prng != NULL &&
        bits > 2 && bits < RMPINT_MAX_DIGITS * sizeof (rmpint_digit) * 8)) {
    rsize size = (bits >> 3) + ((bits & 7) ? 1 : 0);
    ruint8 * tmp = r_alloca (size);

    if (r_prng_fill (prng, tmp, size)) {
      tmp[0] &= 0xff >> ((8 - (bits & 7)) & 7);
      tmp[0] |= 1 << ((bits - 1) & 7);

      if (!safe) {
        /* Two-phase per candidate: the small-primes sieve rejects
         * most composites cheaply, the Miller-Rabin confirmation
         * runs only when the sieve hasn't already disqualified the
         * candidate. The previous code routed every candidate
         * through r_mpint_isprime which forces 8 MR rounds on every
         * sieve-passer - thousands of 1024-bit expmods that only
         * need to happen once. Matches the safe-prime path below. */
        tmp[size - 1] |= 1;
        r_mpint_set_binary (mpi, tmp, size);
        while (TRUE) {
          RMpintPrimeTest t;
          if ((t = r_mpint_isprime_t (mpi, 0)) > R_MPINT_NON_PRIME &&
              (t = r_mpint_prime_miller_rabin_full (mpi, prng)) > R_MPINT_NON_PRIME) {
            ret = TRUE;
            break;
          }
          if (t != R_MPINT_NON_PRIME)
            break;
          r_mpint_add_u32 (mpi, mpi, 2);
        }
      } else {
        rmpint r, y;
        rboolean more;

        tmp[size - 1] |= 3;
        r_mpint_set_binary (mpi, tmp, size);
        r_mpint_init (&r);
        r_mpint_init (&y);

        /* Unless it is 2 modulo 3, either it or the half of it is divisible by 3, and so
         * are all that follow. */
        more = r_mpint_mod_i32 (&r, mpi, 3);
        if (r_mpint_iszero (&r))
          r_mpint_add_i32 (mpi, mpi, 8);
        else if (r_mpint_cmp_i32 (&r, 1) == 0)
          r_mpint_add_i32 (mpi, mpi, 4);

        r_mpint_shr (&y, mpi, 1);
        while (more) {
          RMpintPrimeTest t;
          if ((t = r_mpint_isprime_t (mpi, 0)) > R_MPINT_NON_PRIME &&
              (t = r_mpint_isprime_t (&y, 0)) > R_MPINT_NON_PRIME &&
              (t = r_mpint_prime_miller_rabin_full (mpi, prng)) > R_MPINT_NON_PRIME &&
              (t = r_mpint_prime_miller_rabin_full (&y, prng)) > R_MPINT_NON_PRIME) {
            ret = TRUE;
            break;
          }

          if (t != R_MPINT_NON_PRIME)
            break;

          r_mpint_add_i32 (mpi, mpi, 12);
          r_mpint_add_i32 (&y, &y, 6);
        }
        r_mpint_clear (&r);
        r_mpint_clear (&y);
      }
    }
  }

  return ret;
}

RMpintPrimeTest
r_mpint_isprime_t (const rmpint * mpi, ruint t)
{
  RMpintPrimeTest ret;
  rmpint a;
  ruint i;

  if (R_UNLIKELY (mpi == NULL || r_mpint_isoom (mpi)))
    return R_MPINT_ERROR;

  r_mpint_init (&a);
  if (R_UNLIKELY (r_mpint_isoom (&a)))
    goto error;
  r_mpint_set_u32 (&a, r_mpint_primes[0]);
  if (r_mpint_ucmp (mpi, &a) < 0)
    goto nonprime;

  r_mpint_set_u32 (&a, r_mpint_primes[R_N_ELEMENTS (r_mpint_primes) - 1]);
  if (r_mpint_ucmp (mpi, &a) <= 0) {
    int ll = 0, hh = R_N_ELEMENTS (r_mpint_primes);

    do {
      int cmpres;
      int idx = ll + ((hh - ll) / 2);
      r_mpint_set_u32 (&a, r_mpint_primes[idx]);
      if ((cmpres = r_mpint_ucmp (mpi, &a)) == 0)
        goto isprime;
      else if (cmpres < 0)
        hh = idx - 1;
      else
        ll = idx + 1;
    } while (ll < hh);
    if (ll == hh) {
      r_mpint_set_u32 (&a, r_mpint_primes[hh]);
      if (r_mpint_ucmp (mpi, &a) == 0)
        goto isprime;
    }
    goto nonprime;
  }

  for (i = 0; i < R_N_ELEMENTS (r_mpint_primes); i++) {
    if (!r_mpint_mod_u32 (&a, mpi, r_mpint_primes[i]))
      goto error;
    if (r_mpint_iszero (&a))
      goto nonprime;
  }

  ret = R_MPINT_POSSIBLE_PRIME;
  for (i = 0; i < t && i < R_N_ELEMENTS (r_mpint_primes); i++) {
    r_mpint_set_u32 (&a, r_mpint_primes[i]);
    if ((ret = r_mpint_prime_miller_rabin (mpi, &a)) != R_MPINT_POSSIBLE_PRIME)
      break;
  }

  r_mpint_clear (&a);
  return ret;
isprime:
  r_mpint_clear (&a);
  return R_MPINT_CERTAIN_PRIME;
nonprime:
  r_mpint_clear (&a);
  return R_MPINT_NON_PRIME;
error:
  r_mpint_clear (&a);
  return R_MPINT_ERROR;
}

void
r_mpint_zero (rmpint * mpi)
{
  mpi->dig_used = 0;
  mpi->sign = 0;
  mpi->flags &= ~R_MPINT_FLAG_OOM;
  if (mpi->data != NULL)
    r_memset (mpi->data, 0, mpi->dig_alloc * sizeof (rmpint_digit));
}

void
r_mpint_set (rmpint * mpi, const rmpint * b)
{
  if (R_UNLIKELY (mpi == b)) return;

  if (R_UNLIKELY (r_mpint_isoom (b))) {
    r_mpint_set_oom (mpi);
    return;
  }
  if (R_UNLIKELY (!r_mpint_ensure_digits (mpi, b->dig_used)))
    return;

  mpi->sign = b->sign;
  mpi->dig_used = b->dig_used;
  /* Sensitivity is sticky across copies: if the source carried a
   * secret, the destination now holds a copy of that secret and
   * needs the same wipe-on-clear treatment. Only propagates one way
   * (set never clears the flag) so a destination already marked
   * secure stays that way. */
  mpi->flags |= (b->flags & R_MPINT_FLAG_SECURE_CLEAR);
  r_memcpy (mpi->data, b->data, mpi->dig_used * sizeof (rmpint_digit));
  r_mpint_clear_tail (mpi);
}

void
r_mpint_set_binary (rmpint * mpi, rconstpointer data, rsize size)
{
  const ruint8 * src = data;
  rsize digits;

  digits = size / sizeof (rmpint_digit) + (size % sizeof (rmpint_digit) != 0);
  if (R_UNLIKELY (digits > RMPINT_MAX_DIGITS))
    digits = 0;
  if (R_UNLIKELY (!r_mpint_ensure_digits (mpi, MAX (digits, RMPINT_DEF_DIGITS))))
    return;
  if (digits == 0) {
    r_mpint_zero (mpi);
    return;
  }
  mpi->sign = 0;
  mpi->dig_used = (ruint16)digits;
  r_memset (mpi->data, 0, mpi->dig_alloc * sizeof (rmpint_digit));
  while (size-- > 0)
    mpi->data[size / sizeof (rmpint_digit)] |=
      (rmpint_digit)*src++ << (size % sizeof (rmpint_digit) * 8);
  r_mpint_clamp (mpi);
}

void
r_mpint_set_i32 (rmpint * mpi, rint32 value)
{
  if (R_UNLIKELY (!r_mpint_ensure_digits (mpi, 1)))
    return;

  r_memset (&mpi->data[1], 0, (mpi->dig_alloc - 1) * sizeof (rmpint_digit));
  mpi->dig_used = value != 0 ? 1 : 0;
  if ((mpi->sign = (value < 0)) == 0)
    mpi->data[0] = (ruint32)value;
  else
    mpi->data[0] = 0u - (ruint32)value;
}

void
r_mpint_set_u32 (rmpint * mpi, ruint32 value)
{
  if (R_UNLIKELY (!r_mpint_ensure_digits (mpi, 1)))
    return;

  mpi->data[0] = value;
  r_memset (&mpi->data[1], 0, (mpi->dig_alloc - 1) * sizeof (rmpint_digit));
  mpi->dig_used = value != 0 ? 1 : 0;
  mpi->sign = 0;
}

void
r_mpint_set_i64 (rmpint * mpi, rint64 value)
{
  if (value >= 0) {
    r_mpint_set_u64 (mpi, (ruint64)value);
  } else {
    r_mpint_set_u64 (mpi, RUINT64_CONSTANT (0) - (ruint64)value);
    mpi->sign = mpi->dig_used > 0;
  }
}

void
r_mpint_set_u64 (rmpint * mpi, ruint64 value)
{
  if (R_UNLIKELY (!r_mpint_ensure_digits (mpi, 2)))
    return;

  r_memset (&mpi->data[2], 0, (mpi->dig_alloc - 2) * sizeof (rmpint_digit));
  mpi->data[1] = (rmpint_digit)(value >> 32);
  mpi->data[0] = (rmpint_digit)(value & RUINT32_MAX);
  mpi->dig_used = 2;
  mpi->sign = 0;
  r_mpint_clamp (mpi);
}

void
r_mpint_swap_ct (rmpint * a, rmpint * b, ruint32 bit)
{
  /* Branchless conditional XOR-swap.
   *
   *   mask     = -bit       -> 0x00... when bit==0, 0xFF... when bit==1
   *   diff     = (a ^ b) & mask  -> 0 when no swap, (a^b) when swap
   *   a ^= diff;  b ^= diff;
   *
   * Apply to each field in turn, plus the data pointer (cast to
   * ruintptr so the XOR is well-defined on the integer
   * representation rather than the pointer value). The data buffer
   * itself stays in place - only the (a, b) -> buffer mapping
   * swaps - so cost is O(1) regardless of operand size, and an
   * attacker observing cache behaviour can't tell whether a swap
   * happened from where future loads come from.
   *
   * Unsigned negation gets the mask to the target width without an
   * intermediate type-promotion step that would zero-extend a
   * 32-bit "all-ones" into a ruintptr larger than 32 bits and
   * leave its upper half clear. */
  ruint32 mask32;
  ruintptr maskp;
  ruint32 d;
  ruintptr dp, pa, pb;

  if (R_UNLIKELY (a == NULL || b == NULL))
    return;

  mask32 = 0u - (ruint32)(bit & 1u);
  maskp  = (ruintptr)0 - (ruintptr)(bit & 1u);

  /* dig_alloc + dig_used pack into a ruint32 (each is ruint16, the
   * struct lays them adjacently). Swap them as a single word. */
  d = (((ruint32)a->dig_alloc << 16) | a->dig_used) ^
      (((ruint32)b->dig_alloc << 16) | b->dig_used);
  d &= mask32;
  a->dig_alloc ^= (ruint16)(d >> 16);
  a->dig_used  ^= (ruint16)(d);
  b->dig_alloc ^= (ruint16)(d >> 16);
  b->dig_used  ^= (ruint16)(d);

  d = (a->sign ^ b->sign) & mask32;
  a->sign ^= d;
  b->sign ^= d;

  d = (a->flags ^ b->flags) & mask32;
  a->flags ^= d;
  b->flags ^= d;

  pa = (ruintptr)a->data;
  pb = (ruintptr)b->data;
  dp = (pa ^ pb) & maskp;
  a->data = (rmpint_digit *)(pa ^ dp);
  b->data = (rmpint_digit *)(pb ^ dp);
}

ruint32
r_mpint_ctz (const rmpint * mpi)
{
  ruint16 i;

  for (i = 0; i < mpi->dig_used && r_mpint_get_digit (mpi, i) == 0; i++);
  return i * sizeof (rmpint_digit) * 8 + RUINT32_CTZ (r_mpint_get_digit (mpi, i));
}

int
r_mpint_cmp (const rmpint * a, const rmpint * b)
{
  int sa, sb;

  if (R_UNLIKELY (a == b)) return 0;
  if (R_UNLIKELY (a == NULL)) return -1;
  if (R_UNLIKELY (b == NULL)) return 1;
  if (R_UNLIKELY (r_mpint_isoom (a) || r_mpint_isoom (b))) return -1;

  if ((sa = r_mpint_isneg (a)) != (sb = r_mpint_isneg (b)))
    return sb - sa;
  /* The larger magnitude is the smaller of two negatives. */
  if (sa) {
    const rmpint * t = a;
    a = b;
    b = t;
  }
  if (a->dig_used != b->dig_used)
    return (int)a->dig_used - (int)b->dig_used;

  if (a->dig_used > 0) {
    ruint16 i;

    for (i = a->dig_used; i > 0; i--) {
      rint64 c = (rint64)a->data[i - 1] - (rint64)b->data[i - 1];
      if (c != 0)
        return c > 0 ? 1 : -1;
    }
  }
  return 0;
}

int
r_mpint_ucmp (const rmpint * a, const rmpint * b)
{
  if (R_UNLIKELY (a == b)) return 0;
  if (R_UNLIKELY (a == NULL)) return -1;
  if (R_UNLIKELY (b == NULL)) return 1;
  if (R_UNLIKELY (r_mpint_isoom (a) || r_mpint_isoom (b))) return -1;

  if (a->dig_used != b->dig_used)
    return (int)a->dig_used - (int)b->dig_used;

  if (a->dig_used > 0) {
    ruint16 i;
    for (i = a->dig_used; i > 0; i--) {
      rint64 c = (rint64)a->data[i - 1] - (rint64)b->data[i - 1];
      if (c != 0)
        return c > 0 ? 1 : -1;
    }
  }
  return 0;
}

int
r_mpint_cmp_i32 (const rmpint * a, rint32 b)
{
  rmpint mpi;
  rmpint_digit digit;

  mpi.dig_alloc = 0;
  mpi.flags = 0;
  mpi.data = &digit;
  if (b > 0) {
    mpi.sign = 0;
    mpi.dig_used = 1;
    digit = (rmpint_digit)b;
  } else if (b < 0) {
    mpi.sign = 1;
    mpi.dig_used = 1;
    digit = 0u - (rmpint_digit)b;
  } else {
    mpi.sign = 0;
    mpi.dig_used = 0;
    digit = (rmpint_digit)b;
  }

  return r_mpint_cmp (a, &mpi);
}

int
r_mpint_ucmp_u32 (const rmpint * a, ruint32 b)
{
  rint64 c;

  if (R_UNLIKELY (a == NULL || r_mpint_isoom (a))) return -1;

  if (b == 0)
    return (int)a->dig_used;
  if (a->dig_used != 1)
    return (int)a->dig_used - 1;
  if ((c = (rint64)a->data[0] - (rint64)b) != 0)
    return c > 0 ? 1 : -1;
  return 0;
}

rboolean
r_mpint_add_unsigned (rmpint * dst, const rmpint * a, const rmpint * b)
{
  rmpint_word w;
  const rmpint * add;
  ruint16 i, max;

  if (R_UNLIKELY (r_mpint_isoom (a) || r_mpint_isoom (b)))
    return r_mpint_set_oom (dst);

  max = MAX (a->dig_used, b->dig_used);
  if (!r_mpint_ensure_digits (dst, (rsize)max + 1))
    return FALSE;

  if (dst == a) {
    add = b;
  } else if (dst == b) {
    add = a;
  } else if (a->dig_used >= b->dig_used) {
    r_mpint_set (dst, b);
    add = a;
  } else {
    r_mpint_set (dst, a);
    add = b;
  }

  for (i = 0, w = 0; i < add->dig_used; i++) {
    w +=  ((rmpint_word)r_mpint_get_digit (dst, i)) +
          ((rmpint_word)r_mpint_get_digit (add, i));
    dst->data[i] = (rmpint_digit)w;
    w >>= sizeof (rmpint_digit) * 8;
  }
  for (; i < dst->dig_used; i++) {
    w += ((rmpint_word)r_mpint_get_digit (dst, i));
    dst->data[i] = (rmpint_digit)w;
    w >>= sizeof (rmpint_digit) * 8;
  }
  if (w > 0) dst->data[i++] = (rmpint_digit)w;
  dst->dig_used = i;
  r_memset (&dst->data[dst->dig_used], 0,
      (dst->dig_alloc - dst->dig_used) * sizeof (rmpint_digit));

  return TRUE;
}

/* NOTE: a MUST be bigger than b */
rboolean
r_mpint_sub_unsigned (rmpint * dst, const rmpint * a, const rmpint * b)
{
  rmpint_word w;
  ruint16 i;

  if (R_UNLIKELY (r_mpint_isoom (a) || r_mpint_isoom (b)))
    return r_mpint_set_oom (dst);
  if (!r_mpint_ensure_digits (dst, a->dig_used))
    return FALSE;

  for (i = 0, w = 0; i < b->dig_used; i++) {
    w = ((rmpint_word)r_mpint_get_digit (a, i)) -
        ((rmpint_word)r_mpint_get_digit (b, i)) - w;
    dst->data[i] = (rmpint_digit)w;
    w = (w >> (sizeof (rmpint_digit) * 8)) & 1;
  }

  for (; i < a->dig_used; i++) {
    w = ((rmpint_word)r_mpint_get_digit (a, i)) - w;
    dst->data[i] = (rmpint_digit)w;
    w = (w >> (sizeof (rmpint_digit) * 8)) & 1;
  }

  dst->dig_used = i;
  r_memset (&dst->data[i], 0, (dst->dig_alloc - i) * sizeof (rmpint_digit));
  r_mpint_clamp (dst);

  return TRUE;
}

rboolean
r_mpint_add (rmpint * dst, const rmpint * a, const rmpint * b)
{
  if (R_UNLIKELY (dst == NULL || a == NULL || b == NULL))
    return FALSE;

  if (a->sign == b->sign) {
    /* -a + -b = -(a + b) */
    /* +a + +b = +(a + b) */
    return r_mpint_add_unsigned (dst, a, b);
  } else if (r_mpint_ucmp (a, b) < 0) {
    /* -a + +b = +(b - a) === -1 + +2 = +1 */
    /* +a + -b = -(b - a) === +1 + -2 = -1 */
    dst->sign = b->sign;
    return r_mpint_sub_unsigned (dst, b, a);
  } else {
    /* -a + +b = -(a - b) === -2 + +1 = -1 */
    /* +a + -b = +(a - b) === +2 + -1 = +1 */
    dst->sign = a->sign;
    return r_mpint_sub_unsigned (dst, a, b);
  }
}

rboolean
r_mpint_add_i32 (rmpint * dst, const rmpint * a, rint32 b)
{
  if (b < 0)
    return r_mpint_sub_u32 (dst, a, 0u - (ruint32)b);
  return r_mpint_add_u32 (dst, a, (ruint32)b);
}

rboolean
r_mpint_add_u32 (rmpint * dst, const rmpint * a, ruint32 b)
{
  rmpint mpi;
  mpi.dig_alloc = 0;
  mpi.dig_used = b != 0 ? 1 : 0;
  mpi.sign = 0;
  mpi.flags = 0;
  mpi.data = &b;

  return r_mpint_add (dst, a, &mpi);
}

rboolean
r_mpint_sub (rmpint * dst, const rmpint * a, const rmpint * b)
{
  if (R_UNLIKELY (dst == NULL || a == NULL || b == NULL))
    return FALSE;

  if (a->sign != b->sign) {
    /* -a - +b = -(a + b) */
    /* +a - -b = +(a + b) */
    ruint32 sign = a->sign;
    if (!r_mpint_add_unsigned (dst, a, b))
      return FALSE;
    dst->sign = dst->dig_used > 0 ? sign : 0;
    return TRUE;
  } else if (r_mpint_ucmp (a, b) > 0) {
    /* -a - -b = -(a - b) === -2 - -1 = -1 */
    /* +a - +b = +(a - b) === +2 - +1 = +1 */
    dst->sign = a->sign;
    return r_mpint_sub_unsigned (dst, a, b);
  } else {
    /* -a - -b = +(b - a) === -1 - -2 = +1 */
    /* +a - +b = -(b - a) === +1 - +2 = -1 */
    dst->sign = a->sign == 0 ? 1 : 0;
    return r_mpint_sub_unsigned (dst, b, a);
  }
}

rboolean
r_mpint_sub_i32 (rmpint * dst, const rmpint * a, rint32 b)
{
  if (b < 0)
    return r_mpint_add_u32 (dst, a, 0u - (ruint32)b);
  return r_mpint_sub_u32 (dst, a, (ruint32)b);
}

rboolean
r_mpint_sub_u32 (rmpint * dst, const rmpint * a, ruint32 b)
{
  rmpint mpi;
  mpi.dig_alloc = 0;
  mpi.dig_used = b != 0 ? 1 : 0;
  mpi.sign = 0;
  mpi.flags = 0;
  mpi.data = &b;

  return r_mpint_sub (dst, a, &mpi);
}

rboolean
r_mpint_shl (rmpint * dst, const rmpint * a, ruint32 bits)
{
  ruint16 i;
  ruint32 d = bits / (sizeof (rmpint_digit) * 8);
  bits = bits % (sizeof (rmpint_digit) * 8);

  if (bits == 0 && d <= RUINT16_MAX)
    return r_mpint_shl_digit (dst, a, (ruint16)d);

  if (R_UNLIKELY (dst == NULL || a == NULL)) {
    return FALSE;
  } else if (R_UNLIKELY (r_mpint_isoom (a))) {
    return r_mpint_set_oom (dst);
  } else if (a->dig_used == 0) {
    if (dst != a)
      r_mpint_zero (dst);
    return TRUE;
  }

  if (!r_mpint_ensure_digits (dst, (rsize)a->dig_used + d + 1))
    return FALSE;
  dst->data[a->dig_used + d] =
    a->data[a->dig_used - 1] >> (sizeof (rmpint_digit) * 8 - bits);
  for (i = a->dig_used; i > 1; i--) {
    dst->data[i - 1 + d] =
      a->data[i - 1] << bits |
      a->data[i - 2] >> (sizeof (rmpint_digit) * 8 - bits);
  }
  dst->data[d] = a->data[0] << bits;

  r_memset (dst->data, 0, d * sizeof (rmpint_digit));
  dst->dig_used = (ruint16)(a->dig_used + d + 1);
  dst->sign = a->sign;
  r_mpint_clear_tail (dst);
  r_mpint_clamp (dst);
  return TRUE;
}

rboolean
r_mpint_shr (rmpint * dst, const rmpint * a, ruint32 bits)
{
  ruint16 i, used;
  ruint32 d = bits / (sizeof (rmpint_digit) * 8);
  bits = bits % (sizeof (rmpint_digit) * 8);

  if (R_UNLIKELY (dst == NULL || a == NULL)) {
    return FALSE;
  } else if (R_UNLIKELY (r_mpint_isoom (a))) {
    return r_mpint_set_oom (dst);
  } else if (d >= a->dig_used) {
    r_mpint_zero (dst);
    return TRUE;
  }

  if (bits == 0)
    return r_mpint_shr_digit (dst, a, (ruint16)d);

  used = (ruint16)(a->dig_used - d);
  if (!r_mpint_ensure_digits (dst, used))
    return FALSE;
  for (i = 0; i < used - 1; i++) {
    dst->data[i] = a->data[i + d] >> bits |
      a->data[i + d + 1] << (sizeof (rmpint_digit) * 8 - bits);
  }
  dst->data[i] = a->data[i + d] >> bits;

  dst->dig_used = used;
  dst->sign = a->sign;
  r_mpint_clear_tail (dst);
  r_mpint_clamp (dst);
  return TRUE;
}

rboolean
r_mpint_shl_digit (rmpint * dst, const rmpint * a, ruint16 d)
{
  if (R_UNLIKELY (dst == NULL || a == NULL)) {
    return FALSE;
  } else if (R_UNLIKELY (r_mpint_isoom (a))) {
    return r_mpint_set_oom (dst);
  } else if (a->dig_used == 0) {
    if (dst != a)
      r_mpint_zero (dst);
    return TRUE;
  }

  if (!r_mpint_ensure_digits (dst, (rsize)a->dig_used + d))
    return FALSE;

  if (dst == a) {
    r_memmove (&dst->data[d], a->data, a->dig_used * sizeof (rmpint_digit));
  } else {
    r_memcpy (&dst->data[d], a->data, a->dig_used * sizeof (rmpint_digit));
    r_memset (&dst->data[d + a->dig_used], 0,
        (dst->dig_alloc - d - a->dig_used) * sizeof (rmpint_digit));
  }

  r_memset (dst->data, 0, d * sizeof (rmpint_digit));
  dst->dig_used = a->dig_used + d;
  dst->sign = a->sign;
  return TRUE;
}

rboolean
r_mpint_shr_digit (rmpint * dst, const rmpint * a, ruint16 d)
{
  if (R_UNLIKELY (dst == NULL || a == NULL))
    return FALSE;
  if (R_UNLIKELY (r_mpint_isoom (a)))
    return r_mpint_set_oom (dst);

  /* Shifting away every digit (or more) yields zero. Without this guard
   * `a->dig_used - d` underflows the unsigned counter and the memcpy
   * below reads far past the source allocation. */
  if (d >= a->dig_used) {
    r_mpint_zero (dst);
    return TRUE;
  }

  if (!r_mpint_ensure_digits (dst, a->dig_used - d))
    return FALSE;
  dst->dig_used = a->dig_used - d;
  dst->sign = a->sign;

  if (dst == a)
    r_memmove (a->data, &dst->data[d], dst->dig_used * sizeof (rmpint_digit));
  else
    r_memcpy (dst->data, &a->data[d], dst->dig_used * sizeof (rmpint_digit));

  r_memset (&dst->data[dst->dig_used], 0,
      (dst->dig_alloc - dst->dig_used) * sizeof (rmpint_digit));
  return TRUE;
}

/* Fixed-size Comba (column/product-scanning) multiply of two @p n-digit
 * operands into @p out[0 .. 2n-1]. Unlike the generic loop below it indexes the
 * digit arrays directly -- no per-access bounds check and no per-column range
 * recompute -- which is the win on the hot RSA sizes (n == 32 -> 1024-bit,
 * n == 64 -> 2048-bit). @p out must not alias @p a or @p b.
 *
 * Each column sum is kept in a three-digit accumulator (c0,c1,c2): a single
 * digit-product is at most (2^32-1)^2, split into low/high halves, and at most
 * n of them accumulate per column (c2 <= n, far below 2^32), so nothing
 * overflows. */
static void
r_mpint_mul_comba (rmpint_digit * out, const rmpint_digit * a,
    const rmpint_digit * b, ruint n)
{
  const ruint dbits = sizeof (rmpint_digit) * 8;
  rmpint_digit c0 = 0, c1 = 0, c2 = 0;
  ruint k;

  for (k = 0; k < 2 * n; k++) {
    ruint i = (k + 1 > n) ? k + 1 - n : 0;
    ruint imax = (k < n) ? k : n - 1;

    for (; i <= imax; i++) {
      rmpint_word uv = (rmpint_word)a[i] * b[k - i];
      rmpint_word t = (rmpint_word)c0 + (rmpint_digit)uv;
      c0 = (rmpint_digit)t;
      t = (rmpint_word)c1 + (rmpint_digit)(uv >> dbits) + (rmpint_digit)(t >> dbits);
      c1 = (rmpint_digit)t;
      c2 += (rmpint_digit)(t >> dbits);
    }

    out[k] = c0;
    c0 = c1; c1 = c2; c2 = 0;
  }
}

/* Based on Paul G. Combas algorithm/method */
rboolean
r_mpint_mul (rmpint * dst, const rmpint * a, const rmpint * b)
{
  rint32 ix, iy, iz, tx, ty;
  rint32 used;
  rmpint * tmp, * out;
  rmpint_word w, acc, c;

  if (R_UNLIKELY (dst == NULL || a == NULL || b == NULL))
    return FALSE;
  if (R_UNLIKELY (r_mpint_isoom (a) || r_mpint_isoom (b)))
    return r_mpint_set_oom (dst);

  used = a->dig_used + b->dig_used;
  if (R_UNLIKELY (used > RMPINT_MAX_DIGITS))
    return FALSE;

  if (a == dst || b == dst) {
    /* dst aliases one of the operands; build the full product in a
     * fresh scratch first, then r_mpint_set into dst. The scratch
     * holds the entire a*b product so it leaks bits of both -
     * inherit secure-clear from either. */
    tmp = r_mem_newa (rmpint);
    r_mpint_init_size_from (tmp, (ruint16)used, a, b, NULL);
    if (R_UNLIKELY (r_mpint_isoom (tmp)))
      return r_mpint_set_oom (dst);
    out = tmp;
  } else {
    tmp = NULL;
    if (!r_mpint_ensure_digits (dst, used))
      return FALSE;
    out = dst;
  }

  /* Fixed-size fast path for the hot RSA operand sizes (1024 / 2048 bit). */
  if (a->dig_used == b->dig_used &&
      (a->dig_used == 32 || a->dig_used == 64)) {
    r_mpint_mul_comba (out->data, a->data, b->data, a->dig_used);
  } else for (ix = 0, acc = 0; ix < used; ix++) {
    ty = MIN (ix, b->dig_used - 1);
    tx = ix - ty;

    iy = MIN (a->dig_used - tx, ty + 1);
    for (iz = 0, c = 0; iz < iy; iz++) {
      /* acc += a * b  (c used as carry) */
      w = (rmpint_word)acc +
        ((rmpint_word)r_mpint_get_digit (a, tx + iz)) *
        ((rmpint_word)r_mpint_get_digit (b, ty - iz));
      if (w < acc) c++;
      acc = w;
    }

    out->data[ix] = (rmpint_digit)acc;
    acc = c << (sizeof (rmpint_digit) * 8) | acc >> sizeof (rmpint_digit) * 8;
  }

  out->sign = a->sign ^ b->sign;
  out->dig_used = (ruint16)used;
  r_mpint_clear_tail (out);
  r_mpint_clamp (out);

  if (tmp != NULL) {
    r_mpint_set (dst, tmp);
    r_mpint_clear (tmp);
  }

  return !r_mpint_isoom (dst);
}

rboolean
r_mpint_mul_i32 (rmpint * dst, const rmpint * a, rint32 b)
{
  if (b >= 0)
    return r_mpint_mul_u32 (dst, a, (ruint32)b);
  if (!r_mpint_mul_u32 (dst, a, 0u - (ruint32)b))
    return FALSE;
  dst->sign = dst->dig_used > 0 && dst->sign == 0;
  return TRUE;
}

rboolean
r_mpint_mul_u32 (rmpint * dst, const rmpint * a, ruint32 b)
{
  rmpint_word w;
  ruint16 i;

  if (R_UNLIKELY (r_mpint_isoom (a)))
    return r_mpint_set_oom (dst);
  if (!r_mpint_ensure_digits (dst, (rsize)a->dig_used + 1))
    return FALSE;
  for (i = 0, w = 0; i < a->dig_used; i++) {
    w += ((rmpint_word)r_mpint_get_digit (a, i)) * ((rmpint_word)b);
    dst->data[i] = (rmpint_digit)w;
    w >>= sizeof (rmpint_digit) * 8;
  }
  if (w > 0) dst->data[i++] = (rmpint_digit)w;
  r_memset (&dst->data[i], 0, (dst->dig_alloc - i) * sizeof (rmpint_digit));
  dst->dig_used = i;
  dst->sign = a->sign;
  r_mpint_clamp (dst);

  return TRUE;
}

/* Based on Handbook of Applied Cryptography (HAC) 14.2.5 (p.598) */
rboolean
r_mpint_div (rmpint * q, rmpint * r, const rmpint * n, const rmpint * d)
{
  rmpint x, y, qtmp, *qp, tmp1, tmp2;
  rboolean ret = FALSE;
  int cmp;
  ruint norm, bits;
  ruint32 qsign, rsign;
  ruint16 i, nn, tt;

  if (R_UNLIKELY (n == NULL || d == NULL))
    return FALSE;
  if (R_UNLIKELY (q == NULL && r == NULL))
    return FALSE;
  if (R_UNLIKELY (r_mpint_isoom (n) || r_mpint_isoom (d)))
    goto oom;
  if (r_mpint_iszero (d))
    return FALSE;
  /* Normalising the operands takes up to two more digits, and the steps
   * below don't check each partial result. */
  if (R_UNLIKELY (MAX (n->dig_used, d->dig_used) > RMPINT_MAX_DIGITS - 2))
    return FALSE;

  /* q and r may alias n or d. */
  qsign = n->sign ^ d->sign;
  rsign = n->sign;

  if ((cmp = r_mpint_ucmp (n, d)) < 0) {
    if (r != NULL) r_mpint_set (r, n);
    if (q != NULL) r_mpint_zero (q);
    return r == NULL || !r_mpint_isoom (r);
  } else if (cmp == 0) {
    if (q != NULL) {
      r_mpint_set_u32 (q, 1);
      q->sign = q->dig_used > 0 ? qsign : 0;
    }
    if (r != NULL) r_mpint_zero (r);
    return q == NULL || !r_mpint_isoom (q);
  }

  /* tmp1 / tmp2 carry partial dividend / divisor multiples through
   * the long-division steps - they leak bits of n. y is a shifted
   * copy of d. x is init_copy'd from n (already inherits via the
   * existing flag propagation), but tmp1 / tmp2 / y need explicit
   * inheritance from either operand. */
  r_mpint_init_from (&tmp1, n, d, NULL);
  r_mpint_init_from (&tmp2, n, d, NULL);
  r_mpint_init_copy (&x, n);
  r_mpint_init_size_from (&y, r_mpint_digits_used (d) + 1, n, d, NULL);
  qp = NULL;

  bits = r_mpint_bits_used (d);
  if ((norm = bits % (sizeof (rmpint_digit) * 8)) < sizeof (rmpint_digit) * 8 - 1) {
    norm = sizeof (rmpint_digit) * 8 - 1 - norm;
    r_mpint_shl (&y, d, norm);
    r_mpint_shl (&x, &x, norm);
  } else {
    r_mpint_set (&y, d);
    norm = 0;
  }

  if (R_UNLIKELY (r_mpint_isoom (&x) || r_mpint_isoom (&y) || r_mpint_isoom (&tmp2)))
    goto cleanup;

  x.sign = y.sign = 0;
  nn = r_mpint_digits_used (&x) - 1;
  tt = r_mpint_digits_used (&y) - 1;
  /* As much as the steps below need, so that none of them fails. */
  if (!r_mpint_ensure_digits (&x, (rsize)nn + 2) ||
      !r_mpint_ensure_digits (&tmp1, (rsize)nn + 2))
    goto cleanup;

  if (q != NULL) {
    qp = q;
  } else {
    /* qtmp is the discarded quotient when the caller only wants the
     * remainder (the r_mpint_mod path). Its digits accumulate
     * partial quotients of n / d - same leakage shape as tmp1 /
     * tmp2 - so inherit secure-clear from either operand. */
    r_mpint_init_from (&qtmp, n, d, NULL);
    qp = &qtmp;
  }
  if (!r_mpint_ensure_digits (qp, (rsize)nn - tt + 1))
    goto cleanup;
  qp->dig_used = nn - tt + 1;
  qp->sign = qsign;
  /* Zero the quotient digits before the algorithm runs. The top digit
   * is built up by `qp->data[nn - tt]++` below and the lower digits
   * are filled in via `*qit` writes during Step 3, but neither path
   * initialises the buffer first. r_mpint_ensure_digits only clears
   * digits past the prior dig_used, so any stale content
   * (notably when q aliases n and inherits n's representation) would
   * leak into the result. */
  r_memset (qp->data, 0, qp->dig_alloc * sizeof (rmpint_digit));

  /* step 2 */
  r_mpint_shl_digit (&tmp1, &y, nn - tt);
  while (r_mpint_ucmp (&x, &tmp1) >= 0) {
    qp->data[nn - tt]++;
    r_mpint_sub_unsigned (&x, &x, &tmp1);
  }

  /* Step 3 */
  for (i = nn; i > tt; i--) {
    rmpint_word w;
    rmpint_digit * qit;

    if (i > r_mpint_digits_used (&x)) continue;

    /* Step 3.1 */
    qit = &qp->data[i - tt - 1];
    if (r_mpint_get_digit (&x, i) == r_mpint_get_digit (&y, tt)) {
      w = (rmpint_digit)((((rmpint_word)1) << sizeof (rmpint_digit) * 8) - 1);
    } else {
      w = ((rmpint_word) x.data[i]) << sizeof (rmpint_digit) * 8;
      w |= ((rmpint_word) x.data[i - 1]);
      w /= ((rmpint_word) y.data[tt]);
    }
    *qit = (rmpint_digit)w;

    /* Step 3.2 */
    tmp2.data[0] = (i > 1) ? x.data[i - 2] : 0;
    tmp2.data[1] = (i > 0) ? x.data[i - 1] : 0;
    tmp2.data[2] = x.data[i];
    tmp2.dig_used = 3;
    r_mpint_clamp (&tmp2);
    while (TRUE) {
      r_mpint_zero (&tmp1);
      tmp1.data[0] = (tt > 0) ? y.data[tt - 1] : 0;
      tmp1.data[1] = y.data[tt];
      tmp1.dig_used = 2;
      r_mpint_mul_u32 (&tmp1, &tmp1, *qit);

      r_mpint_clamp (&tmp1);
      if (r_mpint_ucmp (&tmp1, &tmp2) <= 0)
        break;
      (*qit)--;
    }

    /* Step 3.3 */
    r_mpint_mul_u32 (&tmp1, &y, *qit);
    r_mpint_shl_digit (&tmp1, &tmp1, i - tt - 1);
    r_mpint_sub (&x, &x, &tmp1);

    /* Step 3.4 */
    if (x.sign == 1) {
      r_mpint_shl_digit (&tmp1, &y, i - tt - 1);
      r_mpint_add (&x, &x, &tmp1);
      (*qit)--;
    }
  }

  r_mpint_clamp (qp);

  if (r != NULL) {
    r_mpint_clamp (&x);
    if (!r_mpint_shr (r, &x, norm))
      goto cleanup;
    r->sign = r->dig_used > 0 ? rsign : 0;
  }
  ret = TRUE;

cleanup:
  r_mpint_clear (&tmp1);
  r_mpint_clear (&tmp2);
  r_mpint_clear (&x);
  r_mpint_clear (&y);
  if (qp == &qtmp)
    r_mpint_clear (&qtmp);
  if (R_LIKELY (ret))
    return TRUE;

oom:
  if (q != NULL) r_mpint_set_oom (q);
  if (r != NULL) r_mpint_set_oom (r);
  return FALSE;
}

rboolean
r_mpint_div_i32 (rmpint * q, rmpint * r, const rmpint * n, rint32 d)
{
  rmpint mpi;
  rmpint_digit digit;

  if (d == 0)
    return FALSE;

  mpi.dig_alloc = 0;
  mpi.dig_used = 1;
  mpi.flags = 0;
  mpi.data = &digit;
  if (d >= 0) {
    mpi.sign = 0;
    digit = d;
  } else {
    mpi.sign = 1;
    digit = 0u - (rmpint_digit)d;
  }

  return r_mpint_div (q, r, n, &mpi);
}

rboolean
r_mpint_div_u32 (rmpint * q, rmpint * r, const rmpint * n, ruint32 d)
{
  rmpint mpi;

  if (d == 0)
    return FALSE;

  mpi.dig_alloc = 0;
  mpi.dig_used = 1;
  mpi.flags = 0;
  mpi.sign = 0;
  mpi.data = &d;

  return r_mpint_div (q, r, n, &mpi);
}

rboolean
r_mpint_exp (rmpint * dst, const rmpint * b, ruint16 e)
{
  rmpint s;
  rboolean ret;

  if (R_UNLIKELY (dst == NULL || b == NULL))
    return FALSE;
  if (R_UNLIKELY (r_mpint_isoom (b)))
    return r_mpint_set_oom (dst);

  if (e == 0) {
    r_mpint_set_u32 (dst, 1);
    return !r_mpint_isoom (dst);
  }

  r_mpint_init_copy (&s, b);
  r_mpint_set_u32 (dst, 1);

  for (ret = !r_mpint_isoom (dst); ret && e > 1; e >>= 1) {
    if (e & 1)
      ret = r_mpint_mul (dst, &s, dst);
    ret = ret && r_mpint_mul (&s, &s, &s);
  }

  ret = ret && r_mpint_mul (dst, dst, &s);
  if (R_UNLIKELY (r_mpint_isoom (&s)))
    r_mpint_set_oom (dst);
  r_mpint_clear (&s);
  return ret;
}

/* FALSE if there is no memory for one of them. For u and v it can only run out at first, as
 * they get smaller from there on, so that it always ends. */
static rboolean
r_mpint_gcd_internal (rmpint * u, rmpint * v,
    rmpint * a, rmpint * b, rmpint * c, rmpint * d)
{
  rmpint x, y;

  if (R_UNLIKELY (r_mpint_isoom (u) || r_mpint_isoom (v)))
    return FALSE;

  r_mpint_init_copy (&x, u);
  r_mpint_init_copy (&y, v);

  do {
    /* Step 4 */
    while (r_mpint_iseven (u)) {
      r_mpint_shr (u, u, 1);

      if (r_mpint_isodd (a) || r_mpint_isodd (b)) {
        r_mpint_add (a, a, &y);
        r_mpint_sub (b, b, &x);
      }
      r_mpint_shr (a, a, 1);
      r_mpint_shr (b, b, 1);
    }
    /* Step 5 */
    while (r_mpint_iseven (v)) {
      r_mpint_shr (v, v, 1);

      if (r_mpint_isodd (c) || r_mpint_isodd (d)) {
        r_mpint_add (c, c, &y);
        r_mpint_sub (d, d, &x);
      }
      r_mpint_shr (c, c, 1);
      r_mpint_shr (d, d, 1);
    }
    /* Step 6 */
    if (r_mpint_ucmp (u, v) >= 0) {
      r_mpint_sub (u, u, v);
      r_mpint_sub (a, a, c);
      r_mpint_sub (b, b, d);
    } else {
      r_mpint_sub (v, v, u);
      r_mpint_sub (c, c, a);
      r_mpint_sub (d, d, b);
    }
  } while (!r_mpint_iszero (u));

  r_mpint_clear (&x);
  r_mpint_clear (&y);
  /* One without a value isn't odd, so then its pair may have the wrong one. */
  return !r_mpint_isoom (a) && !r_mpint_isoom (b) && !r_mpint_isoom (c) && !r_mpint_isoom (d);
}

static rboolean
r_mpint_invmod_even (rmpint * dst, const rmpint * a, const rmpint * m)
{
  rmpint u, v, A, B, C, D;
  rboolean ret;

  if (R_UNLIKELY (dst == NULL || a == NULL))
    return FALSE;
  if (R_UNLIKELY (r_mpint_iseven (a))) {
    r_mpint_zero (dst);
    return TRUE;
  }

  /* u is `a mod m`, v is `m`; the A/B/C/D scratches accumulate
   * Bezout coefficients that mix bits of both. Inherit secure-clear
   * from either input so a leaks neither directly via u nor
   * indirectly via the coefficient accumulators. */
  r_mpint_init_from (&u, a, m, NULL);
  r_mpint_set (&u, a);
  u.sign = 0;
  if (!r_mpint_mod (&u, &u, m)) {
    if (r_mpint_isoom (&u))
      r_mpint_set_oom (dst);
    r_mpint_clear (&u);
    return FALSE;
  } else if (R_UNLIKELY (r_mpint_iseven (&u))) {
    r_mpint_clear (&u);
    r_mpint_zero (dst);
    return TRUE;
  }

  r_mpint_init_copy (&v, m);

  r_mpint_init_from (&A, a, m, NULL);
  r_mpint_init_from (&B, a, m, NULL);
  r_mpint_init_from (&C, a, m, NULL);
  r_mpint_init_from (&D, a, m, NULL);
  r_mpint_set_u32 (&A, 1);
  r_mpint_set_u32 (&D, 1);

  if (!r_mpint_gcd_internal (&u, &v, &A, &B, &C, &D)) {
    r_mpint_set_oom (dst);
  } else if (r_mpint_digits_used (&v) != 1 || r_mpint_get_digit (&v, 0) != 1) {
    r_mpint_zero (dst);
  } else {
    while (C.sign != 0)               r_mpint_add (&C, &C, m);
    while (r_mpint_ucmp (&C, m) > 0)  r_mpint_sub (&C, &C, m);

    r_mpint_set (dst, &C);
  }
  ret = !r_mpint_isoom (dst);

  r_mpint_clear (&u);
  r_mpint_clear (&v);
  r_mpint_clear (&A);
  r_mpint_clear (&B);
  r_mpint_clear (&C);
  r_mpint_clear (&D);
  return ret;
}

static rboolean
r_mpint_invmod_odd (rmpint * dst, const rmpint * a, const rmpint * m)
{
  rmpint u, v, B, D;
  rboolean ret;

  if (R_UNLIKELY (dst == NULL || a == NULL))
    return FALSE;

  r_mpint_init_copy (&u, m);
  r_mpint_init_copy (&v, a);
  v.sign = 0;
  /* B and D accumulate Bezout coefficients that are linear
   * combinations of a and m - they leak bits of a, so inherit the
   * secure-clear flag from either input. */
  r_mpint_init_from (&B, a, m, NULL);
  r_mpint_init_from (&D, a, m, NULL);
  r_mpint_set_u32 (&D, 1);

  /* u and v only get smaller, so there is no running out of memory for them below. */
  if (R_UNLIKELY (r_mpint_isoom (&u) || r_mpint_isoom (&v))) {
    r_mpint_set_oom (dst);
    goto cleanup;
  }

  do {
    while (r_mpint_iseven (&u)) {
      r_mpint_shr (&u, &u, 1);
      if (r_mpint_isodd (&B))
        r_mpint_sub (&B, &B, m);
      r_mpint_shr (&B, &B, 1);
    }
    while (r_mpint_iseven (&v)) {
      r_mpint_shr (&v, &v, 1);
      if (r_mpint_isodd (&D))
        r_mpint_sub (&D, &D, m);
      r_mpint_shr (&D, &D, 1);
    }

    if (r_mpint_ucmp (&u, &v) >= 0) {
      r_mpint_sub (&u, &u, &v);
      r_mpint_sub (&B, &B, &D);
    } else {
      r_mpint_sub (&v, &v, &u);
      r_mpint_sub (&D, &D, &B);
    }
  } while (!r_mpint_iszero (&u));

  if (r_mpint_digits_used (&v) != 1 || r_mpint_get_digit (&v, 0) != 1) {
    r_mpint_zero (dst);
  } else {
    while (D.sign != 0)
      r_mpint_add (&D, &D, m);

    r_mpint_set (dst, &D);
  }

cleanup:
  ret = !r_mpint_isoom (dst);
  r_mpint_clear (&u);
  r_mpint_clear (&v);
  r_mpint_clear (&B);
  r_mpint_clear (&D);
  return ret;
}

rboolean
r_mpint_invmod (rmpint * dst, const rmpint * a, const rmpint * m)
{
  rboolean ret, neg;

  if (R_UNLIKELY (dst != NULL && a != NULL && m != NULL &&
        (r_mpint_isoom (a) || r_mpint_isoom (m))))
    return r_mpint_set_oom (dst);
  if (R_UNLIKELY (a == NULL || m == NULL || m->sign != 0 || r_mpint_iszero (m)))
    return FALSE;
  /* The Bezout coefficients outgrow the operands by a digit. */
  if (R_UNLIKELY (MAX (a->dig_used, m->dig_used) > RMPINT_MAX_DIGITS - 2))
    return FALSE;
  /* Zero has no inverse, and the odd path would subtract it forever. The only
   * value modulo one is zero. */
  if (R_UNLIKELY (dst != NULL &&
        (r_mpint_iszero (a) || r_mpint_ucmp_u32 (m, 1) == 0))) {
    r_mpint_zero (dst);
    return TRUE;
  }

  /* Both invert the magnitude of a. */
  neg = r_mpint_isneg (a);
  ret = r_mpint_isodd (m) ?
    r_mpint_invmod_odd (dst, a, m) : r_mpint_invmod_even (dst, a, m);
  if (ret && neg && !r_mpint_iszero (dst))
    dst->sign = 1;
  return ret;
}

rboolean
r_mpint_expmod (rmpint * dst, const rmpint * b, const rmpint * e, const rmpint * m)
{
  rmpint R[2];
  rmpint_digit mp;
  ruint16 didx, bidx;

  if (R_UNLIKELY (dst == NULL || b == NULL || e == NULL || m == NULL))
    return FALSE;
  if (R_UNLIKELY (r_mpint_isoom (b) || r_mpint_isoom (e) || r_mpint_isoom (m)))
    return r_mpint_set_oom (dst);

  if (!r_mpint_montgomery_setup (&mp, m))
     return FALSE;

  /* R[0] and R[1] carry Montgomery-domain intermediates of b^e mod m.
   * Inherit secure-clear from the base b (the secret in our typical
   * RSA / DSA usage); m is usually public but include it just in
   * case a caller's modulus is also sensitive. */
  r_mpint_init_from (&R[0], b, e, m, NULL);
  r_mpint_init_from (&R[1], b, e, m, NULL);

  if (!r_mpint_montgomery_normalize (&R[0], m))
    goto expmod_failed;

  if (r_mpint_ucmp (b, m) > 0) {
    if (!r_mpint_mod (&R[1], b, m))
      goto expmod_failed;
  } else {
     r_mpint_set (&R[1], b);
  }
  if (!r_mpint_mulmod (&R[1], &R[1], &R[0], m))
    goto expmod_failed;

  /* For loops iterates all bits from msb to lsb */
  for (didx = r_mpint_digits_used (e); didx > 0; didx--) {
    rmpint_digit dig = r_mpint_get_digit (e, didx - 1);
    for (bidx = 0; bidx < sizeof (rmpint_digit) * 8; bidx++) {
      rmpint_digit bit = (dig >> (sizeof (rmpint_digit) * 8 - 1)) & 1;
      dig <<= 1;

      /* Do this for all bits */
      if (!r_mpint_mul (&R[bit^1], &R[0], &R[1]) ||
          !r_mpint_montgomery_reduce (&R[bit^1], m, mp))
        goto expmod_failed;
      if (!r_mpint_mul (&R[bit], &R[bit], &R[bit]) ||
          !r_mpint_montgomery_reduce (&R[bit], m, mp))
        goto expmod_failed;
    }
  }

  if (!r_mpint_montgomery_reduce (&R[0], m, mp))
    goto expmod_failed;

  r_mpint_set (dst, &R[0]);
  r_mpint_clear (&R[0]);
  r_mpint_clear (&R[1]);
  return !r_mpint_isoom (dst);
expmod_failed:
  if (r_mpint_isoom (&R[0]) || r_mpint_isoom (&R[1]))
    r_mpint_set_oom (dst);
  r_mpint_clear (&R[0]);
  r_mpint_clear (&R[1]);
  return FALSE;
}

/* Force dig_used to a fixed width n, explicitly zeroing any tail the
 * previous owner of this mpint may have left non-zero. The windowed
 * expmod below relies on every Mont-form value carrying exactly n
 * digits so its inner mul iteration count is value-independent and
 * the CT table lookup reads well-defined zeros at the high end. */
static void
r_mpint_ct_pad_dig_used (rmpint * a, ruint16 n)
{
  ruint16 i;
  for (i = a->dig_used; i < n; i++)
    a->data[i] = 0;
  a->dig_used = n;
  a->sign = 0;
}

/* CT table lookup: copy table[idx] into dst, accessing every entry
 * once so the cache footprint doesn't depend on idx. Caller supplies
 * n_digits per entry; entries' data[0..n) must be populated (the
 * windowed expmod below force-pads dig_used after every reduce so
 * the high digits are well-defined zeros rather than stale stack).
 * dst must have dig_alloc >= n; its dig_used is left at n on exit. */
static void
r_mpint_ct_table_select (rmpint * dst, const rmpint * table, rsize n_entries,
    rsize idx, ruint16 n)
{
  rsize i;
  ruint16 d;
  rmpint_digit mask, xor_val, nz;

  for (d = 0; d < n; d++)
    dst->data[d] = 0;

  for (i = 0; i < n_entries; i++) {
    /* mask = all-ones iff i == idx, else all-zeros. Using XOR + the
     * "(x | -x) >> (W-1)" zero-test trick keeps the comparison
     * branch-free and timing-independent of idx. */
    xor_val = (rmpint_digit)(i ^ idx);
    nz = (xor_val | ((rmpint_digit)0 - xor_val))
        >> (sizeof (rmpint_digit) * 8 - 1);
    mask = nz - (rmpint_digit)1;
    for (d = 0; d < n; d++)
      dst->data[d] |= table[i].data[d] & mask;
  }
  /* Pad dig_used to n so the result is itself uniform-width for any
   * downstream r_mpint_mul / reduce. */
  for (d = n; d < dst->dig_alloc; d++)
    dst->data[d] = 0;
  dst->dig_used = n;
  dst->sign = 0;
}

#define R_MPINT_EXPMOD_CT_WINDOW_BITS    4
#define R_MPINT_EXPMOD_CT_WINDOW_SIZE    (1u << R_MPINT_EXPMOD_CT_WINDOW_BITS)
#define R_MPINT_EXPMOD_CT_WINDOW_MASK    (R_MPINT_EXPMOD_CT_WINDOW_SIZE - 1u)

rboolean
r_mpint_expmod_ct_with_mp (rmpint * dst, const rmpint * b, const rmpint * e,
    const rmpint * m, rmpint_digit mp, ruint exp_bits)
{
  /* Constant-time fixed-window Montgomery exponentiation. Precomputes
   * table[i] = base_M^i mod m for i in 0..15, then processes the
   * exponent in 4-bit windows MSB-down: 4 squarings followed by a
   * single multiplication by the looked-up table entry per window.
   * That's ~1.25 Mont muls per exponent bit vs the 2 muls per bit
   * the bit-by-bit ladder pays, for a ~1.5x speedup on RSA-sized
   * exponents.
   *
   * CT properties:
   * - The table lookup touches every entry's storage on every
   *   access (r_mpint_ct_table_select), so cache footprint doesn't
   *   reveal the window value (and thus the exponent bits).
   * - All Mont reduces go through the _into variant with a hoisted
   *   scratch buffer (saves the per-call alloc the convenience
   *   wrapper would pay).
   * - dig_used is force-padded to n after every reduce so table
   *   entries and intermediate values have uniform width, keeping
   *   the inner mul's iteration count value-independent within a
   *   given modulus.
   *
   * Callers that repeat with a fixed modulus (RSA private operations,
   * DSA signing) pass mp precomputed at key construction; the
   * convenience wrapper below derives mp from m for one-shot uses.
   *
   * The base b is still treated as non-secret: the initial
   * mpint_mod / mulmod that lift it into Montgomery form are
   * variable-time. exp_bits caps the inner loop; pass a value that
   * upper-bounds the actual bit length of e. exp_bits gets rounded
   * up internally to the next multiple of R_MPINT_EXPMOD_CT_WINDOW_BITS
   * so the top window is treated uniformly with the rest. */
  rmpint table[R_MPINT_EXPMOD_CT_WINDOW_SIZE];
  rmpint result;
  rmpint picked;
  rmpint reduce_scratch;
  ruint windowed_bits;
  ruint window_idx;
  ruint i;
  ruint16 n;
  rsize w;
  ruint j;
  rmpint_digit window_val;
  rboolean ok = FALSE, oom;

  if (R_UNLIKELY (dst == NULL || b == NULL || e == NULL || m == NULL))
    return FALSE;
  if (R_UNLIKELY (r_mpint_isoom (b) || r_mpint_isoom (e) || r_mpint_isoom (m)))
    return r_mpint_set_oom (dst);

  n = r_mpint_digits_used (m);
  if (R_UNLIKELY (n == 0))
    return FALSE;

  r_mpint_init_size_from (&result, (ruint16)(n + 1), b, e, m, NULL);
  r_mpint_init_size_from (&picked, (ruint16)(n + 1), b, e, m, NULL);
  r_mpint_init_size_from (&reduce_scratch, (ruint16)(2 * n + 1),
      b, e, m, NULL);
  oom = r_mpint_isoom (&result) || r_mpint_isoom (&picked) ||
    r_mpint_isoom (&reduce_scratch);
  for (w = 0; w < R_MPINT_EXPMOD_CT_WINDOW_SIZE; w++) {
    r_mpint_init_size_from (&table[w], (ruint16)(n + 1), b, e, m, NULL);
    oom = oom || r_mpint_isoom (&table[w]);
  }
  /* The digits are written directly below. */
  if (R_UNLIKELY (oom))
    goto cleanup;

  /* table[0] = 1 in Montgomery form (= R mod m). */
  if (!r_mpint_montgomery_normalize (&table[0], m))
    goto cleanup;
  r_mpint_ct_pad_dig_used (&table[0], n);

  /* table[1] = base in Montgomery form. */
  if (r_mpint_ucmp (b, m) > 0) {
    if (!r_mpint_mod (&table[1], b, m))
      goto cleanup;
  } else {
    r_mpint_set (&table[1], b);
  }
  if (!r_mpint_mulmod (&table[1], &table[1], &table[0], m))
    goto cleanup;
  r_mpint_ct_pad_dig_used (&table[1], n);

  /* table[i] = table[i-1] * table[1] for i in 2..15. Mont mul keeps
   * everything in the Mont domain. */
  for (w = 2; w < R_MPINT_EXPMOD_CT_WINDOW_SIZE; w++) {
    if (!r_mpint_mul (&table[w], &table[w - 1], &table[1]) ||
        !r_mpint_montgomery_reduce_ct_into (&table[w], m, mp, &reduce_scratch))
      goto cleanup;
    r_mpint_ct_pad_dig_used (&table[w], n);
  }

  /* Initial result = 1_M (= table[0]). */
  r_mpint_set (&result, &table[0]);
  r_mpint_ct_pad_dig_used (&result, n);

  /* Round exp_bits up to a multiple of WINDOW_BITS - the topmost
   * window's missing positions read as zero via r_mpint_get_digit
   * and contribute nothing. Then iterate exactly windowed_bits /
   * WINDOW_BITS windows. */
  windowed_bits = (exp_bits + (R_MPINT_EXPMOD_CT_WINDOW_BITS - 1u)) &
      ~(ruint)(R_MPINT_EXPMOD_CT_WINDOW_BITS - 1u);

  for (i = windowed_bits; i >= R_MPINT_EXPMOD_CT_WINDOW_BITS;
      i -= R_MPINT_EXPMOD_CT_WINDOW_BITS) {
    /* 4 squarings. The first iteration squares result = 1 four times
     * (still 1); harmless and keeps the loop body uniform. */
    for (j = 0; j < R_MPINT_EXPMOD_CT_WINDOW_BITS; j++) {
      if (!r_mpint_mul (&result, &result, &result) ||
          !r_mpint_montgomery_reduce_ct_into (&result, m, mp, &reduce_scratch))
        goto cleanup;
      r_mpint_ct_pad_dig_used (&result, n);
    }

    /* Extract bits [i - WINDOW_BITS, i) MSB-first into window_val. */
    window_val = 0;
    for (j = R_MPINT_EXPMOD_CT_WINDOW_BITS; j > 0; j--) {
      ruint bp = i - (R_MPINT_EXPMOD_CT_WINDOW_BITS - j + 1);
      rmpint_digit bit = (r_mpint_get_digit (e,
              (ruint16)(bp / (sizeof (rmpint_digit) * 8))) >>
              (bp % (sizeof (rmpint_digit) * 8))) & 1u;
      window_val = (window_val << 1) | bit;
    }

    /* CT table lookup + multiply. */
    window_idx = (ruint)(window_val & R_MPINT_EXPMOD_CT_WINDOW_MASK);
    r_mpint_ct_table_select (&picked, table, R_MPINT_EXPMOD_CT_WINDOW_SIZE,
        window_idx, n);
    if (!r_mpint_mul (&result, &result, &picked) ||
        !r_mpint_montgomery_reduce_ct_into (&result, m, mp, &reduce_scratch))
      goto cleanup;
    r_mpint_ct_pad_dig_used (&result, n);
  }

  /* Drop result out of Montgomery form: M(result_M, 1) = result. */
  if (!r_mpint_montgomery_reduce_ct_into (&result, m, mp, &reduce_scratch))
    goto cleanup;

  r_mpint_set (dst, &result);
  ok = !r_mpint_isoom (dst);
cleanup:
  oom = oom || r_mpint_isoom (&result);
  for (w = 0; w < R_MPINT_EXPMOD_CT_WINDOW_SIZE; w++) {
    oom = oom || r_mpint_isoom (&table[w]);
    r_mpint_clear (&table[w]);
  }
  if (R_UNLIKELY (oom))
    r_mpint_set_oom (dst);
  r_mpint_clear (&reduce_scratch);
  r_mpint_clear (&picked);
  r_mpint_clear (&result);
  return ok;
}

rboolean
r_mpint_expmod_ct (rmpint * dst, const rmpint * b, const rmpint * e,
    const rmpint * m, ruint exp_bits)
{
  /* Convenience wrapper - derives the Montgomery inverse mp from m
   * once and hands off to r_mpint_expmod_ct_with_mp. Callers in a
   * hot path with a fixed modulus should precompute mp and call
   * _with_mp directly to skip the per-call setup. */
  rmpint_digit mp;
  if (R_UNLIKELY (dst == NULL || b == NULL || e == NULL || m == NULL))
    return FALSE;
  if (R_UNLIKELY (r_mpint_isoom (m)))
    return r_mpint_set_oom (dst);
  if (!r_mpint_montgomery_setup (&mp, m))
    return FALSE;
  return r_mpint_expmod_ct_with_mp (dst, b, e, m, mp, exp_bits);
}

/* Based on Handbook of Applied Cryptography (HAC) 14.4.3 (p.608) */
rboolean
r_mpint_gcd (rmpint * dst, const rmpint * x, const rmpint * y)
{
  rmpint a, b, c, d, g, u, v;
  rboolean ret;

  if (R_UNLIKELY (dst == NULL || x == NULL || y == NULL))
    return FALSE;
  if (R_UNLIKELY (r_mpint_isoom (x) || r_mpint_isoom (y)))
    return r_mpint_set_oom (dst);
  /* The Bezout coefficients outgrow the operands by a digit. */
  if (R_UNLIKELY (MAX (x->dig_used, y->dig_used) > RMPINT_MAX_DIGITS - 2))
    return FALSE;
  if (r_mpint_iszero (x) && !r_mpint_iszero (y)) {
    r_mpint_set (dst, y);
    dst->sign = 0;
    return !r_mpint_isoom (dst);
  } else if (!r_mpint_iszero (x) && r_mpint_iszero (y)) {
    r_mpint_set (dst, x);
    dst->sign = 0;
    return !r_mpint_isoom (dst);
  } else if (r_mpint_iszero (x)) {
    r_mpint_zero (dst);
    return TRUE;
  }

  /* Step 1 */
  /* g accumulates the shared power-of-2 factor; a/b/c/d carry
   * Bezout coefficients that mix bits of x and y. Inherit
   * secure-clear from either input - in rrsa.c, gcd is called
   * with the secret (p-1)*(q-1). */
  r_mpint_init_from (&g, x, y, NULL);
  r_mpint_set_u32 (&g, 1);

  /* Step 2 */
  /* v ends as the result, which can be secret if just one of x and y is. */
  r_mpint_init_from (&u, x, y, NULL);
  r_mpint_set (&u, x);
  r_mpint_init_from (&v, x, y, NULL);
  r_mpint_set (&v, y);
  u.sign = v.sign = 0;
  while (r_mpint_iseven (&u) && r_mpint_iseven (&v)) {
    r_mpint_shr (&u, &u, 1);
    r_mpint_shr (&v, &v, 1);
    r_mpint_shl (&g, &g, 1);
  }

  /* Step 3 */
  r_mpint_init_from (&a, x, y, NULL);
  r_mpint_set_u32 (&a, 1);
  r_mpint_init_from (&b, x, y, NULL);
  r_mpint_init_from (&c, x, y, NULL);
  r_mpint_init_copy (&d, &a);

  /* Step 4, 5, 6 */
  if (!r_mpint_gcd_internal (&u, &v, &a, &b, &c, &d))
    r_mpint_set_oom (&v);
  r_mpint_clear (&d);
  r_mpint_clear (&c);
  r_mpint_clear (&b);
  r_mpint_clear (&a);

  r_mpint_clear (&u);

  ret = r_mpint_mul (dst, &g, &v);
  r_mpint_clear (&v);
  r_mpint_clear (&g);

  return ret;
}

rboolean
r_mpint_lcm (rmpint * dst, const rmpint * a, const rmpint * b)
{
  rmpint tmp;
  rboolean ret;

  if (R_UNLIKELY (dst == NULL || a == NULL || b == NULL))
    return FALSE;

  r_mpint_init_from (&tmp, a, b, NULL);

  if ((ret = r_mpint_gcd (&tmp, a, b))) {
    ret = r_mpint_mul (dst, a, b) && r_mpint_div (dst, NULL, dst, &tmp);
    dst->sign = 0;
  } else if (r_mpint_isoom (&tmp)) {
    r_mpint_set_oom (dst);
  }
  r_mpint_clear (&tmp);

  return ret;
}

