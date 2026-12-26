#include <rlib/rlib.h>
#include "oomhook.h"
#include "wipewitness.h"

RTEST (rmpint, init_and_set, RTEST_FAST)
{
  rmpint a, b;

  /* These test only works when rmpint_digit is 32bit */
  r_assert_cmpuint (sizeof (rmpint_digit), ==, sizeof (ruint32));

  r_mpint_init (&a);
  r_assert_cmpuint (a.dig_alloc, >=, RMPINT_DEF_DIGITS);
  r_assert_cmpuint (r_mpint_digits_used (&a), ==, 0);
  r_assert_cmpuint (r_mpint_bytes_used (&a), ==, 0);
  r_assert_cmpuint (r_mpint_bits_used (&a), ==, 0);
  r_mpint_clear (&a);

  /* digits constraints */
  r_mpint_init_size (&a, 1);
  r_assert_cmpuint (a.dig_alloc, >=, RMPINT_DEF_DIGITS);
  r_mpint_clear (&a);

  /* init_copy and set */
  r_mpint_init (&a);
  r_mpint_set_u32 (&a, 0x42424242);
  r_assert_cmpuint (r_mpint_digits_used (&a), ==, 1);
  r_assert_cmpuint (r_mpint_bytes_used (&a), ==, 4);
  r_assert_cmpuint (r_mpint_bits_used (&a), ==, 31);
  r_mpint_init_copy (&b, &a);
  r_assert_cmpint (r_mpint_cmp (&a, &b), ==, 0);
  r_mpint_set_u32 (&a, 0x0000f00d);
  r_assert_cmpuint (r_mpint_digits_used (&a), ==, 1);
  r_assert_cmpuint (r_mpint_bytes_used (&a), ==, 2);
  r_assert_cmpuint (r_mpint_bits_used (&a), ==, 16);
  r_assert_cmpint (r_mpint_cmp (&a, &b), <, 0);
  r_mpint_set (&a, &b);
  r_assert_cmpint (r_mpint_cmp (&a, &b), ==, 0);
  r_mpint_clear (&a);

  r_mpint_set (&b, &b);
  r_mpint_clear (&b);
}
RTEST_END;

RTEST (rmpint, init_binary, RTEST_FAST)
{
  static const ruint8 sml[] = { 0xF0, 0xF1, 0xF2, 0xF3 };
  static const ruint8 big[] = { /* 1024 bits, 128 bytes */
    0xe6, 0x03, 0xbc, 0xf9, 0xfa, 0x9b, 0x40, 0x5c,
    0xd8, 0x51, 0xac, 0x0a, 0x3d, 0x33, 0xf9, 0x12,
    0x0c, 0x89, 0x57, 0xe7, 0x98, 0x25, 0xc2, 0xa5,
    0xbd, 0xae, 0x35, 0x00, 0x0c, 0x5e, 0x6b, 0x1d,
    0x30, 0x21, 0x62, 0x20, 0x0d, 0xd3, 0x56, 0x59,
    0xc2, 0xae, 0x13, 0x8e, 0xff, 0x1e, 0x6b, 0xb3,
    0x94, 0xa7, 0x45, 0xf0, 0xf8, 0x71, 0xb8, 0xaf,
    0x86, 0x13, 0x71, 0x10, 0x6f, 0xa0, 0xdb, 0x08,
    0x7c, 0x74, 0xac, 0x64, 0xdf, 0x7c, 0x8b, 0x41,
    0xf3, 0x36, 0x3f, 0x7a, 0x79, 0x1d, 0x83, 0x3d,
    0x68, 0x02, 0x90, 0x52, 0x3f, 0xc7, 0x4d, 0x0b,
    0x99, 0x26, 0x07, 0x44, 0x68, 0x1b, 0xfe, 0x8c,
    0xc7, 0x0b, 0x67, 0x7d, 0x15, 0xd1, 0x54, 0x6a,
    0x34, 0xf2, 0xf4, 0xd3, 0x61, 0xa4, 0x3f, 0xed,
    0x28, 0x55, 0x52, 0x39, 0x47, 0x14, 0x20, 0xe4,
    0x1a, 0x82, 0xe7, 0x4d, 0x57, 0x69, 0x82, 0xcf };
  static const ruint8 leading0[] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x99, 0x26, 0x07, 0x44, 0x68, 0x1b, 0xfe, 0x8c,
    0xc7, 0x0b, 0x67, 0x7d, 0x15, 0xd1, 0x54, 0x6a,
    0x34, 0xf2, 0xf4, 0xd3, 0x61, 0xa4, 0x3f, 0xed,
    0x28, 0x55, 0x52, 0x39, 0x47, 0x14, 0x20, 0xe4,
    0x1a, 0x82, 0xe7, 0x4d, 0x57, 0x69, 0x82, 0xcf };
  rmpint a;

  r_mpint_init_binary (&a, sml, sizeof (sml));
  r_assert_cmpuint (a.dig_alloc, >=, RMPINT_DEF_DIGITS);
  r_assert_cmpuint (a.dig_used, ==, 1);
  r_assert_cmpuint (r_mpint_get_digit (&a, 0), ==, 0xF0F1F2F3);
  r_mpint_clear (&a);

  r_mpint_init_binary (&a, big, sizeof (big));
  r_assert_cmpuint (a.dig_alloc, >=, 1024 / (sizeof (rmpint_digit) * 8));
  r_assert_cmpuint (a.dig_used, ==, 1024 / (sizeof (rmpint_digit) * 8));
  r_assert_cmpuint (r_mpint_get_digit (&a,  0), ==, 0x576982cf);
  r_assert_cmpuint (r_mpint_get_digit (&a,  1), ==, 0x1a82e74d);
  r_assert_cmpuint (r_mpint_get_digit (&a, 31), ==, 0xe603bcf9);
  r_mpint_clear (&a);

  r_mpint_init_binary (&a, leading0, sizeof (leading0));
  r_assert_cmpuint (r_mpint_digits_used (&a), ==,
      (sizeof (leading0) - 8) / sizeof (rmpint_digit));
  r_mpint_clear (&a);
}
RTEST_END;

RTEST (rmpint, to_binary_new, RTEST_FAST)
{
  rmpint a;
  static const ruint8 bin[] = {
    0x68, 0x9A, 0x56, 0x95, 0x30, 0x44, 0x5C, 0x4F, 0x74, 0x32, 0x87, 0x02,
    0x9F, 0x4C, 0xF8, 0x6C, 0xAE, 0xCA, 0x9E, 0x61, 0x81, 0x21, 0x94, 0x0E,
    0x2F, 0x4A, 0x8D, 0x55, 0x1B, 0xA3, 0x95, 0x2D, 0x3E, 0xDB, 0xB6, 0x80,
    0x49, 0xAB, 0xD6, 0x13, 0x09, 0xBD, 0x8A, 0x82, 0xEB, 0xD0, 0xA7, 0x7E,
    0xDE, 0x3D, 0xA6, 0x9B, 0xF4, 0x4A, 0x18, 0x89, 0xAD, 0x4F, 0x91, 0x5D,
    0xC1, 0x00, 0x00, 0x00, 0x00
  };
  static const ruint8 leading0[] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x99, 0x26, 0x07, 0x44, 0x68, 0x1b, 0xfe, 0x8c,
    0xc7, 0x0b, 0x67, 0x7d, 0x15, 0xd1, 0x54, 0x6a,
    0x34, 0xf2, 0xf4, 0xd3, 0x61, 0xa4, 0x3f, 0xed,
    0x28, 0x55, 0x52, 0x39, 0x47, 0x14, 0x20, 0xe4,
    0x1a, 0x82, 0xe7, 0x4d, 0x57, 0x69, 0x82, 0xcf };
  ruint8 * binptr;
  rsize size = 0;

  r_assert_cmpptr (r_mpint_to_binary_new (NULL, NULL), ==, NULL);
  r_assert_cmpptr (r_mpint_to_binary_new (NULL, &size), ==, NULL);

  r_mpint_init (&a);
  r_assert_cmpptr (r_mpint_to_binary_new (&a, NULL), ==, NULL);
  r_assert_cmpptr ((binptr = r_mpint_to_binary_new (&a, &size)), !=, NULL);
  r_assert_cmpuint (size, ==, 0);
  r_mpint_clear (&a);
  r_free (binptr);

  r_mpint_init_binary (&a, bin, sizeof (bin));
  r_assert_cmpptr ((binptr = r_mpint_to_binary_new (&a, &size)), !=, NULL);
  r_assert_cmpuint (size, ==, sizeof (bin));
  r_assert_cmpmem (binptr, ==, bin, size);

  r_mpint_clear (&a);
  r_free (binptr);

  r_mpint_init_binary (&a, leading0, sizeof (leading0));
  r_assert_cmpptr ((binptr = r_mpint_to_binary_new (&a, &size)), !=, NULL);
  r_assert_cmpuint (size, ==, sizeof (leading0) - 8);
  r_assert_cmpmem (binptr, ==, leading0 + 8, size);

  r_mpint_clear (&a);
  r_free (binptr);
}
RTEST_END;

RTEST (rmpint, to_binary_with_size, RTEST_FAST)
{
  rmpint a;
  ruint8 out[256];

  r_memset (out, 0, sizeof (out));
  r_assert (!r_mpint_to_binary_with_size (NULL, NULL, 0));
  r_mpint_init (&a);
  r_mpint_set_u32 (&a, 42);
  r_assert (!r_mpint_to_binary_with_size (&a, NULL, 0));
  r_assert (!r_mpint_to_binary_with_size (NULL, out, 0));
  r_assert (!r_mpint_to_binary_with_size (&a, out, 0));
  r_assert (r_mpint_to_binary_with_size (&a, out, 3));
  r_assert_cmpuint (out[0], ==, 0);
  r_assert_cmpuint (out[1], ==, 0);
  r_assert_cmpuint (out[2], ==, 42);

  r_mpint_clear (&a);
}
RTEST_END;

RTEST (rmpint, to_str, RTEST_FAST)
{
  rmpint a;
  rchar * str;

  r_assert_cmpptr (r_mpint_to_str (NULL), ==, NULL);

  r_mpint_init (&a);
  r_assert_cmpptr ((str = r_mpint_to_str (&a)), !=, NULL);
  r_assert_cmpstr (str, ==, "");
  r_mpint_clear (&a);
  r_free (str);

  r_mpint_init_str (&a, "0xfedcba98765432100123456789abcdef", NULL, 0);
  r_assert_cmpptr ((str = r_mpint_to_str (&a)), !=, NULL);
  r_assert_cmpstr (str, ==, "0xfedcba98765432100123456789abcdef");
  r_mpint_clear (&a);
  r_free (str);
}
RTEST_END;

RTEST (rmpint, init_str, RTEST_FAST)
{
  rmpint a;

  /* Small hexadecimal number */
  r_mpint_init_str (&a, "0x123456", NULL, 0);
  r_assert_cmpuint (a.dig_alloc, >=, RMPINT_DEF_DIGITS);
  r_assert_cmpuint (a.dig_used, ==, 1);
  r_assert_cmpuint (r_mpint_get_digit (&a, 0), ==, 0x123456);
  r_mpint_clear (&a);

  /* Big hexadecimal number */
  r_mpint_init_str (&a, "0xfedcba98765432100123456789abcdef", NULL, 0);
  r_assert_cmpuint (a.dig_alloc, >=, RMPINT_DEF_DIGITS);
  r_assert_cmpuint (a.dig_used, ==, 4);
  r_assert_cmpuint (r_mpint_get_digit (&a, 3), ==, 0xfedcba98);
  r_assert_cmpuint (r_mpint_get_digit (&a, 2), ==, 0x76543210);
  r_assert_cmpuint (r_mpint_get_digit (&a, 1), ==, 0x01234567);
  r_assert_cmpuint (r_mpint_get_digit (&a, 0), ==, 0x89abcdef);
  r_mpint_clear (&a);

  /* hexadecimal number with leading zeros */
  r_mpint_init_str (&a, "0x000000000000000099260744681bfe8cc70b677d15d1546a"
      "34f2f4d361a43fed28555239471420e41a82e74d576982cf", NULL, 0);
  r_assert_cmpuint (a.dig_alloc, >=, RMPINT_DEF_DIGITS);
  r_assert_cmpuint (a.dig_used, ==, 10);
  r_mpint_clear (&a);

  /* Small decimal number */
  r_mpint_init_str (&a, "-4294967295", NULL, 0);
  r_assert_cmpuint (a.dig_alloc, >=, RMPINT_DEF_DIGITS);
  r_assert_cmpuint (a.dig_used, ==, 1);
  r_assert_cmpuint (r_mpint_get_digit (&a, 0), ==, 0xffffffff);
  r_mpint_clear (&a);

  /* Big decimal number */
  r_mpint_init_str (&a,
      "1314413183426951221926094199371466960500662574317200"
      "6030529504645527800951523697620149903055663251854220"
      "067020503783524785523675819158836547734770656069477", NULL, 0);
  r_assert_cmpuint (a.dig_alloc, >=, RMPINT_DEF_DIGITS);
  r_assert_cmpuint (a.dig_used, ==, 16);
  r_assert_cmpuint (r_mpint_get_digit (&a, 15), ==, 0xfaf72d97);
  r_assert_cmpuint (r_mpint_get_digit (&a, 14), ==, 0x665c4766);
  r_assert_cmpuint (r_mpint_get_digit (&a, 13), ==, 0xb9bb3c33);
  r_assert_cmpuint (r_mpint_get_digit (&a, 12), ==, 0x75cc54e0);
  r_assert_cmpuint (r_mpint_get_digit (&a, 11), ==, 0x71121f90);
  r_assert_cmpuint (r_mpint_get_digit (&a, 10), ==, 0xb4aa944c);
  r_assert_cmpuint (r_mpint_get_digit (&a,  9), ==, 0xb88e4bee);
  r_assert_cmpuint (r_mpint_get_digit (&a,  8), ==, 0x64f9d3f8);
  r_assert_cmpuint (r_mpint_get_digit (&a,  7), ==, 0x71dfb9a7);
  r_assert_cmpuint (r_mpint_get_digit (&a,  6), ==, 0x0555dfce);
  r_assert_cmpuint (r_mpint_get_digit (&a,  5), ==, 0x39193d1b);
  r_assert_cmpuint (r_mpint_get_digit (&a,  4), ==, 0xebd5fa63);
  r_assert_cmpuint (r_mpint_get_digit (&a,  3), ==, 0x01522e01);
  r_assert_cmpuint (r_mpint_get_digit (&a,  2), ==, 0x7b05335f);
  r_assert_cmpuint (r_mpint_get_digit (&a,  1), ==, 0xf5816af9);
  r_assert_cmpuint (r_mpint_get_digit (&a,  0), ==, 0xc865c765);
  r_mpint_clear (&a);

  /* decimal number with leading zeros */
  r_mpint_init_str (&a, "0000000000000000"
      "1314413183426951221926094199371466960500662574317200", NULL, 10);
  r_assert_cmpuint (a.dig_alloc, >=, RMPINT_DEF_DIGITS);
  r_assert_cmpuint (a.dig_used, ==, 6);
  r_mpint_clear (&a);

  {
    rmpint b;
    static const ruint8 bin[] = {
      0x68, 0x9A, 0x56, 0x95, 0x30, 0x44, 0x5C, 0x4F, 0x74, 0x32, 0x87, 0x02,
      0x9F, 0x4C, 0xF8, 0x6C, 0xAE, 0xCA, 0x9E, 0x61, 0x81, 0x21, 0x94, 0x0E,
      0x2F, 0x4A, 0x8D, 0x55, 0x1B, 0xA3, 0x95, 0x2D, 0x3E, 0xDB, 0xB6, 0x80,
      0x49, 0xAB, 0xD6, 0x13, 0x09, 0xBD, 0x8A, 0x82, 0xEB, 0xD0, 0xA7, 0x7E,
      0xDE, 0x3D, 0xA6, 0x9B, 0xF4, 0x4A, 0x18, 0x89, 0xAD, 0x4F, 0x91, 0x5D,
      0xC1, 0x00, 0x00, 0x00, 0x00
    };
    r_mpint_init_binary (&b, bin, sizeof (bin));
    r_mpint_init_str (&a,
        "14024953728730578789345009768938286552406233692216360596743065811"
        "05058015625183421168010093796539719923247191572873565397777876666"
        "439544923672811350299508736", NULL, 0);
    r_assert_cmpuint (a.dig_used, ==, 17);
    r_assert_cmpint (r_mpint_cmp (&a, &b), ==, 0);
    r_mpint_clear (&b);
  }
  r_mpint_clear (&a);
}
RTEST_END;

RTEST (rmpint, cmp, RTEST_FAST)
{
  rmpint a = R_MPINT_INIT, b = R_MPINT_INIT;

  r_assert_cmpint (r_mpint_cmp (NULL, NULL), ==, 0);
  r_assert_cmpint (r_mpint_cmp (NULL, &b), <, 0);
  r_assert_cmpint (r_mpint_cmp (&a, NULL), >, 0);
  r_assert_cmpint (r_mpint_ucmp (NULL, NULL), ==, 0);
  r_assert_cmpint (r_mpint_ucmp (NULL, &b), <, 0);
  r_assert_cmpint (r_mpint_ucmp (&a, NULL), >, 0);

  r_mpint_init (&a);
  r_mpint_init (&b);

  r_assert_cmpint (r_mpint_cmp (&a, &b), ==, 0);
  r_assert_cmpint (r_mpint_ucmp (&a, &b), ==, 0);

  r_mpint_set_u32 (&a, 1);
  r_assert_cmpint (r_mpint_cmp (&a, &b), >, 0);
  r_assert_cmpint (r_mpint_ucmp (&a, &b), >, 0);

  r_mpint_set_i32 (&b, -1);
  r_assert_cmpint (r_mpint_cmp (&a, &b), >, 0);
  r_assert_cmpint (r_mpint_ucmp (&a, &b), ==, 0);

  r_mpint_set_i32 (&b, -2);
  r_assert_cmpint (r_mpint_cmp (&a, &b), >, 0);
  r_assert_cmpint (r_mpint_ucmp (&a, &b), <, 0);

  r_mpint_clear (&a);
  r_mpint_clear (&b);

  r_mpint_init_str (&a, "0xfedcba98765432100123456789abcdef", NULL, 0);
  r_mpint_init_copy (&b, &a);
  r_assert_cmpint (r_mpint_cmp (&a, &b), ==, 0);
  r_assert_cmpint (r_mpint_ucmp (&a, &b), ==, 0);

  b.sign = 1;
  r_assert (r_mpint_isneg (&b));
  r_assert_cmpint (r_mpint_cmp (&a, &b), >, 0);
  r_assert_cmpint (r_mpint_ucmp (&a, &b), ==, 0);

  r_mpint_clear (&b);
  r_mpint_init_str (&b, "0xedcba987542013589abcde", NULL, 0);
  r_assert_cmpint (r_mpint_cmp (&a, &b), >, 0);
  r_assert_cmpint (r_mpint_ucmp (&a, &b), >, 0);

  r_mpint_clear (&a);
  r_mpint_clear (&b);
}
RTEST_END;

RTEST (rmpint, cmp_x32, RTEST_FAST)
{
  rmpint a;

  r_assert_cmpint (r_mpint_cmp_i32 (NULL, 0), <, 0);
  r_assert_cmpint (r_mpint_ucmp_u32 (NULL, 0), <, 0);

  r_mpint_init (&a);
  r_assert_cmpint (r_mpint_cmp_i32 (&a, 0), ==, 0);
  r_assert_cmpint (r_mpint_ucmp_u32 (&a, 0), ==, 0);

  r_mpint_set_u32 (&a, 1);
  r_assert_cmpint (r_mpint_cmp_i32 (&a, 0), >, 0);
  r_assert_cmpint (r_mpint_cmp_i32 (&a, -1), >, 0);
  r_assert_cmpint (r_mpint_cmp_i32 (&a, 1), ==, 0);
  r_assert_cmpint (r_mpint_ucmp_u32 (&a, 0), >, 0);

  r_mpint_set_i32 (&a, -1);
  r_assert_cmpint (r_mpint_cmp_i32 (&a, 0), <, 0);
  r_assert_cmpint (r_mpint_cmp_i32 (&a, 1), <, 0);
  r_assert_cmpint (r_mpint_cmp_i32 (&a, -1), ==, 0);
  r_assert_cmpint (r_mpint_ucmp_u32 (&a, 0), >, 0);
  r_assert_cmpint (r_mpint_ucmp_u32 (&a, 1), ==, 0);

  r_mpint_clear (&a);

  r_mpint_init_str (&a, "0xfedcba98765432100123456789abcdef", NULL, 0);
  r_assert_cmpint (r_mpint_cmp_i32 (&a, 45653456), >, 0);
  r_assert_cmpint (r_mpint_ucmp_u32 (&a, 45653456), >, 0);

  a.sign = 1;
  r_assert (r_mpint_isneg (&a));
  r_assert_cmpint (r_mpint_cmp_i32 (&a, 45653456), <, 0);
  r_assert_cmpint (r_mpint_ucmp_u32 (&a, 45653456), >, 0);

  r_mpint_clear (&a);
}
RTEST_END;

RTEST (rmpint, add, RTEST_FAST)
{
  rmpint a, b, sum;

  r_mpint_init (&a);
  r_mpint_init (&b);
  r_mpint_init_str (&sum, "0x1aabbaaba", NULL, 16);

  r_assert (!r_mpint_add (NULL, &a, &b));
  r_assert (!r_mpint_add (&sum, NULL, &b));
  r_assert (!r_mpint_add (&sum, &a, NULL));

  r_assert (r_mpint_add_u32 (&a, &a, 0xbaadbaad));
  r_assert_cmpuint (r_mpint_get_digit (&a, 0), ==, 0xbaadbaad);
  r_assert (r_mpint_add_u32 (&b, &b, 0xf00df00d));
  r_assert_cmpuint (r_mpint_get_digit (&b, 0), ==, 0xf00df00d);

  r_assert_cmpuint (a.dig_used, ==, 1);
  r_assert (r_mpint_add (&a, &a, &b));
  r_assert_cmpuint (a.dig_used, ==, 2);
  r_assert_cmpint (r_mpint_cmp (&a, &sum), ==, 0);

  a.sign = 1;
  r_assert (r_mpint_add (&a, &a, &b));
  r_assert_cmpuint (a.dig_used, ==, 1);
  r_assert_cmpuint (r_mpint_get_digit (&a, 0), ==, 0xbaadbaad);

  r_mpint_clear (&a);
  r_mpint_clear (&b);
  r_mpint_clear (&sum);

  r_mpint_init_str (&a, "0xffffffffffffffff", NULL, 16);
  r_mpint_init_str (&sum, "0x10000000000000001", NULL, 16);
  r_assert_cmpuint (a.dig_used, ==, 2);
  r_assert (r_mpint_add_u32 (&a, &a, 2));
  r_assert_cmpuint (a.dig_used, ==, 3);
  r_assert_cmpint (r_mpint_cmp (&sum, &a), ==, 0);
  r_mpint_clear (&a);
  r_mpint_clear (&sum);

}
RTEST_END;

RTEST (rmpint, sub, RTEST_FAST)
{
  rmpint a = R_MPINT_INIT, b = R_MPINT_INIT, diff = R_MPINT_INIT;

  r_assert (!r_mpint_sub (NULL, &a, &b));
  r_assert (!r_mpint_sub (&diff, NULL, &b));
  r_assert (!r_mpint_sub (&diff, &a, NULL));

  r_mpint_init_str (&a, "0xf00df00df00df00d", NULL, 16);
  r_mpint_init_str (&b, "0xbaadbaadbaadbaad", NULL, 16);
  r_assert_cmpuint (a.dig_used, ==, 2);
  r_assert_cmpuint (b.dig_used, ==, 2);

  r_assert (r_mpint_sub (&a, &a, &b));

  r_mpint_init_str (&diff, "0x3560356035603560", NULL, 16);
  r_assert_cmpint (r_mpint_cmp (&a, &diff), ==, 0);
  r_mpint_clear (&diff);

  r_assert (r_mpint_sub_u32 (&a, &a, 1));
  r_mpint_init_str (&diff, "0x356035603560355f", NULL, 16);
  r_assert_cmpint (r_mpint_cmp (&a, &diff), ==, 0);
  r_mpint_clear (&diff);

  r_mpint_clear (&a);
  r_mpint_clear (&b);
  r_mpint_clear (&diff);

  r_mpint_init_str (&a, "124835812584283582438528", NULL, 10);
  r_mpint_init_str (&b, "234845527586835683495634", NULL, 10);
  r_assert (r_mpint_sub (&a, &a, &b));

  r_mpint_init_str (&diff, "-110009715002552101057106", NULL, 10);
  r_assert_cmpuint (a.sign, ==, diff.sign);
  r_assert_cmpint (r_mpint_cmp (&a, &diff), ==, 0);
  r_mpint_clear (&a);
  r_mpint_clear (&b);
  r_mpint_clear (&diff);
}
RTEST_END;

RTEST (rmpint, mul, RTEST_FAST)
{
  rmpint a = R_MPINT_INIT, b = R_MPINT_INIT, product = R_MPINT_INIT;

  r_assert (!r_mpint_mul (NULL, &a, &b));
  r_assert (!r_mpint_mul (&product, NULL, &b));
  r_assert (!r_mpint_mul (&product, &a, NULL));

  r_mpint_init_str (&a, "124835812584283582438528", NULL, 10);
  r_mpint_init_str (&b, "234845527586835683495634", NULL, 10);
  r_assert (r_mpint_mul (&a, &a, &b));
  r_mpint_init_str (&product, "29317132268087419237854977564655193492961386752",
      NULL, 10);
  r_assert_cmpint (r_mpint_cmp (&a, &product), ==, 0);
  r_mpint_clear (&product);

  r_assert (r_mpint_mul (&b, &b, &b));
  r_mpint_init_str (&product, "55152421827539200050250857282023923061697061956",
      NULL, 10);
  r_assert_cmpint (r_mpint_cmp (&b, &product), ==, 0);
  r_mpint_clear (&product);

  r_mpint_clear (&a);
  r_mpint_clear (&b);

  r_mpint_init_str (&a, "32988508445363273104", NULL, 10);
  r_mpint_init_str (&b, "11842699746565636369428991229064723401144829996871"
      "36371896483394424964980473856", NULL, 10);
  r_assert_cmpuint (r_mpint_digits_used (&a), ==, 3);
  r_assert_cmpuint (r_mpint_digits_used (&b), ==, 9);
  r_assert (r_mpint_mul (&a, &a, &b));
  r_mpint_init_str (&product, "39067300060548198941638232905149031772162646"
      "410671562516825380181480357066568272081261957059969024", NULL, 10);
  r_assert_cmpuint (r_mpint_digits_used (&product), ==, 11);
  r_assert_cmpuint (r_mpint_digits_used (&a), ==, r_mpint_digits_used (&product));
  r_assert_cmpint (r_mpint_cmp (&product, &a), ==, 0);
  r_mpint_clear (&product);
  r_mpint_clear (&a);
  r_mpint_clear (&b);

  r_mpint_init_str (&a, "11842699746565636369428991229064723401144829996871"
      "36371896483394424964980473856", NULL, 10);
  r_assert_cmpuint (r_mpint_digits_used (&a), ==, 9);
  r_assert (r_mpint_mul (&a, &a, &a));
  r_mpint_init_str (&product,
      "14024953728730578789345009768938286552406233692216360596743065811050"
      "58015625183421168010093796539719923247191572873565397777876666439544"
      "923672811350299508736", NULL, 10);
  r_assert_cmpuint (r_mpint_digits_used (&product), ==, 17);
  r_assert_cmpuint (r_mpint_digits_used (&a), ==, r_mpint_digits_used (&product));
  r_assert_cmpmem (product.data, ==, a.data, sizeof (rmpint_digit) * 17);
  r_assert_cmpint (r_mpint_cmp (&product, &a), ==, 0);
  r_mpint_clear (&product);
  r_mpint_clear (&a);
}
RTEST_END;

/* Independent schoolbook reference: sum_i (a * b_digit[i]) << i digits, built
 * only from mul-by-digit / shift / add, none of which use the Comba path. */
static void
r_test_mpint_mul_ref (rmpint * ref, const rmpint * a, const rmpint * b)
{
  rmpint term = R_MPINT_INIT;
  ruint16 i, nb = r_mpint_digits_used (b);

  r_mpint_zero (ref);
  for (i = 0; i < nb; i++) {
    r_assert (r_mpint_mul_u32 (&term, a, r_mpint_get_digit (b, i)));
    r_assert (r_mpint_shl_digit (&term, &term, i));
    r_assert (r_mpint_add (ref, ref, &term));
  }
  r_mpint_clear (&term);
}

/* The 1024- and 2048-bit fixed-size Comba path must agree with the schoolbook
 * reference for random full-size operands (and their squares). */
RTEST (rmpint, mul_comba, RTEST_FAST)
{
  static const ruint16 ndig[] = { 32, 64 };   /* 1024-bit, 2048-bit */
  rmpint a = R_MPINT_INIT, b = R_MPINT_INIT;
  rmpint prod = R_MPINT_INIT, ref = R_MPINT_INIT;
  RPrng * prng;
  rsize ni;

  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);

  for (ni = 0; ni < R_N_ELEMENTS (ndig); ni++) {
    ruint8 buf[64 * sizeof (rmpint_digit)];
    rsize nbytes = ndig[ni] * sizeof (rmpint_digit);
    int it;

    for (it = 0; it < 64; it++) {
      r_assert (r_prng_fill (prng, buf, nbytes));
      buf[0] |= 0x80;                 /* force top digit non-zero -> dig_used == n */
      r_mpint_init_binary (&a, buf, nbytes);
      r_assert (r_prng_fill (prng, buf, nbytes));
      buf[0] |= 0x80;
      r_mpint_init_binary (&b, buf, nbytes);
      r_assert_cmpuint (r_mpint_digits_used (&a), ==, ndig[ni]);
      r_assert_cmpuint (r_mpint_digits_used (&b), ==, ndig[ni]);

      /* a * b */
      r_assert (r_mpint_mul (&prod, &a, &b));
      r_test_mpint_mul_ref (&ref, &a, &b);
      r_assert_cmpint (r_mpint_cmp (&prod, &ref), ==, 0);

      /* a * a (squaring also takes the equal-size path) */
      r_assert (r_mpint_mul (&prod, &a, &a));
      r_test_mpint_mul_ref (&ref, &a, &a);
      r_assert_cmpint (r_mpint_cmp (&prod, &ref), ==, 0);

      r_mpint_clear (&a);
      r_mpint_clear (&b);
    }
  }

  r_mpint_clear (&prod);
  r_mpint_clear (&ref);
  r_prng_unref (prng);
}
RTEST_END;

RTEST (rmpint, div, RTEST_FAST)
{
  rmpint n = R_MPINT_INIT, d = R_MPINT_INIT, q = R_MPINT_INIT, r = R_MPINT_INIT, cmp;

  r_assert (!r_mpint_div (NULL, NULL, &n, &d));
  r_assert (!r_mpint_div (&q, NULL, NULL, &d));
  r_assert (!r_mpint_div (&q, NULL, &n, NULL));
  r_assert (!r_mpint_div (NULL, &r, NULL, &d));
  r_assert (!r_mpint_div (NULL, &r, &n, NULL));

  r_assert (!r_mpint_div_i32 (&q, &r, &n, 0));
  r_assert (!r_mpint_div_u32 (&q, &r, &n, 0));

  r_mpint_init (&q);
  r_mpint_init (&r);
  r_mpint_init_str (&n, "234845527586835683495634", NULL, 10);
  r_mpint_init_str (&d, "1248358125842835824385", NULL, 10);

  r_assert (r_mpint_div (&q, &r, &n, &d));
  r_assert_cmpuint (q.sign, ==, 0);
  r_assert_cmpuint (q.dig_used, ==, 1);
  r_assert_cmpuint (r_mpint_get_digit (&q, 0), ==, 188);
  r_mpint_init_str (&cmp, "154199928382548511254", NULL, 10);
  r_assert_cmpint (r_mpint_cmp (&r, &cmp), ==, 0);
  r_mpint_clear (&cmp);

  r_assert (r_mpint_div (&q, &r, &d, &n));
  r_assert (r_mpint_iszero (&q));
  r_mpint_init_copy (&cmp, &d);
  r_assert_cmpint (r_mpint_cmp (&r, &cmp), ==, 0);
  r_mpint_clear (&cmp);

  n.sign = 1;
  r_assert (r_mpint_div (&q, &r, &n, &d));
  r_assert_cmpuint (q.sign, !=, 0);
  r_assert_cmpuint (q.dig_used, ==, 1);
  r_assert_cmpuint (r_mpint_get_digit (&q, 0), ==, 188);
  r_mpint_init_str (&cmp, "-154199928382548511254", NULL, 10);
  r_assert_cmpint (r_mpint_cmp (&r, &cmp), ==, 0);
  r_mpint_clear (&cmp);

  n.sign = 0;
  r_assert (r_mpint_div_u32 (&q, &r, &n, 5436258));
  r_mpint_init_str (&cmp, "43199849526427127", NULL, 10);
  r_assert_cmpint (r_mpint_cmp (&q, &cmp), ==, 0);
  r_mpint_clear (&cmp);
  r_mpint_init_str (&cmp, "2924868", NULL, 10);
  r_assert_cmpint (r_mpint_cmp (&r, &cmp), ==, 0);
  r_mpint_clear (&cmp);

  n.sign = 1;
  r_assert (r_mpint_div_i32 (&q, &r, &n, -5436258));
  r_mpint_init_str (&cmp, "43199849526427127", NULL, 10);
  r_assert_cmpint (r_mpint_cmp (&q, &cmp), ==, 0);
  r_mpint_clear (&cmp);
  r_mpint_init_str (&cmp, "-2924868", NULL, 10);
  r_assert_cmpint (r_mpint_cmp (&r, &cmp), ==, 0);
  r_mpint_clear (&cmp);

  r_mpint_clear (&r);
  r_mpint_clear (&q);
  r_mpint_clear (&n);
  r_mpint_clear (&d);
}
RTEST_END;

RTEST (rmpint, div_aliasing, RTEST_FAST)
{
  /* Calling r_mpint_div with q (or r) aliased to n must still produce
   * the same (quotient, remainder) as the unaliased call. Pre-fix the
   * quotient buffer wasn't zeroed before the algorithm wrote into it,
   * so when q == n the top quotient digit inherited the corresponding
   * digit of n's representation — the symptom that surfaced inside DSA
   * keygen as a g that didn't actually have order q. */
  rmpint n, d, expected_q, expected_r, got;
  r_mpint_init_str (&n, "234845527586835683495634", NULL, 10);
  r_mpint_init_str (&d, "1248358125842835824385", NULL, 10);
  r_mpint_init (&expected_q);
  r_mpint_init (&expected_r);
  r_assert (r_mpint_div (&expected_q, &expected_r, &n, &d));

  /* q == n */
  r_mpint_init_copy (&got, &n);
  r_assert (r_mpint_div (&got, NULL, &got, &d));
  r_assert_cmpint (r_mpint_cmp (&got, &expected_q), ==, 0);
  r_mpint_clear (&got);

  /* r == n */
  r_mpint_init_copy (&got, &n);
  r_assert (r_mpint_div (NULL, &got, &got, &d));
  r_assert_cmpint (r_mpint_cmp (&got, &expected_r), ==, 0);
  r_mpint_clear (&got);

  /* Also check the documented mod shortcut, which expands to
   * r_mpint_div (NULL, dst, dst, mod). */
  r_mpint_init_copy (&got, &n);
  r_assert (r_mpint_mod (&got, &got, &d));
  r_assert_cmpint (r_mpint_cmp (&got, &expected_r), ==, 0);
  r_mpint_clear (&got);

  r_mpint_clear (&n);
  r_mpint_clear (&d);
  r_mpint_clear (&expected_q);
  r_mpint_clear (&expected_r);
}
RTEST_END;

RTEST (rmpint, shl, RTEST_FAST)
{
  rmpint a = R_MPINT_INIT, res;

  r_assert (!r_mpint_shl (NULL, &a, 4));
  r_assert (!r_mpint_shl (&a, NULL, 4));

  r_mpint_init_str (&a, "0x3560356035603560", NULL, 16);
  r_assert (r_mpint_shl (&a, &a, sizeof (rmpint_digit) * 8));
  r_mpint_init_str (&res, "0x356035603560356000000000", NULL, 16);
  r_assert_cmpint (r_mpint_cmp (&a, &res), ==, 0);
  r_mpint_clear (&a);
  r_mpint_clear (&res);

  r_mpint_init_str (&a, "0x3560356035603560", NULL, 16);
  r_assert (r_mpint_shl (&a, &a, 16));
  r_mpint_init_str (&res, "0x35603560356035600000", NULL, 16);
  r_assert_cmpint (r_mpint_cmp (&a, &res), ==, 0);
  r_mpint_clear (&a);
  r_mpint_clear (&res);

  r_mpint_init_str (&a, "0x3560356035603560", NULL, 16);
  r_assert (r_mpint_shl (&a, &a, 48));
  r_mpint_init_str (&res, "0x3560356035603560000000000000", NULL, 16);
  r_assert_cmpint (r_mpint_cmp (&a, &res), ==, 0);
  r_mpint_clear (&a);
  r_mpint_clear (&res);

  r_mpint_init (&a);
  r_assert (r_mpint_shl (&a, &a, 16));
  r_assert (r_mpint_iszero (&a));
  r_mpint_clear (&a);
}
RTEST_END;

RTEST (rmpint, shr, RTEST_FAST)
{
  rmpint a = R_MPINT_INIT, res;

  r_assert (!r_mpint_shr (NULL, &a, 4));
  r_assert (!r_mpint_shr (&a, NULL, 4));

  r_mpint_init_str (&a, "0x3560356035603560", NULL, 16);
  r_assert (r_mpint_shr (&a, &a, sizeof (rmpint_digit) * 8));
  r_mpint_init_str (&res, "0x35603560", NULL, 16);
  r_assert_cmpint (r_mpint_cmp (&a, &res), ==, 0);
  r_mpint_clear (&a);
  r_mpint_clear (&res);

  r_mpint_init_str (&a, "0x3560356035603560", NULL, 16);
  r_assert (r_mpint_shr (&a, &a, 16));
  r_mpint_init_str (&res, "0x356035603560", NULL, 16);
  r_assert_cmpint (r_mpint_cmp (&a, &res), ==, 0);
  r_mpint_clear (&a);
  r_mpint_clear (&res);

  r_mpint_init_str (&a, "0x3560356035603560", NULL, 16);
  r_assert (r_mpint_shr (&a, &a, 48));
  r_mpint_init_str (&res, "0x3560", NULL, 16);
  r_assert_cmpint (r_mpint_cmp (&a, &res), ==, 0);
  r_mpint_clear (&a);
  r_mpint_clear (&res);

  r_mpint_init_str (&a, "0x3560356035603560", NULL, 16);
  r_assert (r_mpint_shr (&a, &a, 80));
  r_assert (r_mpint_iszero (&a));
  r_mpint_clear (&a);
}
RTEST_END;

RTEST (rmpint, gcd, RTEST_FAST)
{
  rmpint a = R_MPINT_INIT, b = R_MPINT_INIT, res;

  r_assert (!r_mpint_gcd (NULL, &a, &b));
  r_assert (!r_mpint_gcd (&res, NULL, &b));
  r_assert (!r_mpint_gcd (&res, &a, NULL));

  r_mpint_init_str (&a, "3457247357828345792348577567", NULL, 10);
  r_mpint_init_str (&b, "9243587249656426", NULL, 10);
  r_assert (r_mpint_gcd (&a, &a, &b));

  r_mpint_init_str (&res, "17", NULL, 10);
  r_assert_cmpint (r_mpint_cmp (&a, &res), ==, 0);
  r_mpint_clear (&res);
  r_mpint_clear (&a);
  r_mpint_clear (&b);

  r_mpint_init_str (&a, "324958749843759385732954874325984357439658735983745", NULL, 10);
  r_mpint_init_str (&b, "2348249874968739", NULL, 10);
  r_assert (r_mpint_gcd (&a, &a, &b));

  r_mpint_init_str (&res, "1", NULL, 10);
  r_assert_cmpint (r_mpint_cmp (&a, &res), ==, 0);
  r_mpint_clear (&res);
  r_mpint_clear (&a);
  r_mpint_clear (&b);
}
RTEST_END;

/* A prime of a public modulus is as secret as what it was found from. */
RTEST (rmpint, gcd_wipes_scratch, RTEST_FAST)
{
  ruint8 needle[16];
  rmpint x, n, p, res;

  r_mpint_init_str (&p, "0xf0ce583505c6af03895fd7b326b94c7b", NULL, 16);
  r_assert_cmpuint (r_mpint_digits_used (&p) * sizeof (rmpint_digit), ==, sizeof (needle));
  r_memcpy (needle, p.data, sizeof (needle));
  r_mpint_init_secure (&x);
  r_mpint_init (&n);
  r_mpint_init (&res);
  r_assert (r_mpint_mul_u32 (&x, &p, 10));
  r_assert (r_mpint_mul_u32 (&n, &p, 21));

  r_wipe_witness_install ();
  r_assert (r_mpint_lcm (&res, &x, &n));
  r_assert (r_mpint_gcd (&res, &x, &n));
  r_assert (r_mpint_gcd (&res, &n, &x));
  r_wipe_witness_uninstall ();

  r_assert_cmpint (r_mpint_cmp (&res, &p), ==, 0);
  r_assert (!r_wipe_witness_freed_contains (needle, sizeof (needle)));

  r_mpint_clear (&x);
  r_mpint_clear (&n);
  r_mpint_clear (&p);
  r_mpint_clear (&res);
}
RTEST_END;

RTEST (rmpint, lcm, RTEST_FAST)
{
  rmpint a = R_MPINT_INIT, b = R_MPINT_INIT, res;

  r_assert (!r_mpint_lcm (NULL, &a, &b));
  r_assert (!r_mpint_lcm (&res, NULL, &b));
  r_assert (!r_mpint_lcm (&res, &a, NULL));

  r_mpint_init_str (&a, "2385729485729457928345791354", NULL, 10);
  r_mpint_init_str (&b, "425824359872495723", NULL, 10);
  r_assert (r_mpint_lcm (&a, &a, &b));

  r_mpint_init_str (&res, "1015901731089684842289256111254935507415378942",
      NULL, 10);
  r_assert_cmpint (r_mpint_cmp (&a, &res), ==, 0);
  r_mpint_clear (&res);

  r_mpint_clear (&a);
  r_mpint_clear (&b);
}
RTEST_END;

RTEST (rmpint, exp, RTEST_FAST)
{
  rmpint b = R_MPINT_INIT, res;
  ruint16 e = 42;

  r_assert (!r_mpint_exp (NULL, &b, e));
  r_assert (!r_mpint_exp (&res, NULL, e));

  r_mpint_init_str (&b, "5743562348", NULL, 10);
  r_mpint_init (&res);

  r_assert (r_mpint_exp (&res, &b, 0));
  r_assert_cmpuint (res.sign, ==, 0);
  r_assert_cmpuint (res.dig_used, ==, 1);
  r_assert_cmpuint (r_mpint_get_digit (&res, 0), ==, 1);

  r_assert (r_mpint_exp (&res, &b, 1));
  r_assert_cmpint (r_mpint_cmp (&res, &b), ==, 0);
  r_mpint_clear (&res);

  r_mpint_init_str (&res,
      "7684511633251468012111941373117957534768313142611896481287772575946926"
      "3460592407893170235158810804665815408320793320253528501291755061559579"
      "7512324561371665369516872320432258126057797181660079137299773680498462"
      "5705937097166808855574101096405852870118263887064440536268245014411337"
      "0160519826963013677605433875409569605845334283650503173756058464363892"
      "922878014215374707435055836423525033085557552643374479048704", NULL, 10);
  r_assert (r_mpint_exp (&b, &b, e));
  r_assert_cmpint (r_mpint_digits_used (&b), ==, r_mpint_digits_used (&res));
  r_assert_cmpint (r_mpint_cmp (&b, &res), ==, 0);
  r_mpint_clear (&res);

  r_mpint_clear (&b);
}
RTEST_END;

RTEST (rmpint, invmod, RTEST_FAST)
{
  rmpint a, m, res;

  r_mpint_init (&a);
  r_mpint_init (&m);
  r_mpint_init (&res);

  r_assert (!r_mpint_invmod (NULL, &a, &m));
  r_assert (!r_mpint_invmod (&res, NULL, &m));
  r_assert (!r_mpint_invmod (&res, &a, NULL));

  /* Return 0 when no possible inverse exists. */
  r_mpint_set_u32 (&a, 32);
  r_mpint_set_u32 (&m, 1024);
  r_assert (r_mpint_invmod (&res, &a, &m));
  r_assert (r_mpint_iszero (&res));
  r_mpint_set_u32 (&a, 3311);
  r_mpint_set_u32 (&m, 1022);
  r_assert (r_mpint_invmod (&res, &a, &m));
  r_assert (r_mpint_iszero (&res));

  r_mpint_set_u32 (&a, 27);
  r_mpint_set_u32 (&m, 393);
  r_assert (r_mpint_invmod (&res, &a, &m));
  r_assert (r_mpint_iszero (&res));

  r_mpint_set_u32 (&a, 42);
  r_mpint_set_u32 (&m, 2017);
  r_mpint_set_u32 (&res, 1969);
  r_assert (r_mpint_invmod (&a, &a, &m));
  r_assert_cmpint (r_mpint_cmp (&a, &res), ==, 0);

  r_mpint_set_u32 (&a, 27);
  r_mpint_set_u32 (&m, 392);
  r_mpint_set_u32 (&res, 363);
  r_assert (r_mpint_invmod (&a, &a, &m));
  r_assert_cmpint (r_mpint_cmp (&a, &res), ==, 0);
  r_mpint_clear (&a);
  r_mpint_clear (&m);
  r_mpint_clear (&res);

  r_mpint_init_str (&a, "234535235234", NULL, 10);
  r_mpint_init_str (&m, "2345665654331", NULL, 10);
  r_mpint_init_str (&res, "146170270779", NULL, 10);
  r_assert_cmpuint (r_mpint_digits_used (&a), >, 1);
  r_assert_cmpuint (r_mpint_digits_used (&m), >, 1);
  r_assert (r_mpint_invmod (&a, &a, &m));
  r_assert_cmpint (r_mpint_cmp (&a, &res), ==, 0);
  r_mpint_clear (&a);
  r_mpint_clear (&m);
  r_mpint_clear (&res);

#if 0
  /* FIXME: bigger integers with even modulo! */
  r_mpint_init_str (&a, "", NULL, 10);
  r_mpint_init_str (&m, "", NULL, 10);
  r_mpint_init_str (&res, "", NULL, 10);
  r_assert_cmpuint (r_mpint_digits_used (&a), >, 1);
  r_assert_cmpuint (r_mpint_digits_used (&m), >, 1);
  r_assert (r_mpint_invmod (&a, &a, &m));
  r_assert_cmpint (r_mpint_cmp (&a, &res), ==, 0);
  r_mpint_clear (&a);
  r_mpint_clear (&m);
  r_mpint_clear (&res);
#endif

  r_mpint_init_str (&a, "324958749843759385732954874325984357439658735983745", NULL, 10);
  r_mpint_init_str (&m, "2348249874968739", NULL, 10);
  r_mpint_init_str (&res, "1741662881064902", NULL, 10);
  r_assert_cmpuint (r_mpint_digits_used (&a), >, 1);
  r_assert_cmpuint (r_mpint_digits_used (&m), >, 1);
  r_assert (r_mpint_invmod (&a, &a, &m));
  r_assert_cmpint (r_mpint_cmp (&a, &res), ==, 0);
  r_mpint_clear (&a);
  r_mpint_clear (&m);
  r_mpint_clear (&res);
}
RTEST_END;

#define cmp_sign(x)   (((x) > 0) - ((x) < 0))

/* Every operand sign, against plain integer arithmetic. */
RTEST (rmpint, negative_operands, RTEST_FAST)
{
  rmpint a, b, dst;
  rint32 x, y, g, t, inv;

  r_mpint_init (&a);
  r_mpint_init (&b);
  r_mpint_init (&dst);

  for (x = -30; x <= 30; x++) {
    for (y = -30; y <= 30; y++) {
      r_mpint_set_i32 (&a, x);
      r_mpint_set_i32 (&b, y);
      r_assert_cmpint (cmp_sign (r_mpint_cmp (&a, &b)), ==, cmp_sign (x - y));
      r_assert_cmpint (cmp_sign (r_mpint_cmp_i32 (&a, y)), ==, cmp_sign (x - y));

      for (g = ABS (x), t = ABS (y); t != 0; ) {
        rint32 r = g % t;
        g = t;
        t = r;
      }
      r_assert (r_mpint_gcd (&dst, &a, &b));
      r_assert_cmpint (r_mpint_cmp_i32 (&dst, g), ==, 0);
      if (g != 0) {
        r_assert (r_mpint_lcm (&dst, &a, &b));
        r_assert_cmpint (r_mpint_cmp_i32 (&dst, ABS (x * y) / g), ==, 0);
      }

      if (y <= 0)
        continue;
      /* A negative operand gets the negated inverse of its magnitude. */
      for (inv = y - 1; inv > 0 && (ABS (x) * inv) % y != 1; inv--);
      r_assert (r_mpint_invmod (&dst, &a, &b));
      r_assert_cmpint (r_mpint_cmp_i32 (&dst, x < 0 ? -inv : inv), ==, 0);
      r_assert (!r_mpint_iszero (&dst) || !r_mpint_isneg (&dst));
    }
  }

  r_mpint_clear (&a);
  r_mpint_clear (&b);
  r_mpint_clear (&dst);
}
RTEST_END;

RTEST (rmpint, invmod_of_zero, RTEST_FAST)
{
  rmpint a, m, dst;

  r_mpint_init (&a);
  r_mpint_init (&m);
  r_mpint_init (&dst);

  r_mpint_set_u32 (&m, 7);
  r_mpint_set_u32 (&dst, 42);
  r_assert (r_mpint_invmod (&dst, &a, &m));
  r_assert (r_mpint_iszero (&dst));

  r_mpint_set_u32 (&m, 8);
  r_mpint_set_u32 (&dst, 42);
  r_assert (r_mpint_invmod (&dst, &a, &m));
  r_assert (r_mpint_iszero (&dst));

  r_mpint_clear (&a);
  r_mpint_clear (&m);
  r_mpint_clear (&dst);
}
RTEST_END;

RTEST (rmpint, expmod, RTEST_FAST)
{
  rmpint b = R_MPINT_INIT, e = R_MPINT_INIT, m = R_MPINT_INIT, res;

  r_assert (!r_mpint_expmod (NULL, &b, &e, &m));
  r_assert (!r_mpint_expmod (&res, NULL, &e, &m));
  r_assert (!r_mpint_expmod (&res, &b, NULL, &m));
  r_assert (!r_mpint_expmod (&res, &b, &e, NULL));

  r_mpint_init_str (&b, "4", NULL, 10);
  r_mpint_init_str (&e, "13", NULL, 10);
  r_mpint_init_str (&m, "497", NULL, 10);
  r_mpint_init_str (&res, "445", NULL, 10);
  r_assert (r_mpint_expmod (&b, &b, &e, &m));
  r_assert_cmpuint (r_mpint_digits_used (&res), ==, r_mpint_digits_used (&b));
  r_assert_cmpint (r_mpint_cmp (&b, &res), ==, 0);
  r_mpint_clear (&res);
  r_mpint_clear (&b);
  r_mpint_clear (&e);
  r_mpint_clear (&m);

  r_mpint_init_str (&b, "4782572232345452435234534", NULL, 10);
  r_mpint_init_str (&e, "2345243524352435452983475", NULL, 10);
  r_mpint_init_str (&m, "42359872349587", NULL, 10);
  r_mpint_init_str (&res, "8454269506363", NULL, 10);
  r_assert (r_mpint_expmod (&b, &b, &e, &m));
  r_assert_cmpuint (r_mpint_digits_used (&res), ==, r_mpint_digits_used (&b));
  r_assert_cmpint (r_mpint_cmp (&b, &res), ==, 0);
  r_mpint_clear (&res);
  r_mpint_clear (&b);
  r_mpint_clear (&e);
  r_mpint_clear (&m);

#if 0
  /* TODO: expomod doesn't currently handle even moduli */
  r_mpint_init_str (&b,
      "2988348162058574136915891421498819466320163312926952423791023078876139",
      NULL, 10);
  r_mpint_init_str (&e,
      "2351399303373464486466122544523690094744975233415544072992656881240319",
      NULL, 10);
  r_mpint_init_str (&m, "10000000000000000000000000000000000000000", NULL, 10);
  r_mpint_init_str (&res, "1527229998585248450016808958343740453059", NULL, 10);
  r_assert (r_mpint_expmod (&b, &b, &e, &m));
  r_assert_cmpuint (r_mpint_digits_used (&res), ==, r_mpint_digits_used (&b));
  r_assert_cmpint (r_mpint_cmp (&b, &res), ==, 0);
  r_mpint_clear (&res);
  r_mpint_clear (&b);
  r_mpint_clear (&e);
  r_mpint_clear (&m);
#endif

  /* negative base */
  r_mpint_init_str (&b, "-84574752858235447723458223495", NULL, 10);
  r_mpint_init_str (&e, "574382584732592435987234524", NULL, 10);
  r_mpint_init_str (&m, "48542652439519305", NULL, 10);
  r_mpint_init_str (&res, "42956008133040925", NULL, 10);
  r_assert (r_mpint_expmod (&b, &b, &e, &m));
  r_assert_cmpuint (r_mpint_digits_used (&res), ==, r_mpint_digits_used (&b));
  r_assert_cmpint (r_mpint_cmp (&b, &res), ==, 0);
  r_mpint_clear (&res);
  r_mpint_clear (&b);
  r_mpint_clear (&e);
  r_mpint_clear (&m);

#if 0
  /* TODO: negative power -> do invmod first */
  r_mpint_init_str (&b, "754727543295928345872435", NULL, 10);
  r_mpint_init_str (&e, "-37574235838945234", NULL, 10);
  r_mpint_init_str (&m, "847857457824523895872343", NULL, 10);
  r_mpint_init_str (&res, "????????", NULL, 10);
  r_assert (r_mpint_expmod (&b, &b, &e, &m));
  r_assert_cmpuint (r_mpint_digits_used (&res), ==, r_mpint_digits_used (&b));
  r_assert_cmpint (r_mpint_cmp (&b, &res), ==, 0);
  r_mpint_clear (&res);
  r_mpint_clear (&b);
  r_mpint_clear (&e);
  r_mpint_clear (&m);
#endif
}
RTEST_END;

static void
dirty_digits (rmpint * mpi)
{
  ruint16 i;

  for (i = 0; i < mpi->dig_alloc; i++)
    mpi->data[i] = 0xa5a5a5a5;
  mpi->dig_used = mpi->dig_alloc;
}

static rboolean
tail_is_clear (const rmpint * mpi)
{
  ruint16 i;

  for (i = mpi->dig_used; i < mpi->dig_alloc; i++) {
    if (mpi->data[i] != 0)
      return FALSE;
  }
  return TRUE;
}

RTEST (rmpint, shift_and_set_clear_tail, RTEST_FAST)
{
  rmpint a, dst;

  r_mpint_init (&a);
  r_mpint_init (&dst);
  r_mpint_set_u32 (&a, 1);
  r_assert (r_mpint_shl_digit (&a, &a, 10));

  dirty_digits (&dst);
  r_assert (r_mpint_shr_digit (&dst, &a, 3));
  r_assert_cmpuint (r_mpint_digits_used (&dst), ==, 8);
  r_assert (tail_is_clear (&dst));

  dirty_digits (&dst);
  r_assert (r_mpint_shl_digit (&dst, &a, 2));
  r_assert_cmpuint (r_mpint_digits_used (&dst), ==, 13);
  r_assert (tail_is_clear (&dst));

  dirty_digits (&dst);
  r_mpint_set_u64 (&dst, RUINT64_CONSTANT (0x123456789));
  r_assert (tail_is_clear (&dst));

  dirty_digits (&dst);
  r_assert (r_mpint_shl (&dst, &a, 33));
  r_assert (tail_is_clear (&dst));

  dirty_digits (&dst);
  r_assert (r_mpint_shr (&dst, &a, 33));
  r_assert (tail_is_clear (&dst));

  dirty_digits (&dst);
  r_assert (r_mpint_mul (&dst, &a, &a));
  r_assert (tail_is_clear (&dst));

  dirty_digits (&dst);
  r_assert (r_mpint_div_u32 (&dst, NULL, &a, 3));
  r_assert (tail_is_clear (&dst));

  dirty_digits (&dst);
  r_mpint_set (&dst, &a);
  r_assert (tail_is_clear (&dst));

  dirty_digits (&dst);
  r_mpint_set_binary (&dst, "\x01\x02\x03", 3);
  r_assert (tail_is_clear (&dst));

  r_mpint_clear (&a);
  r_mpint_clear (&dst);
}
RTEST_END;

RTEST (rmpint, expmod_unaligned_modulus, RTEST_FAST)
{
  rmpint b, e, m, res, ref;
  rint32 i, bit;

  r_mpint_init_str (&m, "0xcdb8b6d8fe442e3d437204e52db2221a58008a05a6c4647159c324c9859b810e"
      "766ec9d28663ca828dd5f4b3b2e4b06ce60741c7a87ce42c8218072e8c35bf992dc9e9c616612e76"
      "96a6cecc1b78e510617311d8a3c2ce6f447ed4d57b1e2feb89414c343c1027c4d1c386bbc4cd613e"
      "30d8f16adf91b7584a2265b1f5", NULL, 16);
  r_mpint_init_str (&b, "0x133d38f38ea99343b657ac78d02dd66631a98a6ddc28adfdb0e8414d8d6c47c6"
      "d9fb6eb3a53fdd8d5ecdc9fb5e8b4bae04015cea36fddccada640af86cb20ccdb089a8ca7e3a763b"
      "f0e9a3788dcafdfd7ebc6f6237b466120da240998ecf95442d658422b276e4f7ef04cf3ac5412cb3"
      "4ef2604f521b1174fad3765e6e", NULL, 16);
  r_mpint_init_str (&ref, "0xa7c7f2b2093f3305db171fe460981948a973bdcc0eefccb2bbaf3c9f6554d4b7"
      "b582791ca895cb9e6ac8e83c54dd31f1afe462a267e6ffe9b33c0e4dfca48d100bdb6440f523b3de"
      "3e08abb8f0fd84e444e9b0e86255607ea78e4b18216ddfd157309ba6b32473ffd663f8c08ce175fc"
      "bd1e4f3d945a25733fecb6c15f", NULL, 16);
  r_mpint_init_str (&e, "0x10001", NULL, 16);
  r_mpint_init (&res);
  r_assert_cmpuint (r_mpint_bits_used (&m), ==, 1000);
  r_assert (r_mpint_expmod (&res, &b, &e, &m));
  r_assert_cmpint (r_mpint_cmp (&res, &ref), ==, 0);

  /* A 33-bit modulus leaves the top digit almost empty, so about half
   * of all ladder results take the short-input reduce path. */
  r_mpint_set_u64 (&m, RUINT64_CONSTANT (0x1a5a5a5a5));
  for (i = 1; i <= 64; i++) {
    r_mpint_set_u64 (&b, (ruint64) i * RUINT64_CONSTANT (0x2f0f0f0f));
    r_assert (r_mpint_mod (&b, &b, &m));
    r_mpint_set_u32 (&ref, 1);
    for (bit = 16; bit >= 0; bit--) {
      r_assert (r_mpint_mulmod (&ref, &ref, &ref, &m));
      if ((0x10001 >> bit) & 1)
        r_assert (r_mpint_mulmod (&ref, &ref, &b, &m));
    }
    r_assert (r_mpint_expmod (&res, &b, &e, &m));
    r_assert_cmpint (r_mpint_cmp (&res, &ref), ==, 0);
  }

  r_mpint_clear (&res);
  r_mpint_clear (&ref);
  r_mpint_clear (&b);
  r_mpint_clear (&e);
  r_mpint_clear (&m);
}
RTEST_END;

RTEST (rmpint, expmod_ct, RTEST_FAST)
{
  rmpint b, e, m, expected, got;
  ruint i;

  /* NULL guards. */
  {
    rmpint zb = R_MPINT_INIT, ze = R_MPINT_INIT, zm = R_MPINT_INIT;
    r_assert (!r_mpint_expmod_ct (NULL, &zb, &ze, &zm, 32));
    r_assert (!r_mpint_expmod_ct (&got, NULL, &ze, &zm, 32));
    r_assert (!r_mpint_expmod_ct (&got, &zb, NULL, &zm, 32));
    r_assert (!r_mpint_expmod_ct (&got, &zb, &ze, NULL, 32));
  }

  r_mpint_init (&b);
  r_mpint_init (&e);
  r_mpint_init (&m);
  r_mpint_init (&expected);
  r_mpint_init (&got);

  /* Same vector as the r_mpint_expmod test above - 4^13 mod 497 = 445. */
  r_mpint_set_u32 (&b, 4);
  r_mpint_set_u32 (&e, 13);
  r_mpint_set_u32 (&m, 497);
  r_mpint_set_u32 (&expected, 445);
  r_assert (r_mpint_expmod_ct (&got, &b, &e, &m, r_mpint_bits_used (&e)));
  r_assert_cmpint (r_mpint_cmp (&got, &expected), ==, 0);

  /* exp_bits cap larger than e's bit count must still produce the same
   * result - the extra leading-zero iterations are no-ops. */
  r_assert (r_mpint_expmod_ct (&got, &b, &e, &m, 64));
  r_assert_cmpint (r_mpint_cmp (&got, &expected), ==, 0);

  /* Match the variable-time expmod across a handful of cases. */
  r_mpint_set_u32 (&m, 65537);  /* small Fermat prime, used elsewhere */
  for (i = 1; i < 16; i++) {
    r_mpint_set_u32 (&b, 2 + i);
    r_mpint_set_u32 (&e, 1000 + i * 731);
    r_assert (r_mpint_expmod (&expected, &b, &e, &m));
    r_assert (r_mpint_expmod_ct (&got, &b, &e, &m, 32));
    r_assert_cmpint (r_mpint_cmp (&got, &expected), ==, 0);
  }

  /* Multi-digit modulus to exercise the rmpint-sized inner mul + reduce.
   * Clear first - we re-use the mpints with init_str. */
  r_mpint_clear (&b);
  r_mpint_clear (&e);
  r_mpint_clear (&m);
  r_mpint_clear (&expected);
  r_mpint_init_str (&b, "4782572232345452435234534", NULL, 10);
  r_mpint_init_str (&e, "2345243524352435452983475", NULL, 10);
  r_mpint_init_str (&m, "42359872349587", NULL, 10);
  r_mpint_init_str (&expected, "8454269506363", NULL, 10);
  r_assert (r_mpint_expmod_ct (&got, &b, &e, &m, r_mpint_bits_used (&e)));
  r_assert_cmpint (r_mpint_cmp (&got, &expected), ==, 0);

  r_mpint_clear (&b);
  r_mpint_clear (&e);
  r_mpint_clear (&m);
  r_mpint_clear (&expected);
  r_mpint_clear (&got);
}
RTEST_END;

RTEST (rmpint, expmod_ct_with_mp, RTEST_FAST)
{
  /* The _with_mp variant should produce the same answer as the
   * convenience wrapper for any modulus + mp pair the wrapper would
   * derive itself - it's a perf split, not a semantic split. */
  rmpint b, e, m, expected, got;
  rmpint_digit mp;
  ruint i;

  r_mpint_init (&b);
  r_mpint_init (&e);
  r_mpint_init (&m);
  r_mpint_init (&expected);
  r_mpint_init (&got);

  r_mpint_set_u32 (&m, 65537);
  r_assert (r_mpint_montgomery_setup (&mp, &m));
  for (i = 1; i < 16; i++) {
    r_mpint_set_u32 (&b, 2 + i);
    r_mpint_set_u32 (&e, 1000 + i * 731);
    r_assert (r_mpint_expmod_ct (&expected, &b, &e, &m, 32));
    r_assert (r_mpint_expmod_ct_with_mp (&got, &b, &e, &m, mp, 32));
    r_assert_cmpint (r_mpint_cmp (&got, &expected), ==, 0);
  }

  r_mpint_clear (&b);
  r_mpint_clear (&e);
  r_mpint_clear (&m);
  r_mpint_clear (&expected);
  r_mpint_clear (&got);
}
RTEST_END;

RTEST (rmpint, ctz, RTEST_FAST)
{
  rmpint a;
  r_mpint_init (&a);

  r_assert_cmpuint (r_mpint_ctz (&a), ==, 32);

  r_mpint_set_u32 (&a, 1);
  r_assert_cmpuint (r_mpint_ctz (&a), ==, 0);

  r_mpint_set_u32 (&a, 65537);
  r_assert_cmpuint (r_mpint_ctz (&a), ==, 0);

  r_mpint_sub_u32 (&a, &a, 1);
  r_assert_cmpuint (r_mpint_ctz (&a), ==, 16);

  r_mpint_shl (&a, &a, 2 * sizeof (rmpint_digit) * 8);
  r_assert_cmpuint (r_mpint_ctz (&a), ==, 16 + 2 * sizeof (rmpint_digit) * 8);

  r_mpint_clear (&a);
}
RTEST_END;

RTEST (rmpint, isprime, RTEST_FAST)
{
  rmpint a;

  r_mpint_init (&a);
  r_assert_cmpint (r_mpint_isprime (&a), ==, R_MPINT_NON_PRIME);

  r_mpint_set_u32 (&a, 1);
  r_assert_cmpint (r_mpint_isprime (&a), ==, R_MPINT_NON_PRIME);

  r_mpint_set_u32 (&a, 2);
  r_assert_cmpint (r_mpint_isprime (&a), ==, R_MPINT_CERTAIN_PRIME);

  r_mpint_set_u32 (&a, 42);
  r_assert_cmpint (r_mpint_isprime (&a), ==, R_MPINT_NON_PRIME);

  r_mpint_set_u32 (&a, 1201);
  r_assert_cmpint (r_mpint_isprime (&a), ==, R_MPINT_CERTAIN_PRIME);

  r_mpint_set_u32 (&a, 65537);
  r_assert_cmpint (r_mpint_isprime (&a), >=, R_MPINT_CERTAIN_PRIME);

  r_assert (r_mpint_mul (&a, &a, &a));
  r_assert_cmpint (r_mpint_isprime (&a), ==, R_MPINT_NON_PRIME);
  r_mpint_clear (&a);

  /* Fibonacci prime */
  r_mpint_init_str (&a, "19134702400093278081449423917", NULL, 10);
  r_assert_cmpint (r_mpint_isprime (&a), >=, R_MPINT_CERTAIN_PRIME);
  r_mpint_clear (&a);

  r_mpint_init_str (&a, "9134702400093278081449423917", NULL, 10);
  r_assert_cmpint (r_mpint_isprime (&a), ==, R_MPINT_NON_PRIME);
  r_mpint_clear (&a);

  r_mpint_init_str (&a, "22584751787583336797527561822649328254745329", NULL, 10);
  r_assert_cmpint (r_mpint_isprime (&a), >=, R_MPINT_CERTAIN_PRIME);
  r_mpint_clear (&a);
}
RTEST_END;

RTEST (rmpint, gen_prime, RTEST_FAST)
{
  rmpint a;
  RPrng * prng;

  r_mpint_init (&a);
  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);

  r_assert (!r_mpint_gen_prime (NULL, 0, NULL));
  r_assert (!r_mpint_gen_prime (&a, 0, NULL));
  r_assert (!r_mpint_gen_prime (&a, 1024, NULL));
  r_assert (!r_mpint_gen_prime (&a, 0, prng));
  r_assert (!r_mpint_gen_prime (&a, 2, prng));

  r_assert (r_mpint_gen_prime (&a, 256, prng));
  r_assert_cmpuint (r_mpint_isprime (&a), >=, R_MPINT_CERTAIN_PRIME);

  r_assert (r_mpint_gen_prime (&a, 3, prng));
  r_assert_cmpuint (r_mpint_isprime (&a), ==, R_MPINT_CERTAIN_PRIME);
  r_assert_cmpuint (r_mpint_digits_used (&a), ==, 1);
  r_assert (r_mpint_cmp_i32 (&a, 5) == 0 || r_mpint_cmp_i32 (&a, 7) == 0);

  r_prng_unref (prng);
  r_mpint_clear (&a);
}
RTEST_END;

RTEST_STRESS (rmpint, gen_prime_1024bits, RTEST_FAST)
{
  rmpint a;
  RPrng * prng;

  r_mpint_init (&a);
  r_assert_cmpptr ((prng = r_prng_new_mt ()), !=, NULL);

  r_assert (r_mpint_gen_prime (&a, 1024, prng));
  r_assert_cmpuint (r_mpint_isprime (&a), >=, R_MPINT_CERTAIN_PRIME);

  r_prng_unref (prng);
  r_mpint_clear (&a);
}
RTEST_END;

static const rsize r_test_mpint_safe_prime_bits[] = { 64, 128, 160 };

/* The half of it is prime too. Some of them, for each remainder modulo 3 to begin with. */
RTEST_LOOP (rmpint, gen_prime_safe, RTEST_SLOW, 0, R_N_ELEMENTS (r_test_mpint_safe_prime_bits))
{
  rmpint a;
  RPrng * prng;
  ruint i;

  r_mpint_init (&a);
  r_assert_cmpptr ((prng = r_prng_new_crypto ()), !=, NULL);

  for (i = 0; i < 6; i++) {
    r_assert (r_mpint_gen_prime_full (&a, r_test_mpint_safe_prime_bits[__i], TRUE, prng));
    r_assert_cmpuint (r_mpint_bits_used (&a), ==, r_test_mpint_safe_prime_bits[__i]);
    r_assert_cmpint (r_mpint_isprime (&a), >=, R_MPINT_CERTAIN_PRIME);
    r_mpint_shr (&a, &a, 1);
    r_assert_cmpint (r_mpint_isprime (&a), >=, R_MPINT_CERTAIN_PRIME);
  }

  r_prng_unref (prng);
  r_mpint_clear (&a);
}
RTEST_END;

RTEST (rmpint, secure_clear_flag, RTEST_FAST)
{
  rmpint a, b;

  /* Plain init: flag clear. */
  r_mpint_init (&a);
  r_assert ((a.flags & R_MPINT_FLAG_SECURE_CLEAR) == 0);
  r_mpint_clear (&a);

  /* init_secure: flag set. */
  r_mpint_init_secure (&a);
  r_assert ((a.flags & R_MPINT_FLAG_SECURE_CLEAR) != 0);
  r_mpint_clear (&a);

  /* set_secure_clear flips the flag on an existing mpint. */
  r_mpint_init (&a);
  r_assert ((a.flags & R_MPINT_FLAG_SECURE_CLEAR) == 0);
  r_mpint_set_secure_clear (&a);
  r_assert ((a.flags & R_MPINT_FLAG_SECURE_CLEAR) != 0);
  r_mpint_clear (&a);

  /* The flag is sticky across r_mpint_set: copying a secure mpint
   * into a non-secure one upgrades the destination so the copy is
   * also wiped on clear. */
  r_mpint_init_secure (&a);
  r_mpint_set_u32 (&a, 0xdeadbeef);
  r_mpint_init (&b);
  r_assert ((b.flags & R_MPINT_FLAG_SECURE_CLEAR) == 0);
  r_mpint_set (&b, &a);
  r_assert ((b.flags & R_MPINT_FLAG_SECURE_CLEAR) != 0);
  r_mpint_clear (&b);
  r_mpint_clear (&a);

  /* r_mpint_init_copy also propagates (it lowers to init + set). */
  r_mpint_init_secure (&a);
  r_mpint_set_u32 (&a, 0xfeedface);
  r_mpint_init_copy (&b, &a);
  r_assert ((b.flags & R_MPINT_FLAG_SECURE_CLEAR) != 0);
  r_mpint_clear (&b);
  r_mpint_clear (&a);
}
RTEST_END;

RTEST (rmpint, init_from_propagates_secure, RTEST_FAST)
{
  rmpint plain, secret, scratch;

  /* No source is secure -> scratch stays plain. */
  r_mpint_init (&plain);
  r_mpint_init_from (&scratch, &plain, NULL);
  r_assert ((scratch.flags & R_MPINT_FLAG_SECURE_CLEAR) == 0);
  r_mpint_clear (&scratch);

  /* First (only) source is secure -> scratch becomes secure. */
  r_mpint_init_secure (&secret);
  r_mpint_init_from (&scratch, &secret, NULL);
  r_assert ((scratch.flags & R_MPINT_FLAG_SECURE_CLEAR) != 0);
  r_mpint_clear (&scratch);

  /* Mixed sources, secure one is second in the list -> propagates. */
  r_mpint_init_from (&scratch, &plain, &secret, NULL);
  r_assert ((scratch.flags & R_MPINT_FLAG_SECURE_CLEAR) != 0);
  r_mpint_clear (&scratch);

  /* Mixed sources, secure one is first -> still propagates. */
  r_mpint_init_from (&scratch, &secret, &plain, NULL);
  r_assert ((scratch.flags & R_MPINT_FLAG_SECURE_CLEAR) != 0);
  r_mpint_clear (&scratch);

  /* r_mpint_init_size_from is the sized counterpart - same flag
   * semantics, plus the caller-chosen initial capacity is honoured. */
  r_mpint_init_size_from (&scratch, 128, &plain, &secret, NULL);
  r_assert ((scratch.flags & R_MPINT_FLAG_SECURE_CLEAR) != 0);
  r_assert_cmpuint (scratch.dig_alloc, >=, 128);
  r_mpint_clear (&scratch);

  r_mpint_clear (&plain);
  r_mpint_clear (&secret);
}
RTEST_END;

RTEST (rmpint, invmod_scratch_inherits_secure, RTEST_FAST)
{
  /* End-to-end check: feed r_mpint_invmod a secret-flagged input.
   * The result must inherit the flag (existing behaviour via
   * r_mpint_set propagation), but more importantly the scratch
   * mpints inside r_mpint_invmod_odd / _even were init'd with
   * the new helper so their data buffers are wiped on the way
   * out - not directly testable here, but the result-flag check
   * proves the path the helper instruments is being exercised. */
  rmpint a, m, inv;

  r_mpint_init_secure (&a);
  r_mpint_set_u32 (&a, 7);
  r_mpint_init (&m);
  r_mpint_set_u32 (&m, 11);
  r_mpint_init (&inv);

  r_assert (r_mpint_invmod (&inv, &a, &m));
  /* 7 * 8 == 56 == 5*11 + 1 -> 7^-1 mod 11 = 8. */
  r_assert_cmpuint (r_mpint_get_digit (&inv, 0), ==, 8);
  /* The result inherits secure-clear from a via the existing set
   * propagation. */
  r_assert ((inv.flags & R_MPINT_FLAG_SECURE_CLEAR) != 0);

  r_mpint_clear (&inv);
  r_mpint_clear (&m);
  r_mpint_clear (&a);
}
RTEST_END;


RTEST (rmpint, add_with_stale_high_digits, RTEST_FAST)
{
  /* Regression for an mpint bug surfaced by ECDH-on-secp521r1: when
   * r_mpint_mod (or r_mpint_div) reduces dig_used, the slots beyond
   * the new dig_used can retain leftover digits from the unreduced
   * input - r_mpint_shr writes more slots than the final dig_used
   * indicates, and ensure_digits doesn't zero memory that was already
   * allocated. A follow-up r_mpint_add whose `add` operand was longer
   * then folded that stale tail into the sum because the loop reads
   * both operands up to MAX(a->dig_used, b->dig_used). r_mpint_get_digit
   * now treats reads past dig_used as zero, which is the safety
   * invariant operations have always promised. */
  rmpint x, y, sum_aliased, sum_disjoint, p, one;

  r_mpint_init (&x);
  r_mpint_init (&y);
  r_mpint_init (&sum_aliased);
  r_mpint_init (&sum_disjoint);
  r_mpint_init (&p);
  r_mpint_init (&one);

  /* p = 2^521 - 1 - a convenient 521-bit value. */
  r_mpint_set_u32 (&p, 1);
  r_mpint_shl (&p, &p, 521);
  r_mpint_sub_u32 (&p, &p, 1);

  /* x = 2^521 mod p = 1. The mod step internally leaves p's digits
   * in x's data past the new dig_used. */
  r_mpint_set_u32 (&one, 1);
  r_mpint_shl (&x, &one, 521);
  r_mpint_mod (&x, &x, &p);
  r_assert_cmpuint (r_mpint_digits_used (&x), <=, 1);

  /* y = p; y->dig_used > x->dig_used so the add loop reads x past
   * its (small) dig_used. Sum should be p + 1 = 2^521 (522 bits). */
  r_mpint_set (&y, &p);

  r_mpint_add (&sum_disjoint, &x, &y);
  r_assert_cmpint (r_mpint_bits_used (&sum_disjoint), ==, 522);

  /* Same with dst aliasing x (the path the secp521r1 on-curve check
   * was hitting). */
  r_mpint_add (&sum_aliased, &x, &y);
  r_mpint_add (&x, &x, &y);
  r_assert_cmpint (r_mpint_cmp (&x, &sum_disjoint), ==, 0);
  r_assert_cmpint (r_mpint_cmp (&sum_aliased, &sum_disjoint), ==, 0);

  r_mpint_clear (&x);
  r_mpint_clear (&y);
  r_mpint_clear (&sum_aliased);
  r_mpint_clear (&sum_disjoint);
  r_mpint_clear (&p);
  r_mpint_clear (&one);
}
RTEST_END;

RTEST (rmpint, swap_ct_noop_when_bit_zero, RTEST_FAST)
{
  /* bit == 0 must leave both operands bit-identical to their
   * pre-call state - every field is XOR-and'd with a zero mask. */
  rmpint a, b;
  rmpint_digit * a_data_before;
  rmpint_digit * b_data_before;
  ruint16 a_alloc_before, a_used_before;
  ruint16 b_alloc_before, b_used_before;

  r_mpint_init_str (&a, "0xdeadbeef", NULL, 16);
  r_mpint_init_str (&b, "0x1234567890abcdef", NULL, 16);
  a_data_before = a.data;
  b_data_before = b.data;
  a_alloc_before = a.dig_alloc;
  a_used_before  = a.dig_used;
  b_alloc_before = b.dig_alloc;
  b_used_before  = b.dig_used;

  r_mpint_swap_ct (&a, &b, 0);

  r_assert_cmpptr (a.data, ==, a_data_before);
  r_assert_cmpptr (b.data, ==, b_data_before);
  r_assert_cmpuint (a.dig_alloc, ==, a_alloc_before);
  r_assert_cmpuint (a.dig_used,  ==, a_used_before);
  r_assert_cmpuint (b.dig_alloc, ==, b_alloc_before);
  r_assert_cmpuint (b.dig_used,  ==, b_used_before);

  r_mpint_clear (&a);
  r_mpint_clear (&b);
}
RTEST_END;

RTEST (rmpint, swap_ct_swaps_when_bit_set, RTEST_FAST)
{
  /* bit == 1 must exchange a and b in every observable way: the
   * value seen by readers, the secure-clear flag, and the
   * underlying data pointer (no copy, just a swap). Different
   * alloc sizes confirm metadata travels with the pointer. */
  rmpint a, b, expected_a, expected_b;
  rmpint_digit * a_data_before;
  rmpint_digit * b_data_before;

  r_mpint_init_str (&a, "0xdeadbeef", NULL, 16);
  r_mpint_init_str (&b, "0x1234567890abcdef", NULL, 16);
  r_mpint_init_str (&expected_a, "0xdeadbeef", NULL, 16);
  r_mpint_init_str (&expected_b, "0x1234567890abcdef", NULL, 16);
  r_mpint_set_secure_clear (&b);

  a_data_before = a.data;
  b_data_before = b.data;

  r_mpint_swap_ct (&a, &b, 1);

  /* a now holds what b had, with b's secure-clear flag and data
   * pointer, and vice versa. */
  r_assert_cmpint (r_mpint_cmp (&a, &expected_b), ==, 0);
  r_assert_cmpint (r_mpint_cmp (&b, &expected_a), ==, 0);
  r_assert_cmpuint (a.flags & R_MPINT_FLAG_SECURE_CLEAR, !=, 0);
  r_assert_cmpuint (b.flags & R_MPINT_FLAG_SECURE_CLEAR, ==, 0);
  r_assert_cmpptr (a.data, ==, b_data_before);
  r_assert_cmpptr (b.data, ==, a_data_before);

  r_mpint_clear (&a);
  r_mpint_clear (&b);
  r_mpint_clear (&expected_a);
  r_mpint_clear (&expected_b);
}
RTEST_END;

RTEST (rmpint, swap_ct_double_swap_is_identity, RTEST_FAST)
{
  /* Swap-then-swap must return to the starting state regardless
   * of bit value - the Montgomery-ladder pattern relies on this
   * to wrap a single arithmetic step. */
  rmpint a, b, orig_a, orig_b;

  r_mpint_init_str (&a, "0xfeedface", NULL, 16);
  r_mpint_init_str (&b, "0xcafebabe", NULL, 16);
  r_mpint_init_str (&orig_a, "0xfeedface", NULL, 16);
  r_mpint_init_str (&orig_b, "0xcafebabe", NULL, 16);

  r_mpint_swap_ct (&a, &b, 1);
  r_mpint_swap_ct (&a, &b, 1);
  r_assert_cmpint (r_mpint_cmp (&a, &orig_a), ==, 0);
  r_assert_cmpint (r_mpint_cmp (&b, &orig_b), ==, 0);

  r_mpint_swap_ct (&a, &b, 0);
  r_mpint_swap_ct (&a, &b, 0);
  r_assert_cmpint (r_mpint_cmp (&a, &orig_a), ==, 0);
  r_assert_cmpint (r_mpint_cmp (&b, &orig_b), ==, 0);

  r_mpint_clear (&a);
  r_mpint_clear (&b);
  r_mpint_clear (&orig_a);
  r_mpint_clear (&orig_b);
}
RTEST_END;

RTEST (rmpint, digit_limit, RTEST_FAST)
{
  const rsize max = RMPINT_MAX_DIGITS * sizeof (rmpint_digit);
  /* Sizes whose digit count wraps a 16 bit counter to a small one. */
  const rsize over[] = { max + 1, 0xffff * sizeof (rmpint_digit), 262148 };
  rmpint a, b;
  ruint8 * buf;
  rsize i;

  r_assert_cmpptr ((buf = r_malloc (262148)), !=, NULL);
  r_memset (buf, 0xff, 262148);

  for (i = 0; i < R_N_ELEMENTS (over); i++) {
    r_mpint_init_binary (&a, buf, over[i]);
    r_assert (r_mpint_iszero (&a));
    /* Still usable. */
    r_mpint_set_u32 (&a, 42);
    r_assert_cmpint (r_mpint_ucmp_u32 (&a, 42), ==, 0);
    r_mpint_set_binary (&a, buf, over[i]);
    r_assert (r_mpint_iszero (&a));
    r_mpint_clear (&a);
  }

  r_mpint_init_size (&a, RUINT16_MAX);
  r_assert_cmpuint (a.dig_alloc, ==, RMPINT_MAX_DIGITS);
  r_mpint_clear (&a);

  r_mpint_init (&b);
  r_mpint_init_binary (&a, buf, max);
  r_assert_cmpuint (r_mpint_digits_used (&a), ==, RMPINT_MAX_DIGITS);
  r_assert (!r_mpint_add_u32 (&b, &a, 1));
  r_assert (!r_mpint_mul_u32 (&b, &a, 2));
  r_assert (!r_mpint_mul (&b, &a, &a));
  r_assert (!r_mpint_mul (&a, &a, &a));
  r_assert (!r_mpint_shl (&b, &a, 1));
  r_assert (!r_mpint_shl (&b, &a, 32));
  r_assert (!r_mpint_shl (&b, &a, RUINT32_MAX));
  r_assert (!r_mpint_shl_digit (&b, &a, 1));
  r_assert (!r_mpint_shl_digit (&b, &a, RUINT16_MAX));
  r_assert (!r_mpint_mod_u32 (&b, &a, 3));
  r_assert (!r_mpint_gcd (&b, &a, &a));
  r_assert (!r_mpint_invmod (&b, &a, &a));
  r_mpint_set_u32 (&b, 3);
  r_assert (!r_mpint_expmod (&b, &b, &b, &a));
  r_assert (!r_mpint_expmod_ct (&b, &b, &b, &a, 2));
  r_assert (!r_mpint_exp (&a, &a, 3));
  r_mpint_clear (&a);

  /* The product fits a modulus this wide, the reduction doesn't. */
  r_mpint_init_binary (&a, buf, 0x8001 * sizeof (rmpint_digit));
  r_assert (!r_mpint_expmod (&b, &b, &b, &a));
  r_assert (!r_mpint_expmod_ct (&b, &b, &b, &a, 2));

  r_mpint_clear (&a);
  r_mpint_clear (&b);
  r_free (buf);
}
RTEST_END;

RTEST (rmpint, shr_past_the_end, RTEST_FAST)
{
  static const ruint32 bits[] = { 65, 97, 64 * 32 + 1, 0x200001, RUINT32_MAX };
  rmpint a, dst, res;
  ruint i;

  r_mpint_init_str (&a, "0x3560356035603560", NULL, 16);
  r_mpint_init (&dst);

  /* Dropping whole digits as well as bits, into a value with a tail. */
  r_mpint_set_i64 (&dst, -1);
  r_assert (r_mpint_shr (&dst, &a, 33));
  r_mpint_init_str (&res, "0x1ab01ab0", NULL, 16);
  r_assert_cmpint (r_mpint_ucmp (&dst, &res), ==, 0);
  r_mpint_clear (&res);

  /* 0x200001 bits is 0x10000 digits, 0 in 16 bits. */
  for (i = 0; i < R_N_ELEMENTS (bits); i++) {
    r_mpint_set_u32 (&dst, 42);
    r_assert (r_mpint_shr (&dst, &a, bits[i]));
    r_assert (r_mpint_iszero (&dst));
  }
  r_assert (r_mpint_shr (&a, &a, 65));
  r_assert (r_mpint_iszero (&a));

  r_mpint_clear (&a);
  r_mpint_clear (&dst);
}
RTEST_END;

static void
r_test_mpint_check (rmpint * mpi, rint64 expected)
{
  rmpint e;

  r_mpint_init (&e);
  r_mpint_set_i64 (&e, expected);
  r_assert_cmpint (r_mpint_cmp (mpi, &e), ==, 0);
  /* cmp accepts a negative zero, later arithmetic wouldn't. */
  r_assert_cmpuint (mpi->sign, ==, e.sign);
  r_assert_cmpuint (mpi->dig_used, ==, e.dig_used);
  r_assert_cmpuint (mpi->flags, ==, 0);
  r_mpint_clear (&e);
}

static rboolean
r_test_mpint_div_both (rmpint * q, const rmpint * n, const rmpint * d, rint64 mod)
{
  rmpint r;
  rboolean ret;

  r_mpint_init (&r);
  ret = r_mpint_div (q, &r, n, d);
  r_test_mpint_check (&r, mod);
  r_mpint_clear (&r);
  return ret;
}

/* Evaluate op with a separate destination holding junk of either sign, then
 * with the destination aliasing the first operand. */
#define r_test_mpint_op(expected, op) R_STMT_START {      \
  rmpint x, dst;                                          \
  r_mpint_init (&x);                                      \
  r_mpint_init (&dst);                                    \
  r_mpint_set_i64 (&x, a);                                \
  r_mpint_set_i64 (&dst, RINT64_CONSTANT (-0x7777777777));\
  { rmpint * d = &dst; r_assert (op); }                   \
  r_test_mpint_check (&dst, expected);                    \
  r_mpint_set_i64 (&dst, RINT64_CONSTANT (0x7777777777)); \
  { rmpint * d = &dst; r_assert (op); }                   \
  r_test_mpint_check (&dst, expected);                    \
  { rmpint * d = &x; r_assert (op); }                     \
  r_test_mpint_check (&x, expected);                      \
  r_mpint_clear (&x);                                     \
  r_mpint_clear (&dst);                                   \
} R_STMT_END

RTEST (rmpint, signs_and_zero, RTEST_FAST)
{
  static const rint32 values[] = {
    0, 1, -1, 2, -2, 3, -3, 7, -7, 32, -32, 1000, -1000, RINT32_MAX, -RINT32_MAX, RINT32_MIN
  };
  ruint i, j;

  for (i = 0; i < R_N_ELEMENTS (values); i++) {
    const rint64 a = values[i];

    r_test_mpint_op (a * 2, r_mpint_shl (d, &x, 1));
    r_test_mpint_op (a * (RINT64_CONSTANT (1) << 32), r_mpint_shl (d, &x, 32));
    r_test_mpint_op (a * (RINT64_CONSTANT (1) << 32), r_mpint_shl_digit (d, &x, 1));
    r_test_mpint_op (a / 2, r_mpint_shr (d, &x, 1));
    r_test_mpint_op (a, r_mpint_shr (d, &x, 0));
    r_test_mpint_op (a, r_mpint_shr_digit (d, &x, 0));
    r_test_mpint_op (RINT64_CONSTANT (0), r_mpint_shr_digit (d, &x, 1));

    for (j = 0; j < R_N_ELEMENTS (values); j++) {
      const rint32 b = values[j];
      rmpint y;

      r_mpint_init (&y);
      r_mpint_set_i32 (&y, b);

      r_test_mpint_op (a + b, r_mpint_add (d, &x, &y));
      r_test_mpint_op (a - b, r_mpint_sub (d, &x, &y));
      r_test_mpint_op (a * b, r_mpint_mul (d, &x, &y));
      r_test_mpint_op (a + b, r_mpint_add_i32 (d, &x, b));
      r_test_mpint_op (a - b, r_mpint_sub_i32 (d, &x, b));
      r_test_mpint_op (a * b, r_mpint_mul_i32 (d, &x, b));
      if (b >= 0) {
        r_test_mpint_op (a + b, r_mpint_add_u32 (d, &x, (ruint32)b));
        r_test_mpint_op (a - b, r_mpint_sub_u32 (d, &x, (ruint32)b));
        r_test_mpint_op (a * b, r_mpint_mul_u32 (d, &x, (ruint32)b));
      }
      if (b != 0) {
        r_test_mpint_op (a / b, r_mpint_div (d, NULL, &x, &y));
        r_test_mpint_op (a % b, r_mpint_mod (d, &x, &y));
        r_test_mpint_op (a / b, r_mpint_div_i32 (d, NULL, &x, b));
        r_test_mpint_op (a % b, r_mpint_mod_i32 (d, &x, b));
        /* Both results at once, the quotient over the dividend. */
        r_test_mpint_op (a / b, r_test_mpint_div_both (d, &x, &y, a % b));
      }
      r_mpint_clear (&y);
    }
  }
}
RTEST_END;

RTEST (rmpint, set_binary_replaces_value, RTEST_FAST)
{
  static const ruint8 one[] = { 0, 0, 0, 0, 1 };
  rmpint a;

  r_mpint_init_binary (&a, one, 0);
  r_test_mpint_check (&a, 0);
  r_mpint_set_i32 (&a, -42);
  r_mpint_set_binary (&a, one, sizeof (one));
  r_test_mpint_check (&a, 1);
  r_mpint_set_binary (&a, one, 0);
  r_test_mpint_check (&a, 0);
  r_mpint_clear (&a);
}
RTEST_END;

/* What an operation gets: 2^2300, and two odd ones of 2101 and 2241 bits. */
typedef rboolean (*RTestMpintOp) (rmpint * dst, const rmpint * a, const rmpint * b, const rmpint * m);

#define R_TEST_MPINT_OP(name, call)                                           \
static rboolean                                                               \
r_test_mpint_op_##name (rmpint * dst, const rmpint * a, const rmpint * b,     \
    const rmpint * m)                                                         \
{                                                                             \
  (void) a; (void) b; (void) m;                                               \
  return call;                                                                \
}

R_TEST_MPINT_OP (add, r_mpint_add (dst, a, b))
R_TEST_MPINT_OP (sub, r_mpint_sub (dst, a, b))
R_TEST_MPINT_OP (sub_neg, r_mpint_sub (dst, b, a))
R_TEST_MPINT_OP (add_u32, r_mpint_add_u32 (dst, a, 42))
R_TEST_MPINT_OP (shl, r_mpint_shl (dst, a, 77))
R_TEST_MPINT_OP (shr, r_mpint_shr (dst, a, 77))
R_TEST_MPINT_OP (shl_digit, r_mpint_shl_digit (dst, a, 3))
R_TEST_MPINT_OP (shr_digit, r_mpint_shr_digit (dst, a, 3))
R_TEST_MPINT_OP (mul, r_mpint_mul (dst, a, b))
R_TEST_MPINT_OP (mul_i32, r_mpint_mul_i32 (dst, a, -42))
R_TEST_MPINT_OP (div, r_mpint_div (dst, NULL, a, b))
R_TEST_MPINT_OP (mod, r_mpint_mod (dst, a, b))
R_TEST_MPINT_OP (mod_smaller, r_mpint_mod (dst, b, a))
R_TEST_MPINT_OP (div_u32, r_mpint_div_u32 (dst, NULL, a, 42))
R_TEST_MPINT_OP (exp, r_mpint_exp (dst, a, 5))
R_TEST_MPINT_OP (gcd, r_mpint_gcd (dst, a, b))
R_TEST_MPINT_OP (lcm, r_mpint_lcm (dst, a, b))
R_TEST_MPINT_OP (invmod_odd, r_mpint_invmod (dst, a, m))
R_TEST_MPINT_OP (invmod_even, r_mpint_invmod (dst, m, a))
R_TEST_MPINT_OP (mulmod, r_mpint_mulmod (dst, a, b, m))

static rboolean
r_test_mpint_op_expmod (rmpint * dst, const rmpint * a, const rmpint * b, const rmpint * m)
{
  rmpint_digit five = 5;
  rmpint e = R_MPINT_INIT;
  (void) b;

  e.dig_used = 1;
  e.data = &five;
  return r_mpint_expmod (dst, a, &e, m);
}

static rboolean
r_test_mpint_op_expmod_ct (rmpint * dst, const rmpint * a, const rmpint * b, const rmpint * m)
{
  rmpint_digit five = 5;
  rmpint e = R_MPINT_INIT;
  (void) b;

  e.dig_used = 1;
  e.data = &five;
  return r_mpint_expmod_ct (dst, a, &e, m, 3);
}

static rboolean
r_test_mpint_op_set (rmpint * dst, const rmpint * a, const rmpint * b, const rmpint * m)
{
  (void) a;
  (void) m;
  r_mpint_set (dst, b);
  return !r_mpint_isoom (dst);
}

static const RTestMpintOp r_test_mpint_ops[] = {
  r_test_mpint_op_add, r_test_mpint_op_sub, r_test_mpint_op_sub_neg,
  r_test_mpint_op_add_u32, r_test_mpint_op_shl, r_test_mpint_op_shr,
  r_test_mpint_op_shl_digit, r_test_mpint_op_shr_digit, r_test_mpint_op_mul,
  r_test_mpint_op_mul_i32, r_test_mpint_op_div, r_test_mpint_op_mod,
  r_test_mpint_op_mod_smaller, r_test_mpint_op_div_u32, r_test_mpint_op_exp,
  r_test_mpint_op_gcd, r_test_mpint_op_lcm, r_test_mpint_op_invmod_odd,
  r_test_mpint_op_invmod_even, r_test_mpint_op_mulmod, r_test_mpint_op_expmod,
  r_test_mpint_op_expmod_ct, r_test_mpint_op_set,
};

static void
r_test_mpint_operands (rmpint * a, rmpint * b, rmpint * m)
{
  r_mpint_init (a);
  r_mpint_init (b);
  r_mpint_init (m);
  r_mpint_set_u32 (a, 1);
  r_assert (r_mpint_shl (b, a, 2100));
  r_assert (r_mpint_add_u32 (b, b, 0x10001));
  r_assert (r_mpint_shl (m, a, 2240));
  r_assert (r_mpint_add_u32 (m, m, 0x4321));
  r_assert (r_mpint_shl (a, a, 2300));
}

/* The outcome is right or there is none, and which one it is shows. */
RTEST_LOOP (rmpint, op_out_of_memory, RTEST_FAST, 0,
    R_N_ELEMENTS (r_test_mpint_ops) * R_N_ELEMENTS (r_test_oom_maxes))
{
  const rsize idx = __i / R_N_ELEMENTS (r_test_oom_maxes);
  const RTestMpintOp op = r_test_mpint_ops[idx];
  rmpint a, b, m, dst, expected;
  ruint n, failed, aliased;
  rboolean ret;

  r_test_oom_install ();
  r_test_oom_max = r_test_oom_maxes[__i % R_N_ELEMENTS (r_test_oom_maxes)];
  r_test_mpint_operands (&a, &b, &m);
  r_mpint_init (&expected);
  r_assert (op (&expected, &a, &b, &m));

  for (aliased = 0; aliased < 2; aliased++) {
    n = 0;
    do {
      if (aliased)
        r_mpint_init_copy (&dst, &a);
      else
        r_memclear (&dst, sizeof (dst));

      r_test_oom_arm (n);
      ret = op (&dst, aliased ? &dst : &a, &b, &m);
      failed = r_test_oom_disarm ();

      r_assert_cmpint (ret, ==, !r_mpint_isoom (&dst));
      if (ret)
        r_assert_cmpint (r_mpint_cmp (&dst, &expected), ==, 0);
      if (failed == 0)
        r_assert (ret);
      r_mpint_clear (&dst);
      n += 1 + n / 16;
    } while (failed > 0);
  }

  r_mpint_clear (&a);
  r_mpint_clear (&b);
  r_mpint_clear (&m);
  r_mpint_clear (&expected);
  r_test_oom_uninstall ();
}
RTEST_END;

/* Nothing comes from a value that there is no memory for. */
RTEST_LOOP (rmpint, op_without_value, RTEST_FAST, 0, R_N_ELEMENTS (r_test_mpint_ops))
{
  const RTestMpintOp op = r_test_mpint_ops[__i];
  rmpint a, b, m, none, dst;

  r_test_oom_install ();
  r_test_mpint_operands (&a, &b, &m);
  r_test_oom_arm (0);
  r_mpint_init_copy (&none, &a);
  r_test_oom_disarm ();
  r_assert (r_mpint_isoom (&none));

  r_mpint_init (&dst);
  r_assert (!op (&dst, &none, &none, &none));
  r_assert (r_mpint_isoom (&dst));

  /* It isn't for ever. */
  r_assert (op (&dst, &a, &b, &m));
  r_assert (!r_mpint_isoom (&dst));

  r_mpint_clear (&a);
  r_mpint_clear (&b);
  r_mpint_clear (&m);
  r_mpint_clear (&none);
  r_mpint_clear (&dst);
  r_test_oom_uninstall ();
}
RTEST_END;

RTEST (rmpint, without_value, RTEST_FAST)
{
  static const ruint8 bin[] = { 1, 2, 3, 4, 5 };
  rmpint a, b;
  ruint8 out[8];
  rsize size = sizeof (out);

  r_test_oom_install ();
  r_test_oom_arm (0);
  r_mpint_init (&a);
  r_mpint_init_binary (&b, bin, sizeof (bin));
  r_test_oom_disarm ();
  r_assert (r_mpint_isoom (&a));
  r_assert (r_mpint_isoom (&b));

  r_assert (r_mpint_iszero (&b));
  r_assert_cmpint (r_mpint_cmp (&a, &b), !=, 0);
  r_assert_cmpint (r_mpint_ucmp (&a, &b), !=, 0);
  r_assert_cmpint (r_mpint_cmp_i32 (&b, 0), !=, 0);
  r_assert_cmpint (r_mpint_ucmp_u32 (&b, 0), !=, 0);
  r_assert (!r_mpint_to_binary (&b, out, &size));
  r_assert (!r_mpint_to_binary_with_size (&b, out, sizeof (out)));
  r_assert_cmpptr (r_mpint_to_binary_new (&b, &size), ==, NULL);
  r_assert_cmpptr (r_mpint_to_str (&b), ==, NULL);
  r_assert_cmpint (r_mpint_isprime (&b), ==, R_MPINT_ERROR);

  r_mpint_set_u32 (&a, 42);
  r_assert (!r_mpint_isoom (&a));
  r_assert_cmpint (r_mpint_ucmp_u32 (&a, 42), ==, 0);
  r_mpint_set_binary (&b, bin, sizeof (bin));
  r_assert (!r_mpint_isoom (&b));
  r_assert (r_mpint_to_binary (&b, out, &size));
  r_assert_cmpmemsize (out, size, ==, bin, sizeof (bin));

  r_mpint_clear (&a);
  r_mpint_clear (&b);
  r_test_oom_uninstall ();
}
RTEST_END;

/* It isn't taken for a composite. */
RTEST_LOOP (rmpint, isprime_out_of_memory, RTEST_FAST, 0, R_N_ELEMENTS (r_test_oom_maxes))
{
  rmpint p;
  RMpintPrimeTest ret;
  ruint n = 0, failed;

  r_test_oom_install ();
  r_test_oom_max = r_test_oom_maxes[__i];
  r_mpint_init (&p);
  r_mpint_set_u64 (&p, (RUINT64_CONSTANT (1) << 61) - 1);
  do {
    r_test_oom_arm (n);
    ret = r_mpint_isprime_t (&p, 1);
    failed = r_test_oom_disarm ();
    r_assert_cmpint (ret, !=, R_MPINT_NON_PRIME);
    if (failed == 0)
      r_assert_cmpint (ret, !=, R_MPINT_ERROR);
    n += 1 + n / 16;
  } while (failed > 0);
  r_mpint_clear (&p);
  r_test_oom_uninstall ();
}
RTEST_END;
