#include <rlib/rlib.h>
#include <locale.h>

#include <errno.h>
#include <stdlib.h>

#include "oomhook.h"

static const rchar foobar[] = "foobar";
static const rchar FOOBAR[] = "FOOBAR";
static const rchar foo[] = "foo";
static const rchar FOO[] = "FOO";
static const rchar bar[] = "bar";
static const rchar BAR[] = "BAR";
static const rchar foobar_padding[] = "\t\n \rfoobar\r \t\n";

RTEST (rstr, len, RTEST_FAST)
{
  r_assert_cmpuint (r_strlen (NULL), ==, 0);
  r_assert_cmpuint (r_strlen (""), ==, 0);
  r_assert_cmpuint (r_strlen (foo), ==, 3);
  r_assert_cmpuint (r_strlen (foobar), ==, 6);
}
RTEST_END;

RTEST (rstr, strerror, RTEST_FAST)
{
  /* The wrapper must always return a usable string and never crash on
   * pathological buffer arguments.  We don't pin the wording of any
   * libc message -- just that we get something non-empty back. */
  rchar buf[64];
  const rchar * msg;

  msg = r_strerror (EINVAL, buf, sizeof (buf));
  r_assert_cmpptr (msg, !=, NULL);
  r_assert_cmpuint (r_strlen (msg), >, 0);

  /* Unknown errno code still yields a string, never NULL. */
  msg = r_strerror (-12345, buf, sizeof (buf));
  r_assert_cmpptr (msg, !=, NULL);

  /* Degenerate calls return an empty (but valid) string. */
  r_assert_cmpstr (r_strerror (EINVAL, NULL, 16), ==, "");
  r_assert_cmpstr (r_strerror (EINVAL, buf, 0), ==, "");
}
RTEST_END;

RTEST (rstr, cmp, RTEST_FAST)
{
  r_assert_cmpint (r_strcmp (foobar, foobar), ==, 0);
  r_assert_cmpint (r_strcmp (foobar, bar), >, 0);
  r_assert_cmpint (r_strcmp (bar, foobar), <, 0);
  r_assert_cmpint (r_strcmp (foobar, foo), >, 0);
  r_assert_cmpint (r_strcmp (NULL, foobar), <, 0);
  r_assert_cmpint (r_strcmp (foobar, NULL), >, 0);
  r_assert_cmpint (r_strcmp (NULL, NULL), ==, 0);

  r_assert ( r_str_equals (foobar, foobar));
  r_assert (!r_str_equals (foobar, foo));

  r_assert_cmpint (r_strncmp (foobar, foobar, 6), ==, 0);
  r_assert_cmpint (r_strncmp (foobar, foobar, 9), ==, 0);
  r_assert_cmpint (r_strncmp (foobar, foo, 3), ==, 0);
  r_assert_cmpint (r_strncmp (foobar, foo, 6), >, 0);
  r_assert_cmpint (r_strncmp (NULL, foobar, 6), <, 0);
  r_assert_cmpint (r_strncmp (foobar, NULL, 6), >, 0);
  r_assert_cmpint (r_strncmp (NULL, NULL, 0), ==, 0);

  r_assert_cmpint (r_strcmp_size (NULL, 0, NULL, 0), ==, 0);
  r_assert_cmpint (r_strcmp_size (NULL, 0, foobar, 6), <, 0);
  r_assert_cmpint (r_strcmp_size (foobar, 6, NULL, 0), >, 0);
  r_assert_cmpint (r_strcmp_size (foobar, 6, foobar, 6), ==, 0);
  r_assert_cmpint (r_strcmp_size (foobar, 6, foobar, -1), ==, 0);
  r_assert_cmpint (r_strcmp_size (foobar, -1, foobar, 6), ==, 0);
  r_assert_cmpint (r_strcmp_size (foobar, -1, foobar, -1), ==, 0);
  r_assert_cmpint (r_strcmp_size (foobar, 5, foobar, -1), <, 0);
  r_assert_cmpint (r_strcmp_size (foobar, -1, foobar, 5), >, 0);
  r_assert_cmpint (r_strcmp_size (foobar, 3, foo, 3), ==, 0);
  r_assert_cmpint (r_strcmp_size (foobar, -1, foo, -1), >, 0);
}
RTEST_END;

RTEST (rstr, cmp_size_all, RTEST_FAST)
{
  static const rchar a[] = "foo\0bar", b[] = "foo\0baz", c[] = "FOO\0BAR";

  r_assert_cmpint (r_strcmp_size (a, sizeof (a), a, sizeof (a)), ==, 0);
  r_assert_cmpint (r_strcmp_size (a, sizeof (a), b, sizeof (b)), <, 0);
  r_assert_cmpint (r_strcmp_size (b, sizeof (b), a, sizeof (a)), >, 0);
  r_assert_cmpint (r_strcasecmp_size (a, sizeof (a), c, sizeof (c)), ==, 0);
  r_assert_cmpint (r_strcasecmp_size (c, sizeof (c), b, sizeof (b)), <, 0);
  r_assert_cmpint (r_strcasecmp_size (b, sizeof (b), c, sizeof (c)), >, 0);

  /* A difference in length that isn't an int. */
  r_assert_cmpint (r_strcmp_size (a, 1, a, RSSIZE_MAX), <, 0);
  r_assert_cmpint (r_strcmp_size (a, RSSIZE_MAX, a, 1), >, 0);
  r_assert_cmpint (r_strcasecmp_size (a, 1, a, RSSIZE_MAX), <, 0);
  r_assert_cmpint (r_strcasecmp_size (a, RSSIZE_MAX, a, 1), >, 0);
}
RTEST_END;

RTEST (rstr, chunk_and_index_after_nul, RTEST_FAST)
{
  static rchar str[] = "xfo\0bar fo\0baz";
  static const rchar sub[] = "fo\0baz", upper[] = "FO\0BAZ", other[] = "fo\0bar";
  const RStrChunk chunk = { str + 8, 6 };
  const RStrKV kv = { { str + 8, 6 }, { str + 1, 6 } };

  r_assert_cmpint (r_str_idx_of_str (str, sizeof (str) - 1, sub, 6), ==, 8);
  r_assert_cmpint (r_str_idx_of_str (str, sizeof (str) - 1, upper, 6), ==, -1);
  r_assert_cmpint (r_str_idx_of_str_case (str, sizeof (str) - 1, upper, 6), ==, 8);
  r_assert_cmpint (r_str_idx_of_str_case (str, sizeof (str) - 2, upper, 6), ==, -1);
  r_assert_cmpint (r_str_chunk_casecmp (&chunk, upper, 6), ==, 0);
  r_assert_cmpint (r_str_chunk_casecmp (&chunk, other, 6), !=, 0);
  r_assert (r_str_kv_is_key (&kv, sub, 6));
  r_assert (!r_str_kv_is_key (&kv, other, 6));
  r_assert (r_str_kv_is_value (&kv, other, 6));
  r_assert (!r_str_kv_is_value (&kv, sub, 6));
}
RTEST_END;

RTEST (rstr, casecmp_locale, RTEST_FAST)
{
  /* I isn't i in the first ones, and the last has letters above ASCII in single bytes. */
  static const rchar * const locales[] = { "tr_TR.UTF-8", "tr-TR", "tr_TR", "en_US.ISO-8859-1", "C" };
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (locales); i++) {
    if (setlocale (LC_ALL, locales[i]) == NULL)
      continue;

    r_assert_cmpint (r_strcasecmp ("TRANSFER-ENCODING", "transfer-encoding"), ==, 0);
    r_assert_cmpint (r_strncasecmp ("Transfer-Encoding", "tRANSFERi", 8), ==, 0);
    r_assert_cmpint (r_strcasecmp_size ("CHUNKED, I", -1, "chunked, i", -1), ==, 0);
    r_assert_cmpint (r_strcasecmp ("[", "{"), <, 0);
    r_assert_cmpint (r_strcasecmp ("@", "`"), <, 0);
    r_assert_cmpint (r_strcasecmp ("\xc9", "\xe9"), <, 0);
    r_assert_cmpint (r_strcasecmp ("\xe9", "\xe9"), ==, 0);
    r_assert_cmpint (r_strcasecmp ("z", "\xe9"), <, 0);
    r_assert_cmpint (r_strcasecmp ("A", "_"), >, 0);
  }
  setlocale (LC_ALL, "C");
}
RTEST_END;

RTEST (rstr, casecmp, RTEST_FAST)
{
  r_assert_cmpint (r_strcasecmp (NULL, NULL), ==, 0);
  r_assert_cmpint (r_strcasecmp (NULL, foobar), <, 0);
  r_assert_cmpint (r_strcasecmp (foobar, NULL), >, 0);
  r_assert_cmpint (r_strcasecmp (foobar, foobar), ==, 0);
  r_assert_cmpint (r_strcasecmp (foobar, FOOBAR), ==, 0);
  r_assert_cmpint (r_strcasecmp (foobar, bar), >, 0);
  r_assert_cmpint (r_strcasecmp (bar, foobar), <, 0);
  r_assert_cmpint (r_strcasecmp (foobar, foo), >, 0);
  r_assert_cmpint (r_strcasecmp (foobar, FOO), >, 0);

  r_assert_cmpint (r_strncasecmp (NULL, NULL, 0), ==, 0);
  r_assert_cmpint (r_strncasecmp (NULL, foobar, 6), <, 0);
  r_assert_cmpint (r_strncasecmp (foobar, NULL, 6), >, 0);
  r_assert_cmpint (r_strncasecmp (foobar, foobar, 6), ==, 0);
  r_assert_cmpint (r_strncasecmp (foobar, FOOBAR, 6), ==, 0);
  r_assert_cmpint (r_strncasecmp (foobar, bar, 3), >, 0);
  r_assert_cmpint (r_strncasecmp (bar, foobar, 3), <, 0);
  r_assert_cmpint (r_strncasecmp (foobar, foo, 3), ==, 0);
  r_assert_cmpint (r_strncasecmp (foobar, FOO, 3), ==, 0);
  r_assert_cmpint (r_strncasecmp (foobar, FOOBAR, RSIZE_MAX), ==, 0);
}
RTEST_END;

RTEST (rstr, prefix_suffix, RTEST_FAST)
{
  r_assert ( r_str_has_prefix (foobar, foo));
  r_assert (!r_str_has_prefix (foobar, bar));
  r_assert (!r_str_has_prefix (foobar, NULL));
  r_assert (!r_str_has_prefix (NULL, bar));
  r_assert (!r_str_has_prefix (foo, foobar));

  r_assert (!r_str_has_suffix (foobar, foo));
  r_assert ( r_str_has_suffix (foobar, bar));
  r_assert (!r_str_has_suffix (foobar, NULL));
  r_assert (!r_str_has_suffix (NULL, bar));
  r_assert (!r_str_has_suffix (foo, foobar));
}
RTEST_END;

RTEST (rstr, idx_of_c, RTEST_FAST)
{
  r_assert_cmpint (r_str_idx_of_c (NULL, 0, 0), ==, -1);
  r_assert_cmpint (r_str_idx_of_c (foobar, 0, 'f'), ==, -1);
  r_assert_cmpint (r_str_idx_of_c (foobar, -1, 'f'), ==, 0);
  r_assert_cmpint (r_str_idx_of_c (foobar, -1, 'F'), ==, -1);
  r_assert_cmpint (r_str_idx_of_c (foobar, -1, 'a'), ==, 4);
  r_assert_cmpint (r_str_idx_of_c (foobar, -1, 'A'), ==, -1);
  r_assert_cmpint (r_str_idx_of_c (foobar, -1, 0), ==, -1);
  r_assert_cmpint (r_str_idx_of_c (foobar, sizeof (foobar), 0), ==, 6);
}
RTEST_END;

RTEST (rstr, idx_of_c_case, RTEST_FAST)
{
  r_assert_cmpint (r_str_idx_of_c_case (NULL, 0, 0), ==, -1);
  r_assert_cmpint (r_str_idx_of_c_case (foobar, 0, 'f'), ==, -1);
  r_assert_cmpint (r_str_idx_of_c_case (foobar, -1, 'f'), ==, 0);
  r_assert_cmpint (r_str_idx_of_c_case (foobar, -1, 'F'), ==, 0);
  r_assert_cmpint (r_str_idx_of_c_case (foobar, -1, 'a'), ==, 4);
  r_assert_cmpint (r_str_idx_of_c_case (foobar, -1, 'A'), ==, 4);
  r_assert_cmpint (r_str_idx_of_c_case (foobar, -1, 0), ==, -1);
  r_assert_cmpint (r_str_idx_of_c_case (foobar, sizeof (foobar), 0), ==, 6);
}
RTEST_END;

RTEST (rstr, idx_of_c_any, RTEST_FAST)
{
  r_assert_cmpint (r_str_idx_of_c_any (NULL, 0, NULL, 0), ==, -1);
  r_assert_cmpint (r_str_idx_of_c_any (foobar, 0, NULL, 0), ==, -1);
  r_assert_cmpint (r_str_idx_of_c_any (foobar, -1, NULL, 0), ==, -1);
  r_assert_cmpint (r_str_idx_of_c_any (foobar, -1, "f", 0), ==, -1);
  r_assert_cmpint (r_str_idx_of_c_any (foobar, -1, "f", -1), ==, 0);
  r_assert_cmpint (r_str_idx_of_c_any (foobar, -1, "F", -1), ==, -1);
  r_assert_cmpint (r_str_idx_of_c_any (foobar, -1, "Ff", -1), ==, 0);
  r_assert_cmpint (r_str_idx_of_c_any (foobar, -1, "FRab", -1), ==, 3);
}
RTEST_END;

RTEST (rstr, idx_of_str, RTEST_FAST)
{
  r_assert_cmpint (r_str_idx_of_str (NULL, 0, NULL, 0), ==, -1);
  r_assert_cmpint (r_str_idx_of_str (foobar, 0, NULL, 0), ==, -1);
  r_assert_cmpint (r_str_idx_of_str (foobar, -1, NULL, 0), ==, -1);
  r_assert_cmpint (r_str_idx_of_str (foobar, -1, "f", 0), ==, -1);
  r_assert_cmpint (r_str_idx_of_str (foobar, -1, "f", -1), ==, 0);
  r_assert_cmpint (r_str_idx_of_str (foobar, -1, foo, -1), ==, 0);
  r_assert_cmpint (r_str_idx_of_str (foobar, -1, bar, -1), ==, 3);
  r_assert_cmpint (r_str_idx_of_str ("---BEGIN PRIVATE KEY-----", -1,
        "-----BEGIN", -1), ==, -1);

  r_assert_cmpint (r_str_idx_of_str ("fobrfbfoobar", -1, foo, -1), ==, 6);
  r_assert_cmpint (r_str_idx_of_str ("fobrfbfoobar", -1, FOO, -1), <, 0);
  r_assert_cmpint (r_str_idx_of_str ("fobrfbfoobar", -1, bar, -1), ==, 9);
  r_assert_cmpint (r_str_idx_of_str ("fobrfbfoobar", -1, BAR, -1), <, 0);
}
RTEST_END;

RTEST (rstr, idx_of_str_case, RTEST_FAST)
{
  r_assert_cmpint (r_str_idx_of_str_case (NULL, 0, NULL, 0), ==, -1);
  r_assert_cmpint (r_str_idx_of_str_case (foobar, 0, NULL, 0), ==, -1);
  r_assert_cmpint (r_str_idx_of_str_case (foobar, -1, NULL, 0), ==, -1);
  r_assert_cmpint (r_str_idx_of_str_case (foobar, -1, foo, 0), ==, -1);
  r_assert_cmpint (r_str_idx_of_str_case (foobar, -1, foo, -1), ==, 0);
  r_assert_cmpint (r_str_idx_of_str_case (FOOBAR, -1, foo, -1), ==, 0);
  r_assert_cmpint (r_str_idx_of_str_case (foobar, -1, bar, -1), ==, 3);
  r_assert_cmpint (r_str_idx_of_str_case (foobar, -1, BAR, -1), ==, 3);
  r_assert_cmpint (r_str_idx_of_str_case ("---BEGIN PRIVATE KEY-----", -1,
        "-----BEGIN", -1), ==, -1);
  r_assert_cmpint (r_str_idx_of_str_case ("-----BEGIN PRIVATE KEY-----", -1,
        "-----begIn", -1), ==, 0);

  r_assert_cmpint (r_str_idx_of_str_case ("fobrfbfoobar", -1, foo, -1), ==, 6);
  r_assert_cmpint (r_str_idx_of_str_case ("fobrfbfoobar", -1, FOO, -1), ==, 6);
  r_assert_cmpint (r_str_idx_of_str_case ("fobrfbfoobar", -1, bar, -1), ==, 9);
  r_assert_cmpint (r_str_idx_of_str_case ("fobrfbfoobar", -1, BAR, -1), ==, 9);
}
RTEST_END;

RTEST (rstr, cpy, RTEST_FAST)
{
  rchar dst[100];

  /* strcpy */
  r_assert_cmpptr (r_strcpy (&dst[50], foobar), ==, &dst[50]);
  r_assert_cmpstr (&dst[50], ==, foobar);
  r_assert_cmpptr (r_strcpy (dst, &dst[50]), ==, dst);
  r_assert_cmpstr (dst, ==, foobar);
  r_assert_cmpptr (r_strcpy (NULL, foobar), ==, NULL);
  r_assert_cmpptr (r_strcpy (dst, NULL), ==, dst);

  /* strncpy */
  r_memclear (dst, sizeof (dst));
  r_assert_cmpptr (r_strncpy (dst, foo, 6), ==, dst);
  r_assert_cmpstr (dst, ==, foo);
  r_assert_cmpptr (r_strncpy (dst, foobar, 6), ==, dst);
  r_assert_cmpstr (dst, ==, foobar);
  r_assert_cmpptr (r_strncpy (dst, bar, 3), ==, dst);
  r_assert_cmpstr (dst, ==, "barbar");
  r_assert_cmpptr (r_strncpy (dst, foo, 6), ==, dst);
  r_assert_cmpmem (dst, ==, "foo\0\0\0", 6);
  r_assert_cmpptr (r_strncpy (NULL, foobar, 6), ==, NULL);
  r_assert_cmpptr (r_strncpy (dst, NULL, 0), ==, dst);
  r_assert_cmpptr (r_strncpy (dst, NULL, 6), ==, dst);
  r_assert_cmpmem (dst, ==, "\0\0\0\0\0\0", 6);

  /* stpcpy */
  r_memclear (dst, sizeof (dst));
  r_assert_cmpptr (r_stpcpy (&dst[50], foobar), ==, &dst[50] + 6);
  r_assert_cmpstr (&dst[50], ==, foobar);
  r_assert_cmpptr (r_stpcpy (dst, &dst[50]), ==, dst + 6);
  r_assert_cmpstr (dst, ==, foobar);
  r_assert_cmpptr (r_stpcpy (NULL, foobar), ==, NULL);
  r_assert_cmpptr (r_stpcpy (dst, NULL), ==, dst);

  /* stpncpy */
  r_memclear (dst, sizeof (dst));
  r_assert_cmpptr (r_stpncpy (dst, foo, 6), ==, dst + 3);
  r_assert_cmpstr (dst, ==, foo);
  r_assert_cmpptr (r_stpncpy (dst, foobar, 6), ==, dst + 6);
  r_assert_cmpstr (dst, ==, foobar);
  r_assert_cmpptr (r_stpncpy (dst, bar, 3), ==, dst + 3);
  r_assert_cmpstr (dst, ==, "barbar");
  r_assert_cmpptr (r_stpncpy (dst, foo, 6), ==, dst + 3);
  r_assert_cmpmem (dst, ==, "foo\0\0\0", 6);
  r_assert_cmpptr (r_stpncpy (NULL, foobar, 6), ==, NULL);
  r_assert_cmpptr (r_stpncpy (dst, NULL, 0), ==, dst);
  r_assert_cmpptr (r_stpncpy (dst, NULL, 6), ==, dst);
  r_assert_cmpmem (dst, ==, "\0\0\0\0\0\0", 6);
}
RTEST_END;

RTEST (rstr, strchr, RTEST_FAST)
{
  r_assert_cmpptr (r_strchr (NULL, ' '), ==, NULL);
  r_assert_cmpptr (r_strchr (foobar, ' '), ==, NULL);
  r_assert_cmpptr (r_strchr (foobar, 255), ==, NULL);
  r_assert_cmpptr (r_strchr (foobar, 'f'), ==, &foobar[0]);
  r_assert_cmpptr (r_strchr (foobar, 'o'), ==, &foobar[1]);
  r_assert_cmpptr (r_strchr (foobar, 'b'), ==, &foobar[3]);
  r_assert_cmpptr (r_strchr (foobar, 'r'), ==, &foobar[5]);
}
RTEST_END;

RTEST (rstr, strrchr, RTEST_FAST)
{
  r_assert_cmpptr (r_strrchr (NULL, ' '), ==, NULL);
  r_assert_cmpptr (r_strrchr (foobar, ' '), ==, NULL);
  r_assert_cmpptr (r_strrchr (foobar, 255), ==, NULL);
  r_assert_cmpptr (r_strrchr (foobar, 'f'), ==, &foobar[0]);
  r_assert_cmpptr (r_strrchr (foobar, 'o'), ==, &foobar[2]);
  r_assert_cmpptr (r_strrchr (foobar, 'b'), ==, &foobar[3]);
  r_assert_cmpptr (r_strrchr (foobar, 'r'), ==, &foobar[5]);
}
RTEST_END;

RTEST (rstr, strnstr, RTEST_FAST)
{
  r_assert_cmpptr (r_strnstr (NULL, NULL, 0), ==, NULL);
  r_assert_cmpptr (r_strnstr (foo, NULL, 0), ==, NULL);
  r_assert_cmpptr (r_strnstr (foo, bar, 0), ==, NULL);
  r_assert_cmpptr (r_strnstr (foo, foo, 0), ==, NULL);
  r_assert_cmpptr (r_strnstr (foo, foo, 1), ==, NULL);
  r_assert_cmpptr (r_strnstr (foo, foo, 3), ==, foo);
  r_assert_cmpptr (r_strnstr (foobar, foo, 3), ==, foobar);
  r_assert_cmpptr (r_strnstr (foobar, bar, 4), ==, NULL);
  r_assert_cmpptr (r_strnstr (foobar, bar, 6), ==, foobar + 3);
}
RTEST_END;

RTEST (rstr, to_number_size, RTEST_FAST)
{
  static const rchar digits[] = "123456789";
  RStrParse res = R_STR_PARSE_OK;
  const rchar * e;

  /* Parse only the first 3 bytes even though more digits follow -- the
   * bound is respected and the scan never looks past it. */
  r_assert_cmpint (r_str_to_int32_size (digits, 3, &e, 10, &res), ==, 123);
  r_assert_cmpint (res, ==, R_STR_PARSE_OK);
  r_assert_cmpptr (e, ==, digits + 3);

  r_assert_cmpuint (r_str_to_uint16_size ("65535/x", 5, &e, 10, &res), ==, 65535);
  r_assert_cmpint (res, ==, R_STR_PARSE_OK);

  r_assert_cmpint ((int)(r_str_to_double_size ("3.5xxx", 3, &e, &res) * 10), ==, 35);
  r_assert_cmpint (res, ==, R_STR_PARSE_OK);

  /* NULL / zero-length -> invalid. */
  r_assert_cmpint (r_str_to_int32_size (NULL, 5, &e, 10, &res), ==, 0);
  r_assert_cmpint (res, ==, R_STR_PARSE_INVAL);
  r_assert_cmpint (r_str_to_int32_size (digits, 0, &e, 10, &res), ==, 0);
  r_assert_cmpint (res, ==, R_STR_PARSE_INVAL);
}
RTEST_END;

RTEST (rstr, to_int8_base0, RTEST_FAST)
{
  RStrParse res = R_STR_PARSE_OK;
  const rchar * e;

  /* int8 */
  r_assert_cmpint (r_str_to_int8 (NULL, &e, 0, &res), ==, 0);
  r_assert_cmpint (res, ==, R_STR_PARSE_INVAL);
  r_assert_cmpptr (e, ==, NULL);
  r_assert_cmpint (r_str_to_int8 ("", &e, 0, &res), ==, 0);
  r_assert_cmpint (res, ==, R_STR_PARSE_INVAL);
  r_assert_cmpstr (e, ==, "");
  r_assert_cmpint (r_str_to_int8 ("e", &e, 0, &res), ==, 0);
  r_assert_cmpint (res, ==, R_STR_PARSE_INVAL);
  r_assert_cmpstr (e, ==, "e");
  r_assert_cmpint (r_str_to_int8 ("42", &e, 0, &res), ==, 42);
  r_assert_cmpint (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr (e, ==, "");
  r_assert_cmpint (r_str_to_int8 ("-42e", &e, 0, &res), ==, -42);
  r_assert_cmpint (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr (e, ==, "e");
  r_assert_cmpint (r_str_to_int8 ("127e", &e, 0, &res), ==, RINT8_MAX);
  r_assert_cmpint (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr (e, ==, "e");
  r_assert_cmpint (r_str_to_int8 ("-128", &e, 0, &res), ==, RINT8_MIN);
  r_assert_cmpint (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr (e, ==, "");
  r_assert_cmpint (r_str_to_int8 ("128", &e, 0, &res), ==, RINT8_MAX);
  r_assert_cmpint (res, ==, R_STR_PARSE_RANGE);
  r_assert_cmpstr (e, ==, "");
  r_assert_cmpint (r_str_to_int8 ("-129", &e, 0, &res), ==, RINT8_MIN);
  r_assert_cmpint (res, ==, R_STR_PARSE_RANGE);
  r_assert_cmpstr (e, ==, "");

  /* uint8 */
  r_assert_cmpuint (r_str_to_uint8 (NULL, &e, 0, &res), ==, 0);
  r_assert_cmpint  (res, ==, R_STR_PARSE_INVAL);
  r_assert_cmpptr  (e, ==, NULL);
  r_assert_cmpuint (r_str_to_uint8 ("e", &e, 0, &res), ==, 0);
  r_assert_cmpint  (res, ==, R_STR_PARSE_INVAL);
  r_assert_cmpstr  (e, ==, "e");
  r_assert_cmpuint (r_str_to_uint8 ("-42", &e, 0, &res), ==, 0);
  r_assert_cmpint  (res, ==, R_STR_PARSE_INVAL);
  r_assert_cmpstr  (e, ==, "-42");
  r_assert_cmpuint (r_str_to_uint8 ("42", &e, 0, &res), ==, 42);
  r_assert_cmpint  (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr  (e, ==, "");
  r_assert_cmpuint (r_str_to_uint8 ("255", &e, 0, &res), ==, RUINT8_MAX);
  r_assert_cmpint  (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr  (e, ==, "");
  r_assert_cmpuint (r_str_to_uint8 ("256e", &e, 0, &res), ==, RUINT8_MAX);
  r_assert_cmpint  (res, ==, R_STR_PARSE_RANGE);
  r_assert_cmpstr  (e, ==, "e");
}
RTEST_END;

RTEST (rstr, to_int16_base0, RTEST_FAST)
{
  RStrParse res = R_STR_PARSE_OK;
  const rchar * e;

  /* int16 */
  r_assert_cmpint (r_str_to_int16 (NULL, &e, 0, &res), ==, 0);
  r_assert_cmpint (res, ==, R_STR_PARSE_INVAL);
  r_assert_cmpptr (e, ==, NULL);
  r_assert_cmpint (r_str_to_int16 ("", &e, 0, &res), ==, 0);
  r_assert_cmpint (res, ==, R_STR_PARSE_INVAL);
  r_assert_cmpstr (e, ==, "");
  r_assert_cmpint (r_str_to_int16 ("e", &e, 0, &res), ==, 0);
  r_assert_cmpint (res, ==, R_STR_PARSE_INVAL);
  r_assert_cmpstr (e, ==, "e");
  r_assert_cmpint (r_str_to_int16 ("42", &e, 0, &res), ==, 42);
  r_assert_cmpint (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr (e, ==, "");
  r_assert_cmpint (r_str_to_int16 ("-4200e", &e, 0, &res), ==, -4200);
  r_assert_cmpint (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr (e, ==, "e");
  r_assert_cmpint (r_str_to_int16 ("32767e", &e, 0, &res), ==, RINT16_MAX);
  r_assert_cmpint (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr (e, ==, "e");
  r_assert_cmpint (r_str_to_int16 ("-32768", &e, 0, &res), ==, RINT16_MIN);
  r_assert_cmpint (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr (e, ==, "");
  r_assert_cmpint (r_str_to_int16 ("32768", &e, 0, &res), ==, RINT16_MAX);
  r_assert_cmpint (res, ==, R_STR_PARSE_RANGE);
  r_assert_cmpstr (e, ==, "");
  r_assert_cmpint (r_str_to_int16 ("-32769", &e, 0, &res), ==, RINT16_MIN);
  r_assert_cmpint (res, ==, R_STR_PARSE_RANGE);
  r_assert_cmpstr (e, ==, "");

  /* uint16 */
  r_assert_cmpuint (r_str_to_uint16 (NULL, &e, 0, &res), ==, 0);
  r_assert_cmpint  (res, ==, R_STR_PARSE_INVAL);
  r_assert_cmpptr  (e, ==, NULL);
  r_assert_cmpuint (r_str_to_uint16 ("e", &e, 0, &res), ==, 0);
  r_assert_cmpint  (res, ==, R_STR_PARSE_INVAL);
  r_assert_cmpstr  (e, ==, "e");
  r_assert_cmpuint (r_str_to_uint16 ("-42", &e, 0, &res), ==, 0);
  r_assert_cmpint  (res, ==, R_STR_PARSE_INVAL);
  r_assert_cmpstr  (e, ==, "-42");
  r_assert_cmpuint (r_str_to_uint16 ("42", &e, 0, &res), ==, 42);
  r_assert_cmpint  (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr  (e, ==, "");
  r_assert_cmpuint (r_str_to_uint16 ("65535", &e, 0, &res), ==, RUINT16_MAX);
  r_assert_cmpint  (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr  (e, ==, "");
  r_assert_cmpuint (r_str_to_uint16 ("65536e", &e, 0, &res), ==, RUINT16_MAX);
  r_assert_cmpint  (res, ==, R_STR_PARSE_RANGE);
  r_assert_cmpstr  (e, ==, "e");
}
RTEST_END;

RTEST (rstr, to_int32_base0, RTEST_FAST)
{
  RStrParse res = R_STR_PARSE_OK;
  const rchar * e;

  /* int32 */
  r_assert_cmpint (r_str_to_int32 (NULL, &e, 0, &res), ==, 0);
  r_assert_cmpint (res, ==, R_STR_PARSE_INVAL);
  r_assert_cmpptr (e, ==, NULL);
  r_assert_cmpint (r_str_to_int32 ("", &e, 0, &res), ==, 0);
  r_assert_cmpint (res, ==, R_STR_PARSE_INVAL);
  r_assert_cmpstr (e, ==, "");
  r_assert_cmpint (r_str_to_int32 ("e", &e, 0, &res), ==, 0);
  r_assert_cmpint (res, ==, R_STR_PARSE_INVAL);
  r_assert_cmpstr (e, ==, "e");
  r_assert_cmpint (r_str_to_int32 ("0", &e, 0, &res), ==, 0);
  r_assert_cmpint (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr (e, ==, "");
  r_assert_cmpint (r_str_to_int32 ("0", &e, 10, &res), ==, 0);
  r_assert_cmpint (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr (e, ==, "");
  r_assert_cmpint (r_str_to_int32 ("-4200000e", &e, 0, &res), ==, -4200000);
  r_assert_cmpint (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr (e, ==, "e");
  r_assert_cmpint (r_str_to_int32 ("2147483647e", &e, 0, &res), ==, RINT32_MAX);
  r_assert_cmpint (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr (e, ==, "e");
  r_assert_cmpint (r_str_to_int32 ("-2147483648", &e, 0, &res), ==, RINT32_MIN);
  r_assert_cmpint (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr (e, ==, "");
  r_assert_cmpint (r_str_to_int32 ("2147483648", &e, 0, &res), ==, RINT32_MAX);
  r_assert_cmpint (res, ==, R_STR_PARSE_RANGE);
  r_assert_cmpstr (e, ==, "");
  r_assert_cmpint (r_str_to_int32 ("-2147483649", &e, 0, &res), ==, RINT32_MIN);
  r_assert_cmpint (res, ==, R_STR_PARSE_RANGE);
  r_assert_cmpstr (e, ==, "");

  /* uint32 */
  r_assert_cmpuint (r_str_to_uint32 (NULL, &e, 0, &res), ==, 0);
  r_assert_cmpint  (res, ==, R_STR_PARSE_INVAL);
  r_assert_cmpptr  (e, ==, NULL);
  r_assert_cmpuint (r_str_to_uint32 ("e", &e, 0, &res), ==, 0);
  r_assert_cmpint  (res, ==, R_STR_PARSE_INVAL);
  r_assert_cmpstr  (e, ==, "e");
  r_assert_cmpuint (r_str_to_uint32 ("-42", &e, 0, &res), ==, 0);
  r_assert_cmpint  (res, ==, R_STR_PARSE_INVAL);
  r_assert_cmpstr  (e, ==, "-42");
  r_assert_cmpuint (r_str_to_uint32 ("0", &e, 0, &res), ==, 0);
  r_assert_cmpint  (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr  (e, ==, "");
  r_assert_cmpuint (r_str_to_uint32 ("4294967295", &e, 0, &res), ==, RUINT32_MAX);
  r_assert_cmpint  (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr  (e, ==, "");
  r_assert_cmpuint (r_str_to_uint32 ("4294967296e", &e, 0, &res), ==, RUINT32_MAX);
  r_assert_cmpint  (res, ==, R_STR_PARSE_RANGE);
  r_assert_cmpstr  (e, ==, "e");
}
RTEST_END;

RTEST (rstr, to_int64_base0, RTEST_FAST)
{
  RStrParse res = R_STR_PARSE_OK;
  const rchar * e;

  /* int64 */
  r_assert_cmpint (r_str_to_int64 (NULL, &e, 0, &res), ==, 0);
  r_assert_cmpint (res, ==, R_STR_PARSE_INVAL);
  r_assert_cmpptr (e, ==, NULL);
  r_assert_cmpint (r_str_to_int64 ("", &e, 0, &res), ==, 0);
  r_assert_cmpint (res, ==, R_STR_PARSE_INVAL);
  r_assert_cmpstr (e, ==, "");
  r_assert_cmpint (r_str_to_int64 ("e", &e, 0, &res), ==, 0);
  r_assert_cmpint (res, ==, R_STR_PARSE_INVAL);
  r_assert_cmpstr (e, ==, "e");
  r_assert_cmpint (r_str_to_int64 ("42", &e, 0, &res), ==, 42);
  r_assert_cmpint (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr (e, ==, "");
  r_assert_cmpint (r_str_to_int64 ("-4200000000000000e", &e, 0, &res), ==,
      RINT64_CONSTANT (-4200000000000000));
  r_assert_cmpint (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr (e, ==, "e");
  r_assert_cmpint (r_str_to_int64 ("9223372036854775807e", &e, 0, &res), ==, RINT64_MAX);
  r_assert_cmpint (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr (e, ==, "e");
  r_assert_cmpint (r_str_to_int64 ("-9223372036854775808", &e, 0, &res), ==, RINT64_MIN);
  r_assert_cmpint (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr (e, ==, "");
  r_assert_cmpint (r_str_to_int64 ("9223372036854775808", &e, 0, &res), ==, RINT64_MAX);
  r_assert_cmpint (res, ==, R_STR_PARSE_RANGE);
  r_assert_cmpstr (e, ==, "");
  r_assert_cmpint (r_str_to_int64 ("-9223372036854775809", &e, 0, &res), ==, RINT64_MIN);
  r_assert_cmpint (res, ==, R_STR_PARSE_RANGE);
  r_assert_cmpstr (e, ==, "");

  /* uint64 */
  r_assert_cmpuint (r_str_to_uint64 (NULL, &e, 0, &res), ==, 0);
  r_assert_cmpint  (res, ==, R_STR_PARSE_INVAL);
  r_assert_cmpptr  (e, ==, NULL);
  r_assert_cmpuint (r_str_to_uint64 ("e", &e, 0, &res), ==, 0);
  r_assert_cmpint  (res, ==, R_STR_PARSE_INVAL);
  r_assert_cmpstr  (e, ==, "e");
  r_assert_cmpuint (r_str_to_uint64 ("-42", &e, 0, &res), ==, 0);
  r_assert_cmpint  (res, ==, R_STR_PARSE_INVAL);
  r_assert_cmpstr  (e, ==, "-42");
  r_assert_cmpuint (r_str_to_uint64 ("42", &e, 0, &res), ==, 42);
  r_assert_cmpint  (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr  (e, ==, "");
  r_assert_cmpuint (r_str_to_uint64 ("18446744073709551615", &e, 0, &res), ==, RUINT64_MAX);
  r_assert_cmpint  (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr  (e, ==, "");
  r_assert_cmpuint (r_str_to_uint64 ("18446744073709551616e", &e, 0, &res), ==, RUINT64_MAX);
  r_assert_cmpint  (res, ==, R_STR_PARSE_RANGE);
  r_assert_cmpstr  (e, ==, "e");
}
RTEST_END;

RTEST (rstr, to_int_base16, RTEST_FAST)
{
  RStrParse res = R_STR_PARSE_OK;
  const rchar * e;

  /* int */
  r_assert_cmpint (r_str_to_int64 ("-0xFfG", &e, 0, &res), ==, -0xFF);
  r_assert_cmpint (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr (e, ==, "G");
  r_assert_cmpint (r_str_to_int64 ("-Ffg", &e, 16, &res), ==, -0xFF);
  r_assert_cmpint (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr (e, ==, "g");

  /* uint */
  r_assert_cmpuint (r_str_to_uint64 ("0xfFH", &e, 0, &res), ==, 0xFF);
  r_assert_cmpint  (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr  (e, ==, "H");
  r_assert_cmpuint (r_str_to_uint64 ("AAbbCCdDEefF12", &e, 16, &res), ==,
      0xAABBCCDDEEFF12);
  r_assert_cmpint  (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr  (e, ==, "");
}
RTEST_END;

RTEST (rstr, to_int_base8, RTEST_FAST)
{
  RStrParse res = R_STR_PARSE_OK;
  const rchar * e;

  /* int */
  r_assert_cmpint (r_str_to_int64 ("-0778", &e, 0, &res), ==, -077);
  r_assert_cmpint (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr (e, ==, "8");
  r_assert_cmpint (r_str_to_int64 ("-0778", &e, 8, &res), ==, -077);
  r_assert_cmpint (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr (e, ==, "8");

  /* uint */
  r_assert_cmpuint (r_str_to_uint64 ("0778", &e, 0, &res), ==, 077);
  r_assert_cmpint  (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr  (e, ==, "8");
  r_assert_cmpuint (r_str_to_uint64 ("0778", &e, 8, &res), ==, 077);
  r_assert_cmpint  (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr  (e, ==, "8");
}
RTEST_END;

RTEST (rstr, to_int_base2, RTEST_FAST)
{
  RStrParse res = R_STR_PARSE_OK;
  const rchar * e;

  /* int */
  r_assert_cmpint (r_str_to_int64 ("-01102", &e, 2, &res), ==, -0x6);
  r_assert_cmpint (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr (e, ==, "2");

  /* uint */
  r_assert_cmpuint (r_str_to_uint64 ("01112", &e, 2, &res), ==, 0x7);
  r_assert_cmpint  (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr  (e, ==, "2");
}
RTEST_END;

RTEST (rstr, to_int_leading_zero, RTEST_FAST)
{
  RStrParse res = R_STR_PARSE_OK;
  const rchar * e;

  /* A bare zero, and a zero accumulator extended by more zeros, must parse as
   * 0 (not INVAL/RANGE) -- for every base. */
  r_assert_cmpuint (r_str_to_uint64 ("0", &e, 16, &res), ==, 0);
  r_assert_cmpint  (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr  (e, ==, "");
  r_assert_cmpuint (r_str_to_uint64 ("00", &e, 16, &res), ==, 0);
  r_assert_cmpint  (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr  (e, ==, "");
  r_assert_cmpuint (r_str_to_uint64 ("0", &e, 10, &res), ==, 0);
  r_assert_cmpint  (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr  (e, ==, "");
  r_assert_cmpuint (r_str_to_uint64 ("0", &e, 0, &res), ==, 0);
  r_assert_cmpint  (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr  (e, ==, "");
  r_assert_cmpuint (r_str_to_uint64 ("000", &e, 0, &res), ==, 0);
  r_assert_cmpint  (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr  (e, ==, "");

  /* Leading zeros before significant digits, and a value-zero followed by a
   * non-digit. */
  r_assert_cmpuint (r_str_to_uint64 ("007f", &e, 16, &res), ==, 0x7f);
  r_assert_cmpint  (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr  (e, ==, "");
  r_assert_cmpuint (r_str_to_uint64 ("000123", &e, 10, &res), ==, 123);
  r_assert_cmpint  (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr  (e, ==, "");
  r_assert_cmpuint (r_str_to_uint64 ("0;ext", &e, 16, &res), ==, 0);
  r_assert_cmpint  (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr  (e, ==, ";ext");

  /* An explicit 0x prefix followed by a zero value. */
  r_assert_cmpuint (r_str_to_uint64 ("0x0", &e, 16, &res), ==, 0);
  r_assert_cmpint  (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr  (e, ==, "");
  r_assert_cmpuint (r_str_to_uint64 ("0x00ff", &e, 0, &res), ==, 0xff);
  r_assert_cmpint  (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr  (e, ==, "");

  /* The signed parser agrees (including the negative zero spelling). */
  r_assert_cmpint  (r_str_to_int64 ("0", &e, 16, &res), ==, 0);
  r_assert_cmpint  (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr  (e, ==, "");
  r_assert_cmpint  (r_str_to_int64 ("00", &e, 16, &res), ==, 0);
  r_assert_cmpint  (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr  (e, ==, "");
  r_assert_cmpint  (r_str_to_int64 ("-0", &e, 10, &res), ==, 0);
  r_assert_cmpint  (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr  (e, ==, "");
  r_assert_cmpint  (r_str_to_int64 ("007f", &e, 16, &res), ==, 0x7f);
  r_assert_cmpint  (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr  (e, ==, "");
}
RTEST_END;

RTEST (rstr, to_int_base_error, RTEST_FAST)
{
  RStrParse res = R_STR_PARSE_OK;
  const rchar * e;

  r_assert_cmpuint (r_str_to_uint64 ("1", &e, 1, &res), ==, 0);
  r_assert_cmpint  (res, ==, R_STR_PARSE_INVAL);
  r_assert_cmpstr  (e, ==, "1");
  r_assert_cmpuint (r_str_to_uint64 ("1", &e, 37, &res), ==, 0);
  r_assert_cmpint  (res, ==, R_STR_PARSE_INVAL);
  r_assert_cmpstr  (e, ==, "1");
}
RTEST_END;

RTEST (rstr, to_float, RTEST_FAST)
{
  RStrParse res = R_STR_PARSE_OK;
  const rchar * e;
  rfloat v;

  r_assert_cmpfloat (r_str_to_float (NULL, &e, &res), ==, .0);
  r_assert_cmpint   (res, ==, R_STR_PARSE_INVAL);
  r_assert_cmpfloat (r_str_to_float ("0", &e, &res), ==, .0);
  r_assert_cmpint   (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr   (e, ==, "");
  r_assert_cmpfloat ((v = r_str_to_float ("-3.1415pi", &e, &res)), ==, -3.1415);
  r_assert_cmpint   (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr   (e, ==, "pi");
  r_assert          (!r_float_isinf (v));
  r_assert          (r_float_isfinite (v));
  r_assert          (r_float_signbit (v));
  r_assert_cmpfloat ((v = r_str_to_float ("1e+20pi", &e, &res)), ==, 1e20);
  r_assert_cmpint   (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr   (e, ==, "pi");
  r_assert          (!r_float_isinf (v));
  r_assert          (r_float_isfinite (v));
  r_assert          (!r_float_signbit (v));
  r_assert_cmpfloat ((v = r_str_to_float ("-INFINITYpi", &e, &res)), ==, -RFLOAT_INFINITY);
  r_assert_cmpint   (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr   (e, ==, "pi");
  r_assert          (r_float_isinf (v));
  r_assert          (r_float_signbit (v));
  r_assert_cmpfloat ((v = r_str_to_float ("NaNpi", &e, &res)), !=, 0.0);
  r_assert_cmpint   (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr   (e, ==, "pi");
  r_assert          (r_float_isnan (v));
}
RTEST_END;

RTEST (rstr, to_double, RTEST_FAST)
{
  RStrParse res = R_STR_PARSE_OK;
  const rchar * e;
  rdouble v;

  r_assert_cmpdouble (r_str_to_double (NULL, &e, &res), ==, .0);
  r_assert_cmpint    (res, ==, R_STR_PARSE_INVAL);
  r_assert_cmpdouble (r_str_to_double ("0", &e, &res), ==, .0);
  r_assert_cmpint    (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr    (e, ==, "");
  r_assert_cmpdouble ((v = r_str_to_double ("-3.1415pi", &e, &res)), ==, -3.1415);
  r_assert_cmpint    (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr    (e, ==, "pi");
  r_assert           (!r_double_isinf (v));
  r_assert           (r_double_isfinite (v));
  r_assert           (r_double_signbit (v));
  r_assert_cmpdouble ((v = r_str_to_double ("1e+21pi", &e, &res)), ==, 1e21);
  r_assert_cmpint    (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr    (e, ==, "pi");
  r_assert           (!r_double_isinf (v));
  r_assert           (r_double_isfinite (v));
  r_assert           (!r_double_signbit (v));
  r_assert_cmpdouble ((v = r_str_to_double ("-INFINITYpi", &e, &res)), ==, -RDOUBLE_INFINITY);
  r_assert_cmpint    (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr    (e, ==, "pi");
  r_assert           (r_double_isinf (v));
  r_assert           (r_double_signbit (v));
  r_assert_cmpdouble ((v = r_str_to_double ("NaNpi", &e, &res)), !=, 0.0);
  r_assert_cmpint    (res, ==, R_STR_PARSE_OK);
  r_assert_cmpstr    (e, ==, "pi");
  r_assert           (r_double_isnan (v));
}
RTEST_END;

RTEST (rstr, to_double_limits, RTEST_FAST)
{
  RStrParse res;
  const rchar * e;
  static const rchar none[] = "pi", large[] = "1e999,", small[] = "1e-310";

  r_assert_cmpdouble (r_str_to_double (none, &e, &res), ==, .0);
  r_assert_cmpint    (res, ==, R_STR_PARSE_INVAL);
  r_assert_cmpptr    (e, ==, none);
  r_assert_cmpdouble (r_str_to_double (large, &e, &res), ==, RDOUBLE_INFINITY);
  r_assert_cmpint    (res, ==, R_STR_PARSE_RANGE);
  r_assert_cmpptr    (e, ==, large + 5);
  r_assert_cmpdouble (r_str_to_double (small, &e, &res), ==, 1e-310);
  r_assert_cmpint    (res, ==, R_STR_PARSE_OK);
  r_assert_cmpfloat  (r_str_to_float ("-1e99", &e, &res), ==, -RFLOAT_INFINITY);
  r_assert_cmpint    (res, ==, R_STR_PARSE_RANGE);
  errno = ERANGE;
  r_assert_cmpdouble (r_str_to_double ("-inf", &e, &res), ==, -RDOUBLE_INFINITY);
  r_assert_cmpint    (res, ==, R_STR_PARSE_OK);
  r_assert_cmpdouble (r_str_to_double_size (large, -1, &e, &res), ==, .0);
  r_assert_cmpint    (res, ==, R_STR_PARSE_INVAL);
  r_assert_cmpptr    (e, ==, large);
}
RTEST_END;

RTEST (rstr, to_number_size_long, RTEST_FAST)
{
  /* 55 zeros, and what is after the size given is part of the number too. */
#define R_TEST_ZEROS "0000000000000000000000000000000000000000000000000000000"
  static const rchar large[] = "1" R_TEST_ZEROS "0", small[] = "1." R_TEST_ZEROS "e59";
  static const rchar lead[] = "  -" R_TEST_ZEROS "12.5";
  RStrParse res;
  const rchar * e;

  r_assert_cmpdouble (r_str_to_double_size (large, sizeof (large) - 2, &e, &res), ==, 1e55);
  r_assert_cmpint    (res, ==, R_STR_PARSE_OK);
  r_assert_cmpptr    (e, ==, large + sizeof (large) - 2);
  r_assert_cmpdouble (r_str_to_double_size (small, sizeof (small) - 2, &e, &res), ==, 1e5);
  r_assert_cmpint    (res, ==, R_STR_PARSE_OK);
  r_assert_cmpptr    (e, ==, small + sizeof (small) - 2);
  r_assert_cmpdouble (r_str_to_double_size (lead, sizeof (lead) - 1, &e, &res), ==, -12.5);
  r_assert_cmpptr    (e, ==, lead + sizeof (lead) - 1);
  r_assert_cmpint    (r_str_to_int32_size (lead, sizeof (lead) - 1, &e, 10, &res), ==, -12);
  r_assert_cmpint    (res, ==, R_STR_PARSE_OK);
  r_assert_cmpptr    (e, ==, lead + sizeof (lead) - 3);
}
RTEST_END;

RTEST (rstr, to_number_size_out_of_memory, RTEST_FAST)
{
  static const rchar large[] = "1" R_TEST_ZEROS "0";
  RStrParse res;
  const rchar * e;
  rdouble d;
  rint32 i;
  ruint failed;

  r_test_oom_install ();
  r_test_oom_arm (0);
  i = r_str_to_int32_size (large + 1, sizeof (large) - 2, &e, 10, &res);
  failed = r_test_oom_disarm ();
  r_assert_cmpuint (failed, ==, 0);
  r_assert_cmpint (i, ==, 0);
  r_assert_cmpint (res, ==, R_STR_PARSE_OK);
  r_assert_cmpptr (e, ==, large + sizeof (large) - 1);

  r_test_oom_arm (0);
  d = r_str_to_double_size (large, sizeof (large) - 1, &e, &res);
  failed = r_test_oom_disarm ();
  r_test_oom_uninstall ();
  r_assert_cmpuint (failed, >, 0);
  r_assert_cmpdouble (d, ==, .0);
  r_assert_cmpint (res, ==, R_STR_PARSE_OOM);
  r_assert_cmpptr (e, ==, large);
}
RTEST_END;

RTEST (rstr, to_int64_out_of_range, RTEST_FAST)
{
  /* Some of these are larger than what there was before the last digit, even modulo 2^64. */
  static const struct { const rchar * str; ruint base; rboolean i64, u64; } cases[] = {
    { "9223372036854775807", 10, TRUE, TRUE },            { "9223372036854775808", 10, FALSE, TRUE },
    { "18446744073709551615", 10, FALSE, TRUE },          { "18446744073709551616", 10, FALSE, FALSE },
    { "18446744073709551619", 10, FALSE, FALSE },         { "30000000000000000000", 10, FALSE, FALSE },
    { "36893488147419103232", 10, FALSE, FALSE },         { "99999999999999999999999", 10, FALSE, FALSE },
    { "000000000000000000000000000001", 10, TRUE, TRUE }, { "0xffffffffffffffff", 0, FALSE, TRUE },
    { "0x10000000000000000", 0, FALSE, FALSE },           { "0x7000000000000000f", 16, FALSE, FALSE },
    { "1777777777777777777777", 8, FALSE, TRUE },         { "2000000000000000000000", 8, FALSE, FALSE },
    { "3w5e11264sgsf", 36, FALSE, TRUE },                 { "3w5e11264sgsg", 36, FALSE, FALSE },
    { "zzzzzzzzzzzzzz", 36, FALSE, FALSE },
  };
  RStrParse res;
  const rchar * e;
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    const rsize size = r_strlen (cases[i].str);
    rchar neg[40] = "-";
    rint64 s;
    ruint64 u;

    s = r_str_to_int64_size (cases[i].str, (rssize)size, &e, cases[i].base, &res);
    r_assert_cmpint (res, ==, cases[i].i64 ? R_STR_PARSE_OK : R_STR_PARSE_RANGE);
    r_assert_cmpptr (e, ==, cases[i].str + size);
    if (!cases[i].i64)
      r_assert_cmpint (s, ==, RINT64_MAX);
    u = r_str_to_uint64 (cases[i].str, &e, cases[i].base, &res);
    r_assert_cmpint (res, ==, cases[i].u64 ? R_STR_PARSE_OK : R_STR_PARSE_RANGE);
    r_assert_cmpptr (e, ==, cases[i].str + size);
    if (!cases[i].u64)
      r_assert_cmpuint (u, ==, RUINT64_MAX);

    r_strcpy (neg + 1, cases[i].str);
    s = r_str_to_int64 (neg, &e, cases[i].base, &res);
    r_assert_cmpptr (e, ==, neg + size + 1);
    if (!cases[i].u64) {
      r_assert_cmpint (res, ==, R_STR_PARSE_RANGE);
      r_assert_cmpint (s, ==, RINT64_MIN);
    }
  }
  r_assert_cmpint (r_str_to_int64 ("-9223372036854775808", &e, 10, &res), ==, RINT64_MIN);
  r_assert_cmpint (res, ==, R_STR_PARSE_OK);
  r_assert_cmpint (r_str_to_int8 ("1234x", &e, 10, &res), ==, RINT8_MAX);
  r_assert_cmpint (res, ==, R_STR_PARSE_RANGE);
  r_assert_cmpint (*e, ==, 'x');
}
RTEST_END;

RTEST (rstr, to_int_size_ends_anywhere, RTEST_FAST)
{
  static const struct { const rchar * str; rsize size; ruint base; rint32 expected; rsize used; RStrParse res; } cases[] = {
    { "0x1f",  4, 0,  31,  4, R_STR_PARSE_OK },    { "0x",  2, 0,  0,  1, R_STR_PARSE_OK },
    { "0x",    2, 16, 0,   1, R_STR_PARSE_OK },    { "0",   1, 0,  0,  1, R_STR_PARSE_OK },
    { "017",   3, 0,  15,  3, R_STR_PARSE_OK },    { "08",  2, 0,  8,  2, R_STR_PARSE_OK },
    { "-0x10", 5, 16, -16, 5, R_STR_PARSE_OK },    { "-",   1, 10, 0,  1, R_STR_PARSE_INVAL },
    { "  ",    2, 10, 0,   2, R_STR_PARSE_INVAL }, { " +7", 3, 10, 7,  3, R_STR_PARSE_OK },
    { "1\0" "2", 3, 10, 1, 1, R_STR_PARSE_OK },    { "12",  2, 1,  0,  0, R_STR_PARSE_INVAL },
  };
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    /* What is after the text can't be read. */
    rchar * str = r_memdup (cases[i].str, cases[i].size);
    const rchar * e;
    RStrParse res;

    r_assert_cmpptr (str, !=, NULL);
    r_assert_cmpint (r_str_to_int32_size (str, (rssize)cases[i].size, &e, cases[i].base, &res), ==, cases[i].expected);
    r_assert_cmpint (res, ==, cases[i].res);
    r_assert_cmpptr (e, ==, str + cases[i].used);
    if (cases[i].str[0] == '0') {
      r_assert_cmpuint (r_str_to_uint32_size (str, (rssize)cases[i].size, &e, cases[i].base, &res), ==, (ruint32)cases[i].expected);
      r_assert_cmpint (res, ==, cases[i].res);
      r_assert_cmpptr (e, ==, str + cases[i].used);
    }
    r_free (str);
  }
}
RTEST_END;

RTEST (rstr, to_double_size_syntax, RTEST_FAST)
{
  static const rchar * const strs[] = {
    "nan(12)", "NAN(a_1)x", "nan(1", "inf)", "INFINITY", "\v\f\t\n\r 1", "1_0", "2(3)", "0x1p3", "-.5.5", "1e+", "+-1",
  };
  RStrParse res;
  const rchar * e;
  rchar * end;
  rsize i, j;

  for (i = 0; i < R_N_ELEMENTS (strs); i++) {
    strtod (strs[i], &end);
    r_str_to_double_size (strs[i], r_strlen (strs[i]), &e, &res);
    r_assert_cmpptr (e, ==, end);
    r_assert_cmpint (res, ==, end != strs[i] ? R_STR_PARSE_OK : R_STR_PARSE_INVAL);
  }

  /* Around where a number no longer fits on the stack, and not NUL-terminated. */
  for (i = 40; i < 60; i++) {
    rchar * num = r_malloc (i);

    r_assert_cmpptr (num, !=, NULL);
    for (j = 0; j < i; j++)
      num[j] = j == 1 ? '.' : '1';
    r_assert_cmpdouble (r_str_to_double_size (num, i, &e, &res), ==, 10.0 / 9);
    r_assert_cmpint (res, ==, R_STR_PARSE_OK);
    r_assert_cmpptr (e, ==, num + i);
    r_assert_cmpint (r_str_to_int32_size (num, i, &e, 10, &res), ==, 1);
    r_assert_cmpptr (e, ==, num + 1);
    r_free (num);
  }
}
RTEST_END;

RTEST (rstr, to_double_locale, RTEST_FAST)
{
  /* With a decimal point that is a comma, or that takes two bytes. */
  static const rchar * const locales[] = { "nb_NO.UTF-8", "de_DE.UTF-8", "de-DE", "ps_AF.UTF-8" };
  static const rchar str[] = " -2.25e1,5", plain[] = "7,5", dot[] = "3.";
  RStrParse res;
  const rchar * e;
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (locales); i++) {
    if (setlocale (LC_ALL, locales[i]) == NULL)
      continue;

    r_assert_cmpdouble (r_str_to_double (str, &e, &res), ==, -22.5);
    r_assert_cmpint    (res, ==, R_STR_PARSE_OK);
    r_assert_cmpptr    (e, ==, str + 8);
    r_assert_cmpdouble (r_str_to_double_size (str, 6, &e, &res), ==, -2.25);
    r_assert_cmpptr    (e, ==, str + 6);
    r_assert_cmpfloat  (r_str_to_float (str, &e, &res), ==, -22.5);
    r_assert_cmpptr    (e, ==, str + 8);
    r_assert_cmpdouble (r_str_to_double (plain, &e, &res), ==, 7);
    r_assert_cmpptr    (e, ==, plain + 1);
    r_assert_cmpdouble (r_str_to_double (dot, &e, &res), ==, 3);
    r_assert_cmpptr    (e, ==, dot + 2);
    r_assert_cmpdouble (r_str_to_double (dot + 1, &e, &res), ==, 0);
    r_assert_cmpint    (res, ==, R_STR_PARSE_INVAL);
    r_assert_cmpptr    (e, ==, dot + 1);
  }
  setlocale (LC_ALL, "C");
}
RTEST_END;

RTEST (rstr, dup, RTEST_FAST)
{
  rchar * tmp;
  static rchar foobar_no_0[] = { 'f', 'o', 'o', 'b', 'a', 'r' };
  static rchar foobar_0_yes[] = { 'f', 'o', 'o', 'b', 'a', 'r', 0, 'y', 'e', 's' };

  /* strdup */
  r_assert_cmpptr (r_strdup (NULL), ==, NULL);
  r_assert_cmpptr ((tmp = r_strdup (foobar)), !=, NULL);
  r_assert_cmpptr (tmp, !=, foobar);
  r_assert_cmpstr (tmp, ==, foobar);
  r_free (tmp);

  /* strndup */
  r_assert_cmpptr (r_strndup (NULL, 0), ==, NULL);
  r_assert_cmpptr (r_strndup (NULL, 6), ==, NULL);
  r_assert_cmpptr ((tmp = r_strndup (foobar, 9)), !=, NULL);
  r_assert_cmpptr (tmp, !=, foobar);
  r_assert_cmpstr (tmp, ==, foobar);
  r_free (tmp);
  r_assert_cmpptr ((tmp = r_strndup (foobar, 3)), !=, NULL);
  r_assert_cmpptr (tmp, !=, foobar);
  r_assert_cmpstr (tmp, ==, foo);
  r_free (tmp);
  r_assert_cmpptr ((tmp = r_strndup (foobar_no_0, sizeof (foobar_no_0))), !=, NULL);
  r_assert_cmpstr (tmp, ==, foobar);
  r_free (tmp);
  r_assert_cmpptr ((tmp = r_strndup (foobar_0_yes, sizeof (foobar_0_yes))), !=, NULL);
  r_assert_cmpstr (tmp, ==, foobar);
  r_free (tmp);

  /* strdup_size */
  r_assert_cmpptr (r_strdup_size (NULL, -1), ==, NULL);
  r_assert_cmpstr ((tmp = r_strdup_size (foobar, 0)), ==, ""); r_free (tmp);
  r_assert_cmpstr ((tmp = r_strdup_size (foobar, 3)), ==, foo); r_free (tmp);
  r_assert_cmpstr ((tmp = r_strdup_size (foobar, -1)), ==, foobar); r_free (tmp);
}
RTEST_END;

RTEST (rstr, dup_wstrip, RTEST_FAST)
{
  rchar * tmp;

  r_assert_cmpptr (r_strdup_wstrip (NULL), ==, NULL);
  r_assert_cmpptr ((tmp = r_strdup_wstrip (foobar)), !=, NULL);
  r_assert_cmpptr (tmp, !=, foobar);
  r_assert_cmpstr (tmp, ==, foobar);
  r_free (tmp);

  r_assert_cmpptr ((tmp = r_strdup_wstrip (foobar_padding)), !=, NULL);
  r_assert_cmpstr (tmp, ==, foobar);
  r_free (tmp);
  r_assert_cmpptr ((tmp = r_strdup_wstrip ("  foobar  ")), !=, NULL);
  r_assert_cmpstr (tmp, ==, foobar);
  r_free (tmp);
}
RTEST_END;

RTEST (rstr, dup_strip, RTEST_FAST)
{
  rchar * tmp;

  r_assert_cmpptr (r_strdup_strip (NULL, NULL), ==, NULL);
  r_assert_cmpptr (r_strdup_strip (NULL, foo), ==, NULL);
  r_assert_cmpptr ((tmp = r_strdup_strip (foobar, "xy")), !=, NULL);
  r_assert_cmpptr (tmp, !=, foobar);
  r_assert_cmpstr (tmp, ==, foobar);
  r_free (tmp);

  r_assert_cmpptr ((tmp = r_strdup_strip (foobar_padding, "\t \r\n")), !=, NULL);
  r_assert_cmpstr (tmp, ==, foobar);
  r_free (tmp);
  r_assert_cmpptr ((tmp = r_strdup_strip ("x foobar x", "x ")), !=, NULL);
  r_assert_cmpstr (tmp, ==, foobar);
  r_free (tmp);

  /* Nothing is left, and what comes after the string isn't looked at. */
  r_assert_cmpptr ((tmp = r_strdup_strip ("fff", "f")), !=, NULL);
  r_assert_cmpstr (tmp, ==, "");
  r_free (tmp);
  r_assert_cmpstr (r_str_lstrip ("ff\0foo", "f"), ==, "");
}
RTEST_END;

RTEST (rstr, wstrip, RTEST_FAST)
{
  rchar tmp[24], * ret;

  /* str_lwstrip */
  r_assert_cmpptr (r_str_lwstrip (NULL), ==, NULL);
  r_assert_cmpptr (r_str_lwstrip (foobar_padding), ==, foobar_padding + 4);
  r_assert_cmpstr (r_str_lwstrip (foobar_padding), ==, "foobar\r \t\n");

  /* str_twstrip */
  r_assert_cmpptr (r_str_twstrip (NULL), ==, NULL);
  r_strcpy (tmp, foobar_padding);
  r_assert_cmpptr (r_str_twstrip (tmp), ==, tmp);
  r_assert_cmpstr (tmp, !=, foobar_padding);
  r_assert_cmpstr (tmp, ==, "\t\n \rfoobar");

  /* str_wstrip */
  r_assert_cmpptr (r_str_wstrip (NULL), ==, NULL);
  r_strcpy (tmp, foobar_padding);
  r_assert_cmpptr ((ret = r_str_wstrip (tmp)), ==, tmp + 4);
  r_assert_cmpstr (ret, !=, foobar_padding);
  r_assert_cmpstr (ret, ==, foobar);
}
RTEST_END;

RTEST (rstr, strip, RTEST_FAST)
{
  rchar tmp[24], * ret;

  /* str_lstrip */
  r_assert_cmpptr (r_str_lstrip (NULL, NULL), ==, NULL);
  r_assert_cmpptr (r_str_lstrip (NULL, foo), ==, NULL);
  r_assert_cmpptr (r_str_lstrip (foobar, "fo"), ==, foobar + 3);
  r_assert_cmpstr (r_str_lstrip (foobar, "fo"), ==, bar);

  /* str_tstrip */
  r_assert_cmpptr (r_str_tstrip (NULL, NULL), ==, NULL);
  r_assert_cmpptr (r_str_tstrip (NULL, foo), ==, NULL);
  r_strcpy (tmp, foobar);
  r_assert_cmpptr (r_str_tstrip (tmp, "rba"), ==, tmp);
  r_assert_cmpstr (tmp, ==, foo);

  /* str_strip */
  r_assert_cmpptr (r_str_strip (NULL, NULL), ==, NULL);
  r_assert_cmpptr (r_str_strip (NULL, foo), ==, NULL);
  r_strcpy (tmp, foobar);
  r_assert_cmpptr ((ret = r_str_strip (tmp, "fra")), ==, tmp + 1);
  r_assert_cmpstr (ret, ==, "oob");
}
RTEST_END;

RTEST (rstr, asprintf, RTEST_FAST)
{
  rchar * str = NULL;

  r_assert_cmpint (r_asprintf (&str, "%s: %u", foobar, 42), ==, 10);
  r_assert_cmpptr (str, !=, NULL);
  r_assert_cmpstr (str, ==, "foobar: 42");
  r_free (str);
  r_assert_cmpint (r_asprintf (NULL, "%s: %u", foobar, 42), ==, 0);
  r_assert_cmpint (r_asprintf (&str, NULL), ==, 0);
  r_assert_cmpptr (str, ==, NULL);
  /*r_assert_cmpint (r_asprintf (&str, ""), ==, 0); * Compiler complains */
  /*r_assert_cmpptr (str, !=, NULL);*/
  /*r_assert_cmpstr (str, ==, "");*/
  /*r_free (str);*/
}
RTEST_END;

static RMemVTable r_test_str_mem;
static int r_test_str_blocks;
static rboolean r_test_str_oom;

static rpointer
r_test_str_malloc (rsize size)
{
  if (r_test_str_oom)
    return NULL;
  r_test_str_blocks++;
  return r_test_str_mem.malloc (size);
}

static void
r_test_str_free (rpointer ptr)
{
  r_test_str_blocks -= ptr != NULL;
  r_test_str_mem.free (ptr);
}

/* The result is released with r_free, so it has to come from the same allocator. */
RTEST (rstr, asprintf_vtable, RTEST_FAST)
{
  RMemVTable vtable;
  rchar * a = NULL, * b, * c, * d;
  int blocks, left, len, oom;

  r_mem_get_vtable (&r_test_str_mem);
  vtable = r_test_str_mem;
  vtable.malloc = r_test_str_malloc;
  vtable.free = r_test_str_free;
  r_test_str_blocks = 0;
  r_test_str_oom = FALSE;

  r_mem_set_vtable (&vtable);
  len = r_asprintf (&a, "%s: %u", "foobar", 42);
  b = r_strprintf ("%s", "");
  blocks = r_test_str_blocks;
  r_free (a);
  r_free (b);
  left = r_test_str_blocks;
  c = (rchar *) &vtable;    /* anything but NULL */
  r_test_str_oom = TRUE;
  oom = r_asprintf (&c, "%s: %u", "foobar", 42);
  d = r_strprintf ("%s: %u", "foobar", 42);
  r_test_str_oom = FALSE;
  r_mem_set_vtable (&r_test_str_mem);

  r_assert_cmpint (len, ==, 10);
  r_assert_cmpint (blocks, ==, 2);
  r_assert_cmpint (left, ==, 0);
  r_assert_cmpint (oom, <, 0);
  r_assert_cmpptr (c, ==, NULL);
  r_assert_cmpptr (d, ==, NULL);
}
RTEST_END;

RTEST (rstr, printf, RTEST_FAST)
{
  rchar * str = NULL;

  r_assert_cmpptr ((str = r_strprintf ("%s: %u", foobar, 42)), !=, NULL);
  r_assert_cmpstr (str, ==, "foobar: 42");
  r_free (str);
  r_assert_cmpptr (r_strprintf (NULL), ==, NULL);
  /*r_assert_cmpptr ((str = r_strprintf ("")), !=, NULL); * compiler complains */
  /*r_assert_cmpstr (str, ==, "");*/
  /*r_free (str);*/
}
RTEST_END;

RTEST (rstr_list, new, RTEST_FAST)
{
  RSList * lst;

  r_assert_cmpptr ((lst = r_str_list_new (foo, bar, NULL)), !=, NULL);
  r_assert_cmpuint (r_slist_len (lst), ==, 2);
  r_assert_cmpstr (lst->data, ==, foo);
  r_assert_cmpstr (lst->next->data, ==, bar);
  r_slist_destroy_full (lst, r_free);
}
RTEST_END;

RTEST (rstrv, basic, RTEST_FAST)
{
  rchar ** strv;

  r_assert_cmpptr (r_strv_new (NULL), ==, NULL);
  r_assert_cmpptr ((strv = r_strv_new (foobar, NULL)), !=, NULL);
  r_assert_cmpuint (r_strv_len (strv), ==, 1);
  r_assert_cmpstr (strv[0], ==, foobar);
  r_assert_cmpptr (strv[1], ==, NULL);
  r_strv_free (strv);
}
RTEST_END;

RTEST (rstrv, copy, RTEST_FAST)
{
  rchar ** strv, ** copy;
  r_assert_cmpptr ((strv = r_strv_new (foo, bar, foobar, NULL)), !=, NULL);
  r_assert_cmpuint (r_strv_len (strv), ==, 3);
  r_assert_cmpptr ((copy = r_strv_copy (strv)), !=, NULL);
  r_strv_free (strv);
  r_assert_cmpuint (r_strv_len (copy), ==, 3);

  r_assert_cmpstr (copy[0], ==, foo);
  r_assert_cmpstr (copy[1], ==, bar);
  r_assert_cmpstr (copy[2], ==, foobar);
  r_assert_cmpptr (copy[3], ==, NULL);
  r_strv_free (copy);
}
RTEST_END;

RTEST (rstrv, join, RTEST_FAST)
{
  rchar ** strv;
  rchar * join;

  r_assert_cmpptr ((strv = r_strv_new (foobar, NULL)), !=, NULL);
  r_assert_cmpstr ((join = r_strv_join (strv, "")), ==, foobar); r_free (join);
  r_strv_free (strv);
  r_assert_cmpptr ((strv = r_strv_new (foo, bar, NULL)), !=, NULL);
  r_assert_cmpstr ((join = r_strv_join (strv, "")), ==, foobar); r_free (join);
  r_assert_cmpstr ((join = r_strv_join (strv, "-")), ==, "foo-bar"); r_free (join);
  r_strv_free (strv);
}
RTEST_END;

static void
charwise_add (rpointer data, rpointer user)
{
  rchar * str, * add = user;
  for (str = data; *str != 0; str++)
    *str += *add;
}

RTEST (rstrv, foreach, RTEST_FAST)
{
  rchar ** strv;
  rchar add = 2;

  r_assert_cmpptr ((strv = r_strv_new (foo, bar, NULL)), !=, NULL);
  r_assert ( r_strv_contains (strv, foo));
  r_assert ( r_strv_contains (strv, bar));
  r_assert (!r_strv_contains (strv, "hqq"));
  r_assert (!r_strv_contains (strv, "dct"));
  r_strv_foreach (strv, charwise_add, &add);
  r_assert (!r_strv_contains (strv, foo));
  r_assert (!r_strv_contains (strv, bar));
  r_assert ( r_strv_contains (strv, "hqq"));
  r_assert ( r_strv_contains (strv, "dct"));
  r_strv_free (strv);
}
RTEST_END;

RTEST (rstrv, contains, RTEST_FAST)
{
  rchar ** strv;

  r_assert_cmpptr ((strv = r_strv_new (foo, bar, NULL)), !=, NULL);
  r_assert ( r_strv_contains (strv, foo));
  r_assert (!r_strv_contains (strv, foobar));
  r_assert (!r_strv_contains (strv, NULL));
  r_assert ( r_strv_contains (strv, bar));
  r_strv_free (strv);
}
RTEST_END;

RTEST (rstr, join, RTEST_FAST)
{
  rchar * join;

  r_assert_cmpptr (r_strjoin (NULL, foo, bar, NULL), ==, NULL);

  r_assert_cmpstr ((join = r_strjoin ("", foo, bar, NULL)), ==, foobar); r_free (join);
  r_assert_cmpstr ((join = r_strjoin ("", foobar, NULL)), ==, foobar); r_free (join);
  r_assert_cmpstr ((join = r_strjoin ("-", foo, bar, NULL)), ==, "foo-bar"); r_free (join);
}
RTEST_END;

RTEST (rstr, njoin, RTEST_FAST)
{
  rchar join[24];

  r_assert_cmpstr (r_strnjoin (NULL, 0, NULL, NULL), ==, NULL);
  r_assert_cmpstr (r_strnjoin (join, 24, NULL, NULL), ==, NULL);
  r_assert_cmpptr (r_strnjoin (join, 24, NULL, foo, bar, NULL), ==, NULL);
  r_assert_cmpptr (r_strnjoin (join, 4, "", foo, bar, NULL), ==, NULL);

  r_assert_cmpstr (r_strnjoin (join, 24, "", foo, bar, NULL), ==, foobar);
  r_assert_cmpstr (r_strnjoin (join, 24, "", foobar, NULL), ==, foobar);
  r_assert_cmpstr (r_strnjoin (join, 24, "-", foo, bar, NULL), ==, "foo-bar");
}
RTEST_END;

RTEST (rstr, split, RTEST_FAST)
{
  const rchar str[] = "foo bar bar foo foobar";
  rchar ** strv;

  r_assert_cmpptr ((strv = r_strsplit (str, " ", 42)), !=, NULL);
  r_assert_cmpuint (r_strv_len (strv), ==, 5);
  r_assert_cmpstr (strv[0], ==, foo);
  r_assert_cmpstr (strv[2], ==, bar);
  r_assert_cmpstr (strv[4], ==, foobar);
  r_strv_free (strv);
  r_assert_cmpptr ((strv = r_strsplit (str, " ", 4)), !=, NULL);
  r_assert_cmpuint (r_strv_len (strv), ==, 4);
  r_assert_cmpstr (strv[0], ==, foo);
  r_assert_cmpstr (strv[1], ==, bar);
  r_assert_cmpstr (strv[2], ==, bar);
  r_assert_cmpstr (strv[3], ==, "foo foobar");
  r_strv_free (strv);
  r_assert_cmpptr ((strv = r_strsplit (str, " ", 0)), !=, NULL);
  r_assert_cmpuint (r_strv_len (strv), ==, 5);
  r_assert_cmpstr (strv[4], ==, foobar);
  r_strv_free (strv);

  r_assert_cmpptr (r_strsplit (NULL, " ", 42), ==, NULL);
  r_assert_cmpptr (r_strsplit (foobar, "", 42), ==, NULL);
  r_assert_cmpptr (r_strsplit (foobar, NULL, 42), ==, NULL);
  r_assert_cmpptr (r_strsplit (foobar, "", 0), ==, NULL);
}
RTEST_END;

static RMemVTable r_test_str_mem;
static ruint r_test_str_oom_left;   /* allocations until one fails */
static ruint r_test_str_oom_failed;
static int r_test_str_oom_live;

static rpointer
r_test_str_oom_malloc (rsize size)
{
  rpointer ret;

  if (r_test_str_oom_left-- == 0) {
    r_test_str_oom_failed++;
    return NULL;
  }

  if ((ret = r_test_str_mem.malloc (size)) != NULL)
    r_test_str_oom_live++;
  return ret;
}

static void
r_test_str_oom_free (rpointer ptr)
{
  if (ptr != NULL)
    r_test_str_oom_live--;
  r_test_str_mem.free (ptr);
}

static rboolean
r_test_str_oom_str (rchar * str)
{
  rboolean ret = str != NULL;

  r_free (str);
  return ret;
}

static rboolean
r_test_str_oom_strv (rchar ** strv)
{
  rboolean ret = strv != NULL;

  r_strv_free (strv);
  return ret;
}

static rboolean
r_test_str_oom_list (RSList * lst)
{
  rboolean ret = lst != NULL;

  r_slist_destroy_full (lst, r_free);
  return ret;
}

static rchar * r_test_str_oom_vec[] = { (rchar *)"foo", (rchar *)"bar", (rchar *)"foobar", NULL };

static rboolean r_test_str_oom_dup (void)    { return r_test_str_oom_str (r_strdup (foobar)); }
static rboolean r_test_str_oom_ndup (void)   { return r_test_str_oom_str (r_strndup (foobar, 3)); }
static rboolean r_test_str_oom_size (void)   { return r_test_str_oom_str (r_strdup_size (foobar, 3)); }
static rboolean r_test_str_oom_wstrip (void) { return r_test_str_oom_str (r_strdup_wstrip (foobar_padding)); }
static rboolean r_test_str_oom_strip (void)  { return r_test_str_oom_str (r_strdup_strip (foobar, "fr")); }
static rboolean r_test_str_oom_join (void)   { return r_test_str_oom_str (r_strjoin (",", foo, bar, NULL)); }
static rboolean r_test_str_oom_joinv (void)  { return r_test_str_oom_str (r_strv_join (r_test_str_oom_vec, ",")); }
static rboolean r_test_str_oom_split (void)  { return r_test_str_oom_strv (r_strsplit ("a,b,c", ",", 42)); }
static rboolean r_test_str_oom_new (void)    { return r_test_str_oom_strv (r_strv_new (foo, bar, foobar, NULL)); }
static rboolean r_test_str_oom_copy (void)   { return r_test_str_oom_strv (r_strv_copy (r_test_str_oom_vec)); }
static rboolean r_test_str_oom_lst (void)    { return r_test_str_oom_list (r_str_list_new (foo, bar, foobar, NULL)); }

static rboolean (* const r_test_str_oom_funcs[]) (void) = {
  r_test_str_oom_dup, r_test_str_oom_ndup, r_test_str_oom_size, r_test_str_oom_wstrip,
  r_test_str_oom_strip, r_test_str_oom_join, r_test_str_oom_joinv, r_test_str_oom_split,
  r_test_str_oom_new, r_test_str_oom_copy, r_test_str_oom_lst,
};

/* Each allocation fails in turn: all or nothing is returned, and nothing leaks. */
RTEST_LOOP (rstr, out_of_memory, RTEST_FAST, 0, R_N_ELEMENTS (r_test_str_oom_funcs))
{
  RMemVTable hook;
  ruint n = 0, failed;
  int live;
  rboolean ok;

  r_mem_get_vtable (&r_test_str_mem);
  hook = r_test_str_mem;
  hook.malloc = r_test_str_oom_malloc;
  hook.free = r_test_str_oom_free;

  do {
    r_test_str_oom_left = n++;
    r_test_str_oom_failed = 0;
    r_test_str_oom_live = 0;

    r_mem_set_vtable (&hook);
    ok = r_test_str_oom_funcs[__i] ();
    r_mem_set_vtable (&r_test_str_mem);

    failed = r_test_str_oom_failed;
    live = r_test_str_oom_live;
    r_assert_cmpint (ok, ==, failed == 0);
    r_assert_cmpint (live, ==, 0);
  } while (failed > 0);

  r_assert_cmpuint (n, >, 1);
}
RTEST_END;

RTEST (rstr, mem_dump, RTEST_FAST)
{
  const ruint8 data[] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9 };
  const rsize size = R_N_ELEMENTS (data);
  const ruint8 str[] = "abcdefgh";
  rchar * tmp;

  r_assert_cmpptr (r_str_mem_dump_dup (NULL, 0, 0), ==, NULL);
  r_assert_cmpptr (r_str_mem_dump_dup (data, 0, 0), ==, NULL);
  r_assert_cmpptr (r_str_mem_dump_dup (data, size, 0), ==, NULL);
  r_assert_cmpptr (r_str_mem_dump_dup (data, 0, size), ==, NULL);

  r_assert_cmpptr ((tmp = r_str_mem_dump_dup (data, size, size)), !=, NULL);
  r_assert_cmpstr (r_strstr (tmp, ": ") + 2, ==,
      "00 01 02 03 04 05 06 07 08 09  \"........ ..\"");
  r_free (tmp);

  r_assert_cmpptr ((tmp = r_str_mem_dump_dup (str, 4, 4)), !=, NULL);
  r_assert_cmpstr (r_strstr (tmp, ": ") + 2, ==, "61 62 63 64  \"abcd\"");
  r_free (tmp);

  r_assert_cmpptr ((tmp = r_str_mem_dump_dup (str, 6, 16)), !=, NULL);
  r_assert_cmpstr (r_strstr (tmp, ": ") + 2, ==,
      "61 62 63 64 65 66                               "
      " \"abcdef           \"");
  r_free (tmp);

  {
    rchar * r = r_strprintf (
#if RLIB_SIZEOF_VOID_P == 8
        "%16p: 00 01 02 03 04  \".....\"\n%16p: 05 06 07 08 09  \".....\"",
#else
        "%8p: 00 01 02 03 04  \".....\"\n%8p: 05 06 07 08 09  \".....\"",
#endif
        data, data + 5);
    r_assert_cmpptr ((tmp = r_str_mem_dump_dup (data, size, 5)), !=, NULL);
    r_assert_cmpstr (tmp, ==, r);
    r_free (r);
    r_free (tmp);
  }
}
RTEST_END;

RTEST (rstr, mem_hex, RTEST_FAST)
{
  const ruint8 data[] = { 250, 1, 2, 3, 4, 5, 6, 7, 8, 9 };
  rchar * tmp;

  r_assert_cmpptr (r_str_mem_hex (NULL, 0), ==, NULL);
  r_assert_cmpptr (r_str_mem_hex (data, 0), ==, NULL);
  r_assert_cmpstr ((tmp = r_str_mem_hex (data, 6)), ==, "fa0102030405");
  r_free (tmp);
}
RTEST_END;

RTEST (rstr, mem_hex_full, RTEST_FAST)
{
  const ruint8 data[] = { 250, 1, 2, 3, 4, 5, 6, 7, 8, 9 };
  rchar * tmp;

  r_assert_cmpptr (r_str_mem_hex_full (NULL, 0, ":", 2), ==, NULL);
  r_assert_cmpptr (r_str_mem_hex_full (data, 0, ":", 2), ==, NULL);
  r_assert_cmpstr ((tmp = r_str_mem_hex_full (data, 6, "", 2)), ==, "fa0102030405");
  r_free (tmp);

  r_assert_cmpstr ((tmp = r_str_mem_hex_full (data, 6, ":", 1)), ==, "fa:01:02:03:04:05");
  r_free (tmp);
  r_assert_cmpstr ((tmp = r_str_mem_hex_full (data, 9, ", ", 4)), ==, "fa010203, 04050607, 08");
  r_free (tmp);
}
RTEST_END;

RTEST (rstr, hex_mem, RTEST_FAST)
{
  ruint8 * bin;
  rsize size;
  ruint8 data[8];
  ruint8 expected[8] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77 };
  ruint8 expected_wierd[] = { 0x01, 0x12, 0x23, 0x34, 0x45 };

  r_assert_cmpuint (r_str_hex_to_binary (NULL, NULL, 0), ==, 0);
  r_assert_cmpuint (r_str_hex_to_binary ("00112233", data, 0), ==, 0);
  r_assert_cmpuint (r_str_hex_to_binary ("00112233", data, sizeof (data)), ==, 4);
  r_assert_cmpmem (data, ==, expected, 4);

  r_assert_cmpptr (r_str_hex_mem (NULL, NULL), ==, NULL);
  r_assert_cmpptr ((bin = r_str_hex_mem ("00112233", NULL)), !=, NULL);
  r_assert_cmpmem (bin, ==, expected, 4);
  r_free (bin);
  r_assert_cmpptr ((bin = r_str_hex_mem ("0011223344556677", &size)), !=, NULL);
  r_assert_cmpuint (size, ==, 8);
  r_assert_cmpmem (bin, ==, expected, size);
  r_free (bin);

  /* Error cases */
  r_assert_cmpptr (r_str_hex_mem ("0x0x00", NULL), ==, NULL);
  r_assert_cmpptr (r_str_hex_mem ("0x012", NULL), ==, NULL);
  r_assert_cmpptr (r_str_hex_mem ("012", NULL), ==, NULL);

  r_assert_cmpptr ((bin = r_str_hex_mem ("  0x0112233445 56677", &size)), !=, NULL);
  r_assert_cmpuint (size, ==, 5);
  r_assert_cmpmem (bin, ==, expected_wierd, size);
  r_free (bin);

  /* hex input longer than destination size must not write past the buffer. */
  {
    ruint8 small = 0;
    r_assert_cmpuint (r_str_hex_to_binary ("abcd", &small, 1), ==, 0);
  }
}
RTEST_END;

RTEST (rstr, ascii_isspace, RTEST_FAST)
{
  static const rchar space[] = " \t\n\v\f\r";
  ruint i;

  for (i = 0; i < 256; i++)
    r_assert_cmpint (r_ascii_isspace ((rchar)i), ==, i != 0 && r_strchr (space, (int)i) != NULL);
}
RTEST_END;

RTEST (rstr, ascii_xdigit_value, RTEST_FAST)
{
  rchar i;
  r_assert_cmpint (r_ascii_digit_value (0), ==, -1);
  r_assert_cmpint (r_ascii_digit_value (0xff), ==, -1);
  r_assert_cmpint (r_ascii_xdigit_value (0xff), ==, -1);

  for (i = 0; i < 10; i++)
    r_assert_cmpint (r_ascii_digit_value ('0' + i), ==, i);
  for (i = 0; i < 6; i++) {
    r_assert_cmpint (r_ascii_digit_value ('a' + i), ==, -1);
    r_assert_cmpint (r_ascii_digit_value ('A' + i), ==, -1);
  }

  for (i = 0; i < 10; i++)
    r_assert_cmpint (r_ascii_xdigit_value ('0' + i), ==, i);
  for (i = 0; i < 6; i++) {
    r_assert_cmpint (r_ascii_xdigit_value ('a' + i), ==, 10 + i);
    r_assert_cmpint (r_ascii_xdigit_value ('A' + i), ==, 10 + i);
  }
  r_assert_cmpint (r_ascii_xdigit_value ('g'), ==, -1);
  r_assert_cmpint (r_ascii_xdigit_value ('G'), ==, -1);
}
RTEST_END;

RTEST (rstr, ascii_upper_lower, RTEST_FAST)
{
  rchar foo[] = "* 12this 453 is foobar?";

  r_assert_cmpint (r_ascii_upper (';'), ==, ';');
  r_assert_cmpint (r_ascii_upper ('a'), ==, 'A');
  r_assert_cmpint (r_ascii_upper ('A'), ==, 'A');
  r_assert_cmpint (r_ascii_upper ('x'), ==, 'X');
  r_assert_cmpint (r_ascii_upper ('X'), ==, 'X');

  r_assert_cmpint (r_ascii_lower (';'), ==, ';');
  r_assert_cmpint (r_ascii_lower ('a'), ==, 'a');
  r_assert_cmpint (r_ascii_lower ('A'), ==, 'a');
  r_assert_cmpint (r_ascii_lower ('x'), ==, 'x');
  r_assert_cmpint (r_ascii_lower ('X'), ==, 'x');

  r_assert_cmpstr (r_ascii_make_upper (foo, -1), ==, "* 12THIS 453 IS FOOBAR?");
  r_assert_cmpstr (foo, ==, "* 12THIS 453 IS FOOBAR?");
  r_assert_cmpstr (r_ascii_make_lower (foo, -1), ==, "* 12this 453 is foobar?");
  r_assert_cmpstr (foo, ==, "* 12this 453 is foobar?");

  r_assert_cmpstr (r_ascii_make_upper (foo, 7), ==, "* 12THIs 453 is foobar?");
}
RTEST_END;

RTEST (rstr, match_simple_pattern, RTEST_FAST)
{
  const rchar foo[] = "this is my foobar string?";

  r_assert (!r_str_match_simple_pattern (NULL, 0, NULL));
  r_assert (!r_str_match_simple_pattern (foo, 0, NULL));
  r_assert (!r_str_match_simple_pattern (foo, -1, NULL));

  r_assert (!r_str_match_simple_pattern (foo, -1, "foo"));
  r_assert (r_str_match_simple_pattern (foo, -1, "*"));
  r_assert (r_str_match_simple_pattern (foo, -1, "*\\?"));
  r_assert (r_str_match_simple_pattern (foo, -1, "*foobar*"));
  r_assert (r_str_match_simple_pattern (foo, -1, "this*??*foobar*?"));
  r_assert (!r_str_match_simple_pattern (foo, -1, "?this*"));
  r_assert (r_str_match_simple_pattern (foo, -1, "this*foobar*"));
  r_assert (!r_str_match_simple_pattern (foo, -1, "this*foobar"));
  r_assert (r_str_match_simple_pattern (foo, -1, "this*\\f\\oobar*"));
}
RTEST_END;

RTEST (rstr, match_pattern, RTEST_FAST)
{
  RStrMatchResult * res;
  const rchar foo[] = "this is my foobar string?";

  r_assert_cmpuint (r_str_match_pattern (NULL, 0, NULL, NULL), ==, R_STR_MATCH_RESULT_INVAL);
  r_assert_cmpuint (r_str_match_pattern (foo, 0, NULL, NULL), ==, R_STR_MATCH_RESULT_INVAL);
  r_assert_cmpuint (r_str_match_pattern (foo, -1, NULL, NULL), ==, R_STR_MATCH_RESULT_INVAL);
  r_assert_cmpuint (r_str_match_pattern (foo, -1, "*", NULL), ==, R_STR_MATCH_RESULT_INVAL);

  r_assert_cmpuint (r_str_match_pattern (foo, -1, "foobar", &res), ==, R_STR_MATCH_RESULT_NO_MATCH);

  r_assert_cmpuint (r_str_match_pattern (foo, -1, "*", &res), ==, R_STR_MATCH_RESULT_OK);
  r_assert_cmpuint (res->tokens, ==, 1);
  r_assert_cmpuint (res->token[0].chunk.size, ==, r_strlen (foo));
  r_assert_cmpptr (res->token[0].chunk.str, ==, &foo[0]);
  r_free (res);

  r_assert_cmpuint (r_str_match_pattern (foo, -1, "this?is*foobar*\\?", &res), ==, R_STR_MATCH_RESULT_OK);
  r_assert_cmpuint (res->tokens, ==, 7);
  r_assert_cmpuint (res->token[0].chunk.size, ==, 4);
  r_assert_cmpuint (res->token[1].chunk.size, ==, 1);
  r_assert_cmpuint (res->token[2].chunk.size, ==, 2);
  r_assert_cmpuint (res->token[3].chunk.size, ==, 4);
  r_assert_cmpuint (res->token[4].chunk.size, ==, 6);
  r_assert_cmpuint (res->token[5].chunk.size, ==, 7);
  r_assert_cmpuint (res->token[6].chunk.size, ==, 1);
  r_assert_cmpptr (res->token[0].chunk.str, ==, &foo[0]);
  r_assert_cmpptr (res->token[1].chunk.str, ==, &foo[4]);
  r_assert_cmpptr (res->token[2].chunk.str, ==, &foo[5]);
  r_assert_cmpptr (res->token[3].chunk.str, ==, &foo[7]);
  r_assert_cmpptr (res->token[4].chunk.str, ==, &foo[11]);
  r_assert_cmpptr (res->token[5].chunk.str, ==, &foo[17]);
  r_assert_cmpptr (res->token[6].chunk.str, ==, &foo[24]);
  r_free (res);
}
RTEST_END;

RTEST (rstr, match_http_request_line, RTEST_FAST)
{
  RStrMatchResult * res;

  r_assert_cmpint (r_str_match_pattern (
        R_STR_WITH_SIZE_ARGS ("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n"),
        "* * *\n*", &res), ==, R_STR_MATCH_RESULT_OK);
  r_assert_cmpuint (res->tokens, ==, 7);
  r_assert_cmpuint (res->token[0].chunk.size, ==, 3);
  r_assert_cmpmem (res->token[0].chunk.str, ==, "GET", 3);
  r_assert_cmpuint (res->token[2].chunk.size, ==, 1);
  r_assert_cmpmem (res->token[2].chunk.str, ==, "/", 1);
  r_assert_cmpuint (res->token[4].chunk.size, ==, 9);
  r_assert_cmpmem (res->token[4].chunk.str, ==, "HTTP/1.1\r", 1);
  r_assert_cmpuint (res->token[6].chunk.size, >, 4);
  r_assert_cmpmem (res->token[6].chunk.str, ==, "Host", 4);

  r_free (res);
}
RTEST_END;

RTEST (rstr, chunk_cmp, RTEST_FAST)
{
  RStrChunk a = { R_STR_WITH_SIZE_ARGS ("foobar") };

  r_assert_cmpint (r_str_chunk_cmp (&a, NULL, 0), !=, 0);
  r_assert_cmpint (r_str_chunk_cmp (&a, "bar", 0), !=, 0);
  r_assert_cmpint (r_str_chunk_cmp (&a, "foobar", -1), ==, 0);
  r_assert_cmpint (r_str_chunk_cmp (&a, "foobar", 3), !=, 0);
  r_assert_cmpint (r_str_chunk_cmp (&a, "foo", -1), !=, 0);
}
RTEST_END;

RTEST (rstr, chunk_casecmp, RTEST_FAST)
{
  RStrChunk a = { R_STR_WITH_SIZE_ARGS ("foobar") };

  r_assert_cmpint (r_str_chunk_casecmp (&a, NULL, 0), !=, 0);
  r_assert_cmpint (r_str_chunk_casecmp (&a, "bar", 0), !=, 0);
  r_assert_cmpint (r_str_chunk_casecmp (&a, "foobar", -1), ==, 0);
  r_assert_cmpint (r_str_chunk_casecmp (&a, "foobar", 3), !=, 0);
  r_assert_cmpint (r_str_chunk_casecmp (&a, "foo", -1), !=, 0);

  r_assert_cmpint (r_str_chunk_casecmp (&a, "FOOBAR", -1), ==, 0);
  r_assert_cmpint (r_str_chunk_casecmp (&a, "fOoBAR", -1), ==, 0);
  r_assert_cmpint (r_str_chunk_casecmp (&a, "FoOBaR", -1), ==, 0);
}
RTEST_END;

RTEST (rstr, chunk_has_prefix, RTEST_FAST)
{
  RStrChunk a = { R_STR_WITH_SIZE_ARGS ("foobar") };

  r_assert (!r_str_chunk_has_prefix (&a, NULL, 0));
  r_assert (!r_str_chunk_has_prefix (&a, "bar", -1));
  r_assert (!r_str_chunk_has_prefix (&a, "bar", 2));
  r_assert ( r_str_chunk_has_prefix (&a, "bar", 0));
  r_assert ( r_str_chunk_has_prefix (&a, "foobar", -1));
  r_assert ( r_str_chunk_has_prefix (&a, "foobar", 3));
  r_assert ( r_str_chunk_has_prefix (&a, "foo", -1));
}
RTEST_END;

RTEST (rstr, chunk_next_line, RTEST_FAST)
{
  RStrChunk a = { R_STR_WITH_SIZE_ARGS ("foo\r\nbar\nfoobar\r\n") };
  RStrChunk b = R_STR_CHUNK_INIT;

  r_assert_cmpint (r_str_chunk_next_line (NULL, NULL), ==, R_STR_PARSE_INVAL);
  r_assert_cmpint (r_str_chunk_next_line (&a, NULL), ==, R_STR_PARSE_INVAL);
  r_assert_cmpint (r_str_chunk_next_line (NULL, &b), ==, R_STR_PARSE_INVAL);
  r_assert_cmpint (r_str_chunk_next_line (&b, &b), ==, R_STR_PARSE_INVAL);

  r_assert_cmpint (r_str_chunk_next_line (&a, &b), ==, R_STR_PARSE_OK);
  r_assert_cmpptr (b.str, ==, a.str); r_assert_cmpuint (b.size, ==, 3);
  r_assert_cmpint (r_str_chunk_next_line (&a, &b), ==, R_STR_PARSE_OK);
  r_assert_cmpptr (b.str, ==, a.str + 5); r_assert_cmpuint (b.size, ==, 3);
  r_assert_cmpint (r_str_chunk_next_line (&a, &b), ==, R_STR_PARSE_OK);
  r_assert_cmpptr (b.str, ==, a.str + 9); r_assert_cmpuint (b.size, ==, 6);
  r_assert_cmpint (r_str_chunk_next_line (&a, &b), ==, R_STR_PARSE_RANGE);
}
RTEST_END;

RTEST (rstr, chunk_split, RTEST_FAST)
{
  static const RStrChunk orig = { R_STR_WITH_SIZE_ARGS ("foo-bar - foobar") };
  RStrChunk a;
  RStrChunk r[4];

  r_memcpy (&a, &orig, sizeof (RStrChunk));
  r_assert_cmpuint (r_str_chunk_split (NULL, NULL, &r[0], NULL), ==, 0);
  r_assert_cmpuint (r_str_chunk_split (&a, NULL, &r[0], NULL), ==, 0);
  r_assert_cmpuint (r_str_chunk_split (&a, NULL, &r[0], NULL), ==, 0);
  r_assert_cmpuint (r_str_chunk_split (&a, "-", NULL), ==, 0);

  r_assert_cmpuint (r_str_chunk_split (&a, "-", &r[0], NULL), ==, 1);
  r_assert_cmpptr (r[0].str, ==, orig.str);
  r_assert_cmpuint (r[0].size, ==, 3);
  r_assert_cmpptr (a.str, ==, orig.str + 4);
  r_assert_cmpuint (a.size, ==, 12);

  r_memcpy (&a, &orig, sizeof (RStrChunk));
  r_assert_cmpuint (r_str_chunk_split (&a, "-",
        &r[0], &r[1], &r[2], &r[3], NULL), ==, 3);
  r_assert_cmpuint (a.size, ==, 0);
  r_assert_cmpptr (r[0].str, ==, orig.str);
  r_assert_cmpuint (r[0].size, ==, 3);
  r_assert_cmpptr (r[1].str, ==, orig.str + 4);
  r_assert_cmpuint (r[1].size, ==, 4);
  r_assert_cmpptr (r[2].str, ==, orig.str + 9);
  r_assert_cmpuint (r[2].size, ==, 7);

  /* A delimiter longer than one character is left out as a whole. */
  r_memcpy (&a, &orig, sizeof (RStrChunk));
  r_assert_cmpuint (r_str_chunk_split (&a, " - ", &r[0], &r[1], &r[2], NULL), ==, 2);
  r_assert_cmpuint (a.size, ==, 0);
  r_assert_cmpstrn (r[0].str, ==, "foo-bar", 7);
  r_assert_cmpuint (r[0].size, ==, 7);
  r_assert_cmpstrn (r[1].str, ==, "foobar", 6);
  r_assert_cmpuint (r[1].size, ==, 6);
}
RTEST_END;

RTEST (rstr, chunk_wstrip, RTEST_FAST)
{
  RStrChunk a = { R_STR_WITH_SIZE_ARGS ("test") };
  RStrChunk b = { R_STR_WITH_SIZE_ARGS ("\r\ntest \t") };
  RStrChunk c = { R_STR_WITH_SIZE_ARGS (" test ") };
  RStrChunk d = { R_STR_WITH_SIZE_ARGS ("test \0\r") };
  RStrChunk e = { R_STR_WITH_SIZE_ARGS ("\r\n\t  \0 \r") };

  r_str_chunk_wstrip (&a);
  r_str_chunk_wstrip (&b);
  r_str_chunk_wstrip (&c);
  r_str_chunk_wstrip (&d);
  r_str_chunk_wstrip (&e);

  r_assert_cmpuint (a.size, ==, 4);
  r_assert_cmpuint (b.size, ==, 4);
  r_assert_cmpuint (c.size, ==, 4);
  r_assert_cmpuint (d.size, ==, 4);
  r_assert_cmpuint (e.size, ==, 0);
  r_assert_cmpmem ("test", ==, a.str, a.size);
  r_assert_cmpmem ("test", ==, b.str, b.size);
  r_assert_cmpmem ("test", ==, c.str, c.size);
  r_assert_cmpmem ("test", ==, d.str, d.size);
}
RTEST_END;

RTEST (rstr, kv_parse, RTEST_FAST)
{
  RStrKV kv = R_STR_KV_INIT;

  r_assert_cmpint (r_str_kv_parse (NULL, "foo:bar", -1, ":", NULL), ==, R_STR_PARSE_INVAL);
  r_assert_cmpint (r_str_kv_parse (&kv, NULL, -1, ":", NULL), ==, R_STR_PARSE_INVAL);
  r_assert_cmpint (r_str_kv_parse (&kv, "foo:bar", -1, ":", NULL), ==, R_STR_PARSE_OK);
  r_assert_cmpint (r_str_kv_parse (&kv, "foo:bar", 5, ":", NULL), ==, R_STR_PARSE_OK);
  r_assert_cmpint (r_str_kv_parse (&kv, "foo: bar", -1, "=", NULL), ==, R_STR_PARSE_RANGE);
  r_assert_cmpint (r_str_kv_parse (&kv, R_STR_WITH_SIZE_ARGS ("foo\0: bar"), ":", NULL), ==, R_STR_PARSE_OK);
}
RTEST_END;

RTEST (rstr, kv_parse_whitespace, RTEST_FAST)
{
  static const struct {
    const rchar * str;
    rsize size;
    const rchar * key, * val;
  } cases[] = {
    { "  foo: bar", 10, "foo", "bar" },
    { "foo:  ",      6, "foo", "" },
    { "  : bar",     7, "",    "bar" },
    { "  :  ",       5, "",    "" },
    /* What follows the size isn't the value's, whitespace or not. */
    { "foo:  bar",   6, "foo", "" },
    { "foo:  bar",   5, "foo", "" },
    { "foo:",        4, "foo", "" },
  };
  RStrKV kv = R_STR_KV_INIT;
  const rchar * end;
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    r_assert_cmpint (r_str_kv_parse (&kv, cases[i].str, cases[i].size, ":", &end), ==, R_STR_PARSE_OK);
    r_assert_cmpptr (end, ==, cases[i].str + cases[i].size);
    r_assert_cmpuint (kv.key.size, ==, r_strlen (cases[i].key));
    r_assert_cmpmem (kv.key.str, ==, cases[i].key, kv.key.size);
    r_assert_cmpuint (kv.val.size, ==, r_strlen (cases[i].val));
    r_assert_cmpmem (kv.val.str, ==, cases[i].val, kv.val.size);

    r_assert_cmpint (r_str_kv_parse_multiple (&kv, cases[i].str, cases[i].size,
          R_STR_WITH_SIZE_ARGS (":"), R_STR_WITH_SIZE_ARGS (";"), &end), ==, R_STR_PARSE_OK);
    r_assert_cmpptr (end, ==, cases[i].str + cases[i].size);
    r_assert_cmpuint (kv.key.size, ==, r_strlen (cases[i].key));
    r_assert_cmpmem (kv.key.str, ==, cases[i].key, kv.key.size);
    r_assert_cmpuint (kv.val.size, ==, r_strlen (cases[i].val));
    r_assert_cmpmem (kv.val.str, ==, cases[i].val, kv.val.size);
  }
}
RTEST_END;

RTEST (rstr, kv_parse_multiple, RTEST_FAST)
{
  RStrKV kv = R_STR_KV_INIT;
  const rchar * str = "raddr 8.16.8.16 rport 65427 generation 0", * next = str;

  r_assert_cmpint (r_str_kv_parse_multiple (&kv, next, -1, R_STR_WITH_SIZE_ARGS (" "),
        R_STR_WITH_SIZE_ARGS (" "), &next), ==, R_STR_PARSE_OK);
  r_assert_cmpstrn ("raddr", ==, kv.key.str, kv.key.size);
  r_assert_cmpstrn ("8.16.8.16", ==, kv.val.str, kv.val.size);
  r_assert_cmpint (r_str_kv_parse_multiple (&kv, next, -1, R_STR_WITH_SIZE_ARGS (" "),
        R_STR_WITH_SIZE_ARGS (" "), &next), ==, R_STR_PARSE_OK);
  r_assert_cmpstrn ("rport", ==, kv.key.str, kv.key.size);
  r_assert_cmpstrn ("65427", ==, kv.val.str, kv.val.size);
  r_assert_cmpint (r_str_kv_parse_multiple (&kv, next, -1, R_STR_WITH_SIZE_ARGS (" "),
        R_STR_WITH_SIZE_ARGS (" "), &next), ==, R_STR_PARSE_OK);
  r_assert_cmpstrn ("generation", ==, kv.key.str, kv.key.size);
  r_assert_cmpstrn ("0", ==, kv.val.str, kv.val.size);
  r_assert_cmpint (r_str_kv_parse_multiple (&kv, next, -1, R_STR_WITH_SIZE_ARGS (" "),
        R_STR_WITH_SIZE_ARGS (" "), &next), ==, R_STR_PARSE_RANGE);

  /* The two delimiters needn't be of the same length. */
  next = "a:=1;b:=2";
  r_assert_cmpint (r_str_kv_parse_multiple (&kv, next, -1, R_STR_WITH_SIZE_ARGS (":="),
        R_STR_WITH_SIZE_ARGS (";"), &next), ==, R_STR_PARSE_OK);
  r_assert_cmpstrn ("a", ==, kv.key.str, kv.key.size);
  r_assert_cmpuint (kv.val.size, ==, 1);
  r_assert_cmpstrn ("1", ==, kv.val.str, kv.val.size);
  r_assert_cmpint (r_str_kv_parse_multiple (&kv, next, -1, R_STR_WITH_SIZE_ARGS (":="),
        R_STR_WITH_SIZE_ARGS (";"), &next), ==, R_STR_PARSE_OK);
  r_assert_cmpstrn ("b", ==, kv.key.str, kv.key.size);
  r_assert_cmpuint (kv.val.size, ==, 1);
  r_assert_cmpstrn ("2", ==, kv.val.str, kv.val.size);
}
RTEST_END;

RTEST (rstr, kv_dup, RTEST_FAST)
{
  RStrKV kv = R_STR_KV_INIT;
  rchar * tmp;

  r_assert_cmpint (r_str_kv_parse (&kv, "foo= bar", -1, "=", NULL), ==, R_STR_PARSE_OK);

  r_assert_cmpstr ((tmp = r_str_kv_dup_key (&kv)), ==, "foo"); r_free (tmp);
  r_assert_cmpstr ((tmp = r_str_kv_dup_value (&kv)), ==, "bar"); r_free (tmp);
}
RTEST_END;

RTEST (rstr, kv_is_key, RTEST_FAST)
{
  RStrKV kv = R_STR_KV_INIT;

  r_assert_cmpint (r_str_kv_parse (&kv, "foo= bar", -1, "=", NULL), ==, R_STR_PARSE_OK);

  r_assert (!r_str_kv_is_key (&kv, "bar", -1));
  r_assert (r_str_kv_is_key (&kv, "foo", -1));
  r_assert (!r_str_kv_is_key (&kv, "foo", 1));
  r_assert (!r_str_kv_is_key (&kv, "foo", 4));
}
RTEST_END;

RTEST (rstr, kv_is_value, RTEST_FAST)
{
  RStrKV kv = R_STR_KV_INIT;

  r_assert_cmpint (r_str_kv_parse (&kv, "foo= bar", -1, "=", NULL), ==, R_STR_PARSE_OK);

  r_assert (!r_str_kv_is_value (&kv, "foo", -1));
  r_assert (r_str_kv_is_value (&kv, "bar", -1));
  r_assert (!r_str_kv_is_value (&kv, "bar", 1));
  r_assert (!r_str_kv_is_value (&kv, "bar", 4));
}
RTEST_END;


RTEST (rstr, str_sizeof_macro, RTEST_FAST)
{
  /* R_STR_SIZEOF expands to "sizeof (str) - 1".  Without outer
   * parentheses, surrounding operators with higher precedence than '-'
   * (e.g. a cast) bind tighter and silently break the result.  The
   * macro must yield the correct constant in every context. */
  rsize n;

  /* Plain use. */
  r_assert_cmpuint (R_STR_SIZEOF ("hello"), ==, 5);

  /* Inside a cast: the macro must NOT expand to "(int)sizeof(str) - 1". */
  n = (rsize) (int) R_STR_SIZEOF ("hello");
  r_assert_cmpuint (n, ==, 5);

  /* In an arithmetic context that exercises operator precedence. */
  r_assert_cmpuint (10 - R_STR_SIZEOF ("xxx"), ==, 7);
  r_assert_cmpint ((int) 10 - (int) R_STR_SIZEOF ("xxx"), ==, 7);
}
RTEST_END;

static void r_test_vprintf_fmt (const rchar * expect, const rchar * fmt, ...) R_ATTR_PRINTF (2, 3);

static void
r_test_vprintf_fmt (const rchar * expect, const rchar * fmt, ...)
{
  rchar buf[64];
  rchar * str;
  va_list ap;

  va_start (ap, fmt);
  r_assert_cmpint (r_vsprintf (buf, fmt, ap), ==, (int) r_strlen (expect));
  va_end (ap);
  r_assert_cmpstr (buf, ==, expect);

  va_start (ap, fmt);
  r_assert_cmpint (r_vsnprintf (buf, sizeof (buf), fmt, ap), ==, (int) r_strlen (expect));
  va_end (ap);
  r_assert_cmpstr (buf, ==, expect);

  va_start (ap, fmt);
  r_assert_cmpptr ((str = r_strvprintf (fmt, ap)), !=, NULL);
  va_end (ap);
  r_assert_cmpstr (str, ==, expect);
  r_free (str);
}

/* The literal format at each call site is what -Wformat checks, so a
 * toolchain that rejects one of the R*_FMT conversions fails to build. */
#define R_TEST_PRINTF_FMT(expect, fmt, val) R_STMT_START {                    \
  rchar buf[64];                                                              \
  rchar * str;                                                                \
  r_assert_cmpint (r_sprintf (buf, "%" fmt, val), ==, (int) r_strlen (expect));\
  r_assert_cmpstr (buf, ==, expect);                                          \
  r_assert_cmpint (r_snprintf (buf, sizeof (buf), "%" fmt, val),              \
      ==, (int) r_strlen (expect));                                           \
  r_assert_cmpstr (buf, ==, expect);                                          \
  r_assert_cmpptr ((str = r_strprintf ("%" fmt, val)), !=, NULL);             \
  r_assert_cmpstr (str, ==, expect);                                          \
  r_free (str);                                                               \
  r_test_vprintf_fmt (expect, "%" fmt, val);                                  \
} R_STMT_END

RTEST (rstr, printf_fmt_macros, RTEST_FAST)
{
  R_TEST_PRINTF_FMT ("-128", RINT8_FMT, RINT8_MIN);
  R_TEST_PRINTF_FMT ("127", RINT8_FMT, RINT8_MAX);
  R_TEST_PRINTF_FMT ("255", RUINT8_FMT, RUINT8_MAX);
  R_TEST_PRINTF_FMT ("-32768", RINT16_FMT, RINT16_MIN);
  R_TEST_PRINTF_FMT ("32767", RINT16_FMT, RINT16_MAX);
  R_TEST_PRINTF_FMT ("65535", RUINT16_FMT, RUINT16_MAX);
  R_TEST_PRINTF_FMT ("-2147483648", RINT32_FMT, RINT32_MIN);
  R_TEST_PRINTF_FMT ("2147483647", RINT32_FMT, RINT32_MAX);
  R_TEST_PRINTF_FMT ("4294967295", RUINT32_FMT, RUINT32_MAX);
  R_TEST_PRINTF_FMT ("-9223372036854775808", RINT64_FMT, RINT64_MIN);
  R_TEST_PRINTF_FMT ("9223372036854775807", RINT64_FMT, RINT64_MAX);
  R_TEST_PRINTF_FMT ("18446744073709551615", RUINT64_FMT, RUINT64_MAX);
  R_TEST_PRINTF_FMT ("-9223372036854775808", RINTMAX_FMT, RINTMAX_MIN);
  R_TEST_PRINTF_FMT ("18446744073709551615", RUINTMAX_FMT, RUINTMAX_MAX);
  R_TEST_PRINTF_FMT ("9223372036854775807", ROFFSET_FMT, ROFFSET_MAX);

  R_TEST_PRINTF_FMT ("-42", RSSIZE_FMT, (rssize) -42);
  R_TEST_PRINTF_FMT ("-42", RINTPTR_FMT, (rintptr) -42);
  R_TEST_PRINTF_FMT ("42", RUINTPTR_FMT, (ruintptr) 42);
  if (sizeof (rsize) == 8) {
    R_TEST_PRINTF_FMT ("18446744073709551615", RSIZE_FMT, RSIZE_MAX);
    R_TEST_PRINTF_FMT ("-9223372036854775808", RSSIZE_FMT, RSSIZE_MIN);
  } else {
    R_TEST_PRINTF_FMT ("4294967295", RSIZE_FMT, RSIZE_MAX);
    R_TEST_PRINTF_FMT ("-2147483648", RSSIZE_FMT, RSSIZE_MIN);
  }
}
RTEST_END;
