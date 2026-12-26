#include <rlib/rlib.h>

static const ruint32 asn1[] = { 1, 2, 840, 113549, 1, 1, 1 };

RTEST (rasn1oid, to_dot, RTEST_FAST)
{
  rchar * dot;

  r_assert_cmpptr (r_asn1_oid_to_dot (NULL, 0), ==, NULL);
  r_assert_cmpptr (r_asn1_oid_to_dot (asn1, 0), ==, NULL);

  r_assert_cmpstr ((dot = r_asn1_oid_to_dot (asn1, R_N_ELEMENTS (asn1))), ==,
      "1.2.840.113549.1.1.1");
  r_free (dot);
}
RTEST_END;

RTEST (rasn1oid, to_dot_max_components, RTEST_FAST)
{
  /* Each ruint32 can render to 10 decimal digits + '.' separator (11 chars).
   * A bounded-too-small destination would overflow when every component is
   * near UINT32_MAX. */
  static const ruint32 big[] = {
    4294967295u, 4294967294u, 4294967293u, 4294967292u, 4294967291u
  };
  rchar * dot;

  r_assert_cmpstr ((dot = r_asn1_oid_to_dot (big, R_N_ELEMENTS (big))), ==,
      "4294967295.4294967294.4294967293.4294967292.4294967291");
  r_free (dot);
}
RTEST_END;

RTEST (rasn1oid, from_dot, RTEST_FAST)
{
  ruint32 * res;
  rsize len;

  r_assert_cmpptr (r_asn1_oid_from_dot (NULL, 0, NULL), ==, NULL);
  r_assert_cmpptr (r_asn1_oid_from_dot ("1.2.840", 0, NULL), ==, NULL);
  r_assert_cmpptr (r_asn1_oid_from_dot ("1.2.840", 1, NULL), ==, NULL);
  r_assert_cmpptr (r_asn1_oid_from_dot ("1.2.840", 4, NULL), ==, NULL);

  r_assert_cmpptr ((res = r_asn1_oid_from_dot ("1.2.840.113549.1.1.1", -1, &len)),
      !=, NULL);
  r_assert_cmpuint (len, ==, R_N_ELEMENTS (asn1));
  r_assert_cmpmem (asn1, ==, res, sizeof (asn1));

  r_free (res);
}
RTEST_END;

RTEST (rasn1oid, is_dot, RTEST_FAST)
{
  r_assert (!r_asn1_oid_is_dot (NULL, 0, NULL, 0));
  r_assert (!r_asn1_oid_is_dot (asn1, 0, NULL, 0));
  r_assert (!r_asn1_oid_is_dot (asn1, R_N_ELEMENTS (asn1), NULL, 0));
  r_assert (!r_asn1_oid_is_dot (asn1, R_N_ELEMENTS (asn1), "1.2.840", -1));
  r_assert (!r_asn1_oid_is_dot (asn1, R_N_ELEMENTS (asn1), "1.2.840.113549.1.1.1", 0));
  r_assert ( r_asn1_oid_is_dot (asn1, R_N_ELEMENTS (asn1), "1.2.840.113549.1.1.1", -1));
  r_assert ( r_asn1_oid_is_dot (asn1, R_N_ELEMENTS (asn1), "1.2.840.113549.1.1.1=a", 20));
  r_assert (!r_asn1_oid_is_dot (asn1, R_N_ELEMENTS (asn1), "1.2.840.113549.1.1.1", 18));
  r_assert (!r_asn1_oid_is_dot (asn1, R_N_ELEMENTS (asn1), "1.2.840.113549.1.1.11", -1));
}
RTEST_END;

RTEST (rasn1oid, has_dot_prefix, RTEST_FAST)
{
  r_assert (!r_asn1_oid_has_dot_prefix (NULL, 0, NULL, 0));
  r_assert (!r_asn1_oid_has_dot_prefix (asn1, 0, NULL, 0));
  r_assert (!r_asn1_oid_has_dot_prefix (asn1, R_N_ELEMENTS (asn1), NULL, 0));
  r_assert ( r_asn1_oid_has_dot_prefix (asn1, R_N_ELEMENTS (asn1), "1.2.840", -1));
  r_assert (!r_asn1_oid_has_dot_prefix (asn1, R_N_ELEMENTS (asn1), "1.1.840", -1));
  r_assert ( r_asn1_oid_has_dot_prefix (asn1, R_N_ELEMENTS (asn1), "1.2.840=a", 7));
  r_assert ( r_asn1_oid_has_dot_prefix (asn1, R_N_ELEMENTS (asn1), "1.2.840.113549.1.1.1", -1));
  r_assert (!r_asn1_oid_has_dot_prefix (asn1, R_N_ELEMENTS (asn1), "1.2.84", -1));
  r_assert (!r_asn1_oid_has_dot_prefix (asn1, R_N_ELEMENTS (asn1), "1.2.840.113549.1.1.1.1", -1));
}
RTEST_END;

RTEST (rasn1oid, from_dot_single_arc, RTEST_FAST)
{
  /* A valid OID has at least two arcs. "123" is a single arc and
   * must be rejected. */
  r_assert_cmpptr (r_asn1_oid_from_dot ("123", -1, NULL), ==, NULL);
  r_assert_cmpptr (r_asn1_oid_from_dot ("12345", -1, NULL), ==, NULL);
}
RTEST_END;

/* @len is 0 for what isn't an OID, though it has numbers in it. */
static const struct { const rchar * dot; rsize len; ruint32 oid[4]; } r_test_oid_dots[] = {
  { "0.0", 2, { 0, 0 } },
  { "0.39", 2, { 0, 39 } },
  { "1.0", 2, { 1, 0 } },
  { "1.39", 2, { 1, 39 } },
  { "2.40", 2, { 2, 40 } },
  { "2.999.0.10", 4, { 2, 999, 0, 10 } },
  { "2.4294967295", 2, { 2, RUINT32_MAX } },
  { "1.2.4294967295", 3, { 1, 2, RUINT32_MAX } },
  { "1.2.4294967296", 0, { 0 } },
  { "4294967298.2", 0, { 0 } },
  { "", 0, { 0 } },
  { "1", 0, { 0 } },
  { "1.", 0, { 0 } },
  { ".", 0, { 0 } },
  { "0.40", 0, { 0 } },
  { "1.40", 0, { 0 } },
  { "1.99", 0, { 0 } },
  { "1.99.1", 0, { 0 } },
  { "3.5", 0, { 0 } },
  { "1.02", 0, { 0 } },
  { "1.00", 0, { 0 } },
  { "01.2", 0, { 0 } },
  { "1.2.03", 0, { 0 } },
  { "1.2.", 0, { 0 } },
  { ".1.2", 0, { 0 } },
  { "1..2", 0, { 0 } },
  { " 1.2", 0, { 0 } },
  { "1.2 ", 0, { 0 } },
  { "1 .2", 0, { 0 } },
  { "1. 2", 0, { 0 } },
  { "+1.2", 0, { 0 } },
  { "1.-2", 0, { 0 } },
  { "1.0x2", 0, { 0 } },
  { "1.2a", 0, { 0 } },
};

RTEST_LOOP (rasn1oid, from_dot_is_oid, RTEST_FAST, 0, R_N_ELEMENTS (r_test_oid_dots))
{
  const rsize expected = r_test_oid_dots[__i].len;
  rsize len = 0;
  ruint32 * res;

  res = r_asn1_oid_from_dot (r_test_oid_dots[__i].dot, -1, &len);
  r_assert_cmpuint (len, ==, expected);
  r_assert_cmpint (res != NULL, ==, expected > 0);
  if (res != NULL)
    r_assert_cmpmem (res, ==, r_test_oid_dots[__i].oid, expected * sizeof (ruint32));
  r_free (res);
}
RTEST_END;

RTEST (rasn1oid, from_dot_non_null_terminated, RTEST_FAST)
{
  /* Heap-allocated buffer with NO NUL terminator:
   * r_asn1_oid_from_dot must not read past oidsize. */
  static const rchar src[] = "1.2.840";
  rchar * buf = r_memdup (src, r_strlen (src));   /* no trailing NUL */
  rsize len;
  ruint32 * res;

  r_assert_cmpptr ((res = r_asn1_oid_from_dot (buf, r_strlen (src), &len)),
      !=, NULL);
  r_assert_cmpuint (len, ==, 3);
  r_free (res);
  r_free (buf);
}
RTEST_END;

