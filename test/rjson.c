#include <rlib/rlib.h>
#include <locale.h>

static const rchar json_wikipedia[] =
  "{\n"
  "  \"id\": 1,\n"
  "  \"name\": \"Foo\",\n"
  "  \"price\": 123,\n"
  "  \"tags\": [\n"
  "    \"Bar\",\n"
  "    \"Eek\"\n"
  "  ],\n"
  "  \"stock\": {\n"
  "    \"warehouse\": 300,\n"
  "    \"retail\": 20\n"
  "  }\n"
  "}";

RTEST (rjson, array_of_strings, RTEST_FAST)
{
  static const rchar json_array_of_strings[] =
    " [\n"
    "   \"foo\",\n"
    "   \"bar\"\n"
    "] ";
  RJsonResult res;
  RJsonValue * v, * tmp;

  r_assert_cmpptr ((v = r_json_parse (R_STR_WITH_SIZE_ARGS (json_array_of_strings), &res)), !=, NULL);
  r_assert_cmpint (v->type, ==, R_JSON_TYPE_ARRAY);
  r_assert_cmpuint (r_json_value_get_array_size (v), ==, 2);
  r_assert_cmpptr ((tmp = r_json_value_get_array_value (v, 0)), !=, NULL);
  r_assert_cmpint (tmp->type, ==, R_JSON_TYPE_STRING);
  r_assert_cmpstr (r_json_value_get_string (tmp), ==, "foo");
  r_json_value_unref (tmp);
  r_assert_cmpptr ((tmp = r_json_value_get_array_value (v, 1)), !=, NULL);
  r_assert_cmpint (tmp->type, ==, R_JSON_TYPE_STRING);
  r_assert_cmpstr (r_json_value_get_string (tmp), ==, "bar");
  r_json_value_unref (tmp);
  r_assert_cmpptr (r_json_value_get_array_value (v, 2), ==, NULL);
  r_json_value_unref (v);
}
RTEST_END;

RTEST (rjson, object, RTEST_FAST)
{
  static const rchar json_object_with_numbers[] =
    " {\n"
    "   \"foo\": 0.2,\n"
    "   \"bar\": 42,\n"
    "   \"bah\": null\n"
    "} ";
  RJsonResult res;
  RJsonValue * v, * tmp;

  r_assert_cmpptr ((v = r_json_parse (R_STR_WITH_SIZE_ARGS (json_object_with_numbers), &res)), !=, NULL);
  r_assert_cmpint (v->type, ==, R_JSON_TYPE_OBJECT);
  r_assert_cmpuint (r_json_value_get_object_field_count (v), ==, 3);

  r_assert_cmpstr (r_json_value_get_object_field_name (v, 0), ==, "foo");
  r_assert_cmpptr ((tmp = r_json_value_get_object_field_value (v, 0)), !=, NULL);
  r_assert_cmpint (tmp->type, ==, R_JSON_TYPE_NUMBER);
  r_assert_cmpdouble (r_json_value_get_number_double (tmp), ==, 0.2);
  r_json_value_unref (tmp);

  r_assert_cmpstr (r_json_value_get_object_field_name (v, 1), ==, "bar");
  r_assert_cmpptr ((tmp = r_json_value_get_object_field_value (v, 1)), !=, NULL);
  r_assert_cmpint (tmp->type, ==, R_JSON_TYPE_NUMBER);
  r_assert_cmpdouble (r_json_value_get_number_double (tmp), ==, 42);
  r_json_value_unref (tmp);

  r_assert_cmpstr (r_json_value_get_object_field_name (v, 2), ==, "bah");
  r_assert_cmpptr ((tmp = r_json_value_get_object_field_value (v, 2)), !=, NULL);
  r_assert_cmpint (tmp->type, ==, R_JSON_TYPE_NULL);
  r_assert (r_json_value_is_null (tmp));
  r_json_value_unref (tmp);

  r_assert_cmpptr ((tmp = r_json_value_get_object_field (v, "bah")), !=, NULL);
  r_assert_cmpint (tmp->type, ==, R_JSON_TYPE_NULL);
  r_assert (r_json_value_is_null (tmp));
  r_json_value_unref (tmp);

  r_assert_cmpptr (r_json_value_get_object_field_name (v, 3), ==, NULL);
  r_assert_cmpptr (r_json_value_get_object_field_value (v, 3), ==, NULL);
  r_json_value_unref (v);
}
RTEST_END;

RTEST (rjson, object_array, RTEST_FAST)
{
  static const rchar json_object_including_arrays[] =
    " {\n"
    "   \"foo\": [],\n"
    "   \"bar\": 42\n"
    "} ";
  RJsonResult res;
  RJsonValue * v, * tmp;

  r_assert_cmpptr ((v = r_json_parse (R_STR_WITH_SIZE_ARGS (json_object_including_arrays), &res)), !=, NULL);
  r_assert_cmpint (v->type, ==, R_JSON_TYPE_OBJECT);
  r_assert_cmpuint (r_json_value_get_object_field_count (v), ==, 2);

  r_assert_cmpstr (r_json_value_get_object_field_name (v, 0), ==, "foo");
  r_assert_cmpptr ((tmp = r_json_value_get_object_field_value (v, 0)), !=, NULL);
  r_assert_cmpint (tmp->type, ==, R_JSON_TYPE_ARRAY);
  r_assert_cmpuint (r_json_value_get_array_size (tmp), ==, 0);
  r_json_value_unref (tmp);

  r_assert_cmpstr (r_json_value_get_object_field_name (v, 1), ==, "bar");
  r_assert_cmpptr ((tmp = r_json_value_get_object_field_value (v, 1)), !=, NULL);
  r_assert_cmpint (tmp->type, ==, R_JSON_TYPE_NUMBER);
  r_assert_cmpdouble (r_json_value_get_number_double (tmp), ==, 42);
  r_json_value_unref (tmp);

  r_assert_cmpptr (r_json_value_get_object_field_name (v, 2), ==, NULL);
  r_assert_cmpptr (r_json_value_get_object_field_value (v, 2), ==, NULL);
  r_json_value_unref (v);
}
RTEST_END;

RTEST (rjson, object_composite_wikipedia, RTEST_FAST)
{
  RJsonResult res;
  RJsonValue * v, * tmp;

  r_assert_cmpptr ((v = r_json_parse (R_STR_WITH_SIZE_ARGS (json_wikipedia), &res)), !=, NULL);
  r_assert_cmpint (v->type, ==, R_JSON_TYPE_OBJECT);
  r_assert_cmpuint (r_json_value_get_object_field_count (v), ==, 5);

  r_assert_cmpstr (r_json_value_get_object_field_name (v, 0), ==, "id");
  r_assert_cmpptr ((tmp = r_json_value_get_object_field_value (v, 0)), !=, NULL);
  r_assert_cmpint (tmp->type, ==, R_JSON_TYPE_NUMBER);
  r_assert_cmpdouble (r_json_value_get_number_double (tmp), ==, 1);
  r_json_value_unref (tmp);

  r_assert_cmpstr (r_json_value_get_object_field_name (v, 1), ==, "name");
  r_assert_cmpptr ((tmp = r_json_value_get_object_field_value (v, 1)), !=, NULL);
  r_assert_cmpint (tmp->type, ==, R_JSON_TYPE_STRING);
  r_assert_cmpstr (r_json_value_get_string (tmp), ==, "Foo");
  r_json_value_unref (tmp);

  r_assert_cmpstr (r_json_value_get_object_field_name (v, 2), ==, "price");
  r_assert_cmpptr ((tmp = r_json_value_get_object_field_value (v, 2)), !=, NULL);
  r_assert_cmpint (tmp->type, ==, R_JSON_TYPE_NUMBER);
  r_assert_cmpdouble (r_json_value_get_number_double (tmp), ==, 123);
  r_json_value_unref (tmp);

  r_assert_cmpstr (r_json_value_get_object_field_name (v, 3), ==, "tags");
  r_assert_cmpptr ((tmp = r_json_value_get_object_field_value (v, 3)), !=, NULL);
  r_assert_cmpint (tmp->type, ==, R_JSON_TYPE_ARRAY);
  r_assert_cmpdouble (r_json_value_get_array_size (tmp), ==, 2);
  r_json_value_unref (tmp);

  r_assert_cmpstr (r_json_value_get_object_field_name (v, 4), ==, "stock");
  r_assert_cmpptr ((tmp = r_json_value_get_object_field_value (v, 4)), !=, NULL);
  r_assert_cmpint (tmp->type, ==, R_JSON_TYPE_OBJECT);
  r_assert_cmpdouble (r_json_value_get_object_field_count (tmp), ==, 2);
  r_assert_cmpstr (r_json_value_get_object_field_name (tmp, 0), ==, "warehouse");
  r_assert_cmpstr (r_json_value_get_object_field_name (tmp, 1), ==, "retail");
  r_json_value_unref (tmp);

  r_json_value_unref (v);
}
RTEST_END;

RTEST (rjson, create_object, RTEST_FAST)
{
  RJsonValue * obj, * k, * v;

  r_assert_cmpint (r_json_object_add_field (NULL, NULL, NULL), ==, R_JSON_INVAL);

  r_assert_cmpptr ((obj = r_json_object_new ()), !=, NULL);
  r_assert_cmpptr ((k = r_json_string_new_static_unescaped ("foo")), !=, NULL);
  r_assert_cmpptr ((v = r_json_null_new ()), !=, NULL);
  r_assert_cmpuint (r_json_value_get_object_field_count (obj), ==, 0);

  r_assert_cmpint (r_json_object_add_field (obj, NULL, NULL), ==, R_JSON_INVAL);
  r_assert_cmpint (r_json_object_add_field (obj, k, NULL), ==, R_JSON_INVAL);
  r_assert_cmpint (r_json_object_add_field (obj, NULL, v), ==, R_JSON_INVAL);

  r_assert_cmpint (r_json_object_add_field (obj, k, v), ==, R_JSON_OK);
  r_assert_cmpuint (r_json_value_get_object_field_count (obj), ==, 1);
  r_json_value_unref (k);
  r_json_value_unref (v);

  r_json_value_unref (obj);
}
RTEST_END;

RTEST (rjson, create_array, RTEST_FAST)
{
  RJsonValue * array, * tmp;

  r_assert_cmpint (r_json_array_add_value (NULL, NULL), ==, R_JSON_INVAL);

  r_assert_cmpptr ((array = r_json_array_new ()), !=, NULL);
  r_assert_cmpuint (r_json_value_get_object_field_count (array), ==, 0);

  r_assert_cmpint (r_json_array_add_value (array, NULL), ==, R_JSON_INVAL);

  r_assert_cmpptr ((tmp = (RJsonValue *)r_json_null_new ()), !=, NULL);
  r_assert_cmpint (r_json_array_add_value (array, tmp), ==, R_JSON_OK);
  r_assert_cmpuint (r_json_value_get_array_size (array), ==, 1);
  r_json_value_unref (tmp);

  r_json_value_unref (array);
}
RTEST_END;

RTEST (rjson, value_to_buffer_array, RTEST_FAST)
{
  RJsonValue * array, * tmp;
  RBuffer * buf;
  RJsonResult res;

  r_assert_cmpptr (r_json_value_to_buffer (NULL, R_JSON_NOFLAGS, &res), ==, NULL);
  r_assert_cmpint (res, ==, R_JSON_INVAL);

  r_assert_cmpptr ((array = r_json_array_new ()), !=, NULL);

  r_assert_cmpptr ((buf = r_json_value_to_buffer (array, R_JSON_NOFLAGS, &res)), !=, NULL);
  r_assert_cmpbufsstr (buf, 0, -1, ==, "[]");
  r_buffer_unref (buf);

  r_assert_cmpptr ((tmp = r_json_string_new_static_unescaped ("foo")), !=, NULL);
  r_assert_cmpint (r_json_array_add_value (array, tmp), ==, R_JSON_OK);
  r_json_value_unref (tmp);
  r_assert_cmpptr ((tmp = r_json_string_new_static_unescaped ("bar")), !=, NULL);
  r_assert_cmpint (r_json_array_add_value (array, tmp), ==, R_JSON_OK);
  r_json_value_unref (tmp);
  r_assert_cmpuint (r_json_value_get_array_size (array), ==, 2);

  r_assert_cmpptr ((buf = r_json_value_to_buffer (array, R_JSON_COMPACT, &res)), !=, NULL);
  r_assert_cmpbufsstr (buf, 0, -1, ==, "[\"foo\",\"bar\"]");
  r_buffer_unref (buf);

  r_assert_cmpptr ((buf = r_json_value_to_buffer (array, R_JSON_NOFLAGS, &res)), !=, NULL);
  r_assert_cmpbufsstr (buf, 0, -1, ==, "[\n  \"foo\",\n  \"bar\"\n]");
  r_buffer_unref (buf);

  r_assert_cmpptr ((buf = r_json_value_to_buffer (array, R_JSON_USE_TABS, &res)), !=, NULL);
  r_assert_cmpbufsstr (buf, 0, -1, ==, "[\n\t\"foo\",\n\t\"bar\"\n]");
  r_buffer_unref (buf);

  r_json_value_unref (array);
}
RTEST_END;

RTEST (rjson, parse_then_value_to_buffer, RTEST_FAST)
{
  RJsonResult res;
  RJsonValue * v;
  RBuffer * buf;
  static const rchar json_wikipedia_compact[] =
    "{\"id\":1,\"name\":\"Foo\",\"price\":123,"
    "\"tags\":[\"Bar\",\"Eek\"],"
    "\"stock\":{\"warehouse\":300,\"retail\":20}"
    "}";

  r_assert_cmpptr ((v = r_json_parse (R_STR_WITH_SIZE_ARGS (json_wikipedia), &res)), !=, NULL);

  r_assert_cmpptr ((buf = r_json_value_to_buffer (v, R_JSON_NOFLAGS, &res)), !=, NULL);
  r_assert_cmpbufsstr (buf, 0, -1, ==, json_wikipedia);
  r_buffer_unref (buf);

  r_assert_cmpptr ((buf = r_json_value_to_buffer (v, R_JSON_COMPACT, &res)), !=, NULL);
  r_assert_cmpbufsstr (buf, 0, -1, ==, json_wikipedia_compact);
  r_buffer_unref (buf);

  r_json_value_unref (v);
}
RTEST_END;

RTEST (rjson, string_get_string_quoted, RTEST_FAST)
{
  RJsonValue * v;
  rchar * str;

  r_assert_cmpptr ((v = r_json_string_new ("foo", -1, NULL)), !=, NULL);
  r_assert_cmpstr ((str = r_json_value_get_string_quoted (v)), ==, "\"foo\"");
  r_free (str);
  r_json_value_unref (v);
}
RTEST_END;

RTEST (rjson, string_unescape, RTEST_FAST)
{
  static const rchar json_string[] = "\"foo\\\\foo\\b\\nbar\\t\"\n";
  static const rchar json_unicode[] = "\"\\u00a2\\u20ac\"";
  static const rchar json_unicode_ascii[] = "\"\\u002F\\u002f\"";
  static const rchar json_unicode_error[] = "\"\\u02F foo\"";
  static const rchar json_unicode_error_short[] = "\"\\u02F\"";
  RJsonValue * v;
  RJsonResult res;

  r_assert_cmpptr ((v = r_json_parse (R_STR_WITH_SIZE_ARGS (json_string), NULL)), !=, NULL);
  r_assert_cmpint (v->type, ==, R_JSON_TYPE_STRING);
  r_assert_cmpstr (r_json_value_get_string (v), ==, "foo\\foo\b\nbar\t");
  r_json_value_unref (v);

  r_assert_cmpptr (r_json_parse (R_STR_WITH_SIZE_ARGS (json_unicode_error), &res), ==, NULL);
  r_assert_cmpint (res, ==, R_JSON_FAILED_TO_UNESCAPE_STRING);

  r_assert_cmpptr (r_json_parse (R_STR_WITH_SIZE_ARGS (json_unicode_error_short), &res), ==, NULL);
  r_assert_cmpint (res, ==, R_JSON_FAILED_TO_UNESCAPE_STRING);

  r_assert_cmpptr ((v = r_json_parse (R_STR_WITH_SIZE_ARGS (json_unicode_ascii), NULL)), !=, NULL);
  r_assert_cmpint (v->type, ==, R_JSON_TYPE_STRING);
  r_assert_cmpstr (r_json_value_get_string (v), ==, "//");
  r_json_value_unref (v);

  r_assert_cmpptr ((v = r_json_parse (R_STR_WITH_SIZE_ARGS (json_unicode), NULL)), !=, NULL);
  r_assert_cmpint (v->type, ==, R_JSON_TYPE_STRING);
  r_assert_cmpstr (r_json_value_get_string (v), ==, "\xc2\xa2\xe2\x82\xac");
  r_json_value_unref (v);
}
RTEST_END;

RTEST (rjson, string_unescape_surrogate_pair, RTEST_FAST)
{
  static const struct {
    const rchar * json;
    const rchar * str;    /* NULL if it is to be refused */
  } cases[] = {
    { "\"\\ud83d\\ude00\"",             "\xf0\x9f\x98\x80" },
    { "\"a\\uD83D\\uDE00b\"",           "a\xf0\x9f\x98\x80" "b" },
    { "\"\\ud800\\udc00\\udbff\\udfff\"", "\xf0\x90\x80\x80\xf4\x8f\xbf\xbf" },
    { "\"\\ud7ff\\ue000\"",             "\xed\x9f\xbf\xee\x80\x80" },
    { "\"\\ud83d\"",                    NULL },
    { "\"\\ud83d-ude00\"",              NULL },
    { "\"\\ud83d\\nde00\"",             NULL },
    { "\"\\ud83d\\u0041\"",             NULL },
    { "\"\\ud83d\\ud83d\\ude00\"",      NULL },
    { "\"\\ud83d\\ude0\"",              NULL },
    { "\"\\ud83d\\u\"",                 NULL },
    { "\"\\ude00\"",                    NULL },
    { "\"\\ude00\\ud83d\"",             NULL },
  };
  RJsonResult res;
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    RJsonValue * v = r_json_parse (cases[i].json, r_strlen (cases[i].json), &res);

    if (cases[i].str != NULL) {
      r_assert_cmpptr (v, !=, NULL);
      r_assert_cmpstr (r_json_value_get_string (v), ==, cases[i].str);
      r_json_value_unref (v);
    } else {
      r_assert_cmpptr (v, ==, NULL);
      r_assert_cmpint (res, ==, R_JSON_FAILED_TO_UNESCAPE_STRING);
    }
  }

  /* The last digit is outside of the size given. */
  r_assert_cmpptr (r_json_string_new ("\\u0041", 5, &res), ==, NULL);
  r_assert_cmpint (res, ==, R_JSON_FAILED_TO_UNESCAPE_STRING);
  r_assert_cmpptr (r_json_string_new ("\\ud83d\\ude00", 11, &res), ==, NULL);
  r_assert_cmpint (res, ==, R_JSON_FAILED_TO_UNESCAPE_STRING);
}
RTEST_END;

RTEST (rjson, string_unescape_lone_backslash, RTEST_FAST)
{
  /* What follows the size given isn't part of the string, whatever it would make of it. */
  static const rchar * const strs[] = { "\\", "a\\", "a\\n", "a\\\\", "a\\u0041" };
  RJsonResult res;
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (strs); i++) {
    rssize size = strs[i][0] == 'a' ? 2 : 1;

    r_assert_cmpptr (r_json_string_new (strs[i], size, &res), ==, NULL);
    r_assert_cmpint (res, ==, R_JSON_FAILED_TO_UNESCAPE_STRING);
  }
}
RTEST_END;

RTEST (rjson, string_escape, RTEST_FAST)
{
  static const rchar json_string[] = "\"foo\\\\foo\\b\\nbar\\t\"\n";
  static const rchar json_unicode[] = "\"\\u00a2\\u20acfoo\"";
  RJsonValue * v;
  rchar * str;

  r_assert_cmpptr ((v = r_json_parse (R_STR_WITH_SIZE_ARGS (json_string), NULL)), !=, NULL);
  r_assert_cmpint (v->type, ==, R_JSON_TYPE_STRING);
  r_assert_cmpstr (r_json_value_get_string (v), ==, "foo\\foo\b\nbar\t");
  r_assert_cmpstr ((str = r_json_value_get_string_quoted (v)), ==, "\"foo\\\\foo\\b\\nbar\\t\"");
  r_free (str);
  r_json_value_unref (v);

  r_assert_cmpptr ((v = r_json_parse (R_STR_WITH_SIZE_ARGS (json_unicode), NULL)), !=, NULL);
  r_assert_cmpint (v->type, ==, R_JSON_TYPE_STRING);
  r_assert_cmpstr (r_json_value_get_string (v), ==, "\xc2\xa2\xe2\x82\xac""foo");
  r_assert_cmpstr ((str = r_json_value_get_string_quoted (v)), ==, json_unicode);
  r_free (str);
  r_json_value_unref (v);
}
RTEST_END;

static const rchar * const json_invalid_utf8[] = {
  "caf\xe9 au lait",       /* Latin-1 */
  "a\x80" "b",             /* continuation byte without a start */
  "a\xe2\x82",             /* cut short by the end of the string */
  "a\xe2\x82" "b",         /* cut short by another letter */
  "\xe2\x82\xac\xff",      /* after a valid letter */
  "\xc0\xaf",              /* overlong */
  "\xed\xa0\x80",          /* surrogate */
};

RTEST_LOOP (rjson, serialize_invalid_utf8, RTEST_FAST, 0, R_N_ELEMENTS (json_invalid_utf8))
{
  RJsonValue * s, * ok, * array, * object;
  RJsonResult res;

  r_assert_cmpptr ((s = r_json_string_new_static_unescaped (json_invalid_utf8[__i])), !=, NULL);
  r_assert_cmpptr ((ok = r_json_string_new_static_unescaped ("ok")), !=, NULL);

  r_assert_cmpptr (r_json_value_get_string_quoted (s), ==, NULL);
  r_assert_cmpptr (r_json_value_to_buffer (s, R_JSON_COMPACT, &res), ==, NULL);
  r_assert_cmpint (res, ==, R_JSON_FAILED_TO_UNESCAPE_STRING);

  /* What is written after it must not hide the failure. */
  r_assert_cmpptr ((array = r_json_array_new ()), !=, NULL);
  r_assert_cmpint (r_json_array_add_value (array, s), ==, R_JSON_OK);
  r_assert_cmpint (r_json_array_add_value (array, ok), ==, R_JSON_OK);
  r_assert_cmpptr (r_json_value_to_buffer (array, R_JSON_COMPACT, &res), ==, NULL);
  r_assert_cmpint (res, ==, R_JSON_FAILED_TO_UNESCAPE_STRING);
  r_json_value_unref (array);

  r_assert_cmpptr ((object = r_json_object_new ()), !=, NULL);
  r_assert_cmpint (r_json_object_add_field (object, s, ok), ==, R_JSON_OK);
  r_assert_cmpptr (r_json_value_to_buffer (object, R_JSON_COMPACT, &res), ==, NULL);
  r_assert_cmpint (res, ==, R_JSON_FAILED_TO_UNESCAPE_STRING);
  r_json_value_unref (object);

  r_json_value_unref (ok);
  r_json_value_unref (s);
}
RTEST_END;

RTEST (rjson, serialize_surrogate_pair, RTEST_FAST)
{
  RJsonValue * v;
  rchar * str;

  r_assert_cmpptr ((v = r_json_string_new_static_unescaped (
          "a\xc2\xa2\xf0\x9f\x98\x80\xe2\x82\xac" "b\xef\xbb\xbf" "c")), !=, NULL);
  r_assert_cmpstr ((str = r_json_value_get_string_quoted (v)), ==,
      "\"a\\u00a2\\ud83d\\ude00\\u20acb\\ufeffc\"");
  r_free (str);
  r_json_value_unref (v);
}
RTEST_END;

RTEST (rjson, serialize_long_non_ascii, RTEST_FAST)
{
  /* As UTF-16 with a unit for each byte this is more than the usual 8 MiB of stack. */
  const rsize letters = 3 * 512 * 1024;
  RJsonValue * v;
  rchar * src, * str;
  rsize i;

  r_assert_cmpptr ((src = r_malloc (letters * 3)), !=, NULL);
  for (i = 0; i < letters; i++)
    r_memcpy (src + i * 3, "\xe2\x82\xac", 3);
  r_assert_cmpptr ((v = r_json_string_new_unescaped (src, (rssize)(letters * 3))), !=, NULL);
  r_free (src);

  r_assert_cmpptr ((str = r_json_value_get_string_quoted (v)), !=, NULL);
  r_assert_cmpuint (r_strlen (str), ==, letters * 6 + 2);
  r_assert_cmpstr (str + letters * 6 - 5, ==, "\\u20ac\"");
  r_free (str);
  r_json_value_unref (v);
}
RTEST_END;

RTEST (rjson, string_with_nul, RTEST_FAST)
{
  static const rchar json[] = "{\"a\\u0000b\":\"\\u0000\",\"a\":\"x\\u0000y\",\"ab\":1}";
  RJsonValue * v, * f, * s;
  RBuffer * buf;
  RJsonResult res;

  r_assert_cmpptr ((v = r_json_parse (R_STR_WITH_SIZE_ARGS (json), &res)), !=, NULL);

  /* The field "a" isn't the first one, whose name goes on after a NUL. */
  r_assert_cmpptr ((f = r_json_value_get_object_field (v, "a")), !=, NULL);
  r_assert_cmpuint (r_json_value_get_string_size (f), ==, 3);
  r_assert_cmpmem (r_json_value_get_string (f), ==, "x\0y", 4);
  r_json_value_unref (f);
  r_assert_cmpptr ((f = r_json_value_get_object_field (v, "ab")), !=, NULL);
  r_assert_cmpint (r_json_value_get_number_int (f), ==, 1);
  r_json_value_unref (f);

  r_assert_cmpptr ((buf = r_json_value_to_buffer (v, R_JSON_COMPACT, &res)), !=, NULL);
  r_assert_cmpbufsstr (buf, 0, -1, ==, json);
  r_buffer_unref (buf);

  r_assert_cmpuint (r_json_value_get_string_size (v), ==, 0);
  r_assert_cmpuint (r_json_value_get_string_size (NULL), ==, 0);
  r_json_value_unref (v);

  r_assert_cmpptr ((s = r_json_string_new_unescaped ("a\0b", 3)), !=, NULL);
  r_assert_cmpuint (r_json_value_get_string_size (s), ==, 3);
  r_assert_cmpptr ((buf = r_json_value_to_buffer (s, R_JSON_COMPACT, &res)), !=, NULL);
  r_assert_cmpbufsstr (buf, 0, -1, ==, "\"a\\u0000b\"");
  r_buffer_unref (buf);
  r_json_value_unref (s);
}
RTEST_END;

RTEST (rjson, string_unescape_bom, RTEST_FAST)
{
  RJsonValue * v;

  /* U+FEFF and U+FFFE are no byte order marks inside of a string. */
  r_assert_cmpptr ((v = r_json_string_new ("\\ufeff\\ufffe", -1, NULL)), !=, NULL);
  r_assert_cmpstr (r_json_value_get_string (v), ==, "\xef\xbb\xbf\xef\xbf\xbe");
  r_json_value_unref (v);
}
RTEST_END;

RTEST (rjson, serialize_control_chars, RTEST_FAST)
{
  RJsonValue * v;
  rchar * str;

  /* Control chars below 0x20 that lack a short escape must come out as
   * \u00xx; emitting them raw would produce invalid JSON. */
  r_assert_cmpptr ((v = r_json_string_new_static_unescaped ("a\x01\x1f" "b")), !=, NULL);
  r_assert_cmpstr ((str = r_json_value_get_string_quoted (v)), ==, "\"a\\u0001\\u001fb\"");
  r_free (str);
  r_json_value_unref (v);
}
RTEST_END;

RTEST (rjson, serialize_large_integer, RTEST_FAST)
{
  RJsonValue * v;
  RBuffer * buf;
  RJsonResult res;

  /* Integral value past INT_MAX must not be truncated by an int cast. */
  r_assert_cmpptr ((v = r_json_parse (R_STR_WITH_SIZE_ARGS ("2147483648"), NULL)), !=, NULL);
  r_assert_cmpptr ((buf = r_json_value_to_buffer (v, R_JSON_COMPACT, &res)), !=, NULL);
  r_assert_cmpbufsstr (buf, 0, -1, ==, "2147483648");
  r_buffer_unref (buf);
  r_json_value_unref (v);
}
RTEST_END;

static const struct {
  rdouble v;
  const rchar * json;   /* NULL if the exponent isn't the same everywhere */
} r_test_json_numbers[] = {
  { 0.0, "0" }, { -0.0, "-0" }, { 0.1, "0.1" }, { -2.25, "-2.25" }, { 100.0, "100" }, { 1.0 / 3, "0.3333333333333333" },
  { 3.141592653589793, "3.141592653589793" }, { 0.1 + 0.2, "0.30000000000000004" },
  { 9007199254740991.0, "9007199254740991" }, { 123456789.125, "123456789.125" },
  { 9223372036854774784.0, "9223372036854774784" },
  { 9223372036854775808.0, "9.223372036854776e+18" },
  { -9223372036854775808.0, "-9223372036854775808" },
  { 1e-7, NULL }, { 1e55, NULL }, { 1.7976931348623157e308, NULL }, { 2.2250738585072014e-308, NULL },
  { -5e-324, NULL },
};

RTEST_LOOP (rjson, serialize_number, RTEST_FAST, 0, R_N_ELEMENTS (r_test_json_numbers))
{
  static const rchar * const locales[] = { "C", "nb_NO.UTF-8", "de_DE.UTF-8", "de-DE", "ps_AF.UTF-8" };
  RJsonValue * v, * back;
  RBuffer * buf;
  RJsonResult res;
  rsize i;

  r_assert_cmpptr ((v = r_json_number_new_double (r_test_json_numbers[__i].v)), !=, NULL);
  for (i = 0; i < R_N_ELEMENTS (locales); i++) {
    if (setlocale (LC_ALL, locales[i]) == NULL)
      continue;

    r_assert_cmpptr ((buf = r_json_value_to_buffer (v, R_JSON_COMPACT, &res)), !=, NULL);
    r_assert_cmpint (res, ==, R_JSON_OK);
    if (r_test_json_numbers[__i].json != NULL)
      r_assert_cmpbufstr (buf, 0, -1, ==, r_test_json_numbers[__i].json,
          r_strlen (r_test_json_numbers[__i].json));
    r_assert_cmpptr ((back = r_json_parse_buffer (buf, &res)), !=, NULL);
    r_assert_cmpdouble (r_json_value_get_number_double (back), ==, r_test_json_numbers[__i].v);
    r_assert_cmpint (r_double_signbit (r_json_value_get_number_double (back)), ==,
        r_double_signbit (r_test_json_numbers[__i].v));
    r_json_value_unref (back);
    r_buffer_unref (buf);
  }
  setlocale (LC_ALL, "C");
  r_json_value_unref (v);
}
RTEST_END;

RTEST (rjson, serialize_number_not_finite, RTEST_FAST)
{
  static const rdouble numbers[] = { RDOUBLE_INFINITY, -RDOUBLE_INFINITY, RDOUBLE_NAN };
  RJsonValue * v;
  RJsonResult res;
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (numbers); i++) {
    r_assert_cmpptr ((v = r_json_number_new_double (numbers[i])), !=, NULL);
    r_assert_cmpptr (r_json_value_to_buffer (v, R_JSON_COMPACT, &res), ==, NULL);
    r_assert_cmpint (res, ==, R_JSON_OUT_OF_RANGE);
    r_json_value_unref (v);
  }
}
RTEST_END;

RTEST (rjson, parse_buffer_empty, RTEST_FAST)
{
  RBuffer * buf;
  RJsonResult res;

  r_assert_cmpptr ((buf = r_buffer_new ()), !=, NULL);
  r_assert_cmpptr (r_json_parse_buffer (buf, &res), ==, NULL);
  r_assert_cmpint (res, ==, R_JSON_INVAL);
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rjson, serialize_nesting, RTEST_FAST)
{
  static const RJsonType types[] = { R_JSON_TYPE_ARRAY, R_JSON_TYPE_OBJECT };
  RJsonValue * key, * v, * outer, * back;
  RBuffer * buf;
  RJsonResult res;
  rsize i, depth;

  r_assert_cmpptr ((key = r_json_string_new_static_unescaped ("a")), !=, NULL);
  for (i = 0; i < R_N_ELEMENTS (types); i++) {
    for (v = NULL, depth = 1; depth <= R_JSON_MAX_DEPTH + 1; depth++) {
      outer = types[i] == R_JSON_TYPE_ARRAY ? r_json_array_new () : r_json_object_new ();
      r_assert_cmpptr (outer, !=, NULL);
      if (v != NULL) {
        r_assert_cmpint (types[i] == R_JSON_TYPE_ARRAY ? r_json_array_add_value (outer, v) :
            r_json_object_add_field (outer, key, v), ==, R_JSON_OK);
        r_json_value_unref (v);
      }
      v = outer;

      if (depth == R_JSON_MAX_DEPTH) {
        r_assert_cmpptr ((buf = r_json_value_to_buffer (v, R_JSON_COMPACT, &res)), !=, NULL);
        r_assert_cmpptr ((back = r_json_parse_buffer (buf, &res)), !=, NULL);
        r_json_value_unref (back);
        r_buffer_unref (buf);
      }
    }
    r_assert_cmpptr (r_json_value_to_buffer (v, R_JSON_COMPACT, &res), ==, NULL);
    r_assert_cmpint (res, ==, R_JSON_OUT_OF_RANGE);
    r_json_value_unref (v);
  }
  r_json_value_unref (key);
}
RTEST_END;

RTEST (rjson, value_new, RTEST_FAST)
{
  static const struct {
    RJsonType type;
    rboolean ok;
  } cases[] = {
    { R_JSON_TYPE_NONE, FALSE }, { R_JSON_TYPE_OBJECT, FALSE }, { R_JSON_TYPE_ARRAY, FALSE },
    { R_JSON_TYPE_NUMBER, FALSE }, { R_JSON_TYPE_STRING, FALSE }, { R_JSON_TYPE_COUNT, FALSE },
    { R_JSON_TYPE_TRUE, TRUE }, { R_JSON_TYPE_FALSE, TRUE }, { R_JSON_TYPE_NULL, TRUE },
  };
  RJsonValue * v;
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    v = r_json_value_new (cases[i].type);
    r_assert_cmpint (v != NULL, ==, cases[i].ok);
    if (v != NULL) {
      r_assert_cmpint (v->type, ==, cases[i].type);
      r_json_value_unref (v);
    }
  }
}
RTEST_END;

RTEST (rjson, number_int, RTEST_FAST)
{
  static const struct {
    rdouble v;
    int i;
  } cases[] = {
    { 1.9, 1 }, { -1.9, -1 }, { 3e9, RINT_MAX }, { -3e9, RINT_MIN },
    { (rdouble)RINT_MAX, RINT_MAX }, { (rdouble)RINT_MIN, RINT_MIN },
    { RDOUBLE_INFINITY, RINT_MAX }, { -RDOUBLE_INFINITY, RINT_MIN }, { RDOUBLE_NAN, 0 },
  };
  RJsonValue * v;
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    r_assert_cmpptr ((v = r_json_number_new_double (cases[i].v)), !=, NULL);
    r_assert_cmpint (r_json_value_get_number_int (v), ==, cases[i].i);
    r_json_value_unref (v);
  }
}
RTEST_END;

RTEST (rjson, serialize_nested_tabs, RTEST_FAST)
{
  RJsonValue * outer, * inner, * s;
  RBuffer * buf;
  RJsonResult res;

  /* At depth 2 the inner element needs two tabs; the old "%*c" form
   * emitted spaces plus a single tab. */
  r_assert_cmpptr ((outer = r_json_array_new ()), !=, NULL);
  r_assert_cmpptr ((inner = r_json_array_new ()), !=, NULL);
  r_assert_cmpptr ((s = r_json_string_new_static_unescaped ("x")), !=, NULL);
  r_assert_cmpint (r_json_array_add_value (inner, s), ==, R_JSON_OK);
  r_json_value_unref (s);
  r_assert_cmpint (r_json_array_add_value (outer, inner), ==, R_JSON_OK);
  r_json_value_unref (inner);

  r_assert_cmpptr ((buf = r_json_value_to_buffer (outer, R_JSON_USE_TABS, &res)), !=, NULL);
  r_assert_cmpbufsstr (buf, 0, -1, ==, "[\n\t[\n\t\t\"x\"\n\t]\n]");
  r_buffer_unref (buf);
  r_json_value_unref (outer);
}
RTEST_END;

