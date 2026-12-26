#include <rlib/rlib.h>
#include "oomhook.h"

static const rchar json_test_null[] = "null";
static const rchar json_test_true[] = "true";
static const rchar json_test_false[] = "false";
static const rchar json_test_number_int_pos[] = "1234";
static const rchar json_test_number_int_neg[] = "-4321";
static const rchar json_test_number_double[] = "-0.1234";

RTEST (rjson_parser, new, RTEST_FAST)
{
  RJsonParser * parser;

  r_assert_cmpptr (r_json_parser_new (NULL, 10), ==, NULL);
  r_assert_cmpptr (r_json_parser_new (json_test_null, 0), ==, NULL);
  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS (json_test_null))), !=, NULL);

  r_json_parser_unref (parser);
}
RTEST_END;

RTEST (rjson_parser, object_simple, RTEST_FAST)
{
  RJsonParser * parser;
  RJsonScanCtx ctx = R_JSON_SCAN_CTX_INIT;
  RStrChunk name = R_STR_CHUNK_INIT;
  RJsonScanCtx value = R_JSON_SCAN_CTX_INIT;

  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS ("{}"))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpint (ctx.type, ==, R_JSON_TYPE_OBJECT);
  r_assert_cmpint (r_json_scan_ctx_scan_object_field (&ctx, &name, &value), ==, R_JSON_EMPTY);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);

  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS ("{ \"test\": true }"))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpint (ctx.type, ==, R_JSON_TYPE_OBJECT);
  r_assert_cmpint (r_json_scan_ctx_scan_object_field (&ctx, &name, &value), ==, R_JSON_OK);
  r_assert_cmpint (r_str_chunk_cmp (&name, R_STR_WITH_SIZE_ARGS ("test")), ==, 0);
  r_assert_cmpint (value.type, ==, R_JSON_TYPE_TRUE);
  r_assert_cmpstr (value.data.str, ==, "true }");
  r_assert_cmpstr (ctx.data.str, ==, "}");
  r_assert_cmpint (r_json_scan_ctx_scan_object_field (&ctx, &name, &value), ==, R_JSON_END);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);
}
RTEST_END;

RTEST (rjson_parser, array_simple, RTEST_FAST)
{
  RJsonParser * parser;
  RJsonScanCtx ctx = R_JSON_SCAN_CTX_INIT;
  RJsonScanCtx value = R_JSON_SCAN_CTX_INIT;

  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS ("[]"))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpint (ctx.type, ==, R_JSON_TYPE_ARRAY);
  r_assert_cmpint (r_json_scan_ctx_scan_array_value (&ctx, &value), ==, R_JSON_EMPTY);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);


  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS ("[ null ]"))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpint (ctx.type, ==, R_JSON_TYPE_ARRAY);
  r_assert_cmpint (r_json_scan_ctx_scan_array_value (&ctx, &value), ==, R_JSON_OK);
  r_assert_cmpint (value.type, ==, R_JSON_TYPE_NULL);
  r_assert_cmpstr (value.data.str, ==, "null ]");
  r_assert_cmpstr (ctx.data.str, ==, "]");
  r_assert_cmpint (r_json_scan_ctx_scan_array_value (&ctx, &value), ==, R_JSON_END);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);
}
RTEST_END;

RTEST (rjson_parser, scan_start_null_true_false, RTEST_FAST)
{
  RJsonParser * parser;
  RJsonScanCtx ctx = R_JSON_SCAN_CTX_INIT;

  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS (json_test_null))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpint (ctx.type, ==, R_JSON_TYPE_NULL);
  r_assert_cmpptr (ctx.data.str, ==, json_test_null);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);

  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS (json_test_true))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpint (ctx.type, ==, R_JSON_TYPE_TRUE);
  r_assert_cmpptr (ctx.data.str, ==, json_test_true);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);

  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS (json_test_false))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpint (ctx.type, ==, R_JSON_TYPE_FALSE);
  r_assert_cmpptr (ctx.data.str, ==, json_test_false);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);
}
RTEST_END;

RTEST (rjson_parser, number, RTEST_FAST)
{
  RJsonParser * parser;
  RJsonScanCtx ctx = R_JSON_SCAN_CTX_INIT;
  RStrChunk str = R_STR_CHUNK_INIT;
  int i;
  rdouble d;
  rchar * endptr;

  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS (json_test_number_int_pos))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpint (ctx.type, ==, R_JSON_TYPE_NUMBER);
  r_assert_cmpptr (ctx.data.str, ==, json_test_number_int_pos);

  r_assert_cmpint (r_json_scan_ctx_parse_number (&ctx, &str, &endptr), ==, R_JSON_OK);
  r_assert_cmpptr (str.str, ==, json_test_number_int_pos);
  r_assert_cmpuint (str.size, ==, r_strlen (json_test_number_int_pos));
  r_assert_cmpptr (endptr, ==, json_test_number_int_pos + r_strlen (json_test_number_int_pos));

  r_assert_cmpint (r_json_scan_ctx_parse_number_int (&ctx, &i, NULL), ==, R_JSON_OK);
  r_assert_cmpint (i, ==, 1234);

  r_assert_cmpint (r_json_scan_ctx_parse_number_double (&ctx, &d, NULL), ==, R_JSON_OK);
  r_assert_cmpdouble (d, ==, 1234.0);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);

  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS (json_test_number_int_neg))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpint (r_json_scan_ctx_parse_number (&ctx, &str, &endptr), ==, R_JSON_OK);
  r_assert_cmpptr (endptr, ==, json_test_number_int_neg + r_strlen (json_test_number_int_neg));
  r_assert_cmpint (r_json_scan_ctx_parse_number_int (&ctx, &i, NULL), ==, R_JSON_OK);
  r_assert_cmpint (i, ==, -4321);
  r_assert_cmpint (r_json_scan_ctx_parse_number_double (&ctx, &d, NULL), ==, R_JSON_OK);
  r_assert_cmpdouble (d, ==, -4321.0);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);

  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS (json_test_number_double))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpint (r_json_scan_ctx_parse_number (&ctx, &str, &endptr), ==, R_JSON_OK);
  r_assert_cmpptr (endptr, ==, json_test_number_double + r_strlen (json_test_number_double));
  r_assert_cmpint (r_json_scan_ctx_parse_number_int (&ctx, &i, NULL), ==, R_JSON_OK);
  r_assert_cmpint (i, ==, 0);
  r_assert_cmpint (r_json_scan_ctx_parse_number_double (&ctx, &d, NULL), ==, R_JSON_OK);
  r_assert_cmpdouble (d, ==, -0.1234);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);
}
RTEST_END;

RTEST (rjson_parser, number_too_large, RTEST_FAST)
{
  static const rchar doc[] = "[1e999,2]";
  RJsonParser * parser;
  RJsonScanCtx ctx = R_JSON_SCAN_CTX_INIT, value = R_JSON_SCAN_CTX_INIT;
  RStrChunk str = R_STR_CHUNK_INIT;
  RJsonResult res;
  rdouble d;
  int i;

  /* It is JSON, so its text can be had, and what follows it. */
  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS (doc))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpint (r_json_scan_ctx_scan_array_value (&ctx, &value), ==, R_JSON_OK);
  r_assert_cmpint (r_json_scan_ctx_parse_number (&value, &str, NULL), ==, R_JSON_OK);
  r_assert_cmpint (r_str_chunk_cmp (&str, R_STR_WITH_SIZE_ARGS ("1e999")), ==, 0);
  r_assert_cmpint (r_json_scan_ctx_parse_number_double (&value, &d, NULL), ==, R_JSON_NUMBER_NOT_PARSED);
  r_assert_cmpint (r_json_scan_ctx_scan_array_value (&ctx, &value), ==, R_JSON_OK);
  r_assert_cmpint (r_json_scan_ctx_parse_number_int (&value, &i, NULL), ==, R_JSON_OK);
  r_assert_cmpint (i, ==, 2);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);

  r_assert_cmpptr (r_json_parse (R_STR_WITH_SIZE_ARGS (doc), &res), ==, NULL);
  r_assert_cmpint (res, ==, R_JSON_NUMBER_NOT_PARSED);
}
RTEST_END;

RTEST (rjson_parser, number_endptr, RTEST_FAST)
{
  static const rchar doc[] = "[-1.5e3 \n, 2 ]";
  RJsonParser * parser;
  RJsonScanCtx ctx = R_JSON_SCAN_CTX_INIT, value = R_JSON_SCAN_CTX_INIT;
  RStrChunk str = R_STR_CHUNK_INIT;
  RJsonResult res;
  rchar * endptr;

  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS (doc))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpint (r_json_scan_ctx_scan_array_value (&ctx, &value), ==, R_JSON_OK);
  r_assert_cmpptr (r_json_scan_ctx_endptr (&value, &res), ==, doc + 7);
  r_assert_cmpint (r_json_scan_ctx_parse_number (&value, &str, &endptr), ==, R_JSON_OK);
  r_assert_cmpptr (endptr, ==, doc + 7);
  r_assert_cmpptr (endptr, ==, r_str_chunk_end (&str));
  r_assert_cmpint (r_json_scan_ctx_scan_array_value (&ctx, &value), ==, R_JSON_OK);
  r_assert_cmpint (r_json_scan_ctx_scan_array_value (&ctx, &value), ==, R_JSON_END);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);
}
RTEST_END;

RTEST (rjson_parser, bad_number, RTEST_FAST)
{
  RJsonParser * parser;
  RJsonScanCtx ctx = R_JSON_SCAN_CTX_INIT;
  int i;

  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS ("0a123"))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpint (r_json_scan_ctx_parse_number_int (&ctx, &i, NULL), ==, R_JSON_NUMBER_NOT_PARSED);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);

  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS ("000.123"))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpint (r_json_scan_ctx_parse_number_int (&ctx, &i, NULL), ==, R_JSON_NUMBER_NOT_PARSED);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);
}
RTEST_END;

RTEST (rjson_parser, number_int, RTEST_FAST)
{
  static const struct {
    const rchar * json;
    RJsonResult res;
    int i;
  } cases[] = {
    { "1e2", R_JSON_OK, 100 }, { "-1.5E+1", R_JSON_OK, -15 }, { "1.5", R_JSON_OK, 1 },
    { "0.5e1", R_JSON_OK, 5 }, { "99999999999e-5", R_JSON_OK, 999999 }, { "1e-999", R_JSON_OK, 0 },
    { "2147483647.5", R_JSON_OK, RINT32_MAX }, { "-2147483648.5", R_JSON_OK, RINT32_MIN },
    { "2147483648", R_JSON_NUMBER_NOT_PARSED, RINT32_MAX }, { "2147483648.0", R_JSON_NUMBER_NOT_PARSED, RINT32_MAX },
    { "-2147483649.0", R_JSON_NUMBER_NOT_PARSED, RINT32_MIN }, { "-2147483649", R_JSON_NUMBER_NOT_PARSED, RINT32_MIN },
    { "1e10", R_JSON_NUMBER_NOT_PARSED, RINT32_MAX },
  };
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    RJsonParser * parser;
    RJsonScanCtx ctx = R_JSON_SCAN_CTX_INIT;
    int number;

    r_assert_cmpptr ((parser = r_json_parser_new (cases[i].json, r_strlen (cases[i].json))), !=, NULL);
    r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
    r_assert_cmpint (r_json_scan_ctx_parse_number_int (&ctx, &number, NULL), ==, cases[i].res);
    r_assert_cmpint (number, ==, cases[i].i);
    r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
    r_json_parser_unref (parser);
  }
}
RTEST_END;

RTEST (rjson_parser, string, RTEST_FAST)
{
  RJsonParser * parser;
  RJsonScanCtx ctx = R_JSON_SCAN_CTX_INIT;
  RStrChunk str = R_STR_CHUNK_INIT;
  rchar * endptr;

  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS ("foo"))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_TYPE_NOT_PARSED);
  r_json_parser_unref (parser);

  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS ("\"\""))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpint (ctx.type, ==, R_JSON_TYPE_STRING);
  r_assert_cmpstr (ctx.data.str, ==, "\"\"");
  r_assert_cmpuint (ctx.data.size, ==, 2);
  r_assert_cmpint (r_json_scan_ctx_parse_string (&ctx, &str, &endptr), ==, R_JSON_OK);
  r_assert_cmpuint (str.size, ==, 0);
  r_assert_cmpptr (endptr, ==, str.str + 1);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);

  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS ("\"foo\""))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpint (ctx.type, ==, R_JSON_TYPE_STRING);
  r_assert_cmpstr (ctx.data.str, ==, "\"foo\"");
  r_assert_cmpint (r_json_scan_ctx_parse_string (&ctx, &str, &endptr), ==, R_JSON_OK);
  r_assert_cmpint (r_str_chunk_cmp (&str, R_STR_WITH_SIZE_ARGS ("foo")), ==, 0);
  r_assert_cmpptr (endptr, ==, str.str + 4);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);
}
RTEST_END;

RTEST (rjson_parser, string_escapes, RTEST_FAST)
{
  RJsonParser * parser;
  RJsonScanCtx ctx = R_JSON_SCAN_CTX_INIT;
  RStrChunk str = R_STR_CHUNK_INIT;
  rchar * endptr;

  /* "\"" -- a string whose content is a single escaped quote, so the
   * closing quote immediately follows the escape. Must parse; the raw
   * (still-escaped) content is the two bytes \" */
  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS ("\"\\\"\""))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpint (ctx.type, ==, R_JSON_TYPE_STRING);
  r_assert_cmpint (r_json_scan_ctx_parse_string (&ctx, &str, &endptr), ==, R_JSON_OK);
  r_assert_cmpint (r_str_chunk_cmp (&str, R_STR_WITH_SIZE_ARGS ("\\\"")), ==, 0);
  r_assert_cmpptr (endptr, ==, str.str + 3);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);

  /* "\\" -- an escaped backslash directly before the closing quote.
   * The closing quote must NOT be treated as escaped. Raw content \\ */
  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS ("\"\\\\\""))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpint (r_json_scan_ctx_parse_string (&ctx, &str, &endptr), ==, R_JSON_OK);
  r_assert_cmpint (r_str_chunk_cmp (&str, R_STR_WITH_SIZE_ARGS ("\\\\")), ==, 0);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);

  /* "\" -- the final quote is escaped, so the string is unterminated. */
  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS ("\"\\\""))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpint (r_json_scan_ctx_parse_string (&ctx, &str, &endptr), ==,
      R_JSON_STRING_NOT_TERMINATED);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);
}
RTEST_END;

/* Not NUL-terminated and of the exact size, so that ASan sees a read past the end. */
static RJsonValue *
r_test_json_parse_exact (const rchar * str, RJsonResult * res)
{
  rsize size = r_strlen (str);
  rchar * mem;
  RJsonValue * ret;

  r_assert_cmpptr ((mem = r_memdup (str, size)), !=, NULL);
  ret = r_json_parse (mem, size, res);
  r_free (mem);

  return ret;
}

static const rchar * const r_test_json_broken[] = {
  "[", "[ ", "[1", "[1 ", "[1,", "[1, ", "[}", "[1}", "[1 2]", "[[]", "[\"a", "[tru",
  "{", "{ ", "{\"a", "{\"a\"", "{\"a\" ", "{\"a\":", "{\"a\": ", "{\"a\":}", "{\"a\":]",
  "{\"a\":1", "{\"a\":1 ", "{\"a\":1,", "{\"a\":1]", "{]", "{\"a\",1}", "{\"a\":{}", "{1:2}",
  "]", "}", "-", "\"",
  "[1] x", "truex", "true false", "\"a\"b", "1,", "1]", "{}{}", "[1,]", "[1 , ]", "[,]", "[,1]",
  "{\"a\":1,}", "{,}", "01", "-01", "[00]", "[01.5]", "\"\\q\"", "{\"\\q\":1}", "\"\\U0041\"",
  "[\"a\"[\"b\"]", "[[1][2]]", "[[1][2]", "{\"a\":\"x\"{\"b\":\"y\"}", "{\"a\":{}{\"b\":1}}",
  "[1,\f2]", "\f1", "1\v", "\"a\nb\"", "\"\t\"", "\"\x01\"", "\"\x1f\"", "\"\\\n\"", "[1\f]", "{\"a\rb\":1}",
};

RTEST_LOOP (rjson_parser, broken_document, RTEST_FAST, 0, R_N_ELEMENTS (r_test_json_broken))
{
  RJsonResult res = R_JSON_OK;

  r_assert_cmpptr (r_test_json_parse_exact (r_test_json_broken[__i], &res), ==, NULL);
  r_assert_cmpint (res, >, R_JSON_OK);
}
RTEST_END;

static const rchar * const r_test_json_good[] = {
  " [ 1 , 2 ] \r\n\t", " true ", "0", "-0", "[0]", "0.5", "-0.5e+01", "0e1", " {} ", "[ ]",
  "[\"\xc3\xa6\xf0\x9f\x98\x80\x7f \"]", " { \"a\" : [ ] , \"b\" : { } } ", "\"\\/\\b\\f\\n\\r\\t\\\\\\\"\" ",
};

RTEST_LOOP (rjson_parser, good_document, RTEST_FAST, 0, R_N_ELEMENTS (r_test_json_good))
{
  RJsonValue * v;
  RJsonResult res;

  r_assert_cmpptr ((v = r_test_json_parse_exact (r_test_json_good[__i], &res)), !=, NULL);
  r_assert_cmpint (res, ==, R_JSON_OK);
  r_json_value_unref (v);
}
RTEST_END;

RTEST (rjson_parser, scan_end_without_start, RTEST_FAST)
{
  RJsonParser * parser;
  RJsonScanCtx ctx = R_JSON_SCAN_CTX_INIT;
  RStrChunk str = R_STR_CHUNK_INIT;
  rdouble d;
  int i;

  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS ("x"))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_INVAL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_TYPE_NOT_PARSED);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_INVAL);
  r_assert_cmpint (r_json_scan_ctx_parse_number (&ctx, &str, NULL), ==, R_JSON_WRONG_TYPE);
  r_assert_cmpint (r_json_scan_ctx_parse_number_int (&ctx, &i, NULL), ==, R_JSON_WRONG_TYPE);
  r_assert_cmpint (r_json_scan_ctx_parse_number_double (&ctx, &d, NULL), ==, R_JSON_WRONG_TYPE);
  r_assert_cmpuint (r_ref_refcount (parser), ==, 1);
  r_json_parser_unref (parser);
}
RTEST_END;

RTEST (rjson_parser, scan_wrong_context, RTEST_FAST)
{
  RJsonParser * parser;
  RJsonScanCtx ctx = R_JSON_SCAN_CTX_INIT, value = R_JSON_SCAN_CTX_INIT;
  RStrChunk str = R_STR_CHUNK_INIT;
  RJsonResult res;

  r_assert_cmpint (r_json_scan_ctx_scan_object_field (NULL, &str, &value), ==, R_JSON_INVAL);
  r_assert_cmpint (r_json_scan_ctx_scan_array_value (NULL, &value), ==, R_JSON_INVAL);
  r_assert_cmpint (r_json_scan_ctx_parse_object_foreach_field (NULL, NULL, NULL, NULL), ==, R_JSON_INVAL);
  r_assert_cmpint (r_json_scan_ctx_parse_array_foreach_value (NULL, NULL, NULL, NULL), ==, R_JSON_INVAL);
  r_assert_cmpint (r_json_scan_ctx_parse_number (NULL, &str, NULL), ==, R_JSON_INVAL);
  r_assert_cmpint (r_json_scan_ctx_parse_string (NULL, &str, NULL), ==, R_JSON_INVAL);

  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS ("true"))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpint (r_json_scan_ctx_scan_object_field (&ctx, &str, &value), ==, R_JSON_WRONG_TYPE);
  r_assert_cmpint (r_json_scan_ctx_scan_array_value (&ctx, &value), ==, R_JSON_WRONG_TYPE);
  r_assert_cmpint (r_json_scan_ctx_parse_object_foreach_field (&ctx, NULL, NULL, NULL), ==, R_JSON_WRONG_TYPE);
  r_assert_cmpint (r_json_scan_ctx_parse_array_foreach_value (&ctx, NULL, NULL, NULL), ==, R_JSON_WRONG_TYPE);
  r_assert_cmpint (r_json_scan_ctx_parse_number (&ctx, &str, NULL), ==, R_JSON_WRONG_TYPE);
  r_assert_cmpint (r_json_scan_ctx_parse_string (&ctx, &str, NULL), ==, R_JSON_WRONG_TYPE);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);

  r_assert_cmpptr (r_test_json_parse_exact ("{1:2}", &res), ==, NULL);
  r_assert_cmpint (res, ==, R_JSON_WRONG_TYPE);
}
RTEST_END;

/* The end of the input isn't the end of the array or the object. */
RTEST (rjson_parser, scan_broken_container, RTEST_FAST)
{
  RJsonParser * parser;
  RJsonScanCtx ctx = R_JSON_SCAN_CTX_INIT, value = R_JSON_SCAN_CTX_INIT;
  RStrChunk name = R_STR_CHUNK_INIT;
  RJsonResult res;

  r_assert_cmpptr (r_test_json_parse_exact (" ", &res), ==, NULL);
  r_assert_cmpint (res, ==, R_JSON_END);

  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS ("[1"))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpint (r_json_scan_ctx_scan_array_value (&ctx, &value), ==, R_JSON_OK);
  r_assert_cmpint (r_json_scan_ctx_scan_array_value (&ctx, &value), ==, R_JSON_WRONG_TYPE);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);

  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS ("{\"a\":1"))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpint (r_json_scan_ctx_scan_object_field (&ctx, &name, &value), ==, R_JSON_OK);
  r_assert_cmpint (r_json_scan_ctx_scan_object_field (&ctx, &name, &value), ==, R_JSON_WRONG_TYPE);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);

  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS ("{\"a\":"))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpint (r_json_scan_ctx_scan_object_field (&ctx, &name, &value), ==, R_JSON_OBJECT_FIELD_NOT_PARSED);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);

  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS ("1x"))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpptr (r_json_scan_ctx_endptr (&ctx, &res), ==, NULL);
  r_assert_cmpint (res, ==, R_JSON_NUMBER_NOT_PARSED);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);

  /* No comma before what is taken for the start of a container. */
  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS ("[1 [2]"))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpint (r_json_scan_ctx_scan_array_value (&ctx, &value), !=, R_JSON_OK);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);

  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS ("[\"a\" [2]"))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpint (r_json_scan_ctx_scan_array_value (&ctx, &value), ==, R_JSON_WRONG_TYPE);
  /* It stays there, instead of going on in the inner one. */
  r_assert_cmpint (r_json_scan_ctx_scan_array_value (&ctx, &value), ==, R_JSON_WRONG_TYPE);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);

  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS ("{\"a\":[] {\"b\":1}"))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpint (r_json_scan_ctx_scan_object_field (&ctx, &name, &value), ==, R_JSON_WRONG_TYPE);
  r_assert_cmpint (r_json_scan_ctx_scan_object_field (&ctx, &name, &value), ==, R_JSON_WRONG_TYPE);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);
}
RTEST_END;

static RJsonItResult
r_test_json_count_cb (const RJsonParser * parser, const RStrChunk * key,
    const RJsonScanCtx * value, rchar ** endptr, rpointer user)
{
  (void) parser;
  (void) key;
  (void) value;
  (void) endptr;

  (*(ruint *)user)++;
  return R_JSON_CONTINUE;
}

typedef struct {
  RJsonItResult ret;
  rchar * endptr;
  ruint count;
} RTestJsonForeach;

static RJsonItResult
r_test_json_foreach_cb (const RJsonParser * parser, const RStrChunk * key,
    const RJsonScanCtx * value, rchar ** endptr, rpointer user)
{
  RTestJsonForeach * it = user;

  (void) parser;
  (void) key;
  (void) value;

  if (++it->count != 2)
    return R_JSON_CONTINUE;
  if (it->endptr != NULL)
    *endptr = it->endptr;
  return it->ret;
}

RTEST (rjson_parser, foreach_result, RTEST_FAST)
{
  static const rchar docs[][32] = { "{\"a\":[1],\"b\":2,\"c\":3} ", "[[1],2,3] " };
  static const struct {
    RJsonItResult ret;
    rssize endptr;      /* outside of the input if positive, 0 to leave it alone */
    RJsonResult res;
    ruint count;
  } cases[] = {
    { R_JSON_CONTINUE,                          0, R_JSON_OK,                3 },
    { R_JSON_CONTINUE,                         -1, R_JSON_OK,                3 },
    { R_JSON_CONTINUE,                          3, R_JSON_OUT_OF_RANGE,      2 },
    { R_JSON_STOP,                              0, R_JSON_ITERATION_STOPPED, 2 },
    { R_JSON_RESULT_AS_IT_RESULT (R_JSON_OK),   0, R_JSON_OK,                2 },
    { R_JSON_RESULT_AS_IT_RESULT (R_JSON_OOM),  0, R_JSON_OOM,               2 },
  };
  rsize i, j;

  for (i = 0; i < R_N_ELEMENTS (docs); i++) {
    for (j = 0; j < R_N_ELEMENTS (cases); j++) {
      rsize size = r_strlen (docs[i]);
      rchar * last = (rchar *)docs[i] + size - 2, * endptr = NULL;
      RTestJsonForeach it = { cases[j].ret, NULL, 0 };
      RJsonParser * parser;
      RJsonScanCtx ctx = R_JSON_SCAN_CTX_INIT;
      RJsonResult res;

      /* The end of the second value. */
      if (cases[j].endptr < 0)
        it.endptr = r_strrchr (docs[i], ',');
      else if (cases[j].endptr > 0)
        it.endptr = last + cases[j].endptr;

      r_assert_cmpptr ((parser = r_json_parser_new (docs[i], size)), !=, NULL);
      r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
      if (ctx.type == R_JSON_TYPE_OBJECT)
        res = r_json_scan_ctx_parse_object_foreach_field (&ctx, r_test_json_foreach_cb, &it, &endptr);
      else
        res = r_json_scan_ctx_parse_array_foreach_value (&ctx, r_test_json_foreach_cb, &it, &endptr);
      r_assert_cmpint (res, ==, cases[j].res);
      r_assert_cmpuint (it.count, ==, cases[j].count);
      if (cases[j].count == 3)
        r_assert_cmpptr (endptr, ==, last + 1);
      else
        r_assert_cmpptr (endptr, ==, NULL);
      r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
      r_json_parser_unref (parser);
    }
  }
}
RTEST_END;

RTEST (rjson_parser, skip_nested_container, RTEST_FAST)
{
  static const rchar doc[] = "{\"a\":[1,{\"b\":[]},[2]],\"c\":{\"d\":{}},\"e\":3}";
  static const rchar arr[] = "[[1],{\"a\":[2]},3] ";
  static const struct {
    const rchar * json;
    RJsonResult res;
  } broken[] = {
    { "[\"abc",       R_JSON_STRING_NOT_TERMINATED },
    { "[[\"abc",      R_JSON_STRING_NOT_TERMINATED },
    { "[1",           R_JSON_WRONG_TYPE },
    { "[1,[2",        R_JSON_WRONG_TYPE },
    { "[1x]",         R_JSON_NUMBER_NOT_PARSED },
  };
  RJsonParser * parser;
  RJsonScanCtx ctx = R_JSON_SCAN_CTX_INIT, value = R_JSON_SCAN_CTX_INIT;
  RStrChunk name = R_STR_CHUNK_INIT;
  RJsonResult res;
  rchar * endptr = NULL;
  ruint count = 0;
  rsize i;

  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS (doc))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpptr (r_json_scan_ctx_endptr (&ctx, &res), ==, doc + sizeof (doc) - 1);
  r_assert_cmpint (res, ==, R_JSON_OK);
  r_assert_cmpint (r_json_scan_ctx_scan_object_field (&ctx, &name, &value), ==, R_JSON_OK);
  r_assert_cmpint (r_str_chunk_cmp (&name, R_STR_WITH_SIZE_ARGS ("a")), ==, 0);
  r_assert_cmpint (r_json_scan_ctx_scan_object_field (&ctx, &name, &value), ==, R_JSON_OK);
  r_assert_cmpint (r_str_chunk_cmp (&name, R_STR_WITH_SIZE_ARGS ("c")), ==, 0);
  r_assert_cmpint (r_json_scan_ctx_scan_object_field (&ctx, &name, &value), ==, R_JSON_OK);
  r_assert_cmpint (r_str_chunk_cmp (&name, R_STR_WITH_SIZE_ARGS ("e")), ==, 0);
  r_assert_cmpint (r_json_scan_ctx_scan_object_field (&ctx, &name, &value), ==, R_JSON_END);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);

  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS (arr))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpint (r_json_scan_ctx_parse_array_foreach_value (&ctx,
        r_test_json_count_cb, &count, &endptr), ==, R_JSON_OK);
  r_assert_cmpuint (count, ==, 3);
  r_assert_cmpptr (endptr, ==, arr + sizeof (arr) - 2);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);

  for (i = 0; i < R_N_ELEMENTS (broken); i++) {
    r_assert_cmpptr ((parser = r_json_parser_new (broken[i].json, r_strlen (broken[i].json))), !=, NULL);
    r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
    r_assert_cmpint (r_json_scan_ctx_parse_array_foreach_value (&ctx,
          r_test_json_count_cb, &count, NULL), ==, broken[i].res);
    r_assert_cmpptr (r_json_scan_ctx_endptr (&ctx, &res), ==, NULL);
    r_assert_cmpint (res, ==, broken[i].res);
    r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
    r_json_parser_unref (parser);
  }
}
RTEST_END;

static rchar *
r_test_json_nested (const rchar * open, const rchar * close, rsize depth)
{
  rsize i, osize = r_strlen (open), csize = r_strlen (close);
  rchar * ret;

  r_assert_cmpptr ((ret = r_malloc (depth * (osize + csize) + 1)), !=, NULL);
  for (i = 0; i < depth; i++) {
    r_memcpy (ret + i * osize, open, osize);
    r_memcpy (ret + depth * osize + i * csize, close, csize);
  }
  ret[depth * (osize + csize)] = 0;

  return ret;
}

static const struct {
  const rchar * open;
  const rchar * close;
} r_test_json_nesting[] = {
  { "[", "]" },
  { "{\"a\":", "}" },
  { "[1,", "]" },
};

RTEST_LOOP (rjson_parser, nesting, RTEST_FAST, 0, R_N_ELEMENTS (r_test_json_nesting))
{
  static const struct {
    rsize depth;
    RJsonResult res;
  } cases[] = {
    { R_JSON_MAX_DEPTH - 1,   R_JSON_OK },
    { R_JSON_MAX_DEPTH,       R_JSON_OUT_OF_RANGE },
    { 1000 * 1000,            R_JSON_OUT_OF_RANGE },
  };
  const rchar * open = r_test_json_nesting[__i].open, * close = r_test_json_nesting[__i].close;
  RJsonParser * parser;
  RJsonScanCtx ctx = R_JSON_SCAN_CTX_INIT;
  RJsonValue * v;
  RJsonResult res;
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    /* With an empty one as the innermost. */
    rchar * nested = r_test_json_nested (open, close, cases[i].depth);
    rchar * doc = r_strprintf ("%.*s%s%s", (int)(cases[i].depth * r_strlen (open)), nested,
        *open == '{' ? "{}" : "[]", nested + cases[i].depth * r_strlen (open));

    r_assert_cmpptr (doc, !=, NULL);
    r_free (nested);
    v = r_json_parse (doc, r_strlen (doc), &res);
    r_assert_cmpint (res, ==, cases[i].res);
    if (cases[i].res == R_JSON_OK) {
      r_assert_cmpptr (v, !=, NULL);
      r_json_value_unref (v);
    } else {
      r_assert_cmpptr (v, ==, NULL);
    }

    r_assert_cmpptr ((parser = r_json_parser_new (doc, r_strlen (doc))), !=, NULL);
    r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
    r_json_scan_ctx_endptr (&ctx, &res);
    r_assert_cmpint (res, ==, cases[i].res);
    r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
    r_json_parser_unref (parser);
    r_free (doc);
  }
}
RTEST_END;

RTEST (rjson_parser, empty_container_endptr, RTEST_FAST)
{
  RJsonParser * parser;
  RJsonScanCtx ctx = R_JSON_SCAN_CTX_INIT, value = R_JSON_SCAN_CTX_INIT;
  RStrChunk name = R_STR_CHUNK_INIT;
  rchar * endptr = NULL;

  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS ("[ ] "))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpint (r_json_scan_ctx_parse_array_value (&ctx, &value, &endptr), ==, R_JSON_EMPTY);
  r_assert_cmpptr (endptr, ==, ctx.data.str + 3);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);

  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS ("{ } "))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpint (r_json_scan_ctx_parse_object_field (&ctx, &name, &value, &endptr), ==, R_JSON_EMPTY);
  r_assert_cmpptr (endptr, ==, ctx.data.str + 3);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);
}
RTEST_END;

static const rchar json_array_strings[] = "[ \"foo\", \"bar\" ]";

RTEST (rjson_parser, to_value, RTEST_FAST)
{
  RJsonParser * parser;
  RJsonScanCtx ctx = R_JSON_SCAN_CTX_INIT;
  RJsonValue * v, * av;
  RJsonResult res;

  r_assert_cmpptr ((v = r_json_scan_ctx_to_value (NULL, NULL, NULL)), ==, NULL);
  r_assert_cmpptr ((v = r_json_scan_ctx_to_value (&ctx, NULL, NULL)), ==, NULL);
  r_assert_cmpptr ((v = r_json_scan_ctx_to_value (&ctx, &res, NULL)), ==, NULL);
  r_assert_cmpint (res, ==, R_JSON_INVAL);

  /* Simple string */
  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS ("\"foo\""))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpptr ((v = r_json_scan_ctx_to_value (&ctx, NULL, NULL)), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpint (v->type, ==, R_JSON_TYPE_STRING);
  r_assert_cmpstr (r_json_value_get_string (v), ==, "foo");
  r_json_value_unref (v);
  r_json_parser_unref (parser);

  /* Array of strings */
  r_assert_cmpptr ((parser = r_json_parser_new (R_STR_WITH_SIZE_ARGS (json_array_strings))), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpptr ((v = r_json_scan_ctx_to_value (&ctx, NULL, NULL)), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_assert_cmpint (v->type, ==, R_JSON_TYPE_ARRAY);
  r_assert_cmpuint (r_json_value_get_array_size (v), ==, 2);
  r_assert_cmpptr ((av = r_json_value_get_array_value (v, 0)), !=, NULL);
  r_assert_cmpstr (r_json_value_get_string (av), ==, "foo");
  r_assert_cmpint (av->type, ==, R_JSON_TYPE_STRING);
  r_json_value_unref (av);
  r_assert_cmpptr ((av = r_json_value_get_array_value (v, 1)), !=, NULL);
  r_assert_cmpstr (r_json_value_get_string (av), ==, "bar");
  r_assert_cmpint (av->type, ==, R_JSON_TYPE_STRING);
  r_json_value_unref (av);
  r_assert_cmpptr ((av = r_json_value_get_array_value (v, 2)), ==, NULL);
  r_json_value_unref (v);
  r_json_parser_unref (parser);
}
RTEST_END;

/* A long number takes memory to read. */
RTEST (rjson_parser, number_out_of_memory, RTEST_FAST)
{
  static const rchar num[] = "3.0000000000000000000000000000000000000000000000000000000000000000";
  RJsonParser * parser;
  RJsonScanCtx ctx = R_JSON_SCAN_CTX_INIT;
  RJsonResult dres, ires;
  rdouble d;
  int i;

  r_assert_cmpptr ((parser = r_json_parser_new (num, sizeof (num) - 1)), !=, NULL);
  r_assert_cmpint (r_json_parser_scan_start (parser, &ctx), ==, R_JSON_OK);
  r_test_oom_install ();
  r_test_oom_arm (0);
  dres = r_json_scan_ctx_parse_number_double (&ctx, &d, NULL);
  ires = r_json_scan_ctx_parse_number_int (&ctx, &i, NULL);
  r_test_oom_disarm ();
  r_test_oom_uninstall ();
  r_assert_cmpint (dres, ==, R_JSON_OOM);
  r_assert_cmpint (ires, ==, R_JSON_OOM);

  r_assert_cmpint (r_json_scan_ctx_parse_number_int (&ctx, &i, NULL), ==, R_JSON_OK);
  r_assert_cmpint (i, ==, 3);
  r_assert_cmpint (r_json_parser_scan_end (parser, &ctx), ==, R_JSON_OK);
  r_json_parser_unref (parser);
}
RTEST_END;

static const ruint r_test_json_oom_max[] = { 1, RUINT_MAX };

/* A document that there isn't memory for is none, rather than one with parts missing. */
RTEST_LOOP (rjson_parser, parse_and_write_out_of_memory, RTEST_FAST, 0, R_N_ELEMENTS (r_test_json_oom_max))
{
  static const rchar doc[] = "{\"a\":[1,\"x\\n\",{\"b\":null}],\"c\":true,\"d\":\"\\u20ac\"}";
  RJsonValue * v;
  RBuffer * buf;
  RJsonResult res;
  ruint n = 0, failed;

  r_test_oom_install ();
  r_test_oom_max = r_test_json_oom_max[__i];
  do {
    r_test_oom_arm (n++);
    v = r_json_parse (doc, sizeof (doc) - 1, &res);
    failed = r_test_oom_disarm ();
    r_assert_cmpint (v == NULL, ==, failed > 0);
    r_assert_cmpint (res, ==, failed > 0 ? R_JSON_OOM : R_JSON_OK);
  } while (failed > 0);

  n = 0;
  do {
    r_test_oom_arm (n++);
    buf = r_json_value_to_buffer (v, R_JSON_COMPACT, &res);
    failed = r_test_oom_disarm ();
    r_assert_cmpint (buf == NULL, ==, failed > 0);
    r_assert_cmpint (res, ==, failed > 0 ? R_JSON_OOM : R_JSON_OK);
  } while (failed > 0);

  n = 0;
  do {
    RJsonValue * f;

    r_test_oom_arm (n++);
    f = r_json_value_get_object_field (v, "c");
    failed = r_test_oom_disarm ();
    r_assert_cmpint (f == NULL, ==, failed > 0);
    if (f != NULL)
      r_json_value_unref (f);
  } while (failed > 0);
  r_test_oom_uninstall ();

  r_assert_cmpbufsstr (buf, 0, -1, ==, doc);
  r_buffer_unref (buf);
  r_json_value_unref (v);
}
RTEST_END;
