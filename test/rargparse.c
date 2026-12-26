#include <rlib/rlib.h>
#include <rlib/ros.h>
#include "oomhook.h"

static rchar rargparse_help_tmpl[] =
  "Usage:\n"
  "  %s [options]\n"
  "%s"
  "\nOptions:\n"
  "%s"
  "%s";
static rchar rargparse_helpopt[] =
  "  --version                     Show application version number and exit\n"
  "  -h, --help                    Show this help message and exit\n";

RTEST (rargparse, new_n_free, RTEST_FAST)
{
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  r_assert_cmpptr (parser, !=, NULL);
  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, help_help_options, RTEST_FAST)
{
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  rchar * expected, * help, * exe;

  r_assert_cmpptr ((exe = r_proc_get_exe_name ()), !=, NULL);

  expected = r_strprintf (rargparse_help_tmpl, exe, "", rargparse_helpopt, "");
  r_assert_cmpstr ((help = r_arg_parser_get_help (parser, R_ARG_PARSE_FLAG_NONE, NULL)), ==, expected);
  r_free (expected);
  r_free (help);

  expected = r_strprintf (rargparse_help_tmpl, exe, "", "", "");
  r_assert_cmpstr ((help = r_arg_parser_get_help (parser, R_ARG_PARSE_FLAG_DISABLE_HELP, NULL)), ==, expected);
  r_free (expected);
  r_free (help);
  r_free (exe);

  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, help_summary, RTEST_FAST)
{
  rchar * expected, * help, * exe;
  RArgParser * parser = r_arg_parser_new (NULL, NULL);

  r_assert_cmpptr ((exe = r_proc_get_exe_name ()), !=, NULL);
  r_arg_parser_set_summary (parser, "This is the summary");
  expected = r_strprintf (rargparse_help_tmpl, exe,
      "\nThis is the summary\n", rargparse_helpopt, "");
  r_assert_cmpstr ((help = r_arg_parser_get_help (parser, R_ARG_PARSE_FLAG_NONE, NULL)), ==, expected);
  r_free (expected);
  r_free (help);
  r_free (exe);

  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, help_epilog, RTEST_FAST)
{
  rchar * expected, * help, * exe;
  RArgParser * parser = r_arg_parser_new (NULL, NULL);

  r_assert_cmpptr ((exe = r_proc_get_exe_name ()), !=, NULL);
  r_arg_parser_set_epilog (parser, "This is the epilog");
  expected = r_strprintf (rargparse_help_tmpl, exe,
      "", rargparse_helpopt, "\nThis is the epilog\n");
  r_assert_cmpstr ((help = r_arg_parser_get_help (parser, R_ARG_PARSE_FLAG_NONE, NULL)), ==, expected);
  r_free (expected);
  r_free (help);
  r_free (exe);

  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, set_get_appname_options, RTEST_FAST)
{
  RArgParser * parser = r_arg_parser_new ("origapp", NULL);

  r_assert_cmpstr (r_arg_parser_get_appname (parser), ==, "origapp");
  r_assert_cmpstr (r_arg_parser_get_options (parser), ==, "[options]");

  r_arg_parser_set_appname (parser, "tool");
  r_arg_parser_set_options (parser, "[OPTS] FILE");
  r_assert_cmpstr (r_arg_parser_get_appname (parser), ==, "tool");
  r_assert_cmpstr (r_arg_parser_get_options (parser), ==, "[OPTS] FILE");

  r_arg_parser_set_options (parser, NULL);
  r_assert_cmpptr (r_arg_parser_get_options (parser), ==, NULL);

  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, help_custom_appname_options, RTEST_FAST)
{
  rchar * expected, * help;
  RArgParser * parser = r_arg_parser_new ("ignored", NULL);

  r_arg_parser_set_appname (parser, "mytool");
  r_arg_parser_set_options (parser, "[FLAGS] SRC DST");
  expected = r_strprintf ("Usage:\n  %s %s\n\nOptions:\n%s",
      "mytool", "[FLAGS] SRC DST", rargparse_helpopt);
  r_assert_cmpstr ((help = r_arg_parser_get_help (parser, R_ARG_PARSE_FLAG_NONE, NULL)), ==, expected);
  r_free (expected);
  r_free (help);

  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, help_no_options_token, RTEST_FAST)
{
  rchar * expected, * help;
  RArgParser * parser = r_arg_parser_new ("mytool", NULL);

  r_arg_parser_set_options (parser, NULL);
  expected = r_strprintf ("Usage:\n  %s\n\nOptions:\n%s", "mytool", rargparse_helpopt);
  r_assert_cmpstr ((help = r_arg_parser_get_help (parser, R_ARG_PARSE_FLAG_NONE, NULL)), ==, expected);
  r_free (expected);
  r_free (help);

  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, version_custom_appname, RTEST_FAST)
{
  rchar * verstr;
  RArgParser * parser = r_arg_parser_new ("orig", "1.2.3");

  r_arg_parser_set_appname (parser, "renamed");
  r_assert_cmpptr ((verstr = r_arg_parser_get_version (parser)), !=, NULL);
  r_assert_cmpstr (verstr, ==, "renamed version 1.2.3\n");
  r_free (verstr);

  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, set_version, RTEST_FAST)
{
  rchar * verstr;
  RArgParser * parser = r_arg_parser_new ("app", "1.0");

  r_arg_parser_set_version (parser, "2.5-rc1");
  r_assert_cmpptr ((verstr = r_arg_parser_get_version (parser)), !=, NULL);
  r_assert_cmpstr (verstr, ==, "app version 2.5-rc1\n");
  r_free (verstr);

  r_arg_parser_set_version (parser, NULL);
  r_assert_cmpptr ((verstr = r_arg_parser_get_version (parser)), !=, NULL);
  r_assert_cmpstr (verstr, ==, "app (\"version not specified\")\n");
  r_free (verstr);

  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, group, RTEST_FAST)
{
  RArgOptionGroup * group;
  static RArgOptionEntry entries[] = {
    { "foo", 'f', R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_NONE,    "Do foo", NULL, NULL },
    { "bar", 'b', R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_INVERSE, "Do bar", NULL, NULL },
  };

  r_assert_cmpptr ((group = r_arg_option_group_new (NULL, NULL, NULL, NULL, NULL)), ==, NULL);
  r_assert_cmpptr ((group = r_arg_option_group_new ("foobar", NULL, NULL, NULL, NULL)), !=, NULL);
  r_assert (r_arg_option_group_add_entries (group, entries, R_N_ELEMENTS (entries)));
  r_arg_option_group_unref (group);
}
RTEST_END;

static rpointer
r_test_arg_parse_no_realloc (rpointer ptr, rsize size)
{
  (void) ptr;
  (void) size;
  return NULL;
}

RTEST (rargparse, group_out_of_memory, RTEST_FAST)
{
  static const RArgOptionEntry foo[] = {
    { "foo", 'f', R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_NONE, "Do foo", NULL, NULL },
  };
  static const RArgOptionEntry bar[] = {
    { "bar", 'b', R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_NONE, "Do bar", NULL, NULL },
  };
  RMemVTable mem, hook;
  RArgOptionGroup * group;
  rboolean added;

  r_mem_get_vtable (&mem);
  hook = mem;
  hook.realloc = r_test_arg_parse_no_realloc;

  r_assert_cmpptr ((group = r_arg_option_group_new ("foobar", NULL, NULL, NULL, NULL)), !=, NULL);
  r_assert (r_arg_option_group_add_entries (group, foo, R_N_ELEMENTS (foo)));
  r_mem_set_vtable (&hook);
  added = r_arg_option_group_add_entries (group, bar, R_N_ELEMENTS (bar));
  r_mem_set_vtable (&mem);
  r_assert (!added);
  /* What was there still is. */
  r_assert (!r_arg_option_group_add_entries (group, foo, R_N_ELEMENTS (foo)));
  r_assert (r_arg_option_group_add_entries (group, bar, R_N_ELEMENTS (bar)));
  r_arg_option_group_unref (group);
}
RTEST_END;

RTEST (rargparse, args_error, RTEST_FAST)
{
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  static RArgOptionEntry missing_long[] = {
    { "", 'f', R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_NONE, "Do foo", NULL, NULL },
  };
  static RArgOptionEntry bad_type[] = {
    { "foo", 0, R_ARG_OPTION_TYPE_COUNT, R_ARG_OPTION_FLAG_NONE, "Do foo", NULL, NULL },
  };
  static RArgOptionEntry duplicate_longarg[] = {
    { "foo", 0, R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_NONE, "Do foo", NULL, NULL },
    { "foo", 0, R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_NONE, "Opps duplicate", NULL, NULL },
  };
  static RArgOptionEntry duplicate_shortarg[] = {
    { "foo", 'f', R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_NONE, "Do foo", NULL, NULL },
    { "bar", 'f', R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_NONE, "Opps duplicate", NULL, NULL },
  };
  static RArgOptionEntry invalid_shortname[] = {
    { "foo", '-', R_ARG_OPTION_TYPE_STRING, R_ARG_OPTION_FLAG_NONE,
      "shortarg/name can't use '-', ignored", NULL, NULL },
  };
  static RArgOptionEntry inverse_string[] = {
    { "bar", 0, R_ARG_OPTION_TYPE_STRING, R_ARG_OPTION_FLAG_INVERSE,
      "There is no such thing as inverse string, but it will be ignored", NULL, NULL },
  };
  rboolean res;

  r_assert (!r_arg_parser_add_option_entries (parser, NULL, 0));
  r_assert (!r_arg_parser_add_option_entries (parser, missing_long, 1));
  r_assert (!r_arg_parser_add_option_entries (parser, bad_type, 1));
  r_assert (!r_arg_parser_add_option_entries (parser, duplicate_longarg, 2));
  r_assert (!r_arg_parser_add_option_entries (parser, duplicate_shortarg, 2));
  r_assert_logs_level (
      res = r_arg_parser_add_option_entries (parser, invalid_shortname, 1),
      R_LOG_LEVEL_WARNING);
  r_assert (res);
  r_assert_logs_level (
      res = r_arg_parser_add_option_entries (parser, inverse_string, 1),
      R_LOG_LEVEL_WARNING);
  r_assert (res);
  /* 2 options was added, --foo and --bar */

  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, no_val_works, RTEST_FAST)
{
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  static RArgOptionEntry missing_val[] = {
    { "foo", 0, R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_NONE, "Do foo", NULL, NULL },
  };
  r_assert (r_arg_parser_add_option_entries (parser, missing_val, 1));
  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, help_args, RTEST_FAST)
{
  static RArgOptionEntry entries[] = {
    { "foo", 'f', R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_NONE,    "Do foo", NULL, NULL },
    { "hidden", 0, R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_HIDDEN, "Not shown", NULL, NULL },
    { "bar", 'b', R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_INVERSE, "Do bar", NULL, NULL },
  };
  const rchar * args_help =
    "  -f, --foo                     Do foo\n"
    "  -b, --bar                     Do bar\n";
  rchar * expected, * help, * exe;
  RArgParser * parser = r_arg_parser_new (NULL, NULL);

  r_assert_cmpptr ((exe = r_proc_get_exe_name ()), !=, NULL);
  r_assert (r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)));
  expected = r_strprintf (rargparse_help_tmpl, exe, "", rargparse_helpopt, args_help);
  r_assert_cmpstr ((help = r_arg_parser_get_help (parser, R_ARG_PARSE_FLAG_NONE, NULL)), ==, expected);
  r_free (expected);
  r_free (help);
  r_free (exe);

  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, help_argname, RTEST_FAST)
{
  static RArgOptionEntry entries[] = {
    { "foo", 'f', R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_INVERSE, "Do foo", "foo", NULL },
    { "bar", 'b', R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_INVERSE, "Do bar", NULL, NULL },
    { "num", 'n', R_ARG_OPTION_TYPE_INT, R_ARG_OPTION_FLAG_NONE, "Integer", "NUM", NULL },
    { "val", 0, R_ARG_OPTION_TYPE_INT, R_ARG_OPTION_FLAG_NONE, "Value", NULL, NULL },
    { "num64", 0, R_ARG_OPTION_TYPE_INT64, R_ARG_OPTION_FLAG_NONE, "Integer 64bit", "NUM", NULL },
    { "double", 'd', R_ARG_OPTION_TYPE_DOUBLE, R_ARG_OPTION_FLAG_NONE, "Double", "NUM", NULL },
    { "output", 'o', R_ARG_OPTION_TYPE_FILENAME, R_ARG_OPTION_FLAG_NONE, "Output file", "FILE", NULL },
    { "input", 'i', R_ARG_OPTION_TYPE_FILENAME, R_ARG_OPTION_FLAG_NONE, "Input file", NULL, NULL },
    { "outstr", 'u', R_ARG_OPTION_TYPE_STRING, R_ARG_OPTION_FLAG_NONE, "Output string", "STR", NULL },
    { "instr", 's', R_ARG_OPTION_TYPE_STRING, R_ARG_OPTION_FLAG_NONE, "Input string", NULL, NULL },
  };
  const rchar * args_help =
    "  -f, --foo                     Do foo\n"
    "  -b, --bar                     Do bar\n"
    "  -n, --num=NUM                 Integer\n"
    "  --val=VALUE                   Value\n"
    "  --num64=NUM                   Integer 64bit\n"
    "  -d, --double=NUM              Double\n"
    "  -o, --output=FILE             Output file\n"
    "  -i, --input=FILENAME          Input file\n"
    "  -u, --outstr=STR              Output string\n"
    "  -s, --instr=STRING            Input string\n";
  rchar * expected, * help, * exe;
  RArgParser * parser = r_arg_parser_new (NULL, NULL);

  r_assert_cmpptr ((exe = r_proc_get_exe_name ()), !=, NULL);
  r_assert (r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)));
  expected = r_strprintf (rargparse_help_tmpl, exe, "", rargparse_helpopt, args_help);
  r_assert_cmpstr ((help = r_arg_parser_get_help (parser, R_ARG_PARSE_FLAG_NONE, NULL)), ==, expected);
  r_free (expected);
  r_free (help);
  r_free (exe);

  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, parse_shortargs, RTEST_FAST)
{
  static RArgOptionEntry entries[] = {
    { "foo", 'f', R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_NONE,    "Do foo", NULL, NULL },
    { "bar", 'b', R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_INVERSE, "Do bar", NULL, NULL },
  };
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  RArgParseCtx * ctx;
  rchar ** strv = r_strv_new ("rlibtest", "-f", "-b", NULL);
  rchar ** argv = strv;
  int argc = 3;

  r_assert (r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)));

  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  r_assert_cmpint (argc, ==, 0);
  r_assert_cmpptr (argv, ==, strv + 3);
  r_assert (r_arg_parse_ctx_has_option (ctx, "foo"));
  r_assert (r_arg_parse_ctx_has_option (ctx, "bar"));
  r_assert (r_arg_parse_ctx_get_option_bool (ctx,  "foo"));
  r_assert (!r_arg_parse_ctx_get_option_bool (ctx, "bar"));
  r_arg_parse_ctx_unref (ctx);

  r_strv_free (strv);
  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, parse_shortargs_chain, RTEST_FAST)
{
  static RArgOptionEntry entries[] = {
    { "foo", 'f', R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_NONE,    "Do foo", NULL, NULL },
    { "bar", 'b', R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_INVERSE, "Do bar", NULL, NULL },
  };
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  RArgParseCtx * ctx;
  rchar ** strv = r_strv_new ("rlibtest", "-fb", NULL);
  rchar ** argv = strv;
  int argc = 2;

  r_assert (r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)));
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  r_assert_cmpint (argc, ==, 0);
  r_assert_cmpptr (argv, ==, strv + 2);
  r_assert (r_arg_parse_ctx_has_option (ctx, "foo"));
  r_assert (r_arg_parse_ctx_has_option (ctx, "bar"));
  r_assert (r_arg_parse_ctx_get_option_bool (ctx,  "foo"));
  r_assert (!r_arg_parse_ctx_get_option_bool (ctx, "bar"));
  r_arg_parse_ctx_unref (ctx);

  r_strv_free (strv);
  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, parse_longargs, RTEST_FAST)
{
  static RArgOptionEntry entries[] = {
    { "foo", 'f', R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_NONE,    "Do foo", NULL, NULL },
    { "bar", 'b', R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_INVERSE, "Do bar", NULL, NULL },
  };
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  RArgParseCtx * ctx;
  rchar ** strv = r_strv_new ("rlibtest", "--foo", "--bar", NULL);
  rchar ** argv = strv;
  int argc = 3;

  r_assert (r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)));
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  r_assert_cmpint (argc, ==, 0);
  r_assert_cmpptr (argv, ==, strv + 3);
  r_assert (r_arg_parse_ctx_has_option (ctx, "foo"));
  r_assert (r_arg_parse_ctx_has_option (ctx, "bar"));
  r_assert (r_arg_parse_ctx_get_option_bool (ctx,  "foo"));
  r_assert (!r_arg_parse_ctx_get_option_bool (ctx, "bar"));
  r_arg_parse_ctx_unref (ctx);

  r_strv_free (strv);
  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, parse_help, RTEST_FAST)
{
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  RArgParseCtx * ctx;
  RArgParseResult res;
  rchar ** strv, ** argv;
  int argc;

  strv = argv = r_strv_new ("rlibtest", "--help", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser,
          R_ARG_PARSE_FLAG_DONT_EXIT | R_ARG_PARSE_FLAG_DONT_PRINT_STDOUT,
          &argc, (const rchar ***)&argv, &res)), ==, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_HELP);
  r_strv_free (strv);

  strv = argv = r_strv_new ("rlibtest", "-h", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser,
          R_ARG_PARSE_FLAG_DONT_EXIT | R_ARG_PARSE_FLAG_DONT_PRINT_STDOUT,
          &argc, (const rchar ***)&argv, &res)), ==, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_HELP);
  r_strv_free (strv);

  strv = argv = r_strv_new ("rlibtest", "-?", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser,
          R_ARG_PARSE_FLAG_DONT_EXIT | R_ARG_PARSE_FLAG_DONT_PRINT_STDOUT,
          &argc, (const rchar ***)&argv, &res)), ==, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_HELP);
  r_strv_free (strv);

  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, parse_version, RTEST_FAST)
{
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  RArgParseCtx * ctx;
  RArgParseResult res;
  rchar ** strv, ** argv;
  int argc;

  strv = argv = r_strv_new ("rlibtest", "--version", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser,
          R_ARG_PARSE_FLAG_DONT_EXIT | R_ARG_PARSE_FLAG_DONT_PRINT_STDOUT,
          &argc, (const rchar ***)&argv, &res)), ==, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_VERSION);
  r_strv_free (strv);

  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, get_version_output, RTEST_FAST)
{
  RArgParser * parser;
  rchar * verstr;

  parser = r_arg_parser_new (NULL, NULL);
  r_assert_cmpptr ((verstr = r_arg_parser_get_version (parser)), !=, NULL);
  r_assert_cmpstr (verstr, ==, "rlibtest"R_EXE_SUFFIX" (\"version not specified\")\n");
  r_free (verstr);
  r_arg_parser_unref (parser);

  parser = r_arg_parser_new ("myapp", "1.0 (myversion)");
  r_assert_cmpptr ((verstr = r_arg_parser_get_version (parser)), !=, NULL);
  r_assert_cmpstr (verstr, ==, "myapp version 1.0 (myversion)\n");
  r_free (verstr);
  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, parse_partial, RTEST_FAST)
{
  static RArgOptionEntry entries[] = {
    { "foo", 'f', R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_NONE,    "Do foo", NULL, NULL },
    { "bar", 'b', R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_INVERSE, "Do bar", NULL, NULL },
  };
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  RArgParseCtx * ctx;
  rchar ** strv, ** argv;
  int argc;

  r_assert (r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)));

  strv = argv = r_strv_new ("rlibtest", "-f", "command", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  r_assert_cmpint (argc, ==, 1);
  r_assert_cmpstr (*argv, ==, "command");
  r_arg_parse_ctx_unref (ctx);

  r_strv_free (strv);
  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, parse_stop_after_dash_dash, RTEST_FAST)
{
  static RArgOptionEntry entries[] = {
    { "foo", 'f', R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_NONE,    "Do foo", NULL, NULL },
    { "bar", 'b', R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_INVERSE, "Do bar", NULL, NULL },
  };
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  RArgParseCtx * ctx;
  rchar ** strv, ** argv;
  int argc;

  r_assert (r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)));
  strv = argv = r_strv_new ("rlibtest", "--", "-b", "command", "-f", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  r_assert_cmpstr (*argv, ==, "-b");
  r_assert_cmpint (argc, ==, 3);
  r_arg_parse_ctx_unref (ctx);

  r_strv_free (strv);
  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, parse_int, RTEST_FAST)
{
  static RArgOptionEntry entries[] = {
    { "foo", 'f', R_ARG_OPTION_TYPE_INT, R_ARG_OPTION_FLAG_NONE, "Do foo", NULL, NULL },
  };
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  RArgParseCtx * ctx;
  RArgParseResult res;
  rchar ** strv, ** argv;
  int argc;

  r_assert (r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)));

  strv = argv = r_strv_new ("rlibtest", "--foo", "42", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  r_assert_cmpint (argc, ==, 0);
  r_assert_cmpint (r_arg_parse_ctx_get_option_int (ctx, "foo"), ==, 42);
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  strv = argv = r_strv_new ("rlibtest", "-f", "22", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  r_assert_cmpint (argc, ==, 0);
  r_assert_cmpint (r_arg_parse_ctx_get_option_int (ctx, "foo"), ==, 22);
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  strv = argv = r_strv_new ("rlibtest", "-f=-11", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  r_assert_cmpint (argc, ==, 0);
  r_assert_cmpint (r_arg_parse_ctx_get_option_int (ctx, "foo"), ==, -11);
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  strv = argv = r_strv_new ("rlibtest", "-f0x42", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  r_assert_cmpint (argc, ==, 0);
  r_assert_cmpint (r_arg_parse_ctx_get_option_int (ctx, "foo"), ==, 0x42);
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  /* Overflow */
  strv = argv = r_strv_new ("rlibtest", "-f0x1ffffffff", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, &res)), ==, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_VALUE_ERROR);
  r_strv_free (strv);

  strv = argv = r_strv_new ("rlibtest", "-f", "NaInt", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, &res)), ==, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_VALUE_ERROR);
  r_strv_free (strv);

  /* Missing integer argument, but = sign */
  strv = argv = r_strv_new ("rlibtest", "-f=", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, &res)), ==, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_ERROR);
  r_strv_free (strv);

  /* Missing integer argument */
  strv = argv = r_strv_new ("rlibtest", "-f", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, &res)), ==, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_ERROR);
  r_strv_free (strv);

  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, parse_int64, RTEST_FAST)
{
  static RArgOptionEntry entries[] = {
    { "foo", 'f', R_ARG_OPTION_TYPE_INT64, R_ARG_OPTION_FLAG_NONE, "Do foo", NULL, NULL },
  };
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  RArgParseCtx * ctx;
  RArgParseResult res;
  rchar ** strv, ** argv;
  int argc;

  r_assert (r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)));

  strv = argv = r_strv_new ("rlibtest", "--foo", "42", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  r_assert_cmpint (argc, ==, 0);
  r_assert_cmpint (r_arg_parse_ctx_get_option_int64 (ctx, "foo"), ==, 42);
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  strv = argv = r_strv_new ("rlibtest", "-f", "22", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  r_assert_cmpint (argc, ==, 0);
  r_assert_cmpint (r_arg_parse_ctx_get_option_int64 (ctx, "foo"), ==, 22);
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  strv = argv = r_strv_new ("rlibtest", "-f=-11", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  r_assert_cmpint (argc, ==, 0);
  r_assert_cmpint (r_arg_parse_ctx_get_option_int64 (ctx, "foo"), ==, -11);
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  strv = argv = r_strv_new ("rlibtest", "-f0xEEFFFFFFfffffff", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  r_assert_cmpint (argc, ==, 0);
  r_assert_cmpint (r_arg_parse_ctx_get_option_int64 (ctx, "foo"), ==, RINT64_CONSTANT (0xEEFFFFFFfffffff));
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  /* Overflow */
  strv = argv = r_strv_new ("rlibtest", "-f0x1FFFFFFFFffffffff", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, &res)), ==, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_VALUE_ERROR);
  r_strv_free (strv);

  strv = argv = r_strv_new ("rlibtest", "-f", "NaInt", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, &res)), ==, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_VALUE_ERROR);
  r_strv_free (strv);

  /* Missing integer argument, but = sign */
  strv = argv = r_strv_new ("rlibtest", "-f=", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, &res)), ==, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_ERROR);
  r_strv_free (strv);

  /* Missing integer argument */
  strv = argv = r_strv_new ("rlibtest", "-f", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, &res)), ==, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_ERROR);
  r_strv_free (strv);

  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, parse_double, RTEST_FAST)
{
  static RArgOptionEntry entries[] = {
    { "foo", 'f', R_ARG_OPTION_TYPE_DOUBLE, R_ARG_OPTION_FLAG_NONE, "Do foo", NULL, NULL },
  };
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  RArgParseCtx * ctx;
  rchar ** strv, ** argv;
  int argc;

  r_assert (r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)));

  strv = argv = r_strv_new ("rlibtest", "--foo", "42", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  r_assert_cmpint (argc, ==, 0);
  r_assert_cmpdouble (r_arg_parse_ctx_get_option_double (ctx, "foo"), ==, 42.0);
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  strv = argv = r_strv_new ("rlibtest", "--foo=0.2", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  r_assert_cmpint (argc, ==, 0);
  r_assert_cmpdouble (r_arg_parse_ctx_get_option_double (ctx, "foo"), ==, .2);
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  strv = argv = r_strv_new ("rlibtest", "-f", "-0.2", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  r_assert_cmpint (argc, ==, 0);
  r_assert_cmpdouble (r_arg_parse_ctx_get_option_double (ctx, "foo"), ==, -0.2);
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, parse_string, RTEST_FAST)
{
  static RArgOptionEntry entries[] = {
    { "foo", 'f', R_ARG_OPTION_TYPE_STRING, R_ARG_OPTION_FLAG_NONE, "Do foo", NULL, NULL },
  };
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  RArgParseCtx * ctx;
  RArgParseResult res;
  rchar ** strv, ** argv, * tmp;
  int argc;

  r_assert (r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)));

  strv = argv = r_strv_new ("rlibtest", "--foo", "42", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  r_assert_cmpint (argc, ==, 0);
  r_assert_cmpstr ((tmp = r_arg_parse_ctx_get_option_string (ctx, "foo")), ==, "42");
  r_free (tmp);
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  strv = argv = r_strv_new ("rlibtest", "--foo=badgers rock", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  r_assert_cmpint (argc, ==, 0);
  r_assert_cmpstr ((tmp = r_arg_parse_ctx_get_option_string (ctx, "foo")), ==, "badgers rock");
  r_free (tmp);
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  strv = argv = r_strv_new ("rlibtest", "-fbadgers loves unicorns", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  r_assert_cmpint (argc, ==, 0);
  r_assert_cmpstr ((tmp = r_arg_parse_ctx_get_option_string (ctx, "foo")), ==, "badgers loves unicorns");
  r_free (tmp);
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  strv = argv = r_strv_new ("rlibtest", "-f", "badgers", "loves", "unicorns", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  r_assert_cmpint (argc, ==, 2);
  r_assert_cmpstr ((tmp = r_arg_parse_ctx_get_option_string (ctx, "foo")), ==, "badgers");
  r_free (tmp);
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  /* Missing string argument */
  strv = argv = r_strv_new ("rlibtest", "-f", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, &res)), ==, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_ERROR);
  r_strv_free (strv);

  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, parse_required, RTEST_FAST)
{
  static RArgOptionEntry entries[] = {
    { "foo", 'f', R_ARG_OPTION_TYPE_INT, R_ARG_OPTION_FLAG_REQUIRED, "Do foo", NULL, NULL },
  };
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  RArgParseCtx * ctx;
  RArgParseResult res;
  rchar ** strv, ** argv;
  int argc;

  r_assert (r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)));

  strv = argv = r_strv_new ("rlibtest", "--foo", "42", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  r_assert_cmpint (argc, ==, 0);
  r_assert_cmpint (r_arg_parse_ctx_get_option_int (ctx, "foo"), ==, 42);
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  strv = argv = r_strv_new ("rlibtest", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, &res)), ==, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_MISSING_OPTION);
  r_strv_free (strv);

  strv = argv = r_strv_new ("rlibtest", "--foo", "0", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  r_assert_cmpint (argc, ==, 0);
  r_assert_cmpint (r_arg_parse_ctx_get_option_int (ctx, "foo"), ==, 0);
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, parse_unknown_option, RTEST_FAST)
{
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  static RArgOptionEntry entries[] = {
    { "foo", 'f', R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_NONE,    "Do foo", NULL, NULL },
  };
  rchar ** strv, ** argv;
  RArgParseCtx * ctx;
  RArgParseResult res;
  int argc;

  r_assert (r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)));

  strv = argv = r_strv_new ("rlibtest", "--foo", "--bar", "0", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, &res)), ==, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_UNKNOWN_OPTION);
  r_strv_free (strv);
  r_assert_cmpint (argc, ==, 1);

  strv = argv = r_strv_new ("rlibtest", "-bf", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, &res)), ==, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_UNKNOWN_OPTION);
  r_strv_free (strv);
  r_assert_cmpint (argc, ==, 0);

  strv = argv = r_strv_new ("rlibtest", "--foo", "--bar", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_ALLOW_UNKNOWN,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  r_assert_cmpint (argc, ==, 0);
  r_assert (r_arg_parse_ctx_get_option_bool (ctx, "foo"));
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  strv = argv = r_strv_new ("rlibtest", "-bf", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_ALLOW_UNKNOWN,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  r_assert_cmpint (argc, ==, 0);
  r_assert (r_arg_parse_ctx_get_option_bool (ctx, "foo"));
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  r_arg_parser_unref (parser);
}
RTEST_END;

#define RARGPARSE_ERR_FLAGS \
  (R_ARG_PARSE_FLAG_DONT_EXIT | R_ARG_PARSE_FLAG_DONT_PRINT_STDOUT)

RTEST (rargparse, error_messages, RTEST_FAST)
{
  RArgParser * parser = r_arg_parser_new ("mytool", NULL);
  RArgParseCtx * ctx;
  RArgParseResult res;
  rchar ** strv, ** argv;
  int argc;

  r_assert (r_arg_parser_add_option_entry (parser, "num", 'n',
        R_ARG_OPTION_TYPE_INT, R_ARG_OPTION_FLAG_NONE, "a number", NULL));
  r_assert (r_arg_parser_add_option_entry (parser, "name", 0,
        R_ARG_OPTION_TYPE_STRING, R_ARG_OPTION_FLAG_REQUIRED, "a name", NULL));

  /* No parse has run: no error recorded. */
  r_assert_cmpptr (r_arg_parser_get_error (parser), ==, NULL);

  strv = argv = r_strv_new ("prog", "--bogus", "--name=x", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr (r_arg_parser_parse (parser, RARGPARSE_ERR_FLAGS,
          &argc, (const rchar ***)&argv, &res), ==, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_UNKNOWN_OPTION);
  r_assert_cmpstr (r_arg_parser_get_error (parser), ==, "unrecognized option '--bogus'");
  r_strv_free (strv);

  strv = argv = r_strv_new ("prog", "-z", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr (r_arg_parser_parse (parser, RARGPARSE_ERR_FLAGS,
          &argc, (const rchar ***)&argv, &res), ==, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_UNKNOWN_OPTION);
  r_assert_cmpstr (r_arg_parser_get_error (parser), ==, "unrecognized option '-z'");
  r_strv_free (strv);

  strv = argv = r_strv_new ("prog", "--name=x", "--num=abc", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr (r_arg_parser_parse (parser, RARGPARSE_ERR_FLAGS,
          &argc, (const rchar ***)&argv, &res), ==, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_VALUE_ERROR);
  r_assert_cmpstr (r_arg_parser_get_error (parser), ==,
      "invalid value 'abc' for option '--num'");
  r_strv_free (strv);

  strv = argv = r_strv_new ("prog", "--num=1", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr (r_arg_parser_parse (parser, RARGPARSE_ERR_FLAGS,
          &argc, (const rchar ***)&argv, &res), ==, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_MISSING_OPTION);
  r_assert_cmpstr (r_arg_parser_get_error (parser), ==,
      "required option '--name' is missing");
  r_strv_free (strv);

  /* A subsequent successful parse clears the recorded error. */
  strv = argv = r_strv_new ("prog", "--name=ok", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, RARGPARSE_ERR_FLAGS,
          &argc, (const rchar ***)&argv, &res)), !=, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_OK);
  r_assert_cmpptr (r_arg_parser_get_error (parser), ==, NULL);
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  r_arg_parser_unref (parser);
}
RTEST_END;

static RString * g_rargparse_capture;
static rboolean
rargparse_capture_printerr (const rchar * str, rsize size, rpointer data)
{
  (void) data;
  r_string_append_len (g_rargparse_capture, str, size);
  return TRUE;
}

RTEST (rargparse, error_print, RTEST_FAST)
{
  RArgParser * parser = r_arg_parser_new ("mytool", NULL);
  RArgParseResult res;
  RPrintFunc oldfunc;
  rpointer olddata;
  rchar ** strv, ** argv;
  rchar * tmp;
  int argc;

  strv = argv = r_strv_new ("prog", "--bogus", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr (r_arg_parser_parse (parser, RARGPARSE_ERR_FLAGS,
          &argc, (const rchar ***)&argv, &res), ==, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_UNKNOWN_OPTION);
  r_strv_free (strv);

  /* print_error writes the message and the hint to stderr. */
  g_rargparse_capture = r_string_new_sized (128);
  r_override_printerr_handler (rargparse_capture_printerr, NULL, &oldfunc, &olddata);
  r_arg_parser_print_error (parser, R_ARG_PARSE_FLAG_NONE);
  r_override_printerr_handler (oldfunc, olddata, NULL, NULL);
  r_assert_cmpstr ((tmp = r_string_free_keep (g_rargparse_capture)), ==,
      "mytool: unrecognized option '--bogus'\n"
      "Try 'mytool --help' for more information.\n");
  r_free (tmp);

  /* DONT_PRINT_STDOUT suppresses it entirely. */
  g_rargparse_capture = r_string_new_sized (128);
  r_override_printerr_handler (rargparse_capture_printerr, NULL, &oldfunc, &olddata);
  r_arg_parser_print_error (parser, R_ARG_PARSE_FLAG_DONT_PRINT_STDOUT);
  r_override_printerr_handler (oldfunc, olddata, NULL, NULL);
  r_assert_cmpuint (r_string_length (g_rargparse_capture), ==, 0);
  r_string_free (g_rargparse_capture);

  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, error_positional, RTEST_FAST)
{
  RArgParser * parser = r_arg_parser_new ("mytool", NULL);
  RArgParseResult res;
  rchar ** strv, ** argv;

  r_assert (r_arg_parser_add_option_entry (parser, "count", 0,
        R_ARG_OPTION_TYPE_INT, R_ARG_OPTION_FLAG_POSITIONAL, "how many", NULL));

  strv = argv = r_strv_new ("prog", NULL);
  {
    int argc = (int) r_strv_len (argv);
    r_assert_cmpptr (r_arg_parser_parse (parser, RARGPARSE_ERR_FLAGS,
            &argc, (const rchar ***)&argv, &res), ==, NULL);
  }
  r_assert_cmpint (res, ==, R_ARG_PARSE_MISSING_OPTION);
  r_assert_cmpstr (r_arg_parser_get_error (parser), ==,
      "missing required argument 'COUNT'");
  r_strv_free (strv);

  strv = argv = r_strv_new ("prog", "abc", NULL);
  {
    int argc = (int) r_strv_len (argv);
    r_assert_cmpptr (r_arg_parser_parse (parser, RARGPARSE_ERR_FLAGS,
            &argc, (const rchar ***)&argv, &res), ==, NULL);
  }
  r_assert_cmpint (res, ==, R_ARG_PARSE_VALUE_ERROR);
  r_assert_cmpstr (r_arg_parser_get_error (parser), ==,
      "invalid value 'abc' for argument 'COUNT'");
  r_strv_free (strv);

  r_arg_parser_unref (parser);
}
RTEST_END;

/* A number is all of its argument, other than in a cluster of short options. */
RTEST (rargparse, value_with_more_after_it, RTEST_FAST)
{
  static const RArgOptionEntry entries[] = {
    { "int",     'i', R_ARG_OPTION_TYPE_INT,    R_ARG_OPTION_FLAG_NONE, "Int",     NULL, NULL },
    { "int64",   'l', R_ARG_OPTION_TYPE_INT64,  R_ARG_OPTION_FLAG_NONE, "Int64",   NULL, NULL },
    { "double",  'd', R_ARG_OPTION_TYPE_DOUBLE, R_ARG_OPTION_FLAG_NONE, "Double",  NULL, NULL },
    { "verbose", 'v', R_ARG_OPTION_TYPE_NONE,   R_ARG_OPTION_FLAG_NONE, "Verbose", NULL, NULL },
    { "pos",     0,   R_ARG_OPTION_TYPE_DOUBLE, R_ARG_OPTION_FLAG_POSITIONAL, "Number", NULL, "1" },
  };
  static const struct { const rchar * arg, * val; RArgParseResult res; const rchar * error; } cases[] = {
    { "--int=5abc",    NULL,   R_ARG_PARSE_VALUE_ERROR, "invalid value '5abc' for option '--int'" },
    { "--int",         "5abc", R_ARG_PARSE_VALUE_ERROR, "invalid value '5abc' for option '--int'" },
    { "-i",            "5v",   R_ARG_PARSE_VALUE_ERROR, "invalid value '5v' for option '--int'" },
    { "--int64=0x",    NULL,   R_ARG_PARSE_VALUE_ERROR, "invalid value '0x' for option '--int64'" },
    { "--double=1,5",  NULL,   R_ARG_PARSE_VALUE_ERROR, "invalid value '1,5' for option '--double'" },
    { "--double",      "1.5e", R_ARG_PARSE_VALUE_ERROR, "invalid value '1.5e' for option '--double'" },
    { "1.5abc",        NULL,   R_ARG_PARSE_VALUE_ERROR, "invalid value '1.5abc' for argument 'POS'" },
    { "-i5x",          NULL,   R_ARG_PARSE_UNKNOWN_OPTION, "unrecognized option '-x'" },
    { "--double=1.5",  "2e1",  R_ARG_PARSE_OK, NULL },
    { "-vi5vl7d1.5v",  "0x1f", R_ARG_PARSE_OK, NULL },
  };
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    RArgParser * parser;
    RArgParseCtx * ctx;
    RArgParseResult res;
    rchar ** strv, ** argv;
    int argc;

    r_assert_cmpptr ((parser = r_arg_parser_new ("prog", NULL)), !=, NULL);
    r_assert (r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)));
    r_assert_cmpptr ((strv = argv = r_strv_new ("prog", cases[i].arg, cases[i].val, NULL)), !=, NULL);
    argc = (int) r_strv_len (argv);
    ctx = r_arg_parser_parse (parser, RARGPARSE_ERR_FLAGS, &argc, (const rchar ***)&argv, &res);
    r_assert_cmpint (res, ==, cases[i].res);
    r_assert_cmpstr (r_arg_parser_get_error (parser), ==, cases[i].error);
    if (ctx != NULL)
      r_arg_parse_ctx_unref (ctx);
    r_strv_free (strv);
    r_arg_parser_unref (parser);
  }
}
RTEST_END;

RTEST (rargparse, error_subcommand, RTEST_FAST)
{
  RArgParser * parser = r_arg_parser_new ("mytool", NULL);
  RArgParser * cmd;
  RArgParseResult res;
  rchar ** strv, ** argv;

  r_assert_cmpptr ((cmd = r_arg_parser_add_command (parser, "build", "Build it")), !=, NULL);
  r_assert (r_arg_parser_add_option_entry (cmd, "target", 't',
        R_ARG_OPTION_TYPE_STRING, R_ARG_OPTION_FLAG_REQUIRED, "target", NULL));
  r_arg_parser_unref (cmd);

  /* A sub-command's error must surface on the root parser the caller holds. */
  strv = argv = r_strv_new ("prog", "build", NULL);
  {
    int argc = (int) r_strv_len (argv);
    r_assert_cmpptr (r_arg_parser_parse (parser, RARGPARSE_ERR_FLAGS,
            &argc, (const rchar ***)&argv, &res), ==, NULL);
  }
  r_assert_cmpint (res, ==, R_ARG_PARSE_MISSING_OPTION);
  r_assert_cmpstr (r_arg_parser_get_error (parser), ==,
      "required option '--target' is missing");
  r_strv_free (strv);

  /* Unknown command. */
  strv = argv = r_strv_new ("prog", "nope", NULL);
  {
    int argc = (int) r_strv_len (argv);
    r_assert_cmpptr (r_arg_parser_parse (parser, RARGPARSE_ERR_FLAGS,
            &argc, (const rchar ***)&argv, &res), ==, NULL);
  }
  r_assert_cmpint (res, ==, R_ARG_PARSE_MISSING_COMMAND);
  r_assert_cmpstr (r_arg_parser_get_error (parser), ==, "unknown command 'nope'");
  r_strv_free (strv);

  r_arg_parser_unref (parser);
}
RTEST_END;

static ruint
rargparse_count_of (RArgParser * parser, const rchar * a, const rchar * b)
{
  RArgParseCtx * ctx;
  rchar ** strv, ** argv;
  int argc;
  ruint ret;

  strv = argv = r_strv_new ("prog", a, b, NULL);  /* a / b may be NULL */
  argc = (int) r_strv_len (argv);
  ctx = r_arg_parser_parse (parser, RARGPARSE_ERR_FLAGS,
      &argc, (const rchar ***)&argv, NULL);
  r_assert_cmpptr (ctx, !=, NULL);
  ret = r_arg_parse_ctx_get_option_count (ctx, "verbose");
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);
  return ret;
}

RTEST (rargparse, counter, RTEST_FAST)
{
  RArgParser * parser = r_arg_parser_new ("mytool", NULL);
  rchar * help;

  r_assert (r_arg_parser_add_option_entry (parser, "verbose", 'v',
        R_ARG_OPTION_TYPE_COUNTER, R_ARG_OPTION_FLAG_NONE, "be more verbose", NULL));

  r_assert_cmpuint (rargparse_count_of (parser, NULL, NULL),         ==, 0);
  r_assert_cmpuint (rargparse_count_of (parser, "-v", NULL),         ==, 1);
  r_assert_cmpuint (rargparse_count_of (parser, "-vvv", NULL),       ==, 3);
  r_assert_cmpuint (rargparse_count_of (parser, "-v", "-v"),         ==, 2);
  r_assert_cmpuint (rargparse_count_of (parser, "--verbose", "--verbose"), ==, 2);

  /* Help shows the flag without a value placeholder. */
  r_assert_cmpptr ((help = r_arg_parser_get_help (parser, R_ARG_PARSE_FLAG_NONE, NULL)), !=, NULL);
  r_assert_cmpptr (r_strstr (help, "-v, --verbose "), !=, NULL);
  r_assert_cmpptr (r_strstr (help, "verbose="), ==, NULL);
  r_free (help);

  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, choices, RTEST_FAST)
{
  static const rchar * const modes[] = { "fast", "slow", NULL };
  RArgParser * parser = r_arg_parser_new ("mytool", NULL);
  RArgParseCtx * ctx;
  RArgParseResult res;
  rchar ** strv, ** argv;
  rchar * help, * val;
  int argc;

  r_assert (r_arg_parser_add_option_entry (parser, "mode", 'm',
        R_ARG_OPTION_TYPE_STRING, R_ARG_OPTION_FLAG_NONE, "the mode", NULL));
  r_assert (r_arg_parser_add_option_entry (parser, "verbose", 'v',
        R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_NONE, "noisy", NULL));

  r_assert (r_arg_parser_set_option_choices (parser, "mode", modes));
  /* Unknown option and argument-less options are rejected. */
  r_assert (!r_arg_parser_set_option_choices (parser, "nope", modes));
  r_assert (!r_arg_parser_set_option_choices (parser, "verbose", modes));

  /* Accepted value. */
  strv = argv = r_strv_new ("prog", "--mode=fast", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, RARGPARSE_ERR_FLAGS,
          &argc, (const rchar ***)&argv, &res)), !=, NULL);
  r_assert_cmpstr ((val = r_arg_parse_ctx_get_option_string (ctx, "mode")), ==, "fast");
  r_free (val);
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  /* Rejected value, with an explanatory error listing the set. */
  strv = argv = r_strv_new ("prog", "--mode=wat", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr (r_arg_parser_parse (parser, RARGPARSE_ERR_FLAGS,
          &argc, (const rchar ***)&argv, &res), ==, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_VALUE_ERROR);
  r_assert_cmpstr (r_arg_parser_get_error (parser), ==,
      "invalid value 'wat' for option '--mode' (allowed: fast, slow)");
  r_strv_free (strv);

  /* Help shows the set as the value placeholder. */
  r_assert_cmpptr ((help = r_arg_parser_get_help (parser, R_ARG_PARSE_FLAG_NONE, NULL)), !=, NULL);
  r_assert_cmpptr (r_strstr (help, "--mode={fast,slow}"), !=, NULL);
  r_free (help);

  /* NULL clears the restriction. */
  r_assert (r_arg_parser_set_option_choices (parser, "mode", NULL));
  strv = argv = r_strv_new ("prog", "--mode=anything", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, RARGPARSE_ERR_FLAGS,
          &argc, (const rchar ***)&argv, &res)), !=, NULL);
  r_assert_cmpstr ((val = r_arg_parse_ctx_get_option_string (ctx, "mode")), ==, "anything");
  r_free (val);
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, choices_positional, RTEST_FAST)
{
  static const rchar * const colors[] = { "red", "green", NULL };
  RArgParser * parser = r_arg_parser_new ("mytool", NULL);
  RArgParseResult res;
  rchar ** strv, ** argv;
  int argc;

  r_assert (r_arg_parser_add_option_entry (parser, "color", 0,
        R_ARG_OPTION_TYPE_STRING, R_ARG_OPTION_FLAG_POSITIONAL, "a color", NULL));
  r_assert (r_arg_parser_set_option_choices (parser, "color", colors));

  strv = argv = r_strv_new ("prog", "blue", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr (r_arg_parser_parse (parser, RARGPARSE_ERR_FLAGS,
          &argc, (const rchar ***)&argv, &res), ==, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_VALUE_ERROR);
  r_assert_cmpstr (r_arg_parser_get_error (parser), ==,
      "invalid value 'blue' for argument 'COLOR' (allowed: red, green)");
  r_strv_free (strv);

  /* The Arguments help section lists the allowed set. */
  {
    rchar * help = r_arg_parser_get_help (parser, R_ARG_PARSE_FLAG_NONE, NULL);
    r_assert_cmpptr (help, !=, NULL);
    r_assert_cmpptr (r_strstr (help, "(one of: red, green)"), !=, NULL);
    r_free (help);
  }

  r_arg_parser_unref (parser);
}
RTEST_END;

static rboolean
rargparse_cb_even (const rchar * longarg, const rchar * value, rpointer user)
{
  int * captured = user;
  const rchar * end;
  RStrParse err;
  int v;

  r_assert_cmpstr (longarg, ==, "num");   /* the option name is threaded through */
  v = r_str_to_int (value, &end, 0, &err);
  if (err != R_STR_PARSE_OK || (v & 1) != 0)  /* accept even ints only */
    return FALSE;
  if (captured != NULL)
    *captured = v;
  return TRUE;
}

RTEST (rargparse, callback, RTEST_FAST)
{
  RArgParser * parser = r_arg_parser_new ("mytool", NULL);
  RArgParseCtx * ctx;
  RArgParseResult res;
  rchar ** strv, ** argv;
  int argc;
  int captured = -1;

  r_assert (r_arg_parser_add_option_entry (parser, "num", 'n',
        R_ARG_OPTION_TYPE_STRING, R_ARG_OPTION_FLAG_NONE, "an even number", NULL));
  r_assert (r_arg_parser_set_option_callback (parser, "num", rargparse_cb_even, &captured));
  /* Unknown option is rejected. */
  r_assert (!r_arg_parser_set_option_callback (parser, "nope", rargparse_cb_even, NULL));

  /* Accepted, and the value is captured through the user pointer. */
  strv = argv = r_strv_new ("prog", "--num=4", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, RARGPARSE_ERR_FLAGS,
          &argc, (const rchar ***)&argv, &res)), !=, NULL);
  r_assert_cmpint (captured, ==, 4);
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  /* Rejected; user pointer is left untouched. */
  captured = -1;
  strv = argv = r_strv_new ("prog", "--num=5", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr (r_arg_parser_parse (parser, RARGPARSE_ERR_FLAGS,
          &argc, (const rchar ***)&argv, &res), ==, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_VALUE_ERROR);
  r_assert_cmpstr (r_arg_parser_get_error (parser), ==, "invalid value '5' for option '--num'");
  r_assert_cmpint (captured, ==, -1);
  r_strv_free (strv);

  /* Clearing the callback removes the restriction. */
  r_assert (r_arg_parser_set_option_callback (parser, "num", NULL, NULL));
  strv = argv = r_strv_new ("prog", "--num=5", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, RARGPARSE_ERR_FLAGS,
          &argc, (const rchar ***)&argv, &res)), !=, NULL);
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, mutex, RTEST_FAST)
{
  static const rchar * const verbosity[] = { "quiet", "verbose", NULL };
  static const rchar * const fmt[] = { "json", "xml", NULL };
  static const rchar * const unknown[] = { "quiet", "nope", NULL };
  static const rchar * const single[] = { "quiet", NULL };
  RArgParser * parser = r_arg_parser_new ("mytool", NULL);
  RArgParseCtx * ctx;
  RArgParseResult res;
  rchar ** strv, ** argv;
  rchar * help;
  int argc;

  r_assert (r_arg_parser_add_option_entry (parser, "quiet", 'q',
        R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_NONE, "be quiet", NULL));
  r_assert (r_arg_parser_add_option_entry (parser, "verbose", 'v',
        R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_NONE, "be noisy", NULL));
  r_assert (r_arg_parser_add_option_entry (parser, "json", 0,
        R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_NONE, "json output", NULL));
  r_assert (r_arg_parser_add_option_entry (parser, "xml", 0,
        R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_NONE, "xml output", NULL));

  r_assert (r_arg_parser_add_mutex_group (parser, verbosity, FALSE));
  r_assert (r_arg_parser_add_mutex_group (parser, fmt, TRUE));
  /* Group validation: unknown member / fewer than two members. */
  r_assert (!r_arg_parser_add_mutex_group (parser, unknown, FALSE));
  r_assert (!r_arg_parser_add_mutex_group (parser, single, FALSE));

  /* A lone optional member plus the required choice: OK. */
  strv = argv = r_strv_new ("prog", "-q", "--json", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, RARGPARSE_ERR_FLAGS,
          &argc, (const rchar ***)&argv, &res)), !=, NULL);
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  /* Empty optional group is fine (only the required group must be met). */
  strv = argv = r_strv_new ("prog", "--xml", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, RARGPARSE_ERR_FLAGS,
          &argc, (const rchar ***)&argv, &res)), !=, NULL);
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  /* Two members of the optional group: conflict. */
  strv = argv = r_strv_new ("prog", "-q", "-v", "--json", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr (r_arg_parser_parse (parser, RARGPARSE_ERR_FLAGS,
          &argc, (const rchar ***)&argv, &res), ==, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_MUTUALLY_EXCLUSIVE);
  r_assert_cmpstr (r_arg_parser_get_error (parser), ==,
      "options '--quiet' and '--verbose' are mutually exclusive");
  r_strv_free (strv);

  /* Required group with no member given: missing. */
  strv = argv = r_strv_new ("prog", "-q", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr (r_arg_parser_parse (parser, RARGPARSE_ERR_FLAGS,
          &argc, (const rchar ***)&argv, &res), ==, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_MISSING_OPTION);
  r_assert_cmpstr (r_arg_parser_get_error (parser), ==,
      "one of --json, --xml is required");
  r_strv_free (strv);

  /* Help synopsis shows both groups. */
  r_assert_cmpptr ((help = r_arg_parser_get_help (parser, R_ARG_PARSE_FLAG_NONE, NULL)), !=, NULL);
  r_assert_cmpptr (r_strstr (help, "[--quiet | --verbose]"), !=, NULL);
  r_assert_cmpptr (r_strstr (help, "(--json | --xml)"), !=, NULL);
  r_free (help);

  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, permute, RTEST_FAST)
{
  RArgParser * parser = r_arg_parser_new ("mytool", NULL);
  RArgParseCtx * ctx;
  RArgParseResult res;
  rchar ** strv, ** argv;
  rchar * sv;
  int argc;

  r_assert (r_arg_parser_add_option_entry (parser, "verbose", 'v',
        R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_NONE, "noisy", NULL));
  r_assert (r_arg_parser_add_option_entry (parser, "name", 'n',
        R_ARG_OPTION_TYPE_STRING, R_ARG_OPTION_FLAG_NONE, "a name", NULL));
  r_assert (r_arg_parser_add_option_entry (parser, "file", 0,
        R_ARG_OPTION_TYPE_STRING, R_ARG_OPTION_FLAG_POSITIONAL, "input", NULL));

  /* Strict (default): an option after the positional is left unparsed. */
  strv = argv = r_strv_new ("prog", "f.txt", "--verbose", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, RARGPARSE_ERR_FLAGS,
          &argc, (const rchar ***)&argv, &res)), !=, NULL);
  r_assert (!r_arg_parse_ctx_get_option_bool (ctx, "verbose"));
  r_assert_cmpint (argc, ==, 1);
  r_assert_cmpstr (argv[0], ==, "--verbose");
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  /* PERMUTE: the same option after the positional is now parsed. */
  strv = argv = r_strv_new ("prog", "f.txt", "--verbose", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser,
          RARGPARSE_ERR_FLAGS | R_ARG_PARSE_FLAG_PERMUTE,
          &argc, (const rchar ***)&argv, &res)), !=, NULL);
  r_assert (r_arg_parse_ctx_get_option_bool (ctx, "verbose"));
  r_assert_cmpstr ((sv = r_arg_parse_ctx_get_option_string (ctx, "file")), ==, "f.txt");
  r_free (sv);
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  /* PERMUTE: interleaved options and a separate-arg value after the operand. */
  strv = argv = r_strv_new ("prog", "-v", "f.txt", "-n", "bob", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser,
          RARGPARSE_ERR_FLAGS | R_ARG_PARSE_FLAG_PERMUTE,
          &argc, (const rchar ***)&argv, &res)), !=, NULL);
  r_assert (r_arg_parse_ctx_get_option_bool (ctx, "verbose"));
  r_assert_cmpstr ((sv = r_arg_parse_ctx_get_option_string (ctx, "name")), ==, "bob");
  r_free (sv);
  r_assert_cmpstr ((sv = r_arg_parse_ctx_get_option_string (ctx, "file")), ==, "f.txt");
  r_free (sv);
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  /* PERMUTE: -- still ends option scanning; what follows is an operand. */
  strv = argv = r_strv_new ("prog", "--", "--verbose", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser,
          RARGPARSE_ERR_FLAGS | R_ARG_PARSE_FLAG_PERMUTE,
          &argc, (const rchar ***)&argv, &res)), !=, NULL);
  r_assert (!r_arg_parse_ctx_get_option_bool (ctx, "verbose"));
  r_assert_cmpstr ((sv = r_arg_parse_ctx_get_option_string (ctx, "file")), ==, "--verbose");
  r_free (sv);
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, permute_command, RTEST_FAST)
{
  RArgParser * parser = r_arg_parser_new ("mytool", NULL);
  RArgParser * cmd;
  RArgParseCtx * ctx, * sub;
  RArgParseResult res;
  rchar ** strv, ** argv;
  rchar * sv;
  int argc;

  r_assert_cmpptr ((cmd = r_arg_parser_add_command (parser, "build", "build it")), !=, NULL);
  r_assert (r_arg_parser_add_option_entry (cmd, "fast", 'x',
        R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_NONE, "go fast", NULL));
  r_assert (r_arg_parser_add_option_entry (cmd, "target", 0,
        R_ARG_OPTION_TYPE_STRING, R_ARG_OPTION_FLAG_POSITIONAL, "target", NULL));
  r_arg_parser_unref (cmd);

  /* PERMUTE on a parser with commands keeps the command boundary (it
   * must not parse the sub-command's options at the top level); the
   * sub-command then permutes its own arguments. */
  strv = argv = r_strv_new ("prog", "build", "out.bin", "-x", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser,
          RARGPARSE_ERR_FLAGS | R_ARG_PARSE_FLAG_PERMUTE,
          &argc, (const rchar ***)&argv, &res)), !=, NULL);
  r_assert_cmpstr (r_arg_parse_ctx_get_command (ctx), ==, "build");
  r_assert_cmpptr ((sub = r_arg_parse_ctx_get_command_ctx (ctx)), !=, NULL);
  r_assert (r_arg_parse_ctx_get_option_bool (sub, "fast"));
  r_assert_cmpstr ((sv = r_arg_parse_ctx_get_option_string (sub, "target")), ==, "out.bin");
  r_free (sv);
  r_arg_parse_ctx_unref (sub);
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, get_value, RTEST_FAST)
{
  static RArgOptionEntry entries[] = {
    { "foo", 'f', R_ARG_OPTION_TYPE_STRING, R_ARG_OPTION_FLAG_NONE, "Do foo", NULL, NULL },
    { "bar", 'b', R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_NONE, "Do bar", NULL, NULL },
  };
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  RArgParseCtx * ctx;
  rchar ** strv, ** argv, * foo = NULL;
  rboolean bar;
  int argc;

  r_assert (r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)));

  strv = argv = r_strv_new ("rlibtest", "--foo", "42", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);

  r_assert (!r_arg_parse_ctx_get_option_value (ctx, "dummy", R_ARG_OPTION_TYPE_NONE, &foo));
  r_assert (!r_arg_parse_ctx_get_option_value (ctx, "foo", R_ARG_OPTION_TYPE_INT, &foo));
  r_assert (r_arg_parse_ctx_get_option_value (ctx, "foo", R_ARG_OPTION_TYPE_STRING, &foo));
  r_assert_cmpstr (foo, ==, "42"); r_free (foo);

  r_assert (!r_arg_parse_ctx_get_option_value (ctx, "bar", R_ARG_OPTION_TYPE_BOOL, &bar));
  r_assert (!r_arg_parse_ctx_get_option_bool (ctx, "bar"));
  r_arg_parse_ctx_unref (ctx);

  r_arg_parser_unref (parser);
  r_strv_free (strv);
}
RTEST_END;

static rchar rargparse_help_with_cmd_tmpl[] =
  "Usage:\n"
  "  %s [options] <command>\n"
  "%s"
  "\nOptions:\n"
  "%s"
  "\nCommands:\n"
  "%s"
  "%s";

RTEST (rargparse, add_command_should_incl_help, RTEST_FAST)
{
  RArgParser * parser, * cmd;
  rchar * expected, * help, * exe;

  r_assert_cmpptr ((parser = r_arg_parser_new (NULL, NULL)), !=, NULL);

  r_assert_cmpptr (r_arg_parser_add_command (parser, NULL, NULL), ==, NULL);
  r_assert_cmpptr ((cmd = r_arg_parser_add_command (parser, "foo", "bar")), !=, NULL);
  r_arg_parser_unref (cmd);

  r_assert_cmpptr ((exe = r_proc_get_exe_name ()), !=, NULL);

  expected = r_strprintf (rargparse_help_with_cmd_tmpl, exe, "", rargparse_helpopt,
      "  help                          Show this help message and exit\n"
      "  foo                           bar\n", "");
  r_assert_cmpstr ((help = r_arg_parser_get_help (parser, R_ARG_PARSE_FLAG_NONE, NULL)), ==, expected);
  r_free (expected);
  r_free (help);
  r_free (exe);

  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, command_help, RTEST_FAST)
{
  RArgParser * parser, * cmd;
  rchar * expected, * help, * exe, * tmp;

  r_assert_cmpptr ((parser = r_arg_parser_new (NULL, NULL)), !=, NULL);

  r_assert_cmpptr (r_arg_parser_add_command (parser, NULL, NULL), ==, NULL);
  r_assert_cmpptr ((cmd = r_arg_parser_add_command (parser, "foo", "bar")), !=, NULL);

  r_assert_cmpptr ((exe = r_proc_get_exe_name ()), !=, NULL);
  tmp = r_strprintf ("%s foo", exe);
  r_free (exe);
  exe = tmp;

  expected = r_strprintf (rargparse_help_tmpl, exe, "\nbar\n",
      "  -h, --help                    Show this help message and exit\n", "");
  r_assert_cmpstr ((help = r_arg_parser_get_help (cmd, R_ARG_PARSE_FLAG_NONE, NULL)), ==, expected);
  r_free (expected);
  r_free (help);
  r_free (exe);

  r_arg_parser_unref (cmd);
  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, add_command_and_parse, RTEST_FAST)
{
  RArgParser * parser, * cmd;
  rchar ** strv, ** argv/*, * foo*/ = NULL;
  int argc;
  RArgParseCtx * ctx, * cmdctx;
  RArgParseResult res;

  r_assert_cmpptr ((parser = r_arg_parser_new (NULL, NULL)), !=, NULL);

  r_assert_cmpptr ((cmd = r_arg_parser_add_command (parser, "foo", "bar")), !=, NULL);
  r_arg_parser_unref (cmd);

  strv = argv = r_strv_new ("rlibtest", "--foo", "--bar", "0", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, &res)), ==, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_UNKNOWN_OPTION);
  r_strv_free (strv);

  strv = argv = r_strv_new ("rlibtest", "foo", "0", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, &res)), !=, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_OK);
  r_assert_cmpint (argc, ==, 1);
  r_assert_cmpint (r_arg_parse_ctx_option_count (ctx), ==, 0);
  r_assert (!r_arg_parse_ctx_get_option_bool (ctx, "foo"));
  r_assert_cmpstr (r_arg_parse_ctx_get_command (ctx), ==, "foo");
  r_assert_cmpptr ((cmdctx = r_arg_parse_ctx_get_command_ctx (ctx)), !=, NULL);
  r_assert_cmpint (r_arg_parse_ctx_option_count (cmdctx), ==, 0);
  r_arg_parse_ctx_unref (cmdctx);

  r_arg_parse_ctx_unref (ctx);
  r_arg_parser_unref (parser);
  r_strv_free (strv);
}
RTEST_END;


RTEST (rargparse, default_value_used_when_absent, RTEST_FAST)
{
  static RArgOptionEntry entries[] = {
    { "num",  0, R_ARG_OPTION_TYPE_INT,    R_ARG_OPTION_FLAG_NONE, "Integer",   NULL, "42" },
    { "big",  0, R_ARG_OPTION_TYPE_INT64,  R_ARG_OPTION_FLAG_NONE, "Integer64", NULL, "1234567890123" },
    { "d",    0, R_ARG_OPTION_TYPE_DOUBLE, R_ARG_OPTION_FLAG_NONE, "Double",    NULL, "3.14" },
    { "s",    0, R_ARG_OPTION_TYPE_STRING, R_ARG_OPTION_FLAG_NONE, "String",    NULL, "hello" },
    { "f",    0, R_ARG_OPTION_TYPE_FILENAME, R_ARG_OPTION_FLAG_NONE, "Filename",NULL, "/tmp/x" },
  };
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  RArgParseCtx * ctx;
  rchar ** strv = r_strv_new ("rlibtest", NULL);
  rchar ** argv = strv;
  int argc = 1;
  rchar * tmp;

  r_assert (r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)));
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);

  /* Nothing was actually provided on the command line. */
  r_assert (!r_arg_parse_ctx_has_option (ctx, "num"));
  r_assert (!r_arg_parse_ctx_has_option (ctx, "big"));
  r_assert (!r_arg_parse_ctx_has_option (ctx, "d"));
  r_assert (!r_arg_parse_ctx_has_option (ctx, "s"));
  r_assert (!r_arg_parse_ctx_has_option (ctx, "f"));
  r_assert_cmpint (r_arg_parse_ctx_option_count (ctx), ==, 0);

  /* But the getters return the per-entry defval. */
  r_assert_cmpint (r_arg_parse_ctx_get_option_int (ctx, "num"), ==, 42);
  r_assert_cmpint (r_arg_parse_ctx_get_option_int64 (ctx, "big"), ==, RINT64_CONSTANT (1234567890123));
  r_assert_cmpdouble (r_arg_parse_ctx_get_option_double (ctx, "d"), ==, 3.14);
  r_assert_cmpstr ((tmp = r_arg_parse_ctx_get_option_string (ctx, "s")), ==, "hello");
  r_free (tmp);
  r_assert_cmpstr ((tmp = r_arg_parse_ctx_get_option_filename (ctx, "f")), ==, "/tmp/x");
  r_free (tmp);

  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);
  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, default_value_overridden_when_present, RTEST_FAST)
{
  static RArgOptionEntry entries[] = {
    { "num", 'n', R_ARG_OPTION_TYPE_INT,    R_ARG_OPTION_FLAG_NONE, "Integer", NULL, "42" },
    { "s",    0,  R_ARG_OPTION_TYPE_STRING, R_ARG_OPTION_FLAG_NONE, "String",  NULL, "hello" },
  };
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  RArgParseCtx * ctx;
  rchar ** strv = r_strv_new ("rlibtest", "-n", "7", "--s", "world", NULL);
  rchar ** argv = strv;
  int argc = (int) r_strv_len (strv);
  rchar * tmp;

  r_assert (r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)));
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);

  r_assert (r_arg_parse_ctx_has_option (ctx, "num"));
  r_assert (r_arg_parse_ctx_has_option (ctx, "s"));
  /* User value wins over defval. */
  r_assert_cmpint (r_arg_parse_ctx_get_option_int (ctx, "num"), ==, 7);
  r_assert_cmpstr ((tmp = r_arg_parse_ctx_get_option_string (ctx, "s")), ==, "world");
  r_free (tmp);

  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);
  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, no_default_returns_zero, RTEST_FAST)
{
  /* Pre-defval behaviour: missing options return the type's zero value.
   * Verify defval = NULL preserves it. */
  static RArgOptionEntry entries[] = {
    { "num", 0, R_ARG_OPTION_TYPE_INT,    R_ARG_OPTION_FLAG_NONE, "Integer", NULL, NULL },
    { "s",   0, R_ARG_OPTION_TYPE_STRING, R_ARG_OPTION_FLAG_NONE, "String",  NULL, NULL },
  };
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  RArgParseCtx * ctx;
  rchar ** strv = r_strv_new ("rlibtest", NULL);
  rchar ** argv = strv;
  int argc = 1;

  r_assert (r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)));
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);

  r_assert_cmpint (r_arg_parse_ctx_get_option_int (ctx, "num"), ==, 0);
  r_assert_cmpptr (r_arg_parse_ctx_get_option_string (ctx, "s"), ==, NULL);

  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);
  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, default_value_ignored_for_bool, RTEST_FAST)
{
  /* BOOL ("NONE") options have no string value -- defval is meaningless and
   * the entry init should warn and drop it. */
  static RArgOptionEntry entries[] = {
    { "foo", 0, R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_NONE, "Bool", NULL, "true" },
  };
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  RArgParseCtx * ctx;
  rchar ** strv = r_strv_new ("rlibtest", NULL);
  rchar ** argv = strv;
  int argc = 1;
  rboolean res;

  r_assert_logs_level (
      res = r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)),
      R_LOG_LEVEL_WARNING);
  r_assert (res);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);

  /* defval dropped: --foo absent -> FALSE, same as if no default had been set. */
  r_assert (!r_arg_parse_ctx_get_option_bool (ctx, "foo"));

  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);
  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, default_value_clears_required, RTEST_FAST)
{
  /* REQUIRED + defval is incoherent -- the defval makes the option not
   * actually required. Entry init warns and clears REQUIRED so the
   * required-options check at parse time passes even though the option
   * wasn't on the command line. */
  static RArgOptionEntry entries[] = {
    { "num", 0, R_ARG_OPTION_TYPE_INT, R_ARG_OPTION_FLAG_REQUIRED, "Integer", NULL, "42" },
  };
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  RArgParseCtx * ctx;
  rchar ** strv = r_strv_new ("rlibtest", NULL);
  rchar ** argv = strv;
  int argc = 1;
  rboolean res;

  r_assert_logs_level (
      res = r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)),
      R_LOG_LEVEL_WARNING);
  r_assert (res);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  r_assert_cmpint (r_arg_parse_ctx_get_option_int (ctx, "num"), ==, 42);

  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);
  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, default_value_in_help, RTEST_FAST)
{
  static RArgOptionEntry entries[] = {
    { "num", 'n', R_ARG_OPTION_TYPE_INT,    R_ARG_OPTION_FLAG_NONE, "Integer", "NUM",  "42" },
    { "s",   0,   R_ARG_OPTION_TYPE_STRING, R_ARG_OPTION_FLAG_NONE, "String",  NULL,   "hi" },
    { "plain", 0, R_ARG_OPTION_TYPE_INT,    R_ARG_OPTION_FLAG_NONE, "No default", NULL, NULL },
  };
  const rchar * args_help =
    "  -n, --num=NUM                 Integer [default: 42]\n"
    "  --s=STRING                    String [default: hi]\n"
    "  --plain=VALUE                 No default\n";
  rchar * expected, * help, * exe;
  RArgParser * parser = r_arg_parser_new (NULL, NULL);

  r_assert_cmpptr ((exe = r_proc_get_exe_name ()), !=, NULL);
  r_assert (r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)));
  expected = r_strprintf (rargparse_help_tmpl, exe, "", rargparse_helpopt, args_help);
  r_assert_cmpstr ((help = r_arg_parser_get_help (parser, R_ARG_PARSE_FLAG_NONE, NULL)), ==, expected);
  r_free (expected);
  r_free (help);
  r_free (exe);

  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, positional_bind, RTEST_FAST)
{
  static RArgOptionEntry entries[] = {
    { "outfile", 0, R_ARG_OPTION_TYPE_FILENAME,
      R_ARG_OPTION_FLAG_POSITIONAL, "Output file", "OUTFILE", NULL },
  };
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  RArgParseCtx * ctx;
  rchar ** strv = r_strv_new ("rlibtest", "/tmp/out.txt", NULL);
  rchar ** argv = strv;
  int argc = (int) r_strv_len (strv);
  rchar * tmp;

  r_assert (r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)));
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  r_assert_cmpint (argc, ==, 0);
  r_assert (r_arg_parse_ctx_has_option (ctx, "outfile"));
  r_assert_cmpstr ((tmp = r_arg_parse_ctx_get_option_filename (ctx, "outfile")), ==, "/tmp/out.txt");
  r_free (tmp);

  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);
  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, positional_multiple_in_order, RTEST_FAST)
{
  static RArgOptionEntry entries[] = {
    { "src",  0, R_ARG_OPTION_TYPE_STRING, R_ARG_OPTION_FLAG_POSITIONAL, "Source", "SRC", NULL },
    { "dst",  0, R_ARG_OPTION_TYPE_STRING, R_ARG_OPTION_FLAG_POSITIONAL, "Destination", "DST", NULL },
  };
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  RArgParseCtx * ctx;
  rchar ** strv = r_strv_new ("rlibtest", "a.txt", "b.txt", NULL);
  rchar ** argv = strv;
  int argc = (int) r_strv_len (strv);
  rchar * tmp;

  r_assert (r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)));
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  r_assert_cmpstr ((tmp = r_arg_parse_ctx_get_option_string (ctx, "src")), ==, "a.txt");
  r_free (tmp);
  r_assert_cmpstr ((tmp = r_arg_parse_ctx_get_option_string (ctx, "dst")), ==, "b.txt");
  r_free (tmp);

  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);
  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, positional_options_then_positional, RTEST_FAST)
{
  static RArgOptionEntry entries[] = {
    { "verbose", 'v', R_ARG_OPTION_TYPE_NONE,     R_ARG_OPTION_FLAG_NONE, "Verbose", NULL, NULL },
    { "n",        0,  R_ARG_OPTION_TYPE_INT,      R_ARG_OPTION_FLAG_NONE, "Count",   NULL, NULL },
    { "outfile",  0,  R_ARG_OPTION_TYPE_FILENAME, R_ARG_OPTION_FLAG_POSITIONAL, "Output", "OUT", NULL },
  };
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  RArgParseCtx * ctx;
  rchar ** strv = r_strv_new ("rlibtest", "-v", "--n", "3", "out.txt", NULL);
  rchar ** argv = strv;
  int argc = (int) r_strv_len (strv);
  rchar * tmp;

  r_assert (r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)));
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  r_assert (r_arg_parse_ctx_get_option_bool (ctx, "verbose"));
  r_assert_cmpint (r_arg_parse_ctx_get_option_int (ctx, "n"), ==, 3);
  r_assert_cmpstr ((tmp = r_arg_parse_ctx_get_option_filename (ctx, "outfile")), ==, "out.txt");
  r_free (tmp);

  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);
  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, positional_missing_required, RTEST_FAST)
{
  static RArgOptionEntry entries[] = {
    { "outfile", 0, R_ARG_OPTION_TYPE_FILENAME,
      R_ARG_OPTION_FLAG_POSITIONAL, "Output", "OUT", NULL },
  };
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  RArgParseCtx * ctx;
  rchar ** strv = r_strv_new ("rlibtest", NULL);
  rchar ** argv = strv;
  int argc = 1;
  RArgParseResult res;

  r_assert (r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)));
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser,
          R_ARG_PARSE_FLAG_DONT_EXIT | R_ARG_PARSE_FLAG_DONT_PRINT_STDOUT,
          &argc, (const rchar ***)&argv, &res)), ==, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_MISSING_OPTION);

  r_strv_free (strv);
  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, positional_default_used_when_absent, RTEST_FAST)
{
  static RArgOptionEntry entries[] = {
    { "outfile", 0, R_ARG_OPTION_TYPE_FILENAME,
      R_ARG_OPTION_FLAG_POSITIONAL, "Output", "OUT", "/tmp/default" },
  };
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  RArgParseCtx * ctx;
  rchar ** strv = r_strv_new ("rlibtest", NULL);
  rchar ** argv = strv;
  int argc = 1;
  rchar * tmp;

  r_assert (r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)));
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  r_assert (!r_arg_parse_ctx_has_option (ctx, "outfile"));
  r_assert_cmpstr ((tmp = r_arg_parse_ctx_get_option_filename (ctx, "outfile")), ==, "/tmp/default");
  r_free (tmp);

  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);
  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, positional_double_dash_terminator, RTEST_FAST)
{
  static RArgOptionEntry entries[] = {
    { "verbose", 'v', R_ARG_OPTION_TYPE_NONE,   R_ARG_OPTION_FLAG_NONE, "Verbose", NULL, NULL },
    { "name",     0,  R_ARG_OPTION_TYPE_STRING, R_ARG_OPTION_FLAG_POSITIONAL, "Name", "NAME", NULL },
  };
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  RArgParseCtx * ctx;
  rchar ** strv = r_strv_new ("rlibtest", "-v", "--", "--something-that-looks-like-an-option", NULL);
  rchar ** argv = strv;
  int argc = (int) r_strv_len (strv);
  rchar * tmp;

  r_assert (r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)));
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  r_assert (r_arg_parse_ctx_get_option_bool (ctx, "verbose"));
  r_assert_cmpstr ((tmp = r_arg_parse_ctx_get_option_string (ctx, "name")),
      ==, "--something-that-looks-like-an-option");
  r_free (tmp);

  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);
  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, positional_type_checked, RTEST_FAST)
{
  static RArgOptionEntry entries[] = {
    { "count", 0, R_ARG_OPTION_TYPE_INT,
      R_ARG_OPTION_FLAG_POSITIONAL, "Count", "N", NULL },
  };
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  RArgParseCtx * ctx;
  rchar ** strv;
  rchar ** argv;
  int argc;
  RArgParseResult res;

  r_assert (r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)));

  strv = argv = r_strv_new ("rlibtest", "42", NULL);
  argc = (int) r_strv_len (strv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, &res)), !=, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_OK);
  r_assert_cmpint (r_arg_parse_ctx_get_option_int (ctx, "count"), ==, 42);
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  strv = argv = r_strv_new ("rlibtest", "not-a-number", NULL);
  argc = (int) r_strv_len (strv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser,
          R_ARG_PARSE_FLAG_DONT_EXIT | R_ARG_PARSE_FLAG_DONT_PRINT_STDOUT,
          &argc, (const rchar ***)&argv, &res)), ==, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_VALUE_ERROR);
  r_strv_free (strv);

  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, positional_type_none_rejected, RTEST_FAST)
{
  static RArgOptionEntry bad[] = {
    { "outfile", 0, R_ARG_OPTION_TYPE_NONE,
      R_ARG_OPTION_FLAG_POSITIONAL, "Output", NULL, NULL },
  };
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  r_assert (!r_arg_parser_add_option_entries (parser, bad, R_N_ELEMENTS (bad)));
  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, positional_shortarg_warned, RTEST_FAST)
{
  static RArgOptionEntry entries[] = {
    { "outfile", 'o', R_ARG_OPTION_TYPE_FILENAME,
      R_ARG_OPTION_FLAG_POSITIONAL, "Output", "OUT", NULL },
  };
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  rboolean res;
  r_assert_logs_level (
      res = r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)),
      R_LOG_LEVEL_WARNING);
  r_assert (res);
  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, positional_in_help, RTEST_FAST)
{
  static RArgOptionEntry entries[] = {
    { "src", 0, R_ARG_OPTION_TYPE_STRING,
      R_ARG_OPTION_FLAG_POSITIONAL, "Source file", "SRC", NULL },
    { "dst", 0, R_ARG_OPTION_TYPE_STRING,
      R_ARG_OPTION_FLAG_POSITIONAL, "Destination", "DST", "/tmp/d" },
  };
  static const rchar * help_tmpl =
    "Usage:\n"
    "  %s [options] SRC [DST]\n"
    "\nOptions:\n"
    "%s"
    "\nArguments:\n"
    "  SRC                           Source file\n"
    "  DST                           Destination [default: /tmp/d]\n";
  rchar * expected, * help, * exe;
  RArgParser * parser = r_arg_parser_new (NULL, NULL);

  r_assert_cmpptr ((exe = r_proc_get_exe_name ()), !=, NULL);
  r_assert (r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)));
  expected = r_strprintf (help_tmpl, exe, rargparse_helpopt);
  r_assert_cmpstr ((help = r_arg_parser_get_help (parser, R_ARG_PARSE_FLAG_NONE, NULL)), ==, expected);
  r_free (expected);
  r_free (help);
  r_free (exe);

  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, required_without_default_still_required, RTEST_FAST)
{
  /* Sanity-check: defval=NULL + REQUIRED still rejects parses that miss
   * the option, so we haven't accidentally weakened the required check. */
  static RArgOptionEntry entries[] = {
    { "num", 0, R_ARG_OPTION_TYPE_INT, R_ARG_OPTION_FLAG_REQUIRED, "Integer", NULL, NULL },
  };
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  RArgParseCtx * ctx;
  rchar ** strv = r_strv_new ("rlibtest", NULL);
  rchar ** argv = strv;
  int argc = 1;
  RArgParseResult res;

  r_assert (r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)));
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser,
          R_ARG_PARSE_FLAG_DONT_EXIT | R_ARG_PARSE_FLAG_DONT_PRINT_STDOUT,
          &argc, (const rchar ***)&argv, &res)), ==, NULL);
  r_assert_cmpint (res, ==, R_ARG_PARSE_MISSING_OPTION);

  r_strv_free (strv);
  r_arg_parser_unref (parser);
}
RTEST_END;

RTEST (rargparse, parse_string_array, RTEST_FAST)
{
  static RArgOptionEntry entries[] = {
    { "filter", 'f', R_ARG_OPTION_TYPE_STRING_ARRAY, R_ARG_OPTION_FLAG_NONE,
        "Repeatable filter", NULL, NULL },
  };
  RArgParser * parser = r_arg_parser_new (NULL, NULL);
  RArgParseCtx * ctx;
  rchar ** strv, ** argv, ** got;
  int argc;

  r_assert (r_arg_parser_add_option_entries (parser, entries, R_N_ELEMENTS (entries)));

  /* Absent option yields a NULL array. */
  strv = argv = r_strv_new ("rlibtest", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  r_assert_cmpptr (r_arg_parse_ctx_get_option_string_array (ctx, "filter"),
      ==, NULL);
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  /* Single occurrence yields a one-entry array. */
  strv = argv = r_strv_new ("rlibtest", "-f", "alpha", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  got = r_arg_parse_ctx_get_option_string_array (ctx, "filter");
  r_assert_cmpptr (got, !=, NULL);
  r_assert_cmpuint (r_strv_len (got), ==, 1);
  r_assert_cmpstr (got[0], ==, "alpha");
  r_strv_free (got);
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  /* Multiple occurrences accumulate in argv order, mixing short and
   * long, with and without =. */
  strv = argv = r_strv_new ("rlibtest", "-f", "alpha", "--filter=beta",
      "--filter", "gamma", "-f=delta", NULL);
  argc = (int) r_strv_len (argv);
  r_assert_cmpptr ((ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_NONE,
          &argc, (const rchar ***)&argv, NULL)), !=, NULL);
  got = r_arg_parse_ctx_get_option_string_array (ctx, "filter");
  r_assert_cmpptr (got, !=, NULL);
  r_assert_cmpuint (r_strv_len (got), ==, 4);
  r_assert_cmpstr (got[0], ==, "alpha");
  r_assert_cmpstr (got[1], ==, "beta");
  r_assert_cmpstr (got[2], ==, "gamma");
  r_assert_cmpstr (got[3], ==, "delta");
  r_strv_free (got);
  r_arg_parse_ctx_unref (ctx);
  r_strv_free (strv);

  r_arg_parser_unref (parser);
}
RTEST_END;

static rboolean
r_test_arg_callback (const rchar * longarg, const rchar * value, rpointer user)
{
  (void) longarg;
  (void) value;
  (*(ruint *) user)++;
  return TRUE;
}

static const rchar * const r_test_arg_colors[] = { "red", "green", NULL };
static const rchar * const r_test_arg_excluding[] = { "color", "level", NULL };

/* NULL if there is no memory for any part of it. */
static RArgParser *
r_test_arg_parser_new (ruint * called)
{
  RArgParser * ret, * cmd = NULL;

  if ((ret = r_arg_parser_new ("app", "1.0")) == NULL)
    return NULL;
  if (r_arg_parser_add_option_entry (ret, "filter", 'f', R_ARG_OPTION_TYPE_STRING_ARRAY,
        R_ARG_OPTION_FLAG_NONE, "filters", NULL) &&
      r_arg_parser_add_option_entry (ret, "verbose", 'v', R_ARG_OPTION_TYPE_COUNTER,
        R_ARG_OPTION_FLAG_NONE, "more output", NULL) &&
      r_arg_parser_add_option_entry (ret, "color", 'c', R_ARG_OPTION_TYPE_STRING,
        R_ARG_OPTION_FLAG_NONE, "a color", NULL) &&
      r_arg_parser_add_option_entry (ret, "level", 'l', R_ARG_OPTION_TYPE_INT,
        R_ARG_OPTION_FLAG_NONE, "a level", NULL) &&
      r_arg_parser_set_option_choices (ret, "color", r_test_arg_colors) &&
      r_arg_parser_set_option_callback (ret, "color", r_test_arg_callback, called) &&
      r_arg_parser_add_mutex_group (ret, r_test_arg_excluding, FALSE) &&
      (cmd = r_arg_parser_add_command (ret, "run", "runs it")) != NULL) {
    r_arg_parser_unref (cmd);
    return ret;
  }

  r_arg_parser_unref (ret);
  return NULL;
}

static const ruint r_test_arg_oom_max[] = { 1, RUINT_MAX };

/* A parser that has forgotten about an option or what goes for it is none, and so are
 * options that were given but are missing. */
RTEST_LOOP (rargparse, out_of_memory, RTEST_FAST, 0, R_N_ELEMENTS (r_test_arg_oom_max))
{
  static const rchar * const args[] = { "app", "-f", "a", "-vv", "--filter=b", "-c", "red", "run", NULL };
  const rchar * argv[R_N_ELEMENTS (args)], ** argvp;
  RArgParser * parser;
  RArgParseCtx * ctx;
  RArgParseResult res;
  rchar ** filters;
  ruint n = 0, failed, called = 0;
  rsize i;
  int argc;

  r_test_oom_install ();
  r_test_oom_max = r_test_arg_oom_max[__i];
  do {
    r_test_oom_arm (n++);
    parser = r_test_arg_parser_new (&called);
    failed = r_test_oom_disarm ();
    r_assert_cmpint (parser == NULL, ==, failed > 0);
  } while (failed > 0);

  n = 0;
  do {
    for (i = 0; i < R_N_ELEMENTS (args); i++)
      argv[i] = args[i];
    argvp = argv;
    argc = R_N_ELEMENTS (args) - 1;
    r_test_oom_arm (n++);
    ctx = r_arg_parser_parse (parser, R_ARG_PARSE_FLAG_DONT_EXIT | R_ARG_PARSE_FLAG_DONT_PRINT_STDOUT,
        &argc, &argvp, &res);
    failed = r_test_oom_disarm ();
    r_assert_cmpint (ctx == NULL, ==, failed > 0);
    r_assert_cmpint (res, ==, failed > 0 ? R_ARG_PARSE_OOM : R_ARG_PARSE_OK);
  } while (failed > 0);
  r_assert_cmpuint (called, >, 0);

  n = 0;
  do {
    r_test_oom_arm (n++);
    filters = r_arg_parse_ctx_get_option_string_array (ctx, "filter");
    failed = r_test_oom_disarm ();
    r_assert_cmpint (filters == NULL, ==, failed > 0);
  } while (failed > 0);
  r_test_oom_uninstall ();

  r_assert_cmpuint (r_strv_len (filters), ==, 2);
  r_assert_cmpstr (filters[0], ==, "a");
  r_assert_cmpstr (filters[1], ==, "b");
  r_assert_cmpuint (r_arg_parse_ctx_get_option_count (ctx, "verbose"), ==, 2);
  r_assert_cmpstr (r_arg_parse_ctx_get_command (ctx), ==, "run");
  r_strv_free (filters);
  r_arg_parse_ctx_unref (ctx);
  r_arg_parser_unref (parser);
}
RTEST_END;
