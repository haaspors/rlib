/* RLIB - Convenience library for useful things
 * Copyright (C) 2015  Haakon Sporsheim <haakon.sporsheim@gmail.com>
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
#include "rlib-private.h"
#include <rlib/rargparse.h>

#include <rlib/charset/rascii.h>
#include <rlib/rassert.h>
#include <rlib/rref.h>
#include <rlib/data/rdictionary.h>
#include <rlib/data/rkvptrarray.h>
#include <rlib/data/rlist.h>
#include <rlib/data/rptrarray.h>
#include <rlib/data/rstring.h>
#include <rlib/rlog.h>
#include <rlib/rmem.h>
#include <rlib/os/rproc.h>
#include <rlib/rstr.h>
#include <rlib/os/rtty.h>

#include <stdarg.h>

struct RArgParser
{
  RRef ref;

  rchar * appname;
  rchar * options;
  rchar * version;
  rchar * summary;
  rchar * epilog;

  rchar * errmsg;       /* reason the most recent parse failed, or NULL */

  RArgOptionGroup * main;
  RSList * groups;

  RKVPtrArray commands;

  /* longarg -> (const rchar * const *) allowed-value set, borrowed. */
  RDictionary * choices;
  /* longarg -> owned RArgCallbackReg (custom value handler). */
  RDictionary * callbacks;
  /* owned RArgMutexGroup entries (mutually-exclusive option sets). */
  RPtrArray * mutex;
};

typedef struct {
  const rchar * const * longargs;   /* borrowed, NULL-terminated */
  rboolean required;
} RArgMutexGroup;

static RArgParseCtx *
r_arg_parser_parse_internal (RArgParser * parser, RArgParseFlags flags,
    const rchar * appname, int * argc, const rchar *** argv,
    RArgParseResult * res);

struct RArgParseCtx
{
  RRef ref;

  RArgParser * parser;
  RArgParseFlags flags;

  rchar * appname;
  RDictionary * options;

  rchar * command;
  RArgParseCtx * cmdctx;
};

static void r_arg_parse_ctx_release_string_arrays_in_group (RArgParseCtx * ctx,
    const RArgOptionGroup * group);

static void
r_arg_parse_ctx_free (RArgParseCtx * ctx)
{
  if (ctx->cmdctx)
    r_arg_parse_ctx_unref (ctx->cmdctx);
  r_free (ctx->command);

  /* Per-option STRING_ARRAY storage owns an RPtrArray, which the
   * dictionary itself doesn't release on unref. Walk all option
   * entries and unref any RPtrArray we stored. */
  if (ctx->parser != NULL && ctx->options != NULL) {
    RSList * it;
    r_arg_parse_ctx_release_string_arrays_in_group (ctx, ctx->parser->main);
    for (it = ctx->parser->groups; it != NULL; it = it->next)
      r_arg_parse_ctx_release_string_arrays_in_group (ctx, it->data);
  }

  if (ctx->options != NULL)
    r_dictionary_unref (ctx->options);
  r_free (ctx->appname);

  r_arg_parser_unref (ctx->parser);
  r_free (ctx);
}

static inline RArgParseCtx *
r_arg_parse_ctx_new (RArgParser * parser, RArgParseFlags flags,
    const rchar * appname)
{
  RArgParseCtx * ret;

  if ((ret = r_mem_new0 (RArgParseCtx)) != NULL) {
    r_ref_init (ret, r_arg_parse_ctx_free);

    ret->parser = r_arg_parser_ref (parser);
    ret->flags = flags;
    ret->appname = r_strdup (appname);
    ret->options = r_dictionary_new ();
    if (R_UNLIKELY (ret->options == NULL || (appname != NULL && ret->appname == NULL))) {
      r_arg_parse_ctx_unref (ret);
      return NULL;
    }
  }

  return ret;
}

struct RArgOptionGroup
{
  RRef ref;

  rchar * name;
  rchar * desc;
  rchar * summary;
  rpointer user;
  RDestroyNotify notify;

  RArgOptionEntry * entries;
  rsize count;
};

static void
r_arg_parse_ctx_release_string_arrays_in_group (RArgParseCtx * ctx,
    const RArgOptionGroup * group)
{
  rsize i;
  for (i = 0; i < group->count; i++) {
    if (group->entries[i].type == R_ARG_OPTION_TYPE_STRING_ARRAY) {
      RPtrArray * arr = r_dictionary_lookup (ctx->options,
          group->entries[i].longarg);
      if (arr != NULL)
        r_ptr_array_unref (arr);
    }
  }
}


static void
r_arg_option_group_free (RArgOptionGroup * group)
{
  r_free (group->name);
  r_free (group->desc);
  r_free (group->summary);

  if (group->notify != NULL)
    group->notify (group->user);

  r_free (group->entries);

  r_free (group);
}

static inline RArgOptionGroup *
r_arg_option_group_new_internal (const rchar * name, const rchar * desc,
    const rchar * summary, rpointer user, RDestroyNotify notify)
{
  RArgOptionGroup * ret;
  if (R_LIKELY ((ret = r_mem_new0 (RArgOptionGroup)) != NULL)) {
    r_ref_init (ret, r_arg_option_group_free);

    ret->name = r_strdup (name);
    ret->desc = r_strdup (desc);
    ret->summary = r_strdup (summary);

    if (R_UNLIKELY ((name != NULL && ret->name == NULL) ||
          (desc != NULL && ret->desc == NULL) ||
          (summary != NULL && ret->summary == NULL))) {
      r_arg_option_group_unref (ret);
      return NULL;
    }

    ret->user = user;
    ret->notify = notify;
  }

  return ret;
}

RArgOptionGroup *
r_arg_option_group_new (const rchar * name, const rchar * desc,
    const rchar * summary, rpointer user, RDestroyNotify notify)
{
  if (R_UNLIKELY (name == NULL || name[0] == 0))
    return NULL;

  return r_arg_option_group_new_internal (name, desc, summary, user, notify);
}

static rboolean
r_arg_option_entry_ctx_init (RArgOptionEntry * entry, const RArgOptionEntry * opt)
{
  /* Hard requirements */
  if (opt->longarg == NULL)
    return FALSE;
  if (opt->type >= R_ARG_OPTION_TYPE_COUNT)
    return FALSE;
  if ((opt->flags & R_ARG_OPTION_FLAG_POSITIONAL) &&
      (opt->type == R_ARG_OPTION_TYPE_NONE ||
       opt->type == R_ARG_OPTION_TYPE_COUNTER))
    return FALSE;

  r_memcpy (entry, opt, sizeof (RArgOptionEntry));

  /* Soft requirements */
  if (opt->shortarg == '-' || (opt->shortarg != 0 && !r_ascii_isprint (opt->shortarg))) {
    R_LOG_CAT_WARNING (&rlib_logcat,
        "ignoring incompatible short opt name for --%s", opt->longarg);
    entry->shortarg = 0;
  }
  if ((opt->flags & R_ARG_OPTION_FLAG_POSITIONAL) && opt->shortarg != 0) {
    R_LOG_CAT_WARNING (&rlib_logcat,
        "ignoring short opt name on positional %s", opt->longarg);
    entry->shortarg = 0;
  }
  if (opt->type != R_ARG_OPTION_TYPE_NONE && (opt->flags & R_ARG_OPTION_FLAG_INVERSE)) {
    R_LOG_CAT_WARNING (&rlib_logcat,
        "ignoring incompatible inverse flag for --%s", opt->longarg);
    entry->flags &= ~R_ARG_OPTION_FLAG_INVERSE;
  }
  if (opt->defval != NULL && (opt->type == R_ARG_OPTION_TYPE_NONE ||
        opt->type == R_ARG_OPTION_TYPE_COUNTER)) {
    R_LOG_CAT_WARNING (&rlib_logcat,
        "ignoring default value for argument-less --%s", opt->longarg);
    entry->defval = NULL;
  }
  if (opt->defval != NULL && (opt->flags & R_ARG_OPTION_FLAG_REQUIRED)) {
    R_LOG_CAT_WARNING (&rlib_logcat,
        "clearing required flag for --%s because a default is set", opt->longarg);
    entry->flags &= ~R_ARG_OPTION_FLAG_REQUIRED;
  }
  if ((opt->flags & R_ARG_OPTION_FLAG_POSITIONAL) && opt->defval == NULL)
    entry->flags |= R_ARG_OPTION_FLAG_REQUIRED;

  return TRUE;
}

static RArgOptionEntry *
r_arg_option_group_find_entry_by_shortarg (const RArgOptionGroup * group,
    rchar shortarg)
{
  rsize i;

  for (i = 0; i < group->count; i++) {
    if (group->entries[i].shortarg == shortarg)
      return &group->entries[i];
  }

  return NULL;
}

static RArgOptionEntry *
r_arg_option_group_find_entry_by_longarg (const RArgOptionGroup * group,
    const rchar * longarg)
{
  rsize i, len;
  rchar * eq = r_strchr (longarg, (int)'=');

  if (eq != NULL)
    len = eq - longarg;
  else
    len = r_strlen (longarg);

  for (i = 0; i < group->count; i++) {
    if (r_strcmp_size (longarg, len, group->entries[i].longarg, -1) == 0)
      return &group->entries[i];
  }

  return NULL;
}

static const RArgOptionEntry *
r_arg_option_group_first_missing_required (const RArgOptionGroup * group, RDictionary * options)
{
  rsize i;

  for (i = 0; i < group->count; i++) {
    RArgOptionEntry * opt = &group->entries[i];
    if ((opt->flags & R_ARG_OPTION_FLAG_REQUIRED) &&
        !r_dictionary_contains (options, opt->longarg)) {
      return opt;
    }
  }

  return NULL;
}

static rboolean
r_arg_option_group_has_option (const RArgOptionGroup * group, const RArgOptionEntry * opt)
{
  rsize i;

  if (opt->shortarg != 0) {
    for (i = 0; i < group->count; i++) {
      if (group->entries[i].shortarg == opt->shortarg)
        return TRUE;
      if (r_str_equals (group->entries[i].longarg, opt->longarg))
        return TRUE;
    }
  } else {
    for (i = 0; i < group->count; i++) {
      if (r_str_equals (group->entries[i].longarg, opt->longarg))
        return TRUE;
    }
  }

  return FALSE;
}

rboolean
r_arg_option_group_add_entries (RArgOptionGroup * group,
    const RArgOptionEntry * entries, rsize count)
{
  rpointer mem;
  rsize i;

  if (R_UNLIKELY (entries == NULL))
    return FALSE;

  if ((mem = r_realloc (group->entries, (group->count + count) * sizeof (RArgOptionEntry))) == NULL)
    return FALSE;
  group->entries = mem;

  for (i = 0; i < count; i++) {
    if (r_arg_option_group_has_option (group, &entries[i]) ||
        !r_arg_option_entry_ctx_init (&group->entries[group->count], &entries[i])) {
      group->count -= i;
      return FALSE;
    }

    group->count++;
  }

  return TRUE;
}

rboolean
r_arg_option_group_add_entry (RArgOptionGroup * group,
    const rchar * longarg, rchar shortarg,
    RArgOptionType type, RArgOptionFlags flags,
    const rchar * desc, const rchar * eqname)
{
  const RArgOptionEntry entry = { longarg, shortarg, type, flags, desc, eqname, NULL };
  return r_arg_option_group_add_entries (group, &entry, 1);
}

static const RArgOptionEntry r_arg_version_args[] = {
  { "version",  0, R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_NONE, "Show application version number and exit", NULL, NULL },
};
static const RArgOptionEntry r_arg_help_args[] = {
  { "help",   'h', R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_NONE, "Show this help message and exit", NULL, NULL },
  { "",       '?', R_ARG_OPTION_TYPE_NONE, R_ARG_OPTION_FLAG_HIDDEN, NULL, NULL, NULL },
};

static void
r_arg_parser_free (RArgParser * parser)
{
  if (R_LIKELY (parser != NULL)) {
    r_free (parser->appname);
    r_free (parser->options);
    r_free (parser->version);
    r_free (parser->summary);
    r_free (parser->epilog);
    r_free (parser->errmsg);

    if (parser->main != NULL)
      r_arg_option_group_unref (parser->main);
    r_slist_destroy_full (parser->groups, r_arg_option_group_unref);

    r_kv_ptr_array_clear (&parser->commands);
    if (parser->choices != NULL)
      r_dictionary_unref (parser->choices);
    if (parser->callbacks != NULL)
      r_dictionary_unref (parser->callbacks);
    if (parser->mutex != NULL)
      r_ptr_array_unref (parser->mutex);
    r_free (parser);
  }
}

static void R_ATTR_PRINTF (2, 3)
r_arg_parser_set_error (RArgParser * parser, const rchar * fmt, ...)
{
  va_list args;

  r_free (parser->errmsg);
  va_start (args, fmt);
  parser->errmsg = r_strvprintf (fmt, args);
  va_end (args);
}

RArgParser *
r_arg_parser_new (const rchar * app, const rchar * version)
{
  RArgParser * ret;

  if (R_LIKELY ((ret = r_mem_new0 (RArgParser)) != NULL)) {
    r_ref_init (ret, r_arg_parser_free);

    ret->appname = app != NULL ? r_strdup (app) : r_proc_get_exe_name ();
    ret->options = r_strdup ("[options]");
    ret->version = r_strdup (version);
    ret->main = r_arg_option_group_new_internal (NULL, "Options", NULL, NULL, NULL);
    r_kv_ptr_array_init (&ret->commands, r_str_equal);
    ret->choices = r_dictionary_new ();
    ret->callbacks = r_dictionary_new_full (r_free);
    ret->mutex = r_ptr_array_new ();

    if (R_UNLIKELY ((app != NULL && ret->appname == NULL) || ret->options == NULL ||
          (version != NULL && ret->version == NULL) || ret->main == NULL ||
          ret->choices == NULL || ret->callbacks == NULL || ret->mutex == NULL ||
          !r_arg_option_group_add_entries (ret->main,
            r_arg_version_args, R_N_ELEMENTS (r_arg_version_args)) ||
          !r_arg_option_group_add_entries (ret->main,
            r_arg_help_args, R_N_ELEMENTS (r_arg_help_args)))) {
      r_arg_parser_unref (ret);
      return NULL;
    }
  }

  return ret;
}

void
r_arg_parser_set_appname (RArgParser * parser, const rchar * appname)
{
  r_free (parser->appname);
  parser->appname = r_strdup (appname);
}

void
r_arg_parser_set_options (RArgParser * parser, const rchar * options)
{
  r_free (parser->options);
  parser->options = r_strdup (options);
}

void
r_arg_parser_set_version (RArgParser * parser, const rchar * version)
{
  r_free (parser->version);
  parser->version = r_strdup (version);
}

const rchar *
r_arg_parser_get_appname (const RArgParser * parser)
{
  return parser->appname;
}

const rchar *
r_arg_parser_get_options (const RArgParser * parser)
{
  return parser->options;
}

void
r_arg_parser_set_summary (RArgParser * parser, const rchar * summary)
{
  r_free (parser->summary);
  parser->summary = r_strdup (summary);
}

void
r_arg_parser_set_epilog (RArgParser * parser, const rchar * epilog)
{
  r_free (parser->epilog);
  parser->epilog = r_strdup (epilog);
}

const rchar *
r_arg_parser_get_summary (const RArgParser * parser)
{
  return parser->summary;
}

const rchar *
r_arg_parser_get_epilog (const RArgParser * parser)
{
  return parser->epilog;
}

static rchar *
r_arg_positional_usage_name (const RArgOptionEntry * opt)
{
  rchar * ret;
  rsize i;

  if (opt->eqname != NULL && *opt->eqname != 0)
    return r_strdup (opt->eqname);

  ret = r_strdup (opt->longarg);
  for (i = 0; ret[i] != 0; i++)
    ret[i] = r_ascii_upper (ret[i]);
  return ret;
}

static rchar * r_arg_choices_join (const rchar * const * choices, const rchar * sep);

static void
r_arg_positional_entry_append_help (const RArgOptionEntry * opt, RString * str,
    RDictionary * choices)
{
  rssize spacing = 32;
  rchar * name;
  const rchar * const * ch;

  if (opt->flags & R_ARG_OPTION_FLAG_HIDDEN)
    return;

  name = r_arg_positional_usage_name (opt);
  spacing -= r_string_append_printf (str, "  %s", name);
  r_free (name);

  while (spacing > 0)
    spacing -= r_string_append (str, " ");

  r_string_append (str, opt->desc);
  ch = (choices != NULL) ? r_dictionary_lookup (choices, opt->longarg) : NULL;
  if (ch != NULL) {
    rchar * list = r_arg_choices_join (ch, ", ");
    r_string_append_printf (str, " (one of: %s)", list);
    r_free (list);
  }
  if (opt->defval != NULL)
    r_string_append_printf (str, " [default: %s]", opt->defval);
  r_string_append (str, "\n");
}

static void
r_arg_option_entry_append_help (const RArgOptionEntry * opt, RString * str,
    RDictionary * choices)
{
  rssize spacing = 32;
  const rchar * const * ch;

  if (opt->flags & R_ARG_OPTION_FLAG_HIDDEN)
    return;
  if (opt->flags & R_ARG_OPTION_FLAG_POSITIONAL)
    return;

  spacing -= r_string_append (str, "  ");

  if (opt->shortarg != 0)
    spacing -= r_string_append_printf (str, "-%c, ", opt->shortarg);

  spacing -= r_string_append_printf (str, "--%s", opt->longarg);
  ch = (choices != NULL) ? r_dictionary_lookup (choices, opt->longarg) : NULL;
  if (ch != NULL) {
    rchar * list = r_arg_choices_join (ch, ",");
    spacing -= r_string_append_printf (str, "={%s}", list);
    r_free (list);
  } else if (opt->eqname == NULL || *opt->eqname == 0) {
    switch (opt->type) {
      case R_ARG_OPTION_TYPE_NONE:
      case R_ARG_OPTION_TYPE_COUNTER:
        break;
      case R_ARG_OPTION_TYPE_FILENAME:
        spacing -= r_string_append (str, "=FILENAME");
        break;
      case R_ARG_OPTION_TYPE_STRING:
        spacing -= r_string_append (str, "=STRING");
        break;
      case R_ARG_OPTION_TYPE_STRING_ARRAY:
        spacing -= r_string_append (str, "=STRING...");
        break;
      default:
        spacing -= r_string_append (str, "=VALUE");
        break;
    }
  } else if (opt->type != R_ARG_OPTION_TYPE_NONE &&
      opt->type != R_ARG_OPTION_TYPE_COUNTER) {
    spacing -= r_string_append_printf (str, "=%s", opt->eqname);
  }

  while (spacing > 0)
    spacing -= r_string_append (str, " ");

  r_string_append (str, opt->desc);
  if (opt->defval != NULL)
    r_string_append_printf (str, " [default: %s]", opt->defval);
  r_string_append (str, "\n");
}

static void
r_arg_option_group_append_help (const RArgOptionGroup * group, RString * str,
    RDictionary * choices)
{
  rsize i;

  r_string_append (str, "\n");
  if (group->desc != NULL)
    r_string_append_printf (str, "%s:\n", group->desc);

  for (i = 0; i < group->count; i++)
    r_arg_option_entry_append_help (&group->entries[i], str, choices);
}

static void
r_arg_command_append_help (rconstpointer key, rconstpointer val, rpointer user)
{
  const rchar * cmd = key;
  const RArgParser * parser = val;
  RString * str = user;
  rssize spacing = 32;

  spacing -= r_string_append_printf (str, "  %s", cmd);
  if (parser->summary != NULL) {
    while (spacing > 0)
      spacing -= r_string_append (str, " ");
    r_string_append (str, parser->summary);
  }

  r_string_append (str, "\n");
}

rchar *
r_arg_parser_get_help (const RArgParser * parser, RArgParseFlags flags,
    const rchar * appname)
{
  RString * str;
  rsize i;

  if (R_UNLIKELY (parser == NULL))
    return NULL;

  if (appname == NULL)
    appname = parser->appname;

  str = r_string_new_sized (1024);
  r_string_append_printf (str, "Usage:\n  %s", appname != NULL ? appname : "");
  if (parser->options != NULL)
    r_string_append_printf (str, " %s", parser->options);
  for (i = 0; i < parser->main->count; i++) {
    const RArgOptionEntry * opt = &parser->main->entries[i];
    rchar * name;

    if (!(opt->flags & R_ARG_OPTION_FLAG_POSITIONAL))
      continue;
    if (opt->flags & R_ARG_OPTION_FLAG_HIDDEN)
      continue;
    name = r_arg_positional_usage_name (opt);
    if (opt->defval != NULL)
      r_string_append_printf (str, " [%s]", name);
    else
      r_string_append_printf (str, " %s", name);
    r_free (name);
  }
  for (i = 0; i < r_ptr_array_size (parser->mutex); i++) {
    const RArgMutexGroup * grp = r_ptr_array_get_const (parser->mutex, i);
    rsize j;
    r_string_append (str, grp->required ? " (" : " [");
    for (j = 0; grp->longargs[j] != NULL; j++)
      r_string_append_printf (str, "%s--%s", j > 0 ? " | " : "", grp->longargs[j]);
    r_string_append (str, grp->required ? ")" : "]");
  }
  if (r_kv_ptr_array_size (&parser->commands) > 0)
    r_string_append (str, " <command>");
  r_string_append (str, "\n");

  if (parser->summary != NULL)
    r_string_append_printf (str, "\n%s\n", parser->summary);

  r_string_append_printf (str, "\n%s:\n", parser->main->desc);

  i = 0;
  if ((flags & R_ARG_PARSE_FLAG_DISABLE_HELP) == R_ARG_PARSE_FLAG_DISABLE_HELP)
    i += R_N_ELEMENTS (r_arg_version_args) + R_N_ELEMENTS (r_arg_help_args);
  for (; i < parser->main->count; i++)
    r_arg_option_entry_append_help (&parser->main->entries[i], str, parser->choices);

  {
    RSList * it;
    for (it = parser->groups; it != NULL; it = it->next)
      r_arg_option_group_append_help (it->data, str, parser->choices);
  }

  {
    rboolean any = FALSE;
    for (i = 0; i < parser->main->count; i++) {
      const RArgOptionEntry * opt = &parser->main->entries[i];
      if (!(opt->flags & R_ARG_OPTION_FLAG_POSITIONAL))
        continue;
      if (opt->flags & R_ARG_OPTION_FLAG_HIDDEN)
        continue;
      if (!any) {
        r_string_append (str, "\nArguments:\n");
        any = TRUE;
      }
      r_arg_positional_entry_append_help (opt, str, parser->choices);
    }
  }

  if (r_kv_ptr_array_size (&parser->commands) > 0) {
    r_string_append (str, "\nCommands:\n");
    r_kv_ptr_array_foreach_const (&parser->commands, r_arg_command_append_help, str);
  }

  if (parser->epilog != NULL)
    r_string_append_printf (str, "\n%s\n", parser->epilog);

  return r_string_free_keep (str);
}

rchar *
r_arg_parser_get_version (const RArgParser * parser)
{
  const rchar * prefix, * real;

  if (R_UNLIKELY (parser == NULL))
    return NULL;

  if (parser->version != NULL) {
    prefix = "version ";
    real = parser->version;
  } else {
    prefix = "";
    real = "(\"version not specified\")";
  }

  return r_strprintf ("%s %s%s\n",
      parser->appname != NULL ? parser->appname : "", prefix, real);
}

rboolean
r_arg_parser_add_option_entries (RArgParser * parser,
    const RArgOptionEntry * entries, rsize count)
{
  return r_arg_option_group_add_entries (parser->main, entries, count);
}

rboolean
r_arg_parser_add_option_entry (RArgParser * parser,
    const rchar * longarg, rchar shortarg,
    RArgOptionType type, RArgOptionFlags flags,
    const rchar * desc, const rchar * eqname)
{
  return r_arg_option_group_add_entry (parser->main, longarg, shortarg,
      type, flags, desc, eqname);
}

rboolean
r_arg_parser_add_option_group (RArgParser * parser, RArgOptionGroup * group)
{
  if (R_UNLIKELY (r_slist_contains (parser->groups, group)))
    return FALSE;

  parser->groups = r_slist_append (parser->groups,
      r_arg_option_group_ref (group));
  return TRUE;
}

static RArgOptionEntry *
r_arg_parser_find_entry_by_shortarg (const RArgParser * parser,
    rchar shortarg)
{
  RArgOptionEntry * ret;
  RSList * it;

  ret = r_arg_option_group_find_entry_by_shortarg (parser->main, shortarg);
  for (it = parser->groups; it != NULL && ret == NULL; it = it->next)
    ret = r_arg_option_group_find_entry_by_shortarg (it->data, shortarg);

  return ret;
}

static RArgOptionEntry *
r_arg_parser_find_entry_by_longarg (const RArgParser * parser,
    const rchar * longarg)
{
  RArgOptionEntry * ret;
  RSList * it;

  ret = r_arg_option_group_find_entry_by_longarg (parser->main, longarg);
  for (it = parser->groups; it != NULL && ret == NULL; it = it->next)
    ret = r_arg_option_group_find_entry_by_longarg (it->data, longarg);

  return ret;
}

static RArgParseResult
r_arg_option_parse_none (const rchar ** str, rboolean * val, rboolean inv)
{
  if (str == NULL)
    return R_ARG_PARSE_ERROR;

  if (val != NULL)
    *val = !inv ? *str != NULL : *str == NULL;

  return R_ARG_PARSE_OK;
}

static RArgParseResult
r_arg_option_parser_int (const rchar ** str, int * val)
{
  int value;
  RStrParse error;

  if (str == NULL || **str == 0)
    return R_ARG_PARSE_ERROR;

  value = r_str_to_int (*str, str, 0, &error);
  if (error != R_STR_PARSE_OK)
    return R_ARG_PARSE_VALUE_ERROR;

  if (val != NULL)
    *val = value;
  return R_ARG_PARSE_OK;
}

static RArgParseResult
r_arg_option_parser_int64 (const rchar ** str, rint64 * val)
{
  rint64 value;
  RStrParse error;

  if (str == NULL || **str == 0)
    return R_ARG_PARSE_ERROR;

  value = r_str_to_int64 (*str, str, 0, &error);
  if (error != R_STR_PARSE_OK)
    return R_ARG_PARSE_VALUE_ERROR;

  if (val != NULL)
    *val = value;
  return R_ARG_PARSE_OK;
}

static RArgParseResult
r_arg_option_parser_double (const rchar ** str, rdouble * val)
{
  rdouble value;
  RStrParse error;

  if (str == NULL || **str == 0)
    return R_ARG_PARSE_ERROR;

  value = r_str_to_double (*str, str, &error);
  if (error != R_STR_PARSE_OK)
    return R_ARG_PARSE_VALUE_ERROR;

  if (val != NULL)
    *val = value;
  return R_ARG_PARSE_OK;
}

static RArgParseResult
r_arg_option_parser_string (const rchar ** str, rchar ** val)
{
  if (str == NULL)
    return R_ARG_PARSE_ERROR;

  if (val != NULL) {
    r_free (*val);
    *val = (*str != NULL && **str != 0) ? r_strdup (*str) : NULL;
  }

  *str += r_strlen (*str);
  return R_ARG_PARSE_OK;
}

static rboolean
r_arg_value_in_choices (const rchar * const * choices, const rchar * value)
{
  rsize i;

  if (choices == NULL)
    return TRUE;
  for (i = 0; choices[i] != NULL; i++) {
    if (r_str_equal (choices[i], value))
      return TRUE;
  }
  return FALSE;
}

static rchar *
r_arg_choices_join (const rchar * const * choices, const rchar * sep)
{
  RString * s = r_string_new_sized (64);
  rsize i;

  for (i = 0; choices != NULL && choices[i] != NULL; i++) {
    if (i > 0)
      r_string_append (s, sep);
    r_string_append (s, choices[i]);
  }
  return r_string_free_keep (s);
}

/* Allowed-value set registered for @p longarg, or NULL for unrestricted. */
static const rchar * const *
r_arg_parser_get_choices (const RArgParser * parser, const rchar * longarg)
{
  return r_dictionary_lookup (parser->choices, longarg);
}

typedef struct {
  RArgOptionCallback func;
  rpointer user;
} RArgCallbackReg;

/* Run the choices restriction and any custom callback against @p value
 * (an already type-parsed token for @p entry); sets the parser error
 * and returns VALUE_ERROR on rejection, OK otherwise. */
static RArgParseResult
r_arg_parser_validate_value (RArgParser * parser, const RArgOptionEntry * entry,
    const rchar * value)
{
  rboolean positional = (entry->flags & R_ARG_OPTION_FLAG_POSITIONAL) != 0;
  const rchar * const * ch = r_arg_parser_get_choices (parser, entry->longarg);
  const RArgCallbackReg * cb;

  if (!r_arg_value_in_choices (ch, value)) {
    rchar * list = r_arg_choices_join (ch, ", ");
    if (positional) {
      rchar * pname = r_arg_positional_usage_name (entry);
      r_arg_parser_set_error (parser,
          "invalid value '%s' for argument '%s' (allowed: %s)", value, pname, list);
      r_free (pname);
    } else {
      r_arg_parser_set_error (parser,
          "invalid value '%s' for option '--%s' (allowed: %s)", value, entry->longarg, list);
    }
    r_free (list);
    return R_ARG_PARSE_VALUE_ERROR;
  }

  cb = r_dictionary_lookup (parser->callbacks, entry->longarg);
  if (cb != NULL && !cb->func (entry->longarg, value, cb->user)) {
    if (positional) {
      rchar * pname = r_arg_positional_usage_name (entry);
      r_arg_parser_set_error (parser, "invalid value '%s' for argument '%s'", value, pname);
      r_free (pname);
    } else {
      r_arg_parser_set_error (parser, "invalid value '%s' for option '--%s'",
          value, entry->longarg);
    }
    return R_ARG_PARSE_VALUE_ERROR;
  }

  return R_ARG_PARSE_OK;
}

rboolean
r_arg_parser_set_option_choices (RArgParser * parser, const rchar * longarg,
    const rchar * const * choices)
{
  RArgOptionEntry * entry;

  if (R_UNLIKELY (parser == NULL || longarg == NULL))
    return FALSE;
  if ((entry = r_arg_parser_find_entry_by_longarg (parser, longarg)) == NULL)
    return FALSE;
  if (entry->type == R_ARG_OPTION_TYPE_NONE ||
      entry->type == R_ARG_OPTION_TYPE_COUNTER) {
    R_LOG_CAT_WARNING (&rlib_logcat,
        "ignoring choices for argument-less --%s", entry->longarg);
    return FALSE;
  }

  if (choices != NULL) {
    if (entry->defval != NULL && !r_arg_value_in_choices (choices, entry->defval))
      R_LOG_CAT_WARNING (&rlib_logcat,
          "default value '%s' for --%s is not among its choices",
          entry->defval, entry->longarg);
    /* Both key and value are borrowed; the caller must keep them alive
     * for the parser's lifetime (as with the rest of RArgOptionEntry). */
    return r_dictionary_insert (parser->choices, (rpointer) entry->longarg,
        (rpointer) choices);
  } else {
    r_dictionary_remove (parser->choices, entry->longarg);
  }

  return TRUE;
}

rboolean
r_arg_parser_set_option_callback (RArgParser * parser, const rchar * longarg,
    RArgOptionCallback func, rpointer user)
{
  RArgOptionEntry * entry;

  if (R_UNLIKELY (parser == NULL || longarg == NULL))
    return FALSE;
  if ((entry = r_arg_parser_find_entry_by_longarg (parser, longarg)) == NULL)
    return FALSE;
  if (entry->type == R_ARG_OPTION_TYPE_NONE ||
      entry->type == R_ARG_OPTION_TYPE_COUNTER) {
    R_LOG_CAT_WARNING (&rlib_logcat,
        "ignoring callback for argument-less --%s", entry->longarg);
    return FALSE;
  }

  if (func != NULL) {
    RArgCallbackReg * reg;

    if (R_UNLIKELY ((reg = r_mem_new (RArgCallbackReg)) == NULL))
      return FALSE;
    reg->func = func;
    reg->user = user;
    if (R_UNLIKELY (!r_dictionary_insert (parser->callbacks,
            (rpointer) entry->longarg, reg))) {
      r_free (reg);
      return FALSE;
    }
  } else {
    r_dictionary_remove (parser->callbacks, entry->longarg);
  }

  return TRUE;
}

rboolean
r_arg_parser_add_mutex_group (RArgParser * parser, const rchar * const * longargs,
    rboolean required)
{
  RArgMutexGroup * grp;
  rsize n;

  if (R_UNLIKELY (parser == NULL || longargs == NULL))
    return FALSE;

  for (n = 0; longargs[n] != NULL; n++) {
    if (r_arg_parser_find_entry_by_longarg (parser, longargs[n]) == NULL) {
      R_LOG_CAT_WARNING (&rlib_logcat,
          "mutex group references unknown option --%s", longargs[n]);
      return FALSE;
    }
  }
  if (n < 2) {
    R_LOG_CAT_WARNING (&rlib_logcat,
        "mutex group needs at least two options");
    return FALSE;
  }

  if (R_UNLIKELY ((grp = r_mem_new (RArgMutexGroup)) == NULL))
    return FALSE;
  grp->longargs = longargs;
  grp->required = required;
  if (R_UNLIKELY (r_ptr_array_add (parser->mutex, grp, r_free) == R_PTR_ARRAY_INVALID_IDX)) {
    r_free (grp);
    return FALSE;
  }
  return TRUE;
}

static RArgParseResult
r_arg_parse_ctx_set_option (RArgParseCtx * ctx, const RArgOptionEntry * entry, rpointer value)
{
  if (R_LIKELY (r_dictionary_insert (ctx->options, entry->longarg, value)))
    return R_ARG_PARSE_OK;

  r_arg_parser_set_error (ctx->parser, "out of memory");
  return R_ARG_PARSE_OOM;
}

/* The array belongs to @ctx once it is among the options. */
static RArgParseResult
r_arg_parse_ctx_append_option (RArgParseCtx * ctx, const RArgOptionEntry * entry, const rchar * str)
{
  RPtrArray * arr;

  if ((arr = r_dictionary_lookup (ctx->options, entry->longarg)) == NULL &&
      (arr = r_ptr_array_new ()) != NULL &&
      !r_dictionary_insert (ctx->options, entry->longarg, arr)) {
    r_ptr_array_unref (arr);
    arr = NULL;
  }
  if (R_LIKELY (arr != NULL &&
        r_ptr_array_add (arr, (rpointer) str, NULL) != R_PTR_ARRAY_INVALID_IDX))
    return R_ARG_PARSE_OK;

  r_arg_parser_set_error (ctx->parser, "out of memory");
  return R_ARG_PARSE_OOM;
}

static RArgParseResult
r_arg_parser_parse_option_ctx (RArgParser * parser, RArgParseCtx * ctx,
    RArgOptionEntry * entry, const rchar ** arg, rboolean cluster, int * argc, const rchar *** argv)
{
  RArgParseResult ret = R_ARG_PARSE_ERROR;
  const rchar * str;

  if (entry->type == R_ARG_OPTION_TYPE_COUNTER) {
    /* Argument-less tally: bump the stored occurrence count. */
    rsize n = RPOINTER_TO_SIZE (r_dictionary_lookup (ctx->options, entry->longarg));
    return r_arg_parse_ctx_set_option (ctx, entry, RSIZE_TO_POINTER (n + 1));
  }

  if (entry->type == R_ARG_OPTION_TYPE_NONE) {
    str = *arg;
    ret = r_arg_option_parse_none (arg, NULL,
        (entry->flags & R_ARG_OPTION_FLAG_INVERSE) == R_ARG_OPTION_FLAG_INVERSE);
  } else {
    const rchar * end;
    if (arg != NULL && *arg != NULL && **arg != 0) {
      str = *arg;
    } else if (*argc > 0) {
      str = **argv;
      cluster = FALSE;
    } else {
      r_arg_parser_set_error (parser, "option '--%s' requires a value", entry->longarg);
      return R_ARG_PARSE_ERROR;
    }

    end = str;
    switch (entry->type) {
      case R_ARG_OPTION_TYPE_INT:
        ret = r_arg_option_parser_int (&end, NULL);
        break;
      case R_ARG_OPTION_TYPE_INT64:
        ret = r_arg_option_parser_int64 (&end, NULL);
        break;
      case R_ARG_OPTION_TYPE_DOUBLE:
        ret = r_arg_option_parser_double (&end, NULL);
        break;
      case R_ARG_OPTION_TYPE_STRING:
      case R_ARG_OPTION_TYPE_FILENAME:
      case R_ARG_OPTION_TYPE_STRING_ARRAY:
        ret = r_arg_option_parser_string (&end, NULL);
        break;
      default:
        r_assert_not_reached ();
        break;
    }

    /* More options may follow the value of one in a cluster, such as -n5v. */
    if (ret == R_ARG_PARSE_OK && *end != 0 && !cluster)
      ret = R_ARG_PARSE_VALUE_ERROR;

    if (ret == R_ARG_PARSE_OK) {
      if (arg != NULL && *arg != NULL && **arg != 0) {
        *arg = end;
      } else {
        (*argc)--;
        (*argv)++;
      }
    }
  }

  if (ret == R_ARG_PARSE_OK && entry->type != R_ARG_OPTION_TYPE_NONE) {
    RArgParseResult v = r_arg_parser_validate_value (parser, entry, str);
    if (v != R_ARG_PARSE_OK)
      return v;
  }

  if (ret != R_ARG_PARSE_OK) {
    r_arg_parser_set_error (parser, "invalid value '%s' for option '--%s'",
        str, entry->longarg);
    return ret;
  }

  return entry->type == R_ARG_OPTION_TYPE_STRING_ARRAY ?
      r_arg_parse_ctx_append_option (ctx, entry, str) :
      r_arg_parse_ctx_set_option (ctx, entry, (rpointer) str);
}

static RArgParseResult
r_arg_parser_parse_short_option (RArgParser * parser, RArgParseCtx * ctx,
    const rchar ** arg, int * argc, const rchar *** argv)
{
  RArgOptionEntry * entry;

  if ((entry = r_arg_parser_find_entry_by_shortarg (parser, **arg)) != NULL) {
    (*arg)++;
    if (**arg == '=')
      (*arg)++;
    return r_arg_parser_parse_option_ctx (parser, ctx, entry, arg, TRUE, argc, argv);
  } else if ((ctx->flags & R_ARG_PARSE_FLAG_ALLOW_UNKNOWN) == 0) {
    r_arg_parser_set_error (parser, "unrecognized option '-%c'", **arg);
    return R_ARG_PARSE_UNKNOWN_OPTION;
  }

  (*arg)++;
  return R_ARG_PARSE_OK;
}

static RArgParseResult
r_arg_parser_parse_long_option (RArgParser * parser, RArgParseCtx * ctx,
    const rchar ** arg, int * argc, const rchar *** argv)
{
  RArgOptionEntry * entry;

  if ((entry = r_arg_parser_find_entry_by_longarg (parser, *arg)) != NULL) {
    *arg += r_strlen (entry->longarg);
    if (**arg == '=')
      (*arg)++;

    return r_arg_parser_parse_option_ctx (parser, ctx, entry, arg, FALSE, argc, argv);
  } else if ((ctx->flags & R_ARG_PARSE_FLAG_ALLOW_UNKNOWN) == 0) {
    const rchar * eq = r_strchr (*arg, (int)'=');
    int nlen = (eq != NULL) ? (int)(eq - *arg) : (int)r_strlen (*arg);
    r_arg_parser_set_error (parser, "unrecognized option '--%.*s'", nlen, *arg);
    return R_ARG_PARSE_UNKNOWN_OPTION;
  }

  return R_ARG_PARSE_OK;
}

static const RArgOptionEntry *
r_arg_parser_first_missing_required (RArgParser * parser, RArgParseCtx * ctx)
{
  const RArgOptionEntry * missing;
  RSList * it;

  if ((missing = r_arg_option_group_first_missing_required (parser->main, ctx->options)) != NULL)
    return missing;

  for (it = parser->groups; it != NULL; it = it->next) {
    if ((missing = r_arg_option_group_first_missing_required (it->data, ctx->options)) != NULL)
      return missing;
  }

  return NULL;
}

static RArgParseResult
r_arg_parser_check_mutex_groups (RArgParser * parser, RArgParseCtx * ctx)
{
  rsize gi;

  for (gi = 0; gi < r_ptr_array_size (parser->mutex); gi++) {
    const RArgMutexGroup * grp = r_ptr_array_get_const (parser->mutex, gi);
    const rchar * first = NULL;
    rsize i;

    for (i = 0; grp->longargs[i] != NULL; i++) {
      if (!r_dictionary_contains (ctx->options, grp->longargs[i]))
        continue;
      if (first == NULL) {
        first = grp->longargs[i];
      } else {
        r_arg_parser_set_error (parser,
            "options '--%s' and '--%s' are mutually exclusive",
            first, grp->longargs[i]);
        return R_ARG_PARSE_MUTUALLY_EXCLUSIVE;
      }
    }

    if (first == NULL && grp->required) {
      RString * s;
      rchar * list;

      if (R_UNLIKELY ((s = r_string_new_sized (64)) == NULL))
        return R_ARG_PARSE_OOM;
      for (i = 0; grp->longargs[i] != NULL; i++) {
        if (i > 0)
          r_string_append (s, ", ");
        r_string_append_printf (s, "--%s", grp->longargs[i]);
      }
      list = r_string_free_keep (s);
      r_arg_parser_set_error (parser, "one of %s is required", list);
      r_free (list);
      return R_ARG_PARSE_MISSING_OPTION;
    }
  }

  return R_ARG_PARSE_OK;
}

static RArgParseResult
r_arg_parser_scan_options_strict (RArgParser * parser, RArgParseCtx * ctx,
    int * argc, const rchar *** argv)
{
  RArgParseResult ret = R_ARG_PARSE_OK;

  while (*argc > 0 && ret == R_ARG_PARSE_OK) {
    const rchar * arg = **argv;

    if (*arg != '-')
      break;
    arg++;

    (*argv)++;
    (*argc)--;

    if (*arg == '-') {
      arg++;
      if (*arg == 0)
        break;
      ret = r_arg_parser_parse_long_option (parser, ctx, &arg, argc, (const rchar ***)argv);
    } else {
      do {
        ret = r_arg_parser_parse_short_option (parser, ctx, &arg, argc, (const rchar ***)argv);
      } while (*arg != 0 && ret == R_ARG_PARSE_OK);
    }
  }

  return ret;
}

/* GNU-getopt-style scan: options are parsed wherever they occur, and on
 * success argv is reordered in place to [operands..., option region...]
 * with *argc set to the operand count, so a later parse_positionals /
 * parse_command sees the operands. The reorder is a true permutation —
 * every original argv pointer survives exactly once (so a caller owning
 * the vector can still free it). */
static RArgParseResult
r_arg_parser_scan_options_permuted (RArgParser * parser, RArgParseCtx * ctx,
    int * argc, const rchar *** argv)
{
  const rchar ** av = *argv;
  int n = *argc;
  const rchar ** ops;
  const rchar ** rest;
  int nops = 0, nrest = 0, rd = 0;
  RArgParseResult ret = R_ARG_PARSE_OK;
  rboolean endopts = FALSE;

  if (n <= 0)
    return R_ARG_PARSE_OK;

  ops = r_mem_new_n (const rchar *, n);
  rest = r_mem_new_n (const rchar *, n);
  if (R_UNLIKELY (ops == NULL || rest == NULL)) {
    r_free (ops);
    r_free (rest);
    r_arg_parser_set_error (parser, "out of memory");
    return R_ARG_PARSE_OOM;
  }

  while (rd < n && ret == R_ARG_PARSE_OK) {
    const rchar * tok = av[rd];

    if (!endopts && tok[0] == '-' && tok[1] == '-' && tok[2] == 0) {
      rest[nrest++] = tok;                  /* keep "--" in the tail */
      endopts = TRUE;
      rd++;
    } else if (!endopts && tok[0] == '-' && tok[1] != 0) {
      const rchar * arg = tok + 1;
      int sub_argc = n - rd - 1;            /* tokens after this one */
      const rchar ** sub_argv = &av[rd + 1];
      int consumed, k;

      if (*arg == '-') {
        arg++;
        ret = r_arg_parser_parse_long_option (parser, ctx, &arg, &sub_argc, &sub_argv);
      } else {
        do {
          ret = r_arg_parser_parse_short_option (parser, ctx, &arg, &sub_argc, &sub_argv);
        } while (*arg != 0 && ret == R_ARG_PARSE_OK);
      }
      consumed = (n - rd - 1) - sub_argc;   /* value tokens taken */
      for (k = 0; k <= consumed; k++)
        rest[nrest++] = av[rd + k];         /* option token + its values */
      rd += 1 + consumed;
    } else {
      ops[nops++] = tok;
      rd++;
    }
  }

  if (ret == R_ARG_PARSE_OK) {
    if (nops > 0)
      r_memcpy (av, ops, nops * sizeof (const rchar *));
    if (nrest > 0)
      r_memcpy (av + nops, rest, nrest * sizeof (const rchar *));
    *argc = nops;
  }

  r_free (ops);
  r_free (rest);
  return ret;
}

static RArgParseResult
r_arg_parser_parse_options (RArgParser * parser, RArgParseCtx * ctx,
    int * argc, const rchar *** argv)
{
  RArgParseResult ret;

  /* Permute only when there are no sub-commands: with commands the first
   * operand is the command, and scanning past it would wrongly parse the
   * sub-command's options at this level. (Sub-command parsers have no
   * commands of their own, so they still permute their own arguments.) */
  if ((ctx->flags & R_ARG_PARSE_FLAG_PERMUTE) &&
      r_kv_ptr_array_size (&parser->commands) == 0)
    ret = r_arg_parser_scan_options_permuted (parser, ctx, argc, argv);
  else
    ret = r_arg_parser_scan_options_strict (parser, ctx, argc, argv);

  /* Check version */
  if (r_arg_parse_ctx_get_option_bool (ctx, "version")) {
    r_arg_parser_print_version (parser, ctx->flags);
    return R_ARG_PARSE_VERSION;
  }

  /* Check help */
  if ((ctx->flags & R_ARG_PARSE_FLAG_DISABLE_HELP) == 0) {
    if (r_arg_parse_ctx_get_option_bool (ctx, "help") ||
        r_arg_parse_ctx_get_option_bool (ctx, "")) {
      r_arg_parser_print_help (ctx->parser, ctx->flags, ctx->appname, 0);
      return R_ARG_PARSE_HELP;
    }
  }

  return ret;
}

static RArgParseResult
r_arg_parser_parse_positionals (RArgParser * parser, RArgParseCtx * ctx,
    int * argc, const rchar *** argv)
{
  rsize i;

  for (i = 0; i < parser->main->count && *argc > 0; i++) {
    RArgOptionEntry * entry = &parser->main->entries[i];
    const rchar * str;
    const rchar * end;
    RArgParseResult parsed = R_ARG_PARSE_ERROR;

    if (!(entry->flags & R_ARG_OPTION_FLAG_POSITIONAL))
      continue;
    if (r_dictionary_contains (ctx->options, entry->longarg))
      continue;

    str = (*argv)[0];
    end = str;
    switch (entry->type) {
      case R_ARG_OPTION_TYPE_INT:
        parsed = r_arg_option_parser_int (&end, NULL);
        break;
      case R_ARG_OPTION_TYPE_INT64:
        parsed = r_arg_option_parser_int64 (&end, NULL);
        break;
      case R_ARG_OPTION_TYPE_DOUBLE:
        parsed = r_arg_option_parser_double (&end, NULL);
        break;
      case R_ARG_OPTION_TYPE_STRING:
      case R_ARG_OPTION_TYPE_FILENAME:
        parsed = r_arg_option_parser_string (&end, NULL);
        break;
      default:
        {
          rchar * pname = r_arg_positional_usage_name (entry);
          r_arg_parser_set_error (parser, "argument '%s' has an unsupported type", pname);
          r_free (pname);
        }
        return R_ARG_PARSE_ERROR;
    }
    if (parsed != R_ARG_PARSE_OK || *end != 0) {
      rchar * pname = r_arg_positional_usage_name (entry);
      r_arg_parser_set_error (parser, "invalid value '%s' for argument '%s'",
          str, pname);
      r_free (pname);
      return R_ARG_PARSE_VALUE_ERROR;
    }

    {
      RArgParseResult v = r_arg_parser_validate_value (parser, entry, str);
      if (v != R_ARG_PARSE_OK)
        return v;
    }

    if (R_UNLIKELY (r_arg_parse_ctx_set_option (ctx, entry, (rpointer) str) != R_ARG_PARSE_OK))
      return R_ARG_PARSE_OOM;
    (*argv)++;
    (*argc)--;
  }

  return R_ARG_PARSE_OK;
}

static RArgParser *
r_arg_parser_add_command_internal (RArgParser * parser,
    const rchar * cmd, const rchar * desc)
{
  rchar * appname;
  RArgParser * ret;

  if ((appname = r_strjoin (" ", parser->appname, cmd, NULL)) != NULL &&
      (ret = r_arg_parser_new (appname, NULL)) != NULL) {
    rchar * key = r_strdup (cmd);

    ret->summary = r_strdup (desc);
    ret->main->entries[0].flags |= R_ARG_OPTION_FLAG_HIDDEN; /* hide --version */
    if (R_UNLIKELY (key == NULL || (desc != NULL && ret->summary == NULL) ||
          r_kv_ptr_array_add (&parser->commands, key, r_free,
            ret, r_arg_parser_unref) == R_KV_PTR_ARRAY_INVALID_IDX)) {
      r_free (key);
      r_arg_parser_unref (ret);
      ret = NULL;
    }
  } else {
    ret = NULL;
  }

  r_free (appname);
  return ret;
}

RArgParser *
r_arg_parser_add_command (RArgParser * parser, const rchar * cmd, const rchar * desc)
{
  RArgParser * ret;

  if (R_UNLIKELY (cmd == NULL || *cmd == 0)) return NULL;

  if (r_kv_ptr_array_size (&parser->commands) == 0 &&
      r_arg_parser_add_command_internal (parser, r_arg_help_args[0].longarg, r_arg_help_args[0].desc) == NULL)
    return NULL;

  ret = r_arg_parser_add_command_internal (parser, cmd, desc);
  return ret != NULL ? r_arg_parser_ref (ret) : NULL;
}

static RArgParseResult
r_arg_parser_parse_command (RArgParser * parser, RArgParseFlags flags,
    RArgParseCtx * ctx, int * argc, const rchar *** argv)
{
  RArgParseResult ret;
  const rchar * cmd = (*argv)[0];
  rsize idx;

  if (r_kv_ptr_array_size (&parser->commands) == 0) {
    ret = R_ARG_PARSE_OK;
  } else if ((idx = r_kv_ptr_array_find (&parser->commands, cmd)) != R_KV_PTR_ARRAY_INVALID_IDX) {
    RArgParser * cmdparser = r_kv_ptr_array_get_val (&parser->commands, idx);
    if (R_UNLIKELY ((ctx->command = r_strdup (cmd)) == NULL)) {
      r_arg_parser_set_error (parser, "out of memory");
      return R_ARG_PARSE_OOM;
    }
    (*argv)++;
    (*argc)--;
    ret = R_ARG_PARSE_OK;
    ctx->cmdctx = r_arg_parser_parse_internal (cmdparser, flags,
        cmd, argc, argv, &ret);
    /* Surface the sub-command's error on the parser the caller holds. */
    if (ret != R_ARG_PARSE_OK && cmdparser->errmsg != NULL)
      r_arg_parser_set_error (parser, "%s", cmdparser->errmsg);
  } else {
    if (cmd != NULL)
      r_arg_parser_set_error (parser, "unknown command '%s'", cmd);
    else
      r_arg_parser_set_error (parser, "missing command");
    ret = R_ARG_PARSE_MISSING_COMMAND;
  }

  return ret;
}

static RArgParseCtx *
r_arg_parser_parse_internal (RArgParser * parser, RArgParseFlags flags,
    const rchar * appname, int * argc, const rchar *** argv,
    RArgParseResult * res)
{
  RArgParseCtx * ret;
  RArgParseResult curres;

  if ((ret = r_arg_parse_ctx_new (parser, flags, appname)) != NULL) {
    if ((curres = r_arg_parser_parse_options (parser, ret, argc, argv)) == R_ARG_PARSE_OK &&
        (curres = r_arg_parser_parse_positionals (parser, ret, argc, argv)) == R_ARG_PARSE_OK) {
      const RArgOptionEntry * missing =
          r_arg_parser_first_missing_required (parser, ret);
      if (missing != NULL) {
        if (missing->flags & R_ARG_OPTION_FLAG_POSITIONAL) {
          rchar * pname = r_arg_positional_usage_name (missing);
          r_arg_parser_set_error (parser, "missing required argument '%s'", pname);
          r_free (pname);
        } else {
          r_arg_parser_set_error (parser, "required option '--%s' is missing",
              missing->longarg);
        }
        curres = R_ARG_PARSE_MISSING_OPTION;
      } else if ((curres = r_arg_parser_check_mutex_groups (parser, ret)) == R_ARG_PARSE_OK) {
        curres = r_arg_parser_parse_command (parser, flags, ret, argc, argv);
      }
    }

    if (curres != R_ARG_PARSE_OK) {
      r_arg_parse_ctx_unref (ret);
      ret = NULL;
    }
  } else {
    curres = R_ARG_PARSE_OOM;
  }

  if (res != NULL)
    *res = curres;
  return ret;
}

RArgParseCtx *
r_arg_parser_parse (RArgParser * parser, RArgParseFlags flags,
    int * argc, const rchar *** argv, RArgParseResult * res)
{
  const rchar * appname;

  if (R_UNLIKELY (parser == NULL)) {
    if (res != NULL)
      *res = R_ARG_PARSE_ARG_ERROR;
    return NULL;
  }

  /* Clear any error from a previous parse up front, so get_error stays
   * honest even on the malformed-argv early-out below. */
  r_free (parser->errmsg);
  parser->errmsg = NULL;

  if (R_UNLIKELY (argc == NULL || *argc < 1 || argv == NULL)) {
    if (res != NULL)
      *res = R_ARG_PARSE_ARG_ERROR;
    return NULL;
  }

  appname = (*argv)[0];
  (*argv)++;
  (*argc)--;
  return r_arg_parser_parse_internal (parser, flags, appname, argc, argv, res);
}

const rchar *
r_arg_parser_get_error (const RArgParser * parser)
{
  return parser != NULL ? parser->errmsg : NULL;
}

void
r_arg_parser_print_error (RArgParser * parser, RArgParseFlags flags)
{
  const rchar * app;

  if (parser == NULL || parser->errmsg == NULL)
    return;
  if ((flags & R_ARG_PARSE_FLAG_DONT_PRINT_STDOUT) != 0)
    return;

  app = parser->appname != NULL ? parser->appname : "";
  r_printerr ("%s: %s\n", app, parser->errmsg);
  if ((flags & R_ARG_PARSE_FLAG_DISABLE_HELP) == 0)
    r_printerr ("Try '%s --help' for more information.\n", app);
}

void
r_arg_parser_print_version (RArgParser * parser, RArgParseFlags flags)
{
  if ((flags & R_ARG_PARSE_FLAG_DONT_PRINT_STDOUT) == 0) {
    rchar * output = r_arg_parser_get_version (parser);
    r_print ("%s", output);
    r_free (output);
  }

  if ((flags & R_ARG_PARSE_FLAG_DONT_EXIT) == 0)
    exit (0);
}

int
r_arg_parser_print_help (RArgParser * parser, RArgParseFlags flags,
    const rchar * appname, int exitval)
{
  if ((flags & R_ARG_PARSE_FLAG_DONT_PRINT_STDOUT) == 0) {
    rchar * output = r_arg_parser_get_help (parser, flags, appname);
    r_print ("%s", output);
    r_free (output);
  }

  if ((flags & R_ARG_PARSE_FLAG_DONT_EXIT) == 0)
    exit (exitval);

  return exitval;
}

rsize
r_arg_parse_ctx_option_count (const RArgParseCtx * ctx)
{
  return r_dictionary_size (ctx->options);
}

rboolean
r_arg_parse_ctx_has_option (RArgParseCtx * ctx, const rchar * longarg)
{
  return r_dictionary_contains (ctx->options, longarg);
}

RArgOptionType
r_arg_parse_ctx_get_option_type (RArgParseCtx * ctx, const rchar * longarg)
{
  RArgOptionEntry * entry;

  if ((entry = r_arg_parser_find_entry_by_longarg (ctx->parser, longarg)) != NULL)
    return entry->type;

  return R_ARG_OPTION_TYPE_ERROR;
}

static rboolean
r_arg_parse_ctx_get_option_entry_value (RArgParseCtx * ctx, const RArgOptionEntry * entry,
    rpointer val)
{
  const rchar * arg;

  arg = r_dictionary_lookup (ctx->options, entry->longarg);
  if (arg == NULL)
    arg = entry->defval;

  if (arg != NULL) {
    switch (entry->type) {
      case R_ARG_OPTION_TYPE_BOOL:
        r_arg_option_parse_none (&arg, val,
            (entry->flags & R_ARG_OPTION_FLAG_INVERSE) == R_ARG_OPTION_FLAG_INVERSE);
        break;
      case R_ARG_OPTION_TYPE_INT:
        r_arg_option_parser_int (&arg, val);
        break;
      case R_ARG_OPTION_TYPE_INT64:
        r_arg_option_parser_int64 (&arg, val);
        break;
      case R_ARG_OPTION_TYPE_DOUBLE:
        r_arg_option_parser_double (&arg, val);
        break;
      case R_ARG_OPTION_TYPE_STRING:
      case R_ARG_OPTION_TYPE_FILENAME:
        r_arg_option_parser_string (&arg, val);
        break;
      default:
        return FALSE;
    }

    return TRUE;
  }

  return FALSE;
}

rboolean
r_arg_parse_ctx_get_option_value (RArgParseCtx * ctx, const rchar * longarg,
    RArgOptionType type, rpointer val)
{
  RArgOptionEntry * entry;

  if ((entry = r_arg_parser_find_entry_by_longarg (ctx->parser, longarg)) != NULL &&
      type == entry->type && val != NULL) {
    return r_arg_parse_ctx_get_option_entry_value (ctx, entry, val);
  }

  return FALSE;
}

rboolean
r_arg_parse_ctx_get_option_bool (RArgParseCtx * ctx, const rchar * longarg)
{
  rboolean ret = FALSE;
  RArgOptionEntry * entry;

  if ((entry = r_arg_parser_find_entry_by_longarg (ctx->parser, longarg)) != NULL) {
    if (entry->type == R_ARG_OPTION_TYPE_BOOL)
      r_arg_parse_ctx_get_option_entry_value (ctx, entry, &ret);
    else
      ret = (entry->flags & R_ARG_OPTION_FLAG_INVERSE) == R_ARG_OPTION_FLAG_INVERSE;
  }

  return ret;
}

int
r_arg_parse_ctx_get_option_int (RArgParseCtx * ctx, const rchar * longarg)
{
  int ret = 0;
  RArgOptionEntry * entry;

  if ((entry = r_arg_parser_find_entry_by_longarg (ctx->parser, longarg)) != NULL &&
      entry->type == R_ARG_OPTION_TYPE_INT) {
    r_arg_parse_ctx_get_option_entry_value (ctx, entry, &ret);
  }

  return ret;
}

ruint
r_arg_parse_ctx_get_option_count (RArgParseCtx * ctx, const rchar * longarg)
{
  RArgOptionEntry * entry;

  if ((entry = r_arg_parser_find_entry_by_longarg (ctx->parser, longarg)) != NULL &&
      entry->type == R_ARG_OPTION_TYPE_COUNTER) {
    /* Stored directly as the tally (see r_arg_parser_parse_option_ctx),
     * NULL when the flag never appeared. */
    return (ruint) RPOINTER_TO_SIZE (r_dictionary_lookup (ctx->options, longarg));
  }

  return 0;
}

rint64
r_arg_parse_ctx_get_option_int64 (RArgParseCtx * ctx, const rchar * longarg)
{
  rint64 ret = 0;
  RArgOptionEntry * entry;

  if ((entry = r_arg_parser_find_entry_by_longarg (ctx->parser, longarg)) != NULL &&
      entry->type == R_ARG_OPTION_TYPE_INT64) {
    r_arg_parse_ctx_get_option_entry_value (ctx, entry, &ret);
  }

  return ret;
}

rdouble
r_arg_parse_ctx_get_option_double (RArgParseCtx * ctx, const rchar * longarg)
{
  rdouble ret = 0;
  RArgOptionEntry * entry;

  if ((entry = r_arg_parser_find_entry_by_longarg (ctx->parser, longarg)) != NULL &&
      entry->type == R_ARG_OPTION_TYPE_DOUBLE) {
    r_arg_parse_ctx_get_option_entry_value (ctx, entry, &ret);
  }

  return ret;
}

rchar *
r_arg_parse_ctx_get_option_string (RArgParseCtx * ctx, const rchar * longarg)
{
  rchar * ret = NULL;
  RArgOptionEntry * entry;

  if ((entry = r_arg_parser_find_entry_by_longarg (ctx->parser, longarg)) != NULL &&
      entry->type == R_ARG_OPTION_TYPE_STRING) {
    r_arg_parse_ctx_get_option_entry_value (ctx, entry, &ret);
  }

  return ret;
}

rchar **
r_arg_parse_ctx_get_option_string_array (RArgParseCtx * ctx, const rchar * longarg)
{
  RArgOptionEntry * entry;
  RPtrArray * arr;
  rchar ** ret;
  rsize i, n;

  if ((entry = r_arg_parser_find_entry_by_longarg (ctx->parser, longarg)) == NULL ||
      entry->type != R_ARG_OPTION_TYPE_STRING_ARRAY)
    return NULL;
  if ((arr = r_dictionary_lookup (ctx->options, longarg)) == NULL)
    return NULL;

  n = r_ptr_array_size (arr);
  if (R_UNLIKELY ((ret = r_mem_new0_n (rchar *, n + 1)) == NULL))
    return NULL;
  for (i = 0; i < n; i++) {
    if (R_UNLIKELY ((ret[i] = r_strdup (r_ptr_array_get_const (arr, i))) == NULL)) {
      r_strv_free (ret);
      return NULL;
    }
  }
  return ret;
}

rchar *
r_arg_parse_ctx_get_option_filename (RArgParseCtx * ctx, const rchar * longarg)
{
  rchar * ret = NULL;
  RArgOptionEntry * entry;

  if ((entry = r_arg_parser_find_entry_by_longarg (ctx->parser, longarg)) != NULL &&
      entry->type == R_ARG_OPTION_TYPE_FILENAME) {
    r_arg_parse_ctx_get_option_entry_value (ctx, entry, &ret);
  }

  return ret;
}

const rchar *
r_arg_parse_ctx_get_command (const RArgParseCtx * ctx)
{
  return ctx->command;
}

RArgParseCtx *
r_arg_parse_ctx_get_command_ctx (RArgParseCtx * ctx)
{
  return ctx->cmdctx != NULL ? r_arg_parse_ctx_ref (ctx->cmdctx) : NULL;
}

