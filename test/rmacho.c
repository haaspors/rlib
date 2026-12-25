#include <stddef.h>
#include <rlib/rbinfmt.h>
#include "macho32.inc"

#define R_TEST_MACHO_MAX  512

typedef struct {
  ruint8 mem[R_TEST_MACHO_MAX];
  rsize size;
  rboolean is64;
  rboolean be;
} RTestMacho;

static void
r_test_macho_put32 (RTestMacho * macho, ruint32 val)
{
  if (macho->be)
    r_store_be32 (&macho->mem[macho->size], val);
  else
    r_store_le32 (&macho->mem[macho->size], val);
  macho->size += sizeof (ruint32);
}

static void
r_test_macho_put64 (RTestMacho * macho, ruint64 val)
{
  if (macho->be)
    r_store_be64 (&macho->mem[macho->size], val);
  else
    r_store_le64 (&macho->mem[macho->size], val);
  macho->size += sizeof (ruint64);
}

/* An address or a size, which is as wide as the file's class says. */
static void
r_test_macho_put_addr (RTestMacho * macho, ruint32 val)
{
  if (macho->is64)
    r_test_macho_put64 (macho, val);
  else
    r_test_macho_put32 (macho, val);
}

/* Names have no terminator when they fill all 16 bytes. */
static void
r_test_macho_put_name (RTestMacho * macho, const rchar * name)
{
  r_memcpy (&macho->mem[macho->size], name, MIN (r_strlen (name), 16));
  macho->size += 16;
}

static void
r_test_macho_put_section (RTestMacho * macho, const rchar * name,
    const rchar * segname, ruint32 addr, ruint32 size, ruint32 offset)
{
  int i;

  r_test_macho_put_name (macho, name);
  r_test_macho_put_name (macho, segname);
  r_test_macho_put_addr (macho, addr);
  r_test_macho_put_addr (macho, size);
  r_test_macho_put32 (macho, offset);
  for (i = 0; i < (macho->is64 ? 7 : 6); i++)
    r_test_macho_put32 (macho, i + 1);
}

/* What a compiler writes: one segment without a name for all sections, whose
 * bytes come after the load commands, and then the symbols and the strings. */
static void
r_test_macho_init_object (RTestMacho * macho, rboolean is64, rboolean be)
{
  const ruint32 hdrsize = is64 ? sizeof (RMacho64Hdr) : sizeof (RMacho32Hdr);
  const ruint32 segsize = is64 ?
    sizeof (RMachoSegment64Cmd) + 2 * sizeof (RMachoSection64) :
    sizeof (RMachoSegment32Cmd) + 2 * sizeof (RMachoSection32);
  const ruint32 cmdsize = segsize + sizeof (RMachoSymTabCmd) +
    sizeof (RMachoSourceVersionCmd);
  const ruint32 data = hdrsize + cmdsize;
  const ruint32 symsize = is64 ? 16 : 12;

  r_memclear (macho, sizeof (RTestMacho));
  macho->is64 = is64;
  macho->be = be;

  r_test_macho_put32 (macho, is64 ? R_MACHO_MAGIC_64 : R_MACHO_MAGIC_32);
  r_test_macho_put32 (macho, is64 ? R_MACH_CPU_TYPE_POWERPC64 : R_MACH_CPU_TYPE_POWERPC);
  r_test_macho_put32 (macho, 0);
  r_test_macho_put32 (macho, R_MACHO_FT_OBJECT);
  r_test_macho_put32 (macho, 3);
  r_test_macho_put32 (macho, cmdsize);
  r_test_macho_put32 (macho, 0x2000);
  if (is64)
    r_test_macho_put32 (macho, 0);

  r_test_macho_put32 (macho, is64 ? R_MACHO_LC_SEGMENT_64 : R_MACHO_LC_SEGMENT);
  r_test_macho_put32 (macho, segsize);
  r_test_macho_put_name (macho, "");
  r_test_macho_put_addr (macho, 0);
  r_test_macho_put_addr (macho, 0x20);
  r_test_macho_put_addr (macho, data);
  r_test_macho_put_addr (macho, 12);
  r_test_macho_put32 (macho, 7);
  r_test_macho_put32 (macho, 7);
  r_test_macho_put32 (macho, 2);
  r_test_macho_put32 (macho, R_MACHO_SEG_FLAG_NORELOC);
  r_test_macho_put_section (macho, "__text", R_MACHO_SEG_TEXT, 0, 4, data);
  r_test_macho_put_section (macho, "__compact_unwind", "__LD", 0x10, 8, data + 4);

  r_test_macho_put32 (macho, R_MACHO_LC_SYMTAB);
  r_test_macho_put32 (macho, sizeof (RMachoSymTabCmd));
  r_test_macho_put32 (macho, data + 12);
  r_test_macho_put32 (macho, 1);
  r_test_macho_put32 (macho, data + 12 + symsize);
  r_test_macho_put32 (macho, 8);

  r_test_macho_put32 (macho, R_MACHO_LC_SOURCE_VERSION);
  r_test_macho_put32 (macho, sizeof (RMachoSourceVersionCmd));
  r_test_macho_put64 (macho, RUINT64_CONSTANT (0x0102030405060708));

  r_assert_cmpuint (macho->size, ==, data);
  r_memcpy (&macho->mem[macho->size], "textunwinder", 12);
  macho->size += 12 + symsize + 8;
  r_assert_cmpuint (macho->size, <=, sizeof (macho->mem));
}

static const struct {
  rboolean is64;
  rboolean be;
} r_test_macho_kinds[] = {
  { FALSE, FALSE },
  { FALSE, TRUE },
  { TRUE,  FALSE },
  { TRUE,  TRUE },
};

RTEST (rmacho, is_valid, RTEST_FAST)
{
  static ruint8 bad_macho[] = { 0xae, 0xfa, 0xed, 0xfe, 0x07, 0x00, 0x00, 0x00 };
  r_assert (!r_macho_is_valid (bad_macho));
  r_assert (r_macho_is_valid (mach_o_32_tiny));
}
RTEST_END;

RTEST (rmacho, calc_size, RTEST_FAST)
{
  static ruint8 bad_macho[] = { 0xae, 0xfa, 0xed, 0xfe, 0x07, 0x00, 0x00, 0x00 };
  r_assert_cmpuint (r_macho_calc_size (bad_macho), ==, 0);
  r_assert_cmpuint (r_macho_calc_size (mach_o_32_tiny), ==, sizeof (mach_o_32_tiny));
}
RTEST_END;

/* One load command that is too short for what its type has, or that says the wrong length,
 * at the end of a file which is on the heap at its own size, so that reading on is an error. */
RTEST_LOOP (rmacho, short_loadcmd, RTEST_FAST, 0, R_N_ELEMENTS (r_test_macho_kinds))
{
  static const ruint32 types[] = { R_MACHO_LC_SEGMENT, R_MACHO_LC_SEGMENT_64, R_MACHO_LC_SYMTAB };
  static const ruint32 sizes[] = { sizeof (RMachoLoadCmd), 0, sizeof (RMachoLoadCmd) - 1, 0x1000 };
  static const ruint32 counts[] = { 1, 2, RUINT32_MAX };
  const rboolean is64 = r_test_macho_kinds[__i].is64;
  const rsize hdrsize = is64 ? sizeof (RMacho64Hdr) : sizeof (RMacho32Hdr);
  RTestMacho macho;
  RMachoParser * parser;
  RMachoLoadCmd * lc;
  rsize t, s, c;
  ruint8 * mem;

  for (t = 0; t < R_N_ELEMENTS (types); t++) for (s = 0; s < R_N_ELEMENTS (sizes); s++) for (c = 0; c < R_N_ELEMENTS (counts); c++) {
    r_test_macho_init_object (&macho, is64, r_test_macho_kinds[__i].be);
    macho.size = offsetof (RMacho32Hdr, ncmds);
    r_test_macho_put32 (&macho, counts[c]);
    r_test_macho_put32 (&macho, sizeof (RMachoLoadCmd));
    macho.size = hdrsize;
    r_test_macho_put32 (&macho, types[t]);
    r_test_macho_put32 (&macho, sizes[s]);
    r_assert_cmpptr ((mem = r_memdup (macho.mem, macho.size)), !=, NULL);

    r_assert_cmpuint (r_macho_calc_size (mem), ==, macho.size);
    r_assert_cmpptr ((parser = r_macho_parser_new_from_mem (mem, macho.size)), !=, NULL);
    r_assert_cmpint ((lc = r_macho_parser_get_loadcmd (parser, 0)) != NULL, ==, sizes[s] == sizeof (RMachoLoadCmd));
    if (lc != NULL) {
      r_assert_cmpptr (r_macho_parser_s32cmd_get_data (parser, (RMachoSegment32Cmd *)lc, NULL), ==, NULL);
      r_assert_cmpptr (r_macho_parser_s64cmd_get_data (parser, (RMachoSegment64Cmd *)lc, NULL), ==, NULL);
      r_assert_cmpptr (r_macho_parser_get_section32 (parser, (RMachoSegment32Cmd *)lc, 0), ==, NULL);
      r_assert_cmpptr (r_macho_parser_get_section64 (parser, (RMachoSegment64Cmd *)lc, 0), ==, NULL);
      r_assert_cmpptr (r_macho_parser_get_loadcmd (parser, 1), ==, NULL);
    }
    r_macho_parser_unref (parser);
    r_free (mem);
  }
}
RTEST_END;

/* A load command that ends anywhere in what its type has, at the end of a file on the heap. */
RTEST_LOOP (rmacho, truncated_loadcmd, RTEST_FAST, 0, R_N_ELEMENTS (r_test_macho_kinds))
{
  static const struct {
    ruint32 cmd;
    ruint32 size;
  } types[] = {
    { R_MACHO_LC_SEGMENT, sizeof (RMachoSegment32Cmd) + sizeof (RMachoSection32) },
    { R_MACHO_LC_SEGMENT_64, sizeof (RMachoSegment64Cmd) + sizeof (RMachoSection64) },
    { R_MACHO_LC_SYMTAB, sizeof (RMachoSymTabCmd) },
    { R_MACHO_LC_SOURCE_VERSION, sizeof (RMachoSourceVersionCmd) },
    { R_MACHO_LC_BUILD_VERSION, sizeof (RMachoBuildVersionCmd) + sizeof (RMachoBuildToolVersion) },
  };
  const rboolean is64 = r_test_macho_kinds[__i].is64;
  const rsize hdrsize = is64 ? sizeof (RMacho64Hdr) : sizeof (RMacho32Hdr);
  RTestMacho macho;
  RMachoParser * parser;
  RMachoLoadCmd * lc;
  ruint32 size;
  rsize t;
  ruint8 * mem;

  for (t = 0; t < R_N_ELEMENTS (types); t++) for (size = sizeof (RMachoLoadCmd); size <= types[t].size; size++) {
    r_test_macho_init_object (&macho, is64, r_test_macho_kinds[__i].be);
    macho.size = offsetof (RMacho32Hdr, ncmds);
    r_test_macho_put32 (&macho, 1);
    r_test_macho_put32 (&macho, size);
    r_memclear (&macho.mem[hdrsize], sizeof (macho.mem) - hdrsize);
    macho.size = hdrsize;
    r_test_macho_put32 (&macho, types[t].cmd);
    r_test_macho_put32 (&macho, size);
    macho.size = hdrsize + size;
    r_assert_cmpptr ((mem = r_memdup (macho.mem, macho.size)), !=, NULL);

    r_assert_cmpuint (r_macho_calc_size (mem), ==, macho.size);
    r_assert_cmpptr ((parser = r_macho_parser_new_from_mem (mem, macho.size)), !=, NULL);
    r_assert_cmpptr ((lc = r_macho_parser_get_loadcmd (parser, 0)), !=, NULL);
    r_assert_cmphex (lc->cmd, ==, types[t].cmd);
    r_assert_cmpuint (lc->cmdsize, ==, size);
    r_macho_parser_unref (parser);
    r_free (mem);
  }
}
RTEST_END;

RTEST (rmacho, lc_str, RTEST_FAST)
{
  ruint32 cmd;

  for (cmd = R_MACHO_LC_SEGMENT; cmd <= R_MACHO_LC_ATOM_INFO; cmd++) {
    r_assert_cmpstr (r_macho_lc_str (cmd), !=, "Unknown");
    r_assert_cmpstr (r_macho_lc_str (cmd | R_MACHO_LC_REQ_DYLD), ==, r_macho_lc_str (cmd));
  }
  r_assert_cmpstr (r_macho_lc_str (R_MACHO_LC_DYLD_INFO_ONLY), ==, "DyLD Info");
  r_assert_cmpstr (r_macho_lc_str (R_MACHO_LC_MAIN), ==, "Main");
  r_assert_cmpstr (r_macho_lc_str (R_MACHO_LC_LINKER_OPTIMIZATION_HINT), ==, "Linker Optimization Hint");
  r_assert_cmpstr (r_macho_lc_str (R_MACHO_LC_BUILD_VERSION), ==, "Build Version");
  r_assert_cmpstr (r_macho_lc_str (R_MACHO_LC_ATOM_INFO), ==, "Atom Info");
  r_assert_cmpstr (r_macho_lc_str (cmd), ==, "Unknown");
}
RTEST_END;

RTEST (rmacho, from_mem, RTEST_FAST)
{
  RMachoParser * parser;
  static ruint8 bad_macho[] = {
    0xae, 0xfa, 0xed, 0xfe, 0x07, 0x00, 0x00, 0x00,
  };
  static ruint8 small_macho[] = {
    0xce, 0xfa, 0xed, 0xfe, 0x07, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
  };

  r_assert_cmpptr (r_macho_parser_new_from_mem (bad_macho, sizeof (bad_macho)), ==, NULL);
  r_assert_cmpptr (r_macho_parser_new_from_mem (small_macho, sizeof (small_macho)), ==, NULL);
  r_assert_cmpptr ((parser =
        r_macho_parser_new_from_mem (mach_o_32_tiny, sizeof (mach_o_32_tiny))), !=, NULL);
  r_macho_parser_unref (parser);
}
RTEST_END;

RTEST (rmacho, get_hdr, RTEST_FAST)
{
  RMacho32Hdr * hdr;
  RMachoParser * parser;

  r_assert_cmpptr ((parser =
        r_macho_parser_new_from_mem (mach_o_32_tiny, sizeof (mach_o_32_tiny))), !=, NULL);
  r_assert_cmpptr ((hdr = r_macho_parser_get_hdr32 (parser)), !=, NULL);
  r_assert_cmpptr (r_macho_parser_get_hdr64 (parser), ==, NULL);

  r_assert_cmpuint (hdr->cputype, ==, R_MACH_CPU_TYPE_I386);
  r_assert_cmpuint (hdr->cpusubtype, ==, R_MACH_CPU_SUBTYPE_I386_ALL);
  r_assert_cmpuint (hdr->filetype, ==, R_MACHO_FT_EXECUTE);
  r_assert_cmpuint (hdr->ncmds, ==, 2);
  r_assert_cmpuint (hdr->sizeofcmds, ==, 0x88);
  r_assert_cmpuint (hdr->flags, ==, R_MACHO_FLAG_NOUNDEFS);

  r_macho_parser_unref (parser);
}
RTEST_END;

RTEST (rmacho, get_lc, RTEST_FAST)
{
  RMachoParser * parser;
  RMachoLoadCmd * lc;

  r_assert_cmpptr ((parser =
        r_macho_parser_new_from_mem (mach_o_32_tiny, sizeof (mach_o_32_tiny))), !=, NULL);

  r_assert_cmpuint (r_macho_parser_get_loadcmd_count (parser), ==, 2);
  r_assert_cmpptr (r_macho_parser_get_loadcmd (parser, 2), ==, NULL);

  r_assert_cmpptr ((lc = r_macho_parser_get_loadcmd (parser, 0)), !=, NULL);
  r_assert_cmpuint (lc->cmd, ==, R_MACHO_LC_SEGMENT);
  r_assert_cmpuint (lc->cmdsize, ==, 0x38);
  {
    RMachoSegment32Cmd * sc = (RMachoSegment32Cmd *)lc;
    r_assert_cmpstr (sc->segname, ==, R_MACHO_SEG_TEXT);
    r_assert_cmpuint (sc->fileoff, ==, 0);
    r_assert_cmpuint (sc->filesize, ==, sizeof (mach_o_32_tiny));
    r_assert_cmpuint (sc->nsects, ==, 0);
    r_assert_cmpuint (sc->flags, ==, 0);
  }

  r_assert_cmpptr ((lc = r_macho_parser_get_loadcmd (parser, 1)), !=, NULL);
  r_assert_cmpuint (lc->cmd, ==, R_MACHO_LC_UNIXTHREAD);
  r_assert_cmpuint (lc->cmdsize, ==, 0x50);
  {
    RMachoThreadCmd * tc = (RMachoThreadCmd *)lc;
    r_assert_cmpuint (tc->flavor, ==, 1);
    r_assert_cmpuint (tc->count, ==, 16);
  }

  r_macho_parser_unref (parser);
}
RTEST_END;

RTEST (rmacho, segment_cmd_get_data, RTEST_FAST)
{
  RMachoParser * parser;
  RMachoSegment32Cmd * sc;
  rpointer data;
  rsize size;

  r_assert_cmpptr ((parser =
        r_macho_parser_new_from_mem (mach_o_32_tiny, sizeof (mach_o_32_tiny))), !=, NULL);
  r_assert_cmpuint (r_macho_parser_get_loadcmd_count (parser), ==, 2);

  r_assert_cmpptr ((sc = (RMachoSegment32Cmd *)r_macho_parser_get_loadcmd (parser, 0)), !=, NULL);
  r_assert_cmpuint (sc->lc.cmd, ==, R_MACHO_LC_SEGMENT);

  r_assert_cmpptr (r_macho_parser_s32cmd_get_data (NULL, NULL, NULL), ==, NULL);
  r_assert_cmpptr (r_macho_parser_s32cmd_get_data (parser, NULL, NULL), ==, NULL);
  r_assert_cmpptr ((data = r_macho_parser_s32cmd_get_data (parser, sc, &size)), !=, NULL);
  r_assert_cmpuint (size, ==, sizeof (mach_o_32_tiny));
  r_assert_cmpptr (data, ==, mach_o_32_tiny);

  r_macho_parser_unref (parser);
}
RTEST_END;

RTEST (rmacho, find_segment, RTEST_FAST)
{
  RMachoParser * parser;
  RMachoSegment32Cmd * sc;

  r_assert_cmpptr ((parser =
        r_macho_parser_new_from_mem (mach_o_32_tiny, sizeof (mach_o_32_tiny))), !=, NULL);

  r_assert_cmpptr ((sc = (RMachoSegment32Cmd *)r_macho_parser_find_segment32 (parser, R_STR_WITH_SIZE_ARGS (R_MACHO_SEG_TEXT))), !=, NULL);
  r_assert_cmpuint (sc->lc.cmd, ==, R_MACHO_LC_SEGMENT);
  r_assert_cmpstr (sc->segname, ==, R_MACHO_SEG_TEXT);
  r_assert_cmpuint (sc->vmaddr, ==, 0);
  r_assert_cmpuint (sc->vmsize, ==, 0x1000);
  r_assert_cmpuint (sc->fileoff, ==, 0);
  r_assert_cmpuint (sc->filesize, ==, sizeof (mach_o_32_tiny));
  r_assert_cmpuint (sc->nsects, ==, 0);
  r_assert_cmpuint (sc->flags, ==, 0);

  r_macho_parser_unref (parser);
}
RTEST_END;

RTEST_LOOP (rmacho, object_offsets, RTEST_FAST, 0, R_N_ELEMENTS (r_test_macho_kinds))
{
  /* The offset of a segment counts from the start of the file. */
  RTestMacho macho;
  RMachoParser * parser;
  RMachoLoadCmd * lc;
  rpointer data;
  rsize size;

  r_test_macho_init_object (&macho, r_test_macho_kinds[__i].is64, r_test_macho_kinds[__i].be);
  r_assert_cmpuint (r_macho_calc_size (macho.mem), ==, macho.size);

  r_assert_cmpptr ((parser = r_macho_parser_new_from_mem (macho.mem, macho.size)), !=, NULL);
  r_assert_cmpptr ((lc = r_macho_parser_get_loadcmd (parser, 0)), !=, NULL);
  if (macho.is64)
    data = r_macho_parser_s64cmd_get_data (parser, (RMachoSegment64Cmd *)lc, &size);
  else
    data = r_macho_parser_s32cmd_get_data (parser, (RMachoSegment32Cmd *)lc, &size);
  r_assert_cmpptr (data, !=, NULL);
  r_assert_cmpmemsize (data, size, ==, "textunwinder", 12);
  r_macho_parser_unref (parser);

  /* A segment that the file doesn't have all of */
  r_assert_cmpptr ((parser = r_macho_parser_new_from_mem (macho.mem, macho.size - 8 - 12 - 8)), !=, NULL);
  r_assert_cmpptr ((lc = r_macho_parser_get_loadcmd (parser, 0)), !=, NULL);
  if (macho.is64)
    data = r_macho_parser_s64cmd_get_data (parser, (RMachoSegment64Cmd *)lc, &size);
  else
    data = r_macho_parser_s32cmd_get_data (parser, (RMachoSegment32Cmd *)lc, &size);
  r_assert_cmpptr (data, ==, NULL);
  r_macho_parser_unref (parser);
}
RTEST_END;

static rpointer
r_test_macho_find_section (RMachoParser * parser, rboolean is64, const rchar * name)
{
  return is64 ? (rpointer)r_macho_parser_find_section64 (parser, name, -1) :
    (rpointer)r_macho_parser_find_section32 (parser, name, -1);
}

RTEST_LOOP (rmacho, find_section, RTEST_FAST, 0, R_N_ELEMENTS (r_test_macho_kinds))
{
  RTestMacho macho;
  RMachoParser * parser;
  rpointer first, sec;

  r_test_macho_init_object (&macho, r_test_macho_kinds[__i].is64, r_test_macho_kinds[__i].be);
  r_assert_cmpptr ((parser = r_macho_parser_new_from_mem (macho.mem, macho.size)), !=, NULL);

  r_assert_cmpptr ((first = r_test_macho_find_section (parser, macho.is64, "__text")), !=, NULL);
  /* Not the first one, and its name fills all 16 bytes */
  r_assert_cmpptr ((sec = r_test_macho_find_section (parser, macho.is64, "__compact_unwind")), !=, NULL);
  if (macho.is64) {
    r_assert_cmpptr (sec, ==, (RMachoSection64 *)first + 1);
    r_assert_cmpuint (((RMachoSection64 *)sec)->size, ==, 8);
  } else {
    r_assert_cmpptr (sec, ==, (RMachoSection32 *)first + 1);
    r_assert_cmpuint (((RMachoSection32 *)sec)->size, ==, 8);
  }

  r_assert_cmpptr (r_test_macho_find_section (parser, macho.is64, "__compact_unwind__LD"), ==, NULL);
  r_assert_cmpptr (r_test_macho_find_section (parser, macho.is64, "__compact_unwin"), ==, NULL);
  r_assert_cmpptr (r_test_macho_find_section (parser, !macho.is64, "__text"), ==, NULL);
  r_macho_parser_unref (parser);
}
RTEST_END;

/* A file that ends with its symbols, as it has no strings. */
RTEST_LOOP (rmacho, calc_size_symbols, RTEST_FAST, 0, R_N_ELEMENTS (r_test_macho_kinds))
{
  const rboolean is64 = r_test_macho_kinds[__i].is64;
  RTestMacho macho;
  rsize size;

  r_test_macho_init_object (&macho, is64, r_test_macho_kinds[__i].be);
  size = macho.size - 8;
  macho.size = offsetof (RMachoSymTabCmd, stroff) + (is64 ?
      sizeof (RMacho64Hdr) + sizeof (RMachoSegment64Cmd) + 2 * sizeof (RMachoSection64) :
      sizeof (RMacho32Hdr) + sizeof (RMachoSegment32Cmd) + 2 * sizeof (RMachoSection32));
  r_test_macho_put32 (&macho, 0);
  r_test_macho_put32 (&macho, 0);
  r_assert_cmpuint (r_macho_calc_size (macho.mem), ==, size);
}
RTEST_END;

/* More load commands than 16 bits can count, of which the last one is another. */
RTEST_LOOP (rmacho, many_loadcmds, RTEST_FAST, 0, R_N_ELEMENTS (r_test_macho_kinds))
{
  static const ruint32 count = RUINT16_MAX + 2;
  const rsize hdrsize = r_test_macho_kinds[__i].is64 ? sizeof (RMacho64Hdr) : sizeof (RMacho32Hdr);
  const rsize size = hdrsize + count * sizeof (RMachoLoadCmd);
  RTestMacho macho;
  RMachoParser * parser;
  RMachoLoadCmd * lc;
  ruint8 * mem;
  ruint32 i;

  r_test_macho_init_object (&macho, r_test_macho_kinds[__i].is64, r_test_macho_kinds[__i].be);
  macho.size = offsetof (RMacho32Hdr, ncmds);
  r_test_macho_put32 (&macho, count);
  r_test_macho_put32 (&macho, count * sizeof (RMachoLoadCmd));
  r_assert_cmpptr ((mem = r_malloc (size)), !=, NULL);
  r_memcpy (mem, macho.mem, hdrsize);

  macho.size = 0;
  r_test_macho_put32 (&macho, R_MACHO_LC_PREPAGE);
  r_test_macho_put32 (&macho, sizeof (RMachoLoadCmd));
  r_test_macho_put32 (&macho, R_MACHO_LC_IDENT);
  for (i = 0; i < count; i++)
    r_memcpy (&mem[hdrsize + i * sizeof (RMachoLoadCmd)], macho.mem, sizeof (RMachoLoadCmd));
  r_memcpy (&mem[size - sizeof (RMachoLoadCmd)], &macho.mem[sizeof (RMachoLoadCmd)], sizeof (ruint32));

  r_assert_cmpptr ((parser = r_macho_parser_new_from_mem (mem, size)), !=, NULL);
  r_assert_cmpptr ((lc = r_macho_parser_get_loadcmd (parser, 0)), !=, NULL);
  r_assert_cmphex (lc->cmd, ==, R_MACHO_LC_PREPAGE);
  r_assert_cmpptr ((lc = r_macho_parser_get_loadcmd (parser, count - 1)), !=, NULL);
  r_assert_cmphex (lc->cmd, ==, R_MACHO_LC_IDENT);
  r_assert_cmpptr (r_macho_parser_get_loadcmd (parser, count), ==, NULL);
  r_macho_parser_unref (parser);
  r_free (mem);
}
RTEST_END;

/* The header says how many load commands there are, whatever comes after them. */
RTEST_LOOP (rmacho, no_loadcmds, RTEST_FAST, 0, R_N_ELEMENTS (r_test_macho_kinds))
{
  const rboolean is64 = r_test_macho_kinds[__i].is64;
  RTestMacho macho;
  RMachoParser * parser;

  r_test_macho_init_object (&macho, is64, r_test_macho_kinds[__i].be);
  macho.size = offsetof (RMacho32Hdr, ncmds);
  r_test_macho_put32 (&macho, 0);
  r_assert_cmpptr ((parser = r_macho_parser_new_from_mem (macho.mem, sizeof (macho.mem))), !=, NULL);
  r_assert_cmpuint (r_macho_parser_get_loadcmd_count (parser), ==, 0);
  r_assert_cmpptr (r_macho_parser_get_loadcmd (parser, 0), ==, NULL);
  r_assert_cmpptr (r_test_macho_find_section (parser, is64, "__text"), ==, NULL);
  r_macho_parser_unref (parser);
}
RTEST_END;

RTEST_LOOP (rmacho, malformed_loadcmds, RTEST_FAST, 0, R_N_ELEMENTS (r_test_macho_kinds))
{
  static const struct {
    rsize off;      /* in the first load command */
    ruint32 val;
    rboolean text;  /* the first section is still there */
  } cases[] = {
    { offsetof (RMachoLoadCmd, cmdsize), 0, FALSE },
    { offsetof (RMachoLoadCmd, cmdsize), sizeof (RMachoLoadCmd), FALSE },
    { offsetof (RMachoLoadCmd, cmdsize), RUINT32_MAX, FALSE },
    { 0, RUINT32_MAX, TRUE },   /* the number of sections */
  };
  RTestMacho macho;
  RMachoParser * parser;
  rsize i, off;

  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    const rboolean is64 = r_test_macho_kinds[__i].is64;

    r_test_macho_init_object (&macho, is64, r_test_macho_kinds[__i].be);
    if ((off = cases[i].off) == 0)
      off = is64 ? offsetof (RMachoSegment64Cmd, nsects) : offsetof (RMachoSegment32Cmd, nsects);
    macho.size = (is64 ? sizeof (RMacho64Hdr) : sizeof (RMacho32Hdr)) + off;
    r_test_macho_put32 (&macho, cases[i].val);

    r_assert_cmpptr ((parser = r_macho_parser_new_from_mem (macho.mem, sizeof (macho.mem))), !=, NULL);
    r_assert_cmpint (r_test_macho_find_section (parser, is64, "__text") != NULL, ==, cases[i].text);
    r_assert_cmpptr (r_test_macho_find_section (parser, is64, "__data"), ==, NULL);
    r_macho_parser_unref (parser);
  }
}
RTEST_END;

RTEST_LOOP (rmacho, byte_order, RTEST_FAST, 0, R_N_ELEMENTS (r_test_macho_kinds))
{
  /* The fields read the same whatever the byte order of the file is. */
  RTestMacho macho;
  RMachoParser * parser;
  RMachoLoadCmd * lc;
  rsize hdrsize, data, i;

  r_test_macho_init_object (&macho, r_test_macho_kinds[__i].is64, r_test_macho_kinds[__i].be);
  r_assert (r_macho_is_valid (macho.mem));
  r_assert_cmpptr ((parser = r_macho_parser_new_from_mem (macho.mem, macho.size)), !=, NULL);
  r_assert_cmpint (r_macho_parser_is_big_endian (parser), ==, macho.be);

  if (macho.is64) {
    RMacho64Hdr * hdr;

    hdrsize = sizeof (RMacho64Hdr);
    r_assert_cmphex (r_macho_parser_get_magic (parser), ==, R_MACHO_MAGIC_64);
    r_assert_cmpptr (r_macho_parser_get_hdr32 (parser), ==, NULL);
    r_assert_cmpptr ((hdr = r_macho_parser_get_hdr64 (parser)), !=, NULL);
    r_assert_cmphex (hdr->cputype, ==, R_MACH_CPU_TYPE_POWERPC64);
    r_assert_cmpuint (hdr->filetype, ==, R_MACHO_FT_OBJECT);
    r_assert_cmphex (hdr->flags, ==, 0x2000);
    data = hdrsize + hdr->sizeofcmds;
  } else {
    RMacho32Hdr * hdr;

    hdrsize = sizeof (RMacho32Hdr);
    r_assert_cmphex (r_macho_parser_get_magic (parser), ==, R_MACHO_MAGIC_32);
    r_assert_cmpptr (r_macho_parser_get_hdr64 (parser), ==, NULL);
    r_assert_cmpptr ((hdr = r_macho_parser_get_hdr32 (parser)), !=, NULL);
    r_assert_cmphex (hdr->cputype, ==, R_MACH_CPU_TYPE_POWERPC);
    r_assert_cmpuint (hdr->filetype, ==, R_MACHO_FT_OBJECT);
    r_assert_cmphex (hdr->flags, ==, 0x2000);
    data = hdrsize + hdr->sizeofcmds;
  }

  r_assert_cmpuint (r_macho_parser_get_loadcmd_count (parser), ==, 3);
  r_assert_cmpptr ((lc = r_macho_parser_get_loadcmd (parser, 0)), !=, NULL);
  if (macho.is64) {
    RMachoSegment64Cmd * seg = (RMachoSegment64Cmd *)lc;
    RMachoSection64 * sec;

    r_assert_cmphex (seg->lc.cmd, ==, R_MACHO_LC_SEGMENT_64);
    r_assert_cmpuint (seg->vmsize, ==, 0x20);
    r_assert_cmpuint (seg->fileoff, ==, data);
    r_assert_cmpuint (seg->initprot, ==, 7);
    r_assert_cmpuint (seg->nsects, ==, 2);
    r_assert_cmphex (seg->flags, ==, R_MACHO_SEG_FLAG_NORELOC);
    r_assert_cmpptr ((sec = r_macho_parser_get_section64 (parser, seg, 1)), !=, NULL);
    r_assert_cmpstrsize (sec->sectname, 16, ==, "__compact_unwind", 16);
    r_assert_cmpuint (sec->addr, ==, 0x10);
    r_assert_cmpuint (sec->size, ==, 8);
    r_assert_cmpuint (sec->offset, ==, data + 4);
    r_assert_cmpuint (sec->flags, ==, 4);
    r_assert_cmpuint (sec->reserved3, ==, 7);
    r_assert_cmpptr (r_macho_parser_get_section64 (parser, seg, 2), ==, NULL);
  } else {
    RMachoSegment32Cmd * seg = (RMachoSegment32Cmd *)lc;
    RMachoSection32 * sec;

    r_assert_cmphex (seg->lc.cmd, ==, R_MACHO_LC_SEGMENT);
    r_assert_cmpuint (seg->vmsize, ==, 0x20);
    r_assert_cmpuint (seg->fileoff, ==, data);
    r_assert_cmpuint (seg->initprot, ==, 7);
    r_assert_cmpuint (seg->nsects, ==, 2);
    r_assert_cmphex (seg->flags, ==, R_MACHO_SEG_FLAG_NORELOC);
    r_assert_cmpptr ((sec = r_macho_parser_get_section32 (parser, seg, 1)), !=, NULL);
    r_assert_cmpstrsize (sec->sectname, 16, ==, "__compact_unwind", 16);
    r_assert_cmpuint (sec->addr, ==, 0x10);
    r_assert_cmpuint (sec->size, ==, 8);
    r_assert_cmpuint (sec->offset, ==, data + 4);
    r_assert_cmpuint (sec->flags, ==, 4);
    r_assert_cmpuint (sec->reserved2, ==, 6);
    r_assert_cmpptr (r_macho_parser_get_section32 (parser, seg, 2), ==, NULL);
  }

  r_assert_cmpptr ((lc = r_macho_parser_get_loadcmd (parser, 1)), !=, NULL);
  r_assert_cmphex (lc->cmd, ==, R_MACHO_LC_SYMTAB);
  r_assert_cmpuint (((RMachoSymTabCmd *)lc)->symoff, ==, data + 12);
  r_assert_cmpuint (((RMachoSymTabCmd *)lc)->strsize, ==, 8);

  r_assert_cmpptr ((lc = r_macho_parser_get_loadcmd (parser, 2)), !=, NULL);
  r_assert_cmphex (lc->cmd, ==, R_MACHO_LC_SOURCE_VERSION);
  r_assert_cmphex (((RMachoSourceVersionCmd *)lc)->version, ==, RUINT64_CONSTANT (0x0102030405060708));

  r_macho_parser_unref (parser);

  /* Every length that is too short for the load commands */
  for (i = 0; i < data; i++)
    r_assert_cmpptr (r_macho_parser_new_from_mem (macho.mem, i), ==, NULL);
}
RTEST_END;

/* The numbers of a load command have a byte order, its strings and bytes have none. */
RTEST_LOOP (rmacho, loadcmd_fields, RTEST_FAST, 0, R_N_ELEMENTS (r_test_macho_kinds))
{
  static const ruint8 uuid[16] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
  const rboolean is64 = r_test_macho_kinds[__i].is64;
  const ruint32 cmdsize = sizeof (RMachoDySymTabCmd) + sizeof (RMachoEntryPointCmd) +
    sizeof (RMachoDyLibCmd) + 16 + sizeof (RMachoRPathCmd) + 16 + sizeof (RMachoUUIDCmd) +
    sizeof (RMachoBuildVersionCmd) + sizeof (RMachoBuildToolVersion) + sizeof (RMachoNoteCmd) +
    sizeof (RMachoFilesetEntryCmd);
  RTestMacho macho = { { 0 }, 0, is64, r_test_macho_kinds[__i].be };
  RMachoParser * parser;
  RMachoLoadCmd * lc;
  ruint32 i;

  r_test_macho_put32 (&macho, is64 ? R_MACHO_MAGIC_64 : R_MACHO_MAGIC_32);
  r_test_macho_put32 (&macho, is64 ? R_MACH_CPU_TYPE_POWERPC64 : R_MACH_CPU_TYPE_POWERPC);
  r_test_macho_put32 (&macho, 0);
  r_test_macho_put32 (&macho, R_MACHO_FT_EXECUTE);
  r_test_macho_put32 (&macho, 8);
  r_test_macho_put32 (&macho, cmdsize);
  r_test_macho_put32 (&macho, 0);
  if (is64)
    r_test_macho_put32 (&macho, 0);

  r_test_macho_put32 (&macho, R_MACHO_LC_DYSYMTAB);
  r_test_macho_put32 (&macho, sizeof (RMachoDySymTabCmd));
  for (i = 1; i <= 18; i++)
    r_test_macho_put32 (&macho, i);

  r_test_macho_put32 (&macho, R_MACHO_LC_MAIN);
  r_test_macho_put32 (&macho, sizeof (RMachoEntryPointCmd));
  r_test_macho_put64 (&macho, RUINT64_CONSTANT (0x0102030405060708));
  r_test_macho_put64 (&macho, 0x10000);

  r_test_macho_put32 (&macho, R_MACHO_LC_LOAD_DYLIB);
  r_test_macho_put32 (&macho, sizeof (RMachoDyLibCmd) + 16);
  r_test_macho_put32 (&macho, sizeof (RMachoDyLibCmd));
  r_test_macho_put32 (&macho, 1);
  r_test_macho_put32 (&macho, 2);
  r_test_macho_put32 (&macho, 3);
  r_test_macho_put_name (&macho, "libfoo.dylib");

  r_test_macho_put32 (&macho, R_MACHO_LC_RPATH);
  r_test_macho_put32 (&macho, sizeof (RMachoRPathCmd) + 16);
  r_test_macho_put32 (&macho, sizeof (RMachoRPathCmd));
  r_test_macho_put_name (&macho, "@loader_path/..");

  r_test_macho_put32 (&macho, R_MACHO_LC_UUID);
  r_test_macho_put32 (&macho, sizeof (RMachoUUIDCmd));
  r_memcpy (&macho.mem[macho.size], uuid, sizeof (uuid));
  macho.size += sizeof (uuid);

  r_test_macho_put32 (&macho, R_MACHO_LC_BUILD_VERSION);
  r_test_macho_put32 (&macho, sizeof (RMachoBuildVersionCmd) + sizeof (RMachoBuildToolVersion));
  r_test_macho_put32 (&macho, 1);
  r_test_macho_put32 (&macho, 0x000b0000);
  r_test_macho_put32 (&macho, 0x000e0500);
  r_test_macho_put32 (&macho, 1);
  r_test_macho_put32 (&macho, 3);
  r_test_macho_put32 (&macho, 0x04160100);

  r_test_macho_put32 (&macho, R_MACHO_LC_NOTE);
  r_test_macho_put32 (&macho, sizeof (RMachoNoteCmd));
  r_test_macho_put_name (&macho, "addrable bits");
  r_test_macho_put64 (&macho, 0x1000);
  r_test_macho_put64 (&macho, 0x20);

  r_test_macho_put32 (&macho, R_MACHO_LC_FILESET_ENTRY);
  r_test_macho_put32 (&macho, sizeof (RMachoFilesetEntryCmd));
  r_test_macho_put64 (&macho, RUINT64_CONSTANT (0xfffffe0007004000));
  r_test_macho_put64 (&macho, 0x4000);
  r_test_macho_put32 (&macho, sizeof (RMachoFilesetEntryCmd));
  r_test_macho_put32 (&macho, 0);
  r_assert_cmpuint (macho.size, <=, sizeof (macho.mem));

  r_assert_cmpptr ((parser = r_macho_parser_new_from_mem (macho.mem, macho.size)), !=, NULL);

  r_assert_cmpptr ((lc = r_macho_parser_get_loadcmd (parser, 0)), !=, NULL);
  r_assert_cmpuint (((RMachoDySymTabCmd *)lc)->ilocalsym, ==, 1);
  r_assert_cmpuint (((RMachoDySymTabCmd *)lc)->nlocrel, ==, 18);

  r_assert_cmpptr ((lc = r_macho_parser_get_loadcmd (parser, 1)), !=, NULL);
  r_assert_cmphex (((RMachoEntryPointCmd *)lc)->entryoff, ==, RUINT64_CONSTANT (0x0102030405060708));
  r_assert_cmphex (((RMachoEntryPointCmd *)lc)->stacksize, ==, 0x10000);

  r_assert_cmpptr ((lc = r_macho_parser_get_loadcmd (parser, 2)), !=, NULL);
  r_assert_cmpuint (((RMachoDyLibCmd *)lc)->name, ==, sizeof (RMachoDyLibCmd));
  r_assert_cmpuint (((RMachoDyLibCmd *)lc)->compatibility_version, ==, 3);
  r_assert_cmpstr ((const rchar *)lc + sizeof (RMachoDyLibCmd), ==, "libfoo.dylib");

  r_assert_cmpptr ((lc = r_macho_parser_get_loadcmd (parser, 3)), !=, NULL);
  r_assert_cmpuint (((RMachoRPathCmd *)lc)->path, ==, sizeof (RMachoRPathCmd));
  r_assert_cmpstr ((const rchar *)lc + sizeof (RMachoRPathCmd), ==, "@loader_path/..");

  r_assert_cmpptr ((lc = r_macho_parser_get_loadcmd (parser, 4)), !=, NULL);
  r_assert_cmpmem (((RMachoUUIDCmd *)lc)->uuid, ==, uuid, sizeof (uuid));

  r_assert_cmpptr ((lc = r_macho_parser_get_loadcmd (parser, 5)), !=, NULL);
  r_assert_cmphex (((RMachoBuildVersionCmd *)lc)->minos, ==, 0x000b0000);
  r_assert_cmpuint (((RMachoBuildVersionCmd *)lc)->ntools, ==, 1);
  r_assert_cmpuint (((RMachoBuildToolVersion *)((RMachoBuildVersionCmd *)lc + 1))->tool, ==, 3);
  r_assert_cmphex (((RMachoBuildToolVersion *)((RMachoBuildVersionCmd *)lc + 1))->version, ==, 0x04160100);

  r_assert_cmpptr ((lc = r_macho_parser_get_loadcmd (parser, 6)), !=, NULL);
  r_assert_cmpstr (((RMachoNoteCmd *)lc)->data_owner, ==, "addrable bits");
  r_assert_cmphex (((RMachoNoteCmd *)lc)->offset, ==, 0x1000);
  r_assert_cmphex (((RMachoNoteCmd *)lc)->size, ==, 0x20);

  r_assert_cmpptr ((lc = r_macho_parser_get_loadcmd (parser, 7)), !=, NULL);
  r_assert_cmphex (((RMachoFilesetEntryCmd *)lc)->vmaddr, ==, RUINT64_CONSTANT (0xfffffe0007004000));
  r_assert_cmpuint (((RMachoFilesetEntryCmd *)lc)->entry_id, ==, sizeof (RMachoFilesetEntryCmd));

  r_macho_parser_unref (parser);
}
RTEST_END;
