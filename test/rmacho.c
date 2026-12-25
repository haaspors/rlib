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
    r_test_macho_put32 (macho, 0);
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
  r_test_macho_put32 (macho, 0);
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
  r_test_macho_put32 (macho, 0);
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
  { FALSE, R_BYTE_ORDER == R_BIG_ENDIAN },
  { TRUE,  R_BYTE_ORDER == R_BIG_ENDIAN },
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
