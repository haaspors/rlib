/* RLIB - Convenience library for useful things
 * Copyright (C) 2017 Haakon Sporsheim <haakon.sporsheim@gmail.com>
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
#include <rlib/binfmt/rmachoparser.h>

#include <rlib/rmem.h>
#include <rlib/rmemfile.h>
#include <rlib/rstr.h>
#include <rlib/os/rtty.h>

#include <stddef.h>

#define RMACHO32_IDX  0
#define RMACHO64_IDX  1

#define R_MACHO_NAME_SIZE     16
/* The size of one entry in the symbol table */
#define R_MACHO_NLIST32_SIZE  12
#define R_MACHO_NLIST64_SIZE  16

struct RMachoParser {
  RRef ref;
  RMemFile * file;
  rpointer mem;
  rsize size;
  int machoidx;
  rboolean be;
  /* The header and the load commands: the start of mem, or a copy in host byte
   * order when the file has the other one. */
  rpointer hdr;
  rpointer lc;
  rsize lcsize;       /* what the load commands that can be read take up of it */
};


/* What a load command holds after cmd and cmdsize, in the order of the file: a name,
 * numbers of 64 bits, and then as many of 32 bits as its structure has room for.
 * Offsets of strings are numbers too, the strings after them are not. */
#define R_MACHO_LC_LAYOUT(cmd, type, name, quads)                             \
  { cmd, name, quads, (sizeof (type) - sizeof (RMachoLoadCmd) - (name) -      \
      (quads) * sizeof (ruint64)) / sizeof (ruint32) }

static const struct {
  ruint32 cmd;
  ruint8 name;    /* bytes */
  ruint8 quads;
  ruint8 words;
} r_macho_lc_layouts[] = {
  R_MACHO_LC_LAYOUT (R_MACHO_LC_SEGMENT, RMachoSegment32Cmd, R_MACHO_NAME_SIZE, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_SYMTAB, RMachoSymTabCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_SYMSEG, RMachoSymSegCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_THREAD, RMachoThreadCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_UNIXTHREAD, RMachoThreadCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_LOADFVMLIB, RMachoFVMLibCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_IDFVMLIB, RMachoFVMLibCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_FVMFILE, RMachoFVMFileCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_DYSYMTAB, RMachoDySymTabCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_LOAD_DYLIB, RMachoDyLibCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_ID_DYLIB, RMachoDyLibCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_LOAD_DYLINKER, RMachoDylinkerCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_ID_DYLINKER, RMachoDylinkerCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_PREBOUND_DYLIB, RMachoPreboundDylibCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_ROUTINES, RMachoRoutines32Cmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_SUB_FRAMEWORK, RMachoSubFrameworkCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_SUB_UMBRELLA, RMachoSubUmbrellaCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_SUB_CLIENT, RMachoSubClientCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_SUB_LIBRARY, RMachoSubLibraryCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_TWOLEVEL_HINTS, RMachoTwoLevelHintsCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_PREBIND_CKSUM, RMachoPrebindCksumCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_LOAD_WEAK_DYLIB, RMachoDyLibCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_SEGMENT_64, RMachoSegment64Cmd, R_MACHO_NAME_SIZE, 4),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_ROUTINES_64, RMachoRoutines64Cmd, 0, 8),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_RPATH, RMachoRPathCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_CODE_SIGNATURE, RMachoLinkeditDataCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_SEGMENT_SPLIT_INFO, RMachoLinkeditDataCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_REEXPORT_DYLIB, RMachoDyLibCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_LAZY_LOAD_DYLIB, RMachoDyLibCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_ENCRYPTION_INFO, RMachoEncryptionInfo32Cmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_DYLD_INFO, RMachoDyldInfoCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_DYLD_INFO_ONLY, RMachoDyldInfoCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_LOAD_UPWARD_DYLIB, RMachoDyLibCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_VERSION_MIN_MACOSX, RMachoVersionMinCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_VERSION_MIN_IPHONEOS, RMachoVersionMinCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_FUNCTION_STARTS, RMachoLinkeditDataCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_DYLD_ENVIRONMENT, RMachoDylinkerCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_MAIN, RMachoEntryPointCmd, 0, 2),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_DATA_IN_CODE, RMachoLinkeditDataCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_SOURCE_VERSION, RMachoSourceVersionCmd, 0, 1),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_DYLIB_CODE_SIGN_DRS, RMachoLinkeditDataCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_ENCRYPTION_INFO_64, RMachoEncryptionInfo64Cmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_LINKER_OPTION, RMachoLinkerOptionCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_LINKER_OPTIMIZATION_HINT, RMachoLinkeditDataCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_VERSION_MIN_TVOS, RMachoVersionMinCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_VERSION_MIN_WATCHOS, RMachoVersionMinCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_NOTE, RMachoNoteCmd, R_MACHO_NAME_SIZE, 2),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_BUILD_VERSION, RMachoBuildVersionCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_DYLD_EXPORTS_TRIE, RMachoLinkeditDataCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_DYLD_CHAINED_FIXUPS, RMachoLinkeditDataCmd, 0, 0),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_FILESET_ENTRY, RMachoFilesetEntryCmd, 0, 2),
  R_MACHO_LC_LAYOUT (R_MACHO_LC_ATOM_INFO, RMachoLinkeditDataCmd, 0, 0),
};

static inline ruint32
r_macho_load32 (const ruint8 * mem, rsize off, rboolean be)
{
  return be ? r_load_be32 (mem + off) : r_load_le32 (mem + off);
}

static inline ruint64
r_macho_load64 (const ruint8 * mem, rsize off, rboolean be)
{
  return be ? r_load_be64 (mem + off) : r_load_le64 (mem + off);
}

/* Swap @quads numbers of 64 bits and then @words of 32, as far as they are in the
 * @size bytes at @mem. */
static void
r_macho_swap (ruint8 * mem, rsize size, rsize quads, rsize words)
{
  for (; quads > 0 && size >= sizeof (ruint64); quads--) {
    r_store_le64 (mem, r_load_be64 (mem));
    mem += sizeof (ruint64);
    size -= sizeof (ruint64);
  }
  for (; words > 0 && size >= sizeof (ruint32); words--) {
    r_store_le32 (mem, r_load_be32 (mem));
    mem += sizeof (ruint32);
    size -= sizeof (ruint32);
  }
}

/* Swap the numbers of a load command whose cmd and cmdsize are swapped already. */
static void
r_macho_swap_loadcmd (RMachoLoadCmd * lc)
{
  ruint8 * mem = (ruint8 *)lc;
  rsize off, i;

  for (i = 0; i < R_N_ELEMENTS (r_macho_lc_layouts); i++) {
    if (r_macho_lc_layouts[i].cmd == lc->cmd)
      break;
  }
  if (i == R_N_ELEMENTS (r_macho_lc_layouts))
    return;

  if ((off = sizeof (RMachoLoadCmd) + r_macho_lc_layouts[i].name) < lc->cmdsize)
    r_macho_swap (mem + off, lc->cmdsize - off, r_macho_lc_layouts[i].quads, r_macho_lc_layouts[i].words);

  /* The rest of a build version is its tools, and of a segment its sections, which
   * start with two names. */
  if (lc->cmd == R_MACHO_LC_SEGMENT) {
    for (off = sizeof (RMachoSegment32Cmd); lc->cmdsize >= off + sizeof (RMachoSection32); off += sizeof (RMachoSection32))
      r_macho_swap (mem + off + 2 * R_MACHO_NAME_SIZE, sizeof (RMachoSection32) - 2 * R_MACHO_NAME_SIZE, 0, 9);
  } else if (lc->cmd == R_MACHO_LC_SEGMENT_64) {
    for (off = sizeof (RMachoSegment64Cmd); lc->cmdsize >= off + sizeof (RMachoSection64); off += sizeof (RMachoSection64))
      r_macho_swap (mem + off + 2 * R_MACHO_NAME_SIZE, sizeof (RMachoSection64) - 2 * R_MACHO_NAME_SIZE, 2, 8);
  } else if (lc->cmd == R_MACHO_LC_BUILD_VERSION) {
    for (off = sizeof (RMachoBuildVersionCmd); lc->cmdsize >= off + sizeof (RMachoBuildToolVersion); off += sizeof (RMachoBuildToolVersion))
      r_macho_swap (mem + off, sizeof (RMachoBuildToolVersion), 0, 2);
  }
}

/* The size of the header that goes with the magic number of @mem, 0 if it has none. */
static rsize
r_macho_hdr_size (const ruint8 * mem, rboolean * be)
{
  ruint32 magic = r_load_be32 (mem);

  if (!(*be = magic == R_MACHO_MAGIC_32 || magic == R_MACHO_MAGIC_64))
    magic = r_load_le32 (mem);

  switch (magic) {
    case R_MACHO_MAGIC_32:
      return sizeof (RMacho32Hdr);
    case R_MACHO_MAGIC_64:
      return sizeof (RMacho64Hdr);
    default:
      return 0;
  }
}

/* A copy of the header and the load commands, @size bytes, in host byte order. */
static rpointer
r_macho_dup_swapped (rconstpointer mem, rsize hdrsize, rsize size)
{
  ruint8 * ret;
  rsize off;
  RMachoLoadCmd * lc;

  if (R_UNLIKELY ((ret = r_memdup (mem, size)) == NULL))
    return NULL;

  r_macho_swap (ret, hdrsize, 0, hdrsize / sizeof (ruint32));
  for (off = hdrsize; size - off >= sizeof (RMachoLoadCmd); off += lc->cmdsize) {
    lc = (RMachoLoadCmd *)(ret + off);
    r_macho_swap (ret + off, sizeof (RMachoLoadCmd), 0, 2);
    if (lc->cmdsize < sizeof (RMachoLoadCmd) || lc->cmdsize > size - off)
      break;
    r_macho_swap_loadcmd (lc);
  }

  return ret;
}

rboolean
r_macho_is_valid (rconstpointer mem)
{
  rboolean be;
  return r_macho_hdr_size (mem, &be) > 0;
}

rsize
r_macho_calc_size (rconstpointer mem)
{
  const ruint8 * ptr = mem;
  rsize size, hdrsize, left, cmdsize;
  ruint32 ncmds;
  rboolean be;

  if ((hdrsize = r_macho_hdr_size (mem, &be)) == 0)
    return 0;

  ncmds = r_macho_load32 (ptr, offsetof (RMacho32Hdr, ncmds), be);
  left = r_macho_load32 (ptr, offsetof (RMacho32Hdr, sizeofcmds), be);
  size = hdrsize + left;

  for (ptr += hdrsize; ncmds > 0 && left >= sizeof (RMachoLoadCmd); ncmds--) {
    rsize off, len;

    cmdsize = r_macho_load32 (ptr, offsetof (RMachoLoadCmd, cmdsize), be);
    if (cmdsize < sizeof (RMachoLoadCmd) || cmdsize > left)
      break;

    switch (r_macho_load32 (ptr, offsetof (RMachoLoadCmd, cmd), be)) {
      case R_MACHO_LC_SEGMENT:
        if (cmdsize < sizeof (RMachoSegment32Cmd))
          break;
        off = r_macho_load32 (ptr, offsetof (RMachoSegment32Cmd, fileoff), be);
        len = r_macho_load32 (ptr, offsetof (RMachoSegment32Cmd, filesize), be);
        size = MAX (size, off + len);
        break;
      case R_MACHO_LC_SEGMENT_64:
        if (cmdsize < sizeof (RMachoSegment64Cmd))
          break;
        off = (rsize)r_macho_load64 (ptr, offsetof (RMachoSegment64Cmd, fileoff), be);
        len = (rsize)r_macho_load64 (ptr, offsetof (RMachoSegment64Cmd, filesize), be);
        size = MAX (size, off + len);
        break;
      case R_MACHO_LC_SYMTAB:
        /* No segment of an object file covers its symbols and strings. */
        if (cmdsize < sizeof (RMachoSymTabCmd))
          break;
        off = r_macho_load32 (ptr, offsetof (RMachoSymTabCmd, symoff), be);
        len = r_macho_load32 (ptr, offsetof (RMachoSymTabCmd, nsyms), be);
        len *= hdrsize == sizeof (RMacho64Hdr) ? R_MACHO_NLIST64_SIZE : R_MACHO_NLIST32_SIZE;
        size = MAX (size, off + len);
        off = r_macho_load32 (ptr, offsetof (RMachoSymTabCmd, stroff), be);
        len = r_macho_load32 (ptr, offsetof (RMachoSymTabCmd, strsize), be);
        size = MAX (size, off + len);
        break;
    }
    ptr += cmdsize;
    left -= cmdsize;
  }

  return size;
}


/* The size of the first @ncmds load commands, or of those before the first one that
 * doesn't end within the @total bytes at @lc. */
static rsize
r_macho_loadcmds_size (const ruint8 * lc, rsize total, ruint32 ncmds)
{
  rsize off;

  for (off = 0; ncmds > 0 && total - off >= sizeof (RMachoLoadCmd); ncmds--) {
    const ruint32 cmdsize = ((const RMachoLoadCmd *)(lc + off))->cmdsize;

    if (cmdsize < sizeof (RMachoLoadCmd) || cmdsize > total - off)
      break;
    off += cmdsize;
  }

  return off;
}

static void
r_macho_parser_free (RMachoParser * parser)
{
  if (parser->hdr != parser->mem)
    r_free (parser->hdr);
  if (parser->file != NULL)
    r_mem_file_unref (parser->file);
  r_free (parser);
}

RMachoParser *
r_macho_parser_new_from_mem (rpointer mem, rsize size)
{
  RMachoParser * ret;
  rsize hdrsize, cmdsize;
  rboolean be;

  if (R_UNLIKELY (mem == NULL || size < sizeof (RMacho32Hdr)))
    return NULL;
  if ((hdrsize = r_macho_hdr_size (mem, &be)) == 0 || size < hdrsize)
    return NULL;
  cmdsize = r_macho_load32 (mem, offsetof (RMacho32Hdr, sizeofcmds), be);
  if (size - hdrsize < cmdsize)
    return NULL;

  if (R_LIKELY (ret = r_mem_new (RMachoParser))) {
    r_ref_init (ret, r_macho_parser_free);
    ret->file = NULL;
    ret->mem = mem;
    ret->size = size;
    ret->machoidx = hdrsize == sizeof (RMacho64Hdr) ? RMACHO64_IDX : RMACHO32_IDX;
    ret->be = be;
    ret->hdr = mem;
    if (be != (R_BYTE_ORDER == R_BIG_ENDIAN))
      ret->hdr = r_macho_dup_swapped (mem, hdrsize, hdrsize + cmdsize);
    if (R_UNLIKELY (ret->hdr == NULL)) {
      r_macho_parser_unref (ret);
      return NULL;
    }
    ret->lc = (ruint8 *)ret->hdr + hdrsize;
    ret->lcsize = r_macho_loadcmds_size (ret->lc, cmdsize, ((const RMacho32Hdr *)ret->hdr)->ncmds);
  }

  return ret;
}

static RMachoParser *
r_macho_parser_new_from_mem_file (RMemFile * file)
{
  RMachoParser * ret = NULL;

  if (file != NULL) {
    rpointer mem = r_mem_file_get_mem (file);
    rsize size = r_mem_file_get_size (file);

    if ((ret = r_macho_parser_new_from_mem (mem, size)) != NULL) {
      ret->file = r_mem_file_ref (file);
    }
  }

  return ret;
}

RMachoParser *
r_macho_parser_new (const rchar * filename)
{
  RMachoParser * ret = NULL;
  RMemFile * file;

  file = r_mem_file_new (filename, R_MEM_PROT_READ|R_MEM_PROT_WRITE, FALSE);
  if (file != NULL) {
    ret = r_macho_parser_new_from_mem_file (file);
    r_mem_file_unref (file);
  }

  return ret;
}

RMachoParser *
r_macho_parser_new_from_handle (RIOHandle handle)
{
  RMachoParser * ret = NULL;
  RMemFile * file;

  file = r_mem_file_new_from_handle (handle, R_MEM_PROT_READ|R_MEM_PROT_WRITE, FALSE);
  if (file != NULL) {
    ret = r_macho_parser_new_from_mem_file (file);
    r_mem_file_unref (file);
  }

  return ret;
}

ruint32
r_macho_parser_get_magic (RMachoParser * parser)
{
  return ((const RMacho32Hdr *)parser->hdr)->magic;
}

rboolean
r_macho_parser_is_big_endian (RMachoParser * parser)
{
  return parser->be;
}

RMacho32Hdr *
r_macho_parser_get_hdr32 (RMachoParser * parser)
{
  return parser->machoidx == RMACHO32_IDX ? parser->hdr : NULL;
}

RMacho64Hdr *
r_macho_parser_get_hdr64 (RMachoParser * parser)
{
  return parser->machoidx == RMACHO64_IDX ? parser->hdr : NULL;
}

ruint32
r_macho_parser_get_base_addr32 (RMachoParser * parser)
{
  RMachoSegment32Cmd * seg;

  if ((seg = r_macho_parser_find_segment32 (parser, R_STR_WITH_SIZE_ARGS (R_MACHO_SEG_PAGEZERO))) != NULL) {
    return seg->vmsize;
  } else if ((seg = r_macho_parser_find_segment32 (parser, R_STR_WITH_SIZE_ARGS (R_MACHO_SEG_TEXT))) != NULL) {
    return seg->vmaddr;
  }

  return RUINT32_MAX;
}

ruint64
r_macho_parser_get_base_addr64 (RMachoParser * parser)
{
  RMachoSegment64Cmd * seg;

  if ((seg = r_macho_parser_find_segment64 (parser, R_STR_WITH_SIZE_ARGS (R_MACHO_SEG_PAGEZERO))) != NULL) {
    return seg->vmsize;
  } else if ((seg = r_macho_parser_find_segment64 (parser, R_STR_WITH_SIZE_ARGS (R_MACHO_SEG_TEXT))) != NULL) {
    return seg->vmaddr;
  }

  return RUINT32_MAX;
}

rsize
r_macho_parser_get_loadcmd_count (RMachoParser * parser)
{
  return ((const RMacho32Hdr *)parser->hdr)->ncmds;
}

/* The load command after @lc, or the first one. NULL when there are no more. */
static RMachoLoadCmd *
r_macho_parser_next_loadcmd (const RMachoParser * parser, const RMachoLoadCmd * lc)
{
  rsize off = 0;

  if (lc != NULL)
    off = RPOINTER_TO_SIZE (lc) - RPOINTER_TO_SIZE (parser->lc) + lc->cmdsize;

  return off < parser->lcsize ? (RMachoLoadCmd *)((ruint8 *)parser->lc + off) : NULL;
}

RMachoLoadCmd *
r_macho_parser_get_loadcmd (RMachoParser * parser, ruint16 idx)
{
  RMachoLoadCmd * lc;

  if (idx >= r_macho_parser_get_loadcmd_count (parser))
    return NULL;

  for (lc = r_macho_parser_next_loadcmd (parser, NULL); lc != NULL && idx > 0; idx--)
    lc = r_macho_parser_next_loadcmd (parser, lc);

  return lc;
}

/* The next load command after @lc that is a segment of the parser's class. */
static RMachoLoadCmd *
r_macho_parser_next_segment (const RMachoParser * parser, const RMachoLoadCmd * lc)
{
  const ruint32 cmd = parser->machoidx == RMACHO64_IDX ?
    R_MACHO_LC_SEGMENT_64 : R_MACHO_LC_SEGMENT;
  const ruint32 size = parser->machoidx == RMACHO64_IDX ?
    sizeof (RMachoSegment64Cmd) : sizeof (RMachoSegment32Cmd);
  RMachoLoadCmd * ret = r_macho_parser_next_loadcmd (parser, lc);

  while (ret != NULL && (ret->cmd != cmd || ret->cmdsize < size))
    ret = r_macho_parser_next_loadcmd (parser, ret);

  return ret;
}

/* A name that takes up all of its field has no terminator. */
static rboolean
r_macho_name_equals (const rchar field[R_MACHO_NAME_SIZE], const rchar * name, rssize size)
{
  rssize len = 0;

  while (len < R_MACHO_NAME_SIZE && field[len] != 0)
    len++;

  return r_strcmp_size (field, len, name, size) == 0;
}

RMachoSegment32Cmd *
r_macho_parser_find_segment32 (RMachoParser * parser, const rchar * name, rssize size)
{
  RMachoLoadCmd * lc = NULL;

  if (r_macho_parser_get_hdr32 (parser) == NULL)
    return NULL;

  while ((lc = r_macho_parser_next_segment (parser, lc)) != NULL) {
    if (r_macho_name_equals (((RMachoSegment32Cmd *)lc)->segname, name, size))
      return (RMachoSegment32Cmd *)lc;
  }

  return NULL;
}

RMachoSegment64Cmd *
r_macho_parser_find_segment64 (RMachoParser * parser, const rchar * name, rssize size)
{
  RMachoLoadCmd * lc = NULL;

  if (r_macho_parser_get_hdr64 (parser) == NULL)
    return NULL;

  while ((lc = r_macho_parser_next_segment (parser, lc)) != NULL) {
    if (r_macho_name_equals (((RMachoSegment64Cmd *)lc)->segname, name, size))
      return (RMachoSegment64Cmd *)lc;
  }

  return NULL;
}

RMachoSection32 *
r_macho_parser_get_section32 (RMachoParser * parser, RMachoSegment32Cmd * cmd, ruint16 idx)
{
  if (R_UNLIKELY (parser == NULL || cmd == NULL))
    return NULL;
  if (R_UNLIKELY (cmd->lc.cmdsize < sizeof (*cmd) + ((rsize)idx + 1) * sizeof (RMachoSection32) ||
        idx >= cmd->nsects))
    return NULL;
  return ((RMachoSection32 * )(cmd + 1)) + idx;
}

RMachoSection64 *
r_macho_parser_get_section64 (RMachoParser * parser, RMachoSegment64Cmd * cmd, ruint16 idx)
{
  if (R_UNLIKELY (parser == NULL || cmd == NULL))
    return NULL;
  if (R_UNLIKELY (cmd->lc.cmdsize < sizeof (*cmd) + ((rsize)idx + 1) * sizeof (RMachoSection64) ||
        idx >= cmd->nsects))
    return NULL;
  return ((RMachoSection64 * )(cmd + 1)) + idx;
}

RMachoSection32 *
r_macho_parser_find_section32 (RMachoParser * parser, const rchar * name, rssize size)
{
  RMachoLoadCmd * lc = NULL;

  if (R_UNLIKELY (parser == NULL || name == NULL))
    return NULL;
  if (r_macho_parser_get_hdr32 (parser) == NULL)
    return NULL;

  while ((lc = r_macho_parser_next_segment (parser, lc)) != NULL) {
    RMachoSection32 * sec;
    ruint32 i;

    for (i = 0; i <= RUINT16_MAX &&
        (sec = r_macho_parser_get_section32 (parser, (RMachoSegment32Cmd *)lc, (ruint16)i)) != NULL; i++) {
      if (r_macho_name_equals (sec->sectname, name, size))
        return sec;
    }
  }

  return NULL;
}

RMachoSection64 *
r_macho_parser_find_section64 (RMachoParser * parser, const rchar * name, rssize size)
{
  RMachoLoadCmd * lc = NULL;

  if (R_UNLIKELY (parser == NULL || name == NULL))
    return NULL;
  if (r_macho_parser_get_hdr64 (parser) == NULL)
    return NULL;

  while ((lc = r_macho_parser_next_segment (parser, lc)) != NULL) {
    RMachoSection64 * sec;
    ruint32 i;

    for (i = 0; i <= RUINT16_MAX &&
        (sec = r_macho_parser_get_section64 (parser, (RMachoSegment64Cmd *)lc, (ruint16)i)) != NULL; i++) {
      if (r_macho_name_equals (sec->sectname, name, size))
        return sec;
    }
  }

  return NULL;
}

rpointer
r_macho_parser_s32cmd_get_data (RMachoParser * parser, RMachoSegment32Cmd * sc, rsize * size)
{
  if (R_UNLIKELY (parser == NULL || sc == NULL || sc->lc.cmdsize < sizeof (*sc)))
    return NULL;

  if (R_UNLIKELY (sc->fileoff > parser->size ||
        sc->filesize > parser->size - sc->fileoff))
    return NULL;

  if (size != NULL)
    *size = (rsize)sc->filesize;
  return (ruint8 *)parser->mem + (rsize)sc->fileoff;
}

rpointer
r_macho_parser_s64cmd_get_data (RMachoParser * parser, RMachoSegment64Cmd * sc, rsize * size)
{
  if (R_UNLIKELY (parser == NULL || sc == NULL || sc->lc.cmdsize < sizeof (*sc)))
    return NULL;

  if (R_UNLIKELY (sc->fileoff > parser->size ||
        sc->filesize > parser->size - sc->fileoff))
    return NULL;

  if (size != NULL)
    *size = (rsize)sc->filesize;
  return (ruint8 *)parser->mem + (rsize)sc->fileoff;
}

