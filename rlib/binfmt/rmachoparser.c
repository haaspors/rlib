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

#include <rlib/rassert.h>
#include <rlib/rmem.h>
#include <rlib/rmemfile.h>
#include <rlib/rstr.h>
#include <rlib/os/rtty.h>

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
  rpointer lc;
  rsize lcsize;       /* what the load commands that can be read take up of it */
};


static int
_check_macho32_header (RMacho32Hdr * hdr, rsize size)
{
  if (R_UNLIKELY (size < sizeof (RMacho32Hdr)))
    return -1;
  if (size - sizeof (RMacho32Hdr) < hdr->sizeofcmds)
    return -1;

  return RMACHO32_IDX;
}

static int
_check_macho64_header (RMacho64Hdr * hdr, rsize size)
{
  if (R_UNLIKELY (size < sizeof (RMacho64Hdr)))
    return -1;
  if (size - sizeof (RMacho64Hdr) < hdr->sizeofcmds)
    return -1;

  return RMACHO64_IDX;
}

static int
_check_macho_header (rpointer mem, rsize size)
{
  if (size >= sizeof (ruint32) && mem != NULL) {
    ruint32 * hdr = mem;
    switch (hdr[0]) {
      case R_MACHO_MAGIC_32:
        return _check_macho32_header (mem, size);
      case R_MACHO_MAGIC_64:
        return _check_macho64_header (mem, size);
      default:
        break;
    }
  }

  return -1;
}

rboolean
r_macho_is_valid (rconstpointer mem)
{
  switch (((const ruint32 *)mem)[0]) {
    case R_MACHO_MAGIC_32:
    case R_MACHO_MAGIC_64:
      return TRUE;
    default:
      break;
  }

  return FALSE;
}

rsize
r_macho_calc_size (rconstpointer mem)
{
  const ruint8 * ptr = mem;
  rsize size, hdrsize, symsize, left;
  ruint32 ncmds;

  switch (((ruint32 *)mem)[0]) {
    case R_MACHO_MAGIC_32:
      {
        const RMacho32Hdr * hdr = mem;
        ncmds = hdr->ncmds;
        ptr += sizeof (RMacho32Hdr);
        hdrsize = sizeof (RMacho32Hdr);
        left = hdr->sizeofcmds;
        symsize = R_MACHO_NLIST32_SIZE;
      }
      break;
    case R_MACHO_MAGIC_64:
      {
        const RMacho64Hdr * hdr = mem;
        ncmds = hdr->ncmds;
        ptr += sizeof (RMacho64Hdr);
        hdrsize = sizeof (RMacho64Hdr);
        left = hdr->sizeofcmds;
        symsize = R_MACHO_NLIST64_SIZE;
      }
      break;
    default:
     return 0;
  }

  size = hdrsize + left;

  for (; ncmds > 0 && left >= sizeof (RMachoLoadCmd); ncmds--) {
    const RMachoLoadCmd * lc = (const RMachoLoadCmd *)ptr;

    if (lc->cmdsize < sizeof (RMachoLoadCmd) || lc->cmdsize > left)
      break;

    switch (lc->cmd) {
      case R_MACHO_LC_SEGMENT:
        if (lc->cmdsize >= sizeof (RMachoSegment32Cmd)) {
          const RMachoSegment32Cmd * cmd = (const RMachoSegment32Cmd *)lc;
          size = MAX (size, (rsize)cmd->fileoff + cmd->filesize);
        }
        break;
      case R_MACHO_LC_SEGMENT_64:
        if (lc->cmdsize >= sizeof (RMachoSegment64Cmd)) {
          const RMachoSegment64Cmd * cmd = (const RMachoSegment64Cmd *)lc;
          size = MAX (size, (rsize)(cmd->fileoff + cmd->filesize));
        }
        break;
      case R_MACHO_LC_SYMTAB:
        if (lc->cmdsize >= sizeof (RMachoSymTabCmd)) {
          /* No segment of an object file covers its symbols and strings. */
          const RMachoSymTabCmd * cmd = (const RMachoSymTabCmd *)lc;
          size = MAX (size, (rsize)cmd->symoff + (rsize)cmd->nsyms * symsize);
          size = MAX (size, (rsize)cmd->stroff + cmd->strsize);
        }
        break;
    }
    ptr += lc->cmdsize;
    left -= lc->cmdsize;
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
  if (parser->file != NULL)
    r_mem_file_unref (parser->file);
  r_free (parser);
}

RMachoParser *
r_macho_parser_new_from_mem (rpointer mem, rsize size)
{
  RMachoParser * ret;
  int machoidx;

  if ((machoidx = _check_macho_header (mem, size)) >= 0) {
    if (R_LIKELY (ret = r_mem_new (RMachoParser))) {
      r_ref_init (ret, r_macho_parser_free);
      ret->file = NULL;
      ret->mem = mem;
      ret->size = size;
      ret->machoidx = machoidx;

      switch (machoidx) {
        case RMACHO32_IDX:
          ret->lc = (ruint8 *)ret->mem + sizeof (RMacho32Hdr);
          break;
        case RMACHO64_IDX:
          ret->lc = (ruint8 *)ret->mem + sizeof (RMacho64Hdr);
          break;
        default:
          r_assert_not_reached ();
      }
      ret->lcsize = r_macho_loadcmds_size (ret->lc,
          ((const RMacho32Hdr *)mem)->sizeofcmds, ((const RMacho32Hdr *)mem)->ncmds);
    }
  } else {
    ret = NULL;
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
  return *(ruint32 *)parser->mem;
}

RMacho32Hdr *
r_macho_parser_get_hdr32 (RMachoParser * parser)
{
  return parser->machoidx == RMACHO32_IDX ? parser->mem : NULL;
}

RMacho64Hdr *
r_macho_parser_get_hdr64 (RMachoParser * parser)
{
  return parser->machoidx == RMACHO64_IDX ? parser->mem : NULL;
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
  return ((const RMacho32Hdr *)parser->mem)->ncmds;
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

