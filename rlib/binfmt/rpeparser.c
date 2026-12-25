/* RLIB - Convenience library for useful things
 * Copyright (C) 2018 Haakon Sporsheim <haakon.sporsheim@gmail.com>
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
#include <rlib/binfmt/rpeparser.h>

#include <rlib/rmem.h>
#include <rlib/rmemfile.h>
#include <rlib/rstr.h>

#include <stddef.h>

struct RPeParser {
  RRef ref;
  RMemFile * file;
  rpointer mem;
  rsize size;
  RPeImageHdr * imghdr;
  rsize imgsize;  /* from imghdr to the end */
  RPeSectionHdr * sectbl;
  rpointer rawdata;
  rpointer copy;  /* what imghdr and sectbl point into when it isn't mem */
};

/* Numbers that follow each other, as { bytes in each, how many }. One byte is for
 * what has no byte order. */
typedef struct {
  ruint8 width;
  ruint8 count;
} RPeFields;

static const RPeFields r_pe_image_fields[] = {
  { 4, 1 }, { 2, 2 }, { 4, 3 }, { 2, 2 },               /* RPeImageHdr */
  { 2, 1 }, { 1, 2 }, { 4, 5 },                         /* RPeOptHdr */
};
static const RPeFields r_pe_winopt32_fields[] = {
  { 4, 4 }, { 2, 6 }, { 4, 4 }, { 2, 2 }, { 4, 6 },     /* RPe32WinOptHdr */
  { 4, 2 * 16 },                                        /* RPeDataDirectory */
};
static const RPeFields r_pe_winopt64_fields[] = {
  { 8, 1 }, { 4, 2 }, { 2, 6 }, { 4, 4 }, { 2, 2 }, { 8, 4 }, { 4, 2 }, /* RPe32PlusWinOptHdr */
  { 4, 2 * 16 },                                        /* RPeDataDirectory */
};
static const RPeFields r_pe_section_fields[] = {
  { 1, 8 }, { 4, 6 }, { 2, 2 }, { 4, 1 },               /* RPeSectionHdr */
};

static void
r_pe_swap (rpointer mem, const RPeFields * fields, rsize count)
{
  ruint8 * ptr = mem;
  rsize i, j;

  for (i = 0; i < count; i++) {
    for (j = 0; j < fields[i].count; j++, ptr += fields[i].width) {
      switch (fields[i].width) {
        case 2: r_store_be16 (ptr, r_load_le16 (ptr)); break;
        case 4: r_store_be32 (ptr, r_load_le32 (ptr)); break;
        case 8: r_store_be64 (ptr, r_load_le64 (ptr)); break;
      }
    }
  }
}

/* Let imghdr and sectbl point to copies in the byte order of a big-endian host.
 * One after the other, as they may overlap in the file. */
static rboolean
r_pe_parser_swap_headers (RPeParser * parser, rsize nsect)
{
  const rsize total = sizeof (RPe32PlusImageHdr) + nsect * sizeof (RPeSectionHdr);
  rsize i;

  if (R_UNLIKELY ((parser->copy = r_malloc0 (total)) == NULL))
    return FALSE;

  r_memcpy (parser->copy, parser->imghdr, MIN (parser->imgsize, sizeof (RPe32PlusImageHdr)));
  parser->imghdr = parser->copy;
  r_pe_swap (parser->imghdr, r_pe_image_fields, R_N_ELEMENTS (r_pe_image_fields));
  switch (r_pe_parser_get_pe32_magic (parser)) {
    case R_PE_PE32_MAGIC:
      r_pe_swap (&((RPe32ImageHdr *)parser->copy)->winopt,
          r_pe_winopt32_fields, R_N_ELEMENTS (r_pe_winopt32_fields));
      break;
    case R_PE_PE32PLUS_MAGIC:
      r_pe_swap (&((RPe32PlusImageHdr *)parser->copy)->winopt,
          r_pe_winopt64_fields, R_N_ELEMENTS (r_pe_winopt64_fields));
      break;
  }

  r_memcpy ((ruint8 *)parser->copy + sizeof (RPe32PlusImageHdr), parser->sectbl, nsect * sizeof (RPeSectionHdr));
  parser->sectbl = (RPeSectionHdr *)((ruint8 *)parser->copy + sizeof (RPe32PlusImageHdr));
  for (i = 0; i < nsect; i++)
    r_pe_swap (&parser->sectbl[i], r_pe_section_fields, R_N_ELEMENTS (r_pe_section_fields));

  return TRUE;
}

static RPeParser *
r_pe_parser_new_from_mem_file (RMemFile * file)
{
  RPeParser * ret = NULL;

  if (file != NULL) {
    rpointer mem = r_mem_file_get_mem (file);
    rsize size = r_mem_file_get_size (file);

    if ((ret = r_pe_parser_new_from_mem (mem, size)) != NULL) {
      ret->file = r_mem_file_ref (file);
    }
  }

  return ret;
}

RPeParser *
r_pe_parser_new (const rchar * filename)
{
  RPeParser * ret = NULL;
  RMemFile * file;

  file = r_mem_file_new (filename, R_MEM_PROT_READ|R_MEM_PROT_WRITE, FALSE);
  if (file != NULL) {
    ret = r_pe_parser_new_from_mem_file (file);
    r_mem_file_unref (file);
  }

  return ret;
}

RPeParser *
r_pe_parser_new_from_handle (RIOHandle handle)
{
  RPeParser * ret = NULL;
  RMemFile * file;

  file = r_mem_file_new_from_handle (handle, R_MEM_PROT_READ|R_MEM_PROT_WRITE, FALSE);
  if (file != NULL) {
    ret = r_pe_parser_new_from_mem_file (file);
    r_mem_file_unref (file);
  }

  return ret;
}

static void
r_pe_parser_free (RPeParser * parser)
{
  if (parser->file != NULL)
    r_mem_file_unref (parser->file);
  r_free (parser->copy);
  r_free (parser);
}

RPeParser *
r_pe_parser_new_from_mem (rpointer mem, rsize size)
{
  RPeParser * ret = NULL;
  RPeImageHdr * hdr;
  const RPeDosHdr * dos;
  rsize sectbl_off, rawdata_off, lfanew, nsect;

  if (R_UNLIKELY (mem == NULL || size < sizeof (RPeDosHdr)))
    return NULL;

  /* Pre-validate dos->lfanew before r_pe_image_from_dos_header dereferences it. */
  dos = mem;
  lfanew = RUINT32_FROM_LE (dos->lfanew);
  if (RUINT16_FROM_LE (dos->magic) != R_PE_DOS_MAGIC ||
      lfanew > size ||
      size - lfanew < sizeof (RPeImageHdr))
    return NULL;

  if ((hdr = r_pe_image_from_dos_header (mem)) != NULL) {
    nsect = RUINT16_FROM_LE (hdr->coff.nsect);
    sectbl_off = lfanew + sizeof (RPeImageHdr) + RUINT16_FROM_LE (hdr->coff.size_opthdr);
    if (sectbl_off > size ||
        (size - sectbl_off) / sizeof (RPeSectionHdr) < nsect)
      return NULL;
    rawdata_off = sectbl_off + nsect * sizeof (RPeSectionHdr);

    if (R_LIKELY (ret = r_mem_new (RPeParser))) {
      r_ref_init (ret, r_pe_parser_free);
      ret->file = NULL;
      ret->mem = mem;
      ret->size = size;
      ret->imghdr = hdr;
      ret->imgsize = size - lfanew;
      ret->sectbl = (RPeSectionHdr *)((ruint8 *)mem + sectbl_off);
      ret->rawdata = (ruint8 *)mem + rawdata_off;
      ret->copy = NULL;

      if (R_BYTE_ORDER == R_BIG_ENDIAN && !r_pe_parser_swap_headers (ret, nsect)) {
        r_pe_parser_unref (ret);
        return NULL;
      }
    }
  }

  return ret;
}

ruint16
r_pe_parser_get_machine (const RPeParser * parser)
{
  return parser->imghdr->coff.machine;
}

ruint16
r_pe_parser_get_section_count (const RPeParser * parser)
{
  return parser->imghdr->coff.nsect;
}

ruint32
r_pe_parser_get_time_date_stamp (const RPeParser * parser)
{
  return parser->imghdr->coff.ts;
}

ruint32
r_pe_parser_get_ptr_symbol_table (const RPeParser * parser)
{
  return parser->imghdr->coff.ptr_symtbl;
}

ruint32
r_pe_parser_get_symbol_count (const RPeParser * parser)
{
  return parser->imghdr->coff.nsyms;
}

ruint16
r_pe_parser_get_size_opt_hdr (const RPeParser * parser)
{
  return parser->imghdr->coff.size_opthdr;
}

ruint16
r_pe_parser_get_characteristics (const RPeParser * parser)
{
  return parser->imghdr->coff.characteristics;
}


ruint16
r_pe_parser_get_pe32_magic (RPeParser * parser)
{
  const RPeOptHdr * opt = r_pe_parser_get_optional_hdr (parser);
  return opt != NULL ? opt->magic : 0;
}

RPeOptHdr *
r_pe_parser_get_optional_hdr (RPeParser * parser)
{
  if (parser != NULL && parser->imghdr != NULL &&
      parser->imgsize >= sizeof (RPeImageHdr) + sizeof (RPeOptHdr))
    return (RPeOptHdr *)(parser->imghdr + 1);

  return NULL;
}

RPe32ImageHdr *
r_pe_parser_get_pe32_image_hdr (RPeParser * parser)
{
  if (r_pe_parser_get_pe32_magic (parser) == R_PE_PE32_MAGIC &&
      parser->imgsize >= offsetof (RPe32ImageHdr, datadir)) {
    RPe32ImageHdr * hdr = (RPe32ImageHdr *)parser->imghdr;

    if ((parser->imgsize - offsetof (RPe32ImageHdr, datadir)) / sizeof (RPeDataDirectory) >=
        MIN (hdr->winopt.number_rva_and_sizes, R_N_ELEMENTS (hdr->datadir)))
      return hdr;
  }

  return NULL;
}

RPe32PlusImageHdr *
r_pe_parser_get_pe32p_image_hdr (RPeParser * parser)
{
  if (r_pe_parser_get_pe32_magic (parser) == R_PE_PE32PLUS_MAGIC &&
      parser->imgsize >= offsetof (RPe32PlusImageHdr, datadir)) {
    RPe32PlusImageHdr * hdr = (RPe32PlusImageHdr *)parser->imghdr;

    if ((parser->imgsize - offsetof (RPe32PlusImageHdr, datadir)) / sizeof (RPeDataDirectory) >=
        MIN (hdr->winopt.number_rva_and_sizes, R_N_ELEMENTS (hdr->datadir)))
      return hdr;
  }

  return NULL;
}



RPeSectionHdr *
r_pe_parser_get_section_hdr_by_idx (RPeParser * parser, ruint16 idx)
{
  if (parser != NULL && idx < parser->imghdr->coff.nsect)
    return &parser->sectbl[idx];

  return NULL;
}

RPeSectionHdr *
r_pe_parser_get_section_hdr_by_data_dir (RPeParser * parser, RPeDataDirEntry entry)
{
  const RPeDataDirectory * dd;
  const RPe32ImageHdr * hdr32;
  const RPe32PlusImageHdr * hdr64;
  ruint32 nentries;
  ruint32 rva;
  ruint16 i;

  if (R_UNLIKELY (parser == NULL || parser->imghdr == NULL)) return NULL;
  if (R_UNLIKELY ((unsigned int) entry >= R_PE_DATA_DIR_ZERO)) return NULL;

  if ((hdr32 = r_pe_parser_get_pe32_image_hdr (parser)) != NULL) {
    dd = hdr32->datadir;
    nentries = hdr32->winopt.number_rva_and_sizes;
  } else if ((hdr64 = r_pe_parser_get_pe32p_image_hdr (parser)) != NULL) {
    dd = hdr64->datadir;
    nentries = hdr64->winopt.number_rva_and_sizes;
  } else {
    return NULL;
  }

  if ((unsigned int) entry >= nentries || dd[entry].vmaddr == 0)
    return NULL;

  rva = dd[entry].vmaddr;
  for (i = 0; i < parser->imghdr->coff.nsect; i++) {
    RPeSectionHdr * sec = &parser->sectbl[i];
    if (rva >= sec->vmaddr && rva - sec->vmaddr < sec->vmsize)
      return sec;
  }

  return NULL;
}

RPeSectionHdr *
r_pe_parser_get_section_hdr_by_name (RPeParser * parser, const rchar * name, rssize nsize)
{
  ruint16 i;

  if (R_UNLIKELY (parser == NULL || parser->imghdr == NULL)) return NULL;
  if (R_UNLIKELY (name == NULL)) return NULL;

  for (i = 0; i < parser->imghdr->coff.nsect; i++) {
    RPeSectionHdr * sec = &parser->sectbl[i];
    rssize len = 0;

    /* A name that takes up all of its field has no terminator. */
    while (len < (rssize)sizeof (sec->name) && sec->name[len] != 0)
      len++;
    if (r_strcmp_size (sec->name, len, name, nsize) == 0)
      return sec;
  }

  return NULL;
}

