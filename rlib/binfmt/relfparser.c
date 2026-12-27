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
#include <rlib/binfmt/relfparser.h>

#include <rlib/concurrency/ratomic.h>
#include <rlib/rmem.h>
#include <rlib/rmemfile.h>
#include <rlib/rstr.h>

#define RELF32_IDX  0
#define RELF64_IDX  1

struct RElfParser {
  rauint refcount;
  RMemFile * file;
  rpointer mem;
  rboolean owns_mem;
  rsize size;
  int elfidx;
  ruint64 tls;      /* where the segment for thread-local storage starts, or 0 */
};

/* TRUE when the ELF's e_ident[EI_DATA] byte order differs from the host, so
 * multi-byte fields must be swapped before they can be read natively. */
static rboolean
r_elf_data_needs_swap (ruint8 data)
{
#if R_BYTE_ORDER == R_BIG_ENDIAN
  return data == R_ELF_DATA2LSB;
#else
  return data == R_ELF_DATA2MSB;
#endif
}

rsize
r_elf_calc_size (rpointer mem)
{
  ruint8 * ident = mem;
  if (ident[R_ELF_IDX_MAG0] == R_ELF_MAG0 && ident[R_ELF_IDX_MAG1] == R_ELF_MAG1 &&
      ident[R_ELF_IDX_MAG2] == R_ELF_MAG2 && ident[R_ELF_IDX_MAG3] == R_ELF_MAG3) {
    rboolean swap = r_elf_data_needs_swap (ident[R_ELF_IDX_DATA]);
    rsize phend, shend;

    switch (ident[R_ELF_IDX_CLASS]) {
      case R_ELF_CLASS32:
        {
          RElf32EHdr * hdr = mem;
          ruint32 phoff = hdr->phoff, shoff = hdr->shoff;
          ruint16 phentsize = hdr->phentsize, phnum = hdr->phnum;
          ruint16 shentsize = hdr->shentsize, shnum = hdr->shnum;
          if (swap) {
            phoff = RUINT32_BSWAP (phoff); shoff = RUINT32_BSWAP (shoff);
            phentsize = RUINT16_BSWAP (phentsize); phnum = RUINT16_BSWAP (phnum);
            shentsize = RUINT16_BSWAP (shentsize); shnum = RUINT16_BSWAP (shnum);
          }
          phend = phoff + (rsize)phentsize * phnum;
          shend = shoff + (rsize)shentsize * shnum;
        }
        break;
      case R_ELF_CLASS64:
        {
          RElf64EHdr * hdr = mem;
          ruint64 phoff = hdr->phoff, shoff = hdr->shoff;
          ruint16 phentsize = hdr->phentsize, phnum = hdr->phnum;
          ruint16 shentsize = hdr->shentsize, shnum = hdr->shnum;
          if (swap) {
            phoff = RUINT64_BSWAP (phoff); shoff = RUINT64_BSWAP (shoff);
            phentsize = RUINT16_BSWAP (phentsize); phnum = RUINT16_BSWAP (phnum);
            shentsize = RUINT16_BSWAP (shentsize); shnum = RUINT16_BSWAP (shnum);
          }
          phend = phoff + (rsize)phentsize * phnum;
          shend = shoff + (rsize)shentsize * shnum;
        }
        break;
      case R_ELF_CLASSNONE:
      default:
       goto beach;
    }

    return MAX (phend, shend);
  }

beach:
  return 0;
}


static int
_check_elf32_header (RElf32EHdr * hdr, rsize size)
{
  rsize phsize, shsize;

  if (R_UNLIKELY (size < sizeof (RElf32EHdr) || size < hdr->ehsize))
    return -1;
  if (R_UNLIKELY ((hdr->phnum > 0 && hdr->phentsize < sizeof (RElf32PHdr)) ||
        (hdr->shnum > 0 && hdr->shentsize < sizeof (RElf32SHdr))))
    return -1;

  phsize = (rsize)hdr->phentsize * hdr->phnum;
  shsize = (rsize)hdr->shentsize * hdr->shnum;
  if (size < hdr->ehsize || size - hdr->ehsize < phsize + shsize)
    return -1;
  if (hdr->phoff > size || size - hdr->phoff < phsize) return -1;
  if (hdr->shoff > size || size - hdr->shoff < shsize) return -1;

  return RELF32_IDX;
}

static int
_check_elf64_header (RElf64EHdr * hdr, rsize size)
{
  rsize phsize, shsize;

  if (R_UNLIKELY (size < sizeof (RElf64EHdr) || size < hdr->ehsize))
    return -1;
  if (R_UNLIKELY ((hdr->phnum > 0 && hdr->phentsize < sizeof (RElf64PHdr)) ||
        (hdr->shnum > 0 && hdr->shentsize < sizeof (RElf64SHdr))))
    return -1;

  phsize = (rsize)hdr->phentsize * hdr->phnum;
  shsize = (rsize)hdr->shentsize * hdr->shnum;
  if (size < hdr->ehsize || size - hdr->ehsize < phsize + shsize)
    return -1;
  if (hdr->phoff > size || size - hdr->phoff < phsize) return -1;
  if (hdr->shoff > size || size - hdr->shoff < shsize) return -1;

  return RELF64_IDX;
}

static int
_check_elf_header (rpointer mem, rsize size)
{
  if (size >= R_ELF_NIDENT && mem != NULL) {
    ruint8 * ident = mem;
    if (ident[R_ELF_IDX_MAG0] == R_ELF_MAG0 && ident[R_ELF_IDX_MAG1] == R_ELF_MAG1 &&
        ident[R_ELF_IDX_MAG2] == R_ELF_MAG2 && ident[R_ELF_IDX_MAG3] == R_ELF_MAG3) {
      switch (ident[R_ELF_IDX_CLASS]) {
        case R_ELF_CLASS32:
          return _check_elf32_header (mem, size);
        case R_ELF_CLASS64:
          return _check_elf64_header (mem, size);
        case R_ELF_CLASSNONE:
        default:
         break;;
      }
    }
  }

  return -1;
}

/* In-place byte-order swap of each multi-byte field of the fixed-layout ELF
 * structures.  The 1-byte fields (ident[], st_info, st_other) are left as-is.
 * Only called for non-native ELFs, on a private copy. */
static void
r_elf_swap_ehdr32 (RElf32EHdr * h)
{
  h->type      = RUINT16_BSWAP (h->type);
  h->machine   = RUINT16_BSWAP (h->machine);
  h->version   = RUINT32_BSWAP (h->version);
  h->entry     = RUINT32_BSWAP (h->entry);
  h->phoff     = RUINT32_BSWAP (h->phoff);
  h->shoff     = RUINT32_BSWAP (h->shoff);
  h->flags     = RUINT32_BSWAP (h->flags);
  h->ehsize    = RUINT16_BSWAP (h->ehsize);
  h->phentsize = RUINT16_BSWAP (h->phentsize);
  h->phnum     = RUINT16_BSWAP (h->phnum);
  h->shentsize = RUINT16_BSWAP (h->shentsize);
  h->shnum     = RUINT16_BSWAP (h->shnum);
  h->shstrndx  = RUINT16_BSWAP (h->shstrndx);
}

static void
r_elf_swap_ehdr64 (RElf64EHdr * h)
{
  h->type      = RUINT16_BSWAP (h->type);
  h->machine   = RUINT16_BSWAP (h->machine);
  h->version   = RUINT32_BSWAP (h->version);
  h->entry     = RUINT64_BSWAP (h->entry);
  h->phoff     = RUINT64_BSWAP (h->phoff);
  h->shoff     = RUINT64_BSWAP (h->shoff);
  h->flags     = RUINT32_BSWAP (h->flags);
  h->ehsize    = RUINT16_BSWAP (h->ehsize);
  h->phentsize = RUINT16_BSWAP (h->phentsize);
  h->phnum     = RUINT16_BSWAP (h->phnum);
  h->shentsize = RUINT16_BSWAP (h->shentsize);
  h->shnum     = RUINT16_BSWAP (h->shnum);
  h->shstrndx  = RUINT16_BSWAP (h->shstrndx);
}

static void
r_elf_swap_phdr32 (RElf32PHdr * h)
{
  h->type   = RUINT32_BSWAP (h->type);
  h->offset = RUINT32_BSWAP (h->offset);
  h->vaddr  = RUINT32_BSWAP (h->vaddr);
  h->paddr  = RUINT32_BSWAP (h->paddr);
  h->filesz = RUINT32_BSWAP (h->filesz);
  h->memsz  = RUINT32_BSWAP (h->memsz);
  h->flags  = RUINT32_BSWAP (h->flags);
  h->align  = RUINT32_BSWAP (h->align);
}

static void
r_elf_swap_phdr64 (RElf64PHdr * h)
{
  h->type   = RUINT32_BSWAP (h->type);
  h->flags  = RUINT32_BSWAP (h->flags);
  h->offset = RUINT64_BSWAP (h->offset);
  h->vaddr  = RUINT64_BSWAP (h->vaddr);
  h->paddr  = RUINT64_BSWAP (h->paddr);
  h->filesz = RUINT64_BSWAP (h->filesz);
  h->memsz  = RUINT64_BSWAP (h->memsz);
  h->align  = RUINT64_BSWAP (h->align);
}

static void
r_elf_swap_shdr32 (RElf32SHdr * h)
{
  h->name      = RUINT32_BSWAP (h->name);
  h->type      = RUINT32_BSWAP (h->type);
  h->flags     = RUINT32_BSWAP (h->flags);
  h->addr      = RUINT32_BSWAP (h->addr);
  h->offset    = RUINT32_BSWAP (h->offset);
  h->size      = RUINT32_BSWAP (h->size);
  h->link      = RUINT32_BSWAP (h->link);
  h->info      = RUINT32_BSWAP (h->info);
  h->addralign = RUINT32_BSWAP (h->addralign);
  h->entsize   = RUINT32_BSWAP (h->entsize);
}

static void
r_elf_swap_shdr64 (RElf64SHdr * h)
{
  h->name      = RUINT32_BSWAP (h->name);
  h->type      = RUINT32_BSWAP (h->type);
  h->flags     = RUINT64_BSWAP (h->flags);
  h->addr      = RUINT64_BSWAP (h->addr);
  h->offset    = RUINT64_BSWAP (h->offset);
  h->size      = RUINT64_BSWAP (h->size);
  h->link      = RUINT32_BSWAP (h->link);
  h->info      = RUINT32_BSWAP (h->info);
  h->addralign = RUINT64_BSWAP (h->addralign);
  h->entsize   = RUINT64_BSWAP (h->entsize);
}

static void
r_elf_swap_sym32 (RElf32Sym * s)
{
  s->name  = RUINT32_BSWAP (s->name);
  s->value = RUINT32_BSWAP (s->value);
  s->size  = RUINT32_BSWAP (s->size);
  s->shndx = RUINT16_BSWAP (s->shndx);
}

static void
r_elf_swap_sym64 (RElf64Sym * s)
{
  s->name  = RUINT32_BSWAP (s->name);
  s->shndx = RUINT16_BSWAP (s->shndx);
  s->value = RUINT64_BSWAP (s->value);
  s->size  = RUINT64_BSWAP (s->size);
}

static void
r_elf_swap_rel32 (RElf32Rel * r)
{
  r->offset = RUINT32_BSWAP (r->offset);
  r->info   = RUINT32_BSWAP (r->info);
}

static void
r_elf_swap_rel64 (RElf64Rel * r)
{
  r->offset = RUINT64_BSWAP (r->offset);
  r->info   = RUINT64_BSWAP (r->info);
}

static void
r_elf_swap_rela32 (RElf32Rela * r)
{
  r->offset = RUINT32_BSWAP (r->offset);
  r->info   = RUINT32_BSWAP (r->info);
  r->addend = (rint32) RUINT32_BSWAP ((ruint32) r->addend);
}

static void
r_elf_swap_rela64 (RElf64Rela * r)
{
  r->offset = RUINT64_BSWAP (r->offset);
  r->info   = RUINT64_BSWAP (r->info);
  r->addend = (rint64) RUINT64_BSWAP ((ruint64) r->addend);
}

static void
r_elf_swap_word32 (ruint8 * w)
{
  r_store_le32 (w, r_load_be32 (w));
}

static void
r_elf_swap_word64 (ruint8 * w)
{
  r_store_le64 (w, r_load_be64 (w));
}

static void
r_elf_swap_dyn32 (RElf32Dyn * d)
{
  d->tag    = (rint32) RUINT32_BSWAP ((ruint32) d->tag);
  d->un.val = (rint32) RUINT32_BSWAP ((ruint32) d->un.val);
}

static void
r_elf_swap_dyn64 (RElf64Dyn * d)
{
  d->tag    = (rint64) RUINT64_BSWAP ((ruint64) d->tag);
  d->un.val = (rint64) RUINT64_BSWAP ((ruint64) d->un.val);
}

/* With the name and the descriptor, each padded to 4 bytes. In 64 bits, as what a file
 * says can be more than fits in an rsize. */
static ruint64
r_elf_note_size (const RElf32NHdr * n)
{
  return sizeof (RElf32NHdr) + (((ruint64) n->namesz + 3) & ~(ruint64) 3) +
    (((ruint64) n->descsz + 3) & ~(ruint64) 3);
}

/* Swap the multi-byte header fields (namesz/descsz/type) of every note in a
 * NOTE section's packed stream; the name/descriptor payloads are opaque bytes.
 * Each field is swapped before its swapped value is used to advance, so the
 * walk stays correct.  The Nhdr layout is identical for 32- and 64-bit. */
static void
r_elf_normalize_notes (ruint8 * data, rsize size)
{
  rsize off = 0;

  while (size - off >= sizeof (RElf32NHdr)) {
    RElf32NHdr * n = (RElf32NHdr *)(data + off);
    ruint64 esz;
    n->namesz = RUINT32_BSWAP (n->namesz);
    n->descsz = RUINT32_BSWAP (n->descsz);
    n->type   = RUINT32_BSWAP (n->type);
    if ((esz = r_elf_note_size (n)) > size - off)
      break;
    off += (rsize) esz;
  }
}

/* Swap the per-entry contents of a section that holds fixed-layout entries
 * (symbol / relocation tables) or a note stream.  Opaque sections (PROGBITS,
 * STRTAB, ...) are left untouched.  The section header is already host order.
 * FALSE if the sections swap more than there is in the file.  They can only do
 * that if they overlap, and it would take as long as someone wants it to. */
static rboolean
r_elf_normalize_section32 (ruint8 * base, rsize size, RElf32SHdr * sh, rsize * left)
{
  rsize off = sh->offset, sz = sh->size, es = sh->entsize, i, n;

  if (off > size || size - off < sz)
    return TRUE;

  switch (sh->type) {
    case R_ELF_STYPE_NOTE:
    case R_ELF_STYPE_SYMTAB:
    case R_ELF_STYPE_DYNSYM:
    case R_ELF_STYPE_REL:
    case R_ELF_STYPE_RELA:
    case R_ELF_STYPE_RELR:
    case R_ELF_STYPE_DYNAMIC:
      if (sz > *left)
        return FALSE;
      *left -= sz;
      break;
    default:
      return TRUE;
  }

  if (sh->type == R_ELF_STYPE_NOTE) {
    r_elf_normalize_notes (base + off, sz);
    return TRUE;
  }

  if (es == 0)
    return TRUE;
  n = sz / es;

  switch (sh->type) {
    case R_ELF_STYPE_SYMTAB:
    case R_ELF_STYPE_DYNSYM:
      for (i = 0; i < n && es >= sizeof (RElf32Sym); i++)
        r_elf_swap_sym32 ((RElf32Sym *)(base + off + i * es));
      break;
    case R_ELF_STYPE_REL:
      for (i = 0; i < n && es >= sizeof (RElf32Rel); i++)
        r_elf_swap_rel32 ((RElf32Rel *)(base + off + i * es));
      break;
    case R_ELF_STYPE_RELA:
      for (i = 0; i < n && es >= sizeof (RElf32Rela); i++)
        r_elf_swap_rela32 ((RElf32Rela *)(base + off + i * es));
      break;
    case R_ELF_STYPE_RELR:
      for (i = 0; i < n && es >= sizeof (ruint32); i++)
        r_elf_swap_word32 (base + off + i * es);
      break;
    case R_ELF_STYPE_DYNAMIC:
      for (i = 0; i < n && es >= sizeof (RElf32Dyn); i++)
        r_elf_swap_dyn32 ((RElf32Dyn *)(base + off + i * es));
      break;
    default:
      break;
  }

  return TRUE;
}

static rboolean
r_elf_normalize_section64 (ruint8 * base, rsize size, RElf64SHdr * sh, rsize * left)
{
  rsize off = sh->offset, sz = sh->size, es = sh->entsize, i, n;

  if (off > size || size - off < sz)
    return TRUE;

  switch (sh->type) {
    case R_ELF_STYPE_NOTE:
    case R_ELF_STYPE_SYMTAB:
    case R_ELF_STYPE_DYNSYM:
    case R_ELF_STYPE_REL:
    case R_ELF_STYPE_RELA:
    case R_ELF_STYPE_RELR:
    case R_ELF_STYPE_DYNAMIC:
      if (sz > *left)
        return FALSE;
      *left -= sz;
      break;
    default:
      return TRUE;
  }

  if (sh->type == R_ELF_STYPE_NOTE) {
    r_elf_normalize_notes (base + off, sz);
    return TRUE;
  }

  if (es == 0)
    return TRUE;
  n = sz / es;

  switch (sh->type) {
    case R_ELF_STYPE_SYMTAB:
    case R_ELF_STYPE_DYNSYM:
      for (i = 0; i < n && es >= sizeof (RElf64Sym); i++)
        r_elf_swap_sym64 ((RElf64Sym *)(base + off + i * es));
      break;
    case R_ELF_STYPE_REL:
      for (i = 0; i < n && es >= sizeof (RElf64Rel); i++)
        r_elf_swap_rel64 ((RElf64Rel *)(base + off + i * es));
      break;
    case R_ELF_STYPE_RELA:
      for (i = 0; i < n && es >= sizeof (RElf64Rela); i++)
        r_elf_swap_rela64 ((RElf64Rela *)(base + off + i * es));
      break;
    case R_ELF_STYPE_RELR:
      for (i = 0; i < n && es >= sizeof (ruint64); i++)
        r_elf_swap_word64 (base + off + i * es);
      break;
    case R_ELF_STYPE_DYNAMIC:
      for (i = 0; i < n && es >= sizeof (RElf64Dyn); i++)
        r_elf_swap_dyn64 ((RElf64Dyn *)(base + off + i * es));
      break;
    default:
      break;
  }

  return TRUE;
}

static rboolean
r_elf_normalize_tables32 (ruint8 * base, rsize size)
{
  const RElf32EHdr eh = *(RElf32EHdr *) base;   /* it may be in one of the tables */
  rsize left = size;
  ruint16 i;

  for (i = 0; i < eh.phnum; i++)
    r_elf_swap_phdr32 ((RElf32PHdr *)(base + eh.phoff + (rsize)i * eh.phentsize));

  for (i = 0; i < eh.shnum; i++) {
    RElf32SHdr * sh = (RElf32SHdr *)(base + eh.shoff + (rsize)i * eh.shentsize);
    r_elf_swap_shdr32 (sh);
    if (!r_elf_normalize_section32 (base, size, sh, &left))
      return FALSE;
  }

  /* A section-less image (e.g. a core dump) carries notes only in PT_NOTE
   * segments; with sections present, those bytes alias a NOTE section already
   * normalized above, so only swap segment notes when there are no sections. */
  if (eh.shnum == 0) {
    for (i = 0; i < eh.phnum; i++) {
      RElf32PHdr * ph = (RElf32PHdr *)(base + eh.phoff + (rsize)i * eh.phentsize);
      if (ph->type != R_ELF_PTYPE_NOTE || ph->offset > size ||
          size - ph->offset < ph->filesz)
        continue;
      if (ph->filesz > left)
        return FALSE;
      left -= ph->filesz;
      r_elf_normalize_notes (base + ph->offset, ph->filesz);
    }
  }

  return TRUE;
}

static rboolean
r_elf_normalize_tables64 (ruint8 * base, rsize size)
{
  const RElf64EHdr eh = *(RElf64EHdr *) base;   /* it may be in one of the tables */
  rsize left = size;
  ruint16 i;

  for (i = 0; i < eh.phnum; i++)
    r_elf_swap_phdr64 ((RElf64PHdr *)(base + eh.phoff + (rsize)i * eh.phentsize));

  for (i = 0; i < eh.shnum; i++) {
    RElf64SHdr * sh = (RElf64SHdr *)(base + eh.shoff + (rsize)i * eh.shentsize);
    r_elf_swap_shdr64 (sh);
    if (!r_elf_normalize_section64 (base, size, sh, &left))
      return FALSE;
  }

  /* A section-less image (e.g. a core dump) carries notes only in PT_NOTE
   * segments; with sections present, those bytes alias a NOTE section already
   * normalized above, so only swap segment notes when there are no sections. */
  if (eh.shnum == 0) {
    for (i = 0; i < eh.phnum; i++) {
      RElf64PHdr * ph = (RElf64PHdr *)(base + eh.phoff + (rsize)i * eh.phentsize);
      if (ph->type != R_ELF_PTYPE_NOTE || ph->offset > size ||
          size - ph->offset < ph->filesz)
        continue;
      if (ph->filesz > left)
        return FALSE;
      left -= ph->filesz;
      r_elf_normalize_notes (base + ph->offset, ph->filesz);
    }
  }

  return TRUE;
}

/* Swap a non-native ELF (already copied to private memory) to host order:
 * header first, then validate, then the program/section tables and the
 * fixed-layout entries they describe.  Returns the elf index or -1. */
static int
r_elf_normalize_copy (rpointer mem, rsize size)
{
  ruint8 * ident = mem;
  int elfidx;

  switch (ident[R_ELF_IDX_CLASS]) {
    case R_ELF_CLASS32:
      if (R_UNLIKELY (size < sizeof (RElf32EHdr))) return -1;
      r_elf_swap_ehdr32 (mem);
      break;
    case R_ELF_CLASS64:
      if (R_UNLIKELY (size < sizeof (RElf64EHdr))) return -1;
      r_elf_swap_ehdr64 (mem);
      break;
    default:
      return -1;
  }

  if ((elfidx = _check_elf_header (mem, size)) < 0)
    return -1;

  if (!(elfidx == RELF32_IDX ? r_elf_normalize_tables32 (mem, size) :
        r_elf_normalize_tables64 (mem, size)))
    return -1;

  /* A table or a section on top of the header has swapped it once more. */
  return _check_elf_header (mem, size) == elfidx ? elfidx : -1;
}

/* Validate the ELF at @mem and pick the memory the parser should read from.
 * Native-endianness ELFs are used in place (no copy); non-native ones are
 * copied to private, owned memory normalized to host order. */
static int
r_elf_parser_prepare (rpointer mem, rsize size, rpointer * out_mem,
    rboolean * out_owns)
{
  ruint8 * ident = mem;

  *out_mem = mem;
  *out_owns = FALSE;

  if (size < R_ELF_NIDENT || mem == NULL)
    return -1;
  if (!(ident[R_ELF_IDX_MAG0] == R_ELF_MAG0 && ident[R_ELF_IDX_MAG1] == R_ELF_MAG1 &&
        ident[R_ELF_IDX_MAG2] == R_ELF_MAG2 && ident[R_ELF_IDX_MAG3] == R_ELF_MAG3))
    return -1;

  if (!r_elf_data_needs_swap (ident[R_ELF_IDX_DATA]))
    return _check_elf_header (mem, size);

  {
    rpointer copy = r_memdup (mem, size);
    int elfidx;

    if (R_UNLIKELY (copy == NULL))
      return -1;
    if ((elfidx = r_elf_normalize_copy (copy, size)) < 0) {
      r_free (copy);
      return -1;
    }
    *out_mem = copy;
    *out_owns = TRUE;
    return elfidx;
  }
}

/* Once and for all, as it would take a look at every program header for each symbol. */
static ruint64
r_elf_parser_find_tls (RElfParser * parser)
{
  if (parser->elfidx == RELF32_IDX) {
    const RElf32PHdr * tls = r_elf_parser_find_phdr32_by_type (parser, R_ELF_PTYPE_TLS);
    return tls != NULL ? tls->vaddr : 0;
  } else {
    const RElf64PHdr * tls = r_elf_parser_find_phdr64_by_type (parser, R_ELF_PTYPE_TLS);
    return tls != NULL ? tls->vaddr : 0;
  }
}

/* @file is what @mem is in, or NULL. */
static RElfParser *
r_elf_parser_new_full (rpointer mem, rsize size, RMemFile * file)
{
  RElfParser * ret;
  int elfidx;
  rboolean owns;

  if ((elfidx = r_elf_parser_prepare (mem, size, &mem, &owns)) < 0)
    return NULL;

  if (R_LIKELY ((ret = r_mem_new (RElfParser)) != NULL)) {
    r_atomic_uint_store (&ret->refcount, 1);
    ret->file = file != NULL && !owns ? r_mem_file_ref (file) : NULL;
    ret->mem = mem;
    ret->owns_mem = owns;
    ret->size = size;
    ret->elfidx = elfidx;
    ret->tls = r_elf_parser_find_tls (ret);
  } else if (owns) {
    r_free (mem);
  }

  return ret;
}

static RElfParser *
r_elf_parser_new_from_mem_file (RMemFile * file)
{
  if (file == NULL)
    return NULL;
  return r_elf_parser_new_full (r_mem_file_get_mem (file), r_mem_file_get_size (file), file);
}

RElfParser *
r_elf_parser_new (const rchar * filename)
{
  RElfParser * ret = NULL;
  RMemFile * file;

  file = r_mem_file_new (filename, R_MEM_PROT_READ|R_MEM_PROT_WRITE, FALSE);
  if (file != NULL) {
    ret = r_elf_parser_new_from_mem_file (file);
    r_mem_file_unref (file);
  }

  return ret;
}

RElfParser *
r_elf_parser_new_from_handle (RIOHandle handle)
{
  RElfParser * ret = NULL;
  RMemFile * file;

  file = r_mem_file_new_from_handle (handle, R_MEM_PROT_READ|R_MEM_PROT_WRITE, FALSE);
  if (file != NULL) {
    ret = r_elf_parser_new_from_mem_file (file);
    r_mem_file_unref (file);
  }

  return ret;
}

RElfParser *
r_elf_parser_new_from_mem (rpointer mem, rsize size)
{
  return r_elf_parser_new_full (mem, size, NULL);
}

static void
r_elf_parser_free (RElfParser * parser)
{
  if (parser->owns_mem)
    r_free (parser->mem);
  if (parser->file != NULL)
    r_mem_file_unref (parser->file);
  r_free (parser);
}

RElfParser *
r_elf_parser_ref (RElfParser * parser)
{
  r_atomic_uint_fetch_add (&parser->refcount, 1);
  return parser;
}

void
r_elf_parser_unref (RElfParser * parser)
{
  if (r_atomic_uint_fetch_sub (&parser->refcount, 1) == 1)
    r_elf_parser_free (parser);
}

/* The @size bytes of the file at @offset. NULL if it doesn't have them. */
static rpointer
r_elf_parser_get_range (const RElfParser * parser, ruint64 offset, ruint64 size)
{
  if (offset > parser->size || size > parser->size - offset)
    return NULL;
  return (ruint8 *)parser->mem + offset;
}

/* How many entries of at least @need bytes a table has. None if it isn't in the file. */
static ruint64
r_elf_parser_count_entries (const RElfParser * parser, ruint64 offset, ruint64 size,
    ruint64 entsize, rsize need)
{
  if (entsize < need || r_elf_parser_get_range (parser, offset, size) == NULL)
    return 0;
  return size / entsize;
}

/* The string at @idx in a string table. The last byte of that has to be a NUL. */
static rchar *
r_elf_parser_get_str (const RElfParser * parser, ruint64 offset, ruint64 size, ruint64 idx)
{
  rchar * table = r_elf_parser_get_range (parser, offset, size);

  if (table == NULL || idx >= size || table[size - 1] != 0)
    return NULL;
  return table + idx;
}

/* Whether @str, which has an end if there is one, is @name. It isn't read any further than
 * that, however long it is. */
static rboolean
r_elf_str_is (const rchar * str, const rchar * name, rsize size)
{
  rsize i;

  if (str == NULL)
    return FALSE;
  for (i = 0; i < size; i++) {
    if (str[i] != name[i] || str[i] == 0)
      return FALSE;
  }
  return str[size] == 0;
}

/* The @need bytes at @addr in a section that starts at @base. */
static rpointer
r_elf_parser_get_at_addr (ruint8 * data, rsize size, ruint64 base, ruint64 addr, ruint64 need)
{
  if (addr < base || addr - base > size || need > size - (addr - base))
    return NULL;
  return data + (addr - base);
}

ruint8
r_elf_parser_get_class (RElfParser * parser)
{
  return ((ruint8 *)parser->mem)[R_ELF_IDX_CLASS];
}

ruint8
r_elf_parser_get_data (RElfParser * parser)
{
  return ((ruint8 *)parser->mem)[R_ELF_IDX_DATA];
}

ruint8
r_elf_parser_get_version (RElfParser * parser)
{
  return ((ruint8 *)parser->mem)[R_ELF_IDX_VERSION];
}

ruint8
r_elf_parser_get_osabi (RElfParser * parser)
{
  return ((ruint8 *)parser->mem)[R_ELF_IDX_OSABI];
}

ruint8
r_elf_parser_get_abi_version (RElfParser * parser)
{
  return ((ruint8 *)parser->mem)[R_ELF_IDX_ABIVERSION];
}

rpointer
r_elf_parser_get_elf_header (RElfParser * parser)
{
  return parser->mem;
}

RElf32EHdr *
r_elf_parser_get_ehdr32 (RElfParser * parser)
{
  return parser->elfidx == RELF32_IDX ? parser->mem : NULL;
}

RElf64EHdr *
r_elf_parser_get_ehdr64 (RElfParser * parser)
{
  return parser->elfidx == RELF64_IDX ? parser->mem : NULL;
}

static ruint16
r_elf_parser_ehdr32_prg_header_count (RElfParser * parser)
{
  RElf32EHdr * ehdr = r_elf_parser_get_ehdr32 (parser);
  return ehdr != NULL && ehdr->phoff != 0 ? ehdr->phnum : 0;
}

static ruint16
r_elf_parser_ehdr64_prg_header_count (RElfParser * parser)
{
  RElf64EHdr * ehdr = r_elf_parser_get_ehdr64 (parser);
  return ehdr != NULL && ehdr->phoff != 0 ? ehdr->phnum : 0;
}

ruint16
r_elf_parser_prg_header_count (RElfParser * parser)
{
  switch (parser->elfidx) {
    case RELF32_IDX: return r_elf_parser_ehdr32_prg_header_count (parser);
    case RELF64_IDX: return r_elf_parser_ehdr64_prg_header_count (parser);
  }
  return 0;
}

RElf32PHdr *
r_elf_parser_get_phdr32 (RElfParser * parser, ruint16 idx)
{
  RElf32EHdr * ehdr = r_elf_parser_get_ehdr32 (parser);
  ruint8 * ptr;
  if (ehdr == NULL || idx >= ehdr->phnum || ehdr->phoff == 0)
    return NULL;

  ptr = parser->mem;
  ptr += ehdr->phoff;
  ptr += (rsize)ehdr->phentsize * idx;
  return (RElf32PHdr *)ptr;
}

RElf64PHdr *
r_elf_parser_get_phdr64 (RElfParser * parser, ruint16 idx)
{
  RElf64EHdr * ehdr = r_elf_parser_get_ehdr64 (parser);
  ruint8 * ptr;
  if (ehdr == NULL || idx >= ehdr->phnum || ehdr->phoff == 0)
    return NULL;

  ptr = parser->mem;
  ptr += ehdr->phoff;
  ptr += (rsize)ehdr->phentsize * idx;
  return (RElf64PHdr *)ptr;
}

rpointer
r_elf_parser_get_prg_header_table (RElfParser * parser)
{
  switch (parser->elfidx) {
    case RELF32_IDX: return r_elf_parser_get_phdr32 (parser, 0);
    case RELF64_IDX: return r_elf_parser_get_phdr64 (parser, 0);
  }
  return NULL;
}

ruint32
r_elf_parser_get_base_addr32 (RElfParser * parser)
{
  ruint16 i, count = r_elf_parser_ehdr32_prg_header_count (parser);

  for (i = 0; i < count; i++) {
    RElf32PHdr * hdr = r_elf_parser_get_phdr32 (parser, i);
    if (hdr != NULL && hdr->type == R_ELF_PTYPE_LOAD)
      return hdr->vaddr;
  }

  return 0;
}

ruint64
r_elf_parser_get_base_addr64 (RElfParser * parser)
{
  ruint16 i, count = r_elf_parser_ehdr64_prg_header_count (parser);

  for (i = 0; i < count; i++) {
    RElf64PHdr * hdr = r_elf_parser_get_phdr64 (parser, i);
    if (hdr != NULL && hdr->type == R_ELF_PTYPE_LOAD)
      return hdr->vaddr;
  }

  return 0;
}

RElf32PHdr *
r_elf_parser_find_phdr32_by_type (RElfParser * parser, ruint32 type)
{
  RElf32EHdr * ehdr;

  if ((ehdr = r_elf_parser_get_ehdr32 (parser)) != NULL) {
    ruint16 i;
    for (i = 0; i < ehdr->phnum; i++) {
      RElf32PHdr * hdr = r_elf_parser_get_phdr32 (parser, i);
      if (hdr != NULL && hdr->type == type)
        return hdr;
    }
  }

  return NULL;
}

RElf64PHdr *
r_elf_parser_find_phdr64_by_type (RElfParser * parser, ruint32 type)
{
  RElf64EHdr * ehdr;

  if ((ehdr = r_elf_parser_get_ehdr64 (parser)) != NULL) {
    ruint16 i;
    for (i = 0; i < ehdr->phnum; i++) {
      RElf64PHdr * hdr = r_elf_parser_get_phdr64 (parser, i);
      if (hdr != NULL && hdr->type == type)
        return hdr;
    }
  }

  return NULL;
}

rpointer
r_elf_parser_phdr32_get_data (RElfParser * parser, RElf32PHdr * phdr, rsize * size)
{
  rpointer ret = NULL;

  if (parser != NULL && phdr != NULL)
    ret = r_elf_parser_get_range (parser, phdr->offset, phdr->filesz);
  if (size != NULL)
    *size = ret != NULL ? phdr->filesz : 0;
  return ret;
}

rpointer
r_elf_parser_phdr64_get_data (RElfParser * parser, RElf64PHdr * phdr, rsize * size)
{
  rpointer ret = NULL;

  if (parser != NULL && phdr != NULL)
    ret = r_elf_parser_get_range (parser, phdr->offset, phdr->filesz);
  if (size != NULL)
    *size = ret != NULL ? phdr->filesz : 0;
  return ret;
}

static ruint16
r_elf_parser_ehdr32_section_header_count (RElfParser * parser)
{
  RElf32EHdr * ehdr = r_elf_parser_get_ehdr32 (parser);
  return ehdr != NULL && ehdr->shoff != 0 ? ehdr->shnum : 0;
}

static ruint16
r_elf_parser_ehdr64_section_header_count (RElfParser * parser)
{
  RElf64EHdr * ehdr = r_elf_parser_get_ehdr64 (parser);
  return ehdr != NULL && ehdr->shoff != 0 ? ehdr->shnum : 0;
}

ruint16
r_elf_parser_section_header_count (RElfParser * parser)
{
  switch (parser->elfidx) {
    case RELF32_IDX: return r_elf_parser_ehdr32_section_header_count (parser);
    case RELF64_IDX: return r_elf_parser_ehdr64_section_header_count (parser);
  }
  return 0;
}

rpointer
r_elf_parser_get_section_header_table (RElfParser * parser)
{
  switch (parser->elfidx) {
    case RELF32_IDX: return r_elf_parser_get_shdr32 (parser, 0);
    case RELF64_IDX: return r_elf_parser_get_shdr64 (parser, 0);
  }
  return NULL;
}

RElf32SHdr *
r_elf_parser_get_shdr32 (RElfParser * parser, ruint32 idx)
{
  RElf32EHdr * ehdr = r_elf_parser_get_ehdr32 (parser);
  ruint8 * ptr;
  if (ehdr == NULL || idx >= ehdr->shnum || ehdr->shoff == 0)
    return NULL;

  ptr = parser->mem;
  ptr += ehdr->shoff;
  ptr += (rsize)ehdr->shentsize * idx;
  return (RElf32SHdr *)ptr;
}

RElf64SHdr *
r_elf_parser_get_shdr64 (RElfParser * parser, ruint32 idx)
{
  RElf64EHdr * ehdr = r_elf_parser_get_ehdr64 (parser);
  ruint8 * ptr;
  if (ehdr == NULL || idx >= ehdr->shnum || ehdr->shoff == 0)
    return NULL;

  ptr = parser->mem;
  ptr += ehdr->shoff;
  ptr += (rsize)ehdr->shentsize * idx;
  return (RElf64SHdr *)ptr;
}

RElf32SHdr *
r_elf_parser_find_shdr32 (RElfParser * parser, const rchar * name, rssize size)
{
  RElf32SHdr * shdr;
  rsize nsize;
  ruint16 i;

  if (R_UNLIKELY (name == NULL)) return NULL;

  nsize = size < 0 ? r_strlen (name) : (rsize) size;
  for (i = 0; (shdr = r_elf_parser_get_shdr32 (parser, i)) != NULL; i++) {
    if (r_elf_str_is (r_elf_parser_shdr32_get_name (parser, shdr), name, nsize))
      return shdr;
  }

  return NULL;
}

RElf64SHdr *
r_elf_parser_find_shdr64 (RElfParser * parser, const rchar * name, rssize size)
{
  RElf64SHdr * shdr;
  rsize nsize;
  ruint16 i;

  if (R_UNLIKELY (name == NULL)) return NULL;

  nsize = size < 0 ? r_strlen (name) : (rsize) size;
  for (i = 0; (shdr = r_elf_parser_get_shdr64 (parser, i)) != NULL; i++) {
    if (r_elf_str_is (r_elf_parser_shdr64_get_name (parser, shdr), name, nsize))
      return shdr;
  }

  return NULL;
}

RElf32SHdr *
r_elf_parser_find_shdr32_by_type (RElfParser * parser, ruint32 type)
{
  RElf32SHdr * shdr;
  ruint16 i;

  for (i = 0; (shdr = r_elf_parser_get_shdr32 (parser, i)) != NULL; i++) {
    if (shdr->type == type)
      return shdr;
  }

  return NULL;
}

RElf64SHdr *
r_elf_parser_find_shdr64_by_type (RElfParser * parser, ruint32 type)
{
  RElf64SHdr * shdr;
  ruint16 i;

  for (i = 0; (shdr = r_elf_parser_get_shdr64 (parser, i)) != NULL; i++) {
    if (shdr->type == type)
      return shdr;
  }

  return NULL;
}

RElf32SHdr *
r_elf_parser_find_reloc_shdr32 (RElfParser * parser, ruint32 secidx)
{
  RElf32SHdr * shdr;
  ruint16 i;

  if (secidx == R_ELF_SHN_UNDEF)
    return NULL;

  for (i = 0; (shdr = r_elf_parser_get_shdr32 (parser, i)) != NULL; i++) {
    if ((shdr->type == R_ELF_STYPE_REL || shdr->type == R_ELF_STYPE_RELA) &&
        shdr->info == secidx)
      return shdr;
  }

  return NULL;
}

RElf64SHdr *
r_elf_parser_find_reloc_shdr64 (RElfParser * parser, ruint32 secidx)
{
  RElf64SHdr * shdr;
  ruint16 i;

  if (secidx == R_ELF_SHN_UNDEF)
    return NULL;

  for (i = 0; (shdr = r_elf_parser_get_shdr64 (parser, i)) != NULL; i++) {
    if ((shdr->type == R_ELF_STYPE_REL || shdr->type == R_ELF_STYPE_RELA) &&
        shdr->info == secidx)
      return shdr;
  }

  return NULL;
}

rchar *
r_elf_parser_shdr32_get_name (RElfParser * parser, RElf32SHdr * shdr)
{
  if (shdr != NULL)
    return r_elf_parser_strtbl32_get_str (parser, NULL, shdr->name);
  return NULL;
}

rchar *
r_elf_parser_shdr64_get_name (RElfParser * parser, RElf64SHdr * shdr)
{
  if (shdr != NULL)
    return r_elf_parser_strtbl64_get_str (parser, NULL, shdr->name);
  return NULL;
}

rpointer
r_elf_parser_shdr32_get_data (RElfParser * parser, RElf32SHdr * shdr, rsize * size)
{
  rpointer ret = NULL;

  if (parser != NULL && shdr != NULL && shdr->offset > 0 && shdr->type != R_ELF_STYPE_NOBITS)
    ret = r_elf_parser_get_range (parser, shdr->offset, shdr->size);
  if (size != NULL)
    *size = ret != NULL ? shdr->size : 0;
  return ret;
}

rpointer
r_elf_parser_shdr64_get_data (RElfParser * parser, RElf64SHdr * shdr, rsize * size)
{
  rpointer ret = NULL;

  if (parser != NULL && shdr != NULL && shdr->offset > 0 && shdr->type != R_ELF_STYPE_NOBITS)
    ret = r_elf_parser_get_range (parser, shdr->offset, shdr->size);
  if (size != NULL)
    *size = ret != NULL ? shdr->size : 0;
  return ret;
}

static rpointer
r_elf_parser_find_shdr32_data (RElfParser * parser,
    const rchar * name, rssize size, rsize * secsize)
{
  return r_elf_parser_shdr32_get_data (parser,
      r_elf_parser_find_shdr32 (parser, name, size), secsize);
}

static rpointer
r_elf_parser_find_shdr64_data (RElfParser * parser,
    const rchar * name, rssize size, rsize * secsize)
{
  return r_elf_parser_shdr64_get_data (parser,
      r_elf_parser_find_shdr64 (parser, name, size), secsize);
}

rpointer
r_elf_parser_find_section_data (RElfParser * parser,
    const rchar * name, rssize size, rsize * secsize)
{
  switch (parser->elfidx) {
    case RELF32_IDX: return r_elf_parser_find_shdr32_data (parser, name, size, secsize);
    case RELF64_IDX: return r_elf_parser_find_shdr64_data (parser, name, size, secsize);
  }
  return NULL;
}

static ruint16
r_elf_parser_ehdr32_strtbl_idx (RElfParser * parser)
{
  RElf32EHdr * ehdr = r_elf_parser_get_ehdr32 (parser);
  return ehdr->shstrndx;
}

static ruint16
r_elf_parser_ehdr64_strtbl_idx (RElfParser * parser)
{
  RElf64EHdr * ehdr = r_elf_parser_get_ehdr64 (parser);
  return ehdr->shstrndx;
}

ruint16
r_elf_parser_strtbl_idx (RElfParser * parser)
{
  switch (parser->elfidx) {
    case RELF32_IDX: return r_elf_parser_ehdr32_strtbl_idx (parser);
    case RELF64_IDX: return r_elf_parser_ehdr64_strtbl_idx (parser);
  }
  return 0;
}

RElf32SHdr *
r_elf_parser_get_strtbl32 (RElfParser * parser)
{
  RElf32EHdr * ehdr = r_elf_parser_get_ehdr32 (parser);
  return ehdr != NULL ? r_elf_parser_get_shdr32 (parser, ehdr->shstrndx) : NULL;
}

RElf64SHdr *
r_elf_parser_get_strtbl64 (RElfParser * parser)
{
  RElf64EHdr * ehdr = r_elf_parser_get_ehdr64 (parser);
  return ehdr != NULL ? r_elf_parser_get_shdr64 (parser, ehdr->shstrndx) : NULL;
}

rchar *
r_elf_parser_strtbl_get_str (RElfParser * parser, ruint32 idx)
{
  switch (parser->elfidx) {
    case RELF32_IDX: return r_elf_parser_strtbl32_get_str (parser, NULL, idx);
    case RELF64_IDX: return r_elf_parser_strtbl64_get_str (parser, NULL, idx);
  }
  return NULL;
}

rchar *
r_elf_parser_strtbl32_get_str (RElfParser * parser, RElf32SHdr * shdr, ruint32 idx)
{
  if (R_UNLIKELY (parser == NULL)) return NULL;
  if (shdr == NULL) {
    if ((shdr = r_elf_parser_get_strtbl32 (parser)) == NULL)
      return NULL;
  }
  if (shdr->type != R_ELF_STYPE_STRTAB)
    return NULL;

  return r_elf_parser_get_str (parser, shdr->offset, shdr->size, idx);
}

rchar *
r_elf_parser_strtbl64_get_str (RElfParser * parser, RElf64SHdr * shdr, ruint64 idx)
{
  if (R_UNLIKELY (parser == NULL)) return NULL;
  if (shdr == NULL) {
    if ((shdr = r_elf_parser_get_strtbl64 (parser)) == NULL)
      return NULL;
  }
  if (shdr->type != R_ELF_STYPE_STRTAB)
    return NULL;

  return r_elf_parser_get_str (parser, shdr->offset, shdr->size, idx);
}

ruint32
r_elf_parser_symtbl32_sym_count (RElfParser * parser, RElf32SHdr * shdr)
{
  if (parser != NULL && shdr != NULL &&
      (shdr->type == R_ELF_STYPE_SYMTAB || shdr->type == R_ELF_STYPE_DYNSYM))
    return (ruint32) r_elf_parser_count_entries (parser, shdr->offset, shdr->size,
        shdr->entsize, sizeof (RElf32Sym));

  return 0;
}

ruint64
r_elf_parser_symtbl64_sym_count (RElfParser * parser, RElf64SHdr * shdr)
{
  if (parser != NULL && shdr != NULL &&
      (shdr->type == R_ELF_STYPE_SYMTAB || shdr->type == R_ELF_STYPE_DYNSYM))
    return r_elf_parser_count_entries (parser, shdr->offset, shdr->size,
        shdr->entsize, sizeof (RElf64Sym));

  return 0;
}

RElf32Sym *
r_elf_parser_symtbl32_get_sym (RElfParser * parser, RElf32SHdr * shdr, ruint32 idx)
{
  ruint32 count = r_elf_parser_symtbl32_sym_count (parser, shdr);
  if (count > idx) {
    ruint8 * mem = parser->mem;
    return (RElf32Sym *)(mem + shdr->offset + shdr->entsize * idx);
  }

  return NULL;
}

RElf64Sym *
r_elf_parser_symtbl64_get_sym (RElfParser * parser, RElf64SHdr * shdr, ruint64 idx)
{
  ruint64 count = r_elf_parser_symtbl64_sym_count (parser, shdr);
  if (count > idx) {
    ruint8 * mem = parser->mem;
    return (RElf64Sym *)(mem + shdr->offset + shdr->entsize * idx);
  }

  return NULL;
}

rchar *
r_elf_parser_symtbl32_sym32_get_name (RElfParser * parser, RElf32SHdr * shdr, RElf32Sym * sym)
{
  if (parser != NULL && shdr != NULL && sym != NULL && sym->name != 0 &&
      (shdr->type == R_ELF_STYPE_SYMTAB || shdr->type == R_ELF_STYPE_DYNSYM)) {
    RElf32SHdr * strtbl;
    if ((strtbl = r_elf_parser_get_shdr32 (parser, shdr->link)) != NULL)
      return r_elf_parser_strtbl32_get_str (parser, strtbl, sym->name);
  }

  return NULL;
}

rchar *
r_elf_parser_symtbl64_sym64_get_name (RElfParser * parser, RElf64SHdr * shdr, RElf64Sym * sym)
{
  if (parser != NULL && shdr != NULL && sym != NULL && sym->name != 0 &&
      (shdr->type == R_ELF_STYPE_SYMTAB || shdr->type == R_ELF_STYPE_DYNSYM)) {
    RElf64SHdr * strtbl;
    if ((strtbl = r_elf_parser_get_shdr64 (parser, shdr->link)) != NULL)
      return r_elf_parser_strtbl64_get_str (parser, strtbl, sym->name);
  }

  return NULL;
}

/* Where the addresses in a section start. In a relocatable file they count from the start
 * of it, also if that has an address. */
static ruint32
r_elf_parser_shdr32_get_base (RElfParser * parser, const RElf32SHdr * shdr)
{
  return r_elf_parser_get_ehdr32 (parser)->type == R_ELF_ETYPE_REL ? 0 : shdr->addr;
}

/* What the value of a symbol says about its address isn't the same for all of them. */
static ruint32
r_elf_parser_sym32_get_addr (RElfParser * parser, const RElf32Sym * sym)
{
  const RElf32EHdr * ehdr = r_elf_parser_get_ehdr32 (parser);

  switch (R_ELF_SYMINFO_TYPE (sym->info)) {
    case R_ELF_SYMTYPE_TLS:   /* from the start of the segment */
      if (ehdr->type != R_ELF_ETYPE_REL)
        return (ruint32) parser->tls + sym->value;
      break;
    case R_ELF_SYMTYPE_FUNC:  /* the last bit is set for Thumb code */
    case R_ELF_SYMTYPE_GNU_IFUNC:
      if (ehdr->machine == R_ELF_MACHINE_ARM)
        return sym->value & ~(ruint32) 1;
      break;
    default:
      break;
  }
  return sym->value;
}

rpointer
r_elf_parser_symtbl32_sym32_get_data (RElfParser * parser, RElf32SHdr * shdr, RElf32Sym * sym, rsize * size)
{
  rpointer ret = NULL;

  if (parser != NULL && shdr != NULL && sym != NULL && sym->shndx != 0 &&
      (shdr->type == R_ELF_STYPE_SYMTAB || shdr->type == R_ELF_STYPE_DYNSYM)) {
    RElf32SHdr * sec = r_elf_parser_get_shdr32 (parser, sym->shndx);
    rsize secsize;
    ruint8 * data;

    if ((data = r_elf_parser_shdr32_get_data (parser, sec, &secsize)) != NULL)
      ret = r_elf_parser_get_at_addr (data, secsize, r_elf_parser_shdr32_get_base (parser, sec),
          r_elf_parser_sym32_get_addr (parser, sym), sym->size);
  }

  if (size != NULL)
    *size = ret != NULL ? sym->size : 0;
  return ret;
}

/* Where the addresses in a section start. In a relocatable file they count from the start
 * of it, also if that has an address. */
static ruint64
r_elf_parser_shdr64_get_base (RElfParser * parser, const RElf64SHdr * shdr)
{
  return r_elf_parser_get_ehdr64 (parser)->type == R_ELF_ETYPE_REL ? 0 : shdr->addr;
}

/* What the value of a symbol says about its address isn't the same for all of them. */
static ruint64
r_elf_parser_sym64_get_addr (RElfParser * parser, const RElf64Sym * sym)
{
  const RElf64EHdr * ehdr = r_elf_parser_get_ehdr64 (parser);

  switch (R_ELF_SYMINFO_TYPE (sym->info)) {
    case R_ELF_SYMTYPE_TLS:   /* from the start of the segment */
      if (ehdr->type != R_ELF_ETYPE_REL)
        return parser->tls + sym->value;
      break;
    case R_ELF_SYMTYPE_FUNC:  /* the last bit is set for Thumb code */
    case R_ELF_SYMTYPE_GNU_IFUNC:
      if (ehdr->machine == R_ELF_MACHINE_ARM)
        return sym->value & ~(ruint64) 1;
      break;
    default:
      break;
  }
  return sym->value;
}

rpointer
r_elf_parser_symtbl64_sym64_get_data (RElfParser * parser, RElf64SHdr * shdr, RElf64Sym * sym, rsize * size)
{
  rpointer ret = NULL;

  if (parser != NULL && shdr != NULL && sym != NULL && sym->shndx != 0 &&
      (shdr->type == R_ELF_STYPE_SYMTAB || shdr->type == R_ELF_STYPE_DYNSYM)) {
    RElf64SHdr * sec = r_elf_parser_get_shdr64 (parser, sym->shndx);
    rsize secsize;
    ruint8 * data;

    if ((data = r_elf_parser_shdr64_get_data (parser, sec, &secsize)) != NULL)
      ret = r_elf_parser_get_at_addr (data, secsize, r_elf_parser_shdr64_get_base (parser, sec),
          r_elf_parser_sym64_get_addr (parser, sym), sym->size);
  }

  if (size != NULL)
    *size = ret != NULL ? sym->size : 0;
  return ret;
}

RElf32Sym *
r_elf_parser_symtbl32_find_sym_by_name (RElfParser * parser,
    RElf32SHdr * shdr, const rchar * name, rssize size)
{
  ruint32 i, c;
  rsize nsize;

  if (R_UNLIKELY (parser == NULL || shdr == NULL || name == NULL)) return NULL;

  nsize = size < 0 ? r_strlen (name) : (rsize) size;
  c = r_elf_parser_symtbl32_sym_count (parser, shdr);
  for (i = 0; i < c; i++) {
    RElf32Sym * sym = r_elf_parser_symtbl32_get_sym (parser, shdr, i);
    if (r_elf_str_is (r_elf_parser_symtbl32_sym32_get_name (parser, shdr, sym), name, nsize))
      return sym;
  }
  return NULL;
}

RElf64Sym *
r_elf_parser_symtbl64_find_sym_by_name (RElfParser * parser,
    RElf64SHdr * shdr, const rchar * name, rssize size)
{
  ruint64 i, c;
  rsize nsize;

  if (R_UNLIKELY (parser == NULL || shdr == NULL || name == NULL)) return NULL;

  nsize = size < 0 ? r_strlen (name) : (rsize) size;
  c = r_elf_parser_symtbl64_sym_count (parser, shdr);
  for (i = 0; i < c; i++) {
    RElf64Sym * sym = r_elf_parser_symtbl64_get_sym (parser, shdr, i);
    if (r_elf_str_is (r_elf_parser_symtbl64_sym64_get_name (parser, shdr, sym), name, nsize))
      return sym;
  }
  return NULL;
}

ruint32
r_elf_parser_relatbl32_rela_count (RElfParser * parser, RElf32SHdr * shdr)
{
  if (parser != NULL && shdr != NULL && shdr->type == R_ELF_STYPE_RELA)
    return (ruint32) r_elf_parser_count_entries (parser, shdr->offset, shdr->size,
        shdr->entsize, sizeof (RElf32Rela));

  return 0;
}

ruint64
r_elf_parser_relatbl64_rela_count (RElfParser * parser, RElf64SHdr * shdr)
{
  if (parser != NULL && shdr != NULL && shdr->type == R_ELF_STYPE_RELA)
    return r_elf_parser_count_entries (parser, shdr->offset, shdr->size,
        shdr->entsize, sizeof (RElf64Rela));

  return 0;
}

RElf32Rela *
r_elf_parser_relatbl32_get_rela (RElfParser * parser, RElf32SHdr * shdr, ruint32 idx)
{
  ruint32 count = r_elf_parser_relatbl32_rela_count (parser, shdr);
  if (count > idx) {
    ruint8 * mem = parser->mem;
    return (RElf32Rela *)(mem + shdr->offset + shdr->entsize * idx);
  }

  return NULL;
}

RElf64Rela *
r_elf_parser_relatbl64_get_rela (RElfParser * parser, RElf64SHdr * shdr, ruint64 idx)
{
  ruint64 count = r_elf_parser_relatbl64_rela_count (parser, shdr);
  if (count > idx) {
    ruint8 * mem = parser->mem;
    return (RElf64Rela *)(mem + shdr->offset + shdr->entsize * idx);
  }

  return NULL;
}

RElf32Sym *
r_elf_parser_rela32_get_sym (RElfParser * parser, RElf32SHdr * shdr,
    RElf32Rela * rela, RElf32SHdr ** symtbl)
{
  RElf32SHdr * stbl;

  if (shdr != NULL && shdr->link != R_ELF_SHN_UNDEF) {
    if ((stbl = r_elf_parser_get_shdr32 (parser, shdr->link)) != NULL) {
      ruint32 symidx;
      if (symtbl != NULL)
        *symtbl = stbl;

      if (rela != NULL && (symidx = R_ELF32_RELINFO_SYM (rela->info)) > 0)
        return r_elf_parser_symtbl32_get_sym (parser, stbl, symidx);
    }
  }

  if (symtbl != NULL)
    *symtbl = NULL;
  return NULL;
}

RElf64Sym *
r_elf_parser_rela64_get_sym (RElfParser * parser, RElf64SHdr * shdr,
    RElf64Rela * rela, RElf64SHdr ** symtbl)
{
  RElf64SHdr * stbl;

  if (shdr != NULL && shdr->link != R_ELF_SHN_UNDEF) {
    if ((stbl = r_elf_parser_get_shdr64 (parser, shdr->link)) != NULL) {
      ruint64 symidx;
      if (symtbl != NULL)
        *symtbl = stbl;

      if (rela != NULL && (symidx = R_ELF64_RELINFO_SYM (rela->info)) > 0)
        return r_elf_parser_symtbl64_get_sym (parser, stbl, symidx);
    }
  }

  if (symtbl != NULL)
    *symtbl = NULL;
  return NULL;
}

static ruint32 *
r_elf_parser_reloc32_get_dst (RElfParser * parser, RElf32SHdr * shdr, ruint32 offset)
{
  RElf32SHdr * sec;
  ruint8 * data;
  rsize size;

  if (shdr->flags & R_ELF_SFLAGS_ALLOC)
    return RUINT_TO_POINTER (offset);
  if (shdr->info == R_ELF_SHN_UNDEF)
    return NULL;

  sec = r_elf_parser_get_shdr32 (parser, shdr->info);
  if ((data = r_elf_parser_shdr32_get_data (parser, sec, &size)) == NULL)
    return NULL;
  return r_elf_parser_get_at_addr (data, size, r_elf_parser_shdr32_get_base (parser, sec), offset, 1);
}

ruint32 *
r_elf_parser_rela32_get_dst (RElfParser * parser,
    RElf32SHdr * shdr, RElf32Rela * rela)
{
  if (parser != NULL && shdr != NULL && rela != NULL)
    return r_elf_parser_reloc32_get_dst (parser, shdr, rela->offset);

  return NULL;
}

static ruint64 *
r_elf_parser_reloc64_get_dst (RElfParser * parser, RElf64SHdr * shdr, ruint64 offset)
{
  RElf64SHdr * sec;
  ruint8 * data;
  rsize size;

  if (shdr->flags & R_ELF_SFLAGS_ALLOC)
    return RUINT_TO_POINTER (offset);
  if (shdr->info == R_ELF_SHN_UNDEF)
    return NULL;

  sec = r_elf_parser_get_shdr64 (parser, shdr->info);
  if ((data = r_elf_parser_shdr64_get_data (parser, sec, &size)) == NULL)
    return NULL;
  return r_elf_parser_get_at_addr (data, size, r_elf_parser_shdr64_get_base (parser, sec), offset, 1);
}

ruint64 *
r_elf_parser_rela64_get_dst (RElfParser * parser,
    RElf64SHdr * shdr, RElf64Rela * rela)
{
  if (parser != NULL && shdr != NULL && rela != NULL)
    return r_elf_parser_reloc64_get_dst (parser, shdr, rela->offset);

  return NULL;
}

ruint32
r_elf_parser_reltbl32_rel_count (RElfParser * parser, RElf32SHdr * shdr)
{
  if (parser != NULL && shdr != NULL && shdr->type == R_ELF_STYPE_REL)
    return (ruint32) r_elf_parser_count_entries (parser, shdr->offset, shdr->size,
        shdr->entsize, sizeof (RElf32Rel));

  return 0;
}

ruint64
r_elf_parser_reltbl64_rel_count (RElfParser * parser, RElf64SHdr * shdr)
{
  if (parser != NULL && shdr != NULL && shdr->type == R_ELF_STYPE_REL)
    return r_elf_parser_count_entries (parser, shdr->offset, shdr->size,
        shdr->entsize, sizeof (RElf64Rel));

  return 0;
}

RElf32Rel *
r_elf_parser_reltbl32_get_rel (RElfParser * parser, RElf32SHdr * shdr, ruint32 idx)
{
  ruint32 count = r_elf_parser_reltbl32_rel_count (parser, shdr);
  if (count > idx) {
    ruint8 * mem = parser->mem;
    return (RElf32Rel *)(mem + shdr->offset + shdr->entsize * idx);
  }

  return NULL;
}

RElf64Rel *
r_elf_parser_reltbl64_get_rel (RElfParser * parser, RElf64SHdr * shdr, ruint64 idx)
{
  ruint64 count = r_elf_parser_reltbl64_rel_count (parser, shdr);
  if (count > idx) {
    ruint8 * mem = parser->mem;
    return (RElf64Rel *)(mem + shdr->offset + shdr->entsize * idx);
  }

  return NULL;
}

RElf32Sym *
r_elf_parser_rel32_get_sym (RElfParser * parser, RElf32SHdr * shdr,
    RElf32Rel * rel, RElf32SHdr ** symtbl)
{
  RElf32SHdr * stbl;

  if (shdr != NULL && shdr->link != R_ELF_SHN_UNDEF) {
    if ((stbl = r_elf_parser_get_shdr32 (parser, shdr->link)) != NULL) {
      ruint32 symidx;
      if (symtbl != NULL)
        *symtbl = stbl;

      if (rel != NULL && (symidx = R_ELF32_RELINFO_SYM (rel->info)) > 0)
        return r_elf_parser_symtbl32_get_sym (parser, stbl, symidx);
    }
  }

  if (symtbl != NULL)
    *symtbl = NULL;
  return NULL;
}

RElf64Sym *
r_elf_parser_rel64_get_sym (RElfParser * parser, RElf64SHdr * shdr,
    RElf64Rel * rel, RElf64SHdr ** symtbl)
{
  RElf64SHdr * stbl;

  if (shdr != NULL && shdr->link != R_ELF_SHN_UNDEF) {
    if ((stbl = r_elf_parser_get_shdr64 (parser, shdr->link)) != NULL) {
      ruint64 symidx;
      if (symtbl != NULL)
        *symtbl = stbl;

      if (rel != NULL && (symidx = R_ELF64_RELINFO_SYM (rel->info)) > 0)
        return r_elf_parser_symtbl64_get_sym (parser, stbl, symidx);
    }
  }

  if (symtbl != NULL)
    *symtbl = NULL;
  return NULL;
}

ruint32 *
r_elf_parser_rel32_get_dst (RElfParser * parser,
    RElf32SHdr * shdr, RElf32Rel * rel)
{
  if (parser != NULL && shdr != NULL && rel != NULL)
    return r_elf_parser_reloc32_get_dst (parser, shdr, rel->offset);

  return NULL;
}

ruint64 *
r_elf_parser_rel64_get_dst (RElfParser * parser,
    RElf64SHdr * shdr, RElf64Rel * rel)
{
  if (parser != NULL && shdr != NULL && rel != NULL)
    return r_elf_parser_reloc64_get_dst (parser, shdr, rel->offset);

  return NULL;
}

/* Notes form a packed stream within a NOTE section: each entry is an
 * RElf*NHdr (identical for 32/64-bit) followed by the name (namesz bytes) and
 * descriptor (descsz bytes), each padded to a 4-byte boundary. */
#define R_ELF_NOTE_ALIGN(x)  (((x) + 3) & ~(rsize)3)

/* Walk the note stream in [data, data+size).  With out_count != NULL, count
 * all well-formed notes; otherwise return the @p want-th note or NULL. */
static rpointer
r_elf_note_walk (ruint8 * data, rsize size, ruint64 want, rsize * out_count)
{
  rsize off = 0, idx = 0;

  while (size - off >= sizeof (RElf32NHdr)) {
    RElf32NHdr * n = (RElf32NHdr *)(data + off);
    ruint64 esz = r_elf_note_size (n);
    if (esz > size - off)
      break;                                /* truncated */
    if (out_count == NULL && idx == want)
      return n;
    off += (rsize) esz;
    idx++;
  }

  if (out_count != NULL)
    *out_count = idx;
  return NULL;
}

ruint32
r_elf_parser_notetbl32_note_count (RElfParser * parser, RElf32SHdr * shdr)
{
  rsize size, count = 0;
  ruint8 * data;

  if (parser != NULL && shdr != NULL && shdr->type == R_ELF_STYPE_NOTE &&
      (data = r_elf_parser_shdr32_get_data (parser, shdr, &size)) != NULL)
    r_elf_note_walk (data, size, 0, &count);

  return (ruint32) count;
}

ruint64
r_elf_parser_notetbl64_note_count (RElfParser * parser, RElf64SHdr * shdr)
{
  rsize size, count = 0;
  ruint8 * data;

  if (parser != NULL && shdr != NULL && shdr->type == R_ELF_STYPE_NOTE &&
      (data = r_elf_parser_shdr64_get_data (parser, shdr, &size)) != NULL)
    r_elf_note_walk (data, size, 0, &count);

  return count;
}

RElf32NHdr *
r_elf_parser_notetbl32_get_note (RElfParser * parser, RElf32SHdr * shdr, ruint32 idx)
{
  rsize size;
  ruint8 * data;

  if (parser != NULL && shdr != NULL && shdr->type == R_ELF_STYPE_NOTE &&
      (data = r_elf_parser_shdr32_get_data (parser, shdr, &size)) != NULL)
    return (RElf32NHdr *) r_elf_note_walk (data, size, idx, NULL);

  return NULL;
}

RElf64NHdr *
r_elf_parser_notetbl64_get_note (RElfParser * parser, RElf64SHdr * shdr, ruint64 idx)
{
  rsize size;
  ruint8 * data;

  if (parser != NULL && shdr != NULL && shdr->type == R_ELF_STYPE_NOTE &&
      (data = r_elf_parser_shdr64_get_data (parser, shdr, &size)) != NULL)
    return (RElf64NHdr *) r_elf_note_walk (data, size, idx, NULL);

  return NULL;
}

/* The name and descriptor follow the note header, the descriptor at a 4-byte
 * offset past the name.  A note obtained from get_note has already been
 * validated to fit its container, so these derive directly from the header. */
const rchar *
r_elf_nhdr32_get_name (RElf32NHdr * nhdr)
{
  if (nhdr != NULL && nhdr->namesz > 0) {
    const rchar * name = (const rchar *)(nhdr + 1);
    if (name[nhdr->namesz - 1] == 0)
      return name;
  }
  return NULL;
}

const rchar *
r_elf_nhdr64_get_name (RElf64NHdr * nhdr)
{
  if (nhdr != NULL && nhdr->namesz > 0) {
    const rchar * name = (const rchar *)(nhdr + 1);
    if (name[nhdr->namesz - 1] == 0)
      return name;
  }
  return NULL;
}

rpointer
r_elf_nhdr32_get_desc (RElf32NHdr * nhdr, rsize * size)
{
  if (size != NULL)
    *size = (nhdr != NULL) ? nhdr->descsz : 0;
  if (nhdr == NULL || nhdr->descsz == 0)
    return NULL;
  return (ruint8 *)(nhdr + 1) + R_ELF_NOTE_ALIGN ((rsize) nhdr->namesz);
}

rpointer
r_elf_nhdr64_get_desc (RElf64NHdr * nhdr, rsize * size)
{
  if (size != NULL)
    *size = (nhdr != NULL) ? nhdr->descsz : 0;
  if (nhdr == NULL || nhdr->descsz == 0)
    return NULL;
  return (ruint8 *)(nhdr + 1) + R_ELF_NOTE_ALIGN ((rsize) nhdr->namesz);
}

ruint32
r_elf_parser_phdr32_note_count (RElfParser * parser, RElf32PHdr * phdr)
{
  rsize size, count = 0;
  ruint8 * data;

  if (parser != NULL && phdr != NULL && phdr->type == R_ELF_PTYPE_NOTE &&
      (data = r_elf_parser_phdr32_get_data (parser, phdr, &size)) != NULL)
    r_elf_note_walk (data, size, 0, &count);

  return (ruint32) count;
}

ruint64
r_elf_parser_phdr64_note_count (RElfParser * parser, RElf64PHdr * phdr)
{
  rsize size, count = 0;
  ruint8 * data;

  if (parser != NULL && phdr != NULL && phdr->type == R_ELF_PTYPE_NOTE &&
      (data = r_elf_parser_phdr64_get_data (parser, phdr, &size)) != NULL)
    r_elf_note_walk (data, size, 0, &count);

  return count;
}

RElf32NHdr *
r_elf_parser_phdr32_get_note (RElfParser * parser, RElf32PHdr * phdr, ruint32 idx)
{
  rsize size;
  ruint8 * data;

  if (parser != NULL && phdr != NULL && phdr->type == R_ELF_PTYPE_NOTE &&
      (data = r_elf_parser_phdr32_get_data (parser, phdr, &size)) != NULL)
    return (RElf32NHdr *) r_elf_note_walk (data, size, idx, NULL);

  return NULL;
}

RElf64NHdr *
r_elf_parser_phdr64_get_note (RElfParser * parser, RElf64PHdr * phdr, ruint64 idx)
{
  rsize size;
  ruint8 * data;

  if (parser != NULL && phdr != NULL && phdr->type == R_ELF_PTYPE_NOTE &&
      (data = r_elf_parser_phdr64_get_data (parser, phdr, &size)) != NULL)
    return (RElf64NHdr *) r_elf_note_walk (data, size, idx, NULL);

  return NULL;
}

ruint32
r_elf_parser_dyntbl32_dyn_count (RElfParser * parser, RElf32SHdr * shdr)
{
  if (parser != NULL && shdr != NULL && shdr->type == R_ELF_STYPE_DYNAMIC)
    return (ruint32) r_elf_parser_count_entries (parser, shdr->offset, shdr->size,
        shdr->entsize, sizeof (RElf32Dyn));

  return 0;
}

ruint64
r_elf_parser_dyntbl64_dyn_count (RElfParser * parser, RElf64SHdr * shdr)
{
  if (parser != NULL && shdr != NULL && shdr->type == R_ELF_STYPE_DYNAMIC)
    return r_elf_parser_count_entries (parser, shdr->offset, shdr->size,
        shdr->entsize, sizeof (RElf64Dyn));

  return 0;
}

RElf32Dyn *
r_elf_parser_dyntbl32_get_dyn (RElfParser * parser, RElf32SHdr * shdr, ruint32 idx)
{
  ruint32 count = r_elf_parser_dyntbl32_dyn_count (parser, shdr);
  if (count > idx) {
    ruint8 * mem = parser->mem;
    return (RElf32Dyn *)(mem + shdr->offset + shdr->entsize * idx);
  }

  return NULL;
}

RElf64Dyn *
r_elf_parser_dyntbl64_get_dyn (RElfParser * parser, RElf64SHdr * shdr, ruint64 idx)
{
  ruint64 count = r_elf_parser_dyntbl64_dyn_count (parser, shdr);
  if (count > idx) {
    ruint8 * mem = parser->mem;
    return (RElf64Dyn *)(mem + shdr->offset + shdr->entsize * idx);
  }

  return NULL;
}

RElf32Dyn *
r_elf_parser_dyntbl32_find_dyn_by_tag (RElfParser * parser, RElf32SHdr * shdr,
    rint32 tag)
{
  ruint32 i, count = r_elf_parser_dyntbl32_dyn_count (parser, shdr);

  for (i = 0; i < count; i++) {
    RElf32Dyn * dyn = r_elf_parser_dyntbl32_get_dyn (parser, shdr, i);
    if (dyn == NULL) break;
    if (dyn->tag == tag) return dyn;
    if (dyn->tag == R_ELF_DTYPE_NULL) break;     /* table is NULL-terminated */
  }

  return NULL;
}

RElf64Dyn *
r_elf_parser_dyntbl64_find_dyn_by_tag (RElfParser * parser, RElf64SHdr * shdr,
    rint64 tag)
{
  ruint64 i, count = r_elf_parser_dyntbl64_dyn_count (parser, shdr);

  for (i = 0; i < count; i++) {
    RElf64Dyn * dyn = r_elf_parser_dyntbl64_get_dyn (parser, shdr, i);
    if (dyn == NULL) break;
    if (dyn->tag == tag) return dyn;
    if (dyn->tag == R_ELF_DTYPE_NULL) break;     /* table is NULL-terminated */
  }

  return NULL;
}

const rchar *
r_elf_parser_dyn32_get_str (RElfParser * parser, RElf32SHdr * shdr, RElf32Dyn * dyn)
{
  RElf32SHdr * strtab;

  if (parser != NULL && shdr != NULL && dyn != NULL &&
      shdr->link != R_ELF_SHN_UNDEF &&
      (strtab = r_elf_parser_get_shdr32 (parser, shdr->link)) != NULL)
    return r_elf_parser_strtbl32_get_str (parser, strtab, dyn->un.ptr);

  return NULL;
}

const rchar *
r_elf_parser_dyn64_get_str (RElfParser * parser, RElf64SHdr * shdr, RElf64Dyn * dyn)
{
  RElf64SHdr * strtab;

  if (parser != NULL && shdr != NULL && dyn != NULL &&
      shdr->link != R_ELF_SHN_UNDEF &&
      (strtab = r_elf_parser_get_shdr64 (parser, shdr->link)) != NULL)
    return r_elf_parser_strtbl64_get_str (parser, strtab, dyn->un.ptr);

  return NULL;
}

/* ------------------------------------------------------------------------- *
 * Program image loader
 *
 * Maps an object's PT_LOAD segments into a freshly-allocated image, applies
 * the object's own relocations (RELATIVE plus absolute / GLOB_DAT / JMP_SLOT
 * against symbols defined in this object; x86-64 and i386 share these type
 * numbers), and resolves defined symbols to their address in the image.  It
 * does not recursively load DT_NEEDED dependencies or bind across objects.
 * ------------------------------------------------------------------------- */

struct RElfImage {
  rauint refcount;
  RElfParser * parser;
  ruint8 * image;
  rsize size;
  ruint64 base;     /* lowest PT_LOAD p_vaddr (link base) */
  ruint64 bias;     /* runtime address of @base: image - base */
  ruint64 entry;    /* runtime entry point, or 0 */
};

/* Map a link-time vaddr to its location in the loaded image, NULL if the
 * span [vaddr, vaddr+need) falls outside the image. */
static rpointer
r_elf_image_vaddr (RElfImage * img, ruint64 vaddr, ruint64 need)
{
  if (vaddr >= img->base && (vaddr - img->base) <= img->size &&
      img->size - (vaddr - img->base) >= need)
    return img->image + (vaddr - img->base);

  return NULL;
}

/* Apply one relocation to the 64-bit image. @rela selects RELA (use @addend)
 * vs REL (the addend is the slot's existing value). The slot can be at any
 * address, whatever its alignment. */
static void
r_elf_image_apply64 (RElfImage * img, ruint64 offset, ruint64 info,
    rint64 addend, RElf64Sym * symtab, ruint64 symcount, rboolean rela)
{
  ruint32 type = R_ELF64_RELINFO_TYPE (info);
  ruint64 symidx = R_ELF64_RELINFO_SYM (info);
  ruint8 * slot = r_elf_image_vaddr (img, offset, sizeof (ruint64));
  ruint64 symval = 0, val;

  if (slot == NULL)
    return;
  if (symidx != 0 && symtab != NULL && symidx < symcount &&
      symtab[symidx].shndx != R_ELF_SHN_UNDEF)
    symval = (symtab[symidx].shndx == R_ELF_SHN_ABS)
        ? symtab[symidx].value : img->bias + symtab[symidx].value;

  if (rela)
    val = (ruint64) addend;
  else
    r_memcpy (&val, slot, sizeof (val));

  switch (type) {
    case R_ELF_RELTYPE_X86_64_RELATIVE:
      val += img->bias;
      break;
    case R_ELF_RELTYPE_X86_64_64:
      val += symval;
      break;
    case R_ELF_RELTYPE_X86_64_GLOB_DAT:
    case R_ELF_RELTYPE_X86_64_JUMP_SLOT:
      val = symval + (rela ? (ruint64) addend : 0);
      break;
    default:                                /* unsupported: leave untouched */
      return;
  }
  r_memcpy (slot, &val, sizeof (val));
}

/* A table of relocations. All of it has to be in the image, which can be larger than
 * what the file has to fill it with. */
static rpointer
r_elf_image_get_table (RElfImage * img, ruint64 vaddr, ruint64 size)
{
  return vaddr != 0 && size <= img->parser->size ? r_elf_image_vaddr (img, vaddr, size) : NULL;
}

static void
r_elf_image_apply_table64 (RElfImage * img, ruint64 vaddr, ruint64 size, ruint64 ent,
    RElf64Sym * symtab, ruint64 symcount, rboolean rela)
{
  ruint8 * table;
  ruint64 i, n;

  if (ent < (rela ? sizeof (RElf64Rela) : sizeof (RElf64Rel)) ||
      (table = r_elf_image_get_table (img, vaddr, size)) == NULL)
    return;

  for (i = 0, n = size / ent; i < n; i++, table += ent) {
    RElf64Rel * r = (RElf64Rel *) table;    /* a RELA begins with the same */
    r_elf_image_apply64 (img, r->offset, r->info,
        rela ? ((RElf64Rela *) table)->addend : 0, symtab, symcount, rela);
  }
}

/* Relative relocations: the address of one, or a bitmap of the 63 words that follow what the
 * entry before is for, above a bit that tells them apart. */
static void
r_elf_image_apply_relr64 (RElfImage * img, ruint64 vaddr, ruint64 size, ruint64 ent)
{
  const ruint8 * table;
  ruint64 i, n, entry, addr, next = 0;

  if (ent != sizeof (ruint64) || (table = r_elf_image_get_table (img, vaddr, size)) == NULL)
    return;

  for (i = 0, n = size / ent; i < n; i++, table += ent) {
    r_memcpy (&entry, table, sizeof (entry));
    if ((entry & 1) == 0) {
      r_elf_image_apply64 (img, entry, R_ELF_RELTYPE_X86_64_RELATIVE, 0, NULL, 0, FALSE);
      next = entry + sizeof (ruint64);
    } else {
      for (addr = next; (entry >>= 1) != 0; addr += sizeof (ruint64)) {
        if ((entry & 1) != 0)
          r_elf_image_apply64 (img, addr, R_ELF_RELTYPE_X86_64_RELATIVE, 0, NULL, 0, FALSE);
      }
      next += 63 * sizeof (ruint64);
    }
  }
}

static void
r_elf_image_reloc64 (RElfImage * img)
{
  RElf64PHdr * ph = r_elf_parser_find_phdr64_by_type (img->parser, R_ELF_PTYPE_DYNAMIC);
  RElf64Dyn * d;
  RElf64Sym * symtab = NULL;
  ruint64 symcount = 0;
  ruint64 rela_va = 0, rela_sz = 0, rela_ent = sizeof (RElf64Rela);
  ruint64 rel_va = 0, rel_sz = 0, rel_ent = sizeof (RElf64Rel);
  ruint64 relr_va = 0, relr_sz = 0, relr_ent = sizeof (ruint64);
  ruint64 jmp_va = 0, jmp_sz = 0, pltrel = 0;
  ruint64 symtab_va = 0;
  rsize size, i;

  if (ph == NULL || (d = r_elf_parser_phdr64_get_data (img->parser, ph, &size)) == NULL)
    return;

  for (i = 0; i < size / sizeof (RElf64Dyn) && d->tag != R_ELF_DTYPE_NULL; i++, d++) {
    switch (d->tag) {
      case R_ELF_DTYPE_RELA:     rela_va = d->un.ptr; break;
      case R_ELF_DTYPE_RELASZ:   rela_sz = d->un.ptr; break;
      case R_ELF_DTYPE_RELAENT:  rela_ent = d->un.ptr; break;
      case R_ELF_DTYPE_REL:      rel_va = d->un.ptr; break;
      case R_ELF_DTYPE_RELSZ:    rel_sz = d->un.ptr; break;
      case R_ELF_DTYPE_RELENT:   rel_ent = d->un.ptr; break;
      case R_ELF_DTYPE_RELR:     relr_va = d->un.ptr; break;
      case R_ELF_DTYPE_RELRSZ:   relr_sz = d->un.ptr; break;
      case R_ELF_DTYPE_RELRENT:  relr_ent = d->un.ptr; break;
      case R_ELF_DTYPE_JMPREL:   jmp_va = d->un.ptr; break;
      case R_ELF_DTYPE_PLTRELSZ: jmp_sz = d->un.ptr; break;
      case R_ELF_DTYPE_PLTREL:   pltrel = d->un.ptr; break;
      case R_ELF_DTYPE_SYMTAB:   symtab_va = d->un.ptr; break;
      default: break;
    }
  }

  /* Only a hash table tells how many symbols there are. */
  if (symtab_va != 0 && (symtab = r_elf_image_vaddr (img, symtab_va, 0)) != NULL)
    symcount = (img->size - (symtab_va - img->base)) / sizeof (RElf64Sym);

  r_elf_image_apply_relr64 (img, relr_va, relr_sz, relr_ent);
  r_elf_image_apply_table64 (img, rela_va, rela_sz, rela_ent, symtab, symcount, TRUE);
  r_elf_image_apply_table64 (img, rel_va, rel_sz, rel_ent, symtab, symcount, FALSE);
  if (pltrel == R_ELF_DTYPE_RELA)
    r_elf_image_apply_table64 (img, jmp_va, jmp_sz, rela_ent, symtab, symcount, TRUE);
  else
    r_elf_image_apply_table64 (img, jmp_va, jmp_sz, rel_ent, symtab, symcount, FALSE);
}

static RElfImage *
r_elf_load64 (RElfParser * parser)
{
  RElf64EHdr * eh = r_elf_parser_get_ehdr64 (parser);
  ruint16 i, ph = r_elf_parser_prg_header_count (parser);
  ruint64 base = 0, end = 0;
  rboolean have = FALSE;
  RElfImage * img;
  ruint8 * image;
  rsize size, left;

  for (i = 0; i < ph; i++) {
    RElf64PHdr * p = r_elf_parser_get_phdr64 (parser, i);
    if (p == NULL || p->type != R_ELF_PTYPE_LOAD) continue;
    if (!have) {
      base = p->vaddr; end = p->vaddr + p->memsz; have = TRUE;
    } else {
      if (p->vaddr < base) base = p->vaddr;
      if (p->vaddr + p->memsz > end) end = p->vaddr + p->memsz;
    }
  }
  if (eh->machine != R_ELF_MACHINE_X86_64 || !have || end <= base)
    return NULL;

  size = (rsize) (end - base);
  left = MIN (size, parser->size);
  if (size != end - base || (image = r_malloc0 (size)) == NULL)
    return NULL;

  for (i = 0; i < ph; i++) {
    RElf64PHdr * p = r_elf_parser_get_phdr64 (parser, i);
    if (p == NULL || p->type != R_ELF_PTYPE_LOAD || p->filesz == 0) continue;
    if (p->offset > parser->size || parser->size - p->offset < p->filesz)
      continue;
    if (p->vaddr < base || (p->vaddr - base) > size ||
        size - (p->vaddr - base) < p->filesz)
      continue;
    /* They overlap in the image or the file, and would take as long, or as much
     * memory, as someone wants them to. */
    if (p->filesz > left) {
      r_free (image);
      return NULL;
    }
    left -= p->filesz;
    r_memcpy (image + (p->vaddr - base),
        (ruint8 *)parser->mem + p->offset, p->filesz);
  }

  if (R_UNLIKELY ((img = r_mem_new (RElfImage)) == NULL)) {
    r_free (image);
    return NULL;
  }
  r_atomic_uint_store (&img->refcount, 1);
  img->parser = r_elf_parser_ref (parser);
  img->image = image;
  img->size = size;
  img->base = base;
  img->bias = (ruint64)(ruintptr) image - base;
  img->entry = eh->entry != 0 ? img->bias + eh->entry : 0;

  r_elf_image_reloc64 (img);

  return img;
}

RElfImage *
r_elf_parser_load (RElfParser * parser)
{
  if (parser == NULL)
    return NULL;

  switch (r_elf_parser_get_class (parser)) {
    case R_ELF_CLASS64: return r_elf_load64 (parser);
    default:            return NULL;
  }
}

static void
r_elf_image_free (RElfImage * img)
{
  r_elf_parser_unref (img->parser);
  r_free (img->image);
  r_free (img);
}

RElfImage *
r_elf_image_ref (RElfImage * img)
{
  r_atomic_uint_fetch_add (&img->refcount, 1);
  return img;
}

void
r_elf_image_unref (RElfImage * img)
{
  if (r_atomic_uint_fetch_sub (&img->refcount, 1) == 1)
    r_elf_image_free (img);
}

rpointer
r_elf_image_get_mem (RElfImage * img)
{
  return (img != NULL) ? img->image : NULL;
}

rsize
r_elf_image_get_size (RElfImage * img)
{
  return (img != NULL) ? img->size : 0;
}

rpointer
r_elf_image_get_entry (RElfImage * img)
{
  if (img == NULL || img->entry == 0)
    return NULL;
  return r_elf_image_vaddr (img, img->entry - img->bias, 1);
}

rpointer
r_elf_image_resolve (RElfImage * img, const rchar * name)
{
  RElf64SHdr * dynsym;
  RElf64Sym * sym;

  if (img == NULL || name == NULL)
    return NULL;
  if ((dynsym = r_elf_parser_find_shdr64_by_type (img->parser,
          R_ELF_STYPE_DYNSYM)) == NULL)
    return NULL;
  if ((sym = r_elf_parser_symtbl64_find_sym_by_name (img->parser, dynsym,
          name, -1)) == NULL || sym->shndx == R_ELF_SHN_UNDEF ||
      sym->shndx == R_ELF_SHN_ABS || R_ELF_SYMINFO_TYPE (sym->info) == R_ELF_SYMTYPE_TLS)
    return NULL;

  return r_elf_image_vaddr (img, sym->value, sym->size);
}
