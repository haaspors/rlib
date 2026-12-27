#include <rlib/rbinfmt.h>
#include "oomhook.h"
#include "elfobj.inc"

#if R_BYTE_ORDER == R_BIG_ENDIAN
#define R_TEST_ELF_NATIVE     R_ELF_DATA2MSB
#define R_TEST_ELF_FOREIGN    R_ELF_DATA2LSB
#else
#define R_TEST_ELF_NATIVE     R_ELF_DATA2LSB
#define R_TEST_ELF_FOREIGN    R_ELF_DATA2MSB
#endif

/* Endianness-independent field writers, selecting big- or little-endian
 * stores so the same builder can emit either byte order. */
static void w16 (ruint8 * p, rboolean be, rsize v)
{ if (be) r_store_be16 (p, (ruint16) v); else r_store_le16 (p, (ruint16) v); }
static void w32 (ruint8 * p, rboolean be, rsize v)
{ if (be) r_store_be32 (p, (ruint32) v); else r_store_le32 (p, (ruint32) v); }
static void w64 (ruint8 * p, rboolean be, ruint64 v)
{ if (be) r_store_be64 (p, v); else r_store_le64 (p, v); }

static void
wr_shdr64 (ruint8 * p, rboolean be, ruint32 name, ruint32 type, ruint64 flags,
    ruint64 addr, ruint64 offset, ruint64 size, ruint32 link, ruint32 info,
    ruint64 addralign, ruint64 entsize)
{
  w32 (p +  0, be, name);   w32 (p +  4, be, type);  w64 (p +  8, be, flags);
  w64 (p + 16, be, addr);   w64 (p + 24, be, offset); w64 (p + 32, be, size);
  w32 (p + 40, be, link);   w32 (p + 44, be, info);  w64 (p + 48, be, addralign);
  w64 (p + 56, be, entsize);
}

/* Build a minimal but self-consistent ELF64 (1 PT_LOAD segment; .text /
 * .symtab / .rela.text / .strtab / .shstrtab sections) in @p buf, encoded in
 * the byte order named by @p data.  Returns the image size.  Used as an
 * independent oracle for the parser's endianness normalization. */
static rsize
build_min_elf64 (ruint8 * buf, ruint8 data)
{
  const rboolean be = (data == R_ELF_DATA2MSB);
  static const rchar shstr[] =
      "\0.text\0.symtab\0.rela.text\0.rel.text\0.note.test\0.strtab\0.shstrtab";
  static const rchar symstr[] = "\0rfunc";
  static const rchar note_name[] = "GNU";              /* sizeof == 4 (w/ NUL) */
  static const ruint8 note_desc[] = { 0xde, 0xad, 0xbe, 0xef };
  const ruint32 n_text = 1, n_symtab = 7, n_rela = 15, n_rel = 26,
      n_note = 36, n_strtab = 47, n_shstrtab = 55; /* name offsets within shstr */
  const rsize note_sz =
      sizeof (RElf64NHdr) + sizeof (note_name) + sizeof (note_desc);
  rsize off_ph, off_text, off_shstr, off_symstr, off_symtab, off_rela, off_rel,
      off_note, off_sht;
  rsize cur;
  ruint8 * p;

  cur = sizeof (RElf64EHdr);
  off_ph = cur;     cur += 2 * sizeof (RElf64PHdr);   /* PT_LOAD + PT_NOTE */
  off_text = cur;   cur += 16;
  off_shstr = cur;  cur += sizeof (shstr);
  off_symstr = cur; cur += sizeof (symstr);
  cur = (cur + 7) & ~(rsize)7;
  off_symtab = cur; cur += 2 * sizeof (RElf64Sym);
  off_rela = cur;   cur += sizeof (RElf64Rela);
  off_rel = cur;    cur += sizeof (RElf64Rel);
  off_note = cur;   cur += note_sz;
  cur = (cur + 7) & ~(rsize)7;
  off_sht = cur;    cur += 8 * sizeof (RElf64SHdr);

  r_memset (buf, 0, cur);

  /* ELF header */
  buf[R_ELF_IDX_MAG0] = R_ELF_MAG0; buf[R_ELF_IDX_MAG1] = R_ELF_MAG1;
  buf[R_ELF_IDX_MAG2] = R_ELF_MAG2; buf[R_ELF_IDX_MAG3] = R_ELF_MAG3;
  buf[R_ELF_IDX_CLASS] = R_ELF_CLASS64;
  buf[R_ELF_IDX_DATA] = data;
  buf[R_ELF_IDX_VERSION] = R_ELF_VER_CURRENT;
  w16 (buf + 16, be, R_ELF_ETYPE_REL);      /* type */
  w16 (buf + 18, be, R_ELF_MACHINE_X86_64); /* machine */
  w32 (buf + 20, be, R_ELF_VER_CURRENT);    /* version */
  w64 (buf + 24, be, 0);                    /* entry */
  w64 (buf + 32, be, off_ph);               /* phoff */
  w64 (buf + 40, be, off_sht);              /* shoff */
  w32 (buf + 48, be, 0);                    /* flags */
  w16 (buf + 52, be, sizeof (RElf64EHdr));  /* ehsize */
  w16 (buf + 54, be, sizeof (RElf64PHdr));  /* phentsize */
  w16 (buf + 56, be, 2);                    /* phnum */
  w16 (buf + 58, be, sizeof (RElf64SHdr));  /* shentsize */
  w16 (buf + 60, be, 8);                    /* shnum */
  w16 (buf + 62, be, 7);                    /* shstrndx */

  /* Program header (PT_LOAD) */
  p = buf + off_ph;
  w32 (p +  0, be, R_ELF_PTYPE_LOAD);       /* type */
  w32 (p +  4, be, R_ELF_PFLAGS_R | R_ELF_PFLAGS_X); /* flags */
  w64 (p +  8, be, 0);                      /* offset */
  w64 (p + 16, be, 0x400000);               /* vaddr */
  w64 (p + 24, be, 0x400000);               /* paddr */
  w64 (p + 32, be, cur);                    /* filesz */
  w64 (p + 40, be, cur);                    /* memsz */
  w64 (p + 48, be, 0x1000);                 /* align */

  /* Program header (PT_NOTE) aliasing the .note.test section bytes */
  p = buf + off_ph + sizeof (RElf64PHdr);
  w32 (p +  0, be, R_ELF_PTYPE_NOTE);       /* type */
  w32 (p +  4, be, R_ELF_PFLAGS_R);         /* flags */
  w64 (p +  8, be, off_note);               /* offset */
  w64 (p + 16, be, 0);                      /* vaddr */
  w64 (p + 24, be, 0);                      /* paddr */
  w64 (p + 32, be, note_sz);                /* filesz */
  w64 (p + 40, be, note_sz);                /* memsz */
  w64 (p + 48, be, 4);                      /* align */

  /* .text */
  r_memset (buf + off_text, 0x90, 16);

  /* string tables */
  r_memcpy (buf + off_shstr, shstr, sizeof (shstr));
  r_memcpy (buf + off_symstr, symstr, sizeof (symstr));

  /* .symtab: [0] = undefined, [1] = GLOBAL FUNC "rfunc" */
  p = buf + off_symtab + sizeof (RElf64Sym);
  w32 (p +  0, be, 1);                      /* name -> "rfunc" */
  p[4] = R_ELF_SYMINFO_CREATE (R_ELF_SYMBIND_GLOBAL, R_ELF_SYMTYPE_FUNC);
  p[5] = R_ELF_SYMOTHER_DEFAULT;
  w16 (p +  6, be, 1);                      /* shndx -> .text */
  w64 (p +  8, be, 0x100);                  /* value */
  w64 (p + 16, be, 0x20);                   /* size */

  /* .rela.text: one entry against symbol 1, negative addend */
  p = buf + off_rela;
  w64 (p +  0, be, 0x4);                                    /* offset */
  w64 (p +  8, be, ((ruint64) 1 << 32) | R_ELF_RELTYPE_X86_64_64); /* info */
  w64 (p + 16, be, (ruint64) (rint64) -8);                 /* addend */

  /* .rel.text: one entry against symbol 1 (no addend) */
  p = buf + off_rel;
  w64 (p +  0, be, 0x8);                                    /* offset */
  w64 (p +  8, be, ((ruint64) 1 << 32) | R_ELF_RELTYPE_X86_64_PC32); /* info */

  /* .note.test: one note (name "GNU", 4-byte descriptor) */
  p = buf + off_note;
  w32 (p + 0, be, sizeof (note_name));      /* namesz (incl. NUL) */
  w32 (p + 4, be, sizeof (note_desc));      /* descsz */
  w32 (p + 8, be, 1);                       /* type */
  r_memcpy (p + 12, note_name, sizeof (note_name));
  r_memcpy (p + 16, note_desc, sizeof (note_desc));

  /* section header table */
  wr_shdr64 (buf + off_sht + 0 * sizeof (RElf64SHdr), be,
      0, R_ELF_STYPE_NULL, 0, 0, 0, 0, 0, 0, 0, 0);
  wr_shdr64 (buf + off_sht + 1 * sizeof (RElf64SHdr), be,
      n_text, R_ELF_STYPE_PROGBITS, R_ELF_SFLAGS_ALLOC | R_ELF_SFLAGS_EXECINSTR,
      0, off_text, 16, 0, 0, 1, 0);
  wr_shdr64 (buf + off_sht + 2 * sizeof (RElf64SHdr), be,
      n_symtab, R_ELF_STYPE_SYMTAB, 0, 0, off_symtab, 2 * sizeof (RElf64Sym),
      6, 1, 8, sizeof (RElf64Sym));
  wr_shdr64 (buf + off_sht + 3 * sizeof (RElf64SHdr), be,
      n_rela, R_ELF_STYPE_RELA, R_ELF_SFLAGS_INFO_LINK, 0, off_rela,
      sizeof (RElf64Rela), 2, 1, 8, sizeof (RElf64Rela));
  wr_shdr64 (buf + off_sht + 4 * sizeof (RElf64SHdr), be,
      n_rel, R_ELF_STYPE_REL, R_ELF_SFLAGS_INFO_LINK, 0, off_rel,
      sizeof (RElf64Rel), 2, 1, 8, sizeof (RElf64Rel));
  wr_shdr64 (buf + off_sht + 5 * sizeof (RElf64SHdr), be,
      n_note, R_ELF_STYPE_NOTE, 0, 0, off_note, note_sz, 0, 0, 4, 0);
  wr_shdr64 (buf + off_sht + 6 * sizeof (RElf64SHdr), be,
      n_strtab, R_ELF_STYPE_STRTAB, 0, 0, off_symstr, sizeof (symstr),
      0, 0, 1, 0);
  wr_shdr64 (buf + off_sht + 7 * sizeof (RElf64SHdr), be,
      n_shstrtab, R_ELF_STYPE_STRTAB, 0, 0, off_shstr, sizeof (shstr),
      0, 0, 1, 0);

  return cur;
}

/* Build a section-less ELF64 (core-dump style) whose only structure is a
 * single PT_NOTE segment, in the byte order named by @p data.  Exercises the
 * segment-note normalization path, where no NOTE section aliases the bytes. */
static rsize
build_min_note_elf64 (ruint8 * buf, ruint8 data)
{
  const rboolean be = (data == R_ELF_DATA2MSB);
  static const rchar note_name[] = "CORE";   /* sizeof 5 -> 4-byte-padded to 8 */
  static const ruint8 note_desc[] = { 0x01, 0x02, 0x03, 0x04 };
  const rsize namepad = (sizeof (note_name) + 3) & ~(rsize)3;
  const rsize descpad = (sizeof (note_desc) + 3) & ~(rsize)3;
  const rsize note_sz = sizeof (RElf64NHdr) + namepad + descpad;
  rsize off_ph, off_note, cur;
  ruint8 * p;

  cur = sizeof (RElf64EHdr);
  off_ph = cur;     cur += sizeof (RElf64PHdr);
  off_note = cur;   cur += note_sz;

  r_memset (buf, 0, cur);

  buf[R_ELF_IDX_MAG0] = R_ELF_MAG0; buf[R_ELF_IDX_MAG1] = R_ELF_MAG1;
  buf[R_ELF_IDX_MAG2] = R_ELF_MAG2; buf[R_ELF_IDX_MAG3] = R_ELF_MAG3;
  buf[R_ELF_IDX_CLASS] = R_ELF_CLASS64;
  buf[R_ELF_IDX_DATA] = data;
  buf[R_ELF_IDX_VERSION] = R_ELF_VER_CURRENT;
  w16 (buf + 16, be, R_ELF_ETYPE_CORE);     /* type */
  w16 (buf + 18, be, R_ELF_MACHINE_X86_64); /* machine */
  w32 (buf + 20, be, R_ELF_VER_CURRENT);    /* version */
  w64 (buf + 32, be, off_ph);               /* phoff */
  w64 (buf + 40, be, 0);                    /* shoff (no sections) */
  w16 (buf + 52, be, sizeof (RElf64EHdr));  /* ehsize */
  w16 (buf + 54, be, sizeof (RElf64PHdr));  /* phentsize */
  w16 (buf + 56, be, 1);                    /* phnum */
  /* shentsize / shnum / shstrndx stay 0 */

  p = buf + off_ph;
  w32 (p +  0, be, R_ELF_PTYPE_NOTE);       /* type */
  w32 (p +  4, be, R_ELF_PFLAGS_R);         /* flags */
  w64 (p +  8, be, off_note);               /* offset */
  w64 (p + 32, be, note_sz);                /* filesz */
  w64 (p + 40, be, note_sz);                /* memsz */
  w64 (p + 48, be, 4);                      /* align */

  p = buf + off_note;
  w32 (p + 0, be, sizeof (note_name));      /* namesz */
  w32 (p + 4, be, sizeof (note_desc));      /* descsz */
  w32 (p + 8, be, R_ELF_NTYPE_PRSTATUS);    /* type */
  r_memcpy (p + 12, note_name, sizeof (note_name));
  r_memcpy (p + 12 + namepad, note_desc, sizeof (note_desc));

  return cur;
}

/* Build a shared-object-style ELF64 with a PT_DYNAMIC segment plus .dynamic /
 * .dynstr sections (DT_NEEDED, DT_SONAME, DT_STRTAB, DT_STRSZ, DT_NULL), in
 * the byte order named by @p data.  Returns the image size. */
static rsize
build_min_dyn_elf64 (ruint8 * buf, ruint8 data)
{
  const rboolean be = (data == R_ELF_DATA2MSB);
  static const rchar dynstr[] = "\0libc.so.6\0mylib.so";
  static const rchar shstr[] = "\0.dynstr\0.dynamic\0.shstrtab";
  const ruint32 n_needed = 1, n_soname = 11;          /* offsets in dynstr */
  const ruint32 n_dynstr = 1, n_dynamic = 9, n_shstrtab = 18; /* offsets in shstr */
  const rsize dynsz = 5 * sizeof (RElf64Dyn);
  rsize off_ph, off_dynstr, off_dyn, off_shstr, off_sht, cur;
  ruint8 * p;

  cur = sizeof (RElf64EHdr);
  off_ph = cur;     cur += sizeof (RElf64PHdr);
  off_dynstr = cur; cur += sizeof (dynstr);
  cur = (cur + 7) & ~(rsize)7;
  off_dyn = cur;    cur += dynsz;
  off_shstr = cur;  cur += sizeof (shstr);
  cur = (cur + 7) & ~(rsize)7;
  off_sht = cur;    cur += 4 * sizeof (RElf64SHdr);

  r_memset (buf, 0, cur);

  buf[R_ELF_IDX_MAG0] = R_ELF_MAG0; buf[R_ELF_IDX_MAG1] = R_ELF_MAG1;
  buf[R_ELF_IDX_MAG2] = R_ELF_MAG2; buf[R_ELF_IDX_MAG3] = R_ELF_MAG3;
  buf[R_ELF_IDX_CLASS] = R_ELF_CLASS64;
  buf[R_ELF_IDX_DATA] = data;
  buf[R_ELF_IDX_VERSION] = R_ELF_VER_CURRENT;
  w16 (buf + 16, be, R_ELF_ETYPE_DYN);      /* type */
  w16 (buf + 18, be, R_ELF_MACHINE_X86_64); /* machine */
  w32 (buf + 20, be, R_ELF_VER_CURRENT);    /* version */
  w64 (buf + 32, be, off_ph);               /* phoff */
  w64 (buf + 40, be, off_sht);              /* shoff */
  w16 (buf + 52, be, sizeof (RElf64EHdr));  /* ehsize */
  w16 (buf + 54, be, sizeof (RElf64PHdr));  /* phentsize */
  w16 (buf + 56, be, 1);                    /* phnum */
  w16 (buf + 58, be, sizeof (RElf64SHdr));  /* shentsize */
  w16 (buf + 60, be, 4);                    /* shnum */
  w16 (buf + 62, be, 3);                    /* shstrndx */

  /* Program header (PT_DYNAMIC) pointing at the .dynamic section */
  p = buf + off_ph;
  w32 (p +  0, be, R_ELF_PTYPE_DYNAMIC);    /* type */
  w32 (p +  4, be, R_ELF_PFLAGS_R | R_ELF_PFLAGS_W); /* flags */
  w64 (p +  8, be, off_dyn);                /* offset */
  w64 (p + 16, be, off_dyn);                /* vaddr */
  w64 (p + 24, be, off_dyn);                /* paddr */
  w64 (p + 32, be, dynsz);                  /* filesz */
  w64 (p + 40, be, dynsz);                  /* memsz */
  w64 (p + 48, be, 8);                      /* align */

  r_memcpy (buf + off_dynstr, dynstr, sizeof (dynstr));
  r_memcpy (buf + off_shstr, shstr, sizeof (shstr));

  /* .dynamic entries */
  p = buf + off_dyn;
  w64 (p +  0, be, R_ELF_DTYPE_NEEDED); w64 (p +  8, be, n_needed);
  w64 (p + 16, be, R_ELF_DTYPE_SONAME); w64 (p + 24, be, n_soname);
  w64 (p + 32, be, R_ELF_DTYPE_STRTAB); w64 (p + 40, be, off_dynstr);
  w64 (p + 48, be, R_ELF_DTYPE_STRSZ);  w64 (p + 56, be, sizeof (dynstr));
  w64 (p + 64, be, R_ELF_DTYPE_NULL);   w64 (p + 72, be, 0);

  /* section header table */
  wr_shdr64 (buf + off_sht + 0 * sizeof (RElf64SHdr), be,
      0, R_ELF_STYPE_NULL, 0, 0, 0, 0, 0, 0, 0, 0);
  wr_shdr64 (buf + off_sht + 1 * sizeof (RElf64SHdr), be,
      n_dynstr, R_ELF_STYPE_STRTAB, R_ELF_SFLAGS_ALLOC, 0, off_dynstr,
      sizeof (dynstr), 0, 0, 1, 0);
  wr_shdr64 (buf + off_sht + 2 * sizeof (RElf64SHdr), be,
      n_dynamic, R_ELF_STYPE_DYNAMIC, R_ELF_SFLAGS_WRITE | R_ELF_SFLAGS_ALLOC,
      0, off_dyn, dynsz, 1, 0, 8, sizeof (RElf64Dyn));
  wr_shdr64 (buf + off_sht + 3 * sizeof (RElf64SHdr), be,
      n_shstrtab, R_ELF_STYPE_STRTAB, 0, 0, off_shstr, sizeof (shstr),
      0, 0, 1, 0);

  return cur;
}

/* Build a loadable ELF64 (ET_DYN) where vaddr == file offset: one PT_LOAD
 * covering the file plus a 16-byte zero-initialized bss tail, and a .dynamic
 * describing .dynsym / .dynstr / .rela.dyn / .rela.plt / .rel.dyn.  The six
 * .data slots exercise RELATIVE, absolute (X86_64_64), GLOB_DAT, JMP_SLOT
 * (via DT_JMPREL), an undefined-symbol reloc (left zero), and a REL-form
 * RELATIVE.  e_entry points into .data.  @p slot_off returns .data's file
 * offset (== vaddr); returns the file (not image) size. */
static rsize
build_min_load_elf64 (ruint8 * buf, ruint8 data, rsize * slot_off)
{
  const rboolean be = (data == R_ELF_DATA2MSB);
  static const rchar dynstr[] = "\0datasym\0undefsym";
  static const rchar shstr[] =
      "\0.data\0.dynsym\0.dynstr\0.rela.dyn\0.rela.plt\0.rel.dyn\0.dynamic\0.shstrtab";
  const ruint32 n_data = 1, n_dynsym = 7, n_dynstr = 15, n_reladyn = 23,
      n_relaplt = 33, n_reldyn = 43, n_dynamic = 52, n_shstrtab = 61;
  rsize off_ph, off_data, off_dynsym, off_dynstr, off_rela, off_relplt, off_rel,
      off_dyn, off_shstr, off_sht, cur;
  ruint8 * p;

  cur = sizeof (RElf64EHdr);
  off_ph = cur;     cur += 2 * sizeof (RElf64PHdr);
  off_data = cur;   cur += 6 * 8;                    /* six 8-byte slots */
  off_dynsym = cur; cur += 3 * sizeof (RElf64Sym);
  off_dynstr = cur; cur += sizeof (dynstr);
  cur = (cur + 7) & ~(rsize)7;
  off_rela = cur;   cur += 4 * sizeof (RElf64Rela);
  off_relplt = cur; cur += 1 * sizeof (RElf64Rela);
  off_rel = cur;    cur += 1 * sizeof (RElf64Rel);
  off_dyn = cur;    cur += 14 * sizeof (RElf64Dyn);
  off_shstr = cur;  cur += sizeof (shstr);
  cur = (cur + 7) & ~(rsize)7;
  off_sht = cur;    cur += 9 * sizeof (RElf64SHdr);

  r_memset (buf, 0, cur);
  *slot_off = off_data;

  buf[R_ELF_IDX_MAG0] = R_ELF_MAG0; buf[R_ELF_IDX_MAG1] = R_ELF_MAG1;
  buf[R_ELF_IDX_MAG2] = R_ELF_MAG2; buf[R_ELF_IDX_MAG3] = R_ELF_MAG3;
  buf[R_ELF_IDX_CLASS] = R_ELF_CLASS64;
  buf[R_ELF_IDX_DATA] = data;
  buf[R_ELF_IDX_VERSION] = R_ELF_VER_CURRENT;
  w16 (buf + 16, be, R_ELF_ETYPE_DYN);
  w16 (buf + 18, be, R_ELF_MACHINE_X86_64);
  w32 (buf + 20, be, R_ELF_VER_CURRENT);
  w64 (buf + 24, be, off_data);             /* e_entry -> .data */
  w64 (buf + 32, be, off_ph);
  w64 (buf + 40, be, off_sht);
  w16 (buf + 52, be, sizeof (RElf64EHdr));
  w16 (buf + 54, be, sizeof (RElf64PHdr));
  w16 (buf + 56, be, 2);
  w16 (buf + 58, be, sizeof (RElf64SHdr));
  w16 (buf + 60, be, 9);
  w16 (buf + 62, be, 8);

  /* PT_LOAD: whole file at vaddr 0 + 16-byte bss tail (memsz > filesz). */
  p = buf + off_ph;
  w32 (p +  0, be, R_ELF_PTYPE_LOAD);
  w32 (p +  4, be, R_ELF_PFLAGS_R | R_ELF_PFLAGS_W);
  w64 (p +  8, be, 0);
  w64 (p + 16, be, 0);
  w64 (p + 24, be, 0);
  w64 (p + 32, be, cur);                    /* filesz */
  w64 (p + 40, be, cur + 16);               /* memsz (bss tail) */
  w64 (p + 48, be, 0x1000);
  p = buf + off_ph + sizeof (RElf64PHdr);
  w32 (p +  0, be, R_ELF_PTYPE_DYNAMIC);
  w32 (p +  4, be, R_ELF_PFLAGS_R | R_ELF_PFLAGS_W);
  w64 (p +  8, be, off_dyn);
  w64 (p + 16, be, off_dyn);
  w64 (p + 24, be, off_dyn);
  w64 (p + 32, be, 14 * sizeof (RElf64Dyn));
  w64 (p + 40, be, 14 * sizeof (RElf64Dyn));
  w64 (p + 48, be, 8);

  /* .dynsym: [1] datasym (defined in .data), [2] undefsym (undefined) */
  p = buf + off_dynsym + sizeof (RElf64Sym);
  w32 (p +  0, be, n_data);                 /* reuse offset 1 == "datasym" */
  p[4] = R_ELF_SYMINFO_CREATE (R_ELF_SYMBIND_GLOBAL, R_ELF_SYMTYPE_OBJECT);
  w16 (p +  6, be, 1);                      /* shndx -> .data */
  w64 (p +  8, be, off_data);
  w64 (p + 16, be, 8);
  p = buf + off_dynsym + 2 * sizeof (RElf64Sym);
  w32 (p +  0, be, 9);                      /* "undefsym" */
  p[4] = R_ELF_SYMINFO_CREATE (R_ELF_SYMBIND_GLOBAL, R_ELF_SYMTYPE_NOTYPE);
  w16 (p +  6, be, R_ELF_SHN_UNDEF);

  r_memcpy (buf + off_dynstr, dynstr, sizeof (dynstr));
  r_memcpy (buf + off_shstr, shstr, sizeof (shstr));

  /* .rela.dyn: RELATIVE, absolute, GLOB_DAT (vs datasym), undef (vs undefsym) */
  p = buf + off_rela;
  w64 (p +  0, be, off_data + 0 * 8); w64 (p +  8, be, R_ELF_RELTYPE_X86_64_RELATIVE); w64 (p + 16, be, 0x1000);
  w64 (p + 24, be, off_data + 1 * 8); w64 (p + 32, be, ((ruint64) 1 << 32) | R_ELF_RELTYPE_X86_64_64); w64 (p + 40, be, 0x2);
  w64 (p + 48, be, off_data + 2 * 8); w64 (p + 56, be, ((ruint64) 1 << 32) | R_ELF_RELTYPE_X86_64_GLOB_DAT); w64 (p + 64, be, 0);
  w64 (p + 72, be, off_data + 4 * 8); w64 (p + 80, be, ((ruint64) 2 << 32) | R_ELF_RELTYPE_X86_64_64); w64 (p + 88, be, 0);

  /* .rela.plt: JMP_SLOT (vs datasym) */
  p = buf + off_relplt;
  w64 (p +  0, be, off_data + 3 * 8); w64 (p +  8, be, ((ruint64) 1 << 32) | R_ELF_RELTYPE_X86_64_JUMP_SLOT); w64 (p + 16, be, 0);

  /* .rel.dyn: REL-form RELATIVE on slot 5 */
  p = buf + off_rel;
  w64 (p +  0, be, off_data + 5 * 8); w64 (p +  8, be, R_ELF_RELTYPE_X86_64_RELATIVE);

  /* .dynamic */
  p = buf + off_dyn;
  w64 (p +   0, be, R_ELF_DTYPE_SYMTAB);  w64 (p +   8, be, off_dynsym);
  w64 (p +  16, be, R_ELF_DTYPE_SYMENT);  w64 (p +  24, be, sizeof (RElf64Sym));
  w64 (p +  32, be, R_ELF_DTYPE_STRTAB);  w64 (p +  40, be, off_dynstr);
  w64 (p +  48, be, R_ELF_DTYPE_STRSZ);   w64 (p +  56, be, sizeof (dynstr));
  w64 (p +  64, be, R_ELF_DTYPE_RELA);    w64 (p +  72, be, off_rela);
  w64 (p +  80, be, R_ELF_DTYPE_RELASZ);  w64 (p +  88, be, 4 * sizeof (RElf64Rela));
  w64 (p +  96, be, R_ELF_DTYPE_RELAENT); w64 (p + 104, be, sizeof (RElf64Rela));
  w64 (p + 112, be, R_ELF_DTYPE_REL);     w64 (p + 120, be, off_rel);
  w64 (p + 128, be, R_ELF_DTYPE_RELSZ);   w64 (p + 136, be, sizeof (RElf64Rel));
  w64 (p + 144, be, R_ELF_DTYPE_RELENT);  w64 (p + 152, be, sizeof (RElf64Rel));
  w64 (p + 160, be, R_ELF_DTYPE_JMPREL);  w64 (p + 168, be, off_relplt);
  w64 (p + 176, be, R_ELF_DTYPE_PLTRELSZ);w64 (p + 184, be, sizeof (RElf64Rela));
  w64 (p + 192, be, R_ELF_DTYPE_PLTREL);  w64 (p + 200, be, R_ELF_DTYPE_RELA);
  w64 (p + 208, be, R_ELF_DTYPE_NULL);    w64 (p + 216, be, 0);

  /* section header table */
  wr_shdr64 (buf + off_sht + 0 * sizeof (RElf64SHdr), be,
      0, R_ELF_STYPE_NULL, 0, 0, 0, 0, 0, 0, 0, 0);
  wr_shdr64 (buf + off_sht + 1 * sizeof (RElf64SHdr), be,
      n_data, R_ELF_STYPE_PROGBITS, R_ELF_SFLAGS_ALLOC | R_ELF_SFLAGS_WRITE,
      off_data, off_data, 6 * 8, 0, 0, 8, 0);
  wr_shdr64 (buf + off_sht + 2 * sizeof (RElf64SHdr), be,
      n_dynsym, R_ELF_STYPE_DYNSYM, R_ELF_SFLAGS_ALLOC, off_dynsym, off_dynsym,
      3 * sizeof (RElf64Sym), 3, 1, 8, sizeof (RElf64Sym));
  wr_shdr64 (buf + off_sht + 3 * sizeof (RElf64SHdr), be,
      n_dynstr, R_ELF_STYPE_STRTAB, R_ELF_SFLAGS_ALLOC, off_dynstr, off_dynstr,
      sizeof (dynstr), 0, 0, 1, 0);
  wr_shdr64 (buf + off_sht + 4 * sizeof (RElf64SHdr), be,
      n_reladyn, R_ELF_STYPE_RELA, R_ELF_SFLAGS_ALLOC, off_rela, off_rela,
      4 * sizeof (RElf64Rela), 2, 0, 8, sizeof (RElf64Rela));
  wr_shdr64 (buf + off_sht + 5 * sizeof (RElf64SHdr), be,
      n_relaplt, R_ELF_STYPE_RELA, R_ELF_SFLAGS_ALLOC, off_relplt, off_relplt,
      sizeof (RElf64Rela), 2, 1, 8, sizeof (RElf64Rela));
  wr_shdr64 (buf + off_sht + 6 * sizeof (RElf64SHdr), be,
      n_reldyn, R_ELF_STYPE_REL, R_ELF_SFLAGS_ALLOC, off_rel, off_rel,
      sizeof (RElf64Rel), 2, 0, 8, sizeof (RElf64Rel));
  wr_shdr64 (buf + off_sht + 7 * sizeof (RElf64SHdr), be,
      n_dynamic, R_ELF_STYPE_DYNAMIC, R_ELF_SFLAGS_WRITE | R_ELF_SFLAGS_ALLOC,
      off_dyn, off_dyn, 14 * sizeof (RElf64Dyn), 3, 0, 8, sizeof (RElf64Dyn));
  wr_shdr64 (buf + off_sht + 8 * sizeof (RElf64SHdr), be,
      n_shstrtab, R_ELF_STYPE_STRTAB, 0, 0, off_shstr, sizeof (shstr),
      0, 0, 1, 0);

  return cur;
}

static void
wr_shdr32 (ruint8 * p, rboolean be, rsize name, rsize type, rsize flags,
    rsize addr, rsize offset, rsize size, rsize link, rsize info,
    rsize addralign, rsize entsize)
{
  w32 (p +  0, be, name);  w32 (p +  4, be, type);   w32 (p +  8, be, flags);
  w32 (p + 12, be, addr);  w32 (p + 16, be, offset); w32 (p + 20, be, size);
  w32 (p + 24, be, link);  w32 (p + 28, be, info);   w32 (p + 32, be, addralign);
  w32 (p + 36, be, entsize);
}

/* Build a minimal ELF32 (i386) with .text / .symtab / .rela.text / .rel.text /
 * .note.test / .dynamic / .strtab / .shstrtab, in the byte order named by
 * @p data.  Gives positive coverage of the 32-bit swap and accessor paths. */
static rsize
build_min_elf32 (ruint8 * buf, ruint8 data)
{
  const rboolean be = (data == R_ELF_DATA2MSB);
  static const rchar shstr[] =
      "\0.text\0.symtab\0.rela.text\0.rel.text\0.note.test\0.dynamic\0.strtab\0.shstrtab";
  static const rchar symstr[] = "\0rfunc";
  static const rchar note_name[] = "GNU";
  static const ruint8 note_desc[] = { 0xca, 0xfe, 0xba, 0xbe };
  const ruint32 n_text = 1, n_symtab = 7, n_rela = 15, n_rel = 26, n_note = 36,
      n_dynamic = 47, n_strtab = 56, n_shstrtab = 64;
  const rsize note_sz =
      sizeof (RElf32NHdr) + sizeof (note_name) + sizeof (note_desc);
  rsize off_ph, off_text, off_shstr, off_symstr, off_symtab, off_rela, off_rel,
      off_note, off_dyn, off_sht, cur;
  ruint8 * p;

  cur = sizeof (RElf32EHdr);
  off_ph = cur;     cur += sizeof (RElf32PHdr);
  off_text = cur;   cur += 16;
  off_shstr = cur;  cur += sizeof (shstr);
  off_symstr = cur; cur += sizeof (symstr);
  cur = (cur + 3) & ~(rsize)3;
  off_symtab = cur; cur += 2 * sizeof (RElf32Sym);
  off_rela = cur;   cur += sizeof (RElf32Rela);
  off_rel = cur;    cur += sizeof (RElf32Rel);
  off_note = cur;   cur += note_sz;
  off_dyn = cur;    cur += 2 * sizeof (RElf32Dyn);
  cur = (cur + 3) & ~(rsize)3;
  off_sht = cur;    cur += 9 * sizeof (RElf32SHdr);

  r_memset (buf, 0, cur);

  buf[R_ELF_IDX_MAG0] = R_ELF_MAG0; buf[R_ELF_IDX_MAG1] = R_ELF_MAG1;
  buf[R_ELF_IDX_MAG2] = R_ELF_MAG2; buf[R_ELF_IDX_MAG3] = R_ELF_MAG3;
  buf[R_ELF_IDX_CLASS] = R_ELF_CLASS32;
  buf[R_ELF_IDX_DATA] = data;
  buf[R_ELF_IDX_VERSION] = R_ELF_VER_CURRENT;
  w16 (buf + 16, be, R_ELF_ETYPE_REL);
  w16 (buf + 18, be, R_ELF_MACHINE_386);
  w32 (buf + 20, be, R_ELF_VER_CURRENT);
  w32 (buf + 24, be, 0);                    /* entry */
  w32 (buf + 28, be, off_ph);               /* phoff */
  w32 (buf + 32, be, off_sht);              /* shoff */
  w32 (buf + 36, be, 0);                    /* flags */
  w16 (buf + 40, be, sizeof (RElf32EHdr));
  w16 (buf + 42, be, sizeof (RElf32PHdr));
  w16 (buf + 44, be, 1);                    /* phnum */
  w16 (buf + 46, be, sizeof (RElf32SHdr));
  w16 (buf + 48, be, 9);                    /* shnum */
  w16 (buf + 50, be, 8);                    /* shstrndx */

  p = buf + off_ph;
  w32 (p +  0, be, R_ELF_PTYPE_LOAD);
  w32 (p +  4, be, 0);                      /* offset */
  w32 (p +  8, be, 0x8048000);              /* vaddr */
  w32 (p + 12, be, 0x8048000);              /* paddr */
  w32 (p + 16, be, cur);                    /* filesz */
  w32 (p + 20, be, cur);                    /* memsz */
  w32 (p + 24, be, R_ELF_PFLAGS_R | R_ELF_PFLAGS_X);
  w32 (p + 28, be, 0x1000);

  r_memset (buf + off_text, 0x90, 16);
  r_memcpy (buf + off_shstr, shstr, sizeof (shstr));
  r_memcpy (buf + off_symstr, symstr, sizeof (symstr));

  /* .symtab[1] = GLOBAL FUNC "rfunc" in .text */
  p = buf + off_symtab + sizeof (RElf32Sym);
  w32 (p +  0, be, 1);                      /* name */
  w32 (p +  4, be, 0x100);                  /* value */
  w32 (p +  8, be, 0x20);                   /* size */
  p[12] = R_ELF_SYMINFO_CREATE (R_ELF_SYMBIND_GLOBAL, R_ELF_SYMTYPE_FUNC);
  p[13] = R_ELF_SYMOTHER_DEFAULT;
  w16 (p + 14, be, 1);                      /* shndx -> .text */

  p = buf + off_rela;
  w32 (p + 0, be, 0x4);
  w32 (p + 4, be, ((ruint32) 1 << 8) | R_ELF_RELTYPE_386_32);
  w32 (p + 8, be, 0x9);                     /* addend */

  p = buf + off_rel;
  w32 (p + 0, be, 0x8);
  w32 (p + 4, be, ((ruint32) 1 << 8) | R_ELF_RELTYPE_386_PC32);

  p = buf + off_note;
  w32 (p + 0, be, sizeof (note_name));
  w32 (p + 4, be, sizeof (note_desc));
  w32 (p + 8, be, 1);
  r_memcpy (p + 12, note_name, sizeof (note_name));
  r_memcpy (p + 16, note_desc, sizeof (note_desc));

  /* .dynamic: DT_SONAME -> "rfunc" in .strtab, DT_NULL */
  p = buf + off_dyn;
  w32 (p + 0, be, R_ELF_DTYPE_SONAME); w32 (p + 4, be, 1);
  w32 (p + 8, be, R_ELF_DTYPE_NULL);   w32 (p + 12, be, 0);

  wr_shdr32 (buf + off_sht + 0 * sizeof (RElf32SHdr), be,
      0, R_ELF_STYPE_NULL, 0, 0, 0, 0, 0, 0, 0, 0);
  wr_shdr32 (buf + off_sht + 1 * sizeof (RElf32SHdr), be,
      n_text, R_ELF_STYPE_PROGBITS, R_ELF_SFLAGS_ALLOC | R_ELF_SFLAGS_EXECINSTR,
      0, off_text, 16, 0, 0, 1, 0);
  wr_shdr32 (buf + off_sht + 2 * sizeof (RElf32SHdr), be,
      n_symtab, R_ELF_STYPE_SYMTAB, 0, 0, off_symtab, 2 * sizeof (RElf32Sym),
      7, 1, 4, sizeof (RElf32Sym));
  wr_shdr32 (buf + off_sht + 3 * sizeof (RElf32SHdr), be,
      n_rela, R_ELF_STYPE_RELA, R_ELF_SFLAGS_INFO_LINK, 0, off_rela,
      sizeof (RElf32Rela), 2, 1, 4, sizeof (RElf32Rela));
  wr_shdr32 (buf + off_sht + 4 * sizeof (RElf32SHdr), be,
      n_rel, R_ELF_STYPE_REL, R_ELF_SFLAGS_INFO_LINK, 0, off_rel,
      sizeof (RElf32Rel), 2, 1, 4, sizeof (RElf32Rel));
  wr_shdr32 (buf + off_sht + 5 * sizeof (RElf32SHdr), be,
      n_note, R_ELF_STYPE_NOTE, 0, 0, off_note, note_sz, 0, 0, 4, 0);
  wr_shdr32 (buf + off_sht + 6 * sizeof (RElf32SHdr), be,
      n_dynamic, R_ELF_STYPE_DYNAMIC, R_ELF_SFLAGS_ALLOC, 0, off_dyn,
      2 * sizeof (RElf32Dyn), 7, 0, 4, sizeof (RElf32Dyn));
  wr_shdr32 (buf + off_sht + 7 * sizeof (RElf32SHdr), be,
      n_strtab, R_ELF_STYPE_STRTAB, 0, 0, off_symstr, sizeof (symstr),
      0, 0, 1, 0);
  wr_shdr32 (buf + off_sht + 8 * sizeof (RElf32SHdr), be,
      n_shstrtab, R_ELF_STYPE_STRTAB, 0, 0, off_shstr, sizeof (shstr),
      0, 0, 1, 0);

  return cur;
}

/* Assert the parser produced the known field values, regardless of the
 * source byte order. */
static void
verify_min_elf64 (RElfParser * parser)
{
  RElf64EHdr * eh;
  RElf64PHdr * ph;
  RElf64SHdr * sh, * symtbl = NULL;
  RElf64Sym * sym;
  RElf64Rela * rela;

  r_assert_cmpuint (r_elf_parser_get_class (parser), ==, R_ELF_CLASS64);

  r_assert_cmpptr ((eh = r_elf_parser_get_ehdr64 (parser)), !=, NULL);
  r_assert_cmpuint (eh->type, ==, R_ELF_ETYPE_REL);
  r_assert_cmpuint (eh->machine, ==, R_ELF_MACHINE_X86_64);
  r_assert_cmpuint (eh->phnum, ==, 2);
  r_assert_cmpuint (eh->shnum, ==, 8);
  r_assert_cmpuint (eh->shstrndx, ==, 7);

  r_assert_cmpptr ((ph = r_elf_parser_get_phdr64 (parser, 0)), !=, NULL);
  r_assert_cmpuint (ph->type, ==, R_ELF_PTYPE_LOAD);
  r_assert_cmpuint (ph->vaddr, ==, 0x400000);
  r_assert_cmpuint (ph->align, ==, 0x1000);
  r_assert_cmpptr (r_elf_parser_find_phdr64_by_type (parser, R_ELF_PTYPE_LOAD),
      ==, ph);
  r_assert_cmpptr (r_elf_parser_find_phdr64_by_type (parser, R_ELF_PTYPE_DYNAMIC),
      ==, NULL);
  r_assert_cmpptr (r_elf_parser_find_phdr32_by_type (parser, R_ELF_PTYPE_LOAD),
      ==, NULL);
  {
    rsize psz = 0;
    /* p_offset == 0, so the segment data starts at the ELF header. */
    r_assert_cmpptr (r_elf_parser_phdr64_get_data (parser, ph, &psz), ==,
        r_elf_parser_get_elf_header (parser));
    r_assert_cmpuint (psz, ==, ph->filesz);
  }

  r_assert_cmpptr ((sh = r_elf_parser_find_shdr64 (parser, ".text", -1)), !=, NULL);
  r_assert_cmpuint (sh->type, ==, R_ELF_STYPE_PROGBITS);
  r_assert_cmpuint (sh->size, ==, 16);

  r_assert_cmpptr ((sh = r_elf_parser_find_shdr64_by_type (parser,
        R_ELF_STYPE_SYMTAB)), !=, NULL);
  r_assert_cmpuint (r_elf_parser_symtbl64_sym_count (parser, sh), ==, 2);
  r_assert_cmpptr ((sym = r_elf_parser_symtbl64_get_sym (parser, sh, 1)), !=, NULL);
  r_assert_cmpstr (r_elf_parser_symtbl64_sym64_get_name (parser, sh, sym),
      ==, "rfunc");
  r_assert_cmpuint (sym->value, ==, 0x100);
  r_assert_cmpuint (sym->size, ==, 0x20);
  r_assert_cmpuint (R_ELF_SYMINFO_BIND (sym->info), ==, R_ELF_SYMBIND_GLOBAL);
  r_assert_cmpuint (R_ELF_SYMINFO_TYPE (sym->info), ==, R_ELF_SYMTYPE_FUNC);
  r_assert_cmpuint (sym->shndx, ==, 1);

  r_assert_cmpptr ((sh = r_elf_parser_find_shdr64_by_type (parser,
        R_ELF_STYPE_RELA)), !=, NULL);
  r_assert_cmpuint (r_elf_parser_relatbl64_rela_count (parser, sh), ==, 1);
  r_assert_cmpptr ((rela = r_elf_parser_relatbl64_get_rela (parser, sh, 0)), !=, NULL);
  r_assert_cmpuint (rela->offset, ==, 0x4);
  r_assert_cmpuint (R_ELF64_RELINFO_SYM (rela->info), ==, 1);
  r_assert_cmpuint (R_ELF64_RELINFO_TYPE (rela->info), ==, R_ELF_RELTYPE_X86_64_64);
  r_assert_cmpint (rela->addend, ==, -8);
  r_assert_cmpptr ((sym = r_elf_parser_rela64_get_sym (parser, sh, rela, &symtbl)),
      !=, NULL);
  r_assert_cmpstr (r_elf_parser_symtbl64_sym64_get_name (parser, symtbl, sym),
      ==, "rfunc");

  {
    RElf64Rel * rel;
    RElf64SHdr * relsymtbl = NULL;

    r_assert_cmpptr ((sh = r_elf_parser_find_shdr64_by_type (parser,
          R_ELF_STYPE_REL)), !=, NULL);
    r_assert_cmpuint (r_elf_parser_reltbl64_rel_count (parser, sh), ==, 1);
    r_assert_cmpptr ((rel = r_elf_parser_reltbl64_get_rel (parser, sh, 0)), !=, NULL);
    r_assert_cmpuint (rel->offset, ==, 0x8);
    r_assert_cmpuint (R_ELF64_RELINFO_SYM (rel->info), ==, 1);
    r_assert_cmpuint (R_ELF64_RELINFO_TYPE (rel->info), ==, R_ELF_RELTYPE_X86_64_PC32);
    r_assert_cmpptr ((sym = r_elf_parser_rel64_get_sym (parser, sh, rel, &relsymtbl)),
        !=, NULL);
    r_assert_cmpstr (r_elf_parser_symtbl64_sym64_get_name (parser, relsymtbl, sym),
        ==, "rfunc");
  }

  {
    RElf64NHdr * nhdr;
    ruint8 * desc;
    rsize dsize = 0;

    r_assert_cmpptr ((sh = r_elf_parser_find_shdr64_by_type (parser,
          R_ELF_STYPE_NOTE)), !=, NULL);
    r_assert_cmpuint (r_elf_parser_notetbl64_note_count (parser, sh), ==, 1);
    r_assert_cmpptr (r_elf_parser_notetbl64_get_note (parser, sh, 1), ==, NULL);
    r_assert_cmpptr ((nhdr = r_elf_parser_notetbl64_get_note (parser, sh, 0)),
        !=, NULL);
    r_assert_cmpuint (nhdr->namesz, ==, 4);
    r_assert_cmpuint (nhdr->descsz, ==, 4);
    r_assert_cmpuint (nhdr->type, ==, 1);
    r_assert_cmpstr (r_elf_nhdr64_get_name (nhdr), ==, "GNU");
    r_assert_cmpptr ((desc = r_elf_nhdr64_get_desc (nhdr, &dsize)),
        !=, NULL);
    r_assert_cmpuint (dsize, ==, 4);
    r_assert_cmpuint (desc[0], ==, 0xde);
    r_assert_cmpuint (desc[3], ==, 0xef);
  }

  /* The PT_NOTE segment aliases the .note.test section bytes; same note. */
  {
    RElf64PHdr * ph;
    RElf64NHdr * nhdr;

    r_assert_cmpptr ((ph = r_elf_parser_find_phdr64_by_type (parser,
          R_ELF_PTYPE_NOTE)), !=, NULL);
    r_assert_cmpuint (r_elf_parser_phdr64_note_count (parser, ph), ==, 1);
    r_assert_cmpptr ((nhdr = r_elf_parser_phdr64_get_note (parser, ph, 0)),
        !=, NULL);
    r_assert_cmpuint (nhdr->type, ==, 1);
    r_assert_cmpstr (r_elf_nhdr64_get_name (nhdr), ==, "GNU");
  }
}

RTEST (relf, endianness, RTEST_FAST)
{
  ruint8 le[1024], be[1024], be_copy[1024];
  RElfParser * parser;
  rsize sz_le, sz_be;

  sz_le = build_min_elf64 (le, R_ELF_DATA2LSB);
  sz_be = build_min_elf64 (be, R_ELF_DATA2MSB);
  r_assert_cmpuint (sz_le, ==, sz_be);
  r_memcpy (be_copy, be, sz_be);

  /* calc_size is endianness-aware and agrees across byte orders. */
  r_assert_cmpuint (r_elf_calc_size (le), ==, sz_le);
  r_assert_cmpuint (r_elf_calc_size (be), ==, sz_be);

  /* Native little-endian image: parsed in place, identical field values. */
  r_assert_cmpptr ((parser = r_elf_parser_new_from_mem (le, sz_le)), !=, NULL);
  r_assert_cmpuint (r_elf_parser_get_data (parser), ==, R_ELF_DATA2LSB);
  verify_min_elf64 (parser);
  r_elf_parser_unref (parser);

  /* Non-native big-endian image: normalized on a private copy, same values. */
  r_assert_cmpptr ((parser = r_elf_parser_new_from_mem (be, sz_be)), !=, NULL);
  r_assert_cmpuint (r_elf_parser_get_data (parser), ==, R_ELF_DATA2MSB);
  verify_min_elf64 (parser);
  r_elf_parser_unref (parser);

  /* The caller's big-endian buffer must be left untouched (we copy). */
  r_assert_cmpint (r_memcmp (be, be_copy, sz_be), ==, 0);
}
RTEST_END;

RTEST (relf, rel, RTEST_FAST)
{
  ruint8 buf[1024];
  RElfParser * parser;
  RElf64SHdr * sh;
  RElf64Rel * rel;
  rsize sz;

  sz = build_min_elf64 (buf, R_ELF_DATA2LSB);
  r_assert_cmpptr ((parser = r_elf_parser_new_from_mem (buf, sz)), !=, NULL);

  /* 32-bit accessors return nothing on a 64-bit ELF. */
  r_assert_cmpptr (r_elf_parser_find_shdr32_by_type (parser, R_ELF_STYPE_REL),
      ==, NULL);

  r_assert_cmpptr ((sh = r_elf_parser_find_shdr64_by_type (parser,
        R_ELF_STYPE_REL)), !=, NULL);
  r_assert_cmpstr (r_elf_parser_shdr64_get_name (parser, sh), ==, ".rel.text");
  r_assert_cmpuint (sh->entsize, ==, sizeof (RElf64Rel));

  r_assert_cmpuint (r_elf_parser_reltbl64_rel_count (parser, sh), ==, 1);
  /* Out-of-range index must not return an entry. */
  r_assert_cmpptr (r_elf_parser_reltbl64_get_rel (parser, sh, 1), ==, NULL);
  r_assert_cmpptr ((rel = r_elf_parser_reltbl64_get_rel (parser, sh, 0)), !=, NULL);

  r_assert_cmpuint (rel->offset, ==, 0x8);
  r_assert_cmpuint (R_ELF64_RELINFO_SYM (rel->info), ==, 1);
  r_assert_cmpuint (R_ELF64_RELINFO_TYPE (rel->info), ==, R_ELF_RELTYPE_X86_64_PC32);

  /* dst points at the patched location in the linked (.text) section. */
  r_assert_cmpptr (r_elf_parser_rel64_get_dst (parser, sh, rel), ==,
      (ruint8 *)r_elf_parser_shdr64_get_data_by_idx (parser, sh->info, NULL)
        + rel->offset);

  /* The relocation section relocating .text (section index 1): both
   * .rela.text and .rel.text target it; the first in section order wins. */
  {
    RElf64SHdr * rsh;
    r_assert_cmpptr ((rsh = r_elf_parser_find_reloc_shdr64 (parser, 1)), !=, NULL);
    r_assert_cmpuint (rsh->info, ==, 1);
    r_assert_cmpstr (r_elf_parser_shdr64_get_name (parser, rsh), ==, ".rela.text");

    /* A section nothing relocates, the UNDEF index, and a wrong-class lookup
     * all return NULL. */
    r_assert_cmpptr (r_elf_parser_find_reloc_shdr64 (parser, 2), ==, NULL);
    r_assert_cmpptr (r_elf_parser_find_reloc_shdr64 (parser, 0), ==, NULL);
    r_assert_cmpptr (r_elf_parser_find_reloc_shdr32 (parser, 1), ==, NULL);
  }

  r_elf_parser_unref (parser);
}
RTEST_END;

/* A section can refer to another one with more bits than there can be sections. */
RTEST (relf, section_index_too_large, RTEST_FAST)
{
  ruint8 buf[1024];
  RElfParser * parser;
  RElf32SHdr * symtab32, * reltab32;
  RElf32Sym * sym32;
  RElf32Rel * rel32;
  RElf64SHdr * symtab64, * reltab64;
  RElf64Sym * sym64;
  RElf64Rel * rel64;

  r_assert_cmpptr ((parser = r_elf_parser_new_from_mem (buf, build_min_elf32 (buf, R_ELF_DATA2LSB))), !=, NULL);
  r_assert_cmpptr (r_elf_parser_get_shdr32 (parser, 1), !=, NULL);
  r_assert_cmpptr (r_elf_parser_get_shdr32 (parser, 0x10001), ==, NULL);
  r_assert_cmpptr ((symtab32 = r_elf_parser_find_shdr32_by_type (parser, R_ELF_STYPE_SYMTAB)), !=, NULL);
  r_assert_cmpptr ((sym32 = r_elf_parser_symtbl32_get_sym (parser, symtab32, 1)), !=, NULL);
  r_assert_cmpptr ((reltab32 = r_elf_parser_find_shdr32_by_type (parser, R_ELF_STYPE_REL)), !=, NULL);
  r_assert_cmpptr ((rel32 = r_elf_parser_reltbl32_get_rel (parser, reltab32, 0)), !=, NULL);
  rel32->offset = 0;
  r_assert_cmpptr (r_elf_parser_symtbl32_sym32_get_name (parser, symtab32, sym32), !=, NULL);
  r_assert_cmpptr (r_elf_parser_rel32_get_sym (parser, reltab32, rel32, NULL), !=, NULL);
  r_assert_cmpptr (r_elf_parser_rel32_get_dst (parser, reltab32, rel32), !=, NULL);
  symtab32->link += 0x10000;
  reltab32->link += 0x10000;
  reltab32->info += 0x10000;
  r_assert_cmpptr (r_elf_parser_symtbl32_sym32_get_name (parser, symtab32, sym32), ==, NULL);
  r_assert_cmpptr (r_elf_parser_rel32_get_sym (parser, reltab32, rel32, NULL), ==, NULL);
  r_assert_cmpptr (r_elf_parser_rel32_get_dst (parser, reltab32, rel32), ==, NULL);
  r_elf_parser_unref (parser);

  r_assert_cmpptr ((parser = r_elf_parser_new_from_mem (buf, build_min_elf64 (buf, R_ELF_DATA2LSB))), !=, NULL);
  r_assert_cmpptr (r_elf_parser_get_shdr64 (parser, 1), !=, NULL);
  r_assert_cmpptr (r_elf_parser_get_shdr64 (parser, 0x10001), ==, NULL);
  r_assert_cmpptr ((symtab64 = r_elf_parser_find_shdr64_by_type (parser, R_ELF_STYPE_SYMTAB)), !=, NULL);
  r_assert_cmpptr ((sym64 = r_elf_parser_symtbl64_get_sym (parser, symtab64, 1)), !=, NULL);
  r_assert_cmpptr ((reltab64 = r_elf_parser_find_shdr64_by_type (parser, R_ELF_STYPE_REL)), !=, NULL);
  r_assert_cmpptr ((rel64 = r_elf_parser_reltbl64_get_rel (parser, reltab64, 0)), !=, NULL);
  rel64->offset = 0;
  r_assert_cmpptr (r_elf_parser_symtbl64_sym64_get_name (parser, symtab64, sym64), !=, NULL);
  r_assert_cmpptr (r_elf_parser_rel64_get_sym (parser, reltab64, rel64, NULL), !=, NULL);
  r_assert_cmpptr (r_elf_parser_rel64_get_dst (parser, reltab64, rel64), !=, NULL);
  symtab64->link += 0x10000;
  reltab64->link += 0x10000;
  reltab64->info += 0x10000;
  r_assert_cmpptr (r_elf_parser_symtbl64_sym64_get_name (parser, symtab64, sym64), ==, NULL);
  r_assert_cmpptr (r_elf_parser_rel64_get_sym (parser, reltab64, rel64, NULL), ==, NULL);
  r_assert_cmpptr (r_elf_parser_rel64_get_dst (parser, reltab64, rel64), ==, NULL);
  r_elf_parser_unref (parser);
}
RTEST_END;

RTEST (relf, note, RTEST_FAST)
{
  ruint8 buf[1024];
  RElfParser * parser;
  RElf64SHdr * sh, * text;
  RElf64NHdr * nhdr;
  rsize sz, dsize = 0;

  sz = build_min_elf64 (buf, R_ELF_DATA2LSB);
  r_assert_cmpptr ((parser = r_elf_parser_new_from_mem (buf, sz)), !=, NULL);

  r_assert_cmpptr ((sh = r_elf_parser_find_shdr64_by_type (parser,
        R_ELF_STYPE_NOTE)), !=, NULL);
  r_assert_cmpstr (r_elf_parser_shdr64_get_name (parser, sh), ==, ".note.test");
  r_assert_cmpuint (r_elf_parser_notetbl64_note_count (parser, sh), ==, 1);
  r_assert_cmpptr ((nhdr = r_elf_parser_notetbl64_get_note (parser, sh, 0)),
      !=, NULL);
  r_assert_cmpstr (r_elf_nhdr64_get_name (nhdr), ==, "GNU");
  r_assert_cmpptr (r_elf_nhdr64_get_desc (nhdr, &dsize), !=, NULL);
  r_assert_cmpuint (dsize, ==, 4);

  /* 32-bit accessors on a 64-bit ELF yield nothing. */
  r_assert_cmpuint (r_elf_parser_notetbl32_note_count (parser,
        (RElf32SHdr *) sh), ==, 0);
  r_assert_cmpptr (r_elf_parser_notetbl32_get_note (parser,
        (RElf32SHdr *) sh, 0), ==, NULL);

  /* A non-NOTE section reports zero notes and no entry. */
  r_assert_cmpptr ((text = r_elf_parser_find_shdr64 (parser, ".text", -1)),
      !=, NULL);
  r_assert_cmpuint (r_elf_parser_notetbl64_note_count (parser, text), ==, 0);
  r_assert_cmpptr (r_elf_parser_notetbl64_get_note (parser, text, 0), ==, NULL);

  /* NULL inputs are rejected. */
  r_assert_cmpptr (r_elf_nhdr64_get_name (NULL), ==, NULL);
  r_assert_cmpptr (r_elf_nhdr64_get_desc (NULL, &dsize), ==, NULL);
  r_assert_cmpuint (dsize, ==, 0);

  r_elf_parser_unref (parser);
}
RTEST_END;

RTEST (relf, note_segment, RTEST_FAST)
{
  ruint8 buf[256];
  int i;

  /* A section-less image exposes its notes only via the PT_NOTE segment; run
   * both byte orders so the segment-note normalization fallback is covered. */
  for (i = 0; i < 2; i++) {
    ruint8 enc = (i == 0) ? R_ELF_DATA2LSB : R_ELF_DATA2MSB;
    RElfParser * parser;
    RElf64PHdr * ph;
    RElf64NHdr * nhdr;
    ruint8 * desc;
    rsize dsize = 0;
    rsize sz = build_min_note_elf64 (buf, enc);

    r_assert_cmpptr ((parser = r_elf_parser_new_from_mem (buf, sz)), !=, NULL);
    r_assert_cmpuint (r_elf_parser_section_header_count (parser), ==, 0);
    r_assert_cmpptr ((ph = r_elf_parser_find_phdr64_by_type (parser,
          R_ELF_PTYPE_NOTE)), !=, NULL);
    r_assert_cmpuint (r_elf_parser_phdr64_note_count (parser, ph), ==, 1);
    r_assert_cmpptr ((nhdr = r_elf_parser_phdr64_get_note (parser, ph, 0)),
        !=, NULL);
    r_assert_cmpuint (nhdr->type, ==, R_ELF_NTYPE_PRSTATUS);
    r_assert_cmpstr (r_elf_nhdr64_get_name (nhdr), ==, "CORE");
    r_assert_cmpptr ((desc = r_elf_nhdr64_get_desc (nhdr, &dsize)), !=, NULL);
    r_assert_cmpuint (dsize, ==, 4);
    r_assert_cmpuint (desc[0], ==, 0x01);
    r_assert_cmpuint (desc[3], ==, 0x04);

    r_elf_parser_unref (parser);
  }
}
RTEST_END;

RTEST (relf, dynamic, RTEST_FAST)
{
  ruint8 buf[512];
  int i;

  /* Run both byte orders so DYNAMIC-entry normalization is covered. */
  for (i = 0; i < 2; i++) {
    ruint8 enc = (i == 0) ? R_ELF_DATA2LSB : R_ELF_DATA2MSB;
    RElfParser * parser;
    RElf64SHdr * dyn;
    RElf64Dyn * d;
    rsize sz = build_min_dyn_elf64 (buf, enc);

    r_assert_cmpptr ((parser = r_elf_parser_new_from_mem (buf, sz)), !=, NULL);

    r_assert_cmpptr ((dyn = r_elf_parser_find_shdr64_by_type (parser,
          R_ELF_STYPE_DYNAMIC)), !=, NULL);
    r_assert_cmpstr (r_elf_parser_shdr64_get_name (parser, dyn), ==, ".dynamic");
    r_assert_cmpuint (r_elf_parser_dyntbl64_dyn_count (parser, dyn), ==, 5);

    r_assert_cmpptr ((d = r_elf_parser_dyntbl64_get_dyn (parser, dyn, 0)),
        !=, NULL);
    r_assert_cmpint (d->tag, ==, R_ELF_DTYPE_NEEDED);
    /* Out-of-range index yields no entry. */
    r_assert_cmpptr (r_elf_parser_dyntbl64_get_dyn (parser, dyn, 5), ==, NULL);

    /* String-valued tags resolve through the linked .dynstr. */
    r_assert_cmpptr ((d = r_elf_parser_dyntbl64_find_dyn_by_tag (parser, dyn,
          R_ELF_DTYPE_SONAME)), !=, NULL);
    r_assert_cmpstr (r_elf_parser_dyn64_get_str (parser, dyn, d), ==, "mylib.so");
    r_assert_cmpptr ((d = r_elf_parser_dyntbl64_find_dyn_by_tag (parser, dyn,
          R_ELF_DTYPE_NEEDED)), !=, NULL);
    r_assert_cmpstr (r_elf_parser_dyn64_get_str (parser, dyn, d), ==, "libc.so.6");

    /* Integer-valued tag. */
    r_assert_cmpptr ((d = r_elf_parser_dyntbl64_find_dyn_by_tag (parser, dyn,
          R_ELF_DTYPE_STRSZ)), !=, NULL);
    r_assert_cmpuint (d->un.val, ==, 20);

    /* Absent tag and wrong-class lookups yield nothing. */
    r_assert_cmpptr (r_elf_parser_dyntbl64_find_dyn_by_tag (parser, dyn,
          R_ELF_DTYPE_RPATH), ==, NULL);
    r_assert_cmpuint (r_elf_parser_dyntbl32_dyn_count (parser,
          (RElf32SHdr *) dyn), ==, 0);

    /* PT_DYNAMIC segment is found too. */
    r_assert_cmpptr (r_elf_parser_find_phdr64_by_type (parser,
          R_ELF_PTYPE_DYNAMIC), !=, NULL);

    r_elf_parser_unref (parser);
  }
}
RTEST_END;

RTEST (relf, load, RTEST_FAST)
{
  ruint8 buf[2048];
  int i;

  /* Both byte orders: the image is copied from the normalized file view. */
  for (i = 0; i < 2; i++) {
    ruint8 enc = (i == 0) ? R_ELF_DATA2LSB : R_ELF_DATA2MSB;
    RElfParser * parser;
    RElf64SHdr * symtab;
    RElf64Sym * sym;
    RElfImage * img;
    ruint8 * base;
    ruint64 * slot, bias;
    rsize slot_off = 0, k;
    rsize sz = build_min_load_elf64 (buf, enc, &slot_off);

    r_assert_cmpptr ((parser = r_elf_parser_new_from_mem (buf, sz)), !=, NULL);
    r_assert_cmpptr ((img = r_elf_parser_load (parser)), !=, NULL);

    r_assert_cmpptr ((base = r_elf_image_get_mem (img)), !=, NULL);
    r_assert_cmpuint (r_elf_image_get_size (img), ==, sz + 16);
    bias = (ruint64)(ruintptr) base;        /* image is at vaddr-base 0 */
    slot = (ruint64 *)(base + slot_off);

    r_assert_cmpuint (slot[0], ==, bias + 0x1000);         /* RELATIVE */
    r_assert_cmpuint (slot[1], ==, bias + slot_off + 0x2); /* X86_64_64 */
    r_assert_cmpuint (slot[2], ==, bias + slot_off);       /* GLOB_DAT */
    r_assert_cmpuint (slot[3], ==, bias + slot_off);       /* JMP_SLOT (plt) */
    r_assert_cmpuint (slot[4], ==, 0);                     /* undef -> left 0 */
    r_assert_cmpuint (slot[5], ==, bias);                  /* REL RELATIVE */

    /* The bss tail (past the file image) is zeroed. */
    for (k = sz; k < sz + 16; k++)
      r_assert_cmpuint (base[k], ==, 0);

    r_assert_cmpptr (r_elf_image_get_entry (img), ==, base + slot_off);
    r_assert_cmpptr (r_elf_image_resolve (img, "datasym"), ==, base + slot_off);
    r_assert_cmpptr (r_elf_image_resolve (img, "undefsym"), ==, NULL);
    r_assert_cmpptr (r_elf_image_resolve (img, "nope"), ==, NULL);
    r_assert_cmpptr ((symtab = r_elf_parser_find_shdr64_by_type (parser, R_ELF_STYPE_DYNSYM)), !=, NULL);
    r_assert_cmpptr ((sym = r_elf_parser_symtbl64_find_sym_by_name (parser, symtab, "datasym", -1)), !=, NULL);
    sym->info = R_ELF_SYMINFO_CREATE (R_ELF_SYMBIND_GLOBAL, R_ELF_SYMTYPE_TLS);
    r_assert_cmpptr (r_elf_image_resolve (img, "datasym"), ==, NULL);
    sym->info = R_ELF_SYMINFO_CREATE (R_ELF_SYMBIND_GLOBAL, R_ELF_SYMTYPE_OBJECT);
    sym->shndx = R_ELF_SHN_ABS;
    r_assert_cmpptr (r_elf_image_resolve (img, "datasym"), ==, NULL);

    r_assert_cmpptr (r_elf_image_ref (img), ==, img);
    r_elf_image_unref (img);                /* drops the extra ref */
    r_elf_image_unref (img);
    r_elf_parser_unref (parser);
  }
}
RTEST_END;

RTEST (relf, load_out_of_memory, RTEST_FAST)
{
  ruint8 buf[2048];
  RElfParser * parser;
  RElfImage * img;
  rsize slot_off, sz = build_min_load_elf64 (buf, R_ELF_DATA2LSB, &slot_off);
  ruint n = 0, failed;

  r_test_oom_install ();
  r_assert_cmpptr ((parser = r_elf_parser_new_from_mem (buf, sz)), !=, NULL);
  do {
    r_test_oom_arm (n++);
    img = r_elf_parser_load (parser);
    failed = r_test_oom_disarm ();

    r_assert_cmpint (img == NULL, ==, failed > 0);
    if (img != NULL)
      r_elf_image_unref (img);
  } while (failed > 0);
  r_assert_cmpuint (n, ==, 3);
  r_elf_parser_unref (parser);
  r_test_oom_uninstall ();
}
RTEST_END;

typedef struct {
  ruint8 cls;
  rsize size, tblsize;            /* of the file, and of the entries of the table */
  rsize shoff;
  ruint32 type;                   /* what is in the section, which is the whole file */
  rsize entsize;
  rboolean ok;
} RTestElfTable;

static const RTestElfTable r_test_elf_tables[] = {
  { R_ELF_CLASS32, sizeof (RElf32EHdr) + sizeof (RElf32SHdr), sizeof (RElf32SHdr), sizeof (RElf32EHdr), 0, 0, TRUE },
  { R_ELF_CLASS64, sizeof (RElf64EHdr) + sizeof (RElf64SHdr), sizeof (RElf64SHdr), sizeof (RElf64EHdr), 0, 0, TRUE },
  /* No room for the header, or for an entry of the table. */
  { R_ELF_CLASS32, R_ELF_NIDENT, 0, 0, 0, 0, FALSE },
  { R_ELF_CLASS64, R_ELF_NIDENT, 0, 0, 0, 0, FALSE },
  { R_ELF_CLASS32, sizeof (RElf32EHdr), 0, sizeof (RElf32EHdr), 0, 0, FALSE },
  { R_ELF_CLASS64, sizeof (RElf64EHdr), 0, sizeof (RElf64EHdr), 0, 0, FALSE },
  /* The entries of the section are too small, so there are none to swap. */
  { R_ELF_CLASS32, sizeof (RElf32EHdr) + sizeof (RElf32SHdr), sizeof (RElf32SHdr), sizeof (RElf32EHdr), R_ELF_STYPE_SYMTAB, 1, TRUE },
  { R_ELF_CLASS64, sizeof (RElf64EHdr) + sizeof (RElf64SHdr), sizeof (RElf64SHdr), sizeof (RElf64EHdr), R_ELF_STYPE_SYMTAB, 1, TRUE },
  { R_ELF_CLASS64, sizeof (RElf64EHdr) + sizeof (RElf64SHdr), sizeof (RElf64SHdr), sizeof (RElf64EHdr), R_ELF_STYPE_REL, 1, TRUE },
  { R_ELF_CLASS64, sizeof (RElf64EHdr) + sizeof (RElf64SHdr), sizeof (RElf64SHdr), sizeof (RElf64EHdr), R_ELF_STYPE_RELA, 1, TRUE },
  { R_ELF_CLASS32, sizeof (RElf32EHdr) + sizeof (RElf32SHdr), sizeof (RElf32SHdr), sizeof (RElf32EHdr), R_ELF_STYPE_RELR, 1, TRUE },
  { R_ELF_CLASS64, sizeof (RElf64EHdr) + sizeof (RElf64SHdr), sizeof (RElf64SHdr), sizeof (RElf64EHdr), R_ELF_STYPE_RELR, 1, TRUE },
  { R_ELF_CLASS64, sizeof (RElf64EHdr) + sizeof (RElf64SHdr), sizeof (RElf64SHdr), sizeof (RElf64EHdr), R_ELF_STYPE_DYNAMIC, 1, TRUE },
};

/* Nothing outside of the file is touched, whichever byte order it has. */
RTEST_LOOP (relf, malformed_tables, RTEST_FAST, 0, R_N_ELEMENTS (r_test_elf_tables) * 2)
{
  const RTestElfTable * t = &r_test_elf_tables[__i / 2];
  const rboolean be = (__i % 2) != 0, is64 = t->cls == R_ELF_CLASS64;
  RElfParser * parser;
  ruint8 * buf, * sh;

  /* It has no bytes to spare. */
  r_assert_cmpptr ((buf = r_malloc0 (t->size)), !=, NULL);
  buf[R_ELF_IDX_MAG0] = R_ELF_MAG0; buf[R_ELF_IDX_MAG1] = R_ELF_MAG1;
  buf[R_ELF_IDX_MAG2] = R_ELF_MAG2; buf[R_ELF_IDX_MAG3] = R_ELF_MAG3;
  buf[R_ELF_IDX_CLASS] = t->cls;
  buf[R_ELF_IDX_DATA] = be ? R_ELF_DATA2MSB : R_ELF_DATA2LSB;
  if (t->shoff > 0) {
    if (is64) {
      w64 (buf + 40, be, t->shoff);
      w16 (buf + 58, be, t->tblsize);
      w16 (buf + 60, be, 1);
    } else {
      w32 (buf + 32, be, t->shoff);
      w16 (buf + 46, be, t->tblsize);
      w16 (buf + 48, be, 1);
    }
  }
  if (t->entsize > 0) {
    sh = buf + t->shoff;
    if (is64) {
      wr_shdr64 (sh, be, 0, t->type, 0, 0, t->shoff, sizeof (RElf64SHdr), 0, 0, 0, t->entsize);
    } else {
      w32 (sh + 4, be, t->type);
      w32 (sh + 16, be, t->shoff);
      w32 (sh + 20, be, sizeof (RElf32SHdr));
      w32 (sh + 36, be, t->entsize);
    }
  }

  parser = r_elf_parser_new_from_mem (buf, t->size);
  r_assert_cmpint (parser != NULL, ==, t->ok);
  if (parser != NULL)
    r_elf_parser_unref (parser);
  r_free (buf);
}
RTEST_END;

/* The header is in the section, so that swapping that changes the header again. */
RTEST_LOOP (relf, section_on_header, RTEST_FAST, 0, 2)
{
  const ruint8 data = __i == 0 ? R_ELF_DATA2LSB : R_ELF_DATA2MSB;
  ruint8 buf[1024], * sh;
  RElfParser * parser;
  RElf64EHdr * hdr;
  rsize i, sz = build_min_elf64 (buf, data);

  sh = buf + sz - 6 * sizeof (RElf64SHdr);    /* .symtab */
  if (data == R_ELF_DATA2MSB) {
    r_store_be64 (sh + 24, 0); r_store_be64 (sh + 32, 4 * sizeof (RElf64Sym));
  } else {
    r_store_le64 (sh + 24, 0); r_store_le64 (sh + 32, 4 * sizeof (RElf64Sym));
  }

  if ((parser = r_elf_parser_new_from_mem (buf, sz)) != NULL) {
    r_assert_cmpptr ((hdr = r_elf_parser_get_ehdr64 (parser)), !=, NULL);
    r_assert_cmpuint (hdr->shoff + hdr->shnum * sizeof (RElf64SHdr), <=, sz);
    for (i = 0; i < hdr->shnum; i++)
      r_assert_cmpptr (r_elf_parser_get_shdr64 (parser, (ruint16) i), !=, NULL);
    r_elf_parser_unref (parser);
  }
}
RTEST_END;

static void
r_test_elf_in_file (RElfParser * parser, rsize filesize, rconstpointer data, rsize size)
{
  const ruint8 * mem = r_elf_parser_get_elf_header (parser), * ptr = data;

  if (ptr != NULL) {
    r_assert_cmpptr (ptr, >=, mem);
    r_assert_cmpuint (size, <=, filesize);
    r_assert_cmpuint ((rsize) (ptr - mem), <=, filesize - size);
  }
}

static void
r_test_elf_str_in_file (RElfParser * parser, rsize filesize, const rchar * str)
{
  const rchar * end = (const rchar *) r_elf_parser_get_elf_header (parser) + filesize;

  r_test_elf_in_file (parser, filesize, str, 1);
  if (str != NULL)
    r_assert_cmpptr (r_mem_scan_byte (str, (rsize) (end - str), 0), !=, NULL);
}

/* Ask for everything there is. */
#define R_TEST_ELF_VISIT(bits)                                                \
static void                                                                   \
r_test_elf_visit##bits (RElfParser * p, rsize sz)                             \
{                                                                             \
  RElf##bits##PHdr * ph;                                                      \
  RElf##bits##SHdr * sh, * symtbl;                                            \
  RElf##bits##NHdr * note;                                                    \
  rsize size;                                                                 \
  rpointer data;                                                              \
  ruint16 s;                                                                  \
  ruint i;                                                                    \
                                                                              \
  r_elf_parser_get_base_addr##bits (p);                                       \
  if (r_elf_parser_get_class (p) == R_ELF_CLASS##bits) {                      \
    r_assert_cmpptr (r_elf_parser_get_phdr##bits (p, r_elf_parser_prg_header_count (p)), ==, NULL); \
    r_assert_cmpptr (r_elf_parser_get_shdr##bits (p, r_elf_parser_section_header_count (p)), ==, NULL); \
  }                                                                           \
  for (s = 0; (ph = r_elf_parser_get_phdr##bits (p, s)) != NULL; s++) {       \
    data = r_elf_parser_phdr##bits##_get_data (p, ph, &size);                 \
    r_test_elf_in_file (p, sz, data, size);                                   \
    for (i = 0; i < r_elf_parser_phdr##bits##_note_count (p, ph); i++) {      \
      note = r_elf_parser_phdr##bits##_get_note (p, ph, i);                   \
      r_test_elf_in_file (p, sz, note, sizeof (*note));                       \
    }                                                                         \
  }                                                                           \
                                                                              \
  r_assert_cmpptr (r_elf_parser_find_shdr##bits (p, "none", -1), ==, NULL);   \
  for (s = 0; (sh = r_elf_parser_get_shdr##bits (p, s)) != NULL; s++) {       \
    data = r_elf_parser_shdr##bits##_get_data (p, sh, &size);                 \
    r_test_elf_in_file (p, sz, data, size);                                   \
    r_test_elf_str_in_file (p, sz, r_elf_parser_shdr##bits##_get_name (p, sh)); \
                                                                              \
    for (i = 0; i < r_elf_parser_symtbl##bits##_sym_count (p, sh); i++) {     \
      RElf##bits##Sym * sym = r_elf_parser_symtbl##bits##_get_sym (p, sh, i); \
      r_test_elf_in_file (p, sz, sym, sizeof (*sym));                         \
      r_test_elf_str_in_file (p, sz,                                          \
          r_elf_parser_symtbl##bits##_sym##bits##_get_name (p, sh, sym));     \
      data = r_elf_parser_symtbl##bits##_sym##bits##_get_data (p, sh, sym, &size); \
      r_test_elf_in_file (p, sz, data, size);                                 \
    }                                                                         \
    r_assert_cmpptr (r_elf_parser_symtbl##bits##_get_sym (p, sh, i), ==, NULL); \
    r_elf_parser_symtbl##bits##_find_sym_by_name (p, sh, "none", -1);         \
                                                                              \
    for (i = 0; i < r_elf_parser_relatbl##bits##_rela_count (p, sh); i++) {   \
      RElf##bits##Rela * r = r_elf_parser_relatbl##bits##_get_rela (p, sh, i); \
      r_test_elf_in_file (p, sz, r, sizeof (*r));                             \
      r_test_elf_in_file (p, sz,                                              \
          r_elf_parser_rela##bits##_get_sym (p, sh, r, &symtbl), sizeof (RElf##bits##Sym)); \
      if ((sh->flags & R_ELF_SFLAGS_ALLOC) == 0)                              \
        r_test_elf_in_file (p, sz, r_elf_parser_rela##bits##_get_dst (p, sh, r), 1); \
    }                                                                         \
    for (i = 0; i < r_elf_parser_reltbl##bits##_rel_count (p, sh); i++) {     \
      RElf##bits##Rel * r = r_elf_parser_reltbl##bits##_get_rel (p, sh, i);   \
      r_test_elf_in_file (p, sz, r, sizeof (*r));                             \
      r_test_elf_in_file (p, sz,                                              \
          r_elf_parser_rel##bits##_get_sym (p, sh, r, &symtbl), sizeof (RElf##bits##Sym)); \
      if ((sh->flags & R_ELF_SFLAGS_ALLOC) == 0)                              \
        r_test_elf_in_file (p, sz, r_elf_parser_rel##bits##_get_dst (p, sh, r), 1); \
    }                                                                         \
                                                                              \
    for (i = 0; i < r_elf_parser_dyntbl##bits##_dyn_count (p, sh); i++) {     \
      RElf##bits##Dyn * dyn = r_elf_parser_dyntbl##bits##_get_dyn (p, sh, i); \
      r_test_elf_in_file (p, sz, dyn, sizeof (*dyn));                         \
      r_test_elf_str_in_file (p, sz, r_elf_parser_dyn##bits##_get_str (p, sh, dyn)); \
    }                                                                         \
    for (i = 0; i < r_elf_parser_notetbl##bits##_note_count (p, sh); i++) {   \
      note = r_elf_parser_notetbl##bits##_get_note (p, sh, i);                \
      r_test_elf_in_file (p, sz, note, sizeof (*note));                       \
      r_test_elf_str_in_file (p, sz, r_elf_nhdr##bits##_get_name (note));     \
      data = r_elf_nhdr##bits##_get_desc (note, &size);                       \
      r_test_elf_in_file (p, sz, data, size);                                 \
    }                                                                         \
  }                                                                           \
}

R_TEST_ELF_VISIT (32)
R_TEST_ELF_VISIT (64)

static rsize (* const r_test_elf_files[]) (ruint8 * buf, ruint8 data) = {
  build_min_elf32, build_min_elf64, build_min_note_elf64, build_min_dyn_elf64,
};

static const ruint8 r_test_elf_encs[] = { R_ELF_DATA2LSB, R_ELF_DATA2MSB };

static const ruint64 r_test_elf_bases[] = { 0, (ruint64) 1 << 40 };

/* As if it had been linked at @p by instead of 0. */
static void
r_test_elf_move (RElfParser * parser, ruint64 by)
{
  RElf64SHdr * shdr;
  RElf64PHdr * phdr;
  ruint16 s;
  ruint64 i;

  r_elf_parser_get_ehdr64 (parser)->entry += by;
  for (s = 0; (phdr = r_elf_parser_get_phdr64 (parser, s)) != NULL; s++)
    phdr->vaddr += by;
  for (s = 0; (shdr = r_elf_parser_get_shdr64 (parser, s)) != NULL; s++) {
    rsize size;
    ruint8 * data = r_elf_parser_shdr64_get_data (parser, shdr, &size);

    for (i = 0; shdr->entsize > 0 && i < size / shdr->entsize; i++, data += shdr->entsize) {
      RElf64Dyn * dyn = (RElf64Dyn *) data;

      if (shdr->type == R_ELF_STYPE_REL || shdr->type == R_ELF_STYPE_RELA)
        ((RElf64Rel *) data)->offset += by;
      else if (shdr->type == R_ELF_STYPE_RELR && (((RElf64Rel *) data)->offset & 1) == 0)
        ((RElf64Rel *) data)->offset += by;
      else if (shdr->type == R_ELF_STYPE_DYNSYM && ((RElf64Sym *) data)->shndx != R_ELF_SHN_UNDEF)
        ((RElf64Sym *) data)->value += by;
      else if (shdr->type == R_ELF_STYPE_DYNAMIC && (dyn->tag == R_ELF_DTYPE_SYMTAB ||
            dyn->tag == R_ELF_DTYPE_RELA || dyn->tag == R_ELF_DTYPE_REL ||
            dyn->tag == R_ELF_DTYPE_JMPREL || dyn->tag == R_ELF_DTYPE_RELR))
        dyn->un.ptr += by;
    }
  }
}

/* The slots of build_min_load_elf64 (), which was linked at @p base. */
static void
r_test_elf_assert_relocated (RElfImage * img, rsize slot_off, ruint64 base)
{
  const ruint64 mem = (ruint64) (ruintptr) r_elf_image_get_mem (img), bias = mem - base;
  const ruint64 expected[] = { bias + 0x1000, mem + slot_off + 2, mem + slot_off, mem + slot_off, 0, bias };

  r_assert_cmpmem ((ruint8 *) r_elf_image_get_mem (img) + slot_off, ==, expected, sizeof (expected));
}

RTEST_LOOP (relf, load_linked_at_address, RTEST_FAST, 0, R_N_ELEMENTS (r_test_elf_encs))
{
  const ruint64 base = r_test_elf_bases[1];
  ruint8 buf[2048], * mem;
  RElfParser * parser;
  RElfImage * img;
  rsize slot_off, sz = build_min_load_elf64 (buf, r_test_elf_encs[__i], &slot_off);

  r_assert_cmpptr ((parser = r_elf_parser_new_from_mem (buf, sz)), !=, NULL);
  r_test_elf_move (parser, base);
  r_assert_cmpptr ((img = r_elf_parser_load (parser)), !=, NULL);
  r_assert_cmpuint (r_elf_image_get_size (img), ==, sz + 16);
  r_test_elf_assert_relocated (img, slot_off, base);
  mem = r_elf_image_get_mem (img);
  r_assert_cmpptr (r_elf_image_get_entry (img), ==, mem + slot_off);
  r_assert_cmpptr (r_elf_image_resolve (img, "datasym"), ==, mem + slot_off);
  r_elf_image_unref (img);
  r_elf_parser_unref (parser);
}
RTEST_END;

RTEST (relf, load_other_machine, RTEST_FAST)
{
  static const ruint16 machines[] = { R_ELF_MACHINE_NONE, R_ELF_MACHINE_386, R_ELF_MACHINE_AARCH64 };
  ruint8 buf[2048];
  RElfParser * parser;
  rsize i, slot_off, sz = build_min_load_elf64 (buf, R_ELF_DATA2LSB, &slot_off);

  r_assert_cmpptr ((parser = r_elf_parser_new_from_mem (buf, sz)), !=, NULL);
  for (i = 0; i < R_N_ELEMENTS (machines); i++) {
    r_elf_parser_get_ehdr64 (parser)->machine = machines[i];
    r_assert_cmpptr (r_elf_parser_load (parser), ==, NULL);
  }
  r_elf_parser_unref (parser);
}
RTEST_END;

/* Nothing but the program headers is needed to run a file. One of the other byte order is
 * only swapped as far as there are section headers. */
RTEST_LOOP (relf, load_without_section_headers, RTEST_FAST, 0, R_N_ELEMENTS (r_test_elf_encs))
{
  static const ruint64 untouched[6] = { 0 };
  const ruint8 enc = r_test_elf_encs[__i];
  ruint8 buf[2048];
  RElfParser * parser;
  RElfImage * img;
  rsize slot_off, sz = build_min_load_elf64 (buf, enc, &slot_off);

  r_memset (buf + 40, 0, sizeof (ruint64));       /* e_shoff */
  r_memset (buf + 60, 0, 2 * sizeof (ruint16));   /* e_shnum, e_shstrndx */
  r_assert_cmpptr ((parser = r_elf_parser_new_from_mem (buf, sz)), !=, NULL);
  r_assert_cmpuint (r_elf_parser_section_header_count (parser), ==, 0);
  r_assert_cmpptr ((img = r_elf_parser_load (parser)), !=, NULL);
  if (enc == R_TEST_ELF_NATIVE)
    r_test_elf_assert_relocated (img, slot_off, 0);
  else
    r_assert_cmpmem ((ruint8 *) r_elf_image_get_mem (img) + slot_off, ==, untouched, sizeof (untouched));
  r_assert_cmpptr (r_elf_image_resolve (img, "datasym"), ==, NULL);

  r_elf_image_unref (img);
  r_elf_parser_unref (parser);
}
RTEST_END;

/* With any word of it damaged, all that is found still lies in the file. */
RTEST_LOOP (relf, damaged, RTEST_FAST, 0, R_N_ELEMENTS (r_test_elf_files) * R_N_ELEMENTS (r_test_elf_encs))
{
  const ruint8 enc = r_test_elf_encs[__i % R_N_ELEMENTS (r_test_elf_encs)];
  ruint8 org[1024], * buf;
  rsize sz = r_test_elf_files[__i / R_N_ELEMENTS (r_test_elf_encs)] (org, enc), i, j;
  const rsize values[] = { 0, 1, 15, sz - 1, sz, 0x7fffffff, 0xffffffff };
  RElfParser * parser;

  /* It has no bytes to spare. */
  r_assert_cmpptr ((buf = r_malloc (sz)), !=, NULL);
  for (i = 0; i + 4 <= sz; i += 4) {
    for (j = 0; j < R_N_ELEMENTS (values); j++) {
      r_memcpy (buf, org, sz);
      w32 (buf + i, enc == R_ELF_DATA2MSB, values[j]);
      if ((parser = r_elf_parser_new_from_mem (buf, sz)) != NULL) {
        r_test_elf_visit32 (parser, sz);
        r_test_elf_visit64 (parser, sz);
        r_elf_parser_unref (parser);
      }
    }
  }
  r_free (buf);
}
RTEST_END;

/* A symbol or a relocation has an address, which the section may start at or not. */
#define R_TEST_ELF_ADDRESS(bits)                                                                    \
RTEST (relf, address_in_section##bits, RTEST_FAST)                                                  \
{                                                                                                   \
  ruint8 buf[1024], * text;                                                                         \
  RElfParser * parser;                                                                              \
  RElf##bits##SHdr * sec, * symtab, * reltab;                                                       \
  RElf##bits##Sym * sym;                                                                            \
  RElf##bits##Rel * rel;                                                                            \
  RElf##bits##EHdr * ehdr;                                                                          \
  RElf##bits##PHdr * phdr;                                                                          \
  rsize size, sz = build_min_elf##bits (buf, R_TEST_ELF_NATIVE);                                    \
                                                                                                    \
  r_assert_cmpptr ((parser = r_elf_parser_new_from_mem (buf, sz)), !=, NULL);                       \
  r_assert_cmpptr ((ehdr = r_elf_parser_get_ehdr##bits (parser)), !=, NULL);                        \
  r_assert_cmpptr ((phdr = r_elf_parser_get_phdr##bits (parser, r_elf_parser_prg_header_count (parser) - 1)), !=, NULL); \
  r_assert_cmpptr ((sec = r_elf_parser_find_shdr##bits (parser, ".text", -1)), !=, NULL);           \
  r_assert_cmpptr ((text = r_elf_parser_shdr##bits##_get_data (parser, sec, &size)), !=, NULL);     \
  r_assert_cmpuint (size, ==, 16);                                                                  \
  r_assert_cmpptr ((symtab = r_elf_parser_find_shdr##bits##_by_type (parser, R_ELF_STYPE_SYMTAB)), !=, NULL); \
  r_assert_cmpptr ((sym = r_elf_parser_symtbl##bits##_get_sym (parser, symtab, 1)), !=, NULL);      \
  r_assert_cmpptr ((reltab = r_elf_parser_find_shdr##bits##_by_type (parser, R_ELF_STYPE_REL)), !=, NULL); \
  r_assert_cmpptr ((rel = r_elf_parser_reltbl##bits##_get_rel (parser, reltab, 0)), !=, NULL);      \
                                                                                                    \
  sym->value = 4;                                                                                   \
  sym->size = 12;                                                                                   \
  r_assert_cmpptr (r_elf_parser_symtbl##bits##_sym##bits##_get_data (parser, symtab, sym, &size), ==, text + 4); \
  r_assert_cmpuint (size, ==, 12);                                                                  \
  sym->size = 13;                                                                                   \
  r_assert_cmpptr (r_elf_parser_symtbl##bits##_sym##bits##_get_data (parser, symtab, sym, &size), ==, NULL); \
  r_assert_cmpuint (size, ==, 0);                                                                   \
  /* Not even an address of the section matters in a relocatable file ... */                        \
  sec->addr = 0x401000;                                                                             \
  sym->size = 12;                                                                                   \
  r_assert_cmpptr (r_elf_parser_symtbl##bits##_sym##bits##_get_data (parser, symtab, sym, &size), ==, text + 4); \
  r_assert_cmpptr (r_elf_parser_rel##bits##_get_dst (parser, reltab, rel), ==, text + 8);           \
  /* ... unlike in a linked one. */                                                                 \
  ehdr->type = R_ELF_ETYPE_DYN;                                                                     \
  sym->value = 0x401004;                                                                            \
  sym->size = 12;                                                                                   \
  rel->offset = 0x40100f;                                                                           \
  r_assert_cmpptr (r_elf_parser_symtbl##bits##_sym##bits##_get_data (parser, symtab, sym, &size), ==, text + 4); \
  r_assert_cmpptr (r_elf_parser_rel##bits##_get_dst (parser, reltab, rel), ==, text + 15);          \
  rel->offset = 0x401010;                                                                           \
  r_assert_cmpptr (r_elf_parser_rel##bits##_get_dst (parser, reltab, rel), ==, NULL);               \
  sym->value = rel->offset = 0x400fff;                                                              \
  r_assert_cmpptr (r_elf_parser_symtbl##bits##_sym##bits##_get_data (parser, symtab, sym, &size), ==, NULL); \
  r_assert_cmpptr (r_elf_parser_rel##bits##_get_dst (parser, reltab, rel), ==, NULL);               \
                                                                                                    \
  sym->value = 2;                                                                                   \
  sym->size = 10;                                                                                   \
  sym->info = R_ELF_SYMINFO_CREATE (R_ELF_SYMBIND_GLOBAL, R_ELF_SYMTYPE_TLS);                       \
  phdr->type = R_ELF_PTYPE_TLS;                                                                     \
  phdr->vaddr = 0x401004;                                                                           \
  r_elf_parser_unref (parser);    /* it has looked for that at the start */                         \
  r_assert_cmpptr ((parser = r_elf_parser_new_from_mem (buf, sz)), !=, NULL);                       \
  r_assert_cmpptr (r_elf_parser_symtbl##bits##_sym##bits##_get_data (parser, symtab, sym, &size), ==, text + 6); \
                                                                                                    \
  sym->value = 0x401001;                                                                            \
  sym->size = 16;                                                                                   \
  sym->info = R_ELF_SYMINFO_CREATE (R_ELF_SYMBIND_GLOBAL, R_ELF_SYMTYPE_FUNC);                      \
  r_assert_cmpptr (r_elf_parser_symtbl##bits##_sym##bits##_get_data (parser, symtab, sym, &size), ==, NULL); \
  ehdr->machine = R_ELF_MACHINE_ARM;                                                                \
  r_assert_cmpptr (r_elf_parser_symtbl##bits##_sym##bits##_get_data (parser, symtab, sym, &size), ==, text); \
  sym->info = R_ELF_SYMINFO_CREATE (R_ELF_SYMBIND_GLOBAL, R_ELF_SYMTYPE_GNU_IFUNC);                 \
  r_assert_cmpptr (r_elf_parser_symtbl##bits##_sym##bits##_get_data (parser, symtab, sym, &size), ==, text); \
  /* It takes no space in the file. */                                                              \
  sec->type = R_ELF_STYPE_NOBITS;                                                                   \
  r_assert_cmpptr (r_elf_parser_shdr##bits##_get_data (parser, sec, &size), ==, NULL);              \
  r_assert_cmpuint (size, ==, 0);                                                                   \
  /* Headers without a table for them. */                                                           \
  r_assert_cmpuint (r_elf_parser_prg_header_count (parser), >, 0);                                  \
  r_assert_cmpuint (r_elf_parser_section_header_count (parser), >, 0);                              \
  ehdr->phoff = ehdr->shoff = 0;                                                                    \
  r_assert_cmpuint (r_elf_parser_prg_header_count (parser), ==, 0);                                 \
  r_assert_cmpuint (r_elf_parser_section_header_count (parser), ==, 0);                             \
                                                                                                    \
  r_elf_parser_unref (parser);                                                                      \
}                                                                                                   \
RTEST_END;

R_TEST_ELF_ADDRESS (32)
R_TEST_ELF_ADDRESS (64)

/* A string that goes on after its table, or after the name of a note, isn't one. */
RTEST_LOOP (relf, string_without_end, RTEST_FAST, 0, R_N_ELEMENTS (r_test_elf_encs))
{
  ruint8 buf[1024];
  RElfParser * parser;
  RElf64SHdr * sec, * symtab;
  RElf64Sym * sym;
  RElf64NHdr * note;
  rchar * data;
  rsize size, sz = build_min_elf64 (buf, r_test_elf_encs[__i]);

  r_assert_cmpptr ((parser = r_elf_parser_new_from_mem (buf, sz)), !=, NULL);
  r_assert_cmpptr ((symtab = r_elf_parser_find_shdr64_by_type (parser, R_ELF_STYPE_SYMTAB)), !=, NULL);
  r_assert_cmpptr ((sym = r_elf_parser_symtbl64_get_sym (parser, symtab, 1)), !=, NULL);
  r_assert_cmpstr (r_elf_parser_symtbl64_sym64_get_name (parser, symtab, sym), ==, "rfunc");
  r_assert_cmpptr ((sec = r_elf_parser_find_shdr64 (parser, ".strtab", -1)), !=, NULL);
  r_assert_cmpptr ((data = r_elf_parser_shdr64_get_data (parser, sec, &size)), !=, NULL);
  data[size - 1] = 'x';
  r_assert_cmpptr (r_elf_parser_symtbl64_sym64_get_name (parser, symtab, sym), ==, NULL);
  r_assert_cmpptr (r_elf_parser_strtbl64_get_str (parser, sec, 0), ==, NULL);
  r_assert_cmpstr (r_elf_parser_shdr64_get_name (parser, sec), ==, ".strtab");
  /* It ends within the section again. */
  sec->size = 1;
  r_assert_cmpstr (r_elf_parser_strtbl64_get_str (parser, sec, 0), ==, "");
  sec->size = 0;
  r_assert_cmpptr (r_elf_parser_strtbl64_get_str (parser, sec, 0), ==, NULL);

  r_assert_cmpptr ((sec = r_elf_parser_find_shdr64_by_type (parser, R_ELF_STYPE_NOTE)), !=, NULL);
  r_assert_cmpptr ((note = r_elf_parser_notetbl64_get_note (parser, sec, 0)), !=, NULL);
  r_assert_cmpstr (r_elf_nhdr64_get_name (note), ==, "GNU");
  ((rchar *) (note + 1))[note->namesz - 1] = 'x';
  r_assert_cmpptr (r_elf_nhdr64_get_name (note), ==, NULL);
  r_assert_cmpptr (r_elf_nhdr64_get_desc (note, &size), !=, NULL);

  r_elf_parser_unref (parser);
}
RTEST_END;

RTEST (relf, load_malformed, RTEST_FAST)
{
  ruint8 buf[2048];
  RElfParser * parser;
  RElfImage * img;
  rsize slot_off = 0;
  rsize sz = build_min_load_elf64 (buf, R_ELF_DATA2LSB, &slot_off);

  /* Shrink the PT_LOAD p_memsz below its p_filesz: the segment copy must be
   * refused rather than overflow the (now tiny) image. */
  r_store_le64 (buf + sizeof (RElf64EHdr) + 40, 8);

  r_assert_cmpptr ((parser = r_elf_parser_new_from_mem (buf, sz)), !=, NULL);
  img = r_elf_parser_load (parser);         /* must not overflow the heap */
  if (img != NULL)
    r_elf_image_unref (img);
  r_elf_parser_unref (parser);
}
RTEST_END;

/* The addresses that are relocated don't have to be aligned. */
RTEST_LOOP (relf, load_at_odd_address, RTEST_FAST, 0, R_N_ELEMENTS (r_test_elf_encs))
{
  ruint8 buf[2048], * mem;
  RElfParser * parser;
  RElfImage * img;
  RElf64SHdr * sec;
  RElf64Rel * rel;
  ruint64 val = 0;
  rsize slot_off, sz = build_min_load_elf64 (buf, r_test_elf_encs[__i], &slot_off);

  r_assert_cmpptr ((parser = r_elf_parser_new_from_mem (buf, sz)), !=, NULL);
  r_assert_cmpptr ((sec = r_elf_parser_find_shdr64_by_type (parser, R_ELF_STYPE_REL)), !=, NULL);
  r_assert_cmpptr ((rel = r_elf_parser_reltbl64_get_rel (parser, sec, 0)), !=, NULL);
  rel->offset = slot_off + 4 * 8 + 1;

  r_assert_cmpptr ((img = r_elf_parser_load (parser)), !=, NULL);
  r_assert_cmpptr ((mem = r_elf_image_get_mem (img)), !=, NULL);
  r_memcpy (&val, mem + rel->offset, sizeof (val));
  r_assert_cmpuint (val, ==, (ruint64) (ruintptr) mem);
  r_elf_image_unref (img);
  r_elf_parser_unref (parser);
}
RTEST_END;

/* With any word of it damaged, a file doesn't touch anything outside of its image. That
 * is up to the program headers for its size, so they stay as they are. */
RTEST_LOOP (relf, load_damaged, RTEST_FAST, 0, R_N_ELEMENTS (r_test_elf_encs))
{
  static const rchar * const names[] = { "datasym", "undefsym", "nope" };
  const ruint8 enc = r_test_elf_encs[__i];
  ruint8 org[2048], * buf, * sym;
  rsize slot_off, sz = build_min_load_elf64 (org, enc, &slot_off), i, j, k;
  const rsize values[] = { 0, 1, 8, 15, sz, sz + 8, sz + 15, 0x7fffffff, 0xffffffff };
  RElfParser * parser;
  RElfImage * img;

  r_assert_cmpptr ((buf = r_malloc (sz)), !=, NULL);
  for (i = sizeof (RElf64EHdr) + 2 * sizeof (RElf64PHdr); i + 4 <= sz; i += 4) {
    for (j = 0; j < R_N_ELEMENTS (values); j++) {
      r_memcpy (buf, org, sz);
      w32 (buf + i, enc == R_ELF_DATA2MSB, values[j]);
      if ((parser = r_elf_parser_new_from_mem (buf, sz)) == NULL)
        continue;
      img = r_elf_parser_load (parser);
      /* A section on top of the header swaps that once more. */
      r_assert_cmpint (img != NULL, ==, r_elf_parser_get_ehdr64 (parser)->machine == R_ELF_MACHINE_X86_64);
      if (img == NULL) {
        r_elf_parser_unref (parser);
        continue;
      }
      r_assert_cmpuint (r_elf_image_get_size (img), ==, sz + 16);
      for (k = 0; k < R_N_ELEMENTS (names); k++) {
        if ((sym = r_elf_image_resolve (img, names[k])) != NULL)
          r_assert_cmpuint ((rsize) (sym - (ruint8 *) r_elf_image_get_mem (img)), <=, sz + 16);
      }
      r_elf_image_unref (img);
      r_elf_parser_unref (parser);
    }
  }
  r_free (buf);
}
RTEST_END;

/* Sets an entry of .dynamic. */
static void
r_test_elf_set_dyn (RElfParser * parser, rint64 tag, ruint64 val)
{
  RElf64SHdr * sec;
  RElf64Dyn * dyn;

  r_assert_cmpptr ((sec = r_elf_parser_find_shdr64_by_type (parser, R_ELF_STYPE_DYNAMIC)), !=, NULL);
  r_assert_cmpptr ((dyn = r_elf_parser_dyntbl64_find_dyn_by_tag (parser, sec, tag)), !=, NULL);
  dyn->un.val = (rint64) val;
}

/* The table is where the one of DT_RELA was. */
RTEST_LOOP (relf, load_relative_table, RTEST_FAST, 0, R_N_ELEMENTS (r_test_elf_encs))
{
  static const struct { rint64 from, to; } tags[] = {
    { R_ELF_DTYPE_RELA, R_ELF_DTYPE_RELR },
    { R_ELF_DTYPE_RELASZ, R_ELF_DTYPE_RELRSZ },
    { R_ELF_DTYPE_RELAENT, R_ELF_DTYPE_RELRENT },
    { R_ELF_DTYPE_REL, R_ELF_DTYPE_DEBUG },
    { R_ELF_DTYPE_JMPREL, R_ELF_DTYPE_DEBUG },
  };
  const ruint8 enc = r_test_elf_encs[__i];
  const rboolean be = enc == R_ELF_DATA2MSB;
  ruint8 buf[2048], expected[2048 + 16], * sec, * dyn;
  RElfParser * parser;
  RElfImage * img;
  rsize i, j, n, slot_off, sz = build_min_load_elf64 (buf, enc, &slot_off);
  const ruint64 last = sz + 16 - 8;
  /* What there is no room for is left out, also of a bitmap. */
  const ruint64 table[] = {
    slot_off, 1 | (1 << 2) | (1 << 5) | ((ruint64) 1 << 63), 1 | (1 << 1) | (1 << 3),
    slot_off + 4, last - 8, 1 | (1 << 1) | (1 << 2), last + 2, RUINT64_MAX - 1,
  };
  const ruint64 addrs[] = {
    slot_off, slot_off + 2 * 8, slot_off + 5 * 8, slot_off + 63 * 8, slot_off + 64 * 8,
    slot_off + 66 * 8, slot_off + 4, last - 8, last,
  };

  /* .rela.dyn is the 4th section, .dynamic the 7th. */
  sec = buf + (be ? r_load_be64 (buf + 40) : r_load_le64 (buf + 40));
  dyn = sec + 7 * sizeof (RElf64SHdr) + 24;
  dyn = buf + (be ? r_load_be64 (dyn) : r_load_le64 (dyn));
  sec += 4 * sizeof (RElf64SHdr);
  w32 (sec + 4, be, R_ELF_STYPE_RELR);
  w64 (sec + 32, be, sizeof (table));
  w64 (sec + 56, be, sizeof (ruint64));
  sec = buf + (be ? r_load_be64 (sec + 24) : r_load_le64 (sec + 24));
  for (i = 0; i < R_N_ELEMENTS (table); i++)
    w64 (sec + i * 8, be, table[i]);
  for (i = n = 0; i < 14; i++, dyn += sizeof (RElf64Dyn)) {
    const rint64 tag = (rint64) (be ? r_load_be64 (dyn) : r_load_le64 (dyn));
    for (j = 0; j < R_N_ELEMENTS (tags); j++) {
      if (tag == tags[j].from) {
        w64 (dyn, be, (ruint64) tags[j].to);
        n++;
      }
    }
    if (tag == R_ELF_DTYPE_RELASZ)
      w64 (dyn + 8, be, sizeof (table));
    else if (tag == R_ELF_DTYPE_RELAENT)
      w64 (dyn + 8, be, sizeof (ruint64));
  }
  r_assert_cmpuint (n, ==, R_N_ELEMENTS (tags));

  r_assert_cmpptr ((parser = r_elf_parser_new_from_mem (buf, sz)), !=, NULL);
  for (i = 0; i < R_N_ELEMENTS (r_test_elf_bases); i++) {
    r_test_elf_move (parser, r_test_elf_bases[i]);
    r_assert_cmpptr ((img = r_elf_parser_load (parser)), !=, NULL);
    r_assert_cmpuint (r_elf_image_get_size (img), ==, sz + 16);
    r_memset (expected, 0, sizeof (expected));
    r_memcpy (expected, r_elf_parser_get_ehdr64 (parser), sz);
    for (j = 0; j < R_N_ELEMENTS (addrs); j++) {
      ruint64 val = 0;
      r_memcpy (&val, expected + addrs[j], sizeof (val));
      val += (ruint64) (ruintptr) r_elf_image_get_mem (img) - r_test_elf_bases[i];
      r_memcpy (expected + addrs[j], &val, sizeof (val));
    }
    r_assert_cmpmem (r_elf_image_get_mem (img), ==, expected, sz + 16);
    r_elf_image_unref (img);
  }

  /* The bitmaps are of another size, so the table isn't one that is known. */
  r_test_elf_set_dyn (parser, R_ELF_DTYPE_RELRENT, 4);
  r_assert_cmpptr ((img = r_elf_parser_load (parser)), !=, NULL);
  r_assert_cmpmem (r_elf_image_get_mem (img), ==, r_elf_parser_get_ehdr64 (parser), sz);
  r_elf_image_unref (img);

  r_elf_parser_unref (parser);
}
RTEST_END;

RTEST_LOOP (relf, relative_table32, RTEST_FAST, 0, R_N_ELEMENTS (r_test_elf_encs))
{
  static const ruint32 table[] = { 0x1000, 0x80000003 };
  const ruint8 enc = r_test_elf_encs[__i];
  const rboolean be = enc == R_ELF_DATA2MSB;
  ruint8 buf[sizeof (RElf32EHdr) + sizeof (RElf32SHdr) + sizeof (table)] = { 0 };
  const ruint shoff = sizeof (RElf32EHdr), off = shoff + sizeof (RElf32SHdr);
  RElfParser * parser;
  RElf32SHdr * shdr;
  rpointer data;
  rsize size;

  buf[R_ELF_IDX_MAG0] = R_ELF_MAG0; buf[R_ELF_IDX_MAG1] = R_ELF_MAG1;
  buf[R_ELF_IDX_MAG2] = R_ELF_MAG2; buf[R_ELF_IDX_MAG3] = R_ELF_MAG3;
  buf[R_ELF_IDX_CLASS] = R_ELF_CLASS32;
  buf[R_ELF_IDX_DATA] = enc;
  w32 (buf + 32, be, shoff);
  w16 (buf + 46, be, sizeof (RElf32SHdr));
  w16 (buf + 48, be, 1);
  w32 (buf + shoff + 4, be, R_ELF_STYPE_RELR);
  w32 (buf + shoff + 16, be, off);
  w32 (buf + shoff + 20, be, sizeof (table));
  w32 (buf + shoff + 36, be, sizeof (ruint32));
  w32 (buf + off, be, table[0]);
  w32 (buf + off + 4, be, table[1]);

  r_assert_cmpptr ((parser = r_elf_parser_new_from_mem (buf, sizeof (buf))), !=, NULL);
  r_assert_cmpptr ((shdr = r_elf_parser_find_shdr32_by_type (parser, R_ELF_STYPE_RELR)), !=, NULL);
  r_assert_cmpptr ((data = r_elf_parser_shdr32_get_data (parser, shdr, &size)), !=, NULL);
  r_assert_cmpmemsize (data, size, ==, table, sizeof (table));
  r_elf_parser_unref (parser);
}
RTEST_END;

/* So can a table be in the image, and still be more than a file of this size can fill. */
RTEST_LOOP (relf, load_table_larger_than_file, RTEST_FAST, 0, R_N_ELEMENTS (r_test_elf_encs))
{
  ruint8 buf[2048];
  RElfParser * parser;
  RElfImage * img;
  RElf64PHdr * ph;
  rsize i, slot_off, sz = build_min_load_elf64 (buf, r_test_elf_encs[__i], &slot_off);
  ruint64 slot;

  r_assert_cmpptr ((parser = r_elf_parser_new_from_mem (buf, sz)), !=, NULL);
  r_assert_cmpptr ((ph = r_elf_parser_find_phdr64_by_type (parser, R_ELF_PTYPE_LOAD)), !=, NULL);
  ph->memsz = 1 << 20;
  r_test_elf_set_dyn (parser, R_ELF_DTYPE_RELASZ, 1 << 19);
  r_test_elf_set_dyn (parser, R_ELF_DTYPE_RELSZ, 1 << 19);
  r_test_elf_set_dyn (parser, R_ELF_DTYPE_PLTRELSZ, 1 << 19);
  r_assert_cmpptr ((img = r_elf_parser_load (parser)), !=, NULL);
  for (i = 0; i < 6; i++) {
    r_memcpy (&slot, (ruint8 *) r_elf_image_get_mem (img) + slot_off + i * 8, sizeof (slot));
    r_assert_cmpuint (slot, ==, 0);
  }
  r_elf_image_unref (img);
  r_elf_parser_unref (parser);
}
RTEST_END;

/* The first entry of a table is in the image, or the first bytes of one, but not the rest. */
RTEST_LOOP (relf, load_tables_past_end, RTEST_FAST, 0,
    R_N_ELEMENTS (r_test_elf_encs) * R_N_ELEMENTS (r_test_elf_bases))
{
  const ruint64 base = r_test_elf_bases[__i / R_N_ELEMENTS (r_test_elf_encs)];
  ruint8 buf[2048];
  RElfParser * parser;
  RElfImage * img;
  rsize i, slot_off, sz = build_min_load_elf64 (buf, r_test_elf_encs[__i % R_N_ELEMENTS (r_test_elf_encs)], &slot_off);
  const ruint64 end = sz + 16;
  ruint64 * slot, bias;

  r_assert_cmpptr ((parser = r_elf_parser_new_from_mem (buf, sz)), !=, NULL);
  r_test_elf_set_dyn (parser, R_ELF_DTYPE_SYMTAB, end - sizeof (RElf64Sym));
  r_test_elf_set_dyn (parser, R_ELF_DTYPE_JMPREL, end - 8);
  r_test_elf_set_dyn (parser, R_ELF_DTYPE_PLTRELSZ, 8);
  r_test_elf_set_dyn (parser, R_ELF_DTYPE_REL, end - sizeof (RElf64Rel));
  r_test_elf_set_dyn (parser, R_ELF_DTYPE_RELSZ, RUINT64_MAX);
  r_test_elf_move (parser, base);

  r_assert_cmpptr ((img = r_elf_parser_load (parser)), !=, NULL);
  bias = (ruint64) (ruintptr) r_elf_image_get_mem (img) - base;
  slot = (ruint64 *) ((ruint8 *) r_elf_image_get_mem (img) + slot_off);
  r_assert_cmpuint (slot[0], ==, bias + 0x1000);
  r_assert_cmpuint (slot[1], ==, 0x2);      /* there is no symbol */
  for (i = 2; i < 6; i++)
    r_assert_cmpuint (slot[i], ==, 0);
  r_elf_image_unref (img);

  /* Smaller entries than there are. */
  r_test_elf_set_dyn (parser, R_ELF_DTYPE_RELAENT, 8);
  r_assert_cmpptr ((img = r_elf_parser_load (parser)), !=, NULL);
  slot = (ruint64 *) ((ruint8 *) r_elf_image_get_mem (img) + slot_off);
  for (i = 0; i < 6; i++)
    r_assert_cmpuint (slot[i], ==, 0);
  r_elf_image_unref (img);

  r_elf_parser_unref (parser);
}
RTEST_END;

/* A crafted file where each of many headers, or names, stands for most of it. */
static ruint8 *
r_test_elf_crafted (ruint8 data, rsize sz, ruint phnum, ruint shnum)
{
  const rboolean be = data == R_ELF_DATA2MSB;
  ruint8 * buf;

  r_assert_cmpptr ((buf = r_malloc0 (sz)), !=, NULL);
  buf[R_ELF_IDX_MAG0] = R_ELF_MAG0; buf[R_ELF_IDX_MAG1] = R_ELF_MAG1;
  buf[R_ELF_IDX_MAG2] = R_ELF_MAG2; buf[R_ELF_IDX_MAG3] = R_ELF_MAG3;
  buf[R_ELF_IDX_CLASS] = R_ELF_CLASS64;
  buf[R_ELF_IDX_DATA] = data;
  w16 (buf + 16, be, R_ELF_ETYPE_DYN);
  w16 (buf + 18, be, R_ELF_MACHINE_X86_64);
  w64 (buf + 32, be, phnum > 0 ? sizeof (RElf64EHdr) : 0);
  w64 (buf + 40, be, shnum > 0 ? sizeof (RElf64EHdr) : 0);
  w16 (buf + 54, be, sizeof (RElf64PHdr));
  w16 (buf + 56, be, phnum);
  w16 (buf + 58, be, sizeof (RElf64SHdr));
  w16 (buf + 60, be, shnum);
  return buf;
}

static const ruint32 r_test_elf_swapped[] = {
  R_ELF_STYPE_REL, R_ELF_STYPE_RELA, R_ELF_STYPE_RELR, R_ELF_STYPE_SYMTAB, R_ELF_STYPE_DYNAMIC,
  R_ELF_STYPE_NOTE,
};

RTEST_LOOP (relf, many_sections_overlap, RTEST_FAST, 0, R_N_ELEMENTS (r_test_elf_swapped))
{
  const ruint8 data = R_TEST_ELF_FOREIGN;
  const rsize sz = 8 << 20, tbl = sizeof (RElf64EHdr) + 60000 * sizeof (RElf64SHdr);
  RElfParser * parser;
  ruint8 * buf = r_test_elf_crafted (data, sz, 0, 60000);
  ruint i;

  for (i = 0; i < 60000; i++)
    wr_shdr64 (buf + sizeof (RElf64EHdr) + i * sizeof (RElf64SHdr), data == R_ELF_DATA2MSB,
        0, r_test_elf_swapped[__i], 0, 0, tbl, sz - tbl, 0, 0, 8, 24);
  r_assert_cmpptr ((parser = r_elf_parser_new_from_mem (buf, sz)), ==, NULL);
  r_free (buf);
}
RTEST_END;

RTEST (relf, many_segments_overlap, RTEST_FAST)
{
  const ruint8 data = R_TEST_ELF_NATIVE;
  const rsize sz = 16 << 20;
  RElfParser * parser;
  RElfImage * img;
  RElf64PHdr * ph;
  ruint8 * buf = r_test_elf_crafted (data, sz, 60000, 0);
  ruint16 i;

  r_assert_cmpptr ((parser = r_elf_parser_new_from_mem (buf, sz)), !=, NULL);
  for (i = 0; (ph = r_elf_parser_get_phdr64 (parser, i)) != NULL; i++) {
    ph->type = R_ELF_PTYPE_LOAD;
    ph->filesz = ph->memsz = sz;
  }
  r_assert_cmpuint (i, ==, 60000);
  r_assert_cmpptr ((img = r_elf_parser_load (parser)), ==, NULL);
  r_elf_parser_unref (parser);
  r_free (buf);
}
RTEST_END;

/* None of the program headers is for the thread-local storage that all of the symbols are in. */
RTEST (relf, many_symbols_are_thread_local, RTEST_FAST)
{
  const ruint8 data = R_TEST_ELF_NATIVE;
  const rsize sz = 16 << 20, syms = 8 << 20;
  RElfParser * parser;
  RElf64SHdr * symtab, * sec;
  RElf64Sym * sym;
  ruint8 * buf = r_test_elf_crafted (data, sz, 60000, 3);
  rsize size;
  ruint64 i;

  /* The sections are behind the program headers. */
  if (data == R_ELF_DATA2MSB)
    r_store_be64 (buf + 40, 4 << 20);
  else
    r_store_le64 (buf + 40, 4 << 20);
  r_assert_cmpptr ((parser = r_elf_parser_new_from_mem (buf, sz)), !=, NULL);
  r_assert_cmpptr ((symtab = r_elf_parser_get_shdr64 (parser, 1)), !=, NULL);
  r_assert_cmpptr ((sec = r_elf_parser_get_shdr64 (parser, 2)), !=, NULL);
  symtab->type = R_ELF_STYPE_SYMTAB;
  symtab->offset = syms;
  symtab->size = sz - syms;
  symtab->entsize = sizeof (RElf64Sym);
  sec->type = R_ELF_STYPE_PROGBITS;
  sec->offset = 64;
  sec->size = 64;
  for (i = 0; (sym = r_elf_parser_symtbl64_get_sym (parser, symtab, i)) != NULL; i++) {
    sym->info = R_ELF_SYMINFO_CREATE (R_ELF_SYMBIND_GLOBAL, R_ELF_SYMTYPE_TLS);
    sym->shndx = 2;
    sym->size = 8;
    r_assert_cmpptr (r_elf_parser_symtbl64_sym64_get_data (parser, symtab, sym, &size), ==, buf + 64);
  }
  r_assert_cmpuint (i, >, 300000);
  r_elf_parser_unref (parser);
  r_free (buf);
}
RTEST_END;

/* Next to each other in the image, which a small file can make as large as it likes. */
RTEST (relf, many_segments_share_data, RTEST_FAST)
{
  const ruint8 data = R_TEST_ELF_NATIVE;
  const rsize sz = 1 << 20;
  RElfParser * parser;
  RElfImage * img;
  RElf64PHdr * ph;
  ruint8 * buf = r_test_elf_crafted (data, sz, 64, 0);
  ruint16 i;

  r_assert_cmpptr ((parser = r_elf_parser_new_from_mem (buf, sz)), !=, NULL);
  for (i = 0; (ph = r_elf_parser_get_phdr64 (parser, i)) != NULL; i++) {
    ph->type = R_ELF_PTYPE_LOAD;
    ph->vaddr = i * (ruint64) sz;
    ph->filesz = ph->memsz = sz;
  }
  r_assert_cmpptr ((img = r_elf_parser_load (parser)), ==, NULL);
  r_elf_parser_unref (parser);
  r_free (buf);
}
RTEST_END;

RTEST (relf, many_symbols_have_long_name, RTEST_FAST)
{
  const ruint8 data = R_TEST_ELF_NATIVE;
  const rsize sz = 16 << 20, syms = 4096, strs = 8 << 20;
  RElfParser * parser;
  RElf64SHdr * symtab, * strtab;
  RElf64Sym * sym;
  ruint8 * buf = r_test_elf_crafted (data, sz, 0, 3);
  ruint64 i;

  r_assert_cmpptr ((parser = r_elf_parser_new_from_mem (buf, sz)), !=, NULL);
  r_assert_cmpptr ((symtab = r_elf_parser_get_shdr64 (parser, 1)), !=, NULL);
  r_assert_cmpptr ((strtab = r_elf_parser_get_shdr64 (parser, 2)), !=, NULL);
  symtab->type = R_ELF_STYPE_SYMTAB;
  symtab->offset = syms;
  symtab->size = strs - syms;
  symtab->entsize = sizeof (RElf64Sym);
  symtab->link = 2;
  strtab->type = R_ELF_STYPE_STRTAB;
  strtab->offset = strs;
  strtab->size = sz - strs;
  r_memset (buf + strs, 'a', sz - strs - 1);
  for (i = 0; (sym = r_elf_parser_symtbl64_get_sym (parser, symtab, i)) != NULL; i++)
    sym->name = 1;
  r_assert_cmpuint (i, >, 300000);

  r_assert_cmpptr (r_elf_parser_symtbl64_find_sym_by_name (parser, symtab, "aaaa", -1), ==, NULL);
  r_assert_cmpptr (r_elf_parser_symtbl64_find_sym_by_name (parser, symtab, "ab", -1), ==, NULL);
  sym = r_elf_parser_symtbl64_get_sym (parser, symtab, i - 1);
  sym->name = (ruint32) strtab->size - 5;
  r_assert_cmpptr (r_elf_parser_symtbl64_find_sym_by_name (parser, symtab, "aaaa", -1), ==, sym);
  r_assert_cmpptr (r_elf_parser_symtbl64_find_sym_by_name (parser, symtab, "aaaab", 4), ==, sym);
  r_assert_cmpptr (r_elf_parser_symtbl64_find_sym_by_name (parser, symtab, "aaaaa", -1), ==, NULL);
  r_elf_parser_unref (parser);
  r_free (buf);
}
RTEST_END;

RTEST (relf, parse32, RTEST_FAST)
{
  ruint8 buf[1024];
  int i;

  /* Positive 32-bit coverage in both byte orders: exercises the *32 swap and
   * accessor paths the 64-bit fixtures only hit via NULL-return checks. */
  for (i = 0; i < 2; i++) {
    ruint8 enc = (i == 0) ? R_ELF_DATA2LSB : R_ELF_DATA2MSB;
    RElfParser * parser;
    RElf32EHdr * eh;
    RElf32PHdr * ph;
    RElf32SHdr * sh;
    RElf32Sym * sym;
    RElf32Rela * rela;
    RElf32Rel * rel;
    RElf32NHdr * nhdr;
    RElf32Dyn * dyn;
    rsize sz = build_min_elf32 (buf, enc);

    r_assert_cmpptr ((parser = r_elf_parser_new_from_mem (buf, sz)), !=, NULL);
    r_assert_cmpuint (r_elf_parser_get_class (parser), ==, R_ELF_CLASS32);
    r_assert_cmpptr (r_elf_parser_get_ehdr64 (parser), ==, NULL);
    r_assert_cmpptr ((eh = r_elf_parser_get_ehdr32 (parser)), !=, NULL);
    r_assert_cmpuint (eh->machine, ==, R_ELF_MACHINE_386);
    r_assert_cmpuint (eh->shnum, ==, 9);
    r_assert_cmpuint (eh->shstrndx, ==, 8);

    r_assert_cmpptr ((ph = r_elf_parser_find_phdr32_by_type (parser,
          R_ELF_PTYPE_LOAD)), !=, NULL);
    r_assert_cmpuint (ph->vaddr, ==, 0x8048000);
    r_assert_cmpptr (r_elf_parser_find_phdr64_by_type (parser,
          R_ELF_PTYPE_LOAD), ==, NULL);

    r_assert_cmpptr ((sh = r_elf_parser_find_shdr32 (parser, ".text", -1)),
        !=, NULL);
    r_assert_cmpuint (sh->type, ==, R_ELF_STYPE_PROGBITS);
    r_assert_cmpuint (sh->size, ==, 16);

    r_assert_cmpptr ((sh = r_elf_parser_find_shdr32_by_type (parser,
          R_ELF_STYPE_SYMTAB)), !=, NULL);
    r_assert_cmpuint (r_elf_parser_symtbl32_sym_count (parser, sh), ==, 2);
    r_assert_cmpptr ((sym = r_elf_parser_symtbl32_get_sym (parser, sh, 1)),
        !=, NULL);
    r_assert_cmpstr (r_elf_parser_symtbl32_sym32_get_name (parser, sh, sym),
        ==, "rfunc");
    r_assert_cmpuint (sym->value, ==, 0x100);
    r_assert_cmpuint (sym->size, ==, 0x20);
    r_assert_cmpuint (R_ELF_SYMINFO_BIND (sym->info), ==, R_ELF_SYMBIND_GLOBAL);
    r_assert_cmpuint (R_ELF_SYMINFO_TYPE (sym->info), ==, R_ELF_SYMTYPE_FUNC);

    r_assert_cmpptr ((sh = r_elf_parser_find_shdr32_by_type (parser,
          R_ELF_STYPE_RELA)), !=, NULL);
    r_assert_cmpuint (r_elf_parser_relatbl32_rela_count (parser, sh), ==, 1);
    r_assert_cmpptr ((rela = r_elf_parser_relatbl32_get_rela (parser, sh, 0)),
        !=, NULL);
    r_assert_cmpuint (rela->offset, ==, 0x4);
    r_assert_cmpuint (R_ELF32_RELINFO_SYM (rela->info), ==, 1);
    r_assert_cmpint (rela->addend, ==, 0x9);

    r_assert_cmpptr ((sh = r_elf_parser_find_shdr32_by_type (parser,
          R_ELF_STYPE_REL)), !=, NULL);
    r_assert_cmpuint (r_elf_parser_reltbl32_rel_count (parser, sh), ==, 1);
    r_assert_cmpptr ((rel = r_elf_parser_reltbl32_get_rel (parser, sh, 0)),
        !=, NULL);
    r_assert_cmpuint (rel->offset, ==, 0x8);
    r_assert_cmpuint (R_ELF32_RELINFO_SYM (rel->info), ==, 1);
    r_assert_cmpuint (R_ELF32_RELINFO_TYPE (rel->info), ==, R_ELF_RELTYPE_386_PC32);

    r_assert_cmpptr ((sh = r_elf_parser_find_shdr32_by_type (parser,
          R_ELF_STYPE_NOTE)), !=, NULL);
    r_assert_cmpuint (r_elf_parser_notetbl32_note_count (parser, sh), ==, 1);
    r_assert_cmpptr ((nhdr = r_elf_parser_notetbl32_get_note (parser, sh, 0)),
        !=, NULL);
    r_assert_cmpstr (r_elf_nhdr32_get_name (nhdr), ==, "GNU");

    r_assert_cmpptr ((sh = r_elf_parser_find_shdr32_by_type (parser,
          R_ELF_STYPE_DYNAMIC)), !=, NULL);
    r_assert_cmpptr ((dyn = r_elf_parser_dyntbl32_find_dyn_by_tag (parser, sh,
          R_ELF_DTYPE_SONAME)), !=, NULL);
    r_assert_cmpstr (r_elf_parser_dyn32_get_str (parser, sh, dyn), ==, "rfunc");

    r_elf_parser_unref (parser);
  }
}
RTEST_END;

RTEST (relf, calc_size, RTEST_FAST)
{
  ruint8 bad_elf[] = { 0xBA, 0xDE, 0x1F, 0x01, 0xBA, 0xDE, 0x1F, 0x02 };
  r_assert (!r_elf_is_valid (bad_elf));
  r_assert_cmpuint (r_elf_calc_size (elf_o), ==, sizeof (elf_o));
}
RTEST_END;

RTEST (relf, from_mem, RTEST_FAST)
{
  RElfParser * parser;
  ruint8 bad_elf[] = { 0xBA, 0xDE, 0x1F, 0x01, 0xBA, 0xDE, 0x1F, 0x02,
                       0xBA, 0xDE, 0x1F, 0x03, 0xBA, 0xDE, 0x1F, 0x04 };

  r_assert_cmpptr ((parser =
        r_elf_parser_new_from_mem (elf_o, sizeof (elf_o))), !=, NULL);
  r_elf_parser_unref (parser);

  r_assert_cmpptr ((parser =
        r_elf_parser_new_from_mem (bad_elf, sizeof (bad_elf))), ==, NULL);
}
RTEST_END;

RTEST (relf, ident, RTEST_FAST)
{
  RElfParser * parser;

  r_assert_cmpptr ((parser =
        r_elf_parser_new_from_mem (elf_o, sizeof (elf_o))), !=, NULL);

  r_assert_cmpuint (r_elf_parser_get_class (parser), ==, R_ELF_CLASS64);
  r_assert_cmpuint (r_elf_parser_get_data (parser), ==, R_ELF_DATA2LSB);
  r_assert_cmpuint (r_elf_parser_get_version (parser), ==, R_ELF_VER_CURRENT);
  r_assert_cmpuint (r_elf_parser_get_osabi (parser), ==, R_ELF_OSABI_NONE);
  r_assert_cmpuint (r_elf_parser_get_abi_version (parser), ==, 0);

  r_elf_parser_unref (parser);
}
RTEST_END;

RTEST (relf, ehdr, RTEST_FAST)
{
  RElfParser * parser;
  RElf64EHdr * hdr;

  r_assert_cmpptr ((parser =
        r_elf_parser_new_from_mem (elf_o, sizeof (elf_o))), !=, NULL);

  r_assert_cmpptr (r_elf_parser_get_elf_header (parser), !=, NULL);
  r_assert_cmpptr (r_elf_parser_get_ehdr32 (parser), ==, NULL);
  r_assert_cmpptr ((hdr = r_elf_parser_get_ehdr64 (parser)), !=, NULL);

  r_assert_cmpuint (hdr->type, ==, R_ELF_ETYPE_REL);
  r_assert_cmpuint (hdr->machine, ==, R_ELF_MACHINE_X86_64);
  r_assert_cmpuint (hdr->version, ==, R_ELF_VER_CURRENT);
  r_assert_cmpuint (hdr->entry, ==, 0);
  r_assert_cmpuint (hdr->ehsize, ==, sizeof (RElf64EHdr));
  r_assert_cmpuint (hdr->phoff, ==, 0);
  r_assert_cmpuint (hdr->phentsize, ==, 0);
  r_assert_cmpuint (hdr->phnum, ==, 0);
  r_assert_cmpuint (hdr->shoff, ==, 2832);
  r_assert_cmpuint (hdr->shentsize, ==, 64);
  r_assert_cmpuint (hdr->shnum, ==, 19);
  r_assert_cmpuint (hdr->shstrndx, ==, 16);

  r_elf_parser_unref (parser);
}
RTEST_END;

RTEST (relf, phdr, RTEST_FAST)
{
  RElfParser * parser;
  RElf64PHdr * hdr;

  r_assert_cmpptr ((parser =
        r_elf_parser_new_from_mem (elf_o, sizeof (elf_o))), !=, NULL);

  r_assert_cmpuint (r_elf_parser_prg_header_count (parser), ==, 0);
  r_assert_cmpptr (r_elf_parser_get_prg_header_table (parser), ==, NULL);
  r_assert_cmpptr (r_elf_parser_get_phdr32 (parser, 0), ==, NULL);
  r_assert_cmpptr ((hdr = r_elf_parser_get_phdr64 (parser, 0)), ==, NULL);

  r_elf_parser_unref (parser);
}
RTEST_END;

RTEST (relf, find_shdr, RTEST_FAST)
{
  RElfParser * parser;
  RElf64SHdr * hdr;
  ruint8 * data;
  rsize size;

  r_assert_cmpptr ((parser =
        r_elf_parser_new_from_mem (elf_o, sizeof (elf_o))), !=, NULL);

  r_assert_cmpptr ((hdr = r_elf_parser_find_shdr64 (parser, "foobar", -1)), ==, NULL);
  r_assert_cmpptr ((hdr = r_elf_parser_find_shdr64 (parser, ".text", -1)), !=, NULL);
  r_assert_cmpuint (hdr->type, ==, R_ELF_STYPE_PROGBITS);
  r_assert_cmpstr (r_elf_parser_shdr64_get_name (parser, hdr), ==, ".text");

  r_assert_cmpptr ((hdr = r_elf_parser_find_shdr64 (parser, ".data", -1)), !=, NULL);
  r_assert_cmpuint (hdr->type, ==, R_ELF_STYPE_PROGBITS);
  r_assert_cmpstr (r_elf_parser_shdr64_get_name (parser, hdr), ==, ".data");

  r_assert_cmpptr ((data = r_elf_parser_find_section_data (parser,
          ".data", -1, &size)), !=, NULL);
  r_assert_cmpuint (size, ==, 8);
  r_assert_cmpptr ((data = r_elf_parser_find_section_data (parser,
          ".text", -1, &size)), !=, NULL);
  r_assert_cmpuint (size, ==, 323);

  r_elf_parser_unref (parser);
}
RTEST_END;

RTEST (relf, shdr, RTEST_FAST)
{
  RElfParser * parser;
  RElf64SHdr * hdr;

  r_assert_cmpptr ((parser =
        r_elf_parser_new_from_mem (elf_o, sizeof (elf_o))), !=, NULL);

  r_assert_cmpuint (r_elf_parser_section_header_count (parser), ==, 19);
  r_assert_cmpuint (r_elf_parser_strtbl_idx (parser), ==, 16);
  r_assert_cmpptr (r_elf_parser_get_section_header_table (parser), !=, NULL);
  r_assert_cmpptr (r_elf_parser_get_shdr32 (parser, 0), ==, NULL);
  r_assert_cmpptr ((hdr = r_elf_parser_get_shdr64 (parser, 19)), ==, NULL);
  r_assert_cmpptr ((hdr = r_elf_parser_get_shdr64 (parser, 0)), !=, NULL);
  r_assert_cmpuint (hdr->type, ==, R_ELF_STYPE_NULL); /* Inactive section */

  r_assert_cmpptr ((hdr = r_elf_parser_get_shdr64 (parser, 1)), !=, NULL);
  r_assert_cmpuint (hdr->type, ==, R_ELF_STYPE_PROGBITS);
  r_assert_cmpstr (r_elf_parser_shdr64_get_name (parser, hdr), ==, ".text");

  r_elf_parser_unref (parser);
}
RTEST_END;

RTEST (relf, strtbl, RTEST_FAST)
{
  RElfParser * parser;
  RElf64SHdr * hdr;
  rpointer data;
  rsize size;

  r_assert_cmpptr ((parser =
        r_elf_parser_new_from_mem (elf_o, sizeof (elf_o))), !=, NULL);
  r_assert_cmpptr (r_elf_parser_get_strtbl32 (parser), ==, NULL);
  r_assert_cmpptr ((hdr = r_elf_parser_get_strtbl64 (parser)), !=, NULL);

  r_assert_cmpuint (hdr->name, ==, 17);
  r_assert_cmpuint (hdr->type, ==, R_ELF_STYPE_STRTAB);
  r_assert_cmpuint (hdr->flags, ==, 0);
  r_assert_cmpuint (hdr->addr, ==, 0);
  r_assert_cmpuint (hdr->offset, ==, 936);
  r_assert_cmpuint (hdr->size, ==, 159);
  r_assert_cmpuint (hdr->link, ==, 0);
  r_assert_cmpuint (hdr->info, ==, 0);
  r_assert_cmpuint (hdr->addralign, ==, 1);
  r_assert_cmpuint (hdr->entsize, ==, 0);
  r_assert_cmpstr (r_elf_parser_strtbl_get_str (parser, hdr->name), ==, ".shstrtab");
  r_assert_cmpstr (r_elf_parser_shdr64_get_name (parser, hdr), ==, ".shstrtab");
  r_assert_cmpptr ((data = r_elf_parser_shdr64_get_data (parser, hdr, &size)), !=, NULL);
  r_assert_cmpmemsize (data, size, ==, elf_o + hdr->offset, hdr->size);

  /* Index past the end of the strtab must not return an OOB pointer. */
  r_assert_cmpptr (r_elf_parser_strtbl64_get_str (parser, hdr, hdr->size), ==, NULL);
  r_assert_cmpptr (r_elf_parser_strtbl64_get_str (parser, hdr, RUINT64_MAX), ==, NULL);

  r_elf_parser_unref (parser);
}
RTEST_END;

RTEST (relf, symtbl, RTEST_FAST)
{
  RElfParser * parser;
  RElf64SHdr * hdr;
  RElf64Sym * sym;
  rsize size;

  r_assert_cmpptr ((parser =
        r_elf_parser_new_from_mem (elf_o, sizeof (elf_o))), !=, NULL);

  r_assert_cmpptr ((hdr = r_elf_parser_get_shdr64 (parser, 17)), !=, NULL);
  r_assert_cmpuint (hdr->type, ==, R_ELF_STYPE_SYMTAB);
  r_assert_cmpstr (r_elf_parser_shdr64_get_name (parser, hdr), ==, ".symtab");
  r_assert_cmpuint (hdr->flags, ==, 0);
  r_assert_cmpuint (hdr->addr, ==, 0);
  r_assert_cmpuint (hdr->offset, ==, 1096);
  r_assert_cmpuint (hdr->size, ==, 600);
  r_assert_cmpuint (hdr->link, ==, 18);
  r_assert_cmpuint (hdr->info, ==, 15);
  r_assert_cmpuint (hdr->addralign, ==, 8);
  r_assert_cmpuint (hdr->entsize, ==, sizeof (RElf64Sym));

  r_assert_cmpuint (r_elf_parser_symtbl64_sym_count (parser, hdr), ==, 25);
  r_assert_cmpptr ((sym = r_elf_parser_symtbl64_get_sym (parser, hdr, 0)), !=, NULL);

  /* first symbol (idx 0) is undefined! */
  r_assert_cmpuint (sym->name, ==, 0);
  r_assert_cmpuint (sym->value, ==, 0);
  r_assert_cmpuint (sym->size, ==, 0);
  r_assert_cmpuint (sym->info, ==, 0);
  r_assert_cmpuint (sym->other, ==, 0);
  r_assert_cmpuint (sym->shndx, ==, 0);

  r_assert_cmpptr ((sym = r_elf_parser_symtbl64_get_sym (parser, hdr, 4)), !=, NULL);
  r_assert_cmpuint (sym->name, ==, 0);
  r_assert_cmpuint (sym->value, ==, 0);
  r_assert_cmpuint (sym->size, ==, 0);
  r_assert_cmpuint (R_ELF_SYMINFO_BIND (sym->info), ==, R_ELF_SYMBIND_LOCAL);
  r_assert_cmpuint (R_ELF_SYMINFO_TYPE (sym->info), ==, R_ELF_SYMTYPE_SECTION);
  r_assert_cmpuint (sym->other, ==, R_ELF_SYMOTHER_DEFAULT);
  r_assert_cmpuint (sym->shndx, ==, 5);

  /* First non LOCAL symbol */
  r_assert_cmpptr ((sym = r_elf_parser_symtbl64_get_sym (parser, hdr, hdr->info)), !=, NULL);
  r_assert_cmpuint (sym->name, ==, 47);
  r_assert_cmpstr (r_elf_parser_symtbl64_sym64_get_name (parser, hdr, sym),
      ==, "_r_test_mark_position");
  r_assert_cmpuint (sym->value, ==, 0);
  r_assert_cmpuint (sym->size, ==, 0);
  r_assert_cmpuint (R_ELF_SYMINFO_BIND (sym->info), ==, R_ELF_SYMBIND_GLOBAL);
  r_assert_cmpuint (R_ELF_SYMINFO_TYPE (sym->info), ==, R_ELF_SYMTYPE_NOTYPE);
  r_assert_cmpuint (sym->other, ==, R_ELF_SYMOTHER_DEFAULT);
  r_assert_cmpuint (sym->shndx, ==, 0);

  /* GLOBAL data/object symbol (hidden) */
  r_assert_cmpptr ((sym = r_elf_parser_symtbl64_get_sym (parser, hdr, 24)), !=, NULL);
  r_assert_cmpstr (r_elf_parser_symtbl64_sym64_get_name (parser, hdr, sym),
      ==, "__rtest_rrand_prng_data");
  r_assert_cmpuint (sym->value, ==, 0);
  r_assert_cmpuint (sym->size, ==, 128);
  r_assert_cmpuint (R_ELF_SYMINFO_BIND (sym->info), ==, R_ELF_SYMBIND_GLOBAL);
  r_assert_cmpuint (R_ELF_SYMINFO_TYPE (sym->info), ==, R_ELF_SYMTYPE_OBJECT);
  r_assert_cmpuint (sym->other, ==, R_ELF_SYMOTHER_HIDDEN);
  r_assert_cmpuint (sym->shndx, ==, 10);
  r_assert_cmpptr (r_elf_parser_symtbl64_sym64_get_data (parser, hdr, sym, &size), ==,
      r_elf_parser_shdr64_get_data (parser, r_elf_parser_get_shdr64 (parser, sym->shndx), NULL));
  r_assert_cmpuint (size, ==, sym->size);

  r_elf_parser_unref (parser);
}
RTEST_END;

RTEST (relf, find_shdr_by_type, RTEST_FAST)
{
  /* The test ELF has a SYMTAB at idx 17, a RELA at idx 11, and a
   * STRTAB at idx 18 (linked from symtab).  find_shdr64_by_type
   * should return the first section of each type. */
  RElfParser * parser;
  RElf64SHdr * shdr;

  r_assert_cmpptr ((parser =
        r_elf_parser_new_from_mem (elf_o, sizeof (elf_o))), !=, NULL);

  r_assert_cmpptr ((shdr = r_elf_parser_find_shdr64_by_type (parser,
        R_ELF_STYPE_SYMTAB)), !=, NULL);
  r_assert_cmpstr (r_elf_parser_shdr64_get_name (parser, shdr), ==, ".symtab");
  r_assert_cmpptr (shdr, ==, r_elf_parser_get_shdr64 (parser, 17));

  r_assert_cmpptr ((shdr = r_elf_parser_find_shdr64_by_type (parser,
        R_ELF_STYPE_RELA)), !=, NULL);
  r_assert_cmpuint (shdr->type, ==, R_ELF_STYPE_RELA);

  /* No section of this type -> NULL. */
  r_assert_cmpptr (r_elf_parser_find_shdr64_by_type (parser,
        R_ELF_STYPE_DYNAMIC), ==, NULL);

  /* 32-bit lookup on a 64-bit ELF returns NULL too. */
  r_assert_cmpptr (r_elf_parser_find_shdr32_by_type (parser,
        R_ELF_STYPE_SYMTAB), ==, NULL);

  r_elf_parser_unref (parser);
}
RTEST_END;

RTEST (relf, symtbl_find_by_name, RTEST_FAST)
{
  /* Walk the symtab section and resolve a known symbol name to the
   * exact entry that index lookup returns; verify the index-25 sym
   * "__rtest_rrand_prng_data" and the global hidden marker symbol
   * "_r_test_mark_position" round-trip cleanly. */
  RElfParser * parser;
  RElf64SHdr * hdr;
  RElf64Sym * sym;

  r_assert_cmpptr ((parser =
        r_elf_parser_new_from_mem (elf_o, sizeof (elf_o))), !=, NULL);
  r_assert_cmpptr ((hdr = r_elf_parser_get_shdr64 (parser, 17)), !=, NULL);

  /* Match via -1 (strlen) and via explicit size. */
  r_assert_cmpptr ((sym = r_elf_parser_symtbl64_find_sym_by_name (parser, hdr,
        R_STR_WITH_SIZE_ARGS ("__rtest_rrand_prng_data"))), !=, NULL);
  r_assert_cmpptr (sym, ==, r_elf_parser_symtbl64_get_sym (parser, hdr, 24));

  r_assert_cmpptr ((sym = r_elf_parser_symtbl64_find_sym_by_name (parser, hdr,
        "_r_test_mark_position", -1)), !=, NULL);
  r_assert_cmpstr (r_elf_parser_symtbl64_sym64_get_name (parser, hdr, sym),
      ==, "_r_test_mark_position");

  /* Unknown name returns NULL. */
  r_assert_cmpptr (r_elf_parser_symtbl64_find_sym_by_name (parser, hdr,
        R_STR_WITH_SIZE_ARGS ("definitely_not_here")), ==, NULL);

  /* NULL inputs are rejected. */
  r_assert_cmpptr (r_elf_parser_symtbl64_find_sym_by_name (NULL, hdr,
        R_STR_WITH_SIZE_ARGS ("anything")), ==, NULL);
  r_assert_cmpptr (r_elf_parser_symtbl64_find_sym_by_name (parser, NULL,
        R_STR_WITH_SIZE_ARGS ("anything")), ==, NULL);
  r_assert_cmpptr (r_elf_parser_symtbl64_find_sym_by_name (parser, hdr,
        NULL, 0), ==, NULL);

  r_elf_parser_unref (parser);
}
RTEST_END;

RTEST (relf, relocation, RTEST_FAST)
{
  RElfParser * parser;
  RElf64SHdr * hdr, * symtbl = NULL;
  RElf64Rela * rela;
  RElf64Sym * sym;

  r_assert_cmpptr ((parser =
        r_elf_parser_new_from_mem (elf_o, sizeof (elf_o))), !=, NULL);

  r_assert_cmpptr ((hdr = r_elf_parser_get_shdr64 (parser, 11)), !=, NULL);
  r_assert_cmpuint (hdr->type, ==, R_ELF_STYPE_RELA);
  r_assert_cmpstr (r_elf_parser_shdr64_get_name (parser, hdr), ==, ".rela.rtest");
  r_assert_cmpuint (hdr->flags, ==, R_ELF_SFLAGS_INFO_LINK);
  r_assert_cmpuint (hdr->addr, ==, 0);
  r_assert_cmpuint (hdr->offset, ==, 2736);
  r_assert_cmpuint (hdr->size, ==, 72);
  r_assert_cmpuint (hdr->link, ==, 17);
  r_assert_cmpuint (hdr->info, ==, 10);
  r_assert_cmpuint (hdr->addralign, ==, 8);
  r_assert_cmpuint (hdr->entsize, ==, sizeof (RElf64Rela));

  r_assert_cmpuint (r_elf_parser_relatbl64_rela_count (parser, hdr), ==, 3);
  r_assert_cmpptr ((rela = r_elf_parser_relatbl64_get_rela (parser, hdr, 0)), !=, NULL);

  r_assert_cmpuint (rela->offset, ==, 8);
  r_assert_cmpuint (R_ELF64_RELINFO_SYM (rela->info), ==, 5);
  r_assert_cmpuint (R_ELF64_RELINFO_TYPE (rela->info), ==, R_ELF_RELTYPE_X86_64_64);
  r_assert_cmpuint (rela->addend, ==, 73);
  r_assert_cmpptr ((sym = r_elf_parser_rela64_get_sym (parser, hdr, rela, &symtbl)), !=, NULL);
  r_assert_cmpptr (symtbl, !=, NULL);
  r_assert_cmpuint (R_ELF_SYMINFO_BIND (sym->info), ==, R_ELF_SYMBIND_LOCAL);
  r_assert_cmpuint (R_ELF_SYMINFO_TYPE (sym->info), ==, R_ELF_SYMTYPE_SECTION);
  r_assert_cmpuint (sym->other, ==, R_ELF_SYMOTHER_DEFAULT);
  r_assert_cmpuint (sym->shndx, ==, 6);
  r_assert_cmpstr ("rrand", ==,
      (rchar *)r_elf_parser_symtbl64_sym64_get_data (parser,
        symtbl, sym, NULL) + rela->addend);
  r_assert_cmpptr (r_elf_parser_rela64_get_dst (parser, hdr, rela), ==,
      (ruint8 *)r_elf_parser_shdr64_get_data_by_idx (parser, hdr->info, NULL) + rela->offset);

  r_elf_parser_unref (parser);
}
RTEST_END;

