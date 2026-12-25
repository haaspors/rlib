#include <stddef.h>
#include <rlib/rbinfmt.h>
#include "pe32.inc"
#include "pe32plus.inc"

static ruint8 bad_pe[] = { 0xae, 0xfa, 0xed, 0xfe, 0x07, 0x00, 0x00, 0x00 };

RTEST (rpe, is_valid, RTEST_FAST)
{
  r_assert (!r_pe_image_is_valid (bad_pe));
  r_assert (r_pe_image_is_valid (pe_32_tiny));
  r_assert (r_pe_image_is_valid (pe_32p_tiny));
}
RTEST_END;

RTEST (rpe, pe32_magic, RTEST_FAST)
{
  r_assert_cmpuint (r_pe_image_pe32_magic (bad_pe), ==, 0);
  r_assert_cmpuint (r_pe_image_pe32_magic (pe_32_tiny), ==, R_PE_PE32_MAGIC);
  r_assert_cmpuint (r_pe_image_pe32_magic (pe_32p_tiny), ==, R_PE_PE32PLUS_MAGIC);
}
RTEST_END;

RTEST (rpe, image_size, RTEST_FAST)
{
  r_assert_cmphex (r_pe_image_size (bad_pe), ==, 0);
  r_assert_cmphex (r_pe_image_size (pe_32_tiny), ==, sizeof (pe_32_tiny));
  r_assert_cmphex (r_pe_image_size (pe_32p_tiny), ==, 0x40); /* smallest value */
}
RTEST_END;

RTEST (rpe, image_calc_size, RTEST_FAST)
{
  /* calc_size walks the section table rather than reading size_image
   * out of the optional header, so it reflects the actual on-disk
   * extent.  For the tiny PE32 with one .text section at file offset
   * 464 of length 4 the disk image ends at 468 == sizeof (pe_32_tiny). */
  r_assert_cmphex (r_pe_image_calc_size (NULL), ==, 0);
  r_assert_cmphex (r_pe_image_calc_size (bad_pe), ==, 0);
  r_assert_cmphex (r_pe_image_calc_size (pe_32_tiny), ==, sizeof (pe_32_tiny));
}
RTEST_END;

RTEST (rpeparser, oversize_lfanew, RTEST_FAST)
{
  /* DOS header with valid magic but lfanew pointing far past the buffer
   * must be rejected without dereferencing the bogus pointer. */
  ruint8 evil[sizeof (RPeDosHdr)] = { 0 };
  RPeDosHdr * dos = (RPeDosHdr *)evil;

  dos->magic = RUINT16_TO_LE (R_PE_DOS_MAGIC);
  dos->lfanew = RUINT32_TO_LE (0xFFFFFFFF);

  r_assert_cmpptr (r_pe_parser_new_from_mem (evil, sizeof (evil)), ==, NULL);
}
RTEST_END;

RTEST (rpeparser, truncated_optional_hdr, RTEST_FAST)
{
  /* An image without sections that ends anywhere in its optional header; each
   * on the heap at its own size, so that reading on is an error. */
  const rsize off = r_load_le32 (&pe_32_tiny[offsetof (RPeDosHdr, lfanew)]);
  const rsize full = off + sizeof (RPe32ImageHdr);
  const rsize dirs = MIN (16, r_load_le32 (&pe_32_tiny[off + offsetof (RPe32ImageHdr, winopt.number_rva_and_sizes)]));
  rsize size, i;

  for (size = off + sizeof (RPeImageHdr); size <= full; size++) {
    ruint8 * mem;
    RPeParser * parser;

    r_assert_cmpptr ((mem = r_memdup (pe_32_tiny, size)), !=, NULL);
    r_store_le16 (&mem[off + offsetof (RPeImageHdr, coff.nsect)], 0);
    r_store_le16 (&mem[off + offsetof (RPeImageHdr, coff.size_opthdr)], 0);
    r_assert_cmpptr ((parser = r_pe_parser_new_from_mem (mem, size)), !=, NULL);

    r_assert_cmphex (r_pe_parser_get_pe32_magic (parser), ==,
        size < off + offsetof (RPe32ImageHdr, winopt) ? 0 : R_PE_PE32_MAGIC);
    r_assert_cmpint (r_pe_parser_get_pe32_image_hdr (parser) != NULL, ==,
        size >= off + offsetof (RPe32ImageHdr, datadir) + dirs * sizeof (RPeDataDirectory));
    for (i = 0; i < R_PE_DATA_DIR_ZERO; i++)
      r_assert_cmpptr (r_pe_parser_get_section_hdr_by_data_dir (parser, (RPeDataDirEntry)i), ==, NULL);

    r_pe_parser_unref (parser);
    r_free (mem);
  }
}
RTEST_END;

RTEST (rpeparser, pe32_from_mem, RTEST_FAST)
{
  RPeParser * parser;

  r_assert_cmpptr (r_pe_parser_new_from_mem (bad_pe, sizeof (bad_pe)), ==, NULL);
  r_assert_cmpptr ((parser =
        r_pe_parser_new_from_mem (pe_32_tiny, sizeof (pe_32_tiny))), !=, NULL);

  r_assert_cmphex (r_pe_parser_get_machine (parser), ==, R_PE_MACHINE_I386);
  r_assert_cmpuint (r_pe_parser_get_section_count (parser), ==, 1);
  r_assert_cmphex (r_pe_parser_get_time_date_stamp (parser), ==, 0x4545BE5D);
  r_assert_cmphex (r_pe_parser_get_ptr_symbol_table (parser), ==, 0x0);
  r_assert_cmpuint (r_pe_parser_get_symbol_count (parser), ==, 0);
  r_assert_cmphex (r_pe_parser_get_size_opt_hdr (parser), ==,
      sizeof (RPeOptHdr) + sizeof (RPe32WinOptHdr) + sizeof (RPeDataDirectory) * 16);
  r_assert_cmphex (r_pe_parser_get_characteristics (parser), ==,
      R_PE_FILE_RELOCS_STRIPPED | R_PE_FILE_EXECUTABLE_IMAGE |
      R_PE_FILE_32BIT_MACHINE);

  r_assert_cmphex (r_pe_parser_get_pe32_magic (parser), ==, R_PE_PE32_MAGIC);
  r_pe_parser_unref (parser);
}
RTEST_END;

RTEST (rpeparser, pe32plus_from_mem, RTEST_FAST)
{
  RPeParser * parser;

  r_assert_cmpptr ((parser =
        r_pe_parser_new_from_mem (pe_32p_tiny, sizeof (pe_32p_tiny))), !=, NULL);

  r_assert_cmphex (r_pe_parser_get_machine (parser), ==, R_PE_MACHINE_AMD64);
  r_assert_cmpuint (r_pe_parser_get_section_count (parser), ==, 0);
  r_assert_cmphex (r_pe_parser_get_time_date_stamp (parser), ==, 0x72700000);
  r_assert_cmphex (r_pe_parser_get_ptr_symbol_table (parser), ==, 0x66746e69);
  r_assert_cmpuint (r_pe_parser_get_symbol_count (parser), ==, 0);
  r_assert_cmphex (r_pe_parser_get_size_opt_hdr (parser), ==, 0);
  r_assert_cmphex (r_pe_parser_get_characteristics (parser), ==,
      R_PE_FILE_EXECUTABLE_IMAGE | R_PE_FILE_32BIT_MACHINE);

  r_assert_cmphex (r_pe_parser_get_pe32_magic (parser), ==, R_PE_PE32PLUS_MAGIC);
  r_pe_parser_unref (parser);
}
RTEST_END;

/* An image without sections, where all bytes of the optional header differ from the next. */
static RPeParser *
r_test_pe_parser_new (ruint8 * mem, rsize size, ruint16 magic, rsize nentries)
{
  const rsize off = sizeof (RPeDosHdr);
  rsize i;

  r_memclear (mem, off + sizeof (RPeImageHdr));
  for (i = off + sizeof (RPeImageHdr); i < size; i++)
    mem[i] = (ruint8)i;
  r_store_le16 (mem, R_PE_DOS_MAGIC);
  r_store_le32 (&mem[offsetof (RPeDosHdr, lfanew)], (ruint32)off);
  r_store_le32 (&mem[off], R_PE_IMAGE_MAGIC);
  r_store_le16 (&mem[off + sizeof (RPeImageHdr)], magic);
  r_store_le32 (&mem[off + nentries], 16);

  return r_pe_parser_new_from_mem (mem, size);
}

RTEST (rpeparser, optional_hdr_fields, RTEST_FAST)
{
  const rsize off = sizeof (RPeDosHdr);
  RPeParser * parser;

  {
    ruint8 mem[sizeof (RPeDosHdr) + sizeof (RPe32ImageHdr)];
    const RPe32ImageHdr * hdr;

    r_assert_cmpptr ((parser = r_test_pe_parser_new (mem, sizeof (mem), R_PE_PE32_MAGIC,
            offsetof (RPe32ImageHdr, winopt.number_rva_and_sizes))), !=, NULL);
    r_assert_cmpptr ((hdr = r_pe_parser_get_pe32_image_hdr (parser)), !=, NULL);
    r_assert_cmphex (hdr->opt.size_code, ==, r_load_le32 (&mem[off + offsetof (RPe32ImageHdr, opt.size_code)]));
    r_assert_cmphex (hdr->opt.addr_entrypoint, ==, r_load_le32 (&mem[off + offsetof (RPe32ImageHdr, opt.addr_entrypoint)]));
    r_assert_cmphex (hdr->winopt.image_base, ==, r_load_le32 (&mem[off + offsetof (RPe32ImageHdr, winopt.image_base)]));
    r_assert_cmphex (hdr->winopt.file_alignment, ==, r_load_le32 (&mem[off + offsetof (RPe32ImageHdr, winopt.file_alignment)]));
    r_assert_cmphex (hdr->winopt.major_os_ver, ==, r_load_le16 (&mem[off + offsetof (RPe32ImageHdr, winopt.major_os_ver)]));
    r_assert_cmphex (hdr->winopt.minor_subsystem_ver, ==, r_load_le16 (&mem[off + offsetof (RPe32ImageHdr, winopt.minor_subsystem_ver)]));
    r_assert_cmphex (hdr->winopt.size_image, ==, r_load_le32 (&mem[off + offsetof (RPe32ImageHdr, winopt.size_image)]));
    r_assert_cmphex (hdr->winopt.checksum, ==, r_load_le32 (&mem[off + offsetof (RPe32ImageHdr, winopt.checksum)]));
    r_assert_cmphex (hdr->winopt.subsystem, ==, r_load_le16 (&mem[off + offsetof (RPe32ImageHdr, winopt.subsystem)]));
    r_assert_cmphex (hdr->winopt.dll_characteristics, ==, r_load_le16 (&mem[off + offsetof (RPe32ImageHdr, winopt.dll_characteristics)]));
    r_assert_cmphex (hdr->winopt.size_stack_reserve, ==, r_load_le32 (&mem[off + offsetof (RPe32ImageHdr, winopt.size_stack_reserve)]));
    r_assert_cmphex (hdr->winopt.loader_flags, ==, r_load_le32 (&mem[off + offsetof (RPe32ImageHdr, winopt.loader_flags)]));
    r_assert_cmphex (hdr->datadir[R_PE_DATA_DIR_EXPORT].vmaddr, ==, r_load_le32 (&mem[off + offsetof (RPe32ImageHdr, datadir[R_PE_DATA_DIR_EXPORT].vmaddr)]));
    r_assert_cmphex (hdr->datadir[R_PE_DATA_DIR_CERT].size, ==, r_load_le32 (&mem[off + offsetof (RPe32ImageHdr, datadir[R_PE_DATA_DIR_CERT].size)]));
    r_pe_parser_unref (parser);
  }
  {
    ruint8 mem[sizeof (RPeDosHdr) + sizeof (RPe32PlusImageHdr)];
    const RPe32PlusImageHdr * hdr;

    r_assert_cmpptr ((parser = r_test_pe_parser_new (mem, sizeof (mem), R_PE_PE32PLUS_MAGIC,
            offsetof (RPe32PlusImageHdr, winopt.number_rva_and_sizes))), !=, NULL);
    r_assert_cmpptr ((hdr = r_pe_parser_get_pe32p_image_hdr (parser)), !=, NULL);
    r_assert_cmphex (hdr->opt.size_code, ==, r_load_le32 (&mem[off + offsetof (RPe32PlusImageHdr, opt.size_code)]));
    r_assert_cmphex (hdr->opt.addr_entrypoint, ==, r_load_le32 (&mem[off + offsetof (RPe32PlusImageHdr, opt.addr_entrypoint)]));
    r_assert_cmphex (hdr->winopt.image_base, ==, r_load_le64 (&mem[off + offsetof (RPe32PlusImageHdr, winopt.image_base)]));
    r_assert_cmphex (hdr->winopt.file_alignment, ==, r_load_le32 (&mem[off + offsetof (RPe32PlusImageHdr, winopt.file_alignment)]));
    r_assert_cmphex (hdr->winopt.major_os_ver, ==, r_load_le16 (&mem[off + offsetof (RPe32PlusImageHdr, winopt.major_os_ver)]));
    r_assert_cmphex (hdr->winopt.minor_subsystem_ver, ==, r_load_le16 (&mem[off + offsetof (RPe32PlusImageHdr, winopt.minor_subsystem_ver)]));
    r_assert_cmphex (hdr->winopt.size_image, ==, r_load_le32 (&mem[off + offsetof (RPe32PlusImageHdr, winopt.size_image)]));
    r_assert_cmphex (hdr->winopt.checksum, ==, r_load_le32 (&mem[off + offsetof (RPe32PlusImageHdr, winopt.checksum)]));
    r_assert_cmphex (hdr->winopt.subsystem, ==, r_load_le16 (&mem[off + offsetof (RPe32PlusImageHdr, winopt.subsystem)]));
    r_assert_cmphex (hdr->winopt.dll_characteristics, ==, r_load_le16 (&mem[off + offsetof (RPe32PlusImageHdr, winopt.dll_characteristics)]));
    r_assert_cmphex (hdr->winopt.size_stack_reserve, ==, r_load_le64 (&mem[off + offsetof (RPe32PlusImageHdr, winopt.size_stack_reserve)]));
    r_assert_cmphex (hdr->winopt.size_heap_commit, ==, r_load_le64 (&mem[off + offsetof (RPe32PlusImageHdr, winopt.size_heap_commit)]));
    r_assert_cmphex (hdr->winopt.loader_flags, ==, r_load_le32 (&mem[off + offsetof (RPe32PlusImageHdr, winopt.loader_flags)]));
    r_assert_cmphex (hdr->datadir[R_PE_DATA_DIR_EXPORT].vmaddr, ==, r_load_le32 (&mem[off + offsetof (RPe32PlusImageHdr, datadir[R_PE_DATA_DIR_EXPORT].vmaddr)]));
    r_assert_cmphex (hdr->datadir[R_PE_DATA_DIR_CERT].size, ==, r_load_le32 (&mem[off + offsetof (RPe32PlusImageHdr, datadir[R_PE_DATA_DIR_CERT].size)]));
    r_pe_parser_unref (parser);
  }
}
RTEST_END;

RTEST (rpeparser, get_section_by_idx, RTEST_FAST)
{
  RPeParser * parser;
  RPeSectionHdr * sec;

  r_assert_cmpptr ((parser =
        r_pe_parser_new_from_mem (pe_32_tiny, sizeof (pe_32_tiny))), !=, NULL);

  r_assert_cmpuint (r_pe_parser_get_section_count (parser), ==, 1);
  r_assert_cmpptr (r_pe_parser_get_section_hdr_by_idx (parser, 1), ==, NULL);

  r_assert_cmpptr ((sec = r_pe_parser_get_section_hdr_by_idx (parser, 0)), !=, NULL);
  r_assert_cmpstr (sec->name, ==, ".text");
  r_assert_cmpuint (sec->vmaddr, ==, 464);
  r_assert_cmpuint (sec->size_raw_data, ==, 4);
  r_assert_cmpuint (sec->ptr_raw_data, ==, 464);
  r_assert_cmpuint (sec->ptr_relocs, ==, 0);
  r_assert_cmpuint (sec->ptr_linenos, ==, 0);
  r_assert_cmpuint (sec->nrelocs, ==, 0);
  r_assert_cmpuint (sec->nlinenos, ==, 0);
  r_assert_cmphex (sec->characteristics, ==,
      R_PE_SCN_CNT_CODE | R_PE_SCN_MEM_EXECUTE | R_PE_SCN_MEM_READ);

  r_pe_parser_unref (parser);

  r_assert_cmpptr ((parser =
        r_pe_parser_new_from_mem (pe_32p_tiny, sizeof (pe_32p_tiny))), !=, NULL);
  r_assert_cmpuint (r_pe_parser_get_section_count (parser), ==, 0);
  r_assert_cmpptr (r_pe_parser_get_section_hdr_by_idx (parser, 0), ==, NULL);
  r_pe_parser_unref (parser);
}
RTEST_END;

RTEST (rpeparser, get_section_by_name, RTEST_FAST)
{
  RPeParser * parser;
  RPeSectionHdr * sec;

  /* NULL inputs should not crash. */
  r_assert_cmpptr (r_pe_parser_get_section_hdr_by_name (NULL,
        R_STR_WITH_SIZE_ARGS (".text")), ==, NULL);

  r_assert_cmpptr ((parser =
        r_pe_parser_new_from_mem (pe_32_tiny, sizeof (pe_32_tiny))), !=, NULL);

  r_assert_cmpptr (r_pe_parser_get_section_hdr_by_name (parser,
        NULL, 0), ==, NULL);
  r_assert_cmpptr (r_pe_parser_get_section_hdr_by_name (parser,
        R_STR_WITH_SIZE_ARGS (".foobar")), ==, NULL);
  r_assert_cmpptr ((sec = r_pe_parser_get_section_hdr_by_name (parser,
          R_STR_WITH_SIZE_ARGS (".text"))), !=, NULL);
  r_assert_cmpstr (sec->name, ==, ".text");

  r_pe_parser_unref (parser);
}
RTEST_END;

RTEST (rpeparser, get_section_by_full_name, RTEST_FAST)
{
  /* A name of eight bytes has no terminator. */
  static const rchar full[] = ".textbss";
  ruint8 mut[sizeof (pe_32_tiny)];
  RPeParser * parser;
  RPeSectionHdr * sec;

  r_memcpy (mut, pe_32_tiny, sizeof (pe_32_tiny));
  r_assert_cmpptr ((parser = r_pe_parser_new_from_mem (mut, sizeof (mut))), !=, NULL);
  r_assert_cmpptr ((sec = r_pe_parser_get_section_hdr_by_idx (parser, 0)), !=, NULL);
  r_memcpy (sec->name, full, sizeof (sec->name));

  r_assert_cmpptr (r_pe_parser_get_section_hdr_by_name (parser, full, -1), ==, sec);
  r_assert_cmpptr (r_pe_parser_get_section_hdr_by_name (parser, ".textbs", -1), ==, NULL);
  r_assert_cmpptr (r_pe_parser_get_section_hdr_by_name (parser, ".textbss2", -1), ==, NULL);

  r_pe_parser_unref (parser);
}
RTEST_END;

/* A section can end where the addresses do. */
RTEST (rpeparser, section_at_the_top, RTEST_FAST)
{
  RPeParser * parser;
  RPeSectionHdr * sec;
  RPe32ImageHdr * hdr;
  ruint8 * mem;

  r_assert_cmpptr ((mem = r_memdup (pe_32_tiny, sizeof (pe_32_tiny))), !=, NULL);
  r_assert_cmpptr ((parser = r_pe_parser_new_from_mem (mem, sizeof (pe_32_tiny))), !=, NULL);
  r_assert_cmpptr ((hdr = r_pe_parser_get_pe32_image_hdr (parser)), !=, NULL);
  r_assert_cmpptr ((sec = r_pe_parser_get_section_hdr_by_idx (parser, 0)), !=, NULL);
  sec->vmaddr = 0xfffff000;
  sec->vmsize = 0x1000;

  hdr->datadir[R_PE_DATA_DIR_EXPORT].vmaddr = RUINT32_MAX;
  r_assert_cmpptr (r_pe_parser_get_section_hdr_by_data_dir (parser, R_PE_DATA_DIR_EXPORT), ==, sec);
  hdr->datadir[R_PE_DATA_DIR_EXPORT].vmaddr = 0xffffefff;
  r_assert_cmpptr (r_pe_parser_get_section_hdr_by_data_dir (parser, R_PE_DATA_DIR_EXPORT), ==, NULL);
  r_pe_parser_unref (parser);
  r_free (mem);
}
RTEST_END;

RTEST (rpeparser, get_section_by_data_dir, RTEST_FAST)
{
  /* Drive r_pe_parser_get_section_hdr_by_data_dir against the tiny
   * PE32 image: zero out the datadir to verify "no entry -> NULL",
   * then point the EXPORT entry at an RVA inside the .text section
   * (vmaddr=464, vmsize=4) and expect the lookup to return .text. */
  ruint8 mut[sizeof (pe_32_tiny)];
  RPeParser * parser;
  RPe32ImageHdr * hdr;
  RPeSectionHdr * sec;

  r_memcpy (mut, pe_32_tiny, sizeof (pe_32_tiny));
  r_assert_cmpptr ((parser =
        r_pe_parser_new_from_mem (mut, sizeof (mut))), !=, NULL);
  r_assert_cmpptr ((hdr = r_pe_parser_get_pe32_image_hdr (parser)), !=, NULL);

  /* All datadirs zero -> nothing to map. */
  r_assert_cmpptr (r_pe_parser_get_section_hdr_by_data_dir (parser,
        R_PE_DATA_DIR_EXPORT), ==, NULL);

  /* Point EXPORT into the .text section's vmaddr range. */
  hdr->datadir[R_PE_DATA_DIR_EXPORT].vmaddr = 466;
  hdr->datadir[R_PE_DATA_DIR_EXPORT].size = 1;
  r_assert_cmpptr ((sec = r_pe_parser_get_section_hdr_by_data_dir (parser,
          R_PE_DATA_DIR_EXPORT)), !=, NULL);
  r_assert_cmpstr (sec->name, ==, ".text");

  /* Other entries still empty. */
  r_assert_cmpptr (r_pe_parser_get_section_hdr_by_data_dir (parser,
        R_PE_DATA_DIR_IMPORT), ==, NULL);

  /* RVA outside any section is unmapped. */
  hdr->datadir[R_PE_DATA_DIR_IMPORT].vmaddr = 0x80000000;
  hdr->datadir[R_PE_DATA_DIR_IMPORT].size = 1;
  r_assert_cmpptr (r_pe_parser_get_section_hdr_by_data_dir (parser,
        R_PE_DATA_DIR_IMPORT), ==, NULL);

  /* Out-of-range index returns NULL rather than reading past the array. */
  r_assert_cmpptr (r_pe_parser_get_section_hdr_by_data_dir (parser,
        R_PE_DATA_DIR_ZERO), ==, NULL);

  r_pe_parser_unref (parser);
}
RTEST_END;

