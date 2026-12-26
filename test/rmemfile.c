#include <rlib/rlib.h>
#include "needs.h"

#include <stdio.h>
#ifdef R_OS_UNIX
#include <unistd.h>
#endif

FILES_RTEST (rmemfile, read, RTEST_FAST | RTEST_SYSTEM)
{
  static const rchar testdata[] = "foobarfoobar";
  RMemFile * f, * f1;
  RIOHandle handle;
  rchar * tmpfile = NULL;

  r_assert_cmpptr ((f = r_mem_file_new ("/foo/bar/BADGER", R_MEM_PROT_READ, FALSE)), ==, NULL);

  /********/
  /* Generate tmp file to read from */
  /********/
  r_assert ((handle = r_io_open_tmp (NULL, NULL, &tmpfile)) != R_IO_HANDLE_INVALID);
  r_io_write (handle, testdata, sizeof (testdata)); /* This also writes the terminating zero */
  r_assert (r_io_close (handle));
  r_assert_cmpstr (tmpfile, !=, NULL);
  /********/

  r_assert_cmpptr ((f = r_mem_file_new (tmpfile, R_MEM_PROT_READ, FALSE)), !=, NULL);
  r_assert_cmpptr ((f1 = r_mem_file_ref (f)), !=, NULL);
  r_mem_file_unref (f1);

  r_assert_cmpuint (r_mem_file_get_size (f), ==, 6*2 + 1);
  r_assert_cmpstr ((rchar *)r_mem_file_get_mem (f), ==, "foobarfoobar");

  r_free (tmpfile);
  r_mem_file_unref (f);

  /* Public accessors must tolerate NULL (e.g. when r_mem_file_new failed). */
  r_assert_cmpuint (r_mem_file_get_size (NULL), ==, 0);
  r_assert_cmpptr (r_mem_file_get_mem (NULL), ==, NULL);
}
RTEST_END;

/* The file only has to be readable for that. */
FILES_RTEST (rmemfile, write_private, RTEST_FAST | RTEST_SYSTEM)
{
  RMemFile * f;
  RIOHandle handle;
  rchar * tmpfile = NULL;

  r_assert ((handle = r_io_open_tmp (NULL, NULL, &tmpfile)) != R_IO_HANDLE_INVALID);
  r_assert_cmpint (r_io_write (handle, "foobar", 6), ==, 6);
  r_assert (r_io_close (handle));

  r_assert_cmpptr ((f = r_mem_file_new (tmpfile, R_MEM_PROT_READ | R_MEM_PROT_WRITE, FALSE)), !=, NULL);
  r_memcpy (r_mem_file_get_mem (f), "BADGER", 6);
  r_assert_cmpmem (r_mem_file_get_mem (f), ==, "BADGER", 6);
  r_mem_file_unref (f);

  r_assert_cmpptr ((f = r_mem_file_new (tmpfile, R_MEM_PROT_READ, FALSE)), !=, NULL);
  r_assert_cmpuint (r_mem_file_get_size (f), ==, 6);
  r_assert_cmpmem (r_mem_file_get_mem (f), ==, "foobar", 6);
  r_mem_file_unref (f);

  r_assert_cmpint (remove (tmpfile), ==, 0);
  r_free (tmpfile);
}
RTEST_END;

/* There is something in both of them, but it can't be mapped. */
FILES_RTEST (rmemfile, not_mappable, RTEST_FAST | RTEST_SYSTEM)
{
  RIOHandle handle;
  rchar * tmpfile = NULL;

  r_assert ((handle = r_io_open_tmp (NULL, NULL, &tmpfile)) != R_IO_HANDLE_INVALID);
  r_assert_cmpint (r_io_write (handle, "foobar", 6), ==, 6);
  r_assert (r_io_close (handle));

  r_assert_cmpptr (r_mem_file_new (r_fs_get_tmp_dir (), R_MEM_PROT_READ, FALSE), ==, NULL);

  r_assert ((handle = r_io_open_file (tmpfile, R_FILE_OPEN_EXISTING, R_FILE_WRITE,
          R_FILE_SHARE_EXCLUSIVE, R_FILE_FLAG_NONE, NULL)) != R_IO_HANDLE_INVALID);
  r_assert_cmpptr (r_mem_file_new_from_handle (handle, R_MEM_PROT_READ, FALSE), ==, NULL);
  r_assert (r_io_close (handle));

  r_assert_cmpptr (r_mem_file_new_from_handle (R_IO_HANDLE_INVALID, R_MEM_PROT_READ, FALSE), ==, NULL);

  r_assert_cmpint (remove (tmpfile), ==, 0);
  r_free (tmpfile);
}
RTEST_END;

#ifdef R_OS_UNIX
/* What these have isn't in a file, and they say that they have nothing. */
FILES_RTEST (rmemfile, not_a_file, RTEST_FAST | RTEST_SYSTEM)
{
  int fds[2];

  r_assert_cmpptr (r_mem_file_new ("/dev/zero", R_MEM_PROT_READ, FALSE), ==, NULL);

  r_assert_cmpint (pipe (fds), ==, 0);
  r_assert_cmpint (r_io_write (fds[1], "foobar", 6), ==, 6);
  r_assert_cmpptr (r_mem_file_new_from_handle (fds[0], R_MEM_PROT_READ, FALSE), ==, NULL);
  r_assert (r_io_close (fds[0]));
  r_assert (r_io_close (fds[1]));
}
RTEST_END;
#endif
