#include <rlib/rlib.h>

#include "wipewitness.h"

#ifdef R_OS_UNIX
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

RTEST (rmemallocator, default, RTEST_FAST)
{
  RMemAllocator * a;

  r_assert_cmpptr ((a = r_mem_allocator_default ()), !=, NULL);
  r_assert_cmpstr (a->mem_type, ==, R_MEM_ALLOCATOR_SYSTEM);

  r_mem_allocator_unref (a);
}
RTEST_END;

RTEST (rmemallocator, find_unknown, RTEST_FAST)
{
  r_assert_cmpptr (r_mem_allocator_find ("no such allocator"), ==, NULL);
}
RTEST_END;

#ifdef R_OS_UNIX
static int g__test_exit_fd;

static void
r_test_mem_allocator_free (rpointer data)
{
  (void) data;
  if (write (g__test_exit_fd, "F", 1) != 1)
    _exit (1);
}

RTEST (rmemallocator, not_released_at_exit, RTEST_FAST)
{
  /* The registry takes no reference, so it has none to drop when rlib is
   * unloaded. */
  static RMemAllocator allocator;
  RMemAllocator * a;
  rchar got[8];
  int fds[2], null;
  rssize res;
  rsize size;
  pid_t pid;

  r_assert_cmpptr ((a = r_mem_allocator_default ()), !=, NULL);
  r_assert_cmpint (pipe (fds), ==, 0);
  r_assert_cmpint ((null = open ("/dev/null", O_WRONLY)), >=, 0);
  r_assert_cmpint ((pid = fork ()), >=, 0);

  if (pid == 0) {
    g__test_exit_fd = fds[1];
    allocator = *a;
    allocator.mem_type = "exit";
    r_ref_init (&allocator, r_test_mem_allocator_free);
    if (!r_mem_allocator_register (&allocator) || write (fds[1], "R", 1) != 1)
      _exit (1);

    /* exit () writes out what the test runner has buffered */
    dup2 (null, STDOUT_FILENO);
    dup2 (null, STDERR_FILENO);
    exit (0);
  }

  close (null);
  close (fds[1]);
  for (size = 0; size < sizeof (got) - 1 &&
      (res = read (fds[0], &got[size], sizeof (got) - 1 - size)) > 0; )
    size += (rsize)res;
  got[size] = 0;
  close (fds[0]);
  r_assert_cmpint (waitpid (pid, NULL, 0), ==, pid);
  r_assert_cmpstr (got, ==, "R");
  r_mem_allocator_unref (a);
}
RTEST_END;
#endif

static rpointer
r_test_mem_realloc_fail (rpointer ptr, rsize size)
{
  (void) ptr;
  (void) size;
  return NULL;
}

RTEST (rmemallocator, register_out_of_memory, RTEST_FAST)
{
  /* These stay registered */
  static RMemAllocator allocators[32];
  static rchar names[32][16];
  RMemAllocator * a;
  RMemVTable saved, hook;
  rboolean ok;
  ruint i, n;

  r_assert_cmpptr ((a = r_mem_allocator_default ()), !=, NULL);
  for (i = 0; i < R_N_ELEMENTS (allocators); i++) {
    r_snprintf (names[i], sizeof (names[i]), "test-%u", i);
    allocators[i] = *a;
    allocators[i].mem_type = names[i];
  }
  r_mem_allocator_unref (a);

  /* There is room for some, but not for all */
  r_mem_get_vtable (&saved);
  hook = saved;
  hook.realloc = r_test_mem_realloc_fail;
  r_mem_set_vtable (&hook);
  for (n = 0, ok = TRUE; n < R_N_ELEMENTS (allocators) && ok; n++)
    ok = r_mem_allocator_register (&allocators[n]);
  r_mem_set_vtable (&saved);
  r_assert (!ok);

  r_assert_cmpptr (r_mem_allocator_find (names[--n]), ==, NULL);
  for (; n < R_N_ELEMENTS (allocators); n++)
    r_assert (r_mem_allocator_register (&allocators[n]));
  for (i = 0; i < R_N_ELEMENTS (allocators); i++) {
    r_assert_cmpptr ((a = r_mem_allocator_find (names[i])), ==, &allocators[i]);
    r_mem_allocator_unref (a);
  }
}
RTEST_END;

RTEST (rmemallocator, alloc, RTEST_FAST)
{
  RMemAllocator * a;
  RMem * mem;

  r_assert_cmpptr ((a = r_mem_allocator_default ()), !=, NULL);

  r_assert_cmpptr ((mem = r_mem_allocator_alloc (a, 0, 1024, 16, 16, 0x0f)), !=, NULL);
  r_assert (!r_mem_is_zero_prefixed (mem));
  r_assert (!r_mem_is_zero_padded (mem));
  r_assert (r_mem_is_writable (mem));
  r_assert (!r_mem_is_readonly (mem));
  r_assert_cmpuint (mem->allocsize, >=, 1024 + 16 + 16);
  r_assert_cmpuint (mem->size, ==, 1024);
  r_assert_cmpuint (mem->offset, ==, 16);
  r_mem_unref (mem);

  r_assert_cmpptr ((mem = r_mem_allocator_alloc (a,
          R_MEM_FLAG_ZERO_PREFIXED | R_MEM_FLAG_ZERO_PADDED,
          1024, 16, 16, 0x0f)), !=, NULL);
  r_assert (r_mem_is_zero_prefixed (mem));
  r_assert (r_mem_is_zero_padded (mem));
  r_assert (r_mem_is_writable (mem));
  r_assert (!r_mem_is_readonly (mem));
  r_assert_cmpuint (mem->allocsize, >=, 1024 + 16 + 16);
  r_assert_cmpuint (mem->size, ==, 1024);
  r_assert_cmpuint (mem->offset, ==, 16);
  r_mem_unref (mem);

  r_mem_allocator_unref (a);
}
RTEST_END;

RTEST (rmem, resize, RTEST_FAST)
{
  RMem * mem;

  r_assert_cmpptr ((mem = r_mem_allocator_alloc (NULL, 0, 1024, 64, 64, 0xff)), !=, NULL);
  r_assert_cmpuint (mem->size, ==, 1024);
  r_assert_cmpuint (mem->offset, ==, 64);

  r_assert (!r_mem_resize (mem, 2048, 42));
  r_assert (!r_mem_resize (mem, mem->allocsize, 1));
  r_assert (!r_mem_resize (mem, 0, mem->allocsize + 1));

  r_assert (r_mem_resize (mem, 128, 512));
  r_assert_cmpuint (mem->size, ==, 512);
  r_assert_cmpuint (mem->offset, ==, 128);

  r_assert (r_mem_resize (mem, 0, 1024));
  r_assert_cmpuint (mem->size, ==, 1024);
  r_assert_cmpuint (mem->offset, ==, 0);

  r_assert (r_mem_resize (mem, 0, mem->allocsize));
  r_assert_cmpuint (mem->size, ==, mem->allocsize);
  r_assert_cmpuint (mem->offset, ==, 0);

  r_mem_unref (mem);

  r_assert_cmpptr ((mem = r_mem_allocator_alloc (NULL,
          R_MEM_FLAG_ZERO_PREFIXED | R_MEM_FLAG_ZERO_PADDED,
          512, 256, 256, 0xff)), !=, NULL);
  r_assert_cmpuint (mem->size, ==, 512);
  r_assert_cmpuint (mem->offset, ==, 256);
  r_assert (r_mem_is_zero_prefixed (mem));
  r_assert (r_mem_is_zero_padded (mem));

  /* This should still guarantee zero prefix/padding ... */
  r_assert (r_mem_resize (mem, 0, 768));
  r_assert (r_mem_is_zero_prefixed (mem));
  r_assert (r_mem_is_zero_padded (mem));

  /* ... and this will clear zero prefix ... */
  r_assert (r_mem_resize (mem, 256, 512));
  r_assert (!r_mem_is_zero_prefixed (mem));
  r_assert (r_mem_is_zero_padded (mem));

  /* ... while this will clear padding as well */
  r_assert (r_mem_resize (mem, 256, 256));
  r_assert (!r_mem_is_zero_prefixed (mem));
  r_assert (!r_mem_is_zero_padded (mem));

  r_mem_unref (mem);
}
RTEST_END;

RTEST (rmem, map, RTEST_FAST)
{
  RMem * mem;
  RMemMapInfo info;
  ruint8 * zero256 = r_alloca0 (256);

  r_assert_cmpptr ((mem = r_mem_allocator_alloc (NULL, 0, 1024, 16, 16, 0xff)), !=, NULL);
  r_assert (r_mem_map (mem, &info, R_MEM_MAP_READ));
  r_assert_cmpint (info.flags, ==, R_MEM_MAP_READ);
  r_assert_cmpptr (info.mem, ==, mem);
  r_assert_cmpuint (info.size, ==, 1024);
  r_assert_cmpuint (info.allocsize, ==, 1024 + 16 + 16);
  r_assert_cmpuint ((RPOINTER_TO_SIZE (info.data) - mem->offset) & 0xff, ==, 0);
  r_assert (r_mem_unmap (mem, &info));
  r_mem_unref (mem);

  r_memclear (&info, sizeof (RMemMapInfo));
  r_assert_cmpptr ((mem = r_mem_allocator_alloc (NULL, R_MEM_FLAG_READONLY,
          512, 0, 16, 0xff)), !=, NULL);
  r_assert (!r_mem_map (mem, &info, R_MEM_MAP_WRITE));
  r_assert (!r_mem_map (mem, &info, R_MEM_MAP_RW));
  r_assert (r_mem_map (mem, &info, R_MEM_MAP_READ));
  r_assert_cmpint (info.flags, ==, R_MEM_MAP_READ);
  r_assert_cmpptr (info.mem, ==, mem);
  r_assert_cmpuint (info.size, ==, 512);
  r_assert_cmpuint (info.allocsize, ==, 512 + 16);
  r_assert_cmpuint (RPOINTER_TO_SIZE (info.data) & 0xff, ==, 0);
  r_assert (r_mem_unmap (mem, &info));
  r_mem_unref (mem);

  r_assert_cmpptr ((mem = r_mem_allocator_alloc (NULL,
          R_MEM_FLAG_ZERO_PREFIXED | R_MEM_FLAG_ZERO_PADDED,
          512, 256, 256, 0xff)), !=, NULL);
  r_assert (r_mem_map (mem, &info, R_MEM_MAP_READ));
  r_assert_cmpuint (info.size, ==, 512);
  r_assert_cmpuint (info.allocsize, ==, 1024);
  r_assert_cmpmem (info.data - mem->offset, ==, zero256, 256);
  r_assert_cmpmem (info.data + mem->size, ==, zero256, 256);
  r_assert (r_mem_unmap (mem, &info));
  r_mem_unref (mem);
}
RTEST_END;

RTEST (rmem, copy, RTEST_FAST)
{
  RMem * mem, * copy;
  RMemMapInfo infomem, infocopy;

  r_assert_cmpptr ((mem = r_mem_allocator_alloc (NULL, 0, 1024, 16, 16, 0xff)), !=, NULL);
  r_assert (r_mem_map (mem, &infomem, R_MEM_MAP_WRITE));
  r_memset (infomem.data, 0x42, infomem.size);
  r_assert (r_mem_unmap (mem, &infomem));

  r_assert_cmpptr ((copy = r_mem_copy (mem, 0, -1)), !=, NULL);

  r_assert (r_mem_map (mem, &infomem, R_MEM_MAP_READ));
  r_assert (r_mem_map (copy, &infocopy, R_MEM_MAP_READ));

  r_assert_cmpptr (infomem.mem, ==, mem);
  r_assert_cmpuint (infomem.size, ==, 1024);
  r_assert_cmpptr (infocopy.mem, ==, copy);
  r_assert_cmpuint (infocopy.size, ==, 1024);
  r_assert_cmpptr (infomem.data, !=, infocopy.data);
  r_assert_cmpmem (infomem.data, ==, infocopy.data, infomem.size);
  r_assert_cmpuint (RPOINTER_TO_SIZE (infomem.data) & 0xff, ==, 16);
  r_assert_cmpuint (RPOINTER_TO_SIZE (infocopy.data) & 0xff, ==, 0);

  r_assert (r_mem_unmap (mem, &infomem));
  r_assert (r_mem_unmap (copy, &infocopy));

  r_mem_unref (copy);
  r_mem_unref (mem);
}
RTEST_END;

RTEST (rmem, view, RTEST_FAST)
{
  RMem * mem, * view;
  RMemMapInfo infomem, infoview;

  r_assert_cmpptr ((mem = r_mem_allocator_alloc (NULL, R_MEM_FLAG_NO_VIEWS,
          1024, 16, 16, 0xff)), !=, NULL);
  r_assert_cmpptr (r_mem_view (mem, 512, -1), ==, NULL);
  r_mem_unref (mem);

  r_assert_cmpptr ((mem = r_mem_allocator_alloc (NULL, 0, 1024, 16, 16, 0xff)), !=, NULL);
  r_assert (r_mem_map (mem, &infomem, R_MEM_MAP_WRITE));
  r_memset (infomem.data, 0x42, infomem.size);
  r_memset (infomem.data + infomem.size / 3, 0x13, infomem.size / 3);
  r_assert (r_mem_unmap (mem, &infomem));

  r_assert_cmpptr (r_mem_view (mem, -17, 512), ==, NULL);
  r_assert_cmpptr (r_mem_view (mem, 0, 1025+16), ==, NULL);
  r_assert_cmpptr (r_mem_view (mem, 1024, 17), ==, NULL);

  r_assert_cmpptr ((view = r_mem_view (mem, 512, -1)), !=, NULL);
  r_assert_cmpptr (view->parent, ==, mem);
  r_assert_cmpuint (view->size, ==, 512);

  r_assert (r_mem_map (mem, &infomem, R_MEM_MAP_READ));
  r_assert (r_mem_map (view, &infoview, R_MEM_MAP_READ));

  r_assert_cmpptr (infomem.mem, ==, mem);
  r_assert_cmpptr (infoview.mem, ==, view);

  r_assert_cmpptr (infomem.data + 512, ==, infoview.data);

  r_assert (r_mem_unmap (mem, &infomem));
  r_assert (r_mem_unmap (view, &infoview));

  r_mem_unref (view);
  r_mem_unref (mem);
}
RTEST_END;

RTEST (rmem, view_of_view, RTEST_FAST)
{
  RMem * mem, * view, * vview;

  r_assert_cmpptr ((mem = r_mem_allocator_alloc (NULL, 0, 128, 16, 16, 0xff)), !=, NULL);
  r_assert_cmpuint (mem->offset, ==, 16);

  r_assert_cmpptr ((view = r_mem_view (mem, 32, -1)), !=, NULL);
  r_assert_cmpptr (view->parent, ==, mem);
  r_assert_cmpuint (view->size, ==, 96);
  r_assert_cmpuint (view->offset, ==, 16 + 32);

  r_assert_cmpptr ((vview = r_mem_view (view, 16, -1)), !=, NULL);
  r_assert_cmpptr (vview->parent, ==, mem);
  r_assert_cmpuint (vview->size, ==, 80);
  r_assert_cmpuint (vview->offset, ==, 16 + 32 + 16);

  r_mem_unref (vview);
  r_mem_unref (view);
  r_mem_unref (mem);
}
RTEST_END;

RTEST (rmem, wrapped, RTEST_FAST)
{
  RMem * mem;
  rsize allocsize = 42;
  rpointer data = r_malloc0 (allocsize);

  /* Bad parameters return NULL. Pass a NULL notify so these probes do not
   * release data -- ownership transfers on entry, so r_free would consume it
   * (the dedicated release-on-failure behaviour is covered in test/rmem.c). */
  r_assert_cmpptr (r_mem_new_wrapped (R_MEM_FLAG_NONE, NULL, allocsize,
          24, 4, data, NULL), ==, NULL);
  r_assert_cmpptr (r_mem_new_wrapped (R_MEM_FLAG_NONE, data, 0,
          24, 4, data, NULL), ==, NULL);
  r_assert_cmpptr (r_mem_new_wrapped (R_MEM_FLAG_NONE, data, allocsize,
          24, 24, data, NULL), ==, NULL);
  /* This is really just the same as r_mem_new_take () */
  r_assert_cmpptr ((mem = r_mem_new_wrapped (R_MEM_FLAG_NONE, data, allocsize,
          24, 4, data, r_free)), !=, NULL);
  r_assert (!r_mem_is_zero_prefixed (mem));
  r_assert (!r_mem_is_zero_padded (mem));
  r_assert (r_mem_is_writable (mem));
  r_assert (!r_mem_is_readonly (mem));
  r_assert_cmpuint (mem->allocsize, ==, 42);
  r_assert_cmpuint (mem->size, ==, 24);
  r_assert_cmpuint (mem->offset, ==, 4);

  r_mem_unref (mem);
}
RTEST_END;

RTEST (rmem, merge, RTEST_FAST)
{
  RMem * a, * b, * c, * d, * merged;
  RMemAllocationParams params = { R_MEM_FLAG_NONE, 0, 64, 32 };
  RMemMapInfo info;
  ruint8 test[256];

  r_assert_cmpptr ((a = r_mem_allocator_alloc (NULL, R_MEM_FLAG_NONE, 256, 16, 16, 0xff)), !=, NULL);
  r_assert (r_mem_map (a, &info, R_MEM_MAP_WRITE));
  r_memset (info.data, 0x42, info.size);
  r_assert (r_mem_unmap (a, &info));

  r_assert_cmpptr ((b = r_mem_allocator_alloc (NULL, R_MEM_FLAG_NONE, 256, 0, 0, 0x0f)), !=, NULL);
  r_assert (r_mem_map (b, &info, R_MEM_MAP_WRITE));
  r_memset (info.data, 0x20, info.size);
  r_assert (r_mem_unmap (b, &info));

  r_assert_cmpptr ((c = r_mem_allocator_alloc (NULL, R_MEM_FLAG_NONE, 256, 0, 0, 0x0f)), !=, NULL);
  r_assert (r_mem_map (c, &info, R_MEM_MAP_WRITE));
  r_memset (info.data, 0x0, info.size);
  r_assert (r_mem_unmap (c, &info));

  r_assert_cmpptr ((d = r_mem_allocator_alloc (NULL, R_MEM_FLAG_NONE, 256, 0, 0, 0x0f)), !=, NULL);
  r_assert (r_mem_map (d, &info, R_MEM_MAP_WRITE));
  r_memset (info.data, 0xff, info.size);
  r_assert (r_mem_unmap (d, &info));

  r_assert_cmpptr ((merged = r_mem_merge (&params, a, b, c, d, NULL)), !=, NULL);
  r_assert_cmpuint (merged->size, ==, 1024);
  r_assert_cmpuint (merged->allocsize, >=, 1024 + 64 + 32);
  r_assert_cmpuint (merged->offset, ==, 64);

  r_mem_unref (a);
  r_mem_unref (b);
  r_mem_unref (c);
  r_mem_unref (d);

  r_assert (r_mem_map (merged, &info, R_MEM_MAP_WRITE));
  r_memset (test, 0x42, sizeof (test));
  r_assert_cmpmem (&info.data[0], ==, test, sizeof (test));
  r_memset (test, 0x20, sizeof (test));
  r_assert_cmpmem (&info.data[256], ==, test, sizeof (test));
  r_memset (test, 0x0, sizeof (test));
  r_assert_cmpmem (&info.data[512], ==, test, sizeof (test));
  r_memset (test, 0xff, sizeof (test));
  r_assert_cmpmem (&info.data[768], ==, test, sizeof (test));
  r_assert (r_mem_unmap (merged, &info));

  r_mem_unref (merged);
}
RTEST_END;

RTEST (rmem, take, RTEST_FAST)
{
  RMem * a, * b, * c, * d, * merged;
  RMemAllocationParams params = { R_MEM_FLAG_NONE, 0, 64, 32 };
  RMemMapInfo info;
  ruint8 test[256];

  r_assert_cmpptr ((a = r_mem_allocator_alloc (NULL, R_MEM_FLAG_NONE, 256, 16, 16, 0xff)), !=, NULL);
  r_assert (r_mem_map (a, &info, R_MEM_MAP_WRITE));
  r_memset (info.data, 0x42, info.size);
  r_assert (r_mem_unmap (a, &info));

  r_assert_cmpptr ((b = r_mem_allocator_alloc (NULL, R_MEM_FLAG_NONE, 256, 0, 0, 0x0f)), !=, NULL);
  r_assert (r_mem_map (b, &info, R_MEM_MAP_WRITE));
  r_memset (info.data, 0x20, info.size);
  r_assert (r_mem_unmap (b, &info));

  r_assert_cmpptr ((c = r_mem_allocator_alloc (NULL, R_MEM_FLAG_NONE, 256, 0, 0, 0x0f)), !=, NULL);
  r_assert (r_mem_map (c, &info, R_MEM_MAP_WRITE));
  r_memset (info.data, 0x0, info.size);
  r_assert (r_mem_unmap (c, &info));

  r_assert_cmpptr ((d = r_mem_allocator_alloc (NULL, R_MEM_FLAG_NONE, 256, 0, 0, 0x0f)), !=, NULL);
  r_assert (r_mem_map (d, &info, R_MEM_MAP_WRITE));
  r_memset (info.data, 0xff, info.size);
  r_assert (r_mem_unmap (d, &info));

  r_assert_cmpptr ((merged = r_mem_take (&params, a, b, c, d, NULL)), !=, NULL);
  r_assert_cmpuint (merged->size, ==, 1024);
  r_assert_cmpuint (merged->allocsize, >=, 1024 + 64 + 32);
  r_assert_cmpuint (merged->offset, ==, 64);

  r_assert (r_mem_map (merged, &info, R_MEM_MAP_WRITE));
  r_memset (test, 0x42, sizeof (test));
  r_assert_cmpmem (&info.data[0], ==, test, sizeof (test));
  r_memset (test, 0x20, sizeof (test));
  r_assert_cmpmem (&info.data[256], ==, test, sizeof (test));
  r_memset (test, 0x0, sizeof (test));
  r_assert_cmpmem (&info.data[512], ==, test, sizeof (test));
  r_memset (test, 0xff, sizeof (test));
  r_assert_cmpmem (&info.data[768], ==, test, sizeof (test));
  r_assert (r_mem_unmap (merged, &info));

  r_mem_unref (merged);
}
RTEST_END;

static const ruint8 g__test_secret[16] = {
  0x73, 0x65, 0x63, 0x72, 0x65, 0x74, 0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x17, 0x28, 0x39, 0x4a
};

static RMem *
r_test_mem_new_secret (RMemFlags flags)
{
  RMem * ret;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;

  r_assert_cmpptr ((ret = r_mem_allocator_alloc (NULL, flags, 3 * sizeof (g__test_secret), 0, 0, 0)), !=, NULL);
  r_assert (r_mem_map (ret, &info, R_MEM_MAP_WRITE));
  r_memset (info.data, 0, info.size);
  r_memcpy (info.data + 2 * sizeof (g__test_secret), g__test_secret, sizeof (g__test_secret));
  r_assert (r_mem_unmap (ret, &info));

  return ret;
}

RTEST (rmem, secure_wiped, RTEST_FAST)
{
  RMem * mem, * view, * copy, * other, * merged;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;

  r_wipe_witness_install ();
  mem = r_test_mem_new_secret (R_MEM_FLAG_SECURE);
  r_assert_cmpptr ((copy = r_mem_copy (mem, 0, -1)), !=, NULL);
  r_assert_cmpptr ((other = r_mem_allocator_alloc (NULL, R_MEM_FLAG_NONE, 16, 0, 0, 0)), !=, NULL);
  r_assert_cmpptr ((merged = r_mem_merge (NULL, other, mem, NULL)), !=, NULL);
  r_assert_cmpptr ((view = r_mem_view (mem, 0, -1)), !=, NULL);
  r_mem_unref (other);
  r_mem_unref (mem);

  /* The view keeps the bytes */
  r_assert (r_mem_map (view, &info, R_MEM_MAP_READ));
  r_assert_cmpmem (info.data + 2 * sizeof (g__test_secret), ==, g__test_secret, sizeof (g__test_secret));
  r_assert (r_mem_unmap (view, &info));
  r_mem_unref (view);

  /* Not just the visible bytes are wiped */
  r_assert (r_mem_resize (copy, 0, 1));
  r_mem_unref (copy);
  r_assert (r_mem_resize (merged, 0, 1));
  r_mem_unref (merged);

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_SECURE,
          r_memdup (g__test_secret, sizeof (g__test_secret)),
          sizeof (g__test_secret), sizeof (g__test_secret), 0)), !=, NULL);
  r_mem_unref (mem);
  r_wipe_witness_uninstall ();

  r_assert (!r_wipe_witness_freed_contains (g__test_secret, sizeof (g__test_secret)));
}
RTEST_END;

RTEST (rmem, not_secure_not_wiped, RTEST_FAST)
{
  RMem * mem;

  r_wipe_witness_install ();
  mem = r_test_mem_new_secret (R_MEM_FLAG_NONE);
  r_mem_unref (mem);
  r_wipe_witness_uninstall ();

  r_assert (r_wipe_witness_freed_contains (g__test_secret, sizeof (g__test_secret)));
}
RTEST_END;

RTEST (rmem, secure_readonly_left_alone, RTEST_FAST)
{
  static const ruint8 data[4] = { 1, 2, 3, 4 };
  const ruint8 expected[4] = { 1, 2, 3, 4 };
  RMem * mem;

  r_assert_cmpptr ((mem = r_mem_new_wrapped (R_MEM_FLAG_SECURE | R_MEM_FLAG_READONLY,
          (rpointer) data, sizeof (data), sizeof (data), 0, NULL, NULL)), !=, NULL);
  r_mem_unref (mem);
  r_assert_cmpmem (data, ==, expected, sizeof (data));
}
RTEST_END;

RTEST (rmemallocator, alloc_size_wraps, RTEST_FAST)
{
  const rsize huge = RSIZE_MAX - 8;
  ruint8 byte = 0;
  RMem * mem, * mems[2];

  r_assert_cmpptr (r_mem_allocator_alloc (NULL, 0, RSIZE_MAX, 0, 0, 0), ==, NULL);
  r_assert_cmpptr (r_mem_allocator_alloc (NULL, 0, huge, 0, 0, 0), ==, NULL);
  r_assert_cmpptr (r_mem_allocator_alloc (NULL, 0, 16, huge, 0, 0), ==, NULL);
  r_assert_cmpptr (r_mem_allocator_alloc (NULL, 0, 16, 0, huge, 0), ==, NULL);
  r_assert_cmpptr (r_mem_allocator_alloc (NULL, 0, 16, 0, 0, RSIZE_MAX), ==, NULL);

  /* Claims to be half of the address space, so two of them add up to 0 */
  r_assert_cmpptr ((mem = r_mem_new_wrapped (R_MEM_FLAG_NONE, &byte,
          RSIZE_MAX / 2 + 1, RSIZE_MAX / 2 + 1, 0, NULL, NULL)), !=, NULL);
  mems[0] = mems[1] = mem;
  r_assert_cmpptr (r_mem_merge_array (NULL, mems, 2), ==, NULL);
  r_mem_unref (mem);
}
RTEST_END;

RTEST (rmem, resize_wraps, RTEST_FAST)
{
  ruint8 data[16];
  RMem * mem;

  r_assert_cmpptr (r_mem_new_wrapped (R_MEM_FLAG_NONE, data, 16, 16, RSIZE_MAX - 7, NULL, NULL), ==, NULL);
  r_assert_cmpptr (r_mem_new_wrapped (R_MEM_FLAG_NONE, data, 16, RSIZE_MAX - 7, 16, NULL, NULL), ==, NULL);

  r_assert_cmpptr ((mem = r_mem_new_wrapped (R_MEM_FLAG_NONE, data, 16, 8, 4, NULL, NULL)), !=, NULL);
  r_assert (!r_mem_resize (mem, RSIZE_MAX - 7, 16));
  r_assert (!r_mem_resize (mem, 16, RSIZE_MAX - 7));
  r_assert_cmpuint (mem->offset, ==, 4);
  r_assert_cmpuint (mem->size, ==, 8);
  r_mem_unref (mem);
}
RTEST_END;

static void
r_test_mem_assert_bytes (RMem * mem, const ruint8 * data, rsize size)
{
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;

  r_assert_cmpptr (mem, !=, NULL);
  r_assert_cmpuint (mem->size, ==, size);
  r_assert (r_mem_map (mem, &info, R_MEM_MAP_READ));
  r_assert_cmpmem (info.data, ==, data, size);
  r_assert (r_mem_unmap (mem, &info));
  r_mem_unref (mem);
}

RTEST (rmem, ranges, RTEST_FAST)
{
  /* The visible bytes are 256 to 768 */
  ruint8 data[1024];
  RMem * mem, * view;
  ruint i;

  for (i = 0; i < sizeof (data); i++)
    data[i] = (ruint8)(i ^ (i >> 8));

  r_assert_cmpptr ((mem = r_mem_new_wrapped (R_MEM_FLAG_NONE, data, 1024, 512, 256, NULL, NULL)), !=, NULL);
  r_assert_cmpptr ((view = r_mem_view (mem, -240, 768)), !=, NULL);

  for (i = 0; i < 2; i++) {
    RMem * (*func) (RMem *, rssize, rssize) = i == 0 ? r_mem_copy : r_mem_view;

    r_test_mem_assert_bytes (func (mem, 0, -1), &data[256], 512);
    r_test_mem_assert_bytes (func (mem, 512, -1), &data[768], 0);
    r_test_mem_assert_bytes (func (mem, -256, -1), &data[0], 768);
    r_test_mem_assert_bytes (func (mem, -256, 16), &data[0], 16);
    r_test_mem_assert_bytes (func (mem, 512, 256), &data[768], 256);
    r_assert_cmpptr (func (mem, 513, -1), ==, NULL);
    r_assert_cmpptr (func (mem, -257, 16), ==, NULL);
    r_assert_cmpptr (func (mem, 512, 257), ==, NULL);
    r_assert_cmpptr (func (mem, 769, 0), ==, NULL);

    r_test_mem_assert_bytes (func (view, 0, -1), &data[16], 768);
    r_test_mem_assert_bytes (func (view, 512, -1), &data[528], 256);
    r_test_mem_assert_bytes (func (view, -16, 1024), &data[0], 1024);
    r_assert_cmpptr (func (view, -17, 1), ==, NULL);
    r_assert_cmpptr (func (view, 0, 1009), ==, NULL);
  }

  r_mem_unref (view);
  r_mem_unref (mem);
}
RTEST_END;

RTEST (rmem, range_wraps, RTEST_FAST)
{
  ruint8 data[16];
  RMem * mem;

  r_assert_cmpptr ((mem = r_mem_new_wrapped (R_MEM_FLAG_NONE, data, 16, 8, 4, NULL, NULL)), !=, NULL);
  r_assert_cmpptr (r_mem_copy (mem, RSSIZE_MAX, 4), ==, NULL);
  r_assert_cmpptr (r_mem_copy (mem, 4, RSSIZE_MAX), ==, NULL);
  r_assert_cmpptr (r_mem_copy (mem, RSSIZE_MIN, 4), ==, NULL);
  r_assert_cmpptr (r_mem_copy (mem, RSSIZE_MIN, -1), ==, NULL);
  r_assert_cmpptr (r_mem_view (mem, RSSIZE_MAX, 4), ==, NULL);
  r_assert_cmpptr (r_mem_view (mem, 4, RSSIZE_MAX), ==, NULL);
  r_assert_cmpptr (r_mem_view (mem, RSSIZE_MIN, 4), ==, NULL);
  r_assert_cmpptr (r_mem_view (mem, RSSIZE_MIN, -1), ==, NULL);
  r_mem_unref (mem);

  /* Claims to be all of the address space, so any offset is within it */
  r_assert_cmpptr ((mem = r_mem_new_wrapped (R_MEM_FLAG_NONE, data, RSIZE_MAX, 8, 4, NULL, NULL)), !=, NULL);
  r_assert_cmpptr (r_mem_view (mem, -6, 1), ==, NULL);
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_wrapped (R_MEM_FLAG_NONE, data, RSIZE_MAX, 2, RSIZE_MAX - 2, NULL, NULL)), !=, NULL);
  r_assert_cmpptr (r_mem_view (mem, 4, 1), ==, NULL);
  r_assert_cmpptr (r_mem_view (mem, 0, 8), ==, NULL);
  r_mem_unref (mem);
}
RTEST_END;
