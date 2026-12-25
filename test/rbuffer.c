#include <rlib/rlib.h>

RTEST (rbuffer, new_empty, RTEST_FAST)
{
  RBuffer * buf;

  r_assert_cmpptr ((buf = r_buffer_new ()), !=, NULL);
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 0);
  r_assert_cmpuint (r_buffer_get_allocsize (buf), ==, 0);
  r_assert_cmpuint (r_buffer_get_size (buf), ==, 0);
  r_assert_cmpuint (r_buffer_get_offset (buf), ==, 0);
  r_assert (!r_buffer_is_all_writable (buf));
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rbuffer, mem_is_writable_indices, RTEST_FAST)
{
  /* r_buffer_mem_is_writable used an inverted bound check, returning FALSE
   * for every valid index and falling off the end for indices past
   * mem_count.  Spot-check the inclusive bound. */
  RBuffer * buf;

  r_assert_cmpptr ((buf = r_buffer_new_take (r_malloc (32), 32)), !=, NULL);
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 1);
  r_assert (r_buffer_mem_is_writable (buf, 0));
  r_assert (!r_buffer_mem_is_writable (buf, 1));
  r_assert (!r_buffer_mem_is_writable (buf, 999));
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rbuffer, new_wrapped, RTEST_FAST)
{
  RBuffer * buf;
  rpointer data;

  r_assert_cmpptr ((buf = r_buffer_new_take (r_malloc (512), 512)), !=, NULL);
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 1);
  r_assert_cmpuint (r_buffer_get_allocsize (buf), ==, 512);
  r_assert_cmpuint (r_buffer_get_size (buf), ==, 512);
  r_assert_cmpuint (r_buffer_get_offset (buf), ==, 0);
  r_assert (r_buffer_is_all_writable (buf));
  r_buffer_unref (buf);

  data = r_malloc (512);
  r_assert_cmpptr ((buf = r_buffer_new_wrapped (R_MEM_FLAG_READONLY, data, 512,
          256, 64, data, r_free)), !=, NULL);
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 1);
  r_assert_cmpuint (r_buffer_get_allocsize (buf), ==, 512);
  r_assert_cmpuint (r_buffer_get_size (buf), ==, 256);
  r_assert_cmpuint (r_buffer_get_offset (buf), ==, 64);
  r_assert (!r_buffer_is_all_writable (buf));
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rbuffer, new_dup, RTEST_FAST)
{
  RBuffer * buf;
  static const ruint8 testdata[] = {
    0x81, 0xca, 0x00, 0x05, 0xf3, 0xcb, 0x20, 0x01, 0x01, 0x0a, 0x6f, 0x75, 0x74, 0x43, 0x68, 0x61,
    0x81, 0xca, 0x00, 0x05, 0xf3, 0xcb, 0x20, 0x01, 0x01, 0x0a, 0x6f, 0x75, 0x74, 0x43, 0x68, 0x61,
  };

  r_assert_cmpptr ((buf = r_buffer_new_dup (testdata, sizeof (testdata))), !=, NULL);
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 1);
  r_assert_cmpuint (r_buffer_get_allocsize (buf), ==, sizeof (testdata));
  r_assert_cmpuint (r_buffer_get_size (buf), ==, sizeof (testdata));
  r_assert_cmpuint (r_buffer_get_offset (buf), ==, 0);
  r_assert (r_buffer_is_all_writable (buf));

  r_assert_cmpbufmem (buf, 0, -1, ==, testdata, sizeof (testdata));

  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rbuffer, new_alloc, RTEST_FAST)
{
  RBuffer * buf;
  RMemAllocationParams params = { R_MEM_FLAG_NONE, 0xff, 64, 64 };

  r_assert_cmpptr ((buf = r_buffer_new_alloc (NULL, 512, &params)), !=, NULL);
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 1);
  r_assert_cmpuint (r_buffer_get_allocsize (buf), ==, 512 + 64 + 64);
  r_assert_cmpuint (r_buffer_get_size (buf), ==, 512);
  r_assert_cmpuint (r_buffer_get_offset (buf), ==, 64);
  r_assert (r_buffer_is_all_writable (buf));
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rbuffer, view, RTEST_FAST)
{
  RBuffer * buf, * view;

  r_assert_cmpptr ((buf = r_buffer_new_alloc (NULL, 512, NULL)), !=, NULL);
  r_assert_cmpuint (r_buffer_memset (buf, 0, 0, 1024), ==, 512);

  r_assert_cmpptr ((view = r_buffer_view (buf, 128, 256)), !=, NULL);
  r_assert_cmpint (r_buffer_cmp (buf, 128, view, 0, 256), ==, 0);

  r_assert_cmpuint (r_buffer_memset (buf, 0, 42, 1024), ==, 512);
  r_assert_cmpint (r_buffer_cmp (buf, 128, view, 0, 256), ==, 0);

  r_buffer_unref (view);
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rbuffer, copy, RTEST_FAST)
{
  RBuffer * buf, * copy;

  r_assert_cmpptr ((buf = r_buffer_new_alloc (NULL, 512, NULL)), !=, NULL);
  r_assert_cmpuint (r_buffer_memset (buf, 0, 0, 1024), ==, 512);

  r_assert_cmpptr ((copy = r_buffer_copy (buf, 128, 256)), !=, NULL);
  r_assert_cmpuint (r_buffer_memset (copy, 0, 0, 1024), ==, 256);
  r_assert_cmpint (r_buffer_cmp (buf, 128, copy, 0, 256), ==, 0);

  r_assert_cmpuint (r_buffer_memset (copy, 0, 42, 1024), ==, 256);
  r_assert_cmpint (r_buffer_cmp (buf, 128, copy, 0, 256), !=, 0);

  r_buffer_unref (copy);
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rbuffer, mem_append, RTEST_FAST)
{
  RBuffer * buf;
  RMem * mem;

  r_assert_cmpptr ((buf = r_buffer_new ()), !=, NULL);
  r_assert (!r_buffer_mem_append (buf, NULL));

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 256, 128)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 1);
  r_assert_cmpuint (r_buffer_get_allocsize (buf), ==, 512);
  r_assert_cmpuint (r_buffer_get_size (buf), ==, 256);
  r_assert_cmpuint (r_buffer_get_offset (buf), ==, 128);
  r_mem_unref (mem);

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 2);
  r_assert_cmpuint (r_buffer_get_allocsize (buf), ==, 512 * 2);
  r_assert_cmpuint (r_buffer_get_size (buf), ==, 256 + 512);
  r_assert_cmpuint (r_buffer_get_offset (buf), ==, 128);
  r_mem_unref (mem);

  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rbuffer, mem_prepend, RTEST_FAST)
{
  RBuffer * buf;
  RMem * mem;

  r_assert_cmpptr ((buf = r_buffer_new ()), !=, NULL);
  r_assert (!r_buffer_mem_prepend (buf, NULL));

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 256, 128)), !=, NULL);
  r_assert (r_buffer_mem_prepend (buf, mem));
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 1);
  r_assert_cmpuint (r_buffer_get_allocsize (buf), ==, 512);
  r_assert_cmpuint (r_buffer_get_size (buf), ==, 256);
  r_assert_cmpuint (r_buffer_get_offset (buf), ==, 128);
  r_mem_unref (mem);

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_prepend (buf, mem));
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 2);
  r_assert_cmpuint (r_buffer_get_allocsize (buf), ==, 512 * 2);
  r_assert_cmpuint (r_buffer_get_size (buf), ==, 256 + 512);
  r_assert_cmpuint (r_buffer_get_offset (buf), ==, 0);
  r_mem_unref (mem);

  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rbuffer, mem_insert, RTEST_FAST)
{
  RBuffer * buf;
  RMem * mem;

  r_assert_cmpptr ((buf = r_buffer_new ()), !=, NULL);
  r_assert (!r_buffer_mem_insert (buf, NULL, 0));

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 256, 128)), !=, NULL);
  r_assert (r_buffer_mem_insert (buf, mem, 1));
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 1);
  r_assert_cmpuint (r_buffer_get_allocsize (buf), ==, 512);
  r_assert_cmpuint (r_buffer_get_size (buf), ==, 256);
  r_assert_cmpuint (r_buffer_get_offset (buf), ==, 128);
  r_mem_unref (mem);

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 256, 128)), !=, NULL);
  r_assert (r_buffer_mem_insert (buf, mem, 0));
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 2);
  r_assert_cmpuint (r_buffer_get_allocsize (buf), ==, 512 * 2);
  r_assert_cmpuint (r_buffer_get_size (buf), ==, 256 + 256);
  r_assert_cmpuint (r_buffer_get_offset (buf), ==, 128);
  r_mem_unref (mem);

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_insert (buf, mem, 1));
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 3);
  r_assert_cmpuint (r_buffer_get_allocsize (buf), ==, 512 * 3);
  r_assert_cmpuint (r_buffer_get_size (buf), ==, 256 + 256 + 512);
  r_assert_cmpuint (r_buffer_get_offset (buf), ==, 128);
  r_mem_unref (mem);

  r_buffer_unref (buf);
}
RTEST_END;

static RBuffer *
fill_buffer_one_byte_per_mem (ruint count)
{
  RBuffer * buf = r_buffer_new ();
  ruint i;

  for (i = 0; i < count; i++) {
    ruint8 * payload = r_malloc (1);
    RMem * mem;
    payload[0] = (ruint8) i;
    mem = r_mem_new_take (R_MEM_FLAG_NONE, payload, 1, 1, 0);
    if (!r_buffer_mem_append (buf, mem)) {
      r_mem_unref (mem);
      r_buffer_unref (buf);
      return NULL;
    }
    r_mem_unref (mem);
  }

  return buf;
}

RTEST (rbuffer, mem_insert_overflow_at_zero, RTEST_FAST)
{
  RBuffer * buf;
  RMem * mem;
  ruint8 * payload;
  ruint8 readback[33];
  ruint i;

  r_assert_cmpptr ((buf = fill_buffer_one_byte_per_mem (32)), !=, NULL);
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 32);

  payload = r_malloc (1);
  payload[0] = 0xff;
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, payload, 1, 1, 0)), !=, NULL);
  r_assert (r_buffer_mem_insert (buf, mem, 0));
  r_mem_unref (mem);

  /* The whole suffix collapses into a single mem behind the new one. */
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 2);
  r_assert_cmpuint (r_buffer_get_size (buf), ==, 33);
  r_assert_cmpuint (r_buffer_extract (buf, 0, readback, sizeof (readback)), ==, 33);
  r_assert_cmpuint (readback[0], ==, 0xff);
  for (i = 0; i < 32; i++)
    r_assert_cmpuint (readback[i + 1], ==, i);

  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rbuffer, mem_insert_overflow_in_middle, RTEST_FAST)
{
  RBuffer * buf;
  RMem * mem;
  ruint8 * payload;
  ruint8 readback[33];
  ruint i;

  r_assert_cmpptr ((buf = fill_buffer_one_byte_per_mem (32)), !=, NULL);

  payload = r_malloc (1);
  payload[0] = 0xff;
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, payload, 1, 1, 0)), !=, NULL);
  r_assert (r_buffer_mem_insert (buf, mem, 15));
  r_mem_unref (mem);

  /* prefix=15, suffix=17 -> suffix collapses: [orig 0..14, new, merged]. */
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 17);
  r_assert_cmpuint (r_buffer_get_size (buf), ==, 33);
  r_assert_cmpuint (r_buffer_extract (buf, 0, readback, sizeof (readback)), ==, 33);
  for (i = 0; i < 15; i++)
    r_assert_cmpuint (readback[i], ==, i);
  r_assert_cmpuint (readback[15], ==, 0xff);
  for (i = 15; i < 32; i++)
    r_assert_cmpuint (readback[i + 1], ==, i);

  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rbuffer, mem_insert_overflow_before_last, RTEST_FAST)
{
  RBuffer * buf;
  RMem * mem;
  ruint8 * payload;
  ruint8 readback[33];
  ruint i;

  r_assert_cmpptr ((buf = fill_buffer_one_byte_per_mem (32)), !=, NULL);

  payload = r_malloc (1);
  payload[0] = 0xff;
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, payload, 1, 1, 0)), !=, NULL);
  r_assert (r_buffer_mem_insert (buf, mem, 31));
  r_mem_unref (mem);

  /* prefix=31, suffix=1 -> prefix collapses: [merged, new, orig[31]]. */
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 3);
  r_assert_cmpuint (r_buffer_get_size (buf), ==, 33);
  r_assert_cmpuint (r_buffer_extract (buf, 0, readback, sizeof (readback)), ==, 33);
  for (i = 0; i < 31; i++)
    r_assert_cmpuint (readback[i], ==, i);
  r_assert_cmpuint (readback[31], ==, 0xff);
  r_assert_cmpuint (readback[32], ==, 31);

  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rbuffer, mem_prepend_overflow, RTEST_FAST)
{
  RBuffer * buf;
  RMem * mem;
  ruint8 * payload;
  ruint8 readback[33];
  ruint i;

  r_assert_cmpptr ((buf = fill_buffer_one_byte_per_mem (32)), !=, NULL);

  payload = r_malloc (1);
  payload[0] = 0xff;
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, payload, 1, 1, 0)), !=, NULL);
  r_assert (r_buffer_mem_prepend (buf, mem));
  r_mem_unref (mem);

  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 2);
  r_assert_cmpuint (r_buffer_extract (buf, 0, readback, sizeof (readback)), ==, 33);
  r_assert_cmpuint (readback[0], ==, 0xff);
  for (i = 0; i < 32; i++)
    r_assert_cmpuint (readback[i + 1], ==, i);

  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rbuffer, mem_insert_overflow_frees_slots, RTEST_FAST)
{
  RBuffer * buf;
  RMem * mem;
  ruint8 * payload;
  ruint i;

  /* After one overflowing insert at idx=16, prefix=16 ties suffix=16, so
   * the suffix collapses and a batch of slots is freed. Verify several
   * subsequent inserts succeed without triggering another collapse. */
  r_assert_cmpptr ((buf = fill_buffer_one_byte_per_mem (32)), !=, NULL);

  payload = r_malloc (1);
  payload[0] = 0xff;
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, payload, 1, 1, 0)), !=, NULL);
  r_assert (r_buffer_mem_insert (buf, mem, 16));
  r_mem_unref (mem);

  /* prefix=16, suffix=16, tie -> suffix collapses: 16 originals + new + merged = 18. */
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 18);

  for (i = 0; i < 13; i++) {
    payload = r_malloc (1);
    payload[0] = (ruint8) (0xa0 + i);
    r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, payload, 1, 1, 0)), !=, NULL);
    r_assert (r_buffer_mem_insert (buf, mem, 5));
    r_mem_unref (mem);
  }

  /* 18 + 13 = 31, still below R_BUFFER_MAX_MEM (32), no further collapse. */
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 31);

  r_buffer_unref (buf);
}
RTEST_END;

static RMemVTable g__test_copied_sys;
static rsize g__test_copied;

static rpointer
r_test_copied_malloc (rsize size)
{
  g__test_copied += size;
  return g__test_copied_sys.malloc (size);
}

static rboolean
r_test_buffer_add_last (RBuffer ** buf, RMem * mem)
{
  return r_buffer_mem_append (*buf, mem);
}

static rboolean
r_test_buffer_add_first (RBuffer ** buf, RMem * mem)
{
  return r_buffer_mem_prepend (*buf, mem);
}

static rboolean
r_test_buffer_add_second (RBuffer ** buf, RMem * mem)
{
  return r_buffer_mem_insert (*buf, mem, 1);
}

static rboolean
r_test_buffer_add_merge_take (RBuffer ** buf, RMem * mem)
{
  RBuffer * other;

  if ((other = r_buffer_new ()) == NULL || !r_buffer_mem_append (other, mem))
    return FALSE;
  return (*buf = r_buffer_merge_take (*buf, other, NULL)) != NULL;
}

static const struct {
  rboolean (*add) (RBuffer ** buf, RMem * mem);
  rboolean reverse;   /* what is added last comes first */
  ruint fixed;        /* parts that nothing gets in front of */
} g__test_buffer_adds[] = {
  { r_test_buffer_add_last,       FALSE,  0 },
  { r_test_buffer_add_first,      TRUE,   0 },
  { r_test_buffer_add_second,     TRUE,   1 },
  { r_test_buffer_add_merge_take, FALSE,  0 },
};

#define R_TEST_ADD_PARTS      4096
#define R_TEST_ADD_PARTSIZE   64

/* What is there already isn't copied again and again. */
RTEST_LOOP (rbuffer, add_over_and_over, RTEST_FAST, 0, R_N_ELEMENTS (g__test_buffer_adds))
{
  const ruint fixed = g__test_buffer_adds[__i].fixed;
  RBuffer * buf;
  RMemVTable hook;
  RMem * mem;
  ruint8 part[R_TEST_ADD_PARTSIZE];
  ruint i, expected;
  rboolean ok = TRUE;

  r_mem_get_vtable (&g__test_copied_sys);
  hook = g__test_copied_sys;
  hook.malloc = r_test_copied_malloc;

  r_assert_cmpptr ((buf = r_buffer_new ()), !=, NULL);
  g__test_copied = 0;
  for (i = 0; i < R_TEST_ADD_PARTS && ok; i++) {
    r_memset (part, 0, sizeof (part));
    r_memcpy (part, &i, sizeof (i));
    r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_memdup (part, sizeof (part)),
            sizeof (part), sizeof (part), 0)), !=, NULL);
    r_mem_set_vtable (&hook);
    ok = g__test_buffer_adds[__i].add (&buf, mem);
    r_mem_set_vtable (&g__test_copied_sys);
    r_mem_unref (mem);
  }
  r_assert (ok);
  r_assert_cmpuint (g__test_copied, <, 16 * R_TEST_ADD_PARTS * R_TEST_ADD_PARTSIZE);

  r_assert_cmpuint (r_buffer_get_size (buf), ==, R_TEST_ADD_PARTS * R_TEST_ADD_PARTSIZE);
  for (i = 0; i < R_TEST_ADD_PARTS; i++) {
    ruint got;

    if (g__test_buffer_adds[__i].reverse && i >= fixed)
      expected = R_TEST_ADD_PARTS - 1 - (i - fixed);
    else
      expected = i;
    r_assert_cmpuint (r_buffer_extract (buf, i * R_TEST_ADD_PARTSIZE, &got, sizeof (got)), ==, sizeof (got));
    r_assert_cmpuint (got, ==, expected);
  }
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rbuffer, mem_replace, RTEST_FAST)
{
  RBuffer * buf;
  RMem * mem;

  r_assert_cmpptr ((buf = r_buffer_new ()), !=, NULL);
  r_assert (!r_buffer_mem_replace (buf, 0, NULL));

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 256, 128)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 2);
  r_assert_cmpuint (r_buffer_get_allocsize (buf), ==, 512 * 2);
  r_assert_cmpuint (r_buffer_get_size (buf), ==, 256 + 512);
  r_assert_cmpuint (r_buffer_get_offset (buf), ==, 128);

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 512, 0)), !=, NULL);
  r_assert (!r_buffer_mem_replace (buf, 2, mem));
  r_assert (r_buffer_mem_replace (buf, 0, mem));
  r_mem_unref (mem);

  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 2);
  r_assert_cmpuint (r_buffer_get_allocsize (buf), ==, 512 * 2);
  r_assert_cmpuint (r_buffer_get_size (buf), ==, 512 + 512);
  r_assert_cmpuint (r_buffer_get_offset (buf), ==, 0);

  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rbuffer, mem_replace_range, RTEST_FAST)
{
  RBuffer * buf;
  RMem * mem;

  r_assert_cmpptr ((buf = r_buffer_new ()), !=, NULL);
  r_assert (!r_buffer_mem_replace_range (buf, 0, 1, NULL));

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 256, 128)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 256, 128)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 5);
  r_assert_cmpuint (r_buffer_get_size (buf), ==, 2048);

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (128), 128, 128, 0)), !=, NULL);
  r_assert (!r_buffer_mem_replace_range (buf, 2, 4, mem));
  r_assert (r_buffer_mem_replace_range (buf, 1, 3, mem));
  r_mem_unref (mem);
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 3);
  r_assert_cmpuint (r_buffer_get_size (buf), ==, 256 + 128 + 512);

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (128), 128, 128, 0)), !=, NULL);
  r_assert (r_buffer_mem_replace_all (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 1);
  r_assert_cmpuint (r_buffer_get_size (buf), ==, 128);

  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rbuffer, mem_peek, RTEST_FAST)
{
  RBuffer * buf;
  RMem * mem;

  r_assert_cmpptr ((buf = r_buffer_new ()), !=, NULL);
  r_assert_cmpptr ((mem = r_buffer_mem_peek (buf, 0)), ==, NULL);

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 256, 128)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);

  r_assert_cmpptr ((mem = r_buffer_mem_peek (buf, 2)), ==, NULL);

  r_assert_cmpptr ((mem = r_buffer_mem_peek (buf, 0)), !=, NULL);
  r_assert_cmpuint (mem->allocsize, ==, 512);
  r_assert_cmpuint (mem->size, ==, 256);
  r_assert_cmpuint (mem->offset, ==, 128);
  r_mem_unref (mem);

  r_assert_cmpptr ((mem = r_buffer_mem_peek (buf, 1)), !=, NULL);
  r_assert_cmpuint (mem->allocsize, ==, 512);
  r_assert_cmpuint (mem->size, ==, 512);
  r_assert_cmpuint (mem->offset, ==, 0);
  r_mem_unref (mem);

  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rbuffer, mem_remove, RTEST_FAST)
{
  RBuffer * buf;
  RMem * mem;

  r_assert_cmpptr ((buf = r_buffer_new ()), !=, NULL);
  r_assert_cmpptr ((mem = r_buffer_mem_remove (buf, 0)), ==, NULL);

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 256, 128)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);

  r_assert_cmpptr ((mem = r_buffer_mem_remove (buf, 2)), ==, NULL);
  r_assert_cmpptr ((mem = r_buffer_mem_remove (buf, 0)), !=, NULL);
  r_assert_cmpuint (mem->allocsize, ==, 512);
  r_assert_cmpuint (mem->size, ==, 256);
  r_assert_cmpuint (mem->offset, ==, 128);
  r_mem_unref (mem);

  r_assert_cmpptr ((mem = r_buffer_mem_remove (buf, 1)), ==, NULL);
  r_assert_cmpptr ((mem = r_buffer_mem_remove (buf, 0)), !=, NULL);
  r_assert_cmpuint (mem->allocsize, ==, 512);
  r_assert_cmpuint (mem->size, ==, 512);
  r_assert_cmpuint (mem->offset, ==, 0);
  r_mem_unref (mem);

  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rbuffer, mem_clear, RTEST_FAST)
{
  RBuffer * buf;
  RMem * mem;

  r_assert_cmpptr ((buf = r_buffer_new ()), !=, NULL);
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 0);

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 256, 128)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);

  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 2);
  r_buffer_mem_clear (buf);
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 0);
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rbuffer, mem_find, RTEST_FAST)
{
  RBuffer * buf;
  RMem * mem;
  ruint idx = 42, count = 42;
  rsize offset = RSIZE_MAX, size = RSIZE_MAX;

  r_assert_cmpptr ((buf = r_buffer_new ()), !=, NULL);
  r_assert (!r_buffer_mem_find (buf, 0, 256, &idx, &count, &offset, &size));

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 256, 128)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 4);

  r_assert (!r_buffer_mem_find (buf, 0, 2048+1, &idx, &count, &offset, &size));
  r_assert (r_buffer_mem_find (buf, 0, 256, NULL, NULL, NULL, NULL));

  r_assert (r_buffer_mem_find (buf, 0, 256, &idx, &count, &offset, &size));
  r_assert_cmpuint (idx, ==, 0);
  r_assert_cmpuint (count, ==, 1);
  r_assert_cmpuint (offset, ==, 0);
  r_assert_cmpuint (size, ==, 256);

  r_assert (r_buffer_mem_find (buf, 1, 256, &idx, &count, &offset, &size));
  r_assert_cmpuint (idx, ==, 0);
  r_assert_cmpuint (count, ==, 2);
  r_assert_cmpuint (offset, ==, 1); /* offset 1 into idx 0 */
  r_assert_cmpuint (size, ==, 1);   /* size 1 of idx 1 */

  r_assert (r_buffer_mem_find (buf, 256 + 42, 512, &idx, &count, &offset, &size));
  r_assert_cmpuint (idx, ==, 1);
  r_assert_cmpuint (count, ==, 2);
  r_assert_cmpuint (offset, ==, 42); /* offset 42 into idx 1 */
  r_assert_cmpuint (size, ==, 42); /* size 42 of idx 2 */

  r_assert (r_buffer_mem_find (buf, 0, -1, &idx, &count, &offset, &size));
  r_assert_cmpuint (idx, ==, 0);
  r_assert_cmpuint (count, ==, 4);
  r_assert_cmpuint (offset, ==, 0);
  r_assert_cmpuint (size, ==, 512);

  r_assert (r_buffer_mem_find (buf, 512, -1, &idx, &count, &offset, &size));
  r_assert_cmpuint (idx, ==, 1);
  r_assert_cmpuint (count, ==, 3);
  r_assert_cmpuint (offset, ==, 256);
  r_assert_cmpuint (size, ==, 512);

  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rbuffer, append_mem_from_buffer, RTEST_FAST)
{
  RBuffer * buf1, * buf2;
  RMem * mem;

  r_assert_cmpptr ((buf1 = r_buffer_new ()), !=, NULL);
  r_assert_cmpptr ((buf2 = r_buffer_new ()), !=, NULL);
  r_assert_cmpuint (r_buffer_get_size (buf1), ==, 0);
  r_assert_cmpuint (r_buffer_get_size (buf2), ==, 0);

  r_assert (r_buffer_append_mem_from_buffer (buf1, buf2));
  r_assert_cmpuint (r_buffer_get_size (buf1), ==, 0);

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 256, 128)), !=, NULL);
  r_assert (r_buffer_mem_append (buf2, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf2, mem));
  r_mem_unref (mem);

  r_assert_cmpuint (r_buffer_get_size (buf1), ==, 0);
  r_assert (r_buffer_append_mem_from_buffer (buf1, buf2));
  r_buffer_unref (buf2);
  r_assert_cmpuint (r_buffer_mem_count (buf1), ==, 2);
  r_assert_cmpuint (r_buffer_get_size (buf1), ==, 768);

  r_buffer_unref (buf1);
}
RTEST_END;

RTEST (rbuffer, append_view, RTEST_FAST)
{
  RBuffer * buf1, * buf2;
  RMem * mem;

  r_assert_cmpptr ((buf1 = r_buffer_new ()), !=, NULL);
  r_assert_cmpptr ((buf2 = r_buffer_new ()), !=, NULL);
  r_assert_cmpuint (r_buffer_get_size (buf1), ==, 0);
  r_assert_cmpuint (r_buffer_get_size (buf2), ==, 0);

  r_assert (r_buffer_append_view (buf1, buf2, 0, -1));
  r_assert_cmpuint (r_buffer_get_size (buf1), ==, 0);

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 256, 128)), !=, NULL);
  r_assert (r_buffer_mem_append (buf2, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf2, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf2, mem));
  r_mem_unref (mem);

  r_assert_cmpuint (r_buffer_get_size (buf1), ==, 0);
  r_assert (r_buffer_append_view (buf1, buf2, 42, -1));
  r_assert_cmpuint (r_buffer_mem_count (buf1), ==, 3);
  r_assert_cmpuint (r_buffer_get_size (buf1), ==, 1280 - 42);

  r_buffer_mem_clear (buf1);
  r_assert_cmpuint (r_buffer_get_size (buf1), ==, 0);
  r_assert (r_buffer_append_view (buf1, buf2, 42, 512));
  r_assert_cmpuint (r_buffer_mem_count (buf1), ==, 2);
  r_assert_cmpuint (r_buffer_get_size (buf1), ==, 512);

  r_buffer_unref (buf2);
  r_buffer_unref (buf1);
}
RTEST_END;

RTEST (rbuffer, append_view_over_segments, RTEST_FAST)
{
  static const rchar * const segments[] = { "abcd", "ef", "ghij" };
  rchar all[11] = { 0 }, got[11];
  RBuffer * from, * view;
  rsize i, offset, size;

  r_assert_cmpptr ((from = r_buffer_new ()), !=, NULL);
  for (i = 0; i < R_N_ELEMENTS (segments); i++) {
    r_assert_cmpptr ((view = r_buffer_new_dup (segments[i], r_strlen (segments[i]))), !=, NULL);
    r_assert (r_buffer_append_mem_from_buffer (from, view));
    r_buffer_unref (view);
  }
  r_assert_cmpuint (r_buffer_extract (from, 0, all, sizeof (all)), ==, sizeof (all) - 1);

  for (offset = 0; offset < sizeof (all) - 1; offset++) {
    for (size = 1; size <= sizeof (all) - 1 - offset; size++) {
      r_assert_cmpptr ((view = r_buffer_new ()), !=, NULL);
      r_assert (r_buffer_append_view (view, from, offset, (rssize) size));
      r_assert_cmpuint (r_buffer_extract (view, 0, got, sizeof (got)), ==, size);
      r_assert_cmpint (r_memcmp (got, all + offset, size), ==, 0);
      r_buffer_unref (view);
    }
  }
  r_buffer_unref (from);
}
RTEST_END;

RTEST (rbuffer, merge_take, RTEST_FAST)
{
  RBuffer * buf1, * buf2, * merged;
  RMem * mem;

  r_assert_cmpptr ((buf1 = r_buffer_new ()), !=, NULL);
  r_assert_cmpptr ((buf2 = r_buffer_new ()), !=, NULL);

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 256, 128)), !=, NULL);
  r_assert (r_buffer_mem_append (buf1, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf1, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf1, mem));
  r_mem_unref (mem);

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 256, 128)), !=, NULL);
  r_assert (r_buffer_mem_append (buf2, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf2, mem));
  r_mem_unref (mem);

  r_assert_cmpuint (r_buffer_mem_count (buf1), ==, 3);
  r_assert_cmpuint (r_buffer_get_size (buf1), ==, 1280);
  r_assert_cmpuint (r_buffer_mem_count (buf2), ==, 2);
  r_assert_cmpuint (r_buffer_get_size (buf2), ==, 768);

  r_assert_cmpptr ((merged = r_buffer_merge_take (buf1, buf2, NULL)), !=, NULL);
  r_assert_cmpuint (r_buffer_mem_count (merged), ==, 5);
  r_assert_cmpuint (r_buffer_get_size (merged), ==, 1280 + 768);

  r_buffer_unref (merged);
}
RTEST_END;

static RBuffer *
r_test_buffer_new_bytes (const ruint8 * data, ruint count)
{
  RBuffer * ret;
  RMem * mem;
  ruint i;

  r_assert_cmpptr ((ret = r_buffer_new ()), !=, NULL);
  for (i = 0; i < count; i++) {
    r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_memdup (&data[i], 1), 1, 1, 0)), !=, NULL);
    r_assert (r_buffer_mem_append (ret, mem));
    r_mem_unref (mem);
  }

  return ret;
}

RTEST (rbuffer, merge_take_overflow, RTEST_FAST)
{
  RBuffer * a, * b, * c, * merged;
  ruint8 data[60];
  ruint i;

  for (i = 0; i < sizeof (data); i++)
    data[i] = (ruint8)i;

  /* a and b have too many segments for one buffer, c is moved as it is */
  a = r_test_buffer_new_bytes (&data[0], 20);
  b = r_test_buffer_new_bytes (&data[20], 20);
  c = r_test_buffer_new_bytes (&data[40], 20);

  r_assert_cmpptr ((merged = r_buffer_merge_take (a, b, c, NULL)), !=, NULL);
  r_assert_cmpuint (r_buffer_mem_count (merged), ==, 1 + 20);
  r_assert_cmpbufmem (merged, 0, -1, ==, data, sizeof (data));
  r_buffer_unref (merged);
}
RTEST_END;

RTEST (rbuffer, merge_take_array, RTEST_FAST)
{
  RBuffer * arr[3], * merged;
  ruint8 data[60];
  ruint i;

  for (i = 0; i < sizeof (data); i++)
    data[i] = (ruint8)i;

  /* few segments are moved */
  for (i = 0; i < 3; i++)
    arr[i] = r_test_buffer_new_bytes (&data[i * 5], 5);
  r_assert_cmpptr ((merged = r_buffer_merge_take_array (arr, 3)), !=, NULL);
  r_assert_cmpuint (r_buffer_mem_count (merged), ==, 15);
  r_assert_cmpbufmem (merged, 0, -1, ==, data, 15);
  r_buffer_unref (merged);

  /* many are copied into one */
  for (i = 0; i < 3; i++)
    arr[i] = r_test_buffer_new_bytes (&data[i * 20], 20);
  r_assert_cmpptr ((merged = r_buffer_merge_take_array (arr, 3)), !=, NULL);
  r_assert_cmpuint (r_buffer_mem_count (merged), ==, 1);
  r_assert_cmpbufmem (merged, 0, -1, ==, data, sizeof (data));
  r_buffer_unref (merged);
}
RTEST_END;

RTEST (rbuffer, resize, RTEST_FAST)
{
  RBuffer * buf;
  RMem * mem;

  r_assert_cmpptr ((buf = r_buffer_new ()), !=, NULL);
  r_assert (!r_buffer_resize (buf, 0, 256));

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 256, 128)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 4);

  r_assert (!r_buffer_resize (buf, 1, 2048));

  r_assert (r_buffer_resize (buf, 768, 1024));
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 4);
  r_assert_cmpptr ((mem = r_buffer_mem_peek (buf, 0)), !=, NULL);
  r_assert_cmpuint (mem->offset, ==, 512);
  r_assert_cmpuint (mem->size, ==, 0);
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_buffer_mem_peek (buf, 1)), !=, NULL);
  r_assert_cmpuint (mem->offset, ==, 256);
  r_assert_cmpuint (mem->size, ==, 256);
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_buffer_mem_peek (buf, 2)), !=, NULL);
  r_assert_cmpuint (mem->offset, ==, 0);
  r_assert_cmpuint (mem->size, ==, 512);
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_buffer_mem_peek (buf, 3)), !=, NULL);
  r_assert_cmpuint (mem->offset, ==, 0);
  r_assert_cmpuint (mem->size, ==, 256);
  r_mem_unref (mem);

  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rbuffer, resize_wraps, RTEST_FAST)
{
  static const ruint8 data[16] = { 1, 2, 3, 4, 5, 6, 7, 8 };
  RBuffer * buf;

  r_assert_cmpptr ((buf = r_buffer_new_dup (data, sizeof (data))), !=, NULL);
  r_assert (!r_buffer_resize (buf, RSIZE_MAX - 7, 16));
  r_assert (!r_buffer_resize (buf, 16, RSIZE_MAX - 7));
  r_assert_cmpbufmem (buf, 0, -1, ==, data, sizeof (data));
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rbuffer, shrink, RTEST_FAST)
{
  RBuffer * buf;
  RMem * mem;

  r_assert_cmpptr ((buf = r_buffer_new ()), !=, NULL);
  r_assert (!r_buffer_shrink (buf, 256));
  r_assert (r_buffer_shrink (buf, 0));

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 256, 128)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);

  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 2);
  r_assert_cmpuint (r_buffer_get_size (buf), ==, 256 + 512);
  r_assert (!r_buffer_shrink (buf, 1024));
  r_assert (r_buffer_shrink (buf, 512));
  r_assert_cmpuint (r_buffer_get_size (buf), ==, 256 + 256);
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 2);

  r_assert (r_buffer_shrink (buf, 128));
  r_assert_cmpuint (r_buffer_get_size (buf), ==, 128);
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 1);

  r_assert (!r_buffer_shrink (buf, 512));
  r_assert (r_buffer_shrink (buf, 0));
  r_assert_cmpuint (r_buffer_get_size (buf), ==, 0);
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 0);

  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rbuffer, map, RTEST_FAST)
{
  RBuffer * buf;
  RMem * mem;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;

  r_assert_cmpptr ((buf = r_buffer_new ()), !=, NULL);

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_READONLY, r_malloc0 (512), 512, 256, 128)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, r_malloc0 (512), 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 4);

  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));
  r_assert_cmpuint (info.size, ==, 3 * 512 + 256);
  r_assert (r_buffer_unmap (buf, &info));
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 4);

  r_assert_cmpptr ((mem = r_buffer_mem_remove (buf, 0)), !=, NULL);
  r_mem_unref (mem);
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 3);
  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));
  r_assert_cmpuint (info.size, ==, 3 * 512);
  r_assert (r_buffer_unmap (buf, &info));
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 1);

  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rbuffer, map_range, RTEST_FAST)
{
  RBuffer * buf;
  RMem * mem;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  ruint8 * data[4] = { r_malloc0 (512), r_malloc0 (512), r_malloc0 (512), r_malloc0 (512) };

  r_memset (data[0], 0x22, 512);
  r_memset (data[1], 0x32, 512);
  r_memset (data[2], 0x42, 512);
  r_memset (data[3], 0xff, 512);

  r_assert_cmpptr ((buf = r_buffer_new ()), !=, NULL);

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_READONLY, data[0], 512, 256, 128)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, data[1], 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, data[2], 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, data[3], 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 4);

  r_assert (!r_buffer_map_mem_range (buf, 2, 3, &info, R_MEM_MAP_READ));
  r_assert (r_buffer_map_mem_range (buf, 1, 2, &info, R_MEM_MAP_READ));
  r_assert_cmpuint (info.size, ==, 1024);
  r_assert_cmpptr (info.data, !=, data[1]);
  r_assert_cmpmem (info.data, ==, data[1], 512);
  r_assert_cmpmem (info.data + 512, ==, data[2], 512);
  r_assert (r_buffer_unmap (buf, &info));
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 4);

  r_assert (r_buffer_map_mem_range (buf, 1, 2, &info, R_MEM_MAP_READ));
  r_assert (r_buffer_unmap (buf, &info));
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rbuffer, map_range_all, RTEST_FAST)
{
  RBuffer * buf;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  ruint8 * data;

  r_assert_cmpptr ((data = r_malloc0 (1024)), !=, NULL);
  r_memset (data + 256, 0x22, 512);
  r_assert_cmpptr ((buf = r_buffer_new_take (data, 1024)), !=, NULL);

  r_assert (r_buffer_map_mem_range (buf, 0, 1, &info, R_MEM_MAP_READ));
  r_assert (r_buffer_unmap (buf, &info));

  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rbuffer, map_bytes, RTEST_FAST)
{
  RBuffer * buf;
  RMem * mem;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  ruint8 * data[4] = { r_malloc0 (512), r_malloc0 (512), r_malloc0 (512), r_malloc0 (512) };

  r_memset (data[0], 0x22, 512);
  r_memset (data[1], 0x32, 512);
  r_memset (data[2], 0x42, 512);
  r_memset (data[3], 0xff, 512);

  r_assert_cmpptr ((buf = r_buffer_new ()), !=, NULL);

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_READONLY, data[0], 512, 256, 128)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, data[1], 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, data[2], 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, data[3], 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 4);
  r_assert_cmpuint (r_buffer_get_size (buf), ==, 3 * 512 + 256);

  r_assert (r_buffer_map_byte_range (buf, 512, 512, &info, R_MEM_MAP_READ));
  r_assert_cmpuint (info.size, ==, 512);
  r_assert_cmpmem (info.data, ==, data[1] + 256, 256);
  r_assert_cmpmem (info.data + 256, ==, data[2], 256);
  r_assert (r_buffer_unmap (buf, &info));
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 4);

  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rbuffer, cmp, RTEST_FAST)
{
  RBuffer * buf1, * buf2;
  RMem * mem;
  ruint8 * data[] = {
    r_malloc0 (512), r_malloc0 (512), r_malloc0 (512), r_malloc0 (512),
    r_malloc0 (512), r_malloc0 (512),
  };

  r_memset (data[0], 0x22, 512);
  r_memset (data[1], 0x32, 512);
  r_memset (data[2], 0x42, 512);
  r_memset (data[3], 0xff, 512);
  r_memset (data[4], 0x22, 512);
  r_memset (data[5], 0xff, 512);

  r_assert_cmpptr ((buf1 = r_buffer_new ()), !=, NULL);
  r_assert_cmpptr ((buf2 = r_buffer_new ()), !=, NULL);

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_READONLY, data[0], 512, 256, 128)), !=, NULL);
  r_assert (r_buffer_mem_append (buf1, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, data[1], 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf1, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, data[2], 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf1, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, data[3], 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf1, mem));
  r_mem_unref (mem);
  r_assert_cmpuint (r_buffer_mem_count (buf1), ==, 4);
  r_assert_cmpuint (r_buffer_get_size (buf1), ==, 3 * 512 + 256);

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_READONLY, data[4], 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf2, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, data[5], 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf2, mem));
  r_mem_unref (mem);

  r_assert_cmpint (r_buffer_cmp (buf1, 0, NULL, 0, 256), >, 0);
  r_assert_cmpint (r_buffer_cmp (NULL, 0, buf2, 0, 256), <, 0);
  r_assert_cmpint (r_buffer_cmp (buf1, 0, buf2, 0, 256), ==, 0);
  r_assert_cmpint (r_buffer_cmp (buf1, 512, buf2, 0, 512), !=, 0);
  r_assert_cmpint (r_buffer_cmp (buf1, 2 * 512 + 256, buf2, 512, 512), ==, 0);

  r_buffer_unref (buf1);
  r_buffer_unref (buf2);
}
RTEST_END;

RTEST (rbuffer, memcmp, RTEST_FAST)
{
  RBuffer * buf;
  RMem * mem;
  ruint8 * data[4] = { r_malloc0 (512), r_malloc0 (512), r_malloc0 (512), r_malloc0 (512) };
  ruint8 * test = r_malloc (2048);

  r_memset (data[0], 0x22, 512);
  r_memset (data[1], 0x32, 512);
  r_memset (data[2], 0x42, 512);
  r_memset (data[3], 0xff, 512);

  r_assert_cmpptr ((buf = r_buffer_new ()), !=, NULL);

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_READONLY, data[0], 512, 256, 128)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, data[1], 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, data[2], 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, data[3], 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 4);
  r_assert_cmpuint (r_buffer_get_size (buf), ==, 3 * 512 + 256);

  r_assert_cmpint (r_buffer_memcmp (NULL, 0, NULL, 0), <, 0);
  r_assert_cmpint (r_buffer_memcmp (buf, 0, NULL, 0), >, 0);
  r_assert_cmpint (r_buffer_memcmp (buf, 0, data[0], 0), ==, 0);
  r_assert_cmpint (r_buffer_memcmp (buf, 0, data[0], 256), ==, 0);
  r_assert_cmpint (r_buffer_memcmp (buf, 0, data[1], 256), <, 0);
  r_assert_cmpint (r_buffer_memcmp (buf, 256, data[1], 512), ==, 0);

  r_memset (test +    0, 0x22, 256);
  r_memset (test +  256, 0x32, 512);
  r_memset (test +  768, 0x42, 512);
  r_memset (test + 1280, 0xff, 512);
  r_assert_cmpint (r_buffer_memcmp (buf, 256, test, 1792), >, 0);
  r_assert_cmpint (r_buffer_memcmp (buf, 0, test, 1792), ==, 0);
  r_assert_cmpint (r_buffer_memcmp (buf, 128, test, 512), >, 0);
  r_assert_cmpint (r_buffer_memcmp (buf, 768, test, 512), >, 0);

  r_free (test);
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rbuffer, memset, RTEST_FAST)
{
  RBuffer * buf;
  RMem * mem;
  ruint8 * data[4] = { r_malloc0 (512), r_malloc0 (512), r_malloc0 (512), r_malloc0 (512) };
  ruint8 * test = r_malloc0 (512);

  r_memset (data[0], 0x22, 512);
  r_memset (data[1], 0x32, 512);
  r_memset (data[2], 0x42, 512);
  r_memset (data[3], 0xff, 512);

  r_assert_cmpptr ((buf = r_buffer_new ()), !=, NULL);

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_READONLY, data[0], 512, 256, 128)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, data[1], 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, data[2], 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, data[3], 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 4);
  r_assert_cmpuint (r_buffer_get_size (buf), ==, 3 * 512 + 256);

  r_assert_cmpuint (r_buffer_memset (buf, 0, 0xff, 512), ==, 0);
  r_assert_cmpmem (data[1], !=, test, 512);
  r_assert_cmpuint (r_buffer_memset (buf, 256, 0x00, 512), ==, 512);
  r_assert_cmpmem (data[1], ==, test, 512);

  r_assert_cmpuint (r_buffer_memset (buf, 1024, 0x00, 1024), ==, 768);
  r_assert_cmpmem (data[3], ==, test, 512);

  r_free (test);
  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rbuffer, fill, RTEST_FAST)
{
  RBuffer * buf;
  RMem * mem;
  ruint8 * data[4] = { r_malloc0 (512), r_malloc0 (512), r_malloc0 (512), r_malloc0 (512) };
  ruint8 fill[512];

  r_memset (data[0], 0x22, 512);
  r_memset (data[1], 0x32, 512);
  r_memset (data[2], 0x42, 512);
  r_memset (data[3], 0xff, 512);

  r_assert_cmpptr ((buf = r_buffer_new ()), !=, NULL);

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_READONLY, data[3], 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, data[0], 512, 256, 128)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, data[1], 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, data[2], 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 4);
  r_assert_cmpuint (r_buffer_get_size (buf), ==, 3 * 512 + 256);

  r_memset (fill, 0xcc, 512);
  r_assert_cmpuint (r_buffer_fill (buf, 0, NULL, 512), ==, 0);
  r_assert_cmpuint (r_buffer_fill (buf, 0, fill, 0), ==, 0);
  r_assert_cmpuint (r_buffer_fill (buf, 0, fill, 512), ==, 0);
  r_assert_cmpuint (r_buffer_fill (buf, 512, fill, 512), ==, 512);
  r_assert_cmpmem (data[0] + 128, ==, &fill[  0], 256);
  r_assert_cmpmem (data[1],       ==, &fill[256], 256);

  r_assert_cmpuint (r_buffer_fill (buf, 1280, fill, 512), ==, 512);
  r_assert_cmpmem (data[2],       ==, fill, 512);
  r_memset (fill, 0xdd, 512);
  r_assert_cmpuint (r_buffer_fill (buf, 1536, fill, 512), ==, 256);
  r_memset (fill, 0xcc, 256);
  r_assert_cmpmem (data[2],       ==, fill, 512);

  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rbuffer, extract, RTEST_FAST)
{
  RBuffer * buf;
  RMem * mem;
  ruint8 * data[4] = { r_malloc0 (512), r_malloc0 (512), r_malloc0 (512), r_malloc0 (512) };
  ruint8 extract[512];

  r_memset (data[0], 0x22, 512);
  r_memset (data[1], 0x32, 512);
  r_memset (data[2], 0x42, 512);
  r_memset (data[3], 0xff, 512);

  r_assert_cmpptr ((buf = r_buffer_new ()), !=, NULL);

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_READONLY, data[0], 512, 256, 128)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, data[1], 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, data[2], 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, data[3], 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 4);
  r_assert_cmpuint (r_buffer_get_size (buf), ==, 3 * 512 + 256);

  r_assert_cmpuint (r_buffer_extract (buf, 0, NULL, 512), ==, 0);
  r_assert_cmpuint (r_buffer_extract (buf, 0, extract, 0), ==, 0);
  r_assert_cmpuint (r_buffer_extract (buf, 0, extract, 512), ==, 512);
  r_assert_cmpmem (&extract[  0], ==, data[0], 256);
  r_assert_cmpmem (&extract[256], ==, data[1], 256);

  r_assert_cmpuint (r_buffer_extract (buf, 256, extract, 512), ==, 512);
  r_assert_cmpmem (&extract[  0], ==, data[1], 512);
  r_assert_cmpuint (r_buffer_extract (buf, 1280, extract, 512), ==, 512);
  r_assert_cmpmem (&extract[  0], ==, data[3], 512);
  r_assert_cmpuint (r_buffer_extract (buf, 1536, extract, 512), ==, 256);

  r_buffer_unref (buf);
}
RTEST_END;

RTEST (rbuffer, replace_byte_range, RTEST_FAST)
{
  RBuffer * buf, * from, * out;
  RMem * mem;
  ruint8 * data[5] = { r_malloc0 (512), r_malloc0 (512), r_malloc0 (512), r_malloc0 (512), r_malloc0 (512) };

  r_memset (data[0], 0x22, 512);
  r_memset (data[1], 0x32, 512);
  r_memset (data[2], 0x42, 512);
  r_memset (data[3], 0xff, 512);
  r_memset (data[4], 0x11, 512);

  r_assert_cmpptr ((buf = r_buffer_new ()), !=, NULL);

  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_READONLY, data[0], 512, 256, 128)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, data[1], 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, data[2], 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE, data[3], 512, 512, 0)), !=, NULL);
  r_assert (r_buffer_mem_append (buf, mem));
  r_mem_unref (mem);
  r_assert_cmpuint (r_buffer_mem_count (buf), ==, 4);

  r_assert_cmpuint (r_buffer_get_size (buf), ==, 256 + 3 * 512);
  r_assert_cmpbufmem (buf,    0, 256, ==, data[0], 256);
  r_assert_cmpbufmem (buf,  256, 512, ==, data[1], 512);
  r_assert_cmpbufmem (buf,  768, 512, ==, data[2], 512);
  r_assert_cmpbufmem (buf, 1280,  -1, ==, data[3], 512);

  r_assert_cmpptr ((from = r_buffer_new_take (data[4], 512)), !=, NULL);
  r_assert_cmpptr ((out = r_buffer_replace_byte_range (buf, 512, 512, from)), !=, NULL);
  r_buffer_unref (from);
  r_buffer_unref (buf);

  r_assert_cmpuint (r_buffer_get_size (out), ==, 256 + 256 + 512 + 256 + 512);
  r_assert_cmpbufmem (out,    0, 256, ==, data[0], 256);
  r_assert_cmpbufmem (out,  256, 256, ==, data[1], 256);
  r_assert_cmpbufmem (out,  512, 512, ==, data[4], 512);
  r_assert_cmpbufmem (out, 1024, 256, ==, data[2], 256);
  r_assert_cmpbufmem (out, 1280,  -1, ==, data[3], 512);

  r_buffer_unref (out);
}
RTEST_END;

#define R_TEST_OOM_SEGMENTS   32
#define R_TEST_OOM_SEGSIZE    3
#define R_TEST_OOM_SIZE       (R_TEST_OOM_SEGMENTS * R_TEST_OOM_SEGSIZE)

typedef RBuffer * (*RTestOomFunc) (RBuffer * buf);

static RMemVTable g__test_oom_sys;
static ruint g__test_oom_left;    /* allocations until one fails */
static rboolean g__test_oom_once; /* only that one fails, not those after it */
static ruint g__test_oom_failed;
static int g__test_oom_live;

static rpointer
r_test_oom_count (rpointer ptr)
{
  if (ptr != NULL)
    g__test_oom_live++;
  return ptr;
}

static rboolean
r_test_oom_fails (void)
{
  if (g__test_oom_left > 0) {
    g__test_oom_left--;
    return FALSE;
  }

  return g__test_oom_failed++ == 0 || !g__test_oom_once;
}

static rpointer
r_test_oom_malloc (rsize size)
{
  return r_test_oom_fails () ? NULL : r_test_oom_count (g__test_oom_sys.malloc (size));
}

static rpointer
r_test_oom_calloc (rsize count, rsize size)
{
  return r_test_oom_fails () ? NULL : r_test_oom_count (g__test_oom_sys.calloc (count, size));
}

static void
r_test_oom_free (rpointer ptr)
{
  if (ptr != NULL)
    g__test_oom_live--;
  g__test_oom_sys.free (ptr);
}

static RBuffer *
r_test_oom_new_alloc (RBuffer * buf)
{
  RBuffer * ret;
  RMemAllocationParams params = { R_MEM_FLAG_ZERO_PREFIXED | R_MEM_FLAG_ZERO_PADDED, 0x3f, 16, 16 };
  ruint8 data[R_TEST_OOM_SIZE];

  if ((ret = r_buffer_new_alloc (NULL, sizeof (data), &params)) != NULL) {
    r_buffer_extract (buf, 0, data, sizeof (data));
    r_buffer_fill (ret, 0, data, sizeof (data));
  }

  return ret;
}

static RBuffer *
r_test_oom_new_dup (RBuffer * buf)
{
  ruint8 data[R_TEST_OOM_SIZE];

  r_buffer_extract (buf, 0, data, sizeof (data));
  return r_buffer_new_dup (data, sizeof (data));
}

static RBuffer *
r_test_oom_copy (RBuffer * buf)
{
  return r_buffer_copy (buf, 0, -1);
}

static RBuffer *
r_test_oom_view (RBuffer * buf)
{
  return r_buffer_view (buf, 0, -1);
}

static RBuffer *
r_test_oom_map (RBuffer * buf)
{
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;

  if (!r_buffer_map (buf, &info, R_MEM_MAP_READ))
    return NULL;

  r_buffer_unmap (buf, &info);
  return r_buffer_ref (buf);
}

static RBuffer *
r_test_oom_replace_in_segment (RBuffer * buf, ruint idx)
{
  RBuffer * from, * ret;
  rsize offset = idx * R_TEST_OOM_SEGSIZE + 1;

  if ((from = r_buffer_view (buf, offset, 1)) == NULL)
    return NULL;
  ret = r_buffer_replace_byte_range (buf, offset, 1, from);
  r_buffer_unref (from);

  return ret;
}

/* The segments after the split one don't fit. */
static RBuffer *
r_test_oom_replace_first (RBuffer * buf)
{
  return r_test_oom_replace_in_segment (buf, 0);
}

/* The rest of the split segment is the first that doesn't fit. */
static RBuffer *
r_test_oom_replace_near_end (RBuffer * buf)
{
  return r_test_oom_replace_in_segment (buf, R_TEST_OOM_SEGMENTS - 2);
}

/* Three buffers with a third of the bytes each, in segments of @segsize. */
static rboolean
r_test_oom_split (RBuffer * buf, rsize segsize, RBuffer * out[3])
{
  ruint8 data[R_TEST_OOM_SIZE];
  const rsize part = sizeof (data) / 3;
  rsize i, j;

  r_buffer_extract (buf, 0, data, sizeof (data));
  for (i = 0; i < 3; i++) {
    if ((out[i] = r_buffer_new ()) == NULL)
      goto error;

    for (j = 0; j < part; j += segsize) {
      RMem * mem;

      if ((mem = r_mem_new_take (R_MEM_FLAG_NONE,
              r_memdup (&data[i * part + j], segsize), segsize, segsize, 0)) == NULL) {
        r_buffer_unref (out[i]);
        goto error;
      }
      r_buffer_mem_append (out[i], mem);
      r_mem_unref (mem);
    }
  }

  return TRUE;
error:
  while (i > 0)
    r_buffer_unref (out[--i]);
  return FALSE;
}

static RBuffer *
r_test_oom_merge_take (RBuffer * buf)
{
  RBuffer * in[3];

  return r_test_oom_split (buf, 1, in) ? r_buffer_merge_take (in[0], in[1], in[2], NULL) : NULL;
}

static RBuffer *
r_test_oom_merge_take_array (RBuffer * buf)
{
  RBuffer * in[3];

  return r_test_oom_split (buf, 1, in) ? r_buffer_merge_take_array (in, 3) : NULL;
}

static RBuffer *
r_test_oom_merge_take_array_few (RBuffer * buf)
{
  RBuffer * in[3];

  return r_test_oom_split (buf, 16, in) ? r_buffer_merge_take_array (in, 3) : NULL;
}

static const RTestOomFunc g__test_oom_funcs[] = {
  r_test_oom_new_alloc,
  r_test_oom_new_dup,
  r_test_oom_copy,
  r_test_oom_view,
  r_test_oom_map,
  r_test_oom_replace_first,
  r_test_oom_replace_near_end,
  r_test_oom_merge_take,
  r_test_oom_merge_take_array,
  r_test_oom_merge_take_array_few,
};

static const rboolean g__test_oom_onces[] = { FALSE, TRUE };

RTEST_LOOP (rbuffer, out_of_memory, RTEST_FAST, 0, R_N_ELEMENTS (g__test_oom_funcs) * R_N_ELEMENTS (g__test_oom_onces))
{
  RTestOomFunc func = g__test_oom_funcs[__i / R_N_ELEMENTS (g__test_oom_onces)];
  RMemVTable hook;
  ruint8 data[R_TEST_OOM_SIZE];
  ruint i, n, failed;

  for (i = 0; i < sizeof (data); i++)
    data[i] = (ruint8)i;

  r_mem_get_vtable (&g__test_oom_sys);
  hook = g__test_oom_sys;
  hook.malloc = r_test_oom_malloc;
  hook.calloc = r_test_oom_calloc;
  hook.free = r_test_oom_free;
  g__test_oom_once = g__test_oom_onces[__i % R_N_ELEMENTS (g__test_oom_onces)];

  n = 0;
  do {
    RBuffer * buf, * ret;
    RMem * mem;
    rboolean input, output;

    g__test_oom_live = 0;
    g__test_oom_left = RUINT_MAX;
    r_mem_set_vtable (&hook);

    r_assert_cmpptr ((buf = r_buffer_new ()), !=, NULL);
    for (i = 0; i < R_TEST_OOM_SEGMENTS; i++) {
      r_assert_cmpptr ((mem = r_mem_new_take (R_MEM_FLAG_NONE,
              r_memdup (&data[i * R_TEST_OOM_SEGSIZE], R_TEST_OOM_SEGSIZE),
              R_TEST_OOM_SEGSIZE, R_TEST_OOM_SEGSIZE, 0)), !=, NULL);
      r_assert (r_buffer_mem_append (buf, mem));
      r_mem_unref (mem);
    }

    g__test_oom_failed = 0;
    g__test_oom_left = n++;
    ret = func (buf);
    g__test_oom_left = RUINT_MAX;
    failed = g__test_oom_failed;

    input = r_buffer_get_size (buf) == sizeof (data) &&
      r_buffer_memcmp (buf, 0, data, sizeof (data)) == 0;
    output = ret != NULL && r_buffer_get_size (ret) == sizeof (data) &&
      r_buffer_memcmp (ret, 0, data, sizeof (data)) == 0;
    if (ret != NULL)
      r_buffer_unref (ret);
    r_buffer_unref (buf);
    r_mem_set_vtable (&g__test_oom_sys);

    r_assert (input);
    if (failed > 0)
      r_assert_cmpptr (ret, ==, NULL);
    else
      r_assert (output);
    r_assert_cmpint (g__test_oom_live, ==, 0);
  } while (failed > 0);

  r_assert_cmpuint (n, >, 1);
}
RTEST_END;
