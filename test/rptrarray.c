#include <rlib/rlib.h>

RTEST (rptrarray, add, RTEST_FAST)
{
  RPtrArray * array;

  r_assert_cmpptr ((array = r_ptr_array_new ()), !=, NULL);
  r_assert_cmpuint (r_ptr_array_alloc_size (array), >, 0);

  r_assert_cmpuint (r_ptr_array_size (array), ==, 0);
  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (0), NULL), ==, 0);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 1);
  r_assert_cmpuint (r_ptr_array_add (array,
          r_malloc (42), r_free), ==, 1);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 2);

  r_ptr_array_unref (array);
}
RTEST_END;

RTEST (rptrarray, insert, RTEST_FAST)
{
  RPtrArray * array;

  r_assert_cmpptr ((array = r_ptr_array_new ()), !=, NULL);

  /* Insert into empty array at idx 0. */
  r_assert_cmpuint (r_ptr_array_insert (array, 0, RUINT_TO_POINTER (10), NULL), ==, 0);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 1);

  /* Append by inserting at nsize. */
  r_assert_cmpuint (r_ptr_array_insert (array, 1, RUINT_TO_POINTER (30), NULL), ==, 1);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 2);

  /* Insert in the middle: [10, 30] -> [10, 20, 30]. */
  r_assert_cmpuint (r_ptr_array_insert (array, 1, RUINT_TO_POINTER (20), NULL), ==, 1);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 3);
  r_assert_cmpptr (r_ptr_array_get (array, 0), ==, RUINT_TO_POINTER (10));
  r_assert_cmpptr (r_ptr_array_get (array, 1), ==, RUINT_TO_POINTER (20));
  r_assert_cmpptr (r_ptr_array_get (array, 2), ==, RUINT_TO_POINTER (30));

  /* Insert at idx 0 of populated array shifts everyone right. */
  r_assert_cmpuint (r_ptr_array_insert (array, 0, RUINT_TO_POINTER (5), NULL), ==, 0);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 4);
  r_assert_cmpptr (r_ptr_array_get (array, 0), ==, RUINT_TO_POINTER (5));
  r_assert_cmpptr (r_ptr_array_get (array, 1), ==, RUINT_TO_POINTER (10));
  r_assert_cmpptr (r_ptr_array_get (array, 2), ==, RUINT_TO_POINTER (20));
  r_assert_cmpptr (r_ptr_array_get (array, 3), ==, RUINT_TO_POINTER (30));

  /* idx > nsize is rejected. */
  r_assert_cmpuint (r_ptr_array_insert (array, 99, RUINT_TO_POINTER (0), NULL),
      ==, R_PTR_ARRAY_INVALID_IDX);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 4);

  r_ptr_array_unref (array);
}
RTEST_END;

static int
cmp_ruint (rconstpointer a, rconstpointer b)
{
  return (int) (RPOINTER_TO_UINT (a) - RPOINTER_TO_UINT (b));
}

static int
cmp_ruint_rev (rconstpointer a, rconstpointer b)
{
  return (int) (RPOINTER_TO_UINT (b) - RPOINTER_TO_UINT (a));
}

RTEST (rptrarray, sort, RTEST_FAST)
{
  RPtrArray * array;

  r_assert_cmpptr ((array = r_ptr_array_new ()), !=, NULL);
  r_ptr_array_add (array, RUINT_TO_POINTER (5),  NULL);
  r_ptr_array_add (array, RUINT_TO_POINTER (1),  NULL);
  r_ptr_array_add (array, RUINT_TO_POINTER (3),  NULL);
  r_ptr_array_add (array, RUINT_TO_POINTER (4),  NULL);
  r_ptr_array_add (array, RUINT_TO_POINTER (2),  NULL);

  r_ptr_array_sort (array, cmp_ruint);
  r_assert_cmpuint (RPOINTER_TO_UINT (r_ptr_array_get (array, 0)), ==, 1);
  r_assert_cmpuint (RPOINTER_TO_UINT (r_ptr_array_get (array, 1)), ==, 2);
  r_assert_cmpuint (RPOINTER_TO_UINT (r_ptr_array_get (array, 2)), ==, 3);
  r_assert_cmpuint (RPOINTER_TO_UINT (r_ptr_array_get (array, 3)), ==, 4);
  r_assert_cmpuint (RPOINTER_TO_UINT (r_ptr_array_get (array, 4)), ==, 5);

  r_ptr_array_sort (array, cmp_ruint_rev);
  r_assert_cmpuint (RPOINTER_TO_UINT (r_ptr_array_get (array, 0)), ==, 5);
  r_assert_cmpuint (RPOINTER_TO_UINT (r_ptr_array_get (array, 4)), ==, 1);

  /* Empty / single-element / NULL args are no-ops, not crashes. */
  r_ptr_array_sort (NULL, cmp_ruint);
  r_ptr_array_sort (array, NULL);

  r_ptr_array_unref (array);
}
RTEST_END;

RTEST (rptrarray, sort_keeps_notify_paired, RTEST_FAST)
{
  /* The destroy notifies attached to each entry must follow the entry
   * around as the sort swaps them; otherwise ASAN would catch a double
   * free / leak when the array is unref'd. */
  RPtrArray * array;
  rpointer p1 = r_malloc (16);
  rpointer p2 = r_malloc (16);
  rpointer p3 = r_malloc (16);

  r_assert_cmpptr ((array = r_ptr_array_new ()), !=, NULL);
  r_ptr_array_add (array, p3, r_free);
  r_ptr_array_add (array, p1, r_free);
  r_ptr_array_add (array, p2, r_free);

  r_ptr_array_sort (array, cmp_ruint);

  /* Even if the addresses sort in some implementation-dependent order,
   * each entry still owns the matching r_free notify.  Unref triggers
   * three frees, no leaks, no double frees. */
  r_ptr_array_unref (array);
}
RTEST_END;

RTEST (rptrarray, insert_runs_notify_on_clear, RTEST_FAST)
{
  /* The destroy notify attached to an inserted element must run when
   * the array is freed -- catches a regression where insert forgot to
   * propagate the notify alongside the moved entries. */
  RPtrArray * array;

  r_assert_cmpptr ((array = r_ptr_array_new ()), !=, NULL);
  r_ptr_array_add (array, r_malloc (32), r_free);
  r_ptr_array_insert (array, 0, r_malloc (16), r_free);
  r_ptr_array_insert (array, 1, r_malloc (8), r_free);
  /* ASAN would catch leaks if the notifies weren't called. */
  r_ptr_array_unref (array);
}
RTEST_END;

RTEST (rptrarray, grow, RTEST_FAST)
{
  RPtrArray * array;
  rsize i, asize;

  r_assert_cmpptr ((array = r_ptr_array_new ()), !=, NULL);
  r_assert_cmpuint ((asize = r_ptr_array_alloc_size (array)), >, 0);

  r_assert_cmpuint (r_ptr_array_size (array), ==, 0);
  for (i = 0; i <= asize; i++)
    r_assert_cmpuint (r_ptr_array_add (array, r_malloc (42), r_free), ==, i);
  r_assert_cmpuint (r_ptr_array_size (array), ==, asize + 1);
  r_assert_cmpuint (r_ptr_array_alloc_size (array), ==, asize << 1);

  r_ptr_array_unref (array);
}
RTEST_END;

RTEST (rptrarray, init, RTEST_FAST)
{
  RPtrArray array = R_PTR_ARRAY_INIT;

  r_assert_cmpuint (r_ptr_array_alloc_size (&array), ==, 0);
  r_assert_cmpuint (r_ptr_array_size (&array), ==, 0);

  r_assert_cmpuint (r_ptr_array_add (&array,
          RUINT_TO_POINTER (0), NULL), ==, 0);
  r_assert_cmpuint (r_ptr_array_add (&array,
          RUINT_TO_POINTER (42), NULL), ==, 1);
  r_assert_cmpuint (r_ptr_array_alloc_size (&array), >=, 4);
  r_assert_cmpuint (r_ptr_array_size (&array), ==, 2);

  r_ptr_array_clear (&array);
}
RTEST_END;

RTEST (rptrarray, new_sized, RTEST_FAST)
{
  RPtrArray * array;

  r_assert_cmpptr ((array = r_ptr_array_new_sized (4)), !=, NULL);
  r_assert_cmpuint (r_ptr_array_alloc_size (array), >=, 4);
  r_ptr_array_unref (array);

  r_assert_cmpptr ((array = r_ptr_array_new_sized (15)), !=, NULL);
  r_assert_cmpuint (r_ptr_array_alloc_size (array), ==, 16); /* power of 2 */
  r_ptr_array_unref (array);
}
RTEST_END;

RTEST (rptrarray, get, RTEST_FAST)
{
  RPtrArray * array;

  r_assert_cmpptr ((array = r_ptr_array_new ()), !=, NULL);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 0);

  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (42), NULL), ==, 0);
  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (22), NULL), ==, 1);
  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (32), NULL), ==, 2);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 3);

  r_assert_cmpptr (r_ptr_array_get (array, 42), ==, NULL);
  r_assert_cmpptr (r_ptr_array_get (array, 0), ==, RUINT_TO_POINTER (42));
  r_assert_cmpptr (r_ptr_array_get (array, 1), ==, RUINT_TO_POINTER (22));
  r_assert_cmpptr (r_ptr_array_get (array, 2), ==, RUINT_TO_POINTER (32));

  r_ptr_array_unref (array);
}
RTEST_END;

RTEST (rptrarray, clear_idx, RTEST_FAST)
{
  RPtrArray * array;
  rpointer data;

  r_assert_cmpptr ((array = r_ptr_array_new ()), !=, NULL);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 0);

  r_assert_cmpptr ((data = r_malloc (42)), !=, NULL);
  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (42), NULL), ==, 0);
  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (22), NULL), ==, 1);
  r_assert_cmpuint (r_ptr_array_add (array,
          data, r_free), ==, 2);
  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (32), NULL), ==, 3);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 4);

  r_assert_cmpptr (r_ptr_array_get (array, 2), ==, data);
  r_assert_cmpuint (r_ptr_array_clear_idx (array, 2), ==, 2);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 4);
  r_assert_cmpptr (r_ptr_array_get (array, 2), ==, NULL);

  r_assert_cmpuint (r_ptr_array_clear_idx (array, 3), ==, 3);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 4);

  r_ptr_array_unref (array);
}
RTEST_END;

RTEST (rptrarray, clear_range, RTEST_FAST)
{
  RPtrArray * array;
  rpointer data[4];
  rsize i;

  r_assert_cmpptr ((array = r_ptr_array_new ()), !=, NULL);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 0);

  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (42), NULL), ==, 0);
  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (22), NULL), ==, 1);
  for (i = 0; i < R_N_ELEMENTS (data); i++) {
    r_assert_cmpptr ((data[i] = r_malloc (42)), !=, NULL);
    r_assert_cmpuint (r_ptr_array_add (array, data[i], r_free), ==, 2 + i);
  }

  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (32), NULL), ==, 2 + R_N_ELEMENTS (data));
  r_assert_cmpuint (r_ptr_array_size (array), ==, 2 + R_N_ELEMENTS (data) + 1);

  r_assert_cmpptr (r_ptr_array_get (array, 2), ==, data[0]);
  r_assert_cmpuint (r_ptr_array_clear_range (array, 2, 2), ==, 2);
  r_assert_cmpptr (r_ptr_array_get (array, 2), ==, NULL);
  r_assert_cmpptr (r_ptr_array_get (array, 3), ==, NULL);
  r_assert_cmpptr (r_ptr_array_get (array, 4), ==, data[2]);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 2 + R_N_ELEMENTS (data) + 1);

  r_assert_cmpuint (r_ptr_array_clear_range (array, 2, -1), ==, 5);

  r_assert_cmpuint (r_ptr_array_size (array), ==, 2 + R_N_ELEMENTS (data) + 1);

  r_ptr_array_unref (array);
}
RTEST_END;

RTEST (rptrarray, remove_idx, RTEST_FAST)
{
  RPtrArray * array;
  rpointer data;

  r_assert_cmpptr ((array = r_ptr_array_new ()), !=, NULL);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 0);

  r_assert_cmpptr ((data = r_malloc (42)), !=, NULL);
  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (42), NULL), ==, 0);
  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (22), NULL), ==, 1);
  r_assert_cmpuint (r_ptr_array_add (array,
          data, r_free), ==, 2);
  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (32), NULL), ==, 3);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 4);

  r_assert_cmpptr (r_ptr_array_get (array, 2), ==, data);
  r_assert_cmpuint (r_ptr_array_remove_idx (array, 2), ==, 2);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 3);
  r_assert_cmpptr (r_ptr_array_get (array, 3), ==, NULL);
  r_assert_cmpptr (r_ptr_array_get (array, 2), ==, RUINT_TO_POINTER (32));

  r_assert_cmpuint (r_ptr_array_remove_idx (array, 0), ==, 0);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 2);
  r_assert_cmpptr (r_ptr_array_get (array, 0), ==, RUINT_TO_POINTER (22));
  r_assert_cmpptr (r_ptr_array_get (array, 1), ==, RUINT_TO_POINTER (32));

  r_ptr_array_unref (array);
}
RTEST_END;

RTEST (rptrarray, remove_idx_fast, RTEST_FAST)
{
  RPtrArray * array;
  rpointer data;

  r_assert_cmpptr ((array = r_ptr_array_new ()), !=, NULL);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 0);

  r_assert_cmpptr ((data = r_malloc (42)), !=, NULL);
  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (42), NULL), ==, 0);
  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (22), NULL), ==, 1);
  r_assert_cmpuint (r_ptr_array_add (array,
          data, r_free), ==, 2);
  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (32), NULL), ==, 3);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 4);

  r_assert_cmpptr (r_ptr_array_get (array, 1), ==, RUINT_TO_POINTER (22));
  r_assert_cmpuint (r_ptr_array_remove_idx_fast (array, 1), ==, 1);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 3);
  r_assert_cmpptr (r_ptr_array_get (array, 3), ==, NULL);
  r_assert_cmpptr (r_ptr_array_get (array, 1), ==, RUINT_TO_POINTER (32));

  r_assert_cmpuint (r_ptr_array_remove_idx_fast (array, 0), ==, 0);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 2);
  r_assert_cmpptr (r_ptr_array_get (array, 0), ==, data);
  r_assert_cmpptr (r_ptr_array_get (array, 1), ==, RUINT_TO_POINTER (32));

  r_ptr_array_unref (array);
}
RTEST_END;

RTEST (rptrarray, remove_idx_clear, RTEST_FAST)
{
  RPtrArray * array;
  rpointer data;

  r_assert_cmpptr ((array = r_ptr_array_new ()), !=, NULL);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 0);

  r_assert_cmpptr ((data = r_malloc (42)), !=, NULL);
  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (42), NULL), ==, 0);
  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (22), NULL), ==, 1);
  r_assert_cmpuint (r_ptr_array_add (array,
          data, r_free), ==, 2);
  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (32), NULL), ==, 3);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 4);

  r_assert_cmpptr (r_ptr_array_get (array, 2), ==, data);
  r_assert_cmpuint (r_ptr_array_remove_idx_clear (array, 2), ==, 2);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 4);
  r_assert_cmpptr (r_ptr_array_get (array, 2), ==, NULL);

  r_assert_cmpuint (r_ptr_array_remove_idx_clear (array, 3), ==, 3);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 3);

  r_ptr_array_unref (array);
}
RTEST_END;

RTEST (rptrarray, remove_range, RTEST_FAST)
{
  RPtrArray * array;
  rpointer data[4];
  rsize i;

  r_assert_cmpptr ((array = r_ptr_array_new ()), !=, NULL);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 0);

  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (42), NULL), ==, 0);
  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (22), NULL), ==, 1);
  for (i = 0; i < R_N_ELEMENTS (data); i++) {
    r_assert_cmpptr ((data[i] = r_malloc (42)), !=, NULL);
    r_assert_cmpuint (r_ptr_array_add (array, data[i], r_free), ==, 2 + i);
  }

  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (32), NULL), ==, 2 + R_N_ELEMENTS (data));
  r_assert_cmpuint (r_ptr_array_size (array), ==, 2 + R_N_ELEMENTS (data) + 1);

  r_assert_cmpptr (r_ptr_array_get (array, 2), ==, data[0]);
  r_assert_cmpuint (r_ptr_array_remove_range (array, 2, 2), ==, 2);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 5);
  r_assert_cmpptr (r_ptr_array_get (array, 2), ==, data[2]);
  r_assert_cmpptr (r_ptr_array_get (array, 3), ==, data[3]);

  r_assert_cmpuint (r_ptr_array_remove_range (array, 2, -1), ==, 3);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 2);
  r_assert_cmpptr (r_ptr_array_get (array, 0), ==, RUINT_TO_POINTER (42));
  r_assert_cmpptr (r_ptr_array_get (array, 1), ==, RUINT_TO_POINTER (22));

  r_ptr_array_unref (array);
}
RTEST_END;

RTEST (rptrarray, remove_range_fast, RTEST_FAST)
{
  RPtrArray * array;
  rpointer data[4];
  rsize i;

  r_assert_cmpptr ((array = r_ptr_array_new ()), !=, NULL);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 0);

  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (42), NULL), ==, 0);
  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (22), NULL), ==, 1);
  for (i = 0; i < R_N_ELEMENTS (data); i++) {
    r_assert_cmpptr ((data[i] = r_malloc (42)), !=, NULL);
    r_assert_cmpuint (r_ptr_array_add (array, data[i], r_free), ==, 2 + i);
  }

  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (32), NULL), ==, 2 + R_N_ELEMENTS (data));
  r_assert_cmpuint (r_ptr_array_size (array), ==, 2 + R_N_ELEMENTS (data) + 1);

  r_assert_cmpptr (r_ptr_array_get (array, 2), ==, data[0]);
  r_assert_cmpuint (r_ptr_array_remove_range_fast (array, 2, 2), ==, 2);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 5);
  r_assert_cmpptr (r_ptr_array_get (array, 2), ==, data[3]);
  r_assert_cmpptr (r_ptr_array_get (array, 3), ==, RUINT_TO_POINTER (32));

  r_assert_cmpuint (r_ptr_array_remove_range_fast (array, 2, -1), ==, 3);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 2);
  r_assert_cmpptr (r_ptr_array_get (array, 0), ==, RUINT_TO_POINTER (42));
  r_assert_cmpptr (r_ptr_array_get (array, 1), ==, RUINT_TO_POINTER (22));

  r_ptr_array_unref (array);
}
RTEST_END;

RTEST (rptrarray, remove_range_clear, RTEST_FAST)
{
  RPtrArray * array;
  rpointer data[4];
  rsize i;

  r_assert_cmpptr ((array = r_ptr_array_new ()), !=, NULL);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 0);

  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (42), NULL), ==, 0);
  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (22), NULL), ==, 1);
  for (i = 0; i < R_N_ELEMENTS (data); i++) {
    r_assert_cmpptr ((data[i] = r_malloc (42)), !=, NULL);
    r_assert_cmpuint (r_ptr_array_add (array, data[i], r_free), ==, 2 + i);
  }

  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (32), NULL), ==, 2 + R_N_ELEMENTS (data));
  r_assert_cmpuint (r_ptr_array_size (array), ==, 2 + R_N_ELEMENTS (data) + 1);

  r_assert_cmpptr (r_ptr_array_get (array, 2), ==, data[0]);
  r_assert_cmpuint (r_ptr_array_remove_range_clear (array, 2, 2), ==, 2);
  r_assert_cmpptr (r_ptr_array_get (array, 2), ==, NULL);
  r_assert_cmpptr (r_ptr_array_get (array, 3), ==, NULL);
  r_assert_cmpptr (r_ptr_array_get (array, 4), ==, data[2]);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 2 + R_N_ELEMENTS (data) + 1);

  r_assert_cmpuint (r_ptr_array_remove_range_clear (array, 2, -1), ==, 5);

  r_assert_cmpuint (r_ptr_array_size (array), ==, 2);

  r_ptr_array_unref (array);
}
RTEST_END;

RTEST (rptrarray, find, RTEST_FAST)
{
  RPtrArray * array;
  rpointer data[4];
  rsize i;

  r_assert_cmpptr ((array = r_ptr_array_new ()), !=, NULL);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 0);

  r_assert_cmpuint (r_ptr_array_find (array, NULL), ==, R_PTR_ARRAY_INVALID_IDX);
  r_assert_cmpuint (r_ptr_array_find (array, RUINT_TO_POINTER (22)), ==, R_PTR_ARRAY_INVALID_IDX);

  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (22), NULL), ==, 0);
  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (32), NULL), ==, 1);
  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (42), NULL), ==, 2);
  for (i = 0; i < R_N_ELEMENTS (data); i++) {
    r_assert_cmpptr ((data[i] = r_malloc (42)), !=, NULL);
    r_assert_cmpuint (r_ptr_array_add (array, data[i], r_free), ==, 3 + i);
  }
  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (32), NULL), ==, 3 + R_N_ELEMENTS (data));
  r_assert_cmpuint (r_ptr_array_size (array), ==, 3 + R_N_ELEMENTS (data) + 1);

  r_assert_cmpuint (r_ptr_array_find (array, NULL), ==, R_PTR_ARRAY_INVALID_IDX);
  r_assert_cmpuint (r_ptr_array_find (array, RUINT_TO_POINTER (32)), ==, 1);
  r_assert_cmpuint (r_ptr_array_find_range (array, RUINT_TO_POINTER (32), 2, -1), ==, 3 + R_N_ELEMENTS (data));
  r_assert_cmpuint (r_ptr_array_find (array, data[1]), ==, 4);
  r_assert_cmpuint (r_ptr_array_find_range (array, data[1], 5, -1), ==, R_PTR_ARRAY_INVALID_IDX);

  r_ptr_array_unref (array);
}
RTEST_END;

static void
rptrarray_str_concat (rpointer data, rpointer user)
{
  RString * str = user;
  r_string_append_printf (str, "/%u", RPOINTER_TO_UINT (data));
}

RTEST (rptrarray, foreach, RTEST_FAST)
{
  RPtrArray * array;
  RString * str;
  rchar * tmp;

  r_assert_cmpptr ((array = r_ptr_array_new ()), !=, NULL);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 0);

  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (22), NULL), ==, 0);
  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (32), NULL), ==, 1);
  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (42), NULL), ==, 2);
  r_assert_cmpuint (r_ptr_array_add (array,
          RUINT_TO_POINTER (32), NULL), ==, 3);
  r_assert_cmpuint (r_ptr_array_size (array), ==, 4);

  r_assert_cmpptr ((str = r_string_new_sized (128)), !=, NULL);
  r_assert_cmpuint (r_ptr_array_foreach (array, rptrarray_str_concat, str), ==, 4);
  r_assert_cmpstr ((tmp = r_string_free_keep (str)), ==, "/22/32/42/32"); r_free (tmp);

  r_assert_cmpptr ((str = r_string_new_sized (128)), !=, NULL);
  r_assert_cmpuint (r_ptr_array_foreach_range (array, 1, 4, rptrarray_str_concat, str), ==, 0);
  r_assert_cmpuint (r_string_length (str), ==, 0);

  r_assert_cmpuint (r_ptr_array_foreach_range (array, 1, 2, rptrarray_str_concat, str), ==, 2);
  r_assert_cmpstr ((tmp = r_string_free_keep (str)), ==, "/32/42"); r_free (tmp);

  r_ptr_array_unref (array);
}
RTEST_END;

static rpointer
r_test_ptr_array_no_realloc (rpointer ptr, rsize size)
{
  (void) ptr;
  (void) size;
  return NULL;
}

RTEST (rptrarray, out_of_memory, RTEST_FAST)
{
  RPtrArray array = R_PTR_ARRAY_INIT;
  RMemVTable mem, hook;
  RPtrArray * none;
  rsize i, size, added, inserted;

  r_mem_get_vtable (&mem);
  hook = mem;
  hook.realloc = r_test_ptr_array_no_realloc;

  r_assert_cmpuint (r_ptr_array_add (&array, RSIZE_TO_POINTER (0), NULL), ==, 0);
  size = r_ptr_array_alloc_size (&array);
  for (i = 1; i < size; i++)
    r_assert_cmpuint (r_ptr_array_add (&array, RSIZE_TO_POINTER (i), NULL), ==, i);

  r_mem_set_vtable (&hook);
  added = r_ptr_array_add (&array, RSIZE_TO_POINTER (size), r_free);
  inserted = r_ptr_array_insert (&array, 0, RSIZE_TO_POINTER (size), r_free);
  none = r_ptr_array_new_sized (2 * size);
  r_mem_set_vtable (&mem);
  r_assert_cmpuint (added, ==, R_PTR_ARRAY_INVALID_IDX);
  r_assert_cmpuint (inserted, ==, R_PTR_ARRAY_INVALID_IDX);
  r_assert_cmpptr (none, ==, NULL);

  r_assert_cmpuint (r_ptr_array_size (&array), ==, size);
  r_assert_cmpuint (r_ptr_array_alloc_size (&array), ==, size);
  for (i = 0; i < size; i++)
    r_assert_cmpptr (r_ptr_array_get (&array, i), ==, RSIZE_TO_POINTER (i));
  r_assert_cmpuint (r_ptr_array_add (&array, RSIZE_TO_POINTER (size), NULL), ==, size);
  r_ptr_array_clear (&array);
}
RTEST_END;
