#include <rlib/rlib.h>

RTEST (rhzrptr, rec, RTEST_FAST)
{
  RHzrPtrRec * rec = r_hzr_ptr_rec_new ();
  r_assert_cmpptr (rec, !=, NULL);
  r_hzr_ptr_rec_free (rec);
}
RTEST_END;

RTEST (rhzrptr, rec_reuse, RTEST_FAST)
{
  RHzrPtrRec * recs[16];
  rsize i, j;

  for (i = 0; i < R_N_ELEMENTS (recs); i++) {
    recs[i] = r_hzr_ptr_rec_new ();
    r_assert_cmpptr (recs[i], !=, NULL);
  }
  for (i = 0; i < R_N_ELEMENTS (recs); i++)
    r_hzr_ptr_rec_free (recs[i]);

  for (i = 0; i < R_N_ELEMENTS (recs); i++) {
    RHzrPtrRec * rec = r_hzr_ptr_rec_new ();
    rboolean found = FALSE;
    for (j = 0; j < R_N_ELEMENTS (recs); j++) {
      if (rec == recs[j]) {
        found = TRUE;
        break;
      }
    }
    r_assert (found);
  }
}
RTEST_END;

RTEST (rhzrptr, read, RTEST_FAST)
{
  rhzrptr hp = R_HZR_PTR_INIT (NULL);
  rpointer ptr;

  ptr = r_hzr_ptr_acquire (&hp, NULL);
  r_assert_cmpptr (ptr, ==, NULL);
  r_hzr_ptr_release (&hp, NULL);
}
RTEST_END;

RTEST (rhzrptr, replace, RTEST_FAST)
{
  rhzrptr hp = R_HZR_PTR_INIT (NULL);
  rpointer ptr;

  ptr = r_hzr_ptr_acquire (&hp, NULL);
  r_assert_cmpptr (ptr, ==, NULL);
  r_hzr_ptr_release (&hp, NULL);

  r_hzr_ptr_replace (&hp, RUINT_TO_POINTER (0xCAFEBABE));

  ptr = r_hzr_ptr_acquire (&hp, NULL);
  r_assert_cmpptr (ptr, ==, RUINT_TO_POINTER (0xCAFEBABE));
  r_hzr_ptr_release (&hp, NULL);
}
RTEST_END;

typedef struct {
  int i;
  rpointer ptr;
} TestHP;

RTEST (rhzrptr, read_replace, RTEST_FAST)
{
  rhzrptr hp = R_HZR_PTR_INIT (r_free);
  TestHP * ptr;

  r_hzr_ptr_replace (&hp, r_mem_new0 (TestHP));

  ptr = r_hzr_ptr_acquire (&hp, NULL);
  r_assert_cmpptr (ptr, !=, NULL);
  r_hzr_ptr_replace (&hp, NULL);

  /* hp is set to NULL, but ptr should still be addressable */
  r_assert_cmpint (ptr->i, ==, 0);
  r_assert_cmpptr (ptr->ptr, ==, NULL);

  r_hzr_ptr_release (&hp, NULL);

  ptr = r_hzr_ptr_acquire (&hp, NULL);
  r_assert_cmpptr (ptr, ==, NULL);
  r_hzr_ptr_release (&hp, NULL);
}
RTEST_END;

static void
r_test_hzrptr_count_notify (rpointer data)
{
  (*(ruint *)data)++;
}

/* A value goes when it is replaced, or once nobody uses it any longer. */
RTEST (rhzrptr, destroy_replaced, RTEST_FAST)
{
  rhzrptr hp = R_HZR_PTR_INIT (r_test_hzrptr_count_notify);
  ruint count[3] = { 0, 0, 0 };

  r_hzr_ptr_replace (&hp, &count[0]);
  r_hzr_ptr_replace (&hp, &count[1]);
  r_assert_cmpuint (count[0], ==, 1);

  r_assert_cmpptr (r_hzr_ptr_acquire (&hp, NULL), ==, &count[1]);
  r_hzr_ptr_replace (&hp, &count[2]);
  r_assert_cmpuint (count[1], ==, 0);
  r_hzr_ptr_release (&hp, NULL);

  r_hzr_ptr_replace (&hp, NULL);
  r_assert_cmpuint (count[0], ==, 1);
  r_assert_cmpuint (count[1], ==, 1);
  r_assert_cmpuint (count[2], ==, 1);
}
RTEST_END;

static rhzrptr r_test_hzrptr_inner = R_HZR_PTR_INIT (r_test_hzrptr_count_notify);

static void
r_test_hzrptr_replace_notify (rpointer data)
{
  r_hzr_ptr_replace (&r_test_hzrptr_inner, data);
}

RTEST (rhzrptr, destroy_replaces_another, RTEST_FAST)
{
  rhzrptr hp = R_HZR_PTR_INIT (r_test_hzrptr_replace_notify);
  ruint count[3] = { 0, 0, 0 };
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (count); i++)
    r_hzr_ptr_replace (&hp, &count[i]);
  r_hzr_ptr_replace (&hp, NULL);
  r_hzr_ptr_replace (&r_test_hzrptr_inner, NULL);

  for (i = 0; i < R_N_ELEMENTS (count); i++)
    r_assert_cmpuint (count[i], ==, 1);
}
RTEST_END;
