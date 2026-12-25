#include <rlib/rlib.h>

#define PTR_CAFEBABE    RINT_TO_POINTER (0xCAFEBABE)
#define PTR_DEADBEEF    RINT_TO_POINTER (0xDEADBEEF)
#define PTR_BAADFOOD    RINT_TO_POINTER (0xBAADF00D)

RTEST (rslist, add, RTEST_FAST)
{
  RSList * head = NULL;

  r_assert_cmpptr ((head = r_slist_prepend (head, PTR_CAFEBABE)), !=, NULL);
  r_assert_cmpptr ((head = r_slist_prepend (head, PTR_DEADBEEF)), !=, NULL);
  r_assert_cmpuint (r_slist_len (head), ==, 2);
  r_assert_cmpptr (head->data, ==, PTR_DEADBEEF);
  r_assert_cmpptr (head->next->data, ==, PTR_CAFEBABE);

  r_assert_cmpptr ((head = r_slist_insert_after (head, head, PTR_BAADFOOD)), !=, NULL);
  r_assert_cmpuint (r_slist_len (head), ==, 3);
  r_assert_cmpptr (head->next->data, ==, PTR_BAADFOOD);
  r_slist_destroy (head);
  head = NULL;

  r_assert_cmpptr ((head = r_slist_insert_after (head, head, PTR_BAADFOOD)), !=, NULL);
  r_assert_cmpuint (r_slist_len (head), ==, 1);
  r_assert_cmpptr (head->data, ==, PTR_BAADFOOD);
  r_slist_destroy (head);
}
RTEST_END;

RTEST (rslist, remove, RTEST_FAST)
{
  RSList * head = NULL;

  r_assert_cmpptr (r_slist_remove (head, PTR_DEADBEEF), ==, NULL);

  r_assert_cmpptr ((head = r_slist_prepend (head, PTR_CAFEBABE)), !=, NULL);
  r_assert_cmpptr ((head = r_slist_prepend (head, PTR_DEADBEEF)), !=, NULL);
  r_assert_cmpptr ((head = r_slist_prepend (head, PTR_BAADFOOD)), !=, NULL);
  r_assert_cmpuint (r_slist_len (head), ==, 3);

  r_assert_cmpptr (r_slist_remove (head, NULL), ==, head);
  r_assert_cmpptr (r_slist_remove (head, PTR_DEADBEEF), ==, head);
  r_assert_cmpuint (r_slist_len (head), ==, 2);
  r_assert_cmpptr (head->data, ==, PTR_BAADFOOD);
  r_assert_cmpptr (head->next->data, ==, PTR_CAFEBABE);

  r_slist_destroy (head);
}
RTEST_END;

RTEST (rslist, remove_link, RTEST_FAST)
{
  RSList * head = NULL, * lst;

  r_assert_cmpptr (r_slist_remove (head, PTR_DEADBEEF), ==, NULL);

  r_assert_cmpptr ((head = r_slist_prepend (head, PTR_CAFEBABE)), !=, NULL);
  r_assert_cmpptr ((head = r_slist_prepend (head, PTR_DEADBEEF)), !=, NULL);
  r_assert_cmpptr ((head = r_slist_prepend (head, PTR_BAADFOOD)), !=, NULL);
  r_assert_cmpuint (r_slist_len (head), ==, 3);

  lst = r_slist_last (head);
  r_assert_cmpptr (r_slist_remove_link (head, NULL), ==, head);
  r_assert_cmpuint (r_slist_len (head), ==, 3);
  r_assert_cmpptr (r_slist_remove_link (head, lst), ==, head);
  r_assert_cmpuint (r_slist_len (head), ==, 2);
  r_assert_cmpptr (head->data, ==, PTR_BAADFOOD);
  r_assert_cmpptr (head->next->data, ==, PTR_DEADBEEF);

  r_slist_free1 (lst);
  r_slist_destroy (head);
}
RTEST_END;

RTEST (rslist, nth, RTEST_FAST)
{
  RSList * head = NULL;

  r_assert_cmpptr (r_slist_nth (head, 0), ==, NULL);
  r_assert_cmpptr (r_slist_nth (head, 42), ==, NULL);

  r_assert_cmpptr ((head = r_slist_prepend (head, PTR_CAFEBABE)), !=, NULL);
  r_assert_cmpptr ((head = r_slist_prepend (head, PTR_DEADBEEF)), !=, NULL);
  r_assert_cmpptr ((head = r_slist_prepend (head, PTR_BAADFOOD)), !=, NULL);

  r_assert_cmpptr (r_slist_nth (head, 0)->data, ==, PTR_BAADFOOD);
  r_assert_cmpptr (r_slist_nth (head, 1)->data, ==, PTR_DEADBEEF);
  r_assert_cmpptr (r_slist_nth (head, 2)->data, ==, PTR_CAFEBABE);
  r_assert_cmpptr (r_slist_nth (head, 3), ==, NULL);

  r_slist_destroy (head);
}
RTEST_END;

RTEST (rslist, contains, RTEST_FAST)
{
  RSList * head = NULL;

  r_assert (!r_slist_contains (head, NULL));
  r_assert (!r_slist_contains (head, PTR_CAFEBABE));

  r_assert_cmpptr ((head = r_slist_prepend (head, PTR_CAFEBABE)), !=, NULL);
  r_assert (!r_slist_contains (head, PTR_DEADBEEF));
  r_assert ( r_slist_contains (head, PTR_CAFEBABE));

  r_assert_cmpptr ((head = r_slist_prepend (head, PTR_DEADBEEF)), !=, NULL);
  r_assert_cmpptr ((head = r_slist_prepend (head, PTR_BAADFOOD)), !=, NULL);
  r_assert (r_slist_contains (head, PTR_DEADBEEF));
  r_assert (r_slist_contains (head, PTR_CAFEBABE));
  r_assert (r_slist_contains (head, PTR_BAADFOOD));
  r_assert (!r_slist_contains (head, NULL));

  r_assert (!r_slist_contains (head->next, PTR_BAADFOOD));

  r_slist_destroy (head);
}
RTEST_END;

RTEST (rslist, copy, RTEST_FAST)
{
  RSList * head = NULL, * copy;

  r_assert_cmpptr ((head = r_slist_prepend (head, PTR_CAFEBABE)), !=, NULL);
  r_assert_cmpptr ((head = r_slist_prepend (head, PTR_DEADBEEF)), !=, NULL);
  r_assert_cmpptr ((head = r_slist_prepend (head, PTR_BAADFOOD)), !=, NULL);
  r_assert_cmpuint (r_slist_len (head), ==, 3);

  copy = r_slist_copy (head);
  r_slist_destroy (head);
  r_assert_cmpuint (r_slist_len (copy), ==, 3);

  r_assert (r_slist_contains (copy, PTR_DEADBEEF));
  r_assert (r_slist_contains (copy, PTR_CAFEBABE));
  r_assert (r_slist_contains (copy, PTR_BAADFOOD));
  r_slist_destroy (copy);
}
RTEST_END;

RTEST (rslist, merge, RTEST_FAST)
{
  RSList * a = NULL, * b = NULL, * merged;

  r_assert_cmpptr ((a = r_slist_prepend (a, PTR_CAFEBABE)), !=, NULL);
  r_assert_cmpptr ((a = r_slist_prepend (a, PTR_DEADBEEF)), !=, NULL);
  r_assert_cmpptr ((a = r_slist_prepend (a, PTR_BAADFOOD)), !=, NULL);
  r_assert_cmpuint (r_slist_len (a), ==, 3);

  r_assert_cmpptr ((b = r_slist_prepend (b, PTR_CAFEBABE)), !=, NULL);
  r_assert_cmpptr ((b = r_slist_prepend (b, PTR_DEADBEEF)), !=, NULL);
  r_assert_cmpptr ((b = r_slist_prepend (b, PTR_BAADFOOD)), !=, NULL);
  r_assert_cmpuint (r_slist_len (b), ==, 3);

  r_assert_cmpptr ((merged = r_slist_merge (a, b)), !=, NULL);
  r_assert_cmpuint (r_slist_len (merged), ==, 6);

  r_slist_destroy (merged);
}
RTEST_END;

static rboolean
r_test_slist_remove_masked (rpointer item, rpointer user)
{
  ruint * mask = user;
  rboolean ret = (*mask & 1) != 0;

  (void) item;
  *mask >>= 1;
  return ret;
}

RTEST (rslist, foreach_remove, RTEST_FAST)
{
  static const rpointer items[] = { PTR_CAFEBABE, PTR_DEADBEEF, PTR_BAADFOOD };
  ruint mask;
  rsize i;

  /* A bit for each entry that goes. */
  for (mask = 0; mask < 1U << R_N_ELEMENTS (items); mask++) {
    RSList * head = NULL, * it;
    ruint user = mask;
    rsize removed = 0;

    for (i = 0; i < R_N_ELEMENTS (items); i++)
      r_assert_cmpptr ((head = r_slist_append (head, items[i])), !=, NULL);
    for (i = 0; i < R_N_ELEMENTS (items); i++)
      removed += (mask >> i) & 1;

    r_assert_cmpuint (r_slist_foreach_remove (&head, r_test_slist_remove_masked, &user), ==, removed);
    r_assert_cmpuint (user, ==, 0);
    for (i = 0, it = head; i < R_N_ELEMENTS (items); i++) {
      if (((mask >> i) & 1) == 0) {
        r_assert_cmpptr (it, !=, NULL);
        r_assert_cmpptr (it->data, ==, items[i]);
        it = it->next;
      }
    }
    r_assert_cmpptr (it, ==, NULL);
    r_slist_destroy (head);
  }
}
RTEST_END;

static RMemVTable r_test_slist_mem;
static rsize r_test_slist_mallocs;   /* before one fails */
static rssize r_test_slist_live;

static rpointer
r_test_slist_malloc (rsize size)
{
  if (r_test_slist_mallocs == 0)
    return NULL;

  r_test_slist_mallocs--;
  r_test_slist_live++;
  return r_test_slist_mem.malloc (size);
}

static void
r_test_slist_free (rpointer ptr)
{
  r_test_slist_live--;
  r_test_slist_mem.free (ptr);
}

/* The list stays as it is, and there is no copy with only some of it. */
RTEST (rslist, out_of_memory, RTEST_FAST)
{
  RSList * head = NULL, * ret[5], * copy[3];
  RMemVTable hook;
  rsize i;

  r_assert_cmpptr ((head = r_slist_append (head, PTR_CAFEBABE)), !=, NULL);
  r_assert_cmpptr ((head = r_slist_append (head, PTR_DEADBEEF)), !=, NULL);
  r_assert_cmpptr ((head = r_slist_append (head, PTR_BAADFOOD)), !=, NULL);

  r_mem_get_vtable (&r_test_slist_mem);
  hook = r_test_slist_mem;
  hook.malloc = r_test_slist_malloc;
  hook.free = r_test_slist_free;
  r_test_slist_mallocs = 0;
  r_test_slist_live = 0;
  r_mem_set_vtable (&hook);
  ret[0] = r_slist_append (NULL, PTR_BAADFOOD);
  ret[1] = r_slist_prepend (NULL, PTR_BAADFOOD);
  ret[2] = r_slist_append (head, PTR_BAADFOOD);
  ret[3] = r_slist_prepend (head, PTR_BAADFOOD);
  ret[4] = r_slist_insert_after (head, head, PTR_BAADFOOD);
  for (i = 0; i < R_N_ELEMENTS (copy); i++) {
    r_test_slist_mallocs = i;
    copy[i] = r_slist_copy (head);
  }
  r_mem_set_vtable (&r_test_slist_mem);

  r_assert_cmpptr (ret[0], ==, NULL);
  r_assert_cmpptr (ret[1], ==, NULL);
  for (i = 2; i < R_N_ELEMENTS (ret); i++)
    r_assert_cmpptr (ret[i], ==, head);
  r_assert_cmpuint (r_slist_len (head), ==, 3);
  for (i = 0; i < R_N_ELEMENTS (copy); i++)
    r_assert_cmpptr (copy[i], ==, NULL);
  r_assert_cmpint (r_test_slist_live, ==, 0);

  r_slist_destroy (head);
}
RTEST_END;
