#include <rlib/rlib.h>

static void
rdirtree_test_func (rpointer data, rpointer user)
{
  (void) data;
  (void) user;
}

RTEST (rdirtree, set, RTEST_FAST)
{
  RDirTree * tree;
  RDirTreeNode * node;

  r_assert_cmpptr ((tree = r_dir_tree_new ()), !=, NULL);

  r_assert_cmpuint (r_dir_tree_node_count (tree), ==, 1);
  r_assert_cmpptr ((node = r_dir_tree_set (tree, "/foo/bar", -1, r_malloc0 (42), r_free)), !=, NULL);
  r_assert_cmpptr (r_dir_tree_node_func (node), ==, NULL);

  r_assert_cmpptr ((node = r_dir_tree_set_full (tree, "/foo/func/bar", -1, r_malloc0 (42), r_free, rdirtree_test_func)), !=, NULL);
  r_assert_cmpuint (r_dir_tree_node_count (tree), ==, 1 + 2 + 2);
  r_assert_cmpptr (r_dir_tree_node_func (node), ==, rdirtree_test_func);

  r_dir_tree_unref (tree);
}
RTEST_END;

RTEST (rdirtree, get, RTEST_FAST)
{
  RDirTree * tree;
  RDirTreeNode * node;
  rchar * tmp;
  rpointer data;

  r_assert_cmpptr ((tree = r_dir_tree_new ()), !=, NULL);

  r_assert_cmpuint (r_dir_tree_node_count (tree), ==, 1);
  r_assert_cmpptr ((data = r_malloc0 (42)), !=, NULL);
  r_assert_cmpptr ((node = r_dir_tree_set (tree, "/foo/bar", -1, data, r_free)), !=, NULL);
  r_assert_cmpuint (r_dir_tree_node_count (tree), ==, 1 + 2);

  r_assert_cmpptr (r_dir_tree_node_parent (node), !=, NULL);
  r_assert_cmpstr (r_dir_tree_node_name (node), ==, "bar");
  r_assert_cmpstr ((tmp = r_dir_tree_node_path (node)), ==, "/foo/bar"); r_free (tmp);
  r_assert_cmpptr (r_dir_tree_node_get (node), ==, data);

  r_assert_cmpptr ((node = r_dir_tree_get_root (tree)), !=, NULL);
  r_assert_cmpptr (r_dir_tree_node_parent (node), ==, NULL);
  r_assert_cmpstr (r_dir_tree_node_name (node), ==, "");
  r_assert_cmpstr ((tmp = r_dir_tree_node_path (node)), ==, "/"); r_free (tmp);
  r_assert_cmpptr (r_dir_tree_node_get (node), ==, NULL);

  r_assert_cmpptr ((node = r_dir_tree_get (tree, "/foo", -1)), !=, NULL);
  r_assert_cmpstr (r_dir_tree_node_name (node), ==, "foo");
  r_assert_cmpptr (r_dir_tree_node_parent (node), !=, NULL);
  r_assert_cmpstr ((tmp = r_dir_tree_node_path (node)), ==, "/foo"); r_free (tmp);
  r_assert_cmpptr (r_dir_tree_node_get (node), ==, NULL);

  r_dir_tree_unref (tree);
}
RTEST_END;

RTEST (rdirtree, set_root, RTEST_FAST)
{
  RDirTree * tree;
  RDirTreeNode * node;
  rpointer data;

  r_assert_cmpptr ((tree = r_dir_tree_new ()), !=, NULL);
  r_assert_cmpptr ((data = r_malloc0 (42)), !=, NULL);

  r_assert_cmpptr ((node = r_dir_tree_set (tree, "/", -1, data, r_free)), !=, NULL);
  r_assert_cmpptr (node, ==, r_dir_tree_get_root (tree));
  r_assert_cmpptr (r_dir_tree_node_get (node), ==, data);

  r_dir_tree_unref (tree);
}
RTEST_END;

RTEST (rdirtree, get_or_any_parent, RTEST_FAST)
{
  RDirTree * tree;
  RDirTreeNode * node;
  rchar * tmp;
  rpointer data;

  r_assert_cmpptr ((tree = r_dir_tree_new ()), !=, NULL);

  r_assert_cmpuint (r_dir_tree_node_count (tree), ==, 1);
  r_assert_cmpptr ((data = r_malloc0 (42)), !=, NULL);
  r_assert_cmpptr (r_dir_tree_set (tree, "/foo/bar", -1, data, r_free), !=, NULL);
  r_assert_cmpuint (r_dir_tree_node_count (tree), ==, 1 + 2);

  r_assert_cmpptr ((node = r_dir_tree_get_or_any_parent (tree, "/foo/sys/bar/yo", -1)), !=, NULL);
  r_assert_cmpstr (r_dir_tree_node_name (node), ==, "foo");
  r_assert_cmpptr (r_dir_tree_node_parent (node), !=, NULL);
  r_assert_cmpstr ((tmp = r_dir_tree_node_path (node)), ==, "/foo"); r_free (tmp);
  r_assert_cmpptr (r_dir_tree_node_get (node), ==, NULL);

  r_assert_cmpptr ((node = r_dir_tree_get_or_any_parent (tree, "/foo/bar/yo", -1)), !=, NULL);
  r_assert_cmpstr (r_dir_tree_node_name (node), ==, "bar");
  r_assert_cmpptr (r_dir_tree_node_parent (node), !=, NULL);
  r_assert_cmpstr ((tmp = r_dir_tree_node_path (node)), ==, "/foo/bar"); r_free (tmp);
  r_assert_cmpptr (r_dir_tree_node_get (node), ==, data);

  r_dir_tree_unref (tree);
}
RTEST_END;

static const struct {
  const rchar * path;
  const rchar * found;    /* the node or the nearest one above */
} r_test_dir_tree_paths[] = {
  { "/foo/bar", "/foo/bar" },
  { "/foo/bar/", "/foo/bar" },
  { "//foo//bar", "/foo/bar" },
  { "/foo/bar/yo", "/foo/bar" },
  { "/foo/b", "/foo" },
  { "/foo/ba", "/foo" },
  { "/foo/bars", "/foo" },
  { "/fo", "/" },
  { "/f/bar", "/" },
  { "/food", "/food" },
  { "/foo", "/foo" },
  { "bar", "/" },
  { "/", "/" },
  { "", "/" },
};

/* A name is one that is in the tree or it isn't, and what begins it isn't it. */
RTEST_LOOP (rdirtree, names, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dir_tree_paths))
{
  RDirTree * tree;
  RDirTreeNode * node;
  rchar * path, * tmp;
  rsize size = r_strlen (r_test_dir_tree_paths[__i].path);

  r_assert_cmpptr ((tree = r_dir_tree_new ()), !=, NULL);
  r_assert_cmpptr (r_dir_tree_create (tree, "/food", -1), !=, NULL);
  r_assert_cmpptr (r_dir_tree_create (tree, "/foo", -1), !=, NULL);
  r_assert_cmpptr (r_dir_tree_create (tree, "/foo/bar", -1), !=, NULL);
  r_assert_cmpuint (r_dir_tree_node_count (tree), ==, 1 + 3);

  /* Nothing past the size is read. */
  r_assert_cmpptr ((path = r_memdup (r_test_dir_tree_paths[__i].path, size + 1)), !=, NULL);
  path[size] = 'x';
  r_assert_cmpptr ((node = r_dir_tree_get_or_any_parent (tree, path, (rssize) size)), !=, NULL);
  r_assert_cmpstr ((tmp = r_dir_tree_node_path (node)), ==, r_test_dir_tree_paths[__i].found);
  r_free (tmp);
  r_free (path);

  r_dir_tree_unref (tree);
}
RTEST_END;

static rpointer
r_test_dir_tree_no_realloc (rpointer ptr, rsize size)
{
  (void) ptr;
  (void) size;
  return NULL;
}

RTEST (rdirtree, out_of_memory, RTEST_FAST)
{
  static const rchar * const names[] = { "a", "b", "c", "d", "e", "f", "g", "h" };
  RMemVTable mem, hook;
  RDirTree * tree;
  RDirTreeNode * first, * ninth;
  rsize i;

  r_mem_get_vtable (&mem);
  hook = mem;
  hook.realloc = r_test_dir_tree_no_realloc;

  r_assert_cmpptr ((tree = r_dir_tree_new ()), !=, NULL);
  r_mem_set_vtable (&hook);
  first = r_dir_tree_create (tree, "a", -1);
  r_mem_set_vtable (&mem);
  r_assert_cmpptr (first, ==, NULL);
  r_assert_cmpuint (r_dir_tree_node_count (tree), ==, 1);

  for (i = 0; i < R_N_ELEMENTS (names); i++)
    r_assert_cmpptr (r_dir_tree_create (tree, names[i], -1), !=, NULL);

  r_mem_set_vtable (&hook);
  ninth = r_dir_tree_create (tree, "i", -1);
  r_mem_set_vtable (&mem);
  r_assert_cmpptr (ninth, ==, NULL);
  r_assert_cmpuint (r_dir_tree_node_count (tree), ==, 1 + R_N_ELEMENTS (names));
  for (i = 0; i < R_N_ELEMENTS (names); i++)
    r_assert_cmpptr (r_dir_tree_get (tree, names[i], -1), !=, NULL);
  r_assert_cmpptr (r_dir_tree_create (tree, "i", -1), !=, NULL);

  r_dir_tree_unref (tree);
}
RTEST_END;
