/* RLIB test helper: allocator hook that fails the allocations of one thread
 * once it has made as many as it is given. The other threads, such as those of
 * a task queue, go on as usual. */
#ifndef __R_TEST_OOM_HOOK_H__
#define __R_TEST_OOM_HOOK_H__

#include <rlib/rlib.h>

static RMemVTable r_test_oom_mem;
static RTss r_test_oom_armed = R_TSS_INIT (NULL);   /* by the only thread to use the counts */
static ruint r_test_oom_left;
static ruint r_test_oom_failed;
static ruint r_test_oom_max;        /* that fail, before there is memory again */

/* A failure that others follow is easier to see than one that nothing else tells of. Some
 * functions try again, so that it takes two. */
static const ruint r_test_oom_maxes[] = { 1, 2, RUINT_MAX };

static rboolean
r_test_oom_fails (void)
{
  if (r_tss_get (&r_test_oom_armed) == NULL)
    return FALSE;
  if (r_test_oom_left > 0) {
    r_test_oom_left--;
    return FALSE;
  }
  if (r_test_oom_failed >= r_test_oom_max)
    return FALSE;
  r_test_oom_failed++;
  return TRUE;
}

static rpointer
r_test_oom_malloc (rsize size)
{
  return r_test_oom_fails () ? NULL : r_test_oom_mem.malloc (size);
}

static rpointer
r_test_oom_calloc (rsize count, rsize size)
{
  return r_test_oom_fails () ? NULL : r_test_oom_mem.calloc (count, size);
}

static rpointer
r_test_oom_realloc (rpointer ptr, rsize size)
{
  return r_test_oom_fails () ? NULL : r_test_oom_mem.realloc (ptr, size);
}

/* No other thread may be running. */
static void
r_test_oom_install (void)
{
  RMemVTable hook;

  r_tss_set (&r_test_oom_armed, NULL);
  r_test_oom_max = RUINT_MAX;
  r_mem_get_vtable (&hook);
  /* It is still there if the test before this one failed in a single process. */
  if (hook.malloc != r_test_oom_malloc)
    r_test_oom_mem = hook;
  hook.malloc = r_test_oom_malloc;
  hook.calloc = r_test_oom_calloc;
  hook.realloc = r_test_oom_realloc;
  r_mem_set_vtable (&hook);
}

/* No other thread may be running. */
static void
r_test_oom_uninstall (void)
{
  r_mem_set_vtable (&r_test_oom_mem);
}

/* Lets the calling thread allocate @left times. */
static void
r_test_oom_arm (ruint left)
{
  r_test_oom_left = left;
  r_test_oom_failed = 0;
  r_tss_set (&r_test_oom_armed, RUINT_TO_POINTER (1));
}

/* Returns how many allocations have failed. */
static ruint
r_test_oom_disarm (void)
{
  r_tss_set (&r_test_oom_armed, NULL);
  return r_test_oom_failed;
}

#endif /* __R_TEST_OOM_HOOK_H__ */
