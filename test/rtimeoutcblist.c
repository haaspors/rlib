#include <rlib/rlib.h>

RTEST (rtimeoutcblist, single_insert_update, RTEST_FAST)
{
  RTimeoutCBList lst = R_TIMEOUT_CBLIST_INIT;

  r_assert_cmpuint (r_timeout_cblist_len (&lst), ==, 0);

  r_assert (r_timeout_cblist_insert (&lst, NULL, 0, NULL, NULL, NULL, NULL, NULL));
  r_assert_cmpuint (r_timeout_cblist_len (&lst), ==, 1);

  r_assert_cmpuint (r_timeout_cblist_update (&lst, 0), ==, 1);
  r_assert_cmpuint (r_timeout_cblist_len (&lst), ==, 0);

  r_timeout_cblist_clear (&lst);
}
RTEST_END;

RTEST (rtimeoutcblist, notify, RTEST_FAST)
{
  RTimeoutCBList lst = R_TIMEOUT_CBLIST_INIT;

  r_assert (r_timeout_cblist_insert (&lst, NULL, 0, NULL, r_malloc (512), r_free, r_malloc (256), r_free));
  r_assert_cmpuint (r_timeout_cblist_update (&lst, 0), ==, 1);
  r_assert_cmpuint (r_timeout_cblist_len (&lst), ==, 0);

  r_assert (r_timeout_cblist_insert (&lst, NULL, 0, NULL, r_malloc (512), r_free, r_malloc (256), r_free));
  r_timeout_cblist_clear (&lst);
}
RTEST_END;

RTEST (rtimeoutcblist, insert_after, RTEST_FAST)
{
  RTimeoutCBList lst = R_TIMEOUT_CBLIST_INIT;

  r_assert (r_timeout_cblist_insert (&lst, NULL, 0, NULL, NULL, NULL, NULL, NULL));
  r_assert (r_timeout_cblist_insert (&lst, NULL, 1, NULL, NULL, NULL, NULL, NULL));
  r_assert (r_timeout_cblist_insert (&lst, NULL, 2, NULL, NULL, NULL, NULL, NULL));
  r_assert (r_timeout_cblist_insert (&lst, NULL, 3, NULL, NULL, NULL, NULL, NULL));
  r_assert (r_timeout_cblist_insert (&lst, NULL, 4, NULL, NULL, NULL, NULL, NULL));
  r_assert_cmpuint (r_timeout_cblist_len (&lst), ==, 5);

  r_assert_cmpuint (r_timeout_cblist_update (&lst, 2), ==, 3);
  r_assert_cmpuint (r_timeout_cblist_len (&lst), ==, 2);

  r_timeout_cblist_clear (&lst);
}
RTEST_END;

RTEST (rtimeoutcblist, insert_before, RTEST_FAST)
{
  RTimeoutCBList lst = R_TIMEOUT_CBLIST_INIT;

  r_assert (r_timeout_cblist_insert (&lst, NULL, 4, NULL, NULL, NULL, NULL, NULL));
  r_assert (r_timeout_cblist_insert (&lst, NULL, 3, NULL, NULL, NULL, NULL, NULL));
  r_assert (r_timeout_cblist_insert (&lst, NULL, 2, NULL, NULL, NULL, NULL, NULL));
  r_assert (r_timeout_cblist_insert (&lst, NULL, 1, NULL, NULL, NULL, NULL, NULL));
  r_assert (r_timeout_cblist_insert (&lst, NULL, 0, NULL, NULL, NULL, NULL, NULL));
  r_assert_cmpuint (r_timeout_cblist_len (&lst), ==, 5);

  r_assert_cmpuint (r_timeout_cblist_update (&lst, 2), ==, 3);
  r_assert_cmpuint (r_timeout_cblist_len (&lst), ==, 2);

  r_timeout_cblist_clear (&lst);
}
RTEST_END;

RTEST (rtimeoutcblist, insert_middle, RTEST_FAST)
{
  RTimeoutCBList lst = R_TIMEOUT_CBLIST_INIT;

  r_assert (r_timeout_cblist_insert (&lst, NULL, 4, NULL, NULL, NULL, NULL, NULL));
  r_assert (r_timeout_cblist_insert (&lst, NULL, 0, NULL, NULL, NULL, NULL, NULL));
  r_assert (r_timeout_cblist_insert (&lst, NULL, 2, NULL, NULL, NULL, NULL, NULL));
  r_assert (r_timeout_cblist_insert (&lst, NULL, 1, NULL, NULL, NULL, NULL, NULL));
  r_assert (r_timeout_cblist_insert (&lst, NULL, 3, NULL, NULL, NULL, NULL, NULL));
  r_assert (r_timeout_cblist_insert (&lst, NULL, 2, NULL, NULL, NULL, NULL, NULL));
  r_assert_cmpuint (r_timeout_cblist_len (&lst), ==, 6);

  r_assert_cmpuint (r_timeout_cblist_update (&lst, 2), ==, 4);
  r_assert_cmpuint (r_timeout_cblist_len (&lst), ==, 2);

  r_timeout_cblist_clear (&lst);
}
RTEST_END;

static void
increment_data (rpointer data, rpointer user)
{
  (void) user;
  (*((ruint *)data))++;
}

RTEST (rtimeoutcblist, cb, RTEST_FAST)
{
  RTimeoutCBList lst = R_TIMEOUT_CBLIST_INIT;
  ruint called[5] = { 0, 0, 0, 0, 0 };

  r_assert (r_timeout_cblist_insert (&lst, NULL, 4, increment_data, &called[4], NULL, NULL, NULL));
  r_assert (r_timeout_cblist_insert (&lst, NULL, 0, increment_data, &called[0], NULL, NULL, NULL));
  r_assert (r_timeout_cblist_insert (&lst, NULL, 2, increment_data, &called[2], NULL, NULL, NULL));
  r_assert (r_timeout_cblist_insert (&lst, NULL, 1, increment_data, &called[1], NULL, NULL, NULL));
  r_assert (r_timeout_cblist_insert (&lst, NULL, 3, increment_data, &called[3], NULL, NULL, NULL));
  r_assert (r_timeout_cblist_insert (&lst, NULL, 2, increment_data, &called[2], NULL, NULL, NULL));
  r_assert_cmpuint (r_timeout_cblist_len (&lst), ==, 6);

  r_assert_cmpuint (r_timeout_cblist_update (&lst, 2), ==, 4);
  r_assert_cmpuint (r_timeout_cblist_len (&lst), ==, 2);

  r_assert_cmpuint (called[0], ==, 1);
  r_assert_cmpuint (called[1], ==, 1);
  r_assert_cmpuint (called[2], ==, 2);
  r_assert_cmpuint (called[3], ==, 0);
  r_assert_cmpuint (called[4], ==, 0);

  r_assert (r_timeout_cblist_insert (&lst, NULL, 1, increment_data, &called[1], NULL, NULL, NULL));
  r_assert (r_timeout_cblist_insert (&lst, NULL, 3, increment_data, &called[3], NULL, NULL, NULL));
  r_assert_cmpuint (r_timeout_cblist_update (&lst, 2), ==, 1);

  r_assert (r_timeout_cblist_insert (&lst, NULL, 0, increment_data, &called[0], NULL, NULL, NULL));
  r_assert_cmpuint (r_timeout_cblist_update (&lst, 4), ==, 4);
  r_assert_cmpuint (r_timeout_cblist_len (&lst), ==, 0);

  r_assert_cmpuint (called[0], ==, 2);
  r_assert_cmpuint (called[1], ==, 2);
  r_assert_cmpuint (called[2], ==, 2);
  r_assert_cmpuint (called[3], ==, 2);
  r_assert_cmpuint (called[4], ==, 1);

  r_timeout_cblist_clear (&lst);
}
RTEST_END;

RTEST (rtimeoutcblist, first_timeout, RTEST_FAST)
{
  RTimeoutCBList lst = R_TIMEOUT_CBLIST_INIT;

  r_assert (r_timeout_cblist_insert (&lst, NULL, 4, NULL, NULL, NULL, NULL, NULL));
  r_assert (r_timeout_cblist_insert (&lst, NULL, 0, NULL, NULL, NULL, NULL, NULL));
  r_assert (r_timeout_cblist_insert (&lst, NULL, 2, NULL, NULL, NULL, NULL, NULL));
  r_assert (r_timeout_cblist_insert (&lst, NULL, 1, NULL, NULL, NULL, NULL, NULL));
  r_assert (r_timeout_cblist_insert (&lst, NULL, 3, NULL, NULL, NULL, NULL, NULL));
  r_assert_cmpuint (r_timeout_cblist_len (&lst), ==, 5);

  r_assert_cmpuint (r_timeout_cblist_first_timeout (&lst), ==, 0);

  r_assert_cmpuint (r_timeout_cblist_update (&lst, 2), ==, 3);
  r_assert_cmpuint (r_timeout_cblist_first_timeout (&lst), ==, 3);

  r_timeout_cblist_clear (&lst);
}
RTEST_END;

RTEST (rtimeoutcblist, cancel, RTEST_FAST)
{
  RTimeoutCBList lst = R_TIMEOUT_CBLIST_INIT;
  RToCB * cb2cancel;

  r_assert (!r_timeout_cblist_cancel (&lst, NULL));

  r_assert (r_timeout_cblist_insert (&lst, NULL, 4, NULL, NULL, NULL, NULL, NULL));
  r_assert (r_timeout_cblist_insert (&lst, NULL, 0, NULL, NULL, NULL, NULL, NULL));
  r_assert (r_timeout_cblist_insert (&lst, NULL, 2, NULL, NULL, NULL, NULL, NULL));
  r_assert (r_timeout_cblist_insert (&lst, NULL, 1, NULL, NULL, NULL, NULL, NULL));
  r_assert (r_timeout_cblist_insert (&lst, &cb2cancel, 3, NULL, NULL, NULL, NULL, NULL));
  r_assert_cmpuint (r_timeout_cblist_len (&lst), ==, 5);

  r_assert_cmpuint (r_timeout_cblist_update (&lst, 2), ==, 3);
  r_assert_cmpuint (r_timeout_cblist_len (&lst), ==, 2);

  r_assert (r_timeout_cblist_cancel (&lst, cb2cancel));
  r_assert_cmpuint (r_timeout_cblist_len (&lst), ==, 1);
  r_assert (!r_timeout_cblist_cancel (&lst, cb2cancel));

  r_to_cb_unref (cb2cancel);
  r_timeout_cblist_clear (&lst);
}
RTEST_END;

typedef struct {
  RTimeoutCBList lst;
  RToCB * cb;
  RToCB * other;
  ruint called;
  ruint notified;
} RTestTimeoutCtx;

static void
r_test_timeout_count (rpointer data, rpointer user)
{
  (void) user;
  ((RTestTimeoutCtx *)data)->called++;
}

static void
r_test_timeout_notified (rpointer data)
{
  ((RTestTimeoutCtx *)data)->notified++;
}

static void
r_test_timeout_cancel_self (rpointer data, rpointer user)
{
  RTestTimeoutCtx * ctx = data;
  (void) user;

  ctx->called++;
  r_assert (!r_timeout_cblist_cancel (&ctx->lst, ctx->cb));
}

static void
r_test_timeout_cancel_other (rpointer data, rpointer user)
{
  RTestTimeoutCtx * ctx = data;
  (void) user;

  ctx->called++;
  r_assert (r_timeout_cblist_cancel (&ctx->lst, ctx->other));
}

static void
r_test_timeout_insert_first (rpointer data, rpointer user)
{
  RTestTimeoutCtx * ctx = data;
  (void) user;

  ctx->called++;
  r_assert (r_timeout_cblist_insert (&ctx->lst, NULL, 0,
        r_test_timeout_count, ctx, r_test_timeout_notified, NULL, NULL));
}

static void
r_test_timeout_clear (rpointer data, rpointer user)
{
  RTestTimeoutCtx * ctx = data;
  (void) user;

  ctx->called++;
  r_timeout_cblist_clear (&ctx->lst);
}

static const struct {
  RFunc cb;
  ruint fired, called, left, notified;  /* by an update which passes two of the four */
} r_test_timeout_changes[] = {
  { r_test_timeout_cancel_self,   2, 2, 2, 4 },
  { r_test_timeout_cancel_other,  2, 2, 1, 4 },
  { r_test_timeout_insert_first,  3, 3, 2, 5 },
  { r_test_timeout_clear,         1, 1, 0, 4 },
};

/* A callback may change the list which is calling it. */
RTEST_LOOP (rtimeoutcblist, change_in_cb, RTEST_FAST, 0, R_N_ELEMENTS (r_test_timeout_changes))
{
  RTestTimeoutCtx ctx = { R_TIMEOUT_CBLIST_INIT, NULL, NULL, 0, 0 };

  r_assert (r_timeout_cblist_insert (&ctx.lst, &ctx.cb, 1,
        r_test_timeout_changes[__i].cb, &ctx, r_test_timeout_notified, NULL, NULL));
  r_assert (r_timeout_cblist_insert (&ctx.lst, NULL, 2,
        r_test_timeout_count, &ctx, r_test_timeout_notified, NULL, NULL));
  r_assert (r_timeout_cblist_insert (&ctx.lst, &ctx.other, 3,
        r_test_timeout_count, &ctx, r_test_timeout_notified, NULL, NULL));
  r_assert (r_timeout_cblist_insert (&ctx.lst, NULL, 4,
        r_test_timeout_count, &ctx, r_test_timeout_notified, NULL, NULL));

  r_assert_cmpuint (r_timeout_cblist_update (&ctx.lst, 2), ==, r_test_timeout_changes[__i].fired);
  r_assert_cmpuint (ctx.called, ==, r_test_timeout_changes[__i].called);
  r_assert_cmpuint (r_timeout_cblist_len (&ctx.lst), ==, r_test_timeout_changes[__i].left);

  r_to_cb_unref (ctx.cb);
  r_to_cb_unref (ctx.other);
  r_timeout_cblist_clear (&ctx.lst);
  r_assert_cmpuint (ctx.notified, ==, r_test_timeout_changes[__i].notified);
}
RTEST_END;

static void
r_test_timeout_notify_cancel (rpointer data)
{
  RTestTimeoutCtx * ctx = data;

  ctx->notified++;
  r_assert (r_timeout_cblist_cancel (&ctx->lst, ctx->other));
}

/* Likewise for a notify, as when an entry holds the last reference to the owner of another. */
RTEST (rtimeoutcblist, cancel_in_notify_of_clear, RTEST_FAST)
{
  RTestTimeoutCtx ctx = { R_TIMEOUT_CBLIST_INIT, NULL, NULL, 0, 0 };

  r_assert (r_timeout_cblist_insert (&ctx.lst, NULL, 1,
        r_test_timeout_count, &ctx, r_test_timeout_notify_cancel, NULL, NULL));
  r_assert (r_timeout_cblist_insert (&ctx.lst, &ctx.other, 2,
        r_test_timeout_count, &ctx, r_test_timeout_notified, NULL, NULL));
  r_to_cb_unref (ctx.other);    /* the list has the only reference */
  r_assert (r_timeout_cblist_insert (&ctx.lst, NULL, 3,
        r_test_timeout_count, &ctx, r_test_timeout_notified, NULL, NULL));

  r_timeout_cblist_clear (&ctx.lst);
  r_assert_cmpuint (r_timeout_cblist_len (&ctx.lst), ==, 0);
  r_assert_cmpuint (ctx.notified, ==, 3);
  r_assert_cmpuint (ctx.called, ==, 0);
}
RTEST_END;

