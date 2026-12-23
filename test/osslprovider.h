/* OpenSSL's default provider without some of its algorithms, for testing what
 * rlib does when they are missing, as they are from the FIPS provider. */
#ifndef __R_TEST_OSSL_PROVIDER_H__
#define __R_TEST_OSSL_PROVIDER_H__

#include <rlib/rlib.h>

#include <openssl/core_dispatch.h>
#include <openssl/evp.h>
#include <openssl/provider.h>

static OSSL_PROVIDER * g__test_ossl_default;
static OSSL_PROVIDER * g__test_ossl_provider;
static const rchar * const * g__test_ossl_left_out;

static rboolean
r_test_ossl_is_left_out (const rchar * names)
{
  const rchar * const * it;

  for (it = g__test_ossl_left_out; *it != NULL; it++) {
    rsize len = r_strlen (*it);
    if (r_strncmp (names, *it, len) == 0 && (names[len] == 0 || names[len] == ':'))
      return TRUE;
  }
  return FALSE;
}

static const OSSL_ALGORITHM *
r_test_ossl_query (void * ctx, int op, int * no_cache)
{
  const OSSL_ALGORITHM * all = OSSL_PROVIDER_query_operation (g__test_ossl_default, op, no_cache);
  OSSL_ALGORITHM * ret;
  rsize i, n;

  (void) ctx;
  if (all == NULL)
    return NULL;
  for (n = 0; all[n].algorithm_names != NULL; n++);
  if ((ret = r_malloc0 ((n + 1) * sizeof (OSSL_ALGORITHM))) == NULL)
    return NULL;
  for (i = n = 0; all[i].algorithm_names != NULL; i++) {
    if (!r_test_ossl_is_left_out (all[i].algorithm_names)) {
      ret[n] = all[i];
      ret[n++].property_definition = "provider=rlibtest";
    }
  }
  return ret;
}

static void
r_test_ossl_unquery (void * ctx, int op, const OSSL_ALGORITHM * algos)
{
  (void) ctx;
  (void) op;
  r_free ((rpointer) algos);
}

static int
r_test_ossl_init (const OSSL_CORE_HANDLE * handle, const OSSL_DISPATCH * in,
    const OSSL_DISPATCH ** out, void ** ctx)
{
  static const OSSL_DISPATCH fns[] = {
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*) (void)) r_test_ossl_query },
    { OSSL_FUNC_PROVIDER_UNQUERY_OPERATION, (void (*) (void)) r_test_ossl_unquery },
    { 0, NULL }
  };

  (void) handle;
  (void) in;
  *out = fns;
  *ctx = OSSL_PROVIDER_get0_provider_ctx (g__test_ossl_default);
  return 1;
}

/* Leave out the algorithms in the NULL-terminated names from here on, instead
 * of those left out before. NULL gives everything back. */
static void
r_test_ossl_leave_out (const rchar * const * names)
{
  if (g__test_ossl_provider != NULL) {
    r_assert_cmpint (EVP_set_default_properties (NULL, ""), ==, 1);
    r_assert_cmpint (OSSL_PROVIDER_unload (g__test_ossl_provider), ==, 1);
    r_assert_cmpint (OSSL_PROVIDER_unload (g__test_ossl_default), ==, 1);
    g__test_ossl_provider = g__test_ossl_default = NULL;
  }

  if ((g__test_ossl_left_out = names) != NULL) {
    r_assert_cmpptr ((g__test_ossl_default = OSSL_PROVIDER_load (NULL, "default")), !=, NULL);
    r_assert_cmpint (OSSL_PROVIDER_add_builtin (NULL, "rlibtest", r_test_ossl_init), ==, 1);
    r_assert_cmpptr ((g__test_ossl_provider = OSSL_PROVIDER_load (NULL, "rlibtest")), !=, NULL);
    r_assert_cmpint (EVP_set_default_properties (NULL, "provider=rlibtest"), ==, 1);
  }
}

#endif /* __R_TEST_OSSL_PROVIDER_H__ */
