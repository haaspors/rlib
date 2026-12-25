#include <rlib/rcrypto.h>

#include "rtlstestcerts.h"

/* A time inside every test cert's validity window (~2026..2126). */
#define RTEST_NOW       (r_time_create_unix_time (2030, 1, 1, 0, 0, 0))
#define RTEST_TOO_LATE  (r_time_create_unix_time (2130, 1, 1, 0, 0, 0))
#define RTEST_TOO_EARLY (r_time_create_unix_time (2000, 1, 1, 0, 0, 0))

#define cert_of(pem)  r_pem_parse_cert_from_data (pem, -1)

/* The certificates are those at @pem up to the first NULL. */
static RTrustResult
r_test_verify_chain (RTrustStore * store, ruint64 now, RX509ExtKeyUsage eku,
    const rchar * const * pem, rsize size)
{
  RCryptoCert * chain[8];
  ruint n;
  RTrustResult res;

  r_assert_cmpuint (size, <=, R_N_ELEMENTS (chain));
  for (n = 0; n < size && pem[n] != NULL; n++)
    r_assert_cmpptr ((chain[n] = cert_of (pem[n])), !=, NULL);

  res = r_trust_store_verify (store, chain, n, now, eku);

  while (n-- > 0)
    r_crypto_cert_unref (chain[n]);
  return res;
}

static RTrustResult
r_test_verify (RTrustStore * store, ruint64 now, RX509ExtKeyUsage eku,
    const rchar * leaf, const rchar * a, const rchar * b)
{
  const rchar * pem[] = { leaf, a, b };

  return r_test_verify_chain (store, now, eku, pem, R_N_ELEMENTS (pem));
}

static RTrustStore *
r_test_store_with (const rchar * pem)
{
  RTrustStore * store;
  r_assert_cmpptr ((store = r_trust_store_new_certs ()), !=, NULL);
  if (pem != NULL)
    r_assert_cmpint (r_trust_store_add_pem (store, pem, -1), ==, 1);
  return store;
}

RTEST (rtruststore, verify_invalid_args, RTEST_FAST)
{
  RTrustStore * store = r_test_store_with (rtest_root_pem);
  RCryptoCert * leaf;

  r_assert_cmpint (r_trust_store_verify (NULL, NULL, 0, RTEST_NOW, 0), ==,
      R_TRUST_INVALID);
  r_assert_cmpptr ((leaf = cert_of (rtest_leaf_root_pem)), !=, NULL);
  r_assert_cmpint (r_trust_store_verify (store, &leaf, 0, RTEST_NOW, 0), ==,
      R_TRUST_INVALID);
  r_crypto_cert_unref (leaf);
  r_trust_store_unref (store);
}
RTEST_END;

RTEST (rtruststore, trust_two_level, RTEST_FAST)
{
  RTrustStore * store = r_test_store_with (rtest_root_pem);
  r_assert_cmpint (r_test_verify (store, RTEST_NOW,
        R_X509_EXT_KEY_USAGE_SERVER_AUTH, rtest_leaf_root_pem, NULL, NULL),
      ==, R_TRUST_OK);
  r_trust_store_unref (store);
}
RTEST_END;

RTEST (rtruststore, trust_three_level, RTEST_FAST)
{
  RTrustStore * store = r_test_store_with (rtest_root_pem);
  /* leaf <- intermediate (in chain) <- root (anchor) */
  r_assert_cmpint (r_test_verify (store, RTEST_NOW,
        R_X509_EXT_KEY_USAGE_SERVER_AUTH, rtest_leaf_pem, rtest_inter_pem, NULL),
      ==, R_TRUST_OK);
  r_trust_store_unref (store);
}
RTEST_END;

/* A full Ed448 chain: leaf <- intermediate (in chain) <- root (anchor). Both
 * hops are PureEdDSA signatures, so completing the chain exercises Ed448
 * certificate-signature verification across issuers, not just self-signed. */
RTEST (rtruststore, trust_three_level_ed448, RTEST_FAST)
{
  RTrustStore * store = r_test_store_with (rtest_ed448_root_pem);
  r_assert_cmpint (r_test_verify (store, RTEST_NOW,
        R_X509_EXT_KEY_USAGE_SERVER_AUTH, rtest_ed448_leaf_pem,
        rtest_ed448_inter_pem, NULL),
      ==, R_TRUST_OK);
  r_trust_store_unref (store);
}
RTEST_END;

/* The same Ed448 leaf does not chain to the wrong (RSA root) anchor. */
RTEST (rtruststore, untrusted_wrong_anchor_ed448, RTEST_FAST)
{
  RTrustStore * store = r_test_store_with (rtest_root_pem);
  r_assert_cmpint (r_test_verify (store, RTEST_NOW,
        R_X509_EXT_KEY_USAGE_SERVER_AUTH, rtest_ed448_leaf_pem,
        rtest_ed448_inter_pem, NULL),
      ==, R_TRUST_UNTRUSTED);
  r_trust_store_unref (store);
}
RTEST_END;

RTEST (rtruststore, trust_anchor_is_intermediate, RTEST_FAST)
{
  RTrustStore * store = r_test_store_with (rtest_inter_pem);
  r_assert_cmpint (r_test_verify (store, RTEST_NOW,
        R_X509_EXT_KEY_USAGE_SERVER_AUTH, rtest_leaf_pem, NULL, NULL),
      ==, R_TRUST_OK);
  r_trust_store_unref (store);
}
RTEST_END;

RTEST (rtruststore, untrusted_wrong_anchor, RTEST_FAST)
{
  /* leaf_root is signed by root, but only the intermediate is anchored. */
  RTrustStore * store = r_test_store_with (rtest_inter_pem);
  r_assert_cmpint (r_test_verify (store, RTEST_NOW,
        R_X509_EXT_KEY_USAGE_SERVER_AUTH, rtest_leaf_root_pem, NULL, NULL),
      ==, R_TRUST_UNTRUSTED);
  r_trust_store_unref (store);
}
RTEST_END;

RTEST (rtruststore, untrusted_empty_store, RTEST_FAST)
{
  RTrustStore * store = r_test_store_with (NULL);
  r_assert_cmpint (r_test_verify (store, RTEST_NOW,
        R_X509_EXT_KEY_USAGE_SERVER_AUTH, rtest_leaf_root_pem, NULL, NULL),
      ==, R_TRUST_UNTRUSTED);
  r_trust_store_unref (store);
}
RTEST_END;

RTEST (rtruststore, expired_and_not_yet_valid, RTEST_FAST)
{
  RTrustStore * store = r_test_store_with (rtest_root_pem);
  r_assert_cmpint (r_test_verify (store, RTEST_TOO_LATE,
        R_X509_EXT_KEY_USAGE_SERVER_AUTH, rtest_leaf_root_pem, NULL, NULL),
      ==, R_TRUST_EXPIRED);
  r_assert_cmpint (r_test_verify (store, RTEST_TOO_EARLY,
        R_X509_EXT_KEY_USAGE_SERVER_AUTH, rtest_leaf_root_pem, NULL, NULL),
      ==, R_TRUST_EXPIRED);
  r_trust_store_unref (store);
}
RTEST_END;

RTEST (rtruststore, reject_non_ca_intermediate, RTEST_FAST)
{
  RTrustStore * store = r_test_store_with (rtest_root_pem);
  r_assert_cmpint (r_test_verify (store, RTEST_NOW,
        R_X509_EXT_KEY_USAGE_SERVER_AUTH, rtest_child_notca_pem,
        rtest_midleaf_notca_pem, NULL), ==, R_TRUST_NOT_CA);
  r_trust_store_unref (store);
}
RTEST_END;

RTEST (rtruststore, reject_ca_without_keycertsign, RTEST_FAST)
{
  RTrustStore * store = r_test_store_with (rtest_root_pem);
  r_assert_cmpint (r_test_verify (store, RTEST_NOW,
        R_X509_EXT_KEY_USAGE_SERVER_AUTH, rtest_leaf_noksign_pem,
        rtest_inter_noksign_pem, NULL), ==, R_TRUST_BAD_USAGE);
  r_trust_store_unref (store);
}
RTEST_END;

RTEST (rtruststore, reject_pathlen_exceeded, RTEST_FAST)
{
  /* leaf <- subinter <- intermediate(pathlen:0) <- root: the intermediate
   * permits zero CAs below it, but subinter is one. */
  RTrustStore * store = r_test_store_with (rtest_root_pem);
  r_assert_cmpint (r_test_verify (store, RTEST_NOW,
        R_X509_EXT_KEY_USAGE_SERVER_AUTH, rtest_leaf_sub_pem,
        rtest_subinter_pem, rtest_inter_pem), ==, R_TRUST_PATHLEN);
  r_trust_store_unref (store);
}
RTEST_END;

/* An intermediate CA with one key, but certificates of two issuers. All keys are P-256. Made with
 * openssl, valid 2015-01-01..2125-01-01 except for cross_old, which expired 2016-01-01:
 *   cross_root -> cross_old -> cross_inter_old -> cross_leaf
 *   cross_root -> cross_inter_root -> cross_leaf */
static const rchar cross_root_pem[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIIBTTCB9aADAgECAhQVxurneZMwM5mqLBwudaU/Trj7ozAKBggqhkjOPQQDAjAU\n"
  "MRIwEAYDVQQDDAlybGliIHJvb3QwIBcNMTUwMTAxMDAwMDAwWhgPMjEyNTAxMDEw\n"
  "MDAwMDBaMBQxEjAQBgNVBAMMCXJsaWIgcm9vdDBZMBMGByqGSM49AgEGCCqGSM49\n"
  "AwEHA0IABPYbr/Zrva/mXr2z5bw/t1qhan1JQAyih2mzYjz8/18pthp7s8HwVaqA\n"
  "FJhmeujnAzLBxSjrR8IShnByG/tdE+2jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYD\n"
  "VR0PAQH/BAQDAgIEMAoGCCqGSM49BAMCA0cAMEQCIFKoiPorxro7IgjQaENcLOLJ\n"
  "6a9XDq2h9dea5ElyX3C8AiA4NGsAAz9HwI91mQCV/qbhdh62+0mbnFjtkMwQ45ga\n"
  "EA==\n"
  "-----END CERTIFICATE-----\n";
static const rchar cross_old_pem[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIIBODCB36ADAgECAgECMAoGCCqGSM49BAMCMBQxEjAQBgNVBAMMCXJsaWIgcm9v\n"
  "dDAeFw0xNTAxMDEwMDAwMDBaFw0xNjAxMDEwMDAwMDBaMBMxETAPBgNVBAMMCHJs\n"
  "aWIgb2xkMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE7gyyD0ArzBEhNxUkzjs5\n"
  "bQppUpc1EGJh3XxxcZR7R5lLSW/T8KU1jfYIMZ3+6+e/7UjLUMWPqhizKOCrtaJq\n"
  "P6MjMCEwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAgQwCgYIKoZIzj0E\n"
  "AwIDSAAwRQIgcZLtsQEncm1SMUsbv2SpO97n93bZtYZajEVmuiSTH1ACIQDk5KJO\n"
  "esLOKbxzfYoHftN1MT5UzRNaG2SDpqdUJtORjQ==\n"
  "-----END CERTIFICATE-----\n";
static const rchar cross_inter_old_pem[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIIBOzCB4qADAgECAgEEMAoGCCqGSM49BAMCMBMxETAPBgNVBAMMCHJsaWIgb2xk\n"
  "MCAXDTE1MDEwMTAwMDAwMFoYDzIxMjUwMTAxMDAwMDAwWjAVMRMwEQYDVQQDDApy\n"
  "bGliIGludGVyMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEVCYBMG2G5EyHGS+b\n"
  "hTZ3TUjL1/ht8/le/Mc2L4BhLCou0fvRzKy/DxHMsPHygfMgtXRGVtP8ASpQwU4l\n"
  "qW/j66MjMCEwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAgQwCgYIKoZI\n"
  "zj0EAwIDSAAwRQIgQ7x6koLaWVubycpOY08IAVCo47eNmj1+cBlWB+qawYMCIQDO\n"
  "Vl1LYbKUmmBhKwdiwu95cM/2OcR8yNoGCxQJlm5DdQ==\n"
  "-----END CERTIFICATE-----\n";
static const rchar cross_inter_root_pem[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIIBPDCB46ADAgECAgEGMAoGCCqGSM49BAMCMBQxEjAQBgNVBAMMCXJsaWIgcm9v\n"
  "dDAgFw0xNTAxMDEwMDAwMDBaGA8yMTI1MDEwMTAwMDAwMFowFTETMBEGA1UEAwwK\n"
  "cmxpYiBpbnRlcjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABFQmATBthuRMhxkv\n"
  "m4U2d01Iy9f4bfP5XvzHNi+AYSwqLtH70cysvw8RzLDx8oHzILV0RlbT/AEqUMFO\n"
  "Jalv4+ujIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgIEMAoGCCqG\n"
  "SM49BAMCA0gAMEUCIBX4GeEwxr0+A1pFukxPnIhIGAABTDjkGO/QBRFI4FrbAiEA\n"
  "2Zje/5j4bTqdXqx6+FQwF193gjfGnzP/uqlpwwLdgR4=\n"
  "-----END CERTIFICATE-----\n";
static const rchar cross_leaf_pem[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIIBPzCB5aADAgECAgEHMAoGCCqGSM49BAMCMBUxEzARBgNVBAMMCnJsaWIgaW50\n"
  "ZXIwIBcNMTUwMTAxMDAwMDAwWhgPMjEyNTAxMDEwMDAwMDBaMBQxEjAQBgNVBAMM\n"
  "CWxvY2FsaG9zdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABPB9X2vgxjyC3oI8\n"
  "UkwTClzNjhp7uE5CJfM80wQzhrSGn37gkZrYWLU/z/GV4h4lv84i6ExAQks7PGjW\n"
  "W692R5mjJTAjMAwGA1UdEwEB/wQCMAAwEwYDVR0lBAwwCgYIKwYBBQUHAwEwCgYI\n"
  "KoZIzj0EAwIDSQAwRgIhAMjGjVh1Vq9j/9Kheh4RYBZwyP3mq92tDkPZDbRlE/Et\n"
  "AiEAxGYCoZcWm0UJU4ioUgM8bs00mZEbMFVtaCGD3kHvs5k=\n"
  "-----END CERTIFICATE-----\n";

static const struct {
  const rchar * chain[6];
  RTrustResult expected;
} r_test_cross_signed[] = {
  { { cross_leaf_pem, cross_inter_root_pem }, R_TRUST_OK },
  /* The one that is no good comes first, last, and alone. */
  { { cross_leaf_pem, cross_inter_old_pem, cross_old_pem, cross_inter_root_pem }, R_TRUST_OK },
  { { cross_leaf_pem, cross_inter_root_pem, cross_inter_old_pem, cross_old_pem }, R_TRUST_OK },
  { { cross_leaf_pem, cross_inter_old_pem, cross_old_pem }, R_TRUST_EXPIRED },
  /* Without its issuer it leads nowhere. */
  { { cross_leaf_pem, cross_inter_old_pem, cross_inter_root_pem }, R_TRUST_OK },
  { { cross_leaf_pem, cross_inter_old_pem }, R_TRUST_UNTRUSTED },
  { { cross_leaf_pem, cross_inter_old_pem, cross_inter_old_pem, cross_inter_old_pem }, R_TRUST_UNTRUSTED },
  /* The root is in there too. */
  { { cross_leaf_pem, cross_inter_old_pem, cross_old_pem, cross_root_pem }, R_TRUST_EXPIRED },
  { { cross_leaf_pem, cross_inter_old_pem, cross_old_pem, cross_root_pem, cross_inter_root_pem }, R_TRUST_OK },
};

RTEST_LOOP (rtruststore, cross_signed, RTEST_FAST, 0, R_N_ELEMENTS (r_test_cross_signed))
{
  RTrustStore * store = r_test_store_with (cross_root_pem);

  r_assert_cmpint (r_test_verify_chain (store, RTEST_NOW, R_X509_EXT_KEY_USAGE_SERVER_AUTH,
        r_test_cross_signed[__i].chain, R_N_ELEMENTS (r_test_cross_signed[__i].chain)),
      ==, r_test_cross_signed[__i].expected);
  r_trust_store_unref (store);
}
RTEST_END;

RTEST (rtruststore, reject_leaf_without_eku, RTEST_FAST)
{
  RTrustStore * store = r_test_store_with (rtest_root_pem);
  /* serverAuth demanded, leaf carries no extendedKeyUsage -> rejected. */
  r_assert_cmpint (r_test_verify (store, RTEST_NOW,
        R_X509_EXT_KEY_USAGE_SERVER_AUTH, rtest_leaf_noeku_pem, NULL, NULL),
      ==, R_TRUST_BAD_USAGE);
  /* but with no purpose demanded it is accepted. */
  r_assert_cmpint (r_test_verify (store, RTEST_NOW,
        R_X509_EXT_KEY_USAGE_NONE, rtest_leaf_noeku_pem, NULL, NULL),
      ==, R_TRUST_OK);
  r_trust_store_unref (store);
}
RTEST_END;

RTEST (rtruststore, pin_spki_match, RTEST_FAST)
{
  RTrustStore * store;
  RCryptoCert * leaf, * other;

  r_assert_cmpptr ((store = r_trust_store_new_pinned_spki ()), !=, NULL);
  r_assert_cmpptr ((leaf = cert_of (rtest_leaf_root_pem)), !=, NULL);
  r_assert (r_trust_store_pin_cert_spki (store, leaf));

  /* The pinned leaf is trusted with no CA chain at all... */
  r_assert_cmpint (r_test_verify (store, RTEST_NOW, R_X509_EXT_KEY_USAGE_NONE,
        rtest_leaf_root_pem, NULL, NULL), ==, R_TRUST_OK);
  /* ...even presented alongside its (now irrelevant) issuer. */
  r_assert_cmpint (r_test_verify (store, RTEST_NOW, R_X509_EXT_KEY_USAGE_NONE,
        rtest_leaf_root_pem, rtest_root_pem, NULL), ==, R_TRUST_OK);

  /* A different leaf (different key) does not match the pin. */
  r_assert_cmpptr ((other = cert_of (rtest_leaf_pem)), !=, NULL);
  r_assert_cmpint (r_test_verify (store, RTEST_NOW, R_X509_EXT_KEY_USAGE_NONE,
        rtest_leaf_pem, NULL, NULL), ==, R_TRUST_UNTRUSTED);

  /* Expiry is still enforced for a pinned leaf. */
  r_assert_cmpint (r_test_verify (store, RTEST_TOO_LATE, R_X509_EXT_KEY_USAGE_NONE,
        rtest_leaf_root_pem, NULL, NULL), ==, R_TRUST_EXPIRED);

  r_crypto_cert_unref (other);
  r_crypto_cert_unref (leaf);
  r_trust_store_unref (store);
}
RTEST_END;

/* Only the leaf is pin-matched: presenting the genuine pinned (public)
 * certificate as a non-leaf entry alongside an unrelated leaf must NOT be
 * trusted -- otherwise pinning is trivially bypassable. */
RTEST (rtruststore, pin_rejects_unrelated_leaf, RTEST_FAST)
{
  RTrustStore * store;
  RCryptoCert * inter;

  r_assert_cmpptr ((store = r_trust_store_new_pinned_spki ()), !=, NULL);
  r_assert_cmpptr ((inter = cert_of (rtest_inter_pem)), !=, NULL);
  r_assert (r_trust_store_pin_cert_spki (store, inter));

  /* leaf_root is not issued by inter; inter only appears as a non-leaf entry. */
  r_assert_cmpint (r_test_verify (store, RTEST_NOW, R_X509_EXT_KEY_USAGE_NONE,
        rtest_leaf_root_pem, rtest_inter_pem, NULL), ==, R_TRUST_UNTRUSTED);
  /* The leaf itself, pinned, is trusted. */
  r_assert (r_trust_store_pin_cert_spki (store,
        (inter = (r_crypto_cert_unref (inter), cert_of (rtest_leaf_root_pem)))));
  r_assert_cmpint (r_test_verify (store, RTEST_NOW, R_X509_EXT_KEY_USAGE_NONE,
        rtest_leaf_root_pem, rtest_inter_pem, NULL), ==, R_TRUST_OK);

  r_crypto_cert_unref (inter);
  r_trust_store_unref (store);
}
RTEST_END;

/* A leaf whose extendedKeyUsage is present but lacks serverAuth is rejected
 * when serverAuth is demanded (distinct from an absent EKU). */
RTEST (rtruststore, reject_leaf_wrong_eku, RTEST_FAST)
{
  RTrustStore * store = r_test_store_with (rtest_root_pem);
  r_assert_cmpint (r_test_verify (store, RTEST_NOW,
        R_X509_EXT_KEY_USAGE_SERVER_AUTH, rtest_leaf_clientauth_pem, NULL, NULL),
      ==, R_TRUST_BAD_USAGE);
  /* The same leaf is fine when client auth is what's demanded. */
  r_assert_cmpint (r_test_verify (store, RTEST_NOW,
        R_X509_EXT_KEY_USAGE_CLIENT_AUTH, rtest_leaf_clientauth_pem, NULL, NULL),
      ==, R_TRUST_OK);
  r_trust_store_unref (store);
}
RTEST_END;

RTEST (rtruststore, add_raw_spki_pin, RTEST_FAST)
{
  RTrustStore * store;
  ruint8 zero[R_TRUST_SPKI_PIN_SIZE] = { 0, };

  /* A raw pin that matches nothing leaves the chain untrusted. */
  r_assert_cmpptr ((store = r_trust_store_new_pinned_spki ()), !=, NULL);
  r_assert (r_trust_store_add_spki_sha256 (store, zero));
  r_assert_cmpint (r_test_verify (store, RTEST_NOW, R_X509_EXT_KEY_USAGE_NONE,
        rtest_leaf_root_pem, NULL, NULL), ==, R_TRUST_UNTRUSTED);
  r_trust_store_unref (store);
}
RTEST_END;


RTEST (rtruststore, add_pem_bundle_counts, RTEST_FAST)
{
  RTrustStore * store;
  rchar * bundle;

  r_assert_cmpptr ((store = r_trust_store_new_certs ()), !=, NULL);
  /* A bundle with two CERTIFICATE blocks adds two anchors. */
  bundle = r_strprintf ("%s%s", rtest_root_pem, rtest_inter_pem);
  r_assert_cmpint (r_trust_store_add_pem (store, bundle, -1), ==, 2);
  r_free (bundle);
  r_trust_store_unref (store);
}
RTEST_END;

/* The file-based system trust backend covers Unix platforms without a native
 * verifier; Windows (CryptoAPI) and Darwin (Security framework) delegate to the
 * OS instead and are exercised by system_native_untrusted below. */
#if defined (R_OS_UNIX) && !defined (R_OS_DARWIN) && !defined (R_OS_ANDROID)
/* r_trust_store_new_system honours $SSL_CERT_FILE and yields a store anchored to
 * the named bundle; a missing or certificate-less bundle yields NULL. */
RTEST (rtruststore, system_env_file, RTEST_FAST | RTEST_SYSTEM)
{
  RTrustStore * store;
  rchar * bundle;

  r_assert_cmpptr ((bundle = r_fs_path_new_tmpfile ()), !=, NULL);
  r_assert (r_file_write_all (bundle, rtest_root_pem, r_strlen (rtest_root_pem)));
  r_unsetenv ("SSL_CERT_DIR");
  r_assert (r_setenv ("SSL_CERT_FILE", bundle, TRUE));

  r_assert_cmpptr ((store = r_trust_store_new_system ()), !=, NULL);
  r_assert_cmpint (r_test_verify (store, RTEST_NOW,
        R_X509_EXT_KEY_USAGE_SERVER_AUTH, rtest_leaf_root_pem, NULL, NULL),
      ==, R_TRUST_OK);
  r_trust_store_unref (store);

  /* A file that exists but carries no certificate -> NULL. */
  r_assert (r_file_write_all (bundle, "not a certificate\n", 18));
  r_assert_cmpptr (r_trust_store_new_system (), ==, NULL);

  /* A missing file -> NULL. */
  r_assert (r_setenv ("SSL_CERT_FILE", "/nonexistent/rlib-test/ca.pem", TRUE));
  r_assert_cmpptr (r_trust_store_new_system (), ==, NULL);

  r_unsetenv ("SSL_CERT_FILE");
  r_free (bundle);
}
RTEST_END;

/* r_trust_store_new_system honours $SSL_CERT_DIR, loading every certificate file
 * in the directory; an empty directory yields NULL. */
RTEST (rtruststore, system_env_dir, RTEST_FAST | RTEST_SYSTEM)
{
  RTrustStore * store;
  rchar * dir, * empty, * pem;

  r_assert_cmpptr ((dir = r_fs_path_new_tmpfile ()), !=, NULL);
  r_assert (r_fs_mkdir (dir, 0777));
  r_assert_cmpptr ((pem = r_fs_path_build (dir, "root.pem", NULL)), !=, NULL);
  r_assert (r_file_write_all (pem, rtest_root_pem, r_strlen (rtest_root_pem)));

  r_unsetenv ("SSL_CERT_FILE");
  r_assert (r_setenv ("SSL_CERT_DIR", dir, TRUE));

  r_assert_cmpptr ((store = r_trust_store_new_system ()), !=, NULL);
  r_assert_cmpint (r_test_verify (store, RTEST_NOW,
        R_X509_EXT_KEY_USAGE_SERVER_AUTH, rtest_leaf_root_pem, NULL, NULL),
      ==, R_TRUST_OK);
  r_trust_store_unref (store);

  /* An empty directory contributes no anchors -> NULL. */
  r_assert_cmpptr ((empty = r_fs_path_new_tmpfile ()), !=, NULL);
  r_assert (r_fs_mkdir (empty, 0777));
  r_assert (r_setenv ("SSL_CERT_DIR", empty, TRUE));
  r_assert_cmpptr (r_trust_store_new_system (), ==, NULL);

  r_unsetenv ("SSL_CERT_DIR");
  r_free (pem);
  r_free (dir);
  r_free (empty);
}
RTEST_END;

/* The no-environment probe path: with neither variable set it either finds the
 * host CA bundle or returns NULL, but must not crash or leak (exercises the
 * well-known bundle/directory probe lists). */
RTEST (rtruststore, system_probe, RTEST_FAST | RTEST_SYSTEM)
{
  RTrustStore * store;

  r_unsetenv ("SSL_CERT_FILE");
  r_unsetenv ("SSL_CERT_DIR");
  if ((store = r_trust_store_new_system ()) != NULL)
    r_trust_store_unref (store);
}
RTEST_END;
#endif /* R_OS_UNIX && !R_OS_DARWIN */

#if defined (R_OS_WIN32) || defined (R_OS_DARWIN)
/* The native system verifier delegates to the OS. It rejects a complete chain
 * whose self-signed root is not a system anchor (the test PKI is not), without
 * the caller supplying any anchors. */
RTEST (rtruststore, system_native_untrusted, RTEST_FAST | RTEST_SYSTEM)
{
  RTrustStore * store;

  r_assert_cmpptr ((store = r_trust_store_new_system ()), !=, NULL);
  r_assert_cmpint (r_test_verify (store, RTEST_NOW,
        R_X509_EXT_KEY_USAGE_SERVER_AUTH, rtest_leaf_root_pem, rtest_root_pem,
        NULL), ==, R_TRUST_UNTRUSTED);
  r_trust_store_unref (store);
}
RTEST_END;
#endif /* R_OS_WIN32 || R_OS_DARWIN */

#if defined (R_OS_ANDROID)
/* Android reaches trust only through the Java X509TrustManager, so the backend
 * needs a process JavaVM registered via r_trust_store_set_java_vm. This bare
 * native test binary has no VM, so new_system fails closed and returns NULL
 * rather than a store that would reject every chain at verify time. The actual
 * JNI delegation needs a real VM and is exercised by an instrumented test. */
RTEST (rtruststore, system_android_requires_java_vm, RTEST_FAST | RTEST_SYSTEM)
{
  r_trust_store_set_java_vm (NULL);
  r_assert_cmpptr (r_trust_store_new_system (), ==, NULL);
}
RTEST_END;
#endif /* R_OS_ANDROID */
