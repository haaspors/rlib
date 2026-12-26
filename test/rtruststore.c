#include <rlib/rcrypto.h>
#include "needs.h"
#include "oomhook.h"

#include "rtlstestcerts.h"
#include "rsa1024cert.h"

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

/* An intermediate CA with one key, but certificates of three issuers. All keys are P-256, but
 * cross_weak has a 1024-bit RSA one. Made with openssl, valid 2015-01-01..2125-01-01 except for
 * cross_old, which expired 2016-01-01:
 *   cross_root -> cross_old -> cross_inter_old -> cross_leaf
 *   cross_root -> cross_weak -> cross_inter_weak -> cross_leaf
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
static const rchar cross_weak_pem[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIIBgjCCASmgAwIBAgIBAzAKBggqhkjOPQQDAjAUMRIwEAYDVQQDDAlybGliIHJv\n"
  "b3QwIBcNMTUwMTAxMDAwMDAwWhgPMjEyNTAxMDEwMDAwMDBaMBQxEjAQBgNVBAMM\n"
  "CXJsaWIgd2VhazCBnzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEAtIYWdp0TFG6j\n"
  "V1v2iNCVj/lgYZDMtRtNmhHaVlPTj1Ft+scxNV/wwdF9rieqp6b5M6nM36FAfRFZ\n"
  "LBOmYBMnh6BOmZ2uIM6bwLd5xQL9KsWP5rFDOScMTvPo4FhAC/V3LCV1zf0n+Awl\n"
  "dStqDcTQWdx+kzIHa6glmxCgxLPbTgcCAwEAAaMjMCEwDwYDVR0TAQH/BAUwAwEB\n"
  "/zAOBgNVHQ8BAf8EBAMCAgQwCgYIKoZIzj0EAwIDRwAwRAIgC1a4Eh5ao+6CSS5m\n"
  "oanipilH7L2NU+xrfP2PKtvw1LwCIA1UaY2PmZR4HEm43xrCkN9+rhSEx95OUVU3\n"
  "XkvbRl6S\n"
  "-----END CERTIFICATE-----\n";
static const rchar cross_inter_weak_pem[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIIBfDCB5qADAgECAgEFMA0GCSqGSIb3DQEBCwUAMBQxEjAQBgNVBAMMCXJsaWIg\n"
  "d2VhazAgFw0xNTAxMDEwMDAwMDBaGA8yMTI1MDEwMTAwMDAwMFowFTETMBEGA1UE\n"
  "AwwKcmxpYiBpbnRlcjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABFQmATBthuRM\n"
  "hxkvm4U2d01Iy9f4bfP5XvzHNi+AYSwqLtH70cysvw8RzLDx8oHzILV0RlbT/AEq\n"
  "UMFOJalv4+ujIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgIEMA0G\n"
  "CSqGSIb3DQEBCwUAA4GBAFeAPeU2cXQ+EMqsmLtxpde3w4xFTlWHtgabpF+XSBqU\n"
  "rFONoKYKeHTMG9mKVmB4Kz7vBULZaU3UVlTp39bjqk/OgsN5oYcs7/qal3R7DHqD\n"
  "3s5ixb1I5I1CwcMehkAt063rYFLVN9D2aAMzmvQZnd5zkBNIFrZS1EC1YpVZzQlV\n"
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
  { { cross_leaf_pem, cross_inter_weak_pem, cross_weak_pem, cross_inter_root_pem }, R_TRUST_OK },
  { { cross_leaf_pem, cross_inter_weak_pem, cross_weak_pem }, R_TRUST_WEAK_KEY },
  { { cross_leaf_pem, cross_inter_weak_pem, cross_inter_old_pem, cross_old_pem, cross_weak_pem }, R_TRUST_WEAK_KEY },
  { { cross_leaf_pem, cross_inter_old_pem, cross_inter_weak_pem, cross_weak_pem, cross_old_pem }, R_TRUST_EXPIRED },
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

/* Issuers with a 1024-bit RSA key, that of testcertpem_rsa1024. The other keys are P-256.
 * Made with openssl, valid 2015-01-01..2125-01-01:
 *   testcertpem_rsa1024 -> weak_leaf
 *   strong_root -> weak_inter (1024-bit RSA) -> weak_inter_leaf */
static const rchar weak_leaf_pem[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIIBeDCB4qADAgECAgEBMA0GCSqGSIb3DQEBCwUAMB0xGzAZBgNVBAMMEnJsaWIg\n"
  "d2VhayByc2EgdGVzdDAgFw0xNTAxMDEwMDAwMDBaGA8yMTI1MDEwMTAwMDAwMFow\n"
  "FDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n"
  "kKslWW1Szn7GshxEolHS7GWIJnGVQfKnG/6NvE2JKkDWDSvyw4s2g/oHIbZ83x/7\n"
  "5ZtUdQQk6jhBjxFGUUlqWqMXMBUwEwYDVR0lBAwwCgYIKwYBBQUHAwEwDQYJKoZI\n"
  "hvcNAQELBQADgYEASCpXzDSGHKB79/zNdHDVhcjwaYbeRJcD5PPJFNNfIura3Y8q\n"
  "YTwf9hReFXff1djjSu11WleCaEaJrVh6au0sI8eJcxbDDo7Vn/0/0SCsWY45eEUy\n"
  "eFKxaC/fkZ7BA1yn7TcjTjbygVBwF2cov9d59nTqD/X42cVDtnYgxyjHl2M=\n"
  "-----END CERTIFICATE-----\n";
static const rchar strong_root_pem[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIIBZzCCAQ2gAwIBAgIBATAKBggqhkjOPQQDAjAaMRgwFgYDVQQDDA9ybGliIFAt\n"
  "MjU2IHJvb3QwIBcNMTUwMTAxMDAwMDAwWhgPMjEyNTAxMDEwMDAwMDBaMBoxGDAW\n"
  "BgNVBAMMD3JsaWIgUC0yNTYgcm9vdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\n"
  "BH/Yeol57kPsujvWUC+EpjLyqBCp8RdLSD3XCktztZjzFn8jOEB2qc8V9ZHEShVB\n"
  "Re+pDgKAdonBoRoZxIv7VgOjQjBAMB0GA1UdDgQWBBT+fEZyIzNE47Tl9G7blbqB\n"
  "qdA8wzAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwICBDAKBggqhkjOPQQD\n"
  "AgNIADBFAiBx10zR/gsDnwPewK1Jt7WwRi2oSMBJq2wJH8s4HmKW9AIhAJ4lLtgE\n"
  "9AbC6kI8a+2+k6TS9ZhEglE07OBd5LsLYdHw\n"
  "-----END CERTIFICATE-----\n";
static const rchar weak_inter_pem[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIIBmjCCAUCgAwIBAgIBATAKBggqhkjOPQQDAjAaMRgwFgYDVQQDDA9ybGliIFAt\n"
  "MjU2IHJvb3QwIBcNMTUwMTAxMDAwMDAwWhgPMjEyNTAxMDEwMDAwMDBaMCUxIzAh\n"
  "BgNVBAMMGnJsaWIgd2VhayByc2EgaW50ZXJtZWRpYXRlMIGfMA0GCSqGSIb3DQEB\n"
  "AQUAA4GNADCBiQKBgQCpS4FEG61WTOQORctKRaf0CVoqhzxwecHemI6yFSpJkQps\n"
  "dbtht+yna9VBuRcBO99ISSl0v4lmknf4urqNRljN7ne91sSeyZEYdD8nrlbj1vnL\n"
  "M6T9xx+pigeWghCIHAkpeELShrm3qHgZm9RZVXLh3VIn/YyxIZLCgvTS8kk3GQID\n"
  "AQABoyMwITAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwICBDAKBggqhkjO\n"
  "PQQDAgNIADBFAiAXHB4ZbYkuX9TTxXR0A7MiHBb4s3h9plgZG3v4Y6k5zAIhAO2n\n"
  "NumTsWaEuwqkNDtSb5Ohxt3wN6Ax/KmDo0A/tyqQ\n"
  "-----END CERTIFICATE-----\n";
static const rchar weak_inter_leaf_pem[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIIBgDCB6qADAgECAgEBMA0GCSqGSIb3DQEBCwUAMCUxIzAhBgNVBAMMGnJsaWIg\n"
  "d2VhayByc2EgaW50ZXJtZWRpYXRlMCAXDTE1MDEwMTAwMDAwMFoYDzIxMjUwMTAx\n"
  "MDAwMDAwWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO\n"
  "PQMBBwNCAARpNIY8C6EKHrIDr7HIBCBLcmpYJ+VSURJn/NJ+2tAz+gLR0YonfMIc\n"
  "M9CKcpxumvT0VVLM/767WUZJp8nW9LC7oxcwFTATBgNVHSUEDDAKBggrBgEFBQcD\n"
  "ATANBgkqhkiG9w0BAQsFAAOBgQB+PXJkBinI4esn4wTBfndw/XrLlhv8tDcCm3QC\n"
  "27V4trQyrmtzvVU7/NFWN/20/NJk98MU0gsRWrVeJwj740cbAwCSyQ38QHfDuSt0\n"
  "ZArhW1I+X3BUYCsxwduNqBTCuZmudzDc90wDCSU3PSUlEynso0GQFMjzHPxqNir4\n"
  "Zq10YA==\n"
  "-----END CERTIFICATE-----\n";

static const struct {
  const rchar * anchor, * leaf, * inter;
  ruint bits;                         /* 0 for the default */
  RTrustResult expected;
} r_test_weak_issuers[] = {
  { testcertpem_rsa1024, weak_leaf_pem, NULL, 0, R_TRUST_WEAK_KEY },
  { testcertpem_rsa1024, weak_leaf_pem, NULL, 1025, R_TRUST_WEAK_KEY },
  { testcertpem_rsa1024, weak_leaf_pem, NULL, 1024, R_TRUST_OK },
  { strong_root_pem, weak_inter_leaf_pem, weak_inter_pem, 0, R_TRUST_WEAK_KEY },
  { strong_root_pem, weak_inter_leaf_pem, weak_inter_pem, 1024, R_TRUST_OK },
  { weak_inter_pem, weak_inter_leaf_pem, NULL, 0, R_TRUST_WEAK_KEY },
  { weak_inter_pem, weak_inter_leaf_pem, NULL, 1024, R_TRUST_OK },
  /* The peer's own key isn't the store's business. */
  { testcertpem_rsa1024, testcertpem_rsa1024, NULL, 0, R_TRUST_OK },
  { strong_root_pem, weak_inter_pem, NULL, 0, R_TRUST_OK },
  /* Nor is a key that isn't needed, or has nothing to do with it. */
  { strong_root_pem, weak_inter_pem, testcertpem_rsa1024, 0, R_TRUST_OK },
  { strong_root_pem, weak_leaf_pem, NULL, 0, R_TRUST_UNTRUSTED },
  { rtest_root_pem, rtest_leaf_pem, rtest_inter_pem, 2048, R_TRUST_OK },
  { rtest_root_pem, rtest_leaf_pem, rtest_inter_pem, 2049, R_TRUST_WEAK_KEY },
};

/* Whoever breaks an issuer's key can issue certificates. */
RTEST_LOOP (rtruststore, weak_issuer_key, RTEST_FAST, 0, R_N_ELEMENTS (r_test_weak_issuers))
{
  RTrustStore * store = r_test_store_with (r_test_weak_issuers[__i].anchor);

  if (r_test_weak_issuers[__i].bits != 0)
    r_assert (r_trust_store_set_min_rsa_bits (store, r_test_weak_issuers[__i].bits));
  r_assert_cmpint (r_test_verify (store, RTEST_NOW, R_X509_EXT_KEY_USAGE_NONE,
        r_test_weak_issuers[__i].leaf, r_test_weak_issuers[__i].inter, NULL),
      ==, r_test_weak_issuers[__i].expected);
  r_trust_store_unref (store);
}
RTEST_END;

/* Certificates signed with old digests, from the same issuers. sha1_self is self-signed, and
 * cross_root_weak is what cross_weak issued for the key of cross_root. */
static const rchar cross_md5_leaf_pem[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIIBfTCB56ADAgECAgEIMA0GCSqGSIb3DQEBBAUAMBQxEjAQBgNVBAMMCXJsaWIg\n"
  "d2VhazAgFw0xNTAxMDEwMDAwMDBaGA8yMTI1MDEwMTAwMDAwMFowFDESMBAGA1UE\n"
  "AwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEdecqpheGKFV1\n"
  "SBctF4QM96aukTS7GcdaulbIV5WuSoKm3JvDaq1PdtrvpqeBZyy9dh7SdB5U98+Q\n"
  "hdY8wxRYlaMlMCMwDAYDVR0TAQH/BAIwADATBgNVHSUEDDAKBggrBgEFBQcDATAN\n"
  "BgkqhkiG9w0BAQQFAAOBgQBmwvEBVloKm3cureQMnLx3JvFCUsvkaX0wacpUlOxk\n"
  "xEwU5O9n/F6JLRezLlmZvWYWngnZI7AeptwEu2ikB/ty+51kQ8fN+7TNCKNvDAh2\n"
  "Yh1RT8+CeHDwMQ3pGSCmLbRQ5OEITylqFmyHkSnq9/ulU/gzwz6PPJygE8z96n6l\n"
  "Dw==\n"
  "-----END CERTIFICATE-----\n";
static const rchar cross_sha1_leaf_pem[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIIBfTCB56ADAgECAgEJMA0GCSqGSIb3DQEBBQUAMBQxEjAQBgNVBAMMCXJsaWIg\n"
  "d2VhazAgFw0xNTAxMDEwMDAwMDBaGA8yMTI1MDEwMTAwMDAwMFowFDESMBAGA1UE\n"
  "AwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEdecqpheGKFV1\n"
  "SBctF4QM96aukTS7GcdaulbIV5WuSoKm3JvDaq1PdtrvpqeBZyy9dh7SdB5U98+Q\n"
  "hdY8wxRYlaMlMCMwDAYDVR0TAQH/BAIwADATBgNVHSUEDDAKBggrBgEFBQcDATAN\n"
  "BgkqhkiG9w0BAQUFAAOBgQBnsJ1kcqVsjprvwBBxH64zk8nZoUou6Hu8duv31tjz\n"
  "Mmme0EGS9ZsBT0uYo5CrZabCLxdiD4tp5RVCjBpxMrvHuHjaD86fcFEn2m0agkZY\n"
  "snhX+y6Tcok/P3O4088JKfiHGobzqYN14vQ366MOzOewo/MfexaqRTNooNn8OSCp\n"
  "8Q==\n"
  "-----END CERTIFICATE-----\n";
static const rchar cross_inter_sha1_pem[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIIBOzCB4qADAgECAgEKMAkGByqGSM49BAEwFDESMBAGA1UEAwwJcmxpYiByb290\n"
  "MCAXDTE1MDEwMTAwMDAwMFoYDzIxMjUwMTAxMDAwMDAwWjAVMRMwEQYDVQQDDApy\n"
  "bGliIGludGVyMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEVCYBMG2G5EyHGS+b\n"
  "hTZ3TUjL1/ht8/le/Mc2L4BhLCou0fvRzKy/DxHMsPHygfMgtXRGVtP8ASpQwU4l\n"
  "qW/j66MjMCEwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAgQwCQYHKoZI\n"
  "zj0EAQNJADBGAiEA+eE/A4cfxrG9bqikwhELeFi8LqQmEIB7qtkdjxs+YwoCIQCH\n"
  "Q17Cu9vLOwKyWrUM+sJB/DetN3y6ileZ80iSSba+vw==\n"
  "-----END CERTIFICATE-----\n";
static const rchar cross_root_weak_pem[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIIBezCB5aADAgECAgELMA0GCSqGSIb3DQEBCwUAMBQxEjAQBgNVBAMMCXJsaWIg\n"
  "d2VhazAgFw0xNTAxMDEwMDAwMDBaGA8yMTI1MDEwMTAwMDAwMFowFDESMBAGA1UE\n"
  "AwwJcmxpYiByb290MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE9huv9mu9r+Ze\n"
  "vbPlvD+3WqFqfUlADKKHabNiPPz/Xym2GnuzwfBVqoAUmGZ66OcDMsHFKOtHwhKG\n"
  "cHIb+10T7aMjMCEwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAgQwDQYJ\n"
  "KoZIhvcNAQELBQADgYEAarayiNPWWDnYHrukfmf0bjsJBwULoRtqx+rVURMkAU55\n"
  "FSsJxGeSf/pf1Frr0ggYnwzxdH20w8gGLfgqIFCiKYTn15pM3zFUhY0COFnGgsnV\n"
  "KYwqVgBJaCj+fDSbtAWCgjDaq/vvvBffaVuomNABt/vfMrq2j82jxmfKI+83NDk=\n"
  "-----END CERTIFICATE-----\n";
static const rchar sha1_self_pem[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIIBTjCB9qADAgECAhQk2EU72GAzUgQPlhH+9JyrhlrQQDAJBgcqhkjOPQQBMBQx\n"
  "EjAQBgNVBAMMCWxvY2FsaG9zdDAgFw0xNTAxMDEwMDAwMDBaGA8yMTI1MDEwMTAw\n"
  "MDAwMFowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0D\n"
  "AQcDQgAEdecqpheGKFV1SBctF4QM96aukTS7GcdaulbIV5WuSoKm3JvDaq1Pdtrv\n"
  "pqeBZyy9dh7SdB5U98+QhdY8wxRYlaMlMCMwDAYDVR0TAQH/BAIwADATBgNVHSUE\n"
  "DDAKBggrBgEFBQcDATAJBgcqhkjOPQQBA0gAMEUCIBoANQteLtf/yitdRQx1DACb\n"
  "eIB72u/Xj8EyqxI5RR1FAiEAgy4Iau/DEN1fQ2f+ha2YlR+iGoaQ+7W+f1+ZA6kE\n"
  "6S0=\n"
  "-----END CERTIFICATE-----\n";

static const struct {
  const rchar * anchor, * chain[4];
  RTrustResult expected;
} r_test_weak_signatures[] = {
  { cross_weak_pem, { cross_md5_leaf_pem }, R_TRUST_WEAK_SIGNATURE },
  { cross_weak_pem, { cross_sha1_leaf_pem }, R_TRUST_WEAK_SIGNATURE },
  { cross_root_pem, { cross_sha1_leaf_pem, cross_weak_pem }, R_TRUST_WEAK_SIGNATURE },
  { cross_root_pem, { cross_leaf_pem, cross_inter_sha1_pem }, R_TRUST_WEAK_SIGNATURE },
  { cross_root_pem, { cross_leaf_pem, cross_inter_sha1_pem, cross_inter_root_pem }, R_TRUST_OK },
  /* Both have the same issuer. */
  { cross_weak_pem, { cross_leaf_pem, cross_inter_sha1_pem, cross_inter_root_pem, cross_root_weak_pem }, R_TRUST_OK },
  { cross_weak_pem, { cross_leaf_pem, cross_inter_sha1_pem, cross_root_weak_pem }, R_TRUST_WEAK_SIGNATURE },
  /* It is trusted as it is, whoever signed it. */
  { cross_inter_sha1_pem, { cross_leaf_pem }, R_TRUST_OK },
  { sha1_self_pem, { sha1_self_pem }, R_TRUST_OK },
  /* No issuer to blame. */
  { cross_root_pem, { cross_sha1_leaf_pem }, R_TRUST_UNTRUSTED },
};

RTEST_LOOP (rtruststore, weak_signature, RTEST_FAST, 0, R_N_ELEMENTS (r_test_weak_signatures))
{
  RTrustStore * store = r_test_store_with (r_test_weak_signatures[__i].anchor);

  r_assert (r_trust_store_set_min_rsa_bits (store, 1024));
  r_assert_cmpint (r_test_verify_chain (store, RTEST_NOW, R_X509_EXT_KEY_USAGE_SERVER_AUTH,
        r_test_weak_signatures[__i].chain, R_N_ELEMENTS (r_test_weak_signatures[__i].chain)),
      ==, r_test_weak_signatures[__i].expected);
  r_trust_store_unref (store);
}
RTEST_END;

RTEST (rtruststore, min_rsa_bits, RTEST_FAST)
{
  RTrustStore * store = r_test_store_with (NULL), * pinned;

  r_assert_cmpuint (r_trust_store_get_min_rsa_bits (store), ==, R_TRUST_MIN_RSA_BITS_DEFAULT);
  r_assert (!r_trust_store_set_min_rsa_bits (store, R_TRUST_MIN_RSA_BITS_LOWEST - 1));
  r_assert_cmpuint (r_trust_store_get_min_rsa_bits (store), ==, R_TRUST_MIN_RSA_BITS_DEFAULT);
  r_assert (r_trust_store_set_min_rsa_bits (store, R_TRUST_MIN_RSA_BITS_LOWEST));
  r_assert_cmpuint (r_trust_store_get_min_rsa_bits (store), ==, R_TRUST_MIN_RSA_BITS_LOWEST);
  r_trust_store_unref (store);

  r_assert_cmpptr ((pinned = r_trust_store_new_pinned_spki ()), !=, NULL);
  r_assert (!r_trust_store_set_min_rsa_bits (pinned, R_TRUST_MIN_RSA_BITS_DEFAULT));
  r_assert_cmpuint (r_trust_store_get_min_rsa_bits (pinned), ==, 0);
  r_trust_store_unref (pinned);

  r_assert (!r_trust_store_set_min_rsa_bits (NULL, R_TRUST_MIN_RSA_BITS_DEFAULT));
  r_assert_cmpuint (r_trust_store_get_min_rsa_bits (NULL), ==, 0);
}
RTEST_END;

#define R_TEST_TRUST_SEQUENCE R_ASN1_UNIVERSAL_ID (R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE)

/* P-256 keys, and what is in their SubjectPublicKeyInfo. All certificates that are made for a test
 * have the first one unless it matters, for them to differ in what they say alone. */
static const struct { const rchar * pem, * spki; } made_keys[] = {
  {
    "-----BEGIN PRIVATE KEY-----\n"
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgnLXrgDk3Mr+wQWyf\n"
    "pqvmnNpa/n4buvxFRevq3nBmFzyhRANCAAT55jHKTQWM94eaVRvy+wKOFDrsP9bI\n"
    "KThT98jTABYUgV9GVRvj9JOGk+gzRe+5WebtlS+2d+fYQPjsU7ZqKp6B\n"
    "-----END PRIVATE KEY-----\n",
    "301306072a8648ce3d020106082a8648ce3d03010703420004f9e631ca4d058cf7879a551bf2fb028e143aec3fd6"
    "c8293853f7c8d3001614815f46551be3f4938693e83345efb959e6ed952fb677e7d840f8ec53b66a2a9e81"
  },
  {
    "-----BEGIN PRIVATE KEY-----\n"
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQge+EzXhTfZb0BBNoH\n"
    "0RzU9QXTeE9MKPvkl2cgMvdfGk+hRANCAASJ1kXXTEPuDu7oZYx1QzoKqks1i59K\n"
    "3iZk3SH3F/BGY7ayh4NFY0wFnfqBxvw79pBwbYBYhUQzAhSu0j4Y+kvW\n"
    "-----END PRIVATE KEY-----\n",
    "301306072a8648ce3d020106082a8648ce3d0301070342000489d645d74c43ee0eeee8658c75433a0aaa4b358b9f"
    "4ade2664dd21f717f04663b6b2878345634c059dfa81c6fc3bf690706d80588544330214aed23e18fa4bd6"
  },
};

/* What there is to say about a certificate of a chain that is made for a test. */
typedef struct {
  const rchar * subject;
  const rchar * ext;            /* the content of one more Extension, in hex */
  const rchar * names;          /* subjectAltName, "dns:a.b;ip:c0000201" */
  const rchar * constraints;    /* nameConstraints, "+dns:a.b;-dns:c.a.b", + is for permitted */
  ruint key;                    /* in made_keys */
} RTestTrustCert;

static void
r_test_trust_add_algorithm (RAsn1BinEncoder * enc)
{
  r_asn1_bin_encoder_begin_constructed (enc, R_TEST_TRUST_SEQUENCE, 0);
  r_asn1_bin_encoder_add_oid_rawsz (enc, R_ECDSA_OID_SHA256);
  r_asn1_bin_encoder_end_constructed (enc);
}

/* An element with what is there in hex. */
static void
r_test_trust_add_hex (RAsn1BinEncoder * enc, ruint8 id, const rchar * hex)
{
  ruint8 * data = NULL;
  rsize size = 0;

  if (*hex != 0)
    r_assert_cmpptr ((data = r_str_hex_mem (hex, &size)), !=, NULL);
  r_assert_cmpint (r_asn1_bin_encoder_add_raw (enc, id, data != NULL ? (rconstpointer)data : "", size), ==,
      R_ASN1_ENCODER_OK);
  r_free (data);
}

/* A GeneralName that is written as its type, a ':' and the name. That is in hex for an "ip", and
 * for others if the type is in capitals. */
static void
r_test_trust_add_name (RAsn1BinEncoder * enc, const rchar * str, rsize size)
{
  static const struct { const rchar * type; RX509GeneralNameType tag; rboolean hex; } types[] = {
    { "other:", R_X509_GENERAL_NAME_OTHER, TRUE },
    { "mail:", R_X509_GENERAL_NAME_RFC822, FALSE },
    { "MAIL:", R_X509_GENERAL_NAME_RFC822, TRUE },
    { "dns:", R_X509_GENERAL_NAME_DNS, FALSE },
    { "DNS:", R_X509_GENERAL_NAME_DNS, TRUE },
    { "dir:", R_X509_GENERAL_NAME_DIRECTORY, FALSE },
    { "DIR:", R_X509_GENERAL_NAME_DIRECTORY, TRUE },
    { "uri:", R_X509_GENERAL_NAME_URI, FALSE },
    { "URI:", R_X509_GENERAL_NAME_URI, TRUE },
    { "ip:", R_X509_GENERAL_NAME_IP, TRUE },
    { "rid:", R_X509_GENERAL_NAME_REGISTERED_ID, TRUE },
  };
  rsize i;
  rchar * value = NULL;
  ruint8 id = R_ASN1_ID_CONTEXT;

  for (i = 0; i < R_N_ELEMENTS (types); i++) {
    if (r_strncmp (str, types[i].type, r_strlen (types[i].type)) == 0) {
      r_assert_cmpptr ((value = r_strndup (str + r_strlen (types[i].type), size - r_strlen (types[i].type))), !=, NULL);
      break;
    }
  }
  r_assert_cmpuint (i, <, R_N_ELEMENTS (types));
  id |= (ruint8)types[i].tag;
  if (types[i].tag == R_X509_GENERAL_NAME_OTHER || types[i].tag == R_X509_GENERAL_NAME_DIRECTORY)
    id |= R_ASN1_ID_CONSTRUCTED;

  if (types[i].hex) {
    r_test_trust_add_hex (enc, id, value);
  } else if (types[i].tag == R_X509_GENERAL_NAME_DIRECTORY) {
    r_asn1_bin_encoder_begin_constructed (enc, id, 0);
    r_assert_cmpint (r_asn1_bin_encoder_add_distinguished_name (enc, value), ==, R_ASN1_ENCODER_OK);
    r_asn1_bin_encoder_end_constructed (enc);
  } else {
    r_asn1_bin_encoder_add_raw (enc, id, value, r_strlen (value));
  }
  r_free (value);
}

/* The names at @str that have @sign in front of them, and each in a GeneralSubtree, if it isn't 0. */
static void
r_test_trust_add_names (RAsn1BinEncoder * enc, const rchar * str, rchar sign)
{
  const rchar * end;

  for (; str != NULL; str = *end != 0 ? end + 1 : NULL) {
    if ((end = r_strchr (str, ';')) == NULL)
      end = str + r_strlen (str);
    if (sign == 0) {
      r_test_trust_add_name (enc, str, (rsize)(end - str));
    } else if (*str == sign) {
      r_asn1_bin_encoder_begin_constructed (enc, R_TEST_TRUST_SEQUENCE, 0);
      r_test_trust_add_name (enc, str + 1, (rsize)(end - str) - 1);
      r_asn1_bin_encoder_end_constructed (enc);
    }
  }
}

static void
r_test_trust_begin_extension (RAsn1BinEncoder * enc, const rchar * oid)
{
  r_asn1_bin_encoder_begin_constructed (enc, R_TEST_TRUST_SEQUENCE, 0);
  r_asn1_bin_encoder_add_oid_rawsz (enc, oid);
  r_asn1_bin_encoder_add_boolean (enc, TRUE);
  r_asn1_bin_encoder_begin_octet_string (enc, 0);
  r_asn1_bin_encoder_begin_constructed (enc, R_TEST_TRUST_SEQUENCE, 0);
}

static void
r_test_trust_end_extension (RAsn1BinEncoder * enc)
{
  r_asn1_bin_encoder_end_constructed (enc);
  r_asn1_bin_encoder_end_octet_string (enc);
  r_asn1_bin_encoder_end_constructed (enc);
}

/* What is in the TBSCertificate. */
static ruint8 *
r_test_trust_dup_tbs (const RTestTrustCert * spec, const RTestTrustCert * issuer, rboolean ca, rsize * size)
{
  RAsn1BinEncoder * enc;
  const rchar * ext, * end;
  ruint8 * ret;

  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
  /* v3 */
  r_test_trust_add_hex (enc, R_ASN1_ID_CONTEXT | R_ASN1_ID_CONSTRUCTED | 0, "020102");
  r_asn1_bin_encoder_add_integer_i32 (enc, 1);
  r_test_trust_add_algorithm (enc);
  r_assert_cmpint (r_asn1_bin_encoder_add_distinguished_name (enc, issuer->subject), ==, R_ASN1_ENCODER_OK);
  r_asn1_bin_encoder_begin_constructed (enc, R_TEST_TRUST_SEQUENCE, 0);
  r_asn1_bin_encoder_add_utc_time (enc, r_time_create_unix_time (2015, 1, 1, 0, 0, 0));
  r_asn1_bin_encoder_add_utc_time (enc, r_time_create_unix_time (2045, 1, 1, 0, 0, 0));
  r_asn1_bin_encoder_end_constructed (enc);
  r_assert_cmpint (r_asn1_bin_encoder_add_distinguished_name (enc, spec->subject), ==, R_ASN1_ENCODER_OK);
  r_test_trust_add_hex (enc, R_TEST_TRUST_SEQUENCE, made_keys[spec->key].spki);

  r_asn1_bin_encoder_begin_constructed (enc, R_ASN1_ID_CONTEXT | R_ASN1_ID_CONSTRUCTED | 3, 0);
  r_asn1_bin_encoder_begin_constructed (enc, R_TEST_TRUST_SEQUENCE, 0);
  /* basicConstraints, critical, cA TRUE */
  if (ca && (spec->ext == NULL || !r_str_has_prefix (spec->ext, "0603551d13")))
    r_test_trust_add_hex (enc, R_TEST_TRUST_SEQUENCE, "0603551d13" "0101ff" "040530030101ff");
  for (ext = spec->ext; ext != NULL; ext = *end != 0 ? end + 1 : NULL) {
    rchar * hex;

    if ((end = r_strchr (ext, ';')) == NULL)
      end = ext + r_strlen (ext);
    r_assert_cmpptr ((hex = r_strndup (ext, (rsize)(end - ext))), !=, NULL);
    r_test_trust_add_hex (enc, R_TEST_TRUST_SEQUENCE, hex);
    r_free (hex);
  }
  if (spec->names != NULL) {
    r_test_trust_begin_extension (enc, R_ID_CE_OID_SUBJECT_ALT_NAME);
    r_test_trust_add_names (enc, spec->names, 0);
    r_test_trust_end_extension (enc);
  }
  if (spec->constraints != NULL) {
    static const rchar * const signs[] = { ";+", ";-" };
    ruint8 i;

    r_test_trust_begin_extension (enc, R_ID_CE_OID_NAME_CONSTRAINTS);
    for (i = 0; i < R_N_ELEMENTS (signs); i++) {
      if (spec->constraints[0] != signs[i][1] && r_strstr (spec->constraints, signs[i]) == NULL)
        continue;
      r_asn1_bin_encoder_begin_constructed (enc, R_ASN1_ID_CONTEXT | R_ASN1_ID_CONSTRUCTED | i, 0);
      r_test_trust_add_names (enc, spec->constraints, signs[i][1]);
      r_asn1_bin_encoder_end_constructed (enc);
    }
    r_test_trust_end_extension (enc);
  }
  r_asn1_bin_encoder_end_constructed (enc);
  r_asn1_bin_encoder_end_constructed (enc);

  r_assert_cmpptr ((ret = r_asn1_bin_encoder_get_data (enc, size)), !=, NULL);
  r_asn1_bin_encoder_unref (enc);
  return ret;
}

static RCryptoCert *
r_test_trust_cert_new (const RTestTrustCert * spec, const RTestTrustCert * issuer, rboolean ca)
{
  RAsn1BinEncoder * enc;
  RCryptoCert * cert;
  RCryptoKey * priv;
  RPrng * prng;
  RMsgDigest * md;
  ruint8 hash[32], sig[128], * tbs, * der;
  rsize size, tbssize, sigsize = sizeof (sig);

  r_assert_cmpptr ((tbs = r_test_trust_dup_tbs (spec, issuer, ca, &tbssize)), !=, NULL);

  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
  r_asn1_bin_encoder_add_raw (enc, R_TEST_TRUST_SEQUENCE, tbs, tbssize);
  r_assert_cmpptr ((der = r_asn1_bin_encoder_get_data (enc, &size)), !=, NULL);
  r_asn1_bin_encoder_unref (enc);
  r_assert_cmpptr ((md = r_msg_digest_new_sha256 ()), !=, NULL);
  r_assert (r_msg_digest_update (md, der, size));
  r_assert (r_msg_digest_get_data (md, hash, sizeof (hash), NULL));
  r_msg_digest_free (md);
  r_free (der);

  r_assert_cmpptr ((priv = r_pem_parse_key_from_data (made_keys[issuer->key].pem, -1, NULL, 0)), !=, NULL);
  r_assert_cmpptr ((prng = r_rand_prng_new ()), !=, NULL);
  r_assert_cmpint (r_crypto_key_sign (priv, prng, R_MSG_DIGEST_TYPE_SHA256,
        hash, sizeof (hash), sig, &sigsize), ==, R_CRYPTO_OK);
  r_prng_unref (prng);
  r_crypto_key_unref (priv);

  r_assert_cmpptr ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)), !=, NULL);
  r_asn1_bin_encoder_begin_constructed (enc, R_TEST_TRUST_SEQUENCE, 0);
  r_asn1_bin_encoder_add_raw (enc, R_TEST_TRUST_SEQUENCE, tbs, tbssize);
  r_test_trust_add_algorithm (enc);
  r_asn1_bin_encoder_add_bit_string_raw (enc, sig, sigsize);
  r_asn1_bin_encoder_end_constructed (enc);
  r_assert_cmpptr ((der = r_asn1_bin_encoder_get_data (enc, &size)), !=, NULL);
  r_asn1_bin_encoder_unref (enc);
  r_free (tbs);

  r_assert_cmpptr ((cert = r_crypto_x509_cert_new_take (der, size)), !=, NULL);
  return cert;
}

/* Verify the certificates at @spec, each of which is issued by the next one. The last one is
 * issued by itself, and is the anchor. */
static RTrustResult
r_test_trust_verify_made_for (const RTestTrustCert * spec, ruint count, RX509ExtKeyUsage eku)
{
  RCryptoCert * chain[4];
  RTrustStore * store = r_test_store_with (NULL);
  RTrustResult ret;
  ruint i;

  r_assert_cmpuint (count, <=, R_N_ELEMENTS (chain));
  for (i = 0; i < count; i++)
    chain[i] = r_test_trust_cert_new (&spec[i], &spec[MIN (i + 1, count - 1)], i > 0);

  r_assert (r_trust_store_add_cert (store, chain[count - 1]));
  ret = r_trust_store_verify (store, chain, MAX (count - 1, 1), RTEST_NOW, eku);

  for (i = 0; i < count; i++)
    r_crypto_cert_unref (chain[i]);
  r_trust_store_unref (store);
  return ret;
}

static RTrustResult
r_test_trust_verify_made (const RTestTrustCert * spec, ruint count)
{
  return r_test_trust_verify_made_for (spec, count, R_X509_EXT_KEY_USAGE_NONE);
}

/* One more extension in a certificate, and what is said to it whichever certificate it is in. */
static const struct { const rchar * ext; RTrustResult res; } r_test_trust_extensions[] = {
  { NULL, R_TRUST_OK },
  /* one that is unknown, and that critical */
  { "06022a03" "04020500", R_TRUST_OK },
  { "06022a03" "0101ff" "04020500", R_TRUST_UNPROCESSED },
  /* cRLDistributionPoints {}, critical */
  { "0603551d1f" "0101ff" "04023000", R_TRUST_UNPROCESSED },
  /* extKeyUsage { 1.2.3 }, critical */
  { "0603551d25" "0101ff" "0406300406022a03", R_TRUST_OK },
  /* certificatePolicies { 1.2.3 }, critical */
  { "0603551d20" "0101ff" "04083006300406022a03", R_TRUST_OK },
  /* policyMappings { 1.2.3, 1.2.4 }, critical */
  { "0603551d21" "0101ff" "040c300a300806022a0306022a04", R_TRUST_OK },
  /* inhibitAnyPolicy 0, critical */
  { "0603551d36" "0101ff" "0403020100", R_TRUST_OK },
  /* certificatePolicies: a CPS pointer, a user notice, and another qualifier, critical */
  { "0603551d20" "0101ff" "04193017301506022a03300f300d06082b06010505070201160161", R_TRUST_OK },
  { "0603551d20" "0101ff" "04183016301406022a03300e300c06082b060105050702023000", R_TRUST_OK },
  { "0603551d20" "0101ff" "0421301f301d06022a033017300d06082b06010505070201160161300606022a030500", R_TRUST_UNPROCESSED },
  { "0603551d20" "0101ff" "0421301f301d06022a033017300606022a030500300d06082b06010505070201160161", R_TRUST_UNPROCESSED },
  /* certificatePolicies: the same, not critical */
  { "0603551d20" "04123010300e06022a033008300606022a030500", R_TRUST_OK },
  /* certificatePolicies: qualifiers that aren't, critical */
  { "0603551d20" "0101ff" "040a3008300606022a033000", R_TRUST_UNPROCESSED },
  { "0603551d20" "0101ff" "040a3008300606022a030500", R_TRUST_UNPROCESSED },
  { "0603551d20" "0101ff" "040c300a300806022a0330020500", R_TRUST_UNPROCESSED },
  { "0603551d20" "0101ff" "041b3019301706022a033011300d06082b060105050702011601610500", R_TRUST_UNPROCESSED },
  /* policyMappings from and to anyPolicy */
  { "0603551d21" "040e300c300a0604551d200006022a03", R_TRUST_UNPROCESSED },
  { "0603551d21" "040e300c300a06022a030604551d2000", R_TRUST_UNPROCESSED },
  /* inhibitAnyPolicy 2^32 */
  { "0603551d36" "0101ff" "040702050100000000", R_TRUST_OK },
  /* policyConstraints: inhibitPolicyMapping 0, critical */
  { "0603551d24" "0101ff" "04053003810100", R_TRUST_OK },
  /* policyConstraints: requireExplicitPolicy 0, critical and not */
  { "0603551d24" "0101ff" "04053003800100", R_TRUST_UNPROCESSED },
  { "0603551d24" "04053003800100", R_TRUST_OK },
};

RTEST_LOOP (rtruststore, critical_extensions, RTEST_FAST, 0, R_N_ELEMENTS (r_test_trust_extensions))
{
  const RTrustResult res = r_test_trust_extensions[__i].res;
  RTestTrustCert spec[] = { { "CN=leaf", NULL, NULL, NULL, 0 }, { "CN=ca", NULL, NULL, NULL, 0 },
    { "CN=root", NULL, NULL, NULL, 0 } };
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (spec); i++) {
    spec[i].ext = r_test_trust_extensions[__i].ext;
    r_assert_cmpint (r_test_trust_verify_made (spec, R_N_ELEMENTS (spec)), ==, res);
    /* As the leaf and the anchor at once */
    r_assert_cmpint (r_test_trust_verify_made (&spec[i], 1), ==, res);
    spec[i].ext = NULL;
  }
}
RTEST_END;

/* nameConstraints of a CA, the subject and the subjectAltName of a certificate that it issues, and
 * whether it may. */
static const struct { const rchar * constraints, * subject, * names; rboolean ok; } r_test_trust_names[] = {
  /* DNS names: the domain, and what is below */
  { "+dns:a.b", "", "dns:a.b", TRUE },
  { "+dns:a.b", "", "dns:x.y.a.b;dns:A.B", TRUE },
  { "+dns:A.b", "", "dns:x.a.B", TRUE },
  { "+dns:a.b", "", "dns:xa.b", FALSE },
  { "+dns:a.b", "", "dns:b", FALSE },
  { "+dns:a.b", "", "dns:x.a.b;dns:c", FALSE },
  { "+dns:a.b;+dns:c", "", "dns:x.a.b;dns:c", TRUE },
  { "-dns:a.b", "", "dns:a.b", FALSE },
  { "-dns:a.b", "", "dns:x.y.A.b", FALSE },
  { "-dns:a.b", "", "dns:xa.b;dns:b", TRUE },
  { "+dns:a.b;-dns:c.a.b", "", "dns:a.b;dns:d.a.b", TRUE },
  { "+dns:a.b;-dns:c.a.b", "", "dns:x.c.a.b", FALSE },
  { "-dns:a.b;+dns:x.a.b", "", "dns:x.a.b", FALSE },
  /* only below */
  { "+dns:.a.b", "", "dns:x.a.b", TRUE },
  { "+dns:.a.b", "", "dns:a.b", FALSE },
  { "-dns:.a.b", "", "dns:a.b", TRUE },
  { "-dns:.a.b", "", "dns:x.a.b", FALSE },
  /* all of them */
  { "+dns:", "", "dns:a.b", TRUE },
  { "-dns:", "", "dns:a.b", FALSE },
  /* wildcards, which are for one more label */
  { "+dns:a.b", "", "dns:*.a.b;dns:*.x.a.b", TRUE },
  { "+dns:.a.b", "", "dns:*.a.b", TRUE },
  { "+dns:a.b", "", "dns:*.b", FALSE },
  { "+dns:a.b", "", "dns:*a.b", FALSE },
  { "+dns:a.b", "", "dns:*", FALSE },
  { "-dns:a.b", "", "dns:*.a.b", FALSE },
  { "-dns:a.b", "", "dns:*.b", FALSE },
  { "-dns:x.a.b", "", "dns:*.b", TRUE },
  { "-dns:.a.b", "", "dns:*.b", TRUE },
  { "-dns:.a.b", "", "dns:*.a.b", FALSE },
  { "-dns:a.b", "", "dns:*.c", TRUE },
  { "-dns:a.b", "", "dns:*", FALSE },
  /* a name that isn't one, or a constraint: "a.b\0", "a.b.", "a..b", "" */
  { "+dns:a.b", "", "DNS:612e6200", FALSE },
  { "-dns:a.b", "", "DNS:612e6200", FALSE },
  { "+dns:a.b", "", "dns:a.b.", FALSE },
  { "-dns:a.b", "", "dns:a.b.", FALSE },
  { "-dns:b", "", "dns:a..c", FALSE },
  { "+dns:a.b", "", "dns:", FALSE },
  { "-dns:a.b", "", "dns:", FALSE },
  { "+DNS:612e6200", "", "dns:a.b", FALSE },
  { "-DNS:612e6200", "", "dns:c", FALSE },
  { "-dns:*.b", "", "dns:c", FALSE },
  { "-dns:b", "", "dns:x-1._y.c", TRUE },
  { "+dns:b", "", "dns:.b", FALSE },
  /* names of another type don't count */
  { "+dns:a.b", "CN=c", "mail:x@c;ip:01020304;uri:https://c.d/;dir:CN=c;other:0500;rid:2a03", TRUE },
  { "+dns:a.b", "CN=c", NULL, TRUE },
  /* mail addresses: a host */
  { "+mail:a.b", "", "mail:x@a.b", TRUE },
  { "+mail:a.b", "", "mail:x@A.B", TRUE },
  { "+mail:a.b", "", "mail:x@c.a.b", FALSE },
  { "-mail:a.b", "", "mail:x@a.b", FALSE },
  { "-mail:a.b", "", "mail:x@c.a.b", TRUE },
  /* what is below a domain */
  { "+mail:.a.b", "", "mail:x@c.a.b", TRUE },
  { "+mail:.a.b", "", "mail:x@a.b", FALSE },
  { "-mail:.a.b", "", "mail:x@c.a.b", FALSE },
  { "-mail:.a.b", "", "mail:x@a.b", TRUE },
  /* a mailbox */
  { "+mail:x@a.b", "", "mail:x@A.b", TRUE },
  { "+mail:x@a.b", "", "mail:X@a.b", FALSE },
  { "+mail:x@a.b", "", "mail:y@a.b", FALSE },
  { "+mail:x@a.b", "", "mail:x@c.a.b", FALSE },
  { "-mail:x@a.b", "", "mail:x@a.B", FALSE },
  { "-mail:x@a.b", "", "mail:X@a.b", FALSE },
  { "-mail:x@a.b", "", "mail:y@a.b", TRUE },
  { "-mail:x@a.b", "", "mail:x@c", TRUE },
  { "-mail:x@a.b", "", "mail:\"x\"@a.b", FALSE },
  /* all of them, and no address: "x", "@a.b", "x\0@a.b", "x@a.b\0" */
  { "+mail:", "", "mail:x@a.b", TRUE },
  { "-mail:", "", "mail:x@a.b", FALSE },
  { "+mail:a.b", "", "mail:x", FALSE },
  { "-mail:a.b", "", "mail:x", FALSE },
  { "-mail:a.b", "", "mail:@a.b", FALSE },
  { "+mail:x@a.b", "", "MAIL:780040612e62", FALSE },
  { "-mail:c", "", "MAIL:7840612e6200", FALSE },
  { "+mail:a.b", "", "mail:@a.b", FALSE },
  { "+mail:", "", "mail:x", TRUE },
  { "-mail:x@a.b", "", "mail:x@c.", FALSE },
  /* a constraint that isn't one */
  { "-mail:@a.b", "", "mail:x@a.b", FALSE },
  { "-mail:@a.b", "", "mail:x@c", FALSE },
  { "+mail:@a.b", "", "mail:x@a.b", FALSE },
  { "-mail:x@a..b", "", "mail:y@c", FALSE },
  /* an address that others may take for one of a.b, or for x@a.b: the first has a NUL */
  { "+mail:c", "", "MAIL:7840612e62004063", FALSE },
  { "-mail:a.b", "", "MAIL:7840612e62004063", FALSE },
  { "+mail:c", "", "mail:x@a.b@c", FALSE },
  { "+mail:c", "", "mail:x@a.b, y@c", FALSE },
  { "+mail:c", "", "mail:<x@a.b> y@c", FALSE },
  { "-mail:x@a.b", "", "mail: x@a.b", FALSE },
  { "-mail:x@a.b", "", "mail:x(y)@a.b", FALSE },
  { "-mail:x@a.b", "", "mail:y\303\251@a.b", FALSE },
  /* what there can be before the '@' */
  { "+mail:a.b", "", "mail:x.y+z@a.b;mail:!#$%&'*+-/=?^_`{|}~@a.b", TRUE },
  { "+mail:a.b", "", "mail:\"x y\\\"@c\"@a.b", TRUE },
  { "+mail:a.b", "", "mail:\"x\"y\"@a.b", FALSE },
  { "+mail:a.b", "", "mail:\"@a.b", FALSE },
  { "+mail:a.b", "", "mail:\"x\\\"@a.b", FALSE },
  { "-mail:\"x\"@a.b", "", "mail:x@a.b", FALSE },
  /* a mail address in the subject, when there is no subjectAltName */
  { "+mail:a.b", "CN=x,emailAddress=x@a.b", NULL, TRUE },
  { "+mail:a.b", "CN=x,emailAddress=x@c", NULL, FALSE },
  { "+mail:a.b", "emailAddress=x@c+CN=x,O=y", NULL, FALSE },
  { "-mail:a.b", "emailAddress=x@a.b", NULL, FALSE },
  { "+mail:a.b", "emailAddress=x@c", "dns:c", TRUE },
  /* URIs: a host, or what is below a domain */
  { "+uri:a.b", "", "uri:https://a.b", TRUE },
  { "+uri:a.b", "", "uri:https://u:p@A.b:443/c?d#e", TRUE },
  { "+uri:a.b", "", "uri:https://x.a.b/", FALSE },
  { "+uri:.a.b", "", "uri:sip://x.a.b?c", TRUE },
  { "+uri:.a.b", "", "uri:https://a.b/", FALSE },
  { "-uri:a.b", "", "uri:https://a.b#c", FALSE },
  { "-uri:a.b", "", "uri:https://c.d/@a.b", TRUE },
  { "-uri:a.b", "", "uri:https://c.d@a.b/", FALSE },
  { "-uri:.a.b", "", "uri:https://x.a.b", FALSE },
  { "-uri:.a.b", "", "uri:https://a.b", TRUE },
  /* one without a full domain name as its host */
  { "+uri:a.b", "", "uri:mailto:x@a.b", FALSE },
  { "-uri:a.b", "", "uri:urn:c", FALSE },
  { "-uri:a.b", "", "uri:https://c/", FALSE },
  { "-uri:a.b", "", "uri:https:///c", FALSE },
  { "-uri:a.b", "", "uri:https://1.2.3.4/", FALSE },
  { "-uri:a.b", "", "uri:https://[2001:db8::1]/", FALSE },
  { "-uri:a.b", "", "uri:https://%61.b/", FALSE },
  { "+uri:", "", "uri:https://a.b/", TRUE },
  { "+uri:", "", "uri:https://1.2.3.4/", FALSE },
  { "-uri:a.b", "", "uri:https:", FALSE },
  { "-uri:a.b", "", "uri:x:/cc.d/", FALSE },
  { "+uri:", "", "uri:https://%61.b/", FALSE },
  { "-uri:a.b", "", "uri:https://c./", FALSE },
  /* others may find a.b in there, the first two times because of a NUL */
  { "+uri:c.d", "", "URI:68747470733a2f2f612e620040632e642f", FALSE },
  { "-uri:a.b", "", "URI:68747470733a2f2f612e620040632e642f", FALSE },
  { "+uri:c.d", "", "uri:https://a.b\\@c.d/", FALSE },
  { "-uri:a.b", "", "uri:https://a.b\\@c.d/", FALSE },
  { "+uri:c.d", "", "uri:https://a.b@x@c.d/", FALSE },
  { "+uri:c.d", "", "uri:https://a.b x@c.d/", FALSE },
  { "+uri:c.d", "", "uri:https://c.d:a.b/", FALSE },
  { "+uri:c.d", "", "uri:https://c.d:80:a/", FALSE },
  { "+uri:c.d", "", "uri:%://c.d/", FALSE },
  { "+uri:c.d", "", "uri:1x://c.d/", FALSE },
  { "+uri:c.d", "", "uri:://c.d/", FALSE },
  { "+uri:c.d", "", "uri:a+b-1.c://c.d:/\\", TRUE },
  /* IP addresses */
  { "+ip:0a000000ff000000", "", "ip:0a010203", TRUE },
  { "+ip:0a000000ff000000", "", "ip:0b010203", FALSE },
  { "-ip:0a000000ff000000", "", "ip:0a010203", FALSE },
  { "-ip:0a000000ff000000", "", "ip:0b010203", TRUE },
  { "+ip:0000000000000000", "", "ip:01020304", TRUE },
  { "+ip:c0a80100ffffff80", "", "ip:c0a8017f", TRUE },
  { "+ip:c0a80100ffffff80", "", "ip:c0a80180", FALSE },
  { "+ip:0a000000ff000000", "", "ip:20010db8000000000000000000000001", FALSE },
  { "-ip:0a000000ff000000", "", "ip:20010db8000000000000000000000001", TRUE },
  { "+ip:20010db8000000000000000000000000ffffffff000000000000000000000000", "", "ip:20010db8000000000000000000000001", TRUE },
  { "-ip:20010db8000000000000000000000000ffffffff000000000000000000000000", "", "ip:20010db8000000000000000000000001", FALSE },
  { "-ip:20010db8000000000000000000000000ffffffff000000000000000000000000", "", "ip:01020304", TRUE },
  { "+ip:0a000000", "", "ip:0a000000", FALSE },
  { "-ip:0a000000", "", "ip:0b000000", FALSE },
  { "-ip:0a000000ff000000", "", "ip:0b0000", FALSE },
  /* an IPv4 address in one of IPv6 */
  { "-ip:0a000000ff000000", "", "ip:00000000000000000000ffff0a010203", FALSE },
  { "-ip:0a000000ff000000", "", "ip:00000000000000000000ffff0b010203", TRUE },
  { "+ip:0a000000ff000000", "", "ip:00000000000000000000ffff0a010203", FALSE },
  { "+ip:0a000000ff000000", "", "ip:", FALSE },
  /* distinguished names: the subject, and others */
  { "+dir:O=a,C=b", "CN=x,O=a,C=b", NULL, TRUE },
  { "+dir:O=a,C=b", "O=a,C=b", NULL, TRUE },
  { "+dir:O=a,C=b", "CN=x,O=ab,C=b", NULL, FALSE },
  { "+dir:O=a,C=b", "C=b", NULL, FALSE },
  { "+dir:O=a,C=b", "O=a", NULL, FALSE },
  { "+dir:O=a,C=b", "CN=x,C=b,O=a", NULL, FALSE },
  { "+dir:O=a", "", "dir:CN=x,O=a", TRUE },
  { "+dir:O=a", "", "dir:CN=x,O=b", FALSE },
  { "+dir:O=a", "CN=x,O=a", "dir:O=b", FALSE },
  { "+dir:O=a", "", "dns:a.b", TRUE },
  { "-dir:O=a", "CN=x,O=a", NULL, FALSE },
  { "-dir:O=a", "CN=x,O=b", NULL, TRUE },
  { "-dir:O=a", "CN=x,OU=a", NULL, TRUE },
  { "-dir:O=a,C=b", "C=b", NULL, TRUE },
  { "+dir:", "CN=x", NULL, TRUE },
  { "-dir:", "CN=x", NULL, FALSE },
  { "-dir:", "", "dns:a.b", TRUE },
  /* neither case, spaces nor the type of string matter */
  { "+dir:O=Ab  c", "CN=x,O=\\ aB c\\ ", NULL, TRUE },
  { "-dir:O=Ab  c", "O=\\ aB c\\ ", NULL, FALSE },
  { "+dir:O=#1303416263", "O=aBC", NULL, TRUE },
  { "-dir:O=#1303416263", "O=aBC", NULL, FALSE },
  { "+dir:O=ab", "O=a b", NULL, FALSE },
  { "+dir:O=ab", "O=#16024142", NULL, TRUE },
  { "-dir:O=ab", "O=#16024142", NULL, FALSE },
  { "-dir:O=a b", "O=#0c03610962", NULL, FALSE },
  { "-dir:O=#0c03610962", "O=a b", NULL, FALSE },
  /* not known to be the same: outside of ASCII, a BMPString, several attributes */
  { "+dir:O=\303\251", "O=\303\251", NULL, TRUE },
  { "+dir:O=\303\251", "O=\303\211", NULL, FALSE },
  { "-dir:O=\303\251", "O=\303\211", NULL, FALSE },
  { "-dir:O=e", "O=\303\251", NULL, FALSE },
  { "-dir:O=\303\251", "O=e", NULL, FALSE },
  { "+dir:O=a", "O=#1e020061", NULL, FALSE },
  { "-dir:O=a", "O=#1e020061", NULL, FALSE },
  { "+dir:O=#1e020061", "O=#1e020061", NULL, TRUE },
  { "+dir:O=a+C=b", "CN=x,C=b+O=a", NULL, TRUE },
  { "+dir:O=a+C=b", "C=b+O=A", NULL, FALSE },
  { "-dir:O=a+C=b", "C=b+O=A", NULL, FALSE },
  /* not a name */
  { "+DIR:0500", "CN=x", NULL, FALSE },
  { "-DIR:0500", "CN=x", NULL, FALSE },
  { "-dir:O=a", "", "DIR:0500", FALSE },
  { "+dir:O=a", "", "DIR:3003310130", FALSE },
  { "-dir:O=a,C=b", "", "DIR:300e310a300806035504060c0162317f", FALSE },
  /* a type that is an INTEGER, a SEQUENCE instead of the SET, and an OID with padding */
  { "-dir:O=a", "", "DIR:300c310a3008020355040a0c0161", FALSE },
  { "+dir:O=a", "", "DIR:300c300a300806035504" "0a0c0161", FALSE },
  { "-dir:O=a", "", "DIR:300d310b3009060455" "04800a0c0161", FALSE },
  /* types without rules for what is in a subtree */
  { "+other:06022a03", "", "other:06022a03", FALSE },
  { "-other:06022a03", "", "other:06022a04", FALSE },
  { "-rid:2a03", "", "rid:2a04", FALSE },
  { "-other:06022a03", "CN=x", "dns:a.b", TRUE },
  /* one of each */
  { "+dns:a.b;+mail:a.b;+dir:O=a;-ip:0000000000000000", "CN=x,O=a", "dns:c.a.b;mail:x@a.b", TRUE },
  { "+dns:a.b;+mail:a.b;+dir:O=a;-ip:0000000000000000", "CN=x,O=a", "dns:c.a.b;ip:01020304", FALSE },
};

RTEST_LOOP (rtruststore, name_constraints, RTEST_FAST, 0, R_N_ELEMENTS (r_test_trust_names))
{
  const RTrustResult res = r_test_trust_names[__i].ok ? R_TRUST_OK : R_TRUST_NAME_CONSTRAINT;
  const RTestTrustCert spec[] = {
    { r_test_trust_names[__i].subject, NULL, r_test_trust_names[__i].names, NULL, 0 },
    { "CN=ca", NULL, NULL, r_test_trust_names[__i].constraints, 0 },
  };

  r_assert_cmpint (r_test_trust_verify_made (spec, R_N_ELEMENTS (spec)), ==, res);
}
RTEST_END;

/* Paths from a leaf to an anchor, each issued by the next one, and what is said to them. */
static const struct { RTestTrustCert spec[4]; ruint count; RTrustResult res; } r_test_trust_paths[] = {
  /* The names in all that are below count. */
  { { { "CN=x", NULL, "dns:a.b", NULL, 0 }, { "CN=ca", NULL, NULL, NULL, 0 }, { "CN=root", NULL, NULL, "+dns:a.b", 0 } }, 3, R_TRUST_OK },
  { { { "CN=x", NULL, "dns:c", NULL, 0 }, { "CN=ca", NULL, NULL, NULL, 0 }, { "CN=root", NULL, NULL, "+dns:a.b", 0 } }, 3, R_TRUST_NAME_CONSTRAINT },
  { { { "CN=x", NULL, "dns:c", NULL, 0 }, { "CN=ca", NULL, NULL, "+dns:a.b", 0 }, { "CN=root", NULL, NULL, NULL, 0 } }, 3, R_TRUST_NAME_CONSTRAINT },
  { { { "CN=x", NULL, "dns:a.b", NULL, 0 }, { "CN=ca", NULL, "dns:c", NULL, 0 }, { "CN=root", NULL, NULL, "+dns:a.b", 0 } }, 3, R_TRUST_NAME_CONSTRAINT },
  { { { "CN=x", NULL, "dns:a.b", NULL, 0 }, { "CN=ca", NULL, "dns:c", "+dns:a.b", 0 }, { "CN=root", NULL, NULL, NULL, 0 } }, 3, R_TRUST_OK },
  { { { "CN=x", NULL, "dns:c.a.b", NULL, 0 }, { "CN=ca2", NULL, NULL, "+dns:c.a.b", 0 }, { "CN=ca", NULL, NULL, "+dns:a.b", 0 }, { "CN=root", NULL, NULL, NULL, 0 } }, 4, R_TRUST_OK },
  { { { "CN=x", NULL, "dns:c", NULL, 0 }, { "CN=ca2", NULL, NULL, "+dns:c", 0 }, { "CN=ca", NULL, NULL, "+dns:a.b", 0 }, { "CN=root", NULL, NULL, NULL, 0 } }, 4, R_TRUST_NAME_CONSTRAINT },
  { { { "CN=x", NULL, "dns:a.b", NULL, 0 }, { "CN=ca2", NULL, "dns:c", NULL, 0 }, { "CN=ca", NULL, NULL, "+dns:a.b", 0 }, { "CN=root", NULL, NULL, NULL, 0 } }, 4, R_TRUST_NAME_CONSTRAINT },
  { { { "CN=x", NULL, "dns:a.b", NULL, 0 }, { "CN=ca2", NULL, "dns:c", NULL, 0 }, { "CN=ca", NULL, NULL, NULL, 0 }, { "CN=root", NULL, NULL, "+dns:a.b", 0 } }, 4, R_TRUST_NAME_CONSTRAINT },
  /* But not those in a certificate that a CA gives itself, unless it's the last one. */
  { { { "CN=x", NULL, "dns:a.b", NULL, 0 }, { "CN=root", NULL, "dns:c", NULL, 1 }, { "CN=root", NULL, NULL, "+dns:a.b", 0 } }, 3, R_TRUST_OK },
  { { { "CN=x", NULL, "dns:c", NULL, 0 }, { "CN=root", NULL, NULL, NULL, 1 }, { "CN=root", NULL, NULL, "+dns:a.b", 0 } }, 3, R_TRUST_NAME_CONSTRAINT },
  { { { "CN=root", NULL, "dns:c", NULL, 0 }, { "CN=root", NULL, NULL, "+dns:a.b", 0 } }, 2, R_TRUST_NAME_CONSTRAINT },
  /* It is all of the path. */
  { { { "CN=x", NULL, "dns:c", "+dns:a.b", 0 } }, 1, R_TRUST_OK },
  /* GeneralSubtree with a minimum of 0, a minimum of 1, a maximum, and both */
  { { { "CN=x", NULL, "dns:a.b", NULL, 0 }, { "CN=ca", "0603551d1e0101ff040e300ca00a30088203612e62800100", NULL, NULL, 0 } }, 2, R_TRUST_OK },
  { { { "CN=x", NULL, "dns:a.b", NULL, 0 }, { "CN=ca", "0603551d1e0101ff040e300ca00a30088203612e62800101", NULL, NULL, 0 } }, 2, R_TRUST_UNPROCESSED },
  { { { "CN=x", NULL, "dns:a.b", NULL, 0 }, { "CN=ca", "0603551d1e0101ff040e300ca00a30088203612e62810100", NULL, NULL, 0 } }, 2, R_TRUST_UNPROCESSED },
  { { { "CN=x", NULL, "dns:a.b", NULL, 0 }, { "CN=ca", "0603551d1e0101ff0411300fa00d300b8203612e62800100810105", NULL, NULL, 0 } }, 2, R_TRUST_UNPROCESSED },
  { { { "CN=x", NULL, "dns:a.b", NULL, 0 }, { "CN=ca", "0603551d1e0101ff040f300da00b30098203612e6280020005", NULL, NULL, 0 } }, 2, R_TRUST_UNPROCESSED },
  /* permittedSubtrees {}, and something else than subtrees */
  { { { "CN=x", NULL, "dns:a.b", NULL, 0 }, { "CN=ca", "0603551d1e0101ff04043002a000", NULL, NULL, 0 } }, 2, R_TRUST_UNPROCESSED },
  { { { "CN=x", NULL, "dns:a.b", NULL, 0 }, { "CN=ca", "0603551d1e0101ff040b3009300730058203612e62", NULL, NULL, 0 } }, 2, R_TRUST_UNPROCESSED },
};

RTEST_LOOP (rtruststore, name_constraints_path, RTEST_FAST, 0, R_N_ELEMENTS (r_test_trust_paths))
{
  r_assert_cmpint (r_test_trust_verify_made (r_test_trust_paths[__i].spec, r_test_trust_paths[__i].count), ==,
      r_test_trust_paths[__i].res);
}
RTEST_END;

/* extendedKeyUsage and keyUsage */
#define R_TEST_TRUST_EKU(n)         "0603551d25" "040c300a06082b060105050703" n
#define R_TEST_TRUST_EKU_ANY        "0603551d25" "0408300606" "04551d2500"
#define R_TEST_TRUST_EKU_OTHER      "0603551d25" "0406300406" "022a03"
#define R_TEST_TRUST_KU(bits)       "0603551d0f" "0101ff" "0404030200" bits

/* extensions of a leaf, of an intermediate and of an anchor, and whether they may do together what
 * is asked for */
static const struct { const rchar * ext[3]; ruint eku; RTrustResult res; } r_test_trust_purposes[] = {
  { { R_TEST_TRUST_EKU ("01"), NULL, NULL }, R_X509_EXT_KEY_USAGE_SERVER_AUTH, R_TRUST_OK },
  { { R_TEST_TRUST_EKU ("01"), NULL, NULL }, R_X509_EXT_KEY_USAGE_CLIENT_AUTH, R_TRUST_BAD_USAGE },
  { { NULL, NULL, NULL }, R_X509_EXT_KEY_USAGE_SERVER_AUTH, R_TRUST_BAD_USAGE },
  /* An intermediate and an anchor without the purpose, also if theirs is unknown */
  { { R_TEST_TRUST_EKU ("01"), R_TEST_TRUST_EKU ("01"), R_TEST_TRUST_EKU ("01") }, R_X509_EXT_KEY_USAGE_SERVER_AUTH, R_TRUST_OK },
  { { R_TEST_TRUST_EKU ("01"), R_TEST_TRUST_EKU ("02"), NULL }, R_X509_EXT_KEY_USAGE_SERVER_AUTH, R_TRUST_BAD_USAGE },
  { { R_TEST_TRUST_EKU ("01"), NULL, R_TEST_TRUST_EKU ("02") }, R_X509_EXT_KEY_USAGE_SERVER_AUTH, R_TRUST_BAD_USAGE },
  { { R_TEST_TRUST_EKU ("01"), R_TEST_TRUST_EKU_OTHER, NULL }, R_X509_EXT_KEY_USAGE_SERVER_AUTH, R_TRUST_BAD_USAGE },
  { { R_TEST_TRUST_EKU ("01"), NULL, R_TEST_TRUST_EKU_OTHER }, R_X509_EXT_KEY_USAGE_SERVER_AUTH, R_TRUST_BAD_USAGE },
  { { R_TEST_TRUST_EKU_OTHER, NULL, NULL }, R_X509_EXT_KEY_USAGE_SERVER_AUTH, R_TRUST_BAD_USAGE },
  /* Any purpose */
  { { R_TEST_TRUST_EKU_ANY, R_TEST_TRUST_EKU_ANY, R_TEST_TRUST_EKU_ANY }, R_X509_EXT_KEY_USAGE_SERVER_AUTH, R_TRUST_OK },
  { { R_TEST_TRUST_EKU_ANY, R_TEST_TRUST_EKU ("02"), NULL }, R_X509_EXT_KEY_USAGE_SERVER_AUTH, R_TRUST_BAD_USAGE },
  { { R_TEST_TRUST_EKU_ANY, NULL, NULL }, R_X509_EXT_KEY_USAGE_ANY, R_TRUST_OK },
  { { R_TEST_TRUST_EKU ("01"), NULL, NULL }, R_X509_EXT_KEY_USAGE_ANY, R_TRUST_BAD_USAGE },
  /* Nothing is asked for */
  { { R_TEST_TRUST_EKU ("01"), R_TEST_TRUST_EKU ("02"), R_TEST_TRUST_EKU_OTHER }, R_X509_EXT_KEY_USAGE_NONE, R_TRUST_OK },
  { { R_TEST_TRUST_EKU ("01") ";" R_TEST_TRUST_KU ("04"), NULL, NULL }, R_X509_EXT_KEY_USAGE_NONE, R_TRUST_OK },
  /* One of two, which has to be the same one for all */
  { { R_TEST_TRUST_EKU ("01"), R_TEST_TRUST_EKU ("01"), NULL }, R_X509_EXT_KEY_USAGE_SERVER_AUTH | R_X509_EXT_KEY_USAGE_CLIENT_AUTH, R_TRUST_OK },
  { { R_TEST_TRUST_EKU ("01"), R_TEST_TRUST_EKU ("02"), NULL }, R_X509_EXT_KEY_USAGE_SERVER_AUTH | R_X509_EXT_KEY_USAGE_CLIENT_AUTH, R_TRUST_BAD_USAGE },
  { { R_TEST_TRUST_EKU_ANY, R_TEST_TRUST_EKU ("01"), R_TEST_TRUST_EKU ("02") }, R_X509_EXT_KEY_USAGE_SERVER_AUTH | R_X509_EXT_KEY_USAGE_CLIENT_AUTH, R_TRUST_BAD_USAGE },
  /* keyUsage: digitalSignature, nonRepudiation, keyEncipherment, keyAgreement, keyCertSign, and the first and the last */
  { { R_TEST_TRUST_EKU ("01") ";" R_TEST_TRUST_KU ("80"), NULL, NULL }, R_X509_EXT_KEY_USAGE_SERVER_AUTH, R_TRUST_OK },
  { { R_TEST_TRUST_EKU ("01") ";" R_TEST_TRUST_KU ("40"), NULL, NULL }, R_X509_EXT_KEY_USAGE_SERVER_AUTH, R_TRUST_BAD_USAGE },
  { { R_TEST_TRUST_EKU ("01") ";" R_TEST_TRUST_KU ("20"), NULL, NULL }, R_X509_EXT_KEY_USAGE_SERVER_AUTH, R_TRUST_OK },
  { { R_TEST_TRUST_EKU ("01") ";" R_TEST_TRUST_KU ("08"), NULL, NULL }, R_X509_EXT_KEY_USAGE_SERVER_AUTH, R_TRUST_OK },
  { { R_TEST_TRUST_EKU ("01") ";" R_TEST_TRUST_KU ("04"), NULL, NULL }, R_X509_EXT_KEY_USAGE_SERVER_AUTH, R_TRUST_BAD_USAGE },
  { { R_TEST_TRUST_EKU ("01") ";" R_TEST_TRUST_KU ("84"), NULL, NULL }, R_X509_EXT_KEY_USAGE_SERVER_AUTH, R_TRUST_OK },
  { { R_TEST_TRUST_EKU_ANY ";" R_TEST_TRUST_KU ("04"), NULL, NULL }, R_X509_EXT_KEY_USAGE_SERVER_AUTH, R_TRUST_BAD_USAGE },
  { { R_TEST_TRUST_EKU ("02") ";" R_TEST_TRUST_KU ("80"), NULL, NULL }, R_X509_EXT_KEY_USAGE_CLIENT_AUTH, R_TRUST_OK },
  { { R_TEST_TRUST_EKU ("02") ";" R_TEST_TRUST_KU ("20"), NULL, NULL }, R_X509_EXT_KEY_USAGE_CLIENT_AUTH, R_TRUST_BAD_USAGE },
  { { R_TEST_TRUST_EKU ("02") ";" R_TEST_TRUST_KU ("08"), NULL, NULL }, R_X509_EXT_KEY_USAGE_CLIENT_AUTH, R_TRUST_OK },
  { { R_TEST_TRUST_EKU ("03") ";" R_TEST_TRUST_KU ("80"), NULL, NULL }, R_X509_EXT_KEY_USAGE_CODE_SIGNING, R_TRUST_OK },
  { { R_TEST_TRUST_EKU ("03") ";" R_TEST_TRUST_KU ("40"), NULL, NULL }, R_X509_EXT_KEY_USAGE_CODE_SIGNING, R_TRUST_BAD_USAGE },
  { { R_TEST_TRUST_EKU ("04") ";" R_TEST_TRUST_KU ("40"), NULL, NULL }, R_X509_EXT_KEY_USAGE_EMAIL_PROTECTION, R_TRUST_OK },
  { { R_TEST_TRUST_EKU ("04") ";" R_TEST_TRUST_KU ("20"), NULL, NULL }, R_X509_EXT_KEY_USAGE_EMAIL_PROTECTION, R_TRUST_OK },
  { { R_TEST_TRUST_EKU ("08") ";" R_TEST_TRUST_KU ("40"), NULL, NULL }, R_X509_EXT_KEY_USAGE_TIME_STAMPING, R_TRUST_OK },
  { { R_TEST_TRUST_EKU ("08") ";" R_TEST_TRUST_KU ("20"), NULL, NULL }, R_X509_EXT_KEY_USAGE_TIME_STAMPING, R_TRUST_BAD_USAGE },
  { { R_TEST_TRUST_EKU ("09") ";" R_TEST_TRUST_KU ("80"), NULL, NULL }, R_X509_EXT_KEY_USAGE_OCSP_SIGNING, R_TRUST_OK },
  { { R_TEST_TRUST_EKU ("09") ";" R_TEST_TRUST_KU ("08"), NULL, NULL }, R_X509_EXT_KEY_USAGE_OCSP_SIGNING, R_TRUST_BAD_USAGE },
};

RTEST_LOOP (rtruststore, purposes, RTEST_FAST, 0, R_N_ELEMENTS (r_test_trust_purposes))
{
  RTestTrustCert spec[] = { { "CN=x", NULL, NULL, NULL, 0 }, { "CN=ca", NULL, NULL, NULL, 0 },
    { "CN=root", NULL, NULL, NULL, 0 } };
  const RX509ExtKeyUsage eku = (RX509ExtKeyUsage)r_test_trust_purposes[__i].eku;
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (spec); i++)
    spec[i].ext = r_test_trust_purposes[__i].ext[i];
  r_assert_cmpint (r_test_trust_verify_made_for (spec, R_N_ELEMENTS (spec), eku), ==, r_test_trust_purposes[__i].res);
}
RTEST_END;

/* basicConstraints, critical, cA TRUE, and a pathLen */
#define R_TEST_TRUST_PATHLEN(n)     "0603551d13" "0101ff" "040830060101ff0201" n

/* A pathLenConstraint is about the CAs below, but for what they issue to themselves. */
static const struct { RTestTrustCert spec[4]; ruint count; RTrustResult res; } r_test_trust_pathlens[] = {
  { { { "CN=x", NULL, NULL, NULL, 0 }, { "CN=root", R_TEST_TRUST_PATHLEN ("00"), NULL, NULL, 0 } }, 2, R_TRUST_OK },
  { { { "CN=x", NULL, NULL, NULL, 0 }, { "CN=ca", NULL, NULL, NULL, 0 }, { "CN=root", R_TEST_TRUST_PATHLEN ("00"), NULL, NULL, 0 } }, 3, R_TRUST_PATHLEN },
  { { { "CN=x", NULL, NULL, NULL, 0 }, { "CN=ca", NULL, NULL, NULL, 0 }, { "CN=root", R_TEST_TRUST_PATHLEN ("01"), NULL, NULL, 0 } }, 3, R_TRUST_OK },
  { { { "CN=x", NULL, NULL, NULL, 0 }, { "CN=root", NULL, NULL, NULL, 1 }, { "CN=root", R_TEST_TRUST_PATHLEN ("00"), NULL, NULL, 0 } }, 3, R_TRUST_OK },
  { { { "CN=x", NULL, NULL, NULL, 0 }, { "CN=ca", NULL, NULL, NULL, 1 }, { "CN=ca", R_TEST_TRUST_PATHLEN ("00"), NULL, NULL, 0 }, { "CN=root", R_TEST_TRUST_PATHLEN ("01"), NULL, NULL, 0 } }, 4, R_TRUST_OK },
  { { { "CN=x", NULL, NULL, NULL, 0 }, { "CN=ca2", NULL, NULL, NULL, 0 }, { "CN=root", NULL, NULL, NULL, 1 }, { "CN=root", R_TEST_TRUST_PATHLEN ("00"), NULL, NULL, 0 } }, 4, R_TRUST_PATHLEN },
  { { { "CN=x", NULL, NULL, NULL, 0 }, { "CN=ca2", NULL, NULL, NULL, 0 }, { "CN=ca", NULL, NULL, NULL, 0 }, { "CN=root", R_TEST_TRUST_PATHLEN ("01"), NULL, NULL, 0 } }, 4, R_TRUST_PATHLEN },
  /* The last certificate is none of them, whoever issued it. */
  { { { "CN=root", NULL, NULL, NULL, 1 }, { "CN=root", R_TEST_TRUST_PATHLEN ("00"), NULL, NULL, 0 } }, 2, R_TRUST_OK },
};

RTEST_LOOP (rtruststore, path_len_made, RTEST_FAST, 0, R_N_ELEMENTS (r_test_trust_pathlens))
{
  r_assert_cmpint (r_test_trust_verify_made (r_test_trust_pathlens[__i].spec, r_test_trust_pathlens[__i].count), ==,
      r_test_trust_pathlens[__i].res);
}
RTEST_END;

/* Verify the certificates in @chain, of which the last one is the anchor, and drop them. */
static RTrustResult
r_test_trust_verify_and_unref (RCryptoCert ** chain, ruint count)
{
  RTrustStore * store = r_test_store_with (NULL);
  RTrustResult ret;

  r_assert (r_trust_store_add_cert (store, chain[count - 1]));
  ret = r_trust_store_verify (store, chain, count - 1, RTEST_NOW, R_X509_EXT_KEY_USAGE_NONE);
  while (count-- > 0)
    r_crypto_cert_unref (chain[count]);
  r_trust_store_unref (store);
  return ret;
}

/* That a name isn't allowed on one path doesn't rule out another one. */
RTEST (rtruststore, name_constraints_other_path, RTEST_FAST)
{
  static const RTestTrustCert leaf = { "CN=x", NULL, "dns:c", NULL, 0 }, ca = { "CN=ca", NULL, NULL, NULL, 0 },
    ca_named = { "CN=ca", NULL, "dns:d", NULL, 0 }, ca_constrained = { "CN=ca", NULL, NULL, "+dns:a.b", 0 },
    above = { "CN=above", NULL, NULL, "+dns:c", 0 }, between = { "CN=between", NULL, NULL, NULL, 0 },
    root = { "CN=root", NULL, NULL, NULL, 0 };
  RCryptoCert * chain[5];
  ruint i;

  /* Of two certificates of the CA one has a constraint. */
  for (i = 0; i < 2; i++) {
    chain[0] = r_test_trust_cert_new (&leaf, &ca, FALSE);
    chain[1 + i] = r_test_trust_cert_new (&ca_constrained, &root, TRUE);
    chain[2 - i] = r_test_trust_cert_new (&ca, &root, TRUE);
    chain[3] = r_test_trust_cert_new (&root, &root, TRUE);
    r_assert_cmpint (r_test_trust_verify_and_unref (chain, 4), ==, R_TRUST_OK);
  }

  /* One has a name that the CA above both of them mustn't issue for. */
  for (i = 0; i < 2; i++) {
    chain[0] = r_test_trust_cert_new (&leaf, &ca, FALSE);
    chain[1 + i] = r_test_trust_cert_new (&ca_named, &above, TRUE);
    chain[2 - i] = r_test_trust_cert_new (&ca, &above, TRUE);
    chain[3] = r_test_trust_cert_new (&above, &root, TRUE);
    chain[4] = r_test_trust_cert_new (&root, &root, TRUE);
    r_assert_cmpint (r_test_trust_verify_and_unref (chain, 5), ==, R_TRUST_OK);
  }

  /* As before, but it's the CA above that one. */
  for (i = 0; i < 2; i++) {
    chain[0] = r_test_trust_cert_new (&leaf, &ca, FALSE);
    chain[1 + i] = r_test_trust_cert_new (&ca_named, &between, TRUE);
    chain[2 - i] = r_test_trust_cert_new (&ca, &between, TRUE);
    chain[3] = r_test_trust_cert_new (&between, &above, TRUE);
    chain[4] = r_test_trust_cert_new (&above, &above, TRUE);
    r_assert_cmpint (r_test_trust_verify_and_unref (chain, 5), ==, R_TRUST_OK);
  }
}
RTEST_END;

/* CAs above each other that have two certificates each, of which only the second is good. */
RTEST (rtruststore, name_constraints_many_paths, RTEST_FAST)
{
  static const rchar * const names[] = { "CN=1", "CN=2", "CN=3", "CN=4", "CN=5", "CN=6", "CN=7" };
  const RTestTrustCert root = { "CN=root", NULL, NULL, "+dns:c", 0 };
  RTestTrustCert spec = { "CN=x", NULL, "dns:c", NULL, 0 }, issuer = { NULL, NULL, NULL, NULL, 0 };
  RCryptoCert * chain[2 * R_N_ELEMENTS (names) + 2];
  rsize i;

  issuer.subject = names[0];
  chain[0] = r_test_trust_cert_new (&spec, &issuer, FALSE);
  for (i = 0; i < R_N_ELEMENTS (names); i++) {
    issuer.subject = i + 1 < R_N_ELEMENTS (names) ? names[i + 1] : root.subject;
    spec.subject = names[i];
    spec.names = "dns:d";
    chain[2 * i + 1] = r_test_trust_cert_new (&spec, &issuer, TRUE);
    spec.names = NULL;
    chain[2 * i + 2] = r_test_trust_cert_new (&spec, &issuer, TRUE);
  }
  chain[2 * i + 1] = r_test_trust_cert_new (&root, &root, TRUE);
  r_assert_cmpint (r_test_trust_verify_and_unref (chain, R_N_ELEMENTS (chain)), ==, R_TRUST_OK);
}
RTEST_END;

/* CAs that all issued each other have more paths than there is time for. */
RTEST (rtruststore, endless_paths, RTEST_FAST)
{
  static const RTestTrustCert leaf = { "CN=x", NULL, NULL, NULL, 0 }, ca = { "CN=ca", NULL, NULL, NULL, 0 },
    root = { "CN=ca", NULL, NULL, NULL, 1 };
  RCryptoCert * chain[17];
  rsize i;

  chain[0] = r_test_trust_cert_new (&leaf, &ca, FALSE);
  for (i = 1; i < R_N_ELEMENTS (chain) - 1; i++)
    chain[i] = r_test_trust_cert_new (&ca, &ca, TRUE);
  chain[i] = r_test_trust_cert_new (&root, &root, TRUE);
  r_assert_cmpint (r_test_trust_verify_and_unref (chain, R_N_ELEMENTS (chain)), ==, R_TRUST_UNTRUSTED);
}
RTEST_END;

/* A trust anchor bounds the names below it whatever else it says, and a certificate that is the
 * anchor itself is known as such without its data. */
RTEST (rtruststore, name_constraints_anchor, RTEST_FAST)
{
  static const RTestTrustCert leaf = { "CN=x", NULL, "dns:c", NULL, 0 }, root = { "CN=root", NULL, NULL, "+dns:a.b", 0 },
    self = { "CN=x", NULL, "dns:c", "+dns:a.b", 0 };
  RCryptoCert * chain[2];
  ruint8 * der;
  rsize size;
  ruint i;

  for (i = 0; i < 2; i++) {
    chain[0] = r_test_trust_cert_new (&leaf, &root, FALSE);
    chain[1] = r_test_trust_cert_new (&root, &root, i > 0);
    r_assert_cmpint (r_test_trust_verify_and_unref (chain, 2), ==, R_TRUST_NAME_CONSTRAINT);
  }

  for (i = 0; i < 4; i++) {
    chain[0] = r_test_trust_cert_new (&self, &self, TRUE);
    r_assert_cmpptr ((der = r_crypto_cert_dup_data (chain[0], &size)), !=, NULL);
    r_assert_cmpptr ((chain[1] = r_crypto_x509_cert_new_take (der, size)), !=, NULL);
    if (i & 1)
      r_crypto_cert_clear_data (chain[0]);
    if (i & 2)
      r_crypto_cert_clear_data (chain[1]);
    r_assert_cmpint (r_test_trust_verify_and_unref (chain, 2), ==, R_TRUST_OK);
  }
}
RTEST_END;

/* The issuer that a certificate names, and a CA with the same key and another name. */
static const struct { const rchar * issuer, * subject; RTrustResult res; } r_test_trust_issuers[] = {
  { "CN=a,O=b", "CN=a,O=b", R_TRUST_OK },
  { "CN=a,O=b", "CN=a\\,O\\=b", R_TRUST_UNTRUSTED },
  { "CN=a\\,O\\=b", "CN=a,O=b", R_TRUST_UNTRUSTED },
  { "CN=a", "CN=a+O=b", R_TRUST_UNTRUSTED },
  { "CN=a+O=b", "CN=a\\+O\\=b", R_TRUST_UNTRUSTED },
  { "CN=a+O=b", "CN=a,O=b", R_TRUST_UNTRUSTED },
};

RTEST_LOOP (rtruststore, issuer_name, RTEST_FAST, 0, R_N_ELEMENTS (r_test_trust_issuers))
{
  const RTestTrustCert leaf = { "CN=x", NULL, NULL, NULL, 0 }, ca = { r_test_trust_issuers[__i].subject, NULL, NULL, NULL, 0 },
    issuer = { r_test_trust_issuers[__i].issuer, NULL, NULL, NULL, 0 };
  RCryptoCert * chain[2];

  chain[0] = r_test_trust_cert_new (&leaf, &issuer, FALSE);
  chain[1] = r_test_trust_cert_new (&ca, &ca, TRUE);
  r_assert_cmpint (r_test_trust_verify_and_unref (chain, 2), ==, r_test_trust_issuers[__i].res);
}
RTEST_END;

/* The peer chooses how many names and constraints there are, and isn't to keep us busy. */
static const struct {
  const rchar * name;
  ruint nnames;
  rsize pad;                /* characters before "@a" after each name */
  const rchar * first;
  const rchar * constraint;
  ruint nconstraints;
  RTrustResult res;
} r_test_trust_many[] = {
  { "dns:x.a", 1000, 0, "+dns:a", "-dns:b", 100, R_TRUST_OK },
  { "dns:x.a", 100, 0, "+dns:a", "-dns:b", 1000, R_TRUST_OK },
  { "dns:x.a", 3000, 0, "+dns:a", "-dns:b", 3000, R_TRUST_NAME_CONSTRAINT },
  { "mail:", 10, 1000, "", "-mail:y@b", 10, R_TRUST_OK },
  { "mail:", 300, 1000, "", "-mail:y@b", 300, R_TRUST_NAME_CONSTRAINT },
  /* of different forms, so none is compared to another one */
  { "rid:2a03", 6000, 0, "", "-dns:b", 6000, R_TRUST_NAME_CONSTRAINT },
  { "dir:O=a", 10, 0, "", "-dir:O=b", 10, R_TRUST_OK },
  { "dir:O=a", 1500, 0, "", "-dir:O=b", 1500, R_TRUST_NAME_CONSTRAINT },
};

RTEST_LOOP (rtruststore, name_constraints_many, RTEST_FAST, 0, R_N_ELEMENTS (r_test_trust_many))
{
  RTestTrustCert spec[] = { { "CN=x", NULL, NULL, NULL, 0 }, { "CN=ca", NULL, NULL, NULL, 0 } };
  RString * str;
  rchar * pad, * names, * constraints;
  ruint i;

  r_assert_cmpptr ((pad = r_malloc (r_test_trust_many[__i].pad + 1)), !=, NULL);
  r_memset (pad, 'y', r_test_trust_many[__i].pad);
  pad[r_test_trust_many[__i].pad] = 0;
  r_assert_cmpptr ((str = r_string_new (r_test_trust_many[__i].first)), !=, NULL);
  for (i = 0; i < r_test_trust_many[__i].nconstraints; i++)
    r_string_append_printf (str, "%s%s", (i > 0 || r_test_trust_many[__i].first[0] != 0) ? ";" : "", r_test_trust_many[__i].constraint);
  constraints = r_string_free_keep (str);
  r_assert_cmpptr ((str = r_string_new ("")), !=, NULL);
  for (i = 0; i < r_test_trust_many[__i].nnames; i++) {
    r_string_append_printf (str, "%s%s", i > 0 ? ";" : "", r_test_trust_many[__i].name);
    if (r_test_trust_many[__i].pad > 0)
      r_string_append_printf (str, "%s@a", pad);
  }
  names = r_string_free_keep (str);

  spec[0].names = names;
  spec[1].constraints = constraints;
  r_assert_cmpint (r_test_trust_verify_made (spec, R_N_ELEMENTS (spec)), ==, r_test_trust_many[__i].res);
  r_free (names);
  r_free (constraints);
  r_free (pad);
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

/* An anchor that is missing isn't kept quiet. */
RTEST_LOOP (rtruststore, add_out_of_memory, RTEST_FAST, 0, R_N_ELEMENTS (r_test_oom_maxes))
{
  RTrustStore * store;
  RCryptoCert * cert;
  rchar * bundle;
  rssize added;
  rboolean ok;
  ruint n = 0, failed;

  r_assert_cmpptr ((cert = cert_of (rtest_root_pem)), !=, NULL);
  r_assert_cmpptr ((bundle = r_strprintf ("%s%s", rtest_root_pem, rtest_inter_pem)), !=, NULL);

  r_test_oom_install ();
  r_test_oom_max = r_test_oom_maxes[__i];
  do {
    r_assert_cmpptr ((store = r_trust_store_new_certs ()), !=, NULL);
    r_test_oom_arm (n);
    ok = r_trust_store_add_cert (store, cert);
    failed = r_test_oom_disarm ();
    if (failed == 0)
      r_assert (ok);
    r_assert_cmpint (r_test_verify (store, RTEST_NOW, R_X509_EXT_KEY_USAGE_SERVER_AUTH,
          rtest_leaf_root_pem, NULL, NULL), ==, ok ? R_TRUST_OK : R_TRUST_UNTRUSTED);
    r_trust_store_unref (store);
    r_assert_cmpuint (r_ref_refcount (cert), ==, 1);

    r_assert_cmpptr ((store = r_trust_store_new_certs ()), !=, NULL);
    r_test_oom_arm (n);
    added = r_trust_store_add_pem (store, bundle, -1);
    r_assert_cmpint (added, ==, (r_test_oom_disarm () > 0 ? -1 : 2));
    failed += added < 0;
    r_trust_store_unref (store);
    n += 1 + n / 16;
  } while (failed > 0);
  r_test_oom_uninstall ();

  r_crypto_cert_unref (cert);
  r_free (bundle);
}
RTEST_END;

/* The file-based system trust backend covers Unix platforms without a native
 * verifier; Windows (CryptoAPI) and Darwin (Security framework) delegate to the
 * OS instead and are exercised by system_native_untrusted below. */
#if defined (R_OS_UNIX) && !defined (R_OS_DARWIN) && !defined (R_OS_ANDROID)
/* r_trust_store_new_system honours $SSL_CERT_FILE and yields a store anchored to
 * the named bundle; a missing or certificate-less bundle yields NULL. */
FILES_RTEST (rtruststore, system_env_file, RTEST_FAST | RTEST_SYSTEM)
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

/* It has all of the bundle, or there is none. */
FILES_RTEST (rtruststore, system_out_of_memory, RTEST_FAST | RTEST_SYSTEM)
{
  RTrustStore * store;
  rchar * path, * pem;
  ruint n = 0, failed;
  rsize i;

  r_assert_cmpptr ((path = r_fs_path_new_tmpfile ()), !=, NULL);
  r_assert_cmpptr ((pem = r_strprintf ("%s%s", rtest_inter_pem, rtest_root_pem)), !=, NULL);
  r_assert (r_file_write_all (path, pem, r_strlen (pem)));
  r_unsetenv ("SSL_CERT_DIR");
  r_assert (r_setenv ("SSL_CERT_FILE", path, TRUE));

  r_test_oom_install ();
  for (i = 0; i < R_N_ELEMENTS (r_test_oom_maxes); i++) {
    r_test_oom_max = r_test_oom_maxes[i];
    n = 0;
    do {
      r_test_oom_arm (n);
      store = r_trust_store_new_system ();
      failed = r_test_oom_disarm ();
      if (failed == 0)
        r_assert_cmpptr (store, !=, NULL);
      if (store != NULL) {
        r_assert_cmpint (r_test_verify (store, RTEST_NOW, R_X509_EXT_KEY_USAGE_SERVER_AUTH,
              rtest_leaf_root_pem, NULL, NULL), ==, R_TRUST_OK);
        r_trust_store_unref (store);
      }
      n += 1 + n / 16;
    } while (failed > 0);
  }
  r_test_oom_uninstall ();

  r_unsetenv ("SSL_CERT_FILE");
  r_free (pem);
  r_free (path);
}
RTEST_END;

/* r_trust_store_new_system honours $SSL_CERT_DIR, loading every certificate file
 * in the directory; an empty directory yields NULL. */
FILES_RTEST (rtruststore, system_env_dir, RTEST_FAST | RTEST_SYSTEM)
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
