/* RLIB - Convenience library for useful things
 * Copyright (C) 2026 Haakon Sporsheim <haakon.sporsheim@gmail.com>
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 3.0 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library.
 * See the COPYING file at the root of the source repository.
 */

#include "config.h"
#include "../rlib-private.h"
#include "rcrypto-private.h"
#include <rlib/crypto/rtruststore.h>

#include <rlib/crypto/rkey.h>
#include <rlib/crypto/rmsgdigest.h>
#include <rlib/crypto/rpem.h>
#include <rlib/data/rptrarray.h>
#include <rlib/file/rfile.h>
#include <rlib/file/rfs.h>
#include <rlib/format/rasn1.h>
#include <rlib/os/renv.h>
#include <rlib/rmem.h>
#include <rlib/rstr.h>

#if defined (R_OS_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <wincrypt.h>
#elif defined (R_OS_DARWIN)
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#elif defined (R_OS_ANDROID)
#include <jni.h>
#endif

/* A path no longer than this many certificates can be built; TLS chains are
 * tiny and this also caps the index bitmasks used during path-building. */
#define R_TRUST_MAX_CHAIN  16

/* How many ways to get from the leaf to a certificate of the chain are followed. It's enough for
 * seven CAs above each other with two certificates each, and the peer chooses how many there are. */
#define R_TRUST_MAX_REACHED  256

/* How many signatures are verified, which takes most of the time. Those CAs need less than half. */
#define R_TRUST_MAX_SIGNATURES  64

/* How much of the names in a chain is compared to nameConstraints, in bytes. The peer chooses
 * how many there are of both. */
#define R_TRUST_NAMES_BUDGET  ((rsize)1 << 25)

struct RTrustStore {
  RRef ref;
  RTrustResult (*verify) (RTrustStore * store, RCryptoCert * const * chain,
      ruint count, ruint64 now, RX509ExtKeyUsage required_eku);
};

RTrustResult
r_trust_store_verify (RTrustStore * store, RCryptoCert * const * chain,
    ruint count, ruint64 now, RX509ExtKeyUsage required_eku)
{
  if (R_UNLIKELY (store == NULL || chain == NULL || count == 0))
    return R_TRUST_INVALID;
  return store->verify (store, chain, count, now, required_eku);
}

/* --- certs backend: engine-validated trust anchors ----------------------- */

typedef struct {
  RTrustStore base;
  RPtrArray * anchors;      /* RCryptoCert *, leaf-to-root path-built against */
  ruint min_rsa_bits;       /* shortest RSA key of an issuer */
} RTrustCerts;

static rboolean
r_trust_cert_time_valid (const RCryptoCert * cert, ruint64 now)
{
  return now >= r_crypto_cert_get_valid_from (cert) &&
      now <= r_crypto_cert_get_valid_to (cert);
}

static rboolean
r_trust_has_issuer_name (const RCryptoCert * cert, const RCryptoCert * issuer)
{
  return r_strcmp (r_crypto_x509_cert_subject (issuer), r_crypto_x509_cert_issuer (cert)) == 0;
}

/* What is known of the signature of a certificate: a bit for each issuer in the chain, and from
 * R_TRUST_MAX_CHAIN on for the anchors that have the right name. */
typedef struct { ruint32 verified, good; } RTrustSignature;

/* TRUE if @issuer signed @cert. It's verified once for each @bit that isn't 0, as many paths can
 * lead over the same two certificates, and only if there is something @left. */
static rboolean
r_trust_signed_by (RTrustSignature * sig, ruint32 bit, const RCryptoCert * cert,
    const RCryptoCert * issuer, ruint * left)
{
  if ((sig->verified & bit) != 0)
    return (sig->good & bit) != 0;
  if (*left == 0)
    return FALSE;

  (*left)--;
  sig->verified |= bit;
  if (r_crypto_x509_cert_verify_signature (cert, issuer) != R_CRYPTO_OK)
    return FALSE;
  sig->good |= bit;
  return TRUE;
}

static rboolean
r_trust_has_weak_key (const RTrustCerts * store, const RCryptoCert * issuer)
{
  RCryptoKey * pk;
  rboolean ret;

  if ((pk = r_crypto_cert_get_public_key (issuer)) == NULL)
    return TRUE;
  ret = r_crypto_key_get_algo (pk) == R_CRYPTO_ALGO_RSA &&
      r_crypto_key_get_bitsize (pk) < store->min_rsa_bits;
  r_crypto_key_unref (pk);
  return ret;
}

/* TRUE if someone could have made @cert out of another one with the same signature. */
static rboolean
r_trust_has_weak_signature (const RCryptoCert * cert)
{
  RMsgDigestType mdtype = R_MSG_DIGEST_TYPE_NONE;

  r_crypto_cert_get_signature (cert, &mdtype, NULL);
  return mdtype == R_MSG_DIGEST_TYPE_MD2 || mdtype == R_MSG_DIGEST_TYPE_MD4 ||
      mdtype == R_MSG_DIGEST_TYPE_MD5 || mdtype == R_MSG_DIGEST_TYPE_SHA1;
}

/* Checks a certificate that sits above the leaf as a CA in the path: validity,
 * critical extensions, CA flag, keyUsage and its pathLenConstraint against the CAs already below it. */
static RTrustResult
r_trust_check_ca (const RCryptoCert * ca, ruint64 now, ruint ncabelow)
{
  RX509KeyUsage ku;
  rint32 pathlen;

  if (!r_trust_cert_time_valid (ca, now))
    return R_TRUST_EXPIRED;
  if (r_crypto_x509_cert_has_unprocessed (ca))
    return R_TRUST_UNPROCESSED;
  if (!r_crypto_x509_cert_is_ca (ca))
    return R_TRUST_NOT_CA;
  /* A CA that declares a keyUsage must allow certificate signing. */
  ku = r_crypto_x509_cert_key_usage (ca);
  if (ku != R_X509_KEY_USAGE_NONE && !(ku & R_X509_KEY_USAGE_KEY_CERT_SIGN))
    return R_TRUST_BAD_USAGE;
  pathlen = r_crypto_x509_cert_path_len (ca);
  if (pathlen >= 0 && (ruint) pathlen < ncabelow)
    return R_TRUST_PATHLEN;
  return R_TRUST_OK;
}

/* Those of the @purposes (RX509ExtKeyUsage) that @ca may issue for. One that says nothing issues for
 * all of them. */
static ruint
r_trust_ca_purposes (const RCryptoCert * ca, ruint purposes)
{
  const ruint eku = r_crypto_x509_cert_ext_key_usage (ca);

  return !r_crypto_x509_cert_has_ext_key_usage (ca) || (eku & R_X509_EXT_KEY_USAGE_ANY) != 0 ?
      purposes : purposes & eku;
}

/* Those of the @purposes that @leaf has, and that its keyUsage is consistent with (RFC 5280 section
 * 4.2.1.12). */
static ruint
r_trust_leaf_purposes (const RCryptoCert * leaf, ruint purposes)
{
  static const struct { ruint purpose, usage; } usages[] = {
    { R_X509_EXT_KEY_USAGE_SERVER_AUTH, R_X509_KEY_USAGE_DIGITAL_SIGNATURE |
        R_X509_KEY_USAGE_KEY_ENCIPHERMENT | R_X509_KEY_USAGE_KEY_AGREEMENT },
    { R_X509_EXT_KEY_USAGE_CLIENT_AUTH, R_X509_KEY_USAGE_DIGITAL_SIGNATURE | R_X509_KEY_USAGE_KEY_AGREEMENT },
    { R_X509_EXT_KEY_USAGE_CODE_SIGNING, R_X509_KEY_USAGE_DIGITAL_SIGNATURE },
    { R_X509_EXT_KEY_USAGE_EMAIL_PROTECTION, R_X509_KEY_USAGE_DIGITAL_SIGNATURE | R_X509_KEY_USAGE_NON_REPUDIATION |
        R_X509_KEY_USAGE_KEY_ENCIPHERMENT | R_X509_KEY_USAGE_KEY_AGREEMENT },
    { R_X509_EXT_KEY_USAGE_TIME_STAMPING, R_X509_KEY_USAGE_DIGITAL_SIGNATURE | R_X509_KEY_USAGE_NON_REPUDIATION },
    { R_X509_EXT_KEY_USAGE_OCSP_SIGNING, R_X509_KEY_USAGE_DIGITAL_SIGNATURE | R_X509_KEY_USAGE_NON_REPUDIATION },
  };
  const ruint eku = r_crypto_x509_cert_ext_key_usage (leaf), ku = r_crypto_x509_cert_key_usage (leaf);
  rsize i;

  if ((eku & R_X509_EXT_KEY_USAGE_ANY) == 0)
    purposes &= eku;
  for (i = 0; i < R_N_ELEMENTS (usages) && ku != R_X509_KEY_USAGE_NONE; i++) {
    if ((ku & usages[i].usage) == 0)
      purposes &= ~usages[i].purpose;
  }

  return purposes;
}

/* Checks what @issuer vouches for @cert with, and @issuer as a CA. */
static RTrustResult
r_trust_check_issuer (const RTrustCerts * store, const RCryptoCert * cert,
    const RCryptoCert * issuer, ruint64 now, ruint ncabelow)
{
  if (r_trust_has_weak_key (store, issuer))
    return R_TRUST_WEAK_KEY;
  if (r_trust_has_weak_signature (cert))
    return R_TRUST_WEAK_SIGNATURE;
  return r_trust_check_ca (issuer, now, ncabelow);
}

/* A certificate that a path from the leaf leads to, by way of the one at index below. */
typedef struct {
  const RCryptoCert * cert;
  ruint idx;                /* of cert in the chain */
  ruint32 used;             /* bits of those in the path, cert included */
  ruint below;
  ruint ncabelow;
  ruint purposes;           /* that all of the path is good for, of those that are asked for */
} RTrustPathCert;

/* Whether @issuer may issue for the names in all of the path that ends at @idx (RFC 5280 section
 * 4.2.1.10). */
static rboolean
r_trust_names_allowed (const RTrustPathCert * path, ruint idx, const RCryptoCert * issuer, rsize * budget)
{
  for (; idx > 0; idx = path[idx].below) {
    if (!r_crypto_x509_cert_is_self_issued (path[idx].cert) &&
        !r_crypto_x509_cert_names_allowed (path[idx].cert, issuer, budget))
      return FALSE;
  }

  return r_crypto_x509_cert_names_allowed (path[0].cert, issuer, budget);
}

static RTrustResult
r_trust_certs_verify (RTrustStore * base, RCryptoCert * const * chain,
    ruint count, ruint64 now, RX509ExtKeyUsage required_eku)
{
  RTrustCerts * store = (RTrustCerts *) base;
  RTrustPathCert reached[R_TRUST_MAX_REACHED];
  RTrustSignature signatures[R_TRUST_MAX_CHAIN] = { { 0, 0 } };
  ruint i, j, n = 0, left = R_TRUST_MAX_SIGNATURES;
  rsize na, ai, budget = R_TRUST_NAMES_BUDGET;
  RTrustResult ret = R_TRUST_UNTRUSTED;

  if (count > R_TRUST_MAX_CHAIN)
    count = R_TRUST_MAX_CHAIN;

  /* Leaf checks: validity, critical extensions and -- when a purpose is required -- a matching
   * extendedKeyUsage (an absent EKU is rejected when a purpose is demanded) and keyUsage. */
  if (!r_trust_cert_time_valid (chain[0], now))
    return R_TRUST_EXPIRED;
  if (r_crypto_x509_cert_has_unprocessed (chain[0]))
    return R_TRUST_UNPROCESSED;
  reached[0].purposes = r_trust_leaf_purposes (chain[0], required_eku);
  if (required_eku != R_X509_EXT_KEY_USAGE_NONE && reached[0].purposes == 0)
    return R_TRUST_BAD_USAGE;

  na = r_ptr_array_size (store->anchors);

  /* A CA can have certificates of several issuers, and with other names in them, so one that is no
   * good or leads nowhere doesn't rule out the others, nor what is above it. Go through all paths
   * from the leaf, the shortest first. */
  reached[n].cert = chain[0];
  reached[n].idx = 0;
  reached[n].used = 1u;
  reached[n].below = 0;
  reached[n++].ncabelow = 0;
  for (i = 0; i < n; i++) {
    const RCryptoCert * cur = reached[i].cert;
    RTrustSignature * sig = &signatures[reached[i].idx];
    RTrustResult res;
    rboolean self;
    ruint purposes, bit = R_TRUST_MAX_CHAIN;

    /* A trust anchor that issued cur ends the path. */
    for (ai = 0; ai < na; ai++) {
      const RCryptoCert * a = r_ptr_array_get (store->anchors, ai);

      if (!r_trust_has_issuer_name (cur, a) || !r_trust_signed_by (sig, bit < 32 ? 1u << bit++ : 0, cur, a, &left))
        continue;
      /* The anchor is trusted by inclusion, so a missing CA flag / keyUsage
       * on it is not fatal -- only the length of its key, its validity,
       * critical extensions, pathLen, name constraints and purposes bound the
       * path, and how it signed. */
      /* One that is cur itself issues nothing else in the path. */
      if ((self = r_crypto_cert_is_same (cur, a)))
        res = r_trust_check_ca (a, now, reached[i].ncabelow);
      else
        res = r_trust_check_issuer (store, cur, a, now, reached[i].ncabelow);
      if (res == R_TRUST_OK || res == R_TRUST_NOT_CA || res == R_TRUST_BAD_USAGE) {
        if (required_eku != R_X509_EXT_KEY_USAGE_NONE && r_trust_ca_purposes (a, reached[i].purposes) == 0)
          res = R_TRUST_BAD_USAGE;
        else if (self || r_trust_names_allowed (reached, i, a, &budget))
          return R_TRUST_OK;
        else
          res = R_TRUST_NAME_CONSTRAINT;
      }
      if (ret == R_TRUST_UNTRUSTED)
        ret = res;
    }

    /* Otherwise an intermediate from the peer chain must have issued cur. */
    for (j = 1; j < count && n < R_TRUST_MAX_REACHED; j++) {
      if ((reached[i].used & (1u << j)) != 0 || !r_trust_has_issuer_name (cur, chain[j]) ||
          !r_trust_signed_by (sig, 1u << j, cur, chain[j], &left))
        continue;

      res = r_trust_check_issuer (store, cur, chain[j], now, reached[i].ncabelow);
      purposes = r_trust_ca_purposes (chain[j], reached[i].purposes);
      if (res == R_TRUST_OK && required_eku != R_X509_EXT_KEY_USAGE_NONE && purposes == 0)
        res = R_TRUST_BAD_USAGE;
      if (res == R_TRUST_OK && !r_trust_names_allowed (reached, i, chain[j], &budget))
        res = R_TRUST_NAME_CONSTRAINT;
      if (res == R_TRUST_OK) {
        reached[n].cert = chain[j];
        reached[n].idx = j;
        reached[n].used = reached[i].used | (1u << j);
        reached[n].below = i;
        reached[n].purposes = purposes;
        /* What a CA issues to itself doesn't count (RFC 5280 section 4.2.1.9). */
        reached[n++].ncabelow = reached[i].ncabelow + (r_crypto_x509_cert_is_self_issued (chain[j]) ? 0 : 1);
      } else if (ret == R_TRUST_UNTRUSTED) {
        ret = res;
      }
    }
  }

  return ret;
}

static void
r_trust_certs_free (RTrustStore * base)
{
  RTrustCerts * store = (RTrustCerts *) base;
  r_ptr_array_unref (store->anchors);
  r_free (store);
}

RTrustStore *
r_trust_store_new_certs (void)
{
  RTrustCerts * store;

  if ((store = r_mem_new0 (RTrustCerts)) == NULL)
    return NULL;
  r_ref_init (store, r_trust_certs_free);
  store->base.verify = r_trust_certs_verify;
  store->min_rsa_bits = R_TRUST_MIN_RSA_BITS_DEFAULT;
  if ((store->anchors = r_ptr_array_new ()) == NULL) {
    r_free (store);
    return NULL;
  }
  return &store->base;
}

rboolean
r_trust_store_add_cert (RTrustStore * base, RCryptoCert * cert)
{
  RTrustCerts * store = (RTrustCerts *) base;

  if (R_UNLIKELY (base == NULL || base->verify != r_trust_certs_verify))
    return FALSE;
  if (R_UNLIKELY (cert == NULL))
    return FALSE;

  if (r_ptr_array_add (store->anchors, r_crypto_cert_ref (cert),
        r_crypto_cert_unref) == R_PTR_ARRAY_INVALID_IDX) {
    r_crypto_cert_unref (cert);
    return FALSE;
  }
  return TRUE;
}

rssize
r_trust_store_add_pem (RTrustStore * base, const rchar * pem, rssize size)
{
  const ruint failures = r_mem_failures ();
  RPemParser * parser;
  RPemBlock * block;
  rssize added = 0;

  if (R_UNLIKELY (base == NULL || pem == NULL))
    return -1;
  if ((parser = r_pem_parser_new (pem, size)) == NULL)
    return -1;

  while ((block = r_pem_parser_next_block (parser)) != NULL) {
    if (r_pem_block_get_type (block) == R_PEM_TYPE_CERTIFICATE) {
      RCryptoCert * cert = r_pem_block_get_cert (block);
      if (cert != NULL) {
        if (r_trust_store_add_cert (base, cert))
          added++;
        r_crypto_cert_unref (cert);
      }
    }
    r_pem_block_unref (block);
  }

  r_pem_parser_unref (parser);
  return r_mem_failures () == failures ? added : -1;
}

rssize
r_trust_store_add_pem_file (RTrustStore * base, const rchar * filename)
{
  ruint8 * data;
  rsize size;
  rssize added;

  if (R_UNLIKELY (base == NULL || filename == NULL))
    return -1;
  if (!r_file_read_all (filename, &data, &size))
    return -1;

  added = r_trust_store_add_pem (base, (const rchar *) data, (rssize) size);
  r_free (data);
  return added;
}

rboolean
r_trust_store_set_min_rsa_bits (RTrustStore * store, ruint bits)
{
  if (R_UNLIKELY (store == NULL || store->verify != r_trust_certs_verify))
    return FALSE;
  if (R_UNLIKELY (bits < R_TRUST_MIN_RSA_BITS_LOWEST))
    return FALSE;

  ((RTrustCerts *) store)->min_rsa_bits = bits;
  return TRUE;
}

ruint
r_trust_store_get_min_rsa_bits (const RTrustStore * store)
{
  if (R_UNLIKELY (store == NULL || store->verify != r_trust_certs_verify))
    return 0;

  return ((const RTrustCerts *) store)->min_rsa_bits;
}

/* --- system trust: load the OS CA bundle / directory --------------------- */

/* The file-based backend is for Unix platforms without a native verifier;
 * Darwin (Security framework) and Android (JNI) delegate to the OS below, not
 * to these probe lists. */
#if defined (R_OS_UNIX) && !defined (R_OS_DARWIN) && !defined (R_OS_ANDROID)
/* Concatenated CA bundles, probed in order (first with anchors wins). */
static const rchar * const g__r_trust_system_bundles[] = {
  "/etc/ssl/certs/ca-certificates.crt",   /* Debian, Ubuntu, Arch, ... */
  "/etc/pki/tls/certs/ca-bundle.crt",     /* RHEL, Fedora, ... */
  "/etc/ssl/cert.pem",                    /* Alpine, BSD, ... */
  "/etc/ssl/ca-bundle.pem",               /* openSUSE */
};
/* CA directories (hashed symlinks or plain PEM files), probed in order. */
static const rchar * const g__r_trust_system_dirs[] = {
  "/etc/ssl/certs",
  "/etc/pki/tls/certs",
};

/* Add every regular file under @dirpath that parses as PEM certificate(s).
 * Returns the number of anchors added, or -1 if the directory can't be read. */
static rssize
r_trust_store_add_dir (RTrustStore * store, const rchar * dirpath)
{
  RFsDir * dir;
  const rchar * name;
  rssize total = 0;

  if ((dir = r_fs_dir_open (dirpath)) == NULL)
    return -1;
  while ((name = r_fs_dir_read_next (dir)) != NULL) {
    rchar * path = r_fs_path_build (dirpath, name, NULL);
    if (path != NULL) {
      /* A non-certificate file just adds nothing; ignore the failure. */
      if (!r_fs_test_is_directory (path)) {
        rssize added = r_trust_store_add_pem_file (store, path);
        if (added > 0)
          total += added;
      }
      r_free (path);
    }
  }
  r_fs_dir_close (dir);
  return total;
}
#endif /* R_OS_UNIX && !R_OS_DARWIN */

/* The native-verifier backends below hold no anchors of their own: the OS owns
 * the trust decision, so verify hands the presented chain to the platform. */
#if defined (R_OS_WIN32) || defined (R_OS_DARWIN) || defined (R_OS_ANDROID)
static void
r_trust_system_free (RTrustStore * store)
{
  r_free (store);
}
#endif

#if defined (R_OS_WIN32)
/* Map the required leaf EKU to the CryptoAPI usage OID (NULL = any). */
static LPCSTR
r_trust_win32_eku_oid (RX509ExtKeyUsage eku)
{
  switch (eku) {
    case R_X509_EXT_KEY_USAGE_CLIENT_AUTH: return szOID_PKIX_KP_CLIENT_AUTH;
    case R_X509_EXT_KEY_USAGE_SERVER_AUTH: return szOID_PKIX_KP_SERVER_AUTH;
    default:                               return NULL;
  }
}

static RTrustResult
r_trust_system_verify_win32 (RTrustStore * base, RCryptoCert * const * chain,
    ruint count, ruint64 now, RX509ExtKeyUsage required_eku)
{
  HCERTSTORE extra;
  PCCERT_CONTEXT leaf = NULL;
  PCCERT_CHAIN_CONTEXT chainctx = NULL;
  CERT_CHAIN_PARA chainpara;
  LPCSTR ekuoid = r_trust_win32_eku_oid (required_eku);
  LPSTR usageoids[1];
  FILETIME ft;
  ruint64 ticks;
  ruint i;
  RTrustResult ret = R_TRUST_UNTRUSTED;
  (void) base;

  if ((extra = CertOpenStore (CERT_STORE_PROV_MEMORY, X509_ASN_ENCODING,
          (HCRYPTPROV_LEGACY) NULL, 0, NULL)) == NULL)
    return R_TRUST_INVALID;

  /* Load the presented chain (leaf first) into an in-memory store; the leaf is
   * the certificate to build a chain for, the rest are candidate intermediates. */
  for (i = 0; i < count; i++) {
    rsize derlen;
    ruint8 * der = r_crypto_cert_dup_data (chain[i], &derlen);
    PCCERT_CONTEXT ctx = NULL;
    if (der == NULL)
      continue;
    if (CertAddEncodedCertificateToStore (extra, X509_ASN_ENCODING, der,
          (DWORD) derlen, CERT_STORE_ADD_ALWAYS, (i == 0) ? &leaf : &ctx) &&
        ctx != NULL)
      CertFreeCertificateContext (ctx);
    r_free (der);
  }
  if (leaf == NULL) {
    CertCloseStore (extra, 0);
    return R_TRUST_INVALID;
  }

  /* now (Unix seconds) -> FILETIME (100ns ticks since 1601; epoch gap 11644473600s). */
  ticks = ((ruint64) now + 11644473600ULL) * 10000000ULL;
  ft.dwLowDateTime = (DWORD) (ticks & 0xffffffffULL);
  ft.dwHighDateTime = (DWORD) (ticks >> 32);

  ZeroMemory (&chainpara, sizeof (chainpara));
  chainpara.cbSize = sizeof (chainpara);
  chainpara.RequestedUsage.dwType = USAGE_MATCH_TYPE_AND;
  if (ekuoid != NULL) {
    usageoids[0] = (LPSTR) ekuoid;
    chainpara.RequestedUsage.Usage.cUsageIdentifier = 1;
    chainpara.RequestedUsage.Usage.rgpszUsageIdentifier = usageoids;
  }

  /* No revocation: the rlib and macOS backends don't do it, and it would add a
   * network round-trip. Hostname is the application's concern, so the SSL policy
   * runs with no server name. */
  if (CertGetCertificateChain (NULL, leaf, &ft, extra, &chainpara, 0, NULL,
        &chainctx)) {
    DWORD err = chainctx->TrustStatus.dwErrorStatus;
    if (err == CERT_TRUST_NO_ERROR) {
      CERT_CHAIN_POLICY_PARA polpara;
      CERT_CHAIN_POLICY_STATUS polstatus;
      SSL_EXTRA_CERT_CHAIN_POLICY_PARA sslpara;

      ZeroMemory (&sslpara, sizeof (sslpara));
      sslpara.cbSize = sizeof (sslpara);
      sslpara.dwAuthType = (required_eku == R_X509_EXT_KEY_USAGE_CLIENT_AUTH)
          ? AUTHTYPE_CLIENT : AUTHTYPE_SERVER;
      ZeroMemory (&polpara, sizeof (polpara));
      polpara.cbSize = sizeof (polpara);
      polpara.pvExtraPolicyPara = &sslpara;
      ZeroMemory (&polstatus, sizeof (polstatus));
      polstatus.cbSize = sizeof (polstatus);

      if (CertVerifyCertificateChainPolicy (CERT_CHAIN_POLICY_SSL, chainctx,
            &polpara, &polstatus))
        ret = (polstatus.dwError == 0) ? R_TRUST_OK : R_TRUST_UNTRUSTED;
      else
        ret = R_TRUST_INVALID;
    } else if (err & (CERT_TRUST_IS_NOT_TIME_VALID | CERT_TRUST_CTL_IS_NOT_TIME_VALID)) {
      ret = R_TRUST_EXPIRED;
    } else if (err & CERT_TRUST_IS_NOT_VALID_FOR_USAGE) {
      ret = R_TRUST_BAD_USAGE;
    } else {
      ret = R_TRUST_UNTRUSTED;
    }
    CertFreeCertificateChain (chainctx);
  } else {
    ret = R_TRUST_INVALID;
  }

  CertFreeCertificateContext (leaf);
  CertCloseStore (extra, 0);
  return ret;
}

static RTrustStore *
r_trust_system_new_win32 (void)
{
  RTrustStore * store;

  if ((store = r_mem_new0 (RTrustStore)) == NULL)
    return NULL;
  r_ref_init (store, r_trust_system_free);
  store->verify = r_trust_system_verify_win32;
  return store;
}
#endif /* R_OS_WIN32 */

#if defined (R_OS_DARWIN)
static SecCertificateRef
r_trust_darwin_cert_new (const RCryptoCert * cert)
{
  SecCertificateRef ret = NULL;
  CFDataRef data;
  ruint8 * der;
  rsize size;

  if ((der = r_crypto_cert_dup_data (cert, &size)) != NULL) {
    if ((data = CFDataCreate (NULL, der, (CFIndex) size)) != NULL) {
      ret = SecCertificateCreateWithData (NULL, data);
      CFRelease (data);
    }
    r_free (der);
  }

  return ret;
}

static RTrustResult
r_trust_system_verify_darwin (RTrustStore * base, RCryptoCert * const * chain,
    ruint count, ruint64 now, RX509ExtKeyUsage required_eku)
{
  CFMutableArrayRef certs;
  SecPolicyRef policy;
  SecTrustRef trust = NULL;
  CFErrorRef err = NULL;
  CFDateRef date;
  OSStatus st;
  RTrustResult ret = R_TRUST_UNTRUSTED;
  ruint i;
  (void) base;

  if ((certs = CFArrayCreateMutable (NULL, (CFIndex) count,
          &kCFTypeArrayCallBacks)) == NULL)
    return R_TRUST_INVALID;

  /* The chain is leaf first; SecTrust takes the leaf as element 0. */
  for (i = 0; i < count; i++) {
    SecCertificateRef cert;

    if ((cert = r_trust_darwin_cert_new (chain[i])) != NULL) {
      CFArrayAppendValue (certs, cert);
      CFRelease (cert);
    } else if (i == 0) {
      /* Without it the verdict would be about another one of the chain. */
      CFRelease (certs);
      return R_TRUST_INVALID;
    }
  }

  /* The SSL policy's server flag selects the server-auth EKU (client otherwise);
   * no hostname (the application's concern). NONE -> basic X.509 (any EKU). */
  if (required_eku == R_X509_EXT_KEY_USAGE_NONE)
    policy = SecPolicyCreateBasicX509 ();
  else
    policy = SecPolicyCreateSSL (
        required_eku != R_X509_EXT_KEY_USAGE_CLIENT_AUTH, NULL);
  if (policy == NULL) {
    CFRelease (certs);
    return R_TRUST_INVALID;
  }

  st = SecTrustCreateWithCertificates (certs, policy, &trust);
  CFRelease (policy);
  CFRelease (certs);
  if (st != errSecSuccess || trust == NULL)
    return R_TRUST_INVALID;

  /* Pin the evaluation time (CFAbsoluteTime is seconds since 2001-01-01). */
  date = CFDateCreate (NULL,
      (CFAbsoluteTime) ((double) now - kCFAbsoluteTimeIntervalSince1970));
  if (date == NULL) {
    CFRelease (trust);
    return R_TRUST_INVALID;
  }
  SecTrustSetVerifyDate (trust, date);
  CFRelease (date);

  /* The native verifier is coarse: trusted or not. */
  if (SecTrustEvaluateWithError (trust, &err))
    ret = R_TRUST_OK;
  else if (err != NULL)
    CFRelease (err);

  CFRelease (trust);
  return ret;
}

static RTrustStore *
r_trust_system_new_darwin (void)
{
  RTrustStore * store;

  if ((store = r_mem_new0 (RTrustStore)) == NULL)
    return NULL;
  r_ref_init (store, r_trust_system_free);
  store->verify = r_trust_system_verify_darwin;
  return store;
}
#endif /* R_OS_DARWIN */

#if defined (R_OS_ANDROID)
/* The app must hand rlib its JavaVM (typically from JNI_OnLoad) before the
 * system trust store can be used: Android exposes trust only through the Java
 * X509TrustManager, reached over JNI. */
static JavaVM * g__r_trust_jvm = NULL;

void
r_trust_store_set_java_vm (rpointer vm)
{
  g__r_trust_jvm = (JavaVM *) vm;
}

/* Wrap @der (DER bytes, @len long) as a java.security.cert.X509Certificate via
 * CertificateFactory; returns a local ref or NULL (with a pending exception). */
static jobject
r_trust_android_make_cert (JNIEnv * env, jobject cf, jmethodID gen,
    jclass bais_cls, jmethodID bais_ctor, const ruint8 * der, rsize len)
{
  jbyteArray bytes;
  jobject bais, cert;

  if ((bytes = (*env)->NewByteArray (env, (jsize) len)) == NULL)
    return NULL;
  (*env)->SetByteArrayRegion (env, bytes, 0, (jsize) len, (const jbyte *) der);
  if ((bais = (*env)->NewObject (env, bais_cls, bais_ctor, bytes)) == NULL) {
    (*env)->DeleteLocalRef (env, bytes);
    return NULL;
  }
  cert = (*env)->CallObjectMethod (env, cf, gen, bais);
  (*env)->DeleteLocalRef (env, bytes);
  (*env)->DeleteLocalRef (env, bais);
  return cert;
}

/* Delegate validation to the platform default X509TrustManager, which applies
 * the app's trust policy: the system anchors always, plus user / enterprise
 * anchors when the app's network security config opts in. The verify date can't
 * be pinned through this API, so @now is not honoured and the verdict is coarse
 * (trusted or not). A structural JNI failure fails closed. */
static RTrustResult
r_trust_system_verify_android (RTrustStore * base, RCryptoCert * const * chain,
    ruint count, ruint64 now, RX509ExtKeyUsage required_eku)
{
  JavaVM * vm = g__r_trust_jvm;
  JNIEnv * env = NULL;
  rboolean attached = FALSE;
  RTrustResult ret = R_TRUST_INVALID;
  jclass cf_cls, x509_cls, bais_cls, tmf_cls, x509tm_cls;
  jmethodID m, bais_ctor;
  jobject cf, tmf, x509tm = NULL;
  jobjectArray jchain, tms;
  jstring s;
  ruint i;
  jsize n, j;
  (void) base;
  (void) now;

  if (vm == NULL)
    return R_TRUST_INVALID;
  if ((*vm)->GetEnv (vm, (void **) &env, JNI_VERSION_1_6) == JNI_EDETACHED) {
    if ((*vm)->AttachCurrentThread (vm, &env, NULL) != JNI_OK)
      return R_TRUST_INVALID;
    attached = TRUE;
  }
  if (env == NULL)
    return R_TRUST_INVALID;
  if ((*env)->PushLocalFrame (env, (jsize) (count + 24)) != 0) {
    if ((*env)->ExceptionCheck (env)) (*env)->ExceptionClear (env);
    goto detach;
  }

  /* CertificateFactory cf = CertificateFactory.getInstance("X.509"); */
  if ((cf_cls = (*env)->FindClass (env, "java/security/cert/CertificateFactory")) == NULL) goto pop;
  if ((m = (*env)->GetStaticMethodID (env, cf_cls, "getInstance",
          "(Ljava/lang/String;)Ljava/security/cert/CertificateFactory;")) == NULL) goto pop;
  s = (*env)->NewStringUTF (env, "X.509");
  cf = (*env)->CallStaticObjectMethod (env, cf_cls, m, s);
  if ((*env)->ExceptionCheck (env) || cf == NULL) goto fail;
  if ((m = (*env)->GetMethodID (env, cf_cls, "generateCertificate",
          "(Ljava/io/InputStream;)Ljava/security/cert/Certificate;")) == NULL) goto pop;

  /* X509Certificate[] chain, leaf first, built from the DER inputs. */
  if ((x509_cls = (*env)->FindClass (env, "java/security/cert/X509Certificate")) == NULL) goto pop;
  if ((bais_cls = (*env)->FindClass (env, "java/io/ByteArrayInputStream")) == NULL) goto pop;
  if ((bais_ctor = (*env)->GetMethodID (env, bais_cls, "<init>", "([B)V")) == NULL) goto pop;
  if ((jchain = (*env)->NewObjectArray (env, (jsize) count, x509_cls, NULL)) == NULL) goto pop;
  for (i = 0; i < count; i++) {
    rsize derlen;
    ruint8 * der = r_crypto_cert_dup_data (chain[i], &derlen);
    jobject cert;
    if (der == NULL) goto pop;
    cert = r_trust_android_make_cert (env, cf, m, bais_cls, bais_ctor, der, derlen);
    r_free (der);
    if ((*env)->ExceptionCheck (env) || cert == NULL) goto fail;
    (*env)->SetObjectArrayElement (env, jchain, (jsize) i, cert);
    (*env)->DeleteLocalRef (env, cert);
  }

  /* The default TrustManagerFactory's first X509TrustManager carries the app's
   * trust policy (null KeyStore = platform default). */
  if ((tmf_cls = (*env)->FindClass (env, "javax/net/ssl/TrustManagerFactory")) == NULL) goto pop;
  if ((m = (*env)->GetStaticMethodID (env, tmf_cls, "getDefaultAlgorithm",
          "()Ljava/lang/String;")) == NULL) goto pop;
  s = (*env)->CallStaticObjectMethod (env, tmf_cls, m);
  if ((*env)->ExceptionCheck (env) || s == NULL) goto fail;
  if ((m = (*env)->GetStaticMethodID (env, tmf_cls, "getInstance",
          "(Ljava/lang/String;)Ljavax/net/ssl/TrustManagerFactory;")) == NULL) goto pop;
  tmf = (*env)->CallStaticObjectMethod (env, tmf_cls, m, s);
  if ((*env)->ExceptionCheck (env) || tmf == NULL) goto fail;
  if ((m = (*env)->GetMethodID (env, tmf_cls, "init", "(Ljava/security/KeyStore;)V")) == NULL) goto pop;
  (*env)->CallVoidMethod (env, tmf, m, NULL);
  if ((*env)->ExceptionCheck (env)) goto fail;
  if ((m = (*env)->GetMethodID (env, tmf_cls, "getTrustManagers",
          "()[Ljavax/net/ssl/TrustManager;")) == NULL) goto pop;
  tms = (*env)->CallObjectMethod (env, tmf, m);
  if ((*env)->ExceptionCheck (env) || tms == NULL) goto fail;
  if ((x509tm_cls = (*env)->FindClass (env, "javax/net/ssl/X509TrustManager")) == NULL) goto pop;
  n = (*env)->GetArrayLength (env, tms);
  for (j = 0; j < n; j++) {
    jobject tm = (*env)->GetObjectArrayElement (env, tms, j);
    if (tm != NULL && (*env)->IsInstanceOf (env, tm, x509tm_cls)) { x509tm = tm; break; }
    (*env)->DeleteLocalRef (env, tm);
  }
  if (x509tm == NULL) goto pop;

  /* checkServerTrusted / checkClientTrusted throws on an untrusted chain. The
   * authType is a placeholder (we are not in a handshake; the platform uses it
   * only for legacy chain cleaning). */
  if ((m = (*env)->GetMethodID (env, x509tm_cls,
          (required_eku == R_X509_EXT_KEY_USAGE_CLIENT_AUTH) ? "checkClientTrusted" : "checkServerTrusted",
          "([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V")) == NULL) goto pop;
  s = (*env)->NewStringUTF (env, "RSA");
  (*env)->CallVoidMethod (env, x509tm, m, jchain, s);
  ret = (*env)->ExceptionCheck (env) ? R_TRUST_UNTRUSTED : R_TRUST_OK;
  goto pop;

fail:
  ret = R_TRUST_UNTRUSTED;
pop:
  if ((*env)->ExceptionCheck (env))
    (*env)->ExceptionClear (env);
  (*env)->PopLocalFrame (env, NULL);
detach:
  if (attached)
    (*vm)->DetachCurrentThread (vm);
  return ret;
}

static RTrustStore *
r_trust_system_new_android (void)
{
  RTrustStore * store;

  /* Without a JavaVM there is no way to reach the trust manager; fail here, as
   * documented, rather than return a store that rejects every chain at verify. */
  if (g__r_trust_jvm == NULL)
    return NULL;

  if ((store = r_mem_new0 (RTrustStore)) == NULL)
    return NULL;
  r_ref_init (store, r_trust_system_free);
  store->verify = r_trust_system_verify_android;
  return store;
}
#endif /* R_OS_ANDROID */

RTrustStore *
r_trust_store_new_system (void)
{
#if defined (R_OS_WIN32)
  return r_trust_system_new_win32 ();
#elif defined (R_OS_DARWIN)
  return r_trust_system_new_darwin ();
#elif defined (R_OS_ANDROID)
  return r_trust_system_new_android ();
#elif defined (R_OS_UNIX)
  const ruint failures = r_mem_failures ();
  RTrustStore * store;
  const rchar * env;
  rssize added = 0;
  rsize i;

  if ((store = r_trust_store_new_certs ()) == NULL)
    return NULL;

  if ((env = r_getenv ("SSL_CERT_FILE")) != NULL) {
    added = r_trust_store_add_pem_file (store, env);
  } else if ((env = r_getenv ("SSL_CERT_DIR")) != NULL) {
    added = r_trust_store_add_dir (store, env);
  } else {
    for (i = 0; i < R_N_ELEMENTS (g__r_trust_system_bundles) && added <= 0; i++)
      added = r_trust_store_add_pem_file (store, g__r_trust_system_bundles[i]);
    for (i = 0; i < R_N_ELEMENTS (g__r_trust_system_dirs) && added <= 0; i++)
      added = r_trust_store_add_dir (store, g__r_trust_system_dirs[i]);
  }

  /* Some may be missing if there was no memory for something on the way. */
  if (added <= 0 || r_mem_failures () != failures) {
    r_trust_store_unref (store);
    return NULL;
  }
  return store;
#else
  return NULL;
#endif
}

/* --- pinned backend: SubjectPublicKeyInfo SHA-256 pins ------------------- */

typedef struct {
  RTrustStore base;
  RPtrArray * pins;         /* ruint8[R_TRUST_SPKI_PIN_SIZE] blobs */
} RTrustPinned;

/* Hash a certificate's SubjectPublicKeyInfo into @out; FALSE if the key can't
 * be exported. */
static rboolean
r_trust_cert_spki_sha256 (const RCryptoCert * cert,
    ruint8 out[R_TRUST_SPKI_PIN_SIZE])
{
  RCryptoKey * pk;
  RAsn1BinEncoder * enc;
  RMsgDigest * md;
  ruint8 * der;
  rsize dersize;
  rboolean ok = FALSE;

  if ((pk = r_crypto_cert_get_public_key (cert)) == NULL)
    return FALSE;
  if ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)) != NULL) {
    if (r_crypto_key_to_asn1 (pk, enc) == R_CRYPTO_OK &&
        (der = r_asn1_bin_encoder_get_data (enc, &dersize)) != NULL) {
      if ((md = r_msg_digest_new_sha256 ()) != NULL) {
        ok = r_msg_digest_update (md, der, dersize) &&
            r_msg_digest_get_data (md, out, R_TRUST_SPKI_PIN_SIZE, NULL);
        r_msg_digest_free (md);
      }
      r_free (der);
    }
    r_asn1_bin_encoder_unref (enc);
  }
  r_crypto_key_unref (pk);
  return ok;
}

static RTrustResult
r_trust_pinned_verify (RTrustStore * base, RCryptoCert * const * chain,
    ruint count, ruint64 now, RX509ExtKeyUsage required_eku)
{
  RTrustPinned * store = (RTrustPinned *) base;
  rsize np = r_ptr_array_size (store->pins);
  ruint8 spki[R_TRUST_SPKI_PIN_SIZE];
  rsize p;

  (void) count;
  (void) required_eku;          /* pinning authenticates the key directly */

  if (!r_trust_cert_time_valid (chain[0], now))
    return R_TRUST_EXPIRED;

  /* Only the leaf (chain[0]) is the certificate whose private key the peer
   * proves it holds; the rest of the chain is attacker-suppliable public data.
   * Matching a pin against a non-leaf certificate would let an attacker present
   * an unrelated leaf alongside the genuine pinned (public) certificate and be
   * trusted -- so pin strictly against the leaf. */
  if (r_trust_cert_spki_sha256 (chain[0], spki)) {
    for (p = 0; p < np; p++) {
      if (r_memcmp_ct (r_ptr_array_get (store->pins, p), spki,
              R_TRUST_SPKI_PIN_SIZE) == 0)
        return R_TRUST_OK;
    }
  }

  return R_TRUST_UNTRUSTED;
}

static void
r_trust_pinned_free (RTrustStore * base)
{
  RTrustPinned * store = (RTrustPinned *) base;
  r_ptr_array_unref (store->pins);
  r_free (store);
}

RTrustStore *
r_trust_store_new_pinned_spki (void)
{
  RTrustPinned * store;

  if ((store = r_mem_new0 (RTrustPinned)) == NULL)
    return NULL;
  r_ref_init (store, r_trust_pinned_free);
  store->base.verify = r_trust_pinned_verify;
  if ((store->pins = r_ptr_array_new ()) == NULL) {
    r_free (store);
    return NULL;
  }
  return &store->base;
}

rboolean
r_trust_store_add_spki_sha256 (RTrustStore * base,
    const ruint8 sha256[R_TRUST_SPKI_PIN_SIZE])
{
  RTrustPinned * store = (RTrustPinned *) base;
  ruint8 * pin;

  if (R_UNLIKELY (base == NULL || base->verify != r_trust_pinned_verify))
    return FALSE;
  if (R_UNLIKELY (sha256 == NULL))
    return FALSE;
  if ((pin = r_memdup (sha256, R_TRUST_SPKI_PIN_SIZE)) == NULL)
    return FALSE;

  if (r_ptr_array_add (store->pins, pin, r_free) == R_PTR_ARRAY_INVALID_IDX) {
    r_free (pin);
    return FALSE;
  }
  return TRUE;
}

rboolean
r_trust_store_pin_cert_spki (RTrustStore * base, const RCryptoCert * cert)
{
  ruint8 spki[R_TRUST_SPKI_PIN_SIZE];

  if (R_UNLIKELY (cert == NULL))
    return FALSE;
  if (!r_trust_cert_spki_sha256 (cert, spki))
    return FALSE;
  return r_trust_store_add_spki_sha256 (base, spki);
}
