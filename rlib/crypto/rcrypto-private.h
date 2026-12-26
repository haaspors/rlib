/* RLIB - Convenience library for useful things
 * Copyright (C) 2016-2017 Haakon Sporsheim <haakon.sporsheim@gmail.com>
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
#ifndef __R_CRYPTO_PRIVATE_H__
#define __R_CRYPTO_PRIVATE_H__

#if !defined(RLIB_COMPILATION)
#error "rcrypto-private.h should only be used internally in rlib!"
#endif

#include <rlib/rtypes.h>

#include <rlib/crypto/rhmac.h>
#include <rlib/crypto/rkey.h>
#include <rlib/crypto/rcert.h>
#include <rlib/crypto/rcipher.h>
#include <rlib/crypto/recurve.h>
#include <rlib/format/rasn1.h>

R_BEGIN_DECLS

/* Go into the element at @tlv, which has to be an @id with something in it. */
static inline rboolean
r_crypto_asn1_enter (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv, ruint8 id)
{
  return R_ASN1_BIN_TLV_IS_ID (tlv, id) && r_asn1_bin_decoder_into (dec, tlv) == R_ASN1_DECODER_OK;
}

/* Read what has to be an INTEGER. The parsers don't look at the class. */
static inline rboolean
r_crypto_asn1_read_i32 (const RAsn1BinTLV * tlv, rint32 * value)
{
  return R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_INTEGER) &&
      r_asn1_bin_tlv_parse_integer_i32 (tlv, value) == R_ASN1_DECODER_OK;
}

static inline rboolean
r_crypto_asn1_read_mpint (const RAsn1BinTLV * tlv, rmpint * value)
{
  return R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_INTEGER) &&
      r_asn1_bin_tlv_parse_integer_mpint (tlv, value) == R_ASN1_DECODER_OK;
}

typedef RCryptoResult (*RCryptoOperation) (const RCryptoKey * key, RPrng * prng,
    rconstpointer data, rsize size, rpointer, rsize * outsize);
typedef RCryptoResult (*RCryptoSign) (const RCryptoKey * key, RPrng * prng,
    RMsgDigestType mdtype, rconstpointer hash, rsize hashsize,
    rpointer, rsize * sigsize);
typedef RCryptoResult (*RCryptoVerify) (const RCryptoKey * key,
    RMsgDigestType mdtype, rconstpointer hash, rsize hashsize,
    rconstpointer sig, rsize sigsize);
typedef RCryptoResult (*RCryptoKeyExportAsn1) (const RCryptoKey * key, RAsn1BinEncoder * enc);
typedef RCryptoResult (*RCryptoCertExportAsn1) (const RCryptoCert * cert, RAsn1BinEncoder * enc);

typedef struct {
  RCryptoAlgorithm algo;
  const rchar * strtype;

  RCryptoOperation encrypt;
  RCryptoOperation decrypt;
  RCryptoSign sign;
  RCryptoVerify verify;
  RCryptoKeyExportAsn1 export;
  RCryptoKeyExportAsn1 export_public; /* the SubjectPublicKeyInfo, also of a private key */
} RCryptoAlgoInfo;

typedef struct RCryptoKeyBackend RCryptoKeyBackend;

struct RCryptoKey {
  RRef ref;
  RCryptoKeyType type;
  ruint bits;

  const RCryptoAlgoInfo * algo;
  const RCryptoKeyBackend * backend;
  rpointer state;
};

typedef struct {
  RMsgDigestType mdtype;
  RMsgDigestType mgf1;
  rsize saltlen;
} RRsaPssParams;

#define R_CRYPTO_CERT_HASH_SIZE   32

struct RCryptoCert {
  RRef ref;
  RCryptoCertType type;
  const rchar * strtype;

  RBuffer * certdata;     /* the certificate and no more, or NULL if it was dropped */
  ruint8 datahash[R_CRYPTO_CERT_HASH_SIZE]; /* SHA-256 of what was dropped */
  rboolean hashed;

  ruint64 valid_from;     /* unix timestamp */
  ruint64 valid_to;       /* unix timestamp */
  RCryptoKey * pk;

  RMsgDigestType signalgo;
  RCryptoAlgorithm signkey;     /* the type of key it takes, or R_CRYPTO_ALGO_TYPE_COUNT */
  rboolean signpss;       /* signed with RSASSA-PSS and these parameters */
  RRsaPssParams pss;
  ruint8 signhash[64];
  ruint8 * tbs;           /* raw TBSCertificate; kept only for PureEdDSA (no pre-hash) */
  rsize tbssize;
  ruint8 * sign;
  rsize signbits;

  RCryptoCertExportAsn1 export;
};

/* Whether both are of the same bytes. */
R_API_HIDDEN rboolean r_crypto_cert_is_same (const RCryptoCert * a, const RCryptoCert * b);

/* Whether @cert has a critical extension that isn't acted on, and mustn't be relied on for that
 * (RFC 5280 section 4.2). */
R_API_HIDDEN rboolean r_crypto_x509_cert_has_unprocessed (const RCryptoCert * cert);

/* Whether @cert has an extendedKeyUsage. It can be of purposes that RX509ExtKeyUsage lacks only. */
R_API_HIDDEN rboolean r_crypto_x509_cert_has_ext_key_usage (const RCryptoCert * cert);

/* Whether the names of @cert are ones that the nameConstraints of @ca let it issue for. It takes
 * from @budget about what there is to compare, and says no when there is nothing left of it. */
R_API_HIDDEN rboolean r_crypto_x509_cert_names_allowed (const RCryptoCert * cert,
    const RCryptoCert * ca, rsize * budget);

/* A digest that goes on from where md is. */
R_API_HIDDEN RMsgDigest * r_msg_digest_dup (const RMsgDigest * md);

#define R_HMAC_MAX_SIZE       64
#define R_HMAC_TLS_HDR_SIZE   13

/* The HMAC of the 13 bytes of header and the size bytes of data, in a time
 * that doesn't tell size. Only the total size of the data, the MAC and at
 * least one byte of padding after it is public. For SHA-1 and SHA-2, with a
 * key that isn't longer than the digest's block. */
R_API_HIDDEN rboolean r_hmac_tls_cbc (RHmac * hmac, const ruint8 * header,
    const ruint8 * data, rsize size, rsize total, ruint8 * out);

R_API_HIDDEN void r_crypto_key_destroy (RCryptoKey * key);
/* An ECPrivateKey, which has the curve itself (RFC 5915) if that is given as
 * R_ECURVE_ID_NONE. */
R_API_HIDDEN RCryptoKey * r_ecc_priv_key_new_from_asn1 (RAsn1BinDecoder * dec,
    RAsn1BinTLV * tlv, REcurveID curve, rboolean is_ecdh);
/* A DSA private key from its domain parameters and x alone; y is computed.
 * Returns NULL unless x is in [1, q-1], and for a key that takes too long to use. */
R_API_HIDDEN RCryptoKey * r_dsa_priv_key_new_from_x (const rmpint * p,
    const rmpint * q, const rmpint * g, const rmpint * x);
/* The same for DH. Returns NULL unless x is in [1, p-2] and y in [2, p-2], and for a p of
 * more than R_DH_MAX_P_BITS.
 * With the q of an X9.42 key, x has to be in [1, q-1]. */
R_API_HIDDEN RCryptoKey * r_dh_priv_key_new_from_x (const rmpint * p,
    const rmpint * g, const rmpint * q, const rmpint * x);
/* An X9.42 public key. Returns NULL unless q is in [2, p-1]. */
R_API_HIDDEN RCryptoKey * r_dh_pub_key_new_with_q (const rmpint * p,
    const rmpint * g, const rmpint * q, const rmpint * y);
/* The parameters after id-RSASSA-PSS (RFC 4055 section 3.1). dec is at the OID, and goes to
 * what follows the AlgorithmIdentifier. mdtype is NONE if there are none. */
R_API_HIDDEN rboolean r_rsa_pss_params_read (RAsn1BinDecoder * dec,
    RAsn1BinTLV * tlv, RRsaPssParams * pss);
/* The whole AlgorithmIdentifier. */
R_API_HIDDEN rboolean r_rsa_pss_params_write (RAsn1BinEncoder * enc,
    const RRsaPssParams * pss);
/* Make an RSA key one of id-RSASSA-PSS, which does nothing else. With an mdtype it takes
 * these parameters only, and a salt that is at least as long. */
R_API_HIDDEN void r_rsa_key_set_pss (RCryptoKey * key, const RRsaPssParams * pss);
/* NULL for a key that isn't one of id-RSASSA-PSS. */
R_API_HIDDEN const RRsaPssParams * r_rsa_key_get_pss (const RCryptoKey * key);
R_API_HIDDEN void r_crypto_cert_destroy (RCryptoCert * cert);

/* Whether the crypto backend can do this. OpenSSL's configuration may leave
 * algorithms out and can change while running, so the answer isn't kept.
 * The curve must be one that rlib has. */
R_API_HIDDEN rboolean r_crypto_cipher_is_available (const RCryptoCipherInfo * info);
R_API_HIDDEN rboolean r_msg_digest_type_is_available (RMsgDigestType type);
R_API_HIDDEN rboolean r_xdh_curve_is_available (REcurveID curve);
R_API_HIDDEN rboolean r_ecdh_curve_is_available (REcurveID curve);
R_API_HIDDEN rboolean r_dh_is_available (void);
R_API_HIDDEN rboolean r_ed25519_is_available (void);
R_API_HIDDEN rboolean r_ed448_is_available (void);

R_API_HIDDEN extern const RCryptoCipherInfo g__r_crypto_null_cipher;
R_API_HIDDEN extern const RCryptoCipherInfo g__r_crypto_cipher_aes_128_ecb;
R_API_HIDDEN extern const RCryptoCipherInfo g__r_crypto_cipher_aes_192_ecb;
R_API_HIDDEN extern const RCryptoCipherInfo g__r_crypto_cipher_aes_256_ecb;
R_API_HIDDEN extern const RCryptoCipherInfo g__r_crypto_cipher_aes_128_cbc;
R_API_HIDDEN extern const RCryptoCipherInfo g__r_crypto_cipher_aes_192_cbc;
R_API_HIDDEN extern const RCryptoCipherInfo g__r_crypto_cipher_aes_256_cbc;
R_API_HIDDEN extern const RCryptoCipherInfo g__r_crypto_cipher_aes_128_ctr;
R_API_HIDDEN extern const RCryptoCipherInfo g__r_crypto_cipher_aes_192_ctr;
R_API_HIDDEN extern const RCryptoCipherInfo g__r_crypto_cipher_aes_256_ctr;
R_API_HIDDEN extern const RCryptoCipherInfo g__r_crypto_cipher_aes_128_cfb;
R_API_HIDDEN extern const RCryptoCipherInfo g__r_crypto_cipher_aes_192_cfb;
R_API_HIDDEN extern const RCryptoCipherInfo g__r_crypto_cipher_aes_256_cfb;
R_API_HIDDEN extern const RCryptoCipherInfo g__r_crypto_cipher_aes_128_ofb;
R_API_HIDDEN extern const RCryptoCipherInfo g__r_crypto_cipher_aes_192_ofb;
R_API_HIDDEN extern const RCryptoCipherInfo g__r_crypto_cipher_aes_256_ofb;
R_API_HIDDEN extern const RCryptoCipherInfo g__r_crypto_cipher_aes_128_gcm;
R_API_HIDDEN extern const RCryptoCipherInfo g__r_crypto_cipher_aes_192_gcm;
R_API_HIDDEN extern const RCryptoCipherInfo g__r_crypto_cipher_aes_256_gcm;
R_API_HIDDEN extern const RCryptoCipherInfo g__r_crypto_cipher_aes_128_ccm;
R_API_HIDDEN extern const RCryptoCipherInfo g__r_crypto_cipher_aes_192_ccm;
R_API_HIDDEN extern const RCryptoCipherInfo g__r_crypto_cipher_aes_256_ccm;

R_API_HIDDEN extern const RCryptoCipherInfo g__r_crypto_cipher_chacha20;
R_API_HIDDEN extern const RCryptoCipherInfo g__r_crypto_cipher_chacha20_poly1305;

/* Hides from the compiler that v is a mask, or it may branch on it. */
static inline ruint32
r_ct_u32_barrier (ruint32 v)
{
#if defined (__GNUC__)
  __asm__ ("" : "+r" (v));
#endif
  return v;
}

/* Branchless u32 equality: 0xFFFFFFFF if a == b, 0 otherwise.
 *
 *   x = a ^ b           is zero iff a == b
 *   y = x | (-x)        top bit set iff x != 0 (one of x or -x is non-zero
 *                       and has bit 31 set when interpreted as unsigned)
 *   d = y >> 31         maps to 0 (equal) or 1 (different)
 *   d - 1               wraps unsigned: 0xFFFFFFFF for equal, 0 for different
 *
 * No branches, no data-dependent timing. */
static inline ruint32
r_ct_u32_eq (ruint32 a, ruint32 b)
{
  ruint32 x = a ^ b;
  return r_ct_u32_barrier (((x | ((~x) + 1u)) >> 31) - 1u);
}

/* Branchless u32 comparison: 0xFFFFFFFF if a < b, 0 otherwise. The top bit
 * of a - b is the borrow, unless the top bits of a and b differ. */
static inline ruint32
r_ct_u32_lt (ruint32 a, ruint32 b)
{
  return r_ct_u32_barrier (0u - ((a ^ ((a ^ b) | ((a - b) ^ b))) >> 31));
}

/* Same shape, treating a single byte as a 32-bit value for mask
 * width. Returns 0xFFFFFFFF if a == b, 0 otherwise. */
static inline ruint32
r_ct_byte_eq (ruint8 a, ruint8 b)
{
  return r_ct_u32_eq ((ruint32)a, (ruint32)b);
}

/* Branchless u32 select: mask is the all-ones / all-zeros output of
 * one of the r_ct_*_eq helpers. */
static inline ruint32
r_ct_u32_select (ruint32 mask, ruint32 t, ruint32 f)
{
  return (mask & t) | ((~mask) & f);
}

R_END_DECLS

#endif /* __R_CRYPTO_PRIVATE_H__ */

