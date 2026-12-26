/* RLIB - Convenience library for useful things
 * Copyright (C) 2016  Haakon Sporsheim <haakon.sporsheim@gmail.com>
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
#include "rcrypto-private.h"
#include <rlib/crypto/rpem.h>

#include <rlib/crypto/raes.h>
#include <rlib/crypto/rcipher.h>
#include <rlib/crypto/rkdf.h>
#include <rlib/crypto/rdh.h>
#include <rlib/crypto/rdsa.h>
#include <rlib/crypto/rrsa.h>
#include <rlib/crypto/rx509.h>

#include <rlib/format/roid.h>

#include <rlib/charset/rascii.h>

#include <rlib/rmem.h>
#include <rlib/crypto/rmsgdigest.h>
#include <rlib/rstr.h>
#include <rlib/rbase64.h>

#define R_PEM_BEGIN_START     "-----BEGIN "
#define R_PEM_BEGIN_END       "-----"
#define R_PEM_END_START       "-----END "
#define R_PEM_END_END         "-----"

#define R_PEM_CERTIFICATE     "CERTIFICATE"
#define R_PEM_CRL             "X509 CRL"
#define R_PEM_CSR             "CERTIFICATE REQUEST"
#define R_PEM_PUBKEY          "PUBLIC KEY"
#define R_PEM_PRIVKEY         "PRIVATE KEY"
#define R_PEM_DSAPRIVKEY      "DSA PRIVATE KEY"
#define R_PEM_RSAPRIVKEY      "RSA PRIVATE KEY"
#define R_PEM_ENCPRIVKEY      "ENCRYPTED PRIVATE KEY"
#define R_PEM_ECPRIVKEY       "EC PRIVATE KEY"

#define R_PEM_BEGIN_PUBKEY    R_PEM_BEGIN_START R_PEM_PUBKEY R_PEM_BEGIN_END "\n"
#define R_PEM_END_PUBKEY      R_PEM_END_START   R_PEM_PUBKEY R_PEM_END_END   "\n"
#define R_PEM_BEGIN_CERT      R_PEM_BEGIN_START R_PEM_CERTIFICATE R_PEM_BEGIN_END "\n"
#define R_PEM_END_CERT        R_PEM_END_START   R_PEM_CERTIFICATE R_PEM_END_END   "\n"

/* Pick the PEM block label that matches what r_crypto_key_to_asn1 emits
 * for this key. RSA / DSA private exports are already in the
 * "<algo>PrivateKey" raw SEQUENCE shape the matching BEGIN labels expect;
 * the rest is PKCS#8, which DH gets wrapped in below, under the generic label. */
static const rchar *
r_pem_priv_key_label (const RCryptoKey * key)
{
  if (r_crypto_key_get_type (key) != R_CRYPTO_PRIVATE_KEY)
    return NULL;

  switch (r_crypto_key_get_algo (key)) {
    case R_CRYPTO_ALGO_RSA: return r_rsa_key_get_pss (key) != NULL ? R_PEM_PRIVKEY : R_PEM_RSAPRIVKEY;
    case R_CRYPTO_ALGO_DSA: return R_PEM_DSAPRIVKEY;
    case R_CRYPTO_ALGO_DH:
    case R_CRYPTO_ALGO_ECDSA:
    case R_CRYPTO_ALGO_ECDH:
    case R_CRYPTO_ALGO_ED25519:
    case R_CRYPTO_ALGO_ED448:
                            return R_PEM_PRIVKEY;
    default:                return NULL;
  }
}

/* Build PKCS#8 PrivateKeyInfo for a DH key:
 *   SEQUENCE {
 *     INTEGER version,
 *     AlgorithmIdentifier { dhKeyAgreement, DHParameter { p, g } } or
 *       { dhpublicnumber, DomainParameters { p, g, q } },
 *     OCTET STRING containing INTEGER x
 *   } */
static ruint8 *
r_pem_encode_dh_priv_pkcs8 (const RCryptoKey * key, rsize * outsize)
{
  const ruint8 seq = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE);
  const ruint8 octet = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_PRIMITIVE, R_ASN1_ID_OCTET_STRING);
  RAsn1BinEncoder * enc;
  ruint8 * ret = NULL;
  rmpint p, g, q, x;
  rboolean x942;

  if ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)) == NULL)
    return NULL;

  r_mpint_init (&p);
  r_mpint_init (&g);
  r_mpint_init (&q);
  r_mpint_init_secure (&x);
  x942 = r_dh_pub_key_get_q (key, &q);
  if (!r_mpint_isoom (&q) && r_dh_pub_key_get_p (key, &p) && r_dh_pub_key_get_g (key, &g) &&
      r_dh_priv_key_get_x (key, &x) &&
      r_asn1_bin_encoder_begin_constructed (enc, seq, 0) == R_ASN1_ENCODER_OK &&
      r_asn1_bin_encoder_add_integer_i32 (enc, 0) == R_ASN1_ENCODER_OK &&
      r_asn1_bin_encoder_begin_constructed (enc, seq, 0) == R_ASN1_ENCODER_OK &&
      (x942 ? r_asn1_bin_encoder_add_oid_rawsz (enc, R_X9_42_OID_DH_PUBLIC_NUMBER) :
       r_asn1_bin_encoder_add_oid_rawsz (enc, R_RSA_OID_DH_KEY_AGREEMENT)) == R_ASN1_ENCODER_OK &&
      r_asn1_bin_encoder_begin_constructed (enc, seq, 0) == R_ASN1_ENCODER_OK &&
      r_asn1_bin_encoder_add_integer_mpint (enc, &p) == R_ASN1_ENCODER_OK &&
      r_asn1_bin_encoder_add_integer_mpint (enc, &g) == R_ASN1_ENCODER_OK &&
      (!x942 || r_asn1_bin_encoder_add_integer_mpint (enc, &q) == R_ASN1_ENCODER_OK) &&
      r_asn1_bin_encoder_end_constructed (enc) == R_ASN1_ENCODER_OK &&
      r_asn1_bin_encoder_end_constructed (enc) == R_ASN1_ENCODER_OK &&
      r_asn1_bin_encoder_begin_constructed (enc, octet, 0) == R_ASN1_ENCODER_OK &&
      r_asn1_bin_encoder_add_integer_mpint (enc, &x) == R_ASN1_ENCODER_OK &&
      r_asn1_bin_encoder_end_constructed (enc) == R_ASN1_ENCODER_OK &&
      r_asn1_bin_encoder_end_constructed (enc) == R_ASN1_ENCODER_OK)
    ret = r_asn1_bin_encoder_get_data (enc, outsize);

  r_mpint_clear (&p);
  r_mpint_clear (&g);
  r_mpint_clear (&q);
  r_mpint_clear (&x);
  r_asn1_bin_encoder_unref (enc);
  return ret;
}

/* PKCS#8 for a key of id-RSASSA-PSS, whose RSAPrivateKey doesn't say so. */
static ruint8 *
r_pem_encode_rsa_pss_priv_pkcs8 (const RCryptoKey * key, rsize * outsize)
{
  const ruint8 seq = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE);
  RAsn1BinEncoder * enc;
  ruint8 * ret = NULL;

  if ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)) == NULL)
    return NULL;

  if (r_asn1_bin_encoder_begin_constructed (enc, seq, 0) == R_ASN1_ENCODER_OK &&
      r_asn1_bin_encoder_add_integer_i32 (enc, 0) == R_ASN1_ENCODER_OK &&
      r_rsa_pss_params_write (enc, r_rsa_key_get_pss (key)) &&
      r_asn1_bin_encoder_begin_octet_string (enc, 0) == R_ASN1_ENCODER_OK &&
      r_crypto_key_to_asn1 (key, enc) == R_CRYPTO_OK &&
      r_asn1_bin_encoder_end_octet_string (enc) == R_ASN1_ENCODER_OK &&
      r_asn1_bin_encoder_end_constructed (enc) == R_ASN1_ENCODER_OK)
    ret = r_asn1_bin_encoder_get_data (enc, outsize);

  r_asn1_bin_encoder_unref (enc);
  return ret;
}

/* Marshal the private key to its over-the-wire DER form, applying the
 * PKCS#8 wrap only where the algo doesn't have a self-contained raw
 * private-key block (DH and RSASSA-PSS). */
static ruint8 *
r_pem_encode_priv_key (const RCryptoKey * key, rsize * outsize)
{
  RAsn1BinEncoder * enc;
  ruint8 * buf;

  if (r_crypto_key_get_algo (key) == R_CRYPTO_ALGO_DH)
    return r_pem_encode_dh_priv_pkcs8 (key, outsize);
  if (r_rsa_key_get_pss (key) != NULL)
    return r_pem_encode_rsa_pss_priv_pkcs8 (key, outsize);

  if ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)) == NULL)
    return NULL;
  if (r_crypto_key_to_asn1 (key, enc) != R_CRYPTO_OK) {
    r_asn1_bin_encoder_unref (enc);
    return NULL;
  }
  buf = r_asn1_bin_encoder_get_data (enc, outsize);
  r_asn1_bin_encoder_unref (enc);
  return buf;
}

struct RPemParser {
  RRef ref;

  RMemFile * file;
  const rchar * data;
  rsize size;

  rsize offset;
};

typedef enum {
  R_PEM_LEGACY_CIPHER_NONE = 0,
  R_PEM_LEGACY_CIPHER_AES_128_CBC,
  R_PEM_LEGACY_CIPHER_AES_192_CBC,
  R_PEM_LEGACY_CIPHER_AES_256_CBC
} RPemLegacyCipher;

struct RPemBlock {
  RRef ref;

  RPemParser * parser;
  const rchar * begline, * blob, * base64, * endline, * eob;
  RPemType type;
  rchar * label;

  /* RFC 1421-style legacy headers ("Proc-Type: 4,ENCRYPTED" +
   * "DEK-Info: <cipher>,<hex-iv>") parsed from between the BEGIN line
   * and the base64 blob. */
  rboolean legacy_encrypted;    /* also when the cipher is NONE, as it isn't a known one */
  RPemLegacyCipher legacy_cipher;
  ruint8 iv[16];
  rsize iv_size;
};


RPemParser *
r_pem_parser_new_from_file (const rchar * filename)
{
  RPemParser * ret;
  RMemFile * file;

  if ((file = r_mem_file_new (filename, R_MEM_PROT_READ, FALSE)) != NULL) {
    ret = r_pem_parser_new_from_memfile (file);
    r_mem_file_unref (file);
  } else {
    ret = NULL;
  }

  return ret;
}

static void
r_pem_parser_free (RPemParser * parser)
{
  if (parser->file != NULL)
    r_mem_file_unref (parser->file);

  r_free (parser);
}

RPemParser *
r_pem_parser_new_from_memfile (RMemFile * file)
{
  RPemParser * ret;

  if (R_UNLIKELY (file == NULL))
    return NULL;

  if ((ret = r_mem_new (RPemParser))) {
    r_ref_init (ret, r_pem_parser_free);
    ret->file = r_mem_file_ref (file);
    ret->data = (const rchar *)r_mem_file_get_mem (file);
    ret->size = r_mem_file_get_size (file);
    ret->offset = 0;
  }

  return ret;
}

RPemParser *
r_pem_parser_new (const rchar * data, rssize size)
{
  RPemParser * ret;

  if (R_UNLIKELY (data == NULL)) return NULL;
  if (size < 0) size = r_strlen (data);
  if (R_UNLIKELY (size < 32)) return NULL;

  if ((ret = r_mem_new (RPemParser))) {
    r_ref_init (ret, r_pem_parser_free);
    ret->file = NULL;
    ret->data = data;
    ret->size = (rsize)size;
    ret->offset = 0;
  }

  return ret;
}

void
r_pem_parser_reset (RPemParser * parser)
{
  parser->offset = 0;
}

static RPemType
r_pem_type_from_label (const rchar * label)
{
  if (r_str_equals (label, R_PEM_CERTIFICATE))
    return R_PEM_TYPE_CERTIFICATE;
  else if (r_str_equals (label, R_PEM_CRL))
    return R_PEM_TYPE_CERTIFICATE_LIST;
  else if (r_str_equals (label, R_PEM_CSR))
    return R_PEM_TYPE_CERTIFICATE_REQUEST;
  else if (r_str_equals (label, R_PEM_PUBKEY))
    return R_PEM_TYPE_PUBLIC_KEY;
  else if (r_str_equals (label, R_PEM_DSAPRIVKEY))
    return R_PEM_TYPE_DSA_PRIVATE_KEY;
  else if (r_str_equals (label, R_PEM_RSAPRIVKEY))
    return R_PEM_TYPE_RSA_PRIVATE_KEY;
  else if (r_str_equals (label, R_PEM_PRIVKEY))
    return R_PEM_TYPE_PRIVATE_KEY;
  else if (r_str_equals (label, R_PEM_ENCPRIVKEY))
    return R_PEM_TYPE_ENCRYPTED_PRIVATE_KEY;
  else if (r_str_equals (label, R_PEM_ECPRIVKEY))
    return R_PEM_TYPE_EC_PRIVATE_KEY;

  return R_PEM_TYPE_UNKNOWN;
}

static void
r_pem_block_free (RPemBlock * block)
{
  r_pem_parser_unref (block->parser);
  r_free (block->label);
  r_free (block);
}

static RPemLegacyCipher
r_pem_legacy_cipher_from_str (const rchar * s, rsize size)
{
  if (size == 11 && r_memcmp (s, "AES-128-CBC", 11) == 0)
    return R_PEM_LEGACY_CIPHER_AES_128_CBC;
  if (size == 11 && r_memcmp (s, "AES-192-CBC", 11) == 0)
    return R_PEM_LEGACY_CIPHER_AES_192_CBC;
  if (size == 11 && r_memcmp (s, "AES-256-CBC", 11) == 0)
    return R_PEM_LEGACY_CIPHER_AES_256_CBC;
  return R_PEM_LEGACY_CIPHER_NONE;
}

static rsize
r_pem_legacy_cipher_keysize (RPemLegacyCipher c)
{
  switch (c) {
    case R_PEM_LEGACY_CIPHER_AES_128_CBC: return 16;
    case R_PEM_LEGACY_CIPHER_AES_192_CBC: return 24;
    case R_PEM_LEGACY_CIPHER_AES_256_CBC: return 32;
    default: return 0;
  }
}

static const rchar *
r_pem_skip_blanks (const rchar * p, const rchar * end)
{
  while (p < end && (*p == ' ' || *p == '\t')) p++;
  return p;
}

/* What follows the end of a line at @p, or NULL if there is none. Blanks may come before it. */
static const rchar *
r_pem_skip_eol (const rchar * p, const rchar * end)
{
  p = r_pem_skip_blanks (p, end);
  if (p < end && *p == '\r')
    return p + 1 < end && p[1] == '\n' ? p + 2 : p + 1;
  return p < end && *p == '\n' ? p + 1 : NULL;
}

/* Parse the optional "Proc-Type: 4,ENCRYPTED" + "DEK-Info: <cipher>,<hex IV>"
 * headers immediately following the BEGIN line.  Advances `*blob` past the
 * headers (including the blank separator line) on success. */
static void
r_pem_parse_legacy_headers (RPemBlock * block, const rchar ** blob,
    const rchar * end)
{
  const rchar * p = *blob, * eol;

  block->legacy_encrypted = FALSE;
  block->legacy_cipher = R_PEM_LEGACY_CIPHER_NONE;
  block->iv_size = 0;

  /* "Proc-Type: 4,ENCRYPTED" */
  if (end - p < 22 || r_memcmp (p, "Proc-Type:", 10) != 0)
    return;
  p = r_pem_skip_blanks (p + 10, end);
  if (end - p < 11 || r_memcmp (p, "4,ENCRYPTED", 11) != 0)
    return;
  if ((p = r_pem_skip_eol (p + 11, end)) == NULL)
    return;
  block->legacy_encrypted = TRUE;

  /* "DEK-Info: AES-NNN-CBC,<hex IV>" */
  if (end - p < 10 || r_memcmp (p, "DEK-Info:", 9) != 0)
    return;
  p = r_pem_skip_blanks (p + 9, end);
  for (eol = p; eol < end && !r_ascii_isspace (*eol);) eol++;
  {
    const rchar * comma;
    RPemLegacyCipher cipher;
    rsize hex_size, raw_size, i;

    if ((comma = r_strnchr (p, ',', eol - p)) == NULL)
      return;
    if ((cipher = r_pem_legacy_cipher_from_str (p, comma - p)) ==
        R_PEM_LEGACY_CIPHER_NONE)
      return;
    hex_size = (rsize) (eol - (comma + 1));
    if ((hex_size & 1) != 0 || hex_size / 2 > sizeof (block->iv))
      return;
    raw_size = hex_size / 2;
    for (i = 0; i < raw_size; i++) {
      rint8 hi = r_ascii_xdigit_value (comma[1 + i * 2]);
      rint8 lo = r_ascii_xdigit_value (comma[1 + i * 2 + 1]);
      if (hi < 0 || lo < 0) return;
      block->iv[i] = (ruint8) ((hi << 4) | lo);
    }
    block->iv_size = raw_size;
    block->legacy_cipher = cipher;
  }

  /* Its end, and the blank separator line. */
  if ((p = r_pem_skip_eol (eol, end)) == NULL || (p = r_pem_skip_eol (p, end)) == NULL) {
    block->legacy_cipher = R_PEM_LEGACY_CIPHER_NONE;
    block->iv_size = 0;
    return;
  }

  *blob = p;
}

static const rchar *
r_pem_find_begin (const rchar * p, const rchar * end)
{
  return r_str_ptr_of_str (p, end - p, R_PEM_BEGIN_START, sizeof (R_PEM_BEGIN_START) - 1);
}

RPemBlock *
r_pem_parser_next_block (RPemParser * parser)
{
  RPemBlock * ret = NULL;

  const rchar * dataend, * beg, * next, * lbl, * eol, * begend, * body, * end = NULL;
  rchar * label = NULL, * endstr;

  if (parser->offset >= parser->size)
    return NULL;

  dataend = parser->data + parser->size;
  next = r_pem_find_begin (parser->data + parser->offset, dataend);
  /* A block that has no end doesn't take the next one with it. */
  do {
    const rchar * limit = dataend;

    if ((beg = next) == NULL) {
      parser->offset = parser->size;
      return NULL;
    }
    lbl = beg + sizeof (R_PEM_BEGIN_START) - 1;
    /* The next one can begin with the dashes that this one ends with. */
    if ((next = r_pem_find_begin (lbl, dataend)) != NULL)
      limit = next + sizeof (R_PEM_END_END) - 1;

    for (eol = lbl; eol < limit && *eol != '\r' && *eol != '\n';) eol++;
    if ((begend = r_str_ptr_of_str (lbl, eol - lbl,
            R_PEM_BEGIN_END, sizeof (R_PEM_BEGIN_END) - 1)) == NULL)
      continue;

    if ((label = r_strndup (lbl, begend - lbl)) == NULL)
      return NULL;
    if ((endstr = r_strprintf (R_PEM_END_START"%s"R_PEM_END_END, label)) == NULL) {
      r_free (label);
      return NULL;
    }
    body = begend + sizeof (R_PEM_BEGIN_END) - 1;
    if ((end = r_str_ptr_of_str (body, limit - body, endstr, -1)) == NULL)
      r_free (label);
    r_free (endstr);
  } while (end == NULL);

  parser->offset = RPOINTER_TO_SIZE (end - parser->data) +
    sizeof (R_PEM_END_START)-1 + (begend - lbl) + sizeof (R_PEM_END_END)-1;
  if ((ret = r_mem_new (RPemBlock)) != NULL) {
    r_ref_init (ret, r_pem_block_free);
    ret->parser = r_pem_parser_ref (parser);
    ret->label = label;
    ret->type = r_pem_type_from_label (label);
    ret->begline = beg;
    ret->endline = end;
    ret->eob = &parser->data[parser->offset];

    ret->blob = body;
    while (r_ascii_isspace (*ret->blob)) ret->blob++;

    ret->base64 = ret->blob;
    r_pem_parse_legacy_headers (ret, &ret->base64, ret->endline);
  } else {
    r_free (label);
  }

  while (parser->offset < parser->size &&
      r_ascii_isspace (parser->data[parser->offset])) {
    parser->offset++;
  }

  return ret;
}

RPemType
r_pem_block_get_type (RPemBlock * block)
{
  return block->type;
}

rboolean
r_pem_block_is_encrypted (RPemBlock * block)
{
  if (R_UNLIKELY (block == NULL)) return FALSE;
  return block->type == R_PEM_TYPE_ENCRYPTED_PRIVATE_KEY || block->legacy_encrypted;
}

rboolean
r_pem_block_is_key (RPemBlock * block)
{
  return block->type >= R_PEM_TYPE_KEY_START
      && block->type <= R_PEM_TYPE_KEY_END;
}

rsize
r_pem_block_get_blob_size (RPemBlock * block)
{
  return block->endline - block->blob;
}

rsize
r_pem_block_get_base64_size (RPemBlock * block)
{
  return block->endline - block->base64;
}

rchar *
r_pem_block_get_base64 (RPemBlock * block, rsize * size)
{
  rsize s = r_pem_block_get_base64_size (block);
  rchar * ret;

  /* There can be a NUL in it. */
  if ((ret = r_malloc (s + 1)) != NULL) {
    r_memcpy (ret, block->base64, s);
    ret[s] = 0;
    if (size != NULL)
      *size = s;
  }
  return ret;
}

ruint8 *
r_pem_block_decode_base64 (RPemBlock * block, rsize * size)
{
  rsize s = r_pem_block_get_base64_size (block);
  return r_base64_decode_dup (block->base64, s, size);
}

RAsn1BinDecoder *
r_pem_block_get_asn1_decoder (RPemBlock * block)
{
  RAsn1BinDecoder * ret = NULL;
  ruint8 * data;
  rsize size;

  if ((data = r_pem_block_decode_base64 (block, &size)) != NULL) {
    if ((ret = r_asn1_bin_decoder_new_with_data (R_ASN1_BER, data, size)) == NULL)
      r_free (data);
  }

  return ret;
}

/* OpenSSL's EVP_BytesToKey with count=1 and MD5 -- the KDF used by
 * "Proc-Type/DEK-Info" encrypted PEM keys.  Salt is the first 8 bytes
 * of the IV from the DEK-Info header. */
static rboolean
r_pem_legacy_bytes_to_key (const ruint8 * passphrase, rsize ppsize,
    const ruint8 * salt, ruint8 * key, rsize keysize)
{
  RMsgDigest * md;
  ruint8 d[16];           /* MD5 produces 16 bytes per round */
  rsize off = 0, used;
  rboolean ret = TRUE;

  if (R_UNLIKELY (passphrase == NULL || salt == NULL || key == NULL))
    return FALSE;

  while (ret && off < keysize) {
    ret = (md = r_md5_new ()) != NULL &&
      (off == 0 || r_msg_digest_update (md, d, sizeof (d))) &&
      r_msg_digest_update (md, passphrase, ppsize) &&
      r_msg_digest_update (md, salt, 8) &&
      r_msg_digest_get_data (md, d, sizeof (d), NULL);
    r_msg_digest_free (md);
    if (ret) {
      used = MIN (sizeof (d), keysize - off);
      r_memcpy (key + off, d, used);
      off += used;
    }
  }
  r_memclear_secure (d, sizeof (d));
  if (!ret)
    r_memclear_secure (key, off);
  return ret;
}

static ruint8 *
r_pem_decrypt_legacy (RPemBlock * block, const ruint8 * passphrase, rsize ppsize,
    ruint8 * cipherbuf, rsize cipherbufsize, rsize * out_size)
{
  ruint8 key[32];
  ruint8 iv[16];
  RCryptoCipher * cipher;
  ruint8 pad;
  rsize keysize;

  if (block->legacy_cipher == R_PEM_LEGACY_CIPHER_NONE)
    return NULL;
  if (block->iv_size != 16)            /* AES block size; salt = iv[0..7] */
    return NULL;
  if (cipherbufsize == 0 || (cipherbufsize & 0xf) != 0)
    return NULL;                       /* must be a multiple of 16 */

  keysize = r_pem_legacy_cipher_keysize (block->legacy_cipher);
  if (!r_pem_legacy_bytes_to_key (passphrase, ppsize, block->iv, key, keysize))
    return NULL;

  r_memcpy (iv, block->iv, sizeof (iv));
  cipher = r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_CBC,
      (ruint) keysize * 8, key);
  r_memclear_secure (key, sizeof (key));
  if (cipher == NULL)
    return NULL;

  if (r_crypto_cipher_decrypt (cipher, cipherbuf, cipherbufsize,
        cipherbuf, iv, sizeof (iv)) != R_CRYPTO_CIPHER_OK) {
    r_crypto_cipher_unref (cipher);
    return NULL;
  }
  r_crypto_cipher_unref (cipher);

  /* PKCS#5/PKCS#7 padding: last byte is the pad length (1..16). */
  pad = cipherbuf[cipherbufsize - 1];
  if (pad == 0 || pad > 16 || pad > cipherbufsize)
    return NULL;
  /* Verify all padding bytes equal pad (constant-time isn't critical here:
   * a wrong passphrase yields random plaintext, the ASN.1 parser fails too). */
  {
    rsize i;
    for (i = cipherbufsize - pad; i < cipherbufsize; i++) {
      if (cipherbuf[i] != pad)
        return NULL;
    }
  }
  *out_size = cipherbufsize - pad;
  return cipherbuf;
}

/* Map a PBKDF2 PRF AlgorithmIdentifier OID (tlv at the OID) to a digest. */
static rboolean
r_pem_pbes2_prf_md (const RAsn1BinTLV * tlv, RMsgDigestType * md)
{
  if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_RSA_OID_HMAC_WITH_SHA1))
    *md = R_MSG_DIGEST_TYPE_SHA1;
  else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_RSA_OID_HMAC_WITH_SHA224))
    *md = R_MSG_DIGEST_TYPE_SHA224;
  else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_RSA_OID_HMAC_WITH_SHA256))
    *md = R_MSG_DIGEST_TYPE_SHA256;
  else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_RSA_OID_HMAC_WITH_SHA384))
    *md = R_MSG_DIGEST_TYPE_SHA384;
  else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_RSA_OID_HMAC_WITH_SHA512))
    *md = R_MSG_DIGEST_TYPE_SHA512;
  else
    return FALSE;
  return TRUE;
}

/* Decrypt a PKCS#8 EncryptedPrivateKeyInfo (RFC 5958) protected with
 * PBES2 (RFC 8018 §6.2): PBKDF2 key derivation over an HMAC PRF feeding
 * AES-CBC. @a dec must be positioned at the outer SEQUENCE (@a tlv). On
 * success returns a newly allocated buffer holding the recovered
 * PrivateKeyInfo DER; the caller must wipe and free it. Legacy PBES1 and
 * non-AES schemes are intentionally unsupported and return NULL. */
static ruint8 *
r_pem_decrypt_pkcs8 (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv,
    const rchar * passphrase, rsize ppsize, rsize * out_size)
{
  RMsgDigestType prf = R_MSG_DIGEST_TYPE_SHA1;  /* PBKDF2 default PRF */
  const ruint8 * salt = NULL;
  const ruint8 * iv = NULL;
  const ruint8 * ciphertext = NULL;
  rsize saltlen = 0, ctlen = 0;
  ruint32 iterations = 0;
  ruint keybits = 0;
  ruint8 key[32];
  ruint8 ivbuf[16];
  RAsn1DecoderStatus st;
  RCryptoCipher * cipher;
  ruint8 * plain;
  ruint8 pad;
  rsize i;

  if (passphrase == NULL)
    return NULL;

  /* encryptionAlgorithm AlgorithmIdentifier, then its algorithm OID. */
  if (!r_crypto_asn1_enter (dec, tlv, R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE))
    return NULL;
  if (!r_crypto_asn1_enter (dec, tlv, R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE))
    return NULL;
  if (!R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_OBJECT_IDENTIFIER) ||
      !r_asn1_oid_bin_equals (tlv->value, tlv->len, R_RSA_OID_PBES2))
    return NULL;

  /* parameters: PBES2-params { keyDerivationFunc, encryptionScheme }.
   * Descend into keyDerivationFunc and check it is PBKDF2. */
  if (r_asn1_bin_decoder_next (dec, tlv) != R_ASN1_DECODER_OK)
    return NULL;
  if (!r_crypto_asn1_enter (dec, tlv, R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE))
    return NULL;
  if (!r_crypto_asn1_enter (dec, tlv, R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE))
    return NULL;
  if (!R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_OBJECT_IDENTIFIER) ||
      !r_asn1_oid_bin_equals (tlv->value, tlv->len, R_RSA_OID_PBKDF2))
    return NULL;

  /* PBKDF2-params { salt, iterationCount, keyLength OPT, prf OPT }. */
  if (r_asn1_bin_decoder_next (dec, tlv) != R_ASN1_DECODER_OK)
    return NULL;
  if (!r_crypto_asn1_enter (dec, tlv, R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE))
    return NULL;
  if (!R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_OCTET_STRING))
    return NULL;  /* salt CHOICE 'otherSource' is unsupported */
  salt = tlv->value;
  saltlen = tlv->len;
  if (r_asn1_bin_decoder_next (dec, tlv) != R_ASN1_DECODER_OK ||
      !R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_INTEGER) ||
      r_asn1_bin_tlv_parse_integer_u32 (tlv, &iterations) != R_ASN1_DECODER_OK ||
      iterations == 0)
    return NULL;
  st = r_asn1_bin_decoder_next (dec, tlv);
  if (st == R_ASN1_DECODER_OK && R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_INTEGER))
    st = r_asn1_bin_decoder_next (dec, tlv);  /* keyLength: the AES scheme below gives the key size */
  if (st == R_ASN1_DECODER_OK && !R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_EOC)) {
    if (!r_crypto_asn1_enter (dec, tlv, R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE) ||
        !R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_OBJECT_IDENTIFIER) ||
        !r_pem_pbes2_prf_md (tlv, &prf))
      return NULL;
    st = r_asn1_bin_decoder_out (dec, tlv);
  }
  if (st != R_ASN1_DECODER_EOC &&
      !(st == R_ASN1_DECODER_OK && R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_EOC)))
    return NULL;

  /* Ascend out of PBKDF2-params and keyDerivationFunc; the second out
   * lands on encryptionScheme (the sibling of keyDerivationFunc). */
  r_asn1_bin_decoder_out (dec, tlv);
  if (r_asn1_bin_decoder_out (dec, tlv) != R_ASN1_DECODER_OK)
    return NULL;
  if (!r_crypto_asn1_enter (dec, tlv, R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE))
    return NULL;
  if (!R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_OBJECT_IDENTIFIER))
    return NULL;
  if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_OID_AES_128_CBC))
    keybits = 128;
  else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_OID_AES_192_CBC))
    keybits = 192;
  else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_OID_AES_256_CBC))
    keybits = 256;
  else
    return NULL;
  if (r_asn1_bin_decoder_next (dec, tlv) != R_ASN1_DECODER_OK ||
      !R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_OCTET_STRING) ||
      tlv->len != sizeof (ivbuf))
    return NULL;
  iv = tlv->value;

  /* Ascend back to the outer SEQUENCE; the third out lands on
   * encryptedData (the sibling of encryptionAlgorithm). */
  r_asn1_bin_decoder_out (dec, tlv);
  r_asn1_bin_decoder_out (dec, tlv);
  if (r_asn1_bin_decoder_out (dec, tlv) != R_ASN1_DECODER_OK)
    return NULL;
  if (!R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_OCTET_STRING))
    return NULL;
  ciphertext = tlv->value;
  ctlen = tlv->len;
  if (ctlen == 0 || (ctlen & 0xf) != 0)
    return NULL;  /* AES-CBC ciphertext must be a whole number of blocks */

  if (!r_kdf_pbkdf2 (prf, (const ruint8 *) passphrase, ppsize,
        salt, saltlen, iterations, key, keybits / 8))
    return NULL;
  cipher = r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_CBC, keybits, key);
  r_memclear_secure (key, sizeof (key));
  if (cipher == NULL)
    return NULL;

  if ((plain = r_malloc (ctlen)) == NULL) {
    r_crypto_cipher_unref (cipher);
    return NULL;
  }
  r_memcpy (ivbuf, iv, sizeof (ivbuf));
  if (r_crypto_cipher_decrypt (cipher, plain, ctlen, ciphertext,
        ivbuf, sizeof (ivbuf)) != R_CRYPTO_CIPHER_OK) {
    r_crypto_cipher_unref (cipher);
    goto fail;
  }
  r_crypto_cipher_unref (cipher);

  /* PKCS#7 padding: a wrong passphrase yields garbage plaintext, which
   * this check (and the subsequent ASN.1 parse) almost always rejects. */
  pad = plain[ctlen - 1];
  if (pad == 0 || pad > sizeof (ivbuf) || pad > ctlen)
    goto fail;
  for (i = ctlen - pad; i < ctlen; i++) {
    if (plain[i] != pad)
      goto fail;
  }

  *out_size = ctlen - pad;
  return plain;

fail:
  r_memclear_secure (plain, ctlen);
  r_free (plain);
  return NULL;
}

/* What comes after a key was added to it, or is what is left of another one. */
static rboolean
r_pem_is_one_element (const ruint8 * data, rsize size)
{
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  rboolean ret;

  if ((dec = r_asn1_bin_decoder_new (R_ASN1_BER, data, size)) == NULL)
    return FALSE;
  ret = r_asn1_bin_decoder_next (dec, &tlv) == R_ASN1_DECODER_OK &&
    r_asn1_bin_decoder_next (dec, &tlv) == R_ASN1_DECODER_EOS;
  r_asn1_bin_decoder_unref (dec);
  return ret;
}

RCryptoKey *
r_pem_block_get_key (RPemBlock * block, const rchar * passphrase, rsize ppsize)
{
  RCryptoKey * ret = NULL;
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  /* When non-NULL, this buffer holds the DER-encoded private key
   * plaintext from r_pem_decrypt_legacy and must be wiped on every
   * return path (the ASN.1 decoder uses a borrowed reference here
   * via the const-data variant). */
  ruint8 * decrypted = NULL;
  rsize decrypted_size = 0, size;

  if (R_UNLIKELY (block == NULL))
    return NULL;
  if (R_UNLIKELY (!r_pem_block_is_key (block)))
    return NULL;

  if (block->legacy_encrypted) {
    ruint8 * decoded;
    rsize decoded_size;

    if (passphrase == NULL || block->legacy_cipher == R_PEM_LEGACY_CIPHER_NONE)
      return NULL;
    if ((decoded = r_pem_block_decode_base64 (block, &decoded_size)) == NULL)
      return NULL;
    if (r_pem_decrypt_legacy (block, (const ruint8 *) passphrase, ppsize,
            decoded, decoded_size, &size) == NULL) {
      /* Wrong-passphrase residue: failed AES-CBC output, not the
       * plaintext, but still wipe before release. */
      r_memclear_secure (decoded, decoded_size);
      r_free (decoded);
      return NULL;
    }
    decrypted = decoded;
    decrypted_size = decoded_size;
  } else {
    /* Unencrypted private-key DER is still secret material; decode it
     * into a buffer we own (so out_wipe scrubs it) and hand the decoder
     * a borrowed reference, as the legacy path above does. */
    if ((decrypted = r_pem_block_decode_base64 (block, &decrypted_size)) == NULL)
      return NULL;
    size = decrypted_size;
  }

  if (!r_pem_is_one_element (decrypted, size) ||
      (dec = r_asn1_bin_decoder_new (R_ASN1_BER, decrypted, size)) == NULL)
    goto out_wipe;

  if (r_asn1_bin_decoder_next (dec, &tlv) != R_ASN1_DECODER_OK)
    goto out_unref;

  switch (r_pem_block_get_type (block)) {
    case R_PEM_TYPE_PUBLIC_KEY:
      ret = r_crypto_key_from_asn1_public_key (dec, &tlv);
      break;
    case R_PEM_TYPE_RSA_PRIVATE_KEY:
      ret = r_rsa_priv_key_new_from_asn1 (dec, &tlv);
      break;
    case R_PEM_TYPE_DSA_PRIVATE_KEY:
      ret = r_dsa_priv_key_new_from_asn1 (dec, &tlv);
      break;
    case R_PEM_TYPE_EC_PRIVATE_KEY:
      ret = r_ecc_priv_key_new_from_asn1 (dec, &tlv, R_ECURVE_ID_NONE, FALSE);
      break;
    case R_PEM_TYPE_PRIVATE_KEY:
      ret = r_crypto_key_from_asn1_private_key (dec, &tlv);
      break;
    case R_PEM_TYPE_ENCRYPTED_PRIVATE_KEY: {
      ruint8 * plain;
      rsize plain_size = 0;

      if ((plain = r_pem_decrypt_pkcs8 (dec, &tlv, passphrase, ppsize,
              &plain_size)) != NULL) {
        RAsn1BinDecoder * pdec;
        RAsn1BinTLV ptlv = R_ASN1_BIN_TLV_INIT;

        /* The recovered DER is a PrivateKeyInfo; parse it with a borrowed
         * decoder over our plaintext buffer, then wipe the plaintext. */
        if (r_pem_is_one_element (plain, plain_size) &&
            (pdec = r_asn1_bin_decoder_new (R_ASN1_BER, plain, plain_size)) != NULL) {
          if (r_asn1_bin_decoder_next (pdec, &ptlv) == R_ASN1_DECODER_OK)
            ret = r_crypto_key_from_asn1_private_key (pdec, &ptlv);
          r_asn1_bin_decoder_unref (pdec);
        }
        r_memclear_secure (plain, plain_size);
        r_free (plain);
      }
      break;
    }
    default:
      break;
  }

out_unref:
  r_asn1_bin_decoder_unref (dec);
out_wipe:
  r_memclear_secure (decrypted, decrypted_size);
  r_free (decrypted);

  return ret;
}

RCryptoCert *
r_pem_block_get_cert (RPemBlock * block)
{
  RCryptoCert * ret;
  ruint8 * data;
  rsize size;

  if (R_UNLIKELY (block == NULL)) return NULL;
  if (R_UNLIKELY (r_pem_block_get_type (block) != R_PEM_TYPE_CERTIFICATE))
    return NULL;

  if ((data = r_pem_block_decode_base64 (block, &size)) != NULL) {
    /* r_crypto_x509_cert_new_take owns @data unconditionally (it frees the
     * backing buffer even when parsing fails); do not free it again here. */
    ret = r_crypto_x509_cert_new_take (data, size);
  } else {
    ret = NULL;
  }

  return ret;
}

rchar *
r_pem_write_public_key_dup (const RCryptoKey * key, rsize linesize, rsize * out)
{
  rchar * ret;
  rsize asn1_size, b64_size, size;

  if (R_UNLIKELY (key == NULL)) return NULL;

  /* Upper bound on the SubjectPublicKeyInfo size: covers RSA (modulus +
   * exponent), DSA (p, q, g, y), and EC (uncompressed point) with room
   * for AlgorithmIdentifier, OIDs, and DER overhead. */
  asn1_size = (rsize) (r_crypto_key_get_bitsize (key) / 8) * 4 + 512;
  b64_size = ((asn1_size + 2) / 3) * 4;
  if (linesize > 0)
    b64_size += b64_size / ((linesize + 3) & ~(rsize)3) + 1;
  size = sizeof (R_PEM_BEGIN_PUBKEY) - 1 + b64_size + 1 + sizeof (R_PEM_END_PUBKEY);

  if ((ret = r_malloc (size)) != NULL) {
    if (R_UNLIKELY (!r_pem_write_public_key (key, ret, size, linesize, out))) {
      r_free (ret);
      ret = NULL;
    }
  }

  return ret;
}

rboolean
r_pem_write_public_key (const RCryptoKey * key,
    rpointer data, rsize size, rsize linesize, rsize * out)
{
  rchar * p;
  RAsn1BinEncoder * enc;
  rboolean ret = FALSE;

  if (R_UNLIKELY (key == NULL)) return FALSE;
  if (R_UNLIKELY (data == NULL)) return FALSE;

  if (R_UNLIKELY ((enc = r_asn1_bin_encoder_new (R_ASN1_DER)) == NULL))
    return FALSE;

  p = data;

  if (key->algo->export_public != NULL &&
      key->algo->export_public (key, enc) == R_CRYPTO_OK) {
    ruint8 * asn1buf;
    rsize asn1bufsize;

    if ((asn1buf = r_asn1_bin_encoder_get_data (enc, &asn1bufsize)) != NULL) {
      rchar * b64;
      rsize b64size;

      if ((b64 = r_base64_encode_dup_full (asn1buf, asn1bufsize, linesize, &b64size)) != NULL) {
        /* Reserve room for: BEGIN + b64 + optional newline + END +
         * trailing NUL. The END copy uses sizeof (not sizeof - 1)
         * so callers can treat the output as a C string. */
        if (size >= sizeof (R_PEM_BEGIN_PUBKEY) - 1 + b64size + 1 + sizeof (R_PEM_END_PUBKEY)) {
          p = r_stpncpy (p, R_PEM_BEGIN_PUBKEY, sizeof (R_PEM_BEGIN_PUBKEY) - 1);
          p = r_stpncpy (p, b64, b64size);
          if (p[-1] != '\n')
            *p++ = '\n';
          p = r_stpncpy (p, R_PEM_END_PUBKEY, sizeof (R_PEM_END_PUBKEY));

          ret = TRUE;
          if (out)
            *out = RPOINTER_TO_SIZE (p) - RPOINTER_TO_SIZE (data);
        }

        r_free (b64);
      }

      r_free (asn1buf);
    }
  }

  r_asn1_bin_encoder_unref (enc);

  return ret;
}

rchar *
r_pem_write_cert_dup (const RCryptoCert * cert, rsize linesize, rsize * out)
{
  RBuffer * buf;
  rchar * ret = NULL;

  if (R_UNLIKELY (cert == NULL)) return NULL;

  if ((buf = r_crypto_cert_get_data_buffer ((RCryptoCert *) cert)) != NULL) {
    rsize bin_size = r_buffer_get_size (buf);
    rsize b64_size = ((bin_size + 2) / 3) * 4;
    rsize size;

    if (linesize > 0)
      b64_size += b64_size / ((linesize + 3) & ~(rsize)3) + 1;
    size = sizeof (R_PEM_BEGIN_CERT) - 1 + b64_size + 1 + sizeof (R_PEM_END_CERT);

    if ((ret = r_malloc (size)) != NULL) {
      if (R_UNLIKELY (!r_pem_write_cert (cert, ret, size, linesize, out))) {
        r_free (ret);
        ret = NULL;
      }
    }
    r_buffer_unref (buf);
  }

  return ret;
}

rboolean
r_pem_write_cert (const RCryptoCert * cert, rpointer data, rsize size,
    rsize linesize, rsize * out)
{
  RBuffer * buf;
  rboolean ret = FALSE;

  if ((buf = r_crypto_cert_get_data_buffer (cert)) != NULL) {
    RMemMapInfo info = R_MEM_MAP_INFO_INIT;

    if (r_buffer_map (buf, &info, R_MEM_MAP_READ)) {
      rchar * b64;
      rsize b64size;

      if ((b64 = r_base64_encode_dup_full (info.data, info.size, linesize, &b64size)) != NULL) {
        if (size >= sizeof (R_PEM_BEGIN_CERT) - 1 + b64size + 1 + sizeof (R_PEM_END_CERT)) {
          rchar * p = data;

          p = r_stpncpy (p, R_PEM_BEGIN_CERT, sizeof (R_PEM_BEGIN_CERT) - 1);
          p = r_stpncpy (p, b64, b64size);
          if (p[-1] != '\n')
            *p++ = '\n';
          p = r_stpncpy (p, R_PEM_END_CERT, sizeof (R_PEM_END_CERT));

          ret = TRUE;
          if (out)
            *out = RPOINTER_TO_SIZE (p) - RPOINTER_TO_SIZE (data);
        }

        r_free (b64);
      }
      r_buffer_unmap (buf, &info);
    }
    r_buffer_unref (buf);
  }

  return ret;
}

RCryptoKey *
r_pem_parse_key_from_data (const rchar * data, rssize size,
    const rchar * passphrase, rsize ppsize)
{
  RPemParser * parser;
  RCryptoKey * ret = NULL;

  if ((parser = r_pem_parser_new (data, size)) != NULL) {
    RPemBlock * block;
    rboolean found = FALSE;
    while (!found && (block = r_pem_parser_next_block (parser)) != NULL) {
      if ((found = r_pem_block_is_key (block)))
        ret = r_pem_block_get_key (block, passphrase, ppsize);
      r_pem_block_unref (block);
    }
    r_pem_parser_unref (parser);
  }

  return ret;
}

RCryptoCert *
r_pem_parse_cert_from_data (const rchar * data, rssize size)
{
  RPemParser * parser;
  RCryptoCert * ret = NULL;

  if ((parser = r_pem_parser_new (data, size)) != NULL) {
    RPemBlock * block;
    if ((block = r_pem_parser_next_block (parser)) != NULL) {
      ret = r_pem_block_get_cert (block);
      r_pem_block_unref (block);
    }
    r_pem_parser_unref (parser);
  }

  return ret;
}

rchar *
r_pem_write_private_key_dup (const RCryptoKey * key, rsize linesize, rsize * out)
{
  rchar * ret;
  rsize asn1_size, b64_size, size;
  const rchar * label;

  if (R_UNLIKELY (key == NULL)) return NULL;
  if ((label = r_pem_priv_key_label (key)) == NULL) return NULL;

  /* Generous upper bound on the worst-case private-key serialisation:
   * RSA's PKCS#1 RSAPrivateKey carries ~6 modulus-sized integers, the
   * most of any algorithm. 12x of the key bit length plus a kilobyte of
   * OID / tag / length overhead comfortably covers them all. */
  asn1_size = (rsize) (r_crypto_key_get_bitsize (key) / 8) * 12 + 1024;
  b64_size = ((asn1_size + 2) / 3) * 4;
  if (linesize > 0)
    b64_size += b64_size / ((linesize + 3) & ~(rsize)3) + 1;
  size = r_strlen (R_PEM_BEGIN_START) + r_strlen (label) +
      r_strlen (R_PEM_BEGIN_END) + 1 + b64_size + 1 +
      r_strlen (R_PEM_END_START) + r_strlen (label) +
      r_strlen (R_PEM_END_END) + 1 + 1;

  if ((ret = r_malloc (size)) != NULL) {
    if (R_UNLIKELY (!r_pem_write_private_key (key, ret, size, linesize, out))) {
      r_free (ret);
      ret = NULL;
    }
  }

  return ret;
}

rboolean
r_pem_write_private_key (const RCryptoKey * key,
    rpointer data, rsize size, rsize linesize, rsize * out)
{
  rchar * p;
  rboolean ret = FALSE;
  const rchar * label;
  ruint8 * asn1buf;
  rsize asn1bufsize;
  rchar * b64;
  rsize b64size, label_len, framing_len;

  if (R_UNLIKELY (key == NULL || data == NULL)) return FALSE;
  if ((label = r_pem_priv_key_label (key)) == NULL) return FALSE;
  if ((asn1buf = r_pem_encode_priv_key (key, &asn1bufsize)) == NULL)
    return FALSE;

  if ((b64 = r_base64_encode_dup_full (asn1buf, asn1bufsize, linesize, &b64size)) == NULL) {
    r_memclear_secure (asn1buf, asn1bufsize);
    r_free (asn1buf);
    return FALSE;
  }

  label_len = r_strlen (label);
  framing_len = r_strlen (R_PEM_BEGIN_START) + label_len +
      r_strlen (R_PEM_BEGIN_END) + 1 + b64size + 1 +
      r_strlen (R_PEM_END_START) + label_len +
      r_strlen (R_PEM_END_END) + 1 + 1;

  if (size >= framing_len) {
    p = data;
    p = r_stpncpy (p, R_PEM_BEGIN_START, r_strlen (R_PEM_BEGIN_START));
    p = r_stpncpy (p, label, label_len);
    p = r_stpncpy (p, R_PEM_BEGIN_END "\n", r_strlen (R_PEM_BEGIN_END) + 1);
    p = r_stpncpy (p, b64, b64size);
    if (p[-1] != '\n')
      *p++ = '\n';
    p = r_stpncpy (p, R_PEM_END_START, r_strlen (R_PEM_END_START));
    p = r_stpncpy (p, label, label_len);
    /* Include the trailing NUL so callers can treat the buffer as a
     * C string. */
    p = r_stpncpy (p, R_PEM_END_END "\n", r_strlen (R_PEM_END_END) + 2);
    ret = TRUE;
    if (out != NULL)
      *out = RPOINTER_TO_SIZE (p) - RPOINTER_TO_SIZE (data);
  }

  r_memclear_secure (b64, b64size);
  r_free (b64);
  r_memclear_secure (asn1buf, asn1bufsize);
  r_free (asn1buf);
  return ret;
}

