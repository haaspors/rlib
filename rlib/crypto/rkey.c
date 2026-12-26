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

#include "config.h"
#include "rcrypto-private.h"
#include "rcrypto-backend-private.h"
#include "../format/rasn1-private.h"

#include <rlib/charset/rascii.h>
#include <rlib/crypto/rdh.h>
#include <rlib/crypto/rdsa.h>
#include <rlib/crypto/recc.h>
#include <rlib/crypto/recurve.h>
#include <rlib/crypto/red25519.h>
#include <rlib/crypto/red448.h>
#include <rlib/crypto/rrsa.h>

#include <rlib/format/roid.h>
#include <rlib/rbase64.h>
#include <rlib/rmem.h>
#include <rlib/rmemfile.h>
#include <rlib/rstr.h>

rboolean
r_crypto_key_backend_init (RCryptoKey * key, const RCryptoKeyBackend * backend)
{
  key->backend = backend;
  if (backend->statesize > 0)
    return (key->state = r_malloc0 (backend->statesize)) != NULL;
  return TRUE;
}

RCryptoKey *
r_crypto_key_unless_oom (RCryptoKey * key, ruint failures)
{
  if (key != NULL && r_mem_failures () != failures) {
    r_crypto_key_unref (key);
    key = NULL;
  }
  return key;
}

void
r_crypto_key_destroy (RCryptoKey * key)
{
  if (key->backend != NULL && key->state != NULL) {
    if (key->backend->clear != NULL)
      key->backend->clear (key->state);
    r_memclear_secure (key->state, key->backend->statesize);
    r_free (key->state);
  }
  key->backend = NULL;
  key->state = NULL;
}

rboolean
r_crypto_keygen_prng_ref (RPrng ** prng)
{
#ifdef R_CRYPTO_BACKEND_OPENSSL
  *prng = NULL;
  return TRUE;
#else
  if (*prng != NULL)
    r_prng_ref (*prng);
  else
    *prng = r_prng_new_crypto ();
  return *prng != NULL;
#endif
}

void
r_crypto_keygen_prng_unref (RPrng * prng)
{
  if (prng != NULL)
    r_prng_unref (prng);
}

RCryptoKeyType
r_crypto_key_get_type (const RCryptoKey * key)
{
  return key->type;
}

RCryptoAlgorithm
r_crypto_key_get_algo (const RCryptoKey * key)
{
  return key->algo->algo;
}

const rchar *
r_crypto_key_get_strtype (const RCryptoKey * key)
{
  return key->algo->strtype;
}

ruint
r_crypto_key_get_bitsize (const RCryptoKey * key)
{
  return key->bits;
}

RCryptoResult
r_crypto_key_encrypt (const RCryptoKey * key, RPrng * prng,
    rconstpointer data, rsize size, rpointer out, rsize * outsize)
{
  if (R_UNLIKELY (key == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (data == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (out == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (prng == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (key->algo->encrypt == NULL)) return R_CRYPTO_NOT_AVAILABLE;

  return key->algo->encrypt (key, prng, data, size, out, outsize);
}

RCryptoResult
r_crypto_key_decrypt (const RCryptoKey * key, RPrng * prng,
    rconstpointer data, rsize size, rpointer out, rsize * outsize)
{
  if (R_UNLIKELY (key == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (data == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (out == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (prng == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (key->algo->decrypt == NULL)) return R_CRYPTO_NOT_AVAILABLE;

  return key->algo->decrypt (key, prng, data, size, out, outsize);
}

RCryptoResult
r_crypto_key_sign (const RCryptoKey * key, RPrng * prng, RMsgDigestType mdtype,
    rconstpointer hash, rsize hashsize, rpointer sig, rsize * sigsize)
{
  if (R_UNLIKELY (key == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (hash == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (sig == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (prng == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (key->algo->sign == NULL)) return R_CRYPTO_NOT_AVAILABLE;

  return key->algo->sign (key, prng, mdtype, hash, hashsize, sig, sigsize);
}

RCryptoResult
r_crypto_key_verify (const RCryptoKey * key, RMsgDigestType mdtype,
    rconstpointer hash, rsize hashsize, rconstpointer sig, rsize sigsize)
{
  const ruint failures = r_mem_failures ();
  RCryptoResult ret;

  if (R_UNLIKELY (key == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (hash == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (sig == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (key->algo->verify == NULL)) return R_CRYPTO_NOT_AVAILABLE;

  ret = key->algo->verify (key, mdtype, hash, hashsize, sig, sigsize);
  if (ret != R_CRYPTO_OK && r_mem_failures () != failures)
    ret = R_CRYPTO_ERROR;
  return ret;
}

RCryptoResult
r_crypto_key_to_asn1 (const RCryptoKey * key, RAsn1BinEncoder * enc)
{
  if (R_UNLIKELY (key == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (enc == NULL)) return R_CRYPTO_INVAL;
  if (R_UNLIKELY (key->algo->export == NULL)) return R_CRYPTO_NOT_AVAILABLE;

  return key->algo->export (key, enc);
}

RCryptoKey *
r_crypto_key_import_ssh_public_key_file (const rchar * file)
{
  RMemFile * memfile;
  RCryptoKey * ret;

  if ((memfile = r_mem_file_new (file, R_MEM_PROT_READ, FALSE)) != NULL) {
    ret = r_crypto_key_import_ssh_public_key (r_mem_file_get_mem (memfile),
        r_mem_file_get_size (memfile));
    r_mem_file_unref (memfile);
  } else {
    ret = NULL;
  }

  return ret;
}

static rboolean
r_crypto_key_decode_bin_lv (const ruint8 ** v, rsize * l,
    const ruint8 ** data, rsize * size)
{
  ruint32 len;

  if (*size <= sizeof (ruint32))
    return FALSE;

  /* Read big-endian length byte-by-byte: *data may be unaligned
   * after a previous LV consumed an odd number of value bytes. */
  len = ((ruint32)(*data)[0] << 24) | ((ruint32)(*data)[1] << 16) |
        ((ruint32)(*data)[2] <<  8) | (ruint32)(*data)[3];
  /* Compare in the form that doesn't overflow on 32-bit rsize: a
   * malicious len near RUINT32_MAX would make 'len + 4' wrap. */
  if (len > *size - sizeof (ruint32))
    return FALSE;

  *l = len;
  *v = *data + sizeof (ruint32);
  *data += sizeof (ruint32) + len;
  *size -= sizeof (ruint32) + len;
  return TRUE;
}

/* An mpint (RFC 4251 section 5) above zero, without the zeros it may begin with. */
static rboolean
r_crypto_key_decode_bin_positive (const ruint8 ** v, rsize * l,
    const ruint8 ** data, rsize * size)
{
  if (!r_crypto_key_decode_bin_lv (v, l, data, size) || (*l > 0 && (*v)[0] >= 0x80))
    return FALSE;
  while (*l > 0 && (*v)[0] == 0) {
    (*v)++;
    (*l)--;
  }
  return *l > 0;
}

static RCryptoKey *
r_crypto_key_decode_bin_rsa_pub (const ruint8 * keydata, rsize size)
{
  const ruint8 * nptr, * eptr;
  rsize nsize, esize;
  RCryptoKey * ret = NULL;

  if (r_crypto_key_decode_bin_positive (&eptr, &esize, &keydata, &size) &&
      r_crypto_key_decode_bin_positive (&nptr, &nsize, &keydata, &size) && size == 0)
    ret = r_rsa_pub_key_new_binary (nptr, nsize, eptr, esize);

  return ret;
}

static RCryptoKey *
r_crypto_key_decode_bin_dsa_pub (const ruint8 * keydata, rsize size)
{
  const ruint8 * pptr, * qptr, * gptr, * yptr;
  rsize psize, qsize, gsize, ysize;
  RCryptoKey * ret = NULL;

  if (r_crypto_key_decode_bin_positive (&pptr, &psize, &keydata, &size) &&
      r_crypto_key_decode_bin_positive (&qptr, &qsize, &keydata, &size) &&
      r_crypto_key_decode_bin_positive (&gptr, &gsize, &keydata, &size) &&
      r_crypto_key_decode_bin_positive (&yptr, &ysize, &keydata, &size) && size == 0) {
    ret = r_dsa_pub_key_new_binary (pptr, psize, qptr, qsize,
        gptr, gsize, yptr, ysize);
  }

  return ret;
}

RCryptoKey *
r_crypto_key_import_ssh_public_key (const rchar * data, rsize size)
{
  const rchar * algo, * next, * end;
  const ruint8 * name, * ptr;
  ruint8 * keydata;
  rsize algosize, namesize;
  RCryptoKey * ret = NULL;

  if (R_UNLIKELY (data == NULL))
    return NULL;

  if (size == 0)
    size = r_strlen (data);

  /* A comment may follow, and its words can be valid Base64. */
  end = data + size;
  for (algo = data; algo < end && r_ascii_isspace (*algo);) algo++;
  for (next = algo; next < end && *next != 0 && !r_ascii_isspace (*next);) next++;
  algosize = RPOINTER_TO_SIZE (next - algo);
  while (next < end && (*next == ' ' || *next == '\t')) next++;
  for (size = 0; next + size < end && next[size] != 0 && !r_ascii_isspace (next[size]);) size++;

  if ((keydata = r_base64_decode_dup (next, size, &size)) != NULL) {
    ptr = keydata;
    if (r_crypto_key_decode_bin_lv (&name, &namesize, &ptr, &size) &&
        namesize == algosize && r_memcmp (name, algo, algosize) == 0) {
      if (algosize == 7 && r_memcmp (algo, "ssh-rsa", 7) == 0)
        ret = r_crypto_key_decode_bin_rsa_pub (ptr, size);
      else if (algosize == 7 && r_memcmp (algo, "ssh-dss", 7) == 0)
        ret = r_crypto_key_decode_bin_dsa_pub (ptr, size);
    }
    r_free (keydata);
  }

  return ret;
}

/* Read the first n INTEGERs of the parameters that follow an algorithm's OID,
 * and leave the AlgorithmIdentifier. FALSE if they are not all there. */
static rboolean
r_crypto_key_read_algo_params (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv,
    rmpint * const * param, rsize n)
{
  rsize i = 0;

  if (r_asn1_bin_decoder_next (dec, tlv) == R_ASN1_DECODER_OK &&
      r_crypto_asn1_enter (dec, tlv, R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE)) {
    while (r_crypto_asn1_read_mpint (tlv, param[i]) &&
        ++i < n && r_asn1_bin_decoder_next (dec, tlv) == R_ASN1_DECODER_OK);
    r_asn1_bin_decoder_out (dec, tlv);
  }

  return r_asn1_bin_decoder_out (dec, tlv) == R_ASN1_DECODER_OK && i == n;
}

/* Read the INTEGER that is the public value, in the BIT STRING that follows the
 * AlgorithmIdentifier. */
static rboolean
r_crypto_key_read_public_value (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv, rmpint * y)
{
  rboolean ret;

  if (!r_crypto_asn1_enter (dec, tlv, R_ASN1_ID_BIT_STRING))
    return FALSE;
  ret = r_crypto_asn1_read_mpint (tlv, y);
  r_asn1_bin_decoder_out (dec, tlv);
  return ret;
}

/* DHParameter { p, g, privateValueLength OPTIONAL } from PKCS#3, or
 * DomainParameters { p, g, q, j OPTIONAL, validationParms OPTIONAL } from X9.42
 * (RFC 3279 section 2.3.3), and y. The decoder is at the algorithm's OID, here
 * and below. */
static RCryptoKey *
r_dh_pub_key_new_from_spki (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv, rboolean x942)
{
  RCryptoKey * ret = NULL;
  rmpint p, g, q, y;
  rmpint * const param[] = { &p, &g, &q };

  r_mpint_init (&p);
  r_mpint_init (&g);
  r_mpint_init (&q);
  r_mpint_init (&y);

  if (r_crypto_key_read_algo_params (dec, tlv, param, x942 ? 3 : 2) &&
      r_crypto_key_read_public_value (dec, tlv, &y))
    ret = x942 ? r_dh_pub_key_new_with_q (&p, &g, &q, &y) : r_dh_pub_key_new (&p, &g, &y);

  r_mpint_clear (&p);
  r_mpint_clear (&g);
  r_mpint_clear (&q);
  r_mpint_clear (&y);
  return ret;
}

/* Whether the algorithm is of the OID that the decoder is at and no more. */
static rboolean
r_crypto_key_algo_has_no_params (RAsn1BinDecoder * dec, const RAsn1BinTLV * tlv)
{
  RAsn1BinTLV next = *tlv;

  return r_asn1_bin_decoder_next (dec, &next) == R_ASN1_DECODER_EOC ||
      R_ASN1_BIN_TLV_IS_ID (&next, R_ASN1_ID_EOC);
}

/* Dss-Parms { p, q, g } and y. The parameters are left out altogether when they
 * are inherited from the issuer (RFC 3279 section 2.3.2). */
static RCryptoKey *
r_dsa_pub_key_new_from_spki (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv)
{
  RCryptoKey * ret = NULL;
  rmpint p, q, g, y;
  rmpint * const param[] = { &p, &q, &g };
  rboolean ok;

  r_mpint_init (&p);
  r_mpint_init (&q);
  r_mpint_init (&g);
  r_mpint_init (&y);

  if (r_crypto_key_algo_has_no_params (dec, tlv))
    ok = r_asn1_bin_decoder_out (dec, tlv) == R_ASN1_DECODER_OK;
  else
    ok = r_crypto_key_read_algo_params (dec, tlv, param, R_N_ELEMENTS (param));

  if (ok && r_crypto_key_read_public_value (dec, tlv, &y))
    ret = r_dsa_pub_key_new_full (&p, &q, &g, &y);

  r_mpint_clear (&p);
  r_mpint_clear (&q);
  r_mpint_clear (&g);
  r_mpint_clear (&y);
  return ret;
}

/* RSAPublicKey { n, e } from PKCS#1 */
static RCryptoKey *
r_rsa_pub_key_new_from_bit_string (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv)
{
  RCryptoKey * ret = NULL;
  rmpint n, e;

  r_mpint_init (&n);
  r_mpint_init (&e);
  if (r_crypto_asn1_enter (dec, tlv, R_ASN1_ID_BIT_STRING)) {
    if (r_crypto_asn1_enter (dec, tlv, R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE)) {
      if (r_crypto_asn1_read_mpint (tlv, &n) &&
          r_asn1_bin_decoder_next (dec, tlv) == R_ASN1_DECODER_OK &&
          r_crypto_asn1_read_mpint (tlv, &e))
        ret = r_rsa_pub_key_new (&n, &e);
      r_asn1_bin_decoder_out (dec, tlv);
    }
    r_asn1_bin_decoder_out (dec, tlv);
  }
  r_mpint_clear (&n);
  r_mpint_clear (&e);
  return ret;
}

/* Go out of all that was gone into since the decoder had @stack. An element of indefinite length
 * that doesn't end can't be left. */
static void
r_crypto_key_leave_asn1 (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv, const RSList * stack)
{
  while (dec->stack != stack) {
    const RSList * in = dec->stack;

    r_asn1_bin_decoder_out (dec, tlv);
    if (dec->stack == in)
      break;
  }
}

RCryptoKey *
r_crypto_key_from_asn1_public_key (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv)
{
  RCryptoKey * ret = NULL;
  const RSList * stack;

  if (R_UNLIKELY (dec == NULL || tlv == NULL))
    return NULL;

  stack = dec->stack;
  if (!r_crypto_asn1_enter (dec, tlv, R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE))
    return NULL;

  if (r_crypto_asn1_enter (dec, tlv, R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE)) {
    if (R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_OBJECT_IDENTIFIER)) {

      if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_RSA_OID_RSA_ENCRYPTION)) {
        if (r_asn1_bin_decoder_out (dec, tlv) == R_ASN1_DECODER_OK)
          ret = r_rsa_pub_key_new_from_bit_string (dec, tlv);
      } else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_RSA_OID_RSASSA_PSS)) {
        RRsaPssParams pss;

        if (r_rsa_pss_params_read (dec, tlv, &pss) &&
            (ret = r_rsa_pub_key_new_from_bit_string (dec, tlv)) != NULL)
          r_rsa_key_set_pss (ret, &pss);
      } else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_RSA_OID_DH_KEY_AGREEMENT)) {
        ret = r_dh_pub_key_new_from_spki (dec, tlv, FALSE);
      } else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_X9_42_OID_DH_PUBLIC_NUMBER)) {
        ret = r_dh_pub_key_new_from_spki (dec, tlv, TRUE);
      } else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_X9CM_OID_DSA)) {
        ret = r_dsa_pub_key_new_from_spki (dec, tlv);
      } else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_X9_62_OID_EC_PUB_KEY)) {
        REcurveID curve;

        if (r_asn1_bin_decoder_next (dec, tlv) == R_ASN1_DECODER_OK &&
            R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_OBJECT_IDENTIFIER) &&
            r_ecurve_id_from_oid (&curve, tlv->value, tlv->len)) {
          r_asn1_bin_decoder_out (dec, tlv);
          if (R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_BIT_STRING) &&
              tlv->len >= 2 && tlv->value[0] == 0)
            ret = r_ecdsa_pub_key_new (curve, tlv->value + 1, tlv->len - 1);
        }
      } else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_CERTICOM_OID_ECDH_PUB_KEY)) {
        REcurveID curve;

        if (r_asn1_bin_decoder_next (dec, tlv) == R_ASN1_DECODER_OK &&
            R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_OBJECT_IDENTIFIER) &&
            r_ecurve_id_from_oid (&curve, tlv->value, tlv->len)) {
          r_asn1_bin_decoder_out (dec, tlv);
          if (R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_BIT_STRING) &&
              tlv->len >= 2 && tlv->value[0] == 0)
            ret = r_ecdh_pub_key_new (curve, tlv->value + 1, tlv->len - 1);
        }
      } else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_RFC8410_OID_ED25519)) {
        /* RFC 8410: the AlgorithmIdentifier has no parameters. The subjectPublicKey
         * BIT STRING has one octet of unused-bits padding then the 32-byte public key. */
        if (r_crypto_key_algo_has_no_params (dec, tlv) &&
            r_asn1_bin_decoder_out (dec, tlv) == R_ASN1_DECODER_OK &&
            R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_BIT_STRING) &&
            tlv->len == R_ED25519_PUB_KEY_SIZE + 1 && tlv->value[0] == 0)
          ret = r_ed25519_pub_key_new (tlv->value + 1, tlv->len - 1);
      } else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_RFC8410_OID_ED448)) {
        /* RFC 8410: the AlgorithmIdentifier has no parameters. The subjectPublicKey
         * BIT STRING has one octet of unused-bits padding then the 57-byte public key. */
        if (r_crypto_key_algo_has_no_params (dec, tlv) &&
            r_asn1_bin_decoder_out (dec, tlv) == R_ASN1_DECODER_OK &&
            R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_BIT_STRING) &&
            tlv->len == R_ED448_PUB_KEY_SIZE + 1 && tlv->value[0] == 0)
          ret = r_ed448_pub_key_new (tlv->value + 1, tlv->len - 1);
      }
    }
  }

  r_crypto_key_leave_asn1 (dec, tlv, stack);
  return ret;
}

/* Decode an ECPrivateKey SEQUENCE (RFC 5915) at the current decoder
 * position.  A curve that it names has to be @curve, unless that is NONE.  Caller is responsible for the surrounding into / out, just
 * like the RSA/DSA equivalents -- this helper does a single into to
 * step inside the SEQUENCE and returns without a matching out. */
RCryptoKey *
r_ecc_priv_key_new_from_asn1 (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv,
    REcurveID curve, rboolean is_ecdh)
{
  const ruint8 * scalar;
  rsize size;
  rint32 ec_ver = 0;
  REcurveID named;
  RAsn1DecoderStatus st;

  /* ECPrivateKey SEQUENCE { INTEGER version, OCTET STRING scalar,
   *   [0] OID curve OPTIONAL, [1] BIT STRING pubkey OPTIONAL } */
  if (r_crypto_asn1_enter (dec, tlv, R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE) &&
      r_crypto_asn1_read_i32 (tlv, &ec_ver) && ec_ver == 1 &&
      r_asn1_bin_decoder_next (dec, tlv) == R_ASN1_DECODER_OK &&
      R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_OCTET_STRING) &&
      tlv->len > 0) {
    scalar = tlv->value;
    size = tlv->len;
    st = r_asn1_bin_decoder_next (dec, tlv);
    if (st == R_ASN1_DECODER_OK &&
        R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_CONTEXT | R_ASN1_ID_CONSTRUCTED | 0)) {
      if (r_asn1_bin_decoder_into (dec, tlv) != R_ASN1_DECODER_OK ||
          !R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_OBJECT_IDENTIFIER) ||
          !r_ecurve_id_from_oid (&named, tlv->value, tlv->len) ||
          (curve != R_ECURVE_ID_NONE && curve != named))
        return NULL;
      curve = named;
    }
    if (R_ASN1_DECODER_STATUS_ERROR (st) || curve == R_ECURVE_ID_NONE)
      return NULL;
    return is_ecdh
        ? r_ecdh_priv_key_new (curve, NULL, 0, scalar, size)
        : r_ecdsa_priv_key_new (curve, NULL, 0, scalar, size);
  }

  return NULL;
}

/* A DSA PrivateKeyInfo keeps p, q and g in the algorithm parameters, and x
 * alone as the private key (RFC 5958 section 2, RFC 3279 section 2.3.2).
 * One that wraps a whole DSAPrivateKey is accepted as well. The decoder is
 * at the algorithm's OID, and is left at the end of the private key. */
static RCryptoKey *
r_dsa_priv_key_new_from_pkcs8 (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv)
{
  RCryptoKey * ret = NULL;
  rmpint p, q, g, x;
  rmpint * const param[] = { &p, &q, &g };
  rboolean params;

  r_mpint_init (&p);
  r_mpint_init (&q);
  r_mpint_init (&g);
  r_mpint_init_secure (&x);

  params = r_crypto_key_read_algo_params (dec, tlv, param, R_N_ELEMENTS (param));
  if (r_crypto_asn1_enter (dec, tlv, R_ASN1_ID_OCTET_STRING)) {
    if (!R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_INTEGER))
      ret = r_dsa_priv_key_new_from_asn1 (dec, tlv);
    else if (params && r_crypto_asn1_read_mpint (tlv, &x))
      ret = r_dsa_priv_key_new_from_x (&p, &q, &g, &x);
    r_asn1_bin_decoder_out (dec, tlv);
  }

  r_mpint_clear (&p);
  r_mpint_clear (&q);
  r_mpint_clear (&g);
  r_mpint_clear (&x);
  return ret;
}

/* The same for DH, with the parameters of its public key, and x alone. For
 * PKCS#3 rlib used to write { version, p, g, x } instead of x, so that is
 * accepted as well. */
static RCryptoKey *
r_dh_priv_key_new_from_pkcs8 (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv, rboolean x942)
{
  RCryptoKey * ret = NULL;
  rmpint p, g, q, x;
  rmpint * const param[] = { &p, &g, &q };
  rboolean params;

  r_mpint_init (&p);
  r_mpint_init (&g);
  r_mpint_init (&q);
  r_mpint_init_secure (&x);

  params = r_crypto_key_read_algo_params (dec, tlv, param, x942 ? 3 : 2);
  if (r_crypto_asn1_enter (dec, tlv, R_ASN1_ID_OCTET_STRING)) {
    if (!x942 && !R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_INTEGER))
      ret = r_dh_priv_key_new_from_asn1 (dec, tlv);
    else if (params && r_crypto_asn1_read_mpint (tlv, &x))
      ret = r_dh_priv_key_new_from_x (&p, &g, x942 ? &q : NULL, &x);
    r_asn1_bin_decoder_out (dec, tlv);
  }

  r_mpint_clear (&p);
  r_mpint_clear (&g);
  r_mpint_clear (&q);
  r_mpint_clear (&x);
  return ret;
}

RCryptoKey *
r_crypto_key_from_asn1_private_key (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv)
{
  RCryptoKey * ret = NULL;
  const RSList * stack;
  rint32 version;

  if (R_UNLIKELY (dec == NULL || tlv == NULL))
    return NULL;

  stack = dec->stack;
  if (!r_crypto_asn1_enter (dec, tlv, R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE))
    return NULL;

  /* Version 1 is for a public key at the end, which isn't read */
  if (r_crypto_asn1_read_i32 (tlv, &version) && version >= 0 && version <= 1 &&
      r_asn1_bin_decoder_next (dec, tlv) == R_ASN1_DECODER_OK &&
      r_crypto_asn1_enter (dec, tlv, R_ASN1_ID_CONSTRUCTED | R_ASN1_ID_SEQUENCE)) {
    if (R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_OBJECT_IDENTIFIER)) {

      if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_RSA_OID_RSA_ENCRYPTION)) {
        if (r_asn1_bin_decoder_out (dec, tlv) == R_ASN1_DECODER_OK &&
            r_crypto_asn1_enter (dec, tlv, R_ASN1_ID_OCTET_STRING)) {
          ret = r_rsa_priv_key_new_from_asn1 (dec, tlv);
          r_asn1_bin_decoder_out (dec, tlv);
        }
      } else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_RSA_OID_RSASSA_PSS)) {
        RRsaPssParams pss;

        if (r_rsa_pss_params_read (dec, tlv, &pss) &&
            r_crypto_asn1_enter (dec, tlv, R_ASN1_ID_OCTET_STRING)) {
          if ((ret = r_rsa_priv_key_new_from_asn1 (dec, tlv)) != NULL)
            r_rsa_key_set_pss (ret, &pss);
          r_asn1_bin_decoder_out (dec, tlv);
        }
      } else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_RSA_OID_DH_KEY_AGREEMENT)) {
        ret = r_dh_priv_key_new_from_pkcs8 (dec, tlv, FALSE);
      } else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_X9_42_OID_DH_PUBLIC_NUMBER)) {
        ret = r_dh_priv_key_new_from_pkcs8 (dec, tlv, TRUE);
      } else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_X9CM_OID_DSA)) {
        ret = r_dsa_priv_key_new_from_pkcs8 (dec, tlv);
      } else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_X9_62_OID_EC_PUB_KEY) ||
          r_asn1_oid_bin_equals (tlv->value, tlv->len, R_CERTICOM_OID_ECDH_PUB_KEY)) {
        rboolean is_ecdh = r_asn1_oid_bin_equals (tlv->value, tlv->len,
            R_CERTICOM_OID_ECDH_PUB_KEY);
        REcurveID curve;

        /* parameters: named curve OID (sibling of algorithm OID). */
        if (r_asn1_bin_decoder_next (dec, tlv) == R_ASN1_DECODER_OK &&
            R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_OBJECT_IDENTIFIER) &&
            r_ecurve_id_from_oid (&curve, tlv->value, tlv->len)) {
          if (r_asn1_bin_decoder_out (dec, tlv) == R_ASN1_DECODER_OK &&
              r_crypto_asn1_enter (dec, tlv, R_ASN1_ID_OCTET_STRING)) {
            ret = r_ecc_priv_key_new_from_asn1 (dec, tlv, curve, is_ecdh);
            r_asn1_bin_decoder_out (dec, tlv);
          }
        }
      } else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_RFC8410_OID_ED25519)) {
        /* RFC 8410 / RFC 5958: the privateKey OCTET STRING wraps a nested
         * OCTET STRING holding the 32-byte seed. */
        if (r_crypto_key_algo_has_no_params (dec, tlv) &&
            r_asn1_bin_decoder_out (dec, tlv) == R_ASN1_DECODER_OK &&
            r_crypto_asn1_enter (dec, tlv, R_ASN1_ID_OCTET_STRING)) {
          if (R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_OCTET_STRING) &&
              tlv->len == R_ED25519_SEED_SIZE)
            ret = r_ed25519_priv_key_new (tlv->value, tlv->len);
          r_asn1_bin_decoder_out (dec, tlv);
        }
      } else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_RFC8410_OID_ED448)) {
        /* RFC 8410 / RFC 5958: the privateKey OCTET STRING wraps a nested
         * OCTET STRING holding the 57-byte seed. */
        if (r_crypto_key_algo_has_no_params (dec, tlv) &&
            r_asn1_bin_decoder_out (dec, tlv) == R_ASN1_DECODER_OK &&
            r_crypto_asn1_enter (dec, tlv, R_ASN1_ID_OCTET_STRING)) {
          if (R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_OCTET_STRING) &&
              tlv->len == R_ED448_SEED_SIZE)
            ret = r_ed448_priv_key_new (tlv->value, tlv->len);
          r_asn1_bin_decoder_out (dec, tlv);
        }
      }
    }
  }

  r_crypto_key_leave_asn1 (dec, tlv, stack);
  return ret;
}

