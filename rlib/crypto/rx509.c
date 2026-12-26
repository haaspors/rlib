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
#include "../format/rasn1-private.h"
#include "../net/rnet-private.h"
#include <rlib/crypto/rx509.h>

#include <rlib/crypto/rrsa.h>
#include <rlib/format/roid.h>
#include <rlib/data/rlist.h>
#include <rlib/data/rmpint.h>
#include <rlib/data/rptrarray.h>

#include <rlib/charset/rascii.h>
#include <rlib/rmem.h>
#include <rlib/rstr.h>

typedef struct {
  ruint8 * value;
  rsize size;
} RX509Buf;

struct RX509GeneralName {
  ruint8 id;        /* original identifier octet (context tag) */
  ruint8 * raw;     /* content bytes of the chosen alternative */
  rsize rawsize;
  rchar * str;      /* IA5String (rfc822/dns/uri) or DN (directoryName); else NULL, as with a NUL in it */
};

/* One PolicyMappings entry: a pair of dotted-OID strings. */
typedef struct {
  rchar * issuer;
  rchar * subject;
} RX509PolicyMapping;

typedef struct {
  RCryptoCert cert;

  RX509Version version;
  RX509Buf serial;              /* raw magnitude, big-endian */
  rchar * issuer;
  rchar * subject;
  RX509Buf subjectName;             /* DER of subject */

  RX509Buf issuerUniqueID;
  RX509Buf subjectUniqueID;
  RX509Buf subjectKeyID;
  RX509Buf authorityKeyID;
  rchar * authority;
  RX509Buf authorityCertSerial;     /* AKI [2] raw INTEGER content */

  RX509KeyUsage keyUsage;
  RX509ExtKeyUsage extKeyUsage;
  rboolean hasextKeyUsage;          /* of any purposes, also ones that aren't in extKeyUsage */
  RSList * policies;
  rboolean ca;
  rboolean haspathLen;              /* pathLenConstraint present in basicConstraints */
  rint32 pathLen;
  rint32 requireExplicitPolicy;     /* policyConstraints, or -1 */
  rint32 inhibitPolicyMapping;      /* policyConstraints, or -1 */
  rboolean unprocessed;             /* has something that no path may have, or that isn't acted on */

  RPtrArray * sans;                 /* RX509GeneralName *: subjectAltName */
  RPtrArray * authorityCertIssuer;  /* RX509GeneralName *: AKI [1] */
  RPtrArray * ncPermitted;          /* RX509GeneralName *: nameConstraints permitted */
  RPtrArray * ncExcluded;           /* RX509GeneralName *: nameConstraints excluded */
  RPtrArray * policyMappings;       /* RX509PolicyMapping * */
} RCryptoX509Cert;

#define R_X509_SEQUENCE_ID  R_ASN1_UNIVERSAL_ID (R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE)

typedef rboolean (*RCertX509ExtFunc) (RCryptoX509Cert * cert,
    RAsn1BinDecoder * dec, RAsn1BinTLV * tlv, rboolean critical);

/* Go to what comes after the element that the decoder is in, which has to be at the end of it. If
 * something is skipped, the certificate may be good for more than it says. */
static rboolean
r_x509_leave (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv)
{
  return tlv->start == NULL && R_ASN1_DECODER_STATUS_SUCCESS (r_asn1_bin_decoder_out (dec, tlv));
}

static void
r_x509_general_name_free (RX509GeneralName * gn)
{
  r_free (gn->raw);
  r_free (gn->str);
  r_free (gn);
}

static void
r_x509_policy_mapping_free (RX509PolicyMapping * pm)
{
  r_free (pm->issuer);
  r_free (pm->subject);
  r_free (pm);
}

/* FALSE when there is no memory; one of no bytes has no value. */
static rboolean
r_x509_buf_init (RX509Buf * buf, const RAsn1BinTLV * tlv)
{
  if ((buf->value = r_memdup (tlv->value, tlv->len)) == NULL && tlv->len > 0)
    return FALSE;
  buf->size = tlv->len;
  return TRUE;
}

/* Build a GeneralName from a TLV positioned at one CHOICE element. NULL only
 * when there is no memory; a directoryName that isn't one has no string. */
static RX509GeneralName *
r_x509_general_name_new_from_tlv (const RAsn1BinTLV * tlv)
{
  RX509GeneralName * gn;

  if ((gn = r_mem_new0 (RX509GeneralName)) == NULL)
    return NULL;

  gn->id = *tlv->start;
  gn->rawsize = tlv->len;
  if ((gn->raw = r_memdup (tlv->value, tlv->len)) == NULL && tlv->len > 0)
    goto oom;

  switch ((RX509GeneralNameType)(gn->id & R_ASN1_ID_TAG_MASK)) {
    case R_X509_GENERAL_NAME_RFC822:
    case R_X509_GENERAL_NAME_DNS:
    case R_X509_GENERAL_NAME_URI:
      /* Up to a NUL it would be another name, which the issuer didn't attest. */
      if (tlv->len > 0 && r_mem_scan_byte (tlv->value, tlv->len, 0) != NULL)
        break;
      if ((gn->str = r_strndup ((const rchar *) tlv->value, tlv->len)) == NULL)
        goto oom;
      break;
    case R_X509_GENERAL_NAME_DIRECTORY: {
      /* [4] is EXPLICIT, wrapping the RDNSequence; parse it with a
       * borrowed sub-decoder over the content bytes. */
      RAsn1BinDecoder * sub;
      RAsn1BinTLV stlv = R_ASN1_BIN_TLV_INIT;
      RAsn1DecoderStatus st;

      if (gn->rawsize == 0)
        break;
      if ((sub = r_asn1_bin_decoder_new (R_ASN1_DER, gn->raw, gn->rawsize)) == NULL)
        goto oom;
      if ((st = r_asn1_bin_decoder_next (sub, &stlv)) == R_ASN1_DECODER_OK)
        st = r_asn1_bin_tlv_parse_distinguished_name (sub, &stlv, &gn->str);
      r_asn1_bin_decoder_unref (sub);
      if (st == R_ASN1_DECODER_OOM)
        goto oom;
      break;
    }
    default:
      break;
  }

  return gn;

oom:
  r_x509_general_name_free (gn);
  return NULL;
}

/* Whether @p tlv is an alternative of GeneralName, of which some are in an element of their own. */
static rboolean
r_x509_is_general_name (const RAsn1BinTLV * tlv)
{
  static const ruint8 ids[] = {
    R_ASN1_ID (R_ASN1_ID_CONTEXT, R_ASN1_ID_CONSTRUCTED, R_X509_GENERAL_NAME_OTHER),
    R_ASN1_ID (R_ASN1_ID_CONTEXT, R_ASN1_ID_PRIMITIVE, R_X509_GENERAL_NAME_RFC822),
    R_ASN1_ID (R_ASN1_ID_CONTEXT, R_ASN1_ID_PRIMITIVE, R_X509_GENERAL_NAME_DNS),
    R_ASN1_ID (R_ASN1_ID_CONTEXT, R_ASN1_ID_CONSTRUCTED, R_X509_GENERAL_NAME_X400),
    R_ASN1_ID (R_ASN1_ID_CONTEXT, R_ASN1_ID_CONSTRUCTED, R_X509_GENERAL_NAME_DIRECTORY),
    R_ASN1_ID (R_ASN1_ID_CONTEXT, R_ASN1_ID_CONSTRUCTED, R_X509_GENERAL_NAME_EDI_PARTY),
    R_ASN1_ID (R_ASN1_ID_CONTEXT, R_ASN1_ID_PRIMITIVE, R_X509_GENERAL_NAME_URI),
    R_ASN1_ID (R_ASN1_ID_CONTEXT, R_ASN1_ID_PRIMITIVE, R_X509_GENERAL_NAME_IP),
    R_ASN1_ID (R_ASN1_ID_CONTEXT, R_ASN1_ID_PRIMITIVE, R_X509_GENERAL_NAME_REGISTERED_ID),
  };

  return r_mem_scan_byte (ids, sizeof (ids), *tlv->start) != NULL;
}

/* Append the GeneralName at @p tlv to @p arr. One that is left out for lack of
 * memory must fail, as a certificate may be good for more without it. */
static rboolean
r_x509_add_general_name (RPtrArray * arr, const RAsn1BinTLV * tlv)
{
  RX509GeneralName * gn;

  if (!r_x509_is_general_name (tlv))
    return FALSE;
  if ((gn = r_x509_general_name_new_from_tlv (tlv)) == NULL)
    return FALSE;
  if (r_ptr_array_add (arr, gn, (RDestroyNotify) r_x509_general_name_free) == R_PTR_ARRAY_INVALID_IDX) {
    r_x509_general_name_free (gn);
    return FALSE;
  }

  return TRUE;
}

RX509GeneralNameType
r_x509_general_name_type (const RX509GeneralName * gn)
{
  return (RX509GeneralNameType)(gn->id & R_ASN1_ID_TAG_MASK);
}

const rchar *
r_x509_general_name_as_string (const RX509GeneralName * gn)
{
  switch (r_x509_general_name_type (gn)) {
    case R_X509_GENERAL_NAME_RFC822:
    case R_X509_GENERAL_NAME_DNS:
    case R_X509_GENERAL_NAME_URI:
      return gn->str;
    default:
      return NULL;
  }
}

const ruint8 *
r_x509_general_name_as_ip (const RX509GeneralName * gn, rsize * size)
{
  if (r_x509_general_name_type (gn) != R_X509_GENERAL_NAME_IP)
    return NULL;
  if (size != NULL)
    *size = gn->rawsize;
  return gn->raw;
}

rchar *
r_x509_general_name_as_oid (const RX509GeneralName * gn)
{
  static const ruint8 oid_tag = R_ASN1_ID (R_ASN1_ID_UNIVERSAL,
      R_ASN1_ID_PRIMITIVE, R_ASN1_ID_OBJECT_IDENTIFIER);
  RAsn1BinTLV tlv;
  rchar * dot = NULL;

  if (r_x509_general_name_type (gn) != R_X509_GENERAL_NAME_REGISTERED_ID)
    return NULL;

  /* Synthesise a TLV over the stored content: the parser checks the
   * tag via start[0] and reads the value from value/len. */
  tlv.start = &oid_tag;
  tlv.len = gn->rawsize;
  tlv.value = gn->raw;
  if (r_asn1_bin_tlv_parse_oid_to_dot (&tlv, &dot) != R_ASN1_DECODER_OK)
    return NULL;
  return dot;
}

const rchar *
r_x509_general_name_as_dn (const RX509GeneralName * gn)
{
  return r_x509_general_name_type (gn) == R_X509_GENERAL_NAME_DIRECTORY ?
      gn->str : NULL;
}

/* Iterate the GeneralName children of the constructed @p tlv points at
 * (a GeneralNames SEQUENCE, or the implicitly-tagged [1] of an AKI),
 * appending each to @p arr. Leaves the decoder stack balanced, unless it
 * returns FALSE. */
static rboolean
r_x509_parse_general_names (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv,
    RPtrArray ** arr)
{
  RAsn1DecoderStatus st;

  if ((st = r_asn1_bin_decoder_into (dec, tlv)) == R_ASN1_DECODER_EOC) {
    r_asn1_bin_decoder_next (dec, tlv);
    return TRUE;
  }
  if (st != R_ASN1_DECODER_OK)
    return FALSE;

  if (*arr == NULL && (*arr = r_ptr_array_new ()) == NULL)
    return FALSE;

  do {
    if (!r_x509_add_general_name (*arr, tlv))
      return FALSE;
  } while (r_asn1_bin_decoder_next (dec, tlv) == R_ASN1_DECODER_OK);

  return r_x509_leave (dec, tlv);
}

static rboolean
r_crypto_x509_authority_key_id (RCryptoX509Cert * cert,
    RAsn1BinDecoder * dec, RAsn1BinTLV * tlv, rboolean critical)
{
  RAsn1DecoderStatus st;

  (void) critical; /* Warning if critical is TRUE! */

  if (!R_ASN1_BIN_TLV_IS_ID (tlv, R_X509_SEQUENCE_ID))
    return FALSE;
  if ((st = r_asn1_bin_decoder_into (dec, tlv)) != R_ASN1_DECODER_OK)
    return st == R_ASN1_DECODER_EOC;
  if (R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_CONTEXT | 0)) {
    if (!r_x509_buf_init (&cert->authorityKeyID, tlv))
      return FALSE;
    r_asn1_bin_decoder_next (dec, tlv);
  }
  if (R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_CONTEXT | R_ASN1_ID_CONSTRUCTED | 1)) {
    /* authorityCertIssuer [1] GeneralNames (implicitly-tagged SEQUENCE OF).
     * parse_general_names descends and on return tlv already sits on the
     * following sibling, so no extra next() here. */
    if (!r_x509_parse_general_names (dec, tlv, &cert->authorityCertIssuer))
      return FALSE;
  }
  if (R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_CONTEXT | 2)) {
    /* authorityCertSerialNumber [2]: keep the raw INTEGER content for
     * a byte-exact re-emit (it has no public accessor). */
    if (!r_x509_buf_init (&cert->authorityCertSerial, tlv))
      return FALSE;
    r_asn1_bin_decoder_next (dec, tlv);
  }

  return r_x509_leave (dec, tlv);
}

static rboolean
r_crypto_x509_subject_key_id (RCryptoX509Cert * cert,
    RAsn1BinDecoder * dec, RAsn1BinTLV * tlv, rboolean critical)
{
  if (R_UNLIKELY (!R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_OCTET_STRING)))
    return FALSE;

  (void) dec;
  (void) critical; /* Warning if critical is TRUE! */

  return r_x509_buf_init (&cert->subjectKeyID, tlv);
}

static rboolean
r_crypto_x509_basic_constraints (RCryptoX509Cert * cert,
    RAsn1BinDecoder * dec, RAsn1BinTLV * tlv, rboolean critical)
{
  RAsn1DecoderStatus st;

  (void) critical;

  if (!R_ASN1_BIN_TLV_IS_ID (tlv, R_X509_SEQUENCE_ID))
    return FALSE;
  if ((st = r_asn1_bin_decoder_into (dec, tlv)) != R_ASN1_DECODER_OK)
    return st == R_ASN1_DECODER_EOC;
  if (R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_BOOLEAN)) {
    if (r_asn1_bin_tlv_parse_boolean (tlv, &cert->ca) != R_ASN1_DECODER_OK)
      return FALSE;
    r_asn1_bin_decoder_next (dec, tlv);
  }

  if (R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_INTEGER)) {
    if (r_asn1_bin_tlv_parse_integer_i32 (tlv, &cert->pathLen) != R_ASN1_DECODER_OK ||
        cert->pathLen < 0)
      return FALSE;
    cert->haspathLen = TRUE;
    r_asn1_bin_decoder_next (dec, tlv);
  }

  return r_x509_leave (dec, tlv);
}

/* The content of a SkipCerts, INTEGER (0..MAX). A value that doesn't fit is more certificates
 * than there are, as is the largest that does. */
static rboolean
r_crypto_x509_parse_skip_certs (const RAsn1BinTLV * tlv, rint32 * value)
{
  rint32 v = 0;
  rsize i;

  if (tlv->len == 0 || (tlv->value[0] & 0x80) != 0 ||
      (tlv->len > 1 && tlv->value[0] == 0 && (tlv->value[1] & 0x80) == 0))
    return FALSE;

  if (tlv->len <= sizeof (v)) {
    for (i = 0; i < tlv->len; i++)
      v = (v << 8) | tlv->value[i];
  } else {
    v = RINT32_MAX;
  }

  *value = v;
  return TRUE;
}

/* [tag] IMPLICIT SkipCerts, which may be absent. */
static rboolean
r_crypto_x509_read_skip_certs (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv, ruint8 tag, rint32 * value)
{
  if (!R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_CONTEXT | tag))
    return TRUE;
  if (!r_crypto_x509_parse_skip_certs (tlv, value))
    return FALSE;
  r_asn1_bin_decoder_next (dec, tlv);
  return TRUE;
}

static rboolean
r_crypto_x509_policy_constraints (RCryptoX509Cert * cert,
    RAsn1BinDecoder * dec, RAsn1BinTLV * tlv, rboolean critical)
{
  RAsn1DecoderStatus st;

  /* PolicyConstraints ::= SEQUENCE { requireExplicitPolicy [0] SkipCerts OPTIONAL,
   * inhibitPolicyMapping [1] SkipCerts OPTIONAL } */
  if (!R_ASN1_BIN_TLV_IS_ID (tlv, R_X509_SEQUENCE_ID))
    return FALSE;
  if ((st = r_asn1_bin_decoder_into (dec, tlv)) != R_ASN1_DECODER_OK)
    return st == R_ASN1_DECODER_EOC;
  if (!r_crypto_x509_read_skip_certs (dec, tlv, 0, &cert->requireExplicitPolicy) ||
      !r_crypto_x509_read_skip_certs (dec, tlv, 1, &cert->inhibitPolicyMapping) ||
      !r_x509_leave (dec, tlv))
    return FALSE;

  /* No path is checked for the policies this asks for. The other policy extensions make no
   * difference when none asks. */
  if (critical && cert->requireExplicitPolicy >= 0)
    cert->unprocessed = TRUE;
  return TRUE;
}

static rboolean
r_crypto_x509_inhibit_any_policy (RCryptoX509Cert * cert,
    RAsn1BinDecoder * dec, RAsn1BinTLV * tlv, rboolean critical)
{
  rint32 skip;

  (void) cert;
  (void) dec;
  (void) critical;

  return R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_INTEGER) && r_crypto_x509_parse_skip_certs (tlv, &skip);
}

static rboolean
r_crypto_x509_key_usage (RCryptoX509Cert * cert,
    RAsn1BinDecoder * dec, RAsn1BinTLV * tlv, rboolean critical)
{
  rsize content_bytes, bits, n;
  RX509KeyUsage usage = 0;

  (void) dec;
  (void) critical;

  if (R_UNLIKELY (!R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_BIT_STRING)))
    return FALSE;
  /* Need at least the unused-bits byte + one content byte, and the
   * unused-bits value must be 0..7 per the BIT STRING spec. */
  if (R_UNLIKELY (tlv->len < 2 || tlv->value[0] > 7))
    return FALSE;

  content_bytes = tlv->len - 1;
  bits = content_bytes * 8 - tlv->value[0];
  /* KeyUsage has nine named bits (0..8); reject obviously oversized
   * encodings before they could shift past the int width. */
  if (R_UNLIKELY (bits > sizeof (RX509KeyUsage) * 8))
    return FALSE;
  /* Only nine KeyUsage bits are defined (0..8); ignore any reserved
   * high bits so the shift below can't reach the int sign bit. */
  if (bits > 9)
    bits = 9;

  /* RFC 5280 / X.690: BIT STRING bit N is the (N % 8)th bit from
   * the MSB of content byte (N / 8). Map each set BIT STRING bit N
   * to bit N of the RX509KeyUsage flag set. */
  for (n = 0; n < bits; n++) {
    if (tlv->value[1 + (n / 8)] & ((ruint8)0x80 >> (n % 8)))
      usage |= (RX509KeyUsage)1 << n;
  }
  /* None is what a certificate without the extension has, and that is good for anything. */
  cert->keyUsage = usage;
  return usage != R_X509_KEY_USAGE_NONE;
}

static rboolean
r_crypto_x509_ext_key_usage (RCryptoX509Cert * cert,
    RAsn1BinDecoder * dec, RAsn1BinTLV * tlv, rboolean critical)
{
  (void) critical;

  if (!r_crypto_asn1_enter (dec, tlv, R_X509_SEQUENCE_ID))
    return FALSE;

  cert->hasextKeyUsage = TRUE;
  /* ExtKeyUsageSyntax ::= SEQUENCE OF KeyPurposeId; visit every OID. */
  do {
    if (!R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_OBJECT_IDENTIFIER))
      return FALSE;
    if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_ID_CE_OID_EXT_KEY_USAGE"\x00"))
      cert->extKeyUsage |= R_X509_EXT_KEY_USAGE_ANY;
    else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_ID_KP_OID_SERVER_AUTH))
      cert->extKeyUsage |= R_X509_EXT_KEY_USAGE_SERVER_AUTH;
    else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_ID_KP_OID_CLIENT_AUTH))
      cert->extKeyUsage |= R_X509_EXT_KEY_USAGE_CLIENT_AUTH;
    else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_ID_KP_OID_CODE_SIGNING))
      cert->extKeyUsage |= R_X509_EXT_KEY_USAGE_CODE_SIGNING;
    else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_ID_KP_OID_EMAIL_PROTECTION))
      cert->extKeyUsage |= R_X509_EXT_KEY_USAGE_EMAIL_PROTECTION;
    else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_ID_KP_OID_TIME_STAMPING))
      cert->extKeyUsage |= R_X509_EXT_KEY_USAGE_TIME_STAMPING;
    else if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_ID_KP_OID_OCSP_SIGNING))
      cert->extKeyUsage |= R_X509_EXT_KEY_USAGE_OCSP_SIGNING;
  } while (r_asn1_bin_decoder_next (dec, tlv) == R_ASN1_DECODER_OK);

  return r_x509_leave (dec, tlv);
}

/* policyQualifiers ::= SEQUENCE OF SEQUENCE { policyQualifierId OID, qualifier ANY }. Whether these
 * are all of the types that RFC 5280 has. */
static rboolean
r_crypto_x509_known_qualifiers (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv)
{
  RAsn1DecoderStatus st;
  rboolean ret = TRUE;

  if (!r_crypto_asn1_enter (dec, tlv, R_X509_SEQUENCE_ID))
    return FALSE;
  do {
    if (!r_crypto_asn1_enter (dec, tlv, R_X509_SEQUENCE_ID)) {
      st = R_ASN1_DECODER_PARSE_ERROR;
      break;
    }
    if (!R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_OBJECT_IDENTIFIER) ||
        (!r_asn1_oid_bin_equals (tlv->value, tlv->len, R_ID_QT_OID_OCPS) &&
         !r_asn1_oid_bin_equals (tlv->value, tlv->len, R_ID_QT_OID_UNOTICE)))
      ret = FALSE;
  } while ((st = r_asn1_bin_decoder_out (dec, tlv)) == R_ASN1_DECODER_OK);
  r_asn1_bin_decoder_out (dec, tlv);

  return ret && st == R_ASN1_DECODER_EOC;
}

static rboolean
r_crypto_x509_certificate_policies (RCryptoX509Cert * cert,
    RAsn1BinDecoder * dec, RAsn1BinTLV * tlv, rboolean critical)
{
  RSList * reversed, * cur, * lst;
  RAsn1DecoderStatus st;
  rchar * oid;

  /* certificatePolicies ::= SEQUENCE OF PolicyInformation, each a SEQUENCE of a policyIdentifier
   * OID and optional policyQualifiers. */
  if (!r_crypto_asn1_enter (dec, tlv, R_X509_SEQUENCE_ID))
    return FALSE;
  do {
    if (!r_crypto_asn1_enter (dec, tlv, R_X509_SEQUENCE_ID) || !R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_OBJECT_IDENTIFIER))
      return FALSE;
    if ((st = r_asn1_bin_tlv_parse_oid_to_dot (tlv, &oid)) == R_ASN1_DECODER_OK) {
      if ((lst = r_slist_prepend (cert->policies, oid)) == cert->policies) {
        r_free (oid);
        return FALSE;
      }
      cert->policies = lst;
    } else if (st == R_ASN1_DECODER_OOM) {
      return FALSE;
    }
    /* Critical takes in the qualifiers (RFC 5280 section 4.2.1.4). */
    if (critical && r_asn1_bin_decoder_next (dec, tlv) != R_ASN1_DECODER_EOC &&
        !r_crypto_x509_known_qualifiers (dec, tlv))
      cert->unprocessed = TRUE;
  } while (r_asn1_bin_decoder_out (dec, tlv) == R_ASN1_DECODER_OK);
  if (!r_x509_leave (dec, tlv))
    return FALSE;

  for (reversed = cert->policies, cert->policies = NULL; (cur = reversed) != NULL; ) {
    reversed = cur->next;
    cur->next = cert->policies;
    cert->policies = cur;
  }

  return TRUE;
}

static rboolean
r_crypto_x509_subject_alt_name (RCryptoX509Cert * cert,
    RAsn1BinDecoder * dec, RAsn1BinTLV * tlv, rboolean critical)
{
  (void) critical;

  if (!R_ASN1_BIN_TLV_IS_ID (tlv, R_X509_SEQUENCE_ID))
    return FALSE;
  return r_x509_parse_general_names (dec, tlv, &cert->sans);
}

static rboolean
r_crypto_x509_name_constraints (RCryptoX509Cert * cert,
    RAsn1BinDecoder * dec, RAsn1BinTLV * tlv, rboolean critical)
{
  RAsn1DecoderStatus st;

  (void) critical;

  /* NameConstraints ::= SEQUENCE { permittedSubtrees [0] OPTIONAL,
   * excludedSubtrees [1] OPTIONAL }, each GeneralSubtrees ::= SEQUENCE
   * OF GeneralSubtree ::= SEQUENCE { base GeneralName, ... }. */
  if (!R_ASN1_BIN_TLV_IS_ID (tlv, R_X509_SEQUENCE_ID))
    return FALSE;
  if ((st = r_asn1_bin_decoder_into (dec, tlv)) != R_ASN1_DECODER_OK)
    return st == R_ASN1_DECODER_EOC;

  /* Walk the (at most two) children. A matched subtree set is descended
   * into, and r_asn1_bin_decoder_out advances to the following child;
   * an unmatched or empty one is stepped over with next. All yield the same
   * status, so a single check drives the loop. */
  do {
    RPtrArray ** arr;

    if (R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_CONTEXT | R_ASN1_ID_CONSTRUCTED | 0))
      arr = &cert->ncPermitted;
    else if (R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_CONTEXT | R_ASN1_ID_CONSTRUCTED | 1))
      arr = &cert->ncExcluded;
    else
      arr = NULL;

    if (arr == NULL || (st = r_asn1_bin_decoder_into (dec, tlv)) == R_ASN1_DECODER_EOC) {
      cert->unprocessed = TRUE;
      st = r_asn1_bin_decoder_next (dec, tlv);
    } else if (st != R_ASN1_DECODER_OK) {
      return FALSE;
    } else if (*arr == NULL && (*arr = r_ptr_array_new ()) == NULL) {
      return FALSE;
    } else {
      /* This [0]/[1] is the GeneralSubtrees SEQUENCE OF; descend into
       * each GeneralSubtree to reach its base GeneralName. */
      do {
        if (!r_crypto_asn1_enter (dec, tlv, R_X509_SEQUENCE_ID) || !r_x509_add_general_name (*arr, tlv))
          return FALSE;
        /* minimum [0] DEFAULT 0, maximum [1] OPTIONAL. Others aren't used (RFC 5280). */
        if ((st = r_asn1_bin_decoder_next (dec, tlv)) == R_ASN1_DECODER_OK) {
          if (!R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_CONTEXT | 0) || tlv->len != 1 || tlv->value[0] != 0 ||
              (st = r_asn1_bin_decoder_next (dec, tlv)) == R_ASN1_DECODER_OK)
            cert->unprocessed = TRUE;
        }
        if (R_ASN1_DECODER_STATUS_ERROR (st))
          return FALSE;
      } while ((st = r_asn1_bin_decoder_out (dec, tlv)) == R_ASN1_DECODER_OK);
      if (st != R_ASN1_DECODER_EOC)
        return FALSE;
      st = r_asn1_bin_decoder_out (dec, tlv);
    }
  } while (st == R_ASN1_DECODER_OK);

  r_asn1_bin_decoder_out (dec, tlv);
  return st == R_ASN1_DECODER_EOC;
}

/* One of the two policies of a mapping, which @oid is NULL for if it can't be written as a string. */
static rboolean
r_crypto_x509_policy_mapping_side (RCryptoX509Cert * cert, const RAsn1BinTLV * tlv, rchar ** oid)
{
  if (!R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_OBJECT_IDENTIFIER))
    return FALSE;
  /* There is no path with a mapping of anyPolicy (RFC 5280 section 6.1.4). */
  if (r_asn1_oid_bin_equals (tlv->value, tlv->len, R_ID_CE_OID_CERTIFICATE_POLICIES"\x00"))
    cert->unprocessed = TRUE;
  return r_asn1_bin_tlv_parse_oid_to_dot (tlv, oid) != R_ASN1_DECODER_OOM;
}

static rboolean
r_crypto_x509_policy_mappings (RCryptoX509Cert * cert,
    RAsn1BinDecoder * dec, RAsn1BinTLV * tlv, rboolean critical)
{
  (void) critical;

  /* PolicyMappings ::= SEQUENCE OF SEQUENCE { issuerDomainPolicy OID,
   * subjectDomainPolicy OID }. */
  if (!r_crypto_asn1_enter (dec, tlv, R_X509_SEQUENCE_ID))
    return FALSE;

  if (cert->policyMappings == NULL &&
      (cert->policyMappings = r_ptr_array_new ()) == NULL)
    return FALSE;

  do {
    RX509PolicyMapping * pm;
    RAsn1DecoderStatus st = R_ASN1_DECODER_PARSE_ERROR;

    if (!r_crypto_asn1_enter (dec, tlv, R_X509_SEQUENCE_ID) ||
        (pm = r_mem_new0 (RX509PolicyMapping)) == NULL)
      return FALSE;

    if (r_crypto_x509_policy_mapping_side (cert, tlv, &pm->issuer) &&
        r_asn1_bin_decoder_next (dec, tlv) == R_ASN1_DECODER_OK &&
        r_crypto_x509_policy_mapping_side (cert, tlv, &pm->subject))
      st = r_asn1_bin_decoder_next (dec, tlv);
    if (st != R_ASN1_DECODER_EOC || r_ptr_array_add (cert->policyMappings, pm,
          (RDestroyNotify) r_x509_policy_mapping_free) == R_PTR_ARRAY_INVALID_IDX) {
      r_x509_policy_mapping_free (pm);
      return FALSE;
    }
  } while (r_asn1_bin_decoder_out (dec, tlv) == R_ASN1_DECODER_OK);

  return r_x509_leave (dec, tlv);
}

static rboolean
r_crypto_x509_cert_v3_parse_extensions (RCryptoX509Cert * cert,
    RAsn1BinDecoder * dec, RAsn1BinTLV * tlv)
{
  RAsn1DecoderStatus res;
  ruint seen = 0;
  static const struct {
    const rchar * oid;
    rsize oidsize;
    RCertX509ExtFunc func;
  } exttbl[] = {
    { R_STR_WITH_SIZE_ARGS (R_ID_CE_OID_AUTHORITY_KEY_ID), r_crypto_x509_authority_key_id },
    { R_STR_WITH_SIZE_ARGS (R_ID_CE_OID_SUBJECT_KEY_ID), r_crypto_x509_subject_key_id },
    { R_STR_WITH_SIZE_ARGS (R_ID_CE_OID_BASIC_CONSTRAINTS), r_crypto_x509_basic_constraints },
    { R_STR_WITH_SIZE_ARGS (R_ID_CE_OID_NAME_CONSTRAINTS), r_crypto_x509_name_constraints },
    { R_STR_WITH_SIZE_ARGS (R_ID_CE_OID_POLICY_CONSTRAINTS), r_crypto_x509_policy_constraints },
    { R_STR_WITH_SIZE_ARGS (R_ID_CE_OID_KEY_USAGE), r_crypto_x509_key_usage },
    { R_STR_WITH_SIZE_ARGS (R_ID_CE_OID_EXT_KEY_USAGE), r_crypto_x509_ext_key_usage },
    { R_STR_WITH_SIZE_ARGS (R_ID_CE_OID_CERTIFICATE_POLICIES), r_crypto_x509_certificate_policies },
    { R_STR_WITH_SIZE_ARGS (R_ID_CE_OID_SUBJECT_ALT_NAME), r_crypto_x509_subject_alt_name },
    { R_STR_WITH_SIZE_ARGS (R_ID_CE_OID_POLICY_MAPPINGS), r_crypto_x509_policy_mappings },
    { R_STR_WITH_SIZE_ARGS (R_ID_CE_OID_INHIBIT_ANY_POLICY), r_crypto_x509_inhibit_any_policy },
  };

  /* Extensions ::= SEQUENCE SIZE (1..MAX) OF SEQUENCE { extnID OID, critical BOOLEAN DEFAULT
   * FALSE, extnValue OCTET STRING }. FALSE may leave the decoder anywhere. */
  if (!R_ASN1_BIN_TLV_IS_ID (tlv, R_X509_SEQUENCE_ID))
    return FALSE;
  if ((res = r_asn1_bin_decoder_into (dec, tlv)) == R_ASN1_DECODER_EOC)
    return R_ASN1_DECODER_STATUS_SUCCESS (r_asn1_bin_decoder_next (dec, tlv));
  if (res != R_ASN1_DECODER_OK)
    return FALSE;

  do {
    const ruint8 * oidp, * end;
    rsize oidsize;
    rboolean critical = FALSE;
    ruint i;

    if (!r_crypto_asn1_enter (dec, tlv, R_X509_SEQUENCE_ID) || !R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_OBJECT_IDENTIFIER))
      return FALSE;
    oidp = tlv->value;
    oidsize = tlv->len;
    if (r_asn1_bin_decoder_next (dec, tlv) != R_ASN1_DECODER_OK)
      return FALSE;
    if (R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_BOOLEAN) &&
        (r_asn1_bin_tlv_parse_boolean (tlv, &critical) != R_ASN1_DECODER_OK ||
         r_asn1_bin_decoder_next (dec, tlv) != R_ASN1_DECODER_OK))
      return FALSE;
    if (!R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_OCTET_STRING))
      return FALSE;
    end = R_ASN1_BIN_TLV_NEXT (tlv);

    for (i = 0; i < R_N_ELEMENTS (exttbl); i++) {
      if (!r_asn1_oid_bin_equals_full (oidp, oidsize, exttbl[i].oid, exttbl[i].oidsize))
        continue;
      if ((seen & (1u << i)) != 0 ||
          r_asn1_bin_decoder_into (dec, tlv) != R_ASN1_DECODER_OK || R_ASN1_BIN_TLV_NEXT (tlv) != end ||
          !exttbl[i].func (cert, dec, tlv, critical))
        return FALSE;
      seen |= 1u << i;
      if (R_ASN1_DECODER_STATUS_ERROR (r_asn1_bin_decoder_out (dec, tlv)))
        return FALSE;
      break;
    }
    if (i == R_N_ELEMENTS (exttbl)) {
      if (critical)
        cert->unprocessed = TRUE;
      r_asn1_bin_decoder_next (dec, tlv);
    }
    if (!r_x509_leave (dec, tlv))
      return FALSE;
  } while (tlv->start != NULL);

  return r_x509_leave (dec, tlv);
}

/* Store a serialNumber INTEGER's raw magnitude (DER leading-zero sign byte
 * stripped). RFC 5280 has it at 20 octets at most, but there are longer ones. */
static rboolean
r_crypto_x509_cert_store_serial (RCryptoX509Cert * cert, const RAsn1BinTLV * tlv)
{
  RAsn1BinTLV serial = *tlv;

  while (serial.len > 1 && serial.value[0] == 0x00) {
    serial.value++;
    serial.len--;
  }

  return serial.len > 0 && r_x509_buf_init (&cert->serial, &serial);
}

/* The type of key that makes signatures with an algorithm, for those that name one. */
static RCryptoAlgorithm
r_crypto_x509_signature_key_algo (const RAsn1BinTLV * tlv)
{
  static const struct {
    const rchar * oid;
    rsize oidsize;
    RCryptoAlgorithm algo;
  } types[] = {
    { R_STR_WITH_SIZE_ARGS (R_RSA_OID_RSASSA_PSS),      R_CRYPTO_ALGO_RSA },
    { R_STR_WITH_SIZE_ARGS (R_RSA_OID_MD5_WITH_RSA),    R_CRYPTO_ALGO_RSA },
    { R_STR_WITH_SIZE_ARGS (R_RSA_OID_SHA1_WITH_RSA),   R_CRYPTO_ALGO_RSA },
    { R_STR_WITH_SIZE_ARGS (R_RSA_OID_SHA224_WITH_RSA), R_CRYPTO_ALGO_RSA },
    { R_STR_WITH_SIZE_ARGS (R_RSA_OID_SHA256_WITH_RSA), R_CRYPTO_ALGO_RSA },
    { R_STR_WITH_SIZE_ARGS (R_RSA_OID_SHA384_WITH_RSA), R_CRYPTO_ALGO_RSA },
    { R_STR_WITH_SIZE_ARGS (R_RSA_OID_SHA512_WITH_RSA), R_CRYPTO_ALGO_RSA },
    { R_STR_WITH_SIZE_ARGS (R_OIW_SECSIG_OID_MD5_RSA),  R_CRYPTO_ALGO_RSA },
    { R_STR_WITH_SIZE_ARGS (R_OIW_SECSIG_OID_MD5_RSA_SIG), R_CRYPTO_ALGO_RSA },
    { R_STR_WITH_SIZE_ARGS (R_OIW_SECSIG_OID_SHA1_RSA), R_CRYPTO_ALGO_RSA },
    { R_STR_WITH_SIZE_ARGS (R_X9CM_OID_DSA_WITH_SHA1),  R_CRYPTO_ALGO_DSA },
    { R_STR_WITH_SIZE_ARGS (R_OIW_SECSIG_OID_SHA1_DSA), R_CRYPTO_ALGO_DSA },
    { R_STR_WITH_SIZE_ARGS (R_ECDSA_OID_SHA1),          R_CRYPTO_ALGO_ECDSA },
    { R_STR_WITH_SIZE_ARGS (R_ECDSA_OID_SHA224),        R_CRYPTO_ALGO_ECDSA },
    { R_STR_WITH_SIZE_ARGS (R_ECDSA_OID_SHA256),        R_CRYPTO_ALGO_ECDSA },
    { R_STR_WITH_SIZE_ARGS (R_ECDSA_OID_SHA384),        R_CRYPTO_ALGO_ECDSA },
    { R_STR_WITH_SIZE_ARGS (R_ECDSA_OID_SHA512),        R_CRYPTO_ALGO_ECDSA },
    { R_STR_WITH_SIZE_ARGS (R_RFC8410_OID_ED25519),     R_CRYPTO_ALGO_ED25519 },
    { R_STR_WITH_SIZE_ARGS (R_RFC8410_OID_ED448),       R_CRYPTO_ALGO_ED448 },
  };
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (types); i++) {
    if (r_asn1_oid_bin_equals_full (tlv->value, tlv->len, types[i].oid, types[i].oidsize))
      return types[i].algo;
  }
  return R_CRYPTO_ALGO_TYPE_COUNT;
}

/* [tag] IMPLICIT BIT STRING, which may be absent. Only one of whole bytes is kept. */
static rboolean
r_crypto_x509_cert_read_unique_id (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv, ruint8 tag, RX509Buf * id)
{
  if (!R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_CONTEXT | tag))
    return TRUE;
  if (tlv->len == 0 || tlv->value[0] > 7)
    return FALSE;
  if (tlv->len > 1 && tlv->value[0] == 0) {
    if ((id->value = r_memdup (tlv->value + 1, tlv->len - 1)) == NULL)
      return FALSE;
    id->size = tlv->len - 1;
  }
  r_asn1_bin_decoder_next (dec, tlv);
  return TRUE;
}

static rboolean
r_x509_read_time (const RAsn1BinTLV * tlv, ruint64 * time)
{
  return (R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_UTC_TIME) ||
      R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_GENERALIZED_TIME)) &&
      r_asn1_bin_tlv_parse_time (tlv, time) == R_ASN1_DECODER_OK;
}

static rboolean
r_crypto_x509_cert_init (RCryptoX509Cert * cert, RAsn1BinDecoder * dec, rsize * size)
{
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;

  if (R_UNLIKELY (r_asn1_bin_decoder_next (dec, &tlv) != R_ASN1_DECODER_OK))
    return FALSE;
  *size = RPOINTER_TO_SIZE (tlv.value - tlv.start) + tlv.len;

  /* X.509 Certificate */
  if (r_crypto_asn1_enter (dec, &tlv, R_X509_SEQUENCE_ID)) {
    const ruint8 * tbs = tlv.start, * algo, * next;
    rsize tbssize = RPOINTER_TO_SIZE (tlv.value - tlv.start) + tlv.len, algosize;
    RMsgDigest * md;

    /* TBSCertificate */
    if (r_crypto_asn1_enter (dec, &tlv, R_X509_SEQUENCE_ID)) {
      /* version - Optional */
      if (R_ASN1_BIN_TLV_IS_ID (&tlv, R_ASN1_ID_CONTEXT | R_ASN1_ID_CONSTRUCTED | 0)) {
        rint32 ver;
        if (r_asn1_bin_decoder_into (dec, &tlv) != R_ASN1_DECODER_OK ||
            !R_ASN1_BIN_TLV_IS_ID (&tlv, R_ASN1_ID_INTEGER) ||
            r_asn1_bin_tlv_parse_integer_i32 (&tlv, &ver) != R_ASN1_DECODER_OK ||
            ver < R_X509_VERSION_V1 || ver > R_X509_VERSION_SUPPORTED)
          goto beach;
        cert->version = ver;
        if (r_asn1_bin_decoder_next (dec, &tlv) != R_ASN1_DECODER_EOC || !r_x509_leave (dec, &tlv))
          goto beach;
      } else {
        cert->version = R_X509_VERSION_V1; /* Default value*/
      }
      /* serialNumber */
      if (!R_ASN1_BIN_TLV_IS_ID (&tlv, R_ASN1_ID_INTEGER) || !r_crypto_x509_cert_store_serial (cert, &tlv))
        goto beach;
      if (r_asn1_bin_decoder_next (dec, &tlv) != R_ASN1_DECODER_OK)
        goto beach;
      /* signature */
      if (!R_ASN1_BIN_TLV_IS_ID (&tlv, R_X509_SEQUENCE_ID))
        goto beach;
      algo = tlv.value;
      algosize = tlv.len;
      if (r_asn1_bin_decoder_next (dec, &tlv) != R_ASN1_DECODER_OK)
        goto beach;
      /* issuer */
      if (r_asn1_bin_tlv_parse_distinguished_name (dec, &tlv, &cert->issuer) != R_ASN1_DECODER_OK)
        goto beach;
      /* validity */
      if (!r_crypto_asn1_enter (dec, &tlv, R_X509_SEQUENCE_ID) ||
          !r_x509_read_time (&tlv, &cert->cert.valid_from) ||
          r_asn1_bin_decoder_next (dec, &tlv) != R_ASN1_DECODER_OK ||
          !r_x509_read_time (&tlv, &cert->cert.valid_to) ||
          r_asn1_bin_decoder_next (dec, &tlv) != R_ASN1_DECODER_EOC || !r_x509_leave (dec, &tlv))
        goto beach;
      /* subject */
      cert->subjectName.size = RPOINTER_TO_SIZE (tlv.value - tlv.start) + tlv.len;
      if ((cert->subjectName.value = r_memdup (tlv.start, cert->subjectName.size)) == NULL)
        goto beach;
      if (r_asn1_bin_tlv_parse_distinguished_name (dec, &tlv, &cert->subject) != R_ASN1_DECODER_OK)
        goto beach;
      /* subjectPublicKeyInfo */
      next = R_ASN1_BIN_TLV_NEXT (&tlv);
      if ((cert->cert.pk = r_crypto_key_from_asn1_public_key (dec, &tlv)) == NULL)
        goto beach;
      /* Something malformed after the key isn't the end of the TBSCertificate. */
      if (tlv.start != (next < tbs + tbssize ? next : NULL))
        goto beach;

      if (cert->version > R_X509_VERSION_V1) {
        if (!r_crypto_x509_cert_read_unique_id (dec, &tlv, 1, &cert->issuerUniqueID) ||
            !r_crypto_x509_cert_read_unique_id (dec, &tlv, 2, &cert->subjectUniqueID))
          goto beach;
        if (cert->version > R_X509_VERSION_V2 &&
            R_ASN1_BIN_TLV_IS_ID (&tlv, R_ASN1_ID_CONTEXT | R_ASN1_ID_CONSTRUCTED | 3)) {
          if (r_asn1_bin_decoder_into (dec, &tlv) != R_ASN1_DECODER_OK ||
              !r_crypto_x509_cert_v3_parse_extensions (cert, dec, &tlv) || !r_x509_leave (dec, &tlv))
            goto beach;
        }
      }
      if (!r_x509_leave (dec, &tlv))
        goto beach;
    } else goto beach;

    /* signatureAlgorithm, which isn't signed itself, but it has to be the same as the
     * signature field that is (RFC 5280 section 4.1.1.2). */
    if (tlv.len != algosize || r_memcmp (tlv.value, algo, algosize) != 0 ||
        !r_crypto_asn1_enter (dec, &tlv, R_X509_SEQUENCE_ID) ||
        !R_ASN1_BIN_TLV_IS_ID (&tlv, R_ASN1_ID_OBJECT_IDENTIFIER))
      goto beach;
    /* PureEdDSA (Ed25519 / Ed448) signs the TBSCertificate directly; there is
     * no digest OID and no pre-hash, so keep a copy of the raw TBS for
     * verification instead of the signhash the hashed schemes precompute. */
    cert->cert.signkey = r_crypto_x509_signature_key_algo (&tlv);
    if (r_asn1_oid_bin_equals (tlv.value, tlv.len, R_RSA_OID_RSASSA_PSS)) {
      /* A signature can't do without the parameters (RFC 4055 section 3.1). */
      if (!r_rsa_pss_params_read (dec, &tlv, &cert->cert.pss) ||
          cert->cert.pss.mdtype == R_MSG_DIGEST_TYPE_NONE)
        goto beach;
      cert->cert.signpss = TRUE;
      cert->cert.signalgo = cert->cert.pss.mdtype;
    } else if (r_asn1_bin_tlv_parse_oid_to_msg_digest_type (&tlv, &cert->cert.signalgo) != R_ASN1_DECODER_OK ||
        r_asn1_bin_decoder_out (dec, &tlv) != R_ASN1_DECODER_OK) {
      goto beach;
    }

    if (cert->cert.signkey == R_CRYPTO_ALGO_ED25519 || cert->cert.signkey == R_CRYPTO_ALGO_ED448) {
      cert->cert.signalgo = R_MSG_DIGEST_TYPE_NONE;
      if ((cert->cert.tbs = r_memdup (tbs, tbssize)) == NULL)
        goto beach;
      cert->cert.tbssize = tbssize;
    } else if ((md = r_msg_digest_new (cert->cert.signalgo)) != NULL) {
      if (!r_msg_digest_update (md, tbs, tbssize) ||
          !r_msg_digest_get_data (md, cert->cert.signhash, sizeof (cert->cert.signhash), NULL)) {
        r_msg_digest_free (md);
        goto beach;
      }

      r_msg_digest_free (md);
    } else goto beach;

    /* signature */
    if (R_ASN1_BIN_TLV_IS_ID (&tlv, R_ASN1_ID_BIT_STRING) &&
        r_asn1_bin_tlv_parse_bit_string_bits (&tlv, &cert->cert.signbits) == R_ASN1_DECODER_OK &&
        cert->cert.signbits >= 8 && cert->cert.signbits % 8 == 0) {
      cert->cert.sign = r_memdup (r_asn1_bin_tlv_bit_string_value (&tlv), cert->cert.signbits / 8);
      if (R_UNLIKELY (cert->cert.sign == NULL)) goto beach;
    } else goto beach;

    r_asn1_bin_decoder_next (dec, &tlv);
    return tlv.start == NULL;
  }

beach:
  return FALSE;
}

/* Emit each GeneralName verbatim: its original context tag and the
 * stored content reproduce the CHOICE alternative byte-for-byte. */
static rboolean
r_crypto_x509_write_general_names (RAsn1BinEncoder * enc, const RPtrArray * arr)
{
  rsize i, n = (arr != NULL) ? r_ptr_array_size (arr) : 0;

  for (i = 0; i < n; i++) {
    const RX509GeneralName * gn = r_ptr_array_get_const (arr, i);
    if (r_asn1_bin_encoder_add_raw (enc, gn->id, gn->raw, gn->rawsize) != R_ASN1_ENCODER_OK)
      return FALSE;
  }

  return TRUE;
}

static rboolean
r_crypto_x509_write_ext_subject_alt_name (const RCryptoX509Cert * cert,
    RAsn1BinEncoder * enc)
{
  const ruint8 id = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE);
  rboolean ret = FALSE;

  if (cert->sans == NULL || r_ptr_array_size (cert->sans) == 0)
    return TRUE;

  if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
    if (r_asn1_bin_encoder_add_oid_rawsz (enc, R_ID_CE_OID_SUBJECT_ALT_NAME) == R_ASN1_ENCODER_OK) {
      if (r_asn1_bin_encoder_begin_octet_string (enc, 0) == R_ASN1_ENCODER_OK) {
        if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
          ret = r_crypto_x509_write_general_names (enc, cert->sans);
          r_asn1_bin_encoder_end_constructed (enc);
        }
        r_asn1_bin_encoder_end_octet_string (enc);
      }
    }
    r_asn1_bin_encoder_end_constructed (enc);
  }

  return ret;
}

/* Emit one GeneralSubtrees set ([0] permitted / [1] excluded), each
 * base GeneralName wrapped in a GeneralSubtree SEQUENCE. */
static rboolean
r_crypto_x509_write_name_constraint_subtrees (RAsn1BinEncoder * enc,
    const RPtrArray * arr, ruint tag)
{
  const ruint8 seqid = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE);
  rboolean ret = FALSE;
  rsize i, n = r_ptr_array_size (arr);

  if (r_asn1_bin_encoder_begin_constructed (enc,
        R_ASN1_ID (R_ASN1_ID_CONTEXT, R_ASN1_ID_CONSTRUCTED, tag), 0) != R_ASN1_ENCODER_OK)
    return FALSE;

  ret = TRUE;
  for (i = 0; i < n && ret; i++) {
    const RX509GeneralName * gn = r_ptr_array_get_const (arr, i);
    ret = FALSE;
    if (r_asn1_bin_encoder_begin_constructed (enc, seqid, 0) == R_ASN1_ENCODER_OK) {
      ret = r_asn1_bin_encoder_add_raw (enc, gn->id, gn->raw, gn->rawsize) == R_ASN1_ENCODER_OK;
      r_asn1_bin_encoder_end_constructed (enc);
    }
  }

  r_asn1_bin_encoder_end_constructed (enc);
  return ret;
}

static rboolean
r_crypto_x509_write_ext_name_constraints (const RCryptoX509Cert * cert,
    RAsn1BinEncoder * enc)
{
  const ruint8 id = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE);
  rboolean ret = FALSE;
  rboolean have_p = cert->ncPermitted != NULL && r_ptr_array_size (cert->ncPermitted) > 0;
  rboolean have_e = cert->ncExcluded != NULL && r_ptr_array_size (cert->ncExcluded) > 0;

  if (!have_p && !have_e)
    return TRUE;

  /* Mark critical (RFC 5280 §4.2.1.10: NameConstraints MUST be critical). */
  if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
    if (r_asn1_bin_encoder_add_oid_rawsz (enc, R_ID_CE_OID_NAME_CONSTRAINTS) == R_ASN1_ENCODER_OK &&
        r_asn1_bin_encoder_add_boolean (enc, TRUE) == R_ASN1_ENCODER_OK) {
      if (r_asn1_bin_encoder_begin_octet_string (enc, 0) == R_ASN1_ENCODER_OK) {
        if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
          ret = TRUE;
          if (ret && have_p)
            ret = r_crypto_x509_write_name_constraint_subtrees (enc, cert->ncPermitted, 0);
          if (ret && have_e)
            ret = r_crypto_x509_write_name_constraint_subtrees (enc, cert->ncExcluded, 1);
          r_asn1_bin_encoder_end_constructed (enc);
        }
        r_asn1_bin_encoder_end_octet_string (enc);
      }
    }
    r_asn1_bin_encoder_end_constructed (enc);
  }

  return ret;
}

static rboolean
r_crypto_x509_write_ext_policy_mappings (const RCryptoX509Cert * cert,
    RAsn1BinEncoder * enc)
{
  const ruint8 id = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE);
  rboolean ret = FALSE;
  rsize i, n = (cert->policyMappings != NULL) ? r_ptr_array_size (cert->policyMappings) : 0;

  if (n == 0)
    return TRUE;

  if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
    if (r_asn1_bin_encoder_add_oid_rawsz (enc, R_ID_CE_OID_POLICY_MAPPINGS) == R_ASN1_ENCODER_OK) {
      if (r_asn1_bin_encoder_begin_octet_string (enc, 0) == R_ASN1_ENCODER_OK) {
        if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
          ret = TRUE;
          for (i = 0; i < n && ret; i++) {
            const RX509PolicyMapping * pm = r_ptr_array_get_const (cert->policyMappings, i);
            ret = FALSE;
            if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
              ret = r_asn1_bin_encoder_add_oid_dot (enc, pm->issuer, -1) == R_ASN1_ENCODER_OK &&
                    r_asn1_bin_encoder_add_oid_dot (enc, pm->subject, -1) == R_ASN1_ENCODER_OK;
              r_asn1_bin_encoder_end_constructed (enc);
            }
          }
          r_asn1_bin_encoder_end_constructed (enc);
        }
        r_asn1_bin_encoder_end_octet_string (enc);
      }
    }
    r_asn1_bin_encoder_end_constructed (enc);
  }

  return ret;
}

static rboolean
r_crypto_x509_write_ext_basic_constraints (const RCryptoX509Cert * cert,
    RAsn1BinEncoder * enc)
{
  const ruint8 id = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE);
  rboolean ret = FALSE;

  if (!cert->haspathLen && !cert->ca)
    return TRUE;

  if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
    if (r_asn1_bin_encoder_add_oid_rawsz (enc, R_ID_CE_OID_BASIC_CONSTRAINTS) == R_ASN1_ENCODER_OK) {
      if (r_asn1_bin_encoder_begin_octet_string (enc, 0) == R_ASN1_ENCODER_OK) {
        if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
          if (cert->ca)
            r_asn1_bin_encoder_add_boolean (enc, TRUE);
          if (cert->haspathLen)
            r_asn1_bin_encoder_add_integer_i32 (enc, cert->pathLen);

          ret = TRUE;
          r_asn1_bin_encoder_end_constructed (enc);
        }

        r_asn1_bin_encoder_end_octet_string (enc);
      }
    }

    r_asn1_bin_encoder_end_constructed (enc);
  }

  return ret;
}

static rboolean
r_crypto_x509_write_ext_key_usage (const RCryptoX509Cert * cert,
    RAsn1BinEncoder * enc)
{
  const ruint8 id = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE);
  rboolean ret = FALSE;
  RX509KeyUsage usage = cert->keyUsage;
  ruint8 bsbuf[3] = { 0, };
  ruint used_bits = 0, n, nbytes;

  if (usage == R_X509_KEY_USAGE_NONE)
    return TRUE;

  /* RFC 5280 / X.690 minimal DER: bit N of KeyUsage lives at the
   * (N % 8)th position from the MSB of content byte (N / 8). Find
   * the highest set bit to size the encoding, then place each set
   * bit at its MSB-relative position. */
  for (n = 0; n < sizeof (RX509KeyUsage) * 8; n++) {
    if (usage & ((RX509KeyUsage)1 << n))
      used_bits = n + 1;
  }
  nbytes = (used_bits + 7) / 8;
  for (n = 0; n < used_bits; n++) {
    if (usage & ((RX509KeyUsage)1 << n))
      bsbuf[1 + (n / 8)] |= (ruint8)0x80 >> (n % 8);
  }
  bsbuf[0] = (ruint8)(nbytes * 8 - used_bits);

  /* Mark critical */
  if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
    if (r_asn1_bin_encoder_add_oid_rawsz (enc, R_ID_CE_OID_KEY_USAGE) == R_ASN1_ENCODER_OK &&
        r_asn1_bin_encoder_add_boolean (enc, TRUE) == R_ASN1_ENCODER_OK) {
      if (r_asn1_bin_encoder_begin_octet_string (enc, 0) == R_ASN1_ENCODER_OK) {
        /* add_bit_string_raw always emits unused-bits = 0 and the
         * raw bytes after, so use add_raw with an unused-bits byte
         * we control. */
        ret = r_asn1_bin_encoder_add_raw (enc,
            R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_PRIMITIVE, R_ASN1_ID_BIT_STRING),
            bsbuf, 1 + nbytes) == R_ASN1_ENCODER_OK;
        r_asn1_bin_encoder_end_octet_string (enc);
      }
    }

    r_asn1_bin_encoder_end_constructed (enc);
  }

  return ret;
}

static rboolean
r_crypto_x509_write_ext_ext_key_usage (const RCryptoX509Cert * cert,
    RAsn1BinEncoder * enc)
{
  const ruint8 id = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE);
  rboolean ret = FALSE;

  if (cert->extKeyUsage == R_X509_EXT_KEY_USAGE_NONE)
    return TRUE;

  /* ExtKeyUsageSyntax ::= SEQUENCE OF KeyPurposeId: all purpose OIDs are
   * direct children of one SEQUENCE inside the extnValue OCTET STRING. */
  if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
    if (r_asn1_bin_encoder_add_oid_rawsz (enc, R_ID_CE_OID_EXT_KEY_USAGE) == R_ASN1_ENCODER_OK) {
      if (r_asn1_bin_encoder_begin_octet_string (enc, 0) == R_ASN1_ENCODER_OK) {
        if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
          ret = TRUE;
          if (cert->extKeyUsage & R_X509_EXT_KEY_USAGE_ANY)
            r_asn1_bin_encoder_add_raw (enc, R_ASN1_ID_OBJECT_IDENTIFIER,
                R_STR_WITH_SIZE_ARGS (R_ID_CE_OID_EXT_KEY_USAGE"\x00"));
          if (cert->extKeyUsage & R_X509_EXT_KEY_USAGE_SERVER_AUTH)
            r_asn1_bin_encoder_add_oid_rawsz (enc, R_ID_KP_OID_SERVER_AUTH);
          if (cert->extKeyUsage & R_X509_EXT_KEY_USAGE_CLIENT_AUTH)
            r_asn1_bin_encoder_add_oid_rawsz (enc, R_ID_KP_OID_CLIENT_AUTH);
          if (cert->extKeyUsage & R_X509_EXT_KEY_USAGE_CODE_SIGNING)
            r_asn1_bin_encoder_add_oid_rawsz (enc, R_ID_KP_OID_CODE_SIGNING);
          if (cert->extKeyUsage & R_X509_EXT_KEY_USAGE_EMAIL_PROTECTION)
            r_asn1_bin_encoder_add_oid_rawsz (enc, R_ID_KP_OID_EMAIL_PROTECTION);
          if (cert->extKeyUsage & R_X509_EXT_KEY_USAGE_TIME_STAMPING)
            r_asn1_bin_encoder_add_oid_rawsz (enc, R_ID_KP_OID_TIME_STAMPING);
          if (cert->extKeyUsage & R_X509_EXT_KEY_USAGE_OCSP_SIGNING)
            r_asn1_bin_encoder_add_oid_rawsz (enc, R_ID_KP_OID_OCSP_SIGNING);
          r_asn1_bin_encoder_end_constructed (enc);
        }
        r_asn1_bin_encoder_end_octet_string (enc);
      }
    }

    r_asn1_bin_encoder_end_constructed (enc);
  }

  return ret;
}

static rboolean
r_crypto_x509_write_ext_subject_key_id (const RCryptoX509Cert * cert,
    RAsn1BinEncoder * enc)
{
  const ruint8 id = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE);
  rboolean ret = FALSE;

  if (cert->subjectKeyID.value == NULL)
    return TRUE;

  if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
    if (r_asn1_bin_encoder_add_oid_rawsz (enc, R_ID_CE_OID_SUBJECT_KEY_ID) == R_ASN1_ENCODER_OK) {
      if (r_asn1_bin_encoder_begin_octet_string (enc, 0) == R_ASN1_ENCODER_OK) {
        if (r_asn1_bin_encoder_add_raw (enc,
              R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_PRIMITIVE, R_ASN1_ID_OCTET_STRING),
              cert->subjectKeyID.value, cert->subjectKeyID.size) == R_ASN1_ENCODER_OK)
          ret = TRUE;

        r_asn1_bin_encoder_end_octet_string (enc);
      }
    }

    r_asn1_bin_encoder_end_constructed (enc);
  }

  return ret;
}

static rboolean
r_crypto_x509_write_ext_authority_key_id (const RCryptoX509Cert * cert,
    RAsn1BinEncoder * enc)
{
  const ruint8 id = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE);
  rboolean ret = FALSE;
  rboolean have_issuer = cert->authorityCertIssuer != NULL &&
      r_ptr_array_size (cert->authorityCertIssuer) > 0;

  if (cert->authorityKeyID.value == NULL && !have_issuer)
    return TRUE;

  if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
    if (r_asn1_bin_encoder_add_oid_rawsz (enc, R_ID_CE_OID_AUTHORITY_KEY_ID) == R_ASN1_ENCODER_OK) {
      if (r_asn1_bin_encoder_begin_octet_string (enc, 0) == R_ASN1_ENCODER_OK) {
        if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
          ret = TRUE;
          /* keyIdentifier [0] */
          if (ret && cert->authorityKeyID.value != NULL)
            ret = r_asn1_bin_encoder_add_raw (enc,
                R_ASN1_ID (R_ASN1_ID_CONTEXT, R_ASN1_ID_PRIMITIVE, 0),
                cert->authorityKeyID.value, cert->authorityKeyID.size) == R_ASN1_ENCODER_OK;
          /* authorityCertIssuer [1] and authorityCertSerialNumber [2]
           * are both-present-or-both-absent (RFC 5280 §4.2.1.1). */
          if (ret && have_issuer) {
            if (r_asn1_bin_encoder_begin_constructed (enc,
                  R_ASN1_ID (R_ASN1_ID_CONTEXT, R_ASN1_ID_CONSTRUCTED, 1), 0) == R_ASN1_ENCODER_OK) {
              ret = r_crypto_x509_write_general_names (enc, cert->authorityCertIssuer);
              r_asn1_bin_encoder_end_constructed (enc);
            } else {
              ret = FALSE;
            }
            if (ret && cert->authorityCertSerial.value != NULL)
              ret = r_asn1_bin_encoder_add_raw (enc,
                  R_ASN1_ID (R_ASN1_ID_CONTEXT, R_ASN1_ID_PRIMITIVE, 2),
                  cert->authorityCertSerial.value, cert->authorityCertSerial.size) == R_ASN1_ENCODER_OK;
          }
          r_asn1_bin_encoder_end_constructed (enc);
        }

        r_asn1_bin_encoder_end_octet_string (enc);
      }
    }

    r_asn1_bin_encoder_end_constructed (enc);
  }

  return ret;
}

static rboolean
r_crypto_x509_write_skip_certs (RAsn1BinEncoder * enc, ruint8 tag, rint32 value)
{
  ruint8 buf[sizeof (rint32)];
  ruint i, n;

  if (value < 0)
    return TRUE;
  /* The top bit is the sign */
  for (n = 1; n < sizeof (buf) && (value >> (n * 8 - 1)) != 0; n++);
  for (i = 0; i < n; i++)
    buf[i] = (ruint8)(value >> ((n - 1 - i) * 8));
  return r_asn1_bin_encoder_add_raw (enc, R_ASN1_ID_CONTEXT | tag, buf, n) == R_ASN1_ENCODER_OK;
}

static rboolean
r_crypto_x509_write_ext_policy_constraints (const RCryptoX509Cert * cert,
    RAsn1BinEncoder * enc)
{
  const ruint8 id = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE);
  rboolean ret = FALSE;

  if (cert->requireExplicitPolicy < 0 && cert->inhibitPolicyMapping < 0)
    return TRUE;

  /* Mark critical */
  if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
    if (r_asn1_bin_encoder_add_oid_rawsz (enc, R_ID_CE_OID_POLICY_CONSTRAINTS) == R_ASN1_ENCODER_OK &&
        r_asn1_bin_encoder_add_boolean (enc, TRUE) == R_ASN1_ENCODER_OK) {
      if (r_asn1_bin_encoder_begin_octet_string (enc, 0) == R_ASN1_ENCODER_OK) {
        if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
          ret = r_crypto_x509_write_skip_certs (enc, 0, cert->requireExplicitPolicy) &&
              r_crypto_x509_write_skip_certs (enc, 1, cert->inhibitPolicyMapping);
          r_asn1_bin_encoder_end_constructed (enc);
        }
        r_asn1_bin_encoder_end_octet_string (enc);
      }
    }

    r_asn1_bin_encoder_end_constructed (enc);
  }

  return ret;
}

static rboolean
r_crypto_x509_write_ext_certificate_policies (const RCryptoX509Cert * cert,
    RAsn1BinEncoder * enc)
{
  const ruint8 id = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE);
  rboolean ret = FALSE;
  RSList * cur;

  if (cert->policies == NULL)
    return TRUE;

  if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) != R_ASN1_ENCODER_OK)
    return FALSE;

  if (r_asn1_bin_encoder_add_oid_rawsz (enc, R_ID_CE_OID_CERTIFICATE_POLICIES) != R_ASN1_ENCODER_OK)
    goto end_outer;

  if (r_asn1_bin_encoder_begin_octet_string (enc, 0) != R_ASN1_ENCODER_OK)
    goto end_outer;

  /* certificatePolicies ::= SEQUENCE OF PolicyInformation: one outer
   * SEQUENCE holds a PolicyInformation SEQUENCE per policyIdentifier. */
  if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
    ret = TRUE;
    for (cur = cert->policies; cur != NULL && ret; cur = cur->next) {
      ret = FALSE;
      if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
        ret = r_asn1_bin_encoder_add_oid_dot (enc, (const rchar *)cur->data, -1) == R_ASN1_ENCODER_OK;
        r_asn1_bin_encoder_end_constructed (enc);
      }
    }
    r_asn1_bin_encoder_end_constructed (enc);
  }

  r_asn1_bin_encoder_end_octet_string (enc);

end_outer:
  r_asn1_bin_encoder_end_constructed (enc);
  return ret;
}

static const rchar *
r_rsa_signalgo_get_asn1_oid (RMsgDigestType signalgo)
{
  switch (signalgo) {
    case R_MSG_DIGEST_TYPE_MD2:
      return R_RSA_OID_MD2_WITH_RSA;
    case R_MSG_DIGEST_TYPE_MD5:
      return R_RSA_OID_MD5_WITH_RSA;
    case R_MSG_DIGEST_TYPE_SHA1:
      return R_RSA_OID_SHA1_WITH_RSA;
    case R_MSG_DIGEST_TYPE_SHA256:
      return R_RSA_OID_SHA256_WITH_RSA;
    case R_MSG_DIGEST_TYPE_SHA384:
      return R_RSA_OID_SHA384_WITH_RSA;
    case R_MSG_DIGEST_TYPE_SHA512:
      return R_RSA_OID_SHA512_WITH_RSA;
    case R_MSG_DIGEST_TYPE_SHA224:
      return R_RSA_OID_SHA224_WITH_RSA;
    default:
      break;
  }

  return NULL;
}

static const rchar *
r_ecdsa_signalgo_get_asn1_oid (RMsgDigestType signalgo)
{
  switch (signalgo) {
    case R_MSG_DIGEST_TYPE_SHA1:
      return R_ECDSA_OID_SHA1;
    case R_MSG_DIGEST_TYPE_SHA224:
      return R_ECDSA_OID_SHA224;
    case R_MSG_DIGEST_TYPE_SHA256:
      return R_ECDSA_OID_SHA256;
    case R_MSG_DIGEST_TYPE_SHA384:
      return R_ECDSA_OID_SHA384;
    case R_MSG_DIGEST_TYPE_SHA512:
      return R_ECDSA_OID_SHA512;
    default:
      break;
  }

  return NULL;
}

/* The algorithm goes by the key of the issuer, which may be of another type than the one in the
 * certificate. */
static rboolean
r_crypto_x509_cert_write_signalgo (const RCryptoCert * cert, RAsn1BinEncoder * enc)
{
  const ruint8 id = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE);
  const rchar * oid = NULL;
  rboolean ret;

  if (cert->signpss)
    return r_rsa_pss_params_write (enc, &cert->pss);

  if (cert->signkey == R_CRYPTO_ALGO_RSA)
    oid = r_rsa_signalgo_get_asn1_oid (cert->signalgo);
  else if (cert->signkey == R_CRYPTO_ALGO_ECDSA)
    oid = r_ecdsa_signalgo_get_asn1_oid (cert->signalgo);
  else if (cert->signkey == R_CRYPTO_ALGO_DSA)
    oid = R_X9CM_OID_DSA_WITH_SHA1;
  else if (cert->signkey == R_CRYPTO_ALGO_ED25519)
    oid = R_RFC8410_OID_ED25519;
  else if (cert->signkey == R_CRYPTO_ALGO_ED448)
    oid = R_RFC8410_OID_ED448;

  if (oid == NULL || r_asn1_bin_encoder_begin_constructed (enc, id, 0) != R_ASN1_ENCODER_OK)
    return FALSE;
  ret = r_asn1_bin_encoder_add_oid_rawsz (enc, oid) == R_ASN1_ENCODER_OK &&
      (cert->signkey != R_CRYPTO_ALGO_RSA || r_asn1_bin_encoder_add_null (enc) == R_ASN1_ENCODER_OK);
  r_asn1_bin_encoder_end_constructed (enc);
  return ret;
}

static rboolean
r_crypto_x509_cert_write_unique_id (RAsn1BinEncoder * enc, ruint8 tag, const RX509Buf * id)
{
  RAsn1EncoderStatus st;
  ruint8 * bits;

  if (id->value == NULL)
    return TRUE;
  if ((bits = r_malloc (id->size + 1)) == NULL)
    return FALSE;
  bits[0] = 0;
  r_memcpy (bits + 1, id->value, id->size);
  st = r_asn1_bin_encoder_add_raw (enc, R_ASN1_ID_CONTEXT | tag, bits, id->size + 1);
  r_free (bits);
  return st == R_ASN1_ENCODER_OK;
}

static RCryptoResult
r_crypto_x509_cert_export (const RCryptoCert * ccert, RAsn1BinEncoder * enc)
{
  RCryptoResult ret = R_CRYPTO_ERROR;
  const RCryptoX509Cert * cert = (const RCryptoX509Cert *)ccert;
  const ruint8 id = R_ASN1_ID (R_ASN1_ID_UNIVERSAL, R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE);

  if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
    /* TBSCertificate */
    if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
      /* version */
      if (cert->version > R_X509_VERSION_V1) {
        if (r_asn1_bin_encoder_begin_constructed (enc,
              R_ASN1_ID (R_ASN1_ID_CONTEXT, R_ASN1_ID_CONSTRUCTED, 0),
              0) == R_ASN1_ENCODER_OK) {
          if (r_asn1_bin_encoder_add_integer_i32 (enc, cert->version) == R_ASN1_ENCODER_OK)
            ret = R_CRYPTO_OK;
          r_asn1_bin_encoder_end_constructed (enc);
        }
        if (ret != R_CRYPTO_OK) goto beach;
        else ret = R_CRYPTO_ERROR;
      }

      /* serialNumber */
      {
        rmpint serial;
        RAsn1EncoderStatus es;
        r_mpint_init_binary (&serial, cert->serial.value, cert->serial.size);
        es = r_asn1_bin_encoder_add_integer_mpint (enc, &serial);
        r_mpint_clear (&serial);
        if (es != R_ASN1_ENCODER_OK)
          goto beach;
      }

      /* signature algo */
      if (!r_crypto_x509_cert_write_signalgo (ccert, enc))
        goto beach;

      /* issuer - distinguished name */
      if (r_asn1_bin_encoder_add_distinguished_name (enc, cert->issuer) != R_ASN1_ENCODER_OK)
        goto beach;

      /* validity */
      if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
        if (r_asn1_bin_encoder_add_utc_time (enc, ccert->valid_from) == R_ASN1_ENCODER_OK &&
            r_asn1_bin_encoder_add_utc_time (enc, ccert->valid_to) == R_ASN1_ENCODER_OK)
          ret = R_CRYPTO_OK;
        r_asn1_bin_encoder_end_constructed (enc);
      }
      if (ret != R_CRYPTO_OK) goto beach;
      else ret = R_CRYPTO_ERROR;

      /* subject - distinguished name */
      if (r_asn1_bin_encoder_add_distinguished_name (enc, cert->subject) != R_ASN1_ENCODER_OK)
        goto beach;

      /* subjectPublicKeyInfo */
      if ((ret = r_crypto_key_to_asn1 (ccert->pk, enc)) != R_CRYPTO_OK)
        goto beach;
      else
        ret = R_CRYPTO_ERROR;

      if (cert->version > R_X509_VERSION_V1) {
        if (!r_crypto_x509_cert_write_unique_id (enc, 1, &cert->issuerUniqueID) ||
            !r_crypto_x509_cert_write_unique_id (enc, 2, &cert->subjectUniqueID))
          goto beach;
      }
      if (cert->version > R_X509_VERSION_V2) {
        /* extensions */
        if (r_asn1_bin_encoder_begin_constructed (enc,
              R_ASN1_ID (R_ASN1_ID_CONTEXT, R_ASN1_ID_CONSTRUCTED, 3),
              0) == R_ASN1_ENCODER_OK) {
          if (r_asn1_bin_encoder_begin_constructed (enc, id, 0) == R_ASN1_ENCODER_OK) {
            if (r_crypto_x509_write_ext_subject_key_id (cert, enc) &&
                r_crypto_x509_write_ext_authority_key_id (cert, enc) &&
                r_crypto_x509_write_ext_basic_constraints (cert, enc) &&
                r_crypto_x509_write_ext_key_usage (cert, enc) &&
                r_crypto_x509_write_ext_ext_key_usage (cert, enc) &&
                r_crypto_x509_write_ext_policy_constraints (cert, enc) &&
                r_crypto_x509_write_ext_certificate_policies (cert, enc) &&
                r_crypto_x509_write_ext_subject_alt_name (cert, enc) &&
                r_crypto_x509_write_ext_name_constraints (cert, enc) &&
                r_crypto_x509_write_ext_policy_mappings (cert, enc))
              ret = R_CRYPTO_OK;
            r_asn1_bin_encoder_end_constructed (enc);
          }
          r_asn1_bin_encoder_end_constructed (enc);
        }
        if (ret != R_CRYPTO_OK) goto beach;
        else ret = R_CRYPTO_ERROR;
      }

      ret = R_CRYPTO_OK;
beach:
      r_asn1_bin_encoder_end_constructed (enc);
    }

    /* signatureAlgorithm */
    if (ret == R_CRYPTO_OK && !r_crypto_x509_cert_write_signalgo (ccert, enc))
      ret = R_CRYPTO_ERROR;

    if (ret == R_CRYPTO_OK) {
      /* signature */
      if (r_asn1_bin_encoder_add_bit_string_raw (enc,
            ccert->sign, ccert->signbits / 8) != R_ASN1_ENCODER_OK)
        ret = R_CRYPTO_ERROR;
    }

    r_asn1_bin_encoder_end_constructed (enc);
  }

  return ret;
}

static void
r_crypto_x509_cert_free (RCryptoX509Cert * cert)
{
  r_crypto_cert_destroy ((RCryptoCert *)cert);
  r_free (cert->serial.value);
  r_free (cert->issuer);
  r_free (cert->subject);
  r_free (cert->subjectName.value);
  r_free (cert->issuerUniqueID.value);
  r_free (cert->subjectUniqueID.value);
  r_free (cert->subjectKeyID.value);
  r_free (cert->authorityKeyID.value);
  r_free (cert->authorityCertSerial.value);
  r_free (cert->authority);
  r_slist_destroy_full (cert->policies, r_free);
  if (cert->sans != NULL) r_ptr_array_unref (cert->sans);
  if (cert->authorityCertIssuer != NULL) r_ptr_array_unref (cert->authorityCertIssuer);
  if (cert->ncPermitted != NULL) r_ptr_array_unref (cert->ncPermitted);
  if (cert->ncExcluded != NULL) r_ptr_array_unref (cert->ncExcluded);
  if (cert->policyMappings != NULL) r_ptr_array_unref (cert->policyMappings);
  r_free (cert);
}

RCryptoCert *
r_crypto_x509_cert_new (rconstpointer data, rsize size)
{
  RBuffer * buf;
  RCryptoCert * ret;

  if ((buf = r_buffer_new_dup (data, size)) != NULL) {
    ret = r_crypto_x509_cert_new_from_buffer (buf);
    r_buffer_unref (buf);
  } else {
    ret = NULL;
  }

  return ret;
}

RCryptoCert *
r_crypto_x509_cert_new_take (rpointer data, rsize size)
{
  RBuffer * buf;
  RCryptoCert * ret;

  if ((buf = r_buffer_new_take (data, size)) != NULL) {
    ret = r_crypto_x509_cert_new_from_buffer (buf);
    r_buffer_unref (buf);
  } else {
    ret = NULL;
  }

  return ret;
}

RCryptoCert *
r_crypto_x509_cert_new_from_buffer (RBuffer * buf)
{
  RAsn1BinDecoder * dec;
  RCryptoX509Cert * ret;

  if (R_UNLIKELY (buf == NULL))
    return NULL;

  if ((ret = r_mem_new0 (RCryptoX509Cert)) != NULL) {
    RMemMapInfo info = R_MEM_MAP_INFO_INIT;
    r_ref_init (ret, r_crypto_x509_cert_free);
    ret->cert.export = r_crypto_x509_cert_export;
    ret->requireExplicitPolicy = ret->inhibitPolicyMapping = -1;

    if (r_buffer_map (buf, &info, R_MEM_MAP_READ)) {
      if ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, info.data, info.size)) != NULL) {
        rsize size = 0;

        ret->cert.type = R_CRYPTO_CERT_X509;
        ret->cert.strtype = "X.509";

        /* What comes after it in buf is no part of the certificate. */
        if (!r_crypto_x509_cert_init (ret, dec, &size) ||
            (ret->cert.certdata = size == info.size ? r_buffer_ref (buf) :
             r_buffer_view (buf, 0, (rssize)size)) == NULL) {
          r_crypto_cert_unref (ret);
          ret = NULL;
        }
        r_asn1_bin_decoder_unref (dec);
      } else {
        r_crypto_cert_unref (ret);
        ret = NULL;
      }
      r_buffer_unmap (buf, &info);
    } else {
      r_crypto_cert_unref (ret);
      ret = NULL;
    }
  }

  return (RCryptoCert *)ret;
}

RX509Version
r_crypto_x509_cert_version (const RCryptoCert * cert)
{
  return ((const RCryptoX509Cert *)cert)->version;
}

ruint64
r_crypto_x509_cert_serial_number (const RCryptoCert * cert)
{
  const RCryptoX509Cert * c = (const RCryptoX509Cert *)cert;
  ruint64 v = 0;
  rsize i;

  /* Low 64 bits for serials wider than 8 bytes (the full value is available
   * via r_crypto_x509_cert_serial). */
  for (i = 0; i < c->serial.size; i++)
    v = (v << 8) | c->serial.value[i];

  return v;
}

const ruint8 *
r_crypto_x509_cert_serial (const RCryptoCert * cert, rsize * size)
{
  const RCryptoX509Cert * c = (const RCryptoX509Cert *)cert;

  if (size != NULL)
    *size = c->serial.size;
  return c->serial.value;
}

const rchar *
r_crypto_x509_cert_issuer (const RCryptoCert * cert)
{
  return ((const RCryptoX509Cert *)cert)->issuer;
}

const rchar *
r_crypto_x509_cert_subject (const RCryptoCert * cert)
{
  return ((const RCryptoX509Cert *)cert)->subject;
}

const ruint8 *
r_crypto_x509_cert_issuer_unique_id (const RCryptoCert * cert, rsize * size)
{
  if (size != NULL)
    *size = ((const RCryptoX509Cert *)cert)->issuerUniqueID.size;
  return ((const RCryptoX509Cert *)cert)->issuerUniqueID.value;
}

const ruint8 *
r_crypto_x509_cert_subject_unique_id (const RCryptoCert * cert, rsize * size)
{
  if (size != NULL)
    *size = ((const RCryptoX509Cert *)cert)->subjectUniqueID.size;
  return ((const RCryptoX509Cert *)cert)->subjectUniqueID.value;
}

const ruint8 *
r_crypto_x509_cert_subject_key_id (const RCryptoCert * cert, rsize * size)
{
  if (size != NULL)
    *size = ((const RCryptoX509Cert *)cert)->subjectKeyID.size;
  return ((const RCryptoX509Cert *)cert)->subjectKeyID.value;
}

const ruint8 *
r_crypto_x509_cert_authority_key_id (const RCryptoCert * cert, rsize * size)
{
  if (size != NULL)
    *size = ((const RCryptoX509Cert *)cert)->authorityKeyID.size;
  return ((const RCryptoX509Cert *)cert)->authorityKeyID.value;
}

RX509KeyUsage
r_crypto_x509_cert_key_usage (const RCryptoCert * cert)
{
  return ((const RCryptoX509Cert *)cert)->keyUsage;
}

RX509ExtKeyUsage
r_crypto_x509_cert_ext_key_usage (const RCryptoCert * cert)
{
  return ((const RCryptoX509Cert *)cert)->extKeyUsage;
}

rboolean
r_crypto_x509_cert_is_ca (const RCryptoCert * cert)
{
  return ((const RCryptoX509Cert *)cert)->ca;
}

rint32
r_crypto_x509_cert_path_len (const RCryptoCert * cert)
{
  const RCryptoX509Cert * x = (const RCryptoX509Cert *)cert;
  return x->haspathLen ? x->pathLen : -1;
}

rboolean
r_crypto_x509_cert_has_ext_key_usage (const RCryptoCert * cert)
{
  return ((const RCryptoX509Cert *)cert)->hasextKeyUsage;
}

rboolean
r_crypto_x509_cert_has_unprocessed (const RCryptoCert * cert)
{
  return ((const RCryptoX509Cert *)cert)->unprocessed;
}

rboolean
r_crypto_x509_cert_is_self_issued (const RCryptoCert * cert)
{
  return r_str_equals (((const RCryptoX509Cert *)cert)->issuer,
      ((const RCryptoX509Cert *)cert)->subject);
}

rboolean
r_crypto_x509_cert_is_self_signed (const RCryptoCert * cert)
{
  const RCryptoX509Cert * c = (const RCryptoX509Cert *)cert;

  return c->authorityKeyID.value == NULL || (c->subjectKeyID.value != NULL &&
      c->authorityKeyID.size == c->subjectKeyID.size &&
      r_memcmp (c->authorityKeyID.value, c->subjectKeyID.value, c->subjectKeyID.size) == 0);
}

rboolean
r_crypto_x509_cert_has_policy (const RCryptoCert * cert, const rchar * policy)
{
  const RCryptoX509Cert * x509 = (const RCryptoX509Cert *)cert;
  RSList * it;

  for (it = x509->policies; it != NULL; it = it->next) {
    if (r_str_equals (policy, it->data))
      return TRUE;
  }

  return FALSE;
}

/* Without the case that ASCII has. What the locale says of it is no matter: in some 'i' isn't the
 * lower case of 'I'. */
static rboolean
r_x509_ascii_equals (const rchar * a, rsize asize, const rchar * b, rsize bsize)
{
  rsize i;

  if (asize != bsize)
    return FALSE;
  for (i = 0; i < asize; i++) {
    if ((r_ascii_lower (a[i])) != (r_ascii_lower (b[i])))
      return FALSE;
  }

  return TRUE;
}

/* Match a presented dNSName @pattern against @host (RFC 6125): exact and
 * case-insensitive, with a single leftmost-label '*' wildcard that matches
 * exactly one label and never spans a dot. */
static rboolean
r_x509_host_match_dns (const rchar * host, rsize size, const rchar * pattern)
{
  const rsize patsize = r_strlen (pattern);

  if (r_x509_ascii_equals (host, size, pattern, patsize))
    return TRUE;

  if (pattern[0] == '*' && pattern[1] == '.') {
    const rchar * hdot = r_strchr (host, '.');
    /* host's first label must be non-empty and the remainder must equal the
     * pattern's suffix (the part from the dot after '*'). */
    if (hdot != NULL && hdot != host &&
        r_x509_ascii_equals (hdot, size - (rsize)(hdot - host), pattern + 1, patsize - 1))
      return TRUE;
  }

  return FALSE;
}

rboolean
r_crypto_x509_host_match_dns (const rchar * host, const rchar * pattern)
{
  if (R_UNLIKELY (host == NULL || pattern == NULL ||
        *host == '\0' || *pattern == '\0'))
    return FALSE;
  return r_x509_host_match_dns (host, r_strlen (host), pattern);
}

/* Render @host as raw IP octets if it is an IPv4/IPv6 literal; returns the
 * length (4 or 16) or 0 when @host is not an IP literal. That takes no memory, without
 * which an address would be compared like a DNS name. */
static rsize
r_x509_host_ip_octets (const rchar * host, ruint8 out[16])
{
  return r_socket_address_parse_ipv4 (host, out) ? 4 :
    r_socket_address_parse_ipv6 (host, out) ? 16 : 0;
}

rboolean
r_crypto_x509_cert_verify_host (const RCryptoCert * cert, const rchar * host)
{
  ruint8 wantip[16];
  rsize wantlen, hostlen, i, n;

  if (R_UNLIKELY (cert == NULL || host == NULL || *host == '\0'))
    return FALSE;

  /* A dot at the end only says that the name is complete (RFC 3986 3.2.2); a
   * dNSName never has it. */
  hostlen = r_strlen (host);
  if (hostlen > 1 && host[hostlen - 1] == '.')
    hostlen--;

  n = r_crypto_x509_cert_subject_alt_name_count (cert);
  wantlen = r_x509_host_ip_octets (host, wantip);

  for (i = 0; i < n; i++) {
    const RX509GeneralName * gn = r_crypto_x509_cert_subject_alt_name (cert, i);

    if (wantlen > 0) {
      /* IP literal: match an iPAddress SAN by octets only. */
      if (r_x509_general_name_type (gn) == R_X509_GENERAL_NAME_IP) {
        rsize iplen;
        const ruint8 * ip = r_x509_general_name_as_ip (gn, &iplen);
        if (ip != NULL && iplen == wantlen &&
            r_memcmp_ct (ip, wantip, wantlen) == 0)
          return TRUE;
      }
    } else {
      /* DNS name: match a dNSName SAN (with wildcard). CN is not consulted --
       * SAN-only matching matches modern TLS clients and is intentional. */
      if (r_x509_general_name_type (gn) == R_X509_GENERAL_NAME_DNS) {
        const rchar * dns = r_x509_general_name_as_string (gn);
        if (dns != NULL && r_x509_host_match_dns (host, hostlen, dns))
          return TRUE;
      }
    }
  }

  return FALSE;
}

static rsize
r_x509_ptr_array_count (const RPtrArray * arr)
{
  return (arr != NULL) ? r_ptr_array_size (arr) : 0;
}

/* The functions below tell whether a name is in a subtree of nameConstraints (RFC 5280 section
 * 4.2.1.10). If there is no telling the answer is @unsure, which is TRUE for a subtree that is
 * excluded and FALSE for one that is permitted, so that the name isn't allowed either way. */

static rboolean
r_x509_is_hostname (const rchar * str, rsize size)
{
  rsize i;

  if (size == 0 || size > 255)
    return FALSE;
  for (i = 0; i < size; i++) {
    if (str[i] == '.') {
      if (i == 0 || i == size - 1 || str[i - 1] == '.')
        return FALSE;
    } else if (!r_ascii_isalnum (str[i]) && str[i] != '-' && str[i] != '_') {
      return FALSE;
    }
  }

  return TRUE;
}

/* Both are hostnames. */
static rboolean
r_x509_host_in_domain (const rchar * host, rsize size, const rchar * domain, rsize domsize)
{
  return size >= domsize && r_x509_ascii_equals (host + size - domsize, domsize, domain, domsize) &&
      (size == domsize || host[size - domsize - 1] == '.');
}

static rboolean
r_x509_dns_in_subtree (const rchar * name, rsize size, const rchar * base, rsize basesize, rboolean unsure)
{
  rboolean wildcard, below;

  if (basesize == 0)
    return TRUE;
  if ((wildcard = size > 2 && name[0] == '*' && name[1] == '.')) {
    name += 2;
    size -= 2;
  }
  /* That a '.' comes first isn't in the RFC, but is said to leave out the domain itself. */
  if ((below = base[0] == '.')) {
    base++;
    basesize--;
  }
  if (!r_x509_is_hostname (name, size) || !r_x509_is_hostname (base, basesize))
    return unsure;

  if (r_x509_host_in_domain (name, size, base, basesize))
    return wildcard || !below || size > basesize;
  /* "*.b" is good for "a.b", and for others that aren't in "a.b". */
  return wildcard && !below && unsure && r_x509_host_in_domain (base, basesize, name, size) &&
      r_mem_scan_byte (base, basesize - size - 1, '.') == NULL;
}

/* For mail addresses and URIs, @base is a host, or all that is below a domain if a '.' comes
 * first. */
static rboolean
r_x509_host_in_subtree (const rchar * host, rsize size, const rchar * base, rsize basesize, rboolean unsure)
{
  rboolean below;

  if (basesize == 0)
    return TRUE;
  if ((below = base[0] == '.')) {
    base++;
    basesize--;
  }
  if (!r_x509_is_hostname (host, size) || !r_x509_is_hostname (base, basesize))
    return unsure;
  return below ? size > basesize && r_x509_host_in_domain (host, size, base, basesize) :
      r_x509_ascii_equals (host, size, base, basesize);
}

/* Whether there are only letters, digits and @others in it. */
static rboolean
r_x509_is_made_of (const rchar * str, rsize size, const rchar * others)
{
  for (; size > 0 && (r_ascii_isalnum (*str) || (*str != 0 && r_strchr (others, *str) != NULL)); str++, size--);
  return size == 0;
}

/* What comes before the '@' of a mail address (RFC 5321 section 4.1.2). With anything else in
 * there, others may take the address for one of another host. */
static rboolean
r_x509_is_local_part (const rchar * str, rsize size)
{
  rsize i;

  if (size == 0)
    return FALSE;
  if (*str != '"')
    return r_x509_is_made_of (str, size, "!#$%&'*+-/=?^_`{|}~.");

  for (i = 1; i < size && str[i] != '"'; i++) {
    if (str[i] == '\\')
      i++;
    if (i >= size || (str[i] != ' ' && !r_ascii_isgraph (str[i])))
      return FALSE;
  }
  return i == size - 1;
}

static rboolean
r_x509_mail_in_subtree (const rchar * name, rsize size, const rchar * base, rsize basesize, rboolean unsure)
{
  const rchar * at, * baseat;
  rsize local, baselocal;

  if (basesize == 0)
    return TRUE;
  if ((at = r_strnrchr (name, '@', size)) == NULL ||
      !r_x509_is_local_part (name, (local = RPOINTER_TO_SIZE (at - name))))
    return unsure;
  if ((baseat = r_strnrchr (base, '@', basesize)) == NULL)
    return r_x509_host_in_subtree (at + 1, size - local - 1, base, basesize, unsure);

  /* A mailbox */
  baselocal = RPOINTER_TO_SIZE (baseat - base);
  if (!r_x509_is_local_part (base, baselocal) ||
      !r_x509_is_hostname (at + 1, size - local - 1) ||
      !r_x509_is_hostname (baseat + 1, basesize - baselocal - 1))
    return unsure;
  if (!r_x509_ascii_equals (at + 1, size - local - 1, baseat + 1, basesize - baselocal - 1))
    return FALSE;
  if (local == baselocal && r_memcmp (name, base, local) == 0)
    return TRUE;
  /* The case matters to the host alone, and there are several ways to quote. */
  return unsure && (r_x509_ascii_equals (name, local, base, baselocal) || *name == '"' || *base == '"');
}

static rboolean
r_x509_uri_in_subtree (const rchar * name, rsize size, const rchar * base, rsize basesize, rboolean unsure)
{
  const rchar * end = name + size, * host, * ptr, * label;

  /* scheme "://" [ userinfo "@" ] host [ ":" port ], up to a '/', '?' or '#' (RFC 3986). With
   * anything else in there, others may find another host in it. */
  if ((host = r_mem_scan_byte (name, size, ':')) == NULL ||
      end - host < 3 || host[1] != '/' || host[2] != '/' ||
      !r_ascii_isalpha (*name) || !r_x509_is_made_of (name, RPOINTER_TO_SIZE (host - name), "+-."))
    return unsure;
  host += 3;
  for (ptr = host; ptr < end && *ptr != '/' && *ptr != '?' && *ptr != '#'; ptr++);
  end = ptr;
  if ((ptr = r_strnrchr (host, '@', RPOINTER_TO_SIZE (end - host))) != NULL) {
    if (!r_x509_is_made_of (host, RPOINTER_TO_SIZE (ptr - host), "-._~%!$&'()*+,;=:"))
      return unsure;
    host = ptr + 1;
  }
  if (host < end && (ptr = r_mem_scan_byte (host, RPOINTER_TO_SIZE (end - host), ':')) != NULL) {
    for (label = ptr + 1; label < end; label++) {
      if (!r_ascii_isdigit (*label))
        return unsure;
    }
    end = ptr;
  }

  /* It has to be a full domain name. The last label of an IPv4 address starts with a digit. */
  if (host == end || (label = r_strnrchr (host, '.', RPOINTER_TO_SIZE (end - host))) == NULL ||
      label + 1 == end || r_ascii_isdigit (label[1]) || !r_x509_is_hostname (host, RPOINTER_TO_SIZE (end - host)))
    return unsure;
  return r_x509_host_in_subtree (host, RPOINTER_TO_SIZE (end - host), base, basesize, unsure);
}

static rboolean
r_x509_ip_in_subtree (const ruint8 * ip, rsize size, const ruint8 * base, rsize basesize, rboolean unsure)
{
  static const ruint8 mapped[] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
  rsize i;

  if ((size != 4 && size != 16) || (basesize != 8 && basesize != 32))
    return unsure;
  /* ::ffff:a.b.c.d leads to the IPv4 address (RFC 4291 section 2.5.5.2). */
  if (unsure && size == 16 && basesize == 8 && r_memcmp (ip, mapped, sizeof (mapped)) == 0) {
    ip += sizeof (mapped);
    size -= sizeof (mapped);
  }
  if (basesize != size * 2)
    return FALSE;
  for (i = 0; i < size; i++) {
    if (((ip[i] ^ base[i]) & base[size + i]) != 0)
      return FALSE;
  }

  return TRUE;
}

/* The AttributeTypeAndValue of an RDN, if it's the only one. */
static rboolean
r_x509_rdn_single (const RAsn1BinTLV * rdn, RAsn1BinTLV * type, RAsn1BinTLV * value)
{
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  rboolean ret = FALSE;

  if ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, rdn->value, rdn->len)) != NULL) {
    if (r_asn1_bin_decoder_next (dec, &tlv) == R_ASN1_DECODER_OK &&
        R_ASN1_BIN_TLV_NEXT (&tlv) == rdn->value + rdn->len &&
        r_asn1_bin_decoder_into (dec, &tlv) == R_ASN1_DECODER_OK) {
      *type = tlv;
      ret = r_asn1_bin_decoder_next (dec, &tlv) == R_ASN1_DECODER_OK;
      *value = tlv;
    }
    r_asn1_bin_decoder_unref (dec);
  }

  return ret;
}

/* Neither the case nor how many spaces there are makes a difference (RFC 5280 section 7.1). What
 * else can be the same outside of ASCII isn't looked into. */
static rboolean
r_x509_text_equals (const RAsn1BinTLV * a, const RAsn1BinTLV * b, rboolean unsure)
{
  const ruint8 * ap = a->value, * aend = ap + a->len, * bp = b->value, * bend = bp + b->len;

  for (; ap < aend && *ap == ' '; ap++);
  for (; bp < bend && *bp == ' '; bp++);
  while (ap < aend && bp < bend && (r_ascii_lower (*ap)) == (r_ascii_lower (*bp))) {
    if (*ap == ' ') {
      for (; ap < aend && *ap == ' '; ap++);
      for (; bp < bend && *bp == ' '; bp++);
    } else {
      ap++;
      bp++;
    }
  }
  for (; ap < aend && *ap == ' '; ap++);
  for (; bp < bend && *bp == ' '; bp++);
  if (ap == aend && bp == bend)
    return TRUE;

  for (ap = a->value; ap < aend && *ap >= ' ' && *ap < 0x7f; ap++);
  for (bp = b->value; bp < bend && *bp >= ' ' && *bp < 0x7f; bp++);
  return unsure && (ap < aend || bp < bend);
}

static rboolean
r_x509_is_text (const RAsn1BinTLV * tlv)
{
  return R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_UTF8_STRING) ||
      R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_PRINTABLE_STRING) ||
      R_ASN1_BIN_TLV_IS_ID (tlv, R_ASN1_ID_IA5_STRING);
}

static rboolean
r_x509_rdn_equals (const RAsn1BinTLV * a, const RAsn1BinTLV * b, rboolean unsure)
{
  RAsn1BinTLV atype, avalue, btype, bvalue;

  if (a->len == b->len && r_memcmp (a->value, b->value, a->len) == 0)
    return TRUE;
  if (!r_x509_rdn_single (a, &atype, &avalue) || !r_x509_rdn_single (b, &btype, &bvalue))
    return unsure;
  if (!r_asn1_oid_bin_equals_full (atype.value, atype.len, btype.value, btype.len))
    return FALSE;
  return r_x509_is_text (&avalue) && r_x509_is_text (&bvalue) ?
      r_x509_text_equals (&avalue, &bvalue, unsure) : unsure;
}

/* Whether the RDNs of @base are the first ones of @name. */
static rboolean
r_x509_dn_in_subtree (const ruint8 * name, rsize size, const ruint8 * base, rsize basesize, rboolean unsure)
{
  const ruint8 seq = R_ASN1_UNIVERSAL_ID (R_ASN1_ID_CONSTRUCTED, R_ASN1_ID_SEQUENCE);
  RAsn1BinDecoder * dec, * basedec = NULL;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT, basetlv = R_ASN1_BIN_TLV_INIT;
  RAsn1DecoderStatus st, basest;
  rboolean ret = unsure;

  if ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, name, size)) != NULL &&
      (basedec = r_asn1_bin_decoder_new (R_ASN1_DER, base, basesize)) != NULL &&
      r_asn1_bin_decoder_next (dec, &tlv) == R_ASN1_DECODER_OK &&
      r_asn1_bin_decoder_next (basedec, &basetlv) == R_ASN1_DECODER_OK &&
      R_ASN1_BIN_TLV_IS_ID (&tlv, seq) && R_ASN1_BIN_TLV_IS_ID (&basetlv, seq)) {
    st = r_asn1_bin_decoder_into (dec, &tlv);
    basest = r_asn1_bin_decoder_into (basedec, &basetlv);
    for (ret = TRUE; ret && basest == R_ASN1_DECODER_OK && st == R_ASN1_DECODER_OK;
        st = r_asn1_bin_decoder_next (dec, &tlv), basest = r_asn1_bin_decoder_next (basedec, &basetlv))
      ret = r_x509_rdn_equals (&tlv, &basetlv, unsure);
    if (R_ASN1_DECODER_STATUS_ERROR (st) || R_ASN1_DECODER_STATUS_ERROR (basest))
      ret = unsure;
    else if (basest == R_ASN1_DECODER_OK)
      ret = FALSE;
  }

  if (basedec != NULL)
    r_asn1_bin_decoder_unref (basedec);
  if (dec != NULL)
    r_asn1_bin_decoder_unref (dec);
  return ret;
}

static rboolean
r_x509_name_in_subtree (RX509GeneralNameType type, rconstpointer name, rsize size,
    rconstpointer base, rsize basesize, rboolean unsure)
{
  switch (type) {
    case R_X509_GENERAL_NAME_RFC822:
      return r_x509_mail_in_subtree (name, size, base, basesize, unsure);
    case R_X509_GENERAL_NAME_DNS:
      return r_x509_dns_in_subtree (name, size, base, basesize, unsure);
    case R_X509_GENERAL_NAME_URI:
      return r_x509_uri_in_subtree (name, size, base, basesize, unsure);
    case R_X509_GENERAL_NAME_IP:
      return r_x509_ip_in_subtree (name, size, base, basesize, unsure);
    case R_X509_GENERAL_NAME_DIRECTORY:
      return r_x509_dn_in_subtree (name, size, base, basesize, unsure);
    default:
      return unsure;
  }
}

/* A directoryName that couldn't be read is nothing, which is in no subtree for sure. */
static rsize
r_x509_general_name_size (const RX509GeneralName * gn)
{
  return r_x509_general_name_type (gn) == R_X509_GENERAL_NAME_DIRECTORY && gn->str == NULL ? 0 : gn->rawsize;
}

/* An excluded subtree counts whatever is permitted, and those that are permitted only count for
 * names of their type. */
static rboolean
r_x509_name_allowed (const RCryptoX509Cert * ca, RX509GeneralNameType type,
    rconstpointer name, rsize size, rsize * budget)
{
  const RPtrArray * const subtrees[] = { ca->ncExcluded, ca->ncPermitted };
  rboolean restricted = FALSE;
  rsize i, n, cost;
  ruint permitted;

  for (permitted = 0; permitted < R_N_ELEMENTS (subtrees); permitted++) {
    n = r_x509_ptr_array_count (subtrees[permitted]);
    for (i = 0; i < n; i++) {
      const RX509GeneralName * gn = r_ptr_array_get_const (subtrees[permitted], i);
      const rboolean same = r_x509_general_name_type (gn) == type;
      const rsize basesize = r_x509_general_name_size (gn);

      cost = same ? 64 + size + basesize : 1;
      /* These have to be decoded. */
      if (same && type == R_X509_GENERAL_NAME_DIRECTORY)
        cost *= 8;
      if (*budget < cost)
        return FALSE;
      *budget -= cost;
      if (!same)
        continue;

      restricted = permitted != 0;
      if (r_x509_name_in_subtree (type, size > 0 ? name : "", size,
            basesize > 0 ? (rconstpointer)gn->raw : "", basesize, permitted == 0))
        return permitted != 0;
    }
  }

  return !restricted;
}

/* Mail addresses can be in the subject of a certificate without a subjectAltName. */
static rboolean
r_x509_subject_mail_allowed (const RCryptoX509Cert * cert, const RCryptoX509Cert * ca, rsize * budget)
{
  RAsn1BinDecoder * dec;
  RAsn1BinTLV tlv = R_ASN1_BIN_TLV_INIT;
  RAsn1DecoderStatus st, attr;
  rboolean ret = TRUE;

  if ((dec = r_asn1_bin_decoder_new (R_ASN1_DER, cert->subjectName.value, cert->subjectName.size)) == NULL)
    return FALSE;

  if ((st = r_asn1_bin_decoder_next (dec, &tlv)) == R_ASN1_DECODER_OK)
    st = r_asn1_bin_decoder_into (dec, &tlv);
  for (; ret && st == R_ASN1_DECODER_OK; st = r_asn1_bin_decoder_out (dec, &tlv)) {
    for (attr = r_asn1_bin_decoder_into (dec, &tlv); ret && attr == R_ASN1_DECODER_OK;
        attr = r_asn1_bin_decoder_out (dec, &tlv)) {
      if (r_asn1_bin_decoder_into (dec, &tlv) != R_ASN1_DECODER_OK)
        ret = FALSE;
      else if (r_asn1_oid_bin_equals (tlv.value, tlv.len, R_PKCS9_OID_EMAIL_ADDRESS))
        ret = r_asn1_bin_decoder_next (dec, &tlv) == R_ASN1_DECODER_OK &&
            r_x509_name_allowed (ca, R_X509_GENERAL_NAME_RFC822, tlv.value, tlv.len, budget);
    }
    if (R_ASN1_DECODER_STATUS_ERROR (attr))
      ret = FALSE;
  }

  r_asn1_bin_decoder_unref (dec);
  return ret && !R_ASN1_DECODER_STATUS_ERROR (st);
}

rboolean
r_crypto_x509_cert_names_allowed (const RCryptoCert * cert, const RCryptoCert * ca, rsize * budget)
{
  const RCryptoX509Cert * x509 = (const RCryptoX509Cert *)cert, * issuer = (const RCryptoX509Cert *)ca;
  rsize i, n = r_x509_ptr_array_count (x509->sans);

  if (r_x509_ptr_array_count (issuer->ncPermitted) + r_x509_ptr_array_count (issuer->ncExcluded) == 0)
    return TRUE;

  if (!r_str_equals (x509->subject, "") && !r_x509_name_allowed (issuer, R_X509_GENERAL_NAME_DIRECTORY,
        x509->subjectName.value, x509->subjectName.size, budget))
    return FALSE;
  for (i = 0; i < n; i++) {
    const RX509GeneralName * gn = r_ptr_array_get_const (x509->sans, i);

    if (!r_x509_name_allowed (issuer, r_x509_general_name_type (gn), gn->raw, r_x509_general_name_size (gn), budget))
      return FALSE;
  }

  return n > 0 || r_x509_subject_mail_allowed (x509, issuer, budget);
}

static const RX509GeneralName *
r_x509_ptr_array_gn (const RPtrArray * arr, rsize idx)
{
  if (arr == NULL || idx >= r_ptr_array_size (arr))
    return NULL;
  return r_ptr_array_get_const ((RPtrArray *)arr, idx);
}

rsize
r_crypto_x509_cert_subject_alt_name_count (const RCryptoCert * cert)
{
  return r_x509_ptr_array_count (((const RCryptoX509Cert *)cert)->sans);
}

const RX509GeneralName *
r_crypto_x509_cert_subject_alt_name (const RCryptoCert * cert, rsize idx)
{
  return r_x509_ptr_array_gn (((const RCryptoX509Cert *)cert)->sans, idx);
}

rsize
r_crypto_x509_cert_authority_cert_issuer_count (const RCryptoCert * cert)
{
  return r_x509_ptr_array_count (((const RCryptoX509Cert *)cert)->authorityCertIssuer);
}

const RX509GeneralName *
r_crypto_x509_cert_authority_cert_issuer (const RCryptoCert * cert, rsize idx)
{
  return r_x509_ptr_array_gn (((const RCryptoX509Cert *)cert)->authorityCertIssuer, idx);
}

rsize
r_crypto_x509_cert_name_constraint_permitted_count (const RCryptoCert * cert)
{
  return r_x509_ptr_array_count (((const RCryptoX509Cert *)cert)->ncPermitted);
}

const RX509GeneralName *
r_crypto_x509_cert_name_constraint_permitted (const RCryptoCert * cert, rsize idx)
{
  return r_x509_ptr_array_gn (((const RCryptoX509Cert *)cert)->ncPermitted, idx);
}

rsize
r_crypto_x509_cert_name_constraint_excluded_count (const RCryptoCert * cert)
{
  return r_x509_ptr_array_count (((const RCryptoX509Cert *)cert)->ncExcluded);
}

const RX509GeneralName *
r_crypto_x509_cert_name_constraint_excluded (const RCryptoCert * cert, rsize idx)
{
  return r_x509_ptr_array_gn (((const RCryptoX509Cert *)cert)->ncExcluded, idx);
}

rsize
r_crypto_x509_cert_policy_mapping_count (const RCryptoCert * cert)
{
  const RCryptoX509Cert * x509 = (const RCryptoX509Cert *)cert;
  return (x509->policyMappings != NULL) ? r_ptr_array_size (x509->policyMappings) : 0;
}

rboolean
r_crypto_x509_cert_policy_mapping (const RCryptoCert * cert, rsize idx,
    const rchar ** issuer_domain_policy, const rchar ** subject_domain_policy)
{
  const RCryptoX509Cert * x509 = (const RCryptoX509Cert *)cert;
  const RX509PolicyMapping * pm;

  if (x509->policyMappings == NULL || idx >= r_ptr_array_size (x509->policyMappings))
    return FALSE;

  pm = r_ptr_array_get_const (x509->policyMappings, idx);
  if (issuer_domain_policy != NULL)
    *issuer_domain_policy = pm->issuer;
  if (subject_domain_policy != NULL)
    *subject_domain_policy = pm->subject;
  return TRUE;
}

RCryptoResult
r_crypto_x509_cert_verify_signature (const RCryptoCert * cert, const RCryptoCert * parent)
{
  if (R_UNLIKELY (parent->pk == NULL)) return R_CRYPTO_NOT_AVAILABLE;
  if (cert->signkey != R_CRYPTO_ALGO_TYPE_COUNT && r_crypto_key_get_algo (parent->pk) != cert->signkey)
    return R_CRYPTO_WRONG_TYPE;

  /* PureEdDSA verifies over the raw TBSCertificate (kept at parse time),
   * not a pre-hash; signalgo is NONE for it. */
  if (cert->signalgo == R_MSG_DIGEST_TYPE_NONE) {
    if (R_UNLIKELY (cert->tbs == NULL)) return R_CRYPTO_NOT_AVAILABLE;
    return r_crypto_key_verify (parent->pk, R_MSG_DIGEST_TYPE_NONE,
        cert->tbs, cert->tbssize, cert->sign, cert->signbits / 8);
  }

  if (cert->signpss)
    return r_rsa_pss_verify_hash_full (parent->pk, cert->pss.mdtype, cert->pss.mgf1,
        cert->pss.saltlen, cert->signhash, r_msg_digest_type_size (cert->signalgo),
        cert->sign, cert->signbits / 8);
  /* The padding goes by the certificate, whatever is set on the key. */
  if (r_crypto_key_get_algo (parent->pk) == R_CRYPTO_ALGO_RSA)
    return r_rsa_pkcs1v1_5_verify_msg_with_hash (parent->pk, cert->signalgo, cert->signhash,
        r_msg_digest_type_size (cert->signalgo), cert->sign, cert->signbits / 8);

  return r_crypto_key_verify (parent->pk, cert->signalgo, cert->signhash,
      r_msg_digest_type_size (cert->signalgo), cert->sign, cert->signbits / 8);
}

