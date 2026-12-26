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
#ifndef __R_ASN1_PRIVATE_H__
#define __R_ASN1_PRIVATE_H__

#if !defined(RLIB_COMPILATION)
#error "rasn1-private.h should only be used internally in rlib!"
#endif

#include <rlib/rtypes.h>

#include <rlib/format/rasn1.h>
#include <rlib/data/rlist.h>
#include <rlib/rmemfile.h>

R_BEGIN_DECLS

#define R_ASN1_BIN_TLV_NEXT(tlv) ((tlv)->value + (tlv)->len)

typedef RAsn1DecoderStatus (*RAsn1BinDecoderOperation) (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv);

struct RAsn1BinDecoder
{
  RRef ref;

  RMemFile * file;
  ruint8 * free;
  const ruint8 * data;
  rsize size;

  RSList * stack;

  RAsn1BinDecoderOperation next, into, out;
};

/* Makes @tlv the one that the decoder is inside of. */
R_API_HIDDEN RAsn1DecoderStatus r_asn1_bin_decoder_push (RAsn1BinDecoder * dec, const RAsn1BinTLV * tlv);

R_API_HIDDEN RAsn1DecoderStatus r_asn1_ber_decoder_next (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv);
R_API_HIDDEN RAsn1DecoderStatus r_asn1_ber_decoder_into (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv);
R_API_HIDDEN RAsn1DecoderStatus r_asn1_ber_decoder_out (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv);

R_API_HIDDEN RAsn1DecoderStatus r_asn1_der_decoder_next (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv);
R_API_HIDDEN RAsn1DecoderStatus r_asn1_der_decoder_into (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv);
R_API_HIDDEN RAsn1DecoderStatus r_asn1_der_decoder_out (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv);

struct RAsn1BinEncoder
{
  RRef ref;
  RAsn1EncodingRules enc;

  RBuffer * buf;
  RSList * stack;
  rsize offset;
  RMemMapInfo info;
  rboolean oom;     /* parts of the encoding are missing */
};

/* How long a number in an OBJECT IDENTIFIER can be, in the octets of its encoding, to be written as
 * text or read from it. One that is made of a UUID has 19, and the time is quadratic in this. */
#define R_ASN1_OID_MAX_OCTETS   64

/* How many digits the number at @ptr has, in an OBJECT IDENTIFIER such as "2.5.4.3" that goes on to
 * @end, or 0 if there isn't one. */
R_API_HIDDEN rsize r_asn1_oid_dot_digits (const rchar * ptr, const rchar * end);

/* An OBJECT IDENTIFIER such as "2.5.4.3", which is all of @dot if @size is -1. */
R_API_HIDDEN RAsn1EncoderStatus r_asn1_bin_encoder_add_oid_dot (RAsn1BinEncoder * enc,
    const rchar * dot, rssize size);

R_END_DECLS

#endif /* __R_ASN1_PRIVATE_H__ */

