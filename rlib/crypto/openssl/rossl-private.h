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

#ifndef __R_OSSL_PRIVATE_H__
#define __R_OSSL_PRIVATE_H__

#include "../rcrypto-backend-private.h"

#include <rlib/rmem.h>

#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>

/* OpenSSL calls whose failure is an expected outcome (a refusal, a bad
 * signature or tag, a rejected peer) are bracketed with ERR_set_mark () and
 * r_ossl_err_discard (), so they leave no errors on the calling thread's
 * queue for the application to find. The last one is logged at debug level.
 * Digest updates fail only on misuse and stay unbracketed. */
#define r_ossl_err_discard()  r_ossl_err_discard_from (R_STRFUNC)
R_API_HIDDEN void r_ossl_err_discard_from (const rchar * func);
/* The same for an operation with a result: gives ret, but R_CRYPTO_ERROR for a
 * failure that was a failed allocation, and nothing about the input. */
#define r_ossl_err_result(ret)  r_ossl_err_result_from (R_STRFUNC, ret)
R_API_HIDDEN RCryptoResult r_ossl_err_result_from (const rchar * func, RCryptoResult ret);

/* Key values come from parsed keys, so they may be large: the byte buffers
 * live on the heap, not the stack. Negative values have no meaning here. */
R_API_HIDDEN BIGNUM * r_ossl_bn_from_mpint (const rmpint * x, rboolean secret);
R_API_HIDDEN rboolean r_ossl_bn_to_mpint (const BIGNUM * bn, rmpint * x);
/* Push x as the BIGNUM parameter key. The BIGNUM is returned in bn, as the
 * builder only references it; free it with BN_clear_free once the params
 * are built. */
R_API_HIDDEN rboolean r_ossl_param_push_mpint (OSSL_PARAM_BLD * bld,
    const rchar * key, const rmpint * x, rboolean secret, BIGNUM ** bn);
/* Read the BIGNUM parameter name of pkey into x. */
R_API_HIDDEN rboolean r_ossl_pkey_get_mpint (const EVP_PKEY * pkey,
    const rchar * name, rmpint * x);
/* Is there a key type and a key exchange of these names? */
R_API_HIDDEN rboolean r_ossl_keyexch_available (const rchar * type, const rchar * exch);
/* Are there a key type and a signature of this name? */
R_API_HIDDEN rboolean r_ossl_signature_available (const rchar * name);
/* Generate a key of type and copy out its size byte raw private key. */
R_API_HIDDEN rboolean r_ossl_raw_keygen (const rchar * type, ruint8 * priv, rsize size);
/* Import the parameters built in bld as a key of type. */
R_API_HIDDEN EVP_PKEY * r_ossl_pkey_fromdata (const rchar * type,
    OSSL_PARAM_BLD * bld, int selection);
/* Import count big integer parameters; those from secret_from on are
 * private. */
R_API_HIDDEN EVP_PKEY * r_ossl_pkey_from_mpints (const rchar * type, int selection,
    const rchar * const * names, const rmpint * const * values, rsize count,
    rsize secret_from);
/* Sign or verify a prehashed message, with a DER (r, s) signature. */
R_API_HIDDEN RCryptoResult r_ossl_pkey_sign_hash (EVP_PKEY * pkey,
    const ruint8 * hash, rsize hashsize, ruint8 * sig, rsize * sigsize);
R_API_HIDDEN RCryptoResult r_ossl_pkey_verify_hash (EVP_PKEY * pkey,
    const ruint8 * hash, rsize hashsize, const ruint8 * sig, rsize sigsize);

#endif /* __R_OSSL_PRIVATE_H__ */
