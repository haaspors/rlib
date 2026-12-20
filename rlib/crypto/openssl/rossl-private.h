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
#include <openssl/param_build.h>

/* Key values come from parsed keys, so they may be large: the byte buffers
 * live on the heap, not the stack. Negative values have no meaning here. */
R_API_HIDDEN BIGNUM * r_ossl_bn_from_mpint (const rmpint * x, rboolean secret);
/* Push x as the BIGNUM parameter key. The BIGNUM is returned in bn, as the
 * builder only references it; free it with BN_clear_free once the params
 * are built. */
R_API_HIDDEN rboolean r_ossl_param_push_mpint (OSSL_PARAM_BLD * bld,
    const rchar * key, const rmpint * x, rboolean secret, BIGNUM ** bn);

#endif /* __R_OSSL_PRIVATE_H__ */
