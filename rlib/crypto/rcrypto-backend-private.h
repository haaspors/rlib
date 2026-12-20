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
#ifndef __R_CRYPTO_BACKEND_PRIVATE_H__
#define __R_CRYPTO_BACKEND_PRIVATE_H__

#if !defined(RLIB_COMPILATION)
#error "rcrypto-backend-private.h should only be used internally in rlib!"
#endif

#include <rlib/rtypes.h>

#include <rlib/crypto/rmsgdigest.h>

R_BEGIN_DECLS

/* Interface between the crypto front-end and a backend (builtin, openssl).
 * The front-end owns the public API, argument checks and allocation; a
 * backend implements the primitive on state the front-end allocates.
 * Exactly one backend is built, and an algorithm it lacks is not available;
 * nothing is borrowed from the other. */

/* Message digests. The front-end allocates statesize bytes zeroed after its
 * header, calls setup once (if set), then init on creation and every reset.
 * get reads a fixed-size output and squeeze an XOF output, both only after
 * final. copy duplicates the state into zeroed memory so a digest can be
 * read mid-stream; NULL means the state is plain data and a memcpy will do.
 * clear releases what setup or copy acquired, before the front-end wipes.
 * priv is backend data for setup, e.g. the algorithm name. */
typedef struct RMsgDigestOps RMsgDigestOps;
struct RMsgDigestOps {
  rsize statesize;
  rconstpointer priv;
  rboolean (*setup)   (rpointer state, const RMsgDigestOps * ops);
  rboolean (*init)    (rpointer state);
  rboolean (*update)  (rpointer state, rconstpointer data, rsize size);
  rboolean (*final)   (rpointer state);
  rboolean (*get)     (rconstpointer state, ruint8 * data, rsize size, rsize * out);
  rboolean (*squeeze) (rpointer state, ruint8 * data, rsize size);
  rboolean (*copy)    (rpointer dst, rconstpointer src);
  void     (*clear)   (rpointer state);
};

#ifdef R_CRYPTO_BACKEND_OPENSSL
/* NULL for the types OpenSSL does not provide by default (MD2, MD4). */
R_API_HIDDEN const RMsgDigestOps * r_msg_digest_openssl_ops (RMsgDigestType type);
#else
R_API_HIDDEN const RMsgDigestOps * r_msg_digest_builtin_ops (RMsgDigestType type);
#endif

R_END_DECLS

#endif /* __R_CRYPTO_BACKEND_PRIVATE_H__ */
