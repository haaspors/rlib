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

#ifndef __R_NET_PROTO_HTTP_PRIV_H__
#define __R_NET_PROTO_HTTP_PRIV_H__

#if !defined(RLIB_COMPILATION)
#error "rhttp-private.h should only be used internally in rlib!"
#endif

#include <rlib/rtypes.h>
#include <rlib/rbuffer.h>
#include <rlib/net/proto/rhttp.h>

R_BEGIN_DECLS

typedef enum {
  R_HTTP_CHUNK_SIZE,      /* the line with the size of a chunk */
  R_HTTP_CHUNK_DATA,
  R_HTTP_CHUNK_DATA_END,  /* CRLF */
  R_HTTP_CHUNK_TRAILER,   /* lines up to an empty one */
} RHttpChunkState;

/* Takes a chunked body (RFC 9112 7.1) as it comes in. All zero is how it begins. */
typedef struct {
  RHttpChunkState state;
  ruint64 left;           /* of the chunk */
  ruint8 * body;
  rsize size, alloc;      /* of what is decoded */
} RHttpChunkDecoder;

R_API_HIDDEN rboolean r_http_uri_has_scheme (const RUri * uri, const rchar * scheme);
/* The port in @uri, or the default one of http or https if it has none. 0 is not a port that
 * one can connect to, whether it is what @uri says or there is none. */
R_API_HIDDEN ruint16 r_http_uri_get_port (const RUri * uri);

/* As r_http_request_new_from_buffer, and @secure says if @buf is from a connection with TLS. */
R_API_HIDDEN RHttpRequest * r_http_request_new_from_connection (RBuffer * buf,
    rboolean secure, RHttpError * err, RBuffer ** remainder) R_ATTR_MALLOC;

R_API_HIDDEN rboolean r_http_msg_is_http_1_1 (RHttpMsg * msg);
/* TRUE if chunked is the only transfer coding, so that the body is what the message
 * is about once it is decoded. */
R_API_HIDDEN rboolean r_http_msg_is_only_chunked (RHttpMsg * msg);

R_API_HIDDEN void r_http_chunk_decoder_clear (RHttpChunkDecoder * dec);
/* Takes what it can off @buf, which is NULL then if nothing is left of it. Returns
 * R_HTTP_BUF_TOO_SMALL until the end of the body. */
R_API_HIDDEN RHttpError r_http_chunk_decoder_feed (RHttpChunkDecoder * dec, RBuffer ** buf);
/* The body, once it is complete. */
R_API_HIDDEN RBuffer * r_http_chunk_decoder_finish (RHttpChunkDecoder * dec);

R_END_DECLS

#endif /* __R_NET_PROTO_HTTP_PRIV_H__ */
