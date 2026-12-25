/* RLIB - Convenience library for useful things
 * Copyright (C) 2016 Haakon Sporsheim <haakon.sporsheim@gmail.com>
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

#ifndef __R_NET_PRIV_H__
#define __R_NET_PRIV_H__

#if !defined(RLIB_COMPILATION)
#error "rnet-private.h should only be used internally in rlib!"
#endif

#include <rlib/rtypes.h>

#ifdef HAVE_SYS_TYPES_H
#include <sys/types.h>
#endif
#ifdef HAVE_NETINET_IN_H
#include <netinet/in.h>
#endif
#ifdef HAVE_ARPA_INET_H
#include <arpa/inet.h>
#endif

#include <rlib/net/rsocketaddress.h>
#include <rlib/net/rtlsclient.h>
#include <rlib/rstr.h>

R_BEGIN_DECLS

/* The bytes of an address, in network order. FALSE if @src isn't one. */
R_API_HIDDEN rboolean r_socket_address_parse_ipv4 (const rchar * src, ruint8 out[4]);
R_API_HIDDEN rboolean r_socket_address_parse_ipv6 (const rchar * src, ruint8 out[16]);

/* The address in @ip, of any family when it is R_SOCKET_FAMILY_NONE. Sets @oom when that
 * is why there is none, and leaves it as it was when @ip isn't one. */
R_API_HIDDEN RSocketAddress * r_socket_address_new_from_str_chunk (const RStrChunk * ip,
    RSocketFamily family, ruint16 port, rboolean * oom) R_ATTR_MALLOC;

/* TRUE if something follows the record that is being processed, or came as a part of
 * a record. */
R_API_HIDDEN rboolean r_tls_client_has_input (const RTLSClient * client);

R_END_DECLS

#endif /* __R_NET_PRIV_H__ */

