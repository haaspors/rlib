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
#ifndef __R_NET_TLS_SESSION_TICKETS_PRIV_H__
#define __R_NET_TLS_SESSION_TICKETS_PRIV_H__

#if !defined(RLIB_COMPILATION)
#error "rtlssessiontickets-private.h should only be used internally in rlib!"
#endif

#include <rlib/net/rtlssessiontickets.h>
#include <rlib/rtypes.h>
#include <rlib/rtime.h>

R_BEGIN_DECLS

/* Bytes a sealed ticket adds around the plaintext: key_name(16) + nonce(12)
 * + GCM tag(16). The wire ticket is key_name || nonce || ciphertext || tag. */
#define R_TLS_SESSION_TICKET_SEAL_OVERHEAD    (16 + 12 + 16)

/* Seal @plain under @keys into a freshly allocated ticket; the caller frees
 * @out. The key_name is authenticated (GCM AAD) so @ref
 * r_tls_session_ticket_keys_open can reject tickets sealed by other keys
 * before attempting to decrypt. Returns FALSE on entropy / cipher failure. */
R_API_HIDDEN rboolean r_tls_session_ticket_keys_seal (RTLSSessionTicketKeys * keys,
    const ruint8 * plain, rsize plainlen, ruint8 ** out, rsize * outlen);

/* Open @ticket under @keys: reject unless the leading key_name matches and the
 * AEAD tag verifies, then write the recovered plaintext into @plain_out (of
 * capacity @cap) and its length to @plainlen_out. Returns FALSE on any size,
 * key_name or tag mismatch. */
R_API_HIDDEN rboolean r_tls_session_ticket_keys_open (RTLSSessionTicketKeys * keys,
    const ruint8 * ticket, rsize len, ruint8 * plain_out, rsize cap,
    rsize * plainlen_out);

#define R_TLS_SESSION_TICKET_MAC_SIZE         32

/* Write the first @macsize bytes, at most R_TLS_SESSION_TICKET_MAC_SIZE, of a MAC
 * under @keys, of @ctx followed by @data, into @mac. That is for what can be read by
 * anyone but was made here, and the key for it has no other use. */
R_API_HIDDEN rboolean r_tls_session_ticket_keys_sign (RTLSSessionTicketKeys * keys,
    const ruint8 * ctx, rsize ctxsize, const ruint8 * data, rsize size, ruint8 * mac, rsize macsize);

/* Whether @mac is one from r_tls_session_ticket_keys_sign, under any of the keys that are
 * still there. */
R_API_HIDDEN rboolean r_tls_session_ticket_keys_verify (RTLSSessionTicketKeys * keys,
    const ruint8 * ctx, rsize ctxsize, const ruint8 * data, rsize size, const ruint8 * mac, rsize macsize);

/* 0-RTT anti-replay strike register (RFC 8446 8.1): record @id (a value unique
 * to a ClientHello -- its PSK binder) as an accepted 0-RTT attempt valid until
 * @expiry. Returns TRUE if @id was not already recorded (accept the early data),
 * FALSE if it is a replay or cannot be tracked, which includes that the register
 * is full, or that one with the same @expiry or a later one was reclaimed. That
 * happens to entries past @now. The store is shared across servers, so this
 * catches cross-connection replays. */
R_API_HIDDEN rboolean r_tls_session_ticket_keys_strike (RTLSSessionTicketKeys * keys,
    const ruint8 * id, rsize idlen, RClockTime now, RClockTime expiry);

R_END_DECLS

#endif /* __R_NET_TLS_SESSION_TICKETS_PRIV_H__ */
