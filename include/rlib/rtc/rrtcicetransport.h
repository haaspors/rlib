/* RLIB - Convenience library for useful things
 * Copyright (C) 2017 Haakon Sporsheim <haakon.sporsheim@gmail.com>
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
#ifndef __R_RTC_ICE_TRANSPORT_H__
#define __R_RTC_ICE_TRANSPORT_H__

#if !defined(__RLIB_H_INCLUDE_GUARD__) && !defined(RLIB_COMPILATION)
#error "#include <rlib.h> only please."
#endif

/**
 * @file rlib/rtc/rrtcicetransport.h
 * @brief ICE transport: runs connectivity checks over a set of ICE
 * candidates and carries the negotiated media path.
 */

#include <rlib/rtypes.h>
#include <rlib/rtc/rrtctypes.h>
#include <rlib/rref.h>

#include <rlib/rtc/rrtcicecandidate.h>

#include <rlib/ev/revloop.h>
#include <rlib/net/rnetif.h>

/**
 * @defgroup r_rtc_icetransport WebRTC ICE transport
 * @ingroup r_rtc
 *
 * @brief An ICE transport (RFC 8445) that performs connectivity checks
 * between local and remote @ref RRtcIceCandidate sets and provides the
 * established path to the @ref r_rtc_cryptotransport layer.
 *
 * The transport is reference-counted
 * (@ref r_rtc_ice_transport_ref / @ref r_rtc_ice_transport_unref) and is
 * driven by an @c REvLoop: feed it candidates, then
 * @ref r_rtc_ice_transport_start / @ref r_rtc_ice_transport_close to run
 * it. Its lifecycle is reported via @ref RRtcIceState.
 *
 * Once it is connected it keeps asking the peer for its consent to be sent to
 * (RFC 7675). A peer that hasn't responded for 30 seconds is gone, and nothing
 * more is sent to it.
 *
 * @{
 */

R_BEGIN_DECLS

/** @brief ICE role governing the controlling / controlled agent rules. */
typedef enum {
  R_RTC_ICE_ROLE_CONTROLLED     = 0,  /**< Controlled agent. */
  R_RTC_ICE_ROLE_CONTROLLING,         /**< Controlling agent (nominates the pair). */
} RRtcIceRole;

/** @brief ICE connectivity state of the transport. */
typedef enum {
  R_RTC_ICE_STATE_NEW           = 0,  /**< Created; no checks started. */
  R_RTC_ICE_STATE_CHECKING,           /**< Running connectivity checks. */
  R_RTC_ICE_STATE_CONNECTED,          /**< A usable pair was found. */
  R_RTC_ICE_STATE_COMPLETED,          /**< Checks finished on all components. */
  R_RTC_ICE_STATE_DISCONNECTED,       /**< The TCP connection is lost; fails if there is no new one for some time. */
  R_RTC_ICE_STATE_FAILED,             /**< Checks failed; no usable pair, unless a new candidate or
                                       * the peer brings one. Or the peer is gone, which is final
                                       * unless there is a new TCP connection to it, or has revoked
                                       * its consent, which always is. */
  R_RTC_ICE_STATE_CLOSED,             /**< Transport closed. */
} RRtcIceState;

/** @brief Opaque, reference-counted ICE transport. */
typedef struct RRtcIceTransport RRtcIceTransport;

/** @brief Take a reference (alias for @ref r_ref_ref). */
#define r_rtc_ice_transport_ref       r_ref_ref
/** @brief Drop a reference (alias for @ref r_ref_unref); dropping the last
 * one closes the transport if @ref r_rtc_ice_transport_close hasn't. */
#define r_rtc_ice_transport_unref     r_ref_unref

/** @brief Start the ICE transport on event loop @p loop. */
R_API RRtcError r_rtc_ice_transport_start (RRtcIceTransport * ice, REvLoop * loop);
/**
 * @brief Close the ICE transport and release its sockets.
 *
 * Connectivity checks and gathering stop, TURN allocations are released, and
 * TCP connections are dropped. Only the one in use stays until the peer has got
 * what was sent on it, which takes that the loop still runs. It is dropped too
 * when the peer has taken nothing for a second, and after 10 seconds.
 * May be called from the transport's own callbacks, which may also drop the
 * last reference.
 *
 * A crypto transport that uses it is closed along with it, as with
 * @c r_rtc_crypto_transport_close.
 *
 * A closed transport can't be used again: starting it, adding candidates to
 * it and gathering with it all return @c R_RTC_WRONG_STATE.
 */
R_API RRtcError r_rtc_ice_transport_close (RRtcIceTransport * ice);

/**
 * @brief The transport's current ICE connectivity state (@ref RRtcIceState).
 *
 * A transport connected over TCP is disconnected when it loses the connection,
 * and nothing can be sent. With an active candidate it dials the peer again,
 * with a passive one it waits for the peer to dial. It is connected again once a
 * check over the new connection has succeeded, and fails if none has within 30
 * seconds, or several attempts to dial didn't work.
 *
 * When the peer has not responded for 30 seconds, a transport connected over UDP
 * fails for good. One connected over TCP drops the connection, and goes on as
 * above. When the peer says that it doesn't consent to be sent to any longer
 * (RFC 7675 5.2), either fails for good.
 */
R_API RRtcIceState r_rtc_ice_transport_get_state (const RRtcIceTransport * ice);

/**
 * @brief Callback for a change of the transport's connectivity state.
 *
 * May close the transport, and drop the last reference to it.
 */
typedef void (*RRtcIceStateCb) (rpointer data, RRtcIceTransport * ice,
    RRtcIceState state);

/**
 * @brief Set the callback for changes of the state (@ref RRtcIceState).
 *
 * Nothing else tells that no path to the peer was found, or that it was lost, as
 * the receivers and senders of the transport can still become ready then.
 *
 * It is called from the event loop with the state as it is at the time, so a
 * state that didn't last isn't told. It isn't called for the state that the
 * transport has when it is set, nor when the transport is closed.
 *
 * @param ice   The transport.
 * @param cb    The callback, or @c NULL for none.
 * @param data  Passed to @p cb. It has to last until the transport is closed or
 *              the callback is replaced, as others can hold a reference to the
 *              transport after the last one of the caller is dropped.
 * @return @c R_RTC_OK, or @c R_RTC_INVAL if @p ice is @c NULL.
 */
R_API RRtcError r_rtc_ice_transport_set_on_state_change (RRtcIceTransport * ice,
    RRtcIceStateCb cb, rpointer data);

/**
 * @brief A copy of the address a bound local host socket is listening on,
 * or @c NULL if none is bound yet.
 *
 * After @ref r_rtc_ice_transport_start has bound the host candidates this
 * returns the actual (post-bind) address — including the OS-assigned port
 * when the candidate was added with port 0 — for the caller to signal as a
 * remote candidate to the peer. The caller owns the returned address.
 */
R_API RSocketAddress * r_rtc_ice_transport_get_local_address (
    const RRtcIceTransport * ice) R_ATTR_MALLOC;

/**
 * @brief Set the agent @p role (controlling / controlled).
 *
 * Determines the ICE-CONTROLLING / ICE-CONTROLLED attribute the transport
 * puts in its connectivity checks and which side nominates the pair. Must
 * be set before @ref r_rtc_ice_transport_start. The transport may switch
 * roles during checks to resolve a role conflict (RFC 8445 7.3.1.1).
 */
R_API RRtcError r_rtc_ice_transport_set_role (RRtcIceTransport * ice,
    RRtcIceRole role);

/** @brief The transport's current ICE role (may differ from the set role
 * after a role-conflict switch). */
R_API RRtcIceRole r_rtc_ice_transport_get_role (const RRtcIceTransport * ice);

/**
 * @brief Set the peer's ICE credentials, @p ufrag (of @p usize bytes) and
 * @p pwd (of @p psize bytes), taken from the remote SDP.
 *
 * The remote @p pwd keys the MESSAGE-INTEGRITY of the Binding requests this
 * transport sends; both are required before connectivity checks can run. The
 * candidates of the peer can be added before that.
 *
 * @return @c R_RTC_OK, or @c R_RTC_OOM if there was no memory for them or for some
 *   of the TCP connections to these candidates; setting them again tries those.
 */
R_API RRtcError r_rtc_ice_transport_set_remote_credentials (RRtcIceTransport * ice,
    const rchar * ufrag, rssize usize, const rchar * pwd, rssize psize);

/**
 * @brief Add a local host @p candidate to the transport explicitly.
 *
 * The address the transport binds and advertises is @p candidate's own
 * address. This is the right entry point when the reachable address is
 * already known — e.g. an SFU or other server that advertises a fixed
 * public address rather than enumerating interfaces — and the building
 * block @ref r_rtc_ice_transport_gather_host_candidates uses per address.
 */
R_API RRtcError r_rtc_ice_transport_add_local_host_candidate (RRtcIceTransport * ice,
    RRtcIceCandidate * candidate);

/**
 * @brief Add a host candidate whose advertised address differs from the
 * socket bind address (1:1 NAT / port mapping).
 *
 * The transport binds @p bind_addr locally but advertises and uses
 * @p candidate's own address — the pattern for a server behind static 1:1
 * NAT that binds a private address yet must offer its public one.
 * Connectivity checks from the peer arrive at @p bind_addr through the NAT
 * and are answered from it. An active TCP candidate dials from @p bind_addr, with
 * any port. @p bind_addr is copied.
 */
R_API RRtcError r_rtc_ice_transport_add_local_host_candidate_mapped (
    RRtcIceTransport * ice, RRtcIceCandidate * candidate, RSocketAddress * bind_addr);

/**
 * @brief Predicate selecting which interface addresses become host
 * candidates in @ref r_rtc_ice_transport_gather_host_candidates.
 *
 * Called once per address with its owning @p iface (for the name / flags)
 * and the specific @p addr; return @c TRUE to gather it, @c FALSE to skip.
 * @p user is the cookie passed to the gather call.
 */
typedef rboolean (*RRtcIceInterfaceFilter) (const RNetInterface * iface,
    const RSocketAddress * addr, rpointer user);

/**
 * @brief Gather host candidates by enumerating the local interfaces.
 *
 * Queries @ref r_net_query_interfaces and adds a host candidate for each
 * selected address (as @ref r_rtc_ice_transport_add_local_host_candidate).
 * With @p filter @c NULL the default policy keeps every interface that is
 * up and non-loopback; pass a @p filter for full control (e.g. an
 * allow-list of interfaces, or to include loopback). Servers that advertise
 * a fixed address should skip this and add candidates explicitly instead.
 *
 * @return @c R_RTC_OK, or @c R_RTC_OOM if there was no memory for some of the
 *   candidates. An address that can't be bound is left out.
 */
R_API RRtcError r_rtc_ice_transport_gather_host_candidates (RRtcIceTransport * ice,
    RRtcIceInterfaceFilter filter, rpointer user);

/**
 * @brief Callback fired when a local candidate is gathered asynchronously.
 *
 * Invoked for each server-reflexive candidate discovered by
 * @ref r_rtc_ice_transport_gather_srflx_candidates once the STUN server
 * replies; the application signals @p candidate to the peer (trickle ICE).
 * The candidate is borrowed — ref it to keep it past the callback.
 */
typedef void (*RRtcIceCandidateCb) (rpointer data, RRtcIceTransport * ice,
    RRtcIceCandidate * candidate);

/** @brief Set the callback fired for asynchronously gathered local candidates. */
R_API RRtcError r_rtc_ice_transport_set_on_local_candidate (RRtcIceTransport * ice,
    RRtcIceCandidateCb cb, rpointer data);

/**
 * @brief Gather server-reflexive candidates via the STUN server @p stun_server.
 *
 * Sends a STUN Binding request from each bound host socket to @p stun_server;
 * the reflexive (public) address it reports in the response becomes a
 * server-reflexive candidate delivered through the callback set with
 * @ref r_rtc_ice_transport_set_on_local_candidate. Requires the transport to
 * be started (its host sockets bound). @p stun_server is copied.
 *
 * @return @c R_RTC_OK, or @c R_RTC_OOM if there was no memory for some of the
 *   requests.
 */
R_API RRtcError r_rtc_ice_transport_gather_srflx_candidates (RRtcIceTransport * ice,
    RSocketAddress * stun_server);

/**
 * @brief Gather relayed candidates from the TURN server @p turn_server.
 *
 * Allocates a relayed transport address on @p turn_server (RFC 8656),
 * authenticating with the long-term credential @p username / @p password;
 * the allocated address becomes a relay candidate delivered through the
 * callback set with @ref r_rtc_ice_transport_set_on_local_candidate.
 * Requires the transport to be started. @p turn_server / @p username /
 * @p password are copied.
 *
 * @return @c R_RTC_OK, or @c R_RTC_OOM if there was no memory for some of the
 *   requests.
 */
R_API RRtcError r_rtc_ice_transport_gather_relay_candidates (RRtcIceTransport * ice,
    RSocketAddress * turn_server, const rchar * username, const rchar * password);

/**
 * @brief Add a remote @p candidate learned from the peer's SDP.
 *
 * Each remote candidate is paired with every local one of its protocol and
 * address family, and a link-local IPv6 address only with another one
 * (RFC 8445 6.1.2.2). Once the transport is started (and credentials / role
 * are set) a STUN Binding connectivity check is issued for the new pairs. For
 * TCP, an active local candidate dials the passive remote ones, and a pair is
 * made when it is connected. A candidate that fits none of the local ones is kept
 * for those that are still to come, and changes nothing about the state: when
 * there is no other, the transport doesn't fail but waits for one.
 *
 * @return @c R_RTC_OK, or @c R_RTC_OOM if there was no memory for some of the
 *   pairs; adding the candidate again adds those.
 */
R_API RRtcError r_rtc_ice_transport_add_remote_candidate (RRtcIceTransport * ice,
    RRtcIceCandidate * candidate);

/**
 * @brief Create a pair of transports @p a / @p b connected directly at the
 * transport level, bypassing sockets and connectivity checks (test helper).
 */
R_API RRtcError r_rtc_ice_transport_create_fake_pair (RRtcIceTransport ** a,
    RRtcIceTransport ** b);

R_END_DECLS

/** @} */

#endif /* __R_RTC_ICE_TRANSPORT_H__ */


