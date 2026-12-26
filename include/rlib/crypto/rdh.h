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
#ifndef __R_CRYPTO_DH_H__
#define __R_CRYPTO_DH_H__

#if !defined(__RLIB_H_INCLUDE_GUARD__) && !defined(RLIB_COMPILATION)
#error "#include <rlib.h> only please."
#endif

/**
 * @defgroup r_crypto_dh Diffie-Hellman (finite-field)
 * @ingroup r_crypto_key
 *
 * @brief Classic finite-field Diffie-Hellman key exchange over a
 * prime-modulus group: keypair construction, the standard named
 * MODP / FFDHE groups, and the shared-secret derivation.
 *
 * The keys here are @ref RCryptoKey handles wrapping @c (p, g, y)
 * for the public side and @c (p, g, y, x) for the private side.
 * Most callers want to use the named groups via
 * @ref r_dh_priv_key_new_gen_named, which pulls @c (p, g) from the
 * RFC tables; @ref r_dh_priv_key_new_gen takes caller-supplied
 * domain parameters for nonstandard groups.
 *
 * A key read from ASN.1 or PEM may be one of X9.42 (@c dhpublicnumber,
 * RFC 3279 section 2.3.3), whose group has a subgroup of prime order @c q.
 * It keeps its @c q (@ref r_dh_pub_key_get_q) and is written as one again,
 * without the optional @c j and @c validationParms.
 *
 * For modern elliptic-curve Diffie-Hellman use @ref r_xdh
 * (Curve25519 / Curve448); this module covers the finite-field
 * variant that legacy IKE, SSH and TLS still negotiate.
 *
 * @{
 */

/**
 * @file rlib/crypto/rdh.h
 * @brief Finite-field Diffie-Hellman: keypair construction, named
 * MODP / FFDHE groups and shared-secret derivation.
 */

#include <rlib/rtypes.h>
#include <rlib/format/rasn1.h>
#include <rlib/crypto/rkey.h>
#include <rlib/data/rmpint.h>
#include <rlib/rrand.h>

R_BEGIN_DECLS

/** @brief Algorithm-name string used in @c RCryptoKey introspection. */
#define R_DH_STR     "DH"

/**
 * @brief Named DH groups with standardised @c (p, g) parameters.
 *
 * All groups use @c g = 2. The @c MODP_* values come from RFC 3526
 * (general-purpose DH used by IKE and SSH); the @c FFDHE_* values
 * come from RFC 7919 (designed for TLS, with primes resistant to
 * Logjam-style precomputation).
 */
typedef enum {
  R_DH_GROUP_UNKNOWN = -1,
  R_DH_GROUP_MODP_2048 = 0,   /**< RFC 3526 group 14. */
  R_DH_GROUP_MODP_3072,       /**< RFC 3526 group 15. */
  R_DH_GROUP_MODP_4096,       /**< RFC 3526 group 16. */
  R_DH_GROUP_MODP_6144,       /**< RFC 3526 group 17. */
  R_DH_GROUP_MODP_8192,       /**< RFC 3526 group 18. */
  R_DH_GROUP_FFDHE_2048,      /**< RFC 7919. */
  R_DH_GROUP_FFDHE_3072,      /**< RFC 7919. */
  R_DH_GROUP_FFDHE_4096,      /**< RFC 7919. */
  R_DH_GROUP_FFDHE_6144,      /**< RFC 7919. */
  R_DH_GROUP_FFDHE_8192,      /**< RFC 7919. */
  R_DH_GROUP_COUNT
} RDhNamedGroup;

/**
 * @brief Initialise @p p and @p g with the parameters of a named group.
 *
 * The caller is responsible for clearing both @c rmpints. Returns
 * @c FALSE if @p group is @c R_DH_GROUP_UNKNOWN or out of range, or if there
 * is no memory; there is nothing to clear then.
 */
R_API rboolean r_dh_named_group_get_params (RDhNamedGroup group,
    rmpint * p, rmpint * g);

/**
 * @brief Build a DH public key from @c rmpint components @c (p, g, y).
 */
R_API RCryptoKey * r_dh_pub_key_new (const rmpint * p, const rmpint * g,
    const rmpint * y) R_ATTR_MALLOC;

/**
 * @brief Build a DH public key from raw big-endian byte buffers.
 *
 * Convenience wrapper around @ref r_dh_pub_key_new.
 */
R_API RCryptoKey * r_dh_pub_key_new_binary (rconstpointer p, rsize psize,
    rconstpointer g, rsize gsize,
    rconstpointer y, rsize ysize) R_ATTR_MALLOC;

/**
 * @brief Build a DH private key from @c rmpint components @c (p, g, y, x).
 *
 * That @p y belongs to @p x is not checked.
 *
 * @return The private key, or @c NULL if @p p is even, @p g isn't in @c [2, p-2]
 *         or @p x isn't in @c [1, p-2].
 */
R_API RCryptoKey * r_dh_priv_key_new (const rmpint * p, const rmpint * g,
    const rmpint * y, const rmpint * x) R_ATTR_MALLOC;

/**
 * @brief Build a DH private key from raw big-endian byte buffers.
 *
 * Convenience wrapper around @ref r_dh_priv_key_new.
 */
R_API RCryptoKey * r_dh_priv_key_new_binary (rconstpointer p, rsize psize,
    rconstpointer g, rsize gsize,
    rconstpointer y, rsize ysize,
    rconstpointer x, rsize xsize) R_ATTR_MALLOC;

/**
 * @brief Decode a DH private key from an ASN.1 @c SEQUENCE
 * (version, p, g, x), with the @c q of an X9.42 key as an optional last
 * element.
 *
 * This is what @ref r_crypto_key_to_asn1 writes for a DH private key, and is
 * particular to rlib. Use @ref r_crypto_key_from_asn1_private_key for a
 * PKCS#8 @c PrivateKeyInfo.
 *
 * @c y is not in the encoding, and is computed.
 *
 * @return The private key, or @c NULL unless @c g is in @c [2, p-2], @c x in
 *         @c [1, p-2] and @c y in @c [2, p-2], when @c x isn't below a @c q
 *         that is there, when @c p has more than 10000 bits, and when the
 *         crypto backend refuses the group (OpenSSL takes an odd @c p of 512
 *         bits or more).
 */
R_API RCryptoKey * r_dh_priv_key_new_from_asn1 (RAsn1BinDecoder * dec,
    RAsn1BinTLV * tlv) R_ATTR_MALLOC;

/**
 * @brief Generate a fresh DH keypair in a caller-supplied group.
 *
 * Picks a random full-width @c x in @c [2, p-2] and derives
 * @c y = g^x mod p.
 *
 * @param p     Prime modulus, odd, at least 5 and of no more than 10000 bits.
 * @param g     Generator.
 * @param prng  Randomness source for sampling @c x, or @c NULL for a fresh
 *              @ref r_prng_new_crypto. Any PRNG you supply must be
 *              cryptographically secure, not @ref r_prng_new_kiss /
 *              @ref r_prng_new_mt. May be ignored by the crypto backend.
 * @return The private key, or @c NULL on a bad argument or when the
 *         crypto backend refuses the group (OpenSSL takes a @p p of 512
 *         bits or more).
 */
R_API RCryptoKey * r_dh_priv_key_new_gen (const rmpint * p, const rmpint * g,
    RPrng * prng) R_ATTR_MALLOC;

/**
 * @brief Generate a fresh DH keypair in a standard named group.
 *
 * Loads @c (p, g) for @p group from the RFC tables and generates the
 * keypair. Unlike @ref r_dh_priv_key_new_gen, which samples a
 * full-width @c x, this uses a short private exponent of at least
 * @c 2*strength bits (the group's estimated security strength per
 * RFC 7919 App. A; the crypto backend may pick a longer one):
 * the named groups are safe primes, so the best attack on @c g^x with
 * @c x from an N-bit range is Pollard's kangaroo at ~2^(N/2) work, and
 * the shorter exponent proportionally reduces the modexp cost.
 *
 * @param group  A named MODP / FFDHE group.
 * @param prng   Randomness source for sampling @c x, or @c NULL for a fresh
 *               @ref r_prng_new_crypto. Any PRNG you supply must be
 *               cryptographically secure, not @ref r_prng_new_kiss /
 *               @ref r_prng_new_mt. May be ignored by the crypto backend.
 */
R_API RCryptoKey * r_dh_priv_key_new_gen_named (RDhNamedGroup group,
    RPrng * prng) R_ATTR_MALLOC;

/** @brief Copy the prime modulus @c p into @p p. */
R_API rboolean r_dh_pub_key_get_p (const RCryptoKey * key, rmpint * p);
/** @brief Copy the generator @c g into @p g. */
R_API rboolean r_dh_pub_key_get_g (const RCryptoKey * key, rmpint * g);
/**
 * @brief Copy the order @c q of the subgroup into @p q.
 *
 * @return @c FALSE when the key has none: only an X9.42 key read from ASN.1 or
 *         PEM does. Also when there is no memory for it: @ref r_mpint_isoom is
 *         true for @p q then.
 */
R_API rboolean r_dh_pub_key_get_q (const RCryptoKey * key, rmpint * q);
/** @brief Copy the public value @c y = g^x mod p into @p y. */
R_API rboolean r_dh_pub_key_get_y (const RCryptoKey * key, rmpint * y);
/** @brief Copy the private value @c x into @p x. */
R_API rboolean r_dh_priv_key_get_x (const RCryptoKey * key, rmpint * x);

/**
 * @brief Compute the shared DH secret.
 *
 * Computes @c peer_pub.y ^ priv.x mod priv.p and writes it to @p out
 * as a left-zero-padded big-endian byte string sized to match @c p.
 *
 * The two keys must share the same @c (p, g) group. The peer's @c y
 * must be in @c (1, p-1), and a shared secret of 1 or @c p-1 is
 * refused (NIST SP 800-56A rev. 3, section 5.7.1.1), so small-subgroup
 * attacks fail with @c R_CRYPTO_INVAL. When @p priv is an X9.42 key, the
 * peer's @c y must be in the subgroup of order @c q as well
 * (RFC 2631 section 2.1.5).
 *
 * @param priv      Local private key.
 * @param peer_pub  Peer's public key.
 * @param out       Output buffer.
 * @param outsize   On entry, capacity of @p out; on success, updated
 *                  to the number of bytes written.
 * @return @c R_CRYPTO_OK on success;
 *         @c R_CRYPTO_INVAL on NULL inputs, a peer @c y out of range or
 *         outside of the subgroup, or a degenerate shared secret;
 *         @c R_CRYPTO_WRONG_TYPE on a non-DH key or different groups;
 *         @c R_CRYPTO_BUFFER_TOO_SMALL when @p out is undersized;
 *         @c R_CRYPTO_NOT_AVAILABLE when the @c p of @p priv has more than
 *         10000 bits, or the crypto backend can't use @p priv;
 *         @c R_CRYPTO_ERROR on an internal failure.
 */
R_API RCryptoResult r_dh_compute_shared (const RCryptoKey * priv,
    const RCryptoKey * peer_pub, ruint8 * out, rsize * outsize);

R_END_DECLS

/** @} */

#endif /* __R_CRYPTO_DH_H__ */
