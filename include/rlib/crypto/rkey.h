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
#ifndef __R_CRYPTO_KEY_H__
#define __R_CRYPTO_KEY_H__

#if !defined(__RLIB_H_INCLUDE_GUARD__) && !defined(RLIB_COMPILATION)
#error "#include <rlib.h> only please."
#endif

#include <rlib/rtypes.h>

#include <rlib/format/rasn1.h>
#include <rlib/crypto/rmsgdigest.h>
#include <rlib/rrand.h>
#include <rlib/rref.h>

/**
 * @defgroup r_crypto_key Asymmetric cryptographic keys
 * @ingroup r_crypto
 * @brief Generic @c RCryptoKey handle plus the metadata enums it
 * carries (key type, algorithm, error code) and the dispatched
 * encrypt / decrypt / sign / verify / export entry points.
 * @{
 */

/**
 * @file rlib/crypto/rkey.h
 * @brief Generic asymmetric-key handle dispatching to the
 * per-algorithm modules (RSA, DSA, ECDSA, ECDH, DH, XDH, EdDSA).
 *
 * Algorithm-specific modules (@c rlib/crypto/rrsa.h,
 * @c rlib/crypto/rdsa.h, @c rlib/crypto/recc.h, @c rlib/crypto/rdh.h,
 * @c rlib/crypto/rxdh.h, @c rlib/crypto/red25519.h,
 * @c rlib/crypto/red448.h) own the construction and the
 * algorithm-specific surface. This header provides the polymorphic
 * @c RCryptoKey type and the small set of operations that dispatch
 * by algorithm: type / strtype / bitsize accessors, encrypt /
 * decrypt / sign / verify, ASN.1 export / import, and SSH public
 * key import.
 *
 * Keys are reference-counted (@c r_crypto_key_ref / @c _unref);
 * destructors wipe key material with @c r_memclear_secure.
 *
 * A key the selected crypto backend refuses, e.g. a size outside what an
 * OpenSSL FIPS provider allows, still constructs when rlib itself accepts
 * it, unless the backend is needed to compute part of the key.
 * Its operations then return @c R_CRYPTO_NOT_AVAILABLE,
 * as does an operation the backend refuses at call time.
 */

R_BEGIN_DECLS

/**
 * @brief Asymmetric-key role (public or private half).
 */
typedef enum {
  R_CRYPTO_PUBLIC_KEY,    /**< @brief The key carries only the public half. */
  R_CRYPTO_PRIVATE_KEY,   /**< @brief The key carries the private half (and usually the matching public half). */
} RCryptoKeyType;

/**
 * @brief Algorithm identifier carried on every @c RCryptoKey.
 *
 * New algorithms are appended at the end; @c R_CRYPTO_ALGO_TYPE_COUNT
 * is a sentinel for "any new value goes before this".
 */
typedef enum {
  R_CRYPTO_ALGO_DH,             /**< @brief Finite-field Diffie-Hellman (RFC 7919 ffdhe, custom groups). */
  R_CRYPTO_ALGO_DSA,            /**< @brief Digital Signature Algorithm (FIPS 186-4). */
  R_CRYPTO_ALGO_ECDH,           /**< @brief Elliptic-curve Diffie-Hellman on a short-Weierstrass curve. */
  R_CRYPTO_ALGO_ECDSA,          /**< @brief Elliptic-curve DSA on a short-Weierstrass curve. */
  R_CRYPTO_ALGO_RSA,            /**< @brief RSA encryption / signing (PKCS#1). */
  R_CRYPTO_ALGO_XDH,            /**< @brief X25519 / X448 key exchange (RFC 7748). */
  R_CRYPTO_ALGO_ED25519,        /**< @brief Ed25519 EdDSA signing (RFC 8032 §5.1). */
  R_CRYPTO_ALGO_ED448,          /**< @brief Ed448 EdDSA signing (RFC 8032 §5.2). */
  R_CRYPTO_ALGO_TYPE_COUNT,     /**< @brief Number of valid algorithms. */
  /* aliases */
  R_CRYPTO_ALGO_DSS = R_CRYPTO_ALGO_DSA,  /**< @brief Backwards-compatibility alias for @c R_CRYPTO_ALGO_DSA. */
} RCryptoAlgorithm;

/**
 * @brief Result code returned from every dispatching @c RCryptoKey
 * operation.
 *
 * @c R_CRYPTO_OK is the only success value; everything else
 * conveys a specific failure mode the caller may want to
 * distinguish (in particular, sign-side @c R_CRYPTO_SIGN_FAILED is
 * distinct from verify-side @c R_CRYPTO_VERIFY_FAILED so the two
 * sides of an interactive protocol can branch cleanly).
 */
typedef enum {
  R_CRYPTO_OK                     = 0,    /**< @brief Operation succeeded. */
  R_CRYPTO_INVAL,                         /**< @brief Invalid input (NULL pointer, malformed encoding, etc.). */
  R_CRYPTO_NOT_AVAILABLE,                 /**< @brief Operation is not supported by this key / algorithm, or by the crypto backend. */
  R_CRYPTO_BUFFER_TOO_SMALL,              /**< @brief Output buffer too small for the result. */
  R_CRYPTO_WRONG_TYPE,                    /**< @brief Wrong key type for the requested operation (e.g. signing with a public key). */
  R_CRYPTO_WRONG_SIZE,                    /**< @brief Operand size does not match the key's natural size. */
  R_CRYPTO_INVALID_PADDING,               /**< @brief Padding bytes failed validation (PKCS#1, OAEP, etc.). */
  R_CRYPTO_ENCRYPT_FAILED,                /**< @brief Encryption-side internal failure. */
  R_CRYPTO_DECRYPT_FAILED,                /**< @brief Decryption-side internal failure. */
  R_CRYPTO_HASH_FAILED,                   /**< @brief Internal hash / digest failure. */
  R_CRYPTO_SIGN_FAILED,                   /**< @brief Sign-side internal failure. */
  R_CRYPTO_VERIFY_FAILED,                 /**< @brief Signature verification rejected a well-formed input. */
  R_CRYPTO_ERROR                          /**< @brief Generic / catch-all failure. */
} RCryptoResult;

/** @brief Opaque polymorphic asymmetric-key handle. */
typedef struct RCryptoKey RCryptoKey;

/** @brief Increment the reference count on @p key. */
#define r_crypto_key_ref r_ref_ref
/** @brief Decrement the reference count on @p key; frees when it reaches zero. */
#define r_crypto_key_unref r_ref_unref

/**
 * @brief Return whether @p key carries the public or private half.
 */
R_API RCryptoKeyType r_crypto_key_get_type (const RCryptoKey * key);
/** @brief Shorthand for @c (r_crypto_key_get_type(key) == R_CRYPTO_PRIVATE_KEY). */
#define r_crypto_key_has_private_key(key) (r_crypto_key_get_type (key) == R_CRYPTO_PRIVATE_KEY)
/** @brief Return the algorithm identifier carried by @p key. */
R_API RCryptoAlgorithm r_crypto_key_get_algo (const RCryptoKey * key);
/** @brief Return the canonical string label for @p key's algorithm
 *  (e.g. @c "RSA", @c "ECDSA", @c "Ed25519"). */
R_API const rchar * r_crypto_key_get_strtype (const RCryptoKey * key);
/** @brief Return the natural bit size of @p key (modulus bits for RSA / DSA / DH, size of the curve's
 *  field for ECC, encoding size for EdDSA). For a DSA key without parameters it is that of @c y. */
R_API ruint r_crypto_key_get_bitsize (const RCryptoKey * key);

/**
 * @brief Encrypt @p data with @p key, writing the ciphertext to
 * @p out.
 *
 * Dispatches to the per-algorithm implementation; many algorithms
 * (DSA, ECDSA, DH, ECDH, EdDSA) don't support encryption and
 * return @c R_CRYPTO_NOT_AVAILABLE.
 *
 * @param key      Key to encrypt with.
 * @param prng     Optional PRNG for randomised padding (RSA-OAEP /
 *                 PKCS#1 v1.5). May be @c NULL where the algorithm
 *                 doesn't need one.
 * @param data     Plaintext.
 * @param size     Plaintext length.
 * @param out      Destination buffer.
 * @param outsize  In: capacity of @p out. Out: bytes written.
 */
R_API RCryptoResult r_crypto_key_encrypt (const RCryptoKey * key, RPrng * prng,
    rconstpointer data, rsize size, rpointer out, rsize * outsize);
/**
 * @brief Inverse of @c r_crypto_key_encrypt: decrypt @p data with
 * @p key. Requires a private key.
 */
R_API RCryptoResult r_crypto_key_decrypt (const RCryptoKey * key, RPrng * prng,
    rconstpointer data, rsize size, rpointer out, rsize * outsize);
/**
 * @brief Sign @p hash with @p key. The hash function used is
 * encoded by @p mdtype (e.g. @c R_MSG_DIGEST_TYPE_SHA256) and
 * folded into the signature where the algorithm needs it (e.g.
 * RSA-PKCS#1 v1.5). EdDSA is "pure" and treats @p hash as the
 * full message regardless of @p mdtype. With an RSA key the result is
 * @c R_CRYPTO_INVAL if @p hashsize isn't that of @p mdtype.
 *
 * @note For DSA / ECDSA, @p prng supplies the per-signature secret
 * nonce; a predictable nonce leaks the private key, so it must be
 * cryptographically secure (@ref r_prng_new_crypto). The OpenSSL
 * crypto backend draws DSA and ECDSA nonces from its own generator
 * and ignores @p prng.
 */
R_API RCryptoResult r_crypto_key_sign (const RCryptoKey * key, RPrng * prng,
    RMsgDigestType mdtype, rconstpointer hash, rsize hashsize,
    rpointer sig, rsize * sigsize);
/** @brief Inverse of @c r_crypto_key_sign: verify @p sig against
 *  @p hash with @p key (which must be a public or private key
 *  whose algorithm matches the signature's). Gives @c R_CRYPTO_ERROR
 *  when there is no memory to tell whether it is valid. */
R_API RCryptoResult r_crypto_key_verify (const RCryptoKey * key, RMsgDigestType mdtype,
    rconstpointer hash, rsize hashsize, rconstpointer sig, rsize sigsize);
/**
 * @brief Export @p key to an ASN.1 encoder.
 *
 * Public keys export the SubjectPublicKeyInfo. What is written for a private key
 * depends on the algorithm:
 *
 * | Key         | Written as |
 * | ----------- | ---------- |
 * | RSA         | @c RSAPrivateKey (RFC 8017), also for a key for RSASSA-PSS alone |
 * | DSA         | version, p, q, g, y, x |
 * | DH          | version, p, g, x, and q if the key has one |
 * | ECDSA, ECDH | @c PrivateKeyInfo (RFC 5208) with an @c ECPrivateKey |
 * | Ed25519, Ed448 | the same with a @c CurvePrivateKey (RFC 8410) |
 *
 * The primes and CRT values that an RSA key was made without are computed from its other values.
 *
 * @return @c R_CRYPTO_NOT_AVAILABLE for a key that has no such form in rlib, like X25519 and X448,
 * or an RSA key without its primes that has more than two of them, that has a private exponent
 * which doesn't belong to it, or that is too large to use.
 */
R_API RCryptoResult r_crypto_key_to_asn1 (const RCryptoKey * key, RAsn1BinEncoder * enc);
/** @brief Shorthand alias for @c r_crypto_key_to_asn1. */
#define r_crypto_key_export r_crypto_key_to_asn1

/** @brief Like @ref r_crypto_key_import_ssh_public_key, with the contents of @p file. */
R_API RCryptoKey * r_crypto_key_import_ssh_public_key_file (const rchar * file);
/**
 * @brief Load an SSH public key of one line, as in OpenSSH's @c .pub files.
 *
 * That is @c ssh-rsa or @c ssh-dss, a space, the key in Base64 (RFC 4253 section 6.6), and
 * maybe white space and a comment, which isn't read. The key says what it is too, and that has
 * to be the same.
 *
 * @param data  The line. What follows it isn't read.
 * @param size  Bytes in @p data, or 0 to fall back to @c r_strlen.
 * @return The key, or @c NULL if there is none that rlib can read.
 */
R_API RCryptoKey * r_crypto_key_import_ssh_public_key (const rchar * data, rsize size);
/**
 * @brief Decode the @c SubjectPublicKeyInfo (RFC 5280) at @p tlv.
 *
 * The decoder is moved to what comes after it, also when there is no key in it that rlib has a use
 * for. It stays where it is at anything but a SEQUENCE with something in it.
 *
 * @return New @ref RCryptoKey, or @c NULL.
 */
R_API RCryptoKey * r_crypto_key_from_asn1_public_key (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv);
/**
 * @brief Decode the @c PrivateKeyInfo (RFC 5208, RFC 5958) at @p tlv.
 *
 * Moves the decoder like @ref r_crypto_key_from_asn1_public_key.
 *
 * @return New @ref RCryptoKey, or @c NULL.
 */
R_API RCryptoKey * r_crypto_key_from_asn1_private_key (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv);

R_END_DECLS

/** @} */

#endif /* __R_CRYPTO_KEY_H__ */
