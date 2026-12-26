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
#ifndef __R_CRYPTO_RSA_H__
#define __R_CRYPTO_RSA_H__

#if !defined(__RLIB_H_INCLUDE_GUARD__) && !defined(RLIB_COMPILATION)
#error "#include <rlib.h> only please."
#endif

/**
 * @defgroup r_crypto_rsa RSA
 * @ingroup r_crypto_key
 *
 * @brief RSA key construction, RSAES (encrypt/decrypt) and RSASSA
 * (sign/verify) under raw, OAEP and PKCS#1 v1.5 padding.
 *
 * RSA keys are surfaced as the generic @ref RCryptoKey handle from
 * @ref r_crypto_key. The @c r_rsa_pub_key_new / @c r_rsa_priv_key_new
 * family construct one from already-parsed @c rmpint components or
 * raw big-endian byte buffers; @c r_rsa_priv_key_new_gen generates a
 * fresh keypair via a caller-supplied PRNG. Once you have an
 * @ref RCryptoKey, encrypt / decrypt / sign / verify go through the
 * polymorphic @c r_crypto_key_* dispatch, or directly through the
 * scheme-specific entry points below.
 *
 * Three padding modes are supported:
 *
 *   - @c R_RSA_PADDING_PKCS1_V15 — RSAES-PKCS1-v1_5 (encrypt) and
 *     RSASSA-PKCS1-v1_5 (sign). Legacy compatibility; see security
 *     caveats on @ref r_rsa_pkcs1v1_5_decrypt below.
 *   - @c R_RSA_PADDING_PKCS1_V21 — RSAES-OAEP and RSASSA-PSS.
 *     Modern, preferred for new protocols.
 *   - Raw RSA — @ref r_rsa_raw_encrypt / @ref r_rsa_raw_decrypt
 *     expose textbook RSA. Do not use without your own padding;
 *     it is provided for protocol-level work that does its own
 *     framing (e.g. building TLS internals).
 *
 * A key that RFC 8017 doesn't allow isn't constructed: the modulus must be odd, and
 * both exponents odd, at least 3 and less than the modulus. With a public exponent
 * of 1 anyone could make a signature that verifies.
 *
 * A key that takes too long to use, as one that a peer sends could, loads but
 * every operation gives @c R_CRYPTO_NOT_AVAILABLE. That is one with a modulus over
 * 16384 bits, or over 3072 bits with a public exponent of more than 64 bits.
 *
 * A key read from ASN.1 or PEM may be for RSASSA-PSS alone (@c id-RSASSA-PSS,
 * RFC 4055 section 1.2). Its padding is @c R_RSA_PADDING_PKCS1_V21 and can't be
 * changed, and as a public key it is written as such a key again. It works with the
 * @c r_rsa_pss_* functions, @ref r_crypto_key_sign and @ref r_crypto_key_verify, and
 * everything else gives @c R_CRYPTO_WRONG_TYPE. So do those when the key comes with
 * parameters, and the digest or the MGF1 digest is another one or the salt is shorter.
 *
 * @{
 */

/**
 * @file rlib/crypto/rrsa.h
 * @brief RSA key construction plus RSAES / RSASSA primitives under
 * raw, OAEP and PKCS#1 v1.5 padding.
 */

#include <rlib/rtypes.h>
#include <rlib/crypto/rkey.h>

#include <rlib/data/rmpint.h>

#include <rlib/rrand.h>

R_BEGIN_DECLS

/** @brief Algorithm-name string used in @c RCryptoKey introspection. */
#define R_RSA_STR     "RSA"

/**
 * @brief RSA padding mode selector.
 *
 * Stored on the @ref RCryptoKey and consulted by the polymorphic
 * @c r_crypto_key_encrypt / @c r_crypto_key_sign dispatch. The
 * scheme-specific @c r_rsa_*_encrypt / @c _sign / @c _verify entry
 * points ignore this field and use whichever padding their name
 * indicates.
 */
typedef enum {
  R_RSA_PADDING_UNKNOWN       = -1,
  R_RSA_PADDING_PKCS1_V15     = 0, /**< RSAES-PKCS1-v1_5 + RSASSA-PKCS1-v1_5. */
  R_RSA_PADDING_PKCS1_V21     = 1, /**< RSAES-OAEP (see @ref r_rsa_oaep_encrypt) + RSASSA-PSS. */
} RRsaPadding;

/**
 * @brief Build an RSA public key from already-parsed @c rmpint
 * components @c (n, e).
 *
 * @param n  Modulus, odd.
 * @param e  Public exponent, odd, at least 3 and less than @p n.
 * @return New @ref RCryptoKey, or @c NULL if @p n or @p e is @c NULL or not
 * allowed.
 */
R_API RCryptoKey * r_rsa_pub_key_new (const rmpint * n, const rmpint * e) R_ATTR_MALLOC;

/**
 * @brief Build an RSA public key from raw big-endian byte buffers.
 *
 * Takes and refuses the same values as @ref r_rsa_pub_key_new.
 */
R_API RCryptoKey * r_rsa_pub_key_new_binary (rconstpointer n, rsize nsize,
    rconstpointer e, rsize esize) R_ATTR_MALLOC;

/**
 * @brief Build an RSA private key from @c (n, e, d).
 *
 * The CRT components (@c p, @c q, @c dp, @c dq, @c qp) are left
 * unset; private operations will use the slower @c (n, d) path.
 * For CRT-accelerated keys use @ref r_rsa_priv_key_new_full.
 * @ref r_crypto_key_to_asn1 computes them when it writes the key.
 *
 * @param n  Modulus, odd.
 * @param e  Public exponent, odd, at least 3 and less than @p n.
 * @param d  Private exponent, odd, at least 3 and less than @p n. One that doesn't
 * belong to @p e isn't noticed until the key is used: it signs and decrypts nothing.
 * @return New @ref RCryptoKey, or @c NULL if a value is @c NULL or not allowed.
 */
R_API RCryptoKey * r_rsa_priv_key_new (const rmpint * n, const rmpint * e,
    const rmpint * d) R_ATTR_MALLOC;

/**
 * @brief Build an RSA private key with the full CRT representation.
 *
 * @param ver  The version of an @c RSAPrivateKey (RFC 8017 appendix A.1.2): 0, or 1 for a key
 * with more than two primes, which gets the key that @ref r_rsa_priv_key_new gives.
 * @param n    Modulus.
 * @param e    Public exponent.
 * @param d    Private exponent, needed even with the CRT values.
 * @param p,q  Prime factors of @p n.
 * @param dp   @c d mod (p-1).
 * @param dq   @c d mod (q-1).
 * @param qp   @c q^-1 mod p (CRT coefficient).
 *
 * Components @c dp / @c dq / @c qp accelerate private operations via
 * the Chinese Remainder Theorem.
 *
 * Gives @c NULL for the same values as @ref r_rsa_priv_key_new, for a CRT component below zero,
 * for an even @p p or @p q and for any other @p ver. A component that is @c NULL or 0 isn't there, and @p d is used.
 */
R_API RCryptoKey * r_rsa_priv_key_new_full (rint32 ver,
    const rmpint * n, const rmpint * e, /* public part */
    const rmpint * d, const rmpint * p, const rmpint * q,
    const rmpint * dp, const rmpint * dq, const rmpint * qp) R_ATTR_MALLOC;

/**
 * @brief Build an RSA private key from raw big-endian @c (n, e, d) buffers.
 *
 * Convenience wrapper around @ref r_rsa_priv_key_new.
 */
R_API RCryptoKey * r_rsa_priv_key_new_binary (rconstpointer n, rsize nsize,
    rconstpointer e, rsize esize, rconstpointer d, rsize dsize) R_ATTR_MALLOC;

/**
 * @brief Decode an RSA private key from an ASN.1 RSAPrivateKey TLV
 * (PKCS#1 §A.1.2).
 *
 * One with more than two primes gives a key without any, as @ref r_rsa_priv_key_new does,
 * and that can't be written again.
 *
 * Used by the PEM and X.509 import paths (see @c rpem.h and
 * @c rx509.h) to materialise an @ref RCryptoKey from a DER blob.
 */
R_API RCryptoKey * r_rsa_priv_key_new_from_asn1 (RAsn1BinDecoder * dec, RAsn1BinTLV * tlv) R_ATTR_MALLOC;

/**
 * @brief Generate a fresh RSA keypair.
 *
 * The crypto backend generates the key.
 *
 * @param bits  Modulus size in bits, at least 128.
 * @param e     Public exponent (typically 65537), odd and at least 3.
 * @param prng  Randomness source used for prime sampling, or @c NULL for a
 *              fresh @ref r_prng_new_crypto. Any PRNG you supply must be
 *              cryptographically secure, not @ref r_prng_new_kiss /
 *              @ref r_prng_new_mt. May be ignored by the crypto backend.
 * @return New @ref RCryptoKey carrying the full CRT representation,
 *         or @c NULL on failure, including when the crypto backend
 *         refuses @p bits or @p e (OpenSSL takes at least 512 bits).
 */
R_API RCryptoKey * r_rsa_priv_key_new_gen (rsize bits, ruint64 e,
    RPrng * prng) R_ATTR_MALLOC;


/** @brief Alias for @ref r_rsa_pub_key_get_padding; same field. */
#define r_rsa_priv_key_get_padding r_rsa_pub_key_get_padding
/** @brief Alias for @ref r_rsa_pub_key_set_padding; same field. */
#define r_rsa_priv_key_set_padding r_rsa_pub_key_set_padding

/**
 * @brief Set the @ref RRsaPadding selector that the polymorphic
 * dispatch (@c r_crypto_key_encrypt / @c _sign) uses for this key.
 *
 * @return @c FALSE for a key that isn't an RSA one, and for any other padding
 * than @c R_RSA_PADDING_PKCS1_V21 with a key for RSASSA-PSS alone.
 */
R_API rboolean r_rsa_pub_key_set_padding (RCryptoKey * key, RRsaPadding padding);

/**
 * @brief Read back the @ref RRsaPadding selector previously stored
 * with @ref r_rsa_pub_key_set_padding.
 */
R_API RRsaPadding r_rsa_pub_key_get_padding (const RCryptoKey * key);

/** @brief Alias for @ref r_rsa_pub_key_get_e (public field). */
#define r_rsa_priv_key_get_e r_rsa_pub_key_get_e

/** @brief Copy the public exponent @c e into @p e. */
R_API rboolean r_rsa_pub_key_get_e (const RCryptoKey * key, rmpint * e);
/** @brief Copy the modulus @c n into @p n. */
R_API rboolean r_rsa_pub_key_get_n (const RCryptoKey * key, rmpint * n);
/** @brief Copy the private exponent @c d into @p d. */
R_API rboolean r_rsa_priv_key_get_d (const RCryptoKey * key, rmpint * d);
/** @brief Copy the prime factor @c p into @p p (CRT-representation keys). */
R_API rboolean r_rsa_priv_key_get_p (const RCryptoKey * key, rmpint * p);
/** @brief Copy the prime factor @c q into @p q (CRT-representation keys). */
R_API rboolean r_rsa_priv_key_get_q (const RCryptoKey * key, rmpint * q);
/** @brief Copy the CRT exponent @c dp = d mod (p-1) into @p dp. */
R_API rboolean r_rsa_priv_key_get_dp (const RCryptoKey * key, rmpint * dp);
/** @brief Copy the CRT exponent @c dq = d mod (q-1) into @p dq. */
R_API rboolean r_rsa_priv_key_get_dq (const RCryptoKey * key, rmpint * dq);
/** @brief Copy the CRT coefficient @c qp = q^-1 mod p into @p qp. */
R_API rboolean r_rsa_priv_key_get_qp (const RCryptoKey * key, rmpint * qp);


/**
 * @brief Textbook RSA encryption: @c out = m^e mod n.
 *
 * @warning No padding. Direct use is insecure for almost every
 * protocol - the same plaintext always encrypts to the same
 * ciphertext, and small messages can be recovered by cube-root.
 * Use OAEP (@ref r_rsa_oaep_encrypt) or PKCS#1 v1.5
 * (@ref r_rsa_pkcs1v1_5_encrypt) unless you're building padding
 * yourself.
 *
 * @p size must be the length of the modulus in bytes, rounded up, and
 * @p data a big-endian integer in [1, n-1]; larger values are refused with
 * @c R_CRYPTO_INVAL, not reduced. @p outsize is the capacity of @p out going
 * in, and @p size coming out.
 *
 * @p key is a public or private RSA key. @p prng isn't used.
 */
R_API RCryptoResult r_rsa_raw_encrypt (const RCryptoKey * key, RPrng * prng,
    rconstpointer data, rsize size, ruint8 * out, rsize * outsize);

/**
 * @brief Textbook RSA decryption: @c out = c^d mod n.
 *
 * @warning No padding-check. See the warning on @ref r_rsa_raw_encrypt,
 * which also describes the operand and @p outsize. @p key must be a private
 * RSA key.
 */
R_API RCryptoResult r_rsa_raw_decrypt (const RCryptoKey * key,
    rconstpointer data, rsize size, ruint8 * out, rsize * outsize);

/**
 * @brief RSAES-OAEP encryption with the default parameters (RFC 8017,
 * section 7.1.1).
 *
 * Randomised padding, preferred over PKCS#1 v1.5 for any new protocol
 * that needs RSA-based encryption. It doesn't authenticate the sender:
 * anyone with the public key can encrypt.
 *
 * The defaults are those of RFC 8017, appendix A.2.1: SHA-1 for both
 * the label digest and MGF1, and an empty label. OAEP doesn't depend on
 * the collision resistance SHA-1 has lost, but a peer that expects
 * another digest can't decrypt the result; use
 * @ref r_rsa_oaep_encrypt_full to choose the parameters.
 *
 * @param key Public or private RSA key.
 * @param prng Cryptographically secure PRNG for the seed.
 * @param data Message; may be @c NULL if @p size is 0, and may alias
 * @p out.
 * @param size Length of @p data, at most the modulus length less 42.
 * @param out Destination for the ciphertext.
 * @param outsize In: capacity of @p out, at least the modulus length;
 * out: bytes written.
 * @return As for @ref r_rsa_oaep_encrypt_full.
 *
 * @note The OpenSSL crypto backend draws the seed from its own generator
 * and ignores @p prng.
 */
R_API RCryptoResult r_rsa_oaep_encrypt (const RCryptoKey * key, RPrng * prng,
    rconstpointer data, rsize size, ruint8 * out, rsize * outsize);

/**
 * @brief RSAES-OAEP decryption with the default parameters (RFC 8017,
 * section 7.1.2).
 *
 * Counterpart to @ref r_rsa_oaep_encrypt with the same defaults. Bad
 * ciphertexts are treated as in @ref r_rsa_oaep_decrypt_full.
 *
 * @param key Private RSA key.
 * @param data Ciphertext bytes; may alias @p out.
 * @param size Length of @p data, must equal the modulus byte length.
 * @param out Destination for the message.
 * @param outsize In: capacity of @p out; out: bytes written, which is 0
 * for an empty message.
 * @return As for @ref r_rsa_oaep_decrypt_full.
 */
R_API RCryptoResult r_rsa_oaep_decrypt (const RCryptoKey * key,
    rconstpointer data, rsize size, ruint8 * out, rsize * outsize);

/**
 * @brief RSAES-OAEP encryption with chosen parameters (RFC 8017,
 * section 7.1.1).
 *
 * Both sides must use the same @p mdtype, @p mgf1 and label. The two
 * digests are usually the same; some implementations keep SHA-1 for MGF1
 * when the digest is SHA-256, so they are separate here.
 *
 * @param key Public or private RSA key.
 * @param prng Cryptographically secure PRNG for the seed.
 * @param mdtype Digest for the label.
 * @param mgf1 Digest for the MGF1 mask-generation function.
 * @param label Label to bind to the message; not secret and not sent.
 * May be @c NULL if @p labelsize is 0.
 * @param labelsize Length of @p label.
 * @param data Message; may be @c NULL if @p size is 0, and may alias
 * @p out.
 * @param size Length of @p data, at most <tt>k - 2 * hLen - 2</tt> for a
 * modulus of @c k bytes and an @p mdtype digest of @c hLen bytes.
 * @param out Destination for the ciphertext.
 * @param outsize In: capacity of @p out, at least the modulus length;
 * out: bytes written.
 *
 * @retval R_CRYPTO_WRONG_SIZE The message is too long for the key and
 * digest, or the key is too short for the digest.
 * @retval R_CRYPTO_BUFFER_TOO_SMALL @p out can't hold the ciphertext.
 * @retval R_CRYPTO_NOT_AVAILABLE The crypto backend doesn't support the
 * key or a digest.
 *
 * @note The OpenSSL crypto backend draws the seed from its own generator
 * and ignores @p prng.
 */
R_API RCryptoResult r_rsa_oaep_encrypt_full (const RCryptoKey * key, RPrng * prng,
    RMsgDigestType mdtype, RMsgDigestType mgf1,
    rconstpointer label, rsize labelsize,
    rconstpointer data, rsize size, ruint8 * out, rsize * outsize);

/**
 * @brief RSAES-OAEP decryption with chosen parameters (RFC 8017,
 * section 7.1.2).
 *
 * A ciphertext that doesn't decrypt, whether it has been altered, was made
 * for another key or has another label, gives
 * @c R_CRYPTO_INVALID_PADDING with no hint of the reason: an attacker who
 * can tell the reasons apart can recover the message of any ciphertext.
 * @p out holds no plaintext unless the result is @c R_CRYPTO_OK.
 *
 * @param key Private RSA key.
 * @param mdtype Digest for the label.
 * @param mgf1 Digest for the MGF1 mask-generation function.
 * @param label Label the message was encrypted with. May be @c NULL if
 * @p labelsize is 0.
 * @param labelsize Length of @p label.
 * @param data Ciphertext bytes; may alias @p out.
 * @param size Length of @p data, must equal the modulus byte length.
 * @param out Destination for the message.
 * @param outsize In: capacity of @p out; out: bytes written, which is 0
 * for an empty message.
 *
 * @retval R_CRYPTO_INVALID_PADDING The ciphertext doesn't decrypt with
 * this key and these parameters.
 * @retval R_CRYPTO_WRONG_SIZE @p size isn't the modulus length, or the
 * key is too short for the digest.
 * @retval R_CRYPTO_BUFFER_TOO_SMALL The message is valid but longer than
 * @p out.
 * @retval R_CRYPTO_NOT_AVAILABLE The crypto backend doesn't support the
 * key or a digest.
 */
R_API RCryptoResult r_rsa_oaep_decrypt_full (const RCryptoKey * key,
    RMsgDigestType mdtype, RMsgDigestType mgf1,
    rconstpointer label, rsize labelsize,
    rconstpointer data, rsize size, ruint8 * out, rsize * outsize);

/**
 * @brief RSAES-PKCS1-v1_5 encryption.
 *
 * Legacy. New protocols should prefer OAEP. Encryption is fine; the
 * danger is on the decrypt side - see the security note on
 * @ref r_rsa_pkcs1v1_5_decrypt.
 *
 * @param key Public or private RSA key.
 * @param prng Cryptographically secure PRNG for the padding.
 * @param data Message; may alias @p out.
 * @param size Length of @p data, at most <tt>k - 11</tt> for a modulus of
 * @c k bytes.
 * @param out Destination for the ciphertext.
 * @param outsize In: capacity of @p out, at least the modulus length;
 * out: bytes written.
 *
 * @retval R_CRYPTO_WRONG_SIZE The message is too long for the key.
 * @retval R_CRYPTO_BUFFER_TOO_SMALL @p out can't hold the ciphertext.
 * @retval R_CRYPTO_NOT_AVAILABLE The crypto backend doesn't support the key.
 *
 * @note The OpenSSL crypto backend draws the padding from its own generator
 * and ignores @p prng.
 */
R_API RCryptoResult r_rsa_pkcs1v1_5_encrypt (const RCryptoKey * key, RPrng * prng,
    rconstpointer data, rsize size, ruint8 * out, rsize * outsize);

/**
 * @brief Variable-length PKCS#1 v1.5 decrypt.
 *
 * Reports bad padding as a distinct error, which an attacker can
 * observe - the function is a Bleichenbacher oracle when exposed to
 * chosen-ciphertext input.
 *
 * @warning SAFE only for trusted-source ciphertexts (e.g. blob
 * decryption where you encrypted the data yourself and just need to
 * recover it).
 *
 * For network-facing decrypt (TLS-RSA premaster, JWE RSA1_5, S/MIME,
 * anything else where an attacker can submit ciphertexts and observe
 * accept / reject), use @ref r_rsa_pkcs1v1_5_decrypt_implicit, which
 * collapses every failure mode into a constant-time synthetic
 * message of caller-supplied length.
 */
R_API RCryptoResult r_rsa_pkcs1v1_5_decrypt (const RCryptoKey * key,
    rconstpointer data, rsize size, ruint8 * out, rsize * outsize);

/**
 * @brief RSAES-PKCS1-v1_5 decrypt with implicit rejection - the
 * standard Bleichenbacher / ROBOT / Marvin mitigation.
 *
 * Always writes @p out_size bytes to @p out and returns
 * @c R_CRYPTO_OK on any well-formed raw decrypt: the real plaintext
 * when padding is valid and the recovered message length matches
 * @p out_size, or a deterministic synthetic message derived from
 * the private key + ciphertext otherwise. The padding check and
 * the length scan are constant-time across every byte of the
 * recovered block, and success / failure share the same return
 * code and output length, so a network attacker can't distinguish
 * them.
 *
 * Callers that need to detect "ciphertext doesn't decrypt to what
 * the protocol expected" must do so at a higher layer (e.g. the
 * TLS Finished transcript check), never through return-code
 * inspection on this primitive.
 *
 * @param key       Private RSA key.
 * @param data      Ciphertext bytes.
 * @param size      Length of @p data, must equal the modulus byte length.
 * @param out       Destination for the recovered (or synthetic) message;
 *                  exactly @p out_size bytes are always written.
 * @param out_size  Must be in @c (0, k-11] where @c k is the modulus
 *                  byte length (the RSAES-PKCS1-v1_5 maximum-message
 *                  bound). Zero or larger values return
 *                  @c R_CRYPTO_WRONG_SIZE.
 */
R_API RCryptoResult r_rsa_pkcs1v1_5_decrypt_implicit (const RCryptoKey * key,
    rconstpointer data, rsize size, ruint8 * out, rsize out_size);

/**
 * @brief RSASSA-PKCS1-v1_5 sign over message bytes.
 *
 * Hashes @p msg with @p mdtype, then signs the resulting digest.
 *
 * @note @p prng supplies the blinding factor for the private-key
 * operation. The OpenSSL crypto backend blinds with its own generator
 * and ignores @p prng.
 */
R_API RCryptoResult r_rsa_pkcs1v1_5_sign_msg (const RCryptoKey * key, RPrng * prng,
    RMsgDigestType mdtype, rconstpointer msg, rsize msgsize,
    rpointer sig, rsize * sigsize);

/**
 * @brief RSASSA-PKCS1-v1_5 sign over a precomputed digest.
 *
 * Same as @ref r_rsa_pkcs1v1_5_sign_msg but the caller supplies the
 * already-hashed value; @p mdtype is still required so the PKCS#1
 * v1.5 DigestInfo prefix can be selected.
 *
 * @param key Private RSA key.
 * @param prng Cryptographically secure PRNG for the blinding, as for
 * @ref r_rsa_pkcs1v1_5_sign_msg.
 * @param mdtype Digest that produced @p hash.
 * @param hash The digest.
 * @param hashsize Length of @p hash; any other than that of @p mdtype is
 * refused with @c R_CRYPTO_INVAL.
 * @param sig Destination for the signature (modulus length).
 * @param sigsize In: capacity of @p sig; out: bytes written.
 */
R_API RCryptoResult r_rsa_pkcs1v1_5_sign_msg_hash (const RCryptoKey * key, RPrng * prng,
    RMsgDigestType mdtype, rconstpointer hash, rsize hashsize,
    rpointer sig, rsize * sigsize);

/**
 * @brief RSASSA-PKCS1-v1_5 sign over a precomputed digest without a
 * DigestInfo prefix.
 *
 * The signed payload is the raw hash bytes. Used by protocols that
 * frame DigestInfo at a higher layer (e.g. some TLS 1.0 / 1.1
 * profiles). @p hashsize may be at most the modulus length less 11,
 * or @c R_CRYPTO_BUFFER_TOO_SMALL is returned.
 */
R_API RCryptoResult r_rsa_pkcs1v1_5_sign_hash (const RCryptoKey * key, RPrng * prng,
    rconstpointer hash, rsize hashsize, rpointer sig, rsize * sigsize);

/**
 * @brief RSASSA-PKCS1-v1_5 verify over message bytes.
 *
 * Hashes @p msg using whichever digest is encoded in the signature's
 * DigestInfo, then compares.
 */
R_API RCryptoResult r_rsa_pkcs1v1_5_verify_msg (const RCryptoKey * key,
    rconstpointer msg, rsize msgsize, rconstpointer sig, rsize sigsize);

/**
 * @brief RSASSA-PKCS1-v1_5 verify with a caller-specified digest type
 * over a precomputed hash.
 *
 * Used when the caller already hashed the message and knows which
 * @ref RMsgDigestType produced @p hash.
 *
 * @param key Public or private RSA key.
 * @param mdtype Digest that produced @p hash.
 * @param hash The digest.
 * @param hashsize Length of @p hash; any other than that of @p mdtype is
 * refused with @c R_CRYPTO_INVAL.
 * @param sig The signature to verify.
 * @param sigsize Length of @p sig.
 *
 * @return @c R_CRYPTO_OK iff the signature is valid. One over another digest
 * than @p mdtype isn't, and gives @c R_CRYPTO_VERIFY_FAILED.
 */
R_API RCryptoResult r_rsa_pkcs1v1_5_verify_msg_with_hash (const RCryptoKey * key,
    RMsgDigestType mdtype, rconstpointer hash, rsize hashsize,
    rconstpointer sig, rsize sigsize);

/**
 * @brief RSASSA-PKCS1-v1_5 verify of a raw-hash signature (no
 * DigestInfo).
 *
 * Counterpart to @ref r_rsa_pkcs1v1_5_sign_hash.
 */
R_API RCryptoResult r_rsa_pkcs1v1_5_verify_hash (const RCryptoKey * key,
    rconstpointer hash, rsize hashsize, rconstpointer sig, rsize sigsize);

/**
 * @brief RSASSA-PSS sign over a precomputed digest (RFC 8017, section 8.1).
 *
 * EMSA-PSS-ENCODE then RSASP1 over @p hash, the @c mHash already produced by
 * @p mdtype. The mask-generation function is MGF1 with the same @p mdtype and
 * the salt length equals the digest length (@c sLen = @c hLen) -- the profile
 * TLS 1.3 @c rsa_pss_rsae_* uses. @p prng supplies the random salt and the
 * blinding factor, so it must be cryptographically secure. The OpenSSL
 * crypto backend draws both from its own generator and ignores @p prng.
 *
 * @param key Private RSA key.
 * @param prng Cryptographically secure PRNG for the salt / blinding.
 * @param mdtype Digest that produced @p hash (also the MGF1 hash).
 * @param hash The @c mHash bytes; must be @p mdtype's digest length.
 * @param hashsize Length of @p hash.
 * @param sig Destination for the signature (modulus length).
 * @param sigsize In: capacity of @p sig; out: bytes written.
 */
R_API RCryptoResult r_rsa_pss_sign_hash (const RCryptoKey * key, RPrng * prng,
    RMsgDigestType mdtype, rconstpointer hash, rsize hashsize,
    rpointer sig, rsize * sigsize);

/**
 * @brief RSASSA-PSS verify over a precomputed digest (RFC 8017, section 8.1).
 *
 * Counterpart to @ref r_rsa_pss_sign_hash. Does RSAVP1 then EMSA-PSS-VERIFY,
 * MGF1 under @p mdtype with @c sLen = @c hLen.
 *
 * @param key Public (or private) RSA key.
 * @param mdtype Digest that produced @p hash (also the MGF1 hash).
 * @param hash The @c mHash bytes; must be @p mdtype's digest length.
 * @param hashsize Length of @p hash.
 * @param sig The signature to verify.
 * @param sigsize Length of @p sig.
 */
R_API RCryptoResult r_rsa_pss_verify_hash (const RCryptoKey * key,
    RMsgDigestType mdtype, rconstpointer hash, rsize hashsize,
    rconstpointer sig, rsize sigsize);

/**
 * @brief RSASSA-PSS sign with chosen parameters (RFC 8017, section 8.1).
 *
 * Both sides must use the same @p mdtype, @p mgf1 and salt length. Otherwise
 * like @ref r_rsa_pss_sign_hash.
 *
 * @param key Private RSA key.
 * @param prng Cryptographically secure PRNG for the salt / blinding.
 * @param mdtype Digest that produced @p hash.
 * @param mgf1 Digest for the MGF1 mask-generation function.
 * @param saltlen Length of the salt; may be 0.
 * @param hash The @c mHash bytes; must be @p mdtype's digest length.
 * @param hashsize Length of @p hash.
 * @param sig Destination for the signature (modulus length).
 * @param sigsize In: capacity of @p sig; out: bytes written.
 *
 * @retval R_CRYPTO_BUFFER_TOO_SMALL @p sig is shorter than the modulus, or the
 * key is too short for the digest and the salt.
 * @retval R_CRYPTO_INVAL @p hashsize isn't that of @p mdtype.
 * @retval R_CRYPTO_WRONG_TYPE @p key isn't a private RSA key, or is for RSASSA-PSS
 * with other parameters.
 * @retval R_CRYPTO_NOT_AVAILABLE The crypto backend doesn't support the key or
 * a digest.
 */
R_API RCryptoResult r_rsa_pss_sign_hash_full (const RCryptoKey * key, RPrng * prng,
    RMsgDigestType mdtype, RMsgDigestType mgf1, rsize saltlen,
    rconstpointer hash, rsize hashsize, rpointer sig, rsize * sigsize);

/**
 * @brief RSASSA-PSS verify with chosen parameters (RFC 8017, section 8.1).
 *
 * Counterpart to @ref r_rsa_pss_sign_hash_full. A signature with a salt of
 * another length than @p saltlen isn't valid.
 *
 * @param key Public (or private) RSA key.
 * @param mdtype Digest that produced @p hash.
 * @param mgf1 Digest for the MGF1 mask-generation function.
 * @param saltlen Length of the salt.
 * @param hash The @c mHash bytes; must be @p mdtype's digest length.
 * @param hashsize Length of @p hash.
 * @param sig The signature to verify.
 * @param sigsize Length of @p sig.
 *
 * @return @c R_CRYPTO_OK iff the signature is valid, and @c R_CRYPTO_VERIFY_FAILED if
 * it isn't. Otherwise as for @ref r_rsa_pss_sign_hash_full.
 */
R_API RCryptoResult r_rsa_pss_verify_hash_full (const RCryptoKey * key,
    RMsgDigestType mdtype, RMsgDigestType mgf1, rsize saltlen,
    rconstpointer hash, rsize hashsize, rconstpointer sig, rsize sigsize);

R_END_DECLS

/** @} */

#endif /* __R_CRYPTO_RSA_H__ */



