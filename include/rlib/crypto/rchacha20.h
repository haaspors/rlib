/* RLIB - Convenience library for useful things
 * Copyright (C) 2026  Haakon Sporsheim <haakon.sporsheim@gmail.com>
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
#ifndef __R_CRYPTO_CHACHA20_H__
#define __R_CRYPTO_CHACHA20_H__

#if !defined(__RLIB_H_INCLUDE_GUARD__) && !defined(RLIB_COMPILATION)
#error "#include <rlib.h> only please."
#endif

#include <rlib/rtypes.h>
#include <rlib/crypto/rcipher.h>

/**
 * @defgroup r_crypto_chacha20 ChaCha20 (RFC 8439)
 * @ingroup r_crypto_symmetric
 * @brief The ChaCha20 stream cipher core: a 64-byte block function and
 * a keystream-XOR helper.
 * @{
 */

/**
 * @file rlib/crypto/rchacha20.h
 * @brief ChaCha20 stream cipher primitive (RFC 8439).
 *
 * The ChaCha20 core from RFC 8439: the 20-round block function and the
 * keystream-XOR helper built on it. It uses a 256-bit key, a 96-bit nonce
 * and a 32-bit block counter.
 *
 * The block function and XOR helper run on the crypto backend; they back
 * @ref r_prng_new_crypto on the builtin backend and are exposed so their
 * output can be checked directly against the RFC 8439 test vectors.
 * @ref r_cipher_chacha20_new is the same cipher as an @c RCryptoCipher.
 * This header provides confidentiality only.
 */

R_BEGIN_DECLS

/** @brief ChaCha20 key size in bytes (256-bit). */
#define R_CHACHA20_KEY_SIZE     32
/** @brief ChaCha20 nonce size in bytes (96-bit, RFC 8439 layout). */
#define R_CHACHA20_NONCE_SIZE   12
/** @brief ChaCha20 keystream block size in bytes. */
#define R_CHACHA20_BLOCK_SIZE   64

/**
 * @brief Generate one 64-byte ChaCha20 keystream block.
 *
 * Runs the RFC 8439 §2.3 block function for the given @p key,
 * @p counter and @p nonce and writes the resulting
 * @ref R_CHACHA20_BLOCK_SIZE keystream bytes to @p out.
 *
 * @param out     Destination for @ref R_CHACHA20_BLOCK_SIZE bytes.
 * @param key     32-byte (@ref R_CHACHA20_KEY_SIZE) key.
 * @param counter Block counter; distinct counters yield distinct blocks.
 * @param nonce   12-byte (@ref R_CHACHA20_NONCE_SIZE) nonce.
 * @return @c TRUE on success, @c FALSE if the crypto backend fails.
 */
R_API rboolean r_chacha20_block (ruint8 * out,
    const ruint8 * key, ruint32 counter, const ruint8 * nonce);

/**
 * @brief XOR @p size bytes of ChaCha20 keystream over @p src into @p dst.
 *
 * Encrypts or decrypts (the operation is its own inverse) @p size
 * bytes, generating keystream blocks starting at @p counter and
 * incrementing it per 64-byte block as in RFC 8439 §2.4. @p dst may
 * alias @p src for in-place operation.
 *
 * @param dst     Output buffer; at least @p size bytes.
 * @param src     Input buffer; at least @p size bytes. May alias @p dst.
 * @param size    Number of bytes to process.
 * @param key     32-byte (@ref R_CHACHA20_KEY_SIZE) key.
 * @param counter Initial block counter.
 * @param nonce   12-byte (@ref R_CHACHA20_NONCE_SIZE) nonce.
 * @return @c TRUE on success, @c FALSE if the crypto backend fails, which
 *         leaves @p dst undefined.
 *
 * @warning The block counter is 32-bit, so a single (@p key, @p nonce)
 * pair yields at most 2³² blocks — 256 GiB — of keystream. The counter
 * wraps silently past that point and the keystream repeats, which is
 * catastrophic for confidentiality; split larger streams across nonces.
 */
R_API rboolean r_chacha20_xor (ruint8 * dst, const ruint8 * src, rsize size,
    const ruint8 * key, ruint32 counter, const ruint8 * nonce);

/** @brief IV size of @ref r_cipher_chacha20_new, which is a 4-byte block
 * counter and a 12-byte nonce. */
#define R_CHACHA20_CIPHER_IV_SIZE   16

/**
 * @brief Create a ChaCha20 stream cipher (RFC 8439 §2.4) on the crypto
 * backend.
 *
 * Drive it with @ref r_crypto_cipher_encrypt / @ref r_crypto_cipher_decrypt,
 * which are the same operation. The IV is
 * @ref R_CHACHA20_CIPHER_IV_SIZE bytes: the initial block counter,
 * little-endian, followed by the @ref R_CHACHA20_NONCE_SIZE byte nonce.
 * The IV is not advanced. A call whose keystream would run past block
 * counter 2³² - 1 fails with @c R_CRYPTO_CIPHER_INVAL rather than wrap.
 *
 * @param key  32-byte (@ref R_CHACHA20_KEY_SIZE) key.
 * @return Cipher instance; release with @c r_crypto_cipher_unref.
 *         @c NULL on allocation failure, a @c NULL key, or when the
 *         crypto backend refuses the algorithm.
 */
R_API RCryptoCipher * r_cipher_chacha20_new (const ruint8 * key) R_ATTR_MALLOC;

R_END_DECLS

/** @} */ /* r_crypto_chacha20 group */

#endif /* __R_CRYPTO_CHACHA20_H__ */
