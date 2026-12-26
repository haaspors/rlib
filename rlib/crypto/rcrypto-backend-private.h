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

#include "rcrypto-private.h"
#include "../rlib-private.h"

#include <rlib/crypto/rcipher.h>
#include <rlib/crypto/recurve.h>
#include <rlib/crypto/rmsgdigest.h>

R_BEGIN_DECLS

/* Interface between the crypto front-end and a backend (builtin, openssl).
 * The front-end owns the public API, argument checks and allocation; a
 * backend implements the primitive on state the front-end allocates.
 * Exactly one backend is built, and an algorithm it lacks is not available;
 * nothing is borrowed from the other. */

/* The randomness for generate, below: the caller's prng or, when that is NULL,
 * a new one. OpenSSL draws from its own, so it gets NULL and none is made that
 * could fail. FALSE if there is none. */
R_API_HIDDEN rboolean r_crypto_keygen_prng_ref (RPrng ** prng);
R_API_HIDDEN void r_crypto_keygen_prng_unref (RPrng * prng);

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

/* HMAC (RFC 2104). The front-end allocates statesize bytes zeroed after its
 * header and calls setup once with the key, then init on creation and every
 * reset. final writes size bytes, the digest size of type. clear releases
 * what setup acquired, before the front-end wipes. setup fails for a digest
 * the backend can't key an HMAC with. tls_cbc is r_hmac_tls_cbc, and leaves
 * the state as it is. */
typedef struct {
  rsize statesize;
  rboolean (*setup)  (rpointer state, RMsgDigestType type, rconstpointer key,
      rsize keysize);
  rboolean (*init)   (rpointer state);
  rboolean (*update) (rpointer state, rconstpointer data, rsize size);
  rboolean (*final)  (rpointer state, ruint8 * out, rsize size);
  rboolean (*tls_cbc) (rconstpointer state, const ruint8 * header,
      const ruint8 * data, rsize size, rsize total, ruint8 * out, rsize outsize);
  void     (*clear)  (rpointer state);
} RHmacOps;

#ifdef R_CRYPTO_BACKEND_OPENSSL
R_API_HIDDEN const RHmacOps * r_hmac_openssl_ops (void);
#else
R_API_HIDDEN const RHmacOps * r_hmac_builtin_ops (void);
#endif

#define R_KDF_MAX_HASH    64    /* SHA-512, the largest digest here */

/* PBKDF2 (RFC 8018) and HKDF (RFC 5869) over HMAC. The front-end has checked
 * the arguments: the buffers are set, the digest has a non-zero size, and an
 * HKDF output is at most 255 digests long. hkdf_extract writes the digest
 * size. */
typedef struct {
  rboolean (*pbkdf2) (RMsgDigestType prf, const ruint8 * password,
      rsize passlen, const ruint8 * salt, rsize saltlen, ruint iterations,
      ruint8 * out, rsize outlen);
  rboolean (*hkdf_extract) (RMsgDigestType hash, const ruint8 * salt,
      rsize saltlen, const ruint8 * ikm, rsize ikmlen, ruint8 * prk);
  rboolean (*hkdf_expand) (RMsgDigestType hash, const ruint8 * prk,
      rsize prklen, const ruint8 * info, rsize infolen, ruint8 * out,
      rsize outlen);
} RKdfOps;

#ifdef R_CRYPTO_BACKEND_OPENSSL
R_API_HIDDEN const RKdfOps * r_kdf_openssl_ops (void);
#else
R_API_HIDDEN const RKdfOps * r_kdf_builtin_ops (void);
#endif

/* Ciphers. The front-end allocates statesize bytes zeroed after its header
 * and calls setup once with the key. The operations take the state const:
 * a cipher can be shared between threads, so a backend keeps per-call state
 * on the stack or in a per-call copy. Arguments are validated by the
 * front-end. encrypt/decrypt serve the non-AEAD modes, aead_* the AEAD ones,
 * and encrypt_block/decrypt_block a single raw block (AES-ECB only).
 * key_wrap/key_unwrap are AES Key Wrap (RFC 3394), or with pad set AES Key
 * Wrap with Padding (RFC 5649), on an AES-ECB cipher's key; the front-end
 * has checked the lengths and wipes out on failure. key_unwrap fails on a
 * failed integrity or padding check, and sets outsize. clear
 * releases what setup acquired, before the front-end wipes; it also runs
 * after a failed setup, on a state that may be partly set up. */
typedef struct RCryptoCipherOps RCryptoCipherOps;
struct RCryptoCipherOps {
  rsize statesize;
  rboolean (*setup) (rpointer state, const RCryptoCipherInfo * info,
      const ruint8 * key);
  RCryptoCipherResult (*encrypt) (rconstpointer state, ruint8 * dst, rsize size,
      rconstpointer data, ruint8 * iv, rsize ivsize);
  RCryptoCipherResult (*decrypt) (rconstpointer state, ruint8 * dst, rsize size,
      rconstpointer data, ruint8 * iv, rsize ivsize);
  RCryptoCipherResult (*aead_encrypt) (rconstpointer state, ruint8 * dst, rsize size,
      rconstpointer data, rconstpointer aad, rsize aadsize,
      ruint8 * iv, rsize ivsize, ruint8 * tag, rsize tagsize);
  RCryptoCipherResult (*aead_decrypt) (rconstpointer state, ruint8 * dst, rsize size,
      rconstpointer data, rconstpointer aad, rsize aadsize,
      ruint8 * iv, rsize ivsize, ruint8 * tag, rsize tagsize);
  rboolean (*encrypt_block) (rconstpointer state, ruint8 * dst, const ruint8 * src);
  rboolean (*decrypt_block) (rconstpointer state, ruint8 * dst, const ruint8 * src);
  rboolean (*key_wrap) (rconstpointer state, rboolean pad, ruint8 * out,
      const ruint8 * in, rsize insize);
  rboolean (*key_unwrap) (rconstpointer state, rboolean pad, ruint8 * out,
      rsize * outsize, const ruint8 * in, rsize insize);
  void (*clear) (rpointer state);
};

/* A cipher instance: the public base, then the ops, then the backend state
 * at an 8-byte boundary. */
typedef struct {
  RCryptoCipher cipher;
  const RCryptoCipherOps * ops;
} RCryptoCipherImpl;

#define R_CRYPTO_CIPHER_IMPL_SIZE (((sizeof (RCryptoCipherImpl)) + 7) & ~((rsize) 7))
#define R_CRYPTO_CIPHER_OPS(c)    (((const RCryptoCipherImpl *) (c))->ops)
#define R_CRYPTO_CIPHER_STATE(c)  ((rconstpointer) ((const ruint8 *) (c) + R_CRYPTO_CIPHER_IMPL_SIZE))

#ifdef R_CRYPTO_BACKEND_OPENSSL
R_API_HIDDEN const RCryptoCipherOps * r_crypto_cipher_openssl_ops (const RCryptoCipherInfo * info);
#else
R_API_HIDDEN const RCryptoCipherOps * r_crypto_cipher_builtin_ops (const RCryptoCipherInfo * info);
R_API_HIDDEN const RCryptoCipherOps * r_aes_builtin_ops (const RCryptoCipherInfo * info);
R_API_HIDDEN const RCryptoCipherOps * r_chacha20_builtin_ops (const RCryptoCipherInfo * info);
R_API_HIDDEN const RCryptoCipherOps * r_chacha20_poly1305_builtin_ops (const RCryptoCipherInfo * info);
#endif

/* Raw ChaCha20 keystream XOR (RFC 8439 section 2.4) from a block counter
 * that wraps at 2^32, and the one-shot Poly1305 MAC (section 2.5). The
 * builtin also has the incremental Poly1305 its ChaCha20-Poly1305 uses. */
#ifdef R_CRYPTO_BACKEND_OPENSSL
R_API_HIDDEN rboolean r_chacha20_openssl_xor (ruint8 * dst, const ruint8 * src,
    rsize size, const ruint8 * key, ruint32 counter, const ruint8 * nonce);
R_API_HIDDEN rboolean r_poly1305_openssl_mac (ruint8 * tag, const ruint8 * msg,
    rsize size, const ruint8 * key);
#else
R_API_HIDDEN void r_chacha20_builtin_block (ruint8 * out, const ruint8 * key,
    ruint32 counter, const ruint8 * nonce);
R_API_HIDDEN void r_chacha20_builtin_xor (ruint8 * dst, const ruint8 * src,
    rsize size, const ruint8 * key, ruint32 counter, const ruint8 * nonce);
R_API_HIDDEN void r_poly1305_builtin_mac (ruint8 * tag, const ruint8 * msg,
    rsize size, const ruint8 * key);

/* Radix-2^26 accumulator. */
typedef struct {
  ruint32 r[5];
  ruint32 h[5];
  ruint32 pad[4];
  rsize leftover;
  ruint8 buffer[16];
  ruint8 final;
} RPoly1305Ctx;

R_API_HIDDEN void r_poly1305_init (RPoly1305Ctx * ctx, const ruint8 key[32]);
R_API_HIDDEN void r_poly1305_update (RPoly1305Ctx * ctx, const ruint8 * m, rsize bytes);
R_API_HIDDEN void r_poly1305_finish (RPoly1305Ctx * ctx, ruint8 mac[16]);
#endif

/* Keys. The front-end key keeps the key material, which its getters and
 * export need. A backend may add statesize bytes of state, allocated zeroed
 * by r_crypto_key_backend_init; r_crypto_key_destroy calls clear and wipes
 * it. Each algorithm family's ops struct starts with this.
 *
 * The front-end does all validation. A key fails to construct only when
 * that validation rejects it, when the backend must compute part of the
 * key (a public value from a private one) and can't, or when there is no
 * memory for all of it, as it would never work then. Any other setup
 * refusal, e.g. a size a FIPS provider won't take, leaves the key without a
 * backend, and its operations return R_CRYPTO_NOT_AVAILABLE; so does an
 * operation the backend refuses at call time. There is no fallback to the
 * builtin backend. ECDSA keys are the one exception to failing on rlib's
 * own validation: a key whose point rlib can't parse still loads, without a
 * backend, as certificates may carry keys on curves rlib lacks.
 *
 * available tells whether the key exchange can be done at all; it is NULL for
 * a backend that always can.
 *
 * Operations report a peer value or shared secret the algorithm defines as
 * invalid as R_CRYPTO_INVAL, a signature that does not verify as
 * R_CRYPTO_VERIFY_FAILED, and an allocation or other internal failure as
 * R_CRYPTO_ERROR. */
struct RCryptoKeyBackend {
  rsize statesize;
  void (*clear) (rpointer state);
};

R_API_HIDDEN rboolean r_crypto_key_backend_init (RCryptoKey * key,
    const RCryptoKeyBackend * backend);
/* Drops @key and returns NULL if there have been more failed allocations than the @failures
 * that r_mem_failures told before it was made. */
R_API_HIDDEN RCryptoKey * r_crypto_key_unless_oom (RCryptoKey * key, ruint failures);

/* X25519 / X448. Only private keys have a backend; setup gets the private
 * scalar, which stays valid for the lifetime of the state. Scalars and
 * u-coordinates are little-endian, 32 or 56 bytes. derive returns
 * R_CRYPTO_INVAL for the all-zero shared secret. generate makes a fresh
 * private scalar and may ignore prng. */
typedef struct {
  RCryptoKeyBackend base;
  rboolean (*available) (REcurveID curve);
  rboolean (*generate) (REcurveID curve, RPrng * prng, ruint8 * scalar);
  rboolean (*public_from_private) (REcurveID curve, const ruint8 * scalar,
      ruint8 * pub_u);
  rboolean (*setup) (rpointer state, REcurveID curve, const ruint8 * scalar);
  RCryptoResult (*derive) (rconstpointer state, const ruint8 * peer_u, ruint8 * out);
} RXdhOps;

#ifdef R_CRYPTO_BACKEND_OPENSSL
R_API_HIDDEN const RXdhOps * r_xdh_openssl_ops (void);
#else
R_API_HIDDEN const RXdhOps * r_xdh_builtin_ops (void);
#endif

/* Ed25519 / Ed448 (RFC 8032): 32 or 57 byte seeds and public keys, 64 or
 * 114 byte signatures. generate makes a fresh seed and may ignore prng.
 * setup_private derives the public key encoding into pub. The front-end
 * has checked that the public key decodes to a curve point and that S is
 * canonical. verify reports an R that doesn't decode as R_CRYPTO_INVAL or
 * R_CRYPTO_VERIFY_FAILED, and never accepts it. */
typedef struct {
  RCryptoKeyBackend base;
  rboolean (*generate) (RPrng * prng, ruint8 * seed);
  rboolean (*setup_public) (rpointer state, const ruint8 * pub);
  rboolean (*setup_private) (rpointer state, const ruint8 * seed, ruint8 * pub);
  RCryptoResult (*sign) (rconstpointer state, const ruint8 * msg, rsize size,
      ruint8 * sig);
  RCryptoResult (*verify) (rconstpointer state, const ruint8 * msg, rsize size,
      const ruint8 * sig);
  rboolean (*available) (void);     /* NULL for a backend that always can */
} REdDsaOps;

#ifdef R_CRYPTO_BACKEND_OPENSSL
R_API_HIDDEN const REdDsaOps * r_ed25519_openssl_ops (void);
R_API_HIDDEN const REdDsaOps * r_ed448_openssl_ops (void);
#else
R_API_HIDDEN const REdDsaOps * r_ed25519_builtin_ops (void);
R_API_HIDDEN const REdDsaOps * r_ed448_builtin_ops (void);
#endif

/* ECDSA / ECDH on the short Weierstrass curves. ECDH public keys have no
 * backend. The front-end has parsed and validated Q, and range-checked d;
 * curve, q and d stay valid for the lifetime of the state, and d is NULL
 * for an ECDSA public key. Signatures are DER Ecdsa-Sig-Value; verify also
 * gets the decoded, range-checked r and s. derive writes coord_bytes of the
 * shared x-coordinate. public_from_private computes Q = dG into an
 * initialised q, which also checks a Q supplied with an ECDH d. generate
 * makes a fresh d in [1, n-1] and its Q into an initialised d and q, and
 * may ignore prng. */
typedef struct {
  RCryptoKeyBackend base;
  rboolean (*available) (REcurveID id);
  rboolean (*generate) (REcurveID id, const REcurve * curve, RPrng * prng,
      rmpint * d, REcurveAffinePoint * q);
  rboolean (*public_from_private) (REcurveID id, const REcurve * curve,
      const rmpint * d, REcurveAffinePoint * q);
  rboolean (*setup) (rpointer state, RCryptoAlgorithm algo, REcurveID id,
      const REcurve * curve, const REcurveAffinePoint * q, const rmpint * d);
  RCryptoResult (*sign) (rconstpointer state, RPrng * prng,
      const ruint8 * hash, rsize hashsize, ruint8 * sig, rsize * sigsize);
  RCryptoResult (*verify) (rconstpointer state, const ruint8 * hash,
      rsize hashsize, rconstpointer sig, rsize sigsize,
      const rmpint * r, const rmpint * s);
  RCryptoResult (*derive) (rconstpointer state, const REcurveAffinePoint * peer,
      ruint8 * out);
} REccOps;

#ifdef R_CRYPTO_BACKEND_OPENSSL
R_API_HIDDEN const REccOps * r_ecc_openssl_ops (void);
#else
R_API_HIDDEN const REccOps * r_ecc_builtin_ops (void);
#endif

/* RSA (RFC 8017). d is NULL for a public key; a private key's absent CRT
 * values are zero. The pointers stay valid for the lifetime of the state.
 * size is k, the length of n in bytes; an input representative is in
 * [1, n-1].
 * public_op and private_op are RSAEP / RSADP on size bytes. The PKCS#1
 * v1.5 ops pad a message m or DigestInfo-or-hash t that the front-end has
 * checked fits, and m or t may alias the output. decrypt reports bad
 * padding as INVALID_PADDING and a short out as BUFFER_TOO_SMALL, leaving
 * no plaintext in out; recover writes t to the start of its size-byte
 * buffer and reports a bad encoding as VERIFY_FAILED. Any op may also
 * fail with the primitive's error. For PSS the front-end has checked that
 * the digest and salt fit in the encoded message.
 * For OAEP the front-end has checked that m, or any message at all, fits
 * with the digest, and m or the label may alias the output. decrypt
 * reports every bad encoding as INVALID_PADDING, with nothing to tell
 * them apart, and otherwise behaves as for PKCS#1 v1.5.
 * Every op may ignore prng, which otherwise draws blinding and padding.
 * generate makes a key of exactly bits with public exponent e into the
 * initialised k; it may ignore prng, and FALSE means no key.
 * find_primes computes the initialised p to qp of k, with p > q, from a private
 * key's n, e and d; n and d of k may be NULL. It gives NOT_AVAILABLE if n isn't the
 * product of two primes, or d doesn't belong to e. */
typedef struct {
  const rmpint * n;
  const rmpint * e;
  const rmpint * d;
  const rmpint * p;
  const rmpint * q;
  const rmpint * dp;
  const rmpint * dq;
  const rmpint * qp;
} RRsaKeyParams;

typedef struct {
  rmpint * n;
  rmpint * d;
  rmpint * p;
  rmpint * q;
  rmpint * dp;
  rmpint * dq;
  rmpint * qp;
} RRsaKeyGen;

/* mdtype and mgf1 are valid digest types; label may be NULL when empty. */
typedef struct {
  RMsgDigestType mdtype;
  RMsgDigestType mgf1;
  const ruint8 * label;
  rsize labelsize;
} RRsaOaepParams;

typedef struct {
  RCryptoKeyBackend base;
  rboolean (*generate) (rsize bits, const rmpint * e, RPrng * prng,
      const RRsaKeyGen * k);
  RCryptoResult (*find_primes) (const rmpint * n, const rmpint * e, const rmpint * d,
      const RRsaKeyGen * k);
  rboolean (*setup) (rpointer state, const RRsaKeyParams * params);
  RCryptoResult (*public_op) (rconstpointer state, const ruint8 * in,
      ruint8 * out, rsize size);
  RCryptoResult (*private_op) (rconstpointer state, RPrng * prng,
      const ruint8 * in, ruint8 * out, rsize size);
  RCryptoResult (*pkcs1_encrypt) (rconstpointer state, RPrng * prng,
      const ruint8 * m, rsize msize, ruint8 * out, rsize size);
  RCryptoResult (*pkcs1_decrypt) (rconstpointer state, const ruint8 * in,
      rsize size, ruint8 * out, rsize * outsize);
  RCryptoResult (*pkcs1_sign) (rconstpointer state, RPrng * prng,
      const ruint8 * t, rsize tsize, ruint8 * sig, rsize size);
  RCryptoResult (*pkcs1_recover) (rconstpointer state, const ruint8 * sig,
      rsize size, ruint8 * t, rsize * tsize);
  RCryptoResult (*pss_sign) (rconstpointer state, RPrng * prng,
      const RRsaPssParams * pss, const ruint8 * hash, rsize hlen,
      ruint8 * sig, rsize size);
  RCryptoResult (*pss_verify) (rconstpointer state, const RRsaPssParams * pss,
      const ruint8 * hash, rsize hlen, const ruint8 * sig, rsize size);
  RCryptoResult (*oaep_encrypt) (rconstpointer state, RPrng * prng,
      const RRsaOaepParams * oaep, const ruint8 * m, rsize msize,
      ruint8 * out, rsize size);
  RCryptoResult (*oaep_decrypt) (rconstpointer state,
      const RRsaOaepParams * oaep, const ruint8 * in, rsize size,
      ruint8 * out, rsize * outsize);
} RRsaOps;

/* How many random bases find_primes tries. Each finds the primes with a chance of a half or
 * more, but there are primes that none of the small numbers finds. */
#define R_RSA_FIND_PRIMES_TRIES       64

#ifdef R_CRYPTO_BACKEND_OPENSSL
R_API_HIDDEN const RRsaOps * r_rsa_openssl_ops (void);
#else
R_API_HIDDEN const RRsaOps * r_rsa_builtin_ops (void);
#endif

/* Finite-field Diffie-Hellman. setup gets the private key's group, public
 * and private values, which stay valid for the lifetime of the state. The
 * front-end has checked that peer_y is in (1, p-1); derive writes the
 * shared secret left-padded to size, the byte length of p.
 * public_from_private computes y = g^x mod p. generate makes a fresh x in
 * [2, p-2] and its y into an initialised x and y. A non-zero ebits, below the width of p,
 * asks for a short x of about ebits bits, or longer; it is only set for
 * the named groups. generate may ignore prng. */
typedef struct {
  const rmpint * p;
  const rmpint * g;
  const rmpint * y;
  const rmpint * x;
} RDhKeyParams;

typedef struct {
  RCryptoKeyBackend base;
  rboolean (*available) (void);
  rboolean (*generate) (const rmpint * p, const rmpint * g, ruint ebits,
      RPrng * prng, rmpint * x, rmpint * y);
  rboolean (*public_from_private) (const rmpint * p, const rmpint * g,
      const rmpint * x, rmpint * y);
  rboolean (*setup) (rpointer state, const RDhKeyParams * params);
  RCryptoResult (*derive) (rconstpointer state, const rmpint * peer_y,
      ruint8 * out, rsize size);
} RDhOps;

#ifdef R_CRYPTO_BACKEND_OPENSSL
R_API_HIDDEN const RDhOps * r_dh_openssl_ops (void);
#else
R_API_HIDDEN const RDhOps * r_dh_builtin_ops (void);
#endif

/* DSA (FIPS 186-4). The front-end has checked that p, q and g are set; x
 * is NULL for a public key. The pointers stay valid for the lifetime of
 * the state. Signatures are DER Dss-Sig-Value; verify also gets the
 * decoded r and s, both in [1, q-1]. generate makes fresh domain
 * parameters for an approved (L, N) pair, an x in [1, q-1] and its y into
 * the initialised k; it may ignore prng. public_from_private computes
 * y = g^x mod p for x in [1, q-1], in constant time. */
typedef struct {
  rmpint * p;
  rmpint * q;
  rmpint * g;
  rmpint * y;
  rmpint * x;
} RDsaKeyGen;

typedef struct {
  const rmpint * p;
  const rmpint * q;
  const rmpint * g;
  const rmpint * y;
  const rmpint * x;
} RDsaKeyParams;

typedef struct {
  RCryptoKeyBackend base;
  rboolean (*generate) (rsize L, rsize N, RPrng * prng, const RDsaKeyGen * k);
  rboolean (*public_from_private) (const rmpint * p, const rmpint * q,
      const rmpint * g, const rmpint * x, rmpint * y);
  rboolean (*setup) (rpointer state, const RDsaKeyParams * params);
  RCryptoResult (*sign) (rconstpointer state, RPrng * prng,
      const ruint8 * hash, rsize hashsize, ruint8 * sig, rsize * sigsize);
  RCryptoResult (*verify) (rconstpointer state, const ruint8 * hash,
      rsize hashsize, rconstpointer sig, rsize sigsize,
      const rmpint * r, const rmpint * s);
} RDsaOps;

#ifdef R_CRYPTO_BACKEND_OPENSSL
R_API_HIDDEN const RDsaOps * r_dsa_openssl_ops (void);
#else
R_API_HIDDEN const RDsaOps * r_dsa_builtin_ops (void);
#endif

R_END_DECLS

#endif /* __R_CRYPTO_BACKEND_PRIVATE_H__ */
