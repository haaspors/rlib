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
#ifndef __R_NET_PROTO_TLS_H__
#define __R_NET_PROTO_TLS_H__

#if !defined(__RLIB_H_INCLUDE_GUARD__) && !defined(RLIB_COMPILATION)
#error "#include <rlib.h> only please."
#endif

/**
 * @file rlib/net/proto/rtls.h
 * @brief TLS / DTLS wire-protocol constants, record / handshake parsing
 * and message building.
 */

#include <rlib/rtypes.h>

#include <rlib/rbuffer.h>
#include <rlib/rrand.h>

#include <rlib/crypto/rcert.h>
#include <rlib/crypto/rcipher.h>
#include <rlib/crypto/rhmac.h>
#include <rlib/crypto/rsrtpciphersuite.h>
#include <rlib/crypto/rtlsciphersuite.h>

/**
 * @defgroup r_tls_proto TLS / DTLS protocol
 * @ingroup r_net
 *
 * @brief TLS and DTLS wire-protocol constants (versions, content / handshake
 * types, alerts, extensions, signature schemes and related IANA-registered
 * tables), together with the record / handshake structures and the parsing
 * and building helpers operating directly on the wire bytes.
 *
 * Parsing centres on @ref RTLSParser, which walks records out of an
 * @c RBuffer, optionally decrypts them, and feeds the handshake-message
 * parsers (@ref RTLSHelloMsg, @ref RTLSCertificate, @ref RTLSCertReq, ...).
 * Building helpers write records and handshake headers straight into a caller
 * buffer, with parallel @c r_tls_ / @c r_dtls_ entry points for the stream and
 * datagram framings. The higher-level server session that drives these
 * primitives lives in @ref r_tls_server.
 *
 * @{
 */

R_BEGIN_DECLS

/** @name Record and handshake header layout
 *  Fixed header sizes for TLS records / handshakes and their extra DTLS bytes.
 *  @{ */
#define R_TLS_RECORD_HDR_SIZE             5  /**< @brief TLS record header size in bytes. */
#define R_TLS_RECORD_EXTRA_DTLS_SIZE      8  /**< @brief Extra DTLS record-header bytes (epoch + sequence number). */
#define R_TLS_HS_HDR_SIZE                 4  /**< @brief TLS handshake header size in bytes. */
#define R_TLS_HS_EXTRA_DTLS_SIZE          8  /**< @brief Extra DTLS handshake-header bytes (message seq + fragment offset/length). */
#define R_DTLS_RECORD_HDR_SIZE            (R_TLS_RECORD_HDR_SIZE + R_TLS_RECORD_EXTRA_DTLS_SIZE) /**< @brief DTLS record header size in bytes. */
#define R_DTLS_HS_HDR_SIZE                (R_TLS_HS_HDR_SIZE + R_TLS_HS_EXTRA_DTLS_SIZE) /**< @brief DTLS handshake header size in bytes. */
#define R_TLS_SESSION_TICKET_LIFETIME     7200 /**< @brief Default session-ticket lifetime hint, in seconds. */
#define R_TLS_MAX_PLAINTEXT               16384 /**< @brief Maximum protected-record plaintext (2^14), the default record_size_limit (RFC 8449). */
#define R_TLS_MAX_CIPHERTEXT              (R_TLS_MAX_PLAINTEXT + 2048) /**< @brief Maximum length of a record's fragment, protection included, before TLS 1.3 (RFC 5246, section 6.2.3). */
#define R_TLS13_MAX_CIPHERTEXT            (R_TLS_MAX_PLAINTEXT + 256) /**< @brief As @ref R_TLS_MAX_CIPHERTEXT, but for TLS 1.3 (RFC 8446, section 5.2). */
/** @} */

/** @name RSA key size of a peer
 *  See @ref r_tls_client_set_min_rsa_bits and @ref r_tls_server_set_min_rsa_bits.
 *  @{ */
#define R_TLS_MIN_RSA_BITS_DEFAULT        2048 /**< @brief Shortest RSA key accepted from a peer unless set otherwise (RFC 9325, section 4.5). */
#define R_TLS_MIN_RSA_BITS_LOWEST         1024 /**< @brief The lowest that it can be set to. Shorter keys have been factored in public. */
/** @} */

/** @brief TLS / DTLS protocol version (the 16-bit version field; DTLS uses 0xfe**). */
typedef enum {
  R_TLS_VERSION_UNKNOWN                                 = 0x0000,
  R_TLS_VERSION_SSL_1_0                                 = 0x0100,
  R_TLS_VERSION_SSL_2_0                                 = 0x0200,
  R_TLS_VERSION_SSL_3_0                                 = 0x0300,
  R_TLS_VERSION_TLS_1_0                                 = 0x0301,
  R_TLS_VERSION_TLS_1_1                                 = 0x0302,
  R_TLS_VERSION_TLS_1_2                                 = 0x0303,
  R_TLS_VERSION_TLS_1_3                                 = 0x0304,
  R_TLS_VERSION_DTLS_1_0                                = 0xfeff,
  R_TLS_VERSION_DTLS_1_2                                = 0xfefd,
  R_TLS_VERSION_DTLS_1_3                                = 0xfefc,
} RTLSVersion;

/** @brief Client certificate type for CertificateRequest (IANA TLS ClientCertificateType). */
/* http://www.iana.org/assignments/tls-parameters/#tls-parameters-2 */
typedef enum {
  R_TLS_CLIENT_CERT_TYPE_RSA_SIGN                       = 0x01, /* [RFC5246] */
  R_TLS_CLIENT_CERT_TYPE_DSS_SIGN                       = 0x02, /* [RFC5246] */
  R_TLS_CLIENT_CERT_TYPE_RSA_FIXED_DH                   = 0x03, /* [RFC5246] */
  R_TLS_CLIENT_CERT_TYPE_DSS_FIXED_DH                   = 0x04, /* [RFC5246] */
  R_TLS_CLIENT_CERT_TYPE_RSA_EPHEMERAL_DH               = 0x05, /* [RFC5246] */
  R_TLS_CLIENT_CERT_TYPE_DSS_EPHEMERAL_DH               = 0x06, /* [RFC5246] */
  R_TLS_CLIENT_CERT_TYPE_FORTEZZA_DMS                   = 0x14, /* [RFC5246] */

  R_TLS_CLIENT_CERT_TYPE_ECDSA_SIGN                     = 0x40, /* [RFC4492] */
  R_TLS_CLIENT_CERT_TYPE_RSA_FIXED_ECDH                 = 0x41, /* [RFC4492] */
  R_TLS_CLIENT_CERT_TYPE_ECDSA_FIXED_ECDH               = 0x42, /* [RFC4492] */
} RTLSClientCertificateType;

/** @brief TLS record content type (IANA TLS ContentType). */
/* http://www.iana.org/assignments/tls-parameters/#tls-parameters-5 */
typedef enum {
  R_TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC                 = 0x14, /* [RFC5246] */
  R_TLS_CONTENT_TYPE_ALERT                              = 0x15, /* [RFC5246] */
  R_TLS_CONTENT_TYPE_HANDSHAKE                          = 0x16, /* [RFC5246] */
  R_TLS_CONTENT_TYPE_APPLICATION_DATA                   = 0x17, /* [RFC5246] */
  R_TLS_CONTENT_TYPE_HEARTBEAT                          = 0x18, /* [RFC6520] */
  R_TLS_CONTENT_TYPE_ACK                                = 0x1a, /* [RFC9147] DTLS 1.3 */

  R_TLS_CONTENT_TYPE_FIRST                              = R_TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC, /**< Lowest valid content type. */
  R_TLS_CONTENT_TYPE_LAST                               = R_TLS_CONTENT_TYPE_HEARTBEAT /**< Highest valid content type. */
} RTLSContentType;

/** @brief Severity level of a TLS alert. */
typedef enum {
  R_TLS_ALERT_LEVEL_WARNING                             = 0x01,
  R_TLS_ALERT_LEVEL_FATAL                               = 0x02,
} RTLSAlertLevel;

/** @brief TLS alert description (IANA TLS Alert registry). */
/* http://www.iana.org/assignments/tls-parameters/#tls-parameters-6 */
typedef enum {
  R_TLS_ALERT_TYPE_CLOSE_NOTIFY                         = 0x00, /* [RFC5246] */
  R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE                   = 0x0a, /* [RFC5246] */
  R_TLS_ALERT_TYPE_BAD_RECORD_MAC                       = 0x14, /* [RFC5246] */
  R_TLS_ALERT_TYPE_DECRYPTION_FAILED                    = 0x15, /* [RFC5246] */
  R_TLS_ALERT_TYPE_RECORD_OVERFLOW                      = 0x16, /* [RFC5246] */
  R_TLS_ALERT_TYPE_DECOMPRESSION_FAILURE                = 0x1e, /* [RFC5246] */
  R_TLS_ALERT_TYPE_HANDSHAKE_FAILURE                    = 0x28, /* [RFC5246] */
  R_TLS_ALERT_TYPE_NO_CERTIFICATE                       = 0x29, /* [RFC5246] never sent, only SSL 3.0 had it */
  R_TLS_ALERT_TYPE_BAD_CERTIFICATE                      = 0x2a, /* [RFC5246] */
  R_TLS_ALERT_TYPE_UNSUPPORTED_CERTIFICATE              = 0x2b, /* [RFC5246] */
  R_TLS_ALERT_TYPE_CERTIFICATE_REVOKED                  = 0x2c, /* [RFC5246] */
  R_TLS_ALERT_TYPE_CERTIFICATE_EXPIRED                  = 0x2d, /* [RFC5246] */
  R_TLS_ALERT_TYPE_CERTIFICATE_UNKNOWN                  = 0x2e, /* [RFC5246] */
  R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER                    = 0x2f, /* [RFC5246] */
  R_TLS_ALERT_TYPE_UNKNOWN_CA                           = 0x30, /* [RFC5246] */
  R_TLS_ALERT_TYPE_ACCESS_DENIED                        = 0x31, /* [RFC5246] */
  R_TLS_ALERT_TYPE_DECODE_ERROR                         = 0x32, /* [RFC5246] */
  R_TLS_ALERT_TYPE_DECRYPT_ERROR                        = 0x33, /* [RFC5246] */
  R_TLS_ALERT_TYPE_EXPORT_RESTRICTION                   = 0x3c, /* [RFC5246] */
  R_TLS_ALERT_TYPE_PROTOCOL_VERSION                     = 0x46, /* [RFC5246] */
  R_TLS_ALERT_TYPE_INSUFFICIENT_SECURITY                = 0x47, /* [RFC5246] */
  R_TLS_ALERT_TYPE_INTERNAL_ERROR                       = 0x50, /* [RFC5246] */
  R_TLS_ALERT_TYPE_INAPPROPRIATE_FALLBACK               = 0x56, /* [RFC7507] */
  R_TLS_ALERT_TYPE_USER_CANCELED                        = 0x5a, /* [RFC5246] */
  R_TLS_ALERT_TYPE_NO_RENEGOTIATION                     = 0x64, /* [RFC5246] */
  R_TLS_ALERT_TYPE_MISSING_EXTENSION                    = 0x6d, /* [RFC8446] */
  R_TLS_ALERT_TYPE_UNSUPPORTED_EXTENSION                = 0x6e, /* [RFC5246] */
  R_TLS_ALERT_TYPE_CERTIFICATE_UNOBTAINABLE             = 0x6f, /* [RFC6066] */
  R_TLS_ALERT_TYPE_UNRECOGNIZED_NAME                    = 0x70, /* [RFC6066] */
  R_TLS_ALERT_TYPE_BAD_CERTIFICATE_STATUS_RESPONSE      = 0x71, /* [RFC6066] */
  R_TLS_ALERT_TYPE_BAD_CERTIFICATE_HASH_VALUE           = 0x72, /* [RFC6066] */
  R_TLS_ALERT_TYPE_UNKNOWN_PSK_IDENTITY                 = 0x73, /* [RFC4279] */
  R_TLS_ALERT_TYPE_CERTIFICATE_REQUIRED                 = 0x74, /* [RFC8446] */
  R_TLS_ALERT_TYPE_NO_APPLICATION_PROTOCOL              = 0x78, /* [RFC7301] */
} RTLSAlertType;

/** @brief Handshake message type (IANA TLS HandshakeType). */
/* http://www.iana.org/assignments/tls-parameters/#tls-parameters-7 */
typedef enum {
  R_TLS_HANDSHAKE_TYPE_HELLO_REQUEST                    = 0x00, /* [RFC5246] */
  R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO                     = 0x01, /* [RFC5246] */
  R_TLS_HANDSHAKE_TYPE_SERVER_HELLO                     = 0x02, /* [RFC5246] */
  R_TLS_HANDSHAKE_TYPE_HELLO_VERIFY_REQUEST             = 0x03, /* [RFC6347] */
  R_TLS_HANDSHAKE_TYPE_NEW_SESSION_TICKET               = 0x04, /* [RFC4507][RFC8446] */
  R_TLS_HANDSHAKE_TYPE_END_OF_EARLY_DATA                = 0x05, /* [RFC8446] */
  R_TLS_HANDSHAKE_TYPE_ENCRYPTED_EXTENSIONS             = 0x08, /* [RFC8446] */
  R_TLS_HANDSHAKE_TYPE_REQUEST_CONNECTION_ID            = 0x09, /* [RFC9147] */
  R_TLS_HANDSHAKE_TYPE_NEW_CONNECTION_ID                = 0x0a, /* [RFC9147] */
  R_TLS_HANDSHAKE_TYPE_CERTIFICATE                      = 0x0b, /* [RFC5246] */
  R_TLS_HANDSHAKE_TYPE_SERVER_KEY_EXCHANGE              = 0x0c, /* [RFC5246] */
  R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST              = 0x0d, /* [RFC5246] */
  R_TLS_HANDSHAKE_TYPE_SERVER_HELLO_DONE                = 0x0e, /* [RFC5246] */
  R_TLS_HANDSHAKE_TYPE_CERTIFICATE_VERIFY               = 0x0f, /* [RFC5246] */
  R_TLS_HANDSHAKE_TYPE_CLIENT_KEY_EXCHANGE              = 0x10, /* [RFC5246] */
  R_TLS_HANDSHAKE_TYPE_FINISHED                         = 0x14, /* [RFC5246] */
  R_TLS_HANDSHAKE_TYPE_CERTIFICATE_URL                  = 0x15, /* [RFC6066] */
  R_TLS_HANDSHAKE_TYPE_CERTIFICATE_STATUS               = 0x16, /* [RFC6066] */
  R_TLS_HANDSHAKE_TYPE_SUPPLEMENTAL_DATA                = 0x17, /* [RFC4680] */
  R_TLS_HANDSHAKE_TYPE_KEY_UPDATE                       = 0x18, /* [RFC8446] */
  R_TLS_HANDSHAKE_TYPE_MESSAGE_HASH                     = 0xfe, /* [RFC8446] */
} RTLSHandshakeType;

/** @brief KeyUpdate @c request_update value (RFC 8446, section 4.6.3). */
typedef enum {
  R_TLS_KEY_UPDATE_NOT_REQUESTED                        = 0x00, /**< The peer need not update its keys. */
  R_TLS_KEY_UPDATE_REQUESTED                            = 0x01, /**< The peer must respond with its own KeyUpdate. */
} RTLSKeyUpdateRequest;

/** @brief TLS extension type (IANA TLS ExtensionType). */
/* http://www.iana.org/assignments/tls-extensiontype-values/ */
typedef enum {
  R_TLS_EXT_TYPE_SERVER_NAME                            = 0x0000, /* [RFC6066] */
  R_TLS_EXT_TYPE_MAX_FRAGMENT_LENGTH                    = 0x0001, /* [RFC6066] */
  R_TLS_EXT_TYPE_CLIENT_CERTIFICATE_URL                 = 0x0002, /* [RFC6066] */
  R_TLS_EXT_TYPE_TRUSTED_CA_KEYS                        = 0x0003, /* [RFC6066] */
  R_TLS_EXT_TYPE_TRUNCATED_HMAC                         = 0x0004, /* [RFC6066] */
  R_TLS_EXT_TYPE_STATUS_REQUEST                         = 0x0005, /* [RFC6066] */
  R_TLS_EXT_TYPE_USER_MAPPING                           = 0x0006, /* [RFC4681] */
  R_TLS_EXT_TYPE_CLIENT_AUTHZ                           = 0x0007, /* [RFC5878] */
  R_TLS_EXT_TYPE_SERVER_AUTHZ                           = 0x0008, /* [RFC5878] */
  R_TLS_EXT_TYPE_CERT_TYPE                              = 0x0009, /* [RFC6091] */
  R_TLS_EXT_TYPE_SUPPORTED_GROUPS                       = 0x000a, /* (renamed from elliptic_curves) [RFC4492][RFC7919] */
  R_TLS_EXT_TYPE_ELLIPTIC_CURVES                        = 0x000a, /* alias [RFC4492][RFC7919] */
  R_TLS_EXT_TYPE_EC_POINT_FORMATS                       = 0x000b, /* [RFC4492] */
  R_TLS_EXT_TYPE_SRP                                    = 0x000c, /* [RFC5054] */
  R_TLS_EXT_TYPE_SIGNATURE_ALGORITHMS                   = 0x000d, /* [RFC5246] */
  R_TLS_EXT_TYPE_USE_SRTP                               = 0x000e, /* [RFC5764] */
  R_TLS_EXT_TYPE_HEARTBEAT                              = 0x000f, /* [RFC6520] */
  R_TLS_EXT_TYPE_APPLICATION_LAYER_PROTOCOL_NEGOTIATION = 0x0010, /* [RFC7301] */
  R_TLS_EXT_TYPE_STATUS_REQUEST_V2                      = 0x0011, /* [RFC6961] */
  R_TLS_EXT_TYPE_SIGNED_CERTIFICATE_TIMESTAMP           = 0x0012, /* [RFC6962] */
  R_TLS_EXT_TYPE_CLIENT_CERTIFICATE_TYPE                = 0x0013, /* [RFC7250] */
  R_TLS_EXT_TYPE_SERVER_CERTIFICATE_TYPE                = 0x0014, /* [RFC7250] */
  R_TLS_EXT_TYPE_PADDING                                = 0x0015, /* [RFC7685] */
  R_TLS_EXT_TYPE_ENCRYPT_THEN_MAC                       = 0x0016, /* [RFC7366] */
  R_TLS_EXT_TYPE_EXTENDED_MASTER_SECRET                 = 0x0017, /* [RFC7627] */
  R_TLS_EXT_TYPE_TOKEN_BINDING                          = 0x0018, /* (TEMPORARY - registered 2016-02-04, expires 2017-02-04) [draft-ietf-tokbind-negotiation] */
  R_TLS_EXT_TYPE_CACHED_INFO                            = 0x0019, /* [RFC7924] */
  R_TLS_EXT_TYPE_RECORD_SIZE_LIMIT                      = 0x001c, /* [RFC8449] */
  R_TLS_EXT_TYPE_SESSION_TICKET                         = 0x0023, /* [RFC4507] */
  R_TLS_EXT_TYPE_PRE_SHARED_KEY                         = 0x0029, /* [RFC8446] */
  R_TLS_EXT_TYPE_EARLY_DATA                             = 0x002a, /* [RFC8446] */
  R_TLS_EXT_TYPE_SUPPORTED_VERSIONS                     = 0x002b, /* [RFC8446] */
  R_TLS_EXT_TYPE_COOKIE                                 = 0x002c, /* [RFC8446] */
  R_TLS_EXT_TYPE_PSK_KEY_EXCHANGE_MODES                 = 0x002d, /* [RFC8446] */
  R_TLS_EXT_TYPE_CERTIFICATE_AUTHORITIES                = 0x002f, /* [RFC8446] */
  R_TLS_EXT_TYPE_OID_FILTERS                            = 0x0030, /* [RFC8446] */
  R_TLS_EXT_TYPE_POST_HANDSHAKE_AUTH                    = 0x0031, /* [RFC8446] */
  R_TLS_EXT_TYPE_SIGNATURE_ALGORITHMS_CERT              = 0x0032, /* [RFC8446] */
  R_TLS_EXT_TYPE_KEY_SHARE                              = 0x0033, /* [RFC8446] */
  R_TLS_EXT_TYPE_CONNECTION_ID                          = 0x0036, /* [RFC9146] */
  R_TLS_EXT_TYPE_RENEGOTIATION_INFO                     = 0xff01, /* [RFC5746] */
} RTLSExtensionType;

/** @brief PSK key-exchange mode for the psk_key_exchange_modes extension (RFC 8446 4.2.9). */
typedef enum {
  R_TLS_PSK_KE_MODE_PSK_KE                              = 0x00, /* PSK-only key establishment */
  R_TLS_PSK_KE_MODE_PSK_DHE_KE                          = 0x01, /* PSK with (EC)DHE */
} RTLSPskKeyExchangeMode;

/** @brief Named group / elliptic curve for key exchange (IANA TLS Supported Groups). */
/* http://www.iana.org/assignments/tls-parameters/#tls-parameters-8 */
typedef enum {
  R_TLS_SUPPORTED_GROUP_SECT163K1                       = 0x0001, /* [RFC4492] */
  R_TLS_SUPPORTED_GROUP_SECT163R1                       = 0x0002, /* [RFC4492] */
  R_TLS_SUPPORTED_GROUP_SECT163R2                       = 0x0003, /* [RFC4492] */
  R_TLS_SUPPORTED_GROUP_SECT193R1                       = 0x0004, /* [RFC4492] */
  R_TLS_SUPPORTED_GROUP_SECT193R2                       = 0x0005, /* [RFC4492] */
  R_TLS_SUPPORTED_GROUP_SECT233K1                       = 0x0006, /* [RFC4492] */
  R_TLS_SUPPORTED_GROUP_SECT233R1                       = 0x0007, /* [RFC4492] */
  R_TLS_SUPPORTED_GROUP_SECT239K1                       = 0x0008, /* [RFC4492] */
  R_TLS_SUPPORTED_GROUP_SECT283K1                       = 0x0009, /* [RFC4492] */
  R_TLS_SUPPORTED_GROUP_SECT283R1                       = 0x000a, /* [RFC4492] */
  R_TLS_SUPPORTED_GROUP_SECT409K1                       = 0x000b, /* [RFC4492] */
  R_TLS_SUPPORTED_GROUP_SECT409R1                       = 0x000c, /* [RFC4492] */
  R_TLS_SUPPORTED_GROUP_SECT571K1                       = 0x000d, /* [RFC4492] */
  R_TLS_SUPPORTED_GROUP_SECT571R1                       = 0x000e, /* [RFC4492] */
  R_TLS_SUPPORTED_GROUP_SECP160K1                       = 0x000f, /* [RFC4492] */
  R_TLS_SUPPORTED_GROUP_SECP160R1                       = 0x0010, /* [RFC4492] */
  R_TLS_SUPPORTED_GROUP_SECP160R2                       = 0x0011, /* [RFC4492] */
  R_TLS_SUPPORTED_GROUP_SECP192K1                       = 0x0012, /* [RFC4492] */
  R_TLS_SUPPORTED_GROUP_SECP192R1                       = 0x0013, /* [RFC4492] */
  R_TLS_SUPPORTED_GROUP_SECP224K1                       = 0x0014, /* [RFC4492] */
  R_TLS_SUPPORTED_GROUP_SECP224R1                       = 0x0015, /* [RFC4492] */
  R_TLS_SUPPORTED_GROUP_SECP256K1                       = 0x0016, /* [RFC4492] */
  R_TLS_SUPPORTED_GROUP_SECP256R1                       = 0x0017, /* [RFC4492] */
  R_TLS_SUPPORTED_GROUP_SECP384R1                       = 0x0018, /* [RFC4492] */
  R_TLS_SUPPORTED_GROUP_SECP521R1                       = 0x0019, /* [RFC4492] */
  R_TLS_SUPPORTED_GROUP_BRAINPOOLP256R1                 = 0x001a, /* [RFC7027] */
  R_TLS_SUPPORTED_GROUP_BRAINPOOLP384R1                 = 0x001b, /* [RFC7027] */
  R_TLS_SUPPORTED_GROUP_BRAINPOOLP512R1                 = 0x001c, /* [RFC7027] */
  R_TLS_SUPPORTED_GROUP_X25519                          = 0x001d, /* [TLS1.3] */
  R_TLS_SUPPORTED_GROUP_X448                            = 0x001e, /* [TLS1.3] */
  R_TLS_SUPPORTED_GROUP_FFDHE2048                       = 0x0100, /* [RFC7919] */
  R_TLS_SUPPORTED_GROUP_FFDHE3072                       = 0x0101, /* [RFC7919] */
  R_TLS_SUPPORTED_GROUP_FFDHE4096                       = 0x0102, /* [RFC7919] */
  R_TLS_SUPPORTED_GROUP_FFDHE6144                       = 0x0103, /* [RFC7919] */
  R_TLS_SUPPORTED_GROUP_FFDHE8192                       = 0x0104, /* [RFC7919] */
  R_TLS_SUPPORTED_GROUP_ARBITRARY_EXPLICIT_PRIME_CURVES = 0xff01, /* [RFC4492] */
  R_TLS_SUPPORTED_GROUP_ARBITRARY_EXPLICIT_CHAR2_CURVES = 0xff02, /* [RFC4492] */
} RTLSSupportedGroup;

/** @brief Elliptic-curve point format (IANA TLS EC Point Formats). */
/* http://www.iana.org/assignments/tls-parameters/#tls-parameters-9 */
typedef enum {
  R_TLS_EC_POINT_FORMAT_UNCOMPRESSED                    = 0x00, /* [RFC4492] */
  R_TLS_EC_POINT_FORMAT_ANSIX962_COMPRESSED_PRIME       = 0x01, /* [RFC4492] */
  R_TLS_EC_POINT_FORMAT_ANSIX962_COMPRESSED_CHAR2       = 0x02, /* [RFC4492] */
} RTLSEcPointFormat;

/** @brief Elliptic-curve description type (IANA TLS EC Curve Type). */
/* http://www.iana.org/assignments/tls-parameters/#tls-parameters-10 */
typedef enum {
  R_TLS_EC_TYPE_EXPLICIT_PRIME                          = 0x01, /* [RFC4492] */
  R_TLS_EC_TYPE_EXPLICIT_CHAR2                          = 0x02, /* [RFC4492] */
  R_TLS_EC_TYPE_NAMED_CURVE                             = 0x03, /* [RFC4492] */
} RTLSEcCurveType;

/** @brief Signature scheme / hash-and-signature algorithm pair (IANA TLS SignatureScheme). */
/* http://www.iana.org/assignments/tls-parameters/#tls-parameters-16 */
/* http://www.iana.org/assignments/tls-parameters/#tls-parameters-18 */
typedef enum {
  R_TLS_SIGN_SCHEME_RSA_PKCS1_MD5                       = 0x0101, /* [RFC5246] */
  R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA1                      = 0x0201, /* [RFC5246] */
  R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA224                    = 0x0301, /* [RFC5246] */
  R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA256                    = 0x0401, /* [RFC5246] */
  R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA384                    = 0x0501, /* [RFC5246] */
  R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA512                    = 0x0601, /* [RFC5246] */
  R_TLS_SIGN_SCHEME_DSA_MD5                             = 0x0102, /* [RFC5246] */
  R_TLS_SIGN_SCHEME_DSA_SHA1                            = 0x0202, /* [RFC5246] */
  R_TLS_SIGN_SCHEME_DSA_SHA224                          = 0x0302, /* [RFC5246] */
  R_TLS_SIGN_SCHEME_DSA_SHA256                          = 0x0402, /* [RFC5246] */
  R_TLS_SIGN_SCHEME_DSA_SHA384                          = 0x0502, /* [RFC5246] */
  R_TLS_SIGN_SCHEME_DSA_SHA512                          = 0x0602, /* [RFC5246] */
  R_TLS_SIGN_SCHEME_ECDSA_MD5                           = 0x0103, /* [RFC5246] */
  R_TLS_SIGN_SCHEME_ECDSA_SHA1                          = 0x0203, /* [RFC5246] */
  R_TLS_SIGN_SCHEME_ECDSA_SECP224R1_SHA224              = 0x0303, /* [RFC5246] */
  R_TLS_SIGN_SCHEME_ECDSA_SECP256R1_SHA256              = 0x0403, /* [RFC5246] */
  R_TLS_SIGN_SCHEME_ECDSA_SECP384R1_SHA384              = 0x0503, /* [RFC5246] */
  R_TLS_SIGN_SCHEME_ECDSA_SECP521R1_SHA512              = 0x0603, /* [RFC5246] */
  R_TLS_SIGN_SCHEME_RSA_PSS_SHA256                      = 0x0804, /* [TLS1.3] rsa_pss_rsae_sha256 */
  R_TLS_SIGN_SCHEME_RSA_PSS_SHA384                      = 0x0805, /* [TLS1.3] rsa_pss_rsae_sha384 */
  R_TLS_SIGN_SCHEME_RSA_PSS_SHA512                      = 0x0806, /* [TLS1.3] rsa_pss_rsae_sha512 */
  R_TLS_SIGN_SCHEME_ED25519                             = 0x0807, /* [TLS1.3] */
  R_TLS_SIGN_SCHEME_ED448                               = 0x0808, /* [TLS1.3] */
  R_TLS_SIGN_SCHEME_RSA_PSS_PSS_SHA256                  = 0x0809, /* [TLS1.3] key is id-RSASSA-PSS */
  R_TLS_SIGN_SCHEME_RSA_PSS_PSS_SHA384                  = 0x080a, /* [TLS1.3] key is id-RSASSA-PSS */
  R_TLS_SIGN_SCHEME_RSA_PSS_PSS_SHA512                  = 0x080b, /* [TLS1.3] key is id-RSASSA-PSS */
} RTLSSignatureScheme;

/** @brief Authorization-data format for the supplemental-data extension (IANA TLS Authorization Data Formats). */
/* http://www.iana.org/assignments/tls-parameters/#authorization-data */
typedef enum {
  R_TLS_AUTH_DATA_FORMAT_X509_ATTR_CERT                 = 0x00, /* [RFC5878] */
  R_TLS_AUTH_DATA_FORMAT_SAML_ASSERTION                 = 0x01, /* [RFC5878] */
  R_TLS_AUTH_DATA_FORMAT_X509_ATTR_CERT_URL             = 0x02, /* [RFC5878] */
  R_TLS_AUTH_DATA_FORMAT_SAML_ASSERTION_URL             = 0x03, /* [RFC5878] */
  R_TLS_AUTH_DATA_FORMAT_KEYNOTE_ASSERTION_LIST         = 0x40, /* [RFC6042] */
  R_TLS_AUTH_DATA_FORMAT_KEYNOTE_ASSERTION_LIST_URL     = 0x41, /* [RFC6042] */
  R_TLS_AUTH_DATA_FORMAT_DTCP_AUTHORIZATION             = 0x42, /* [RFC7562] */
} RTLSAuthorizationDataFormats;

/** @brief Heartbeat message type (IANA TLS Heartbeat Message Types). */
/* http://www.iana.org/assignments/tls-parameters/#heartbeat-message-types */
typedef enum {
  R_TLS_HEARTBEAT_MSG_TYPE_REQUEST                      = 0x01, /* [RFC6520] */
  R_TLS_HEARTBEAT_MSG_TYPE_RESPONSE                     = 0x02, /* [RFC6520] */
} RTLSHeartbeatMessageType;

/** @brief Heartbeat mode negotiated by the heartbeat extension (IANA TLS Heartbeat Modes). */
/* http://www.iana.org/assignments/tls-parameters/#heartbeat-modes */
typedef enum {
  R_TLS_HEARTBEAT_MODE_PEER_ALLOWED_TO_SEND             = 0x01, /* [RFC6520] */
  R_TLS_HEARTBEAT_MODE_PEER_NOT_ALLOWED_TO_SEND         = 0x02, /* [RFC6520] */
} RTLSHeartbeatMode;

/** @brief Result code returned by the TLS / DTLS parsing and building API (negative values are errors). */
typedef enum {
  R_TLS_ERROR_NOT_NEEDED                                =  0x02, /**< Operation was a no-op / not required. */
  R_TLS_ERROR_EOB                                       =  0x01, /**< End of buffer reached. */
  R_TLS_ERROR_OK                                        =  0x00, /**< Success. */
  R_TLS_ERROR_INVAL                                     = -0x01, /**< Invalid argument. */
  R_TLS_ERROR_OOM                                       = -0x02, /**< Out of memory. */
  R_TLS_ERROR_INVALID_RECORD                            = -0x03, /**< Record failed validation. */
  R_TLS_ERROR_CORRUPT_RECORD                            = -0x04, /**< Record is malformed / truncated. */
  R_TLS_ERROR_BUF_TOO_SMALL                             = -0x05, /**< Output buffer too small. */
  R_TLS_ERROR_VERSION                                   = -0x06, /**< Unexpected or unsupported protocol version. */
  R_TLS_ERROR_WRONG_TYPE                                = -0x07, /**< Wrong record / handshake type for the operation. */
  R_TLS_ERROR_NOT_DTLS                                  = -0x08, /**< DTLS-only operation on a non-DTLS parser. */
  R_TLS_ERROR_QUEUE_FULL                                = -0x09, /**< Reassembly / output queue is full. */
  R_TLS_ERROR_NO_CERTIFICATE                            = -0x0a, /**< Expected certificate is missing. */
  R_TLS_ERROR_CORRUPT_CERTIFICATE                       = -0x0b, /**< Certificate is malformed. */
  R_TLS_ERROR_WRONG_STATE                               = -0x0c, /**< Operation not valid in the current state. */
  R_TLS_ERROR_HANDSHAKE_FAILURE                         = -0x0d, /**< Generic handshake failure. */
  R_TLS_ERROR_INVALID_MAC                               = -0x0e, /**< Record MAC verification failed. */
  R_TLS_ERROR_HS_VERIFICATION_FAILED                    = -0x0f, /**< Handshake verify-data check failed. */
  R_TLS_ERROR_ENCRYPTION_FAILED                         = -0x10, /**< Record encryption failed. */
  R_TLS_ERROR_RECORD_OVERFLOW                           = -0x11, /**< Record fragment length exceeds the limit. */
  R_TLS_ERROR_ILLEGAL_PARAMETER                         = -0x12, /**< Field value well-formed but out of range. */
  R_TLS_ERROR_NO_APPLICATION_PROTOCOL                   = -0x13, /**< No ALPN protocol in common with the peer. */
  R_TLS_ERROR_INAPPROPRIATE_FALLBACK                    = -0x14, /**< Client signalled a fallback below the highest common version (RFC 7507). */
  R_TLS_ERROR_MISSING_EXTENSION                         = -0x15, /**< Message lacks an extension that it has to have. */
  R_TLS_ERROR_UNSUPPORTED_EXTENSION                     = -0x16, /**< Message answers an extension that wasn't sent. */
} RTLSError;

/** @brief TLS record compression method (only @c NULL is supported / non-deprecated). */
typedef enum {
  R_TLS_COMPRESSION_NULL                                =  0,
} RTLSCompressionMethod;


/** @name Hello message layout
 *  Sizes used when parsing / building Hello messages.
 *  @{ */
#define R_TLS_HELLO_RANDOM_BYTES              32 /**< @brief Size of the Hello @c random field in bytes. */
#define R_TLS_HELLO_EXT_HDR_SIZE              (2 * sizeof (ruint16)) /**< @brief Size of an extension's type + length header. */
/** @} */

/** @brief Cursor over a (D)TLS record being parsed out of a buffer. */
typedef struct {
  RBuffer * buf;          /**< @brief Source buffer holding the record(s). */
  rsize recsize;          /**< @brief Size of the current record's payload. */

  RTLSContentType content; /**< @brief Content type of the current record. */
  RTLSVersion version;     /**< @brief Protocol version of the current record. */
  ruint16 epoch;           /**< @brief DTLS epoch (DTLS only). */
  ruint64 seqno;           /**< @brief DTLS record sequence number (DTLS only). */
  rsize offset;            /**< @brief Read offset within the buffer. */
  ruint8 cidlen;           /**< @brief Expected connection-id length for DTLS 1.3 unified records; set by the caller before parsing. */
  RMemMapInfo fragment;    /**< @brief Mapping of the current record's payload. */
} RTLSParser;
/** @brief Static initialiser for an empty @ref RTLSParser. */
#define R_TLS_PARSER_INIT           { NULL, 0, 0, 0, 0, 0, 0, 0, R_MEM_MAP_INFO_INIT }

/** @brief Parsed ClientHello / ServerHello, pointing into the record buffer. */
typedef struct {
  RTLSVersion version;     /**< @brief Advertised / selected protocol version. */

  const ruint8 * random;   /**< @brief The @ref R_TLS_HELLO_RANDOM_BYTES random field. */

  ruint8 sidlen;           /**< @brief Session-ID length in bytes. */
  const ruint8 * sid;      /**< @brief Session ID. */
  ruint8 cookielen;        /**< @brief Cookie length (DTLS ClientHello only). */
  const ruint8 * cookie;   /**< @brief DTLS ClientHello cookie. */
  ruint16 cslen;           /**< @brief Cipher-suites list length in bytes. */
  const ruint8 * cs;       /**< @brief Cipher-suites list. */
  ruint8 complen;          /**< @brief Compression-methods list length in bytes. */
  const ruint8 * compression; /**< @brief Compression-methods list. */
  ruint16 extlen;          /**< @brief Extensions block length in bytes. */
  const ruint8 * ext;      /**< @brief Extensions block. */
} RTLSHelloMsg;

/** @brief One parsed Hello extension, pointing into the Hello buffer. */
typedef struct {
  const ruint8 *  start;   /**< @brief First octet of the extension (its type field). */
  ruint16         type;    /**< @brief Extension type (@ref RTLSExtensionType). */
  ruint16         len;     /**< @brief Extension data length in bytes. */
  const ruint8 *  data;    /**< @brief Pointer to the first data octet. */
} RTLSHelloExt;
/** @brief Static initialiser for an empty @ref RTLSHelloExt. */
#define R_TLS_HELLO_EXT_INIT                { NULL, 0, 0, NULL }

/** @brief One parsed KeyShareEntry from a key_share extension (RFC 8446). */
typedef struct {
  const ruint8 *  start;   /**< @brief First octet of the entry (its group field). */
  RTLSSupportedGroup group;/**< @brief Named group (@ref RTLSSupportedGroup). */
  ruint16         len;     /**< @brief key_exchange length in bytes. */
  const ruint8 *  key;     /**< @brief Pointer to the key_exchange octets. */
} RTLSKeyShareEntry;
/** @brief Static initialiser for an empty @ref RTLSKeyShareEntry. */
#define R_TLS_KEY_SHARE_ENTRY_INIT          { NULL, 0, 0, NULL }

/** @brief One PskIdentity from a ClientHello pre_shared_key extension (RFC 8446). */
typedef struct {
  const ruint8 *  start;   /**< @brief First octet of the entry (its identity-length field). */
  const ruint8 *  identity;/**< @brief Pointer to the identity (ticket) octets. */
  ruint16         len;     /**< @brief Identity length in bytes. */
  ruint32         age;     /**< @brief obfuscated_ticket_age. */
} RTLSPskIdentity;
/** @brief Static initialiser for an empty @ref RTLSPskIdentity. */
#define R_TLS_PSK_IDENTITY_INIT             { NULL, NULL, 0, 0 }

/** @brief One certificate entry from a Certificate handshake message. */
typedef struct {
  const ruint8 * start;    /**< @brief First octet of the entry (its length field). */
  ruint32 len;             /**< @brief Certificate length in bytes. */
  const ruint8 * cert;     /**< @brief Pointer to the DER-encoded certificate. */
  const ruint8 * ext;      /**< @brief TLS 1.3 per-entry Extension list, or @c NULL (1.2). */
  ruint16 extlen;          /**< @brief Length of @c ext in bytes. */
} RTLSCertificate;
/** @brief Static initialiser for an empty @ref RTLSCertificate. */
#define R_TLS_CERTIFICATE_INIT              { NULL, 0, NULL, NULL, 0 }

/** @brief Parsed CertificateRequest message, pointing into the record buffer. */
typedef struct {
  ruint8 certtypecount;       /**< @brief Number of accepted certificate types. */
  const ruint8 * certtype;    /**< @brief Accepted certificate types (@ref RTLSClientCertificateType). */
  ruint16 signschemecount;    /**< @brief Number of accepted signature schemes. */
  const ruint8 * signscheme;  /**< @brief Accepted signature schemes (@ref RTLSSignatureScheme). */
  ruint16 cacount;            /**< @brief Length of the accepted-CA list in bytes. */
  const ruint8 * ca;          /**< @brief Distinguished names of accepted CAs. */
} RTLSCertReq;

/** @brief Parsed TLS 1.3 CertificateRequest (RFC 8446, 4.3.2), pointing into
 * the record buffer. The context is echoed by the responding Certificate and,
 * for post-handshake authentication, ties the flight to the request. */
typedef struct {
  ruint8 contextlen;          /**< @brief Length of @c context in bytes. */
  const ruint8 * context;     /**< @brief certificate_request_context to echo. */
  ruint16 signschemecount;    /**< @brief Number of accepted signature schemes. */
  const ruint8 * signscheme;  /**< @brief Accepted signature schemes (@ref RTLSSignatureScheme). */
} RTLSCertReq13;

/** @brief Peek the protocol version of the record in @p buf without full parsing; @c R_TLS_VERSION_UNKNOWN if not a record. */
R_API RTLSVersion r_tls_parse_data_shallow (rconstpointer buf, rsize size);

/** @brief Initialise @p parser over a raw @p buf of @p size bytes. */
R_API RTLSError r_tls_parser_init (RTLSParser * parser, rconstpointer buf, rsize size);
/** @brief Initialise @p parser over an existing @c RBuffer. */
R_API RTLSError r_tls_parser_init_buffer (RTLSParser * parser, RBuffer * buf);
/**
 * @brief Initialise @p parser on the next record, taking ownership of @p buf.
 * @param parser Parser to initialise.
 * @param buf In/out pointer to the buffer to consume; advanced past the record.
 */
R_API RTLSError r_tls_parser_init_next (RTLSParser * parser, RBuffer ** buf);
/** @brief Return the buffer for the next record, advancing past the current one. */
R_API RBuffer * r_tls_parser_next (RTLSParser * parser);
/** @brief Release resources held by @p parser. */
R_API void r_tls_parser_clear (RTLSParser * parser);

/**
 * @brief Decrypt and authenticate the current record in place.
 * @param parser Parser positioned on the record to decrypt.
 * @param cipher Record-protection cipher.
 * @param mac Record MAC, or @c NULL (AEAD / NULL suites).
 * @param etm Use encrypt-then-MAC (RFC 7366) for CBC suites when @c TRUE.
 * @param salt Fixed write-IV salt for AEAD suites (4 bytes), else ignored.
 */
R_API RTLSError r_tls_parser_decrypt (RTLSParser * parser,
    const RCryptoCipher * cipher, RHmac * mac, rboolean etm, const ruint8 * salt);

/**
 * @brief Unprotect the current TLS 1.3 record in place (RFC 8446, section 5.2).
 *
 * AEAD-opens the @c application_data record's @c encrypted_record with @p cipher
 * under the nonce from @p iv and @p seq, then re-points the parser at the
 * recovered @c TLSInnerPlaintext with @c parser->content set to the inner
 * content type.
 *
 * @param parser Parser positioned on the protected record.
 * @param cipher AEAD cipher keyed with the read traffic key.
 * @param iv Static read-IV; @p ivlen bytes.
 * @param ivlen Nonce length.
 * @param seq Record sequence number for this read key.
 * @return @c R_TLS_ERROR_OK, @c R_TLS_ERROR_INVALID_MAC on authentication
 *  failure, or @c R_TLS_ERROR_WRONG_TYPE if the plaintext is all zeros and so has
 *  no content type.
 */
R_API RTLSError r_tls_parser_unprotect13 (RTLSParser * parser,
    const RCryptoCipher * cipher, const ruint8 * iv, rsize ivlen, ruint64 seq);

/** @brief @c TRUE if protocol @p version is a DTLS version. */
#define r_tls_version_is_dtls(version) ((version) > RUINT16_MAX / 2)
/** @brief @c TRUE if @p parser holds a DTLS record. */
#define r_tls_parser_is_dtls(parser) r_tls_version_is_dtls ((parser)->version)
/** @brief @c TRUE if the current DTLS handshake fragment completes its message. */
R_API rboolean r_tls_parser_dtls_is_complete_handshake_fragment (const RTLSParser * parser);

/** @brief Read the handshake message type without consuming the header. */
R_API RTLSError r_tls_parser_parse_handshake_peek_type (const RTLSParser * parser,
    RTLSHandshakeType * type);
/** @brief Parse the handshake header, returning only type and length. */
#define r_tls_parser_parse_handshake(parser, type, length)                    \
  r_tls_parser_parse_handshake_full (parser, type, length, NULL, NULL, NULL)
/**
 * @brief Parse the handshake header, including DTLS reassembly fields.
 * @param parser Parser positioned on a handshake record.
 * @param type Out: handshake message type.
 * @param length Out: total handshake message length.
 * @param msgseq Out: DTLS message sequence (may be @c NULL).
 * @param fragoff Out: DTLS fragment offset (may be @c NULL).
 * @param fraglen Out: DTLS fragment length (may be @c NULL).
 */
R_API RTLSError r_tls_parser_parse_handshake_full (const RTLSParser * parser,
    RTLSHandshakeType * type, ruint32 * length, ruint16 * msgseq,
    ruint32 * fragoff, ruint32 * fraglen);
/**
 * @brief Parse the current record as a ClientHello / ServerHello into @p msg.
 *
 * What @p msg has points into the record buffer.
 *
 * @return @c R_TLS_ERROR_OK; @c R_TLS_ERROR_WRONG_TYPE if the message is
 *  neither; @c R_TLS_ERROR_CORRUPT_RECORD if it is malformed, or its extensions
 *  don't end where it does; @c R_TLS_ERROR_ILLEGAL_PARAMETER if it has an
 *  extension twice (RFC 8446, 4.2).
 */
R_API RTLSError r_tls_parser_parse_hello (const RTLSParser * parser, RTLSHelloMsg * msg);
/** @brief Parse the next certificate entry of a Certificate message into @p cert. */
R_API RTLSError r_tls_parser_parse_certificate_next (const RTLSParser * parser, RTLSCertificate * cert);
/**
 * @brief Read the first certificate entry of a TLS 1.3 Certificate message.
 *
 * The 1.3 Certificate (RFC 8446, section 4.4.2) leads with a
 * @c certificate_request_context and gives each @c CertificateEntry a trailing
 * @c Extension list, so the 1.2 @ref r_tls_parser_parse_certificate_next would
 * misparse it. @p cert points into the record buffer.
 * @return @c R_TLS_ERROR_OK, @c R_TLS_ERROR_EOB once the list is exhausted, or
 *  an error on a malformed message.
 */
R_API RTLSError r_tls_parser_parse_certificate13_first (const RTLSParser * parser,
    RTLSCertificate * cert);
/** @brief Advance @p cert to the next TLS 1.3 CertificateEntry, skipping the
 * current entry's extensions. @see r_tls_parser_parse_certificate13_first */
R_API RTLSError r_tls_parser_parse_certificate13_next (const RTLSParser * parser,
    RTLSCertificate * cert);
/**
 * @brief Read the @c certificate_request_context of a TLS 1.3 Certificate.
 *
 * The context is empty in the handshake and non-empty for a post-handshake
 * authentication answer, where it echoes the CertificateRequest (RFC 8446
 * 4.6.2). @p ctx points into the record buffer (@c NULL when empty).
 */
R_API RTLSError r_tls_parser_parse_certificate13_context (const RTLSParser * parser,
    const ruint8 ** ctx, ruint8 * ctxlen);
/**
 * @brief Parse the current record as a CertificateStatus (RFC 6066, 8).
 *
 * TLS 1.2 staples an OCSP response with this message, right after the
 * Certificate; TLS 1.3 has it in an extension of the certificate instead.
 *
 * @param parser   The parser holding the record.
 * @param response Out: the DER @c OCSPResponse, inside the record buffer.
 * @param size     Out: its length, never 0.
 * @return @c R_TLS_ERROR_OK; @c R_TLS_ERROR_WRONG_TYPE if the message is not a
 *  CertificateStatus; @c R_TLS_ERROR_CORRUPT_RECORD if it is malformed or not
 *  for OCSP; @c R_TLS_ERROR_INVAL on a @c NULL argument.
 */
R_API RTLSError r_tls_parser_parse_certificate_status (const RTLSParser * parser,
    const ruint8 ** response, rsize * size);
/** @brief Parse the current record as a CertificateRequest into @p req. */
R_API RTLSError r_tls_parser_parse_certificate_request (const RTLSParser * parser, RTLSCertReq * req);
/**
 * @brief Parse the current record as a TLS 1.3 CertificateRequest into @p req.
 *
 * The 1.3 message (RFC 8446, 4.3.2) replaces the 1.2 certificate-type and CA
 * fields with a @c certificate_request_context and an extension list, so the
 * 1.2 @ref r_tls_parser_parse_certificate_request would misparse it. Exposes the
 * context to echo and the accepted signature schemes; @p req points into the
 * record buffer.
 *
 * @return @c R_TLS_ERROR_OK, also if there are no signature schemes, which
 *  leaves @c signscheme @c NULL; @c R_TLS_ERROR_WRONG_TYPE if the message is not
 *  a CertificateRequest; @c R_TLS_ERROR_CORRUPT_RECORD if it is malformed;
 *  @c R_TLS_ERROR_ILLEGAL_PARAMETER if it has an extension twice;
 *  @c R_TLS_ERROR_INVAL if @p req is @c NULL.
 */
R_API RTLSError r_tls_parser_parse_certificate_request13 (const RTLSParser * parser, RTLSCertReq13 * req);
/**
 * @brief Parse the current record as a NewSessionTicket.
 * @param parser Parser positioned on the message.
 * @param lifetime Out: ticket lifetime hint in seconds.
 * @param ticket Out: pointer to the ticket bytes.
 * @param ticketsize Out: ticket length in bytes.
 */
R_API RTLSError r_tls_parser_parse_new_session_ticket (const RTLSParser * parser,
    ruint32 * lifetime, const ruint8 ** ticket, ruint16 * ticketsize);
/**
 * @brief Parse the current record as a TLS 1.3 NewSessionTicket (RFC 8446 4.6.1).
 *
 * The 1.3 message adds @c ticket_age_add, a @c ticket_nonce and a trailing
 * @c Extension list around the ticket, so it differs from the 1.2 layout parsed
 * by @ref r_tls_parser_parse_new_session_ticket. Out pointers point into the
 * record buffer. The trailing extensions are validated for length; only the
 * @c early_data @c max_early_data_size is surfaced (@p max_early_data).
 * @param parser Parser positioned on the message.
 * @param lifetime Out: ticket_lifetime in seconds (may be @c NULL).
 * @param age_add Out: ticket_age_add (may be @c NULL).
 * @param nonce Out: pointer to the ticket_nonce bytes (may be @c NULL).
 * @param noncelen Out: ticket_nonce length (may be @c NULL).
 * @param ticket Out: pointer to the ticket bytes (may be @c NULL).
 * @param ticketsize Out: ticket length in bytes (may be @c NULL).
 * @param max_early_data Out: the @c early_data extension's @c max_early_data_size,
 *  or 0 if the ticket carries no @c early_data extension (may be @c NULL).
 */
R_API RTLSError r_tls_parser_parse_new_session_ticket13 (const RTLSParser * parser,
    ruint32 * lifetime, ruint32 * age_add,
    const ruint8 ** nonce, ruint8 * noncelen,
    const ruint8 ** ticket, ruint16 * ticketsize, ruint32 * max_early_data);
/**
 * @brief Parse the current record as a KeyUpdate (RFC 8446, section 4.6.3).
 * @param parser Parser positioned on the post-handshake message.
 * @param request_update Out: the raw @c request_update byte; the caller treats
 *  a value above @ref R_TLS_KEY_UPDATE_REQUESTED as an @c illegal_parameter.
 * @return @c R_TLS_ERROR_OK; @c R_TLS_ERROR_WRONG_TYPE if the message is not a
 *  KeyUpdate; @c R_TLS_ERROR_CORRUPT_RECORD if the body is not one byte;
 *  @c R_TLS_ERROR_INVAL on a @c NULL argument.
 */
R_API RTLSError r_tls_parser_parse_key_update (const RTLSParser * parser,
    ruint8 * request_update);
/**
 * @brief Parse the current record as a CertificateVerify.
 * @param parser Parser positioned on the message.
 * @param sigscheme Out: signature scheme used.
 * @param sig Out: pointer to the signature bytes.
 * @param sigsize Out: signature length in bytes.
 */
R_API RTLSError r_tls_parser_parse_certificate_verify (const RTLSParser * parser,
    RTLSSignatureScheme * sigscheme, const ruint8 ** sig, ruint16 * sigsize);
/**
 * @brief Parse the current record as an RSA ClientKeyExchange.
 * @param parser Parser positioned on the message.
 * @param encprems Out: pointer to the encrypted pre-master secret.
 * @param size Out: length of the encrypted pre-master secret in bytes.
 */
R_API RTLSError r_tls_parser_parse_client_key_exchange_rsa (const RTLSParser * parser,
    const ruint8 ** encprems, rsize * size);
/**
 * @brief Parse the current record as an ECDHE ClientKeyExchange.
 *
 * The body is an @c ECPoint: a one-byte length followed by the client's
 * ephemeral public point.
 *
 * @param parser Parser positioned on the message.
 * @param point Out: pointer to the public-point bytes.
 * @param pointlen Out: public-point length in bytes.
 */
R_API RTLSError r_tls_parser_parse_client_key_exchange_ecdhe (const RTLSParser * parser,
    const ruint8 ** point, ruint8 * pointlen);
/**
 * @brief Parse the current record as an ECDHE ServerKeyExchange.
 *
 * Decodes the @c ServerECDHParams (a named-curve @c ECParameters plus the
 * server's ephemeral @c ECPoint) and the trailing signature. The
 * @p signed_params / @p signed_params_len out-pair returns the verbatim
 * @c ECParameters||ECPoint span as it appeared on the wire, so the caller can
 * verify the signature (which covers @c client_random || server_random ||
 * those bytes) without re-encoding.
 *
 * @param parser Parser positioned on the message.
 * @param curve_type Out: EC curve type (expected @c R_TLS_EC_TYPE_NAMED_CURVE).
 * @param named_curve Out: the named group (@ref RTLSSupportedGroup).
 * @param point Out: pointer to the server's public-point bytes.
 * @param pointlen Out: public-point length in bytes.
 * @param sigscheme Out: signature scheme of the trailing signature.
 * @param sig Out: pointer to the signature bytes.
 * @param sigsize Out: signature length in bytes.
 * @param signed_params Out: pointer to the signed @c ECParameters||ECPoint span.
 * @param signed_params_len Out: length of the signed span in bytes.
 */
R_API RTLSError r_tls_parser_parse_server_key_exchange_ecdhe (const RTLSParser * parser,
    RTLSEcCurveType * curve_type, RTLSSupportedGroup * named_curve,
    const ruint8 ** point, ruint8 * pointlen,
    RTLSSignatureScheme * sigscheme, const ruint8 ** sig, ruint16 * sigsize,
    const ruint8 ** signed_params, rsize * signed_params_len);
/**
 * @brief Parse the current record as a Finished message.
 * @param parser Parser positioned on the message.
 * @param verify_data Out: pointer to the verify-data bytes.
 * @param size Out: verify-data length in bytes.
 */
R_API RTLSError r_tls_parser_parse_finished (const RTLSParser * parser,
    const ruint8 ** verify_data, rsize * size);

/** @brief Parse the current record as an Alert into @p level and @p type. */
R_API RTLSError r_tls_parser_parse_alert (const RTLSParser * parser,
    RTLSAlertLevel * level, RTLSAlertType * type);

/** @name Hello message accessors
 *  Read fields and lists out of a parsed @ref RTLSHelloMsg.
 *  @{ */
/** @brief Number of cipher suites advertised in @p msg. */
#define r_tls_hello_msg_cipher_suite_count(msg) ((msg)->cslen / sizeof (ruint16))
/** @brief Number of compression methods advertised in @p msg. */
#define r_tls_hello_msg_compression_count(msg)  ((msg)->complen / sizeof (ruint8))
/** @brief Return the @p n th cipher suite in @p msg. */
static inline RTLSCipherSuite r_tls_hello_msg_cipher_suite (const RTLSHelloMsg * msg, int n)
{ return (RTLSCipherSuite) r_load_be16 (msg->cs + n * sizeof (ruint16)); }
/** @brief Return the @p n th compression method in @p msg. */
static inline RTLSCompressionMethod r_tls_hello_msg_compression_method (const RTLSHelloMsg * msg, int n)
{ return (RTLSCompressionMethod)msg->compression[n]; }
/** @brief @c TRUE if @p msg advertises cipher suite @p cs. */
R_API rboolean r_tls_hello_msg_has_cipher_suite (const RTLSHelloMsg * msg, RTLSCipherSuite cs);
/** @brief Position @p ext on the first extension of @p msg. */
R_API RTLSError r_tls_hello_msg_extension_first (const RTLSHelloMsg * msg, RTLSHelloExt * ext);
/** @brief Advance @p ext to the next extension of @p msg. */
R_API RTLSError r_tls_hello_msg_extension_next (const RTLSHelloMsg * msg, RTLSHelloExt * ext);
/** @} */

/** @name signature_algorithms extension accessors
 *  @{ */
/** @brief Number of signature schemes in the signature_algorithms extension @p ext,
 * clamped to what @p ext's length can hold (so a bogus inner length is safe). */
static inline ruint16 r_tls_hello_ext_sign_scheme_count (const RTLSHelloExt * ext)
{
  ruint16 avail;
  if (ext->len < sizeof (ruint16)) return 0;
  avail = (ruint16) ((ext->len - sizeof (ruint16)) / sizeof (ruint16));
  return MIN ((ruint16) (r_load_be16 (ext->data) / sizeof (ruint16)), avail);
}
/** @brief Return the @p n th signature scheme in @p ext. */
static inline RTLSSignatureScheme r_tls_hello_ext_sign_scheme (const RTLSHelloExt * ext, int n)
{ return (RTLSSignatureScheme) r_load_be16 (ext->data + (n + 1) * sizeof (ruint16)); }
/** @} */

/** @name ec_point_format extension accessors
 *  @{ */
/** @brief Number of point formats in the ec_point_format extension @p ext,
 * clamped to what @p ext's length can hold (1-byte list prefix). */
static inline ruint16 r_tls_hello_ext_ec_point_format_count (const RTLSHelloExt * ext)
{
  if (ext->len < sizeof (ruint8)) return 0;
  return MIN ((ruint16) ext->data[0], (ruint16) (ext->len - sizeof (ruint8)));
}
/** @brief Return the @p n th EC point format in @p ext. */
static inline RTLSEcPointFormat r_tls_hello_ext_ec_point_format (const RTLSHelloExt * ext, int n)
{ return (RTLSEcPointFormat)ext->data[n+1]; }
/** @} */

/** @name supported_groups / elliptic_curves extension accessors
 *  @{ */
/** @brief Number of named groups in the supported_groups extension @p ext,
 * clamped to what @p ext's length can hold. */
static inline ruint16 r_tls_hello_ext_supported_groups_count (const RTLSHelloExt * ext)
{
  ruint16 avail;
  if (ext->len < sizeof (ruint16)) return 0;
  avail = (ruint16) ((ext->len - sizeof (ruint16)) / sizeof (ruint16));
  return MIN ((ruint16) (r_load_be16 (ext->data) / sizeof (ruint16)), avail);
}
/** @brief Return the @p n th named group in @p ext. */
static inline RTLSSupportedGroup r_tls_hello_ext_supported_group (const RTLSHelloExt * ext, int n)
{ return (RTLSSupportedGroup) r_load_be16 (ext->data + (n + 1) * sizeof (ruint16)); }
/** @} */

/** @name use_srtp extension accessors
 *  @{ */
/** @brief Number of SRTP protection profiles in the use_srtp extension @p ext,
 * clamped to what @p ext's length can hold. */
static inline ruint16 r_tls_hello_ext_use_srtp_profile_count (const RTLSHelloExt * ext)
{
  ruint16 avail;
  if (ext->len < sizeof (ruint16)) return 0;
  avail = (ruint16) ((ext->len - sizeof (ruint16)) / sizeof (ruint16));
  return MIN ((ruint16) (r_load_be16 (ext->data) / sizeof (ruint16)), avail);
}
/** @brief Return the @p n th SRTP protection profile in @p ext. */
static inline RSRTPCipherSuite r_tls_hello_ext_use_srtp_profile(const RTLSHelloExt * ext, int n)
{ return (RSRTPCipherSuite) r_load_be16 (ext->data + (n + 1) * sizeof (ruint16)); }
/** @brief Size of the SRTP MKI field in @p ext, in bytes. */
static inline ruint8 r_tls_hello_ext_use_srtp_mki_size (const RTLSHelloExt * ext)
{ return ext->data[sizeof (ruint16) + r_load_be16 (ext->data)]; }
/** @brief Pointer to the SRTP MKI field in @p ext. */
static inline const ruint8 * r_tls_hello_ext_use_srtp_mki (const RTLSHelloExt * ext)
{ return &ext->data[sizeof (ruint16) + r_load_be16 (ext->data) + sizeof (ruint8)]; }
/** @} */

/** @name supported_versions extension accessors (RFC 8446)
 *  @{ */
/** @brief Number of versions a ClientHello supported_versions extension @p ext
 * offers, clamped to what @p ext's length can hold (1-byte list prefix). */
static inline ruint16 r_tls_hello_ext_supported_versions_count (const RTLSHelloExt * ext)
{
  if (ext->len < sizeof (ruint8)) return 0;
  return MIN ((ruint16) (ext->data[0] / sizeof (ruint16)),
      (ruint16) ((ext->len - sizeof (ruint8)) / sizeof (ruint16)));
}
/** @brief Return the @p n th version offered by a ClientHello supported_versions @p ext. */
static inline RTLSVersion r_tls_hello_ext_supported_version (const RTLSHelloExt * ext, int n)
{ return (RTLSVersion) r_load_be16 (ext->data + sizeof (ruint8) + n * sizeof (ruint16)); }
/** @brief The single version a ServerHello / HelloRetryRequest selects in its
 * supported_versions @p ext, or @c R_TLS_VERSION_UNKNOWN if malformed. */
static inline RTLSVersion r_tls_hello_ext_selected_version (const RTLSHelloExt * ext)
{ return ext->len >= sizeof (ruint16) ? (RTLSVersion) r_load_be16 (ext->data) : R_TLS_VERSION_UNKNOWN; }
/** @} */

/**
 * @brief Whether the ALPN extension @p ext advertises the protocol @p name.
 *
 * Walks the ALPN @c ProtocolNameList (RFC 7301) strictly within @p ext's
 * declared length, so a malformed or over-long list never reads past the
 * extension and simply yields @c FALSE. @p len is the protocol-name length
 * (1..255).
 */
R_API rboolean r_tls_hello_ext_alpn_contains (const RTLSHelloExt * ext,
    const ruint8 * name, ruint8 len);

/**
 * @brief Whether a ClientHello supported_versions extension @p ext offers @p version.
 *
 * Walks the @c ProtocolVersion list (RFC 8446) strictly within @p ext's declared
 * length, so a malformed or over-long list never reads past the extension and
 * simply yields @c FALSE.
 */
R_API rboolean r_tls_hello_ext_supported_versions_contains (const RTLSHelloExt * ext,
    RTLSVersion version);

/** @name key_share extension accessors (RFC 8446)
 *  @{ */
/**
 * @brief Read the first KeyShareEntry of a ClientHello key_share extension @p ext.
 *
 * Walks the @c KeyShareClientHello list (a uint16 length prefix then
 * @c KeyShareEntry records) strictly within @p ext's declared length.
 * @return @c R_TLS_ERROR_OK, or @c R_TLS_ERROR_EOB once the list is exhausted or
 *  truncated, or @c R_TLS_ERROR_INVAL on a @c NULL argument.
 */
R_API RTLSError r_tls_hello_ext_key_share_first (const RTLSHelloExt * ext,
    RTLSKeyShareEntry * entry);
/** @brief Advance @p entry to the next ClientHello KeyShareEntry; restarts from
 * the first entry when @p entry is empty. @see r_tls_hello_ext_key_share_first */
R_API RTLSError r_tls_hello_ext_key_share_next (const RTLSHelloExt * ext,
    RTLSKeyShareEntry * entry);
/** @brief Read the single @c KeyShareEntry of a ServerHello key_share extension @p ext. */
R_API RTLSError r_tls_hello_ext_key_share_server (const RTLSHelloExt * ext,
    RTLSKeyShareEntry * entry);
/** @brief The group a HelloRetryRequest key_share extension @p ext selects, or
 * group @c 0 (unassigned) if malformed. */
static inline RTLSSupportedGroup r_tls_hello_ext_key_share_group (const RTLSHelloExt * ext)
{ return (RTLSSupportedGroup) (ext->len >= sizeof (ruint16) ? r_load_be16 (ext->data) : 0); }
/** @} */

/** @name cookie extension accessor (RFC 8446)
 *  @{ */
/**
 * @brief Read the cookie carried by a cookie extension @p ext (RFC 8446 4.2.2).
 *
 * The extension data is @c opaque cookie<1..2^16-1>: a uint16 length then the
 * cookie bytes, clamped to @p ext's declared length.
 * @param ext The cookie extension.
 * @param len Out: cookie length in bytes.
 * @return Pointer to the cookie bytes, or @c NULL if malformed (with @p len 0).
 */
static inline const ruint8 * r_tls_hello_ext_cookie (const RTLSHelloExt * ext, ruint16 * len)
{
  ruint16 l;
  if (ext->len < sizeof (ruint16)) { *len = 0; return NULL; }
  l = r_load_be16 (ext->data);
  *len = MIN (l, (ruint16) (ext->len - sizeof (ruint16)));
  return ext->data + sizeof (ruint16);
}

/**
 * @brief Read the connection id from a @c connection_id extension (RFC 9146 3).
 *
 * The extension data is @c opaque cid<0..2^8-1>: a one-byte length then the CID
 * bytes. An empty CID (length 0) is valid and returns @p len 0.
 * @param ext The connection_id extension.
 * @param len Out: connection-id length in bytes.
 * @return Pointer to the CID bytes (or to just past the length byte when empty),
 *  or @c NULL if malformed (with @p len 0).
 */
static inline const ruint8 * r_tls_hello_ext_connection_id (const RTLSHelloExt * ext, ruint8 * len)
{
  if (ext->len < 1 || (rsize) ext->data[0] + 1 > ext->len) { *len = 0; return NULL; }
  *len = ext->data[0];
  return ext->data + 1;
}
/** @} */

/** @name pre_shared_key / psk_key_exchange_modes accessors (RFC 8446)
 *  @{ */
/**
 * @brief Whether a psk_key_exchange_modes extension @p ext offers @p mode.
 *
 * The extension data is @c PskKeyExchangeMode ke_modes<1..255>: a uint8 length
 * then the mode octets, clamped to @p ext's declared length (RFC 8446 4.2.9).
 * @param ext  The psk_key_exchange_modes extension.
 * @param mode The mode to look for (e.g. @c R_TLS_PSK_KE_MODE_PSK_DHE_KE).
 * @return @c TRUE if @p mode is listed.
 */
static inline rboolean r_tls_hello_ext_psk_ke_modes_contains (const RTLSHelloExt * ext,
    ruint8 mode)
{
  ruint8 n, i;
  if (ext->len < 1) return FALSE;
  n = MIN (ext->data[0], (ruint8) (ext->len - 1));
  for (i = 0; i < n; i++)
    if (ext->data[1 + i] == mode) return TRUE;
  return FALSE;
}

/**
 * @brief Read the first PskIdentity of a ClientHello pre_shared_key @p ext.
 *
 * Walks the @c PskIdentity list (a uint16 length prefix then
 * @c {opaque identity<1..2^16-1>; uint32 obfuscated_ticket_age} records)
 * strictly within @p ext's declared length; @p ident points into the buffer.
 * @return @c R_TLS_ERROR_OK, @c R_TLS_ERROR_EOB once exhausted or truncated, or
 *  @c R_TLS_ERROR_INVAL on a @c NULL argument.
 */
R_API RTLSError r_tls_hello_ext_psk_identity_first (const RTLSHelloExt * ext,
    RTLSPskIdentity * ident);
/** @brief Advance @p ident to the next PskIdentity; restarts from the first when
 * @p ident is empty. @see r_tls_hello_ext_psk_identity_first */
R_API RTLSError r_tls_hello_ext_psk_identity_next (const RTLSHelloExt * ext,
    RTLSPskIdentity * ident);
/**
 * @brief Read the @p n-th PskBinderEntry of a ClientHello pre_shared_key @p ext.
 *
 * The binders list follows the identities list; entry @p n must exist for the
 * offer to be well-formed (one binder per identity, in order).
 * @param ext     The pre_shared_key extension.
 * @param n       Zero-based binder index.
 * @param binder  Out: pointer to the binder octets.
 * @param binderlen Out: binder length in bytes.
 * @return @c R_TLS_ERROR_OK, or @c R_TLS_ERROR_EOB if absent / truncated.
 */
R_API RTLSError r_tls_hello_ext_psk_binder (const RTLSHelloExt * ext, ruint n,
    const ruint8 ** binder, ruint8 * binderlen);
/**
 * @brief The truncation point for the pre_shared_key binder transcript.
 *
 * The binders are computed over the ClientHello up to and including the
 * identities, i.e. ending just before the binders-list length field. This
 * returns a pointer to that field, so the caller hashes from the handshake
 * message start up to (but not including) it (RFC 8446 4.2.11.2).
 * @param ext The pre_shared_key extension.
 * @return Pointer to the binders-list length field, or @c NULL if malformed.
 */
static inline const ruint8 * r_tls_hello_ext_psk_binders_start (const RTLSHelloExt * ext)
{
  ruint16 idlen;
  if (ext->len < sizeof (ruint16)) return NULL;
  idlen = r_load_be16 (ext->data);
  if ((rsize) sizeof (ruint16) + idlen + sizeof (ruint16) > ext->len) return NULL;
  return ext->data + sizeof (ruint16) + idlen;
}
/** @} */


/** @brief Decode the certificate entry @p cert into an @c RCryptoCert (caller owns the result). */
R_API RCryptoCert * r_tls_certificate_get_cert (const RTLSCertificate * cert);

/** @name CertificateRequest accessors
 *  @{ */
/** @brief Return the @p n th accepted certificate type in @p req. */
static inline RTLSClientCertificateType r_tls_cert_req_cert_type (const RTLSCertReq * req, int n)
{ return (RTLSClientCertificateType)req->certtype[n]; }
/** @brief Return the @p n th accepted signature scheme in @p req. */
static inline RTLSSignatureScheme r_tls_cert_req_sign_scheme (const RTLSCertReq * req, int n)
{ return (RTLSSignatureScheme) r_load_be16 (req->signscheme + n * sizeof (ruint16)); }
/** @brief Return the @p n th accepted signature scheme in a TLS 1.3 @p req. */
static inline RTLSSignatureScheme r_tls_cert_req13_sign_scheme (const RTLSCertReq13 * req, int n)
{ return (RTLSSignatureScheme) r_load_be16 (req->signscheme + n * sizeof (ruint16)); }
/** @} */


/**
 * @brief Encrypt and MAC a TLS record buffer.
 * @param buf Plaintext record payload.
 * @param seqno Record sequence number fed to the MAC.
 * @param cipher Record-protection cipher.
 * @param iv Explicit IV, or @c NULL.
 * @param hmac Record MAC, or @c NULL.
 * @param etm Use encrypt-then-MAC (RFC 7366) for CBC suites when @c TRUE.
 * @return New buffer holding the protected record, or @c NULL on failure.
 */
R_API RBuffer * r_tls_encrypt_buffer (RBuffer * buf, ruint64 seqno,
    const RCryptoCipher * cipher, const ruint8 * iv, RHmac * hmac, rboolean etm);
/**
 * @brief Encrypt and MAC a DTLS record buffer (sequence taken from the record).
 * @param buf Plaintext record payload.
 * @param cipher Record-protection cipher.
 * @param iv Explicit IV, or @c NULL.
 * @param hmac Record MAC, or @c NULL.
 * @param etm Use encrypt-then-MAC (RFC 7366) for CBC suites when @c TRUE.
 * @return New buffer holding the protected record, or @c NULL on failure.
 */
R_API RBuffer * r_dtls_encrypt_buffer (RBuffer * buf,
    const RCryptoCipher * cipher, const ruint8 * iv, RHmac * hmac, rboolean etm);

/** @brief TLS 1.2 AEAD explicit (per-record) nonce length; the fixed salt is
 *  the cipher's @c ivsize minus this. */
#define R_TLS_AEAD_EXPLICIT_NONCE_SIZE   8

/**
 * @brief Encrypt a TLS record buffer with an AEAD cipher (e.g. AES-GCM).
 *
 * Emits @c explicit_nonce(8) || ciphertext || tag; the GCM nonce is
 * @p salt concatenated with the 8-byte explicit nonce (the record sequence
 * number), and the additional data is @c seq_num||type||version||plaintext_len.
 * @param buf Plaintext record payload.
 * @param seqno Record sequence number (explicit nonce + additional data).
 * @param cipher AEAD record cipher.
 * @param salt Fixed 4-byte write-IV salt from key expansion.
 * @return New buffer holding the protected record, or @c NULL on failure.
 */
R_API RBuffer * r_tls_encrypt_buffer_aead (RBuffer * buf, ruint64 seqno,
    const RCryptoCipher * cipher, const ruint8 * salt);
/**
 * @brief Encrypt a DTLS record buffer with an AEAD cipher (e.g. AES-GCM).
 *
 * As @ref r_tls_encrypt_buffer_aead, but the explicit nonce and additional-data
 * sequence are the record's own @c epoch||seqno.
 * @param buf Plaintext record payload.
 * @param cipher AEAD record cipher.
 * @param salt Fixed 4-byte write-IV salt from key expansion.
 * @return New buffer holding the protected record, or @c NULL on failure.
 */
R_API RBuffer * r_dtls_encrypt_buffer_aead (RBuffer * buf,
    const RCryptoCipher * cipher, const ruint8 * salt);

/** @brief Largest DTLS 1.3 connection id this implementation uses, in bytes. */
#define R_DTLS13_CID_MAX                 20
/** @brief Fixed high bits (@c 001) of a DTLS 1.3 unified record header. */
#define R_DTLS13_UNIFIED_FIXED_BITS      0x20
/** @brief Largest DTLS 1.3 unified record header without a connection id, in
 *  bytes: flags(1) + 16-bit sequence(2) + length(2). */
#define R_DTLS13_UNIFIED_HDR_MAX         5
/** @brief @c TRUE if record first byte @p b is a DTLS 1.3 unified header. */
#define r_dtls13_is_unified_hdr(b)       (((b) & 0xe0) == R_DTLS13_UNIFIED_FIXED_BITS)

/**
 * @brief Parsed DTLS 1.3 unified record header (RFC 9147, section 4).
 *
 * The unified header prefixes every AEAD-protected DTLS 1.3 record. Its first
 * byte carries the fixed bits @c 001 and the C (connection id), S (sequence
 * length), L (length present), and E (low two epoch bits) flags. The
 * @c encrypted_record begins @ref hdrlen bytes in; its sequence number is still
 * masked (see @ref r_dtls13_sn_mask).
 */
typedef struct {
  rsize hdrlen;            /**< @brief Header length; offset to encrypted_record. */
  ruint8 epoch_bits;       /**< @brief Low two bits of the epoch (the E bits). */
  ruint8 seqlen;           /**< @brief On-wire sequence-number length: 1 or 2. */
  rsize seqoff;            /**< @brief Offset of the sequence-number field. */
  ruint16 seq;             /**< @brief On-wire (masked) sequence number. */
  rboolean has_length;     /**< @brief Whether the length field is present (L bit). */
  rsize length;            /**< @brief encrypted_record length (rest of the datagram when @ref has_length is @c FALSE). */
  ruint8 cidlen;           /**< @brief Connection-ID length (0 when the C bit is clear). */
  const ruint8 * cid;      /**< @brief Connection ID, or @c NULL. */
} RDtls13RecordHdr;

/**
 * @brief Parse a DTLS 1.3 unified record header (RFC 9147, section 4).
 *
 * @param data   Record bytes, starting at the unified header.
 * @param size   Bytes available in @p data.
 * @param cidlen Negotiated connection-ID length, or 0 if none is expected. The
 *               unified header carries no CID length, so it must be supplied
 *               here when the C bit is set.
 * @param hdr    Out: the parsed header.
 * @return @c R_TLS_ERROR_OK; @c R_TLS_ERROR_INVALID_RECORD if @p data is not a
 *  unified header (or a CID is present with @p cidlen 0);
 *  @c R_TLS_ERROR_BUF_TOO_SMALL if @p size is short of the header or payload.
 */
R_API RTLSError r_dtls13_parse_unified_hdr (const ruint8 * data, rsize size,
    ruint8 cidlen, RDtls13RecordHdr * hdr);

/**
 * @brief Write a DTLS 1.3 unified record header (RFC 9147, section 4).
 *
 * Writes the header for an AEAD-protected record; the caller appends the
 * @c encrypted_record and then masks the sequence number (@ref r_dtls13_sn_mask).
 *
 * @param data         Destination buffer.
 * @param size         Capacity of @p data in bytes.
 * @param out          Out: bytes written (may be @c NULL).
 * @param epoch_bits   Low two bits of the epoch.
 * @param cid          Connection ID, or @c NULL.
 * @param cidlen       Connection-ID length; 0 for none.
 * @param seq          Record sequence number (its low @p seqlen bytes are written).
 * @param seqlen       On-wire sequence-number length: 1 or 2.
 * @param write_length Emit the 16-bit length field when @c TRUE.
 * @param length       encrypted_record length (used only when @p write_length).
 * @return @c R_TLS_ERROR_OK, @c R_TLS_ERROR_INVAL, or @c R_TLS_ERROR_BUF_TOO_SMALL.
 */
R_API RTLSError r_dtls13_write_unified_hdr (rpointer data, rsize size,
    rsize * out, ruint8 epoch_bits, const ruint8 * cid, ruint8 cidlen,
    ruint16 seq, ruint8 seqlen, rboolean write_length, ruint16 length);

/** @brief A DTLS 1.3 record identity: (epoch, sequence_number) (RFC 9147 7). */
typedef struct {
  ruint64 epoch;              /**< @brief Epoch of the acknowledged record. */
  ruint64 seq;                /**< @brief Sequence number of the acknowledged record. */
} RDtls13RecordNumber;

/**
 * @brief Write a DTLS 1.3 ACK message body (RFC 9147, section 7).
 *
 * Emits @c RecordNumber @c record_numbers<0..2^16-1>: a 16-bit byte-count
 * prefix followed by @p count (epoch, sequence_number) pairs, each two 64-bit
 * big-endian values. This is the content of an @c ack
 * (@c R_TLS_CONTENT_TYPE_ACK) record; the caller frames and protects it.
 *
 * @param data  Destination buffer.
 * @param size  Capacity of @p data in bytes.
 * @param out   Out: bytes written (may be @c NULL).
 * @param nums  The record numbers to acknowledge.
 * @param count Number of entries in @p nums.
 * @return @c R_TLS_ERROR_OK, @c R_TLS_ERROR_INVAL, or @c R_TLS_ERROR_BUF_TOO_SMALL.
 */
R_API RTLSError r_dtls13_write_ack (rpointer data, rsize size, rsize * out,
    const RDtls13RecordNumber * nums, rsize count);

/**
 * @brief Parse a DTLS 1.3 ACK message body (RFC 9147, section 7).
 *
 * @param data  ACK body, starting at the 16-bit length prefix.
 * @param size  Bytes available in @p data.
 * @param nums  Out: parsed record numbers (may be @c NULL to only count).
 * @param count In/out: capacity of @p nums on entry, entries parsed on return.
 * @return @c R_TLS_ERROR_OK, @c R_TLS_ERROR_INVAL, @c R_TLS_ERROR_CORRUPT_RECORD
 *  on a malformed length, or @c R_TLS_ERROR_BUF_TOO_SMALL if @p nums is too small.
 */
R_API RTLSError r_dtls13_parse_ack (const ruint8 * data, rsize size,
    RDtls13RecordNumber * nums, rsize * count);

/**
 * @brief Write a TLS handshake record header into @p data.
 * @param data Destination buffer.
 * @param size Capacity of @p data in bytes.
 * @param out Out: bytes written.
 * @param ver Protocol version.
 * @param type Handshake message type.
 * @param len Handshake message body length.
 */
R_API RTLSError r_tls_write_handshake (rpointer data, rsize size,
    rsize * out, RTLSVersion ver, RTLSHandshakeType type, ruint16 len);
/**
 * @brief Write a DTLS handshake record header into @p data.
 * @param data Destination buffer.
 * @param size Capacity of @p data in bytes.
 * @param out Out: bytes written.
 * @param ver Protocol version.
 * @param type Handshake message type.
 * @param len Handshake message body length.
 * @param epoch DTLS epoch.
 * @param seqno DTLS record sequence number.
 * @param msgseq DTLS handshake message sequence.
 * @param foff Fragment offset.
 * @param flen Fragment length.
 */
R_API RTLSError r_dtls_write_handshake (rpointer data, rsize size,
    rsize * out, RTLSVersion ver, RTLSHandshakeType type, ruint16 len,
    ruint16 epoch, ruint64 seqno, ruint16 msgseq, ruint32 foff, ruint32 flen);
/** @brief Patch the body length of a previously written TLS handshake header. */
R_API RTLSError r_tls_update_handshake_len (rpointer data, rsize size, ruint16 len);
/**
 * @brief Patch the length / fragment fields of a written DTLS handshake header.
 * @param data Buffer holding the handshake header.
 * @param size Size of @p data in bytes.
 * @param len Handshake message body length.
 * @param foff Fragment offset.
 * @param flen Fragment length.
 */
R_API RTLSError r_dtls_update_handshake_len (rpointer data, rsize size, ruint16 len,
    ruint32 foff, ruint32 flen);

/**
 * @brief Generate a Hello @c random field using @c RPrng @p prng.
 * @return @c R_TLS_ERROR_OK, @c R_TLS_ERROR_INVAL on a @c NULL argument, or
 *  @c R_TLS_ERROR_HANDSHAKE_FAILURE if @p prng fails.
 */
R_API RTLSError r_tls_generate_hello_random (ruint8 random[R_TLS_HELLO_RANDOM_BYTES], RPrng * prng);
/**
 * @brief Write a ServerHello handshake message into @p data.
 * @param data Destination buffer.
 * @param size Capacity of @p data in bytes.
 * @param out Out: bytes written.
 * @param ver Selected protocol version.
 * @param srvrand Server random field.
 * @param sid Session ID, or @c NULL.
 * @param sidsize Session-ID length in bytes.
 * @param cs Selected cipher suite.
 * @param comp Selected compression method.
 */
R_API RTLSError r_tls_write_hs_server_hello (rpointer data, rsize size, rsize * out,
    RTLSVersion ver, const ruint8 srvrand[R_TLS_HELLO_RANDOM_BYTES],
    const ruint8 * sid, ruint8 sidsize,
    RTLSCipherSuite cs, RTLSCompressionMethod comp);
/** @brief DTLS alias for @ref r_tls_write_hs_server_hello. */
#define r_dtls_write_hs_server_hello r_tls_write_hs_server_hello
/**
 * @brief Write a ClientHello handshake message into @p data.
 * @param data Destination buffer.
 * @param size Capacity of @p data in bytes.
 * @param out Out: bytes written.
 * @param ver Offered protocol version; a DTLS version emits the cookie field.
 * @param clirand Client random field.
 * @param sid Session ID, or @c NULL.
 * @param sidsize Session-ID length in bytes.
 * @param cookie DTLS cookie, or @c NULL (DTLS only).
 * @param cookiesize DTLS cookie length in bytes.
 * @param cs Offered cipher suites (most-preferred first).
 * @param ncs Number of cipher suites in @p cs.
 * @param comp Offered compression method.
 */
R_API RTLSError r_tls_write_hs_client_hello (rpointer data, rsize size, rsize * out,
    RTLSVersion ver, const ruint8 clirand[R_TLS_HELLO_RANDOM_BYTES],
    const ruint8 * sid, ruint8 sidsize, const ruint8 * cookie, ruint8 cookiesize,
    const RTLSCipherSuite * cs, ruint16 ncs, RTLSCompressionMethod comp);
/** @brief DTLS alias for @ref r_tls_write_hs_client_hello (cookie field emitted). */
#define r_dtls_write_hs_client_hello r_tls_write_hs_client_hello
/**
 * @brief Write a NewSessionTicket handshake message into @p buf.
 * @param buf Destination buffer.
 * @param size Capacity of @p buf in bytes.
 * @param out Out: bytes written.
 * @param lifetime Ticket lifetime hint in seconds.
 * @param ticket Ticket bytes.
 * @param tsize Ticket length in bytes.
 */
R_API RTLSError r_tls_write_hs_new_session_ticket (rpointer buf, rsize size, rsize * out,
    ruint32 lifetime, const ruint8 * ticket, ruint16 tsize);
/** @brief DTLS alias for @ref r_tls_write_hs_new_session_ticket. */
#define r_dtls_write_hs_new_session_ticket r_tls_write_hs_new_session_ticket
/**
 * @brief Write a TLS 1.3 NewSessionTicket handshake-message body (RFC 8446 4.6.1).
 *
 * Emits @c ticket_lifetime, @c ticket_age_add, the @c ticket_nonce, the
 * @c ticket, and an @c Extension list carrying an @c early_data extension
 * (@c max_early_data_size) when @p max_early_data is non-zero, else empty. The
 * caller frames the handshake header and protects the record.
 * @param buf Destination buffer.
 * @param size Capacity of @p buf in bytes.
 * @param out Out: bytes written.
 * @param lifetime ticket_lifetime hint in seconds.
 * @param age_add ticket_age_add (random per ticket).
 * @param nonce ticket_nonce bytes; may be @c NULL when @p noncelen is 0.
 * @param noncelen ticket_nonce length, at most 255.
 * @param ticket Ticket bytes.
 * @param tsize Ticket length in bytes (1..65535).
 * @param max_early_data The 0-RTT @c max_early_data_size to advertise, or 0 to
 *  omit the @c early_data extension (no 0-RTT with this ticket).
 */
R_API RTLSError r_tls_write_hs_new_session_ticket13 (rpointer buf, rsize size, rsize * out,
    ruint32 lifetime, ruint32 age_add, const ruint8 * nonce, ruint8 noncelen,
    const ruint8 * ticket, ruint16 tsize, ruint32 max_early_data);

/**
 * @brief Write an EndOfEarlyData handshake-message body (RFC 8446, 4.5).
 *
 * The message has an empty body; this writes nothing and reports a zero length.
 * The caller frames the handshake header and protects the record (under the
 * client early-traffic key). Provided for symmetry so callers need not special-
 * case the empty body.
 * @param buf Destination buffer (unused; may be @c NULL).
 * @param size Capacity of @p buf in bytes.
 * @param out Out: bytes written (always 0).
 */
R_API RTLSError r_tls_write_hs_end_of_early_data (rpointer buf, rsize size,
    rsize * out);

/**
 * @brief Write a CertificateRequest handshake-message body into @p buf.
 * @param buf Destination buffer.
 * @param size Capacity of @p buf in bytes.
 * @param out Out: bytes written.
 * @param certtypes Accepted certificate types (@ref RTLSClientCertificateType).
 * @param ncerttypes Number of certificate types.
 * @param signschemes Accepted signature schemes (@ref RTLSSignatureScheme).
 * @param nsignschemes Number of signature schemes.
 * @param ca Concatenated accepted-CA distinguished names, or @c NULL.
 * @param casize Length of @p ca in bytes (0 for an empty CA list).
 */
R_API RTLSError r_tls_write_hs_certificate_request (rpointer buf, rsize size, rsize * out,
    const ruint8 * certtypes, ruint8 ncerttypes,
    const RTLSSignatureScheme * signschemes, ruint16 nsignschemes,
    const ruint8 * ca, ruint16 casize);
/** @brief DTLS alias for @ref r_tls_write_hs_certificate_request. */
#define r_dtls_write_hs_certificate_request r_tls_write_hs_certificate_request

/**
 * @brief Write a TLS 1.3 CertificateRequest body (RFC 8446, 4.3.2) into @p buf.
 *
 * Emits @p ctx as the @c certificate_request_context (non-empty for
 * post-handshake authentication) followed by an extension list holding the
 * mandatory @c signature_algorithms with @p signschemes.
 * @param buf Destination buffer.
 * @param size Capacity of @p buf in bytes.
 * @param out Out: bytes written.
 * @param ctx certificate_request_context bytes, or @c NULL when @p ctxlen is 0.
 * @param ctxlen Length of @p ctx in bytes.
 * @param signschemes Accepted signature schemes (@ref RTLSSignatureScheme).
 * @param nsignschemes Number of signature schemes.
 */
R_API RTLSError r_tls_write_hs_certificate_request13 (rpointer buf, rsize size, rsize * out,
    const ruint8 * ctx, ruint8 ctxlen,
    const RTLSSignatureScheme * signschemes, ruint16 nsignschemes);

/**
 * @brief Write a CertificateVerify handshake-message body into @p buf.
 * @param buf Destination buffer.
 * @param size Capacity of @p buf in bytes.
 * @param out Out: bytes written.
 * @param sigscheme Signature scheme of @p sig (@ref RTLSSignatureScheme).
 * @param sig Signature bytes.
 * @param sigsize Signature length in bytes.
 */
R_API RTLSError r_tls_write_hs_certificate_verify (rpointer buf, rsize size, rsize * out,
    RTLSSignatureScheme sigscheme, const ruint8 * sig, ruint16 sigsize);
/** @brief DTLS alias for @ref r_tls_write_hs_certificate_verify. */
#define r_dtls_write_hs_certificate_verify r_tls_write_hs_certificate_verify

/**
 * @brief Write a Certificate handshake-message body carrying a single
 * end-entity certificate (or an empty list when @p der is @c NULL).
 * @param buf Destination buffer.
 * @param size Capacity of @p buf in bytes.
 * @param out Out: bytes written.
 * @param der DER-encoded certificate, or @c NULL for an empty Certificate.
 * @param dersize Length of @p der in bytes.
 */
R_API RTLSError r_tls_write_hs_certificate (rpointer buf, rsize size, rsize * out,
    const ruint8 * der, rsize dersize);
/** @brief DTLS alias for @ref r_tls_write_hs_certificate. */
#define r_dtls_write_hs_certificate r_tls_write_hs_certificate

/**
 * @brief Write an EncryptedExtensions handshake-message body (RFC 8446, 4.3.1).
 * @param buf Destination buffer.
 * @param size Capacity of @p buf in bytes.
 * @param out Out: bytes written.
 * @param exts Concatenated extensions, or @c NULL for an empty list.
 * @param extslen Length of @p exts in bytes (0 for an empty list).
 */
R_API RTLSError r_tls_write_hs_encrypted_extensions (rpointer buf, rsize size,
    rsize * out, const ruint8 * exts, ruint16 extslen);

/**
 * @brief Write a TLS 1.3 Certificate handshake-message body (RFC 8446, 4.4.2).
 *
 * Emits @p ctx as the @c certificate_request_context (empty in the handshake,
 * echoed from the CertificateRequest for post-handshake authentication) and a
 * @c certificate_list of a single end-entity @p der entry, carrying @p leafexts
 * as the entry's @c Extension list (an empty list when @p leafexts is @c NULL,
 * or when @p der is @c NULL). Distinct from the 1.2 @ref r_tls_write_hs_certificate,
 * which has neither the context nor per-entry extensions.
 * @param buf Destination buffer.
 * @param size Capacity of @p buf in bytes.
 * @param out Out: bytes written.
 * @param ctx certificate_request_context bytes, or @c NULL when @p ctxlen is 0.
 * @param ctxlen Length of @p ctx in bytes.
 * @param der DER-encoded certificate, or @c NULL for an empty Certificate.
 * @param dersize Length of @p der in bytes.
 * @param leafexts Serialized Extension list for the leaf entry, or @c NULL.
 * @param leafextslen Length of @p leafexts in bytes.
 */
R_API RTLSError r_tls_write_hs_certificate13 (rpointer buf, rsize size, rsize * out,
    const ruint8 * ctx, ruint8 ctxlen,
    const ruint8 * der, rsize dersize, const ruint8 * leafexts, ruint16 leafextslen);

/**
 * @brief Write a Finished handshake-message body (RFC 8446, 4.4.4).
 *
 * The body is the @p verify_data verbatim (its length is the cipher-suite hash
 * length); the caller frames the handshake header.
 * @param buf Destination buffer.
 * @param size Capacity of @p buf in bytes.
 * @param out Out: bytes written.
 * @param verify_data The Finished verify_data.
 * @param vdlen Length of @p verify_data in bytes.
 */
R_API RTLSError r_tls_write_hs_finished (rpointer buf, rsize size, rsize * out,
    const ruint8 * verify_data, rsize vdlen);

/**
 * @brief Write an ECDHE ServerKeyExchange handshake-message body into @p buf.
 *
 * Emits the @c ServerECDHParams (a named-curve @c ECParameters plus the
 * server's ephemeral @c ECPoint) followed by the signature that covers
 * @c client_random || server_random || ECParameters || ECPoint.
 * @param buf Destination buffer.
 * @param size Capacity of @p buf in bytes.
 * @param out Out: bytes written.
 * @param curve_type EC curve type (typically @c R_TLS_EC_TYPE_NAMED_CURVE).
 * @param named_curve The named group (@ref RTLSSupportedGroup).
 * @param point The server's ephemeral public-point bytes.
 * @param pointlen Public-point length in bytes.
 * @param sigscheme Signature scheme of @p sig (@ref RTLSSignatureScheme).
 * @param sig The signature bytes.
 * @param sigsize Signature length in bytes.
 */
R_API RTLSError r_tls_write_hs_server_key_exchange_ecdhe (rpointer buf, rsize size,
    rsize * out, RTLSEcCurveType curve_type, RTLSSupportedGroup named_curve,
    const ruint8 * point, ruint8 pointlen,
    RTLSSignatureScheme sigscheme, const ruint8 * sig, ruint16 sigsize);
/** @brief DTLS alias for @ref r_tls_write_hs_server_key_exchange_ecdhe. */
#define r_dtls_write_hs_server_key_exchange_ecdhe r_tls_write_hs_server_key_exchange_ecdhe


/** @brief Write a TLS ChangeCipherSpec record into @p data. */
R_API RTLSError r_tls_write_change_cipher (rpointer data, rsize size,
    rsize * out, RTLSVersion ver);
/**
 * @brief Write a DTLS ChangeCipherSpec record into @p data.
 * @param data Destination buffer.
 * @param size Capacity of @p data in bytes.
 * @param out Out: bytes written.
 * @param ver Protocol version.
 * @param epoch DTLS epoch.
 * @param seqno DTLS record sequence number.
 */
R_API RTLSError r_dtls_write_change_cipher (rpointer data, rsize size,
    rsize * out, RTLSVersion ver, ruint16 epoch, ruint64 seqno);

/**
 * @brief Write a TLS application_data record (header + @p payload) into @p data.
 * @param data Destination buffer.
 * @param size Capacity of @p data in bytes.
 * @param out Out: bytes written.
 * @param ver Protocol version.
 * @param payload Application-data bytes to place in the record fragment.
 * @param plen Length of @p payload in bytes.
 */
R_API RTLSError r_tls_write_application_data (rpointer data, rsize size,
    rsize * out, RTLSVersion ver, const ruint8 * payload, rsize plen);
/**
 * @brief Write a DTLS application_data record (header + @p payload) into @p data.
 * @param data Destination buffer.
 * @param size Capacity of @p data in bytes.
 * @param out Out: bytes written.
 * @param ver Protocol version.
 * @param epoch DTLS epoch.
 * @param seqno DTLS record sequence number.
 * @param payload Application-data bytes to place in the record fragment.
 * @param plen Length of @p payload in bytes.
 */
R_API RTLSError r_dtls_write_application_data (rpointer data, rsize size,
    rsize * out, RTLSVersion ver, ruint16 epoch, ruint64 seqno,
    const ruint8 * payload, rsize plen);

/** @brief Write a TLS Alert record (@p level + @p type) into @p data. */
R_API RTLSError r_tls_write_alert (rpointer data, rsize size, rsize * out,
    RTLSVersion ver, RTLSAlertLevel level, RTLSAlertType type);
/**
 * @brief Write a DTLS Alert record into @p data.
 * @param data Destination buffer.
 * @param size Capacity of @p data in bytes.
 * @param out Out: bytes written.
 * @param ver Protocol version.
 * @param epoch DTLS epoch.
 * @param seqno DTLS record sequence number.
 * @param level Alert severity.
 * @param type Alert description.
 */
R_API RTLSError r_dtls_write_alert (rpointer data, rsize size, rsize * out,
    RTLSVersion ver, ruint16 epoch, ruint64 seqno,
    RTLSAlertLevel level, RTLSAlertType type);

R_END_DECLS

/** @} */

#endif /* __R_NET_PROTO_TLS_H__ */

