#include "config.h"
#include <rlib/rlib.h>

/* The OpenSSL backend has no MD2 and MD4, and keeps digest state outside
 * rlib's allocation. */
#ifdef R_CRYPTO_BACKEND_OPENSSL
#define R_MSG_DIGEST_TYPE_FIRST_AVAILABLE R_MSG_DIGEST_TYPE_MD5
#else
#define R_MSG_DIGEST_TYPE_FIRST_AVAILABLE R_MSG_DIGEST_TYPE_MD2
#include "wipewitness.h"
#endif

RTEST (rmsgdigest, type_string, R_TEST_TYPE_FAST)
{
  r_assert_cmpstr (r_msg_digest_type_string (R_MSG_DIGEST_TYPE_MD2), ==, "md2");
  r_assert_cmpstr (r_msg_digest_type_string (R_MSG_DIGEST_TYPE_MD4), ==, "md4");
  r_assert_cmpstr (r_msg_digest_type_string (R_MSG_DIGEST_TYPE_MD5), ==, "md5");
  r_assert_cmpstr (r_msg_digest_type_string (R_MSG_DIGEST_TYPE_SHA1), ==, "sha-1");
  r_assert_cmpstr (r_msg_digest_type_string (R_MSG_DIGEST_TYPE_SHA224), ==, "sha-224");
  r_assert_cmpstr (r_msg_digest_type_string (R_MSG_DIGEST_TYPE_SHA256), ==, "sha-256");
  r_assert_cmpstr (r_msg_digest_type_string (R_MSG_DIGEST_TYPE_SHA384), ==, "sha-384");
  r_assert_cmpstr (r_msg_digest_type_string (R_MSG_DIGEST_TYPE_SHA512), ==, "sha-512");
}
RTEST_END;

RTEST (rmsgdigest, type_from_str, R_TEST_TYPE_FAST)
{
  r_assert_cmpint (r_msg_digest_type_from_str (R_STR_WITH_SIZE_ARGS ("md2")),     ==, R_MSG_DIGEST_TYPE_MD2);
  r_assert_cmpint (r_msg_digest_type_from_str (R_STR_WITH_SIZE_ARGS ("md4")),     ==, R_MSG_DIGEST_TYPE_MD4);
  r_assert_cmpint (r_msg_digest_type_from_str (R_STR_WITH_SIZE_ARGS ("md5")),     ==, R_MSG_DIGEST_TYPE_MD5);
  r_assert_cmpint (r_msg_digest_type_from_str (R_STR_WITH_SIZE_ARGS ("sha-1")),   ==, R_MSG_DIGEST_TYPE_SHA1);
  r_assert_cmpint (r_msg_digest_type_from_str (R_STR_WITH_SIZE_ARGS ("sha-224")), ==, R_MSG_DIGEST_TYPE_SHA224);
  r_assert_cmpint (r_msg_digest_type_from_str (R_STR_WITH_SIZE_ARGS ("sha-256")), ==, R_MSG_DIGEST_TYPE_SHA256);
  r_assert_cmpint (r_msg_digest_type_from_str (R_STR_WITH_SIZE_ARGS ("sha-384")), ==, R_MSG_DIGEST_TYPE_SHA384);
  r_assert_cmpint (r_msg_digest_type_from_str (R_STR_WITH_SIZE_ARGS ("sha-512")), ==, R_MSG_DIGEST_TYPE_SHA512);

  r_assert_cmpint (r_msg_digest_type_from_str ("SHA-256", -1), ==, R_MSG_DIGEST_TYPE_SHA256);
  /* Only the start of a name, or more than it */
  r_assert_cmpint (r_msg_digest_type_from_str ("sha-2", -1), ==, R_MSG_DIGEST_TYPE_NONE);
  r_assert_cmpint (r_msg_digest_type_from_str ("sha-2567", -1), ==, R_MSG_DIGEST_TYPE_NONE);
  r_assert_cmpint (r_msg_digest_type_from_str ("", 0), ==, R_MSG_DIGEST_TYPE_NONE);
}
RTEST_END;

RTEST (rmsgdigest, md5, R_TEST_TYPE_FAST)
{
  RMsgDigest * md = r_msg_digest_new_md5 ();
  ruint8 data[32];
  rsize size;
  rchar * hex;

  r_assert_cmpuint (r_msg_digest_size (md),       ==, 128 / 8);
  r_assert_cmpuint (r_msg_digest_blocksize (md),  ==, 512 / 8);
  r_assert (r_msg_digest_update (md, "foobar", 6));
  r_assert (r_msg_digest_get_data (md, data, sizeof (data), &size));
  r_assert_cmpuint (size, ==, r_msg_digest_size (md));
  r_assert_cmpmem (data, ==,
      "\x38\x58\xf6\x22\x30\xac\x3c\x91\x5f\x30\x0c\x66\x43\x12\xc6\x3f", size);
  r_assert_cmpstr ((hex = r_msg_digest_get_hex (md)), ==,
      "3858f62230ac3c915f300c664312c63f");
  r_assert (r_msg_digest_update (md, "foobar", 6));

  r_assert (r_msg_digest_finish (md));
  r_assert (!r_msg_digest_update (md, "foobar", 6));

  r_free (hex);
  r_msg_digest_free (md);
}
RTEST_END;

#ifdef R_CRYPTO_BACKEND_OPENSSL
RTEST (rmsgdigest, md2_md4_not_available, R_TEST_TYPE_FAST)
{
  r_assert_cmpptr (r_msg_digest_new_md2 (), ==, NULL);
  r_assert_cmpptr (r_msg_digest_new_md4 (), ==, NULL);
  r_assert_cmpptr (r_msg_digest_new (R_MSG_DIGEST_TYPE_MD2), ==, NULL);
  r_assert_cmpptr (r_msg_digest_new (R_MSG_DIGEST_TYPE_MD4), ==, NULL);
}
RTEST_END;
#else
/* RFC 1319 Appendix A.5 test suite. */
static const struct { const rchar * in; const rchar * hex; } _md2_vectors[] = {
  { "", "8350e5a3e24c153df2275c9f80692773" },
  { "a", "32ec01ec4a6dac72c0ab96fb34c0b5d1" },
  { "abc", "da853b0d3f88d99b30283a69e6ded6bb" },
  { "message digest", "ab4f496bfb2a530b219ff33031fe06b0" },
  { "abcdefghijklmnopqrstuvwxyz", "4e8ddff3650292ab5a4108c3aa47940b" },
  { "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
    "da33def2a42df13975352846c30338cd" },
  { "1234567890123456789012345678901234567890"
    "1234567890123456789012345678901234567890",
    "d5976f79d83d3a0dc9806c3c66f3efd8" },
};

RTEST (rmsgdigest, md2, R_TEST_TYPE_FAST)
{
  RMsgDigest * md = r_msg_digest_new_md2 ();
  ruint8 data[32];
  rsize size;
  rchar * hex;

  r_assert_cmpuint (r_msg_digest_size (md),       ==, 128 / 8);
  r_assert_cmpuint (r_msg_digest_blocksize (md),  ==, 16);
  r_assert (r_msg_digest_update (md, "abc", 3));
  r_assert (r_msg_digest_get_data (md, data, sizeof (data), &size));
  r_assert_cmpuint (size, ==, r_msg_digest_size (md));
  r_assert_cmpmem (data, ==,
      "\xda\x85\x3b\x0d\x3f\x88\xd9\x9b\x30\x28\x3a\x69\xe6\xde\xd6\xbb", size);
  r_assert_cmpstr ((hex = r_msg_digest_get_hex (md)), ==,
      "da853b0d3f88d99b30283a69e6ded6bb");
  r_assert (r_msg_digest_update (md, "abc", 3));

  r_assert (r_msg_digest_finish (md));
  r_assert (!r_msg_digest_update (md, "abc", 3));

  r_free (hex);
  r_msg_digest_free (md);
}
RTEST_END;

RTEST (rmsgdigest, md2_rfc_vectors, R_TEST_TYPE_FAST)
{
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (_md2_vectors); i++) {
    RMsgDigest * md = r_msg_digest_new_md2 ();
    rchar * hex;

    r_assert (r_msg_digest_update (md, _md2_vectors[i].in,
          r_strlen (_md2_vectors[i].in)));
    r_assert_cmpstr ((hex = r_msg_digest_get_hex (md)), ==, _md2_vectors[i].hex);
    r_free (hex);
    r_msg_digest_free (md);
  }
}
RTEST_END;

/* RFC 1320 Appendix A.5 test suite. */
static const struct { const rchar * in; const rchar * hex; } _md4_vectors[] = {
  { "", "31d6cfe0d16ae931b73c59d7e0c089c0" },
  { "a", "bde52cb31de33e46245e05fbdbd6fb24" },
  { "abc", "a448017aaf21d8525fc10ae87aa6729d" },
  { "message digest", "d9130a8164549fe818874806e1c7014b" },
  { "abcdefghijklmnopqrstuvwxyz", "d79e1c308aa5bbcdeea8ed63df412da9" },
  { "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
    "043f8582f241db351ce627e153e7f0e4" },
  { "1234567890123456789012345678901234567890"
    "1234567890123456789012345678901234567890",
    "e33b4ddc9c38f2199c3e7b164fcc0536" },
};

RTEST (rmsgdigest, md4, R_TEST_TYPE_FAST)
{
  RMsgDigest * md = r_msg_digest_new_md4 ();
  ruint8 data[32];
  rsize size;
  rchar * hex;

  r_assert_cmpuint (r_msg_digest_size (md),       ==, 128 / 8);
  r_assert_cmpuint (r_msg_digest_blocksize (md),  ==, 512 / 8);
  r_assert (r_msg_digest_update (md, "abc", 3));
  r_assert (r_msg_digest_get_data (md, data, sizeof (data), &size));
  r_assert_cmpuint (size, ==, r_msg_digest_size (md));
  r_assert_cmpmem (data, ==,
      "\xa4\x48\x01\x7a\xaf\x21\xd8\x52\x5f\xc1\x0a\xe8\x7a\xa6\x72\x9d", size);
  r_assert_cmpstr ((hex = r_msg_digest_get_hex (md)), ==,
      "a448017aaf21d8525fc10ae87aa6729d");
  r_assert (r_msg_digest_update (md, "abc", 3));

  r_assert (r_msg_digest_finish (md));
  r_assert (!r_msg_digest_update (md, "abc", 3));

  r_free (hex);
  r_msg_digest_free (md);
}
RTEST_END;

RTEST (rmsgdigest, md4_rfc_vectors, R_TEST_TYPE_FAST)
{
  rsize i;

  for (i = 0; i < R_N_ELEMENTS (_md4_vectors); i++) {
    RMsgDigest * md = r_msg_digest_new_md4 ();
    rchar * hex;

    r_assert (r_msg_digest_update (md, _md4_vectors[i].in,
          r_strlen (_md4_vectors[i].in)));
    r_assert_cmpstr ((hex = r_msg_digest_get_hex (md)), ==, _md4_vectors[i].hex);
    r_free (hex);
    r_msg_digest_free (md);
  }
}
RTEST_END;
#endif

RTEST (rmsgdigest, sha1, R_TEST_TYPE_FAST)
{
  RMsgDigest * md = r_msg_digest_new_sha1 ();
  ruint8 data[32];
  rsize size;
  rchar * hex;

  r_assert_cmpuint (r_msg_digest_size (md),       ==, 160 / 8);
  r_assert_cmpuint (r_msg_digest_blocksize (md),  ==, 512 / 8);
  r_assert (r_msg_digest_update (md, "foobar", 6));
  r_assert (r_msg_digest_get_data (md, data, sizeof (data), &size));
  r_assert_cmpuint (size, ==, r_msg_digest_size (md));
  r_assert_cmpmem (data, ==,
      "\x88\x43\xd7\xf9\x24\x16\x21\x1d\xe9\xeb\xb9\x63\xff\x4c\xe2\x81\x25\x93\x28\x78", size);
  r_assert_cmpstr ((hex = r_msg_digest_get_hex (md)), ==,
      "8843d7f92416211de9ebb963ff4ce28125932878");
  r_free (hex);
  r_assert_cmpstr ((hex = r_msg_digest_get_hex_full (md, ":", 1)), ==,
      "88:43:d7:f9:24:16:21:1d:e9:eb:b9:63:ff:4c:e2:81:25:93:28:78");
  r_assert (r_msg_digest_update (md, "foobar", 6));

  r_assert (r_msg_digest_finish (md));
  r_assert (!r_msg_digest_update (md, "foobar", 6));

  r_free (hex);
  r_msg_digest_free (md);
}
RTEST_END;

RTEST (rmsgdigest, new_dispatch, R_TEST_TYPE_FAST)
{
  /* r_msg_digest_new must dispatch to every implemented digest, not
   * just MD5/SHA1/SHA256/SHA512. */
  RMsgDigest * md;

#ifndef R_CRYPTO_BACKEND_OPENSSL
  r_assert_cmpptr ((md = r_msg_digest_new (R_MSG_DIGEST_TYPE_MD2)), !=, NULL);
  r_assert_cmpuint (r_msg_digest_size (md), ==, 128 / 8);
  r_msg_digest_free (md);

  r_assert_cmpptr ((md = r_msg_digest_new (R_MSG_DIGEST_TYPE_MD4)), !=, NULL);
  r_assert_cmpuint (r_msg_digest_size (md), ==, 128 / 8);
  r_msg_digest_free (md);
#endif

  r_assert_cmpptr ((md = r_msg_digest_new (R_MSG_DIGEST_TYPE_SHA224)), !=, NULL);
  r_assert_cmpuint (r_msg_digest_size (md), ==, 224 / 8);
  r_msg_digest_free (md);

  r_assert_cmpptr ((md = r_msg_digest_new (R_MSG_DIGEST_TYPE_SHA384)), !=, NULL);
  r_assert_cmpuint (r_msg_digest_size (md), ==, 384 / 8);
  r_msg_digest_free (md);
}
RTEST_END;

RTEST (rmsgdigest, sha224, R_TEST_TYPE_FAST)
{
  RMsgDigest * md = r_msg_digest_new_sha224 ();
  ruint8 data[32];
  rsize size;
  rchar * hex;

  r_assert_cmpuint (r_msg_digest_size (md),       ==, 224 / 8);
  r_assert_cmpuint (r_msg_digest_blocksize (md),  ==, 512 / 8);
  r_assert (r_msg_digest_update (md, "foobar", 6));
  r_assert (r_msg_digest_get_data (md, data, sizeof (data), &size));
  r_assert_cmpuint (size, ==, r_msg_digest_size (md));
  r_assert_cmpmem (data, ==,
      "\xde\x76\xc3\xe5\x67\xfc\xa9\xd2\x46\xf5\xf8\xd3\xb2\xe7\x04\xa3\x8c\x3c\x5e\x25\x89\x88\xab\x52\x5f\x94\x1d\xb8", size);
  r_assert_cmpstr ((hex = r_msg_digest_get_hex (md)), ==,
      "de76c3e567fca9d246f5f8d3b2e704a38c3c5e258988ab525f941db8");
  r_free (hex);
  r_assert_cmpstr ((hex = r_msg_digest_get_hex_full (md, ":", 1)), ==,
      "de:76:c3:e5:67:fc:a9:d2:46:f5:f8:d3:b2:e7:04:a3:8c:3c:5e:25:89:88:ab:52:5f:94:1d:b8");
  r_assert (r_msg_digest_update (md, "foobar", 6));

  r_assert (r_msg_digest_finish (md));
  r_assert (!r_msg_digest_update (md, "foobar", 6));

  r_free (hex);
  r_msg_digest_free (md);
}
RTEST_END;

RTEST (rmsgdigest, sha256, R_TEST_TYPE_FAST)
{
  RMsgDigest * md = r_msg_digest_new_sha256 ();
  ruint8 data[32];
  rsize size;
  rchar * hex;

  r_assert_cmpuint (r_msg_digest_size (md),       ==, 256 / 8);
  r_assert_cmpuint (r_msg_digest_blocksize (md),  ==, 512 / 8);
  r_assert (r_msg_digest_update (md, "foobar", 6));
  r_assert (r_msg_digest_get_data (md, data, sizeof (data), &size));
  r_assert_cmpuint (size, ==, r_msg_digest_size (md));
  r_assert_cmpmem (data, ==,
      "\xc3\xab\x8f\xf1\x37\x20\xe8\xad\x90\x47\xdd\x39\x46\x6b\x3c\x89"
      "\x74\xe5\x92\xc2\xfa\x38\x3d\x4a\x39\x60\x71\x4c\xae\xf0\xc4\xf2", size);
  r_assert_cmpstr ((hex = r_msg_digest_get_hex (md)), ==,
      "c3ab8ff13720e8ad9047dd39466b3c8974e592c2fa383d4a3960714caef0c4f2");
  r_assert (r_msg_digest_update (md, "foobar", 6));

  r_assert (r_msg_digest_finish (md));
  r_assert (!r_msg_digest_update (md, "foobar", 6));

  r_free (hex);
  r_msg_digest_free (md);
}
RTEST_END;

RTEST (rmsgdigest, sha384, R_TEST_TYPE_FAST)
{
  RMsgDigest * md = r_msg_digest_new_sha384 ();
  ruint8 data[64];
  rsize size;
  rchar * hex;

  r_assert_cmpuint (r_msg_digest_size (md),       ==, 384 / 8);
  r_assert_cmpuint (r_msg_digest_blocksize (md),  ==, 1024 / 8);
  r_assert (r_msg_digest_update (md, "foobar", 6));
  r_assert (r_msg_digest_get_data (md, data, sizeof (data), &size));
  r_assert_cmpuint (size, ==, r_msg_digest_size (md));
  r_assert_cmpmem (data, ==,
      "\x3c\x9c\x30\xd9\xf6\x65\xe7\x4d\x51\x5c\x84\x29"
      "\x60\xd4\xa4\x51\xc8\x3a\x01\x25\xfd\x3d\xe7\x39"
      "\x2d\x7b\x37\x23\x1a\xf1\x0c\x72\xea\x58\xae\xdf"
      "\xcd\xf8\x9a\x57\x65\xbf\x90\x2a\xf9\x3e\xcf\x06", size);
  r_assert_cmpstr ((hex = r_msg_digest_get_hex (md)), ==,
      "3c9c30d9f665e74d515c842960d4a451c83a0125fd3de739"
      "2d7b37231af10c72ea58aedfcdf89a5765bf902af93ecf06");

  r_assert (r_msg_digest_update (md, "foobar", 6));

  r_assert (r_msg_digest_finish (md));
  r_assert (!r_msg_digest_update (md, "foobar", 6));

  r_free (hex);
  r_msg_digest_free (md);
}
RTEST_END;

RTEST (rmsgdigest, sha512, R_TEST_TYPE_FAST)
{
  RMsgDigest * md = r_msg_digest_new_sha512 ();
  ruint8 data[64];
  rsize size;
  rchar * hex;

  r_assert_cmpuint (r_msg_digest_size (md),       ==, 512 / 8);
  r_assert_cmpuint (r_msg_digest_blocksize (md),  ==, 1024 / 8);
  r_assert (r_msg_digest_update (md, "foobar", 6));
  r_assert (r_msg_digest_get_data (md, data, sizeof (data), &size));
  r_assert_cmpuint (size, ==, r_msg_digest_size (md));
  r_assert_cmpmem (data, ==,
      "\x0a\x50\x26\x1e\xbd\x1a\x39\x0f\xed\x2b\xf3\x26\xf2\x67\x3c\x14"
      "\x55\x82\xa6\x34\x2d\x52\x32\x04\x97\x3d\x02\x19\x33\x7f\x81\x61"
      "\x6a\x80\x69\xb0\x12\x58\x7c\xf5\x63\x5f\x69\x25\xf1\xb5\x6c\x36"
      "\x02\x30\xc1\x9b\x27\x35\x00\xee\x01\x3e\x03\x06\x01\xbf\x24\x25", size);
  r_assert_cmpstr ((hex = r_msg_digest_get_hex (md)), ==,
      "0a50261ebd1a390fed2bf326f2673c145582a6342d523204973d0219337f8161"
      "6a8069b012587cf5635f6925f1b56c360230c19b273500ee013e030601bf2425");
  r_assert (r_msg_digest_update (md, "foobar", 6));

  r_assert (r_msg_digest_finish (md));
  r_assert (!r_msg_digest_update (md, "foobar", 6));

  r_free (hex);
  r_msg_digest_free (md);
}
RTEST_END;

RTEST (rmsgdigest, md5_fill_block, R_TEST_TYPE_FAST)
{
  RMsgDigest * md = r_msg_digest_new_md5 ();
  ruint8 data[32];
  rsize i, size;
  rchar * hex;

  for (i = 0; i < r_msg_digest_blocksize (md); i += 8)
    r_assert (r_msg_digest_update (md, "foobar64", 8));
  r_assert (r_msg_digest_get_data (md, data, sizeof (data), &size));
  r_assert_cmpuint (size, ==, r_msg_digest_size (md));
  r_assert_cmpstr ((hex = r_msg_digest_get_hex (md)), ==,
      "57c58653b9d1fe7485d4754c24ae50ef");
  r_free (hex);
  r_msg_digest_free (md);
}
RTEST_END;

RTEST (rmsgdigest, sha1_fill_block, R_TEST_TYPE_FAST)
{
  RMsgDigest * md = r_msg_digest_new_sha1 ();
  ruint8 data[32];
  rsize i, size;
  rchar * hex;

  for (i = 0; i < r_msg_digest_blocksize (md); i += 8)
    r_assert (r_msg_digest_update (md, "foobar64", 8));
  r_assert (r_msg_digest_get_data (md, data, sizeof (data), &size));
  r_assert_cmpuint (size, ==, r_msg_digest_size (md));
  r_assert_cmpstr ((hex = r_msg_digest_get_hex (md)), ==,
      "44ad860c45a831da1edf9ceb0d3c259d52efe68e");
  r_free (hex);
  r_msg_digest_free (md);
}
RTEST_END;

RTEST (rmsgdigest, sha256_fill_block, R_TEST_TYPE_FAST)
{
  RMsgDigest * md = r_msg_digest_new_sha256 ();
  ruint8 data[32];
  rsize i, size;
  rchar * hex;

  for (i = 0; i < r_msg_digest_blocksize (md); i += 8)
    r_assert (r_msg_digest_update (md, "foobar64", 8));
  r_assert (r_msg_digest_get_data (md, data, sizeof (data), &size));
  r_assert_cmpuint (size, ==, r_msg_digest_size (md));
  r_assert_cmpstr ((hex = r_msg_digest_get_hex (md)), ==,
      "c937e19346c302d51371e5df65cea11ed71c6f58678adc27fe1a55ace8167aa6");
  r_free (hex);
  r_msg_digest_free (md);
}
RTEST_END;

RTEST (rmsgdigest, sha512_fill_block, R_TEST_TYPE_FAST)
{
  RMsgDigest * md = r_msg_digest_new_sha512 ();
  ruint8 data[64];
  rsize i, size;
  rchar * hex;

  for (i = 0; i < r_msg_digest_blocksize (md); i += 8)
    r_assert (r_msg_digest_update (md, "foobar64", 8));
  r_assert (r_msg_digest_get_data (md, data, sizeof (data), &size));
  r_assert_cmpuint (size, ==, r_msg_digest_size (md));
  r_assert_cmpstr ((hex = r_msg_digest_get_hex (md)), ==,
      "265927b8379557541f940d2dd259ee89a55381804514b758be3dab33f981e8389"
      "27e08ffc73ae538d581b65a2eb706459817ff51172742a9e1cf832b0727cc66");
  r_free (hex);
  r_msg_digest_free (md);
}
RTEST_END;

RTEST (rmsgdigest, get_data_mid_stream_keeps_state, R_TEST_TYPE_FAST)
{
  RMsgDigestType type;

  for (type = R_MSG_DIGEST_TYPE_FIRST_AVAILABLE; type <= R_MSG_DIGEST_TYPE_SHA512; type++) {
    RMsgDigest * md, * oneshot;
    ruint8 mid[64], a[64], b[64];
    rsize midsize, asize, bsize;

    r_assert_cmpptr ((md = r_msg_digest_new (type)), !=, NULL);
    r_assert_cmpptr ((oneshot = r_msg_digest_new (type)), !=, NULL);

    r_assert (r_msg_digest_update (md, "foo", 3));
    r_assert (r_msg_digest_get_data (md, mid, sizeof (mid), &midsize));
    r_assert (r_msg_digest_update (md, "bar", 3));
    r_assert (r_msg_digest_get_data (md, a, sizeof (a), &asize));

    r_assert (r_msg_digest_update (oneshot, "foobar", 6));
    r_assert (r_msg_digest_finish (oneshot));
    r_assert (r_msg_digest_get_data (oneshot, b, sizeof (b), &bsize));

    r_assert_cmpuint (asize, ==, bsize);
    r_assert_cmpmem (a, ==, b, asize);
    r_assert_cmpmem (mid, !=, a, midsize);

    r_msg_digest_free (oneshot);
    r_msg_digest_free (md);
  }
}
RTEST_END;

RTEST (rmsgdigest, update_null_and_reset, R_TEST_TYPE_FAST)
{
  RMsgDigestType type;

  for (type = R_MSG_DIGEST_TYPE_FIRST_AVAILABLE; type < R_MSG_DIGEST_TYPE_COUNT; type++) {
    RMsgDigest * md, * oneshot;
    ruint8 a[64], b[64];

    r_assert_cmpptr ((md = r_msg_digest_new (type)), !=, NULL);
    r_assert_cmpptr ((oneshot = r_msg_digest_new (type)), !=, NULL);
    r_assert (!r_msg_digest_update (md, NULL, 5));
    r_assert (!r_msg_digest_update (md, NULL, 0));

    r_assert (r_msg_digest_update (md, "foo", 3));
    r_assert (r_msg_digest_finish (md));
    r_msg_digest_reset (md);
    r_assert (r_msg_digest_update (md, "bar", 3));
    r_assert (r_msg_digest_update (oneshot, "bar", 3));

    if (type == R_MSG_DIGEST_TYPE_SHAKE256) {
      r_assert (r_msg_digest_squeeze (md, a, sizeof (a)));
      r_assert (r_msg_digest_squeeze (oneshot, b, sizeof (b)));
      r_assert_cmpmem (a, ==, b, sizeof (a));
    } else {
      rsize asize, bsize;
      r_assert (r_msg_digest_get_data (md, a, sizeof (a), &asize));
      r_assert (r_msg_digest_get_data (oneshot, b, sizeof (b), &bsize));
      r_assert_cmpuint (asize, ==, bsize);
      r_assert_cmpmem (a, ==, b, asize);
    }

    r_msg_digest_free (oneshot);
    r_msg_digest_free (md);
  }
}
RTEST_END;

static const struct {
  RMsgDigestType type;
  rsize len;
  const rchar * hex;
} _sha512_pad_vectors[] = {
  { R_MSG_DIGEST_TYPE_SHA384, 112, "187d4e07cb306103c69967bf544d0dfbe9042577599c73c330abc0cb64c61236d5ed565ee19119d8c31779a38f791fcd" },
  { R_MSG_DIGEST_TYPE_SHA384, 119, "c2fbb1911d6889e3db556b482236ab82f3c736f00a22c088641a09fdbbca27e3f1e3b6235bad20aee1ca083c76ac590c" },
  { R_MSG_DIGEST_TYPE_SHA384, 120, "ca2f7755efa04d43651f9bcb466044511102e472c2a3981c836b487ee4508ca8461f8c396653123400762de4d6d17e63" },
  { R_MSG_DIGEST_TYPE_SHA384, 240, "4d86957beab348a29180f02d02564ac1d32f5b4c217ece2b038f7c184f0cafc8c8e438eb82aa03796170e0a7ce8c0675" },
  { R_MSG_DIGEST_TYPE_SHA512, 112, "c01d080efd492776a1c43bd23dd99d0a2e626d481e16782e75d54c2503b5dc32bd05f0f1ba33e568b88fd2d970929b719ecbb152f58f130a407c8830604b70ca" },
  { R_MSG_DIGEST_TYPE_SHA512, 119, "130396a75cb483f2eee8c56d8a668bb3d2641f5243212c0bee2bd33da096ad9eb8179fe18f9eaacf76e09fae9de4c3f14ba13341e345be05bf76c182cc3468cb" },
  { R_MSG_DIGEST_TYPE_SHA512, 120, "f241de612b01aa2fa3cf01531d2a8e5e17fc761dfd48a704a834a47f57d6eade7804ecc39be42fdef16ec6adeaf7c01c2fd0c4cc97d3860907cfa4a3b36d0c05" },
  { R_MSG_DIGEST_TYPE_SHA512, 240, "4c296d90c61052a62ffb1dd196f1b7b09373b1f93e71836baebf89690546b7595684dbe9467a8e484fa0d1094272b4344a7c24f5fee8daedeb0bf549c985ab5f" },
};

/* Messages of 'a' whose final block leaves 112..119 bytes need a second
 * padding block, since the SHA-384/512 length field is 16 bytes. */
RTEST (rmsgdigest, sha512_pad_length_field, R_TEST_TYPE_FAST)
{
  ruint8 msg[240];
  rsize i;

  r_memset (msg, 'a', sizeof (msg));
  for (i = 0; i < R_N_ELEMENTS (_sha512_pad_vectors); i++) {
    RMsgDigest * md;
    rchar * hex;

    r_assert_cmpptr ((md = r_msg_digest_new (_sha512_pad_vectors[i].type)), !=, NULL);
    r_assert (r_msg_digest_update (md, msg, _sha512_pad_vectors[i].len));
    r_assert_cmpstr ((hex = r_msg_digest_get_hex (md)), ==, _sha512_pad_vectors[i].hex);
    r_free (hex);
    r_msg_digest_free (md);
  }
}
RTEST_END;

#ifndef R_CRYPTO_BACKEND_OPENSSL
RTEST (rmsgdigest, free_wipes_state, R_TEST_TYPE_FAST)
{
  /* Sentinel-tagged input shorter than the MD4 block: with no
   * finalise call the trailing per-algorithm partial-block buffer
   * still holds the raw input bytes verbatim. r_msg_digest_free
   * must wipe the whole md (mdsize covers the trailing state)
   * before r_free, or the sentinel survives in the freed pile. */
  static const ruint8 sentinel[24] = {
    0xCA, 0xFE, 0xBA, 0xBE, 0xDE, 0xAD, 0xBE, 0xEF,
    0xFE, 0xED, 0xFA, 0xCE, 0xBA, 0xAD, 0xF0, 0x0D,
    0x13, 0x37, 0xC0, 0xDE, 0xB1, 0x05, 0xF0, 0x0D
  };
  RMsgDigest * md;

  r_wipe_witness_install ();
  r_assert_cmpptr ((md = r_msg_digest_new (R_MSG_DIGEST_TYPE_MD4)), !=, NULL);
  r_assert (r_msg_digest_update (md, sentinel, sizeof (sentinel)));
  r_msg_digest_free (md);
  r_wipe_witness_uninstall ();

  r_assert (!r_wipe_witness_freed_contains (sentinel, sizeof (sentinel)));
}
RTEST_END;
#endif


/* ---- SHAKE256 (FIPS 202 §6.2). ---- */

/* NIST CAVP / FIPS 202 published vectors. The 32-byte output of the
 * empty message and the absorbing-rate boundary test are the two
 * standard short cases the IETF and FIPS-202 examples publish. */

RTEST (rmsgdigest, shake256_empty_32, R_TEST_TYPE_FAST)
{
  /* SHAKE256("", 32) = 46b9dd2b0ba88d13233b3feb743eeb243fcd52ea
   * 62b81b82b50c27646ed5762f */
  RMsgDigest * md;
  ruint8 out[32];
  static const ruint8 expected[32] = {
    0x46, 0xb9, 0xdd, 0x2b, 0x0b, 0xa8, 0x8d, 0x13,
    0x23, 0x3b, 0x3f, 0xeb, 0x74, 0x3e, 0xeb, 0x24,
    0x3f, 0xcd, 0x52, 0xea, 0x62, 0xb8, 0x1b, 0x82,
    0xb5, 0x0c, 0x27, 0x64, 0x6e, 0xd5, 0x76, 0x2f,
  };

  r_assert_cmpptr ((md = r_msg_digest_new_shake256 ()), !=, NULL);
  r_assert (r_msg_digest_squeeze (md, out, sizeof (out)));
  r_assert_cmpmem (out, ==, expected, sizeof (out));
  r_msg_digest_free (md);
}
RTEST_END;

RTEST (rmsgdigest, shake256_empty_64, R_TEST_TYPE_FAST)
{
  /* Extending the empty-message squeeze to 64 bytes - tests
   * permute-between-blocks on the squeeze side. */
  RMsgDigest * md;
  ruint8 out[64];
  static const ruint8 expected[64] = {
    0x46, 0xb9, 0xdd, 0x2b, 0x0b, 0xa8, 0x8d, 0x13,
    0x23, 0x3b, 0x3f, 0xeb, 0x74, 0x3e, 0xeb, 0x24,
    0x3f, 0xcd, 0x52, 0xea, 0x62, 0xb8, 0x1b, 0x82,
    0xb5, 0x0c, 0x27, 0x64, 0x6e, 0xd5, 0x76, 0x2f,
    0xd7, 0x5d, 0xc4, 0xdd, 0xd8, 0xc0, 0xf2, 0x00,
    0xcb, 0x05, 0x01, 0x9d, 0x67, 0xb5, 0x92, 0xf6,
    0xfc, 0x82, 0x1c, 0x49, 0x47, 0x9a, 0xb4, 0x86,
    0x40, 0x29, 0x2e, 0xac, 0xb3, 0xb7, 0xc4, 0xbe,
  };

  r_assert_cmpptr ((md = r_msg_digest_new_shake256 ()), !=, NULL);
  r_assert (r_msg_digest_squeeze (md, out, sizeof (out)));
  r_assert_cmpmem (out, ==, expected, sizeof (out));
  r_msg_digest_free (md);
}
RTEST_END;

RTEST (rmsgdigest, shake256_abc_64, R_TEST_TYPE_FAST)
{
  /* SHAKE256("abc", 64) - one of the standard "abc" KATs from the
   * Keccak team's reference implementation. */
  RMsgDigest * md;
  ruint8 out[64];
  static const ruint8 expected[64] = {
    0x48, 0x33, 0x66, 0x60, 0x13, 0x60, 0xa8, 0x77,
    0x1c, 0x68, 0x63, 0x08, 0x0c, 0xc4, 0x11, 0x4d,
    0x8d, 0xb4, 0x45, 0x30, 0xf8, 0xf1, 0xe1, 0xee,
    0x4f, 0x94, 0xea, 0x37, 0xe7, 0x8b, 0x57, 0x39,
    0xd5, 0xa1, 0x5b, 0xef, 0x18, 0x6a, 0x53, 0x86,
    0xc7, 0x57, 0x44, 0xc0, 0x52, 0x7e, 0x1f, 0xaa,
    0x9f, 0x87, 0x26, 0xe4, 0x62, 0xa1, 0x2a, 0x4f,
    0xeb, 0x06, 0xbd, 0x88, 0x01, 0xe7, 0x51, 0xe4,
  };

  r_assert_cmpptr ((md = r_msg_digest_new_shake256 ()), !=, NULL);
  r_assert (r_msg_digest_update (md, "abc", 3));
  r_assert (r_msg_digest_squeeze (md, out, sizeof (out)));
  r_assert_cmpmem (out, ==, expected, sizeof (out));
  r_msg_digest_free (md);
}
RTEST_END;

RTEST (rmsgdigest, shake256_long_msg_across_rate, R_TEST_TYPE_FAST)
{
  /* Message length 200 bytes of 0xA3 - longer than the 136-byte
   * rate, so this exercises the absorb-side permute-between-blocks
   * path. Expected output truncated to 32 bytes per the FIPS 202
   * Intermediate Values document for SHAKE256. */
  RMsgDigest * md;
  ruint8 msg[200];
  ruint8 out[32];
  static const ruint8 expected[32] = {
    0xcd, 0x8a, 0x92, 0x0e, 0xd1, 0x41, 0xaa, 0x04,
    0x07, 0xa2, 0x2d, 0x59, 0x28, 0x86, 0x52, 0xe9,
    0xd9, 0xf1, 0xa7, 0xee, 0x0c, 0x1e, 0x7c, 0x1c,
    0xa6, 0x99, 0x42, 0x4d, 0xa8, 0x4a, 0x90, 0x4d,
  };
  rsize i;

  for (i = 0; i < sizeof (msg); i++) msg[i] = 0xA3;
  r_assert_cmpptr ((md = r_msg_digest_new_shake256 ()), !=, NULL);
  r_assert (r_msg_digest_update (md, msg, sizeof (msg)));
  r_assert (r_msg_digest_squeeze (md, out, sizeof (out)));
  r_assert_cmpmem (out, ==, expected, sizeof (out));
  r_msg_digest_free (md);
}
RTEST_END;

RTEST (rmsgdigest, shake256_multi_squeeze_concat, R_TEST_TYPE_FAST)
{
  /* Squeezing n + m bytes in two calls must produce the same byte
   * sequence as a single n+m squeeze. Exercises the cross-rate
   * cursor on the squeeze side. */
  RMsgDigest * a, * b;
  ruint8 single[200], split[200];

  r_assert_cmpptr ((a = r_msg_digest_new_shake256 ()), !=, NULL);
  r_assert (r_msg_digest_update (a, "abc", 3));
  r_assert (r_msg_digest_squeeze (a, single, sizeof (single)));
  r_msg_digest_free (a);

  r_assert_cmpptr ((b = r_msg_digest_new_shake256 ()), !=, NULL);
  r_assert (r_msg_digest_update (b, "abc", 3));
  r_assert (r_msg_digest_squeeze (b, split, 17));
  r_assert (r_msg_digest_squeeze (b, split + 17, 120));
  r_assert (r_msg_digest_squeeze (b, split + 137, sizeof (split) - 137));
  r_assert_cmpmem (split, ==, single, sizeof (single));
  r_msg_digest_free (b);
}
RTEST_END;

RTEST (rmsgdigest, shake256_get_data_rejected, R_TEST_TYPE_FAST)
{
  /* The fixed-output get_data entry point doesn't apply to XOFs;
   * caller must use _squeeze. */
  RMsgDigest * md;
  ruint8 buf[32];
  rsize out_size;

  r_assert_cmpptr ((md = r_msg_digest_new_shake256 ()), !=, NULL);
  r_assert (!r_msg_digest_get_data (md, buf, sizeof (buf), &out_size));
  r_msg_digest_free (md);
}
RTEST_END;

RTEST (rmsgdigest, shake256_squeeze_rejected_for_sha256, R_TEST_TYPE_FAST)
{
  /* Inverse: squeeze() must reject fixed-output digests. */
  RMsgDigest * md;
  ruint8 buf[32];

  r_assert_cmpptr ((md = r_msg_digest_new_sha256 ()), !=, NULL);
  r_assert (!r_msg_digest_squeeze (md, buf, sizeof (buf)));
  r_msg_digest_free (md);
}
RTEST_END;

RTEST (rmsgdigest, shake256_type_metadata, R_TEST_TYPE_FAST)
{
  RMsgDigest * md;

  r_assert_cmpuint (r_msg_digest_type_size (R_MSG_DIGEST_TYPE_SHAKE256), ==, 0);
  r_assert_cmpuint (r_msg_digest_type_blocksize (R_MSG_DIGEST_TYPE_SHAKE256),
      ==, 136);
  r_assert_cmpstr (r_msg_digest_type_string (R_MSG_DIGEST_TYPE_SHAKE256),
      ==, "shake256");
  r_assert_cmpint (r_msg_digest_type_from_str ("shake256", -1),
      ==, R_MSG_DIGEST_TYPE_SHAKE256);

  /* type-dispatched constructor too. */
  r_assert_cmpptr ((md = r_msg_digest_new (R_MSG_DIGEST_TYPE_SHAKE256)),
      !=, NULL);
  r_assert_cmpuint (r_msg_digest_size (md), ==, 0);
  r_assert_cmpuint (r_msg_digest_blocksize (md), ==, 136);
  r_msg_digest_free (md);
}
RTEST_END;
