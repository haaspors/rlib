#include <rlib/rcrypto.h>

/* RFC 7748 §6.1 X25519 Diffie-Hellman vectors. */
static const ruint8 x25519_alice_priv[32] = {
  0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72,
  0x51, 0xb2, 0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a,
  0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a
};
static const ruint8 x25519_alice_pub[32] = {
  0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc,
  0xb4, 0x3e, 0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4,
  0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a
};
static const ruint8 x25519_bob_priv[32] = {
  0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b, 0x79, 0xe1, 0x7f, 0x8b,
  0x83, 0x80, 0x0e, 0xe6, 0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd,
  0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88, 0xe0, 0xeb
};
static const ruint8 x25519_bob_pub[32] = {
  0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61, 0xc2,
  0xec, 0xe4, 0x35, 0x37, 0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d,
  0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b, 0x4f
};
static const ruint8 x25519_shared[32] = {
  0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1, 0x72, 0x8e, 0x3b, 0xf4,
  0x80, 0x35, 0x0f, 0x25, 0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1, 0x9e, 0x33,
  0x76, 0xf0, 0x9b, 0x3c, 0x1e, 0x16, 0x17, 0x42
};

/* RFC 7748 §6.2 X448 vectors. */
static const ruint8 x448_alice_priv[56] = {
  0x9a, 0x8f, 0x49, 0x25, 0xd1, 0x51, 0x9f, 0x57, 0x75, 0xcf, 0x46, 0xb0,
  0x4b, 0x58, 0x00, 0xd4, 0xee, 0x9e, 0xe8, 0xba, 0xe8, 0xbc, 0x55, 0x65,
  0xd4, 0x98, 0xc2, 0x8d, 0xd9, 0xc9, 0xba, 0xf5, 0x74, 0xa9, 0x41, 0x97,
  0x44, 0x89, 0x73, 0x91, 0x00, 0x63, 0x82, 0xa6, 0xf1, 0x27, 0xab, 0x1d,
  0x9a, 0xc2, 0xd8, 0xc0, 0xa5, 0x98, 0x72, 0x6b
};
static const ruint8 x448_alice_pub[56] = {
  0x9b, 0x08, 0xf7, 0xcc, 0x31, 0xb7, 0xe3, 0xe6, 0x7d, 0x22, 0xd5, 0xae,
  0xa1, 0x21, 0x07, 0x4a, 0x27, 0x3b, 0xd2, 0xb8, 0x3d, 0xe0, 0x9c, 0x63,
  0xfa, 0xa7, 0x3d, 0x2c, 0x22, 0xc5, 0xd9, 0xbb, 0xc8, 0x36, 0x64, 0x72,
  0x41, 0xd9, 0x53, 0xd4, 0x0c, 0x5b, 0x12, 0xda, 0x88, 0x12, 0x0d, 0x53,
  0x17, 0x7f, 0x80, 0xe5, 0x32, 0xc4, 0x1f, 0xa0
};
static const ruint8 x448_bob_priv[56] = {
  0x1c, 0x30, 0x6a, 0x7a, 0xc2, 0xa0, 0xe2, 0xe0, 0x99, 0x0b, 0x29, 0x44,
  0x70, 0xcb, 0xa3, 0x39, 0xe6, 0x45, 0x37, 0x72, 0xb0, 0x75, 0x81, 0x1d,
  0x8f, 0xad, 0x0d, 0x1d, 0x69, 0x27, 0xc1, 0x20, 0xbb, 0x5e, 0xe8, 0x97,
  0x2b, 0x0d, 0x3e, 0x21, 0x37, 0x4c, 0x9c, 0x92, 0x1b, 0x09, 0xd1, 0xb0,
  0x36, 0x6f, 0x10, 0xb6, 0x51, 0x73, 0x99, 0x2d
};
static const ruint8 x448_bob_pub[56] = {
  0x3e, 0xb7, 0xa8, 0x29, 0xb0, 0xcd, 0x20, 0xf5, 0xbc, 0xfc, 0x0b, 0x59,
  0x9b, 0x6f, 0xec, 0xcf, 0x6d, 0xa4, 0x62, 0x71, 0x07, 0xbd, 0xb0, 0xd4,
  0xf3, 0x45, 0xb4, 0x30, 0x27, 0xd8, 0xb9, 0x72, 0xfc, 0x3e, 0x34, 0xfb,
  0x42, 0x32, 0xa1, 0x3c, 0xa7, 0x06, 0xdc, 0xb5, 0x7a, 0xec, 0x3d, 0xae,
  0x07, 0xbd, 0xc1, 0xc6, 0x7b, 0xf3, 0x36, 0x09
};
static const ruint8 x448_shared[56] = {
  0x07, 0xff, 0xf4, 0x18, 0x1a, 0xc6, 0xcc, 0x95, 0xec, 0x1c, 0x16, 0xa9,
  0x4a, 0x0f, 0x74, 0xd1, 0x2d, 0xa2, 0x32, 0xce, 0x40, 0xa7, 0x75, 0x52,
  0x28, 0x1d, 0x28, 0x2b, 0xb6, 0x0c, 0x0b, 0x56, 0xfd, 0x24, 0x64, 0xc3,
  0x35, 0x54, 0x39, 0x36, 0x52, 0x1c, 0x24, 0x40, 0x30, 0x85, 0xd5, 0x9a,
  0x44, 0x9a, 0x50, 0x37, 0x51, 0x4a, 0x87, 0x9d
};

RTEST (rxdh, x25519_dh_rfc7748, RTEST_FAST)
{
  RCryptoKey * alice = r_xdh_priv_key_new (R_ECURVE_ID_X25519,
      x25519_alice_pub, sizeof (x25519_alice_pub),
      x25519_alice_priv, sizeof (x25519_alice_priv));
  RCryptoKey * bob = r_xdh_priv_key_new (R_ECURVE_ID_X25519,
      x25519_bob_pub, sizeof (x25519_bob_pub),
      x25519_bob_priv, sizeof (x25519_bob_priv));
  RCryptoKey * alice_pub = r_xdh_pub_key_new (R_ECURVE_ID_X25519,
      x25519_alice_pub, sizeof (x25519_alice_pub));
  RCryptoKey * bob_pub = r_xdh_pub_key_new (R_ECURVE_ID_X25519,
      x25519_bob_pub, sizeof (x25519_bob_pub));
  ruint8 shared_a[32], shared_b[32];
  rsize sa = sizeof (shared_a), sb = sizeof (shared_b);

  r_assert_cmpptr (alice, !=, NULL);
  r_assert_cmpptr (bob, !=, NULL);
  r_assert_cmpptr (alice_pub, !=, NULL);
  r_assert_cmpptr (bob_pub, !=, NULL);

  r_assert_cmpint (r_xdh_compute_shared (alice, bob_pub, shared_a, &sa),
      ==, R_CRYPTO_OK);
  r_assert_cmpuint (sa, ==, 32);
  r_assert_cmpmem (shared_a, ==, x25519_shared, 32);

  r_assert_cmpint (r_xdh_compute_shared (bob, alice_pub, shared_b, &sb),
      ==, R_CRYPTO_OK);
  r_assert_cmpuint (sb, ==, 32);
  r_assert_cmpmem (shared_b, ==, x25519_shared, 32);

  r_crypto_key_unref (alice);
  r_crypto_key_unref (bob);
  r_crypto_key_unref (alice_pub);
  r_crypto_key_unref (bob_pub);
}
RTEST_END;

RTEST (rxdh, x448_dh_rfc7748, RTEST_FAST)
{
  RCryptoKey * alice = r_xdh_priv_key_new (R_ECURVE_ID_X448,
      x448_alice_pub, sizeof (x448_alice_pub),
      x448_alice_priv, sizeof (x448_alice_priv));
  RCryptoKey * bob = r_xdh_priv_key_new (R_ECURVE_ID_X448,
      x448_bob_pub, sizeof (x448_bob_pub),
      x448_bob_priv, sizeof (x448_bob_priv));
  RCryptoKey * alice_pub = r_xdh_pub_key_new (R_ECURVE_ID_X448,
      x448_alice_pub, sizeof (x448_alice_pub));
  RCryptoKey * bob_pub = r_xdh_pub_key_new (R_ECURVE_ID_X448,
      x448_bob_pub, sizeof (x448_bob_pub));
  ruint8 shared_a[56], shared_b[56];
  rsize sa = sizeof (shared_a), sb = sizeof (shared_b);

  r_assert_cmpptr (alice, !=, NULL);
  r_assert_cmpptr (bob, !=, NULL);
  r_assert_cmpptr (alice_pub, !=, NULL);
  r_assert_cmpptr (bob_pub, !=, NULL);

  r_assert_cmpint (r_xdh_compute_shared (alice, bob_pub, shared_a, &sa),
      ==, R_CRYPTO_OK);
  r_assert_cmpuint (sa, ==, 56);
  r_assert_cmpmem (shared_a, ==, x448_shared, 56);

  r_assert_cmpint (r_xdh_compute_shared (bob, alice_pub, shared_b, &sb),
      ==, R_CRYPTO_OK);
  r_assert_cmpuint (sb, ==, 56);
  r_assert_cmpmem (shared_b, ==, x448_shared, 56);

  r_crypto_key_unref (alice);
  r_crypto_key_unref (bob);
  r_crypto_key_unref (alice_pub);
  r_crypto_key_unref (bob_pub);
}
RTEST_END;

RTEST (rxdh, key_metadata, RTEST_FAST)
{
  RCryptoKey * key = r_xdh_pub_key_new (R_ECURVE_ID_X25519,
      x25519_alice_pub, sizeof (x25519_alice_pub));
  const ruint8 * u = NULL;
  rsize usize = 0;

  r_assert_cmpptr (key, !=, NULL);
  r_assert_cmpint (r_xdh_key_get_curve (key), ==, R_ECURVE_ID_X25519);
  r_assert_cmpint (r_crypto_key_get_algo (key), ==, R_CRYPTO_ALGO_XDH);
  r_assert_cmpstr (r_crypto_key_get_strtype (key), ==, R_XDH_STR);
  r_assert_cmpint (r_crypto_key_get_type (key), ==, R_CRYPTO_PUBLIC_KEY);
  r_assert (r_xdh_key_get_pub_u (key, &u, &usize));
  r_assert_cmpuint (usize, ==, 32);
  r_assert_cmpmem (u, ==, x25519_alice_pub, 32);
  r_crypto_key_unref (key);
}
RTEST_END;

RTEST (rxdh, ctor_rejects_bad_inputs, RTEST_FAST)
{
  /* Bad curve id. */
  r_assert_cmpptr (r_xdh_pub_key_new (R_ECURVE_ID_SECP256R1,
        x25519_alice_pub, 32), ==, NULL);
  r_assert_cmpptr (r_xdh_priv_key_new_gen (R_ECURVE_ID_NONE, NULL), ==, NULL);

  /* Wrong size for the curve. */
  r_assert_cmpptr (r_xdh_pub_key_new (R_ECURVE_ID_X25519,
        x25519_alice_pub, 31), ==, NULL);
  r_assert_cmpptr (r_xdh_pub_key_new (R_ECURVE_ID_X448,
        x448_alice_pub, 32), ==, NULL);
  r_assert_cmpptr (r_xdh_priv_key_new (R_ECURVE_ID_X25519,
        x25519_alice_pub, 32, x25519_alice_priv, 31), ==, NULL);

  /* NULL pointers. */
  r_assert_cmpptr (r_xdh_pub_key_new (R_ECURVE_ID_X25519, NULL, 32), ==, NULL);
  r_assert_cmpptr (r_xdh_priv_key_new (R_ECURVE_ID_X25519,
        NULL, 32, x25519_alice_priv, 32), ==, NULL);
}
RTEST_END;

RTEST (rxdh, compute_shared_rejects_mismatched_curve, RTEST_FAST)
{
  RCryptoKey * priv25 = r_xdh_priv_key_new (R_ECURVE_ID_X25519,
      x25519_alice_pub, 32, x25519_alice_priv, 32);
  RCryptoKey * pub448 = r_xdh_pub_key_new (R_ECURVE_ID_X448,
      x448_bob_pub, 56);
  ruint8 out[56];
  rsize sn = sizeof (out);

  r_assert_cmpptr (priv25, !=, NULL);
  r_assert_cmpptr (pub448, !=, NULL);

  r_assert_cmpint (r_xdh_compute_shared (priv25, pub448, out, &sn),
      ==, R_CRYPTO_WRONG_TYPE);
  r_crypto_key_unref (priv25);
  r_crypto_key_unref (pub448);
}
RTEST_END;

RTEST (rxdh, compute_shared_rejects_low_order_peer, RTEST_FAST)
{
  /* Peer u = 0 is a low-order point; the ladder result is the
   * all-zero shared secret that RFC 7748 §6 forbids. The wrapper
   * surfaces that as R_CRYPTO_INVAL. */
  RCryptoKey * priv = r_xdh_priv_key_new (R_ECURVE_ID_X25519,
      x25519_alice_pub, 32, x25519_alice_priv, 32);
  ruint8 zero_u[32] = { 0 };
  RCryptoKey * peer = r_xdh_pub_key_new (R_ECURVE_ID_X25519, zero_u, 32);
  ruint8 out[32];
  rsize sn = sizeof (out);

  r_assert_cmpptr (priv, !=, NULL);
  r_assert_cmpptr (peer, !=, NULL);
  r_assert_cmpint (r_xdh_compute_shared (priv, peer, out, &sn),
      ==, R_CRYPTO_INVAL);

  r_crypto_key_unref (priv);
  r_crypto_key_unref (peer);
}
RTEST_END;

/* Wycheproof vectors for peer public keys that a peer can choose freely. No shared secret
 * means that it is zero, which is refused (RFC 7748 6). */
static const struct {
  REcurveID curve;
  const rchar * peer, * priv, * shared;
} xdh_edge_test_data[] = {
  /* x25519_test.json */
  { R_ECURVE_ID_X25519, /* 2: on the twist */
    "63aa40c6e38346c5caf23a6df0a5e6c80889a08647e551b3563449befcfc9733",
    "d85d8c061a50804ac488ad774ac716c3f5ba714b2712e048491379a500211958",
    "279df67a7c4611db4708a0e8282b195e5ac0ed6f4b2f292c6fbd0acac30d1332" },
  { R_ECURVE_ID_X25519, /* 63: of order 8 */
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "e0f978dfcd3a8f1a5093418de54136a584c20b7b349afdf6c0520886f95b1272",
    NULL },
  { R_ECURVE_ID_X25519, /* 65: p - 1, of order 2 on the twist */
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "c8fe0df92ae68a03023fc0c9adb9557d31be7feed0d3ab36c558143daf4dbb40",
    NULL },
  { R_ECURVE_ID_X25519, /* 68: p - 1 with the unused bit set */
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "2064b2f4c9dc97ec7cf58932fdfa3265ba6ea4d11f0259b8efc8afb35db88c48",
    NULL },
  { R_ECURVE_ID_X25519, /* 84: 0 with the unused bit set */
    "0000000000000000000000000000000000000000000000000000000000000080",
    "7887889bac4c629a101d3724f2ed8b98d936fde79e1a1f77d86779626bf8f263",
    NULL },
  { R_ECURVE_ID_X25519, /* 85: p + 1 */
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "584fceaebae944bfe93b2e0d0a575f706ce5ada1da2b1311c3b421f9186c7a6f",
    NULL },
  { R_ECURVE_ID_X25519, /* 87: p + 2 */
    "efffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0016b62af5cabde8c40938ebf2108e05d27fa0533ed85d70015ad4ad39762d54",
    "b4d10e832714972f96bd3382e4d082a21a8333a16315b3ffb536061d2482360d" },
  { R_ECURVE_ID_X25519, /* 89: p + 4 */
    "f1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "88dd14e2711ebd0b0026c651264ca965e7e3da5082789fbab7e24425e7b4377e",
    "6919992d6a591e77b3f2bacbd74caf3aea4be4802b18b2bc07eb09ade3ad6662" },
  { R_ECURVE_ID_X25519, /* 103: secret = 2 */
    "b7b6d39c765cb60c0c8542f4f3952ffb51d3002d4aeb9f8ff988b192043e6d0a",
    "60a3a4f130b98a5be4b1cedb7cb85584a3520e142d474dc9ccb909a073a9767f",
    "0200000000000000000000000000000000000000000000000000000000000000" },
  { R_ECURVE_ID_X25519, /* 104: secret = 9 */
    "3b18df1e50b899ebd588c3161cbd3bf98ebcc2c1f7df53b811bd0e91b4d5153d",
    "60a3a4f130b98a5be4b1cedb7cb85584a3520e142d474dc9ccb909a073a9767f",
    "0900000000000000000000000000000000000000000000000000000000000000" },
  { R_ECURVE_ID_X25519, /* 511: private key = -1 (mod order) */
    "6c05871352a451dbe182ed5e6ba554f2034456ffe041a054ff9cc56b8e946376",
    "a023cdd083ef5bb82f10d62e59e15a6800000000000000000000000000000050",
    "6c05871352a451dbe182ed5e6ba554f2034456ffe041a054ff9cc56b8e946376" },
  /* x448_test.json */
  { R_ECURVE_ID_X448, /* 2: on the twist */
    "f8d9144304bd8c4d1fa68957026fc5c1b75020365b0991d2eb1541a4dfa3f15e7a70285cd3828b529bece021d3e03a415e4f8c02eb89ef19",
    "fcb4ed3afa64c84b7844965c848ad88819241911cd65d35a2bc26a073c08d8e191bcfa04b2dbd94e219f746df929d3298e03afeb73b4fbdb",
    "3f97c3f87b967daac4e5d12eae05a80c751c3b3e1070886b083e90bb8f63cf76aea0cd4bf5032187e52b1d0513c96f1ac830debcd37887ab" },
  { R_ECURVE_ID_X448, /* 33: 1 */
    "0100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "281f41a8a853441f1d5014bc6c616e564fce4372ac2216814f232e8972b61c7e61930eb9450b5070eae1c670475685541f0476217e4818cf",
    NULL },
  { R_ECURVE_ID_X448, /* 63: p - 1 */
    "fefffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "ac23f2c29dd7910ebdb47efc5ccb345dc9392bb5def5018dc8cb410635f56e63ab92bcdac4177c6bd3450b098493b68bb54ea47b769334c4",
    NULL },
  { R_ECURVE_ID_X448, /* 71: p + 1 */
    "00000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "e0b32cd5d602cb78e54c87fe29eb6075884463334b251de203f4c46cb68ac2478391f0a3f19ccde5f8ec640cc7b58877b43e5b8b578b40d7",
    NULL },
  { R_ECURVE_ID_X448, /* 72: p + 2 */
    "01000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "640b7820d3c9bc49d685fb8074fe9842522f9c5ad334da17a647c6bdae72454ccd25ca3372b610ebf89c0a336b4fd59a82f6875f37dc86e4",
    "486806126fa8fd7b255915560d4d54ada9acc05b1b5464cf7b5f11671ff0076b2a3888652855c2818bc28ba3c7b344cb1006143bfe1a971e" },
  { R_ECURVE_ID_X448, /* 89: secret = 5 */
    "b91a0c5ad497d95f15df62e4231edaaaab21d82953fcde09eab164209745aab6fe9d353a0da328fa8147939e63ad56d1c0d2c0bddd95da50",
    "70ef97865bee47cf00de84606408e2701ad8bf6ed311039764a3a4f130b98a5be4b1cedb7cb85584a3520e142d474dc9ccb909a073a976bf",
    "0500000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000" },
  { R_ECURVE_ID_X448, /* 91: secret = -14, on the twist */
    "c551027288f77364659079b5db7368b4cf8fd6f1d70dc1f145a33e85d371e07a3afead484a0eadf0ba5d043bc27ea195f2005310beea24a0",
    "70ef97865bee47cf00de84606408e2701ad8bf6ed311039764a3a4f130b98a5be4b1cedb7cb85584a3520e142d474dc9ccb909a073a976bf",
    "f1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f" },
  { R_ECURVE_ID_X448, /* 503: private key = -1 (mod order) */
    "a71742c472d8eee636a974dd98f554ad2f89911f80abdb3d8fa03bbb981917b19d925581bcce7193c8839f6b2e0ff6c1da7c202970b3da46",
    "be58b958ddcc5bb1a9ccdbc43ccc1fa7d0102f6a70488ad590b3f26ffdffffffffffffffffffffffffffffffffffffffffffffffffffff3f",
    "caba0271ea05eabf9d92314311cedf54df44739623a60004dd62d5ccac1f4302644b2f0b75e35b11a1831a87548238b9c36e71e5f7c57d10" },
};

RTEST_LOOP (rxdh, compute_shared_edge_values, RTEST_FAST, 0, R_N_ELEMENTS (xdh_edge_test_data))
{
  const REcurveID curve = xdh_edge_test_data[__i].curve;
  const ruint8 base[56] = { curve == R_ECURVE_ID_X448 ? 5 : 9 };
  ruint8 * peer, * priv, * shared, pub[56], out[56];
  RCryptoKey * key, * peerkey, * tmp;
  rsize size, privsize, sharedsize, pubsize = sizeof (pub), outsize = sizeof (out);

  r_assert_cmpptr ((peer = r_str_hex_mem (xdh_edge_test_data[__i].peer, &size)), !=, NULL);
  r_assert_cmpptr ((priv = r_str_hex_mem (xdh_edge_test_data[__i].priv, &privsize)), !=, NULL);
  r_assert_cmpuint (size, ==, privsize);

  /* The public key is the scalar times the base point. */
  r_assert_cmpptr ((peerkey = r_xdh_pub_key_new (curve, base, size)), !=, NULL);
  r_assert_cmpptr ((tmp = r_xdh_priv_key_new (curve, base, size, priv, size)), !=, NULL);
  r_assert_cmpint (r_xdh_compute_shared (tmp, peerkey, pub, &pubsize), ==, R_CRYPTO_OK);
  r_crypto_key_unref (peerkey);
  r_crypto_key_unref (tmp);

  r_assert_cmpptr ((peerkey = r_xdh_pub_key_new (curve, peer, size)), !=, NULL);
  r_assert_cmpptr ((key = r_xdh_priv_key_new (curve, pub, pubsize, priv, size)), !=, NULL);
  if (xdh_edge_test_data[__i].shared != NULL) {
    r_assert_cmpptr ((shared = r_str_hex_mem (xdh_edge_test_data[__i].shared, &sharedsize)), !=, NULL);
    r_assert_cmpint (r_xdh_compute_shared (key, peerkey, out, &outsize), ==, R_CRYPTO_OK);
    r_assert_cmpuint (outsize, ==, sharedsize);
    r_assert_cmpmem (out, ==, shared, outsize);
    r_free (shared);
  } else {
    r_assert_cmpint (r_xdh_compute_shared (key, peerkey, out, &outsize), ==, R_CRYPTO_INVAL);
  }

  r_crypto_key_unref (key);
  r_crypto_key_unref (peerkey);
  r_free (peer);
  r_free (priv);
}
RTEST_END;

RTEST (rxdh, compute_shared_rejects_wrong_key_types, RTEST_FAST)
{
  RCryptoKey * pub = r_xdh_pub_key_new (R_ECURVE_ID_X25519,
      x25519_alice_pub, 32);
  RCryptoKey * pub2 = r_xdh_pub_key_new (R_ECURVE_ID_X25519,
      x25519_bob_pub, 32);
  ruint8 out[32];
  rsize sn = sizeof (out);

  r_assert_cmpptr (pub, !=, NULL);
  r_assert_cmpptr (pub2, !=, NULL);

  /* Two public keys -> WRONG_TYPE (first arg must be private). */
  r_assert_cmpint (r_xdh_compute_shared (pub, pub2, out, &sn),
      ==, R_CRYPTO_WRONG_TYPE);

  r_crypto_key_unref (pub);
  r_crypto_key_unref (pub2);
}
RTEST_END;

RTEST (rxdh, compute_shared_rejects_undersized_buffer, RTEST_FAST)
{
  RCryptoKey * priv = r_xdh_priv_key_new (R_ECURVE_ID_X25519,
      x25519_alice_pub, 32, x25519_alice_priv, 32);
  RCryptoKey * peer = r_xdh_pub_key_new (R_ECURVE_ID_X25519,
      x25519_bob_pub, 32);
  ruint8 out[16];
  rsize sn = sizeof (out);

  r_assert_cmpptr (priv, !=, NULL);
  r_assert_cmpptr (peer, !=, NULL);

  r_assert_cmpint (r_xdh_compute_shared (priv, peer, out, &sn),
      ==, R_CRYPTO_BUFFER_TOO_SMALL);

  r_crypto_key_unref (priv);
  r_crypto_key_unref (peer);
}
RTEST_END;

RTEST (rxdh, x25519_keygen_roundtrip, RTEST_FAST)
{
  /* Generated key's public u must equal what the ladder computes
   * for ladder(scalar, basepoint) - the keygen path's own
   * postcondition. Easiest check: compute_shared with self produces
   * a non-zero value (and round-trips with a second peer). */
  RCryptoKey * alice = r_xdh_priv_key_new_gen (R_ECURVE_ID_X25519, NULL);
  RCryptoKey * bob = r_xdh_priv_key_new_gen (R_ECURVE_ID_X25519, NULL);
  const ruint8 * alice_u = NULL, * bob_u = NULL;
  rsize au_size, bu_size;
  RCryptoKey * alice_pub_view;
  RCryptoKey * bob_pub_view;
  ruint8 shared_a[32], shared_b[32];
  rsize sa = sizeof (shared_a), sb = sizeof (shared_b);

  r_assert_cmpptr (alice, !=, NULL);
  r_assert_cmpptr (bob, !=, NULL);

  r_assert (r_xdh_key_get_pub_u (alice, &alice_u, &au_size));
  r_assert (r_xdh_key_get_pub_u (bob, &bob_u, &bu_size));
  r_assert_cmpuint (au_size, ==, 32);
  r_assert_cmpuint (bu_size, ==, 32);

  alice_pub_view = r_xdh_pub_key_new (R_ECURVE_ID_X25519, alice_u, 32);
  bob_pub_view = r_xdh_pub_key_new (R_ECURVE_ID_X25519, bob_u, 32);
  r_assert_cmpptr (alice_pub_view, !=, NULL);
  r_assert_cmpptr (bob_pub_view, !=, NULL);

  r_assert_cmpint (r_xdh_compute_shared (alice, bob_pub_view, shared_a, &sa),
      ==, R_CRYPTO_OK);
  r_assert_cmpint (r_xdh_compute_shared (bob, alice_pub_view, shared_b, &sb),
      ==, R_CRYPTO_OK);
  r_assert_cmpmem (shared_a, ==, shared_b, 32);

  r_crypto_key_unref (alice);
  r_crypto_key_unref (bob);
  r_crypto_key_unref (alice_pub_view);
  r_crypto_key_unref (bob_pub_view);
}
RTEST_END;
