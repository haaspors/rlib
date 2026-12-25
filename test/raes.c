#include <rlib/rcrypto.h>
#include "needs.h"

#include "wipewitness.h"

RTEST (raes, new_args, RTEST_FAST)
{
  ruint8 key[32] = { 0 };

  r_assert_cmpptr (r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_ECB, 0, NULL), ==, NULL);
  r_assert_cmpptr (r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_ECB, 128, NULL), ==, NULL);
  r_assert_cmpptr (r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_ECB, 0, key), ==, NULL);
  r_assert_cmpptr (r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_ECB, 129, key), ==, NULL);
  r_assert_cmpptr (r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_ECB, 255, key), ==, NULL);

  r_assert_cmpptr (r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_CBC, 0, key), ==, NULL);
  r_assert_cmpptr (r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_CBC, 129, key), ==, NULL);
  r_assert_cmpptr (r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_CBC, 255, key), ==, NULL);

  r_assert_cmpptr (r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_CTR, 0, key), ==, NULL);
  r_assert_cmpptr (r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_CTR, 129, key), ==, NULL);
  r_assert_cmpptr (r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_CTR, 255, key), ==, NULL);

  r_assert_cmpptr (r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_CFB, 0, key), ==, NULL);
  r_assert_cmpptr (r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_CFB, 129, key), ==, NULL);
  r_assert_cmpptr (r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_CFB, 255, key), ==, NULL);

  r_assert_cmpptr (r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_OFB, 0, key), ==, NULL);
  r_assert_cmpptr (r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_OFB, 129, key), ==, NULL);
  r_assert_cmpptr (r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_OFB, 255, key), ==, NULL);

  r_assert_cmpptr (r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_GCM, 0, key), ==, NULL);
  r_assert_cmpptr (r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_GCM, 129, key), ==, NULL);
  r_assert_cmpptr (r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_GCM, 255, key), ==, NULL);

  r_assert_cmpptr (r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_CCM, 0, key), ==, NULL);
  r_assert_cmpptr (r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_CCM, 129, key), ==, NULL);
  r_assert_cmpptr (r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_CCM, 255, key), ==, NULL);
}
RTEST_END;

typedef struct {
  rsize keybits;
  const rchar * key;
  const rchar * iv;
  const rchar * plaintxt;
  const rchar * ciphertxt;
} RCryptoCipherTestData;

RCryptoCipherTestData ECB_block_test_data[] = {
  /* Subset of the Official NIST test vectors */
  { 128, "00000000000000000000000000000000", NULL, "f34481ec3cc627bacd5dc3fb08f273e6", "0336763e966d92595a567cc9ce537f5e" },
  { 128, "00000000000000000000000000000000", NULL, "9798c4640bad75c7c3227db910174e72", "a9a1631bf4996954ebc093957b234589" },
  { 128, "00000000000000000000000000000000", NULL, "96ab5c2ff612d9dfaae8c31f30c42168", "ff4f8391a6a40ca5b25d23bedd44a597" },
  { 128, "00000000000000000000000000000000", NULL, "6a118a874519e64e9963798a503f1d35", "dc43be40be0e53712f7e2bf5ca707209" },
  { 128, "00000000000000000000000000000000", NULL, "cb9fceec81286ca3e989bd979b0cb284", "92beedab1895a94faa69b632e5cc47ce" },
  { 128, "00000000000000000000000000000000", NULL, "b26aeb1874e47ca8358ff22378f09144", "459264f4798f6a78bacb89c15ed3d601" },
  { 128, "00000000000000000000000000000000", NULL, "58c8e00b2631686d54eab84b91f0aca1", "08a4e2efec8a8e3312ca7460b9040bbf" },
  { 128, "10a58869d74be5a374cf867cfb473859", NULL, "00000000000000000000000000000000", "6d251e6944b051e04eaa6fb4dbf78465" },
  { 128, "caea65cdbb75e9169ecd22ebe6e54675", NULL, "00000000000000000000000000000000", "6e29201190152df4ee058139def610bb" },
  { 128, "a2e2fa9baf7d20822ca9f0542f764a41", NULL, "00000000000000000000000000000000", "c3b44b95d9d2f25670eee9a0de099fa3" },
  { 128, "b6364ac4e1de1e285eaf144a2415f7a0", NULL, "00000000000000000000000000000000", "5d9b05578fc944b3cf1ccf0e746cd581" },
  { 128, "64cf9c7abc50b888af65f49d521944b2", NULL, "00000000000000000000000000000000", "f7efc89d5dba578104016ce5ad659c05" },
  { 128, "47d6742eefcc0465dc96355e851b64d9", NULL, "00000000000000000000000000000000", "0306194f666d183624aa230a8b264ae7" },
  { 128, "00000000000000000000000000000000", NULL, "ffffffffffffffffffffffffffffff80", "d1788f572d98b2b16ec5d5f3922b99bc" },
  { 128, "00000000000000000000000000000000", NULL, "ffffffffffffffffffffffffffffffc0", "0833ff6f61d98a57b288e8c3586b85a6" },
  { 128, "00000000000000000000000000000000", NULL, "ffffffffffffffffffffffffffffffe0", "8568261797de176bf0b43becc6285afb" },
  { 128, "00000000000000000000000000000000", NULL, "fffffffffffffffffffffffffffffff0", "f9b0fda0c4a898f5b9e6f661c4ce4d07" },
  { 128, "00000000000000000000000000000000", NULL, "fffffffffffffffffffffffffffffff8", "8ade895913685c67c5269f8aae42983e" },
  { 128, "00000000000000000000000000000000", NULL, "fffffffffffffffffffffffffffffffc", "39bde67d5c8ed8a8b1c37eb8fa9f5ac0" },
  { 128, "00000000000000000000000000000000", NULL, "fffffffffffffffffffffffffffffffe", "5c005e72c1418c44f569f2ea33ba54f3" },
  { 128, "00000000000000000000000000000000", NULL, "ffffffffffffffffffffffffffffffff", "3f5b8cc9ea855a0afa7347d23e8d664e" },
  { 192, "000000000000000000000000000000000000000000000000", NULL, "1b077a6af4b7f98229de786d7516b639", "275cfc0413d8ccb70513c3859b1d0f72" },
  { 192, "000000000000000000000000000000000000000000000000", NULL, "9c2d8842e5f48f57648205d39a239af1", "c9b8135ff1b5adc413dfd053b21bd96d" },
  { 192, "000000000000000000000000000000000000000000000000", NULL, "bff52510095f518ecca60af4205444bb", "4a3650c3371ce2eb35e389a171427440" },
  { 192, "000000000000000000000000000000000000000000000000", NULL, "51719783d3185a535bd75adc65071ce1", "4f354592ff7c8847d2d0870ca9481b7c" },
  { 192, "000000000000000000000000000000000000000000000000", NULL, "26aa49dcfe7629a8901a69a9914e6dfd", "d5e08bf9a182e857cf40b3a36ee248cc" },
  { 192, "000000000000000000000000000000000000000000000000", NULL, "941a4773058224e1ef66d10e0a6ee782", "067cd9d3749207791841562507fa9626" },
  { 192, "fffffffffffffffffff00000000000000000000000000000", NULL, "00000000000000000000000000000000", "32752eefc8c2a93f91b6e73eb07cca6e" },
  { 192, "fffffffffffffffffff80000000000000000000000000000", NULL, "00000000000000000000000000000000", "d893e7d62f6ce502c64f75e281f9c000" },
  { 192, "fffffffffffffffffffc0000000000000000000000000000", NULL, "00000000000000000000000000000000", "8dfd999be5d0cfa35732c0ddc88ff5a5" },
  { 192, "fffffffffffffffffffe0000000000000000000000000000", NULL, "00000000000000000000000000000000", "02647c76a300c3173b841487eb2bae9f" },
  { 192, "ffffffffffffffffffff0000000000000000000000000000", NULL, "00000000000000000000000000000000", "172df8b02f04b53adab028b4e01acd87" },
  { 192, "ffffffffffffffffffff8000000000000000000000000000", NULL, "00000000000000000000000000000000", "054b3bf4998aeb05afd87ec536533a36" },
  { 192, "e9f065d7c13573587f7875357dfbb16c53489f6a4bd0f7cd", NULL, "00000000000000000000000000000000", "0956259c9cd5cfd0181cca53380cde06" },
  { 192, "15d20f6ebc7e649fd95b76b107e6daba967c8a9484797f29", NULL, "00000000000000000000000000000000", "8e4e18424e591a3d5b6f0876f16f8594" },
  { 192, "a8a282ee31c03fae4f8e9b8930d5473c2ed695a347e88b7c", NULL, "00000000000000000000000000000000", "93f3270cfc877ef17e106ce938979cb0" },
  { 192, "cd62376d5ebb414917f0c78f05266433dc9192a1ec943300", NULL, "00000000000000000000000000000000", "7f6c25ff41858561bb62f36492e93c29" },
  { 192, "502a6ab36984af268bf423c7f509205207fc1552af4a91e5", NULL, "00000000000000000000000000000000", "8e06556dcbb00b809a025047cff2a940" },
  { 192, "25a39dbfd8034f71a81f9ceb55026e4037f8f6aa30ab44ce", NULL, "00000000000000000000000000000000", "3608c344868e94555d23a120f8a5502d" },
  { 256, "0000000000000000000000000000000000000000000000000000000000000000", NULL, "014730f80ac625fe84f026c60bfd547d", "5c9d844ed46f9885085e5d6a4f94c7d7" },
  { 256, "0000000000000000000000000000000000000000000000000000000000000000", NULL, "0b24af36193ce4665f2825d7b4749c98", "a9ff75bd7cf6613d3731c77c3b6d0c04" },
  { 256, "0000000000000000000000000000000000000000000000000000000000000000", NULL, "761c1fe41a18acf20d241650611d90f1", "623a52fcea5d443e48d9181ab32c7421" },
  { 256, "0000000000000000000000000000000000000000000000000000000000000000", NULL, "8a560769d605868ad80d819bdba03771", "38f2c7ae10612415d27ca190d27da8b4" },
  { 256, "0000000000000000000000000000000000000000000000000000000000000000", NULL, "91fbef2d15a97816060bee1feaa49afe", "1bc704f1bce135ceb810341b216d7abe" },
  { 256, "c47b0294dbbbee0fec4757f22ffeee3587ca4730c3d33b691df38bab076bc558", NULL, "00000000000000000000000000000000", "46f2fb342d6f0ab477476fc501242c5f" },
  { 256, "28d46cffa158533194214a91e712fc2b45b518076675affd910edeca5f41ac64", NULL, "00000000000000000000000000000000", "4bf3b0a69aeb6657794f2901b1440ad4" },
  { 256, "c1cc358b449909a19436cfbb3f852ef8bcb5ed12ac7058325f56e6099aab1a1c", NULL, "00000000000000000000000000000000", "352065272169abf9856843927d0674fd" },
  { 256, "984ca75f4ee8d706f46c2d98c0bf4a45f5b00d791c2dfeb191b5ed8e420fd627", NULL, "00000000000000000000000000000000", "4307456a9e67813b452e15fa8fffe398" },
  { 256, "b43d08a447ac8609baadae4ff12918b9f68fc1653f1269222f123981ded7a92f", NULL, "00000000000000000000000000000000", "4663446607354989477a5c6f0f007ef4" },
  { 256, "1d85a181b54cde51f0e098095b2962fdc93b51fe9b88602b3f54130bf76a5bd9", NULL, "00000000000000000000000000000000", "531c2c38344578b84d50b3c917bbb6e1" },
  { 256, "fffffffffffffffffffffffffffffffffffffffffffc00000000000000000000", NULL, "00000000000000000000000000000000", "10dffb05904bff7c4781df780ad26837" },
  { 256, "fffffffffffffffffffffffffffffffffffffffffffe00000000000000000000", NULL, "00000000000000000000000000000000", "c33bc13e8de88ac25232aa7496398783" },
  { 256, "ffffffffffffffffffffffffffffffffffffffffffff00000000000000000000", NULL, "00000000000000000000000000000000", "ca359c70803a3b2a3d542e8781dea975" },
  { 256, "ffffffffffffffffffffffffffffffffffffffffffff80000000000000000000", NULL, "00000000000000000000000000000000", "bcc65b526f88d05b89ce8a52021fdb06" },

  /* These test vectors I found on InCON team website */
  { 128, "2b7e151628aed2a6abf7158809cf4f3c", NULL, "6bc1bee22e409f96e93d7e117393172a", "3ad77bb40d7a3660a89ecaf32466ef97" },
  { 128, "2b7e151628aed2a6abf7158809cf4f3c", NULL, "ae2d8a571e03ac9c9eb76fac45af8e51", "f5d3d58503b9699de785895a96fdbaaf" },
  { 128, "2b7e151628aed2a6abf7158809cf4f3c", NULL, "30c81c46a35ce411e5fbc1191a0a52ef", "43b1cd7f598ece23881b00e3ed030688" },
  { 128, "2b7e151628aed2a6abf7158809cf4f3c", NULL, "f69f2445df4f9b17ad2b417be66c3710", "7b0c785e27e8ad3f8223207104725dd4" },
  { 192, "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b", NULL, "6bc1bee22e409f96e93d7e117393172a", "bd334f1d6e45f25ff712a214571fa5cc" },
  { 192, "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b", NULL, "ae2d8a571e03ac9c9eb76fac45af8e51", "974104846d0ad3ad7734ecb3ecee4eef" },
  { 192, "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b", NULL, "30c81c46a35ce411e5fbc1191a0a52ef", "ef7afd2270e2e60adce0ba2face6444e" },
  { 192, "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b", NULL, "f69f2445df4f9b17ad2b417be66c3710", "9a4b41ba738d6c72fb16691603c18e0e" },
  { 256, "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", NULL, "6bc1bee22e409f96e93d7e117393172a", "f3eed1bdb5d2a03c064b5a7e3db181f8" },
  { 256, "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", NULL, "ae2d8a571e03ac9c9eb76fac45af8e51", "591ccb10d410ed26dc5ba74a31362870" },
  { 256, "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", NULL, "30c81c46a35ce411e5fbc1191a0a52ef", "b6ed21b99ca6f4f9f153e7b1beafed1d" },
  { 256, "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", NULL, "f69f2445df4f9b17ad2b417be66c3710", "23304b7a39f9f3ff067d8d8f9e24ecc7" },
};


RTEST_LOOP (raes, ecb_block, RTEST_FAST, 0, R_N_ELEMENTS (ECB_block_test_data))
{
  RCryptoCipherTestData * data = &ECB_block_test_data[__i];
  RCryptoCipher * cipher;
  ruint8 plaintxt[R_AES_BLOCK_BYTES];
  ruint8 ciphertxt[R_AES_BLOCK_BYTES];
  ruint8 out[R_AES_BLOCK_BYTES] = { 0 };

  r_assert_cmpuint (r_str_hex_to_binary (data->plaintxt, plaintxt, R_AES_BLOCK_BYTES), ==, R_AES_BLOCK_BYTES);
  r_assert_cmpuint (r_str_hex_to_binary (data->ciphertxt, ciphertxt, R_AES_BLOCK_BYTES), ==, R_AES_BLOCK_BYTES);

  r_assert_cmpptr ((cipher = r_cipher_aes_new_from_hex (R_CRYPTO_CIPHER_MODE_ECB, data->key)), !=, NULL);
  r_assert_cmpuint (cipher->info->keybits, ==, data->keybits);

  /* encrypt */
  r_assert (r_cipher_aes_ecb_encrypt_block (cipher, out, plaintxt));
  r_assert_cmpmem (out, ==, ciphertxt, R_AES_BLOCK_BYTES);

  /* decrypt */
  r_assert (r_cipher_aes_ecb_decrypt_block (cipher, out, ciphertxt));
  r_assert_cmpmem (out, ==, plaintxt, R_AES_BLOCK_BYTES);

  r_crypto_cipher_unref (cipher);
}
RTEST_END;

RCryptoCipherTestData ECB_mmt_test_data[] = {
  { 128, "edfdb257cb37cdf182c5455b0c0efebb", NULL, "1695fe475421cace3557daca01f445ff", "7888beae6e7a426332a7eaa2f808e637" },
  { 128, "7723d87d773a8bbfe1ae5b081235b566", NULL, "1b0a69b7bc534c16cecffae02cc5323190ceb413f1db3e9f0f79ba654c54b60e", "ad5b089515e7821087c61652dc477ab1f2cc6331a70dfc59c9ffb0c723c682f6" },
  { 128, "280afe063216a10b9cad9b2095552b16", NULL, "6f172bb6ec364833411841a8f9ea2051735d600538a9ea5e8cd2431a432903c1d6178988b616ed76e00036c5b28ccd8b", "4cc2a8f13c8c7c36ed6a814db7f26900c7e04df49cbad916ce6a44d0ae4fe7edc0b402794675b3694933ebbc356525d8" },
  { 128, "ef60fb1400c83936414a25651eb51a1b", NULL, "593559318cc66bf695e49feb42794bdfb66bce895ec222ca2609b133ecf66ac7344d13021e01e11a969c4684cbe20abae2b19d3ceb2cacd41419f21f1c865149", "3ea6f4305217bd47eebe773da4b578549cac744c00cbd8f9d596d38010304bd850cc2f4b19a91c2e022eabf100266185ca2705127815dfd46efbe4ecd46a3058" },
  { 128, "c5805cd1c4a7b98a715badb709720bf4", NULL, "84f809fc5c84652376cc0df10095bc00b9f0547fa91a2d3310a0adbc9cc6191ade2aaa6fffa5e406af7223955f9277bfb06eb1dd2bbfbefe32ab342c36302bf22bc64e1b394032bbb5f4e6744f1bcbf2", "a6dc096bc21b0658e416a0f679fefc6e958e9c56e3ce04fdf6e392c2db770a60d9523c255925e14a3e02a1002bf3875c2e501bac618bee1f55f9850454854eef9d693d90937cc8387b6f4c4414e2080b" },
  { 128, "4c35be028e1475278346eae531cbee5c", NULL, "7adcf4a494f6b09790c82c8bb97db62c5d3fa4032f06dfeceaad9ecb374b747bd1c08d07e78e351dc2eb99bfa714d23cffe31f5fb5a472e6e0252f35a20c304c4f6d0cf7d29c99444d40af3a00a92fc86c6444fcb80ce9765362ac1bdba0b10e", "22217953f71932ab4360d97ef495081559f1fcb09caca41fa0c65f7b1792b560eabe18f3b3b06ef80c41886f24c5d6d32d20427e83d8b5564d9ac7435a2842c1cf7c6fcc229eb7f518d3e0167d510efbaee39a0438fc800eb6acfc203c93280c" },
  { 128, "00cc73c990d376b82246e45ea3ae2e37", NULL, "37a1205ea929355d2e4ee52d5e1d9cda279ae01e640287ccb153276e7e0ecf2d633cf4f2b3afaecb548a2590ce0445c6a168bac3dc601813eb74591bb1ce8dfcd740cdbb6388719e8cd283d9cc7e736938240b410dd5a6a48ba49dd2066503e63ab592ffdf3be49e7d2de74f82158b8c", "c88e03383ba9da6f982c057fe92c0bb3ed5b9cd18295a100e13a4e12d440b919bbb8b221abead362902ce44d30d0b80e56bee1f66a7d8de0b1e1b4dbf76c90c1807a3bc5f277e9814c82ab120f7e10217dfdf6092ce4958f8906c5e32279c6537dd1fbae20cb7a1d9f89d0490b6aefc1" },
  { 128, "0a53aa7a3e4a4f364e8c6c7224af5501", NULL, "eaf1760c0f25310dada6debeb966304db7a9f1b2d1c3af922623b263649031d299b3c56146d61d55b6ebf4cf8dd04039a4d1ace3146f49ee915f806afad64cbb2d04a64120de40382e2175dcae9480d1ca8dedc38fb64e4a40112f10f03a4c354fed01f2c5c7017dbd514b2d443a5adfd2e49c986723266cda41a69e6e459908", "5ece70a44da41bc7cfb9b582ea9ce0980030ec4af331e76499961f88860aa0554aba3ecbf77ca4293a3fee854a2caf3ae800343fb4521388b16b6dc599b3d60bf82777f98e1a8d04ab9cd54dd9a248095795d4dfe4858bfd9a05f54c795bb086e15f7c22228184ec66a9ca10b1cf71a6bb9303c5cd1dcc056460a86df651f053" },
  { 192, "61396c530cc1749a5bab6fbcf906fe672d0c4ab201af4554", NULL, "60bcdb9416bac08d7fd0d780353740a5", "24f40c4eecd9c49825000fcb4972647a" },
  { 192, "c9c86a51224e5f1916d3f33a602f697afc852a2c44d30d5f", NULL, "64145e61e61cd96f796b187464fabbde6f42e693f501f1d73b3c606f00801506", "502a73e4051cfac8fe6343211a129f5a5f56710c41b32c84da978dda2cec34ad" },
  { 192, "c4854919c324d381bbef9bea771172f6e4563ffbd1e1e956", NULL, "07d3781a71e87b8cf12cac4616f9c7a819be57a0770a7a66e0e6e469506826897c8530866f2715b8757f0f01389dc301", "0b0455954e477e87d1a338414f8ac4d760efb70e5770e5d496b31152cb07e9316378f7fd38c6903b31d4f1b1a53931af" },
  { 192, "3deecf7a037ebb2ada805e8059bfaeaebb195cace379fcd2", NULL, "096612f4111ebdb9accf5efbb973589e5a2c9103407ed2da29bc7137a6c02de822df5907201d3dcbc49cb9a3955b2b86811d938422a6f5a23f2dffe4960fecab", "d375e1af5fcd03e31d0f735f6bc5d7e773bc34ff3eb706be85842f998e4e361303825b848170608f300ad1ced848b5233477f53710503c55736a730595599964" },
  { 192, "0c0333d8fe3e99a1eecc120d6b54bb8faa888d12794de93e", NULL, "6f825ad0e2fcabd811db11e2840f0884470b87eaa678e329342bf0d1125569c16dfa924049a51b497d594825ffca4f4062cd02359d0ead2b0e014264bf1bb313e741a06eb4813205470047520133cf91", "e6128a9fb497b2ec0d0e9fe1b24e691ea36c0628eb55046b2f20de9d281dd9dbbbeaa0519a4875d3516b15022330163b2798a9102ee9d141a3416c1a277442d4cf1fec87ccea571a23b91a461991ec0d" },
  { 192, "b07da99fbe0b193e5336141a9819974b1a9a4102129db861", NULL, "27756c11f57c40169f95f25141fb1a07d9444d864e4c43b9b16f39fbc2fb9529b6e4c9fb37ba7994add9e057bce070fd0d64b8e452e58baa84005ffb6fe7f3a7710f35f87f28624268526fbb5e8ea88db272972adf2227e0ca7b09ad48915754", "7516e53877236e931e7fbae22ed2ca5116b72a700f6e397c2aa47c304b3f5c2a026d89831a5104ae7b73ef48de709c1b9e661ae973dea6bb38217a7650228ccc6b228b33f567121427e9f21cbd3ec6aa35ebba336f51ed8e4bf6e75c5866bc20" },
  { 192, "80da652b1844dafe4fd4ca8ccc26b564b263711723b6cd48", NULL, "1e49e9541ed0f97023f8205e71fe75668680f12fb5902d7a11066d108c1adef960321cefaef8f71365b077de66c91e59e6b16c9113eea945fa6bdee3a80f25b38f9422512c97d260e7eb837d3b33247216b0bfac835744f08627884947b98d4573190460e0d410c170524d2437661118", "a47e7d0d8266595792bc980bf3c47822229e4428cc91aa1b15519823a133dd479a4664ec8408b4d9301760454ed2037279d996eb1ccc98df77660aa97422dca1c54d7bfac37223d0caee6a6b34d760e767b9595f7f3bb631d6545a7442d3497a7b85054e8b99d24e65df985e5bccf450" },
  { 192, "9a35954f400034b29c9f85766a255cf1393dccb8d6c93e65", NULL, "823fade2722805e4948db57639cbb67d477d4b01319d927826ec594789933486a20acc0393397a8a8ddd1564432e081e9fbfa78cb4a5c30cf5db7b0fa4e556d68db48f7af3cab02fcb9e62c928428480f7437af0ecd1c864bc1fdf538d0d362baa059d4e7c22cf5ab69846aecf50532ab5d26d35c068ca05e4802c1b2c53fe0c", "52c54ec4345e776b84952f5803ad3a52ba4cfedb32c2dc146ecc8813705f02fd3d4d559027e895e2ba29710396272436c398fa12ba02c85c02947df8035647334bc6c53e1d716f582206c8538f397784c3e42f535b68e8151b3cff71a82d2785b0eb298ff63aebc5d822549f44fbbcf0b69114323c9572d0bf674332fac3b57d" },
  { 256, "cc22da787f375711c76302bef0979d8eddf842829c2b99ef3dd04e23e54cc24b", NULL, "ccc62c6b0a09a671d64456818db29a4d", "df8634ca02b13a125b786e1dce90658b" },
  { 256, "7a52e4d342aa07255a7e7c34266cf7302abe2d4dd7ec4468a46187ee61825ffa", NULL, "7e771c6ee4b26db89050e982ba7e9803c8da34606434dd85d2910e538076d001", "a91d8b2ddf37520bc469470ad0dd6394923143ce55386beb1f9c4bd51584658e" },
  { 256, "605c4139c961b496ca5148f1bdb1bb1901f2101943a0ec10fcdc403d3b0c285a", NULL, "68c9885ba2be03181f65f1e04e83d6ba6880467550bcf099be26dc9d9c0af15ab02abac07c116ac862a41da90cfa604f", "a7603d29bbba4c77208bf2f3df9f5ec85204adce012299f2cce7b326ce78f5cf8040343dd291e8cf9f3645726368dc20" },
  { 256, "f984b0f534fc0ae2c0a8593e16ab8365f25fcc9c5947f9a2db45b588160d35c3", NULL, "351fee099122e371c4830f409c6c4411186d22176f7138b054f16b3c79679c2f520685651ba8e4b61c08dccb2c31982f743631a97524d2ca4d351ac23546c178", "8b9c9e692c16e7059818e285e85d8fa5433dee2aff9fec61d6a0a781e24b24f64902fbd18cef7461ad7760cfb2442fb74ffd9be108a386545f2a216430ef16fb" },
  { 256, "ba42b760bb5a5de21acb9aba214c9783cd71ea841ada018580abc4e1be3b76dd", NULL, "4b4b12d6ee6fc0bf987eaafe2634aad464781ff4c83d3f8a61a6af7c0a6d51f0e3855d0e02feb307652a6f562bfebe4604baf1b4e7cdd01603f231bcf7a0c95645a141b704008cd8d62979201a4c84e2", "fa18d25e37ea0ce94f0949efc0edecc6a40fada8f007fd8e760afed0a83ebb350c82b03baaa6ee19f791bb9bd1b44d27a76fc6eb0e1c0017d68776ed69a541851a732e46ef328def064baf6a0a755588" },
  { 256, "1d29079cc34ab5a3bc713f416a129f9d26ada15fca458cc2731404ea857d2f79", NULL, "b36809198132518d815aa37f32f40dd7a952ec8bd63355700837b450b396b33c72125e23482a84a42b916021c3de78156f85c6a78906167feb64afd8b1d935d641c8ce1a89f3849588eeeb9910d40336ca385fc37a5e87bb84ab9ccbb05b3a28", "7ae803b14914d156439f580c02c592bf9a41b7b80c20168129a33fae2290403f01a6fabe4fea7ac770ffbc6c421f8e013b9e831674ef17eb27d446dded3baf50686b809c18b6bbd588cd3c7423b64987e9164b7e1e66987dc9319790ae27b3e8" },
  { 256, "2e39c585ce4900d323ce29713bebe73a1be08a0cb22e9f1310fcc14ad4b9b23e", NULL, "e199899e1e12cffcb28909aec51b36c2f96fab49ef32b9650cc38aa37d2f4c8b785f9176c590f6a07e04037e13f7535290d5f5fc23aa1113d9dacf34a812749ab27ecfefc83dd3622d1285fa9d5c192a8e4857a5b6454473cdb8ff4594f1e906165e08b22effae6b491a55ca6d30ce73", "2c4998428e72f6d96e982a316f73bf2a7da81730909b65403489ab92ada6de11882d08742f90f0f109d3420b00b8abe6873f4fdd1474923da2c5bdea2e4523ffca2132015ecf7c9cac9de2f956b112c4ba8e4c8e4b354a3df6e4652d6a77ae982a24d15cff71b979538d49994fd38761" },
  { 256, "85405c4f0ebbe8f29228f02f1ff184e2f5e7857e8933c2a1d08f61ecb9b68111", NULL, "0f5321db6fd9d816d88e28183a739d90974e76095caa9f12f11fe49c8fd35fa3524132118f397cdf6728857d9c9a3c74a4fde44afca80aa5bf1cbab47789f2cb3394574dda5727cfbea96f7a74a07eb1e45599f49ce7f0056ac3d14929221c70dbd3f759f83ac22f06994ed96a8e49917eddfdd2e3703b78199c91234ca6c3dc", "2ac6de212da0434bea9cdd7332637307131d31e8c4b0c1fd02298e249bfa9f64f34aae45faadf79d971ae82b033d903f6b18adec171ec83ccd147b44d05dec5cedb574534e8901385534c3f1dae4aebee0eb2164975e8b4e85a7b5a766ffd8247885c2b6429eb659b92c8d953af92b54517933566654d804665112bec17ff3a4" },
};

RTEST_LOOP (raes, ecb, RTEST_FAST, 0, R_N_ELEMENTS (ECB_mmt_test_data))
{
  RCryptoCipherTestData * data = &ECB_mmt_test_data[__i];
  RCryptoCipher * cipher;
  ruint8 * plaintxt, * ciphertxt, * out;
  rsize plainsize, ciphersize;

  r_assert_cmpptr ((plaintxt = r_str_hex_mem (data->plaintxt, &plainsize)), !=, NULL);
  r_assert_cmpptr ((ciphertxt = r_str_hex_mem (data->ciphertxt, &ciphersize)), !=, NULL);
  r_assert_cmpuint (plainsize, ==, ciphersize);

  r_assert_cmpptr ((cipher = r_cipher_aes_new_from_hex (R_CRYPTO_CIPHER_MODE_ECB, data->key)), !=, NULL);
  r_assert_cmpuint (cipher->info->keybits, ==, data->keybits);

  out = r_malloc (ciphersize);
  r_assert_cmpint (r_cipher_aes_ecb_encrypt (cipher, out, ciphersize, plaintxt, NULL, 0), ==, R_CRYPTO_CIPHER_OK);
  r_assert_cmpmem (out, ==, ciphertxt, ciphersize);

  r_assert_cmpint (r_cipher_aes_ecb_decrypt (cipher, out, plainsize, ciphertxt, NULL, 0), ==, R_CRYPTO_CIPHER_OK);
  r_assert_cmpmem (out, ==, plaintxt, plainsize);

  r_crypto_cipher_unref (cipher);
  r_free (plaintxt);
  r_free (ciphertxt);
  r_free (out);
}
RTEST_END;

RCryptoCipherTestData CBC_test_data[] = {
  /* Subset of the Official NIST test vectors */
  { 128, "1f8e4973953f3fb0bd6b16662e9a3c17", "2fe2b333ceda8f98f4a99b40d2cd34a8", "45cf12964fc824ab76616ae2f4bf0822", "0f61c4d44c5147c03c195ad7e2cc12b2" },
  { 128, "0700d603a1c514e46b6191ba430a3a0c", "aad1583cd91365e3bb2f0c3430d065bb", "068b25c7bfb1f8bdd4cfc908f69dffc5ddc726a197f0e5f720f730393279be91", "c4dc61d9725967a3020104a9738f23868527ce839aab1752fd8bdb95a82c4d00" },
  { 128, "3348aa51e9a45c2dbe33ccc47f96e8de", "19153c673160df2b1d38c28060e59b96", "9b7cee827a26575afdbb7c7a329f887238052e3601a7917456ba61251c214763d5e1847a6ad5d54127a399ab07ee3599", "d5aed6c9622ec451a15db12819952b6752501cf05cdbf8cda34a457726ded97818e1f127a28d72db5652749f0c6afee5" },
  { 128, "b7f3c9576e12dd0db63e8f8fac2b9a39", "c80f095d8bb1a060699f7c19974a1aa0", "9ac19954ce1319b354d3220460f71c1e373f1cd336240881160cfde46ebfed2e791e8d5a1a136ebd1dc469dec00c4187722b841cdabcb22c1be8a14657da200e", "19b9609772c63f338608bf6eb52ca10be65097f89c1e0905c42401fd47791ae2c5440b2d473116ca78bd9ff2fb6015cfd316524eae7dcb95ae738ebeae84a467" },
  { 192, "ba75f4d1d9d7cf7f551445d56cc1a8ab2a078e15e049dc2c", "531ce78176401666aa30db94ec4a30eb", "c51fc276774dad94bcdc1d2891ec8668", "70dd95a14ee975e239df36ff4aee1d5d" },
  { 192, "eab3b19c581aa873e1981c83ab8d83bbf8025111fb2e6b21", "f3d6667e8d4d791e60f7505ba383eb05", "9d4e4cccd1682321856df069e3f1c6fa391a083a9fb02d59db74c14081b3acc4", "51d44779f90d40a80048276c035cb49ca2a47bcb9b9cf7270b9144793787d53f" },
  { 192, "16c93bb398f1fc0cf6d68fc7a5673cdf431fa147852b4a2d", "eaaeca2e07ddedf562f94df63f0a650f", "c5ce958613bf741718c17444484ebaf1050ddcacb59b9590178cbe69d7ad7919608cb03af13bbe04f3506b718a301ea0", "ed6a50e0c6921d52d6647f75d67b4fd56ace1fedb8b5a6a997b4d131640547d22c5d884a75e6752b5846b5b33a5181f4" },
  { 192, "067bb17b4df785697eaccf961f98e212cb75e6797ce935cb", "8b59c9209c529ca8391c9fc0ce033c38", "db3785a889b4bd387754da222f0e4c2d2bfe0d79e05bc910fba941beea30f1239eacf0068f4619ec01c368e986fca6b7c58e490579d29611bd10087986eff54f", "d5f5589760bf9c762228fde236de1fa2dd2dad448db3fa9be0c4196efd46a35c84dd1ac77d9db58c95918cb317a6430a08d2fb6a8e8b0f1c9b72c7a344dc349f" },
  { 256, "6ed76d2d97c69fd1339589523931f2a6cff554b15f738f21ec72dd97a7330907", "851e8764776e6796aab722dbb644ace8", "6282b8c05c5c1530b97d4816ca434762", "6acc04142e100a65f51b97adf5172c41" },
  { 256, "dce26c6b4cfb286510da4eecd2cffe6cdf430f33db9b5f77b460679bd49d13ae", "fdeaa134c8d7379d457175fd1a57d3fc", "50e9eee1ac528009e8cbcd356975881f957254b13f91d7c6662d10312052eb00", "2fa0df722a9fd3b64cb18fb2b3db55ff2267422757289413f8f657507412a64c" },
  { 256, "fe8901fecd3ccd2ec5fdc7c7a0b50519c245b42d611a5ef9e90268d59f3edf33", "bd416cb3b9892228d8f1df575692e4d0", "8d3aa196ec3d7c9b5bb122e7fe77fb1295a6da75abe5d3a510194d3a8a4157d5c89d40619716619859da3ec9b247ced9", "608e82c7ab04007adb22e389a44797fed7de090c8c03ca8a2c5acd9e84df37fbc58ce8edb293e98f02b640d6d1d72464" },
  { 256, "0493ff637108af6a5b8e90ac1fdf035a3d4bafd1afb573be7ade9e8682e663e5", "c0cd2bebccbb6c49920bd5482ac756e8", "8b37f9148df4bb25956be6310c73c8dc58ea9714ff49b643107b34c9bff096a94fedd6823526abc27a8e0b16616eee254ab4567dd68e8ccd4c38ac563b13639c", "05d5c77729421b08b737e41119fa4438d1f570cc772a4d6c3df7ffeda0384ef84288ce37fc4c4c7d1125a499b051364c389fd639bdda647daa3bdadab2eb5594" },

  /* These test vectors I found on InCON team website */
  { 128, "2b7e151628aed2a6abf7158809cf4f3c", "000102030405060708090A0B0C0D0E0F", "6bc1bee22e409f96e93d7e117393172a", "7649abac8119b246cee98e9b12e9197d" },
  { 128, "2b7e151628aed2a6abf7158809cf4f3c", "7649ABAC8119B246CEE98E9B12E9197D", "ae2d8a571e03ac9c9eb76fac45af8e51", "5086cb9b507219ee95db113a917678b2" },
  { 128, "2b7e151628aed2a6abf7158809cf4f3c", "5086CB9B507219EE95DB113A917678B2", "30c81c46a35ce411e5fbc1191a0a52ef", "73bed6b8e3c1743b7116e69e22229516" },
  { 128, "2b7e151628aed2a6abf7158809cf4f3c", "73BED6B8E3C1743B7116E69E22229516", "f69f2445df4f9b17ad2b417be66c3710", "3ff1caa1681fac09120eca307586e1a7" },
  { 192, "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b", "000102030405060708090A0B0C0D0E0F", "6bc1bee22e409f96e93d7e117393172a", "4f021db243bc633d7178183a9fa071e8" },
  { 192, "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b", "4F021DB243BC633D7178183A9FA071E8", "ae2d8a571e03ac9c9eb76fac45af8e51", "b4d9ada9ad7dedf4e5e738763f69145a" },
  { 192, "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b", "B4D9ADA9AD7DEDF4E5E738763F69145A", "30c81c46a35ce411e5fbc1191a0a52ef", "571b242012fb7ae07fa9baac3df102e0" },
  { 192, "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b", "571B242012FB7AE07FA9BAAC3DF102E0", "f69f2445df4f9b17ad2b417be66c3710", "08b0e27988598881d920a9e64f5615cd" },
  { 256, "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", "000102030405060708090A0B0C0D0E0F", "6bc1bee22e409f96e93d7e117393172a", "f58c4c04d6e5f1ba779eabfb5f7bfbd6" },
  { 256, "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", "F58C4C04D6E5F1BA779EABFB5F7BFBD6", "ae2d8a571e03ac9c9eb76fac45af8e51", "9cfc4e967edb808d679f777bc6702c7d" },
  { 256, "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", "9CFC4E967EDB808D679F777BC6702C7D", "30c81c46a35ce411e5fbc1191a0a52ef", "39f23369a9d9bacfa530e26304231461" },
  { 256, "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", "39F23369A9D9BACFA530E26304231461", "f69f2445df4f9b17ad2b417be66c3710", "b2eb05e2c39be9fcda6c19078c6a9d1b" },
};

RTEST_LOOP (raes, cbc, RTEST_FAST, 0, R_N_ELEMENTS (CBC_test_data))
{
  RCryptoCipherTestData * data = &CBC_test_data[__i];
  RCryptoCipher * cipher;
  ruint8 * plaintxt, * ciphertxt, * out, iv[R_AES_BLOCK_BYTES];
  rsize plainsize, ciphersize;

  r_assert_cmpptr ((plaintxt = r_str_hex_mem (data->plaintxt, &plainsize)), !=, NULL);
  r_assert_cmpptr ((ciphertxt = r_str_hex_mem (data->ciphertxt, &ciphersize)), !=, NULL);
  r_assert_cmpuint (plainsize, ==, ciphersize);

  r_assert_cmpptr ((cipher = r_cipher_aes_new_from_hex (R_CRYPTO_CIPHER_MODE_CBC, data->key)), !=, NULL);
  r_assert_cmpuint (cipher->info->keybits, ==, data->keybits);

  out = r_malloc (ciphersize);
  r_assert_cmpuint (r_str_hex_to_binary (data->iv, iv, R_AES_BLOCK_BYTES), ==, R_AES_BLOCK_BYTES);
  r_assert_cmpint (r_cipher_aes_cbc_encrypt (cipher, out, ciphersize, plaintxt, iv, sizeof (iv)), ==, R_CRYPTO_CIPHER_OK);
  r_assert_cmpmem (out, ==, ciphertxt, ciphersize);

  r_assert_cmpuint (r_str_hex_to_binary (data->iv, iv, R_AES_BLOCK_BYTES), ==, R_AES_BLOCK_BYTES);
  r_assert_cmpint (r_cipher_aes_cbc_decrypt (cipher, out, plainsize, ciphertxt, iv, sizeof (iv)), ==, R_CRYPTO_CIPHER_OK);
  r_assert_cmpmem (out, ==, plaintxt, plainsize);

  r_crypto_cipher_unref (cipher);
  r_free (plaintxt);
  r_free (ciphertxt);
  r_free (out);
}
RTEST_END;


RCryptoCipherTestData CTR_test_data[] = {
  /* nistspecialpublication800-38a.pdf - F.5 CTR Example Vectors */
  { 128, "2b7e151628aed2a6abf7158809cf4f3c", "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff", "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710", "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee" },
  { 192, "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b", "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff", "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710", "1abc932417521ca24f2b0459fe7e6e0b090339ec0aa6faefd5ccc2c6f4ce8e941e36b26bd1ebc670d1bd1d665620abf74f78a7f6d29809585a97daec58c6b050" },
  { 256, "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff", "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710", "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c52b0930daa23de94ce87017ba2d84988ddfc9c58db67aada613c2dd08457941a6" },

  /* Test vectors from RFC3686 */
 { 128, "ae6852f8121067cc4bf7a5765577f39e", "00000030000000000000000000000001", "53696e676c6520626c6f636b206d7367", "e4095d4fb7a7b3792d6175a3261311b8" },
 { 128, "7e24067817fae0d743d6ce1f32539163", "006cb6dbc0543b59da48d90b00000001", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "5104a106168a72d9790d41ee8edad388eb2e1efc46da57c8fce630df9141be28" },
 { 128, "7691be035e5020a8ac6e618529f9a0dc", "00e0017b27777f3f4a1786f000000001", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223", "c1cf48a89f2ffdd9cf4652e9efdb72d74540a42bde6d7836d59a5ceaaef3105325b2072f" },
 { 192, "16af5b145fc9f579c175f93e3bfb0eed863d06ccfdb78515", "0000004836733c147d6d93cb00000001", "53696e676c6520626c6f636b206d7367", "4b55384fe259c9c84e7935a003cbe928" },
 { 192, "7c5cb2401b3dc33c19e7340819e0f69c678c3db8e6f6a91a", "0096b03b020c6eadc2cb500d00000001", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "453243fc609b23327edfaafa7131cd9f8490701c5ad4a79cfc1fe0ff42f4fb00" },
 { 192, "02bf391ee8ecb159b959617b0965279bf59b60a786d3e0fe", "0007bdfd5cbd60278dcc091200000001", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223", "96893fc55e5c722f540b7dd1ddf7e758d288bc95c69165884536c811662f2188abee0935" },
 { 256, "776beff2851db06f4c8a0542c8696f6c6a81af1eec96b4d37fc1d689e6c1c104", "00000060db5672c97aa8f0b200000001", "53696e676c6520626c6f636b206d7367", "145ad01dbf824ec7560863dc71e3e0c0" },
 { 256, "f6d66d6bd52d59bb0796365879eff886c66dd51a5b6a99744b50590c87a23884", "00faac24c1585ef15a43d87500000001", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "f05e231b3894612c49ee000b804eb2a9b8306b508f839d6a5530831d9344af1c" },
 { 256, "ff7a617ce69148e4f1726e2f43581de2aa62d9f805532edff1eed687fb54153d", "001cc5b751a51d70a1c1114800000001", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223", "eb6c52821d0bbbf7ce7594462aca4faab407df866569fd07f48cc0b583d6071f1ec0e6b8" },
};

RTEST_LOOP (raes, ctr, RTEST_FAST, 0, R_N_ELEMENTS (CTR_test_data))
{
  RCryptoCipherTestData * data = &CTR_test_data[__i];
  RCryptoCipher * cipher;
  ruint8 * plaintxt, * ciphertxt, * out, iv[R_AES_BLOCK_BYTES];
  rsize plainsize, ciphersize;

  r_assert_cmpptr ((plaintxt = r_str_hex_mem (data->plaintxt, &plainsize)), !=, NULL);
  r_assert_cmpptr ((ciphertxt = r_str_hex_mem (data->ciphertxt, &ciphersize)), !=, NULL);
  r_assert_cmpuint (plainsize, ==, ciphersize);

  r_assert_cmpptr ((cipher = r_cipher_aes_new_from_hex (R_CRYPTO_CIPHER_MODE_CTR, data->key)), !=, NULL);
  r_assert_cmpuint (cipher->info->keybits, ==, data->keybits);

  out = r_malloc (ciphersize);
  r_assert_cmpuint (r_str_hex_to_binary (data->iv, iv, R_AES_BLOCK_BYTES), ==, R_AES_BLOCK_BYTES);
  r_assert_cmpint (r_cipher_aes_ctr_encrypt (cipher, out, ciphersize, plaintxt, iv, sizeof (iv)), ==, R_CRYPTO_CIPHER_OK);
  r_assert_cmpmem (out, ==, ciphertxt, ciphersize);

  r_assert_cmpuint (r_str_hex_to_binary (data->iv, iv, R_AES_BLOCK_BYTES), ==, R_AES_BLOCK_BYTES);
  r_assert_cmpint (r_cipher_aes_ctr_decrypt (cipher, out, plainsize, ciphertxt, iv, sizeof (iv)), ==, R_CRYPTO_CIPHER_OK);
  r_assert_cmpmem (out, ==, plaintxt, plainsize);

  r_crypto_cipher_unref (cipher);
  r_free (plaintxt);
  r_free (ciphertxt);
  r_free (out);
}
RTEST_END;


/* The whole block is the counter (SP 800-38A B.1), so a carry goes all the way up. */
static const rchar * const ctr_carry_test_data[] = {
  "000000000000000000000000000000ff",
  "000102030405060708090a0bfffffffe",
  "0001020304050607ffffffffffffffff",
  "00ffffffffffffffffffffffffffffff",
  "fffffffffffffffffffffffffffffffd",
};

RTEST_LOOP (raes, ctr_carry, RTEST_FAST, 0, R_N_ELEMENTS (ctr_carry_test_data))
{
  static const rchar key[] = "2b7e151628aed2a6abf7158809cf4f3c";
  static const ruint8 zero[9 * R_AES_BLOCK_BYTES] = { 0 };
  RCryptoCipher * ctr, * ecb;
  ruint8 iv[R_AES_BLOCK_BYTES], count[R_AES_BLOCK_BYTES];
  ruint8 out[sizeof (zero)], expect[sizeof (zero)];
  rsize i, j;

  r_assert_cmpptr ((ctr = r_cipher_aes_new_from_hex (R_CRYPTO_CIPHER_MODE_CTR, key)), !=, NULL);
  r_assert_cmpptr ((ecb = r_cipher_aes_new_from_hex (R_CRYPTO_CIPHER_MODE_ECB, key)), !=, NULL);
  r_assert_cmpuint (r_str_hex_to_binary (ctr_carry_test_data[__i], iv, sizeof (iv)), ==, sizeof (iv));

  r_memcpy (count, iv, sizeof (count));
  for (i = 0; i < sizeof (expect); i += R_AES_BLOCK_BYTES) {
    r_assert (r_cipher_aes_ecb_encrypt_block (ecb, &expect[i], count));
    for (j = sizeof (count); j > 0 && ++count[j - 1] == 0; j--);
  }

  r_assert_cmpint (r_cipher_aes_ctr_encrypt (ctr, out, sizeof (out), zero, iv, sizeof (iv)), ==, R_CRYPTO_CIPHER_OK);
  r_assert_cmpmem (out, ==, expect, sizeof (expect));
  r_assert_cmpmem (iv, ==, count, sizeof (count));

  r_crypto_cipher_unref (ctr);
  r_crypto_cipher_unref (ecb);
}
RTEST_END;

RCryptoCipherTestData CFB_test_data[] = {
  /* NIST SP 800-38A, F.3.13 / F.3.15 / F.3.17 -- CFB128 (full-block feedback) */
  { 128, "2b7e151628aed2a6abf7158809cf4f3c", "000102030405060708090a0b0c0d0e0f",
    "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
    "3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b26751f67a3cbb140b1808cf187a4f4dfc04b05357c5d1c0eeac4c66f9ff7f2e6" },
  { 192, "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b", "000102030405060708090a0b0c0d0e0f",
    "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
    "cdc80d6fddf18cab34c25909c99a417467ce7f7f81173621961a2b70171d3d7a2e1e8a1dd59b88b1c8e60fed1efac4c9c05f9f9ca9834fa042ae8fba584b09ff" },
  { 256, "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", "000102030405060708090a0b0c0d0e0f",
    "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
    "dc7e84bfda79164b7ecd8486985d386039ffed143b28b1c832113c6331e5407bdf10132415e54b92a13ed0a8267ae2f975a385741ab9cef82031623d55b1e471" },
};

RTEST_LOOP (raes, cfb, RTEST_FAST, 0, R_N_ELEMENTS (CFB_test_data))
{
  RCryptoCipherTestData * data = &CFB_test_data[__i];
  RCryptoCipher * cipher;
  ruint8 * plaintxt, * ciphertxt, * out, iv[R_AES_BLOCK_BYTES];
  rsize plainsize, ciphersize;

  r_assert_cmpptr ((plaintxt = r_str_hex_mem (data->plaintxt, &plainsize)), !=, NULL);
  r_assert_cmpptr ((ciphertxt = r_str_hex_mem (data->ciphertxt, &ciphersize)), !=, NULL);
  r_assert_cmpuint (plainsize, ==, ciphersize);

  r_assert_cmpptr ((cipher = r_cipher_aes_new_from_hex (R_CRYPTO_CIPHER_MODE_CFB, data->key)), !=, NULL);
  r_assert_cmpuint (cipher->info->keybits, ==, data->keybits);

  out = r_malloc (ciphersize);
  r_assert_cmpuint (r_str_hex_to_binary (data->iv, iv, R_AES_BLOCK_BYTES), ==, R_AES_BLOCK_BYTES);
  r_assert_cmpint (r_cipher_aes_cfb_encrypt (cipher, out, ciphersize, plaintxt, iv, sizeof (iv)), ==, R_CRYPTO_CIPHER_OK);
  r_assert_cmpmem (out, ==, ciphertxt, ciphersize);

  r_assert_cmpuint (r_str_hex_to_binary (data->iv, iv, R_AES_BLOCK_BYTES), ==, R_AES_BLOCK_BYTES);
  r_assert_cmpint (r_cipher_aes_cfb_decrypt (cipher, out, plainsize, ciphertxt, iv, sizeof (iv)), ==, R_CRYPTO_CIPHER_OK);
  r_assert_cmpmem (out, ==, plaintxt, plainsize);

  r_crypto_cipher_unref (cipher);
  r_free (plaintxt);
  r_free (ciphertxt);
  r_free (out);
}
RTEST_END;


RCryptoCipherTestData OFB_test_data[] = {
  /* NIST SP 800-38A, F.4.1 / F.4.3 / F.4.5 -- OFB */
  { 128, "2b7e151628aed2a6abf7158809cf4f3c", "000102030405060708090a0b0c0d0e0f",
    "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
    "3b3fd92eb72dad20333449f8e83cfb4a7789508d16918f03f53c52dac54ed8259740051e9c5fecf64344f7a82260edcc304c6528f659c77866a510d9c1d6ae5e" },
  { 192, "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b", "000102030405060708090a0b0c0d0e0f",
    "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
    "cdc80d6fddf18cab34c25909c99a4174fcc28b8d4c63837c09e81700c11004018d9a9aeac0f6596f559c6d4daf59a5f26d9f200857ca6c3e9cac524bd9acc92a" },
  { 256, "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", "000102030405060708090a0b0c0d0e0f",
    "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
    "dc7e84bfda79164b7ecd8486985d38604febdc6740d20b3ac88f6ad82a4fb08d71ab47a086e86eedf39d1c5bba97c4080126141d67f37be8538f5a8be740e484" },
};

RTEST_LOOP (raes, ofb, RTEST_FAST, 0, R_N_ELEMENTS (OFB_test_data))
{
  RCryptoCipherTestData * data = &OFB_test_data[__i];
  RCryptoCipher * cipher;
  ruint8 * plaintxt, * ciphertxt, * out, iv[R_AES_BLOCK_BYTES];
  rsize plainsize, ciphersize;

  r_assert_cmpptr ((plaintxt = r_str_hex_mem (data->plaintxt, &plainsize)), !=, NULL);
  r_assert_cmpptr ((ciphertxt = r_str_hex_mem (data->ciphertxt, &ciphersize)), !=, NULL);
  r_assert_cmpuint (plainsize, ==, ciphersize);

  r_assert_cmpptr ((cipher = r_cipher_aes_new_from_hex (R_CRYPTO_CIPHER_MODE_OFB, data->key)), !=, NULL);
  r_assert_cmpuint (cipher->info->keybits, ==, data->keybits);

  out = r_malloc (ciphersize);
  r_assert_cmpuint (r_str_hex_to_binary (data->iv, iv, R_AES_BLOCK_BYTES), ==, R_AES_BLOCK_BYTES);
  r_assert_cmpint (r_cipher_aes_ofb_encrypt (cipher, out, ciphersize, plaintxt, iv, sizeof (iv)), ==, R_CRYPTO_CIPHER_OK);
  r_assert_cmpmem (out, ==, ciphertxt, ciphersize);

  r_assert_cmpuint (r_str_hex_to_binary (data->iv, iv, R_AES_BLOCK_BYTES), ==, R_AES_BLOCK_BYTES);
  r_assert_cmpint (r_cipher_aes_ofb_decrypt (cipher, out, plainsize, ciphertxt, iv, sizeof (iv)), ==, R_CRYPTO_CIPHER_OK);
  r_assert_cmpmem (out, ==, plaintxt, plainsize);

  r_crypto_cipher_unref (cipher);
  r_free (plaintxt);
  r_free (ciphertxt);
  r_free (out);
}
RTEST_END;

/* AES-GCM vectors from NIST SP 800-38D Appendix B. */
typedef struct {
  ruint16 keybits;
  const rchar * key;
  const rchar * iv;
  const rchar * aad;
  const rchar * plaintxt;
  const rchar * ciphertxt;
  const rchar * tag;
} RAesGcmTestData;

static const RAesGcmTestData GCM_test_data[] = {
  { /* SP 800-38D test case 2 */
    .keybits = 128,
    .key = "00000000000000000000000000000000",
    .iv  = "000000000000000000000000",
    .aad = "",
    .plaintxt  = "00000000000000000000000000000000",
    .ciphertxt = "0388dace60b6a392f328c2b971b2fe78",
    .tag = "ab6e47d42cec13bdf53a67b21257bddf"
  },
  { /* SP 800-38D test case 3 */
    .keybits = 128,
    .key = "feffe9928665731c6d6a8f9467308308",
    .iv  = "cafebabefacedbaddecaf888",
    .aad = "",
    .plaintxt  = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da"
                 "2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525"
                 "b16aedf5aa0de657ba637b391aafd255",
    .ciphertxt = "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e0"
                 "35c17e2329aca12e21d514b25466931c7d8f6a5aac84aa05"
                 "1ba30b396a0aac973d58e091473f5985",
    .tag = "4d5c2af327cd64a62cf35abd2ba6fab4"
  },
  { /* SP 800-38D test case 4: AAD + partial last plaintext block */
    .keybits = 128,
    .key = "feffe9928665731c6d6a8f9467308308",
    .iv  = "cafebabefacedbaddecaf888",
    .aad = "feedfacedeadbeeffeedfacedeadbeefabaddad2",
    .plaintxt  = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da"
                 "2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525"
                 "b16aedf5aa0de657ba637b39",
    .ciphertxt = "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e0"
                 "35c17e2329aca12e21d514b25466931c7d8f6a5aac84aa05"
                 "1ba30b396a0aac973d58e091",
    .tag = "5bc94fbc3221a5db94fae95ae7121a47"
  },
  { /* SP 800-38D test case 8 (AES-192, zero key, single-block zero plaintext) */
    .keybits = 192,
    .key = "00000000000000000000000000000000"
           "0000000000000000",
    .iv  = "000000000000000000000000",
    .aad = "",
    .plaintxt  = "00000000000000000000000000000000",
    .ciphertxt = "98e7247c07f0fe411c267e4384b0f600",
    .tag = "2ff58d80033927ab8ef4d4587514f0fb"
  },
  { /* SP 800-38D test case 10 (AES-192 with AAD + partial block) */
    .keybits = 192,
    .key = "feffe9928665731c6d6a8f9467308308"
           "feffe9928665731c",
    .iv  = "cafebabefacedbaddecaf888",
    .aad = "feedfacedeadbeeffeedfacedeadbeefabaddad2",
    .plaintxt  = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da"
                 "2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525"
                 "b16aedf5aa0de657ba637b39",
    .ciphertxt = "3980ca0b3c00e841eb06fac4872a2757859e1ceaa6efd984"
                 "628593b40ca1e19c7d773d00c144c525ac619d18c84a3f47"
                 "18e2448b2fe324d9ccda2710",
    .tag = "2519498e80f1478f37ba55bd6d27618c"
  },
  { /* SP 800-38D test case 14 (AES-256, zero key, single-block zero plaintext) */
    .keybits = 256,
    .key = "00000000000000000000000000000000"
           "00000000000000000000000000000000",
    .iv  = "000000000000000000000000",
    .aad = "",
    .plaintxt  = "00000000000000000000000000000000",
    .ciphertxt = "cea7403d4d606b6e074ec5d3baf39d18",
    .tag = "d0d1c8a799996bf0265b98b5d48ab919"
  },
  { /* SP 800-38D test case 16 (AES-256 with AAD + partial block) */
    .keybits = 256,
    .key = "feffe9928665731c6d6a8f9467308308"
           "feffe9928665731c6d6a8f9467308308",
    .iv  = "cafebabefacedbaddecaf888",
    .aad = "feedfacedeadbeeffeedfacedeadbeefabaddad2",
    .plaintxt  = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da"
                 "2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525"
                 "b16aedf5aa0de657ba637b39",
    .ciphertxt = "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c9"
                 "7598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838"
                 "c5f61e6393ba7a0abcc9f662",
    .tag = "76fc6ece0f4e1768cddf8853bb2d551b"
  },
  { /* 200-byte AES-256-GCM, exercises 3 full 4-way CTR iterations +
     * trailing partial block. Generated with pyca/cryptography. */
    .keybits = 256,
    .key = "feffe9928665731c6d6a8f9467308308"
           "feffe9928665731c6d6a8f9467308308",
    .iv  = "cafebabefacedbaddecaf888",
    .aad = "feedfacedeadbeeffeedfacedeadbeefabaddad2",
    .plaintxt  = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
                 "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
                 "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"
                 "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"
                 "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
                 "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
                 "c0c1c2c3c4c5c6c7",
    .ciphertxt = "8b1df1d665d77de5592f346d897c6ae8f28c379cbec4210443cd889bb37945c7"
                 "b0ada0fee8409449a056af1f3309133244adc1a50d82aa6a3e93b760af12f9c7"
                 "24ee3915a4a83b0d00dcc456bab5aea08ccfbce7bf43ff5e032e478d049947aa"
                 "079af6eb7e11f5143d36b7161c5aa3c2f0ff1bcc1abe72b8d64a51d469f49a2c"
                 "3c18b3626061aba40267453583a5c2d0dac05bf17b416ca2cf8fea3aa56510e6"
                 "5c50d9373ca33d90f9bc09db6a51d324fdeeabe11aefcba64855a71ec040796d"
                 "18dde7d762c2ca65",
    .tag = "bf064656ce9919b2c9df3879f520e4d5"
  }
};

RTEST_LOOP (raes, gcm, RTEST_FAST, 0, R_N_ELEMENTS (GCM_test_data))
{
  const RAesGcmTestData * data = &GCM_test_data[__i];
  RCryptoCipher * cipher;
  ruint8 key[32];
  ruint8 iv[12];
  ruint8 aad[64];
  ruint8 * plaintxt;
  ruint8 * ciphertxt;
  ruint8 tag[16];
  ruint8 outtag[16];
  ruint8 * out;
  rsize plainsize, aadsize, tagsize;
  rsize keysize = data->keybits / 8;

  plainsize  = r_strlen (data->plaintxt) / 2;
  aadsize    = r_strlen (data->aad) / 2;
  tagsize    = r_strlen (data->tag) / 2;
  plaintxt   = r_malloc (plainsize);
  ciphertxt  = r_malloc (plainsize);
  out        = r_malloc (plainsize);
  r_assert_cmpuint (r_str_hex_to_binary (data->key, key, keysize), ==, keysize);
  r_assert_cmpuint (r_str_hex_to_binary (data->iv, iv, sizeof (iv)), ==, sizeof (iv));
  if (aadsize > 0)
    r_assert_cmpuint (r_str_hex_to_binary (data->aad, aad, aadsize), ==, aadsize);
  r_assert_cmpuint (r_str_hex_to_binary (data->plaintxt, plaintxt, plainsize), ==, plainsize);
  r_assert_cmpuint (r_str_hex_to_binary (data->ciphertxt, ciphertxt, plainsize), ==, plainsize);
  r_assert_cmpuint (r_str_hex_to_binary (data->tag, tag, tagsize), ==, tagsize);

  r_assert_cmpptr ((cipher = r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_GCM,
          data->keybits, key)), !=, NULL);
  r_assert (r_crypto_cipher_is_aead (cipher));

  /* Encrypt: produces matching ciphertext + tag. */
  r_assert_cmpint (r_crypto_cipher_encrypt_aead (cipher, out, plainsize, plaintxt,
        aadsize > 0 ? aad : NULL, aadsize, iv, sizeof (iv),
        outtag, tagsize), ==, R_CRYPTO_CIPHER_OK);
  r_assert_cmpmem (out, ==, ciphertxt, plainsize);
  r_assert_cmpmem (outtag, ==, tag, tagsize);

  /* Decrypt: recovers plaintext and verifies tag. */
  r_assert_cmpint (r_crypto_cipher_decrypt_aead (cipher, out, plainsize, ciphertxt,
        aadsize > 0 ? aad : NULL, aadsize, iv, sizeof (iv),
        tag, tagsize), ==, R_CRYPTO_CIPHER_OK);
  r_assert_cmpmem (out, ==, plaintxt, plainsize);

  /* Decrypt with a tampered tag fails with AUTH_FAILED. */
  {
    ruint8 badtag[16];
    r_memcpy (badtag, tag, tagsize);
    badtag[0] ^= 0x01;
    r_assert_cmpint (r_crypto_cipher_decrypt_aead (cipher, out, plainsize, ciphertxt,
          aadsize > 0 ? aad : NULL, aadsize, iv, sizeof (iv),
          badtag, tagsize), ==, R_CRYPTO_CIPHER_AUTH_FAILED);
  }

  /* Calling the non-AEAD entry point on a GCM cipher is rejected. */
  r_assert_cmpint (r_crypto_cipher_encrypt (cipher, out, plainsize, plaintxt,
        iv, sizeof (iv)), ==, R_CRYPTO_CIPHER_NEEDS_AEAD);

  r_crypto_cipher_unref (cipher);
  r_free (plaintxt);
  r_free (ciphertxt);
  r_free (out);
}
RTEST_END;

/* AES-CCM vectors from RFC 3610 §8 (test packet vectors 1-2),
 * NIST SP 800-38C Appendix C (examples 1-3) and Wycheproof (aes_ccm_test.json). */
typedef struct {
  ruint16 keybits;
  const rchar * key;
  const rchar * iv;
  const rchar * aad;
  const rchar * plaintxt;
  const rchar * ciphertxt;
  const rchar * tag;
} RAesCcmTestData;

static const RAesCcmTestData CCM_test_data[] = {
  { /* NIST SP 800-38C example 1: N=7, M=4 */
    .keybits = 128,
    .key = "404142434445464748494a4b4c4d4e4f",
    .iv  = "10111213141516",
    .aad = "0001020304050607",
    .plaintxt  = "20212223",
    .ciphertxt = "7162015b",
    .tag = "4dac255d"
  },
  { /* NIST SP 800-38C example 2: N=8, M=6 */
    .keybits = 128,
    .key = "404142434445464748494a4b4c4d4e4f",
    .iv  = "1011121314151617",
    .aad = "000102030405060708090a0b0c0d0e0f",
    .plaintxt  = "202122232425262728292a2b2c2d2e2f",
    .ciphertxt = "d2a1f0e051ea5f62081a7792073d593d",
    .tag = "1fc64fbfaccd"
  },
  { /* RFC 3610 test vector 1: N=13, M=8 */
    .keybits = 128,
    .key = "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf",
    .iv  = "00000003020100a0a1a2a3a4a5",
    .aad = "0001020304050607",
    .plaintxt  = "08090a0b0c0d0e0f101112131415161718191a1b1c1d1e",
    .ciphertxt = "588c979a61c663d2f066d0c2c0f989806d5f6b61dac384",
    .tag = "17e8d12cfdf926e0"
  },
  { /* Wycheproof 274: N=7, M=16 */
    .keybits = 192,
    .key = "095fa678a104e9c3d246304c5dddee045ddab3d79ea8a726",
    .iv  = "febf6bf7dd16a7",
    .aad = "6a4490ba9f61db88",
    .plaintxt  = "d25ecfa877896030058dcacab3159cb3",
    .ciphertxt = "f3578aca6d3ccbc916f5c1d71a45878e",
    .tag = "8c732f4a571bf105c6ed1cef6fab2876"
  },
  { /* Wycheproof 394: N=12, M=4 */
    .keybits = 192,
    .key = "a7acdc89a86ada3190da954e029bd3d58e05bbee0272cc94",
    .iv  = "4aca5938a88a698ec745b443",
    .aad = "9cfcfd284ed35fa11104e52856fa3d08",
    .plaintxt  = "64187387c7cf3b562063ab3545ca71aa",
    .ciphertxt = "9702e5119a1b3a09e7c80e65e82bb8c8",
    .tag = "4612d0bf"
  },
  { /* Wycheproof 340: N=13, M=16 */
    .keybits = 256,
    .key = "a6938b2e56d5dc55665956840ac690c8ac9ff421cc062fc34209f7715f2d526e",
    .iv  = "ad37de72d3521546d5ff51462b",
    .aad = "0a3809bc563c6675",
    .plaintxt  = "9d286bcc115f10b2caa8c5d8daa91ec7",
    .ciphertxt = "4ed4dbc8aa8cf6375021d15e43c1f6c3",
    .tag = "bfba9c41ec63aa296b1446b888b6251c"
  },
  { /* Wycheproof 458: N=12, M=8 */
    .keybits = 256,
    .key = "7160434720504dce28845625a3423166d9b5025d975c6ee47299bb5bd677dbeb",
    .iv  = "0296c95b44c17463434c7e19",
    .aad = "19082bf57b6c4130eac58c0526a044ee",
    .plaintxt  = "c66a48615b62d2d85ea82ee4d528a03a",
    .ciphertxt = "8934ea7afb44fdca4027ed9bbb247358",
    .tag = "b333f0e1383cf3e8"
  },
};

RTEST_LOOP (raes, ccm, RTEST_FAST, 0, R_N_ELEMENTS (CCM_test_data))
{
  const RAesCcmTestData * data = &CCM_test_data[__i];
  RCryptoCipher * cipher;
  ruint8 key[32];
  ruint8 iv[16];
  ruint8 aad[64];
  ruint8 * plaintxt;
  ruint8 * ciphertxt;
  ruint8 tag[16];
  ruint8 outtag[16];
  ruint8 * out;
  rsize plainsize, aadsize, ivsize, tagsize;
  rsize keysize = data->keybits / 8;

  plainsize  = r_strlen (data->plaintxt) / 2;
  aadsize    = r_strlen (data->aad) / 2;
  ivsize     = r_strlen (data->iv) / 2;
  tagsize    = r_strlen (data->tag) / 2;
  plaintxt   = r_malloc (plainsize);
  ciphertxt  = r_malloc (plainsize);
  out        = r_malloc (plainsize);
  r_assert_cmpuint (r_str_hex_to_binary (data->key, key, keysize), ==, keysize);
  r_assert_cmpuint (r_str_hex_to_binary (data->iv, iv, ivsize), ==, ivsize);
  if (aadsize > 0)
    r_assert_cmpuint (r_str_hex_to_binary (data->aad, aad, aadsize), ==, aadsize);
  r_assert_cmpuint (r_str_hex_to_binary (data->plaintxt, plaintxt, plainsize), ==, plainsize);
  r_assert_cmpuint (r_str_hex_to_binary (data->ciphertxt, ciphertxt, plainsize), ==, plainsize);
  r_assert_cmpuint (r_str_hex_to_binary (data->tag, tag, tagsize), ==, tagsize);

  r_assert_cmpptr ((cipher = r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_CCM,
          data->keybits, key)), !=, NULL);
  r_assert (r_crypto_cipher_is_aead (cipher));

  r_assert_cmpint (r_crypto_cipher_encrypt_aead (cipher, out, plainsize, plaintxt,
        aadsize > 0 ? aad : NULL, aadsize, iv, ivsize,
        outtag, tagsize), ==, R_CRYPTO_CIPHER_OK);
  r_assert_cmpmem (out, ==, ciphertxt, plainsize);
  r_assert_cmpmem (outtag, ==, tag, tagsize);

  r_assert_cmpint (r_crypto_cipher_decrypt_aead (cipher, out, plainsize, ciphertxt,
        aadsize > 0 ? aad : NULL, aadsize, iv, ivsize,
        tag, tagsize), ==, R_CRYPTO_CIPHER_OK);
  r_assert_cmpmem (out, ==, plaintxt, plainsize);

  {
    ruint8 badtag[16];
    r_memcpy (badtag, tag, tagsize);
    badtag[0] ^= 0x01;
    r_assert_cmpint (r_crypto_cipher_decrypt_aead (cipher, out, plainsize, ciphertxt,
          aadsize > 0 ? aad : NULL, aadsize, iv, ivsize,
          badtag, tagsize), ==, R_CRYPTO_CIPHER_AUTH_FAILED);
  }

  r_crypto_cipher_unref (cipher);
  r_free (plaintxt);
  r_free (ciphertxt);
  r_free (out);
}
RTEST_END;

RTEST (raes, free_wipes_cipher_state, RTEST_FAST)
{
  /* Sentinel-tagged AES key: if freeing the cipher fails to wipe its
   * state before r_free, the bytes survive in the freed-buffer pile the
   * allocator hook captured. ECB keeps the raw key in that state on
   * every backend. */
  static const ruint8 sentinel_key[32] = {
    0xCA, 0xFE, 0xBA, 0xBE, 0xDE, 0xAD, 0xBE, 0xEF,
    0xFE, 0xED, 0xFA, 0xCE, 0xBA, 0xAD, 0xF0, 0x0D,
    0x13, 0x37, 0xC0, 0xDE, 0xB1, 0x05, 0xF0, 0x0D,
    0x8B, 0xAD, 0xF0, 0x0D, 0x0F, 0xF1, 0xCE, 0x42
  };
  RCryptoCipher * cipher;

  r_wipe_witness_install ();
  r_assert_cmpptr ((cipher = r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_ECB, 256, sentinel_key)), !=, NULL);
  r_crypto_cipher_unref (cipher);
  r_wipe_witness_uninstall ();

  r_assert (!r_wipe_witness_freed_contains (sentinel_key, sizeof (sentinel_key)));
}
RTEST_END;

RTEST (raes, mode_functions_require_matching_cipher, RTEST_FAST)
{
  static const ruint8 key[16] = { 0 };
  ruint8 iv[16] = { 0 }, tag[16] = { 0 }, buf[32] = { 0 }, out[40];
  rsize outsize;
  RCryptoCipher * cbc, * gcm, * chacha;

  r_assert_cmpptr ((cbc = r_cipher_aes_128_cbc_new (key)), !=, NULL);
  r_assert_cmpptr ((gcm = r_cipher_aes_128_gcm_new (key)), !=, NULL);
  r_assert_cmpptr ((chacha = r_cipher_chacha20_poly1305_new (buf)), !=, NULL);

  r_assert (!r_cipher_aes_ecb_encrypt_block (cbc, out, buf));
  r_assert (!r_cipher_aes_ecb_decrypt_block (cbc, out, buf));
  r_assert (!r_cipher_aes_key_wrap (cbc, out, buf, 16));
  r_assert (!r_cipher_aes_key_unwrap (cbc, out, buf, 24));
  r_assert (!r_cipher_aes_key_wrap_pad (cbc, out, buf, 16));
  r_assert (!r_cipher_aes_key_unwrap_pad (cbc, out, &outsize, buf, 24));

  r_assert_cmpint (r_cipher_aes_ecb_encrypt (cbc, out, 16, buf, NULL, 0), ==, R_CRYPTO_CIPHER_INVAL);
  r_assert_cmpint (r_cipher_aes_ctr_encrypt (cbc, out, 16, buf, iv, 16), ==, R_CRYPTO_CIPHER_INVAL);
  r_assert_cmpint (r_cipher_aes_cbc_encrypt (cbc, out, 16, buf, NULL, 16), ==, R_CRYPTO_CIPHER_INVAL);
  r_assert_cmpint (r_crypto_cipher_decrypt (cbc, out, 16, buf, NULL, 16), ==, R_CRYPTO_CIPHER_INVAL);
  r_assert_cmpint (r_cipher_aes_cbc_encrypt (gcm, out, 16, buf, iv, 16), ==, R_CRYPTO_CIPHER_INVAL);
  r_assert_cmpint (r_cipher_aes_ccm_encrypt (gcm, out, 16, buf, NULL, 0, iv, 12, tag, 16),
      ==, R_CRYPTO_CIPHER_INVAL);
  r_assert_cmpint (r_cipher_aes_gcm_encrypt (chacha, out, 16, buf, NULL, 0, iv, 12, tag, 16),
      ==, R_CRYPTO_CIPHER_INVAL);
  r_assert_cmpint (r_cipher_aes_gcm_encrypt (gcm, out, 16, buf, NULL, 0, iv, 12, tag, 16),
      ==, R_CRYPTO_CIPHER_OK);

  /* A failed AEAD decrypt zeroes dst, whatever the backend left there. */
  tag[0] ^= 1;
  r_memset (buf, 0xaa, 16);
  r_assert_cmpint (r_cipher_aes_gcm_decrypt (gcm, buf, 16, out, NULL, 0, iv, 12, tag, 16),
      ==, R_CRYPTO_CIPHER_AUTH_FAILED);
  r_assert_cmpmem (buf, ==, key, 16);

  r_crypto_cipher_unref (chacha);
  r_crypto_cipher_unref (gcm);
  r_crypto_cipher_unref (cbc);
}
RTEST_END;

typedef struct {
  const rchar * kek, * keydata, * wrapped;
} RAesKeyWrapTestData;

/* RFC 3394 4 */
static const RAesKeyWrapTestData key_wrap_test_data[] = {
  { "000102030405060708090A0B0C0D0E0F",
    "00112233445566778899AABBCCDDEEFF",
    "1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5" }, /* 4.1 */
  { "000102030405060708090A0B0C0D0E0F1011121314151617",
    "00112233445566778899AABBCCDDEEFF",
    "96778B25AE6CA435F92B5B97C050AED2468AB8A17AD84E5D" }, /* 4.2 */
  { "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
    "00112233445566778899AABBCCDDEEFF",
    "64E8C3F9CE0F5BA263E9777905818A2A93C8191E7D6E8AE7" }, /* 4.3 */
  { "000102030405060708090A0B0C0D0E0F1011121314151617",
    "00112233445566778899AABBCCDDEEFF0001020304050607",
    "031D33264E15D33268F24EC260743EDCE1C6C7DDEE725A936BA814915C6762D2" }, /* 4.4 */
  { "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
    "00112233445566778899AABBCCDDEEFF0001020304050607",
    "A8F9BC1612C68B3FF6E6F4FBE30E71E4769C8B80A32CB8958CD5D17D6B254DA1" }, /* 4.5 */
  { "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
    "00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F",
    "28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21" }, /* 4.6 */
};

RTEST_LOOP (raes, key_wrap_rfc3394, RTEST_FAST, 0, R_N_ELEMENTS (key_wrap_test_data))
{
  const RAesKeyWrapTestData * data = &key_wrap_test_data[__i];
  RCryptoCipher * cipher;
  ruint8 * pt, * expect, out[40], back[32];
  rsize size, wrapped;

  r_assert_cmpptr ((pt = r_str_hex_mem (data->keydata, &size)), !=, NULL);
  r_assert_cmpptr ((expect = r_str_hex_mem (data->wrapped, &wrapped)), !=, NULL);
  r_assert_cmpuint (wrapped, ==, R_AES_KEY_WRAP_SIZE (size));
  r_assert_cmpptr ((cipher = r_cipher_aes_new_from_hex (R_CRYPTO_CIPHER_MODE_ECB, data->kek)), !=, NULL);

  r_assert (r_cipher_aes_key_wrap (cipher, out, pt, size));
  r_assert_cmpmem (out, ==, expect, wrapped);

  r_assert (r_cipher_aes_key_unwrap (cipher, back, expect, wrapped));
  r_assert_cmpmem (back, ==, pt, size);

  r_crypto_cipher_unref (cipher);
  r_free (pt);
  r_free (expect);
}
RTEST_END;

static const RAesKeyWrapTestData key_wrap_pad_test_data[] = {
  /* RFC 5649 6 */
  { "5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8",
    "c37b7e6492584340bed12207808941155068f738",
    "138bdeaa9b8fa7fc61f97742e72248ee5ae6ae5360d1ae6a5f54f373fa543b6a" },
  { "5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8",
    "466f7250617369",
    "afbeb0f07dfbf5419200f2ccb50bb24f" },
  /* Wycheproof aes_kwp_test.json 19 */
  { "1abf4b7fa2bb62a78f09ddab04625dca",
    "8571f282b18b64ec5e",
    "6787816804b3127d0ca4073f1dba5c4d3db1ec9c227e6556" },
  /* Wycheproof aes_kwp_test.json 179 */
  { "1abf4b7fa2bb62a78f09ddab04625dcacdd9e551d1a69b6b162baa53d2700093",
    "1723eb9d000916996a",
    "db7e73da22219e1baac0f4e955c3db2b900b5d3078f94b59" },
};

RTEST_LOOP (raes, key_wrap_pad_rfc5649, RTEST_FAST, 0, R_N_ELEMENTS (key_wrap_pad_test_data))
{
  const RAesKeyWrapTestData * data = &key_wrap_pad_test_data[__i];
  RCryptoCipher * cipher;
  ruint8 * pt, * expect, out[32], back[32];
  rsize size, wrapped, backsize;

  r_assert_cmpptr ((pt = r_str_hex_mem (data->keydata, &size)), !=, NULL);
  r_assert_cmpptr ((expect = r_str_hex_mem (data->wrapped, &wrapped)), !=, NULL);
  r_assert_cmpuint (wrapped, ==, R_AES_KEY_WRAP_PAD_SIZE (size));
  r_assert_cmpuint (wrapped, <=, sizeof (out));
  r_assert_cmpptr ((cipher = r_cipher_aes_new_from_hex (R_CRYPTO_CIPHER_MODE_ECB, data->kek)), !=, NULL);

  r_assert (r_cipher_aes_key_wrap_pad (cipher, out, pt, size));
  r_assert_cmpmem (out, ==, expect, wrapped);

  r_assert (r_cipher_aes_key_unwrap_pad (cipher, back, &backsize, expect, wrapped));
  r_assert_cmpuint (backsize, ==, size);
  r_assert_cmpmem (back, ==, pt, size);

  r_crypto_cipher_unref (cipher);
  r_free (pt);
  r_free (expect);
}
RTEST_END;

/* Round-trip every padded length 1..64 with a 256-bit KEK, and confirm the
 * recovered length is exact. */
RTEST (raes, key_wrap_pad_roundtrip, RTEST_FAST)
{
  static const rchar kek[] =
    "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F";
  RCryptoCipher * cipher;
  ruint8 pt[64], out[72], back[72];
  rsize n, backsize, i;

  r_assert_cmpptr ((cipher = r_cipher_aes_new_from_hex (R_CRYPTO_CIPHER_MODE_ECB, kek)), !=, NULL);
  for (i = 0; i < sizeof (pt); i++)
    pt[i] = (ruint8)(i * 7 + 1);

  for (n = 1; n <= sizeof (pt); n++) {
    r_assert (r_cipher_aes_key_wrap_pad (cipher, out, pt, n));
    r_assert (r_cipher_aes_key_unwrap_pad (cipher, back, &backsize, out,
          R_AES_KEY_WRAP_PAD_SIZE (n)));
    r_assert_cmpuint (backsize, ==, n);
    r_assert_cmpmem (back, ==, pt, n);
  }

  r_crypto_cipher_unref (cipher);
}
RTEST_END;

/* Bad arguments and integrity failures must be rejected, not silently accepted. */
RTEST (raes, key_wrap_failures, RTEST_FAST)
{
  static const rchar kek[] = "000102030405060708090A0B0C0D0E0F";
  RCryptoCipher * cipher;
  static const ruint8 zero[16] = { 0 };
  ruint8 pt[16] = { 0 }, out[24], back[16];
  rsize backsize;

  r_assert_cmpptr ((cipher = r_cipher_aes_new_from_hex (R_CRYPTO_CIPHER_MODE_ECB, kek)), !=, NULL);

  /* RFC 3394 requires a multiple of 8, at least 16 (wrap) / 24 (unwrap). */
  r_assert (!r_cipher_aes_key_wrap (cipher, out, pt, 8));
  r_assert (!r_cipher_aes_key_wrap (cipher, out, pt, 20));
  r_assert (!r_cipher_aes_key_wrap (NULL, out, pt, 16));
  r_assert (!r_cipher_aes_key_unwrap (cipher, back, out, 16));
  /* RFC 5649 rejects an empty plaintext and an unwrap shorter than a block. */
  r_assert (!r_cipher_aes_key_wrap_pad (cipher, out, pt, 0));
  r_assert (!r_cipher_aes_key_unwrap_pad (cipher, back, &backsize, out, 8));

  /* A tampered wrapped blob fails the integrity check. */
  r_assert (r_cipher_aes_key_wrap (cipher, out, pt, sizeof (pt)));
  out[3] ^= 0x80;
  r_assert (!r_cipher_aes_key_unwrap (cipher, back, out, 24));
  r_assert_cmpmem (back, ==, zero, sizeof (back));
  out[3] ^= 0x80;
  r_assert (r_cipher_aes_key_wrap_pad (cipher, out, pt, sizeof (pt)));
  out[0] ^= 0x01;
  r_assert (!r_cipher_aes_key_unwrap_pad (cipher, back, &backsize, out, 24));
  r_assert_cmpmem (back, ==, zero, sizeof (back));

  r_crypto_cipher_unref (cipher);
}
RTEST_END;

RTEST (raes, reused_cipher_matches_fresh, RTEST_FAST)
{
  static const RCryptoCipherMode modes[] = {
    R_CRYPTO_CIPHER_MODE_CBC, R_CRYPTO_CIPHER_MODE_CTR,
    R_CRYPTO_CIPHER_MODE_CFB, R_CRYPTO_CIPHER_MODE_OFB,
  };
  static const rsize sizes[] = { 5, 16, 21, 64, 3, 48 };
  ruint8 key[16], in[64], a[64], b[64], iva[16], ivb[16], tag[16], badtag[16];
  RCryptoCipher * c, * fresh;
  rsize m, i;

  for (i = 0; i < sizeof (in); i++)
    in[i] = (ruint8) (i * 7 + 1);
  for (i = 0; i < sizeof (key); i++)
    key[i] = (ruint8) (i + 0x40);

  for (m = 0; m < R_N_ELEMENTS (modes); m++) {
    r_assert_cmpptr ((c = r_cipher_aes_new (modes[m], 128, key)), !=, NULL);
    for (i = 0; i < R_N_ELEMENTS (sizes); i++) {
      if (modes[m] == R_CRYPTO_CIPHER_MODE_CBC && sizes[i] % 16 != 0)
        continue;
      r_assert_cmpptr ((fresh = r_cipher_aes_new (modes[m], 128, key)), !=, NULL);
      r_memset (iva, (int) i, sizeof (iva));
      r_memset (ivb, (int) i, sizeof (ivb));
      r_assert_cmpint (r_crypto_cipher_encrypt (c, a, sizes[i], in, iva, 16), ==, R_CRYPTO_CIPHER_OK);
      r_assert_cmpint (r_crypto_cipher_encrypt (fresh, b, sizes[i], in, ivb, 16), ==, R_CRYPTO_CIPHER_OK);
      r_assert_cmpmem (a, ==, b, sizes[i]);
      r_assert_cmpmem (iva, ==, ivb, 16);
      r_memset (iva, (int) i, sizeof (iva));
      r_assert_cmpint (r_crypto_cipher_decrypt (c, b, sizes[i], a, iva, 16), ==, R_CRYPTO_CIPHER_OK);
      r_assert_cmpmem (b, ==, in, sizes[i]);
      r_crypto_cipher_unref (fresh);
    }
    r_crypto_cipher_unref (c);
  }

  r_assert_cmpptr ((c = r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_GCM, 128, key)), !=, NULL);
  r_assert_cmpptr ((fresh = r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_GCM, 128, key)), !=, NULL);
  for (i = 0; i < R_N_ELEMENTS (sizes); i++) {
    r_memset (iva, (int) i, 12);
    r_assert_cmpint (r_crypto_cipher_encrypt_aead (c, a, sizes[i], in, key, 5, iva, 12, tag, 16), ==, R_CRYPTO_CIPHER_OK);
    r_assert_cmpint (r_crypto_cipher_encrypt_aead (fresh, b, sizes[i], in, key, 5, iva, 12, badtag, 16), ==, R_CRYPTO_CIPHER_OK);
    r_assert_cmpmem (a, ==, b, sizes[i]);
    r_assert_cmpmem (tag, ==, badtag, 16);
    badtag[0] ^= 1;
    r_assert_cmpint (r_crypto_cipher_decrypt_aead (c, b, sizes[i], a, key, 5, iva, 12, badtag, 16), ==, R_CRYPTO_CIPHER_AUTH_FAILED);
    r_assert_cmpint (r_crypto_cipher_decrypt_aead (c, b, sizes[i], a, key, 5, iva, 12, tag, 16), ==, R_CRYPTO_CIPHER_OK);
    r_assert_cmpmem (b, ==, in, sizes[i]);
  }
  r_crypto_cipher_unref (fresh);
  r_crypto_cipher_unref (c);

  r_assert_cmpptr ((c = r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_ECB, 128, key)), !=, NULL);
  r_assert_cmpptr ((fresh = r_cipher_aes_new (R_CRYPTO_CIPHER_MODE_ECB, 128, key)), !=, NULL);
  for (i = 0; i < 4; i++) {
    r_assert (r_cipher_aes_ecb_encrypt_block (c, a, in + 16 * i));
    r_assert (r_cipher_aes_ecb_encrypt_block (fresh, b, in + 16 * i));
    r_assert_cmpmem (a, ==, b, 16);
    r_assert (r_cipher_aes_ecb_decrypt_block (c, b, a));
    r_assert_cmpmem (b, ==, in + 16 * i, 16);
  }
  r_crypto_cipher_unref (fresh);
  r_crypto_cipher_unref (c);
}
RTEST_END;

typedef RCryptoCipher * (*RTestAeadNew) (const ruint8 * key);

static const struct {
  RTestAeadNew cipher_new;
  rsize tagsize;
} aead_reuse_data[] = {
  { r_cipher_aes_128_gcm_new, 16 },
  { r_cipher_aes_128_gcm_new, 12 },
  { r_cipher_chacha20_poly1305_new, 16 },
};

/* One cipher through sizes with and without a payload, in place, and after
 * a failed tag. */
RTEST_LOOP (raes, reused_aead_matches_fresh, RTEST_FAST, 0, R_N_ELEMENTS (aead_reuse_data))
{
  static const rsize sizes[] = { 64, 0, 5, 48, 1, 0, 33 };
  const rsize tagsize = aead_reuse_data[__i].tagsize;
  ruint8 key[32], in[64], a[64], b[64], iv[12], tag[16], freshtag[16];
  RCryptoCipher * c, * fresh;
  rsize i;

  for (i = 0; i < sizeof (in); i++)
    in[i] = (ruint8) (i * 7 + 1);
  r_memset (key, 0x42, sizeof (key));

  r_assert_cmpptr ((c = aead_reuse_data[__i].cipher_new (key)), !=, NULL);
  for (i = 0; i < R_N_ELEMENTS (sizes); i++) {
    r_assert_cmpptr ((fresh = aead_reuse_data[__i].cipher_new (key)), !=, NULL);
    r_memset (iv, (int) i, sizeof (iv));
    r_memcpy (a, in, sizeof (a));
    r_assert_cmpint (r_crypto_cipher_encrypt_aead (c, a, sizes[i], a, key, i, iv, 12, tag, tagsize), ==, R_CRYPTO_CIPHER_OK);
    r_assert_cmpint (r_crypto_cipher_encrypt_aead (fresh, b, sizes[i], in, key, i, iv, 12, freshtag, tagsize), ==, R_CRYPTO_CIPHER_OK);
    r_assert_cmpmem (a, ==, b, sizes[i]);
    r_assert_cmpmem (tag, ==, freshtag, tagsize);
    freshtag[tagsize - 1] ^= 1;
    r_assert_cmpint (r_crypto_cipher_decrypt_aead (c, b, sizes[i], a, key, i, iv, 12, freshtag, tagsize), ==, R_CRYPTO_CIPHER_AUTH_FAILED);
    r_assert_cmpint (r_crypto_cipher_decrypt_aead (c, a, sizes[i], a, key, i, iv, 12, tag, tagsize), ==, R_CRYPTO_CIPHER_OK);
    r_assert_cmpmem (a, ==, in, sizeof (a));
    r_crypto_cipher_unref (fresh);
  }
  r_crypto_cipher_unref (c);
}
RTEST_END;

/* Returns NULL when every round trip on the shared cipher came out right. */
static rpointer
shared_cipher_thread (rpointer data)
{
  static const ruint8 in[48] = { 1, 2, 3 };
  RCryptoCipher * c = data;
  ruint8 out[48], iv[12], tag[16];
  ruint i;

  for (i = 0; i < 500; i++) {
    r_memset (iv, (int) (i & 0xff), sizeof (iv));
    if (r_crypto_cipher_encrypt_aead (c, out, sizeof (out), in, NULL, 0,
          iv, 12, tag, 16) != R_CRYPTO_CIPHER_OK ||
        r_crypto_cipher_decrypt_aead (c, out, sizeof (out), out, NULL, 0,
          iv, 12, tag, 16) != R_CRYPTO_CIPHER_OK ||
        r_memcmp (in, out, sizeof (in)) != 0)
      return RUINT_TO_POINTER (1);
  }
  return NULL;
}

THREADS_RTEST (raes, shared_between_threads, RTEST_FAST)
{
  ruint8 key[16] = { 0x42 };
  RThread * threads[4];
  RCryptoCipher * c;
  rsize i;

  r_assert_cmpptr ((c = r_cipher_aes_128_gcm_new (key)), !=, NULL);
  for (i = 0; i < R_N_ELEMENTS (threads); i++)
    r_assert_cmpptr ((threads[i] = r_thread_new ("raes", shared_cipher_thread, c)), !=, NULL);
  for (i = 0; i < R_N_ELEMENTS (threads); i++) {
    r_assert_cmpptr (r_thread_join (threads[i]), ==, NULL);
    r_thread_unref (threads[i]);
  }
  r_crypto_cipher_unref (c);
}
RTEST_END;
