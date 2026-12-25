#ifndef __R_TEST_RSAPSS_CERT_H__
#define __R_TEST_RSAPSS_CERT_H__

/* Self-signed certificates (CN=rlib rsa-pss test) with 1024-bit keys for RSASSA-PSS
 * alone, made with openssl:
 *   openssl genpkey -algorithm RSA-PSS -pkeyopt rsa_keygen_bits:1024, with these too:
 *     sha384:   rsa_pss_keygen_md:sha384 rsa_pss_keygen_mgf1_md:sha384 rsa_pss_keygen_saltlen:48
 *     mgf1sha1: rsa_pss_keygen_md:sha256 rsa_pss_keygen_mgf1_md:sha1 rsa_pss_keygen_saltlen:32
 *   openssl req -x509 -not_before 20150101000000Z -not_after 21250101000000Z */
static const rchar testcertpem_rsapss[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIICSDCCAX2gAwIBAgIBATBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQCAQUA\n"
  "oRwwGgYJKoZIhvcNAQEIMA0GCWCGSAFlAwQCAQUAogMCASAwHDEaMBgGA1UEAwwR\n"
  "cmxpYiByc2EtcHNzIHRlc3QwIBcNMTUwMTAxMDAwMDAwWhgPMjEyNTAxMDEwMDAw\n"
  "MDBaMBwxGjAYBgNVBAMMEXJsaWIgcnNhLXBzcyB0ZXN0MIGdMAsGCSqGSIb3DQEB\n"
  "CgOBjQAwgYkCgYEAuXALCIZ1KiBfrduLjfmi1/OqYYHRzHUGrrq/UPJoJOli99e2\n"
  "MIiziBx81eyb2MFiNdUG3ODEJ87pTwANqRNAgs7Dnf6+2YXMpPrnoejkhMGpVr5X\n"
  "3bw8hBJxPYDX4qcbmS0X3wQCcMQmioiIE6C9TiebRO5IKRLBe0/QXtdJCRsCAwEA\n"
  "AaMyMDAwHQYDVR0OBBYEFLHOsElqhWw9vWr6odtQtiuKPwqsMA8GA1UdEwEB/wQF\n"
  "MAMBAf8wQQYJKoZIhvcNAQEKMDSgDzANBglghkgBZQMEAgEFAKEcMBoGCSqGSIb3\n"
  "DQEBCDANBglghkgBZQMEAgEFAKIDAgEgA4GBAKIQhADNOgmHAQB0astXjuUOEdlW\n"
  "PqsZOFNkMTIW8vr8JwxCnNkjkY208qfLJ+euF+XvZu+IUzfC1yyC7rT6ZZ5BPiE4\n"
  "jOdWC4tVg2hwwGv0UlxhRDJI+fiThBqvHjF0HuJnSx3Rag4/pYN+88AjwtifYQTr\n"
  "7d+rtvmvNK+eJ5V4\n"
  "-----END CERTIFICATE-----\n";

static const rchar testpkpem_rsapss[] =
  "-----BEGIN PRIVATE KEY-----\n"
  "MIICdQIBADALBgkqhkiG9w0BAQoEggJhMIICXQIBAAKBgQC5cAsIhnUqIF+t24uN\n"
  "+aLX86phgdHMdQauur9Q8mgk6WL317YwiLOIHHzV7JvYwWI11Qbc4MQnzulPAA2p\n"
  "E0CCzsOd/r7Zhcyk+ueh6OSEwalWvlfdvDyEEnE9gNfipxuZLRffBAJwxCaKiIgT\n"
  "oL1OJ5tE7kgpEsF7T9Be10kJGwIDAQABAoGBAK1bDEV9BX1LZIbwzob8j/rYhTjA\n"
  "lzRPVt70IDR5WVjggi/2jhDTSxr8nsuSdaNuLfTrYI4O5fHdIglDoIGmSNAoodHU\n"
  "Ca2NPPtHo0GBRhdHiVlLsIFO3ZuPnUO8sXkP5GLkpr4GJMf6VW5/lI+7Rh2/Ju1G\n"
  "0vHcO7kfUej92/XJAkEA5kOe12zJ8b5I1OrmA9lOFGWYYWwGwHcaIm+onkyC6yOP\n"
  "ac7Uwj6VakMVRfFq1Fi0xLjonS5LlLtKdyd2k3AcLwJBAM4p1eNTtXiGvyy1Rhkq\n"
  "0SJVU8AHwpQiQ+EiyCzlAr3heKiD/8T+ZFlRizFRnRhmN1Ry+F2V0/xQml9Y5Kfk\n"
  "StUCQG7G718CZnEXs2BDld8aJzcm3VVZLDJh2j/g6gUmGAHZvMARkkfU5fsWROC+\n"
  "UT/RYT4XG0mrIQ9vv1ZttN0fnV8CQCg9kjolBK7Z3kbjuyL+cIO7E/XPjfNMHOO8\n"
  "3kWlDbvyXpLF8Q6KeRvWBs1BmOBCU1pwdnoN3KrLMNabi0YaEWECQQCONCJW9xpJ\n"
  "jcnMEPOBxwPM/KYHlt0G4MeivPgxZPSGmGGJIFYBNVqoBB4WC+jbgsKT+nwvQflj\n"
  "qWHgjVh7MB6o\n"
  "-----END PRIVATE KEY-----\n";

/* The same key as an RSAPrivateKey, which doesn't say what it is for. */
static const rchar testpkpem_rsapss_rsa[] =
  "-----BEGIN RSA PRIVATE KEY-----\n"
  "MIICXQIBAAKBgQC5cAsIhnUqIF+t24uN+aLX86phgdHMdQauur9Q8mgk6WL317Yw\n"
  "iLOIHHzV7JvYwWI11Qbc4MQnzulPAA2pE0CCzsOd/r7Zhcyk+ueh6OSEwalWvlfd\n"
  "vDyEEnE9gNfipxuZLRffBAJwxCaKiIgToL1OJ5tE7kgpEsF7T9Be10kJGwIDAQAB\n"
  "AoGBAK1bDEV9BX1LZIbwzob8j/rYhTjAlzRPVt70IDR5WVjggi/2jhDTSxr8nsuS\n"
  "daNuLfTrYI4O5fHdIglDoIGmSNAoodHUCa2NPPtHo0GBRhdHiVlLsIFO3ZuPnUO8\n"
  "sXkP5GLkpr4GJMf6VW5/lI+7Rh2/Ju1G0vHcO7kfUej92/XJAkEA5kOe12zJ8b5I\n"
  "1OrmA9lOFGWYYWwGwHcaIm+onkyC6yOPac7Uwj6VakMVRfFq1Fi0xLjonS5LlLtK\n"
  "dyd2k3AcLwJBAM4p1eNTtXiGvyy1Rhkq0SJVU8AHwpQiQ+EiyCzlAr3heKiD/8T+\n"
  "ZFlRizFRnRhmN1Ry+F2V0/xQml9Y5KfkStUCQG7G718CZnEXs2BDld8aJzcm3VVZ\n"
  "LDJh2j/g6gUmGAHZvMARkkfU5fsWROC+UT/RYT4XG0mrIQ9vv1ZttN0fnV8CQCg9\n"
  "kjolBK7Z3kbjuyL+cIO7E/XPjfNMHOO83kWlDbvyXpLF8Q6KeRvWBs1BmOBCU1pw\n"
  "dnoN3KrLMNabi0YaEWECQQCONCJW9xpJjcnMEPOBxwPM/KYHlt0G4MeivPgxZPSG\n"
  "mGGJIFYBNVqoBB4WC+jbgsKT+nwvQfljqWHgjVh7MB6o\n"
  "-----END RSA PRIVATE KEY-----\n";

static const rchar testcertpem_rsapss_sha384[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIICfjCCAbOgAwIBAgIBATBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQCAgUA\n"
  "oRwwGgYJKoZIhvcNAQEIMA0GCWCGSAFlAwQCAgUAogMCATAwHDEaMBgGA1UEAwwR\n"
  "cmxpYiByc2EtcHNzIHRlc3QwIBcNMTUwMTAxMDAwMDAwWhgPMjEyNTAxMDEwMDAw\n"
  "MDBaMBwxGjAYBgNVBAMMEXJsaWIgcnNhLXBzcyB0ZXN0MIHTMEEGCSqGSIb3DQEB\n"
  "CjA0oA8wDQYJYIZIAWUDBAICBQChHDAaBgkqhkiG9w0BAQgwDQYJYIZIAWUDBAIC\n"
  "BQCiAwIBMAOBjQAwgYkCgYEAsJCmLpYdSKnPlu5i+AAz4uYQQkjZFX1Azr4tjvJa\n"
  "Jq/PRHUInNlxJPRrXToqh5G7RaBrwSDoH/CElZoeogNpiZ8jnptOMYGYm9ckw0Bc\n"
  "xjxhEXS9qobzuqNoTiJetXO5Ak3qfXIY18IWTRJ8qWQkXTNvhD08OLLhrG2Q0eKz\n"
  "wrECAwEAAaMyMDAwHQYDVR0OBBYEFPkYpjbs7G24fb3mNqkd91/ufYuGMA8GA1Ud\n"
  "EwEB/wQFMAMBAf8wQQYJKoZIhvcNAQEKMDSgDzANBglghkgBZQMEAgIFAKEcMBoG\n"
  "CSqGSIb3DQEBCDANBglghkgBZQMEAgIFAKIDAgEwA4GBAGwgNpSYPZg9m9PSF5xt\n"
  "BVuS4baetkHObaSk+wvpscSqW2tf0y9fQprvy1wxgzuyh6+QIbUcur8/qWKAPff/\n"
  "YAmejkAmGKCsBN6KaM7H9z91pmLyKHQTZpeCLEaMqsExb0bcp+VxP/P2hFGeESHH\n"
  "Q5URXdENnaJyQoUhGu4VMxuG\n"
  "-----END CERTIFICATE-----\n";

static const rchar testpkpem_rsapss_sha384[] =
  "-----BEGIN PRIVATE KEY-----\n"
  "MIICqgIBADBBBgkqhkiG9w0BAQowNKAPMA0GCWCGSAFlAwQCAgUAoRwwGgYJKoZI\n"
  "hvcNAQEIMA0GCWCGSAFlAwQCAgUAogMCATAEggJgMIICXAIBAAKBgQCwkKYulh1I\n"
  "qc+W7mL4ADPi5hBCSNkVfUDOvi2O8lomr89EdQic2XEk9GtdOiqHkbtFoGvBIOgf\n"
  "8ISVmh6iA2mJnyOem04xgZib1yTDQFzGPGERdL2qhvO6o2hOIl61c7kCTep9chjX\n"
  "whZNEnypZCRdM2+EPTw4suGsbZDR4rPCsQIDAQABAoGASKhtynP5vwIqK+kTjwy+\n"
  "TVvxSuWhd6dgePNn2hA/KvZkK76hebI9TkDKwcWC5OECmKdoUERTYXlfhhSzEGap\n"
  "Ecr7Ug0x0skhaXRiqJm/t7dAYawdsPmNrmOTILZT7iwkSI/f3a4v+wkW0sU1g3x8\n"
  "ZeAn4wbNJNVmKlYC04hXKVUCQQDbYfUW85QulHZiu9UoY89UoKuse/m+7PZE3i0G\n"
  "d0KUZr9xVKpOYFDEfLgO8P837ztV3vaAZv589erYIJf/H9wbAkEAzgkhRwjMxvHb\n"
  "wf/gxZ+Da9i6LwvPmc1DRT845IAekeDPodU1qRKvDqsnYGW3k3AzLw8atkDJ/I74\n"
  "fthQfR6xIwJAehofS1Lu2q4O5g0dKonCz5tNcYbfDgDdYJ83+C1QhUBatT0mPNEm\n"
  "ovW3i7lek0c3gyfBkt3ALtTAjOI3NuwImQJALCEufH15Bt+Etz+sEAgDaRUJg8we\n"
  "0g1x7CIHeIGsiohBUKNPFACJeDXWgEIpGK4+eETe7sxftvWUae7BBpuNSwJBAJix\n"
  "NCHmL2Fv+9BQ3J2xy3KBmKKkGejL/hYmtlQpgFJn9D3EtJlnfp3vp9n7gt7sAOl9\n"
  "8pjjYQ/mnSzCY1V3xd0=\n"
  "-----END PRIVATE KEY-----\n";

/* TLS has no scheme for this one. */
static const rchar testcertpem_rsapss_mgf1sha1[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIICJDCCAXegAwIBAgIBATAjBgkqhkiG9w0BAQowFqAPMA0GCWCGSAFlAwQCAQUA\n"
  "ogMCASAwHDEaMBgGA1UEAwwRcmxpYiByc2EtcHNzIHRlc3QwIBcNMTUwMTAxMDAw\n"
  "MDAwWhgPMjEyNTAxMDEwMDAwMDBaMBwxGjAYBgNVBAMMEXJsaWIgcnNhLXBzcyB0\n"
  "ZXN0MIG1MCMGCSqGSIb3DQEBCjAWoA8wDQYJYIZIAWUDBAIBBQCiAwIBIAOBjQAw\n"
  "gYkCgYEApAaF8Y5d85P2v5XcDwcM1X4QKMAcAotiCPTcAzNse4bKjdG9sOJCPTYz\n"
  "iYNU2fQoLH8RUlwzr1iRja5/C80ejPt28qkXfmTqWe3XT/kGlZN26FCZb+oJWx1l\n"
  "2Voy7PavWK1AyvKEBE98Bt29EzzvEHni4CLnR4SgL1FTD2u3VW0CAwEAAaMyMDAw\n"
  "HQYDVR0OBBYEFGCo92P03aOfnn4tsZDdJB71gVJvMA8GA1UdEwEB/wQFMAMBAf8w\n"
  "IwYJKoZIhvcNAQEKMBagDzANBglghkgBZQMEAgEFAKIDAgEgA4GBAEBd4OmD2XPh\n"
  "l7ZdnLG32VpARw0iBqkmwpXTuk+c2DkX46HzVhNbHyPkNSxD/VMypN8j9Qi7vV9L\n"
  "VndukVZioIyhmWuzXWZAoY2QZsrW8SJBuoI5iZHd28bidHIcobrqjVVkHW4t2DBb\n"
  "HZvFKpdnLkYoVw6gc1DHb2/Z7wiFvFb1\n"
  "-----END CERTIFICATE-----\n";

static const rchar testpkpem_rsapss_mgf1sha1[] =
  "-----BEGIN PRIVATE KEY-----\n"
  "MIICiwIBADAjBgkqhkiG9w0BAQowFqAPMA0GCWCGSAFlAwQCAQUAogMCASAEggJf\n"
  "MIICWwIBAAKBgQCkBoXxjl3zk/a/ldwPBwzVfhAowBwCi2II9NwDM2x7hsqN0b2w\n"
  "4kI9NjOJg1TZ9CgsfxFSXDOvWJGNrn8LzR6M+3byqRd+ZOpZ7ddP+QaVk3boUJlv\n"
  "6glbHWXZWjLs9q9YrUDK8oQET3wG3b0TPO8QeeLgIudHhKAvUVMPa7dVbQIDAQAB\n"
  "AoGAc8Tm5QdG6JSWo8Jx/2lKdaT0Ys609lbKaufoIZo6BzWr4U0YRbBscCfBWF2J\n"
  "lgvuDvngj/Djye8JTKbMpNexp07RRY/BE0PYp0FMpQbdfvxs2Q+C6Kv2hoJRDJOR\n"
  "ojebRYN9k3tZRzQl1G39UopDrW2qt4LTOvlCmLQ6MGXTggECQQDNowkz8JJ06I+p\n"
  "bNF266rpoZS+BU+sCu0RmBpyRKUeJgouklXwqFXC6KaocH0IsLCYT7e642ozE2GT\n"
  "9gnf0ba5AkEAzDKMYpu0COmN6L6VEbhqecX6EWfOKXRdnYQqjtvUgHE8nU2LRctf\n"
  "14GHl5Sp/1gwUm6OyNSAiXBeN3VvoU36VQJAW96Nuv2sgLxxilDKV+W7qrr8d9Rp\n"
  "nsQW27hngEt4tTprbBkGegjKn9ROuIvg4GQH0VQ0EjONe5oaCv9ts+e+SQJAUSWV\n"
  "XGp79T67Qk7adpxO0+21Hs2dxCOWQE6RiwwZOqHFcM2sFyRnBgFXnQlbNToameeN\n"
  "nom0OuoIxwlIP1X5sQJAGHX6qxne3IdG8PM38eIL+jIkH8o6VMr0/PB4kSwj2/A8\n"
  "LX1P0a7zVLPCUEMqZJmQi4ZsNvmjsV/pAiaUkHE+Jw==\n"
  "-----END PRIVATE KEY-----\n";

#endif /* __R_TEST_RSAPSS_CERT_H__ */
