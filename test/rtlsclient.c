#include "config.h"
#include <rlib/rnet.h>
#include <rlib/rcrypto.h>

#include "failprng.h"
#include "oomhook.h"
#ifdef R_CRYPTO_BACKEND_OPENSSL
#include "osslprovider.h"
#endif
#include "rtlstestcerts.h"
#include "rsa1024cert.h"
#include "rsapsscert.h"

/* Self-signed test certificate + matching RSA private key (CN=rlib). */
static const rchar testcertpem[] =
  "-----BEGIN CERTIFICATE-----\r\n"
  "MIIC8TCCAdmgAwIBAgIJALoi/+XOQDHjMA0GCSqGSIb3DQEBCwUAMA8xDTALBgNV\r\n"
  "BAMMBHJsaWIwHhcNMTYxMTE1MTMzNjI0WhcNMTcxMTE1MTMzNjI0WjAPMQ0wCwYD\r\n"
  "VQQDDARybGliMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwjolUmQU\r\n"
  "r9Q2FZ7O3qau+Z6+VvuJROvxzjt1aIQLLO/hF0Ya56BZCZD5aKyqQM//fTm97VTb\r\n"
  "CQYBaNg03D20XPDIWmr7EdHxYK+YI+jz7DrWqhM4jwSvvteXXXWD7bVdCq+RyveD\r\n"
  "NrgoGZqL5UCiWS1BWkB9nS/KQtgxrT3hWSOlG1xRh6hfeIy4H2CB3Qk/Q3PHjMcH\r\n"
  "7CKhCj+ctbqR3r2K3BLL3fgZKnfQdCPsZplN8Ey4hSOc/67NQK/yn/S0JgeHmjb8\r\n"
  "D5xbaDiOloOHJJg6dm1QU0UuEpiK2Uda0VR6TGu9Ci05h5U3HoV9CbyAGQhmFSem\r\n"
  "NreAELYv89sMgwIDAQABo1AwTjAdBgNVHQ4EFgQUXFVr3x4Bcglp/MP0ZFEk/Ntz\r\n"
  "wJYwHwYDVR0jBBgwFoAUXFVr3x4Bcglp/MP0ZFEk/NtzwJYwDAYDVR0TBAUwAwEB\r\n"
  "/zANBgkqhkiG9w0BAQsFAAOCAQEAL4ZKyDRXP3+Jr/GN+p6WbFW3tHuhxWxy8rMy\r\n"
  "W7OHX/sHASzJiaEmjtIlPx/7uFFowktEmXyybEmBvYp64UZ2mo2v+CCm+236wPTS\r\n"
  "gGfpcp9nP2RI0VFdJLHuqWapa5CQJZISRAO/tj7UqflOWBohm04EvmJe53JGEq+4\r\n"
  "Dk41kC+z3jVPGHG+jR3uYOw7JCmFT+bt4P5EDxGAKe9eoweLHBJ8vlJ7cUdHhBv1\r\n"
  "BUCMVR86kPZFzHKVQtWNXt26H/khgz7RA/qUSJA17Nk2h0h60b1AbkljkduWWIMZ\r\n"
  "5B2DUz4MEDUHjppHF9+A2q5ZN+25eOYbrkS5Dq50VPNrvd8dSQ==\r\n"
  "-----END CERTIFICATE-----\r\n";

static const rchar testpkpem[] =
  "-----BEGIN PRIVATE KEY-----\r\n"
  "MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQDCOiVSZBSv1DYV\r\n"
  "ns7epq75nr5W+4lE6/HOO3VohAss7+EXRhrnoFkJkPlorKpAz/99Ob3tVNsJBgFo\r\n"
  "2DTcPbRc8MhaavsR0fFgr5gj6PPsOtaqEziPBK++15dddYPttV0Kr5HK94M2uCgZ\r\n"
  "movlQKJZLUFaQH2dL8pC2DGtPeFZI6UbXFGHqF94jLgfYIHdCT9Dc8eMxwfsIqEK\r\n"
  "P5y1upHevYrcEsvd+Bkqd9B0I+xmmU3wTLiFI5z/rs1Ar/Kf9LQmB4eaNvwPnFto\r\n"
  "OI6Wg4ckmDp2bVBTRS4SmIrZR1rRVHpMa70KLTmHlTcehX0JvIAZCGYVJ6Y2t4AQ\r\n"
  "ti/z2wyDAgMBAAECggEABJZzAzsx8eVFUcVqhX/SajsBq/RNDb+0+nYVE97qlKkl\r\n"
  "2/Lf99ClycAO5BYP/2/qTP7sKYrzkYb+yYcx2HHsrLVTRi94trcKyIndQhvihxXs\r\n"
  "tB+4Gki2Df/xp1d7QkYiaHo1K2IlS0mWSOSJoWShcRHMlWEolmnmkSWiJsFrbTuL\r\n"
  "sxB/6lVmD6Bbez/ob5JzK4QBAEREd0QbUCQiDssFvf0nlDmtKrxosLFuu86z0nIR\r\n"
  "3OKyr9n6IW64r7x7Ccv/5pY3Cmkg0/knF4bi60ssm2byY2TW3wnOT0inVrp0UUQP\r\n"
  "ex9Dse3izVyMLaeqLh6GCQhLFROE85qslLmOYb56YQKBgQD7HHWdsrNDtkHkXvyz\r\n"
  "TWi8dPVMVk4/X/G3vPr2nBRHj9MzXX/ZgoFpklMsR/EtKh9LBBh9vY9YnXhIGUrc\r\n"
  "vwt1PSUIsjUuHBfhxnHxcZEu2ROw18LJmSRp6duZADFcH8ApPFg1dVZ2APyHyS4J\r\n"
  "tTL/DIeQ6ASq0EENjuO5VgM5PwKBgQDGAiz9c3/1OPZNiENyCYbrqOzduzkoisX7\r\n"
  "yGYFiJpLdsmrRsztqJktwiDEYYrJoV+AHmKa79Iexp6vvq9gQFN3XvFw6U1XXF5D\r\n"
  "RtLHHqWgoj9yFIpmVXfcdFICfNdPcVn7NAE0CQBRNgBJGSvRoSeTpOyjVmF9Mu18\r\n"
  "h2wUK0L3vQKBgBms7kXCmNvKjfA42iPHPXdPiilVBckrGT8NPqfqi5RJm3G8FK97\r\n"
  "zZmq0YBMltdkYDC+aXap5DdOWpccpu/tRNGm/9tkxVVCoBqAvPPQBeVBYucJGKye\r\n"
  "UP/XXpHFWEawJGjS9733knCcZzXHF0L82QsFD/N8FcYVZyFow9YWelvnAoGAIj8o\r\n"
  "FuIOJJSojPpfZ+7b5hB+f08tcKSn34dmldhtj1XJRZVmRkidzbtAvZZ9UahWgys+\r\n"
  "NLv75JTHx2+8l3IovYGvUq8XUF/Kcepi9EuJrAHD5XBGC7MGmxuHP6Tl/HiHbpot\r\n"
  "Bxnzcxha7kmrOYOc+71PrGR5UhUn3Bz0BX0CBSUCgYAKxDbgtJ1NZgf33yMQb1BG\r\n"
  "vgLQWiysO9t1dXFN9YiPsZ1Rkyj9iOdROG47T1ifcrCw45mqBF71COM23zplWz64\r\n"
  "wUg8Baom8FExrgLtVDeyQO7qkiOoP96r9Fm34Y4Sgv1/oiO9f5KYckMcSig9zCQA\r\n"
  "VFwqM04nD9RsYGRKy6NhrA==\r\n"
  "-----END PRIVATE KEY-----\r\n";

/* Self-signed P-256 ECDSA test certificate + matching PKCS#8 key (CN=rlib-ecdsa).
 * Keep the serial small (the parser stores it as a ruint64) and the validity in
 * UTCTime range (< year 2050, no GeneralizedTime) when regenerating, or the
 * certificate will not parse. */
static const rchar testcertpem_ecdsa[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIIBazCCARKgAwIBAgIBATAKBggqhkjOPQQDAjAVMRMwEQYDVQQDDApybGliLWVj\n"
  "ZHNhMB4XDTI2MDYxMDE2MzEwNVoXDTQ4MDUwNTE2MzEwNVowFTETMBEGA1UEAwwK\n"
  "cmxpYi1lY2RzYTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABHmc5lmycwenV7C+\n"
  "7Z8tpwNH4WqfCYE2ngzLa8mn0MK+UeGkAOMj30dPnRd9Y2mi7ypVo1y0aAb/HJYF\n"
  "/q6z4pijUzBRMB0GA1UdDgQWBBR6XBE2U7nNA9t9ll5AacMs4bTZazAfBgNVHSME\n"
  "GDAWgBR6XBE2U7nNA9t9ll5AacMs4bTZazAPBgNVHRMBAf8EBTADAQH/MAoGCCqG\n"
  "SM49BAMCA0cAMEQCIBbHM2jgY1m9lhDtyIUZJA1Pf8faLunxtb3ysQvorcEyAiAQ\n"
  "MI/3ana2mn80+oVJfVU6vFEOYVJ84K16whK8g3e7Fg==\n"
  "-----END CERTIFICATE-----\n";

static const rchar testpkpem_ecdsa[] =
  "-----BEGIN PRIVATE KEY-----\n"
  "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgoTATtTsWuzOwzu8p\n"
  "lD/YJFTfjLKmPB52UDdl6/X+V42hRANCAAR5nOZZsnMHp1ewvu2fLacDR+FqnwmB\n"
  "Np4My2vJp9DCvlHhpADjI99HT50XfWNpou8qVaNctGgG/xyWBf6us+KY\n"
  "-----END PRIVATE KEY-----\n";

/* Another for P-256, with a critical keyUsage of digitalSignature (CN=rlib-ecdsa-ku). */
static const rchar testcertpem_ecdsa_ku[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIIBXjCCAQSgAwIBAgIBATAKBggqhkjOPQQDAjAYMRYwFAYDVQQDDA1ybGliLWVj\n"
  "ZHNhLWt1MB4XDTI2MDEwMTAwMDAwMFoXDTQ4MDEwMTAwMDAwMFowGDEWMBQGA1UE\n"
  "AwwNcmxpYi1lY2RzYS1rdTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABBLx56QT\n"
  "VPlqnPm3FGhe6gxA13qA647WNDmpVEea2ZASDk2L8+L+oNZ/UZZ9bJJO/ZG5z4z2\n"
  "q+eVYd/qVddeCnijPzA9MB0GA1UdDgQWBBS43cfdIXxiFJ4OKCZAIGw7ImEuNTAO\n"
  "BgNVHQ8BAf8EBAMCB4AwDAYDVR0TAQH/BAIwADAKBggqhkjOPQQDAgNIADBFAiEA\n"
  "rifTgG0WfJvpXQK2YHYORTO0YC618QI3pjzGAuCiYBICIAuEsXstquyRKJtiLgp5\n"
  "j733FsfkZzNVL0MeqG9m2tYe\n"
  "-----END CERTIFICATE-----\n";

static const rchar testpkpem_ecdsa_ku[] =
  "-----BEGIN PRIVATE KEY-----\n"
  "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgo5kV7VZ54ilaclP4\n"
  "RXnUbkE2UxzXGFZb/RTR2jUrAkyhRANCAAQS8eekE1T5apz5txRoXuoMQNd6gOuO\n"
  "1jQ5qVRHmtmQEg5Ni/Pi/qDWf1GWfWySTv2Ruc+M9qvnlWHf6lXXXgp4\n"
  "-----END PRIVATE KEY-----\n";

/* Self-signed P-384 / P-521 ECDSA test certificates + PKCS#8 keys, for the 1.3
 * CertificateVerify schemes ecdsa_secp384r1_sha384 / ecdsa_secp521r1_sha512.
 * Same generation constraints as testcertpem_ecdsa (small serial, pre-2050). */
static const rchar testcertpem_ecdsa384[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIIBrzCCATWgAwIBAgIBATAKBggqhkjOPQQDAjAYMRYwFAYDVQQDDA1ybGliLWVj\n"
  "ZHNhMzg0MB4XDTI2MDcyNzIwNDgyMVoXDTQ4MDYyMTIwNDgyMVowGDEWMBQGA1UE\n"
  "AwwNcmxpYi1lY2RzYTM4NDB2MBAGByqGSM49AgEGBSuBBAAiA2IABHfcO62ibiQU\n"
  "glYrb6sPqvtMNBx9hQ8PaSN0tjtDT6j06PCMz723JL6M/fqXtFFfEp7fsc9l/qWt\n"
  "ebpFUXmSGfae7V9gUcYUn0ymDmCMbhJtbhz04Yq1Yu94g4B1dYMaZaNTMFEwHQYD\n"
  "VR0OBBYEFAXcoxN3AXnLfJVUpwLdMJkCvPfkMB8GA1UdIwQYMBaAFAXcoxN3AXnL\n"
  "fJVUpwLdMJkCvPfkMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDaAAwZQIw\n"
  "el4HTsofk/B7Cp/FJWXqivsbMBj7LFB3/Kom3vjmZ6OJll+utXhd7lElP4mhSq3e\n"
  "AjEAxUsip5CG6drgL5x89Q9XcZz5hEg1UG9OZ0TnxvyKy2IqujOKcYu0KpqafmyD\n"
  "fidy\n"
  "-----END CERTIFICATE-----\n";

static const rchar testpkpem_ecdsa384[] =
  "-----BEGIN PRIVATE KEY-----\n"
  "MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDDCbWZwdlCAU6sPeKSD\n"
  "BRf4heZXVNP6ly9a2A/wlmO6RErkq//ezyhEV3PgqJwAUtqhZANiAAR33Dutom4k\n"
  "FIJWK2+rD6r7TDQcfYUPD2kjdLY7Q0+o9OjwjM+9tyS+jP36l7RRXxKe37HPZf6l\n"
  "rXm6RVF5khn2nu1fYFHGFJ9Mpg5gjG4SbW4c9OGKtWLveIOAdXWDGmU=\n"
  "-----END PRIVATE KEY-----\n";

static const rchar testcertpem_ecdsa521[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIIB+TCCAVugAwIBAgIBATAKBggqhkjOPQQDAjAYMRYwFAYDVQQDDA1ybGliLWVj\n"
  "ZHNhNTIxMB4XDTI2MDcyNzIwNDgyMVoXDTQ4MDYyMTIwNDgyMVowGDEWMBQGA1UE\n"
  "AwwNcmxpYi1lY2RzYTUyMTCBmzAQBgcqhkjOPQIBBgUrgQQAIwOBhgAEAXM0f8y9\n"
  "YmTfGEsdGKWUljQ/BpOmgPsHtgrlPrsL5CmpL6JsEMZL1Td7g5tlwKfLh8bB3r8V\n"
  "oS2Z7Rmbt1JFhsOCAIa5xsoVl42QpunyaIYMFi4TSara6eoZDJXQXV0Q2q9mY/Qk\n"
  "erTFmxh4V8vRl2+BFnNDAQ15LglOnRFvVKNnfuY6o1MwUTAdBgNVHQ4EFgQUjgHe\n"
  "cUiLJUWqs95CAU2QI7hnECswHwYDVR0jBBgwFoAUjgHecUiLJUWqs95CAU2QI7hn\n"
  "ECswDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgOBiwAwgYcCQgHGr2XEchte\n"
  "EwLZC2sD13k14Q59MbySYcBefHSm+Yw1VgM3eEgKyYP6ncLqJepTxhKiVCxTjNRS\n"
  "1Pa08NMrrl1+jAJBJ/KZxMUz/jGseAq+OSN6cF6irVc5y/yQi06ZAviKikaqRcyx\n"
  "s5z6FC1GXtKu3yjbdOk8pMJ/3XMmvIKC6iG54TI=\n"
  "-----END CERTIFICATE-----\n";

static const rchar testpkpem_ecdsa521[] =
  "-----BEGIN PRIVATE KEY-----\n"
  "MIHuAgEAMBAGByqGSM49AgEGBSuBBAAjBIHWMIHTAgEBBEIAgpoilaQNti83T+zw\n"
  "0wJL9Y3m0WLkPAmG7bb3cFi26R1Q+XLIF2t/GKwirvWSAD+v7D5OzTMxKF434kLB\n"
  "xpV5HSuhgYkDgYYABAFzNH/MvWJk3xhLHRillJY0PwaTpoD7B7YK5T67C+QpqS+i\n"
  "bBDGS9U3e4ObZcCny4fGwd6/FaEtme0Zm7dSRYbDggCGucbKFZeNkKbp8miGDBYu\n"
  "E0mq2unqGQyV0F1dENqvZmP0JHq0xZsYeFfL0ZdvgRZzQwENeS4JTp0Rb1SjZ37m\n"
  "Og==\n"
  "-----END PRIVATE KEY-----\n";

/* Self-signed Ed25519 certificate + matching PKCS#8 key (CN=rlib-ed25519), for
 * the 1.3 CertificateVerify ed25519 scheme. Same generation constraints as
 * testcertpem_ecdsa (small serial, pre-2050). */
static const rchar testcertpem_ed25519[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIIBLzCB4qADAgECAgEBMAUGAytlcDAXMRUwEwYDVQQDDAxybGliLWVkMjU1MTkw\n"
  "HhcNMjYwNzI3MjIwNzU4WhcNNDgwNjIxMjIwNzU4WjAXMRUwEwYDVQQDDAxybGli\n"
  "LWVkMjU1MTkwKjAFBgMrZXADIQCraKuX/GZ695ZdM5IWppcYyHKCHa0bsPum1mxl\n"
  "7Su9C6NTMFEwHQYDVR0OBBYEFEejUEmkmH4KhOFQbwqykULLE34rMB8GA1UdIwQY\n"
  "MBaAFEejUEmkmH4KhOFQbwqykULLE34rMA8GA1UdEwEB/wQFMAMBAf8wBQYDK2Vw\n"
  "A0EA+pW3yQXXbirkFdrSS/h4ks261980uyvLB38wOrxsg8y9C2EljrtAcTWOLFQH\n"
  "2Fvt0wDLNP+pQlXYPoqsZL3vDw==\n"
  "-----END CERTIFICATE-----\n";

static const rchar testpkpem_ed25519[] =
  "-----BEGIN PRIVATE KEY-----\n"
  "MC4CAQAwBQYDK2VwBCIEIJKdC2hLiSupxcBfuOHOJo21Xs4uo1DHngILAzCzFb3D\n"
  "-----END PRIVATE KEY-----\n";

/* Self-signed Ed448 certificate + matching PKCS#8 key (CN=rlib-ed448), for the
 * 1.3 CertificateVerify ed448 scheme. Same generation constraints as
 * testcertpem_ecdsa (small serial, pre-2050). */
static const rchar testcertpem_ed448[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIIBdjCB96ADAgECAgEBMAUGAytlcTAVMRMwEQYDVQQDDApybGliLWVkNDQ4MB4X\n"
  "DTI2MDcyNzIyMzgzNVoXDTQ4MDYyMTIyMzgzNVowFTETMBEGA1UEAwwKcmxpYi1l\n"
  "ZDQ0ODBDMAUGAytlcQM6ALsYJKLhoYrpXLc0/NT4FTHn3ufPTYqN9cNqHoO4G+/n\n"
  "byz7tDfnc0wUY60oV9W+ld4IuPiDnFh+gKNTMFEwHQYDVR0OBBYEFI+7lKgPHo4r\n"
  "16us3Oy20G7dAsKAMB8GA1UdIwQYMBaAFI+7lKgPHo4r16us3Oy20G7dAsKAMA8G\n"
  "A1UdEwEB/wQFMAMBAf8wBQYDK2VxA3MAw/4wBzJpHCJX9A9gGQTJ3kWNtR5q35Nu\n"
  "wC4AAgcxa3P1YVGA7WNyH4HMJkIeCXeQj2/1P9938r4AzHws10Sew1lxXLfnq+/t\n"
  "0zq0Q0xz1qzYfW0Ct/03IBoCDoHfhDx1qMdSEL4q3lRlGnE+kCFlLQ8A\n"
  "-----END CERTIFICATE-----\n";

static const rchar testpkpem_ed448[] =
  "-----BEGIN PRIVATE KEY-----\n"
  "MEcCAQAwBQYDK2VxBDsEORtAq9iHLGotJ4Nctu8X08dMYN9OVyGG7L7/uhFDrJ7q\n"
  "dLpCuWG+OY9CEHXZFz+l0DOgJkvQiK+drg==\n"
  "-----END PRIVATE KEY-----\n";

RTEST_FIXTURE_STRUCT (rtlsclient)
{
  RTLSServer * server;
  RTLSClient * client;

  rboolean srv_hs_done, cli_hs_done;
  rboolean srv_error, cli_error;
  RTLSAlertType srv_alert, cli_alert;   /* alert each side raised at its error */
  rboolean srv_closed, cli_closed;
  rboolean srv_ph_auth_called;          /* server post_handshake_auth cb fired */
  rboolean srv_ph_auth_ok;              /* its result flag */
  ruint verify_calls;
  rboolean verify_result;
  ruint32 early_data_size;       /* for the servers of r_test_tls13_new_server */
  RTLSCipherSuite force_suite;   /* pin both endpoints to one suite; NONE = defaults */
  RTLSCipherSuite second_suite;  /* and allow this one as well */

  rboolean sni_cb_called;        /* server's SNI selection cb fired */
  rchar sni_seen[128];           /* SNI host the server's cb received ("" if NULL) */
  ruint8 srv_exported[32], cli_exported[32]; /* what they exported when done */
  RCryptoCert * sni_cert;        /* cert the cb installs for the SNI host, or NULL */
  RCryptoKey * sni_key;

  RClock * clock;
  REvLoop * evloop;
  RPrng * prng;
  RFailPrng fail;                /* for r_test_tls_failing_prng */

  RQueue srv_out, cli_out;       /* records each side emits */
  RQueue srv_app, cli_app;       /* decrypted application data each side received */
};

static rboolean
r_tlsclient_test_prefer_ecdhe (rpointer ctx, RTLSVersion ver,
    RTLSCipherSuite * cs, rsize * count)
{
  RTEST_FIXTURE_STRUCT (rtlsclient) * fixture = ctx;
  (void) ver;
  if (fixture->force_suite == R_TLS_CS_NONE)
    return FALSE;                /* follow the library defaults (ECDHE-first) */
  *count = 1;
  cs[0] = fixture->force_suite;
  if (fixture->second_suite != R_TLS_CS_NONE)
    cs[(*count)++] = fixture->second_suite;
  return TRUE;
}

static void
r_tlsclient_test_srv_hs_done (rpointer ctx, rpointer session)
{
  RTEST_FIXTURE_STRUCT (rtlsclient) * fixture = ctx;
  fixture->srv_hs_done = TRUE;
  r_assert_cmpint (r_tls_server_export_keying_material (session, fixture->srv_exported,
        sizeof (fixture->srv_exported), R_STR_WITH_SIZE_ARGS ("EXPERIMENTAL-rlib"),
        NULL, 0), ==, R_TLS_ERROR_OK);
}

static void
r_tlsclient_test_cli_hs_done (rpointer ctx, rpointer session)
{
  RTEST_FIXTURE_STRUCT (rtlsclient) * fixture = ctx;
  fixture->cli_hs_done = TRUE;
  r_assert_cmpint (r_tls_client_export_keying_material (session, fixture->cli_exported,
        sizeof (fixture->cli_exported), R_STR_WITH_SIZE_ARGS ("EXPERIMENTAL-rlib"),
        NULL, 0), ==, R_TLS_ERROR_OK);
}

static void
r_tlsclient_test_srv_error (rpointer ctx, RTLSAlertType alert, rpointer session)
{
  RTEST_FIXTURE_STRUCT (rtlsclient) * fixture = ctx;
  r_assert (!r_tls_server_close (session));     /* it is over already */
  fixture->srv_error = TRUE;
  fixture->srv_alert = alert;
}

static void
r_tlsclient_test_cli_error (rpointer ctx, RTLSAlertType alert, rpointer session)
{
  RTEST_FIXTURE_STRUCT (rtlsclient) * fixture = ctx;
  r_assert (!r_tls_client_close (session));     /* it is over already */
  fixture->cli_error = TRUE;
  fixture->cli_alert = alert;
}

static void
r_tlsclient_test_srv_closed (rpointer ctx, rpointer session)
{
  RTEST_FIXTURE_STRUCT (rtlsclient) * fixture = ctx;
  (void) session;
  fixture->srv_closed = TRUE;
}

static void
r_tlsclient_test_cli_closed (rpointer ctx, rpointer session)
{
  RTEST_FIXTURE_STRUCT (rtlsclient) * fixture = ctx;
  (void) session;
  fixture->cli_closed = TRUE;
}

static rboolean
r_tlsclient_test_srv_out (rpointer ctx, RBuffer * buf, rpointer session)
{
  RTEST_FIXTURE_STRUCT (rtlsclient) * fixture = ctx;
  (void) session;
  r_test_oom_disarm ();     /* it is only for the session */
  return r_queue_push (&fixture->srv_out, r_buffer_ref (buf)) != NULL;
}

static rboolean
r_tlsclient_test_cli_out (rpointer ctx, RBuffer * buf, rpointer session)
{
  RTEST_FIXTURE_STRUCT (rtlsclient) * fixture = ctx;
  (void) session;
  r_test_oom_disarm ();     /* it is only for the session */
  return r_queue_push (&fixture->cli_out, r_buffer_ref (buf)) != NULL;
}

static rboolean
r_tlsclient_test_srv_app (rpointer ctx, RBuffer * buf, rpointer session)
{
  RTEST_FIXTURE_STRUCT (rtlsclient) * fixture = ctx;
  (void) session;
  return r_queue_push (&fixture->srv_app, r_buffer_ref (buf)) != NULL;
}

static rboolean
r_tlsclient_test_cli_app (rpointer ctx, RBuffer * buf, rpointer session)
{
  RTEST_FIXTURE_STRUCT (rtlsclient) * fixture = ctx;
  (void) session;
  return r_queue_push (&fixture->cli_app, r_buffer_ref (buf)) != NULL;
}

static rboolean
r_tlsclient_test_verify_cert (rpointer ctx, RCryptoCert * const * chain, ruint count)
{
  RTEST_FIXTURE_STRUCT (rtlsclient) * fixture = ctx;
  (void) chain; (void) count;
  fixture->verify_calls++;
  return fixture->verify_result;
}

/* Server-side SNI selection: record the requested name and, if the fixture has
 * one staged, install a per-name certificate for this connection. */
static RTLSError
r_tlsclient_test_sni (rpointer ctx, const rchar * name, rpointer session)
{
  RTEST_FIXTURE_STRUCT (rtlsclient) * fixture = ctx;
  fixture->sni_cb_called = TRUE;
  if (name != NULL)
    r_strncpy (fixture->sni_seen, name, sizeof (fixture->sni_seen));
  if (fixture->sni_cert != NULL)
    return r_tls_server_set_cert ((RTLSServer *) session,
        fixture->sni_cert, fixture->sni_key);
  return R_TLS_ERROR_OK;
}

static void
r_tlsclient_test_srv_ph_auth (rpointer ctx, rboolean ok, rpointer session)
{
  RTEST_FIXTURE_STRUCT (rtlsclient) * fixture = ctx;
  (void) session;
  fixture->srv_ph_auth_called = TRUE;
  fixture->srv_ph_auth_ok = ok;
}

static const RTLSCallbacks srvcbs = {
  r_tlsclient_test_prefer_ecdhe,
  r_tlsclient_test_srv_hs_done,
  r_tlsclient_test_srv_out,
  r_tlsclient_test_srv_app,
  r_tlsclient_test_srv_error,
  r_tlsclient_test_verify_cert,
  r_tlsclient_test_srv_closed,
  r_tlsclient_test_srv_ph_auth,
};
static const RTLSCallbacks clicbs = {
  r_tlsclient_test_prefer_ecdhe,
  r_tlsclient_test_cli_hs_done,
  r_tlsclient_test_cli_out,
  r_tlsclient_test_cli_app,
  r_tlsclient_test_cli_error,
  r_tlsclient_test_verify_cert,
  r_tlsclient_test_cli_closed,
  NULL,
};

RTEST_FIXTURE_SETUP (rtlsclient)
{
  RCryptoCert * cert;
  RCryptoKey * pk;

  r_assert_cmpptr ((fixture->prng = r_prng_new_mt ()), !=, NULL);
  r_assert_cmpptr ((fixture->clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert_cmpptr ((fixture->evloop = r_ev_loop_new_full (fixture->clock, NULL)), !=, NULL);

  fixture->srv_hs_done = fixture->cli_hs_done = FALSE;
  fixture->srv_error = fixture->cli_error = FALSE;
  fixture->srv_alert = fixture->cli_alert = R_TLS_ALERT_TYPE_CLOSE_NOTIFY;
  fixture->srv_closed = fixture->cli_closed = FALSE;
  fixture->srv_ph_auth_called = fixture->srv_ph_auth_ok = FALSE;
  fixture->verify_calls = 0;
  fixture->verify_result = TRUE;
  fixture->early_data_size = 0;
  fixture->force_suite = R_TLS_CS_NONE;
  fixture->second_suite = R_TLS_CS_NONE;
  fixture->sni_cb_called = FALSE;
  fixture->sni_seen[0] = '\0';
  fixture->sni_cert = NULL;
  fixture->sni_key = NULL;

  r_queue_init (&fixture->srv_out);
  r_queue_init (&fixture->cli_out);
  r_queue_init (&fixture->srv_app);
  r_queue_init (&fixture->cli_app);

  r_assert_cmpptr ((fixture->server = r_tls_server_new (&srvcbs, fixture, NULL)), !=, NULL);
  r_assert_cmpptr ((fixture->client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);
  r_assert_cmpint (R_TLS_ERROR_OK, ==,
      r_tls_server_set_cert (fixture->server, cert, pk));
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
}

RTEST_FIXTURE_TEARDOWN (rtlsclient)
{
  if (fixture->sni_cert != NULL)
    r_crypto_cert_unref (fixture->sni_cert);
  if (fixture->sni_key != NULL)
    r_crypto_key_unref (fixture->sni_key);
  r_tls_client_unref (fixture->client);
  r_tls_server_unref (fixture->server);

  r_queue_clear (&fixture->srv_out, r_buffer_unref);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);
  r_queue_clear (&fixture->srv_app, r_buffer_unref);
  r_queue_clear (&fixture->cli_app, r_buffer_unref);

  r_ev_loop_unref (fixture->evloop);
  r_clock_unref (fixture->clock);
  r_prng_unref (fixture->prng);
}

/* Shuttle records between the two endpoints until neither has anything more
 * to send. Each out callback emits one record per buffer, so feeding them
 * back individually works for both TLS and DTLS. */
static void
r_test_tls_loopback_pump (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture)
{
  RBuffer * buf;
  ruint i;

  for (i = 0; i < 64; i++) {
    rboolean progress = FALSE;

    while ((buf = r_queue_pop (&fixture->cli_out)) != NULL) {
      r_tls_server_incoming_data (fixture->server, buf);
      r_buffer_unref (buf);
      progress = TRUE;
    }
    while ((buf = r_queue_pop (&fixture->srv_out)) != NULL) {
      r_tls_client_incoming_data (fixture->client, buf);
      r_buffer_unref (buf);
      progress = TRUE;
    }

    if (!progress)
      break;
  }
}

static void
r_test_tls_set_client_cert (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    const rchar * certpem, const rchar * keypem)
{
  RCryptoCert * cert;
  RCryptoKey * pk;

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (certpem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (keypem, -1, NULL, 0)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_cert (fixture->client, cert, pk), ==, R_TLS_ERROR_OK);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
}

static rboolean
r_test_tls_deliver_buffer (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, rboolean server, RBuffer * buf)
{
  return server ? r_tls_server_incoming_data (fixture->server, buf) :
      r_tls_client_incoming_data (fixture->client, buf);
}

/* Deliver a batch of out records with the encrypted (unified-header) ones
 * reversed, keeping the plaintext epoch-0 records (e.g. ServerHello) ahead of
 * the flight so keys are installed before the protected records arrive. This
 * reorders both whole messages and the fragments within them. */
static rboolean
r_test_deliver_reordered (RQueue * q, RTLSClient * client, RTLSServer * server)
{
  RBuffer * bufs[64];
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  ruint n = 0, i;

  while (n < R_N_ELEMENTS (bufs) && (bufs[n] = r_queue_pop (q)) != NULL)
    n++;
  if (n == 0)
    return FALSE;

  for (i = 0; i < n; i++) {          /* plaintext records first, in order */
    rboolean unified = FALSE;
    if (r_buffer_map (bufs[i], &info, R_MEM_MAP_READ)) {
      unified = r_dtls13_is_unified_hdr (info.data[0]);
      r_buffer_unmap (bufs[i], &info);
    }
    if (!unified) {
      if (server != NULL) r_tls_server_incoming_data (server, bufs[i]);
      else                r_tls_client_incoming_data (client, bufs[i]);
      r_buffer_unref (bufs[i]);
      bufs[i] = NULL;
    }
  }
  for (i = n; i-- > 0; ) {           /* encrypted records reversed */
    if (bufs[i] == NULL)
      continue;
    if (server != NULL) r_tls_server_incoming_data (server, bufs[i]);
    else                r_tls_client_incoming_data (client, bufs[i]);
    r_buffer_unref (bufs[i]);
  }
  return TRUE;
}

static void
r_test_tls_loopback_pump_reorder (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture)
{
  ruint i;

  for (i = 0; i < 64; i++) {
    rboolean progress = FALSE;
    progress |= r_test_deliver_reordered (&fixture->cli_out, NULL, fixture->server);
    progress |= r_test_deliver_reordered (&fixture->srv_out, fixture->client, NULL);
    if (!progress)
      break;
  }
}

static RBuffer *
r_test_tls_queue_agg (RQueue * q)
{
  RBuffer * ret, * cur;

  if (r_queue_is_empty (q))
    return NULL;
  if ((ret = r_buffer_new ()) != NULL) {
    while ((cur = r_queue_pop (q)) != NULL) {
      r_buffer_append_mem_from_buffer (ret, cur);
      r_buffer_unref (cur);
    }
  }
  return ret;
}

/* Assert @q delivered exactly @data. */
static void
r_test_tls_assert_appdata (RQueue * q, const ruint8 * data, rsize size)
{
  RBuffer * buf;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;

  r_assert_cmpptr ((buf = r_test_tls_queue_agg (q)), !=, NULL);
  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));
  r_assert_cmpuint (info.size, ==, size);
  r_assert_cmpint (r_memcmp (info.data, data, size), ==, 0);
  r_buffer_unmap (buf, &info);
  r_buffer_unref (buf);
}

/* Assert @buf is an alert record. The close_notify is emitted post-handshake,
 * so its body is encrypted (only the record content type is in the clear); the
 * decrypted warning/close_notify bytes are asserted in the rtlsserver suite. */
static void
r_test_tls_assert_alert_record (RBuffer * buf)
{
  RTLSParser parser = R_TLS_PARSER_INIT;

  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_ALERT);
  r_tls_parser_clear (&parser);
}

/* Drive a handshake, then have one endpoint cleanly close: it emits a warning
 * close_notify, the peer auto-responds (RFC 5246 7.2.1) and reports the orderly
 * close through its closed callback, and neither side accepts further app data.
 * The initiator is not itself notified (it requested the close). */
static void
r_test_tls_close_notify (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTLSVersion version, rboolean server_initiates)
{
  static const ruint8 payload[] = { 'x' };
  RBuffer * buf;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version),
      ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done);
  r_assert (fixture->srv_hs_done);

  if (server_initiates) {
    r_assert (r_tls_server_close (fixture->server));
    r_assert (!r_tls_server_close (fixture->server));  /* idempotent: a no-op */
    /* The server queued exactly its warning close_notify; deliver it. */
    r_assert_cmpptr ((buf = r_queue_pop (&fixture->srv_out)), !=, NULL);
    r_test_tls_assert_alert_record (buf);
    r_tls_client_incoming_data (fixture->client, buf);
    r_buffer_unref (buf);
    r_assert (fixture->cli_closed);
    r_assert (!fixture->cli_error);
    r_assert (!fixture->srv_closed);                   /* initiator not notified */
    /* The client auto-responded with its own warning close_notify. */
    r_assert_cmpptr ((buf = r_queue_pop (&fixture->cli_out)), !=, NULL);
    r_test_tls_assert_alert_record (buf);
    r_buffer_unref (buf);
  } else {
    r_assert (r_tls_client_close (fixture->client));
    r_assert (!r_tls_client_close (fixture->client));  /* idempotent: a no-op */
    r_assert_cmpptr ((buf = r_queue_pop (&fixture->cli_out)), !=, NULL);
    r_test_tls_assert_alert_record (buf);
    r_tls_server_incoming_data (fixture->server, buf);
    r_buffer_unref (buf);
    r_assert (fixture->srv_closed);
    r_assert (!fixture->srv_error);
    r_assert (!fixture->cli_closed);                   /* initiator not notified */
    r_assert_cmpptr ((buf = r_queue_pop (&fixture->srv_out)), !=, NULL);
    r_test_tls_assert_alert_record (buf);
    r_buffer_unref (buf);
  }

  /* A closed session refuses application data in either direction. */
  r_assert_cmpptr ((buf = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer)payload, sizeof (payload), sizeof (payload), 0, NULL, NULL)), !=, NULL);
  r_assert (!r_tls_client_send_appdata (fixture->client, buf));
  r_assert (!r_tls_server_send_appdata (fixture->server, buf));
  r_buffer_unref (buf);
}

static void
r_test_tls_loopback (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, RTLSVersion version)
{
  static const ruint8 c2s[] = { 'h', 'e', 'l', 'l', 'o', ' ', 's', 'e', 'r', 'v', 'e', 'r' };
  static const ruint8 s2c[] = { 'h', 'i', ' ', 'c', 'l', 'i', 'e', 'n', 't' };
  RBuffer * app;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version),
      ==, R_TLS_ERROR_OK);

  r_test_tls_loopback_pump (fixture);

  r_assert (fixture->cli_hs_done);
  r_assert (fixture->srv_hs_done);
  r_assert (!fixture->cli_error);
  r_assert (!fixture->srv_error);

  r_assert_cmpuint (fixture->verify_calls, ==, 1);
  r_assert_cmpptr (r_tls_client_get_peer_cert (fixture->client), !=, NULL);
  r_assert_cmpuint (r_tls_client_get_version (fixture->client), ==, version);
  r_assert_cmpptr (r_tls_client_get_cipher_suite (fixture->client), !=, NULL);
  /* Both endpoints default to ECDHE-first: forward secrecy out of the box. */
  r_assert_cmpint (r_tls_client_get_cipher_suite (fixture->client)->key_exchange,
      ==, R_KEY_EXCHANGE_ECDHE_RSA);

  /* Application data, client -> server. */
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer)c2s, sizeof (c2s), sizeof (c2s), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_client_send_appdata (fixture->client, app));
  r_buffer_unref (app);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_assert_appdata (&fixture->srv_app, c2s, sizeof (c2s));

  /* Application data, server -> client. */
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer)s2c, sizeof (s2c), sizeof (s2c), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_server_send_appdata (fixture->server, app));
  r_buffer_unref (app);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_assert_appdata (&fixture->cli_app, s2c, sizeof (s2c));
}

/* 1.3 1-RTT loopback over @version (TLS 1.3 or DTLS 1.3). The 1.3 suites have no
 * entry in the 1.2-shaped cipher-suite table, so get_cipher_suite is NULL here;
 * we assert the handshake completes, the negotiated version, the peer
 * certificate, and an application-data round-trip in both directions. */
static void
r_test_tls13_loopback_version (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTLSVersion version)
{
  static const ruint8 c2s[] = { 'h', 'e', 'l', 'l', 'o', ' ', '1', '.', '3' };
  static const ruint8 s2c[] = { 'h', 'i', ' ', '1', '.', '3' };
  RBuffer * app;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        version), ==, R_TLS_ERROR_OK);

  r_test_tls_loopback_pump (fixture);

  r_assert (fixture->cli_hs_done);
  r_assert (fixture->srv_hs_done);
  r_assert (!fixture->cli_error);
  r_assert (!fixture->srv_error);

  r_assert_cmpuint (fixture->verify_calls, ==, 1);
  r_assert_cmpptr (r_tls_client_get_peer_cert (fixture->client), !=, NULL);
  r_assert_cmpuint (r_tls_client_get_version (fixture->client), ==, version);
  /* The negotiated 1.3 suite is reported (it has a cipher-suite table entry). */
  r_assert_cmpptr (r_tls_client_get_cipher_suite (fixture->client), !=, NULL);
  if (fixture->force_suite != R_TLS_CS_NONE) {
    r_assert_cmpint (r_tls_client_get_cipher_suite (fixture->client)->suite,
        ==, fixture->force_suite);
  } else {
    r_assert (r_tls_client_get_cipher_suite (fixture->client)->suite ==
          R_TLS_CS_AES_128_GCM_SHA256 ||
        r_tls_client_get_cipher_suite (fixture->client)->suite ==
          R_TLS_CS_AES_256_GCM_SHA384);
  }

  /* Application data, client -> server. */
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer)c2s, sizeof (c2s), sizeof (c2s), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_client_send_appdata (fixture->client, app));
  r_buffer_unref (app);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_assert_appdata (&fixture->srv_app, c2s, sizeof (c2s));

  /* Application data, server -> client. */
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer)s2c, sizeof (s2c), sizeof (s2c), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_server_send_appdata (fixture->server, app));
  r_buffer_unref (app);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_assert_appdata (&fixture->cli_app, s2c, sizeof (s2c));
}

/* The bulk of the suite drives TLS 1.3; the versioned core also serves DTLS. */
static void
r_test_tls13_loopback (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture)
{
  r_test_tls13_loopback_version (fixture, R_TLS_VERSION_TLS_1_3);
}

/* Handshake with one side's generator failing after @draws draws, for good
 * or just @once. TRUE if it completed; fixture->fail tells whether the
 * generator got to fail. */
static rboolean
r_test_tls_handshake_failing_prng (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTLSVersion version, rboolean server, rsize draws, rboolean once)
{
  RCryptoCert * cert;
  RCryptoKey * pk;
  RPrng * prng;

  r_tls_client_unref (fixture->client);
  r_tls_server_unref (fixture->server);
  r_queue_clear (&fixture->srv_out, r_buffer_unref);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);
  fixture->srv_hs_done = fixture->cli_hs_done = FALSE;
  fixture->srv_error = fixture->cli_error = FALSE;

  r_assert_cmpptr ((fixture->server = r_tls_server_new (&srvcbs, fixture, NULL)), !=, NULL);
  r_assert_cmpptr ((fixture->client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);
  r_assert_cmpint (r_tls_server_set_cert (fixture->server, cert, pk), ==, R_TLS_ERROR_OK);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);

  prng = r_fail_prng_new (&fixture->fail, draws, once);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop,
        server ? prng : fixture->prng), ==, R_TLS_ERROR_OK);
  if (r_tls_client_start (fixture->client, fixture->evloop,
        server ? fixture->prng : prng, version) == R_TLS_ERROR_OK)
    r_test_tls_loopback_pump (fixture);
  else
    fixture->cli_error = TRUE;
  r_prng_unref (prng);

  return fixture->srv_hs_done && fixture->cli_hs_done;
}

/* Move the point of failure through a handshake: it must not complete,
 * whichever draw it is that fails, and somebody must be told. */
static void
r_test_tls_failing_prng (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTLSVersion version, RTLSCipherSuite suite, rboolean server)
{
  static const ruint8 payload[] = { 'x' };
  RFailPrng * f = &fixture->fail;
  rboolean done;
  RBuffer * buf;
  rsize draws;
  int once;

  fixture->force_suite = suite;
  for (once = 1; once >= 0; once--) {
    for (draws = 0, done = FALSE; !done; draws++) {
      done = r_test_tls_handshake_failing_prng (fixture, version, server, draws, once);
      r_assert_cmpint (done, ==, f->failed == 0);
      r_assert (done || fixture->cli_error || fixture->srv_error);
    }
    r_assert_cmpuint (draws, >, 1);
  }

  /* A CBC record needs a random IV, so it can't be sent either. */
  r_assert_cmpptr ((buf = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer) payload, sizeof (payload), sizeof (payload), 0, NULL, NULL)), !=, NULL);
  f->left = 0;
  done = server ? r_tls_server_send_appdata (fixture->server, buf) :
    r_tls_client_send_appdata (fixture->client, buf);
  r_assert_cmpint (done, ==, f->failed == 0);
  r_buffer_unref (buf);
}

RTEST_F (rtlsclient, tls_failing_prng, RTEST_FAST)
{
  r_test_tls_failing_prng (fixture, R_TLS_VERSION_TLS_1_2,
      R_TLS_CS_NONE, FALSE);
  r_test_tls_failing_prng (fixture, R_TLS_VERSION_TLS_1_2,
      R_TLS_CS_NONE, TRUE);
}
RTEST_END;

RTEST_F (rtlsclient, tls_failing_prng_cbc, RTEST_FAST)
{
  r_test_tls_failing_prng (fixture, R_TLS_VERSION_TLS_1_2,
      R_TLS_CS_ECDHE_RSA_WITH_AES_128_CBC_SHA256, FALSE);
  r_test_tls_failing_prng (fixture, R_TLS_VERSION_TLS_1_2,
      R_TLS_CS_ECDHE_RSA_WITH_AES_128_CBC_SHA256, TRUE);
}
RTEST_END;

RTEST_F (rtlsclient, tls_failing_prng_rsa_key_transport, RTEST_FAST)
{
  r_test_tls_failing_prng (fixture, R_TLS_VERSION_TLS_1_2,
      R_TLS_CS_RSA_WITH_AES_128_CBC_SHA256, FALSE);
  r_test_tls_failing_prng (fixture, R_TLS_VERSION_TLS_1_2,
      R_TLS_CS_RSA_WITH_AES_128_CBC_SHA256, TRUE);
}
RTEST_END;

RTEST_F (rtlsclient, tls13_failing_prng, RTEST_SLOW)
{
  r_test_tls_failing_prng (fixture, R_TLS_VERSION_TLS_1_3,
      R_TLS_CS_NONE, FALSE);
  r_test_tls_failing_prng (fixture, R_TLS_VERSION_TLS_1_3,
      R_TLS_CS_NONE, TRUE);
}
RTEST_END;

RTEST_F (rtlsclient, dtls_failing_prng, RTEST_FAST)
{
  r_test_tls_failing_prng (fixture, R_TLS_VERSION_DTLS_1_2,
      R_TLS_CS_NONE, FALSE);
  r_test_tls_failing_prng (fixture, R_TLS_VERSION_DTLS_1_2,
      R_TLS_CS_NONE, TRUE);
}
RTEST_END;

RTEST_F (rtlsclient, dtls13_failing_prng, RTEST_SLOW)
{
  r_test_tls_failing_prng (fixture, R_TLS_VERSION_DTLS_1_3,
      R_TLS_CS_NONE, FALSE);
  r_test_tls_failing_prng (fixture, R_TLS_VERSION_DTLS_1_3,
      R_TLS_CS_NONE, TRUE);
}
RTEST_END;

RTEST_F (rtlsclient, tls_loopback, RTEST_FAST)
{
  r_test_tls_loopback (fixture, R_TLS_VERSION_TLS_1_2);
}
RTEST_END;

static void
r_test_tls_use_weak_server_cert (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture)
{
  RCryptoCert * cert;
  RCryptoKey * pk;

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem_rsa1024, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem_rsa1024, -1, NULL, 0)), !=, NULL);
  r_assert_cmpint (r_tls_server_set_cert (fixture->server, cert, pk), ==, R_TLS_ERROR_OK);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
}

static void
r_test_tls_weak_rsa_refused (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTLSVersion version, RTLSCipherSuite suite)
{
  r_test_tls_use_weak_server_cert (fixture);
  fixture->force_suite = suite;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        version), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);

  r_assert (fixture->cli_error);
  r_assert_cmpint (fixture->cli_alert, ==, R_TLS_ALERT_TYPE_BAD_CERTIFICATE);
  r_assert (!fixture->cli_hs_done);
  r_assert (!fixture->srv_hs_done);
  r_assert_cmpuint (fixture->verify_calls, ==, 0);
  r_assert_cmpptr (r_tls_client_get_peer_cert (fixture->client), ==, NULL);
}

RTEST_F (rtlsclient, tls_weak_rsa_key_transport_refused, RTEST_FAST)
{
  r_test_tls_weak_rsa_refused (fixture, R_TLS_VERSION_TLS_1_2,
      R_TLS_CS_RSA_WITH_AES_128_GCM_SHA256);
}
RTEST_END;

RTEST_F (rtlsclient, tls_weak_rsa_ecdhe_refused, RTEST_FAST)
{
  r_test_tls_weak_rsa_refused (fixture, R_TLS_VERSION_TLS_1_2,
      R_TLS_CS_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
}
RTEST_END;

RTEST_F (rtlsclient, dtls_weak_rsa_refused, RTEST_FAST)
{
  r_test_tls_weak_rsa_refused (fixture, R_TLS_VERSION_DTLS_1_2, R_TLS_CS_NONE);
}
RTEST_END;

RTEST_F (rtlsclient, tls13_weak_rsa_refused, RTEST_FAST)
{
  r_test_tls_weak_rsa_refused (fixture, R_TLS_VERSION_TLS_1_3, R_TLS_CS_NONE);
}
RTEST_END;

RTEST_F (rtlsclient, min_rsa_bits_args, RTEST_FAST)
{
  static const struct { ruint bits; RTLSError err; } cases[] = {
    { 0, R_TLS_ERROR_INVAL },
    { R_TLS_MIN_RSA_BITS_LOWEST - 1, R_TLS_ERROR_INVAL },
    { R_TLS_MIN_RSA_BITS_LOWEST, R_TLS_ERROR_OK },
    { R_TLS_MIN_RSA_BITS_DEFAULT, R_TLS_ERROR_OK },
  };
  rsize i;

  r_assert_cmpint (r_tls_client_set_min_rsa_bits (NULL, 2048), ==, R_TLS_ERROR_INVAL);
  r_assert_cmpint (r_tls_server_set_min_rsa_bits (NULL, 2048), ==, R_TLS_ERROR_INVAL);
  for (i = 0; i < R_N_ELEMENTS (cases); i++) {
    r_assert_cmpint (r_tls_client_set_min_rsa_bits (fixture->client, cases[i].bits), ==, cases[i].err);
    r_assert_cmpint (r_tls_server_set_min_rsa_bits (fixture->server, cases[i].bits), ==, cases[i].err);
  }

  r_test_tls_loopback (fixture, R_TLS_VERSION_TLS_1_2);
  r_assert_cmpint (r_tls_client_set_min_rsa_bits (fixture->client, 2048), ==, R_TLS_ERROR_WRONG_STATE);
  r_assert_cmpint (r_tls_server_set_min_rsa_bits (fixture->server, 2048), ==, R_TLS_ERROR_WRONG_STATE);
}
RTEST_END;

/* RSA server certificate: 1.3 CertificateVerify uses rsa_pss_rsae_sha256. */
RTEST_F (rtlsclient, tls13_loopback_rsa, RTEST_FAST)
{
  r_test_tls13_loopback (fixture);
}
RTEST_END;

/* ECDSA server certificate: 1.3 CertificateVerify uses ecdsa_secp256r1_sha256. */
RTEST_F (rtlsclient, tls13_loopback_ecdsa, RTEST_FAST)
{
  RCryptoCert * cert;
  RCryptoKey * pk;

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem_ecdsa, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem_ecdsa, -1, NULL, 0)), !=, NULL);
  r_assert_cmpint (r_tls_server_set_cert (fixture->server, cert, pk), ==, R_TLS_ERROR_OK);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);

  r_test_tls13_loopback (fixture);
}
RTEST_END;

/* P-384 / P-521 ECDSA server certificates: the 1.3 CertificateVerify uses
 * ecdsa_secp384r1_sha384 / ecdsa_secp521r1_sha512, so the server signs and the
 * client verifies with SHA-384 / SHA-512 -- the handshake completing exercises
 * the curve-matched scheme selection and digest on both sides. */
RTEST_F (rtlsclient, tls13_loopback_ecdsa_secp384r1, RTEST_FAST)
{
  RCryptoCert * cert;
  RCryptoKey * pk;

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem_ecdsa384, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem_ecdsa384, -1, NULL, 0)), !=, NULL);
  r_assert_cmpint (r_tls_server_set_cert (fixture->server, cert, pk), ==, R_TLS_ERROR_OK);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);

  r_test_tls13_loopback (fixture);
}
RTEST_END;

RTEST_F (rtlsclient, tls13_loopback_ecdsa_secp521r1, RTEST_FAST)
{
  RCryptoCert * cert;
  RCryptoKey * pk;

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem_ecdsa521, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem_ecdsa521, -1, NULL, 0)), !=, NULL);
  r_assert_cmpint (r_tls_server_set_cert (fixture->server, cert, pk), ==, R_TLS_ERROR_OK);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);

  r_test_tls13_loopback (fixture);
}
RTEST_END;

/* Ed25519 server certificate: the 1.3 CertificateVerify uses the ed25519 scheme,
 * so the server signs and the client verifies over the content directly (no
 * pre-hash). The handshake completing exercises the PureEdDSA sign/verify path. */
RTEST_F (rtlsclient, tls13_loopback_ed25519, RTEST_FAST)
{
  RCryptoCert * cert;
  RCryptoKey * pk;

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem_ed25519, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem_ed25519, -1, NULL, 0)), !=, NULL);
  r_assert_cmpint (r_tls_server_set_cert (fixture->server, cert, pk), ==, R_TLS_ERROR_OK);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);

  r_test_tls13_loopback (fixture);
}
RTEST_END;

/* Ed448 server certificate: the 1.3 CertificateVerify uses the ed448 scheme,
 * so the server signs and the client verifies over the content directly (no
 * pre-hash). The handshake completing exercises the PureEdDSA sign/verify path. */
RTEST_F (rtlsclient, tls13_loopback_ed448, RTEST_FAST)
{
  RCryptoCert * cert;
  RCryptoKey * pk;

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem_ed448, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem_ed448, -1, NULL, 0)), !=, NULL);
  r_assert_cmpint (r_tls_server_set_cert (fixture->server, cert, pk), ==, R_TLS_ERROR_OK);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);

  r_test_tls13_loopback (fixture);
}
RTEST_END;

/* Force AES_256_GCM_SHA384 to exercise the SHA-384 key schedule end to end. */
RTEST_F (rtlsclient, tls13_loopback_aes256, RTEST_FAST)
{
  fixture->force_suite = R_TLS_CS_AES_256_GCM_SHA384;
  r_test_tls13_loopback (fixture);
}
RTEST_END;

/* Force TLS_CHACHA20_POLY1305_SHA256 (0x1303): the ChaCha20-Poly1305 AEAD
 * drives the 1.3 record layer end to end. */
RTEST_F (rtlsclient, tls13_loopback_chacha20, RTEST_FAST)
{
  fixture->force_suite = R_TLS_CS_CHACHA20_POLY1305_SHA256;
  r_test_tls13_loopback (fixture);
}
RTEST_END;

/* TLS 1.3 post-handshake KeyUpdate (RFC 8446 4.6.3). After the handshake each
 * endpoint rekeys its sending direction; the peer must track the rotation for
 * records to keep decrypting. A key_update requesting a peer update makes the
 * peer answer with its own KeyUpdate, rotating both directions. An app-data
 * round trip after each rotation proves the keys stayed in sync. */
RTEST_F (rtlsclient, tls13_key_update, RTEST_FAST)
{
  static const ruint8 a[] = { 'a', 'f', 't', 'e', 'r', '1' };
  static const ruint8 b[] = { 'a', 'f', 't', 'e', 'r', '2' };
  RBuffer * app;

  /* KeyUpdate is refused before the session is established. */
  r_assert (!r_tls_client_key_update (fixture->client, FALSE));

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done);
  r_assert (fixture->srv_hs_done);

  /* Client rekeys its sending direction; the peer need not respond. */
  r_assert (r_tls_client_key_update (fixture->client, FALSE));
  r_test_tls_loopback_pump (fixture);
  r_assert (!fixture->cli_error);
  r_assert (!fixture->srv_error);

  /* client -> server still decrypts under the client's new send key. */
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer)a, sizeof (a), sizeof (a), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_client_send_appdata (fixture->client, app));
  r_buffer_unref (app);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_assert_appdata (&fixture->srv_app, a, sizeof (a));

  /* Server rekeys and asks the client to rekey too: the client's auto-response
   * KeyUpdate rotates the remaining direction, so both are now fresh. */
  r_assert (r_tls_server_key_update (fixture->server, TRUE));
  r_test_tls_loopback_pump (fixture);
  r_assert (!fixture->cli_error);
  r_assert (!fixture->srv_error);

  /* server -> client under the server's new send key. */
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer)b, sizeof (b), sizeof (b), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_server_send_appdata (fixture->server, app));
  r_buffer_unref (app);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_assert_appdata (&fixture->cli_app, b, sizeof (b));

  /* client -> server under the client's twice-rotated send key. */
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer)a, sizeof (a), sizeof (a), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_client_send_appdata (fixture->client, app));
  r_buffer_unref (app);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_assert_appdata (&fixture->srv_app, a, sizeof (a));

  r_assert (!fixture->cli_error);
  r_assert (!fixture->srv_error);
}
RTEST_END;

/* ALPN (RFC 7301): the client offers a protocol list, the server selects by its
 * own preference from the overlap, and both endpoints report the same choice.
 * Parameterised by @version to cover the 1.2 ServerHello and the 1.3
 * EncryptedExtensions carrier. */
static void
r_test_tls_alpn_negotiated (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTLSVersion version)
{
  static const rchar * srv[] = { "h2", "http/1.1" };
  static const rchar * cli[] = { "http/1.1", "h2" };
  const rchar * sel;
  rsize sellen = 0;

  r_assert_cmpint (r_tls_server_set_alpn_protocols (fixture->server,
        srv, R_N_ELEMENTS (srv)), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_set_alpn_protocols (fixture->client,
        cli, R_N_ELEMENTS (cli)), ==, R_TLS_ERROR_OK);

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        version), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);

  r_assert (fixture->cli_hs_done);
  r_assert (fixture->srv_hs_done);
  r_assert (!fixture->cli_error);
  r_assert (!fixture->srv_error);

  /* Server preference wins: "h2" is the server's first choice and the client
   * offers it too, so both sides agree on "h2". */
  sel = r_tls_client_get_alpn_selected (fixture->client, &sellen);
  r_assert_cmpptr (sel, !=, NULL);
  r_assert_cmpuint (sellen, ==, 2);
  r_assert_cmpint (r_memcmp (sel, "h2", 2), ==, 0);

  sel = r_tls_server_get_alpn_selected (fixture->server, &sellen);
  r_assert_cmpptr (sel, !=, NULL);
  r_assert_cmpuint (sellen, ==, 2);
  r_assert_cmpint (r_memcmp (sel, "h2", 2), ==, 0);
}

RTEST_F (rtlsclient, tls_alpn, RTEST_FAST)
{
  r_test_tls_alpn_negotiated (fixture, R_TLS_VERSION_TLS_1_2);
}
RTEST_END;

RTEST_F (rtlsclient, tls13_alpn, RTEST_FAST)
{
  r_test_tls_alpn_negotiated (fixture, R_TLS_VERSION_TLS_1_3);
}
RTEST_END;

/* The client offers ALPN but the server has none configured: no protocol is
 * negotiated and the handshake still completes. Input validation of the
 * protocol list is exercised alongside. */
RTEST_F (rtlsclient, tls13_alpn_server_unconfigured, RTEST_FAST)
{
  static const rchar * cli[] = { "h2" };
  static const rchar * bad[] = { "" };
  rsize sellen = 1;

  r_assert_cmpint (r_tls_client_set_alpn_protocols (fixture->client, bad, 1),
      ==, R_TLS_ERROR_INVAL);
  r_assert_cmpint (r_tls_client_set_alpn_protocols (fixture->client,
        cli, R_N_ELEMENTS (cli)), ==, R_TLS_ERROR_OK);

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);

  r_assert (fixture->cli_hs_done);
  r_assert (fixture->srv_hs_done);
  r_assert (!fixture->cli_error);
  r_assert (!fixture->srv_error);
  r_assert_cmpptr (r_tls_client_get_alpn_selected (fixture->client, &sellen), ==, NULL);
  r_assert_cmpuint (sellen, ==, 0);
}
RTEST_END;

static const RTLSVersion r_test_tls_versions[] = {
  R_TLS_VERSION_TLS_1_2, R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_TLS_1_3, R_TLS_VERSION_DTLS_1_3
};
static const RTLSVersion r_test_tls12_versions[] = { R_TLS_VERSION_TLS_1_2, R_TLS_VERSION_DTLS_1_2 };
static const RTLSVersion r_test_tls13_versions[] = { R_TLS_VERSION_TLS_1_3, R_TLS_VERSION_DTLS_1_3 };
static const RTLSVersion r_test_stream_versions[] = { R_TLS_VERSION_TLS_1_2, R_TLS_VERSION_TLS_1_3 };
static const RTLSVersion r_test_dtls_versions[] = { R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_3 };
static const rboolean r_test_tls_ends[] = { TRUE, FALSE };      /* whether it is the server */
static const rboolean r_test_on_off[] = { TRUE, FALSE };

/* A loop over every combination of some tables has the product of their sizes for its
 * end, and takes the entry of each out of what is left of the iteration. */
#define R_TEST_PICK(left, table) (table)[r_test_pick_index (left, R_N_ELEMENTS (table))]

static rsize
r_test_pick_index (rsize * left, rsize count)
{
  rsize ret = *left % count;

  *left /= count;
  return ret;
}

static rboolean
r_test_tls_is_13 (RTLSVersion version)
{
  return version == R_TLS_VERSION_TLS_1_3 || version == R_TLS_VERSION_DTLS_1_3;
}

/* What a ClientHello offers. */
typedef struct {
  RTLSCipherSuite cs[32];
  ruint ncs;
  RTLSSupportedGroup groups[16];
  ruint ngroups;
  RTLSSupportedGroup share;     /* the one group with a key_share, or 0 */
  ruint16 sharelen;
  RTLSSignatureScheme schemes[16];
  ruint nschemes;
  rboolean psk, early_data;
} RTestTlsOffer;

/* The offer in the ClientHello that heads the client's queue and stays there. */
static void
r_test_tls_client_offer (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, RTestTlsOffer * offer)
{
  RBuffer * ch;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHelloMsg hello;
  RTLSHelloExt ext;
  RTLSKeyShareEntry entry = R_TLS_KEY_SHARE_ENTRY_INIT;
  RTLSError e;
  ruint i;

  r_memclear (offer, sizeof (*offer));
  r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, 1);
  r_assert_cmpptr ((ch = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, ch), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &hello), ==, R_TLS_ERROR_OK);

  offer->ncs = hello.cslen / sizeof (ruint16);
  r_assert_cmpuint (offer->ncs, <=, R_N_ELEMENTS (offer->cs));
  for (i = 0; i < offer->ncs; i++)
    offer->cs[i] = (RTLSCipherSuite) r_load_be16 (hello.cs + i * sizeof (ruint16));

  for (e = r_tls_hello_msg_extension_first (&hello, &ext); e == R_TLS_ERROR_OK;
      e = r_tls_hello_msg_extension_next (&hello, &ext)) {
    if (ext.type == R_TLS_EXT_TYPE_SUPPORTED_GROUPS) {
      offer->ngroups = r_tls_hello_ext_supported_groups_count (&ext);
      r_assert_cmpuint (offer->ngroups, <=, R_N_ELEMENTS (offer->groups));
      for (i = 0; i < offer->ngroups; i++)
        offer->groups[i] = r_tls_hello_ext_supported_group (&ext, i);
    } else if (ext.type == R_TLS_EXT_TYPE_SIGNATURE_ALGORITHMS) {
      offer->nschemes = r_tls_hello_ext_sign_scheme_count (&ext);
      r_assert_cmpuint (offer->nschemes, <=, R_N_ELEMENTS (offer->schemes));
      for (i = 0; i < offer->nschemes; i++)
        offer->schemes[i] = r_tls_hello_ext_sign_scheme (&ext, i);
    } else if (ext.type == R_TLS_EXT_TYPE_KEY_SHARE) {
      r_assert_cmpint (r_tls_hello_ext_key_share_first (&ext, &entry), ==, R_TLS_ERROR_OK);
      offer->share = entry.group;
      offer->sharelen = entry.len;
      r_assert_cmpint (r_tls_hello_ext_key_share_next (&ext, &entry), ==, R_TLS_ERROR_EOB);
    } else if (ext.type == R_TLS_EXT_TYPE_PRE_SHARED_KEY) {
      offer->psk = TRUE;
    } else if (ext.type == R_TLS_EXT_TYPE_EARLY_DATA) {
      offer->early_data = TRUE;
    }
  }

  r_tls_parser_clear (&parser);
  r_queue_push (&fixture->cli_out, ch);
}

/* As many ALPN names as may be, all in the ClientHello. */
RTEST_LOOP_F (rtlsclient, alpn_long_list, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions))
{
  RTLSVersion version = r_test_tls_versions[__i];
  rchar names[17][256];
  const rchar * protocols[17];
  rsize len;
  ruint i;

  for (i = 0; i < 17; i++) {
    r_memset (names[i], 'a' + i, 255);
    names[i][255] = 0;
    protocols[i] = names[i];
  }
  r_assert_cmpint (r_tls_client_set_alpn_protocols (fixture->client, protocols, 17),
      ==, R_TLS_ERROR_INVAL);
  r_assert_cmpint (r_tls_client_set_alpn_protocols (fixture->client, protocols, 16),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_alpn_protocols (fixture->server, &protocols[15], 1),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version),
      ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (!fixture->cli_error && !fixture->srv_error);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert_cmpstr (r_tls_client_get_alpn_selected (fixture->client, &len), ==, names[15]);
  r_assert_cmpuint (len, ==, 255);
}
RTEST_END;

/* The key_share of the first ClientHello is for the group the client likes best,
 * and that is the one which every 1.3 server has. */
RTEST_LOOP_F (rtlsclient, tls13_first_key_share, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions))
{
  RTestTlsOffer offer;

  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        r_test_tls13_versions[__i]), ==, R_TLS_ERROR_OK);
  r_test_tls_client_offer (fixture, &offer);
  r_assert_cmphex (offer.groups[0], ==, R_TLS_SUPPORTED_GROUP_SECP256R1);
  r_assert_cmphex (offer.share, ==, R_TLS_SUPPORTED_GROUP_SECP256R1);
  r_assert_cmpuint (offer.sharelen, ==, 65);
}
RTEST_END;

/* Suites that rlib can't do are not offered, though the application asks for
 * them. A signalling value is no suite, and is. */
RTEST_LOOP_F (rtlsclient, tls12_unsupported_suite_not_offered, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls12_versions))
{
  static const RTLSCipherSuite scsv[] = {
    R_TLS_CS_FALLBACK_SCSV, R_TLS_CS_EMPTY_RENEGOTIATION_INFO_SCSV
  };
  RTestTlsOffer offer;
  RTLSClient * client;
  rsize i;

  fixture->force_suite = R_TLS_CS_RSA_WITH_3DES_EDE_CBC_SHA;
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        r_test_tls12_versions[__i]), ==, R_TLS_ERROR_HANDSHAKE_FAILURE);
  r_assert (r_queue_is_empty (&fixture->cli_out));

  r_tls_client_unref (fixture->client);
  r_assert_cmpptr ((fixture->client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
  fixture->second_suite = R_TLS_CS_RSA_WITH_AES_128_CBC_SHA;
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        r_test_tls12_versions[__i]), ==, R_TLS_ERROR_OK);
  r_test_tls_client_offer (fixture, &offer);
  r_assert_cmpuint (offer.ncs, ==, 1);
  r_assert_cmphex (offer.cs[0], ==, R_TLS_CS_RSA_WITH_AES_128_CBC_SHA);

  for (i = 0; i < R_N_ELEMENTS (scsv); i++) {
    r_queue_clear (&fixture->cli_out, r_buffer_unref);
    fixture->force_suite = scsv[i];
    r_assert_cmpptr ((client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
    r_assert_cmpint (r_tls_client_start (client, fixture->evloop, fixture->prng,
          r_test_tls12_versions[__i]), ==, R_TLS_ERROR_OK);
    r_test_tls_client_offer (fixture, &offer);
    r_assert_cmpuint (offer.ncs, ==, 2);
    r_assert_cmphex (offer.cs[0], ==, scsv[i]);
    r_assert_cmphex (offer.cs[1], ==, R_TLS_CS_RSA_WITH_AES_128_CBC_SHA);
    r_tls_client_unref (client);
  }
}
RTEST_END;

/* Neither end picks static RSA by default if the other can do with ECDHE. */
RTEST_LOOP_F (rtlsclient, tls12_prefers_forward_secrecy, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls12_versions))
{
  RTLSVersion version = r_test_tls12_versions[__i];
  const RTLSCipherSuiteInfo * info;
  RTestTlsOffer offer;
  RTLSClient * client;
  rboolean rsa = FALSE;
  ruint i;

  r_assert_cmpptr ((client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_start (client, fixture->evloop, fixture->prng, version), ==, R_TLS_ERROR_OK);
  r_test_tls_client_offer (fixture, &offer);
  r_tls_client_unref (client);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);
  for (i = 0; i < offer.ncs; i++) {
    r_assert_cmpptr ((info = r_tls_cipher_suite_get_info (offer.cs[i])), !=, NULL);
    if (info->key_exchange == R_KEY_EXCHANGE_RSA)
      rsa = TRUE;
    else
      r_assert (!rsa);
  }
  r_assert (rsa);

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  fixture->force_suite = R_TLS_CS_RSA_WITH_AES_128_GCM_SHA256;
  fixture->second_suite = R_TLS_CS_ECDHE_RSA_WITH_AES_128_CBC_SHA;
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version), ==, R_TLS_ERROR_OK);
  fixture->force_suite = R_TLS_CS_NONE;     /* the server has its defaults */
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert_cmpptr ((info = r_tls_client_get_cipher_suite (fixture->client)), !=, NULL);
  r_assert_cmphex (info->suite, ==, R_TLS_CS_ECDHE_RSA_WITH_AES_128_CBC_SHA);
}
RTEST_END;

#ifdef R_CRYPTO_BACKEND_OPENSSL
/* What the FIPS provider lacks, and what it has instead of the NIST curves. */
static const rchar * const r_test_not_in_fips[] = {
  "X25519", "X448", "ChaCha20", "ChaCha20-Poly1305", NULL
};
static const rchar * const r_test_no_nist_curves[] = { "EC", NULL };

static void
r_test_tls_loopback_done (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, RTLSVersion version)
{
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done);
  r_assert (fixture->srv_hs_done);
  r_assert (!fixture->cli_error);
  r_assert (!fixture->srv_error);
  r_assert_cmphex (r_tls_client_get_version (fixture->client), ==, version);
}

/* The client offers neither groups nor suites that OpenSSL has not got. */
RTEST_LOOP_F (rtlsclient, offer_follows_openssl, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions))
{
  RTLSVersion version = r_test_tls_versions[__i];
  RTestTlsOffer all, offer;
  RTLSClient * client;
  ruint i, nall = 0;

  r_assert_cmpptr ((client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_start (client, fixture->evloop, fixture->prng,
        version), ==, R_TLS_ERROR_OK);
  r_test_tls_client_offer (fixture, &all);
  r_tls_client_unref (client);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);
  r_assert_cmpuint (all.ngroups, ==, 10);

  r_test_ossl_leave_out (r_test_not_in_fips);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        version), ==, R_TLS_ERROR_OK);
  r_test_tls_client_offer (fixture, &offer);

  r_assert_cmpuint (offer.ngroups, ==, 8);
  for (i = 0; i < offer.ngroups; i++) {
    r_assert_cmphex (offer.groups[i], !=, R_TLS_SUPPORTED_GROUP_X25519);
    r_assert_cmphex (offer.groups[i], !=, R_TLS_SUPPORTED_GROUP_X448);
  }
  for (i = 0; i < all.ncs; i++) {
    if (all.cs[i] != R_TLS_CS_CHACHA20_POLY1305_SHA256 &&
        all.cs[i] != R_TLS_CS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 &&
        all.cs[i] != R_TLS_CS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256) {
      r_assert_cmphex (offer.cs[nall], ==, all.cs[i]);
      nall++;
    }
  }
  r_assert_cmpuint (nall, <, all.ncs);
  r_assert_cmpuint (offer.ncs, ==, nall);

  r_test_tls_loopback_done (fixture, version);
  r_test_ossl_leave_out (NULL);
}
RTEST_END;

/* The key_share is for the first group that is offered. */
RTEST_LOOP_F (rtlsclient, offer_without_nist_curves, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions))
{
  RTLSVersion version = r_test_tls_versions[__i];
  RTestTlsOffer offer;

  r_test_ossl_leave_out (r_test_no_nist_curves);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        version), ==, R_TLS_ERROR_OK);
  r_test_tls_client_offer (fixture, &offer);
  r_assert_cmpuint (offer.ngroups, ==, 7);
  r_assert_cmphex (offer.groups[0], ==, R_TLS_SUPPORTED_GROUP_X25519);
  r_assert_cmphex (offer.share, ==, r_test_tls_is_13 (version) ? R_TLS_SUPPORTED_GROUP_X25519 : 0);

  r_test_tls_loopback_done (fixture, version);
  r_test_ossl_leave_out (NULL);
}
RTEST_END;

/* It takes the key exchange as well as the key type. */
RTEST_LOOP_F (rtlsclient, offer_without_ecdh_and_dh, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions))
{
  static const rchar * const names[] = { "ECDH", "DH", NULL };
  RTLSVersion version = r_test_tls_versions[__i];
  RTestTlsOffer offer;

  r_test_ossl_leave_out (names);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        version), ==, R_TLS_ERROR_OK);
  r_test_tls_client_offer (fixture, &offer);
  r_assert_cmpuint (offer.ngroups, ==, 2);
  r_assert_cmphex (offer.groups[0], ==, R_TLS_SUPPORTED_GROUP_X25519);
  r_assert_cmphex (offer.groups[1], ==, R_TLS_SUPPORTED_GROUP_X448);

  r_test_tls_loopback_done (fixture, version);
  r_test_ossl_leave_out (NULL);
}
RTEST_END;

/* No one is asked for a signature that OpenSSL can't check. The client gets by without a
 * certificate then, instead of signing with a key that the server has no use for. */
RTEST_LOOP_F (rtlsclient, signatures_follow_openssl, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions))
{
  static const rchar * const names[] = { "ED25519", "ED448", NULL };
  RTLSVersion version = r_test_tls_versions[__i];
  RTestTlsOffer all, offer;
  RTLSClient * client;
  ruint i, n = 0;

  r_assert_cmpptr ((client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_start (client, fixture->evloop, fixture->prng, version), ==, R_TLS_ERROR_OK);
  r_test_tls_client_offer (fixture, &all);
  r_tls_client_unref (client);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);

  r_test_tls_set_client_cert (fixture, testcertpem_ed25519, testpkpem_ed25519);
  r_test_ossl_leave_out (names);
  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        R_TLS_CLIENT_CERT_MODE_REQUEST), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version), ==, R_TLS_ERROR_OK);
  r_test_tls_client_offer (fixture, &offer);
  for (i = 0; i < all.nschemes; i++) {
    if (all.schemes[i] != R_TLS_SIGN_SCHEME_ED25519 && all.schemes[i] != R_TLS_SIGN_SCHEME_ED448)
      r_assert_cmphex (offer.schemes[n++], ==, all.schemes[i]);
  }
  r_assert_cmpuint (offer.nschemes, ==, n);
  r_assert_cmpuint (n, ==, all.nschemes - 2);

  r_test_tls_loopback_done (fixture, version);
  r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), ==, NULL);
  r_test_ossl_leave_out (NULL);
}
RTEST_END;

/* An application that only wants suites which OpenSSL has not got gets no
 * others, and the ones it has if there are any. */
RTEST_LOOP_F (rtlsclient, preferred_suites_follow_openssl, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions))
{
  RTLSVersion version = r_test_tls_versions[__i];
  RTestTlsOffer offer;

  r_test_ossl_leave_out (r_test_not_in_fips);
  fixture->force_suite = r_test_tls_is_13 (version) ? R_TLS_CS_CHACHA20_POLY1305_SHA256 :
      R_TLS_CS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256;
  /* Nor does a 1.3 client start with just a suite for 1.2. */
  fixture->second_suite = r_test_tls_is_13 (version) ? R_TLS_CS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 : R_TLS_CS_NONE;
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        version), ==, R_TLS_ERROR_HANDSHAKE_FAILURE);
  r_assert (r_queue_is_empty (&fixture->cli_out));

  r_tls_client_unref (fixture->client);
  r_assert_cmpptr ((fixture->client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
  fixture->second_suite = r_test_tls_is_13 (version) ? R_TLS_CS_AES_256_GCM_SHA384 :
      R_TLS_CS_ECDHE_RSA_WITH_AES_256_GCM_SHA384;
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        version), ==, R_TLS_ERROR_OK);
  r_test_tls_client_offer (fixture, &offer);
  r_assert_cmpuint (offer.ncs, ==, 1);
  r_assert_cmphex (offer.cs[0], ==, fixture->second_suite);

  r_test_tls_loopback_done (fixture, version);
  r_test_ossl_leave_out (NULL);
}
RTEST_END;

/* A client that offers everything, and a server which passes over the suite and
 * the curve that OpenSSL has not got. */
RTEST_LOOP_F (rtlsclient, server_choice_follows_openssl, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions))
{
  static const rchar * const no_gcm128[] = { "AES-128-GCM", NULL };
  static const rchar * const no_gcm128_nist[] = { "AES-128-GCM", "EC", NULL };
  RTLSVersion version = r_test_tls_versions[__i];
  const RTLSCipherSuiteInfo * info;

  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        version), ==, R_TLS_ERROR_OK);
  /* The client's 1.3 key_share is on a NIST curve. */
  r_test_ossl_leave_out (r_test_tls_is_13 (version) ? no_gcm128 : no_gcm128_nist);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  r_test_tls_loopback_done (fixture, version);
  r_assert_cmpptr ((info = r_tls_client_get_cipher_suite (fixture->client)), !=, NULL);
  r_assert_cmphex (info->suite, ==, r_test_tls_is_13 (version) ? R_TLS_CS_AES_256_GCM_SHA384 :
      R_TLS_CS_ECDHE_RSA_WITH_AES_256_GCM_SHA384);
  r_test_ossl_leave_out (NULL);
}
RTEST_END;
#endif

/* The server requires x25519 but the client offers a secp256r1 key_share, so
 * the server answers with a HelloRetryRequest and the client retries with an
 * x25519 share. The handshake can only complete if the retry worked. */
RTEST_F (rtlsclient, tls13_loopback_hrr, RTEST_FAST)
{
  r_assert_cmpint (r_tls_server_set_key_share_group (fixture->server,
        R_TLS_SUPPORTED_GROUP_X25519), ==, R_TLS_ERROR_OK);
  r_test_tls13_loopback (fixture);
}
RTEST_END;

/* The client offers a key_share for secp256r1 but lists the other supported groups
 * too; pinning the server to each in turn forces a HelloRetryRequest and drives
 * the client's retry with that group's key_share. The handshake completing
 * exercises keygen / point / ECDH shared-secret for the group end to end -- the
 * secp521r1 case in particular covers the 66-byte secret / 133-byte point. */
RTEST_F (rtlsclient, tls13_loopback_group_secp384r1, RTEST_FAST)
{
  r_assert_cmpint (r_tls_server_set_key_share_group (fixture->server,
        R_TLS_SUPPORTED_GROUP_SECP384R1), ==, R_TLS_ERROR_OK);
  r_test_tls13_loopback (fixture);
}
RTEST_END;

RTEST_F (rtlsclient, tls13_loopback_group_secp521r1, RTEST_FAST)
{
  r_assert_cmpint (r_tls_server_set_key_share_group (fixture->server,
        R_TLS_SUPPORTED_GROUP_SECP521R1), ==, R_TLS_ERROR_OK);
  r_test_tls13_loopback (fixture);
}
RTEST_END;

RTEST_F (rtlsclient, tls13_loopback_group_x448, RTEST_FAST)
{
  r_assert_cmpint (r_tls_server_set_key_share_group (fixture->server,
        R_TLS_SUPPORTED_GROUP_X448), ==, R_TLS_ERROR_OK);
  r_test_tls13_loopback (fixture);
}
RTEST_END;

/* Finite-field (ffdhe, RFC 7919) key exchange: pinning the server to an ffdhe
 * group forces a HelloRetryRequest and the client retries with an ffdhe
 * key_share. The handshake completing exercises the DH keygen / public-value
 * encoding / shared secret. ffdhe8192 (the 1024-byte value / secret) is in the
 * heavy tier because its modular exponentiations are expensive. */
RTEST_F (rtlsclient, tls13_loopback_group_ffdhe2048, RTEST_FAST)
{
  r_assert_cmpint (r_tls_server_set_key_share_group (fixture->server,
        R_TLS_SUPPORTED_GROUP_FFDHE2048), ==, R_TLS_ERROR_OK);
  r_test_tls13_loopback (fixture);
}
RTEST_END;

HEAVY_RTEST_F (rtlsclient, tls13_loopback_group_ffdhe8192, RTEST_SLOW)
{
  r_assert_cmpint (r_tls_server_set_key_share_group (fixture->server,
        R_TLS_SUPPORTED_GROUP_FFDHE8192), ==, R_TLS_ERROR_OK);
  r_test_tls13_loopback (fixture);
}
RTEST_END;

/* Drain @from, asserting every record's ciphertext fits a @limit-byte plaintext
 * cap (RFC 8449: header + inner plaintext<=limit + AEAD tag), feed each into the
 * server (@to_server) or client, and return the record count. */
static ruint
r_test_tls_relay_capped (RQueue * from, ruint16 limit,
    rboolean to_server, RTEST_FIXTURE_STRUCT (rtlsclient) * fixture)
{
  RBuffer * rec;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  ruint n = 0;

  while ((rec = r_queue_pop (from)) != NULL) {
    r_assert (r_buffer_map (rec, &info, R_MEM_MAP_READ));
    r_assert_cmpuint (info.size, <=,
        R_TLS_RECORD_HDR_SIZE + (rsize) limit + R_TLS13_AEAD_TAG_SIZE);
    r_buffer_unmap (rec, &info);
    if (to_server)
      r_tls_server_incoming_data (fixture->server, rec);
    else
      r_tls_client_incoming_data (fixture->client, rec);
    r_buffer_unref (rec);
    n++;
  }
  return n;
}

/* The session is as it should be: data arrives both ways, and nothing but that. */
static void
r_test_tls_assert_works (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture)
{
  static const ruint8 data[] = { 'g', 'e', 'n', 'u', 'i', 'n', 'e' };
  RBuffer * app;

  r_test_tls_loopback_pump (fixture);
  r_assert_cmpptr ((app = r_buffer_new_dup (data, sizeof (data))), !=, NULL);
  r_assert (r_tls_client_send_appdata (fixture->client, app));
  r_assert (r_tls_server_send_appdata (fixture->server, app));
  r_buffer_unref (app);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_assert_appdata (&fixture->srv_app, data, sizeof (data));
  r_test_tls_assert_appdata (&fixture->cli_app, data, sizeof (data));
  r_assert (!fixture->srv_error && !fixture->cli_error);
  r_assert (!fixture->srv_closed && !fixture->cli_closed);
}

/* record_size_limit (RFC 8449): both endpoints advertise a small receive limit;
 * the handshake completes and each direction honours the peer's cap, fragmenting
 * larger application data into multiple records that reassemble to the original.
 * The client sends toward @srv_limit (the server's advertised value), the server
 * toward @cli_limit. */
static void
r_test_tls13_record_size_limit (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    ruint16 cli_limit, ruint16 srv_limit)
{
  ruint8 payload[1000];
  RBuffer * app;
  rsize i;

  for (i = 0; i < sizeof (payload); i++)
    payload[i] = (ruint8) (i & 0xff);

  r_assert_cmpint (r_tls_client_set_record_size_limit (fixture->client, cli_limit),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_record_size_limit (fixture->server, srv_limit),
      ==, R_TLS_ERROR_OK);

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done);
  r_assert (fixture->srv_hs_done);
  r_assert (!fixture->cli_error);
  r_assert (!fixture->srv_error);

  /* Client -> server: the client caps each record at the server's limit. */
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          payload, sizeof (payload), sizeof (payload), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_client_send_appdata (fixture->client, app));
  r_buffer_unref (app);
  r_assert_cmpuint (r_test_tls_relay_capped (&fixture->cli_out, srv_limit, TRUE, fixture),
      >, 1);
  r_test_tls_assert_appdata (&fixture->srv_app, payload, sizeof (payload));

  /* Server -> client: symmetrically capped at the client's limit. */
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          payload, sizeof (payload), sizeof (payload), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_server_send_appdata (fixture->server, app));
  r_buffer_unref (app);
  r_assert_cmpuint (r_test_tls_relay_capped (&fixture->srv_out, cli_limit, FALSE, fixture),
      >, 1);
  r_test_tls_assert_appdata (&fixture->cli_app, payload, sizeof (payload));

  r_assert (!fixture->cli_error);
  r_assert (!fixture->srv_error);
}

RTEST_F (rtlsclient, tls13_record_size_limit, RTEST_FAST)
{
  r_test_tls13_record_size_limit (fixture, 64, 100);
}
RTEST_END;

static const ruint16 r_test_tls_record_limits[] = { 64, 100, 600 };

/* The limit goes for every protected record, those of the handshake too. */
RTEST_LOOP_F (rtlsclient, tls13_record_size_limit_handshake, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls_record_limits))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  rboolean dtls = r_tls_version_is_dtls (version);
  ruint16 limit = r_test_tls_record_limits[left];
  RQueue * q;
  RBuffer * buf;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  ruint i, n[2] = { 0, 0 };

  r_test_tls_set_client_cert (fixture, testcertpem, testpkpem);
  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        R_TLS_CLIENT_CERT_MODE_REQUIRE), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_set_record_size_limit (fixture->client, limit), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_record_size_limit (fixture->server, limit), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version),
      ==, R_TLS_ERROR_OK);

  for (i = 0; !r_queue_is_empty (&fixture->cli_out) || !r_queue_is_empty (&fixture->srv_out); i = !i) {
    q = i == 0 ? &fixture->cli_out : &fixture->srv_out;
    while ((buf = r_queue_pop (q)) != NULL) {
      r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));
      if (dtls ? r_dtls13_is_unified_hdr (info.data[0]) :
          info.data[0] == R_TLS_CONTENT_TYPE_APPLICATION_DATA) {
        r_assert_cmpuint (info.size, <=, R_TLS_RECORD_HDR_SIZE + (rsize) limit + R_TLS13_AEAD_TAG_SIZE);
        n[i]++;
      }
      r_buffer_unmap (buf, &info);
      r_test_tls_deliver_buffer (fixture, i == 0, buf);
      r_buffer_unref (buf);
    }
  }

  r_assert_cmpuint (n[0], >, 3);
  r_assert_cmpuint (n[1], >, 4);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), !=, NULL);
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* The limit must lie in 64 .. 2^14; 0 disables the extension. */
RTEST_F (rtlsclient, tls13_record_size_limit_invalid, RTEST_FAST)
{
  r_assert_cmpint (r_tls_client_set_record_size_limit (fixture->client, 63),
      ==, R_TLS_ERROR_INVAL);
  r_assert_cmpint (r_tls_client_set_record_size_limit (fixture->client,
        R_TLS_MAX_PLAINTEXT + 1), ==, R_TLS_ERROR_INVAL);
  r_assert_cmpint (r_tls_client_set_record_size_limit (fixture->client, 0),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_set_record_size_limit (fixture->client, 64),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_set_record_size_limit (fixture->client,
        R_TLS_MAX_PLAINTEXT), ==, R_TLS_ERROR_OK);

  r_assert_cmpint (r_tls_server_set_record_size_limit (fixture->server, 63),
      ==, R_TLS_ERROR_INVAL);
  r_assert_cmpint (r_tls_server_set_record_size_limit (fixture->server,
        R_TLS_MAX_PLAINTEXT + 1), ==, R_TLS_ERROR_INVAL);
  r_assert_cmpint (r_tls_server_set_record_size_limit (fixture->server, 64),
      ==, R_TLS_ERROR_OK);
}
RTEST_END;

/* set_ocsp_response validates its arguments. */
RTEST_F (rtlsclient, ocsp_set_validation, RTEST_FAST)
{
  static const ruint8 der[] = { 0x30, 0x03, 0x0a, 0x01, 0x00 };

  r_assert_cmpint (r_tls_server_set_ocsp_response (fixture->server, der, 0),
      ==, R_TLS_ERROR_INVAL);          /* non-NULL der, zero len */
  r_assert_cmpint (r_tls_server_set_ocsp_response (fixture->server, NULL, 5),
      ==, R_TLS_ERROR_INVAL);          /* NULL der, non-zero len */
  r_assert_cmpint (r_tls_server_set_ocsp_response (fixture->server, der, sizeof (der)),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_ocsp_response (fixture->server, NULL, 0),
      ==, R_TLS_ERROR_OK);             /* clear */
}
RTEST_END;

/* set_sct_list validates its arguments. */
RTEST_F (rtlsclient, sct_set_validation, RTEST_FAST)
{
  static const ruint8 scts[] = { 0x00, 0x06, 0x00, 0x04, 0xaa, 0xbb, 0xcc, 0xdd };

  r_assert_cmpint (r_tls_server_set_sct_list (fixture->server, scts, 0),
      ==, R_TLS_ERROR_INVAL);
  r_assert_cmpint (r_tls_server_set_sct_list (fixture->server, NULL, 5),
      ==, R_TLS_ERROR_INVAL);
  r_assert_cmpint (r_tls_server_set_sct_list (fixture->server, scts, sizeof (scts)),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_sct_list (fixture->server, NULL, 0),
      ==, R_TLS_ERROR_OK);
}
RTEST_END;

/* Drive CH1 -> HelloRetryRequest with a server that requires secp384r1 while
 * the client first offers secp256r1. Returns the (still-owned) HRR record and
 * leaves the client having consumed nothing yet. */
static RBuffer *
r_test_tls13_hrr_drive (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture)
{
  RBuffer * ch1, * hrr;

  r_assert_cmpint (r_tls_server_set_key_share_group (fixture->server,
        R_TLS_SUPPORTED_GROUP_SECP384R1), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_3), ==, R_TLS_ERROR_OK);

  r_assert_cmpptr ((ch1 = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_tls_server_incoming_data (fixture->server, ch1);
  r_buffer_unref (ch1);
  r_assert_cmpptr ((hrr = r_queue_pop (&fixture->srv_out)), !=, NULL);
  return hrr;
}

/* A second HelloRetryRequest is illegal (RFC 8446 4.1.4): once the client has
 * answered one HRR, replaying it aborts with unexpected_message. */
RTEST_F (rtlsclient, tls13_hrr_second_rejected, RTEST_FAST)
{
  RBuffer * hrr = r_test_tls13_hrr_drive (fixture);

  /* First HRR: the client retries (CH2), no error. */
  r_tls_client_incoming_data (fixture->client, hrr);
  r_assert (!fixture->cli_error);

  /* Replaying the HRR is a second one -- reject it. */
  r_tls_client_incoming_data (fixture->client, hrr);
  r_buffer_unref (hrr);

  r_assert (fixture->cli_error);
  r_assert_cmpuint (fixture->cli_alert, ==, R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE);
  r_assert (!fixture->cli_hs_done);
}
RTEST_END;

/* After a HelloRetryRequest the ServerHello must keep the suite the HRR
 * committed to; a changed suite is illegal_parameter (RFC 8446 4.1.4). */
RTEST_F (rtlsclient, tls13_hrr_serverhello_suite_mismatch, RTEST_FAST)
{
  RBuffer * hrr = r_test_tls13_hrr_drive (fixture);
  RBuffer * ch2, * sh;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  rsize csoff;
  ruint16 cur;

  r_tls_client_incoming_data (fixture->client, hrr);
  r_buffer_unref (hrr);

  /* CH2 -> server sends its second flight; the ServerHello is the first record. */
  r_assert_cmpptr ((ch2 = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_tls_server_incoming_data (fixture->server, ch2);
  r_buffer_unref (ch2);
  r_assert_cmpptr ((sh = r_queue_pop (&fixture->srv_out)), !=, NULL);

  /* Rewrite the ServerHello cipher_suite to a different (valid) 1.3 suite. The
   * field sits after record hdr(5) + hs hdr(4) + version(2) + random(32) +
   * legacy_session_id (1-byte length + echo). */
  r_assert (r_buffer_map (sh, &info, R_MEM_MAP_WRITE));
  r_assert_cmpuint (info.data[0], ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
  r_assert_cmpuint (info.data[5], ==, R_TLS_HANDSHAKE_TYPE_SERVER_HELLO);
  csoff = 44 + info.data[43];
  cur = r_load_be16 (info.data + csoff);
  r_store_be16 (info.data + csoff, cur == R_TLS_CS_AES_128_GCM_SHA256 ?
      (ruint16) R_TLS_CS_AES_256_GCM_SHA384 : (ruint16) R_TLS_CS_AES_128_GCM_SHA256);
  r_assert (r_buffer_unmap (sh, &info));

  r_tls_client_incoming_data (fixture->client, sh);
  r_buffer_unref (sh);

  r_assert (fixture->cli_error);
  r_assert_cmpuint (fixture->cli_alert, ==, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER);
  r_assert (!fixture->cli_hs_done);
}
RTEST_END;

/* Where the handshake header of a single plaintext record starts, and where its
 * body does. */
#define R_TEST_TLS_HS(ver)      (r_tls_version_is_dtls (ver) ? 13 : 5)
#define R_TEST_TLS_HS_BODY(ver) (r_tls_version_is_dtls (ver) ? 13 + 12 : 5 + 4)

/* Put another cipher suite in a ServerHello, or in a HelloRetryRequest. */
static void
r_test_tls_server_hello_set_suite (RBuffer * sh, RTLSVersion version, RTLSCipherSuite cs)
{
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  rsize off = R_TEST_TLS_HS_BODY (version) + 2 + R_TLS_HELLO_RANDOM_BYTES;

  r_assert (r_buffer_map (sh, &info, R_MEM_MAP_WRITE));
  r_assert_cmpuint (info.data[R_TEST_TLS_HS (version)], ==, R_TLS_HANDSHAKE_TYPE_SERVER_HELLO);
  off += 1 + info.data[off];
  r_store_be16 (info.data + off, (ruint16) cs);
  r_assert (r_buffer_unmap (sh, &info));
}

/* Start both ends and return the first record from the server. */
static RBuffer *
r_test_tls_first_server_record (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, RTLSVersion version)
{
  RBuffer * buf;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        version), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((buf = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_tls_server_incoming_data (fixture->server, buf);
  r_buffer_unref (buf);
  r_assert_cmpptr ((buf = r_queue_pop (&fixture->srv_out)), !=, NULL);
  return buf;
}

static void
r_test_tls_client_refuses (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, RBuffer * buf,
    RTLSAlertType alert)
{
  r_tls_client_incoming_data (fixture->client, buf);
  r_buffer_unref (buf);
  r_assert (fixture->cli_error);
  r_assert_cmpuint (fixture->cli_alert, ==, alert);
  r_assert (!fixture->cli_hs_done);
}

/* A suite that the ClientHello didn't offer is illegal_parameter, though rlib
 * has it (RFC 8446 4.1.3). */
RTEST_LOOP_F (rtlsclient, server_hello_suite_not_offered, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions))
{
  RTLSVersion version = r_test_tls_versions[__i];
  RBuffer * sh;

  fixture->force_suite = r_test_tls_is_13 (version) ? R_TLS_CS_AES_128_GCM_SHA256 :
      R_TLS_CS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;
  sh = r_test_tls_first_server_record (fixture, version);
  r_test_tls_server_hello_set_suite (sh, version, r_test_tls_is_13 (version) ?
      R_TLS_CS_AES_256_GCM_SHA384 : R_TLS_CS_ECDHE_RSA_WITH_AES_128_CBC_SHA256);
  r_test_tls_client_refuses (fixture, sh, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER);
}
RTEST_END;

/* Nor may a server choose to have no encryption. */
RTEST_LOOP_F (rtlsclient, server_hello_null_cipher, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls12_versions))
{
  RTLSVersion version = r_test_tls12_versions[__i];
  RBuffer * sh = r_test_tls_first_server_record (fixture, version);

  r_test_tls_server_hello_set_suite (sh, version, R_TLS_CS_RSA_WITH_NULL_SHA256);
  r_test_tls_client_refuses (fixture, sh, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER);
}
RTEST_END;

/* A 1.3 suite is offered along with the 1.2 ones, but is not for 1.2. */
RTEST_F (rtlsclient, tls12_server_hello_tls13_suite, RTEST_FAST)
{
  RBuffer * sh;

  r_assert_cmpint (r_tls_server_set_version_range (fixture->server,
        R_TLS_VERSION_TLS_1_2, R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);
  sh = r_test_tls_first_server_record (fixture, R_TLS_VERSION_TLS_1_3);
  r_test_tls_server_hello_set_suite (sh, R_TLS_VERSION_TLS_1_2, R_TLS_CS_AES_128_GCM_SHA256);
  r_test_tls_client_refuses (fixture, sh, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER);
}
RTEST_END;

RTEST_F (rtlsclient, tls13_hrr_suite_not_offered, RTEST_FAST)
{
  RBuffer * hrr;

  fixture->force_suite = R_TLS_CS_AES_128_GCM_SHA256;
  hrr = r_test_tls13_hrr_drive (fixture);
  r_test_tls_server_hello_set_suite (hrr, R_TLS_VERSION_TLS_1_3, R_TLS_CS_AES_256_GCM_SHA384);
  r_test_tls_client_refuses (fixture, hrr, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER);
}
RTEST_END;

static const ruint16 r_test_hrr_bad_groups[] = { R_TLS_SUPPORTED_GROUP_SECP256K1, R_TLS_SUPPORTED_GROUP_SECP256R1 };

/* A retry has to be for a group that the client offered, and other than the one
 * it already sent a key_share for (RFC 8446 4.2.8). */
RTEST_LOOP_F (rtlsclient, tls13_hrr_bad_group, RTEST_FAST, 0, R_N_ELEMENTS (r_test_hrr_bad_groups))
{
  static const ruint8 ext[] = { 0x00, 0x33, 0x00, 0x02 };
  RBuffer * hrr = r_test_tls13_hrr_drive (fixture);
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  ruint8 * p;

  r_assert (r_buffer_map (hrr, &info, R_MEM_MAP_WRITE));
  r_assert_cmpptr ((p = r_mem_scan_data (info.data, info.size, ext, sizeof (ext))), !=, NULL);
  r_assert_cmphex (r_load_be16 (p + 4), ==, R_TLS_SUPPORTED_GROUP_SECP384R1);
  r_store_be16 (p + 4, r_test_hrr_bad_groups[__i]);
  r_assert (r_buffer_unmap (hrr, &info));
  r_test_tls_client_refuses (fixture, hrr, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER);
}
RTEST_END;

/* Have the client read a 1.2 flight until the ServerKeyExchange, and return that. */
static RBuffer *
r_test_tls12_server_key_exchange (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, RTLSVersion version)
{
  RBuffer * buf = r_test_tls_first_server_record (fixture, version);
  ruint8 type;
  ruint i;

  for (i = 0; i < 2; i++) {     /* ServerHello, Certificate */
    r_tls_client_incoming_data (fixture->client, buf);
    r_buffer_unref (buf);
    r_assert_cmpptr ((buf = r_queue_pop (&fixture->srv_out)), !=, NULL);
  }
  r_assert (!fixture->cli_error);
  r_assert_cmpuint (r_buffer_extract (buf, R_TEST_TLS_HS (version), &type, 1), ==, 1);
  r_assert_cmpuint (type, ==, R_TLS_HANDSHAKE_TYPE_SERVER_KEY_EXCHANGE);
  return buf;
}

/* The same goes for the curve of a 1.2 ServerKeyExchange. */
RTEST_LOOP_F (rtlsclient, ske_curve_not_offered, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls12_versions))
{
  RTLSVersion version = r_test_tls12_versions[__i];
  RBuffer * buf = r_test_tls12_server_key_exchange (fixture, version);
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;

  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_WRITE));
  r_assert_cmpuint (info.data[R_TEST_TLS_HS_BODY (version)], ==, R_TLS_EC_TYPE_NAMED_CURVE);
  r_store_be16 (info.data + R_TEST_TLS_HS_BODY (version) + 1, R_TLS_SUPPORTED_GROUP_SECP256K1);
  r_assert (r_buffer_unmap (buf, &info));
  r_test_tls_client_refuses (fixture, buf, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER);
}
RTEST_END;

/* Its signature is longer than the message. */
RTEST_LOOP_F (rtlsclient, ske_malformed, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls12_versions))
{
  RTLSVersion version = r_test_tls12_versions[__i];
  RBuffer * buf = r_test_tls12_server_key_exchange (fixture, version);
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  ruint8 * point;

  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_WRITE));
  point = info.data + R_TEST_TLS_HS_BODY (version) + 1 + 2;
  r_store_be16 (point + 1 + point[0] + 2, RUINT16_MAX);
  r_assert (r_buffer_unmap (buf, &info));
  r_test_tls_client_refuses (fixture, buf, R_TLS_ALERT_TYPE_DECODE_ERROR);
}
RTEST_END;

/* Put a group we don't know in place of that of a 1.3 ClientHello's key_share, and
 * optionally of all in its supported_groups. Returns the key_share value. */
static ruint8 *
r_test_tls13_hello_forget_groups (RMemMapInfo * info, rboolean all, rboolean share)
{
  static const ruint8 ks[] = { 0x00, 0x33, 0x00, 0x47, 0x00, 0x45 };    /* one P-256 share */
  ruint8 sg[] = { 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00 };
  ruint8 * p = NULL;
  ruint n, i;

  for (n = 10; n > 0 && p == NULL; n--) {       /* how many depends on the backend */
    sg[3] = (ruint8) (2 * n + 2);
    sg[5] = (ruint8) (2 * n);
    p = r_mem_scan_data (info->data, info->size, sg, sizeof (sg));
  }
  r_assert_cmpptr (p, !=, NULL);
  for (i = 0; all && i <= n; i++)
    r_store_be16 (p + sizeof (sg) + 2 * i, 0x11ec);
  r_assert_cmpptr ((p = r_mem_scan_data (info->data, info->size, ks, sizeof (ks))), !=, NULL);
  if (share)
    r_store_be16 (p + sizeof (ks), 0x11ec);
  return p + sizeof (ks) + 4;
}

/* For a group we don't have, with none that we do in the list, and a bad one. */
static const struct { rboolean all, share; } r_test_key_shares_gone[] = {
  { FALSE, TRUE }, { TRUE, TRUE }, { FALSE, FALSE }
};

/* A client whose key_share is for a group we don't have is asked for another, if
 * it lists one that we do (RFC 8446 4.1.1). A bad key_share for a group that we
 * have is no reason to. */
RTEST_LOOP_F (rtlsclient, tls13_no_usable_key_share, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_key_shares_gone))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  rboolean all = r_test_key_shares_gone[left].all, share = r_test_key_shares_gone[left].share;
  RBuffer * buf;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHelloMsg hello;
  RTLSHelloExt ext;
  RTLSError e;
  ruint8 * key;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        version), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((buf = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_WRITE));
  key = r_test_tls13_hello_forget_groups (&info, all, share);
  if (!share)
    key[64] ^= 0x01;
  r_assert (r_buffer_unmap (buf, &info));
  r_tls_server_incoming_data (fixture->server, buf);
  r_buffer_unref (buf);

  if (all || !share) {
    r_assert (fixture->srv_error);
    r_assert_cmpuint (fixture->srv_alert, ==, R_TLS_ALERT_TYPE_HANDSHAKE_FAILURE);
    return;
  }

  r_assert (!fixture->srv_error);
  r_assert_cmpuint (r_queue_size (&fixture->srv_out), ==, 1);
  r_assert_cmpptr ((buf = r_queue_pop (&fixture->srv_out)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &hello), ==, R_TLS_ERROR_OK);
  r_assert (r_tls13_random_is_hrr (hello.random));
  for (e = r_tls_hello_msg_extension_first (&hello, &ext);
      e == R_TLS_ERROR_OK && ext.type != R_TLS_EXT_TYPE_KEY_SHARE;
      e = r_tls_hello_msg_extension_next (&hello, &ext));
  r_assert_cmpint (e, ==, R_TLS_ERROR_OK);
  r_assert_cmphex (r_tls_hello_ext_key_share_group (&ext), ==, R_TLS_SUPPORTED_GROUP_SECP256R1);
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);
}
RTEST_END;

#ifdef R_CRYPTO_BACKEND_OPENSSL
/* The same with a client that then sends the other one. */
RTEST_LOOP_F (rtlsclient, tls13_key_share_openssl_lacks, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions))
{
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        r_test_tls13_versions[__i]), ==, R_TLS_ERROR_OK);
  r_test_ossl_leave_out (r_test_no_nist_curves);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_done (fixture, r_test_tls13_versions[__i]);
  r_test_ossl_leave_out (NULL);
}
RTEST_END;
#endif

/* The retry ClientHello must echo the HelloRetryRequest cookie verbatim; a
 * corrupted echo is rejected by the server with illegal_parameter. */
RTEST_F (rtlsclient, tls13_hrr_cookie_mismatch, RTEST_FAST)
{
  RBuffer * hrr = r_test_tls13_hrr_drive (fixture);
  RBuffer * ch2;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHelloMsg hello;
  RTLSHelloExt ext;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  const ruint8 * cookie = NULL;
  ruint16 cookielen = 0;
  ruint8 ckcopy[64];
  rsize i, off = 0;
  rboolean found = FALSE;
  RTLSError e;

  /* Read the cookie the HRR carries. */
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, hrr), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &hello), ==, R_TLS_ERROR_OK);
  for (e = r_tls_hello_msg_extension_first (&hello, &ext); e == R_TLS_ERROR_OK;
      e = r_tls_hello_msg_extension_next (&hello, &ext)) {
    if (ext.type == R_TLS_EXT_TYPE_COOKIE) {
      cookie = r_tls_hello_ext_cookie (&ext, &cookielen);
      r_assert_cmpuint (cookielen, >, 0);
      r_assert_cmpuint (cookielen, <=, sizeof (ckcopy));
      r_memcpy (ckcopy, cookie, cookielen);
      found = TRUE;
    }
  }
  r_assert (found);
  r_tls_parser_clear (&parser);

  /* Client retries (CH2), echoing the cookie. */
  r_tls_client_incoming_data (fixture->client, hrr);
  r_buffer_unref (hrr);
  r_assert_cmpptr ((ch2 = r_queue_pop (&fixture->cli_out)), !=, NULL);

  /* Locate the echoed cookie in CH2 and flip one of its bytes. */
  r_assert (r_buffer_map (ch2, &info, R_MEM_MAP_WRITE));
  found = FALSE;
  for (i = 0; i + cookielen <= info.size; i++) {
    if (r_memcmp (info.data + i, ckcopy, cookielen) == 0) { off = i; found = TRUE; break; }
  }
  r_assert (found);
  info.data[off] ^= 0xff;
  r_assert (r_buffer_unmap (ch2, &info));

  r_tls_server_incoming_data (fixture->server, ch2);
  r_buffer_unref (ch2);

  r_assert (fixture->srv_error);
  r_assert_cmpuint (fixture->srv_alert, ==, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER);
  r_assert (!fixture->srv_hs_done);
}
RTEST_END;

/* The retry ClientHello must carry a key_share for the group the
 * HelloRetryRequest asked for; a retry that still omits it (here its share is
 * repointed to another group) leaves the server with no usable share and it
 * aborts with handshake_failure rather than issuing a second HRR. */
RTEST_F (rtlsclient, tls13_hrr_retry_missing_share, RTEST_FAST)
{
  RBuffer * hrr = r_test_tls13_hrr_drive (fixture);
  RBuffer * ch2;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHelloMsg hello;
  RTLSHelloExt ext;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  rsize ksoff = 0;
  rboolean found = FALSE;
  RTLSError e;

  r_tls_client_incoming_data (fixture->client, hrr);
  r_buffer_unref (hrr);
  r_assert_cmpptr ((ch2 = r_queue_pop (&fixture->cli_out)), !=, NULL);

  /* Find the first KeyShareEntry's group id -- ext.data opens with the
   * client_shares vector length(2), then group(2) -- and repoint it. */
  r_assert (r_buffer_map (ch2, &info, R_MEM_MAP_READ));
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, ch2), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &hello), ==, R_TLS_ERROR_OK);
  for (e = r_tls_hello_msg_extension_first (&hello, &ext); e == R_TLS_ERROR_OK;
      e = r_tls_hello_msg_extension_next (&hello, &ext)) {
    if (ext.type == R_TLS_EXT_TYPE_KEY_SHARE) {
      ksoff = (rsize) (ext.data - info.data) + 2;
      found = TRUE;
    }
  }
  r_tls_parser_clear (&parser);
  r_assert (found);
  r_assert (r_buffer_unmap (ch2, &info));

  r_assert (r_buffer_map (ch2, &info, R_MEM_MAP_WRITE));
  r_assert_cmpuint (r_load_be16 (info.data + ksoff), ==, R_TLS_SUPPORTED_GROUP_SECP384R1);
  r_store_be16 (info.data + ksoff, (ruint16) R_TLS_SUPPORTED_GROUP_SECP256R1);
  r_assert (r_buffer_unmap (ch2, &info));

  r_tls_server_incoming_data (fixture->server, ch2);
  r_buffer_unref (ch2);

  r_assert (fixture->srv_error);
  r_assert_cmpuint (fixture->srv_alert, ==, R_TLS_ALERT_TYPE_HANDSHAKE_FAILURE);
  r_assert (!fixture->srv_hs_done);
}
RTEST_END;

/* Build a fresh server pre-loaded with the test cert and @keys (shared so a
 * later connection can open a ticket the first sealed). */
static RTLSServer *
r_test_tls13_new_server (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTLSSessionTicketKeys * keys)
{
  RTLSServer * s = r_tls_server_new (&srvcbs, fixture, NULL);
  RCryptoCert * cert = r_pem_parse_cert_from_data (testcertpem, -1);
  RCryptoKey * pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0);
  r_assert_cmpint (r_tls_server_set_cert (s, cert, pk), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_session_ticket_keys (s, keys), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_max_early_data_size (s, fixture->early_data_size), ==, R_TLS_ERROR_OK);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
  return s;
}

/* Full 1.3 handshake yields a NewSessionTicket; a second connection resumes
 * from it with an abbreviated handshake (no certificate exchanged) that still
 * carries application data both ways. The two servers share a ticket-key store,
 * as separate server instances would in production. */
RTEST_F (rtlsclient, tls13_resumption, RTEST_FAST)
{
  static const ruint8 c2s[] = { 'r', 'e', 's', 'u', 'm', 'e' };
  static const ruint8 s2c[] = { 'o', 'k' };
  RTLSSessionTicketKeys * keys;
  RTLSClientSession * session;
  RBuffer * app;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);

  /* First (full) handshake. The server issues a NewSessionTicket. */
  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server, keys),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert (!fixture->cli_error && !fixture->srv_error);
  r_assert_cmpuint (fixture->verify_calls, ==, 1);   /* full handshake verified a cert */

  r_assert_cmpptr ((session = r_tls_client_get_session (fixture->client)), !=, NULL);

  /* Fresh endpoints (sharing the key store) for the resumed handshake. */
  r_tls_client_unref (fixture->client);
  r_tls_server_unref (fixture->server);
  fixture->server = r_test_tls13_new_server (fixture, keys);
  r_assert_cmpptr ((fixture->client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_session (fixture->client, session), ==, R_TLS_ERROR_OK);

  fixture->cli_hs_done = fixture->srv_hs_done = FALSE;
  r_queue_clear (&fixture->srv_out, r_buffer_unref);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);

  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert (!fixture->cli_error && !fixture->srv_error);
  r_assert_cmpuint (r_tls_client_get_version (fixture->client), ==, R_TLS_VERSION_TLS_1_3);
  /* Resumption authenticates via the PSK: no Certificate, so verify_cert was
   * not called again and no peer certificate was received. */
  r_assert_cmpuint (fixture->verify_calls, ==, 1);
  r_assert_cmpptr (r_tls_client_get_peer_cert (fixture->client), ==, NULL);

  /* The resumed session carries application data both ways. */
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer)c2s, sizeof (c2s), sizeof (c2s), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_client_send_appdata (fixture->client, app));
  r_buffer_unref (app);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_assert_appdata (&fixture->srv_app, c2s, sizeof (c2s));

  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer)s2c, sizeof (s2c), sizeof (s2c), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_server_send_appdata (fixture->server, app));
  r_buffer_unref (app);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_assert_appdata (&fixture->cli_app, s2c, sizeof (s2c));

  r_tls_client_session_unref (session);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

/* A resumption ClientHello whose pre_shared_key binder does not match the one
 * the server recomputes over the ticket PSK is rejected: the server opens the
 * ticket, fails the binder check and aborts with a fatal decrypt_error alert
 * instead of completing the abbreviated handshake. */
RTEST_F (rtlsclient, tls13_resumption_bad_binder, RTEST_FAST)
{
  RTLSSessionTicketKeys * keys;
  RTLSClientSession * session;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RTLSAlertLevel alevel;
  RTLSAlertType atype;
  RBuffer * ch, * alert;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);

  /* First (full) handshake to obtain a ticket. */
  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server, keys),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert_cmpptr ((session = r_tls_client_get_session (fixture->client)), !=, NULL);

  /* Fresh endpoints sharing the key store; the ticket opens but we corrupt the
   * binder on the wire. */
  r_tls_client_unref (fixture->client);
  r_tls_server_unref (fixture->server);
  fixture->server = r_test_tls13_new_server (fixture, keys);
  r_assert_cmpptr ((fixture->client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_session (fixture->client, session), ==, R_TLS_ERROR_OK);
  fixture->cli_hs_done = fixture->srv_hs_done = FALSE;
  fixture->cli_error = fixture->srv_error = FALSE;
  r_queue_clear (&fixture->srv_out, r_buffer_unref);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_3), ==, R_TLS_ERROR_OK);

  /* The ClientHello ends with the binder (pre_shared_key is last); flipping its
   * final byte leaves the transcript the server hashes intact but breaks the
   * binder value. */
  r_assert_cmpptr ((ch = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_assert (r_buffer_map (ch, &info, R_MEM_MAP_WRITE));
  info.data[info.size - 1] ^= 0xff;
  r_assert (r_buffer_unmap (ch, &info));

  r_tls_server_incoming_data (fixture->server, ch);
  r_buffer_unref (ch);

  r_assert (fixture->srv_error);
  r_assert (!fixture->srv_hs_done);

  r_assert_cmpptr ((alert = r_queue_pop (&fixture->srv_out)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, alert), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_ALERT);
  r_assert_cmpint (r_tls_parser_parse_alert (&parser, &alevel, &atype), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (alevel, ==, R_TLS_ALERT_LEVEL_FATAL);
  r_assert_cmpuint (atype, ==, R_TLS_ALERT_TYPE_DECRYPT_ERROR);
  r_tls_parser_clear (&parser);
  r_buffer_unref (alert);

  r_tls_client_session_unref (session);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

/* A ticket the resuming server cannot open (its key store never sealed it) is
 * silently declined: the pre_shared_key offer is ignored and the handshake
 * falls back to a full one, verifying the certificate again. */
RTEST_F (rtlsclient, tls13_resumption_ticket_declined, RTEST_FAST)
{
  RTLSSessionTicketKeys * keys, * otherkeys;
  RTLSClientSession * session;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);

  /* First (full) handshake seals a ticket under @keys. */
  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server, keys),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert_cmpuint (fixture->verify_calls, ==, 1);
  r_assert_cmpptr ((session = r_tls_client_get_session (fixture->client)), !=, NULL);

  /* The resuming server holds an unrelated key store, so the ticket will not
   * open. */
  r_assert_cmpptr ((otherkeys = r_tls_session_ticket_keys_new ()), !=, NULL);
  r_tls_client_unref (fixture->client);
  r_tls_server_unref (fixture->server);
  fixture->server = r_test_tls13_new_server (fixture, otherkeys);
  r_assert_cmpptr ((fixture->client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_session (fixture->client, session), ==, R_TLS_ERROR_OK);
  fixture->cli_hs_done = fixture->srv_hs_done = FALSE;
  r_queue_clear (&fixture->srv_out, r_buffer_unref);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);

  /* Full handshake ran instead: no error, a certificate was verified again and
   * a peer certificate is present. */
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert (!fixture->cli_error && !fixture->srv_error);
  r_assert_cmpuint (r_tls_client_get_version (fixture->client), ==, R_TLS_VERSION_TLS_1_3);
  r_assert_cmpuint (fixture->verify_calls, ==, 2);
  r_assert_cmpptr (r_tls_client_get_peer_cert (fixture->client), !=, NULL);

  r_tls_client_session_unref (session);
  r_tls_session_ticket_keys_unref (keys);
  r_tls_session_ticket_keys_unref (otherkeys);
}
RTEST_END;

/* A first handshake against an early-data-enabled server yields a ticket that
 * permits 0-RTT; the resumed connection sends early data after the ClientHello,
 * the server accepts it (echoes early_data) and delivers it via appdata before
 * the handshake completes. */
RTEST_F (rtlsclient, tls13_early_data_accepted, RTEST_FAST)
{
  static const ruint8 early[] = { 'G', 'E', 'T', ' ', '/' };
  static const ruint8 s2c[] = { 'o', 'k' };
  RTLSSessionTicketKeys * keys;
  RTLSClientSession * session;
  RBuffer * app;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);

  /* First handshake: the server offers 0-RTT, so its ticket advertises it. */
  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server, keys),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_max_early_data_size (fixture->server, 0x4000),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert_cmpptr ((session = r_tls_client_get_session (fixture->client)), !=, NULL);

  /* Fresh endpoints (sharing the key store); the client offers 0-RTT data. */
  r_tls_client_unref (fixture->client);
  r_tls_server_unref (fixture->server);
  fixture->server = r_test_tls13_new_server (fixture, keys);
  r_assert_cmpint (r_tls_server_set_max_early_data_size (fixture->server, 0x4000),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((fixture->client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_session (fixture->client, session), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer)early, sizeof (early), sizeof (early), 0, NULL, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_early_data (fixture->client, app), ==, R_TLS_ERROR_OK);
  r_buffer_unref (app);

  fixture->cli_hs_done = fixture->srv_hs_done = FALSE;
  fixture->verify_calls = 0;
  r_queue_clear (&fixture->srv_out, r_buffer_unref);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);

  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert (!fixture->cli_error && !fixture->srv_error);
  /* Both endpoints agree 0-RTT was accepted; the certificate was not re-sent. */
  r_assert (r_tls_client_get_early_data_accepted (fixture->client));
  r_assert (r_tls_server_get_early_data_accepted (fixture->server));
  r_assert_cmpuint (fixture->verify_calls, ==, 0);
  r_assert_cmpptr (r_tls_client_get_peer_cert (fixture->client), ==, NULL);
  /* The early data reached the server as application data during the handshake. */
  r_test_tls_assert_appdata (&fixture->srv_app, early, sizeof (early));

  /* 1-RTT data still flows afterwards. */
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer)s2c, sizeof (s2c), sizeof (s2c), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_server_send_appdata (fixture->server, app));
  r_buffer_unref (app);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_assert_appdata (&fixture->cli_app, s2c, sizeof (s2c));

  r_tls_client_session_unref (session);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

/* An ephemeral key pair, that of the initiator in RFC 5903, section 8.1. */
static const ruint8 r_test_p256_priv[] = {
  0xc8, 0x8f, 0x01, 0xf5, 0x10, 0xd9, 0xac, 0x3f, 0x70, 0xa2, 0x92, 0xda,
  0xa2, 0x31, 0x6d, 0xe5, 0x44, 0xe9, 0xaa, 0xb8, 0xaf, 0xe8, 0x40, 0x49,
  0xc6, 0x2a, 0x9c, 0x57, 0x86, 0x2d, 0x14, 0x33 };
static const ruint8 r_test_p256_pub[] = {
  0x04, 0xda, 0xd0, 0xb6, 0x53, 0x94, 0x22, 0x1c, 0xf9, 0xb0, 0x51, 0xe1,
  0xfe, 0xca, 0x57, 0x87, 0xd0, 0x98, 0xdf, 0xe6, 0x37, 0xfc, 0x90, 0xb9,
  0xef, 0x94, 0x5d, 0x0c, 0x37, 0x72, 0x58, 0x11, 0x80, 0x52, 0x71, 0xa0,
  0x46, 0x1c, 0xdb, 0x82, 0x52, 0xd6, 0x1f, 0x1c, 0x45, 0x6f, 0xa3, 0xe5,
  0x9a, 0xb1, 0xf4, 0x5b, 0x33, 0xac, 0xcf, 0x5f, 0x58, 0x38, 0x9e, 0x05,
  0x77, 0xb8, 0x99, 0x0b, 0xb3 };

/* One end of a 1.3 handshake, done by hand for what an RTLSServer or RTLSClient can't be
 * made to send. It has TLS_AES_128_GCM_SHA256 and secp256r1. */
typedef struct {
  RTLSVersion version;
  rboolean client;            /* it talks to the fixture's server, not to its client */
  RMsgDigest * md;            /* the transcript */
  RMsgDigest * md2;           /* and another one, unless there is a HelloRetryRequest */
  RTLS13Schedule sched;
  RTLS13RecordKeys wk;        /* without a cipher as long as nothing is encrypted */
  ruint16 msgseq;
  rboolean pack;              /* put its encrypted messages in one record */
  ruint8 packed[2048];
  rsize npacked;
  rsize split;                  /* records hold no more than this of a message */
  ruint32 seen;               /* types of the encrypted messages from the other end */
  const ruint8 * ee;          /* what to have in its EncryptedExtensions */
  ruint16 eesize;
  const ruint8 * certext;     /* and with the certificate in its Certificate */
  ruint16 certextsize;
  const ruint8 * certtail;    /* and after that */
  rsize certtailsize;
  ruint8 sidlen;              /* octets of zero for the session id of its hello */
  ruint8 comp;                /* and the compression that it chooses */
  ruint16 selected;           /* and the version, if that isn't its own */
} RTestTls13Peer;

static void
r_test_tls13_peer_clear (RTestTls13Peer * peer)
{
  if (peer->wk.cipher != NULL)
    r_crypto_cipher_unref (peer->wk.cipher);
  r_msg_digest_free (peer->md);
  r_msg_digest_free (peer->md2);
}

/* Add to the transcripts a message, or what is left of one. */
static void
r_test_tls13_peer_fold (RTestTls13Peer * peer, rboolean dtls, const ruint8 * data, rsize size)
{
  r_dtls13_hs_fold (peer->md, dtls, data, size);
  if (peer->md2 != NULL)
    r_dtls13_hs_fold (peer->md2, dtls, data, size);
}

static void
r_test_tls13_peer_set_key (RTestTls13Peer * peer, const ruint8 * secret, ruint16 epoch)
{
  const RCryptoCipherInfo * info = r_crypto_cipher_find_by_type (
      R_CRYPTO_CIPHER_ALGO_AES, R_CRYPTO_CIPHER_MODE_GCM, 128);

  if (peer->wk.cipher != NULL)
    r_crypto_cipher_unref (peer->wk.cipher);
  r_memclear (&peer->wk, sizeof (peer->wk));
  if (r_tls_version_is_dtls (peer->version))
    r_assert (r_dtls13_traffic_keys (R_MSG_DIGEST_TYPE_SHA256, secret, info, epoch, &peer->wk));
  else
    r_assert (r_tls13_traffic_keys (R_MSG_DIGEST_TYPE_SHA256, secret, info, &peer->wk));
}

/* Start the client and return its ClientHello. */
static RBuffer *
r_test_tls13_peer_start (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTestTls13Peer * peer, RTLSVersion version)
{
  RBuffer * ch;

  r_memclear (peer, sizeof (*peer));
  peer->version = version;
  r_assert_cmpptr ((peer->md = r_msg_digest_new_sha256 ()), !=, NULL);
  r_assert_cmpptr ((peer->md2 = r_msg_digest_new_sha256 ()), !=, NULL);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((ch = r_queue_pop (&fixture->cli_out)), !=, NULL);
  return ch;
}

/* Add the message in a plaintext record to a transcript. */
static void
r_test_tls13_fold_record (RMsgDigest * md, RBuffer * buf)
{
  RTLSParser parser = R_TLS_PARSER_INIT;

  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_dtls13_hs_fold (md, r_tls_parser_is_dtls (&parser), parser.fragment.data, parser.fragment.size);
  r_tls_parser_clear (&parser);
}

static void
r_test_tls13_peer_deliver (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTestTls13Peer * peer, const ruint8 * rec, rsize size)
{
  RBuffer * buf;

  r_assert_cmpptr ((buf = r_buffer_new_dup (rec, size)), !=, NULL);
  if (peer->client)
    r_tls_server_incoming_data (fixture->server, buf);
  else
    r_tls_client_incoming_data (fixture->client, buf);
  r_buffer_unref (buf);
}

static void
r_test_tls13_peer_send_content (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTestTls13Peer * peer, RTLSContentType ct, const ruint8 * data, rsize size)
{
  rsize recsize = size + 64, reclen;
  ruint8 * rec;

  r_assert_cmpptr ((rec = r_malloc (recsize)), !=, NULL);
  if (r_tls_version_is_dtls (peer->version)) {
    r_assert_cmpint (r_dtls_write_protected_record13 (rec, recsize, &reclen, &peer->wk, NULL, 0,
          ct, data, size), ==, R_TLS_ERROR_OK);
  } else {
    r_assert (r_tls13_record_protect (peer->wk.cipher, peer->wk.iv, peer->wk.ivlen, peer->wk.seq,
          ct, data, size,
          rec + R_TLS_RECORD_HDR_SIZE, recsize - R_TLS_RECORD_HDR_SIZE, &reclen));
    rec[0] = R_TLS_CONTENT_TYPE_APPLICATION_DATA;
    r_store_be16 (rec + 1, R_TLS_VERSION_TLS_1_2);
    r_store_be16 (rec + 3, (ruint16) reclen);
    reclen += R_TLS_RECORD_HDR_SIZE;
  }
  peer->wk.seq++;

  r_test_tls13_peer_deliver (fixture, peer, rec, reclen);
  r_free (rec);
}

/* Send a record with handshake messages. */
static void
r_test_tls13_peer_send_record (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTestTls13Peer * peer, const ruint8 * msgs, rsize size)
{
  for (; peer->split > 0 && size > peer->split; msgs += peer->split, size -= peer->split)
    r_test_tls13_peer_send_content (fixture, peer, R_TLS_CONTENT_TYPE_HANDSHAKE, msgs, peer->split);
  r_test_tls13_peer_send_content (fixture, peer, R_TLS_CONTENT_TYPE_HANDSHAKE, msgs, size);
}

/* Send a handshake message, in a record of its own unless they are to be packed. */
static void
r_test_tls13_peer_send (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTestTls13Peer * peer, RTLSHandshakeType type, const ruint8 * body, rsize size)
{
  rboolean dtls = r_tls_version_is_dtls (peer->version);
  rsize rechdr = R_TEST_TLS_HS (peer->version), hshdr;
  rsize recsize = size + 64;
  ruint8 * msg;

  r_assert_cmpptr ((msg = r_malloc (recsize)), !=, NULL);
  if (dtls)
    r_assert_cmpint (r_dtls_write_handshake (msg, recsize, &hshdr, R_TLS_VERSION_DTLS_1_2, type,
          (ruint16) size, 0, peer->msgseq, peer->msgseq, 0, (ruint32) size), ==, R_TLS_ERROR_OK);
  else
    r_assert_cmpint (r_tls_write_handshake (msg, recsize, &hshdr, R_TLS_VERSION_TLS_1_2, type,
          (ruint16) size), ==, R_TLS_ERROR_OK);
  r_memcpy (msg + hshdr, body, size);
  size += hshdr - rechdr;
  r_test_tls13_peer_fold (peer, dtls, msg + rechdr, size);
  peer->msgseq++;

  if (peer->wk.cipher == NULL) {
    r_test_tls13_peer_deliver (fixture, peer, msg, rechdr + size);
  } else if (peer->pack) {
    r_assert_cmpuint (peer->npacked + size, <=, sizeof (peer->packed));
    r_memcpy (peer->packed + peer->npacked, msg + rechdr, size);
    peer->npacked += size;
  } else {
    r_test_tls13_peer_send_record (fixture, peer, msg + rechdr, size);
  }
  r_free (msg);
}

/* A ServerHello, or with that random a HelloRetryRequest, with extensions after its
 * supported_versions. */
static void
r_test_tls13_peer_send_hello (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTestTls13Peer * peer, const ruint8 * random, const ruint8 * ext, rsize extsize)
{
  static const ruint8 sid[32] = { 0, };
  ruint8 body[512];
  rsize size;

  r_assert_cmpint (r_tls_write_hs_server_hello (body, sizeof (body), &size,
        r_tls_version_is_dtls (peer->version) ? R_TLS_VERSION_DTLS_1_2 : R_TLS_VERSION_TLS_1_2,
        random, sid, peer->sidlen, R_TLS_CS_AES_128_GCM_SHA256, (RTLSCompressionMethod) peer->comp), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (size + 8 + extsize, <=, sizeof (body));
  r_store_be16 (body + size, (ruint16) (6 + extsize));
  r_store_be16 (body + size + 2, R_TLS_EXT_TYPE_SUPPORTED_VERSIONS);
  r_store_be16 (body + size + 4, 2);
  r_store_be16 (body + size + 6, peer->selected != 0 ? peer->selected : (ruint16) peer->version);
  if (extsize > 0)
    r_memcpy (body + size + 8, ext, extsize);
  r_test_tls13_peer_send (fixture, peer, R_TLS_HANDSHAKE_TYPE_SERVER_HELLO, body, size + 8 + extsize);
}

static void
r_test_tls13_peer_secrets (RTestTls13Peer * peer, const RTLSKeyShareEntry * entry)
{
  RCryptoKey * key, * pub;
  ruint8 secret[32], th[32];
  rsize size = sizeof (secret);

  r_assert_cmphex (entry->group, ==, R_TLS_SUPPORTED_GROUP_SECP256R1);
  r_assert_cmpptr ((pub = r_ecdh_pub_key_new (R_ECURVE_ID_SECP256R1, entry->key, entry->len)), !=, NULL);
  r_assert_cmpptr ((key = r_ecdh_priv_key_new (R_ECURVE_ID_SECP256R1, r_test_p256_pub,
          sizeof (r_test_p256_pub), r_test_p256_priv, sizeof (r_test_p256_priv))), !=, NULL);
  r_assert_cmpint (r_ecdh_compute_shared (key, pub, secret, &size), ==, R_CRYPTO_OK);
  r_crypto_key_unref (key);
  r_crypto_key_unref (pub);
  r_assert (r_msg_digest_get_data (peer->md, th, sizeof (th), NULL));
  r_assert (r_tls13_schedule_init_full (&peer->sched, R_MSG_DIGEST_TYPE_SHA256, peer->version, NULL, 0));
  r_assert (r_tls13_schedule_handshake (&peer->sched, secret, size, th));
}

/* A Certificate with that context, empty for lack of a certificate. */
static void
r_test_tls13_peer_send_certificate (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTestTls13Peer * peer, const rchar * pem, const ruint8 * ctx, ruint8 ctxlen)
{
  ruint8 body[2048];
  rsize size;
  RCryptoCert * cert;
  RBuffer * buf = NULL;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;

  if (pem != NULL) {
    r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (pem, -1)), !=, NULL);
    r_assert_cmpptr ((buf = r_crypto_cert_get_data_buffer (cert)), !=, NULL);
    r_crypto_cert_unref (cert);
    r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));
  }
  r_assert_cmpint (r_tls_write_hs_certificate13 (body, sizeof (body), &size, ctx, ctxlen,
        info.data, info.size, peer->certext, peer->certextsize), ==, R_TLS_ERROR_OK);
  if (peer->certtailsize > 0) {
    r_assert_cmpuint (size + peer->certtailsize, <=, sizeof (body));
    r_memcpy (body + size, peer->certtail, peer->certtailsize);
    size += peer->certtailsize;
    r_store_be16 (body + 1 + ctxlen + 1, (ruint16) (size - (1 + ctxlen + 3)));
  }
  if (buf != NULL) {
    r_assert (r_buffer_unmap (buf, &info));
    r_buffer_unref (buf);
  }
  r_test_tls13_peer_send (fixture, peer, R_TLS_HANDSHAKE_TYPE_CERTIFICATE, body, size);
}

/* A CertificateVerify that says it has that scheme, but is always over SHA-256 and with
 * the default padding. Without a key it is signed with one that has no certificate. */
static void
r_test_tls13_peer_send_certificate_verify (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTestTls13Peer * peer, const rchar * pem, RTLSSignatureScheme scheme)
{
  ruint8 th[32], tbs[R_TLS13_CERT_VERIFY_TBS_MAX], sig[256], body[4 + sizeof (sig)];
  rsize size;
  RCryptoKey * key;
  RMsgDigest * md;

  r_assert (r_msg_digest_get_data (peer->md, th, sizeof (th), NULL));
  r_assert (r_tls13_cert_verify_tbs (!peer->client, th, sizeof (th), tbs, sizeof (tbs), &size));
  r_assert_cmpptr ((md = r_msg_digest_new_sha256 ()), !=, NULL);
  r_assert (r_msg_digest_update (md, tbs, size));
  r_assert (r_msg_digest_get_data (md, th, sizeof (th), NULL));
  r_msg_digest_free (md);
  key = pem != NULL ? r_pem_parse_key_from_data (pem, -1, NULL, 0) :
      r_ecdsa_priv_key_new (R_ECURVE_ID_SECP256R1, r_test_p256_pub, sizeof (r_test_p256_pub),
          r_test_p256_priv, sizeof (r_test_p256_priv));
  r_assert_cmpptr (key, !=, NULL);
  size = sizeof (sig);
  r_assert_cmpint (r_crypto_key_sign (key, fixture->prng, R_MSG_DIGEST_TYPE_SHA256, th, sizeof (th),
        sig, &size), ==, R_CRYPTO_OK);
  r_crypto_key_unref (key);
  r_assert_cmpint (r_tls_write_hs_certificate_verify (body, sizeof (body), &size,
        scheme, sig, (ruint16) size), ==, R_TLS_ERROR_OK);
  r_test_tls13_peer_send (fixture, peer, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_VERIFY, body, size);
}

/* The verify_data of a Finished that comes next. */
static void
r_test_tls13_peer_verify_data (RTestTls13Peer * peer, const ruint8 * secret, ruint8 * vd)
{
  ruint8 th[32], finkey[32];

  r_assert (r_msg_digest_get_data (peer->md, th, sizeof (th), NULL));
  r_assert (r_tls13_finished_key_full (R_MSG_DIGEST_TYPE_SHA256, peer->version, secret, finkey));
  r_assert (r_tls13_verify_data (R_MSG_DIGEST_TYPE_SHA256, finkey, th, vd));
}

static void
r_test_tls13_peer_send_finished (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTestTls13Peer * peer)
{
  ruint8 vd[32];

  r_test_tls13_peer_verify_data (peer, peer->client ? peer->sched.chs : peer->sched.shs, vd);
  r_test_tls13_peer_send (fixture, peer, R_TLS_HANDSHAKE_TYPE_FINISHED, vd, sizeof (vd));
  if (peer->pack)
    r_test_tls13_peer_send_record (fixture, peer, peer->packed, peer->npacked);
}

static void r_test_tls_wait (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, RClockTimeDiff time);

/* Read what the other end has sent with these keys, and check its Finished. There is no ACK,
 * which a large flight in DTLS waits for, but goes on without. */
static void
r_test_tls13_peer_recv (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTestTls13Peer * peer, RQueue * q, const ruint8 * secret)
{
  rboolean dtls = r_tls_version_is_dtls (peer->version);
  RTestTls13Peer other;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHandshakeType type;
  const ruint8 * vd;
  ruint8 expect[32];
  ruint32 len, foff;
  rsize size, rest = 0, waits;
  RBuffer * buf;

  r_memclear (&other, sizeof (other));
  other.version = peer->version;
  r_test_tls13_peer_set_key (&other, secret, 2);
  for (waits = 0; (buf = r_queue_pop (q)) != NULL; ) {
    r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
    r_buffer_unref (buf);
    if (dtls)
      r_assert_cmpint (r_dtls_parser_unprotect13 (&parser, &other.wk), ==, R_TLS_ERROR_OK);
    else
      r_assert_cmpint (r_tls_parser_unprotect13 (&parser, other.wk.cipher, other.wk.iv,
            other.wk.ivlen, other.wk.seq), ==, R_TLS_ERROR_OK);
    other.wk.seq++;
    if (rest > 0) {
      /* More of a message that didn't fit in a TLS record. */
      r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
      r_assert_cmpuint (parser.fragment.size, <=, rest);
      r_test_tls13_peer_fold (peer, FALSE, parser.fragment.data, parser.fragment.size);
      rest -= parser.fragment.size;
    } else if (parser.content == R_TLS_CONTENT_TYPE_HANDSHAKE) {
      r_assert_cmpint (r_tls_parser_parse_handshake_full (&parser, &type, &len, NULL, &foff, NULL),
          ==, R_TLS_ERROR_OK);
      if (!dtls)
        rest = R_TLS_HS_HDR_SIZE + len - parser.fragment.size;
      peer->seen |= 1u << type;
      if (type == R_TLS_HANDSHAKE_TYPE_FINISHED) {
        r_test_tls13_peer_verify_data (peer, secret, expect);
        r_assert_cmpint (r_tls_parser_parse_finished (&parser, &vd, &size), ==, R_TLS_ERROR_OK);
        r_assert_cmpuint (size, ==, sizeof (expect));
        r_assert_cmpmem (vd, ==, expect, sizeof (expect));
      }
      if (foff == 0)
        r_test_tls13_peer_fold (peer, dtls, parser.fragment.data, parser.fragment.size);
      else
        r_test_tls13_peer_fold (peer, FALSE, parser.fragment.data + R_DTLS_HS_HDR_SIZE,
            parser.fragment.size - R_DTLS_HS_HDR_SIZE);
    }
    r_tls_parser_clear (&parser);
    for (; dtls && r_queue_is_empty (q) && !(peer->seen & 1u << R_TLS_HANDSHAKE_TYPE_FINISHED) && waits < 8; waits++)
      r_test_tls_wait (fixture, 250 * R_MSECOND);
  }
  r_assert (peer->seen & 1u << R_TLS_HANDSHAKE_TYPE_FINISHED);
  r_crypto_cipher_unref (other.wk.cipher);
}

/* Answer a ClientHello, up to the EncryptedExtensions. */
static void
r_test_tls13_peer_answer (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTestTls13Peer * peer, RBuffer * ch)
{
  static const ruint8 random[R_TLS_HELLO_RANDOM_BYTES] = { 0x17 };
  ruint8 ext[4 + 4 + sizeof (r_test_p256_pub)] = { 0x00, 0x33, 0x00, 0x45, 0x00, 0x17, 0x00, 0x41 };
  ruint8 body[32];
  rsize size;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHelloMsg hello;
  RTLSHelloExt e;
  RTLSKeyShareEntry entry = R_TLS_KEY_SHARE_ENTRY_INIT;
  RTLSError err;

  r_test_tls13_fold_record (peer->md, ch);
  r_test_tls13_fold_record (peer->md2, ch);
  r_memcpy (ext + 8, r_test_p256_pub, sizeof (r_test_p256_pub));
  r_test_tls13_peer_send_hello (fixture, peer, random, ext, sizeof (ext));
  r_assert (!fixture->cli_error);

  r_assert_cmpint (r_tls_parser_init_buffer (&parser, ch), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &hello), ==, R_TLS_ERROR_OK);
  for (err = r_tls_hello_msg_extension_first (&hello, &e); err == R_TLS_ERROR_OK;
      err = r_tls_hello_msg_extension_next (&hello, &e)) {
    if (e.type == R_TLS_EXT_TYPE_KEY_SHARE)
      r_assert_cmpint (r_tls_hello_ext_key_share_first (&e, &entry), ==, R_TLS_ERROR_OK);
  }
  r_test_tls13_peer_secrets (peer, &entry);
  r_tls_parser_clear (&parser);
  r_test_tls13_peer_set_key (peer, peer->sched.shs, 2);

  r_assert_cmpint (r_tls_write_hs_encrypted_extensions (body, sizeof (body), &size,
        peer->ee, peer->eesize), ==, R_TLS_ERROR_OK);
  r_test_tls13_peer_send (fixture, peer, R_TLS_HANDSHAKE_TYPE_ENCRYPTED_EXTENSIONS, body, size);
}

/* Send what is left of the handshake, and check what the client answers. */
static void
r_test_tls13_peer_finish (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, RTestTls13Peer * peer)
{
  ruint8 th[32];

  r_test_tls13_peer_send_certificate (fixture, peer, testcertpem_ecdsa, NULL, 0);
  r_test_tls13_peer_send_certificate_verify (fixture, peer, testpkpem_ecdsa,
      R_TLS_SIGN_SCHEME_ECDSA_SECP256R1_SHA256);
  r_test_tls13_peer_send_finished (fixture, peer);
  r_assert (!fixture->cli_error);
  r_assert (fixture->cli_hs_done);

  r_assert (r_msg_digest_get_data (peer->md, th, sizeof (th), NULL));
  r_assert (r_tls13_schedule_master (&peer->sched, th));
  r_test_tls13_peer_recv (fixture, peer, &fixture->cli_out, peer->sched.chs);
  r_test_tls13_peer_set_key (peer, peer->sched.sap, 3);
}

/* Send the Finished of a client without a certificate, and go over to the keys for data. */
static void
r_test_tls13_peer_done (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, RTestTls13Peer * peer)
{
  ruint8 th[32];

  r_assert (r_msg_digest_get_data (peer->md, th, sizeof (th), NULL));
  r_assert (r_tls13_schedule_master (&peer->sched, th));
  r_test_tls13_peer_send_finished (fixture, peer);
  r_assert (fixture->srv_hs_done);
  r_test_tls13_peer_set_key (peer, peer->sched.cap, 3);
}

/* Take the place of the client, up to the Finished of the server. */
static void
r_test_tls13_peer_connect (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTestTls13Peer * peer, RTLSVersion version)
{
  static const ruint8 share[] = {     /* the extension's header, and the entry's */
    0x00, 0x33, 0x00, 0x47, 0x00, 0x45, 0x00, 0x17, 0x00, 0x41 };
  RBuffer * buf;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHelloMsg hello;
  RTLSHelloExt ext;
  RTLSKeyShareEntry entry = R_TLS_KEY_SHARE_ENTRY_INIT;
  RTLSError e;
  ruint8 * p;

  fixture->force_suite = R_TLS_CS_AES_128_GCM_SHA256;
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);

  /* The ClientHello, with a key_share that we know the private key of. */
  buf = r_test_tls13_peer_start (fixture, peer, version);
  peer->client = TRUE;
  peer->msgseq = 1;
  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_WRITE));
  r_assert_cmpptr ((p = r_mem_scan_data (info.data, info.size, share, sizeof (share))), !=, NULL);
  r_memcpy (p + sizeof (share), r_test_p256_pub, sizeof (r_test_p256_pub));
  r_assert (r_buffer_unmap (buf, &info));
  r_test_tls13_fold_record (peer->md, buf);
  r_test_tls13_fold_record (peer->md2, buf);
  r_tls_server_incoming_data (fixture->server, buf);
  r_buffer_unref (buf);
  r_assert (!fixture->srv_error);

  /* The ServerHello has the other half. */
  r_assert_cmpptr ((buf = r_queue_pop (&fixture->srv_out)), !=, NULL);
  r_test_tls13_fold_record (peer->md, buf);
  r_test_tls13_fold_record (peer->md2, buf);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &hello), ==, R_TLS_ERROR_OK);
  for (e = r_tls_hello_msg_extension_first (&hello, &ext); e == R_TLS_ERROR_OK;
      e = r_tls_hello_msg_extension_next (&hello, &ext)) {
    if (ext.type == R_TLS_EXT_TYPE_KEY_SHARE)
      r_assert_cmpint (r_tls_hello_ext_key_share_server (&ext, &entry), ==, R_TLS_ERROR_OK);
  }
  r_test_tls13_peer_secrets (peer, &entry);
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);

  r_test_tls13_peer_recv (fixture, peer, &fixture->srv_out, peer->sched.shs);
  r_test_tls13_peer_set_key (peer, peer->sched.chs, 2);
}

static const struct {
  const rchar * cert, * key;
  RTLSSignatureScheme scheme;
  RTLSAlertType alert;
} r_test_tls13_bad_verify[] = {
  /* The signature of another key, or one of PKCS#1 v1.5 by the name of PSS. */
  { testcertpem_ecdsa, NULL, R_TLS_SIGN_SCHEME_ECDSA_SECP256R1_SHA256, R_TLS_ALERT_TYPE_DECRYPT_ERROR },
  { testcertpem, testpkpem, R_TLS_SIGN_SCHEME_RSA_PSS_SHA256, R_TLS_ALERT_TYPE_DECRYPT_ERROR },
  /* Good ones, but only until 1.3: PKCS#1 v1.5, and the hash of another curve. */
  { testcertpem, testpkpem, R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA256, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER },
  { testcertpem_ecdsa384, testpkpem_ecdsa384, R_TLS_SIGN_SCHEME_ECDSA_SECP256R1_SHA256,
    R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER },
};

/* The server has to prove that the certificate is its own. */
RTEST_LOOP_F (rtlsclient, tls13_client_bad_certificate_verify, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls13_bad_verify))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  RTestTls13Peer peer;
  RBuffer * ch = r_test_tls13_peer_start (fixture, &peer, version);

  r_test_tls13_peer_answer (fixture, &peer, ch);
  r_test_tls13_peer_send_certificate (fixture, &peer, r_test_tls13_bad_verify[left].cert, NULL, 0);
  r_assert (!fixture->cli_error);
  r_test_tls13_peer_send_certificate_verify (fixture, &peer, r_test_tls13_bad_verify[left].key, r_test_tls13_bad_verify[left].scheme);
  r_assert (fixture->cli_error);
  r_assert_cmpint (fixture->cli_alert, ==, r_test_tls13_bad_verify[left].alert);
  r_assert (!fixture->cli_hs_done);
  r_buffer_unref (ch);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* A CertificateVerify whose signature, scheme or length of one is cut short. */
static const struct { rsize size; ruint8 body[6]; } r_test_tls13_cut_verify[] = {
  { 6, { 0x04, 0x03, 0x00, 0x03, 0xaa, 0xbb } },
  { 3, { 0x04, 0x03, 0x00 } },
  { 1, { 0x04 } },
};

RTEST_LOOP_F (rtlsclient, tls13_client_malformed_verify, RTEST_FAST, 0,
    R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls13_cut_verify))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  RTestTls13Peer peer;
  RBuffer * ch = r_test_tls13_peer_start (fixture, &peer, version);

  r_test_tls13_peer_answer (fixture, &peer, ch);
  r_test_tls13_peer_send_certificate (fixture, &peer, testcertpem_ecdsa, NULL, 0);
  r_assert (!fixture->cli_error);
  r_test_tls13_peer_send (fixture, &peer, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_VERIFY,
      r_test_tls13_cut_verify[left].body, r_test_tls13_cut_verify[left].size);
  r_assert (fixture->cli_error && !fixture->cli_hs_done);
  r_assert_cmpint (fixture->cli_alert, ==, R_TLS_ALERT_TYPE_DECODE_ERROR);
  r_buffer_unref (ch);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* A server can't go without a certificate (RFC 8446 4.4.2.4). */
RTEST_LOOP_F (rtlsclient, tls13_client_empty_certificate, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions))
{
  RTestTls13Peer peer;
  RBuffer * ch = r_test_tls13_peer_start (fixture, &peer, r_test_tls13_versions[__i]);

  r_test_tls13_peer_answer (fixture, &peer, ch);
  r_assert (!fixture->cli_error);
  r_test_tls13_peer_send_certificate (fixture, &peer, NULL, NULL, 0);
  r_assert (fixture->cli_error && !fixture->cli_hs_done);
  r_assert_cmpint (fixture->cli_alert, ==, R_TLS_ALERT_TYPE_DECODE_ERROR);
  r_buffer_unref (ch);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

static const ruint8 r_test_cert_tail[4] = { 0, };
static const rsize r_test_cert_tails[] = { 1, 4 };

/* A second entry that is cut short isn't the end of the list. */
RTEST_LOOP_F (rtlsclient, tls13_client_malformed_certificate, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_cert_tails))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  RTestTls13Peer peer;
  RBuffer * ch = r_test_tls13_peer_start (fixture, &peer, version);

  r_test_tls13_peer_answer (fixture, &peer, ch);
  r_assert (!fixture->cli_error);
  peer.certtail = r_test_cert_tail;
  peer.certtailsize = r_test_cert_tails[left];
  r_test_tls13_peer_send_certificate (fixture, &peer, testcertpem_ecdsa, NULL, 0);
  r_assert (fixture->cli_error && !fixture->cli_hs_done);
  r_assert_cmpint (fixture->cli_alert, ==, R_TLS_ALERT_TYPE_DECODE_ERROR);
  r_assert_cmpptr (r_tls_client_get_peer_cert (fixture->client), ==, NULL);
  r_buffer_unref (ch);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

RTEST_LOOP_F (rtlsclient, tls13_server_malformed_certificate, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_cert_tails))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  RTestTls13Peer peer;

  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server, R_TLS_CLIENT_CERT_MODE_REQUEST),
      ==, R_TLS_ERROR_OK);
  r_test_tls13_peer_connect (fixture, &peer, version);
  r_assert (!fixture->srv_error);
  peer.certtail = r_test_cert_tail;
  peer.certtailsize = r_test_cert_tails[left];
  r_test_tls13_peer_send_certificate (fixture, &peer, testcertpem_ecdsa, NULL, 0);
  r_assert (fixture->srv_error && !fixture->srv_hs_done);
  r_assert_cmpint (fixture->srv_alert, ==, R_TLS_ALERT_TYPE_DECODE_ERROR);
  r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), ==, NULL);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* Both ends of a loopback derive their keys with the same code. So check each against
 * a peer that has a key schedule with the label prefix for its protocol
 * (RFC 9147 5.9). */
RTEST_LOOP_F (rtlsclient, tls13_client_key_schedule, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions))
{
  RTestTls13Peer peer;
  RBuffer * ch = r_test_tls13_peer_start (fixture, &peer, r_test_tls13_versions[__i]);

  r_test_tls13_peer_answer (fixture, &peer, ch);
  r_test_tls13_peer_finish (fixture, &peer);
  r_buffer_unref (ch);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* A record can hold several handshake messages (RFC 8446, section 5.1). */
RTEST_LOOP_F (rtlsclient, tls13_packed_flight, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions))
{
  RTestTls13Peer peer;
  RBuffer * ch = r_test_tls13_peer_start (fixture, &peer, r_test_tls13_versions[__i]);

  peer.pack = TRUE;
  r_test_tls13_peer_answer (fixture, &peer, ch);
  r_test_tls13_peer_finish (fixture, &peer);
  r_buffer_unref (ch);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* A server answers use_srtp with one of the offered profiles and no other MKI
 * than the client's (RFC 5764 4.1.1 and 4.1.3). */
static const ruint8 r_test_use_srtp_answer[] = {
  0x00, 0x0e, 0x00, 0x05, 0x00, 0x02, 0x00, 0x01, 0x00
};
static const ruint8 r_test_use_srtp_bad_answers[][10] = {
  { 0x00, 0x0e, 0x00, 0x05, 0x00, 0x02, 0x00, 0x02, 0x00 },         /* not offered */
  { 0x00, 0x0e, 0x00, 0x05, 0x00, 0x02, 0x00, 0x01, 0x01 },         /* an MKI that isn't there */
  { 0x00, 0x0e, 0x00, 0x06, 0x00, 0x02, 0x00, 0x01, 0x01, 0x55 },   /* one that is */
  { 0x00, 0x0e, 0x00, 0x05, 0x00, 0x00, 0x00, 0x01, 0x00 },         /* no profile */
  { 0x00, 0x0e, 0x00, 0x05, 0x00, 0x03, 0x00, 0x01, 0x00 },         /* one and a half */
  { 0x00, 0x0e, 0x00, 0x05, 0xff, 0xff, 0x00, 0x01, 0x00 },         /* more than there is */
  { 0x00, 0x0e, 0x00, 0x00 },
};

RTEST_F (rtlsclient, dtls13_use_srtp_answer, RTEST_FAST)
{
  RTestTls13Peer peer;
  RBuffer * ch = r_test_tls13_peer_start (fixture, &peer, R_TLS_VERSION_DTLS_1_3);

  peer.ee = r_test_use_srtp_answer;
  peer.eesize = sizeof (r_test_use_srtp_answer);
  r_test_tls13_peer_answer (fixture, &peer, ch);
  r_test_tls13_peer_finish (fixture, &peer);
  r_assert_cmphex (r_tls_client_get_dtls_srtp_profile (fixture->client), ==,
      R_SRTP_CS_AES_128_CM_HMAC_SHA1_80);
  r_buffer_unref (ch);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

RTEST_LOOP_F (rtlsclient, dtls13_use_srtp_bad_answer, RTEST_FAST, 0, R_N_ELEMENTS (r_test_use_srtp_bad_answers))
{
  RTestTls13Peer peer;
  RBuffer * ch = r_test_tls13_peer_start (fixture, &peer, R_TLS_VERSION_DTLS_1_3);

  peer.ee = r_test_use_srtp_bad_answers[__i];
  peer.eesize = 4 + peer.ee[3];
  r_test_tls13_peer_answer (fixture, &peer, ch);
  r_assert (fixture->cli_error);
  r_assert_cmpint (fixture->cli_alert, ==, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER);
  r_buffer_unref (ch);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

RTEST_LOOP_F (rtlsclient, dtls12_use_srtp_bad_answer, RTEST_FAST, 0, R_N_ELEMENTS (r_test_use_srtp_bad_answers))
{
  RBuffer * sh = r_test_tls_first_server_record (fixture, R_TLS_VERSION_DTLS_1_2);
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  ruint8 * p;

  if (r_test_use_srtp_bad_answers[__i][3] != r_test_use_srtp_answer[3]) {
    r_buffer_unref (sh);    /* it wouldn't fit */
    return;
  }

  r_assert (r_buffer_map (sh, &info, R_MEM_MAP_WRITE));
  p = r_mem_scan_data (info.data, info.size, r_test_use_srtp_answer, sizeof (r_test_use_srtp_answer));
  r_assert_cmpptr (p, !=, NULL);
  r_memcpy (p, r_test_use_srtp_bad_answers[__i], sizeof (r_test_use_srtp_answer));
  r_assert (r_buffer_unmap (sh, &info));
  r_test_tls_client_refuses (fixture, sh, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER);
}
RTEST_END;

/* Put the plaintext handshake messages at the head of the queue in one record. */
static ruint
r_test_tls_pack_records (RQueue * q, RTLSVersion version)
{
  rsize rechdr = R_TEST_TLS_HS (version), size = 0;
  ruint8 rec[8192];
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RQueue rest = R_QUEUE_INIT;
  RBuffer * buf;
  ruint n = 0;

  while ((buf = r_queue_pop (q)) != NULL) {
    r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));
    if (r_queue_is_empty (&rest) && info.data[0] == R_TLS_CONTENT_TYPE_HANDSHAKE &&
        (!r_tls_version_is_dtls (version) || r_load_be16 (info.data + 3) == 0)) {
      rsize skip = size > 0 ? rechdr : 0;
      r_assert_cmpuint (size + info.size - skip, <=, sizeof (rec));
      r_memcpy (rec + size, info.data + skip, info.size - skip);
      size += info.size - skip;
      n++;
      r_buffer_unmap (buf, &info);
      r_buffer_unref (buf);
    } else {
      r_buffer_unmap (buf, &info);
      r_queue_push (&rest, buf);
    }
  }

  if (size > 0) {
    r_store_be16 (rec + rechdr - 2, (ruint16) (size - rechdr));
    r_queue_push (q, r_buffer_new_dup (rec, size));
  }
  while ((buf = r_queue_pop (&rest)) != NULL)
    r_queue_push (q, buf);
  return n;
}

RTEST_LOOP_F (rtlsclient, tls12_packed_flights, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls12_versions))
{
  RTLSVersion version = r_test_tls12_versions[__i];
  RCryptoCert * cert;
  RCryptoKey * pk;
  RBuffer * buf;

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_cert (fixture->client, cert, pk), ==, R_TLS_ERROR_OK);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        R_TLS_CLIENT_CERT_MODE_REQUIRE), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version),
      ==, R_TLS_ERROR_OK);

  r_assert_cmpptr ((buf = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_tls_server_incoming_data (fixture->server, buf);
  r_buffer_unref (buf);

  /* ServerHello .. ServerHelloDone, then Certificate .. CertificateVerify. */
  r_assert_cmpuint (r_test_tls_pack_records (&fixture->srv_out, version), ==, 5);
  r_assert_cmpptr ((buf = r_queue_pop (&fixture->srv_out)), !=, NULL);
  r_tls_client_incoming_data (fixture->client, buf);
  r_buffer_unref (buf);
  r_assert_cmpuint (r_test_tls_pack_records (&fixture->cli_out, version), ==, 3);
  r_test_tls_loopback_pump (fixture);

  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert (!fixture->cli_error && !fixture->srv_error);
  r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), !=, NULL);
}
RTEST_END;

/* But nothing comes after a message that changes the keys, or it would be taken for
 * encrypted when it isn't. */
RTEST_F (rtlsclient, tls13_server_message_after_hello_refused, RTEST_FAST)
{
  static const ruint8 finished[4 + 32] = { R_TLS_HANDSHAKE_TYPE_FINISHED, 0, 0, 32 };
  ruint8 rec[2048];
  rsize size;
  RBuffer * buf;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_3), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((buf = r_queue_pop (&fixture->cli_out)), !=, NULL);
  size = r_buffer_extract (buf, 0, rec, sizeof (rec));
  r_buffer_unref (buf);
  r_assert_cmpuint (size + sizeof (finished), <=, sizeof (rec));
  r_memcpy (rec + size, finished, sizeof (finished));
  size += sizeof (finished);
  r_store_be16 (rec + 3, (ruint16) (size - R_TLS_RECORD_HDR_SIZE));

  r_assert_cmpptr ((buf = r_buffer_new_dup (rec, size)), !=, NULL);
  r_tls_server_incoming_data (fixture->server, buf);
  r_buffer_unref (buf);
  r_assert (fixture->srv_error);
  r_assert_cmpint (fixture->srv_alert, ==, R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE);
}
RTEST_END;

RTEST_F (rtlsclient, tls13_client_message_after_key_update_refused, RTEST_FAST)
{
  static const ruint8 msgs[] = {
    R_TLS_HANDSHAKE_TYPE_KEY_UPDATE, 0, 0, 1, R_TLS_KEY_UPDATE_NOT_REQUESTED,
    R_TLS_HANDSHAKE_TYPE_KEY_UPDATE, 0, 0, 1, R_TLS_KEY_UPDATE_NOT_REQUESTED };
  RTestTls13Peer peer;
  RBuffer * ch = r_test_tls13_peer_start (fixture, &peer, R_TLS_VERSION_TLS_1_3);

  r_test_tls13_peer_answer (fixture, &peer, ch);
  r_test_tls13_peer_finish (fixture, &peer);
  r_test_tls13_peer_send_record (fixture, &peer, msgs, sizeof (msgs));
  r_assert (fixture->cli_error);
  r_assert_cmpint (fixture->cli_alert, ==, R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE);
  r_buffer_unref (ch);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* A peer that doesn't keep to the limit that it was told gets a record_overflow
 * (RFC 8449, section 4). The content type counts too. */
RTEST_LOOP_F (rtlsclient, tls13_record_size_limit_incoming_overflow, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls_ends))
{
  static const ruint8 data[64] = { 0 }, rsl[] = { 0x00, 0x1c, 0x00, 0x02, 0x00, 64 };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  RTestTls13Peer peer;
  RBuffer * ch;
  ruint8 th[32];

  r_assert_cmpint (r_tls_client_set_record_size_limit (fixture->client, 64), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_record_size_limit (fixture->server, 64), ==, R_TLS_ERROR_OK);
  if (server) {
    r_test_tls13_peer_connect (fixture, &peer, version);
    r_assert (r_msg_digest_get_data (peer.md, th, sizeof (th), NULL));
    r_assert (r_tls13_schedule_master (&peer.sched, th));
    r_test_tls13_peer_send_finished (fixture, &peer);
    r_assert (fixture->srv_hs_done);
    r_test_tls13_peer_set_key (&peer, peer.sched.cap, 3);
  } else {
    ch = r_test_tls13_peer_start (fixture, &peer, version);
    peer.ee = rsl;
    peer.eesize = sizeof (rsl);
    r_test_tls13_peer_answer (fixture, &peer, ch);
    r_test_tls13_peer_finish (fixture, &peer);
    r_buffer_unref (ch);
  }

  r_test_tls13_peer_send_content (fixture, &peer, R_TLS_CONTENT_TYPE_APPLICATION_DATA, data, 63);
  r_test_tls_assert_appdata (server ? &fixture->srv_app : &fixture->cli_app, data, 63);
  r_assert (!fixture->srv_error && !fixture->cli_error);

  r_test_tls13_peer_send_content (fixture, &peer, R_TLS_CONTENT_TYPE_APPLICATION_DATA, data, 64);
  r_assert (server ? fixture->srv_error : fixture->cli_error);
  r_assert_cmpint (server ? fixture->srv_alert : fixture->cli_alert, ==, R_TLS_ALERT_TYPE_RECORD_OVERFLOW);
  r_assert (r_queue_is_empty (server ? &fixture->srv_app : &fixture->cli_app));
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

static rboolean
r_test_tls_deliver (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, rboolean server,
    const ruint8 * data, rsize size)
{
  RBuffer * buf;
  rboolean ret;

  r_assert_cmpptr ((buf = r_buffer_new_dup (data, size)), !=, NULL);
  ret = r_test_tls_deliver_buffer (fixture, server, buf);
  r_buffer_unref (buf);
  return ret;
}

static const struct {
  rboolean sealed;              /* properly, so that only the size may be wrong */
  rsize size;
  RTLSAlertType alert;          /* a close_notify if there is none */
} r_test_tls13_overflows[] = {
  { TRUE, R_TLS_MAX_PLAINTEXT, R_TLS_ALERT_TYPE_CLOSE_NOTIFY },
  { TRUE, R_TLS_MAX_PLAINTEXT + 1, R_TLS_ALERT_TYPE_RECORD_OVERFLOW },
  { FALSE, R_TLS13_MAX_CIPHERTEXT, R_TLS_ALERT_TYPE_BAD_RECORD_MAC },
  { FALSE, R_TLS13_MAX_CIPHERTEXT + 1, R_TLS_ALERT_TYPE_RECORD_OVERFLOW },
};

/* A record of 1.3 holds no more than 2^14 bytes, and is 2^14 + 256 long at the most
 * (RFC 8446, section 5). */
RTEST_LOOP_F (rtlsclient, tls13_record_overflow, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls_ends) * R_N_ELEMENTS (r_test_tls13_overflows))
{
  static const ruint8 last[] = { 'l', 'a', 's', 't' };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  rboolean dtls = r_tls_version_is_dtls (version);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  rsize size = r_test_tls13_overflows[left].size;
  RTLSAlertType alert = r_test_tls13_overflows[left].alert;
  RQueue * app = server ? &fixture->srv_app : &fixture->cli_app;
  RTestTls13Peer peer;
  RBuffer * ch;
  ruint8 th[32], * data;

  if (server) {
    r_test_tls13_peer_connect (fixture, &peer, version);
    r_assert (r_msg_digest_get_data (peer.md, th, sizeof (th), NULL));
    r_assert (r_tls13_schedule_master (&peer.sched, th));
    r_test_tls13_peer_send_finished (fixture, &peer);
    r_test_tls13_peer_set_key (&peer, peer.sched.cap, 3);
  } else {
    ch = r_test_tls13_peer_start (fixture, &peer, version);
    r_test_tls13_peer_answer (fixture, &peer, ch);
    r_test_tls13_peer_finish (fixture, &peer);
    r_buffer_unref (ch);
  }
  r_assert (server ? fixture->srv_hs_done : fixture->cli_hs_done);

  r_assert_cmpptr ((data = r_malloc0 (R_TLS13_MAX_CIPHERTEXT + 64)), !=, NULL);
  if (r_test_tls13_overflows[left].sealed) {
    r_test_tls13_peer_send_content (fixture, &peer, R_TLS_CONTENT_TYPE_APPLICATION_DATA, data, size);
  } else {
    data[0] = dtls ? 0x2f : R_TLS_CONTENT_TYPE_APPLICATION_DATA;
    r_store_be16 (data + 1, R_TLS_VERSION_TLS_1_2);
    r_store_be16 (data + 3, (ruint16) size);
    r_test_tls_deliver (fixture, server, data, R_TLS_RECORD_HDR_SIZE + size);
    r_memclear (data, R_TLS_RECORD_HDR_SIZE);
  }

  if (alert == R_TLS_ALERT_TYPE_CLOSE_NOTIFY) {
    r_test_tls_assert_appdata (app, data, size);
  } else {
    r_assert (r_queue_is_empty (app));
    if (!dtls) {
      r_assert (server ? fixture->srv_error : fixture->cli_error);
      r_assert_cmpint (server ? fixture->srv_alert : fixture->cli_alert, ==, alert);
    }
  }
  if (alert == R_TLS_ALERT_TYPE_CLOSE_NOTIFY || dtls) {
    r_test_tls13_peer_send_content (fixture, &peer, R_TLS_CONTENT_TYPE_APPLICATION_DATA,
        last, sizeof (last));
    r_test_tls_assert_appdata (app, last, sizeof (last));
    r_assert (!fixture->srv_error && !fixture->cli_error);
  }
  r_free (data);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

static void
r_test_tls_handshake (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, RTLSVersion version)
{
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        version), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
}

static void
r_test_tls_connect (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, RTLSVersion version)
{
  r_test_tls_handshake (fixture, version);
  r_assert (fixture->cli_hs_done);
  r_assert (fixture->srv_hs_done);
}

static const struct { RTLSVersion version; RTLSCipherSuite suite; } r_test_tls_rsa_auth[] = {
  { R_TLS_VERSION_TLS_1_2, R_TLS_CS_RSA_WITH_AES_128_GCM_SHA256 },
  { R_TLS_VERSION_TLS_1_2, R_TLS_CS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 },
  { R_TLS_VERSION_DTLS_1_2, R_TLS_CS_NONE },
  { R_TLS_VERSION_TLS_1_3, R_TLS_CS_NONE },
  { R_TLS_VERSION_DTLS_1_3, R_TLS_CS_NONE },
};

/* A server with a short RSA key is taken once the client allows for it. */
RTEST_LOOP_F (rtlsclient, weak_rsa_allowed, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_rsa_auth))
{
  r_test_tls_use_weak_server_cert (fixture);
  fixture->force_suite = r_test_tls_rsa_auth[__i].suite;

  r_assert_cmpint (r_tls_client_set_min_rsa_bits (fixture->client, 1024), ==, R_TLS_ERROR_OK);
  r_test_tls_connect (fixture, r_test_tls_rsa_auth[__i].version);
  r_assert_cmpuint (fixture->verify_calls, ==, 1);
  r_assert_cmpptr (r_tls_client_get_peer_cert (fixture->client), !=, NULL);
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* It is still up to verify_cert whether the certificate is good. */
RTEST_LOOP_F (rtlsclient, weak_rsa_allowed_verify_fails, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions))
{
  r_test_tls_use_weak_server_cert (fixture);
  fixture->verify_result = FALSE;

  r_assert_cmpint (r_tls_client_set_min_rsa_bits (fixture->client, 1024), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        r_test_tls_versions[__i]), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert_cmpint (fixture->cli_alert, ==, R_TLS_ALERT_TYPE_BAD_CERTIFICATE);
  r_assert (!fixture->cli_hs_done);
  r_assert_cmpuint (fixture->verify_calls, ==, 1);
}
RTEST_END;

/* Bring over what one end has sent. */
static void
r_test_tls_relay (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, rboolean server)
{
  RBuffer * buf;

  while ((buf = r_queue_pop (server ? &fixture->cli_out : &fixture->srv_out)) != NULL) {
    r_test_tls_deliver_buffer (fixture, server, buf);
    r_buffer_unref (buf);
  }
}

#define R_TEST_DTLS13_AT_ONCE     10      /* records of a flight (RFC 9147 5.8.3) */

/* Bring over the flight that the server has for the client, and the ACKs that it takes. */
static void
r_test_dtls13_relay_flight (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture)
{
  rsize i;

  r_test_tls_relay (fixture, FALSE);
  for (i = 0; i < 16 && !fixture->cli_hs_done; i++) {
    r_test_tls_relay (fixture, TRUE);
    r_test_tls_relay (fixture, FALSE);
  }
  r_assert (fixture->cli_hs_done);
}

/* Answer the ClientHello in record @seqno as a server that wants a cookie. */
static void
r_test_dtls_hello_verify (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, ruint64 seqno, ruint16 msgseq,
    const ruint8 * cookie, ruint8 cookielen, rssize lenoff)
{
  ruint8 rec[R_DTLS_RECORD_HDR_SIZE + R_DTLS_HS_HDR_SIZE + 3 + RUINT8_MAX];
  ruint8 * body = rec + R_DTLS_RECORD_HDR_SIZE + R_DTLS_HS_HDR_SIZE;
  rsize hdrlen, len = 3 + cookielen;
  RBuffer * buf;

  /* The version can be that of DTLS 1.0, and says nothing of the one that comes. */
  r_assert_cmpint (r_dtls_write_handshake (rec, sizeof (rec), &hdrlen, R_TLS_VERSION_DTLS_1_0,
        R_TLS_HANDSHAKE_TYPE_HELLO_VERIFY_REQUEST, (ruint16) len, 0, seqno, msgseq, 0,
        (ruint32) len), ==, R_TLS_ERROR_OK);
  r_store_be16 (body, R_TLS_VERSION_DTLS_1_0);
  body[2] = (ruint8) (cookielen + lenoff);
  r_memcpy (body + 3, cookie, cookielen);
  r_assert_cmpptr ((buf = r_buffer_new_dup (rec, hdrlen + len)), !=, NULL);
  r_test_tls_deliver_buffer (fixture, FALSE, buf);
  r_buffer_unref (buf);
}

/* Expect a ClientHello with that cookie, and otherwise the same as @first. */
static void
r_test_dtls_expect_hello (RBuffer * buf, RBuffer * first, ruint16 msgseq,
    const ruint8 * cookie, ruint8 cookielen)
{
  RTLSParser p0 = R_TLS_PARSER_INIT, p1 = R_TLS_PARSER_INIT;
  RTLSHelloMsg h0, h1;
  ruint16 seq;

  r_assert_cmpptr (buf, !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&p0, first), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_init_buffer (&p1, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (p1.seqno, >, p0.seqno);
  r_assert_cmpint (r_tls_parser_parse_handshake_full (&p1, NULL, NULL, &seq, NULL, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (seq, ==, msgseq);
  r_assert_cmpint (r_tls_parser_parse_hello (&p0, &h0), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_hello (&p1, &h1), ==, R_TLS_ERROR_OK);

  r_assert_cmpuint (h0.cookielen, ==, 0);
  r_assert_cmpmem (h1.cookie, ==, cookie, cookielen);
  r_assert_cmpuint (h1.cookielen, ==, cookielen);

  r_assert_cmpuint (h1.version, ==, h0.version);
  r_assert_cmpmem (h1.random, ==, h0.random, R_TLS_HELLO_RANDOM_BYTES);
  r_assert_cmpuint (h1.sidlen, ==, h0.sidlen);
  r_assert_cmpuint (h1.cslen, ==, h0.cslen);
  r_assert_cmpmem (h1.cs, ==, h0.cs, h0.cslen);
  r_assert_cmpuint (h1.extlen, ==, h0.extlen);
  r_assert_cmpmem (h1.ext, ==, h0.ext, h0.extlen);
  r_tls_parser_clear (&p0);
  r_tls_parser_clear (&p1);
}

static const struct { ruint8 size; rboolean twice; } r_test_dtls_cookies[] = {
  { 20, FALSE }, { RUINT8_MAX, TRUE }, { 0, FALSE }, { 1, TRUE }
};

/* A server can ask for a cookie before it does anything (RFC 6347 4.2.1), and for another
 * one if it doesn't take that. The Finished show that neither is in the transcript. */
RTEST_LOOP_F (rtlsclient, dtls12_hello_verify_request, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_cookies))
{
  ruint8 size = r_test_dtls_cookies[__i].size;
  ruint8 cookie[RUINT8_MAX], other[32];
  RBuffer * first, * buf;
  RTLSParser parser = R_TLS_PARSER_INIT;
  ruint64 seqno;
  rsize i;

  for (i = 0; i < sizeof (cookie); i++)
    cookie[i] = (ruint8) (i + 1);
  r_memset (other, 0xc0, sizeof (other));

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_DTLS_1_2), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((first = r_queue_pop (&fixture->cli_out)), !=, NULL);

  r_test_dtls_hello_verify (fixture, 0, 0, cookie, size, 0);
  r_test_dtls_expect_hello ((buf = r_queue_pop (&fixture->cli_out)), first, 1, cookie, size);

  /* A copy of the request asks for nothing new. */
  r_test_dtls_hello_verify (fixture, 0, 0, cookie, size, 0);
  r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, 0);

  if (r_test_dtls_cookies[__i].twice) {
    r_buffer_unref (buf);
    r_test_dtls_hello_verify (fixture, 1, 0, other, sizeof (other), 0);
    r_test_dtls_expect_hello ((buf = r_queue_pop (&fixture->cli_out)), first, 2, other, sizeof (other));
  }

  /* The server goes on from the record number too, as each request has that of its ClientHello. */
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint ((seqno = parser.seqno), >, 0);
  r_tls_parser_clear (&parser);
  r_test_tls_deliver_buffer (fixture, TRUE, buf);
  r_buffer_unref (buf);
  r_buffer_unref (first);
  r_assert_cmpptr ((buf = r_queue_peek (&fixture->srv_out)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.seqno, ==, seqno);
  r_tls_parser_clear (&parser);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* A ClientHello can have the last record number there is, but the server doesn't go on from that. */
RTEST_LOOP_F (rtlsclient, dtls_hello_last_seqno, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_versions))
{
  ruint8 seq[6], hdr[R_DTLS_RECORD_HDR_SIZE];
  RBuffer * buf;

  r_memset (seq, 0xff, sizeof (seq));
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        r_test_dtls_versions[__i]), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((buf = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_assert_cmpuint (r_buffer_fill (buf, R_DTLS_RECORD_HDR_SIZE - 8, seq, sizeof (seq)), ==, sizeof (seq));
  r_test_tls_deliver_buffer (fixture, TRUE, buf);
  r_buffer_unref (buf);
  r_assert_cmpptr ((buf = r_queue_peek (&fixture->srv_out)), !=, NULL);
  r_assert_cmpuint (r_buffer_extract (buf, 0, hdr, sizeof (hdr)), ==, sizeof (hdr));
  r_assert_cmpuint (r_load_be64 (hdr + 3), ==, 0);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_test_tls_assert_works (fixture);
}
RTEST_END;

static const struct {
  RTLSVersion min, version;     /* of the client */
  int extra;                    /* in its length */
  rboolean late;                /* the server has answered */
} r_test_dtls_bad_requests[] = {
  { R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_2, 1, FALSE },
  { R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_2, -1, FALSE },
  { R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_2, 0, TRUE },
  { R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_3, 1, FALSE },
  { R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_3, 0, TRUE },
  { R_TLS_VERSION_DTLS_1_3, R_TLS_VERSION_DTLS_1_3, 0, FALSE },
};

/* Anyone can send one, so it is dropped if it is too short or too long for its cookie, if the
 * client only has 1.3, or if the server has answered already. */
RTEST_LOOP_F (rtlsclient, dtls12_bad_hello_verify_request, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_bad_requests))
{
  static const ruint8 cookie[] = { 1, 2, 3, 4 };
  RBuffer * buf;

  r_assert_cmpint (r_tls_client_set_version_range (fixture->client,
        r_test_dtls_bad_requests[__i].min, r_test_dtls_bad_requests[__i].version), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        r_test_dtls_bad_requests[__i].version), ==, R_TLS_ERROR_OK);
  if (r_test_dtls_bad_requests[__i].late) {
    r_test_tls_relay (fixture, TRUE);
    r_assert_cmpptr ((buf = r_queue_pop (&fixture->srv_out)), !=, NULL);
    r_test_tls_deliver_buffer (fixture, FALSE, buf);
    r_buffer_unref (buf);
  }
  r_queue_clear (&fixture->cli_out, r_buffer_unref);

  r_test_dtls_hello_verify (fixture, 0, 0, cookie, sizeof (cookie), r_test_dtls_bad_requests[__i].extra);
  r_assert (!fixture->cli_error);
  r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, 0);
  r_test_tls_wait (fixture, 2 * R_SECOND);          /* what was taken off the queue comes again */
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_test_tls_assert_works (fixture);
}
RTEST_END;

static const struct { ruint8 off, size; } r_test_dtls_request_pieces[] = { { 0, 0 }, { 0, 3 }, { 3, 4 } };

/* Anyone can send a piece of one, and that doesn't end the handshake. */
RTEST_LOOP_F (rtlsclient, dtls_hello_verify_request_piece, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_versions) * R_N_ELEMENTS (r_test_dtls_request_pieces))
{
  static const ruint8 body[] = { 0xfe, 0xff, 4, 1, 2, 3, 4 };
  ruint8 rec[R_DTLS_RECORD_HDR_SIZE + R_DTLS_HS_HDR_SIZE + sizeof (body)];
  rsize left = __i, hdrlen;
  RTLSVersion version = R_TEST_PICK (&left, r_test_dtls_versions);
  ruint8 off = r_test_dtls_request_pieces[left].off, size = r_test_dtls_request_pieces[left].size;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_dtls_write_handshake (rec, sizeof (rec), &hdrlen, R_TLS_VERSION_DTLS_1_0,
        R_TLS_HANDSHAKE_TYPE_HELLO_VERIFY_REQUEST, sizeof (body), 0, 0, 0, off, size), ==, R_TLS_ERROR_OK);
  r_store_be16 (rec + R_DTLS_RECORD_HDR_SIZE - 2, (ruint16) (R_DTLS_HS_HDR_SIZE + size));
  r_memcpy (rec + hdrlen, body + off, size);
  r_assert (r_test_tls_deliver (fixture, FALSE, rec, hdrlen + size));
  r_assert (!fixture->cli_error);
  r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, 1);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* Put the plaintext DTLS handshake messages in the queue in fragments of no more than @max
 * bytes, one for each @step bytes. */
static void
r_test_dtls_fragment (RQueue * q, rsize max, rsize step)
{
  ruint8 rec[R_DTLS_RECORD_HDR_SIZE + R_DTLS_HS_HDR_SIZE + 512];
  ruint8 * hs = rec + R_DTLS_RECORD_HDR_SIZE;
  rsize count;

  r_assert_cmpuint (max, <=, 512);
  for (count = r_queue_size (q); count > 0; count--) {
    RMemMapInfo info = R_MEM_MAP_INFO_INIT;
    RBuffer * buf = r_queue_pop (q);
    rsize off = 0, n, len;

    r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));
    if (info.data[0] != R_TLS_CONTENT_TYPE_HANDSHAKE || r_load_be16 (info.data + 3) != 0) {
      r_buffer_unmap (buf, &info);
      r_queue_push (q, buf);
      continue;
    }
    len = info.size - R_DTLS_RECORD_HDR_SIZE - R_DTLS_HS_HDR_SIZE;
    do {
      n = MIN (max, len - off);
      r_memcpy (rec, info.data, R_DTLS_RECORD_HDR_SIZE + R_DTLS_HS_HDR_SIZE);
      r_store_be16 (rec + R_DTLS_RECORD_HDR_SIZE - 2, (ruint16) (R_DTLS_HS_HDR_SIZE + n));
      hs[6] = 0;
      r_store_be16 (hs + 7, (ruint16) off);
      hs[9] = 0;
      r_store_be16 (hs + 10, (ruint16) n);
      r_memcpy (hs + R_DTLS_HS_HDR_SIZE, info.data + R_DTLS_RECORD_HDR_SIZE + R_DTLS_HS_HDR_SIZE + off, n);
      r_queue_push (q, r_buffer_new_dup (rec, R_DTLS_RECORD_HDR_SIZE + R_DTLS_HS_HDR_SIZE + n));
      off += step;
    } while (off + max < len + step);
    r_buffer_unmap (buf, &info);
    r_buffer_unref (buf);
  }
}

typedef enum {
  R_TEST_DTLS_IN_ORDER,
  R_TEST_DTLS_REVERSED,
  R_TEST_DTLS_EVEN_FIRST,
  R_TEST_DTLS_TWICE,
  R_TEST_DTLS_ORDERS,
} RTestDtlsOrder;

/* Bring over what one end has sent in another order. 1.3 can't do anything with what
 * comes before its keys, so that stays behind the plaintext. */
static void
r_test_dtls_relay_order (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, rboolean server,
    RTestDtlsOrder order)
{
  RBuffer * bufs[128];
  rsize count = 0, first = 0, i;

  while ((bufs[count] = r_queue_pop (server ? &fixture->cli_out : &fixture->srv_out)) != NULL) {
    ruint8 ct = 0;
    r_buffer_extract (bufs[count], 0, &ct, 1);
    first += !r_dtls13_is_unified_hdr (ct);
    r_assert_cmpuint (++count, <, R_N_ELEMENTS (bufs));
  }

  for (i = 0; i < first; i++)
    r_test_tls_deliver_buffer (fixture, server, bufs[order == R_TEST_DTLS_REVERSED ? first - 1 - i :
        order != R_TEST_DTLS_EVEN_FIRST ? i : 2 * i < first ? 2 * i : 2 * (i - (first + 1) / 2) + 1]);
  for (i = order == R_TEST_DTLS_TWICE ? 0 : first; i < count; i++)
    r_test_tls_deliver_buffer (fixture, server, bufs[i]);
  for (i = 0; i < count; i++)
    r_buffer_unref (bufs[i]);
}

static const struct { rsize max, step; } r_test_dtls_frags[] = { { 512, 512 }, { 100, 100 }, { 150, 90 } };

/* Handshake messages can come in fragments, out of order and more than once, and
 * fragments can overlap (RFC 6347 4.2.2, 4.2.3, RFC 9147 5.5). A ChangeCipherSpec or
 * a Finished can come ahead of them. */
RTEST_LOOP_F (rtlsclient, dtls_reordered_fragments, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_versions) * R_N_ELEMENTS (r_test_on_off) * R_N_ELEMENTS (r_test_dtls_frags) * R_TEST_DTLS_ORDERS)
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_dtls_versions);
  rboolean mutual = R_TEST_PICK (&left, r_test_on_off);
  rsize i, f = r_test_pick_index (&left, R_N_ELEMENTS (r_test_dtls_frags));
  RTestDtlsOrder order = (RTestDtlsOrder) left;

  if (mutual) {
    r_test_tls_set_client_cert (fixture, testcertpem, testpkpem);
    r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
          R_TLS_CLIENT_CERT_MODE_REQUIRE), ==, R_TLS_ERROR_OK);
  }
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version), ==, R_TLS_ERROR_OK);

  for (i = 0; i < 6 && !(fixture->cli_hs_done && fixture->srv_hs_done); i++) {
    r_test_dtls_fragment (i % 2 == 0 ? &fixture->cli_out : &fixture->srv_out, r_test_dtls_frags[f].max, r_test_dtls_frags[f].step);
    r_test_dtls_relay_order (fixture, i % 2 == 0, order);
  }
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert_cmpuint (i, <=, version == R_TLS_VERSION_DTLS_1_2 ? 4 : 3);
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* The end that is done first can send data right away, which has to wait for the other one
 * to have its Finished (RFC 6347 4.2.4). */
RTEST_F (rtlsclient, dtls12_appdata_before_finished, RTEST_FAST)
{
  static const ruint8 data[] = { 'e', 'a', 'r', 'l', 'y' };
  RBuffer * app, * bufs[3];
  rsize i;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_DTLS_1_2), ==, R_TLS_ERROR_OK);
  r_test_tls_relay (fixture, TRUE);
  r_test_tls_relay (fixture, FALSE);
  r_test_tls_relay (fixture, TRUE);
  r_assert (fixture->srv_hs_done);

  r_assert_cmpptr ((app = r_buffer_new_dup (data, sizeof (data))), !=, NULL);
  r_assert (r_tls_server_send_appdata (fixture->server, app));
  r_buffer_unref (app);
  r_assert_cmpuint (r_queue_size (&fixture->srv_out), ==, R_N_ELEMENTS (bufs));
  for (i = 0; i < R_N_ELEMENTS (bufs); i++)
    bufs[i] = r_queue_pop (&fixture->srv_out);

  r_test_tls_deliver_buffer (fixture, FALSE, bufs[0]);      /* ChangeCipherSpec */
  r_test_tls_deliver_buffer (fixture, FALSE, bufs[2]);
  r_assert_cmpuint (r_queue_size (&fixture->cli_app), ==, 0);
  r_test_tls_deliver_buffer (fixture, FALSE, bufs[1]);
  r_assert (fixture->cli_hs_done);
  r_test_tls_assert_appdata (&fixture->cli_app, data, sizeof (data));
  for (i = 0; i < R_N_ELEMENTS (bufs); i++)
    r_buffer_unref (bufs[i]);
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* What comes in the clear doesn't count as a message that has to come under the keys, nor
 * does it take the place of that. */
RTEST_LOOP_F (rtlsclient, dtls_plaintext_ahead, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_versions) * R_N_ELEMENTS (r_test_tls_ends))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_dtls_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  ruint8 rec[R_DTLS_RECORD_HDR_SIZE + R_DTLS_HS_HDR_SIZE + 12];
  RBuffer * buf;
  rsize hdrlen;
  ruint16 seq;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version), ==, R_TLS_ERROR_OK);

  if (version == R_TLS_VERSION_DTLS_1_2) {
    r_test_tls_relay (fixture, TRUE);
    if (!server) {
      r_test_tls_relay (fixture, FALSE);
      r_test_tls_relay (fixture, TRUE);
    }
  } else if (!server) {
    r_test_tls_relay (fixture, TRUE);
  } else {
    r_test_dtls_fragment (&fixture->cli_out, 100, 100);
    r_assert_cmpptr ((buf = r_queue_pop (&fixture->cli_out)), !=, NULL);
    r_test_tls_deliver_buffer (fixture, TRUE, buf);
    r_queue_push (&fixture->cli_out, buf);
  }

  /* Each of the messages that can be next. */
  for (seq = 1; seq < 8; seq++) {
    r_assert_cmpint (r_dtls_write_handshake (rec, sizeof (rec), &hdrlen, R_TLS_VERSION_DTLS_1_2,
          R_TLS_HANDSHAKE_TYPE_FINISHED, 12, 0, 100 + seq, seq, 0, 12), ==, R_TLS_ERROR_OK);
    r_memset (rec + hdrlen, 0xa5, 12);
    if (version == R_TLS_VERSION_DTLS_1_2 && seq < (server ? 2 : 4))
      continue;     /* that one does come in the clear */
    r_assert_cmpptr ((buf = r_buffer_new_dup (rec, sizeof (rec))), !=, NULL);
    r_test_tls_deliver_buffer (fixture, server, buf);
    r_buffer_unref (buf);
  }

  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* Put the plaintext handshake messages at the head of the queue in records that hold no
 * more than @max bytes of them, whatever message those are from. */
static void
r_test_tls_split_records (RQueue * q, rsize max)
{
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RQueue rest = R_QUEUE_INIT;
  ruint8 rec[R_TLS_RECORD_HDR_SIZE + 512];
  RBuffer * buf;
  rsize off, n;

  if (r_test_tls_pack_records (q, R_TLS_VERSION_TLS_1_2) == 0)
    return;
  buf = r_queue_pop (q);
  while (!r_queue_is_empty (q))
    r_queue_push (&rest, r_queue_pop (q));

  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));
  r_memcpy (rec, info.data, R_TLS_RECORD_HDR_SIZE);
  for (off = R_TLS_RECORD_HDR_SIZE; off < info.size; off += n) {
    n = MIN (max, info.size - off);
    r_store_be16 (rec + R_TLS_RECORD_HDR_SIZE - 2, (ruint16) n);
    r_memcpy (rec + R_TLS_RECORD_HDR_SIZE, info.data + off, n);
    r_queue_push (q, r_buffer_new_dup (rec, R_TLS_RECORD_HDR_SIZE + n));
  }
  r_buffer_unmap (buf, &info);
  r_buffer_unref (buf);
  while ((buf = r_queue_pop (&rest)) != NULL)
    r_queue_push (q, buf);
}

static const rsize r_test_tls_splits[] = { 1, 2, 3, 4, 5, 7, 100, 512 };

/* A handshake message can go on in the next record (RFC 5246, section 6.2.1). */
RTEST_LOOP_F (rtlsclient, tls_split_messages, RTEST_FAST, 0, R_N_ELEMENTS (r_test_stream_versions) * R_N_ELEMENTS (r_test_tls_splits))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_stream_versions);
  ruint i;

  r_test_tls_set_client_cert (fixture, testcertpem, testpkpem);
  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        R_TLS_CLIENT_CERT_MODE_REQUIRE), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version),
      ==, R_TLS_ERROR_OK);

  for (i = 0; !r_queue_is_empty (&fixture->cli_out) && i < 8; i++) {
    r_test_tls_split_records (&fixture->cli_out, r_test_tls_splits[left]);
    r_test_tls_relay (fixture, TRUE);
    r_test_tls_split_records (&fixture->srv_out, r_test_tls_splits[left]);
    r_test_tls_relay (fixture, FALSE);
  }

  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), !=, NULL);
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* The same for those that are protected, on their own or packed. */
RTEST_LOOP_F (rtlsclient, tls13_split_flight, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends) * R_N_ELEMENTS (r_test_on_off) * R_N_ELEMENTS (r_test_tls_splits))
{
  rsize left = __i;
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  rboolean pack = R_TEST_PICK (&left, r_test_on_off);
  RTestTls13Peer peer;
  RBuffer * ch;

  if (!server) {
    ch = r_test_tls13_peer_start (fixture, &peer, R_TLS_VERSION_TLS_1_3);
    peer.pack = pack;
    peer.split = r_test_tls_splits[left];
    r_test_tls13_peer_answer (fixture, &peer, ch);
    r_test_tls13_peer_finish (fixture, &peer);
    r_buffer_unref (ch);
  } else {
    r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
          R_TLS_CLIENT_CERT_MODE_REQUEST), ==, R_TLS_ERROR_OK);
    r_test_tls13_peer_connect (fixture, &peer, R_TLS_VERSION_TLS_1_3);
    peer.pack = pack;
    peer.split = r_test_tls_splits[left];
    r_test_tls13_peer_send_certificate (fixture, &peer, testcertpem_ecdsa, NULL, 0);
    r_test_tls13_peer_send_certificate_verify (fixture, &peer, testpkpem_ecdsa,
        R_TLS_SIGN_SCHEME_ECDSA_SECP256R1_SHA256);
    r_test_tls13_peer_send_finished (fixture, &peer);
    r_assert (!fixture->srv_error);
    r_assert (fixture->srv_hs_done);
    r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), !=, NULL);
  }
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

static const ruint8 r_test_tls_interruptions[][6] = {
  { R_TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0, 1, 1 },
  { R_TLS_CONTENT_TYPE_APPLICATION_DATA, 0x03, 0x03, 0, 1, 1 },
};
static const rsize r_test_tls_interrupted_splits[] = { 1, 4, 100 };

/* Nothing else can come between the records of a message (RFC 8446, section 5.1). */
RTEST_LOOP_F (rtlsclient, tls_interrupted_message, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends) * R_N_ELEMENTS (r_test_tls_interruptions) * R_N_ELEMENTS (r_test_tls_interrupted_splits))
{
  rsize left = __i;
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  const ruint8 * other = R_TEST_PICK (&left, r_test_tls_interruptions);
  RQueue * q = server ? &fixture->cli_out : &fixture->srv_out;
  RBuffer * buf;
  rsize i;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);
  if (!server)
    r_test_tls_relay (fixture, TRUE);
  r_test_tls_split_records (q, r_test_tls_interrupted_splits[left]);
  for (i = 0; i < 2; i++) {
    r_assert_cmpptr ((buf = r_queue_pop (q)), !=, NULL);
    r_test_tls_deliver_buffer (fixture, server, buf);
    r_buffer_unref (buf);
  }
  r_assert (!fixture->srv_error && !fixture->cli_error);

  r_test_tls_deliver (fixture, server, other, sizeof (r_test_tls_interruptions[0]));
  r_assert (server ? fixture->srv_error : fixture->cli_error);
  r_assert_cmpint (server ? fixture->srv_alert : fixture->cli_alert, ==,
      R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE);
}
RTEST_END;

static const struct { ruint8 first[4], next[2]; rsize nfirst, nnext; RTLSContentType type; } r_test_tls13_split_updates[] = {
  { { R_TLS_HANDSHAKE_TYPE_KEY_UPDATE, 0, 0, 1 }, { 0 }, 4, 1, R_TLS_CONTENT_TYPE_HANDSHAKE },
  { { R_TLS_HANDSHAKE_TYPE_KEY_UPDATE, 0, 0 }, { 1, 0 }, 3, 2, R_TLS_CONTENT_TYPE_HANDSHAKE },
  { { R_TLS_HANDSHAKE_TYPE_KEY_UPDATE, 0, 0, 1 }, { 0 }, 4, 1, R_TLS_CONTENT_TYPE_APPLICATION_DATA },
  { { R_TLS_HANDSHAKE_TYPE_KEY_UPDATE, 0, 0 }, { 1, 0 }, 3, 2, R_TLS_CONTENT_TYPE_APPLICATION_DATA },
};

/* Not even data that is properly encrypted. */
RTEST_LOOP_F (rtlsclient, tls13_interrupted_key_update, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends) * R_N_ELEMENTS (r_test_tls13_split_updates))
{
  rsize left = __i;
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  rboolean ok = r_test_tls13_split_updates[left].type == R_TLS_CONTENT_TYPE_HANDSHAKE;
  RTestTls13Peer peer;
  RBuffer * buf;

  if (server) {
    r_test_tls13_peer_connect (fixture, &peer, R_TLS_VERSION_TLS_1_3);
    r_test_tls13_peer_done (fixture, &peer);
  } else {
    buf = r_test_tls13_peer_start (fixture, &peer, R_TLS_VERSION_TLS_1_3);
    r_test_tls13_peer_answer (fixture, &peer, buf);
    r_buffer_unref (buf);
    r_test_tls13_peer_finish (fixture, &peer);
  }

  r_test_tls13_peer_send_content (fixture, &peer, R_TLS_CONTENT_TYPE_HANDSHAKE,
      r_test_tls13_split_updates[left].first, r_test_tls13_split_updates[left].nfirst);
  r_assert (!fixture->srv_error && !fixture->cli_error);
  r_test_tls13_peer_send_content (fixture, &peer, r_test_tls13_split_updates[left].type,
      r_test_tls13_split_updates[left].next, r_test_tls13_split_updates[left].nnext);
  r_assert_cmpint (server ? fixture->srv_error : fixture->cli_error, ==, !ok);
  if (!ok)
    r_assert_cmpint (server ? fixture->srv_alert : fixture->cli_alert, ==, R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE);
  r_assert (r_queue_is_empty (server ? &fixture->srv_app : &fixture->cli_app));
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* One that says that it is long isn't believed at any length. */
RTEST_LOOP_F (rtlsclient, tls_oversize_message, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends) * R_N_ELEMENTS (r_test_on_off))
{
  ruint8 rec[] = { R_TLS_CONTENT_TYPE_HANDSHAKE, 0x03, 0x03, 0, 5, 0, 0x02, 0, 0, 0 };
  rsize left = __i;
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  rboolean over = R_TEST_PICK (&left, r_test_on_off);

  rec[5] = server ? R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO : R_TLS_HANDSHAKE_TYPE_SERVER_HELLO;
  rec[8] = over ? 1 : 0;
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);
  r_test_tls_deliver (fixture, server, rec, sizeof (rec));
  r_assert_cmpint (server ? fixture->srv_error : fixture->cli_error, ==, over);
  if (over)
    r_assert_cmpint (server ? fixture->srv_alert : fixture->cli_alert, ==, R_TLS_ALERT_TYPE_DECODE_ERROR);
}
RTEST_END;

/* SRTP is negotiated with DTLS, and with nothing else. */
RTEST_LOOP_F (rtlsclient, use_srtp, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions))
{
  RSRTPCipherSuite expected = r_tls_version_is_dtls (r_test_tls_versions[__i]) ?
      R_SRTP_CS_AES_128_CM_HMAC_SHA1_80 : R_SRTP_CS_NONE;

  r_assert_cmphex (r_tls_client_get_dtls_srtp_profile (fixture->client), ==, R_SRTP_CS_NONE);
  r_assert_cmphex (r_tls_server_get_dtls_srtp_profile (fixture->server), ==, R_SRTP_CS_NONE);
  r_test_tls_connect (fixture, r_test_tls_versions[__i]);
  r_assert_cmphex (r_tls_client_get_dtls_srtp_profile (fixture->client), ==, expected);
  r_assert_cmphex (r_tls_server_get_dtls_srtp_profile (fixture->server), ==, expected);
}
RTEST_END;

/* A record that isn't protected, as anyone who can reach the socket can send it. */
typedef struct {
  RTLSContentType ct;
  ruint8 body[8];
  rsize size;
} RTestTlsForged;

static const RTestTlsForged r_test_tls_forged[] = {
  { R_TLS_CONTENT_TYPE_ALERT, { R_TLS_ALERT_LEVEL_FATAL, R_TLS_ALERT_TYPE_HANDSHAKE_FAILURE }, 2 },
  { R_TLS_CONTENT_TYPE_HANDSHAKE,
    { R_TLS_HANDSHAKE_TYPE_KEY_UPDATE, 0, 0, 1, R_TLS_KEY_UPDATE_REQUESTED }, 5 },
  { R_TLS_CONTENT_TYPE_ALERT, { R_TLS_ALERT_LEVEL_WARNING, R_TLS_ALERT_TYPE_CLOSE_NOTIFY }, 2 },
  { R_TLS_CONTENT_TYPE_APPLICATION_DATA, { 'f', 'o', 'r', 'g', 'e', 'd' }, 6 },
};

static void
r_test_tls_forge (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, rboolean server,
    RTLSVersion version, ruint16 epoch, const RTestTlsForged * forged)
{
  rboolean dtls = r_tls_version_is_dtls (version);
  rsize hdr = R_TEST_TLS_HS (version), size = forged->size;
  ruint8 rec[64] = { 0 };
  ruint8 msgseq, n = 1;

  rec[0] = (ruint8) forged->ct;
  r_store_be16 (rec + 1, dtls ? R_TLS_VERSION_DTLS_1_2 : R_TLS_VERSION_TLS_1_2);
  if (dtls)
    r_store_be16 (rec + 3, epoch);
  r_memcpy (rec + hdr, forged->body, size);
  if (dtls && forged->ct == R_TLS_CONTENT_TYPE_HANDSHAKE) {
    /* It takes a few tries to hit the message_seq that comes next. */
    n = 16;
    rec[hdr + 12] = rec[hdr + 4];
    rec[hdr + 4] = 0;
    rec[hdr + 11] = 1;                      /* fragment_length */
    size += 8;
  }
  r_store_be16 (rec + hdr - 2, (ruint16) size);
  for (msgseq = 0; msgseq < n; msgseq++) {
    if (n > 1)
      rec[hdr + 5] = msgseq;
    r_test_tls_deliver (fixture, server, rec, hdr + size);
  }
}

/* What comes in the clear after the handshake is not from the peer. TLS has to give up
 * (RFC 8446, section 5), DTLS drops it (RFC 9147, section 4.5.2). */
RTEST_LOOP_F (rtlsclient, tls13_forged_record, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls_ends) * R_N_ELEMENTS (r_test_tls_forged))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  const RTestTlsForged * forged = &r_test_tls_forged[left];
  RQueue * out = server ? &fixture->srv_out : &fixture->cli_out;

  r_test_tls_connect (fixture, version);
  r_test_tls_forge (fixture, server, version, 0, forged);
  if (r_tls_version_is_dtls (version)) {
    r_test_tls_forge (fixture, server, version, 3, forged);
    r_assert (r_queue_is_empty (out));
    r_test_tls_assert_works (fixture);
  } else {
    r_assert (!fixture->srv_closed && !fixture->cli_closed);
    r_assert (r_queue_is_empty (&fixture->srv_app) && r_queue_is_empty (&fixture->cli_app));
    r_assert (server ? fixture->srv_error : fixture->cli_error);
    /* What says that it is protected just doesn't decrypt. */
    r_assert_cmpint (server ? fixture->srv_alert : fixture->cli_alert, ==,
        forged->ct == R_TLS_CONTENT_TYPE_APPLICATION_DATA ? R_TLS_ALERT_TYPE_BAD_RECORD_MAC :
        R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE);
    r_test_tls_forge (fixture, server, version, 0, forged);
    r_assert_cmpuint (r_queue_size (out), ==, 1);
  }
}
RTEST_END;

static const ruint16 r_test_dtls12_bad_epochs[] = { 0, 7 };

/* In DTLS 1.2 a record in the clear names an epoch from before the keys, or one that
 * there are no keys for (RFC 6347, section 4.1). */
RTEST_LOOP_F (rtlsclient, dtls12_forged_record, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls12_bad_epochs) * R_N_ELEMENTS (r_test_tls_ends) * R_N_ELEMENTS (r_test_tls_forged))
{
  rsize left = __i;
  ruint16 epoch = R_TEST_PICK (&left, r_test_dtls12_bad_epochs);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);

  r_test_tls_connect (fixture, R_TLS_VERSION_DTLS_1_2);
  r_test_tls_forge (fixture, server, R_TLS_VERSION_DTLS_1_2, epoch, &r_test_tls_forged[left]);
  r_assert (r_queue_is_empty (server ? &fixture->srv_out : &fixture->cli_out));
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* What can't be part of a handshake, and records of an epoch that has no keys. */
static const struct { ruint16 epoch; RTestTlsForged forged; } r_test_dtls_strays[] = {
  { 0, { R_TLS_CONTENT_TYPE_HEARTBEAT, { 1, 0, 1, 'x' }, 4 } },
  { 0, { R_TLS_CONTENT_TYPE_APPLICATION_DATA, { 'x' }, 1 } },
  { 0, { (RTLSContentType) 99, { 'x' }, 1 } },
  { 5, { R_TLS_CONTENT_TYPE_HANDSHAKE, { R_TLS_HANDSHAKE_TYPE_SERVER_HELLO, 0, 0, 1, 0 }, 5 } },
  { 5, { R_TLS_CONTENT_TYPE_ALERT, { R_TLS_ALERT_LEVEL_FATAL, R_TLS_ALERT_TYPE_HANDSHAKE_FAILURE }, 2 } },
};

/* A handshake over DTLS goes on when such a record comes ahead of any of its own. */
RTEST_LOOP_F (rtlsclient, dtls_stray_record_in_handshake, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_versions) * R_N_ELEMENTS (r_test_on_off) * R_N_ELEMENTS (r_test_dtls_strays))
{
  rsize left = __i, i = 0;
  RTLSVersion version = R_TEST_PICK (&left, r_test_dtls_versions);
  RBuffer * buf;

  if (R_TEST_PICK (&left, r_test_on_off))
    r_assert_cmpint (r_tls_server_set_key_share_group (fixture->server,
          R_TLS_SUPPORTED_GROUP_X25519), ==, R_TLS_ERROR_OK);     /* for a HelloRetryRequest in 1.3 */

  r_test_tls_set_client_cert (fixture, testcertpem, testpkpem);
  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server, R_TLS_CLIENT_CERT_MODE_REQUEST), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((buf = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_test_tls_deliver_buffer (fixture, TRUE, buf);
  r_buffer_unref (buf);

  while (!r_queue_is_empty (&fixture->srv_out) || !r_queue_is_empty (&fixture->cli_out)) {
    rboolean server = r_test_tls_ends[i];

    while ((buf = r_queue_pop (server ? &fixture->cli_out : &fixture->srv_out)) != NULL) {
      r_test_tls_forge (fixture, server, version, r_test_dtls_strays[left].epoch, &r_test_dtls_strays[left].forged);
      r_assert (!fixture->srv_error && !fixture->cli_error);
      r_test_tls_deliver_buffer (fixture, server, buf);
      r_buffer_unref (buf);
    }
    i = (i + 1) % R_N_ELEMENTS (r_test_tls_ends);
  }
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* A DTLS record has no place in a TLS session, nor the other way around. */
RTEST_LOOP_F (rtlsclient, tls_forged_record_of_other_transport, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions) * R_N_ELEMENTS (r_test_tls_ends) * R_N_ELEMENTS (r_test_tls_forged))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  const RTestTlsForged * forged = &r_test_tls_forged[left];

  r_test_tls_connect (fixture, version);
  if (r_tls_version_is_dtls (version)) {
    r_test_tls_forge (fixture, server, R_TLS_VERSION_TLS_1_2, 0, forged);
    r_assert (r_queue_is_empty (server ? &fixture->srv_out : &fixture->cli_out));
    r_test_tls_assert_works (fixture);
  } else {
    r_test_tls_forge (fixture, server, R_TLS_VERSION_DTLS_1_2, 7, forged);
    r_assert (!fixture->srv_closed && !fixture->cli_closed);
    r_assert (r_queue_is_empty (&fixture->srv_app) && r_queue_is_empty (&fixture->cli_app));
    r_assert (server ? fixture->srv_error : fixture->cli_error);
    if (version == R_TLS_VERSION_TLS_1_2)
      r_assert_cmpint (server ? fixture->srv_alert : fixture->cli_alert, ==,
          R_TLS_ALERT_TYPE_PROTOCOL_VERSION);
  }
}
RTEST_END;

static const struct { ruint8 data[20]; rsize size; rboolean cut; } r_test_dtls_garbage[] = {
  { { 0xff, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0 }, 14, FALSE },    /* no such type */
  { { R_TLS_CONTENT_TYPE_ACK, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2, 0, 0 }, 15, FALSE },
  { { R_TLS_CONTENT_TYPE_ALERT, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2, 2, 40 }, 15, FALSE },    /* no such version */
  { { R_TLS_CONTENT_TYPE_ALERT, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 1, 0x3f, 0xff, 2, 40 }, 15, TRUE },
  { { R_TLS_CONTENT_TYPE_APPLICATION_DATA, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, 1, 0xff, 0xff }, 13, FALSE },
  { { R_TLS_CONTENT_TYPE_ALERT, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0 }, 9, TRUE },
  { { R_TLS_CONTENT_TYPE_ALERT }, 1, TRUE },
  { { 0x2f, 0x00, 0x01, 0x3f, 0xff, 0 }, 6, TRUE },
  /* Records of TLS. */
  { { R_TLS_CONTENT_TYPE_ALERT, 3, 3, 0, 2, 2, 40 }, 7, TRUE },
  { { R_TLS_CONTENT_TYPE_ALERT, 3, 3, 0, 2, 1, 0 }, 7, TRUE },
  { { R_TLS_CONTENT_TYPE_HANDSHAKE, 3, 1, 0, 4, R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO, 0, 0, 0 }, 9, TRUE },
  { { R_TLS_CONTENT_TYPE_HANDSHAKE, 3, 3, 0, 0 }, 5, TRUE },
  { { R_TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC, 3, 3, 0, 1, 1 }, 6, TRUE },
  { { R_TLS_CONTENT_TYPE_APPLICATION_DATA, 3, 3, 0, 5, 1, 2, 3, 4, 5 }, 10, TRUE },
};

/* A datagram that isn't made of records is dropped, and so is one that stops short: the
 * next doesn't continue it (RFC 6347, section 4.1.1). What came before it is good. */
RTEST_LOOP_F (rtlsclient, dtls_garbage, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_versions) * R_N_ELEMENTS (r_test_tls_ends) * R_N_ELEMENTS (r_test_dtls_garbage))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_dtls_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  const ruint8 * data = r_test_dtls_garbage[left].data;
  rsize size = r_test_dtls_garbage[left].size;
  RQueue * out = server ? &fixture->srv_out : &fixture->cli_out;
  RBuffer * buf, * rest;

  r_test_tls_connect (fixture, version);
  r_assert_cmpint (r_test_tls_deliver (fixture, server, data, size), ==, r_test_dtls_garbage[left].cut);
  r_assert (r_queue_is_empty (out));
  r_test_tls_assert_works (fixture);

  /* The answer to a close_notify doesn't wait for the next datagram. */
  r_assert (server ? r_tls_client_close (fixture->client) : r_tls_server_close (fixture->server));
  r_assert_cmpptr ((buf = r_queue_pop (server ? &fixture->cli_out : &fixture->srv_out)), !=, NULL);
  r_assert_cmpptr ((rest = r_buffer_new_dup (data, size)), !=, NULL);
  r_assert (r_buffer_append_mem_from_buffer (buf, rest));
  r_buffer_unref (rest);
  r_assert_cmpint (r_test_tls_deliver_buffer (fixture, server, buf), ==, r_test_dtls_garbage[left].cut);
  r_buffer_unref (buf);
  r_assert (server ? fixture->srv_closed : fixture->cli_closed);
  r_assert_cmpuint (r_queue_size (out), ==, 1);
}
RTEST_END;

/* Nor does it matter to a server that hasn't got anything else yet, if it knows that it
 * has datagrams. */
RTEST_LOOP_F (rtlsclient, dtls_garbage_before_hello, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_versions) * R_N_ELEMENTS (r_test_dtls_garbage))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_dtls_versions);

  r_assert_cmpint (r_tls_server_set_version_range (fixture->server,
        R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_test_tls_deliver (fixture, TRUE, r_test_dtls_garbage[left].data,
        r_test_dtls_garbage[left].size), ==, r_test_dtls_garbage[left].cut);
  r_assert (r_queue_is_empty (&fixture->srv_out) && !fixture->srv_error);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_test_tls_assert_works (fixture);
}
RTEST_END;

RTEST_F (rtlsclient, dtls_range_tls_client, RTEST_FAST)
{
  r_assert_cmpint (r_tls_server_set_version_range (fixture->server,
        R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, R_TLS_VERSION_TLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert_cmphex (r_tls_server_get_version (fixture->server), ==, 0);
  r_assert (!fixture->srv_error && !fixture->srv_hs_done);
}
RTEST_END;

static const rsize r_test_dtls_runts[] = { 1, 6 };

/* The server learns from the ClientHello that it has datagrams, and until then can't tell
 * one that was cut short from the start of a TLS record. */
RTEST_LOOP_F (rtlsclient, dtls_runt_before_hello, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_versions) * R_N_ELEMENTS (r_test_dtls_runts))
{
  static const ruint8 runt[] = { R_TLS_CONTENT_TYPE_HANDSHAKE, 0x03, 0x03, 0x3f, 0xff, 0x01 };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_dtls_versions);

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert (r_test_tls_deliver (fixture, TRUE, runt, r_test_dtls_runts[left]));
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        version), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->srv_hs_done && fixture->cli_hs_done);
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* Deliver all that one end has sent in pieces of that size. */
static rboolean
r_test_tls_deliver_pieces (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, rboolean server, rsize size)
{
  ruint8 * data;
  rsize off, all;
  RBuffer * buf;

  if ((buf = r_test_tls_queue_agg (server ? &fixture->cli_out : &fixture->srv_out)) == NULL)
    return FALSE;
  r_assert_cmpptr ((data = r_buffer_extract_dup (buf, 0, -1, &all)), !=, NULL);
  r_buffer_unref (buf);
  for (off = 0; off < all; off += size)
    r_assert (r_test_tls_deliver (fixture, server, data + off, MIN (size, all - off)));
  r_free (data);
  return TRUE;
}

static const rsize r_test_tls_pieces[] = { 1, 4, 5, 6, 100, 1448 };

/* TLS runs over a stream, which has no regard for where a record ends. */
RTEST_LOOP_F (rtlsclient, tls_records_in_pieces, RTEST_FAST, 0, R_N_ELEMENTS (r_test_stream_versions) * R_N_ELEMENTS (r_test_tls_pieces))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_stream_versions);
  rsize i, size = r_test_tls_pieces[left];
  ruint8 data[5000];
  RBuffer * app;

  for (i = 0; i < sizeof (data); i++)
    data[i] = (ruint8) (i * 7 + i / 256);
  r_assert_cmpptr ((app = r_buffer_new_dup (data, sizeof (data))), !=, NULL);

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        version), ==, R_TLS_ERROR_OK);
  while (r_test_tls_deliver_pieces (fixture, TRUE, size) || r_test_tls_deliver_pieces (fixture, FALSE, size))
    ;
  r_assert (fixture->srv_hs_done && fixture->cli_hs_done);

  for (i = 0; i < 2; i++) {
    r_assert (r_tls_client_send_appdata (fixture->client, app));
    r_assert (r_tls_server_send_appdata (fixture->server, app));
  }
  r_assert (r_test_tls_deliver_pieces (fixture, TRUE, size));
  r_assert (r_test_tls_deliver_pieces (fixture, FALSE, size));
  for (i = 0; i < 2; i++) {
    RQueue * q = i == 0 ? &fixture->srv_app : &fixture->cli_app;
    RBuffer * first = r_queue_pop (q);
    r_assert_cmpuint (r_queue_size (q), ==, 1);
    r_assert_cmpint (r_buffer_memcmp (first, 0, data, sizeof (data)), ==, 0);
    r_buffer_unref (first);
    r_test_tls_assert_appdata (q, data, sizeof (data));
  }
  r_buffer_unref (app);
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* A cipher suite for every kind of record protection. */
static const struct { RTLSVersion version; RTLSCipherSuite cs; } r_test_tls_kinds[] = {
  { R_TLS_VERSION_TLS_1_2, R_TLS_CS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 },
  { R_TLS_VERSION_TLS_1_2, R_TLS_CS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 },
  { R_TLS_VERSION_TLS_1_2, R_TLS_CS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 },
  { R_TLS_VERSION_DTLS_1_2, R_TLS_CS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 },
  { R_TLS_VERSION_DTLS_1_2, R_TLS_CS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 },
  { R_TLS_VERSION_DTLS_1_2, R_TLS_CS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 },
  { R_TLS_VERSION_TLS_1_3, R_TLS_CS_AES_128_GCM_SHA256 },
  { R_TLS_VERSION_TLS_1_3, R_TLS_CS_CHACHA20_POLY1305_SHA256 },
  { R_TLS_VERSION_DTLS_1_3, R_TLS_CS_AES_128_GCM_SHA256 },
  { R_TLS_VERSION_DTLS_1_3, R_TLS_CS_CHACHA20_POLY1305_SHA256 },
};

static rboolean
r_test_tls_connect_kind (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, rsize kind)
{
  if (!r_tls_cipher_suite_is_supported (r_test_tls_kinds[kind].cs))
    return FALSE;

  fixture->force_suite = r_test_tls_kinds[kind].cs;
  r_test_tls_connect (fixture, r_test_tls_kinds[kind].version);
  r_assert_cmphex (r_tls_client_get_cipher_suite (fixture->client)->suite, ==, r_test_tls_kinds[kind].cs);
  return TRUE;
}

/* What arrives twice counts once, and what is older than the window not at all, also
 * when it arrives after others (RFC 6347 4.1.2.6). */
RTEST_LOOP_F (rtlsclient, dtls_replay, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends) * R_N_ELEMENTS (r_test_tls_kinds))
{
  rsize left = __i;
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  RQueue * out = server ? &fixture->cli_out : &fixture->srv_out;
  RQueue * app = server ? &fixture->srv_app : &fixture->cli_app;
  RBuffer * recs[R_DTLS13_REPLAY_WINDOW + 2];
  ruint8 i;

  if (!r_tls_version_is_dtls (r_test_tls_kinds[left].version))
    return;
  if (!r_test_tls_connect_kind (fixture, left))
    return;

  for (i = 0; i < R_N_ELEMENTS (recs); i++) {
    RBuffer * data;
    r_assert_cmpptr ((data = r_buffer_new_dup (&i, 1)), !=, NULL);
    r_assert (server ? r_tls_client_send_appdata (fixture->client, data) :
        r_tls_server_send_appdata (fixture->server, data));
    r_buffer_unref (data);
    r_assert_cmpptr ((recs[i] = r_queue_pop (out)), !=, NULL);
  }

  r_test_tls_deliver_buffer (fixture, server, recs[2]);
  r_test_tls_deliver_buffer (fixture, server, recs[2]);
  i = 2;
  r_test_tls_assert_appdata (app, &i, 1);
  r_test_tls_deliver_buffer (fixture, server, recs[1]);
  r_test_tls_deliver_buffer (fixture, server, recs[1]);
  i = 1;
  r_test_tls_assert_appdata (app, &i, 1);

  for (i = 3; i < R_N_ELEMENTS (recs); i++) {
    r_test_tls_deliver_buffer (fixture, server, recs[i]);
    r_test_tls_assert_appdata (app, &i, 1);
  }
  for (i = 0; i < R_N_ELEMENTS (recs); i++) {
    r_test_tls_deliver_buffer (fixture, server, recs[i]);
    r_buffer_unref (recs[i]);
    r_assert_cmpuint (r_queue_size (app), ==, 0);
  }
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* A record can hold 2^14 bytes, to which every kind of protection adds something. */
RTEST_LOOP_F (rtlsclient, tls_full_record, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_kinds))
{
  ruint8 * data;
  RBuffer * app;
  rsize i;

  if (!r_test_tls_connect_kind (fixture, __i))
    return;
  r_assert_cmpptr ((data = r_malloc (R_TLS_MAX_PLAINTEXT)), !=, NULL);
  for (i = 0; i < R_TLS_MAX_PLAINTEXT; i++)
    data[i] = (ruint8) (i * 7 + i / 256);
  r_assert_cmpptr ((app = r_buffer_new_dup (data, R_TLS_MAX_PLAINTEXT)), !=, NULL);

  r_assert (r_tls_client_send_appdata (fixture->client, app));
  r_assert (r_tls_server_send_appdata (fixture->server, app));
  r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, 1);
  r_assert_cmpuint (r_queue_size (&fixture->srv_out), ==, 1);
  r_buffer_unref (app);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_assert_appdata (&fixture->srv_app, data, R_TLS_MAX_PLAINTEXT);
  r_test_tls_assert_appdata (&fixture->cli_app, data, R_TLS_MAX_PLAINTEXT);
  r_free (data);
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* What doesn't fit in a record goes out in several. */
RTEST_LOOP_F (rtlsclient, tls_appdata_in_several_records, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_kinds))
{
  /* More than the length field of a record can express. */
  static const rsize size = 4 * R_TLS_MAX_PLAINTEXT + 5;
  ruint8 * data;
  RBuffer * app;
  rsize i;

  if (!r_test_tls_connect_kind (fixture, __i))
    return;
  r_assert_cmpptr ((data = r_malloc (size)), !=, NULL);
  for (i = 0; i < size; i++)
    data[i] = (ruint8) (i * 7 + i / 256);
  r_assert_cmpptr ((app = r_buffer_new_dup (data, size)), !=, NULL);

  r_assert (r_tls_client_send_appdata (fixture->client, app));
  r_assert (r_tls_server_send_appdata (fixture->server, app));
  r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, 5);
  r_assert_cmpuint (r_queue_size (&fixture->srv_out), ==, 5);
  r_buffer_unref (app);
  r_test_tls_loopback_pump (fixture);

  for (i = 0; i < 2; i++) {
    RQueue * q = i == 0 ? &fixture->srv_app : &fixture->cli_app;
    RBuffer * buf;
    rsize off = 0;

    while ((buf = r_queue_pop (q)) != NULL) {
      rsize len = r_buffer_get_size (buf);
      r_assert_cmpuint (len, ==, MIN (size - off, R_TLS_MAX_PLAINTEXT));
      r_assert_cmpint (r_buffer_memcmp (buf, 0, data + off, len), ==, 0);
      r_buffer_unref (buf);
      off += len;
    }
    r_assert_cmpuint (off, ==, size);
  }
  r_free (data);
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* Application data can be sent in a record of nothing, to hide when there is any. */
RTEST_LOOP_F (rtlsclient, tls_empty_record, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_kinds))
{
  static const ruint8 data[] = { 'd', 'a', 't', 'a' };
  RBuffer * empty, * app, * all, * rec;
  ruint i, server;

  if (!r_test_tls_connect_kind (fixture, __i))
    return;
  r_assert_cmpptr ((empty = r_buffer_new_wrapped (R_MEM_FLAG_READONLY, (rpointer) data,
          sizeof (data), 0, 0, NULL, NULL)), !=, NULL);
  r_assert_cmpptr ((app = r_buffer_new_dup (data, sizeof (data))), !=, NULL);

  r_assert (r_tls_client_send_appdata (fixture->client, empty));
  r_assert (r_tls_server_send_appdata (fixture->server, empty));
  r_test_tls_loopback_pump (fixture);
  r_assert (r_queue_is_empty (&fixture->srv_app) && r_queue_is_empty (&fixture->cli_app));
  r_test_tls_assert_works (fixture);

  /* Between others, in the same buffer. */
  for (i = 0; i < 3; i++) {
    r_assert (r_tls_client_send_appdata (fixture->client, i == 1 ? app : empty));
    r_assert (r_tls_server_send_appdata (fixture->server, i == 1 ? app : empty));
  }
  for (server = 0; server < 2; server++) {
    r_assert_cmpptr ((all = r_buffer_new ()), !=, NULL);
    while ((rec = r_queue_pop (server ? &fixture->cli_out : &fixture->srv_out)) != NULL) {
      r_assert (r_buffer_append_mem_from_buffer (all, rec));
      r_buffer_unref (rec);
    }
    r_assert (r_test_tls_deliver_buffer (fixture, server != 0, all));
    r_buffer_unref (all);
  }
  r_test_tls_assert_appdata (&fixture->srv_app, data, sizeof (data));
  r_test_tls_assert_appdata (&fixture->cli_app, data, sizeof (data));
  r_test_tls_assert_works (fixture);

  r_buffer_unref (empty);
  r_buffer_unref (app);
}
RTEST_END;

static const RTLSContentType r_test_tls13_empty_types[] = {
  R_TLS_CONTENT_TYPE_HANDSHAKE, R_TLS_CONTENT_TYPE_ALERT
};

/* Anything else has to have something in it (RFC 8446, section 5.4). */
RTEST_LOOP_F (rtlsclient, tls13_empty_handshake_record, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls_ends) * R_N_ELEMENTS (r_test_tls13_empty_types))
{
  static const ruint8 data[] = { 'd', 'a', 't', 'a' };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  rboolean dtls = r_tls_version_is_dtls (version);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  RTestTls13Peer peer;
  RBuffer * ch;
  ruint8 th[32];

  if (server) {
    r_test_tls13_peer_connect (fixture, &peer, version);
    r_assert (r_msg_digest_get_data (peer.md, th, sizeof (th), NULL));
    r_assert (r_tls13_schedule_master (&peer.sched, th));
    r_test_tls13_peer_send_finished (fixture, &peer);
    r_test_tls13_peer_set_key (&peer, peer.sched.cap, 3);
  } else {
    ch = r_test_tls13_peer_start (fixture, &peer, version);
    r_test_tls13_peer_answer (fixture, &peer, ch);
    r_test_tls13_peer_finish (fixture, &peer);
    r_buffer_unref (ch);
  }
  r_assert (server ? fixture->srv_hs_done : fixture->cli_hs_done);

  r_test_tls13_peer_send_content (fixture, &peer, r_test_tls13_empty_types[left], data, 0);
  if (dtls) {
    r_test_tls13_peer_send_content (fixture, &peer, R_TLS_CONTENT_TYPE_APPLICATION_DATA,
        data, sizeof (data));
    r_test_tls_assert_appdata (server ? &fixture->srv_app : &fixture->cli_app, data, sizeof (data));
  } else {
    r_assert (server ? fixture->srv_error : fixture->cli_error);
    r_assert_cmpint (server ? fixture->srv_alert : fixture->cli_alert, ==,
        R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE);
  }
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* Without protection there is nothing to make it any longer (RFC 5246, section 6.2.1). */
RTEST_LOOP_F (rtlsclient, tls_plaintext_overflow, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions))
{
  RTLSVersion version = r_test_tls_versions[__i];
  rboolean dtls = r_tls_version_is_dtls (version);
  rsize hdr = R_TEST_TLS_HS (version);
  ruint8 * data;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((data = r_malloc0 (hdr + R_TLS_MAX_PLAINTEXT + 1)), !=, NULL);
  data[0] = R_TLS_CONTENT_TYPE_HANDSHAKE;
  r_store_be16 (data + 1, dtls ? R_TLS_VERSION_DTLS_1_2 : R_TLS_VERSION_TLS_1_2);
  r_store_be16 (data + hdr - 2, R_TLS_MAX_PLAINTEXT + 1);
  r_test_tls_deliver (fixture, TRUE, data, hdr + R_TLS_MAX_PLAINTEXT + 1);
  r_free (data);

  if (dtls) {
    r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
          version), ==, R_TLS_ERROR_OK);
    r_test_tls_loopback_pump (fixture);
    r_assert (fixture->srv_hs_done && fixture->cli_hs_done);
    r_test_tls_assert_works (fixture);
  } else {
    r_assert (fixture->srv_error);
    r_assert_cmpint (fixture->srv_alert, ==, R_TLS_ALERT_TYPE_RECORD_OVERFLOW);
  }
}
RTEST_END;

/* The start of a record holds up neither those before it nor the answers to them. */
RTEST_F (rtlsclient, tls_start_of_next_record, RTEST_FAST)
{
  static const ruint8 ccs[] = { R_TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC, 3, 3, 0, 1, 1 };
  RBuffer * hello, * start;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_3), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((hello = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_assert_cmpptr ((start = r_buffer_new_dup (ccs, 3)), !=, NULL);
  r_assert (r_buffer_append_mem_from_buffer (hello, start));
  r_assert (r_test_tls_deliver_buffer (fixture, TRUE, hello));
  r_buffer_unref (hello);
  r_buffer_unref (start);
  r_assert (!r_queue_is_empty (&fixture->srv_out));

  r_assert (r_test_tls_deliver (fixture, TRUE, ccs + 3, sizeof (ccs) - 3));
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->srv_hs_done && fixture->cli_hs_done);
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* Epoch 1 is that of early data. */
static const struct { rboolean server; ruint8 epoch; } r_test_dtls13_early_records[] = {
  { TRUE, 0 }, { TRUE, 1 }, { TRUE, 2 }, { TRUE, 3 }, { FALSE, 2 }
};

/* A record that arrives before the hello that its keys come from isn't the end of the
 * handshake. */
RTEST_LOOP_F (rtlsclient, dtls13_record_before_hello, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls13_early_records))
{
  rboolean server = r_test_dtls13_early_records[__i].server;
  RBuffer * hello, * rec;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  if (server) {
    ruint8 early[] = { 0x2c, 0x00, 0x00, 0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
      11, 12, 13, 14, 15, 16, 17, 18, 19, 20 };
    early[0] |= r_test_dtls13_early_records[__i].epoch;
    r_assert (r_test_tls_deliver (fixture, TRUE, early, sizeof (early)));
  } else {
    r_assert_cmpptr ((hello = r_queue_pop (&fixture->cli_out)), !=, NULL);
    r_test_tls_deliver_buffer (fixture, TRUE, hello);
    r_buffer_unref (hello);
    r_assert_cmpptr ((hello = r_queue_pop (&fixture->srv_out)), !=, NULL);
    r_assert_cmpptr ((rec = r_queue_peek (&fixture->srv_out)), !=, NULL);
    r_assert (r_test_tls_deliver_buffer (fixture, FALSE, rec));
    r_test_tls_deliver_buffer (fixture, FALSE, hello);
    r_buffer_unref (hello);
  }
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->srv_hs_done && fixture->cli_hs_done);
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* Data that nobody has encrypted isn't taken at any time, but isn't an error either. */
RTEST_LOOP_F (rtlsclient, dtls_clear_data_before_hello, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_versions) * R_N_ELEMENTS (r_test_tls_ends))
{
  static const ruint8 data[] = { R_TLS_CONTENT_TYPE_APPLICATION_DATA, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0 };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_dtls_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version), ==, R_TLS_ERROR_OK);
  r_assert (r_test_tls_deliver (fixture, server, data, sizeof (data)));
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->srv_hs_done && fixture->cli_hs_done);
  r_assert (r_queue_is_empty (&fixture->srv_app) && r_queue_is_empty (&fixture->cli_app));
  r_test_tls_assert_works (fixture);
}
RTEST_END;

static const struct { ruint8 data[32]; rsize size; RTLSAlertType alert; } r_test_tls_broken[] = {
  { { 'H', 'T', 'T', 'P', '/', '1', '.', '1' }, 8, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { { R_TLS_CONTENT_TYPE_APPLICATION_DATA, 0, 0, 0, 1, 0 }, 6, R_TLS_ALERT_TYPE_PROTOCOL_VERSION },
  { { R_TLS_CONTENT_TYPE_APPLICATION_DATA, 3, 3, 0xff, 0xff, 0 }, 6, R_TLS_ALERT_TYPE_RECORD_OVERFLOW },
  { { R_TLS_CONTENT_TYPE_APPLICATION_DATA, 3, 3, 0, 27, 0 }, 32, R_TLS_ALERT_TYPE_BAD_RECORD_MAC },
};

/* There is no way back into a stream after something that isn't a record or that doesn't
 * decrypt (RFC 5246, section 7.2.2; RFC 8446, section 5.2). */
RTEST_LOOP_F (rtlsclient, tls_broken_record, RTEST_FAST, 0, R_N_ELEMENTS (r_test_stream_versions) * R_N_ELEMENTS (r_test_tls_ends) * R_N_ELEMENTS (r_test_tls_broken))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_stream_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  const ruint8 * data = r_test_tls_broken[left].data;
  rsize size = r_test_tls_broken[left].size;
  RQueue * out = server ? &fixture->srv_out : &fixture->cli_out;

  r_test_tls_connect (fixture, version);
  r_test_tls_deliver (fixture, server, data, size);
  r_assert (server ? fixture->srv_error : fixture->cli_error);
  r_assert_cmpint (server ? fixture->srv_alert : fixture->cli_alert, ==, r_test_tls_broken[left].alert);
  r_test_tls_deliver (fixture, server, data, size);
  r_assert_cmpuint (r_queue_size (out), ==, 1);
  r_assert (r_queue_is_empty (server ? &fixture->srv_app : &fixture->cli_app));
}
RTEST_END;

/* A Finished that overtakes the ChangeCipherSpec can't be read yet, and is sent again. */
RTEST_LOOP_F (rtlsclient, dtls12_finished_before_change_cipher, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends))
{
  static const ruint8 ccs = R_TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC;
  ruint overtaken = 0;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_DTLS_1_2), ==, R_TLS_ERROR_OK);
  while (!fixture->srv_hs_done || !fixture->cli_hs_done) {
    rboolean server = !r_queue_is_empty (&fixture->cli_out);
    RQueue * q = server ? &fixture->cli_out : &fixture->srv_out;
    RBuffer * buf;

    r_assert_cmpptr ((buf = r_queue_pop (q)), !=, NULL);
    if (server == r_test_tls_ends[__i] && r_buffer_memcmp (buf, 0, &ccs, 1) == 0) {
      r_assert_cmpuint (r_queue_size (q), ==, 1);
      r_test_tls_deliver_buffer (fixture, server, r_queue_peek (q));
      overtaken++;
    }
    r_test_tls_deliver_buffer (fixture, server, buf);
    r_buffer_unref (buf);
  }
  r_assert_cmpuint (overtaken, ==, 1);
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* An alert and a KeyUpdate. */
static const RTestTlsForged * const r_test_tls13_forged_in_handshake[] = {
  &r_test_tls_forged[0], &r_test_tls_forged[1]
};

/* The server's flight and the client's are protected, so a record in the clear doesn't
 * fit there either. */
RTEST_LOOP_F (rtlsclient, tls13_forged_record_in_handshake, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls_ends) * R_N_ELEMENTS (r_test_tls13_forged_in_handshake))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  const RTestTlsForged * forged = r_test_tls13_forged_in_handshake[left];
  RBuffer * buf;

  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        R_TLS_CLIENT_CERT_MODE_REQUEST), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        version), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((buf = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_tls_server_incoming_data (fixture->server, buf);
  r_buffer_unref (buf);
  /* The ServerHello, and for the server also the client's Certificate. */
  r_assert_cmpptr ((buf = r_queue_pop (&fixture->srv_out)), !=, NULL);
  r_tls_client_incoming_data (fixture->client, buf);
  r_buffer_unref (buf);
  if (server) {
    while ((buf = r_queue_pop (&fixture->srv_out)) != NULL) {
      r_tls_client_incoming_data (fixture->client, buf);
      r_buffer_unref (buf);
    }
    r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, 2);
    r_assert_cmpptr ((buf = r_queue_pop (&fixture->cli_out)), !=, NULL);
    r_tls_server_incoming_data (fixture->server, buf);
    r_buffer_unref (buf);
  }

  r_test_tls_forge (fixture, server, version, 0, forged);
  if (r_tls_version_is_dtls (version)) {
    r_test_tls_loopback_pump (fixture);
    r_assert (fixture->srv_hs_done && fixture->cli_hs_done);
    r_test_tls_assert_works (fixture);
  } else {
    r_assert (server ? fixture->srv_error : fixture->cli_error);
    r_assert_cmpint (server ? fixture->srv_alert : fixture->cli_alert, ==,
        R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE);
  }
}
RTEST_END;

/* A client that can't use the ServerHello has no keys to send its alert with
 * (RFC 8446, appendix A.1). */
RTEST_LOOP_F (rtlsclient, tls13_server_alert_in_the_clear, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions))
{
  RTLSVersion version = r_test_tls13_versions[__i];
  RTestTls13Peer peer;

  r_test_tls13_peer_connect (fixture, &peer, version);
  r_test_tls_forge (fixture, TRUE, version, 0, &r_test_tls_forged[0]);
  r_assert (fixture->srv_error);
  r_assert_cmpint (fixture->srv_alert, ==, R_TLS_ALERT_TYPE_HANDSHAKE_FAILURE);
  r_test_tls13_peer_send_finished (fixture, &peer);
  r_assert (!fixture->srv_hs_done);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* A KeyUpdate and data. */
static const RTestTlsForged * const r_test_tls13_forged_before_flight[] = {
  &r_test_tls_forged[1], &r_test_tls_forged[3]
};

/* That goes for the alert only. */
RTEST_LOOP_F (rtlsclient, tls13_forged_record_before_client_flight, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls13_forged_before_flight))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  RTestTls13Peer peer;

  r_test_tls13_peer_connect (fixture, &peer, version);
  r_test_tls_forge (fixture, TRUE, version, 0, r_test_tls13_forged_before_flight[left]);
  if (r_tls_version_is_dtls (version)) {
    r_test_tls13_peer_send_finished (fixture, &peer);
    r_assert (!fixture->srv_error);
    r_assert (fixture->srv_hs_done);
  } else {
    r_assert (fixture->srv_error);
  }
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* The server has to be right too. */
RTEST_LOOP_F (rtlsclient, tls13_server_key_schedule, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions))
{
  RTestTls13Peer peer;

  r_test_tls13_peer_connect (fixture, &peer, r_test_tls13_versions[__i]);
  r_assert_cmphex (peer.seen, ==,
      1u << R_TLS_HANDSHAKE_TYPE_ENCRYPTED_EXTENSIONS |
      1u << R_TLS_HANDSHAKE_TYPE_CERTIFICATE |
      1u << R_TLS_HANDSHAKE_TYPE_CERTIFICATE_VERIFY |
      1u << R_TLS_HANDSHAKE_TYPE_FINISHED);

  r_test_tls13_peer_send_finished (fixture, &peer);
  r_assert (!fixture->srv_error);
  r_assert (fixture->srv_hs_done);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

static const struct {
  RTLSClientCertMode mode;
  ruint ncerts;                 /* messages, an empty one before the last */
  const rchar * cert;
  ruint8 ctxsize;
  rboolean verify;
  const rchar * key;
  RTLSSignatureScheme scheme;
  RTLSAlertType alert;
} r_test_tls13_bad_client_auth[] = {
  /* No certificate, when it has to have one. */
  { R_TLS_CLIENT_CERT_MODE_REQUIRE, 1, NULL, 0, FALSE, NULL, 0, R_TLS_ALERT_TYPE_CERTIFICATE_REQUIRED },
  /* No Certificate at all. */
  { R_TLS_CLIENT_CERT_MODE_REQUEST, 0, NULL, 0, FALSE, NULL, 0, R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE },
  /* No proof that the certificate is its own. */
  { R_TLS_CLIENT_CERT_MODE_REQUEST, 1, testcertpem_ecdsa, 0, FALSE, NULL, 0, R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE },
  /* The context of some other request. */
  { R_TLS_CLIENT_CERT_MODE_REQUEST, 1, NULL, 1, FALSE, NULL, 0, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER },
  /* The signature of another key. */
  { R_TLS_CLIENT_CERT_MODE_REQUEST, 1, testcertpem_ecdsa, 0, TRUE, NULL,
    R_TLS_SIGN_SCHEME_ECDSA_SECP256R1_SHA256, R_TLS_ALERT_TYPE_DECRYPT_ERROR },
  /* PKCS#1 v1.5, which 1.3 doesn't have, by its name and by those of others. */
  { R_TLS_CLIENT_CERT_MODE_REQUEST, 1, testcertpem, 0, TRUE, testpkpem,
    R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA256, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER },
  { R_TLS_CLIENT_CERT_MODE_REQUEST, 1, testcertpem, 0, TRUE, testpkpem,
    R_TLS_SIGN_SCHEME_ECDSA_SECP256R1_SHA256, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER },
  { R_TLS_CLIENT_CERT_MODE_REQUEST, 1, testcertpem, 0, TRUE, testpkpem,
    R_TLS_SIGN_SCHEME_RSA_PSS_SHA256, R_TLS_ALERT_TYPE_DECRYPT_ERROR },
  /* A certificate as an afterthought. */
  { R_TLS_CLIENT_CERT_MODE_REQUEST, 2, testcertpem_ecdsa, 0, FALSE, NULL, 0, R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE },
};

/* What a client sends instead of the answer that the server's CertificateRequest calls
 * for (RFC 8446, section 4.4), and the alert that it gets. */
RTEST_LOOP_F (rtlsclient, tls13_server_client_auth_refused, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls13_bad_client_auth))
{
  static const ruint8 ctx[] = { 0x01 };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  RTestTls13Peer peer;

  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        r_test_tls13_bad_client_auth[left].mode), ==, R_TLS_ERROR_OK);
  r_test_tls13_peer_connect (fixture, &peer, version);
  r_assert (peer.seen & 1u << R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST);

  if (r_test_tls13_bad_client_auth[left].ncerts > 1)
    r_test_tls13_peer_send_certificate (fixture, &peer, NULL, NULL, 0);
  if (r_test_tls13_bad_client_auth[left].ncerts > 0)
    r_test_tls13_peer_send_certificate (fixture, &peer, r_test_tls13_bad_client_auth[left].cert,
        ctx, r_test_tls13_bad_client_auth[left].ctxsize);
  if (r_test_tls13_bad_client_auth[left].verify)
    r_test_tls13_peer_send_certificate_verify (fixture, &peer, r_test_tls13_bad_client_auth[left].key,
        r_test_tls13_bad_client_auth[left].scheme);
  if (!fixture->srv_error)
    r_test_tls13_peer_send_finished (fixture, &peer);

  r_assert (fixture->srv_error);
  r_assert_cmpint (fixture->srv_alert, ==, r_test_tls13_bad_client_auth[left].alert);
  r_assert (!fixture->srv_hs_done);
  r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), ==, NULL);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* An answer to a request after the handshake has to have the context of that request. */
RTEST_LOOP_F (rtlsclient, tls13_post_handshake_auth_wrong_context, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions))
{
  static const ruint8 ctx[32] = { 0 };
  RTestTls13Peer peer;

  r_assert_cmpint (r_tls_client_set_post_handshake_auth (fixture->client, TRUE), ==, R_TLS_ERROR_OK);
  r_test_tls13_peer_connect (fixture, &peer, r_test_tls13_versions[__i]);
  r_test_tls13_peer_done (fixture, &peer);
  r_assert_cmpint (r_tls_server_request_post_handshake_auth (fixture->server), ==, R_TLS_ERROR_OK);
  r_assert (!fixture->srv_error);
  r_test_tls13_peer_send_certificate (fixture, &peer, NULL, ctx, sizeof (ctx));
  r_assert (fixture->srv_error);
  r_assert_cmpint (fixture->srv_alert, ==, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

static const struct { rboolean cert; RTLSHandshakeType type; } r_test_tls13_bad_answers[] = {
  { FALSE, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_VERIFY }, { FALSE, R_TLS_HANDSHAKE_TYPE_FINISHED },
  { TRUE, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_VERIFY }, { TRUE, R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO },
};

/* The answer is a Certificate, and a Finished right after that if it is empty. */
RTEST_LOOP_F (rtlsclient, tls13_post_handshake_auth_wrong_message, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls13_bad_answers))
{
  static const ruint8 body[32] = { 0 };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  RTestTls13Peer peer;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSCertReq13 req;
  RBuffer * buf;

  r_assert_cmpint (r_tls_client_set_post_handshake_auth (fixture->client, TRUE), ==, R_TLS_ERROR_OK);
  r_test_tls13_peer_connect (fixture, &peer, version);
  r_test_tls13_peer_done (fixture, &peer);
  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        R_TLS_CLIENT_CERT_MODE_REQUEST), ==, R_TLS_ERROR_OK);
  r_queue_clear (&fixture->srv_out, r_buffer_unref);
  r_assert_cmpint (r_tls_server_request_post_handshake_auth (fixture->server), ==, R_TLS_ERROR_OK);

  if (r_test_tls13_bad_answers[left].cert) {
    r_assert_cmpptr ((buf = r_queue_pop (&fixture->srv_out)), !=, NULL);
    r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
    r_buffer_unref (buf);
    r_test_tls13_peer_set_key (&peer, peer.sched.sap, 3);
    if (r_tls_version_is_dtls (version))
      r_assert_cmpint (r_dtls_parser_unprotect13 (&parser, &peer.wk), ==, R_TLS_ERROR_OK);
    else
      r_assert_cmpint (r_tls_parser_unprotect13 (&parser, peer.wk.cipher, peer.wk.iv,
            peer.wk.ivlen, 0), ==, R_TLS_ERROR_OK);
    r_assert_cmpint (r_tls_parser_parse_certificate_request13 (&parser, &req), ==, R_TLS_ERROR_OK);
    r_test_tls13_peer_set_key (&peer, peer.sched.cap, 3);
    r_test_tls13_peer_send_certificate (fixture, &peer, NULL, req.context, req.contextlen);
    r_tls_parser_clear (&parser);
  }
  r_assert (!fixture->srv_error);
  r_test_tls13_peer_send (fixture, &peer, r_test_tls13_bad_answers[left].type, body, sizeof (body));
  r_assert (fixture->srv_error);
  r_assert_cmpint (fixture->srv_alert, ==, R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE);
  r_assert (!fixture->srv_ph_auth_called);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* Data can overtake the KeyUpdate that its keys come from. Of what does, the last few
 * records are kept for when it is there. */
RTEST_F (rtlsclient, dtls13_data_before_key_update, RTEST_FAST)
{
  static const ruint8 data[] = { 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l' };
  static const ruint8 no[] = { R_TLS_KEY_UPDATE_NOT_REQUESTED };
  RTestTls13Peer peer;
  rsize i;

  r_test_tls13_peer_connect (fixture, &peer, R_TLS_VERSION_DTLS_1_3);
  r_test_tls13_peer_done (fixture, &peer);
  r_assert (r_tls13_traffic_update_full (R_MSG_DIGEST_TYPE_SHA256, R_TLS_VERSION_DTLS_1_3,
        peer.sched.cap, peer.sched.chs));
  r_test_tls13_peer_set_key (&peer, peer.sched.chs, 4);
  for (i = 0; i < sizeof (data); i++)
    r_test_tls13_peer_send_content (fixture, &peer, R_TLS_CONTENT_TYPE_APPLICATION_DATA, data + i, 1);
  r_assert (r_queue_is_empty (&fixture->srv_app));

  r_test_tls13_peer_set_key (&peer, peer.sched.cap, 3);
  r_test_tls13_peer_send (fixture, &peer, R_TLS_HANDSHAKE_TYPE_KEY_UPDATE, no, sizeof (no));
  r_assert (!fixture->srv_error);
  r_test_tls_assert_appdata (&fixture->srv_app, data + sizeof (data) - 8, 8);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* A client can pack its whole answer in one record. */
RTEST_LOOP_F (rtlsclient, tls13_server_packed_client_auth, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_on_off))
{
  RTestTls13Peer peer;
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  rboolean cert = R_TEST_PICK (&left, r_test_on_off);

  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        R_TLS_CLIENT_CERT_MODE_REQUEST), ==, R_TLS_ERROR_OK);
  r_test_tls13_peer_connect (fixture, &peer, version);
  peer.pack = TRUE;
  r_test_tls13_peer_send_certificate (fixture, &peer, cert ? testcertpem_ecdsa : NULL, NULL, 0);
  if (cert)
    r_test_tls13_peer_send_certificate_verify (fixture, &peer, testpkpem_ecdsa,
        R_TLS_SIGN_SCHEME_ECDSA_SECP256R1_SHA256);
  r_test_tls13_peer_send_finished (fixture, &peer);

  r_assert (!fixture->srv_error);
  r_assert (fixture->srv_hs_done);
  r_assert_cmpint (r_tls_server_get_peer_cert (fixture->server) != NULL, ==, cert);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* The client has no certificate, one the server doesn't take, one it takes, and one that
 * has no scheme. */
static const struct { const rchar * cert, * key; ruint16 nschemes; rboolean taken; } r_test_tls13_cert_requests[] = {
  { NULL, NULL, 3, FALSE },
  { testcertpem_ecdsa, testpkpem_ecdsa, 1, FALSE },
  { testcertpem_ecdsa, testpkpem_ecdsa, 3, TRUE },
  { testcertpem_rsapss_mgf1sha1, testpkpem_rsapss_mgf1sha1, 3, FALSE },
};

/* The client answers a CertificateRequest with its certificate if the server takes the
 * signature of its key, and else with an empty one (RFC 8446, section 4.4.2.3). */
RTEST_LOOP_F (rtlsclient, tls13_client_certificate_request, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls13_cert_requests))
{
  static const RTLSSignatureScheme schemes[] = {
    R_TLS_SIGN_SCHEME_RSA_PSS_SHA256, R_TLS_SIGN_SCHEME_ECDSA_SECP256R1_SHA256,
    R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA256 };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  RTestTls13Peer peer;
  rsize size;
  ruint8 body[64];
  RBuffer * ch;
  ruint32 flight = 1u << R_TLS_HANDSHAKE_TYPE_CERTIFICATE | 1u << R_TLS_HANDSHAKE_TYPE_FINISHED;

  if (r_test_tls13_cert_requests[left].cert != NULL)
    r_test_tls_set_client_cert (fixture, r_test_tls13_cert_requests[left].cert, r_test_tls13_cert_requests[left].key);
  ch = r_test_tls13_peer_start (fixture, &peer, version);
  r_test_tls13_peer_answer (fixture, &peer, ch);
  r_assert_cmpint (r_tls_write_hs_certificate_request13 (body, sizeof (body), &size, NULL, 0,
        schemes, r_test_tls13_cert_requests[left].nschemes), ==, R_TLS_ERROR_OK);
  r_test_tls13_peer_send (fixture, &peer, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST, body, size);
  r_test_tls13_peer_finish (fixture, &peer);
  if (r_test_tls13_cert_requests[left].taken)
    flight |= 1u << R_TLS_HANDSHAKE_TYPE_CERTIFICATE_VERIFY;
  r_assert_cmphex (peer.seen, ==, flight);
  r_buffer_unref (ch);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* With a context, without a signature scheme, and once more. */
static const struct {
  ruint8 ctxsize;
  ruint16 nschemes;
  rboolean again;
  RTLSAlertType alert;
} r_test_tls13_bad_cert_requests[] = {
  { 1, 1, FALSE, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER },
  { 0, 0, FALSE, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { 0, 1, TRUE, R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE },
};

RTEST_LOOP_F (rtlsclient, tls13_client_bad_certificate_request, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls13_bad_cert_requests))
{
  static const RTLSSignatureScheme scheme = R_TLS_SIGN_SCHEME_ECDSA_SECP256R1_SHA256;
  static const ruint8 ctx[] = { 0x01 };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  RTestTls13Peer peer;
  rsize size;
  ruint8 body[64];
  RBuffer * ch = r_test_tls13_peer_start (fixture, &peer, version);

  r_test_tls13_peer_answer (fixture, &peer, ch);
  r_assert_cmpint (r_tls_write_hs_certificate_request13 (body, sizeof (body), &size,
        ctx, r_test_tls13_bad_cert_requests[left].ctxsize,
        &scheme, r_test_tls13_bad_cert_requests[left].nschemes), ==, R_TLS_ERROR_OK);
  r_test_tls13_peer_send (fixture, &peer, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST, body, size);
  if (r_test_tls13_bad_cert_requests[left].again) {
    r_assert (!fixture->cli_error);
    r_test_tls13_peer_send (fixture, &peer, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST, body, size);
  }
  r_assert (fixture->cli_error);
  r_assert_cmpint (fixture->cli_alert, ==, r_test_tls13_bad_cert_requests[left].alert);
  r_buffer_unref (ch);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* The client reads with the application keys as soon as it has the Finished of the
 * server, so an alert about its own has those. */
RTEST_LOOP_F (rtlsclient, tls13_server_alert_after_finished, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions))
{
  static const ruint8 vd[32] = { 0 };
  RTLSVersion version = r_test_tls13_versions[__i];
  RTestTls13Peer peer;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSAlertLevel level;
  RTLSAlertType alert;
  ruint8 th[32];
  RBuffer * buf;

  r_test_tls13_peer_connect (fixture, &peer, version);
  r_assert (r_msg_digest_get_data (peer.md, th, sizeof (th), NULL));
  r_assert (r_tls13_schedule_master (&peer.sched, th));
  r_test_tls13_peer_send (fixture, &peer, R_TLS_HANDSHAKE_TYPE_FINISHED, vd, sizeof (vd));
  r_assert_cmpint (fixture->srv_alert, ==, R_TLS_ALERT_TYPE_DECRYPT_ERROR);

  r_test_tls13_peer_set_key (&peer, peer.sched.sap, 3);
  r_assert_cmpptr ((buf = r_queue_pop (&fixture->srv_out)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_buffer_unref (buf);
  if (r_tls_version_is_dtls (version))
    r_assert_cmpint (r_dtls_parser_unprotect13 (&parser, &peer.wk), ==, R_TLS_ERROR_OK);
  else
    r_assert_cmpint (r_tls_parser_unprotect13 (&parser, peer.wk.cipher, peer.wk.iv,
          peer.wk.ivlen, 0), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_alert (&parser, &level, &alert), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (level, ==, R_TLS_ALERT_LEVEL_FATAL);
  r_assert_cmpint (alert, ==, R_TLS_ALERT_TYPE_DECRYPT_ERROR);
  r_tls_parser_clear (&parser);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* Answer a ClientHello with a HelloRetryRequest that has these extensions. */
static void
r_test_tls13_peer_send_hrr (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTestTls13Peer * peer, RBuffer * ch, const ruint8 * ext, rsize extsize)
{
  ruint8 mh[4 + 32] = { 0xfe, 0x00, 0x00, 0x20 }, random[R_TLS_HELLO_RANDOM_BYTES];

  /* The transcript has just the hash of the first ClientHello (RFC 8446 4.4.1). */
  r_test_tls13_fold_record (peer->md, ch);
  r_assert (r_msg_digest_get_data (peer->md, mh + 4, 32, NULL));
  r_msg_digest_reset (peer->md);
  r_assert (r_msg_digest_update (peer->md, mh, sizeof (mh)));

  r_tls13_hello_retry_random (random);
  r_test_tls13_peer_send_hello (fixture, peer, random, ext, extsize);
}

/* A server that only wants to see that the client gets what it sends asks for a retry
 * with just a cookie (RFC 9147 5.1). That is all that the second ClientHello has more,
 * and its key_share is the same (RFC 8446 4.1.2). */
RTEST_LOOP_F (rtlsclient, tls13_hrr_cookie_only, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions))
{
  static const ruint8 cookie[] = { 0x00, 0x2c, 0x00, 0x07, 0x00, 0x05, 'c', 'r', 'u', 'm', 'b' };
  RTLSVersion version = r_test_tls13_versions[__i];
  RTestTls13Peer peer;
  RBuffer * ch[2];
  RMemMapInfo info[2] = { R_MEM_MAP_INFO_INIT, R_MEM_MAP_INFO_INIT };
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHelloMsg hello;
  const ruint8 * a, * b, * p;
  rsize body = R_TEST_TLS_HS_BODY (version), ext;

  ch[0] = r_test_tls13_peer_start (fixture, &peer, version);
  r_test_tls13_peer_send_hrr (fixture, &peer, ch[0], cookie, sizeof (cookie));
  r_assert (!fixture->cli_error);
  r_assert_cmpptr ((ch[1] = r_queue_pop (&fixture->cli_out)), !=, NULL);

  r_assert_cmpint (r_tls_parser_init_buffer (&parser, ch[0]), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &hello), ==, R_TLS_ERROR_OK);
  ext = R_TEST_TLS_HS (version) + RPOINTER_TO_SIZE (hello.ext) - RPOINTER_TO_SIZE (parser.fragment.data);
  r_tls_parser_clear (&parser);

  r_assert (r_buffer_map (ch[0], &info[0], R_MEM_MAP_READ));
  r_assert (r_buffer_map (ch[1], &info[1], R_MEM_MAP_READ));
  a = info[0].data;
  b = info[1].data;
  r_assert_cmpuint (info[1].size, ==, info[0].size + sizeof (cookie));
  r_assert_cmpptr ((p = r_mem_scan_data (b, info[1].size, cookie, sizeof (cookie))), !=, NULL);
  r_assert_cmpmem (b + body, ==, a + body, ext - 2 - body);
  r_assert_cmpuint (r_load_be16 (b + ext - 2), ==, r_load_be16 (a + ext - 2) + sizeof (cookie));
  r_assert_cmpmem (b + ext, ==, a + ext, (rsize) (p - b) - ext);
  r_assert_cmpmem (p + sizeof (cookie), ==, a + (p - b), info[0].size - (rsize) (p - b));
  r_assert (r_buffer_unmap (ch[0], &info[0]));
  r_assert (r_buffer_unmap (ch[1], &info[1]));

  r_test_tls13_peer_answer (fixture, &peer, ch[1]);
  r_test_tls13_peer_finish (fixture, &peer);
  r_buffer_unref (ch[0]);
  r_buffer_unref (ch[1]);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

static const rsize r_test_hrr_cookies[] = { 1, 256, 257, 400 };

/* The client has room for a cookie of 256 bytes, and refuses a longer one. */
RTEST_LOOP_F (rtlsclient, tls13_hrr_cookie_sizes, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_hrr_cookies))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  rsize i, size = r_test_hrr_cookies[left];
  RTestTls13Peer peer;
  RBuffer * ch;
  ruint8 ext[6 + 400];

  r_store_be16 (ext, R_TLS_EXT_TYPE_COOKIE);
  r_store_be16 (ext + 2, (ruint16) (size + 2));
  r_store_be16 (ext + 4, (ruint16) size);
  for (i = 0; i < size; i++)
    ext[6 + i] = (ruint8) i;

  ch = r_test_tls13_peer_start (fixture, &peer, version);
  r_test_tls13_peer_send_hrr (fixture, &peer, ch, ext, 6 + size);
  r_buffer_unref (ch);
  if (size <= 256) {
    r_assert (!fixture->cli_error);
    r_assert_cmpptr ((ch = r_queue_pop (&fixture->cli_out)), !=, NULL);
    r_test_tls13_peer_answer (fixture, &peer, ch);
    r_test_tls13_peer_finish (fixture, &peer);
    r_buffer_unref (ch);
  } else {
    r_assert (fixture->cli_error);
    r_assert_cmpint (fixture->cli_alert, ==, R_TLS_ALERT_TYPE_HANDSHAKE_FAILURE);
  }
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

static const struct { ruint8 ext[6]; rsize size; RTLSAlertType alert; } r_test_hrr_pointless[] = {
  { { 0, }, 0, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER },
  { { 0x00, 0x2c, 0x00, 0x02, 0x00, 0x00 }, 6, R_TLS_ALERT_TYPE_DECODE_ERROR },
};

/* A retry has to be for something, and a cookie isn't empty (RFC 8446 4.1.4, 4.2.2). */
RTEST_LOOP_F (rtlsclient, tls13_hrr_without_change, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_hrr_pointless))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  RTestTls13Peer peer;
  RBuffer * ch = r_test_tls13_peer_start (fixture, &peer, version);

  r_test_tls13_peer_send_hrr (fixture, &peer, ch, r_test_hrr_pointless[left].ext, r_test_hrr_pointless[left].size);
  r_assert (fixture->cli_error);
  r_assert_cmpuint (fixture->cli_alert, ==, r_test_hrr_pointless[left].alert);
  r_buffer_unref (ch);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* Get a session for version, then start afresh with a server that can open its
 * ticket. */
static RTLSClientSession *
r_test_tls13_session (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTLSVersion version, RTLSSessionTicketKeys * keys)
{
  RTLSClientSession * session;

  r_tls_client_unref (fixture->client);
  r_tls_server_unref (fixture->server);
  fixture->server = r_test_tls13_new_server (fixture, keys);
  r_assert_cmpptr ((fixture->client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version),
      ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert_cmpptr ((session = r_tls_client_get_session (fixture->client)), !=, NULL);

  r_tls_client_unref (fixture->client);
  r_tls_server_unref (fixture->server);
  fixture->server = r_test_tls13_new_server (fixture, keys);
  r_assert_cmpptr ((fixture->client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
  r_queue_clear (&fixture->srv_out, r_buffer_unref);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);
  fixture->cli_hs_done = fixture->srv_hs_done = FALSE;
  fixture->verify_calls = 0;
  return session;
}

/* The PSK of a ticket is not the same for TLS and DTLS, so a session from one is
 * not offered over the other. */
RTEST_LOOP_F (rtlsclient, tls13_session_of_other_protocol, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls13_versions))
{
  rsize left = __i;
  RTLSVersion from = R_TEST_PICK (&left, r_test_tls13_versions);
  RTLSVersion to = R_TEST_PICK (&left, r_test_tls13_versions);
  RTLSSessionTicketKeys * keys;
  RTLSClientSession * session;
  RTestTlsOffer offer;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);
  session = r_test_tls13_session (fixture, from, keys);
  r_assert_cmpint (r_tls_client_set_session (fixture->client, session), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, to),
      ==, R_TLS_ERROR_OK);
  r_test_tls_client_offer (fixture, &offer);
  r_assert_cmpint (offer.psk, ==, from == to);

  r_test_tls_loopback_pump (fixture);
  r_assert (!fixture->cli_error && !fixture->srv_error);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert_cmpuint (fixture->verify_calls, ==, from == to ? 0 : 1);

  r_tls_client_session_unref (session);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

/* Start a client that resumes session, and map its ClientHello with the ticket. */
static RBuffer *
r_test_tls13_hello_ticket (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, RTLSVersion version,
    RTLSClientSession * session, RMemMapInfo * info, ruint8 ** ticket, rsize * size)
{
  RBuffer * ch;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHelloMsg hello;
  RTLSHelloExt ext;
  RTLSPskIdentity id = R_TLS_PSK_IDENTITY_INIT;
  RTLSError e;

  r_assert_cmpint (r_tls_client_set_session (fixture->client, session), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((ch = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, ch), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &hello), ==, R_TLS_ERROR_OK);
  for (e = r_tls_hello_msg_extension_first (&hello, &ext); e == R_TLS_ERROR_OK;
      e = r_tls_hello_msg_extension_next (&hello, &ext)) {
    if (ext.type == R_TLS_EXT_TYPE_PRE_SHARED_KEY)
      r_assert_cmpint (r_tls_hello_ext_psk_identity_first (&ext, &id), ==, R_TLS_ERROR_OK);
  }
  r_assert_cmpptr (id.identity, !=, NULL);
  r_assert (r_buffer_map (ch, info, R_MEM_MAP_RW));
  r_assert_cmpptr ((*ticket = r_mem_scan_data (info->data, info->size, id.identity, id.len)), !=, NULL);
  *size = id.len;
  r_tls_parser_clear (&parser);
  return ch;
}

/* Should a client do it all the same, then the server declines the ticket. It would
 * otherwise fail the handshake on the binder, which it can't verify. */
RTEST_LOOP_F (rtlsclient, tls13_ticket_of_other_protocol, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions))
{
  RTLSVersion from = r_test_tls13_versions[__i];
  RTLSVersion to = from == R_TLS_VERSION_TLS_1_3 ? R_TLS_VERSION_DTLS_1_3 : R_TLS_VERSION_TLS_1_3;
  RTLSSessionTicketKeys * keys;
  RTLSClientSession * session[2];
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHelloMsg hello;
  RTLSHelloExt ext;
  RTLSError e;
  RBuffer * ch;
  ruint8 * p, ticket[256];
  rsize size, tsize;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);
  session[0] = r_test_tls13_session (fixture, from, keys);
  ch = r_test_tls13_hello_ticket (fixture, from, session[0], &info, &p, &tsize);
  r_assert_cmpuint (tsize, <=, sizeof (ticket));
  r_memcpy (ticket, p, tsize);
  r_assert (r_buffer_unmap (ch, &info));
  r_buffer_unref (ch);

  session[1] = r_test_tls13_session (fixture, to, keys);
  ch = r_test_tls13_hello_ticket (fixture, to, session[1], &info, &p, &size);
  r_assert_cmpuint (size, ==, tsize);
  r_memcpy (p, ticket, size);
  r_assert (r_buffer_unmap (ch, &info));

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_tls_server_incoming_data (fixture->server, ch);
  r_buffer_unref (ch);
  r_assert (!fixture->srv_error);
  r_assert_cmpptr ((ch = r_queue_pop (&fixture->srv_out)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, ch), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &hello), ==, R_TLS_ERROR_OK);
  for (e = r_tls_hello_msg_extension_first (&hello, &ext); e == R_TLS_ERROR_OK;
      e = r_tls_hello_msg_extension_next (&hello, &ext))
    r_assert_cmpuint (ext.type, !=, R_TLS_EXT_TYPE_PRE_SHARED_KEY);
  r_tls_parser_clear (&parser);
  r_buffer_unref (ch);

  r_tls_client_session_unref (session[0]);
  r_tls_client_session_unref (session[1]);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

static const struct { ruint16 size; rboolean kept; } r_test_large_tickets[] = { { 8192, TRUE }, { 8193, FALSE } };

/* The next ClientHello has room for a ticket of any length that is kept. */
RTEST_LOOP_F (rtlsclient, tls13_large_ticket, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_large_tickets))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  ruint16 size = r_test_large_tickets[left].size;
  RTestTls13Peer peer;
  RTLSClientSession * session;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RBuffer * ch = r_test_tls13_peer_start (fixture, &peer, version);
  ruint8 * ticket, * body, * p;
  rsize bodysize;

  r_test_tls13_peer_answer (fixture, &peer, ch);
  r_test_tls13_peer_finish (fixture, &peer);
  r_buffer_unref (ch);
  r_assert_cmpptr ((ticket = r_malloc (size)), !=, NULL);
  r_assert_cmpptr ((body = r_malloc (size + 64)), !=, NULL);
  r_memset (ticket, 0x5c, size);
  r_assert_cmpint (r_tls_write_hs_new_session_ticket13 (body, size + 64, &bodysize, 3600, 0,
        NULL, 0, ticket, size, 0), ==, R_TLS_ERROR_OK);
  r_test_tls13_peer_send (fixture, &peer, R_TLS_HANDSHAKE_TYPE_NEW_SESSION_TICKET, body, bodysize);
  r_test_tls13_peer_clear (&peer);
  r_assert (!fixture->cli_error);

  session = r_tls_client_get_session (fixture->client);
  if (!r_test_large_tickets[left].kept) {
    r_assert_cmpptr (session, ==, NULL);
  } else {
    r_assert_cmpptr (session, !=, NULL);
    r_tls_client_unref (fixture->client);
    r_queue_clear (&fixture->cli_out, r_buffer_unref);
    r_assert_cmpptr ((fixture->client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
    ch = r_test_tls13_hello_ticket (fixture, version, session, &info, &p, &bodysize);
    r_assert_cmpuint (bodysize, ==, size);
    r_assert_cmpmem (p, ==, ticket, size);
    r_assert (r_buffer_unmap (ch, &info));
    r_buffer_unref (ch);
    r_tls_client_session_unref (session);
  }
  r_free (body);
  r_free (ticket);
}
RTEST_END;

/* Resume a session, offering just suite unless it is R_TLS_CS_NONE, and with
 * early data if app is set, against a server that answers
 * the first ClientHello with a HelloRetryRequest. Stops with the second one, and
 * all that came after it, in the client's queue. */
static void
r_test_tls13_resume_with_hrr (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTLSVersion version, RTLSCipherSuite suite, RBuffer * app)
{
  RTLSSessionTicketKeys * keys;
  RTLSClientSession * session;
  RBuffer * buf;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);
  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server, keys),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_max_early_data_size (fixture->server, 0x4000),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        version), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert_cmpptr ((session = r_tls_client_get_session (fixture->client)), !=, NULL);

  r_tls_client_unref (fixture->client);
  r_tls_server_unref (fixture->server);
  fixture->server = r_test_tls13_new_server (fixture, keys);
  r_assert_cmpint (r_tls_server_set_max_early_data_size (fixture->server, 0x4000),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_key_share_group (fixture->server,
        R_TLS_SUPPORTED_GROUP_SECP384R1), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((fixture->client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_session (fixture->client, session), ==, R_TLS_ERROR_OK);
  if (app != NULL)
    r_assert_cmpint (r_tls_client_set_early_data (fixture->client, app), ==, R_TLS_ERROR_OK);
  r_tls_client_session_unref (session);
  r_tls_session_ticket_keys_unref (keys);

  fixture->cli_hs_done = fixture->srv_hs_done = FALSE;
  fixture->verify_calls = 0;
  fixture->force_suite = suite;
  r_queue_clear (&fixture->srv_out, r_buffer_unref);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        version), ==, R_TLS_ERROR_OK);

  r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, app != NULL ? 2 : 1);
  while ((buf = r_queue_pop (&fixture->cli_out)) != NULL) {
    r_tls_server_incoming_data (fixture->server, buf);
    r_buffer_unref (buf);
  }
  r_assert_cmpuint (r_queue_size (&fixture->srv_out), ==, 1);
  r_assert_cmpptr ((buf = r_queue_pop (&fixture->srv_out)), !=, NULL);
  r_tls_client_incoming_data (fixture->client, buf);
  r_buffer_unref (buf);
  r_assert (!fixture->cli_error && !fixture->srv_error);
}

/* A resumption that the server answers with a HelloRetryRequest, without and
 * with early data. The second ClientHello may have no early data, nor may any
 * follow it (RFC 8446 4.2.10), so that isn't accepted and arrives once, after
 * the handshake. */
RTEST_LOOP_F (rtlsclient, tls13_resumption_hrr, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_on_off))
{
  static const ruint8 early[] = { 'G', 'E', 'T', ' ', '/' };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  RBuffer * app = NULL;
  RTestTlsOffer offer;

  if (R_TEST_PICK (&left, r_test_on_off))
    r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
            (rpointer)early, sizeof (early), sizeof (early), 0, NULL, NULL)), !=, NULL);
  r_test_tls13_resume_with_hrr (fixture, version, R_TLS_CS_NONE, app);

  r_test_tls_client_offer (fixture, &offer);
  r_assert_cmphex (offer.share, ==, R_TLS_SUPPORTED_GROUP_SECP384R1);
  r_assert (offer.psk);
  r_assert (!offer.early_data);

  r_test_tls_loopback_pump (fixture);
  r_assert (!fixture->cli_error && !fixture->srv_error);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert_cmpuint (fixture->verify_calls, ==, 0);
  r_assert_cmpptr (r_tls_client_get_peer_cert (fixture->client), ==, NULL);
  r_assert (!r_tls_client_get_early_data_accepted (fixture->client));
  r_assert (!r_tls_server_get_early_data_accepted (fixture->server));
  if (app != NULL) {
    r_test_tls_assert_appdata (&fixture->srv_app, early, sizeof (early));
    r_buffer_unref (app);
  }
  r_assert (r_queue_is_empty (&fixture->srv_app));
}
RTEST_END;

/* The binder of the second ClientHello is checked too. */
RTEST_LOOP_F (rtlsclient, tls13_resumption_hrr_bad_binder, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions))
{
  RBuffer * ch;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;

  r_test_tls13_resume_with_hrr (fixture, r_test_tls13_versions[__i], R_TLS_CS_NONE, NULL);
  r_assert_cmpptr ((ch = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_assert (r_buffer_map (ch, &info, R_MEM_MAP_WRITE));
  info.data[info.size - 1] ^= 0x01;
  r_assert (r_buffer_unmap (ch, &info));
  r_tls_server_incoming_data (fixture->server, ch);
  r_buffer_unref (ch);
  r_assert (fixture->srv_error);
  r_assert_cmpuint (fixture->srv_alert, ==, R_TLS_ALERT_TYPE_DECRYPT_ERROR);
  r_assert (!fixture->srv_hs_done);
}
RTEST_END;

/* A ticket for another hash than that of the suite in the HelloRetryRequest is
 * of no use, and not offered again (RFC 8446 4.1.4). */
RTEST_LOOP_F (rtlsclient, tls13_resumption_hrr_other_hash, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions))
{
  RTLSVersion version = r_test_tls13_versions[__i];
  RTestTlsOffer offer;

  fixture->force_suite = R_TLS_CS_AES_128_GCM_SHA256;
  r_test_tls13_resume_with_hrr (fixture, version, R_TLS_CS_AES_256_GCM_SHA384, NULL);
  r_test_tls_client_offer (fixture, &offer);
  r_assert_cmphex (offer.cs[0], ==, R_TLS_CS_AES_256_GCM_SHA384);
  r_assert (!offer.psk);

  r_test_tls_loopback_pump (fixture);
  r_assert (!fixture->cli_error && !fixture->srv_error);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert_cmpuint (fixture->verify_calls, ==, 1);
}
RTEST_END;

/* When the resuming server declines 0-RTT (early data disabled), the client's
 * early-data records are discarded and the payload is transparently resent as
 * ordinary application data once the handshake completes. */
RTEST_F (rtlsclient, tls13_early_data_rejected, RTEST_FAST)
{
  static const ruint8 early[] = { 'P', 'I', 'N', 'G' };
  RTLSSessionTicketKeys * keys;
  RTLSClientSession * session;
  RBuffer * app;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);

  /* First handshake against an early-data-enabled server: the ticket permits
   * 0-RTT, so the client will actually put early data on the wire. */
  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server, keys),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_max_early_data_size (fixture->server, 0x4000),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert_cmpptr ((session = r_tls_client_get_session (fixture->client)), !=, NULL);

  /* The resuming server does NOT enable 0-RTT, so it declines the offer. */
  r_tls_client_unref (fixture->client);
  r_tls_server_unref (fixture->server);
  fixture->server = r_test_tls13_new_server (fixture, keys);
  r_assert_cmpptr ((fixture->client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_session (fixture->client, session), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer)early, sizeof (early), sizeof (early), 0, NULL, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_early_data (fixture->client, app), ==, R_TLS_ERROR_OK);
  r_buffer_unref (app);

  fixture->cli_hs_done = fixture->srv_hs_done = FALSE;
  r_queue_clear (&fixture->srv_out, r_buffer_unref);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);

  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert (!fixture->cli_error && !fixture->srv_error);
  /* Neither side saw 0-RTT accepted, yet the payload was delivered once, resent
   * as 1-RTT application data. */
  r_assert (!r_tls_client_get_early_data_accepted (fixture->client));
  r_assert (!r_tls_server_get_early_data_accepted (fixture->server));
  r_test_tls_assert_appdata (&fixture->srv_app, early, sizeof (early));

  r_tls_client_session_unref (session);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

static const struct { rboolean hrr; ruint32 max; rsize size; rboolean ok; } r_test_early_data_sizes[] = {
  { FALSE,     0, R_TLS_MAX_PLAINTEXT,     TRUE },
  { FALSE,     0, R_TLS_MAX_PLAINTEXT + 1, FALSE },
  { TRUE,  16384, R_TLS_MAX_PLAINTEXT,     TRUE },
  { TRUE,  40000, 40000,                   TRUE },
  { TRUE,  39999, 40000,                   FALSE },
};

/* What is put on the wire for 0-RTT is more than the data itself, and the server that
 * rejects it has to skip all of it, with a HelloRetryRequest and without. */
RTEST_LOOP_F (rtlsclient, tls13_early_data_rejected_full, RTEST_FAST, 0, R_N_ELEMENTS (r_test_early_data_sizes))
{
  RTLSSessionTicketKeys * keys;
  RTLSClientSession * session;
  RBuffer * app, * buf;
  ruint8 * data;
  rsize off = 0;

  r_assert_cmpptr ((data = r_malloc0 (40000)), !=, NULL);
  data[r_test_early_data_sizes[__i].size - 1] = 1;
  r_assert_cmpptr ((app = r_buffer_new_dup (data, r_test_early_data_sizes[__i].size)), !=, NULL);
  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);

  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server, keys), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_max_early_data_size (fixture->server, 40000), ==, R_TLS_ERROR_OK);
  r_test_tls_connect (fixture, R_TLS_VERSION_TLS_1_3);
  r_assert_cmpptr ((session = r_tls_client_get_session (fixture->client)), !=, NULL);

  r_tls_client_unref (fixture->client);
  r_tls_server_unref (fixture->server);
  fixture->server = r_test_tls13_new_server (fixture, keys);
  r_assert_cmpint (r_tls_server_set_max_early_data_size (fixture->server, r_test_early_data_sizes[__i].max), ==, R_TLS_ERROR_OK);
  if (r_test_early_data_sizes[__i].hrr)
    r_assert_cmpint (r_tls_server_set_key_share_group (fixture->server,
          R_TLS_SUPPORTED_GROUP_SECP384R1), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((fixture->client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_session (fixture->client, session), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_set_early_data (fixture->client, app), ==, R_TLS_ERROR_OK);

  fixture->cli_hs_done = fixture->srv_hs_done = FALSE;
  r_queue_clear (&fixture->srv_out, r_buffer_unref);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_3), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (r_queue_size (&fixture->cli_out), >, 1);
  r_test_tls_loopback_pump (fixture);

  if (r_test_early_data_sizes[__i].ok) {
    r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
    r_assert (!r_tls_server_get_early_data_accepted (fixture->server));
    while ((buf = r_queue_pop (&fixture->srv_app)) != NULL) {
      r_assert_cmpint (r_buffer_memcmp (buf, 0, data + off, r_buffer_get_size (buf)), ==, 0);
      off += r_buffer_get_size (buf);
      r_buffer_unref (buf);
    }
    r_assert_cmpuint (off, ==, r_test_early_data_sizes[__i].size);
    r_test_tls_assert_works (fixture);
  } else {
    r_assert (fixture->srv_error);
    r_assert_cmpint (fixture->srv_alert, ==, R_TLS_ALERT_TYPE_BAD_RECORD_MAC);
  }

  r_free (data);
  r_buffer_unref (app);
  r_tls_client_session_unref (session);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

/* The resuming server accepts 0-RTT but has a smaller max_early_data_size than
 * the ticket originally advertised; a client payload that overshoots that limit
 * is rejected on the server rather than delivered (RFC 8446 4.2.10). */
RTEST_F (rtlsclient, tls13_early_data_exceeds_max, RTEST_FAST)
{
  static const ruint8 early[] = { 'T', 'O', 'O', 'M', 'U', 'C', 'H', '!' };
  RTLSSessionTicketKeys * keys;
  RTLSClientSession * session;
  RBuffer * app;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);

  /* First handshake advertises a generous limit, so the ticket permits enough
   * early data for the payload below. */
  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server, keys),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_max_early_data_size (fixture->server, 0x4000),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert_cmpptr ((session = r_tls_client_get_session (fixture->client)), !=, NULL);

  /* The resuming server now enforces a limit of 4 bytes, below the 8-byte
   * payload the client offers as 0-RTT. */
  r_tls_client_unref (fixture->client);
  r_tls_server_unref (fixture->server);
  fixture->server = r_test_tls13_new_server (fixture, keys);
  r_assert_cmpint (r_tls_server_set_max_early_data_size (fixture->server, 4),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((fixture->client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_session (fixture->client, session), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer)early, sizeof (early), sizeof (early), 0, NULL, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_early_data (fixture->client, app), ==, R_TLS_ERROR_OK);
  r_buffer_unref (app);

  fixture->cli_hs_done = fixture->srv_hs_done = FALSE;
  fixture->cli_error = fixture->srv_error = FALSE;
  r_queue_clear (&fixture->srv_out, r_buffer_unref);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);

  /* The server aborted the handshake on the over-long early data; the oversized
   * record was never delivered to the application. */
  r_assert (fixture->srv_error);
  r_assert (!fixture->srv_hs_done);
  r_assert_cmpuint (r_queue_size (&fixture->srv_app), ==, 0);

  r_tls_client_session_unref (session);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

/* In 1.3, alerts after the handshake are AEAD-protected (RFC 8446 5): the
 * server's close_notify goes out as an application_data record, the client
 * decrypts it, reports the orderly close and auto-responds with its own
 * protected close_notify. */
RTEST_F (rtlsclient, tls13_close_notify, RTEST_FAST)
{
  RBuffer * buf;
  RTLSParser parser = R_TLS_PARSER_INIT;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done);
  r_assert (fixture->srv_hs_done);

  r_assert (r_tls_server_close (fixture->server));
  r_assert_cmpptr ((buf = r_queue_pop (&fixture->srv_out)), !=, NULL);
  /* Protected: the record carries application_data, not a cleartext alert. */
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_APPLICATION_DATA);
  r_tls_parser_clear (&parser);

  r_tls_client_incoming_data (fixture->client, buf);
  r_buffer_unref (buf);
  r_assert (fixture->cli_closed);
  r_assert (!fixture->cli_error);
  r_assert (!fixture->srv_closed);   /* the initiator is not itself notified */

  /* The client auto-responded with its own protected close_notify. */
  r_assert_cmpptr ((buf = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_APPLICATION_DATA);
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);
}
RTEST_END;

/* With half_close the end of what the client sends isn't that of the session, and it can
 * come in one piece with the last data. */
RTEST_LOOP_F (rtlsclient, server_half_close, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions) * R_N_ELEMENTS (r_test_on_off))
{
  static const ruint8 last[] = { 'l', 'a', 's', 't' };
  static const ruint8 garbage[] = "not a record";
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls_versions);
  rboolean on = R_TEST_PICK (&left, r_test_on_off);
  rboolean open = on && !r_tls_version_is_dtls (version);
  RBuffer * buf, * data, * rest;

  r_assert_cmpint (r_tls_server_set_half_close (NULL, on), ==, R_TLS_ERROR_INVAL);
  r_assert_cmpint (r_tls_server_set_half_close (fixture->server, on), ==, R_TLS_ERROR_OK);
  r_test_tls_connect (fixture, version);

  r_assert_cmpptr ((data = r_buffer_new_dup (last, sizeof (last))), !=, NULL);
  r_assert (r_tls_client_send_appdata (fixture->client, data));
  r_assert (r_tls_client_close (fixture->client));
  r_assert_cmpptr ((rest = r_buffer_new_dup (garbage, sizeof (garbage))), !=, NULL);
  r_queue_push (&fixture->cli_out, rest);
  r_assert_cmpptr ((buf = r_test_tls_queue_agg (&fixture->cli_out)), !=, NULL);
  r_tls_server_incoming_data (fixture->server, buf);
  r_buffer_unref (buf);
  r_test_tls_assert_appdata (&fixture->srv_app, last, sizeof (last));
  r_assert (fixture->srv_closed);
  r_assert_cmpuint (r_queue_size (&fixture->srv_out), ==, open ? 0 : 1);

  /* There is no answer to what comes after it, and no second close. */
  r_assert (!fixture->srv_error);
  fixture->srv_closed = FALSE;
  r_test_tls_deliver (fixture, TRUE, garbage, sizeof (garbage));
  r_assert (!fixture->srv_closed && !fixture->srv_error);
  r_assert_cmpuint (r_queue_size (&fixture->srv_out), ==, open ? 0 : 1);

  r_assert_cmpint (r_tls_server_send_appdata (fixture->server, data), ==, open);
  r_assert_cmpint (r_tls_server_close (fixture->server), ==, open);
  r_assert_cmpuint (r_queue_size (&fixture->srv_out), ==, open ? 2 : 1);
  r_assert (!r_tls_server_send_appdata (fixture->server, data));
  r_assert (!r_tls_server_close (fixture->server));
  r_assert_cmpuint (r_queue_size (&fixture->srv_out), ==, open ? 2 : 1);
  r_buffer_unref (data);
}
RTEST_END;

/* A client that closes its side ahead of the answer can read that, and the end of it. */
RTEST_F (rtlsclient, tls13_server_half_close_answer, RTEST_FAST)
{
  static const ruint8 question[] = { '?' }, answer[] = { '4', '2' };
  static const ruint8 end[] = { R_TLS_ALERT_LEVEL_WARNING, R_TLS_ALERT_TYPE_CLOSE_NOTIFY };
  static const ruint8 update[] = {
    R_TLS_HANDSHAKE_TYPE_KEY_UPDATE, 0, 0, 1, R_TLS_KEY_UPDATE_REQUESTED };
  static const struct {
    RTLSContentType ct;
    const ruint8 * data;
  } expected[] = {
    { R_TLS_CONTENT_TYPE_APPLICATION_DATA, answer },
    { R_TLS_CONTENT_TYPE_ALERT, end },
  };
  RTestTls13Peer peer;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RBuffer * buf;
  rsize i;

  r_assert_cmpint (r_tls_server_set_half_close (fixture->server, TRUE), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_set_post_handshake_auth (fixture->client, TRUE), ==, R_TLS_ERROR_OK);
  r_test_tls13_peer_connect (fixture, &peer, R_TLS_VERSION_TLS_1_3);
  r_test_tls13_peer_done (fixture, &peer);
  r_assert (r_queue_is_empty (&fixture->srv_out));

  r_test_tls13_peer_send_content (fixture, &peer, R_TLS_CONTENT_TYPE_APPLICATION_DATA,
      question, sizeof (question));
  r_test_tls13_peer_send_content (fixture, &peer, R_TLS_CONTENT_TYPE_ALERT, end, sizeof (end));
  r_test_tls_assert_appdata (&fixture->srv_app, question, sizeof (question));
  r_assert (fixture->srv_closed);

  /* It is over for the client, whatever else it says. */
  r_test_tls13_peer_send_content (fixture, &peer, R_TLS_CONTENT_TYPE_APPLICATION_DATA,
      question, sizeof (question));
  r_test_tls13_peer_send_content (fixture, &peer, R_TLS_CONTENT_TYPE_HANDSHAKE, update, sizeof (update));
  r_assert_cmpint (r_tls_server_request_post_handshake_auth (fixture->server), ==, R_TLS_ERROR_WRONG_STATE);
  r_assert (r_queue_is_empty (&fixture->srv_app));
  r_assert (r_queue_is_empty (&fixture->srv_out));

  r_assert_cmpptr ((buf = r_buffer_new_dup (answer, sizeof (answer))), !=, NULL);
  r_assert (r_tls_server_send_appdata (fixture->server, buf));
  r_buffer_unref (buf);
  r_assert (r_tls_server_close (fixture->server));

  r_test_tls13_peer_set_key (&peer, peer.sched.sap, 3);
  for (i = 0; i < R_N_ELEMENTS (expected); i++) {
    r_assert_cmpptr ((buf = r_queue_pop (&fixture->srv_out)), !=, NULL);
    r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
    r_buffer_unref (buf);
    r_assert_cmpint (r_tls_parser_unprotect13 (&parser, peer.wk.cipher, peer.wk.iv, peer.wk.ivlen, i),
        ==, R_TLS_ERROR_OK);
    r_assert_cmpuint (parser.content, ==, expected[i].ct);
    r_assert_cmpuint (parser.fragment.size, ==, 2);
    r_assert_cmpmem (parser.fragment.data, ==, expected[i].data, 2);
    r_tls_parser_clear (&parser);
  }
  r_assert (r_queue_is_empty (&fixture->srv_out));
  r_assert (!fixture->srv_error);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* A session that isn't established has nothing to go on with. */
RTEST_F (rtlsclient, tls13_server_half_close_in_handshake, RTEST_FAST)
{
  static const ruint8 end[] = { R_TLS_ALERT_LEVEL_WARNING, R_TLS_ALERT_TYPE_CLOSE_NOTIFY };
  RTestTls13Peer peer;

  r_assert_cmpint (r_tls_server_set_half_close (fixture->server, TRUE), ==, R_TLS_ERROR_OK);
  r_test_tls13_peer_connect (fixture, &peer, R_TLS_VERSION_TLS_1_3);
  r_test_tls13_peer_send_content (fixture, &peer, R_TLS_CONTENT_TYPE_ALERT, end, sizeof (end));
  r_assert (fixture->srv_closed);
  r_assert (!fixture->srv_hs_done && !fixture->srv_error);
  r_assert_cmpuint (r_queue_size (&fixture->srv_out), ==, 1);
  r_assert (!r_tls_server_close (fixture->server));
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* The same at either end */
static void
r_test_tls_set_half_close (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, rboolean on)
{
  r_assert_cmpint (r_tls_client_set_half_close (fixture->client, on), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_half_close (fixture->server, on), ==, R_TLS_ERROR_OK);
}

static rboolean
r_test_tls_close_end (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, rboolean server)
{
  return server ? r_tls_server_close (fixture->server) : r_tls_client_close (fixture->client);
}

static rboolean
r_test_tls_key_update_end (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, rboolean server)
{
  return server ? r_tls_server_key_update (fixture->server, TRUE) :
      r_tls_client_key_update (fixture->client, TRUE);
}

static rboolean
r_test_tls_send_end (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, rboolean server,
    const ruint8 * data, rsize size)
{
  RBuffer * buf;
  rboolean ret;

  r_assert_cmpptr ((buf = r_buffer_new_dup (data, size)), !=, NULL);
  ret = server ? r_tls_server_send_appdata (fixture->server, buf) :
      r_tls_client_send_appdata (fixture->client, buf);
  r_buffer_unref (buf);
  return ret;
}

/* With half_close, what is sent before the other end hears of our close still arrives. */
RTEST_LOOP_F (rtlsclient, half_close_receives, RTEST_FAST, 0,
    R_N_ELEMENTS (r_test_tls_versions) * R_N_ELEMENTS (r_test_tls_ends) * R_N_ELEMENTS (r_test_on_off))
{
  static const ruint8 late[] = { 'l', 'a', 't', 'e' };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  rboolean on = R_TEST_PICK (&left, r_test_on_off);
  rboolean open = on && !r_tls_version_is_dtls (version);
  RQueue * out = server ? &fixture->srv_out : &fixture->cli_out;
  RQueue * app = server ? &fixture->srv_app : &fixture->cli_app;
  rboolean * closed = server ? &fixture->srv_closed : &fixture->cli_closed;

  r_assert_cmpint (r_tls_client_set_half_close (NULL, on), ==, R_TLS_ERROR_INVAL);
  r_test_tls_set_half_close (fixture, on);
  r_test_tls_connect (fixture, version);

  r_assert (r_test_tls_close_end (fixture, server));
  r_assert_cmpuint (r_queue_size (out), ==, 1);
  r_assert (!r_test_tls_close_end (fixture, server));
  r_assert (!r_test_tls_send_end (fixture, server, late, sizeof (late)));
  r_assert (!r_test_tls_key_update_end (fixture, server));

  /* It follows new keys, but can't answer with its own. */
  r_assert_cmpint (r_test_tls_key_update_end (fixture, !server), ==, r_test_tls_is_13 (version));
  r_assert (r_test_tls_send_end (fixture, !server, late, sizeof (late)));
  r_test_tls_relay (fixture, server);
  if (open)
    r_test_tls_assert_appdata (app, late, sizeof (late));
  r_assert (r_queue_is_empty (app));
  r_assert (!*closed);

  r_assert (r_test_tls_close_end (fixture, !server));
  r_test_tls_relay (fixture, server);
  r_assert_cmpint (*closed, ==, open);

  /* That was all, whatever else comes. */
  *closed = FALSE;
  r_test_tls_deliver (fixture, server, late, sizeof (late));
  r_assert (!*closed);
  r_assert (!fixture->cli_error && !fixture->srv_error);
  r_assert_cmpuint (r_queue_size (out), ==, 1);
}
RTEST_END;

/* Each end is done when it says so, whichever is first. */
RTEST_LOOP_F (rtlsclient, half_close_both_ends, RTEST_FAST, 0, R_N_ELEMENTS (r_test_stream_versions) * R_N_ELEMENTS (r_test_tls_ends))
{
  static const ruint8 answer[] = { '4', '2' };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_stream_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  rboolean * first = server ? &fixture->srv_closed : &fixture->cli_closed;
  rboolean * second = server ? &fixture->cli_closed : &fixture->srv_closed;

  r_test_tls_set_half_close (fixture, TRUE);
  r_test_tls_connect (fixture, version);

  r_assert (r_test_tls_close_end (fixture, server));
  r_test_tls_relay (fixture, !server);
  r_assert (*second && !*first);
  r_assert (r_queue_is_empty (server ? &fixture->cli_out : &fixture->srv_out));

  r_assert (r_test_tls_send_end (fixture, !server, answer, sizeof (answer)));
  r_test_tls_relay (fixture, server);
  r_test_tls_assert_appdata (server ? &fixture->srv_app : &fixture->cli_app, answer, sizeof (answer));
  r_assert (!*first);

  r_assert (r_test_tls_close_end (fixture, !server));
  r_assert (!r_test_tls_send_end (fixture, !server, answer, sizeof (answer)));
  r_test_tls_relay (fixture, server);
  r_assert (*first);
  r_assert (!r_test_tls_close_end (fixture, server));
  r_assert (!r_test_tls_close_end (fixture, !server));
  r_assert (r_queue_is_empty (&fixture->cli_out) && r_queue_is_empty (&fixture->srv_out));
  r_assert (!fixture->cli_error && !fixture->srv_error);
}
RTEST_END;

/* A close_notify is the last that is sent, so there is no alert for what is wrong after it. */
RTEST_LOOP_F (rtlsclient, half_close_no_alert, RTEST_FAST, 0, R_N_ELEMENTS (r_test_stream_versions) * R_N_ELEMENTS (r_test_tls_ends))
{
  static const ruint8 forged[R_TLS_RECORD_HDR_SIZE + 64] = {
    R_TLS_CONTENT_TYPE_APPLICATION_DATA, 0x03, 0x03, 0, 64 };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_stream_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);

  r_test_tls_set_half_close (fixture, TRUE);
  r_test_tls_connect (fixture, version);

  r_assert (r_test_tls_close_end (fixture, server));
  r_test_tls_deliver (fixture, server, forged, sizeof (forged));
  r_assert (server ? fixture->srv_error : fixture->cli_error);
  r_assert_cmpint (server ? fixture->srv_alert : fixture->cli_alert, ==, R_TLS_ALERT_TYPE_BAD_RECORD_MAC);
  r_assert_cmpuint (r_queue_size (server ? &fixture->srv_out : &fixture->cli_out), ==, 1);
}
RTEST_END;

/* A client that has closed its side can't tell who it is any more. */
RTEST_F (rtlsclient, tls13_half_close_certificate_request, RTEST_FAST)
{
  static const ruint8 late[] = { 'l', 'a', 't', 'e' };

  r_test_tls_set_half_close (fixture, TRUE);
  r_assert_cmpint (r_tls_client_set_post_handshake_auth (fixture->client, TRUE), ==, R_TLS_ERROR_OK);
  r_test_tls_connect (fixture, R_TLS_VERSION_TLS_1_3);
  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        R_TLS_CLIENT_CERT_MODE_REQUEST), ==, R_TLS_ERROR_OK);

  r_assert (r_tls_client_close (fixture->client));
  r_assert_cmpint (r_tls_server_request_post_handshake_auth (fixture->server), ==, R_TLS_ERROR_OK);
  r_assert (r_test_tls_send_end (fixture, TRUE, late, sizeof (late)));
  r_test_tls_relay (fixture, FALSE);
  r_test_tls_assert_appdata (&fixture->cli_app, late, sizeof (late));
  r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, 1);
  r_assert (!fixture->cli_error);

  /* Nor can a server ask once its own side is closed. */
  r_assert (r_tls_server_close (fixture->server));
  r_assert_cmpint (r_tls_server_request_post_handshake_auth (fixture->server), ==, R_TLS_ERROR_WRONG_STATE);
}
RTEST_END;

RTEST_F (rtlsclient, dtls_loopback, RTEST_FAST)
{
  r_test_tls_loopback (fixture, R_TLS_VERSION_DTLS_1_2);
}
RTEST_END;

/* DTLS 1.3 (RFC 9147) 1-RTT loopback over the unified record layer: the same
 * 1.3 handshake as TLS, reframed onto DTLS records (unified header, encrypted
 * sequence numbers, epochs). RSA server cert -> rsa_pss_rsae_sha256. */
RTEST_F (rtlsclient, dtls13_loopback_rsa, RTEST_FAST)
{
  r_test_tls13_loopback_version (fixture, R_TLS_VERSION_DTLS_1_3);
}
RTEST_END;

/* ECDSA server certificate over DTLS 1.3: CertificateVerify uses
 * ecdsa_secp256r1_sha256. */
RTEST_F (rtlsclient, dtls13_loopback_ecdsa, RTEST_FAST)
{
  RCryptoCert * cert;
  RCryptoKey * pk;

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem_ecdsa, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem_ecdsa, -1, NULL, 0)), !=, NULL);
  r_assert_cmpint (r_tls_server_set_cert (fixture->server, cert, pk), ==, R_TLS_ERROR_OK);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);

  r_test_tls13_loopback_version (fixture, R_TLS_VERSION_DTLS_1_3);
}
RTEST_END;

/* DTLS 1.3 forcing the ChaCha20-Poly1305 suite: exercises the ChaCha20 variant
 * of the record sequence-number masking on both endpoints. */
RTEST_F (rtlsclient, dtls13_loopback_chacha20, RTEST_FAST)
{
  fixture->force_suite = R_TLS_CS_CHACHA20_POLY1305_SHA256;
  r_test_tls13_loopback_version (fixture, R_TLS_VERSION_DTLS_1_3);
}
RTEST_END;

/* DTLS 1.3 HelloRetryRequest: the server requires secp384r1 but the client
 * offers a secp256r1 key_share, so the server answers with an HRR (return-
 * routability over the DTLS framing) and the client retries with a secp384r1
 * share. Completing the handshake proves the DTLS HRR path -- transcript rewrite
 * (message_hash), cookie echo, and the second ClientHello -- works. */
RTEST_F (rtlsclient, dtls13_loopback_hrr, RTEST_FAST)
{
  r_assert_cmpint (r_tls_server_set_key_share_group (fixture->server,
        R_TLS_SUPPORTED_GROUP_SECP384R1), ==, R_TLS_ERROR_OK);
  r_test_tls13_loopback_version (fixture, R_TLS_VERSION_DTLS_1_3);
}
RTEST_END;

/* Each side numbers its handshake messages from 0 on, the ServerHello after a
 * HelloRetryRequest included (RFC 9147 5.2). A gap has the peer wait for the
 * message that seems to be missing. */
RTEST_F (rtlsclient, dtls13_hrr_message_seq, RTEST_FAST)
{
  RQueue * q[] = { &fixture->cli_out, &fixture->srv_out };
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RBuffer * buf;
  ruint i;

  r_assert_cmpint (r_tls_server_set_key_share_group (fixture->server,
        R_TLS_SUPPORTED_GROUP_SECP384R1), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);

  for (i = 0; i < 4; i++) {     /* two each of ClientHello and ServerHello */
    r_assert_cmpptr ((buf = r_queue_pop (q[i % 2])), !=, NULL);
    r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));
    r_assert_cmpuint (info.size, >, R_DTLS_RECORD_HDR_SIZE + R_DTLS_HS_HDR_SIZE);
    r_assert_cmpuint (info.data[R_DTLS_RECORD_HDR_SIZE], ==,
        i % 2 == 0 ? R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO : R_TLS_HANDSHAKE_TYPE_SERVER_HELLO);
    r_assert_cmpuint (r_load_be16 (info.data + R_DTLS_RECORD_HDR_SIZE + 4), ==, i / 2);
    r_assert (r_buffer_unmap (buf, &info));
    if (i % 2 == 0)
      r_tls_server_incoming_data (fixture->server, buf);
    else
      r_tls_client_incoming_data (fixture->client, buf);
    r_buffer_unref (buf);
  }
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done);
  r_assert (fixture->srv_hs_done);
}
RTEST_END;

/* A replayed DTLS 1.3 record is dropped by the anti-replay window (RFC 9147
 * 4.5.1): deliver an application-data record once, then re-deliver the identical
 * record; the second copy authenticates but is not surfaced a second time. */
RTEST_F (rtlsclient, dtls13_replay_dropped, RTEST_FAST)
{
  static const ruint8 payload[] = { 'r', 'e', 'p', 'l', 'a', 'y' };
  RBuffer * app, * rec, * dup;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done);
  r_assert (fixture->srv_hs_done);

  /* Client sends one application-data record. */
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer) payload, sizeof (payload), sizeof (payload), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_client_send_appdata (fixture->client, app));
  r_buffer_unref (app);
  r_assert_cmpptr ((rec = r_queue_pop (&fixture->cli_out)), !=, NULL);
  dup = r_buffer_ref (rec);   /* keep an identical copy to replay */

  /* First delivery is accepted and surfaced. */
  r_tls_server_incoming_data (fixture->server, rec);
  r_buffer_unref (rec);
  r_test_tls_assert_appdata (&fixture->srv_app, payload, sizeof (payload));

  /* The replay authenticates (valid record) but the window drops it: no new
   * application data and no error. */
  r_tls_server_incoming_data (fixture->server, dup);
  r_buffer_unref (dup);
  r_assert (r_queue_is_empty (&fixture->srv_app));
  r_assert (!fixture->srv_error);
}
RTEST_END;

/* DTLS 1.3 handshake reassembly (RFC 9147 5.5): a small fragment cap splits the
 * flight (notably the Certificate) into multiple DTLS handshake fragments; the
 * handshake completes only if the peer reassembles them. */
RTEST_F (rtlsclient, dtls13_loopback_fragmented, RTEST_FAST)
{
  r_assert_cmpint (r_tls_client_set_dtls_handshake_fragment (fixture->client, 48),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_dtls_handshake_fragment (fixture->server, 48),
      ==, R_TLS_ERROR_OK);
  r_test_tls13_loopback_version (fixture, R_TLS_VERSION_DTLS_1_3);
}
RTEST_END;

/* DTLS 1.3 reassembly with reordering: the flight is fragmented and the encrypted
 * records are delivered in reverse, so the peer must buffer out-of-order messages
 * and out-of-order fragments and reassemble them in message_seq order. */
RTEST_F (rtlsclient, dtls13_reassembly_reordered, RTEST_FAST)
{
  r_assert_cmpint (r_tls_client_set_dtls_handshake_fragment (fixture->client, 48),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_dtls_handshake_fragment (fixture->server, 48),
      ==, R_TLS_ERROR_OK);

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);

  r_test_tls_loopback_pump_reorder (fixture);

  r_assert (fixture->cli_hs_done);
  r_assert (fixture->srv_hs_done);
  r_assert (!fixture->cli_error);
  r_assert (!fixture->srv_error);
  r_assert_cmpuint (r_tls_client_get_version (fixture->client), ==, R_TLS_VERSION_DTLS_1_3);
}
RTEST_END;

/* DTLS 1.3 flight retransmission (RFC 9147 5.8): drop the server's first flight,
 * advance the (test) clock past the retransmit timeout and run the loop so the
 * retransmit timers fire; the resent flight then completes the handshake. */
RTEST_F (rtlsclient, dtls13_retransmit_lost_flight, RTEST_FAST)
{
  RBuffer * buf;
  RClockTime now;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);

  /* Deliver the ClientHello; the server emits its flight and arms a retransmit. */
  while ((buf = r_queue_pop (&fixture->cli_out)) != NULL) {
    r_tls_server_incoming_data (fixture->server, buf);
    r_buffer_unref (buf);
  }
  r_assert (!fixture->srv_hs_done);
  r_assert (!r_queue_is_empty (&fixture->srv_out));

  /* Lose the server's flight entirely. */
  r_queue_clear (&fixture->srv_out, r_buffer_unref);
  r_assert (!fixture->cli_hs_done);

  /* Fire the retransmit timers. */
  now = r_clock_get_time (fixture->clock);
  r_assert (r_test_clock_update_time (fixture->clock, now + 2 * R_SECOND));
  r_ev_loop_run (fixture->evloop, R_EV_LOOP_RUN_NOWAIT);

  /* The server retransmitted its flight; drive the rest to completion. */
  r_assert (!r_queue_is_empty (&fixture->srv_out));
  r_test_tls_loopback_pump (fixture);

  r_assert (fixture->cli_hs_done);
  r_assert (fixture->srv_hs_done);
  r_assert (!fixture->cli_error);
  r_assert (!fixture->srv_error);
}
RTEST_END;

/* Bring over what both ends send until neither has more, but lose the records whose bit is
 * set in @lost, counting from @count. */
static void
r_test_dtls_pump_lossy (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, ruint64 lost, rsize * count)
{
  RBuffer * buf;
  rboolean server;

  do {
    server = !r_queue_is_empty (&fixture->cli_out);
    if ((buf = r_queue_pop (server ? &fixture->cli_out : &fixture->srv_out)) == NULL)
      break;
    if (*count >= 64 || ((lost >> *count) & 1) == 0)
      r_test_tls_deliver_buffer (fixture, server, buf);
    (*count)++;
    r_buffer_unref (buf);
  } while (TRUE);
}

static void
r_test_tls_wait (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, RClockTimeDiff time)
{
  r_assert (r_test_clock_update_time (fixture->clock, r_clock_get_time (fixture->clock) + time));
  r_ev_loop_run (fixture->evloop, R_EV_LOOP_RUN_NOWAIT);
}

/* After a while neither end has anything left to say about the handshake. */
static void
r_test_dtls_assert_settles (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture)
{
  rsize i, count = 64;

  for (i = 0; i < 20; i++) {
    r_test_tls_wait (fixture, 70 * R_SECOND);
    r_assert (i < 2 || (r_queue_is_empty (&fixture->cli_out) && r_queue_is_empty (&fixture->srv_out)));
    r_test_dtls_pump_lossy (fixture, 0, &count);
  }
  r_assert (!fixture->cli_error && !fixture->srv_error);
  r_test_tls_assert_works (fixture);
}

static rboolean
r_test_tls_client_has_session (RTLSClient * client)
{
  RTLSClientSession * session = r_tls_client_get_session (client);

  if (session != NULL)
    r_tls_client_session_unref (session);
  return session != NULL;
}

/* Handshakes that don't have the same flights, and more records than any of them has. */
static const struct {
  RTLSVersion version;          /* of the client, which offers 1.2 with 1.3 */
  rboolean hrr, mutual, tickets;
  rboolean server12;            /* the server has no 1.3 */
  rboolean cookie;              /* and it asks for one */
} r_test_dtls_handshakes[] = {
  { R_TLS_VERSION_DTLS_1_3, FALSE, FALSE, FALSE, FALSE, FALSE },
  { R_TLS_VERSION_DTLS_1_3, TRUE, FALSE, FALSE, FALSE, FALSE },
  { R_TLS_VERSION_DTLS_1_3, FALSE, TRUE, FALSE, FALSE, FALSE },
  { R_TLS_VERSION_DTLS_1_2, FALSE, FALSE, FALSE, FALSE, FALSE },
  { R_TLS_VERSION_DTLS_1_2, FALSE, TRUE, FALSE, FALSE, FALSE },
  { R_TLS_VERSION_DTLS_1_3, FALSE, FALSE, TRUE, FALSE, FALSE },
  { R_TLS_VERSION_DTLS_1_3, FALSE, FALSE, FALSE, TRUE, FALSE },
  { R_TLS_VERSION_DTLS_1_3, FALSE, TRUE, FALSE, TRUE, FALSE },
  { R_TLS_VERSION_DTLS_1_3, FALSE, FALSE, FALSE, FALSE, TRUE },
  { R_TLS_VERSION_DTLS_1_3, TRUE, TRUE, FALSE, FALSE, TRUE },
  { R_TLS_VERSION_DTLS_1_2, FALSE, FALSE, FALSE, FALSE, TRUE },
  { R_TLS_VERSION_DTLS_1_3, FALSE, TRUE, FALSE, TRUE, TRUE },
};
#define R_TEST_DTLS_MAX_RECORDS   16
#define R_TEST_DTLS_LOSSY_RUNS    32

static const ruint8 r_test_dtls_addr[] = { 192, 0, 2, 1, 0x11, 0x51 };

static void
r_test_dtls_start_handshake (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, rsize which)
{
  if (r_test_dtls_handshakes[which].cookie) {
    RTLSSessionTicketKeys * keys;
    r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);
    r_assert_cmpint (r_tls_server_set_dtls_cookie (fixture->server, keys, r_test_dtls_addr, sizeof (r_test_dtls_addr)),
        ==, R_TLS_ERROR_OK);
    r_tls_session_ticket_keys_unref (keys);
  }
  if (r_test_dtls_handshakes[which].hrr)
    r_assert_cmpint (r_tls_server_set_key_share_group (fixture->server,
          R_TLS_SUPPORTED_GROUP_SECP384R1), ==, R_TLS_ERROR_OK);
  if (r_test_dtls_handshakes[which].mutual) {
    r_test_tls_set_client_cert (fixture, testcertpem, testpkpem);
    r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
          R_TLS_CLIENT_CERT_MODE_REQUIRE), ==, R_TLS_ERROR_OK);
  }
  if (r_test_dtls_handshakes[which].tickets) {
    RTLSSessionTicketKeys * keys;
    r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);
    r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server, keys), ==, R_TLS_ERROR_OK);
    r_tls_session_ticket_keys_unref (keys);
  }
  if (r_test_dtls_handshakes[which].server12)
    r_assert_cmpint (r_tls_server_set_version_range (fixture->server,
          R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_2), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        r_test_dtls_handshakes[which].version), ==, R_TLS_ERROR_OK);
}

/* Whatever record is lost, the one that sent it sends it again (RFC 6347 4.2.4, RFC 9147
 * 5.8). */
RTEST_LOOP_F (rtlsclient, dtls_lost_record, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_handshakes) * R_TEST_DTLS_MAX_RECORDS)
{
  rsize left = __i;
  rsize which = r_test_pick_index (&left, R_N_ELEMENTS (r_test_dtls_handshakes));
  rsize i, count = 0;

  r_test_dtls_start_handshake (fixture, which);
  r_test_dtls_pump_lossy (fixture, RUINT64_CONSTANT (1) << left, &count);
  for (i = 0; i < 2 && !(fixture->cli_hs_done && fixture->srv_hs_done); i++) {
    r_test_tls_wait (fixture, 2 * R_SECOND);
    r_test_dtls_pump_lossy (fixture, 0, &count);
  }
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_test_dtls_assert_settles (fixture);
  r_assert (r_test_tls_client_has_session (fixture->client) == r_test_dtls_handshakes[which].tickets);
}
RTEST_END;

#define R_TEST_DTLS_FRAG          100
#define R_TEST_DTLS_FRAG_RECORDS  42      /* no less than any of them has with that */
#define R_TEST_DTLS_COOKIE_REQUEST 200    /* no less than what asks for a cookie, which isn't split */

static void
r_test_dtls_start_fragmented (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, rsize which)
{
  r_assert_cmpint (r_tls_client_set_dtls_handshake_fragment (fixture->client, R_TEST_DTLS_FRAG), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_dtls_handshake_fragment (fixture->server, R_TEST_DTLS_FRAG), ==, R_TLS_ERROR_OK);
  r_test_dtls_start_handshake (fixture, which);
}

/* No datagram of a handshake is larger than the path takes, the hellos in the clear included.
 * That is for the handshake alone: application data is not split. */
RTEST_LOOP_F (rtlsclient, dtls_fragmented, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_handshakes))
{
  static const rsize hdrs = R_DTLS_RECORD_HDR_SIZE + R_DTLS_HS_HDR_SIZE, sealed = 24;
  ruint8 data[4 * R_TEST_DTLS_FRAG];
  rsize full[2] = { 0, 0 }, size, count = 0;
  rboolean server = TRUE, asked = !r_test_dtls_handshakes[__i].cookie;
  RBuffer * buf;
  ruint8 ct = 0;

  r_test_dtls_start_fragmented (fixture, __i);
  do {
    while ((buf = r_queue_pop (server ? &fixture->cli_out : &fixture->srv_out)) != NULL) {
      size = r_buffer_get_size (buf);
      r_buffer_extract (buf, 0, &ct, 1);
      r_assert_cmpuint (size, <=, server || asked ? hdrs + R_TEST_DTLS_FRAG + sealed : R_TEST_DTLS_COOKIE_REQUEST);
      asked |= !server;
      full[server] += ct == R_TLS_CONTENT_TYPE_HANDSHAKE && size == hdrs + R_TEST_DTLS_FRAG;
      r_test_tls_deliver_buffer (fixture, server, buf);
      r_buffer_unref (buf);
      count++;
    }
    server = !server;
  } while (!r_queue_is_empty (&fixture->cli_out) || !r_queue_is_empty (&fixture->srv_out));
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert_cmpuint (full[TRUE], >, 0);
  r_assert_cmpuint (full[FALSE], >, 0);
  r_assert_cmpuint (count, <=, R_TEST_DTLS_FRAG_RECORDS);

  r_memset (data, 0x55, sizeof (data));
  r_assert_cmpptr ((buf = r_buffer_new_dup (data, sizeof (data))), !=, NULL);
  r_assert (r_tls_client_send_appdata (fixture->client, buf));
  r_assert (r_tls_server_send_appdata (fixture->server, buf));
  r_buffer_unref (buf);
  r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, 1);
  r_assert_cmpuint (r_queue_size (&fixture->srv_out), ==, 1);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_assert_appdata (&fixture->srv_app, data, sizeof (data));
  r_test_tls_assert_appdata (&fixture->cli_app, data, sizeof (data));
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* A fragment that is lost comes again. */
RTEST_LOOP_F (rtlsclient, dtls_lost_fragment, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_handshakes) * R_TEST_DTLS_FRAG_RECORDS)
{
  rsize left = __i, i, count = 0;

  r_test_dtls_start_fragmented (fixture, r_test_pick_index (&left, R_N_ELEMENTS (r_test_dtls_handshakes)));
  r_test_dtls_pump_lossy (fixture, RUINT64_CONSTANT (1) << left, &count);
  for (i = 0; i < 2 && !(fixture->cli_hs_done && fixture->srv_hs_done); i++) {
    r_test_tls_wait (fixture, 2 * R_SECOND);
    r_test_dtls_pump_lossy (fixture, 0, &count);
  }
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* Deliver the start of a message that isn't the one in @buf, but has its number, if that one is
 * in the clear. */
static void
r_test_dtls_deliver_forged (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, rboolean server,
    RBuffer * buf, rboolean type)
{
  ruint8 rec[R_DTLS_RECORD_HDR_SIZE + R_DTLS_HS_HDR_SIZE + 1], hdr[R_DTLS_RECORD_HDR_SIZE + R_DTLS_HS_HDR_SIZE];
  const ruint8 * hs = hdr + R_DTLS_RECORD_HDR_SIZE;
  rsize hdrlen;
  ruint16 len;

  if (r_buffer_extract (buf, 0, hdr, sizeof (hdr)) < sizeof (hdr) ||
      hdr[0] != R_TLS_CONTENT_TYPE_HANDSHAKE || r_load_be16 (hdr + 3) != 0)
    return;
  len = r_load_be16 (hs + 2);
  r_assert_cmpint (r_dtls_write_handshake (rec, sizeof (rec), &hdrlen, R_TLS_VERSION_DTLS_1_2,
        type ? R_TLS_HANDSHAKE_TYPE_KEY_UPDATE : (RTLSHandshakeType) hs[0],
        (ruint16) (type && len > 1 ? len : len + 2), 0, 1000, r_load_be16 (hs + 4), 0, 1), ==, R_TLS_ERROR_OK);
  r_store_be16 (rec + R_DTLS_RECORD_HDR_SIZE - 2, R_DTLS_HS_HDR_SIZE + 1);
  rec[hdrlen] = 0xa5;
  r_assert (r_test_tls_deliver (fixture, server, rec, sizeof (rec)));
}

static const ruint16 r_test_dtls_forged_frags[] = { 0, R_TEST_DTLS_FRAG };
static const RTLSHandshakeType r_test_dtls_forged_types[] = { R_TLS_HANDSHAKE_TYPE_HELLO_REQUEST,
  R_TLS_HANDSHAKE_TYPE_FINISHED, R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO, R_TLS_HANDSHAKE_TYPE_HELLO_VERIFY_REQUEST };

/* What anyone can send ahead of a message doesn't keep that from being taken. In between the
 * fragments of one, it costs what has come of it, but not what is sent again. */
RTEST_LOOP_F (rtlsclient, dtls_forged_fragment, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_handshakes) * R_N_ELEMENTS (r_test_on_off) * R_N_ELEMENTS (r_test_dtls_forged_frags))
{
  rsize left = __i, which = r_test_pick_index (&left, R_N_ELEMENTS (r_test_dtls_handshakes)), i, again, count = 0;
  rboolean type = R_TEST_PICK (&left, r_test_on_off), server = TRUE;
  ruint16 frag = r_test_dtls_forged_frags[left];
  RBuffer * buf;

  r_assert_cmpint (r_tls_client_set_dtls_handshake_fragment (fixture->client, frag), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_dtls_handshake_fragment (fixture->server, frag), ==, R_TLS_ERROR_OK);
  r_test_dtls_start_handshake (fixture, which);
  for (i = 0; i < 12 && !(fixture->cli_hs_done && fixture->srv_hs_done); i++) {
    while ((buf = r_queue_pop (server ? &fixture->cli_out : &fixture->srv_out)) != NULL) {
      r_test_dtls_deliver_forged (fixture, server, buf, type);
      r_test_tls_deliver_buffer (fixture, server, buf);
      r_buffer_unref (buf);
    }
    /* The rest of a large flight goes out before its start is sent again. */
    for (again = 0; frag > 0 && again < 2; again++) {
      r_test_tls_wait (fixture, 35 * R_SECOND);
      r_test_tls_relay (fixture, server);
    }
    server = !server;
  }
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_test_dtls_pump_lossy (fixture, 0, &count);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* A whole message that anyone sends ahead of one in the clear is dropped if it can't come next,
 * so it doesn't end the handshake. */
RTEST_LOOP_F (rtlsclient, dtls_forged_message, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_handshakes) * R_N_ELEMENTS (r_test_dtls_forged_types))
{
  rsize left = __i, count;
  rboolean server = TRUE;
  RTLSHandshakeType type;
  RBuffer * buf;

  r_test_dtls_start_handshake (fixture, r_test_pick_index (&left, R_N_ELEMENTS (r_test_dtls_handshakes)));
  type = r_test_dtls_forged_types[left];
  do {
    count = r_queue_size (&fixture->cli_out) + r_queue_size (&fixture->srv_out);
    while ((buf = r_queue_pop (server ? &fixture->cli_out : &fixture->srv_out)) != NULL) {
      ruint8 rec[R_DTLS_RECORD_HDR_SIZE + R_DTLS_HS_HDR_SIZE], * hs = rec + R_DTLS_RECORD_HDR_SIZE;
      if (r_buffer_extract (buf, 0, rec, sizeof (rec)) == sizeof (rec) &&
          rec[0] == R_TLS_CONTENT_TYPE_HANDSHAKE && r_load_be16 (rec + 3) == 0 && hs[0] != type) {
        r_store_be16 (rec + R_DTLS_RECORD_HDR_SIZE - 2, R_DTLS_HS_HDR_SIZE);
        hs[0] = (ruint8) type;
        r_memclear (hs + 1, 3);                                             /* no body */
        r_memclear (hs + 6, 6);
        r_assert (r_test_tls_deliver (fixture, server, rec, sizeof (rec)));
      }
      r_test_tls_deliver_buffer (fixture, server, buf);
      r_buffer_unref (buf);
    }
    server = !server;
  } while (count > 0);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* A server that no client has said a word to yet keeps nothing for later but what is of a ClientHello. */
RTEST_LOOP_F (rtlsclient, dtls_forged_before_hello, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_handshakes))
{
  static const RTLSHandshakeType types[] = { R_TLS_HANDSHAKE_TYPE_CERTIFICATE, R_TLS_HANDSHAKE_TYPE_CLIENT_KEY_EXCHANGE };
  ruint8 rec[R_DTLS_RECORD_HDR_SIZE + R_DTLS_HS_HDR_SIZE];
  rsize i, hdrlen;

  r_test_dtls_start_handshake (fixture, __i);
  for (i = 0; i < 2 * R_N_ELEMENTS (types); i++) {
    r_assert_cmpint (r_dtls_write_handshake (rec, sizeof (rec), &hdrlen, R_TLS_VERSION_DTLS_1_2,
          types[i % 2], 0, 0, i, (ruint16) (1 + i / 2), 0, 0), ==, R_TLS_ERROR_OK);
    r_assert (r_test_tls_deliver (fixture, TRUE, rec, hdrlen));
  }
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* The same with a quarter of all records, those that are sent again included. */
RTEST_LOOP_F (rtlsclient, dtls_lost_records, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_handshakes) * R_TEST_DTLS_LOSSY_RUNS)
{
  ruint64 lost, x = 0;
  rsize i, count;

  r_test_dtls_start_handshake (fixture, __i % R_N_ELEMENTS (r_test_dtls_handshakes));
  for (i = 0; i < 24 && !(fixture->cli_hs_done && fixture->srv_hs_done); i++) {
    x = ((ruint64) __i << 32 | i) * RUINT64_CONSTANT (0x9e3779b97f4a7c15);
    x = (x ^ (x >> 30)) * RUINT64_CONSTANT (0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * RUINT64_CONSTANT (0x94d049bb133111eb);
    lost = x ^ (x >> 31);
    x = (lost ^ (lost >> 30)) * RUINT64_CONSTANT (0xbf58476d1ce4e5b9);
    lost &= x ^ (x >> 31);
    count = 0;
    r_test_dtls_pump_lossy (fixture, lost, &count);
    r_test_tls_wait (fixture, 31 * R_SECOND);       /* a cookie is good for 4 minutes */
  }
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* A server that asks for cookies made with @keys. */
static void
r_test_dtls_new_cookie_server (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, RTLSSessionTicketKeys * keys)
{
  r_tls_server_unref (fixture->server);
  fixture->server = r_test_tls13_new_server (fixture, keys);
  r_assert_cmpint (r_tls_server_set_dtls_cookie (fixture->server, keys, r_test_dtls_addr, sizeof (r_test_dtls_addr)),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
}

/* Give the server a ClientHello, and expect that it does no more than ask for a cookie. */
static RBuffer *
r_test_dtls_expect_cookie_request (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, RBuffer * ch, RTLSVersion version)
{
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHandshakeType type;
  ruint64 seqno;
  ruint16 msgseq, chseq;
  RBuffer * buf;

  r_assert_cmpptr (ch, !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, ch), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_handshake_full (&parser, &type, NULL, &chseq, NULL, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (type, ==, R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO);
  seqno = parser.seqno;
  r_tls_parser_clear (&parser);

  r_assert (r_test_tls_deliver_buffer (fixture, TRUE, ch));
  r_assert (!r_tls_server_get_dtls_cookie_verified (fixture->server));
  r_assert_cmpptr (r_tls_server_get_server_name (fixture->server), ==, NULL);
  r_assert (!fixture->srv_error);

  r_assert_cmpptr ((buf = r_queue_pop (&fixture->srv_out)), !=, NULL);
  r_assert (r_queue_is_empty (&fixture->srv_out));
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_handshake_full (&parser, &type, NULL, &msgseq, NULL, NULL), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.seqno, ==, seqno);
  r_assert_cmpuint (msgseq, ==, chseq);
  if (version == R_TLS_VERSION_DTLS_1_2) {
    r_assert_cmpint (type, ==, R_TLS_HANDSHAKE_TYPE_HELLO_VERIFY_REQUEST);
    r_assert_cmphex (parser.version, ==, R_TLS_VERSION_DTLS_1_0);
    r_assert_cmpuint (parser.fragment.size, ==, R_DTLS_HS_HDR_SIZE + 3 + 32);   /* some clients keep to the limit of 1.0 */
  } else {
    ruint8 retry[R_TLS_HELLO_RANDOM_BYTES];
    RTLSHelloMsg hello;
    r_assert_cmpint (type, ==, R_TLS_HANDSHAKE_TYPE_SERVER_HELLO);
    r_assert_cmpint (r_tls_parser_parse_hello (&parser, &hello), ==, R_TLS_ERROR_OK);
    r_tls13_hello_retry_random (retry);
    r_assert_cmpmem (hello.random, ==, retry, sizeof (retry));
  }
  r_tls_parser_clear (&parser);
  return buf;
}

/* The ClientHello with the cookie for @version. */
static RBuffer *
r_test_dtls_hello_with_cookie (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, RTLSVersion version)
{
  RBuffer * ch, * request;

  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version), ==, R_TLS_ERROR_OK);
  ch = r_queue_pop (&fixture->cli_out);
  request = r_test_dtls_expect_cookie_request (fixture, ch, version);
  r_buffer_unref (ch);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);
  r_test_tls_deliver_buffer (fixture, FALSE, request);
  r_buffer_unref (request);
  r_assert_cmpptr ((ch = r_queue_pop (&fixture->cli_out)), !=, NULL);
  return ch;
}

/* A server that asks for a cookie keeps nothing until it has that, so any server with the same
 * keys can go on from there (RFC 6347 4.2.1, RFC 9147 5.1). */
RTEST_LOOP_F (rtlsclient, dtls_cookie, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_versions) * R_N_ELEMENTS (r_test_on_off) * R_N_ELEMENTS (r_test_on_off))
{
  static const ruint8 alert[] = { R_TLS_CONTENT_TYPE_ALERT, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2,
    R_TLS_ALERT_LEVEL_FATAL, R_TLS_ALERT_TYPE_HANDSHAKE_FAILURE };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_dtls_versions);
  rboolean another = R_TEST_PICK (&left, r_test_on_off);
  rboolean group = R_TEST_PICK (&left, r_test_on_off);
  RTLSSessionTicketKeys * keys;
  RBuffer * ch;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);
  r_test_dtls_new_cookie_server (fixture, keys);
  if (group)
    r_assert_cmpint (r_tls_server_set_key_share_group (fixture->server, R_TLS_SUPPORTED_GROUP_SECP384R1), ==, R_TLS_ERROR_OK);
  ch = r_test_dtls_hello_with_cookie (fixture, version);

  /* There is no session yet that this could end. */
  r_test_tls_deliver (fixture, TRUE, alert, sizeof (alert));
  r_assert (!fixture->srv_error);

  /* It is up to the client to send its ClientHello again. */
  r_test_tls_wait (fixture, 100 * R_SECOND);
  r_assert (r_queue_is_empty (&fixture->srv_out));
  r_queue_clear (&fixture->cli_out, r_buffer_unref);

  if (another) {
    r_test_dtls_new_cookie_server (fixture, keys);
    if (group)
      r_assert_cmpint (r_tls_server_set_key_share_group (fixture->server, R_TLS_SUPPORTED_GROUP_SECP384R1), ==, R_TLS_ERROR_OK);
  }
  r_assert (r_test_tls_deliver_buffer (fixture, TRUE, ch));
  r_buffer_unref (ch);
  r_assert (r_tls_server_get_dtls_cookie_verified (fixture->server));
  r_assert_cmpint (r_tls_server_set_dtls_cookie (fixture->server, NULL, NULL, 0), ==, R_TLS_ERROR_WRONG_STATE);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert_cmphex (r_tls_server_get_version (fixture->server), ==, version);
  r_assert_cmpmem (fixture->cli_exported, ==, fixture->srv_exported, sizeof (fixture->srv_exported));
  r_test_dtls_assert_settles (fixture);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

static const struct {
  RClockTimeDiff wait;          /* before it comes back */
  ruint rotations;              /* of the keys in the meantime */
  rboolean keys, addr, random, suites, damaged; /* what isn't as it was */
  rboolean good;
} r_test_dtls_returned_cookies[] = {
  { 239 * R_SECOND, 0, FALSE, FALSE, FALSE, FALSE, FALSE, TRUE },
  { 241 * R_SECOND, 0, FALSE, FALSE, FALSE, FALSE, FALSE, FALSE },
  { 0, 2, FALSE, FALSE, FALSE, FALSE, FALSE, TRUE },
  { 0, 3, FALSE, FALSE, FALSE, FALSE, FALSE, FALSE },
  { 0, 0, TRUE, FALSE, FALSE, FALSE, FALSE, FALSE },
  { 0, 0, FALSE, TRUE, FALSE, FALSE, FALSE, FALSE },
  { 0, 0, FALSE, FALSE, TRUE, FALSE, FALSE, FALSE },
  { 0, 0, FALSE, FALSE, FALSE, TRUE, FALSE, FALSE },
  { 0, 0, FALSE, FALSE, FALSE, FALSE, TRUE, FALSE },
};

/* A cookie is for one address and one ClientHello, for a while. Any other is none in 1.2, so
 * that the client gets a new one. In 1.3 it can't, as there is just one HelloRetryRequest. In
 * neither does it touch the server, as anyone can send it. */
RTEST_LOOP_F (rtlsclient, dtls_returned_cookie, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_versions) * R_N_ELEMENTS (r_test_dtls_returned_cookies))
{
  static const ruint8 other[] = { 192, 0, 2, 2, 0x11, 0x51 };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_dtls_versions);
  RTLSSessionTicketKeys * keys, * fresh;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHelloMsg hello;
  RTLSHelloExt ext = R_TLS_HELLO_EXT_INIT;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  const ruint8 * cookie;
  ruint8 * p;
  ruint16 cookielen;
  RBuffer * ch, * request;
  RTLSError e;
  ruint i;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);
  r_assert_cmpptr ((fresh = r_tls_session_ticket_keys_new ()), !=, NULL);
  r_test_dtls_new_cookie_server (fixture, keys);
  ch = r_test_dtls_hello_with_cookie (fixture, version);

  r_test_tls_wait (fixture, r_test_dtls_returned_cookies[left].wait);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);
  for (i = 0; i < r_test_dtls_returned_cookies[left].rotations; i++)
    r_assert (r_tls_session_ticket_keys_rotate (keys));
  if (r_test_dtls_returned_cookies[left].keys)
    r_assert_cmpint (r_tls_server_set_dtls_cookie (fixture->server, fresh, r_test_dtls_addr, sizeof (r_test_dtls_addr)), ==, R_TLS_ERROR_OK);
  if (r_test_dtls_returned_cookies[left].addr)
    r_assert_cmpint (r_tls_server_set_dtls_cookie (fixture->server, keys, other, sizeof (other)), ==, R_TLS_ERROR_OK);

  r_assert_cmpint (r_tls_parser_init_buffer (&parser, ch), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &hello), ==, R_TLS_ERROR_OK);
  cookie = hello.cookie;
  cookielen = hello.cookielen;
  if (version == R_TLS_VERSION_DTLS_1_3) {
    for (e = r_tls_hello_msg_extension_first (&hello, &ext); e == R_TLS_ERROR_OK && ext.type != R_TLS_EXT_TYPE_COOKIE;
        e = r_tls_hello_msg_extension_next (&hello, &ext));
    r_assert_cmpint (e, ==, R_TLS_ERROR_OK);
    cookie = r_tls_hello_ext_cookie (&ext, &cookielen);
  }
  r_assert_cmpuint (cookielen, >, 0);
  r_assert (r_buffer_map (ch, &info, R_MEM_MAP_RW));
  if (r_test_dtls_returned_cookies[left].damaged) {
    r_assert_cmpptr ((p = r_mem_scan_data (info.data, info.size, cookie, cookielen)), !=, NULL);
    p[cookielen - 1] ^= 1;
  }
  if (r_test_dtls_returned_cookies[left].random) {
    r_assert_cmpptr ((p = r_mem_scan_data (info.data, info.size, hello.random, R_TLS_HELLO_RANDOM_BYTES)), !=, NULL);
    p[0] ^= 1;
  }
  if (r_test_dtls_returned_cookies[left].suites) {
    r_assert_cmpptr ((p = r_mem_scan_data (info.data, info.size, hello.cs, hello.cslen)), !=, NULL);
    p[hello.cslen - 1] ^= 1;
  }
  r_buffer_unmap (ch, &info);
  r_tls_parser_clear (&parser);

  if (r_test_dtls_returned_cookies[left].good) {
    r_assert (r_test_tls_deliver_buffer (fixture, TRUE, ch));
    r_assert (r_tls_server_get_dtls_cookie_verified (fixture->server));
  } else if (version == R_TLS_VERSION_DTLS_1_2) {
    request = r_test_dtls_expect_cookie_request (fixture, ch, version);
    if (!r_test_dtls_returned_cookies[left].random)
      r_test_tls_deliver_buffer (fixture, FALSE, request);
    r_buffer_unref (request);
  } else {
    r_assert (r_test_tls_deliver_buffer (fixture, TRUE, ch));
    r_assert (!r_tls_server_get_dtls_cookie_verified (fixture->server));
    r_assert (!fixture->srv_error);
    r_assert_cmpuint (r_queue_size (&fixture->srv_out), ==, 1);
    r_test_tls_relay (fixture, FALSE);
    r_assert (fixture->cli_error);
    r_assert_cmpint (fixture->cli_alert, ==, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER);
  }
  r_buffer_unref (ch);

  /* The server is there for the next one. */
  if (r_queue_is_empty (&fixture->cli_out) && !r_test_dtls_returned_cookies[left].good) {
    r_tls_client_unref (fixture->client);
    r_assert_cmpptr ((fixture->client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
    r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version), ==, R_TLS_ERROR_OK);
    fixture->cli_error = FALSE;
  }
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert (r_tls_server_get_dtls_cookie_verified (fixture->server));
  r_test_dtls_assert_settles (fixture);
  r_tls_session_ticket_keys_unref (keys);
  r_tls_session_ticket_keys_unref (fresh);
}
RTEST_END;

/* The client resumes its session after it, but it has no place for early data (RFC 8446
 * 4.2.10), so that comes after the handshake. */
RTEST_LOOP_F (rtlsclient, dtls13_cookie_resumption, RTEST_FAST, 0, R_N_ELEMENTS (r_test_on_off))
{
  static const ruint8 data[] = { 'e', 'a', 'r', 'l', 'y' };
  rboolean early = r_test_on_off[__i];
  RTLSSessionTicketKeys * keys;
  RTLSClientSession * session;
  RBuffer * app;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);
  fixture->early_data_size = 0x4000;
  session = r_test_tls13_session (fixture, R_TLS_VERSION_DTLS_1_3, keys);
  r_test_dtls_new_cookie_server (fixture, keys);
  r_assert_cmpint (r_tls_client_set_session (fixture->client, session), ==, R_TLS_ERROR_OK);
  if (early) {
    r_assert_cmpptr ((app = r_buffer_new_dup (data, sizeof (data))), !=, NULL);
    r_assert_cmpint (r_tls_client_set_early_data (fixture->client, app), ==, R_TLS_ERROR_OK);
    r_buffer_unref (app);
  }
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, early ? 2 : 1);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert (r_tls_server_get_dtls_cookie_verified (fixture->server));
  r_assert_cmpuint (fixture->verify_calls, ==, 0);
  r_assert (!r_tls_server_get_early_data_accepted (fixture->server));
  r_assert (!r_tls_client_get_early_data_accepted (fixture->client));
  if (early)
    r_test_tls_assert_appdata (&fixture->srv_app, data, sizeof (data));
  r_test_dtls_assert_settles (fixture);
  r_tls_client_session_unref (session);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

static RTLSError
r_test_tls_sni_dtls_cookie (rpointer ctx, const rchar * name, rpointer session)
{
  (void) ctx;
  (void) name;
  r_assert_cmpint (r_tls_server_set_dtls_cookie (session, NULL, NULL, 0), ==, R_TLS_ERROR_WRONG_STATE);
  return R_TLS_ERROR_OK;
}

/* It is too late to ask for a cookie, or not to, once a ClientHello is being answered. */
RTEST_LOOP_F (rtlsclient, dtls_cookie_for_name, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_versions))
{
  r_assert_cmpint (r_tls_server_set_server_name_cb (fixture->server, r_test_tls_sni_dtls_cookie), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_set_server_name (fixture->client, "www.example.org"), ==, R_TLS_ERROR_OK);
  r_test_tls_connect (fixture, r_test_dtls_versions[__i]);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* Until the cookie is there the application hears of no one. */
RTEST_LOOP_F (rtlsclient, dtls_cookie_server_name, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_versions))
{
  RTLSSessionTicketKeys * keys;
  RBuffer * ch;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);
  r_test_dtls_new_cookie_server (fixture, keys);
  r_assert_cmpint (r_tls_server_set_server_name_cb (fixture->server, r_tlsclient_test_sni), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_set_server_name (fixture->client, "www.example.org"), ==, R_TLS_ERROR_OK);
  ch = r_test_dtls_hello_with_cookie (fixture, r_test_dtls_versions[__i]);
  r_assert (!fixture->sni_cb_called);
  r_assert (r_test_tls_deliver_buffer (fixture, TRUE, ch));
  r_buffer_unref (ch);
  r_assert (fixture->sni_cb_called);
  r_assert_cmpstr (fixture->sni_seen, ==, "www.example.org");
  r_assert_cmpstr (r_tls_server_get_server_name (fixture->server), ==, "www.example.org");
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_test_dtls_assert_settles (fixture);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

/* The ServerHello has the suite of the HelloRetryRequest or the client refuses it (RFC 8446
 * 4.1.4), so another that is preferred by then ends the handshake. */
RTEST_F (rtlsclient, dtls13_cookie_other_suite, RTEST_FAST)
{
  RTLSSessionTicketKeys * keys;
  RBuffer * ch;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);
  r_test_dtls_new_cookie_server (fixture, keys);
  fixture->force_suite = R_TLS_CS_AES_128_GCM_SHA256;
  fixture->second_suite = R_TLS_CS_AES_256_GCM_SHA384;
  ch = r_test_dtls_hello_with_cookie (fixture, R_TLS_VERSION_DTLS_1_3);
  fixture->force_suite = R_TLS_CS_AES_256_GCM_SHA384;
  r_test_tls_deliver_buffer (fixture, TRUE, ch);
  r_buffer_unref (ch);
  r_assert (fixture->srv_error);
  r_assert_cmpint (fixture->srv_alert, ==, R_TLS_ALERT_TYPE_HANDSHAKE_FAILURE);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

/* The digest in the cookie is that of the suite, which can be the longer one. */
RTEST_F (rtlsclient, dtls13_cookie_sha384, RTEST_FAST)
{
  RTLSSessionTicketKeys * keys;
  RBuffer * ch;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);
  r_test_dtls_new_cookie_server (fixture, keys);
  fixture->force_suite = R_TLS_CS_AES_256_GCM_SHA384;
  ch = r_test_dtls_hello_with_cookie (fixture, R_TLS_VERSION_DTLS_1_3);
  r_test_tls_deliver_buffer (fixture, TRUE, ch);
  r_buffer_unref (ch);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert (r_tls_server_get_dtls_cookie_verified (fixture->server));
  r_test_dtls_assert_settles (fixture);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

/* A ClientHello that is no good gets an alert, but it can be from anyone, so the server goes on
 * without it. */
RTEST_F (rtlsclient, dtls_cookie_refused_hello, RTEST_FAST)
{
  RTLSSessionTicketKeys * keys;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);
  r_test_dtls_new_cookie_server (fixture, keys);
  r_assert_cmpint (r_tls_server_set_version_range (fixture->server,
        R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_2), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_set_version_range (fixture->client,
        R_TLS_VERSION_DTLS_1_3, R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_relay (fixture, TRUE);
  r_assert_cmpuint (r_queue_size (&fixture->srv_out), ==, 1);
  r_test_tls_relay (fixture, FALSE);
  r_assert (fixture->cli_error);
  r_assert_cmpint (fixture->cli_alert, ==, R_TLS_ALERT_TYPE_PROTOCOL_VERSION);
  r_assert (!fixture->srv_error);

  r_tls_client_unref (fixture->client);
  r_assert_cmpptr ((fixture->client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
  fixture->cli_error = FALSE;
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_test_dtls_assert_settles (fixture);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

/* It isn't for TLS, which has no such exchange and would be the way around it. Nor does a datagram
 * that makes no sense matter, before or after it has asked. */
RTEST_LOOP_F (rtlsclient, dtls_cookie_no_tls, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_versions) * R_N_ELEMENTS (r_test_on_off) * R_N_ELEMENTS (r_test_stream_versions))
{
  static const ruint8 alert[] = { R_TLS_CONTENT_TYPE_ALERT, 3, 3, 0, 2, R_TLS_ALERT_LEVEL_FATAL, R_TLS_ALERT_TYPE_HANDSHAKE_FAILURE };
  rsize left = __i, i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_dtls_versions);
  rboolean asked = R_TEST_PICK (&left, r_test_on_off);
  RTLSSessionTicketKeys * keys;
  RTLSClient * other;
  RBuffer * tls, * ch = NULL;

  r_assert_cmpptr ((other = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_start (other, fixture->evloop, fixture->prng, r_test_stream_versions[left]), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((tls = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_tls_client_unref (other);

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);
  r_test_dtls_new_cookie_server (fixture, keys);
  if (asked)
    ch = r_test_dtls_hello_with_cookie (fixture, version);
  r_test_tls_deliver_buffer (fixture, TRUE, tls);
  r_buffer_unref (tls);
  r_test_tls_deliver (fixture, TRUE, alert, sizeof (alert));
  for (i = 0; i < R_N_ELEMENTS (r_test_dtls_garbage); i++)
    r_test_tls_deliver (fixture, TRUE, r_test_dtls_garbage[i].data, r_test_dtls_garbage[i].size);
  r_assert (r_queue_is_empty (&fixture->srv_out));
  r_assert (!fixture->srv_error);

  if (asked) {
    r_test_tls_deliver_buffer (fixture, TRUE, ch);
    r_buffer_unref (ch);
  } else {
    r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version), ==, R_TLS_ERROR_OK);
  }
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert (r_tls_server_get_dtls_cookie_verified (fixture->server));
  r_test_dtls_assert_settles (fixture);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

/* A server that has sent a HelloRetryRequest without it can't start on another. */
RTEST_F (rtlsclient, dtls13_cookie_after_hrr, RTEST_FAST)
{
  RTLSSessionTicketKeys * keys;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);
  r_test_dtls_start_handshake (fixture, 1);
  r_test_tls_relay (fixture, TRUE);
  r_assert_cmpint (r_tls_server_set_dtls_cookie (fixture->server, keys, r_test_dtls_addr, sizeof (r_test_dtls_addr)),
      ==, R_TLS_ERROR_WRONG_STATE);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

RTEST_F (rtlsclient, dtls_cookie_arguments, RTEST_FAST)
{
  RTLSSessionTicketKeys * keys;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);
  r_assert_cmpint (r_tls_server_set_dtls_cookie (NULL, keys, r_test_dtls_addr, sizeof (r_test_dtls_addr)), ==, R_TLS_ERROR_INVAL);
  r_assert_cmpint (r_tls_server_set_dtls_cookie (fixture->server, keys, NULL, 0), ==, R_TLS_ERROR_INVAL);
  r_assert_cmpint (r_tls_server_set_dtls_cookie (fixture->server, keys, r_test_dtls_addr, 0), ==, R_TLS_ERROR_INVAL);
  r_assert (!r_tls_server_get_dtls_cookie_verified (NULL));

  /* Without keys it doesn't ask. */
  r_assert_cmpint (r_tls_server_set_dtls_cookie (fixture->server, keys, r_test_dtls_addr, sizeof (r_test_dtls_addr)), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_dtls_cookie (fixture->server, NULL, NULL, 0), ==, R_TLS_ERROR_OK);
  r_test_tls_connect (fixture, R_TLS_VERSION_DTLS_1_2);
  r_assert (!r_tls_server_get_dtls_cookie_verified (fixture->server));
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

/* The HelloRetryRequest answers the first ClientHello, so only the second is sent again. */
RTEST_F (rtlsclient, dtls13_hrr_lost_hello, RTEST_FAST)
{
  r_assert_cmpint (r_tls_server_set_key_share_group (fixture->server,
        R_TLS_SUPPORTED_GROUP_SECP384R1), ==, R_TLS_ERROR_OK);
  r_test_dtls_start_handshake (fixture, 0);
  r_test_tls_relay (fixture, TRUE);
  r_test_tls_relay (fixture, FALSE);
  r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, 1);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);

  r_test_tls_wait (fixture, 70 * R_SECOND);
  r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, 1);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* Anyone can send an ACK in the clear, so a ClientHello or a HelloRetryRequest that is lost
 * is sent again all the same. */
RTEST_LOOP_F (rtlsclient, dtls13_forged_ack, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends))
{
  static const RDtls13RecordNumber nums[] = { { 0, 0 }, { 0, 1 }, { 0, 2 }, { 0, 3 } };
  ruint8 rec[R_DTLS_RECORD_HDR_SIZE + sizeof (ruint16) + R_N_ELEMENTS (nums) * 16] = {
    R_TLS_CONTENT_TYPE_ACK, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 9 };
  rboolean server = r_test_tls_ends[__i];
  RQueue * q = server ? &fixture->srv_out : &fixture->cli_out;
  rsize size;

  r_test_dtls_start_handshake (fixture, 1);
  if (server)
    r_test_tls_relay (fixture, TRUE);
  r_assert_cmpuint (r_queue_size (q), ==, 1);
  r_queue_clear (q, r_buffer_unref);

  r_assert_cmpint (r_dtls13_write_ack (rec + R_DTLS_RECORD_HDR_SIZE, sizeof (rec) - R_DTLS_RECORD_HDR_SIZE,
        &size, nums, R_N_ELEMENTS (nums)), ==, R_TLS_ERROR_OK);
  r_store_be16 (rec + R_DTLS_RECORD_HDR_SIZE - 2, (ruint16) size);
  r_test_tls_deliver (fixture, server, rec, sizeof (rec));
  r_test_tls_wait (fixture, 2 * R_SECOND);
  r_assert_cmpuint (r_queue_size (q), ==, 1);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* Lose what an end has sent, and expect it again after @msecs and no sooner. */
static void
r_test_dtls_expect_resend (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, rboolean server, ruint msecs)
{
  RQueue * q = server ? &fixture->srv_out : &fixture->cli_out;

  r_assert_cmpuint (r_queue_size (q), >, 0);
  r_queue_clear (q, r_buffer_unref);
  r_test_tls_wait (fixture, (msecs - 1) * R_MSECOND);
  r_assert_cmpuint (r_queue_size (q), ==, 0);
  r_test_tls_wait (fixture, R_MSECOND);
  r_assert_cmpuint (r_queue_size (q), >, 0);
}

/* A flight waits for as long as the one before it had to (RFC 6347 4.2.4.1). */
RTEST_LOOP_F (rtlsclient, dtls_timeout_is_kept, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_versions))
{
  r_test_dtls_start_handshake (fixture, r_test_dtls_versions[__i] == R_TLS_VERSION_DTLS_1_3 ? 0 : 3);
  r_test_dtls_expect_resend (fixture, FALSE, 1000);
  r_test_dtls_expect_resend (fixture, FALSE, 2000);
  r_test_tls_relay (fixture, TRUE);
  r_test_tls_relay (fixture, FALSE);
  r_test_dtls_expect_resend (fixture, FALSE, 4000);
  r_queue_clear (&fixture->srv_out, r_buffer_unref);
  r_test_dtls_expect_resend (fixture, FALSE, 8000);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* Once a message is acknowledged without that it was sent again, the time that it took tells
 * how long to wait for the next one (RFC 9147 5.8.2), but not less than at first. */
RTEST_LOOP_F (rtlsclient, dtls13_timeout_from_round_trip, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends))
{
  static const struct { ruint msecs, next; } trips[] = { { 0, 1000 }, { 900, 1350 }, { 100, 1000 }, { 600, 1000 } };
  rboolean server = r_test_tls_ends[__i];
  rsize i;

  r_test_dtls_start_handshake (fixture, 0);
  r_test_tls_loopback_pump (fixture);

  for (i = 0; i < R_N_ELEMENTS (trips); i++) {
    r_assert (server ? r_tls_server_key_update (fixture->server, FALSE) :
        r_tls_client_key_update (fixture->client, FALSE));
    r_test_tls_wait (fixture, trips[i].msecs * R_MSECOND);
    r_test_tls_loopback_pump (fixture);

    r_assert (server ? r_tls_server_key_update (fixture->server, FALSE) :
        r_tls_client_key_update (fixture->client, FALSE));
    r_test_dtls_expect_resend (fixture, server, trips[i].next);
    r_test_tls_loopback_pump (fixture);
  }
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* The first record of a flight tells that ours has arrived, but if the rest never comes the
 * handshake fails for it instead of waiting forever. */
RTEST_LOOP_F (rtlsclient, dtls_partial_flight_times_out, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends) * R_N_ELEMENTS (r_test_dtls_versions))
{
  rsize left = __i;
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  rboolean * error = server ? &fixture->srv_error : &fixture->cli_error;
  RBuffer * buf;
  rsize i;

  r_test_dtls_start_handshake (fixture, R_TEST_PICK (&left, r_test_dtls_versions) == R_TLS_VERSION_DTLS_1_3 ? 2 : 4);
  r_test_tls_relay (fixture, TRUE);
  if (server)
    r_test_tls_relay (fixture, FALSE);
  r_assert_cmpptr ((buf = r_queue_pop (server ? &fixture->cli_out : &fixture->srv_out)), !=, NULL);
  r_test_tls_deliver_buffer (fixture, server, buf);
  r_buffer_unref (buf);

  for (i = 0; i < 30 && !*error; i++)
    r_test_tls_wait (fixture, 10 * R_SECOND);
  r_assert (*error);
  r_assert_cmpuint (i, >, 20);
  r_assert (server ? !fixture->srv_hs_done : !fixture->cli_hs_done);
}
RTEST_END;

/* If nothing is said of the size that the path takes, what is too large for it goes out in
 * parts after a few tries (RFC 6347 4.1.1.1, RFC 9147 4.4). */
RTEST_LOOP_F (rtlsclient, dtls_backs_off_to_fragments, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_versions))
{
  rchar names[8][200];
  const rchar * protocols[R_N_ELEMENTS (names)];
  ruint8 staple[3000];
  rsize i, whole[2] = { 0, 0 }, size;
  rboolean server;
  RBuffer * buf;

  for (i = 0; i < R_N_ELEMENTS (names); i++) {
    r_memset (names[i], 'a' + (int) i, sizeof (names[i]) - 1);
    names[i][sizeof (names[i]) - 1] = 0;
    protocols[i] = names[i];
  }
  r_memset (staple, 0x5a, sizeof (staple));
  r_assert_cmpint (r_tls_client_set_alpn_protocols (fixture->client, protocols, R_N_ELEMENTS (protocols)), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_request_ocsp (fixture->client, TRUE), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_ocsp_response (fixture->server, staple, sizeof (staple)), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        r_test_dtls_versions[__i]), ==, R_TLS_ERROR_OK);

  for (i = 0; i < 8 && !(fixture->cli_hs_done && fixture->srv_hs_done); i++) {
    while ((server = !r_queue_is_empty (&fixture->cli_out)) || !r_queue_is_empty (&fixture->srv_out)) {
      buf = r_queue_pop (server ? &fixture->cli_out : &fixture->srv_out);
      if ((size = r_buffer_get_size (buf)) <= 1173)
        r_test_tls_deliver_buffer (fixture, server, buf);
      else
        whole[server]++;
      r_buffer_unref (buf);
    }
    r_test_tls_wait (fixture, 70 * R_SECOND);
  }
  r_assert_cmpuint (whole[TRUE], ==, 3);
  r_assert_cmpuint (whole[FALSE], >=, 3);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert_cmpptr (r_tls_client_get_ocsp_response (fixture->client, &size), !=, NULL);
  r_assert_cmpuint (size, ==, sizeof (staple));
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* What was sent whole can still arrive after that, and its ACK is for all of the fragments. */
RTEST_F (rtlsclient, dtls13_ack_after_back_off, RTEST_FAST)
{
  RQueue first = R_QUEUE_INIT;
  ruint8 staple[3000];
  RBuffer * buf;
  rsize i, size;

  r_memset (staple, 0x5a, sizeof (staple));
  r_assert_cmpint (r_tls_client_request_ocsp (fixture->client, TRUE), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_ocsp_response (fixture->server, staple, sizeof (staple)), ==, R_TLS_ERROR_OK);
  r_test_dtls_start_handshake (fixture, 0);
  r_test_tls_relay (fixture, TRUE);
  while ((buf = r_queue_pop (&fixture->srv_out)) != NULL)
    r_assert_cmpptr (r_queue_push (&first, buf), !=, NULL);
  for (i = 0; i < 4; i++) {
    r_queue_clear (&fixture->srv_out, r_buffer_unref);
    r_test_tls_wait (fixture, 10 * R_SECOND);
  }
  for (size = 0; (buf = r_queue_pop (&fixture->srv_out)) != NULL; r_buffer_unref (buf)) {
    r_assert_cmpuint (r_buffer_get_size (buf), <=, 1173);
    size += r_buffer_get_size (buf);
  }
  r_assert_cmpuint (size, >, sizeof (staple));

  /* All but the Finished. */
  while (r_queue_size (&first) > 1) {
    buf = r_queue_pop (&first);
    r_test_tls_deliver_buffer (fixture, FALSE, buf);
    r_buffer_unref (buf);
  }
  r_queue_clear (&first, r_buffer_unref);
  r_test_tls_wait (fixture, 70 * R_SECOND);
  r_queue_clear (&fixture->srv_out, r_buffer_unref);
  r_test_tls_relay (fixture, TRUE);
  r_queue_clear (&fixture->srv_out, r_buffer_unref);
  r_test_tls_wait (fixture, 70 * R_SECOND);
  for (i = size = 0; i < r_queue_size (&fixture->srv_out); i++) {
    buf = r_queue_pop (&fixture->srv_out);
    size += r_buffer_get_size (buf);
    r_assert_cmpptr (r_queue_push (&fixture->srv_out, buf), !=, NULL);
  }
  r_assert_cmpuint (size, >, 0);
  r_assert_cmpuint (size, <, 200);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* It counts too when the client asks for the flight, which it can do each time before the
 * server's timer fires. */
RTEST_F (rtlsclient, dtls12_backs_off_for_repeats, RTEST_FAST)
{
  ruint8 staple[3000];
  RBuffer * hello, * buf;
  rsize i, large;

  r_memset (staple, 0x5a, sizeof (staple));
  r_assert_cmpint (r_tls_client_request_ocsp (fixture->client, TRUE), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_ocsp_response (fixture->server, staple, sizeof (staple)), ==, R_TLS_ERROR_OK);
  r_test_dtls_start_handshake (fixture, 3);
  r_assert_cmpptr ((hello = r_queue_pop (&fixture->cli_out)), !=, NULL);
  for (i = 0; i < 4; i++) {
    r_test_tls_deliver_buffer (fixture, TRUE, hello);
    for (large = 0; (buf = r_queue_pop (&fixture->srv_out)) != NULL; r_buffer_unref (buf)) {
      if (r_buffer_get_size (buf) > 1173)
        large++;
      else if (i == 3)
        r_test_tls_deliver_buffer (fixture, FALSE, buf);
    }
    r_assert_cmpuint (large, ==, i < 3 ? 1 : 0);
  }
  r_buffer_unref (hello);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* Each time that a flight is sent again the wait for an answer is twice as long, up to a
 * minute, and after eight times that is that (RFC 6347 4.2.4.1, RFC 9147 5.8.2). */
RTEST_LOOP_F (rtlsclient, dtls_retransmit_backoff, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_versions) * R_N_ELEMENTS (r_test_tls_ends))
{
  static const ruint8 waits[] = { 1, 2, 4, 8, 16, 32, 60, 60 };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_dtls_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  RQueue * q = server ? &fixture->srv_out : &fixture->cli_out;
  rboolean * error = server ? &fixture->srv_error : &fixture->cli_error;
  rsize i, flight;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version), ==, R_TLS_ERROR_OK);
  if (server)
    r_test_tls_relay (fixture, TRUE);
  r_assert_cmpuint ((flight = r_queue_size (q)), >, 0);

  for (i = 0; i < R_N_ELEMENTS (waits); i++) {
    r_queue_clear (q, r_buffer_unref);
    r_test_tls_wait (fixture, waits[i] * R_SECOND - R_MSECOND);
    r_assert_cmpuint (r_queue_size (q), ==, 0);
    r_test_tls_wait (fixture, R_MSECOND);
    r_assert_cmpuint (r_queue_size (q), ==, flight);
  }
  r_test_tls_wait (fixture, 60 * R_SECOND - R_MSECOND);
  r_assert (!*error);
  r_test_tls_wait (fixture, R_MSECOND);
  r_assert (*error);
  r_assert_cmpuint (r_queue_size (q), ==, flight);
}
RTEST_END;

/* An end that sends its flight once more hasn't got the answer to it, so that is sent
 * again right away, in records of their own (RFC 6347 4.2.4). It takes the last message to
 * tell, not just one with its number, and without keys there is an end to it. */
RTEST_F (rtlsclient, dtls12_repeated_flight, RTEST_FAST)
{
  static const ruint8 types[] = { R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO, R_TLS_HANDSHAKE_TYPE_SERVER_HELLO_DONE };
  ruint8 forged[R_DTLS_RECORD_HDR_SIZE + R_DTLS_HS_HDR_SIZE] = {
    R_TLS_CONTENT_TYPE_HANDSHAKE, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, R_DTLS_HS_HDR_SIZE };
  RBuffer * hello, * done = NULL, * last, * buf;
  ruint64 seq = 0;
  ruint8 hdr[R_DTLS_RECORD_HDR_SIZE];
  rsize flight, i, count;

  r_test_dtls_start_handshake (fixture, 3);
  r_assert_cmpptr ((hello = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_test_tls_deliver_buffer (fixture, TRUE, hello);
  r_assert_cmpuint ((flight = r_queue_size (&fixture->srv_out)), >=, 3);
  for (i = 0; i < R_N_ELEMENTS (types); i++) {
    forged[R_DTLS_RECORD_HDR_SIZE] = types[i];
    r_test_tls_deliver (fixture, TRUE, forged, sizeof (forged));
    r_assert_cmpuint (r_queue_size (&fixture->srv_out), ==, flight);
  }
  for (i = 1; i < 12; i++) {
    r_test_tls_deliver_buffer (fixture, TRUE, hello);
    r_assert_cmpuint (r_queue_size (&fixture->srv_out), ==, flight * MIN (i + 1, 9));
  }
  r_buffer_unref (hello);

  for (i = 0; (buf = r_queue_pop (&fixture->srv_out)) != NULL; i++) {
    r_assert_cmpuint (r_buffer_extract (buf, 0, hdr, sizeof (hdr)), ==, sizeof (hdr));
    r_assert_cmpuint (r_load_be64 (hdr + 3), ==, seq++);
    if (i < flight)
      r_test_tls_deliver_buffer (fixture, FALSE, buf);
    if (i == flight)
      r_assert_cmpuint ((count = r_queue_size (&fixture->cli_out)), ==, 3);
    if (i >= flight && i < 2 * flight) {
      r_test_tls_deliver_buffer (fixture, FALSE, buf);
      r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, i == 2 * flight - 1 ? 6 : 3);
    }
    if (i == 2 * flight - 1)
      done = r_buffer_ref (buf);
    r_buffer_unref (buf);
  }

  /* The client's flight, which the server answers with its last. */
  for (i = 0; i < 6; i++) {
    r_assert_cmpptr ((buf = r_queue_pop (&fixture->cli_out)), !=, NULL);
    r_test_tls_deliver_buffer (fixture, TRUE, buf);
    r_buffer_unref (buf);
    r_assert_cmpuint (r_queue_size (&fixture->srv_out), ==, i < 2 ? 0 : i < 5 ? 2 : 4);
  }
  r_assert (fixture->srv_hs_done);

  /* It is the answer to a Finished, which the client goes on with until it gets one. */
  for (i = 0; i < 12; i++) {
    r_queue_clear (&fixture->srv_out, r_buffer_unref);
    r_test_tls_deliver_buffer (fixture, FALSE, done);
    if (r_queue_size (&fixture->cli_out) == 0)
      break;
    while ((last = r_queue_pop (&fixture->cli_out)) != NULL) {
      r_test_tls_deliver_buffer (fixture, TRUE, last);
      r_buffer_unref (last);
    }
    r_assert_cmpuint (r_queue_size (&fixture->srv_out), ==, 2);
  }
  r_assert_cmpuint (i, ==, 7);
  r_buffer_unref (done);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* KeyUpdates from one end, from the other, and that cross, and a CertificateRequest. */
static const struct { rboolean cli_update, srv_update, auth; } r_test_dtls13_after[] = {
  { TRUE, FALSE, FALSE }, { FALSE, TRUE, FALSE }, { TRUE, TRUE, FALSE }, { FALSE, FALSE, TRUE }
};

/* What comes after the handshake is sent again too, until there is an ACK (RFC 9147 5.8.4). */
RTEST_LOOP_F (rtlsclient, dtls13_lost_post_handshake, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls13_after) * R_TEST_DTLS_MAX_RECORDS)
{
  rsize left = __i;
  rsize what = r_test_pick_index (&left, R_N_ELEMENTS (r_test_dtls13_after));
  rboolean auth = r_test_dtls13_after[what].auth;
  rsize i, count = 0;

  r_test_tls_set_client_cert (fixture, testcertpem, testpkpem);
  r_assert_cmpint (r_tls_client_set_post_handshake_auth (fixture->client, TRUE), ==, R_TLS_ERROR_OK);
  r_test_dtls_start_handshake (fixture, 0);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);

  if (r_test_dtls13_after[what].cli_update)
    r_assert (r_tls_client_key_update (fixture->client, r_test_dtls13_after[what].srv_update));
  if (r_test_dtls13_after[what].srv_update)
    r_assert (r_tls_server_key_update (fixture->server, TRUE));
  if (auth)
    r_assert_cmpint (r_tls_server_request_post_handshake_auth (fixture->server), ==, R_TLS_ERROR_OK);
  r_test_dtls_pump_lossy (fixture, RUINT64_CONSTANT (1) << left, &count);
  for (i = 0; i < 2; i++) {
    r_test_tls_wait (fixture, 2 * R_SECOND);
    r_test_dtls_pump_lossy (fixture, 0, &count);
  }
  r_test_tls_wait (fixture, 2 * R_SECOND);
  r_assert (r_queue_is_empty (&fixture->cli_out) && r_queue_is_empty (&fixture->srv_out));
  r_assert_cmpint (fixture->srv_ph_auth_called, ==, auth);
  r_assert_cmpint (r_tls_server_get_peer_cert (fixture->server) != NULL, ==, auth);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* The keys stay until the peer has everything that was sent under them, so that whatever is
 * lost can be sent again. Data gets through all the time. */
RTEST_LOOP_F (rtlsclient, dtls13_key_updates_after_lost_message, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends) * R_TEST_DTLS_MAX_RECORDS)
{
  rsize left = __i;
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  rsize i, count = 0;

  r_test_tls_set_client_cert (fixture, testcertpem, testpkpem);
  r_assert_cmpint (r_tls_client_set_post_handshake_auth (fixture->client, TRUE), ==, R_TLS_ERROR_OK);
  r_test_tls_connect (fixture, R_TLS_VERSION_DTLS_1_3);

  r_assert (server ? r_tls_server_key_update (fixture->server, FALSE) :
      r_tls_client_key_update (fixture->client, FALSE));
  r_assert_cmpint (r_tls_server_request_post_handshake_auth (fixture->server), ==, R_TLS_ERROR_OK);
  r_test_dtls_pump_lossy (fixture, RUINT64_CONSTANT (1) << left, &count);
  for (i = 0; i < 3; i++) {
    if (server)
      r_tls_server_key_update (fixture->server, FALSE);
    else
      r_tls_client_key_update (fixture->client, FALSE);
    r_test_tls_loopback_pump (fixture);
    r_test_tls_assert_works (fixture);
  }

  for (i = 0; i < 3; i++) {
    r_test_tls_wait (fixture, 2 * R_SECOND);
    r_test_tls_loopback_pump (fixture);
  }
  r_assert (fixture->srv_ph_auth_called && fixture->srv_ph_auth_ok);
  r_assert (server ? r_tls_server_key_update (fixture->server, FALSE) :
      r_tls_client_key_update (fixture->client, FALSE));
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* A session goes on without a message that is never acknowledged, but what comes after it
 * has to wait for it, so the next one gives it another chance. */
RTEST_F (rtlsclient, dtls13_give_up_post_handshake, RTEST_FAST)
{
  RBuffer * buf;
  rsize i;

  r_test_dtls_start_handshake (fixture, 5);
  r_test_tls_relay (fixture, TRUE);
  r_test_tls_relay (fixture, FALSE);
  r_test_tls_relay (fixture, TRUE);
  r_assert_cmpptr ((buf = r_queue_pop (&fixture->srv_out)), !=, NULL);     /* the ticket */
  r_buffer_unref (buf);
  r_test_tls_relay (fixture, FALSE);
  for (i = 0; i < 12; i++) {
    r_test_tls_wait (fixture, 70 * R_SECOND);
    r_assert_cmpuint (r_queue_size (&fixture->srv_out), ==, i < 8 ? 1 : 0);
    r_queue_clear (&fixture->srv_out, r_buffer_unref);
    r_test_tls_assert_works (fixture);
  }

  r_assert (r_tls_server_key_update (fixture->server, FALSE));
  r_test_tls_loopback_pump (fixture);
  r_assert (r_test_tls_client_has_session (fixture->client));
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* So does an ACK for a part of it, as none of the rest can still be under way by then. */
RTEST_F (rtlsclient, dtls13_ack_after_giving_up, RTEST_FAST)
{
  RQueue flight = R_QUEUE_INIT;
  RBuffer * buf;
  rsize i, count;

  r_assert_cmpint (r_tls_server_set_dtls_handshake_fragment (fixture->server, 100), ==, R_TLS_ERROR_OK);
  r_test_dtls_start_handshake (fixture, 5);
  r_test_tls_relay (fixture, TRUE);
  r_test_dtls13_relay_flight (fixture);
  r_test_tls_relay (fixture, TRUE);
  r_assert_cmpuint ((count = r_queue_size (&fixture->srv_out) - 1), >, 1);
  for (i = 0; i < count; i++)
    r_queue_push (&flight, r_queue_pop (&fixture->srv_out));
  r_test_tls_relay (fixture, FALSE);                                        /* the ACK */
  for (i = 0; i < 12; i++) {
    r_test_tls_wait (fixture, 70 * R_SECOND);
    r_assert_cmpuint (r_queue_size (&fixture->srv_out), ==, i < 8 ? count : 0);
    r_queue_clear (&fixture->srv_out, r_buffer_unref);
  }

  r_assert_cmpptr ((buf = r_queue_pop (&flight)), !=, NULL);
  r_test_tls_deliver_buffer (fixture, FALSE, buf);
  r_buffer_unref (buf);
  r_queue_clear (&flight, r_buffer_unref);
  r_test_tls_relay (fixture, TRUE);
  r_assert_cmpuint (r_queue_size (&fixture->srv_out), ==, count - 1);
  r_test_tls_loopback_pump (fixture);
  r_assert (r_test_tls_client_has_session (fixture->client));
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* Once the session is over there is nothing left to send again, or to give up on. */
RTEST_LOOP_F (rtlsclient, dtls_no_retransmit_when_over, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends) * R_N_ELEMENTS (r_test_dtls_versions))
{
  rsize left = __i;
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  RTLSVersion version = R_TEST_PICK (&left, r_test_dtls_versions);
  RQueue * q = server ? &fixture->srv_out : &fixture->cli_out;
  rboolean * error = server ? &fixture->srv_error : &fixture->cli_error;
  ruint8 rec[R_DTLS_RECORD_HDR_SIZE + 2];
  RBuffer * buf;
  rsize size, i;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        version), ==, R_TLS_ERROR_OK);
  if (server)
    r_test_tls_relay (fixture, TRUE);
  r_queue_clear (q, r_buffer_unref);
  r_test_tls_wait (fixture, 2 * R_SECOND);
  r_assert_cmpuint (r_queue_size (q), >, 0);
  r_queue_clear (q, r_buffer_unref);

  r_assert_cmpint (r_dtls_write_alert (rec, sizeof (rec), &size, R_TLS_VERSION_DTLS_1_2, 0, 9,
        R_TLS_ALERT_LEVEL_FATAL, R_TLS_ALERT_TYPE_HANDSHAKE_FAILURE), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((buf = r_buffer_new_dup (rec, size)), !=, NULL);
  r_test_tls_deliver_buffer (fixture, server, buf);
  r_buffer_unref (buf);
  r_assert (*error);
  *error = FALSE;

  for (i = 0; i < 12; i++) {
    r_test_tls_wait (fixture, 70 * R_SECOND);
    r_assert_cmpuint (r_queue_size (q), ==, 0);
  }
  r_assert (!*error);
}
RTEST_END;

/* The loop can be gone but for what an endpoint has of it, a timer included. */
RTEST_F (rtlsclient, dtls_last_to_have_loop, RTEST_FAST)
{
  REvLoop * loop;
  RTLSClient * client;
  RTLSServer * server;
  RCryptoCert * cert;
  RCryptoKey * pk;
  RBuffer * buf;

  r_assert_cmpptr ((client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (fixture->clock, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_start (client, loop, fixture->prng, R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  r_ev_loop_unref (loop);
  r_tls_client_unref (client);

  r_assert_cmpptr ((server = r_tls_server_new (&srvcbs, fixture, NULL)), !=, NULL);
  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);
  r_assert_cmpint (r_tls_server_set_cert (server, cert, pk), ==, R_TLS_ERROR_OK);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
  r_assert_cmpptr ((loop = r_ev_loop_new_full (fixture->clock, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_server_start (server, loop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((buf = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_tls_server_incoming_data (server, buf);
  r_buffer_unref (buf);
  r_assert_cmpuint (r_queue_size (&fixture->srv_out), >, 1);
  r_ev_loop_unref (loop);
  r_tls_server_unref (server);
}
RTEST_END;

/* DTLS silently discards records that fail to deprotect (RFC 9147 4.5.2): an
 * injected / corrupt datagram must not tear down an established session. */
RTEST_F (rtlsclient, dtls13_corrupt_record_dropped, RTEST_FAST)
{
  /* A well-formed unified header (epoch 3, 16-bit seq, length) over garbage that
   * cannot authenticate. */
  ruint8 bogus[5 + 18];
  static const ruint8 payload[] = { 'o', 'k' };
  RBuffer * rec, * app;
  rsize i;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);

  bogus[0] = 0x2f;                       /* 001 0 1 1 11 */
  bogus[1] = 0x00; bogus[2] = 0x00;      /* sequence */
  bogus[3] = 0x00; bogus[4] = 18;        /* length */
  for (i = 0; i < 18; i++)
    bogus[5 + i] = (ruint8) (0x11 * i);
  r_assert_cmpptr ((rec = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          bogus, sizeof (bogus), sizeof (bogus), 0, NULL, NULL)), !=, NULL);
  r_tls_server_incoming_data (fixture->server, rec);
  r_buffer_unref (rec);
  r_assert (!fixture->srv_error);        /* the connection survives */

  /* And normal application data still flows afterwards. */
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer) payload, sizeof (payload), sizeof (payload), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_client_send_appdata (fixture->client, app));
  r_buffer_unref (app);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_assert_appdata (&fixture->srv_app, payload, sizeof (payload));
  r_assert (!fixture->srv_error);
}
RTEST_END;

/* Only an ACK tells the client that the server has its Finished (RFC 9147 7.1), as the
 * server can send data before that. If there never is one the client leaves it at that, for
 * the server does talk to it. */
RTEST_LOOP_F (rtlsclient, dtls13_data_is_no_ack, RTEST_FAST, 0, R_N_ELEMENTS (r_test_on_off))
{
  static const ruint8 s2c[] = { 'h', 'i' };
  rboolean acked = r_test_on_off[__i];
  RBuffer * app;
  rsize i;

  r_test_dtls_start_handshake (fixture, 0);
  r_test_tls_relay (fixture, TRUE);
  r_test_tls_relay (fixture, FALSE);
  r_test_tls_relay (fixture, TRUE);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert_cmpuint (r_queue_size (&fixture->srv_out), ==, 1);
  r_queue_clear (&fixture->srv_out, r_buffer_unref);

  r_assert_cmpptr ((app = r_buffer_new_dup (s2c, sizeof (s2c))), !=, NULL);
  r_assert (r_tls_server_send_appdata (fixture->server, app));
  r_buffer_unref (app);
  r_test_tls_relay (fixture, FALSE);
  r_test_tls_assert_appdata (&fixture->cli_app, s2c, sizeof (s2c));

  for (i = 0; i < 12; i++) {
    r_test_tls_wait (fixture, 70 * R_SECOND);
    r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, i < (acked ? 1u : 8u) ? 1 : 0);
    r_test_tls_relay (fixture, TRUE);
    if (acked)
      r_test_tls_relay (fixture, FALSE);
    else
      r_queue_clear (&fixture->srv_out, r_buffer_unref);
  }
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* The client's Finished is acknowledged beside the ticket that comes after it, which the
 * client may not get. */
RTEST_F (rtlsclient, dtls13_ack_beside_ticket, RTEST_FAST)
{
  RBuffer * buf;

  r_test_dtls_start_handshake (fixture, 5);
  r_test_tls_relay (fixture, TRUE);
  r_test_tls_relay (fixture, FALSE);
  r_test_tls_relay (fixture, TRUE);

  r_assert_cmpuint (r_queue_size (&fixture->srv_out), ==, 2);
  r_assert_cmpptr ((buf = r_queue_pop (&fixture->srv_out)), !=, NULL);
  r_buffer_unref (buf);
  r_test_tls_relay (fixture, FALSE);
  r_assert_cmpptr (r_tls_client_get_session (fixture->client), ==, NULL);
  r_test_tls_wait (fixture, 2 * R_SECOND);
  r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, 0);
}
RTEST_END;

/* The records of the server's flight that others come after. */
static const rsize r_test_dtls13_gaps[] = { 1, 2, 3 };

/* The client acknowledges what comes after a gap in the server's flight. That is all it takes
 * for the server to send again what is missing, and nothing else (RFC 9147 7.2). */
RTEST_LOOP_F (rtlsclient, dtls13_partial_ack_retransmits_remainder, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls13_gaps))
{
  RBuffer * buf;
  rsize i;

  r_test_dtls_start_handshake (fixture, 0);
  r_test_tls_relay (fixture, TRUE);
  r_assert_cmpuint (r_queue_size (&fixture->srv_out), ==, 5);
  for (i = 0; (buf = r_queue_pop (&fixture->srv_out)) != NULL; i++) {
    if (i != r_test_dtls13_gaps[__i])
      r_test_tls_deliver_buffer (fixture, FALSE, buf);
    r_buffer_unref (buf);
  }
  r_assert (!fixture->cli_hs_done);
  r_assert_cmpuint (r_queue_size (&fixture->cli_out), >, 0);

  r_test_tls_relay (fixture, TRUE);
  r_assert_cmpuint (r_queue_size (&fixture->srv_out), ==, 1);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* How many milliseconds there are between records. */
static const ruint r_test_dtls13_paces[] = { 100, 200, 240 };

/* Leave one record out of the flight that an end is to get, where a negative @lost counts from
 * the last. */
static void
r_test_dtls_relay_without (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, rboolean server, rssize lost)
{
  RQueue * q = server ? &fixture->cli_out : &fixture->srv_out;
  RBuffer * buf;
  rssize i = lost < 0 ? -(rssize) r_queue_size (q) : 0;

  for (; (buf = r_queue_pop (q)) != NULL; i++) {
    if (i != lost)
      r_test_tls_deliver_buffer (fixture, server, buf);
    r_buffer_unref (buf);
  }
}

static const rssize r_test_dtls13_client_gaps[] = { 0, 1 };

/* The server tells of a gap in the client's Certificate, CertificateVerify and Finished in
 * the same way. */
RTEST_LOOP_F (rtlsclient, dtls13_server_acks_gap, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls13_client_gaps))
{
  r_test_dtls_start_handshake (fixture, 2);
  r_test_tls_relay (fixture, TRUE);
  r_test_tls_relay (fixture, FALSE);
  r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, 3);
  r_test_dtls_relay_without (fixture, TRUE, r_test_dtls13_client_gaps[__i]);
  r_assert (!fixture->srv_hs_done);

  r_test_tls_relay (fixture, FALSE);
  r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, 1);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* Each ACK is for all that has come of the flight, so one is enough if those before it are
 * lost (RFC 9147 7.1). */
RTEST_LOOP_F (rtlsclient, dtls13_lost_ack, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends))
{
  rboolean server = r_test_tls_ends[__i];
  RQueue * out = server ? &fixture->srv_out : &fixture->cli_out;
  RQueue * in = server ? &fixture->cli_out : &fixture->srv_out;
  RBuffer * buf;

  r_test_dtls_start_handshake (fixture, 2);
  r_test_tls_relay (fixture, TRUE);
  if (server) {
    r_test_tls_relay (fixture, FALSE);
  } else {
    r_assert_cmpptr ((buf = r_queue_pop (in)), !=, NULL);     /* the ServerHello */
    r_test_tls_deliver_buffer (fixture, FALSE, buf);
    r_buffer_unref (buf);
  }

  r_assert_cmpptr ((buf = r_queue_pop (in)), !=, NULL);
  r_buffer_unref (buf);
  r_assert_cmpuint (r_queue_size (in), >, 1);
  while ((buf = r_queue_pop (in)) != NULL) {
    r_queue_clear (out, r_buffer_unref);
    r_test_tls_deliver_buffer (fixture, server, buf);
    r_buffer_unref (buf);
    r_assert_cmpuint (r_queue_size (out), ==, 1);
  }

  r_test_tls_relay (fixture, !server);
  r_assert_cmpuint (r_queue_size (in), ==, 1);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* How many record numbers there are in an ACK. */
static rsize
r_test_dtls13_ack_count (RQueue * q)
{
  RBuffer * buf = r_queue_pop (q);
  rsize size;

  r_assert_cmpptr (buf, !=, NULL);
  size = r_buffer_get_size (buf) - (5 + sizeof (ruint16) + 1 + R_TLS13_AEAD_TAG_SIZE);
  r_buffer_unref (buf);
  r_assert_cmpuint (size % 16, ==, 0);
  return size / 16;
}

/* A gap within a message is one too. If the ACK for all that has come is more than what
 * fits, there is one more, but what has been in an ACK is left out after that. What anyone
 * sent ahead of it is in none. */
RTEST_LOOP_F (rtlsclient, dtls13_gap_in_message, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends))
{
  static const ruint8 forged[R_DTLS_RECORD_HDR_SIZE + R_DTLS_HS_HDR_SIZE] = {
    R_TLS_CONTENT_TYPE_HANDSHAKE, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 9, 0, R_DTLS_HS_HDR_SIZE,
    R_TLS_HANDSHAKE_TYPE_SERVER_HELLO, 0, 0, 0, 0xff, 0xff };
  rboolean server = r_test_tls_ends[__i];
  RQueue * out = server ? &fixture->srv_out : &fixture->cli_out;
  RQueue * in = server ? &fixture->cli_out : &fixture->srv_out;
  RBuffer * buf;
  rsize i;

  r_assert_cmpint (r_tls_client_set_dtls_handshake_fragment (fixture->client, 100), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_dtls_handshake_fragment (fixture->server, 100), ==, R_TLS_ERROR_OK);
  r_test_dtls_start_handshake (fixture, 2);
  r_test_tls_relay (fixture, TRUE);
  if (server)
    r_test_dtls13_relay_flight (fixture);
  r_assert_cmpuint (r_queue_size (in), ==, R_TEST_DTLS13_AT_ONCE);
  for (i = 0; i < 80; i++)
    r_test_tls_deliver (fixture, server, forged, sizeof (forged));

  for (i = 0; i < 9; i++) {
    r_assert_cmpptr ((buf = r_queue_pop (in)), !=, NULL);
    if (i != 6)
      r_test_tls_deliver_buffer (fixture, server, buf);
    r_buffer_unref (buf);
    if (i == 7) {
      r_assert_cmpuint (r_test_dtls13_ack_count (out), ==, 6);
      r_assert_cmpuint (r_test_dtls13_ack_count (out), ==, 1);
    } else if (i == 8) {
      r_assert_cmpuint (r_test_dtls13_ack_count (out), ==, 6);
    }
    r_assert (r_queue_is_empty (out));
  }
  r_test_tls_wait (fixture, R_SECOND);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_wait (fixture, R_SECOND);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* If a flight stops before its end nothing shows a gap, so what has come is acknowledged
 * after a while. That is sooner than the other end would send all of it again. */
RTEST_LOOP_F (rtlsclient, dtls13_stopped_flight_is_acked, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends))
{
  rboolean server = r_test_tls_ends[__i];
  RQueue * out = server ? &fixture->srv_out : &fixture->cli_out;
  RQueue * in = server ? &fixture->cli_out : &fixture->srv_out;

  r_test_dtls_start_handshake (fixture, 2);
  r_test_tls_relay (fixture, TRUE);
  if (server)
    r_test_tls_relay (fixture, FALSE);
  r_test_dtls_relay_without (fixture, server, -1);

  r_test_tls_wait (fixture, 249 * R_MSECOND);
  r_assert (r_queue_is_empty (out));
  r_test_tls_wait (fixture, R_MSECOND);
  r_assert_cmpuint (r_queue_size (out), ==, 1);
  r_assert (r_queue_is_empty (in));
  r_test_tls_relay (fixture, !server);
  r_assert (r_queue_is_empty (in));
  r_test_tls_wait (fixture, 250 * R_MSECOND);
  r_assert_cmpuint (r_queue_size (in), ==, 1);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* That goes for a flight that stops after its first record too, the ServerHello or part of
 * the client's Certificate, and also if that one is lost. It confirms all of the other end's
 * own flight, which isn't sent again (RFC 9147 7.2). */
RTEST_LOOP_F (rtlsclient, dtls13_start_of_flight_is_acked, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends) * R_N_ELEMENTS (r_test_on_off))
{
  rsize left = __i, i;
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  rboolean gap = R_TEST_PICK (&left, r_test_on_off) && server;
  RQueue * out = server ? &fixture->srv_out : &fixture->cli_out;
  RQueue * in = server ? &fixture->cli_out : &fixture->srv_out;
  RBuffer * buf;

  r_assert_cmpint (r_tls_client_set_dtls_handshake_fragment (fixture->client, 100), ==, R_TLS_ERROR_OK);
  r_test_dtls_start_handshake (fixture, 2);
  r_test_tls_relay (fixture, TRUE);
  if (server)
    r_test_tls_relay (fixture, FALSE);
  for (i = 0; i <= (rsize) gap; i++) {
    r_assert_cmpptr ((buf = r_queue_pop (in)), !=, NULL);
    if (i == (rsize) gap)
      r_test_tls_deliver_buffer (fixture, server, buf);
    r_buffer_unref (buf);
  }
  r_queue_clear (in, r_buffer_unref);

  r_test_tls_wait (fixture, 250 * R_MSECOND);
  r_assert_cmpuint (r_queue_size (out), ==, 1 + (rsize) gap);
  r_test_tls_wait (fixture, 1000 * R_MSECOND);
  r_assert_cmpuint (r_queue_size (out), ==, 1 + (rsize) gap);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_wait (fixture, R_SECOND);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* How many records of its flight an end has sent, which are no more than can go out at once.
 * With the keys for application data they are ACKs. */
static rsize
r_test_dtls13_burst (RQueue * q)
{
  rsize i, ret = 0;
  ruint8 hdr = 0;

  for (i = r_queue_size (q); i > 0; i--) {
    RBuffer * buf = r_queue_pop (q);
    r_buffer_extract (buf, 0, &hdr, sizeof (hdr));
    if (!r_dtls13_is_unified_hdr (hdr) || (hdr & 0x03) != R_DTLS13_EPOCH_APPLICATION)
      ret++;
    r_queue_push (q, buf);
  }
  r_assert_cmpuint (ret, <=, R_TEST_DTLS13_AT_ONCE);
  return ret;
}

/* A large flight goes out in parts, and the next one with the ACK for the one before. */
RTEST_F (rtlsclient, dtls13_large_flight, RTEST_FAST)
{
  rsize i, full[2] = { 0, 0 };

  r_test_dtls_start_fragmented (fixture, 2);
  for (i = 0; i < 16 && !(fixture->cli_hs_done && fixture->srv_hs_done); i++) {
    full[TRUE] += r_test_dtls13_burst (&fixture->cli_out) == R_TEST_DTLS13_AT_ONCE;
    r_test_tls_relay (fixture, TRUE);
    full[FALSE] += r_test_dtls13_burst (&fixture->srv_out) == R_TEST_DTLS13_AT_ONCE;
    r_test_tls_relay (fixture, FALSE);
  }
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert_cmpuint (full[TRUE], >, 0);
  r_assert_cmpuint (full[FALSE], >, 0);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* The other end doesn't have to acknowledge what isn't the whole of it, so it goes on without
 * after a while. Nothing is sent a second time for that. */
RTEST_LOOP_F (rtlsclient, dtls13_large_flight_without_ack, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends))
{
  rboolean server = r_test_tls_ends[__i];
  rboolean * done = server ? &fixture->srv_hs_done : &fixture->cli_hs_done;
  RQueue * in = server ? &fixture->cli_out : &fixture->srv_out;
  RQueue * out = server ? &fixture->srv_out : &fixture->cli_out;
  rsize i;

  r_test_dtls_start_fragmented (fixture, 2);
  r_test_tls_relay (fixture, TRUE);
  if (server)
    r_test_dtls13_relay_flight (fixture);
  for (i = 0; i < 4 && !*done; i++) {
    r_assert_cmpuint (r_test_dtls13_burst (in), >, 0);
    r_test_tls_relay (fixture, server);
    if (!*done) {
      r_queue_clear (out, r_buffer_unref);
      r_test_tls_wait (fixture, 249 * R_MSECOND);
      r_assert (r_queue_is_empty (in));
      r_test_tls_wait (fixture, 1 * R_MSECOND);
      r_queue_clear (out, r_buffer_unref);
    }
  }
  r_assert (*done);
  r_assert_cmpuint (i, >, 1);
  r_assert (r_queue_is_empty (in));
  r_test_tls_loopback_pump (fixture);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* How long the parts took to go out says nothing of the round trip, which is 900 ms here. */
RTEST_LOOP_F (rtlsclient, dtls13_large_flight_round_trip, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends))
{
  rboolean server = r_test_tls_ends[__i];
  RQueue * out = server ? &fixture->srv_out : &fixture->cli_out;
  rsize parts = 1, count;

  r_test_dtls_start_fragmented (fixture, 2);
  r_test_tls_relay (fixture, TRUE);
  if (!server)
    r_test_dtls13_relay_flight (fixture);
  for (;; parts++) {
    count = r_queue_size (out);
    r_test_tls_wait (fixture, 250 * R_MSECOND);
    if (r_queue_size (out) == count)
      break;
  }
  r_assert_cmpuint (parts, >, 1);
  r_test_tls_wait (fixture, 650 * R_MSECOND);
  r_queue_clear (server ? &fixture->cli_out : &fixture->srv_out, r_buffer_unref);   /* what the other end repeats */
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);

  r_assert (server ? r_tls_server_key_update (fixture->server, FALSE) : r_tls_client_key_update (fixture->client, FALSE));
  r_test_dtls_expect_resend (fixture, server, 1350);
  r_test_tls_loopback_pump (fixture);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* If all of a part is lost, it is sent again like that. */
RTEST_LOOP_F (rtlsclient, dtls13_large_flight_lost, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends))
{
  rboolean server = r_test_tls_ends[__i];
  RQueue * in = server ? &fixture->cli_out : &fixture->srv_out;
  rsize i;

  r_test_dtls_start_fragmented (fixture, 2);
  r_test_tls_relay (fixture, TRUE);
  if (server)
    r_test_dtls13_relay_flight (fixture);
  r_assert_cmpuint (r_test_dtls13_burst (in), ==, R_TEST_DTLS13_AT_ONCE);
  r_queue_clear (in, r_buffer_unref);
  for (i = 0; i < 64 && !(fixture->cli_hs_done && fixture->srv_hs_done); i++) {
    r_test_tls_wait (fixture, 100 * R_MSECOND);
    r_test_dtls13_burst (in);
    r_test_tls_relay (fixture, server);
    r_test_tls_relay (fixture, !server);
  }
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* What takes longer to arrive than the timeout is not sent again, as the ACKs tell that it
 * goes on arriving. */
RTEST_LOOP_F (rtlsclient, dtls13_slow_flight, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends) * R_N_ELEMENTS (r_test_dtls13_paces))
{
  rsize left = __i;
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  rboolean * done = server ? &fixture->srv_hs_done : &fixture->cli_hs_done;
  RQueue * in = server ? &fixture->cli_out : &fixture->srv_out;
  RQueue flight = R_QUEUE_INIT;
  RBuffer * buf;

  r_assert_cmpint (r_tls_client_set_dtls_handshake_fragment (fixture->client, 200), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_dtls_handshake_fragment (fixture->server, 200), ==, R_TLS_ERROR_OK);
  r_test_dtls_start_handshake (fixture, 2);
  r_test_tls_relay (fixture, TRUE);
  if (server)
    r_test_tls_relay (fixture, FALSE);
  while ((buf = r_queue_pop (in)) != NULL)
    r_queue_push (&flight, buf);
  r_assert_cmpuint (r_queue_size (&flight), >, 5);

  while ((buf = r_queue_pop (&flight)) != NULL) {
    r_assert (!*done);
    r_test_tls_wait (fixture, r_test_dtls13_paces[left] * R_MSECOND);
    r_test_tls_deliver_buffer (fixture, server, buf);
    r_buffer_unref (buf);
    if (!*done)
      r_test_tls_relay (fixture, !server);
    r_assert (r_queue_is_empty (in));
  }
  r_assert (*done);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* How long the server took for the rest of its flight is nothing that ours has to wait for. */
RTEST_F (rtlsclient, dtls13_pause_is_no_timeout, RTEST_FAST)
{
  r_test_dtls_start_handshake (fixture, 0);
  r_test_tls_relay (fixture, TRUE);
  r_test_dtls_relay_without (fixture, FALSE, -1);
  r_test_tls_wait (fixture, 250 * R_MSECOND);
  r_test_tls_relay (fixture, TRUE);
  r_test_tls_wait (fixture, 250 * R_MSECOND);
  r_test_tls_relay (fixture, FALSE);
  r_assert (fixture->cli_hs_done);
  r_test_dtls_expect_resend (fixture, FALSE, 1000);
}
RTEST_END;

/* A flight that something from the client answers tells how long to wait for the next one, but
 * not if an ACK has made the server send a part of it again. */
RTEST_LOOP_F (rtlsclient, dtls13_timeout_after_flight, RTEST_FAST, 0, R_N_ELEMENTS (r_test_on_off))
{
  RTLSSessionTicketKeys * keys;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);
  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server, keys), ==, R_TLS_ERROR_OK);
  r_tls_session_ticket_keys_unref (keys);
  r_test_dtls_start_handshake (fixture, 1);
  r_test_tls_relay (fixture, TRUE);
  r_test_dtls_expect_resend (fixture, TRUE, 1000);          /* the HelloRetryRequest */
  r_queue_clear (&fixture->cli_out, r_buffer_unref);
  r_test_tls_relay (fixture, FALSE);
  r_test_tls_relay (fixture, TRUE);
  if (r_test_on_off[__i]) {
    r_test_dtls_relay_without (fixture, FALSE, 1);
    r_test_tls_relay (fixture, TRUE);
  }
  r_test_tls_relay (fixture, FALSE);
  r_assert (fixture->cli_hs_done);
  r_test_tls_relay (fixture, TRUE);
  r_assert (fixture->srv_hs_done);
  r_test_dtls_expect_resend (fixture, TRUE, r_test_on_off[__i] ? 2000 : 1000);      /* the ticket */
  r_test_tls_loopback_pump (fixture);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* A fragment that is the next one of its message shows no gap, so there is no ACK for it, but
 * only every now and then while they go on arriving. Without keys there is none at all. */
RTEST_LOOP_F (rtlsclient, dtls13_no_ack_for_next_fragment, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends))
{
  rboolean server = r_test_tls_ends[__i];
  rboolean * done = server ? &fixture->srv_hs_done : &fixture->cli_hs_done;
  RQueue * out = server ? &fixture->srv_out : &fixture->cli_out;
  RQueue flight = R_QUEUE_INIT;
  RBuffer * buf;
  rsize i = 0;
  ruint8 ct = 0;

  r_assert_cmpint (r_tls_client_set_dtls_handshake_fragment (fixture->client, 200), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_dtls_handshake_fragment (fixture->server, 200), ==, R_TLS_ERROR_OK);
  r_test_dtls_start_handshake (fixture, 2);
  r_test_tls_relay (fixture, TRUE);
  if (server)
    r_test_tls_relay (fixture, FALSE);
  while ((buf = r_queue_pop (server ? &fixture->cli_out : &fixture->srv_out)) != NULL)
    r_queue_push (&flight, buf);
  r_assert_cmpuint (r_queue_size (&flight), >, 5);

  while ((buf = r_queue_pop (&flight)) != NULL) {
    r_assert (!*done);
    r_assert (r_queue_is_empty (out));
    r_buffer_extract (buf, 0, &ct, 1);
    r_test_tls_deliver_buffer (fixture, server, buf);
    r_buffer_unref (buf);
    if (!r_queue_is_empty (&flight)) {
      r_assert (r_queue_is_empty (out));
      r_test_tls_wait (fixture, 90 * R_MSECOND);
      i = r_dtls13_is_unified_hdr (ct) ? i + 1 : 1;     /* the time runs from the end of the ServerHello */
      r_assert_cmpuint (r_queue_size (out), ==, i % 3 == 0 ? 1 : 0);
      r_queue_clear (out, r_buffer_unref);
    }
  }
  r_assert (*done);
}
RTEST_END;

/* The rest of the server's flight can overtake its ServerHello, or share a datagram with it,
 * and nothing of it has to come again. */
RTEST_LOOP_F (rtlsclient, dtls13_flight_around_hello, RTEST_FAST, 0, R_N_ELEMENTS (r_test_on_off) * R_N_ELEMENTS (r_test_on_off))
{
  static const ruint8 cid[] = { 0xca, 0xfe, 0x01 };
  rsize left = __i;
  rboolean ids = R_TEST_PICK (&left, r_test_on_off), ahead = R_TEST_PICK (&left, r_test_on_off);
  RBuffer * hello, * buf;

  if (ids) {
    r_assert_cmpint (r_tls_client_set_connection_id (fixture->client, cid, sizeof (cid)), ==, R_TLS_ERROR_OK);
    r_assert_cmpint (r_tls_server_set_connection_id (fixture->server, cid, sizeof (cid)), ==, R_TLS_ERROR_OK);
  }
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_relay (fixture, TRUE);

  r_assert_cmpptr ((hello = r_queue_pop (&fixture->srv_out)), !=, NULL);
  r_assert_cmpuint (r_queue_size (&fixture->srv_out), >, 1);
  while ((buf = r_queue_pop (&fixture->srv_out)) != NULL) {
    if (ahead)
      r_test_tls_deliver_buffer (fixture, FALSE, buf);
    else
      r_assert (r_buffer_append_mem_from_buffer (hello, buf));
    r_buffer_unref (buf);
  }
  r_assert (!fixture->cli_hs_done);
  r_test_tls_deliver_buffer (fixture, FALSE, hello);
  r_buffer_unref (hello);
  r_assert (fixture->cli_hs_done);
  r_test_tls_relay (fixture, TRUE);
  r_assert (fixture->srv_hs_done);
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* RFC 9147 4.2.1: a record for the next epoch can arrive before its keys are
 * installed. Deliver the client's epoch-3 application data ahead of the epoch-2
 * Finished that installs the server's read key: the server must buffer it and
 * replay it once the handshake completes, not drop it. */
RTEST_F (rtlsclient, dtls13_next_epoch_record_buffered, RTEST_FAST)
{
  static const ruint8 c2s[] = { 'a', 'h', 'e', 'a', 'd' };
  RBuffer * buf, * app, * recs[8];
  rsize n = 0, i;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);

  /* CH -> server; server flight -> client. The client completes and its Finished
   * lands in cli_out, but the server has not seen it yet. */
  while ((buf = r_queue_pop (&fixture->cli_out)) != NULL) {
    r_tls_server_incoming_data (fixture->server, buf); r_buffer_unref (buf); }
  while ((buf = r_queue_pop (&fixture->srv_out)) != NULL) {
    r_tls_client_incoming_data (fixture->client, buf); r_buffer_unref (buf); }
  r_assert (fixture->cli_hs_done);
  r_assert (!fixture->srv_hs_done);

  /* Client sends application data right behind its Finished -- a new epoch. */
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer) c2s, sizeof (c2s), sizeof (c2s), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_client_send_appdata (fixture->client, app));
  r_buffer_unref (app);

  /* Deliver the client's output to the server in reverse, so the epoch-3
   * application record arrives before the epoch-2 Finished. */
  while ((buf = r_queue_pop (&fixture->cli_out)) != NULL) {
    r_assert_cmpuint (n, <, R_N_ELEMENTS (recs));
    recs[n++] = buf;
  }
  r_assert_cmpuint (n, >=, 2);
  for (i = n; i-- > 0; ) {
    r_tls_server_incoming_data (fixture->server, recs[i]);
    r_buffer_unref (recs[i]);
  }

  r_assert (fixture->srv_hs_done);
  r_test_tls_assert_appdata (&fixture->srv_app, c2s, sizeof (c2s));
  r_assert (!fixture->cli_error && !fixture->srv_error);
}
RTEST_END;

/* The server goes on with its flight if it doesn't get the client's last one, which the client
 * sends again then rather than when its own timer fires (RFC 9147 5.8.1). */
RTEST_F (rtlsclient, dtls13_repeated_flight, RTEST_FAST)
{
  r_test_dtls_start_handshake (fixture, 2);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);
  r_test_tls_wait (fixture, R_SECOND);
  r_test_tls_relay (fixture, TRUE);
  r_test_tls_relay (fixture, FALSE);
  r_assert (fixture->cli_hs_done);
  r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, 3);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);

  r_test_tls_wait (fixture, R_SECOND);
  r_assert (r_queue_is_empty (&fixture->cli_out));
  r_assert (!r_queue_is_empty (&fixture->srv_out));
  r_test_tls_relay (fixture, FALSE);
  r_test_tls_relay (fixture, TRUE);
  r_assert (fixture->srv_hs_done);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* What the server sent before it got any of the client's flight can arrive after the ACK for
 * that, and then there is just an ACK for it. */
RTEST_F (rtlsclient, dtls13_repeated_flight_after_ack, RTEST_FAST)
{
  RBuffer * buf, * late = NULL;

  r_test_dtls_start_handshake (fixture, 2);
  r_test_tls_relay (fixture, TRUE);
  r_test_tls_relay (fixture, FALSE);
  r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, 3);
  r_test_tls_wait (fixture, R_SECOND);
  while ((buf = r_queue_pop (&fixture->srv_out)) != NULL) {
    if (late != NULL)
      r_buffer_unref (late);
    late = buf;
  }
  r_assert_cmpptr (late, !=, NULL);

  r_assert_cmpptr ((buf = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_test_tls_deliver_buffer (fixture, TRUE, buf);
  r_buffer_unref (buf);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);
  r_test_tls_wait (fixture, 500 * R_MSECOND);
  r_test_tls_relay (fixture, FALSE);
  r_test_tls_deliver_buffer (fixture, FALSE, late);
  r_buffer_unref (late);
  r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, 1);
  r_test_tls_wait (fixture, 1500 * R_MSECOND);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->srv_hs_done);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* DTLS 1.3 post-handshake KeyUpdate (RFC 8446 4.6.3 over RFC 9147 framing). Each
 * KeyUpdate is a handshake message that must carry the 12-byte DTLS header with a
 * message_seq continuing past the handshake; the peer reassembles it, rotates the
 * matching epoch, and an app-data round trip after each rotation proves the keys
 * stayed in sync. */
RTEST_F (rtlsclient, dtls13_key_update, RTEST_FAST)
{
  static const ruint8 a[] = { 'r', 'o', 't', '1' };
  static const ruint8 b[] = { 'r', 'o', 't', '2' };
  RBuffer * app;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);

  /* Client rekeys its sending direction; the peer need not respond. */
  r_assert (r_tls_client_key_update (fixture->client, FALSE));
  r_test_tls_loopback_pump (fixture);
  r_assert (!fixture->cli_error && !fixture->srv_error);

  /* client -> server still decrypts under the client's rotated send key. */
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer) a, sizeof (a), sizeof (a), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_client_send_appdata (fixture->client, app));
  r_buffer_unref (app);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_assert_appdata (&fixture->srv_app, a, sizeof (a));

  /* Server rekeys and asks the client to rekey too, rotating both directions. */
  r_assert (r_tls_server_key_update (fixture->server, TRUE));
  r_test_tls_loopback_pump (fixture);
  r_assert (!fixture->cli_error && !fixture->srv_error);

  /* server -> client under the server's rotated send key. */
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer) b, sizeof (b), sizeof (b), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_server_send_appdata (fixture->server, app));
  r_buffer_unref (app);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_assert_appdata (&fixture->cli_app, b, sizeof (b));
  r_assert (!fixture->cli_error && !fixture->srv_error);
}
RTEST_END;

/* RFC 9147 6.1: after a KeyUpdate advances the read epoch, a record still in
 * flight under the previous epoch must still decrypt. Withhold the client's
 * epoch-3 record and deliver it AFTER its KeyUpdate (which moves the server to
 * epoch 4): the server keeps the superseded read key and recovers the record. */
RTEST_F (rtlsclient, dtls13_key_update_prev_epoch_record, RTEST_FAST)
{
  static const ruint8 one[] = { 'o', 'n', 'e' };
  static const ruint8 two[] = { 't', 'w', 'o' };
  static const ruint8 both[] = { 'o', 'n', 'e', 't', 'w', 'o' };
  RBuffer * app, * held, * later;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);

  /* An application record under the current epoch; hold it back. */
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer) one, sizeof (one), sizeof (one), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_client_send_appdata (fixture->client, app));
  r_buffer_unref (app);
  r_assert_cmpptr ((held = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_assert (r_queue_is_empty (&fixture->cli_out));

  /* KeyUpdate advances the server to epoch 4, and the client once it is acknowledged. */
  r_assert (r_tls_client_key_update (fixture->client, FALSE));
  r_test_tls_relay (fixture, TRUE);
  r_test_tls_relay (fixture, FALSE);
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer) two, sizeof (two), sizeof (two), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_client_send_appdata (fixture->client, app));
  r_buffer_unref (app);
  r_assert_cmpptr ((later = r_queue_pop (&fixture->cli_out)), !=, NULL);

  /* The withheld old-epoch record arrives, then the new-epoch record. */
  r_tls_server_incoming_data (fixture->server, held); r_buffer_unref (held);
  r_tls_server_incoming_data (fixture->server, later); r_buffer_unref (later);

  r_test_tls_assert_appdata (&fixture->srv_app, both, sizeof (both));
  r_assert (!fixture->cli_error && !fixture->srv_error);
}
RTEST_END;

/* Send a record of data, and return the epoch that it says it has. */
static ruint
r_test_dtls13_epoch_out (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, rboolean client)
{
  static const ruint8 data[] = { 'x' };
  RQueue * out = client ? &fixture->cli_out : &fixture->srv_out;
  RBuffer * app, * buf;
  ruint8 hdr;

  r_assert (r_queue_is_empty (out));
  r_assert_cmpptr ((app = r_buffer_new_dup (data, sizeof (data))), !=, NULL);
  r_assert (client ? r_tls_client_send_appdata (fixture->client, app) :
      r_tls_server_send_appdata (fixture->server, app));
  r_buffer_unref (app);
  r_assert_cmpptr ((buf = r_queue_pop (out)), !=, NULL);
  r_assert_cmpuint (r_buffer_extract (buf, 0, &hdr, sizeof (hdr)), ==, sizeof (hdr));
  r_test_tls_deliver_buffer (fixture, client, buf);
  r_buffer_unref (buf);
  r_test_tls_assert_appdata (client ? &fixture->srv_app : &fixture->cli_app, data, sizeof (data));
  return hdr & 0x03;
}

/* New keys aren't used before the KeyUpdate is acknowledged, and nor is there another one
 * (RFC 9147 8). One that the peer asks for in the meantime is sent after that. */
RTEST_LOOP_F (rtlsclient, dtls13_key_update_waits_for_ack, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends))
{
  rboolean client = !r_test_tls_ends[__i];
  RQueue * out = client ? &fixture->cli_out : &fixture->srv_out;
  RBuffer * ku;
  rsize i;

  r_test_dtls_start_handshake (fixture, 0);
  r_test_tls_loopback_pump (fixture);
  r_assert_cmpuint (r_test_dtls13_epoch_out (fixture, client), ==, 3);

  for (i = 0; i < 6; i++) {
    r_assert (client ? r_tls_client_key_update (fixture->client, FALSE) :
        r_tls_server_key_update (fixture->server, FALSE));
    r_assert (!(client ? r_tls_client_key_update (fixture->client, FALSE) :
        r_tls_server_key_update (fixture->server, FALSE)));
    r_assert_cmpuint (r_queue_size (out), ==, 1);
    ku = r_queue_pop (out);
    r_assert_cmpuint (r_test_dtls13_epoch_out (fixture, client), ==, (3 + i) % 4);
    r_test_tls_deliver_buffer (fixture, client, ku);
    r_buffer_unref (ku);
    r_assert_cmpuint (r_test_dtls13_epoch_out (fixture, client), ==, (3 + i) % 4);
    r_test_tls_relay (fixture, !client);
    r_assert_cmpuint (r_test_dtls13_epoch_out (fixture, client), ==, (4 + i) % 4);
  }

  /* The other end asks for one that crosses ours, so ours isn't the answer. */
  r_assert (client ? r_tls_client_key_update (fixture->client, FALSE) :
      r_tls_server_key_update (fixture->server, FALSE));
  r_assert (client ? r_tls_server_key_update (fixture->server, TRUE) :
      r_tls_client_key_update (fixture->client, TRUE));
  r_test_tls_loopback_pump (fixture);
  r_assert_cmpuint (r_test_dtls13_epoch_out (fixture, client), ==, (3 + 6 + 2) % 4);
  r_assert_cmpuint (r_test_dtls13_epoch_out (fixture, !client), ==, (3 + 1) % 4);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* It isn't sent anymore if we have closed the session by then. */
RTEST_LOOP_F (rtlsclient, dtls13_key_update_after_close, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends))
{
  rboolean server = r_test_tls_ends[__i];
  RQueue * out = server ? &fixture->srv_out : &fixture->cli_out;
  RBuffer * ku;

  r_test_dtls_start_handshake (fixture, 0);
  r_test_tls_loopback_pump (fixture);
  r_assert (server ? r_tls_server_key_update (fixture->server, FALSE) :
      r_tls_client_key_update (fixture->client, FALSE));
  r_assert_cmpptr ((ku = r_queue_pop (out)), !=, NULL);
  r_assert (server ? r_tls_client_key_update (fixture->client, TRUE) :
      r_tls_server_key_update (fixture->server, TRUE));
  r_test_tls_relay (fixture, server);
  r_test_tls_deliver_buffer (fixture, !server, ku);
  r_buffer_unref (ku);

  r_assert (server ? r_tls_server_close (fixture->server) : r_tls_client_close (fixture->client));
  r_queue_clear (out, r_buffer_unref);
  r_test_tls_relay (fixture, server);
  r_test_tls_wait (fixture, 70 * R_SECOND);
  r_assert (r_queue_is_empty (out));
}
RTEST_END;

/* An epoch has 64 bits, as ACKs show (RFC 9147 4), whereas the message_seq of the KeyUpdates
 * wraps. */
HEAVY_RTEST_LOOP_F (rtlsclient, dtls13_key_updates_past_16_bits, RTEST_SLOW | RTEST_SYSTEM, 0, R_N_ELEMENTS (r_test_tls_ends))
{
  rboolean client = !r_test_tls_ends[__i];
  ruint i;

  r_test_dtls_start_handshake (fixture, 0);
  r_test_tls_loopback_pump (fixture);

  for (i = 0; i <= RUINT16_MAX; i++) {
    r_assert (client ? r_tls_client_key_update (fixture->client, FALSE) :
        r_tls_server_key_update (fixture->server, FALSE));
    r_test_tls_relay (fixture, client);
    if (i > RUINT16_MAX - 8) {
      /* Around the wrap the ACK is lost, so that the KeyUpdate comes again. */
      r_queue_clear (client ? &fixture->srv_out : &fixture->cli_out, r_buffer_unref);
      r_test_tls_wait (fixture, 70 * R_SECOND);
      r_test_tls_relay (fixture, client);
    }
    r_test_tls_relay (fixture, !client);
  }
  r_assert_cmpuint (r_test_dtls13_epoch_out (fixture, client), ==, (3 + i) % 4);
  r_assert_cmpuint (r_test_dtls13_epoch_out (fixture, !client), ==, 3);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* The ACK for the client's Finished is lost, and a KeyUpdate of the client arrives before it
 * comes again. The server still has to acknowledge it (RFC 9147 5.8.1), or the client
 * couldn't go over to its new keys. */
RTEST_F (rtlsclient, dtls13_key_update_before_finished_acked, RTEST_FAST)
{
  ruint i;

  r_test_dtls_start_handshake (fixture, 0);
  while (!fixture->srv_hs_done) {
    r_queue_clear (&fixture->srv_out, r_buffer_unref);
    r_test_tls_wait (fixture, 70 * R_SECOND);
    r_test_tls_relay (fixture, TRUE);
    if (!fixture->srv_hs_done)
      r_test_tls_relay (fixture, FALSE);
  }
  r_queue_clear (&fixture->srv_out, r_buffer_unref);

  r_assert (r_tls_client_key_update (fixture->client, FALSE));
  r_test_tls_loopback_pump (fixture);
  for (i = 0; i < 6; i++) {
    r_assert_cmpuint (r_test_dtls13_epoch_out (fixture, TRUE), ==, (4 + i) % 4);
    r_assert (r_tls_client_key_update (fixture->client, FALSE));
    r_test_tls_loopback_pump (fixture);
  }
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

static const struct {
  ruint64 records, failures;
  RTLSError err;
} r_test_tls_key_limits[] = {
  { R_TLS13_KEY_RECORDS_MAX, R_TLS13_KEY_FAILURES_MAX, R_TLS_ERROR_OK },
  { R_TLS13_KEY_LIMIT_LOWEST, R_TLS13_KEY_LIMIT_LOWEST, R_TLS_ERROR_OK },
  { R_TLS13_KEY_RECORDS_MAX + 1, R_TLS13_KEY_FAILURES_MAX, R_TLS_ERROR_INVAL },
  { R_TLS13_KEY_RECORDS_MAX, R_TLS13_KEY_FAILURES_MAX + 1, R_TLS_ERROR_INVAL },
  { R_TLS13_KEY_LIMIT_LOWEST - 1, R_TLS13_KEY_LIMIT_LOWEST, R_TLS_ERROR_INVAL },
  { R_TLS13_KEY_LIMIT_LOWEST, R_TLS13_KEY_LIMIT_LOWEST - 1, R_TLS_ERROR_INVAL },
};

RTEST_LOOP_F (rtlsclient, tls_key_limits_validation, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_key_limits))
{
  ruint64 records = r_test_tls_key_limits[__i].records, failures = r_test_tls_key_limits[__i].failures;

  r_assert_cmpint (r_tls_client_set_key_limits (NULL, records, failures), ==, R_TLS_ERROR_INVAL);
  r_assert_cmpint (r_tls_server_set_key_limits (NULL, records, failures), ==, R_TLS_ERROR_INVAL);
  r_assert_cmpint (r_tls_client_set_key_limits (fixture->client, records, failures), ==, r_test_tls_key_limits[__i].err);
  r_assert_cmpint (r_tls_server_set_key_limits (fixture->server, records, failures), ==, r_test_tls_key_limits[__i].err);
  r_test_tls_connect (fixture, R_TLS_VERSION_TLS_1_3);
  r_assert_cmpint (r_tls_client_set_key_limits (fixture->client, records, failures), ==, R_TLS_ERROR_WRONG_STATE);
  r_assert_cmpint (r_tls_server_set_key_limits (fixture->server, records, failures), ==, R_TLS_ERROR_WRONG_STATE);
}
RTEST_END;

static void
r_test_tls_set_key_limits (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, rboolean server,
    ruint64 records, ruint64 failures)
{
  r_assert_cmpint (server ? r_tls_server_set_key_limits (fixture->server, records, failures) :
      r_tls_client_set_key_limits (fixture->client, records, failures), ==, R_TLS_ERROR_OK);
}

/* Halfway to the limit a KeyUpdate goes out ahead of the data (RFC 8446 5.5). */
RTEST_LOOP_F (rtlsclient, tls13_key_limit_records, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls_ends))
{
  static const ruint8 data[] = { 'd', 'a', 't', 'a' };
  rsize left = __i, i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  rboolean dtls = version == R_TLS_VERSION_DTLS_1_3;
  RQueue * out = server ? &fixture->srv_out : &fixture->cli_out;
  rsize used = dtls && server ? 1 : 0;       /* by the ACK for the client's Finished */

  r_test_tls_set_key_limits (fixture, server, R_TLS13_KEY_LIMIT_LOWEST, R_TLS13_KEY_FAILURES_MAX);
  r_test_tls_connect (fixture, version);
  for (i = 0; i < 10 * R_TLS13_KEY_LIMIT_LOWEST; i++) {
    rboolean due = used == R_TLS13_KEY_LIMIT_LOWEST / 2;

    r_assert (r_test_tls_send_end (fixture, server, data, sizeof (data)));
    r_assert_cmpuint (r_queue_size (out), ==, due ? 2 : 1);
    /* In DTLS that data is still under the old keys. */
    used = due ? (dtls ? 0 : 1) : used + 1;
    r_test_tls_relay (fixture, !server);
    r_assert_cmpuint (r_queue_size (server ? &fixture->cli_out : &fixture->srv_out), ==, due && dtls ? 1 : 0);
    r_test_tls_relay (fixture, server);
    r_assert (r_queue_is_empty (out));
    r_test_tls_assert_appdata (server ? &fixture->cli_app : &fixture->srv_app, data, sizeof (data));
  }
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* KeyUpdates and the ACKs for them count too, but don't go on calling for one another. */
RTEST_LOOP_F (rtlsclient, tls13_key_limits_settle, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls_ends))
{
  rsize left = __i, i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);

  r_test_tls_set_key_limits (fixture, TRUE, R_TLS13_KEY_LIMIT_LOWEST, R_TLS13_KEY_LIMIT_LOWEST);
  r_test_tls_set_key_limits (fixture, FALSE, R_TLS13_KEY_LIMIT_LOWEST, R_TLS13_KEY_LIMIT_LOWEST);
  r_test_tls_connect (fixture, version);
  for (i = 0; i < 5 * R_TLS13_KEY_LIMIT_LOWEST; i++) {
    r_assert (r_test_tls_key_update_end (fixture, server));
    r_test_tls_loopback_pump (fixture);
    r_assert (r_queue_is_empty (&fixture->cli_out) && r_queue_is_empty (&fixture->srv_out));
  }
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* Data that takes more records than that gets new keys on the way in TLS. In DTLS they
 * have to be there before it, so what one key can't take is refused as a whole. */
RTEST_LOOP_F (rtlsclient, tls13_key_limit_large_data, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls_ends))
{
  ruint8 data[63 * 5 * R_TLS13_KEY_LIMIT_LOWEST];
  rsize left = __i, few = 63 * (R_TLS13_KEY_LIMIT_LOWEST - 1), i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  rboolean dtls = version == R_TLS_VERSION_DTLS_1_3;
  RQueue * out = server ? &fixture->srv_out : &fixture->cli_out;
  RQueue * app = server ? &fixture->cli_app : &fixture->srv_app;

  for (i = 0; i < sizeof (data); i++)
    data[i] = (ruint8) (i * 7);
  r_assert_cmpint (r_tls_client_set_record_size_limit (fixture->client, 64), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_record_size_limit (fixture->server, 64), ==, R_TLS_ERROR_OK);
  r_test_tls_set_key_limits (fixture, server, R_TLS13_KEY_LIMIT_LOWEST, R_TLS13_KEY_FAILURES_MAX);
  r_test_tls_connect (fixture, version);

  for (i = 0; i < 3; i++) {
    r_assert_cmpint (r_test_tls_send_end (fixture, server, data, sizeof (data)), ==, !dtls);
    if (dtls)
      r_assert_cmpuint (r_queue_size (out), ==, 1);     /* a KeyUpdate */
    r_test_tls_loopback_pump (fixture);
    if (!dtls)
      r_test_tls_assert_appdata (app, data, sizeof (data));
    r_assert (r_queue_is_empty (app));

    /* The KeyUpdate goes out with the same keys. */
    r_assert_cmpint (r_test_tls_send_end (fixture, server, data, few + 1), ==, !dtls);
    r_test_tls_loopback_pump (fixture);
    r_assert_cmpint (r_queue_is_empty (app), ==, dtls);
    r_queue_clear (app, r_buffer_unref);

    r_assert (r_test_tls_send_end (fixture, server, data, few));
    r_test_tls_loopback_pump (fixture);
    r_test_tls_assert_appdata (app, data, few);
  }
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* As many allocations as can fail when data goes out along with a KeyUpdate. */
#define R_TEST_TLS13_RENEW_ALLOCS 24

static const struct { RTLSVersion version; ruint fail; rboolean lost; } r_test_tls13_renewals[] = {
  { R_TLS_VERSION_TLS_1_3, RUINT_MAX, FALSE },
  { R_TLS_VERSION_TLS_1_3, 1, FALSE },
  { R_TLS_VERSION_DTLS_1_3, RUINT_MAX, FALSE },
  { R_TLS_VERSION_DTLS_1_3, 1, FALSE },
  { R_TLS_VERSION_DTLS_1_3, 1, TRUE },
};

/* The peer goes over to new keys with the KeyUpdate, so an end that can't get them itself has no
 * session anymore, and says so. In DTLS one that isn't sent, or is lost, is made up for. */
RTEST_LOOP_F (rtlsclient, tls13_renew_keys_oom, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_renewals) * R_N_ELEMENTS (r_test_tls_ends) * R_TEST_TLS13_RENEW_ALLOCS)
{
  static const ruint8 data[] = { 'x' };
  rsize left = __i, i;
  rsize which = r_test_pick_index (&left, R_N_ELEMENTS (r_test_tls13_renewals));
  RTLSVersion version = r_test_tls13_renewals[which].version;
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  rboolean * error = server ? &fixture->srv_error : &fixture->cli_error;
  RQueue * app = server ? &fixture->cli_app : &fixture->srv_app;
  RBuffer * buf;
  rboolean sent;
  ruint failed;

  r_test_tls_set_key_limits (fixture, server, R_TLS13_KEY_LIMIT_LOWEST, R_TLS13_KEY_FAILURES_MAX);
  r_test_tls_connect (fixture, version);
  /* One of the server's was the ACK for the client's Finished. */
  for (i = version == R_TLS_VERSION_DTLS_1_3 && server; i < R_TLS13_KEY_LIMIT_LOWEST / 2; i++) {
    r_assert (r_test_tls_send_end (fixture, server, data, sizeof (data)));
    r_test_tls_loopback_pump (fixture);
    r_test_tls_assert_appdata (app, data, sizeof (data));
  }

  r_assert_cmpptr ((buf = r_buffer_new_dup (data, sizeof (data))), !=, NULL);
  r_test_oom_install ();
  r_test_oom_max = r_test_tls13_renewals[which].fail;
  r_test_oom_arm ((ruint) left);
  sent = server ? r_tls_server_send_appdata (fixture->server, buf) : r_tls_client_send_appdata (fixture->client, buf);
  failed = r_test_oom_disarm ();
  r_test_oom_uninstall ();
  r_buffer_unref (buf);

  if (left + 1 == R_TEST_TLS13_RENEW_ALLOCS)
    r_assert_cmpuint (failed, ==, 0);
  r_assert (!(*error && sent));
  if (*error)
    r_assert_cmpint (server ? fixture->srv_alert : fixture->cli_alert, ==, R_TLS_ALERT_TYPE_INTERNAL_ERROR);
  if (r_test_tls13_renewals[which].lost) {
    r_queue_clear (server ? &fixture->srv_out : &fixture->cli_out, r_buffer_unref);
    r_test_tls_wait (fixture, 70 * R_SECOND);
    r_test_tls_loopback_pump (fixture);
  } else {
    r_test_tls_loopback_pump (fixture);
    r_assert_cmpuint (r_queue_size (app), ==, sent);
  }
  r_queue_clear (app, r_buffer_unref);
  for (i = 0; i < R_TLS13_KEY_LIMIT_LOWEST; i++) {
    r_assert_cmpint (r_test_tls_send_end (fixture, server, data, sizeof (data)), ==, !*error);
    r_test_tls_loopback_pump (fixture);
    r_assert_cmpuint (r_queue_size (app), ==, !*error);
    r_queue_clear (app, r_buffer_unref);
  }
}
RTEST_END;

/* No key is used past the limit, even if the peer doesn't acknowledge the KeyUpdate
 * (RFC 9147 4.5.3). Data is taken again once it does. */
RTEST_LOOP_F (rtlsclient, dtls13_key_limit_unacknowledged, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends))
{
  static const ruint8 data[] = { 'x' };
  rboolean server = r_test_tls_ends[__i];
  RQueue * out = server ? &fixture->srv_out : &fixture->cli_out;
  RBuffer * ku = NULL;
  rsize i;

  r_test_tls_set_key_limits (fixture, server, R_TLS13_KEY_LIMIT_LOWEST, R_TLS13_KEY_FAILURES_MAX);
  r_test_tls_connect (fixture, R_TLS_VERSION_DTLS_1_3);
  /* One of them is the KeyUpdate, and one of the server's was for the client's Finished. */
  for (i = 0; i + (server ? 2 : 1) < R_TLS13_KEY_LIMIT_LOWEST; i++) {
    r_assert (r_test_tls_send_end (fixture, server, data, sizeof (data)));
    if (r_queue_size (out) > 1) {
      r_assert_cmpptr (ku, ==, NULL);
      ku = r_queue_pop (out);
    }
    r_queue_clear (out, r_buffer_unref);
  }
  r_assert_cmpptr (ku, !=, NULL);
  for (i = 0; i < 3; i++) {
    r_assert (!r_test_tls_send_end (fixture, server, data, sizeof (data)));
    r_assert (r_queue_is_empty (out));
  }

  r_test_tls_deliver_buffer (fixture, !server, ku);
  r_buffer_unref (ku);
  r_test_tls_relay (fixture, server);
  r_assert_cmpuint (r_test_dtls13_epoch_out (fixture, !server), ==, 0);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* Have @server or the client get @count records that aren't what the peer sent. */
static void
r_test_dtls13_forge (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, rboolean server, rsize count)
{
  static const ruint8 data[] = { 'x' };
  RBuffer * buf;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;

  r_assert (r_test_tls_send_end (fixture, !server, data, sizeof (data)));
  r_assert_cmpptr ((buf = r_queue_pop (server ? &fixture->cli_out : &fixture->srv_out)), !=, NULL);
  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_RW));
  info.data[info.size - 1] ^= 1;
  r_buffer_unmap (buf, &info);
  for (; count > 0; count--)
    r_test_tls_deliver_buffer (fixture, server, buf);
  r_buffer_unref (buf);
  r_assert (r_queue_is_empty (server ? &fixture->srv_app : &fixture->cli_app));
}

/* Nothing gets through until @server or the client has given up on what it has sent. */
static void
r_test_dtls13_outage (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, rboolean server)
{
  RQueue * out = server ? &fixture->srv_out : &fixture->cli_out;
  rsize i;

  for (i = 0; i < 20; i++) {
    r_queue_clear (out, r_buffer_unref);
    r_test_tls_wait (fixture, 70 * R_SECOND);
  }
  r_assert (r_queue_is_empty (out));
  r_assert (!fixture->cli_error && !fixture->srv_error);
}

typedef enum {
  R_TEST_OUTAGE_ENDS_HEARD,     /* the peer sends something */
  R_TEST_OUTAGE_ENDS_ASKED,     /* the owner wants new keys */
  R_TEST_OUTAGE_ENDS_DUE,       /* the keys have been used enough */
} RTestOutageEnds;

static const RTestOutageEnds r_test_outage_ends[] = {
  R_TEST_OUTAGE_ENDS_HEARD, R_TEST_OUTAGE_ENDS_ASKED, R_TEST_OUTAGE_ENDS_DUE
};

/* An outage outlasts all tries of a KeyUpdate. It is sent again after that, or there would
 * be no new keys anymore. */
RTEST_LOOP_F (rtlsclient, dtls13_key_update_after_outage, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends) * R_N_ELEMENTS (r_test_outage_ends))
{
  static const ruint8 data[] = { 'x' };
  rsize left = __i;
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  RTestOutageEnds ends = r_test_outage_ends[left];
  RQueue * out = server ? &fixture->srv_out : &fixture->cli_out;
  ruint epoch;
  rsize i;

  r_test_tls_set_key_limits (fixture, server, 100, R_TLS13_KEY_FAILURES_MAX);
  r_test_tls_connect (fixture, R_TLS_VERSION_DTLS_1_3);
  epoch = r_test_dtls13_epoch_out (fixture, !server);
  r_assert (server ? r_tls_server_key_update (fixture->server, FALSE) :
      r_tls_client_key_update (fixture->client, FALSE));
  r_test_dtls13_outage (fixture, server);
  r_test_dtls13_forge (fixture, server, 1);     /* anyone can send that */
  r_assert (r_queue_is_empty (out));

  switch (ends) {
    case R_TEST_OUTAGE_ENDS_HEARD:
      r_test_dtls13_epoch_out (fixture, server);
      break;
    case R_TEST_OUTAGE_ENDS_ASKED:
      r_assert (!(server ? r_tls_server_key_update (fixture->server, FALSE) :
            r_tls_client_key_update (fixture->client, FALSE)));
      break;
    case R_TEST_OUTAGE_ENDS_DUE:
      for (i = 0; i < 50 && r_queue_size (out) <= i; i++)
        r_assert (r_test_tls_send_end (fixture, server, data, sizeof (data)));
      r_assert_cmpuint (i, <, 50);
      break;
  }
  /* That it is lost once more makes no difference. */
  r_assert (!r_queue_is_empty (out));
  r_queue_clear (out, r_buffer_unref);
  r_test_tls_wait (fixture, 70 * R_SECOND);
  r_assert (!r_queue_is_empty (out));
  r_test_tls_loopback_pump (fixture);
  r_assert_cmpuint (r_test_dtls13_epoch_out (fixture, !server), ==, (epoch + 1) & 3);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* Halfway to the limit for records that fail to authenticate, the peer is asked for new
 * keys, and those start from none (RFC 9147 4.5.3). */
RTEST_LOOP_F (rtlsclient, dtls13_key_limit_failures, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends))
{
  rboolean server = r_test_tls_ends[__i];
  RQueue * out = server ? &fixture->srv_out : &fixture->cli_out;
  ruint i;

  r_test_tls_set_key_limits (fixture, server, R_TLS13_KEY_RECORDS_MAX, R_TLS13_KEY_LIMIT_LOWEST);
  r_test_tls_connect (fixture, R_TLS_VERSION_DTLS_1_3);
  for (i = 0; i < 5; i++) {
    r_test_dtls13_forge (fixture, server, R_TLS13_KEY_LIMIT_LOWEST / 2 - 1);
    r_assert (r_queue_is_empty (out));
    r_test_dtls13_forge (fixture, server, 1);
    r_assert_cmpuint (r_queue_size (out), ==, 1);
    r_test_tls_loopback_pump (fixture);
    r_assert_cmpuint (r_test_dtls13_epoch_out (fixture, TRUE), ==, (4 + i) % 4);
    r_assert_cmpuint (r_test_dtls13_epoch_out (fixture, FALSE), ==, (4 + i) % 4);
  }
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* What is too short to be authenticated, or has come before, isn't one of them. */
RTEST_LOOP_F (rtlsclient, dtls13_key_limit_failures_others, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends))
{
  static const ruint8 data[] = { 'x' };
  static const ruint8 runt[] = { 0x2f, 0x00, 0x40, 0x00, 0x05, 1, 2, 3, 4, 5 };
  rboolean server = r_test_tls_ends[__i];
  RQueue * out = server ? &fixture->srv_out : &fixture->cli_out;
  RBuffer * buf;
  rsize i;

  r_test_tls_set_key_limits (fixture, server, R_TLS13_KEY_RECORDS_MAX, R_TLS13_KEY_LIMIT_LOWEST);
  r_test_tls_connect (fixture, R_TLS_VERSION_DTLS_1_3);
  r_assert (r_test_tls_send_end (fixture, !server, data, sizeof (data)));
  r_assert_cmpptr ((buf = r_queue_pop (server ? &fixture->cli_out : &fixture->srv_out)), !=, NULL);
  for (i = 0; i < 2 * R_TLS13_KEY_LIMIT_LOWEST; i++) {
    r_test_tls_deliver_buffer (fixture, server, buf);
    r_test_tls_deliver (fixture, server, runt, sizeof (runt));
  }
  r_buffer_unref (buf);
  r_assert (r_queue_is_empty (out) && !fixture->srv_error && !fixture->cli_error);
  r_test_tls_assert_appdata (server ? &fixture->srv_app : &fixture->cli_app, data, sizeof (data));
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

static RTLSError
r_test_tls_sni_key_limits (rpointer ctx, const rchar * name, rpointer session)
{
  (void) ctx;
  (void) name;
  return r_tls_server_set_key_limits (session, R_TLS13_KEY_RECORDS_MAX, R_TLS13_KEY_LIMIT_LOWEST);
}

/* The server can also set them when it knows the name that the client asks for. */
RTEST_F (rtlsclient, dtls13_key_limits_for_name, RTEST_FAST)
{
  r_assert_cmpint (r_tls_server_set_server_name_cb (fixture->server, r_test_tls_sni_key_limits), ==, R_TLS_ERROR_OK);
  r_test_tls_connect (fixture, R_TLS_VERSION_DTLS_1_3);
  r_test_dtls13_forge (fixture, TRUE, R_TLS13_KEY_LIMIT_LOWEST / 2);
  r_assert_cmpuint (r_queue_size (&fixture->srv_out), ==, 1);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* A session where the peer doesn't come with any ends with the one that is too many. */
RTEST_LOOP_F (rtlsclient, dtls13_key_limit_failures_unanswered, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends))
{
  rboolean server = r_test_tls_ends[__i];
  RQueue * out = server ? &fixture->srv_out : &fixture->cli_out;
  RQueue * in = server ? &fixture->cli_out : &fixture->srv_out;

  r_test_tls_set_key_limits (fixture, server, R_TLS13_KEY_RECORDS_MAX, R_TLS13_KEY_LIMIT_LOWEST);
  r_test_tls_connect (fixture, R_TLS_VERSION_DTLS_1_3);
  r_test_dtls13_forge (fixture, server, R_TLS13_KEY_LIMIT_LOWEST / 2);
  r_assert_cmpuint (r_queue_size (out), ==, 1);
  r_test_tls_relay (fixture, !server);
  /* Its KeyUpdate is lost, and only the ACK for ours arrives. It isn't asked again. */
  r_assert_cmpuint (r_queue_size (in), ==, 2);
  r_buffer_unref (r_queue_pop (in));
  r_test_tls_relay (fixture, server);
  r_test_dtls13_forge (fixture, server, R_TLS13_KEY_LIMIT_LOWEST / 2);
  r_assert (r_queue_is_empty (out));
  r_assert_cmpuint (r_test_dtls13_epoch_out (fixture, server), ==, 3);
  r_assert (!fixture->cli_error && !fixture->srv_error);

  r_test_dtls13_forge (fixture, server, 1);
  r_assert (server ? fixture->srv_error : fixture->cli_error);
  r_assert_cmphex (server ? fixture->srv_alert : fixture->cli_alert, ==, R_TLS_ALERT_TYPE_BAD_RECORD_MAC);
  r_test_tls_relay (fixture, !server);
  r_assert (server ? fixture->cli_error : fixture->srv_error);
}
RTEST_END;

/* Once there are new keys, it is only the old ones that go. */
RTEST_LOOP_F (rtlsclient, dtls13_key_limit_failures_previous, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends))
{
  static const ruint8 late[] = { 'l', 'a', 't', 'e' };
  rboolean server = r_test_tls_ends[__i];
  RQueue * in = server ? &fixture->cli_out : &fixture->srv_out;
  RQueue * app = server ? &fixture->srv_app : &fixture->cli_app;
  RBuffer * held[2], * forged;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  rsize i;

  r_test_tls_set_key_limits (fixture, server, R_TLS13_KEY_RECORDS_MAX, R_TLS13_KEY_LIMIT_LOWEST);
  r_test_tls_connect (fixture, R_TLS_VERSION_DTLS_1_3);
  for (i = 0; i < R_N_ELEMENTS (held); i++) {
    r_assert (r_test_tls_send_end (fixture, !server, late, sizeof (late)));
    r_assert_cmpptr ((held[i] = r_queue_pop (in)), !=, NULL);
  }
  r_assert (r_test_tls_send_end (fixture, !server, late, sizeof (late)));
  r_assert_cmpptr ((forged = r_queue_pop (in)), !=, NULL);
  r_assert (r_buffer_map (forged, &info, R_MEM_MAP_RW));
  info.data[info.size - 1] ^= 1;
  r_buffer_unmap (forged, &info);
  r_assert (r_test_tls_key_update_end (fixture, !server));
  r_test_tls_loopback_pump (fixture);

  for (i = 0; i < R_TLS13_KEY_LIMIT_LOWEST; i++)
    r_test_tls_deliver_buffer (fixture, server, forged);
  r_test_tls_deliver_buffer (fixture, server, held[0]);
  r_test_tls_assert_appdata (app, late, sizeof (late));
  for (i = 0; i < 2 * R_TLS13_KEY_LIMIT_LOWEST; i++)
    r_test_tls_deliver_buffer (fixture, server, forged);
  r_test_tls_deliver_buffer (fixture, server, held[1]);
  r_assert (r_queue_is_empty (app));

  for (i = 0; i < R_N_ELEMENTS (held); i++)
    r_buffer_unref (held[i]);
  r_buffer_unref (forged);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* A close_notify is the last that an end sends, so it doesn't ACK what comes after. */
RTEST_LOOP_F (rtlsclient, dtls13_no_ack_after_close, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends))
{
  rboolean server = r_test_tls_ends[__i];
  RQueue * out = server ? &fixture->srv_out : &fixture->cli_out;

  r_test_dtls_start_handshake (fixture, 0);
  r_test_tls_loopback_pump (fixture);

  r_assert (server ? r_tls_server_close (fixture->server) : r_tls_client_close (fixture->client));
  r_assert_cmpuint (r_queue_size (out), ==, 1);
  r_assert (server ? r_tls_client_key_update (fixture->client, FALSE) :
      r_tls_server_key_update (fixture->server, FALSE));
  r_test_tls_relay (fixture, server);
  r_assert_cmpuint (r_queue_size (out), ==, 1);
}
RTEST_END;

/* RFC 9147 4: several records may be coalesced into a single datagram. Our
 * sender always writes the unified-header length (L) bit, so each record is
 * self-delimiting; the receiver must chain through them and deprotect each. Feed
 * two application records concatenated into one buffer and check both arrive. */
RTEST_F (rtlsclient, dtls13_coalesced_records, RTEST_FAST)
{
  static const ruint8 a[] = { 'a', 'a' };
  static const ruint8 b[] = { 'b', 'b', 'b' };
  static const ruint8 ab[] = { 'a', 'a', 'b', 'b', 'b' };
  RBuffer * app, * r1, * r2, * merged;
  RMemMapInfo i1 = R_MEM_MAP_INFO_INIT, i2 = R_MEM_MAP_INFO_INIT, io = R_MEM_MAP_INFO_INIT;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);

  /* Two client application records, each its own protected record. */
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer) a, sizeof (a), sizeof (a), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_client_send_appdata (fixture->client, app));
  r_buffer_unref (app);
  r_assert_cmpptr ((r1 = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer) b, sizeof (b), sizeof (b), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_client_send_appdata (fixture->client, app));
  r_buffer_unref (app);
  r_assert_cmpptr ((r2 = r_queue_pop (&fixture->cli_out)), !=, NULL);

  /* Concatenate them into one datagram and hand it to the server at once. */
  r_assert (r_buffer_map (r1, &i1, R_MEM_MAP_READ));
  r_assert (r_buffer_map (r2, &i2, R_MEM_MAP_READ));
  r_assert_cmpptr ((merged = r_buffer_new_alloc (NULL, i1.size + i2.size, NULL)), !=, NULL);
  r_assert (r_buffer_map (merged, &io, R_MEM_MAP_WRITE));
  r_memcpy (io.data, i1.data, i1.size);
  r_memcpy (io.data + i1.size, i2.data, i2.size);
  r_buffer_unmap (merged, &io);
  r_buffer_unmap (r1, &i1);
  r_buffer_unmap (r2, &i2);
  r_buffer_unref (r1);
  r_buffer_unref (r2);

  r_tls_server_incoming_data (fixture->server, merged);
  r_buffer_unref (merged);

  r_test_tls_assert_appdata (&fixture->srv_app, ab, sizeof (ab));
  r_assert (!fixture->cli_error && !fixture->srv_error);
}
RTEST_END;

/* DTLS 1.3 resumption (RFC 9147 over RFC 8446 2.2): a first handshake yields a
 * NewSessionTicket, a second connection resumes from it. The PSK binder is
 * computed over the DTLS transcript convention (excluding the handshake header's
 * message_seq / fragment fields, RFC 9147 5.2), so it must verify on both ends. */
RTEST_F (rtlsclient, dtls13_resumption, RTEST_FAST)
{
  static const ruint8 c2s[] = { 'r', 'e', 's', 'u', 'm', 'e' };
  static const ruint8 s2c[] = { 'o', 'k' };
  RTLSSessionTicketKeys * keys;
  RTLSClientSession * session;
  RBuffer * app;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);

  /* First (full) handshake; the server issues a NewSessionTicket. */
  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server, keys),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert_cmpptr ((session = r_tls_client_get_session (fixture->client)), !=, NULL);

  /* Fresh endpoints (sharing the key store) for the resumed handshake. */
  r_tls_client_unref (fixture->client);
  r_tls_server_unref (fixture->server);
  fixture->server = r_test_tls13_new_server (fixture, keys);
  r_assert_cmpptr ((fixture->client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_session (fixture->client, session), ==, R_TLS_ERROR_OK);

  fixture->cli_hs_done = fixture->srv_hs_done = FALSE;
  r_queue_clear (&fixture->srv_out, r_buffer_unref);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);

  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert (!fixture->cli_error && !fixture->srv_error);
  r_assert_cmpuint (r_tls_client_get_version (fixture->client), ==, R_TLS_VERSION_DTLS_1_3);
  r_assert_cmpptr (r_tls_client_get_peer_cert (fixture->client), ==, NULL);

  /* The resumed session carries application data both ways. */
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer) c2s, sizeof (c2s), sizeof (c2s), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_client_send_appdata (fixture->client, app));
  r_buffer_unref (app);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_assert_appdata (&fixture->srv_app, c2s, sizeof (c2s));

  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer) s2c, sizeof (s2c), sizeof (s2c), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_server_send_appdata (fixture->server, app));
  r_buffer_unref (app);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_assert_appdata (&fixture->cli_app, s2c, sizeof (s2c));

  r_tls_client_session_unref (session);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

/* DTLS 1.3 0-RTT (RFC 9147 5.6 over RFC 8446 2.3): a resumed connection sends
 * early data (epoch 1) right behind the ClientHello, interleaved with the
 * handshake flight (epoch 2). DTLS sends no EndOfEarlyData -- the epoch change
 * ends early data -- and the server reads epoch-1 early data and the epoch-2
 * Finished concurrently via the read-key demux. The server accepts the early
 * data and delivers it before the handshake completes. */
RTEST_F (rtlsclient, dtls13_early_data_accepted, RTEST_FAST)
{
  static const ruint8 early[] = { 'G', 'E', 'T', ' ', '/' };
  static const ruint8 s2c[] = { 'o', 'k' };
  RTLSSessionTicketKeys * keys;
  RTLSClientSession * session;
  RBuffer * app;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);

  /* First handshake: the server offers 0-RTT, so its ticket advertises it. */
  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server, keys),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_max_early_data_size (fixture->server, 0x4000),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert_cmpptr ((session = r_tls_client_get_session (fixture->client)), !=, NULL);

  /* Fresh endpoints (sharing the key store); the client offers 0-RTT data. */
  r_tls_client_unref (fixture->client);
  r_tls_server_unref (fixture->server);
  fixture->server = r_test_tls13_new_server (fixture, keys);
  r_assert_cmpint (r_tls_server_set_max_early_data_size (fixture->server, 0x4000),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((fixture->client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_session (fixture->client, session), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer) early, sizeof (early), sizeof (early), 0, NULL, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_early_data (fixture->client, app), ==, R_TLS_ERROR_OK);
  r_buffer_unref (app);

  fixture->cli_hs_done = fixture->srv_hs_done = FALSE;
  r_queue_clear (&fixture->srv_out, r_buffer_unref);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);

  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert (!fixture->cli_error && !fixture->srv_error);
  r_assert (r_tls_client_get_early_data_accepted (fixture->client));
  r_assert (r_tls_server_get_early_data_accepted (fixture->server));
  /* The early data reached the server as application data during the handshake. */
  r_test_tls_assert_appdata (&fixture->srv_app, early, sizeof (early));

  /* 1-RTT data still flows afterwards. */
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer) s2c, sizeof (s2c), sizeof (s2c), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_server_send_appdata (fixture->server, app));
  r_buffer_unref (app);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_assert_appdata (&fixture->cli_app, s2c, sizeof (s2c));

  r_tls_client_session_unref (session);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

/* A client that sends early data has no keys yet that it may acknowledge the server's flight
 * with (RFC 9147 7), so it waits for the server to send that again. */
RTEST_F (rtlsclient, dtls13_early_data_no_ack, RTEST_FAST)
{
  static const ruint8 early[] = { 'G', 'E', 'T', ' ', '/' };
  RTLSSessionTicketKeys * keys;
  RTLSClientSession * session;
  RBuffer * buf;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);
  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server, keys), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_max_early_data_size (fixture->server, 0x4000), ==, R_TLS_ERROR_OK);
  r_test_tls_connect (fixture, R_TLS_VERSION_DTLS_1_3);
  r_assert_cmpptr ((session = r_tls_client_get_session (fixture->client)), !=, NULL);

  r_tls_client_unref (fixture->client);
  r_tls_server_unref (fixture->server);
  fixture->server = r_test_tls13_new_server (fixture, keys);
  r_assert_cmpint (r_tls_server_set_max_early_data_size (fixture->server, 0x4000), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((fixture->client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_session (fixture->client, session), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((buf = r_buffer_new_dup (early, sizeof (early))), !=, NULL);
  r_assert_cmpint (r_tls_client_set_early_data (fixture->client, buf), ==, R_TLS_ERROR_OK);
  r_buffer_unref (buf);
  fixture->cli_hs_done = fixture->srv_hs_done = FALSE;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_relay (fixture, TRUE);
  r_assert_cmpptr ((buf = r_queue_pop (&fixture->srv_out)), !=, NULL);   /* the ServerHello */
  r_test_tls_deliver_buffer (fixture, FALSE, buf);
  r_buffer_unref (buf);
  r_assert_cmpptr ((buf = r_queue_pop (&fixture->srv_out)), !=, NULL);   /* is lost */
  r_buffer_unref (buf);
  r_assert (!r_queue_is_empty (&fixture->srv_out));
  r_test_tls_relay (fixture, FALSE);
  r_test_tls_wait (fixture, 250 * R_MSECOND);
  r_assert (r_queue_is_empty (&fixture->cli_out));

  r_test_tls_wait (fixture, 2 * R_SECOND);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert (r_tls_server_get_early_data_accepted (fixture->server));
  r_test_tls_assert_appdata (&fixture->srv_app, early, sizeof (early));
  r_test_dtls_assert_settles (fixture);

  r_tls_client_session_unref (session);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

/* DTLS 1.3 0-RTT declined: the resuming server does not enable early data, so it
 * does not echo the early_data extension. The client's epoch-1 records are
 * dropped (no early read key installed) and the payload is transparently resent
 * as ordinary 1-RTT application data once the handshake completes. */
RTEST_F (rtlsclient, dtls13_early_data_rejected, RTEST_FAST)
{
  static const ruint8 early[] = { 'P', 'I', 'N', 'G' };
  RTLSSessionTicketKeys * keys;
  RTLSClientSession * session;
  RBuffer * app;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);

  /* First handshake against an early-data-enabled server: the ticket permits
   * 0-RTT, so the client will actually put early data on the wire. */
  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server, keys),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_max_early_data_size (fixture->server, 0x4000),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert_cmpptr ((session = r_tls_client_get_session (fixture->client)), !=, NULL);

  /* The resuming server does NOT enable 0-RTT, so it declines the offer. */
  r_tls_client_unref (fixture->client);
  r_tls_server_unref (fixture->server);
  fixture->server = r_test_tls13_new_server (fixture, keys);
  r_assert_cmpptr ((fixture->client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_session (fixture->client, session), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer) early, sizeof (early), sizeof (early), 0, NULL, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_early_data (fixture->client, app), ==, R_TLS_ERROR_OK);
  r_buffer_unref (app);

  fixture->cli_hs_done = fixture->srv_hs_done = FALSE;
  r_queue_clear (&fixture->srv_out, r_buffer_unref);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);

  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert (!fixture->cli_error && !fixture->srv_error);
  /* Neither side saw 0-RTT accepted, yet the payload was delivered once, resent
   * as 1-RTT application data. */
  r_assert (!r_tls_client_get_early_data_accepted (fixture->client));
  r_assert (!r_tls_server_get_early_data_accepted (fixture->server));
  r_test_tls_assert_appdata (&fixture->srv_app, early, sizeof (early));

  r_tls_client_session_unref (session);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

/* RFC 8446 8: a replayed 0-RTT ClientHello must not be accepted twice. The
 * strike register on the shared ticket store records the first acceptance by the
 * ClientHello's binder, so replaying the identical flight to a second server
 * sharing the keys is refused early data (it can still resume as 1-RTT). */
RTEST_F (rtlsclient, dtls13_early_data_replay_rejected, RTEST_FAST)
{
  static const ruint8 early[] = { 'G', 'E', 'T', ' ', '/' };
  RTLSSessionTicketKeys * keys;
  RTLSClientSession * session;
  RTLSServer * srvA, * srvB;
  RBuffer * app, * flight[8];
  rsize n = 0, i;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);

  /* First handshake yields a 0-RTT-capable ticket. */
  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server, keys),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_max_early_data_size (fixture->server, 0x4000),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert_cmpptr ((session = r_tls_client_get_session (fixture->client)), !=, NULL);

  /* A fresh resuming client that offers 0-RTT; capture the flight it emits. */
  r_tls_client_unref (fixture->client);
  r_assert_cmpptr ((fixture->client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_session (fixture->client, session), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer) early, sizeof (early), sizeof (early), 0, NULL, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_early_data (fixture->client, app), ==, R_TLS_ERROR_OK);
  r_buffer_unref (app);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  while ((app = r_queue_pop (&fixture->cli_out)) != NULL) {
    r_assert_cmpuint (n, <, R_N_ELEMENTS (flight));
    flight[n++] = app;                          /* keep the ref for replay */
  }
  r_assert_cmpuint (n, >=, 2);                   /* ClientHello + early data */

  /* Two servers sharing the ticket store; deliver the identical flight to each. */
  srvA = r_test_tls13_new_server (fixture, keys);
  srvB = r_test_tls13_new_server (fixture, keys);
  r_assert_cmpint (r_tls_server_set_max_early_data_size (srvA, 0x4000), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_max_early_data_size (srvB, 0x4000), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (srvA, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (srvB, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  for (i = 0; i < n; i++)
    r_tls_server_incoming_data (srvA, flight[i]);
  for (i = 0; i < n; i++)
    r_tls_server_incoming_data (srvB, flight[i]);

  /* The first acceptance is recorded; the replay is refused early data. */
  r_assert (r_tls_server_get_early_data_accepted (srvA));
  r_assert (!r_tls_server_get_early_data_accepted (srvB));

  for (i = 0; i < n; i++)
    r_buffer_unref (flight[i]);
  r_tls_server_unref (srvA);
  r_tls_server_unref (srvB);
  r_tls_client_session_unref (session);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

/* RFC 8446 8.2: 0-RTT is refused when the reported ticket age is too far from
 * the elapsed time since issue. Advancing the clock past the anti-replay window
 * before delivering a first-seen flight makes its age look stale, so the server
 * declines early data even though the strike register has never seen it. */
RTEST_F (rtlsclient, dtls13_early_data_stale_age_rejected, RTEST_FAST)
{
  static const ruint8 early[] = { 'G', 'E', 'T', ' ', '/' };
  RTLSSessionTicketKeys * keys;
  RTLSClientSession * session;
  RTLSServer * srv;
  RBuffer * app, * flight[8];
  RClockTime now;
  rsize n = 0, i;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);

  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server, keys),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_max_early_data_size (fixture->server, 0x4000),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert_cmpptr ((session = r_tls_client_get_session (fixture->client)), !=, NULL);

  r_tls_client_unref (fixture->client);
  r_assert_cmpptr ((fixture->client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_session (fixture->client, session), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer) early, sizeof (early), sizeof (early), 0, NULL, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_early_data (fixture->client, app), ==, R_TLS_ERROR_OK);
  r_buffer_unref (app);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  while ((app = r_queue_pop (&fixture->cli_out)) != NULL) {
    r_assert_cmpuint (n, <, R_N_ELEMENTS (flight));
    flight[n++] = app;
  }
  r_assert_cmpuint (n, >=, 2);

  /* Time passes beyond the freshness window before the flight is processed. */
  now = r_clock_get_time (fixture->clock);
  r_assert (r_test_clock_update_time (fixture->clock, now + 30 * R_SECOND));

  srv = r_test_tls13_new_server (fixture, keys);
  r_assert_cmpint (r_tls_server_set_max_early_data_size (srv, 0x4000), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (srv, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  for (i = 0; i < n; i++)
    r_tls_server_incoming_data (srv, flight[i]);

  /* The ticket still resumes, but its age is stale, so 0-RTT is declined. */
  r_assert (!r_tls_server_get_early_data_accepted (srv));

  for (i = 0; i < n; i++)
    r_buffer_unref (flight[i]);
  r_tls_server_unref (srv);
  r_tls_client_session_unref (session);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

/* The flight of a client that resumes session with early data. */
static rsize
r_test_tls_early_data_flight (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTLSClientSession * session, RBuffer ** flight, rsize max)
{
  static const ruint8 early[] = { 'G', 'E', 'T', ' ', '/' };
  RBuffer * buf;
  rsize n = 0;

  r_tls_client_unref (fixture->client);
  r_assert_cmpptr ((fixture->client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_session (fixture->client, session), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((buf = r_buffer_new_dup (early, sizeof (early))), !=, NULL);
  r_assert_cmpint (r_tls_client_set_early_data (fixture->client, buf), ==, R_TLS_ERROR_OK);
  r_buffer_unref (buf);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  while ((buf = r_queue_pop (&fixture->cli_out)) != NULL) {
    r_assert_cmpuint (n, <, max);
    flight[n++] = buf;
  }
  r_assert_cmpuint (n, >=, 2);
  return n;
}

/* Does a new server with these keys take the early data of the flight? */
static rboolean
r_test_tls_early_data_taken (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTLSSessionTicketKeys * keys, REvLoop * loop, RBuffer ** flight, rsize n)
{
  RTLSServer * srv = r_test_tls13_new_server (fixture, keys);
  rboolean ret;
  rsize i;

  r_assert_cmpint (r_tls_server_set_max_early_data_size (srv, 0x4000), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (srv, loop, fixture->prng), ==, R_TLS_ERROR_OK);
  for (i = 0; i < n; i++)
    r_tls_server_incoming_data (srv, flight[i]);
  ret = r_tls_server_get_early_data_accepted (srv);
  r_tls_server_unref (srv);
  r_queue_clear (&fixture->srv_out, r_buffer_unref);
  return ret;
}

/* A session of the fixture's server that early data can be sent with. */
static RTLSClientSession *
r_test_tls_early_data_session (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTLSSessionTicketKeys * keys)
{
  RTLSClientSession * session;

  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server, keys), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_max_early_data_size (fixture->server, 0x4000), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert_cmpptr ((session = r_tls_client_get_session (fixture->client)), !=, NULL);
  return session;
}

/* RFC 8446 8.2: the server must know an accepted ClientHello for as long as its age is
 * acceptable, which is longer when the client's clock is ahead. */
RTEST_F (rtlsclient, dtls13_early_data_replay_clock_ahead, RTEST_FAST)
{
  RTLSSessionTicketKeys * keys;
  RTLSClientSession * session;
  RClock * clock;
  REvLoop * loop;
  RBuffer * flight[8];
  rsize i, n;
  RClockTime start;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);
  session = r_test_tls_early_data_session (fixture, keys);

  /* The clock of the server that resumes stays behind. */
  start = r_clock_get_time (fixture->clock);
  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert (r_test_clock_update_time (clock, start));
  r_assert_cmpptr ((loop = r_ev_loop_new_full (clock, NULL)), !=, NULL);
  r_assert (r_test_clock_update_time (fixture->clock, start + 9 * R_SECOND));

  n = r_test_tls_early_data_flight (fixture, session, flight, R_N_ELEMENTS (flight));
  r_assert (r_test_tls_early_data_taken (fixture, keys, loop, flight, n));
  for (i = 1; i <= 20; i++) {
    r_assert (r_test_clock_update_time (clock, start + i * R_SECOND));
    r_assert (!r_test_tls_early_data_taken (fixture, keys, loop, flight, n));
  }

  while (n > 0)
    r_buffer_unref (flight[--n]);
  r_ev_loop_unref (loop);
  r_clock_unref (clock);
  r_tls_client_session_unref (session);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

/* Servers that share the keys, but don't read the clock at the same time. What the one in front
 * no longer needs to know is still acceptable to the other. */
RTEST_F (rtlsclient, dtls13_early_data_replay_clocks_apart, RTEST_FAST)
{
  RTLSSessionTicketKeys * keys;
  RTLSClientSession * session;
  RClock * clock;
  REvLoop * behind;
  RBuffer * flight[8], * other[8];
  rsize n, m;
  RClockTime start;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);
  session = r_test_tls_early_data_session (fixture, keys);
  start = r_clock_get_time (fixture->clock);
  r_assert_cmpptr ((clock = r_test_clock_new (FALSE)), !=, NULL);
  r_assert (r_test_clock_update_time (clock, start));
  r_assert_cmpptr ((behind = r_ev_loop_new_full (clock, NULL)), !=, NULL);

  n = r_test_tls_early_data_flight (fixture, session, flight, R_N_ELEMENTS (flight));
  r_assert (r_test_tls_early_data_taken (fixture, keys, behind, flight, n));

  r_assert (r_test_clock_update_time (fixture->clock, start + 11 * R_SECOND));
  m = r_test_tls_early_data_flight (fixture, session, other, R_N_ELEMENTS (other));
  r_assert (r_test_tls_early_data_taken (fixture, keys, fixture->evloop, other, m));

  r_assert (r_test_clock_update_time (clock, start + 9 * R_SECOND));
  r_assert (!r_test_tls_early_data_taken (fixture, keys, behind, flight, n));

  while (m > 0)
    r_buffer_unref (other[--m]);
  while (n > 0)
    r_buffer_unref (flight[--n]);
  r_ev_loop_unref (behind);
  r_clock_unref (clock);
  r_tls_client_session_unref (session);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

/* However much early data the server takes meanwhile, a replay is still refused. */
RTEST_STRESS_F (rtlsclient, dtls13_early_data_replay_after_many, RTEST_SLOW)
{
  RTLSSessionTicketKeys * keys;
  RTLSClientSession * session;
  RBuffer * flight[8], * other[8];
  rsize i, n, m;
  rboolean full;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);
  session = r_test_tls_early_data_session (fixture, keys);

  n = r_test_tls_early_data_flight (fixture, session, flight, R_N_ELEMENTS (flight));
  r_assert (r_test_tls_early_data_taken (fixture, keys, fixture->evloop, flight, n));
  for (i = 0, full = FALSE; !full; i++) {
    r_assert_cmpuint (i, <, 300);
    m = r_test_tls_early_data_flight (fixture, session, other, R_N_ELEMENTS (other));
    full = !r_test_tls_early_data_taken (fixture, keys, fixture->evloop, other, m);
    while (m > 0)
      r_buffer_unref (other[--m]);
  }
  r_assert_cmpuint (i, >, 1);
  r_assert (!r_test_tls_early_data_taken (fixture, keys, fixture->evloop, flight, n));

  /* Later there is room again. */
  r_assert (r_test_clock_update_time (fixture->clock, r_clock_get_time (fixture->clock) + 30 * R_SECOND));
  m = r_test_tls_early_data_flight (fixture, session, other, R_N_ELEMENTS (other));
  r_assert (r_test_tls_early_data_taken (fixture, keys, fixture->evloop, other, m));

  while (m > 0)
    r_buffer_unref (other[--m]);
  while (n > 0)
    r_buffer_unref (flight[--n]);
  r_tls_client_session_unref (session);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

/* DTLS 1.3 Connection ID (RFC 9146): both ends advertise a CID, so protected
 * records carry the peer's CID in the unified header. Verifies the wire framing
 * (C bit + CID bytes) and that a CID-tagged record still deprotects. */
RTEST_F (rtlsclient, dtls13_loopback_cid, RTEST_FAST)
{
  static const ruint8 climsg[] = { 'c', 'i', 'd' };
  static const ruint8 ccid[] = { 0xca, 0xfe, 0x01 };  /* the client's own CID */
  static const ruint8 scid[] = { 0xbe, 0xef };        /* the server's own CID */
  RBuffer * app, * rec;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;

  r_assert_cmpint (r_tls_client_set_connection_id (fixture->client, ccid, sizeof (ccid)),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_connection_id (fixture->server, scid, sizeof (scid)),
      ==, R_TLS_ERROR_OK);

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done);
  r_assert (fixture->srv_hs_done);
  r_assert (!fixture->cli_error);
  r_assert (!fixture->srv_error);

  /* A client-sent record tags the server's CID with the C bit set. */
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer) climsg, sizeof (climsg), sizeof (climsg), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_client_send_appdata (fixture->client, app));
  r_buffer_unref (app);
  r_assert_cmpptr ((rec = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_assert (r_buffer_map (rec, &info, R_MEM_MAP_READ));
  r_assert (r_dtls13_is_unified_hdr (info.data[0]));
  r_assert_cmphex (info.data[0] & 0x10, ==, 0x10);        /* C bit present */
  r_assert_cmpmem (info.data + 1, ==, scid, sizeof (scid));
  r_buffer_unmap (rec, &info);

  /* The server parses the CID-bearing record and surfaces the payload. */
  r_tls_server_incoming_data (fixture->server, rec);
  r_buffer_unref (rec);
  r_test_tls_assert_appdata (&fixture->srv_app, climsg, sizeof (climsg));
  r_assert (!fixture->srv_error);
}
RTEST_END;

static const struct {
  RTLSCipherSuite prefers[2];
  RTLSCipherSuite offer;        /* all that the client has, if set */
  RTLSCipherSuite expected;
} r_test_srv13_suites[] = {
  { { R_TLS_CS_AES_256_GCM_SHA384, R_TLS_CS_AES_128_GCM_SHA256 },
    R_TLS_CS_NONE, R_TLS_CS_AES_256_GCM_SHA384 },
  { { R_TLS_CS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, R_TLS_CS_AES_256_GCM_SHA384 },
    R_TLS_CS_NONE, R_TLS_CS_AES_256_GCM_SHA384 },
  { { R_TLS_CS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, R_TLS_CS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 },
    R_TLS_CS_NONE, R_TLS_CS_AES_128_GCM_SHA256 },
  { { R_TLS_CS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, R_TLS_CS_AES_256_GCM_SHA384 },
    R_TLS_CS_AES_128_GCM_SHA256, R_TLS_CS_NONE },
};
static const RTLSCipherSuite * g__r_test_srv13_prefers;

static rboolean
r_tlsclient_test_srv13_prefer (rpointer ctx, RTLSVersion ver,
    RTLSCipherSuite * cs, rsize * count)
{
  (void) ctx;
  (void) ver;
  *count = 2;
  r_memcpy (cs, g__r_test_srv13_prefers, 2 * sizeof (RTLSCipherSuite));
  return TRUE;
}

/* The server's own order decides in 1.3 too, a client that has none of what it names
 * is refused, and a list without any suite of 1.3 says nothing about it. */
RTEST_LOOP_F (rtlsclient, tls13_server_cipher_preference, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_srv13_suites))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  RTLSCipherSuite expected = r_test_srv13_suites[left].expected;
  RTLSCallbacks cbs = srvcbs;
  RTLSServer * server;
  RCryptoCert * cert;
  RCryptoKey * pk;

  g__r_test_srv13_prefers = r_test_srv13_suites[left].prefers;
  cbs.preferred_cipher_suites = r_tlsclient_test_srv13_prefer;
  fixture->force_suite = r_test_srv13_suites[left].offer;

  r_assert_cmpptr ((server = r_tls_server_new (&cbs, fixture, NULL)), !=, NULL);
  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);
  r_assert_cmpint (r_tls_server_set_cert (server, cert, pk), ==, R_TLS_ERROR_OK);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
  r_tls_server_unref (fixture->server);
  fixture->server = server;

  r_assert_cmpint (r_tls_server_start (server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        version), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);

  if (expected == R_TLS_CS_NONE) {
    r_assert (fixture->srv_error);
    r_assert_cmpint (fixture->cli_alert, ==, R_TLS_ALERT_TYPE_HANDSHAKE_FAILURE);
    r_assert (!fixture->cli_hs_done);
  } else {
    r_assert (fixture->srv_hs_done && fixture->cli_hs_done);
    r_assert_cmpint (r_tls_server_get_cipher_suite (server)->suite, ==, expected);
    r_assert_cmpint (r_tls_client_get_cipher_suite (fixture->client)->suite, ==, expected);
  }
}
RTEST_END;

/* A 1.2 server that prefers a suite of 1.3 leaves it alone, though the client has it too. */
static const struct { RTLSCipherSuite second; RKeyExchangeType kx; } r_test_srv12_suites[] = {
  { R_TLS_CS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, R_KEY_EXCHANGE_ECDHE_RSA },
  { R_TLS_CS_RSA_WITH_AES_128_GCM_SHA256, R_KEY_EXCHANGE_RSA },
  { R_TLS_CS_AES_256_GCM_SHA384, R_KEY_EXCHANGE_NULL },   /* none */
};

RTEST_LOOP_F (rtlsclient, tls12_server_prefers_tls13_suite, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_srv12_suites))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);

  fixture->force_suite = R_TLS_CS_AES_128_GCM_SHA256;
  fixture->second_suite = r_test_srv12_suites[left].second;
  r_assert_cmpint (r_tls_server_set_version_range (fixture->server, R_TLS_VERSION_TLS_1_2,
        R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);
  r_test_tls_handshake (fixture, version);

  if (r_test_srv12_suites[left].kx != R_KEY_EXCHANGE_NULL) {
    r_assert (fixture->srv_hs_done && fixture->cli_hs_done);
    r_assert_cmpint (r_tls_server_get_cipher_suite (fixture->server)->key_exchange, ==, r_test_srv12_suites[left].kx);
  } else {
    r_assert (!fixture->srv_hs_done && !fixture->cli_hs_done);
    r_assert_cmpint (fixture->srv_alert, ==, R_TLS_ALERT_TYPE_HANDSHAKE_FAILURE);
  }
}
RTEST_END;

/* The client offers SNI; the server's selection callback sees the name and
 * installs a per-name certificate, which the client then receives. */
RTEST_F (rtlsclient, sni_selects_cert, RTEST_FAST)
{
  RCryptoCert * peer;

  r_assert_cmpptr ((fixture->sni_cert =
      r_pem_parse_cert_from_data (rtest_leaf_root_pem, -1)), !=, NULL);
  r_assert_cmpptr ((fixture->sni_key =
      r_pem_parse_key_from_data (rtest_leaf_root_key_pem, -1, NULL, 0)), !=, NULL);

  r_assert_cmpint (r_tls_server_set_server_name_cb (fixture->server,
      r_tlsclient_test_sni), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_set_server_name (fixture->client,
      "host.example.com"), ==, R_TLS_ERROR_OK);

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop,
      fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop,
      fixture->prng, R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);

  r_assert (fixture->cli_hs_done);
  r_assert (fixture->srv_hs_done);
  r_assert (fixture->sni_cb_called);
  r_assert_cmpstr (fixture->sni_seen, ==, "host.example.com");
  /* the server exposes the requested name, and presented the selected cert */
  r_assert_cmpstr (r_tls_server_get_server_name (fixture->server), ==,
      "host.example.com");
  r_assert_cmpptr ((peer = r_tls_client_get_peer_cert (fixture->client)), !=, NULL);
  r_assert_cmpstr (r_crypto_x509_cert_subject (peer), ==, "CN=localhost");
}
RTEST_END;

/* No SNI: the callback still fires (with a NULL name) and the default cert
 * stands; the server-name getter reports NULL. */
RTEST_F (rtlsclient, sni_absent_keeps_default, RTEST_FAST)
{
  RCryptoCert * peer;

  r_assert_cmpint (r_tls_server_set_server_name_cb (fixture->server,
      r_tlsclient_test_sni), ==, R_TLS_ERROR_OK);

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop,
      fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop,
      fixture->prng, R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);

  r_assert (fixture->cli_hs_done);
  r_assert (fixture->srv_hs_done);
  r_assert (fixture->sni_cb_called);
  r_assert_cmpstr (fixture->sni_seen, ==, "");
  r_assert_cmpptr (r_tls_server_get_server_name (fixture->server), ==, NULL);
  r_assert_cmpptr ((peer = r_tls_client_get_peer_cert (fixture->client)), !=, NULL);
  r_assert_cmpstr (r_crypto_x509_cert_subject (peer), ==, "CN=rlib");
}
RTEST_END;

/* An over-long SNI host is rejected (it would not fit a host name / the record);
 * a 255-byte name is accepted. */
RTEST_F (rtlsclient, sni_name_length_capped, RTEST_FAST)
{
  rchar name[300];
  rsize i;

  for (i = 0; i < sizeof (name) - 1; i++)
    name[i] = 'a';

  name[256] = '\0';   /* 256 bytes -> rejected */
  r_assert_cmpint (r_tls_client_set_server_name (fixture->client, name), ==,
      R_TLS_ERROR_INVAL);
  name[255] = '\0';   /* 255 bytes -> accepted */
  r_assert_cmpint (r_tls_client_set_server_name (fixture->client, name), ==,
      R_TLS_ERROR_OK);
}
RTEST_END;

/* The SNI hook runs before cipher negotiation, so installing an ECDSA cert for
 * the requested host makes the server negotiate an ECDHE_ECDSA suite (the client
 * offers both ECDSA and RSA) -- i.e. the SNI-selected cert's key type drives the
 * cipher choice. The fixture default cert is RSA, so without the early hook the
 * suite would have been chosen against the wrong key. */
RTEST_F (rtlsclient, sni_cert_key_type_drives_cipher, RTEST_FAST)
{
  r_assert_cmpptr ((fixture->sni_cert =
      r_pem_parse_cert_from_data (testcertpem_ecdsa, -1)), !=, NULL);
  r_assert_cmpptr ((fixture->sni_key =
      r_pem_parse_key_from_data (testpkpem_ecdsa, -1, NULL, 0)), !=, NULL);

  r_assert_cmpint (r_tls_server_set_server_name_cb (fixture->server,
      r_tlsclient_test_sni), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_set_server_name (fixture->client,
      "ecdsa.example.com"), ==, R_TLS_ERROR_OK);

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop,
      fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop,
      fixture->prng, R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);

  r_assert (fixture->cli_hs_done);
  r_assert (fixture->srv_hs_done);
  r_assert_cmpint (r_tls_client_get_cipher_suite (fixture->client)->key_exchange,
      ==, R_KEY_EXCHANGE_ECDHE_ECDSA);
}
RTEST_END;

RTEST_F (rtlsclient, tls_close_notify_client, RTEST_FAST)
{
  r_test_tls_close_notify (fixture, R_TLS_VERSION_TLS_1_2, FALSE);
}
RTEST_END;

RTEST_F (rtlsclient, dtls_close_notify_client, RTEST_FAST)
{
  r_test_tls_close_notify (fixture, R_TLS_VERSION_DTLS_1_2, FALSE);
}
RTEST_END;

RTEST_F (rtlsclient, tls_close_notify_server, RTEST_FAST)
{
  r_test_tls_close_notify (fixture, R_TLS_VERSION_TLS_1_2, TRUE);
}
RTEST_END;

RTEST_F (rtlsclient, dtls_close_notify_server, RTEST_FAST)
{
  r_test_tls_close_notify (fixture, R_TLS_VERSION_DTLS_1_2, TRUE);
}
RTEST_END;

/* A rejecting verify_cert aborts the handshake: the client emits a fatal
 * alert and never reports handshake_done. */
RTEST_F (rtlsclient, tls_verify_cert_reject, RTEST_FAST)
{
  fixture->verify_result = FALSE;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);

  r_test_tls_loopback_pump (fixture);

  r_assert_cmpuint (fixture->verify_calls, ==, 1);
  r_assert (!fixture->cli_hs_done);
  r_assert (fixture->cli_error);
}
RTEST_END;

/* RFC 8446 4.1.3 downgrade protection: a 1.3-capable server that settles on
 * TLS 1.2 stamps the downgrade sentinel into its ServerHello.random, and a
 * client that offered 1.3 but is answered with that ServerHello aborts with a
 * fatal illegal_parameter alert rather than completing the downgrade. */
RTEST_F (rtlsclient, tls_downgrade_protection, RTEST_FAST)
{
  RBuffer * ch, * sh, * alert;
  RTLSClient * victim;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHelloMsg hello;
  RTLSAlertLevel alevel;
  RTLSAlertType atype;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);

  /* Drive the 1.2 ClientHello into the server so it emits its flight. */
  r_assert_cmpptr ((ch = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_tls_server_incoming_data (fixture->server, ch);
  r_buffer_unref (ch);

  /* The first server record is the ServerHello; its random carries the
   * "DOWNGRD\x01" sentinel because the 1.3-capable server settled on 1.2. */
  r_assert_cmpptr ((sh = r_queue_pop (&fixture->srv_out)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, sh), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &hello), ==, R_TLS_ERROR_OK);
  r_assert (r_tls13_random_is_downgrade (hello.random));
  r_assert_cmpmem (hello.random + R_TLS_HELLO_RANDOM_BYTES - 8, ==,
      "\x44\x4f\x57\x4e\x47\x52\x44\x01", 8);
  r_tls_parser_clear (&parser);

  /* A fresh client that offered 1.3 detects the downgrade in that ServerHello
   * and aborts instead of accepting 1.2. */
  r_assert_cmpptr ((victim = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_start (victim, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_3), ==, R_TLS_ERROR_OK);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);   /* drop victim's ClientHello */
  fixture->cli_error = fixture->cli_hs_done = FALSE;

  r_tls_client_incoming_data (victim, sh);
  r_assert (fixture->cli_error);
  r_assert (!fixture->cli_hs_done);

  /* It signalled the peer with a fatal illegal_parameter alert. */
  r_assert_cmpptr ((alert = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, alert), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_ALERT);
  r_assert_cmpint (r_tls_parser_parse_alert (&parser, &alevel, &atype), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (alevel, ==, R_TLS_ALERT_LEVEL_FATAL);
  r_assert_cmpuint (atype, ==, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER);
  r_tls_parser_clear (&parser);
  r_buffer_unref (alert);

  r_tls_client_unref (victim);
  r_buffer_unref (sh);
}
RTEST_END;

/* The client offers both 1.3 and 1.2 in one ClientHello. Against the default
 * (1.3-capable) server it negotiates 1.3. */
RTEST_F (rtlsclient, tls_hybrid_negotiates_tls13, RTEST_FAST)
{
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_3), ==, R_TLS_ERROR_OK);

  r_test_tls_loopback_pump (fixture);

  r_assert (fixture->cli_hs_done);
  r_assert (fixture->srv_hs_done);
  r_assert (!fixture->cli_error);
  r_assert (!fixture->srv_error);
  r_assert_cmpuint (r_tls_client_get_version (fixture->client), ==, R_TLS_VERSION_TLS_1_3);
  r_assert_cmpuint (r_tls_server_get_version (fixture->server), ==, R_TLS_VERSION_TLS_1_3);
}
RTEST_END;

/* Same hybrid client, but the server is capped at 1.2 -- a genuine 1.2 peer
 * that neither speaks 1.3 nor stamps the downgrade sentinel. The client falls
 * back to a full 1.2 handshake (no false downgrade abort) and data flows. */
RTEST_F (rtlsclient, tls_hybrid_falls_back_to_tls12, RTEST_FAST)
{
  static const ruint8 c2s[] = { 'f', 'a', 'l', 'l', 'b', 'a', 'c', 'k' };
  static const ruint8 s2c[] = { 'o', 'k', ' ', '1', '.', '2' };
  RBuffer * app;

  r_assert_cmpint (r_tls_server_set_version_range (fixture->server,
        R_TLS_VERSION_TLS_1_2, R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_3), ==, R_TLS_ERROR_OK);

  r_test_tls_loopback_pump (fixture);

  r_assert (fixture->cli_hs_done);
  r_assert (fixture->srv_hs_done);
  r_assert (!fixture->cli_error);
  r_assert (!fixture->srv_error);
  r_assert_cmpuint (r_tls_client_get_version (fixture->client), ==, R_TLS_VERSION_TLS_1_2);
  r_assert_cmpuint (r_tls_server_get_version (fixture->server), ==, R_TLS_VERSION_TLS_1_2);
  r_assert_cmpptr (r_tls_client_get_peer_cert (fixture->client), !=, NULL);
  /* 1.2 with the default ECDHE-first preference: forward secrecy preserved. */
  r_assert_cmpptr (r_tls_client_get_cipher_suite (fixture->client), !=, NULL);
  r_assert_cmpint (r_tls_client_get_cipher_suite (fixture->client)->key_exchange,
      ==, R_KEY_EXCHANGE_ECDHE_RSA);

  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer)c2s, sizeof (c2s), sizeof (c2s), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_client_send_appdata (fixture->client, app));
  r_buffer_unref (app);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_assert_appdata (&fixture->srv_app, c2s, sizeof (c2s));

  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer)s2c, sizeof (s2c), sizeof (s2c), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_server_send_appdata (fixture->server, app));
  r_buffer_unref (app);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_assert_appdata (&fixture->cli_app, s2c, sizeof (s2c));
}
RTEST_END;

/* A server that requires 1.3 rejects a 1.2-only client with a fatal
 * protocol_version alert. */
RTEST_LOOP_F (rtlsclient, tls_server_requires_tls13, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions))
{
  RBuffer * ch, * alert;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSAlertLevel alevel;
  RTLSAlertType atype;

  r_assert_cmpint (r_tls_server_set_version_range (fixture->server,
        r_test_tls13_versions[__i], r_test_tls13_versions[__i]), ==, R_TLS_ERROR_OK);

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        r_tls_version_is_dtls (r_test_tls13_versions[__i]) ? R_TLS_VERSION_DTLS_1_2 : R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);

  r_assert_cmpptr ((ch = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_tls_server_incoming_data (fixture->server, ch);
  r_buffer_unref (ch);

  r_assert (fixture->srv_error);
  r_assert (!fixture->srv_hs_done);

  r_assert_cmpptr ((alert = r_queue_pop (&fixture->srv_out)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, alert), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_ALERT);
  r_assert_cmpint (r_tls_parser_parse_alert (&parser, &alevel, &atype), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (alevel, ==, R_TLS_ALERT_LEVEL_FATAL);
  r_assert_cmpuint (atype, ==, R_TLS_ALERT_TYPE_PROTOCOL_VERSION);
  r_tls_parser_clear (&parser);
  r_buffer_unref (alert);
}
RTEST_END;

static const struct { RTLSVersion min, max; RTLSError err; } r_test_tls_ranges[] = {
  { R_TLS_VERSION_TLS_1_2, R_TLS_VERSION_TLS_1_3, R_TLS_ERROR_OK },
  { R_TLS_VERSION_TLS_1_3, R_TLS_VERSION_TLS_1_3, R_TLS_ERROR_OK },
  { R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_3, R_TLS_ERROR_OK },
  { R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_2, R_TLS_ERROR_OK },
  { R_TLS_VERSION_TLS_1_3, R_TLS_VERSION_TLS_1_2, R_TLS_ERROR_VERSION },
  { R_TLS_VERSION_DTLS_1_3, R_TLS_VERSION_DTLS_1_2, R_TLS_ERROR_VERSION },
  { R_TLS_VERSION_TLS_1_0, R_TLS_VERSION_TLS_1_3, R_TLS_ERROR_VERSION },
  { R_TLS_VERSION_DTLS_1_0, R_TLS_VERSION_DTLS_1_3, R_TLS_ERROR_VERSION },
  { R_TLS_VERSION_DTLS_1_0, R_TLS_VERSION_DTLS_1_0, R_TLS_ERROR_VERSION },
  { R_TLS_VERSION_TLS_1_2, R_TLS_VERSION_DTLS_1_3, R_TLS_ERROR_VERSION },
  { R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_TLS_1_3, R_TLS_ERROR_VERSION },
};

/* A range is for 1.2 and 1.3 of one transport, with the lower version first: those of DTLS
 * have numbers that go down. */
RTEST_LOOP_F (rtlsclient, tls_version_range_validation, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ranges))
{
  r_assert_cmpint (r_tls_client_set_version_range (fixture->client,
        r_test_tls_ranges[__i].min, r_test_tls_ranges[__i].max), ==, r_test_tls_ranges[__i].err);
  r_assert_cmpint (r_tls_server_set_version_range (fixture->server,
        r_test_tls_ranges[__i].min, r_test_tls_ranges[__i].max), ==, r_test_tls_ranges[__i].err);
}
RTEST_END;

/* What both ends can do, and what comes of it, if anything. */
static const struct {
  RTLSVersion cmin, cmax;
  RTLSVersion smin, smax;
  RTLSVersion chosen;
} r_test_dtls_ranges[] = {
  { R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_3, R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_3, R_TLS_VERSION_DTLS_1_3 },
  { R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_3, R_TLS_VERSION_DTLS_1_3, R_TLS_VERSION_DTLS_1_3, R_TLS_VERSION_DTLS_1_3 },
  { R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_3, R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_2 },
  { R_TLS_VERSION_DTLS_1_3, R_TLS_VERSION_DTLS_1_3, R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_3, R_TLS_VERSION_DTLS_1_3 },
  { R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_3, R_TLS_VERSION_DTLS_1_2 },
  { R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_3, R_TLS_VERSION_DTLS_1_3, R_TLS_VERSION_UNKNOWN },
  { R_TLS_VERSION_DTLS_1_3, R_TLS_VERSION_DTLS_1_3, R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_UNKNOWN },
  { R_TLS_VERSION_TLS_1_2, R_TLS_VERSION_TLS_1_3, R_TLS_VERSION_TLS_1_2, R_TLS_VERSION_TLS_1_2, R_TLS_VERSION_DTLS_1_2 },
  { R_TLS_VERSION_TLS_1_2, R_TLS_VERSION_TLS_1_2, R_TLS_VERSION_TLS_1_3, R_TLS_VERSION_TLS_1_3, R_TLS_VERSION_UNKNOWN },
};

RTEST_LOOP_F (rtlsclient, dtls_version_ranges, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_ranges))
{
  RTLSVersion chosen = r_test_dtls_ranges[__i].chosen;

  r_assert_cmpint (r_tls_client_set_version_range (fixture->client,
        r_test_dtls_ranges[__i].cmin, r_test_dtls_ranges[__i].cmax), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_version_range (fixture->server,
        r_test_dtls_ranges[__i].smin, r_test_dtls_ranges[__i].smax), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  /* The range counts, not this one. */
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);

  if (chosen != R_TLS_VERSION_UNKNOWN) {
    r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
    r_assert_cmphex (r_tls_client_get_version (fixture->client), ==, chosen);
    r_assert_cmphex (r_tls_server_get_version (fixture->server), ==, chosen);
    r_test_tls_assert_works (fixture);
  } else {
    r_assert (fixture->cli_error && fixture->srv_error);
    r_assert_cmpint (fixture->srv_alert, ==, R_TLS_ALERT_TYPE_PROTOCOL_VERSION);
    r_assert_cmpint (fixture->cli_alert, ==, R_TLS_ALERT_TYPE_PROTOCOL_VERSION);
  }
}
RTEST_END;

/* A client pinned to 1.3 (no fallback) rejects a 1.2 ServerHello as out of its
 * offered range, aborting with protocol_version rather than downgrading. A
 * pinned client offers no 1.2 suites, so a genuine 1.2 server could not answer
 * it at all; the rejection guards the case where a server (or an attacker)
 * replies 1.2 regardless. The 1.2 ServerHello is sourced from the capped server
 * answering a hybrid client. */
RTEST_F (rtlsclient, tls_client_requires_tls13, RTEST_FAST)
{
  RBuffer * ch, * sh, * alert;
  RTLSClient * victim;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSAlertLevel alevel;
  RTLSAlertType atype;

  r_assert_cmpint (r_tls_server_set_version_range (fixture->server,
        R_TLS_VERSION_TLS_1_2, R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  /* A hybrid client so the capped server produces a real (sentinel-free) 1.2
   * ServerHello. */
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_3), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((ch = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_tls_server_incoming_data (fixture->server, ch);
  r_buffer_unref (ch);
  r_assert_cmpptr ((sh = r_queue_pop (&fixture->srv_out)), !=, NULL);

  /* Pinned-1.3 client fed that 1.2 ServerHello aborts. */
  r_assert_cmpptr ((victim = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_version_range (victim,
        R_TLS_VERSION_TLS_1_3, R_TLS_VERSION_TLS_1_3), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (victim, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_3), ==, R_TLS_ERROR_OK);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);   /* drop victim's ClientHello */
  fixture->cli_error = fixture->cli_hs_done = FALSE;

  r_tls_client_incoming_data (victim, sh);
  r_assert (fixture->cli_error);
  r_assert (!fixture->cli_hs_done);

  r_assert_cmpptr ((alert = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, alert), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_ALERT);
  r_assert_cmpint (r_tls_parser_parse_alert (&parser, &alevel, &atype), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (alevel, ==, R_TLS_ALERT_LEVEL_FATAL);
  r_assert_cmpuint (atype, ==, R_TLS_ALERT_TYPE_PROTOCOL_VERSION);
  r_tls_parser_clear (&parser);
  r_buffer_unref (alert);

  r_tls_client_unref (victim);
  r_buffer_unref (sh);
}
RTEST_END;

/* Mutual TLS: the server requires a client certificate, the client presents
 * one, and the handshake completes with each side holding the other's leaf. */
static void
r_test_tls_mtls_loopback (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, RTLSVersion version,
    const rchar * certpem, const rchar * keypem)
{
  r_test_tls_set_client_cert (fixture, certpem, keypem);
  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        R_TLS_CLIENT_CERT_MODE_REQUIRE), ==, R_TLS_ERROR_OK);

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version),
      ==, R_TLS_ERROR_OK);

  r_test_tls_loopback_pump (fixture);

  r_assert (fixture->cli_hs_done);
  r_assert (fixture->srv_hs_done);
  r_assert (!fixture->cli_error);
  r_assert (!fixture->srv_error);
  /* Each side validated and kept the other's leaf certificate. */
  r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), !=, NULL);
  r_assert_cmpptr (r_tls_client_get_peer_cert (fixture->client), !=, NULL);
}

RTEST_F (rtlsclient, tls_mtls_loopback, RTEST_FAST)
{
  r_test_tls_mtls_loopback (fixture, R_TLS_VERSION_TLS_1_2, testcertpem, testpkpem);
}
RTEST_END;

RTEST_F (rtlsclient, dtls_mtls_loopback, RTEST_FAST)
{
  r_test_tls_mtls_loopback (fixture, R_TLS_VERSION_DTLS_1_2, testcertpem, testpkpem);
}
RTEST_END;

/* The certificate of a client that can't prove that it has the key isn't left to be taken
 * for one that has been checked. */
RTEST_LOOP_F (rtlsclient, tls12_bad_certificate_verify, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls12_versions))
{
  RTLSVersion version = r_test_tls12_versions[__i];
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RBuffer * buf;

  r_test_tls_set_client_cert (fixture, testcertpem, testpkpem);
  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        R_TLS_CLIENT_CERT_MODE_REQUEST), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version), ==, R_TLS_ERROR_OK);
  r_test_tls_relay (fixture, TRUE);
  r_test_tls_relay (fixture, FALSE);

  while (!fixture->srv_error) {
    r_assert_cmpptr ((buf = r_queue_pop (&fixture->cli_out)), !=, NULL);
    r_assert (r_buffer_map (buf, &info, R_MEM_MAP_WRITE));
    if (info.data[R_TEST_TLS_HS (version)] == R_TLS_HANDSHAKE_TYPE_CERTIFICATE_VERIFY) {
      r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), !=, NULL);
      info.data[info.size - 1] ^= 1;
    }
    r_assert (r_buffer_unmap (buf, &info));
    r_test_tls_deliver_buffer (fixture, TRUE, buf);
    r_buffer_unref (buf);
  }
  r_assert_cmpint (fixture->srv_alert, ==, R_TLS_ALERT_TYPE_DECRYPT_ERROR);
  r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), ==, NULL);
}
RTEST_END;

/* Nor does it take one that it hasn't asked for (RFC 5246 7.4.6). In DTLS that can be from anyone,
 * and the handshake goes on. */
RTEST_LOOP_F (rtlsclient, tls12_unsolicited_certificate, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls12_versions))
{
  static const ruint8 none[] = { 0, 0, 0 };
  RTLSVersion version = r_test_tls12_versions[__i];
  ruint8 msg[64];
  rsize size;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version), ==, R_TLS_ERROR_OK);
  r_test_tls_relay (fixture, TRUE);
  r_assert (!fixture->srv_error);

  if (r_tls_version_is_dtls (version)) {
    r_assert_cmpint (r_dtls_write_handshake (msg, sizeof (msg), &size, version,
          R_TLS_HANDSHAKE_TYPE_CERTIFICATE, sizeof (none), 0, 1, 1, 0, sizeof (none)), ==, R_TLS_ERROR_OK);
  } else {
    r_assert_cmpint (r_tls_write_handshake (msg, sizeof (msg), &size, version,
          R_TLS_HANDSHAKE_TYPE_CERTIFICATE, sizeof (none)), ==, R_TLS_ERROR_OK);
  }
  r_memcpy (msg + size, none, sizeof (none));
  r_test_tls_deliver (fixture, TRUE, msg, size + sizeof (none));
  if (r_tls_version_is_dtls (version)) {
    r_test_tls_loopback_pump (fixture);
    r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
    r_test_tls_assert_works (fixture);
    return;
  }
  r_assert (fixture->srv_error);
  r_assert_cmpint (fixture->srv_alert, ==, R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE);
}
RTEST_END;

/* A server asks for a certificate once (RFC 5246 7.4.4). */
RTEST_F (rtlsclient, tls12_repeated_certificate_request, RTEST_FAST)
{
  RBuffer * buf;
  ruint8 type = 0;

  r_test_tls_set_client_cert (fixture, testcertpem, testpkpem);
  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        R_TLS_CLIENT_CERT_MODE_REQUIRE), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);
  r_test_tls_relay (fixture, TRUE);

  while (type != R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST) {
    r_assert_cmpptr ((buf = r_queue_pop (&fixture->srv_out)), !=, NULL);
    r_assert_cmpuint (r_buffer_extract (buf, R_TEST_TLS_HS (R_TLS_VERSION_TLS_1_2), &type, 1), ==, 1);
    r_test_tls_deliver_buffer (fixture, FALSE, buf);
    r_assert (!fixture->cli_error);
    if (type == R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST)
      r_test_tls_client_refuses (fixture, r_buffer_ref (buf), R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE);
    r_buffer_unref (buf);
  }
}
RTEST_END;

static const struct { const rchar * cert, * key; } r_test_tls13_client_pems[] = {
  { testcertpem, testpkpem }, { testcertpem_ecdsa, testpkpem_ecdsa },
  { testcertpem_ecdsa384, testpkpem_ecdsa384 }, { testcertpem_ecdsa521, testpkpem_ecdsa521 },
  { testcertpem_ed25519, testpkpem_ed25519 }, { testcertpem_ed448, testpkpem_ed448 },
};

RTEST_LOOP_F (rtlsclient, tls13_mtls_loopback, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls13_client_pems))
{
  static const ruint8 data[] = { 'p', 'i', 'n', 'g' };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  const rchar * certpem = r_test_tls13_client_pems[left].cert;
  RCryptoCert * cert;
  RBuffer * app;

  r_test_tls_mtls_loopback (fixture, version, certpem, r_test_tls13_client_pems[left].key);
  r_assert_cmpuint (fixture->verify_calls, ==, 2);
  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (certpem, -1)), !=, NULL);
  r_assert_cmpstr (r_crypto_x509_cert_subject (r_tls_server_get_peer_cert (fixture->server)), ==,
      r_crypto_x509_cert_subject (cert));
  r_crypto_cert_unref (cert);

  r_assert_cmpptr ((app = r_buffer_new_dup (data, sizeof (data))), !=, NULL);
  r_assert (r_tls_client_send_appdata (fixture->client, app));
  r_assert (r_tls_server_send_appdata (fixture->server, app));
  r_buffer_unref (app);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_assert_appdata (&fixture->srv_app, data, sizeof (data));
  r_test_tls_assert_appdata (&fixture->cli_app, data, sizeof (data));
}
RTEST_END;

static const rsize r_test_tls_cert_paddings[] = { 0, 4000, 12000 };

/* A client certificate may well be larger than a few kilobytes. Its signature is what has
 * grown here, as nobody checks that. */
RTEST_LOOP_F (rtlsclient, mtls_large_certificate, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions) * R_N_ELEMENTS (r_test_tls_cert_paddings))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls_versions);
  rsize size, padding = r_test_tls_cert_paddings[left];
  RCryptoCert * cert;
  RCryptoKey * pk;
  RBuffer * buf;
  ruint8 * der, * bits;

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem, -1)), !=, NULL);
  r_assert_cmpptr ((buf = r_crypto_cert_get_data_buffer (cert)), !=, NULL);
  size = r_buffer_get_size (buf);
  r_assert_cmpptr ((der = r_malloc0 (size + padding)), !=, NULL);
  r_assert_cmpuint (r_buffer_extract (buf, 0, der, size), ==, size);
  r_buffer_unref (buf);
  r_crypto_cert_unref (cert);

  bits = der + size - (4 + 1 + 256);
  r_assert_cmphex (r_load_be16 (der), ==, 0x3082);
  r_assert_cmphex (r_load_be16 (bits), ==, 0x0382);
  r_store_be16 (der + 2, (ruint16) (r_load_be16 (der + 2) + padding));
  r_store_be16 (bits + 2, (ruint16) (r_load_be16 (bits + 2) + padding));

  r_assert_cmpptr ((cert = r_crypto_x509_cert_new (der, size + padding)), !=, NULL);
  r_free (der);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_cert (fixture->client, cert, pk), ==, R_TLS_ERROR_OK);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);

  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        R_TLS_CLIENT_CERT_MODE_REQUIRE), ==, R_TLS_ERROR_OK);
  r_test_tls_connect (fixture, version);
  r_assert_cmpptr ((buf = r_crypto_cert_get_data_buffer (r_tls_server_get_peer_cert (fixture->server))), !=, NULL);
  r_assert_cmpuint (r_buffer_get_size (buf), ==, size + padding);
  r_buffer_unref (buf);
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* The Certificate in fragments, and everything out of order. */
RTEST_F (rtlsclient, dtls13_mtls_reordered_fragments, RTEST_FAST)
{
  r_test_tls_set_client_cert (fixture, testcertpem, testpkpem);
  r_assert_cmpint (r_tls_client_set_dtls_handshake_fragment (fixture->client, 100), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        R_TLS_CLIENT_CERT_MODE_REQUIRE), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump_reorder (fixture);

  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert (!fixture->cli_error && !fixture->srv_error);
  r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), !=, NULL);
}
RTEST_END;

static const ruint r_test_dtls13_lost[] = { 1 << 0, 1 << 1, 1 << 2, 1 << 0 | 1 << 1 | 1 << 2 };

/* The client's Certificate, CertificateVerify or Finished is lost, or all three. It sends
 * them again until the server has them. */
RTEST_LOOP_F (rtlsclient, dtls13_mtls_lost_records, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls13_lost))
{
  RBuffer * buf;
  RClockTime now;
  ruint i;

  r_test_tls_set_client_cert (fixture, testcertpem, testpkpem);
  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        R_TLS_CLIENT_CERT_MODE_REQUIRE), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((buf = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_tls_server_incoming_data (fixture->server, buf);
  r_buffer_unref (buf);
  while ((buf = r_queue_pop (&fixture->srv_out)) != NULL) {
    r_tls_client_incoming_data (fixture->client, buf);
    r_buffer_unref (buf);
  }

  r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, 3);
  for (i = 0; i < 3; i++) {
    r_assert_cmpptr ((buf = r_queue_pop (&fixture->cli_out)), !=, NULL);
    if ((r_test_dtls13_lost[__i] & 1u << i) == 0)
      r_tls_server_incoming_data (fixture->server, buf);
    r_buffer_unref (buf);
  }
  r_assert (!fixture->srv_hs_done);

  now = r_clock_get_time (fixture->clock);
  r_assert (r_test_clock_update_time (fixture->clock, now + 2 * R_SECOND));
  r_ev_loop_run (fixture->evloop, R_EV_LOOP_RUN_NOWAIT);
  r_test_tls_loopback_pump (fixture);

  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert (!fixture->cli_error && !fixture->srv_error);
  r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), !=, NULL);
}
RTEST_END;

/* The server refuses a client certificate with a short RSA key before asking
 * its verify_cert, so the only call is the client's own. */
static void
r_test_tls_set_weak_client_cert (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture)
{
  r_test_tls_set_client_cert (fixture, testcertpem_rsa1024, testpkpem_rsa1024);
}

static void
r_test_tls_mtls_weak_rsa_refused (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, RTLSVersion version)
{
  r_test_tls_set_weak_client_cert (fixture);
  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        R_TLS_CLIENT_CERT_MODE_REQUEST), ==, R_TLS_ERROR_OK);

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version),
      ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);

  r_assert (fixture->srv_error);
  r_assert_cmpint (fixture->srv_alert, ==, R_TLS_ALERT_TYPE_BAD_CERTIFICATE);
  r_assert (!fixture->srv_hs_done);
  r_assert (!fixture->cli_hs_done);
  r_assert_cmpuint (fixture->verify_calls, ==, 1);
  r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), ==, NULL);
}

RTEST_F (rtlsclient, tls_mtls_weak_rsa_refused, RTEST_FAST)
{
  r_test_tls_mtls_weak_rsa_refused (fixture, R_TLS_VERSION_TLS_1_2);
}
RTEST_END;

RTEST_F (rtlsclient, dtls_mtls_weak_rsa_refused, RTEST_FAST)
{
  r_test_tls_mtls_weak_rsa_refused (fixture, R_TLS_VERSION_DTLS_1_2);
}
RTEST_END;

static RTLSError
r_test_tls_sni_min_rsa_bits (rpointer ctx, const rchar * name, rpointer session)
{
  (void) ctx;
  (void) name;
  return r_tls_server_set_min_rsa_bits (session, 1024);
}

/* A client with a short RSA key is taken once the server allows for it, which it can
 * also do when it knows the name that the client asks for. */
RTEST_LOOP_F (rtlsclient, mtls_weak_rsa_allowed, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions) * R_N_ELEMENTS (r_test_on_off))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls_versions);
  rboolean sni = R_TEST_PICK (&left, r_test_on_off);

  r_test_tls_set_weak_client_cert (fixture);
  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        R_TLS_CLIENT_CERT_MODE_REQUIRE), ==, R_TLS_ERROR_OK);
  if (sni)
    r_assert_cmpint (r_tls_server_set_server_name_cb (fixture->server, r_test_tls_sni_min_rsa_bits), ==, R_TLS_ERROR_OK);
  else
    r_assert_cmpint (r_tls_server_set_min_rsa_bits (fixture->server, 1024), ==, R_TLS_ERROR_OK);

  r_test_tls_connect (fixture, version);
  r_assert_cmpuint (fixture->verify_calls, ==, 2);
  r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), !=, NULL);
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* Either end can also ask for more than the 2048 bits that the other has. */
RTEST_LOOP_F (rtlsclient, min_rsa_bits_raised, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions) * R_N_ELEMENTS (r_test_tls_ends))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);

  r_test_tls_set_client_cert (fixture, testcertpem, testpkpem);
  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        R_TLS_CLIENT_CERT_MODE_REQUIRE), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (server ? r_tls_server_set_min_rsa_bits (fixture->server, 2049) :
      r_tls_client_set_min_rsa_bits (fixture->client, 2049), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        version), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);

  r_assert (!fixture->srv_hs_done);
  r_assert_cmpint (server ? fixture->srv_alert : fixture->cli_alert, ==, R_TLS_ALERT_TYPE_BAD_CERTIFICATE);
  r_assert_cmpuint (fixture->verify_calls, ==, server ? 1 : 0);
}
RTEST_END;

/* What is sent of the certificate says that its key is for RSASSA-PSS, which rlib doesn't
 * read, so it doesn't load at the other end. */
static void
r_test_tls_spoil_cert (RCryptoCert * cert)
{
  static const ruint8 rsa[] = { 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01 };
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RBuffer * buf;
  rsize off;

  r_assert_cmpptr ((buf = r_crypto_cert_get_data_buffer (cert)), !=, NULL);
  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_WRITE));
  for (off = 0; off + sizeof (rsa) <= info.size && r_memcmp (info.data + off, rsa, sizeof (rsa)) != 0; off++);
  r_assert_cmpuint (off + sizeof (rsa), <=, info.size);
  info.data[off + sizeof (rsa) - 1] = 0x0a;
  r_assert (r_buffer_unmap (buf, &info));
  r_buffer_unref (buf);
}

/* A certificate that doesn't load is refused, and not taken for none at all. */
RTEST_LOOP_F (rtlsclient, cert_does_not_load, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions) * R_N_ELEMENTS (r_test_tls_ends))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  RCryptoCert * cert;
  RCryptoKey * pk;

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);
  r_test_tls_spoil_cert (cert);
  if (server) {
    r_assert_cmpint (r_tls_client_set_cert (fixture->client, cert, pk), ==, R_TLS_ERROR_OK);
    r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
          R_TLS_CLIENT_CERT_MODE_REQUEST), ==, R_TLS_ERROR_OK);
  } else {
    r_assert_cmpint (r_tls_server_set_cert (fixture->server, cert, pk), ==, R_TLS_ERROR_OK);
  }
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        version), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);

  r_assert (server ? fixture->srv_error : fixture->cli_error);
  r_assert_cmpint (server ? fixture->srv_alert : fixture->cli_alert, ==, R_TLS_ALERT_TYPE_BAD_CERTIFICATE);
  r_assert (!fixture->srv_hs_done);
  r_assert_cmpuint (fixture->verify_calls, ==, server ? 1 : 0);
}
RTEST_END;

/* A certificate with its critical keyUsage changed to @usage, of what fits in the first
 * byte. Unless @known the end that has it doesn't know: what it sends says so. */
static RCryptoCert *
r_test_tls_cert_with_key_usage (const rchar * pem, ruint8 usage, rboolean known)
{
  static const ruint8 ext[] = { 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02 };
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RCryptoCert * cert, * changed;
  RBuffer * buf;
  rsize off;

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (pem, -1)), !=, NULL);
  r_assert_cmpptr ((buf = r_crypto_cert_get_data_buffer (cert)), !=, NULL);
  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_WRITE));
  for (off = 0; off + sizeof (ext) + 2 <= info.size && r_memcmp (info.data + off, ext, sizeof (ext)) != 0; off++);
  r_assert_cmpuint (off + sizeof (ext) + 2, <=, info.size);
  info.data[off + sizeof (ext)] = 0;
  info.data[off + sizeof (ext) + 1] = usage;
  r_assert (r_buffer_unmap (buf, &info));
  if (known) {
    r_assert_cmpptr ((changed = r_crypto_x509_cert_new_from_buffer (buf)), !=, NULL);
    r_crypto_cert_unref (cert);
    cert = changed;
  }
  r_buffer_unref (buf);
  return cert;
}

static void
r_test_tls_set_key_usage_cert (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, rboolean server,
    const rchar * certpem, const rchar * keypem, ruint8 usage, rboolean known)
{
  RCryptoCert * cert = r_test_tls_cert_with_key_usage (certpem, usage, known);
  RCryptoKey * pk;

  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (keypem, -1, NULL, 0)), !=, NULL);
  r_assert_cmpint (server ? r_tls_server_set_cert (fixture->server, cert, pk) :
      r_tls_client_set_cert (fixture->client, cert, pk), ==, R_TLS_ERROR_OK);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
}

static const struct { const rchar * cert, * key; } r_test_tls_key_usage_certs[] = {
  { rtest_leaf_root_pem, rtest_leaf_root_key_pem },
  { testcertpem_ecdsa_ku, testpkpem_ecdsa_ku },
};

static const struct { ruint8 usage; rboolean sign, encipher; } r_test_tls_key_usages[] = {
  { 0x80, TRUE, FALSE },    /* digitalSignature */
  { 0xa0, TRUE, TRUE },     /* and keyEncipherment */
  { 0x20, FALSE, TRUE },    /* keyEncipherment */
  { 0x40, FALSE, FALSE },   /* nonRepudiation */
  { 0x18, FALSE, FALSE },   /* dataEncipherment, keyAgreement */
  { 0x06, FALSE, FALSE },   /* keyCertSign, cRLSign */
};

/* A key that signs the handshake needs a certificate that is for signatures. */
RTEST_LOOP_F (rtlsclient, cert_key_usage, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions) *
    R_N_ELEMENTS (r_test_tls_ends) * R_N_ELEMENTS (r_test_tls_key_usage_certs) * R_N_ELEMENTS (r_test_tls_key_usages))
{
  rsize left = __i, c;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);

  c = r_test_pick_index (&left, R_N_ELEMENTS (r_test_tls_key_usage_certs));
  r_test_tls_set_key_usage_cert (fixture, !server, r_test_tls_key_usage_certs[c].cert,
      r_test_tls_key_usage_certs[c].key, r_test_tls_key_usages[left].usage, FALSE);
  if (server) {
    r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
          R_TLS_CLIENT_CERT_MODE_REQUEST), ==, R_TLS_ERROR_OK);
  }
  r_test_tls_handshake (fixture, version);

  if (r_test_tls_key_usages[left].sign) {
    r_assert (fixture->srv_hs_done && fixture->cli_hs_done);
    r_assert_cmpptr (server ? r_tls_server_get_peer_cert (fixture->server) :
        r_tls_client_get_peer_cert (fixture->client), !=, NULL);
    r_test_tls_assert_works (fixture);
  } else {
    r_assert (server ? fixture->srv_error : fixture->cli_error);
    r_assert_cmpint (server ? fixture->srv_alert : fixture->cli_alert, ==, R_TLS_ALERT_TYPE_BAD_CERTIFICATE);
    r_assert (!fixture->srv_hs_done);
    r_assert_cmpptr (server ? r_tls_server_get_peer_cert (fixture->server) :
        r_tls_client_get_peer_cert (fixture->client), ==, NULL);
    r_assert_cmpuint (fixture->verify_calls, ==, server ? 1 : 0);
  }
}
RTEST_END;

/* With static RSA the client encrypts with the key, which is another use of it. */
RTEST_LOOP_F (rtlsclient, cert_key_usage_static_rsa, RTEST_FAST, 0,
    R_N_ELEMENTS (r_test_tls12_versions) * R_N_ELEMENTS (r_test_tls_key_usages))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls12_versions);

  r_test_tls_set_key_usage_cert (fixture, TRUE, rtest_leaf_root_pem, rtest_leaf_root_key_pem,
      r_test_tls_key_usages[left].usage, FALSE);
  fixture->force_suite = R_TLS_CS_RSA_WITH_AES_128_GCM_SHA256;
  r_test_tls_handshake (fixture, version);

  r_assert_cmpint (fixture->cli_hs_done, ==, r_test_tls_key_usages[left].encipher);
  r_assert_cmpint (fixture->srv_hs_done, ==, r_test_tls_key_usages[left].encipher);
  if (!r_test_tls_key_usages[left].encipher)
    r_assert_cmpint (fixture->cli_alert, ==, R_TLS_ALERT_TYPE_BAD_CERTIFICATE);
}
RTEST_END;

/* The client signs there too, so the two certificates are for different things. */
RTEST_LOOP_F (rtlsclient, client_key_usage_static_rsa, RTEST_FAST, 0,
    R_N_ELEMENTS (r_test_tls12_versions) * R_N_ELEMENTS (r_test_tls_key_usages))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls12_versions);

  r_test_tls_set_key_usage_cert (fixture, TRUE, rtest_leaf_root_pem, rtest_leaf_root_key_pem,
      0x20, TRUE);
  r_test_tls_set_key_usage_cert (fixture, FALSE, rtest_leaf_root_pem, rtest_leaf_root_key_pem,
      r_test_tls_key_usages[left].usage, FALSE);
  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        R_TLS_CLIENT_CERT_MODE_REQUIRE), ==, R_TLS_ERROR_OK);
  fixture->force_suite = R_TLS_CS_RSA_WITH_AES_128_GCM_SHA256;
  r_test_tls_handshake (fixture, version);

  r_assert_cmpint (fixture->cli_hs_done, ==, r_test_tls_key_usages[left].sign);
  r_assert_cmpint (fixture->srv_hs_done, ==, r_test_tls_key_usages[left].sign);
  if (!r_test_tls_key_usages[left].sign)
    r_assert_cmpint (fixture->srv_alert, ==, R_TLS_ALERT_TYPE_BAD_CERTIFICATE);
}
RTEST_END;

/* A client leaves a certificate out that it knows the server has to refuse. */
RTEST_LOOP_F (rtlsclient, client_key_usage_left_out, RTEST_FAST, 0,
    R_N_ELEMENTS (r_test_tls_versions) * R_N_ELEMENTS (r_test_tls_key_usages))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls_versions);

  r_test_tls_set_key_usage_cert (fixture, FALSE, rtest_leaf_root_pem, rtest_leaf_root_key_pem,
      r_test_tls_key_usages[left].usage, TRUE);
  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        R_TLS_CLIENT_CERT_MODE_REQUEST), ==, R_TLS_ERROR_OK);
  r_test_tls_connect (fixture, version);
  r_assert_cmpint (r_tls_server_get_peer_cert (fixture->server) != NULL, ==, r_test_tls_key_usages[left].sign);
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* There is no suite in 1.3 that such a certificate is good for. */
RTEST_LOOP_F (rtlsclient, tls13_server_key_usage, RTEST_FAST, 0,
    R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls_key_usages))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);

  r_test_tls_set_key_usage_cert (fixture, TRUE, rtest_leaf_root_pem, rtest_leaf_root_key_pem,
      r_test_tls_key_usages[left].usage, TRUE);
  r_test_tls_handshake (fixture, version);

  r_assert_cmpint (fixture->cli_hs_done, ==, r_test_tls_key_usages[left].sign);
  r_assert_cmpint (fixture->srv_hs_done, ==, r_test_tls_key_usages[left].sign);
  if (!r_test_tls_key_usages[left].sign)
    r_assert_cmpint (fixture->srv_alert, ==, R_TLS_ALERT_TYPE_HANDSHAKE_FAILURE);
}
RTEST_END;

/* What both have in common, and what a server with such a certificate takes of it. */
static const struct {
  ruint8 usage;
  RTLSCipherSuite first, second;
  RKeyExchangeType kx;    /* NULL: none */
} r_test_tls_key_usage_suites[] = {
  { 0xa0, R_TLS_CS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, R_TLS_CS_RSA_WITH_AES_128_GCM_SHA256, R_KEY_EXCHANGE_ECDHE_RSA },
  { 0x80, R_TLS_CS_RSA_WITH_AES_128_GCM_SHA256, R_TLS_CS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, R_KEY_EXCHANGE_ECDHE_RSA },
  { 0x20, R_TLS_CS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, R_TLS_CS_RSA_WITH_AES_128_GCM_SHA256, R_KEY_EXCHANGE_RSA },
  { 0x80, R_TLS_CS_RSA_WITH_AES_128_GCM_SHA256, R_TLS_CS_NONE, R_KEY_EXCHANGE_NULL },
  { 0x20, R_TLS_CS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, R_TLS_CS_NONE, R_KEY_EXCHANGE_NULL },
};

/* A server leaves the suites alone that the client would have to refuse its certificate for. */
RTEST_LOOP_F (rtlsclient, server_key_usage_suite, RTEST_FAST, 0,
    R_N_ELEMENTS (r_test_tls12_versions) * R_N_ELEMENTS (r_test_tls_key_usage_suites))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls12_versions);

  r_test_tls_set_key_usage_cert (fixture, TRUE, rtest_leaf_root_pem, rtest_leaf_root_key_pem,
      r_test_tls_key_usage_suites[left].usage, TRUE);
  fixture->force_suite = r_test_tls_key_usage_suites[left].first;
  fixture->second_suite = r_test_tls_key_usage_suites[left].second;
  r_test_tls_handshake (fixture, version);

  if (r_test_tls_key_usage_suites[left].kx != R_KEY_EXCHANGE_NULL) {
    r_assert (fixture->srv_hs_done && fixture->cli_hs_done);
    r_assert_cmpint (r_tls_client_get_cipher_suite (fixture->client)->key_exchange, ==,
        r_test_tls_key_usage_suites[left].kx);
  } else {
    r_assert (!fixture->srv_hs_done && !fixture->cli_hs_done);
    r_assert_cmpint (fixture->srv_alert, ==, R_TLS_ALERT_TYPE_HANDSHAKE_FAILURE);
  }
}
RTEST_END;

/* The key has to be of the type that the suite names. It isn't once the suite is changed
 * in the ServerHello. */
RTEST_LOOP_F (rtlsclient, server_key_of_another_type, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls12_versions))
{
  RTLSVersion version = r_test_tls12_versions[__i];
  RCryptoCert * cert;
  RCryptoKey * pk;
  RBuffer * buf;

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem_ecdsa_ku, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem_ecdsa_ku, -1, NULL, 0)), !=, NULL);
  r_assert_cmpint (r_tls_server_set_cert (fixture->server, cert, pk), ==, R_TLS_ERROR_OK);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
  fixture->force_suite = R_TLS_CS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;
  fixture->second_suite = R_TLS_CS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;

  buf = r_test_tls_first_server_record (fixture, version);
  r_test_tls_server_hello_set_suite (buf, version, R_TLS_CS_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
  r_tls_client_incoming_data (fixture->client, buf);
  r_buffer_unref (buf);
  r_assert (!fixture->cli_error);
  r_assert_cmpptr ((buf = r_queue_pop (&fixture->srv_out)), !=, NULL);
  r_test_tls_client_refuses (fixture, buf, R_TLS_ALERT_TYPE_BAD_CERTIFICATE);
  r_assert_cmpuint (fixture->verify_calls, ==, 0);
}
RTEST_END;

/* None, one with a weak key, and one that the server's application doesn't want. */
static const struct {
  rboolean weak, good;
  RTLSClientCertMode mode;
  RTLSAlertType alert;
} r_test_tls13_refused_certs[] = {
  { FALSE, FALSE, R_TLS_CLIENT_CERT_MODE_REQUIRE, R_TLS_ALERT_TYPE_CERTIFICATE_REQUIRED },
  { TRUE, FALSE, R_TLS_CLIENT_CERT_MODE_REQUEST, R_TLS_ALERT_TYPE_BAD_CERTIFICATE },
  { FALSE, TRUE, R_TLS_CLIENT_CERT_MODE_REQUEST, R_TLS_ALERT_TYPE_BAD_CERTIFICATE },
};

/* A 1.3 client is done before the server has seen its certificate, so it gets the
 * refusal as the alert that ends the session. */
RTEST_LOOP_F (rtlsclient, tls13_mtls_refused, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls13_refused_certs))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  RBuffer * buf;

  if (r_test_tls13_refused_certs[left].weak)
    r_test_tls_set_weak_client_cert (fixture);
  if (r_test_tls13_refused_certs[left].good)
    r_test_tls_set_client_cert (fixture, testcertpem, testpkpem);
  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        r_test_tls13_refused_certs[left].mode), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        version), ==, R_TLS_ERROR_OK);

  r_assert_cmpptr ((buf = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_tls_server_incoming_data (fixture->server, buf);
  r_buffer_unref (buf);
  while ((buf = r_queue_pop (&fixture->srv_out)) != NULL) {
    r_tls_client_incoming_data (fixture->client, buf);
    r_buffer_unref (buf);
  }
  r_assert (fixture->cli_hs_done && !fixture->srv_hs_done);

  fixture->verify_result = FALSE;   /* for the server, the client has asked already */
  r_test_tls_loopback_pump (fixture);
  r_assert (!fixture->srv_hs_done);
  r_assert (fixture->srv_error && fixture->cli_error);
  r_assert_cmpint (fixture->srv_alert, ==, r_test_tls13_refused_certs[left].alert);
  r_assert_cmpint (fixture->cli_alert, ==, fixture->srv_alert);
  r_assert_cmpuint (fixture->verify_calls, ==, r_test_tls13_refused_certs[left].good ? 2 : 1);
  r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), ==, NULL);
}
RTEST_END;

RTEST_LOOP_F (rtlsclient, tls13_mtls_request_no_client_cert, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions))
{
  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        R_TLS_CLIENT_CERT_MODE_REQUEST), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        r_test_tls13_versions[__i]), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);

  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert (!fixture->cli_error && !fixture->srv_error);
  r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), ==, NULL);
}
RTEST_END;

/* A ticket is no way around the certificate: one from a server that didn't ask for any
 * gets a full handshake, and the early data that comes with it has to wait for that. */
RTEST_LOOP_F (rtlsclient, tls13_mtls_ticket_not_taken, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_on_off))
{
  static const ruint8 early[] = { 'e', 'a', 'r', 'l', 'y' };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  rboolean cert = R_TEST_PICK (&left, r_test_on_off);
  RTLSSessionTicketKeys * keys;
  RTLSClientSession * session;
  RBuffer * app;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);
  fixture->early_data_size = 0x4000;
  session = r_test_tls13_session (fixture, version, keys);
  r_assert_cmpint (r_tls_client_set_session (fixture->client, session), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((app = r_buffer_new_dup (early, sizeof (early))), !=, NULL);
  r_assert_cmpint (r_tls_client_set_early_data (fixture->client, app), ==, R_TLS_ERROR_OK);
  r_buffer_unref (app);
  if (cert)
    r_test_tls_set_client_cert (fixture, testcertpem, testpkpem);
  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        R_TLS_CLIENT_CERT_MODE_REQUIRE), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version),
      ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);

  r_assert (!r_tls_server_get_early_data_accepted (fixture->server));
  r_assert_cmpint (fixture->srv_hs_done, ==, cert);
  if (cert) {
    r_assert (!fixture->cli_error && !fixture->srv_error);
    r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), !=, NULL);
    r_test_tls_assert_appdata (&fixture->srv_app, early, sizeof (early));
    /* Nor is there one from this server, which wouldn't take it. */
    r_assert_cmpptr (r_tls_client_get_session (fixture->client), ==, NULL);
  } else {
    r_assert_cmpint (fixture->srv_alert, ==, R_TLS_ALERT_TYPE_CERTIFICATE_REQUIRED);
    r_assert (r_queue_is_empty (&fixture->srv_app));
  }

  r_tls_client_session_unref (session);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

/* The server requires a client certificate but the client has none: it answers
 * with an empty Certificate and the server aborts the handshake. */
RTEST_F (rtlsclient, tls_mtls_require_no_client_cert, RTEST_FAST)
{
  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        R_TLS_CLIENT_CERT_MODE_REQUIRE), ==, R_TLS_ERROR_OK);

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);

  r_test_tls_loopback_pump (fixture);

  r_assert (!fixture->srv_hs_done);
  r_assert (!fixture->cli_hs_done);
  r_assert (fixture->srv_error);
  r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), ==, NULL);
}
RTEST_END;

/* ECDHE_RSA end-to-end: both endpoints offer only the ECDHE suite, so the
 * handshake exercises the ServerKeyExchange signature, the ephemeral ECDH
 * agreement, and the variable-length premaster on both sides. */
static void
r_test_tls_ecdhe_loopback (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, RTLSVersion version)
{
  static const ruint8 c2s[] = { 'e', 'c', 'd', 'h', 'e' };
  static const ruint8 s2c[] = { 'o', 'k' };
  const RTLSCipherSuiteInfo * info;
  RBuffer * app;

  fixture->force_suite = R_TLS_CS_ECDHE_RSA_WITH_AES_128_CBC_SHA256;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version),
      ==, R_TLS_ERROR_OK);

  r_test_tls_loopback_pump (fixture);

  r_assert (fixture->cli_hs_done);
  r_assert (fixture->srv_hs_done);
  r_assert (!fixture->cli_error);
  r_assert (!fixture->srv_error);

  /* Forward secrecy: both sides negotiated the ephemeral-ECDH suite. */
  r_assert_cmpptr ((info = r_tls_client_get_cipher_suite (fixture->client)), !=, NULL);
  r_assert_cmpint (info->key_exchange, ==, R_KEY_EXCHANGE_ECDHE_RSA);
  r_assert_cmpptr ((info = r_tls_server_get_cipher_suite (fixture->server)), !=, NULL);
  r_assert_cmpint (info->key_exchange, ==, R_KEY_EXCHANGE_ECDHE_RSA);

  /* Application data round-trips over the established keys. */
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer)c2s, sizeof (c2s), sizeof (c2s), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_client_send_appdata (fixture->client, app));
  r_buffer_unref (app);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_assert_appdata (&fixture->srv_app, c2s, sizeof (c2s));

  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer)s2c, sizeof (s2c), sizeof (s2c), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_server_send_appdata (fixture->server, app));
  r_buffer_unref (app);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_assert_appdata (&fixture->cli_app, s2c, sizeof (s2c));
}

RTEST_F (rtlsclient, tls_ecdhe_loopback, RTEST_FAST)
{
  r_test_tls_ecdhe_loopback (fixture, R_TLS_VERSION_TLS_1_2);
}
RTEST_END;

RTEST_F (rtlsclient, dtls_ecdhe_loopback, RTEST_FAST)
{
  r_test_tls_ecdhe_loopback (fixture, R_TLS_VERSION_DTLS_1_2);
}
RTEST_END;

/* A duplicated ServerKeyExchange must abort the handshake: the client accepts
 * exactly one SKE (a second would otherwise replace the ephemeral keys). */
RTEST_F (rtlsclient, tls_ecdhe_duplicate_ske, RTEST_FAST)
{
  RBuffer * buf;

  fixture->force_suite = R_TLS_CS_ECDHE_RSA_WITH_AES_128_CBC_SHA256;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);

  /* ClientHello -> server; then replay the server's SKE record to the client. */
  while ((buf = r_queue_pop (&fixture->cli_out)) != NULL) {
    r_tls_server_incoming_data (fixture->server, buf);
    r_buffer_unref (buf);
  }
  while ((buf = r_queue_pop (&fixture->srv_out)) != NULL) {
    RTLSParser parser = R_TLS_PARSER_INIT;
    RTLSHandshakeType type = (RTLSHandshakeType)0;
    rboolean is_ske;

    r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
    is_ske = r_tls_parser_parse_handshake_peek_type (&parser, &type) == R_TLS_ERROR_OK &&
        type == R_TLS_HANDSHAKE_TYPE_SERVER_KEY_EXCHANGE;
    r_tls_parser_clear (&parser);

    r_tls_client_incoming_data (fixture->client, buf);
    if (is_ske)
      r_tls_client_incoming_data (fixture->client, buf);
    r_buffer_unref (buf);
  }

  r_assert (fixture->cli_error);
  r_assert (!fixture->cli_hs_done);
}
RTEST_END;

/* Static RSA still works end to end when pinned explicitly (the default
 * preference is ECDHE-first, so this exercises the legacy key exchange). */
RTEST_F (rtlsclient, tls_rsa_loopback, RTEST_FAST)
{
  fixture->force_suite = R_TLS_CS_RSA_WITH_AES_128_CBC_SHA256;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);

  r_test_tls_loopback_pump (fixture);

  r_assert (fixture->cli_hs_done);
  r_assert (fixture->srv_hs_done);
  r_assert (!fixture->cli_error);
  r_assert (!fixture->srv_error);
  r_assert_cmpint (r_tls_client_get_cipher_suite (fixture->client)->key_exchange,
      ==, R_KEY_EXCHANGE_RSA);
}
RTEST_END;

/* AES-256-CBC exercises the wider key expansion (32-byte write keys) over a
 * full ECDHE handshake with application data. */
RTEST_F (rtlsclient, tls_ecdhe_aes256_loopback, RTEST_FAST)
{
  static const ruint8 c2s[] = { 'a', 'e', 's', '2', '5', '6' };
  RBuffer * app;

  fixture->force_suite = R_TLS_CS_ECDHE_RSA_WITH_AES_256_CBC_SHA;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);

  r_test_tls_loopback_pump (fixture);

  r_assert (fixture->cli_hs_done);
  r_assert (fixture->srv_hs_done);
  r_assert (!fixture->cli_error);
  r_assert (!fixture->srv_error);
  r_assert_cmpint (r_tls_client_get_cipher_suite (fixture->client)->suite,
      ==, R_TLS_CS_ECDHE_RSA_WITH_AES_256_CBC_SHA);
  r_assert_cmpuint (r_tls_client_get_cipher_suite (fixture->client)->cipher->keybits, ==, 256);

  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer)c2s, sizeof (c2s), sizeof (c2s), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_client_send_appdata (fixture->client, app));
  r_buffer_unref (app);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_assert_appdata (&fixture->srv_app, c2s, sizeof (c2s));
}
RTEST_END;

/* AEAD (AES-GCM) end to end for one suite/version: handshake completes, the
 * negotiated suite is the forced GCM suite, and app data round-trips through
 * the AEAD record path. The SHA-384 suites also exercise the per-suite PRF and
 * transcript hash. */
static void
r_test_tls_gcm_loopback (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTLSVersion version, RTLSCipherSuite suite)
{
  static const ruint8 c2s[] = { 'g', 'c', 'm', '-', 'p', 'i', 'n', 'g' };
  static const ruint8 s2c[] = { 'g', 'c', 'm', '-', 'p', 'o', 'n', 'g' };
  const RTLSCipherSuiteInfo * info;
  RBuffer * app;

  fixture->force_suite = suite;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version),
      ==, R_TLS_ERROR_OK);

  r_test_tls_loopback_pump (fixture);

  r_assert (fixture->cli_hs_done);
  r_assert (fixture->srv_hs_done);
  r_assert (!fixture->cli_error);
  r_assert (!fixture->srv_error);

  r_assert_cmpptr ((info = r_tls_client_get_cipher_suite (fixture->client)), !=, NULL);
  r_assert_cmpint (info->suite, ==, suite);
  r_assert_cmpint (info->cipher->mode, ==, R_CRYPTO_CIPHER_MODE_GCM);
  r_assert_cmpptr ((info = r_tls_server_get_cipher_suite (fixture->server)), !=, NULL);
  r_assert_cmpint (info->suite, ==, suite);
  r_assert_cmpint (info->cipher->mode, ==, R_CRYPTO_CIPHER_MODE_GCM);

  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer)c2s, sizeof (c2s), sizeof (c2s), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_client_send_appdata (fixture->client, app));
  r_buffer_unref (app);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_assert_appdata (&fixture->srv_app, c2s, sizeof (c2s));

  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer)s2c, sizeof (s2c), sizeof (s2c), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_server_send_appdata (fixture->server, app));
  r_buffer_unref (app);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_assert_appdata (&fixture->cli_app, s2c, sizeof (s2c));
}

RTEST_F (rtlsclient, tls_gcm_ecdhe_aes128, RTEST_FAST)
{
  r_test_tls_gcm_loopback (fixture, R_TLS_VERSION_TLS_1_2,
      R_TLS_CS_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
}
RTEST_END;

RTEST_F (rtlsclient, dtls_gcm_ecdhe_aes128, RTEST_FAST)
{
  r_test_tls_gcm_loopback (fixture, R_TLS_VERSION_DTLS_1_2,
      R_TLS_CS_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
}
RTEST_END;

RTEST_F (rtlsclient, tls_gcm_ecdhe_aes256_sha384, RTEST_FAST)
{
  r_test_tls_gcm_loopback (fixture, R_TLS_VERSION_TLS_1_2,
      R_TLS_CS_ECDHE_RSA_WITH_AES_256_GCM_SHA384);
}
RTEST_END;

RTEST_F (rtlsclient, dtls_gcm_ecdhe_aes256_sha384, RTEST_FAST)
{
  r_test_tls_gcm_loopback (fixture, R_TLS_VERSION_DTLS_1_2,
      R_TLS_CS_ECDHE_RSA_WITH_AES_256_GCM_SHA384);
}
RTEST_END;

RTEST_F (rtlsclient, tls_gcm_rsa_aes128, RTEST_FAST)
{
  r_test_tls_gcm_loopback (fixture, R_TLS_VERSION_TLS_1_2,
      R_TLS_CS_RSA_WITH_AES_128_GCM_SHA256);
}
RTEST_END;

RTEST_F (rtlsclient, dtls_gcm_rsa_aes128, RTEST_FAST)
{
  r_test_tls_gcm_loopback (fixture, R_TLS_VERSION_DTLS_1_2,
      R_TLS_CS_RSA_WITH_AES_128_GCM_SHA256);
}
RTEST_END;

RTEST_F (rtlsclient, tls_gcm_rsa_aes256_sha384, RTEST_FAST)
{
  r_test_tls_gcm_loopback (fixture, R_TLS_VERSION_TLS_1_2,
      R_TLS_CS_RSA_WITH_AES_256_GCM_SHA384);
}
RTEST_END;

RTEST_F (rtlsclient, dtls_gcm_rsa_aes256_sha384, RTEST_FAST)
{
  r_test_tls_gcm_loopback (fixture, R_TLS_VERSION_DTLS_1_2,
      R_TLS_CS_RSA_WITH_AES_256_GCM_SHA384);
}
RTEST_END;

/* ChaCha20-Poly1305 (RFC 7905) end to end for one version: handshake completes
 * on the forced suite and app data round-trips through the AEAD record path,
 * which for RFC 7905 uses the TLS 1.3-style nonce (no explicit per-record
 * nonce) rather than the GCM salt||nonce framing. */
static void
r_test_tls_chacha20_loopback (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTLSVersion version)
{
  static const ruint8 c2s[] = { 'c', 'c', '2', '0', '-', 'p', 'i', 'n', 'g' };
  static const ruint8 s2c[] = { 'c', 'c', '2', '0', '-', 'p', 'o', 'n', 'g' };
  const RTLSCipherSuiteInfo * info;
  RBuffer * app;

  fixture->force_suite = R_TLS_CS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version),
      ==, R_TLS_ERROR_OK);

  r_test_tls_loopback_pump (fixture);

  r_assert (fixture->cli_hs_done);
  r_assert (fixture->srv_hs_done);
  r_assert (!fixture->cli_error);
  r_assert (!fixture->srv_error);

  r_assert_cmpptr ((info = r_tls_client_get_cipher_suite (fixture->client)), !=, NULL);
  r_assert_cmpint (info->suite, ==, R_TLS_CS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256);
  r_assert_cmpint (info->cipher->mode, ==, R_CRYPTO_CIPHER_MODE_POLY1305);
  r_assert_cmpptr ((info = r_tls_server_get_cipher_suite (fixture->server)), !=, NULL);
  r_assert_cmpint (info->suite, ==, R_TLS_CS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256);
  r_assert_cmpint (info->cipher->mode, ==, R_CRYPTO_CIPHER_MODE_POLY1305);

  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer)c2s, sizeof (c2s), sizeof (c2s), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_client_send_appdata (fixture->client, app));
  r_buffer_unref (app);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_assert_appdata (&fixture->srv_app, c2s, sizeof (c2s));

  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer)s2c, sizeof (s2c), sizeof (s2c), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_server_send_appdata (fixture->server, app));
  r_buffer_unref (app);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_assert_appdata (&fixture->cli_app, s2c, sizeof (s2c));
}

/* The issue's headline: ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 (0xcca8). */
RTEST_F (rtlsclient, tls_chacha20_ecdhe_rsa, RTEST_FAST)
{
  r_test_tls_chacha20_loopback (fixture, R_TLS_VERSION_TLS_1_2);
}
RTEST_END;

RTEST_F (rtlsclient, dtls_chacha20_ecdhe_rsa, RTEST_FAST)
{
  r_test_tls_chacha20_loopback (fixture, R_TLS_VERSION_DTLS_1_2);
}
RTEST_END;

/* A tampered AEAD record must fail the tag check: complete a GCM handshake,
 * then flip a byte in a client application-data record before it reaches the
 * server. The server reports bad_record_mac and never surfaces the payload. */
RTEST_F (rtlsclient, gcm_tampered_record, RTEST_FAST)
{
  static const ruint8 c2s[] = { 's', 'e', 'c', 'r', 'e', 't' };
  RBuffer * app, * rec;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;

  fixture->force_suite = R_TLS_CS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);

  /* Client emits one encrypted application-data record. */
  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer)c2s, sizeof (c2s), sizeof (c2s), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_client_send_appdata (fixture->client, app));
  r_buffer_unref (app);

  /* Corrupt the last byte (inside the GCM tag) before delivering it. */
  r_assert_cmpptr ((rec = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_assert (r_buffer_map (rec, &info, R_MEM_MAP_RW));
  info.data[info.size - 1] ^= 0xff;
  r_buffer_unmap (rec, &info);

  r_tls_server_incoming_data (fixture->server, rec);
  r_buffer_unref (rec);

  r_assert (fixture->srv_error);
  r_assert (r_queue_is_empty (&fixture->srv_app));
}
RTEST_END;

static RTLSError
r_test_tls_export (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, rboolean client,
    ruint8 * out, rsize size, const rchar * label, rsize len, const rchar * ctx)
{
  rsize ctxsize = ctx != NULL ? r_strlen (ctx) : 0;

  return client ?
      r_tls_client_export_keying_material (fixture->client, out, size, label, len,
          (const ruint8 *) ctx, ctxsize) :
      r_tls_server_export_keying_material (fixture->server, out, size, label, len,
          (const ruint8 *) ctx, ctxsize);
}

/* Both ends export the same, and something else for another label or context. */
RTEST_LOOP_F (rtlsclient, tls_export_keying_material, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions))
{
  static const ruint8 bogus[5 + 32] = { 0x17, 0x03, 0x03, 0x00, 0x20 };
  RTLSVersion version = r_test_tls_versions[__i];
  ruint8 a[5][100], b[5][100], * big;
  rchar label[250];
  RBuffer * buf;
  ruint i, j;

  for (i = 0; i < 2; i++) {
    r_assert_cmpint (r_test_tls_export (fixture, i == 1, a[0], 32, "l", 1, NULL), ==,
        R_TLS_ERROR_WRONG_STATE);
  }
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version),
      ==, R_TLS_ERROR_OK);

  /* The server has sent its flight, and knows no more of the client than its ClientHello. */
  r_assert_cmpptr ((buf = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_tls_server_incoming_data (fixture->server, buf);
  r_buffer_unref (buf);
  r_assert_cmpint (r_test_tls_export (fixture, FALSE, a[0], 32, "l", 1, NULL), ==,
      R_TLS_ERROR_WRONG_STATE);
  r_assert_cmpint (r_test_tls_export (fixture, TRUE, a[0], 32, "l", 1, NULL), ==,
      R_TLS_ERROR_WRONG_STATE);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);

  r_assert_cmpmem (fixture->srv_exported, ==, fixture->cli_exported, 32);
  for (i = 0; i < 2; i++) {
    ruint8 (* out)[100] = i == 0 ? a : b;

    r_assert_cmpint (r_test_tls_export (fixture, i == 1, out[0], 100,
          R_STR_WITH_SIZE_ARGS ("EXPERIMENTAL-rlib"), NULL), ==, R_TLS_ERROR_OK);
    r_assert_cmpint (r_test_tls_export (fixture, i == 1, out[1], 100,
          R_STR_WITH_SIZE_ARGS ("EXPERIMENTAL-rlib"), "context"), ==, R_TLS_ERROR_OK);
    r_assert_cmpint (r_test_tls_export (fixture, i == 1, out[2], 100,
          R_STR_WITH_SIZE_ARGS ("EXPERIMENTAL-rlib"), "contexu"), ==, R_TLS_ERROR_OK);
    r_assert_cmpint (r_test_tls_export (fixture, i == 1, out[3], 100,
          R_STR_WITH_SIZE_ARGS ("EXPERIMENTAL-rlic"), "context"), ==, R_TLS_ERROR_OK);
    r_assert_cmpint (r_test_tls_export (fixture, i == 1, out[4], 100,
          R_STR_WITH_SIZE_ARGS ("EXPERIMENTAL-rlib"), ""), ==, R_TLS_ERROR_OK);
  }
  /* Only 1.3 makes no difference between an empty context and none. */
  for (i = 0; i < 5; i++) {
    r_assert_cmpmem (a[i], ==, b[i], 100);
    for (j = 0; j < i; j++)
      r_assert_cmpint (r_memcmp (a[i], a[j], 32) == 0, ==, i == 4 && j == 0 && r_test_tls_is_13 (version));
  }

  if (!r_test_tls_is_13 (version)) {
    /* The length of a context has 16 bits. */
    r_assert_cmpptr ((big = r_malloc0 (RUINT16_MAX + 1)), !=, NULL);
    for (i = 0; i < 2; i++) {
      RTLSError expected = i == 0 ? R_TLS_ERROR_OK : R_TLS_ERROR_INVAL;
      r_assert_cmpint (r_tls_client_export_keying_material (fixture->client, b[0], 100,
            "l", 1, big, RUINT16_MAX + i), ==, expected);
      r_assert_cmpint (r_tls_server_export_keying_material (fixture->server, b[1], 100,
            "l", 1, big, RUINT16_MAX + i), ==, expected);
      r_assert_cmpmem (b[0], ==, b[1], 100);
    }
    r_free (big);
  } else {
    /* New traffic keys don't change it. */
    r_assert (r_tls_client_key_update (fixture->client, TRUE));
    r_test_tls_loopback_pump (fixture);
    r_memset (label, 'l', sizeof (label));
    for (i = 0; i < 2; i++) {
      r_assert_cmpint (r_test_tls_export (fixture, i == 1, b[0], 100,
            R_STR_WITH_SIZE_ARGS ("EXPERIMENTAL-rlib"), NULL), ==, R_TLS_ERROR_OK);
      r_assert_cmpmem (a[0], ==, b[0], 100);
      r_assert_cmpint (r_test_tls_export (fixture, i == 1, b[0], 32, label,
            sizeof (label), NULL), ==, R_TLS_ERROR_INVAL);
    }
  }
  r_assert_cmpint (r_tls_server_export_keying_material (fixture->server, b[0], 32, "l", 1,
        NULL, 1), ==, R_TLS_ERROR_INVAL);
  r_assert_cmpint (r_tls_client_export_keying_material (fixture->client, b[0], 32, "l", 1,
        NULL, 1), ==, R_TLS_ERROR_INVAL);

  /* There is nothing to export from a session that failed. */
  if (!r_tls_version_is_dtls (version)) {
    r_assert_cmpptr ((buf = r_buffer_new_dup (bogus, sizeof (bogus))), !=, NULL);
    r_tls_server_incoming_data (fixture->server, buf);
    r_buffer_unref (buf);
    r_test_tls_loopback_pump (fixture);
    r_assert (fixture->srv_error && fixture->cli_error);
    for (i = 0; i < 2; i++) {
      r_assert_cmpint (r_test_tls_export (fixture, i == 1, b[0], 32, "l", 1, NULL), ==,
          R_TLS_ERROR_WRONG_STATE);
    }
  }
}
RTEST_END;

static const RTLSCipherSuite r_test_rsa_suites[] = {
  R_TLS_CS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, R_TLS_CS_RSA_WITH_AES_128_CBC_SHA
};

/* Connections share a key object, here those of a server and of a client. One of 1.3
 * signs with RSA-PSS, and that can't decide what a later one of 1.2 does with the key. */
RTEST_LOOP_F (rtlsclient, tls12_after_tls13_with_same_rsa_key, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls12_versions) * R_N_ELEMENTS (r_test_rsa_suites))
{
  rsize left = __i;
  RTLSVersion v12 = R_TEST_PICK (&left, r_test_tls12_versions);
  RTLSVersion v13 = r_tls_version_is_dtls (v12) ? R_TLS_VERSION_DTLS_1_3 : R_TLS_VERSION_TLS_1_3;
  RCryptoCert * cert;
  RCryptoKey * pk, * clipk;
  ruint i;

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);
  r_assert_cmpptr ((clipk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);
  for (i = 0; i < 2; i++) {
    r_tls_client_unref (fixture->client);
    r_tls_server_unref (fixture->server);
    r_assert_cmpptr ((fixture->server = r_tls_server_new (&srvcbs, fixture, NULL)), !=, NULL);
    r_assert_cmpptr ((fixture->client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
    r_assert_cmpint (r_tls_server_set_cert (fixture->server, cert, pk), ==, R_TLS_ERROR_OK);
    r_assert_cmpint (r_tls_client_set_cert (fixture->client, cert, clipk), ==, R_TLS_ERROR_OK);
    r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
          R_TLS_CLIENT_CERT_MODE_REQUIRE), ==, R_TLS_ERROR_OK);
    fixture->force_suite = i > 0 ? r_test_rsa_suites[left] : R_TLS_CS_NONE;
    fixture->cli_hs_done = fixture->srv_hs_done = FALSE;
    r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
        ==, R_TLS_ERROR_OK);
    r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
          i > 0 ? v12 : v13), ==, R_TLS_ERROR_OK);
    r_test_tls_loopback_pump (fixture);
    r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
    r_assert_cmphex (r_tls_client_get_version (fixture->client), ==, i > 0 ? v12 : v13);
  }
  r_crypto_key_unref (clipk);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
}
RTEST_END;

/* The application hears of a fatal alert from the peer, whichever end it is. One
 * that isn't an alert ends a TLS session, and is dropped by DTLS. */
RTEST_LOOP_F (rtlsclient, tls_received_fatal_alert, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions) * R_N_ELEMENTS (r_test_tls_ends) * R_N_ELEMENTS (r_test_on_off))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  rboolean whole = R_TEST_PICK (&left, r_test_on_off);
  rboolean dtls = r_tls_version_is_dtls (version);
  rsize hdrsize = dtls ? R_DTLS_RECORD_HDR_SIZE : R_TLS_RECORD_HDR_SIZE;
  ruint8 rec[R_DTLS_RECORD_HDR_SIZE + 2] = { R_TLS_CONTENT_TYPE_ALERT };
  RBuffer * buf;

  r_store_be16 (rec + 1, dtls ? R_TLS_VERSION_DTLS_1_2 : R_TLS_VERSION_TLS_1_2);
  if (dtls)
    rec[10] = 7;      /* the sequence number */
  rec[hdrsize - 1] = whole ? 2 : 1;
  rec[hdrsize] = R_TLS_ALERT_LEVEL_FATAL;
  rec[hdrsize + 1] = R_TLS_ALERT_TYPE_INSUFFICIENT_SECURITY;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version),
      ==, R_TLS_ERROR_OK);
  if (server) {
    r_assert_cmpptr ((buf = r_queue_pop (&fixture->cli_out)), !=, NULL);
    r_tls_server_incoming_data (fixture->server, buf);
    r_buffer_unref (buf);
  }
  r_assert_cmpptr ((buf = r_buffer_new_dup (rec, hdrsize + (whole ? 2 : 1))), !=, NULL);
  if (server)
    r_tls_server_incoming_data (fixture->server, buf);
  else
    r_tls_client_incoming_data (fixture->client, buf);
  r_buffer_unref (buf);

  if (whole || !dtls) {
    r_assert (server ? fixture->srv_error : fixture->cli_error);
    r_assert (!(server ? fixture->cli_error : fixture->srv_error));
    r_assert_cmpint (server ? fixture->srv_alert : fixture->cli_alert, ==,
        whole ? R_TLS_ALERT_TYPE_INSUFFICIENT_SECURITY : R_TLS_ALERT_TYPE_DECODE_ERROR);
  } else {
    r_test_tls_loopback_pump (fixture);
    r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
    r_test_tls_assert_works (fixture);
  }
}
RTEST_END;

/* A session has one fatal alert, however many records follow that can't be read. */
RTEST_LOOP_F (rtlsclient, tls_server_one_fatal_alert, RTEST_FAST, 0, R_N_ELEMENTS (r_test_stream_versions))
{
  static const ruint8 rec[5 + 32] = { 0x17, 0x03, 0x03, 0x00, 0x20 };
  RBuffer * buf;
  ruint i;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        r_test_stream_versions[__i]), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);

  for (i = 0; i < 3; i++) {
    r_assert_cmpptr ((buf = r_buffer_new_dup (rec, sizeof (rec))), !=, NULL);
    r_tls_server_incoming_data (fixture->server, buf);
    r_buffer_unref (buf);
    r_assert_cmpint (fixture->srv_error, ==, i == 0);
    r_assert_cmpuint (r_queue_size (&fixture->srv_out), ==, 1);
    fixture->srv_error = FALSE;
  }
}
RTEST_END;

/* Replace the fixture's default RSA server cert with the ECDSA one. */
static void
r_test_tls_use_ecdsa_server_cert (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture)
{
  RCryptoCert * cert;
  RCryptoKey * pk;

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem_ecdsa, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem_ecdsa, -1, NULL, 0)), !=, NULL);
  r_assert_cmpint (r_crypto_key_get_algo (pk), ==, R_CRYPTO_ALGO_ECDSA);
  r_assert_cmpint (r_tls_server_set_cert (fixture->server, cert, pk), ==, R_TLS_ERROR_OK);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
}

/* ECDHE_ECDSA end to end with an ECDSA server certificate: the handshake
 * completes, the negotiated suite authenticates with ECDSA, and app data
 * round-trips. The SHA-384 GCM suite also exercises the per-suite PRF. */
static void
r_test_tls_ecdsa_loopback (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTLSVersion version, RTLSCipherSuite suite)
{
  static const ruint8 c2s[] = { 'e', 'c', 'd', 's', 'a' };
  const RTLSCipherSuiteInfo * info;
  RBuffer * app;

  r_test_tls_use_ecdsa_server_cert (fixture);
  fixture->force_suite = suite;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version),
      ==, R_TLS_ERROR_OK);

  r_test_tls_loopback_pump (fixture);

  r_assert (fixture->cli_hs_done);
  r_assert (fixture->srv_hs_done);
  r_assert (!fixture->cli_error);
  r_assert (!fixture->srv_error);

  r_assert_cmpptr ((info = r_tls_client_get_cipher_suite (fixture->client)), !=, NULL);
  r_assert_cmpint (info->suite, ==, suite);
  r_assert_cmpint (info->key_exchange, ==, R_KEY_EXCHANGE_ECDHE_ECDSA);
  r_assert_cmpptr ((info = r_tls_server_get_cipher_suite (fixture->server)), !=, NULL);
  r_assert_cmpint (info->key_exchange, ==, R_KEY_EXCHANGE_ECDHE_ECDSA);

  r_assert_cmpptr ((app = r_buffer_new_wrapped (R_MEM_FLAG_NONE,
          (rpointer)c2s, sizeof (c2s), sizeof (c2s), 0, NULL, NULL)), !=, NULL);
  r_assert (r_tls_client_send_appdata (fixture->client, app));
  r_buffer_unref (app);
  r_test_tls_loopback_pump (fixture);
  r_test_tls_assert_appdata (&fixture->srv_app, c2s, sizeof (c2s));
}

RTEST_F (rtlsclient, tls_ecdsa_gcm128, RTEST_FAST)
{
  r_test_tls_ecdsa_loopback (fixture, R_TLS_VERSION_TLS_1_2,
      R_TLS_CS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);
}
RTEST_END;

RTEST_F (rtlsclient, dtls_ecdsa_gcm128, RTEST_FAST)
{
  r_test_tls_ecdsa_loopback (fixture, R_TLS_VERSION_DTLS_1_2,
      R_TLS_CS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);
}
RTEST_END;

RTEST_F (rtlsclient, tls_ecdsa_gcm256_sha384, RTEST_FAST)
{
  r_test_tls_ecdsa_loopback (fixture, R_TLS_VERSION_TLS_1_2,
      R_TLS_CS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384);
}
RTEST_END;

RTEST_F (rtlsclient, dtls_ecdsa_gcm256_sha384, RTEST_FAST)
{
  r_test_tls_ecdsa_loopback (fixture, R_TLS_VERSION_DTLS_1_2,
      R_TLS_CS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384);
}
RTEST_END;

RTEST_F (rtlsclient, tls_ecdsa_cbc128_sha256, RTEST_FAST)
{
  r_test_tls_ecdsa_loopback (fixture, R_TLS_VERSION_TLS_1_2,
      R_TLS_CS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256);
}
RTEST_END;

RTEST_F (rtlsclient, dtls_ecdsa_cbc128_sha256, RTEST_FAST)
{
  r_test_tls_ecdsa_loopback (fixture, R_TLS_VERSION_DTLS_1_2,
      R_TLS_CS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256);
}
RTEST_END;

/* With an ECDSA certificate and no forced suite, the default negotiation must
 * pick an ECDHE_ECDSA suite (the auth gate keeps the RSA/ECDHE_RSA suites out). */
RTEST_F (rtlsclient, tls_ecdsa_default_negotiation, RTEST_FAST)
{
  const RTLSCipherSuiteInfo * info;

  r_test_tls_use_ecdsa_server_cert (fixture);

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);

  r_test_tls_loopback_pump (fixture);

  r_assert (fixture->cli_hs_done);
  r_assert (fixture->srv_hs_done);
  r_assert_cmpptr ((info = r_tls_client_get_cipher_suite (fixture->client)), !=, NULL);
  r_assert_cmpint (info->key_exchange, ==, R_KEY_EXCHANGE_ECDHE_ECDSA);
}
RTEST_END;

/* Auth-type mismatch: an ECDSA cert cannot satisfy a forced ECDHE_RSA suite,
 * and the default RSA cert cannot satisfy a forced ECDHE_ECDSA suite. Either
 * way negotiation finds no common suite and the handshake aborts. */
RTEST_F (rtlsclient, tls_ecdsa_cert_rsa_suite_fails, RTEST_FAST)
{
  r_test_tls_use_ecdsa_server_cert (fixture);
  fixture->force_suite = R_TLS_CS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);

  r_test_tls_loopback_pump (fixture);

  r_assert (!fixture->cli_hs_done);
  r_assert (!fixture->srv_hs_done);
}
RTEST_END;

RTEST_F (rtlsclient, tls_rsa_cert_ecdsa_suite_fails, RTEST_FAST)
{
  fixture->force_suite = R_TLS_CS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);

  r_test_tls_loopback_pump (fixture);

  r_assert (!fixture->cli_hs_done);
  r_assert (!fixture->srv_hs_done);
}
RTEST_END;

/* Mutual TLS with ECDSA on both ends: server requires a client cert, both
 * present ECDSA certs, the handshake completes and each side holds the other's
 * leaf. Exercises the ECDSA CertificateVerify sign + verify path. */
RTEST_F (rtlsclient, tls_ecdsa_mutual, RTEST_FAST)
{
  RCryptoCert * cert;
  RCryptoKey * pk;

  r_test_tls_use_ecdsa_server_cert (fixture);

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem_ecdsa, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem_ecdsa, -1, NULL, 0)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_cert (fixture->client, cert, pk), ==, R_TLS_ERROR_OK);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);

  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        R_TLS_CLIENT_CERT_MODE_REQUIRE), ==, R_TLS_ERROR_OK);
  fixture->force_suite = R_TLS_CS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);

  r_test_tls_loopback_pump (fixture);

  r_assert (fixture->cli_hs_done);
  r_assert (fixture->srv_hs_done);
  r_assert (!fixture->cli_error);
  r_assert (!fixture->srv_error);
  r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), !=, NULL);
  r_assert_cmpptr (r_tls_client_get_peer_cert (fixture->client), !=, NULL);
}
RTEST_END;

/* Certificates of each kind, and the scheme that their key usually signs with in 1.2. */
static const struct {
  const rchar * cert, * key;
  rboolean rsa;
  RTLSSignatureScheme scheme;
} r_test_tls_certs[] = {
  { testcertpem, testpkpem, TRUE, R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA256 },
  { testcertpem_ecdsa, testpkpem_ecdsa, FALSE, R_TLS_SIGN_SCHEME_ECDSA_SECP256R1_SHA256 },
  { testcertpem_ecdsa384, testpkpem_ecdsa384, FALSE, R_TLS_SIGN_SCHEME_ECDSA_SECP384R1_SHA384 },
  { testcertpem_ecdsa521, testpkpem_ecdsa521, FALSE, R_TLS_SIGN_SCHEME_ECDSA_SECP521R1_SHA512 },
  { testcertpem_ed25519, testpkpem_ed25519, FALSE, R_TLS_SIGN_SCHEME_ED25519 },
  { testcertpem_ed448, testpkpem_ed448, FALSE, R_TLS_SIGN_SCHEME_ED448 },
  { testcertpem_rsa1024, testpkpem_rsa1024, TRUE, R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA256 },
  { testcertpem_rsapss, testpkpem_rsapss, TRUE, R_TLS_SIGN_SCHEME_RSA_PSS_PSS_SHA256 },
  { testcertpem_rsapss, testpkpem_rsapss_rsa, TRUE, R_TLS_SIGN_SCHEME_RSA_PSS_PSS_SHA256 },
  { testcertpem_rsapss_sha384, testpkpem_rsapss_sha384, TRUE, R_TLS_SIGN_SCHEME_RSA_PSS_PSS_SHA384 },
};
#define R_TEST_TLS_CERT_RSA1024 6
#define R_TEST_TLS_CERT_RSA_PSS 7
#define R_TEST_TLS_CERT_RSA_PSS_SHA384 9

static void
r_test_tls_set_server_cert (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, rsize kind)
{
  RCryptoCert * cert;
  RCryptoKey * pk;

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (r_test_tls_certs[kind].cert, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (r_test_tls_certs[kind].key, -1, NULL, 0)), !=, NULL);
  r_assert_cmpint (r_tls_server_set_cert (fixture->server, cert, pk), ==, R_TLS_ERROR_OK);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
}

/* What goes over the wire in the clear in a 1.2 handshake. Both ends hash with the same
 * code, so what they sign is checked here once more. */
typedef struct {
  rsize srvcert, clicert;             /* in r_test_tls_certs */
  ruint8 randoms[2 * R_TLS_HELLO_RANDOM_BYTES];
  ruint8 msgs[16 * 1024];             /* the messages up to CertificateVerify */
  rsize size;
  RTLSSignatureScheme ske, cv;        /* what they are signed with, if they are seen */
  rboolean empty_cert;                /* the last Certificate had none in it */
} RTestTls12Tap;

static void
r_test_tls12_tap_check (rsize kind, RTLSSignatureScheme scheme, const ruint8 * data, rsize size,
    const ruint8 * sig, rsize sigsize)
{
  RCryptoCert * cert;
  RCryptoKey * key;
  RMsgDigestType type = R_MSG_DIGEST_TYPE_NONE;
  RMsgDigest * md;
  ruint8 hash[64];
  RCryptoResult res;

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (r_test_tls_certs[kind].cert, -1)), !=, NULL);
  r_assert_cmpptr ((key = r_crypto_cert_get_public_key (cert)), !=, NULL);
  r_crypto_cert_unref (cert);

  switch (scheme) {
    case R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA256:
    case R_TLS_SIGN_SCHEME_RSA_PSS_SHA256:
    case R_TLS_SIGN_SCHEME_RSA_PSS_PSS_SHA256:
    case R_TLS_SIGN_SCHEME_ECDSA_SECP256R1_SHA256:
      type = R_MSG_DIGEST_TYPE_SHA256;
      break;
    case R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA384:
    case R_TLS_SIGN_SCHEME_RSA_PSS_SHA384:
    case R_TLS_SIGN_SCHEME_RSA_PSS_PSS_SHA384:
    case R_TLS_SIGN_SCHEME_ECDSA_SECP384R1_SHA384:
      type = R_MSG_DIGEST_TYPE_SHA384;
      break;
    case R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA512:
    case R_TLS_SIGN_SCHEME_RSA_PSS_SHA512:
    case R_TLS_SIGN_SCHEME_RSA_PSS_PSS_SHA512:
    case R_TLS_SIGN_SCHEME_ECDSA_SECP521R1_SHA512:
      type = R_MSG_DIGEST_TYPE_SHA512;
      break;
    default:
      break;
  }
  if (type != R_MSG_DIGEST_TYPE_NONE) {
    r_assert_cmpptr ((md = r_msg_digest_new (type)), !=, NULL);
    r_assert (r_msg_digest_update (md, data, size));
    size = r_msg_digest_size (md);
    r_assert (r_msg_digest_get_data (md, hash, size, NULL));
    r_msg_digest_free (md);
    data = hash;
  }
  if ((scheme >= R_TLS_SIGN_SCHEME_RSA_PSS_SHA256 && scheme <= R_TLS_SIGN_SCHEME_RSA_PSS_SHA512) ||
      (scheme >= R_TLS_SIGN_SCHEME_RSA_PSS_PSS_SHA256 && scheme <= R_TLS_SIGN_SCHEME_RSA_PSS_PSS_SHA512))
    res = r_rsa_pss_verify_hash (key, type, data, size, sig, sigsize);
  else
    res = r_crypto_key_verify (key, type, data, size, sig, sigsize);
  r_assert_cmpint (res, ==, R_CRYPTO_OK);
  r_crypto_key_unref (key);
}

static void
r_test_tls12_tap (RTestTls12Tap * tap, RBuffer * buf)
{
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHandshakeType type;
  RTLSEcCurveType curve_type;
  RTLSSupportedGroup group;
  const ruint8 * point, * sig, * params;
  ruint8 pointlen, tbs[256];
  ruint16 sigsize;
  rsize hdr, paramslen;

  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  if (tap->cv == 0 && parser.content == R_TLS_CONTENT_TYPE_HANDSHAKE && parser.epoch == 0 &&
      r_tls_parser_parse_handshake_peek_type (&parser, &type) == R_TLS_ERROR_OK) {
    hdr = r_tls_version_is_dtls (parser.version) ? 12 : 4;
    switch (type) {
      case R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO:
      case R_TLS_HANDSHAKE_TYPE_SERVER_HELLO:
        r_memcpy (tap->randoms + (type == R_TLS_HANDSHAKE_TYPE_SERVER_HELLO ? R_TLS_HELLO_RANDOM_BYTES : 0),
            parser.fragment.data + hdr + 2, R_TLS_HELLO_RANDOM_BYTES);
        break;
      case R_TLS_HANDSHAKE_TYPE_CERTIFICATE:
        tap->empty_cert = parser.fragment.size == hdr + 3;
        break;
      case R_TLS_HANDSHAKE_TYPE_SERVER_KEY_EXCHANGE:
        r_assert_cmpint (r_tls_parser_parse_server_key_exchange_ecdhe (&parser, &curve_type, &group,
              &point, &pointlen, &tap->ske, &sig, &sigsize, &params, &paramslen), ==, R_TLS_ERROR_OK);
        r_memcpy (tbs, tap->randoms, sizeof (tap->randoms));
        r_assert_cmpuint (paramslen, <=, sizeof (tbs) - sizeof (tap->randoms));
        r_memcpy (tbs + sizeof (tap->randoms), params, paramslen);
        r_test_tls12_tap_check (tap->srvcert, tap->ske, tbs, sizeof (tap->randoms) + paramslen, sig, sigsize);
        break;
      case R_TLS_HANDSHAKE_TYPE_CERTIFICATE_VERIFY:
        r_assert_cmpint (r_tls_parser_parse_certificate_verify (&parser, &tap->cv, &sig, &sigsize),
            ==, R_TLS_ERROR_OK);
        r_test_tls12_tap_check (tap->clicert, tap->cv, tap->msgs, tap->size, sig, sigsize);
        break;
      default:
        break;
    }
    r_assert_cmpuint (parser.fragment.size, <=, sizeof (tap->msgs) - tap->size);
    r_memcpy (tap->msgs + tap->size, parser.fragment.data, parser.fragment.size);
    tap->size += parser.fragment.size;
  }
  r_tls_parser_clear (&parser);
}

/* Bring over what one end has sent, with a look at it. */
static void
r_test_tls12_tap_deliver (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, RTestTls12Tap * tap, rboolean server)
{
  RBuffer * buf;

  while ((buf = r_queue_pop (server ? &fixture->cli_out : &fixture->srv_out)) != NULL) {
    r_test_tls12_tap (tap, buf);
    r_test_tls_deliver_buffer (fixture, server, buf);
    r_buffer_unref (buf);
  }
}

static void
r_test_tls12_tap_start (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, RTestTls12Tap * tap,
    RTLSVersion version, rsize srvcert, rsize clicert)
{
  r_memclear (tap, sizeof (RTestTls12Tap));
  tap->srvcert = srvcert;
  tap->clicert = clicert;
  r_test_tls_set_server_cert (fixture, srvcert);
  r_test_tls_set_client_cert (fixture, r_test_tls_certs[clicert].cert, r_test_tls_certs[clicert].key);
  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        R_TLS_CLIENT_CERT_MODE_REQUIRE), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_min_rsa_bits (fixture->server, 1024), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_set_min_rsa_bits (fixture->client, 1024), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version),
      ==, R_TLS_ERROR_OK);
}

static const struct { RTLSCipherSuite rsa, ecdsa; } r_test_tls12_suites[] = {
  { R_TLS_CS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, R_TLS_CS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 },
  { R_TLS_CS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, R_TLS_CS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 },
};

/* Every kind of key on both ends. What is hashed for a signature goes by its scheme, not
 * by the hash of the cipher suite. */
RTEST_LOOP_F (rtlsclient, tls12_signatures, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls12_versions) * R_N_ELEMENTS (r_test_tls12_suites) * R_N_ELEMENTS (r_test_tls_certs))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls12_versions);
  rsize suite = r_test_pick_index (&left, R_N_ELEMENTS (r_test_tls12_suites));
  rsize kind = left;
  RTestTls12Tap tap;

  fixture->force_suite = r_test_tls_certs[kind].rsa ?
      r_test_tls12_suites[suite].rsa : r_test_tls12_suites[suite].ecdsa;
  r_test_tls12_tap_start (fixture, &tap, version, kind, kind);
  while (!r_queue_is_empty (&fixture->cli_out)) {
    r_test_tls12_tap_deliver (fixture, &tap, TRUE);
    r_test_tls12_tap_deliver (fixture, &tap, FALSE);
  }

  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert_cmphex (tap.ske, ==, r_test_tls_certs[kind].scheme);
  r_assert_cmphex (tap.cv, ==, r_test_tls_certs[kind].scheme);
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* Have a ClientHello or CertificateRequest list just these, in place of all of ours. */
#define R_TEST_TLS_SCHEMES_SIZE   0x1c
static void
r_test_tls_list_sign_schemes (RBuffer * buf, RTLSSignatureScheme first, RTLSSignatureScheme second)
{
  static const ruint8 list[] = { 0x00, R_TEST_TLS_SCHEMES_SIZE, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03 };
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  rsize i, off;

  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_WRITE));
  for (off = 0; off + 2 + R_TEST_TLS_SCHEMES_SIZE <= info.size && r_memcmp (info.data + off, list, sizeof (list)) != 0; off++);
  r_assert_cmpuint (off + 2 + R_TEST_TLS_SCHEMES_SIZE, <=, info.size);
  for (i = 0; i < R_TEST_TLS_SCHEMES_SIZE; i += 2)
    r_store_be16 (info.data + off + 2 + i, (ruint16) (i == 0 ? first : second));
  r_assert (r_buffer_unmap (buf, &info));
}

/* What the other end lists, for a key of this kind. */
static const struct {
  rsize kind;
  RTLSSignatureScheme listed;
  rboolean tls12, tls13;              /* whether the key can sign with that */
} r_test_tls_listed[] = {
  { 0, R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA512, TRUE, FALSE },
  { 0, R_TLS_SIGN_SCHEME_RSA_PSS_SHA256, TRUE, TRUE },
  { 0, R_TLS_SIGN_SCHEME_RSA_PSS_SHA384, TRUE, TRUE },
  { 0, R_TLS_SIGN_SCHEME_RSA_PSS_SHA512, TRUE, TRUE },
  { 0, R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA1, FALSE, FALSE },
  { 0, R_TLS_SIGN_SCHEME_ED25519, FALSE, FALSE },
  { 1, R_TLS_SIGN_SCHEME_ECDSA_SECP521R1_SHA512, TRUE, FALSE },
  { 2, R_TLS_SIGN_SCHEME_ECDSA_SECP256R1_SHA256, TRUE, FALSE },
  { 2, R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA256, FALSE, FALSE },
  { 4, R_TLS_SIGN_SCHEME_ECDSA_SECP256R1_SHA256, FALSE, FALSE },
  { 4, R_TLS_SIGN_SCHEME_ED448, FALSE, FALSE },
  /* What a key is for decides between rsa_pss_rsae and rsa_pss_pss. */
  { 0, R_TLS_SIGN_SCHEME_RSA_PSS_PSS_SHA256, FALSE, FALSE },
  { R_TEST_TLS_CERT_RSA_PSS, R_TLS_SIGN_SCHEME_RSA_PSS_PSS_SHA256, TRUE, TRUE },
  { R_TEST_TLS_CERT_RSA_PSS, R_TLS_SIGN_SCHEME_RSA_PSS_PSS_SHA384, TRUE, TRUE },
  { R_TEST_TLS_CERT_RSA_PSS, R_TLS_SIGN_SCHEME_RSA_PSS_PSS_SHA512, FALSE, FALSE },  /* too long for it */
  { R_TEST_TLS_CERT_RSA_PSS, R_TLS_SIGN_SCHEME_RSA_PSS_SHA256, FALSE, FALSE },
  { R_TEST_TLS_CERT_RSA_PSS, R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA256, FALSE, FALSE },
  { R_TEST_TLS_CERT_RSA_PSS_SHA384, R_TLS_SIGN_SCHEME_RSA_PSS_PSS_SHA384, TRUE, TRUE },
  { R_TEST_TLS_CERT_RSA_PSS_SHA384, R_TLS_SIGN_SCHEME_RSA_PSS_PSS_SHA256, FALSE, FALSE },
};

/* The server signs with a scheme that the client lists, or gives up if every suite needs one. */
RTEST_LOOP_F (rtlsclient, tls_server_sign_scheme, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions) * R_N_ELEMENTS (r_test_tls_listed))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls_versions);
  rboolean ok = r_test_tls_is_13 (version) ? r_test_tls_listed[left].tls13 : r_test_tls_listed[left].tls12;
  RTestTls12Tap tap;
  RBuffer * buf;

  if (!r_test_tls_is_13 (version)) {
    fixture->force_suite = r_test_tls_certs[r_test_tls_listed[left].kind].rsa ?
        r_test_tls12_suites[0].rsa : r_test_tls12_suites[0].ecdsa;
  }
  r_test_tls12_tap_start (fixture, &tap, version, r_test_tls_listed[left].kind, 0);
  r_assert_cmpptr ((buf = r_queue_peek (&fixture->cli_out)), !=, NULL);
  r_test_tls_list_sign_schemes (buf, r_test_tls_listed[left].listed, r_test_tls_listed[left].listed);
  if (r_test_tls_is_13 (version)) {
    r_assert_cmpptr ((buf = r_queue_pop (&fixture->cli_out)), !=, NULL);
    r_test_tls_deliver_buffer (fixture, TRUE, buf);
    r_buffer_unref (buf);
  } else {
    r_test_tls12_tap_deliver (fixture, &tap, TRUE);
    r_test_tls12_tap_deliver (fixture, &tap, FALSE);
    /* And the client takes that. */
    r_assert (ok ? !fixture->cli_error : fixture->cli_error);
    r_assert_cmpint (r_queue_is_empty (&fixture->cli_out), ==, !ok);
    r_assert_cmphex (tap.ske, ==, ok ? r_test_tls_listed[left].listed : 0);
  }
  r_assert_cmpint (fixture->srv_error, ==, !ok);
  if (!ok)
    r_assert_cmpint (fixture->srv_alert, ==, R_TLS_ALERT_TYPE_HANDSHAKE_FAILURE);
}
RTEST_END;

static const RTLSSignatureScheme r_test_tls12_unusable_schemes[] = {
  R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA1, R_TLS_SIGN_SCHEME_ECDSA_SECP256R1_SHA256,
};

/* The suite has to go with the signatures that the client lists (RFC 5246 7.4.3), and static
 * RSA has none. */
RTEST_LOOP_F (rtlsclient, tls12_static_rsa_without_sign_scheme, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls12_versions) * R_N_ELEMENTS (r_test_tls12_unusable_schemes))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls12_versions);
  RTLSSignatureScheme listed = r_test_tls12_unusable_schemes[left];
  const RTLSCipherSuiteInfo * info;
  RBuffer * buf;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  fixture->force_suite = R_TLS_CS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;
  fixture->second_suite = R_TLS_CS_RSA_WITH_AES_128_CBC_SHA;
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version), ==, R_TLS_ERROR_OK);
  fixture->force_suite = R_TLS_CS_NONE;     /* the server has its defaults */

  r_assert_cmpptr ((buf = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_test_tls_list_sign_schemes (buf, listed, listed);
  r_test_tls_deliver_buffer (fixture, TRUE, buf);
  r_buffer_unref (buf);
  r_assert (!fixture->srv_error);
  r_assert_cmpptr ((info = r_tls_server_get_cipher_suite (fixture->server)), !=, NULL);
  r_assert_cmphex (info->suite, ==, R_TLS_CS_RSA_WITH_AES_128_CBC_SHA);
}
RTEST_END;

/* PSS with SHA-512 takes two octets more than a 1024-bit key has. */
RTEST_LOOP_F (rtlsclient, tls_server_sign_scheme_short_key, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions))
{
  RTLSVersion version = r_test_tls_versions[__i];
  RTestTls12Tap tap;
  RBuffer * buf;

  r_test_tls12_tap_start (fixture, &tap, version, R_TEST_TLS_CERT_RSA1024, 0);
  r_assert_cmpptr ((buf = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_test_tls_list_sign_schemes (buf, R_TLS_SIGN_SCHEME_RSA_PSS_SHA512, R_TLS_SIGN_SCHEME_RSA_PSS_SHA384);
  if (!r_test_tls_is_13 (version))
    r_test_tls12_tap (&tap, buf);
  r_test_tls_deliver_buffer (fixture, TRUE, buf);
  r_buffer_unref (buf);

  r_assert (!fixture->srv_error);
  if (!r_test_tls_is_13 (version)) {
    r_test_tls12_tap_deliver (fixture, &tap, FALSE);
    r_assert_cmphex (tap.ske, ==, R_TLS_SIGN_SCHEME_RSA_PSS_SHA384);
    r_assert (!fixture->cli_error);
  }
}
RTEST_END;

/* Both ends have a key for RSASSA-PSS alone, and choose the suite themselves. */
RTEST_LOOP_F (rtlsclient, tls_rsa_pss_certificates, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions) * (R_N_ELEMENTS (r_test_tls_certs) - R_TEST_TLS_CERT_RSA_PSS))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls_versions);
  RTestTls12Tap tap;

  left += R_TEST_TLS_CERT_RSA_PSS;
  r_test_tls12_tap_start (fixture, &tap, version, left, left);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), !=, NULL);
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* A client can't encrypt with a key for RSASSA-PSS alone. */
RTEST_F (rtlsclient, tls12_rsa_pss_certificate_static_rsa, RTEST_FAST)
{
  fixture->force_suite = R_TLS_CS_RSA_WITH_AES_128_GCM_SHA256;
  r_test_tls_set_server_cert (fixture, R_TEST_TLS_CERT_RSA_PSS);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->srv_error && !fixture->srv_hs_done);
  r_assert_cmpint (fixture->srv_alert, ==, R_TLS_ALERT_TYPE_HANDSHAKE_FAILURE);
}
RTEST_END;

/* A scheme has the same digest for MGF1, so there is none for a key with another one. */
RTEST_LOOP_F (rtlsclient, tls_rsa_pss_certificate_unusable, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions) * R_N_ELEMENTS (r_test_tls_ends))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  RCryptoCert * cert;
  RCryptoKey * pk;

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem_rsapss_mgf1sha1, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem_rsapss_mgf1sha1, -1, NULL, 0)), !=, NULL);
  if (server) {
    r_assert_cmpint (r_tls_server_set_cert (fixture->server, cert, pk), ==, R_TLS_ERROR_OK);
  } else {
    r_assert_cmpint (r_tls_client_set_cert (fixture->client, cert, pk), ==, R_TLS_ERROR_OK);
    r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
          R_TLS_CLIENT_CERT_MODE_REQUEST), ==, R_TLS_ERROR_OK);
  }
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version),
      ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  if (server) {
    r_assert (fixture->srv_error && !fixture->srv_hs_done);
    r_assert_cmpint (fixture->srv_alert, ==, R_TLS_ALERT_TYPE_HANDSHAKE_FAILURE);
  } else {
    /* The client goes on without a certificate. */
    r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), ==, NULL);
    r_test_tls_assert_works (fixture);
  }
}
RTEST_END;

/* So does the client, or else it answers with an empty certificate (RFC 5246 7.4.6). */
RTEST_LOOP_F (rtlsclient, tls12_client_sign_scheme, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls12_versions) * R_N_ELEMENTS (r_test_tls_listed))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls12_versions);
  rboolean ok = r_test_tls_listed[left].tls12;
  RTestTls12Tap tap;
  RBuffer * buf;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;

  r_test_tls12_tap_start (fixture, &tap, version, 0, r_test_tls_listed[left].kind);
  r_test_tls12_tap_deliver (fixture, &tap, TRUE);
  while ((buf = r_queue_pop (&fixture->srv_out)) != NULL) {
    r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));
    if (info.data[R_TEST_TLS_HS (version)] == R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST) {
      r_assert (r_buffer_unmap (buf, &info));
      r_test_tls_list_sign_schemes (buf, r_test_tls_listed[left].listed, r_test_tls_listed[left].listed);
    } else {
      r_assert (r_buffer_unmap (buf, &info));
    }
    r_test_tls12_tap (&tap, buf);
    r_test_tls_deliver_buffer (fixture, FALSE, buf);
    r_buffer_unref (buf);
  }

  r_assert (!fixture->cli_error);
  while ((buf = r_queue_pop (&fixture->cli_out)) != NULL) {
    r_test_tls12_tap (&tap, buf);
    r_buffer_unref (buf);
    if (tap.cv != 0 || (!ok && tap.empty_cert))
      break;
  }
  r_assert_cmphex (tap.cv, ==, ok ? r_test_tls_listed[left].listed : 0);
  r_assert_cmpint (tap.empty_cert, ==, !ok);
}
RTEST_END;

static const struct { RTLSSignatureScheme scheme; RTLSAlertType alert; } r_test_tls_relabelled[] = {
  { R_TLS_SIGN_SCHEME_ECDSA_SECP256R1_SHA256, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER },
  { R_TLS_SIGN_SCHEME_RSA_PKCS1_SHA1, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER },
  { R_TLS_SIGN_SCHEME_RSA_PSS_SHA256, R_TLS_ALERT_TYPE_DECRYPT_ERROR },
  { R_TLS_SIGN_SCHEME_RSA_PSS_PSS_SHA256, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER },
};

/* A signature has to have a scheme for its key, and be right. */
RTEST_LOOP_F (rtlsclient, tls12_relabelled_signature, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls12_versions) * R_N_ELEMENTS (r_test_tls_ends) * R_N_ELEMENTS (r_test_tls_relabelled))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls12_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  rboolean seen = FALSE;
  RTLSHandshakeType type = server ? R_TLS_HANDSHAKE_TYPE_CERTIFICATE_VERIFY :
      R_TLS_HANDSHAKE_TYPE_SERVER_KEY_EXCHANGE;
  RTestTls12Tap tap;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RBuffer * buf;

  r_test_tls12_tap_start (fixture, &tap, version, 0, 0);
  r_test_tls12_tap_deliver (fixture, &tap, TRUE);
  if (server)
    r_test_tls12_tap_deliver (fixture, &tap, FALSE);
  while (!seen && (buf = r_queue_pop (server ? &fixture->cli_out : &fixture->srv_out)) != NULL) {
    r_assert (r_buffer_map (buf, &info, R_MEM_MAP_WRITE));
    if ((seen = info.data[R_TEST_TLS_HS (version)] == type)) {
      rsize off = R_TEST_TLS_HS_BODY (version);
      if (!server)
        off += 4 + info.data[off + 3];
      r_store_be16 (info.data + off, (ruint16) r_test_tls_relabelled[left].scheme);
    }
    r_assert (r_buffer_unmap (buf, &info));
    r_assert (!fixture->srv_error && !fixture->cli_error);
    r_test_tls_deliver_buffer (fixture, server, buf);
    r_buffer_unref (buf);
  }

  r_assert (seen);
  r_assert (server ? fixture->srv_error : fixture->cli_error);
  r_assert_cmpint (server ? fixture->srv_alert : fixture->cli_alert, ==, r_test_tls_relabelled[left].alert);
}
RTEST_END;

/* Start a 1.2 handshake and deliver all up to the Certificate from the server, or from the
 * client. That comes with a list of nothing, or with an octet after the last entry. */
static void
r_test_tls12_alter_certificate (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTLSVersion version, rboolean client, rboolean empty)
{
  const rsize hs = R_TEST_TLS_HS (version), body = R_TEST_TLS_HS_BODY (version);
  RQueue * from = client ? &fixture->cli_out : &fixture->srv_out;
  RQueue * to = client ? &fixture->srv_out : &fixture->cli_out;
  rboolean seen = FALSE;
  RBuffer * buf, * altered;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  ruint8 msg[2048];
  rsize size;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version),
      ==, R_TLS_ERROR_OK);
  while (!seen) {
    if ((buf = r_queue_pop (to)) != NULL) {
      r_test_tls_deliver_buffer (fixture, !client, buf);
      r_buffer_unref (buf);
      continue;
    }
    r_assert_cmpptr ((buf = r_queue_pop (from)), !=, NULL);
    r_assert (r_buffer_map (buf, &info, R_MEM_MAP_READ));
    r_assert_cmpuint (info.size, >=, body);
    r_assert_cmpuint (info.size, <, sizeof (msg));
    r_memclear (msg, sizeof (msg));
    r_memcpy (msg, info.data, info.size);
    size = empty ? 3 : info.size - body + 1;
    r_assert (r_buffer_unmap (buf, &info));
    if ((seen = msg[hs] == R_TLS_HANDSHAKE_TYPE_CERTIFICATE)) {
      r_store_be16 (msg + hs - 2, (ruint16) (body - hs + size));
      r_store_be16 (msg + hs + 2, (ruint16) size);
      r_store_be16 (msg + body - 2, (ruint16) size);
      r_store_be16 (msg + body + 1, (ruint16) (size - 3));
      r_assert_cmpptr ((altered = r_buffer_new_dup (msg, body + size)), !=, NULL);
      r_buffer_unref (buf);
      buf = altered;
      r_assert (!fixture->cli_error && !fixture->srv_error);
    }
    r_test_tls_deliver_buffer (fixture, client, buf);
    r_buffer_unref (buf);
  }
}

/* Nor in 1.2, where the alert that SSL 3.0 had for it must not be sent (RFC 5246 7.2.2). */
RTEST_LOOP_F (rtlsclient, tls12_client_empty_certificate, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls12_versions))
{
  r_test_tls12_alter_certificate (fixture, r_test_tls12_versions[__i], FALSE, TRUE);
  r_assert (fixture->cli_error && !fixture->cli_hs_done);
  r_assert_cmpint (fixture->cli_alert, ==, R_TLS_ALERT_TYPE_DECODE_ERROR);
}
RTEST_END;

/* An entry that is cut short isn't the end of the list. */
RTEST_LOOP_F (rtlsclient, tls12_client_malformed_certificate, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls12_versions))
{
  r_test_tls12_alter_certificate (fixture, r_test_tls12_versions[__i], FALSE, FALSE);
  r_assert (fixture->cli_error && !fixture->cli_hs_done);
  r_assert_cmpint (fixture->cli_alert, ==, R_TLS_ALERT_TYPE_DECODE_ERROR);
  r_assert_cmpptr (r_tls_client_get_peer_cert (fixture->client), ==, NULL);
}
RTEST_END;

RTEST_LOOP_F (rtlsclient, tls12_server_malformed_certificate, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls12_versions))
{
  r_test_tls_set_client_cert (fixture, testcertpem, testpkpem);
  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server, R_TLS_CLIENT_CERT_MODE_REQUEST),
      ==, R_TLS_ERROR_OK);
  r_test_tls12_alter_certificate (fixture, r_test_tls12_versions[__i], TRUE, FALSE);
  r_assert (fixture->srv_error && !fixture->srv_hs_done);
  r_assert_cmpint (fixture->srv_alert, ==, R_TLS_ALERT_TYPE_DECODE_ERROR);
  r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), ==, NULL);
}
RTEST_END;

/* Post-handshake client authentication (RFC 8446 4.6.2): run a (D)TLS 1.3 handshake
 * in which the client offered post_handshake_auth, confirm no client cert was
 * requested during it, then have the server request one and drive the client's
 * answering Certificate / CertificateVerify / Finished flight. */
static void
r_test_tls13_post_handshake_auth (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTLSVersion version, RTLSClientCertMode mode)
{
  r_assert_cmpint (r_tls_client_set_post_handshake_auth (fixture->client, TRUE),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        version), ==, R_TLS_ERROR_OK);

  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done);
  r_assert (fixture->srv_hs_done);
  r_assert (!fixture->cli_error);
  r_assert (!fixture->srv_error);
  r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), ==, NULL);

  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server, mode),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_request_post_handshake_auth (fixture->server),
      ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
}

/* RSA client certificate: the server requests it after the handshake and the
 * flight verifies, exposing the leaf and reporting success. */
RTEST_LOOP_F (rtlsclient, tls13_post_handshake_auth, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions))
{
  RCryptoCert * cert;
  RCryptoKey * pk;

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_cert (fixture->client, cert, pk), ==, R_TLS_ERROR_OK);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);

  r_test_tls13_post_handshake_auth (fixture, r_test_tls13_versions[__i],
      R_TLS_CLIENT_CERT_MODE_REQUIRE);

  r_assert (!fixture->cli_error);
  r_assert (!fixture->srv_error);
  r_assert (fixture->srv_ph_auth_called);
  r_assert (fixture->srv_ph_auth_ok);
  r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), !=, NULL);
}
RTEST_END;

/* It works too if the client is changing its key, of its own accord or as it is asked to. */
RTEST_LOOP_F (rtlsclient, tls13_post_handshake_auth_during_key_update, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls_ends))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);

  r_test_tls_set_client_cert (fixture, testcertpem, testpkpem);
  r_assert_cmpint (r_tls_client_set_post_handshake_auth (fixture->client, TRUE), ==, R_TLS_ERROR_OK);
  r_test_tls_connect (fixture, version);

  r_assert (server ? r_tls_server_key_update (fixture->server, TRUE) :
      r_tls_client_key_update (fixture->client, FALSE));
  r_assert_cmpint (r_tls_server_request_post_handshake_auth (fixture->server), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->srv_ph_auth_called && fixture->srv_ph_auth_ok);
  r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), !=, NULL);
  r_test_tls_assert_works (fixture);
}
RTEST_END;

RTEST_LOOP_F (rtlsclient, tls13_post_handshake_auth_weak_rsa_refused, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions))
{
  r_test_tls_set_weak_client_cert (fixture);

  r_test_tls13_post_handshake_auth (fixture, r_test_tls13_versions[__i],
      R_TLS_CLIENT_CERT_MODE_REQUEST);

  r_assert (fixture->srv_error);
  r_assert_cmpint (fixture->srv_alert, ==, R_TLS_ALERT_TYPE_BAD_CERTIFICATE);
  r_assert (!fixture->srv_ph_auth_called);
  r_assert_cmpuint (fixture->verify_calls, ==, 1);
  r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), ==, NULL);
}
RTEST_END;

RTEST_LOOP_F (rtlsclient, tls13_post_handshake_auth_weak_rsa_allowed, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions))
{
  r_test_tls_set_weak_client_cert (fixture);
  r_assert_cmpint (r_tls_server_set_min_rsa_bits (fixture->server, 1024), ==, R_TLS_ERROR_OK);

  r_test_tls13_post_handshake_auth (fixture, r_test_tls13_versions[__i],
      R_TLS_CLIENT_CERT_MODE_REQUIRE);

  r_assert (fixture->srv_ph_auth_called && fixture->srv_ph_auth_ok);
  r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), !=, NULL);
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* ECDSA client certificate: exercises the ECDSA CertificateVerify sign (client)
 * and verify (server) on the post-handshake path. */
RTEST_LOOP_F (rtlsclient, tls13_post_handshake_auth_ecdsa, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions))
{
  RCryptoCert * cert;
  RCryptoKey * pk;

  r_test_tls_use_ecdsa_server_cert (fixture);

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem_ecdsa, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem_ecdsa, -1, NULL, 0)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_cert (fixture->client, cert, pk), ==, R_TLS_ERROR_OK);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);

  r_test_tls13_post_handshake_auth (fixture, r_test_tls13_versions[__i],
      R_TLS_CLIENT_CERT_MODE_REQUIRE);

  r_assert (!fixture->cli_error);
  r_assert (!fixture->srv_error);
  r_assert (fixture->srv_ph_auth_called);
  r_assert (fixture->srv_ph_auth_ok);
  r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), !=, NULL);
}
RTEST_END;

/* Client offered post_handshake_auth but holds no certificate: under REQUEST it
 * answers with an empty Certificate, so the flight completes but authenticates
 * no one -- the result is reported as failure and no peer cert is exposed. */
RTEST_LOOP_F (rtlsclient, tls13_post_handshake_auth_no_cert, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions))
{
  r_test_tls13_post_handshake_auth (fixture, r_test_tls13_versions[__i],
      R_TLS_CLIENT_CERT_MODE_REQUEST);

  r_assert (!fixture->srv_error);
  r_assert (fixture->srv_ph_auth_called);
  r_assert (!fixture->srv_ph_auth_ok);
  r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), ==, NULL);
}
RTEST_END;

/* The same with a certificate that isn't for signing. */
RTEST_LOOP_F (rtlsclient, tls13_post_handshake_auth_key_usage, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions))
{
  r_test_tls_set_key_usage_cert (fixture, FALSE, rtest_leaf_root_pem, rtest_leaf_root_key_pem,
      0x20, TRUE);
  r_test_tls13_post_handshake_auth (fixture, r_test_tls13_versions[__i],
      R_TLS_CLIENT_CERT_MODE_REQUEST);

  r_assert (!fixture->cli_error && !fixture->srv_error);
  r_assert (fixture->srv_ph_auth_called && !fixture->srv_ph_auth_ok);
  r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), ==, NULL);
}
RTEST_END;

/* Client offered post_handshake_auth but holds no certificate, and the server
 * requires one: the empty answer aborts the session with a fatal alert and the
 * completion callback does not fire. */
RTEST_LOOP_F (rtlsclient, tls13_post_handshake_auth_require_no_cert, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions))
{
  r_test_tls13_post_handshake_auth (fixture, r_test_tls13_versions[__i],
      R_TLS_CLIENT_CERT_MODE_REQUIRE);

  r_assert (fixture->srv_error);
  r_assert_cmpint (fixture->srv_alert, ==, R_TLS_ALERT_TYPE_CERTIFICATE_REQUIRED);
  r_assert (!fixture->srv_ph_auth_called);
  r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), ==, NULL);
}
RTEST_END;

/* The transcript goes on from a handshake that had the client's certificate as well. */
RTEST_LOOP_F (rtlsclient, tls13_post_handshake_auth_after_mtls, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions))
{
  r_assert_cmpint (r_tls_client_set_post_handshake_auth (fixture->client, TRUE),
      ==, R_TLS_ERROR_OK);
  r_test_tls_mtls_loopback (fixture, r_test_tls13_versions[__i], testcertpem, testpkpem);

  r_assert_cmpint (r_tls_server_request_post_handshake_auth (fixture->server),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), ==, NULL);
  r_test_tls_loopback_pump (fixture);
  r_assert (!fixture->cli_error && !fixture->srv_error);
  r_assert (fixture->srv_ph_auth_called && fixture->srv_ph_auth_ok);
  r_assert_cmpptr (r_tls_server_get_peer_cert (fixture->server), !=, NULL);
}
RTEST_END;

/* Only 1.3 has a use for another policy after the handshake. */
RTEST_LOOP_F (rtlsclient, tls_client_cert_mode_after_handshake, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions))
{
  RTLSVersion version = r_test_tls_versions[__i];

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        version), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->srv_hs_done);
  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server,
        R_TLS_CLIENT_CERT_MODE_REQUIRE), ==, r_test_tls_is_13 (version) ? R_TLS_ERROR_OK : R_TLS_ERROR_WRONG_STATE);
}
RTEST_END;

/* The client never offered post_handshake_auth: the server cannot request a
 * post-handshake certificate and the trigger is rejected. */
RTEST_F (rtlsclient, tls13_post_handshake_auth_not_offered, RTEST_FAST)
{
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_3), ==, R_TLS_ERROR_OK);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->srv_hs_done);

  r_assert_cmpint (r_tls_server_request_post_handshake_auth (fixture->server),
      ==, R_TLS_ERROR_WRONG_STATE);
  r_assert (!fixture->srv_ph_auth_called);
}
RTEST_END;

/* A session ticket doesn't have to fit in a record. */
RTEST_LOOP_F (rtlsclient, tls13_record_size_limit_ticket, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls_record_limits))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  RTLSSessionTicketKeys * keys;
  RTLSClientSession * session;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);
  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server, keys), ==, R_TLS_ERROR_OK);
  r_tls_session_ticket_keys_unref (keys);
  r_assert_cmpint (r_tls_client_set_record_size_limit (fixture->client, r_test_tls_record_limits[left]),
      ==, R_TLS_ERROR_OK);
  r_test_tls_connect (fixture, version);
  r_assert_cmpptr ((session = r_tls_client_get_session (fixture->client)), !=, NULL);
  r_tls_client_session_unref (session);
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* Two sessions, each of which hands what it sends straight to the other. */
typedef struct RTestTlsDirect {
  struct RTestTlsDirect * peer;
  rpointer session;
  rboolean server, direct;
  ruint closed, errors;
  RQueue out;
} RTestTlsDirect;

static void
r_test_tls_direct_deliver (RTestTlsDirect * end, RBuffer * buf)
{
  if (end->server)
    r_tls_server_incoming_data (end->session, buf);
  else
    r_tls_client_incoming_data (end->session, buf);
}

static rboolean
r_test_tls_direct_out (rpointer ctx, RBuffer * buf, rpointer session)
{
  RTestTlsDirect * end = ctx;
  (void) session;

  if (end->direct)
    r_test_tls_direct_deliver (end->peer, buf);
  else
    r_queue_push (&end->out, r_buffer_ref (buf));
  return TRUE;
}

static void
r_test_tls_direct_closed (rpointer ctx, rpointer session)
{
  RTestTlsDirect * end = ctx;
  (void) session;

  r_assert_cmpuint (++end->closed, ==, 1);
}

static void
r_test_tls_direct_error (rpointer ctx, RTLSAlertType alert, rpointer session)
{
  RTestTlsDirect * end = ctx;
  (void) session;

  r_assert_cmpint (alert, !=, R_TLS_ALERT_TYPE_ACCESS_DENIED);
  end->errors++;
}

RTEST_LOOP_F (rtlsclient, close_over_direct_transport, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions) * R_N_ELEMENTS (r_test_tls_ends))
{
  static const RTLSCallbacks cbs = {
    NULL, NULL, r_test_tls_direct_out, NULL, NULL, NULL, r_test_tls_direct_closed, NULL,
  };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  RTestTlsDirect srv = { NULL, NULL, TRUE, FALSE, 0, 0, R_QUEUE_INIT };
  RTestTlsDirect cli = { &srv, NULL, FALSE, FALSE, 0, 0, R_QUEUE_INIT };
  RTestTlsDirect * end;
  RCryptoCert * cert;
  RCryptoKey * pk;
  RBuffer * buf;

  srv.peer = &cli;
  r_assert_cmpptr ((srv.session = r_tls_server_new (&cbs, &srv, NULL)), !=, NULL);
  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);
  r_assert_cmpint (r_tls_server_set_cert (srv.session, cert, pk), ==, R_TLS_ERROR_OK);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
  r_assert_cmpptr ((cli.session = r_tls_client_new (&cbs, &cli, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_server_start (srv.session, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (cli.session, fixture->evloop, fixture->prng, version), ==, R_TLS_ERROR_OK);
  while (!r_queue_is_empty (&cli.out) || !r_queue_is_empty (&srv.out)) {
    end = r_queue_is_empty (&cli.out) ? &srv : &cli;
    buf = r_queue_pop (&end->out);
    r_test_tls_direct_deliver (end->peer, buf);
    r_buffer_unref (buf);
  }

  srv.direct = cli.direct = TRUE;
  r_assert (server ? r_tls_server_close (srv.session) : r_tls_client_close (cli.session));
  r_assert_cmpuint (srv.closed, ==, !server);
  r_assert_cmpuint (cli.closed, ==, server);

  r_tls_client_unref (cli.session);
  r_tls_server_unref (srv.session);
}
RTEST_END;

/* The first member is what r_test_tls_direct_out wants. */
typedef struct {
  RTestTlsDirect end;
  rboolean done;
  ruint got;
} RTestTlsDirectEarly;

static void
r_test_tls_direct_early_done (rpointer ctx, rpointer session)
{
  RTestTlsDirectEarly * early = ctx;
  (void) session;

  r_assert (!early->done);
  early->done = TRUE;
}

/* The server answers at once. */
static rboolean
r_test_tls_direct_early_appdata (rpointer ctx, RBuffer * buf, rpointer session)
{
  RTestTlsDirectEarly * early = ctx;

  r_assert (early->done);
  early->got++;
  if (early->end.server)
    r_assert (r_tls_server_send_appdata (session, buf));
  return TRUE;
}

/* What the server answers to the data that was to go out early comes after the handshake. */
RTEST_LOOP_F (rtlsclient, early_data_over_direct_transport, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions) * R_N_ELEMENTS (r_test_on_off))
{
  static const RTLSCallbacks cbs = {
    NULL, r_test_tls_direct_early_done, r_test_tls_direct_out, r_test_tls_direct_early_appdata, r_test_tls_direct_error, NULL, NULL, NULL,
  };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls_versions);
  RTestTlsDirectEarly srv = { { NULL, NULL, TRUE, FALSE, 0, 0, R_QUEUE_INIT }, FALSE, 0 };
  RTestTlsDirectEarly cli = { { &srv.end, NULL, FALSE, FALSE, 0, 0, R_QUEUE_INIT }, FALSE, 0 };
  RCryptoCert * cert;
  RCryptoKey * pk;
  RBuffer * buf;

  srv.end.peer = &cli.end;
  r_assert_cmpptr ((srv.end.session = r_tls_server_new (&cbs, &srv, NULL)), !=, NULL);
  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);
  r_assert_cmpint (r_tls_server_set_cert (srv.end.session, cert, pk), ==, R_TLS_ERROR_OK);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
  if (r_test_on_off[left])      /* so that a client which offers 1.3 gets 1.2 */
    r_assert_cmpint (r_tls_server_set_version_range (srv.end.session,
          R_TLS_VERSION_TLS_1_2, R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((cli.end.session = r_tls_client_new (&cbs, &cli, NULL)), !=, NULL);
  r_assert_cmpptr ((buf = r_buffer_new_dup ("early", 5)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_early_data (cli.end.session, buf), ==, R_TLS_ERROR_OK);
  r_buffer_unref (buf);

  srv.end.direct = TRUE;
  r_assert_cmpint (r_tls_server_start (srv.end.session, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (cli.end.session, fixture->evloop, fixture->prng, version), ==, R_TLS_ERROR_OK);
  cli.end.direct = TRUE;
  while ((buf = r_queue_pop (&cli.end.out)) != NULL) {
    r_test_tls_direct_deliver (&srv.end, buf);
    r_buffer_unref (buf);
  }
  r_assert (srv.done && cli.done);
  r_assert_cmpuint (srv.got, ==, 1);
  r_assert_cmpuint (cli.got, ==, 1);
  r_assert_cmpuint (srv.end.errors + cli.end.errors, ==, 0);

  r_tls_client_unref (cli.end.session);
  r_tls_server_unref (srv.end.session);
}
RTEST_END;

/* The first member is what r_test_tls_direct_out wants. */
typedef struct {
  RTestTlsDirect end;
  rboolean oom;           /* whose allocations fail */
  rboolean told, refuses;
  rsize got;
} RTestTlsOomEnd;

static const rchar r_test_tls_oom_request[] = "one two three four", r_test_tls_oom_response[] = "five six";

/* The one it gives the records to has memory. */
static rboolean
r_test_tls_oom_out (rpointer ctx, RBuffer * buf, rpointer session)
{
  RTestTlsOomEnd * end = ctx;
  rpointer armed = r_tss_get (&r_test_oom_armed);
  rboolean ret = !end->refuses;

  r_tss_set (&r_test_oom_armed, NULL);
  if (ret)
    ret = r_test_tls_direct_out (ctx, buf, session);
  r_tss_set (&r_test_oom_armed, armed);
  return ret;
}

/* In pieces, each with a record of its own. */
static void
r_test_tls_oom_send (RTestTlsOomEnd * end, const rchar * data, rsize size)
{
  rsize off;

  for (off = 0; off < size && !end->told; off += 3) {
    RBuffer * buf = r_buffer_new_dup (data + off, MIN (size - off, 3));

    if (buf == NULL || !(end->end.server ? r_tls_server_send_appdata (end->end.session, buf) :
          r_tls_client_send_appdata (end->end.session, buf)))
      end->told = TRUE;
    if (buf != NULL)
      r_buffer_unref (buf);
  }
}

static void
r_test_tls_oom_done (rpointer ctx, rpointer session)
{
  RTestTlsOomEnd * end = ctx;
  (void) session;

  if (!end->end.server)
    r_test_tls_oom_send (end, R_STR_WITH_SIZE_ARGS (r_test_tls_oom_request));
}

static rboolean
r_test_tls_oom_appdata (rpointer ctx, RBuffer * buf, rpointer session)
{
  RTestTlsOomEnd * end = ctx;
  const rchar * expected = end->end.server ? r_test_tls_oom_request : r_test_tls_oom_response;
  rchar data[4];
  rsize size;
  (void) session;

  /* Whatever came in between was told of, or there is nothing missing. */
  r_assert_cmpuint ((size = r_buffer_extract (buf, 0, data, sizeof (data))), <=, 3);
  r_assert_cmpmem (data, ==, expected + end->got, size);
  end->got += size;
  if (end->end.server && end->got == R_STR_SIZEOF (r_test_tls_oom_request))
    r_test_tls_oom_send (end, R_STR_WITH_SIZE_ARGS (r_test_tls_oom_response));
  return TRUE;
}

static const RTLSCallbacks r_test_tls_oom_cbs = {
  NULL, r_test_tls_oom_done, r_test_tls_oom_out, r_test_tls_oom_appdata, r_test_tls_direct_error, NULL, NULL, NULL,
};

static rboolean
r_test_tls_oom_is_complete (const RTestTlsOomEnd * srv, const RTestTlsOomEnd * cli)
{
  return srv->got == R_STR_SIZEOF (r_test_tls_oom_request) && cli->got == R_STR_SIZEOF (r_test_tls_oom_response);
}

/* All of a session, from the first record until there is nothing more to send. */
static void
r_test_tls_oom_exchange (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, RCryptoCert * cert,
    RCryptoKey * pk, RTLSVersion version, RTestTlsOomEnd * srv, RTestTlsOomEnd * cli)
{
  RBuffer * buf;

  r_tss_set (&r_test_oom_armed, NULL);
  r_assert_cmpptr ((srv->end.session = r_tls_server_new (&r_test_tls_oom_cbs, srv, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_server_set_cert (srv->end.session, cert, pk), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((cli->end.session = r_tls_client_new (&r_test_tls_oom_cbs, cli, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_server_start (srv->end.session, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);

  r_tss_set (&r_test_oom_armed, RUINT_TO_POINTER (cli->oom));
  if (r_tls_client_start (cli->end.session, fixture->evloop, fixture->prng, version) != R_TLS_ERROR_OK)
    cli->told = TRUE;
  r_tss_set (&r_test_oom_armed, NULL);
  while (!r_queue_is_empty (&cli->end.out) || !r_queue_is_empty (&srv->end.out)) {
    RTestTlsOomEnd * from = r_queue_is_empty (&cli->end.out) ? srv : cli, * to = from == srv ? cli : srv;

    buf = r_queue_pop (&from->end.out);
    r_tss_set (&r_test_oom_armed, RUINT_TO_POINTER (to->oom));
    r_test_tls_direct_deliver (&to->end, buf);
    r_tss_set (&r_test_oom_armed, NULL);
    r_buffer_unref (buf);
  }

  r_tls_client_unref (cli->end.session);
  r_tls_server_unref (srv->end.session);
}

/* What there is no memory for ends the session, rather than leaving both ends waiting or
 * looking like all there was. */
static void
r_test_tls_oom_sweep (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, RTLSVersion version,
    rboolean server, ruint first, ruint step)
{
  RCryptoCert * cert;
  RCryptoKey * pk;
  ruint n, failed, lost = 0;

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem_ecdsa, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem_ecdsa, -1, NULL, 0)), !=, NULL);
  r_test_oom_install ();
  r_test_oom_max = 1;
  n = first;
  do {
    RTestTlsOomEnd srv = { { NULL, NULL, TRUE, FALSE, 0, 0, R_QUEUE_INIT }, server, FALSE, FALSE, 0 };
    RTestTlsOomEnd cli = { { NULL, NULL, FALSE, FALSE, 0, 0, R_QUEUE_INIT }, !server, FALSE, FALSE, 0 };
    RTestTlsOomEnd * end = server ? &srv : &cli;

    r_test_oom_arm (n);
    r_test_tls_oom_exchange (fixture, cert, pk, version, &srv, &cli);
    failed = r_test_oom_disarm ();
    if (!r_test_tls_oom_is_complete (&srv, &cli)) {
      r_assert_cmpuint (failed, ==, 1);
      r_assert (end->told || end->end.errors > 0);
      lost++;
    }
    n += step;
  } while (failed > 0);
  r_test_oom_uninstall ();
  r_assert_cmpuint (lost, >, 0);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
}

static const RTLSVersion r_test_tls_stream_versions[] = { R_TLS_VERSION_TLS_1_2, R_TLS_VERSION_TLS_1_3 };

RTEST_LOOP_F (rtlsclient, exchange_out_of_memory, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_stream_versions) * R_N_ELEMENTS (r_test_tls_ends))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls_stream_versions);

  r_test_tls_oom_sweep (fixture, version, r_test_tls_ends[left], (ruint) __i, 11);
}
RTEST_END;

HEAVY_RTEST_LOOP_F (rtlsclient, exchange_out_of_memory_each, RTEST_SLOW, 0, R_N_ELEMENTS (r_test_tls_stream_versions) * R_N_ELEMENTS (r_test_tls_ends))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls_stream_versions);

  r_test_tls_oom_sweep (fixture, version, r_test_tls_ends[left], 0, 1);
}
RTEST_END;

/* A record that is refused ends the session, and its sender hears of it. */
RTEST_LOOP_F (rtlsclient, refused_record, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_stream_versions) * R_N_ELEMENTS (r_test_tls_ends))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls_stream_versions);
  rboolean server = r_test_tls_ends[left];
  RTestTlsOomEnd srv = { { NULL, NULL, TRUE, FALSE, 0, 0, R_QUEUE_INIT }, FALSE, FALSE, server, 0 };
  RTestTlsOomEnd cli = { { NULL, NULL, FALSE, FALSE, 0, 0, R_QUEUE_INIT }, FALSE, FALSE, !server, 0 };
  RCryptoCert * cert;
  RCryptoKey * pk;

  r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem_ecdsa, -1)), !=, NULL);
  r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem_ecdsa, -1, NULL, 0)), !=, NULL);
  r_test_tls_oom_exchange (fixture, cert, pk, version, &srv, &cli);
  r_assert_cmpint (cli.told, ==, !server);
  r_assert_cmpuint (srv.end.errors, ==, server);
  r_assert_cmpuint (cli.end.errors, ==, 0);
  r_crypto_key_unref (pk);
  r_crypto_cert_unref (cert);
}
RTEST_END;

/* A session whose last reference goes in one of its callbacks. */
typedef enum {
  R_TEST_TLS_DROP_HANDSHAKE_DONE,
  R_TEST_TLS_DROP_APPDATA,
  R_TEST_TLS_DROP_CLOSED,
  R_TEST_TLS_DROP_ERROR,
  R_TEST_TLS_DROP_OUT,
} RTestTlsDropWhen;

typedef struct {
  RTestTlsDropWhen when;
  rpointer session;
  rboolean server, freed;
  RQueue out;
} RTestTlsDrop;

static void
r_test_tls_drop_in (RTestTlsDrop * drop, RTestTlsDropWhen when)
{
  rpointer session = drop->session;

  r_assert (!drop->freed);
  if (when == drop->when && session != NULL) {
    drop->session = NULL;
    r_ref_unref (session);
    r_assert (!drop->freed);
  }
}

static void
r_test_tls_drop_handshake_done (rpointer ctx, rpointer session)
{
  (void) session;
  r_test_tls_drop_in (ctx, R_TEST_TLS_DROP_HANDSHAKE_DONE);
}

static rboolean
r_test_tls_drop_out (rpointer ctx, RBuffer * buf, rpointer session)
{
  RTestTlsDrop * drop = ctx;
  (void) session;

  r_queue_push (&drop->out, r_buffer_ref (buf));
  r_test_tls_drop_in (drop, R_TEST_TLS_DROP_OUT);
  return TRUE;
}

static rboolean
r_test_tls_drop_appdata (rpointer ctx, RBuffer * buf, rpointer session)
{
  (void) buf;
  (void) session;
  r_test_tls_drop_in (ctx, R_TEST_TLS_DROP_APPDATA);
  return TRUE;
}

static void
r_test_tls_drop_error (rpointer ctx, RTLSAlertType alert, rpointer session)
{
  (void) alert;
  (void) session;
  r_test_tls_drop_in (ctx, R_TEST_TLS_DROP_ERROR);
}

static void
r_test_tls_drop_closed (rpointer ctx, rpointer session)
{
  (void) session;
  r_test_tls_drop_in (ctx, R_TEST_TLS_DROP_CLOSED);
}

static void
r_test_tls_drop_notify (rpointer ctx)
{
  RTestTlsDrop * drop = ctx;

  r_assert (!drop->freed);
  drop->freed = TRUE;
}

static const RTLSCallbacks r_test_tls_drop_callbacks = {
  NULL,
  r_test_tls_drop_handshake_done,
  r_test_tls_drop_out,
  r_test_tls_drop_appdata,
  r_test_tls_drop_error,
  NULL,
  r_test_tls_drop_closed,
  NULL,
};

static void
r_test_tls_drop_start (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, RTestTlsDrop * drop,
    rboolean server, RTLSVersion version, RTestTlsDropWhen when)
{
  RCryptoCert * cert;
  RCryptoKey * pk;
  RTLSClient * client = fixture->client;

  r_memclear (drop, sizeof (*drop));
  drop->when = when;
  drop->server = server;
  if (server) {
    r_assert_cmpptr ((drop->session = r_tls_server_new (&r_test_tls_drop_callbacks, drop,
            r_test_tls_drop_notify)), !=, NULL);
    r_assert_cmpptr ((cert = r_pem_parse_cert_from_data (testcertpem, -1)), !=, NULL);
    r_assert_cmpptr ((pk = r_pem_parse_key_from_data (testpkpem, -1, NULL, 0)), !=, NULL);
    r_assert_cmpint (r_tls_server_set_cert (drop->session, cert, pk), ==, R_TLS_ERROR_OK);
    r_crypto_key_unref (pk);
    r_crypto_cert_unref (cert);
    r_assert_cmpint (r_tls_server_start (drop->session, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  } else {
    r_assert_cmpptr ((drop->session = r_tls_client_new (&r_test_tls_drop_callbacks, drop,
            r_test_tls_drop_notify)), !=, NULL);
    client = drop->session;
    r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  }
  r_assert_cmpint (r_tls_client_start (client, fixture->evloop, fixture->prng, version), ==, R_TLS_ERROR_OK);
}

static void
r_test_tls_drop_deliver (RTestTlsDrop * drop, RBuffer * buf)
{
  if (drop->session == NULL)
    return;
  if (drop->server)
    r_tls_server_incoming_data (drop->session, buf);
  else
    r_tls_client_incoming_data (drop->session, buf);
  r_assert (drop->freed == (drop->session == NULL));
}

static void
r_test_tls_drop_pump (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, RTestTlsDrop * drop)
{
  RQueue * peer = drop->server ? &fixture->cli_out : &fixture->srv_out;
  RBuffer * buf;
  rboolean ours;

  while ((ours = !r_queue_is_empty (&drop->out)) || !r_queue_is_empty (peer)) {
    buf = r_queue_pop (ours ? &drop->out : peer);
    if (ours)
      r_test_tls_deliver_buffer (fixture, !drop->server, buf);
    else
      r_test_tls_drop_deliver (drop, buf);
    r_buffer_unref (buf);
  }
}

static const RTestTlsDropWhen r_test_tls_drops[] = {
  R_TEST_TLS_DROP_HANDSHAKE_DONE, R_TEST_TLS_DROP_APPDATA, R_TEST_TLS_DROP_CLOSED,
};

RTEST_LOOP_F (rtlsclient, drop_in_callback, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions) * R_N_ELEMENTS (r_test_tls_ends) * R_N_ELEMENTS (r_test_tls_drops))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  RTestTlsDropWhen when = R_TEST_PICK (&left, r_test_tls_drops);
  RTestTlsDrop drop;
  RBuffer * app;

  r_test_tls_drop_start (fixture, &drop, server, version, when);
  r_test_tls_drop_pump (fixture, &drop);
  if (when != R_TEST_TLS_DROP_HANDSHAKE_DONE) {
    r_assert (!drop.freed);
    r_assert_cmpptr ((app = r_buffer_new_dup ("hi", 2)), !=, NULL);
    if (when == R_TEST_TLS_DROP_APPDATA)
      r_assert (server ? r_tls_client_send_appdata (fixture->client, app) :
          r_tls_server_send_appdata (fixture->server, app));
    else
      r_assert (server ? r_tls_client_close (fixture->client) : r_tls_server_close (fixture->server));
    r_buffer_unref (app);
    r_test_tls_drop_pump (fixture, &drop);
  }
  r_assert (drop.freed);
}
RTEST_END;

typedef enum {
  R_TEST_TLS_SEND_APPDATA,
  R_TEST_TLS_SEND_CLOSE,
  R_TEST_TLS_SEND_KEY_UPDATE,
  R_TEST_TLS_SEND_AUTH_REQUEST,
} RTestTlsSend;

static const RTestTlsSend r_test_tls_sends[] = {
  R_TEST_TLS_SEND_APPDATA, R_TEST_TLS_SEND_CLOSE, R_TEST_TLS_SEND_KEY_UPDATE,
  R_TEST_TLS_SEND_AUTH_REQUEST,
};

static rboolean
r_test_tls_drop_send (RTestTlsDrop * drop, RTestTlsSend send)
{
  RBuffer * app;
  rboolean ret = FALSE;

  switch (send) {
    case R_TEST_TLS_SEND_APPDATA:
      r_assert_cmpptr ((app = r_buffer_new_dup ("hi", 2)), !=, NULL);
      ret = drop->server ? r_tls_server_send_appdata (drop->session, app) :
        r_tls_client_send_appdata (drop->session, app);
      r_buffer_unref (app);
      break;
    case R_TEST_TLS_SEND_CLOSE:
      ret = drop->server ? r_tls_server_close (drop->session) : r_tls_client_close (drop->session);
      break;
    case R_TEST_TLS_SEND_KEY_UPDATE:
      ret = drop->server ? r_tls_server_key_update (drop->session, FALSE) :
        r_tls_client_key_update (drop->session, FALSE);
      break;
    case R_TEST_TLS_SEND_AUTH_REQUEST:   /* only a server asks */
      ret = drop->server && r_tls_server_request_post_handshake_auth (drop->session) == R_TLS_ERROR_OK;
      break;
  }

  return ret;
}

/* The callback that sends can be called from any function, not just for a record. */
RTEST_LOOP_F (rtlsclient, drop_in_out_callback, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions) * R_N_ELEMENTS (r_test_tls_ends) * R_N_ELEMENTS (r_test_tls_sends))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  RTestTlsSend send = R_TEST_PICK (&left, r_test_tls_sends);
  rboolean v13 = version == R_TLS_VERSION_TLS_1_3 || version == R_TLS_VERSION_DTLS_1_3;
  rboolean sends = send == R_TEST_TLS_SEND_APPDATA || send == R_TEST_TLS_SEND_CLOSE ||
    (v13 && (server || send != R_TEST_TLS_SEND_AUTH_REQUEST));
  RTestTlsDrop drop;

  r_assert_cmpint (r_tls_client_set_post_handshake_auth (fixture->client, TRUE), ==, R_TLS_ERROR_OK);
  r_test_tls_drop_start (fixture, &drop, server, version, R_TEST_TLS_DROP_ERROR);
  r_test_tls_drop_pump (fixture, &drop);
  r_assert (!drop.freed);

  drop.when = R_TEST_TLS_DROP_OUT;
  r_assert (r_test_tls_drop_send (&drop, send) == sends);
  r_assert (drop.freed == sends);
  if (!sends)
    r_ref_unref (drop.session);
  r_queue_clear (&drop.out, r_buffer_unref);
}
RTEST_END;

/* The first thing a client does is to send. */
RTEST_LOOP_F (rtlsclient, drop_when_starting, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions))
{
  RTestTlsDrop drop;

  r_test_tls_drop_start (fixture, &drop, FALSE, r_test_tls_versions[__i], R_TEST_TLS_DROP_OUT);
  r_assert (drop.freed);
  r_queue_clear (&drop.out, r_buffer_unref);
}
RTEST_END;

/* An alert from the peer, and one of our own for a record that makes no sense. */
RTEST_LOOP_F (rtlsclient, drop_in_error_callback, RTEST_FAST, 0, R_N_ELEMENTS (r_test_stream_versions) * R_N_ELEMENTS (r_test_tls_ends) * R_N_ELEMENTS (r_test_on_off))
{
  static const ruint8 alert[] = { R_TLS_CONTENT_TYPE_ALERT, 0x03, 0x03, 0x00, 0x02,
    R_TLS_ALERT_LEVEL_FATAL, R_TLS_ALERT_TYPE_HANDSHAKE_FAILURE };
  static const ruint8 junk[] = { R_TLS_CONTENT_TYPE_HANDSHAKE, 0x03, 0x03, 0x00, 0x04, 0x63, 0x00, 0x00, 0x00 };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_stream_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  rboolean peer = R_TEST_PICK (&left, r_test_on_off);
  RTestTlsDrop drop;
  RBuffer * buf;

  r_test_tls_drop_start (fixture, &drop, server, version, R_TEST_TLS_DROP_ERROR);
  r_assert_cmpptr ((buf = peer ? r_buffer_new_dup (alert, sizeof (alert)) : r_buffer_new_dup (junk, sizeof (junk))), !=, NULL);
  r_test_tls_drop_deliver (&drop, buf);
  r_buffer_unref (buf);
  r_assert (drop.freed);
  r_queue_clear (&drop.out, r_buffer_unref);
}
RTEST_END;

RTEST_LOOP_F (rtlsclient, drop_in_timeout, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_versions) * R_N_ELEMENTS (r_test_tls_ends))
{
  rsize left = __i, i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_dtls_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  RTestTlsDrop drop;
  RBuffer * buf;

  r_test_tls_drop_start (fixture, &drop, server, version, R_TEST_TLS_DROP_ERROR);
  if (server) {
    r_assert_cmpptr ((buf = r_queue_pop (&fixture->cli_out)), !=, NULL);
    r_test_tls_drop_deliver (&drop, buf);
    r_buffer_unref (buf);
  }
  for (i = 0; i < 20 && drop.session != NULL; i++)
    r_test_tls_wait (fixture, 70 * R_SECOND);
  r_assert (drop.freed);
  r_queue_clear (&drop.out, r_buffer_unref);
}
RTEST_END;

/* A peer that stops answering, and one that says that it has a fault. */
RTEST_LOOP_F (rtlsclient, dtls_timed_out, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_versions) * R_N_ELEMENTS (r_test_tls_ends) * R_N_ELEMENTS (r_test_on_off))
{
  static const ruint8 alert[] = { R_TLS_CONTENT_TYPE_ALERT, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x02,
    R_TLS_ALERT_LEVEL_FATAL, R_TLS_ALERT_TYPE_INTERNAL_ERROR };
  rsize left = __i, i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_dtls_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  rboolean silent = R_TEST_PICK (&left, r_test_on_off);
  rboolean * error = server ? &fixture->srv_error : &fixture->cli_error;
  RBuffer * buf;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version), ==, R_TLS_ERROR_OK);
  if (server)
    r_test_tls_relay (fixture, TRUE);
  r_assert (!r_tls_client_get_timed_out (fixture->client));
  r_assert (!r_tls_server_get_timed_out (fixture->server));

  if (silent) {
    for (i = 0; i < 20 && !*error; i++)
      r_test_tls_wait (fixture, 70 * R_SECOND);
  } else {
    r_assert_cmpptr ((buf = r_buffer_new_dup (alert, sizeof (alert))), !=, NULL);
    if (server)
      r_tls_server_incoming_data (fixture->server, buf);
    else
      r_tls_client_incoming_data (fixture->client, buf);
    r_buffer_unref (buf);
  }
  r_assert (*error);
  r_assert_cmpint (server ? fixture->srv_alert : fixture->cli_alert, ==, R_TLS_ALERT_TYPE_INTERNAL_ERROR);
  r_assert_cmpint (server ? r_tls_server_get_timed_out (fixture->server) :
      r_tls_client_get_timed_out (fixture->client), ==, silent);
}
RTEST_END;

/* A record has the low 16 bits of its number, so what the rest is depends on the last one
 * to arrive and not on how many did (RFC 9147 4.2.2). */
RTEST_LOOP_F (rtlsclient, dtls13_many_lost_records, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends))
{
  rboolean server = r_test_tls_ends[__i];
  RQueue * out = server ? &fixture->cli_out : &fixture->srv_out;
  RBuffer * app;
  rsize i, j;

  r_test_tls_connect (fixture, R_TLS_VERSION_DTLS_1_3);
  r_assert_cmpptr ((app = r_buffer_new_dup ("hi", 2)), !=, NULL);
  for (i = 0; i < 4; i++) {
    for (j = 0; j < 20000; j++) {
      r_assert (server ? r_tls_client_send_appdata (fixture->client, app) :
          r_tls_server_send_appdata (fixture->server, app));
      r_queue_clear (out, r_buffer_unref);
    }
    r_test_tls_assert_works (fixture);
  }
  r_buffer_unref (app);
}
RTEST_END;

/* Append an extension to the 1.2 ServerHello of a TLS record, and return the new size. */
static rsize
r_test_tls_server_hello_add_ext (ruint8 * rec, rsize size, const ruint8 * ext, rsize extsize)
{
  rsize exts = R_TLS_RECORD_HDR_SIZE + 4 + 2 + R_TLS_HELLO_RANDOM_BYTES;

  exts += 1 + rec[exts] + 2 + 1;      /* session id, cipher suite, compression */
  r_store_be16 (rec + 3, (ruint16) (r_load_be16 (rec + 3) + extsize));
  r_store_be16 (rec + 7, (ruint16) (r_load_be16 (rec + 7) + extsize));
  r_store_be16 (rec + exts, (ruint16) (r_load_be16 (rec + exts) + extsize));
  r_memcpy (rec + size, ext, extsize);
  return size + extsize;
}

static const struct { RTLSVersion offered, chosen; } r_test_tls12_chosen[] = {
  { R_TLS_VERSION_TLS_1_2, R_TLS_VERSION_TLS_1_2 },
  { R_TLS_VERSION_TLS_1_3, R_TLS_VERSION_TLS_1_2 },     /* 1.2 is offered too */
  { R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_2 },
  { R_TLS_VERSION_DTLS_1_3, R_TLS_VERSION_DTLS_1_2 },
};

/* Both ends keep their handshake to the limit too. */
RTEST_LOOP_F (rtlsclient, tls12_record_size_limit_handshake, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls12_chosen))
{
  RTLSParser parser = R_TLS_PARSER_INIT;
  RBuffer * buf;
  ruint records[R_N_ELEMENTS (r_test_tls_ends)] = { 0 };
  rboolean encrypted[R_N_ELEMENTS (r_test_tls_ends)] = { FALSE };
  rsize i = 0;

  r_assert_cmpint (r_tls_client_set_record_size_limit (fixture->client, 64), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_record_size_limit (fixture->server, 64), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_version_range (fixture->server,
        R_TLS_VERSION_TLS_1_2, R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server, R_TLS_CLIENT_CERT_MODE_REQUIRE), ==, R_TLS_ERROR_OK);
  r_test_tls_set_client_cert (fixture, testcertpem, testpkpem);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        r_test_tls12_chosen[__i].offered), ==, R_TLS_ERROR_OK);
  /* The limits come with the hellos. */
  r_assert_cmpptr ((buf = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_test_tls_deliver_buffer (fixture, TRUE, buf);
  r_buffer_unref (buf);

  while (!r_queue_is_empty (&fixture->srv_out) || !r_queue_is_empty (&fixture->cli_out)) {
    rboolean server = r_test_tls_ends[i];

    while ((buf = r_queue_pop (server ? &fixture->srv_out : &fixture->cli_out)) != NULL) {
      r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
      encrypted[i] |= parser.content == R_TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC;
      if (!encrypted[i]) {
        r_assert_cmpuint (parser.fragment.size, <=, 64);
        records[i]++;
      }
      r_tls_parser_clear (&parser);
      r_test_tls_deliver_buffer (fixture, !server, buf);
      r_buffer_unref (buf);
    }
    i = (i + 1) % R_N_ELEMENTS (r_test_tls_ends);
  }
  r_assert_cmpuint (records[0], >, 10);
  r_assert_cmpuint (records[1], >, 10);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* In 1.2 the limit is for the data alone. */
RTEST_LOOP_F (rtlsclient, tls12_record_size_limit, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls12_chosen))
{
  ruint8 payload[1024];
  RBuffer * app;
  rsize i;

  for (i = 0; i < sizeof (payload); i++)
    payload[i] = (ruint8) (i & 0xff);

  r_assert_cmpint (r_tls_client_set_record_size_limit (fixture->client, 64), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_record_size_limit (fixture->server, 128), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_version_range (fixture->server,
        R_TLS_VERSION_TLS_1_2, R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);
  r_test_tls_connect (fixture, r_test_tls12_chosen[__i].offered);
  r_assert_cmpuint (r_tls_client_get_version (fixture->client), ==, r_test_tls12_chosen[__i].chosen);

  r_assert_cmpptr ((app = r_buffer_new_dup (payload, sizeof (payload))), !=, NULL);
  r_assert (r_tls_client_send_appdata (fixture->client, app));
  r_assert (r_tls_server_send_appdata (fixture->server, app));
  r_buffer_unref (app);
  r_test_tls_loopback_pump (fixture);

  r_assert (!fixture->srv_error && !fixture->cli_error);
  r_assert_cmpuint (r_queue_size (&fixture->srv_app), ==, sizeof (payload) / 128);
  r_assert_cmpuint (r_queue_size (&fixture->cli_app), ==, sizeof (payload) / 64);
  r_test_tls_assert_appdata (&fixture->srv_app, payload, sizeof (payload));
  r_test_tls_assert_appdata (&fixture->cli_app, payload, sizeof (payload));
}
RTEST_END;

static const struct {
  ruint8 ext[7];
  ruint8 size;
  RTLSAlertType alert;
} r_test_tls_bad_record_limits[] = {
  { { 0x00, 0x1c, 0x00, 0x02, 0x00, 0x3f }, 6, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER },
  { { 0x00, 0x1c, 0x00, 0x02, 0x00, 0x00 }, 6, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER },
  { { 0x00, 0x1c, 0x00, 0x01, 0x40 }, 5, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { { 0x00, 0x1c, 0x00, 0x03, 0x00, 0x40, 0x00 }, 7, R_TLS_ALERT_TYPE_DECODE_ERROR },
};

/* A server can't ask for less than 64 (RFC 8449, section 4). */
RTEST_LOOP_F (rtlsclient, record_size_limit_from_server_invalid, RTEST_FAST, 0, R_N_ELEMENTS (r_test_stream_versions) * R_N_ELEMENTS (r_test_tls_bad_record_limits))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_stream_versions);
  const ruint8 * ext = r_test_tls_bad_record_limits[left].ext;
  ruint8 size = r_test_tls_bad_record_limits[left].size;
  RTestTls13Peer peer;
  RBuffer * buf;

  r_assert_cmpint (r_tls_client_set_record_size_limit (fixture->client, 64), ==, R_TLS_ERROR_OK);
  if (version == R_TLS_VERSION_TLS_1_3) {
    buf = r_test_tls13_peer_start (fixture, &peer, version);
    peer.ee = ext;
    peer.eesize = size;
    r_test_tls13_peer_answer (fixture, &peer, buf);
    r_test_tls13_peer_clear (&peer);
    r_buffer_unref (buf);
  } else {
    ruint8 rec[512];
    rsize recsize;

    r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
    r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version), ==, R_TLS_ERROR_OK);
    r_assert_cmpptr ((buf = r_queue_pop (&fixture->cli_out)), !=, NULL);
    r_test_tls_deliver_buffer (fixture, TRUE, buf);
    r_buffer_unref (buf);
    r_assert_cmpptr ((buf = r_queue_pop (&fixture->srv_out)), !=, NULL);
    r_assert_cmpuint ((recsize = r_buffer_extract (buf, 0, rec, -1)), <=, sizeof (rec) - size);
    r_buffer_unref (buf);
    r_test_tls_deliver (fixture, FALSE, rec, r_test_tls_server_hello_add_ext (rec, recsize, ext, size));
  }

  r_assert (fixture->cli_error);
  r_assert_cmpint (fixture->cli_alert, ==, r_test_tls_bad_record_limits[left].alert);
}
RTEST_END;

#define R_TEST_TLS_EXT_UNKNOWN      0xfafa

/* Give an extension of a hello another type, which takes it away. */
static void
r_test_tls_hello_rename_ext (RBuffer * ch, ruint16 from, ruint16 to)
{
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHelloMsg hello;
  RTLSHelloExt ext;
  RTLSError err;
  rsize offset;

  r_assert_cmpint (r_tls_parser_init_buffer (&parser, ch), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &hello), ==, R_TLS_ERROR_OK);
  for (err = r_tls_hello_msg_extension_first (&hello, &ext); err == R_TLS_ERROR_OK && ext.type != from;
      err = r_tls_hello_msg_extension_next (&hello, &ext));
  r_assert_cmpint (err, ==, R_TLS_ERROR_OK);
  offset = r_buffer_get_size (ch) - parser.fragment.size +
      (rsize) (ext.start - (const ruint8 *) parser.fragment.data);
  r_tls_parser_clear (&parser);

  r_assert (r_buffer_map (ch, &info, R_MEM_MAP_WRITE));
  r_store_be16 (info.data + offset, to);
  r_assert (r_buffer_unmap (ch, &info));
}

static const ruint16 r_test_tls13_missing_exts[][2] = {
  { R_TLS_EXT_TYPE_SIGNATURE_ALGORITHMS, R_TLS_EXT_TYPE_SIGNATURE_ALGORITHMS },
  { R_TLS_EXT_TYPE_SUPPORTED_GROUPS, R_TLS_EXT_TYPE_SUPPORTED_GROUPS },
  { R_TLS_EXT_TYPE_KEY_SHARE, R_TLS_EXT_TYPE_KEY_SHARE },
  { R_TLS_EXT_TYPE_SUPPORTED_GROUPS, R_TLS_EXT_TYPE_KEY_SHARE },
};

typedef enum {
  R_TEST_TLS13_NO_PSK,
  R_TEST_TLS13_PSK,
  R_TEST_TLS13_PSK_NO_MODES,
} RTestTls13PskOffer;
static const RTestTls13PskOffer r_test_tls13_psk_offers[] = { R_TEST_TLS13_NO_PSK, R_TEST_TLS13_PSK, R_TEST_TLS13_PSK_NO_MODES };

/* A ClientHello for 1.3 lacks an extension that it has to have (RFC 8446, 9.2), be it the
 * first or the second one. A pre_shared_key that isn't taken makes no difference to that,
 * except that both of the extensions for the key exchange can be left out then. It has to
 * have psk_key_exchange_modes with it. */
RTEST_LOOP_F (rtlsclient, tls13_client_hello_missing_extension, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_on_off) * R_N_ELEMENTS (r_test_tls13_psk_offers) * R_N_ELEMENTS (r_test_tls13_missing_exts))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  rboolean retry = R_TEST_PICK (&left, r_test_on_off);
  RTestTls13PskOffer psk = R_TEST_PICK (&left, r_test_tls13_psk_offers);
  const ruint16 * missing = r_test_tls13_missing_exts[left];
  RBuffer * ch;

  r_assert_cmpint (r_tls_client_request_sct (fixture->client, TRUE), ==, R_TLS_ERROR_OK);
  if (retry) {
    r_assert_cmpint (r_tls_server_set_key_share_group (fixture->server,
          R_TLS_SUPPORTED_GROUP_SECP384R1), ==, R_TLS_ERROR_OK);
  }
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((ch = r_queue_pop (&fixture->cli_out)), !=, NULL);
  if (retry) {
    r_tls_server_incoming_data (fixture->server, ch);
    r_buffer_unref (ch);
    r_assert_cmpptr ((ch = r_queue_pop (&fixture->srv_out)), !=, NULL);
    r_tls_client_incoming_data (fixture->client, ch);
    r_buffer_unref (ch);
    r_assert (!fixture->srv_error && !fixture->cli_error);
    r_assert_cmpptr ((ch = r_queue_pop (&fixture->cli_out)), !=, NULL);
  }
  r_test_tls_hello_rename_ext (ch, missing[0], R_TEST_TLS_EXT_UNKNOWN);
  if (missing[1] != missing[0])
    r_test_tls_hello_rename_ext (ch, missing[1], R_TEST_TLS_EXT_UNKNOWN);
  if (psk != R_TEST_TLS13_NO_PSK)
    r_test_tls_hello_rename_ext (ch, R_TLS_EXT_TYPE_PSK_KEY_EXCHANGE_MODES, R_TLS_EXT_TYPE_PRE_SHARED_KEY);
  if (psk == R_TEST_TLS13_PSK)
    r_test_tls_hello_rename_ext (ch, R_TLS_EXT_TYPE_SIGNED_CERTIFICATE_TIMESTAMP, R_TLS_EXT_TYPE_PSK_KEY_EXCHANGE_MODES);
  r_tls_server_incoming_data (fixture->server, ch);
  r_buffer_unref (ch);

  r_assert (fixture->srv_error);
  r_assert_cmpint (fixture->srv_alert, ==, psk == R_TEST_TLS13_PSK && missing[1] != missing[0] ?
      R_TLS_ALERT_TYPE_HANDSHAKE_FAILURE : R_TLS_ALERT_TYPE_MISSING_EXTENSION);
}
RTEST_END;

static const ruint16 r_test_tls13_missing_retry_exts[] = {
  R_TLS_EXT_TYPE_SUPPORTED_VERSIONS,
  R_TLS_EXT_TYPE_COOKIE,
};

/* A second ClientHello has to be for 1.3 too, and to have the cookie. */
RTEST_LOOP_F (rtlsclient, tls13_retry_missing_extension, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls13_missing_retry_exts))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  RBuffer * ch, * hrr;

  r_assert_cmpint (r_tls_server_set_key_share_group (fixture->server, R_TLS_SUPPORTED_GROUP_SECP384R1), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((ch = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_tls_server_incoming_data (fixture->server, ch);
  r_buffer_unref (ch);
  r_assert_cmpptr ((hrr = r_queue_pop (&fixture->srv_out)), !=, NULL);
  r_tls_client_incoming_data (fixture->client, hrr);
  r_buffer_unref (hrr);
  r_assert_cmpptr ((ch = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_test_tls_hello_rename_ext (ch, r_test_tls13_missing_retry_exts[left], R_TEST_TLS_EXT_UNKNOWN);
  r_tls_server_incoming_data (fixture->server, ch);
  r_buffer_unref (ch);

  r_assert (fixture->srv_error);
  r_assert_cmpint (fixture->srv_alert, ==, R_TLS_ALERT_TYPE_MISSING_EXTENSION);
}
RTEST_END;

/* What the client has had from the server when it gets a CertificateRequest. */
static const struct {
  rboolean hello, finished;
  ruint8 request[8];
  rsize size;
} r_test_tls13_missing_from_server[] = {
  { FALSE, FALSE, { 0 }, 0 },       /* the ServerHello has no key_share */
  { TRUE, FALSE, { 0x00, 0x00, 0x04, 0xfa, 0xfa, 0x00, 0x00 }, 7 },
  { TRUE, TRUE, { 0x01, 0x17, 0x00, 0x04, 0xfa, 0xfa, 0x00, 0x00 }, 8 },
};

/* A ServerHello has a key_share, and a CertificateRequest has signature_algorithms. */
RTEST_LOOP_F (rtlsclient, tls13_server_message_missing_extension, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls13_missing_from_server))
{
  static const ruint8 random[R_TLS_HELLO_RANDOM_BYTES] = { 0x17 };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  RTestTls13Peer peer;
  RBuffer * ch;

  r_assert_cmpint (r_tls_client_set_post_handshake_auth (fixture->client, TRUE), ==, R_TLS_ERROR_OK);
  ch = r_test_tls13_peer_start (fixture, &peer, version);
  if (r_test_tls13_missing_from_server[left].hello) {
    r_test_tls13_peer_answer (fixture, &peer, ch);
    if (r_test_tls13_missing_from_server[left].finished)
      r_test_tls13_peer_finish (fixture, &peer);
    r_test_tls13_peer_send (fixture, &peer, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST,
        r_test_tls13_missing_from_server[left].request, r_test_tls13_missing_from_server[left].size);
  } else {
    r_test_tls13_peer_send_hello (fixture, &peer, random, NULL, 0);
  }

  r_assert (fixture->cli_error);
  r_assert_cmpint (fixture->cli_alert, ==, R_TLS_ALERT_TYPE_MISSING_EXTENSION);
  r_buffer_unref (ch);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* Complete a handshake with the fixture's server or client, and go over to the keys for data. */
static void
r_test_tls13_peer_open (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTestTls13Peer * peer, RTLSVersion version, rboolean server)
{
  if (server) {
    r_test_tls13_peer_connect (fixture, peer, version);
    r_test_tls13_peer_done (fixture, peer);
  } else {
    RBuffer * ch = r_test_tls13_peer_start (fixture, peer, version);
    r_test_tls13_peer_answer (fixture, peer, ch);
    r_test_tls13_peer_finish (fixture, peer);
    r_buffer_unref (ch);
  }
}

/* Open the next record in the queue. */
static RTLSHandshakeType
r_test_tls13_peer_next (RTestTls13Peer * peer, RQueue * q, RTLS13RecordKeys * wk, RTLSParser * parser)
{
  RBuffer * buf;
  RTLSHandshakeType type;

  r_assert_cmpptr ((buf = r_queue_pop (q)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (parser, buf), ==, R_TLS_ERROR_OK);
  r_buffer_unref (buf);
  if (r_tls_version_is_dtls (peer->version))
    r_assert_cmpint (r_dtls_parser_unprotect13 (parser, wk), ==, R_TLS_ERROR_OK);
  else
    r_assert_cmpint (r_tls_parser_unprotect13 (parser, wk->cipher, wk->iv, wk->ivlen, wk->seq), ==, R_TLS_ERROR_OK);
  wk->seq++;
  r_assert_cmpint (r_tls_parser_parse_handshake_peek_type (parser, &type), ==, R_TLS_ERROR_OK);
  return type;
}

/* Acknowledge @count records of an epoch from @first on. */
static void
r_test_tls13_peer_send_ack (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture,
    RTestTls13Peer * peer, ruint64 epoch, rsize first, rsize count)
{
  RDtls13RecordNumber nums[8];
  ruint8 body[sizeof (ruint16) + R_N_ELEMENTS (nums) * 16];
  rsize i, size;

  r_assert_cmpuint (count, <=, R_N_ELEMENTS (nums));
  for (i = 0; i < count; i++) {
    nums[i].epoch = epoch;
    nums[i].seq = first + i;
  }
  r_assert_cmpint (r_dtls13_write_ack (body, sizeof (body), &size, nums, count), ==, R_TLS_ERROR_OK);
  r_test_tls13_peer_send_content (fixture, peer, R_TLS_CONTENT_TYPE_ACK, body, size);
}

/* What the server has for a client whose Finished it doesn't acknowledge, and whether that
 * shows that it got it. */
static const struct { RTLSContentType content; ruint8 data[5]; rsize size; rboolean shows; } r_test_dtls13_served[] = {
  { R_TLS_CONTENT_TYPE_ACK, { 0, 0 }, 2, FALSE },
  { R_TLS_CONTENT_TYPE_APPLICATION_DATA, { 'x' }, 1, TRUE },
};

/* A server that can't read all of the client's flight can still have an ACK for the rest, and
 * gives up on the handshake in the end. A client that takes the ACK for a sign that there is a
 * session would keep one that isn't there. */
RTEST_LOOP_F (rtlsclient, dtls13_unacknowledged_finished, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls13_served))
{
  RTestTls13Peer peer;
  rboolean shows = r_test_dtls13_served[__i].shows;
  rsize i;

  r_test_tls13_peer_open (fixture, &peer, R_TLS_VERSION_DTLS_1_3, FALSE);
  r_assert (fixture->cli_hs_done);
  r_test_tls13_peer_send_content (fixture, &peer, r_test_dtls13_served[__i].content,
      r_test_dtls13_served[__i].data, r_test_dtls13_served[__i].size);
  r_assert_cmpuint (r_queue_size (&fixture->cli_app), ==, shows);
  for (i = 0; i < 20 && !fixture->cli_error; i++)
    r_test_tls_wait (fixture, 70 * R_SECOND);
  r_assert_cmpint (fixture->cli_error, ==, !shows);
  r_assert_cmpint (r_tls_client_get_timed_out (fixture->client), ==, !shows);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* Once all of its flight has been acknowledged, what the server doesn't acknowledge after that
 * has no part in it. */
RTEST_F (rtlsclient, dtls13_unacknowledged_key_update, RTEST_FAST)
{
  RTestTls13Peer peer;

  r_test_tls13_peer_open (fixture, &peer, R_TLS_VERSION_DTLS_1_3, FALSE);
  r_test_tls13_peer_send_ack (fixture, &peer, 2, 0, 8);
  r_assert (r_tls_client_key_update (fixture->client, FALSE));
  r_test_dtls13_outage (fixture, FALSE);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* An end that has had a fatal alert has nothing more to say. */
RTEST_LOOP_F (rtlsclient, dtls13_no_ack_after_error, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends))
{
  static const ruint8 bad[] = { 2 }, ku[] = { R_TLS_KEY_UPDATE_NOT_REQUESTED };
  rboolean server = r_test_tls_ends[__i];
  RQueue * out = server ? &fixture->srv_out : &fixture->cli_out;
  RTestTls13Peer peer;

  r_test_tls13_peer_open (fixture, &peer, R_TLS_VERSION_DTLS_1_3, server);
  r_test_tls13_peer_send (fixture, &peer, R_TLS_HANDSHAKE_TYPE_KEY_UPDATE, bad, sizeof (bad));
  r_assert (server ? fixture->srv_error : fixture->cli_error);
  r_queue_clear (out, r_buffer_unref);
  r_test_tls13_peer_send (fixture, &peer, R_TLS_HANDSHAKE_TYPE_KEY_UPDATE, ku, sizeof (ku));
  r_assert (r_queue_is_empty (out));
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

static const ruint64 r_test_dtls13_losses[] = { 0x7fff, 0x8000, 0x8001, 0x10000, 0x18000, 0x50000, 0x7fffff };

/* If more than half of what 16 bits can tell apart are lost in a row, some of those after that
 * can't be read, but not all of them for good. */
RTEST_LOOP_F (rtlsclient, dtls13_long_loss, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends) * R_N_ELEMENTS (r_test_dtls13_losses))
{
  static const ruint8 data[] = { 'x' };
  rsize left = __i;
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  ruint64 lost = r_test_dtls13_losses[left], more = (lost + 0x8000) / 0x10000;
  RQueue * app = server ? &fixture->srv_app : &fixture->cli_app;
  RTestTls13Peer peer;
  rsize i, j;

  r_test_tls13_peer_open (fixture, &peer, R_TLS_VERSION_DTLS_1_3, server);
  r_test_tls13_peer_send_content (fixture, &peer, R_TLS_CONTENT_TYPE_APPLICATION_DATA, data, sizeof (data));
  r_test_tls_assert_appdata (app, data, sizeof (data));
  for (i = 0; i < 3; i++) {
    peer.wk.seq += lost;
    for (j = 0; j <= more && r_queue_is_empty (app); j++)
      r_test_tls13_peer_send_content (fixture, &peer, R_TLS_CONTENT_TYPE_APPLICATION_DATA, data, sizeof (data));
    r_test_tls_assert_appdata (app, data, sizeof (data));
    r_test_tls13_peer_send_content (fixture, &peer, R_TLS_CONTENT_TYPE_APPLICATION_DATA, data, sizeof (data));
    r_test_tls_assert_appdata (app, data, sizeof (data));
  }
  r_assert (!fixture->srv_error && !fixture->cli_error);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* A record that overtakes the KeyUpdate ahead of it waits for that. The header has only the
 * lowest two bits of the epoch, and with the third KeyUpdate they are those of the handshake
 * again, which the server has keys for longer than for others. */
RTEST_LOOP_F (rtlsclient, dtls13_data_overtakes_key_update, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends))
{
  static const ruint8 data[] = { 'x' }, ku[] = { R_TLS_KEY_UPDATE_NOT_REQUESTED };
  rboolean server = r_test_tls_ends[__i];
  RQueue * app = server ? &fixture->srv_app : &fixture->cli_app;
  RTestTls13Peer peer;
  RTLS13RecordKeys old, next;
  ruint8 * secret;
  ruint16 epoch;

  r_test_tls13_peer_open (fixture, &peer, R_TLS_VERSION_DTLS_1_3, server);
  secret = server ? peer.sched.cap : peer.sched.sap;
  for (epoch = 4; epoch < 12; epoch++) {
    old = peer.wk;
    r_crypto_cipher_ref (old.cipher);
    r_assert (r_tls13_traffic_update_full (R_MSG_DIGEST_TYPE_SHA256, peer.version, secret, secret));
    r_test_tls13_peer_set_key (&peer, secret, epoch);
    r_test_tls13_peer_send_content (fixture, &peer, R_TLS_CONTENT_TYPE_APPLICATION_DATA, data, sizeof (data));
    r_assert (r_queue_is_empty (app));

    next = peer.wk;
    peer.wk = old;
    r_test_tls13_peer_send (fixture, &peer, R_TLS_HANDSHAKE_TYPE_KEY_UPDATE, ku, sizeof (ku));
    r_test_tls_assert_appdata (app, data, sizeof (data));
    peer.wk = next;
    r_crypto_cipher_unref (old.cipher);
  }
  r_assert (!fixture->srv_error && !fixture->cli_error);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* What is late from the handshake can be larger than the limit for records, which not every
 * end knows, or keeps to, at the time. */
RTEST_LOOP_F (rtlsclient, dtls13_late_record_over_limit, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends))
{
  static const ruint8 ee[] = { 0x00, 0x1c, 0x00, 0x02, 0x40, 0x01 };    /* record_size_limit */
  static const ruint8 body[200] = { 0 };
  rboolean server = r_test_tls_ends[__i];
  RTestTls13Peer peer;
  RBuffer * ch;

  r_assert_cmpint (r_tls_client_set_record_size_limit (fixture->client, 100), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_record_size_limit (fixture->server, 100), ==, R_TLS_ERROR_OK);
  if (server) {
    r_test_tls13_peer_open (fixture, &peer, R_TLS_VERSION_DTLS_1_3, TRUE);
  } else {
    ch = r_test_tls13_peer_start (fixture, &peer, R_TLS_VERSION_DTLS_1_3);
    peer.ee = ee;
    peer.eesize = sizeof (ee);
    r_test_tls13_peer_answer (fixture, &peer, ch);
    r_test_tls13_peer_finish (fixture, &peer);
    r_buffer_unref (ch);
  }

  r_test_tls13_peer_set_key (&peer, server ? peer.sched.chs : peer.sched.shs, 2);
  peer.wk.seq = 32;
  peer.msgseq = 1;
  r_test_tls13_peer_send (fixture, &peer, R_TLS_HANDSHAKE_TYPE_CERTIFICATE, body, sizeof (body));
  r_assert (!fixture->cli_error && !fixture->srv_error);

  r_test_tls13_peer_set_key (&peer, server ? peer.sched.cap : peer.sched.sap, 3);
  peer.wk.seq = 32;
  r_test_tls13_peer_send_content (fixture, &peer, R_TLS_CONTENT_TYPE_APPLICATION_DATA, body, sizeof (body));
  r_assert (server ? fixture->srv_error : fixture->cli_error);
  r_assert_cmpint (server ? fixture->srv_alert : fixture->cli_alert, ==, R_TLS_ALERT_TYPE_RECORD_OVERFLOW);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* An ACK is for the record with that number in that epoch, and no other (RFC 9147 7). It is
 * the Finished of the client here, and a KeyUpdate of the server. */
RTEST_LOOP_F (rtlsclient, dtls13_ack_epoch, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends))
{
  rboolean server = r_test_tls_ends[__i];
  RQueue * q = server ? &fixture->srv_out : &fixture->cli_out;
  ruint64 epoch = server ? 3 : 2, i;
  RTestTls13Peer peer;

  r_test_tls13_peer_open (fixture, &peer, R_TLS_VERSION_DTLS_1_3, server);
  if (server)
    r_assert (r_tls_server_key_update (fixture->server, FALSE));
  for (i = 0; i <= 4; i++) {
    if (i != epoch)
      r_test_tls13_peer_send_ack (fixture, &peer, i, 0, 8);
  }
  r_test_tls13_peer_send_ack (fixture, &peer, (RUINT64_CONSTANT (1) << 32) | epoch, 0, 8);
  r_queue_clear (q, r_buffer_unref);
  r_test_tls_wait (fixture, 2 * R_SECOND);
  r_assert_cmpuint (r_queue_size (q), ==, 1);

  r_test_tls13_peer_send_ack (fixture, &peer, epoch, 0, 8);
  r_queue_clear (q, r_buffer_unref);
  r_test_tls_wait (fixture, 70 * R_SECOND);
  r_assert_cmpuint (r_queue_size (q), ==, 0);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

static const ruint16 r_test_dtls13_ack_frags[] = { 0, 400 };    /* room for a whole hello */

/* The records come with falling numbers and then rising ones, and none of them is what comes
 * next. The numbers in an ACK rise (RFC 9147 7), with the latest among them, and it is
 * not larger than a fragment can be. */
RTEST_LOOP_F (rtlsclient, dtls13_ack_numbers, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends) * R_N_ELEMENTS (r_test_dtls13_ack_frags))
{
  static const ruint8 body[4] = { 0 };
  rsize left = __i, i, j, count, had = 0;
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  ruint16 frag = r_test_dtls13_ack_frags[left];
  rsize max = frag > 0 ? (frag + R_DTLS_HS_HDR_SIZE - sizeof (ruint16)) / 16 : 64;
  RQueue * q = server ? &fixture->srv_out : &fixture->cli_out;
  RTestTls13Peer peer, other;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RDtls13RecordNumber nums[96];
  RBuffer * buf;
  ruint16 msgseq;
  ruint64 seq;

  r_assert_cmpint (r_tls_client_set_dtls_handshake_fragment (fixture->client, frag), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_dtls_handshake_fragment (fixture->server, frag), ==, R_TLS_ERROR_OK);
  if (server) {
    r_test_tls13_peer_connect (fixture, &peer, R_TLS_VERSION_DTLS_1_3);
  } else {
    buf = r_test_tls13_peer_start (fixture, &peer, R_TLS_VERSION_DTLS_1_3);
    r_test_tls13_peer_answer (fixture, &peer, buf);
    r_buffer_unref (buf);
    had = 2;                                /* the ServerHello and EncryptedExtensions */
  }
  r_queue_clear (q, r_buffer_unref);
  r_memclear (&other, sizeof (other));
  other.version = R_TLS_VERSION_DTLS_1_3;
  if (server) {
    ruint8 th[32];
    r_assert (r_msg_digest_get_data (peer.md, th, sizeof (th), NULL));
    r_assert (r_tls13_schedule_master (&peer.sched, th));
  }
  r_test_tls13_peer_set_key (&other, server ? peer.sched.sap : peer.sched.chs, server ? 3 : 2);
  msgseq = peer.msgseq;

  for (i = 0; i < 80; i++) {
    seq = i < 4 ? 8 - i : 8 + i;
    peer.wk.seq = seq;
    peer.msgseq = msgseq + 1;
    r_test_tls13_peer_send (fixture, &peer, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_VERIFY, body, sizeof (body));

    r_assert_cmpuint (r_queue_size (q), ==, 1);
    r_assert_cmpptr ((buf = r_queue_pop (q)), !=, NULL);
    r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
    r_buffer_unref (buf);
    r_assert_cmpint (r_dtls_parser_unprotect13 (&parser, &other.wk), ==, R_TLS_ERROR_OK);
    other.wk.seq = parser.seqno + 1;
    r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_ACK);
    count = R_N_ELEMENTS (nums);
    r_assert_cmpint (r_dtls13_parse_ack (parser.fragment.data, parser.fragment.size, nums, &count), ==, R_TLS_ERROR_OK);
    r_tls_parser_clear (&parser);

    r_assert_cmpuint (count, ==, MIN (had + i + 1, max));
    for (j = 0; j < count; j++) {
      r_assert_cmpuint (nums[j].epoch, ==, !server && j == 0 && had + i < max ? 0 : 2);
      r_assert (j == 0 || nums[j].epoch > nums[j - 1].epoch || nums[j].seq > nums[j - 1].seq);
    }
    for (j = 0; j < count && nums[j].seq != seq; j++);
    r_assert_cmpuint (j, <, count);
  }
  r_crypto_cipher_unref (other.wk.cipher);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* What an ACK leaves of the server's EncryptedExtensions, Certificate, CertificateVerify and
 * Finished is sent again right away if it went out ahead of what is acknowledged. The rest
 * is given as long as the ACK took, but no less than a client waits before it sends one. */
static const struct { ruint msecs; rsize first, count, resent; } r_test_dtls13_acks[][9] = {
  { { 0, 1, 1, 1 }, { 0, 3, 1, 1 }, { 0, 4, 1, 0 }, { 0, 5, 1, 0 }, { 70000, 0, 0, 0 } },
  { { 0, 100, 1, 0 }, { 100, 101, 1, 0 }, { 149, 0, 0, 0 }, { 1, 0, 0, 4 }, { 0, 4, 4, 0 }, { 70000, 0, 0, 0 } },
  { { 0, 1, 1, 1 }, { 0, 1, 1, 0 }, { 0, 2, 1, 0 }, { 249, 0, 0, 0 }, { 1, 0, 0, 2 },
    { 0, 3, 1, 0 }, { 250, 0, 0, 1 }, { 0, 0, 1, 0 }, { 70000, 0, 0, 0 } },
  { { 600, 0, 1, 0 }, { 599, 0, 0, 0 }, { 1, 0, 0, 3 }, { 1999, 0, 0, 0 }, { 1, 0, 0, 3 },
    { 0, 1, 3, 0 }, { 70000, 0, 0, 0 } },
  { { 300, 0, 1, 0 }, { 290, 1, 1, 0 }, { 580, 2, 1, 0 }, { 999, 0, 0, 0 }, { 1, 0, 0, 1 },
    { 0, 3, 1, 0 }, { 70000, 0, 0, 0 } },
};

RTEST_LOOP_F (rtlsclient, dtls13_ack_shows_loss, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls13_acks))
{
  RTestTls13Peer peer;
  rsize i;

  r_test_tls13_peer_connect (fixture, &peer, R_TLS_VERSION_DTLS_1_3);
  for (i = 0; i < R_N_ELEMENTS (r_test_dtls13_acks[__i]); i++) {
    r_test_tls_wait (fixture, r_test_dtls13_acks[__i][i].msecs * R_MSECOND);
    if (r_test_dtls13_acks[__i][i].count > 0)
      r_test_tls13_peer_send_ack (fixture, &peer, 2, r_test_dtls13_acks[__i][i].first, r_test_dtls13_acks[__i][i].count);
    r_assert_cmpuint (r_queue_size (&fixture->srv_out), ==, r_test_dtls13_acks[__i][i].resent);
    r_queue_clear (&fixture->srv_out, r_buffer_unref);
  }
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* A record that has been sent many times is still known by the number that it had the time
 * before last. */
RTEST_F (rtlsclient, dtls13_ack_after_many_times, RTEST_FAST)
{
  RTestTls13Peer peer;
  rsize i, next = 4;

  r_test_tls13_peer_connect (fixture, &peer, R_TLS_VERSION_DTLS_1_3);
  for (i = 0; i < 12; i++) {
    if (i == 8)
      r_test_tls13_peer_send_ack (fixture, &peer, 2, 0, 1);
    r_test_tls_wait (fixture, 61 * R_SECOND);
    r_assert_cmpuint (r_queue_size (&fixture->srv_out), ==, i < 8 ? 5 : 3);  /* with the ServerHello */
    r_queue_clear (&fixture->srv_out, r_buffer_unref);
    next += i < 8 ? 4 : 3;
  }
  r_test_tls13_peer_send_ack (fixture, &peer, 2, next - 6, 3);
  r_test_tls_wait (fixture, 70 * R_SECOND);
  r_assert (r_queue_is_empty (&fixture->srv_out));
  r_assert (!fixture->srv_error);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* Each request for a certificate after the handshake goes on from the client's Finished,
 * as if there were no other (RFC 8446, section 4.4). */
RTEST_LOOP_F (rtlsclient, tls13_post_handshake_auth_again, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls_ends))
{
  static const RTLSHandshakeType answer[] = { R_TLS_HANDSHAKE_TYPE_CERTIFICATE,
    R_TLS_HANDSHAKE_TYPE_CERTIFICATE_VERIFY, R_TLS_HANDSHAKE_TYPE_FINISHED };
  rsize left = __i, i, size;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  RQueue * q = server ? &fixture->srv_out : &fixture->cli_out;
  RTestTls13Peer peer, other;
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSCertReq13 req;
  ruint8 vd[32];
  const ruint8 * got;
  ruint round;

  r_test_tls_set_client_cert (fixture, testcertpem_ecdsa, testpkpem_ecdsa);
  r_assert_cmpint (r_tls_client_set_post_handshake_auth (fixture->client, TRUE), ==, R_TLS_ERROR_OK);
  r_test_tls13_peer_open (fixture, &peer, version, server);
  r_queue_clear (q, r_buffer_unref);
  r_memclear (&other, sizeof (other));
  other.version = version;
  r_test_tls13_peer_set_key (&other, server ? peer.sched.sap : peer.sched.cap, 3);

  for (round = 0; round < 2; round++) {
    RMsgDigest * handshake = peer.md2;

    peer.md2 = NULL;
    if (server) {
      fixture->srv_ph_auth_called = fixture->srv_ph_auth_ok = FALSE;
      r_assert_cmpint (r_tls_server_request_post_handshake_auth (fixture->server), ==, R_TLS_ERROR_OK);
      r_assert_cmpint (r_test_tls13_peer_next (&peer, q, &other.wk, &parser), ==, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST);
      r_test_tls13_peer_fold (&peer, r_tls_version_is_dtls (version), parser.fragment.data, parser.fragment.size);
      r_assert_cmpint (r_tls_parser_parse_certificate_request13 (&parser, &req), ==, R_TLS_ERROR_OK);
      r_test_tls13_peer_send_certificate (fixture, &peer, testcertpem_ecdsa, req.context, req.contextlen);
      r_tls_parser_clear (&parser);
      r_test_tls13_peer_send_certificate_verify (fixture, &peer, testpkpem_ecdsa, R_TLS_SIGN_SCHEME_ECDSA_SECP256R1_SHA256);
      r_test_tls13_peer_verify_data (&peer, peer.sched.cap, vd);
      r_test_tls13_peer_send (fixture, &peer, R_TLS_HANDSHAKE_TYPE_FINISHED, vd, sizeof (vd));
      r_assert (!fixture->srv_error);
      r_assert (fixture->srv_ph_auth_called && fixture->srv_ph_auth_ok);
      r_queue_clear (q, r_buffer_unref);
      other.wk.seq += r_tls_version_is_dtls (version);    /* an ACK */
    } else {
      ruint8 body[] = { 1, (ruint8) round, 0x00, 0x08, 0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03 };

      r_test_tls13_peer_send (fixture, &peer, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST, body, sizeof (body));
      r_assert (!fixture->cli_error);
      for (i = 0; i < R_N_ELEMENTS (answer); i++) {
        r_assert_cmpint (r_test_tls13_peer_next (&peer, q, &other.wk, &parser), ==, answer[i]);
        if (answer[i] == R_TLS_HANDSHAKE_TYPE_FINISHED) {
          r_test_tls13_peer_verify_data (&peer, peer.sched.cap, vd);
          r_assert_cmpint (r_tls_parser_parse_finished (&parser, &got, &size), ==, R_TLS_ERROR_OK);
          r_assert_cmpmemsize (got, size, ==, vd, sizeof (vd));
        }
        r_test_tls13_peer_fold (&peer, r_tls_version_is_dtls (version), parser.fragment.data, parser.fragment.size);
        r_tls_parser_clear (&parser);
      }
      r_assert (r_queue_is_empty (q));
    }
    r_msg_digest_free (peer.md);
    peer.md = handshake;
  }

  r_crypto_cipher_unref (other.wk.cipher);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* A server that doesn't acknowledge the answers gets no more of them, and the request that
 * was left comes again once it does. */
RTEST_F (rtlsclient, dtls13_post_handshake_auth_unacknowledged, RTEST_FAST)
{
  RTestTls13Peer peer;
  ruint8 body[] = { 1, 0, 0x00, 0x08, 0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03 };
  ruint16 msgseq;
  rsize i, count;

  r_assert_cmpint (r_tls_client_set_post_handshake_auth (fixture->client, TRUE), ==, R_TLS_ERROR_OK);
  r_test_tls13_peer_open (fixture, &peer, R_TLS_VERSION_DTLS_1_3, FALSE);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);

  /* An answer is a Certificate and a Finished, each in a record of its own. */
  msgseq = peer.msgseq;
  for (i = 0; i < 50; i++) {
    count = r_queue_size (&fixture->cli_out);
    body[1] = (ruint8) i;
    r_test_tls13_peer_send (fixture, &peer, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST, body, sizeof (body));
    if (r_queue_size (&fixture->cli_out) == count)
      break;
    r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, count + 2);
    msgseq = peer.msgseq;
  }
  r_assert_cmpuint (i, >, 1);
  r_assert_cmpuint (i, <=, 4);
  r_assert (!fixture->cli_error);

  /* A KeyUpdate that isn't acknowledged yet has no part in that. */
  r_assert (r_tls_client_key_update (fixture->client, FALSE));
  r_queue_clear (&fixture->cli_out, r_buffer_unref);
  r_test_tls13_peer_send_ack (fixture, &peer, 2, 0, 8);
  /* It takes all of them to be acknowledged. */
  r_test_tls13_peer_send_ack (fixture, &peer, 3, 0, 2 * i - 1);
  peer.msgseq = msgseq;
  r_test_tls13_peer_send (fixture, &peer, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST, body, sizeof (body));
  r_assert (r_queue_is_empty (&fixture->cli_out));
  r_test_tls13_peer_send_ack (fixture, &peer, 3, 2 * i - 1, 1);
  r_assert (r_queue_is_empty (&fixture->cli_out));
  peer.msgseq = msgseq;
  r_test_tls13_peer_send (fixture, &peer, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST, body, sizeof (body));
  r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, 2);
  r_assert (!fixture->cli_error);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* Once the answers have been given up on, anything from the server has them sent again, or
 * nothing that it asks for would ever be acknowledged. */
RTEST_F (rtlsclient, dtls13_post_handshake_auth_after_outage, RTEST_FAST)
{
  static const ruint8 ku[] = { R_TLS_KEY_UPDATE_NOT_REQUESTED };
  RTestTls13Peer peer;
  ruint8 body[] = { 1, 0, 0x00, 0x08, 0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03 };
  rsize count;

  r_assert_cmpint (r_tls_client_set_post_handshake_auth (fixture->client, TRUE), ==, R_TLS_ERROR_OK);
  r_test_tls13_peer_open (fixture, &peer, R_TLS_VERSION_DTLS_1_3, FALSE);
  r_test_tls13_peer_send_ack (fixture, &peer, 2, 0, 8);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);
  do {
    count = r_queue_size (&fixture->cli_out);
    body[1]++;
    r_test_tls13_peer_send (fixture, &peer, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST, body, sizeof (body));
  } while (r_queue_size (&fixture->cli_out) > count);
  r_test_dtls13_outage (fixture, FALSE);

  peer.msgseq--;        /* the one that wasn't answered isn't there */
  r_test_tls13_peer_send (fixture, &peer, R_TLS_HANDSHAKE_TYPE_KEY_UPDATE, ku, sizeof (ku));
  r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, count);
  r_assert (!fixture->cli_error);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* Too short, too long, and with a value that it can't have. */
static const struct {
  rboolean server;
  RTLSHandshakeType type;
  ruint8 body[12];
  rsize size;
  RTLSAlertType alert;
} r_test_tls13_bad_messages[] = {
  { TRUE, R_TLS_HANDSHAKE_TYPE_KEY_UPDATE, { 0x00 }, 0, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { TRUE, R_TLS_HANDSHAKE_TYPE_KEY_UPDATE, { 0x00, 0x00 }, 2, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { TRUE, R_TLS_HANDSHAKE_TYPE_KEY_UPDATE, { 0x02 }, 1, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER },
  { FALSE, R_TLS_HANDSHAKE_TYPE_KEY_UPDATE, { 0x00 }, 0, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { FALSE, R_TLS_HANDSHAKE_TYPE_KEY_UPDATE, { 0x00, 0x00 }, 2, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { FALSE, R_TLS_HANDSHAKE_TYPE_KEY_UPDATE, { 0x02 }, 1, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER },
  { FALSE, R_TLS_HANDSHAKE_TYPE_NEW_SESSION_TICKET, { 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1 }, 11, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { FALSE, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST, { 0x00, 0x00, 0x04, 0xfa, 0xfa, 0x00, 0x00 }, 7, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER },
  /* More context than there is, and no room for extensions, or none of them. */
  { FALSE, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST, { 0xff }, 1, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { FALSE, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST, { 0x04, 0x17, 0x00, 0x00 }, 4, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { FALSE, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST, { 0x01, 0x17, 0x00 }, 3, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { FALSE, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST, { 0x01, 0x17, 0x00, 0x00 }, 4, R_TLS_ALERT_TYPE_DECODE_ERROR },
  /* Lists of signature schemes: no length, none in it, half of one, and more than there is. */
  { FALSE, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST, { 0x01, 0x17, 0x00, 0x05, 0x00, 0x0d, 0x00, 0x01, 0x00 }, 9, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { FALSE, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST, { 0x01, 0x17, 0x00, 0x06, 0x00, 0x0d, 0x00, 0x02, 0x00, 0x00 }, 10, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { FALSE, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST, { 0x01, 0x17, 0x00, 0x07, 0x00, 0x0d, 0x00, 0x03, 0x00, 0x01, 0x04 }, 11, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { FALSE, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST, { 0x01, 0x17, 0x00, 0x08, 0x00, 0x0d, 0x00, 0x04, 0x00, 0x04, 0x04, 0x03 }, 12, R_TLS_ALERT_TYPE_DECODE_ERROR },
};

RTEST_LOOP_F (rtlsclient, tls13_bad_message_after_handshake, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls13_bad_messages))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  rboolean server = r_test_tls13_bad_messages[left].server;
  RTestTls13Peer peer;

  r_assert_cmpint (r_tls_client_set_post_handshake_auth (fixture->client, TRUE), ==, R_TLS_ERROR_OK);
  r_test_tls13_peer_open (fixture, &peer, version, server);
  r_assert (!fixture->srv_error && !fixture->cli_error);
  r_test_tls13_peer_send (fixture, &peer, r_test_tls13_bad_messages[left].type,
      r_test_tls13_bad_messages[left].body, r_test_tls13_bad_messages[left].size);
  r_assert (server ? fixture->srv_error : fixture->cli_error);
  r_assert_cmpint (server ? fixture->srv_alert : fixture->cli_alert, ==, r_test_tls13_bad_messages[left].alert);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

static const struct {
  ruint8 ext[8];
  ruint16 size;
  RTLSAlertType alert;
} r_test_tls13_bad_ee[] = {
  { { 0xfa, 0xfa, 0x00 }, 3, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { { 0xfa, 0xfa, 0x00, 0x01 }, 4, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { { 0x00, 0x0a, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00 }, 8, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER },
};

RTEST_LOOP_F (rtlsclient, tls13_client_malformed_encrypted_extensions, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls13_bad_ee))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  RTestTls13Peer peer;
  RBuffer * ch = r_test_tls13_peer_start (fixture, &peer, version);

  peer.ee = r_test_tls13_bad_ee[left].ext;
  peer.eesize = r_test_tls13_bad_ee[left].size;
  r_test_tls13_peer_answer (fixture, &peer, ch);
  r_assert (fixture->cli_error);
  r_assert_cmpint (fixture->cli_alert, ==, r_test_tls13_bad_ee[left].alert);
  r_buffer_unref (ch);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

typedef enum {
  R_TEST_TLS13_IN_HRR,
  R_TEST_TLS13_IN_SERVER_HELLO,
  R_TEST_TLS13_IN_ENCRYPTED_EXTENSIONS,
  R_TEST_TLS13_IN_CERTIFICATE,
  R_TEST_TLS13_IN_NEXT_CERTIFICATE,
} RTestTls13In;

static void
r_test_tls_client_ask (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture)
{
  static const rchar * const protos[] = { "h2" };

  r_assert_cmpint (r_tls_client_set_server_name (fixture->client, "example.com"), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_set_alpn_protocols (fixture->client, protos, R_N_ELEMENTS (protos)), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_request_ocsp (fixture->client, TRUE), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_request_sct (fixture->client, TRUE), ==, R_TLS_ERROR_OK);
}

static const struct {
  RTestTls13In in;
  rboolean ask;           /* with r_test_tls_client_ask */
  rsize size;
  ruint8 ext[12];
  RTLSAlertType alert;
} r_test_tls13_bad_exts[] = {
  /* Not in the ClientHello */
  { R_TEST_TLS13_IN_HRR, TRUE, 4, { 0xfa, 0xfa }, R_TLS_ALERT_TYPE_UNSUPPORTED_EXTENSION },
  { R_TEST_TLS13_IN_SERVER_HELLO, TRUE, 4, { 0xfa, 0xfa }, R_TLS_ALERT_TYPE_UNSUPPORTED_EXTENSION },
  { R_TEST_TLS13_IN_ENCRYPTED_EXTENSIONS, TRUE, 4, { 0xfa, 0xfa }, R_TLS_ALERT_TYPE_UNSUPPORTED_EXTENSION },
  { R_TEST_TLS13_IN_CERTIFICATE, TRUE, 4, { 0xfa, 0xfa }, R_TLS_ALERT_TYPE_UNSUPPORTED_EXTENSION },
  { R_TEST_TLS13_IN_NEXT_CERTIFICATE, TRUE, 4, { 0xfa, 0xfa }, R_TLS_ALERT_TYPE_UNSUPPORTED_EXTENSION },
  { R_TEST_TLS13_IN_SERVER_HELLO, TRUE, 6, { 0x00, 0x29, 0x00, 0x02 }, R_TLS_ALERT_TYPE_UNSUPPORTED_EXTENSION },
  { R_TEST_TLS13_IN_SERVER_HELLO, TRUE, 5, { 0x00, 0x36, 0x00, 0x01 }, R_TLS_ALERT_TYPE_UNSUPPORTED_EXTENSION },
  { R_TEST_TLS13_IN_SERVER_HELLO, TRUE, 7, { 0x00, 0x2c, 0x00, 0x03, 0x00, 0x01 }, R_TLS_ALERT_TYPE_UNSUPPORTED_EXTENSION },
  { R_TEST_TLS13_IN_ENCRYPTED_EXTENSIONS, TRUE, 4, { 0x00, 0x2a }, R_TLS_ALERT_TYPE_UNSUPPORTED_EXTENSION },
  { R_TEST_TLS13_IN_ENCRYPTED_EXTENSIONS, TRUE, 6, { 0x00, 0x1c, 0x00, 0x02, 0x40 }, R_TLS_ALERT_TYPE_UNSUPPORTED_EXTENSION },
  { R_TEST_TLS13_IN_ENCRYPTED_EXTENSIONS, FALSE, 9, { 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, 'h', '2' }, R_TLS_ALERT_TYPE_UNSUPPORTED_EXTENSION },
  { R_TEST_TLS13_IN_CERTIFICATE, FALSE, 9, { 0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01 }, R_TLS_ALERT_TYPE_UNSUPPORTED_EXTENSION },
  { R_TEST_TLS13_IN_NEXT_CERTIFICATE, FALSE, 9, { 0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01 }, R_TLS_ALERT_TYPE_UNSUPPORTED_EXTENSION },
  { R_TEST_TLS13_IN_CERTIFICATE, FALSE, 9, { 0x00, 0x12, 0x00, 0x05, 0x00, 0x03, 0x00, 0x01 }, R_TLS_ALERT_TYPE_UNSUPPORTED_EXTENSION },
  /* The place of these is another message */
  { R_TEST_TLS13_IN_HRR, TRUE, 4, { 0x00, 0x00 }, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER },
  { R_TEST_TLS13_IN_SERVER_HELLO, TRUE, 4, { 0x00, 0x00 }, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER },
  { R_TEST_TLS13_IN_ENCRYPTED_EXTENSIONS, TRUE, 4, { 0x00, 0x05 }, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER },
  { R_TEST_TLS13_IN_CERTIFICATE, TRUE, 4, { 0x00, 0x00 }, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER },
  { R_TEST_TLS13_IN_NEXT_CERTIFICATE, TRUE, 4, { 0x00, 0x00 }, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER },
  /* A protocol that isn't in our list */
  { R_TEST_TLS13_IN_ENCRYPTED_EXTENSIONS, TRUE, 9, { 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, 'h', '3' }, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER },
  /* Malformed */
  { R_TEST_TLS13_IN_HRR, TRUE, 8, { 0x00, 0x2c, 0x00, 0x04, 0x00, 0x01 }, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { R_TEST_TLS13_IN_ENCRYPTED_EXTENSIONS, TRUE, 5, { 0x00, 0x00, 0x00, 0x01 }, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { R_TEST_TLS13_IN_ENCRYPTED_EXTENSIONS, TRUE, 4, { 0x00, 0x10 }, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { R_TEST_TLS13_IN_ENCRYPTED_EXTENSIONS, TRUE, 7, { 0x00, 0x10, 0x00, 0x03, 0x00, 0x01 }, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { R_TEST_TLS13_IN_ENCRYPTED_EXTENSIONS, TRUE, 9, { 0x00, 0x10, 0x00, 0x05, 0x00, 0x04, 0x02, 'h', '2' }, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { R_TEST_TLS13_IN_ENCRYPTED_EXTENSIONS, TRUE, 12, { 0x00, 0x10, 0x00, 0x08, 0x00, 0x06, 0x02, 'h', '2', 0x02, 'h', '3' }, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { R_TEST_TLS13_IN_CERTIFICATE, TRUE, 4, { 0x00, 0x05 }, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { R_TEST_TLS13_IN_CERTIFICATE, TRUE, 8, { 0x00, 0x05, 0x00, 0x04, 0x01 }, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { R_TEST_TLS13_IN_CERTIFICATE, TRUE, 9, { 0x00, 0x05, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01 }, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { R_TEST_TLS13_IN_CERTIFICATE, TRUE, 9, { 0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x02 }, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { R_TEST_TLS13_IN_CERTIFICATE, TRUE, 4, { 0x00, 0x12 }, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { R_TEST_TLS13_IN_CERTIFICATE, TRUE, 6, { 0x00, 0x12, 0x00, 0x02 }, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { R_TEST_TLS13_IN_CERTIFICATE, TRUE, 9, { 0x00, 0x12, 0x00, 0x05, 0x00, 0x04, 0x00, 0x01 }, R_TLS_ALERT_TYPE_DECODE_ERROR },
};

/* A server only answers what the ClientHello has, and each answer in the message that is
 * for it (RFC 8446 4.2). */
RTEST_LOOP_F (rtlsclient, tls13_client_bad_answer_extension, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls13_bad_exts))
{
  static const ruint8 random[R_TLS_HELLO_RANDOM_BYTES] = { 0x17 };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  const ruint8 * ext = r_test_tls13_bad_exts[left].ext;
  rsize size = r_test_tls13_bad_exts[left].size;
  ruint8 tail[3 + 1 + 2 + sizeof (r_test_tls13_bad_exts[0].ext)] = { 0x00, 0x00, 0x01, 0x30 };
  RTestTls13Peer peer;
  RBuffer * ch;

  if (r_test_tls13_bad_exts[left].ask)
    r_test_tls_client_ask (fixture);
  ch = r_test_tls13_peer_start (fixture, &peer, version);

  switch (r_test_tls13_bad_exts[left].in) {
    case R_TEST_TLS13_IN_HRR:
      r_test_tls13_peer_send_hrr (fixture, &peer, ch, ext, size);
      break;
    case R_TEST_TLS13_IN_SERVER_HELLO:
      r_test_tls13_peer_send_hello (fixture, &peer, random, ext, size);
      break;
    case R_TEST_TLS13_IN_ENCRYPTED_EXTENSIONS:
      peer.ee = ext;
      peer.eesize = (ruint16) size;
      r_test_tls13_peer_answer (fixture, &peer, ch);
      break;
    case R_TEST_TLS13_IN_CERTIFICATE:
      peer.certext = ext;
      peer.certextsize = (ruint16) size;
      break;
    case R_TEST_TLS13_IN_NEXT_CERTIFICATE:
      r_store_be16 (tail + 4, (ruint16) size);
      r_memcpy (tail + 6, ext, size);
      peer.certtail = tail;
      peer.certtailsize = 6 + size;
      break;
  }
  if (r_test_tls13_bad_exts[left].in >= R_TEST_TLS13_IN_CERTIFICATE) {
    r_test_tls13_peer_answer (fixture, &peer, ch);
    r_assert (!fixture->cli_error);
    r_test_tls13_peer_send_certificate (fixture, &peer, testcertpem_ecdsa, NULL, 0);
  }

  r_assert (fixture->cli_error);
  r_assert_cmpint (fixture->cli_alert, ==, r_test_tls13_bad_exts[left].alert);
  r_buffer_unref (ch);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* A client's certificate can't have extensions either, for the CertificateRequest has none
 * to answer (RFC 8446 4.4.2). */
RTEST_LOOP_F (rtlsclient, tls13_server_certificate_extension, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_on_off))
{
  static const ruint8 tail[] = { 0x00, 0x00, 0x01, 0x30, 0x00, 0x04, 0xfa, 0xfa, 0x00, 0x00 };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  RTestTls13Peer peer;

  r_assert_cmpint (r_tls_server_set_client_cert_mode (fixture->server, R_TLS_CLIENT_CERT_MODE_REQUEST),
      ==, R_TLS_ERROR_OK);
  r_test_tls13_peer_connect (fixture, &peer, version);
  if (r_test_on_off[left]) {
    peer.certext = tail + 6;
    peer.certextsize = 4;
  } else {
    peer.certtail = tail;
    peer.certtailsize = sizeof (tail);
  }
  r_test_tls13_peer_send_certificate (fixture, &peer, testcertpem_ecdsa, NULL, 0);
  r_assert (fixture->srv_error);
  r_assert_cmpint (fixture->srv_alert, ==, R_TLS_ALERT_TYPE_UNSUPPORTED_EXTENSION);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

static const struct {
  rboolean ask;
  rsize size;
  ruint8 ext[12];
  RTLSAlertType alert;
} r_test_tls12_bad_exts[] = {
  { TRUE, 4, { 0xfa, 0xfa }, R_TLS_ALERT_TYPE_UNSUPPORTED_EXTENSION },
  { TRUE, 4, { 0x00, 0x23 }, R_TLS_ALERT_TYPE_UNSUPPORTED_EXTENSION },
  { TRUE, 6, { 0x00, 0x1c, 0x00, 0x02, 0x40 }, R_TLS_ALERT_TYPE_UNSUPPORTED_EXTENSION },
  { FALSE, 4, { 0x00, 0x05 }, R_TLS_ALERT_TYPE_UNSUPPORTED_EXTENSION },
  { FALSE, 8, { 0x00, 0x12, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00 }, R_TLS_ALERT_TYPE_UNSUPPORTED_EXTENSION },
  { TRUE, 8, { 0x00, 0x12, 0x00, 0x04, 0x00, 0x03, 0x00, 0x00 }, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { TRUE, 6, { 0x00, 0x12, 0x00, 0x02 }, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { TRUE, 4, { 0x00, 0x12 }, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { FALSE, 9, { 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, 'h', '2' }, R_TLS_ALERT_TYPE_UNSUPPORTED_EXTENSION },
  { TRUE, 9, { 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, 'h', '3' }, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER },
  { TRUE, 12, { 0x00, 0x10, 0x00, 0x08, 0x00, 0x06, 0x02, 'h', '2', 0x02, 'h', '3' }, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { TRUE, 5, { 0x00, 0x00, 0x00, 0x01 }, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { TRUE, 5, { 0x00, 0x05, 0x00, 0x01 }, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { TRUE, 5, { 0x00, 0x16, 0x00, 0x01 }, R_TLS_ALERT_TYPE_DECODE_ERROR },
};

/* The same for a 1.2 ServerHello (RFC 5246 7.4.1.4). */
RTEST_LOOP_F (rtlsclient, tls12_client_bad_answer_extension, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls12_bad_exts))
{
  RBuffer * sh;
  ruint8 rec[1024];
  rsize size;

  if (r_test_tls12_bad_exts[__i].ask)
    r_test_tls_client_ask (fixture);
  fixture->force_suite = R_TLS_CS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;
  sh = r_test_tls_first_server_record (fixture, R_TLS_VERSION_TLS_1_2);
  size = r_buffer_extract (sh, 0, rec, -1);
  r_buffer_unref (sh);
  r_assert_cmpuint (size, <=, sizeof (rec) - sizeof (r_test_tls12_bad_exts[0].ext));
  size = r_test_tls_server_hello_add_ext (rec, size, r_test_tls12_bad_exts[__i].ext, r_test_tls12_bad_exts[__i].size);
  r_assert_cmpptr ((sh = r_buffer_new_dup (rec, size)), !=, NULL);
  r_test_tls_client_refuses (fixture, sh, r_test_tls12_bad_exts[__i].alert);
}
RTEST_END;

typedef enum {
  R_TEST_TLS_SESSION_ID,
  R_TEST_TLS_COOKIE,
  R_TEST_TLS_CIPHER_SUITES,
  R_TEST_TLS_COMPRESSION,
  R_TEST_TLS_EXTENSIONS,
} RTestTlsHelloField;

/* Put data at the end of a field of a ClientHello. */
static RBuffer *
r_test_tls_client_hello_append (RBuffer * ch, RTLSVersion version, RTestTlsHelloField field,
    const ruint8 * data, rsize size)
{
  rsize hs = R_TEST_TLS_HS (version), pos = R_TEST_TLS_HS_BODY (version) + 2 + R_TLS_HELLO_RANDOM_BYTES;
  ruint8 rec[2048];
  rsize recsize = r_buffer_extract (ch, 0, rec, -1), len = 0, width;
  RTestTlsHelloField f;

  r_buffer_unref (ch);
  r_assert_cmpuint (recsize + size, <=, sizeof (rec));
  for (f = R_TEST_TLS_SESSION_ID; ; f++) {
    if (f == R_TEST_TLS_COOKIE && !r_tls_version_is_dtls (version))
      continue;
    width = f == R_TEST_TLS_CIPHER_SUITES || f == R_TEST_TLS_EXTENSIONS ? 2 : 1;
    len = width == 2 ? r_load_be16 (rec + pos) : rec[pos];
    if (f == field)
      break;
    pos += width + len;
  }
  if (width == 2)
    r_store_be16 (rec + pos, (ruint16) (len + size));
  else
    rec[pos] = (ruint8) (len + size);
  pos += width + len;
  r_memmove (rec + pos + size, rec + pos, recsize - pos);
  r_memcpy (rec + pos, data, size);

  r_store_be16 (rec + hs - 2, (ruint16) (r_load_be16 (rec + hs - 2) + size));
  r_store_be16 (rec + hs + 2, (ruint16) (r_load_be16 (rec + hs + 2) + size));
  if (r_tls_version_is_dtls (version))
    r_store_be16 (rec + hs + 10, (ruint16) (r_load_be16 (rec + hs + 10) + size));
  r_assert_cmpptr ((ch = r_buffer_new_dup (rec, recsize + size)), !=, NULL);
  return ch;
}

/* Start both ends, and return the ClientHello. */
static RBuffer *
r_test_tls_client_hello (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, RTLSVersion version)
{
  RBuffer * ch;

  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((ch = r_queue_pop (&fixture->cli_out)), !=, NULL);
  return ch;
}

static rboolean
r_test_tls_hello_has_ext (RBuffer * buf, RTLSExtensionType type)
{
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHelloMsg hello;
  RTLSHelloExt ext;
  RTLSError err;
  rboolean ret = FALSE;

  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &hello), ==, R_TLS_ERROR_OK);
  for (err = r_tls_hello_msg_extension_first (&hello, &ext); err == R_TLS_ERROR_OK;
      err = r_tls_hello_msg_extension_next (&hello, &ext))
    ret |= ext.type == (ruint16) type;
  r_tls_parser_clear (&parser);
  return ret;
}

/* A client that offers 1.3 too gets such a request from a server that doesn't have it, and
 * leaves 1.3 out from there on, as that has no place for the cookie (RFC 9147 5.3). What the
 * server can have made the cookie from is the same (RFC 6347 4.2.1). If it was not from the
 * server, that one says so (RFC 8446 4.1.3). */
RTEST_LOOP_F (rtlsclient, dtls13_hello_verify_request, RTEST_FAST, 0, R_N_ELEMENTS (r_test_on_off))
{
  static const ruint8 cookie[] = { 1, 2, 3, 4 }, other[] = { 5, 6, 7, 8, 9 };
  rboolean forged = r_test_on_off[__i];
  RTLSParser p0 = R_TLS_PARSER_INIT, p1 = R_TLS_PARSER_INIT;
  RTLSHelloMsg h0, h1;
  RBuffer * first, * second, * third;

  if (!forged)
    r_assert_cmpint (r_tls_server_set_version_range (fixture->server,
          R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_2), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_set_connection_id (fixture->client, cookie, sizeof (cookie)), ==, R_TLS_ERROR_OK);
  first = r_test_tls_client_hello (fixture, R_TLS_VERSION_DTLS_1_3);
  r_assert (r_test_tls_hello_has_ext (first, R_TLS_EXT_TYPE_SUPPORTED_VERSIONS));
  r_assert (r_test_tls_hello_has_ext (first, R_TLS_EXT_TYPE_KEY_SHARE));
  r_assert (r_test_tls_hello_has_ext (first, R_TLS_EXT_TYPE_CONNECTION_ID));

  r_test_dtls_hello_verify (fixture, 0, 0, cookie, sizeof (cookie), 0);
  r_assert_cmpptr ((second = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_assert (!r_test_tls_hello_has_ext (second, R_TLS_EXT_TYPE_SUPPORTED_VERSIONS));
  r_assert (!r_test_tls_hello_has_ext (second, R_TLS_EXT_TYPE_KEY_SHARE));
  r_assert (!r_test_tls_hello_has_ext (second, R_TLS_EXT_TYPE_CONNECTION_ID));
  r_assert_cmpint (r_tls_parser_init_buffer (&p0, first), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_init_buffer (&p1, second), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_hello (&p0, &h0), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_hello (&p1, &h1), ==, R_TLS_ERROR_OK);
  r_assert_cmphex (h1.version, ==, h0.version);
  r_assert_cmpmem (h1.random, ==, h0.random, R_TLS_HELLO_RANDOM_BYTES);
  r_assert_cmpuint (h1.sidlen, ==, h0.sidlen);
  r_assert_cmpmemsize (h1.cs, h1.cslen, ==, h0.cs, h0.cslen);
  r_assert_cmpmemsize (h1.cookie, h1.cookielen, ==, cookie, sizeof (cookie));
  r_tls_parser_clear (&p0);
  r_tls_parser_clear (&p1);

  r_test_dtls_hello_verify (fixture, 0, 0, cookie, sizeof (cookie), 0);      /* a copy */
  r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, 0);
  r_test_dtls_hello_verify (fixture, 1, 0, other, sizeof (other), 0);
  r_assert_cmpptr ((third = r_queue_pop (&fixture->cli_out)), !=, NULL);

  r_test_tls_deliver_buffer (fixture, TRUE, third);
  r_buffer_unref (third);
  r_buffer_unref (second);
  r_buffer_unref (first);
  r_test_tls_loopback_pump (fixture);
  if (forged) {
    r_assert (fixture->cli_error && !fixture->cli_hs_done);
    r_assert_cmpint (fixture->cli_alert, ==, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER);
  } else {
    r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
    r_assert_cmphex (r_tls_client_get_version (fixture->client), ==, R_TLS_VERSION_DTLS_1_2);
    r_test_dtls_assert_settles (fixture);
  }
}
RTEST_END;

/* When the request comes, and what of it. */
static const struct {
  ruint64 seqno;
  rboolean resent, answering;   /* the last ClientHello went out again, and the server has begun to answer it */
  rboolean taken;
} r_test_dtls_late_requests[] = {
  { 1, FALSE, FALSE, FALSE },
  { 1, TRUE, FALSE, FALSE },
  { 1, TRUE, TRUE, FALSE },
  { 0, FALSE, FALSE, FALSE },
  { 0, TRUE, FALSE, TRUE },
  { 0, TRUE, TRUE, FALSE },
};

/* The first ClientHello went out twice, and the server has made another cookie for the second
 * one. Its request comes late, for a ClientHello that the server may have taken already. It is
 * only for the last one if the server gives them all the same number. */
RTEST_LOOP_F (rtlsclient, dtls_late_hello_verify_request, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_versions) * R_N_ELEMENTS (r_test_dtls_late_requests))
{
  static const ruint8 cookie[] = { 1, 2, 3, 4 }, other[] = { 5, 6, 7, 8 };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_dtls_versions);
  RBuffer * hello, * sh = NULL, * cert;

  r_assert_cmpint (r_tls_server_set_version_range (fixture->server,
        R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_2), ==, R_TLS_ERROR_OK);
  r_buffer_unref (r_test_tls_client_hello (fixture, version));
  r_test_tls_wait (fixture, 2 * R_SECOND);
  r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, 1);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);

  r_test_dtls_hello_verify (fixture, 0, 0, cookie, sizeof (cookie), 0);
  r_assert_cmpptr ((hello = r_queue_pop (&fixture->cli_out)), !=, NULL);
  if (r_test_dtls_late_requests[left].resent) {
    r_test_tls_wait (fixture, 70 * R_SECOND);
    r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, 1);
    r_queue_clear (&fixture->cli_out, r_buffer_unref);
  }
  if (r_test_dtls_late_requests[left].answering) {
    r_test_tls_deliver_buffer (fixture, TRUE, hello);
    r_assert_cmpptr ((sh = r_queue_pop (&fixture->srv_out)), !=, NULL);
    r_assert_cmpptr ((cert = r_queue_pop (&fixture->srv_out)), !=, NULL);
    r_test_tls_deliver_buffer (fixture, FALSE, cert);
    r_buffer_unref (cert);
  }

  r_test_dtls_hello_verify (fixture, r_test_dtls_late_requests[left].seqno, 0, other, sizeof (other), 0);
  r_assert (!fixture->cli_error);
  r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, r_test_dtls_late_requests[left].taken);
  if (r_test_dtls_late_requests[left].taken) {
    r_buffer_unref (hello);
    hello = r_queue_pop (&fixture->cli_out);
  }

  r_test_tls_deliver_buffer (fixture, sh == NULL, sh != NULL ? sh : hello);
  if (sh != NULL)
    r_buffer_unref (sh);
  r_buffer_unref (hello);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* A server that goes on asking for another cookie doesn't keep the handshake from timing out. */
RTEST_LOOP_F (rtlsclient, dtls_hello_verify_request_without_end, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_versions))
{
  ruint8 cookie[] = { 0, 1, 2, 3 };
  rsize i, answered = 0;

  r_buffer_unref (r_test_tls_client_hello (fixture, r_test_dtls_versions[__i]));
  for (i = 0; i < 100 && !fixture->cli_error; i++) {
    cookie[0]++;
    r_test_dtls_hello_verify (fixture, i, 0, cookie, sizeof (cookie), 0);
    answered += r_queue_size (&fixture->cli_out);
    r_queue_clear (&fixture->cli_out, r_buffer_unref);
    r_test_tls_wait (fixture, 70 * R_SECOND);
    r_queue_clear (&fixture->cli_out, r_buffer_unref);
  }
  r_assert_cmpuint (answered, >, 2);
  r_assert_cmpuint (answered, <=, 16);
  r_assert (fixture->cli_error && r_tls_client_get_timed_out (fixture->client));
}
RTEST_END;

/* Those that anyone sent don't keep the server from having its own answered, once the
 * ClientHello has gone out again. */
RTEST_LOOP_F (rtlsclient, dtls_forged_hello_verify_requests, RTEST_FAST, 0, R_N_ELEMENTS (r_test_dtls_versions))
{
  static const ruint8 own[] = { 1, 2, 3, 4, 5 };
  ruint8 cookie[] = { 0, 1, 2, 3 };
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHelloMsg hello;
  RBuffer * buf;
  rsize i, answered;

  r_assert_cmpint (r_tls_server_set_version_range (fixture->server,
        R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_2), ==, R_TLS_ERROR_OK);
  r_buffer_unref (r_test_tls_client_hello (fixture, r_test_dtls_versions[__i]));
  for (i = 0; i < 20; i++) {
    cookie[0]++;
    r_test_dtls_hello_verify (fixture, i, 0, cookie, sizeof (cookie), 0);
  }
  r_assert_cmpuint ((answered = r_queue_size (&fixture->cli_out)), <, i);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);

  r_test_tls_wait (fixture, 2 * R_SECOND);
  r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, 1);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);
  r_test_dtls_hello_verify (fixture, answered + 1, 0, own, sizeof (own), 0);
  r_assert_cmpptr ((buf = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &hello), ==, R_TLS_ERROR_OK);
  r_assert_cmpmemsize (hello.cookie, hello.cookielen, ==, own, sizeof (own));
  r_tls_parser_clear (&parser);

  r_test_tls_deliver_buffer (fixture, TRUE, buf);
  r_buffer_unref (buf);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* In 1.2 only the whole of the server's flight answers the ClientHello, which is what asks for
 * the rest of it. A client that offers 1.3 too has to see from the ServerHello that it is
 * 1.2. */
RTEST_F (rtlsclient, dtls_fall_back_lost_records, RTEST_FAST)
{
  RBuffer * sh;

  r_assert_cmpint (r_tls_server_set_version_range (fixture->server,
        R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_2), ==, R_TLS_ERROR_OK);
  sh = r_test_tls_first_server_record (fixture, R_TLS_VERSION_DTLS_1_3);
  r_queue_clear (&fixture->srv_out, r_buffer_unref);
  r_test_tls_deliver_buffer (fixture, FALSE, sh);
  r_buffer_unref (sh);
  r_assert (r_queue_is_empty (&fixture->cli_out));

  r_test_tls_wait (fixture, 70 * R_SECOND);
  r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, 1);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

/* What was to go out early still does, as ordinary data, if it turns out to be 1.2. */
RTEST_LOOP_F (rtlsclient, tls_early_data_server12, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions))
{
  static const ruint8 early[] = { 'e', 'a', 'r', 'l', 'y' };
  RBuffer * app;

  r_assert_cmpptr ((app = r_buffer_new_dup (early, sizeof (early))), !=, NULL);
  r_assert_cmpint (r_tls_client_set_early_data (fixture->client, app), ==, R_TLS_ERROR_OK);
  r_buffer_unref (app);
  r_assert_cmpint (r_tls_server_set_version_range (fixture->server,
        R_TLS_VERSION_TLS_1_2, R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);
  r_test_tls_connect (fixture, r_test_tls_versions[__i]);
  r_assert (!r_test_tls_is_13 (r_tls_client_get_version (fixture->client)));
  r_assert (!r_tls_client_get_early_data_accepted (fixture->client));
  r_test_tls_assert_appdata (&fixture->srv_app, early, sizeof (early));
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* Early data was for 1.3, so that is the end of it (RFC 8446 D.3). */
RTEST_F (rtlsclient, dtls13_early_data_hello_verify_request, RTEST_FAST)
{
  static const ruint8 cookie[] = { 1, 2, 3, 4 };
  RTLSSessionTicketKeys * keys;
  RTLSClientSession * session;
  RBuffer * app;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);
  r_assert_cmpint (r_tls_server_set_session_ticket_keys (fixture->server, keys), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_max_early_data_size (fixture->server, 0x4000), ==, R_TLS_ERROR_OK);
  r_test_tls_connect (fixture, R_TLS_VERSION_DTLS_1_3);
  r_assert_cmpptr ((session = r_tls_client_get_session (fixture->client)), !=, NULL);

  r_tls_client_unref (fixture->client);
  r_assert_cmpptr ((fixture->client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_session (fixture->client, session), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((app = r_buffer_new_dup ("hi", 2)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_early_data (fixture->client, app), ==, R_TLS_ERROR_OK);
  r_buffer_unref (app);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, 2);

  r_test_dtls_hello_verify (fixture, 0, 0, cookie, sizeof (cookie), 0);
  r_assert (fixture->cli_error);
  r_assert_cmpint (fixture->cli_alert, ==, R_TLS_ALERT_TYPE_PROTOCOL_VERSION);
  r_tls_client_session_unref (session);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

/* We have connection IDs for 1.3 alone, so a server of 1.2 that answers ours can't be read. */
RTEST_F (rtlsclient, dtls12_connection_id_answered, RTEST_FAST)
{
  static const ruint8 cid[] = { 1, 2, 3, 4 };
  RBuffer * sh;

  r_assert_cmpint (r_tls_client_set_connection_id (fixture->client, cid, sizeof (cid)), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_version_range (fixture->server,
        R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_2), ==, R_TLS_ERROR_OK);
  sh = r_test_tls_first_server_record (fixture, R_TLS_VERSION_DTLS_1_3);
  /* Both have one byte that says how long the rest is, which is empty. */
  r_test_tls_hello_rename_ext (sh, R_TLS_EXT_TYPE_RENEGOTIATION_INFO, R_TLS_EXT_TYPE_CONNECTION_ID);
  r_test_tls_client_refuses (fixture, sh, R_TLS_ALERT_TYPE_HANDSHAKE_FAILURE);
}
RTEST_END;

/* What comes ahead of the ServerHello is kept for 1.3, and goes away with it. */
RTEST_F (rtlsclient, dtls_fall_back_early_record, RTEST_FAST)
{
  static const ruint8 rec[40] = { 0x2e, 0x00, 0x01, 0x00, 0x23 };
  rsize i;

  r_test_dtls_start_handshake (fixture, 6);
  for (i = 0; i < 10; i++)
    r_test_tls_deliver (fixture, FALSE, rec, sizeof (rec));
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
  r_assert_cmphex (r_tls_client_get_version (fixture->client), ==, R_TLS_VERSION_DTLS_1_2);
  r_test_dtls_assert_settles (fixture);
}
RTEST_END;

typedef struct {
  RTLSVersion seen[4];
  rsize count;
} RTestTlsAskedVersions;

static rboolean
r_test_tls_asked_version (rpointer ctx, RTLSVersion ver, RTLSCipherSuite * cs, rsize * count)
{
  RTestTlsAskedVersions * asked = ctx;
  (void) cs;
  (void) count;

  r_assert_cmpuint (asked->count, <, R_N_ELEMENTS (asked->seen));
  asked->seen[asked->count++] = ver;
  return FALSE;
}

static rboolean
r_test_tls_out_discard (rpointer ctx, RBuffer * buf, rpointer session)
{
  (void) ctx;
  (void) buf;
  (void) session;
  return TRUE;
}

static const struct { RTLSVersion version, asked[2]; rsize count; } r_test_tls_asked[] = {
  { R_TLS_VERSION_TLS_1_2, { R_TLS_VERSION_TLS_1_2 }, 1 },
  { R_TLS_VERSION_TLS_1_3, { R_TLS_VERSION_TLS_1_3, R_TLS_VERSION_TLS_1_2 }, 2 },
  { R_TLS_VERSION_DTLS_1_2, { R_TLS_VERSION_DTLS_1_2 }, 1 },
  { R_TLS_VERSION_DTLS_1_3, { R_TLS_VERSION_DTLS_1_3, R_TLS_VERSION_DTLS_1_2 }, 2 },
};

/* The owner is asked for the suites of each version in the offer. */
RTEST_LOOP_F (rtlsclient, preferred_suites_versions, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_asked))
{
  static const RTLSCallbacks cb = { r_test_tls_asked_version, NULL, r_test_tls_out_discard, NULL, NULL, NULL, NULL, NULL };
  RTestTlsAskedVersions asked = { { R_TLS_VERSION_UNKNOWN }, 0 };
  RTLSClient * client;
  rsize i;

  r_assert_cmpptr ((client = r_tls_client_new (&cb, &asked, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_start (client, fixture->evloop, fixture->prng, r_test_tls_asked[__i].version), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (asked.count, ==, r_test_tls_asked[__i].count);
  for (i = 0; i < asked.count; i++)
    r_assert_cmphex (asked.seen[i], ==, r_test_tls_asked[__i].asked[i]);
  r_tls_client_unref (client);
}
RTEST_END;

/* A peer that answers all it gets with an alert, straight away. */
static rboolean
r_test_tls_direct_out_alert (rpointer ctx, RBuffer * buf, rpointer session)
{
  RTestTlsDirect * end = ctx;
  RTLSParser parser = R_TLS_PARSER_INIT;
  ruint8 rec[32];
  rsize size;
  (void) session;

  if (!end->direct) {
    r_queue_push (&end->out, r_buffer_ref (buf));
    return TRUE;
  }

  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpuint (parser.content, ==, R_TLS_CONTENT_TYPE_ALERT);
  if (r_tls_parser_is_dtls (&parser))
    r_assert_cmpint (r_dtls_write_alert (rec, sizeof (rec), &size, parser.version, 0, 20,
          R_TLS_ALERT_LEVEL_FATAL, R_TLS_ALERT_TYPE_ACCESS_DENIED), ==, R_TLS_ERROR_OK);
  else
    r_assert_cmpint (r_tls_write_alert (rec, sizeof (rec), &size, parser.version,
          R_TLS_ALERT_LEVEL_FATAL, R_TLS_ALERT_TYPE_ACCESS_DENIED), ==, R_TLS_ERROR_OK);
  r_tls_parser_clear (&parser);

  r_assert_cmpptr ((buf = r_buffer_new_dup (rec, size)), !=, NULL);
  r_test_tls_direct_deliver (end, buf);
  r_buffer_unref (buf);
  return TRUE;
}

RTEST_LOOP_F (rtlsclient, error_over_direct_transport, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions) * R_N_ELEMENTS (r_test_tls_ends))
{
  static const RTLSCallbacks cbs = {
    NULL, NULL, r_test_tls_direct_out_alert, NULL, r_test_tls_direct_error, NULL, NULL, NULL,
  };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  RTestTlsDirect end = { NULL, NULL, server, FALSE, 0, 0, R_QUEUE_INIT };
  RBuffer * buf;

  if (server) {
    /* Without a certificate it refuses every ClientHello. */
    buf = r_test_tls_client_hello (fixture, version);
    r_assert_cmpptr ((end.session = r_tls_server_new (&cbs, &end, NULL)), !=, NULL);
    r_assert_cmpint (r_tls_server_start (end.session, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  } else {
    r_assert_cmpptr ((end.session = r_tls_client_new (&cbs, &end, NULL)), !=, NULL);
    r_assert_cmpint (r_tls_client_start (end.session, fixture->evloop, fixture->prng, version), ==, R_TLS_ERROR_OK);
    r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
    r_assert_cmpptr ((buf = r_queue_pop (&end.out)), !=, NULL);
    r_tls_server_incoming_data (fixture->server, buf);
    r_buffer_unref (buf);
    r_assert_cmpptr ((buf = r_queue_pop (&fixture->srv_out)), !=, NULL);
    r_test_tls_server_hello_set_suite (buf, version, R_TLS_CS_NONE);
  }

  end.direct = TRUE;
  r_test_tls_direct_deliver (&end, buf);
  r_buffer_unref (buf);
  r_assert_cmpuint (end.errors, ==, 1);

  if (server)
    r_tls_server_unref (end.session);
  else
    r_tls_client_unref (end.session);
}
RTEST_END;

static void
r_test_tls_server_refuses (RTEST_FIXTURE_STRUCT (rtlsclient) * fixture, RBuffer * buf,
    RTLSAlertType alert)
{
  r_tls_server_incoming_data (fixture->server, buf);
  r_buffer_unref (buf);
  r_assert (fixture->srv_error);
  r_assert_cmpint (fixture->srv_alert, ==, alert);
  r_assert (!fixture->srv_hs_done);
}

static const struct { RTLSVersion version; RTestTlsHelloField field; } r_test_tls13_bad_fields[] = {
  { R_TLS_VERSION_TLS_1_3, R_TEST_TLS_COMPRESSION },
  { R_TLS_VERSION_DTLS_1_3, R_TEST_TLS_COMPRESSION },
  { R_TLS_VERSION_DTLS_1_3, R_TEST_TLS_COOKIE },
};

/* A ClientHello for 1.3 has no compression but none (RFC 8446 4.1.2), and no cookie other
 * than that in an extension (RFC 9147 5.3). */
RTEST_LOOP_F (rtlsclient, tls13_client_hello_bad_field, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_bad_fields))
{
  static const ruint8 more[] = { 0x01 };
  RTLSVersion version = r_test_tls13_bad_fields[__i].version;
  RBuffer * ch = r_test_tls_client_hello (fixture, version);

  ch = r_test_tls_client_hello_append (ch, version, r_test_tls13_bad_fields[__i].field, more, sizeof (more));
  r_test_tls_server_refuses (fixture, ch, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER);
}
RTEST_END;

/* A TLS 1.3 server echoes the session id for a middlebox, but a DTLS one does not
 * (RFC 9147 5). */
RTEST_LOOP_F (rtlsclient, tls13_server_session_id, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions))
{
  static const ruint8 sid[32] = { 0x51, 0xd0 };
  RTLSVersion version = r_test_tls13_versions[__i];
  RBuffer * buf = r_test_tls_client_hello (fixture, version);
  RTLSParser parser = R_TLS_PARSER_INIT;
  RTLSHelloMsg hello;

  buf = r_test_tls_client_hello_append (buf, version, R_TEST_TLS_SESSION_ID, sid, sizeof (sid));
  r_tls_server_incoming_data (fixture->server, buf);
  r_buffer_unref (buf);
  r_assert (!fixture->srv_error);
  r_assert_cmpptr ((buf = r_queue_pop (&fixture->srv_out)), !=, NULL);
  r_assert_cmpint (r_tls_parser_init_buffer (&parser, buf), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_parser_parse_hello (&parser, &hello), ==, R_TLS_ERROR_OK);
  if (r_tls_version_is_dtls (version))
    r_assert_cmpuint (hello.sidlen, ==, 0);
  else
    r_assert_cmpmemsize (hello.sid, hello.sidlen, ==, sid, sizeof (sid));
  r_tls_parser_clear (&parser);
  r_buffer_unref (buf);
}
RTEST_END;

static const struct { ruint8 sidlen, comp; } r_test_tls13_bad_server_fields[] = {
  { 32, 0 },
  { 0, 1 },
};

/* A 1.3 server echoes the session id of the ClientHello, which has none, and doesn't choose
 * a compression (RFC 8446 4.1.3). That goes for a HelloRetryRequest too. */
RTEST_LOOP_F (rtlsclient, tls13_server_hello_bad_field, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_on_off) * R_N_ELEMENTS (r_test_tls13_bad_server_fields))
{
  static const ruint8 random[R_TLS_HELLO_RANDOM_BYTES] = { 0x17 };
  static const ruint8 cookie[] = { 0x00, 0x2c, 0x00, 0x03, 0x00, 0x01, 0xaa };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  rboolean retry = R_TEST_PICK (&left, r_test_on_off);
  RTestTls13Peer peer;
  RBuffer * ch = r_test_tls13_peer_start (fixture, &peer, version);

  peer.sidlen = r_test_tls13_bad_server_fields[left].sidlen;
  peer.comp = r_test_tls13_bad_server_fields[left].comp;
  if (retry)
    r_test_tls13_peer_send_hrr (fixture, &peer, ch, cookie, sizeof (cookie));
  else
    r_test_tls13_peer_send_hello (fixture, &peer, random, NULL, 0);
  r_assert (fixture->cli_error);
  r_assert_cmpint (fixture->cli_alert, ==, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER);
  r_buffer_unref (ch);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* Nor does a 1.2 server, as no compression is all that is offered. */
RTEST_LOOP_F (rtlsclient, tls12_server_hello_compression, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls12_versions))
{
  RTLSVersion version = r_test_tls12_versions[__i];
  RBuffer * sh = r_test_tls_first_server_record (fixture, version);
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  ruint8 * p;

  r_assert (r_buffer_map (sh, &info, R_MEM_MAP_WRITE));
  p = info.data + R_TEST_TLS_HS_BODY (version) + 2 + R_TLS_HELLO_RANDOM_BYTES;
  p += 1 + p[0] + 2;
  r_assert_cmpuint (*p, ==, R_TLS_COMPRESSION_NULL);
  *p = 1;
  r_assert (r_buffer_unmap (sh, &info));
  r_test_tls_client_refuses (fixture, sh, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER);
}
RTEST_END;

/* A client that only has 1.3 comes to a server that only has 1.2. Its ClientHello says 1.2,
 * but that isn't an offer when there is a supported_versions (RFC 8446 4.2.1). */
RTEST_F (rtlsclient, tls_server_version_not_offered, RTEST_FAST)
{
  r_assert_cmpint (r_tls_client_set_version_range (fixture->client, R_TLS_VERSION_TLS_1_3, R_TLS_VERSION_TLS_1_3),
      ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_version_range (fixture->server, R_TLS_VERSION_TLS_1_2, R_TLS_VERSION_TLS_1_2),
      ==, R_TLS_ERROR_OK);
  r_test_tls_server_refuses (fixture, r_test_tls_client_hello (fixture, R_TLS_VERSION_TLS_1_3),
      R_TLS_ALERT_TYPE_PROTOCOL_VERSION);
}
RTEST_END;

/* The list of versions is shorter or longer than the extension. */
RTEST_LOOP_F (rtlsclient, tls13_server_malformed_versions, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_on_off))
{
  static const ruint8 type[] = { 0x00, 0x2b, 0x00 };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  RBuffer * ch = r_test_tls_client_hello (fixture, version);
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  ruint8 * p;

  r_assert (r_buffer_map (ch, &info, R_MEM_MAP_WRITE));
  r_assert_cmpptr ((p = r_mem_scan_data (info.data, info.size, type, sizeof (type))), !=, NULL);
  r_assert_cmpuint (p[4], ==, p[3] - 1);
  p[4] = r_test_on_off[left] ? p[4] + 2 : p[4] - 2;
  r_assert (r_buffer_unmap (ch, &info));
  r_test_tls_server_refuses (fixture, ch, R_TLS_ALERT_TYPE_DECODE_ERROR);
}
RTEST_END;

static const ruint16 r_test_tls13_bad_selected[] = { 0x0303, 0x0305, 0xfefd, 0xfefb };

/* A server that has a supported_versions can only have chosen 1.3 with it. */
RTEST_LOOP_F (rtlsclient, tls13_client_version_not_offered, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_on_off) * R_N_ELEMENTS (r_test_tls13_bad_selected))
{
  static const ruint8 random[R_TLS_HELLO_RANDOM_BYTES] = { 0x17 };
  static const ruint8 cookie[] = { 0x00, 0x2c, 0x00, 0x03, 0x00, 0x01, 0xaa };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  rboolean retry = R_TEST_PICK (&left, r_test_on_off);
  RTestTls13Peer peer;
  RBuffer * ch = r_test_tls13_peer_start (fixture, &peer, version);

  peer.selected = r_test_tls13_bad_selected[left];
  if (retry)
    r_test_tls13_peer_send_hrr (fixture, &peer, ch, cookie, sizeof (cookie));
  else
    r_test_tls13_peer_send_hello (fixture, &peer, random, NULL, 0);
  r_assert (fixture->cli_error);
  r_assert_cmpint (fixture->cli_alert, ==, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER);
  r_buffer_unref (ch);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* After a HelloRetryRequest the ServerHello has to be for 1.3 too (RFC 8446 4.1.4), and
 * that has to say so as well. */
RTEST_LOOP_F (rtlsclient, tls13_client_retry_without_version, RTEST_FAST, 0, R_N_ELEMENTS (r_test_on_off))
{
  rboolean retry = r_test_on_off[__i];
  RBuffer * buf = r_test_tls13_hrr_drive (fixture);

  if (!retry) {
    r_tls_client_incoming_data (fixture->client, buf);
    r_buffer_unref (buf);
    r_assert_cmpptr ((buf = r_queue_pop (&fixture->cli_out)), !=, NULL);
    r_tls_server_incoming_data (fixture->server, buf);
    r_buffer_unref (buf);
    r_assert (!fixture->cli_error && !fixture->srv_error);
    r_assert_cmpptr ((buf = r_queue_pop (&fixture->srv_out)), !=, NULL);
  }
  r_test_tls_hello_rename_ext (buf, R_TLS_EXT_TYPE_SUPPORTED_VERSIONS, R_TEST_TLS_EXT_UNKNOWN);
  r_test_tls_client_refuses (fixture, buf, retry ? R_TLS_ALERT_TYPE_MISSING_EXTENSION : R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER);
}
RTEST_END;

/* A client that has sent early data can't go back to 1.2 (RFC 8446 D.3). */
RTEST_LOOP_F (rtlsclient, tls13_early_data_version, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions))
{
  static const ruint8 early[] = { '0', 'r', 't', 't' };
  RTLSVersion version = r_test_tls13_versions[__i];
  RTLSSessionTicketKeys * keys;
  RTLSClientSession * session;
  RBuffer * buf;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);
  fixture->early_data_size = 0x4000;
  session = r_test_tls13_session (fixture, version, keys);
  r_assert_cmpint (r_tls_client_set_session (fixture->client, session), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((buf = r_buffer_new_dup (early, sizeof (early))), !=, NULL);
  r_assert_cmpint (r_tls_client_set_early_data (fixture->client, buf), ==, R_TLS_ERROR_OK);
  r_buffer_unref (buf);

  buf = r_test_tls_client_hello (fixture, version);
  r_assert_cmpuint (r_queue_size (&fixture->cli_out), >, 0);
  r_tls_server_incoming_data (fixture->server, buf);
  r_buffer_unref (buf);
  r_assert_cmpptr ((buf = r_queue_pop (&fixture->srv_out)), !=, NULL);
  r_test_tls_hello_rename_ext (buf, R_TLS_EXT_TYPE_SUPPORTED_VERSIONS, R_TEST_TLS_EXT_UNKNOWN);
  r_test_tls_client_refuses (fixture, buf, R_TLS_ALERT_TYPE_PROTOCOL_VERSION);

  r_tls_client_session_unref (session);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

/* A server that doesn't take the ticket has no keys for the early data (RFC 8446 4.2.10). */
RTEST_LOOP_F (rtlsclient, tls13_client_early_data_without_ticket, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions))
{
  static const ruint8 early[] = { '0', 'r', 't', 't' }, ee[] = { 0x00, 0x2a, 0x00, 0x00 };
  RTLSVersion version = r_test_tls13_versions[__i];
  RTLSSessionTicketKeys * keys;
  RTLSClientSession * session;
  RTestTls13Peer peer;
  RBuffer * ch, * buf;

  fixture->early_data_size = 0x4000;
  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);
  session = r_test_tls13_session (fixture, version, keys);
  r_assert_cmpint (r_tls_client_set_session (fixture->client, session), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((buf = r_buffer_new_dup (early, sizeof (early))), !=, NULL);
  r_assert_cmpint (r_tls_client_set_early_data (fixture->client, buf), ==, R_TLS_ERROR_OK);
  r_buffer_unref (buf);

  ch = r_test_tls13_peer_start (fixture, &peer, version);
  r_assert (!r_queue_is_empty (&fixture->cli_out));     /* the early data */
  peer.ee = ee;
  peer.eesize = sizeof (ee);
  r_test_tls13_peer_answer (fixture, &peer, ch);
  r_assert (fixture->cli_error);
  r_assert_cmpint (fixture->cli_alert, ==, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER);
  r_assert (!r_tls_client_get_early_data_accepted (fixture->client));

  r_buffer_unref (ch);
  r_test_tls13_peer_clear (&peer);
  r_tls_client_session_unref (session);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

static const struct { const rchar * first, * second; } r_test_tls13_early_alpn[] = {
  { NULL, NULL }, { "h2", "h2" }, { "h2", "http/1.1" }, { "h2", NULL }, { NULL, "h2" },
};

/* Early data is for the application protocol of the session, which is resumed all the same
 * under another one (RFC 8446 4.2.10). */
RTEST_LOOP_F (rtlsclient, tls13_early_data_alpn, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls13_early_alpn))
{
  static const ruint8 early[] = { '0', 'r', 't', 't' };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  const rchar * const alpn[] = { r_test_tls13_early_alpn[left].first, r_test_tls13_early_alpn[left].second };
  RTLSSessionTicketKeys * keys;
  RTLSClientSession * session = NULL;
  RBuffer * buf;
  rsize i;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);
  fixture->early_data_size = 0x4000;
  for (i = 0; i < R_N_ELEMENTS (alpn); i++) {
    r_tls_client_unref (fixture->client);
    r_tls_server_unref (fixture->server);
    fixture->server = r_test_tls13_new_server (fixture, keys);
    r_assert_cmpptr ((fixture->client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
    if (alpn[i] != NULL) {
      r_assert_cmpint (r_tls_server_set_alpn_protocols (fixture->server, &alpn[i], 1), ==, R_TLS_ERROR_OK);
      r_assert_cmpint (r_tls_client_set_alpn_protocols (fixture->client, &alpn[i], 1), ==, R_TLS_ERROR_OK);
    }
    if (session != NULL) {
      r_assert_cmpint (r_tls_client_set_session (fixture->client, session), ==, R_TLS_ERROR_OK);
      r_tls_client_session_unref (session);
      r_assert_cmpptr ((buf = r_buffer_new_dup (early, sizeof (early))), !=, NULL);
      r_assert_cmpint (r_tls_client_set_early_data (fixture->client, buf), ==, R_TLS_ERROR_OK);
      r_buffer_unref (buf);
    }
    fixture->cli_hs_done = fixture->srv_hs_done = FALSE;
    fixture->verify_calls = 0;
    r_test_tls_connect (fixture, version);
    r_assert (!fixture->cli_error && !fixture->srv_error);
    r_assert_cmpptr ((session = r_tls_client_get_session (fixture->client)), !=, NULL);
  }

  r_assert_cmpuint (fixture->verify_calls, ==, 0);
  r_assert_cmpint (r_tls_server_get_early_data_accepted (fixture->server), ==, r_str_equals (alpn[0], alpn[1]));
  r_test_tls_assert_appdata (&fixture->srv_app, early, sizeof (early));

  r_tls_client_session_unref (session);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

/* A pre_shared_key has to be the last extension of a ClientHello (RFC 8446 4.2.11). */
RTEST_LOOP_F (rtlsclient, tls13_client_hello_psk_not_last, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions))
{
  static const ruint8 more[] = { 0xfa, 0xfa, 0x00, 0x00 };
  RTLSVersion version = r_test_tls13_versions[__i];
  RTLSSessionTicketKeys * keys;
  RTLSClientSession * session;
  RBuffer * ch;

  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);
  session = r_test_tls13_session (fixture, version, keys);
  r_assert_cmpint (r_tls_client_set_session (fixture->client, session), ==, R_TLS_ERROR_OK);
  ch = r_test_tls_client_hello (fixture, version);
  ch = r_test_tls_client_hello_append (ch, version, R_TEST_TLS_EXTENSIONS, more, sizeof (more));
  r_test_tls_server_refuses (fixture, ch, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER);

  r_tls_client_session_unref (session);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

static const struct {
  RTLSCipherSuite suite;      /* of the session, while the ServerHello has TLS_AES_128_GCM_SHA256 */
  rboolean share;
  ruint8 psk[7];
  rsize size;
  RTLSAlertType alert;
} r_test_tls13_bad_psk_answers[] = {
  /* There is only one, so no second. */
  { R_TLS_CS_AES_128_GCM_SHA256, TRUE, { 0x00, 0x29, 0x00, 0x02, 0x00, 0x01 }, 6, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER },
  /* That is for suites with SHA-384. */
  { R_TLS_CS_AES_256_GCM_SHA384, TRUE, { 0x00, 0x29, 0x00, 0x02, 0x00, 0x00 }, 6, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER },
  /* The client wants (EC)DHE with it. */
  { R_TLS_CS_AES_128_GCM_SHA256, FALSE, { 0x00, 0x29, 0x00, 0x02, 0x00, 0x00 }, 6, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER },
  { R_TLS_CS_AES_128_GCM_SHA256, TRUE, { 0x00, 0x29, 0x00, 0x01, 0x00 }, 5, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { R_TLS_CS_AES_128_GCM_SHA256, TRUE, { 0x00, 0x29, 0x00, 0x03, 0x00, 0x00, 0x00 }, 7, R_TLS_ALERT_TYPE_DECODE_ERROR },
};

/* The ServerHello has to take the ticket as it was offered (RFC 8446 4.2.11). */
RTEST_LOOP_F (rtlsclient, tls13_client_bad_psk_answer, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls13_bad_psk_answers))
{
  static const ruint8 random[R_TLS_HELLO_RANDOM_BYTES] = { 0x17 };
  rsize left = __i, size = 0;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  ruint8 ext[8 + sizeof (r_test_p256_pub) + 7] = { 0x00, 0x33, 0x00, 0x45, 0x00, 0x17, 0x00, 0x41 };
  RTLSSessionTicketKeys * keys;
  RTLSClientSession * session;
  RTestTls13Peer peer;
  RBuffer * ch;

  fixture->force_suite = r_test_tls13_bad_psk_answers[left].suite;
  r_assert_cmpptr ((keys = r_tls_session_ticket_keys_new ()), !=, NULL);
  session = r_test_tls13_session (fixture, version, keys);
  r_assert_cmpint (r_tls_client_set_session (fixture->client, session), ==, R_TLS_ERROR_OK);
  ch = r_test_tls13_peer_start (fixture, &peer, version);

  if (r_test_tls13_bad_psk_answers[left].share) {
    r_memcpy (ext + 8, r_test_p256_pub, sizeof (r_test_p256_pub));
    size = 8 + sizeof (r_test_p256_pub);
  }
  r_memcpy (ext + size, r_test_tls13_bad_psk_answers[left].psk, r_test_tls13_bad_psk_answers[left].size);
  size += r_test_tls13_bad_psk_answers[left].size;
  r_test_tls13_peer_send_hello (fixture, &peer, random, ext, size);
  r_assert (fixture->cli_error);
  r_assert_cmpint (fixture->cli_alert, ==, r_test_tls13_bad_psk_answers[left].alert);

  r_buffer_unref (ch);
  r_test_tls13_peer_clear (&peer);
  r_tls_client_session_unref (session);
  r_tls_session_ticket_keys_unref (keys);
}
RTEST_END;

static const struct {
  rboolean retry;
  ruint8 ext[10];
  rsize size;
  RTLSAlertType alert;
} r_test_tls13_bad_shares[] = {
  { FALSE, { 0x00, 0x33, 0x00, 0x00 }, 4, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { FALSE, { 0x00, 0x33, 0x00, 0x05, 0x00, 0x17, 0x00, 0x02, 0x04 }, 9, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { FALSE, { 0x00, 0x33, 0x00, 0x06, 0x00, 0x17, 0x00, 0x01, 0x04, 0x00 }, 10, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { FALSE, { 0x00, 0x33, 0x00, 0x05, 0x00, 0x18, 0x00, 0x01, 0x04 }, 9, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER },
  { TRUE, { 0x00, 0x33, 0x00, 0x01, 0x00 }, 5, R_TLS_ALERT_TYPE_DECODE_ERROR },
  { TRUE, { 0x00, 0x33, 0x00, 0x03, 0x00, 0x18, 0x00 }, 7, R_TLS_ALERT_TYPE_DECODE_ERROR },
};

/* A ServerHello has one share, for the group of ours, and a HelloRetryRequest just a group
 * (RFC 8446 4.2.8). */
RTEST_LOOP_F (rtlsclient, tls13_client_bad_key_share, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls13_bad_shares))
{
  static const ruint8 random[R_TLS_HELLO_RANDOM_BYTES] = { 0x17 };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  RTestTls13Peer peer;
  RBuffer * ch = r_test_tls13_peer_start (fixture, &peer, version);

  if (r_test_tls13_bad_shares[left].retry)
    r_test_tls13_peer_send_hrr (fixture, &peer, ch, r_test_tls13_bad_shares[left].ext, r_test_tls13_bad_shares[left].size);
  else
    r_test_tls13_peer_send_hello (fixture, &peer, random, r_test_tls13_bad_shares[left].ext, r_test_tls13_bad_shares[left].size);
  r_assert (fixture->cli_error);
  r_assert_cmpint (fixture->cli_alert, ==, r_test_tls13_bad_shares[left].alert);
  r_buffer_unref (ch);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* The renegotiation_info of a first handshake is empty (RFC 5746 3.4). */
RTEST_LOOP_F (rtlsclient, tls12_server_renegotiation_info, RTEST_FAST, 0, R_N_ELEMENTS (r_test_on_off))
{
  static const ruint8 empty[] = { 0xff, 0x01, 0x00, 0x01, 0x00 }, more[] = { 0xaa };
  rboolean malformed = r_test_on_off[__i];
  RBuffer * sh = r_test_tls_first_server_record (fixture, R_TLS_VERSION_TLS_1_2);
  ruint8 rec[1024], * p;
  rsize size = r_buffer_extract (sh, 0, rec, -1);

  r_buffer_unref (sh);
  r_assert_cmpptr ((p = r_mem_scan_data (rec, size, empty, sizeof (empty))), !=, NULL);
  p[4] = 1;
  if (!malformed) {
    r_assert_cmpuint (size, <, sizeof (rec));
    size = r_test_tls_server_hello_add_ext (rec, size, more, sizeof (more));
    r_memmove (p + 6, p + 5, size - 1 - (rsize) (p + 5 - rec));
    p[3] = 2;
    p[5] = 0xaa;
  }
  r_assert_cmpptr ((sh = r_buffer_new_dup (rec, size)), !=, NULL);
  r_test_tls_client_refuses (fixture, sh, malformed ? R_TLS_ALERT_TYPE_DECODE_ERROR : R_TLS_ALERT_TYPE_HANDSHAKE_FAILURE);
}
RTEST_END;

static const struct {
  ruint32 lifetime;
  RClockTime age;
  rboolean offered;
} r_test_tls13_ticket_ages[] = {
  { 1, 0, TRUE },
  { 60, 59 * R_SECOND, TRUE },
  { 60, 60 * R_SECOND, FALSE },
  { RUINT32_MAX, 7 * 24 * 3600 * R_SECOND - 1, TRUE },
  { RUINT32_MAX, 7 * 24 * 3600 * R_SECOND, FALSE },
};

/* A ticket is good for as long as the server says, but no more than a week
 * (RFC 8446 4.6.1). */
RTEST_LOOP_F (rtlsclient, tls13_ticket_lifetime, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls13_ticket_ages))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  ruint8 ticket[] = { 0, 0, 0, 0, 1, 2, 3, 4, 1, 0xaa, 0, 2, 0xbb, 0xcc, 0, 0 };
  RTestTls13Peer peer;
  RTLSClientSession * session;
  RTestTlsOffer offer;

  r_test_tls13_peer_open (fixture, &peer, version, FALSE);
  r_store_be32 (ticket, r_test_tls13_ticket_ages[left].lifetime);
  r_test_tls13_peer_send (fixture, &peer, R_TLS_HANDSHAKE_TYPE_NEW_SESSION_TICKET, ticket, sizeof (ticket));
  r_assert (!fixture->cli_error);
  r_assert_cmpptr ((session = r_tls_client_get_session (fixture->client)), !=, NULL);

  r_tls_client_unref (fixture->client);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);
  r_assert (r_test_clock_update_time (fixture->clock, r_clock_get_time (fixture->clock) + r_test_tls13_ticket_ages[left].age));
  r_assert_cmpptr ((fixture->client = r_tls_client_new (&clicbs, fixture, NULL)), !=, NULL);
  r_assert_cmpint (r_tls_client_set_session (fixture->client, session), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version), ==, R_TLS_ERROR_OK);
  r_test_tls_client_offer (fixture, &offer);
  r_assert_cmpint (offer.psk, ==, r_test_tls13_ticket_ages[left].offered);

  r_tls_client_session_unref (session);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* One with no lifetime at all isn't kept. */
RTEST_LOOP_F (rtlsclient, tls13_ticket_without_lifetime, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions))
{
  static const ruint8 ticket[] = { 0, 0, 0, 0, 1, 2, 3, 4, 1, 0xaa, 0, 2, 0xbb, 0xcc, 0, 0 };
  RTestTls13Peer peer;

  r_test_tls13_peer_open (fixture, &peer, r_test_tls13_versions[__i], FALSE);
  r_test_tls13_peer_send (fixture, &peer, R_TLS_HANDSHAKE_TYPE_NEW_SESSION_TICKET, ticket, sizeof (ticket));
  r_assert (!fixture->cli_error);
  r_assert (!r_test_tls_client_has_session (fixture->client));
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

static const struct { rboolean server; RTLSHandshakeType type; } r_test_tls13_misplaced[] = {
  { TRUE, R_TLS_HANDSHAKE_TYPE_CLIENT_HELLO },
  { TRUE, R_TLS_HANDSHAKE_TYPE_NEW_SESSION_TICKET },
  { TRUE, R_TLS_HANDSHAKE_TYPE_CERTIFICATE },
  { TRUE, R_TLS_HANDSHAKE_TYPE_FINISHED },
  { TRUE, R_TLS_HANDSHAKE_TYPE_NEW_CONNECTION_ID },
  { FALSE, R_TLS_HANDSHAKE_TYPE_HELLO_REQUEST },
  { FALSE, R_TLS_HANDSHAKE_TYPE_SERVER_HELLO },
  { FALSE, R_TLS_HANDSHAKE_TYPE_CERTIFICATE_REQUEST },
  { FALSE, R_TLS_HANDSHAKE_TYPE_FINISHED },
  { FALSE, R_TLS_HANDSHAKE_TYPE_NEW_CONNECTION_ID },
};

/* After the handshake there are just a few messages that can still come (RFC 8446 4.6). */
RTEST_LOOP_F (rtlsclient, tls13_misplaced_message, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls13_misplaced))
{
  static const ruint8 body[32] = { 0, };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  rboolean server = r_test_tls13_misplaced[left].server;
  RTestTls13Peer peer;

  r_test_tls13_peer_open (fixture, &peer, version, server);
  r_test_tls13_peer_send (fixture, &peer, r_test_tls13_misplaced[left].type, body, sizeof (body));
  r_assert (server ? fixture->srv_error : fixture->cli_error);
  r_assert_cmpint (server ? fixture->srv_alert : fixture->cli_alert, ==, R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

static const RTLSHandshakeType r_test_dtls13_cid_messages[] = {
  R_TLS_HANDSHAKE_TYPE_REQUEST_CONNECTION_ID,
  R_TLS_HANDSHAKE_TYPE_NEW_CONNECTION_ID,
};

/* With connection IDs the peer can offer more of them, or ask for them (RFC 9147 9), also
 * while the server waits for its certificate. */
RTEST_LOOP_F (rtlsclient, dtls13_connection_id_message, RTEST_FAST, 0, R_N_ELEMENTS (r_test_on_off) * R_N_ELEMENTS (r_test_dtls13_cid_messages))
{
  static const ruint8 cid[] = { 0xbe, 0xef }, body[] = { 0x00 }, data[] = { 'd', 'a', 't', 'a' };
  rsize left = __i;
  rboolean auth = R_TEST_PICK (&left, r_test_on_off);
  RTestTls13Peer peer;

  r_assert_cmpint (r_tls_client_set_connection_id (fixture->client, cid, 0), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_connection_id (fixture->server, cid, sizeof (cid)), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_set_post_handshake_auth (fixture->client, TRUE), ==, R_TLS_ERROR_OK);
  r_test_tls13_peer_open (fixture, &peer, R_TLS_VERSION_DTLS_1_3, TRUE);
  if (auth)
    r_assert_cmpint (r_tls_server_request_post_handshake_auth (fixture->server), ==, R_TLS_ERROR_OK);
  r_test_tls13_peer_send (fixture, &peer, r_test_dtls13_cid_messages[left], body, sizeof (body));
  r_test_tls13_peer_send_content (fixture, &peer, R_TLS_CONTENT_TYPE_APPLICATION_DATA, data, sizeof (data));
  r_assert (!fixture->srv_error);
  r_test_tls_assert_appdata (&fixture->srv_app, data, sizeof (data));
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

static const struct { ruint8 type, data[3]; rsize size; } r_test_tls13_bad_contents[] = {
  { R_TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC, { 1 }, 1 },
  { 99, { 1 }, 1 },
  { 0, { 0 }, 0 },          /* nothing but padding, which leaves no type */
  { 0, { 0, 0, 0 }, 3 },
};

/* A protected record for something else than 1.3 has (RFC 8446 5 and 5.4), which DTLS
 * ignores. */
RTEST_LOOP_F (rtlsclient, tls13_unexpected_content, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls_ends) * R_N_ELEMENTS (r_test_tls13_bad_contents))
{
  static const ruint8 data[] = { 'd', 'a', 't', 'a' };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  RTestTls13Peer peer;

  r_test_tls13_peer_open (fixture, &peer, version, server);
  r_test_tls13_peer_send_content (fixture, &peer, (RTLSContentType) r_test_tls13_bad_contents[left].type,
      r_test_tls13_bad_contents[left].data, r_test_tls13_bad_contents[left].size);
  if (r_tls_version_is_dtls (version)) {
    r_test_tls13_peer_send_content (fixture, &peer, R_TLS_CONTENT_TYPE_APPLICATION_DATA, data, sizeof (data));
    r_assert (!fixture->srv_error && !fixture->cli_error);
    r_test_tls_assert_appdata (server ? &fixture->srv_app : &fixture->cli_app, data, sizeof (data));
  } else {
    r_assert (server ? fixture->srv_error : fixture->cli_error);
    r_assert_cmpint (server ? fixture->srv_alert : fixture->cli_alert, ==, R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE);
  }
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* The ChangeCipherSpec of middlebox compatibility can come at any time until the peer's
 * Finished (RFC 8446 5), also ahead of its first message in the case of a server. */
RTEST_LOOP_F (rtlsclient, tls13_compat_change_cipher, RTEST_FAST, 0, R_N_ELEMENTS (r_test_on_off))
{
  static const ruint8 ccs[] = { R_TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC, 3, 3, 0, 1, 1 };
  RBuffer * buf;

  if (r_test_on_off[__i]) {
    r_assert_cmpint (r_tls_server_set_key_share_group (fixture->server, R_TLS_SUPPORTED_GROUP_SECP384R1), ==, R_TLS_ERROR_OK);
  }
  buf = r_test_tls_client_hello (fixture, R_TLS_VERSION_TLS_1_3);
  r_test_tls_deliver_buffer (fixture, TRUE, buf);
  r_buffer_unref (buf);
  while (!fixture->srv_hs_done || !fixture->cli_hs_done) {
    rboolean server = !r_queue_is_empty (&fixture->cli_out);

    r_assert_cmpptr ((buf = r_queue_pop (server ? &fixture->cli_out : &fixture->srv_out)), !=, NULL);
    if (server ? !fixture->srv_hs_done : !fixture->cli_hs_done)
      r_test_tls_deliver (fixture, server, ccs, sizeof (ccs));
    r_test_tls_deliver_buffer (fixture, server, buf);
    r_buffer_unref (buf);
    r_assert (!fixture->srv_error && !fixture->cli_error);
  }
  r_test_tls_assert_works (fixture);
}
RTEST_END;

static const struct { ruint8 data[2]; ruint8 size; } r_test_tls13_bad_ccs[] = {
  { { 2 }, 1 },
  { { 1, 1 }, 2 },
};

/* Another one isn't ignored, and none is after the handshake. */
RTEST_LOOP_F (rtlsclient, tls13_bad_change_cipher, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends) * (1 + R_N_ELEMENTS (r_test_tls13_bad_ccs)))
{
  ruint8 ccs[] = { R_TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC, 3, 3, 0, 1, 1, 0 };
  rsize left = __i, size = 6;
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);

  if (left < R_N_ELEMENTS (r_test_tls13_bad_ccs)) {
    RBuffer * buf = r_test_tls_client_hello (fixture, R_TLS_VERSION_TLS_1_3);

    r_test_tls_deliver_buffer (fixture, TRUE, buf);
    r_buffer_unref (buf);
    if (!server) {
      r_assert_cmpptr ((buf = r_queue_pop (&fixture->srv_out)), !=, NULL);
      r_test_tls_deliver_buffer (fixture, FALSE, buf);
      r_buffer_unref (buf);
    }
    ccs[4] = r_test_tls13_bad_ccs[left].size;
    r_memcpy (ccs + 5, r_test_tls13_bad_ccs[left].data, 2);
    size = 5 + ccs[4];
  } else {
    r_test_tls_connect (fixture, R_TLS_VERSION_TLS_1_3);
  }
  r_assert (!fixture->srv_error && !fixture->cli_error);
  r_test_tls_deliver (fixture, server, ccs, size);
  r_assert (server ? fixture->srv_error : fixture->cli_error);
  r_assert_cmpint (server ? fixture->srv_alert : fixture->cli_alert, ==, R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE);
}
RTEST_END;

/* DTLS 1.3 has none at all, so one that comes ahead of the ServerHello or the
 * ClientHello that answers a HelloRetryRequest isn't from the peer (RFC 9147 5). */
RTEST_LOOP_F (rtlsclient, dtls13_change_cipher_before_hello, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends))
{
  static const ruint8 ccs[] = { R_TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 9, 0, 1, 1 };
  rboolean server = r_test_tls_ends[__i];
  RBuffer * buf;

  r_assert_cmpint (r_tls_server_set_key_share_group (fixture->server, R_TLS_SUPPORTED_GROUP_SECP384R1), ==, R_TLS_ERROR_OK);
  buf = r_test_tls_client_hello (fixture, R_TLS_VERSION_DTLS_1_3);
  if (server) {
    r_test_tls_deliver_buffer (fixture, TRUE, buf);
    r_test_tls_deliver (fixture, TRUE, ccs, sizeof (ccs));
  } else {
    r_test_tls_deliver (fixture, FALSE, ccs, sizeof (ccs));
    r_test_tls_deliver_buffer (fixture, TRUE, buf);
  }
  r_buffer_unref (buf);
  r_assert (!fixture->srv_error && !fixture->cli_error);
  r_test_tls_loopback_pump (fixture);
  r_assert (fixture->srv_hs_done && fixture->cli_hs_done);
  r_test_tls_assert_works (fixture);
}
RTEST_END;

/* The header of a record always has the version of 1.2, that of an alert too (RFC 8446 5.1,
 * RFC 9147 4). */
RTEST_LOOP_F (rtlsclient, tls_alert_record_version, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions) * R_N_ELEMENTS (r_test_tls_ends))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls_versions);
  rboolean server = r_test_tls_ends[left];
  RBuffer * buf;
  ruint8 hdr[3];

  if (server) {
    buf = r_test_tls_client_hello (fixture, version);
    r_test_tls_hello_rename_ext (buf, R_TLS_EXT_TYPE_SUPPORTED_GROUPS, R_TLS_EXT_TYPE_SIGNATURE_ALGORITHMS);
    r_test_tls_server_refuses (fixture, buf, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER);
  } else {
    buf = r_test_tls_first_server_record (fixture, version);
    r_test_tls_server_hello_set_suite (buf, version, R_TLS_CS_RSA_WITH_NULL_SHA256);
    r_test_tls_client_refuses (fixture, buf, R_TLS_ALERT_TYPE_ILLEGAL_PARAMETER);
  }
  r_assert_cmpptr ((buf = r_queue_pop (server ? &fixture->srv_out : &fixture->cli_out)), !=, NULL);
  r_assert_cmpuint (r_buffer_extract (buf, 0, hdr, sizeof (hdr)), ==, sizeof (hdr));
  r_buffer_unref (buf);
  r_assert_cmpuint (hdr[0], ==, R_TLS_CONTENT_TYPE_ALERT);
  r_assert_cmphex (r_load_be16 (hdr + 1), ==, r_tls_version_is_dtls (version) ? 0xfefd : 0x0303);
}
RTEST_END;

static const struct {
  ruint16 limit;            /* that the peer was told, if any */
  rsize size, padding;      /* of the data, and after the content type */
  rboolean fits;
} r_test_tls13_padded[] = {
  { 64, 62, 1, TRUE },
  { 64, 62, 2, FALSE },
  { 64, 1, 62, TRUE },
  { 64, 1, 63, FALSE },
  { 0, R_TLS_MAX_PLAINTEXT - 1, 1, TRUE },
  { 0, R_TLS_MAX_PLAINTEXT - 1, 2, FALSE },
  { 0, 1, R_TLS_MAX_PLAINTEXT, FALSE },
};

/* Padding counts like data (RFC 8446 5.4, RFC 8449 4). */
RTEST_LOOP_F (rtlsclient, tls13_padded_record_overflow, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls_ends) * R_N_ELEMENTS (r_test_tls13_padded))
{
  static const ruint8 rsl[] = { 0x00, 0x1c, 0x00, 0x02, 0x40, 0x00 };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  rsize size = r_test_tls13_padded[left].size, padding = r_test_tls13_padded[left].padding;
  RQueue * app = server ? &fixture->srv_app : &fixture->cli_app;
  RTestTls13Peer peer;
  RBuffer * ch;
  ruint8 * data;

  if (r_test_tls13_padded[left].limit > 0) {
    r_assert_cmpint (r_tls_client_set_record_size_limit (fixture->client, r_test_tls13_padded[left].limit), ==, R_TLS_ERROR_OK);
    r_assert_cmpint (r_tls_server_set_record_size_limit (fixture->server, r_test_tls13_padded[left].limit), ==, R_TLS_ERROR_OK);
  }
  if (server) {
    r_test_tls13_peer_open (fixture, &peer, version, TRUE);
  } else {
    ch = r_test_tls13_peer_start (fixture, &peer, version);
    if (r_test_tls13_padded[left].limit > 0) {
      peer.ee = rsl;
      peer.eesize = sizeof (rsl);
    }
    r_test_tls13_peer_answer (fixture, &peer, ch);
    r_test_tls13_peer_finish (fixture, &peer);
    r_buffer_unref (ch);
  }

  /* What is sent has its own type at the end, so that is the last of the padding. */
  r_assert_cmpptr ((data = r_malloc0 (size + padding)), !=, NULL);
  r_memset (data, 'x', size);
  data[size] = R_TLS_CONTENT_TYPE_APPLICATION_DATA;
  r_test_tls13_peer_send_content (fixture, &peer, (RTLSContentType) 0, data, size + padding);
  if (r_test_tls13_padded[left].fits) {
    r_assert (!fixture->srv_error && !fixture->cli_error);
    r_test_tls_assert_appdata (app, data, size);
  } else {
    r_assert (r_queue_is_empty (app));
    /* DTLS drops a record that no peer of ours can send. */
    r_assert_cmpint (server ? fixture->srv_error : fixture->cli_error, ==,
        !r_tls_version_is_dtls (version) || r_test_tls13_padded[left].limit > 0);
    if (server ? fixture->srv_error : fixture->cli_error)
      r_assert_cmpint (server ? fixture->srv_alert : fixture->cli_alert, ==, R_TLS_ALERT_TYPE_RECORD_OVERFLOW);
  }
  r_free (data);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

static const struct { ruint16 limit; ruint records; } r_test_tls13_large_limits[] = {
  { R_TLS_MAX_PLAINTEXT, 2 },
  { R_TLS_MAX_PLAINTEXT + 1, 1 },
  { RUINT16_MAX, 1 },
};

/* The limit of a 1.3 server has room for the content type, so one more than 2^14 is for a
 * record that is full. There is no such thing as a larger one (RFC 8449 4). */
RTEST_LOOP_F (rtlsclient, tls13_large_record_size_limit, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls13_large_limits))
{
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  ruint8 rsl[] = { 0x00, 0x1c, 0x00, 0x02, 0x00, 0x00 };
  RTestTls13Peer peer;
  RBuffer * buf;
  ruint8 * data;

  r_store_be16 (rsl + 4, r_test_tls13_large_limits[left].limit);
  r_assert_cmpint (r_tls_client_set_record_size_limit (fixture->client, R_TLS_MAX_PLAINTEXT), ==, R_TLS_ERROR_OK);
  buf = r_test_tls13_peer_start (fixture, &peer, version);
  peer.ee = rsl;
  peer.eesize = sizeof (rsl);
  r_test_tls13_peer_answer (fixture, &peer, buf);
  r_test_tls13_peer_finish (fixture, &peer);
  r_buffer_unref (buf);
  r_queue_clear (&fixture->cli_out, r_buffer_unref);

  r_assert_cmpptr ((data = r_malloc0 (R_TLS_MAX_PLAINTEXT)), !=, NULL);
  r_assert_cmpptr ((buf = r_buffer_new_take (data, R_TLS_MAX_PLAINTEXT)), !=, NULL);
  r_assert (r_tls_client_send_appdata (fixture->client, buf));
  r_buffer_unref (buf);
  r_assert_cmpuint (r_queue_size (&fixture->cli_out), ==, r_test_tls13_large_limits[left].records);
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

/* The length of a connection ID is more than there is. */
RTEST_LOOP_F (rtlsclient, dtls13_malformed_connection_id, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_ends))
{
  static const ruint8 cid[] = { 0x00, 0x36, 0x00, 0x03, 0x02, 0xbe, 0xef };
  rboolean server = r_test_tls_ends[__i];
  RBuffer * buf;
  RMemMapInfo info = R_MEM_MAP_INFO_INIT;
  ruint8 * p;

  r_assert_cmpint (r_tls_client_set_connection_id (fixture->client, cid + 5, 2), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_connection_id (fixture->server, cid + 5, 2), ==, R_TLS_ERROR_OK);
  if (server) {
    r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
    r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
          R_TLS_VERSION_DTLS_1_3), ==, R_TLS_ERROR_OK);
    r_assert_cmpptr ((buf = r_queue_pop (&fixture->cli_out)), !=, NULL);
  } else {
    buf = r_test_tls_first_server_record (fixture, R_TLS_VERSION_DTLS_1_3);
  }

  r_assert (r_buffer_map (buf, &info, R_MEM_MAP_WRITE));
  r_assert_cmpptr ((p = r_mem_scan_data (info.data, info.size, cid, sizeof (cid))), !=, NULL);
  p[4]++;
  r_assert (r_buffer_unmap (buf, &info));
  if (server) {
    r_tls_server_incoming_data (fixture->server, buf);
    r_buffer_unref (buf);
    r_assert (fixture->srv_error);
    r_assert_cmpint (fixture->srv_alert, ==, R_TLS_ALERT_TYPE_DECODE_ERROR);
  } else {
    r_test_tls_client_refuses (fixture, buf, R_TLS_ALERT_TYPE_DECODE_ERROR);
  }
}
RTEST_END;

static const struct {
  ruint8 alert[2];
  rboolean error, closed;
} r_test_tls13_alerts[] = {
  { { R_TLS_ALERT_LEVEL_WARNING, R_TLS_ALERT_TYPE_CLOSE_NOTIFY }, FALSE, TRUE },
  { { R_TLS_ALERT_LEVEL_FATAL, R_TLS_ALERT_TYPE_CLOSE_NOTIFY }, FALSE, TRUE },
  { { R_TLS_ALERT_LEVEL_WARNING, R_TLS_ALERT_TYPE_USER_CANCELED }, FALSE, FALSE },
  { { R_TLS_ALERT_LEVEL_FATAL, R_TLS_ALERT_TYPE_USER_CANCELED }, FALSE, FALSE },
  { { R_TLS_ALERT_LEVEL_WARNING, R_TLS_ALERT_TYPE_INTERNAL_ERROR }, TRUE, FALSE },
  { { R_TLS_ALERT_LEVEL_FATAL, R_TLS_ALERT_TYPE_INTERNAL_ERROR }, TRUE, FALSE },
  { { R_TLS_ALERT_LEVEL_WARNING, 0xfe }, TRUE, FALSE },
  { { 0, R_TLS_ALERT_TYPE_NO_RENEGOTIATION }, TRUE, FALSE },
};

/* In 1.3 the type of an alert says whether it is an error, and not its level (RFC 8446,
 * section 6). */
RTEST_LOOP_F (rtlsclient, tls13_alert_types, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls13_versions) * R_N_ELEMENTS (r_test_tls_ends) * R_N_ELEMENTS (r_test_tls13_alerts))
{
  static const ruint8 data[] = { 'd', 'a', 't', 'a' };
  rsize left = __i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls13_versions);
  rboolean server = R_TEST_PICK (&left, r_test_tls_ends);
  const ruint8 * alert = r_test_tls13_alerts[left].alert;
  RTestTls13Peer peer;

  r_test_tls13_peer_open (fixture, &peer, version, server);
  r_test_tls13_peer_send_content (fixture, &peer, R_TLS_CONTENT_TYPE_ALERT, alert, 2);
  r_assert_cmpint (server ? fixture->srv_error : fixture->cli_error, ==, r_test_tls13_alerts[left].error);
  r_assert_cmpint (server ? fixture->srv_closed : fixture->cli_closed, ==, r_test_tls13_alerts[left].closed);
  if (r_test_tls13_alerts[left].error) {
    r_assert_cmpuint (server ? fixture->srv_alert : fixture->cli_alert, ==, alert[1]);
  } else if (!r_test_tls13_alerts[left].closed) {
    r_test_tls13_peer_send_content (fixture, &peer, R_TLS_CONTENT_TYPE_APPLICATION_DATA, data, sizeof (data));
    r_test_tls_assert_appdata (server ? &fixture->srv_app : &fixture->cli_app, data, sizeof (data));
  }
  r_test_tls13_peer_clear (&peer);
}
RTEST_END;

static const struct {
  RTLSVersion min, max;
  rboolean error;
} r_test_tls_early_alerts[] = {
  { R_TLS_VERSION_TLS_1_3, R_TLS_VERSION_TLS_1_3, TRUE },
  { R_TLS_VERSION_TLS_1_2, R_TLS_VERSION_TLS_1_3, FALSE },
  { R_TLS_VERSION_DTLS_1_3, R_TLS_VERSION_DTLS_1_3, TRUE },
  { R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_DTLS_1_3, FALSE },
};

/* That goes for an answer to the ClientHello as well, unless it offers 1.2 too. */
RTEST_LOOP_F (rtlsclient, tls13_alert_before_server_hello, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_early_alerts))
{
  rboolean dtls = r_tls_version_is_dtls (r_test_tls_early_alerts[__i].max);
  ruint8 rec[R_DTLS_RECORD_HDR_SIZE + 2];
  rsize size;

  r_assert_cmpint (r_tls_client_set_version_range (fixture->client,
        r_test_tls_early_alerts[__i].min, r_test_tls_early_alerts[__i].max), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        r_test_tls_early_alerts[__i].max), ==, R_TLS_ERROR_OK);
  if (dtls)
    r_assert_cmpint (r_dtls_write_alert (rec, sizeof (rec), &size, R_TLS_VERSION_DTLS_1_2, 0, 0,
          R_TLS_ALERT_LEVEL_WARNING, R_TLS_ALERT_TYPE_HANDSHAKE_FAILURE), ==, R_TLS_ERROR_OK);
  else
    r_assert_cmpint (r_tls_write_alert (rec, sizeof (rec), &size, R_TLS_VERSION_TLS_1_2,
          R_TLS_ALERT_LEVEL_WARNING, R_TLS_ALERT_TYPE_HANDSHAKE_FAILURE), ==, R_TLS_ERROR_OK);
  r_test_tls_deliver (fixture, FALSE, rec, size);

  r_assert_cmpint (fixture->cli_error, ==, r_test_tls_early_alerts[__i].error);
  if (r_test_tls_early_alerts[__i].error)
    r_assert_cmpint (fixture->cli_alert, ==, R_TLS_ALERT_TYPE_HANDSHAKE_FAILURE);
}
RTEST_END;

static const struct {
  RTLSContentType content;
  ruint8 data[2];
  rboolean closes;
} r_test_tls_early_records[] = {
  { R_TLS_CONTENT_TYPE_ALERT, { R_TLS_ALERT_LEVEL_FATAL, R_TLS_ALERT_TYPE_HANDSHAKE_FAILURE }, FALSE },
  { R_TLS_CONTENT_TYPE_ALERT, { R_TLS_ALERT_LEVEL_WARNING, R_TLS_ALERT_TYPE_CLOSE_NOTIFY }, TRUE },
  { R_TLS_CONTENT_TYPE_HEARTBEAT, { 1, 0 }, FALSE },
};

/* What comes ahead of the ClientHello ends a stream. In DTLS it can come from anyone, and the
 * client still gets its handshake. */
RTEST_LOOP_F (rtlsclient, tls_record_before_client_hello, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_versions) * R_N_ELEMENTS (r_test_tls_early_records) * R_N_ELEMENTS (r_test_on_off))
{
  rsize left = __i, i;
  RTLSVersion version = R_TEST_PICK (&left, r_test_tls_versions);
  rboolean range = R_TEST_PICK (&left, r_test_on_off);
  rboolean dtls = r_tls_version_is_dtls (version), closes = r_test_tls_early_records[left].closes;
  rsize hdrsize = dtls ? R_DTLS_RECORD_HDR_SIZE : R_TLS_RECORD_HDR_SIZE;
  ruint8 rec[R_DTLS_RECORD_HDR_SIZE + 2] = { 0 };

  rec[0] = (ruint8) r_test_tls_early_records[left].content;
  r_store_be16 (rec + 1, dtls ? R_TLS_VERSION_DTLS_1_2 : R_TLS_VERSION_TLS_1_2);
  rec[hdrsize - 1] = sizeof (r_test_tls_early_records[left].data);
  for (i = 0; i < sizeof (r_test_tls_early_records[left].data); i++)
    rec[hdrsize + i] = r_test_tls_early_records[left].data[i];

  if (range)
    r_assert_cmpint (r_tls_server_set_version_range (fixture->server, version, version), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng),
      ==, R_TLS_ERROR_OK);
  r_test_tls_deliver (fixture, TRUE, rec, hdrsize + i);

  r_assert_cmpint (fixture->srv_error, ==, !dtls && !closes);
  r_assert_cmpint (fixture->srv_closed, ==, !dtls && closes);
  if (dtls) {
    r_assert_cmpuint (r_queue_size (&fixture->srv_out), ==, 0);
    r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng, version),
        ==, R_TLS_ERROR_OK);
    r_test_tls_loopback_pump (fixture);
    r_assert (fixture->cli_hs_done && fixture->srv_hs_done);
    r_test_tls_assert_works (fixture);
  }
}
RTEST_END;

static const struct { RTLSVersion version, max; } r_test_tls_staple_versions[] = {
  { R_TLS_VERSION_TLS_1_2, R_TLS_VERSION_TLS_1_3 },
  { R_TLS_VERSION_DTLS_1_2, R_TLS_VERSION_TLS_1_3 },
  { R_TLS_VERSION_TLS_1_3, R_TLS_VERSION_TLS_1_3 },
  { R_TLS_VERSION_DTLS_1_3, R_TLS_VERSION_TLS_1_3 },
  { R_TLS_VERSION_TLS_1_3, R_TLS_VERSION_TLS_1_2 },     /* 1.2 is offered too */
  { R_TLS_VERSION_DTLS_1_3, R_TLS_VERSION_TLS_1_2 },
};

static const struct { rboolean request; rsize size; } r_test_tls_staples[] = {
  { TRUE, 0 }, { TRUE, 5 }, { TRUE, 6000 }, { TRUE, R_TLS_MAX_PLAINTEXT + 100 },
  { FALSE, 0 }, { FALSE, 5 },
};

/* What the server has of an OCSP response (RFC 6066, 8) and of SCTs (RFC 6962, 3.3) gets
 * to a client that asks for it, also if that takes more than one record. */
RTEST_LOOP_F (rtlsclient, staples, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls_staple_versions) * R_N_ELEMENTS (r_test_tls_staples) * R_N_ELEMENTS (r_test_tls_staples))
{
  rsize left = __i, i, size = 1;
  RTLSVersion version = r_test_tls_staple_versions[left % R_N_ELEMENTS (r_test_tls_staple_versions)].version;
  RTLSVersion max = r_test_tls_staple_versions[left % R_N_ELEMENTS (r_test_tls_staple_versions)].max;
  rboolean ask_ocsp, ask_sct;
  rsize ocsplen, sctlen;
  ruint8 * ocsp, * sct;
  const ruint8 * got;

  left /= R_N_ELEMENTS (r_test_tls_staple_versions);
  ask_ocsp = r_test_tls_staples[left % R_N_ELEMENTS (r_test_tls_staples)].request;
  ocsplen = r_test_tls_staples[left % R_N_ELEMENTS (r_test_tls_staples)].size;
  left /= R_N_ELEMENTS (r_test_tls_staples);
  ask_sct = r_test_tls_staples[left].request;
  sctlen = r_test_tls_staples[left].size;

  r_assert_cmpptr ((ocsp = r_malloc (ocsplen + 1)), !=, NULL);
  for (i = 0; i < ocsplen; i++)
    ocsp[i] = (ruint8) (i * 7 + 3);
  r_assert_cmpptr ((sct = r_malloc (sctlen + 2)), !=, NULL);
  for (i = 2; i < sctlen; i++)
    sct[i] = (ruint8) (i * 11 + 5);
  if (sctlen > 0)
    r_store_be16 (sct, (ruint16) (sctlen - 2));

  r_assert_cmpint (r_tls_client_request_ocsp (fixture->client, ask_ocsp), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_request_sct (fixture->client, ask_sct), ==, R_TLS_ERROR_OK);
  if (ocsplen > 0)
    r_assert_cmpint (r_tls_server_set_ocsp_response (fixture->server, ocsp, ocsplen), ==, R_TLS_ERROR_OK);
  if (sctlen > 0)
    r_assert_cmpint (r_tls_server_set_sct_list (fixture->server, sct, sctlen), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_set_version_range (fixture->server, R_TLS_VERSION_TLS_1_2, max), ==, R_TLS_ERROR_OK);
  r_test_tls_connect (fixture, version);
  r_assert (!fixture->cli_error && !fixture->srv_error);

  got = r_tls_client_get_ocsp_response (fixture->client, &size);
  r_assert_cmpuint (size, ==, ask_ocsp ? ocsplen : 0);
  if (size > 0)
    r_assert_cmpmem (got, ==, ocsp, size);
  got = r_tls_client_get_sct_list (fixture->client, &size);
  r_assert_cmpuint (size, ==, ask_sct ? sctlen : 0);
  if (size > 0)
    r_assert_cmpmem (got, ==, sct, size);
  r_test_tls_assert_works (fixture);

  r_free (ocsp);
  r_free (sct);
}
RTEST_END;

static const ruint8 r_test_tls12_staple[] = { 1, 0, 0, 5, 0x30, 0x03, 0x0a, 0x01, 0x00 };
static const ruint8 r_test_tls12_staple_empty[] = { 1, 0, 0, 0 };
static const ruint8 r_test_tls12_staple_short[] = { 1, 0, 0, 6, 0x30, 0x03, 0x0a, 0x01, 0x00 };
static const ruint8 r_test_tls12_staple_long[] = { 1, 0, 0, 4, 0x30, 0x03, 0x0a, 0x01, 0x00 };
static const ruint8 r_test_tls12_staple_type[] = { 2, 0, 0, 5, 0x30, 0x03, 0x0a, 0x01, 0x00 };

#define R_TEST_TLS12_STAPLE(name)   (name), sizeof (name)

/* A server's 1.2 flight is changed to have a CertificateStatus (RFC 6066, 8). */
static const struct {
  rboolean request;       /* the client asks for one */
  rboolean announce;      /* the ServerHello has the extension */
  RTLSHandshakeType after;
  ruint count;
  const ruint8 * body;
  rsize size;
  RTLSAlertType alert;    /* a close_notify if there is none */
} r_test_tls12_staples[] = {
  { TRUE, TRUE, R_TLS_HANDSHAKE_TYPE_CERTIFICATE, 1, R_TEST_TLS12_STAPLE (r_test_tls12_staple), R_TLS_ALERT_TYPE_CLOSE_NOTIFY },
  { TRUE, TRUE, R_TLS_HANDSHAKE_TYPE_CERTIFICATE, 0, NULL, 0, R_TLS_ALERT_TYPE_CLOSE_NOTIFY },
  { TRUE, TRUE, R_TLS_HANDSHAKE_TYPE_CERTIFICATE, 2, R_TEST_TLS12_STAPLE (r_test_tls12_staple), R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE },
  { TRUE, TRUE, R_TLS_HANDSHAKE_TYPE_SERVER_KEY_EXCHANGE, 1, R_TEST_TLS12_STAPLE (r_test_tls12_staple), R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE },
  { TRUE, FALSE, R_TLS_HANDSHAKE_TYPE_CERTIFICATE, 1, R_TEST_TLS12_STAPLE (r_test_tls12_staple), R_TLS_ALERT_TYPE_UNEXPECTED_MESSAGE },
  { FALSE, TRUE, R_TLS_HANDSHAKE_TYPE_CERTIFICATE, 1, R_TEST_TLS12_STAPLE (r_test_tls12_staple), R_TLS_ALERT_TYPE_UNSUPPORTED_EXTENSION },
  { TRUE, TRUE, R_TLS_HANDSHAKE_TYPE_CERTIFICATE, 1, R_TEST_TLS12_STAPLE (r_test_tls12_staple_empty), R_TLS_ALERT_TYPE_DECODE_ERROR },
  { TRUE, TRUE, R_TLS_HANDSHAKE_TYPE_CERTIFICATE, 1, R_TEST_TLS12_STAPLE (r_test_tls12_staple_short), R_TLS_ALERT_TYPE_DECODE_ERROR },
  { TRUE, TRUE, R_TLS_HANDSHAKE_TYPE_CERTIFICATE, 1, R_TEST_TLS12_STAPLE (r_test_tls12_staple_long), R_TLS_ALERT_TYPE_DECODE_ERROR },
  { TRUE, TRUE, R_TLS_HANDSHAKE_TYPE_CERTIFICATE, 1, R_TEST_TLS12_STAPLE (r_test_tls12_staple_type), R_TLS_ALERT_TYPE_DECODE_ERROR },
};

RTEST_LOOP_F (rtlsclient, tls12_ocsp_staple, RTEST_FAST, 0, R_N_ELEMENTS (r_test_tls12_staples))
{
  static const ruint8 status_request[] = { 0x00, 0x05, 0x00, 0x00 };
  rboolean ok = r_test_tls12_staples[__i].alert == R_TLS_ALERT_TYPE_CLOSE_NOTIFY;
  RBuffer * buf;
  rsize size;

  fixture->force_suite = R_TLS_CS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;
  if (r_test_tls12_staples[__i].request)
    r_assert_cmpint (r_tls_client_request_ocsp (fixture->client, TRUE), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_server_start (fixture->server, fixture->evloop, fixture->prng), ==, R_TLS_ERROR_OK);
  r_assert_cmpint (r_tls_client_start (fixture->client, fixture->evloop, fixture->prng,
        R_TLS_VERSION_TLS_1_2), ==, R_TLS_ERROR_OK);
  r_assert_cmpptr ((buf = r_queue_pop (&fixture->cli_out)), !=, NULL);
  r_tls_server_incoming_data (fixture->server, buf);
  r_buffer_unref (buf);

  while (!fixture->cli_error && (buf = r_queue_pop (&fixture->srv_out)) != NULL) {
    ruint8 rec[4096];
    RTLSHandshakeType type;
    ruint i;

    size = r_buffer_extract (buf, 0, rec, -1);
    r_buffer_unref (buf);
    r_assert_cmpuint (size, <, sizeof (rec) - 4);
    r_assert_cmpuint (rec[0], ==, R_TLS_CONTENT_TYPE_HANDSHAKE);
    type = (RTLSHandshakeType) rec[5];

    if (type == R_TLS_HANDSHAKE_TYPE_SERVER_HELLO && r_test_tls12_staples[__i].announce)
      size = r_test_tls_server_hello_add_ext (rec, size, status_request, sizeof (status_request));
    r_test_tls_deliver (fixture, FALSE, rec, size);

    for (i = 0; type == r_test_tls12_staples[__i].after && i < r_test_tls12_staples[__i].count; i++) {
      size = r_test_tls12_staples[__i].size;
      rec[5] = R_TLS_HANDSHAKE_TYPE_CERTIFICATE_STATUS;
      rec[6] = 0;
      r_store_be16 (rec + 7, (ruint16) size);
      r_store_be16 (rec + 3, (ruint16) (4 + size));
      r_memcpy (rec + 9, r_test_tls12_staples[__i].body, size);
      r_test_tls_deliver (fixture, FALSE, rec, 9 + size);
    }
  }

  r_assert_cmpint (fixture->cli_error, ==, !ok);
  if (ok) {
    const ruint8 * got = r_tls_client_get_ocsp_response (fixture->client, &size);

    /* The client has sent its own flight, whose first record is a ClientKeyExchange. */
    r_assert_cmpptr ((buf = r_queue_peek (&fixture->cli_out)), !=, NULL);
    r_assert_cmpint (r_buffer_memcmp (buf, 0, "\x16\x03\x03", 3), ==, 0);
    if (r_test_tls12_staples[__i].count > 0)
      r_assert_cmpmemsize (got, size, ==, r_test_tls12_staples[__i].body + 4, r_test_tls12_staples[__i].size - 4);
    else
      r_assert_cmpptr (got, ==, NULL);
  } else {
    r_assert_cmpint (fixture->cli_alert, ==, r_test_tls12_staples[__i].alert);
  }
}
RTEST_END;
