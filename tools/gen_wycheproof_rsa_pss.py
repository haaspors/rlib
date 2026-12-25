#!/usr/bin/env python3
"""Generate a C header of Wycheproof RSASSA-PSS verify vectors.

Reads one or more Wycheproof JSON files (rsa_pss_*_params_test.json) and
emits a self-contained C header that test/rrsa.c can include directly. The
vectors whose digest is a special number are left out: they are about how
an implementation compares digests, and are most of the files.

Usage:
  ./tools/gen_wycheproof_rsa_pss.py <output.h> <input.json>...

The checked-in header is made from these files in
https://github.com/C2SP/wycheproof, directory testvectors_v1:
  rsa_pss_2048_sha1_mgf1_20_params_test.json
  rsa_pss_2048_sha512_mgf1sha256_32_params_test.json
  rsa_pss_misc_params_test.json
"""
import json
import sys
from pathlib import Path

from gen_wycheproof_rsa_pkcs1 import hex_to_c_array

HEADER = """\
/* AUTO-GENERATED - do not edit by hand.
 *
 * Source: https://github.com/C2SP/wycheproof, directory testvectors_v1:
{files}
 * Algorithm: RSASSA-PSS
 *
 * Regenerate with tools/gen_wycheproof_rsa_pss.py.
 */
#ifndef __WYCHEPROOF_RSA_PSS_H__
#define __WYCHEPROOF_RSA_PSS_H__

#include <rlib/rcrypto.h>

typedef struct {{
  RMsgDigestType mdtype;
  RMsgDigestType mgf1;
  ruint8 saltlen;
  const ruint8 * n;     rsize n_len;
  const ruint8 * e;     rsize e_len;
  const ruint8 * spki;  rsize spki_len;   /* id-RSASSA-PSS with these parameters */
}} WycheproofRsaPssKey;

typedef struct {{
  ruint16 key_idx;
  const rchar * comment;
  const ruint8 * msg;   rsize msg_len;
  const ruint8 * sig;   rsize sig_len;
  rboolean valid;
}} WycheproofRsaPssTest;

"""


def digest(name: str) -> str:
    return "R_MSG_DIGEST_TYPE_" + name.replace("-", "")


def emit(output_path: Path, input_paths: list) -> None:
    arrays, keys, tests, names = [], [], [], {}

    def ref(name: str, hex_str: str) -> str:
        if hex_str not in names:
            names[hex_str] = name
            arrays.extend(line.rstrip() + "\n"
                          for line in hex_to_c_array(name, hex_str).splitlines())
        return f"{names[hex_str]}, {len(hex_str) // 2}"

    for path in input_paths:
        for g in json.loads(path.read_text())["testGroups"]:
            k = len(keys)
            pk = g["publicKey"]
            modulus = pk["modulus"].lstrip("0")
            keys.append(
                f"  {{ {digest(g['sha'])}, {digest(g['mgfSha'])}, {g['sLen']},\n    "
                + ref(f"wp_pss_key{k}_n", "0" * (len(modulus) % 2) + modulus) + ", "
                + ref(f"wp_pss_key{k}_e", pk["publicExponent"]) + ", "
                + ref(f"wp_pss_key{k}_spki", g["publicKeyDer"]) + " },\n")
            for t in g["tests"]:
                if t["comment"] == "special case for hash":
                    continue
                p = f"wp_pss_key{k}_test{t['tcId']}"
                comment = t["comment"].replace("\\", "\\\\").replace('"', '\\"')
                valid = "FALSE" if t["result"] == "invalid" else "TRUE"
                tests.append(
                    f'  {{ {k}, "{comment}",\n    '
                    + ref(f"{p}_msg", t["msg"]) + ", "
                    + ref(f"{p}_sig", t["sig"]) + f", {valid} }},\n")

    output_path.write_text("".join(
        [HEADER.format(files="\n".join(f" *   {p.name}" for p in input_paths))]
        + arrays
        + ["\nstatic const WycheproofRsaPssKey wp_rsa_pss_keys[] = {\n"] + keys
        + ["};\n\nstatic const WycheproofRsaPssTest wp_rsa_pss_tests[] = {\n"] + tests
        + ["};\n\n#endif /* __WYCHEPROOF_RSA_PSS_H__ */\n"]))


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(__doc__, file=sys.stderr)
        sys.exit(1)
    emit(Path(sys.argv[1]), [Path(p) for p in sys.argv[2:]])
