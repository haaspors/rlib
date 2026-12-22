#!/usr/bin/env python3
"""Generate a C header of Wycheproof RSA OAEP decrypt vectors.

Reads one or more Wycheproof JSON files (rsa_oaep_*_test.json) and emits
a self-contained C header that test/rrsa.c can include directly.

Usage:
  ./tools/gen_wycheproof_rsa_oaep.py <output.h> <input.json>...

The checked-in header is made from these files in
https://github.com/C2SP/wycheproof, directory testvectors_v1:
  rsa_oaep_2048_sha1_mgf1sha1_test.json
  rsa_oaep_2048_sha256_mgf1sha1_test.json
  rsa_oaep_2048_sha256_mgf1sha256_test.json
  rsa_oaep_2048_sha512_mgf1sha512_test.json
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
 * Algorithm: RSAES-OAEP
 *
 * Regenerate with tools/gen_wycheproof_rsa_oaep.py.
 */
#ifndef __WYCHEPROOF_RSA_OAEP_H__
#define __WYCHEPROOF_RSA_OAEP_H__

#include <rlib/rcrypto.h>

typedef struct {{
  RMsgDigestType mdtype;
  RMsgDigestType mgf1;
  const ruint8 * n;     rsize n_len;
  const ruint8 * e;     rsize e_len;
  const ruint8 * d;     rsize d_len;
}} WycheproofRsaOaepKey;

typedef struct {{
  ruint16 key_idx;
  const rchar * comment;
  const ruint8 * label; rsize label_len;
  const ruint8 * ct;    rsize ct_len;
  const ruint8 * msg;   rsize msg_len;
  rboolean valid;
}} WycheproofRsaOaepTest;

"""


def digest(name: str) -> str:
    return "R_MSG_DIGEST_TYPE_" + name.replace("-", "")


def emit(output_path: Path, input_paths: list) -> None:
    arrays, keys, tests = [], [], []

    def ref(name: str, hex_str: str) -> str:
        arrays.extend(line.rstrip() + "\n"
                      for line in hex_to_c_array(name, hex_str).splitlines())
        return f"{name}, {len(hex_str) // 2}"

    for path in input_paths:
        for g in json.loads(path.read_text())["testGroups"]:
            k = len(keys)
            pk = g["privateKey"]
            modulus = pk["modulus"].lstrip("0")
            keys.append(
                f"  {{ {digest(g['sha'])}, {digest(g['mgfSha'])},\n    "
                + ref(f"wp_oaep_key{k}_n", "0" * (len(modulus) % 2) + modulus) + ", "
                + ref(f"wp_oaep_key{k}_e", pk["publicExponent"]) + ", "
                + ref(f"wp_oaep_key{k}_d", pk["privateExponent"]) + " },\n")
            for t in g["tests"]:
                p = f"wp_oaep_key{k}_test{t['tcId']}"
                comment = t["comment"].replace("\\", "\\\\").replace('"', '\\"')
                valid = "FALSE" if t["result"] == "invalid" else "TRUE"
                tests.append(
                    f'  {{ {k}, "{comment}",\n    '
                    + ref(f"{p}_label", t["label"]) + ", "
                    + ref(f"{p}_ct", t["ct"]) + ", "
                    + ref(f"{p}_msg", t["msg"]) + f", {valid} }},\n")

    output_path.write_text("".join(
        [HEADER.format(files="\n".join(f" *   {p.name}" for p in input_paths))]
        + arrays
        + ["\nstatic const WycheproofRsaOaepKey wp_rsa_oaep_keys[] = {\n"] + keys
        + ["};\n\nstatic const WycheproofRsaOaepTest wp_rsa_oaep_tests[] = {\n"] + tests
        + ["};\n\n#endif /* __WYCHEPROOF_RSA_OAEP_H__ */\n"]))


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(__doc__, file=sys.stderr)
        sys.exit(1)
    emit(Path(sys.argv[1]), [Path(p) for p in sys.argv[2:]])
